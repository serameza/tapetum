//! Bounded symbolic execution for a straight-line x64 fragment.
//!
//! Every general-purpose register starts symbolic under its own name (`rcx`,
//! …). A conditional branch on a symbolic compare records both arms
//! (`reg <=s imm` and `reg >s imm`, …). The solver covers `mov`, `add`/`sub`,
//! `xor r,r`, `cmp`/`test r,r` + an equality, signed or unsigned `jcc`
//! (parity/sign/overflow jcc end the path as `cmp`), `jmp`, at the operand's width
//! (32-bit writes zero-extend, 8/16-bit writes merge). Memory is not modelled:
//! a load gives a fresh `?reg@ip` unknown, a compared memory operand is
//! `mem@ip`. Any other non-branching instruction makes the GPRs it writes
//! unknown (from iced's register-access info); a call makes the caller-saved
//! ones unknown. Other branches end the path as `unsupported`. There is no Z3
//! library on this host; constraints are solved here.

use iced_x86::{
    Code, ConditionCode, Decoder, DecoderOptions, FlowControl, Instruction, InstructionInfoFactory, Mnemonic, OpAccess, OpKind,
    Register,
};

const REGS: [Register; 16] = [
    Register::RAX, Register::RCX, Register::RDX, Register::RBX,
    Register::RSP, Register::RBP, Register::RSI, Register::RDI,
    Register::R8, Register::R9, Register::R10, Register::R11,
    Register::R12, Register::R13, Register::R14, Register::R15,
];
const NAMES: [&str; 16] = [
    "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
    "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
];

#[derive(Clone, Debug)]
enum Val {
    C(u64),
    Sym(String),
    Add(Box<Val>, u64),
    /// Low `bits` of the inner value, zero-extended.
    Low(Box<Val>, u32),
}

fn mask(bits: u32) -> u64 {
    if bits >= 64 { u64::MAX } else { (1u64 << bits) - 1 }
}

impl Val {
    fn concrete(&self) -> Option<u64> {
        match self {
            Val::C(v) => Some(*v),
            Val::Add(inner, k) => inner.concrete().map(|v| v.wrapping_add(*k)),
            Val::Low(inner, bits) => inner.concrete().map(|v| v & mask(*bits)),
            Val::Sym(_) => None,
        }
    }

    fn show(&self) -> String {
        match self {
            Val::C(v) => format!("{v:#x}"),
            Val::Sym(s) => s.clone(),
            Val::Add(inner, k) => format!("({} + {k:#x})", inner.show()),
            Val::Low(inner, bits) => match &**inner {
                Val::Sym(s) => sub_name(s, *bits)
                    .map(str::to_string)
                    .unwrap_or_else(|| format!("({s} & {:#x})", mask(*bits))),
                other => format!("({} & {:#x})", other.show(), mask(*bits)),
            },
        }
    }

    /// The value seen through an operand of `bits`.
    fn sized(self, bits: u32) -> Val {
        if bits >= 64 {
            return self;
        }
        match self {
            Val::C(v) => Val::C(v & mask(bits)),
            Val::Low(inner, b) if b <= bits => Val::Low(inner, b),
            other => Val::Low(Box::new(other), bits),
        }
    }
}

#[derive(Clone, Debug)]
struct St {
    reg: Vec<Val>,
    path: Vec<String>,
}

/// Explore `code` at `base`. All registers start symbolic; `_symbolic` is kept
/// for callers written when unnamed registers started at a concrete 0 (which
/// silently pruned real paths).
pub fn explore(code: &[u8], base: u64, _symbolic: &[&str]) -> Vec<String> {
    let st = St {
        reg: NAMES.iter().map(|n| Val::Sym((*n).to_string())).collect(),
        path: Vec::new(),
    };
    let mut out = Vec::new();
    walk(code, base, base, st, 0, &mut out);
    out
}

fn walk(code: &[u8], base: u64, ip: u64, st: St, depth: usize, out: &mut Vec<String>) {
    if depth > 64 || out.len() >= 16 {
        out.push(finish(&st, "stop"));
        return;
    }
    if ip < base {
        out.push(finish(&st, "out of window"));
        return;
    }
    let off = (ip - base) as usize;
    if off >= code.len() {
        out.push(finish(&st, "end"));
        return;
    }
    let mut dec = Decoder::with_ip(64, &code[off..], ip, DecoderOptions::NONE);
    let ins = dec.decode();
    if ins.code() == Code::INVALID {
        out.push(finish(&st, "undecoded"));
        return;
    }
    let next = ins.next_ip();
    match ins.mnemonic() {
        Mnemonic::Nop => walk(code, base, next, st, depth + 1, out),
        Mnemonic::Ret | Mnemonic::Int3 | Mnemonic::Hlt => out.push(finish(&st, "stop")),
        Mnemonic::Mov if ins.op0_kind() == OpKind::Register => {
            let mut st = st;
            let v = value_op(&ins, 1, &st);
            if !write_reg(&mut st, ins.op0_register(), v, ip) {
                out.push(finish(&st, "unsupported"));
                return;
            }
            walk(code, base, next, st, depth + 1, out);
        }
        Mnemonic::Add | Mnemonic::Sub if ins.op0_kind() == OpKind::Register => {
            let mut st = st;
            let r = ins.op0_register();
            let v = match (read_reg(&st, r), value_op(&ins, 1, &st)) {
                (Some(cur), Some(src)) => src.concrete().map(|k| {
                    let k = if ins.mnemonic() == Mnemonic::Sub { 0u64.wrapping_sub(k) } else { k };
                    match cur.concrete() {
                        Some(c) => Val::C(c.wrapping_add(k)),
                        None => Val::Add(Box::new(cur), k),
                    }
                }),
                _ => None,
            };
            if !write_reg(&mut st, r, v, ip) {
                out.push(finish(&st, "unsupported"));
                return;
            }
            walk(code, base, next, st, depth + 1, out);
        }
        Mnemonic::Xor
            if ins.op0_kind() == OpKind::Register
                && ins.op1_kind() == OpKind::Register
                && ins.op0_register() == ins.op1_register() =>
        {
            let mut st = st;
            if !write_reg(&mut st, ins.op0_register(), Some(Val::C(0)), ip) {
                out.push(finish(&st, "unsupported"));
                return;
            }
            walk(code, base, next, st, depth + 1, out);
        }
        Mnemonic::Cmp => {
            // Memory is not modelled: a loaded operand is a fresh unknown.
            let mem = |which| (op_kind(&ins, which) == OpKind::Memory).then(|| Val::Sym(format!("mem@{ip:#x}")));
            let left = value_op(&ins, 0, &st).or_else(|| mem(0));
            let right = value_op(&ins, 1, &st).or_else(|| mem(1));
            branch_cmp(code, base, &ins, st, left, right, depth, out);
        }
        // `test r, r` sets exactly the flags of `cmp r, 0` (CF = OF = 0).
        Mnemonic::Test
            if ins.op0_kind() == OpKind::Register
                && ins.op1_kind() == OpKind::Register
                && ins.op0_register() == ins.op1_register() =>
        {
            let left = value_op(&ins, 0, &st);
            branch_cmp(code, base, &ins, st, left, Some(Val::C(0)), depth, out);
        }
        Mnemonic::Jmp if is_direct(&ins) => walk(code, base, ins.near_branch_target(), st, depth + 1, out),
        _ => match ins.flow_control() {
            // Not modelled, but no branch: every GPR it writes becomes unknown.
            FlowControl::Next => {
                let mut st = st;
                clobber_writes(&mut st, &ins, ip);
                walk(code, base, next, st, depth + 1, out);
            }
            // The flags come from an unmodelled instruction: both arms are possible.
            FlowControl::ConditionalBranch if is_direct(&ins) => {
                let mut st = st;
                clobber_writes(&mut st, &ins, ip); // loop/jrcxz-style rcx updates
                let name = format!("{:?}", ins.mnemonic()).to_lowercase();
                let mut taken = st.clone();
                taken.path.push(format!("{name} taken (flags unknown)"));
                walk(code, base, ins.near_branch_target(), taken, depth + 1, out);
                let mut fall = st;
                fall.path.push(format!("{name} not taken (flags unknown)"));
                walk(code, base, next, fall, depth + 1, out);
            }
            // A callee may change every caller-saved register (Win64 ∪ SysV).
            FlowControl::Call | FlowControl::IndirectCall => {
                let mut st = st;
                for r in [
                    Register::RAX, Register::RCX, Register::RDX, Register::RSI, Register::RDI,
                    Register::R8, Register::R9, Register::R10, Register::R11,
                ] {
                    let i = reg_index(r).unwrap();
                    st.reg[i] = unknown(i, ip);
                }
                walk(code, base, next, st, depth + 1, out);
            }
            _ => out.push(finish(&st, "unsupported")),
        },
    }
}

fn unknown(i: usize, ip: u64) -> Val {
    Val::Sym(format!("?{}@{ip:#x}", NAMES[i]))
}

/// Every GPR `ins` may write (iced register-access info) becomes unknown.
fn clobber_writes(st: &mut St, ins: &Instruction, ip: u64) {
    for u in InstructionInfoFactory::new().info(ins).used_registers() {
        let written = matches!(
            u.access(),
            OpAccess::Write | OpAccess::CondWrite | OpAccess::ReadWrite | OpAccess::ReadCondWrite
        );
        if let (true, Some(i)) = (written, reg_index(u.register())) {
            st.reg[i] = unknown(i, ip);
        }
    }
}

/// Text of the relation a taken / not-taken `jcc` implies after `cmp l, r`.
fn relation(cc: ConditionCode) -> Option<(&'static str, &'static str)> {
    Some(match cc {
        ConditionCode::e => ("==", "!="),
        ConditionCode::ne => ("!=", "=="),
        ConditionCode::b => ("<u", ">=u"),
        ConditionCode::ae => (">=u", "<u"),
        ConditionCode::be => ("<=u", ">u"),
        ConditionCode::a => (">u", "<=u"),
        ConditionCode::l => ("<s", ">=s"),
        ConditionCode::ge => (">=s", "<s"),
        ConditionCode::le => ("<=s", ">s"),
        ConditionCode::g => (">s", "<=s"),
        _ => return None,
    })
}

/// Whether `jcc` is taken after `cmp a, b` at `bits` width.
fn taken(cc: ConditionCode, a: u64, b: u64, bits: u32) -> bool {
    let sext = |v: u64| if bits >= 64 { v as i64 } else { ((v << (64 - bits)) as i64) >> (64 - bits) };
    let (sa, sb) = (sext(a), sext(b));
    match cc {
        ConditionCode::e => a == b,
        ConditionCode::ne => a != b,
        ConditionCode::b => a < b,
        ConditionCode::ae => a >= b,
        ConditionCode::be => a <= b,
        ConditionCode::a => a > b,
        ConditionCode::l => sa < sb,
        ConditionCode::ge => sa >= sb,
        ConditionCode::le => sa <= sb,
        ConditionCode::g => sa > sb,
        _ => unreachable!("relation() filters the condition first"),
    }
}

fn branch_cmp(
    code: &[u8],
    base: u64,
    ins: &Instruction,
    st: St,
    left: Option<Val>,
    right: Option<Val>,
    depth: usize,
    out: &mut Vec<String>,
) {
    let next = ins.next_ip();
    let rest = code.get((next - base) as usize..).unwrap_or(&[]);
    let mut dec = Decoder::with_ip(64, rest, next, DecoderOptions::NONE);
    let j = dec.decode();
    let rel = (j.code() != Code::INVALID && j.flow_control() == FlowControl::ConditionalBranch && is_direct(&j))
        .then(|| relation(j.condition_code()))
        .flatten();
    let Some((yes_op, no_op)) = rel else {
        out.push(finish(&st, "cmp"));
        return;
    };
    let (target, fall) = (j.near_branch_target(), j.next_ip());
    let bits = operand_bits(ins);
    match (left, right) {
        (Some(l), Some(r)) => {
            let (l, r) = (l.sized(bits), r.sized(bits));
            if let (Some(a), Some(b)) = (l.concrete(), r.concrete()) {
                let ip = if taken(j.condition_code(), a, b, bits) { target } else { fall };
                walk(code, base, ip, st, depth + 1, out);
            } else {
                let mut yes = st.clone();
                yes.path.push(format!("{} {yes_op} {}", l.show(), r.show()));
                walk(code, base, target, yes, depth + 1, out);
                let mut no = st;
                no.path.push(format!("{} {no_op} {}", l.show(), r.show()));
                walk(code, base, fall, no, depth + 1, out);
            }
        }
        _ => out.push(finish(&st, "cmp")),
    }
}

fn finish(st: &St, why: &str) -> String {
    if st.path.is_empty() {
        why.to_string()
    } else {
        format!("{}  {why}", st.path.join(" ; "))
    }
}

fn is_direct(ins: &Instruction) -> bool {
    matches!(ins.op0_kind(), OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64)
}

/// Width of the compare, from its first operand.
fn operand_bits(ins: &Instruction) -> u32 {
    match ins.op0_kind() {
        OpKind::Register => (ins.op0_register().info().size() * 8) as u32,
        OpKind::Memory => (ins.memory_size().size() * 8) as u32,
        _ => 64,
    }
}

fn op_kind(ins: &Instruction, which: u32) -> OpKind {
    if which == 0 { ins.op0_kind() } else { ins.op1_kind() }
}

fn is_high8(r: Register) -> bool {
    matches!(r, Register::AH | Register::CH | Register::DH | Register::BH)
}

fn value_op(ins: &Instruction, which: u32, st: &St) -> Option<Val> {
    let reg = if which == 0 { ins.op0_register() } else { ins.op1_register() };
    match op_kind(ins, which) {
        OpKind::Register => read_reg(st, reg),
        OpKind::Immediate8
        | OpKind::Immediate16
        | OpKind::Immediate32
        | OpKind::Immediate64
        | OpKind::Immediate8to16
        | OpKind::Immediate8to32
        | OpKind::Immediate8to64
        // `immediate(op)` sign-extends imm8to32/imm8to64; `immediate64()` does not.
        | OpKind::Immediate32to64 => Some(Val::C(ins.immediate(which))),
        _ => None,
    }
}

/// Value of `r` at its own width (`eax` is the low 32 bits of `rax`, …).
fn read_reg(st: &St, r: Register) -> Option<Val> {
    let i = reg_index(r)?;
    let cur = st.reg[i].clone();
    if is_high8(r) {
        return cur.concrete().map(|v| Val::C((v >> 8) & 0xff));
    }
    Some(cur.sized((r.info().size() * 8) as u32))
}

/// Write `v` to `r` with x64 width rules. `None` (an untracked source) makes the
/// register a fresh unknown. Returns false when `r` is not a tracked GPR.
fn write_reg(st: &mut St, r: Register, v: Option<Val>, ip: u64) -> bool {
    let Some(i) = reg_index(r) else { return false };
    let Some(v) = v else {
        st.reg[i] = unknown(i, ip);
        return true;
    };
    let size = r.info().size();
    st.reg[i] = match size {
        8 => v,
        4 => v.sized(32),
        _ => {
            let shift = if is_high8(r) { 8 } else { 0 };
            let m = mask(size as u32 * 8) << shift;
            match (st.reg[i].concrete(), v.concrete()) {
                (Some(old), Some(new)) => Val::C((old & !m) | ((new << shift) & m)),
                _ => unknown(i, ip),
            }
        }
    };
    true
}

fn reg_index(r: Register) -> Option<usize> {
    let r = r.full_register();
    REGS.iter().position(|n| *n == r)
}

fn sub_name(full: &str, bits: u32) -> Option<&'static str> {
    const R32: [&str; 16] = [
        "eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi",
        "r8d", "r9d", "r10d", "r11d", "r12d", "r13d", "r14d", "r15d",
    ];
    const R16: [&str; 16] = [
        "ax", "cx", "dx", "bx", "sp", "bp", "si", "di",
        "r8w", "r9w", "r10w", "r11w", "r12w", "r13w", "r14w", "r15w",
    ];
    const R8: [&str; 16] = [
        "al", "cl", "dl", "bl", "spl", "bpl", "sil", "dil",
        "r8b", "r9b", "r10b", "r11b", "r12b", "r13b", "r14b", "r15b",
    ];
    let i = NAMES.iter().position(|n| *n == full)?;
    match bits {
        32 => Some(R32[i]),
        16 => Some(R16[i]),
        8 => Some(R8[i]),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn concrete_compare_takes_one_arm() {
        // mov eax, 1; cmp eax, 1; je +1; int3; nop
        let code = [0xB8, 0x01, 0x00, 0x00, 0x00, 0x83, 0xF8, 0x01, 0x74, 0x01, 0xCC, 0x90];
        let paths = explore(&code, 0, &[]);
        // cmp eax,1 is true, so je skips the int3 and the path ends on the nop.
        assert_eq!(paths, vec!["end".to_string()]);
    }

    #[test]
    fn symbolic_rcx_forks_equality() {
        // cmp ecx, 5; je +1; int3; nop
        let code = [0x83, 0xF9, 0x05, 0x74, 0x01, 0xCC, 0x90];
        let paths = explore(&code, 0, &["rcx"]);
        assert!(paths.iter().any(|p| p.contains("ecx == 0x5")), "{paths:?}");
        assert!(paths.iter().any(|p| p.contains("ecx != 0x5")), "{paths:?}");
    }

    #[test]
    fn unnamed_registers_are_not_assumed_zero() {
        // cmp rdx, 0; je +1; int3; nop  -- rdx is unknown, both arms must exist
        let code = [0x48, 0x83, 0xFA, 0x00, 0x74, 0x01, 0xCC, 0x90];
        let paths = explore(&code, 0, &[]);
        assert_eq!(paths.len(), 2, "{paths:?}");
    }

    #[test]
    fn compare_uses_operand_width() {
        // mov eax, 0xffffffff; cmp eax, -1; je +1; int3; nop
        let code = [0xB8, 0xFF, 0xFF, 0xFF, 0xFF, 0x83, 0xF8, 0xFF, 0x74, 0x01, 0xCC, 0x90];
        assert_eq!(explore(&code, 0, &[]), vec!["end".to_string()]);
    }

    #[test]
    fn partial_and_memory_writes_are_tracked() {
        // mov eax, 0x1234; mov al, 0x56; cmp eax, 0x1256; je +1; int3; nop
        let code = [
            0xB8, 0x34, 0x12, 0x00, 0x00, 0xB0, 0x56, 0x3D, 0x56, 0x12, 0x00, 0x00, 0x74, 0x01,
            0xCC, 0x90,
        ];
        assert_eq!(explore(&code, 0, &[]), vec!["end".to_string()]);
        // mov eax, 1; mov eax, [rcx]; cmp eax, 1; je +1; int3; nop -- the load is unknown
        let code = [0xB8, 0x01, 0, 0, 0, 0x8B, 0x01, 0x83, 0xF8, 0x01, 0x74, 0x01, 0xCC, 0x90];
        let paths = explore(&code, 0, &[]);
        assert_eq!(paths.len(), 2, "{paths:?}");
        assert!(paths[0].contains("?rax@0x5"), "{paths:?}");
    }

    #[test]
    fn test_and_bare_jcc_fork() {
        // test ecx, ecx; jne +1; int3; nop
        let code = [0x85, 0xC9, 0x75, 0x01, 0xCC, 0x90];
        let paths = explore(&code, 0, &[]);
        assert!(paths.iter().any(|p| p.contains("ecx == 0x0")), "{paths:?}");
        // je +1; int3; nop -- flags from outside the window
        let paths = explore(&[0x74, 0x01, 0xCC, 0x90], 0, &[]);
        assert_eq!(paths.len(), 2, "{paths:?}");
        // jmp -4 leaves the window
        assert_eq!(explore(&[0xEB, 0xFA], 0x10, &[]), vec!["out of window".to_string()]);
    }

    #[test]
    fn unmodelled_instructions_clobber_what_they_write() {
        // mov ecx, 5; mov [rsp+8], rbx; push rdi; imul ecx, ecx, 3; cmp ecx, 5; je +1; int3; nop
        let code = [
            0xB9, 0x05, 0, 0, 0, 0x48, 0x89, 0x5C, 0x24, 0x08, 0x57, 0x6B, 0xC9, 0x03, 0x83, 0xF9,
            0x05, 0x74, 0x01, 0xCC, 0x90,
        ];
        let paths = explore(&code, 0, &[]);
        assert_eq!(paths.len(), 2, "{paths:?}");
        assert!(paths[0].contains("?rcx@0xb"), "{paths:?}");
        // mov edx, 7; call +0; cmp edx, 7; je +1; int3; nop -- rdx is caller-saved
        let code = [0xBA, 7, 0, 0, 0, 0xE8, 0, 0, 0, 0, 0x83, 0xFA, 0x07, 0x74, 0x01, 0xCC, 0x90];
        assert_eq!(explore(&code, 0, &[]).len(), 2);
        // mov ebx, 7; call +0; cmp ebx, 7; je +1; int3; nop -- rbx is callee-saved
        let code = [0xBB, 7, 0, 0, 0, 0xE8, 0, 0, 0, 0, 0x83, 0xFB, 0x07, 0x74, 0x01, 0xCC, 0x90];
        assert_eq!(explore(&code, 0, &[]), vec!["end".to_string()]);
        // cmp dword [rcx], 0; jne +1; int3; nop
        let paths = explore(&[0x83, 0x39, 0x00, 0x75, 0x01, 0xCC, 0x90], 0, &[]);
        assert!(paths.iter().any(|p| p.contains("(mem@0x0 & 0xffffffff) == 0x0")), "{paths:?}");
    }

    #[test]
    fn signed_and_unsigned_conditions() {
        // mov eax, 0xffffffff; cmp eax, 1; jl +1; int3; nop  -- -1 <s 1: taken
        let code = [0xB8, 0xFF, 0xFF, 0xFF, 0xFF, 0x83, 0xF8, 0x01, 0x7C, 0x01, 0xCC, 0x90];
        assert_eq!(explore(&code, 0, &[]), vec!["end".to_string()]);
        // same with jb: 0xffffffff <u 1 is false, falls into int3
        let code = [0xB8, 0xFF, 0xFF, 0xFF, 0xFF, 0x83, 0xF8, 0x01, 0x72, 0x01, 0xCC, 0x90];
        assert_eq!(explore(&code, 0, &[]), vec!["stop".to_string()]);
        // cmp rax, 1; jle +1; int3; nop  -- symbolic: both relations recorded
        let paths = explore(&[0x48, 0x83, 0xF8, 0x01, 0x7E, 0x01, 0xCC, 0x90], 0, &[]);
        assert_eq!(paths, vec!["rax <=s 0x1  end".to_string(), "rax >s 0x1  stop".to_string()]);
        // test ecx, ecx; js +1  -- sign jcc is not modelled
        assert_eq!(explore(&[0x85, 0xC9, 0x78, 0x01, 0xCC, 0x90], 0, &[]), vec!["cmp".to_string()]);
    }
}
