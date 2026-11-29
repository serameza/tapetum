//! x86-64 → IL. Every register is a 64-bit location (partial writes merge),
//! flags are kept as the operation that produced them, and a forward
//! stack-pointer analysis turns rsp/rbp-relative addresses into `StackAddr`.

use super::il::*;
use crate::analysis;
use crate::image::Image;
use iced_x86::{ConditionCode, FlowControl, Instruction, InstructionInfoFactory, Mnemonic, OpAccess, OpKind, Register};
use std::collections::{HashSet, BTreeMap, BTreeSet};

pub const RAX: u8 = 0;
pub const RCX: u8 = 1;
pub const RDX: u8 = 2;
pub const RSP: u8 = 4;
pub const RBP: u8 = 5;
pub const RSI: u8 = 6;
pub const RDI: u8 = 7;

pub const GPR_NAMES: [&str; 16] = ["rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"];

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Abi {
    Win64,
    SysV,
    /// x86-32: cdecl and stdcall pass everything on the stack (stdcall's
    /// callee pops it with `ret N`), thiscall `this` in ecx, fastcall the
    /// first two in ecx and edx; results in eax, edx:eax, or st(0).
    X86,
    /// x86-16 (real mode, DOS compilers): arguments pushed (cdecl; pascal's
    /// callee pops them with `ret N`) or passed in ax, dx, bx, cx (Watcom,
    /// `_fastcall`); results in ax or dx:ax. `far`: the function returns
    /// with `retf`, its return address is cs:ip (4 bytes).
    X16 { far: bool },
}

impl Abi {
    pub fn int_args(self) -> &'static [u8] {
        match self { Abi::Win64 => &[1, 2, 8, 9], Abi::SysV => &[7, 6, 2, 1, 8, 9], Abi::X86 => &[1, 2], Abi::X16 { .. } => &[0, 2, 3, 1] }
    }
    pub fn float_args(self) -> u8 { match self { Abi::Win64 => 4, Abi::SysV => 8, Abi::X86 | Abi::X16 { .. } => 0 } }
    /// Registers a call may change (besides the results rax/xmm0).
    pub fn clobbered_gprs(self) -> &'static [u8] {
        match self { Abi::Win64 => &[1, 2, 8, 9, 10, 11], Abi::SysV => &[1, 2, 6, 7, 8, 9, 10, 11], Abi::X86 => &[1, 2], Abi::X16 { .. } => &[1, 2, 3] }
    }
    pub fn clobbered_xmm(self) -> std::ops::Range<u8> { match self { Abi::Win64 => 1..6, Abi::SysV => 1..16, Abi::X86 => 0..8, Abi::X16 { .. } => 0..0 } }
    pub fn callee_saved(self, loc: Loc) -> bool {
        match (self, loc) {
            (Abi::Win64, Loc::Gpr(r)) => matches!(r, 3 | 5 | 6 | 7 | 12..=15),
            (Abi::Win64, Loc::Xmm(x)) => x >= 6,
            (Abi::SysV, Loc::Gpr(r)) => matches!(r, 3 | 5 | 12..=15),
            (Abi::X86, Loc::Gpr(r)) => matches!(r, 3 | 5 | 6 | 7),
            (Abi::X16 { .. }, Loc::Gpr(r)) => matches!(r, 5 | 6 | 7),
            _ => false,
        }
    }
    /// Offset of the first stack argument from rsp at the call.
    pub fn out_stack_base(self) -> i64 { match self { Abi::Win64 => 0x20, Abi::SysV | Abi::X86 | Abi::X16 { .. } => 0 } }
    /// Offset of the first stack parameter from rsp at entry.
    pub fn in_stack_base(self) -> i64 { match self { Abi::Win64 => 0x28, Abi::SysV => 8, Abi::X86 => 4, Abi::X16 { far } => if far { 4 } else { 2 } } }
    /// Win64 numbers integer and float arguments together (slot i is rcx or
    /// xmm0); System V numbers them separately.
    pub fn shared_slots(self) -> bool { self == Abi::Win64 }
    /// Bytes of a pointer, a general register and a stack slot.
    pub fn ptr(self) -> u8 { match self { Abi::X86 => 4, Abi::X16 { .. } => 2, _ => 8 } }
    /// Arguments are pushed (x86-32 and x86-16): the callee may pop them.
    pub fn stack_args(self) -> bool { matches!(self, Abi::X86 | Abi::X16 { .. }) }
    pub fn is16(self) -> bool { matches!(self, Abi::X16 { .. }) }
}

/// Stack offsets (from rsp at entry) known to be held by registers.
#[derive(Clone, Copy, PartialEq, Debug)]
pub struct Sp {
    pub r: [Option<i64>; 16],
    /// Constant in rax (for `mov eax, N; call __chkstk; sub rsp, rax`).
    pub rax_k: Option<i64>,
    /// Bytes pushed since the last call (x86: the arguments a callee that
    /// pops its own, stdcall, takes back), not counting the frame's setup.
    pub pushed: i64,
    /// General registers written since the entry: pushing one not written
    /// yet saves the caller's value, it is no argument.
    pub touched: u16,
    /// x86: the lowest stack slot the frame holds (registers saved, the
    /// exception record, the cookie): a call's arguments lie below it.
    pub floor: Option<i64>,
    /// The previous call of this straight line (x86: its pops may be
    /// corrected by the next one's).
    pub last_call: Option<u64>,
    /// x86-16: what holds the default data segment (DGROUP): bit n the
    /// segment register n (0 es, 1 cs, 2 ss, 3 ds), bit 8 + n the general
    /// register n. At the entry ds and ss do (the DOS memory models).
    pub dg: u16,
    /// x86-16: the stack words that hold DGROUP (bit k: offset -2(k+1)).
    pub dg_slots: u64,
}

/// x86-16: the bit of `r` in `Sp::dg`.
fn dg_bit(r: Register) -> Option<u32> {
    if r.is_segment_register() { return Some(r.number() as u32).filter(|&n| n < 8); }
    if r.is_gpr16() { return Some(8 + r.number() as u32).filter(|&n| n < 16); }
    None
}

/// x86-16: the bit of the stack word at `o` in `Sp::dg_slots`.
fn slot_bit(o: i64) -> Option<u32> { (-128..0).contains(&o).then_some(o).filter(|o| o % 2 == 0).map(|o| (-o / 2 - 1) as u32) }

/// What a call does to the stack pointer besides its return address (x86:
/// the bytes a stdcall callee pops, a stack probe's allocation). None:
/// unknown, the stack pointer is lost after the call.
pub type CallDelta<'a> = dyn Fn(&Instruction, &Sp, Option<&Instruction>) -> Option<i64> + 'a;

impl Sp {
    fn entry() -> Sp { let mut r = [None; 16]; r[RSP as usize] = Some(0); Sp { r, rax_k: None, pushed: 0, touched: 0, floor: None, last_call: None, dg: 0b1100, dg_slots: 0 } }
    /// At the entry of the function at `va` (a COM program's cs is its DGROUP too).
    pub(crate) fn entry_for(img: &Image, va: u64) -> Sp {
        let mut s = Sp::entry();
        if img.bitness() == 16 && img.dgroup().is_some_and(|g| g * 16 == img.cs_base(va)) { s.dg |= 1 << 1; }
        s
    }
    fn merge(&mut self, o: &Sp) -> bool {
        let mut changed = false;
        for i in 0..16 {
            if self.r[i].is_some() && self.r[i] != o.r[i] { self.r[i] = None; changed = true; }
        }
        if self.rax_k.is_some() && self.rax_k != o.rax_k { self.rax_k = None; changed = true; }
        if self.pushed != o.pushed && self.pushed != 0 { self.pushed = 0; changed = true; }
        if self.touched | o.touched != self.touched { self.touched |= o.touched; changed = true; }
        if self.floor.is_some() && self.floor != o.floor { self.floor = None; changed = true; }
        if self.last_call.is_some() && self.last_call != o.last_call { self.last_call = None; changed = true; }
        if self.dg & o.dg != self.dg { self.dg &= o.dg; changed = true; }
        if self.dg_slots & o.dg_slots != self.dg_slots { self.dg_slots &= o.dg_slots; changed = true; }
        changed
    }
}

/// A general register of the mode's full width (rax in 64-bit code, eax in 32-bit).
fn is_full(r: Register) -> bool { r.is_gpr() && r.size() as u8 == ptr_width() }

pub fn gpr_index(r: Register) -> Option<u8> {
    if !r.is_gpr() { return None; }
    let full = r.full_register();
    if !full.is_gpr64() { return None; }
    Some(full.number() as u8)
}

/// The memory operand's displacement, signed: iced zero-extends a 32-bit
/// address's (`[ebp-0Ch]` gives 0xfffffff4).
pub fn disp(ins: &Instruction) -> i64 {
    let d = ins.memory_displacement64();
    if ins.memory_base().is_gpr32() || ins.memory_index().is_gpr32() { d as u32 as i32 as i64 }
    else if ins.memory_base().is_gpr16() || ins.memory_index().is_gpr16() { d as u16 as i16 as i64 } else { d as i64 }
}

fn is_high8(r: Register) -> bool { matches!(r, Register::AH | Register::BH | Register::CH | Register::DH) }

pub(crate) fn written_gprs(info: &mut InstructionInfoFactory, ins: &Instruction) -> u32 {
    let mut m = 0u32;
    for u in info.info(ins).used_registers() {
        if matches!(u.access(), OpAccess::Write | OpAccess::CondWrite | OpAccess::ReadWrite | OpAccess::ReadCondWrite) {
            if let Some(i) = gpr_index(u.register()) { m |= 1 << i; }
        }
    }
    m
}

/// `written_gprs` plus the vector registers written (bit 16 + number).
pub(crate) fn written_regs(info: &mut InstructionInfoFactory, ins: &Instruction) -> u32 {
    let mut m = written_gprs(info, ins);
    for u in info.info(ins).used_registers() {
        let r = u.register();
        if (r.is_xmm() || r.is_ymm() || r.is_zmm()) && r.number() < 16
            && matches!(u.access(), OpAccess::Write | OpAccess::CondWrite | OpAccess::ReadWrite | OpAccess::ReadCondWrite) {
            m |= 1 << (16 + r.number());
        }
    }
    m
}

fn op_gpr64(ins: &Instruction, i: u32) -> Option<u8> {
    (ins.op_kind(i) == OpKind::Register && is_full(ins.op_register(i))).then(|| ins.op_register(i).full_register().number() as u8)
}

/// The function's blocks as the lifter walks them: a jump into the middle
/// of a block splits it, the entry block first, the rest in address order.
struct Prep {
    order: Vec<analysis::BasicBlock>,
    index: BTreeMap<u64, usize>,
    insns: Vec<Vec<Instruction>>,
    writes: Vec<Vec<u32>>,
    /// Successors inside the function (by index).
    succ: Vec<Vec<usize>>,
    /// Calls that leave a result in st0 (the x87 code after them reads more
    /// than it pushed).
    fp_calls: HashSet<u64>,
    /// The function reads or sets the x87 control word.
    uses_cw: bool,
}

fn prepare(img: &Image, func: &analysis::Func) -> Result<Prep, String> {
    if func.blocks.is_empty() { return Err("function has no blocks".into()); }
    // a jump into the middle of a block (a merged out-of-line part reached
    // past its start) splits that block there
    let mut owned: Vec<analysis::BasicBlock> = func.blocks.clone();
    let targets: BTreeSet<u64> = owned.iter().flat_map(|b| b.successors.iter().copied()).collect();
    for t in targets {
        if owned.iter().any(|b| b.start == t) { continue; }
        if let Some(i) = owned.iter().position(|b| b.start < t && t < b.end && b.instructions.contains(&t)) {
            let b = owned[i].clone();
            let k = b.instructions.iter().position(|&x| x == t).unwrap();
            let head = analysis::BasicBlock { start: b.start, end: t, instructions: b.instructions[..k].to_vec(), successors: vec![t], indirect: false };
            let tail = analysis::BasicBlock { start: t, end: b.end, instructions: b.instructions[k..].to_vec(), successors: b.successors.clone(), indirect: b.indirect };
            owned[i] = head;
            owned.push(tail);
        }
    }
    owned.sort_by_key(|b| (b.start != func.va, b.start));
    if owned[0].start != func.va { return Err("no block at the function entry".into()); }
    let index: BTreeMap<u64, usize> = owned.iter().enumerate().map(|(i, b)| (b.start, i)).collect();
    let mut insns: Vec<Vec<Instruction>> = Vec::new();
    for b in &owned {
        let mut v = Vec::new();
        for &ip in &b.instructions {
            let ins = decode(img, ip).ok_or_else(|| format!("undecodable instruction at {ip:#x}"))?;
            // an MSVC frame helper runs in place (see `frame_helper`)
            match (ins.mnemonic() == Mnemonic::Call && ins.op0_kind() == OpKind::NearBranch32).then(|| inline_helper(img, &ins, &v)).flatten() {
                Some(body) => v.extend(body),
                None => v.push(ins),
            }
        }
        insns.push(v);
    }
    let mut info = InstructionInfoFactory::new();
    let writes: Vec<Vec<u32>> = insns.iter().map(|v| v.iter().map(|i| written_gprs(&mut info, i)).collect()).collect();
    let succ: Vec<Vec<usize>> = owned.iter().map(|b| b.successors.iter().filter_map(|s| index.get(s).copied()).collect()).collect();
    let mut fp_calls = HashSet::new();
    for v in &insns {
        for (k, ins) in v.iter().enumerate() {
            if ins.mnemonic() != Mnemonic::Call { continue; }
            let mut d = 0i8;
            for nx in &v[k + 1..] {
                if nx.mnemonic() == Mnemonic::Call { break; }
                if !is_x87(nx) { continue; }
                let Some((need, pop, push)) = x87_effect(nx) else { break };
                if need > d { fp_calls.insert(ins.ip()); break; }
                d = d - pop + push;
            }
        }
    }
    let uses_cw = insns.iter().flatten().any(|i| matches!(i.mnemonic(), Mnemonic::Fldcw | Mnemonic::Fnstcw | Mnemonic::Fstcw));
    Ok(Prep { order: owned, index, insns, writes, succ, fp_calls, uses_cw })
}

/// The 32-bit MSVC helpers that build or tear down their caller's frame
/// (`__EH_prolog3`, `__EH_prolog3_catch`, `__SEH_prolog4`, `__EH_epilog3`):
/// they move the stack pointer by the size their caller pushed and set
/// ebp, which no calling convention describes. Ghidra summarizes them by
/// name (`callfixup` in x86win.cspec); without names they are recognized
/// here by their code (`?` bytes: the cookie's and handler's addresses).
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum FrameHelper { EhProlog3, SehProlog4, EhEpilog3 }

const EH_PROLOG3: &str = "50 64 ff 35 00 00 00 00 8d 44 24 0c 2b 64 24 0c 53 56 57 89 28 8b e8 a1 ? ? ? ? 33 c5 50";
const EH_PROLOG3_TAIL: &str = "ff 75 fc c7 45 fc ff ff ff ff 8d 45 f4 64 a3 00 00 00 00 c3";
const SEH_PROLOG4: &str = "68 ? ? ? ? 64 ff 35 00 00 00 00 8b 44 24 10 89 6c 24 10 8d 6c 24 10 2b e0 53 56 57 a1 ? ? ? ? 31 45 fc 33 c5 50 89 65 e8 ff 75 f8 8b 45 fc c7 45 fc fe ff ff ff 89 45 f8 8d 45 f0 64 a3 00 00 00 00 c3";
const EH_EPILOG3: &str = "8b 4d f4 64 89 0d 00 00 00 00 59 5f 5f 5e 5b 8b e5 5d 51 c3";

fn matches_at(img: &Image, va: u64, pat: &str) -> bool {
    let p: Vec<Option<u8>> = pat.split(' ').map(|t| u8::from_str_radix(t, 16).ok()).collect();
    img.va_bytes(va, p.len()).is_some_and(|b| b.iter().zip(&p).all(|(x, y)| y.is_none_or(|y| y == *x)))
}

pub fn frame_helper(img: &Image, va: u64) -> Option<FrameHelper> {
    if img.bitness() != 32 { return None; }
    let n = EH_PROLOG3.split(' ').count() as u64;
    // (`_catch` keeps esp at ebp-0x10 before the tail)
    if matches_at(img, va, EH_PROLOG3) && (matches_at(img, va + n, EH_PROLOG3_TAIL) || matches_at(img, va + n, &format!("89 65 f0 {EH_PROLOG3_TAIL}"))) {
        return Some(FrameHelper::EhProlog3);
    }
    if matches_at(img, va, SEH_PROLOG4) { return Some(FrameHelper::SehProlog4); }
    if matches_at(img, va, EH_EPILOG3) { return Some(FrameHelper::EhEpilog3); }
    None
}

/// The body of the frame helper `call` reaches, to run in place: the call
/// pushes its return address, the helper's `ret` becomes `add esp, 4`, and
/// its `sub esp` by the frame size its caller pushed (`push N` before the
/// call: the last push for `__EH_prolog3`, the one before for
/// `__SEH_prolog4`) subtracts that constant.
fn inline_helper(img: &Image, call: &Instruction, before: &[Instruction]) -> Option<Vec<Instruction>> {
    use iced_x86::{Code, MemoryOperand};
    let kind = frame_helper(img, call.near_branch_target())?;
    let size = |k: usize| before.iter().rev().filter(|i| i.mnemonic() == Mnemonic::Push).nth(k)
        .filter(|i| matches!(i.op0_kind(), OpKind::Immediate8to32 | OpKind::Immediate32)).map(|i| i.immediate(0) as u32);
    let n = match kind { FrameHelper::EhProlog3 => Some(size(0)?), FrameHelper::SehProlog4 => Some(size(1)?), FrameHelper::EhEpilog3 => None };
    let mut out = Vec::new();
    let mut ret_addr = Instruction::with1(Code::Pushd_imm32, call.next_ip() as u32).ok()?;
    ret_addr.set_ip(call.ip());
    out.push(ret_addr);
    let mut va = call.near_branch_target();
    for _ in 0..40 {
        let mut ins = decode(img, va)?;
        va = ins.next_ip();
        if ins.mnemonic() == Mnemonic::Ret {
            let mut add = Instruction::with2(Code::Lea_r32_m, Register::ESP, MemoryOperand::with_base_displ(Register::ESP, 4)).ok()?;
            add.set_ip(ins.ip());
            out.push(add);
            return Some(out);
        }
        // the frame size: `sub esp, [esp+0Ch]` / `sub esp, eax`
        if ins.mnemonic() == Mnemonic::Sub && ins.op0_kind() == OpKind::Register && ins.op0_register() == Register::ESP && ins.op1_kind() != OpKind::Immediate8to32 {
            let ip = ins.ip();
            ins = Instruction::with2(Code::Sub_rm32_imm32, Register::ESP, n?).ok()?;
            ins.set_ip(ip);
        }
        out.push(ins);
    }
    None
}

/// An x87 instruction (or `wait`).
pub(crate) fn is_x87(ins: &Instruction) -> bool {
    let n = format!("{:?}", ins.mnemonic());
    (n.starts_with('F') && !n.starts_with("Fxsave") && !n.starts_with("Fxrstor") && n != "Femms") || ins.mnemonic() == Mnemonic::Wait
}

/// What an x87 instruction does to the register stack: (values it needs,
/// pops, pushes). None: not modelled (80-bit operands, transcendentals…).
pub(crate) fn x87_effect(ins: &Instruction) -> Option<(i8, i8, i8)> {
    use Mnemonic as M;
    let mem = (0..ins.op_count()).any(|k| ins.op_kind(k) == OpKind::Memory);
    if mem && mem_w(ins) > 8 && !matches!(ins.mnemonic(), M::Fnstcw | M::Fstcw | M::Fldcw | M::Fnstsw | M::Fstsw) { return None; }
    let top = (0..ins.op_count()).filter(|&k| ins.op_kind(k) == OpKind::Register && ins.op_register(k).is_st())
        .map(|k| ins.op_register(k).number() as i8 + 1).max();
    // explicit st(i) operands say what is read; without, st1 is implied
    let need = |least: i8| top.unwrap_or(least);
    Some(match ins.mnemonic() {
        M::Fld => if mem { (0, 0, 1) } else { (need(1), 0, 1) },
        M::Fild | M::Fld1 | M::Fldz => (0, 0, 1),
        M::Fst => (need(1), 0, 0),
        M::Fstp => (need(1), 1, 0),
        M::Fist => (1, 0, 0),
        M::Fistp | M::Fisttp => (1, 1, 0),
        M::Fchs | M::Fabs | M::Fsqrt | M::Frndint | M::Ftst => (1, 0, 0),
        M::Fxch => (need(2), 0, 0),
        M::Fadd | M::Fsub | M::Fsubr | M::Fmul | M::Fdiv | M::Fdivr => if mem { (1, 0, 0) } else { (need(2), 0, 0) },
        M::Faddp | M::Fsubp | M::Fsubrp | M::Fmulp | M::Fdivp | M::Fdivrp => (need(2), 1, 0),
        M::Fiadd | M::Fisub | M::Fisubr | M::Fimul | M::Fidiv | M::Fidivr | M::Ficom => (1, 0, 0),
        M::Ficomp => (1, 1, 0),
        M::Fcom | M::Fucom => if mem { (1, 0, 0) } else { (need(2), 0, 0) },
        M::Fcomp | M::Fucomp => if mem { (1, 1, 0) } else { (need(2), 1, 0) },
        M::Fcompp | M::Fucompp => (2, 2, 0),
        M::Fcomi | M::Fucomi => (need(2), 0, 0),
        M::Fcomip | M::Fucomip => (need(2), 1, 0),
        M::Fnstsw | M::Fstsw | M::Fnstcw | M::Fstcw | M::Fldcw | M::Wait | M::Fnclex => (0, 0, 0),
        _ => return None,
    })
}

/// The x87 depth after `ins` (`fp_call`: a call that leaves a value in st0).
pub(crate) fn fpu_step(d: Option<i8>, ins: &Instruction, fp_call: bool) -> Option<i8> {
    if ins.mnemonic() == Mnemonic::Call { return Some(fp_call as i8); }
    if !is_x87(ins) { return d; }
    let (need, pop, push) = x87_effect(ins)?;
    let d = d?;
    let n = d - pop + push;
    (need <= d && (0..=8).contains(&n)).then_some(n)
}

/// Forward stack-pointer analysis: the state at each block's entry, and
/// the conflicts met (two paths reaching a block with different stack
/// pointers, a `ret` with the stack pointer away from its entry level).
fn sp_fixpoint(order: &[analysis::BasicBlock], insns: &[Vec<Instruction>], writes: &[Vec<u32>], succ: &[Vec<usize>], abi: Abi, delta: &CallDelta, entry: Sp, inv: &dyn Fn(u64) -> bool) -> (Vec<Option<Sp>>, usize) {
    let mut sp_in: Vec<Option<Sp>> = vec![None; order.len()];
    sp_in[0] = Some(entry);
    let mut work = vec![0usize];
    let mut lost: BTreeSet<usize> = BTreeSet::new();
    let mut bad_ret: BTreeSet<usize> = BTreeSet::new();
    // (x86-16: blocks whose stack pointer a join raised once, see below)
    let mut raised_at: BTreeSet<usize> = BTreeSet::new();
    while let Some(b) = work.pop() {
        let mut s = sp_in[b].unwrap();
        for (k, ins) in insns[b].iter().enumerate() {
            if ins.mnemonic() == Mnemonic::Ret {
                if s.r[4].is_some_and(|o| o != 0) { bad_ret.insert(b); } else { bad_ret.remove(&b); }
            }
            sp_step(&mut s, ins, writes[b][k], abi, insns[b].get(k + 1), delta, inv);
        }
        for &t in &succ[b] {
            match &mut sp_in[t] {
                None => { sp_in[t] = Some(s); work.push(t); }
                Some(old) => {
                    let had = old.r[4];
                    // x86-16 (Microsoft C): a call's arguments left on the
                    // stack on one path, `leave` (`mov sp, bp`) cleans up
                    // later. With bp the same, the higher stack pointer holds
                    // on: the bytes below it are dead arguments.
                    let mut s = s;
                    let mut raised = false;
                    if abi.is16() {
                        if let (Some(a), Some(b)) = (old.r[4], s.r[4]) {
                            // (once per block: a loop that pops what the join
                            // dropped would raise it without end)
                            if a != b && old.r[5].is_some() && old.r[5] == s.r[5] && (a > b || raised_at.insert(t)) {
                                let hi = a.max(b);
                                raised = a != hi;
                                old.r[4] = Some(hi);
                                s.r[4] = Some(hi);
                            }
                        }
                    }
                    if old.merge(&s) || raised { work.push(t); }
                    if had.is_some() && old.r[4].is_none() {
                        lost.insert(t);
                        // REA_DEC_SP: where the stack pointer is lost
                        if std::env::var_os("REA_DEC_SP").is_some() {
                            eprintln!("esp lost in {:#x} at {:#x}: {had:?} from one path, {:?} from {:#x}", order[0].start, order[t].start, s.r[4], order[b].start);
                        }
                    }
                }
            }
        }
    }
    (sp_in, lost.len() + bad_ret.len())
}

/// x86: how many places the stack-pointer analysis of `func` fails with
/// these stack adjustments (see `sp_fixpoint`); None when it cannot run.
pub fn sp_conflicts(img: &Image, func: &analysis::Func, abi: Abi, delta: &CallDelta, inv: &dyn Fn(u64) -> bool) -> Option<usize> {
    let p = prepare(img, func).ok()?;
    Some(sp_fixpoint(&p.order, &p.insns, &p.writes, &p.succ, abi, delta, Sp::entry_for(img, func.va), inv).1)
}

/// Track the stack offsets registers hold across `ins` (`next` follows it in
/// the block; `delta`: a call's effect on the stack pointer).
pub fn sp_step(s: &mut Sp, ins: &Instruction, writes: u32, abi: Abi, next: Option<&Instruction>, delta: &CallDelta, inv: &dyn Fn(u64) -> bool) {
    let m = ins.mnemonic();
    let p = abi.ptr() as i64;
    match m {
        Mnemonic::Push | Mnemonic::Pushfq | Mnemonic::Pushfd | Mnemonic::Pushf => {
            // x86-16 `push cs; call near`: the pushed cs is the far half of a
            // far call the decompiler skips (an invisible helper, which
            // returns with `retf`): not a stack word of its own
            if abi.is16() && ins.op0_kind() == OpKind::Register && ins.op0_register() == Register::CS
                && next.is_some_and(|n| matches!(n.mnemonic(), Mnemonic::Call) && !crate::realmode::is_far(n)
                    && matches!(n.op0_kind(), OpKind::NearBranch32 | OpKind::NearBranch64)
                    && inv(n.near_branch_target())) {
                return;
            }
            s.r[4] = s.r[4].map(|v| v - p);
            // (x86-16: a push of DGROUP, popped into a segment register later)
            if let Some(k) = s.r[4].and_then(slot_bit) {
                let held = ins.op0_kind() == OpKind::Register && dg_bit(ins.op0_register()).is_some_and(|b| s.dg & (1 << b) != 0);
                if held { s.dg_slots |= 1 << k } else { s.dg_slots &= !(1 << k) }
            }
            // the prologue saving a callee-saved register
            let save = op_gpr64(ins, 0).is_some_and(|r| s.touched & (1 << r) == 0 && abi.callee_saved(Loc::Gpr(r)));
            if !save { s.pushed += p; } else if let Some(o) = s.r[4] { s.floor = Some(s.floor.map_or(o, |f| f.min(o))); }
            return;
        }
        Mnemonic::Pop | Mnemonic::Popfq | Mnemonic::Popfd | Mnemonic::Popf => {
            let d = op_gpr64(ins, 0);
            if ins.op0_kind() == OpKind::Register {
                if let Some(b) = dg_bit(ins.op0_register()) {
                    let held = s.r[4].and_then(slot_bit).is_some_and(|k| s.dg_slots & (1 << k) != 0);
                    if held { s.dg |= 1 << b } else { s.dg &= !(1 << b) }
                }
            }
            if s.floor.is_some() && s.floor == s.r[4] { s.floor = s.r[4].map(|v| v + p); }
            s.r[4] = s.r[4].map(|v| v + p);
            s.pushed = (s.pushed - p).max(0);
            if let Some(d) = d { s.r[d as usize] = None; s.touched |= 1 << d; }
            return;
        }
        Mnemonic::Leave => {
            s.r[4] = s.r[5].map(|v| v + p);
            s.r[5] = None;
            s.touched |= 1 << 5;
            s.pushed = 0;
            s.floor = s.floor.zip(s.r[4]).map(|(f, o)| f.max(o));
            return;
        }
        // `enter N, 0`: push bp; mov bp, sp; sub sp, N
        Mnemonic::Enter => {
            if ins.immediate(1) != 0 { s.r[4] = None; return; }
            if s.touched & (1 << RBP) == 0 { if let Some(o) = s.r[4] { s.floor = Some(s.floor.map_or(o - p, |f| f.min(o - p))); } }
            s.r[4] = s.r[4].map(|v| v - p);
            s.r[5] = s.r[4];
            s.r[4] = s.r[4].map(|v| v - ins.immediate(0) as i64);
            s.touched |= 1 << RBP;
            s.dg &= !(1 << (8 + RBP));
            return;
        }
        Mnemonic::Call => {
            // (x86-16: es and the scratch registers may change)
            s.dg &= !(1 | 0x0f00);
            let d = delta(ins, s, next);
            for &r in abi.clobbered_gprs() { s.r[r as usize] = None; }
            s.r[0] = None;
            s.r[4] = s.r[4].zip(d).map(|(v, d)| v + d);
            s.pushed = 0;
            s.last_call = Some(ins.ip());
            return;
        }
        _ => {}
    }
    let imm = |i: u32| -> Option<i64> {
        match ins.op_kind(i) {
            OpKind::Immediate8 | OpKind::Immediate32 | OpKind::Immediate8to64 | OpKind::Immediate32to64 | OpKind::Immediate8to32 | OpKind::Immediate8to16 => Some(ins.immediate(i) as i64),
            OpKind::Immediate16 => Some(ins.immediate(i) as u16 as i16 as i64),
            _ => None,
        }
    };
    // x86-16: DGROUP copied, loaded or replaced (before the general registers' bits go)
    let mut dg_new: Option<(u32, bool)> = None;
    if ins.op_count() > 0 && ins.op0_kind() == OpKind::Register {
        if let Some(d) = dg_bit(ins.op0_register()) {
            let held = match (m, ins.op_count() > 1, ins.op_kind(1)) {
                (Mnemonic::Mov, true, OpKind::Register) => dg_bit(ins.op1_register()).is_some_and(|b| s.dg & (1 << b) != 0),
                (Mnemonic::Mov, true, OpKind::Immediate16) => dgroup16().is_some_and(|g| g == ins.immediate(1)),
                _ => false,
            };
            dg_new = Some((d, held));
        }
    }
    let seg_load = match m { Mnemonic::Les => Some(0), Mnemonic::Lss => Some(2), Mnemonic::Lds => Some(3), _ => None };
    if let Some(n) = seg_load { s.dg &= !(1 << n); }
    // a store into a stack word: DGROUP when a register holding it is stored
    if ins.op_count() > 0 && ins.op0_kind() == OpKind::Memory && is_full(ins.memory_base()) && ins.memory_index() == Register::None {
        if let Some(k) = s.r[ins.memory_base().number()].and_then(|o| slot_bit(o + disp(ins))) {
            let held = ins.op_count() > 1 && ins.op_kind(1) == OpKind::Register && dg_bit(ins.op1_register()).is_some_and(|b| s.dg & (1 << b) != 0);
            if held { s.dg_slots |= 1 << k } else { s.dg_slots &= !(1 << k) }
        }
    }
    let new: Option<(u8, Option<i64>)> = match m {
        Mnemonic::Mov => match (op_gpr64(ins, 0), op_gpr64(ins, 1)) {
            (Some(d), Some(r)) => Some((d, s.r[r as usize])),
            _ => None,
        },
        Mnemonic::Lea => match op_gpr64(ins, 0) {
            Some(d) if ins.memory_index() == Register::None && is_full(ins.memory_base()) =>
                Some((d, s.r[ins.memory_base().number()].map(|v| v.wrapping_add(disp(ins))))),
            _ => None,
        },
        Mnemonic::Add | Mnemonic::Sub => match op_gpr64(ins, 0) {
            Some(d) => {
                let delta = imm(1).or_else(|| (op_gpr64(ins, 1) == Some(0)).then_some(s.rax_k).flatten());
                let sign = if m == Mnemonic::Add { 1 } else { -1 };
                Some((d, s.r[d as usize].zip(delta).map(|(v, k)| v.wrapping_add(sign * k))))
            }
            None => None,
        },
        _ => None,
    };
    if m == Mnemonic::Mov && ins.op_kind(0) == OpKind::Register && gpr_index(ins.op_register(0)) == Some(0) {
        s.rax_k = imm(1);
    } else if writes & 1 != 0 {
        s.rax_k = None;
    }
    let (esp0, pushed0) = (s.r[4], s.pushed);
    for i in 0..16 { if writes & (1 << i) != 0 { s.r[i] = None; } }
    s.dg &= !(((writes & 0xff) as u16) << 8);
    if let Some((d, held)) = dg_new { if held { s.dg |= 1 << d } else { s.dg &= !(1 << d) } }
    if let Some((d, v)) = new { s.r[d as usize] = v; }
    s.touched |= writes as u16;
    // the frame's setup is not an argument: `mov ebp, esp`, the stack
    // pointer set or adjusted (`add esp, N` takes back N pushed bytes), the
    // exception record linked at fs:[0]
    if writes & (1 << RSP) != 0 || (m == Mnemonic::Mov && op_gpr64(ins, 0) == Some(5) && op_gpr64(ins, 1) == Some(RSP)) {
        s.pushed = match (m, imm(1)) { (Mnemonic::Add, Some(k)) if op_gpr64(ins, 0) == Some(RSP) => (s.pushed - k).max(0), _ => 0 };
    }
    if m == Mnemonic::Mov && ins.op0_kind() == OpKind::Memory && ins.memory_segment() == Register::FS { s.pushed = 0; }
    // the bytes pushed that the frame's setup took back are the frame's
    if s.pushed < pushed0 && !(m == Mnemonic::Add && op_gpr64(ins, 0) == Some(RSP)) {
        if let Some(o) = esp0 { s.floor = Some(s.floor.map_or(o, |f| f.min(o))); }
    }
    // the stack pointer moved above frame slots (an epilogue) releases them
    if let (Some(f), Some(o)) = (s.floor, s.r[4]) { if o > f { s.floor = Some(o); } }
}

fn mem_w(ins: &Instruction) -> u8 {
    use iced_x86::MemorySize as M;
    match ins.memory_size() {
        M::UInt8 | M::Int8 => 1,
        M::UInt16 | M::Int16 => 2,
        M::UInt32 | M::Int32 | M::Float32 => 4,
        M::UInt64 | M::Int64 | M::Float64 => 8,
        s => s.size().clamp(1, 64) as u8,
    }
}

fn x86cc(cc: ConditionCode) -> X86Cc {
    use ConditionCode as C;
    match cc {
        C::o => X86Cc::O, C::no => X86Cc::No, C::b => X86Cc::B, C::ae => X86Cc::Ae, C::e => X86Cc::E, C::ne => X86Cc::Ne,
        C::be => X86Cc::Be, C::a => X86Cc::A, C::s => X86Cc::S, C::ns => X86Cc::Ns, C::p => X86Cc::P, C::np => X86Cc::Np,
        C::l => X86Cc::L, C::ge => X86Cc::Ge, C::le => X86Cc::Le, _ => X86Cc::G,
    }
}

pub struct Lifter<'a> {
    img: &'a Image,
    pub abi: Abi,
    pub f: Func,
    cur: Vec<Stmt>,
    sp: Sp,
    /// Stack offsets written by some store (outgoing argument detection).
    stored: BTreeSet<i64>,
    info: InstructionInfoFactory,
    fmt: iced_x86::FastFormatter,
    invisible: &'a dyn Fn(u64) -> bool,
    /// Stack parameters of a known callee (tail calls pass the caller's own).
    stack_params: &'a dyn Fn(u64) -> usize,
    /// Registers a callee may write (gcc's IPA register allocation lets
    /// callers keep values in volatile registers a local callee never uses).
    clobbers: &'a dyn Fn(u64) -> u32,
    /// A function starts there (a jump elsewhere is not a tail call).
    is_entry: &'a dyn Fn(u64) -> bool,
    prev: Option<Instruction>,
    next: Option<Instruction>,
    /// Argument registers written since the block start or the last call.
    written: u32,
    /// x86-16: ah when the block's code set it to a constant (the DOS service
    /// of an `int 21h`, see `realmode::ah_after`).
    ah: Option<u8>,
    /// x87 register stack depth (None: unknown here).
    fpu: Option<i8>,
    fp_calls: HashSet<u64>,
    uses_cw: bool,
}

pub(crate) fn decode(img: &Image, va: u64) -> Option<Instruction> {
    let bytes = img.va_bytes(va, 15).or_else(|| {
        (1..15).rev().find_map(|n| img.va_bytes(va, n))
    })?;
    let ins = img.decode_x86(bytes, va);
    (ins.code() != iced_x86::Code::INVALID).then_some(ins)
}

/// Lift one function from its analysed blocks.
pub fn lift<'a>(img: &'a Image, func: &analysis::Func, switches: &[crate::jumptable::JumpTable], abi: Abi, invisible: &'a dyn Fn(u64) -> bool, stack_params: &'a dyn Fn(u64) -> usize, clobbers: &'a dyn Fn(u64) -> u32, is_entry: &'a dyn Fn(u64) -> bool, delta: &'a CallDelta<'a>) -> Result<Func, String> {
    let Prep { order, index, insns, writes, succ, fp_calls, uses_cw } = prepare(img, func)?;
    let info = InstructionInfoFactory::new();
    let (sp_in, _) = sp_fixpoint(&order, &insns, &writes, &succ, abi, delta, Sp::entry_for(img, func.va), invisible);
    // x87 register stack depth: empty at the entry (ABI)
    let mut fpu_in: Vec<Option<Option<i8>>> = vec![None; order.len()];
    fpu_in[0] = Some(Some(0));
    let mut work = vec![0usize];
    while let Some(b) = work.pop() {
        let mut d = fpu_in[b].flatten();
        for ins in &insns[b] { d = fpu_step(d, ins, fp_calls.contains(&ins.ip())); }
        for &t in &succ[b] {
            match fpu_in[t] {
                None => { fpu_in[t] = Some(d); work.push(t); }
                Some(old) if old.is_some() && old != d => { fpu_in[t] = Some(None); work.push(t); }
                _ => {}
            }
        }
    }

    let mut l = Lifter {
        img, abi,
        f: Func { entry_va: func.va, blocks: Vec::new(), vars: Vec::new(), loc_vars: Default::default(), next_tmp: 0,
            stack_unknown: false, locals_top: 0, warnings: Vec::new(), n_instructions: 0, n_opaque: 0, addr_consts: Default::default(), str_consts: Default::default(), num_consts: Default::default() },
        cur: Vec::new(), sp: Sp::entry(), stored: BTreeSet::new(), info, fmt: iced_x86::FastFormatter::new(), invisible, stack_params, clobbers, is_entry, prev: None, next: None, written: 0, ah: None,
        fpu: Some(0), fp_calls, uses_cw,
    };
    // stack stores, for outgoing stack argument candidates
    for (b, v) in insns.iter().enumerate() {
        let Some(mut s) = sp_in[b] else { continue };
        for (k, ins) in v.iter().enumerate() {
            if ins.mnemonic() == Mnemonic::Push { if let Some(o) = s.r[4] { l.stored.insert(o - abi.ptr() as i64); } }
            if ins.op_count() > 0 && ins.op0_kind() == OpKind::Memory && is_full(ins.memory_base()) && ins.memory_index() == Register::None {
                if let Some(o) = s.r[ins.memory_base().number()] { l.stored.insert(o + disp(ins)); }
            }
            sp_step(&mut s, ins, writes[b][k], abi, v.get(k + 1), delta, invisible);
        }
    }
    // locals end where the prologue's pushes end (x86-16: the registers it
    // saves, not yet written, and `mov bp, sp`, up to `sub sp` or `enter`:
    // arguments pushed for a first call are none)
    let mut top = 0i64;
    if let Some(s0) = sp_in[0] {
        let mut s = s0;
        for (k, ins) in insns[0].iter().enumerate() {
            if abi.is16() {
                let save = ins.mnemonic() == Mnemonic::Push && op_gpr64(ins, 0).is_some_and(|r| s.touched & (1 << r) == 0 && abi.callee_saved(Loc::Gpr(r)));
                let frame = ins.mnemonic() == Mnemonic::Mov && op_gpr64(ins, 0) == Some(RBP) && op_gpr64(ins, 1) == Some(RSP);
                if ins.mnemonic() == Mnemonic::Enter { top = s.r[4].map_or(top, |o| o - abi.ptr() as i64); break; }
                if !save && !frame { break; }
                sp_step(&mut s, ins, writes[0][k], abi, insns[0].get(k + 1), delta, invisible);
                if save { top = s.r[4].unwrap_or(top); }
                continue;
            }
            if ins.mnemonic() == Mnemonic::Push { sp_step(&mut s, ins, writes[0][k], abi, insns[0].get(k + 1), delta, invisible); top = s.r[4].unwrap_or(top); continue; }
            if ins.mnemonic() == Mnemonic::Sub && op_gpr64(ins, 0) == Some(RSP) { break; }
            sp_step(&mut s, ins, writes[0][k], abi, insns[0].get(k + 1), delta, invisible);
        }
    }
    l.f.locals_top = top;

    // blocks for edges that leave the function (tail calls) are appended
    let mut external: BTreeMap<u64, usize> = BTreeMap::new();
    let n = order.len();
    for b in 0..n {
        l.f.blocks.push(Block { addr: order[b].start, stmts: vec![], term: Term::Stop, preds: vec![] });
    }
    // argument registers written at each block's end (since its last call)
    let mut exit_w: Vec<(u32, bool)> = vec![(0, false); n];
    for b in 0..n {
        let Some(s) = sp_in[b] else { continue };
        l.sp = s;
        l.fpu = fpu_in[b].flatten();
        l.cur.clear();
        l.prev = None;
        l.written = 0;
        l.ah = None;
        let v = &insns[b];
        let sw = v.last().and_then(|last| switches.iter().find(|s| s.switch_va == last.ip()));
        // the index of the jump table itself: the last indexed load (a sparse
        // switch first reads a byte table, the class then indexes the targets)
        let switch_load = sw.and_then(|_| v.iter().rposition(|i| i.op_count() >= 2 && i.op_kind(1) == OpKind::Memory && i.memory_index() != Register::None));
        let mut switch_idx: Option<VarId> = None;
        for (k, ins) in v.iter().enumerate() {
            l.f.n_instructions += 1;
            if Some(k) == switch_load {
                let r = gpr_index(ins.memory_index()).unwrap_or(0);
                let t = l.f.tmp(abi.ptr());
                let val = l.read_gpr(r, abi.ptr(), false);
                l.cur.push(Stmt::Assign(t, val));
                switch_idx = Some(t);
            }
            let last = k + 1 == v.len();
            if last && matches!(ins.flow_control(), FlowControl::ConditionalBranch | FlowControl::UnconditionalBranch | FlowControl::IndirectBranch | FlowControl::Return) {
                // 32-bit code indexes the table in the jump itself:
                // `jmp [eax*4 + table]`
                if sw.is_some() && switch_idx.is_none() && ins.op0_kind() == OpKind::Memory && ins.memory_index() != Register::None {
                    let r = gpr_index(ins.memory_index()).unwrap_or(0);
                    let t = l.f.tmp(abi.ptr());
                    let val = l.read_gpr(r, abi.ptr(), false);
                    l.cur.push(Stmt::Assign(t, val));
                    switch_idx = Some(t);
                }
                // 16-bit code: `jmp word [cs:bx + table]`, bx twice the case
                if sw.is_some() && switch_idx.is_none() && abi.is16() && ins.op0_kind() == OpKind::Memory && ins.memory_index() == Register::None && ins.memory_base().is_gpr16() {
                    let r = gpr_index(ins.memory_base()).unwrap_or(0);
                    let t = l.f.tmp(2);
                    let val = l.read_gpr(r, 2, false);
                    l.cur.push(Stmt::Assign(t, Expr::bin(BinOp::Shr, val, Expr::c(1, 1), 2)));
                    switch_idx = Some(t);
                }
                break;
            }
            l.next = v.get(k + 1).copied();
            if b == 0 && k == 0 && l.uses_cw {
                // the control word at the entry: Windows' default (53-bit
                // precision, round to nearest)
                let cw = l.var(Loc::Fpu(FPU_CW));
                l.cur.push(Stmt::Assign(cw, Expr::c(0x27f, 2)));
            }
            l.insn(ins);
            if abi.is16() { l.ah = crate::realmode::ah_after(l.ah, ins, &mut l.info); }
            l.fpu = fpu_step(l.fpu, ins, l.fp_calls.contains(&ins.ip()));
            l.prev = Some(*ins);
            sp_step(&mut l.sp, ins, writes[b][k], abi, v.get(k + 1), delta, invisible);
        }
        let last = v.last().unwrap();
        let mut block_of = |l: &mut Lifter, va: u64| -> usize {
            if let Some(&i) = index.get(&va) { return i; }
            *external.entry(va).or_insert_with(|| {
                let id = l.f.blocks.len();
                l.f.blocks.push(Block { addr: va, stmts: vec![], term: Term::Stop, preds: vec![] });
                id
            })
        };
        let term = match last.flow_control() {
            FlowControl::ConditionalBranch => {
                // loop / loope / loopne decrement the counter and test it;
                // jrcxz tests it: none reads the flags alone
                let c = match last.mnemonic() {
                    Mnemonic::Loop | Mnemonic::Loope | Mnemonic::Loopne | Mnemonic::Jrcxz | Mnemonic::Jecxz | Mnemonic::Jcxz => {
                        let code = format!("{:?}", last.code());
                        let w: u8 = if code.contains("RCX") || last.mnemonic() == Mnemonic::Jrcxz { 8 } else if code.contains("ECX") || last.mnemonic() == Mnemonic::Jecxz { 4 } else { 2 };
                        let reg = match w { 8 => Register::RCX, 4 => Register::ECX, _ => Register::CX };
                        let cnt = l.read_gpr(1, w, false);
                        if matches!(last.mnemonic(), Mnemonic::Jrcxz | Mnemonic::Jecxz | Mnemonic::Jcxz) {
                            Expr::cmp(Cc::Eq, cnt, Expr::c(0, w), w)
                        } else {
                            let t = l.tmp(Expr::bin(BinOp::Sub, cnt, Expr::c(1, w), w), w);
                            l.write_gpr(reg, t.clone());
                            let nz = Expr::cmp(Cc::Ne, t, Expr::c(0, w), w);
                            match last.mnemonic() {
                                Mnemonic::Loope => Expr::LAnd(bx(nz), bx(l.cond(ConditionCode::e))),
                                Mnemonic::Loopne => Expr::LAnd(bx(nz), bx(l.cond(ConditionCode::ne))),
                                _ => nz,
                            }
                        }
                    }
                    _ => l.cond(last.condition_code()),
                };
                let t = block_of(&mut l, last.near_branch_target());
                let f = block_of(&mut l, last.next_ip());
                if t == f { Term::Jump(t) } else { Term::Branch(c, t, f) }
            }
            FlowControl::UnconditionalBranch if last.is_jmp_short_or_near() => Term::Jump(block_of(&mut l, last.near_branch_target())),
            FlowControl::IndirectBranch => {
                if let Some(sw) = sw {
                    let idx = switch_idx.map(Expr::Var).unwrap_or(Expr::Undef(abi.ptr()));
                    let mut cases: Vec<(Vec<u64>, usize)> = Vec::new();
                    for (i, &t) in sw.entries.iter().enumerate() {
                        let tb = block_of(&mut l, t);
                        match cases.iter_mut().find(|c| c.1 == tb) {
                            Some(c) => c.0.push(i as u64),
                            None => cases.push((vec![i as u64], tb)),
                        }
                    }
                    Term::Switch(idx, cases, None)
                } else {
                    // jmp [import] or jmp reg: an indirect tail call
                    // (x86-16 `jmp far [m]`: a far pointer)
                    let target = l.read_op(last, 0, if last.code() == iced_x86::Code::Jmp_m1616 { 4 } else { abi.ptr() });
                    let callee = (last.op0_kind() == OpKind::Memory && last.is_ip_rel_memory_operand()).then(|| last.ip_rel_memory_address())
                        .or_else(|| (last.op0_kind() == OpKind::Memory && last.memory_base() == Register::None && last.memory_index() == Register::None && abi.ptr() == 4).then(|| last.memory_displacement64() & mask(4)));
                    if callee.is_some() || !matches!(target, Expr::Undef(_)) {
                        l.call(last, target, callee, true);
                        l.ret_term()
                    } else { Term::IndirectJump(target) }
                }
            }
            FlowControl::Return => l.ret_term(),
            FlowControl::Interrupt | FlowControl::Exception if !crate::realmode::int_returns(last) => Term::Stop,
            _ if succ[b].is_empty() && order[b].successors.is_empty() => Term::Stop,
            _ => match order[b].successors.first() {
                Some(&s) => Term::Jump(block_of(&mut l, s)),
                None => Term::Stop,
            },
        };
        let called = l.cur.iter().any(|s| matches!(s, Stmt::Call(c) if !matches!(c.target, Expr::Intrin(..))));
        exit_w[b] = (l.written, called);
        l.f.blocks[b].stmts = std::mem::take(&mut l.cur);
        l.f.blocks[b].term = term;
    }
    // external targets become tail calls; a jump into the middle of other
    // code (a landing pad resuming its function) stays a jump
    for (&va, &id) in &external {
        if !(l.is_entry)(va) {
            l.f.blocks[id].term = Term::IndirectJump(Expr::c(va, abi.ptr()));
            continue;
        }
        l.cur.clear();
        l.sp = Sp::entry();
        l.sp.r[4] = None;
        let mut fake = Instruction::default();
        fake.set_ip(va);
        let t = Expr::c(va, abi.ptr());
        l.call(&fake, t, Some(va), true);
        l.f.blocks[id].stmts = std::mem::take(&mut l.cur);
        l.f.blocks[id].term = l.ret_term();
    }
    // drop blocks the stack analysis never reached
    for b in 0..n { if sp_in[b].is_none() { l.f.blocks[b].term = Term::Stop; } }
    l.f.recompute_preds();
    // registers written on every path since the last call reach the first
    // call of a block too (a call block entered from two places sets its
    // argument in each predecessor)
    {
        let mut out: Vec<u32> = vec![u32::MAX; n];
        let mut entry: Vec<u32> = vec![0; n];
        for _ in 0..64 {
            let mut changed = false;
            for b in 0..n {
                let preds: Vec<usize> = l.f.blocks[b].preds.iter().copied().filter(|&p| p < n).collect();
                let e = if b == 0 || preds.is_empty() { 0 } else { preds.iter().fold(u32::MAX, |m, &p| m & out[p]) };
                let o = if exit_w[b].1 { exit_w[b].0 } else { e | exit_w[b].0 };
                if e != entry[b] || o != out[b] { entry[b] = e; out[b] = o; changed = true; }
            }
            if !changed { break; }
        }
        for b in 0..n {
            if entry[b] == 0 || entry[b] == u32::MAX { continue; }
            if let Some(Stmt::Call(c)) = l.f.blocks[b].stmts.iter_mut().find(|s| matches!(s, Stmt::Call(c) if !matches!(c.target, Expr::Intrin(..)))) {
                // (bits 16 and up: written before the block, not in it)
                if c.written != u32::MAX { c.written |= (entry[b] & 0xffff) << 16; }
            }
        }
    }
    // a loop back to the first instruction: the entry block must have no
    // predecessor (its values are the parameters), so the code moves to a
    // new block the entry jumps to
    if !l.f.blocks[0].preds.is_empty() {
        let id = l.f.blocks.len();
        let addr = l.f.blocks[0].addr;
        let moved = Block { addr, stmts: std::mem::take(&mut l.f.blocks[0].stmts), term: std::mem::replace(&mut l.f.blocks[0].term, Term::Jump(id)), preds: vec![] };
        l.f.blocks.push(moved);
        for b in 1..id { l.f.blocks[b].term.retarget(0, id); }
        l.f.blocks[id].term.retarget(0, id);
        l.f.recompute_preds();
    }
    Ok(l.f)
}

impl<'a> Lifter<'a> {
    fn img_qword(&self, va: u64) -> Option<u64> {
        self.img.va_bytes(va, 8).map(|b| u64::from_le_bytes(b.try_into().unwrap()))
    }

    fn var(&mut self, loc: Loc) -> VarId {
        let w = match loc { Loc::Xmm(_) => 16, Loc::Flags => 8, Loc::Fpu(FPU_CC | FPU_CW) => 2, Loc::Fpu(_) => 8, _ => self.abi.ptr() };
        self.f.loc_var(loc, w)
    }
    fn assign(&mut self, loc: Loc, e: Expr) {
        match loc {
            Loc::Gpr(r) => if let Some(i) = self.abi.int_args().iter().position(|&x| x == r) { self.written |= 1 << i; },
            Loc::Xmm(x) if x < self.abi.float_args() => self.written |= 1 << (8 + x),
            _ => {}
        }
        let v = self.var(loc);
        self.cur.push(Stmt::Assign(v, e));
    }
    fn tmp(&mut self, e: Expr, w: u8) -> Expr {
        let t = self.f.tmp(w);
        self.cur.push(Stmt::Assign(t, e));
        Expr::Var(t)
    }

    pub fn read_gpr(&mut self, r: u8, w: u8, high: bool) -> Expr {
        let full = match self.sp.r[r as usize] {
            Some(o) => Expr::StackAddr(o),
            None => {
                if r == RSP { self.f.stack_unknown = true; }
                Expr::Var(self.var(Loc::Gpr(r)))
            }
        };
        let p = self.abi.ptr();
        if high { return Expr::Trunc(bx(Expr::bin(BinOp::Shr, full, Expr::c(8, 1), p)), 1); }
        if w >= p { full } else { Expr::Trunc(bx(full), w) }
    }

    fn write_gpr(&mut self, reg: Register, e: Expr) {
        let Some(r) = gpr_index(reg) else { return };
        let w = reg.size() as u8;
        let p = self.abi.ptr();
        let v = if w >= p { e } else if w == 4 {
            // a 32-bit write zero-extends into the 64-bit register
            Expr::Ext(false, bx(e), 4, p)
        } else {
            let shift = if is_high8(reg) { 8 } else { 0 };
            let keep = !(mask(w) << shift) & mask(p);
            let old = Expr::Var(self.var(Loc::Gpr(r)));
            let ext = Expr::Ext(false, bx(e), w, p);
            let ext = if shift > 0 { Expr::bin(BinOp::Shl, ext, Expr::c(shift, 1), p) } else { ext };
            Expr::bin(BinOp::Or, Expr::bin(BinOp::And, old, Expr::c(keep, p), p), ext, p)
        };
        self.assign(Loc::Gpr(r), v);
    }

    /// The memory operand's address: its offset, qualified by its segment
    /// (fs/gs bases; x86-16: see `seg_addr`).
    fn addr(&mut self, ins: &Instruction) -> Expr {
        let e = self.offset(ins);
        let p = self.abi.ptr();
        match ins.memory_segment() {
            Register::GS | Register::FS if !self.abi.is16() => {
                let seg = if ins.memory_segment() == Register::GS { "__gs_base" } else { "__fs_base" };
                Expr::bin(BinOp::Add, Expr::Intrin(seg.into(), vec![], p), e, p)
            }
            seg if self.abi.is16() => {
                let a = self.seg_addr(seg, e, ins.ip());
                // a global of DGROUP: an address for sure
                if let Expr::Const(v, _) = a { self.f.addr_consts.insert(v); }
                a
            }
            _ => e,
        }
    }

    /// x86-16: `seg:off` as the IL addresses memory: the offset alone (a
    /// near pointer) when the segment holds DGROUP, else the far pointer
    /// `MK_FP(seg, off)` (4 bytes, segment in the high word).
    fn seg_addr(&mut self, seg: Register, off: Expr, ip: u64) -> Expr {
        if dg_bit(seg).is_some_and(|b| self.sp.dg & (1 << b) != 0) { return off; }
        let s = self.seg_val(seg, ip);
        Expr::Intrin("MK_FP".into(), vec![s, off], 4)
    }

    /// x86-16: the value of a segment register (cs: the code's own segment).
    fn seg_val(&mut self, seg: Register, ip: u64) -> Expr {
        if seg == Register::CS { return Expr::c(self.img.cs_base(ip) >> 4, 2); }
        Expr::Var(self.var(Loc::Seg(seg.number() as u8)))
    }

    /// The memory operand's offset (without its segment: what `lea` computes).
    fn offset(&mut self, ins: &Instruction) -> Expr {
        let p = self.abi.ptr();
        if ins.is_ip_rel_memory_operand() {
            self.f.addr_consts.insert(ins.ip_rel_memory_address());
            return Expr::c(ins.ip_rel_memory_address(), p);
        }
        let base = ins.memory_base();
        let index = ins.memory_index();
        let mut disp = disp(ins);
        let mut e: Option<Expr> = None;
        if let Some(b) = gpr_index(base) {
            match self.sp.r[b as usize] {
                Some(o) if is_full(base) => { e = Some(Expr::StackAddr(o.wrapping_add(disp))); disp = 0; }
                _ => e = Some(self.read_gpr(b, p, false)),
            }
        }
        if let Some(i) = gpr_index(index) {
            let iv = self.read_gpr(i, p, false);
            let scale = ins.memory_index_scale() as u64;
            let t = if scale > 1 { Expr::bin(BinOp::Mul, iv, Expr::c(scale, p), p) } else { iv };
            e = Some(match e { Some(e) => Expr::bin(BinOp::Add, e, t, p), None => t });
        }
        if disp != 0 || e.is_none() {
            // 32-bit code: an absolute address is a global's
            // (x86-16: when the segment is DGROUP's, see `addr`)
            if e.is_none() && p == 4 { self.f.addr_consts.insert(disp as u64 & mask(4)); }
            // x86-16: `[bx + 9BD0h]` through ds indexes a global array of
            // DGROUP (not a pointer 0x6430 bytes past its element)
            if p == 2 && !matches!(e, None | Some(Expr::StackAddr(_))) && ins.memory_segment() == Register::DS && disp as u64 & 0xffff >= 0x100 {
                self.f.addr_consts.insert(disp as u64 & 0xffff);
            }
            let d = Expr::c(disp as u64, p);
            e = Some(match e { Some(e) => Expr::bin(BinOp::Add, e, d, p), None => d });
        }
        e.unwrap()
    }

    /// Read operand `i` as a value of `w` bytes (loads go through a temporary).
    fn read_op(&mut self, ins: &Instruction, i: u32, w: u8) -> Expr {
        match ins.op_kind(i) {
            OpKind::Register => {
                let r = ins.op_register(i);
                if let Some(g) = gpr_index(r) { return self.read_gpr(g, r.size() as u8, is_high8(r)); }
                if r.is_xmm() || r.is_ymm() {
                    let v = self.var(Loc::Xmm(r.number() as u8));
                    return Expr::Var(v);
                }
                if self.abi.is16() && r.is_segment_register() { return self.seg_val(r, ins.ip()); }
                Expr::Intrin(format!("__{r:?}").to_lowercase(), vec![], w)
            }
            OpKind::Memory => {
                let a = self.addr(ins);
                self.tmp(Expr::Load(bx(a), w), w)
            }
            OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64 => Expr::c(ins.near_branch_target(), self.abi.ptr()),
            OpKind::Immediate8 | OpKind::Immediate8_2nd | OpKind::Immediate16 | OpKind::Immediate32 | OpKind::Immediate64
            | OpKind::Immediate8to16 | OpKind::Immediate8to32 | OpKind::Immediate8to64 | OpKind::Immediate32to64 =>
                Expr::c(ins.immediate(i), w),
            _ => Expr::Undef(w),
        }
    }

    fn write_op(&mut self, ins: &Instruction, i: u32, e: Expr, w: u8) {
        match ins.op_kind(i) {
            OpKind::Register => {
                let r = ins.op_register(i);
                if gpr_index(r).is_some() { self.write_gpr(r, e); }
                else if r.is_xmm() || r.is_ymm() { self.assign(Loc::Xmm(r.number() as u8), e); }
                else if self.abi.is16() && r.is_segment_register() && r != Register::CS { self.assign(Loc::Seg(r.number() as u8), e); }
            }
            OpKind::Memory => {
                let a = self.addr(ins);
                self.cur.push(Stmt::Store(a, e, w));
            }
            _ => {}
        }
    }

    fn op_w(&self, ins: &Instruction, i: u32) -> u8 {
        match ins.op_kind(i) {
            OpKind::Register => ins.op_register(i).size() as u8,
            OpKind::Memory => mem_w(ins),
            _ => 8,
        }
    }

    fn flags(&mut self, op: FlagOp, a: Expr, b: Expr, r: Expr, w: u8) {
        self.assign(Loc::Flags, Expr::Flags(op, bx(a), bx(b), bx(r), w));
    }

    pub fn cond(&mut self, cc: ConditionCode) -> Expr {
        let f = self.var(Loc::Flags);
        Expr::Cond(x86cc(cc), bx(Expr::Var(f)))
    }

    fn ret_term(&mut self) -> Term {
        let a = self.var(Loc::Gpr(RAX));
        // 32-bit code returns a float in st0
        let x = if self.fpu == Some(1) { self.var(Loc::Fpu(0)) } else { self.var(Loc::Xmm(0)) };
        // x86-16: dx, the high word of a 32-bit result (dx:ax)
        if self.abi.is16() { let d = self.var(Loc::Gpr(RDX)); return Term::Return(vec![Expr::Var(a), Expr::Var(x), Expr::Var(d)]); }
        Term::Return(vec![Expr::Var(a), Expr::Var(x)])
    }

    fn call(&mut self, ins: &Instruction, target: Expr, callee: Option<u64>, tail: bool) {
        let abi = self.abi;
        let p = abi.ptr();
        let pi = p as i64;
        let mut args = Vec::new();
        let mut locs = Vec::new();
        for (i, &r) in abi.int_args().iter().enumerate() {
            args.push(Expr::Var(self.var(Loc::Gpr(r))));
            locs.push(ArgLoc::Gpr(i as u8));
        }
        for i in 0..abi.float_args() {
            args.push(Expr::Var(self.var(Loc::Xmm(i))));
            locs.push(ArgLoc::Xmm(i));
        }
        if tail {
            // a jump passes on the stack parameters it was given (the
            // stack is back at its entry level)
            let base = self.sp.r[4].unwrap_or(0) + abi.in_stack_base();
            for k in 0..callee.map_or(0, |t| (self.stack_params)(t)).min(16) as i64 {
                args.push(Expr::Load(bx(Expr::StackAddr(base + pi * k)), p));
                locs.push(ArgLoc::Stack(k as u32));
            }
        } else if self.sp.r[4].is_none() && self.cur.iter().any(|s| matches!(s, Stmt::Store(..))) {
            // (a block that stores nothing passes nothing: esp need not be known)
            // below a dynamic allocation (alloca) the stack offset is unknown:
            // the arguments are the values this block stored at rsp + slot
            let rsp = self.read_gpr(RSP, p, false);
            let mut k = 0i64;
            while k < 16 {
                let a = Expr::bin(BinOp::Add, rsp.clone(), Expr::c((abi.out_stack_base() + pi * k) as u64, p), p);
                let mut found = None;
                // variables set after the store: the stored value is read
                // back from memory then
                let mut later: Vec<VarId> = Vec::new();
                for st in self.cur.iter().rev() {
                    match st {
                        Stmt::Store(x, v, w) if *x == a => {
                            let mut vs = Vec::new();
                            v.vars(&mut vs);
                            found = Some(if vs.iter().any(|u| later.contains(u)) { Expr::Load(bx(a.clone()), p) }
                                else if *w < p { Expr::Ext(false, bx(v.clone()), *w, p) } else { v.clone() });
                            break;
                        }
                        Stmt::Call(_) | Stmt::Asm { .. } => break,
                        s if s.def().iter().any(|d| self.f.vars[*d as usize].loc == Loc::Gpr(RSP)) => break,
                        s => later.extend(s.def()),
                    }
                }
                let Some(v) = found else { break };
                args.push(v);
                locs.push(ArgLoc::Stack(k as u32));
                k += 1;
            }
        } else if let Some(sp) = self.sp.r[4] {
            // outgoing stack arguments this function writes (x86-16: above
            // the cs of `push cs; call near`, a far call's return address)
            let push_cs = abi.is16() && !crate::realmode::is_far(ins) && self.prev.is_some_and(|q| q.mnemonic() == Mnemonic::Push
                && q.op0_kind() == OpKind::Register && q.op0_register() == Register::CS);
            let sp = if push_cs { sp + 2 } else { sp };
            for k in 0..16i64 {
                let off = sp + abi.out_stack_base() + pi * k;
                if !self.stored.contains(&off) { break; }
                // x86: the frame's own slots hold no argument
                if abi.stack_args() && self.sp.floor.is_some_and(|f| off >= f) { break; }
                args.push(Expr::Load(bx(Expr::StackAddr(off)), p));
                locs.push(ArgLoc::Stack(k as u32));
            }
        }
        let ret = Some(self.var(Loc::Gpr(RAX)));
        let fret = Some(if self.fp_calls.contains(&ins.ip()) { self.var(Loc::Fpu(0)) } else { self.var(Loc::Xmm(0)) });
        // a tail-call stub (stack unknown) cannot tell what its jump passed
        let written = if self.sp.r[4].is_none() { u32::MAX } else { self.written };
        // registers the callee may change (vector registers at bit 16 + n)
        let may = if matches!(target, Expr::Const(..)) { callee.map_or(u32::MAX, |t| (self.clobbers)(t)) } else { u32::MAX };
        // System V returns two-word results in rax:rdx (not when the callee
        // never writes rdx); Win64 never uses rdx
        let ret2 = (matches!(abi, Abi::SysV | Abi::X86 | Abi::X16 { .. }) && may & (1 << RDX) != 0).then(|| self.var(Loc::Gpr(RDX)));
        self.cur.push(Stmt::Call(Call { va: ins.ip(), target, callee, args, arg_locs: locs, ret, fret, ret2, resolved: false, written, arg_types: vec![] }));
        for &r in abi.clobbered_gprs() {
            if r != RDX || ret2.is_none() {
                if r == RAX || may & (1 << r) != 0 { self.assign(Loc::Gpr(r), Expr::Undef(p)); }
            }
        }
        for x in abi.clobbered_xmm() { if may & (1 << (16 + x as u32)) != 0 { self.assign(Loc::Xmm(x), Expr::Undef(16)); } }
        self.assign(Loc::Flags, Expr::Undef(8));
        self.written = 0;
    }

    /// An intrinsic call that yields a value (atomic operations).
    fn intrinsic_value(&mut self, name: &str, args: Vec<Expr>, va: u64, w: u8) -> Expr {
        let t = self.f.tmp(w);
        self.cur.push(Stmt::Call(Call { va, target: Expr::Intrin(name.into(), vec![], w), callee: None, args, arg_locs: vec![],
            ret: Some(t), fret: None, ret2: None, resolved: true, written: 0, arg_types: vec![] }));
        Expr::Var(t)
    }

    /// `lock`-prefixed read-modify-write on memory: the MSVC interlocked
    /// intrinsics. False when the form is not handled.
    fn atomic(&mut self, ins: &Instruction) -> bool {
        use Mnemonic as M;
        if !ins.has_lock_prefix() || ins.op_count() == 0 || ins.op0_kind() != OpKind::Memory { return false; }
        let w = mem_w(ins);
        if !matches!(w, 1 | 2 | 4 | 8) { return false; }
        let sfx = match w { 8 => "64", 2 => "16", 1 => "8", _ => "" };
        let va = ins.ip();
        let m = ins.mnemonic();
        let ptr = self.addr(ins);
        let src = if ins.op_count() > 1 { Some(self.read_op(ins, 1, w)) } else { None };
        match (m, src) {
            (M::Xadd, Some(v)) => {
                let old = self.intrinsic_value(&format!("_InterlockedExchangeAdd{sfx}"), vec![ptr, v.clone()], va, w);
                let new = Expr::bin(BinOp::Add, old.clone(), v.clone(), w);
                self.flags(FlagOp::Add, old.clone(), v, new, w);
                if ins.op1_kind() == OpKind::Register { self.write_gpr(ins.op1_register(), old); }
            }
            (M::Cmpxchg, Some(v)) => {
                let expected = self.read_gpr(RAX, w, false);
                let expected = self.tmp(expected, w);
                let old = self.intrinsic_value(&format!("_InterlockedCompareExchange{sfx}"), vec![ptr, v, expected.clone()], va, w);
                self.flags(FlagOp::Sub, expected.clone(), old.clone(), Expr::bin(BinOp::Sub, expected, old.clone(), w), w);
                let reg = match w { 8 => Register::RAX, 4 => Register::EAX, 2 => Register::AX, _ => Register::AL };
                self.write_gpr(reg, old);
            }
            (M::Inc | M::Dec, None) if w >= 2 => {
                let name = if m == M::Inc { "_InterlockedIncrement" } else { "_InterlockedDecrement" };
                let new = self.intrinsic_value(&format!("{name}{sfx}"), vec![ptr], va, w);
                let op = if m == M::Inc { BinOp::Sub } else { BinOp::Add };
                let old = Expr::bin(op, new.clone(), Expr::c(1, w), w);
                self.flags(if m == M::Inc { FlagOp::Inc } else { FlagOp::Dec }, old, Expr::c(1, w), new, w);
            }
            (M::Add | M::Sub, Some(v)) => {
                let delta = if m == M::Add { v.clone() } else { Expr::Un(UnOp::Neg, bx(v.clone()), w) };
                let old = self.intrinsic_value(&format!("_InterlockedExchangeAdd{sfx}"), vec![ptr, delta], va, w);
                let op = if m == M::Add { BinOp::Add } else { BinOp::Sub };
                let new = Expr::bin(op, old.clone(), v.clone(), w);
                self.flags(if m == M::Add { FlagOp::Add } else { FlagOp::Sub }, old, v, new, w);
            }
            (M::Or | M::And | M::Xor, Some(v)) => {
                let (name, op) = match m { M::Or => ("_InterlockedOr", BinOp::Or), M::And => ("_InterlockedAnd", BinOp::And), _ => ("_InterlockedXor", BinOp::Xor) };
                let old = self.intrinsic_value(&format!("{name}{sfx}"), vec![ptr, v.clone()], va, w);
                let new = Expr::bin(op, old, v, w);
                self.flags(FlagOp::Logic, new.clone(), Expr::c(0, w), new, w);
            }
            _ => return false,
        }
        true
    }

    fn intrinsic_call(&mut self, name: &str, args: Vec<Expr>, va: u64) {
        self.cur.push(Stmt::Call(Call { va, target: Expr::Intrin(name.into(), vec![], 8), callee: None, args, arg_locs: vec![],
            ret: None, fret: None, ret2: None, resolved: true, written: 0, arg_types: vec![] }));
    }

    fn asm(&mut self, ins: &Instruction) {
        self.f.n_opaque += 1;
        let mut text = String::new();
        self.fmt.format(ins, &mut text);
        let mut uses = Vec::new();
        let mut defs = Vec::new();
        let used: Vec<_> = self.info.info(ins).used_registers().to_vec();
        for u in used {
            let r = u.register();
            let loc = if let Some(g) = gpr_index(r) { Loc::Gpr(g) } else if r.is_xmm() || r.is_ymm() { Loc::Xmm(r.number() as u8) } else if self.abi.is16() && r.is_segment_register() && r != Register::CS { Loc::Seg(r.number() as u8) } else { continue };
            if loc == Loc::Gpr(RSP) { continue; }
            let v = self.var(loc);
            if matches!(u.access(), OpAccess::Read | OpAccess::CondRead | OpAccess::ReadWrite | OpAccess::ReadCondWrite) {
                // (the bytes read: al is the low byte of ax)
                let part = match gpr_index(r) { Some(g) if r.size() < self.abi.ptr() as usize => self.read_gpr(g, r.size() as u8, is_high8(r)), _ => Expr::Var(v) };
                if !uses.contains(&part) { uses.push(part); }
            }
            if matches!(u.access(), OpAccess::Write | OpAccess::CondWrite | OpAccess::ReadWrite | OpAccess::ReadCondWrite) && !defs.contains(&v) {
                // a conditional write keeps the old value on the other path
                if matches!(u.access(), OpAccess::CondWrite | OpAccess::ReadCondWrite) && !uses.contains(&Expr::Var(v)) { uses.push(Expr::Var(v)); }
                defs.push(v);
            }
        }
        // a system call returns in rax (not in iced's register list) and reads
        // the number and the arguments (Linux: rdi, rsi, rdx, r10, r8, r9)
        if ins.mnemonic() == Mnemonic::Syscall {
            // the arguments set in this block (their count is not known)
            for (k, r) in [Register::RAX, Register::RDI, Register::RSI, Register::RDX, Register::R10, Register::R8, Register::R9].into_iter().enumerate() {
                let v = self.var(Loc::Gpr(gpr_index(r).unwrap()));
                let set_here = self.cur.iter().any(|s| matches!(s, Stmt::Assign(d, _) if *d == v));
                if (k == 0 || set_here) && !uses.contains(&Expr::Var(v)) { uses.push(Expr::Var(v)); }
            }
            let rax = self.var(Loc::Gpr(gpr_index(Register::RAX).unwrap()));
            if !defs.contains(&rax) { defs.push(rax); }
        }
        let mem = (0..ins.op_count()).any(|i| ins.op_kind(i) == OpKind::Memory)
            || matches!(ins.mnemonic(), Mnemonic::Stosb | Mnemonic::Stosw | Mnemonic::Stosd | Mnemonic::Stosq | Mnemonic::Movsb | Mnemonic::Movsw | Mnemonic::Movsd | Mnemonic::Movsq);
        if (0..ins.op_count()).any(|i| ins.op_kind(i) == OpKind::Memory) {
            let a = self.addr(ins);
            uses.push(a);
        }
        if ins.rflags_modified() != 0 { let f = self.var(Loc::Flags); defs.push(f); }
        self.cur.push(Stmt::Asm { text, uses, defs, mem });
    }

    /// x86-16: an immediate that is the offset of a string in DGROUP (`push
    /// offset aHello`) is an address (see `Program::addr_like`).
    fn string_operand(&mut self, ins: &Instruction, i: u32) {
        if i >= ins.op_count() || !matches!(ins.op_kind(i), OpKind::Immediate16 | OpKind::Immediate8to16) { return; }
        let v = ins.immediate(i) & 0xffff;
        let Some(g) = dgroup16() else { return };
        let a = g * 16 + v;
        if v < 0x10 || !self.img.section_of(a).is_some_and(|s| !s.executable || s.name.ends_with(" DGROUP")) { return; }
        // the start of a string: after a terminator, printable, at least 3 characters
        let starts = a == self.img.section_of(a).map_or(0, |s| s.va_start) || self.img.va_bytes(a - 1, 1).is_some_and(|b| b[0] == 0);
        let text = super::abi::c_string(self.img, a, 256).filter(|s| s.len() >= 3 && s.iter().all(|&b| (0x20..0x7f).contains(&b) || matches!(b, b'\n' | b'\r' | b'\t')));
        if starts && text.is_some() { self.f.str_consts.insert(v); }
    }

    /// A string instruction's destination es:di (x86-16: segment-qualified).
    fn str_dst(&mut self, di: Expr, ins: &Instruction) -> Expr {
        if self.abi.is16() { self.seg_addr(Register::ES, di, ins.ip()) } else { di }
    }
    /// A string instruction's source ds:si (or its segment override).
    fn str_src(&mut self, si: Expr, ins: &Instruction) -> Expr {
        if self.abi.is16() { self.seg_addr(ins.memory_segment(), si, ins.ip()) } else { si }
    }

    fn binop_flags(&mut self, ins: &Instruction, op: BinOp, fop: FlagOp, write: bool) {
        let w = self.op_w(ins, 0);
        let a = self.read_op(ins, 0, w);
        let b = self.read_op(ins, 1, w);
        let r = self.tmp(Expr::bin(op, a.clone(), b.clone(), w), w);
        match fop {
            FlagOp::Logic => self.flags(FlagOp::Logic, r.clone(), Expr::c(0, w), r.clone(), w),
            _ => self.flags(fop, a, b, r.clone(), w),
        }
        if write { self.write_op(ins, 0, r, w); }
    }

    fn insn(&mut self, ins: &Instruction) {
        use Mnemonic as M;
        let m = ins.mnemonic();
        let w0 = if ins.op_count() > 0 { self.op_w(ins, 0) } else { 8 };
        // x86-16: 32-bit registers and addressing (386 code) are not modelled
        if self.abi.is16() && ((0..ins.op_count()).any(|i| ins.op_kind(i) == OpKind::Register && ins.op_register(i).is_gpr32())
            || ins.memory_base().is_gpr32() || ins.memory_index().is_gpr32()
            || matches!(m, M::Push | M::Pop) && (ins.op0_kind() == OpKind::Memory && w0 > 2 || format!("{:?}", ins.code()).starts_with("Pushd")) || matches!(m, M::Pushad | M::Popad | M::Pushfd | M::Popfd | M::Cwde | M::Cdq)) {
            self.asm(ins);
            return;
        }
        // x86-16: an immediate compared or computed with is a number, even
        // where a string of DGROUP starts at that offset (`cmp ax, 4000`)
        if self.abi.is16() && matches!(m, M::Cmp | M::Add | M::Sub | M::Adc | M::Sbb | M::Imul | M::And | M::Or | M::Xor | M::Test) {
            for i in 0..ins.op_count() {
                if matches!(ins.op_kind(i), OpKind::Immediate16 | OpKind::Immediate8to16 | OpKind::Immediate8) { self.f.num_consts.insert(ins.immediate(i) & 0xffff); }
            }
        }
        match m {
            M::Nop | M::Pause | M::Endbr64 | M::Endbr32 | M::Prefetchw | M::Prefetcht0 | M::Prefetcht1 | M::Prefetcht2 | M::Prefetchnta | M::Lfence | M::Mfence | M::Sfence
            // the direction flag is clear at every call and return (ABI)
            | M::Cld => {}
            M::Mov => {
                if self.abi.is16() { self.string_operand(ins, 1); }
                let v = self.read_op(ins, 1, w0);
                self.write_op(ins, 0, v, w0);
            }
            M::Movzx | M::Movsx | M::Movsxd => {
                let ws = self.op_w(ins, 1);
                let v = self.read_op(ins, 1, ws);
                let e = if ws >= w0 { v } else { Expr::Ext(m != M::Movzx, bx(v), ws, w0) };
                self.write_op(ins, 0, e, w0);
            }
            M::Lea => {
                let a = self.offset(ins);
                // x86-16: `lea ax, [892h]` takes the address of a DGROUP object
                if self.abi.is16() && ins.memory_base() == Register::None && ins.memory_index() == Register::None {
                    if let Expr::Const(v, _) = a { self.f.addr_consts.insert(v); }
                }
                let e = if w0 < 8 { Expr::Trunc(bx(a), w0) } else { a };
                self.write_op(ins, 0, e, w0);
            }
            // x86-16: a far pointer's offset into the register, its segment into es/ds
            M::Les | M::Lds if self.abi.is16() && ins.op1_kind() == OpKind::Memory => {
                let off = self.offset(ins);
                let off2 = match &off { Expr::StackAddr(o) => Expr::StackAddr(o + 2), e => Expr::bin(BinOp::Add, e.clone(), Expr::c(2, 2), 2) };
                let seg = ins.memory_segment();
                let (a, a2) = (self.seg_addr(seg, off, ins.ip()), self.seg_addr(seg, off2, ins.ip()));
                let lo = self.tmp(Expr::Load(bx(a), 2), 2);
                let hi = self.tmp(Expr::Load(bx(a2), 2), 2);
                self.write_gpr(ins.op0_register(), lo);
                self.assign(Loc::Seg(if m == M::Les { 0 } else { 3 }), hi);
            }
            // `enter N, 0`: push bp; mov bp, sp; sub sp, N
            M::Enter if ins.immediate(1) == 0 => {
                let p = self.abi.ptr();
                let bp = self.read_gpr(RBP, p, false);
                let sp = self.read_gpr(RSP, p, false);
                let a = match self.sp.r[4] { Some(o) => Expr::StackAddr(o - p as i64), None => Expr::bin(BinOp::Sub, sp.clone(), Expr::c(p as u64, p), p) };
                self.cur.push(Stmt::Store(a.clone(), bp, p));
                self.assign(Loc::Gpr(RBP), a.clone());
                self.assign(Loc::Gpr(RSP), Expr::bin(BinOp::Sub, a, Expr::c(ins.immediate(0), p), p));
            }
            M::Xchg if ins.op_count() == 2 => {
                if ins.op_kind(0) == OpKind::Register && ins.op_kind(1) == OpKind::Register && ins.op_register(0) == ins.op_register(1) { return; }
                let a = self.read_op(ins, 0, w0);
                let b = self.read_op(ins, 1, w0);
                let ta = self.tmp(a, w0);
                self.write_op(ins, 0, b, w0);
                self.write_op(ins, 1, ta, w0);
            }
            M::Add => self.binop_flags(ins, BinOp::Add, FlagOp::Add, true),
            M::Sub => {
                if ins.op_kind(0) == OpKind::Register && ins.op_kind(1) == OpKind::Register && ins.op_register(0) == ins.op_register(1) {
                    self.write_op(ins, 0, Expr::c(0, w0), w0);
                    self.flags(FlagOp::Logic, Expr::c(0, w0), Expr::c(0, w0), Expr::c(0, w0), w0);
                } else { self.binop_flags(ins, BinOp::Sub, FlagOp::Sub, true) }
            }
            M::Cmp => self.binop_flags(ins, BinOp::Sub, FlagOp::Sub, false),
            M::And => self.binop_flags(ins, BinOp::And, FlagOp::Logic, true),
            M::Test => self.binop_flags(ins, BinOp::And, FlagOp::Logic, false),
            M::Or => self.binop_flags(ins, BinOp::Or, FlagOp::Logic, true),
            M::Xor => {
                if ins.op_kind(0) == OpKind::Register && ins.op_kind(1) == OpKind::Register && ins.op_register(0) == ins.op_register(1) {
                    self.write_op(ins, 0, Expr::c(0, w0), w0);
                    self.flags(FlagOp::Logic, Expr::c(0, w0), Expr::c(0, w0), Expr::c(0, w0), w0);
                } else { self.binop_flags(ins, BinOp::Xor, FlagOp::Logic, true) }
            }
            M::Adc | M::Sbb => {
                let a = self.read_op(ins, 0, w0);
                let b = self.read_op(ins, 1, w0);
                let cf = Expr::Ext(false, bx(self.cond(ConditionCode::b)), 1, w0);
                let op = if m == M::Adc { BinOp::Add } else { BinOp::Sub };
                let r = self.tmp(Expr::bin(op, Expr::bin(op, a.clone(), b.clone(), w0), cf.clone(), w0), w0);
                // sbb r, r is 0 - CF: its flags are those of that subtraction
                // (CF unchanged, ZF = !CF), which later tests can read
                let same = m == M::Sbb && ins.op_count() == 2 && ins.op0_kind() == OpKind::Register && ins.op1_kind() == OpKind::Register && ins.op0_register() == ins.op1_register();
                if same { self.flags(FlagOp::Sub, Expr::c(0, w0), cf, r.clone(), w0); } else { self.flags(FlagOp::Other, a, b, r.clone(), w0); }
                self.write_op(ins, 0, r, w0);
            }
            M::Inc | M::Dec => {
                let a = self.read_op(ins, 0, w0);
                let op = if m == M::Inc { BinOp::Add } else { BinOp::Sub };
                let r = self.tmp(Expr::bin(op, a.clone(), Expr::c(1, w0), w0), w0);
                self.flags(if m == M::Inc { FlagOp::Inc } else { FlagOp::Dec }, a, Expr::c(1, w0), r.clone(), w0);
                self.write_op(ins, 0, r, w0);
            }
            M::Neg => {
                let a = self.read_op(ins, 0, w0);
                let r = self.tmp(Expr::Un(UnOp::Neg, bx(a.clone()), w0), w0);
                self.flags(FlagOp::Neg, a, Expr::c(0, w0), r.clone(), w0);
                self.write_op(ins, 0, r, w0);
            }
            M::Not => {
                let a = self.read_op(ins, 0, w0);
                self.write_op(ins, 0, Expr::Un(UnOp::Not, bx(a), w0), w0);
            }
            M::Shl | M::Sal | M::Shr | M::Sar | M::Rol | M::Ror => {
                let a = self.read_op(ins, 0, w0);
                let cnt = if ins.op_count() > 1 { self.read_op(ins, 1, 1) } else { Expr::c(1, 1) };
                let cnt = match cnt {
                    Expr::Const(c, _) => Expr::c(c & if w0 == 8 { 63 } else { 31 }, 1),
                    c => Expr::bin(BinOp::And, c, Expr::c(if w0 == 8 { 63 } else { 31 }, 1), 1),
                };
                let op = match m { M::Shl | M::Sal => BinOp::Shl, M::Shr => BinOp::Shr, M::Sar => BinOp::Sar, M::Rol => BinOp::Rol, _ => BinOp::Ror };
                let r = self.tmp(Expr::bin(op, a.clone(), cnt.clone(), w0), w0);
                if !matches!(cnt, Expr::Const(0, _)) {
                    if matches!(op, BinOp::Rol | BinOp::Ror) {
                        // a rotate changes CF and OF only
                        let prev = Expr::Var(self.var(Loc::Flags));
                        self.flags(FlagOp::Rot, prev, cnt, r.clone(), w0);
                    } else {
                        self.flags(if matches!(op, BinOp::Shl) { FlagOp::Shift } else { FlagOp::ShiftR }, a, cnt, r.clone(), w0);
                    }
                }
                self.write_op(ins, 0, r, w0);
            }
            // double shifts: the bits shifted in come from the second operand
            M::Shld | M::Shrd if ins.op_count() == 3 => {
                let bits = w0 as u64 * 8;
                let a = self.read_op(ins, 0, w0);
                let b = self.read_op(ins, 1, w0);
                let cnt = self.read_op(ins, 2, 1);
                let cnt = match cnt {
                    Expr::Const(c, _) => Expr::c(c & if w0 == 8 { 63 } else { 31 }, 1),
                    c => Expr::bin(BinOp::And, c, Expr::c(if w0 == 8 { 63 } else { 31 }, 1), 1),
                };
                if !matches!(cnt, Expr::Const(0, _)) {
                    let (ta, tb) = (self.tmp(a, w0), self.tmp(b, w0));
                    let c = Expr::Ext(false, bx(cnt.clone()), 1, w0);
                    let back = Expr::bin(BinOp::Sub, Expr::c(bits, w0), c.clone(), w0);
                    let (x, y) = if m == M::Shld { (BinOp::Shl, BinOp::Shr) } else { (BinOp::Shr, BinOp::Shl) };
                    let e = Expr::bin(BinOp::Or, Expr::bin(x, ta.clone(), c.clone(), w0), Expr::bin(y, tb, back, w0), w0);
                    // a count of zero leaves the destination (and the flags)
                    let e = if matches!(cnt, Expr::Const(..)) { e } else { Expr::Select(bx(Expr::cmp(Cc::Eq, c, Expr::c(0, w0), w0)), bx(ta.clone()), bx(e), w0) };
                    let r = self.tmp(e, w0);
                    self.flags(if m == M::Shld { FlagOp::Shift } else { FlagOp::ShiftR }, ta, cnt, r.clone(), w0);
                    self.write_op(ins, 0, r, w0);
                } else {
                    // written still (a 32-bit register is zero-extended)
                    self.write_op(ins, 0, a, w0);
                }
            }
            // rotate through the carry by one (64-bit shifts on register pairs)
            M::Rcl | M::Rcr if ins.op_count() == 1 || ins.op_kind(1) == OpKind::Immediate8 && ins.immediate(1) == 1 => {
                let bits = w0 as u64 * 8;
                let a = self.read_op(ins, 0, w0);
                let ta = self.tmp(a, w0);
                let cf = Expr::Ext(false, bx(self.cond(ConditionCode::b)), 1, w0);
                let e = if m == M::Rcl {
                    Expr::bin(BinOp::Or, Expr::bin(BinOp::Shl, ta.clone(), Expr::c(1, 1), w0), cf, w0)
                } else {
                    Expr::bin(BinOp::Or, Expr::bin(BinOp::Shr, ta.clone(), Expr::c(1, 1), w0), Expr::bin(BinOp::Shl, cf, Expr::c(bits - 1, 1), w0), w0)
                };
                let r = self.tmp(e, w0);
                // CF = the bit rotated out
                self.flags(FlagOp::Bt, ta, Expr::c(if m == M::Rcl { bits - 1 } else { 0 }, w0), r.clone(), w0);
                self.write_op(ins, 0, r, w0);
            }
            // one string element (the direction flag is clear)
            M::Stosb | M::Stosw | M::Stosd | M::Stosq | M::Lodsb | M::Lodsw | M::Lodsd | M::Lodsq
            | M::Movsb | M::Movsw | M::Movsd | M::Movsq if !ins.has_rep_prefix() && !ins.has_repne_prefix()
                && (ins.op_count() == 0 || matches!(ins.op0_kind(), OpKind::MemoryESRDI | OpKind::MemoryESEDI | OpKind::MemoryESDI)
                    || matches!(ins.op_kind(ins.op_count() - 1), OpKind::MemorySegRSI | OpKind::MemorySegESI | OpKind::MemorySegSI)) => {
                let p = self.abi.ptr();
                let name = format!("{m:?}");
                let sz: u8 = match name.chars().last() { Some('b') => 1, Some('w') => 2, Some('d') => 4, _ => 8 };
                let step = |l: &mut Self, r: u8| { let v = l.read_gpr(r, p, false); l.assign(Loc::Gpr(r), Expr::bin(BinOp::Add, v, Expr::c(sz as u64, p), p)); };
                match &name[..4] {
                    "Stos" => {
                        let dst = self.read_gpr(RDI, p, false);
                        let dst = self.str_dst(dst, ins);
                        let val = self.read_gpr(RAX, sz, false);
                        self.cur.push(Stmt::Store(dst, val, sz));
                        step(self, RDI);
                    }
                    "Lods" => {
                        let src = self.read_gpr(RSI, p, false);
                        let src = self.str_src(src, ins);
                        let v = self.tmp(Expr::Load(bx(src), sz), sz);
                        self.write_gpr(match sz { 1 => Register::AL, 2 => Register::AX, 4 => Register::EAX, _ => Register::RAX }, v);
                        step(self, RSI);
                    }
                    _ => {
                        let src = self.read_gpr(RSI, p, false);
                        let src = self.str_src(src, ins);
                        let v = self.tmp(Expr::Load(bx(src), sz), sz);
                        let dst = self.read_gpr(RDI, p, false);
                        let dst = self.str_dst(dst, ins);
                        self.cur.push(Stmt::Store(dst, v, sz));
                        step(self, RSI);
                        step(self, RDI);
                    }
                }
            }
            M::Imul if ins.op_count() >= 2 => {
                let (a, b) = if ins.op_count() == 3 { (self.read_op(ins, 1, w0), self.read_op(ins, 2, w0)) } else { (self.read_op(ins, 0, w0), self.read_op(ins, 1, w0)) };
                let r = self.tmp(Expr::bin(BinOp::Mul, a.clone(), b.clone(), w0), w0);
                self.flags(FlagOp::Other, a, b, r.clone(), w0);
                self.write_op(ins, 0, r, w0);
            }
            M::Mul | M::Imul => {
                // rdx:rax = rax * src
                let w = w0;
                let a = self.read_gpr(RAX, w, false);
                let b = self.read_op(ins, 0, w);
                if w == 1 {
                    // the operands as they are before ax is written
                    let (ta, tb) = (self.tmp(a, 1), self.tmp(b, 1));
                    let e = Expr::bin(BinOp::Mul, Expr::Ext(m == M::Imul, bx(ta.clone()), 1, 2), Expr::Ext(m == M::Imul, bx(tb.clone()), 1, 2), 2);
                    self.write_gpr(Register::AX, e);
                    // CF = OF = ah != 0 (mul), ax != sext(al) (imul)
                    self.flags(if m == M::Mul { FlagOp::UMul } else { FlagOp::Other }, ta.clone(), tb, ta, 1);
                } else {
                    let ta = self.tmp(a, w);
                    let tb = self.tmp(b, w);
                    let hi = Expr::bin(if m == M::Mul { BinOp::UMulH } else { BinOp::SMulH }, ta.clone(), tb.clone(), w);
                    let lo = Expr::bin(BinOp::Mul, ta.clone(), tb.clone(), w);
                    let (rlo, rhi) = match w { 2 => (Register::AX, Register::DX), 4 => (Register::EAX, Register::EDX), _ => (Register::RAX, Register::RDX) };
                    self.write_gpr(rhi, hi);
                    self.write_gpr(rlo, lo);
                    self.flags(if m == M::Mul { FlagOp::UMul } else { FlagOp::Other }, ta.clone(), tb, ta, w);
                }
            }
            M::Div | M::Idiv => {
                let w = w0;
                let signed = m == M::Idiv;
                let d = self.read_op(ins, 0, w);
                let d = self.tmp(d, w);
                if w == 1 {
                    let ax = self.read_gpr(RAX, 2, false);
                    let dd = Expr::Ext(signed, bx(d), 1, 2);
                    let q = Expr::Trunc(bx(Expr::bin(if signed { BinOp::SDiv } else { BinOp::UDiv }, ax.clone(), dd.clone(), 2)), 1);
                    let r = Expr::Trunc(bx(Expr::bin(if signed { BinOp::SRem } else { BinOp::URem }, ax, dd, 2)), 1);
                    let q = self.tmp(q, 1);
                    let r = self.tmp(r, 1);
                    self.write_gpr(Register::AL, q);
                    self.write_gpr(Register::AH, r);
                } else {
                    let lo = self.read_gpr(RAX, w, false);
                    let hi = self.read_gpr(RDX, w, false);
                    let w2 = w * 2;
                    // dividend = hi:lo; folds to lo when hi is 0 or lo's sign
                    let dividend = Expr::bin(BinOp::Or, Expr::bin(BinOp::Shl, Expr::Ext(false, bx(hi), w, w2), Expr::c(w as u64 * 8, 1), w2), Expr::Ext(false, bx(lo), w, w2), w2);
                    let dividend = self.tmp(dividend, w2);
                    let dd = Expr::Ext(signed, bx(d), w, w2);
                    let q = Expr::Trunc(bx(Expr::bin(if signed { BinOp::SDiv } else { BinOp::UDiv }, dividend.clone(), dd.clone(), w2)), w);
                    let r = Expr::Trunc(bx(Expr::bin(if signed { BinOp::SRem } else { BinOp::URem }, dividend, dd, w2)), w);
                    let q = self.tmp(q, w);
                    let r = self.tmp(r, w);
                    let (rlo, rhi) = match w { 2 => (Register::AX, Register::DX), 4 => (Register::EAX, Register::EDX), _ => (Register::RAX, Register::RDX) };
                    self.write_gpr(rlo, q);
                    self.write_gpr(rhi, r);
                }
                self.assign(Loc::Flags, Expr::Undef(8));
            }
            M::Cbw | M::Cwde | M::Cdqe => {
                let (from, to, reg) = match m { M::Cbw => (1, 2, Register::AX), M::Cwde => (2, 4, Register::EAX), _ => (4, 8, Register::RAX) };
                let a = self.read_gpr(RAX, from, false);
                self.write_gpr(reg, Expr::Ext(true, bx(a), from, to));
            }
            M::Cwd | M::Cdq | M::Cqo => {
                let (w, reg) = match m { M::Cwd => (2, Register::DX), M::Cdq => (4, Register::EDX), _ => (8, Register::RDX) };
                let a = self.read_gpr(RAX, w, false);
                self.write_gpr(reg, Expr::bin(BinOp::Sar, a, Expr::c(w as u64 * 8 - 1, 1), w));
            }
            M::Push => {
                if self.abi.is16() { self.string_operand(ins, 0); }
                // x86-16 `push cs; call near`: the cs is the far half of a far
                // call the decompiler skips (an invisible helper, which pops
                // it back with its `retf`): neither belongs in the code
                if self.abi.is16() && ins.op0_kind() == OpKind::Register && ins.op0_register() == Register::CS
                    && self.next.is_some_and(|n| matches!(n.mnemonic(), M::Call) && !crate::realmode::is_far(&n)
                        && matches!(n.op0_kind(), OpKind::NearBranch32 | OpKind::NearBranch64)
                        && (self.invisible)(n.near_branch_target())) {
                    return;
                }
                let p = self.abi.ptr();
                let w = if ins.op_kind(0) == OpKind::Register { ins.op_register(0).size() as u8 } else if ins.op_kind(0) == OpKind::Memory { mem_w(ins) } else { p };
                let v = self.read_op(ins, 0, w);
                let v = if w < p { Expr::Ext(true, bx(v), w, p) } else { v };
                let sp = self.read_gpr(RSP, p, false);
                let nsp = Expr::bin(BinOp::Sub, sp, Expr::c(p as u64, p), p);
                let a = match &nsp { _ if self.sp.r[4].is_some() => Expr::StackAddr(self.sp.r[4].unwrap() - p as i64), e => e.clone() };
                self.cur.push(Stmt::Store(a, v, p));
                self.assign(Loc::Gpr(RSP), nsp);
            }
            M::Pop => {
                let p = self.abi.ptr();
                let sp = self.read_gpr(RSP, p, false);
                let v = self.tmp(Expr::Load(bx(sp.clone()), p), p);
                self.assign(Loc::Gpr(RSP), Expr::bin(BinOp::Add, sp, Expr::c(p as u64, p), p));
                // a memory destination's address uses the incremented rsp
                if ins.op_kind(0) == OpKind::Register && gpr_index(ins.op_register(0)) == Some(RSP) { self.assign(Loc::Gpr(RSP), v); }
                else { self.write_op(ins, 0, v, p); }
            }
            // x86-16 `pushf` / `popf` (around `cli`): the flags as a word
            // (CF, PF, ZF, SF, OF at bits 0, 2, 6, 7, 11; IF set)
            M::Pushf if self.abi.is16() => {
                let fl = Expr::Var(self.var(Loc::Flags));
                let v = Expr::Intrin("__flags_word".into(), vec![fl], 2);
                let sp = self.read_gpr(RSP, 2, false);
                let a = match self.sp.r[4] { Some(o) => Expr::StackAddr(o - 2), None => Expr::bin(BinOp::Sub, sp.clone(), Expr::c(2, 2), 2) };
                self.cur.push(Stmt::Store(a, v, 2));
                self.assign(Loc::Gpr(RSP), Expr::bin(BinOp::Sub, sp, Expr::c(2, 2), 2));
            }
            M::Popf if self.abi.is16() => {
                let sp = self.read_gpr(RSP, 2, false);
                let v = self.tmp(Expr::Load(bx(sp.clone()), 2), 2);
                self.assign(Loc::Gpr(RSP), Expr::bin(BinOp::Add, sp, Expr::c(2, 2), 2));
                self.flags(FlagOp::Sahf, Expr::Trunc(bx(v), 1), Expr::c(0, 1), Expr::c(0, 1), 1);
            }
            M::Leave => {
                let p = self.abi.ptr();
                let bp = self.read_gpr(RBP, p, false);
                let v = self.tmp(Expr::Load(bx(bp.clone()), p), p);
                self.assign(Loc::Gpr(RSP), Expr::bin(BinOp::Add, bp, Expr::c(p as u64, p), p));
                self.assign(Loc::Gpr(RBP), v);
            }
            M::Call => {
                let p = self.abi.ptr();
                // a call through an absolute slot (32-bit import) names it like a rip-relative one
                let slot = if ins.op0_kind() == OpKind::Memory && ins.is_ip_rel_memory_operand() { Some(ins.ip_rel_memory_address()) }
                    else if ins.op0_kind() == OpKind::Memory && ins.memory_base() == Register::None && ins.memory_index() == Register::None && p >= 4 { Some(ins.memory_displacement64() & mask(p)) }
                    else { None };
                let (target, callee) = match (ins.op0_kind(), slot) {
                    // (x86-16: a linear address, wider than a near pointer)
                    (OpKind::NearBranch64 | OpKind::NearBranch32, _) => (Expr::c(ins.near_branch_target(), p.max(4)), Some(ins.near_branch_target())),
                    (OpKind::Memory, Some(s)) => (Expr::Load(bx(Expr::c(s, p)), p), Some(s)),
                    // x86-16 `call far [m]`: through a far pointer
                    _ => (self.read_op(ins, 0, if ins.code() == iced_x86::Code::Call_m1616 { 4 } else { p }), None),
                };
                // the /GS check takes `cookie ^ rsp` (x86: `^ ebp` too) and preserves every register
                let cookie = self.prev.is_some_and(|p| p.mnemonic() == M::Xor && p.op_count() == 2 && p.op_kind(0) == OpKind::Register
                    && gpr_index(p.op_register(0)) == Some(RCX) && p.op_kind(1) == OpKind::Register && matches!(gpr_index(p.op_register(1)), Some(RSP) | Some(RBP))
                    && (p.op_register(1).size() == 4 || gpr_index(p.op_register(1)) == Some(RSP)));
                // a stack probe: `call probe; sub rsp, rax` (size in rax)
                // preserves every register
                let probe = self.next.is_some_and(|n| n.mnemonic() == M::Sub && n.op_kind(0) == OpKind::Register && n.op_register(0) == Register::RSP
                        && n.op_kind(1) == OpKind::Register && n.op_register(1) == Register::RAX);
                if cookie || probe || callee.is_some_and(|t| (self.invisible)(t)) { return; }
                self.call(ins, target, callee, false);
            }
            M::Int3 | M::Ud2 | M::Hlt => {}
            // x86-16: a software interrupt (DOS, BIOS) is a call to a service
            // that reads the registers and returns in ax, bx, cx, dx and the
            // flags (CF reports an error)
            // x86-16 port I/O: a call to the device (`__outp(port, v)`,
            // `__inp(port)`), as the C libraries of the time wrote it
            M::Out | M::In if crate::realmode::port_call(ins).is_some() => {
                let (tag, w, dx) = crate::realmode::port_call(ins).unwrap();
                let mut args = Vec::new();
                let mut locs = Vec::new();
                if dx { args.push(self.read_gpr(RDX, 2, false)); locs.push(ArgLoc::Gpr(1)); }
                let ret = if m == M::Out { args.push(self.read_gpr(RAX, w, false)); locs.push(ArgLoc::Gpr(0)); None } else { Some(self.f.tmp(w)) };
                let n = args.len();
                self.cur.push(Stmt::Call(Call { va: ins.ip(), target: Expr::c(tag, 4), callee: None, args, arg_locs: locs,
                    ret, fret: None, ret2: None, resolved: true, written: 0, arg_types: vec![super::abi::word(); n] }));
                if let Some(r) = ret { self.write_gpr(if w == 1 { Register::AL } else { Register::AX }, Expr::Var(r)); }
            }
            // the interrupt flag: no effect the code sees
            M::Cli | M::Sti if self.abi.is16() => {}
            M::Stc | M::Clc => self.flags(FlagOp::Bt, Expr::c((m == M::Stc) as u64, 1), Expr::c(0, 1), Expr::c(0, 1), 1),
            M::Cmc => {
                let cf = self.cond(ConditionCode::b);
                self.flags(FlagOp::Bt, Expr::Un(UnOp::LNot, bx(cf), 1), Expr::c(0, 1), Expr::c(0, 1), 1);
            }
            M::Int if self.abi.is16() => {
                // the arguments: ax (ah selects the service) and the
                // registers set before it in this block
                let mut args = Vec::new();
                let mut locs = Vec::new();
                for (i, r) in [RAX, RDX, 3, RCX].into_iter().enumerate() {
                    if i == 0 || self.written & (1 << i) != 0 { args.push(self.read_gpr(r, 2, false)); locs.push(ArgLoc::Gpr(i as u8)); }
                }
                let n = args.len();
                // the registers it gives back: bx, cx, dx and es as the DOS
                // service leaves them (`realmode::int21_keeps`), an
                // `__int_cx(int, cx before)` the interpreter settles by the ah
                // passed, or nothing when the code sets ah and the service
                // keeps the register (bound to this interrupt: copies of them
                // may move past other calls; the first argument is the
                // `int`'s address, not shown)
                let keeps = if ins.immediate(0) == 0x21 { self.ah.map(crate::realmode::int21_keeps) } else { None };
                let at = Expr::c(ins.ip(), 8);
                let mut back = Vec::new();
                for (r, bit, name) in [(RDX, 4u8, "__int_dx"), (3, 1, "__int_bx"), (RCX, 2, "__int_cx")] {
                    if keeps.is_some_and(|k| k & bit != 0) { continue; }
                    let old = self.read_gpr(r, 2, false);
                    back.push((Loc::Gpr(r), Expr::Intrin(name.into(), vec![at.clone(), old], 2)));
                }
                if !keeps.is_some_and(|k| k & 8 != 0) {
                    let old = self.seg_val(Register::ES, ins.ip());
                    back.push((Loc::Seg(0), Expr::Intrin("__int_es".into(), vec![at.clone(), old], 2)));
                }
                let ret = self.var(Loc::Gpr(RAX));
                self.cur.push(Stmt::Call(Call { va: ins.ip(), target: Expr::c(ins.immediate(0), 2), callee: None, args, arg_locs: locs,
                    ret: Some(ret), fret: None, ret2: None, resolved: true, written: 0, arg_types: vec![super::abi::word(); n] }));
                self.written = 0;
                for (loc, e) in back { self.assign(loc, e); }
                let f = Expr::Intrin("__int_flags".into(), vec![at], 1);
                self.flags(FlagOp::Sahf, f, Expr::c(0, 1), Expr::c(0, 1), 1);
            }
            M::Int => self.asm(ins),
            // string compares: one element, or `repe`/`repne` (strlen,
            // memcmp, memchr inline): the elements compared counted by
            // `__repne_scasb(p, al, cx)`… (the direction flag is clear)
            M::Scasb | M::Scasw | M::Cmpsb | M::Cmpsw if self.abi.ptr() <= 4 && ins.op_count() >= 1
                && matches!(ins.op_kind(ins.op_count() - 1), OpKind::MemoryESDI | OpKind::MemoryESEDI | OpKind::MemorySegSI | OpKind::MemorySegESI) => {
                let p = self.abi.ptr();
                let sz: u8 = if matches!(m, M::Scasb | M::Cmpsb) { 1 } else { 2 };
                let scas = matches!(m, M::Scasb | M::Scasw);
                let di = self.read_gpr(RDI, p, false);
                let si = self.read_gpr(RSI, p, false);
                let acc = self.read_gpr(RAX, sz, false);
                let rep = ins.has_repe_prefix() || ins.has_repne_prefix();
                let (a, b) = if rep {
                    let cnt = self.read_gpr(RCX, p, false);
                    let name = format!("__rep{}_{}{}", if ins.has_repne_prefix() { "ne" } else { "e" }, if scas { "scas" } else { "cmps" }, if sz == 1 { "b" } else { "w" });
                    let (dst, src) = (self.str_dst(di.clone(), ins), self.str_src(si.clone(), ins));
                    let args = if scas { vec![dst, acc.clone(), cnt.clone()] } else { vec![src, dst, cnt.clone()] };
                    let n = self.intrinsic_value(&name, args, ins.ip(), p);
                    let bytes = if sz == 1 { n.clone() } else { Expr::bin(BinOp::Mul, n.clone(), Expr::c(sz as u64, p), p) };
                    let di2 = self.tmp(Expr::bin(BinOp::Add, di, bytes.clone(), p), p);
                    let si2 = self.tmp(Expr::bin(BinOp::Add, si, bytes, p), p);
                    self.assign(Loc::Gpr(RCX), Expr::bin(BinOp::Sub, cnt, n.clone(), p));
                    self.assign(Loc::Gpr(RDI), di2.clone());
                    if !scas { self.assign(Loc::Gpr(RSI), si2.clone()); }
                    // the flags of the last compare (none when cx was 0)
                    let last_d = Expr::bin(BinOp::Sub, di2, Expr::c(sz as u64, p), p);
                    let last_d = self.str_dst(last_d, ins);
                    let b = self.tmp(Expr::Load(bx(last_d), sz), sz);
                    let a = if scas { acc } else {
                        let last_s = Expr::bin(BinOp::Sub, si2, Expr::c(sz as u64, p), p);
                        let last_s = self.str_src(last_s, ins);
                        self.tmp(Expr::Load(bx(last_s), sz), sz)
                    };
                    let old = Expr::Var(self.var(Loc::Flags));
                    let new = Expr::Flags(FlagOp::Sub, bx(a.clone()), bx(b.clone()), bx(Expr::bin(BinOp::Sub, a, b, sz)), sz);
                    self.assign(Loc::Flags, Expr::Select(bx(Expr::cmp(Cc::Ne, n, Expr::c(0, p), p)), bx(new), bx(old), 8));
                    return;
                } else {
                    let dst = self.str_dst(di.clone(), ins);
                    let b = self.tmp(Expr::Load(bx(dst), sz), sz);
                    let a = if scas { acc } else { let src = self.str_src(si.clone(), ins); self.tmp(Expr::Load(bx(src), sz), sz) };
                    self.assign(Loc::Gpr(RDI), Expr::bin(BinOp::Add, di, Expr::c(sz as u64, p), p));
                    if !scas { self.assign(Loc::Gpr(RSI), Expr::bin(BinOp::Add, si, Expr::c(sz as u64, p), p)); }
                    (a, b)
                };
                let r = Expr::bin(BinOp::Sub, a.clone(), b.clone(), sz);
                self.flags(FlagOp::Sub, a, b, r, sz);
            }
            _ if ins.condition_code() != ConditionCode::None && (format!("{m:?}").starts_with("Set") || format!("{m:?}").starts_with("Cmov")) => {
                let c = self.cond(ins.condition_code());
                if format!("{m:?}").starts_with("Set") {
                    self.write_op(ins, 0, Expr::Ext(false, bx(c), 1, w0), w0);
                } else {
                    let a = self.read_op(ins, 0, w0);
                    let b = self.read_op(ins, 1, w0);
                    // cmov with a 32-bit destination zero-extends even when not taken
                    self.write_op(ins, 0, Expr::Select(bx(c), bx(b), bx(a), w0), w0);
                }
            }
            _ if ins.has_lock_prefix() && self.atomic(ins) => {}
            // the bit index is taken modulo the width; `bt [mem], reg` is a bit
            // string (the index may leave the operand): left opaque
            M::Bt if ins.op0_kind() == OpKind::Register || ins.op_kind(1) != OpKind::Register => {
                let w = w0;
                let a = self.read_op(ins, 0, w);
                let n = self.read_op(ins, 1, 1);
                let pos = match n { Expr::Const(c, _) => Expr::c(c & (w as u64 * 8 - 1), 1), n => Expr::bin(BinOp::And, n, Expr::c(w as u64 * 8 - 1, 1), 1) };
                self.flags(FlagOp::Bt, a.clone(), pos, a, w);
            }
            // bit set / reset / complement: register, or memory with a constant bit
            M::Bts | M::Btr | M::Btc if !ins.has_lock_prefix() && (ins.op0_kind() == OpKind::Register || ins.op_kind(1) != OpKind::Register) => {
                let w = w0;
                let a = self.read_op(ins, 0, w);
                let n = self.read_op(ins, 1, 1);
                let pos = match n { Expr::Const(c, _) => Expr::c(c & (w as u64 * 8 - 1), 1), n => Expr::bin(BinOp::And, n, Expr::c(w as u64 * 8 - 1, 1), 1) };
                let bit = Expr::bin(BinOp::Shl, Expr::c(1, w), pos.clone(), w);
                let r = match m {
                    M::Bts => Expr::bin(BinOp::Or, a.clone(), bit, w),
                    M::Btr => Expr::bin(BinOp::And, a.clone(), Expr::Un(UnOp::Not, bx(bit), w), w),
                    _ => Expr::bin(BinOp::Xor, a.clone(), bit, w),
                };
                let r = self.tmp(r, w);
                self.flags(FlagOp::Bt, a.clone(), pos, a, w);
                self.write_op(ins, 0, r, w);
            }
            M::Vzeroupper | M::Vzeroall => {}
            M::Stmxcsr if ins.op0_kind() == OpKind::Memory => {
                let v = self.intrinsic_value("_mm_getcsr", vec![], ins.ip(), 4);
                self.write_op(ins, 0, v, 4);
            }
            M::Ldmxcsr if ins.op0_kind() == OpKind::Memory => {
                let v = self.read_op(ins, 0, 4);
                self.intrinsic_call("_mm_setcsr", vec![v], ins.ip());
            }
            M::Bswap => {
                let a = self.read_op(ins, 0, w0);
                self.write_op(ins, 0, Expr::Un(UnOp::BSwap, bx(a), w0), w0);
            }
            M::Popcnt | M::Tzcnt | M::Lzcnt | M::Bsf | M::Bsr => {
                let a = self.read_op(ins, 1, w0);
                let e = match m {
                    M::Popcnt => Expr::Un(UnOp::Popcnt, bx(a.clone()), w0),
                    M::Tzcnt | M::Bsf => Expr::Un(UnOp::Ctz, bx(a.clone()), w0),
                    M::Lzcnt => Expr::Un(UnOp::Clz, bx(a.clone()), w0),
                    _ => Expr::bin(BinOp::Sub, Expr::c(w0 as u64 * 8 - 1, w0), Expr::Un(UnOp::Clz, bx(a.clone()), w0), w0),
                };
                // bsf/bsr of zero leave the destination as it was (what the
                // processors do; MSVC's memchr relies on it)
                let e = if matches!(m, M::Bsf | M::Bsr) {
                    let old = self.read_op(ins, 0, w0);
                    Expr::Select(bx(Expr::cmp(Cc::Ne, a.clone(), Expr::c(0, w0), w0)), bx(e), bx(old), w0)
                } else { e };
                let r = self.tmp(e, w0);
                self.flags(if matches!(m, M::Bsf | M::Bsr) { FlagOp::Logic } else { FlagOp::Other }, a.clone(), Expr::c(0, w0), a, w0);
                self.write_op(ins, 0, r, w0);
            }
            M::Stosb | M::Stosw | M::Stosd | M::Stosq if ins.has_rep_prefix() => {
                let sz = match m { M::Stosb => 1, M::Stosw => 2, M::Stosd => 4, _ => 8 };
                let p = self.abi.ptr();
                let dst = self.read_gpr(RDI, p, false);
                let val = self.read_gpr(RAX, sz, false);
                let cnt = self.read_gpr(RCX, p, false);
                let bytes = if sz == 1 { cnt.clone() } else { Expr::bin(BinOp::Mul, cnt.clone(), Expr::c(sz as u64, p), p) };
                let name = if sz == 1 { "memset" } else { "__stos_n" };
                let to = self.str_dst(dst.clone(), ins);
                // (x86-16: 0x8000 words are 0x10000 bytes)
                let size = if p == 2 && sz > 1 { Expr::bin(BinOp::Mul, Expr::Ext(false, bx(cnt.clone()), 2, 4), Expr::c(sz as u64, 4), 4) } else { bytes.clone() };
                let args = if sz == 1 { vec![to, val, bytes.clone()] } else if p == 2 { vec![to, val, size] } else { vec![to, val, cnt.clone()] };
                let name = if p == 2 && sz > 1 { "__stos_bytes" } else { name };
                self.intrinsic_call(name, args, ins.ip());
                self.assign(Loc::Gpr(RDI), Expr::bin(BinOp::Add, dst, bytes, p));
                self.assign(Loc::Gpr(RCX), Expr::c(0, p));
            }
            M::Movsb | M::Movsw | M::Movsd | M::Movsq if ins.has_rep_prefix() && ins.op_count() == 2 && matches!(ins.op_kind(0), OpKind::MemoryESRDI | OpKind::MemoryESEDI | OpKind::MemoryESDI) => {
                let sz = match m { M::Movsb => 1, M::Movsw => 2, M::Movsd => 4, _ => 8 };
                let p = self.abi.ptr();
                let dst = self.read_gpr(RDI, p, false);
                let src = self.read_gpr(RSI, p, false);
                let cnt = self.read_gpr(RCX, p, false);
                let bytes = if sz == 1 { cnt.clone() } else { Expr::bin(BinOp::Mul, cnt.clone(), Expr::c(sz as u64, p), p) };
                let (to, from) = (self.str_dst(dst.clone(), ins), self.str_src(src.clone(), ins));
                let size = if p == 2 && sz > 1 { Expr::bin(BinOp::Mul, Expr::Ext(false, bx(cnt), 2, 4), Expr::c(sz as u64, 4), 4) } else { bytes.clone() };
                // (x86-16 `rep movsw`: word by word, which an overlapping copy shows)
                self.intrinsic_call(if p == 2 && sz == 2 { "__movsw" } else { "memcpy" }, vec![to, from, size], ins.ip());
                self.assign(Loc::Gpr(RDI), Expr::bin(BinOp::Add, dst, bytes.clone(), p));
                self.assign(Loc::Gpr(RSI), Expr::bin(BinOp::Add, src, bytes, p));
                self.assign(Loc::Gpr(RCX), Expr::c(0, p));
            }
            M::Sahf => {
                let ah = self.read_gpr(RAX, 1, true);
                self.flags(FlagOp::Sahf, ah, Expr::c(0, 1), Expr::c(0, 1), 1);
            }
            // ah = SF ZF 0 AF 0 PF 1 CF (AF taken as 0)
            M::Lahf => {
                let bit = |l: &mut Self, cc: ConditionCode, k: u64| Expr::bin(BinOp::Shl, Expr::Ext(false, bx(l.cond(cc)), 1, 1), Expr::c(k, 1), 1);
                let mut e = Expr::c(2, 1);
                for (cc, k) in [(ConditionCode::s, 7), (ConditionCode::e, 6), (ConditionCode::p, 2), (ConditionCode::b, 0)] {
                    let b = bit(self, cc, k);
                    e = Expr::bin(BinOp::Or, e, b, 1);
                }
                let t = self.tmp(e, 1);
                self.write_gpr(Register::AH, t);
            }
            _ if is_x87(ins) => {
                if !self.x87(ins) { self.asm(ins); }
            }
            _ => {
                if !self.sse(ins) { self.asm(ins); }
            }
        }
    }

    /// One x87 instruction on the registers by depth (`Loc::Fpu`); false
    /// when not modelled (the depth unknown, an 80-bit operand…).
    fn x87(&mut self, ins: &Instruction) -> bool {
        use Mnemonic as M;
        let Some(d) = self.fpu else { return false };
        let Some((need, _, _)) = x87_effect(ins) else { return false };
        if need > d { return false; }
        let m = ins.mnemonic();
        let st = |i: i8| Loc::Fpu((d - 1 - i) as u8);
        let reg = |k: u32| ins.op_register(k).number() as i8;
        let mem = (0..ins.op_count()).any(|k| ins.op_kind(k) == OpKind::Memory);
        let regs = (0..ins.op_count()).filter(|&k| ins.op_kind(k) == OpKind::Register).count();
        let dbl = |x: f64| Expr::c(x.to_bits(), 8);
        // a memory operand as a double: float, double, or integer
        let load = |l: &mut Self, int: bool| -> Expr {
            let w = mem_w(ins);
            let a = l.addr(ins);
            let v = l.tmp(Expr::Load(bx(a), w), w);
            if int { Expr::Un(UnOp::SIToF, bx(v), 8) } else if w == 4 { Expr::Un(UnOp::FConv, bx(v), 8) } else { v }
        };
        let cw = |l: &mut Self| if l.uses_cw { Expr::Var(l.var(Loc::Fpu(FPU_CW))) } else { Expr::c(0x27f, 2) };
        let get = |l: &mut Self, i: i8| Expr::Var(l.var(st(i)));
        match m {
            M::Wait | M::Fnclex => {}
            M::Fld | M::Fild | M::Fld1 | M::Fldz => {
                let v = match m {
                    M::Fld1 => dbl(1.0),
                    M::Fldz => dbl(0.0),
                    _ if mem => load(self, m == M::Fild),
                    _ => get(self, reg(0)),
                };
                let t = self.tmp(v, 8);
                self.assign(Loc::Fpu(d as u8), t);
            }
            M::Fst | M::Fstp => {
                let top = get(self, 0);
                if mem {
                    let w = mem_w(ins);
                    let a = self.addr(ins);
                    let v = if w == 4 { Expr::Un(UnOp::FConv, bx(top), 4) } else { top };
                    self.cur.push(Stmt::Store(a, v, w));
                } else if reg(0) != 0 {
                    self.assign(st(reg(0)), top);
                }
            }
            M::Fist | M::Fistp | M::Fisttp => {
                let w = mem_w(ins);
                let top = get(self, 0);
                let v = if m == M::Fisttp { Expr::Un(UnOp::FToSI, bx(top), w) } else { let c = cw(self); Expr::Intrin("__fist".into(), vec![top, c], w) };
                let t = self.tmp(v, w);
                let a = self.addr(ins);
                self.cur.push(Stmt::Store(a, t, w));
            }
            M::Fchs | M::Fabs | M::Fsqrt => {
                let op = match m { M::Fchs => UnOp::FNeg, M::Fabs => UnOp::FAbs, _ => UnOp::FSqrt };
                let top = get(self, 0);
                let t = self.tmp(Expr::Un(op, bx(top), 8), 8);
                self.assign(st(0), t);
            }
            M::Frndint => {
                let top = get(self, 0);
                let c = cw(self);
                let t = self.tmp(Expr::Intrin("__frndint".into(), vec![top, c], 8), 8);
                self.assign(st(0), t);
            }
            M::Fxch => {
                let i = if regs == 2 { reg(1).max(reg(0)) } else { 1 };
                let (a, b) = (get(self, 0), get(self, i));
                let (ta, tb) = (self.tmp(a, 8), self.tmp(b, 8));
                self.assign(st(0), tb);
                self.assign(st(i), ta);
            }
            M::Fadd | M::Faddp | M::Fiadd | M::Fsub | M::Fsubp | M::Fisub | M::Fsubr | M::Fsubrp | M::Fisubr
            | M::Fmul | M::Fmulp | M::Fimul | M::Fdiv | M::Fdivp | M::Fidiv | M::Fdivr | M::Fdivrp | M::Fidivr => {
                let name = format!("{m:?}");
                let op = if name.contains("add") { BinOp::FAdd } else if name.contains("sub") { BinOp::FSub } else if name.contains("mul") { BinOp::FMul } else { BinOp::FDiv };
                let rev = name.ends_with('r') || name.ends_with("rp");
                let (dst, src) = if mem {
                    (0, load(self, name.starts_with("Fi")))
                } else {
                    let (a, b) = if regs == 2 { (reg(0), reg(1)) } else { (1, 0) };
                    (a, get(self, b))
                };
                let x = get(self, dst);
                let (x, y) = if rev { (src, x) } else { (x, src) };
                let t = self.tmp(Expr::bin(op, x, y, 8), 8);
                self.assign(st(dst), t);
            }
            M::Fcomi | M::Fcomip | M::Fucomi | M::Fucomip => {
                let (a, b) = (get(self, 0), get(self, if regs == 2 { reg(1) } else { 1 }));
                self.flags(FlagOp::FCmp, a, b, Expr::c(0, 8), 8);
            }
            M::Fcom | M::Fcomp | M::Fucom | M::Fucomp | M::Fcompp | M::Fucompp | M::Ftst | M::Ficom | M::Ficomp => {
                let a = get(self, 0);
                let b = match m {
                    M::Ftst => dbl(0.0),
                    _ if mem => load(self, matches!(m, M::Ficom | M::Ficomp)),
                    M::Fcompp | M::Fucompp => get(self, 1),
                    _ => get(self, if regs == 2 { reg(1) } else { 1 }),
                };
                let (ta, tb) = (self.tmp(a, 8), self.tmp(b, 8));
                let c = |cc: Cc| Expr::cmp(cc, ta.clone(), tb.clone(), 8);
                let (lt, eq, uno) = (c(Cc::FLt), c(Cc::FEq), c(Cc::FUno));
                let bit = |b: Expr, k: u64| Expr::bin(BinOp::Shl, Expr::Ext(false, bx(b), 1, 2), Expr::c(k, 1), 2);
                let c0 = bit(Expr::LOr(bx(lt), bx(uno.clone())), 8);
                let c2 = bit(uno.clone(), 10);
                let c3 = bit(Expr::LOr(bx(eq), bx(uno)), 14);
                let e = Expr::bin(BinOp::Or, Expr::bin(BinOp::Or, c0, c2, 2), c3, 2);
                let t = self.tmp(e, 2);
                self.assign(Loc::Fpu(FPU_CC), t);
            }
            // the condition codes and TOP (which the depth gives)
            M::Fnstsw | M::Fstsw => {
                let cc = Expr::Var(self.var(Loc::Fpu(FPU_CC)));
                let v = Expr::bin(BinOp::Or, Expr::bin(BinOp::And, cc, Expr::c(0x4500, 2), 2), Expr::c((((8 - d) & 7) as u64) << 11, 2), 2);
                let t = self.tmp(v, 2);
                if mem { let a = self.addr(ins); self.cur.push(Stmt::Store(a, t, 2)); } else { self.write_gpr(Register::AX, t); }
            }
            M::Fldcw => {
                let a = self.addr(ins);
                let v = self.tmp(Expr::Load(bx(a), 2), 2);
                self.assign(Loc::Fpu(FPU_CW), v);
            }
            M::Fnstcw | M::Fstcw => {
                let v = cw(self);
                let a = self.addr(ins);
                self.cur.push(Stmt::Store(a, v, 2));
            }
            _ => return false,
        }
        true
    }

    /// Scalar SSE and generic vector operations. False when not handled.
    fn sse(&mut self, ins: &Instruction) -> bool {
        use Mnemonic as M;
        let m = ins.mnemonic();
        let is_x = |i: u32| ins.op_kind(i) == OpKind::Register && (ins.op_register(i).is_xmm());
        let scalar_w = |m: M| -> u8 { let s = format!("{m:?}"); if s.ends_with("sd") || s.ends_with("Sd") { 8 } else { 4 } };
        match m {
            M::Movss | M::Movsd if ins.op_count() == 2 && (is_x(0) || is_x(1)) => {
                let w = scalar_w(m);
                let v = self.read_op(ins, 1, w);
                if is_x(0) && is_x(1) {
                    // between registers only the low lane is replaced: a merge,
                    // which `opt::scalar_merges` drops when nothing reads the rest
                    if ins.op_register(0) == ins.op_register(1) { return true; }
                    let old = self.read_op(ins, 0, 16);
                    let name = if w == 8 { "__movsd" } else { "__movss" };
                    self.write_op(ins, 0, Expr::Intrin(name.into(), vec![old, v], 16), 16);
                } else {
                    self.write_op(ins, 0, v, w);
                }
                true
            }
            M::Movaps | M::Movapd | M::Movups | M::Movupd | M::Movdqa | M::Movdqu | M::Vmovaps | M::Vmovups | M::Vmovdqa | M::Vmovdqu => {
                if ins.op_count() != 2 { return false; }
                let w = if ins.op_kind(0) == OpKind::Register { ins.op_register(0).size() as u8 } else { mem_w(ins) };
                let v = self.read_op(ins, 1, w);
                self.write_op(ins, 0, v, w);
                true
            }
            M::Movd | M::Movq | M::Vmovd | M::Vmovq => {
                if ins.op_count() != 2 { return false; }
                let w = if m == M::Movd || m == M::Vmovd { 4 } else { 8 };
                let v = self.read_op(ins, 1, w);
                let src_x = is_x(1);
                let dst_x = is_x(0);
                let v = match (src_x, dst_x) {
                    (true, false) => Expr::Un(UnOp::FToBits, bx(v), w),
                    (false, true) => Expr::Un(UnOp::BitsToF, bx(v), w),
                    _ => v,
                };
                self.write_op(ins, 0, v, w);
                true
            }
            M::Addss | M::Addsd | M::Subss | M::Subsd | M::Mulss | M::Mulsd | M::Divss | M::Divsd | M::Minss | M::Minsd | M::Maxss | M::Maxsd => {
                let w = scalar_w(m);
                let a = self.read_op(ins, 0, w);
                let b = self.read_op(ins, 1, w);
                let s = format!("{m:?}");
                let op = match &s[..3] { "Add" => BinOp::FAdd, "Sub" => BinOp::FSub, "Mul" => BinOp::FMul, "Div" => BinOp::FDiv, "Min" => BinOp::FMin, _ => BinOp::FMax };
                self.write_op(ins, 0, Expr::bin(op, a, b, w), w);
                true
            }
            M::Sqrtss | M::Sqrtsd => {
                let w = scalar_w(m);
                let b = self.read_op(ins, 1, w);
                self.write_op(ins, 0, Expr::Un(UnOp::FSqrt, bx(b), w), w);
                true
            }
            M::Cvtsi2sd | M::Cvtsi2ss => {
                let wi = self.op_w(ins, 1);
                let wf = if m == M::Cvtsi2sd { 8 } else { 4 };
                let b = self.read_op(ins, 1, wi);
                let e = Expr::Un(UnOp::SIToF, bx(b), wf);
                self.write_op(ins, 0, e, wf);
                true
            }
            M::Cvttsd2si | M::Cvttss2si | M::Cvtsd2si | M::Cvtss2si => {
                let wf = if matches!(m, M::Cvttsd2si | M::Cvtsd2si) { 8 } else { 4 };
                let b = self.read_op(ins, 1, wf);
                let wi = self.op_w(ins, 0);
                let e = if matches!(m, M::Cvttsd2si | M::Cvttss2si) { Expr::Un(UnOp::FToSI, bx(b), wi) } else { Expr::Intrin("__round_to_int".into(), vec![b], wi) };
                self.write_op(ins, 0, e, wi);
                true
            }
            M::Cvtss2sd | M::Cvtsd2ss => {
                let (wi, wo) = if m == M::Cvtss2sd { (4, 8) } else { (8, 4) };
                let b = self.read_op(ins, 1, wi);
                self.write_op(ins, 0, Expr::Un(UnOp::FConv, bx(b), wo), wo);
                true
            }
            M::Ucomiss | M::Ucomisd | M::Comiss | M::Comisd => {
                let w = scalar_w(m);
                let a = self.read_op(ins, 0, w);
                let b = self.read_op(ins, 1, w);
                self.flags(FlagOp::FCmp, a.clone(), b, a, w);
                true
            }
            M::Xorps | M::Xorpd | M::Pxor | M::Vxorps | M::Vxorpd | M::Vpxor
                if ins.op_count() >= 2 && is_x(0) && is_x(ins.op_count() - 1) && ins.op_register(ins.op_count() - 2) == ins.op_register(ins.op_count() - 1) => {
                let w = ins.op_register(0).size() as u8;
                self.write_op(ins, 0, Expr::c(0, w.min(8)), w);
                true
            }
            // sign-mask idioms: and with 0x7fff… is fabs, xor with 0x8000… is negation
            M::Andps | M::Andpd | M::Xorps | M::Xorpd | M::Vandps | M::Vandpd | M::Vxorps | M::Vxorpd
                if is_x(0) && ins.op_kind(ins.op_count() - 1) == OpKind::Memory && ins.is_ip_rel_memory_operand() => {
                let Some(mask) = self.img_qword(ins.ip_rel_memory_address()) else { return false };
                let and = matches!(m, M::Andps | M::Andpd | M::Vandps | M::Vandpd);
                let w = if mask == 0x7fff_ffff_ffff_ffff || mask == 0x8000_0000_0000_0000 { 8 }
                    else if mask as u32 == 0x7fff_ffff || mask as u32 == 0x8000_0000 { 4 } else { return false };
                let low = if w == 8 { mask } else { mask & 0xffff_ffff };
                let src_i = ins.op_count() - 2;
                let x = self.read_op(ins, src_i, w);
                let e = match (and, low) {
                    (true, 0x7fff_ffff_ffff_ffff) | (true, 0x7fff_ffff) => Expr::Un(UnOp::FAbs, bx(x), w),
                    (false, 0x8000_0000_0000_0000) | (false, 0x8000_0000) => Expr::Un(UnOp::FNeg, bx(x), w),
                    _ => return false,
                };
                self.write_op(ins, 0, e, w);
                true
            }
            // AVX scalar forms: dst = src1 op src2
            M::Vaddss | M::Vaddsd | M::Vsubss | M::Vsubsd | M::Vmulss | M::Vmulsd | M::Vdivss | M::Vdivsd
            | M::Vminss | M::Vminsd | M::Vmaxss | M::Vmaxsd if ins.op_count() == 3 => {
                let w = scalar_w(m);
                let a = self.read_op(ins, 1, w);
                let b = self.read_op(ins, 2, w);
                let s = format!("{m:?}");
                let op = match &s[1..4] { "Add" => BinOp::FAdd, "Sub" => BinOp::FSub, "Mul" => BinOp::FMul, "Div" => BinOp::FDiv, "Min" => BinOp::FMin, _ => BinOp::FMax };
                self.write_op(ins, 0, Expr::bin(op, a, b, w), w);
                true
            }
            M::Vmovss | M::Vmovsd if (is_x(0) || is_x(1)) => {
                let w = scalar_w(m);
                let v = self.read_op(ins, ins.op_count() - 1, w);
                if ins.op_count() == 3 {
                    // vmovsd x0, x1, x2: low lane of x2, the rest of x1
                    let old = self.read_op(ins, 1, 16);
                    let name = if w == 8 { "__movsd" } else { "__movss" };
                    self.write_op(ins, 0, Expr::Intrin(name.into(), vec![old, v], 16), 16);
                } else {
                    self.write_op(ins, 0, v, w);
                }
                true
            }
            M::Vsqrtss | M::Vsqrtsd if ins.op_count() == 3 => {
                let w = scalar_w(m);
                let b = self.read_op(ins, 2, w);
                self.write_op(ins, 0, Expr::Un(UnOp::FSqrt, bx(b), w), w);
                true
            }
            M::Vcvtsi2sd | M::Vcvtsi2ss if ins.op_count() == 3 => {
                let wi = self.op_w(ins, 2);
                let wf = if m == M::Vcvtsi2sd { 8 } else { 4 };
                let b = self.read_op(ins, 2, wi);
                self.write_op(ins, 0, Expr::Un(UnOp::SIToF, bx(b), wf), wf);
                true
            }
            M::Vcvtss2sd | M::Vcvtsd2ss if ins.op_count() == 3 => {
                let (wi, wo) = if m == M::Vcvtss2sd { (4, 8) } else { (8, 4) };
                let b = self.read_op(ins, 2, wi);
                self.write_op(ins, 0, Expr::Un(UnOp::FConv, bx(b), wo), wo);
                true
            }
            M::Vcvttsd2si | M::Vcvttss2si => {
                let wf = if m == M::Vcvttsd2si { 8 } else { 4 };
                let b = self.read_op(ins, 1, wf);
                let wi = self.op_w(ins, 0);
                self.write_op(ins, 0, Expr::Un(UnOp::FToSI, bx(b), wi), wi);
                true
            }
            M::Vucomiss | M::Vucomisd | M::Vcomiss | M::Vcomisd => {
                let w = scalar_w(m);
                let a = self.read_op(ins, 0, w);
                let b = self.read_op(ins, 1, w);
                self.flags(FlagOp::FCmp, a.clone(), b, a, w);
                true
            }
            _ => {
                // any other vector instruction with explicit operands only:
                // dst = __op(srcs)
                let s = format!("{m:?}");
                let vector = (0..ins.op_count()).any(|i| ins.op_kind(i) == OpKind::Register && (ins.op_register(i).is_xmm() || ins.op_register(i).is_ymm()));
                if !vector || ins.op_count() < 2 { return false; }
                let used = self.info.info(ins).used_registers().len();
                let explicit = (0..ins.op_count()).filter(|&i| ins.op_kind(i) == OpKind::Register).count()
                    + if (0..ins.op_count()).any(|i| ins.op_kind(i) == OpKind::Memory) { (ins.memory_base() != Register::None) as usize + (ins.memory_index() != Register::None) as usize } else { 0 };
                if used > explicit + 1 { return false; }
                // every general or vector register it touches is an operand
                // (`pblendvb xmm1, xmm2` reads xmm0: opaque)
                let mut regs: Vec<Register> = (0..ins.op_count()).filter(|&i| ins.op_kind(i) == OpKind::Register).map(|i| ins.op_register(i).full_register()).collect();
                if (0..ins.op_count()).any(|i| ins.op_kind(i) == OpKind::Memory) { regs.push(ins.memory_base().full_register()); regs.push(ins.memory_index().full_register()); }
                if self.info.info(ins).used_registers().iter().any(|u| { let r = u.register(); (r.is_gpr() || r.is_xmm() || r.is_ymm() || r.is_zmm()) && !regs.contains(&r.full_register()) }) { return false; }
                // an implicit result (`pcmpistri` writes ecx) or flags: opaque
                let op0 = if ins.op0_kind() == OpKind::Register { ins.op0_register().full_register() } else { Register::None };
                let hidden = self.info.info(ins).used_registers().iter().any(|u| {
                    matches!(u.access(), OpAccess::Write | OpAccess::CondWrite | OpAccess::ReadWrite | OpAccess::ReadCondWrite) && u.register().full_register() != op0
                });
                if hidden || ins.rflags_modified() != 0 { return false; }
                let w = self.op_w(ins, 0);
                let dst_written = matches!(self.info.info(ins).op0_access(), OpAccess::Write | OpAccess::ReadWrite | OpAccess::CondWrite | OpAccess::ReadCondWrite);
                let mut args = Vec::new();
                let first = if dst_written && matches!(self.info.info(ins).op0_access(), OpAccess::Write) { 1 } else { 0 };
                for i in first..ins.op_count() { let wi = self.op_w(ins, i); args.push(self.read_op(ins, i, wi)); }
                let e = Expr::Intrin(format!("__{}", s.to_lowercase()), args, w);
                if dst_written { self.write_op(ins, 0, e, w); } else { self.cur.push(Stmt::Asm { text: s.to_lowercase(), uses: vec![e], defs: vec![], mem: false }); }
                true
            }
        }
    }
}
