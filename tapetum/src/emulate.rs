//! Minimal x86-64 interpreter: registers, flags, stack, memory overlay
//! (writes never touch the mapped image), a practical instruction subset,
//! call logging and optional instruction trace. Stops on unsupported
//! instructions — it is an analysis aid, not a virtual machine.

use crate::image::Image;
use iced_x86::{Decoder, DecoderOptions, Instruction, Mnemonic, OpKind, Register};
use std::collections::BTreeMap;

pub struct EmuState {
    pub regs: [u64; 16], // indexed by iced Register - RAX
    pub rip: u64,
    pub eflags_zf: bool,
    pub eflags_sf: bool,
    pub eflags_cf: bool,
    pub eflags_of: bool,
    pub stack: Vec<u64>, // pushes
    pub overlay: BTreeMap<u64, u8>,
    pub call_log: Vec<(u64, u64)>, // (call_va, target)
    pub trace: Option<Vec<String>>,
    pub vector_skipped: usize, // SSE/AVX instructions stepped over
}

fn ridx(r: Register) -> usize {
    (r as u32 - Register::RAX as u32) as usize
}

const REG_ORDER: [&str; 16] = [
    "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "r8", "r9", "r10", "r11", "r12",
    "r13", "r14", "r15",
];

/// Memory operand size in bytes for the common sizes.
fn mem_size_bytes(ins: &Instruction) -> usize {
    use iced_x86::MemorySize as M;
    match ins.memory_size() {
        M::UInt8 | M::Int8 => 1,
        M::UInt16 | M::Int16 => 2,
        M::UInt32 | M::Int32 | M::Float32 => 4,
        M::UInt64 | M::Int64 | M::Float64 => 8,
        _ => ins.memory_size().size(),
    }
}

impl EmuState {
    pub fn new(entry: u64, trace: bool) -> EmuState {
        EmuState {
            regs: [0; 16],
            rip: entry,
            eflags_zf: false,
            eflags_sf: false,
            eflags_cf: false,
            eflags_of: false,
            stack: Vec::new(),
            overlay: BTreeMap::new(),
            call_log: Vec::new(),
            trace: if trace { Some(Vec::new()) } else { None },
            vector_skipped: 0,
        }
    }

    fn read_mem(&self, img: &Image, addr: u64, size: usize) -> Option<u64> {
        let mut v = 0u64;
        for i in 0..size {
            let a = addr + i as u64;
            let b = match self.overlay.get(&a) {
                Some(x) => *x,
                None => {
                    let rva = (a - img.image_base) as usize;
                    *img.rva_slice(rva, 1)?.first()?
                }
            };
            v |= (b as u64) << (8 * i);
        }
        Some(v)
    }

    fn write_mem(&mut self, addr: u64, size: usize, value: u64) {
        for i in 0..size {
            self.overlay.insert(addr + i as u64, (value >> (8 * i)) as u8);
        }
    }

    /// Register slot for the 64-bit parent of r, or None for
    /// non-general-purpose registers.
    fn slot(r: Register) -> Option<usize> {
        let full = r.full_register();
        let v = full as u32;
        if v >= Register::RAX as u32 && v <= Register::R15 as u32 {
            Some((v - Register::RAX as u32) as usize)
        } else {
            None
        }
    }

    fn read_op(&self, img: &Image, ins: &Instruction, i: u32) -> Option<u64> {
        match ins.op_kind(i) {
            OpKind::Register => {
                let r = ins.op_register(i);
                let size = r.info().size(); // bytes
                let slot = Self::slot(r)?;
                Some(match size {
                    8 => self.regs[slot],
                    4 => self.regs[slot] & 0xffff_ffff,
                    2 => self.regs[slot] & 0xffff,
                    1 => self.regs[slot] & 0xff,
                    _ => return None,
                })
            }
            OpKind::Immediate64
            | OpKind::Immediate32
            | OpKind::Immediate16
            | OpKind::Immediate8
            | OpKind::Immediate8to64
            | OpKind::Immediate32to64
            | OpKind::Immediate8to32
            | OpKind::Immediate8to16 => Some(ins.immediate(i) as u64),
            OpKind::Memory => {
                let addr = self.effective_addr(img, ins)?;
                let size = mem_size_bytes(ins); // bytes (1,2,4,8)
                self.read_mem(img, addr, size)
            }
            _ => None,
        }
    }

    fn write_op(&mut self, img: &Image, ins: &Instruction, i: u32, value: u64) -> Option<()> {
        match ins.op_kind(i) {
            OpKind::Register => {
                let r = ins.op_register(i);
                let size = r.info().size();
                let slot = Self::slot(r)?;
                self.regs[slot] = match size {
                    8 => value,
                    4 => value & 0xffff_ffff, // 32-bit writes zero-extend
                    2 => (self.regs[slot] & !0xffff) | (value & 0xffff),
                    1 => (self.regs[slot] & !0xff) | (value & 0xff),
                    _ => return None,
                };
                Some(())
            }
            OpKind::Memory => {
                let addr = self.effective_addr(img, ins)?;
                let size = mem_size_bytes(ins);
                self.write_mem(addr, size, value);
                Some(())
            }
            _ => None,
        }
    }

    fn effective_addr(&self, img: &Image, ins: &Instruction) -> Option<u64> {
        let base = ins.memory_base();
        let index = ins.memory_index();
        let mut addr = 0u64;
        if base == Register::RIP {
            // displacement already absolute (iced folds RIP)
            addr = ins.memory_displacement64();
        } else {
            if base != Register::None {
                if (base as u32) < Register::RAX as u32 || (base as u32) > Register::R15 as u32 {
                    return None;
                }
                addr = addr.wrapping_add(self.regs[ridx(base)]);
            }
            if index != Register::None {
                if (index as u32) < Register::RAX as u32 || (index as u32) > Register::R15 as u32 {
                    return None;
                }
                addr = addr.wrapping_add(
                    self.regs[ridx(index)].wrapping_mul(ins.memory_index_scale() as u64),
                );
            }
            addr = addr.wrapping_add(ins.memory_displacement64());
        }
        let _ = img;
        Some(addr)
    }

    fn set_logic_flags(&mut self, result: u64) {
        self.eflags_zf = result == 0;
        self.eflags_sf = (result as i64) < 0;
        self.eflags_cf = false;
        self.eflags_of = false;
    }

    fn set_arith_flags(&mut self, a: u64, b: u64, result: u64, is_sub: bool) {
        self.eflags_zf = result == 0;
        self.eflags_sf = (result >> 63) & 1 == 1;
        self.eflags_cf = if is_sub { b > a } else { result < a };
        // OF add: operands share a sign, result flips it.
        // OF sub: operands differ in sign, result flips a's sign.
        let sign = 0x8000_0000_0000_0000u64;
        self.eflags_of = if is_sub {
            ((a ^ b) & (a ^ result) & sign) != 0
        } else {
            ((a ^ result) & (b ^ result) & sign) != 0
        };
    }

    fn cond(&self, ins: &Instruction) -> Option<bool> {
        use iced_x86::ConditionCode as CC;
        Some(match ins.condition_code() {
            CC::e => self.eflags_zf,
            CC::ne => !self.eflags_zf,
            CC::b => self.eflags_cf,
            CC::ae => !self.eflags_cf,
            CC::l => self.eflags_sf != self.eflags_of,
            CC::ge => self.eflags_sf == self.eflags_of,
            CC::le => self.eflags_zf || self.eflags_sf != self.eflags_of,
            CC::g => !self.eflags_zf && self.eflags_sf == self.eflags_of,
            CC::s => self.eflags_sf,
            CC::ns => !self.eflags_sf,
            CC::a => !self.eflags_cf && !self.eflags_zf,
            CC::be => self.eflags_cf || self.eflags_zf,
            CC::o => self.eflags_of,
            CC::no => !self.eflags_of,
            _ => return None,
        })
    }
}

/// True when every register operand is a vector (XMM/YMM/ZMM) register.
fn is_vector_insn(ins: &Instruction) -> bool {
    let lo = Register::XMM0 as u32;
    let hi = Register::ZMM31 as u32;
    let mut any = false;
    for i in 0..ins.op_count() {
        if ins.op_kind(i) == OpKind::Register {
            let r = ins.op_register(i).full_register32() as u32;
            if r >= lo && r <= hi {
                any = true;
            } else if ins.op_register(i) as u32 >= Register::EAX as u32 {
                return false; // touches a GPR: not skippable
            }
        }
    }
    any
}

pub struct EmuResult {
    pub steps: usize,
    pub stopped_reason: String,
    pub final_rip: u64,
    pub rax: u64,
    pub call_log: Vec<(u64, u64)>,
    pub overlay_writes: usize,
    pub vector_skipped: usize,
    pub trace: Option<Vec<String>>,
}

/// Run up to `max_steps` instructions from `entry`, with optional initial
/// register values keyed by name ("rax", "rcx", "r8", ...).
pub fn emulate(
    img: &Image,
    entry: u64,
    max_steps: usize,
    trace: bool,
    init_regs: &BTreeMap<String, u64>,
) -> EmuResult {
    let mut st = EmuState::new(entry, trace);
    for (i, name) in REG_ORDER.iter().enumerate() {
        if let Some(v) = init_regs.get(*name) {
            st.regs[i] = *v;
        }
    }
    let sec = img.exec_sections().into_iter().find(|s| entry >= s.va_start && entry < s.va_end);
    let sec = match sec {
        Some(s) => s,
        None => {
            return EmuResult {
                steps: 0,
                stopped_reason: "entry not in an executable section".into(),
                final_rip: entry,
                rax: 0,
                call_log: vec![],
                overlay_writes: 0,
                vector_skipped: 0,
                trace: st.trace,
            }
        }
    };
    let rva0 = (sec.va_start - img.image_base) as usize;
    let sec_len = (sec.va_end - sec.va_start) as usize;
    let bytes = match img.rva_slice(rva0, sec_len) {
        Some(b) => b,
        None => b"",
    };
    let mut dec = Decoder::with_ip(64, bytes, sec.va_start, DecoderOptions::NONE);
    let mut steps = 0usize;
    let mut reason = String::from("instruction budget reached");

    while steps < max_steps {
        let pos = (st.rip - sec.va_start) as usize;
        if pos >= bytes.len() {
            reason = "rip left the executable section".into();
            break;
        }
        dec.try_set_position(pos).ok();
        let ins = dec.decode();
        if ins.code() == iced_x86::Code::INVALID {
            reason = format!("invalid instruction at {:#x}", st.rip);
            break;
        }
        steps += 1;
        let m = ins.mnemonic();
        let next = st.rip + ins.len() as u64;
        if let Some(t) = st.trace.as_mut() {
            t.push(format!("{:#x}: {:?} {}", st.rip, m, ins.len()));
        }
        match m {
            Mnemonic::Mov | Mnemonic::Movzx => {
                let v = match st.read_op(img, &ins, 1) {
                    Some(v) => v,
                    None => {
                        reason = format!("unsupported mov at {:#x}", st.rip);
                        break;
                    }
                };
                if st.write_op(img, &ins, 0, v).is_none() {
                    reason = format!("unsupported mov dst at {:#x}", st.rip);
                    break;
                }
                st.rip = next;
            }
            Mnemonic::Xor if ins.op_count() == 2
                && ins.op_kind(0) == OpKind::Register
                && ins.op_register(0) == ins.op_register(1) =>
            {
                if st.write_op(img, &ins, 0, 0).is_none() {
                    reason = "unsupported xor dst".into();
                    break;
                }
                st.set_logic_flags(0);
                st.rip = next;
            }
            Mnemonic::Movsxd | Mnemonic::Movsx => {
                let raw = match st.read_op(img, &ins, 1) {
                    Some(v) => v,
                    None => {
                        reason = format!("unsupported {m:?} src at {:#x}", st.rip);
                        break;
                    }
                };
                let src_bits: u32 = match ins.op_kind(1) {
                    OpKind::Register => (ins.op_register(1).info().size() * 8) as u32,
                    OpKind::Memory => (mem_size_bytes(&ins) * 8) as u32,
                    _ => 32,
                };
                let ext = if src_bits >= 64 {
                    raw
                } else {
                    let shift = 64 - src_bits;
                    (((raw << shift) as i64) >> shift) as u64
                };
                if st.write_op(img, &ins, 0, ext).is_none() {
                    reason = "unsupported movsxd dst".into();
                    break;
                }
                st.rip = next;
            }
            Mnemonic::Lea => {
                let addr = match st.effective_addr(img, &ins) {
                    Some(a) => a,
                    None => {
                        reason = "unsupported lea".into();
                        break;
                    }
                };
                if st.write_op(img, &ins, 0, addr).is_none() {
                    reason = "unsupported lea dst".into();
                    break;
                }
                st.rip = next;
            }
            Mnemonic::Add | Mnemonic::Sub | Mnemonic::And | Mnemonic::Or | Mnemonic::Xor
            | Mnemonic::Shl | Mnemonic::Shr => {
                let a = st.read_op(img, &ins, 0);
                let b = st.read_op(img, &ins, 1);
                let (a, b) = match (a, b) {
                    (Some(a), Some(b)) => (a, b),
                    _ => {
                        reason = format!("unsupported {m:?} operands at {:#x}", st.rip);
                        break;
                    }
                };
                let (r, is_sub) = match m {
                    Mnemonic::Add => (a.wrapping_add(b), false),
                    Mnemonic::Sub => (a.wrapping_sub(b), true),
                    Mnemonic::And => (a & b, false),
                    Mnemonic::Or => (a | b, false),
                    Mnemonic::Xor => (a ^ b, false),
                    Mnemonic::Shl => (a.wrapping_shl(b as u32), false),
                    Mnemonic::Shr => (a.wrapping_shr(b as u32), false),
                    _ => unreachable!(),
                };
                match m {
                    Mnemonic::Add | Mnemonic::Sub => st.set_arith_flags(a, b, r, is_sub),
                    _ => st.set_logic_flags(r),
                }
                if st.write_op(img, &ins, 0, r).is_none() {
                    reason = "unsupported alu dst".into();
                    break;
                }
                st.rip = next;
            }
            Mnemonic::Cmp | Mnemonic::Test => {
                let a = st.read_op(img, &ins, 0);
                let b = st.read_op(img, &ins, 1);
                let (a, b) = match (a, b) {
                    (Some(a), Some(b)) => (a, b),
                    _ => {
                        reason = format!("unsupported {m:?} at {:#x}", st.rip);
                        break;
                    }
                };
                let r = if m == Mnemonic::Cmp {
                    a.wrapping_sub(b)
                } else {
                    a & b
                };
                st.set_arith_flags(a, b, r, m == Mnemonic::Cmp);
                st.rip = next;
            }
            Mnemonic::Jmp => {
                let t = ins.near_branch_target();
                st.rip = if t != 0 { t } else { next };
            }
            Mnemonic::Ret => {
                match st.stack.pop() {
                    Some(t) => {
                        st.rip = t;
                        if st.rip == 0 {
                            reason = "returned to 0 (clean exit)".into();
                            break;
                        }
                    }
                    None => {
                        reason = "ret with empty stack (function exit)".into();
                        break;
                    }
                }
            }
            Mnemonic::Call => {
                let t = ins.near_branch_target();
                st.call_log.push((st.rip, t));
                st.stack.push(next);
                st.rip = if t != 0 { t } else { next };
            }
            Mnemonic::Push => match st.read_op(img, &ins, 0) {
                Some(v) => {
                    st.stack.push(v);
                    st.rip = next;
                }
                None => {
                    reason = "unsupported push".into();
                    break;
                }
            },
            Mnemonic::Pop => {
                match st.stack.pop() {
                    Some(v) => {
                        if st.write_op(img, &ins, 0, v).is_none() {
                            reason = "unsupported pop dst".into();
                            break;
                        }
                    }
                    None => {
                        reason = "pop on empty stack".into();
                        break;
                    }
                }
                st.rip = next;
            }
            Mnemonic::Inc | Mnemonic::Dec | Mnemonic::Neg | Mnemonic::Not => {
                let a = match st.read_op(img, &ins, 0) {
                    Some(v) => v,
                    None => {
                        reason = format!("unsupported {m:?} at {:#x}", st.rip);
                        break;
                    }
                };
                let r = match m {
                    Mnemonic::Inc => a.wrapping_add(1),
                    Mnemonic::Dec => a.wrapping_sub(1),
                    Mnemonic::Neg => a.wrapping_neg(),
                    _ => !a,
                };
                if m != Mnemonic::Not {
                    st.set_arith_flags(a, if m == Mnemonic::Inc { 1 } else { 1 }, r, m != Mnemonic::Inc);
                } else {
                    st.set_logic_flags(r);
                }
                if st.write_op(img, &ins, 0, r).is_none() {
                    reason = "unsupported inc/dec dst".into();
                    break;
                }
                st.rip = next;
            }
            Mnemonic::Cdq | Mnemonic::Cqo | Mnemonic::Cwde | Mnemonic::Cdqe => {
                // sign-extension of eax into edx:rax (or ax->eax): emulate rax part
                let a = st.regs[ridx(Register::RAX)];
                let size_bits: u32 = match m {
                    Mnemonic::Cdq => 32,
                    Mnemonic::Cqo => 64,
                    Mnemonic::Cwde => 16,
                    _ => 32,
                };
                let ext = if size_bits >= 64 { a } else {
                    let shift = 64 - size_bits;
                    (((a << shift) as i64) >> shift) as u64
                };
                if m == Mnemonic::Cdq || m == Mnemonic::Cqo {
                    let sign = if (ext >> 63) & 1 == 1 { u64::MAX } else { 0 };
                    st.regs[ridx(Register::RDX)] = sign;
                } else {
                    st.regs[ridx(Register::RAX)] = ext;
                }
                st.rip = next;
            }
            Mnemonic::Nop | Mnemonic::Int3 => st.rip = next,
            _ => {
                if ins.is_jcc_short() || ins.is_jcc_near() {
                    match st.cond(&ins) {
                        Some(taken) => {
                            st.rip = if taken { ins.near_branch_target() } else { next };
                        }
                        None => {
                            reason = format!("unsupported condition at {:#x}", st.rip);
                            break;
                        }
                    }
                } else if is_vector_insn(&ins) {
                    // SSE/AVX: skip (scalar aid); counted and reported
                    st.vector_skipped += 1;
                    st.rip = next;
                } else {
                    reason = format!("unsupported instruction {m:?} at {:#x}", st.rip);
                    break;
                }
            }
        }
    }

    EmuResult {
        steps,
        stopped_reason: reason,
        final_rip: st.rip,
        rax: st.regs[ridx(Register::RAX)],
        call_log: st.call_log.clone(),
        overlay_writes: st.overlay.len(),
        vector_skipped: st.vector_skipped,
        trace: st.trace,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::image::{Image, Section};

    fn img_with(code: &[u8]) -> Image {
        let mut mapped = vec![0u8; 0x100];
        mapped[..code.len()].copy_from_slice(code);
        Image {
            path: "t".into(),
            image_base: 0x1000,
            entry: 0x1000,
            sections: vec![Section {
                name: ".text".into(),
                va_start: 0x1000,
                va_end: 0x1100,
                executable: true,
                file_offset: 0,
            }],
            exports: vec![],
            imports: vec![],
            data: mapped.clone(),
            mapped,
            architecture: None,
            is_pe: true, symbols: Vec::new(),
        }
    }

    #[test]
    fn emulates_arithmetic_and_ret() {
        // mov rax, 5 ; add rax, 3 ; ret
        let code = [0x48, 0xc7, 0xc0, 0x05, 0x00, 0x00, 0x00, 0x48, 0x83, 0xc0, 0x03, 0xc3];
        let img = img_with(&code);
        let r = emulate(&img, 0x1000, 100, false, &Default::default());
        assert_eq!(r.rax, 8, "steps={} reason={}", r.steps, r.stopped_reason);
        assert!(r.stopped_reason.contains("exit"));
    }

    #[test]
    fn emulates_conditional_branch() {
        // mov rax,2 ; cmp rax,2 ; je +? -> put target instruction ret
        // layout: 0:48 C7 C0 02 00 00 00 (7) 7:48 83 F8 02 (4) 11:74 01 (2) 13:B0 01? use mov al? keep: 13: 48 83 C0 0A (4) 17: C3
        let mut code = vec![0x48, 0xc7, 0xc0, 0x02, 0x00, 0x00, 0x00]; // mov rax,2
        code.extend([0x48, 0x83, 0xf8, 0x02]); // cmp rax,2
        code.extend([0x74, 0x02]); // je +2 -> skip next 2-byte? make it skip the add
        code.extend([0xff, 0xc0]); // inc rax (skipped when equal... inc unsupported!) use add: 48 83 C0 01 (4 bytes) -> je offset 4
        let mut code = vec![0x48, 0xc7, 0xc0, 0x02, 0x00, 0x00, 0x00];
        code.extend([0x48, 0x83, 0xf8, 0x02]);
        code.extend([0x74, 0x04]); // je +4
        code.extend([0x48, 0x83, 0xc0, 0x01]); // add rax,1 (skipped)
        code.extend([0xc3]); // ret
        let img = img_with(&code);
        let r = emulate(&img, 0x1000, 100, false, &Default::default());
        assert_eq!(r.rax, 2, "je taken expected; reason={}", r.stopped_reason);
    }
}
