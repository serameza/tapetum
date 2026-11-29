//! Reference x86-64 emulator of the differential check: integer semantics
//! with every flag at the operand's width, the stack in memory, scalar SSE,
//! and calls replaced by the stubs of `verify`. It runs only the
//! instructions of the function's analysed blocks; anything it does not
//! model ends the run as inconclusive.
//!
//! Every value carries which of its bytes are undefined: what a call
//! destroys or does not return, volatile registers at entry, stack bytes the
//! frame never wrote. Arithmetic on an undefined byte gives an undefined
//! result; the comparison ignores undefined bytes.
//!
//! Written from the Intel SDM independently of the lifter: the point is
//! that the two disagree when either is wrong.

use super::*;
use crate::analysis;
use crate::dec::lift;
use iced_x86::{ConditionCode, Instruction, Mnemonic as M, OpKind, Register};

type Res<T> = Result<T, Exit>;

fn unknown<T>(s: String) -> Res<T> { Err(Exit::Unknown(s)) }

const CF: u8 = 1;
const PF: u8 = 2;
const ZF: u8 = 4;
const SF: u8 = 8;
const OF: u8 = 16;

/// A value and its undefined bytes (bit i = byte i).
#[derive(Clone, Copy, Debug)]
struct V {
    v: u128,
    u: u16,
}

/// Mask of the bytes of a `w`-byte value.
fn bytes(w: u8) -> u16 { if w >= 16 { u16::MAX } else { (1u16 << w) - 1 } }

impl V {
    fn def(v: u128) -> V { V { v, u: 0 } }
    /// `w` bytes of `v`, all undefined when `undef`.
    fn of(v: u128, w: u8, undef: bool) -> V { V { v: v & mask128(w), u: if undef { bytes(w) } else { 0 } } }
    fn bad(self, w: u8) -> bool { self.u & bytes(w) != 0 }
    fn lo(self) -> u64 { self.v as u64 }
}

struct Cpu<'a, 'p> {
    prog: &'p Program,
    mem: Mem<'a>,
    gpr: [u64; 16],
    gu: [u16; 16],
    xmm: [u128; 16],
    xu: [u16; 16],
    flags: u8,
    /// The flags are undefined (after a call, or computed from undefined values).
    fu: bool,
    seed: u64,
    calls: Vec<MachineCall>,
    results: &'p HashMap<u64, CallResult>,
    arbitrary: bool,
    /// x86-16: a data pointer wrote the caller's frame (see `write`).
    frame_hit: bool,
    /// Bytes pushed since the last call (32-bit code: what a callee that
    /// pops its arguments takes back).
    pushed: i64,
    /// Running an MSVC frame helper's own code: where its `ret` goes back.
    helper_ret: Option<u64>,
    /// x87 registers by depth (double bits, undefined), the depth, the
    /// control word, the condition codes (C0 C2 C3) and whether they are
    /// undefined; `fpend`: a call's result may sit in st0 (pushed when the
    /// code reads more than the stack holds, as the lifter takes it)
    fst: [(u64, bool); 8],
    fdepth: usize,
    fcw: u16,
    fcc: (u16, bool),
    fpend: bool,
    /// The function's calling convention.
    abi: lift::Abi,
    /// x86-16 segment registers (0 es, 1 cs, 2 ss, 3 ds, 4 fs, 5 gs) and
    /// whether each is undefined.
    sreg: [u64; 6],
    su: [bool; 6],
}

/// x87 rounding of `f` by RC: nearest even, down, up, toward zero.
pub fn x87_round(f: f64, rc: u64) -> f64 {
    match rc { 0 => f.round_ties_even(), 1 => f.floor(), 2 => f.ceil(), _ => f.trunc() }
}

/// An already rounded double as a `w`-byte integer; out of range or NaN:
/// the integer indefinite value.
pub fn x87_int(f: f64, w: u8) -> u64 {
    let lim = 2f64.powi(w as i32 * 8 - 1);
    if f.is_nan() || f >= lim || f < -lim { return 1u64 << (w as u32 * 8 - 1); }
    (f as i64) as u64 & mask(w)
}

/// Bytes of a pointer, of a stack slot.
fn pw() -> u8 { crate::dec::il::ptr_width() }

fn mem_w(ins: &Instruction) -> u8 {
    use iced_x86::MemorySize as S;
    match ins.memory_size() {
        S::UInt8 | S::Int8 => 1,
        S::UInt16 | S::Int16 => 2,
        S::UInt32 | S::Int32 | S::Float32 => 4,
        S::UInt64 | S::Int64 | S::Float64 => 8,
        s => s.size().clamp(1, 64) as u8,
    }
}

fn sign(v: u64, w: u8) -> bool { (v >> (w as u32 * 8 - 1)) & 1 == 1 }
fn sx(v: u64, w: u8) -> i64 { crate::dec::il::sext(v & mask(w), w) }
fn parity(v: u64) -> bool { (v as u8).count_ones() % 2 == 0 }

fn is_set(m: M) -> bool { format!("{m:?}").starts_with("Set") }
fn is_cmov(m: M) -> bool { format!("{m:?}").starts_with("Cmov") }

impl<'a, 'p> Cpu<'a, 'p> {
    fn flag(&self, f: u8) -> bool { self.flags & f != 0 }
    fn put(&mut self, f: u8, on: bool) { if on { self.flags |= f } else { self.flags &= !f } }

    /// ZF, SF, PF of a result.
    fn szp(&mut self, r: u64, w: u8) {
        let r = r & mask(w);
        self.put(ZF, r == 0);
        self.put(SF, sign(r, w));
        self.put(PF, parity(r));
    }
    fn logic(&mut self, r: u64, w: u8) { self.szp(r, w); self.put(CF, false); self.put(OF, false); }
    fn add_flags(&mut self, a: u64, b: u64, cin: u64, w: u8) -> u64 {
        let (a, b) = (a & mask(w), b & mask(w));
        let full = a as u128 + b as u128 + cin as u128;
        let r = full as u64 & mask(w);
        self.put(CF, full >> (w as u32 * 8) != 0);
        self.put(OF, sign((a ^ r) & (b ^ r), w));
        self.szp(r, w);
        r
    }
    fn sub_flags(&mut self, a: u64, b: u64, bin: u64, w: u8) -> u64 {
        let (a, b) = (a & mask(w), b & mask(w));
        let r = a.wrapping_sub(b).wrapping_sub(bin) & mask(w);
        self.put(CF, (a as u128) < b as u128 + bin as u128);
        self.put(OF, sign((a ^ b) & (a ^ r), w));
        self.szp(r, w);
        r
    }

    /// A condition code; reading undefined flags makes the path arbitrary.
    fn cond(&mut self, cc: ConditionCode) -> Res<bool> {
        use ConditionCode as C;
        if self.fu { self.arbitrary = true; }
        let (c, z, s, o, p) = (self.flag(CF), self.flag(ZF), self.flag(SF), self.flag(OF), self.flag(PF));
        Ok(match cc {
            C::o => o, C::no => !o, C::b => c, C::ae => !c, C::e => z, C::ne => !z,
            C::be => c || z, C::a => !c && !z, C::s => s, C::ns => !s, C::p => p, C::np => !p,
            C::l => s != o, C::ge => s == o, C::le => z || s != o, C::g => !z && s == o,
            C::None => return unknown("no condition".into()),
        })
    }

    fn get(&self, r: Register) -> Res<V> {
        if r.is_gpr() {
            let i = r.full_register().number();
            let (v, u) = (self.gpr[i], self.gu[i]);
            return Ok(match r {
                Register::AH | Register::CH | Register::DH | Register::BH => V { v: ((v >> 8) & 0xff) as u128, u: (u >> 1) & 1 },
                _ => { let w = r.size() as u8; V { v: (v & mask(w)) as u128, u: u & bytes(w) } }
            });
        }
        if r.is_xmm() { return Ok(V { v: self.xmm[r.number()], u: self.xu[r.number()] }); }
        if r.is_segment_register() && pw() == 2 { let n = r.number(); return Ok(V { v: self.sreg[n] as u128, u: if self.su[n] { 3 } else { 0 } }); }
        unknown(format!("register {r:?}"))
    }

    fn set(&mut self, r: Register, x: V) -> Res<()> {
        if r.is_gpr() {
            let i = r.full_register().number();
            let (v, u) = (x.v as u64, x.u);
            let (old, ou) = (self.gpr[i], self.gu[i]);
            (self.gpr[i], self.gu[i]) = match r {
                Register::AH | Register::CH | Register::DH | Register::BH => ((old & !0xff00) | ((v & 0xff) << 8), (ou & !2) | ((u & 1) << 1)),
                _ => match r.size() {
                    8 => (v, u & 0xff),
                    // a 32-bit write zero-extends: the upper half is defined
                    4 => (v & 0xffff_ffff, u & 0xf),
                    2 => ((old & !0xffff) | (v & 0xffff), (ou & !3) | (u & 3)),
                    _ => ((old & !0xff) | (v & 0xff), (ou & !1) | (u & 1)),
                },
            };
            return Ok(());
        }
        if r.is_xmm() { self.xmm[r.number()] = x.v; self.xu[r.number()] = x.u; return Ok(()); }
        if r.is_segment_register() && pw() == 2 && r != Register::CS { let n = r.number(); self.sreg[n] = x.v as u64 & 0xffff; self.su[n] = x.u & 3 != 0; return Ok(()); }
        unknown(format!("register {r:?}"))
    }

    /// x86-16: `seg:off` as a linear address (an undefined segment makes the
    /// access arbitrary).
    fn lin(&mut self, seg: Register, off: u64) -> u64 {
        let n = seg.number().min(5);
        if self.su[n] { self.arbitrary = true; }
        (self.sreg[n] << 4) + (off & 0xffff)
    }

    /// The stack pointer as an address (x86-16: ss:sp).
    fn sp_lin(&mut self) -> u64 { if pw() == 2 { self.lin(Register::SS, self.gpr[4]) } else { self.gpr[4] } }

    /// x86-16: a write through a segment other than ss (a different value)
    /// that lands on the stack: a segment the inputs laid over DGROUP, no
    /// caller passes such a pointer into a frame.
    fn seg_alias(&mut self, seg: Register, a: u64) {
        if pw() == 2 && self.sreg[seg.number().min(5)] != self.sreg[Register::SS.number()] && (stack_lo()..stack_top() + 0x100).contains(&a) { self.frame_hit = true; }
    }

    /// Effective address of the memory operand (`seg`: add the segment base).
    fn ea(&mut self, ins: &Instruction, seg: bool) -> Res<u64> {
        if ins.is_ip_rel_memory_operand() { return Ok(ins.ip_rel_memory_address()); }
        let (base, index) = (ins.memory_base(), ins.memory_index());
        let mut a = 0u64;
        let mut bad = false;
        if base != Register::None { let b = self.get(base)?; bad |= b.u != 0; a = a.wrapping_add(b.lo()); }
        if index != Register::None { let x = self.get(index)?; bad |= x.u != 0; a = a.wrapping_add(x.lo().wrapping_mul(ins.memory_index_scale() as u64)); }
        // an address computed from garbage: the access itself is arbitrary
        if bad { self.arbitrary = true; }
        a = a.wrapping_add(ins.memory_displacement64());
        if base.is_gpr32() || index.is_gpr32() { a &= 0xffff_ffff; }
        // x86-16: a 16-bit offset in its segment
        if pw() == 2 {
            if base.is_gpr32() || index.is_gpr32() { return unknown("32-bit addressing in 16-bit code".into()); }
            a &= 0xffff;
            return Ok(if seg { self.lin(ins.memory_segment(), a) } else { a });
        }
        if seg {
            match ins.memory_segment() {
                Register::GS => a = a.wrapping_add(gs_base()),
                Register::FS => a = a.wrapping_add(fs_base()),
                _ => {}
            }
        }
        Ok(a)
    }

    fn op_w(&self, ins: &Instruction, i: u32) -> u8 {
        match ins.op_kind(i) {
            OpKind::Register => ins.op_register(i).size() as u8,
            OpKind::Memory => mem_w(ins),
            _ => 8,
        }
    }

    fn read(&mut self, ins: &Instruction, i: u32, w: u8) -> Res<V> {
        match ins.op_kind(i) {
            OpKind::Register => self.get(ins.op_register(i)),
            OpKind::Memory => { let a = self.ea(ins, true)?; let (v, u) = self.mem.read_bytes(a, w); Ok(V { v, u }) }
            OpKind::Immediate8 | OpKind::Immediate8_2nd | OpKind::Immediate16 | OpKind::Immediate32 | OpKind::Immediate64
            | OpKind::Immediate8to16 | OpKind::Immediate8to32 | OpKind::Immediate8to64 | OpKind::Immediate32to64 =>
                Ok(V::def((ins.immediate(i) & mask(w)) as u128)),
            k => unknown(format!("operand {k:?}")),
        }
    }

    fn write(&mut self, ins: &Instruction, i: u32, w: u8, x: V) -> Res<()> {
        let x = V { v: x.v & mask128(w), u: x.u & bytes(w) };
        match ins.op_kind(i) {
            OpKind::Register => self.set(ins.op_register(i), x),
            OpKind::Memory => {
                let a = self.ea(ins, true)?;
                // x86-16: ds is ss, a data pointer (an index into a global
                // array) that lands on the caller's frame (return address,
                // parameters) comes from inputs no caller passes
                if pw() == 2 && ins.memory_segment() != Register::SS && (stack_top()..stack_top() + 0x100).contains(&a) { self.frame_hit = true; }
                self.seg_alias(ins.memory_segment(), a);
                self.mem.write_bytes(a, w, x.v, x.u);
                Ok(())
            }
            k => unknown(format!("destination {k:?}")),
        }
    }

    fn push(&mut self, x: V) {
        let p = pw();
        self.gpr[4] = self.gpr[4].wrapping_sub(p as u64);
        if p == 2 { self.gpr[4] &= 0xffff; }
        let a = self.sp_lin();
        self.mem.write_bytes(a, p, x.v, x.u);
        self.pushed += p as i64;
    }
    fn pop(&mut self) -> V {
        let p = pw();
        let a = self.sp_lin();
        let (v, u) = self.mem.read_bytes(a, p);
        self.gpr[4] = self.gpr[4].wrapping_add(p as u64);
        if p == 2 { self.gpr[4] &= 0xffff; }
        self.pushed = (self.pushed - p as i64).max(0);
        V { v, u }
    }

    /// Record a call and apply the stub: the results the decompiled code
    /// reads are defined, every other volatile register becomes undefined.
    /// `tail`: a jump that leaves the function (stack arguments sit above
    /// the return address).
    fn call(&mut self, va: u64, target: u64, callee: Option<u64>, direct: bool, tail: bool, skip: u64) -> Res<()> {
        if self.calls.len() >= MAX_CALLS { return unknown("too many calls".into()); }
        let abi = self.abi;
        let sp = self.sp_lin();
        let base = sp.wrapping_add(if tail { abi.in_stack_base() } else { abi.out_stack_base() } as u64 + skip);
        let mut stack = [(0u64, 0u16); 16];
        let p = pw();
        for (k, s) in stack.iter_mut().enumerate() { let (v, u) = self.mem.read_bytes(base.wrapping_add(p as u64 * k as u64), p); *s = (v as u64, u); }
        let mem = self.mem.take_delta();
        let mut gpr = [(0u64, 0u16); 16];
        let mut xmm = [(0u128, 0u16); 16];
        for i in 0..16 { gpr[i] = (self.gpr[i], self.gu[i]); xmm[i] = (self.xmm[i], self.xu[i]); }
        self.calls.push(MachineCall { va, callee, target, gpr, xmm, stack, mem });
        let k = self.calls.len() - 1;
        let res = self.results.get(&va).cloned().unwrap_or_default();
        // out-parameters: the arguments the decompiled code passes that point
        // into this frame (the interpreter does the same)
        for loc in &res.args {
            let p = match *loc {
                ArgLoc::Gpr(i) => abi.int_args().get(i as usize).map(|&r| self.gpr[r as usize]),
                ArgLoc::Stack(s) => stack.get(s as usize).map(|x| x.0),
                ArgLoc::Xmm(_) => None,
            }.map(|p| linear(p, pw()));
            if let Some(p) = p { self.mem.fill_out_param(p, self.seed, k); }
        }
        let may = if direct { callee.map_or(u32::MAX, |t| self.prog.clobbers(t)) } else { u32::MAX };
        for &r in abi.clobbered_gprs() {
            if may & (1 << r) == 0 { continue; }
            let pair = r == lift::RDX && res.pair;
            self.gpr[r as usize] = if pair { stub_rdx(self.seed, k) } else { stub_clobber(self.seed, k, r as u32) };
            self.gu[r as usize] = if pair { 0 } else { 0xff };
        }
        for x in abi.clobbered_xmm() {
            if may & (1 << (16 + x as u32)) != 0 { self.xmm[x as usize] = stub_clobber(self.seed, k, 16 + x as u32) as u128; self.xu[x as usize] = u16::MAX; }
        }
        let iw = res.int.min(pw());
        self.gpr[0] = stub_rax(self.seed, k) & mask(iw.max(1)) & if iw == 0 { 0 } else { u64::MAX };
        self.gu[0] = 0xff & !bytes(iw);
        // x86-16: a 32-bit result is dx:ax
        if pw() == 2 && res.int == 4 { self.gpr[2] = (stub_rax(self.seed, k) >> 16) & 0xffff; self.gu[2] = 0; }
        let fw = res.float.min(16);
        self.xmm[0] = stub_xmm0(self.seed, k) & mask128(fw.max(1)) & if fw == 0 { 0 } else { u128::MAX };
        self.xu[0] = !bytes(fw);
        // a callee leaves the flags in any state
        self.flags = stub_clobber(self.seed, k, 40) as u8;
        self.fu = true;
        // x86-16: es may change (ds and ss are preserved)
        if pw() == 2 { self.su[0] = true; }
        // 32-bit code: a float result in st0, the stack empty otherwise
        if pw() == 4 {
            self.fdepth = 0;
            self.fpend = false;
            if fw > 0 { self.fst[0] = (stub_xmm0(self.seed, k) as u64, false); self.fdepth = 1; } else { self.fpend = true; }
        }
        Ok(())
    }

    /// x86-16: a port access recorded as a call (see the lifter), which
    /// changes no register: the index of the call.
    fn io_call(&mut self, va: u64, tag: u64) -> Res<usize> {
        if self.calls.len() >= MAX_CALLS { return unknown("too many calls".into()); }
        let mem = self.mem.take_delta();
        let mut gpr = [(0u64, 0u16); 16];
        let mut xmm = [(0u128, 0u16); 16];
        for i in 0..16 { gpr[i] = (self.gpr[i], self.gu[i]); xmm[i] = (self.xmm[i], self.xu[i]); }
        self.calls.push(MachineCall { va, callee: None, target: tag, gpr, xmm, stack: [(0, 0); 16], mem });
        Ok(self.calls.len() - 1)
    }

    /// The x87 stack holds `n` values (a pending call result pushed below).
    fn fneed(&mut self, n: usize) -> Res<()> {
        if self.fdepth >= n { return Ok(()); }
        if self.fpend && self.fdepth + 1 >= n && self.fdepth < 8 {
            for i in (0..self.fdepth).rev() { self.fst[i + 1] = self.fst[i]; }
            self.fst[0] = (0, true);
            self.fdepth += 1;
            self.fpend = false;
            return Ok(());
        }
        unknown("x87 stack underflow".into())
    }
    fn fget(&self, i: usize) -> (f64, bool) { let (v, u) = self.fst[self.fdepth - 1 - i]; (f64::from_bits(v), u) }
    fn fset(&mut self, i: usize, x: f64, u: bool) { let d = self.fdepth; self.fst[d - 1 - i] = (x.to_bits(), u); }
    fn fpush(&mut self, x: f64, u: bool) -> Res<()> {
        if self.fdepth == 8 { return unknown("x87 stack overflow".into()); }
        self.fst[self.fdepth] = (x.to_bits(), u);
        self.fdepth += 1;
        Ok(())
    }
    fn fpop(&mut self) { self.fdepth -= 1; }

    /// A memory operand as a double (float, double, integer).
    fn fmem(&mut self, ins: &Instruction, int: bool) -> Res<(f64, bool)> {
        let w = mem_w(ins);
        let v = self.read(ins, ins.op_count() - 1, w)?;
        let bad = v.bad(w);
        Ok((if int { sx(v.lo(), w) as f64 } else if w == 4 { f32::from_bits(v.lo() as u32) as f64 } else if w == 8 { f64::from_bits(v.lo()) } else { return unknown(format!("x87 operand of {w} bytes")) }, bad))
    }

    /// One x87 instruction (Intel SDM vol. 1 ch. 8, vol. 2), computed in
    /// double precision: Windows sets the x87 precision to 53 bits.
    fn x87(&mut self, ins: &Instruction, m: M) -> Res<()> {
        let mem = (0..ins.op_count()).any(|k| ins.op_kind(k) == OpKind::Memory);
        let regs: Vec<usize> = (0..ins.op_count()).filter(|&k| ins.op_kind(k) == OpKind::Register).map(|k| ins.op_register(k).number()).collect();
        if mem && mem_w(ins) > 8 && !matches!(m, M::Fnstcw | M::Fstcw | M::Fldcw | M::Fnstsw | M::Fstsw) { return unknown("80-bit x87 operand".into()); }
        let name = format!("{m:?}");
        match m {
            M::Wait | M::Fnclex => {}
            M::Fld | M::Fild | M::Fld1 | M::Fldz => {
                let (x, u) = match m {
                    M::Fld1 => (1.0, false),
                    M::Fldz => (0.0, false),
                    _ if mem => self.fmem(ins, m == M::Fild)?,
                    _ => { self.fneed(regs[0] + 1)?; self.fget(regs[0]) }
                };
                self.fpush(x, u)?;
            }
            M::Fst | M::Fstp => {
                self.fneed(if mem { 1 } else { regs[0] + 1 })?;
                let (x, u) = self.fget(0);
                if mem {
                    let w = mem_w(ins);
                    let bits = if w == 4 { (x as f32).to_bits() as u128 } else { x.to_bits() as u128 };
                    self.write(ins, 0, w, V::of(bits, w, u))?;
                } else { self.fset(regs[0], x, u); }
                if m == M::Fstp { self.fpop(); }
            }
            M::Fist | M::Fistp | M::Fisttp => {
                self.fneed(1)?;
                let (x, u) = self.fget(0);
                let w = mem_w(ins);
                let r = if m == M::Fisttp { x.trunc() } else { x87_round(x, (self.fcw as u64 >> 10) & 3) };
                self.write(ins, 0, w, V::of(x87_int(r, w) as u128, w, u))?;
                if m != M::Fist { self.fpop(); }
            }
            M::Fchs | M::Fabs | M::Fsqrt | M::Frndint => {
                self.fneed(1)?;
                let (x, u) = self.fget(0);
                let r = match m { M::Fchs => -x, M::Fabs => x.abs(), M::Fsqrt => x.sqrt(), _ => x87_round(x, (self.fcw as u64 >> 10) & 3) };
                self.fset(0, r, u);
            }
            M::Fxch => {
                let i = regs.iter().copied().max().filter(|_| regs.len() == 2).unwrap_or(1);
                self.fneed(i + 1)?;
                let (a, b) = (self.fget(0), self.fget(i));
                self.fset(0, b.0, b.1);
                self.fset(i, a.0, a.1);
            }
            _ if ["Fadd", "Fsub", "Fmul", "Fdiv", "Fiadd", "Fisub", "Fimul", "Fidiv"].iter().any(|p| name.starts_with(p)) => {
                let rev = name.ends_with('r') || name.ends_with("rp");
                let pop = name.ends_with('p');
                let (dst, (y, yu)) = if mem {
                    self.fneed(1)?;
                    (0, self.fmem(ins, name.starts_with("Fi"))?)
                } else {
                    let (a, b) = if regs.len() == 2 { (regs[0], regs[1]) } else { (1, 0) };
                    self.fneed(a.max(b) + 1)?;
                    (a, self.fget(b))
                };
                let (x, xu) = self.fget(dst);
                let (p, q) = if rev { (y, x) } else { (x, y) };
                let r = if name.contains("add") { p + q } else if name.contains("sub") { p - q } else if name.contains("mul") { p * q } else { p / q };
                self.fset(dst, r, xu || yu);
                if pop { self.fpop(); }
            }
            M::Fcomi | M::Fcomip | M::Fucomi | M::Fucomip => {
                let i = if regs.len() == 2 { regs[1] } else { 1 };
                self.fneed(i + 1)?;
                let ((a, au), (b, bu)) = (self.fget(0), self.fget(i));
                let (z, p, c) = if a.is_nan() || b.is_nan() { (true, true, true) } else if a < b { (false, false, true) } else if a == b { (true, false, false) } else { (false, false, false) };
                self.put(ZF, z); self.put(PF, p); self.put(CF, c); self.put(OF, false); self.put(SF, false);
                self.fu = au || bu;
                if matches!(m, M::Fcomip | M::Fucomip) { self.fpop(); }
            }
            M::Fcom | M::Fcomp | M::Fucom | M::Fucomp | M::Fcompp | M::Fucompp | M::Ftst | M::Ficom | M::Ficomp => {
                let (b, bu) = match m {
                    M::Ftst => { self.fneed(1)?; (0.0, false) }
                    _ if mem => { self.fneed(1)?; self.fmem(ins, matches!(m, M::Ficom | M::Ficomp))? }
                    M::Fcompp | M::Fucompp => { self.fneed(2)?; self.fget(1) }
                    _ => { let i = if regs.len() == 2 { regs[1] } else { 1 }; self.fneed(i + 1)?; self.fget(i) }
                };
                let (a, au) = self.fget(0);
                let c = if a.is_nan() || b.is_nan() { 0x4500 } else if a < b { 0x0100 } else if a == b { 0x4000 } else { 0 };
                self.fcc = (c, au || bu);
                match m { M::Fcomp | M::Fucomp | M::Ficomp => self.fpop(), M::Fcompp | M::Fucompp => { self.fpop(); self.fpop(); } _ => {} }
            }
            // the condition codes and TOP; the exception flags (low byte) are
            // not modelled
            M::Fnstsw | M::Fstsw => {
                let top = ((8 - self.fdepth) & 7) as u64;
                let v = (self.fcc.0 as u64 & 0x4500) | (top << 11);
                let x = V { v: v as u128, u: 1 | if self.fcc.1 { 2 } else { 0 } };
                if mem { self.write(ins, 0, 2, x)?; } else { self.set(Register::AX, x)?; }
            }
            M::Fldcw => {
                let v = self.read(ins, 0, 2)?;
                if v.bad(2) { return unknown("x87 control word undefined".into()); }
                self.fcw = v.lo() as u16;
            }
            M::Fnstcw | M::Fstcw => self.write(ins, 0, 2, V::def(self.fcw as u128))?,
            _ => return unknown(format!("instruction {m:?}")),
        }
        Ok(())
    }

    fn shift(&mut self, ins: &Instruction, m: M) -> Res<()> {
        let w = self.op_w(ins, 0);
        let bits = w as u32 * 8;
        let ax = self.read(ins, 0, w)?;
        let cx = if ins.op_count() > 1 { self.read(ins, 1, 1)? } else { V::def(1) };
        let a = ax.lo() & mask(w);
        let c = cx.lo() as u32 & if w == 8 { 63 } else { 31 };
        if cx.bad(1) { self.arbitrary = true; }
        // a zero count changes no flag, but a 32-bit destination is still
        // written (zero-extended)
        if c == 0 { return self.write(ins, 0, w, ax); }
        let undef = ax.bad(w) || cx.bad(1);
        let r = match m {
            M::Shl | M::Sal => {
                let r = if c >= bits { 0 } else { (a << c) & mask(w) };
                let cf = c <= bits && (a >> (bits - c)) & 1 == 1;
                self.put(CF, cf);
                self.put(OF, sign(r, w) != cf);
                self.szp(r, w);
                r
            }
            M::Shr => {
                let r = if c >= bits { 0 } else { a >> c };
                self.put(CF, c <= bits && (a >> (c - 1)) & 1 == 1);
                self.put(OF, sign(a, w));
                self.szp(r, w);
                r
            }
            M::Sar => {
                let s = sx(a, w);
                let r = (s >> c.min(63)) as u64 & mask(w);
                self.put(CF, (s >> (c - 1).min(63)) & 1 == 1);
                self.put(OF, false);
                self.szp(r, w);
                r
            }
            M::Rol | M::Ror => {
                let n = c % bits;
                let r = if n == 0 { a } else if m == M::Rol { ((a << n) | (a >> (bits - n))) & mask(w) } else { ((a >> n) | (a << (bits - n))) & mask(w) };
                if m == M::Rol {
                    let cf = r & 1 == 1;
                    self.put(CF, cf);
                    self.put(OF, sign(r, w) != cf);
                } else {
                    self.put(CF, sign(r, w));
                    self.put(OF, sign(r, w) != ((r >> (bits - 2)) & 1 == 1));
                }
                r
            }
            _ => unreachable!(),
        };
        self.fu = undef || (self.fu && matches!(m, M::Rol | M::Ror));
        self.write(ins, 0, w, V::of(r as u128, w, undef))
    }

    fn muldiv(&mut self, ins: &Instruction, m: M) -> Res<()> {
        let w = self.op_w(ins, 0);
        let bits = w as u32 * 8;
        let sx_ = self.read(ins, 0, w)?;
        let src = sx_.lo();
        let ra = self.get(Register::RAX)?;
        let rd = self.get(Register::RDX)?;
        let (acc, hi_in) = if w == 1 { (ra.lo() & 0xffff, 0) } else { (ra.lo() & mask(w), rd.lo() & mask(w)) };
        match m {
            M::Mul | M::Imul => {
                let undef = sx_.bad(w) || ra.bad(w);
                let (lo, hi, over) = if m == M::Mul {
                    let p = (acc & mask(w)) as u128 * src as u128;
                    (p as u64 & mask(w), (p >> bits) as u64 & mask(w), p >> bits != 0)
                } else {
                    let p = sx(acc, w) as i128 * sx(src, w) as i128;
                    let lo = p as u64 & mask(w);
                    (lo, (p >> bits) as u64 & mask(w), sx(lo, w) as i128 != p)
                };
                if w == 1 { self.set(Register::AX, V::of((lo | (hi << 8)) as u128, 2, undef))?; } else {
                    let (rl, rh) = match w { 2 => (Register::AX, Register::DX), 4 => (Register::EAX, Register::EDX), _ => (Register::RAX, Register::RDX) };
                    self.set(rh, V::of(hi as u128, w, undef))?;
                    self.set(rl, V::of(lo as u128, w, undef))?;
                }
                self.put(CF, over);
                self.put(OF, over);
                self.szp(lo, w);
                self.fu = undef;
            }
            _ => {
                let undef = sx_.bad(w) || if w == 1 { ra.bad(2) } else { ra.bad(w) || rd.bad(w) };
                if src & mask(w) == 0 {
                    if undef { return unknown("division by an undefined zero".into()); }
                    return Err(Exit::Fault("division by zero".into()));
                }
                let (q, r) = if w == 1 {
                    if m == M::Div {
                        let (n, d) = (acc as u128, src as u128 & 0xff);
                        (n / d, n % d)
                    } else {
                        let (n, d) = (sx(acc, 2) as i128, sx(src, 1) as i128);
                        let (q, r) = (n / d, n % d);
                        if !(-128..=127).contains(&q) { return Err(Exit::Fault("division overflow".into())); }
                        (q as u128, r as u128)
                    }
                } else if m == M::Div {
                    let n = ((hi_in as u128) << bits) | acc as u128;
                    let d = (src & mask(w)) as u128;
                    (n / d, n % d)
                } else {
                    let n = (((hi_in as u128) << bits) | acc as u128) as i128;
                    // sign of the double-width dividend
                    let n = if w == 8 { n } else { (n << (128 - 2 * bits)) >> (128 - 2 * bits) };
                    let d = sx(src, w) as i128;
                    if w == 8 && n == i128::MIN { return Err(Exit::Fault("division overflow".into())); }
                    let (q, r) = (n / d, n % d);
                    let lim = 1i128 << (bits - 1);
                    if q < -lim || q >= lim { return Err(Exit::Fault("division overflow".into())); }
                    (q as u128, r as u128)
                };
                if m == M::Div && q >> bits != 0 { return Err(Exit::Fault("division overflow".into())); }
                if w == 1 {
                    self.set(Register::AX, V::of((q & 0xff) | ((r & 0xff) << 8), 2, undef))?;
                } else {
                    let (rl, rh) = match w { 2 => (Register::AX, Register::DX), 4 => (Register::EAX, Register::EDX), _ => (Register::RAX, Register::RDX) };
                    self.set(rl, V::of(q, w, undef))?;
                    self.set(rh, V::of(r, w, undef))?;
                }
                self.fu = true;
            }
        }
        Ok(())
    }

    /// Scalar and bitwise SSE. Ok(false) when not handled.
    fn sse(&mut self, ins: &Instruction, m: M) -> Res<bool> {
        let x = |i: u32| ins.op_kind(i) == OpKind::Register && ins.op_register(i).is_xmm();
        if (0..ins.op_count()).any(|i| ins.op_kind(i) == OpKind::Register && (ins.op_register(i).is_ymm() || ins.op_register(i).is_zmm())) {
            return Ok(false);
        }
        let name = format!("{m:?}");
        let sw: u8 = if name.ends_with("sd") || name.ends_with("Sd") { 8 } else { 4 };
        // the low `w` bytes replaced, the rest kept
        let merge = |old: V, low: V, w: u8| V { v: (old.v & !mask128(w)) | (low.v & mask128(w)), u: (old.u & !bytes(w)) | (low.u & bytes(w)) };
        match m {
            M::Movss | M::Movsd | M::Vmovss | M::Vmovsd if x(0) || x(1) => {
                let w = if matches!(m, M::Movss | M::Vmovss) { 4 } else { 8 };
                let last = ins.op_count() - 1;
                if x(0) && ins.op_kind(last) == OpKind::Memory {
                    let v = self.read(ins, last, w)?;
                    self.set(ins.op_register(0), V { v: v.v & mask128(w), u: v.u & bytes(w) })?;
                } else if x(0) {
                    // register form: the low part from the last operand, the rest from the first source
                    let old = if ins.op_count() == 3 { self.get(ins.op_register(1))? } else { self.get(ins.op_register(0))? };
                    let v = self.get(ins.op_register(last))?;
                    self.set(ins.op_register(0), merge(old, v, w))?;
                } else {
                    let v = self.get(ins.op_register(last))?;
                    self.write(ins, 0, w, v)?;
                }
            }
            M::Movaps | M::Movapd | M::Movups | M::Movupd | M::Movdqa | M::Movdqu
            | M::Vmovaps | M::Vmovapd | M::Vmovups | M::Vmovupd | M::Vmovdqa | M::Vmovdqu if ins.op_count() == 2 => {
                let v = self.read(ins, 1, 16)?;
                self.write(ins, 0, 16, v)?;
            }
            M::Movd | M::Movq | M::Vmovd | M::Vmovq if ins.op_count() == 2 => {
                let w = if matches!(m, M::Movd | M::Vmovd) { 4 } else { 8 };
                let v = self.read(ins, 1, w)?;
                let v = V { v: v.v & mask128(w), u: v.u & bytes(w) };
                if x(0) { self.set(ins.op_register(0), v)?; } else { self.write(ins, 0, w, v)?; }
            }
            M::Addss | M::Addsd | M::Subss | M::Subsd | M::Mulss | M::Mulsd | M::Divss | M::Divsd | M::Minss | M::Minsd | M::Maxss | M::Maxsd
            | M::Vaddss | M::Vaddsd | M::Vsubss | M::Vsubsd | M::Vmulss | M::Vmulsd | M::Vdivss | M::Vdivsd | M::Vminss | M::Vminsd | M::Vmaxss | M::Vmaxsd => {
                let v3 = ins.op_count() == 3;
                let (ia, ib) = if v3 { (1, 2) } else { (0, 1) };
                let a = self.read(ins, ia, sw)?;
                let b = self.read(ins, ib, sw)?;
                let k = if v3 { &name[1..4] } else { &name[..3] };
                let r = V::of(fbin(k, a.v, b.v, sw), sw, a.bad(sw) || b.bad(sw));
                let old = self.get(ins.op_register(ia))?;
                self.set(ins.op_register(0), merge(old, r, sw))?;
            }
            M::Sqrtss | M::Sqrtsd | M::Vsqrtss | M::Vsqrtsd => {
                let v3 = ins.op_count() == 3;
                let b = self.read(ins, if v3 { 2 } else { 1 }, sw)?;
                let r = if sw == 8 { f64::from_bits(b.v as u64).sqrt().to_bits() as u128 } else { f32::from_bits(b.v as u32).sqrt().to_bits() as u128 };
                let old = self.get(ins.op_register(if v3 { 1 } else { 0 }))?;
                self.set(ins.op_register(0), merge(old, V::of(r, sw, b.bad(sw)), sw))?;
            }
            M::Cvtsi2sd | M::Cvtsi2ss | M::Vcvtsi2sd | M::Vcvtsi2ss => {
                let v3 = ins.op_count() == 3;
                let si = if v3 { 2 } else { 1 };
                let wi = self.op_w(ins, si);
                let src = self.read(ins, si, wi)?;
                let i = sx(src.lo(), wi);
                let wf = if matches!(m, M::Cvtsi2sd | M::Vcvtsi2sd) { 8 } else { 4 };
                let r = if wf == 8 { (i as f64).to_bits() as u128 } else { (i as f32).to_bits() as u128 };
                let old = self.get(ins.op_register(if v3 { 1 } else { 0 }))?;
                self.set(ins.op_register(0), merge(old, V::of(r, wf, src.bad(wi)), wf))?;
            }
            M::Cvttsd2si | M::Cvttss2si | M::Cvtsd2si | M::Cvtss2si | M::Vcvttsd2si | M::Vcvttss2si => {
                let wf = if name.contains("sd") || name.contains("Sd") { 8 } else { 4 };
                let wi = self.op_w(ins, 0);
                let b = self.read(ins, 1, wf)?;
                let f = if wf == 8 { f64::from_bits(b.v as u64) } else { f32::from_bits(b.v as u32) as f64 };
                let trunc = name.contains("tt") || name.contains("Tt");
                let r = f_to_int(f, wi, !trunc);
                self.write(ins, 0, wi, V::of(r as u128, wi, b.bad(wf)))?;
            }
            M::Cvtss2sd | M::Cvtsd2ss | M::Vcvtss2sd | M::Vcvtsd2ss => {
                let v3 = ins.op_count() == 3;
                let to_d = matches!(m, M::Cvtss2sd | M::Vcvtss2sd);
                let wi = if to_d { 4 } else { 8 };
                let b = self.read(ins, if v3 { 2 } else { 1 }, wi)?;
                let (r, w) = if to_d { ((f32::from_bits(b.v as u32) as f64).to_bits() as u128, 8) } else { ((f64::from_bits(b.v as u64) as f32).to_bits() as u128, 4) };
                let old = self.get(ins.op_register(if v3 { 1 } else { 0 }))?;
                self.set(ins.op_register(0), merge(old, V::of(r, w, b.bad(wi)), w))?;
            }
            M::Ucomiss | M::Ucomisd | M::Comiss | M::Comisd | M::Vucomiss | M::Vucomisd | M::Vcomiss | M::Vcomisd => {
                let a = self.read(ins, 0, sw)?;
                let b = self.read(ins, 1, sw)?;
                let (fa, fb) = if sw == 8 { (f64::from_bits(a.v as u64), f64::from_bits(b.v as u64)) } else { (f32::from_bits(a.v as u32) as f64, f32::from_bits(b.v as u32) as f64) };
                let (z, p, c) = if fa.is_nan() || fb.is_nan() { (true, true, true) } else if fa < fb { (false, false, true) } else if fa == fb { (true, false, false) } else { (false, false, false) };
                self.put(ZF, z); self.put(PF, p); self.put(CF, c); self.put(OF, false); self.put(SF, false);
                self.fu = a.bad(sw) || b.bad(sw);
            }
            M::Xorps | M::Xorpd | M::Pxor | M::Andps | M::Andpd | M::Pand | M::Orps | M::Orpd | M::Por | M::Andnps | M::Andnpd | M::Pandn
            | M::Vxorps | M::Vxorpd | M::Vpxor | M::Vandps | M::Vandpd | M::Vpand | M::Vorps | M::Vorpd | M::Vpor | M::Vandnps | M::Vandnpd | M::Vpandn => {
                let v3 = ins.op_count() == 3;
                let (ia, ib) = if v3 { (1, 2) } else { (0, 1) };
                // xor of a register with itself is zero whatever it held
                let same = ins.op_kind(ia) == OpKind::Register && ins.op_kind(ib) == OpKind::Register && ins.op_register(ia) == ins.op_register(ib);
                let a = self.read(ins, ia, 16)?;
                let b = self.read(ins, ib, 16)?;
                let k = name.trim_start_matches('V').to_lowercase();
                let xor = !(k.starts_with("and") || k.starts_with("pand") || k.starts_with("or") || k.starts_with("por"));
                let r = if k.starts_with("andn") || k.starts_with("pandn") { !a.v & b.v }
                    else if k.starts_with("and") || k.starts_with("pand") { a.v & b.v }
                    else if k.starts_with("or") || k.starts_with("por") { a.v | b.v }
                    else { a.v ^ b.v };
                let u = if same && xor { 0 } else { a.u | b.u };
                self.set(ins.op_register(0), V { v: r, u })?;
            }
            _ => {
                // lane shuffles, shifts and compares (`vector::op`), operands
                // in the lifter's order: the destination when it is read, the
                // sources, the immediate
                let write_only = matches!(iced_x86::InstructionInfoFactory::new().info(ins).op0_access(), iced_x86::OpAccess::Write);
                let w = self.op_w(ins, 0);
                if w > 16 || ins.op_count() == 0 { return Ok(false); }
                let mut args = Vec::new();
                let mut undef = false;
                for i in (write_only as u32)..ins.op_count() {
                    let wi = self.op_w(ins, i).min(16);
                    let v = self.read(ins, i, wi)?;
                    undef |= v.bad(wi);
                    args.push(v.v);
                }
                let lname = name.to_lowercase();
                let r = vector::op(&lname, &args, w).or_else(|| lname.strip_prefix('v').and_then(|n| vector::op(n, &args, w)));
                let Some(r) = r else { return Ok(false) };
                self.write(ins, 0, w, V::of(r, w, undef))?;
            }
        }
        Ok(true)
    }

    /// Execute one instruction that is not a control transfer; the address
    /// of the next one.
    fn step(&mut self, ins: &Instruction) -> Res<u64> {
        let m = ins.mnemonic();
        let next = ins.next_ip();
        let w0 = if ins.op_count() > 0 { self.op_w(ins, 0) } else { 8 };
        match m {
            M::Nop | M::Pause | M::Endbr64 | M::Endbr32 | M::Prefetchw | M::Prefetcht0 | M::Prefetcht1 | M::Prefetcht2 | M::Prefetchnta
            | M::Lfence | M::Mfence | M::Sfence | M::Vzeroupper | M::Ldmxcsr
            // the direction flag is clear at every call and return (ABI)
            | M::Cld => {}
            M::Int3 | M::Ud2 | M::Hlt => return Err(Exit::Stop),
            M::Stmxcsr => self.write(ins, 0, 4, V::def(MXCSR as u128))?,
            M::Mov => {
                let v = self.read(ins, 1, w0)?;
                self.write(ins, 0, w0, v)?;
            }
            M::Movzx | M::Movsx | M::Movsxd => {
                let ws = self.op_w(ins, 1);
                let x = self.read(ins, 1, ws)?;
                let v = x.lo();
                let (v, u) = if m == M::Movzx { (v & mask(ws), x.u & bytes(ws)) }
                    else { (sx(v, ws) as u64, if x.bad(ws) && (x.u >> (ws - 1)) & 1 == 1 { bytes(w0) } else { x.u & bytes(ws) }) };
                self.write(ins, 0, w0, V { v: v as u128, u })?;
            }
            M::Lea => {
                let (b, i) = (ins.memory_base(), ins.memory_index());
                let bad = (b != Register::None && !ins.is_ip_rel_memory_operand() && self.get(b)?.u != 0) || (i != Register::None && self.get(i)?.u != 0);
                let was = self.arbitrary;
                let a = self.ea(ins, false)?;
                // an address computed, not accessed: only undefined
                self.arbitrary = was;
                self.write(ins, 0, w0, V::of(a as u128, w0, bad))?;
            }
            M::Xchg => {
                let a = self.read(ins, 0, w0)?;
                let b = self.read(ins, 1, w0)?;
                self.write(ins, 0, w0, b)?;
                self.write(ins, 1, w0, a)?;
            }
            M::Add | M::Adc | M::Sub | M::Sbb | M::Cmp => {
                let a = self.read(ins, 0, w0)?;
                let b = self.read(ins, 1, w0)?;
                let carry = matches!(m, M::Adc | M::Sbb);
                // sub r, r and sbb r, r do not depend on r
                let same = ins.op_kind(0) == OpKind::Register && ins.op_kind(1) == OpKind::Register && ins.op_register(0) == ins.op_register(1) && matches!(m, M::Sub | M::Sbb);
                let undef = (!same && (a.bad(w0) || b.bad(w0))) || (carry && self.fu);
                if carry && self.fu { self.arbitrary = true; }
                let c = carry && self.flag(CF);
                let r = if matches!(m, M::Add | M::Adc) { self.add_flags(a.lo(), b.lo(), c as u64, w0) } else { self.sub_flags(a.lo(), b.lo(), c as u64, w0) };
                self.fu = undef;
                if m != M::Cmp { self.write(ins, 0, w0, V::of(r as u128, w0, undef))?; }
            }
            M::And | M::Or | M::Xor | M::Test => {
                let a = self.read(ins, 0, w0)?;
                let b = self.read(ins, 1, w0)?;
                let same = ins.op_kind(0) == OpKind::Register && ins.op_kind(1) == OpKind::Register && ins.op_register(0) == ins.op_register(1) && m == M::Xor;
                let r = match m { M::Or => a.lo() | b.lo(), M::Xor => a.lo() ^ b.lo(), _ => a.lo() & b.lo() } & mask(w0);
                // the /GS cookie mixed with the frame address (`xor rax, rsp`,
                // `xor eax, ebp`): a value the decompiled code drops with
                // the check, so whatever reads it is outside the comparison
                let cookie = m == M::Xor && ins.op_kind(1) == OpKind::Register
                    && matches!(ins.op_register(1), Register::RSP | Register::ESP | Register::RBP | Register::EBP);
                let undef = !same && (a.bad(w0) || b.bad(w0)) || cookie;
                self.logic(r, w0);
                self.fu = undef;
                if m != M::Test { self.write(ins, 0, w0, V::of(r as u128, w0, undef))?; }
            }
            M::Inc | M::Dec => {
                let a = self.read(ins, 0, w0)?;
                let cf = self.flag(CF);
                let r = if m == M::Inc { self.add_flags(a.lo(), 1, 0, w0) } else { self.sub_flags(a.lo(), 1, 0, w0) };
                self.put(CF, cf);
                self.fu = a.bad(w0);
                self.write(ins, 0, w0, V::of(r as u128, w0, a.bad(w0)))?;
            }
            M::Neg => {
                let a = self.read(ins, 0, w0)?;
                let r = self.sub_flags(0, a.lo(), 0, w0);
                self.fu = a.bad(w0);
                self.write(ins, 0, w0, V::of(r as u128, w0, a.bad(w0)))?;
            }
            M::Not => {
                let a = self.read(ins, 0, w0)?;
                self.write(ins, 0, w0, V { v: !a.v & mask128(w0), u: a.u })?;
            }
            M::Shl | M::Sal | M::Shr | M::Sar | M::Rol | M::Ror => self.shift(ins, m)?,
            M::Imul if ins.op_count() >= 2 => {
                let (a, b) = if ins.op_count() == 3 { (self.read(ins, 1, w0)?, self.read(ins, 2, w0)?) } else { (self.read(ins, 0, w0)?, self.read(ins, 1, w0)?) };
                let p = sx(a.lo(), w0) as i128 * sx(b.lo(), w0) as i128;
                let r = p as u64 & mask(w0);
                let over = sx(r, w0) as i128 != p;
                let undef = a.bad(w0) || b.bad(w0);
                self.put(CF, over);
                self.put(OF, over);
                self.szp(r, w0);
                self.fu = undef;
                self.write(ins, 0, w0, V::of(r as u128, w0, undef))?;
            }
            M::Mul | M::Imul | M::Div | M::Idiv => self.muldiv(ins, m)?,
            M::Shld | M::Shrd if ins.op_count() == 3 => {
                let bits = w0 as u32 * 8;
                let a = self.read(ins, 0, w0)?;
                let b = self.read(ins, 1, w0)?;
                let cx = self.read(ins, 2, 1)?;
                let c = cx.lo() as u32 & if w0 == 8 { 63 } else { 31 };
                if cx.bad(1) { self.arbitrary = true; }
                // a zero count writes the destination still (zero-extended)
                if c == 0 { self.write(ins, 0, w0, a)?; }
                if c != 0 {
                    if c >= bits { return unknown("double shift by the operand size or more".into()); }
                    let (x, y) = (a.lo() & mask(w0), b.lo() & mask(w0));
                    let (r, cf) = if m == M::Shld { (((x << c) | (y >> (bits - c))) & mask(w0), (x >> (bits - c)) & 1 == 1) }
                        else { (((x >> c) | (y << (bits - c))) & mask(w0), (x >> (c - 1)) & 1 == 1) };
                    let undef = a.bad(w0) || b.bad(w0) || cx.bad(1);
                    self.szp(r, w0);
                    self.put(CF, cf);
                    self.fu = undef;
                    self.write(ins, 0, w0, V::of(r as u128, w0, undef))?;
                }
            }
            M::Rcl | M::Rcr => {
                let bits = w0 as u32 * 8;
                let a = self.read(ins, 0, w0)?;
                let cx = if ins.op_count() > 1 { self.read(ins, 1, 1)? } else { V::def(1) };
                let c = cx.lo() as u32 & if w0 == 8 { 63 } else { 31 };
                if cx.bad(1) { self.arbitrary = true; }
                let undef = a.bad(w0) || cx.bad(1) || self.fu;
                let (mut x, mut cf) = (a.lo() & mask(w0), self.flag(CF));
                for _ in 0..c % (bits + 1) {
                    if m == M::Rcl { let out = (x >> (bits - 1)) & 1 == 1; x = ((x << 1) | cf as u64) & mask(w0); cf = out; }
                    else { let out = x & 1 == 1; x = (x >> 1) | ((cf as u64) << (bits - 1)); cf = out; }
                }
                if c != 0 {
                    self.put(CF, cf);
                    self.fu = undef;
                    self.write(ins, 0, w0, V::of(x as u128, w0, undef))?;
                } else {
                    self.write(ins, 0, w0, a)?;
                }
            }
            M::Stosb | M::Stosw | M::Stosd | M::Stosq | M::Lodsb | M::Lodsw | M::Lodsd | M::Lodsq
            | M::Movsb | M::Movsw | M::Movsd | M::Movsq if !ins.has_rep_prefix() && !ins.has_repne_prefix()
                && (ins.op_count() == 0 || matches!(ins.op0_kind(), OpKind::MemoryESRDI | OpKind::MemoryESEDI | OpKind::MemoryESDI)
                    || matches!(ins.op_kind(ins.op_count() - 1), OpKind::MemorySegRSI | OpKind::MemorySegESI | OpKind::MemorySegSI)) => {
                let name = format!("{m:?}");
                let sz: u8 = match name.chars().last() { Some('b') => 1, Some('w') => 2, Some('d') => 4, _ => 8 };
                let wrap = |a: u64| match pw() { 4 => a & 0xffff_ffff, 2 => a & 0xffff, _ => a };
                if (name.starts_with("Stos") || name.starts_with("Movs")) && self.gu[7] != 0 { self.arbitrary = true; }
                if (name.starts_with("Lods") || name.starts_with("Movs")) && self.gu[6] != 0 { self.arbitrary = true; }
                // (x86-16: es:di and ds:si, or the source's segment override)
                let (di, si) = if pw() == 2 { (self.lin(Register::ES, self.gpr[7]), self.lin(ins.memory_segment(), self.gpr[6])) } else { (self.gpr[7], self.gpr[6]) };
                match &name[..4] {
                    "Stos" => {
                        let v = self.get(match sz { 1 => Register::AL, 2 => Register::AX, 4 => Register::EAX, _ => Register::RAX })?;
                        self.seg_alias(Register::ES, di);
                        self.mem.write_bytes(di, sz, v.v, v.u);
                        self.gpr[7] = wrap(self.gpr[7].wrapping_add(sz as u64));
                    }
                    "Lods" => {
                        let (v, u) = self.mem.read_bytes(si, sz);
                        self.set(match sz { 1 => Register::AL, 2 => Register::AX, 4 => Register::EAX, _ => Register::RAX }, V { v, u })?;
                        self.gpr[6] = wrap(self.gpr[6].wrapping_add(sz as u64));
                    }
                    _ => {
                        let (v, u) = self.mem.read_bytes(si, sz);
                        self.seg_alias(Register::ES, di);
                        self.mem.write_bytes(di, sz, v, u);
                        self.gpr[6] = wrap(self.gpr[6].wrapping_add(sz as u64));
                        self.gpr[7] = wrap(self.gpr[7].wrapping_add(sz as u64));
                    }
                }
            }
            // x86-16: a software interrupt is a call (see the lifter): ax and dx
            // its results, bx and cx set, the flags from its result too
            M::Out | M::In if crate::realmode::port_call(ins).is_some() => {
                let (tag, w, _) = crate::realmode::port_call(ins).unwrap();
                // (a port access changes no register but al/ax, no flag)
                let k = self.io_call(ins.ip(), tag)?;
                if m == M::In { self.set(if w == 1 { Register::AL } else { Register::AX }, V::def((stub_rax(self.seed, k) & mask(w)) as u128))?; }
            }
            M::Cli | M::Sti if pw() == 2 => {}
            M::Stc | M::Clc => self.put(CF, m == M::Stc),
            M::Cmc => { let c = self.flag(CF); self.put(CF, !c); }
            M::Int if pw() == 2 => {
                let n = ins.immediate(0);
                // the DOS service asked for (ah) and what it keeps
                let keeps = if n == 0x21 && self.gu[0] & 2 == 0 { crate::realmode::int21_keeps((self.gpr[0] >> 8) as u8) } else { 0 };
                let before = [(self.gpr[3], self.gu[3]), (self.gpr[1], self.gu[1]), (self.gpr[2], self.gu[2])];
                let es = (self.sreg[0], self.su[0]);
                self.call(ins.ip(), n, None, false, false, 0)?;
                let k = self.calls.len() - 1;
                for (i, (r, bit)) in [(3usize, 1u8), (1, 2), (2, 4)].into_iter().enumerate() {
                    if keeps & bit != 0 { (self.gpr[r], self.gu[r]) = before[i]; } else { self.gpr[r] = stub_clobber(self.seed, k, r as u32) & 0xffff; self.gu[r] = 0; }
                }
                let fl = stub_clobber(self.seed, k, 40);
                self.put(CF, fl & 1 != 0); self.put(PF, fl & 4 != 0); self.put(ZF, fl & 0x40 != 0); self.put(SF, fl & 0x80 != 0);
                self.fu = false;
                if keeps & 8 != 0 { (self.sreg[0], self.su[0]) = es; } else { self.su[0] = true; }
            }
            M::Scasb | M::Scasw | M::Cmpsb | M::Cmpsw if pw() <= 4 && ins.op_count() >= 1
                && matches!(ins.op_kind(ins.op_count() - 1), OpKind::MemoryESDI | OpKind::MemoryESEDI | OpKind::MemorySegSI | OpKind::MemorySegESI) => {
                let sz: u8 = if matches!(m, M::Scasb | M::Cmpsb) { 1 } else { 2 };
                let scas = matches!(m, M::Scasb | M::Scasw);
                let rep = ins.has_repe_prefix() || ins.has_repne_prefix();
                let p = pw();
                let wrap = |a: u64| if p == 2 { a & 0xffff } else { a & 0xffff_ffff };
                let acc = self.get(if sz == 1 { Register::AL } else { Register::AX })?;
                loop {
                    if rep {
                        let c = self.get(if p == 2 { Register::CX } else { Register::ECX })?;
                        if c.u != 0 { return unknown("rep count undefined".into()); }
                        if c.lo() == 0 { break; }
                        let c2 = wrap(c.lo().wrapping_sub(1));
                        self.set(if p == 2 { Register::CX } else { Register::ECX }, V::def(c2 as u128))?;
                    }
                    if self.gu[7] != 0 || (!scas && self.gu[6] != 0) { self.arbitrary = true; }
                    let (di, si) = if p == 2 { (self.lin(Register::ES, self.gpr[7]), self.lin(ins.memory_segment(), self.gpr[6])) } else { (self.gpr[7], self.gpr[6]) };
                    let y = { let (v, u) = self.mem.read_bytes(di, sz); V { v, u } };
                    let x = if scas { acc } else { let (v, u) = self.mem.read_bytes(si, sz); V { v, u } };
                    self.sub_flags(x.lo(), y.lo(), 0, sz);
                    self.fu = x.bad(sz) || y.bad(sz);
                    self.gpr[7] = wrap(self.gpr[7].wrapping_add(sz as u64));
                    if !scas { self.gpr[6] = wrap(self.gpr[6].wrapping_add(sz as u64)); }
                    if !rep { break; }
                    if self.fu { self.arbitrary = true; }
                    let z = self.flag(ZF);
                    if z == ins.has_repne_prefix() { break; }
                }
            }
            M::Cbw => { let a = self.get(Register::AL)?; self.set(Register::AX, V::of(sx(a.lo(), 1) as u64 as u128, 2, a.bad(1)))?; }
            M::Cwde => { let a = self.get(Register::AX)?; self.set(Register::EAX, V::of(sx(a.lo(), 2) as u64 as u128, 4, a.bad(2)))?; }
            M::Cdqe => { let a = self.get(Register::EAX)?; self.set(Register::RAX, V::of(sx(a.lo(), 4) as u64 as u128, 8, a.bad(4)))?; }
            M::Cwd | M::Cdq | M::Cqo => {
                let (w, src, dst) = match m { M::Cwd => (2, Register::AX, Register::DX), M::Cdq => (4, Register::EAX, Register::EDX), _ => (8, Register::RAX, Register::RDX) };
                let a = self.get(src)?;
                let s = if sign(a.lo(), w) { mask(w) } else { 0 };
                self.set(dst, V::of(s as u128, w, a.bad(w)))?;
            }
            M::Push => {
                let p = pw();
                let w = match ins.op_kind(0) { OpKind::Register => ins.op_register(0).size() as u8, OpKind::Memory => mem_w(ins), _ => p };
                if w != p || p != 2 && ins.op_kind(0) == OpKind::Register && ins.op_register(0).is_segment_register() { return unknown("16-bit push".into()); }
                let v = self.read(ins, 0, p)?;
                self.push(v);
            }
            M::Pop => {
                let p = pw();
                if w0 != p || p != 2 && ins.op_kind(0) == OpKind::Register && ins.op_register(0).is_segment_register() { return unknown("16-bit pop".into()); }
                let v = self.pop();
                // a memory destination's address uses the incremented rsp
                self.write(ins, 0, p, v)?;
            }
            M::Pushf if pw() == 2 => {
                let b = |f: u8, at: u32| (self.flag(f) as u128) << at;
                let v = b(CF, 0) | b(PF, 2) | b(ZF, 6) | b(SF, 7) | b(OF, 11) | 0x202;
                let u = if self.fu { 3 } else { 0 };
                self.push(V { v, u });
            }
            M::Popf if pw() == 2 => {
                let x = self.pop();
                let v = x.lo();
                self.put(CF, v & 1 != 0); self.put(PF, v & 4 != 0); self.put(ZF, v & 0x40 != 0); self.put(SF, v & 0x80 != 0); self.put(OF, v & 0x800 != 0);
                self.fu = x.u & 3 != 0;
            }
            M::Leave => {
                self.gpr[4] = self.gpr[5];
                let v = self.pop();
                self.set(match pw() { 4 => Register::EBP, 2 => Register::BP, _ => Register::RBP }, v)?;
                self.pushed = 0;
            }
            // x86-16: a far pointer's offset into the register, its segment into es/ds
            M::Les | M::Lds if pw() == 2 && ins.op1_kind() == OpKind::Memory => {
                let off = self.ea(ins, false)?;
                let lo = { let a = self.lin(ins.memory_segment(), off); self.mem.read(a, 2) };
                let hi = { let a = self.lin(ins.memory_segment(), off.wrapping_add(2)); self.mem.read(a, 2) };
                self.set(ins.op0_register(), V { v: lo.v, u: lo.u })?;
                self.set(if m == M::Les { Register::ES } else { Register::DS }, V { v: hi.v, u: hi.u })?;
            }
            M::Enter if pw() == 2 && ins.immediate(1) == 0 => {
                let bp = self.get(Register::BP)?;
                self.push(bp);
                self.pushed -= 2;
                self.gpr[5] = self.gpr[4];
                self.gu[5] = 0;
                self.gpr[4] = self.gpr[4].wrapping_sub(ins.immediate(0)) & 0xffff;
            }
            M::Bswap => {
                let a = self.read(ins, 0, w0)?;
                let r = if w0 == 8 { a.lo().swap_bytes() } else { (a.lo() as u32).swap_bytes() as u64 };
                self.write(ins, 0, w0, V::of(r as u128, w0, a.bad(w0)))?;
            }
            M::Popcnt | M::Tzcnt | M::Lzcnt | M::Bsf | M::Bsr => {
                let ax = self.read(ins, 1, w0)?;
                let a = ax.lo() & mask(w0);
                let undef = ax.bad(w0);
                let bits = w0 as u32 * 8;
                self.fu = undef;
                match m {
                    M::Popcnt => { let r = a.count_ones() as u64; self.flags = 0; self.put(ZF, a == 0); self.write(ins, 0, w0, V::of(r as u128, w0, undef))?; }
                    M::Tzcnt | M::Lzcnt => {
                        let r = if a == 0 { bits } else if m == M::Tzcnt { a.trailing_zeros() } else { a.leading_zeros() - (64 - bits) } as u64;
                        self.put(CF, a == 0);
                        self.put(ZF, r == 0);
                        self.write(ins, 0, w0, V::of(r as u128, w0, undef))?;
                    }
                    _ => {
                        // a zero source leaves the destination as it was
                        self.put(ZF, a == 0);
                        if a != 0 {
                            let r = if m == M::Bsf { a.trailing_zeros() } else { 63 - a.leading_zeros() } as u64;
                            self.write(ins, 0, w0, V::of(r as u128, w0, undef))?;
                        }
                    }
                }
            }
            M::Bt | M::Bts | M::Btr | M::Btc => {
                if ins.op0_kind() == OpKind::Memory && ins.op_kind(1) == OpKind::Register { return unknown("bit string operation".into()); }
                let a = self.read(ins, 0, w0)?;
                let nx = self.read(ins, 1, 1)?;
                let n = nx.lo() as u32 & (w0 as u32 * 8 - 1);
                let undef = a.bad(w0) || nx.bad(1);
                self.put(CF, (a.lo() >> n) & 1 == 1);
                self.fu = undef;
                let r = match m { M::Bts => a.lo() | (1 << n), M::Btr => a.lo() & !(1 << n), M::Btc => a.lo() ^ (1 << n), _ => a.lo() };
                if m != M::Bt { self.write(ins, 0, w0, V::of(r as u128, w0, undef))?; }
            }
            M::Xadd => {
                let a = self.read(ins, 0, w0)?;
                let b = self.read(ins, 1, w0)?;
                let r = self.add_flags(a.lo(), b.lo(), 0, w0);
                let undef = a.bad(w0) || b.bad(w0);
                self.fu = undef;
                self.write(ins, 1, w0, a)?;
                self.write(ins, 0, w0, V::of(r as u128, w0, undef))?;
            }
            M::Cmpxchg => {
                let acc = self.get(match w0 { 8 => Register::RAX, 4 => Register::EAX, 2 => Register::AX, _ => Register::AL })?;
                let d = self.read(ins, 0, w0)?;
                self.sub_flags(acc.lo(), d.lo(), 0, w0);
                self.fu = acc.bad(w0) || d.bad(w0);
                if self.fu { self.arbitrary = true; }
                if acc.lo() & mask(w0) == d.lo() & mask(w0) {
                    let s = self.read(ins, 1, w0)?;
                    self.write(ins, 0, w0, s)?;
                } else {
                    let r = match w0 { 8 => Register::RAX, 4 => Register::EAX, 2 => Register::AX, _ => Register::AL };
                    self.set(r, d)?;
                }
            }
            M::Stosb | M::Stosw | M::Stosd | M::Stosq | M::Movsb | M::Movsw | M::Movsd | M::Movsq
                if ins.has_rep_prefix() && (ins.op_count() == 0 || matches!(ins.op0_kind(), OpKind::MemoryESRDI | OpKind::MemoryESEDI | OpKind::MemoryESDI)) => {
                let sz: u8 = match m { M::Stosb | M::Movsb => 1, M::Stosw | M::Movsw => 2, M::Stosd | M::Movsd => 4, _ => 8 };
                let n = self.get(if pw() == 2 { Register::CX } else { Register::RCX })?;
                if n.u != 0 { return unknown("rep count undefined".into()); }
                let n = n.lo();
                if n > MAX_BLOCK_OP { return unknown("rep count too large".into()); }
                let stos = matches!(m, M::Stosb | M::Stosw | M::Stosd | M::Stosq);
                let fill = self.get(match sz { 1 => Register::AL, 2 => Register::AX, 4 => Register::EAX, _ => Register::RAX })?;
                let real = pw() == 2;
                for _ in 0..n {
                    let (di, si) = if real { (self.lin(Register::ES, self.gpr[7]), self.lin(ins.memory_segment(), self.gpr[6])) } else { (self.gpr[7], self.gpr[6]) };
                    let (v, u) = if stos { (fill.v, fill.u) } else { self.mem.read_bytes(si, sz) };
                    if real { self.seg_alias(Register::ES, di); }
                    self.mem.write_bytes(di, sz, v, u);
                    self.gpr[7] = self.gpr[7].wrapping_add(sz as u64);
                    if !stos { self.gpr[6] = self.gpr[6].wrapping_add(sz as u64); }
                    if real { self.gpr[7] &= 0xffff; self.gpr[6] &= 0xffff; }
                }
                if real { self.gpr[1] &= !0xffff; } else { self.gpr[1] = 0; }
            }
            M::Sahf => {
                let ah = self.get(Register::AH)?;
                let a = ah.lo();
                self.put(CF, a & 1 != 0); self.put(PF, a & 4 != 0); self.put(ZF, a & 0x40 != 0); self.put(SF, a & 0x80 != 0);
                self.fu = ah.bad(1);
            }
            // ah = SF ZF 0 AF 0 PF 1 CF, AF taken as 0
            M::Lahf => {
                if self.fu { self.arbitrary = true; }
                let a = (self.flag(SF) as u64) << 7 | (self.flag(ZF) as u64) << 6 | (self.flag(PF) as u64) << 2 | 2 | self.flag(CF) as u64;
                let fu = self.fu;
                self.set(Register::AH, V::of(a as u128, 1, fu))?;
            }
            _ if lift::is_x87(ins) => self.x87(ins, m)?,
            _ if is_set(m) => {
                let c = self.cond(ins.condition_code())?;
                let fu = self.fu;
                self.write(ins, 0, 1, V::of(c as u128, 1, fu))?;
            }
            _ if is_cmov(m) => {
                let c = self.cond(ins.condition_code())?;
                let v = if c { self.read(ins, 1, w0)? } else { self.read(ins, 0, w0)? };
                // a 32-bit destination is zero-extended even when not moved
                let fu = self.fu;
                self.write(ins, 0, w0, if fu { V::of(v.v, w0, true) } else { v })?;
            }
            _ => {
                if !self.sse(ins, m)? { return unknown(format!("instruction {m:?}")); }
            }
        }
        Ok(next)
    }
}

/// `[disp32]` in 32-bit code: an absolute slot (an import's).
fn absolute(ins: &Instruction) -> bool {
    pw() == 4 && ins.memory_base() == Register::None && ins.memory_index() == Register::None && ins.memory_segment() == Register::DS
}

fn fbin(k: &str, a: u128, b: u128, w: u8) -> u128 {
    if w == 8 {
        let (x, y) = (f64::from_bits(a as u64), f64::from_bits(b as u64));
        (match k { "Add" => x + y, "Sub" => x - y, "Mul" => x * y, "Div" => x / y, "Min" => if x < y { x } else { y }, _ => if x > y { x } else { y } }).to_bits() as u128
    } else {
        let (x, y) = (f32::from_bits(a as u32), f32::from_bits(b as u32));
        (match k { "Add" => x + y, "Sub" => x - y, "Mul" => x * y, "Div" => x / y, "Min" => if x < y { x } else { y }, _ => if x > y { x } else { y } }).to_bits() as u128
    }
}

/// `cvt(t)s?2si`: NaN and out-of-range values give the "integer indefinite"
/// value (the sign bit alone).
pub fn f_to_int(f: f64, w: u8, round: bool) -> u64 {
    let f = if round { f.round_ties_even() } else { f.trunc() };
    let bits = w as u32 * 8;
    let lim = 2f64.powi(bits as i32 - 1);
    if f.is_nan() || f >= lim || f < -lim { return 1u64 << (bits - 1); }
    (f as i64) as u64 & mask(w)
}

/// The analysed function as the machine walks it.
struct Code {
    insns: HashSet<u64>,
    /// Calls that end a block with no successor: they never return.
    noreturn: HashSet<u64>,
}

/// Run the machine code of `func` once from `inp`; `results` are the call
/// results the decompiled code reads (see `CallResult`).
pub fn run(prog: &Program, func: &analysis::Func, results: &HashMap<u64, CallResult>, inp: &Inputs, max_steps: usize) -> MachineRun {
    let insns: HashSet<u64> = func.blocks.iter().flat_map(|b| b.instructions.iter().copied()).collect();
    let noreturn: HashSet<u64> = func.blocks.iter().filter(|b| b.successors.is_empty() && !b.indirect).filter_map(|b| b.instructions.last().copied()).collect();
    let code = Code { insns, noreturn };
    let abi = prog.abi_of(func.va);
    // the frame below the return address is the function's own; the Win64
    // home area is the callee's to fill
    let mut fresh = vec![(stack_lo(), stack_top())];
    if abi == lift::Abi::Win64 { fresh.push((stack_top() + 8, stack_top() + 0x28)); }
    let mut cpu = Cpu { prog, mem: Mem::new(&prog.img, inp.seed, fresh), gpr: inp.gpr, gu: [0; 16], xmm: inp.xmm, xu: [0; 16], flags: 0, fu: true,
        seed: inp.seed, calls: Vec::new(), results, arbitrary: false, frame_hit: false, pushed: 0, helper_ret: None,
        fst: [(0, true); 8], fdepth: 0, fcw: 0x27f, fcc: (0, true), fpend: false,
        abi, sreg: [0, prog.img.cs_base(func.va) >> 4, dg_base() >> 4, dg_base() >> 4, 0, 0], su: [true, false, false, false, true, true] };
    // volatile registers that carry no argument hold anything at entry
    // (x86-16: ax is the first register argument, Watcom and `_fastcall`)
    if pw() != 2 { for r in [0usize, 10, 11] { cpu.gu[r] = 0xff; } }
    let float_args = abi.float_args() as usize;
    for x in abi.clobbered_xmm() { if x as usize >= float_args { cpu.xu[x as usize] = u16::MAX; } }
    // vector arguments carry their scalar part
    for x in 0..float_args.min(16) { cpu.xu[x] = 0xff00; }
    cpu.mem.write(stack_top(), pw(), Val::new(ret_addr() as u128));
    // (a far function's caller pushed its cs too)
    if abi == (lift::Abi::X16 { far: true }) { cpu.mem.write(stack_top() + 2, 2, Val::new(RET_CS as u128)); }
    inp.put_stack(&mut cpu.mem);
    let mut executed = HashSet::new();
    let mut cache: HashMap<u64, Instruction> = HashMap::new();
    let mut rip = func.va;
    let mut prev: Option<Instruction> = None;
    let mut steps = 0usize;
    let exit = loop {
        if steps >= max_steps { break Exit::Unknown("step budget exhausted (endless loop for this input?)".into()); }
        steps += 1;
        if !code.insns.contains(&rip) && cpu.helper_ret.is_none() { break Exit::Unknown(format!("left the analysed code at {rip:#x}")); }
        let ins = match cache.get(&rip) {
            Some(i) => *i,
            None => match lift::decode(&prog.img, rip) {
                Some(i) => { cache.insert(rip, i); i }
                None => break Exit::Unknown(format!("undecodable instruction at {rip:#x}")),
            },
        };
        executed.insert(rip);
        let r = match ins.mnemonic() {
            M::Call => cpu.do_call(&ins, prev.as_ref(), &code),
            M::Ret => cpu.do_ret(&ins),
            M::Jmp => cpu.do_jump(&ins, &code),
            M::Retf if pw() == 2 => cpu.do_ret(&ins),
            _ if ins.is_jcc_short_or_near() || matches!(ins.mnemonic(), M::Loop | M::Loope | M::Loopne | M::Jrcxz | M::Jecxz | M::Jcxz) => cpu.do_branch(&ins, &code),
            _ => cpu.step(&ins),
        };
        match r {
            Ok(n) => {
                // the previous instruction of the same straight-line run
                prev = (n == ins.next_ip()).then_some(ins);
                rip = n;
            }
            Err(e) => break e,
        }
    };
    MachineRun { calls: cpu.calls, exit, rax: (cpu.gpr[0], cpu.gu[0]), rdx: (cpu.gpr[2], cpu.gu[2]), st0: if cpu.fdepth > 0 { cpu.fst[cpu.fdepth - 1] } else { (0, true) }, xmm0: (cpu.xmm[0], cpu.xu[0]), mem: cpu.mem.take_delta(), executed, arbitrary: cpu.arbitrary, frame_hit: cpu.frame_hit, steps }
}

impl<'a, 'p> Cpu<'a, 'p> {
    fn do_call(&mut self, ins: &Instruction, prev: Option<&Instruction>, code: &Code) -> Res<u64> {
        let next = ins.next_ip();
        let p = pw();
        // an MSVC frame helper (`__EH_prolog3`…) builds this frame: its
        // own code runs, as on the processor
        if ins.op0_kind() == OpKind::NearBranch32 && self.helper_ret.is_none() && lift::frame_helper(&self.prog.img, ins.near_branch_target()).is_some() {
            self.push(V::def(next as u128));
            self.helper_ret = Some(next);
            return Ok(ins.near_branch_target());
        }
        let (target, callee, direct) = match ins.op0_kind() {
            OpKind::NearBranch64 | OpKind::NearBranch32 => (ins.near_branch_target(), Some(ins.near_branch_target()), true),
            OpKind::Memory if ins.is_ip_rel_memory_operand() => (self.mem.read(ins.ip_rel_memory_address(), 8).lo(), Some(ins.ip_rel_memory_address()), false),
            // 32-bit code: `call [slot]`, an import
            OpKind::Memory if absolute(ins) => { let a = ins.memory_displacement64() & mask(4); (self.mem.read(a, 4).lo(), Some(a), false) }
            _ => {
                // (x86-16 `call far [m]`: the far pointer as the decompiled code holds it)
                let t = self.read(ins, 0, if ins.code() == iced_x86::Code::Call_m1616 { 4 } else { p })?;
                if t.u != 0 { return unknown("call through an undefined pointer".into()); }
                (t.lo(), None, false)
            }
        };
        // the decompiler hides the /GS check (`xor rcx, rsp` or `xor ecx,
        // ebp` before it), stack probes (`sub rsp, rax` after) and a few
        // named helpers: they preserve every register
        let cookie = prev.is_some_and(|p| p.mnemonic() == M::Xor && p.op_count() == 2 && p.op_kind(0) == OpKind::Register
            && matches!(p.op_register(0), Register::RCX | Register::ECX) && p.op_kind(1) == OpKind::Register
            && matches!(p.op_register(1), Register::RSP | Register::ESP | Register::EBP));
        let probe = code.insns.contains(&next) && lift::decode(&self.prog.img, next).is_some_and(|n| n.mnemonic() == M::Sub
            && n.op_kind(0) == OpKind::Register && n.op_register(0) == Register::RSP && n.op_kind(1) == OpKind::Register && n.op_register(1) == Register::RAX);
        // the 32-bit stack probe allocates eax bytes itself
        let name = callee.and_then(|t| self.prog.name(t));
        if p == 4 && name.as_deref().is_some_and(|n| matches!(n, "__chkstk" | "_chkstk" | "_alloca_probe" | "__alloca_probe")) {
            if self.gu[0] & 0xf != 0 { return unknown("stack probe of an undefined size".into()); }
            self.gpr[4] = self.gpr[4].wrapping_sub(self.gpr[0] & mask(4));
            return Ok(next);
        }
        if cookie || probe || callee.is_some_and(|t| self.prog.invisible(t)) {
            // x86-16 `push cs; call near helper`: the helper returns with
            // `retf`, popping that cs back; a skipped call must pop it too
            if p == 2 && !crate::realmode::is_far(ins) && prev.is_some_and(|q| q.mnemonic() == M::Push
                && q.op0_kind() == OpKind::Register && q.op0_register() == Register::CS) { self.pop(); }
            return Ok(next);
        }
        // the decompiler drops the stack protector's check (the frame is
        // assumed intact): a run where it fires, the stubs having let a local
        // buffer overflow, is outside what is verified
        if callee.and_then(|t| self.prog.name(t)).is_some_and(|n| n == "__stack_chk_fail") {
            return unknown("the stack protector fired (stubbed callees let a local buffer overflow)".into());
        }
        // what the callee pops (32-bit code: stdcall arguments), as the
        // decompiler reads it: the callee's own `ret N` when it is analysed
        // (a callee outside the binary: the decompiler's estimate)
        let pops = if p <= 4 {
            match self.prog.deltas.borrow().get(&ins.ip()) { Some(&d) => d, None => return unknown("the stack after the call is unknown".into()) }
        } else { 0 };
        // x86-16 `push cs; call near`: a far call, the cs pushed is the return address's
        let push_cs = p == 2 && !crate::realmode::is_far(ins) && prev.is_some_and(|q| q.mnemonic() == M::Push && q.op0_kind() == OpKind::Register && q.op0_register() == Register::CS);
        self.call(ins.ip(), target, callee, direct, false, if push_cs { 2 } else { 0 })?;
        self.gpr[4] = self.gpr[4].wrapping_add(pops as u64);
        if p == 2 { self.gpr[4] &= 0xffff; }
        self.pushed = 0;
        if code.noreturn.contains(&ins.ip()) { return Err(Exit::Stop); }
        Ok(next)
    }

    fn do_ret(&mut self, ins: &Instruction) -> Res<u64> {
        let to = self.pop().lo();
        if let Some(back) = self.helper_ret {
            if to != back { return unknown(format!("a frame helper returns to {to:#x}")); }
            self.helper_ret = None;
            return Ok(back);
        }
        // (x86-16 `retf`: cs too)
        let far = ins.mnemonic() == M::Retf;
        let cs = if far { self.pop().lo() } else { RET_CS };
        if far != (self.abi == (lift::Abi::X16 { far: true })) { return unknown("a near and far return mixed".into()); }
        let n = if ins.op_count() > 0 { ins.immediate(0) } else { 0 };
        self.gpr[4] = self.gpr[4].wrapping_add(n);
        let mut at = sp0() + pw() as u64 + n + if far { 2 } else { 0 };
        if pw() == 2 { self.gpr[4] &= 0xffff; at &= 0xffff; }
        if to != ret_addr() || cs != RET_CS || self.gpr[4] != at { return unknown(format!("returns to {to:#x} with rsp at entry {:+#x}", self.gpr[4].wrapping_sub(at) as i64)); }
        Err(Exit::Ret)
    }

    /// A jump inside the function, or a tail call.
    fn goto(&mut self, ins: &Instruction, t: u64, code: &Code) -> Res<u64> {
        if code.insns.contains(&t) { return Ok(t); }
        if !self.prog.is_entry(t) { return unknown(format!("jump into foreign code at {t:#x}")); }
        self.tail(ins, t, Some(t), true)
    }

    fn tail(&mut self, ins: &Instruction, t: u64, callee: Option<u64>, direct: bool) -> Res<u64> {
        if self.gpr[4] != sp0() { return unknown("tail call with the stack not at its entry level".into()); }
        // a direct tail jump is a call from the jump's target, as the lifter makes it
        self.call(if direct { t } else { ins.ip() }, t, callee, direct, true, 0)?;
        // (to a function that never returns: a stop, as the decompiler has it)
        if direct && self.prog.function(t).is_some_and(|g| g.noreturn) { return Err(Exit::Stop); }
        Err(Exit::Ret)
    }

    fn do_jump(&mut self, ins: &Instruction, code: &Code) -> Res<u64> {
        match ins.op0_kind() {
            OpKind::NearBranch64 | OpKind::NearBranch32 | OpKind::NearBranch16 => self.goto(ins, ins.near_branch_target(), code),
            OpKind::Memory if ins.is_ip_rel_memory_operand() => {
                let t = self.mem.read(ins.ip_rel_memory_address(), 8).lo();
                if code.insns.contains(&t) { return Ok(t); }
                self.tail(ins, t, Some(ins.ip_rel_memory_address()), false)
            }
            OpKind::Memory if absolute(ins) => {
                let a = ins.memory_displacement64() & mask(4);
                let t = self.mem.read(a, 4).lo();
                if code.insns.contains(&t) { return Ok(t); }
                self.tail(ins, t, Some(a), false)
            }
            _ => {
                let far = ins.code() == iced_x86::Code::Jmp_m1616;
                let t = self.read(ins, 0, if far { 4 } else { pw() })?;
                if t.u != 0 { return unknown("jump through an undefined pointer".into()); }
                // x86-16: an offset in the code segment, or a far pointer
                let raw = t.lo();
                let t = if far { ((raw >> 16) << 4) + (raw & 0xffff) } else if pw() == 2 { self.prog.img.cs_base(ins.ip()) + (raw & 0xffff) } else { raw };
                if code.insns.contains(&t) { return Ok(t); }
                if !self.prog.is_entry(t) { return unknown(format!("indirect jump to {t:#x}")); }
                // (recorded as the decompiled code holds the pointer: x86-16, the raw value)
                self.tail(ins, if pw() == 2 { raw } else { t }, None, false)
            }
        }
    }

    fn do_branch(&mut self, ins: &Instruction, code: &Code) -> Res<u64> {
        let taken = match ins.mnemonic() {
            M::Loop | M::Loope | M::Loopne => {
                let code = format!("{:?}", ins.code());
                let w = if code.contains("RCX") { 8 } else if code.contains("ECX") { 4 } else { 2 };
                let c = self.gpr[1].wrapping_sub(1) & mask(w);
                if self.gu[1] & bytes(w) != 0 { self.arbitrary = true; }
                self.gpr[1] = c;
                c != 0 && match ins.mnemonic() { M::Loope => self.cond(ConditionCode::e)?, M::Loopne => self.cond(ConditionCode::ne)?, _ => true }
            }
            M::Jrcxz | M::Jecxz | M::Jcxz => {
                let w = match ins.mnemonic() { M::Jrcxz => 8, M::Jecxz => 4, _ => 2 };
                if self.gu[1] & bytes(w) != 0 { self.arbitrary = true; }
                self.gpr[1] & mask(w) == 0
            }
            _ => self.cond(ins.condition_code())?,
        };
        if taken { self.goto(ins, ins.near_branch_target(), code) } else { self.goto(ins, ins.next_ip(), code) }
    }
}
