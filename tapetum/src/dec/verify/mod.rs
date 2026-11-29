//! Differential check of the decompiler. The function's machine code runs in
//! a reference x86-64 emulator (`machine`) and the decompiler's result in an
//! interpreter (`interp`): first the final IL graph, then the structured AST
//! that is printed as C. Both start from the same registers and the same
//! memory (the image, then bytes derived from their address), and every call
//! is a stub that returns the same values on both sides. The calls made
//! (target, arguments, memory outside the stack at that point), the memory
//! left and the result must agree.
//!
//! A run that leaves the modelled subset (an instruction or statement
//! without semantics here, an endless loop for that input) is inconclusive,
//! never a pass. What it does not check: the C text itself (casts, folded
//! expressions are printed from the AST checked here), what a callee does
//! with its arguments, the stack frame's private contents.

pub mod interp;
pub mod machine;
pub mod vector;

use super::abi::{PType, Proto};
use super::il::{mask, ArgLoc};
use super::lift::Abi;
use super::Program;
use crate::image::Image;
use std::collections::{BTreeMap, HashMap, HashSet};

/// 32-bit code: every address below 4 GiB.
fn x86() -> bool { super::il::ptr_width() == 4 }
/// 16-bit code: addresses are `segment * 16 + offset`; ds and ss hold the
/// default data segment (DGROUP), where the stack is too.
pub fn real() -> bool { super::il::ptr_width() == 2 }
/// x86-16: the linear base of DGROUP (a raw image without one: 0x10000).
pub fn dg_base() -> u64 { super::il::dgroup16().unwrap_or(0x1000) * 16 }
/// x86-16: sp at entry (an offset in DGROUP).
pub const SP0: u64 = 0xf000;
/// The stack pointer register at entry: rsp, esp, or sp (x86-16, an offset).
pub fn sp0() -> u64 { if real() { SP0 } else { stack_top() } }
/// rsp at entry: the return address is there, rsp + 8 is 16-aligned
/// (x86-16: its linear address).
pub fn stack_top() -> u64 { if real() { dg_base() + SP0 } else if x86() { 0x7ff0_0008 } else { 0x7ff0_0000_0008 } }
fn stack_lo() -> u64 { if real() { dg_base() + 0xc000 } else { stack_top() - 0x10_0000 } }
fn stack_hi() -> u64 { if real() { dg_base() + 0x1_0000 } else { stack_top() + 0x1_0000 } }
/// Return address of the call into the function (x86-16: its ip; a far
/// function's cs is `RET_CS`).
pub fn ret_addr() -> u64 { if real() { 0xdea0 } else if x86() { 0x7fc0_dea0 } else { 0x7fc0_dead_0000 } }
pub const RET_CS: u64 = 0x7fc0;
/// What `StackAddr(o)` is: the address of the stack at entry plus `o`
/// (x86-16: a near pointer, an offset in DGROUP).
pub fn stack_addr(o: i64) -> u64 { if real() { SP0.wrapping_add(o as u64) & 0xffff } else { stack_top().wrapping_add(o as u64) } }
/// The memory a pointer value of `w` bytes designates: itself, or in
/// x86-16 a near pointer (2 bytes) into DGROUP or a far one (4 bytes,
/// segment in the high word).
pub fn linear(v: u64, w: u8) -> u64 {
    if !real() { return v; }
    if w >= 4 { ((v >> 16) & 0xffff) * 16 + (v & 0xffff) } else { dg_base() + (v & 0xffff) }
}

/// The address `i` bytes after the pointer `v` of `w` bytes (x86-16: the
/// offset wraps in its segment, as `rep stos` and a near `memset` do).
pub fn linear_at(v: u64, w: u8, i: u64) -> u64 {
    if !real() { return v.wrapping_add(i); }
    linear((v & !0xffff) | (v.wrapping_add(i) & 0xffff), w)
}
pub fn gs_base() -> u64 { if x86() { 0x7fe0_0000 } else { 0x7fe0_0000_0000 } }
pub fn fs_base() -> u64 { if x86() { 0x7fd0_0000 } else { 0x7fd0_0000_0000 } }
/// What `stmxcsr` stores: the default control word.
pub const MXCSR: u64 = 0x1f80;
/// Longest `rep stos`/`rep movs` or `memset`/`memcpy` modelled.
pub const MAX_BLOCK_OP: u64 = 1 << 20;
/// Most calls one run may make.
pub const MAX_CALLS: usize = 4096;
/// Bytes a callee may fill behind a pointer into its caller's frame.
pub const OUT_PARAM: u64 = 256;

pub fn in_stack(a: u64) -> bool { (stack_lo()..stack_hi()).contains(&a) }

/// SplitMix64 finalizer over two words.
pub fn mix(a: u64, b: u64) -> u64 {
    let mut z = a ^ b.wrapping_mul(0x9e37_79b9_7f4a_7c15).rotate_left(29);
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

pub fn mask128(w: u8) -> u128 { if w >= 16 { u128::MAX } else { (1u128 << (w as u32 * 8)) - 1 } }

/// A value, and whether it is undefined (an uninitialized variable, a
/// register a call destroyed, flags the decompiler did not model…).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Val {
    pub v: u128,
    /// Undefined bytes: bit i = byte i.
    pub u: u16,
}

/// Mask of the bytes of a `w`-byte value.
pub fn bytes(w: u8) -> u16 { if w >= 16 { u16::MAX } else { (1u16 << w) - 1 } }

impl Val {
    pub fn new(v: u128) -> Val { Val { v, u: 0 } }
    pub fn undefined() -> Val { Val { v: 0, u: u16::MAX } }
    /// `w` bytes of `v`, all undefined when `bad`.
    pub fn of(v: u128, w: u8, bad: bool) -> Val { Val { v: v & mask128(w), u: if bad { bytes(w) } else { 0 } } }
    /// Some byte is undefined.
    pub fn bad(self) -> bool { self.u != 0 }
    pub fn lo(self) -> u64 { self.v as u64 }
}

/// A stack page: bytes, and per byte whether it was written and whether
/// the value written was undefined.
struct Page {
    data: [u8; 4096],
    written: [u64; 64],
    undef: [u64; 64],
}

/// Memory as both sides see it: their writes over the image over bytes
/// derived from the address.
pub struct Mem<'a> {
    img: &'a Image,
    seed: u64,
    /// Stack pages written so far (by page number).
    stack: HashMap<u64, Box<Page>>,
    /// Bytes written outside the stack, with whether the value written was
    /// undefined.
    other: BTreeMap<u64, (u8, bool)>,
    /// Addresses of `other` written since the last `take_delta`.
    dirty: std::collections::BTreeSet<u64>,
    /// Where the frame's saved registers start (out-parameters stop there).
    pub fill_top: u64,
    /// Ranges whose bytes are undefined until written: for the interpreter
    /// the whole stack (a C local starts uninitialized), for the machine its
    /// own frame and the Win64 home area.
    pub fresh: Vec<(u64, u64)>,
}

impl<'a> Mem<'a> {
    pub fn new(img: &'a Image, seed: u64, fresh: Vec<(u64, u64)>) -> Mem<'a> {
        Mem { img, seed, stack: HashMap::new(), other: BTreeMap::new(), dirty: Default::default(), fresh, fill_top: stack_top() }
    }

    /// The byte at `a` and whether it is undefined.
    fn byte(&self, a: u64, page: Option<&Page>) -> (u8, bool) {
        if in_stack(a) {
            if let Some(p) = page {
                let i = (a & 4095) as usize;
                if p.written[i / 64] & (1 << (i % 64)) != 0 { return (p.data[i], p.undef[i / 64] & (1 << (i % 64)) != 0); }
            }
        } else if let Some(&x) = self.other.get(&a) {
            return x;
        }
        (Self::initial(self.img, self.seed, a), self.fresh.iter().any(|r| (r.0..r.1).contains(&a)))
    }

    /// The frame starts undefined, up to the return address: the stack
    /// parameters above are the caller's (a C local starts uninitialized).
    pub fn stack_fresh(params_at: u64) -> Vec<(u64, u64)> { vec![(stack_lo(), stack_top() + if x86() || real() { params_at } else { 8 })] }

    /// The byte at `a` before anything is written.
    pub fn initial(img: &Image, seed: u64, a: u64) -> u8 {
        match img.va_bytes(a, 1) {
            Some(b) => b[0],
            // zero-filled memory: null pointers end lists, lengths are 0
            None if zero_memory(seed) => 0,
            None => mix(seed, a) as u8,
        }
    }

    /// Value and undefined bytes (bit i = byte i).
    pub fn read_bytes(&self, a: u64, w: u8) -> (u128, u16) {
        let mut v = 0u128;
        let mut u = 0u16;
        let mut cur: Option<(u64, Option<&Page>)> = None;
        for i in 0..w.min(16) as u64 {
            let at = a.wrapping_add(i);
            let pn = at >> 12;
            let page = match cur {
                Some((n, p)) if n == pn => p,
                _ => { let p = self.stack.get(&pn).map(|b| &**b); cur = Some((pn, p)); p }
            };
            let (b, und) = self.byte(at, page);
            if und { u |= 1 << i; }
            v |= (b as u128) << (8 * i);
        }
        (v, u)
    }

    pub fn read(&self, a: u64, w: u8) -> Val {
        let (v, u) = self.read_bytes(a, w);
        Val { v, u }
    }

    pub fn write_bytes(&mut self, a: u64, w: u8, v: u128, u: u16) {
        for i in 0..w.min(16) as u64 {
            let at = a.wrapping_add(i);
            let (b, und) = ((v >> (8 * i)) as u8, u & (1 << i) != 0);
            if in_stack(at) {
                let p = self.stack.entry(at >> 12).or_insert_with(|| Box::new(Page { data: [0; 4096], written: [0; 64], undef: [0; 64] }));
                let k = (at & 4095) as usize;
                p.data[k] = b;
                p.written[k / 64] |= 1 << (k % 64);
                if und { p.undef[k / 64] |= 1 << (k % 64) } else { p.undef[k / 64] &= !(1 << (k % 64)) }
            } else {
                self.other.insert(at, (b, und));
                self.dirty.insert(at);
            }
        }
    }

    pub fn write(&mut self, a: u64, w: u8, val: Val) {
        self.write_bytes(a, w, val.v, val.u);
    }

    /// What the k-th call writes through a pointer `p` into the caller's
    /// frame (an out-parameter): the bytes after `p` not written yet, up to
    /// `OUT_PARAM` of them, get values derived from the call and the address.
    /// Bytes already written (fields set before the call) are kept.
    pub fn fill_out_param(&mut self, p: u64, seed: u64, k: usize) {
        if !(stack_lo()..stack_top()).contains(&p) { return; }
        let end = (p + OUT_PARAM).min(stack_top()).min(self.fill_top);
        if p >= end { return; }
        for a in p..end {
            let written = self.stack.get(&(a >> 12)).is_some_and(|pg| { let i = (a & 4095) as usize; pg.written[i / 64] & (1 << (i % 64)) != 0 });
            // (the last byte a zero: a string the callee writes ends there)
            if !written { self.write_bytes(a, 1, if a + 1 == end { 0 } else { mix(seed ^ (k as u64).wrapping_mul(0x9e37_79b9), a) as u128 }, 0); }
        }
    }

    /// The bytes outside the stack written since the previous call (their
    /// current values): a run keeps one delta per call instead of a copy of
    /// everything written so far.
    pub fn take_delta(&mut self) -> BTreeMap<u64, (u8, bool)> {
        let dirty = std::mem::take(&mut self.dirty);
        dirty.into_iter().map(|a| (a, self.other[&a])).collect()
    }
}

/// Registers at entry: x86 numbering (rax, rcx, rdx, rbx, rsp, rbp, rsi,
/// rdi, r8…), xmm0-15.
#[derive(Clone)]
pub struct Inputs {
    pub gpr: [u64; 16],
    pub xmm: [u128; 16],
    /// 32-bit code: the stack parameters (the words above the return
    /// address), drawn like the registers.
    pub stack: [u64; 16],
    /// Seeds the memory bytes and the call results.
    pub seed: u64,
    /// 32- and 16-bit code: where the stack parameters start, from the
    /// stack pointer at entry (the return address's size: 4, x86-16 2 or 4
    /// for a far function).
    pub params_at: u64,
    /// The top of the function's locals (below the registers its prologue
    /// saves), from the stack pointer at entry: a callee filling an
    /// out-parameter stops there.
    pub frame_top: i64,
}

impl Inputs {
    /// 32- and 16-bit code: write the stack parameters into `mem`.
    pub fn put_stack(&self, mem: &mut Mem) {
        mem.fill_top = stack_top().wrapping_add(self.frame_top as u64);
        if !x86() && !real() { return; }
        let p = super::il::ptr_width() as u64;
        for (k, v) in self.stack.iter().enumerate() { mem.write(stack_top() + self.params_at + p * k as u64, p as u8, Val::new(*v as u128)); }
    }

    /// 32- and 16-bit code: the byte at `a` among the stack parameters at entry.
    pub fn stack_byte(&self, a: u64) -> Option<u8> {
        let p = super::il::ptr_width() as u64;
        let i = a.checked_sub(stack_top() + self.params_at)?;
        ((x86() || real()) && i < 16 * p).then(|| (self.stack[(i / p) as usize] >> (8 * (i % p))) as u8)
    }
}

/// Unknown memory reads as zeros (else as bytes derived from the address):
/// the seed's low bit.
pub fn zero_memory(seed: u64) -> bool { seed & 1 == 1 }

/// Inputs of run `run`: small counts, any value, small signed values, a mix;
/// runs 4 and up see zero-filled unknown memory.
pub fn inputs(run: usize, salt: u64) -> Inputs {
    let seed = (mix(salt, run as u64 + 1) & !1) | (run >= 4) as u64;
    let draw = |k: u64| {
        let h = mix(seed, k);
        let v = match run % 4 {
            0 => h % 17,
            1 => h,
            2 => ((h % 2001) as i64 - 1000) as u64,
            _ => if h & 1 == 0 { (h >> 1) % 5 } else { h },
        };
        // 32-bit code: 32-bit words (16-bit code: 16-bit ones)
        if x86() { v & 0xffff_ffff } else if real() { v & 0xffff } else { v }
    };
    let mut gpr = [0u64; 16];
    for (r, g) in gpr.iter_mut().enumerate() { *g = draw(r as u64); }
    let mut stack = [0u64; 16];
    for (k, s) in stack.iter_mut().enumerate() { *s = draw(0x200 + k as u64); }
    gpr[4] = sp0();
    let mut xmm = [0u128; 16];
    for (x, v) in xmm.iter_mut().enumerate() {
        let h = mix(seed, 0x100 + x as u64);
        let d = ((h % 2001) as i64 - 1000) as f64 / 8.0;
        // doubles on even runs, floats on odd ones
        *v = if run % 2 == 0 { d.to_bits() as u128 } else { (d as f32).to_bits() as u128 | ((((h >> 32) % 97) as f32).to_bits() as u128) << 32 };
    }
    Inputs { gpr, xmm, stack, seed, params_at: 4, frame_top: 0 }
}

/// Integer result of the k-th call: 0, 1, a byte, or anything.
pub fn stub_rax(seed: u64, k: usize) -> u64 {
    let h = mix(seed, 0x5157_0000 + k as u64 * 4);
    match h % 4 { 0 => 0, 1 => 1, 2 => (h >> 8) % 256, _ => h }
}
/// Second word of the k-th call's result (System V rdx).
pub fn stub_rdx(seed: u64, k: usize) -> u64 { mix(seed, 0x5157_0001 + k as u64 * 4) }
/// Floating-point result of the k-th call (a double).
pub fn stub_xmm0(seed: u64, k: usize) -> u128 {
    let h = mix(seed, 0x5157_0002 + k as u64 * 4);
    ((((h % 2001) as i64 - 1000) as f64) / 4.0).to_bits() as u128
}
/// What the k-th call leaves in a volatile register (`r` < 16 general,
/// 16 + n for xmm n).
pub fn stub_clobber(seed: u64, k: usize, r: u32) -> u64 { mix(seed, 0x6000_0000 + k as u64 * 64 + r as u64) }

/// How a run ended.
#[derive(Clone, Debug, PartialEq)]
pub enum Exit {
    /// Returned to the caller (or tail-called a function that did).
    Ret,
    /// A call that never returns, or a trap.
    Stop,
    /// Division by zero or overflow.
    Fault(String),
    /// The decompiled code reached a value it does not define where it
    /// decides something (a branch, a call target).
    Undefined(String),
    /// The decompiled code ran out of steps: it does not end where the
    /// machine code did.
    Budget,
    /// Outside what is modelled: no verdict.
    Unknown(String),
}

/// A call as the machine made it: the state the callee would see, with the
/// undefined bytes of each value (bit i = byte i).
pub struct MachineCall {
    pub va: u64,
    pub callee: Option<u64>,
    pub target: u64,
    pub gpr: [(u64, u16); 16],
    pub xmm: [(u128, u16); 16],
    /// Stack argument slots 0..16.
    pub stack: [(u64, u16); 16],
    pub mem: BTreeMap<u64, (u8, bool)>,
}

/// What the decompiled code takes from a call: the width of its integer
/// result, of its floating-point result (0: none), and whether it reads rdx
/// as a second word. The machine's stub defines exactly these: the rest of
/// rax, xmm0 and every other volatile register is undefined, as the ABI
/// leaves it.
#[derive(Clone, Debug, Default)]
pub struct CallResult {
    pub int: u8,
    pub float: u8,
    pub pair: bool,
    /// Where the arguments the decompiled code passes are (for out-parameters).
    pub args: Vec<ArgLoc>,
}

/// Results of the calls of `f` by call address (a tail jump to a function
/// is keyed by its target, as the lifter makes it).
pub fn call_results(f: &super::il::Func) -> HashMap<u64, CallResult> {
    let mut m = HashMap::new();
    for b in &f.blocks {
        for s in &b.stmts {
            if let super::il::Stmt::Call(c) = s {
                if matches!(c.target, super::il::Expr::Intrin(..)) { continue; }
                let w = |v: Option<u32>| v.map_or(0, |v| f.vars[v as usize].w);
                m.insert(c.va, CallResult { int: w(c.ret), float: w(c.fret), pair: c.ret2.is_some(), args: c.arg_locs.clone() });
            }
        }
    }
    m
}

/// A call as the decompiled code makes it.
pub struct CodeCall {
    pub va: u64,
    pub callee: Option<u64>,
    pub target: Val,
    /// Location, width, value, floating point.
    pub args: Vec<(ArgLoc, u8, Val, bool)>,
    /// For each undefined argument, the undefined variable it reads.
    pub why: Vec<String>,
    pub mem: BTreeMap<u64, (u8, bool)>,
}

pub struct MachineRun {
    pub calls: Vec<MachineCall>,
    pub exit: Exit,
    pub rax: (u64, u16),
    /// The high word of a 32-bit function's 64-bit result.
    pub rdx: (u64, u16),
    /// 32-bit code: st0 at the return (a float result), whether undefined.
    pub st0: (u64, bool),
    pub xmm0: (u128, u16),
    pub mem: BTreeMap<u64, (u8, bool)>,
    /// Addresses of the instructions executed.
    pub executed: HashSet<u64>,
    /// A branch, a select or an address depended on an undefined value:
    /// the path itself is arbitrary.
    pub arbitrary: bool,
    /// x86-16: a write through a data pointer landed on the caller's frame.
    pub frame_hit: bool,
    /// Instructions executed.
    pub steps: usize,
}

pub struct CodeRun {
    pub calls: Vec<CodeCall>,
    pub exit: Exit,
    pub ret: Option<Val>,
    pub mem: BTreeMap<u64, (u8, bool)>,
}

/// One run's disagreement.
#[derive(Clone, Debug, PartialEq)]
pub enum Diff {
    /// A different value or path.
    Wrong(String),
    /// The decompiled code uses a value it does not define.
    Undefined(String),
    /// No verdict for this run.
    Unknown(String),
}

#[derive(Clone, Debug, PartialEq)]
pub enum Verdict {
    /// Every conclusive run agreed (at least one).
    Agree,
    /// A run disagreed: at which stage (`IL` = final IL graph, `C` = the
    /// structured AST printed as C), on which run.
    Wrong { stage: &'static str, run: usize, what: String },
    Undefined { stage: &'static str, run: usize, what: String },
    /// No run was conclusive.
    Unknown(String),
}

pub struct Report {
    pub verdict: Verdict,
    pub runs: usize,
    pub conclusive: usize,
    /// Instructions executed at least once over all runs.
    pub covered: usize,
    pub instructions: usize,
    /// Why the inconclusive runs were.
    pub unknown: Vec<String>,
}

pub struct Options {
    pub runs: usize,
    /// Instructions per machine run (statements per interpreter run: twice).
    pub max_steps: usize,
}

impl Default for Options {
    fn default() -> Self { Options { runs: 8, max_steps: 200_000 } }
}

fn float_eq(a: u128, b: u128, w: u8) -> bool {
    match w {
        4 => f32::from_bits(a as u32).is_nan() && f32::from_bits(b as u32).is_nan(),
        8 => f64::from_bits(a as u64).is_nan() && f64::from_bits(b as u64).is_nan(),
        _ => false,
    }
}

fn hexw(v: u128, w: u8) -> String { format!("{:#x}", v & mask128(w)) }

/// Mask of the bytes of `w` bytes that are defined (bit i = byte i).
fn defined(u: u16, w: u8) -> u128 {
    let mut m = 0u128;
    for i in 0..w.min(16) { if u & (1 << i) == 0 { m |= 0xff << (8 * i); } }
    m
}

/// Both sides' memory outside the stack, rebuilt from their deltas: at each
/// call, the bytes either side wrote since the previous one must agree
/// (the others agreed before and did not change).
#[derive(Default)]
struct MemPair {
    m: HashMap<u64, (u8, bool)>,
    c: HashMap<u64, (u8, bool)>,
}

impl MemPair {
    fn step(&mut self, img: &Image, seed: u64, md: &BTreeMap<u64, (u8, bool)>, cd: &BTreeMap<u64, (u8, bool)>, at: &str) -> Result<(), Diff> {
        self.m.extend(md.iter().map(|(a, b)| (*a, *b)));
        self.c.extend(cd.iter().map(|(a, b)| (*a, *b)));
        let keys: std::collections::BTreeSet<u64> = md.keys().chain(cd.keys()).copied().collect();
        compare_mem(img, seed, &self.m, &self.c, keys, at)
    }
}

fn compare_mem(img: &Image, seed: u64, m: &HashMap<u64, (u8, bool)>, c: &HashMap<u64, (u8, bool)>, keys: std::collections::BTreeSet<u64>, at: &str) -> Result<(), Diff> {
    for a in keys {
        let (mb, mu) = m.get(&a).copied().unwrap_or((Mem::initial(img, seed, a), false));
        // a byte the machine leaves undefined may hold anything
        if mu { continue; }
        let (cb, cu) = c.get(&a).copied().unwrap_or((Mem::initial(img, seed, a), false));
        if cu { return Err(Diff::Undefined(format!("{at}: the byte at {a:#x} is written with an undefined value"))); }
        if mb != cb { return Err(Diff::Wrong(format!("{at}: byte at {a:#x} is {mb:#04x} in the machine code, {cb:#04x} in the decompiled code"))); }
    }
    Ok(())
}

/// A value of the machine against the decompiled code's, on the bytes the
/// machine defines.
fn compare_val(real: u128, ru: u16, v: Val, w: u8, float: bool, what: &str) -> Result<(), Diff> {
    let w = w.clamp(1, 16);
    let def = defined(ru, w);
    if def == 0 { return Ok(()); }
    // a byte the machine defines, undefined in the decompiled code
    if def & !defined(v.u, w) != 0 { return Err(Diff::Undefined(format!("{what} is undefined in the decompiled code"))); }
    if (real ^ v.v) & def != 0 && !(float && ru == 0 && float_eq(real, v.v, w)) {
        return Err(Diff::Wrong(format!("{what} is {} in the machine code, {} in the decompiled code", hexw(real, w), hexw(v.v, w))));
    }
    Ok(())
}

/// Compare one run of the decompiled code with the machine's.
pub fn compare(img: &Image, abi: Abi, proto: &Proto, seed: u64, m: &MachineRun, c: &CodeRun) -> Result<(), Diff> {
    let r = compare_runs(img, abi, proto, seed, m, c);
    // the machine's own path depended on garbage: no verdict either way
    match r {
        // (x86-16) a global array the inputs laid over the stack: the
        // parameters the decompiled code holds in variables changed under it
        Err(Diff::Wrong(w) | Diff::Undefined(w)) if m.frame_hit => Err(Diff::Unknown(format!("a data pointer of the machine code writes the caller's frame ({w})"))),
        Err(Diff::Wrong(w)) if m.arbitrary => Err(Diff::Unknown(format!("the machine code's path depends on a value left undefined ({w})"))),
        // both read what a callee would have written (an out-parameter in the
        // frame, which the stubs do not fill): no verdict
        Err(Diff::Undefined(w)) if m.arbitrary => Err(Diff::Unknown(format!("the machine code also depends on a value left undefined ({w})"))),
        r => r,
    }
}

fn compare_runs(img: &Image, abi: Abi, proto: &Proto, seed: u64, m: &MachineRun, c: &CodeRun) -> Result<(), Diff> {
    if let Exit::Unknown(r) = &m.exit { return Err(Diff::Unknown(format!("machine: {r}"))); }
    if let Exit::Unknown(r) = &c.exit { return Err(Diff::Unknown(r.clone())); }
    let n = m.calls.len().min(c.calls.len());
    let mut mp = MemPair::default();
    for k in 0..n {
        let (mc, cc) = (&m.calls[k], &c.calls[k]);
        let at = format!("call #{} at {:#x}", k + 1, mc.va);
        // REA_VERIFY_CALLS: each call as both sides make it
        if std::env::var_os("REA_VERIFY_CALLS").is_some() {
            eprintln!("{at}: machine target {:#x} ax {:x?} dx {:x?} stack {:x?} | IL target {:#x} args {:x?}", mc.target, mc.gpr[0], mc.gpr[2], &mc.stack[..3],
                cc.target.lo(), cc.args.iter().map(|a| (a.0, a.2.v as u64, a.2.u)).collect::<Vec<_>>());
        }
        let same_target = match (mc.callee, cc.callee) {
            (Some(a), Some(b)) => a == b,
            _ => {
                if cc.target.bad() { return Err(Diff::Undefined(format!("{at}: undefined call target"))); }
                mc.target == cc.target.lo()
            }
        };
        if !same_target {
            return Err(Diff::Wrong(format!("{at}: calls {:#x} in the machine code, {:#x} in the decompiled code", mc.callee.unwrap_or(mc.target), cc.callee.unwrap_or(cc.target.lo()))));
        }
        for (i, (loc, w, v, float)) in cc.args.iter().enumerate() {
            let (real, ru): (u128, u16) = match *loc {
                ArgLoc::Gpr(g) => { let x = mc.gpr[abi.int_args()[g as usize] as usize]; (x.0 as u128, x.1) }
                ArgLoc::Xmm(x) => mc.xmm[x as usize],
                ArgLoc::Stack(s) if (s as usize) < mc.stack.len() => { let x = mc.stack[s as usize]; (x.0 as u128, x.1) }
                ArgLoc::Stack(_) => continue,
            };
            compare_val(real, ru, *v, *w, *float, &format!("{at}: argument {}{}", i + 1, cc.why.get(i).map(|s| s.as_str()).unwrap_or("")))?;
        }
        mp.step(img, seed, &mc.mem, &cc.mem, &format!("before {at}"))?;
    }
    if c.exit == Exit::Budget {
        return Err(Diff::Wrong(format!("the decompiled code does not end; the machine code ends after {} instructions", m.steps)));
    }
    if let Exit::Undefined(r) = &c.exit { return Err(Diff::Undefined(r.clone())); }
    let kind = |e: &Exit| match e { Exit::Ret => "returns", Exit::Stop => "stops", Exit::Fault(_) => "faults", Exit::Undefined(_) => "undefined", Exit::Budget => "does not end", Exit::Unknown(_) => "unknown" };
    // a quotient wider than its register traps (#DE) in the machine code; C
    // divides the widened value and has no such trap: no verdict
    if matches!(&m.exit, Exit::Fault(s) if s == "division overflow") && !matches!(c.exit, Exit::Fault(_)) {
        return Err(Diff::Unknown("the machine code traps on a quotient wider than its register (#DE), which C division does not do".into()));
    }
    if kind(&m.exit) != kind(&c.exit) {
        let why = |e: &Exit| match e { Exit::Fault(s) => format!(" ({s})"), _ => String::new() };
        return Err(Diff::Wrong(format!("the machine code {}{} after {} call(s), the decompiled code {}{} after {}", kind(&m.exit), why(&m.exit), m.calls.len(), kind(&c.exit), why(&c.exit), c.calls.len())));
    }
    if matches!((&m.exit, &c.exit), (Exit::Fault(_), Exit::Fault(_))) && m.calls.len() != c.calls.len() {
        // a division that traps was moved across a call: the programs differ
        // only by where undefined behaviour strikes
        return Err(Diff::Unknown("both trap, the decompiled code moved a trapping division across a call".into()));
    }
    if m.calls.len() != c.calls.len() {
        return Err(Diff::Wrong(format!("{} call(s) in the machine code, {} in the decompiled code", m.calls.len(), c.calls.len())));
    }
    if m.exit == Exit::Ret {
        let (real, ru, w, float) = match proto.ret {
            PType::Void => (0, 0, 0, false),
            // st0, a double whatever the declared width
            PType::Float(_) if abi == Abi::X86 => (m.st0.0 as u128, if m.st0.1 { 0xff } else { 0 }, 8, true),
            PType::Float(w) => (m.xmm0.0, m.xmm0.1, w, true),
            // edx:eax
            t if abi == Abi::X86 && t.width() == 8 => ((m.rax.0 & 0xffff_ffff) as u128 | ((m.rdx.0 & 0xffff_ffff) as u128) << 32, (m.rax.1 & 0xf) | (m.rdx.1 & 0xf) << 4, 8, false),
            // dx:ax
            t if abi.is16() && t.width() == 4 => ((m.rax.0 & 0xffff) as u128 | ((m.rdx.0 & 0xffff) as u128) << 16, (m.rax.1 & 3) | (m.rdx.1 & 3) << 2, 4, false),
            t => (m.rax.0 as u128, m.rax.1, t.width(), false),
        };
        if w > 0 && defined(ru, w) != 0 {
            match c.ret {
                None => return Err(Diff::Wrong("the decompiled code returns no value".into())),
                Some(v) => compare_val(real, ru, v, w, float, "the returned value")?,
            }
        }
    }
    if !matches!(m.exit, Exit::Fault(_)) { mp.step(img, seed, &m.mem, &c.mem, "at the end")?; }
    Ok(())
}

/// Exception cleanup code: a landing pad from the unwind tables, code that
/// nothing calls nor references and that ends unwinding (`_Unwind_Resume`),
/// or a 32-bit MSVC funclet (a catch block, an unwind action, a `__finally`
/// block: never called but by its parent, it addresses that frame through
/// ebp before setting ebp). It runs
/// only while an exception unwinds, in its parent's frame: there is no
/// calling convention to start it from.
pub fn is_unwinding_code(prog: &Program, va: u64) -> bool {
    if prog.landing_pad_of.contains_key(&va) { return true; }
    if is_interrupt_handler(prog, va) { return true; }
    let called = prog.an.code_refs.get(&va).is_some_and(|r| r.iter().any(|(_, k)| *k == crate::analysis::RefKind::Call));
    // (or one its parent calls: an SEH `__finally` block run on the way out)
    let parent_only = || {
        let callers: HashSet<u64> = prog.an.code_refs.get(&va).into_iter().flatten()
            .filter(|(_, k)| *k == crate::analysis::RefKind::Call)
            .filter_map(|(s, _)| prog.an.function_containing(*s).map(|f| f.va)).collect();
        callers.len() == 1 && !callers.contains(&va)
    };
    if prog.abi == Abi::X86 && (!called || parent_only()) && reads_parent_frame(prog, va) { return true; }
    if called || prog.an.data_refs.contains_key(&va) || prog.img.exports.iter().any(|e| e.0 == va) || va == prog.img.entry { return false; }
    let Some(f) = prog.function(va) else { return false };
    f.blocks.iter().flat_map(|b| b.instructions.iter()).any(|&ia| {
        super::lift::decode(&prog.img, ia).is_some_and(|ins| ins.mnemonic() == iced_x86::Mnemonic::Call
            && prog.name(ins.near_branch_target()).is_some_and(|n| n == "_Unwind_Resume" || n == "__cxa_end_cleanup"))
    })
}

/// x86-16: an interrupt handler (it returns with `iret`): entered by an
/// interrupt with the flags pushed, any register live, it follows no
/// calling convention either.
pub fn is_interrupt_handler(prog: &Program, va: u64) -> bool {
    prog.abi.is16() && prog.function(va).is_some_and(|f| f.blocks.iter().any(|b| b.instructions.last()
        .and_then(|&l| super::lift::decode(&prog.img, l)).is_some_and(|i| matches!(i.mnemonic(), iced_x86::Mnemonic::Iret | iced_x86::Mnemonic::Iretd))))
}

/// The entry block addresses memory through ebp before writing ebp.
fn reads_parent_frame(prog: &Program, va: u64) -> bool {
    use iced_x86::Register as R;
    let Some(f) = prog.function(va) else { return false };
    let Some(b) = f.blocks.iter().find(|b| b.start == va) else { return false };
    let mut info = iced_x86::InstructionInfoFactory::new();
    for &ia in &b.instructions {
        let Some(ins) = super::lift::decode(&prog.img, ia) else { return false };
        let mem = (0..ins.op_count()).any(|i| ins.op_kind(i) == iced_x86::OpKind::Memory);
        if mem && (ins.memory_base() == R::EBP || ins.memory_index() == R::EBP) { return true; }
        if super::lift::written_gprs(&mut info, &ins) & (1 << 5) != 0 { return false; }
        // an MSVC frame helper (`__SEH_prolog4`…) sets ebp
        if ins.mnemonic() == iced_x86::Mnemonic::Call && ins.op0_kind() == iced_x86::OpKind::NearBranch32
            && super::lift::frame_helper(&prog.img, ins.near_branch_target()).is_some() { return false; }
    }
    false
}

/// Check the decompilation of the function at `va`.
pub fn check(prog: &Program, va: u64, opts: &Options) -> Result<Report, String> {
    check_with(prog, va, opts, &mut |_| {})
}

/// `check` after `edit` changed the decompiler's result (the tests inject
/// faults this way to show that they are caught).
pub fn check_with(prog: &Program, va: u64, opts: &Options, edit: &mut dyn FnMut(&mut super::structure::Structured)) -> Result<Report, String> {
    let gathered = prog.gather(va)?;
    let instructions: usize = gathered.blocks.iter().map(|b| b.instructions.len()).sum();
    let own: HashSet<u64> = gathered.blocks.iter().flat_map(|b| b.instructions.iter().copied()).collect();
    // a landing pad runs in its parent's frame, with its registers: no
    // calling convention to start it from
    if is_unwinding_code(prog, va) {
        let why = if is_interrupt_handler(prog, va) { "interrupt handler (no calling convention)".to_string() } else { "exception cleanup code (runs in its parent's frame while unwinding)".to_string() };
        return Ok(Report { verdict: Verdict::Unknown(why.clone()), runs: 0, conclusive: 0, covered: 0, instructions, unknown: vec![why] });
    }
    let (mut st, proto) = prog.structured(va)?;
    edit(&mut st);
    let params = super::emit::param_vars(prog.abi_of(va), &st.func, &proto);
    let results = call_results(&st.func);
    let mut covered: HashSet<u64> = HashSet::new();
    let mut conclusive = 0;
    let mut unknown = Vec::new();
    let fabi = prog.abi_of(va);
    for run in 0..opts.runs {
        let mut inp = inputs(run, va);
        if fabi.stack_args() { inp.params_at = fabi.in_stack_base() as u64; }
        // (x86-16: an out-parameter stops at the saved registers)
        if fabi.is16() { inp.frame_top = st.func.locals_top.min(0); }
        let m = machine::run(prog, &gathered, &results, &inp, opts.max_steps);
        // (the function's own instructions: not a frame helper's)
        covered.extend(m.executed.iter().copied().filter(|a| own.contains(a)));
        // no verdict without the machine's: the decompiled code need not run
        if let Exit::Unknown(r) = &m.exit { unknown.push(format!("machine: {r}")); continue; }
        // a few statements per instruction: far more means an endless loop
        let budget = m.steps * 8 + 10_000;
        let il = interp::run_graph(&prog.img, &st.func, &params, &inp, budget);
        let c = interp::run_ast(&prog.img, &st.func, &st.ast, &params, &inp, budget);
        if std::env::var_os("REA_VERIFY_DEBUG").is_some() {
            let tail = |v: Vec<u64>| v.iter().rev().take(4).map(|a| format!("{a:#x}")).collect::<Vec<_>>().join(" ");
            eprintln!("run {run}: machine {:?} rax {:x?} xmm0 {:x?} calls {} (last {}); IL {:?} ret {:x?} calls {} (last {}); call results {results:?}",
                m.exit, m.rax, m.xmm0, m.calls.len(), tail(m.calls.iter().map(|c| c.va).collect()), il.exit, il.ret, il.calls.len(), tail(il.calls.iter().map(|c| c.va).collect()));
        }
        let mut ok = true;
        for (stage, r) in [("IL", &il), ("C", &c)] {
            match compare(&prog.img, prog.abi_of(va), &proto, inp.seed, &m, r) {
                Ok(()) => {}
                Err(Diff::Wrong(what)) => return Ok(Report { verdict: Verdict::Wrong { stage, run, what }, runs: run + 1, conclusive, covered: covered.len(), instructions, unknown }),
                Err(Diff::Undefined(what)) => return Ok(Report { verdict: Verdict::Undefined { stage, run, what }, runs: run + 1, conclusive, covered: covered.len(), instructions, unknown }),
                Err(Diff::Unknown(why)) => { if ok { unknown.push(why); } ok = false; }
            }
        }
        if ok { conclusive += 1; }
    }
    let verdict = if conclusive > 0 { Verdict::Agree } else { Verdict::Unknown(unknown.first().cloned().unwrap_or_default()) };
    Ok(Report { verdict, runs: opts.runs, conclusive, covered: covered.len(), instructions, unknown })
}
