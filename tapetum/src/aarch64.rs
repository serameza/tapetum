//! AArch64 (A64) decoding for the analysis: the facts needed to build
//! function graphs and cross-references (control flow, PC-relative
//! addresses, memory operands, the registers an instruction replaces).
//!
//! `decode` handles those classes only, and is total: every 32-bit word
//! gives a result, nothing here fails or panics. yaxpeax-arm decodes the
//! whole architecture for the listing text and tells an unallocated
//! encoding (data) from an instruction (`valid`).

use crate::analysis::{Analysis, BasicBlock, Func, NoReturn, RefKind, MAX_FUNCTION_INSTRUCTIONS};
use crate::image::Image;
use std::collections::{BTreeMap, BTreeSet, HashMap};

/// A general-purpose register number, 0..=30 (31 is `zr` or `sp`).
type Reg = u8;

/// Registers an instruction replaces, one bit per register number.
type Regs = u32;

/// The registers a call does not preserve: x0..x18, and x30, which it makes
/// the return address.
const CALLER_SAVED: Regs = 0x7_ffff | 1 << 30;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Flow {
    /// Falls through to the next instruction.
    Next,
    /// `b label`
    Jump(u64),
    /// `b.cond`, `cbz`/`cbnz`, `tbz`/`tbnz`: branches to the target, else falls through
    JumpCond(u64),
    /// `bl label`
    Call(u64),
    /// `blr xn` (with or without pointer authentication)
    CallReg(Reg),
    /// `ret`, `retaa`, `retab`
    Return,
    /// `br xn` (with or without pointer authentication)
    Indirect(Reg),
    /// A trap that does not return: `brk`, `hlt`, `dcps`, `eret`, `drps`
    Trap,
}

/// Where the address of a memory access comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Base {
    /// A register (31: `sp`), plus the displacement.
    Reg(Reg),
    /// `ldr xn, =literal`: the address itself.
    Literal(u64),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Mem {
    pub base: Base,
    pub disp: i64,
    pub bytes: u8,
    pub load: bool,
    /// Pre/post-index: `base` then becomes `base + this`.
    pub writeback: Option<i64>,
}

/// A load whose address is a register plus another (`ldrb w11, [x9, x8]`,
/// `ldrsw x10, [x9, w10, sxtw #2]`): what a switch reads its cases from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Table {
    /// The register filled (`Rt`).
    pub rt: Reg,
    /// The register the table's address is in (`Rn`).
    pub base: Reg,
    /// The register the index is in (`Rm`).
    pub index: Reg,
    /// Bytes read for each case.
    pub bytes: u8,
    /// The case is sign-extended (`ldrsb`, `ldrsh`, `ldrsw`); else zero-extended.
    pub signed: bool,
}

/// What an instruction does with values, beyond replacing `Insn::writes`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op {
    None,
    /// `adr rd, label`
    Adr { rd: Reg, addr: u64 },
    /// `adrp rd, page`: the 4 KiB page an address lies in, its low 12 bits to come
    Adrp { rd: Reg, page: u64 },
    /// `add`/`sub rd, rn, #imm`; `shifted`: the immediate is a number of pages
    AddSub { rd: Reg, rn: Reg, imm: i64, shifted: bool },
    /// `add`/`sub rd, rn, rm, lsl #shift` (64-bit registers)
    AddReg { rd: Reg, rn: Reg, rm: Reg, shift: u8, sub: bool },
    /// `mov rd, rm` (64-bit)
    Mov { rd: Reg, rm: Reg },
    /// `movz rd, #imm` (64-bit)
    Imm { rd: Reg, value: u64 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Insn {
    pub flow: Flow,
    pub op: Op,
    pub mem: Option<Mem>,
    pub table: Option<Table>,
    pub writes: Regs,
}

impl Insn {
    /// Ends a basic block (nothing falls through).
    pub fn ends_block(self) -> bool {
        !matches!(self.flow, Flow::Next | Flow::JumpCond(_) | Flow::Call(_) | Flow::CallReg(_))
    }
}

/// Sign-extend the low `bits` bits of `v`.
fn sext(v: u64, bits: u32) -> i64 {
    ((v << (64 - bits)) as i64) >> (64 - bits)
}

/// A load/store of the `size V opc` encodings, at `disp` from `base`: what it
/// accesses and the register it fills (integer loads only; a SIMD load
/// fills a vector register). Returns the kind: 0 a store, 1 a load, 2 a
/// sign-extending load, 3 a prefetch or an unallocated encoding.
fn access(i: &mut Insn, w: u32, base: Base, disp: i64, writeback: Option<i64>) -> u8 {
    // 0: store, 1: load, 2: sign-extending load, 3: prefetch or unallocated
    let kind = match (w >> 22 & 3, w >> 30 & 3) { (0, _) => 0, (1, _) => 1, (2, 0..=2) | (3, 0..=1) => 2, _ => 3 };
    let simd = w >> 26 & 1 != 0;
    i.writes = if !simd && matches!(kind, 1 | 2) { 1 << (w & 31) } else { 0 };
    i.mem = (kind != 3).then(|| Mem { base, disp, bytes: 1 << (w >> 30 & 3), load: kind != 0, writeback });
    if writeback.is_some() { i.writes |= 1 << (w >> 5 & 31); }
    kind
}

/// Decode the instruction of `w` at address `pc`.
pub fn decode(w: u32, pc: u64) -> Insn {
    let bit = |n: u32| w >> n & 1 != 0;
    let rd = (w & 31) as Reg;
    let rn = (w >> 5 & 31) as Reg;
    // unless said otherwise, the register in bits 4..0 (`Rd`, `Rt`) is replaced
    let mut i = Insn { flow: Flow::Next, op: Op::None, mem: None, table: None, writes: 1 << rd };
    // pc + the sign-extended `imm`-bit word offset
    let rel = |imm: u64, bits: u32| pc.wrapping_add((sext(imm, bits) << 2) as u64);
    let matched;

    if w & 0x7c00_0000 == 0x1400_0000 {
        // b / bl
        let t = rel(u64::from(w & 0x03ff_ffff), 26);
        i.flow = if bit(31) { Flow::Call(t) } else { Flow::Jump(t) };
        i.writes = if bit(31) { CALLER_SAVED } else { 0 };
        matched = true;
    } else if w & 0xff00_0010 == 0x5400_0000 {
        // b.cond (all sixteen conditions: `nv` is `al` here)
        i.flow = Flow::JumpCond(rel(u64::from(w >> 5 & 0x7ffff), 19));
        i.writes = 0;
        matched = true;
    } else if w & 0x7e00_0000 == 0x3400_0000 {
        // cbz / cbnz
        i.flow = Flow::JumpCond(rel(u64::from(w >> 5 & 0x7ffff), 19));
        i.writes = 0;
        matched = true;
    } else if w & 0x7e00_0000 == 0x3600_0000 {
        // tbz / tbnz
        i.flow = Flow::JumpCond(rel(u64::from(w >> 5 & 0x3fff), 14));
        i.writes = 0;
        matched = true;
    } else if w & 0xff00_0000 == 0xd600_0000 {
        // br / blr / ret, eret / drps, and the pointer-authenticating forms
        i.writes = 0;
        i.flow = match w >> 21 & 7 {
            0 => Flow::Indirect(rn),
            1 => { i.writes = CALLER_SAVED; Flow::CallReg(rn) }
            2 => Flow::Return,
            _ => Flow::Trap,
        };
        matched = true;
    } else if w & 0xff00_0000 == 0xd400_0000 {
        // exceptions: svc / hvc / smc come back, brk / hlt / dcps do not
        let returns = w >> 21 & 7 == 0 && matches!(w & 31, 1..=3);
        i.writes = if returns { CALLER_SAVED } else { 0 };
        if !returns { i.flow = Flow::Trap; }
        matched = true;
    } else if w & 0x1f00_0000 == 0x1000_0000 {
        // adr / adrp
        let imm = sext(u64::from(w >> 5 & 0x7ffff) << 2 | u64::from(w >> 29 & 3), 21);
        i.op = if bit(31) {
            Op::Adrp { rd, page: ((pc & !0xfff) as i64).wrapping_add(imm << 12) as u64 }
        } else {
            Op::Adr { rd, addr: pc.wrapping_add_signed(imm) }
        };
        matched = true;
    } else if w & 0x7fe0_ffe0 == 0x2a00_03e0 && bit(31) {
        // mov rd, rm (64-bit: a 32-bit move clears the upper half)
        i.op = Op::Mov { rd, rm: (w >> 16 & 31) as Reg };
        matched = true;
    } else if w & 0xff80_0000 == 0xd280_0000 {
        // movz rd, #imm, lsl #hw*16
        i.op = Op::Imm { rd, value: u64::from(w >> 5 & 0xffff) << (w >> 21 & 3) * 16 };
        matched = true;
    } else if w & 0xbfe0_0000 == 0x8b00_0000 {
        // add / sub (shifted register, 64-bit, shifted left): `add x10, x10, x11, lsl #2`
        // (bits 23..22 name the shift: 00 a left one; bit 21 set is the extended form)
        i.op = Op::AddReg { rd, rn, rm: (w >> 16 & 31) as Reg, shift: (w >> 10 & 63) as u8, sub: bit(30) };
        matched = true;
    } else if w & 0x1f80_0000 == 0x1100_0000 || w & 0x1f80_0000 == 0x5100_0000 {
        // add / sub (immediate)
        let shifted = bit(22);
        let imm = i64::from(w >> 10 & 0xfff) << if shifted { 12 } else { 0 };
        i.op = Op::AddSub { rd, rn, imm: if bit(30) { -imm } else { imm }, shifted };
        matched = true;
    } else if w & 0x3b00_0000 == 0x3900_0000 {
        // ldr / str (unsigned immediate)
        access(&mut i, w, Base::Reg(rn), i64::from(w >> 10 & 0xfff) << (w >> 30 & 3), None);
        matched = true;
    } else if w & 0x3b20_0c00 == 0x3800_0000 {
        // ldr / str (unscaled, unprivileged, privileged): a signed 9-bit displacement
        access(&mut i, w, Base::Reg(rn), sext(u64::from(w >> 12 & 0x1ff), 9), None);
        matched = true;
    } else if w & 0x3b20_0c00 == 0x3820_0800 {
        // ldr / str (register offset): a `zr` offset register adds nothing
        let kind = access(&mut i, w, Base::Reg(rn), 0, None);
        let rm = (w >> 16 & 31) as Reg;
        if rm != 31 {
            // (the address depends on a register: an integer load tells what a switch reads)
            i.mem = None;
            if !bit(26) && matches!(kind, 1 | 2) {
                i.table = Some(Table { rt: rd, base: rn, index: rm, bytes: 1 << (w >> 30 & 3), signed: kind == 2 });
            }
        }
        matched = true;
    } else if w & 0x3b00_0000 == 0x1800_0000 {
        // ldr (literal), ldrsw (literal), the SIMD and floating-point literal loads
        let bytes: u8 = match (bit(26), w >> 30 & 3) {
            (false, 0) => 4, (false, 1) => 8, (false, 2) => 4, (true, 0) => 4, (true, 1) => 8, (true, 2) => 16, _ => 0 };
        i.writes = 0;
        if bytes != 0 {
            i.mem = Some(Mem { base: Base::Literal(rel(u64::from(w >> 5 & 0x7ffff), 19)), disp: 0, bytes, load: true, writeback: None });
            if !bit(26) { i.writes = 1 << rd; }
        }
        matched = true;
    } else if w & 0x3800_0000 == 0x2800_0000 {
        // ldp / stp (offset, pre- and post-index), ldnp / stnp, ldpsw
        let (simd, opc, load) = (bit(26), w >> 30 & 3, bit(22));
        // bytes in a register
        let bytes: u8 = match (simd, opc) { (false, 0) | (false, 3) | (true, 0) => 4, (false, 2) => 8, (true, 2) => 16, _ => 0 };
        let mode = w >> 23 & 7;
        // 010 offset, 011 pre-index, 001 post-index, 10x non-temporal
        if bytes != 0 && matches!(mode, 0b010 | 0b011 | 0b001 | 0b100 | 0b101) {
            let disp = sext(u64::from(w >> 15 & 0x7f), 7) * i64::from(bytes);
            let writeback = matches!(mode, 0b011 | 0b001).then_some(disp);
            i.mem = Some(Mem { base: Base::Reg(rn), disp, bytes, load, writeback });
            i.writes = if load && !simd { (1 << rd) | (1 << (w >> 10 & 31)) } else { 0 };
            if writeback.is_some() { i.writes |= 1 << rn; }
        }
        matched = true;
    } else {
        matched = false;
    }
    // an instruction of the load/store and atomic groups this decoder does not
    // read also replaces, besides `Rt`, the register in bits 14..10 (`Rt2`)
    // and the one in 20..16 (`Rs`)
    if !matched && (w >> 27 & 7 == 7 || matches!(w >> 25 & 0x3f, 0b00_1000 | 0b10_1000 | 0b00_1001 | 0b10_1001 | 0b00_1010 | 0b10_1010) || w >> 24 & 0x7f == 0b001_0001) {
        i.writes |= 1 << (w >> 10 & 31) | 1 << (w >> 16 & 31);
    }
    i
}

/// The 32-bit word at `va`; `None` where the image ends before its fourth byte.
fn word(img: &Image, va: u64) -> Option<u32> {
    let rva = usize::try_from(va.checked_sub(img.image_base)?).ok()?;
    Some(u32::from_le_bytes(img.rva_slice(rva, 4)?.try_into().ok()?))
}

/// The 64-bit word at `va`.
fn read_u64(img: &Image, va: u64) -> Option<u64> {
    let rva = usize::try_from(va.checked_sub(img.image_base)?).ok()?;
    Some(u64::from_le_bytes(img.rva_slice(rva, 8)?.try_into().ok()?))
}

/// yaxpeax-arm's text for the instruction at `va`; `None` for a word that is
/// not one.
fn disasm(img: &Image, va: u64) -> Option<String> {
    use yaxpeax_arch::{Arch, Decoder, U8Reader};
    let rva = usize::try_from(va.checked_sub(img.image_base)?).ok()?;
    let bytes = img.rva_slice(rva, 4)?;
    let mut reader = U8Reader::new(bytes);
    crate::disasm_arm::guarded(|| {
        let inst = <yaxpeax_arm::armv8::a64::ARMv8 as Arch>::Decoder::default().decode(&mut reader).ok()?;
        Some(inst.to_string())
    })
}

/// Whether the word at `va` is an instruction: not zero (padding), not an
/// unallocated encoding.
pub fn valid(img: &Image, va: u64) -> bool {
    matches!(word(img, va), Some(w) if w != 0) && disasm(img, va).is_some()
}

/// The listing text of the instruction at `va`: yaxpeax's, with a
/// PC-relative operand made absolute (`bl $-0x20` becomes `bl 0x100000fe0`,
/// `adrp x0, $+0x6d000` the page's address); `.word` for a word that is not
/// an instruction.
pub fn text(img: &Image, va: u64) -> Option<String> {
    let w = word(img, va)?;
    let d = decode(w, va);
    let pc_rel = match (d.op, d.mem, d.flow) {
        (Op::Adr { addr, .. }, _, _) => Some(addr),
        (Op::Adrp { page, .. }, _, _) => Some(page),
        (_, Some(Mem { base: Base::Literal(a), .. }), _) => Some(a),
        (_, _, Flow::Jump(t) | Flow::JumpCond(t) | Flow::Call(t)) => Some(t),
        _ => None,
    };
    let Some(mut t) = disasm(img, va) else { return Some(format!(".word {w:#010x}")); };
    if let Some(a) = pc_rel {
        if let Some(at) = t.find('$') {
            let end = t[at..].find(|c: char| !(c.is_ascii_hexdigit() || matches!(c, '$' | '+' | '-' | 'x'))).map_or(t.len(), |e| at + e);
            t.replace_range(at..end, &format!("{a:#x}"));
        }
    }
    Some(t)
}

/// Walk an import stub from `va` — `adrp x16/x17, page; ldr xN, [xN, #off];
/// add x16, x16, #off; br xM` — through `read`, which gives the instruction
/// at an address: the slot it reads the function address from, and its
/// length in bytes. Only x16 and x17 are touched, and nothing branches
/// before the `br`.
pub(crate) fn stub_slot(read: &mut dyn FnMut(u64) -> Option<Insn>, va: u64) -> Option<(u64, u64)> {
    let mut val = [None; 2];
    let mut slot = None;
    let mut ip = va;
    for _ in 0..6 {
        let d = read(ip)?;
        if d.writes & !(1 << 16 | 1 << 17) != 0 { return None; }
        if let Flow::Indirect(r) = d.flow {
            return (16..=17).contains(&r).then_some(slot?).map(|s| (s, ip + 4 - va));
        }
        if d.flow != Flow::Next { return None; }
        // (the values before this instruction are what it reads)
        let prev = val;
        let of = |r: Reg| if (16..=17).contains(&r) { prev[usize::from(r - 16)] } else { None };
        for (n, r) in [16u8, 17].into_iter().enumerate() {
            if d.writes >> r & 1 == 1 { val[n] = None; }
        }
        let is_stub_reg = |r: Reg| (16..=17).contains(&r);
        match d.op {
            Op::Adrp { rd, page } if is_stub_reg(rd) => val[usize::from(rd - 16)] = Some(page as i64),
            Op::AddSub { rd, rn, imm, shifted } if is_stub_reg(rd) => {
                val[usize::from(rd - 16)] = of(rn).map(|v| v + (imm << if shifted { 12 } else { 0 }));
            }
            _ => {}
        }
        if let Some(Mem { base: Base::Reg(r), disp, .. }) = d.mem {
            if slot.is_none() { slot = of(r).map(|v| (v + disp) as u64); }
        }
        ip += 4;
    }
    None
}

/// The import stubs in `[start, end)`: (address, length, slot read).
/// The scan stops where the image stops being readable.
pub fn stubs(img: &Image, start: u64, end: u64) -> Vec<(u64, u64, u64)> {
    let (mut out, mut until) = (Vec::new(), 0);
    for va in (start..end).step_by(4) {
        if va < until { continue; }
        let Some(w) = word(img, va) else { break };
        if !matches!(decode(w, va).op, Op::Adrp { rd: 16..=17, .. }) { continue; }
        // `adrp; ldr; br` at the least
        if let Some((slot, len)) = stub_slot(&mut |at| word(img, at).map(|w| decode(w, at)), va).filter(|&(_, len)| len >= 12) {
            until = va + len;
            out.push((va, len, slot));
        }
    }
    out
}

/// `name@plt` at each AArch64 PLT stub of the `.plt*` sections: a stub reads
/// a GOT slot, and the `JUMP_SLOT`/`GLOB_DAT` relocation at that slot names
/// the function.
pub(crate) fn plt_stubs(img: &Image, slots: &BTreeMap<u64, String>) -> Vec<(u64, String)> {
    let mut out = Vec::new();
    for r in img.regions().into_iter().filter(|r| r.execute && !r.zerofill && r.name.starts_with(".plt")) {
        out.extend(stubs(img, r.va_start, r.va_end).into_iter()
            .filter_map(|(va, _, slot)| slots.get(&slot).map(|name| (va, format!("{name}@plt")))));
    }
    out
}

/// The symbol at each `__stubs` entry of a Mach-O: `binds` are the (slot,
/// symbol) dyld binds.
pub(crate) fn macho_stubs(img: &Image, binds: &BTreeMap<u64, String>) -> Vec<(u64, String)> {
    let mut out = Vec::new();
    for r in img.regions().into_iter().filter(|r| r.name.ends_with(",__stubs")) {
        out.extend(stubs(img, r.va_start, r.va_end).into_iter().filter_map(|(va, _, slot)| binds.get(&slot).map(|n| (va, n.clone()))));
    }
    out
}

/// A tracked value of a general register: what `adrp` gives (a page), an
/// address, or the address a GOT slot holds (the slot's own address: the
/// relocation there names the symbol).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Val { Page(u64), Addr(u64), Ext(u64) }

impl Val {
    /// An address this value is based on (none for a symbol's GOT slot).
    fn get(self) -> Option<u64> {
        match self { Val::Page(a) | Val::Addr(a) => Some(a), Val::Ext(_) => None }
    }

    /// This value plus `d`; an unshifted add completes a page into an address.
    /// (Arithmetic on a symbol's slot is dropped by the callers.)
    fn plus(self, d: i64, shifted: bool) -> Val {
        match self {
            Val::Addr(a) => Val::Addr(a.wrapping_add_signed(d)),
            Val::Page(a) if shifted => Val::Page(a.wrapping_add_signed(d)),
            Val::Page(a) => Val::Addr(a.wrapping_add_signed(d)),
            Val::Ext(_) => Val::Ext(u64::MAX),
        }
    }
}

/// One function's code: the instructions reached from its entry, and what
/// the edges leaving them point at.
#[derive(Default)]
struct Graph {
    ins: BTreeMap<u64, Insn>,
    /// Where a block starts: the entry, a branch target, the instruction
    /// after a branch or a terminator.
    leaders: BTreeSet<u64>,
    /// (site, target, kind) to another function.
    external: Vec<(u64, u64, RefKind)>,
    /// (site, target) of each `bl`; `blr` has none.
    calls: Vec<(u64, Option<u64>)>,
    /// A `br` whose register held an address read from the image: (site, target).
    resolved: BTreeMap<u64, u64>,
    /// A `br` whose cases were read from the code's table: (site, the switch).
    switches: BTreeMap<u64, Switch>,
    /// `[start, end)` of each switch table: data inside the code.
    tables: Vec<(u64, u64)>,
    /// A path stopped for another reason than a terminator or a tail call.
    cut: bool,
    /// A path met a word that is not an instruction.
    broken: bool,
}

/// What a register holds where an instruction reads it, when the code states
/// it: read backwards to where the register was last set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Held {
    /// An address the code formed (`adr`, `adrp` + `add`).
    Addr(u64),
    /// A page (`adrp`), its low bits to come.
    Page(u64),
    /// A case read from a switch table, and the register the index was in.
    Case { table: u64, bytes: u8, signed: bool, index: Reg },
    /// A case added to an address, shifted: where the switch goes for it.
    Target { table: u64, base: u64, bytes: u8, signed: bool, shift: u8, index: Reg },
}

/// A switch read from the code: its table, the bytes each case is written
/// in, where each one goes in the function, and the cases that are the
/// start of a part the file records apart.
#[derive(Clone)]
struct Switch {
    table: u64,
    bytes: u8,
    targets: Vec<u64>,
    external: Vec<u64>,
}

impl Graph {
    /// One past the last instruction.
    fn end(&self) -> u64 {
        self.ins.last_key_value().map_or(0, |(ip, _)| ip + 4)
    }
}

struct Ctx<'a> {
    img: &'a Image,
    /// `[start, end)` ranges that hold instructions, merged and 4-aligned.
    code: Vec<(u64, u64)>,
    /// Function starts and ends the file records (unwind data, symbols), in code.
    meta: BTreeMap<u64, u64>,
    valid: HashMap<u64, bool>,
    /// Words the loader fills with an address.
    relocated: BTreeSet<u64>,
    /// GOT slots whose relocation names a symbol.
    got: BTreeSet<u64>,
}

impl<'a> Ctx<'a> {
    fn new(img: &'a Image) -> Self {
        let mapped_end = img.image_base.saturating_add(img.mapped.len() as u64);
        // to whole instructions
        let clip = |va_start: u64, va_end: u64| {
            let (s, e) = (va_start.max(img.image_base), va_end.min(mapped_end));
            (((s.saturating_add(3)) & !3) < (e & !3)).then(|| ((s.saturating_add(3)) & !3, e & !3))
        };
        let mut ranges: Vec<(u64, u64)> = img.regions().iter()
            .filter(|r| r.execute && !r.zerofill)
            .filter_map(|r| clip(r.va_start, r.va_end)).collect();
        if ranges.is_empty() {
            ranges = img.exec_sections().into_iter().filter_map(|s| clip(s.va_start, s.va_end)).collect();
        }
        ranges.sort_unstable();
        let mut code: Vec<(u64, u64)> = Vec::new();
        for (s, e) in ranges {
            // touching ranges merge; a gap between two stays a gap
            match code.last_mut() {
                Some(last) if s <= last.1 && s > last.0 => last.1 = last.1.max(e),
                _ => code.push((s, e)),
            }
        }
        let mut cx = Ctx { img, code, meta: BTreeMap::new(), valid: HashMap::new(), relocated: img.relocated_slots(), got: BTreeSet::new() };
        cx.meta = img.function_ranges().into_iter().filter(|&(s, e)| e > s && cx.in_code(s)).collect();
        cx
    }

    /// Where the function at `va` ends: where its record says, or where the
    /// next function starts, or the end of its code range.
    fn bound_of(&self, va: u64, starts: &BTreeSet<u64>) -> u64 {
        [self.meta.get(&va).copied().filter(|&e| e > va), starts.range(va + 1..).next().copied(), Some(self.range_end(va))]
            .into_iter().flatten().min().unwrap()
    }

    fn in_code(&self, va: u64) -> bool {
        self.code.binary_search_by(|&(s, e)| {
            if va < s { std::cmp::Ordering::Greater } else if va < e { std::cmp::Ordering::Equal } else { std::cmp::Ordering::Less }
        }).is_ok()
    }

    /// The recorded range `va` lies in, by its start.
    fn record_of(&self, va: u64) -> Option<u64> {
        self.meta.range(..=va).next_back().filter(|(_, &e)| va < e).map(|(&s, _)| s)
    }

    /// A function the file records in several parts (its frame changes
    /// midway: MSVC writes one unwind entry per frame): a part nothing calls
    /// and nothing names, that one other part alone runs into — it falls into
    /// it, or branches into it past its first word — is that part's, when the
    /// two touch. The part then leaves `meta` and its owner's range grows.
    /// Returns how many parts were joined.
    fn join_parts(&mut self, called: &BTreeSet<u64>, named: impl Fn(u64) -> bool, entry: u64) -> usize {
        let img = self.img;
        // range → (the ranges that run into it, by falling into it, by branching into it past its first word)
        let mut into: BTreeMap<u64, (BTreeSet<u64>, bool, bool)> = BTreeMap::new();
        for &(lo, hi) in &self.code {
            for va in (lo..hi - 3).step_by(4) {
                let Some(w) = word(img, va) else { continue };
                // (the last word of a range runs on into the next one)
                let (target, branch) = match decode(w, va).flow {
                    Flow::Jump(t) | Flow::JumpCond(t) => (Some(t), true),
                    Flow::Next => (Some(va + 4), false),
                    _ => (None, false),
                };
                let Some(t) = target else { continue };
                let (Some(owner), Some(part)) = (self.record_of(va), self.record_of(t)) else { continue };
                // (a branch to a range's first word is a tail call to a function)
                if part == owner || branch && t == part { continue; }
                let e = into.entry(part).or_default();
                e.0.insert(owner);
                if branch { e.2 = true; } else { e.1 = true; }
            }
        }
        let mut parent: BTreeMap<u64, u64> = BTreeMap::new();
        fn root(parent: &BTreeMap<u64, u64>, mut va: u64) -> u64 {
            while let Some(&p) = parent.get(&va) { va = p; }
            va
        }
        let mut end_of = self.meta.clone();
        let mut joined = 0;
        for (&part, &end) in &self.meta.clone() {
            if called.contains(&part) || named(part) || part == entry { continue; }
            let Some((owners, falls, interior)) = into.get(&part).map(|(o, f, i)| (o, *f, *i)) else { continue };
            let mut owners: Vec<u64> = owners.iter().map(|&o| root(&parent, o)).collect();
            owners.sort_unstable();
            owners.dedup();
            let [owner] = owners[..] else { continue };
            let owner = root(&parent, owner);
            // (touching ranges only: a function is one run of addresses)
            if owner == part || end_of.get(&owner) != Some(&part) || !(falls || interior) { continue; }
            parent.insert(part, owner);
            end_of.insert(owner, end);
            joined += 1;
        }
        for (&owner, &end) in &end_of {
            // (a part is not a function of its own: only its owner's range grows)
            if !parent.contains_key(&owner) && self.meta.get(&owner) != Some(&end) { self.meta.insert(owner, end); }
        }
        for &part in parent.keys() { self.meta.remove(&part); }
        joined
    }

    /// End of the code range `va` lies in.
    fn range_end(&self, va: u64) -> u64 {
        self.code.iter().find(|(s, e)| *s <= va && va < *e).map_or(va + 4, |(_, e)| *e)
    }

    fn valid(&mut self, va: u64) -> bool {
        if let Some(&v) = self.valid.get(&va) { return v; }
        let v = self.in_code(va) && valid(self.img, va);
        self.valid.insert(va, v);
        v
    }

    /// The instructions reachable from `s`, inside `[s, bound)`: another
    /// function begins at each address of `starts`, a call to an address of
    /// `noret` does not come back, nor does the `blr` at an address of `stops`.
    fn walk(&mut self, s: u64, bound: u64, starts: &BTreeSet<u64>, noret: &BTreeSet<u64>, stops: &BTreeSet<u64>) -> Graph {
        let mut g = Graph::default();
        g.leaders.insert(s);
        self.follow(&mut g, vec![s], s, bound, starts, noret, stops);
        g
    }

    /// Decodes into `g` from each address of `queue`, and from what follows.
    fn follow(&mut self, g: &mut Graph, queue: Vec<u64>, s: u64, bound: u64, starts: &BTreeSet<u64>, noret: &BTreeSet<u64>, stops: &BTreeSet<u64>) {
        let mut queue = queue;
        while let Some(mut ip) = queue.pop() {
            while !g.ins.contains_key(&ip) {
                if ip >= bound || !self.in_code(ip) || g.ins.len() >= MAX_FUNCTION_INSTRUCTIONS || ip != s && starts.contains(&ip) {
                    g.cut = true;
                    break;
                }
                let Some(w) = word(self.img, ip) else { g.broken = true; break };
                if w == 0 || !self.valid(ip) { g.broken = true; break; }
                let d = decode(w, ip);
                let next = ip + 4;
                g.ins.insert(ip, d);
                // a branch that stays in this function
                let inside = |t: u64| (s..bound).contains(&t) && (t == s || !starts.contains(&t));
                match d.flow {
                    Flow::Next => ip = next,
                    Flow::Jump(t) => {
                        if inside(t) { g.leaders.insert(t); queue.push(t); }
                        else { g.external.push((ip, t, RefKind::Jump)); }
                        break;
                    }
                    Flow::JumpCond(t) => {
                        if inside(t) { g.leaders.insert(t); queue.push(t); }
                        else {
                            g.external.push((ip, t, RefKind::Jump));
                            // (into another function: a conditional tail call, to a function that does not return)
                            g.cut |= !starts.contains(&t);
                        }
                        g.leaders.insert(next);
                        queue.push(next);
                        break;
                    }
                    Flow::Call(t) => {
                        g.calls.push((ip, Some(t)));
                        if noret.contains(&t) { break; }
                        ip = next;
                    }
                    Flow::CallReg(_) => { g.calls.push((ip, None)); if stops.contains(&ip) { break; } ip = next; }
                    Flow::Return | Flow::Trap => break,
                    Flow::Indirect(_) => break,
                }
            }
        }
    }

    /// What `reg` holds just before `at`, read backwards to where it was
    /// last set — only what the code states (an address it formed, a case
    /// read from a table); `None` at anything else, or at the start of its
    /// block (what a branch could reach is not one value).
    fn held(&self, g: &Graph, reg: Reg, at: u64, depth: u8) -> Option<Held> {
        if depth == 0 || reg == 31 { return None; }
        for k in 1..=24u64 {
            let ip = at.checked_sub(4 * k)?;
            let Some(&d) = g.ins.get(&ip) else { return None };
            if d.writes >> reg & 1 == 1 {
                return match d.op {
                    Op::Adr { rd, addr } if rd == reg => Some(Held::Addr(addr)),
                    Op::Adrp { rd, page } if rd == reg => Some(Held::Page(page)),
                    Op::AddSub { rd, rn, imm, shifted } if rd == reg => match self.held(g, rn, ip, depth - 1)? {
                        // (the low 12 bits complete a page into an address)
                        Held::Page(p) if !shifted => Some(Held::Addr(p.wrapping_add_signed(imm))),
                        Held::Addr(a) if !shifted => Some(Held::Addr(a.wrapping_add_signed(imm))),
                        Held::Page(p) => Some(Held::Page(p.wrapping_add_signed(imm))),
                        _ => None,
                    },
                    Op::Mov { rd, rm } if rd == reg => self.held(g, rm, ip, depth - 1),
                    Op::AddReg { rd, rn, rm, shift, sub: false } if rd == reg => {
                        let (a, b) = (self.held(g, rn, ip, depth - 1)?, self.held(g, rm, ip, depth - 1)?);
                        match (a, b) {
                            (Held::Addr(base), Held::Case { table, bytes, signed, index })
                            | (Held::Case { table, bytes, signed, index }, Held::Addr(base)) => {
                                Some(Held::Target { table, base, bytes, signed, shift, index })
                            }
                            _ => None,
                        }
                    }
                    // a case read from the table whose address another register holds
                    _ => {
                        let t = d.table.filter(|t| t.rt == reg)?;
                        match self.held(g, t.base, ip, depth - 1)? {
                            Held::Addr(a) => Some(Held::Case { table: a, bytes: t.bytes, signed: t.signed, index: t.index }),
                            _ => None,
                        }
                    }
                };
            }
            // (set nowhere in this block before `at`)
            if d.ends_block() || matches!(d.flow, Flow::JumpCond(_)) { return None; }
        }
        None
    }

    /// How many cases a switch's index takes: the compare that bounds it
    /// (`cmp w8, #5; b.hi default`: six) before `at`, with what rebases or
    /// masks the index on the way (`sub w8, w8, #3`, `and x8, x22, #0xff`).
    /// `None` when another instruction sets the index, or nothing bounds it.
    fn cases(&self, g: &Graph, mut index: Reg, at: u64) -> Option<usize> {
        for k in 1..=16u64 {
            let ip = at.checked_sub(4 * k)?;
            let Some(&d) = g.ins.get(&ip) else { return None };
            if let Some(w) = word(self.img, ip) {
                let (rd, rn) = ((w & 31) as Reg, (w >> 5 & 31) as Reg);
                // `cmp wN, #imm` is `subs wzr, wN, #imm`
                if w & 0x7f80_001f == 0x7100_001f && rn == index { return Some((w >> 10 & 0xfff) as usize + 1); }
                // the index rebased (`sub w8, w8, #low`: the cases are counted from `low`), masked
                // (`and x8, x22, #0xff`, the compare on the same masked value) or copied (`mov w8, w1`)
                if rd == index {
                    if w & 0x7f80_0000 == 0x5100_0000 && rn == index || w & 0x7f80_0000 == 0x1200_0000 { continue; }
                    if w & 0x7fe0_ffe0 == 0x2a00_03e0 { index = (w >> 16 & 31) as Reg; continue; }
                }
            }
            if d.writes >> index & 1 == 1 { return None; }
            if matches!(d.flow, Flow::Return | Flow::Trap | Flow::Jump(_) | Flow::Call(_) | Flow::CallReg(_) | Flow::Indirect(_)) { return None; }
        }
        None
    }

    /// For the trace (`REA_A64_TRACE`): what the `br` at `site` jumps through.
    fn why_not(&self, g: &Graph, site: u64) -> String {
        let Flow::Indirect(target) = g.ins[&site].flow else { return "not a br".into() };
        let held = self.held(g, target, site, 4);
        let index = match &held {
            Some(Held::Target { index, .. }) | Some(Held::Case { index, .. }) => Some(*index),
            _ => None,
        };
        format!("x{target} holds {held:?}; cases {:?}", index.and_then(|index| self.cases(g, index, site)))
    }

    /// The switch at `site` (`br xT`): the cases its table holds, as many
    /// as the compare bounds, each lying in `[s, bound)`. `None` unless the
    /// code is exactly that (`ldrb w11, [x9, x8]; add x10, x10, x11, lsl #2`,
    /// `x9` the table, `x10` an address of the function).
    fn switch(&self, g: &Graph, site: u64, s: u64, bound: u64, starts: &BTreeSet<u64>) -> Option<Switch> {
        let Flow::Indirect(target) = g.ins.get(&site)?.flow else { return None };
        let (table, base, bytes, signed, shift, index) = match self.held(g, target, site, 4)? {
            Held::Target { table, base, bytes, signed, shift, index } => (table, base, bytes, signed, shift, index),
            // (a table of the addresses themselves: counted from nothing)
            Held::Case { table, bytes: 8, signed: false, index } => (table, 0, 8, false, 0, index),
            _ => return None,
        };
        if shift > 4 { return None; }
        // (the index is read at the load: what its register is used for after that is another matter)
        let load = (1..=16u64).find_map(|k| g.ins.get(&site.checked_sub(4 * k)?).filter(|d| d.table.is_some_and(|t| t.index == index)).map(|_| site - 4 * k))?;
        let n = self.cases(g, index, load).filter(|&n| (1..=4096).contains(&n))?;
        let mut targets = Vec::with_capacity(n);
        let mut external = Vec::new();
        for i in 0..n as u64 {
            let at = table.checked_add(i * u64::from(bytes))?;
            let rva = usize::try_from(at.checked_sub(self.img.image_base)?).ok()?;
            let entry = self.img.rva_slice(rva, usize::from(bytes)).filter(|b| b.len() == usize::from(bytes))?;
            let v: u64 = entry.iter().rev().fold(0, |v, &b| v << 8 | u64::from(b));
            // (the case is an offset, or the address itself: `bytes` of it, shifted as the code shifts)
            let case = if signed { sext(v, u32::from(bytes) * 8).wrapping_shl(u32::from(shift)) } else { i64::try_from(v << shift).ok()? };
            let t = base.wrapping_add_signed(case);
            // (a case lies in its function on an instruction, or is the start of another: a part the file records apart)
            if t & 3 != 0 || !self.in_code(t) || !(s..bound).contains(&t) && !starts.contains(&t) { return None; }
            if (s..bound).contains(&t) { targets.push(t); } else { external.push(t); }
        }
        // (a switch has a case in its own function)
        (!targets.is_empty()).then_some(Switch { table, bytes, targets, external })
    }

    /// Reads the switches of the function: each `br` whose cases the code
    /// gives gets them, and the cases are decoded. The tables are data: the
    /// words taken for code there are dropped from the graph.
    fn resolve_switches(&mut self, g: &mut Graph, orphans: &mut Vec<u64>, s: u64, bound: u64, starts: &BTreeSet<u64>, noret: &BTreeSet<u64>, stops: &BTreeSet<u64>) -> usize {
        let sites: Vec<u64> = g.ins.iter()
            .filter(|(&ip, d)| matches!(d.flow, Flow::Indirect(_)) && !g.resolved.contains_key(&ip) && !g.switches.contains_key(&ip))
            .map(|(&ip, _)| ip).collect();
        let mut found = 0;
        for site in sites {
            let Some(sw) = self.switch(g, site, s, bound, starts) else {
                // REA_A64_TRACE: each `br` that is not read as a switch, and why
                if std::env::var_os("REA_A64_TRACE").is_some() { eprintln!("switch? {site:#x}: {}", self.why_not(g, site)); }
                continue;
            };
            let end = sw.table + (sw.targets.len() + sw.external.len()) as u64 * u64::from(sw.bytes);
            // (a run adopted from the table's first word is not code: nor what follows it, to the end of that run)
            if let Some(&start) = orphans.iter().find(|&&a| (sw.table..end).contains(&a)) {
                let mut ip = start;
                while g.ins.remove(&ip).is_some_and(|d| !d.ends_block() && !matches!(d.flow, Flow::JumpCond(_))) {
                    g.leaders.remove(&ip);
                    ip += 4;
                }
                g.leaders.remove(&ip);
                orphans.retain(|&a| a != start);
            }
            let swallowed: Vec<u64> = g.ins.range(sw.table..end).map(|(&ip, _)| ip).collect();
            for ip in swallowed {
                g.ins.remove(&ip);
                g.leaders.remove(&ip);
            }
            g.tables.push((sw.table, end));
            let fresh: Vec<u64> = sw.targets.iter().copied().filter(|t| !g.ins.contains_key(t)).collect();
            g.leaders.extend(sw.targets.iter().copied());
            // (a case that is the start of a part the file records apart: a jump out)
            g.external.extend(sw.external.iter().map(|&t| (site, t, RefKind::Jump)));
            self.follow(g, fresh, s, bound, starts, noret, stops);
            g.switches.insert(site, sw);
            found += 1;
        }
        found
    }

    /// The blocks of `[s, bound)` that no path reached and read as code
    /// become part of the graph: each run of instructions ends in a
    /// terminator or falls into reached code, and its branches stay in the
    /// function. What a run follows decides whether it is this function's:
    /// inside a recorded range every word is; else only a run after a `br`
    /// (the cases of a switch this analysis could not read), after a
    /// call that does not come back (the cleanup only the unwinder enters),
    /// or after such a run. The runs' first addresses are returned: the
    /// targets the `br` blocks are given.
    fn adopt(&mut self, g: &mut Graph, s: u64, bound: u64, noret: &BTreeSet<u64>, stops: &BTreeSet<u64>) -> Vec<u64> {
        let recorded = self.meta.get(&s) == Some(&bound);
        let (mut adopted, mut chain) = (Vec::new(), false);
        let mut ip = s;
        while ip < bound {
            if g.ins.contains_key(&ip) { ip += 4; chain = false; continue; }
            // (a switch table is data, wherever it lies)
            if let Some(&(_, end)) = g.tables.iter().find(|&&(a, b)| (a..b).contains(&ip)) { ip = end; continue; }
            let start = ip;
            // (an import stub is a thing of its own: what follows a stub's `br` is the next stub, not the case of a switch)
            if let Some((_, len)) = stub_slot(&mut |at| word(self.img, at).map(|w| decode(w, at)), start) { ip = start + len; continue; }
            let mut run = BTreeMap::new();
            let (mut ends, mut clean) = (false, true);
            while ip < bound && !g.ins.contains_key(&ip) {
                let Some(w) = word(self.img, ip).filter(|&w| w != 0) else {
                    // (zero, or unmapped: the padding that ends a function)
                    clean = false;
                    ip = bound;
                    break;
                };
                let decodes = self.valid(ip);
                let d = decode(w, ip);
                ip += 4;
                // a word that is not an instruction ends the run before it
                if !decodes { clean = false; break; }
                run.insert(ip - 4, d);
                match d.flow {
                    // (a branch out is a tail call: to something that does not return, the code after is entered by the unwinder alone)
                    Flow::Jump(t) => { ends = true; clean &= (s..bound).contains(&t) || noret.contains(&t); break; }
                    // (the code after a call that does not return is entered by the unwinder alone)
                    Flow::Call(t) if noret.contains(&t) => { ends = true; break; }
                    Flow::Return | Flow::Trap | Flow::Indirect(_) => { ends = true; break; }
                    Flow::JumpCond(t) => clean &= (s..bound).contains(&t),
                    Flow::Next | Flow::Call(_) | Flow::CallReg(_) => {}
                }
            }
            // a run that runs into reached code continues it
            ends |= g.ins.contains_key(&ip);
            // padding (`nop`, `bti`, `paciasp`: a hint, no register replaced) is not a block
            let padding = run.values().all(|d| d.writes == 1 << 31 && d.op == Op::None && d.mem.is_none());
            // what the run follows: a `br`, a call that does not come back, or another such run
            let follows = start.checked_sub(4).is_some_and(|at| stops.contains(&at)
                || g.ins.get(&at).is_some_and(|d| matches!(d.flow, Flow::Indirect(_)) || matches!(d.flow, Flow::Call(t) if noret.contains(&t))));
            chain = ends && clean && !padding && (recorded || follows || chain);
            if chain {
                g.leaders.insert(start);
                for (at, d) in run {
                    if let Flow::Jump(t) | Flow::JumpCond(t) = d.flow { g.leaders.insert(t); }
                    if d.ends_block() || matches!(d.flow, Flow::JumpCond(_)) { g.leaders.insert(at + 4); }
                    g.ins.insert(at, d);
                }
                adopted.push(start);
            }
        }
        adopted
    }

    /// The addresses the function's instructions take with data: `adr`,
    /// `adrp` + `add`, literal pools, memory reached through such values,
    /// the pointers read from relocated words; and the `br`/`blr` whose
    /// register a relocated word filled (`Graph::resolved`). A register
    /// keeps its value until replaced, and across a call when the ABI
    /// preserves it; at a block start every value is unknown. Returned: the
    /// `blr` sites that call, through a GOT slot, a symbol known not to return.
    fn track(&mut self, g: &mut Graph, data_refs: &mut BTreeMap<u64, Vec<u64>>, noret: &BTreeSet<u64>) -> Vec<u64> {
        let img = self.img;
        let in_image = |va: u64| img.section_of(va).is_some();
        // (arithmetic on a symbol's slot loses it)
        let address = |v: Option<Val>| v.filter(|v| !matches!(v, Val::Ext(_)));
        let mut regs: [Option<Val>; 31] = [None; 31];
        let mut stops = Vec::new();
        for (&ip, &d) in &g.ins {
            if g.leaders.contains(&ip) { regs = [None; 31]; }
            // (an instruction reads what the registers held before it)
            let prev = regs;
            let get = |r: Reg| if r == 31 { None } else { prev[r as usize] };
            // a `br`/`blr` through an address read from the image
            if let Flow::CallReg(r) | Flow::Indirect(r) = d.flow {
                match get(r) {
                    Some(Val::Addr(t)) if self.in_code(t) => { g.resolved.insert(ip, t); }
                    // (the loader puts a symbol's address in the slot: this calls the symbol)
                    Some(Val::Ext(slot)) => {
                        g.resolved.insert(ip, slot);
                        if matches!(d.flow, Flow::CallReg(_)) && noret.contains(&slot) { stops.push(ip); }
                    }
                    _ => {}
                }
            }
            let mut loaded = None;
            if let Some(m) = d.mem {
                let addr = match m.base {
                    Base::Literal(a) => Some(a),
                    Base::Reg(r) => address(get(r)).map(|v| v.get().unwrap().wrapping_add_signed(m.disp)),
                };
                if let Some(a) = addr.filter(|&a| in_image(a)) {
                    data_refs.entry(a).or_default().push(ip);
                    // a word the loader relocates, or one that points to code, holds a pointer
                    let dst = d.writes & !(1 << 31);
                    if m.load && m.bytes == 8 && dst.is_power_of_two() {
                        // a GOT slot: the symbol its relocation names
                        let value = if self.got.contains(&a) { Some(Val::Ext(a)) } else {
                            read_u64(img, a).filter(|&v| in_image(v) && (self.relocated.contains(&a) || self.in_code(v))).map(Val::Addr)
                        };
                        if let Some(Val::Addr(target)) = value { data_refs.entry(target).or_default().push(ip); }
                        loaded = value.map(|v| (dst.trailing_zeros() as Reg, v));
                    }
                }
            }
            let formed = match d.op {
                Op::Adr { addr, .. } => {
                    if in_image(addr) { data_refs.entry(addr).or_default().push(ip); }
                    Some(Val::Addr(addr))
                }
                Op::Adrp { page, .. } => Some(Val::Page(page)),
                Op::AddSub { rn, imm, shifted, .. } => address(get(rn)).map(|v| {
                    let v = v.plus(imm, shifted);
                    // the reference to the data is taken where the address is completed
                    if let (Some(Val::Page(_)), Val::Addr(a), false) = (get(rn), v, shifted) {
                        if in_image(a) { data_refs.entry(a).or_default().push(ip); }
                    }
                    v
                }),
                Op::Mov { rm, .. } => get(rm),
                // (a `movz` immediate is not an address: on an image loaded at 0, small numbers lie in it)
                Op::Imm { .. } => None,
                // (a register added to another: a switch's case, read by `Ctx::switch`)
                Op::AddReg { .. } => None,
                Op::None => None,
            };
            for r in 0..31 {
                if d.writes >> r & 1 == 1 { regs[r] = None; }
            }
            let set = |regs: &mut [Option<Val>; 31], r: Reg, v: Option<Val>| if r != 31 { regs[r as usize] = v; };
            match d.op {
                Op::Adr { rd, .. } | Op::Adrp { rd, .. } | Op::AddSub { rd, .. } | Op::Mov { rd, .. } | Op::Imm { rd, .. } => set(&mut regs, rd, formed),
                Op::AddReg { .. } | Op::None => {}
            }
            if let Some((r, v)) = loaded { set(&mut regs, r, Some(v)); }
            if let Some(Mem { base: Base::Reg(rn), writeback: Some(disp), .. }) = d.mem {
                set(&mut regs, rn, address(get(rn)).map(|v| v.plus(disp, false)));
            }
        }
        stops
    }
}

/// The function's basic blocks; `orphans` are the blocks an unresolved `br`
/// may reach, `stops` the `blr` sites that do not come back.
fn blocks(g: &Graph, orphans: &[u64], noret: &BTreeSet<u64>, stops: &BTreeSet<u64>) -> Vec<BasicBlock> {
    let make = |ips: Vec<u64>| {
        let last_ip = *ips.last().unwrap();
        let (d, end) = (g.ins[&last_ip], last_ip + 4);
        let (successors, indirect) = match d.flow {
            // a `br` to a known address is a tail call, to the cases of a switch it has them; else the cases are unknown
            Flow::Indirect(_) => match g.resolved.get(&last_ip) {
                Some(&t) => (vec![t], false),
                None => match g.switches.get(&last_ip) {
                    Some(sw) => (sw.targets.clone(), false),
                    None => (orphans.to_vec(), true),
                },
            },
            Flow::Jump(t) => (vec![t], false),
            Flow::JumpCond(t) => (vec![t, end], false),
            Flow::Return | Flow::Trap => (vec![], false),
            Flow::Call(t) => (if noret.contains(&t) { vec![] } else { vec![end] }, false),
            // (a `blr` to a symbol that does not come back)
            Flow::CallReg(_) => (if stops.contains(&last_ip) { vec![] } else { vec![end] }, false),
            Flow::Next => (vec![end], false),
        };
        BasicBlock { start: ips[0], end, instructions: ips, successors, indirect }
    };
    let mut out = Vec::new();
    let mut current: Vec<u64> = Vec::new();
    for (&ip, _) in &g.ins {
        // (a block ends at a leader, after an instruction nothing falls
        // through, or after a call that does not come back)
        let closed = current.last().is_some_and(|&at| {
            g.ins[&at].ends_block() || stops.contains(&at) || matches!(g.ins[&at].flow, Flow::Call(t) if noret.contains(&t))
        });
        if !current.is_empty() && (g.leaders.contains(&ip) || closed) {
            out.push(make(std::mem::take(&mut current)));
        }
        current.push(ip);
    }
    if !current.is_empty() { out.push(make(current)); }
    out
}

/// A function that is one `b`: where it jumps to. An import thunk
/// (`adrp x16, page; ldr x16, [x16, #off]; br x16`): the slot it reads.
fn thunk_of(g: &Graph) -> Option<u64> {
    let first = *g.ins.first_key_value()?.0;
    if g.ins.len() == 1 {
        return match g.ins.values().next().unwrap().flow { Flow::Jump(t) => Some(t), _ => None };
    }
    stub_slot(&mut |at| g.ins.get(&at).copied(), first).map(|(slot, _)| slot)
}

/// Whether a path of the function may come back to its caller (`noret` names
/// the addresses that do not, `stops` the `blr` sites). A block lets
/// execution return when it is a `ret`, a `br`, a call or a branch out to
/// something that returns, or when it falls through out of the function; a
/// block that continues into another takes that one's fate (repeated until
/// nothing changes). The answer is the entry block's.
fn returns(g: &Graph, blocks: &[BasicBlock], noret: &BTreeSet<u64>, stops: &BTreeSet<u64>) -> bool {
    let index: BTreeMap<u64, usize> = blocks.iter().enumerate().map(|(i, b)| (b.start, i)).collect();
    let end = g.end();
    let mut may = vec![false; blocks.len()];
    loop {
        let mut changed = false;
        for (i, b) in blocks.iter().enumerate() {
            if may[i] { continue; }
            let ip = *b.instructions.last().unwrap();
            // whether what follows `ip` leaves the function, or may return
            let falls = |next: u64| next >= end || !g.ins.contains_key(&next) || index.get(&next).is_some_and(|&j| may[j]);
            // a branch: to another block of the function, or out to a function
            let branch = |t: u64| match index.get(&t) { Some(&j) => may[j], None => !noret.contains(&t) };
            may[i] = match g.ins[&ip].flow {
                Flow::Return => true,
                // (a switch: as its cases, each read as a branch; an unresolved `br` may)
                Flow::Indirect(_) => g.switches.get(&ip).map_or(true, |sw| sw.targets.iter().any(|&t| branch(t))),
                Flow::Trap => false,
                Flow::Call(t) => !noret.contains(&t) && falls(ip + 4),
                Flow::CallReg(_) => !stops.contains(&ip) && falls(ip + 4),
                Flow::Next => falls(ip + 4),
                Flow::Jump(t) => branch(t),
                Flow::JumpCond(t) => branch(t) || falls(ip + 4),
            };
            changed |= may[i];
        }
        if !changed { break; }
    }
    // (a function the file records where no instruction decodes has no block:
    // nothing says it never returns, so no caller is cut after its call)
    blocks.first().map_or(true, |b| may[index[&b.start]])
}

/// Analysis of an AArch64 image: function graphs, code and data references,
/// the call graph, and the strings the x86 analysis keeps.
pub fn analyze(img: &Image) -> Analysis {
    analyze_with(img, &BTreeMap::new())
}

/// `analyze`, told of more addresses that never return, by name (import
/// thunks to `exit`, …).
pub fn analyze_with(img: &Image, extra_noret: &BTreeMap<u64, String>) -> Analysis {
    let mut cx = Ctx::new(img);
    let mut an = Analysis::new(Vec::new(), BTreeMap::new(), BTreeMap::new(), Vec::new(), Vec::new());
    if cx.code.is_empty() { return an; }
    let mut noret = NoReturn::from_names(img, extra_noret).targets;
    // a GOT slot whose relocation names a symbol: calling through it calls the symbol
    for (slot, name, _) in img.got_slots() {
        cx.got.insert(slot);
        if crate::analysis::is_noreturn_name(&name) { noret.insert(slot); }
    }
    // direct calls: one pass over the code with the cheap decoder
    let mut called: BTreeSet<u64> = BTreeSet::new();
    for &(lo, hi) in &cx.code {
        for va in (lo..hi - 3).step_by(4) {
            if let Some(Flow::Call(t)) = word(img, va).map(|w| decode(w, va).flow) {
                if cx.in_code(t) { called.insert(t); }
            }
        }
    }
    // (a function the file records in several parts is one function again)
    let named = |va: u64| img.exports.iter().chain(img.symbols.iter()).any(|&(x, _)| x == va);
    let joined = cx.join_parts(&called, named, img.entry);
    if std::env::var_os("REA_A64_TRACE").is_some() { eprintln!("parts joined into their function: {joined}"); }
    // what vouches for a function address: the file's own records, a call, a
    // stored pointer; an export or a symbol only when its graph decodes cleanly
    let inside_meta = |va: u64| cx.meta.range(..va).next_back().is_some_and(|(&s, &e)| s < va && va < e);
    let mut strong: BTreeSet<u64> = cx.meta.keys().copied().collect();
    strong.extend(called.iter().copied().filter(|&t| !inside_meta(t)));
    strong.extend(img.code_pointers().into_iter().filter(|&t| cx.in_code(t) && !inside_meta(t)));
    if cx.in_code(img.entry) { strong.insert(img.entry); }
    let weak: BTreeSet<u64> = img.exports.iter().chain(img.symbols.iter())
        .filter(|(va, _)| cx.in_code(*va) && !strong.contains(va) && !inside_meta(*va))
        .map(|(va, _)| *va).collect();

    // Rounds: a function none of whose paths returns, and a `blr` to a symbol
    // that does not return, are read off the graphs — and change them.
    let mut stops: BTreeSet<u64> = BTreeSet::new();
    let mut starts = strong.clone();
    // the targets of branches that left every function: tail calls
    let mut tails: BTreeSet<u64> = BTreeSet::new();
    let mut built: Vec<(u64, Graph, u64, Vec<u64>)> = Vec::new();
    for round in 0..6 {
        an.data_refs.clear();
        built.clear();
        let mut learned = false;
        // (in the first round the exports and symbols nothing vouches for are candidates)
        let candidates: Vec<u64> = starts.iter().copied()
            .chain(weak.iter().filter(|_| round == 0).copied().filter(|w| !starts.contains(w)))
            .chain(tails.iter().copied().filter(|t| !starts.contains(t))).collect();
        for s in candidates {
            let bound = cx.bound_of(s, &starts);
            let mut g = cx.walk(s, bound, &starts, &noret, &stops);
            if !starts.contains(&s) {
                // a candidate is a function only when its graph decodes cleanly to its ends, outside those found
                if g.ins.is_empty() || g.broken || g.cut || built.iter().any(|(va, g, _, _)| *va <= s && s < g.end()) { continue; }
                starts.insert(s);
            }
            let mut orphans = cx.adopt(&mut g, s, bound, &noret, &stops);
            // (the switches: the cases of a `br`, read from the code's table, become blocks — the new blocks may hold switches too)
            for _ in 0..8 {
                if cx.resolve_switches(&mut g, &mut orphans, s, bound, &starts, &noret, &stops) == 0 { break; }
                orphans.extend(cx.adopt(&mut g, s, bound, &noret, &stops));
            }
            learned |= cx.track(&mut g, &mut an.data_refs, &noret).iter().any(|&site| stops.insert(site));
            let blocks = blocks(&g, &orphans, &noret, &stops);
            learned |= !returns(&g, &blocks, &noret, &stops) && noret.insert(s);
            built.push((s, g, bound, orphans));
        }
        // where a branch left every function, a function begins
        for (_, g, _, _) in &built {
            for &(_, t, _) in &g.external {
                let covered = built.iter().any(|(va, g, _, _)| *va <= t && t < g.end());
                if cx.in_code(t) && !starts.contains(&t) && !covered { learned |= tails.insert(t); }
            }
        }
        if !learned { break; }
    }
    built.sort_by_key(|(va, _, _, _)| *va);
    for (va, g, bound, orphans) in built {
        if std::env::var_os("REA_A64_TRACE").is_some() {
            eprintln!("{va:#x}: bound {bound:#x} end {:#x} cut {} broken {} orphans {:?} leaders {}", g.end(), g.cut, g.broken, orphans, g.leaders.len());
        }
        for (site, target, kind) in &g.external { an.code_refs.entry(*target).or_default().push((*site, *kind)); }
        for (site, target) in &g.calls {
            if let Some(t) = target { an.code_refs.entry(*t).or_default().push((*site, RefKind::Call)); }
        }
        // (a `br`/`blr` whose register was read from a relocated word: to the address it holds, or to the GOT slot)
        for (&site, &t) in &g.resolved {
            let kind = if matches!(g.ins[&site].flow, Flow::CallReg(_)) { RefKind::Call } else { RefKind::Jump };
            an.code_refs.entry(t).or_default().push((site, kind));
        }
        let blocks = blocks(&g, &orphans, &noret, &stops);
        for (site, sw) in &g.switches {
            an.switches.push(crate::jumptable::JumpTable {
                switch_va: *site, table_va: sw.table, entries: sw.targets.clone(), bounded: true, entry_size: u32::from(sw.bytes), index_table: None,
            });
        }
        let noreturn = noret.contains(&va);
        // (a thunk ends in the jump it exists for: nothing is missing)
        let thunk = thunk_of(&g);
        let incomplete = thunk.is_none() && (g.cut || g.broken || blocks.iter().any(|b| b.indirect));
        let recorded = cx.meta.contains_key(&va);
        // (nothing decoded: the file records a function where there is no instruction)
        an.functions.push(Func {
            va, end: g.end().max(va), from_entry: va == img.entry, from_call: called.contains(&va), from_metadata: recorded,
            blocks, incomplete, noreturn, thunk,
        });
    }
    for list in an.code_refs.values_mut() { list.sort_unstable_by_key(|&(site, _)| site); list.dedup(); }
    for list in an.data_refs.values_mut() { list.sort_unstable(); list.dedup(); }
    an.strings = crate::analysis::refine_strings(img, crate::analysis::scan_strings(img), &an.functions, &an.data_refs);
    an
}


#[cfg(test)]
mod tests {
    use super::*;
    use yaxpeax_arch::{Arch, Decoder, U8Reader};

    const PC: u64 = 0x1000;

    #[test]
    fn decodes_the_control_flow_classes() {
        let flow = |w: u32| decode(w, PC).flow;
        assert_eq!(flow(0x9400_0002), Flow::Call(0x1008)); // bl +8
        assert_eq!(flow(0x1400_0002), Flow::Jump(0x1008)); // b +8
        assert_eq!(flow(0x17ff_fffe), Flow::Jump(0x1000 - 8)); // b -8 (a 26-bit signed offset)
        assert_eq!(flow(0x5400_0041), Flow::JumpCond(0x1008)); // b.ne +8
        assert_eq!(flow(0xb400_0040), Flow::JumpCond(0x1008)); // cbz x0, +8
        assert_eq!(flow(0xd61f_0100), Flow::Indirect(8)); // br x8
        assert_eq!(flow(0xd63f_0100), Flow::CallReg(8)); // blr x8
        assert_eq!(flow(0xd65f_03c0), Flow::Return); // ret
        assert_eq!(flow(0xd65f_0bff), Flow::Return); // retaa
        assert_eq!(flow(0xd69f_03e0), Flow::Trap); // eret
        assert_eq!(flow(0xd400_0001), Flow::Next); // svc #0 comes back
        assert_eq!(decode(0xd400_0001, PC).writes, CALLER_SAVED);
        assert_eq!(flow(0xd420_0000), Flow::Trap); // brk #0
        assert_eq!(flow(0xd503_201f), Flow::Next); // nop
        assert_eq!(flow(0xd503_245f), Flow::Next); // bti c
        assert_eq!(decode(0x9400_0002, PC).writes, CALLER_SAVED, "a call does not preserve x0..x18 and x30");
        assert_eq!(decode(0x1400_0002, PC).writes, 0);
    }

    #[test]
    fn decodes_addresses_and_memory_operands() {
        // adrp x0, page of 0x6d000 (pc page 0x1000): imm = (0x6d000 - 0x1000) >> 12 = 0x6c
        let w = 0x9000_0000 | (0x6c & 3) << 29 | (0x6c >> 2) << 5;
        assert_eq!(decode(w, PC).op, Op::Adrp { rd: 0, page: 0x6d000 });
        // adr x1, pc + 4: the immediate is a byte offset, immlo its low two bits
        assert_eq!(decode(0x1000_0021, PC).op, Op::Adr { rd: 1, addr: 0x1004 });
        // adr x1, pc - 4: immhi:immlo = 0x7ffff:0, the low 21 bits of -4
        assert_eq!(decode(0x10ff_ffe1, PC).op, Op::Adr { rd: 1, addr: 0xffc });
        // add x0, x0, #0x2a0; add x1, x1, #1, lsl #12; sub sp, sp, #0x30
        assert_eq!(decode(0x910a_8000, PC).op, Op::AddSub { rd: 0, rn: 0, imm: 0x2a0, shifted: false });
        assert_eq!(decode(0x9140_0421, PC).op, Op::AddSub { rd: 1, rn: 1, imm: 0x1000, shifted: true });
        // sub sp, sp, #0x30
        assert_eq!(decode(0xd100c3ff, PC).op, Op::AddSub { rd: 31, rn: 31, imm: -0x30, shifted: false });
        // mov x19, x0
        assert_eq!(decode(0xaa00_03f3, PC).op, Op::Mov { rd: 19, rm: 0 });
        // movz x16, #0x1234
        assert_eq!(decode(0xd282_4690, PC).op, Op::Imm { rd: 16, value: 0x1234 });
        // stp x29, x30, [sp, #-0x10]!; ldp x29, x30, [sp], #0x10; ldp x29, x30, [sp, #0x10]
        let m = |w: u32| decode(w, PC).mem.unwrap();
        assert_eq!(m(0xa9bf_7bfd), Mem { base: Base::Reg(31), disp: -16, bytes: 8, load: false, writeback: Some(-16) });
        assert_eq!(m(0xa8c1_7bfd), Mem { base: Base::Reg(31), disp: 16, bytes: 8, load: true, writeback: Some(16) });
        assert_eq!(m(0xa941_7bfd), Mem { base: Base::Reg(31), disp: 16, bytes: 8, load: true, writeback: None });
        // a store replaces nothing but the written-back base; a pair load fills two registers
        assert_eq!(decode(0xa9bf_7bfd, PC).writes, 1 << 31);
        assert_eq!(decode(0xa941_7bfd, PC).writes, (1 << 29) | (1 << 30));
        // ldr x8, [x8, #0x10]; str w0, [sp, #0x24] (encoded, not typed: the immediate counts accesses)
        let (ldr_x8, str_w0) = (0xf940_0000u32 | 16 / 8 << 10 | 8 << 5 | 8, 0xb900_0000 | 0x24 / 4 << 10 | 31 << 5);
        assert_eq!(m(ldr_x8), Mem { base: Base::Reg(8), disp: 16, bytes: 8, load: true, writeback: None });
        assert_eq!(decode(ldr_x8, PC).writes, 1 << 8);
        assert_eq!(m(str_w0), Mem { base: Base::Reg(31), disp: 0x24, bytes: 4, load: false, writeback: None });
        assert_eq!(decode(str_w0, PC).writes, 0);
        // ldur x0, [x1, #-8] (the unscaled form: a signed 9-bit displacement); ldr x2, [x3, x4, lsl #3]
        assert_eq!(m(0xf85f_8020), Mem { base: Base::Reg(1), disp: -8, bytes: 8, load: true, writeback: None });
        assert_eq!(decode(0xf864_7862, PC).mem, None, "an offset held in a register is not an address");
        assert_eq!(decode(0xf864_7862, PC).writes, 1 << 2);
        // ldr x0, =pc + 8 (literal)
        assert_eq!(m(0x5800_0040), Mem { base: Base::Literal(0x1008), disp: 0, bytes: 8, load: true, writeback: None });
    }

    /// yaxpeax's decoding of `w`, on the raw word.
    fn reference(w: u32) -> Option<yaxpeax_arm::armv8::a64::Instruction> {
        let bytes = w.to_le_bytes();
        let mut reader = U8Reader::new(&bytes);
        crate::disasm_arm::guarded(|| <yaxpeax_arm::armv8::a64::ARMv8 as Arch>::Decoder::default().decode(&mut reader).ok())
    }

    /// Every word yaxpeax-arm accepts, the classes this decoder reads must
    /// agree with it: which class, the branch target, the PC-relative
    /// address, and what a load/store fills.
    #[test]
    fn agrees_with_yaxpeax_arm_on_random_words() {
        use yaxpeax_arm::armv8::a64::Operand;
        let ((mut checked, mut flow_words), (mut shifted, mut tables)) = ((0usize, 0usize), (0usize, 0usize));
        let mut s = 0x9E37_79B9_7F4A_7C15u64;
        for _ in 0..300_000 {
            // a quarter of the words keep a real opcode's top bits, to reach the rare classes
            s ^= s << 13; s ^= s >> 7; s ^= s << 17;
            let mut w = (s >> 11) as u32;
            if s & 3 == 0 { w = (w >> 8) | ((s >> 3) as u32 & 0xff) << 24; }
            let Some(inst) = reference(w) else { continue };
            let mine = decode(w, PC);
            let name = inst.opcode.to_string();
            let offset = || inst.operands.iter().find_map(|o| if let Operand::PCOffset(v) = o { Some(*v) } else { None });
            match name.as_str() {
                "b" | "bl" | "br" | "blr" | "ret" | "retaa" | "retab" | "brk" | "hlt" | "dcps1" | "dcps2" | "dcps3" | "eret" | "drps" | "svc" | "hvc" | "smc" => {
                    flow_words += 1;
                    let want = match name.as_str() {
                        "b" => Flow::Jump(PC.wrapping_add_signed(offset().unwrap())),
                        "bl" => Flow::Call(PC.wrapping_add_signed(offset().unwrap())),
                        "br" => Flow::Indirect(mine_flow_reg(&mine)),
                        "blr" => Flow::CallReg(mine_flow_reg(&mine)),
                        "ret" | "retaa" | "retab" => Flow::Return,
                        "brk" | "hlt" | "dcps1" | "dcps2" | "dcps3" | "eret" | "drps" => Flow::Trap,
                        _ => Flow::Next,
                    };
                    assert_eq!(mine.flow, want, "{w:#010x} {name}");
                }
                n if n.starts_with("b.") || matches!(n, "cbz" | "cbnz" | "tbz" | "tbnz") => {
                    flow_words += 1;
                    assert_eq!(mine.flow, Flow::JumpCond(PC.wrapping_add_signed(offset().unwrap())), "{w:#010x} {name}");
                }
                "adr" | "adrp" => {
                    let off = offset().unwrap();
                    match mine.op {
                        Op::Adr { addr, .. } if name == "adr" => assert_eq!(addr as i64 - PC as i64, off, "{w:#010x}"),
                        Op::Adrp { page, .. } if name == "adrp" => assert_eq!(page as i64 - (PC & !0xfff) as i64, off, "{w:#010x}"),
                        _ => panic!("{w:#010x} {name}: {:?}", mine.op),
                    }
                    checked += 1;
                }
                "add" | "sub" if matches!(inst.operands[2], Operand::ImmShift(..)) => {
                    // the immediate form: `add rd, rn|sp, #imm[, lsl #12]`
                    let (Operand::RegisterOrSP(_, rn), Operand::ImmShift(imm, shift)) = (inst.operands[1], inst.operands[2]) else { unreachable!() };
                    let Op::AddSub { rd: my_rd, rn: my_rn, imm: my_imm, shifted } = mine.op else { panic!("{w:#010x} {name}: {:?}", mine.op) };
                    let want = i64::from(imm) << shift;
                    assert_eq!((my_rd, my_rn, my_imm, shifted), ((w & 31) as Reg, rn as Reg, if name == "add" { want } else { -want }, shift == 12), "{w:#010x} {name}");
                    checked += 1;
                }
                "add" | "sub" if matches!(inst.operands[2], Operand::RegShift(..)) => {
                    // a register shifted left: `add x10, x10, x11, lsl #2` (64-bit registers, the shifted form: not the extended one yaxpeax-arm shows the same way)
                    use yaxpeax_arm::armv8::a64::{ShiftStyle, SizeCode};
                    let rn = match inst.operands[1] { Operand::RegisterOrSP(_, rn) | Operand::Register(_, rn) => rn, _ => unreachable!("{w:#010x} {name} {inst}") };
                    let Operand::RegShift(style, amount, size, rm) = inst.operands[2] else { unreachable!("{w:#010x} {name} {inst}") };
                    if size == SizeCode::X && style == ShiftStyle::LSL {
                        // (the extended form `add x0, x1, w2, uxtw` reads the same here: this decoder leaves it alone)
                        if w >> 21 & 1 == 1 {
                            assert!(mine.op == Op::None, "{w:#010x} {name} {inst}");
                            continue;
                        }
                        let Op::AddReg { rd, rn: my_rn, rm: my_rm, shift, sub } = mine.op else { panic!("{w:#010x} {name}: {:?}", mine.op) };
                        assert_eq!((rd, my_rn, my_rm, shift, sub), ((w & 31) as Reg, rn as Reg, rm as Reg, amount, name == "sub"), "{w:#010x} {name} {inst}");
                        checked += 1;
                        shifted += 1;
                    }
                }
                _ if mine.table.is_some() => {
                    // an integer load at a register plus another: `ldrb w11, [x9, x8]`, `ldrsw x9, [x10, w11, uxtw #2]`
                    use yaxpeax_arm::armv8::a64::SizeCode;
                    let t = mine.table.unwrap();
                    let Operand::RegRegOffset(rn, rm, ..) = inst.operands.iter().rev().copied().find(|o| matches!(o, Operand::RegRegOffset(..))).unwrap() else { unreachable!() };
                    let Operand::Register(size, rt) = inst.operands[0] else { unreachable!() };
                    // (`ldrsw` reads a word into a 64-bit register)
                    let bytes: u8 = if name.ends_with('b') { 1 } else if name.ends_with('h') { 2 } else if name == "ldrsw" || size != SizeCode::X { 4 } else { 8 };
                    let signed = matches!(name.as_str(), "ldrsb" | "ldrsh" | "ldrsw");
                    assert_eq!((t.rt, t.base, t.index, t.bytes, t.signed), (rt as Reg, rn as Reg, rm as Reg, bytes, signed), "{w:#010x} {name} {inst}");
                    assert!(mine.mem.is_none(), "{w:#010x} {name}: the address depends on a register");
                    checked += 1;
                    tables += 1;
                }
                n if n.starts_with("ldr") && offset().is_some() => {
                    // the literal loads
                    assert_eq!(mine.mem.map(|m| m.base), Some(Base::Literal(PC.wrapping_add_signed(offset().unwrap()))), "{w:#010x} {name}");
                }
                _ if mine.mem.is_some() && matches!(name.as_str(), "ldp" | "stp" | "ldnp" | "stnp" | "ldpsw") => {
                    // a pair: at `rn` + a signed word offset scaled by the register size, with or without a write-back
                    let m = mine.mem.unwrap();
                    let form = match (inst.operands[2], inst.operands[3]) {
                        (Operand::RegisterOrSP(_, rn), Operand::Immediate(imm)) => (rn, i64::from(imm as i32) * i64::from(m.bytes), None),
                        // (the offset and the pre-index forms share an operand; its flag is the `!`)
                        (Operand::RegPreIndex(rn, disp, writeback), Operand::Nothing) => (rn, i64::from(disp), writeback.then_some(i64::from(disp))),
                        (Operand::RegPostIndex(rn, disp), Operand::Nothing) => (rn, i64::from(disp), Some(i64::from(disp))),
                        // (a register offset)
                        _ => (31, m.disp, m.writeback),
                    };
                    assert_eq!((m.base, m.disp, m.writeback), (Base::Reg(form.0 as Reg), form.1, form.2), "{w:#010x} {name} {inst}");
                    checked += 1;
                }
                n if mine.mem.is_some() => {
                    let m = mine.mem.unwrap();
                    // a single register: an unsigned immediate scaled by the access size, or a signed one (`ldur`, the unprivileged forms)
                    if let (Operand::RegisterOrSP(_, rn), Operand::Immediate(imm), Operand::Nothing) = (inst.operands[1], inst.operands[2], inst.operands[3]) {
                        let unscaled = n.contains("ur") || n.contains("tr");
                        let want = if unscaled { i64::from(imm as i32) } else { i64::from(imm) * i64::from(m.bytes) };
                        assert_eq!((m.base, m.disp), (Base::Reg(rn as Reg), want), "{w:#010x} {name} {inst}");
                    }
                    // a store fills nothing, an integer load its register
                    if n.starts_with("st") {
                        assert_eq!(mine.writes & !(1 << (w >> 5 & 31)), 0, "{w:#010x} {name}");
                    }
                    checked += 1;
                }
                _ => {}
            }
        }
        assert!(flow_words > 2_000 && checked > 2_000, "flow {flow_words}, loads/stores {checked}: the sample did not reach the classes");
        assert!(shifted > 10 && tables > 10, "shifted adds {shifted}, indexed loads {tables}: the sample did not reach them");
    }

    fn mine_flow_reg(i: &Insn) -> Reg {
        match i.flow { Flow::Indirect(r) | Flow::CallReg(r) => r, _ => 31 }
    }
}
