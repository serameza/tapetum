//! Real-mode (x86-16) images: DOS MZ executables and COM files.
//!
//! Addresses are linear (`segment * 16 + offset`), as Ghidra's
//! `x86:LE:16:Real Mode` loader gives them: the load module is placed at
//! segment `LOAD_SEG` (linear 0x10000), its relocations (the segment words
//! the loader patches) get that segment added, and each segment the code
//! names becomes a section `CODE xxxx` / `DATA xxxx` (`DGROUP`: the default
//! data segment, which the startup code loads into ds) from its base to the
//! next segment's. A near branch stays in its code segment: iced computes
//! 16-bit targets from the linear address, `fix_branch` puts them back in
//! the segment of the instruction.

use crate::image::{read_binary, Image, Section};
use iced_x86::{Code, Decoder, DecoderOptions, FlowControl, Instruction, Mnemonic, OpKind, Register};
use std::collections::{BTreeMap, BTreeSet};

/// Segment the load module is placed at (Ghidra's default, 1000:0000).
pub const LOAD_SEG: u64 = 0x1000;

/// The fields of an MZ header the loader uses.
struct Header {
    hdr: usize,
    image_len: usize,
    nrelocs: usize,
    reloc_at: usize,
    minalloc: usize,
    ss: u16,
    ip: u16,
    cs: u16,
}

fn word(d: &[u8], at: usize) -> Option<u16> { d.get(at..at + 2).map(|b| u16::from_le_bytes([b[0], b[1]])) }

fn header(d: &[u8]) -> Result<Header, String> {
    if d.len() < 0x1c || !d.starts_with(b"MZ") { return Err("not an MZ executable".into()); }
    let w = |at| word(d, at).unwrap() as usize;
    let (cblp, cp) = (w(2), w(4));
    // (cblp is a number of bytes on the last page: more than a page is a whole page)
    let last_page = if cblp != 0 { 512usize.saturating_sub(cblp) } else { 0 };
    let image_len = (cp * 512).saturating_sub(last_page).min(d.len());
    let hdr = w(8) * 16;
    if hdr > image_len { return Err("MZ header size points past the load module".into()); }
    Ok(Header { hdr, image_len, nrelocs: w(6), reloc_at: w(0x18), minalloc: w(0x0a) * 16, ss: w(0x0e) as u16, ip: w(0x14) as u16, cs: w(0x16) as u16 })
}

/// The load module offsets of the relocated words.
fn relocations(d: &[u8], h: &Header) -> Vec<usize> {
    (0..h.nrelocs).filter_map(|i| {
        let at = h.reloc_at + 4 * i;
        let (off, seg) = (word(d, at)? as usize, word(d, at + 2)? as usize);
        Some(seg * 16 + off)
    }).filter(|&p| p + 2 <= h.image_len - h.hdr).collect()
}

/// An MZ file that is not a PE, NE, LE or LX (`e_lfanew` naming no newer header).
pub fn is_mz(d: &[u8]) -> bool {
    if d.len() < 0x1c || !d.starts_with(b"MZ") { return false; }
    let Some(off) = d.get(0x3c..0x40).map(|b| u32::from_le_bytes(b.try_into().unwrap()) as usize) else { return true };
    // a relocation table at 0x40 is the usual sign of a newer executable
    let newer = d.get(off..off + 2).is_some_and(|m| m == b"PE" || m == b"NE" || m == b"LE" || m == b"LX");
    !newer
}

/// Load a DOS MZ executable (see the module documentation).
pub fn load_mz(path: &str) -> Result<Image, String> {
    let d = read_binary(path)?;
    let h = header(&d)?;
    let mut m = d[h.hdr..h.image_len].to_vec();
    let module_len = m.len();
    // the minimum extra memory (uninitialized data, stack) reads as zeros
    m.resize(module_len + h.minalloc.min(0x8_0000), 0);
    let relocs = relocations(&d, &h);
    let mut segs: BTreeSet<u64> = BTreeSet::new();
    let mut code: BTreeSet<u64> = BTreeSet::new();
    for &p in &relocs {
        let v = u16::from_le_bytes([m[p], m[p + 1]]).wrapping_add(LOAD_SEG as u16);
        m[p..p + 2].copy_from_slice(&v.to_le_bytes());
        segs.insert(v as u64);
        // the segment of `call far` / `jmp far seg:off` is code
        if p >= 3 && matches!(m[p - 3], 0x9a | 0xea) { code.insert(v as u64); }
    }
    let cs = (h.cs as u64 + LOAD_SEG) & 0xffff;
    let ss = (h.ss as u64 + LOAD_SEG) & 0xffff;
    code.insert(cs);
    segs.insert(cs);
    segs.insert(ss);
    segs.insert(LOAD_SEG);
    let image_base = LOAD_SEG * 16;
    let end = image_base + m.len() as u64;
    let entry = cs * 16 + h.ip as u64;
    let reloc_set: BTreeSet<usize> = relocs.iter().copied().collect();
    let dgroup = startup_dgroup(&m, image_base, entry, cs, &reloc_set).unwrap_or(ss);
    segs.insert(dgroup);
    // segments are laid out in order: each runs to the next one's base
    let bases: Vec<u64> = segs.iter().map(|s| s * 16).filter(|&b| b >= image_base && b < end).collect();
    let mut sections = Vec::new();
    for (i, &b) in bases.iter().enumerate() {
        let e = bases.get(i + 1).copied().unwrap_or(end);
        let s = b / 16;
        let name = if code.contains(&s) { format!("CODE {s:04X}") } else { format!("DATA {s:04X}") };
        let name = if s == dgroup { format!("{name} DGROUP") } else { name };
        sections.push(Section { name, va_start: b, va_end: e, executable: code.contains(&s), file_offset: (h.hdr as u64) + (b - image_base) });
    }
    let mut symbols = Vec::new();
    if contains(&d, b"Internal error in .RTLink(R)/Plus run-time code.") {
        rtlink(&d, h.image_len, &mut m, &mut sections, &mut symbols, image_base);
    }
    symbols.sort();
    Ok(Image {
        path: path.to_string(), image_base, entry, sections, exports: Vec::new(), imports: Vec::new(),
        data: d, mapped: m, architecture: Some("16".into()), is_pe: false, symbols,
    })
}

fn contains(hay: &[u8], needle: &[u8]) -> bool { hay.windows(needle.len()).any(|w| w == needle) }

/// .RTLink/Plus virtual-memory pages (Pocket Soft's overlay linker, used by
/// MicroProse's Colonization, Dragonsphere…): the code past the MZ image is
/// a chain of page records the run-time pages into a frame on demand. Each
/// record: a header of eight words (total paragraphs, overhead paragraphs,
/// frame size, relocation start, counts of relocation lists 1, 2, 3, a
/// CodeView word), relocations of 4 bytes (offset, segment index), then the
/// code. List 1 sites hold resident segments (the load segment is added);
/// lists 2 and 3 are left (empty in the binaries known). Code in a page runs
/// with cs = frame + module base. The resident code calls into a page
/// through a stub `CALLF dispatcher; JMPF 0000:offset; dw page; [dw module]`
/// and pages call the resident code through a trampoline `CALLF dispatcher;
/// JMPF seg:offset`: both become the jump they stand for. Format:
/// github.com/eb4x/ghidra-plugin-rtlink, docs/rtlink-format.md.
fn rtlink(d: &[u8], image_len: usize, m: &mut Vec<u8>, sections: &mut Vec<Section>, symbols: &mut Vec<(u64, String)>, image_base: u64) {
    let w = |b: &[u8], at: usize| -> Option<u16> { b.get(at..at + 2).map(|x| u16::from_le_bytes([x[0], x[1]])) };
    // the records
    struct Page { code: Vec<u8>, relocs: Vec<(u16, u16)> }
    let mut pages: Vec<Page> = Vec::new();
    let mut pos = image_len.div_ceil(16) * 16;
    while pos + 16 <= d.len() && pages.len() < 1024 {
        let (Some(total), Some(over), Some(rstart), Some(n1)) = (w(d, pos), w(d, pos + 2), w(d, pos + 6), w(d, pos + 8)) else { break };
        let (total, over) = (total as usize * 16, over as usize * 16);
        if total == 0 || over > total || pos + total > d.len() { break; }
        let l1 = pos + 16 + rstart as usize * 4;
        let relocs = (0..n1 as usize).filter_map(|k| Some((w(d, l1 + 4 * k)?, w(d, l1 + 4 * k + 2)?))).collect();
        pages.push(Page { code: d[pos + over..pos + total].to_vec(), relocs });
        pos += total;
    }
    if pages.is_empty() { return; }
    // each page at its own frame, one after the other above the image
    // (within the real-mode megabyte: segments stay 16-bit)
    let first = ((image_base + m.len() as u64) / 16).div_ceil(0x100) * 0x100;
    let mut frames = vec![first];
    for p in &pages { let f = *frames.last().unwrap(); frames.push(f + (p.code.len() as u64).div_ceil(16) + 1); }
    if *frames.last().unwrap() > 0xffff { return; }
    let frame = |n: usize| frames[n];
    let end = (frame(pages.len()) * 16 - image_base) as usize;
    if end > m.len() { m.resize(end, 0); }
    let mut modules: Vec<BTreeSet<u64>> = vec![BTreeSet::from([0]); pages.len()];
    for (n, p) in pages.iter().enumerate() {
        let at = (frame(n) * 16 - image_base) as usize;
        m[at..at + p.code.len()].copy_from_slice(&p.code);
        for &(off, seg) in &p.relocs {
            let site = at + seg as usize * 16 + off as usize;
            if site + 2 > at + p.code.len() { continue; }
            let v = u16::from_le_bytes([m[site], m[site + 1]]).wrapping_add(LOAD_SEG as u16);
            m[site..site + 2].copy_from_slice(&v.to_le_bytes());
            if seg != 0 { modules[n].insert(seg as u64); }
        }
    }
    // the dispatcher: the far call target that most `CALLF; JMPF` pairs share
    let mut count: BTreeMap<(u16, u16), usize> = BTreeMap::new();
    for i in 0..m.len().saturating_sub(10) {
        if m[i] == 0x9a && m[i + 5] == 0xea { *count.entry((w(m, i + 3).unwrap(), w(m, i + 1).unwrap())).or_default() += 1; }
    }
    let Some((&disp, _)) = count.iter().filter(|(_, &c)| c >= 4).max_by_key(|(_, &c)| c) else { return };
    // (the overlay manager has several entries in its segment: one for the
    // stubs into pages, one for the trampolines back to resident code...)
    let entries: BTreeSet<(u16, u16)> = count.iter().filter(|(k, &c)| c >= 4 && k.0 == disp.0).map(|(k, _)| *k).collect();
    let mut i = 0;
    while i + 12 <= m.len() {
        if !(m[i] == 0x9a && m[i + 5] == 0xea && entries.contains(&(w(m, i + 3).unwrap(), w(m, i + 1).unwrap()))) { i += 1; continue; }
        let (off, seg) = (w(m, i + 6).unwrap(), w(m, i + 8).unwrap());
        if seg != 0 {
            // a trampoline to resident code: its own far jump
            let j: Vec<u8> = m[i + 5..i + 10].to_vec();
            m[i..i + 5].copy_from_slice(&j);
            i += 10;
            continue;
        }
        let page = (w(m, i + 10).unwrap() & 0x3fff) as usize;
        if page == 0 || page > pages.len() { i += 1; continue; }
        // (14 bytes with a module word, unless another stub follows at +12)
        let module = if m.get(i + 12) != Some(&0x9a) { w(m, i + 12).unwrap_or(0) as u64 } else { 0 };
        let target_seg = frame(page - 1) + module;
        modules[page - 1].insert(module);
        m[i] = 0xea;
        m[i + 1..i + 3].copy_from_slice(&off.to_le_bytes());
        m[i + 3..i + 5].copy_from_slice(&(target_seg as u16).to_le_bytes());
        symbols.push((target_seg * 16 + off as u64, format!("ovl{:02}_{:04x}", page - 1, module * 16 + off as u64)));
        i += 12;
    }
    // each module of a page is a code segment (cs = frame + module base)
    for (n, p) in pages.iter().enumerate() {
        let len = p.code.len() as u64;
        let bases: Vec<u64> = modules[n].iter().copied().filter(|&b| b * 16 < len).collect();
        for (k, &b) in bases.iter().enumerate() {
            let s = frame(n) + b;
            let e = bases.get(k + 1).map_or(frame(n) * 16 + len, |&x| (frame(n) + x) * 16);
            sections.push(Section { name: format!("CODE {s:04X} OVL{n:02}"), va_start: s * 16, va_end: e, executable: true, file_offset: 0 });
        }
    }
    symbols.dedup_by_key(|x| x.0);
}

/// A COM file: code and data in one segment, the program at offset 0x100
/// (after the PSP).
pub fn load_com(path: &str) -> Result<Image, String> {
    let d = read_binary(path)?;
    if d.len() > 0xff00 { return Err("COM image is larger than 65280 bytes".into()); }
    let base = LOAD_SEG * 16 + 0x100;
    let sections = vec![Section { name: format!("CODE {LOAD_SEG:04X} DGROUP"), va_start: base, va_end: base + d.len() as u64, executable: true, file_offset: 0 }];
    Ok(Image {
        path: path.to_string(), image_base: base, entry: base, sections, exports: Vec::new(), imports: Vec::new(),
        mapped: d.clone(), data: d, architecture: Some("16".into()), is_pe: false, symbols: Vec::new(),
    })
}

/// The data segment the startup code loads into ds or ss (`mov ax, DGROUP;
/// mov ds, ax`, the immediate a relocated word; Microsoft C sets ss to
/// DGROUP first), found on the paths from the entry (both sides of its
/// branches, the first 256 instructions).
fn startup_dgroup(m: &[u8], base: u64, entry: u64, cs: u64, relocs: &BTreeSet<usize>) -> Option<u64> {
    let mut held: BTreeMap<Register, u64> = BTreeMap::new();
    // (each path with its code segment)
    let mut todo = vec![(entry, cs)];
    let mut seen: BTreeSet<u64> = BTreeSet::new();
    let mut n = 0;
    while let Some((start, cs)) = todo.pop() {
        let mut va = start;
        while n < 256 && seen.insert(va) {
            n += 1;
            let ins = Decoder::with_ip(16, m.get(va.checked_sub(base)? as usize..)?, va, DecoderOptions::NONE).decode();
            if ins.code() == Code::INVALID { break; }
            match ins.mnemonic() {
                Mnemonic::Mov if ins.op0_kind() == OpKind::Register && ins.op1_kind() == OpKind::Immediate16 => {
                    // the immediate is the instruction's last two bytes
                    let at = (ins.next_ip() - base) as usize - 2;
                    if relocs.contains(&at) { held.insert(ins.op0_register(), ins.immediate(1)); } else { held.remove(&ins.op0_register()); }
                }
                Mnemonic::Mov if ins.op0_kind() == OpKind::Register && matches!(ins.op0_register(), Register::DS | Register::SS) && ins.op1_kind() == OpKind::Register => {
                    if let Some(&s) = held.get(&ins.op1_register()) { return Some(s); }
                }
                _ => {}
            }
            // a near branch stays in the entry's segment
            let near = |ins: &Instruction| cs * 16 + ((ins.near_branch16() as u64).wrapping_sub(cs * 16) & 0xffff);
            match ins.flow_control() {
                FlowControl::Next | FlowControl::Call | FlowControl::Interrupt => {}
                FlowControl::ConditionalBranch if ins.op0_kind() == OpKind::NearBranch16 => todo.push((near(&ins), cs)),
                FlowControl::UnconditionalBranch if ins.op0_kind() == OpKind::NearBranch16 => { todo.push((near(&ins), cs)); break; }
                // (a run-time's own start-up jumping far to the C start-up: .RTLink)
                FlowControl::UnconditionalBranch if ins.op0_kind() == OpKind::FarBranch16 => {
                    let at = (ins.ip() - base) as usize + 3;
                    if relocs.contains(&at) { todo.push((((ins.far_branch_selector() as u64) << 4) + ins.far_branch16() as u64, ins.far_branch_selector() as u64)); }
                    break;
                }
                _ => break,
            }
            va = ins.next_ip();
        }
    }
    None
}

/// The segment a real-mode section starts (`CODE 1000` → 0x1000).
pub fn section_seg(s: &Section) -> Option<u64> {
    let mut it = s.name.split(' ');
    let kind = it.next()?;
    if kind != "CODE" && kind != "DATA" { return None; }
    u64::from_str_radix(it.next()?, 16).ok()
}

impl Image {
    /// Real mode: the base of the code segment `va` runs in (the section
    /// it lies in; a raw blob: its load address).
    pub fn cs_base(&self, va: u64) -> u64 {
        match self.section_of(va) {
            Some(s) => section_seg(s).map_or(s.va_start, |g| g * 16),
            None => self.image_base,
        }
    }

    /// Real mode: the default data segment (DGROUP), when the image names it.
    pub fn dgroup(&self) -> Option<u64> {
        self.sections.iter().find(|s| s.name.ends_with(" DGROUP")).and_then(section_seg)
    }

    /// Real mode: a branch target as a linear address. iced gives a near
    /// target as the 16-bit offset of the linear `ip`; the target lies in the
    /// instruction's code segment. A far `call`/`jmp seg:off` targets
    /// `seg*16 + off`. Both become `NearBranch32` (the code, `Call_ptr1616`,
    /// still tells a far call).
    pub fn fix_branch(&self, ins: &mut Instruction) {
        if self.bitness() != 16 { return; }
        match ins.op0_kind() {
            OpKind::NearBranch16 => {
                let cs = self.cs_base(ins.ip());
                let t = cs + ((ins.near_branch16() as u64).wrapping_sub(cs) & 0xffff);
                ins.set_op0_kind(OpKind::NearBranch32);
                ins.set_near_branch32(t as u32);
            }
            OpKind::FarBranch16 => {
                let t = ((ins.far_branch_selector() as u64) << 4) + ins.far_branch16() as u64;
                ins.set_op0_kind(OpKind::NearBranch32);
                ins.set_near_branch32(t as u32);
            }
            _ => {}
        }
    }

    /// Decode one instruction at `va` from `bytes` (real mode: branch
    /// targets made linear, see `fix_branch`).
    pub fn decode_x86(&self, bytes: &[u8], va: u64) -> Instruction {
        let mut ins = Decoder::with_ip(self.bitness(), bytes, va, DecoderOptions::NONE).decode();
        self.fix_branch(&mut ins);
        ins
    }

    /// Real mode: far pointers stored in data (an offset word before a
    /// relocated code segment word) to code.
    pub fn far_code_pointers(&self) -> Vec<u64> {
        // (only a real-mode image has them: a PE's MZ header is not read here)
        if self.architecture.as_deref() != Some("16") { return vec![]; }
        let Ok(h) = header(&self.data) else { return vec![] };
        let mut out = Vec::new();
        for p in relocations(&self.data, &h) {
            let va = self.image_base + p as u64;
            if p < 2 || self.section_of(va).is_none_or(|s| s.executable) { continue; }
            let (Some(o), Some(s)) = (self.va_bytes(va - 2, 2), self.va_bytes(va, 2)) else { continue };
            let t = (u16::from_le_bytes([s[0], s[1]]) as u64) * 16 + u16::from_le_bytes([o[0], o[1]]) as u64;
            if self.section_of(t).is_some_and(|s| s.executable && section_seg(s).is_some_and(|g| g * 16 == s.va_start)) { out.push(t); }
        }
        out.sort_unstable();
        out.dedup();
        out
    }
}

/// A direct call's target (near, or far once `fix_branch` made it linear).
pub fn call_target(ins: &Instruction) -> Option<u64> {
    (ins.flow_control() == FlowControl::Call && matches!(ins.op0_kind(), OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64))
        .then(|| ins.near_branch_target())
}

/// A direct unconditional jump's target (near or far).
pub fn jump_target(ins: &Instruction) -> Option<u64> {
    (ins.flow_control() == FlowControl::UnconditionalBranch && matches!(ins.op0_kind(), OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64))
        .then(|| ins.near_branch_target())
}

/// x86-16: a software interrupt that comes back (`int 21h`, BIOS
/// services; not `int 20h`, which ends the program, nor `int3`).
pub fn int_returns(ins: &Instruction) -> bool {
    ins.code_size() == iced_x86::CodeSize::Code16 && ins.mnemonic() == Mnemonic::Int && ins.immediate(0) != 0x20
}

/// x86-16: the registers a DOS service (`int 21h`, ah) leaves as they were:
/// bit 0 bx, 1 cx, 2 dx, 3 es; 0 for a service not listed (any may change).
/// ax and the flags always change. Both the decompiler and the reference
/// machine read this table.
pub fn int21_keeps(ah: u8) -> u8 {
    const BX: u8 = 1;
    const CX: u8 = 2;
    const DX: u8 = 4;
    const ES: u8 = 8;
    let all = BX | CX | DX | ES;
    match ah {
        // console, disk, vectors, file handles, memory, directories: al or
        // ax only
        0x01 | 0x02 | 0x05..=0x0e | 0x19 | 0x1a | 0x25 | 0x2b | 0x2d | 0x2e
        | 0x39..=0x41 | 0x45..=0x47 | 0x49 | 0x4d..=0x4f | 0x56 => all,
        // date, time (get), file date and time: cx, dx
        0x2a | 0x2c | 0x57 => all & !(CX | DX),
        // DTA, interrupt vector: es:bx
        0x2f | 0x35 => all & !(BX | ES),
        // version: bx, cx
        0x30 => all & !(BX | CX),
        // free disk space: bx, cx, dx
        0x36 => all & !(BX | CX | DX),
        // lseek: dx:ax
        0x42 => all & !DX,
        // attributes: cx
        0x43 => all & !CX,
        // allocate, resize (the largest block on failure), PSP: bx
        0x48 | 0x4a | 0x62 => all & !BX,
        _ => 0,
    }
}

/// x86-16: ah after `ins` when it held `ah` before: `mov ah, 3Eh` and `mov ax,
/// 4200h` set it, anything else that writes ah (or ax) forgets it (the DOS
/// service an `int 21h` asks for).
pub fn ah_after(ah: Option<u8>, ins: &Instruction, info: &mut iced_x86::InstructionInfoFactory) -> Option<u8> {
    if ins.mnemonic() == Mnemonic::Mov && ins.op0_kind() == OpKind::Register && matches!(ins.op1_kind(), OpKind::Immediate8 | OpKind::Immediate16) {
        match ins.op0_register() {
            Register::AH => return Some(ins.immediate(1) as u8),
            Register::AX => return Some((ins.immediate(1) >> 8) as u8),
            _ => {}
        }
    }
    if matches!(ins.mnemonic(), Mnemonic::Call | Mnemonic::Int) { return None; }
    let writes = info.info(ins).used_registers().iter().any(|u| matches!(u.register(), Register::AH | Register::AX | Register::EAX | Register::RAX)
        && matches!(u.access(), iced_x86::OpAccess::Write | iced_x86::OpAccess::CondWrite | iced_x86::OpAccess::ReadWrite | iced_x86::OpAccess::ReadCondWrite));
    if writes { None } else { ah }
}

/// x86-16: the call a port access (`in`, `out`) is (see the lifter): the
/// target's tag (`out`: 0x10000 + port, or 0x30000 with the port in dx;
/// `in`: 0x20000 + port or 0x40000), the bytes moved, the port in dx.
pub fn port_call(ins: &Instruction) -> Option<(u64, u8, bool)> {
    if ins.code_size() != iced_x86::CodeSize::Code16 { return None; }
    let (out, port_op, val_op) = match ins.mnemonic() { Mnemonic::Out => (true, 0, 1), Mnemonic::In => (false, 1, 0), _ => return None };
    let w = ins.op_register(val_op).size() as u8;
    if w > 2 { return None; }
    let dx = ins.op_kind(port_op) == OpKind::Register;
    let tag = match (out, dx) { (true, false) => 0x10000 + ins.immediate(port_op), (true, true) => 0x30000, (false, false) => 0x20000 + ins.immediate(port_op), (false, true) => 0x40000 };
    Some((tag, w, dx))
}

/// A far call or jump (`call far seg:off`, `call far [mem]`, `retf`'s
/// counterparts): it pushes or pops cs too.
pub fn is_far(ins: &Instruction) -> bool {
    matches!(ins.code(), Code::Call_ptr1616 | Code::Call_m1616 | Code::Jmp_ptr1616 | Code::Jmp_m1616)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An MZ file: header, relocation table, load module.
    pub fn mz(module: &[u8], relocs: &[(u16, u16)], cs: u16, ip: u16, ss: u16) -> Vec<u8> {
        let hdr_paras = (0x1c + 4 * relocs.len()).div_ceil(16);
        let total = hdr_paras * 16 + module.len();
        let mut d = vec![0u8; hdr_paras * 16];
        d[0..2].copy_from_slice(b"MZ");
        let put = |d: &mut Vec<u8>, at: usize, v: u16| d[at..at + 2].copy_from_slice(&v.to_le_bytes());
        put(&mut d, 2, (total % 512) as u16);
        put(&mut d, 4, total.div_ceil(512) as u16);
        put(&mut d, 6, relocs.len() as u16);
        put(&mut d, 8, hdr_paras as u16);
        put(&mut d, 0x0e, ss);
        put(&mut d, 0x10, 0x800);
        put(&mut d, 0x14, ip);
        put(&mut d, 0x16, cs);
        put(&mut d, 0x18, 0x1c);
        for (i, (off, seg)) in relocs.iter().enumerate() { put(&mut d, 0x1c + 4 * i, *off); put(&mut d, 0x1e + 4 * i, *seg); }
        d.extend_from_slice(module);
        d
    }

    #[test]
    fn mz_segments_and_branches() {
        // segment 0: `call far 0002:0000`, `jmp $`; segment 2 (0x20): `ret`;
        // segment 3: data
        let mut module = vec![0x9a, 0x00, 0x00, 0x02, 0x00, 0xeb, 0xfe];
        module.resize(0x20, 0x90);
        module.extend_from_slice(&[0xcb]);
        module.resize(0x30, 0);
        module.extend_from_slice(b"data");
        let dir = std::env::temp_dir().join(format!("rea-mz-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("t.exe");
        std::fs::write(&path, mz(&module, &[(3, 0)], 0, 0, 3)).unwrap();
        let img = Image::load(path.to_str().unwrap()).unwrap();
        assert_eq!(img.bitness(), 16);
        assert_eq!(img.entry, 0x10000);
        let names: Vec<&str> = img.sections.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(names, ["CODE 1000", "CODE 1002", "DATA 1003 DGROUP"]);
        assert_eq!(img.dgroup(), Some(0x1003));
        let call = img.decode_x86(img.va_bytes(0x10000, 5).unwrap(), 0x10000);
        assert_eq!(call_target(&call), Some(0x10020));
        assert!(is_far(&call));
        let jmp = img.decode_x86(img.va_bytes(0x10005, 2).unwrap(), 0x10005);
        assert_eq!(jump_target(&jmp), Some(0x10005));
        std::fs::remove_dir_all(&dir).ok();
    }
}
