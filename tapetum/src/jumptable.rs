//! Switch (jump-table) recovery by a short backward slice from an indirect
//! `jmp`. Three compiler families are recognised:
//!
//! * MSVC x64: `lea B,[ImageBase]` … `mov r32,[B+i*4+RVA]; add r,B; jmp r`
//!   — the table (often inside `.text`) holds 32-bit RVAs;
//! * GCC/Clang PIC: `lea T,[rip+tbl]; movsxd r,[T+i*4]; add r,T; jmp r`
//!   — entries are signed offsets from the table;
//! * absolute: `jmp [tbl+i*4]` (x86) or `jmp [tbl+i*8]` (non-PIC x64).
//!
//! The case count comes from the dominating `cmp i,N` + `ja`/`jae` (or `jbe`
//! / `jb` to the switch) when the slice finds it. Without a bound, entries are
//! read while they land in executable memory (at most 1024): those tables are
//! flagged `bounded: false`. A bounded table with one target outside code is
//! rejected rather than truncated.

use crate::image::Image;
use iced_x86::{ConditionCode, FlowControl, Instruction, Mnemonic, OpKind, Register};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct JumpTable {
    pub switch_va: u64,
    pub table_va: u64,
    /// Target of each case, in case order (repeats allowed).
    pub entries: Vec<u64>,
    /// The count comes from a `cmp`/`jcc` bound, not from scanning.
    pub bounded: bool,
    /// Bytes per table entry.
    #[serde(default)]
    pub entry_size: u32,
    /// The byte table a sparse switch reads its case number from
    /// (`movzx r, byte [K + i]`): [start, end).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub index_table: Option<(u64, u64)>,
}

/// An unbounded table cannot run into the next table: cut it there.
pub(crate) fn trim_overlaps(switches: &mut [JumpTable]) {
    let mut starts: Vec<u64> = switches.iter().map(|s| s.table_va).collect();
    starts.sort_unstable();
    for s in switches.iter_mut().filter(|s| !s.bounded) {
        if let Some(&next) = starts.iter().find(|&&t| t > s.table_va) {
            let fit = ((next - s.table_va) / u64::from(s.entry_size.max(1))) as usize;
            s.entries.truncate(fit.max(2));
        }
    }
}

const MAX_UNBOUNDED: usize = 1024;
const MAX_BOUNDED: u64 = 4096;

/// Every switch found while analysing the image's functions.
pub fn find_jump_tables(img: &Image) -> Vec<JumpTable> {
    if !matches!(img.arch(), "x86" | "x64" | "16") {
        return Vec::new();
    }
    crate::analysis::Analysis::run(img).switches
}

#[derive(Clone, Copy)]
enum Entry {
    /// target = image_base + u32
    Rva,
    /// target = table + i32
    TableRelative,
    /// target = u32 / u64 read as an address
    Absolute(usize),
    /// 16-bit code: target = the code segment's base + u16
    Near16(u64),
}

/// Resolve the switch ending in `jmp`. `prior` are the instructions that
/// precede it in straight-line order (nearest last); `function` is every
/// instruction decoded so far in the function (to find `lea B,[ImageBase]`).
pub(crate) fn resolve<'a>(
    img: &Image,
    jmp: &Instruction,
    prior: &[Instruction],
    function: impl Iterator<Item = &'a Instruction>,
) -> Option<JumpTable> {
    // `upto`: the slice before the instruction that reads the table, where
    // the index still holds the value the bound talks about
    // 16-bit code: `jmp word [cs:bx + table]`, bx = 2 * case
    if img.bitness() == 16 {
        let (table, index, kind) = near16_form(img, jmp)?;
        let (bound, _) = case_bound(img, prior, index);
        return read_table(img, jmp.ip(), table, kind, bound.map(|n| n.div_ceil(2)));
    }
    let (table, index, kind, upto) = if jmp.op0_kind() == OpKind::Memory {
        let (t, i, k) = absolute_form(img, jmp)?;
        (t, i, k, prior.len())
    } else {
        computed_form(img, jmp.op0_register(), prior, function)?
    };
    let (bound, index_table) = case_bound(img, &prior[..upto], index);
    read_table(img, jmp.ip(), table, kind, bound).map(|t| JumpTable { index_table, ..t })
}

/// `jmp [tbl + i*S]`: absolute entries of S bytes.
fn absolute_form(img: &Image, jmp: &Instruction) -> Option<(u64, Register, Entry)> {
    let scale = jmp.memory_index_scale() as usize;
    if jmp.memory_base() != Register::None || jmp.memory_index() == Register::None || !matches!(scale, 4 | 8) {
        return None; // `jmp [rip+X]` is an import thunk, `jmp [reg]` a vtable call
    }
    if scale * 8 != img.bitness() as usize {
        return None;
    }
    Some((jmp.memory_displacement64(), jmp.memory_index(), Entry::Absolute(scale)))
}

/// 16-bit `jmp word [seg:r + table]`: near offsets in the jump's code
/// segment, the table in that segment (`cs:`) or in DGROUP.
fn near16_form(img: &Image, jmp: &Instruction) -> Option<(u64, Register, Entry)> {
    if jmp.op0_kind() != OpKind::Memory || jmp.memory_size().size() != 2 || jmp.memory_index() != Register::None
        || !matches!(jmp.memory_base(), Register::BX | Register::SI | Register::DI) {
        return None;
    }
    let cs = img.cs_base(jmp.ip());
    let seg = match jmp.memory_segment() { Register::CS => cs, Register::DS => img.dgroup()? * 16, _ => return None };
    Some((seg + (jmp.memory_displacement64() & 0xffff), jmp.memory_base(), Entry::Near16(cs)))
}

/// `jmp r` where `r = load(B + i*4 + D) + B`.
fn computed_form<'a>(
    img: &Image,
    target: Register,
    prior: &[Instruction],
    function: impl Iterator<Item = &'a Instruction>,
) -> Option<(u64, Register, Entry, usize)> {
    let target = target.full_register();
    // the `add r, B` that forms the target
    let (at, add) = prior.iter().enumerate().rev().take(8).find(|(_, i)| writes(i, target))?;
    if add.mnemonic() != Mnemonic::Add || add.op1_kind() != OpKind::Register {
        return None;
    }
    let added = add.op1_register().full_register();
    // the load of r before it
    let (load_at, load) = prior[..at].iter().enumerate().rev().take(8).find(|(_, i)| writes(i, target))?;
    let loads = matches!(load.mnemonic(), Mnemonic::Mov | Mnemonic::Movsxd) && load.op1_kind() == OpKind::Memory;
    if !loads || load.memory_index_scale() != 4 {
        return None;
    }
    let base = load.memory_base().full_register();
    let index = load.memory_index();
    // what a register holds: the nearest `lea reg,[rip+X]` before `upto`,
    // else one anywhere in the function
    let function: Vec<&Instruction> = function.collect();
    let value_of = |reg: Register, upto: usize| {
        let defines = |i: &&Instruction| i.mnemonic() == Mnemonic::Lea && i.op0_register().full_register() == reg && i.is_ip_rel_memory_operand();
        prior[..upto].iter().rev().find(defines).or_else(|| function.iter().copied().find(defines)).map(|i| i.ip_rel_memory_address())
    };
    let b = value_of(base, load_at)?;
    let disp = load.memory_displacement64();
    // MSVC may reload __ImageBase into another register for the add
    let image_base_added = added == base || value_of(added, at) == Some(img.image_base);
    if b == img.image_base && image_base_added && load.mnemonic() == Mnemonic::Mov {
        Some((img.image_base.wrapping_add(disp), index, Entry::Rva, load_at))
    } else if disp == 0 && added == base && load.mnemonic() == Mnemonic::Movsxd {
        Some((b, index, Entry::TableRelative, load_at))
    } else {
        None
    }
}

/// `i` defines the family of `reg` (`test rax, rax`, `cmp`, `nop rax` and
/// `push` only read it).
pub(crate) fn writes(i: &Instruction, reg: Register) -> bool {
    i.op_count() > 0 && i.op0_kind() == OpKind::Register && i.op0_register().full_register() == reg
        && !matches!(i.mnemonic(), Mnemonic::Test | Mnemonic::Cmp | Mnemonic::Push | Mnemonic::Call | Mnemonic::Jmp | Mnemonic::Nop
            | Mnemonic::Bt | Mnemonic::Bts | Mnemonic::Btr | Mnemonic::Btc)
}

/// Unsigned value interval of a register.
#[derive(Clone, Copy, Debug, PartialEq)]
struct Range {
    lo: u64,
    hi: u64,
}

fn imm(i: &Instruction, op: u32) -> Option<u64> {
    matches!(
        i.op_kind(op),
        OpKind::Immediate8 | OpKind::Immediate8to16 | OpKind::Immediate8to32 | OpKind::Immediate8to64 | OpKind::Immediate16
            | OpKind::Immediate32 | OpKind::Immediate32to64 | OpKind::Immediate64
    )
    .then(|| i.immediate(op))
}

/// Number of cases: forward value-range propagation over the straight-line
/// slice. A `cmp x, N` (constant, or register holding a known constant)
/// followed by `ja`/`jae` bounds `x` on the fall-through path; `mov`, `lea
/// [r+c]`, `add`/`sub c`, `and m`, `shr k` and register copies carry the range
/// to the table index. Any other write forgets the register.
/// Also the byte index table read on the way, if any.
fn case_bound(img: &Image, prior: &[Instruction], index: Register) -> (Option<u64>, Option<(u64, u64)>) {
    use std::collections::HashMap;
    let mut index_table = None;
    let mut regs: HashMap<Register, Range> = HashMap::new();
    // `[base+disp]` slots compared then reloaded (GCC re-reads the field)
    let mut slots: HashMap<(Register, u64), Range> = HashMap::new();
    let slot = |i: &Instruction| {
        (i.memory_index() == Register::None && i.memory_base() != Register::None && !i.is_ip_rel_memory_operand())
            .then(|| (i.memory_base().full_register(), i.memory_displacement64()))
    };
    enum Cmp { Reg(Register), Mem((Register, u64)) }
    let mut last_cmp: Option<(Cmp, Option<u64>)> = None;
    // (x86-16: the slice may go through a branch taken to the switch,
    // `cmp ax, 57h; jbe L`: the instruction after a branch in the slice)
    let next_ip = |k: usize| prior.get(k + 1).map(|n| n.ip());
    let width = |r: Register| if r.info().size() == 4 { 0xffff_ffffu64 } else { u64::MAX };
    for (k, i) in prior.iter().enumerate() {
        // 16-bit code: `shl ax, 1; xchg bx, ax` moves the case into bx
        if img.bitness() == 16 && i.mnemonic() == Mnemonic::Xchg && i.op0_kind() == OpKind::Register && i.op1_kind() == OpKind::Register {
            let (a, b) = (i.op0_register().full_register(), i.op1_register().full_register());
            let (ra, rb) = (regs.remove(&a), regs.remove(&b));
            if let Some(v) = ra { regs.insert(b, v); }
            if let Some(v) = rb { regs.insert(a, v); }
            slots.retain(|(r, _), _| *r != a && *r != b);
            continue;
        }
        let dst = (i.op_count() > 0 && i.op0_kind() == OpKind::Register).then(|| i.op0_register());
        let src_reg = |op: u32| (i.op_kind(op) == OpKind::Register).then(|| i.op_register(op).full_register());
        let known = |r: Option<Register>, regs: &HashMap<Register, Range>| r.and_then(|r| regs.get(&r).copied());
        let value = match (i.mnemonic(), dst) {
            (Mnemonic::Cmp, _) => {
                let rhs = imm(i, 1).or_else(|| known(src_reg(1), &regs).filter(|r| r.lo == r.hi).map(|r| r.lo));
                last_cmp = match dst {
                    Some(d) => Some((Cmp::Reg(d.full_register()), rhs)),
                    None if i.op0_kind() == OpKind::Memory => slot(i).map(|k| (Cmp::Mem(k), rhs)),
                    None => None,
                };
                continue;
            }
            // second-level index: `movzx r, byte [K + i + D]` with K constant and
            // i bounded reads the byte table itself (sparse MSVC switches)
            (Mnemonic::Movzx, Some(_))
                if i.op1_kind() == OpKind::Memory && i.memory_size().size() == 1
                    && (i.memory_index() != Register::None || img.bitness() == 32 && i.memory_base() != Register::None) =>
            {
                // 32-bit code reads an absolute table: `[i + K]` (i a base
                // register without SIB) or `[i*1 + K]`
                let (k, ix) = if i.memory_index() == Register::None { (Some(Range { lo: 0, hi: 0 }), i.memory_base()) }
                    else if i.memory_base() == Register::None { (Some(Range { lo: 0, hi: 0 }), i.memory_index()) }
                    else { (known(Some(i.memory_base().full_register()), &regs).filter(|r| r.lo == r.hi), i.memory_index()) };
                let idx = known(Some(ix.full_register()), &regs);
                match (k, idx) {
                    (Some(k), Some(idx)) if idx.hi - idx.lo < 4096 && i.memory_index_scale() == 1 => {
                        let at = k.lo.wrapping_add(i.memory_displacement64()).wrapping_add(idx.lo);
                        let n = (idx.hi - idx.lo + 1) as usize;
                        if img.va_bytes(at, n).is_some() { index_table = Some((at, at + n as u64)); }
                        img.va_bytes(at, n).map(|b| Range {
                            lo: *b.iter().min().unwrap() as u64,
                            hi: *b.iter().max().unwrap() as u64,
                        })
                    }
                    _ => None,
                }
            }
            (Mnemonic::Mov | Mnemonic::Movzx, Some(_)) if i.op1_kind() == OpKind::Memory => slot(i).and_then(|k| slots.get(&k).copied()),
            (Mnemonic::Lea, Some(_)) if i.is_ip_rel_memory_operand() => {
                let a = i.ip_rel_memory_address();
                Some(Range { lo: a, hi: a })
            }
            (Mnemonic::Mov, Some(d)) => imm(i, 1).map(|v| Range { lo: v & width(d), hi: v & width(d) }).or_else(|| known(src_reg(1), &regs)),
            (Mnemonic::Movzx | Mnemonic::Movsxd, Some(_)) => known(src_reg(1), &regs),
            (Mnemonic::Lea, Some(_)) if i.memory_index() == Register::None && !i.is_ip_rel_memory_operand() => {
                let base = known(Some(i.memory_base().full_register()), &regs);
                let c = i.memory_displacement64();
                base.and_then(|b| Some(Range { lo: b.lo.checked_add(c)?, hi: b.hi.checked_add(c)? }))
            }
            (Mnemonic::Add, Some(d)) if img.bitness() == 16 && src_reg(1) == Some(d.full_register()) => regs.get(&d.full_register()).and_then(|b| Some(Range { lo: b.lo.checked_mul(2)?, hi: b.hi.checked_mul(2)? })),
            (Mnemonic::Add, Some(d)) => imm(i, 1).and_then(|c| {
                let b = regs.get(&d.full_register())?;
                Some(Range { lo: b.lo.checked_add(c)?, hi: b.hi.checked_add(c)? })
            }),
            (Mnemonic::Sub, Some(d)) => imm(i, 1).and_then(|c| {
                let b = regs.get(&d.full_register())?;
                Some(Range { lo: b.lo.checked_sub(c)?, hi: b.hi.checked_sub(c)? })
            }),
            (Mnemonic::And, Some(d)) => imm(i, 1).map(|m| {
                let m = m & width(d);
                match regs.get(&d.full_register()) {
                    // clearing bits never increases a value: monotonic on the interval
                    Some(b) => Range { lo: b.lo & m, hi: (b.hi & m).min(b.hi) },
                    None => Range { lo: 0, hi: m },
                }
            }),
            // 16-bit tables: `shl bx, 1` / `add bx, bx` scale the case
            (Mnemonic::Shl, Some(d)) if img.bitness() == 16 && imm(i, 1) == Some(1) => regs.get(&d.full_register()).and_then(|b| Some(Range { lo: b.lo.checked_mul(2)?, hi: b.hi.checked_mul(2)? })),
            (Mnemonic::Shr, Some(d)) => imm(i, 1).and_then(|k| {
                let b = regs.get(&d.full_register())?;
                Some(Range { lo: b.lo >> k.min(63), hi: b.hi >> k.min(63) })
            }),
            _ if i.flow_control() == FlowControl::ConditionalBranch => {
                // the switch is on the fall-through side of `ja`/`jae`
                if let Some((what, Some(n))) = last_cmp.take() {
                    let taken = img.bitness() == 16 && next_ip(k) == Some(i.near_branch_target());
                    let hi = match (i.condition_code(), taken) {
                        (ConditionCode::a, false) | (ConditionCode::be, true) => Some(n),
                        (ConditionCode::ae, false) | (ConditionCode::b, true) => n.checked_sub(1),
                        _ => None,
                    };
                    if let Some(hi) = hi {
                        // the compare holds whatever path reached it: a fresh range
                        let narrow = |_: Option<Range>| Range { lo: 0, hi };
                        match what {
                            Cmp::Reg(r) => { let v = narrow(regs.get(&r).copied()); regs.insert(r, v); }
                            Cmp::Mem(k) => { let v = narrow(slots.get(&k).copied()); slots.insert(k, v); }
                        }
                    }
                }
                continue;
            }
            (_, Some(_)) => None,
            _ => continue,
        };
        if let Some(d) = dst {
            // a slot is only meaningful while its base register is unchanged
            slots.retain(|(b, _), _| *b != d.full_register());
            match value {
                Some(v) => regs.insert(d.full_register(), v),
                None => regs.remove(&d.full_register()),
            };
        }
    }
    let count = regs.get(&index.full_register()).and_then(|r| {
        let count = r.hi.checked_add(1)?;
        (r.hi != u64::MAX && (1..=MAX_BOUNDED).contains(&count)).then_some(count)
    });
    (count, index_table)
}

fn read_table(img: &Image, jump: u64, table: u64, kind: Entry, bound: Option<u64>) -> Option<JumpTable> {
    let size = match kind {
        Entry::Absolute(s) => s,
        Entry::Near16(_) => 2,
        _ => 4,
    };
    let limit = bound.map_or(MAX_UNBOUNDED, |n| n as usize);
    let mut entries = Vec::with_capacity(limit.min(256));
    for i in 0..limit {
        let at = table.checked_add((i * size) as u64)?;
        let Some(raw) = img.va_bytes(at, size) else {
            if bound.is_some() { return None; }
            break;
        };
        let target = match kind {
            Entry::Rva => img.image_base.checked_add(u32::from_le_bytes(raw.try_into().ok()?) as u64),
            Entry::TableRelative => Some(table.wrapping_add(i32::from_le_bytes(raw.try_into().ok()?) as i64 as u64)),
            Entry::Absolute(4) => Some(u32::from_le_bytes(raw.try_into().ok()?) as u64),
            Entry::Near16(cs) => Some(cs + u16::from_le_bytes(raw.try_into().ok()?) as u64),
            Entry::Absolute(_) => Some(u64::from_le_bytes(raw.try_into().ok()?)),
        };
        match target.filter(|t| img.section_of(*t).is_some_and(|s| s.executable)) {
            Some(t) => entries.push(t),
            None if bound.is_some() => return None,
            None => break,
        }
    }
    (entries.len() >= 2).then(|| JumpTable {
        switch_va: jump,
        table_va: table,
        entries,
        bounded: bound.is_some(),
        entry_size: size as u32,
        index_table: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis::Analysis;
    use crate::image::{Image, Section};

    fn image(code: &[u8], at: usize, base: u64, extra: &[(usize, &[u8])]) -> Image {
        let mut mapped = vec![0u8; 0x4000];
        mapped[at..at + code.len()].copy_from_slice(code);
        for (off, bytes) in extra {
            mapped[*off..*off + bytes.len()].copy_from_slice(bytes);
        }
        Image {
            path: "t".into(),
            image_base: base,
            entry: base + at as u64,
            sections: vec![
                Section { name: ".text".into(), va_start: base + 0x1000, va_end: base + 0x3000, executable: true, file_offset: 0x400 },
                Section { name: ".rdata".into(), va_start: base + 0x3000, va_end: base + 0x4000, executable: false, file_offset: 0x2400 },
            ],
            exports: vec![],
            imports: vec![],
            data: mapped.clone(),
            mapped,
            architecture: Some("x64".into()),
            is_pe: true,
            symbols: Vec::new(),
        }
    }

    #[test]
    fn msvc_rva_table_inside_text_with_cmp_bound() {
        // 0x1000: lea r8,[rip-0x1007] (ImageBase) ; cmp ecx,2 ; ja 0x1040
        //         mov eax,[r8+rcx*4+0x1100] ; add rax,r8 ; jmp rax
        let base = 0x1_4000_0000u64;
        let mut code = vec![0x4c, 0x8d, 0x05];
        code.extend_from_slice(&(-0x1007i32).to_le_bytes()); // r8 = base
        code.extend_from_slice(&[0x83, 0xf9, 0x02, 0x77, 0x00]); // cmp ecx,2 ; ja +x (patched)
        let ja = code.len() - 1;
        code.extend_from_slice(&[0x41, 0x8b, 0x84, 0x88]);
        code.extend_from_slice(&0x1100u32.to_le_bytes()); // mov eax,[r8+rcx*4+0x1100]
        code.extend_from_slice(&[0x49, 0x03, 0xc0, 0xff, 0xe0]); // add rax,r8 ; jmp rax
        code[ja] = (0x40 - (ja + 1)) as u8;
        let mut table = Vec::new();
        for t in [0x1050u32, 0x1060, 0x1050] {
            table.extend_from_slice(&t.to_le_bytes());
        }
        let rets: &[u8] = &[0xc3];
        let img = image(&code, 0x1000, base, &[(0x1100, &table), (0x1040, rets), (0x1050, rets), (0x1060, rets)]);
        let an = Analysis::run(&img);
        assert_eq!(an.switches.len(), 1, "{:?}", an.switches);
        let sw = &an.switches[0];
        assert!(sw.bounded);
        assert_eq!(sw.table_va, base + 0x1100);
        assert_eq!(sw.entries, vec![base + 0x1050, base + 0x1060, base + 0x1050]);
        let f = &an.functions[0];
        assert!(!f.incomplete, "the switch targets complete the function");
        assert!(f.contains(base + 0x1060));
    }

    #[test]
    fn msvc_two_level_sparse_switch() {
        // lea r8,[ImageBase] ; cmp ecx,4 ; ja ; movzx eax,byte [r8+rcx+0x1200]
        // mov ecx,[r8+rax*4+0x1100] ; add rcx,r8 ; jmp rcx
        let base = 0x1_4000_0000u64;
        let mut code = vec![0x4c, 0x8d, 0x05];
        code.extend_from_slice(&(-0x1007i32).to_le_bytes());
        code.extend_from_slice(&[0x83, 0xf9, 0x04, 0x77, 0x00]);
        let ja = code.len() - 1;
        code[ja] = (0x40 - (ja + 1)) as u8;
        code.extend_from_slice(&[0x41, 0x0f, 0xb6, 0x84, 0x08]);
        code.extend_from_slice(&0x1200u32.to_le_bytes());
        code.extend_from_slice(&[0x41, 0x8b, 0x8c, 0x80]);
        code.extend_from_slice(&0x1100u32.to_le_bytes());
        code.extend_from_slice(&[0x49, 0x03, 0xc8, 0xff, 0xe1]);
        let mut table = Vec::new();
        for t in [0x1050u32, 0x1060] {
            table.extend_from_slice(&t.to_le_bytes());
        }
        let index: &[u8] = &[0, 1, 0, 1, 1];
        let rets: &[u8] = &[0xc3];
        let img = image(&code, 0x1000, base, &[(0x1100, &table), (0x1200, index), (0x1040, rets), (0x1050, rets), (0x1060, rets)]);
        let sw = find_jump_tables(&img);
        assert_eq!(sw.len(), 1, "{sw:?}");
        assert!(sw[0].bounded, "bound read through the byte table");
        assert_eq!(sw[0].entries, vec![base + 0x1050, base + 0x1060]);
    }

    #[test]
    fn gcc_table_relative_entries() {
        // 0x1000: cmp edi,1 ; ja +x ; lea rdx,[rip+T] ; movsxd rax,[rdx+rdi*4] ; add rax,rdx ; jmp rax
        let base = 0u64;
        let mut code = vec![0x83, 0xff, 0x01, 0x77, 0x00];
        let ja = code.len() - 1;
        let lea_end = 0x1000 + code.len() + 7;
        code.extend_from_slice(&[0x48, 0x8d, 0x15]);
        code.extend_from_slice(&((0x3000 - lea_end) as i32).to_le_bytes());
        code.extend_from_slice(&[0x48, 0x63, 0x04, 0xba, 0x48, 0x01, 0xd0, 0xff, 0xe0]);
        code[ja] = (0x40 - (ja + 1)) as u8;
        let mut table = Vec::new();
        for t in [0x1050i32 - 0x3000, 0x1060 - 0x3000] {
            table.extend_from_slice(&t.to_le_bytes());
        }
        let rets: &[u8] = &[0xc3];
        let img = image(&code, 0x1000, base, &[(0x3000, &table), (0x1040, rets), (0x1050, rets), (0x1060, rets)]);
        let sw = find_jump_tables(&img);
        assert_eq!(sw.len(), 1);
        assert_eq!(sw[0].entries, vec![0x1050, 0x1060]);
        assert!(sw[0].bounded);
    }

    #[test]
    fn import_thunk_is_not_a_switch() {
        // jmp [rip+0x2000]
        let img = image(&[0xff, 0x25, 0x00, 0x20, 0x00, 0x00], 0x1000, 0x1_4000_0000, &[]);
        assert!(find_jump_tables(&img).is_empty());
    }
}
