//! AArch64 analysis: function graphs, cross-references, the call graph, and
//! the cases real binaries showed.
mod common;

use common::Temp;
use tapetum::aarch64;
use tapetum::analysis::{Analysis, RefKind};
use tapetum::image::{Image, Section};

const BASE: u64 = 0x1_0000;
const DATA: u64 = BASE + 0x1000;
const RET: u32 = 0xd65f_03c0;
const BRK: u32 = 0xd420_0000;

/// An image of `code` at `BASE` (executable) and `data` at `DATA`, the entry at `BASE`.
fn image(code: &[u32], data: &[u8]) -> Image {
    let mut mapped: Vec<u8> = code.iter().flat_map(|w| w.to_le_bytes()).collect();
    mapped.resize(0x1000 + data.len().max(8), 0);
    mapped[0x1000..0x1000 + data.len()].copy_from_slice(data);
    Image {
        architecture: Some("arm64".into()), path: "fixture.bin".into(), image_base: BASE, entry: BASE,
        sections: vec![
            Section { name: ".text".into(), va_start: BASE, va_end: BASE + (code.len() * 4) as u64, executable: true, file_offset: 0 },
            Section { name: ".data".into(), va_start: DATA, va_end: DATA + data.len().max(8) as u64, executable: false, file_offset: 0x1000 },
        ],
        exports: vec![], imports: vec![], data: mapped.clone(), mapped, is_pe: false, symbols: Vec::new(),
    }
}
fn at(i: usize) -> u64 { BASE + 4 * i as u64 }
fn off(from: u64, to: u64) -> u32 { ((to as i64 - from as i64) / 4) as u32 }
/// `bl`/`b` from instruction `i` to instruction `j`
fn bl(i: usize, j: usize) -> u32 { 0x9400_0000 | off(at(i), at(j)) & 0x03ff_ffff }
fn b(i: usize, j: usize) -> u32 { 0x1400_0000 | off(at(i), at(j)) & 0x03ff_ffff }
/// `cbz x0, j`: the 19-bit word offset sits in bits 5..23
fn cbz(i: usize, j: usize) -> u32 { 0xb400_0000 | (off(at(i), at(j)) & 0x7ffff) << 5 }
fn adrp(i: usize, rd: u32, target: u64) -> u32 {
    let imm = ((target & !0xfff) as i64 - (at(i) & !0xfff) as i64) >> 12;
    0x9000_0000 | (imm as u32 & 3) << 29 | (imm as u32 >> 2 & 0x7ffff) << 5 | rd
}
fn add(rd: u32, rn: u32, imm: u32) -> u32 { 0x9100_0000 | imm << 10 | rn << 5 | rd }
fn ldr(rt: u32, rn: u32, imm: u32) -> u32 { 0xf940_0000 | imm / 8 << 10 | rn << 5 | rt }
fn blr(rn: u32) -> u32 { 0xd63f_0000 | rn << 5 }
fn br(rn: u32) -> u32 { 0xd61f_0000 | rn << 5 }
/// `movz x0, #imm`
fn movi(imm: u32) -> u32 { 0xd280_0000 | imm << 5 }
fn one(an: &Analysis) -> &tapetum::analysis::Func {
    assert_eq!(an.functions.len(), 1, "{:?}", an.functions.iter().map(|f| f.va).collect::<Vec<_>>());
    &an.functions[0]
}
fn func<'a>(an: &'a Analysis, i: usize) -> &'a tapetum::analysis::Func {
    an.functions.iter().find(|f| f.va == at(i)).unwrap_or_else(|| panic!("no function at {:#x}: {:?}", at(i), an.functions.iter().map(|f| f.va).collect::<Vec<_>>()))
}

/// A function with an early return runs to its last instruction (the former
/// analysis stopped every function at its first `ret`), and is complete.
#[test]
fn an_early_return_does_not_end_the_function() {
    // if (x0 == 0) x0 = 2; else x0 = 1; return x0;
    let an = aarch64::analyze(&image(&[cbz(0, 3), movi(1), RET, movi(2), RET, 0, 0, 0], &[]));
    let f = one(&an);
    assert_eq!((f.va, f.end), (at(0), at(5)));
    assert_eq!(f.code_size(), 20);
    assert_eq!(f.blocks.len(), 3, "the cbz, each side, and the fall-through past the ret");
    assert!(!f.incomplete && !f.noreturn);
}

/// Calls and tail calls are references to their target, in their caller.
#[test]
fn calls_and_tail_calls_reference_their_target() {
    let an = aarch64::analyze(&image(&[bl(0, 4), b(1, 6), 0, 0, RET, 0, RET, 0], &[]));
    assert_eq!(an.functions.iter().map(|f| f.va).collect::<Vec<_>>(), [at(0), at(4), at(6)]);
    assert_eq!(an.callers(at(4)), [at(0)]);
    assert_eq!(an.code_refs[&at(6)], [(at(1), RefKind::Jump)]);
    // (the entry function is called by no one)
    assert!(an.functions[0].from_entry && !an.functions[0].from_call && !an.functions[0].from_metadata);
    assert!(func(&an, 4).from_call);
    // (a tail call ends a block: the function is whole)
    assert_eq!((func(&an, 0).end, func(&an, 0).incomplete), (at(2), false));
}

/// A conditional branch into another function is a conditional tail call,
/// to a function that does not return: an edge, not a broken path. (The
/// callee is a function of its own: something calls it. Were nothing known
/// of it, `cbz fail; ret` would read as one function.)
#[test]
fn a_conditional_tail_call_is_an_edge() {
    let an = aarch64::analyze(&image(&[cbz(0, 3), RET, bl(2, 3), BRK, 0], &[]));
    let (f, g) = (func(&an, 0), func(&an, 3));
    assert!(!f.incomplete, "the branch leaves the function for another one");
    assert_eq!(an.code_refs[&at(3)], [(at(0), RefKind::Jump)]);
    assert!(g.noreturn && !f.noreturn);
}

/// A string reached through `adrp` + `add` is referenced where the address
/// is completed, and kept by the string filter.
#[test]
fn a_string_is_referenced_where_its_address_is_formed() {
    let an = aarch64::analyze(&image(&[adrp(0, 1, DATA), add(1, 1, 0), RET, 0], b"usage: a.out\0\0\0\0"));
    assert_eq!(an.data_refs[&DATA], [at(1)], "not at the `adrp`: a page is not yet an address");
    let s = an.strings.iter().find(|s| s.va == DATA).expect("the referenced string is kept");
    assert_eq!(s.text, "usage: a.out");
    assert_eq!(aarch64::text(&image(&[adrp(0, 1, DATA), add(1, 1, 0), RET], b""), at(0)).unwrap(), format!("adrp x1, {DATA:#x}"));
}

/// A call through a pointer read from the image resolves to its target.
#[test]
fn a_call_through_a_stored_pointer_is_resolved() {
    let an = aarch64::analyze(&image(&[adrp(0, 16, DATA), ldr(16, 16, 0), blr(16), RET, 0, RET, 0], &(at(5) as u64).to_le_bytes()));
    assert_eq!(an.code_refs[&at(5)], [(at(2), RefKind::Call)]);
    // (the call comes back: the function goes on and returns)
    assert!(!func(&an, 0).noreturn && func(&an, 0).end == at(4));
}

/// A function none of whose paths returns — a branch inside it is not a
/// return — makes the calls to it end their callers' paths; the code after
/// such a call is the unwinder's, and part of the caller. (`caller` is an
/// export: nothing calls it.)
#[test]
fn a_callee_that_never_returns_ends_its_callers() {
    let code = [bl(0, 4), RET, 0, 0, cbz(4, 6), movi(1), BRK, 0, bl(8, 4), movi(7), BRK, 0];
    let mut img = image(&code, &[]);
    img.exports.push((at(8), "caller".into()));
    let an = aarch64::analyze(&img);
    let (caller, callee, second) = (func(&an, 8), func(&an, 4), func(&an, 0));
    assert!(callee.noreturn, "every path ends in a trap");
    assert!(caller.noreturn && caller.end == at(11) && caller.blocks.len() == 2, "{:?}", caller.blocks);
    assert!(second.noreturn, "a call that does not come back is the end of its caller");
    // (a function that returns is not one that never does)
    let plain = aarch64::analyze(&image(&[cbz(0, 2), movi(1), RET, 0], &[]));
    assert!(!one(&plain).noreturn);
}

/// An import stub is a thunk: the slot it reads is recorded.
#[test]
fn an_import_stub_is_a_thunk() {
    let code = [bl(0, 2), RET, adrp(2, 16, DATA), ldr(16, 16, 8), br(16), 0];
    let img = image(&code, &[0u8; 16]);
    assert_eq!(aarch64::stubs(&img, DATA - 0x1000, DATA), [(at(2), 12, DATA + 8)]);
    let an = aarch64::analyze(&img);
    assert_eq!(func(&an, 2).thunk, Some(DATA + 8));
    assert_eq!(func(&an, 2).code_size(), 12);
}

/// A stub a record names as a function (a Mach-O whose `__stubs` begins under
/// a symbol) does not take the stubs after it for the cases of its `br`: a
/// stub is a thing of its own, whole as it is.
#[test]
fn a_stub_does_not_take_the_stubs_after_it() {
    let code = [adrp(0, 16, DATA), ldr(16, 16, 0), br(16), adrp(3, 16, DATA), ldr(16, 16, 8), br(16), adrp(6, 16, DATA), ldr(16, 16, 16), br(16)];
    let mut img = image(&code, &[0u8; 24]);
    img.exports.push((at(0), "thunk".into()));
    let an = aarch64::analyze(&img);
    assert_eq!(an.functions.iter().map(|f| (f.va, f.code_size())).collect::<Vec<_>>(), [(at(0), 12)]);
    assert_eq!(func(&an, 0).thunk, Some(DATA));
    assert!(!func(&an, 0).incomplete);
}

/// Padding and words that are not instructions are not code, and do not
/// widen the function before them. (Code that no record, call, branch or
/// pointer reaches is not searched for: the second function is an export.)
#[test]
fn undecodable_words_are_not_adopted() {
    let mut img = image(&[RET, u32::MAX, u32::MAX, u32::MAX, bl(4, 6), RET, RET, u32::MAX], &[]);
    img.exports.push((at(4), "exported".into()));
    let an = aarch64::analyze(&img);
    assert_eq!(an.functions.iter().map(|f| f.va).collect::<Vec<_>>(), [at(0), at(4), at(6)]);
    assert_eq!((func(&an, 0).end, func(&an, 0).incomplete), (at(1), false));
}

/// The dispatcher gives each architecture its analysis, and refuses the rest.
#[test]
fn analysis_of_dispatches_on_the_architecture() {
    assert!(Analysis::of(&raw(&[0xc3], 0, "arm64")).is_ok());
    assert_eq!(Analysis::of(&raw(&[0xc3], 0, "x86")).unwrap().functions.len(), Analysis::run(&raw(&[0xc3], 0, "x86")).functions.len());
    assert!(Analysis::of(&raw(&[0xc3], 0, "mips")).unwrap_err().contains("mips"));
    // (the x86 entry points are unchanged in their contract)
    assert!(Analysis::try_run(&raw(&[0xc3], 0, "arm64")).is_err());
}

/// A recorded function of a PE: the record bounds it, and the call in the
/// other one is a reference to it.
#[test]
fn recorded_functions_of_an_arm64_pe() {
    let t = Temp::new();
    let img = Image::load(&t.file("arm.exe", &common::pe(0xaa64))).unwrap();
    let an = Analysis::of(&img).unwrap();
    let vas = an.functions.iter().map(|f| (f.va, f.end, f.from_metadata, f.code_size())).collect::<Vec<_>>();
    assert_eq!(vas, [(0x140001000, 0x140001014, true, 20), (0x140001020, 0x140001028, true, 8), (0x140001040, 0x140001048, true, 8)]);
    assert_eq!(an.callers(0x140001000), [0x140001020]);
    assert_eq!(an.functions[0].blocks.len(), 4, "the cbz, each side, and the fall-through past the ret");
}

/// A function the file records where no instruction decodes (here: zero
/// words) is reported empty and incomplete. The analysis does not fail, and
/// nothing is cut after a call to it (it panicked once).
#[test]
fn a_recorded_function_where_nothing_decodes_is_reported_empty() {
    let t = Temp::new();
    let mut bytes = common::pe(0xaa64);
    // a fourth record, a two-word function at 0x1060, where the file holds zeros
    common::u32le(&mut bytes, 0x418, 0x1060);
    common::u32le(&mut bytes, 0x41c, 1 | 2 << 2);
    common::u32le(&mut bytes, 0x98 + 112 + 28, 32);
    let path = t.file("empty.exe", &bytes);
    let img = Image::load(&path).unwrap();
    let an = Analysis::of(&img).unwrap();
    assert_eq!(an.functions.len(), 4);
    let empty = an.functions.iter().find(|f| f.va == 0x140001060).unwrap();
    assert!((empty.end, empty.code_size(), empty.incomplete, empty.noreturn, empty.from_metadata) == (0x140001060, 0, true, false, true));
    assert!(empty.blocks.is_empty());
    // the others are as before, and the session lists it with the rest
    assert_eq!(an.callers(0x140001000), [0x140001020]);
    let s = tapetum::session::Session::open(&path, &tapetum::session::OpenOptions::default()).unwrap();
    let page = s.functions(&tapetum::session::List::default());
    assert_eq!(page.rows.iter().map(|f| (f.address, f.size, f.incomplete)).collect::<Vec<_>>(),
        [(0x140001000, 20, false), (0x140001020, 8, false), (0x140001040, 8, false), (0x140001060, 0, true)]);
}

// — switches —

/// `adr rd, at(j)`
fn adr(i: usize, rd: u32, target: u64) -> u32 {
    let imm = (target as i64 - at(i) as i64) as u32;
    0x1000_0000 | (imm & 3) << 29 | (imm >> 2 & 0x7ffff) << 5 | rd
}
/// `b.cond` from `i` to `j` (`hi` is 8)
fn bcond(i: usize, j: usize, cond: u32) -> u32 { 0x5400_0000 | (off(at(i), at(j)) & 0x7ffff) << 5 | cond }
/// `cmp wn, #imm`
fn cmp(rn: u32, imm: u32) -> u32 { 0x7100_001f | imm << 10 | rn << 5 }
/// `ldrb wt, [xn, xm]`
fn ldrb_reg(rt: u32, rn: u32, rm: u32) -> u32 { 0x3860_4800 | rm << 16 | rn << 5 | rt }
/// `ldrsw xt, [xn, wm, uxtw #2]`
fn ldrsw_reg(rt: u32, rn: u32, rm: u32) -> u32 { 0xb8a0_5800 | rm << 16 | rn << 5 | rt }
/// `add rd, rn, rm, lsl #shift` (64-bit)
fn add_lsl(rd: u32, rn: u32, rm: u32, shift: u32) -> u32 { 0x8b00_0000 | rm << 16 | shift << 10 | rn << 5 | rd }

/// The switch clang writes: `cmp w0, #2; b.hi default; adrp x9, table; add x9, x9, #lo12;
/// adr x10, base; ldrb w11, [x9, x0]; add x10, x10, x11, lsl #2; br x10`, a byte per case.
#[test]
fn a_clang_switch_table_is_read() {
    // i8 is the base the cases are counted from; the cases sit 16 bytes apart (i8, i12, i16)
    let code = [cmp(0, 2), bcond(1, 20, 8), adrp(2, 9, DATA), add(9, 9, 0), adr(4, 10, at(8)),
        ldrb_reg(11, 9, 0), add_lsl(10, 10, 11, 2), br(10),
        movi(10), RET, 0, 0, movi(20), RET, 0, 0, movi(30), RET, 0, 0, movi(40), RET, 0, 0];
    let an = aarch64::analyze(&image(&code, &[0, 4, 8]));
    let f = one(&an);
    assert!((f.va, f.end, f.incomplete) == (at(0), at(22), false), "incomplete: {:?}", f.blocks.iter().map(|b| (b.start, b.successors.clone())).collect::<Vec<_>>());
    assert_eq!(an.switches.len(), 1);
    let sw = &an.switches[0];
    assert_eq!((sw.switch_va, sw.table_va, sw.bounded, sw.entry_size), (at(7), DATA, true, 1));
    assert_eq!(sw.entries, [at(8), at(12), at(16)]);
    // the `br` block goes to each case; `b.hi` to the default one
    let jump = f.blocks.iter().find(|b| b.instructions.last() == Some(&at(7))).unwrap();
    assert!(!jump.indirect && jump.successors == [at(8), at(12), at(16)]);
    let guard = f.blocks.iter().find(|b| b.instructions.contains(&at(1))).unwrap();
    assert_eq!(guard.successors, [at(20), at(2)]);
    // the table is data the code reads
    assert_eq!(an.data_refs[&DATA], [at(3)]);
}

/// The switch GCC writes: `sub w11, w0, #1; cmp w11, #1; b.hi default; adr x10, table;
/// ldrsw x9, [x10, w11, uxtw #2]; adr x10, base; add x9, x10, x9; br x9`, a word per case.
#[test]
fn a_gcc_switch_table_is_read() {
    let sub = 0x5100_0000 | 1 << 10 | 0 << 5 | 11;
    // the cases at i8 and i10 (8 bytes apart), the default at i12
    let code = [sub, cmp(11, 1), bcond(2, 12, 8), adr(3, 10, DATA), ldrsw_reg(9, 10, 11), adr(5, 10, at(8)),
        add_lsl(9, 10, 9, 0), br(9), movi(1), RET, movi(2), RET, movi(3), RET, 0, 0];
    let table: Vec<u8> = [0u32, 8].iter().flat_map(|w| w.to_le_bytes()).collect();
    let an = aarch64::analyze(&image(&code, &table));
    let f = one(&an);
    assert!(!f.incomplete && f.end == at(14));
    assert_eq!((an.switches.len(), an.switches[0].table_va, an.switches[0].entry_size), (1, DATA, 4));
    assert_eq!(an.switches[0].entries, [at(8), at(10)]);
}

/// Without the compare that bounds it, a `br` over a table is not read: the
/// count would be a guess. Nor when a case would leave the function for the
/// middle of another (a function of its own: something calls it).
#[test]
fn a_switch_is_read_only_what_bounds_it() {
    let tail = [adrp(0, 9, DATA), add(1, 9, 0), adr(2, 10, at(8)), ldrb_reg(11, 9, 0), add_lsl(10, 10, 11, 2), br(10),
        movi(1), RET, 0, 0, movi(2), RET, 0, 0];
    let an = aarch64::analyze(&image(&tail, &[0, 2]));
    assert!(one(&an).incomplete && an.switches.is_empty());

    // (the function at i13 is called, so it is not a part of the first one; the second case, at i14, is inside it)
    let code = [bl(0, 13), cmp(1, 1), bcond(2, 11, 8), adrp(3, 9, DATA), add(9, 9, 0), adr(5, 10, at(9)), ldrb_reg(11, 9, 0), add_lsl(10, 10, 11, 2), br(10),
        movi(1), RET, movi(3), RET, movi(2), RET, 0];
    let an = aarch64::analyze(&image(&code, &[0, 5]));
    assert!(func(&an, 0).incomplete && an.switches.is_empty(), "{:?}", an.switches.iter().map(|s| s.entries.clone()).collect::<Vec<_>>());
    assert_eq!(an.functions.iter().map(|f| f.va).collect::<Vec<_>>(), [at(0), at(13)]);
}

/// A function the file records in two touching parts (MSVC: one unwind entry
/// per frame) is one function again: nothing calls the second part, nothing
/// names it, and the first runs into it.
#[test]
fn parts_of_one_function_the_file_records_apart_are_one() {
    let t = Temp::new();
    let mut bytes = common::pe(0xaa64);
    // 0x1000: `bl 0x1020`, `mov x0, #1`, then straight on into the second part: `mov x0, #2`, `ret`;
    // 0x1020: `ret` (a function of its own: it is called)
    let code = [0x9400_0008u32, movi(1), movi(2), RET, 0, 0, 0, 0, RET];
    for (k, w) in code.iter().enumerate() { common::u32le(&mut bytes, 0x200 + 4 * k, *w); }
    common::u32le(&mut bytes, 0x400, 0x1000); common::u32le(&mut bytes, 0x404, 1 | 2 << 2);
    common::u32le(&mut bytes, 0x408, 0x1008); common::u32le(&mut bytes, 0x40c, 1 | 2 << 2);
    common::u32le(&mut bytes, 0x410, 0x1020); common::u32le(&mut bytes, 0x414, 1 | 1 << 2);
    let img = Image::load(&t.file("parts.exe", &bytes)).unwrap();
    let an = Analysis::of(&img).unwrap();
    let found = an.functions.iter().map(|f| (f.va, f.end, f.from_metadata, f.incomplete)).collect::<Vec<_>>();
    assert_eq!(found, [(0x140001000, 0x140001010, true, false), (0x140001020, 0x140001024, true, false)]);
    assert_eq!(an.callers(0x140001020), [0x140001000]);
}

/// Random words as code: the analysis ends, and what it reports lies in the image.
#[test]
fn random_code_is_analysed_without_panic() {
    let mut s = 0x9E37_79B9_7F4A_7C15u64;
    for _ in 0..40 {
        let mut code = Vec::with_capacity(2048);
        for _ in 0..2048 {
            s ^= s << 13; s ^= s >> 7; s ^= s << 17;
            code.push((s >> 11) as u32);
        }
        code[0] = RET;
        let img = image(&code, &[]);
        let an = aarch64::analyze(&img);
        assert!(!an.functions.is_empty());
        for f in &an.functions {
            assert!(f.va >= BASE && f.end <= BASE + code.len() as u64 * 4 && f.va % 4 == 0);
            assert!(f.code_size() <= code.len() as u64 * 4);
            for blk in &f.blocks {
                assert!(blk.start >= f.va && blk.end <= f.end);
                for &t in &blk.successors { assert!(t >= BASE, "a successor outside the image: {t:#x}"); }
            }
        }
    }
}

use common::raw;
