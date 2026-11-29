//! x86-16 (real mode) through the whole decompiler: small DOS-style
//! functions (cdecl and pascal, near and far, DGROUP data, far pointers,
//! dx:ax results, string instructions, DOS calls), each checked by the
//! differential verifier.
use iced_x86::code_asm::*;
use iced_x86::BlockEncoderOptions;
use tapetum::{analysis::Analysis, dec::{verify, Program}, image::{Image, Section}};
use std::collections::BTreeMap;

/// The code segment (and DGROUP, as in a COM program) at 1000:0000.
const BASE: u64 = 0x10000;

/// (`data`: the offset where a data section of DGROUP starts, after the code)
fn image(code: &[u8], data: Option<u64>) -> Image {
    let end = BASE + code.len() as u64;
    let sections = match data {
        None => vec![Section { name: "CODE 1000 DGROUP".into(), va_start: BASE, va_end: end, executable: true, file_offset: 0 }],
        Some(d) => vec![Section { name: "CODE 1000".into(), va_start: BASE, va_end: BASE + d, executable: true, file_offset: 0 },
            Section { name: "DATA 1000 DGROUP".into(), va_start: BASE + d, va_end: end, executable: false, file_offset: d }],
    };
    Image { architecture: Some("16".into()), path: "fixture.com".into(), image_base: BASE, entry: BASE,
        sections, exports: vec![], imports: vec![], data: code.to_vec(),
        mapped: code.to_vec(), is_pe: false, symbols: Vec::new() }
}

/// Assemble (offsets from 0: the segment's), decompile the function at
/// offset `at` and check that every run agrees with the machine code.
fn c_of16(at: u64, build: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>) -> String { c_of16_data(at, None, build) }

/// `c_of16` with the bytes from offset `data` on in a data section of DGROUP.
fn c_of16_data(at: u64, data: Option<u64>, build: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>) -> String {
    std::env::set_var("REA_DEC_VALIDATE", "1");
    let mut a = CodeAssembler::new(16).unwrap();
    build(&mut a).unwrap();
    let code = a.assemble(0).unwrap();
    let img = image(&code, data);
    let prog = Program::new(&img, Analysis::run(&img), BTreeMap::new());
    let text = prog.decompile(BASE + at).unwrap().text;
    let r = verify::check(&prog, BASE + at, &verify::Options::default()).unwrap();
    assert!(matches!(r.verdict, verify::Verdict::Agree), "{:?}\n{text}", r.verdict);
    // REA_X16_SHOW: print the C
    if std::env::var_os("REA_X16_SHOW").is_some() { eprintln!("{text}"); }
    text
}

fn body(c: &str) -> String {
    c.lines().skip_while(|l| !l.starts_with('{')).collect::<Vec<_>>().join("\n")
}

#[test]
fn x16_near_cdecl_parameters_above_the_return_address() {
    let c = c_of16(0, |a| {
        a.push(bp)?; a.mov(bp, sp)?;
        a.mov(ax, word_ptr(bp + 4))?; a.add(ax, word_ptr(bp + 6))?;
        a.pop(bp)?; a.ret()
    });
    assert!(c.contains("int16_t a1, int16_t a2)") && body(&c).contains("return a1 + a2;"), "{c}");
}

#[test]
fn x16_far_pascal_function_pops_its_parameters() {
    // retf 4: the parameters start above cs:ip; the caller's stack is
    // balanced by the callee
    let c = c_of16(0, |a| {
        let mut f = a.create_label();
        a.push(5)?; a.push(7)?; a.push(cs)?; a.call(f)?; a.inc(ax)?; a.ret()?;
        a.set_label(&mut f)?;
        a.push(bp)?; a.mov(bp, sp)?;
        a.mov(ax, word_ptr(bp + 6))?; a.sub(ax, word_ptr(bp + 8))?;
        a.pop(bp)?; a.retf_1(4)
    });
    assert!(body(&c).contains("(7, 5)") && !c.contains("__undef"), "{c}");
}

#[test]
fn x16_globals_are_near_pointers_into_dgroup() {
    let c = c_of16(0, |a| {
        a.mov(ax, word_ptr(0x200))?; a.add(word_ptr(0x202), ax)?; a.ret()
    });
    assert!(!c.contains("MK_FP"), "{c}");
}

#[test]
fn x16_a_far_pointer_parameter_is_dereferenced_through_its_segment() {
    // les bx, [bp+4]: offset and segment; es:[bx+2]
    let c = c_of16(0, |a| {
        a.push(bp)?; a.mov(bp, sp)?;
        a.les(bx, dword_ptr(bp + 4))?; a.mov(ax, word_ptr(bx + 2).es())?;
        a.pop(bp)?; a.ret()
    });
    assert!(body(&c).contains("MK_FP(a2, a1 + 2)"), "{c}");
}

#[test]
fn x16_a_long_result_is_dx_ax_when_the_caller_reads_dx() {
    // g returns a1 + a2 as a long (add/adc); f stores both halves
    let c = c_of16(0, |a| {
        let mut g = a.create_label();
        a.push(word_ptr(0x206))?; a.push(word_ptr(0x204))?; a.push(word_ptr(0x202))?; a.push(word_ptr(0x200))?;
        a.call(g)?; a.add(sp, 8)?;
        a.mov(word_ptr(0x208), ax)?; a.mov(word_ptr(0x20a), dx)?; a.ret()?;
        a.set_label(&mut g)?;
        a.push(bp)?; a.mov(bp, sp)?;
        a.mov(ax, word_ptr(bp + 4))?; a.mov(dx, word_ptr(bp + 6))?;
        a.add(ax, word_ptr(bp + 8))?; a.adc(dx, word_ptr(bp + 10))?;
        a.pop(bp)?; a.ret()
    });
    assert!(!c.contains("__rdx"), "{c}");
}

#[test]
fn x16_string_instructions_copy_through_es_di() {
    // strcpy: lodsb / stosb with es = ds
    let c = c_of16(0, |a| {
        let mut l = a.create_label();
        a.push(bp)?; a.mov(bp, sp)?; a.push(si)?; a.push(di)?;
        a.push(ds)?; a.pop(es)?;
        a.mov(di, word_ptr(bp + 4))?; a.mov(si, word_ptr(bp + 6))?;
        a.set_label(&mut l)?;
        a.lodsb()?; a.stosb()?; a.or(al, al)?; a.jnz(l)?;
        a.pop(di)?; a.pop(si)?; a.pop(bp)?; a.ret()
    });
    assert!(!c.contains("MK_FP") && !c.contains("__asm"), "{c}");
}

#[test]
fn x16_repne_scasb_counts_a_string() {
    // strlen: cx = -1; repne scasb; not cx; dec cx
    let c = c_of16(0, |a| {
        a.push(bp)?; a.mov(bp, sp)?; a.push(di)?;
        a.push(ds)?; a.pop(es)?;
        a.mov(di, word_ptr(bp + 4))?; a.xor(al, al)?; a.mov(cx, -1i32)?;
        a.repne().scasb()?; a.not(cx)?; a.dec(cx)?; a.mov(ax, cx)?;
        a.pop(di)?; a.pop(bp)?; a.ret()
    });
    assert!(c.contains("__repne_scasb") && !c.contains("__asm"), "{c}");
}

#[test]
fn x16_a_dos_call_is_a_call_with_its_registers() {
    // DOS write: ah = 40h, the carry reports an error
    let c = c_of16(0, |a| {
        let mut ok = a.create_label();
        a.push(bp)?; a.mov(bp, sp)?;
        a.mov(ah, 0x40)?; a.mov(bx, 1)?; a.mov(cx, word_ptr(bp + 6))?; a.mov(dx, word_ptr(bp + 4))?;
        a.int(0x21)?; a.jnc(ok)?; a.mov(ax, -1i32)?;
        a.set_label(&mut ok)?;
        a.pop(bp)?; a.ret()
    });
    assert!(!c.contains("__asm"), "{c}");
}

#[test]
fn x16_a_long_shift_carries_through_rcl() {
    // (dx:ax) << 1, the high word returned: rcl reads the bit shl shifted out
    let c = c_of16(0, |a| {
        a.push(bp)?; a.mov(bp, sp)?;
        a.mov(ax, word_ptr(bp + 4))?; a.mov(dx, word_ptr(bp + 6))?;
        a.shl(ax, 1)?; a.rcl(dx, 1)?; a.mov(ax, dx)?;
        a.pop(bp)?; a.ret()
    });
    assert!(!c.contains("__asm"), "{c}");
}

#[test]
fn x16_enter_leave_frame_and_a_switch_through_a_code_table() {
    // enter 4, 0 / leave; `jmp word [cs:bx + table]` with bx = 2 * case
    // (assembled twice: the table holds the cases' offsets)
    let build = |at: [u16; 4], a: &mut CodeAssembler| -> Result<[CodeLabel; 4], IcedError> {
        let (mut t, mut c0, mut c1, mut c2, mut def, mut end) = (a.create_label(), a.create_label(), a.create_label(), a.create_label(), a.create_label(), a.create_label());
        a.enter(4, 0)?;
        a.mov(bx, word_ptr(bp + 4))?; a.cmp(bx, 2)?; a.ja(def)?;
        a.shl(bx, 1)?; a.jmp(word_ptr(bx + at[3] as i32).cs())?;
        a.set_label(&mut c0)?; a.mov(ax, 10)?; a.jmp(end)?;
        a.set_label(&mut c1)?; a.mov(ax, 20)?; a.jmp(end)?;
        a.set_label(&mut c2)?; a.mov(ax, 30)?; a.jmp(end)?;
        a.set_label(&mut def)?; a.xor(ax, ax)?;
        a.set_label(&mut end)?; a.mov(word_ptr(bp - 2), ax)?; a.mov(ax, word_ptr(bp - 2))?; a.leave()?; a.ret()?;
        a.set_label(&mut t)?; a.dw(&at[..3])?;
        Ok([c0, c1, c2, t])
    };
    let mut first = CodeAssembler::new(16).unwrap();
    // (a placeholder table offset of the same encoded size)
    let labels = build([0, 0, 0, 0x40], &mut first).unwrap();
    let r = first.assemble_options(0, BlockEncoderOptions::RETURN_NEW_INSTRUCTION_OFFSETS).unwrap();
    let at = labels.map(|l| r.label_ip(&l).unwrap() as u16);
    let c = c_of16(0, |a| build(at, a).map(|_| ()));
    assert!(c.contains("switch") && !c.contains("__asm"), "{c}");
}

#[test]
fn x16_a_far_call_through_a_pointer_passes_its_arguments() {
    // call dword [bx]: a far function pointer read from DGROUP
    let c = c_of16(0, |a| {
        a.push(bp)?; a.mov(bp, sp)?;
        a.push(word_ptr(bp + 6))?; a.mov(bx, word_ptr(bp + 4))?; a.call(dword_ptr(bx))?; a.add(sp, 2)?;
        a.pop(bp)?; a.ret()
    });
    assert!(!c.contains("__asm") && !c.contains("__undef"), "{c}");
}

#[test]
fn x16_flags_saved_around_cli_and_a_port_read() {
    // pushf; cli; in al, 60h; popf: the interrupt flag is no concern of C,
    // the port read a call; the compare's flags come back with popf
    let c = c_of16(0, |a| {
        let mut l = a.create_label();
        a.push(bp)?; a.mov(bp, sp)?;
        a.mov(ax, word_ptr(bp + 4))?; a.cmp(ax, 5)?;
        a.pushf()?; a.cli()?; a.in_(al, 0x60)?; a.mov(word_ptr(0x200), ax)?; a.popf()?;
        a.mov(ax, 1)?; a.jb(l)?; a.xor(ax, ax)?;
        a.set_label(&mut l)?;
        a.pop(bp)?; a.ret()
    });
    assert!(c.contains("__inp(0x60)") && !c.contains("__asm"), "{c}");
}

#[test]
fn x16_a_switch_reached_by_a_taken_branch_through_xchg() {
    // Microsoft C: `dec ax; cmp ax, 2; jbe L; jmp default; L: shl ax, 1;
    // xchg bx, ax; jmp word [cs:bx + table]`
    let build = |at: [u16; 4], a: &mut CodeAssembler| -> Result<[CodeLabel; 4], IcedError> {
        let (mut t, mut c0, mut c1, mut c2, mut def, mut end, mut l) = (a.create_label(), a.create_label(), a.create_label(), a.create_label(), a.create_label(), a.create_label(), a.create_label());
        a.push(bp)?; a.mov(bp, sp)?;
        a.mov(ax, word_ptr(bp + 4))?; a.dec(ax)?; a.cmp(ax, 2)?; a.jbe(l)?; a.jmp(def)?;
        a.set_label(&mut l)?; a.shl(ax, 1)?; a.xchg(bx, ax)?; a.jmp(word_ptr(bx + at[3] as i32).cs())?;
        a.set_label(&mut c0)?; a.mov(ax, 10)?; a.jmp(end)?;
        a.set_label(&mut c1)?; a.mov(ax, 20)?; a.jmp(end)?;
        a.set_label(&mut c2)?; a.mov(ax, 30)?; a.jmp(end)?;
        a.set_label(&mut def)?; a.xor(ax, ax)?;
        a.set_label(&mut end)?; a.pop(bp)?; a.ret()?;
        // (followed by words that read as code offsets too: only the
        // bound stops the table)
        a.set_label(&mut t)?; a.dw(&at[..3])?; a.dw(&[at[0], at[1]])?;
        Ok([c0, c1, c2, t])
    };
    let mut first = CodeAssembler::new(16).unwrap();
    let labels = build([0, 0, 0, 0x40], &mut first).unwrap();
    let r = first.assemble_options(0, BlockEncoderOptions::RETURN_NEW_INSTRUCTION_OFFSETS).unwrap();
    let at = labels.map(|l| r.label_ip(&l).unwrap() as u16);
    let c = c_of16(0, |a| build(at, a).map(|_| ()));
    assert!(c.contains("switch") && c.contains("case 2:") && !c.contains("case 3:") && !c.contains("incomplete"), "{c}");
}

#[test]
fn x16_an_overlapping_rep_movsw_copies_word_by_word() {
    // es:di one byte above ds:si: a word copy and a byte copy differ
    let c = c_of16(0, |a| {
        a.push(bp)?; a.mov(bp, sp)?; a.push(si)?; a.push(di)?;
        a.push(ds)?; a.pop(es)?;
        a.mov(si, 0x300)?; a.mov(di, 0x301)?; a.mov(cx, 4)?;
        a.rep().movsw()?;
        a.pop(di)?; a.pop(si)?; a.pop(bp)?; a.ret()
    });
    assert!(c.contains("__movsw"), "{c}");
}

#[test]
fn x16_a_compared_constant_is_a_number_where_a_string_starts() {
    // a string of DGROUP starts at offset 0x40; `mov ax, 40h` alone could be
    // its address, `cmp ax, 40h` makes it a number (a clamp to 64)
    let c = c_of16_data(0, Some(0x40), |a| {
        let mut l = a.create_label();
        a.push(bp)?; a.mov(bp, sp)?; a.mov(ax, word_ptr(bp + 4))?;
        a.cmp(ax, 0x40)?; a.jle(l)?; a.mov(ax, 0x40)?;
        a.set_label(&mut l)?; a.pop(bp)?; a.ret()?;
        // (16 bytes of code, then the data)
        a.db(&[0u8; 0x30])?; a.db(b"PRICEDOWN\0")
    });
    assert!(!c.contains("PRICEDOWN") && !c.contains("void") && body(&c).contains("0x40"), "{c}");
}

#[test]
fn x16_an_indexed_dgroup_offset_is_a_global_array() {
    // [bx + 9BD0h]: a table of DGROUP indexed by a1 * 4 (a dword shifted up
    // by one element), not a pointer 0x6430 bytes before an element
    let c = c_of16_data(0, Some(0x100), |a| {
        a.push(bp)?; a.mov(bp, sp)?; a.mov(bx, word_ptr(bp + 4))?; a.shl(bx, 2)?;
        a.mov(ax, word_ptr(bx + 0x9bd0))?; a.mov(dx, word_ptr(bx + 0x9bd2))?;
        a.mov(word_ptr(bx + 0x9bd4), ax)?; a.mov(word_ptr(bx + 0x9bd6), dx)?;
        a.pop(bp)?; a.ret()?;
        a.db(&[0u8; 0xa000])
    });
    assert!(body(&c).contains("g_9bd0") && !c.contains("0x6430") && !c.contains("0x3218"), "{c}");
}

#[test]
fn x16_arguments_left_on_the_stack_until_leave() {
    // Microsoft C: the second call's argument is not popped, `mov sp, bp`
    // cleans up; the paths join with different stack pointers
    let c = c_of16(0, |a| {
        let (mut g, mut l) = (a.create_label(), a.create_label());
        a.push(bp)?; a.mov(bp, sp)?; a.sub(sp, 2)?; a.mov(word_ptr(bp - 2), -1i32)?;
        a.push(word_ptr(bp + 4))?; a.call(g)?; a.add(sp, 2)?;
        a.test(ax, ax)?; a.je(l)?;
        a.push(word_ptr(bp + 4))?; a.call(g)?; a.mov(word_ptr(bp - 2), ax)?;
        // (a call after the join: its argument lies below either level)
        a.set_label(&mut l)?; a.push(word_ptr(bp - 2))?; a.call(g)?; a.add(sp, 2)?; a.mov(sp, bp)?; a.pop(bp)?; a.ret()?;
        a.set_label(&mut g)?; a.push(bp)?; a.mov(bp, sp)?; a.mov(ax, word_ptr(bp + 4))?; a.inc(ax)?; a.pop(bp)?; a.ret()
    });
    assert!(!c.contains("__undef") && !c.contains("__asm") && body(&c).matches("(a1)").count() >= 2 && body(&c).contains("return sub_1002e(v"), "{c}");
}

#[test]
fn x16_ax_handed_back_unchanged_is_the_result() {
    // ax is the first register parameter: returned untouched on one path,
    // it is the function's result, not a leftover
    let c = c_of16(0, |a| {
        let mut l = a.create_label();
        a.mov(bx, ax)?; a.or(bx, bx)?; a.jl(l)?; a.mov(bx, word_ptr(0x200))?;
        a.set_label(&mut l)?; a.mov(ax, bx)?; a.ret()?;
        a.db(&[0u8; 0x300])
    });
    assert!(c.contains("int16_t sub_10000(int16_t a1)") && body(&c).contains("return a1;"), "{c}");
}

#[test]
fn x16_an_interrupt_result_kept_across_a_later_call() {
    // cx after `int 21h` (2Ch, get time: cx changes), kept in si across a
    // call and returned: the copy
    // moved past the call still reads the interrupt's cx, not the call's
    let c = c_of16(0, |a| {
        let mut g = a.create_label();
        a.push(si)?; a.mov(bx, ax)?; a.mov(ah, 0x2c)?; a.int(0x21)?; a.mov(si, cx)?;
        a.call(g)?; a.mov(ax, si)?; a.pop(si)?; a.ret()?;
        a.set_label(&mut g)?; a.xor(ax, ax)?; a.ret()
    });
    assert!(body(&c).contains("__int_cx("), "{c}");
}

/// The analysis of raw 16-bit code at `BASE` (entry at offset 0).
fn analysis16(code: &[u8]) -> Analysis { Analysis::run(&image(code, None)) }

#[test]
fn x16_switch_bound_reached_through_a_jump() {
    // Watcom -od: `cmp word [bp-2], 3; ja L1; jmp L2; L1: jmp default;
    // L2: mov bx, [bp-2]; shl bx, 1; jmp [cs:bx+20h]`: the bound is on the
    // slot, the slice reaches it through the jump; two more code addresses
    // follow the 4 entries (read without the bound)
    let code: Vec<u8> = [
        &[0x55, 0x8b, 0xec, 0x83, 0xec, 0x02, 0x89, 0x46, 0xfe, 0x83, 0x7e, 0xfe, 0x03, 0x77, 0x03, 0xe9, 0x03, 0x00,
          0xe9, 0x2b, 0x00, 0x8b, 0x5e, 0xfe, 0xd1, 0xe3, 0x2e, 0xff, 0xa7, 0x20, 0x00, 0x90][..],
        &[0x2c, 0x00, 0x31, 0x00, 0x36, 0x00, 0x3b, 0x00, 0x40, 0x00, 0x42, 0x00],
        &[0xb8, 0x01, 0x00, 0xeb, 0x11, 0xb8, 0x02, 0x00, 0xeb, 0x0c, 0xb8, 0x03, 0x00, 0xeb, 0x07, 0xb8, 0x04, 0x00, 0xeb, 0x02],
        &[0x31, 0xc0, 0x8b, 0xe5, 0x5d, 0xc3],
    ].concat();
    let an = analysis16(&code);
    let sw = an.switches.iter().find(|s| s.table_va == BASE + 0x20).expect("switch");
    assert!(sw.bounded && sw.entries.len() == 4, "{:?}", sw.entries);
}

#[test]
fn x16_a_function_sharing_another_ones_tail_is_found() {
    // Watcom -ox: f2, called by nothing, ends through f1's `pop si; ret`
    let code: [u8; 0x22] = [
        0xe8, 0x02, 0x00, 0xc3, 0x90,
        // f1 at 5: push si; mov si, ax; test si, si; je T; mov ax, 1; T: pop si; ret
        0x56, 0x8b, 0xf0, 0x85, 0xf6, 0x74, 0x03, 0xb8, 0x01, 0x00, 0x5e, 0xc3,
        // f2 at 0x11: push si; mov si, dx; add si, ax; test si, si; jne L; jmp T; L: mov ax, 2; jmp T
        0x56, 0x8b, 0xf2, 0x03, 0xf0, 0x85, 0xf6, 0x75, 0x03, 0xe9, 0xf2, 0xff, 0xb8, 0x02, 0x00, 0xeb, 0xed,
    ];
    let an = analysis16(&code);
    assert!(an.functions.iter().any(|f| f.va == BASE + 0x11), "{:x?}", an.functions.iter().map(|f| f.va).collect::<Vec<_>>());
}

#[test]
fn x16_a_dos_service_that_keeps_cx_set_in_the_code() {
    // `mov ah, 3Eh` (close a handle) keeps bx, cx, dx: cx is still a1
    let c = c_of16(0, |a| {
        a.mov(cx, ax)?; a.mov(bx, ax)?; a.mov(ah, 0x3e)?; a.int(0x21)?; a.mov(ax, cx)?; a.ret()
    });
    assert!(body(&c).contains("return a1;") && !c.contains("__int_cx"), "{c}");
}

#[test]
fn x16_a_dos_service_known_only_when_it_runs() {
    // ah is 3Eh on both paths, but set in another block: the decompiled code
    // reads `__int_cx(cx before)`, the service settles it as it runs
    let c = c_of16(0, |a| {
        let mut l = a.create_label();
        a.mov(cx, ax)?; a.mov(bx, ax)?; a.mov(ah, 0x3e)?; a.test(bx, bx)?; a.je(l)?; a.inc(bx)?;
        a.set_label(&mut l)?; a.int(0x21)?; a.mov(ax, cx)?; a.ret()
    });
    assert!(body(&c).contains("__int_cx("), "{c}");
}

#[test]
fn x16_a_pointer_walking_back_reads_the_slot_below_its_start() {
    // utoa: a 0 put below the buffer, the digits after it, then read back
    // down to the 0: the store of the 0 is not dead
    let c = c_of16(0, |a| {
        let mut l = a.create_label();
        a.push(bp)?; a.mov(bp, sp)?; a.sub(sp, 4)?;
        a.mov(byte_ptr(bp - 4), 0)?; a.lea(si, word_ptr(bp - 3))?; a.mov(byte_ptr(si), al)?; a.inc(si)?;
        a.xor(cx, cx)?;
        a.set_label(&mut l)?; a.dec(si)?; a.mov(al, byte_ptr(si))?; a.inc(cx)?; a.test(al, al)?; a.jne(l)?;
        a.mov(ax, cx)?; a.mov(sp, bp)?; a.pop(bp)?; a.ret()
    });
    assert!(body(&c).contains("= 0;"), "{c}");
}

#[test]
fn x16_watcom_stk_stack_check_preserves_the_parameters() {
    // Open Watcom -od puts `push ax; mov ax,N; call far __STK; pop ax` in
    // front of every function. __STK (`cmp ax,sp; jae; sub ax,sp; neg ax;
    // cmp ax,[limit]; ja; mov ax,ss; cmp ax,[min]; je; retf`) only reads
    // global stack limits never written in the binary: the decompiler must
    // know the helper and keep the bx/cx parameters it stores after the call
    // (27 bytes of caller, then padding, then __STK at 0x40)
    let c = c_of16(0, |a| {
        a.push(ax)?;
        a.mov(ax, 0x0e)?;
        a.db(&[0x9a, 0x40, 0x00, 0x00, 0x10])?; // call far 1000:0040
        a.pop(ax)?;
        a.push(bp)?; a.mov(bp, sp)?;
        a.mov(word_ptr(bp - 2), bx)?; a.mov(word_ptr(bp - 4), cx)?;
        a.mov(ax, word_ptr(bp - 2))?; a.add(ax, word_ptr(bp - 4))?;
        a.pop(bp)?; a.ret()?;
        a.db(&[0x90; 0x40 - 27])?;
        // __STK of z_mm_od (limits at DGROUP 0): never executed, only matched;
        // its overflow path jumps far out of the section (an unreachable
        // routine), which leaves the helper graph incomplete — as in the wild
        a.db(&[0x3b, 0xc4, 0x73, 0x13, 0x2b, 0xc4, 0xf7, 0xd8, 0x3b, 0x06, 0x00, 0x00, 0x77, 0x06,
               0x8c, 0xd0, 0x3b, 0x06, 0x00, 0x00, 0x74, 0x01, 0xcb, // the check, retf
               0x0e, 0x5a, 0xb8, 0xde, 0x29, 0xbb, 0x01, 0x00,       // push cs; pop dx; mov ax,..; mov bx,1
               0xe9, 0x9e, 0x1f])?;                                    // jmp 0x2000 (out of the section)
        a.db(&[0x90; 0x20])?; // the __STK pattern reads 40 bytes from its start
        Ok(())
    });
    assert!(body(&c).contains("return a3 + a4;"), "{c}");
}

#[test]
fn x16_watcom_stk_near_call_keeps_the_stack_level() {
    // the runtime's own functions live in __STK's segment and reach it with
    // `push cs; call near __STK` (a far call the compiler emits by hand):
    // the decompiler skips the helper; the stack pointer must stay put —
    // the return mixes a local's address with a parameter (bx) so a two-
    // byte slide of the frame shows up in the result
    let c = c_of16(0, |a| {
        a.push(ax)?;
        a.mov(ax, 0x0e)?;
        a.push(cs)?;
        a.db(&[0xe8, 0x38, 0x00])?; // call near 0x40 (__STK)
        a.pop(ax)?;
        a.push(bp)?; a.mov(bp, sp)?;
        a.mov(word_ptr(bp - 2), bx)?;
        a.lea(ax, word_ptr(bp - 6))?;
        a.add(ax, word_ptr(bp - 2))?;
        a.pop(bp)?; a.ret()?;
        a.db(&[0x90; 0x40 - 23])?;
        a.db(&[0x3b, 0xc4, 0x73, 0x13, 0x2b, 0xc4, 0xf7, 0xd8, 0x3b, 0x06, 0x00, 0x00, 0x77, 0x06,
               0x8c, 0xd0, 0x3b, 0x06, 0x00, 0x00, 0x74, 0x01, 0xcb, // the check, retf
               0x0e, 0x5a, 0xb8, 0xde, 0x29, 0xbb, 0x01, 0x00,       // push cs; pop dx; mov ax,..; mov bx,1
               0xe9, 0x9e, 0x1f])?;                                    // jmp 0x2000 (out of the section)
        a.db(&[0x90; 0x20])?; // the __STK pattern reads 40 bytes from its start
        Ok(())
    });
    assert!(body(&c).contains("return &var"), "{c}");
}
