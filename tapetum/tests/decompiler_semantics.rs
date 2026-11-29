//! Instruction semantics through the whole decompiler: each fixture is a
//! tiny System V function whose C is known exactly.
use iced_x86::code_asm::*;
use tapetum::{analysis::Analysis, dec::{verify, Program}, image::{Image, Section}};
use std::collections::BTreeMap;

const BASE: u64 = 0x1000;

fn image(code: &[u8]) -> Image { image_abi(code, false) }

fn image_abi(code: &[u8], pe: bool) -> Image {
    Image { architecture: Some("x64".into()), path: "fixture.bin".into(), image_base: BASE, entry: BASE,
        sections: vec![Section { name: ".text".into(), va_start: BASE, va_end: BASE + code.len() as u64,
            executable: true, file_offset: 0 }], exports: vec![], imports: vec![], data: code.to_vec(),
        mapped: code.to_vec(), is_pe: pe, symbols: Vec::new() }
}

/// Same as `c_of`, Win64 calling convention.
fn c_of_win64(build: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>) -> String {
    // every pass checks the IL invariants (panics on a violation)
    std::env::set_var("REA_DEC_VALIDATE", "1");
    let mut a = CodeAssembler::new(64).unwrap();
    build(&mut a).unwrap();
    let code = a.assemble(BASE).unwrap();
    let img = image_abi(&code, true);
    let an = Analysis::run(&img);
    let prog = Program::new(&img, an, BTreeMap::new());
    let text = prog.decompile(BASE).unwrap().text;
    checked(&prog, BASE, &text);
    text
}

/// The decompilation of `va` runs like the machine code (`dec::verify`).
fn checked(prog: &Program, va: u64, text: &str) {
    let r = verify::check(prog, va, &verify::Options::default()).unwrap();
    assert!(!matches!(r.verdict, verify::Verdict::Wrong { .. }), "{:?}\n{text}", r.verdict);
}

/// Assemble at BASE and decompile the function at `va` (BASE by default).
fn c_of(build: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>, va: Option<u64>) -> String {
    // every pass checks the IL invariants (panics on a violation)
    std::env::set_var("REA_DEC_VALIDATE", "1");
    let mut a = CodeAssembler::new(64).unwrap();
    build(&mut a).unwrap();
    let code = a.assemble(BASE).unwrap();
    let img = image(&code);
    let an = Analysis::run(&img);
    let prog = Program::new(&img, an, BTreeMap::new());
    let va = va.unwrap_or(BASE);
    let text = prog.decompile(va).unwrap().text;
    checked(&prog, va, &text);
    text
}

fn body(c: &str) -> String {
    c.lines().skip_while(|l| !l.starts_with('{')).collect::<Vec<_>>().join("\n")
}

#[test]
fn signed_and_unsigned_comparisons() {
    let c = c_of(|a| { a.cmp(edi, esi)?; a.setl(al)?; a.movzx(eax, al)?; a.ret() }, None);
    assert!(body(&c).contains("return a1 < a2;") && c.contains("int sub_1000(int a1, int a2)"), "{c}");
    // unsigned: the parameters are declared unsigned
    let c = c_of(|a| { a.cmp(edi, esi)?; a.setb(al)?; a.movzx(eax, al)?; a.ret() }, None);
    assert!(body(&c).contains("return a1 < a2;") && c.contains("(uint32_t a1, uint32_t a2)"), "{c}");
}

#[test]
fn two_parameters_merged_by_a_phi_stay_apart() {
    // max of three: out of SSA once coalesced a2 into a1 (parameters have no
    // defining statement, so they never interfered) and printed `a1 >= a3`
    let c = c_of(|a| {
        let mut l1 = a.create_label(); let mut l2 = a.create_label();
        a.mov(eax, edi)?; a.cmp(eax, esi)?; a.jge(l1)?; a.mov(eax, esi)?; a.set_label(&mut l1)?;
        a.cmp(eax, edx)?; a.jge(l2)?; a.mov(eax, edx)?; a.set_label(&mut l2)?; a.ret()
    }, None);
    assert!(body(&c).contains("a2") && body(&c).contains("a3"), "{c}");
}

#[test]
fn the_stack_protector_leaves_no_difference_behind() {
    // gcc: rax = slot - fs:[0x28] is tested, then left in rax at the return
    let c = c_of(|a| {
        let mut fail = a.create_label();
        a.sub(rsp, 0x18)?;
        a.mov(rax, qword_ptr(0x28).fs())?; a.mov(qword_ptr(rsp + 8), rax)?; a.xor(eax, eax)?;
        a.mov(dword_ptr(rdi), 7)?;
        a.mov(rax, qword_ptr(rsp + 8))?; a.sub(rax, qword_ptr(0x28).fs())?; a.jne(fail)?;
        a.add(rsp, 0x18)?; a.ret()?;
        a.set_label(&mut fail)?; a.ud2()
    }, None);
    assert!(!c.contains("__readfsqword") && !c.contains("var_"), "{c}");
}

#[test]
fn single_precision_parameters_and_results_are_float() {
    // f(x) = x + x in single precision; the caller converts its result
    let mut a = CodeAssembler::new(64).unwrap();
    let mut f = a.create_label();
    a.call(f).unwrap(); a.cvttss2si(eax, xmm0).unwrap(); a.ret().unwrap();
    a.set_label(&mut f).unwrap(); a.addss(xmm0, xmm0).unwrap(); a.ret().unwrap();
    let code = a.assemble(BASE).unwrap();
    let callee = BASE + code.len() as u64 - 5;
    let img = image(&code);
    let prog = Program::new(&img, Analysis::run(&img), BTreeMap::new());
    let c = prog.decompile(callee).unwrap().text;
    assert!(c.contains("float sub_") && c.contains("(float a1)"), "{c}");
    let text = prog.decompile(BASE).unwrap().text;
    checked(&prog, BASE, &text);
}

#[test]
fn an_exact_division_corrected_afterwards_truncates() {
    // MSVC: q = smulh(end - begin, M) >> 3; q += q >>> 63 (signed / 48)
    let c = c_of(|a| {
        a.mov(rcx, rsi)?; a.sub(rcx, rdi)?;
        a.mov(rax, 0x2AAA_AAAA_AAAA_AAABu64)?; a.imul(rcx)?; a.sar(rdx, 3)?;
        a.mov(rax, rdx)?; a.shr(rax, 63)?; a.add(rax, rdx)?; a.ret()
    }, None);
    assert!(body(&c).contains("/ 48") && !body(&c).contains("< 0"), "{c}");
    // the 32-bit quotient: (int)q + (q < 0) keeps its width
    let c = c_of(|a| {
        a.mov(rcx, rsi)?; a.sub(rcx, rdi)?;
        a.mov(rax, 0x2AAA_AAAA_AAAA_AAABu64)?; a.imul(rcx)?; a.sar(rdx, 3)?;
        a.mov(rax, rdx)?; a.shr(rax, 63)?; a.add(edx, eax)?; a.mov(eax, edx)?; a.ret()
    }, None);
    assert!(body(&c).contains("/ 48") && !body(&c).contains("< 0"), "{c}");
}

#[test]
fn bit_scan_of_zero_keeps_the_destination() {
    // xor eax, eax; bsf rax, rdi: 0 when rdi is 0 (not 64)
    let c = c_of(|a| { a.xor(eax, eax)?; a.bsf(rax, rdi)?; a.ret() }, None);
    assert!(body(&c).contains("? __ctz64(a1) : 0") || body(&c).contains("? 0 : __ctz64(a1)"), "{c}");
}

#[test]
fn a_register_parameter_passed_on_the_stack_is_an_argument() {
    // Win64: f(a1, a2) calls (*a1)(a1, 0, 0, 0, 7, a2): the sixth argument is
    // the second parameter, stored at [rsp+0x28]
    let c = c_of_win64(|a| {
        a.sub(rsp, 0x38)?;
        a.mov(qword_ptr(rsp + 0x28), rdx)?; a.mov(qword_ptr(rsp + 0x20), 7)?;
        a.xor(edx, edx)?; a.xor(r8d, r8d)?; a.xor(r9d, r9d)?;
        a.mov(rax, qword_ptr(rcx))?; a.call(rax)?;
        a.add(rsp, 0x38)?; a.ret()
    });
    assert!(c.contains("int64_t a2") && body(&c).contains(", a2)"), "{c}");
    // a callee-saved register pushed where the fifth argument would be is a
    // save, not an argument
    let c = c_of_win64(|a| {
        a.push(rdi)?; a.sub(rsp, 0x20)?;
        a.mov(rax, qword_ptr(rcx))?; a.mov(rdx, 3u64)?; a.mov(r8, 1u64)?; a.mov(r9, 2u64)?; a.call(rax)?;
        a.add(rsp, 0x20)?; a.pop(rdi)?; a.ret()
    });
    assert!(!c.contains("in_rdi"), "{c}");
}

#[test]
fn a_template_argument_with_a_space_keeps_the_method_name() {
    // std::ostream::_M_insert<unsigned long>(unsigned long): a possible `this`
    let p = tapetum::dec::abi::cxx_proto("_ZNSo9_M_insertImEERSoT_").unwrap();
    assert!(p.optional_this && p.params.len() == 1, "{:?}", p.params);
}

#[test]
fn division_and_remainder() {
    let c = c_of(|a| { a.mov(eax, edi)?; a.cdq()?; a.idiv(esi)?; a.ret() }, None);
    assert!(body(&c).contains("return a1 / a2;"), "{c}");
    let c = c_of(|a| { a.mov(eax, edi)?; a.cdq()?; a.idiv(esi)?; a.mov(eax, edx)?; a.ret() }, None);
    assert!(body(&c).contains("return a1 % a2;"), "{c}");
    let c = c_of(|a| { a.mov(eax, edi)?; a.xor(edx, edx)?; a.div(esi)?; a.ret() }, None);
    assert!(c.contains("uint32_t a1") && (body(&c).contains("a1 / (uint32_t)a2") || body(&c).contains("a1 / a2")), "{c}");
}

#[test]
fn shifts_and_high_byte_registers() {
    let c = c_of(|a| { a.mov(eax, edi)?; a.sar(eax, 3)?; a.ret() }, None);
    assert!(body(&c).contains("return a1 >> 3;"), "{c}");
    let c = c_of(|a| { a.mov(eax, edi)?; a.shr(eax, 3)?; a.ret() }, None);
    assert!(c.contains("uint32_t a1") && body(&c).contains("return a1 >> 3;"), "{c}");
    // ah is bits 8..15
    let c = c_of(|a| { a.mov(eax, edi)?; a.movzx(eax, ah)?; a.ret() }, None);
    assert!(body(&c).contains(">> 8"), "{c}");
}

#[test]
fn carry_from_compare_feeds_sbb() {
    // sbb eax, eax after cmp: -(a1 < a2) unsigned
    let c = c_of(|a| { a.cmp(edi, esi)?; a.sbb(eax, eax)?; a.ret() }, None);
    let b = body(&c);
    assert!(c.contains("(uint32_t a1, uint32_t a2)") && b.contains("a1 < a2") && b.contains("return -"), "{c}");
}

#[test]
fn array_sum_loop() {
    // eax = 0; for (ecx = 0; ecx < esi; ecx++) eax += rdi[ecx]
    let c = c_of(|a| {
        let mut top = a.create_label();
        let mut end = a.create_label();
        a.xor(eax, eax)?; a.xor(ecx, ecx)?;
        a.set_label(&mut top)?;
        a.cmp(ecx, esi)?; a.jge(end)?;
        a.movsxd(rdx, ecx)?;
        a.add(eax, dword_ptr(rdi + rdx * 4))?;
        a.inc(ecx)?; a.jmp(top)?;
        a.set_label(&mut end)?;
        a.ret()
    }, None);
    let b = body(&c);
    assert!(!b.contains("goto"), "{c}");
    assert!(b.contains("for (") || b.contains("while ("), "{c}");
    assert!(b.contains("[(int64_t)") || b.contains('['), "{c}");
}

#[test]
fn fields_of_a_pointer_become_a_structure() {
    // two widths at two offsets: a structure
    let c = c_of(|a| { a.mov(eax, dword_ptr(rdi + 4))?; a.add(rax, qword_ptr(rdi + 0x10))?; a.ret() }, None);
    assert!(c.contains("f_4;") && c.contains("f_10;"), "{c}");
    assert!(body(&c).contains("a1->f_4 + a1->f_10") || body(&c).contains("a1->f_10 + a1->f_4"), "{c}");
    // one width, whole elements: an array
    let c = c_of(|a| { a.mov(rax, qword_ptr(rdi + 8))?; a.add(rax, qword_ptr(rdi + 0x10))?; a.ret() }, None);
    assert!(c.contains("uint64_t *a1") && body(&c).contains("a1[1] + a1[2]"), "{c}");
}

#[test]
fn callee_prototype_drives_the_arguments() {
    // f: g(1, 2)     g: return a + b
    let mut g_at = 0;
    let c = c_of(|a| {
        let mut g = a.create_label();
        a.mov(edi, 1)?; a.mov(esi, 2)?; a.call(g)?; a.ret()?;
        a.set_label(&mut g)?;
        g_at = 0;
        a.lea(eax, dword_ptr(rdi + rsi))?; a.ret()
    }, None);
    let _ = g_at;
    assert!(body(&c).contains("(1, 2);"), "{c}");
}

#[test]
fn unsigned_to_double_idiom() {
    // (double)(uint64_t)rdi as compilers emit it
    let c = c_of(|a| {
        let mut neg = a.create_label();
        let mut done = a.create_label();
        a.test(rdi, rdi)?; a.js(neg)?;
        a.pxor(xmm0, xmm0)?; a.cvtsi2sd(xmm0, rdi)?; a.jmp(done)?;
        a.set_label(&mut neg)?;
        a.mov(rax, rdi)?; a.and(edi, 1)?; a.shr(rax, 1)?; a.or(rax, rdi)?;
        a.pxor(xmm0, xmm0)?; a.cvtsi2sd(xmm0, rax)?; a.addsd(xmm0, xmm0)?;
        a.set_label(&mut done)?;
        a.ret()
    }, None);
    assert!(body(&c).contains("(double)(uint64_t)"), "{c}");
    assert!(c.contains("double sub_1000"), "{c}");
}

#[test]
fn win64_register_and_stack_parameters() {
    let c = c_of_win64(|a| { a.mov(eax, ecx)?; a.add(eax, edx)?; a.ret() });
    assert!(c.contains("int sub_1000(int a1, int a2)") && body(&c).contains("return a1 + a2;"), "{c}");
    // the fifth parameter is at [rsp+0x28] on entry
    let c = c_of_win64(|a| { a.mov(eax, dword_ptr(rsp + 0x28))?; a.add(eax, ecx)?; a.ret() });
    assert!(c.contains("a5)") && (body(&c).contains("a5 + a1") || body(&c).contains("a1 + a5")), "{c}");
}

#[test]
fn negation_complement_and_rotation() {
    let c = c_of(|a| { a.mov(eax, edi)?; a.neg(eax)?; a.ret() }, None);
    assert!(body(&c).contains("return -a1;"), "{c}");
    let c = c_of(|a| { a.mov(eax, edi)?; a.not(eax)?; a.ret() }, None);
    assert!(body(&c).contains("return ~a1;"), "{c}");
    let c = c_of(|a| { a.mov(eax, edi)?; a.rol(eax, 5)?; a.ret() }, None);
    assert!(body(&c).contains("__rol32(a1, 5)"), "{c}");
}

#[test]
fn three_operand_multiply_and_lea_arithmetic() {
    let c = c_of(|a| { a.imul_3(eax, edi, 12)?; a.ret() }, None);
    assert!(body(&c).contains("return a1 * 12;"), "{c}");
    let c = c_of(|a| { a.lea(eax, dword_ptr(rdi + rsi * 2 + 7))?; a.ret() }, None);
    let b = body(&c);
    assert!(b.contains("a2 * 2") && b.contains("+ 7"), "{c}");
}

#[test]
fn division_by_a_constant_through_a_magic_multiplier() {
    // unsigned x / 10 as compilers emit it
    let c = c_of(|a| { a.mov(rax, rdi)?; a.mov(rdx, 0xcccccccccccccccdu64)?; a.mul(rdx)?; a.mov(rax, rdx)?; a.shr(rax, 3)?; a.ret() }, None);
    assert!(body(&c).contains("return a1 / 10;"), "{c}");
    // signed (end - begin) / 56 (pointer difference, exact)
    let c = c_of(|a| {
        a.mov(rax, rsi)?; a.sub(rax, rdi)?;
        a.mov(rdx, 0x4924924924924925u64)?; a.imul(rdx)?; a.mov(rax, rdx)?; a.sar(rax, 4)?; a.ret()
    }, None);
    assert!(body(&c).contains("/ 56;"), "{c}");
}

#[test]
fn bit_set_and_atomic_add() {
    let c = c_of(|a| { a.mov(rax, rdi)?; a.bts(rax, 5)?; a.ret() }, None);
    assert!(body(&c).contains("a1 | 0x20") || body(&c).contains("a1 | 32"), "{c}");
    // lock xadd [rdi], eax with eax = 1: the interlocked intrinsic
    let c = c_of(|a| { a.mov(eax, 1)?; a.lock().xadd(dword_ptr(rdi), eax)?; a.ret() }, None);
    assert!(body(&c).contains("_InterlockedExchangeAdd(a1, 1)"), "{c}");
}

#[test]
fn a_call_is_never_printed_twice_in_duplicated_code() {
    // if (a1) h(g(), 1); else h(g(), 2);  with the h-call block shared
    let c = c_of(|a| {
        let mut other = a.create_label(); let mut join = a.create_label();
        let mut g = a.create_label(); let mut h = a.create_label();
        a.push(rbx)?; a.test(edi, edi)?; a.je(other)?;
        a.call(g)?; a.mov(rdi, rax)?; a.mov(esi, 1)?; a.jmp(join)?;
        a.set_label(&mut other)?;
        a.call(g)?; a.mov(rdi, rax)?; a.mov(esi, 2)?;
        a.set_label(&mut join)?;
        a.call(h)?; a.pop(rbx)?; a.ret()?;
        a.set_label(&mut g)?; a.mov(eax, 7)?; a.ret()?;
        a.set_label(&mut h)?; a.lea(eax, dword_ptr(rdi + rsi))?; a.ret()
    }, None);
    let b = body(&c);
    // one call of g per path
    let named = b.matches("sub_10").count();
    let calls_g = b.lines().filter(|l| l.contains("(sub_")).count();
    assert!(calls_g <= 2 && named >= 2, "{c}");
    for l in b.lines() { assert!(l.matches("sub_").count() <= 2, "a line calls g twice: {c}"); }
}

#[test]
fn a_local_callee_that_never_writes_a_register_preserves_it() {
    // gcc's IPA register allocation: rcx survives a call to g, which only
    // writes eax; the caller returns rcx + g()
    let c = c_of(|a| {
        let mut g = a.create_label();
        a.mov(rcx, rdi)?; a.call(g)?; a.add(rax, rcx)?; a.ret()?;
        a.set_label(&mut g)?; a.mov(eax, 7)?; a.ret()
    }, None);
    let b = body(&c);
    assert!(!b.contains("__undef") && b.contains("a1"), "{c}");
}

#[test]
fn a_stack_probe_preserves_every_register() {
    // mov eax, 0x2000; call probe; sub rsp, rax: rcx still holds a1
    let c = c_of_win64(|a| {
        let mut probe = a.create_label();
        a.mov(eax, 0x2000)?; a.call(probe)?; a.sub(rsp, rax)?;
        a.mov(eax, dword_ptr(rcx + 4))?; a.add(rsp, 0x2000)?; a.ret()?;
        a.set_label(&mut probe)?; a.push(rcx)?; a.xor(ecx, ecx)?; a.pop(rcx)?; a.ret()
    });
    let b = body(&c);
    assert!(!b.contains("__undef") && b.contains("a1"), "{c}");
}

#[test]
fn a_partial_register_write_reads_as_a_byte() {
    // mov al, [rdi]; ret with the upper bytes of rax never set: a char result
    let c = c_of(|a| { a.mov(al, byte_ptr(rdi))?; a.ret() }, None);
    let b = body(&c);
    assert!(!b.contains("__undef") && !b.contains("-256"), "{c}");
}

#[test]
fn a_typed_pointer_is_not_stepped_in_bytes_by_compound_assignment() {
    // p = (uint32_t *)a1; loop: sum += *p; p += 8 bytes: never `p += 8` on a uint32_t *
    let c = c_of(|a| {
        let mut top = a.create_label(); let mut end = a.create_label();
        a.xor(eax, eax)?;
        a.set_label(&mut top)?;
        a.cmp(rdi, rsi)?; a.jae(end)?;
        a.add(eax, dword_ptr(rdi))?; a.add(rdi, 8)?; a.jmp(top)?;
        a.set_label(&mut end)?; a.ret()
    }, None);
    let b = body(&c);
    let typed = c.contains("uint32_t *a1") || c.contains("int *a1");
    assert!(!(typed && b.contains("a1 += 8")), "{c}");
}

#[test]
fn a_double_loaded_from_memory_keeps_its_bits() {
    // movsd xmm0, [rdi]; addsd xmm0, [rdi + 8]: a double sum, never an
    // integer read converted to double
    let c = c_of(|a| { a.movsd_2(xmm0, qword_ptr(rdi))?; a.addsd(xmm0, qword_ptr(rdi + 8))?; a.ret() }, None);
    let b = body(&c);
    assert!(c.contains("double f_0") || c.contains("double *a1") || b.contains("*(double *)"), "{c}");
}

#[test]
fn a_test_decided_by_the_edge_before_it_is_threaded() {
    // a1 == 4 or a1 == 0 lead to `a1 == 0x40`, false on both paths: the
    // function always returns 0
    let c = c_of(|a| {
        let mut shared = a.create_label(); let mut other = a.create_label(); let mut ret0 = a.create_label();
        a.cmp(edi, 4)?; a.jne(other)?;
        a.set_label(&mut shared)?;
        a.cmp(edi, 0x40)?; a.jne(ret0)?; a.mov(eax, 1)?; a.ret()?;
        a.set_label(&mut other)?;
        a.test(edi, edi)?; a.je(shared)?;
        a.set_label(&mut ret0)?;
        a.xor(eax, eax)?; a.ret()
    }, None);
    let b = body(&c);
    assert!(!b.contains("0x40") && !b.contains("64") && !b.contains("goto"), "{c}");
}

#[test]
fn implicit_conversions_keep_the_value() {
    // movsxd rax, esi; add rax, rdi: a sign-extended int added to a 64-bit value
    let c = c_of(|a| { a.movsxd(rax, esi)?; a.add(rax, rdi)?; a.ret() }, None);
    let b = body(&c);
    // the int parameter may be written bare only if it is declared signed
    if b.contains("a2 + a1") || b.contains("a1 + a2") { assert!(c.contains("int a2") && !c.contains("uint32_t a2"), "{c}"); }
    // mov eax, esi; add rax, rdi: zero extension, never through a signed int
    let c = c_of(|a| { a.mov(eax, esi)?; a.add(rax, rdi)?; a.ret() }, None);
    let b = body(&c);
    if b.contains("a2 + a1") || b.contains("a1 + a2") { assert!(c.contains("uint32_t a2"), "{c}"); }
}

#[test]
fn indexed_loads_and_compound_stores_through_typed_pointers() {
    // mov eax, [rdi + rsi*4]: a1[a2] with a1 a pointer to 4-byte elements
    let c = c_of(|a| { a.mov(eax, dword_ptr(rdi + rsi * 4))?; a.ret() }, None);
    assert!(body(&c).contains("a1[a2]") && (c.contains("int *a1") || c.contains("uint32_t *a1")), "{c}");
    // add qword [rdi + 8], 5 twice through the same pointer: a compound store
    let c = c_of(|a| { a.add(qword_ptr(rdi + 8), 5)?; a.mov(eax, dword_ptr(rdi))?; a.ret() }, None);
    let b = body(&c);
    assert!(b.contains("+= 5"), "{c}");
}

#[test]
fn wide_string_literals_in_windows_code() {
    // lea rcx, [rip + "x.exe" in UTF-16]; call a callee reading it: L"x.exe"
    let mut a = CodeAssembler::new(64).unwrap();
    let mut g = a.create_label();
    let mut data = a.create_label();
    a.lea(rcx, qword_ptr(data)).unwrap();
    a.call(g).unwrap();
    a.ret().unwrap();
    a.set_label(&mut g).unwrap();
    a.movzx(eax, word_ptr(rcx)).unwrap();
    a.ret().unwrap();
    let code_len = a.assemble(BASE).unwrap().len();
    a.db(&vec![0xcc; 0x1000 - code_len]).unwrap();
    a.set_label(&mut data).unwrap();
    let wide: Vec<u8> = "x.exe".encode_utf16().flat_map(|c| c.to_le_bytes()).chain([0, 0]).collect();
    a.db(&wide).unwrap();
    let mapped = a.assemble(BASE).unwrap();
    std::env::set_var("REA_DEC_VALIDATE", "1");
    let img = Image { architecture: Some("x64".into()), path: "fixture.bin".into(), image_base: BASE, entry: BASE,
        sections: vec![
            Section { name: ".text".into(), va_start: BASE, va_end: BASE + code_len as u64, executable: true, file_offset: 0 },
            Section { name: ".rdata".into(), va_start: BASE + 0x1000, va_end: BASE + 0x1000 + wide.len() as u64, executable: false, file_offset: 0x1000 },
        ],
        exports: vec![], imports: vec![], data: mapped.clone(), mapped, is_pe: true, symbols: Vec::new() };
    let an = Analysis::run(&img);
    let prog = Program::new(&img, an, BTreeMap::new());
    let c = prog.decompile(BASE).unwrap().text;
    assert!(c.contains("L\"x.exe\""), "{c}");
}

#[test]
fn sign_bit_tests_read_as_comparisons() {
    // shr eax, 31: a1 < 0 ; shr eax, 31 + xor al, 1: a1 >= 0
    let c = c_of(|a| { a.mov(eax, edi)?; a.shr(eax, 31)?; a.ret() }, None);
    assert!(body(&c).contains("a1 < 0"), "{c}");
    let c = c_of(|a| { a.mov(eax, edi)?; a.shr(eax, 31)?; a.xor(al, 1)?; a.movzx(eax, al)?; a.ret() }, None);
    assert!(body(&c).contains("a1 >= 0"), "{c}");
}

#[test]
fn a_counted_loop_with_an_early_exit_is_a_do_while() {
    // mov r9, rsi; l: movzx eax, byte [rdi]; inc rdi; test eax, eax; jne out;
    // sub r9, 1; jne l; out: ret  (the exit test reads the decremented counter)
    let c = c_of(|a| {
        let mut l = a.create_label(); let mut out = a.create_label();
        a.mov(r9, rsi)?;
        a.set_label(&mut l)?;
        a.movzx(eax, byte_ptr(rdi))?; a.inc(rdi)?; a.test(eax, eax)?; a.jne(out)?;
        a.sub(r9, 1)?; a.jne(l)?;
        a.set_label(&mut out)?;
        a.ret()
    }, None);
    let b = body(&c);
    assert!(!b.contains("while (1)") && !b.contains("goto"), "{c}");
}

#[test]
fn a_pointer_walk_reads_as_a_for_loop() {
    // l: mov rax, [rdi]; cmp byte [rax + 0x19], 0; jne out; mov rdi, rax; jmp l
    // out: mov rax, rdi; ret   (the last node before a marked one)
    let c = c_of(|a| {
        let mut l = a.create_label(); let mut out = a.create_label();
        a.set_label(&mut l)?;
        a.mov(rax, qword_ptr(rdi))?; a.cmp(byte_ptr(rax + 0x19), 0)?; a.jne(out)?;
        a.mov(rdi, rax)?; a.jmp(l)?;
        a.set_label(&mut out)?;
        a.mov(rax, rdi)?; a.ret()
    }, None);
    let b = body(&c);
    assert!(b.contains("for (") && !b.contains("while (1)") && !b.contains("goto"), "{c}");
}

#[test]
fn nested_search_loops_read_as_two_for_loops() {
    // for (i = 0; i < n; ++i) for (j = 0; j < n; ++j) if (i * j == k) return i; return -1;
    let c = c_of(|a| {
        let mut o = a.create_label(); let mut i = a.create_label(); let mut found = a.create_label(); let mut next = a.create_label(); let mut none = a.create_label();
        a.xor(r8d, r8d)?;
        a.set_label(&mut o)?; a.cmp(r8d, esi)?; a.jge(none)?; a.xor(r9d, r9d)?;
        a.set_label(&mut i)?; a.cmp(r9d, esi)?; a.jge(next)?;
        a.mov(eax, r8d)?; a.imul_2(eax, r9d)?; a.cmp(eax, edx)?; a.je(found)?; a.inc(r9d)?; a.jmp(i)?;
        a.set_label(&mut next)?; a.inc(r8d)?; a.jmp(o)?;
        a.set_label(&mut found)?; a.mov(eax, r8d)?; a.ret()?;
        a.set_label(&mut none)?; a.mov(eax, -1)?; a.ret()
    }, None);
    let b = body(&c);
    assert!(b.matches("for (").count() == 2 && b.contains("return -1;") && !b.contains("while (1)") && !b.contains("goto"), "{c}");
}

#[test]
fn a_loop_entered_in_the_middle_keeps_both_paths() {
    // eax = 0; if (a1) goto l1 else goto l2; l1: eax += 1; l2: eax += 2; if (eax < a2) goto l1
    let c = c_of(|a| {
        let mut l1 = a.create_label(); let mut l2 = a.create_label();
        a.xor(eax, eax)?; a.test(edi, edi)?; a.je(l2)?;
        a.set_label(&mut l1)?; a.add(eax, 1)?;
        a.set_label(&mut l2)?; a.add(eax, 2)?; a.cmp(eax, esi)?; a.jl(l1)?;
        a.ret()
    }, None);
    let b = body(&c);
    // the +1 runs before the first +2 only when a1 != 0
    assert!(b.contains("if (a1)") && b.contains("+= 2"), "{c}");
}

#[test]
fn signed_division_by_a_power_of_two() {
    // MSVC: cdq; and edx, 7; add eax, edx; sar eax, 3
    let c = c_of(|a| { a.mov(eax, edi)?; a.cdq()?; a.and(edx, 7)?; a.add(eax, edx)?; a.sar(eax, 3)?; a.ret() }, None);
    assert!(body(&c).contains("a1 / 8"), "{c}");
    // gcc: lea eax, [rdi + 7]; test edi, edi; cmovns eax, edi; sar eax, 3
    let c = c_of(|a| { a.lea(eax, dword_ptr(rdi + 7))?; a.test(edi, edi)?; a.cmovns(eax, edi)?; a.sar(eax, 3)?; a.ret() }, None);
    assert!(body(&c).contains("a1 / 8"), "{c}");
    // x / 2: mov eax, edi; shr eax, 31; add eax, edi; sar eax, 1
    let c = c_of(|a| { a.mov(eax, edi)?; a.shr(eax, 31)?; a.add(eax, edi)?; a.sar(eax, 1)?; a.ret() }, None);
    assert!(body(&c).contains("a1 / 2"), "{c}");
}

#[test]
fn absolute_value_and_signed_remainder_idioms() {
    // cdq; xor eax, edx; sub eax, edx: |a1|
    let c = c_of(|a| { a.mov(eax, edi)?; a.cdq()?; a.xor(eax, edx)?; a.sub(eax, edx)?; a.ret() }, None);
    assert!(body(&c).contains("a1 < 0 ? -a1 : a1"), "{c}");
    // gcc: a1 % 8
    let c = c_of(|a| { a.mov(edx, edi)?; a.sar(edx, 31)?; a.shr(edx, 29)?; a.lea(eax, dword_ptr(rdi + rdx))?; a.and(eax, 7)?; a.sub(eax, edx)?; a.ret() }, None);
    assert!(body(&c).contains("a1 % 8"), "{c}");
    // MSVC: cdq; xor eax, edx; sub eax, edx; and eax, 7; xor eax, edx; sub eax, edx
    let c = c_of(|a| { a.mov(eax, edi)?; a.cdq()?; a.xor(eax, edx)?; a.sub(eax, edx)?; a.and(eax, 7)?; a.xor(eax, edx)?; a.sub(eax, edx)?; a.ret() }, None);
    assert!(body(&c).contains("a1 % 8"), "{c}");
}

#[test]
fn a_carry_mask_reads_as_a_choice() {
    // neg edi; sbb eax, eax; and eax, 8; inc eax: a1 ? 9 : 1
    let c = c_of(|a| { a.neg(edi)?; a.sbb(eax, eax)?; a.and(eax, 8)?; a.inc(eax)?; a.ret() }, None);
    let b = body(&c);
    assert!(b.contains("? 9 : 1"), "{c}");
}

#[test]
fn the_vtable_register_of_a_virtual_call_is_not_an_argument() {
    // mov rbx, rdi; mov rdx, [rbx]; mov rdi, rbx; call [rdx + 0x40]: one argument, the object
    let c = c_of(|a| {
        a.push(rbx)?; a.mov(rbx, rdi)?; a.mov(rdx, qword_ptr(rbx))?; a.mov(rdi, rbx)?; a.call(qword_ptr(rdx + 0x40))?; a.pop(rbx)?; a.ret()
    }, None);
    let b = body(&c);
    assert!(!b.contains("__undef") && b.contains("(a1)"), "{c}");
}

#[test]
fn flags_set_on_two_paths_fold_into_one_comparison() {
    // test edx, edx; je b; cmp edi, esi; jmp j; b: cmp edi, ecx; j: setl al
    let c = c_of(|a| {
        let mut b = a.create_label(); let mut j = a.create_label();
        a.test(edx, edx)?; a.je(b)?; a.cmp(edi, esi)?; a.jmp(j)?;
        a.set_label(&mut b)?; a.cmp(edi, ecx)?;
        a.set_label(&mut j)?; a.setl(al)?; a.movzx(eax, al)?; a.ret()
    }, None);
    let b = body(&c);
    assert!(!b.contains("__flags") && !b.contains("__cc_") && b.contains("a1 <"), "{c}");
}

#[test]
fn the_address_of_a_field_reads_as_such() {
    // f(&a1->f_8) with a1 a structure (fields at 0, 8, 0xc)
    let c = c_of(|a| {
        let mut g = a.create_label();
        a.push(rbx)?; a.mov(rbx, rdi)?;
        a.mov(rax, qword_ptr(rbx))?; a.add(eax, dword_ptr(rbx + 0xc))?; a.mov(dword_ptr(rbx + 8), eax)?;
        a.lea(rdi, qword_ptr(rbx + 8))?; a.call(g)?;
        a.pop(rbx)?; a.ret()?;
        a.set_label(&mut g)?; a.mov(eax, dword_ptr(rdi))?; a.ret()
    }, None);
    let b = body(&c);
    assert!(b.contains("&a1->f_8") && b.contains("a1->f_c"), "{c}");
}

#[test]
fn a_64_bit_sum_of_32_bit_values_keeps_one_widening() {
    // mov eax, edi; mov ecx, esi; mov edx, edx; add rax, rcx; add rax, rdx: 64-bit sum
    let c = c_of(|a| { a.mov(eax, edi)?; a.mov(ecx, esi)?; a.mov(edx, edx)?; a.add(rax, rcx)?; a.add(rax, rdx)?; a.ret() }, None);
    let b = body(&c);
    // never a 32-bit sum (it would wrap): one operand stays 64-bit
    assert!(b.contains("(uint64_t)") && b.matches("(uint64_t)").count() == 1, "{c}");
}

#[test]
fn a_three_way_byte_comparison_through_sbb() {
    // cmp dil, sil; sbb eax, eax; sbb eax, -1: a1 < a2 ? -1 : 1 (unsigned bytes)
    let c = c_of(|a| { a.cmp(dil, sil)?; a.sbb(eax, eax)?; a.sbb(eax, -1)?; a.ret() }, None);
    let b = body(&c);
    assert!(!b.contains("__flags") && !b.contains("__cc_") && b.contains("? -1 : 1"), "{c}");
}

#[test]
fn a_long_or_chain_prints_in_linear_time() {
    // diff |= a[i] ^ b[i] unrolled 48 times (constant-time comparison): each
    // operand must be printed once, not twice per level
    let t = std::time::Instant::now();
    let c = c_of(|a| {
        a.movzx(eax, byte_ptr(rdi))?; a.xor(al, byte_ptr(rsi))?;
        for i in 1..48 {
            a.movzx(ecx, byte_ptr(rdi + i))?; a.xor(cl, byte_ptr(rsi + i))?; a.or(eax, ecx)?;
        }
        a.ret()
    }, None);
    assert!(t.elapsed().as_secs() < 10 && c.contains("^"), "{c}");
}

#[test]
fn a_walk_keeps_the_previous_node_when_it_is_read_after_the_loop() {
    // l: mov rax, [rdi]; inc ecx; cmp byte [rax + 0x19], 0; jne out; mov rdi, rax; jmp l
    // out: mov rax, rdi; ret   (the node before the marked one is returned)
    let c = c_of(|a| {
        let mut l = a.create_label(); let mut out = a.create_label();
        a.xor(ecx, ecx)?;
        a.set_label(&mut l)?;
        a.mov(rax, qword_ptr(rdi))?; a.inc(ecx)?; a.mov(qword_ptr(rsi), rcx)?; a.cmp(byte_ptr(rax + 0x19), 0)?; a.jne(out)?;
        a.mov(rdi, rax)?; a.jmp(l)?;
        a.set_label(&mut out)?;
        a.mov(rax, rdi)?; a.ret()
    }, None);
    let b = body(&c);
    // rotated, the loop would leave with a1 already moved to the marked node
    assert!(b.contains("a1 = v2;") && b.contains("if (v2->f_19)") && b.contains("return a1;"), "{c}");
    // the marked node itself is returned: nothing keeps the previous one
    let c = c_of(|a| {
        let mut l = a.create_label(); let mut out = a.create_label();
        a.xor(ecx, ecx)?;
        a.set_label(&mut l)?;
        a.mov(rax, qword_ptr(rdi))?; a.inc(ecx)?; a.mov(qword_ptr(rsi), rcx)?; a.cmp(byte_ptr(rax + 0x19), 0)?; a.jne(out)?;
        a.mov(rdi, rax)?; a.jmp(l)?;
        a.set_label(&mut out)?;
        a.ret()
    }, None);
    let b = body(&c);
    assert!(!b.contains("while (1)") && !b.contains("goto"), "{c}");
}

#[test]
fn flags_of_different_operations_meeting_at_one_test() {
    // if (a3) { test edi, esi } else { cmp edi, esi }; sete al; ret
    let c = c_of(|a| {
        let mut other = a.create_label(); let mut join = a.create_label();
        a.test(edx, edx)?; a.je(other)?;
        a.test(edi, esi)?; a.jmp(join)?;
        a.set_label(&mut other)?; a.cmp(edi, esi)?;
        a.set_label(&mut join)?; a.sete(al)?; a.ret()
    }, None);
    let b = body(&c);
    assert!(!b.contains("__flags_") && !b.contains("__cc_") && b.contains("(a1 & a2) == 0") && b.contains("a1 == a2"), "{c}");
}

#[test]
fn an_unsigned_multiplication_overflow_test() {
    // mov eax, 0x38; mul rdi; mov rcx, -1; cmovo rax, rcx; ret  (new[] size)
    let c = c_of(|a| {
        a.mov(eax, 0x38)?; a.mul(rdi)?; a.mov(rcx, -1i64)?; a.cmovo(rax, rcx)?; a.ret()
    }, None);
    let b = body(&c);
    let k = format!("{:#x}", u64::MAX / 0x38);
    assert!(!b.contains("__flags_") && !b.contains("__cc_") && b.contains(&format!("a1 > {k}")), "{c}");
}

#[test]
fn carry_zero_and_overflow_conditions_of_an_addition() {
    // add edi, esi; setbe al; ret   (CF | ZF)  and  add edi, esi; seto al; ret
    let c = c_of(|a| { a.add(edi, esi)?; a.setbe(al)?; a.movzx(eax, al)?; a.ret() }, None);
    let b = body(&c);
    assert!(!b.contains("__flags_") && !b.contains("__cc_") && b.contains("v1 < a1 || !v1"), "{c}");
    let c = c_of(|a| { a.add(edi, esi)?; a.seto(al)?; a.movzx(eax, al)?; a.ret() }, None);
    let b = body(&c);
    assert!(!b.contains("__flags_") && !b.contains("__cc_") && b.contains("^") && b.contains("< 0"), "{c}");
}

#[test]
fn an_implicit_register_result_of_a_vector_instruction_is_kept() {
    // pcmpistri xmm0, xmm1, 0x0c writes ecx (the index): mov eax, ecx; ret
    let c = c_of(|a| { a.pcmpistri(xmm0, xmm1, 0x0c)?; a.mov(eax, ecx)?; a.ret() }, None);
    let b = body(&c);
    assert!(b.contains("pcmpistri") && !b.contains("return a4") && !b.contains("__undef"), "{c}");
}

#[test]
fn byte_comparisons_keep_their_constant_in_range() {
    // a byte widens to int in C: 0xd4 against an unsigned byte is not -44
    let c = c_of(|a| { a.cmp(byte_ptr(rdi), 0xd4u32 as i32)?; a.sete(al)?; a.ret() }, None);
    let b = body(&c);
    assert!(c.contains("uint8_t") && b.contains("== 0xd4") && !b.contains("-44"), "{c}");
    // the same test on a `char` (signed on x86) keeps -44
    let c = c_of(|a| { a.cmp(dil, 0xd4u32 as i32)?; a.sete(al)?; a.ret() }, None);
    assert!(c.contains("char a1") && body(&c).contains("a1 == -44"), "{c}");
    let c = c_of(|a| { a.cmp(dil, -1)?; a.setbe(al)?; a.ret() }, None);
    let b = body(&c);
    assert!(!b.contains("<= -1"), "{c}");
    // a signed byte compared with a negative constant
    let c = c_of(|a| { a.cmp(dil, 0xd4u32 as i32)?; a.setl(al)?; a.ret() }, None);
    let b = body(&c);
    assert!(b.contains("-44") && !b.contains("0xd4"), "{c}");
}

#[test]
fn byte_arithmetic_is_truncated_where_c_would_widen_it() {
    // (uint8_t)(c + 0x30) <= 9: in C `*a1 + 0x30` is an int, always > 9
    let c = c_of(|a| { a.mov(al, byte_ptr(rdi))?; a.add(al, 0x30)?; a.cmp(al, 9)?; a.setbe(al)?; a.ret() }, None);
    assert!(body(&c).contains("(uint8_t)(*a1 + 0x30) <= 9"), "{c}");
    // widened after the sum, and halved: the carry out of the byte is lost
    let c = c_of(|a| { a.mov(al, byte_ptr(rdi))?; a.add(al, byte_ptr(rsi))?; a.movzx(eax, al)?; a.add(eax, edx)?; a.ret() }, None);
    assert!(body(&c).contains("(uint8_t)(*a1 + *a2)"), "{c}");
    let c = c_of(|a| { a.mov(al, byte_ptr(rdi))?; a.add(al, byte_ptr(rsi))?; a.shr(al, 1)?; a.movzx(eax, al)?; a.add(eax, edx)?; a.ret() }, None);
    assert!(body(&c).contains("(uint8_t)(*a1 + *a2) >> 1"), "{c}");
    // stored into a byte: the conversion truncates, no cast
    let c = c_of(|a| { a.mov(al, byte_ptr(rdi))?; a.add(al, 0x30)?; a.mov(byte_ptr(rsi), al)?; a.ret() }, None);
    assert!(body(&c).contains("v1 = *a1 + 0x30;"), "{c}");
}

#[test]
fn an_inverted_loop_with_its_exit_first_is_a_while() {
    // cmp byte [rdi+0x19], 0; jne out; l: add rsi, [rdi+8]; mov rdi, [rdi];
    // cmp byte [rdi+0x19], 0; je l; out: mov rax, rsi; ret
    let c = c_of(|a| {
        let mut l = a.create_label(); let mut out = a.create_label();
        a.cmp(byte_ptr(rdi + 0x19), 0)?; a.jne(out)?;
        a.set_label(&mut l)?;
        a.add(rsi, qword_ptr(rdi + 8))?; a.mov(rdi, qword_ptr(rdi))?;
        a.cmp(byte_ptr(rdi + 0x19), 0)?; a.je(l)?;
        a.set_label(&mut out)?;
        a.mov(rax, rsi)?; a.ret()
    }, None);
    let b = body(&c);
    assert!(b.contains("while (!a1->f_19)") && !b.contains("do {") && b.matches("return").count() == 1, "{c}");
}

#[test]
fn a_search_loop_leaving_by_goto_breaks_and_tests_again() {
    // l: test rdi, rdi; je missing; cmp [rdi], esi; je found; mov rdi, [rdi+8]; jmp l
    // missing: mov rdi, rdx; mov [rdi], esi; found: mov eax, [rdi+0x10]; ret
    let c = c_of(|a| {
        let mut l = a.create_label(); let mut missing = a.create_label(); let mut found = a.create_label();
        a.set_label(&mut l)?;
        a.test(rdi, rdi)?; a.je(missing)?;
        a.cmp(dword_ptr(rdi), esi)?; a.je(found)?;
        a.mov(rdi, qword_ptr(rdi + 8))?; a.jmp(l)?;
        a.set_label(&mut missing)?;
        a.mov(rdi, rdx)?; a.mov(dword_ptr(rdi), esi)?;
        a.set_label(&mut found)?;
        // long enough not to be copied into each path
        for k in 0..6 { a.mov(dword_ptr(rcx + 4 * k), esi)?; }
        a.mov(eax, dword_ptr(rdi + 0x10))?; a.ret()
    }, None);
    let b = body(&c);
    assert!(!b.contains("goto") && b.contains("break;") && b.contains("if (!a1)"), "{c}");
    // the test's variable moves before the goto: testing it again after the
    // loop would take a match on the last node for a miss
    let c = c_of(|a| {
        let mut l = a.create_label(); let mut missing = a.create_label(); let mut found = a.create_label();
        a.set_label(&mut l)?;
        a.test(rdi, rdi)?; a.je(missing)?;
        a.mov(rdi, qword_ptr(rdi + 8))?;
        a.cmp(dword_ptr(rdi), esi)?; a.je(found)?;
        a.mov(dword_ptr(rcx + 0x40), esi)?; a.jmp(l)?;
        a.set_label(&mut missing)?;
        a.mov(rdi, rdx)?; a.mov(dword_ptr(rdi), esi)?;
        a.set_label(&mut found)?;
        for k in 0..6 { a.mov(dword_ptr(rcx + 4 * k), esi)?; }
        a.mov(eax, dword_ptr(rdi + 0x10))?; a.ret()
    }, None);
    let b = body(&c);
    assert!(!b.contains("
    if (!a1) {"), "{c}");
}

#[test]
fn float_tests_keep_their_meaning_for_nan() {
    // gcc `return a == b;`: ucomisd; setnp al; cmovne eax, 0
    let c = c_of(|a| { a.xor(eax, eax)?; a.ucomisd(xmm0, xmm1)?; a.setnp(al)?; a.mov(edx, 0)?; a.cmovne(eax, edx)?; a.ret() }, None);
    assert!(body(&c).contains("return a1 == a2;"), "{c}");
    // `if (a > b) body`: comisd; jbe skip skips on NaN too, `a <= b` would not
    let c = c_of(|a| { let mut s = a.create_label(); a.comisd(xmm0, xmm1)?; a.jbe(s)?; a.mov(dword_ptr(rdi), 1)?; a.set_label(&mut s)?; a.ret() }, None);
    let b = body(&c);
    assert!(b.contains("a2 > a3") && !b.contains("a2 <= a3"), "{c}");
    // sete alone is true for NaN
    let c = c_of(|a| { a.ucomisd(xmm0, xmm1)?; a.sete(al)?; a.ret() }, None);
    assert!(body(&c).contains("a1 == a2 || __isunordered(a1, a2)"), "{c}");
    // jp + jne to the same place: C's `!=` (true for NaN)
    let c = c_of(|a| { let mut ne = a.create_label(); a.ucomisd(xmm0, xmm1)?; a.jp(ne)?; a.jne(ne)?; a.mov(eax, 1)?; a.ret()?; a.set_label(&mut ne)?; a.mov(eax, 2)?; a.ret() }, None);
    assert!(body(&c).contains("__isunordered(a1, a2)"), "{c}");
}

#[test]
fn bit_test_index_wraps_at_the_width() {
    // bt edi, esi: bit (esi mod 32) of edi
    let c = c_of(|a| { a.bt(edi, esi)?; a.setb(al)?; a.ret() }, None);
    assert!(body(&c).contains("& 0x1f"), "{c}");
    // bt [rdi], esi addresses a bit string beyond the dword: not a shift
    let c = c_of(|a| { a.bt(dword_ptr(rdi), esi)?; a.setb(al)?; a.ret() }, None);
    assert!(!body(&c).contains(">>"), "{c}");
}

#[test]
fn signed_division_by_a_constant() {
    // MSVC, 64 and 32 bits: q = mulh(x, M) >> 2; q + (q >>> (n-1))
    let c = c_of(|a| { a.mov(rax, 0x6666666666666667u64)?; a.imul(rdi)?; a.sar(rdx, 2)?; a.mov(rax, rdx)?; a.shr(rax, 63)?; a.add(rax, rdx)?; a.ret() }, None);
    assert!(body(&c).contains("return a1 / 10;"), "{c}");
    let c = c_of(|a| { a.mov(eax, 0x66666667)?; a.imul(edi)?; a.sar(edx, 2)?; a.mov(eax, edx)?; a.shr(eax, 31)?; a.add(eax, edx)?; a.ret() }, None);
    assert!(body(&c).contains("return a1 / 10;"), "{c}");
    // gcc, 64 bits: q - (x >> 63)
    let c = c_of(|a| { a.mov(rdx, 0x6666666666666667u64)?; a.mov(rax, rdi)?; a.imul(rdx)?; a.mov(rax, rdx)?; a.sar(rax, 2)?; a.sar(rdi, 63)?; a.sub(rax, rdi)?; a.ret() }, None);
    assert!(body(&c).contains("return a1 / 10;"), "{c}");
    // gcc, 32 bits: (int)((int64_t)x * M >> 34) - (x >> 31)
    let c = c_of(|a| { a.movsxd(rax, edi)?; a.sar(edi, 31)?; a.imul_3(rax, rax, 0x66666667)?; a.sar(rax, 34)?; a.sub(eax, edi)?; a.ret() }, None);
    assert!(body(&c).contains("return a1 / 10;"), "{c}");
    // a 33-bit magic: (mulh(x, M) + x) >> 2, MSVC's x / 7
    let c = c_of(|a| { a.mov(eax, 0x92492493u32 as i32)?; a.imul(edi)?; a.add(edx, edi)?; a.sar(edx, 2)?; a.mov(eax, edx)?; a.shr(eax, 31)?; a.add(eax, edx)?; a.ret() }, None);
    assert!(body(&c).contains("return a1 / 7;"), "{c}");
    // a 64-bit quotient corrected at 32 bits: (int)(x / 60)
    let c = c_of(|a| { a.mov(rax, 0x8888888888888889u64)?; a.imul(rdi)?; a.add(rdx, rdi)?; a.sar(rdx, 5)?; a.mov(rax, rdx)?; a.shr(rax, 63)?; a.add(eax, edx)?; a.ret() }, None);
    assert!(body(&c).contains("a1 / 60"), "{c}");
    // not a magic: left as it is
    let c = c_of(|a| { a.mov(rax, 0x6666666666660001u64)?; a.imul(rdi)?; a.sar(rdx, 2)?; a.mov(rax, rdx)?; a.shr(rax, 63)?; a.add(rax, rdx)?; a.ret() }, None);
    assert!(!body(&c).contains(" / "), "{c}");
}

#[test]
fn printed_c_types_follow_c_conversions() {
    // a float converted to int is an int, not float bits
    let c = c_of(|a| { a.cvttsd2si(eax, xmm0)?; a.add(eax, 1)?; a.ret() }, None);
    assert!(body(&c).contains("return (int)a1 + 1;"), "{c}");
    // cvtsi2sd reads its integer signed
    let c = c_of(|a| { a.cvtsi2sd(xmm0, dword_ptr(rdi))?; a.ret() }, None);
    assert!(body(&c).contains("(double)(int)*a1"), "{c}");
    // a byte sum compared for equality: truncated, constant in range
    let c = c_of(|a| { a.mov(al, byte_ptr(rdi))?; a.add(al, 0x30)?; a.cmp(al, 0xd4u32 as i32)?; a.sete(al)?; a.ret() }, None);
    assert!(body(&c).contains("(uint8_t)(*a1 + 0x30) == 0xd4"), "{c}");
    // int + unsigned is unsigned in C: the arithmetic shift and the sign test need int
    let c = c_of(|a| { a.mov(eax, edi)?; a.add(eax, dword_ptr(rsi))?; a.sar(eax, 1)?; a.ret() }, None);
    assert!(body(&c).contains("(int)(a1 + *a2) >> 1"), "{c}");
    let c = c_of(|a| { a.mov(eax, edi)?; a.add(eax, dword_ptr(rsi))?; a.test(eax, eax)?; a.setl(al)?; a.ret() }, None);
    assert!(body(&c).contains("(int)(a1 + *a2) < 0"), "{c}");
    // an index added on the left of a typed pointer is not scaled twice
    let c = c_of(|a| { a.lea(rax, qword_ptr(rsi * 4))?; a.add(rax, rdi)?; a.mov(eax, dword_ptr(rax))?; a.add(eax, dword_ptr(rdi + 4))?; a.ret() }, None);
    assert!(!body(&c).contains("a2 * 4 + a1"), "{c}");
    // a signed quotient compared unsigned
    let c = c_of(|a| { a.mov(eax, dword_ptr(rdi))?; a.cdq()?; a.idiv(esi)?; a.cmp(eax, 5)?; a.setb(al)?; a.ret() }, None);
    assert!(body(&c).contains("(uint32_t)((int)*a1 / a2) < 5"), "{c}");
}

#[test]
fn a_zero_extension_stays_where_c_would_compute_narrow() {
    // (uint64_t)x | -256: in 32 bits the mask's upper half would be lost
    let c = c_of(|a| { a.mov(eax, dword_ptr(rdi))?; a.or(rax, -256)?; a.ret() }, None);
    assert!(body(&c).contains("(uint64_t)*a1 | -256"), "{c}");
    // a 64-bit shift count on a zero-extended value (32 or more is UB in 32 bits)
    let c = c_of(|a| { a.mov(eax, dword_ptr(rdi))?; a.mov(ecx, esi)?; a.shr(rax, cl)?; a.ret() }, None);
    assert!(body(&c).contains("(uint64_t)*a1 >>"), "{c}");
    // a mask within 32 bits keeps the plain form
    let c = c_of(|a| { a.mov(eax, dword_ptr(rdi))?; a.and(rax, 0xff0)?; a.ret() }, None);
    assert!(body(&c).contains("*a1 & 0xff0"), "{c}");
}

#[test]
fn overlapping_stack_accesses_are_one_object() {
    // movups [rsp], xmm0; (address escapes); mov rax, [rsp+8]: the high half
    // of the 16 bytes, not a variable of its own
    let c = c_of(|a| {
        a.sub(rsp, 0x28)?;
        a.movups(xmmword_ptr(rsp), xmm0)?;
        a.lea(rax, qword_ptr(rsp))?; a.mov(qword_ptr(rdi), rax)?;
        a.mov(rax, qword_ptr(rsp + 8))?;
        a.add(rsp, 0x28)?; a.ret()
    }, None);
    // the 16-byte object is a vector: its high half is element 1
    assert!(c.contains("var_28[1]") && !c.contains("var_20;"), "{c}");
}

#[test]
fn an_int_made_from_float_math_is_the_result() {
    // int f(double x) { return (int)(x + x); }: xmm0 still holds a float
    let c = c_of(|a| { a.addsd(xmm0, xmm0)?; a.cvttsd2si(eax, xmm0)?; a.ret() }, None);
    assert!(c.contains("int sub_1000(double a1)") && body(&c).contains("return (int)(a1 + a1);"), "{c}");
    // the float computed last is the result, eax a leftover
    let c = c_of(|a| { a.mulsd(xmm0, xmm0)?; a.mov(eax, 1)?; a.addsd(xmm0, xmm1)?; a.ret() }, None);
    assert!(c.contains("double sub_1000(double a1, double a2)"), "{c}");
}

#[test]
fn a_system_call_returns_in_rax() {
    // mov eax, 39; syscall; ret: getpid's result, not 39
    let c = c_of(|a| { a.mov(eax, 39)?; a.syscall()?; a.ret() }, None);
    let b = body(&c);
    assert!(!b.contains("return 0x27") && b.contains("reads 0x27") && c.contains("sub_1000(void)"), "{c}");
}

#[test]
fn instruction_corner_cases() {
    // minsd: the second operand for NaN and for -0 / +0 (fmin would differ)
    let c = c_of(|a| { a.minsd(xmm0, xmm1)?; a.ret() }, None);
    assert!(body(&c).contains("a1 < a2 ? a1 : a2"), "{c}");
    let c = c_of(|a| { a.maxsd(xmm0, xmm1)?; a.ret() }, None);
    assert!(body(&c).contains("a1 > a2 ? a1 : a2"), "{c}");
    // mul r/m8 sets OF: al * 2 overflows above 0x7f
    let c = c_of(|a| { a.xor(ecx, ecx)?; a.mov(al, byte_ptr(rdi))?; a.mov(cl, 2)?; a.mul(cl)?; a.seto(dl)?; a.mov(eax, edx)?; a.ret() }, None);
    assert!(body(&c).contains("*a1 > 0x7f"), "{c}");
    // pblendvb reads xmm0 as its mask: opaque, not a two-operand blend
    let c = c_of(|a| { a.movaps(xmm0, xmm2)?; a.pblendvb(xmm1, xmm3)?; a.movaps(xmm0, xmm1)?; a.ret() }, None);
    assert!(body(&c).contains("__asm__(\"pblendvb"), "{c}");
    // a rotate keeps ZF: je after rol tests the earlier `test`
    let c = c_of(|a| { let mut l = a.create_label(); a.test(edi, edi)?; a.rol(esi, 1)?; a.je(l)?; a.mov(dword_ptr(rdx), esi)?; a.set_label(&mut l)?; a.ret() }, None);
    assert!(body(&c).contains("if (!a1)"), "{c}");
    // jrcxz tests rcx, loop decrements it
    let c = c_of(|a| { let mut l = a.create_label(); a.mov(rcx, rdi)?; a.cmp(esi, edx)?; a.jrcxz(l)?; a.mov(dword_ptr(r8), 1)?; a.set_label(&mut l)?; a.ret() }, None);
    assert!(body(&c).contains("if (!a1)"), "{c}");
    let c = c_of(|a| { let mut l = a.create_label(); a.mov(ecx, edi)?; a.xor(eax, eax)?; a.set_label(&mut l)?; a.add(eax, 3)?; a.loop_(l)?; a.ret() }, None);
    let b = body(&c);
    assert!(b.contains("--v1;") && b.contains("while (v1)"), "{c}");
    // pop [mem] stores the popped value
    let c = c_of(|a| { a.push(rsi)?; a.pop(qword_ptr(rdi))?; a.ret() }, None);
    assert!(body(&c).contains("*a1 = a2;"), "{c}");
}

#[test]
fn bits_moved_through_the_stack_stay_bits() {
    // mov [rsp-8], rdi; movsd xmm0, [rsp-8]: the integer's bits as a double
    let c = c_of(|a| { a.mov(qword_ptr(rsp - 8), rdi)?; a.movsd_2(xmm0, qword_ptr(rsp - 8))?; a.addsd(xmm0, xmm0)?; a.ret() }, None);
    let b = body(&c);
    assert!(b.contains("*(double *)&var_8") && !b.contains("(double)a1"), "{c}");
    // 1 << n on 64 bits: the constant is not an int
    let c = c_of(|a| { a.mov(ecx, edi)?; a.mov(eax, 1)?; a.shl(rax, cl)?; a.ret() }, None);
    assert!(body(&c).contains("1ULL <<"), "{c}");
}

#[test]
fn a_local_function_named_like_a_library_one_keeps_its_own_prototype() {
    // log(int) defined here: mov edi, 3; call log; add eax, 1; ret
    std::env::set_var("REA_DEC_VALIDATE", "1");
    let mut a = CodeAssembler::new(64).unwrap();
    let mut callee = a.create_label();
    a.mov(edi, 3).unwrap(); a.call(callee).unwrap(); a.add(eax, 1).unwrap(); a.ret().unwrap();
    a.set_label(&mut callee).unwrap();
    a.lea(eax, dword_ptr(rdi + rdi)).unwrap(); a.ret().unwrap();
    let code = a.assemble(BASE).unwrap();
    let img = image(&code);
    let an = Analysis::run(&img);
    let callee_va = BASE + code.len() as u64 - 4;
    let names: BTreeMap<u64, String> = [(callee_va, "log".to_string())].into();
    let prog = Program::new(&img, an, names);
    let c = prog.decompile(BASE).unwrap().text;
    assert!(c.contains("log(3) + 1") && !c.contains("double"), "{c}");
}

#[test]
fn a_32_bit_result_read_as_64_bits_is_zero_extended() {
    // g: mov eax, [rdi]; ret -- the caller stores rax: the upper half is 0
    std::env::set_var("REA_DEC_VALIDATE", "1");
    let mut a = CodeAssembler::new(64).unwrap();
    let mut g = a.create_label();
    a.push(rbx).unwrap(); a.mov(rbx, rsi).unwrap(); a.call(g).unwrap(); a.mov(qword_ptr(rbx), rax).unwrap(); a.pop(rbx).unwrap(); a.ret().unwrap();
    a.set_label(&mut g).unwrap();
    a.mov(eax, dword_ptr(rdi)).unwrap(); a.ret().unwrap();
    let code = a.assemble(BASE).unwrap();
    let img = image(&code);
    let prog = Program::new(&img, Analysis::run(&img), BTreeMap::new());
    let c = prog.decompile(BASE).unwrap().text;
    let stored = c.lines().find_map(|l| l.trim().strip_prefix("*a2 = ").map(|r| r.trim_end_matches(';').to_string())).unwrap_or_default();
    assert!(c.contains(&format!("uint32_t {stored};")) || stored.starts_with("(uint32_t)"), "{c}");
}

#[test]
fn registers_a_local_callee_never_writes_survive_the_call() {
    // g writes [rdi] only: rdx and xmm1 keep their values across `call g`
    // (gcc -fipa-ra)
    std::env::set_var("REA_DEC_VALIDATE", "1");
    let mut a = CodeAssembler::new(64).unwrap();
    let mut g = a.create_label();
    a.mov(rdx, rsi).unwrap(); a.call(g).unwrap(); a.lea(rax, qword_ptr(rdx + 1)).unwrap(); a.ret().unwrap();
    a.set_label(&mut g).unwrap();
    a.mov(dword_ptr(rdi), 0).unwrap(); a.ret().unwrap();
    let code = a.assemble(BASE).unwrap();
    let img = image(&code);
    let prog = Program::new(&img, Analysis::run(&img), BTreeMap::new());
    let c = prog.decompile(BASE).unwrap().text;
    assert!(body(&c).contains("return a2 + 1;"), "{c}");
    let mut a = CodeAssembler::new(64).unwrap();
    let mut g = a.create_label();
    a.movapd(xmm1, xmm0).unwrap(); a.call(g).unwrap(); a.addsd(xmm1, xmm1).unwrap(); a.movapd(xmm0, xmm1).unwrap(); a.ret().unwrap();
    a.set_label(&mut g).unwrap();
    a.mov(dword_ptr(rdi), 0).unwrap(); a.ret().unwrap();
    let code = a.assemble(BASE).unwrap();
    let img = image(&code);
    let prog = Program::new(&img, Analysis::run(&img), BTreeMap::new());
    let c = prog.decompile(BASE).unwrap().text;
    assert!(!c.contains("__undef"), "{c}");
}

/// Assemble 32-bit code at BASE (a PE image) and decompile the function at
/// BASE; the verifier must prove it (every conclusive run agrees).
fn c_of_x86(build: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>) -> String {
    std::env::set_var("REA_DEC_VALIDATE", "1");
    let mut a = CodeAssembler::new(32).unwrap();
    build(&mut a).unwrap();
    let code = a.assemble(BASE).unwrap();
    let mut img = image_abi(&code, true);
    img.architecture = Some("x86".into());
    let prog = Program::new(&img, Analysis::run(&img), BTreeMap::new());
    let text = prog.decompile(BASE).unwrap().text;
    let r = verify::check(&prog, BASE, &verify::Options::default()).unwrap();
    assert!(matches!(r.verdict, verify::Verdict::Agree), "{:?}\n{text}", r.verdict);
    text
}

#[test]
fn x86_locals_below_ebp_have_negative_offsets() {
    // [ebp-4]: iced gives the 32-bit displacement zero-extended (0xfffffffc)
    let c = c_of_x86(|a| {
        a.push(ebp)?; a.mov(ebp, esp)?; a.sub(esp, 8)?;
        a.mov(eax, dword_ptr(ebp + 8))?; a.mov(dword_ptr(ebp - 4), eax)?;
        a.mov(eax, dword_ptr(ebp - 4))?; a.add(eax, dword_ptr(ebp + 12))?;
        a.mov(esp, ebp)?; a.pop(ebp)?; a.ret()
    });
    assert!(c.contains("(int a1, int a2)") && body(&c).contains("return a1 + a2;"), "{c}");
}

#[test]
fn x86_a_stdcall_callee_behind_a_tail_jump_pops_its_arguments() {
    // the loop calls t (`xor ecx, ecx; jmp g`: no `ret` of its own, no
    // thunk either) and g pops 4 bytes:
    // a saved register is no argument, the stack stays balanced
    let c = c_of_x86(|a| {
        let (mut l, mut t, mut g) = (a.create_label(), a.create_label(), a.create_label());
        a.push(esi)?; a.push(edi)?; a.mov(esi, dword_ptr(esp + 12))?; a.push(7)?; a.call(g)?; a.mov(edi, eax)?;
        a.set_label(&mut l)?;
        a.push(esi)?; a.call(t)?; a.add(edi, eax)?; a.dec(esi)?; a.jnz(l)?;
        a.mov(eax, edi)?; a.pop(edi)?; a.pop(esi)?; a.ret()?;
        a.set_label(&mut t)?; a.xor(ecx, ecx)?; a.jmp(g)?;
        a.set_label(&mut g)?; a.mov(eax, dword_ptr(esp + 4))?; a.add(eax, eax)?; a.ret_1(4)
    });
    assert!(!c.contains("__undef") && !c.contains("in_e"), "{c}");
}

#[test]
fn x86_the_exception_record_at_fs0_leaves_the_parameters_alone() {
    // MSVC's frame: the record's address goes to fs:[0]; only the record
    // escapes, the parameters above it are still variables
    let c = c_of_x86(|a| {
        a.push(ebp)?; a.mov(ebp, esp)?; a.push(-1)?; a.push(0x1234)?;
        a.mov(eax, dword_ptr(0).fs())?; a.push(eax)?;
        a.lea(eax, dword_ptr(ebp - 12))?; a.mov(dword_ptr(0).fs(), eax)?;
        a.mov(eax, dword_ptr(ebp + 8))?; a.imul_2(eax, dword_ptr(ebp + 12))?;
        a.mov(ecx, dword_ptr(ebp - 12))?; a.mov(dword_ptr(0).fs(), ecx)?;
        a.mov(esp, ebp)?; a.pop(ebp)?; a.ret()
    });
    assert!(c.contains("(int a1, int a2)") && !c.contains("arg_"), "{c}");
}

#[test]
fn x86_an_outer_call_pushed_around_an_inner_one_keeps_the_stack() {
    // g(f(i), 5) as MSVC does it: 5 pushed, then f's argument and the call
    // through a pointer (its pops a guess), then f's result and `call g`
    // (`ret 8`): g proves the guess took 4 bytes too many
    let c = c_of_x86(|a| {
        let (mut l, mut g) = (a.create_label(), a.create_label());
        a.push(esi)?; a.push(edi)?; a.mov(esi, dword_ptr(esp + 12))?; a.xor(edi, edi)?;
        a.set_label(&mut l)?;
        a.push(5)?; a.push(esi)?; a.mov(eax, dword_ptr(esp + 24))?; a.call(eax)?;
        a.push(eax)?; a.call(g)?; a.add(edi, eax)?; a.dec(esi)?; a.jnz(l)?;
        a.mov(eax, edi)?; a.pop(edi)?; a.pop(esi)?; a.ret()?;
        a.set_label(&mut g)?; a.mov(eax, dword_ptr(esp + 4))?; a.sub(eax, dword_ptr(esp + 8))?; a.ret_1(8)
    });
    assert!(!c.contains("__undef") && !c.contains("in_e"), "{c}");
}

#[test]
fn double_shifts_rotates_through_carry_and_single_string_ops() {
    // (a >> c) | (b << (32 - c)), a count of zero keeping a
    let c = c_of(|a| { a.mov(eax, edi)?; a.shrd(eax, esi, cl)?; a.ret() }, None);
    assert!(!c.contains("__asm"), "{c}");
    // 64-bit shift right of the pair esi:edi by one
    let c = c_of(|a| { a.mov(eax, edi)?; a.shr(esi, 1)?; a.rcr(eax, 1)?; a.ret() }, None);
    assert!(!c.contains("__asm"), "{c}");
    // one stosd, one lodsd
    let c = c_of(|a| { a.mov(eax, esi)?; a.stosd()?; a.mov(rsi, rdi)?; a.lodsd()?; a.ret() }, None);
    assert!(!c.contains("__asm"), "{c}");
}

#[test]
fn x86_x87_arithmetic_comparison_and_a_double_result() {
    // double f(double a, double b) { return a + b * 2.0; }
    let c = c_of_x86(|a| {
        a.fld(qword_ptr(esp + 12))?; a.fadd_2(st0, st0)?; a.fadd(qword_ptr(esp + 4))?; a.ret()
    });
    assert!(c.contains("double") && !c.contains("__asm"), "{c}");
    // int f(double a, double b) { return a < b; } through fnstsw/sahf
    let c = c_of_x86(|a| {
        let mut no = a.create_label();
        a.fld(qword_ptr(esp + 12))?; a.fld(qword_ptr(esp + 4))?; a.fcompp()?; a.fnstsw(ax)?; a.sahf()?;
        a.mov(eax, 0)?; a.jae(no)?; a.mov(eax, 1)?; a.set_label(&mut no)?; a.ret()
    });
    assert!(!c.contains("__asm"), "{c}");
    // a callee's double result, stored and dropped
    let c = c_of_x86(|a| {
        let mut g = a.create_label();
        a.push(ebp)?; a.mov(ebp, esp)?; a.sub(esp, 8)?;
        a.call(g)?; a.fstp(qword_ptr(ebp - 8))?; a.call(g)?; a.fstp(st0)?;
        a.mov(eax, dword_ptr(ebp - 8))?; a.mov(esp, ebp)?; a.pop(ebp)?; a.ret()?;
        a.set_label(&mut g)?; a.fld1()?; a.ret()
    });
    assert!(!c.contains("__asm"), "{c}");
}
