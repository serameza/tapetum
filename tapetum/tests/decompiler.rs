//! Decompiler regressions on hand-assembled x86-64 (System V: the raw
//! fixtures are not PE).
use tapetum::{analysis::Analysis, dec::Program, image::{Image, Section}};
use std::collections::BTreeMap;

fn raw(code: &[u8]) -> Image {
    Image { architecture: Some("x64".into()), path: "fixture.bin".into(), image_base: 0x1000, entry: 0x1000,
        sections: vec![Section { name: ".text".into(), va_start: 0x1000, va_end: 0x1000 + code.len() as u64,
            executable: true, file_offset: 0 }], exports: vec![], imports: vec![], data: code.to_vec(),
        mapped: code.to_vec(), is_pe: false, symbols: Vec::new() }
}

fn decompile(code: &[u8], va: u64) -> String {
    let img = raw(code);
    let an = Analysis::run(&img);
    let prog = Program::new(&img, an, BTreeMap::new());
    prog.decompile(va).unwrap().text
}

#[test]
fn conditional_move_is_a_select_of_both_parameters() {
    // mov eax, esi ; cmp edi, esi ; cmovge eax, edi ; ret
    let c = decompile(&[0x89, 0xf0, 0x39, 0xf7, 0x0f, 0x4d, 0xc7, 0xc3], 0x1000);
    assert!(c.contains("int sub_1000(int a1, int a2)"), "{c}");
    assert!(c.contains("return a1 >= a2 ? a1 : a2;"), "{c}");
}

#[test]
fn counting_loop_is_structured_without_goto() {
    // xor eax,eax ; test edi,edi ; jle end ; l: add eax,edi ; dec edi ; jnz l ; end: ret
    let c = decompile(&[0x31, 0xc0, 0x85, 0xff, 0x7e, 0x06, 0x01, 0xf8, 0xff, 0xcf, 0x75, 0xfa, 0xc3], 0x1000);
    assert!(!c.contains("goto"), "{c}");
    assert!(c.contains("do {") && c.contains("} while ("), "{c}");
    assert!(c.contains("if (a1 > 0)") || c.contains("if (a1 <= 0)"), "{c}");
}

#[test]
fn call_arguments_follow_the_callee_and_the_result_is_folded() {
    // f: mov edi,5 ; call g ; ret      g: lea eax,[rdi+1] ; ret
    let code = [0xbf, 5, 0, 0, 0, 0xe8, 1, 0, 0, 0, 0xc3, 0x8d, 0x47, 0x01, 0xc3];
    let f = decompile(&code, 0x1000);
    assert!(f.contains("return sub_100b(5);"), "{f}");
    let g = decompile(&code, 0x100b);
    assert!(g.contains("sub_100b(int a1)") && g.contains("return a1 + 1;"), "{g}");
}

#[test]
fn stack_spills_of_callee_saved_registers_disappear() {
    // push rbx ; mov ebx, edi ; mov eax, ebx ; pop rbx ; ret
    let c = decompile(&[0x53, 0x89, 0xfb, 0x89, 0xd8, 0x5b, 0xc3], 0x1000);
    assert!(!c.contains("var_") && !c.contains("rbx"), "{c}");
    assert!(c.contains("return a1;"), "{c}");
}
