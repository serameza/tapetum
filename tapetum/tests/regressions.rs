use tapetum::{analysis::Analysis, decompile, flirt, image::{Image, Section}, ir, report};
use std::{path::PathBuf, process::Command, sync::atomic::{AtomicU64, Ordering}};

fn raw(code: &[u8], base: u64, arch: &str) -> Image {
    Image { architecture: Some(arch.into()), path: "fixture.bin".into(), image_base: base, entry: base,
        sections: vec![Section { name: ".text".into(), va_start: base, va_end: base + code.len() as u64,
            executable: true, file_offset: 0 }], exports: vec![], imports: vec![], data: code.to_vec(), mapped: code.to_vec(), is_pe: false, symbols: Vec::new() }
}
struct Temp(PathBuf);
impl Temp {
    fn new() -> Self {
        static ID: AtomicU64 = AtomicU64::new(0);
        let p = std::env::temp_dir().join(format!("rea-regression-{}-{}", std::process::id(), ID.fetch_add(1, Ordering::Relaxed)));
        std::fs::create_dir(&p).unwrap(); Self(p)
    }
    fn file(&self, name: &str, bytes: &[u8]) -> PathBuf { let p = self.0.join(name); std::fs::write(&p, bytes).unwrap(); p }
}
impl Drop for Temp { fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.0); } }
const BRANCH: &[u8] = &[0x85, 0xc9, 0x74, 1, 0xc3, 0xb8, 42, 0, 0, 0, 0xc3];

#[test]
fn explores_both_returns_and_records_conditional_xref() {
    let an = Analysis::try_run(&raw(BRANCH, 0, "x64")).unwrap();
    assert_eq!(an.functions.len(), 1);
    assert_eq!(an.functions[0].end, 11);
    assert_eq!(an.functions[0].blocks.len(), 3);
    assert_eq!(an.functions[0].code_size(), 11);
    assert!(an.code_refs[&5].iter().any(|(source, _)| *source == 2));
}

#[test]
fn holes_are_not_function_members_and_tail_targets_stay_separate() {
    let mut img = raw(&[0xeb, 4, 0xcc, 0xcc, 0xcc, 0xcc, 0xc3], 0, "x64");
    let an = Analysis::run(&img);
    assert!(an.function_containing(3).is_none());
    assert!(an.function_containing(6).is_some());
    img.exports.push((6, "callee".into()));
    let an = Analysis::run(&img);
    assert_eq!(an.functions.iter().map(|f| f.va).collect::<Vec<_>>(), [0, 6]);
    assert_eq!(an.functions[0].end, 2);
}

/// A function with a hole in which another function lies keeps its blocks
/// past that one: an address there is in the outer function. (A lookup by
/// the functions' starts alone stops at the inner one and finds nothing.)
#[test]
fn a_function_with_a_hole_is_found_past_the_function_in_the_hole() {
    // `jmp 0xe`, a hole holding `mov eax, 42; ret` (a function of its own), then `mov eax, 5; ret`
    let mut img = raw(&[0xeb, 0x0c, 0xcc, 0xcc, 0xb8, 42, 0, 0, 0, 0xc3, 0xcc, 0xcc, 0xcc, 0xcc, 0xb8, 5, 0, 0, 0, 0xc3], 0, "x64");
    img.exports.push((4, "inner".into()));
    let an = Analysis::run(&img);
    assert_eq!(an.functions.iter().map(|f| f.va).collect::<Vec<_>>(), [0, 4]);
    assert_eq!(an.function_containing(4).map(|f| f.va), Some(4));
    assert!(an.function_containing(3).is_none(), "a hole is in no function");
    assert_eq!(an.function_containing(0x11).map(|f| f.va), Some(0), "the outer function's block past the inner one");
    assert!(an.function_containing(0x14).is_none(), "one past the last byte");
}

#[test]
fn loop_to_zero_terminates_and_ir_recovers_back_edge() {
    let img = raw(&[0x90, 0xeb, 0xfd], 0, "x64");
    let f = ir::lift(&img, 0).unwrap();
    assert_eq!(f.blocks.len(), 1);
    assert_eq!(f.natural_loops.len(), 1);
    assert_eq!(f.natural_loops[0].header, "0x0");
}

#[test]
fn nonexecutable_call_target_is_not_a_function() {
    let img = raw(&[0xe8, 0xff, 0, 0, 0, 0xc3], 0, "x64");
    assert_eq!(Analysis::run(&img).functions.len(), 1);
}

#[test]
fn indirect_jump_stops_and_marks_analysis_incomplete() {
    let img = raw(&[0xff, 0xe0, 0x90, 0xc3], 0, "x64");
    let an = Analysis::run(&img);
    assert_eq!(an.functions[0].end, 2);
    assert!(an.functions[0].incomplete);
    let d = decompile::decompile(&img, 0, &|_| String::new()).unwrap();
    assert!(d.text.contains("incomplete"));
}

#[test]
fn instruction_budget_is_enforced_inside_linear_blocks() {
    let code = vec![0x90; tapetum::analysis::MAX_FUNCTION_INSTRUCTIONS + 100];
    let an = Analysis::run(&raw(&code, 0, "x64"));
    assert!(an.functions[0].incomplete);
    assert_eq!(an.functions[0].code_size(), tapetum::analysis::MAX_FUNCTION_INSTRUCTIONS as u64);
}

#[test]
fn rip_relative_lift_does_not_add_rip_twice() {
    let img = raw(&[0x48, 0x8d, 5, 1, 0, 0, 0, 0xc3, 0x41], 0, "x64");
    let d = decompile::decompile(&img, 0, &|_| String::new()).unwrap();
    assert!(d.text.contains("0x8")); assert!(!d.text.contains("rip+"));
    let f = serde_json::to_value(ir::lift(&img, 0).unwrap()).unwrap();
    assert_eq!(f["blocks"][0]["operations"][0]["operands"][1]["absolute"], "0x8");
    assert!(f["blocks"][0]["operations"][0]["operands"][1]["base"].is_null());
}

#[test]
fn unsupported_architecture_is_rejected_by_public_apis() {
    let img = raw(&[0xc0, 3, 0x5f, 0xd6], 0, "arm64");
    assert!(Analysis::try_run(&img).is_err());
    assert!(decompile::decompile(&img, 0, &|_| String::new()).is_err());
    assert!(ir::lift(&img, 0).is_err()); assert!(report::analyze(&img).is_err());
}

#[test]
fn cli_accepts_both_option_forms_and_rejects_wrong_isa() {
    let temp = Temp::new(); let bin = temp.file("branch.bin", BRANCH);
    for args in [vec!["--arch=x64"], vec!["--arch", "x64"]] {
        let out = Command::new(env!("CARGO_BIN_EXE_tapetum")).arg("functions").arg(&bin).args(args).output().unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        assert!(String::from_utf8_lossy(&out.stdout).contains("11"));
    }
    let out = Command::new(env!("CARGO_BIN_EXE_tapetum")).arg("decompile").arg(&bin).args(["0", "--arch=arm64"]).output().unwrap();
    assert!(!out.status.success()); assert!(out.stdout.is_empty());
    let out = Command::new(env!("CARGO_BIN_EXE_tapetum")).arg("analyze").arg(&bin).arg("--arch=x64").output().unwrap();
    assert!(out.status.success()); assert!(serde_json::from_slice::<serde_json::Value>(&out.stdout).is_ok());
    let hole = temp.file("hole.bin", &[0xeb, 4, 0xcc, 0xcc, 0xcc, 0xcc, 0xc3]);
    let out = Command::new(env!("CARGO_BIN_EXE_tapetum")).arg("functions").arg(&hole).args(["--arch=x64"]).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let text = String::from_utf8_lossy(&out.stdout);
    let row = text.lines().find(|l| l.contains("0x0000000000000000")).unwrap();
    assert_eq!(row.split_whitespace().nth(1).unwrap(), "3");
    let mut bytes = pe();
    u16le(&mut bytes, 0x84, 0x0200);
    let ia = temp.file("ia64.exe", &bytes);
    let out = Command::new(env!("CARGO_BIN_EXE_tapetum")).arg("functions").arg(&ia).output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success() && text.contains("not implemented") && !text.contains("functions discovered"), "{text}");
    let out = Command::new(env!("CARGO_BIN_EXE_tapetum")).arg("disasm").arg(&ia).arg("140001000").output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("not implemented") && !text.to_lowercase().contains("ret"), "{text}");
}

#[test]
fn x86_override_changes_decoding_not_only_display() {
    // 40 = INC EAX in x86, REX prefix in x64.
    let img = raw(&[0x40, 0xc3], 0, "x86");
    let f = ir::lift(&img, 0).unwrap();
    assert_eq!(f.blocks[0].operations.len(), 2);
    assert_eq!(f.blocks[0].operations[0].mnemonic, "inc");
}

#[test]
fn cache_invalidates_bytes_base_and_corruption() {
    let temp = Temp::new(); let path = temp.0.join("cache.json"); let cache = path.to_str().unwrap();
    let img = raw(BRANCH, 0, "x64");
    let first = report::analyze_cached(&img, Some(cache)).unwrap();
    assert_eq!(first, report::analyze_cached(&img, Some(cache)).unwrap());
    let second = report::analyze_cached(&raw(&[0xc3], 0, "x64"), Some(cache)).unwrap();
    assert_ne!(first["sha256"], second["sha256"]);
    let rebased = report::analyze_cached(&raw(BRANCH, 0xffff_8000_0000_0000, "x64"), Some(cache)).unwrap();
    assert_eq!(rebased["functions"][0]["address"], "0xffff800000000000");
    std::fs::write(&path, b"corrupted").unwrap();
    assert_eq!(first, report::analyze_cached(&img, Some(cache)).unwrap());
    let mut forged = first.clone();
    forged["functions"] = serde_json::json!([]);
    std::fs::write(&path, serde_json::to_vec(&forged).unwrap()).unwrap();
    assert_eq!(first, report::analyze_cached(&img, Some(cache)).unwrap());
}

#[test]
fn byte_access_uses_mapping_and_checked_arithmetic() {
    let mut img = raw(&[1, 2, 3], 0x1000, "x64"); img.data = vec![9, 9, 9];
    assert_eq!(img.va_bytes(0x1000, 2), Some(&[1, 2][..]));
    assert!(img.va_bytes(u64::MAX, 10).is_none());
    assert!(img.rva_slice(usize::MAX, 2).is_none());
    assert!(img.rva_slice(3, 1).is_none());
}

fn u16le(b: &mut [u8], i: usize, v: u16) { b[i..i+2].copy_from_slice(&v.to_le_bytes()); }
fn u32le(b: &mut [u8], i: usize, v: u32) { b[i..i+4].copy_from_slice(&v.to_le_bytes()); }
fn u64le(b: &mut [u8], i: usize, v: u64) { b[i..i+8].copy_from_slice(&v.to_le_bytes()); }
fn pe() -> Vec<u8> {
    let mut b = vec![0; 0x600]; b[..2].copy_from_slice(b"MZ"); u32le(&mut b, 0x3c, 0x80);
    b[0x80..0x84].copy_from_slice(b"PE\0\0"); u16le(&mut b, 0x84, 0x8664); u16le(&mut b, 0x86, 2);
    u16le(&mut b, 0x94, 240); u16le(&mut b, 0x96, 0x22);
    let o = 0x98; u16le(&mut b, o, 0x20b); u32le(&mut b, o+16, 0x1000); u64le(&mut b, o+24, 0x140000000);
    u32le(&mut b, o+32, 0x1000); u32le(&mut b, o+36, 0x200); u32le(&mut b, o+56, 0x3000); u32le(&mut b, o+60, 0x200);
    u32le(&mut b, o+108, 16); u32le(&mut b, o+112+24, 0x2000); u32le(&mut b, o+112+28, 24);
    for (s, name, va, off, flags) in [(0x188, b".text\0\0\0", 0x1000, 0x200, 0x60000020), (0x1b0, b".pdata\0\0", 0x2000, 0x400, 0x40000040)] {
        b[s..s+8].copy_from_slice(name); u32le(&mut b,s+8,0x200);u32le(&mut b,s+12,va);u32le(&mut b,s+16,0x200);u32le(&mut b,s+20,off);u32le(&mut b,s+36,flags);
    }
    b[0x200..0x20b].copy_from_slice(BRANCH); b[0x210..0x216].copy_from_slice(&[0xb8,42,0,0,0,0xc3]);
    u32le(&mut b,0x400,0x1000);u32le(&mut b,0x404,0x100b);u32le(&mut b,0x40c,0x1010);u32le(&mut b,0x410,0x1016); b
}

#[test]
fn pe_unwind_discovers_uncalled_function_and_arm64_machine_is_respected() {
    let temp=Temp::new(); let path=temp.file("metadata.exe", &pe());
    let img=Image::load(path.to_str().unwrap()).unwrap();
    let an=Analysis::try_run(&img).unwrap();
    assert!(an.functions.iter().any(|f| f.va==0x140001010 && f.from_metadata));
    let mut bytes=pe(); u16le(&mut bytes,0x84,0xaa64);
    let path=temp.file("arm.exe",&bytes); let img=Image::load(path.to_str().unwrap()).unwrap();
    assert_eq!(img.arch(), "arm64"); assert!(Analysis::try_run(&img).is_err());
    let mut bytes = pe(); u16le(&mut bytes, 0x84, 0x5064);
    let path = temp.file("rv.exe", &bytes); let img = Image::load(path.to_str().unwrap()).unwrap();
    assert_eq!(img.arch(), "riscv64"); assert!(Analysis::try_run(&img).is_err());
}

#[test]
fn metadata_bound_marks_a_dropped_target_incomplete() {
    let temp = Temp::new();
    let mut bytes = pe();
    bytes[0x200..0x204].copy_from_slice(&[0xeb, 0x02, 0xcc, 0xc3]);
    u32le(&mut bytes, 0x404, 0x1002);
    u32le(&mut bytes, 0x40c, 0);
    u32le(&mut bytes, 0x410, 0);
    let img = Image::load(temp.file("cut.exe", &bytes).to_str().unwrap()).unwrap();
    let an = Analysis::try_run(&img).unwrap();
    let f = an.functions.iter().find(|f| f.va == 0x140001000).unwrap();
    assert!(f.incomplete);
    assert!(f.blocks.iter().any(|b| b.successors.contains(&0x140001004)));
    assert!(an.function_containing(0x140001004).is_none());

    let mut bytes = pe();
    bytes[0x200..0x204].copy_from_slice(&[0x90, 0x90, 0xc3, 0x90]);
    u32le(&mut bytes, 0x404, 0x1002);
    u32le(&mut bytes, 0x40c, 0);
    u32le(&mut bytes, 0x410, 0);
    let img = Image::load(temp.file("tail.exe", &bytes).to_str().unwrap()).unwrap();
    let an = Analysis::try_run(&img).unwrap();
    let f = an.functions.iter().find(|f| f.va == 0x140001000).unwrap();
    assert!(f.incomplete && f.code_size() == 2);
    assert!(an.function_containing(0x140001002).is_none());

    let mut bytes = pe();
    bytes[0x200..0x204].copy_from_slice(&[0xeb, 0x02, 0xcc, 0xc3]);
    u32le(&mut bytes, 0x404, 0x1002);
    u32le(&mut bytes, 0x40c, 0x1004);
    u32le(&mut bytes, 0x410, 0x1005);
    let img = Image::load(temp.file("edge.exe", &bytes).to_str().unwrap()).unwrap();
    let an = Analysis::try_run(&img).unwrap();
    let f = an.functions.iter().find(|f| f.va == 0x140001000).unwrap();
    assert!(!f.incomplete);
    assert!(an.functions.iter().any(|g| g.va == 0x140001004));
}

#[test]
fn signature_skips_holes() {
    let mut code = vec![0xeb, 4, 0xcc, 0xcc, 0xcc, 0xcc];
    // FLIRT v2 ignores functions shorter than 32 code bytes: 2 + 40 + 1 = 43.
    code.extend(std::iter::repeat(0x90).take(40));
    code.push(0xc3);
    let img = raw(&code, 0, "x64");
    let sigs = flirt::build(&img, "t");
    let sig = sigs.iter().find(|s| s.length == 43).unwrap();
    assert!(!sig.masked.contains(&0xcc));
    assert!(flirt::scan(&img, &sigs).iter().any(|m| m.va == 0 && m.length == 43));
}

fn elf(memsz: u64, big: bool) -> Vec<u8> {
    let mut b=vec![0;0x100]; b[..4].copy_from_slice(b"\x7fELF"); b[4]=2;b[5]=if big {2}else{1};b[6]=1;
    let w16=|b:&mut [u8],i,v:u16|b[i..i+2].copy_from_slice(&if big {v.to_be_bytes()}else{v.to_le_bytes()});
    let w32=|b:&mut [u8],i,v:u32|b[i..i+4].copy_from_slice(&if big {v.to_be_bytes()}else{v.to_le_bytes()});
    let w64=|b:&mut [u8],i,v:u64|b[i..i+8].copy_from_slice(&if big {v.to_be_bytes()}else{v.to_le_bytes()});
    w16(&mut b,16,2);w16(&mut b,18,if big {8}else{62});w32(&mut b,20,1);w64(&mut b,24,0x400080);w64(&mut b,32,64);
    w16(&mut b,52,64);w16(&mut b,54,56);w16(&mut b,56,1);
    w32(&mut b,64,1);w32(&mut b,68,5);w64(&mut b,80,0x400000);w64(&mut b,96,0x100);w64(&mut b,104,memsz);b[0x80]=0xc3;b
}
#[test]
fn elf_endianness_base_and_mapping_limit() {
    let temp=Temp::new();
    for (big,arch) in [(true,"mips"),(false,"x64")] {
        let path=temp.file("test.elf",&elf(0x100,big));let img=Image::load(path.to_str().unwrap()).unwrap();
        assert_eq!(img.arch(),arch);assert_eq!(img.image_base,0x400000);assert_eq!(img.mapped.len(),0x100);
    }
    let path=temp.file("huge.elf",&elf(tapetum::image::MAX_IMAGE_BYTES+1,false));
    assert!(Image::load(path.to_str().unwrap()).unwrap_err().contains("limit"));
}

#[test]
fn macho_pagezero_does_not_allocate_four_gigabytes_and_entry_is_absolute() {
    let mut b=vec![0;0x200];u32le(&mut b,0,0xfeedfacf);u32le(&mut b,4,0x01000007);u32le(&mut b,12,2);u32le(&mut b,16,3);u32le(&mut b,20,168);
    for (o,name,va,size,filesize,prot) in [(32,"__PAGEZERO",0,0x100000000,0,0),(104,"__TEXT",0x100000000,0x1000,0x200,5)] {
        u32le(&mut b,o,0x19);u32le(&mut b,o+4,72);b[o+8..o+8+name.len()].copy_from_slice(name.as_bytes());
        u64le(&mut b,o+24,va);u64le(&mut b,o+32,size);u64le(&mut b,o+48,filesize);u32le(&mut b,o+56,prot);u32le(&mut b,o+60,prot);
    }
    u32le(&mut b,176,0x80000028);u32le(&mut b,180,24);u64le(&mut b,184,0x180);b[0x180]=0xc3;
    let temp=Temp::new();let path=temp.file("test.macho",&b);let img=Image::load(path.to_str().unwrap()).unwrap();
    assert_eq!(img.image_base,0x100000000);assert_eq!(img.entry,0x100000180);assert_eq!(img.mapped.len(),0x1000);
}

/// A minimal ARM64 Mach-O: `__PAGEZERO`; a `__TEXT` of 0x1000 bytes holding a
/// `__text` (`ret` ×8 at 0x200) and a `__stubs` of `stub_size` (one stub at
/// 0x220: `adrp x16, 0x100001000; ldr x16, [x16]; br x16`); the libraries
/// `dylibs` (names of 15 characters at most); `LC_DYLD_INFO_ONLY`, whose
/// bind opcodes `binds` sit at 0x380 and whose export trie `trie` at 0x3a0
/// (32 bytes each at most); `LC_MAIN` at 0x200.
fn macho_with(stub_size: u64, dylibs: &[&str], binds: &[u8], trie: &[u8]) -> Vec<u8> {
    let dylib_bytes = dylibs.len() * 40;
    let mut b=vec![0;0x400];u32le(&mut b,0,0xfeedfacf);u32le(&mut b,4,0x0100_000c);u32le(&mut b,12,2);
    u32le(&mut b,16,(4+dylibs.len()) as u32);u32le(&mut b,20,(376+dylib_bytes) as u32);
    for (o,name,va,size,filesize,prot,nsects,cmdsize) in [
        (32,"__PAGEZERO",0,0x1_0000_0000,0,0,0,72),
        (104,"__TEXT",0x1_0000_0000,0x1000,0x400,5,2,232)] {
        u32le(&mut b,o,0x19);u32le(&mut b,o+4,cmdsize);b[o+8..o+8+name.len()].copy_from_slice(name.as_bytes());
        u64le(&mut b,o+24,va);u64le(&mut b,o+32,size);u64le(&mut b,o+48,filesize);
        u32le(&mut b,o+56,prot);u32le(&mut b,o+60,prot);u32le(&mut b,o+64,nsects);
    }
    for (s,name,va,size,off) in [(176,"__text",0x1_0000_0200,0x20,0x200),(256,"__stubs",0x1_0000_0220,stub_size,0x220)] {
        b[s..s+name.len()].copy_from_slice(name.as_bytes());b[s+16..s+22].copy_from_slice(b"__TEXT");
        u64le(&mut b,s+32,va);u64le(&mut b,s+40,size);u32le(&mut b,s+48,off);
    }
    for i in 0..8 { u32le(&mut b,0x200+4*i,0xd65f_03c0); }
    u32le(&mut b,0x220,0x9100_0010);u32le(&mut b,0x224,0xf940_0210);u32le(&mut b,0x228,0xd61f_0200);
    for (i,dylib) in dylibs.iter().enumerate() {
        let o=336+40*i;
        u32le(&mut b,o,0xc);u32le(&mut b,o+4,40);u32le(&mut b,o+8,24);
        b[o+24..o+24+dylib.len()].copy_from_slice(dylib.as_bytes());
    }
    let o=336+dylib_bytes;
    u32le(&mut b,o,0x8000_0022);u32le(&mut b,o+4,48);u32le(&mut b,o+16,0x380);u32le(&mut b,o+20,binds.len() as u32);
    u32le(&mut b,o+40,0x3a0);u32le(&mut b,o+44,trie.len() as u32);
    b[0x380..0x380+binds.len()].copy_from_slice(binds);
    b[0x3a0..0x3a0+trie.len()].copy_from_slice(trie);
    u32le(&mut b,o+48,0x8000_0028);u32le(&mut b,o+52,24);u64le(&mut b,o+56,0x200);
    b
}

/// The fuzzer's findings on a real Mach-O, each on the smallest file that
/// shows it. Here: a `__stubs` section claiming a size no image maps (a scan
/// that never ended), and a bind to segment 9 where there is one (goblin
/// indexes it unchecked). The header lies; the image stays what it is.
#[test]
fn macho_section_size_past_the_image_and_a_bind_to_nothing_neither_hang_nor_panic() {
    let b=macho_with(u64::MAX-3,&[],&[0x79,0,0x13,0x40,b'_',b'f',0,0x90],&[]);
    let temp=Temp::new();let path=temp.file("liar.macho",&b);
    let img=Image::load(path.to_str().unwrap()).expect("a lying header is not a reason to fail");
    assert_eq!(img.arch(),"arm64");
    assert!(img.imports.is_empty(),"the bind names nothing the file has: {:?}",img.imports);
    let stubs=img.regions().into_iter().find(|r|r.name.ends_with(",__stubs")).unwrap();
    assert_eq!((stubs.va_start,stubs.va_end),(0x1_0000_0220,0x1_0000_1000));
}

/// `DO_BIND_ULEB_TIMES_SKIPPING_ULEB` binds one record `count` times, a count
/// the file writes: goblin has no end of its own (a mutant of a real Mach-O
/// made it allocate 160 GiB). The stream is refused before goblin runs it; a
/// sound one still gives its imports.
#[test]
fn macho_bind_count_without_end_is_refused_and_a_sound_bind_is_read() {
    let temp=Temp::new();
    // count = 2^35, skip = 8
    let b=macho_with(0xc,&["liba.dylib","libb.dylib"],&[0xc0,0x80,0x80,0x80,0x80,0x80,0x01,8],&[]);
    let path=temp.file("times.macho",&b);
    let img=Image::load(path.to_str().unwrap()).expect("loads");
    assert!(img.imports.is_empty());
    assert!(tapetum::analysis::Analysis::of(&img).is_ok(),"the analysis reads the same slots");
    // segment 0, offset 0x18; library 1 (`liba.dylib`); `_f`; one bind
    let b=macho_with(0xc,&["liba.dylib","libb.dylib"],&[0x70,0x18,0x11,0x40,b'_',b'f',0,0x90,0],&[]);
    let path=temp.file("sound.macho",&b);
    let img=Image::load(path.to_str().unwrap()).expect("loads");
    assert_eq!(img.imports,[("liba.dylib".to_string(),"_f".to_string())]);
}

/// goblin walks the export trie by recursion, once per path, with no limit of
/// its own: an edge back to a node still being followed overflowed the stack
/// on a mutant of a real Mach-O. A trie with a cycle gives no exports; a sound
/// one still gives them (`a` at 0x10, `b` at 0x20).
#[test]
fn macho_export_trie_with_a_cycle_is_refused_and_a_sound_one_is_read() {
    let temp=Temp::new();
    // the root's only edge leads back to the root
    let b=macho_with(0xc,&[],&[],&[0x00,0x01,b'a',0,0x00]);
    let path=temp.file("cycle.macho",&b);
    let img=Image::load(path.to_str().unwrap()).expect("loads");
    assert!(img.exports.is_empty());
    let b=macho_with(0xc,&[],&[],&[0x00,0x02,b'a',0,0x08,b'b',0,0x0c, 0x02,0x00,0x10,0x00, 0x02,0x00,0x20,0x00]);
    let path=temp.file("exports.macho",&b);
    let img=Image::load(path.to_str().unwrap()).expect("loads");
    assert_eq!(img.exports,[(0x1_0000_0010,"a".to_string()),(0x1_0000_0020,"b".to_string())]);
}

/// `macho_with`, with an export trie that is a chain `depth` nodes deep: one
/// branch named `a` per node, then a terminal leaf at 0x10. The file grows
/// past 0x400 to hold it.
fn macho_with_deep_trie(depth: usize) -> Vec<u8> {
    let uleb = |v: usize| { let mut out = Vec::new(); let mut v = v; loop { let b = (v & 0x7f) as u8; v >>= 7; out.push(if v == 0 { b } else { b | 0x80 }); if v == 0 { return out; } } };
    let mut trie = Vec::new();
    let mut chain = 0usize;
    for _ in 0..depth - 1 {
        // (a node's size depends on the length of the offset it names, which depends on it)
        let mut size = 5;
        while size != 4 + uleb(chain + size).len() { size = 4 + uleb(chain + size).len(); }
        trie.extend_from_slice(&[0x00, 0x01, b'a', 0]);
        trie.extend_from_slice(&uleb(chain + size));
        chain += size;
    }
    trie.extend_from_slice(&[0x02, 0x00, 0x10, 0x00]);
    let mut b = macho_with(0xc, &[], &[], &[]);
    b.resize(0x400 + trie.len(), 0);
    b[0x400..].copy_from_slice(&trie);
    u32le(&mut b, 336 + 40, 0x400); u32le(&mut b, 336 + 44, trie.len() as u32);
    let len = b.len() as u64;
    u64le(&mut b, 104 + 32, (len + 0xfff) & !0xfff); u64le(&mut b, 104 + 48, len);
    b
}

/// The same recursion, deep instead of cyclic: 4 096 levels are walked (one
/// export, 4 095 `a`s), and past the depth limit the trie is left alone.
#[test]
fn macho_export_trie_deep_is_walked_until_the_limit() {
    let temp=Temp::new();
    let path=temp.file("deep.macho",&macho_with_deep_trie(4096));
    let img=Image::load(path.to_str().unwrap()).expect("loads");
    assert_eq!(img.exports,[(0x1_0000_0010,"a".repeat(4095))]);
    let path=temp.file("deeper.macho",&macho_with_deep_trie(70_000));
    let img=Image::load(path.to_str().unwrap()).expect("loads");
    assert!(img.exports.is_empty());
}
