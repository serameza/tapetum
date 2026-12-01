//! Fixtures shared by the integration tests (each `tests/*.rs` is its own
//! crate: `mod common;` pulls this in).
#![allow(dead_code)]

use tapetum::image::{Image, Section};

pub fn u16le(b: &mut [u8], i: usize, v: u16) { b[i..i + 2].copy_from_slice(&v.to_le_bytes()); }
pub fn u32le(b: &mut [u8], i: usize, v: u32) { b[i..i + 4].copy_from_slice(&v.to_le_bytes()); }
pub fn u64le(b: &mut [u8], i: usize, v: u64) { b[i..i + 8].copy_from_slice(&v.to_le_bytes()); }

/// A PE32+ whose `.pdata` records two or three functions.
///
/// x64 (`0x8664`), 12-byte records `(begin, end, unwind)`: 0x140001000
/// (`test ecx, ecx; je +1; ret; mov eax, 42; ret`) and 0x140001010
/// (`mov eax, 42; ret`).
///
/// ARM64 (`0xaa64`), 8-byte records `(begin, unwind data)` — the code
/// length is in the unwind data, not the record:
/// - 0x140001000: `cbz w0, +8; mov w0, #0; ret; mov w0, #42; ret` (packed, 5 words)
/// - 0x140001020: `bl 0x140001000; ret` (packed, 2 words)
/// - 0x140001040: `nop; ret` (extended: the length in the record at 0x200)
pub fn pe(machine: u16) -> Vec<u8> {
    let mut b = vec![0; 0x600]; b[..2].copy_from_slice(b"MZ"); u32le(&mut b, 0x3c, 0x80);
    b[0x80..0x84].copy_from_slice(b"PE\0\0"); u16le(&mut b, 0x84, machine); u16le(&mut b, 0x86, 2);
    u16le(&mut b, 0x94, 240); u16le(&mut b, 0x96, 0x22);
    let o = 0x98; u16le(&mut b, o, 0x20b); u32le(&mut b, o + 16, 0x1000); u64le(&mut b, o + 24, 0x140000000);
    u32le(&mut b, o + 32, 0x1000); u32le(&mut b, o + 36, 0x200); u32le(&mut b, o + 56, 0x3000); u32le(&mut b, o + 60, 0x200);
    u32le(&mut b, o + 108, 16); u32le(&mut b, o + 112 + 24, 0x2000); u32le(&mut b, o + 112 + 28, 24);
    for (s, name, va, off, flags) in [(0x188, b".text\0\0\0", 0x1000, 0x200, 0x60000020u32), (0x1b0, b".pdata\0\0", 0x2000, 0x400, 0x40000040)] {
        b[s..s + 8].copy_from_slice(name); u32le(&mut b, s + 8, 0x200); u32le(&mut b, s + 12, va); u32le(&mut b, s + 16, 0x200); u32le(&mut b, s + 20, off); u32le(&mut b, s + 36, flags);
    }
    let code: Vec<u8> = if machine == 0xaa64 {
        let words = [0x3400_0040u32, 0x2a1f_03e0, 0xd65f_03c0, 0x5280_0540, 0xd65f_03c0, 0, 0, 0, 0x97ff_fff8, 0xd65f_03c0,
            0, 0, 0, 0, 0, 0, 0xd503_201f, 0xd65f_03c0];
        // (begin, unwind data). The low two bits are the flag (`ARM64_FNPDATA_FLAGS`):
        // 1 = packed, the length in words just above; 0 = an RVA to the record
        // placed in `.pdata` (RVA 0x2020, file 0x420), which holds the length
        u32le(&mut b, 0x400, 0x1000); u32le(&mut b, 0x404, 1 | 5 << 2);
        u32le(&mut b, 0x408, 0x1020); u32le(&mut b, 0x40c, 1 | 2 << 2);
        u32le(&mut b, 0x410, 0x1040); u32le(&mut b, 0x414, 0x2020);
        u32le(&mut b, 0x420, 2);
        words.iter().flat_map(|w| w.to_le_bytes()).collect()
    } else {
        u32le(&mut b, 0x400, 0x1000); u32le(&mut b, 0x404, 0x100b); u32le(&mut b, 0x40c, 0x1010); u32le(&mut b, 0x410, 0x1016);
        // the second function has its own copy of `mov eax, 42; ret` at 0x1010
        let mut code = vec![0x85, 0xc9, 0x74, 0x01, 0xc3, 0xb8, 42, 0, 0, 0, 0xc3];
        code.resize(0x10, 0);
        code.extend_from_slice(&[0xb8, 42, 0, 0, 0, 0xc3]);
        code
    };
    b[0x200..0x200 + code.len()].copy_from_slice(&code);
    b
}

/// A PE32+ with imports, for the tools that say what a program does: a
/// command-line program that imports `CreateFileW` and `IsDebuggerPresent`
/// from `KERNEL32.dll`.
///
/// - 0x140001000 (`sub rsp,28h; lea rcx,"http://…"; call [CreateFileW];
///   xor eax,eax; add rsp,28h; ret`), its unwind data in `.rdata`
/// - 0x140001020 (`call [IsDebuggerPresent]; test eax,eax; je +1; ret; ret`)
///
/// It also has the text `Software\Microsoft\Windows\CurrentVersion\Run`, an
/// empty section named `UPX0`, the Rich header of Microsoft's linker, and
/// the date 2023-11-14.
pub fn pe_with_imports() -> Vec<u8> {
    let mut b = vec![0u8; 0xe00];
    let put = |b: &mut [u8], at: usize, bytes: &[u8]| b[at..at + bytes.len()].copy_from_slice(bytes);
    b[..2].copy_from_slice(b"MZ"); u32le(&mut b, 0x3c, 0x80);
    // the Rich header: `DanS`, a product, a count, `Rich`, each mixed with the same key
    let key = 0x1234_5678u32;
    u32le(&mut b, 0x40, 0x536E_6144 ^ key); u32le(&mut b, 0x44, 0x0104_1093 ^ key); u32le(&mut b, 0x48, 3 ^ key);
    put(&mut b, 0x4c, b"Rich"); u32le(&mut b, 0x50, key);
    put(&mut b, 0x80, b"PE\0\0"); u16le(&mut b, 0x84, 0x8664); u16le(&mut b, 0x86, 4); u32le(&mut b, 0x88, 1_700_000_000);
    u16le(&mut b, 0x94, 240); u16le(&mut b, 0x96, 0x22);
    let o = 0x98; u16le(&mut b, o, 0x20b); u32le(&mut b, o + 16, 0x1000); u64le(&mut b, o + 24, 0x140000000);
    u32le(&mut b, o + 32, 0x1000); u32le(&mut b, o + 36, 0x200); u32le(&mut b, o + 56, 0x5000); u32le(&mut b, o + 60, 0x400);
    // (the console subsystem)
    u16le(&mut b, o + 68, 3);
    u32le(&mut b, o + 108, 16); u32le(&mut b, o + 112 + 8, 0x2040); u32le(&mut b, o + 112 + 12, 0x3c); u32le(&mut b, o + 112 + 24, 0x3000); u32le(&mut b, o + 112 + 28, 24);
    let sections: [(&[u8; 8], u32, u32, u32, u32, u32); 4] = [
        (b".text\0\0\0", 0x1000, 0x100, 0x400, 0x200, 0x60000020),
        (b".rdata\0\0", 0x2000, 0x600, 0x600, 0x600, 0x40000040),
        (b".pdata\0\0", 0x3000, 0x20, 0xc00, 0x200, 0x40000040),
        (b"UPX0\0\0\0\0", 0x4000, 0x1000, 0xe00, 0, 0x40000040),
    ];
    for (i, (name, va, vsize, file, raw, flags)) in sections.iter().enumerate() {
        let s = 0x188 + 40 * i;
        put(&mut b, s, *name); u32le(&mut b, s + 8, *vsize); u32le(&mut b, s + 12, *va); u32le(&mut b, s + 16, *raw); u32le(&mut b, s + 20, *file); u32le(&mut b, s + 36, *flags);
    }
    put(&mut b, 0x400, &[0x48, 0x83, 0xec, 0x28, 0x48, 0x8d, 0x0d, 0xb5, 0x10, 0x00, 0x00, 0xff, 0x15, 0xef, 0x0f, 0x00, 0x00, 0x33, 0xc0, 0x48, 0x83, 0xc4, 0x28, 0xc3]);
    put(&mut b, 0x420, &[0xff, 0x15, 0xe2, 0x0f, 0x00, 0x00, 0x85, 0xc0, 0x74, 0x01, 0xc3, 0xc3]);
    for (i, (begin, end, unwind)) in [(0x1000u32, 0x1018u32, 0x2120u32), (0x1020, 0x102c, 0x2130)].into_iter().enumerate() {
        let at = 0xc00 + 12 * i; u32le(&mut b, at, begin); u32le(&mut b, at + 4, end); u32le(&mut b, at + 8, unwind);
    }
    // (the file offset of an address of `.rdata`)
    let r = |rva: u32| 0x600 + rva as usize - 0x2000;
    // the import address table and the lookup table, each ended by zero
    for &at in &[0x2000u32, 0x2020] {
        u64le(&mut b, r(at), 0x2082); u64le(&mut b, r(at) + 8, 0x2098); u64le(&mut b, r(at) + 16, 0);
    }
    // the import descriptor: the lookup table, the library, the address table
    u32le(&mut b, r(0x2040), 0x2020); u32le(&mut b, r(0x2040) + 12, 0x2070); u32le(&mut b, r(0x2040) + 16, 0x2000);
    put(&mut b, r(0x2070), b"KERNEL32.dll\0");
    put(&mut b, r(0x2082), b"\0\0CreateFileW\0");
    put(&mut b, r(0x2098), b"\0\0IsDebuggerPresent\0");
    put(&mut b, r(0x20c0), b"http://example.com/update\0");
    put(&mut b, r(0x20e0), b"Software\\Microsoft\\Windows\\CurrentVersion\\Run\0");
    // the unwind data: one allocation of 0x28 bytes; no frame
    put(&mut b, r(0x2120), &[0x01, 0x04, 0x01, 0x00, 0x12, 0x04, 0, 0]);
    put(&mut b, r(0x2130), &[0x01, 0x00, 0x00, 0x00]);
    b
}

/// An ELF64 with one `PT_LOAD` at 0x400000 (`R X`), no section headers,
/// `memsz` bytes long, whose first byte is `ret`; `big` selects a
/// big-endian MIPS machine.
pub fn elf(memsz: u64, big: bool) -> Vec<u8> {
    let mut b = vec![0; 0x100]; b[..4].copy_from_slice(b"\x7fELF"); b[4] = 2; b[5] = if big { 2 } else { 1 }; b[6] = 1;
    let w16 = |b: &mut [u8], i, v: u16| b[i..i + 2].copy_from_slice(&if big { v.to_be_bytes() } else { v.to_le_bytes() });
    let w32 = |b: &mut [u8], i, v: u32| b[i..i + 4].copy_from_slice(&if big { v.to_be_bytes() } else { v.to_le_bytes() });
    let w64 = |b: &mut [u8], i, v: u64| b[i..i + 8].copy_from_slice(&if big { v.to_be_bytes() } else { v.to_le_bytes() });
    w16(&mut b, 16, 2); w16(&mut b, 18, if big { 8 } else { 62 }); w32(&mut b, 20, 1); w64(&mut b, 24, 0x400080); w64(&mut b, 32, 64);
    w16(&mut b, 52, 64); w16(&mut b, 54, 56); w16(&mut b, 56, 1);
    w32(&mut b, 64, 1); w32(&mut b, 68, 5); w64(&mut b, 80, 0x400000); w64(&mut b, 96, 0x100); w64(&mut b, 104, memsz); b[0x80] = 0xc3; b
}

/// A DEX with one class (`LFoo;`) whose one method (`foo`) loads the string
/// "foo" and calls itself: what the DEX tools need.
pub fn dex() -> Vec<u8> {
    let mut d = vec![0u8; 0x140];
    d[..8].copy_from_slice(b"dex\n035\0");
    put32(&mut d, 40, 0x1234_5678);
    put32(&mut d, 56, 2); // string_ids
    put32(&mut d, 60, 0x70);
    put32(&mut d, 64, 1); // type_ids
    put32(&mut d, 68, 0x78);
    put32(&mut d, 88, 1); // method_ids
    put32(&mut d, 92, 0x7C);
    put32(&mut d, 96, 1); // class_defs
    put32(&mut d, 100, 0x84);
    put32(&mut d, 0x70, 0xB0); // string 0
    put32(&mut d, 0x74, 0xB8); // string 1
    put32(&mut d, 0x78, 0); // type 0 -> string 0
    // method 0: class 0, proto 0, name string 1
    put32(&mut d, 0x80, 1);
    put32(&mut d, 0x84, 0); // class_def: class_idx
    put32(&mut d, 0x84 + 24, 0xC0); // class_data_off
    d[0xB0] = 5;
    d[0xB1..0xB6].copy_from_slice(b"LFoo;");
    d[0xB8] = 3;
    d[0xB9..0xBC].copy_from_slice(b"foo");
    // class data: 0 static, 0 instance fields, 1 direct, 0 virtual method;
    // method 0, public, code at 0xD0 (uleb D0 01)
    d[0xC0..0xC7].copy_from_slice(&[0, 0, 1, 0, 0, 1, 0xD0]);
    d[0xC7] = 0x01;
    // const-string v0, "foo"; invoke-static foo(); return-void; a payload
    let insns: [u16; 12] = [0x001a, 0x0001, 0x0071, 0x0000, 0x0000, 0x000e, 0x0100, 0x0001, 0, 0, 0, 0];
    put32(&mut d, 0xD0 + 12, insns.len() as u32);
    for (k, u) in insns.iter().enumerate() { d[0xE0 + 2 * k..0xE2 + 2 * k].copy_from_slice(&u.to_le_bytes()); }
    d
}

fn put32(d: &mut [u8], at: usize, v: u32) {
    d[at..at + 4].copy_from_slice(&v.to_le_bytes());
}

/// A directory that removes itself, and a file written into it.
pub struct Temp(std::path::PathBuf);
impl Temp {
    pub fn new() -> Self {
        static ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let p = std::env::temp_dir().join(format!("rea-it-{}-{}", std::process::id(), ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed)));
        std::fs::create_dir(&p).unwrap();
        Self(p)
    }
    pub fn path(&self) -> &std::path::Path { &self.0 }
    pub fn file(&self, name: &str, bytes: &[u8]) -> String {
        let p = self.0.join(name);
        std::fs::write(&p, bytes).unwrap();
        p.to_str().unwrap().to_string()
    }
}
impl Drop for Temp { fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.0); } }

/// An image whose whole content is `code` at `base`, decoded as `arch`.
pub fn raw(code: &[u8], base: u64, arch: &str) -> Image {
    Image {
        architecture: Some(arch.into()), path: "fixture.bin".into(), image_base: base, entry: base,
        sections: vec![Section { name: ".text".into(), va_start: base, va_end: base + code.len() as u64,
            executable: true, file_offset: 0 }],
        exports: vec![], imports: vec![], data: code.to_vec(), mapped: code.to_vec(), is_pe: false, symbols: Vec::new(),
    }
}
