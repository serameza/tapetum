//! The image model's on-demand facts: container format, the sections the
//! file declares with their rights, libraries, hash, ARM64 PE `.pdata`.
mod common;

use common::*;
use tapetum::image::{Format, Image};

fn region(img: &Image, name: &str) -> tapetum::image::Region {
    img.regions().into_iter().find(|r| r.name == name).unwrap_or_else(|| panic!("no region {name}: {:?}", img.regions()))
}

#[test]
fn pe_format_sections_rights_and_hash() {
    use sha2::{Digest, Sha256};
    let t = Temp::new();
    let mut bytes = pe(0x8664);
    // a `.bss` section header after `.pdata`: no raw data, read/write
    let s = 0x1d8;
    bytes[s..s + 8].copy_from_slice(b".bss\0\0\0\0");
    u32le(&mut bytes, s + 8, 0x100); u32le(&mut bytes, s + 12, 0x3000); u32le(&mut bytes, s + 16, 0); u32le(&mut bytes, s + 20, 0);
    u32le(&mut bytes, s + 36, 0xc0000080);
    u16le(&mut bytes, 0x86, 3);
    let img = Image::load(&t.file("t.exe", &bytes)).unwrap();
    assert_eq!(img.format(), Format::Pe);
    assert_eq!(img.format().name(), "PE");
    assert!(img.little_endian());
    assert_eq!(img.sha256(), format!("{:x}", Sha256::digest(&bytes)));
    let text = region(&img, ".text");
    assert_eq!((text.va_start, text.va_end), (0x140001000, 0x140001200));
    assert!(text.read && text.execute && !text.write && !text.zerofill);
    let pdata = region(&img, ".pdata");
    assert!(pdata.read && !pdata.write && !pdata.execute);
    let bss = region(&img, ".bss");
    assert!(bss.zerofill && bss.read && bss.write && !bss.execute);
}

#[test]
fn elf_without_section_headers_falls_back_to_segments_and_reports_endianness() {
    let t = Temp::new();
    let img = Image::load(&t.file("t.elf", &elf(0x100, false))).unwrap();
    assert_eq!(img.format(), Format::Elf);
    assert!(img.little_endian());
    let regions = img.regions();
    assert_eq!(regions.len(), 1, "{regions:?}");
    assert_eq!(regions[0].name, "LOAD");
    assert!(regions[0].read && regions[0].execute && !regions[0].write);
    assert!(img.libraries().is_empty(), "the fixture has no dynamic section");
    let big = Image::load(&t.file("b.elf", &elf(0x100, true))).unwrap();
    assert!(!big.little_endian());
}

#[test]
fn macho_is_not_labelled_elf() {
    let mut b = vec![0; 0x200]; u32le(&mut b, 0, 0xfeedfacf); u32le(&mut b, 4, 0x01000007); u32le(&mut b, 12, 2); u32le(&mut b, 16, 3); u32le(&mut b, 20, 168);
    for (o, name, va, size, filesize, prot) in [(32, "__PAGEZERO", 0, 0x100000000, 0, 0), (104, "__TEXT", 0x100000000, 0x1000, 0x200, 5)] {
        u32le(&mut b, o, 0x19); u32le(&mut b, o + 4, 72); b[o + 8..o + 8 + name.len()].copy_from_slice(name.as_bytes());
        u64le(&mut b, o + 24, va); u64le(&mut b, o + 32, size); u64le(&mut b, o + 48, filesize); u32le(&mut b, o + 56, prot); u32le(&mut b, o + 60, prot);
    }
    u32le(&mut b, 176, 0x80000028); u32le(&mut b, 180, 24); u64le(&mut b, 184, 0x180); b[0x180] = 0xc3;
    let t = Temp::new();
    let img = Image::load(&t.file("t.macho", &b)).unwrap();
    assert_eq!(img.format(), Format::MachO);
    assert_eq!(img.format().name(), "Mach-O");
    assert!(img.little_endian());
}

#[test]
fn raw_mz_and_com_images_are_told_apart() {
    let t = Temp::new();
    assert_eq!(Image::load_raw(&t.file("blob.bin", b"abc"), 0x1000).unwrap().format(), Format::Raw);
    let mut mz = vec![0u8; 0x40]; mz[..2].copy_from_slice(b"MZ");
    assert_eq!(Image::load(&t.file("old.exe", &mz)).unwrap().format(), Format::Mz);
    assert_eq!(Image::load(&t.file("tiny.com", &[0xc3])).unwrap().format(), Format::Com);
}

#[test]
fn arm64_pe_pdata_is_function_metadata() {
    let t = Temp::new();
    let img = Image::load(&t.file("arm.exe", &pe(0xaa64))).unwrap();
    assert_eq!(img.arch(), "arm64");
    let ranges: Vec<(u64, u64)> = img.function_ranges().into_iter().collect();
    // the lengths come from the packed unwind data, and for the third from the record it names
    assert_eq!(ranges, [(0x140001000, 0x140001014), (0x140001020, 0x140001028), (0x140001040, 0x140001048)]);
}
