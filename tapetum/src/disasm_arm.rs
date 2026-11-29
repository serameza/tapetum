//! ARM64 (A64) analysis: linear sweep with yaxpeax-arm, BL/B target
//! extraction from the formatted instruction text, function bounding.

use crate::image::Image;
use yaxpeax_arm::armv7::ARMv7;
use yaxpeax_arm::armv8::a64::ARMv8;
use yaxpeax_arch::{Arch, Decoder, U8Reader};

#[allow(dead_code)]
pub struct ArmAnalysis {
    pub functions: Vec<(u64, u64)>,   // (start, end exclusive)
    pub calls: Vec<(u64, u64, u8)>,   // (src_va, dst_va, kind) 0=call(BL), 1=jmp(B)
}

const MAX_FUNC_INSN: usize = 0x1000;

/// yaxpeax-arm 0.5.0 (latest) panics with "register number out of range" on
/// some ARMv7/Thumb encodings instead of returning an error. Run `f` so such
/// a panic means "undecodable", without printing it; other panics still print.
pub(crate) fn guarded<T>(f: impl FnOnce() -> Option<T>) -> Option<T> {
    crate::image::guarded(f).unwrap_or_else(|| {
        CAUGHT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        None
    })
}

/// Decoder panics turned into data words so far (for tests and diagnostics).
pub static CAUGHT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// Decode one instruction at va; returns (length, formatted text).
fn decode_one(img: &Image, va: u64) -> Option<(usize, String)> {
    let rva = va.checked_sub(img.image_base)? as usize;
    let bytes = img.rva_slice(rva, 4)?;
    let mut reader = U8Reader::new(bytes);
    let decoder = <ARMv8 as Arch>::Decoder::default();
    match decoder.decode(&mut reader) {
        Ok(inst) => Some((4, inst.to_string())),
        Err(_) => None,
    }
}

/// Thumb and Thumb-2. Length is 2 bytes, or 4 when the instruction is wide.
pub fn disasm_thumb_range(img: &Image, va: u64, count: usize) -> Vec<(u64, String)> {
    let mut out = Vec::new();
    let mut ip = va;
    for _ in 0..count {
        match decode_thumb(img, ip) {
            Some((len, text)) => {
                out.push((ip, text));
                ip += len as u64;
            }
            None => break,
        }
    }
    out
}

fn decode_thumb(img: &Image, va: u64) -> Option<(usize, String)> {
    if va < img.image_base {
        return None;
    }
    let rva = (va - img.image_base) as usize;
    let bytes = img.rva_slice(rva, 4).or_else(|| img.rva_slice(rva, 2))?;
    if bytes.len() < 2 {
        return None;
    }
    let decoder = <ARMv7 as Arch>::Decoder::default_thumb();
    let mut reader = U8Reader::new(bytes);
    let decoded = guarded(|| {
        let inst = decoder.decode(&mut reader).ok()?;
        Some((if inst.thumb && !inst.wide { 2 } else { 4 }, inst.to_string()))
    });
    match decoded {
        Some((len, text)) => {
            if bytes.len() < len {
                return None;
            }
            Some((len, text))
        }
        None => {
            let hw = u16::from_le_bytes([bytes[0], bytes[1]]);
            Some((2, format!(".hword {hw:#x}")))
        }
    }
}

/// A32 (ARM mode, not Thumb). Unknown words are emitted as `.word` and consume 4 bytes.
pub fn disasm_arm32_range(img: &Image, va: u64, count: usize) -> Vec<(u64, String)> {
    let mut out = Vec::new();
    let mut ip = va;
    for _ in 0..count {
        match decode_arm32(img, ip) {
            Some((len, text)) => {
                out.push((ip, text));
                ip += len as u64;
            }
            None => break,
        }
    }
    out
}

fn decode_arm32(img: &Image, va: u64) -> Option<(usize, String)> {
    if va < img.image_base {
        return None;
    }
    let rva = (va - img.image_base) as usize;
    let bytes = img.rva_slice(rva, 4)?;
    if bytes.len() < 4 {
        return None;
    }
    let mut raw = [bytes[0], bytes[1], bytes[2], bytes[3]];
    // ARM ELF is usually little-endian. Swap a big-endian image so the
    // decoder sees the instruction in its documented byte order.
    if img.data.len() >= 6 && img.data.starts_with(b"\x7fELF") && img.data[5] == 2 {
        raw.reverse();
    }
    let mut reader = U8Reader::new(&raw);
    let decoder = <ARMv7 as Arch>::Decoder::default();
    match guarded(|| decoder.decode(&mut reader).ok().map(|inst| inst.to_string())) {
        Some(text) => Some((4, text)),
        None => {
            let w = u32::from_le_bytes(raw);
            Some((4, format!(".word {w:#x}")))
        }
    }
}

/// Best-effort A32 function bounds: entry plus `bl` targets, cut at `bx lr`.
pub fn analyze_arm32(img: &Image) -> ArmAnalysis {
    let mut calls = Vec::new();
    let mut seeds = vec![img.entry];
    for sec in img.exec_sections() {
        let mut va = sec.va_start;
        while va + 4 <= sec.va_end {
            if let Some((_, text)) = decode_arm32(img, va) {
                let t = text.trim();
                if t.starts_with("bl ") || t.starts_with("bl\t") {
                    if let Some(target) = branch_target(t, va) {
                        calls.push((va, target, 0));
                        seeds.push(target);
                    }
                }
            }
            va += 4;
        }
    }
    seeds.sort_unstable();
    seeds.dedup();
    let mut functions = Vec::new();
    for (i, &seed) in seeds.iter().enumerate() {
        let Some(sec) = img.section_of(seed).filter(|s| s.executable) else {
            continue;
        };
        let limit = seeds.get(i + 1).copied().unwrap_or(u64::MAX).min(sec.va_end);
        let mut ip = seed;
        let mut n = 0usize;
        while ip + 4 <= limit && n < MAX_FUNC_INSN {
            match decode_arm32(img, ip) {
                Some((_, text)) => {
                    ip += 4;
                    let t = text.trim();
                    if t.contains("bx") && t.contains("lr") {
                        break;
                    }
                }
                None => break,
            }
            n += 1;
        }
        if ip > seed {
            functions.push((seed, ip));
        }
    }
    ArmAnalysis { functions, calls }
}

pub fn disasm_arm64_range(img: &Image, va: u64, count: usize) -> Vec<(u64, String)> {
    let mut out = Vec::new();
    let mut ip = va;
    for _ in 0..count {
        match decode_one(img, ip) {
            Some((_, text)) => {
                out.push((ip, text));
                ip += 4;
            }
            None => break,
        }
    }
    out
}

/// Extract a branch target from formatted A64 text. yaxpeax renders the
/// *relative byte offset* (e.g. "bl #0x8"), so resolve to va +/- offset.
fn branch_target(text: &str, va: u64) -> Option<u64> {
    let idx = text.find("0x")?;
    let signed = text[..idx].ends_with('-');
    let rest = &text[idx + 2..];
    let hex: String = rest.chars().take_while(|c| c.is_ascii_hexdigit()).collect();
    if hex.is_empty() {
        return None;
    }
    let v = u64::from_str_radix(&hex, 16).ok()?;
    // a target outside the 64-bit address space is not a target
    if signed { va.checked_sub(v) } else { va.checked_add(v) }
}

fn classify(text: &str) -> (&str, bool) {
    // (mnemonic-ish prefix, is_call)
    let t = text.trim();
    if t.starts_with("bl ") || t.starts_with("blr") || t == "blr" {
        ("bl", true)
    } else if t.starts_with("b.") {
        ("bcond", false)
    } else if t.starts_with("cbz ") || t.starts_with("cbnz ") || t.starts_with("tbz ")
        || t.starts_with("tbnz ")
    {
        ("cb", false)
    } else if t.starts_with("b ") || t.starts_with("b\t") || t == "b" {
        ("b", false)
    } else if t.starts_with("br ") || t == "br" || t.starts_with("ret") {
        ("br", false)
    } else {
        ("", false)
    }
}

pub fn analyze_arm64(img: &Image) -> ArmAnalysis {
    let mut calls: Vec<(u64, u64, u8)> = Vec::new();
    let mut seeds: Vec<u64> = vec![img.entry];
    let mut per_insn_branch: Vec<(u64, String)> = Vec::new();

    for sec in img.exec_sections() {
        let start = (sec.va_start - img.image_base) as usize;
        let len = (sec.va_end - sec.va_start) as usize;
        let bytes = match img.rva_slice(start, len) {
            Some(b) => b,
            None => continue,
        };
        let chunks: Vec<&[u8]> = bytes.chunks(4).collect();
        for (i, word) in chunks.iter().enumerate() {
            let va = sec.va_start + (i as u64) * 4;
            if word.len() < 4 {
                break;
            }
            let mut reader = U8Reader::new(word);
            let decoder = <ARMv8 as Arch>::Decoder::default();
            let text = match decoder.decode(&mut reader) {
                Ok(inst) => inst.to_string(),
                Err(_) => {
                    per_insn_branch.push((va, String::new()));
                    continue;
                }
            };
            let (kind, _is_call) = classify(&text);
            if !kind.is_empty() {
                if let Some(target) = branch_target(&text, va) {
                    match kind {
                        "bl" => {
                            calls.push((va, target, 0));
                            seeds.push(target);
                        }
                        "b" => {
                            calls.push((va, target, 1));
                        }
                        _ => {} // local conditional branches: no seeds
                    }
                }
            }
            per_insn_branch.push((va, text));
        }
    }

    // Bound functions from seeds: walk 4-byte instructions until ret / br /
    // b outside the seed's ±0x4000 window / invalid / MAX.
    let mut sorted_seeds: Vec<u64> = {
        let mut s = seeds.clone();
        s.sort_unstable();
        s.dedup();
        s
    };
    let mut functions: Vec<(u64, u64)> = Vec::new();
    for seed in sorted_seeds.drain(..) {
        if let Some((s, e)) = functions.last() {
            if seed < *e {
                continue; // covered by a previous function
            }
            let _ = s;
        }
        let mut ip = seed;
        for _ in 0..MAX_FUNC_INSN {
            match per_insn_branch.get(((ip - img.image_base) as usize) / 4) {
                Some((_, text)) if !text.is_empty() => {
                    let (kind, _) = classify(text);
                    if kind == "br" && text.starts_with("ret") {
                        ip += 4;
                        break;
                    }
                    if kind == "b" {
                        // tail-call to far target ends the function
                        if let Some(t) = branch_target(text, ip) {
                            if t.abs_diff(seed) > 0x4000 {
                                break;
                            }
                        }
                        ip += 4;
                        break;
                    }
                    ip += 4;
                }
                _ => break, // invalid or out of mapped range
            }
        }
        functions.push((seed, ip));
    }
    ArmAnalysis { functions, calls }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decoder_panics_become_data_words() {
        // 200 000 deterministic pseudo-random words: yaxpeax-arm 0.5.0 panics on
        // some of them ("register number out of range"); none may escape.
        let mut s = 0x9E37_79B9_7F4A_7C15u64;
        let mut code = Vec::with_capacity(800_000);
        for _ in 0..200_000 {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            code.extend_from_slice(&(s as u32).to_le_bytes());
        }
        let img = Image {
            path: "t".into(),
            image_base: 0,
            entry: 0,
            sections: vec![crate::image::Section {
                name: ".t".into(),
                va_start: 0,
                va_end: code.len() as u64,
                executable: true,
                file_offset: 0,
            }],
            exports: Vec::new(),
            imports: Vec::new(),
            mapped: code.clone(),
            data: code,
            architecture: Some("arm".into()),
            is_pe: false, symbols: Vec::new(),
        };
        assert_eq!(disasm_arm32_range(&img, 0, 200_000).len(), 200_000);
        assert!(disasm_thumb_range(&img, 0, 200_000).len() >= 100_000);
        // the guard really was exercised
        assert!(CAUGHT.load(std::sync::atomic::Ordering::Relaxed) > 0);
    }

    #[test]
    fn decodes_bl_and_ret() {
        // bl +2 instructions (target = pc+8), then ret
        let base = 0x1000u64;
        let mut mapped = vec![0u8; 32];
        mapped[0..4].copy_from_slice(&0x94000002u32.to_le_bytes()); // bl 0x1008
        mapped[8..12].copy_from_slice(&0xd65f03c0u32.to_le_bytes()); // ret
        let img = Image {
            path: "t".into(),
            image_base: base,
            entry: base,
            sections: vec![crate::image::Section {
                name: "LOADX".into(),
                va_start: base,
                va_end: base + 32,
                executable: true,
                file_offset: 0,
            }],
            exports: vec![],
            imports: vec![],
            data: mapped.clone(),
            mapped,
            architecture: None,
            is_pe: false, symbols: Vec::new(),
        };
        let an = analyze_arm64(&img);
        assert!(an.calls.iter().any(|(s, d, k)| *s == base && *d == base + 8 && *k == 0),
            "{:?}", an.calls);
        assert!(an.functions.iter().any(|(s, e)| *s == base && *e >= base + 12),
            "{:?}", an.functions);
        let listing = disasm_arm64_range(&img, base, 4);
        assert!(listing[0].1.starts_with("bl"), "{:?}", listing[0]);
    }

    #[test]
    fn decodes_armv7_adds() {
        // adds r0, r0, r0  — memory bytes from yaxpeax-arm's own vectors.
        let base = 0x1000u64;
        let mapped = vec![0x00, 0x00, 0x90, 0xe0];
        let img = Image {
            path: "t".into(),
            image_base: base,
            entry: base,
            sections: vec![crate::image::Section {
                name: "LOADX".into(),
                va_start: base,
                va_end: base + 4,
                executable: true,
                file_offset: 0,
            }],
            exports: vec![],
            imports: vec![],
            data: mapped.clone(),
            mapped,
            architecture: None,
            is_pe: false, symbols: Vec::new(),
        };
        let listing = disasm_arm32_range(&img, base, 1);
        assert_eq!(listing.len(), 1);
        assert!(listing[0].1.contains("add"), "{:?}", listing[0]);
    }

    #[test]
    fn decodes_thumb_mov_and_wide_nop() {
        // movs r0, #1 ; nop.w
        let base = 0x1000u64;
        let mapped = vec![0x01, 0x20, 0xaf, 0xf3, 0x00, 0x80, 0x00, 0x00];
        let img = Image {
            path: "t".into(),
            image_base: base,
            entry: base,
            sections: vec![crate::image::Section {
                name: "LOADX".into(),
                va_start: base,
                va_end: base + 8,
                executable: true,
                file_offset: 0,
            }],
            exports: vec![],
            imports: vec![],
            data: mapped.clone(),
            mapped,
            architecture: None,
            is_pe: false, symbols: Vec::new(),
        };
        let listing = disasm_thumb_range(&img, base, 2);
        assert!(listing.len() >= 2, "{listing:?}");
        assert!(listing[0].1.to_lowercase().contains("mov") && listing[0].1.contains("r0"), "{listing:?}");
        assert_eq!(listing[1].0, base + 2, "{listing:?}");
        assert!(listing[1].1.to_lowercase().contains("nop"), "{listing:?}");
    }
}
