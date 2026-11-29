//! PowerPC disassembler (user-mode subset). Instructions are 4 bytes,
//! big-endian for raw blobs and big-endian ELF, little-endian when the ELF
//! header says so (ppc64le).
//!
//! Relative branches use the address of the branch itself (CIA). That is the
//! PowerPC rule: `target = pc + sign_extend(LI) << 2`, or the absolute value
//! when AA is set.

use crate::image::Image;

enum Flow {
    Next,
    Call(u64),
    Return,
}

struct Decoded {
    text: String,
    flow: Flow,
}

fn big_endian(img: &Image) -> bool {
    let d = &img.data;
    if d.len() >= 6 && d.starts_with(b"\x7fELF") {
        return d[5] == 2;
    }
    if img.is_pe {
        return false;
    }
    true
}

fn word_at(img: &Image, va: u64) -> Option<u32> {
    if va < img.image_base {
        return None;
    }
    let rva = (va - img.image_base) as usize;
    let b = img.rva_slice(rva, 4)?;
    if b.len() < 4 {
        return None;
    }
    let raw = [b[0], b[1], b[2], b[3]];
    Some(if big_endian(img) { u32::from_be_bytes(raw) } else { u32::from_le_bytes(raw) })
}

fn r(n: u32) -> String {
    format!("r{}", n & 31)
}

fn sext16(imm: u32) -> i32 {
    imm as i16 as i32
}

fn dot(rc: u32) -> &'static str {
    if rc == 0 { "" } else { "." }
}

/// 24-bit LI, sign-extended, still in words (not yet shifted).
fn li_signed(word: u32) -> i32 {
    let li = ((word >> 2) & 0x00ff_ffff) as i32;
    if li & 0x0080_0000 != 0 { li | !0x00ff_ffff } else { li }
}

fn bd_signed(word: u32) -> i32 {
    let bd = ((word >> 2) & 0x3fff) as i32;
    if bd & 0x2000 != 0 { bd | !0x3fff } else { bd }
}

fn branch_abs(va: u64, words_off: i32, aa: bool) -> u64 {
    let off = (words_off as i64) << 2;
    if aa { off as u64 } else { (va as i64).wrapping_add(off) as u64 }
}

fn spr_number(word: u32) -> u32 {
    let encoded = (word >> 11) & 0x3ff;
    ((encoded & 0x1f) << 5) | ((encoded >> 5) & 0x1f)
}

fn bc_simple(bo: u32, bi: u32) -> Option<&'static str> {
    Some(match (bo, bi) {
        (12, 2) => "beq",
        (4, 2) => "bne",
        (12, 0) => "blt",
        (4, 0) => "bge",
        (12, 1) => "bgt",
        (4, 1) => "ble",
        (16, 0) => "bdnz",
        (18, 0) => "bdz",
        _ => return None,
    })
}

fn decode_word(va: u64, word: u32) -> Decoded {
    let op = word >> 26;
    let rd = (word >> 21) & 31;
    let ra = (word >> 16) & 31;
    let rb = (word >> 11) & 31;
    let xo = (word >> 1) & 0x3ff;
    let rc = word & 1;
    let simm = sext16(word);
    let bad = || Decoded { text: format!(".word {word:#010x}"), flow: Flow::Next };

    match op {
        14 => {
            let text = if ra == 0 {
                format!("li {},{simm}", r(rd))
            } else {
                format!("addi {},{},{simm}", r(rd), r(ra))
            };
            Decoded { text, flow: Flow::Next }
        }
        15 => {
            let text = if ra == 0 {
                format!("lis {},{simm}", r(rd))
            } else {
                format!("addis {},{},{simm}", r(rd), r(ra))
            };
            Decoded { text, flow: Flow::Next }
        }
        16 => {
            let bo = rd;
            let bi = ra;
            let aa = (word & 2) != 0;
            let lk = rc == 1;
            let target = branch_abs(va, bd_signed(word), aa);
            let text = if let Some(name) = bc_simple(bo, bi) {
                let link = if lk { "l" } else { "" };
                let abs = if aa { "a" } else { "" };
                format!("{name}{link}{abs} {target:#x}")
            } else {
                format!("bc {bo},{bi},{target:#x}")
            };
            Decoded { text, flow: Flow::Next }
        }
        18 => {
            let aa = (word & 2) != 0;
            let lk = rc == 1;
            let target = branch_abs(va, li_signed(word), aa);
            let name = match (lk, aa) {
                (false, false) => "b",
                (true, false) => "bl",
                (false, true) => "ba",
                (true, true) => "bla",
            };
            let flow = if lk && !aa { Flow::Call(target) } else { Flow::Next };
            Decoded { text: format!("{name} {target:#x}"), flow }
        }
        21 => {
            let sh = rb;
            let mb = (word >> 6) & 31;
            let me = (word >> 1) & 31;
            Decoded {
                text: format!("rlwinm{} {},{},{sh},{mb},{me}", dot(rc), r(ra), r(rd)),
                flow: Flow::Next,
            }
        }
        24 => Decoded { text: format!("ori {},{},{}", r(ra), r(rd), word & 0xffff), flow: Flow::Next },
        25 => Decoded { text: format!("oris {},{},{}", r(ra), r(rd), word & 0xffff), flow: Flow::Next },
        26 => Decoded { text: format!("xori {},{},{}", r(ra), r(rd), word & 0xffff), flow: Flow::Next },
        27 => Decoded { text: format!("xoris {},{},{}", r(ra), r(rd), word & 0xffff), flow: Flow::Next },
        28 => Decoded { text: format!("andi. {},{},{}", r(ra), r(rd), word & 0xffff), flow: Flow::Next },
        29 => Decoded { text: format!("andis. {},{},{}", r(ra), r(rd), word & 0xffff), flow: Flow::Next },
        32 => Decoded { text: format!("lwz {},{simm}({})", r(rd), r(ra)), flow: Flow::Next },
        34 => Decoded { text: format!("lbz {},{simm}({})", r(rd), r(ra)), flow: Flow::Next },
        36 => Decoded { text: format!("stw {},{simm}({})", r(rd), r(ra)), flow: Flow::Next },
        38 => Decoded { text: format!("stb {},{simm}({})", r(rd), r(ra)), flow: Flow::Next },
        40 => Decoded { text: format!("lhz {},{simm}({})", r(rd), r(ra)), flow: Flow::Next },
        44 => Decoded { text: format!("sth {},{simm}({})", r(rd), r(ra)), flow: Flow::Next },
        19 => {
            let bo = rd;
            let bi = ra;
            let lk = rc == 1;
            if xo == 16 {
                let text = if bo == 20 && bi == 0 && lk {
                    "blrl".into()
                } else if bo == 20 && bi == 0 {
                    "blr".into()
                } else {
                    format!("bclr {bo},{bi}")
                };
                let flow = if bo == 20 && bi == 0 && !lk { Flow::Return } else { Flow::Next };
                Decoded { text, flow }
            } else if xo == 528 {
                Decoded {
                    text: if bo == 20 && !lk { "bctr".into() } else { format!("bcctr {bo},{bi}") },
                    flow: Flow::Next,
                }
            } else {
                bad()
            }
        }
        31 => {
            let text = match xo {
                0 | 32 => {
                    let bf = (word >> 23) & 7;
                    let l = (word >> 21) & 1;
                    let name = if xo == 0 { "cmp" } else { "cmpl" };
                    if bf == 0 && l == 0 {
                        format!("{name}w {},{}", r(ra), r(rb))
                    } else {
                        format!("{name} {bf},{l},{},{}", r(ra), r(rb))
                    }
                }
                23 => format!("lwzx {},{},{}", r(rd), r(ra), r(rb)),
                24 => format!("slw{} {},{},{}", dot(rc), r(ra), r(rd), r(rb)),
                26 => format!("cntlzw{} {},{}", dot(rc), r(ra), r(rd)),
                28 => format!("and{} {},{},{}", dot(rc), r(ra), r(rd), r(rb)),
                40 => format!("subf{} {},{},{}", dot(rc), r(rd), r(ra), r(rb)),
                266 => format!("add{} {},{},{}", dot(rc), r(rd), r(ra), r(rb)),
                316 => format!("xor{} {},{},{}", dot(rc), r(ra), r(rd), r(rb)),
                339 | 467 => {
                    let spr = spr_number(word);
                    let special = match spr {
                        1 => Some("xer"),
                        8 => Some("lr"),
                        9 => Some("ctr"),
                        _ => None,
                    };
                    if xo == 339 {
                        match special {
                            Some("lr") => format!("mflr {}", r(rd)),
                            Some("ctr") => format!("mfctr {}", r(rd)),
                            Some("xer") => format!("mfxer {}", r(rd)),
                            _ => format!("mfspr {},{spr}", r(rd)),
                        }
                    } else {
                        match special {
                            Some("lr") => format!("mtlr {}", r(rd)),
                            Some("ctr") => format!("mtctr {}", r(rd)),
                            Some("xer") => format!("mtxer {}", r(rd)),
                            _ => format!("mtspr {spr},{}", r(rd)),
                        }
                    }
                }
                444 => {
                    if rd == rb {
                        format!("mr{} {},{}", dot(rc), r(ra), r(rd))
                    } else {
                        format!("or{} {},{},{}", dot(rc), r(ra), r(rd), r(rb))
                    }
                }
                536 => format!("srw{} {},{},{}", dot(rc), r(ra), r(rd), r(rb)),
                _ => return bad(),
            };
            Decoded { text, flow: Flow::Next }
        }
        _ => bad(),
    }
}

fn decode_at(img: &Image, va: u64) -> Option<Decoded> {
    word_at(img, va).map(|w| decode_word(va, w))
}

pub fn disasm_ppc_range(img: &Image, va: u64, count: usize) -> Vec<(u64, String)> {
    let mut out = Vec::new();
    let mut ip = va;
    for _ in 0..count {
        match decode_at(img, ip) {
            Some(d) => {
                out.push((ip, d.text));
                ip = ip.wrapping_add(4);
            }
            None => break,
        }
    }
    out
}

const MAX_FUNC_INSN: usize = 0x1000;

/// Function starts are the image entry and `bl` targets. A function ends at `blr`.
pub fn analyze_ppc(img: &Image) -> Vec<(u64, u64)> {
    let mut starts = Vec::new();
    if img.section_of(img.entry).map(|s| s.executable).unwrap_or(false) {
        starts.push(img.entry);
    }
    for sec in img.exec_sections() {
        let mut va = sec.va_start;
        while va + 4 <= sec.va_end {
            if let Some(Decoded { flow: Flow::Call(t), .. }) = decode_at(img, va) {
                starts.push(t);
            }
            va = va.wrapping_add(4);
        }
    }
    starts.sort_unstable();
    starts.dedup();
    let mut funcs = Vec::new();
    for (i, &st) in starts.iter().enumerate() {
        let Some(sec) = img.section_of(st).filter(|s| s.executable) else {
            continue;
        };
        let limit = starts.get(i + 1).copied().unwrap_or(u64::MAX).min(sec.va_end);
        let mut cur = st;
        let mut end = st;
        let mut n = 0usize;
        while cur + 4 <= limit && n < MAX_FUNC_INSN {
            match decode_at(img, cur) {
                Some(d) => {
                    cur = cur.wrapping_add(4);
                    end = cur;
                    if matches!(d.flow, Flow::Return) {
                        break;
                    }
                }
                None => break,
            }
            n += 1;
        }
        if end > st {
            funcs.push((st, end));
        }
    }
    funcs
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::image::{Image, Section};

    fn image(words: &[u32], base: u64) -> Image {
        let code: Vec<u8> = words.iter().flat_map(|w| w.to_be_bytes()).collect();
        Image {
            path: "t".into(),
            image_base: base,
            entry: base,
            sections: vec![Section {
                name: ".text".into(),
                va_start: base,
                va_end: base + code.len() as u64,
                executable: true,
                file_offset: 0,
            }],
            exports: vec![],
            imports: vec![],
            data: code.clone(),
            mapped: code,
            architecture: None,
            is_pe: false, symbols: Vec::new(),
        }
    }

    #[test]
    fn add_lwz_blr_mflr_and_branch() {
        // 0x7c832a14 is add r4,r3,r5 (rD=4, rA=3, rB=5). blr, lwz r3,8(r1), mflr r3.
        // b +8 at 0x100c -> 0x1014. Encoding 0x48000008.
        let img = image(&[0x7c83_2a14, 0x4e80_0020, 0x8061_0008, 0x7c68_02a6, 0x4800_0008], 0x1000);
        let out = disasm_ppc_range(&img, 0x1000, 5);
        assert_eq!(out[0].1, "add r4,r3,r5");
        assert_eq!(out[1].1, "blr");
        assert_eq!(out[2].1, "lwz r3,8(r1)");
        assert_eq!(out[3].1, "mflr r3");
        assert_eq!(out[4].1, "b 0x1018");
    }
}
