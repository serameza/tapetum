//! MIPS32/MIPS64 disassembler. Instructions are 4 bytes. Raw blobs and
//! big-endian ELF are decoded big-endian; little-endian ELF (`EI_DATA` = 1)
//! is decoded little-endian. Unknown words are `.word`.

use crate::image::Image;

const REG: [&str; 32] = [
    "zero", "at", "v0", "v1", "a0", "a1", "a2", "a3", "t0", "t1", "t2", "t3", "t4", "t5", "t6",
    "t7", "s0", "s1", "s2", "s3", "s4", "s5", "s6", "s7", "t8", "t9", "k0", "k1", "gp", "sp", "fp",
    "ra",
];

fn reg(i: u32) -> String {
    format!("${}", REG[(i & 31) as usize])
}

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

fn branch_target(va: u64, imm: u32) -> u64 {
    let off = ((imm as i16) as i64) << 2;
    (va as i64).wrapping_add(4).wrapping_add(off) as u64
}

fn jump_target(va: u64, word: u32) -> u64 {
    let idx = (word & 0x03ff_ffff) as u64;
    (va.wrapping_add(4) & !0x0fff_ffff) | (idx << 2)
}

fn decode_word(va: u64, word: u32) -> Decoded {
    if word == 0 {
        return Decoded { text: "nop".into(), flow: Flow::Next };
    }
    let op = word >> 26;
    let rs = (word >> 21) & 31;
    let rt = (word >> 16) & 31;
    let rd = (word >> 11) & 31;
    let sa = (word >> 6) & 31;
    let funct = word & 63;
    let imm = word & 0xffff;
    let simm = imm as i16;
    let bad = Decoded { text: format!(".word {word:#010x}"), flow: Flow::Next };

    let decoded = match op {
        0 => {
            let text = match funct {
                0x00 => format!("sll {},{},{sa}", reg(rd), reg(rt)),
                0x02 => format!("srl {},{},{sa}", reg(rd), reg(rt)),
                0x03 => format!("sra {},{},{sa}", reg(rd), reg(rt)),
                0x04 => format!("sllv {},{},{}", reg(rd), reg(rt), reg(rs)),
                0x06 => format!("srlv {},{},{}", reg(rd), reg(rt), reg(rs)),
                0x07 => format!("srav {},{},{}", reg(rd), reg(rt), reg(rs)),
                0x08 => format!("jr {}", reg(rs)),
                0x09 => format!("jalr {},{}", reg(rd), reg(rs)),
                0x0c => "syscall".into(),
                0x0d => "break".into(),
                0x10 => format!("mfhi {}", reg(rd)),
                0x11 => format!("mthi {}", reg(rs)),
                0x12 => format!("mflo {}", reg(rd)),
                0x13 => format!("mtlo {}", reg(rs)),
                0x18 => format!("mult {},{}", reg(rs), reg(rt)),
                0x19 => format!("multu {},{}", reg(rs), reg(rt)),
                0x1a => format!("div {},{}", reg(rs), reg(rt)),
                0x1b => format!("divu {},{}", reg(rs), reg(rt)),
                0x20 => format!("add {},{},{}", reg(rd), reg(rs), reg(rt)),
                0x21 => format!("addu {},{},{}", reg(rd), reg(rs), reg(rt)),
                0x22 => format!("sub {},{},{}", reg(rd), reg(rs), reg(rt)),
                0x23 => format!("subu {},{},{}", reg(rd), reg(rs), reg(rt)),
                0x24 => format!("and {},{},{}", reg(rd), reg(rs), reg(rt)),
                0x25 => format!("or {},{},{}", reg(rd), reg(rs), reg(rt)),
                0x26 => format!("xor {},{},{}", reg(rd), reg(rs), reg(rt)),
                0x27 => format!("nor {},{},{}", reg(rd), reg(rs), reg(rt)),
                0x2a => format!("slt {},{},{}", reg(rd), reg(rs), reg(rt)),
                0x2b => format!("sltu {},{},{}", reg(rd), reg(rs), reg(rt)),
                0x2c => format!("dadd {},{},{}", reg(rd), reg(rs), reg(rt)),
                0x2d => format!("daddu {},{},{}", reg(rd), reg(rs), reg(rt)),
                0x2e => format!("dsub {},{},{}", reg(rd), reg(rs), reg(rt)),
                0x2f => format!("dsubu {},{},{}", reg(rd), reg(rs), reg(rt)),
                _ => return bad,
            };
            let flow = if funct == 0x08 && rs == 31 { Flow::Return } else { Flow::Next };
            Decoded { text, flow }
        }
        0x01 => {
            let target = branch_target(va, imm);
            let name = match rt {
                0 => "bltz",
                1 => "bgez",
                16 => "bltzal",
                17 => "bgezal",
                _ => return bad,
            };
            Decoded { text: format!("{name} {},{target:#x}", reg(rs)), flow: Flow::Next }
        }
        0x02 => {
            let target = jump_target(va, word);
            Decoded { text: format!("j {target:#x}"), flow: Flow::Next }
        }
        0x03 => {
            let target = jump_target(va, word);
            Decoded { text: format!("jal {target:#x}"), flow: Flow::Call(target) }
        }
        0x04 | 0x05 | 0x06 | 0x07 => {
            let target = branch_target(va, imm);
            let name = ["beq", "bne", "blez", "bgtz"][(op - 4) as usize];
            let text = if op <= 5 {
                format!("{name} {},{},{target:#x}", reg(rs), reg(rt))
            } else {
                format!("{name} {},{target:#x}", reg(rs))
            };
            Decoded { text, flow: Flow::Next }
        }
        0x08 => Decoded { text: format!("addi {},{},{simm}", reg(rt), reg(rs)), flow: Flow::Next },
        0x09 => Decoded { text: format!("addiu {},{},{simm}", reg(rt), reg(rs)), flow: Flow::Next },
        0x0a => Decoded { text: format!("slti {},{},{simm}", reg(rt), reg(rs)), flow: Flow::Next },
        0x0b => Decoded { text: format!("sltiu {},{},{simm}", reg(rt), reg(rs)), flow: Flow::Next },
        0x0c => Decoded { text: format!("andi {},{},{imm:#x}", reg(rt), reg(rs)), flow: Flow::Next },
        0x0d => Decoded { text: format!("ori {},{},{imm:#x}", reg(rt), reg(rs)), flow: Flow::Next },
        0x0e => Decoded { text: format!("xori {},{},{imm:#x}", reg(rt), reg(rs)), flow: Flow::Next },
        0x0f => Decoded { text: format!("lui {},{imm:#x}", reg(rt)), flow: Flow::Next },
        0x20 | 0x21 | 0x23 | 0x24 | 0x25 | 0x28 | 0x29 | 0x2b | 0x37 | 0x3f => {
            let name = match op {
                0x20 => "lb",
                0x21 => "lh",
                0x23 => "lw",
                0x24 => "lbu",
                0x25 => "lhu",
                0x28 => "sb",
                0x29 => "sh",
                0x2b => "sw",
                0x37 => "ld",
                0x3f => "sd",
                _ => unreachable!(),
            };
            Decoded {
                text: format!("{name} {},{simm}({})", reg(rt), reg(rs)),
                flow: Flow::Next,
            }
        }
        _ => bad,
    };
    decoded
}

fn decode_at(img: &Image, va: u64) -> Option<Decoded> {
    word_at(img, va).map(|w| decode_word(va, w))
}

pub fn disasm_mips_range(img: &Image, va: u64, count: usize) -> Vec<(u64, String)> {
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

/// Function starts are the image entry and `jal` targets. A function ends at
/// `jr $ra` or at the next start.
pub fn analyze_mips(img: &Image) -> Vec<(u64, u64)> {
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
    fn addu_jr_and_branch() {
        // addu $t0,$s1,$s2 ; jr $ra ; beq $zero,$zero,+8 (from 0x1008 -> 0x1010)
        let img = image(&[0x0232_4021, 0x03e0_0008, 0x1000_0001], 0x1000);
        let out = disasm_mips_range(&img, 0x1000, 3);
        assert_eq!(out[0].1, "addu $t0,$s1,$s2");
        assert_eq!(out[1].1, "jr $ra");
        assert_eq!(out[2].1, "beq $zero,$zero,0x1010");
    }

    #[test]
    fn jal_is_a_function_start() {
        // jal to the next word's region: index = (0x1004 >> 2) with region of 0x1004
        // j target = (pc+4 & ~0x0fffffff) | (idx << 2). For va 0x1000, region is 0.
        // idx << 2 = 0x1004 => idx = 0x401. word = (3 << 26) | 0x401 = 0x0c000401
        let img = image(&[0x0c00_0401, 0x03e0_0008], 0x1000);
        let out = disasm_mips_range(&img, 0x1000, 1);
        assert_eq!(out[0].1, "jal 0x1004");
        let funcs = analyze_mips(&img);
        assert!(funcs.iter().any(|(s, _)| *s == 0x1004), "{funcs:?}");
    }
}
