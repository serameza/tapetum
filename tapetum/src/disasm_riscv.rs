//! RISC-V disassembly and function discovery (RV32I/RV64I base + M extension).
//!
//! Only 32-bit instructions are decoded (no compressed/RVC), little-endian,
//! read from the RVA-mapped image like the other architecture passes.
//! 16-bit slots are reported as `.2byte` so the sweep stays aligned.

use crate::image::Image;

const ABI: [&str; 32] = [
    "zero", "ra", "sp", "gp", "tp", "t0", "t1", "t2", "s0", "s1", "a0", "a1", "a2", "a3", "a4",
    "a5", "a6", "a7", "s2", "s3", "s4", "s5", "s6", "s7", "s8", "s9", "s10", "s11", "t3", "t4",
    "t5", "t6",
];

fn rn(i: u32) -> &'static str {
    ABI[(i & 31) as usize]
}

/// What a decoded instruction means for function discovery.
#[derive(Clone, Copy)]
enum Kind {
    Call(u64), // jal with rd != zero: target is a function entry
    Ret,       // jalr zero,ra,0
    Other,
}

struct Decoded {
    len: usize,
    text: String,
    kind: Kind,
}

fn bad(w: u32) -> Option<Decoded> {
    Some(Decoded { len: 4, text: format!(".word 0x{w:08x}"), kind: Kind::Other })
}

/// I-type immediate, sign-extended.
fn i_imm(w: u32) -> i64 {
    ((w as i32) >> 20) as i64
}

/// S-type immediate, sign-extended.
fn s_imm(w: u32) -> i64 {
    let lo = ((w >> 7) & 0x1f) as i32;
    let hi = (w as i32) >> 25; // top 7 bits, sign-extended
    ((hi << 5) | lo) as i64
}

/// B-type immediate, sign-extended (bit 12 is the sign).
fn b_imm(w: u32) -> i64 {
    let sign = (w as i32) >> 31; // 0 or -1
    let imm = (sign << 12)
        | ((((w >> 7) & 1) as i32) << 11)
        | ((((w >> 25) & 0x3f) as i32) << 5)
        | ((((w >> 8) & 0xf) as i32) << 1);
    imm as i64
}

/// J-type immediate, sign-extended (bit 20 is the sign).
fn j_imm(w: u32) -> i64 {
    let sign = (w as i32) >> 31; // 0 or -1
    let imm = (sign << 20)
        | ((((w >> 12) & 0xff) as i32) << 12)
        | ((((w >> 20) & 1) as i32) << 11)
        | ((((w >> 21) & 0x3ff) as i32) << 1);
    imm as i64
}

fn decode_at(img: &Image, va: u64) -> Option<Decoded> {
    if va < img.image_base {
        return None;
    }
    let rva = (va - img.image_base) as usize;
    let b = img.rva_slice(rva, 4)?;
    if b.len() < 2 {
        return None;
    }
    if b[0] & 3 != 3 {
        // Compressed (16-bit) slot: not decoded, skip half a word.
        let h = u16::from_le_bytes([b[0], b[1]]);
        return Some(Decoded { len: 2, text: format!(".2byte 0x{h:04x}"), kind: Kind::Other });
    }
    if b.len() < 4 {
        return None;
    }
    let w = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
    let opcode = w & 0x7f;
    let rd = (w >> 7) & 31;
    let f3 = (w >> 12) & 7;
    let rs1 = (w >> 15) & 31;
    let rs2 = (w >> 20) & 31;

    let text: String;
    let mut kind = Kind::Other;
    match opcode {
        0x37 => text = format!("lui {},0x{:x}", rn(rd), w & 0xffff_f000),
        0x17 => text = format!("auipc {},0x{:x}", rn(rd), w & 0xffff_f000),
        0x6f => {
            // jal
            let target = va.wrapping_add(j_imm(w) as u64);
            if rd != 0 {
                kind = Kind::Call(target);
            }
            text = format!("jal {},0x{target:x}", rn(rd));
        }
        0x67 if f3 == 0 => {
            // jalr
            if rd == 0 && rs1 == 1 && i_imm(w) == 0 {
                kind = Kind::Ret;
                text = "ret".into();
            } else {
                text = format!("jalr {},{}({})", rn(rd), i_imm(w), rn(rs1));
            }
        }
        0x63 => {
            let name = match f3 {
                0 => "beq",
                1 => "bne",
                4 => "blt",
                5 => "bge",
                6 => "bltu",
                7 => "bgeu",
                _ => return bad(w),
            };
            let target = va.wrapping_add(b_imm(w) as u64);
            text = format!("{name} {},{},0x{target:x}", rn(rs1), rn(rs2));
        }
        0x03 => {
            let name = match f3 {
                0 => "lb",
                1 => "lh",
                2 => "lw",
                4 => "lbu",
                5 => "lhu",
                6 => "ld",
                _ => return bad(w),
            };
            text = format!("{name} {},{}({})", rn(rd), i_imm(w), rn(rs1));
        }
        0x23 => {
            let name = match f3 {
                0 => "sb",
                1 => "sh",
                2 => "sw",
                3 => "sd",
                _ => return bad(w),
            };
            text = format!("{name} {},{}({})", rn(rs2), s_imm(w), rn(rs1));
        }
        0x13 => {
            // OP-IMM
            let name = match f3 {
                0 => "addi",
                2 => "slti",
                3 => "sltiu",
                4 => "xori",
                6 => "ori",
                7 => "andi",
                1 => {
                    if w >> 26 == 0 {
                        let sh = (w >> 20) & 0x3f;
                        text = format!("slli {},{},{}", rn(rd), rn(rs1), sh);
                        return Some(Decoded { len: 4, text, kind });
                    }
                    return bad(w);
                }
                5 => {
                    let sh = (w >> 20) & 0x3f;
                    let name = match w >> 26 {
                        0 => "srli",
                        0x10 => "srai",
                        _ => return bad(w),
                    };
                    text = format!("{name} {},{},{}", rn(rd), rn(rs1), sh);
                    return Some(Decoded { len: 4, text, kind });
                }
                _ => return bad(w),
            };
            text = format!("{name} {},{},{}", rn(rd), rn(rs1), i_imm(w));
        }
        0x1b => {
            // OP-IMM-32 (RV64)
            let name = match f3 {
                0 => "addiw",
                1 => {
                    if w >> 25 == 0 {
                        let sh = (w >> 20) & 0x1f;
                        text = format!("slliw {},{},{}", rn(rd), rn(rs1), sh);
                        return Some(Decoded { len: 4, text, kind });
                    }
                    return bad(w);
                }
                5 => {
                    let sh = (w >> 20) & 0x1f;
                    let name = match w >> 25 {
                        0 => "srliw",
                        0x20 => "sraiw",
                        _ => return bad(w),
                    };
                    text = format!("{name} {},{},{}", rn(rd), rn(rs1), sh);
                    return Some(Decoded { len: 4, text, kind });
                }
                _ => return bad(w),
            };
            text = format!("{name} {},{},{}", rn(rd), rn(rs1), i_imm(w));
        }
        0x33 => {
            // OP (+ M)
            let f7 = w >> 25;
            let name = match (f7, f3) {
                (0, 0) => "add",
                (0, 1) => "sll",
                (0, 2) => "slt",
                (0, 3) => "sltu",
                (0, 4) => "xor",
                (0, 5) => "srl",
                (0, 6) => "or",
                (0, 7) => "and",
                (0x20, 0) => "sub",
                (0x20, 5) => "sra",
                (1, 0) => "mul",
                (1, 1) => "mulh",
                (1, 2) => "mulhsu",
                (1, 3) => "mulhu",
                (1, 4) => "div",
                (1, 5) => "divu",
                (1, 6) => "rem",
                (1, 7) => "remu",
                _ => return bad(w),
            };
            text = format!("{name} {},{},{}", rn(rd), rn(rs1), rn(rs2));
        }
        0x3b => {
            // OP-32 (RV64, + M)
            let f7 = w >> 25;
            let name = match (f7, f3) {
                (0, 0) => "addw",
                (0, 1) => "sllw",
                (0, 5) => "srlw",
                (0x20, 0) => "subw",
                (0x20, 5) => "sraw",
                (1, 0) => "mulw",
                (1, 4) => "divw",
                (1, 5) => "divuw",
                (1, 6) => "remw",
                (1, 7) => "remuw",
                _ => return bad(w),
            };
            text = format!("{name} {},{},{}", rn(rd), rn(rs1), rn(rs2));
        }
        0x73 => {
            // SYSTEM
            match (f3, w >> 20) {
                (0, 0) => text = "ecall".into(),
                (0, 1) => text = "ebreak".into(),
                _ => return bad(w),
            }
        }
        0x0f if f3 == 0 => text = "fence".into(),
        _ => return bad(w),
    }
    Some(Decoded { len: 4, text, kind })
}

/// Disassemble `count` RV32/RV64 instructions starting at `va`.
pub fn disasm_riscv_range(img: &Image, va: u64, count: usize) -> Vec<(u64, String)> {
    let mut out = Vec::new();
    let mut ip = va;
    for _ in 0..count {
        match decode_at(img, ip) {
            Some(d) => {
                out.push((ip, d.text));
                ip += d.len as u64;
            }
            None => break,
        }
    }
    out
}

const MAX_FUNC_INSN: usize = 0x1000;

/// Linear-sweep function discovery over executable sections.
/// Function starts are the entry point and the targets of `jal` calls
/// (rd != zero); a function ends after a `ret` (jalr zero,ra,0), at the
/// next discovered start, or at the section end. Returns (start, end)
/// pairs with `end` exclusive.
pub fn analyze_riscv(img: &Image) -> Vec<(u64, u64)> {
    let mut starts: Vec<u64> = Vec::new();
    if let Some(s) = img.section_of(img.entry) {
        if s.executable {
            starts.push(img.entry);
        }
    }
    for sec in img.exec_sections() {
        let mut va = sec.va_start;
        while va < sec.va_end {
            match decode_at(img, va) {
                Some(d) => {
                    if let Kind::Call(target) = d.kind {
                        starts.push(target);
                    }
                    va += d.len as u64;
                }
                None => va += 2,
            }
        }
    }
    starts.sort_unstable();
    starts.dedup();

    let mut funcs = Vec::new();
    for (i, &st) in starts.iter().enumerate() {
        let sec = match img.section_of(st) {
            Some(s) if s.executable => s,
            _ => continue,
        };
        let limit = starts.get(i + 1).copied().unwrap_or(u64::MAX).min(sec.va_end);
        let mut cur = st;
        let mut end = st;
        let mut n = 0usize;
        while cur < limit && n < MAX_FUNC_INSN {
            match decode_at(img, cur) {
                Some(d) => {
                    cur += d.len as u64;
                    end = cur;
                    if matches!(d.kind, Kind::Ret) {
                        break;
                    }
                }
                None => {
                    cur += 2;
                    n += 1;
                }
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

    fn words(ws: &[u32]) -> Vec<u8> {
        ws.iter().flat_map(|w| w.to_le_bytes()).collect()
    }

    fn image_with(code: &[u8], base: u64, entry: u64) -> Image {
        let mapped = code.to_vec();
        Image {
            path: "test".into(),
            image_base: base,
            entry,
            sections: vec![Section {
                name: ".text".into(),
                va_start: base,
                va_end: base + code.len() as u64,
                executable: true,
                file_offset: 0,
            }],
            exports: vec![],
            imports: vec![],
            data: mapped.clone(),
            mapped,
            architecture: None,
            is_pe: false, symbols: Vec::new(),
        }
    }

    fn image(code: &[u8], base: u64) -> Image {
        image_with(code, base, base)
    }

    fn texts(img: &Image, va: u64, count: usize) -> Vec<String> {
        disasm_riscv_range(img, va, count).into_iter().map(|(_, t)| t).collect()
    }

    #[test]
    fn riscv_immediates_and_memory() {
        // 0x00a50513 is addi a0,a0,10 (the imm field is 10). Then lw, sd, ret.
        let img = image(&words(&[0x00a5_0513, 0x0081_2503, 0x00a1_3823, 0x0000_8067]), 0x1000);
        let out = disasm_riscv_range(&img, 0x1000, 10);
        assert_eq!(out.len(), 4);
        assert_eq!(out[0], (0x1000, "addi a0,a0,10".to_string()));
        assert_eq!(out[1], (0x1004, "lw a0,8(sp)".to_string()));
        assert_eq!(out[2], (0x1008, "sd a0,16(sp)".to_string()));
        assert_eq!(out[3], (0x100c, "ret".to_string()));
    }

    #[test]
    fn riscv_branches_and_jal() {
        // jal ra,+16 ; beq at 0x1004 with B-imm 0x48 -> 0x104c ; bne imm -2064 -> 0x7f8
        let img = image(&words(&[0x0100_00ef, 0x0405_0463, 0xfeb5_1863]), 0x1000);
        assert_eq!(
            texts(&img, 0x1000, 3),
            ["jal ra,0x1010", "beq a0,zero,0x104c", "bne a0,a1,0x7f8"]
        );
    }

    #[test]
    fn riscv_alu_mul_and_system() {
        let code = words(&[
            0x4015_0533, // sub a0,a0,ra  (rs2 field is x1)
            0x0225_8533, // mul a0,a1,sp  (rs2 field is x2)
            0x0015_051b, // addiw a0,a0,1
            0x0015_053b, // addw a0,a0,ra
            0x4085_5513, // srai a0,a0,8
            0x1234_5537, // lui a0,0x12345000
            0x0080_82e7, // jalr t0,8(ra)
            0x0000_0073, // ecall
            0x0010_0073, // ebreak
            0x0ff0_000f, // fence
        ]);
        let img = image(&code, 0x1000);
        assert_eq!(
            texts(&img, 0x1000, 10),
            [
                "sub a0,a0,ra",
                "mul a0,a1,sp",
                "addiw a0,a0,1",
                "addw a0,a0,ra",
                "srai a0,a0,8",
                "lui a0,0x12345000",
                "jalr t0,8(ra)",
                "ecall",
                "ebreak",
                "fence",
            ]
        );
    }

    #[test]
    fn riscv_unknown_and_compressed_slot() {
        let img = image(&[0xff, 0xff, 0xff, 0xff, 0x01, 0x00], 0x1000);
        assert_eq!(
            texts(&img, 0x1000, 2),
            [".word 0xffffffff", ".2byte 0x0001"]
        );
    }

    #[test]
    fn riscv_analyze_functions() {
        let code = words(&[
            0x0100_00ef, // 0x1000: jal ra,0x1010   (call -> new function)
            0x00a5_0513, // 0x1004: addi a0,a0,4
            0x0000_8067, // 0x1008: ret             (ends function 1)
            0x0000_0013, // 0x100c: addi zero,zero,0 (padding)
            0x00a5_0513, // 0x1010: addi a0,a0,4
            0x0000_8067, // 0x1014: ret             (ends function 2)
        ]);
        let img = image_with(&code, 0x1000, 0x1000);
        assert_eq!(analyze_riscv(&img), vec![(0x1000, 0x100c), (0x1010, 0x1018)]);
    }
}
