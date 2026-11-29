//! ARCv2 32-bit subset: the major-opcode 0x04 group (`add`, `adc`, `sub`, `mov`).
//! Field placement matches the Linux `arch/arc` JIT (`OPC_ADD` / `OPC_MOV`,
//! `OP_A` / `OP_B` / `OP_C`). Little-endian words. Register 62 is a long immediate
//! stored in the following word.

use crate::image::Image;

const LIM: u32 = 62;

pub fn disasm_arc_range(img: &Image, va: u64, count: usize) -> Vec<(u64, String)> {
    let mut out = Vec::new();
    let mut ip = va;
    for _ in 0..count {
        let Some((len, text)) = decode_at(img, ip) else { break };
        out.push((ip, text));
        ip += len as u64;
    }
    out
}

fn decode_at(img: &Image, va: u64) -> Option<(usize, String)> {
    let word = word_at(img, va)?;
    let major = (word >> 27) & 0x1F;
    if major != 0x04 {
        return Some((4, format!(".word {word:#x}")));
    }
    let sub = (word >> 16) & 0x3F;
    let flag = ((word >> 15) & 1) == 1;
    let imm = ((word >> 22) & 1) == 1;
    let a = word & 0x3F;
    let c = (word >> 6) & 0x3F;
    let b = ((word >> 24) & 7) | (((word >> 12) & 7) << 3);
    let (mnem, ops_reg) = match sub {
        0x00 => ("add", true),
        0x01 => ("adc", true),
        0x02 => ("sub", true),
        0x0A => ("mov", false),
        _ => return Some((4, format!(".word {word:#x}"))),
    };
    let suffix = if flag { ".f" } else { "" };
    let limm = if ops_reg {
        !imm && (a == LIM || b == LIM || c == LIM)
    } else {
        c == LIM
    };
    if limm {
        let extra = word_at(img, va + 4)?;
        let text = if ops_reg {
            format!("{mnem}{suffix} {}, {}, {extra:#x}", reg(a), reg(b))
        } else {
            format!("{mnem}{suffix} {}, {extra:#x}", reg(b))
        };
        return Some((8, text));
    }
    let text = if ops_reg {
        let src = if imm { format!("{c}") } else { reg(c) };
        format!("{mnem}{suffix} {}, {}, {src}", reg(a), reg(b))
    } else {
        format!("{mnem}{suffix} {}, {}", reg(b), reg(c))
    };
    Some((4, text))
}

fn reg(n: u32) -> String {
    if n == LIM { "limm".into() } else { format!("r{n}") }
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
    Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::image::{Image, Section};

    fn img(bytes: &[u8]) -> Image {
        Image {
            path: "t.bin".into(),
            image_base: 0,
            entry: 0,
            sections: vec![Section {
                name: ".text".into(),
                va_start: 0,
                va_end: bytes.len() as u64,
                executable: true,
                file_offset: 0,
            }],
            exports: Vec::new(),
            imports: Vec::new(),
            data: bytes.to_vec(),
            mapped: bytes.to_vec(),
            architecture: None,
            is_pe: false, symbols: Vec::new(),
        }
    }

    #[test]
    fn mov_and_add() {
        // mov r1, r2  and  add r3, r1, r2  (OPC_MOV / OPC_ADD field placement)
        let mov = 0x210a_0080u32;
        let add = 0x2100_0083u32;
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&mov.to_le_bytes());
        bytes.extend_from_slice(&add.to_le_bytes());
        let lines = disasm_arc_range(&img(&bytes), 0, 2);
        assert_eq!(lines[0].1, "mov r1, r2");
        assert_eq!(lines[1].1, "add r3, r1, r2");
    }
}
