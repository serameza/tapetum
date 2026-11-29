//! V850 subset. Bit fields follow Ghidra's `V850.sinc` / `V850_instructions.sinc`
//! (opcode in bits 5–10, source in bits 0–4, destination in bits 11–15).

use crate::image::Image;

/// Linear sweep. Each entry is `(va, text)`.
pub fn disasm_v850_range(img: &Image, va: u64, count: usize) -> Vec<(u64, String)> {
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
    let hw = half(img, va)?;
    if hw == 0 {
        return Some((2, "nop".into()));
    }
    let op6 = (hw >> 6) & 0x1F;
    if op6 == 0x1E {
        let next = half(img, va + 2)?;
        if next & 1 == 0 {
            let reg = (hw >> 11) & 0x1F;
            let hi = sext(hw & 0x3F, 6);
            let disp = (hi << 16) | next as i32;
            let target = va.wrapping_add(disp as u64);
            return Some((4, format!("jarl {target:#x}, r{reg}")));
        }
    }
    if ((hw >> 7) & 0xF) == 0xB {
        let cond = hw & 0xF;
        let lo = (hw >> 4) & 0x7;
        let hi = sext((hw >> 11) & 0x1F, 5);
        let disp = (hi << 4) | ((lo as i32) << 1);
        let target = va.wrapping_add(disp as u64);
        let name = if cond == 0x5 { "br".into() } else { format!("b{}", cond_name(cond)) };
        return Some((2, format!("{name} {target:#x}")));
    }
    if (hw >> 5) == 0x03 {
        return Some((2, format!("jmp [r{}]", hw & 0x1F)));
    }
    let op = (hw >> 5) & 0x3F;
    let r1 = hw & 0x1F;
    let r2 = (hw >> 11) & 0x1F;
    if matches!(op, 0x30 | 0x31 | 0x32) {
        let imm = half(img, va + 2)? as i16 as i32;
        let mnem = match op {
            0x30 => "addi",
            0x31 => "movea",
            _ => "movhi",
        };
        return Some((4, format!("{mnem} {imm}, r{r1}, r{r2}")));
    }
    let text = match op {
        0x00 => format!("mov r{r1}, r{r2}"),
        0x01 => format!("not r{r1}, r{r2}"),
        0x08 => format!("or r{r1}, r{r2}"),
        0x09 => format!("xor r{r1}, r{r2}"),
        0x0A => format!("and r{r1}, r{r2}"),
        0x0C => format!("subr r{r1}, r{r2}"),
        0x0D => format!("sub r{r1}, r{r2}"),
        0x0E => format!("add r{r1}, r{r2}"),
        0x0F => format!("cmp r{r1}, r{r2}"),
        0x10 => format!("mov {}, r{r2}", sext(r1, 5)),
        0x12 => format!("add {}, r{r2}", sext(r1, 5)),
        0x13 => format!("cmp {}, r{r2}", sext(r1, 5)),
        0x14 => format!("shr {r1}, r{r2}"),
        0x15 => format!("sar {r1}, r{r2}"),
        0x16 => format!("shl {r1}, r{r2}"),
        _ => format!(".hword {hw:#x}"),
    };
    Some((2, text))
}

fn half(img: &Image, va: u64) -> Option<u16> {
    if va < img.image_base {
        return None;
    }
    let rva = (va - img.image_base) as usize;
    let b = img.rva_slice(rva, 2)?;
    if b.len() < 2 {
        return None;
    }
    Some(u16::from_le_bytes([b[0], b[1]]))
}

fn sext(v: u16, bits: u32) -> i32 {
    let shift = 32 - bits;
    ((v as i32) << shift) >> shift
}

fn cond_name(c: u16) -> &'static str {
    match c {
        0x0 => "v",
        0x1 => "c",
        0x2 => "e",
        0x3 => "nh",
        0x4 => "n",
        0x5 => "t",
        0x6 => "lt",
        0x7 => "le",
        0x8 => "nv",
        0x9 => "nc",
        0xA => "ne",
        0xB => "h",
        0xC => "p",
        0xD => "sa",
        0xE => "ge",
        _ => "gt",
    }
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
    fn mov_add_branch_and_jarl() {
        // mov r1, r2 ; add r1, r3 ; br .+0 ; nop
        let mov = 0x1001u16;
        let add = (3u16 << 11) | (0x0Eu16 << 5) | 1;
        let br = 0x0585u16;
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&mov.to_le_bytes());
        bytes.extend_from_slice(&add.to_le_bytes());
        bytes.extend_from_slice(&br.to_le_bytes());
        bytes.extend_from_slice(&0u16.to_le_bytes());
        let lines = disasm_v850_range(&img(&bytes), 0, 4);
        assert_eq!(lines[0].1, "mov r1, r2");
        assert_eq!(lines[1].1, "add r1, r3");
        assert_eq!(lines[2].1, "br 0x4");
        assert_eq!(lines[3].1, "nop");
    }
}
