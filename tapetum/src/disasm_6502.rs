//! MOS 6502 disassembler over the RVA-mapped image (the 151 documented
//! opcodes). Illegal/undocumented opcodes are rendered as `.byte $xx`
//! with length 1 so the sweep can resynchronise.

use crate::image::Image;

#[derive(Clone, Copy)]
enum M {
    Imm,
    Zp,
    Zpx,
    Zpy,
    Abs,
    Absx,
    Absy,
    Ind,
    Indx,
    Indy,
    Rel,
    Acc,
    Imp,
}

fn lookup(op: u8) -> Option<(&'static str, M)> {
    use M::*;
    Some(match op {
        0x00 => ("brk", Imp),
        0x01 => ("ora", Indx),
        0x05 => ("ora", Zp),
        0x06 => ("asl", Zp),
        0x08 => ("php", Imp),
        0x09 => ("ora", Imm),
        0x0a => ("asl", Acc),
        0x0d => ("ora", Abs),
        0x0e => ("asl", Abs),
        0x10 => ("bpl", Rel),
        0x11 => ("ora", Indy),
        0x15 => ("ora", Zpx),
        0x16 => ("asl", Zpx),
        0x18 => ("clc", Imp),
        0x19 => ("ora", Absy),
        0x1d => ("ora", Absx),
        0x1e => ("asl", Absx),
        0x20 => ("jsr", Abs),
        0x21 => ("and", Indx),
        0x24 => ("bit", Zp),
        0x25 => ("and", Zp),
        0x26 => ("rol", Zp),
        0x28 => ("plp", Imp),
        0x29 => ("and", Imm),
        0x2a => ("rol", Acc),
        0x2c => ("bit", Abs),
        0x2d => ("and", Abs),
        0x2e => ("rol", Abs),
        0x30 => ("bmi", Rel),
        0x31 => ("and", Indy),
        0x35 => ("and", Zpx),
        0x36 => ("rol", Zpx),
        0x38 => ("sec", Imp),
        0x39 => ("and", Absy),
        0x3d => ("and", Absx),
        0x3e => ("rol", Absx),
        0x40 => ("rti", Imp),
        0x41 => ("eor", Indx),
        0x45 => ("eor", Zp),
        0x46 => ("lsr", Zp),
        0x48 => ("pha", Imp),
        0x49 => ("eor", Imm),
        0x4a => ("lsr", Acc),
        0x4c => ("jmp", Abs),
        0x4d => ("eor", Abs),
        0x4e => ("lsr", Abs),
        0x50 => ("bvc", Rel),
        0x51 => ("eor", Indy),
        0x55 => ("eor", Zpx),
        0x56 => ("lsr", Zpx),
        0x58 => ("cli", Imp),
        0x59 => ("eor", Absy),
        0x5d => ("eor", Absx),
        0x5e => ("lsr", Absx),
        0x60 => ("rts", Imp),
        0x61 => ("adc", Indx),
        0x65 => ("adc", Zp),
        0x66 => ("ror", Zp),
        0x68 => ("pla", Imp),
        0x69 => ("adc", Imm),
        0x6a => ("ror", Acc),
        0x6c => ("jmp", Ind),
        0x6d => ("adc", Abs),
        0x6e => ("ror", Abs),
        0x70 => ("bvs", Rel),
        0x71 => ("adc", Indy),
        0x75 => ("adc", Zpx),
        0x76 => ("ror", Zpx),
        0x78 => ("sei", Imp),
        0x79 => ("adc", Absy),
        0x7d => ("adc", Absx),
        0x7e => ("ror", Absx),
        0x81 => ("sta", Indx),
        0x84 => ("sty", Zp),
        0x85 => ("sta", Zp),
        0x86 => ("stx", Zp),
        0x88 => ("dey", Imp),
        0x8a => ("txa", Imp),
        0x8c => ("sty", Abs),
        0x8d => ("sta", Abs),
        0x8e => ("stx", Abs),
        0x90 => ("bcc", Rel),
        0x91 => ("sta", Indy),
        0x94 => ("sty", Zpx),
        0x95 => ("sta", Zpx),
        0x96 => ("stx", Zpy),
        0x98 => ("tya", Imp),
        0x99 => ("sta", Absy),
        0x9a => ("txs", Imp),
        0x9d => ("sta", Absx),
        0xa0 => ("ldy", Imm),
        0xa1 => ("lda", Indx),
        0xa2 => ("ldx", Imm),
        0xa4 => ("ldy", Zp),
        0xa5 => ("lda", Zp),
        0xa6 => ("ldx", Zp),
        0xa8 => ("tay", Imp),
        0xa9 => ("lda", Imm),
        0xaa => ("tax", Imp),
        0xac => ("ldy", Abs),
        0xad => ("lda", Abs),
        0xae => ("ldx", Abs),
        0xb0 => ("bcs", Rel),
        0xb1 => ("lda", Indy),
        0xb4 => ("ldy", Zpx),
        0xb5 => ("lda", Zpx),
        0xb6 => ("ldx", Zpy),
        0xb8 => ("clv", Imp),
        0xb9 => ("lda", Absy),
        0xba => ("tsx", Imp),
        0xbc => ("ldy", Absx),
        0xbd => ("lda", Absx),
        0xbe => ("ldx", Absy),
        0xc0 => ("cpy", Imm),
        0xc1 => ("cmp", Indx),
        0xc4 => ("cpy", Zp),
        0xc5 => ("cmp", Zp),
        0xc6 => ("dec", Zp),
        0xc8 => ("iny", Imp),
        0xc9 => ("cmp", Imm),
        0xca => ("dex", Imp),
        0xcc => ("cpy", Abs),
        0xcd => ("cmp", Abs),
        0xce => ("dec", Abs),
        0xd0 => ("bne", Rel),
        0xd1 => ("cmp", Indy),
        0xd5 => ("cmp", Zpx),
        0xd6 => ("dec", Zpx),
        0xd8 => ("cld", Imp),
        0xd9 => ("cmp", Absy),
        0xdd => ("cmp", Absx),
        0xde => ("dec", Absx),
        0xe0 => ("cpx", Imm),
        0xe1 => ("sbc", Indx),
        0xe4 => ("cpx", Zp),
        0xe5 => ("sbc", Zp),
        0xe6 => ("inc", Zp),
        0xe8 => ("inx", Imp),
        0xe9 => ("sbc", Imm),
        0xea => ("nop", Imp),
        0xec => ("cpx", Abs),
        0xed => ("sbc", Abs),
        0xee => ("inc", Abs),
        0xf0 => ("beq", Rel),
        0xf1 => ("sbc", Indy),
        0xf5 => ("sbc", Zpx),
        0xf6 => ("inc", Zpx),
        0xf8 => ("sed", Imp),
        0xf9 => ("sbc", Absy),
        0xfd => ("sbc", Absx),
        0xfe => ("inc", Absx),
        _ => return None,
    })
}

/// Disassemble `count` instructions starting at `va`.
pub fn disasm_6502_range(img: &Image, va: u64, count: usize) -> Vec<(u64, String)> {
    use M::*;
    let mut out = Vec::new();
    let mut ip = va;
    for _ in 0..count {
        if ip < img.image_base {
            break;
        }
        let rva = (ip - img.image_base) as usize;
        let b = match img.rva_slice(rva, 3) {
            Some(b) => b,
            None => break,
        };
        let op = b[0];
        let (name, mode) = match lookup(op) {
            Some(x) => x,
            None => {
                out.push((ip, format!(".byte ${op:02x}")));
                ip += 1;
                continue;
            }
        };
        let len = match mode {
            Imm | Zp | Zpx | Zpy | Indx | Indy | Rel => 2,
            Abs | Absx | Absy | Ind => 3,
            Acc | Imp => 1,
        };
        if b.len() < len {
            break;
        }
        let text = match mode {
            Imm => format!("{name} #${:02x}", b[1]),
            Zp => format!("{name} ${:02x}", b[1]),
            Zpx => format!("{name} ${:02x},x", b[1]),
            Zpy => format!("{name} ${:02x},y", b[1]),
            Abs => {
                let a = u16::from_le_bytes([b[1], b[2]]);
                format!("{name} ${a:04x}")
            }
            Absx => {
                let a = u16::from_le_bytes([b[1], b[2]]);
                format!("{name} ${a:04x},x")
            }
            Absy => {
                let a = u16::from_le_bytes([b[1], b[2]]);
                format!("{name} ${a:04x},y")
            }
            Ind => {
                let a = u16::from_le_bytes([b[1], b[2]]);
                format!("{name} (${a:04x})")
            }
            Indx => format!("{name} (${:02x},x)", b[1]),
            Indy => format!("{name} (${:02x}),y", b[1]),
            Rel => {
                let d = b[1] as i8 as i64;
                let target = ((ip as i64 + 2 + d) & 0xffff) as u64; // 6502 wraps at 64K
                format!("{name} ${target:04x}")
            }
            Acc => format!("{name} a"),
            Imp => name.to_string(),
        };
        out.push((ip, text));
        ip += len as u64;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::image::{Image, Section};

    fn image(code: &[u8], base: u64) -> Image {
        let mapped = code.to_vec();
        Image {
            path: "test".into(),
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
            data: mapped.clone(),
            mapped,
            architecture: None,
            is_pe: false, symbols: Vec::new(),
        }
    }

    fn texts(img: &Image, va: u64, count: usize) -> Vec<String> {
        disasm_6502_range(img, va, count).into_iter().map(|(_, t)| t).collect()
    }

    #[test]
    fn basic_lengths_and_addresses() {
        let img = image(&[0xa9, 0x10, 0x8d, 0x00, 0x04, 0x60], 0x1000);
        let out = disasm_6502_range(&img, 0x1000, 10);
        assert_eq!(out.len(), 3);
        assert_eq!(out[0], (0x1000, "lda #$10".to_string()));
        assert_eq!(out[1], (0x1002, "sta $0400".to_string()));
        assert_eq!(out[2], (0x1005, "rts".to_string()));
    }

    #[test]
    fn kernal_style_operands() {
        let code = [
            0x20, 0xd2, 0xff, // jsr $ffd2
            0x6c, 0xfc, 0xff, // jmp ($fffc)
            0xa1, 0x10,       // lda ($10,x)
            0xb1, 0x20,       // lda ($20),y
            0x0a,             // asl a
            0x96, 0x10,       // stx $10,y
            0xb6, 0x10,       // ldx $10,y
            0x02,             // illegal opcode
            0xea,             // nop
        ];
        let img = image(&code, 0x1000);
        assert_eq!(
            texts(&img, 0x1000, 9),
            [
                "jsr $ffd2",
                "jmp ($fffc)",
                "lda ($10,x)",
                "lda ($20),y",
                "asl a",
                "stx $10,y",
                "ldx $10,y",
                ".byte $02",
                "nop",
            ]
        );
        // Bytes: the illegal opcode is at 0x100f and the nop at 0x1010.
        let out = disasm_6502_range(&img, 0x100f, 2);
        assert_eq!(out[0], (0x100f, ".byte $02".to_string()));
        assert_eq!(out[1], (0x1010, "nop".to_string()));
    }

    #[test]
    fn relative_branches_forward_and_backward() {
        let img = image(&[0xd0, 0x7e, 0xd0, 0x80], 0xc000);
        // PC after each branch is ip+2. 0xc002+2-128 = 0xbf84.
        assert_eq!(texts(&img, 0xc000, 2), ["bne $c080", "bne $bf84"]);
    }

    #[test]
    fn indexed_absolute_and_flags() {
        let code = [
            0xbd, 0x00, 0x04, // lda $0400,x
            0x99, 0x00, 0x04, // sta $0400,y
            0x9d, 0x00, 0x04, // sta $0400,x
            0x38,             // sec
            0x18,             // clc
            0x24, 0x00,       // bit $00
            0x00,             // brk
        ];
        let img = image(&code, 0x1000);
        assert_eq!(
            texts(&img, 0x1000, 7),
            [
                "lda $0400,x",
                "sta $0400,y",
                "sta $0400,x",
                "sec",
                "clc",
                "bit $00",
                "brk",
            ]
        );
    }
}
