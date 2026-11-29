//! Motorola 68000 disassembler (common subset) over the RVA-mapped image.
//! Instructions are big-endian, 2 to 10 bytes. Unrecognised words are
//! rendered as `.dc.w $xxxx` (2 bytes consumed) so the sweep stays word
//! aligned. Brief-format extension words (d8(An,Xn)) are always one word.

use crate::image::Image;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Sz {
    B,
    W,
    L,
}

fn sstr(s: Sz) -> &'static str {
    match s {
        Sz::B => ".b",
        Sz::W => ".w",
        Sz::L => ".l",
    }
}

const BITOPS: [&str; 4] = ["btst", "bchg", "bclr", "bset"];
const CC: [&str; 16] = [
    "t", "f", "hi", "ls", "cc", "cs", "ne", "eq", "vc", "vs", "pl", "mi", "ge", "lt", "gt", "le",
];

/// Cursor over the extension words following the first word of an instruction.
struct Cur<'a> {
    b: &'a [u8],
    pos: usize,
}

impl<'a> Cur<'a> {
    fn w(&mut self) -> Option<u16> {
        if self.pos + 2 > self.b.len() {
            return None;
        }
        let v = u16::from_be_bytes([self.b[self.pos], self.b[self.pos + 1]]);
        self.pos += 2;
        Some(v)
    }
}

/// Signed 16-bit displacement rendered as "-$x" or "$x".
fn dsp(d: u16) -> String {
    if d & 0x8000 != 0 {
        format!("-${:x}", 0x1_0000 - d as u32)
    } else {
        format!("${d:x}")
    }
}

/// Brief extension word (index form): d8(An,Xn.size) or d8(PC,Xn.size).
fn brief(e: u16, base: &str) -> String {
    let xn = (e >> 12) & 7;
    let reg = if (e >> 11) & 1 == 1 { format!("a{xn}") } else { format!("d{xn}") };
    let wl = if (e >> 10) & 1 == 1 { "l" } else { "w" };
    let d = e & 0xff;
    let ds = if d & 0x80 != 0 {
        format!("-${:x}", 0x100 - d as u32)
    } else {
        format!("${d:x}")
    };
    format!("{ds}({base},{reg}.{wl})")
}

/// Decode one effective address, consuming its extension words.
fn ea(cur: &mut Cur, mode: u32, reg: u32, sz: Sz) -> Option<String> {
    match mode {
        0 => Some(format!("d{reg}")),
        1 => Some(format!("a{reg}")),
        2 => Some(format!("(a{reg})")),
        3 => Some(format!("(a{reg})+")),
        4 => Some(format!("-(a{reg})")),
        5 => {
            let d = cur.w()?;
            Some(format!("{}(a{reg})", dsp(d)))
        }
        6 => {
            let e = cur.w()?;
            Some(brief(e, &format!("a{reg}")))
        }
        7 => match reg {
            0 => {
                let d = cur.w()?;
                Some(format!("${:x}", (d as i16) as i32 as u32))
            }
            1 => {
                let hi = cur.w()? as u32;
                let lo = cur.w()? as u32;
                Some(format!("${:x}", (hi << 16) | lo))
            }
            2 => {
                let d = cur.w()?;
                Some(format!("{}(pc)", dsp(d)))
            }
            3 => {
                let e = cur.w()?;
                Some(brief(e, "pc"))
            }
            4 => {
                if sz == Sz::L {
                    let hi = cur.w()? as u32;
                    let lo = cur.w()? as u32;
                    Some(format!("#${:x}", (hi << 16) | lo))
                } else {
                    let v = cur.w()?;
                    let v = if sz == Sz::B { v & 0xff } else { v };
                    Some(format!("#{v:x}"))
                }
            }
            _ => None,
        },
        _ => None,
    }
}

/// MOVEM register mask (D0-D7 = bits 0-7, A0-A7 = bits 8-15) as a
/// compressed list like "d0-d7/a0-a6".
fn reglist(mask: u16) -> String {
    let mut parts: Vec<String> = Vec::new();
    for (base, prefix) in [(0u32, 'd'), (8u32, 'a')] {
        let mut i = 0u32;
        while i < 8 {
            if (mask as u32 >> (base + i)) & 1 != 0 {
                let mut j = i;
                while j + 1 < 8 && (mask as u32 >> (base + j + 1)) & 1 != 0 {
                    j += 1;
                }
                if j > i {
                    parts.push(format!("{prefix}{i}-{prefix}{j}"));
                } else {
                    parts.push(format!("{prefix}{i}"));
                }
                i = j + 1;
            } else {
                i += 1;
            }
        }
    }
    parts.join("/")
}

fn fin(cur: &Cur, text: String) -> Option<(usize, String)> {
    Some((2 + cur.pos, text))
}

fn decode_68k_word(w0: u16, va: u64, tail: &[u8]) -> Option<(usize, String)> {
    let mut cur = Cur { b: tail, pos: 0 };
    let op = w0 >> 12;
    let mode = ((w0 >> 3) & 7) as u32;
    let reg = (w0 & 7) as u32;
    let r9 = ((w0 >> 9) & 7) as u32;
    let opmode = ((w0 >> 6) & 7) as u32;
    let sz_of = |m: u32| match m {
        0 => Sz::B,
        1 => Sz::W,
        _ => Sz::L,
    };

    match op {
        0 => {
            // Dynamic bit ops: BTST/BCHG/BCLR/BSET Dn,<ea> (mode >= 2;
            // mode 0/1 encodes MOVEP, which we leave as .dc.w).
            if (w0 & 0xf100) == 0x0100 && mode >= 2 {
                let name = BITOPS[((w0 >> 6) & 3) as usize];
                let e = ea(&mut cur, mode, reg, Sz::B)?;
                return fin(&cur, format!("{name} d{r9},{e}"));
            }
            // Immediate bit ops.
            if (w0 & 0xff00) == 0x0800 {
                let name = BITOPS[((w0 >> 6) & 3) as usize];
                let bit = cur.w()? & 0xff;
                let e = ea(&mut cur, mode, reg, Sz::B)?;
                return fin(&cur, format!("{name} #${bit:x},{e}"));
            }
            // Immediate groups: ORI/ANDI/SUBI/ADDI/EORI/CMPI #imm,<ea>.
            let g = w0 & 0xff00;
            if matches!(g, 0x0000 | 0x0200 | 0x0400 | 0x0600 | 0x0a00 | 0x0c00)
                && (w0 & 0x00c0) != 0x00c0
            {
                let name = match g {
                    0x0000 => "ori",
                    0x0200 => "andi",
                    0x0400 => "subi",
                    0x0600 => "addi",
                    0x0a00 => "eori",
                    _ => "cmpi",
                };
                let sz = sz_of(opmode);
                if matches!(g, 0x0000 | 0x0200 | 0x0a00) && w0 == g | 0x3c {
                    let v = cur.w()? & 0xff;
                    return fin(&cur, format!("{name}.b #${v:x},ccr"));
                }
                if matches!(g, 0x0000 | 0x0200 | 0x0a00) && w0 == g | 0x7c {
                    let v = cur.w()?;
                    return fin(&cur, format!("{name}.w #${v:x},sr"));
                }
                let imm = if sz == Sz::L {
                    let hi = cur.w()? as u32;
                    let lo = cur.w()? as u32;
                    (hi << 16) | lo
                } else if sz == Sz::B {
                    (cur.w()? & 0xff) as u32
                } else {
                    cur.w()? as u32
                };
                let e = ea(&mut cur, mode, reg, sz)?;
                return fin(&cur, format!("{name}{} #${imm:x},{e}", sstr(sz)));
            }
            None
        }
        1..=3 => {
            // MOVE (all sizes); MOVEA when the destination is An.
            let sz = match (w0 >> 12) & 3 {
                1 => Sz::B,
                3 => Sz::W,
                _ => Sz::L,
            };
            let dmode = ((w0 >> 6) & 7) as u32;
            let dreg = ((w0 >> 9) & 7) as u32;
            let src = ea(&mut cur, mode, reg, sz)?;
            let dst = ea(&mut cur, dmode, dreg, sz)?;
            let mn = if dmode == 1 { "movea" } else { "move" };
            fin(&cur, format!("{mn}{} {src},{dst}", sstr(sz)))
        }
        4 => {
            match w0 {
                0x4e70 => return fin(&cur, "reset".into()),
                0x4e71 => return fin(&cur, "nop".into()),
                0x4e72 => {
                    let v = cur.w()?;
                    return fin(&cur, format!("stop #${v:x}"));
                }
                0x4e73 => return fin(&cur, "rte".into()),
                0x4e75 => return fin(&cur, "rts".into()),
                0x4e76 => return fin(&cur, "trapv".into()),
                0x4e77 => return fin(&cur, "rtr".into()),
                0x4afc => return fin(&cur, "illegal".into()),
                _ => {}
            }
            if (w0 & 0xfff0) == 0x4e40 {
                return fin(&cur, format!("trap #{:x}", w0 & 0xf));
            }
            if (w0 & 0xfff8) == 0x4e50 {
                let d = cur.w()?;
                return fin(&cur, format!("link a{},#${d:04x}", w0 & 7));
            }
            if (w0 & 0xfff8) == 0x4e58 {
                return fin(&cur, format!("unlk a{}", w0 & 7));
            }
            if (w0 & 0xfff8) == 0x4e60 {
                return fin(&cur, format!("move a{},usp", w0 & 7));
            }
            if (w0 & 0xfff8) == 0x4e68 {
                return fin(&cur, format!("move usp,a{}", w0 & 7));
            }
            // SR/CCR transfers.
            if (w0 & 0xffc0) == 0x40c0 {
                let e = ea(&mut cur, mode, reg, Sz::W)?;
                return fin(&cur, format!("move.w sr,{e}"));
            }
            if (w0 & 0xffc0) == 0x42c0 {
                let e = ea(&mut cur, mode, reg, Sz::W)?;
                return fin(&cur, format!("move.w ccr,{e}"));
            }
            if (w0 & 0xffc0) == 0x44c0 {
                let s = ea(&mut cur, mode, reg, Sz::W)?;
                return fin(&cur, format!("move.w {s},ccr"));
            }
            if (w0 & 0xffc0) == 0x46c0 {
                let s = ea(&mut cur, mode, reg, Sz::W)?;
                return fin(&cur, format!("move.w {s},sr"));
            }
            // NEGX/CLR/NEG/NOT with a valid size field.
            if matches!(w0 & 0xff00, 0x4000 | 0x4200 | 0x4400 | 0x4600) && (w0 & 0x00c0) != 0x00c0
            {
                let sz = sz_of(opmode);
                let name = match w0 & 0xff00 {
                    0x4000 => "negx",
                    0x4200 => "clr",
                    0x4400 => "neg",
                    _ => "not",
                };
                let e = ea(&mut cur, mode, reg, sz)?;
                return fin(&cur, format!("{name}{} {e}", sstr(sz)));
            }
            if (w0 & 0xf1c0) == 0x4180 {
                let e = ea(&mut cur, mode, reg, Sz::W)?;
                return fin(&cur, format!("chk.w {e},d{r9}"));
            }
            if (w0 & 0xf1c0) == 0x41c0 && mode >= 2 {
                let e = ea(&mut cur, mode, reg, Sz::L)?;
                return fin(&cur, format!("lea {e},a{r9}"));
            }
            if (w0 & 0xffc0) == 0x4840 {
                if mode == 0 {
                    return fin(&cur, format!("swap d{reg}"));
                }
                if mode >= 2 {
                    let e = ea(&mut cur, mode, reg, Sz::L)?;
                    return fin(&cur, format!("pea {e}"));
                }
                return None;
            }
            if (w0 & 0xffc0) == 0x4880 || (w0 & 0xffc0) == 0x48c0 {
                let sz = if (w0 & 0xffc0) == 0x48c0 { Sz::L } else { Sz::W };
                if mode == 0 {
                    let s = if sz == Sz::L { "ext.l" } else { "ext.w" };
                    return fin(&cur, format!("{s} d{reg}"));
                }
                if mode >= 2 {
                    let mask = cur.w()?;
                    let e = ea(&mut cur, mode, reg, sz)?;
                    return fin(&cur, format!("movem{} {},{e}", sstr(sz), reglist(mask)));
                }
                return None;
            }
            if (w0 & 0xffc0) == 0x49c0 && mode == 0 {
                return fin(&cur, format!("extb.l d{reg}"));
            }
            if ((w0 & 0xffc0) == 0x4c80 || (w0 & 0xffc0) == 0x4cc0) && mode >= 2 {
                let sz = if (w0 & 0xffc0) == 0x4cc0 { Sz::L } else { Sz::W };
                let e = ea(&mut cur, mode, reg, sz)?;
                let mask = cur.w()?;
                return fin(&cur, format!("movem{} {e},{}", sstr(sz), reglist(mask)));
            }
            if (w0 & 0xff00) == 0x4a00 && (w0 & 0x00c0) != 0x00c0 {
                let sz = sz_of(opmode);
                let e = ea(&mut cur, mode, reg, sz)?;
                return fin(&cur, format!("tst{} {e}", sstr(sz)));
            }
            if (w0 & 0xffc0) == 0x4e80 && mode >= 2 {
                let e = ea(&mut cur, mode, reg, Sz::L)?;
                return fin(&cur, format!("jsr {e}"));
            }
            if (w0 & 0xffc0) == 0x4ec0 && mode >= 2 {
                let e = ea(&mut cur, mode, reg, Sz::L)?;
                return fin(&cur, format!("jmp {e}"));
            }
            None
        }
        5 => {
            if (w0 & 0xc0) == 0xc0 {
                // Scc / DBcc
                let cc = ((w0 >> 8) & 0xf) as usize;
                if mode == 1 {
                    let d = cur.w()? as i16;
                    let target = va.wrapping_add(2).wrapping_add(d as i64 as u64);
                    return fin(&cur, format!("db{} d{reg},${target:x}", CC[cc]));
                }
                if mode != 1 {
                    let e = ea(&mut cur, mode, reg, Sz::B)?;
                    return fin(&cur, format!("s{} {e}", CC[cc]));
                }
            }
            let sz = sz_of(opmode);
            let data = if r9 == 0 { 8 } else { r9 };
            let name = if w0 & 0x0100 == 0 { "addq" } else { "subq" };
            let e = ea(&mut cur, mode, reg, sz)?;
            fin(&cur, format!("{name}{} #{data},{e}", sstr(sz)))
        }
        6 => {
            let cc = ((w0 >> 8) & 0xf) as usize;
            let name = match cc {
                0 => "bra",
                1 => "bsr",
                _ => "b", // prefixed with the condition below
            };
            let name = if cc >= 2 { format!("b{}", CC[cc]) } else { name.to_string() };
            let d8 = w0 & 0xff;
            if d8 == 0 {
                let d = cur.w()? as i16;
                let target = va.wrapping_add(2).wrapping_add(d as i64 as u64);
                return fin(&cur, format!("{name} ${target:x}"));
            }
            if d8 == 0xff {
                let hi = cur.w()? as u32;
                let lo = cur.w()? as u32;
                let d = ((hi << 16) | lo) as i32;
                let target = va.wrapping_add(2).wrapping_add(d as i64 as u64);
                return fin(&cur, format!("{name} ${target:x}"));
            }
            let target = va.wrapping_add(2).wrapping_add(d8 as i8 as i64 as u64);
            fin(&cur, format!("{name}.s ${target:x}"))
        }
        7 => {
            if (w0 & 0xf100) == 0x7000 {
                let d = w0 & 0xff;
                return fin(&cur, format!("moveq #{},d{}", d as i8, r9));
            }
            None
        }
        8 => match opmode {
            3 => {
                let e = ea(&mut cur, mode, reg, Sz::W)?;
                fin(&cur, format!("divu.w {e},d{r9}"))
            }
            7 => {
                let e = ea(&mut cur, mode, reg, Sz::W)?;
                fin(&cur, format!("divs.w {e},d{r9}"))
            }
            0..=2 => {
                let sz = sz_of(opmode);
                let e = ea(&mut cur, mode, reg, sz)?;
                fin(&cur, format!("or{} {e},d{r9}", sstr(sz)))
            }
            4 if mode <= 1 => {
                if mode == 0 {
                    fin(&cur, format!("sbcd d{reg},d{r9}"))
                } else {
                    fin(&cur, format!("sbcd -(a{reg}),-(a{r9})"))
                }
            }
            4..=6 if mode >= 2 => {
                let sz = sz_of(opmode - 4);
                let e = ea(&mut cur, mode, reg, sz)?;
                fin(&cur, format!("or{} d{r9},{e}", sstr(sz)))
            }
            _ => None,
        },
        9 => match opmode {
            0..=2 => {
                let sz = sz_of(opmode);
                let e = ea(&mut cur, mode, reg, sz)?;
                fin(&cur, format!("sub{} {e},d{r9}", sstr(sz)))
            }
            3 | 7 => {
                let sz = if opmode == 7 { Sz::L } else { Sz::W };
                let e = ea(&mut cur, mode, reg, sz)?;
                fin(&cur, format!("suba{} {e},a{r9}", sstr(sz)))
            }
            4..=6 if mode <= 1 => {
                let sz = sz_of(opmode - 4);
                if mode == 0 {
                    fin(&cur, format!("subx{} d{reg},d{r9}", sstr(sz)))
                } else {
                    fin(&cur, format!("subx{} -(a{reg}),-(a{r9})", sstr(sz)))
                }
            }
            4..=6 => {
                let sz = sz_of(opmode - 4);
                let e = ea(&mut cur, mode, reg, sz)?;
                fin(&cur, format!("sub{} d{r9},{e}", sstr(sz)))
            }
            _ => None,
        },
        0xb => match opmode {
            0..=2 => {
                let sz = sz_of(opmode);
                let e = ea(&mut cur, mode, reg, sz)?;
                fin(&cur, format!("cmp{} {e},d{r9}", sstr(sz)))
            }
            3 | 7 => {
                let sz = if opmode == 7 { Sz::L } else { Sz::W };
                let e = ea(&mut cur, mode, reg, sz)?;
                fin(&cur, format!("cmpa{} {e},a{r9}", sstr(sz)))
            }
            4..=6 if mode == 1 => {
                let sz = sz_of(opmode - 4);
                fin(&cur, format!("cmpm{} (a{reg})+,(a{r9})+", sstr(sz)))
            }
            4..=6 => {
                let sz = sz_of(opmode - 4);
                let e = ea(&mut cur, mode, reg, sz)?;
                fin(&cur, format!("eor{} d{r9},{e}", sstr(sz)))
            }
            _ => None,
        },
        0xc => {
            if (w0 & 0xf1f8) == 0xc140 {
                return fin(&cur, format!("exg d{r9},d{reg}"));
            }
            if (w0 & 0xf1f8) == 0xc148 {
                return fin(&cur, format!("exg a{r9},a{reg}"));
            }
            if (w0 & 0xf1f8) == 0xc188 {
                return fin(&cur, format!("exg d{r9},a{reg}"));
            }
            match opmode {
                0..=2 => {
                    let sz = sz_of(opmode);
                    let e = ea(&mut cur, mode, reg, sz)?;
                    fin(&cur, format!("and{} {e},d{r9}", sstr(sz)))
                }
                3 => {
                    let e = ea(&mut cur, mode, reg, Sz::W)?;
                    fin(&cur, format!("mulu.w {e},d{r9}"))
                }
                7 => {
                    let e = ea(&mut cur, mode, reg, Sz::W)?;
                    fin(&cur, format!("muls.w {e},d{r9}"))
                }
                4 if mode <= 1 => {
                    if mode == 0 {
                        fin(&cur, format!("abcd d{reg},d{r9}"))
                    } else {
                        fin(&cur, format!("abcd -(a{reg}),-(a{r9})"))
                    }
                }
                4..=6 => {
                    let sz = sz_of(opmode - 4);
                    let e = ea(&mut cur, mode, reg, sz)?;
                    fin(&cur, format!("and{} d{r9},{e}", sstr(sz)))
                }
                _ => None,
            }
        }
        0xd => match opmode {
            0..=2 => {
                let sz = sz_of(opmode);
                let e = ea(&mut cur, mode, reg, sz)?;
                fin(&cur, format!("add{} {e},d{r9}", sstr(sz)))
            }
            3 | 7 => {
                let sz = if opmode == 7 { Sz::L } else { Sz::W };
                let e = ea(&mut cur, mode, reg, sz)?;
                fin(&cur, format!("adda{} {e},a{r9}", sstr(sz)))
            }
            4..=6 if mode <= 1 => {
                let sz = sz_of(opmode - 4);
                if mode == 0 {
                    fin(&cur, format!("addx{} d{reg},d{r9}", sstr(sz)))
                } else {
                    fin(&cur, format!("addx{} -(a{reg}),-(a{r9})", sstr(sz)))
                }
            }
            4..=6 => {
                let sz = sz_of(opmode - 4);
                let e = ea(&mut cur, mode, reg, sz)?;
                fin(&cur, format!("add{} d{r9},{e}", sstr(sz)))
            }
            _ => None,
        },
        0xe => {
            if (w0 & 0xc0) == 0xc0 {
                // Memory shifts: ASL/LSL/ROXL/ROL <ea> (word, left only).
                let ty = ((w0 >> 9) & 7) as u32;
                if (ty >= 1 && ty <= 4) && (w0 & 0x0100) != 0 {
                    let name = match ty {
                        1 => "asl",
                        2 => "lsl",
                        3 => "roxl",
                        _ => "rol",
                    };
                    let e = ea(&mut cur, mode, reg, Sz::W)?;
                    return fin(&cur, format!("{name}.w {e}"));
                }
                return None;
            }
            let sz = match (w0 >> 6) & 3 {
                0 => Sz::B,
                1 => Sz::W,
                2 => Sz::L,
                _ => return None,
            };
            let ir = (w0 >> 5) & 1;
            let ty = (w0 >> 3) & 3;
            let left = (w0 >> 8) & 1;
            let name = match (ty, left) {
                (0, 1) => "asl",
                (0, 0) => "asr",
                (1, 1) => "lsl",
                (1, 0) => "lsr",
                (2, 1) => "roxl",
                (2, 0) => "roxr",
                (3, 1) => "rol",
                _ => "ror",
            };
            if ir == 0 {
                let cnt = if r9 == 0 { 8 } else { r9 };
                fin(&cur, format!("{name}{} #{cnt},d{reg}", sstr(sz)))
            } else {
                fin(&cur, format!("{name}{} d{r9},d{reg}", sstr(sz)))
            }
        }
        _ => None, // 0xA (line-A) and 0xF (line-F) are not decoded
    }
}

/// Disassemble `count` instructions starting at `va`.
pub fn disasm_68k_range(img: &Image, va: u64, count: usize) -> Vec<(u64, String)> {
    let mut out = Vec::new();
    let mut ip = va;
    for _ in 0..count {
        if ip < img.image_base {
            break;
        }
        let rva = (ip - img.image_base) as usize;
        let b = match img.rva_slice(rva, 16) {
            Some(b) => b,
            None => break,
        };
        if b.len() < 2 {
            break;
        }
        let w0 = u16::from_be_bytes([b[0], b[1]]);
        match decode_68k_word(w0, ip, &b[2..]) {
            Some((len, text)) => {
                out.push((ip, text));
                ip += len as u64;
            }
            None => {
                out.push((ip, format!(".dc.w ${w0:04x}")));
                ip += 2;
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::image::{Image, Section};

    fn words(ws: &[u16]) -> Vec<u8> {
        ws.iter().flat_map(|w| w.to_be_bytes()).collect()
    }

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
        disasm_68k_range(img, va, count).into_iter().map(|(_, t)| t).collect()
    }

    #[test]
    fn m68k_move_rts() {
        let img = image(&words(&[0x2200, 0x4e75]), 0x1000);
        let out = disasm_68k_range(&img, 0x1000, 10);
        assert_eq!(out.len(), 2);
        assert_eq!(out[0], (0x1000, "move.l d0,d1".to_string()));
        assert_eq!(out[1], (0x1002, "rts".to_string()));
    }

    #[test]
    fn m68k_lea_move_bsr() {
        // bsr.s +2 ; lea $2000(a0),a1 ; move.l d0,(a7)+
        let img = image(&words(&[0x6102, 0x43e8, 0x2000, 0x2ec0]), 0x1000);
        assert_eq!(
            texts(&img, 0x1000, 3),
            ["bsr.s $1004", "lea $2000(a0),a1", "move.l d0,(a7)+"]
        );
        // instruction lengths: 2, 4, 2
        let out = disasm_68k_range(&img, 0x1000, 3);
        assert_eq!(out[2].0, 0x1006);
    }

    #[test]
    fn m68k_movem_immediates_moveq() {
        // movem.l d0-d7/a0-a6,-(a7) ; addi.l #$1234,d0 ; moveq #3,d0 ;
        // eor.w d1,d0 ; dbf d0,$1020
        let img = image(
            &words(&[0x48e7, 0x7fff, 0x0680, 0x0000, 0x1234, 0x7003, 0xb340, 0x51c8, 0x0010]),
            0x1000,
        );
        let out = disasm_68k_range(&img, 0x1000, 10);
        assert_eq!(out.len(), 5);
        assert_eq!(out[0], (0x1000, "movem.l d0-d7/a0-a6,-(a7)".to_string()));
        assert_eq!(out[1], (0x1004, "addi.l #$1234,d0".to_string()));
        assert_eq!(out[2], (0x100a, "moveq #3,d0".to_string()));
        assert_eq!(out[3], (0x100c, "eor.w d1,d0".to_string()));
        assert_eq!(out[4], (0x100e, "dbf d0,$1020".to_string()));
    }

    #[test]
    fn m68k_lea_abs_link_bitops_scc() {
        // lea $fffff000,a0 ; link a6,#$fffc ; unlk a6 ; btst #1,d0 ;
        // bset d0,(a1) ; sne d0 ; bne $1024 (16-bit displacement)
        let img = image(
            &words(&[
                0x41f8, 0xf000, 0x4e56, 0xfffc, 0x4e5e, 0x0800, 0x0001, 0x01d1, 0x56c0, 0x6600,
                0x0010,
            ]),
            0x1000,
        );
        assert_eq!(
            texts(&img, 0x1000, 7),
            [
                "lea $fffff000,a0",
                "link a6,#$fffc",
                "unlk a6",
                "btst #$1,d0",
                "bset d0,(a1)",
                "sne d0",
                "bne $1024",
            ]
        );
    }

    #[test]
    fn m68k_alu_shifts_and_sr() {
        // sub.w d1,d0 ; add.l d0,(a0) ; adda.l a0,a7 ; asl.l #2,d0 ;
        // lsl.b d1,d0 ; muls.w d1,d0 ; divu.w d2,d1 ; cmpa.l a1,a0 ;
        // addq.l #8,d0 ; ext.w d0 ; swap d0 ; clr.b d0 ; neg.w d0 ;
        // tst.l d1 ; chk.w d1,d0 ; move.w sr,d0 ; andi.b #$f0,ccr
        let img = image(
            &words(&[
                0x9041, 0xd190, 0xdfc8, 0xe580, 0xe328, 0xc1c1, 0x82c2, 0xb1c9, 0x5080, 0x4880,
                0x4840, 0x4200, 0x4440, 0x4a81, 0x4181, 0x40c0, 0x023c, 0x00f0,
            ]),
            0x1000,
        );
        assert_eq!(
            texts(&img, 0x1000, 17),
            [
                "sub.w d1,d0",
                "add.l d0,(a0)",
                "adda.l a0,a7",
                "asl.l #2,d0",
                "lsl.b d1,d0",
                "muls.w d1,d0",
                "divu.w d2,d1",
                "cmpa.l a1,a0",
                "addq.l #8,d0",
                "ext.w d0",
                "swap d0",
                "clr.b d0",
                "neg.w d0",
                "tst.l d1",
                "chk.w d1,d0",
                "move.w sr,d0",
                "andi.b #$f0,ccr",
            ]
        );
    }

    #[test]
    fn m68k_misc_and_unknown() {
        // jsr $2000 (abs.w) ; jsr (a0) ; movem.l (a7)+,d0-d7/a0-a6 ;
        // cmpi.b #$10,d0 ; exg d0,d1 ; exg d0,a0 ; cmpm.b (a0)+,(a1)+ ;
        // .dc.w $ffff ; .dc.w $a000 (line-A)
        let img = image(
            &words(&[
                0x4eb8, 0x2000, 0x4e90, 0x4cdf, 0x7fff, 0x0c00, 0x0010, 0xc141, 0xc188, 0xb308,
                0xffff, 0xa000,
            ]),
            0x1000,
        );
        assert_eq!(
            texts(&img, 0x1000, 11),
            [
                "jsr $2000",
                "jsr (a0)",
                "movem.l (a7)+,d0-d7/a0-a6",
                "cmpi.b #$10,d0",
                "exg d0,d1",
                "exg d0,a0",
                "cmpm.b (a0)+,(a1)+",
                ".dc.w $ffff",
                ".dc.w $a000",
            ]
        );
    }
}
