//! 16-bit real-mode debugger.
//!
//! 64-bit Windows has no NTVDM, so a DOS COM or MZ image cannot be a Win32
//! debuggee. This is an 8086 interpreter (the same split Ghidra makes with
//! `x86:LE:16:Real Mode`: a processor model, not `WaitForDebugEvent`).
//! COM files are placed at 0000:0100. An MZ executable that is not a PE is
//! loaded at segment 0x0800. Breakpoints are linear addresses
//! (`(cs << 4) + ip`, masked to 20 bits).

use std::path::Path;

const MEM: usize = 0x11_0000;
const CF: u16 = 1;
const PF: u16 = 1 << 2;
const AF: u16 = 1 << 4;
const ZF: u16 = 1 << 6;
const SF: u16 = 1 << 7;
const IF: u16 = 1 << 9;
const DF: u16 = 1 << 10;
const OF: u16 = 1 << 11;

enum Flow {
    Next,
    Stop,
}

enum Loc {
    Reg(u8),
    Mem { seg: u16, off: u16 },
}

struct Ea {
    reg: u8,
    loc: Loc,
}

struct Cpu {
    mem: Vec<u8>,
    ax: u16,
    cx: u16,
    dx: u16,
    bx: u16,
    sp: u16,
    bp: u16,
    si: u16,
    di: u16,
    ip: u16,
    cs: u16,
    ds: u16,
    es: u16,
    ss: u16,
    flags: u16,
}

pub fn debug_path(path: &str, bps: &[u64], log: &mut dyn FnMut(&str)) -> Result<usize, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("read {path}: {e}"))?;
    debug_image(&bytes, bps, log)
}

pub fn debug_image(bytes: &[u8], bps: &[u64], log: &mut dyn FnMut(&str)) -> Result<usize, String> {
    if bps.is_empty() {
        return Err("at least one --bp is required".into());
    }
    if is_pe(bytes) {
        return Err("PE image: the 16-bit engine only runs DOS COM and MZ".into());
    }
    let mut cpu = Cpu::new();
    if bytes.starts_with(b"MZ") {
        cpu.load_mz(bytes)?;
        log("machine 8086 (emulator, mz)");
    } else {
        cpu.load_com(bytes)?;
        log("machine 8086 (emulator, com at 0000:0100)");
    }
    let mut slots: Vec<(u64, bool)> = bps.iter().copied().map(|a| (a & 0xF_FFFF, false)).collect();
    for (a, _) in &slots {
        log(&format!("breakpoint planted at {a:#x}"));
    }
    let mut hits = 0usize;
    for _ in 0..200_000 {
        let here = cpu.linear();
        if let Some(slot) = slots.iter_mut().find(|(a, hit)| *a == here && !*hit) {
            slot.1 = true;
            hits += 1;
            dump(&cpu, here, log);
            if slots.iter().all(|(_, h)| *h) {
                log(&format!("all {hits} breakpoint(s) hit"));
                return Ok(hits);
            }
        }
        match cpu.step()? {
            Flow::Next => {}
            Flow::Stop => {
                log(&format!("emulator stopped ({hits} breakpoint hit(s))"));
                return Ok(hits);
            }
        }
    }
    Err("16-bit emulator: step limit reached".into())
}

fn dump(cpu: &Cpu, va: u64, log: &mut dyn FnMut(&str)) {
    log(&format!("breakpoint hit va={va:#x} runtime={va:#x}"));
    log(&format!(
        "ax={:#x} bx={:#x} cx={:#x} dx={:#x}",
        cpu.ax, cpu.bx, cpu.cx, cpu.dx
    ));
    log(&format!(
        "si={:#x} di={:#x} bp={:#x} sp={:#x} ip={:#x} flags={:#x}",
        cpu.si, cpu.di, cpu.bp, cpu.sp, cpu.ip, cpu.flags
    ));
    log(&format!(
        "cs={:#x} ds={:#x} es={:#x} ss={:#x}",
        cpu.cs, cpu.ds, cpu.es, cpu.ss
    ));
    log("stack:");
    let mut sp = cpu.sp;
    for i in 0..8 {
        let w = cpu.read16(cpu.ss, sp);
        log(&format!("  +{:<2x} {:#x}", i * 2, w));
        sp = sp.wrapping_add(2);
    }
}

pub fn is_pe(d: &[u8]) -> bool {
    if d.len() < 0x40 || !d.starts_with(b"MZ") {
        return false;
    }
    let off = u32::from_le_bytes(d[0x3c..0x40].try_into().unwrap()) as usize;
    off.checked_add(4)
        .map(|end| end <= d.len() && &d[off..off + 4] == b"PE\0\0")
        .unwrap_or(false)
}

pub fn looks_like_dos(path: &str) -> bool {
    let Ok(d) = std::fs::read(path) else {
        return false;
    };
    if d.starts_with(b"MZ") {
        return !is_pe(&d);
    }
    Path::new(path)
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.eq_ignore_ascii_case("com"))
        .unwrap_or(false)
}

impl Cpu {
    fn new() -> Self {
        Self {
            mem: vec![0; MEM],
            ax: 0,
            cx: 0,
            dx: 0,
            bx: 0,
            sp: 0,
            bp: 0,
            si: 0,
            di: 0,
            ip: 0,
            cs: 0,
            ds: 0,
            es: 0,
            ss: 0,
            flags: 0x0002,
        }
    }

    fn load_com(&mut self, bytes: &[u8]) -> Result<(), String> {
        if bytes.len() > 0xFF00 {
            return Err("COM image is larger than 65280 bytes".into());
        }
        self.mem[0] = 0xCD;
        self.mem[1] = 0x20;
        self.mem[0x100..0x100 + bytes.len()].copy_from_slice(bytes);
        self.ip = 0x100;
        self.sp = 0xFFFE;
        self.write16(0, self.sp, 0);
        Ok(())
    }

    fn load_mz(&mut self, bytes: &[u8]) -> Result<(), String> {
        if bytes.len() < 0x1C {
            return Err("MZ header is truncated".into());
        }
        let hdr = u16::from_le_bytes(bytes[8..10].try_into().unwrap()) as usize * 16;
        if hdr > bytes.len() {
            return Err("MZ header size points past the file".into());
        }
        let load = 0x0800u16;
        let dest = (load as usize) << 4;
        let image = &bytes[hdr..];
        if dest + image.len() > 0x10_0000 {
            return Err("MZ image does not fit in the 1 MiB address space".into());
        }
        self.mem[dest..dest + image.len()].copy_from_slice(image);
        let e_ss = u16::from_le_bytes(bytes[14..16].try_into().unwrap());
        let e_sp = u16::from_le_bytes(bytes[16..18].try_into().unwrap());
        let e_ip = u16::from_le_bytes(bytes[20..22].try_into().unwrap());
        let e_cs = u16::from_le_bytes(bytes[22..24].try_into().unwrap());
        self.cs = load.wrapping_add(e_cs);
        self.ip = e_ip;
        self.ss = load.wrapping_add(e_ss);
        self.sp = e_sp;
        self.ds = load;
        self.es = load;
        Ok(())
    }

    fn linear(&self) -> u64 {
        (((self.cs as u64) << 4) + self.ip as u64) & 0xF_FFFF
    }

    fn read8(&self, seg: u16, off: u16) -> u8 {
        let lin = ((seg as usize) << 4) + off as usize;
        self.mem[lin & 0xF_FFFF]
    }

    fn write8(&mut self, seg: u16, off: u16, v: u8) {
        let lin = ((seg as usize) << 4) + off as usize;
        self.mem[lin & 0xF_FFFF] = v;
    }

    fn read16(&self, seg: u16, off: u16) -> u16 {
        let lo = self.read8(seg, off);
        let hi = self.read8(seg, off.wrapping_add(1));
        u16::from_le_bytes([lo, hi])
    }

    fn write16(&mut self, seg: u16, off: u16, v: u16) {
        let [lo, hi] = v.to_le_bytes();
        self.write8(seg, off, lo);
        self.write8(seg, off.wrapping_add(1), hi);
    }

    fn fetch8(&mut self) -> u8 {
        let b = self.read8(self.cs, self.ip);
        self.ip = self.ip.wrapping_add(1);
        b
    }

    fn fetch16(&mut self) -> u16 {
        let lo = self.fetch8();
        let hi = self.fetch8();
        u16::from_le_bytes([lo, hi])
    }

    fn push(&mut self, v: u16) {
        self.sp = self.sp.wrapping_sub(2);
        self.write16(self.ss, self.sp, v);
    }

    fn pop(&mut self) -> u16 {
        let v = self.read16(self.ss, self.sp);
        self.sp = self.sp.wrapping_add(2);
        v
    }

    fn r16(&self, i: u8) -> u16 {
        match i & 7 {
            0 => self.ax,
            1 => self.cx,
            2 => self.dx,
            3 => self.bx,
            4 => self.sp,
            5 => self.bp,
            6 => self.si,
            _ => self.di,
        }
    }

    fn set_r16(&mut self, i: u8, v: u16) {
        match i & 7 {
            0 => self.ax = v,
            1 => self.cx = v,
            2 => self.dx = v,
            3 => self.bx = v,
            4 => self.sp = v,
            5 => self.bp = v,
            6 => self.si = v,
            _ => self.di = v,
        }
    }

    fn r8(&self, i: u8) -> u8 {
        match i & 7 {
            0 => self.ax as u8,
            1 => self.cx as u8,
            2 => self.dx as u8,
            3 => self.bx as u8,
            4 => (self.ax >> 8) as u8,
            5 => (self.cx >> 8) as u8,
            6 => (self.dx >> 8) as u8,
            _ => (self.bx >> 8) as u8,
        }
    }

    fn set_r8(&mut self, i: u8, v: u8) {
        let lo = |r: &mut u16| *r = (*r & 0xFF00) | v as u16;
        let hi = |r: &mut u16| *r = (*r & 0x00FF) | ((v as u16) << 8);
        match i & 7 {
            0 => lo(&mut self.ax),
            1 => lo(&mut self.cx),
            2 => lo(&mut self.dx),
            3 => lo(&mut self.bx),
            4 => hi(&mut self.ax),
            5 => hi(&mut self.cx),
            6 => hi(&mut self.dx),
            _ => hi(&mut self.bx),
        }
    }

    fn step(&mut self) -> Result<Flow, String> {
        let mut ov = None;
        for _ in 0..8 {
            let b = self.fetch8();
            match b {
                0x26 => ov = Some(self.es),
                0x2E => ov = Some(self.cs),
                0x36 => ov = Some(self.ss),
                0x3E => ov = Some(self.ds),
                0xF2 | 0xF3 => return self.rep(b == 0xF3, ov),
                other => return self.exec(other, ov),
            }
        }
        Err(format!("too many prefixes at {:#x}", self.linear()))
    }

    fn rep(&mut self, _repz: bool, ov: Option<u16>) -> Result<Flow, String> {
        let op = self.fetch8();
        while self.cx != 0 {
            self.string(op, ov)?;
            self.cx = self.cx.wrapping_sub(1);
        }
        Ok(Flow::Next)
    }

    fn string(&mut self, op: u8, ov: Option<u16>) -> Result<(), String> {
        let src = ov.unwrap_or(self.ds);
        let d8 = if self.flags & DF != 0 { 0xFFFFu16 } else { 1 };
        let d16 = if self.flags & DF != 0 { 0xFFFEu16 } else { 2 };
        match op {
            0xA4 => {
                let b = self.read8(src, self.si);
                self.write8(self.es, self.di, b);
                self.si = self.si.wrapping_add(d8);
                self.di = self.di.wrapping_add(d8);
            }
            0xA5 => {
                let w = self.read16(src, self.si);
                self.write16(self.es, self.di, w);
                self.si = self.si.wrapping_add(d16);
                self.di = self.di.wrapping_add(d16);
            }
            0xAA => {
                self.write8(self.es, self.di, self.ax as u8);
                self.di = self.di.wrapping_add(d8);
            }
            0xAB => {
                self.write16(self.es, self.di, self.ax);
                self.di = self.di.wrapping_add(d16);
            }
            0xAC => {
                self.set_r8(0, self.read8(src, self.si));
                self.si = self.si.wrapping_add(d8);
            }
            0xAD => {
                self.ax = self.read16(src, self.si);
                self.si = self.si.wrapping_add(d16);
            }
            _ => {
                return Err(format!(
                    "rep prefix on opcode {op:02x} at {:#x}",
                    self.linear()
                ))
            }
        }
        Ok(())
    }

    fn ea(&mut self, ov: Option<u16>) -> Ea {
        let b = self.fetch8();
        let mod_ = b >> 6;
        let reg = (b >> 3) & 7;
        let rm = b & 7;
        if mod_ == 3 {
            return Ea { reg, loc: Loc::Reg(rm) };
        }
        if mod_ == 0 && rm == 6 {
            let off = self.fetch16();
            return Ea {
                reg,
                loc: Loc::Mem { seg: ov.unwrap_or(self.ds), off },
            };
        }
        let (base, def) = match rm {
            0 => (self.bx.wrapping_add(self.si), self.ds),
            1 => (self.bx.wrapping_add(self.di), self.ds),
            2 => (self.bp.wrapping_add(self.si), self.ss),
            3 => (self.bp.wrapping_add(self.di), self.ss),
            4 => (self.si, self.ds),
            5 => (self.di, self.ds),
            6 => (self.bp, self.ss),
            _ => (self.bx, self.ds),
        };
        let disp = match mod_ {
            1 => self.fetch8() as i8 as i16 as u16,
            2 => self.fetch16(),
            _ => 0,
        };
        Ea {
            reg,
            loc: Loc::Mem {
                seg: ov.unwrap_or(def),
                off: base.wrapping_add(disp),
            },
        }
    }

    fn load8(&self, ea: &Ea) -> u8 {
        match ea.loc {
            Loc::Reg(i) => self.r8(i),
            Loc::Mem { seg, off } => self.read8(seg, off),
        }
    }

    fn load16(&self, ea: &Ea) -> u16 {
        match ea.loc {
            Loc::Reg(i) => self.r16(i),
            Loc::Mem { seg, off } => self.read16(seg, off),
        }
    }

    fn store8(&mut self, ea: &Ea, v: u8) {
        match ea.loc {
            Loc::Reg(i) => self.set_r8(i, v),
            Loc::Mem { seg, off } => self.write8(seg, off, v),
        }
    }

    fn store16(&mut self, ea: &Ea, v: u16) {
        match ea.loc {
            Loc::Reg(i) => self.set_r16(i, v),
            Loc::Mem { seg, off } => self.write16(seg, off, v),
        }
    }

    fn exec(&mut self, op: u8, ov: Option<u16>) -> Result<Flow, String> {
        let at = self.linear();
        match op {
            0x06 => self.push(self.es),
            0x07 => self.es = self.pop(),
            0x0E => self.push(self.cs),
            0x0F => self.cs = self.pop(),
            0x16 => self.push(self.ss),
            0x17 => self.ss = self.pop(),
            0x1E => self.push(self.ds),
            0x1F => self.ds = self.pop(),
            0x27 | 0x2F | 0x37 | 0x3F => {
                return Err(format!("bcd opcode {op:02x} at {at:#x}"));
            }
            0x40..=0x47 => {
                let i = op & 7;
                let (v, f) = add_w(self.r16(i), 1, false);
                let cf = self.flags & CF != 0;
                self.set_r16(i, v);
                self.flags = if cf { f | CF } else { f & !CF };
            }
            0x48..=0x4F => {
                let i = op & 7;
                let (v, f) = sub_w(self.r16(i), 1, false);
                let cf = self.flags & CF != 0;
                self.set_r16(i, v);
                self.flags = if cf { f | CF } else { f & !CF };
            }
            0x50..=0x57 => {
                let v = self.r16(op & 7);
                self.push(v);
            }
            0x58..=0x5F => {
                let v = self.pop();
                self.set_r16(op & 7, v);
            }
            0x70..=0x7F => {
                let rel = self.fetch8() as i8 as i16 as u16;
                if jcc(self.flags, op & 0x0F) {
                    self.ip = self.ip.wrapping_add(rel);
                }
            }
            0x90..=0x97 => {
                let i = op & 7;
                let v = self.r16(i);
                self.set_r16(i, self.ax);
                self.ax = v;
            }
            0x98 => self.ax = self.ax as u8 as i8 as i16 as u16,
            0x99 => self.dx = if self.ax & 0x8000 != 0 { 0xFFFF } else { 0 },
            0xA4 | 0xA5 | 0xAA | 0xAB | 0xAC | 0xAD => self.string(op, ov)?,
            0xA8 => {
                let imm = self.fetch8();
                self.flags = sub_b(self.ax as u8, imm).1;
            }
            0xA9 => {
                let imm = self.fetch16();
                self.flags = sub_w(self.ax, imm, true).1;
            }
            0xB0..=0xB7 => {
                let v = self.fetch8();
                self.set_r8(op & 7, v);
            }
            0xB8..=0xBF => {
                let v = self.fetch16();
                self.set_r16(op & 7, v);
            }
            0xC2 => {
                let n = self.fetch16();
                self.ip = self.pop();
                self.sp = self.sp.wrapping_add(n);
            }
            0xC3 => self.ip = self.pop(),
            0xCB => {
                self.ip = self.pop();
                self.cs = self.pop();
            }
            0xCC => return Ok(Flow::Stop),
            0xCD => {
                let n = self.fetch8();
                let ah = (self.ax >> 8) as u8;
                if n == 0x20 || n == 3 || (n == 0x21 && ah == 0x4C) {
                    return Ok(Flow::Stop);
                }
                return Err(format!("int {n:02x} at {at:#x}"));
            }
            0xE0 | 0xE1 | 0xE2 => {
                let rel = self.fetch8() as i8 as i16 as u16;
                self.cx = self.cx.wrapping_sub(1);
                let z = self.flags & ZF != 0;
                let take = self.cx != 0 && (op == 0xE2 || (op == 0xE1 && z) || (op == 0xE0 && !z));
                if take {
                    self.ip = self.ip.wrapping_add(rel);
                }
            }
            0xE3 => {
                let rel = self.fetch8() as i8 as i16 as u16;
                if self.cx == 0 {
                    self.ip = self.ip.wrapping_add(rel);
                }
            }
            0xE8 => {
                let rel = self.fetch16();
                let next = self.ip;
                self.push(next);
                self.ip = next.wrapping_add(rel);
            }
            0xE9 => {
                let rel = self.fetch16();
                self.ip = self.ip.wrapping_add(rel);
            }
            0xEB => {
                let rel = self.fetch8() as i8 as i16 as u16;
                self.ip = self.ip.wrapping_add(rel);
            }
            0xF4 => return Ok(Flow::Stop),
            0xF5 => self.flags ^= CF,
            0xF8 => self.flags &= !CF,
            0xF9 => self.flags |= CF,
            0xFA => self.flags &= !IF,
            0xFB => self.flags |= IF,
            0xFC => self.flags &= !DF,
            0xFD => self.flags |= DF,
            op if op < 0x40 => self.alu(op, ov)?,
            0x84 | 0x85 | 0x86 | 0x87 | 0x88 | 0x89 | 0x8A | 0x8B | 0x8C | 0x8E | 0xA0 | 0xA1
            | 0xA2 | 0xA3 | 0xC6 | 0xC7 | 0xD0 | 0xD1 | 0xD2 | 0xD3 | 0xF6 | 0xF7 | 0xFE
            | 0xFF => self.modops(op, ov)?,
            _ => return Err(format!("unknown opcode {op:02x} at {at:#x}")),
        }
        Ok(Flow::Next)
    }

    fn alu(&mut self, op: u8, ov: Option<u16>) -> Result<(), String> {
        let kind = op >> 3;
        let form = op & 7;
        if matches!(form, 6 | 7) {
            return Err(format!("opcode {op:02x} is not an alu form"));
        }
        if kind == 2 || kind == 3 {
            return Err(format!("adc/sbb opcode {op:02x}"));
        }
        let wide = matches!(form, 1 | 3 | 5);
        let imm = form >= 4;
        let to_rm = form <= 1;
        let (dst, src, dest_reg, dest_ea) = if imm {
            let src = if wide { self.fetch16() } else { self.fetch8() as u16 };
            let dst = if wide { self.ax } else { self.ax as u8 as u16 };
            (dst, src, Some(0u8), None)
        } else {
            let ea = self.ea(ov);
            let reg = ea.reg;
            if wide {
                let rv = self.r16(reg);
                let mv = self.load16(&ea);
                if to_rm {
                    (mv, rv, None, Some(ea))
                } else {
                    (rv, mv, Some(reg), None)
                }
            } else {
                let rv = self.r8(reg) as u16;
                let mv = self.load8(&ea) as u16;
                if to_rm {
                    (mv, rv, None, Some(ea))
                } else {
                    (rv, mv, Some(reg), None)
                }
            }
        };
        let (result, flags) = match kind {
            0 if wide => add_w(dst, src, true),
            0 => {
                let (v, f) = add_b(dst as u8, src as u8);
                (v as u16, f)
            }
            1 => logic(dst | src, wide),
            4 => logic(dst & src, wide),
            5 | 7 if wide => sub_w(dst, src, true),
            5 | 7 => {
                let (v, f) = sub_b(dst as u8, src as u8);
                (v as u16, f)
            }
            6 => logic(dst ^ src, wide),
            _ => return Err(format!("alu kind {kind}")),
        };
        self.flags = flags;
        if kind == 7 {
            return Ok(());
        }
        if wide {
            if imm {
                self.ax = result;
            } else if let Some(r) = dest_reg {
                self.set_r16(r, result);
            } else if let Some(ea) = dest_ea.as_ref() {
                self.store16(ea, result);
            }
        } else if imm {
            self.set_r8(0, result as u8);
        } else if let Some(r) = dest_reg {
            self.set_r8(r, result as u8);
        } else if let Some(ea) = dest_ea.as_ref() {
            self.store8(ea, result as u8);
        }
        Ok(())
    }

    fn modops(&mut self, op: u8, ov: Option<u16>) -> Result<(), String> {
        match op {
            0x84 | 0x85 => {
                let ea = self.ea(ov);
                if op & 1 == 0 {
                    self.flags = sub_b(self.load8(&ea), self.r8(ea.reg)).1;
                } else {
                    self.flags = sub_w(self.load16(&ea), self.r16(ea.reg), true).1;
                }
            }
            0x86 | 0x87 => {
                let ea = self.ea(ov);
                if op & 1 == 0 {
                    let a = self.r8(ea.reg);
                    let b = self.load8(&ea);
                    self.set_r8(ea.reg, b);
                    self.store8(&ea, a);
                } else {
                    let a = self.r16(ea.reg);
                    let b = self.load16(&ea);
                    self.set_r16(ea.reg, b);
                    self.store16(&ea, a);
                }
            }
            0x88 | 0x89 | 0x8A | 0x8B => {
                let ea = self.ea(ov);
                let to_rm = op & 2 == 0;
                if op & 1 == 0 {
                    if to_rm {
                        let v = self.r8(ea.reg);
                        self.store8(&ea, v);
                    } else {
                        let v = self.load8(&ea);
                        self.set_r8(ea.reg, v);
                    }
                } else if to_rm {
                    let v = self.r16(ea.reg);
                    self.store16(&ea, v);
                } else {
                    let v = self.load16(&ea);
                    self.set_r16(ea.reg, v);
                }
            }
            0x8C | 0x8E => {
                let ea = self.ea(ov);
                let seg = seg_of(self, ea.reg)?;
                if op == 0x8C {
                    self.store16(&ea, seg);
                } else {
                    let v = self.load16(&ea);
                    set_seg(self, ea.reg, v)?;
                }
            }
            0xA0 => {
                let off = self.fetch16();
                let seg = ov.unwrap_or(self.ds);
                self.set_r8(0, self.read8(seg, off));
            }
            0xA1 => {
                let off = self.fetch16();
                let seg = ov.unwrap_or(self.ds);
                self.ax = self.read16(seg, off);
            }
            0xA2 => {
                let off = self.fetch16();
                let seg = ov.unwrap_or(self.ds);
                self.write8(seg, off, self.ax as u8);
            }
            0xA3 => {
                let off = self.fetch16();
                let seg = ov.unwrap_or(self.ds);
                self.write16(seg, off, self.ax);
            }
            0xC6 | 0xC7 => {
                let ea = self.ea(ov);
                if ea.reg != 0 {
                    return Err(format!("mov r/m, imm group {}", ea.reg));
                }
                if op == 0xC6 {
                    let v = self.fetch8();
                    self.store8(&ea, v);
                } else {
                    let v = self.fetch16();
                    self.store16(&ea, v);
                }
            }
            0xD0 | 0xD1 | 0xD2 | 0xD3 => self.shift(op, ov)?,
            0xF6 | 0xF7 => self.group_f(op, ov)?,
            0xFE => {
                let ea = self.ea(ov);
                let cf = self.flags & CF != 0;
                let (v, f) = match ea.reg {
                    0 => {
                        let (v, f) = add_b(self.load8(&ea), 1);
                        (v, f)
                    }
                    1 => sub_b(self.load8(&ea), 1),
                    _ => return Err(format!("fe group {}", ea.reg)),
                };
                self.store8(&ea, v);
                self.flags = if cf { f | CF } else { f & !CF };
            }
            0xFF => self.group_ff(ov)?,
            _ => return Err(format!("modop {op:02x}")),
        }
        Ok(())
    }

    fn shift(&mut self, op: u8, ov: Option<u16>) -> Result<(), String> {
        let ea = self.ea(ov);
        let wide = op & 1 == 1;
        let count = if op & 2 == 0 { 1 } else { (self.cx as u32) & 0x1F };
        if count == 0 {
            return Ok(());
        }
        let kind = ea.reg;
        if wide {
            let mut v = self.load16(&ea);
            let mut cf = self.flags & CF != 0;
            for i in 0..count {
                let (nv, ncf, of) = shift_one(v, true, kind, cf)?;
                v = nv;
                cf = ncf;
                if i + 1 == count {
                    self.flags = logic_flags(v, true, cf, of);
                }
            }
            self.store16(&ea, v);
        } else {
            let mut v = self.load8(&ea) as u16;
            let mut cf = self.flags & CF != 0;
            for i in 0..count {
                let (nv, ncf, of) = shift_one(v, false, kind, cf)?;
                v = nv & 0xFF;
                cf = ncf;
                if i + 1 == count {
                    self.flags = logic_flags(v, false, cf, of);
                }
            }
            self.store8(&ea, v as u8);
        }
        Ok(())
    }

    fn group_f(&mut self, op: u8, ov: Option<u16>) -> Result<(), String> {
        let ea = self.ea(ov);
        let wide = op == 0xF7;
        match ea.reg {
            0 => {
                if wide {
                    let imm = self.fetch16();
                    self.flags = sub_w(self.load16(&ea), imm, true).1;
                } else {
                    let imm = self.fetch8();
                    self.flags = sub_b(self.load8(&ea), imm).1;
                }
            }
            2 => {
                if wide {
                    let v = !self.load16(&ea);
                    self.store16(&ea, v);
                } else {
                    let v = !self.load8(&ea);
                    self.store8(&ea, v);
                }
            }
            3 => {
                if wide {
                    let v = self.load16(&ea);
                    let (r, f) = sub_w(0, v, true);
                    self.store16(&ea, r);
                    self.flags = f;
                } else {
                    let v = self.load8(&ea);
                    let (r, f) = sub_b(0, v);
                    self.store8(&ea, r);
                    self.flags = f;
                }
            }
            4 | 5 | 6 | 7 => self.muldiv(ea, wide)?,
            _ => return Err(format!("f6/f7 group {}", ea.reg)),
        }
        Ok(())
    }

    fn muldiv(&mut self, ea: Ea, wide: bool) -> Result<(), String> {
        if wide {
            let v = self.load16(&ea);
            match ea.reg {
                4 => {
                    let p = self.ax as u32 * v as u32;
                    self.ax = p as u16;
                    self.dx = (p >> 16) as u16;
                    let carry = self.dx != 0;
                    self.flags = if carry { self.flags | CF | OF } else { self.flags & !CF & !OF };
                }
                5 => {
                    let p = (self.ax as i16 as i32) * (v as i16 as i32);
                    self.ax = p as u16;
                    self.dx = (p >> 16) as u16;
                }
                6 => {
                    if v == 0 {
                        return Err("division by zero".into());
                    }
                    let n = ((self.dx as u32) << 16) | self.ax as u32;
                    self.ax = (n / v as u32) as u16;
                    self.dx = (n % v as u32) as u16;
                }
                _ => {
                    if v == 0 {
                        return Err("division by zero".into());
                    }
                    let n = (((self.dx as u32) << 16) | self.ax as u32) as i32;
                    let d = v as i16 as i32;
                    let q = n / d;
                    if q > i16::MAX as i32 || q < i16::MIN as i32 {
                        return Err("divide overflow".into());
                    }
                    self.ax = q as u16;
                    self.dx = (n % d) as u16;
                }
            }
        } else {
            let v = self.load8(&ea);
            match ea.reg {
                4 => {
                    let p = self.ax as u8 as u16 * v as u16;
                    self.ax = p;
                    let carry = p > 0xFF;
                    self.flags = if carry { self.flags | CF | OF } else { self.flags & !CF & !OF };
                }
                5 => {
                    let p = (self.ax as u8 as i8 as i16) * (v as i8 as i16);
                    self.ax = p as u16;
                }
                6 => {
                    if v == 0 {
                        return Err("division by zero".into());
                    }
                    let n = self.ax;
                    self.set_r8(0, (n / v as u16) as u8);
                    self.set_r8(4, (n % v as u16) as u8);
                }
                _ => {
                    if v == 0 {
                        return Err("division by zero".into());
                    }
                    let n = self.ax as i16;
                    let d = v as i8 as i16;
                    let q = n / d;
                    if q > i8::MAX as i16 || q < i8::MIN as i16 {
                        return Err("divide overflow".into());
                    }
                    self.set_r8(0, q as u8);
                    self.set_r8(4, (n % d) as u8);
                }
            }
        }
        Ok(())
    }

    fn group_ff(&mut self, ov: Option<u16>) -> Result<(), String> {
        let ea = self.ea(ov);
        match ea.reg {
            0 | 1 => {
                let cf = self.flags & CF != 0;
                let (v, f) = if ea.reg == 0 {
                    add_w(self.load16(&ea), 1, true)
                } else {
                    sub_w(self.load16(&ea), 1, true)
                };
                self.store16(&ea, v);
                self.flags = if cf { f | CF } else { f & !CF };
            }
            2 => {
                let t = self.load16(&ea);
                let next = self.ip;
                self.push(next);
                self.ip = t;
            }
            4 => self.ip = self.load16(&ea),
            6 => {
                let v = self.load16(&ea);
                self.push(v);
            }
            3 | 5 => {
                let Loc::Mem { seg, off } = ea.loc else {
                    return Err("far call/jmp needs a memory operand".into());
                };
                let ip = self.read16(seg, off);
                let cs = self.read16(seg, off.wrapping_add(2));
                if ea.reg == 3 {
                    self.push(self.cs);
                    self.push(self.ip);
                }
                self.cs = cs;
                self.ip = ip;
            }
            _ => return Err(format!("ff group {}", ea.reg)),
        }
        Ok(())
    }
}

fn seg_of(cpu: &Cpu, i: u8) -> Result<u16, String> {
    Ok(match i & 7 {
        0 => cpu.es,
        1 => cpu.cs,
        2 => cpu.ss,
        3 => cpu.ds,
        _ => return Err(format!("bad segment register {i}")),
    })
}

fn set_seg(cpu: &mut Cpu, i: u8, v: u16) -> Result<(), String> {
    match i & 7 {
        0 => cpu.es = v,
        1 => cpu.cs = v,
        2 => cpu.ss = v,
        3 => cpu.ds = v,
        _ => return Err(format!("bad segment register {i}")),
    }
    Ok(())
}

fn parity(v: u8) -> bool {
    v.count_ones() % 2 == 0
}

fn pack(result_low: u8, zero: bool, sign: bool, cf: bool, of: bool, af: bool) -> u16 {
    let mut f = 0x0002u16;
    if cf {
        f |= CF;
    }
    if parity(result_low) {
        f |= PF;
    }
    if af {
        f |= AF;
    }
    if zero {
        f |= ZF;
    }
    if sign {
        f |= SF;
    }
    if of {
        f |= OF;
    }
    f
}

fn add_b(a: u8, b: u8) -> (u8, u16) {
    let r = a.wrapping_add(b);
    let cf = (a as u16 + b as u16) > 0xFF;
    let of = ((a ^ r) & (b ^ r) & 0x80) != 0;
    let af = ((a ^ b ^ r) & 0x10) != 0;
    (r, pack(r, r == 0, r & 0x80 != 0, cf, of, af))
}

fn add_w(a: u16, b: u16, _set_cf: bool) -> (u16, u16) {
    let r = a.wrapping_add(b);
    let cf = (a as u32 + b as u32) > 0xFFFF;
    let of = ((a ^ r) & (b ^ r) & 0x8000) != 0;
    let af = ((a ^ b ^ r) & 0x10) != 0;
    (r, pack(r as u8, r == 0, r & 0x8000 != 0, cf, of, af))
}

fn sub_b(a: u8, b: u8) -> (u8, u16) {
    let r = a.wrapping_sub(b);
    let cf = b > a;
    let of = ((a ^ b) & (a ^ r) & 0x80) != 0;
    let af = ((a ^ b ^ r) & 0x10) != 0;
    (r, pack(r, r == 0, r & 0x80 != 0, cf, of, af))
}

fn sub_w(a: u16, b: u16, _set_cf: bool) -> (u16, u16) {
    let r = a.wrapping_sub(b);
    let cf = b > a;
    let of = ((a ^ b) & (a ^ r) & 0x8000) != 0;
    let af = ((a ^ b ^ r) & 0x10) != 0;
    (r, pack(r as u8, r == 0, r & 0x8000 != 0, cf, of, af))
}

fn logic(result: u16, wide: bool) -> (u16, u16) {
    let shown = if wide { result } else { result & 0xFF };
    let zero = if wide { result == 0 } else { result as u8 == 0 };
    let sign = if wide { result & 0x8000 != 0 } else { result & 0x80 != 0 };
    (shown, pack(result as u8, zero, sign, false, false, false))
}

fn logic_flags(result: u16, wide: bool, cf: bool, of: bool) -> u16 {
    let zero = if wide { result == 0 } else { (result as u8) == 0 };
    let sign = if wide { result & 0x8000 != 0 } else { result & 0x80 != 0 };
    pack(result as u8, zero, sign, cf, of, false)
}

fn shift_one(v: u16, wide: bool, kind: u8, cf: bool) -> Result<(u16, bool, bool), String> {
    let mask = if wide { 0xFFFFu16 } else { 0xFFu16 };
    let top = if wide { 0x8000u16 } else { 0x80u16 };
    let v = v & mask;
    let (nv, ncf) = match kind {
        0 => {
            let nv = if wide {
                v.rotate_left(1)
            } else {
                (v as u8).rotate_left(1) as u16
            };
            (nv & mask, v & top != 0)
        }
        1 => {
            let ncf = v & 1 != 0;
            let nv = if wide { v.rotate_right(1) } else { (v >> 1) | if ncf { top } else { 0 } };
            (nv & mask, ncf)
        }
        4 | 6 => ((v << 1) & mask, v & top != 0), // shl/sal
        5 => (v >> 1, v & 1 != 0),                // shr
        7 => {
            let sign = v & top;
            ((v >> 1) | sign, v & 1 != 0)
        }
        2 => {
            let ncf = v & top != 0;
            let nv = ((v << 1) & mask) | if cf { 1 } else { 0 };
            (nv, ncf)
        }
        3 => {
            let ncf = v & 1 != 0;
            let nv = (v >> 1) | if cf { top } else { 0 };
            (nv, ncf)
        }
        _ => return Err(format!("shift group {kind}")),
    };
    let of = (nv & top != 0) ^ ncf;
    Ok((nv, ncf, of))
}

fn jcc(f: u16, cond: u8) -> bool {
    let c = f & CF != 0;
    let p = f & PF != 0;
    let z = f & ZF != 0;
    let s = f & SF != 0;
    let o = f & OF != 0;
    match cond {
        0 => o,
        1 => !o,
        2 => c,
        3 => !c,
        4 => z,
        5 => !z,
        6 => c || z,
        7 => !c && !z,
        8 => s,
        9 => !s,
        0xA => p,
        0xB => !p,
        0xC => s != o,
        0xD => s == o,
        0xE => z || s != o,
        _ => !z && s == o,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(bytes: &[u8], bp: u64) -> Vec<String> {
        let mut lines = Vec::new();
        let n = debug_image(bytes, &[bp], &mut |s| lines.push(s.to_string())).unwrap();
        assert_eq!(n, 1, "{lines:?}");
        lines
    }

    #[test]
    fn com_add_stops_with_sum() {
        // mov ax, 0x1234; mov bx, 0x5678; add ax, bx; int3
        let lines = run(&[0xB8, 0x34, 0x12, 0xBB, 0x78, 0x56, 0x01, 0xD8, 0xCC], 0x108);
        assert!(lines.iter().any(|l| l.contains("ax=0x68ac")), "{lines:?}");
        assert!(lines.iter().any(|l| l.contains("bx=0x5678")), "{lines:?}");
    }

    #[test]
    fn com_je_skips_int3() {
        // mov ax, 1; cmp ax, 1; je +1; int3; nop
        let lines = run(&[0xB8, 0x01, 0x00, 0x3D, 0x01, 0x00, 0x74, 0x01, 0xCC, 0x90], 0x109);
        assert!(lines.iter().any(|l| l.contains("ax=0x1")), "{lines:?}");
    }

    #[test]
    fn com_call_sets_ax_then_returns() {
        // call +3; int3; nop; nop; mov ax, 0x42; ret
        let lines = run(
            &[0xE8, 0x03, 0x00, 0xCC, 0x90, 0x90, 0xB8, 0x42, 0x00, 0xC3],
            0x103,
        );
        assert!(lines.iter().any(|l| l.contains("ax=0x42")), "{lines:?}");
    }

    #[test]
    fn mz_loads_at_segment_0800() {
        let mut hdr = [0u8; 32];
        hdr[0] = b'M';
        hdr[1] = b'Z';
        hdr[8] = 2; // e_cparhdr = 2 paragraphs
        hdr[16] = 0x00;
        hdr[17] = 0x02; // sp = 0x200
        // e_ip = 0, e_cs = 0 at offsets 20 and 22
        let mut img = hdr.to_vec();
        img.extend_from_slice(&[0xB8, 0x01, 0x00, 0xCC]);
        let lines = run(&img, 0x8003);
        assert!(lines.iter().any(|l| l.contains("ax=0x1")), "{lines:?}");
        assert!(lines.iter().any(|l| l.contains("emulator, mz")), "{lines:?}");
    }
}
