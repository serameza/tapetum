//! ELF and Mach-O loaders producing the same `Image` model as the PE loader.

use crate::image::{allocate_mapping, read_binary, Image, Section};
use goblin::Object;

pub fn load_elf(path: &str) -> Result<Image, String> {
    let bytes = read_binary(path)?;
    let elf = match Object::parse(&bytes).map_err(|e| e.to_string())? {
        Object::Elf(e) => e,
        _ => return Err("not an ELF".into()),
    };

    // Map relative to the lowest PT_LOAD VA; avoid allocating the address-space prefix.
    let image_base = elf.program_headers.iter().filter(|p| p.p_type == goblin::elf::program_header::PT_LOAD).map(|p| p.p_vaddr).min().ok_or("ELF: no loadable segments")?;
    let mut sections: Vec<Section> = Vec::new();
    let mut mapped_len = 0u64;
    for ph in &elf.program_headers {
        if ph.p_type != goblin::elf::program_header::PT_LOAD {
            continue;
        }
        let start = ph.p_vaddr - image_base;
        let len = ph.p_memsz.max(ph.p_filesz);
        let end = ph.p_vaddr.checked_add(len).ok_or("ELF segment address overflow")?;
        mapped_len = mapped_len.max(start.checked_add(len).ok_or("ELF mapping overflow")?);
        sections.push(Section {
            name: if ph.is_executable() { "LOADX".into() } else { "LOAD".into() },
            va_start: ph.p_vaddr,
            va_end: end,
            executable: ph.is_executable(),
            file_offset: ph.p_offset,
        });
    }
    let mut mapped = allocate_mapping(mapped_len)?;
    for ph in &elf.program_headers {
        if ph.p_type != goblin::elf::program_header::PT_LOAD {
            continue;
        }
        let off = ph.p_offset as usize;
        let va = (ph.p_vaddr - image_base) as usize;
        if off < bytes.len() && va < mapped.len() {
            let n = (ph.p_filesz as usize)
                .min(bytes.len() - off)
                .min(mapped.len() - va);
            mapped[va..va + n].copy_from_slice(&bytes[off..off + n]);
        }
    }

    // Dynamic symbols: defined globals/weak -> exports, undefined -> imports.
    let mut exports = Vec::new();
    let mut imports = Vec::new();
    {
        let dynsyms = &elf.dynsyms;
        for sym in dynsyms.iter() {
            let name = match elf.dynstrtab.get_at(sym.st_name) {
                Some(n) => n,
                None => continue,
            };
            if name.is_empty() {
                continue;
            }
            let bind = goblin::elf::sym::st_bind(sym.st_info);
            if sym.st_shndx == goblin::elf::section_header::SHN_UNDEF as usize {
                imports.push(("".to_string(), name.to_string()));
            } else if sym.st_value != 0
                && (bind == goblin::elf::sym::STB_GLOBAL || bind == goblin::elf::sym::STB_WEAK)
            {
                exports.push((sym.st_value, name.to_string()));
            }
        }
    }

    apply_relative_relocs(&elf, image_base, &mut mapped);
    let mut symbols = elf_symbols(&elf);
    symbols.extend(plt_stubs(&elf, image_base, &mapped));
    let symbols = sorted_unique(symbols);
    // AArch64 PLT stubs are found by decoding the mapped image, so the image
    // comes first: what is borrowed from the file is settled here
    let slots = if elf.header.e_machine == goblin::elf::header::EM_AARCH64 { got_slots(&elf) } else { Default::default() };

    let mut img = Image {
        path: path.to_string(),
        image_base,
        entry: elf.entry,
        sections,
        exports,
        imports,
        data: bytes,
        mapped,
        architecture: None,
        is_pe: false,
        symbols,
    };
    if !slots.is_empty() {
        let stubs = crate::aarch64::plt_stubs(&img, &slots);
        if !stubs.is_empty() {
            img.symbols.extend(stubs);
            img.symbols = sorted_unique(std::mem::take(&mut img.symbols));
        }
    }
    Ok(img)
}

/// GOT slots a dynamic relocation fills with a symbol's address (`GLOB_DAT`,
/// `JUMP_SLOT`): (slot, symbol). An AArch64 PLT stub reads one.
fn got_slots(elf: &goblin::elf::Elf) -> std::collections::BTreeMap<u64, String> {
    use goblin::elf::header::{EM_AARCH64, EM_X86_64};
    let kinds: &[u32] = match elf.header.e_machine { EM_X86_64 => &[6, 7], EM_AARCH64 => &[1025, 1026], _ => &[] };
    let mut out = std::collections::BTreeMap::new();
    for r in elf.pltrelocs.iter().chain(elf.dynrelas.iter()) {
        if !kinds.contains(&r.r_type) { continue; }
        if let Some(n) = elf.dynsyms.get(r.r_sym).and_then(|s| elf.dynstrtab.get_at(s.st_name)).filter(|n| !n.is_empty()) {
            out.insert(r.r_offset, n.to_string());
        }
    }
    out
}

/// Sort by address, keeping the first name given for each one (callers push
/// the most specific source first).
pub fn sorted_unique(mut v: Vec<(u64, String)>) -> Vec<(u64, String)> {
    v.sort_by_key(|(va, _)| *va); // stable: first pushed wins below
    v.dedup_by_key(|(va, _)| *va);
    v
}

/// Defined functions and objects from `.symtab`, then `.dynsym`.
fn elf_symbols(elf: &goblin::elf::Elf) -> Vec<(u64, String)> {
    use goblin::elf::sym::{STT_FUNC, STT_GNU_IFUNC, STT_OBJECT};
    let mut out = Vec::new();
    for (tab, strs) in [(&elf.syms, &elf.strtab), (&elf.dynsyms, &elf.dynstrtab)] {
        for s in tab.iter() {
            let t = s.st_type();
            if !matches!(t, STT_FUNC | STT_OBJECT | STT_GNU_IFUNC) || s.st_shndx == 0 || s.st_value == 0 {
                continue;
            }
            if let Some(n) = strs.get_at(s.st_name).filter(|n| !n.is_empty()) {
                out.push((s.st_value, n.to_string()));
            }
        }
    }
    out
}

/// `name@plt` for x86-64 PLT stubs: `jmp [rip+X]` (optionally `bnd`, after an
/// `endbr64`) whose slot X is a `JUMP_SLOT` / `GLOB_DAT` relocation. Only
/// `.plt*` sections are scanned when section headers exist.
fn plt_stubs(elf: &goblin::elf::Elf, image_base: u64, mapped: &[u8]) -> Vec<(u64, String)> {
    use goblin::elf::header::EM_X86_64;
    use goblin::elf::reloc::{R_X86_64_GLOB_DAT, R_X86_64_JUMP_SLOT};
    if elf.header.e_machine != EM_X86_64 {
        return Vec::new();
    }
    let mut slots = std::collections::HashMap::new();
    for r in elf.pltrelocs.iter().chain(elf.dynrelas.iter()) {
        if r.r_type != R_X86_64_JUMP_SLOT && r.r_type != R_X86_64_GLOB_DAT {
            continue;
        }
        let name = elf.dynsyms.get(r.r_sym).and_then(|s| elf.dynstrtab.get_at(s.st_name));
        if let Some(n) = name.filter(|n| !n.is_empty()) {
            slots.insert(r.r_offset, n.to_string());
        }
    }
    if slots.is_empty() {
        return Vec::new();
    }
    let mut ranges: Vec<(u64, u64)> = elf
        .section_headers
        .iter()
        .filter(|s| elf.shdr_strtab.get_at(s.sh_name).is_some_and(|n| n.starts_with(".plt")))
        .map(|s| (s.sh_addr, s.sh_addr.saturating_add(s.sh_size)))
        .collect();
    if ranges.is_empty() {
        ranges = elf
            .program_headers
            .iter()
            .filter(|p| p.p_type == goblin::elf::program_header::PT_LOAD && p.is_executable())
            .map(|p| (p.p_vaddr, p.p_vaddr.saturating_add(p.p_filesz)))
            .collect();
    }
    let mut out = Vec::new();
    for (start, end) in ranges {
        let (Some(lo), Some(hi)) = (start.checked_sub(image_base), end.checked_sub(image_base)) else { continue };
        let Some(code) = mapped.get(lo as usize..(hi as usize).min(mapped.len())) else { continue };
        for i in 0..code.len().saturating_sub(6) {
            let (op, len) = match code[i..] {
                [0xff, 0x25, ..] => (i, 6),
                [0xf2, 0xff, 0x25, ..] if i + 7 <= code.len() => (i, 7),
                _ => continue,
            };
            let disp = i32::from_le_bytes(code[op + len - 4..op + len].try_into().unwrap());
            let va = start + i as u64;
            let slot = (va + len as u64).wrapping_add(disp as i64 as u64);
            if let Some(name) = slots.get(&slot) {
                let at = if i >= 4 && code[i - 4..i] == [0xf3, 0x0f, 0x1e, 0xfa] { va - 4 } else { va };
                out.push((at, format!("{name}@plt")));
            }
        }
    }
    out
}

/// Apply RELA `*_RELATIVE` relocations at the link-time base, so pointers in
/// data (vtables, function tables, PIE jump tables) read as addresses. REL
/// targets keep their in-place addend, which is already that value.
fn apply_relative_relocs(elf: &goblin::elf::Elf, image_base: u64, mapped: &mut [u8]) -> usize {
    use goblin::elf::header::{EM_AARCH64, EM_PPC64, EM_RISCV, EM_X86_64};
    let relative = match elf.header.e_machine {
        EM_X86_64 => 8,    // R_X86_64_RELATIVE
        EM_AARCH64 => 1027, // R_AARCH64_RELATIVE
        EM_RISCV => 3,     // R_RISCV_RELATIVE
        EM_PPC64 => 22,    // R_PPC64_RELATIVE
        _ => return 0,
    };
    let little = elf.little_endian;
    let mut n = 0;
    for r in elf.dynrelas.iter().filter(|r| r.r_type == relative) {
        let value = r.r_addend.unwrap_or(0) as u64;
        let Some(at) = r.r_offset.checked_sub(image_base).map(|v| v as usize) else { continue };
        if let Some(slot) = at.checked_add(8).and_then(|end| mapped.get_mut(at..end)) {
            slot.copy_from_slice(&if little { value.to_le_bytes() } else { value.to_be_bytes() });
            n += 1;
        }
    }
    n
}

pub fn load_macho(path: &str) -> Result<Image, String> {
    let bytes = read_binary(path)?;
    let mach = goblin::mach::Mach::parse(&bytes).map_err(|e| e.to_string())?;
    let mo = match mach {
        goblin::mach::Mach::Binary(m) => m,
        goblin::mach::Mach::Fat(_) => {
            return Err("fat Mach-O not supported yet (single-arch binaries only)".into())
        }
    };

    let mut sections = Vec::new();
    // __PAGEZERO is a reserved guard range, not file-backed image content.
    let segments: Vec<_> = mo.segments.iter().filter(|s| s.initprot != 0 || s.filesize != 0).collect();
    let image_base = segments.iter().map(|s| s.vmaddr).min().ok_or("mach-o: no mapped segments")?;
    let mut mapped_len = 0u64;
    for seg in &segments {
        let end = seg.vmaddr.checked_add(seg.vmsize.max(seg.filesize)).ok_or("Mach-O segment overflow")?;
        mapped_len = mapped_len.max(end - image_base);
    }
    let mut mapped = allocate_mapping(mapped_len)?;
    for seg in segments {
        let va = (seg.vmaddr - image_base) as usize;
        let off = seg.fileoff as usize;
        if off < bytes.len() && va < mapped.len() {
            let n = (seg.filesize as usize)
                .min(bytes.len() - off)
                .min(mapped.len() - va);
            mapped[va..va + n].copy_from_slice(&bytes[off..off + n]);
        }
        sections.push(Section {
            name: seg.name().unwrap_or("SEG").to_string(),
            va_start: seg.vmaddr,
            va_end: seg.vmaddr + seg.vmsize.max(seg.filesize),
            executable: seg.initprot & 4 != 0,
            file_offset: seg.fileoff,
        });
    }

    let mut exports = Vec::new();
    if let Some(exps) = crate::image::macho_exports(&mo, &bytes) {
        for e in exps {
            if let Some(va) = image_base.checked_add(e.offset) { exports.push((va, e.name)); }
        }
    }

    // Goblin resolves LC_MAIN to a virtual address already.
    let entry = mo.entry;

    // Imports: the symbols dyld binds (classic bind opcodes give each one's
    // library and the slot it fills), else the undefined external symbols of
    // the symbol table.
    let mut imports: Vec<(String, String)> = Vec::new();
    let mut binds: std::collections::BTreeMap<u64, String> = Default::default();
    // (goblin indexes the segment and the library an opcode names without
    // checking them: on a malformed file the binds are simply not read)
    if let Some(list) = crate::image::macho_imports(&mo, &bytes) {
        for i in &list {
            imports.push((i.dylib.to_string(), i.name.to_string()));
            binds.insert(i.address, i.name.to_string());
        }
    }
    if imports.is_empty() {
        for (name, nl) in mo.symbols().flatten() {
            if !name.is_empty() && nl.is_undefined() && nl.n_type & goblin::mach::symbols::N_EXT != 0 {
                imports.push((String::new(), name.to_string()));
            }
        }
    }

    // nlist entries defined in a section (N_SECT), stabs excluded
    let mut symbols = Vec::new();
    for (name, nl) in mo.symbols().flatten() {
        if nl.n_type & 0xe0 == 0 && nl.n_type & 0x0e == 0x0e && nl.n_sect != 0 && !name.is_empty() {
            symbols.push((nl.n_value, name.to_string()));
        }
    }

    let mut img = Image {
        path: path.to_string(),
        image_base,
        entry,
        sections,
        exports,
        imports,
        data: bytes,
        mapped,
        architecture: None,
        is_pe: false,
        symbols: sorted_unique(symbols),
    };
    // each `__stubs` entry jumps through a bound slot: it takes the symbol's name
    if img.arch() == "arm64" && !binds.is_empty() {
        let stubs = crate::aarch64::macho_stubs(&img, &binds);
        if !stubs.is_empty() {
            img.symbols.extend(stubs);
            img.symbols = sorted_unique(std::mem::take(&mut img.symbols));
        }
    }
    Ok(img)
}
