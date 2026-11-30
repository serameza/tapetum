//! Binary image model shared by the analysis passes: PE, ELF and Mach-O
//! (through goblin) land in the same `Image`, whatever the front-end asks of
//! them. Every number in it comes from an untrusted file: a reader returns
//! `None` past what the image maps instead of trusting a header's size.

use goblin::Object;

/// Limit contiguous mappings and inputs before allocation (256 MiB).
pub const MAX_IMAGE_BYTES: u64 = 256 * 1024 * 1024;

/// Runs a parser that may panic on a malformed file, so the panic means "no
/// result" instead of the end of the program. The panics of dependencies
/// known to do so (yaxpeax-arm 0.5.0 on ARMv7/Thumb words, goblin 0.9.3 on a
/// Mach-O bind opcode that names a missing segment or library) are kept off
/// stderr, and only here: the same panic outside a guard still prints.
pub(crate) fn guarded<T>(f: impl FnOnce() -> T) -> Option<T> {
    thread_local! {
        /// Guards entered on this thread and not left yet.
        static INSIDE: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
    }
    static QUIET: std::sync::Once = std::sync::Once::new();
    QUIET.call_once(|| {
        let prev = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            let noise = INSIDE.try_with(|d| d.get() > 0).unwrap_or(false)
                && info.location().is_some_and(|l| {
                    let file = l.file().replace('\\', "/");
                    file.contains("yaxpeax-arm") || (file.contains("goblin-") && file.ends_with("/mach/imports.rs"))
                });
            if !noise { prev(info); }
        }));
    });
    INSIDE.with(|d| d.set(d.get() + 1));
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)).ok();
    INSIDE.with(|d| d.set(d.get() - 1));
    r
}

/// More binds than any image has: past this, the opcodes are noise.
const MAX_BINDS: u64 = 1 << 20;

/// The LEB128 number at `at` (up to ten 7-bit groups), and where it ends.
fn leb128(data: &[u8], at: &mut usize) -> Option<u64> {
    let (mut v, mut shift) = (0u64, 0u32);
    for _ in 0..10 {
        let b = *data.get(*at)?;
        *at += 1;
        v |= u64::from(b & 0x7f) << shift;
        if b & 0x80 == 0 { return Some(v); }
        shift += 7;
    }
    None
}

/// The bind opcodes goblin is about to run, counted as it runs them
/// (`BIND_OPCODE_*`, `mach-o/loader.h`): `DO_BIND_ULEB_TIMES_SKIPPING_ULEB`
/// binds one record `count` times, a count the file writes, with no end of
/// its own. `None` when the stream would bind more than `MAX_BINDS` times, or
/// when a number it reads runs off the file (goblin stops there too); an
/// opcode goblin does not know is skipped by it, so it is here.
fn binds_in(data: &[u8], start: usize, end: usize) -> Option<u64> {
    let (mut at, mut binds) = (start, 0u64);
    while at < end {
        let Some(&op) = data.get(at) else { break };
        at += 1;
        let count = match op & 0xf0 {
            // a ULEB128 follows: the ordinal, the offset, the address step
            0x20 | 0x70 | 0x80 => { leb128(data, &mut at)?; 0 }
            // the symbol's name, to its NUL (or to the end of the file)
            0x40 => { at += data[at..].iter().position(|&b| b == 0).map_or(data.len() - at, |i| i + 1); 0 }
            // the addend: a signed LEB128, the same groups
            0x60 => { leb128(data, &mut at)?; 0 }
            0x90 | 0xb0 => 1,
            0xa0 => { leb128(data, &mut at)?; 1 }
            // one bind `count` times, each `skip` apart
            0xc0 => leb128(data, &mut at).and_then(|count| leb128(data, &mut at).map(|_| count))?,
            _ => 0,
        };
        binds = binds.saturating_add(count);
        if binds > MAX_BINDS { return None; }
    }
    Some(binds)
}

pub(crate) fn read_binary(path: &str) -> Result<Vec<u8>, String> {
    use std::io::Read;
    let file = std::fs::File::open(path).map_err(|e| format!("read {path}: {e}"))?;
    let mut bytes = Vec::new();
    file.take(MAX_IMAGE_BYTES + 1).read_to_end(&mut bytes).map_err(|e| e.to_string())?;
    if bytes.len() as u64 > MAX_IMAGE_BYTES { return Err("input exceeds 256 MiB limit".into()); }
    Ok(bytes)
}

pub(crate) fn allocate_mapping(len: u64) -> Result<Vec<u8>, String> {
    if len > MAX_IMAGE_BYTES { return Err("mapped image exceeds 256 MiB limit".into()); }
    let len = usize::try_from(len).map_err(|_| "image does not fit address space")?;
    let mut bytes = Vec::new();
    bytes.try_reserve_exact(len).map_err(|e| format!("image allocation: {e}"))?;
    bytes.resize(len, 0);
    Ok(bytes)
}

/// The symbols dyld binds, as goblin reads them: `None` when the bind opcodes
/// are malformed (a stream that would bind without end is refused before it
/// runs; goblin gives an error, or indexes a segment or a library the file
/// does not have). `data` is the file `mo` was parsed from.
pub(crate) fn macho_imports<'m, 'a>(mo: &'m goblin::mach::MachO<'a>, data: &'a [u8]) -> Option<Vec<goblin::mach::imports::Import<'m>>> {
    use goblin::mach::load_command::CommandVariant;
    // (the last `LC_DYLD_INFO` is the one goblin reads)
    let mut info = None;
    for lc in &mo.load_commands {
        if let CommandVariant::DyldInfo(c) | CommandVariant::DyldInfoOnly(c) = &lc.command {
            info = Some(((c.bind_off, c.bind_size), (c.lazy_bind_off, c.lazy_bind_size)));
        }
    }
    let (bind, lazy) = info?;
    let stream = |off: u32, size: u32| binds_in(data, off as usize, off.saturating_add(size) as usize).is_some();
    if !stream(bind.0, bind.1) || !stream(lazy.0, lazy.1) { return None; }
    guarded(|| mo.imports()).and_then(Result::ok)
}

/// More node visits than a real export trie needs: past this, the walk is noise.
const MAX_TRIE_VISITS: u64 = 1 << 22;
/// The deepest trie read (edges on one path). goblin recurses once per level:
/// 65 535 levels fit in 64 MiB with the checks of the `fuzz` profile on, so
/// half of that is room to spare (a real trie is a few dozen deep).
const MAX_TRIE_DEPTH: u64 = 32_768;

/// The nodes an export trie node's edges name, as goblin reads them: the
/// terminal size, then the branch count (or, for a terminal node, the children
/// counted after the terminal's data), each edge a name to its NUL and an
/// offset from the trie's start. `None` when the node runs off the file
/// (goblin stops there too).
fn trie_edges(data: &[u8], trie_start: usize, node: usize) -> Option<Vec<usize>> {
    let mut at = node;
    let terminal = leb128(data, &mut at)? as usize;
    at = if terminal == 0 { at } else { at.checked_add(terminal)? };
    let count = leb128(data, &mut at)?;
    // (goblin refuses more branches than the file has bytes)
    if count > data.len() as u64 { return None; }
    let mut edges = Vec::new();
    for _ in 0..count {
        let len = data.get(at..)?.iter().position(|&b| b == 0)?;
        at += len + 1;
        let offset = leb128(data, &mut at)?;
        edges.push(trie_start.saturating_add(offset as usize));
    }
    Some(edges)
}

/// Whether the export trie at `[start, end)` can be walked by goblin: it
/// recurses once per path, with no limit of its own. An edge back to a node
/// still being followed never ends (a stack overflow on a mutant of a real
/// Mach-O), a wide fan-out costs exponential time, a long one is a deep
/// recursion. `false` when the trie has a cycle, or would be visited more
/// than `MAX_TRIE_VISITS` times, or deeper than `MAX_TRIE_DEPTH`.
fn export_trie_is_walkable(data: &[u8], start: usize, end: usize) -> bool {
    // (a range off the file is an empty trie for goblin)
    if data.get(start..end).is_none() { return true; }
    // node → the nodes its edges name, inside the trie (goblin stops at an edge out of it)
    let mut children: std::collections::BTreeMap<usize, Vec<usize>> = Default::default();
    let mut stack = vec![start];
    while let Some(node) = stack.pop() {
        if children.contains_key(&node) { continue; }
        let Some(edges) = trie_edges(data, start, node) else { return false };
        let edges: Vec<usize> = edges.into_iter().filter(|&c| c < end).collect();
        stack.extend(edges.iter().copied());
        children.insert(node, edges);
    }
    // the edges followed in depth first, as goblin follows them: an edge
    // back to a node on the way down is a cycle
    let mut on_path: std::collections::BTreeSet<usize> = Default::default();
    let mut done: std::collections::BTreeSet<usize> = Default::default();
    let mut path = vec![(start, 0usize)];
    on_path.insert(start);
    while let Some(&(node, i)) = path.last() {
        let edges = &children[&node];
        if i < edges.len() {
            path.last_mut().unwrap().1 += 1;
            let child = edges[i];
            if on_path.contains(&child) { return false; }
            if done.insert(child) {
                on_path.insert(child);
                path.push((child, 0));
            }
        } else {
            on_path.remove(&node);
            path.pop();
        }
    }
    // the visits (one per path) and the depth, counted node by node: a node
    // is counted once every path to it is (no cycle is left to wait on)
    let mut indegree: std::collections::BTreeMap<usize, usize> = children.keys().map(|&n| (n, 0)).collect();
    for edges in children.values() {
        for &c in edges { *indegree.entry(c).or_insert(0) += 1; }
    }
    let mut queue: std::collections::VecDeque<usize> = indegree.iter().filter(|(_, &d)| d == 0).map(|(&n, _)| n).collect();
    let mut reached: std::collections::BTreeMap<usize, (u64, u64)> = queue.iter().map(|&n| (n, (1, 0))).collect();
    let mut total = 0u64;
    while let Some(node) = queue.pop_front() {
        // (paths to the node, edges on the longest of them)
        let (here, deep) = reached.remove(&node).unwrap_or((0, 0));
        total = total.saturating_add(here);
        if total > MAX_TRIE_VISITS || deep > MAX_TRIE_DEPTH { return false; }
        for &child in &children[&node] {
            let d = indegree.get_mut(&child).unwrap();
            *d -= 1;
            let r = reached.entry(child).or_insert((0, 0));
            r.0 = r.0.saturating_add(here);
            r.1 = r.1.max(deep + 1);
            if *d == 0 { queue.push_back(child); }
        }
    }
    true
}

/// The symbols the image exports, as goblin reads them from its trie; `None`
/// when the trie cannot be walked (or goblin fails on it). `data` is the file
/// `mo` was parsed from.
pub(crate) fn macho_exports<'m, 'a>(mo: &'m goblin::mach::MachO<'a>, data: &'a [u8]) -> Option<Vec<goblin::mach::exports::Export<'m>>> {
    use goblin::mach::load_command::CommandVariant;
    // (the last command that gives a trie is the one goblin reads)
    let mut trie = None;
    for lc in &mo.load_commands {
        match &lc.command {
            CommandVariant::DyldInfo(c) | CommandVariant::DyldInfoOnly(c) => trie = Some((c.export_off, c.export_size)),
            CommandVariant::DyldExportsTrie(c) => trie = Some((c.dataoff, c.datasize)),
            _ => {}
        }
    }
    let (off, size) = trie?;
    if !export_trie_is_walkable(data, off as usize, off.saturating_add(size) as usize) { return None; }
    let walk = || guarded(|| mo.exports()).and_then(Result::ok);
    // (the walk recurses once per level of the trie: room for a deep one)
    std::thread::scope(|s| {
        std::thread::Builder::new().stack_size(64 << 20).spawn_scoped(s, walk).ok()?.join().unwrap_or(None)
    })
}

#[derive(Clone, Debug)]
#[allow(dead_code)]
pub struct Section {
    pub name: String,
    pub va_start: u64,
    pub va_end: u64,
    pub executable: bool,
    pub file_offset: u64,
}

/// Container format of a loaded image.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Format { Pe, Elf, MachO, Mz, Com, Raw }

impl Format {
    pub fn name(self) -> &'static str {
        match self { Self::Pe => "PE", Self::Elf => "ELF", Self::MachO => "Mach-O", Self::Mz => "DOS MZ", Self::Com => "DOS COM", Self::Raw => "raw" }
    }
}

/// One of the file's own sections with its access rights: a PE section, an
/// ELF section header, a Mach-O section (`segment.section`). The analysis
/// works on `Image::sections` (for ELF and Mach-O those are whole load
/// segments); this is what the file itself declares, for reports.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Region {
    pub name: String,
    pub va_start: u64,
    pub va_end: u64,
    pub file_offset: u64,
    pub read: bool,
    pub write: bool,
    pub execute: bool,
    /// Takes no bytes in the file (`.bss`, `__common`, zerofill).
    pub zerofill: bool,
}

#[derive(Clone, Debug)]
#[allow(dead_code)]
pub struct Image {
    /// Explicit ISA for raw blobs; validated by set_arch.
    pub architecture: Option<String>,
    pub path: String,
    pub image_base: u64,
    pub entry: u64,
    pub sections: Vec<Section>,
    pub exports: Vec<(u64, String)>,
    pub imports: Vec<(String, String)>, // (library, symbol)
    pub data: Vec<u8>,   // raw file bytes
    pub mapped: Vec<u8>, // image mapped by RVA (headers + sections at VAs)
    pub is_pe: bool,
    /// Names the file carries beyond `exports`: ELF `.symtab`/`.dynsym`
    /// functions and objects, `name@plt` stubs, Mach-O symbol table entries.
    pub symbols: Vec<(u64, String)>,
}

impl Image {
    /// Load PE, ELF or Mach-O depending on the file magic.
    /// The image a file describes. A parser that panics on the file (a
    /// malformed header reaching a dependency's unchecked path) gives an
    /// error, not the end of the program.
    pub fn load(path: &str) -> Result<Image, String> {
        crate::image::guarded(|| Image::read(path)).unwrap_or_else(|| Err(format!("load {path}: the file's parser failed on it")))
    }

    fn read(path: &str) -> Result<Image, String> {
        let probe = read_binary(path)?;
        if probe.len() >= 4 && probe.starts_with(b"\x7fELF") {
            return crate::loaders::load_elf(path);
        }
        if probe.len() >= 4 {
            let magic = u32::from_le_bytes(probe[0..4].try_into().unwrap());
            // MH_MAGIC_64 / MH_MAGIC / FAT magic (big- or little-endian)
            if matches!(magic, 0xfeedfacf | 0xfeedface | 0xcafebabe | 0xbebafeca) {
                return crate::loaders::load_macho(path);
            }
        }
        // DOS: an MZ executable without a newer header, a COM file
        if crate::realmode::is_mz(&probe) { return crate::realmode::load_mz(path); }
        if path.to_ascii_lowercase().ends_with(".com") && !probe.starts_with(b"MZ") { return crate::realmode::load_com(path); }
        let bytes = probe;
        match Object::parse(&bytes).map_err(|e| e.to_string())? {
            Object::PE(pe) => {
                let image_base = pe.image_base as u64;
                for s in &pe.sections {
                    image_base.checked_add(s.virtual_address as u64)
                        .and_then(|v| v.checked_add(s.virtual_size.max(s.size_of_raw_data) as u64))
                        .ok_or("PE section address overflow")?;
                }
                let entry = image_base
                    .checked_add(
                        pe.header
                            .optional_header
                            .map(|oh| oh.standard_fields.address_of_entry_point as u64)
                            .unwrap_or(0),
                    )
                    .ok_or("PE entry point address overflow")?;
                let sections = pe
                    .sections
                    .iter()
                    .map(|s| {
                        let name = String::from_utf8_lossy(&s.name).trim_end_matches('\0').to_string();
                        let va_start = image_base + s.virtual_address as u64;
                        let size = s.virtual_size.max(s.size_of_raw_data) as u64;
                        Section {
                            name,
                            va_start,
                            va_end: va_start + size,
                            executable: s.characteristics
                                & goblin::pe::section_table::IMAGE_SCN_MEM_EXECUTE
                                != 0,
                            file_offset: s.pointer_to_raw_data as u64,
                        }
                    })
                    .collect();
                let exports = pe
                    .exports
                    .iter()
                    .filter_map(|e| {
                        if e.reexport.is_some() { return None; }
                        image_base.checked_add(e.rva as u64)
                            .map(|va| (va, e.name.unwrap_or("?").to_string()))
                    })
                    .collect();
                let imports = pe
                    .imports
                    .iter()
                    .map(|i| (i.dll.to_string(), i.name.to_string()))
                    .collect();

                // Build the RVA-mapped image (what the loader produces).
                let mapped_len = pe
                    .sections
                    .iter()
                    .map(|s| s.virtual_address as u64 + s.virtual_size.max(s.size_of_raw_data) as u64)
                    .max()
                    .unwrap_or(0);
                let mut mapped = allocate_mapping(mapped_len)?;
                let header_len = mapped.len().min(0x1000).min(bytes.len());
                mapped[..header_len].copy_from_slice(&bytes[..header_len]);
                for s in &pe.sections {
                    let raw_off = s.pointer_to_raw_data as usize;
                    let raw_len = s.size_of_raw_data as usize;
                    let va_off = s.virtual_address as usize;
                    if raw_off < bytes.len() && va_off < mapped.len() {
                        let n = raw_len.min(bytes.len() - raw_off).min(mapped.len() - va_off);
                        mapped[va_off..va_off + n].copy_from_slice(&bytes[raw_off..raw_off + n]);
                    }
                }

                Ok(Image {
                    path: path.to_string(),
                    image_base,
                    entry,
                    sections,
                    exports,
                    imports,
                    data: bytes,
                    mapped,
                    architecture: None,
                    is_pe: true, symbols: Vec::new(),
                })
            }
            _ => Err("unsupported format".into()),
        }
    }

    /// Instruction-set bitness (32 or 64) inferred from the raw headers.
    pub fn bitness(&self) -> u32 {
        if let Some(a) = &self.architecture {
            return match a.as_str() { "x86" | "arm" | "thumb" => 32, "16" => 16, _ => 64 };
        }
        let d = &self.data;
        if d.len() >= 6 && d.starts_with(b"\x7fELF") {
            return if d[4] == 2 { 64 } else { 32 };
        }
        if self.is_pe {
            if let Some(pe_off) = d.get(0x3c..0x40).map(|b| u32::from_le_bytes(b.try_into().unwrap()) as usize) {
                // optional header magic at pe_off+24: 0x20b = PE32+, 0x10b = PE32
                if let Some(m) = d.get(pe_off + 24..pe_off + 26) {
                    return if m == &[0x0b, 0x02] { 64 } else { 32 };
                }
            }
        }
        // Mach-O: magic 0xfeedfacf (64) vs 0xfeedface (32)
        if d.len() >= 4 {
            let magic = u32::from_le_bytes(d[0..4].try_into().unwrap());
            if magic == 0xfeedfacf {
                return 64;
            }
            if magic == 0xfeedface {
                return 32;
            }
        }
        64
    }

    /// Coarse architecture tag used to route analysis passes.
    pub fn arch(&self) -> &str {
        if let Some(a) = &self.architecture { return a; }
        let d = &self.data;
        if d.len() >= 20 && d.starts_with(b"\x7fELF") {
            let raw = d[18..20].try_into().unwrap();
            let machine = if d[5] == 2 { u16::from_be_bytes(raw) } else { u16::from_le_bytes(raw) };
            return match machine {
                183 => "arm64",
                40 => "arm",
                3 => "x86",
                62 => "x64",
                4 => "m68k",
                8 | 10 => "mips",
                20 | 21 => "ppc",
                243 => "riscv64",
                87 => "v850",
                45 | 93 | 195 => "arc",
                50 => "ia64",
                _ => "unknown",
            };
        }
        if d.len() >= 12 {
            let magic = u32::from_le_bytes(d[0..4].try_into().unwrap());
            // Mach-O cpu types: ARM64 = 0x0100000c, ARM = 0x0000000c
            if magic == 0xfeedfacf || magic == 0xfeedface {
                let (cput, _cpus) = (
                    u32::from_le_bytes(d[4..8].try_into().unwrap()),
                    u32::from_le_bytes(d[8..12].try_into().unwrap()),
                );
                if cput & 0xff == 0x0c {
                    return if cput & 0x01000000 != 0 { "arm64" } else { "arm" };
                }
                if cput == 7 {
                    return "x86";
                }
                if cput == 0x01000007 {
                    return "x64";
                }
            }
        }
        if self.is_pe {
            let machine = d.get(0x3c..0x40)
                .map(|b| u32::from_le_bytes(b.try_into().unwrap()) as usize)
                .and_then(|o| o.checked_add(4))
                .and_then(|o| d.get(o..o.checked_add(2)?))
                .map(|b| u16::from_le_bytes(b.try_into().unwrap()));
            return match machine {
                Some(0x14c) => "x86", Some(0x8664) => "x64",
                Some(0xaa64) => "arm64", Some(0x1c0 | 0x1c4) => "arm", Some(0x1c2) => "thumb",
                Some(0x5032) => "riscv", Some(0x5064 | 0x5128) => "riscv64",
                Some(0x0166 | 0x0366) => "mips", Some(0x01f1 | 0x01f2) => "ppc",
                // (named although nothing decodes it: the tools say which ISA they cannot read)
                Some(0x0200) => "ia64",
                _ => "unknown",
            };
        }
        "unknown"
    }

    /// Flat executable image for raw blobs (6502, 68000, …) selected with `--arch`.
    pub fn load_raw(path: &str, base: u64) -> Result<Image, String> {
        let data = read_binary(path)?;
        let end = base.checked_add(data.len() as u64).ok_or("raw image address overflow")?;
        Ok(Image {
            path: path.to_string(),
            image_base: base,
            entry: base,
            sections: vec![Section {
                name: ".raw".into(),
                va_start: base,
                va_end: end,
                executable: true,
                file_offset: 0,
            }],
            exports: Vec::new(),
            imports: Vec::new(),
            mapped: data.clone(),
            data,
            architecture: None,
            is_pe: false, symbols: Vec::new(),
        })
    }

    /// Map a VA to file bytes in the mapped image.
    #[allow(dead_code)]
    pub fn va_bytes(&self, va: u64, len: usize) -> Option<&[u8]> {
        // real mode: flat memory, segments overlap (an instruction may run
        // over the next one's base)
        if self.architecture.as_deref() == Some("16") && self.section_of(va).is_some() {
            let off = usize::try_from(va.checked_sub(self.image_base)?).ok()?;
            return self.mapped.get(off..off.checked_add(len)?);
        }
        for s in &self.sections {
            if va >= s.va_start && va.checked_add(len as u64)? <= s.va_end {
                let off = usize::try_from(va.checked_sub(self.image_base)?).ok()?;
                return self.mapped.get(off..off.checked_add(len)?);
            }
        }
        None
    }

    /// Slice of the RVA-mapped image: what there is from `rva`, up to `len`
    /// bytes (fewer where the image ends).
    pub fn rva_slice(&self, rva: usize, len: usize) -> Option<&[u8]> {
        if len > 0 && rva >= self.mapped.len() { return None; }
        let end = rva.checked_add(len)?.min(self.mapped.len());
        self.mapped.get(rva..end)
    }

    /// The `N` little-endian bytes at `rva` as a number; `None` where the
    /// image ends before the last of them.
    fn le_bytes<const N: usize>(&self, rva: usize) -> Option<u64> {
        let b: [u8; N] = self.rva_slice(rva, N)?.try_into().ok()?;
        Some(b.iter().rev().fold(0, |v, &x| v << 8 | u64::from(x)))
    }

    /// Name the file gives `va`: an export first, then the symbol table.
    pub fn name_at(&self, va: u64) -> Option<&str> {
        if let Some((_, n)) = self.exports.iter().find(|(e, _)| *e == va) {
            return Some(n);
        }
        let i = self.symbols.binary_search_by_key(&va, |(a, _)| *a).ok()?;
        Some(&self.symbols[i].1)
    }

    pub fn exec_sections(&self) -> Vec<&Section> {
        self.sections.iter().filter(|s| s.executable).collect()
    }

    pub fn section_of(&self, va: u64) -> Option<&Section> {
        self.sections.iter().find(|s| va >= s.va_start && va < s.va_end)
    }

    pub fn set_arch(&mut self, arch: &str) -> Result<(), String> {
        let arch = match arch { "68k" => "m68k", "powerpc" => "ppc", "riscv" => "riscv64",
            "thumb2" => "thumb", "dos" => "16", a => a };
        if !["x86", "x64", "arm", "arm64", "thumb", "mips", "m68k", "ppc", "riscv64", "v850", "arc", "6502", "16"].contains(&arch) {
            return Err(format!("unknown architecture: {arch}"));
        }
        self.architecture = Some(arch.to_string());
        Ok(())
    }

    /// The container the image was loaded from.
    pub fn format(&self) -> Format {
        if self.is_pe { return Format::Pe; }
        let d = &self.data;
        if d.starts_with(b"\x7fELF") { return Format::Elf; }
        if d.len() >= 4 {
            let m = u32::from_le_bytes([d[0], d[1], d[2], d[3]]);
            if matches!(m, 0xfeedfacf | 0xfeedface | 0xcafebabe | 0xbebafeca) { return Format::MachO; }
        }
        if self.sections.first().is_some_and(|s| s.name == ".raw") { return Format::Raw; }
        if self.architecture.as_deref() == Some("16") {
            return if crate::realmode::is_mz(d) { Format::Mz } else { Format::Com };
        }
        Format::Raw
    }

    /// Byte order of the instructions and data (the formats loaded other
    /// than ELF are little-endian).
    pub fn little_endian(&self) -> bool {
        !matches!(self.format(), Format::Elf if self.data.get(5) == Some(&2))
    }

    /// SHA-256 of the file as loaded, to identify a target in a report.
    pub fn sha256(&self) -> String {
        use sha2::{Digest, Sha256};
        format!("{:x}", Sha256::digest(&self.data))
    }

    /// The sections the file declares, by address (see `Region`). Empty for
    /// a raw blob; an ELF without section headers falls back to its segments.
    pub fn regions(&self) -> Vec<Region> {
        use goblin::elf::section_header::{SHF_ALLOC, SHF_EXECINSTR, SHF_WRITE, SHT_NOBITS};
        use goblin::pe::section_table::{IMAGE_SCN_MEM_EXECUTE, IMAGE_SCN_MEM_READ, IMAGE_SCN_MEM_WRITE};
        let mut out = Vec::new();
        match Object::parse(&self.data) {
            Ok(Object::PE(pe)) => {
                for s in &pe.sections {
                    let c = s.characteristics;
                    let start = self.image_base.saturating_add(s.virtual_address as u64);
                    let size = s.virtual_size.max(s.size_of_raw_data) as u64;
                    out.push(Region {
                        name: String::from_utf8_lossy(&s.name).trim_end_matches('\0').to_string(),
                        va_start: start,
                        va_end: start.saturating_add(size),
                        file_offset: s.pointer_to_raw_data as u64,
                        read: c & IMAGE_SCN_MEM_READ != 0,
                        write: c & IMAGE_SCN_MEM_WRITE != 0,
                        execute: c & IMAGE_SCN_MEM_EXECUTE != 0,
                        zerofill: s.size_of_raw_data == 0 && s.virtual_size != 0,
                    });
                }
            }
            Ok(Object::Elf(elf)) => {
                for s in &elf.section_headers {
                    if s.sh_addr == 0 || s.sh_flags & u64::from(SHF_ALLOC) == 0 { continue; }
                    let Some(name) = elf.shdr_strtab.get_at(s.sh_name) else { continue };
                    out.push(Region {
                        name: name.to_string(),
                        va_start: s.sh_addr,
                        va_end: s.sh_addr.saturating_add(s.sh_size),
                        file_offset: s.sh_offset,
                        read: true,
                        write: s.sh_flags & u64::from(SHF_WRITE) != 0,
                        execute: s.sh_flags & u64::from(SHF_EXECINSTR) != 0,
                        zerofill: s.sh_type == SHT_NOBITS,
                    });
                }
                if out.is_empty() {
                    for ph in elf.program_headers.iter().filter(|p| p.p_type == goblin::elf::program_header::PT_LOAD) {
                        out.push(Region {
                            name: "LOAD".into(),
                            va_start: ph.p_vaddr,
                            va_end: ph.p_vaddr.saturating_add(ph.p_memsz),
                            file_offset: ph.p_offset,
                            read: ph.p_flags & goblin::elf::program_header::PF_R != 0,
                            write: ph.p_flags & goblin::elf::program_header::PF_W != 0,
                            execute: ph.is_executable(),
                            zerofill: ph.p_filesz == 0,
                        });
                    }
                }
            }
            Ok(Object::Mach(goblin::mach::Mach::Binary(mo))) => {
                for seg in &mo.segments {
                    let (Ok(sections), Ok(segname)) = (seg.sections(), seg.name()) else { continue };
                    for (s, _) in sections {
                        let Ok(sectname) = s.name() else { continue };
                        // section type = low byte: S_ZEROFILL, S_GB_ZEROFILL, S_THREAD_LOCAL_ZEROFILL
                        let kind = s.flags & 0xff;
                        out.push(Region {
                            name: format!("{segname},{sectname}"),
                            va_start: s.addr,
                            va_end: s.addr.saturating_add(s.size),
                            file_offset: u64::from(s.offset),
                            read: seg.initprot & 1 != 0,
                            write: seg.initprot & 2 != 0,
                            execute: seg.initprot & 4 != 0,
                            zerofill: matches!(kind, 0x1 | 0xc | 0x12),
                        });
                    }
                }
            }
            _ => {}
        }
        // A header may claim any size for a section: nothing reads past what
        // the image maps, and a walk of the region must not try to.
        let limit = self.image_base.saturating_add(self.mapped.len() as u64);
        for r in &mut out {
            r.va_start = r.va_start.min(limit);
            r.va_end = r.va_end.min(limit);
        }
        out.sort_by_key(|r| (r.va_start, r.name.clone()));
        out
    }

    /// Dynamic libraries the image needs: ELF `DT_NEEDED`, Mach-O
    /// `LC_LOAD_DYLIB` and variants, PE import libraries.
    pub fn libraries(&self) -> Vec<String> {
        match Object::parse(&self.data) {
            Ok(Object::Elf(elf)) => elf.libraries.iter().map(|s| s.to_string()).collect(),
            Ok(Object::Mach(goblin::mach::Mach::Binary(mo))) => mo.libs.iter().map(|s| s.to_string()).collect(),
            Ok(Object::PE(pe)) => {
                let mut names: Vec<String> = pe.imports.iter().map(|i| i.dll.to_string()).collect();
                names.sort();
                names.dedup();
                names
            }
            _ => Vec::new(),
        }
    }

    /// Authoritative starts/bounds: PE x64 and ARM64 `.pdata`; ELF function
    /// symbols, then `.eh_frame` FDEs (kept by `strip`); Mach-O
    /// `LC_FUNCTION_STARTS`.
    pub fn function_ranges(&self) -> std::collections::BTreeMap<u64, u64> {
        let mut out = std::collections::BTreeMap::new();
        match Object::parse(&self.data) {
            Ok(Object::PE(_)) if self.arch() == "arm64" => {
                // (ARM64 fragments are not told from functions: each entry is one)
                for (begin, end) in self.pdata_ranges() {
                    let start = self.image_base.saturating_add(u64::from(begin));
                    let Some(sec) = self.section_of(start).filter(|s| s.executable) else { continue };
                    // an entry whose length cannot be read still starts a function: it runs to its section's end
                    let end = end.map_or(sec.va_end, |e| self.image_base.saturating_add(u64::from(e)).min(sec.va_end));
                    if end > start { out.insert(start, end); }
                }
            }
            Ok(Object::PE(pe)) if self.arch() == "x64" => {
                if let Some(ex) = pe.exception_data {
                    // goblin 0.9.3 `functions()` slices `offset..offset+size` from the
                    // directory unchecked (panics on a truncated .pdata); the indexed
                    // reader is bounds-checked, and entries are contiguous.
                    let funcs = (0..ex.len()).map_while(|i| ex.get_function(i).ok());
                    for f in funcs {
                        // chained entries are fragments of another function: see function_tails
                        if self.chained_parent(f.unwind_info_address).is_some() { continue; }
                        self.add_range(&mut out, f.begin_address, f.end_address);
                    }
                }
            }
            Ok(Object::Elf(elf)) => {
                for s in elf.syms.iter().chain(elf.dynsyms.iter()) {
                    if s.st_type() == goblin::elf::sym::STT_FUNC && s.st_shndx != 0 && self.section_of(s.st_value).is_some_and(|v| v.executable) {
                        if let Some(end) = s.st_value.checked_add(s.st_size) { out.insert(s.st_value, end); }
                    }
                }
                for (start, end) in eh_frame_fdes(&elf, &self.data) {
                    if self.section_of(start).is_some_and(|s| s.executable && end <= s.va_end) {
                        out.entry(start).or_insert(end);
                    }
                }
                // The linker gives a whole PLT table one FDE. Each stub in it is
                // a function of its own (named `…@plt` by the loader): the FDE
                // is not a function's range, and must not hide the stubs.
                let stubs: std::collections::BTreeSet<u64> = self.symbols.iter()
                    .filter(|(_, name)| name.ends_with("@plt")).map(|(va, _)| *va).collect();
                if !stubs.is_empty() {
                    // (a symbol of size 0 is an empty range: it covers no stub)
                    out.retain(|&start, &mut end| end <= start || stubs.range(start.saturating_add(1)..end).next().is_none());
                }
            }
            Ok(Object::Mach(goblin::mach::Mach::Binary(mo))) => {
                let starts = function_starts(&mo, &self.data);
                for (i, &start) in starts.iter().enumerate() {
                    let Some(sec) = self.section_of(start).filter(|s| s.executable) else { continue };
                    // a function runs to the next start in the same segment
                    let end = starts.get(i + 1).copied().filter(|n| *n <= sec.va_end).unwrap_or(sec.va_end);
                    out.insert(start, end);
                }
            }
            _ => {}
        }
        out
    }
}

impl Image {
    /// Import address table slots of a PE and the name imported into each.
    pub fn import_slots(&self) -> Vec<(u64, String)> {
        let Ok(Object::PE(pe)) = Object::parse(&self.data) else { return Vec::new() };
        pe.imports.iter().filter_map(|i| Some((self.image_base.checked_add(i.offset as u64)?, i.name.to_string()))).collect()
    }

    /// The library each import slot is resolved from (PE).
    pub fn import_slot_libs(&self) -> Vec<(u64, String)> {
        let Ok(Object::PE(pe)) = Object::parse(&self.data) else { return Vec::new() };
        pe.imports.iter().filter_map(|i| Some((self.image_base.checked_add(i.offset as u64)?, i.dll.to_string()))).collect()
    }

    /// GOT entries the dynamic loader fills with a symbol's address
    /// (`R_X86_64_GLOB_DAT`, `R_X86_64_JUMP_SLOT`; the AArch64 forms; a word
    /// relocated by `R_X86_64_64` is a variable that may be written, not a
    /// GOT entry): (slot, symbol, the symbol is data).
    pub fn got_slots(&self) -> Vec<(u64, String, bool)> {
        use goblin::elf::header::{EM_AARCH64, EM_X86_64};
        let Ok(Object::Elf(elf)) = Object::parse(&self.data) else { return Vec::new() };
        let kinds: &[u32] = match elf.header.e_machine { EM_X86_64 => &[6, 7], EM_AARCH64 => &[1025, 1026], _ => return Vec::new() };
        let mut out = Vec::new();
        for r in elf.dynrelas.iter().chain(elf.pltrelocs.iter()) {
            if !kinds.contains(&r.r_type) || r.r_sym == 0 || r.r_addend.unwrap_or(0) != 0 { continue; }
            let Some(sym) = elf.dynsyms.get(r.r_sym) else { continue };
            let Some(name) = elf.dynstrtab.get_at(sym.st_name) else { continue };
            if name.is_empty() { continue; }
            out.push((r.r_offset, name.to_string(), sym.st_type() == goblin::elf::sym::STT_OBJECT));
        }
        out
    }

    /// Addresses in executable memory that the file stores as pointers:
    /// PE base relocations (DIR64 / HIGHLOW), ELF RELA `*_RELATIVE` addends.
    /// Vtables and callback tables are what makes them function candidates.
    pub fn code_pointers(&self) -> Vec<u64> {
        let exec = |va: u64| self.section_of(va).is_some_and(|s| s.executable);
        let mut out = Vec::new();
        match Object::parse(&self.data) {
            Ok(Object::PE(pe)) => {
                let Some(dir) = pe.header.optional_header.and_then(|oh| oh.data_directories.get_base_relocation_table().copied()) else {
                    return out;
                };
                let (mut at, end) = (dir.virtual_address as usize, dir.virtual_address as usize + dir.size as usize);
                while at + 8 <= end {
                    // (a block header cut by the end of the image ends the table)
                    let (Some(page), Some(size)) = (self.le_bytes::<4>(at), self.le_bytes::<4>(at + 4)) else { break };
                    let (page, size) = (page as usize, size as usize);
                    if size < 8 || at + size > end { break; }
                    for k in 0..(size - 8) / 2 {
                        let Some(e) = self.le_bytes::<2>(at + 8 + 2 * k) else { break };
                        let e = e as u16;
                        let slot = page + (e & 0xfff) as usize;
                        let value = match e >> 12 {
                            10 => self.le_bytes::<8>(slot),
                            // 32-bit code relocates its own immediates and inline
                            // jump tables (case labels): only data holds pointers
                            3 if exec(self.image_base + slot as u64) => None,
                            3 => self.le_bytes::<4>(slot),
                            _ => None,
                        };
                        if let Some(v) = value.filter(|v| exec(*v)) { out.push(v); }
                    }
                    at += size;
                }
            }
            Ok(Object::Elf(elf)) => {
                let relative = match elf.header.e_machine {
                    goblin::elf::header::EM_X86_64 => 8,
                    goblin::elf::header::EM_AARCH64 => 1027,
                    goblin::elf::header::EM_RISCV => 3,
                    goblin::elf::header::EM_PPC64 => 22,
                    _ => 0,
                };
                out.extend(elf.dynrelas.iter().filter(|r| r.r_type == relative).filter_map(|r| r.r_addend).map(|a| a as u64).filter(|v| exec(*v)));
            }
            _ => {}
        }
        out.sort_unstable();
        out.dedup();
        out
    }

    /// x64 `.pdata` fragments (`UNW_FLAG_CHAININFO`) by the function they
    /// continue: MSVC splits shrink-wrapped functions into several entries,
    /// only the root of each chain is a function start.
    pub fn function_tails(&self) -> std::collections::BTreeMap<u64, Vec<(u64, u64)>> {
        let mut out: std::collections::BTreeMap<u64, Vec<(u64, u64)>> = Default::default();
        let Ok(Object::PE(pe)) = Object::parse(&self.data) else { return out };
        if self.arch() != "x64" { return out; }
        let Some(ex) = pe.exception_data else { return out };
        for f in (0..ex.len()).map_while(|i| ex.get_function(i).ok()) {
            let mut root = None;
            let mut unwind = f.unwind_info_address;
            for _ in 0..32 {
                match self.chained_parent(unwind) {
                    Some((begin, parent_unwind)) => { root = Some(begin); unwind = parent_unwind; }
                    None => break,
                }
            }
            let (Some(root), Some(start), Some(end)) = (
                root.and_then(|r| self.image_base.checked_add(r as u64)),
                self.image_base.checked_add(f.begin_address as u64),
                self.image_base.checked_add(f.end_address as u64),
            ) else { continue };
            if end > start && self.section_of(start).is_some_and(|s| s.executable && end <= s.va_end) {
                out.entry(root).or_default().push((start, end));
            }
        }
        out
    }

    /// Addresses of the 8-byte words the loader fills with an address: PE
    /// base relocations, ELF 64-bit dynamic relocations, Mach-O binds. A
    /// word read from one of these that holds an address of the image is a
    /// pointer (vtable slot, GOT entry, callback table), not a number that
    /// happens to look like one.
    pub fn relocated_slots(&self) -> std::collections::BTreeSet<u64> {
        use goblin::elf::header::{EM_AARCH64, EM_RISCV, EM_X86_64};
        let mut out = std::collections::BTreeSet::new();
        match Object::parse(&self.data) {
            Ok(Object::PE(pe)) => {
                if let Some(dir) = pe.header.optional_header.and_then(|oh| oh.data_directories.get_base_relocation_table().copied()) {
                    let (mut at, end) = (dir.virtual_address as usize, dir.virtual_address.saturating_add(dir.size) as usize);
                    while at + 8 <= end {
                        // (a block header cut by the end of the image ends the table)
                        let (Some(page), Some(size)) = (self.le_bytes::<4>(at), self.le_bytes::<4>(at + 4)) else { break };
                        let (page, size) = (page as usize, size as usize);
                        if size < 8 || at + size > end { break; }
                        for k in 0..(size - 8) / 2 {
                            let Some(e) = self.le_bytes::<2>(at + 8 + 2 * k) else { break };
                            let e = e as u16;
                            // IMAGE_REL_BASED_DIR64; the other types do not write 8 bytes
                            if e >> 12 == 10 { out.insert(self.image_base.saturating_add((page + (e & 0xfff) as usize) as u64)); }
                        }
                        at += size;
                    }
                }
            }
            Ok(Object::Elf(elf)) => {
                // R_<ARCH>_64 (x86-64: R_X86_64_64), _GLOB_DAT, _JUMP_SLOT, _RELATIVE
                let wide: &[u32] = match elf.header.e_machine {
                    EM_X86_64 => &[1, 6, 7, 8],
                    EM_AARCH64 => &[257, 1025, 1026, 1027],
                    EM_RISCV => &[2, 3],
                    _ => &[],
                };
                for r in elf.dynrelas.iter().chain(elf.pltrelocs.iter()) {
                    if wide.contains(&r.r_type) { out.insert(r.r_offset); }
                }
            }
            Ok(Object::Mach(goblin::mach::Mach::Binary(mo))) => {
                if let Some(list) = macho_imports(&mo, &self.data) {
                    out.extend(list.iter().map(|i| i.address));
                }
            }
            _ => {}
        }
        out
    }

    /// Record a `.pdata` function in `out`: in executable memory only.
    fn add_range(&self, out: &mut std::collections::BTreeMap<u64, u64>, begin: u32, end: u32) {
        if let (Some(start), Some(end)) = (self.image_base.checked_add(begin as u64), self.image_base.checked_add(end as u64)) {
            if end > start && self.section_of(start).is_some_and(|s| s.executable && end <= s.va_end) { out.insert(start, end); }
        }
    }

    /// Each entry of an ARM64 PE's exception directory, which goblin does not
    /// decode (`PE::exception_data` is x86-64 only): its begin address, and
    /// its end when the code length could be read. The entries are 8 bytes
    /// there, `BeginAddress` and `UnwindData`, and hold no end (`winnt.h`,
    /// `IMAGE_ARM64_RUNTIME_FUNCTION_ENTRY`): the low two bits of
    /// `UnwindData` are `ARM64_FNPDATA_FLAGS`. Zero: the word is an RVA to
    /// the unwind record, whose first dword counts the code in 18-bit words.
    /// One or two (packed unwind data, a function or a fragment): the code
    /// length is the 11 bits above the flags.
    fn pdata_ranges(&self) -> Vec<(u32, Option<u32>)> {
        let Ok(Object::PE(pe)) = Object::parse(&self.data) else { return Vec::new() };
        let Some(dir) = pe.header.optional_header.and_then(|oh| oh.data_directories.get_exception_table().copied()) else { return Vec::new() };
        let dword = |rva: u32| self.rva_slice(rva as usize, 4).and_then(|b| b.try_into().ok()).map(u32::from_le_bytes);
        let (mut at, end) = (dir.virtual_address as usize, dir.virtual_address.saturating_add(dir.size) as usize);
        let mut out = Vec::new();
        while at + 8 <= end {
            let (Some(begin), Some(unwind)) = (dword(at as u32), dword(at as u32 + 4)) else { break };
            at += 8;
            // (the code length in words; `None` when it cannot be read)
            let words = if unwind & 3 == 0 {
                (unwind != 0).then_some(unwind).and_then(dword).map(|x| x & 0x3_ffff)
            } else {
                Some(unwind >> 2 & 0x7ff)
            };
            let end = words.filter(|&n| n > 0).map(|n| begin.saturating_add(n.saturating_mul(4)));
            out.push((begin, end));
        }
        out
    }

    /// For an UNWIND_INFO at `rva` flagged `UNW_FLAG_CHAININFO`, the chained
    /// RUNTIME_FUNCTION's `(BeginAddress, UnwindInfoAddress)`.
    fn chained_parent(&self, rva: u32) -> Option<(u32, u32)> {
        let head = self.le_bytes::<4>(rva as usize)?;
        if (head >> 3) & 0x4 == 0 {
            return None;
        }
        let codes = ((head >> 16) as usize + 1) & !1; // the code array is padded to an even count
        let at = (rva as usize).checked_add(4 + codes * 2)?;
        Some((self.le_bytes::<4>(at)? as u32, self.le_bytes::<4>(at + 8)? as u32))
    }
}

/// C++ landing pads from the LSDA (`.gcc_except_table`) of every FDE:
/// `(function start, landing pad)`. ELF only; malformed data is skipped.
pub fn landing_pads(img: &Image) -> Vec<(u64, u64)> {
    use gimli::{BaseAddresses, CieOrFde, EhFrame, Pointer, RunTimeEndian, UnwindSection};
    let Ok(goblin::Object::Elf(elf)) = goblin::Object::parse(&img.data) else { return Vec::new() };
    let section = |name: &str| elf.section_headers.iter().find(|s| elf.shdr_strtab.get_at(s.sh_name) == Some(name));
    let Some(sh) = section(".eh_frame") else { return Vec::new() };
    let Some(bytes) = (sh.sh_offset as usize).checked_add(sh.sh_size as usize).and_then(|end| img.data.get(sh.sh_offset as usize..end)) else { return Vec::new() };
    let endian = if elf.little_endian { RunTimeEndian::Little } else { RunTimeEndian::Big };
    let mut eh = EhFrame::new(bytes, endian);
    eh.set_address_size(if elf.is_64 { 8 } else { 4 });
    let mut bases = BaseAddresses::default().set_eh_frame(sh.sh_addr);
    if let Some(text) = section(".text") { bases = bases.set_text(text.sh_addr); }
    // DW_EH_PE value at `at`
    let read = |at: &mut u64, enc: u8| -> Option<u64> {
        if enc == 0xff { return None; }
        let pos = *at;
        let uleb = |at: &mut u64, signed: bool| -> Option<u64> {
            let (mut v, mut shift) = (0u64, 0u32);
            loop {
                let b = *img.va_bytes(*at, 1)?.first()?;
                *at += 1;
                if shift < 64 { v |= ((b & 0x7f) as u64) << shift; }
                shift += 7;
                if b & 0x80 == 0 { if signed && shift < 64 && b & 0x40 != 0 { v |= !0 << shift; } return Some(v); }
                if shift > 70 { return None; }
            }
        };
        let fixed = |at: &mut u64, n: usize| -> Option<u64> {
            let b = img.va_bytes(*at, n)?;
            *at += n as u64;
            let mut buf = [0u8; 8];
            buf[..n].copy_from_slice(b);
            Some(u64::from_le_bytes(buf))
        };
        let v = match enc & 0x0f {
            0x00 => fixed(at, 8)?, 0x01 => uleb(at, false)?, 0x02 => fixed(at, 2)?, 0x03 => fixed(at, 4)?, 0x04 => fixed(at, 8)?,
            0x09 => uleb(at, true)?, 0x0a => fixed(at, 2)? as i16 as i64 as u64, 0x0b => fixed(at, 4)? as i32 as i64 as u64, 0x0c => fixed(at, 8)?,
            _ => return None,
        };
        Some(if enc & 0x70 == 0x10 { pos.wrapping_add(v) } else { v })
    };
    let mut out = Vec::new();
    let mut entries = eh.entries(&bases);
    for _ in 0..4_000_000 {
        match entries.next() {
            Ok(Some(CieOrFde::Fde(partial))) => {
                let Ok(fde) = partial.parse(|eh, bases, off| eh.cie_from_offset(bases, off)) else { continue };
                let Some(Pointer::Direct(lsda)) = fde.lsda() else { continue };
                let start = fde.initial_address();
                let mut at = lsda;
                let Some(lp_enc) = img.va_bytes(at, 1).map(|b| b[0]) else { continue };
                at += 1;
                let lp_start = if lp_enc == 0xff { start } else { match read(&mut at, lp_enc) { Some(v) => v, None => continue } };
                let Some(tt_enc) = img.va_bytes(at, 1).map(|b| b[0]) else { continue };
                at += 1;
                if tt_enc != 0xff && read(&mut at, 0x01).is_none() { continue; }
                let Some(cs_enc) = img.va_bytes(at, 1).map(|b| b[0]) else { continue };
                at += 1;
                let Some(len) = read(&mut at, 0x01) else { continue };
                let end = at.saturating_add(len);
                let mut guard = 0;
                while at < end && guard < 100_000 {
                    guard += 1;
                    let (Some(_s), Some(_l), Some(pad)) = (read(&mut at, cs_enc), read(&mut at, cs_enc), read(&mut at, cs_enc)) else { break };
                    if read(&mut at, 0x01).is_none() { break; }
                    if pad != 0 { out.push((start, lp_start.wrapping_add(pad))); }
                }
            }
            Ok(Some(CieOrFde::Cie(_))) => {}
            _ => break,
        }
    }
    out.sort_unstable();
    out.dedup();
    out
}

/// `(start, end)` of every FDE in `.eh_frame`. Malformed data ends the walk.
fn eh_frame_fdes(elf: &goblin::elf::Elf, data: &[u8]) -> Vec<(u64, u64)> {
    use gimli::{BaseAddresses, CieOrFde, EhFrame, RunTimeEndian, UnwindSection};
    let section = |name: &str| elf.section_headers.iter().find(|s| elf.shdr_strtab.get_at(s.sh_name) == Some(name));
    let Some(sh) = section(".eh_frame") else { return Vec::new() };
    let Some(bytes) = (sh.sh_offset as usize)
        .checked_add(sh.sh_size as usize)
        .and_then(|end| data.get(sh.sh_offset as usize..end))
    else {
        return Vec::new();
    };
    let endian = if elf.little_endian { RunTimeEndian::Little } else { RunTimeEndian::Big };
    let mut eh = EhFrame::new(bytes, endian);
    eh.set_address_size(if elf.is_64 { 8 } else { 4 });
    let mut bases = BaseAddresses::default().set_eh_frame(sh.sh_addr);
    if let Some(text) = section(".text") {
        bases = bases.set_text(text.sh_addr);
    }
    let mut out = Vec::new();
    let mut entries = eh.entries(&bases);
    for _ in 0..4_000_000 {
        match entries.next() {
            Ok(Some(CieOrFde::Fde(partial))) => {
                let Ok(fde) = partial.parse(|eh, bases, off| eh.cie_from_offset(bases, off)) else { continue };
                let start = fde.initial_address();
                if let Some(end) = start.checked_add(fde.len()).filter(|e| *e > start) {
                    out.push((start, end));
                }
            }
            Ok(Some(CieOrFde::Cie(_))) => {}
            _ => break,
        }
    }
    out
}

/// Sorted function starts from `LC_FUNCTION_STARTS` (ULEB128 deltas from the
/// `__TEXT` segment's address).
fn function_starts(mo: &goblin::mach::MachO, data: &[u8]) -> Vec<u64> {
    use goblin::mach::load_command::CommandVariant;
    let Some(text) = mo.segments.iter().find(|s| s.name().ok() == Some("__TEXT")) else { return Vec::new() };
    let Some(blob) = mo.load_commands.iter().find_map(|lc| match &lc.command {
        CommandVariant::FunctionStarts(c) => (c.dataoff as usize)
            .checked_add(c.datasize as usize)
            .and_then(|end| data.get(c.dataoff as usize..end)),
        _ => None,
    }) else {
        return Vec::new();
    };
    let (mut out, mut addr, mut i) = (Vec::new(), text.vmaddr, 0);
    while i < blob.len() {
        let (mut delta, mut shift) = (0u64, 0u32);
        while i < blob.len() && shift < 64 {
            let b = blob[i];
            i += 1;
            delta |= u64::from(b & 0x7f) << shift;
            shift += 7;
            if b & 0x80 == 0 {
                break;
            }
        }
        if delta == 0 {
            break;
        }
        let Some(next) = addr.checked_add(delta) else { break };
        addr = next;
        out.push(addr);
    }
    out
}
