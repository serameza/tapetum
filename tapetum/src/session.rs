//! One engine behind every front-end (CLI, MCP server, window, scripts):
//! a loaded image with its analysis, its names and its annotations, asked
//! through typed queries and changed through typed edits. The front-ends
//! print or serialise what is returned here; none decides what a function
//! is called or how it is found.
//!
//! Structures carry addresses as `u64`; `hex` is how they are written.

use crate::analysis::Analysis;
use crate::image::Image;
use crate::symbols::Symbols;
use crate::types::TypeStore;
use std::collections::BTreeMap;

/// How to open a file.
#[derive(Debug, Clone)]
pub struct OpenOptions {
    /// Decode a header-less blob as this ISA (`x64`, `arm64`, `6502`, …);
    /// `None`: read it from the headers.
    pub arch: Option<String>,
    /// Load a header-less blob at this address.
    pub base: Option<u64>,
    /// Name functions from the bundled library signatures (FLIRT).
    pub flirt: bool,
}

impl Default for OpenOptions {
    fn default() -> Self {
        OpenOptions { arch: None, base: None, flirt: true }
    }
}

/// What the analysis can do for the open image.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
pub struct Abilities {
    /// Function graphs and cross-references.
    pub functions: bool,
    /// Function starts and ends were found, without graphs (ARM32, RISC-V,
    /// MIPS, PowerPC).
    pub discovery: bool,
    /// C for a function.
    pub decompile: bool,
    /// The decompiled C run against the machine code.
    pub verify: bool,
    /// Switch tables.
    pub jump_tables: bool,
    /// Scalar x86-64 emulation.
    pub emulate: bool,
}

impl Abilities {
    fn of(img: &Image, analysed: bool, discovered: bool) -> Abilities {
        let x86 = matches!(img.arch(), "x86" | "x64" | "16");
        Abilities {
            functions: analysed,
            discovery: discovered,
            decompile: x86,
            verify: x86,
            jump_tables: x86 || img.arch() == "arm64",
            emulate: img.arch() == "x64",
        }
    }

    /// In a line: what can be done, and (when something cannot) what cannot.
    pub fn describe(&self, arch: &str) -> String {
        let mut yes = Vec::new();
        let mut no = Vec::new();
        for (has, what) in [(self.functions, "function graphs and references"), (self.decompile, "decompile"), (self.verify, "verify_decompilation"), (self.jump_tables, "list_switches"), (self.emulate, "emulate")] {
            if has { yes.push(what); } else { no.push(what); }
        }
        if no.is_empty() { format!("can: {}", yes.join(", ")) } else { format!("can: {}\ncannot ({}): {}", yes.join(", "), arch, no.join(", ")) }
    }
}

pub struct Session {
    pub img: std::sync::Arc<Image>,
    pub sym: Symbols,
    pub types: TypeStore,
    /// `None` for an ISA that has disassembly only, or discovery without graphs.
    pub an: Option<std::sync::Arc<Analysis>>,
    /// Function starts and ends for an ISA with discovery but no graphs.
    pub ranges: Vec<(u64, u64)>,
    /// Names by address, every source merged: sidecar renames, the file's
    /// symbols, a PDB beside it, FLIRT, thunks. Shared with the decompiler.
    pub names: std::sync::Arc<BTreeMap<u64, String>>,
    /// Slots the loader binds to a symbol (import address table, GOT): what
    /// a call through one calls.
    pub imports: BTreeMap<u64, String>,
    /// Functions FLIRT named.
    pub flirt_matches: usize,
    pub abilities: Abilities,
    /// Built the first time a front-end asks: code references by instruction,
    /// data references by instruction, the strings by address.
    refs_from: std::sync::OnceLock<BTreeMap<u64, (u64, crate::analysis::RefKind)>>,
    data_from: std::sync::OnceLock<BTreeMap<u64, Vec<u64>>>,
    strings: std::sync::OnceLock<Vec<StringItem>>,
}

/// How an address is written and sent: `0x1400017b0`.
pub fn hex(va: u64) -> String {
    format!("{va:#x}")
}

/// A string on one line: its control characters escaped.
pub fn one_line(text: &str) -> String {
    text.chars().map(|c| if c.is_control() { c.escape_default().collect() } else { c.to_string() }).collect()
}

/// The bytes of an instruction, or of a row of a dump, as hex.
pub fn hex_bytes(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Public symbols of a PDB beside the image (`bin.pdb`): RVA → name.
fn pdb_symbols(img: &Image) -> BTreeMap<u64, String> {
    let mut map = BTreeMap::new();
    let base = std::path::Path::new(&img.path);
    if let Some(stem) = base.file_stem().map(|s| s.to_string_lossy().to_string()) {
        let beside = base.with_file_name(&stem).to_string_lossy().to_string();
        for cand in [format!("{beside}.pdb"), format!("{beside}.PDB")] {
            for (rva, name) in crate::symbols_ext::load_pdb_symbols(&cand) {
                map.entry(rva).or_insert_with(|| name.clone());
            }
            if !map.is_empty() { break; }
        }
    }
    map
}

impl Session {
    /// Load and analyse a file.
    pub fn open(path: &str, opt: &OpenOptions) -> Result<Session, String> {
        // (told what it is, a header-less blob is taken for that)
        let mut img = match Image::load(path) {
            Ok(img) => img,
            Err(_) if opt.arch.is_some() || opt.base.is_some() => Image::load_raw(path, opt.base.unwrap_or(0))?,
            Err(e) => return Err(e),
        };
        if let Some(arch) = &opt.arch { img.set_arch(arch)?; }
        Ok(Self::new(img, opt))
    }

    /// The session over an image already loaded (by a front-end that loaded
    /// it itself): its names, its annotations, its analysis.
    pub fn new(img: Image, opt: &OpenOptions) -> Session {
        let path = img.path.clone();
        let (sym, types) = (Symbols::load(&path), TypeStore::load(&path));
        let (mut an, found, ranges) = Self::analyse(&img, opt);
        let mut names = Self::names(&img, &sym, an.as_ref(), &found, &ranges);
        // (the name of a signature given is the function's name)
        for (va, name) in types.named().filter(|(_, n)| is_identifier(n)) {
            names.insert(va, name.to_string());
        }
        // (a name the file does not carry can tell that a function never returns: an import thunk to `exit`, a rename)
        let extra: BTreeMap<u64, String> = names.iter()
            .filter(|(va, n)| crate::analysis::is_noreturn_name(n) && img.name_at(**va) != Some(n.as_str()))
            .map(|(va, n)| (*va, n.clone())).collect();
        if img.arch() == "arm64" && !extra.is_empty() {
            an = Some(crate::aarch64::analyze_with(&img, &extra));
            names = Self::names(&img, &sym, an.as_ref(), &found, &ranges);
        }
        let imports: BTreeMap<u64, String> = img.import_slots().into_iter()
            .chain(img.got_slots().into_iter().map(|(slot, name, _)| (slot, name))).collect();
        let abilities = Abilities::of(&img, an.is_some(), an.is_some() || !ranges.is_empty());
        Session {
            img: std::sync::Arc::new(img), sym, types, an: an.map(std::sync::Arc::new), ranges, names: std::sync::Arc::new(names), imports, flirt_matches: found.len(), abilities,
            refs_from: std::sync::OnceLock::new(), data_from: std::sync::OnceLock::new(), strings: std::sync::OnceLock::new(),
        }
    }

    /// The analysis, and what FLIRT found: x86 and AArch64 have graphs; the
    /// other ISAs with discovery give starts and ends.
    fn analyse(img: &Image, opt: &OpenOptions) -> (Option<Analysis>, BTreeMap<u64, String>, Vec<(u64, u64)>) {
        let (none, no_flirt) = (BTreeMap::new(), Vec::new());
        match img.arch() {
            "x86" | "x64" | "16" => {
                let first = Analysis::run(img);
                let sigs = if opt.flirt && img.arch() != "16" { crate::flirt::bundled(img.arch()) } else { Vec::new() };
                let found: BTreeMap<u64, String> = crate::flirt::scan_with(img, &first, &sigs).into_iter().map(|m| (m.va, m.name)).collect();
                // (a library function FLIRT names as no-return cuts the graphs of its callers: analyse again knowing it)
                let an = if found.values().any(|n| crate::analysis::is_noreturn_name(n)) { Analysis::run_named(img, &found) } else { first };
                (Some(an), found, no_flirt)
            }
            "arm64" => (Some(crate::aarch64::analyze(img)), none, no_flirt),
            "arm" => (None, none, crate::disasm_arm::analyze_arm32(img).functions),
            "riscv" | "riscv64" => (None, none, crate::disasm_riscv::analyze_riscv(img)),
            "mips" => (None, none, crate::disasm_mips::analyze_mips(img)),
            "ppc" => (None, none, crate::disasm_ppc::analyze_ppc(img)),
            _ => (None, none, no_flirt),
        }
    }

    /// Function names by address, weakest source first: the file's symbols,
    /// a PDB beside it, FLIRT; then a thunk takes its target's name. Last,
    /// every name the sidecar and the file give, at any address.
    fn names(img: &Image, sym: &Symbols, an: Option<&Analysis>, found: &BTreeMap<u64, String>, ranges: &[(u64, u64)]) -> BTreeMap<u64, String> {
        // what the file calls `va`
        let file_name = |va: u64| {
            sym.name_of(va, img.image_base).map(str::to_string)
                .or_else(|| img.name_at(va).filter(|n| !n.is_empty()).map(str::to_string)).unwrap_or_default()
        };
        let pdb = pdb_symbols(img);
        let imports: BTreeMap<u64, String> = img.import_slots().into_iter().collect();
        let mut names = BTreeMap::new();
        let mut give = |va: u64, thunk: Option<u64>| {
            let mut name = file_name(va);
            if name.is_empty() { name = pdb.get(&(va - img.image_base)).cloned().unwrap_or_default(); }
            if name.is_empty() { name = found.get(&va).cloned().unwrap_or_default(); }
            // a thunk takes its target's name
            if (name.is_empty() || name == crate::flirt::UNKNOWN_LIBNAME) && thunk.is_some() {
                let target = thunk.unwrap();
                // (an import thunk is the import itself; a jump to a function is j_<name>)
                name = imports.get(&target).cloned().or_else(|| {
                    (!file_name(target).is_empty()).then(|| file_name(target))
                        .or_else(|| found.get(&target).filter(|n| *n != crate::flirt::UNKNOWN_LIBNAME).cloned())
                        .map(|t| format!("j_{t}"))
                }).unwrap_or_default();
            }
            // (a signature that matched and names nothing: library code, told
            // apart by its address)
            if name == crate::flirt::UNKNOWN_LIBNAME { name = format!("unknown_libname_{va:x}"); }
            if !name.is_empty() { names.insert(va, name); }
        };
        match an {
            Some(a) => a.functions.iter().for_each(|f| give(f.va, f.thunk)),
            None => ranges.iter().for_each(|&(va, _)| give(va, None)),
        }
        for (va, n) in sym.names(img.image_base) { names.entry(va).or_insert_with(|| n.to_string()); }
        // (several symbols may share an address, `__TMC_END__` and `stderr`: keep the one not reserved to the implementation)
        for (va, n) in img.symbols.iter().chain(img.exports.iter()) {
            let e = names.entry(*va).or_insert_with(|| n.clone());
            if e.starts_with("__") && !n.starts_with("__") { *e = n.clone(); }
        }
        names
    }

    /// The name of the function at `va`, or `sub_<address>`.
    pub fn name(&self, va: u64) -> String {
        self.names.get(&va).cloned().unwrap_or_else(|| format!("sub_{va:x}"))
    }

    /// The name of the function an instruction of `va` is in.
    pub fn function_name(&self, va: u64) -> String {
        self.an.as_ref().and_then(|a| a.function_containing(va)).map_or_else(|| self.name(va), |f| self.name(f.va))
    }

    /// `0x…`, a name, `sub_<address>` (how a function nothing names is
    /// listed), bare hex (`140001000`), or decimal — in that order.
    pub fn resolve(&self, text: &str) -> Result<u64, String> {
        let t = text.trim();
        if let Some(h) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
            return u64::from_str_radix(h, 16).map_err(|_| format!("bad address `{t}`"));
        }
        // (a name can be made of hex digits: `add`, `deadbeef`)
        if let Some((va, _)) = self.names.iter().find(|(_, n)| n.as_str() == t || crate::dec::display_name(n) == t) {
            return Ok(*va);
        }
        if let Some(hex) = t.strip_prefix("sub_") {
            if let Ok(va) = u64::from_str_radix(hex, 16) { return Ok(va); }
        }
        u64::from_str_radix(t, 16).or_else(|_| t.parse()).map_err(|_| format!("unknown function or address `{t}`"))
    }

    /// The analysis, for an ISA that has one.
    pub fn analysis(&self) -> Result<&Analysis, String> {
        self.an.as_deref().ok_or_else(|| format!("{} has disassembly only: no function graphs or references", self.img.arch()))
    }

    /// Name the function (or label) at `va`; kept in `<image>.rsym` beside the file.
    pub fn rename(&mut self, va: u64, name: &str) -> Result<(), String> {
        self.sym.rename(va, self.img.image_base, name)?;
        std::sync::Arc::make_mut(&mut self.names).insert(va, name.to_string());
        Ok(())
    }

    /// A comment at `va`; kept in `<image>.rsym`.
    pub fn comment(&mut self, va: u64, text: &str) -> Result<(), String> {
        self.sym.comment(va, text)
    }

    /// The session's decompiler (x86, x86-64, x86-16), built once and kept
    /// by the front-end: it shares the image and the analysis (nothing is
    /// copied), uses the signatures the analyst gave, and remembers what it
    /// inferred of the functions. Build it again after a rename.
    pub fn program(&self) -> Result<crate::dec::Program, String> {
        match &self.an {
            Some(an) if self.abilities.decompile => Ok(crate::dec::Program::shared(self.img.clone(), an.clone(), self.names.clone())
                .with_signatures(self.types.decls())),
            _ => Err(format!("the decompiler handles x86, x86-64 and x86-16 (this image is {})", self.img.arch())),
        }
    }
}

/// A C identifier: a letter or `_`, then letters, digits and `_`.
pub fn is_identifier(s: &str) -> bool {
    let mut chars = s.chars();
    chars.next().is_some_and(|c| c.is_ascii_alphabetic() || c == '_') && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// What the rows of a list must contain (a name, or an address as `0x…`),
/// where they start, and how many at most.
#[derive(Debug, Clone, Default)]
pub struct List {
    pub filter: String,
    pub offset: usize,
    pub limit: Option<usize>,
}

impl List {
    /// Whether the row named `name` at `va` is wanted.
    pub fn takes(&self, va: u64, name: &str) -> bool {
        let f = self.filter.to_ascii_lowercase();
        f.is_empty() || name.to_ascii_lowercase().contains(&f) || hex(va).contains(&f)
    }

    /// The rows `offset` skips to, then up to `limit` of; and how many matched.
    pub fn cut<T>(&self, rows: impl Iterator<Item = T>) -> Page<T> {
        let mut all = rows.skip(self.offset);
        let rows: Vec<T> = match self.limit { Some(n) => all.by_ref().take(n).collect(), None => all.by_ref().collect() };
        Page { total: self.offset + rows.len() + all.count(), offset: self.offset, rows }
    }
}

/// Rows asked for, and how many match in all.
#[derive(Debug, Clone, serde::Serialize)]
pub struct Page<T> {
    pub total: usize,
    pub offset: usize,
    pub rows: Vec<T>,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct Function {
    pub address: u64,
    pub end: u64,
    /// Bytes of code in the function (holes excluded).
    pub size: u64,
    pub name: String,
    pub blocks: usize,
    pub callers: usize,
    /// A function made of one jump: where it jumps to (an import's slot, or the function).
    pub thunk: Option<u64>,
    pub incomplete: bool,
    pub noreturn: bool,
    pub entry: bool,
    /// The file records it (unwind data, a function symbol).
    pub recorded: bool,
    pub comment: Option<String>,
    pub signature: Option<String>,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct StringItem {
    pub address: u64,
    pub length: usize,
    pub utf16: bool,
    pub text: String,
}

/// A reference between two addresses: `kind` is `call`, `jump` or `data`.
#[derive(Debug, Clone, serde::Serialize)]
pub struct Xref {
    pub from: u64,
    /// The function `from` is in.
    pub function: Option<u64>,
    pub kind: &'static str,
    pub to: u64,
}

/// What a function refers to: the instruction, the target, what the target is called.
#[derive(Debug, Clone, serde::Serialize)]
pub struct Ref {
    pub site: u64,
    pub target: u64,
    pub name: String,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct Block {
    pub start: u64,
    pub end: u64,
    pub instructions: usize,
    pub successors: Vec<u64>,
    pub indirect: bool,
}

/// One function at a glance: what calls it, what it calls and reads.
#[derive(Debug, Clone, serde::Serialize)]
pub struct Detail {
    pub function: Function,
    pub callees: Vec<Ref>,
    pub data: Vec<Ref>,
    pub strings: Vec<StringItem>,
    pub xrefs_to: Vec<Xref>,
    pub blocks: Vec<Block>,
}

/// One instruction of a listing.
#[derive(Debug, Clone, serde::Serialize)]
pub struct Instruction {
    pub address: u64,
    pub bytes: Vec<u8>,
    pub text: String,
    /// Where it branches, or the address it addresses through the instruction
    /// pointer (`rip`, the program counter).
    pub target: Option<u64>,
    /// The name of the target; the string or the data an address points to.
    pub comment: Option<String>,
}

/// An instruction's text, or a string, with its quotes and escapes, at most
/// `max` characters of it (`…` marks a cut).
fn quoted(text: &str, max: usize) -> String {
    let shown: String = text.chars().take(max).collect();
    if shown.len() < text.len() { format!("{:?}", format!("{shown}…")) } else { format!("{shown:?}") }
}

impl Session {
    /// The function an address is in (a hole in a function is in none).
    pub fn function_containing(&self, va: u64) -> Option<&crate::analysis::Func> {
        self.an.as_ref()?.function_containing(va)
    }
    /// Code references by the instruction that makes them.
    fn refs_from(&self) -> &BTreeMap<u64, (u64, crate::analysis::RefKind)> {
        self.refs_from.get_or_init(|| {
            self.an.iter().flat_map(|a| a.code_refs.iter())
                .flat_map(|(&to, refs)| refs.iter().map(move |&(from, kind)| (from, (to, kind)))).collect()
        })
    }

    /// Data references by the instruction that makes them.
    fn data_from(&self) -> &BTreeMap<u64, Vec<u64>> {
        self.data_from.get_or_init(|| {
            let mut by_site: BTreeMap<u64, Vec<u64>> = BTreeMap::new();
            for a in self.an.iter() {
                for (&to, sites) in &a.data_refs {
                    for &from in sites { by_site.entry(from).or_default().push(to); }
                }
            }
            by_site
        })
    }

    /// The strings the analysis keeps (every string for an ISA without one).
    pub fn strings(&self) -> &[StringItem] {
        self.strings.get_or_init(|| match &self.an {
            Some(a) => a.strings.iter().map(|s| StringItem { address: s.va, length: s.len, utf16: s.utf16, text: s.text.clone() }).collect(),
            None => crate::analysis::scan_strings(&self.img).iter().map(|s| StringItem { address: s.va, length: s.len, utf16: s.utf16, text: s.text.clone() }).collect(),
        })
    }

    /// The strings whose text or address contains the list's filter.
    pub fn strings_matching(&self, list: &List, min_len: usize) -> Page<StringItem> {
        list.cut(self.strings().iter().filter(|s| s.length >= min_len).filter(|s| list.takes(s.address, &s.text)).cloned())
    }

    /// The string at `va`.
    pub fn string_at(&self, va: u64) -> Option<&StringItem> {
        self.strings().binary_search_by_key(&va, |s| s.address).ok().map(|i| &self.strings()[i])
    }

    /// What `va` is: its name, the symbol an import slot binds, `sub_…` for
    /// a function nothing names, a string, else its address.
    pub fn describe(&self, va: u64) -> String {
        if let Some(n) = self.names.get(&va) { return n.clone(); }
        if let Some(n) = self.imports.get(&va) { return n.clone(); }
        if self.an.as_ref().and_then(|a| a.function_containing(va)).is_some_and(|f| f.va == va) { return format!("sub_{va:x}"); }
        if let Some(s) = self.string_at(va) { return quoted(&s.text, 60); }
        hex(va)
    }

    fn info_of(&self, f: &crate::analysis::Func) -> Function {
        Function {
            address: f.va,
            end: f.end,
            size: f.code_size(),
            name: self.name(f.va),
            blocks: f.blocks.len(),
            callers: self.an.as_ref().map_or(0, |a| a.callers(f.va).len()),
            thunk: f.thunk,
            incomplete: f.incomplete,
            noreturn: f.noreturn,
            entry: f.from_entry,
            recorded: f.from_metadata,
            comment: self.sym.comment_of(f.va).map(str::to_string),
            signature: self.types.fn_sig(f.va),
        }
    }

    /// Every function (for an ISA with discovery only: every range found), paged.
    pub fn functions(&self, list: &List) -> Page<Function> {
        if let Some(a) = &self.an {
            return list.cut(a.functions.iter().filter(|f| list.takes(f.va, &self.name(f.va))).map(|f| self.info_of(f)));
        }
        list.cut(self.ranges.iter().filter(|(va, _)| list.takes(*va, &self.name(*va))).map(|&(va, end)| Function {
            address: va, end, size: end.saturating_sub(va), name: self.name(va), blocks: 0, callers: 0, thunk: None,
            incomplete: false, noreturn: false, entry: va == self.img.entry, recorded: false,
            comment: self.sym.comment_of(va).map(str::to_string), signature: self.types.fn_sig(va),
        }))
    }

    /// The function that starts at `va`.
    pub fn function_at(&self, va: u64) -> Option<Function> {
        self.an.as_ref()?.function_containing(va).filter(|f| f.va == va).map(|f| self.info_of(f))
    }

    /// One function at a glance: what calls it, what it calls and reads.
    pub fn detail(&self, va: u64) -> Result<Detail, String> {
        let f = self.function_containing(va).ok_or_else(|| format!("no function contains {:#x}", va))?;
        let (mut callees, mut data) = (Vec::new(), Vec::new());
        for b in &f.blocks {
            for &ip in &b.instructions {
                // (a jump inside the function is its own structure; one out is a tail call)
                if let Some(&(to, kind)) = self.refs_from().get(&ip) {
                    if kind == crate::analysis::RefKind::Call || !f.contains(to) {
                        callees.push(Ref { site: ip, target: to, name: self.describe(to) });
                    }
                }
                if let Some(tos) = self.data_from().get(&ip) {
                    data.extend(tos.iter().map(|&to| Ref { site: ip, target: to, name: self.describe(to) }));
                }
            }
        }
        callees.sort_by_key(|r| r.site);
        data.sort_by_key(|r| r.site);
        let mut strings: Vec<StringItem> = data.iter().filter_map(|r| self.string_at(r.target)).cloned().collect();
        strings.sort_by_key(|s| s.address);
        strings.dedup_by_key(|s| s.address);
        Ok(Detail {
            callees, data, strings,
            xrefs_to: self.xrefs_to(f.va)?,
            blocks: f.blocks.iter().map(|b| Block { start: b.start, end: b.end, instructions: b.instructions.len(), successors: b.successors.clone(), indirect: b.indirect }).collect(),
            function: self.info_of(f),
        })
    }

    /// Every reference to `va`: calls and jumps with the function each comes
    /// from, then the data references.
    pub fn xrefs_to(&self, va: u64) -> Result<Vec<Xref>, String> {
        let an = self.analysis()?;
        let mut out = Vec::new();
        if let Some(refs) = an.code_refs.get(&va) {
            out.extend(refs.iter().map(|&(from, kind)| Xref {
                from, function: self.function_containing(from).map(|f| f.va),
                kind: match kind { crate::analysis::RefKind::Call => "call", crate::analysis::RefKind::Jump => "jump" }, to: va,
            }));
        }
        if let Some(sites) = an.data_refs.get(&va) {
            out.extend(sites.iter().map(|&from| Xref { from, function: self.function_containing(from).map(|f| f.va), kind: "data", to: va }));
        }
        Ok(out)
    }

    /// (caller, call site, callee) for every call from one function to another.
    pub fn calls(&self) -> Result<Vec<(u64, u64, u64)>, String> {
        let an = self.analysis()?;
        let mut out = Vec::new();
        for (&callee, refs) in &an.code_refs {
            if self.function_at(callee).is_none() { continue; }
            for &(site, kind) in refs {
                if kind == crate::analysis::RefKind::Call {
                    if let Some(caller) = self.function_containing(site) { out.push((caller.va, site, callee)); }
                }
            }
        }
        Ok(out)
    }

    /// (caller, call site) of every call to `va`.
    pub fn callers(&self, va: u64) -> Result<Vec<(u64, u64)>, String> {
        Ok(self.xrefs_to(va)?.iter().filter(|x| x.kind == "call").map(|x| (x.function.unwrap_or(x.from), x.from)).collect())
    }

    /// The bytes at `va` (fewer than asked where the image ends).
    pub fn read_bytes(&self, va: u64, len: usize) -> Option<Vec<u8>> {
        Some(self.img.rva_slice(usize::try_from(va.checked_sub(self.img.image_base)?).ok()?, len)?.to_vec())
    }

    /// Every address whose bytes match a masked pattern (`48 8B ?? 89`).
    pub fn search(&self, pattern: &str) -> Result<Vec<u64>, String> {
        crate::search::find_pattern(&self.img, pattern)
    }

    /// `search` stopped after `max` matches: them, and whether there are more.
    pub fn search_within(&self, pattern: &str, max: usize) -> Result<(Vec<u64>, bool), String> {
        crate::search::find_pattern_within(&self.img, pattern, max)
    }

    /// The switch tables found in the image.
    pub fn switches(&self) -> Result<&[crate::jumptable::JumpTable], String> {
        Ok(&self.analysis()?.switches)
    }

    /// Instructions from `va`, in the image's ISA: the bytes, the text, and
    /// what the targets are (a function's name, a string, a datum).
    pub fn disasm(&self, va: u64, count: usize) -> Result<Vec<Instruction>, String> {
        let count = count.min(4096);
        let rva = usize::try_from(va.checked_sub(self.img.image_base).ok_or("address below the image base")?)
            .map_err(|_| "address out of range".to_string())?;
        if self.img.rva_slice(rva, 1).is_none_or(|b| b.is_empty()) { return Err(format!("no bytes at {:#x}", va)); }
        // what `target` is, when the image says (a bare address is not worth a comment)
        let named = |target: u64| Some(self.describe(target)).filter(|s| !s.starts_with("0x"));
        let arch = self.img.arch();
        let foreign = match arch {
            "arm" => Some(crate::disasm_arm::disasm_arm32_range(&self.img, va, count)),
            "thumb" => Some(crate::disasm_arm::disasm_thumb_range(&self.img, va, count)),
            "mips" => Some(crate::disasm_mips::disasm_mips_range(&self.img, va, count)),
            "ppc" => Some(crate::disasm_ppc::disasm_ppc_range(&self.img, va, count)),
            "riscv64" => Some(crate::disasm_riscv::disasm_riscv_range(&self.img, va, count)),
            "6502" => Some(crate::disasm_6502::disasm_6502_range(&self.img, va, count)),
            "m68k" => Some(crate::disasm_68k::disasm_68k_range(&self.img, va, count)),
            "v850" => Some(crate::disasm_v850::disasm_v850_range(&self.img, va, count)),
            "arc" => Some(crate::disasm_arc::disasm_arc_range(&self.img, va, count)),
            _ => None,
        };
        if let Some(lines) = foreign {
            return Ok(lines.into_iter().map(|(address, text)| Instruction { address, bytes: Vec::new(), text, comment: None, target: None }).collect());
        }
        if matches!(arch, "x86" | "x64" | "16") {
            use iced_x86::Formatter as _;
            let bytes = self.img.rva_slice(rva, (count * 15).min(1 << 16)).unwrap();
            let mut decoder = iced_x86::Decoder::with_ip(self.img.bitness(), bytes, va, iced_x86::DecoderOptions::NONE);
            let mut fmt = iced_x86::NasmFormatter::new();
            let mut out = Vec::new();
            for (i, mut ins) in decoder.iter().enumerate() {
                if i >= count { break; }
                self.img.fix_branch(&mut ins);
                let (at, len) = ((ins.ip() - va) as usize, ins.len());
                let mut text = String::new();
                fmt.format(&ins, &mut text);
                // (where it branches, or the address it addresses through rip)
                let target = if ins.near_branch_target() != 0 { Some(ins.near_branch_target()) }
                    else if ins.is_ip_rel_memory_operand() { Some(ins.ip_rel_memory_address()) } else { None };
                let comment = target.and_then(named);
                out.push(Instruction { address: ins.ip(), bytes: bytes[at..at + len].to_vec(), text, comment, target });
            }
            return Ok(out);
        }
        if arch == "arm64" {
            let mut out = Vec::new();
            for k in 0..count {
                let ip = va + 4 * k as u64;
                let Some(bytes) = self.read_bytes(ip, 4).filter(|b| b.len() == 4) else { break };
                let d = crate::aarch64::decode(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]), ip);
                // (where it branches; else an address it forms or reads through: a string, a datum)
                let target = match d.flow {
                    crate::aarch64::Flow::Jump(t) | crate::aarch64::Flow::JumpCond(t) | crate::aarch64::Flow::Call(t) => Some(t),
                    _ => self.data_from().get(&ip).and_then(|tos| tos.first().copied()),
                };
                let comment = target.and_then(named);
                out.push(Instruction { address: ip, bytes, text: crate::aarch64::text(&self.img, ip).unwrap_or_default(), comment, target });
            }
            return Ok(out);
        }
        Err(format!("disassembly is not implemented for {arch}"))
    }
}

/// One of the image's load sections (for ELF and Mach-O: a whole segment).
#[derive(Debug, Clone, serde::Serialize)]
pub struct SectionInfo {
    pub name: String,
    pub start: u64,
    pub end: u64,
    pub executable: bool,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct Import {
    pub library: String,
    pub symbol: String,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct Export {
    pub address: u64,
    pub name: String,
}

/// The open image at a glance.
#[derive(Debug, Clone, serde::Serialize)]
pub struct BinaryInfo {
    pub path: String,
    /// PE, ELF, Mach-O, DOS MZ, DOS COM, or a header-less blob.
    pub format: crate::image::Format,
    pub arch: String,
    pub bitness: u32,
    pub little_endian: bool,
    pub image_base: u64,
    pub entry: u64,
    pub file_size: usize,
    pub sha256: String,
    pub sections: Vec<SectionInfo>,
    /// The sections the file itself declares, with their rights.
    pub regions: Vec<crate::image::Region>,
    pub libraries: Vec<String>,
    pub imports: Vec<Import>,
    pub exports: Vec<Export>,
    pub functions: usize,
    pub named: usize,
    pub thunks: usize,
    /// Functions the file records (unwind data, function symbols).
    pub recorded: usize,
    pub incomplete: usize,
    pub noreturn: usize,
    pub strings: usize,
    pub flirt_matches: usize,
    /// A .NET image: its runtime and what its metadata holds.
    pub clr: Option<String>,
    /// The scan of the uncovered bytes spent its budget: where it stopped.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gaps_left: Option<String>,
    pub abilities: Abilities,
}

impl Session {
    pub fn info(&self) -> BinaryInfo {
        let count = |f: &dyn Fn(&crate::analysis::Func) -> bool| self.an.iter().flat_map(|a| a.functions.iter()).filter(|x| f(x)).count();
        BinaryInfo {
            path: self.img.path.clone(),
            format: self.img.format(),
            arch: self.img.arch().to_string(),
            bitness: self.img.bitness(),
            little_endian: self.img.little_endian(),
            image_base: self.img.image_base,
            entry: self.img.entry,
            file_size: self.img.data.len(),
            sha256: self.img.sha256(),
            sections: self.img.sections.iter().map(|s| SectionInfo { name: s.name.clone(), start: s.va_start, end: s.va_end, executable: s.executable }).collect(),
            regions: self.img.regions(),
            libraries: self.img.libraries(),
            imports: self.img.imports.iter().map(|(library, symbol)| Import { library: library.clone(), symbol: symbol.clone() }).collect(),
            exports: self.img.exports.iter().map(|(address, name)| Export { address: *address, name: name.clone() }).collect(),
            functions: self.an.as_ref().map_or(self.ranges.len(), |a| a.functions.len()),
            named: count(&|f| self.names.contains_key(&f.va)),
            thunks: count(&|f| f.thunk.is_some()),
            recorded: count(&|f| f.from_metadata),
            incomplete: count(&|f| f.incomplete),
            noreturn: count(&|f| f.noreturn),
            strings: self.strings().len(),
            flirt_matches: self.flirt_matches,
            clr: crate::dotnet::summary(&self.img.data),
            gaps_left: self.an.as_ref().and_then(|a| a.gaps_left_note()),
            abilities: self.abilities,
        }
    }
}

/// A name the file, a PDB beside it or its debug information gives an address.
#[derive(Debug, Clone, serde::Serialize)]
pub struct Symbol {
    pub address: u64,
    pub name: String,
    pub demangled: Option<String>,
    /// `export`, `symbol` (the symbol table), `dwarf`, `pdb`.
    pub kind: &'static str,
}

impl Session {
    /// Exports, the symbol table, DWARF function names, PDB public symbols:
    /// those of `kind` (`export`, `symbol`, `dwarf`, `pdb`; every one for
    /// `None`) whose name, demangled name or address the list wants.
    pub fn symbols(&self, list: &List, kind: Option<&str>) -> Page<Symbol> {
        let f = list.filter.to_ascii_lowercase();
        let row = |address: u64, name: &str, what: &'static str| Symbol { address, name: name.to_string(), demangled: crate::symbols_ext::demangle(name), kind: what };
        let pdb = pdb_symbols(&self.img);
        list.cut(
            self.img.exports.iter().map(|&(va, ref n)| row(va, n, "export"))
                .chain(self.img.symbols.iter().map(|&(va, ref n)| row(va, n, "symbol")))
                .chain(crate::symbols_ext::dwarf_symbols(&self.img.path).into_iter().map(|(va, n)| row(va, &n, "dwarf")))
                .chain(pdb.iter().map(|(&rva, n)| row(self.img.image_base + rva, n, "pdb")))
                .filter(|s| kind.is_none_or(|k| s.kind == k) && (f.is_empty() || hex(s.address).contains(&f) || s.name.to_ascii_lowercase().contains(&f)
                    || s.demangled.as_deref().is_some_and(|d| d.to_ascii_lowercase().contains(&f))))
        )
    }

    /// C for the function at `va` (a decompiler built for the call: a
    /// front-end that decompiles several keeps one, `program`).
    pub fn decompile(&self, va: u64) -> Result<crate::dec::Decompiled, String> {
        self.program()?.decompile(va)
    }

    /// The function's machine code and its decompiled C run side by side on
    /// the same inputs.
    pub fn verify(&self, va: u64, opts: &crate::dec::verify::Options) -> Result<crate::dec::verify::Report, String> {
        crate::dec::verify::check(&self.program()?, va, opts)
    }

    /// Scalar x86-64 emulation from `va`.
    pub fn emulate(&self, va: u64, steps: usize, trace: bool, registers: &BTreeMap<String, u64>) -> Result<crate::emulate::EmuResult, String> {
        if self.img.arch() != "x64" { return Err(format!("emulation handles x86-64 (this image is {})", self.img.arch())); }
        Ok(crate::emulate::emulate(&self.img, va, steps, trace, registers))
    }

    /// A function signature, `ret name(arg:type, …)`, kept in `<image>.rstype`.
    /// The decompiler uses it where the machine code agrees with it; the
    /// name, when it is a C identifier, becomes the function's name.
    pub fn set_signature(&mut self, va: u64, ret: &str, name: &str, args: &[String]) -> Result<(), String> {
        self.types.set_fn_sig(va, ret, name, args)?;
        if is_identifier(name) {
            std::sync::Arc::make_mut(&mut self.names).insert(va, name.to_string());
        }
        Ok(())
    }

    /// A struct, an enum or a typedef, kept in `<image>.rstype`.
    pub fn set_type(&mut self, name: &str, kind: &str, fields: &str) -> Result<(), String> {
        self.types.set_type(name, kind, fields)
    }

    /// Every comment, as (address, text).
    pub fn comments(&self) -> Vec<(u64, String)> {
        self.sym.comments().map(|(va, c)| (va, c.to_string())).collect()
    }

    /// Every bookmark, as (address, name).
    pub fn bookmarks(&self) -> Vec<(u64, String)> {
        self.sym.bookmarks().map(|(va, n)| (va, n.to_string())).collect()
    }
}
