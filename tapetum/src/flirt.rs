//! FLIRT-like function signatures: build a signature database from the
//! exported functions of a set of binaries (corpus: system DLLs), then scan
//! other binaries and rename matching function starts.
//!
//! v2 (audit C1): the match key is an FNV-1a hash of the FULL function body
//! with displacement/immediate bytes neutralized (relocation-stable), plus
//! the 32-byte masked prefix as confirmation. Length alone is no longer part
//! of the key — signature drift across discovery improvements was the root
//! cause of the 91/331 merged-database regression.

use crate::analysis::Analysis;
use crate::image::Image;
use iced_x86::{ConstantOffsets, Decoder, DecoderOptions, Instruction, OpKind};
use std::collections::BTreeMap;

const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;
const MIN_SIG_LEN: u64 = 32;
/// Library signatures may be this short, but such a signature only names a
/// function when the names it calls confirm it (never on the body alone).
const MIN_LIB_SIG_LEN: u64 = 8;

fn fnv1a(data: &[u8]) -> u64 {
    data.iter().fold(FNV_OFFSET, |h, b| (h ^ *b as u64).wrapping_mul(FNV_PRIME))
}

#[derive(Clone, Debug)]
pub struct Sig {
    pub length: u64,
    pub masked: Vec<u8>,  // neutralized 32-byte prefix (confirmation)
    pub body_hash: u64,   // FNV-1a of the full masked body (primary key)
    pub module: String,
    pub name: String,
    /// Names the function calls (`call rel32`, `call [rip+__imp_X]`) in
    /// address order; empty entries are local targets with no usable name.
    /// Used to tell apart bodies that only differ by their callees.
    pub callees: Vec<String>,
}

/// Neutralize the bytes of one instruction that depend on where code and
/// data were placed (v3): a memory displacement or an immediate of 4+ bytes
/// (addresses, RVAs, rip-relative offsets) and the rel32 of `call`/`jmp`
/// (other functions move). Exact field offsets come from iced's
/// `ConstantOffsets`, so a disp32 followed by an imm8 masks only the disp32.
/// Small displacements (struct fields) and short branches stay: they are
/// layout-independent and keep the signature specific.
fn mask_instruction(ins: &Instruction, co: &ConstantOffsets, raw: &[u8]) -> Vec<u8> {
    let mut out = raw.to_vec();
    let mut zero = |off: usize, size: usize| {
        for b in out.iter_mut().skip(off).take(size) {
            *b = 0;
        }
    };
    if co.has_displacement() && co.displacement_size() >= 4 {
        zero(co.displacement_offset(), co.displacement_size());
    }
    if co.has_immediate() && co.immediate_size() >= 4 {
        zero(co.immediate_offset(), co.immediate_size());
    }
    if co.has_immediate2() && co.immediate_size2() >= 4 {
        zero(co.immediate_offset2(), co.immediate_size2());
    }
    let rel32 = matches!(ins.op0_kind(), OpKind::NearBranch32 | OpKind::NearBranch64) && ins.len() >= 5;
    if rel32 && (ins.is_call_near() || ins.is_jmp_near()) {
        zero(raw.len() - 4, 4);
    }
    out
}

/// Masked bytes of the instructions decoded from `bytes` at `va`, at most
/// `take` bytes.
fn mask_stream(bitness: u32, bytes: &[u8], va: u64, take: usize) -> Vec<u8> {
    let take = take.min(bytes.len());
    let mut dec = Decoder::with_ip(bitness, &bytes[..take], va, DecoderOptions::NONE);
    let mut masked = Vec::with_capacity(take);
    while dec.can_decode() {
        let ins = dec.decode();
        let start = (ins.ip() - va) as usize;
        let end = (start + ins.len()).min(take);
        if start >= take || ins.code() == iced_x86::Code::INVALID {
            // 32-bit: an instruction the window cuts keeps no raw byte (an
            // address there, or a relocation's addend in a .lib); the 64-bit
            // databases were built with the raw bytes
            let cut = &bytes[start.min(take)..end.max(start.min(take))];
            if bitness == 32 { masked.extend(std::iter::repeat_n(0u8, cut.len())); } else { masked.extend_from_slice(cut); }
            break;
        }
        let co = dec.get_constant_offsets(&ins);
        masked.extend_from_slice(&mask_instruction(&ins, &co, &bytes[start..end]));
    }
    masked.truncate(take);
    masked
}

/// Length and masked prefix of one function.
/// A contiguous body keeps the linear span, so existing signature databases
/// still match. A hole is not part of the prefix: the blocks are concatenated.
pub(crate) fn function_signature(img: &Image, f: &crate::analysis::Func) -> (u64, Vec<u8>) {
    let span = f.end.saturating_sub(f.va);
    if dense(f) {
        return (span, signature_bytes(img, f.va, span));
    }
    let mut raw = Vec::new();
    let mut blocks = f.blocks.clone();
    blocks.sort_by_key(|b| b.start);
    for b in &blocks {
        let n = usize::try_from(b.end.saturating_sub(b.start)).unwrap_or(0);
        if n == 0 { continue; }
        if let Some(bytes) = img.va_bytes(b.start, n) {
            raw.extend_from_slice(bytes);
        }
        if raw.len() >= 32 { break; }
    }
    raw.truncate(32);
    (f.code_size(), mask_bytes(img.bitness(), &raw, f.va))
}

fn dense(f: &crate::analysis::Func) -> bool {
    let span = f.end.saturating_sub(f.va);
    if span == 0 || f.code_size() != span { return false; }
    let mut blocks: Vec<(u64, u64)> = f.blocks.iter().map(|b| (b.start, b.end)).collect();
    blocks.sort_unstable();
    let mut cursor = f.va;
    for (start, end) in blocks {
        if start != cursor { return false; }
        cursor = end;
    }
    cursor == f.end
}

fn mask_bytes(bitness: u32, bytes: &[u8], va: u64) -> Vec<u8> {
    mask_stream(bitness, bytes, va, 32)
}

pub(crate) fn signature_bytes(img: &Image, va: u64, len: u64) -> Vec<u8> {
    let take = len.min(32) as usize;
    let rva = (va.saturating_sub(img.image_base)) as usize;
    let Some(bytes) = img.rva_slice(rva, take) else { return Vec::new() };
    mask_bytes(img.bitness(), bytes, va)
}

/// Build signatures from every (export ∪ discovered function) start in `dll`.
pub fn build(img: &Image, module: &str) -> Vec<Sig> {
    build_with(img, module, MIN_SIG_LEN)
}

/// `build` keeping functions of at least `min` code bytes.
fn build_with(img: &Image, module: &str, min: u64) -> Vec<Sig> {
    let an = Analysis::run(img);
    let mut out = Vec::new();
    let mut starts: BTreeMap<u64, String> = BTreeMap::new();
    for (va, name) in &img.exports {
        starts.insert(*va, name.clone());
    }
    let canon = canonical(img, &an);
    for f in &canon {
        starts.entry(f.va).or_insert_with(|| format!("sub_{:x}", f.va));
    }
    for (va, name) in starts {
        if let Some(f) = canon.iter().find(|f| f.va == va) {
            let (len, masked) = function_signature(img, f);
            if len < min || len > 0x10000 {
                continue;
            }
            if (masked.len() as u64) < min.min(8) {
                continue;
            }
            let body = masked_full_body(img, f);
            if body.len() < min as usize {
                continue; // not enough real bytes to be trustworthy
            }
            out.push(Sig {
                length: len,
                masked,
                body_hash: fnv1a(&body),
                module: module.to_string(),
                name,
                callees: Vec::new(),
            });
        }
    }
    out
}

/// Full function body with relocations masked, block by block (each block
/// decoded with its own VA so instruction boundaries stay correct).
/// The graphs signatures are computed on: every function of `an` rebuilt
/// without no-return knowledge, which differs between a library object (few
/// names) and a linked binary (imports, propagation). Both sides of a match
/// must cut blocks the same way.
fn canonical(img: &Image, an: &Analysis) -> Vec<crate::analysis::Func> {
    let starts: std::collections::BTreeSet<u64> = an.functions.iter().map(|f| f.va).collect();
    let metadata = img.function_ranges();
    let tails = img.function_tails();
    an.functions
        .iter()
        .map(|f| {
            let end = metadata.get(&f.va).copied().filter(|e| *e > f.va);
            let g = crate::analysis::collect_function(img, f.va, &starts, end, tails.get(&f.va).map_or(&[][..], |v| v));
            let fend = g.instructions.values().map(|i| i.next_ip()).max().unwrap_or(f.va);
            crate::analysis::Func { blocks: g.blocks, end: fend, incomplete: g.incomplete, noreturn: false, ..f.clone() }
        })
        .collect()
}

fn masked_full_body(img: &Image, f: &crate::analysis::Func) -> Vec<u8> {
    let cap = f.code_size().min(0x10000) as usize;
    let mut out = Vec::with_capacity(cap);
    let mut blocks = f.blocks.clone();
    blocks.sort_by_key(|b| b.start);
    for b in &blocks {
        let n = usize::try_from(b.end.saturating_sub(b.start)).unwrap_or(0);
        if n == 0 {
            continue;
        }
        if let Some(bytes) = img.va_bytes(b.start, n) {
            out.extend(mask_bytes_n(img.bitness(), bytes, b.start, n));
        }
        if out.len() >= cap {
            break;
        }
    }
    out.truncate(cap);
    out
}

/// Mask every instruction of `bytes` (no 32-byte cap).
fn mask_bytes_n(bitness: u32, bytes: &[u8], va: u64, take: usize) -> Vec<u8> {
    mask_stream(bitness, bytes, va, take)
}

/// Signatures of every named function in a static library (COFF archive,
/// `.lib`), the FLAIR way: each object's code sections are laid out back to
/// back, relocated fields get a value outside the image (an unresolved
/// `call` must not invent a function), and the result goes through the same
/// `build` as a real binary, so both sides are canonicalised identically.
/// Import members and non-x86 objects are skipped.
pub fn build_from_archive(data: &[u8], module: &str) -> Result<Vec<Sig>, String> {
    use object::read::archive::ArchiveFile;
    let ar = ArchiveFile::parse(data).map_err(|e| format!("not a static library: {e}"))?;
    let mut out = Vec::new();
    for member in ar.members() {
        let Ok(member) = member else { continue };
        let Ok(bytes) = member.data(data) else { continue };
        let Ok(obj) = object::File::parse(bytes) else { continue };
        out.extend(sigs_from_object(&obj, module));
    }
    // inline functions are emitted in every object that uses them
    out.sort_by(|a, b| (a.body_hash, &a.name).cmp(&(b.body_hash, &b.name)));
    out.dedup_by(|a, b| a.body_hash == b.body_hash && a.name == b.name);
    Ok(out)
}

fn sigs_from_object(obj: &object::File, module: &str) -> Vec<Sig> {
    use object::{Architecture, Object, ObjectSection, ObjectSymbol, SectionKind, SymbolKind};
    let arch = match obj.architecture() {
        Architecture::X86_64 => "x64",
        Architecture::I386 => "x86",
        _ => return Vec::new(),
    };
    let base = 0x1000_0000u64;
    let mut mapped: Vec<u8> = Vec::new();
    let mut sections = Vec::new();
    let mut placed = std::collections::HashMap::new();
    let mut call_sites: Vec<(u64, String)> = Vec::new();
    for sec in obj.sections().filter(|s| s.kind() == SectionKind::Text) {
        let Ok(raw) = sec.data() else { continue };
        if raw.is_empty() { continue; }
        while mapped.len() % 16 != 0 { mapped.push(0xcc); }
        let va = base + mapped.len() as u64;
        let mut code = raw.to_vec();
        for (off, rel) in sec.relocations() {
            let off = off as usize;
            // relocation offsets come from the file: ignore any outside the section
            if off > raw.len() { continue; }
            // a call site: `E8 rel32` or `FF 15 disp32` (call through the IAT)
            let is_call = (off >= 1 && matches!(raw[off - 1], 0xe8 | 0xe9)) || (off >= 2 && raw[off - 2..off] == [0xff, 0x15]);
            if is_call && rel.size() == 32 {
                let name = match rel.target() {
                    object::RelocationTarget::Symbol(i) => obj.symbol_by_index(i).ok().and_then(|s| s.name().ok()).unwrap_or(""),
                    _ => "",
                };
                // section symbols and compiler labels name nothing stable
                let name = if name.starts_with('.') || name.starts_with('$') { "" } else { name };
                call_sites.push((base + mapped.len() as u64 + off as u64, name.to_string()));
            }
            match rel.size() {
                32 if off + 4 <= code.len() => code[off..off + 4].copy_from_slice(&0x7fff_0000u32.to_le_bytes()),
                64 if off + 8 <= code.len() => code[off..off + 8].fill(0),
                _ => {}
            }
        }
        placed.insert(sec.index(), (va, code.len() as u64));
        sections.push(crate::image::Section {
            name: sec.name().unwrap_or(".text").to_string(),
            va_start: va,
            va_end: va + code.len() as u64,
            executable: true,
            file_offset: 0,
        });
        mapped.extend_from_slice(&code);
    }
    if sections.is_empty() { return Vec::new(); }
    let mut exports = Vec::new();
    for sym in obj.symbols() {
        if !sym.is_definition() || sym.kind() != SymbolKind::Text { continue; }
        let Some((va, len)) = sym.section_index().and_then(|i| placed.get(&i)) else { continue };
        let Ok(name) = sym.name() else { continue };
        if name.is_empty() || sym.address() >= *len { continue; }
        exports.push((va + sym.address(), name.to_string()));
    }
    if exports.is_empty() { return Vec::new(); }
    let img = Image {
        path: module.to_string(),
        image_base: base,
        entry: exports[0].0,
        sections,
        exports,
        imports: Vec::new(),
        data: Vec::new(),
        mapped,
        architecture: Some(arch.to_string()),
        is_pe: false,
        symbols: Vec::new(),
    };
    // callees of each function: call sites between its start and the next symbol
    let mut starts: Vec<(u64, String)> = img.exports.clone();
    starts.sort();
    let callees_of = |name: &str| -> Vec<String> {
        let Some(i) = starts.iter().position(|(_, n)| n == name) else { return Vec::new() };
        let (lo, hi) = (starts[i].0, starts.get(i + 1).map_or(u64::MAX, |s| s.0));
        let mut v: Vec<&(u64, String)> = call_sites.iter().filter(|(a, _)| *a >= lo && *a < hi).collect();
        v.sort();
        v.into_iter().map(|(_, n)| n.clone()).collect()
    };
    build_with(&img, module, MIN_LIB_SIG_LEN)
        .into_iter()
        .filter(|s| !s.name.starts_with("sub_"))
        .map(|mut s| {
            s.callees = callees_of(&s.name);
            s
        })
        .collect()
}

/// Serialize signatures to the .reasig v2 text format:
/// `body_hash\tlength\tmasked_hex\tmodule\tname`.
pub fn save(sigs: &[Sig], path: &str) -> Result<usize, String> {
    use std::fmt::Write as _;
    let mut text = String::new();
    for s in sigs {
        let hex: String = s.masked.iter().map(|b| format!("{b:02x}")).collect();
        let _ = writeln!(text, "{:016x}\t{}\t{}\t{}\t{}\t{}", s.body_hash, s.length, hex, s.module, s.name, s.callees.join("|"));
    }
    std::fs::write(path, text).map_err(|e| e.to_string())?;
    Ok(sigs.len())
}

pub fn load(path: &str) -> Result<Vec<Sig>, String> {
    let text = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    for line in text.lines() {
        let mut it = line.splitn(6, '\t');
        let (Some(h), Some(l), Some(p), Some(m), Some(n)) =
            (it.next(), it.next(), it.next(), it.next(), it.next())
        else {
            continue; // legacy v1 lines (4 columns) are ignored: regenerate DBs
        };
        let Ok(body_hash) = u64::from_str_radix(h, 16) else { continue };
        let Ok(length) = l.parse::<u64>() else { continue };
        let masked: Vec<u8> = (0..p.len())
            .step_by(2)
            .filter_map(|i| u8::from_str_radix(&p[i..i + 2], 16).ok())
            .collect();
        out.push(Sig {
            length,
            masked,
            body_hash,
            module: m.to_string(),
            name: n.to_string(),
            callees: it.next().filter(|c| !c.is_empty()).map(|c| c.split('|').map(str::to_string).collect()).unwrap_or_default(),
        });
    }
    Ok(out)
}

pub struct Match {
    pub va: u64,
    pub module: String,
    pub name: String,
    pub length: u64,
}

/// Scan a binary's discovered functions against the signature database.
/// Primary key: full-body hash; confirmation: masked prefix equality.
/// Name given to library code whose signature fits several names:
/// `unknown_libname`. The function is known to be library code, not which.
pub const UNKNOWN_LIBNAME: &str = "unknown_libname";

/// Collapse duplicate signatures (same body, name and callees). Different
/// names for one body are kept: the scan separates them by their callees,
/// or reports `unknown_libname`.
pub fn mark_collisions(sigs: &mut Vec<Sig>) {
    sigs.sort_by(|a, b| (a.body_hash, &a.name, &a.callees).cmp(&(b.body_hash, &b.name, &b.callees)));
    sigs.dedup_by(|a, b| a.body_hash == b.body_hash && a.name == b.name && a.callees == b.callees);
}

/// Call targets of `f` in address order: `call rel32` targets, tail `jmp
/// rel32` out of the function, and the IAT slot of `call [rip+X]`.
fn call_targets(img: &Image, f: &crate::analysis::Func) -> Vec<u64> {
    let mut blocks = f.blocks.clone();
    blocks.sort_by_key(|b| b.start);
    let mut out = Vec::new();
    for b in blocks {
        let Some(bytes) = img.va_bytes(b.start, (b.end - b.start) as usize) else { continue };
        let mut dec = Decoder::with_ip(img.bitness(), bytes, b.start, DecoderOptions::NONE);
        for ins in dec.iter() {
            if ins.is_call_near() {
                out.push(ins.near_branch_target());
            } else if ins.is_jmp_near() && !f.contains(ins.near_branch_target()) {
                // tail call (`jmp rel32` out of the function)
                out.push(ins.near_branch_target());
            } else if ins.is_call_near_indirect() && ins.is_ip_rel_memory_operand() {
                out.push(ins.ip_rel_memory_address());
            }
        }
    }
    out
}

/// A 32-bit import symbol as `iat_names` writes it: `__imp__Name@8` ->
/// `__imp_Name` (cdecl `__imp__name` -> `__imp_name`).
fn import_32(n: &str) -> String {
    match n.strip_prefix("__imp__") {
        Some(r) => format!("__imp_{}", r.split_once('@').map_or(r, |(a, _)| a)),
        None => n.to_string(),
    }
}

/// `__imp_<name>` for each import address table slot of a PE.
fn iat_names(img: &Image) -> BTreeMap<u64, String> {
    img.import_slots().into_iter().map(|(va, n)| (va, format!("__imp_{n}"))).collect()
}

pub fn scan(img: &Image, sigs: &[Sig]) -> Vec<Match> {
    scan_with(img, &Analysis::run(img), sigs)
}

/// Signature databases shipped for `arch` (`*-<arch>*.reasig`), searched in
/// `$REA_SIGS`, `./sigs`, and `sigs` next to (or two levels above) the
/// executable — the first directory that has any wins.
pub fn bundled(arch: &str) -> Vec<Sig> {
    let mut dirs: Vec<std::path::PathBuf> = Vec::new();
    if let Ok(d) = std::env::var("REA_SIGS") { dirs.push(d.into()); }
    dirs.push("sigs".into());
    if let Some(exe_dir) = std::env::current_exe().ok().and_then(|e| e.parent().map(|p| p.to_path_buf())) {
        dirs.push(exe_dir.join("sigs"));
        dirs.push(exe_dir.join("../../sigs"));
    }
    for dir in dirs {
        let Ok(rd) = std::fs::read_dir(&dir) else { continue };
        let mut files: Vec<_> = rd.flatten().map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|x| x == "reasig")
                && p.file_name().is_some_and(|n| n.to_string_lossy().contains(&format!("-{arch}"))))
            .collect();
        files.sort();
        let sigs: Vec<Sig> = files.iter().filter_map(|f| load(f.to_str()?).ok()).flatten().collect();
        if !sigs.is_empty() { return sigs; }
    }
    Vec::new()
}

/// `scan` over an analysis already computed for `img`.
pub fn scan_with(img: &Image, an: &Analysis, sigs: &[Sig]) -> Vec<Match> {
    let mut index: BTreeMap<u64, Vec<&Sig>> = BTreeMap::new();
    for s in sigs {
        index.entry(s.body_hash).or_default().push(s);
    }
    struct Cand<'a> {
        va: u64,
        len: u64,
        hash: u64,
        sigs: Vec<&'a Sig>,
        calls: Vec<u64>,
    }
    let mut cands: Vec<Cand> = Vec::new();
    for f in &canonical(img, an) {
        let (len, masked) = function_signature(img, f);
        if len < MIN_LIB_SIG_LEN {
            continue;
        }
        let body = masked_full_body(img, f);
        if body.len() < MIN_LIB_SIG_LEN as usize {
            continue;
        }
        let h = fnv1a(&body);
        let Some(all) = index.get(&h) else { continue };
        // confirmation: the masked prefix must agree too
        let mut fit: Vec<&Sig> = all.iter().copied().filter(|s| s.masked == masked).collect();
        fit.dedup_by(|a, b| a.name == b.name && a.callees == b.callees);
        if !fit.is_empty() {
            cands.push(Cand { va: f.va, len, hash: h, sigs: fit, calls: call_targets(img, f) });
        }
    }
    let mut uses: BTreeMap<u64, usize> = BTreeMap::new();
    for c in &cands {
        *uses.entry(c.hash).or_default() += 1;
    }
    // names known for addresses: unambiguous matches, then IAT slots
    let mut known: BTreeMap<u64, String> = iat_names(img);
    let mut named: BTreeMap<u64, &Sig> = BTreeMap::new();
    let distinct = |c: &Cand| c.sigs.iter().map(|s| &s.name).collect::<std::collections::BTreeSet<_>>().len();
    for c in &cands {
        // a library function is linked once: one use, one name; a short body
        // is too common to name a function on its own
        if distinct(c) == 1 && uses[&c.hash] == 1 && c.sigs[0].name != UNKNOWN_LIBNAME && c.len >= MIN_SIG_LEN {
            named.insert(c.va, c.sigs[0]);
            known.insert(c.va, c.sigs[0].name.clone());
        }
    }
    // 32-bit libraries name an import `__imp__Name@N`; the image `Name`
    let x86 = img.bitness() == 32;
    // Rounds: a candidate whose callees agree with already-known names (and
    // contradict none) wins when it is the only name that does.
    for _ in 0..8 {
        let mut progress = false;
        for c in &cands {
            if named.contains_key(&c.va) {
                continue;
            }
            let agree = |s: &Sig| -> bool {
                if s.callees.len() != c.calls.len() {
                    return false;
                }
                let mut hits = 0;
                for (want, at) in s.callees.iter().zip(&c.calls) {
                    if let (Some(have), false) = (known.get(at), want.is_empty()) {
                        if have != want && !(x86 && *have == import_32(want)) {
                            return false;
                        }
                        hits += 1;
                    }
                }
                hits > 0
            };
            let ok: Vec<&Sig> = c.sigs.iter().copied().filter(|s| agree(s)).collect();
            let names: std::collections::BTreeSet<&String> = ok.iter().map(|s| &s.name).collect();
            if names.len() == 1 {
                named.insert(c.va, ok[0]);
                known.insert(c.va, ok[0].name.clone());
                progress = true;
            }
        }
        if !progress {
            break;
        }
    }
    cands
        .iter()
        .map(|c| {
            let s = named.get(&c.va).copied();
            Match {
                va: c.va,
                module: s.unwrap_or(c.sigs[0]).module.clone(),
                name: s.map_or_else(|| UNKNOWN_LIBNAME.to_string(), |s| s.name.clone()),
                length: c.len,
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::image::Section;

    /// Two identical bodies that call different functions get their own
    /// names from their callees; a body whose callees name nothing stays
    /// `unknown_libname`.
    #[test]
    fn identical_bodies_are_told_apart_by_callees() {
        let base = 0x1000u64;
        let mut code = vec![0xccu8; 0x200];
        let mut put = |at: usize, head: &[u8]| {
            code[at..at + head.len()].copy_from_slice(head);
            for b in &mut code[at + head.len()..at + 40] { *b = 0x90; }
            code[at + 40] = 0xc3;
        };
        let call = |from: usize, to: usize| {
            let mut v = vec![0xe8];
            v.extend_from_slice(&((to as i32) - (from as i32) - 5).to_le_bytes());
            v
        };
        put(0x000, &[0x83, 0xc0, 0x01]); // alpha: add eax,1
        put(0x040, &[0x83, 0xc0, 0x02]); // delta: add eax,2
        put(0x080, &call(0x080, 0x000)); // beta: call alpha
        put(0x0c0, &call(0x0c0, 0x040)); // gamma: call delta
        let img = Image {
            path: "t".into(),
            image_base: base,
            entry: base,
            sections: vec![Section { name: ".text".into(), va_start: base, va_end: base + 0x200, executable: true, file_offset: 0 }],
            exports: vec![(base, "a".into()), (base + 0x40, "d".into()), (base + 0x80, "b".into()), (base + 0xc0, "c".into())],
            imports: vec![],
            data: Vec::new(),
            mapped: code,
            architecture: Some("x64".into()),
            is_pe: false,
            symbols: Vec::new(),
        };
        let built = build(&img, "m");
        let sig = |n: &str| built.iter().find(|s| s.name == n).unwrap().clone();
        let (b, c) = (sig("b"), sig("c"));
        assert_eq!(b.body_hash, c.body_hash, "masked call: same body");
        let mut db = vec![Sig { name: "alpha".into(), ..sig("a") }, Sig { name: "delta".into(), ..sig("d") }];
        db.push(Sig { name: "beta".into(), callees: vec!["alpha".into()], ..b.clone() });
        db.push(Sig { name: "gamma".into(), callees: vec!["delta".into()], ..b.clone() });
        let found: BTreeMap<u64, String> = scan(&img, &db).into_iter().map(|m| (m.va, m.name)).collect();
        assert_eq!(found[&(base + 0x80)], "beta");
        assert_eq!(found[&(base + 0xc0)], "gamma");
        // without callee evidence the pair stays unnamed
        let mut blind = db.clone();
        for s in &mut blind { s.callees.clear(); }
        let found: BTreeMap<u64, String> = scan(&img, &blind).into_iter().map(|m| (m.va, m.name)).collect();
        assert_eq!(found[&(base + 0x80)], UNKNOWN_LIBNAME);
    }

    /// Audit C1 regression: end-to-end determinism and round-trip on an
    /// image whose functions are discovered by the real analyzer (entry seed
    /// + call seed), plus a distinct-body non-match check.
    #[test]
    fn signatures_deterministic_and_roundtrip() {
        let base = 0x140000000u64;
        let mut code = vec![0u8; 0x100];
        // Minimal sane PE headers so `bitness()` picks 64-bit: MZ, e_lfanew
        // at 0x3c -> 0x40, PE32+ magic (0x0b 0x02) at optional header.
        code[0] = b'M';
        code[1] = b'Z';
        code[0x3c..0x40].copy_from_slice(&0x40u32.to_le_bytes());
        code[0x40..0x44].copy_from_slice(b"PE\0\0");
        code[0x58] = 0x0b;
        code[0x59] = 0x02;
        // f1 @ +0x80 (entry): mov rax,imm64; call f2; add rax,3; nops; ret.
        let f1_off = 0x80usize;
        let f2_off = 0xC0usize;
        code[f1_off] = 0x48;
        code[f1_off + 1] = 0xb8;
        for b in &mut code[f1_off + 2..f1_off + 10] {
            *b = 0x11;
        }
        code[f1_off + 10] = 0xe8;
        let rel: i32 = (f2_off as i32) - (f1_off as i32) - 15;
        code[f1_off + 11..f1_off + 15].copy_from_slice(&rel.to_le_bytes());
        code[f1_off + 15] = 0x48;
        code[f1_off + 16] = 0x83;
        code[f1_off + 17] = 0xc0;
        code[f1_off + 18] = 0x03;
        for b in &mut code[f1_off + 19..f1_off + 44] {
            *b = 0x90;
        }
        code[f1_off + 44] = 0xc3;
        // f2 @ +0xC0: sub rax,5; nops; ret (same size class, different stream)
        code[f2_off] = 0x48;
        code[f2_off + 1] = 0x83;
        code[f2_off + 2] = 0xe8;
        code[f2_off + 3] = 0x05;
        for b in &mut code[f2_off + 4..f2_off + 44] {
            *b = 0x90;
        }
        code[f2_off + 44] = 0xc3;

        let mapped = code.clone();
        let img = Image {
            path: "t".into(),
            image_base: base,
            entry: base + f1_off as u64,
            sections: vec![Section {
                name: ".text".into(),
                va_start: base + f1_off as u64,
                va_end: base + 0x2000,
                executable: true,
                file_offset: f1_off as u64,
            }],
            exports: vec![],
            imports: vec![],
            data: mapped.clone(),
            mapped,
            architecture: None,
            is_pe: true, symbols: Vec::new(),
        };

        let an = Analysis::run(&img);
        assert_eq!(img.bitness(), 64, "test PE headers must select 64-bit");
        let f1 = an.function_containing(base + f1_off as u64).expect("entry function discovered");
        let f2 = an
            .function_containing(base + f2_off as u64)
            .expect("call-seeded function discovered");
        assert_ne!(f1.va, f2.va);

        let b1 = masked_full_body(&img, f1);
        let b2 = masked_full_body(&img, f2);
        assert!(b1.len() >= 32 && b2.len() >= 32, "{} {}", b1.len(), b2.len());
        assert_ne!(fnv1a(&b1), fnv1a(&b2), "distinct bodies must not collide");
        // determinism: same input, same hash, twice
        assert_eq!(fnv1a(&b1), fnv1a(&masked_full_body(&img, f1)));

        // build -> save -> load -> scan round trip must recover every
        // qualifying function, and only those.
        let sigs = build(&img, "tmod");
        assert!(sigs.len() >= 2, "both functions signed: {}", sigs.len());
        let tmp = std::env::temp_dir().join(format!("tapetum-flirt-{}.reasig", std::process::id()));
        save(&sigs, tmp.to_str().unwrap()).unwrap();
        let loaded = load(tmp.to_str().unwrap()).unwrap();
        let _ = std::fs::remove_file(&tmp);
        assert_eq!(loaded.len(), sigs.len());
        let matches = scan(&img, &loaded);
        assert!(matches.len() >= 2, "round-trip recovered: {}", matches.len());
        assert!(matches.iter().any(|m| m.va == f1.va));
        assert!(matches.iter().any(|m| m.va == f2.va));
        // f1's signature must never match f2's address
        assert!(matches.iter().all(|m| (m.va == f1.va) != (m.va == f2.va)));
    }
}
