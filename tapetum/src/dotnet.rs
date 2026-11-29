//! CLI metadata reader (ECMA-335 §II.24). Lists the `#Strings` heap, TypeDef
//! names and MethodDef names with their owning type and CIL body RVA, from a PE
//! that carries a COR20 header. It does not decompile CIL to C#.

pub struct Clr {
    pub runtime: String,
    pub strings: Vec<String>,
    pub types: Vec<String>,
    /// `(Namespace.Type::Method, body RVA)`; RVA 0 = abstract / extern / runtime.
    pub methods: Vec<(String, u32)>,
}

pub fn inspect(pe: &[u8]) -> Option<Clr> {
    let clr_off = clr_directory(pe)?;
    let cor = pe.get(clr_off..clr_off.checked_add(16)?)?;
    // IMAGE_COR20_HEADER: cb at 0, runtime version at 4, metadata directory at 8.
    let major = u16::from_le_bytes([cor[4], cor[5]]);
    let minor = u16::from_le_bytes([cor[6], cor[7]]);
    let meta_rva = u32::from_le_bytes(cor[8..12].try_into().ok()?) as usize;
    let meta = rva_to_off(pe, meta_rva)?;
    let md = pe.get(meta..).and_then(parse_metadata).unwrap_or_default();
    Some(Clr {
        runtime: format!("{major}.{minor}"),
        strings: md.strings,
        types: md.types,
        methods: md.methods,
    })
}

pub fn summary(pe: &[u8]) -> Option<String> {
    let clr = inspect(pe)?;
    let mut out = format!(
        "clr {}  strings {}  types {}  methods {}\n",
        clr.runtime,
        clr.strings.len(),
        clr.types.len(),
        clr.methods.len()
    );
    for t in clr.types.iter().take(64) {
        out.push_str(&format!("type {t}\n"));
    }
    if clr.types.len() > 64 {
        out.push_str(&format!("... {} more type(s)\n", clr.types.len() - 64));
    }
    Some(out)
}

fn le16(b: &[u8], at: usize) -> Option<usize> {
    Some(u16::from_le_bytes(b.get(at..at.checked_add(2)?)?.try_into().ok()?) as usize)
}

fn le32(b: &[u8], at: usize) -> Option<usize> {
    Some(u32::from_le_bytes(b.get(at..at.checked_add(4)?)?.try_into().ok()?) as usize)
}

fn clr_directory(pe: &[u8]) -> Option<usize> {
    if pe.len() < 0x40 || &pe[..2] != b"MZ" {
        return None;
    }
    let pe_off = le32(pe, 0x3c)?;
    if pe.get(pe_off..pe_off.checked_add(4)?)? != b"PE\0\0" {
        return None;
    }
    let dd = match le16(pe, pe_off + 24)? {
        0x20b => pe_off + 24 + 112, // PE32+ data directories
        0x10b => pe_off + 24 + 96,
        _ => return None,
    };
    // index 14, 8 bytes each
    let rva = le32(pe, dd + 14 * 8)?;
    if rva == 0 {
        return None;
    }
    rva_to_off(pe, rva)
}

/// File offset of `rva`, only when the file actually holds that byte.
fn rva_to_off(pe: &[u8], rva: usize) -> Option<usize> {
    let pe_off = le32(pe, 0x3c)?;
    let nsec = le16(pe, pe_off + 6)?;
    let opt = le16(pe, pe_off + 20)?;
    let sec = pe_off + 24 + opt;
    for i in 0..nsec.min(96) {
        let s = sec + i * 40;
        let vsize = le32(pe, s + 8)?;
        let va = le32(pe, s + 12)?;
        let raw_size = le32(pe, s + 16)?;
        let raw = le32(pe, s + 20)?;
        if rva >= va && rva - va < vsize.max(raw_size) {
            // bytes past SizeOfRawData are zero-fill, not file content
            let off = raw.checked_add(rva - va)?;
            return (rva - va < raw_size && off < pe.len()).then_some(off);
        }
    }
    // metadata sometimes sits in the header itself
    (rva < pe.len()).then_some(rva)
}

#[derive(Default)]
pub struct Metadata {
    pub strings: Vec<String>,
    pub types: Vec<String>,
    pub methods: Vec<(String, u32)>,
}

/// Parse a metadata root (`BSJB`).
pub fn parse_metadata(meta: &[u8]) -> Option<Metadata> {
    if meta.len() < 20 || &meta[..4] != b"BSJB" {
        return None;
    }
    let ver_len = le32(meta, 12)?;
    let at = 16usize.checked_add(ver_len)?.checked_add(3)? & !3;
    let streams = le16(meta, at.checked_add(2)?)?;
    let mut at = at + 4;
    let mut strings: &[u8] = &[];
    let mut tables: &[u8] = &[];
    for _ in 0..streams {
        let off = le32(meta, at)?;
        let size = le32(meta, at + 4)?;
        at += 8;
        let name_start = at;
        while at < meta.len() && meta[at] != 0 && at - name_start < 32 {
            at += 1;
        }
        let name = meta.get(name_start..at)?;
        at = (at + 1 + 3) & !3;
        let end = off.saturating_add(size).min(meta.len());
        let body = meta.get(off..end).unwrap_or(&[]);
        match name {
            b"#Strings" => strings = body,
            b"#~" | b"#-" => tables = body,
            _ => {}
        }
    }
    let (types, methods) = Tables::parse(tables)
        .map(|t| t.types_and_methods(strings))
        .unwrap_or_default();
    Some(Metadata { strings: split_strings(strings), types, methods })
}

fn split_strings(heap: &[u8]) -> Vec<String> {
    heap.split(|b| *b == 0)
        .filter(|s| !s.is_empty())
        .filter_map(|s| std::str::from_utf8(s).ok().map(str::to_string))
        .collect()
}

// Table numbers used here (ECMA-335 §II.22).
const MODULE: usize = 0x00;
const TYPEREF: usize = 0x01;
const TYPEDEF: usize = 0x02;
const FIELDPTR: usize = 0x03;
const FIELD: usize = 0x04;
const METHODPTR: usize = 0x05;
const METHODDEF: usize = 0x06;
const PARAM: usize = 0x08;
const TYPESPEC: usize = 0x1B;
const MODULEREF: usize = 0x1A;
const ASSEMBLYREF: usize = 0x23;

struct Tables<'a> {
    data: &'a [u8],
    rows: [usize; 64],
    /// byte offset of table `i` inside `data` (only tables 0..=6 are located)
    start: [usize; METHODDEF + 1],
    str_w: usize,
    guid_w: usize,
    blob_w: usize,
}

impl<'a> Tables<'a> {
    fn parse(data: &'a [u8]) -> Option<Self> {
        let heap_sizes = *data.get(6)?;
        let valid = u64::from_le_bytes(data.get(8..16)?.try_into().ok()?);
        let mut rows = [0usize; 64];
        let mut at = 24;
        for (i, r) in rows.iter_mut().enumerate() {
            if valid & (1u64 << i) != 0 {
                *r = le32(data, at)?;
                at += 4;
            }
        }
        if heap_sizes & 0x40 != 0 {
            at += 4; // extra data dword after the row counts
        }
        let w = |bit: u8| if heap_sizes & bit != 0 { 4 } else { 2 };
        let mut t = Tables { data, rows, start: [0; METHODDEF + 1], str_w: w(1), guid_w: w(2), blob_w: w(4) };
        for i in 0..=METHODDEF {
            t.start[i] = at;
            at = at.checked_add(t.row_size(i).checked_mul(t.rows[i])?)?;
        }
        Some(t)
    }

    fn idx(&self, table: usize) -> usize {
        if self.rows[table] < 1 << 16 { 2 } else { 4 }
    }

    fn coded(&self, tables: &[usize], tag_bits: u32) -> usize {
        let max = tables.iter().map(|t| self.rows[*t]).max().unwrap_or(0);
        if max < 1 << (16 - tag_bits) { 2 } else { 4 }
    }

    fn row_size(&self, table: usize) -> usize {
        let (s, g, b) = (self.str_w, self.guid_w, self.blob_w);
        match table {
            MODULE => 2 + s + 3 * g,
            TYPEREF => self.coded(&[MODULE, MODULEREF, ASSEMBLYREF, TYPEREF], 2) + 2 * s,
            TYPEDEF => 4 + 2 * s + self.coded(&[TYPEDEF, TYPEREF, TYPESPEC], 2) + self.idx(FIELD) + self.idx(METHODDEF),
            FIELDPTR => self.idx(FIELD),
            FIELD => 2 + s + b,
            METHODPTR => self.idx(METHODDEF),
            METHODDEF => 4 + 2 + 2 + s + b + self.idx(PARAM),
            _ => 0,
        }
    }

    fn read(&self, at: usize, width: usize) -> usize {
        if width == 4 { le32(self.data, at) } else { le16(self.data, at) }.unwrap_or(0)
    }

    /// Fully-qualified TypeDef names, and every MethodDef with its owner.
    /// A row past the end of the stream ends the listing instead of failing.
    fn types_and_methods(&self, heap: &[u8]) -> (Vec<String>, Vec<(String, u32)>) {
        let (s, rs) = (self.str_w, self.row_size(TYPEDEF));
        let mut types = Vec::new();
        let mut method_starts = Vec::new();
        for r in 0..self.rows[TYPEDEF] {
            let at = self.start[TYPEDEF] + r * rs;
            if at + rs > self.data.len() {
                break;
            }
            let name = heap_str(heap, self.read(at + 4, s));
            let ns = heap_str(heap, self.read(at + 4 + s, s));
            types.push(if ns.is_empty() { name } else { format!("{ns}.{name}") });
            let ml = at + rs - self.idx(METHODDEF);
            method_starts.push(self.read(ml, self.idx(METHODDEF)));
        }
        // MethodList runs from this type's index to the next type's (1-based).
        let rm = self.row_size(METHODDEF);
        let n_methods = self.rows[METHODDEF];
        let mut methods = Vec::new();
        for (ti, first) in method_starts.iter().enumerate() {
            let last = method_starts.get(ti + 1).copied().unwrap_or(n_methods + 1);
            for m in (*first).max(1)..last.min(n_methods + 1) {
                let at = self.start[METHODDEF] + (m - 1) * rm;
                if at + rm > self.data.len() {
                    return (types, methods);
                }
                let rva = self.read(at, 4) as u32;
                let name = heap_str(heap, self.read(at + 8, s));
                methods.push((format!("{}::{name}", types[ti]), rva));
            }
        }
        (types, methods)
    }
}

fn heap_str(heap: &[u8], idx: usize) -> String {
    let Some(rest) = heap.get(idx..) else { return String::new() };
    let end = rest.iter().position(|b| *b == 0).unwrap_or(rest.len()).min(1024);
    String::from_utf8_lossy(&rest[..end]).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metadata_root_yields_a_type() {
        let meta = sample(false);
        let md = parse_metadata(&meta).unwrap();
        assert!(md.strings.iter().any(|s| s == "Demo"), "{:?}", md.strings);
        assert_eq!(md.types, vec!["Demo.App".to_string()]);
    }

    #[test]
    fn methods_are_attributed_to_their_type() {
        let md = parse_metadata(&sample(true)).unwrap();
        assert_eq!(md.types, vec!["Demo.App".to_string()]);
        assert_eq!(md.methods, vec![("Demo.App::Main".to_string(), 0x2050)]);
    }

    #[test]
    fn rva_in_zero_fill_is_not_a_file_offset() {
        // one section: va 0x1000, vsize 0x10000, raw 0x200 bytes at 0x200
        let mut pe = vec![0u8; 0x400];
        pe[..2].copy_from_slice(b"MZ");
        pe[0x3c] = 0x40;
        pe[0x40..0x44].copy_from_slice(b"PE\0\0");
        pe[0x46] = 1; // NumberOfSections
        let s = 0x40 + 24;
        put32(&mut pe, s + 8, 0x10000);
        put32(&mut pe, s + 12, 0x1000);
        put32(&mut pe, s + 16, 0x200);
        put32(&mut pe, s + 20, 0x200);
        assert_eq!(rva_to_off(&pe, 0x1010), Some(0x210));
        assert_eq!(rva_to_off(&pe, 0x8000), None);
    }

    fn sample(with_method: bool) -> Vec<u8> {
        let strings = b"\0Demo\0App\0Main\0";
        // tables: reserved, ver, heap, res, valid, sorted, rows
        let mut tilde = vec![0u8; 24];
        tilde[4] = 2; // major
        // TypeDef (bit 2), plus MethodDef (bit 6) when asked
        tilde[8] = if with_method { 0x44 } else { 0x04 };
        tilde.extend_from_slice(&1u32.to_le_bytes());
        if with_method {
            tilde.extend_from_slice(&1u32.to_le_bytes());
        }
        // TypeDef: flags, name idx 6 ("App"), ns idx 1 ("Demo"), extends 0, field 1, method 1
        tilde.extend_from_slice(&[0u8, 0, 0, 0, 6, 0, 1, 0, 0, 0, 1, 0, 1, 0]);
        if with_method {
            // MethodDef: rva 0x2050, implflags, flags, name idx 10 ("Main"), sig, params
            tilde.extend_from_slice(&[0x50, 0x20, 0, 0, 0, 0, 0, 0, 10, 0, 0, 0, 1, 0]);
        }
        let mut meta = vec![0u8; 16];
        meta[..4].copy_from_slice(b"BSJB");
        meta[4] = 1;
        meta[6] = 1;
        let mut version = b"v4.0.30319\0".to_vec();
        while version.len() % 4 != 0 {
            version.push(0);
        }
        meta[12..16].copy_from_slice(&(version.len() as u32).to_le_bytes());
        meta.extend_from_slice(&version);
        meta.extend_from_slice(&0u16.to_le_bytes()); // flags
        meta.extend_from_slice(&2u16.to_le_bytes());
        // placeholder stream headers, fill offsets after we know them
        let strings_hdr = meta.len();
        meta.extend_from_slice(&[0u8; 8]);
        meta.extend_from_slice(b"#Strings\0");
        while meta.len() % 4 != 0 {
            meta.push(0);
        }
        let tilde_hdr = meta.len();
        meta.extend_from_slice(&[0u8; 8]);
        meta.extend_from_slice(b"#~\0\0");
        while meta.len() % 4 != 0 {
            meta.push(0);
        }
        let strings_off = meta.len();
        meta.extend_from_slice(strings);
        while meta.len() % 4 != 0 {
            meta.push(0);
        }
        let tilde_off = meta.len();
        meta.extend_from_slice(&tilde);
        put32(&mut meta, strings_hdr, strings_off as u32);
        put32(&mut meta, strings_hdr + 4, strings.len() as u32);
        put32(&mut meta, tilde_hdr, tilde_off as u32);
        put32(&mut meta, tilde_hdr + 4, tilde.len() as u32);
        meta
    }

    fn put32(d: &mut [u8], at: usize, v: u32) {
        d[at..at + 4].copy_from_slice(&v.to_le_bytes());
    }
}
