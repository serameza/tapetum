//! DEX container reader: string pool, type descriptors, methods, classes.
//! Enough to list a Dalvik image. It does not execute bytecode.

pub struct Dex {
    pub strings: Vec<String>,
    pub types: Vec<String>,
    pub methods: Vec<String>,
    pub classes: Vec<String>,
}

pub fn looks_like(path: &str) -> bool {
    let Ok(mut f) = std::fs::File::open(path) else { return false };
    let mut magic = [0u8; 4];
    std::io::Read::read(&mut f, &mut magic).ok() == Some(4) && &magic == b"dex\n"
}

pub fn parse(data: &[u8]) -> Result<Dex, String> {
    if data.len() < 0x70 || &data[..4] != b"dex\n" {
        return Err("not a dex image".into());
    }
    let endian = u32_at(data, 40)?;
    if endian != 0x1234_5678 {
        return Err("dex endian tag is not little-endian".into());
    }
    let string_ids = table(data, 56, 4)?;
    let type_ids = table(data, 64, 4)?;
    let proto_ids = table(data, 72, 12)?;
    let method_ids = table(data, 88, 8)?;
    let class_defs = table(data, 96, 32)?;
    let mut strings = Vec::new();
    // A valid pool decodes each byte of string data once. Ids that all point at
    // one long string would otherwise cost O(ids * length) time and memory.
    let mut budget = data.len();
    for i in 0..string_ids.0 {
        let off = u32_at(data, string_ids.1 + i * 4)? as usize;
        strings.push(read_mutf8(data, off, &mut budget)?);
    }
    let mut types = Vec::new();
    for i in 0..type_ids.0 {
        let idx = u32_at(data, type_ids.1 + i * 4)? as usize;
        types.push(strings.get(idx).cloned().unwrap_or_else(|| format!("type#{idx}")));
    }
    let _ = proto_ids;
    let mut methods = Vec::new();
    for i in 0..method_ids.0 {
        let at = method_ids.1 + i * 8;
        let class_idx = u16_at(data, at)? as usize;
        let name_idx = u32_at(data, at + 4)? as usize;
        let class = types.get(class_idx).map(|s| s.as_str()).unwrap_or("?");
        let name = strings.get(name_idx).map(|s| s.as_str()).unwrap_or("?");
        methods.push(format!("{class}->{name}"));
    }
    let mut classes = Vec::new();
    for i in 0..class_defs.0 {
        let idx = u32_at(data, class_defs.1 + i * 32)? as usize;
        classes.push(types.get(idx).cloned().unwrap_or_else(|| format!("class#{idx}")));
    }
    Ok(Dex { strings, types, methods, classes })
}

/// What one method's bytecode references.
pub struct MethodRefs {
    /// Index into `Dex::methods`.
    pub method: usize,
    /// String indices loaded by `const-string`.
    pub strings: Vec<usize>,
    /// Method indices called by `invoke-*`.
    pub calls: Vec<usize>,
}

/// Length in 16-bit code units of the Dalvik instruction whose first unit
/// is `unit` (payload pseudo-instructions need the units after it).
fn insn_units(insns: &[u16], at: usize) -> Option<usize> {
    let unit = *insns.get(at)?;
    let op = unit & 0xff;
    if op == 0 && unit != 0 {
        // payloads: packed-switch, sparse-switch, fill-array-data
        let size = *insns.get(at + 1)? as usize;
        return match unit {
            0x0100 => Some(size * 2 + 4),
            0x0200 => Some(size * 4 + 2),
            0x0300 => {
                let n = *insns.get(at + 2)? as usize | (*insns.get(at + 3)? as usize) << 16;
                Some((n.checked_mul(size)? + 1) / 2 + 4)
            }
            _ => Some(1),
        };
    }
    Some(match op {
        0x00..=0x01 | 0x04 | 0x07 | 0x0a..=0x12 | 0x1d | 0x1e | 0x21 | 0x27 | 0x28 | 0x3e..=0x43 | 0x73 | 0x79 | 0x7a
        | 0x7b..=0x8f | 0xb0..=0xcf | 0xe3..=0xf9 => 1,
        0x02 | 0x05 | 0x08 | 0x13 | 0x15 | 0x16 | 0x19 | 0x1a | 0x1c | 0x1f | 0x20 | 0x22 | 0x23 | 0x29 | 0x2d..=0x3d
        | 0x44..=0x6d | 0x90..=0xaf | 0xd0..=0xe2 | 0xfe | 0xff => 2,
        0x03 | 0x06 | 0x09 | 0x14 | 0x17 | 0x1b | 0x24..=0x26 | 0x2a..=0x2c | 0x6e..=0x72 | 0x74..=0x78 | 0xfc | 0xfd => 3,
        0xfa | 0xfb => 4,
        0x18 => 5,
        _ => 1,
    })
}

/// String loads and calls of every method with code. Malformed class data
/// or code ends that class's walk; the other classes still count.
pub fn code_refs(data: &[u8]) -> Result<Vec<MethodRefs>, String> {
    let class_defs = table(data, 96, 32)?;
    let mut out = Vec::new();
    for i in 0..class_defs.0 {
        let off = u32_at(data, class_defs.1 + i * 32 + 24)? as usize;
        if off == 0 { continue; }
        let _ = class_methods(data, off, &mut out);
    }
    Ok(out)
}

fn class_methods(data: &[u8], off: usize, out: &mut Vec<MethodRefs>) -> Result<(), String> {
    let mut at = off;
    let mut next = || -> Result<usize, String> { let (v, n) = uleb(data, at)?; at += n; Ok(v) };
    let (sf, inf, dm, vm) = (next()?, next()?, next()?, next()?);
    for _ in 0..(sf + inf) { next()?; next()?; }
    for count in [dm, vm] {
        let mut idx = 0usize;
        for _ in 0..count {
            idx = idx.checked_add(next()?).ok_or("method index overflow")?;
            next()?;
            let code = next()?;
            if code == 0 { continue; }
            let n = u32_at(data, code + 12)? as usize;
            let start = code + 16;
            let bytes = data.get(start..start.checked_add(n.checked_mul(2).ok_or("code size")?).ok_or("code size")?).ok_or("code past the file")?;
            let insns: Vec<u16> = bytes.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
            let mut r = MethodRefs { method: idx, strings: Vec::new(), calls: Vec::new() };
            let mut pc = 0usize;
            while pc < insns.len() {
                let op = insns[pc] & 0xff;
                let arg = |k: usize| insns.get(pc + k).copied().unwrap_or(0) as usize;
                match op {
                    0x1a => r.strings.push(arg(1)),
                    0x1b => r.strings.push(arg(1) | arg(2) << 16),
                    0x6e..=0x72 | 0x74..=0x78 | 0xfa | 0xfb => r.calls.push(arg(1)),
                    _ => {}
                }
                pc += insn_units(&insns, pc).ok_or("truncated instruction")?.max(1);
            }
            out.push(r);
        }
    }
    Ok(())
}

pub fn report(path: &str) -> Result<String, String> {
    let data = std::fs::read(path).map_err(|e| e.to_string())?;
    let dex = parse(&data)?;
    let mut out = String::new();
    out.push_str(&format!("dex strings {}  types {}  methods {}  classes {}\n",
        dex.strings.len(), dex.types.len(), dex.methods.len(), dex.classes.len()));
    for c in &dex.classes {
        out.push_str(&format!("class {c}\n"));
    }
    for m in &dex.methods {
        out.push_str(&format!("method {m}\n"));
    }
    Ok(out)
}

/// What one method's bytecode loads and calls.
#[derive(Clone, Debug, serde::Serialize)]
pub struct MethodBody {
    pub method: String,
    pub loads: Vec<String>,
    pub calls: Vec<String>,
}

/// The methods a text leads to: those that load a string containing it, the
/// calls to methods named like it, and what those methods do.
#[derive(Clone, Debug, Default, serde::Serialize)]
pub struct DexRefs {
    /// Methods with code in the file.
    pub methods_with_code: usize,
    /// (method, the string it loads)
    pub loads: Vec<(String, String)>,
    /// (caller, callee), the callee's name containing the text
    pub calls: Vec<(String, String)>,
    /// The methods whose name contains the text: what they load and call.
    pub bodies: Vec<MethodBody>,
}

/// `text` in a DEX: the strings containing it and the methods named like it,
/// who loads and calls them (`body`: what those methods load and call).
pub fn refs(path: &str, text: &str, body: bool) -> Result<DexRefs, String> {
    let data = std::fs::read(path).map_err(|e| format!("{path}: {e}"))?;
    let dex = parse(&data)?;
    let code = code_refs(&data)?;
    let name = |i: usize| dex.methods.get(i).map(String::as_str).unwrap_or("?");
    let mut out = DexRefs { methods_with_code: code.len(), ..DexRefs::default() };
    for r in &code {
        let caller = name(r.method);
        for &s in &r.strings {
            if let Some(v) = dex.strings.get(s).filter(|v| v.contains(text)) {
                out.loads.push((caller.to_string(), v.chars().take(160).collect()));
            }
        }
        for &c in &r.calls {
            let callee = name(c);
            if callee.contains(text) { out.calls.push((caller.to_string(), callee.to_string())); }
        }
        if body && caller.contains(text) {
            out.bodies.push(MethodBody {
                method: caller.to_string(),
                loads: r.strings.iter().filter_map(|&s| dex.strings.get(s)).map(|v| v.chars().take(160).collect()).collect(),
                calls: r.calls.iter().map(|&c| name(c).to_string()).collect(),
            });
        }
    }
    Ok(out)
}

/// A walk of the call graph from the methods named like `from`.
#[derive(Clone, Debug, Default, serde::Serialize)]
pub struct Reach {
    /// The methods named like `from` that have code.
    pub roots: usize,
    /// Each call into a sink, with the path of calls from a root to it.
    pub sinks: Vec<(String, Vec<String>)>,
    /// Methods reached (with code; overloads merged by name).
    pub reached: usize,
    /// The strings the reached methods load.
    pub strings: std::collections::BTreeSet<String>,
}

/// The methods reached by calls from the methods whose name contains `from`
/// (every DEX together; overloads merged by name: an over-approximation), and
/// each call into a method named like one of `sinks` (network, analytics…),
/// with its call path. A class built on the way runs its methods through
/// virtual calls (`Runnable.run` from an executor, coroutine bodies): all
/// reachable, so its methods are.
pub fn reach(paths: &[&str], from: &str, sinks: &[&str], depth: usize) -> Result<Reach, String> {
    use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
    let (mut calls, mut loads): (HashMap<String, BTreeSet<String>>, HashMap<String, BTreeSet<String>>) = (HashMap::new(), HashMap::new());
    for path in paths {
        let data = std::fs::read(path).map_err(|e| format!("{path}: {e}"))?;
        let dex = parse(&data)?;
        for r in code_refs(&data)? {
            let Some(m) = dex.methods.get(r.method) else { continue };
            let e = calls.entry(m.clone()).or_default();
            for c in r.calls {
                if let Some(n) = dex.methods.get(c) { e.insert(n.clone()); }
            }
            let s = loads.entry(m.clone()).or_default();
            for i in r.strings {
                if let Some(v) = dex.strings.get(i) { s.insert(v.chars().take(100).collect()); }
            }
        }
    }
    let mut by_class: HashMap<&str, Vec<&String>> = HashMap::new();
    for m in calls.keys() {
        if let Some((cls, _)) = m.split_once("->") { by_class.entry(cls).or_default().push(m); }
    }
    let mut parent: HashMap<String, String> = HashMap::new();
    let mut queue: VecDeque<(String, usize)> = calls.keys().filter(|m| m.contains(from)).map(|m| (m.clone(), 0)).collect();
    let mut seen: HashSet<String> = queue.iter().map(|q| q.0.clone()).collect();
    let mut out = Reach { roots: queue.len(), ..Reach::default() };
    while let Some((m, d)) = queue.pop_front() {
        let Some(cs) = calls.get(&m) else { continue };
        for c in cs {
            if sinks.iter().any(|s| c.contains(*s)) {
                let mut path = vec![m.clone()];
                while let Some(p) = parent.get(path.last().unwrap()) { path.push(p.clone()); }
                path.reverse();
                out.sinks.push((c.clone(), path));
            }
            let mut next: Vec<&String> = vec![c];
            if let Some(cls) = c.strip_suffix("-><init>") {
                if let Some(ms) = by_class.get(cls) { next.extend(ms.iter()); }
            }
            for n in next {
                if d < depth && calls.contains_key(n.as_str()) && seen.insert(n.clone()) {
                    parent.insert(n.clone(), m.clone());
                    queue.push_back((n.clone(), d + 1));
                }
            }
        }
    }
    out.reached = seen.len();
    for m in &seen {
        if let Some(s) = loads.get(m) { out.strings.extend(s.iter().cloned()); }
    }
    Ok(out)
}

/// `(count, offset)` of an id table whose items are `item` bytes, checked to
/// lie inside the file before any item is read.
fn table(data: &[u8], at: usize, item: usize) -> Result<(usize, usize), String> {
    let (n, off) = (u32_at(data, at)? as usize, u32_at(data, at + 4)? as usize);
    let end = n.checked_mul(item).and_then(|len| len.checked_add(off));
    match end {
        Some(end) if n == 0 || end <= data.len() => Ok((n, off)),
        _ => Err(format!("dex table at header {at:#x} ({n} items at {off:#x}) runs past the file")),
    }
}

fn u16_at(data: &[u8], at: usize) -> Result<u16, String> {
    let b = data.get(at..at + 2).ok_or("truncated dex")?;
    Ok(u16::from_le_bytes([b[0], b[1]]))
}

fn u32_at(data: &[u8], at: usize) -> Result<u32, String> {
    let b = data.get(at..at + 4).ok_or("truncated dex")?;
    Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

/// Decode a `string_data_item`: uleb128 UTF-16 length, then MUTF-8 (NUL as
/// `C0 80`, supplementary characters as two 3-byte surrogates), NUL-terminated.
/// Ill-formed sequences become U+FFFD. Every byte read is taken from `budget`.
fn read_mutf8(data: &[u8], off: usize, budget: &mut usize) -> Result<String, String> {
    let (n, used) = uleb(data, off)?;
    let mut at = off.checked_add(used).ok_or("dex string offset overflow")?;
    let mut units: Vec<u16> = Vec::new();
    let mut byte = |at: &mut usize| -> Result<u8, String> {
        if *budget == 0 {
            return Err("dex string pool decodes more bytes than the file holds".into());
        }
        *budget -= 1;
        let b = *data.get(*at).ok_or("truncated dex string")?;
        *at += 1;
        Ok(b)
    };
    while units.len() < n {
        let b = byte(&mut at)?;
        let unit = match b {
            0 => break,
            0x01..=0x7f => b as u16,
            0xc0..=0xdf => {
                let c = byte(&mut at)?;
                if c & 0xc0 != 0x80 { 0xfffd } else { (u16::from(b & 0x1f) << 6) | u16::from(c & 0x3f) }
            }
            0xe0..=0xef => {
                let (c, d) = (byte(&mut at)?, byte(&mut at)?);
                if c & 0xc0 != 0x80 || d & 0xc0 != 0x80 {
                    0xfffd
                } else {
                    (u16::from(b & 0x0f) << 12) | (u16::from(c & 0x3f) << 6) | u16::from(d & 0x3f)
                }
            }
            _ => 0xfffd,
        };
        units.push(unit);
    }
    Ok(String::from_utf16_lossy(&units))
}

fn uleb(data: &[u8], off: usize) -> Result<(usize, usize), String> {
    let mut v = 0usize;
    let mut shift = 0;
    for i in 0..5 {
        let b = *data.get(off + i).ok_or("truncated uleb")?;
        v |= ((b & 0x7f) as usize) << shift;
        if b & 0x80 == 0 {
            return Ok((v, i + 1));
        }
        shift += 7;
    }
    Err("uleb too long".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_class_and_method() {
        let mut d = vec![0u8; 0xD0];
        d[..8].copy_from_slice(b"dex\n035\0");
        let file_len = d.len() as u32;
        put32(&mut d, 32, file_len);
        put32(&mut d, 36, 0x70);
        put32(&mut d, 40, 0x1234_5678);
        put32(&mut d, 56, 2); // string_ids_size
        put32(&mut d, 60, 0x70);
        put32(&mut d, 64, 1); // type_ids_size
        put32(&mut d, 68, 0x78);
        put32(&mut d, 88, 1); // method_ids_size
        put32(&mut d, 92, 0x7C);
        put32(&mut d, 96, 1); // class_defs_size
        put32(&mut d, 100, 0x84);
        put32(&mut d, 0x70, 0xB0); // string 0
        put32(&mut d, 0x74, 0xB8); // string 1
        put32(&mut d, 0x78, 0); // type 0 -> string 0
        // method: class 0, proto 0, name 1
        d[0x7C] = 0;
        d[0x7D] = 0;
        d[0x7E] = 0;
        d[0x7F] = 0;
        put32(&mut d, 0x80, 1);
        put32(&mut d, 0x84, 0); // class_idx
        d[0xB0] = 5;
        d[0xB1..0xB6].copy_from_slice(b"LFoo;");
        d[0xB8] = 3;
        d[0xB9..0xBC].copy_from_slice(b"foo");
        let dex = parse(&d).unwrap();
        assert_eq!(dex.classes, vec!["LFoo;".to_string()]);
        assert_eq!(dex.methods, vec!["LFoo;->foo".to_string()]);
        assert!(dex.strings.iter().any(|s| s == "foo"));
    }

    #[test]
    fn code_refs_find_string_loads_and_calls() {
        // the one_class_and_method image, plus class data and code:
        // const-string v0, "foo"; invoke-static foo(); return-void; then a
        // packed-switch payload of one entry
        let mut d = vec![0u8; 0x140];
        d[..8].copy_from_slice(b"dex\n035\0");
        put32(&mut d, 40, 0x1234_5678);
        put32(&mut d, 56, 2);
        put32(&mut d, 60, 0x70);
        put32(&mut d, 64, 1);
        put32(&mut d, 68, 0x78);
        put32(&mut d, 88, 1);
        put32(&mut d, 92, 0x7C);
        put32(&mut d, 96, 1);
        put32(&mut d, 100, 0x84);
        put32(&mut d, 0x70, 0xB0);
        put32(&mut d, 0x74, 0xB8);
        put32(&mut d, 0x80, 1);
        put32(&mut d, 0x84 + 24, 0xC0); // class_data_off
        d[0xB0] = 5;
        d[0xB1..0xB6].copy_from_slice(b"LFoo;");
        d[0xB8] = 3;
        d[0xB9..0xBC].copy_from_slice(b"foo");
        // class data: 0 static, 0 instance fields, 1 direct, 0 virtual method;
        // method 0, public, code at 0xD0 (uleb D0 01)
        d[0xC0..0xC7].copy_from_slice(&[0, 0, 1, 0, 0, 1, 0xD0]);
        d[0xC7] = 0x01;
        let insns: [u16; 12] = [0x001a, 0x0001, 0x0071, 0x0000, 0x0000, 0x000e, 0x0100, 0x0001, 0, 0, 0, 0];
        put32(&mut d, 0xD0 + 12, insns.len() as u32);
        for (k, u) in insns.iter().enumerate() { d[0xE0 + 2 * k..0xE2 + 2 * k].copy_from_slice(&u.to_le_bytes()); }
        let refs = code_refs(&d).unwrap();
        assert_eq!(refs.len(), 1);
        assert_eq!(refs[0].strings, vec![1]);
        assert_eq!(refs[0].calls, vec![0]);
        // a payload is skipped whole, not read as instructions
        assert_eq!(insn_units(&insns, 6), Some(6));
    }

    fn header(len: usize) -> Vec<u8> {
        let mut d = vec![0u8; len];
        d[..8].copy_from_slice(b"dex\n035\0");
        put32(&mut d, 40, 0x1234_5678);
        d
    }

    #[test]
    fn mutf8_decodes_nul_bmp_and_surrogate_pairs() {
        let mut d = header(0x100);
        put32(&mut d, 56, 1);
        put32(&mut d, 60, 0x70);
        put32(&mut d, 0x70, 0x80);
        // "é" C3 A9, encoded NUL C0 80, U+1F600 as surrogates ED A0 BD ED B8 80
        let s = [5u8, 0xC3, 0xA9, 0xC0, 0x80, 0xED, 0xA0, 0xBD, 0xED, 0xB8, 0x80, 0x41, 0];
        d[0x80..0x80 + s.len()].copy_from_slice(&s);
        assert_eq!(parse(&d).unwrap().strings, vec!["é\0😀A".to_string()]);
    }

    #[test]
    fn hostile_tables_fail_fast() {
        // 10 000 ids all pointing at one 40 000-byte string without NUL
        let ids = 10_000usize;
        let mut d = header(0x70 + ids * 4 + 40_005);
        put32(&mut d, 56, ids as u32);
        put32(&mut d, 60, 0x70);
        let s = 0x70 + ids * 4;
        for i in 0..ids {
            put32(&mut d, 0x70 + i * 4, s as u32);
        }
        d[s..s + 3].copy_from_slice(&[0xc0, 0xb8, 0x02]); // uleb 40 000
        d[s + 3..].fill(b'a');
        let t = std::time::Instant::now();
        assert!(parse(&d).is_err());
        assert!(t.elapsed().as_secs() < 2);
        // a table that claims more items than the file holds
        let mut d = header(0x100);
        put32(&mut d, 88, u32::MAX);
        put32(&mut d, 92, 0x70);
        assert!(parse(&d).err().unwrap().contains("past the file"));
    }

    fn put32(d: &mut [u8], at: usize, v: u32) {
        d[at..at + 4].copy_from_slice(&v.to_le_bytes());
    }
}
