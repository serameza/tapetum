//! Extended symbol sources: PDB (MSVC), DWARF (ELF), and C++/Rust demangling.
//! Every entry point swallows parse errors and returns empty results — these
//! are best-effort enrichments, never hard failures.

/// Public symbols from a PDB file: (RVA, name). Empty on any parse failure.
pub fn load_pdb_symbols(pdb_path: &str) -> Vec<(u64, String)> {
    use fallible_iterator::FallibleIterator;
    let run = || -> Option<Vec<(u64, String)>> {
        let mut file = std::fs::File::open(pdb_path).ok()?;
        let mut pdb = pdb::PDB::open(&mut file).ok()?;
        let address_map = pdb.address_map().ok()?;
        let mut out = Vec::new();
        let symbol_table = pdb.global_symbols().ok()?;
        let mut iter = symbol_table.iter();
        while let Some(symbol) = iter.next().ok()? {
            if let Ok(pdb::SymbolData::Public(pub_sym)) = symbol.parse() {
                if let Some(rva) = pub_sym.offset.to_rva(&address_map) {
                    out.push((rva.0 as u64, pub_sym.name.to_string().into_owned()));
                }
            }
        }
        Some(out)
    };
    run().unwrap_or_default()
}

/// Function DIEs from DWARF debug_info in an ELF: (VA, name) via DW_AT_low_pc.
pub fn dwarf_symbols(path: &str) -> Vec<(u64, String)> {
    let run = || -> Option<Vec<(u64, String)>> {
        let file = std::fs::read(path).ok()?;
        let obj = object::File::parse(&*file).ok()?;
        use object::Object as _;
        let endian = if obj.endianness() == object::Endianness::Little {
            gimli::RunTimeEndian::Little
        } else {
            gimli::RunTimeEndian::Big
        };
        use object::ObjectSection as _;
        let load_section = |id: gimli::SectionId| -> Result<
            gimli::EndianSlice<'_, gimli::RunTimeEndian>,
            gimli::Error,
        > {
            let data = obj
                .section_by_name(id.name())
                .map(|s| s.data().unwrap_or(&[][..]))
                .unwrap_or(&[][..]);
            Ok(gimli::EndianSlice::new(data, endian))
        };
        let dwarf: gimli::Dwarf<gimli::EndianSlice<'_, gimli::RunTimeEndian>> =
            gimli::Dwarf::load(&load_section).ok()?;
        let mut units = dwarf.units();
        let mut out = Vec::new();
        while let Some(header) = units.next().ok()? {
            let unit = match dwarf.unit(header) {
                Ok(u) => u,
                Err(_) => continue,
            };
            let mut entries = unit.entries();
            while let Ok(Some(entry)) = entries.next_dfs() {
                if entry.tag() != gimli::DW_TAG_subprogram {
                    continue;
                }
                let low = match entry.attr_value(gimli::DW_AT_low_pc) {
                    Some(gimli::AttributeValue::Addr(a)) => a,
                    _ => continue,
                };
                let name: String = entry
                    .attr(gimli::DW_AT_name)
                    .and_then(|n| n.string_value(&dwarf.debug_str))
                    .and_then(|r| r.to_string().ok().map(|s: &str| s.to_string()))
                    .unwrap_or_default();
                if name.is_empty() {
                    continue;
                }
                out.push((low, name));
            }
        }
        Some(out)
    };
    run().unwrap_or_default()
}

/// Best-effort demangle: GNU C++ (`_Z...`) via cpp_demangle, Rust (legacy
/// `_ZN` and v0 `_R`) via rustc-demangle with the codegen hash stripped.
/// Returns None when the name is not mangled.
pub fn demangle(name: &str) -> Option<String> {
    if name.starts_with("_Z") || name.starts_with("__Z") {
        for candidate in [name.trim_start_matches('_'), name] {
            if let Ok(sym) = cpp_demangle::Symbol::new(candidate) {
                if let Ok(d) = sym.demangle() {
                    if d != name && !d.is_empty() {
                        return Some(d);
                    }
                }
            }
        }
    }
    if name.starts_with("_ZN") || name.starts_with("_R") {
        let d = rustc_demangle::demangle(name).to_string();
        if d != name {
            // strip the trailing " ::h<hash>" (E-based legacy keeps ::h...)
            let trimmed = match d.find(" ::h") {
                Some(i) => d[..i].to_string(),
                None => d,
            };
            return Some(trimmed);
        }
    }
    if name.starts_with('?') {
        if let Some(d) = demangle_msvc(name) {
            return Some(d);
        }
    }
    if let Some(d) = demangle_swift(name) {
        return Some(d);
    }
    None
}

/// Swift 5 subset: length-prefixed identifiers after `$s` / `_$s`.
/// `F` ends a function, `V`/`C`/`O` a nominal type. Known types are `y`, `Si`,
/// `SS`, and `Sb`. This is not the full Swift demangler.
fn demangle_swift(name: &str) -> Option<String> {
    let mut rest = name;
    for prefix in ["_$s", "$s", "_$S", "$S"] {
        if let Some(body) = name.strip_prefix(prefix) {
            rest = body;
            break;
        }
    }
    if std::ptr::eq(rest, name) {
        return None;
    }
    let bytes = rest.as_bytes();
    let mut i = 0;
    let mut parts = Vec::new();
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        let start = i;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        let n: usize = std::str::from_utf8(&bytes[start..i]).ok()?.parse().ok()?;
        if n == 0 || i + n > bytes.len() {
            return None;
        }
        let ident = std::str::from_utf8(&bytes[i..i + n]).ok()?;
        if !ident.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_') {
            return None;
        }
        parts.push(ident.to_string());
        i += n;
    }
    if parts.is_empty() {
        return None;
    }
    let tail = std::str::from_utf8(&bytes[i..]).ok()?;
    swift_suffix(&parts, tail)
}

fn swift_suffix(parts: &[String], tail: &str) -> Option<String> {
    let qual = parts.join(".");
    if matches!(tail, "" | "V" | "C" | "O") {
        return Some(qual);
    }
    let mut rest = tail;
    let mut types = Vec::new();
    loop {
        if rest.is_empty() || rest.starts_with('F') {
            break;
        }
        if let Some(r) = rest.strip_prefix("SS") {
            types.push("Swift.String".to_string());
            rest = r;
        } else if let Some(r) = rest.strip_prefix("Si") {
            types.push("Swift.Int".to_string());
            rest = r;
        } else if let Some(r) = rest.strip_prefix("Sb") {
            types.push("Swift.Bool".to_string());
            rest = r;
        } else if let Some(r) = rest.strip_prefix('y') {
            types.push("()".to_string());
            rest = r;
        } else {
            return None;
        }
    }
    if rest != "F" || types.is_empty() {
        return None;
    }
    let ret = types.last()?.clone();
    let params = &types[..types.len() - 1];
    let args = if params.is_empty() || params == ["()"] {
        String::new()
    } else {
        params.join(", ")
    };
    Some(format!("{qual}({args}) -> {ret}"))
}

// Minimal MSVC mangling decoder: `?name@@<qualifiers>@...` — we recover the
// identifier, member scope (<len>@<class> segments) and access for the
// common function forms. Full type decoding is out of scope.

fn demangle_msvc(name: &str) -> Option<String> {
    let rest = name.strip_prefix('?')?;
    // A bare "?" is not a mangled name.
    if rest.is_empty() {
        return None;
    }
    let end = rest.find("@@")?;
    let head = &rest[..end];
    let after = &rest[end + 2..];
    // `?name@Scope1@Scope2@@` -> Scope2::Scope1::name. Split on '@': the
    // first segment is the identifier, the following ones are scopes from
    // innermost to outermost (rendered reversed). Bail on special segments.
    let mut parts = head.split('@');
    let ident = parts.next()?;
    if ident.is_empty() {
        return None;
    }
    let mut scopes: Vec<&str> = Vec::new();
    for s in parts {
        if s.is_empty() || s.starts_with('?') || s.starts_with('$') || !s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            // template/special segment: keep the plain rendering of what we have
            break;
        }
        scopes.push(s);
    }
    let kind = after.chars().next()?;
    let is_function = kind == 'Y' || kind.is_ascii_digit() || kind == 'Q' || kind == 'A';
    if !is_function {
        return None;
    }
    let scope = match kind {
        // member functions: this-pointer variants (Q..Y) are public;
        // 'Y' alone is a free function and gets no access prefix.
        'E' | 'F' | 'Q' | 'R' => "public: ",
        'C' | 'D' | 'I' | 'J' => "protected: ",
        'A' | 'B' | 'M' | 'N' => "private: ",
        _ => "",
    };
    let mut qualified = String::new();
    for s in scopes.iter().rev() {
        qualified.push_str(s);
        qualified.push_str("::");
    }
    qualified.push_str(ident);
    Some(format!("{scope}{qualified}(...)"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn demangles_rust_and_cpp() {        let r = demangle("_ZN4test3foo17h0123456789abcdefE").unwrap();
        assert!(r.contains("test::foo"), "{r}");
        let c = demangle("_ZN3foo3barEv").unwrap();
        assert!(c.contains("foo::bar"), "{c}");
        assert!(demangle("plain_name").is_none());
        assert_eq!(demangle("$s4main3fooyyF").as_deref(), Some("main.foo() -> ()"));
        assert_eq!(demangle("$s10Foundation3URLV").as_deref(), Some("Foundation.URL"));
        assert_eq!(demangle("_$s10Foundation3URLC").as_deref(), Some("Foundation.URL"));
    }

    #[test]
    fn pdb_and_dwarf_graceful_on_garbage() {
        assert!(load_pdb_symbols("Z:/does/not/exist.pdb").is_empty());
        assert!(dwarf_symbols("Z:/does/not/exist").is_empty());
    }

    /// Audit M1 regression: MSVC member rendering and degenerate inputs.
    #[test]
    fn demangles_msvc_members() {
        let m = demangle("?bar@MyClass@@QEAAHXZ").unwrap();
        assert_eq!(m, "public: MyClass::bar(...)");
        let f = demangle("?foo@@YAXXZ").unwrap();
        assert!(f.starts_with("foo("), "{f}");
        // nested scopes render outermost-first
        let n = demangle("?baz@Inner@Outer@@AEAAHH@Z").unwrap();
        assert!(n.contains("Outer::Inner::baz"), "{n}");
        // degenerate inputs are not mangled names
        assert!(demangle("?").is_none());
        assert!(demangle("?@@YAXXZ").is_none());
        assert!(demangle("plain").is_none());
    }
}
