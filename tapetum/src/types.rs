//! Persistent function signatures and named types, stored beside the target
//! as `<binary>.rstype`.
//!
//! ```text
//! FN<TAB><va><TAB><ret><TAB><name><TAB>arg:type,arg:type
//! TY<TAB><name><TAB><struct|enum|typedef><TAB>field:type,field:type
//! ```
//!
//! A signature renders as `int main(int argc, char** argv)`.

use std::collections::BTreeMap;
use std::path::PathBuf;

#[derive(Clone, Debug)]
struct FnSig {
    ret: String,
    name: String,
    args: Vec<String>,
}

#[derive(Clone, Debug)]
struct Ty {
    kind: String,
    fields: String,
}

pub struct TypeStore {
    fns: BTreeMap<u64, FnSig>,
    tys: BTreeMap<String, Ty>,
    path: PathBuf,
}

impl TypeStore {
    pub fn load(image_path: &str) -> TypeStore {
        let mut p = PathBuf::from(image_path);
        p.set_extension("rstype");
        let mut fns = BTreeMap::new();
        let mut tys = BTreeMap::new();
        if let Ok(text) = std::fs::read_to_string(&p) {
            for line in text.lines() {
                if let Some(rest) = line.strip_prefix("FN\t") {
                    let mut it = rest.splitn(4, '\t');
                    let (Some(va), Some(ret), Some(name)) = (it.next(), it.next(), it.next()) else {
                        continue;
                    };
                    let Ok(va) = va.parse::<u64>() else { continue };
                    let args = it.next().unwrap_or("");
                    let args = if args.is_empty() {
                        Vec::new()
                    } else {
                        args.split(',').map(|s| s.to_string()).collect()
                    };
                    fns.insert(va, FnSig { ret: ret.to_string(), name: name.to_string(), args });
                } else if let Some(rest) = line.strip_prefix("TY\t") {
                    let mut it = rest.splitn(3, '\t');
                    let (Some(name), Some(kind)) = (it.next(), it.next()) else { continue };
                    tys.insert(
                        name.to_string(),
                        Ty { kind: kind.to_string(), fields: it.next().unwrap_or("").to_string() },
                    );
                }
            }
        }
        TypeStore { fns, tys, path: p }
    }

    fn persist(&self) -> Result<(), String> {
        let mut text = String::new();
        for (va, f) in &self.fns {
            let args = f.args.join(",");
            text.push_str(&format!("FN\t{va}\t{}\t{}\t{args}\n", clean(&f.ret), clean(&f.name)));
        }
        for (name, t) in &self.tys {
            text.push_str(&format!(
                "TY\t{}\t{}\t{}\n",
                clean(name),
                clean(&t.kind),
                clean(&t.fields)
            ));
        }
        std::fs::write(&self.path, text).map_err(|e| e.to_string())
    }

    pub fn set_fn_sig(&mut self, va: u64, ret: &str, name: &str, args: &[String]) -> Result<(), String> {
        self.fns.insert(
            va,
            FnSig {
                ret: ret.to_string(),
                name: name.to_string(),
                args: args.to_vec(),
            },
        );
        self.persist()
    }

    pub fn set_type(&mut self, name: &str, kind: &str, fields: &str) -> Result<(), String> {
        self.tys.insert(
            name.to_string(),
            Ty { kind: kind.to_string(), fields: fields.to_string() },
        );
        self.persist()
    }

    /// `int main(int argc, char** argv)`, or `None` when no signature is stored.
    pub fn fn_sig(&self, va: u64) -> Option<String> {
        let f = self.fns.get(&va)?;
        let args = f.args.iter().map(|a| render_arg(a)).collect::<Vec<_>>().join(", ");
        Some(format!("{} {}({args})", f.ret, f.name))
    }

    pub fn type_of(&self, name: &str) -> Option<String> {
        let t = self.tys.get(name)?;
        Some(format!("{} {name} {{ {} }}", t.kind, t.fields))
    }

    /// The functions given a signature: their address and name.
    pub fn named(&self) -> impl Iterator<Item = (u64, &str)> {
        self.fns.iter().map(|(va, f)| (*va, f.name.as_str()))
    }

    /// The signatures as C declarations (`int main(int argc, char** argv)`),
    /// by address.
    pub fn decls(&self) -> Vec<(u64, String)> {
        self.fns.iter().filter_map(|(va, _)| self.fn_sig(*va).map(|d| (*va, d))).collect()
    }

    pub fn all(&self) -> Vec<String> {
        let mut out = Vec::new();
        for va in self.fns.keys() {
            if let Some(s) = self.fn_sig(*va) {
                out.push(format!("{va:#x}  {s}"));
            }
        }
        for name in self.tys.keys() {
            if let Some(s) = self.type_of(name) {
                out.push(s);
            }
        }
        out
    }
}

fn render_arg(a: &str) -> String {
    match a.split_once(':') {
        Some((name, ty)) if !name.is_empty() && !ty.is_empty() => format!("{ty} {name}"),
        _ => a.to_string(),
    }
}

fn clean(s: &str) -> String {
    s.replace(['\n', '\r', '\t'], " ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signature_roundtrip_renders_c() {
        let dir = std::env::temp_dir().join(format!("tapetum-types-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let bin = dir.join("sample.bin");
        std::fs::write(&bin, b"x").unwrap();
        let path = bin.to_str().unwrap();
        let mut ts = TypeStore::load(path);
        ts.set_fn_sig(
            0x1400017b0,
            "int",
            "main",
            &["argc:int".into(), "argv:char**".into()],
        )
        .unwrap();
        ts.set_type("FILE", "struct", "fd:int,name:char*").unwrap();
        assert_eq!(
            ts.fn_sig(0x1400017b0).as_deref(),
            Some("int main(int argc, char** argv)")
        );
        let again = TypeStore::load(path);
        assert_eq!(
            again.fn_sig(0x1400017b0).as_deref(),
            Some("int main(int argc, char** argv)")
        );
        assert_eq!(
            again.type_of("FILE").as_deref(),
            Some("struct FILE { fd:int,name:char* }")
        );
        let _ = std::fs::remove_file(bin.with_extension("rstype"));
        let _ = std::fs::remove_file(&bin);
        let _ = std::fs::remove_dir(&dir);
    }
}
