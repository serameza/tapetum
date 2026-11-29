//! Plugins. A built-in set ships in the binary. An external plugin is a Rhai
//! file whose first comment is `// rea-plugin: name`. `tapetum plugins` lists
//! both. `tapetum plugin <bin> <file.rhai>` runs one file through the script engine.

use crate::image::Image;
use crate::script;
use std::path::{Path, PathBuf};

pub fn builtin_names() -> &'static [&'static str] {
    &["section-count", "export-count"]
}

pub fn run_builtin(img: &Image, name: &str) -> Option<String> {
    match name {
        "section-count" => Some(img.sections.len().to_string()),
        "export-count" => Some(img.exports.len().to_string()),
        _ => None,
    }
}

pub fn manifest_name(text: &str) -> Option<String> {
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if let Some(rest) = line.strip_prefix("// rea-plugin:") {
            let name = rest.trim();
            if name.is_empty() {
                return None;
            }
            return Some(name.to_string());
        }
        return None;
    }
    None
}

pub fn discover() -> Vec<PathBuf> {
    let mut out = Vec::new();
    for dir in candidate_dirs() {
        let Ok(rd) = std::fs::read_dir(&dir) else { continue };
        for ent in rd.flatten() {
            let p = ent.path();
            if p.extension().and_then(|e| e.to_str()) == Some("rhai") {
                out.push(p);
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

fn candidate_dirs() -> Vec<PathBuf> {
    let mut v = vec![PathBuf::from("plugins"), PathBuf::from("tapetum/plugins")];
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            v.push(dir.join("plugins"));
        }
    }
    v
}

pub fn describe() -> String {
    let mut out = String::from("builtin:\n");
    for n in builtin_names() {
        out.push_str(&format!("  {n}\n"));
    }
    out.push_str("files:\n");
    let files = discover();
    if files.is_empty() {
        out.push_str("  (none)\n");
    }
    for p in &files {
        let name = std::fs::read_to_string(p).ok().and_then(|t| manifest_name(&t));
        match name {
            Some(n) => out.push_str(&format!("  {n}  {}\n", p.display())),
            None => out.push_str(&format!("  {}  (no manifest)\n", p.display())),
        }
    }
    out
}

pub fn run_file(img: &Image, path: &Path) -> Result<String, String> {
    let text = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
    if manifest_name(&text).is_none() {
        return Err("plugin file needs a // rea-plugin: name comment".into());
    }
    script::run_script(img, path.to_str().ok_or("path")?).map(|v| v.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manifest_and_builtin() {
        assert_eq!(manifest_name("// rea-plugin: section-count\nsections().len()\n").as_deref(), Some("section-count"));
        assert!(manifest_name("sections().len()\n").is_none());
        let img = Image {
            path: "t".into(),
            image_base: 0,
            entry: 0,
            sections: vec![crate::image::Section {
                name: ".t".into(),
                va_start: 0,
                va_end: 1,
                executable: true,
                file_offset: 0,
            }],
            exports: vec![(0, "a".into())],
            imports: Vec::new(),
            data: vec![0],
            mapped: vec![0],
            architecture: None,
            is_pe: false, symbols: Vec::new(),
        };
        assert_eq!(run_builtin(&img, "section-count").as_deref(), Some("1"));
        assert_eq!(run_builtin(&img, "export-count").as_deref(), Some("1"));
    }
}
