//! Versioned JSON analysis snapshots, keyed by input hash and engine sources.
use crate::{analysis::Analysis, image::Image};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::path::Path;
use std::io::Write;

fn hash(bytes: &[u8]) -> String { format!("{:x}", Sha256::digest(bytes)) }
fn body_fingerprint(v: &Value) -> String {
    let body = json!({
        "functions": &v["functions"],
        "code_refs": &v["code_refs"],
        "data_refs": &v["data_refs"],
        "strings": &v["strings"],
        "limitations": &v["limitations"],
    });
    hash(&serde_json::to_vec(&body).unwrap_or_default())
}
fn engine_id() -> String {
    hash(concat!(include_str!("analysis.rs"), include_str!("image.rs"), include_str!("loaders.rs"),
        include_str!("report.rs"), include_str!("../Cargo.toml"), include_str!("../../Cargo.lock")).as_bytes())
}

/// All addresses in the public JSON are hex strings, preserving 64-bit precision.
pub fn analyze(img: &Image) -> Result<Value, String> {
    let an = Analysis::try_run(img)?;
    let functions: Vec<_> = an.functions.iter().map(|f| json!({
        "address": format!("{:#x}", f.va), "end": format!("{:#x}", f.end),
        "name": img.name_at(f.va),
        "code_bytes": f.code_size(), "span_bytes": f.end - f.va,
        "from_entry": f.from_entry, "from_call": f.from_call, "from_metadata": f.from_metadata,
        "incomplete": f.incomplete,
        "blocks": f.blocks.iter().map(|b| json!({"start": format!("{:#x}", b.start), "end": format!("{:#x}", b.end),
            "successors": b.successors.iter().map(|v| format!("{v:#x}")).collect::<Vec<_>>(), "unresolved_indirect": b.indirect})).collect::<Vec<_>>()
    })).collect();
    let code_refs: Vec<_> = an.code_refs.iter().flat_map(|(target, refs)| refs.iter().map(move |(source, kind)| json!({
        "source": format!("{source:#x}"), "target": format!("{target:#x}"), "kind": format!("{kind:?}").to_lowercase()
    }))).collect();
    let data_refs: Vec<_> = an.data_refs.iter().flat_map(|(target, refs)| refs.iter().map(move |source| json!({
        "source": format!("{source:#x}"), "target": format!("{target:#x}")
    }))).collect();
    let mut report = json!({"schema_version": 1, "engine_id": engine_id(), "sha256": hash(&img.data),
        "path": img.path, "architecture": img.arch(), "bitness": img.bitness(),
        "image_base": format!("{:#x}", img.image_base), "entry": format!("{:#x}", img.entry),
        "functions": functions, "code_refs": code_refs, "data_refs": data_refs,
        "strings": an.strings.iter().map(|s| json!({"address": format!("{:#x}", s.va), "text": s.text, "utf16": s.utf16})).collect::<Vec<_>>(),
        "limitations": ["Direct x86/x64 analysis; speculative linear-sweep references can contain false positives.",
            "Indirect targets, SSA and inferred types are not implemented. Annotations remain in .rsym/.rstype."]});
    if let Some(gaps) = an.gaps_left_note() {
        if let Some(limitations) = report["limitations"].as_array_mut() { limitations.push(json!(gaps)); }
    }
    report["analysis_sha256"] = json!(body_fingerprint(&report));
    Ok(report)
}

pub fn analyze_cached(img: &Image, cache: Option<&str>) -> Result<Value, String> {
    if let Some(path) = cache {
        // Malformed/stale snapshots are rebuilt, never used as analysis truth.
        if let Ok(bytes) = crate::image::read_binary(path) {
            if let Ok(mut v) = serde_json::from_slice::<Value>(&bytes) {
                if v["schema_version"] == 1 && v["engine_id"] == engine_id() && v["sha256"] == hash(&img.data)
                    && v["architecture"] == img.arch() && v["image_base"] == format!("{:#x}", img.image_base)
                    && v["entry"] == format!("{:#x}", img.entry) && v["functions"].is_array()
                    && v["analysis_sha256"] == body_fingerprint(&v) {
                    v["path"] = json!(img.path);
                    return Ok(v);
                }
            }
        }
    }
    let report = analyze(img)?;
    if let Some(path) = cache { write_atomic(Path::new(path), &serde_json::to_vec_pretty(&report).map_err(|e| e.to_string())?)?; }
    Ok(report)
}

/// Atomic replacement on the same filesystem; never delete the previous file first.
pub fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), String> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQUENCE: AtomicU64 = AtomicU64::new(0);
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
    let temp = parent.join(format!(".rea-{}-{}.tmp", std::process::id(), SEQUENCE.fetch_add(1, Ordering::Relaxed)));
    let result = (|| {
        let mut file = std::fs::OpenOptions::new().write(true).create_new(true).open(&temp).map_err(|e| e.to_string())?;
        file.write_all(bytes).and_then(|_| file.sync_all()).map_err(|e| e.to_string())?;
        drop(file);
        #[cfg(not(windows))]
        std::fs::rename(&temp, path).map_err(|e| e.to_string())?;
        #[cfg(windows)]
        {
            use std::os::windows::ffi::OsStrExt;
            use windows_sys::Win32::Storage::FileSystem::{MoveFileExW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH};
            let from: Vec<u16> = temp.as_os_str().encode_wide().chain(Some(0)).collect();
            let to: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
            if unsafe { MoveFileExW(from.as_ptr(), to.as_ptr(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) } == 0 {
                return Err(std::io::Error::last_os_error().to_string());
            }
        }
        Ok(())
    })();
    if result.is_err() { let _ = std::fs::remove_file(&temp); }
    result
}
