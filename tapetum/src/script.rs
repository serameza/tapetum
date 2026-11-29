//! Rhai scripts over a loaded image.
//!
//! Registered names: `image_path`, `base`, `entry`, `arch`, `bitness`,
//! `sections`, `functions`, `strings`, `find_pattern`, `xrefs_to`,
//! `read_u8` / `read_u32` / `read_u64`, `demangle`, `rename`, `comment`,
//! `jump_tables`. `eval_file` returns the last expression.
//!
//! The analysis cache is `Arc<Mutex<Option<Analysis>>>`. Rhai requires the
//! registered closures to be `Send + Sync`, so this is the shared lazy cache
//! in a form those closures can capture.

use crate::analysis::Analysis;
use crate::image::Image;
use crate::jumptable;
use crate::search;
use crate::symbols::Symbols;
use crate::symbols_ext;
use rhai::{Array, Dynamic, Engine, Map};
use std::sync::{Arc, Mutex};

pub fn run_script(img: &Image, path: &str) -> Result<Dynamic, String> {
    let img = Arc::new(img.clone());
    let cache: Arc<Mutex<Option<Analysis>>> = Arc::new(Mutex::new(None));
    let mut engine = Engine::new();
    // Resource guards (audit C2): a hostile or buggy script must fail fast
    // instead of hanging the process on an infinite loop.
    engine.set_max_operations(2_000_000);
    engine.set_max_call_levels(64);
    engine.set_max_string_size(1 << 20);
    engine.set_max_array_size(1 << 20);

    let img_path = img.path.clone();
    engine.register_fn("image_path", move || img_path.clone());

    let base = img.image_base as i64;
    engine.register_fn("base", move || base);
    let entry = img.entry as i64;
    engine.register_fn("entry", move || entry);
    let arch = img.arch().to_string();
    engine.register_fn("arch", move || arch.clone());
    let bits = img.bitness() as i64;
    engine.register_fn("bitness", move || bits);

    let img_s = Arc::clone(&img);
    engine.register_fn("sections", move || {
        let mut arr = Array::new();
        for s in &img_s.sections {
            let mut m = Map::new();
            m.insert("name".into(), Dynamic::from(s.name.clone()));
            m.insert("start".into(), Dynamic::from(s.va_start as i64));
            m.insert("end".into(), Dynamic::from(s.va_end as i64));
            m.insert("exec".into(), Dynamic::from(s.executable));
            arr.push(Dynamic::from(m));
        }
        arr
    });

    let img_f = Arc::clone(&img);
    let cache_f = Arc::clone(&cache);
    engine.register_fn("functions", move || {
        let guard = cached(&cache_f, &img_f);
        let an = guard.as_ref().expect("analysis");
        let mut arr = Array::new();
        for f in &an.functions {
            let mut m = Map::new();
            m.insert("va".into(), Dynamic::from(f.va as i64));
            m.insert("end".into(), Dynamic::from(f.end as i64));
            m.insert("size".into(), Dynamic::from(f.end.saturating_sub(f.va) as i64));
            m.insert("xrefs".into(), Dynamic::from(an.callers(f.va).len() as i64));
            arr.push(Dynamic::from(m));
        }
        arr
    });

    let img_st = Arc::clone(&img);
    let cache_st = Arc::clone(&cache);
    engine.register_fn("strings", move || {
        let guard = cached(&cache_st, &img_st);
        let an = guard.as_ref().expect("analysis");
        let mut arr = Array::new();
        for s in &an.strings {
            let mut m = Map::new();
            m.insert("va".into(), Dynamic::from(s.va as i64));
            m.insert("len".into(), Dynamic::from(s.len as i64));
            m.insert("text".into(), Dynamic::from(s.text.clone()));
            arr.push(Dynamic::from(m));
        }
        arr
    });

    let img_p = Arc::clone(&img);
    engine.register_fn("find_pattern", move |pat: String| {
        let mut arr = Array::new();
        if let Ok(hits) = search::find_pattern(&img_p, &pat) {
            for va in hits {
                arr.push(Dynamic::from(va as i64));
            }
        }
        arr
    });

    let img_x = Arc::clone(&img);
    let cache_x = Arc::clone(&cache);
    engine.register_fn("xrefs_to", move |va: i64| {
        let guard = cached(&cache_x, &img_x);
        let an = guard.as_ref().expect("analysis");
        let va = va as u64;
        let mut arr = Array::new();
        if let Some(srcs) = an.code_refs.get(&va) {
            for (src, kind) in srcs {
                let mut m = Map::new();
                m.insert("src".into(), Dynamic::from(*src as i64));
                let k = match kind {
                    crate::analysis::RefKind::Call => "call",
                    crate::analysis::RefKind::Jump => "jmp",
                };
                m.insert("kind".into(), Dynamic::from(k));
                arr.push(Dynamic::from(m));
            }
        }
        if let Some(srcs) = an.data_refs.get(&va) {
            for src in srcs {
                let mut m = Map::new();
                m.insert("src".into(), Dynamic::from(*src as i64));
                m.insert("kind".into(), Dynamic::from("data"));
                arr.push(Dynamic::from(m));
            }
        }
        arr
    });

    let img_r = Arc::clone(&img);
    engine.register_fn("read_u8", move |va: i64| read_int(&img_r, va as u64, 1));
    let img_r = Arc::clone(&img);
    engine.register_fn("read_u32", move |va: i64| read_int(&img_r, va as u64, 4));
    let img_r = Arc::clone(&img);
    engine.register_fn("read_u64", move |va: i64| read_int(&img_r, va as u64, 8));

    engine.register_fn("demangle", |name: String| {
        symbols_ext::demangle(&name).unwrap_or(name)
    });

    let path_n = img.path.clone();
    let base_n = img.image_base;
    engine.register_fn("rename", move |va: i64, name: String| -> i64 {
        let mut sym = Symbols::load(&path_n);
        match sym.rename(va as u64, base_n, &name) {
            Ok(()) => 1,
            Err(_) => 0,
        }
    });
    let path_c = img.path.clone();
    engine.register_fn("comment", move |va: i64, text: String| -> i64 {
        let mut sym = Symbols::load(&path_c);
        match sym.comment(va as u64, &text) {
            Ok(()) => 1,
            Err(_) => 0,
        }
    });

    let img_j = Arc::clone(&img);
    engine.register_fn("jump_tables", move || {
        let mut arr = Array::new();
        for jt in jumptable::find_jump_tables(&img_j) {
            let mut cases = Array::new();
            for t in &jt.entries {
                cases.push(Dynamic::from(*t as i64));
            }
            let mut m = Map::new();
            m.insert("switch".into(), Dynamic::from(jt.switch_va as i64));
            m.insert("table".into(), Dynamic::from(jt.table_va as i64));
            m.insert("cases".into(), Dynamic::from(cases));
            arr.push(Dynamic::from(m));
        }
        arr
    });

    engine
        .eval_file::<Dynamic>(path.into())
        .map_err(|e| e.to_string())
}

fn cached<'a>(slot: &'a Mutex<Option<Analysis>>, img: &Image) -> std::sync::MutexGuard<'a, Option<Analysis>> {
    let mut guard = slot.lock().unwrap_or_else(|e| e.into_inner());
    if guard.is_none() {
        *guard = Some(Analysis::run(img));
    }
    guard
}

fn little_endian(img: &Image) -> bool {
    let d = &img.data;
    if d.len() >= 6 && d.starts_with(b"\x7fELF") {
        return d[5] != 2;
    }
    true
}

fn read_int(img: &Image, va: u64, n: usize) -> i64 {
    if va < img.image_base {
        return -1;
    }
    let rva = (va - img.image_base) as usize;
    let Some(b) = img.rva_slice(rva, n) else {
        return -1;
    };
    if b.len() < n {
        return -1;
    }
    let le = little_endian(img);
    let v = match n {
        1 => b[0] as u64,
        4 => {
            let w = if le {
                u32::from_le_bytes(b[..4].try_into().unwrap())
            } else {
                u32::from_be_bytes(b[..4].try_into().unwrap())
            };
            w as u64
        }
        8 => {
            if le {
                u64::from_le_bytes(b[..8].try_into().unwrap())
            } else {
                u64::from_be_bytes(b[..8].try_into().unwrap())
            }
        }
        _ => return -1,
    };
    v as i64
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::image::{Image, Section};

    #[test]
    fn script_counts_functions() {
        let code = [0xc3u8];
        let base = 0x1000u64;
        let img = Image {
            path: "script-test".into(),
            image_base: base,
            entry: base,
            sections: vec![Section {
                name: ".text".into(),
                va_start: base,
                va_end: base + 1,
                executable: true,
                file_offset: 0,
            }],
            exports: vec![],
            imports: vec![],
            data: code.to_vec(),
            mapped: code.to_vec(),
            architecture: None,
            is_pe: false, symbols: Vec::new(),
        };
        let file = std::env::temp_dir().join(format!("tapetum-script-{}.rhai", std::process::id()));
        std::fs::write(&file, "let n = functions().len(); n").unwrap();
        let v = run_script(&img, file.to_str().unwrap()).unwrap();
        let _ = std::fs::remove_file(&file);
        assert!(v.as_int().unwrap() > 0, "{v}");
    }

    /// Audit C2 regression: an infinite loop must hit the operation limit and
    /// return an error quickly, never hang the process.
    #[test]
    fn infinite_loop_script_errors_out() {
        use std::time::{Duration, Instant};
        let base = 0x1000u64;
        let code: Vec<u8> = vec![0xc3];
        let img = Image {
            path: "t".into(),
            image_base: base,
            entry: base,
            sections: vec![crate::image::Section {
                name: ".text".into(),
                va_start: base,
                va_end: base + code.len() as u64,
                executable: true,
                file_offset: 0,
            }],
            exports: vec![],
            imports: vec![],
            data: code.clone(),
            mapped: code,
            architecture: None,
            is_pe: false, symbols: Vec::new(),
        };
        let file = std::env::temp_dir().join(format!("tapetum-hang-{}.rhai", std::process::id()));
        std::fs::write(&file, "let s = 0; loop { s += 1; } s").unwrap();
        let t0 = Instant::now();
        let r = run_script(&img, file.to_str().unwrap());
        let _ = std::fs::remove_file(&file);
        let elapsed = t0.elapsed();
        assert!(r.is_err(), "expected the operation limit to trigger, got {r:?}");
        assert!(elapsed < Duration::from_secs(10), "took {elapsed:?}");
    }
}
