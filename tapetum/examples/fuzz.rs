//! Deterministic mutation fuzzer for every parser that reads untrusted input.
//!
//! `cargo run --profile fuzz -p tapetum --example fuzz -- <iters> <seed-file>...`
//!
//! Each mutant goes through the loader, analysis, strings, jump tables,
//! decompile, IR, DWARF, demangling, DEX, CLR and firmware scanners. A panic or
//! a run over the time limit is saved under `fuzz-out/` with the seed and the
//! iteration number, so `fuzz-out/<name>` replays it exactly. The `fuzz` profile
//! keeps overflow checks on so arithmetic wraps surface as panics.

use tapetum::image::{Image, Section};
use tapetum::{
    aarch64, analysis, decompile, dex, disasm_6502, disasm_68k, disasm_arc, disasm_arm, disasm_mips, disasm_ppc, disasm_riscv,
    disasm_v850, dosdbg, dotnet, emulate, firmware, flirt, ir, jumptable, session, symbolic, symbols_ext,
};

/// Shipped x64 signature databases, loaded once for every input.
fn signatures() -> &'static [flirt::Sig] {
    static SIGS: std::sync::OnceLock<Vec<flirt::Sig>> = std::sync::OnceLock::new();
    SIGS.get_or_init(|| flirt::bundled("x64"))
}
use std::panic::{self, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::time::{Duration, Instant};

/// A run longer than this counts as a hang. The exercise analyses a large
/// image three times (the analysis, the session, the x86 path), with the
/// checks of the `fuzz` profile on: a 10 MB image with 27 000 functions takes
/// tens of seconds there.
const LIMIT: Duration = Duration::from_secs(90);
/// Source location of the last worker panic (one worker runs at a time).
static WHERE: std::sync::Mutex<String> = std::sync::Mutex::new(String::new());

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        // xorshift64*
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: usize) -> usize {
        if n == 0 { 0 } else { (self.next() % n as u64) as usize }
    }
}

fn mutate(seed: &[u8], rng: &mut Rng) -> Vec<u8> {
    let mut d = seed.to_vec();
    for _ in 0..1 + rng.below(8) {
        if d.is_empty() {
            break;
        }
        let hot = d.len().min(4096); // headers live at the start: hit them more often
        let at = if rng.below(2) == 0 { rng.below(hot) } else { rng.below(d.len()) };
        match rng.below(6) {
            0 => d[at] ^= 1 << rng.below(8),
            1 => d[at] = [0u8, 0xff, 0x7f, 0x80, 0x01][rng.below(5)],
            2 => {
                let len = d.len() as u32;
                let v = [0u32, u32::MAX, 0x7fff_ffff, 0x8000_0000, len, len.wrapping_add(1), 0x1000][rng.below(7)];
                let end = (at + 4).min(d.len());
                d[at..end].copy_from_slice(&v.to_le_bytes()[..end - at]);
            }
            3 => d.truncate(at.max(1)),
            4 => {
                let src = rng.below(d.len());
                let n = rng.below(64).min(d.len() - src).min(d.len() - at);
                d.copy_within(src..src + n, at);
            }
            _ => {
                let v = rng.next().to_le_bytes();
                let end = (at + 8).min(d.len());
                d[at..end].copy_from_slice(&v[..end - at]);
            }
        }
    }
    d
}

/// The input as a raw executable blob at address 0 (what `--arch` gives).
fn raw(bytes: &[u8], arch: &str) -> Image {
    let code = &bytes[..bytes.len().min(64 * 1024)];
    Image {
        path: "raw.bin".into(),
        image_base: 0,
        entry: 0,
        sections: vec![Section { name: ".raw".into(), va_start: 0, va_end: code.len() as u64, executable: true, file_offset: 0 }],
        exports: Vec::new(),
        imports: Vec::new(),
        data: code.to_vec(),
        mapped: code.to_vec(),
        architecture: Some(arch.into()),
        is_pe: false, symbols: Vec::new(),
    }
}

/// Decoders, emulators and the path solver fed the input as raw code.
fn exercise_raw(bytes: &[u8]) {
    let n = 4000;
    let _ = disasm_6502::disasm_6502_range(&raw(bytes, "6502"), 0, n);
    let _ = disasm_68k::disasm_68k_range(&raw(bytes, "68k"), 0, n);
    let _ = disasm_arc::disasm_arc_range(&raw(bytes, "arc"), 0, n);
    let _ = disasm_v850::disasm_v850_range(&raw(bytes, "v850"), 0, n);
    let _ = disasm_arm::disasm_thumb_range(&raw(bytes, "thumb"), 0, n);
    let img = raw(bytes, "arm");
    let _ = disasm_arm::disasm_arm32_range(&img, 0, n);
    let _ = disasm_arm::analyze_arm32(&img);
    let img = raw(bytes, "arm64");
    let _ = disasm_arm::disasm_arm64_range(&img, 0, n);
    let _ = disasm_arm::analyze_arm64(&img);
    // the AArch64 analysis: its decoder, its switch tables, the functions' parts
    let _ = aarch64::analyze(&img);
    for at in [0u64, 4, 8, 12, 100, 4000] {
        let _ = aarch64::text(&img, at);
        let _ = aarch64::valid(&img, at);
    }
    let img = raw(bytes, "mips");
    let _ = disasm_mips::disasm_mips_range(&img, 0, n);
    let _ = disasm_mips::analyze_mips(&img);
    let img = raw(bytes, "ppc");
    let _ = disasm_ppc::disasm_ppc_range(&img, 0, n);
    let _ = disasm_ppc::analyze_ppc(&img);
    for arch in ["riscv", "riscv64"] {
        let img = raw(bytes, arch);
        let _ = disasm_riscv::disasm_riscv_range(&img, 0, n);
        let _ = disasm_riscv::analyze_riscv(&img);
    }
    let _ = emulate::emulate(&raw(bytes, "x64"), 0, 20_000, false, &Default::default());
    let _ = symbolic::explore(&bytes[..bytes.len().min(256)], 0, &[]);
    // a breakpoint that is never reached: the 8086 interpreter runs to its step limit
    let _ = dosdbg::debug_image(&bytes[..bytes.len().min(0xff00)], &[0xF_FFFF], &mut |_| {});
}

/// Everything a user can point tapetum at, on one input. With
/// `REA_FUZZ_TIMES=1`, the time of each stage goes to stderr (to find a slow one).
fn exercise(path: &str, bytes: &[u8]) {
    let t0 = Instant::now();
    let timed = std::env::var_os("REA_FUZZ_TIMES").is_some();
    let mark = |what: &str| {
        if timed { eprintln!("  {what}: {:.2} s", t0.elapsed().as_secs_f32()); }
    };
    let _ = dex::parse(bytes);
    let _ = dotnet::summary(bytes);
    let _ = firmware::scan(bytes);
    // static-library (COFF archive) reader behind `flirt-lib`
    let _ = flirt::build_from_archive(bytes, "fuzz");
    mark("containers");
    exercise_raw(bytes);
    mark("raw decoders");
    let _ = symbols_ext::dwarf_symbols(path);
    let Ok(img) = Image::load(path) else { return };
    mark("load");
    for (_, name) in img.exports.iter().take(256) {
        let _ = symbols_ext::demangle(name);
    }
    let _ = analysis::scan_strings(&img);
    mark("strings");
    let _ = jumptable::find_jump_tables(&img);
    // what the file says of itself
    let _ = (img.regions(), img.libraries(), img.function_ranges(), img.relocated_slots(), img.got_slots(), img.code_pointers());
    mark("jump tables, image facts");
    // the analysis of whichever ISA it is
    let Ok(an) = analysis::Analysis::of(&img) else { return };
    mark("analysis");
    let _ = flirt::scan_with(&img, &an, signatures());
    mark("flirt");
    // the engine every front-end asks: the same queries the command line and the MCP server make
    if let Ok(s) = session::Session::open(path, &session::OpenOptions { flirt: false, ..session::OpenOptions::default() }) {
        let list = session::List { filter: String::new(), offset: 0, limit: Some(50) };
        let _ = s.functions(&list);
        let _ = s.strings_matching(&list, 4);
        let _ = s.symbols(&list, None);
        let _ = s.switches();
        let _ = s.calls();
        let _ = s.disasm(s.img.entry, 40);
        let _ = s.xrefs_to(s.img.entry);
        let _ = s.describe(s.img.entry);
        let _ = s.info();
        mark("session");
        for f in s.functions(&list).rows.iter().take(10) {
            let _ = s.detail(f.address);
            let _ = s.disasm(f.address, 20);
            let _ = s.xrefs_to(f.address);
            let _ = s.read_bytes(f.address, 64);
            let _ = s.search_within("00 ?? FF", 20);
        }
        if let Some(f) = s.functions(&session::List::default()).rows.last() {
            let _ = s.detail(f.address);
        }
        mark("queries");
    }
    // (the x86-only entry analyses again: on a large image, the analysis above stands for it)
    let an = if img.data.len() < 1 << 21 { analysis::Analysis::try_run(&img).ok() } else { Some(an) };
    let Some(an) = an else { return };
    let _ = decompile::decompile(&img, img.entry, &|va| format!("sub_{va:x}"));
    let _ = ir::lift(&img, img.entry);
    if let Some(f) = an.functions.get(an.functions.len() / 2) {
        let _ = ir::lift(&img, f.va);
    }
    mark("decompile, ir");
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 3 {
        eprintln!("usage: fuzz <iters> <seed-file>...   (replay: fuzz 0 fuzz-out/<file>)");
        std::process::exit(2);
    }
    let iters: usize = args[1].parse().expect("iters");
    let out = PathBuf::from("fuzz-out");
    std::fs::create_dir_all(&out).unwrap();
    let work = std::env::temp_dir().join(format!("rea-fuzz-{}", std::process::id()));
    std::fs::create_dir_all(&work).unwrap();
    // Worker panics are expected and reported below with their source location;
    // the harness's own are printed normally.
    let default_hook = panic::take_hook();
    panic::set_hook(Box::new(move |info| {
        if std::thread::current().name() == Some("main") {
            default_hook(info);
        } else if let Some(l) = info.location() {
            *WHERE.lock().unwrap() = format!("{}:{}", l.file(), l.line());
        }
    }));
    let mut bad = 0usize;
    let mut total = 0usize;
    for seed_path in &args[2..] {
        let seed = std::fs::read(seed_path).expect("seed");
        let stem = Path::new(seed_path).file_name().unwrap().to_string_lossy().replace(' ', "_");
        let mut rng = Rng(0x9E37_79B9_7F4A_7C15 ^ seed.len() as u64);
        let t0 = Instant::now();
        // iteration 0 is the seed itself (and the replay mode when iters == 0)
        for it in 0..=iters {
            let input = if it == 0 { seed.clone() } else { mutate(&seed, &mut rng) };
            let file = work.join(format!("{stem}.{it}"));
            std::fs::write(&file, &input).unwrap();
            let p = file.to_string_lossy().into_owned();
            let (tx, rx) = mpsc::channel();
            let data = input.clone();
            std::thread::spawn(move || {
                let r = panic::catch_unwind(AssertUnwindSafe(|| exercise(&p, &data)));
                let msg = r.err().map(|e| {
                    e.downcast_ref::<String>().cloned()
                        .or_else(|| e.downcast_ref::<&str>().map(|s| s.to_string()))
                        .unwrap_or_else(|| "panic".into())
                });
                let _ = tx.send(msg);
            });
            total += 1;
            let verdict = match rx.recv_timeout(LIMIT) {
                Ok(None) => None,
                Ok(Some(msg)) => Some(format!("PANIC at {}: {msg}", WHERE.lock().unwrap())),
                Err(_) => Some(format!("HANG > {}s", LIMIT.as_secs())),
            };
            let _ = std::fs::remove_file(&file);
            if let Some(v) = verdict {
                bad += 1;
                let saved = out.join(format!("{stem}.{it}"));
                std::fs::write(&saved, &input).unwrap();
                println!("{seed_path} iter {it}: {v}  -> {}", saved.display());
                if v.starts_with("HANG") {
                    println!("stopping: a hung worker cannot be cancelled");
                    let _ = std::fs::remove_dir_all(&work);
                    std::process::exit(1);
                }
            }
        }
        println!("{seed_path}: {} input(s) in {:.1}s", iters + 1, t0.elapsed().as_secs_f64());
    }
    let _ = std::fs::remove_dir_all(&work);
    println!("total {total} input(s), {bad} failure(s)");
    std::process::exit(i32::from(bad > 0));
}
