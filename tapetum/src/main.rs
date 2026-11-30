//! tapetum — a reverse-engineering workbench in pure Rust.
//!
//! The command line prints what the library works out: every command that
//! asks a binary goes through `tapetum::session` (the engine the MCP server
//! and the window use too), and none decides what a function is called or
//! how it is found. `tapetum` alone, or `tapetum help`, lists the commands.

const USAGE: &str = "\
Usage: tapetum <command> <binary> [args...]

Read a binary:
  info <bin>                    format, sections and their rights, libraries, what was found
  functions <bin> [--filter=t] [--offset=n --limit=n] [--json] [--no-flirt]
                                functions: address, size, callers, name
  xrefs <bin> <va|name> [--json]  references to an address: calls, jumps, data
  calls <bin> [--filter=t]      who calls whom
  disasm <bin> <va|name> [--count n] [--json]
  strings <bin> [--utf16] [--filter=t] [--min-len n] [--json]
  symbols <bin> [--kind=export|symbol|dwarf|pdb] [--filter=t]
                                exports, the symbol table, DWARF names, PDB public symbols
  search <bin> \"48 8B ?? 89\" [--max n]
  switches <bin>                jump tables (x86, ARM64)
  decompile <bin> <va|name|--all> [--il] [--listing] [--out file]   (x86, x86-64, x86-16)
  verify <bin> <va|name|--all> [--runs n] [--steps n] [-v]          the machine code run against the C
  emulate <bin> <va> [--steps n] [--trace] [--rcx=0x10 ...]        (x86-64)
  analyze <bin> [--cache path.json] [--out path.json]
  ir <bin> <va>                 structured x86/x64 IR and CFG as JSON

Annotate (kept beside the file, as <name>.rsym and <name>.rstype):
  rename <bin> <va|name> <name>
  comment <bin> <va> <text...>
  bookmark <bin> <va> [name]
  types <bin> [<name> <struct|enum|typedef> <field:type,...>]
  type-fn <bin> <va> <ret> <name> [arg:type ...]

Other targets:
  dex-refs <dex> <text> [--body]
  dex-reach <a.dex,b.dex,...> <from> <sink[,sink...]> [--depth n] [--strings]
  firmware <file>               the container headers in a firmware image
  diff <binA> <binB>            similar <binA> <binB> [--top n]

Debug and automate:
  dbg <bin> --bp=0xVA[,...] [--args \"a b\"] [--remote host:port] [--key k] [--hold] [--pid N] [--hwbp=VA] [--mem=VA:len]
  dbg-serve [--listen 127.0.0.1] [--port 47632] [--key k]
  mcp                           a Model Context Protocol server over stdio, for agents
  ui [binary]                   native Win32 window
  script <bin> <file.rhai>      plugin <bin> <file.rhai|builtin>     plugins
  symbolic <bin> <va> [--steps n]
  flirt-lib <out.reasig> <static.lib>...
  flirt-build <bin> <module> <out.reasig>      flirt-scan <bin> <db.reasig> [--apply]

Any command over a file:
  --arch=x86|x64|16|arm|arm64|thumb|mips|ppc|riscv64|m68k|v850|arc|6502|dos   decode as this ISA
  --base 0xVA                   where a header-less blob is loaded";

use tapetum::{debugger, decompile, dosdbg, diff, dotnet, dex, emulate, firmware, flirt, image, ir, jumptable, plugins, remote, report, script, symbolic, symbols, symbols_ext, types};
use image::Image;
use tapetum::session::{self, List, OpenOptions, Session};
use std::process::exit;

/// `println!` that ends the program when the reader went away (`tapetum
/// functions big.exe | head`), instead of panicking on the closed pipe.
macro_rules! println {
    ($($arg:tt)*) => {{
        use std::io::Write as _;
        if writeln!(std::io::stdout().lock(), $($arg)*).is_err() {
            exit(0);
        }
    }};
}

/// `print!`, ending quietly the same way.
macro_rules! print {
    ($($arg:tt)*) => {{
        use std::io::Write as _;
        if write!(std::io::stdout().lock(), $($arg)*).is_err() {
            exit(0);
        }
    }};
}

/// The commands that ask the analysis of a binary.
const SESSION_COMMANDS: &[&str] = &["info", "functions", "strings", "xrefs", "disasm", "calls", "search", "switches", "symbols", "decompile", "verify", "rename", "comment"];

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() == 1 || args.len() >= 2 && args[1] == "help" {
        println!("{USAGE}");
        return;
    }
    if args.len() >= 2 && args[1] == "mcp" {
        // deep call chains recurse through prototype inference
        std::thread::Builder::new().stack_size(512 << 20).spawn(tapetum::mcp::serve).expect("thread").join().ok();
        return;
    }
    if args.len() >= 2 && args[1] == "dbg-serve" {
        cmd_dbg_serve(&args);
        return;
    }
    if args.len() >= 2 && args[1] == "flirt-lib" {
        cmd_flirt_lib(&args);
        return;
    }
    if args.len() >= 2 && args[1] == "plugins" {
        print!("{}", plugins::describe());
        return;
    }
    if args.len() >= 2 && args[1] == "ui" {
        let path = args.get(2).cloned();
        if let Err(e) = tapetum::ui::run(path) {
            eprintln!("error: {e}");
            exit(1);
        }
        return;
    }
    if args.len() < 3 {
        eprintln!("{USAGE}");
        exit(2);
    }
    let cmd = args[1].as_str();
    let bin = args[2].as_str();
    if cmd == "firmware" {
        match firmware::report(bin) {
            Ok(text) => print!("{text}"),
            Err(e) => {
                eprintln!("error: {e}");
                exit(1);
            }
        }
        return;
    }
    if cmd == "dex-reach" {
        cmd_dex_reach(&args);
        return;
    }
    if matches!(cmd, "info" | "strings" | "functions" | "dex-refs") && dex::looks_like(bin) {
        cmd_dex(cmd, bin, &args);
        return;
    }
    let force_arch = flag_value(&args, "--arch");
    let raw_base = flag_value(&args, "--base").map(|s| parse_va(&s)).unwrap_or(0);
    let dos = cmd == "dbg" && dosdbg::looks_like_dos(bin);
    let mut img = match Image::load(bin) {
        Ok(i) => i,
        Err(e) => {
            if force_arch.is_some() || dos || flag_value(&args, "--base").is_some() {
                match Image::load_raw(bin, raw_base) {
                    Ok(i) => i,
                    Err(e2) => {
                        eprintln!("error: {e2}");
                        exit(1);
                    }
                }
            } else {
                eprintln!("error: {e}");
                exit(1);
            }
        }
    };
    let mut arch = force_arch
        .clone()
        .unwrap_or_else(|| img.arch().to_string());
    if dos && force_arch.is_none() {
        arch = "16".into();
    }
    if let Some(ref forced) = force_arch {
        img.set_arch(forced).unwrap_or_else(|e| { eprintln!("error: {e}"); exit(2) });
        arch = img.arch().to_string();
    }
    if matches!(cmd, "emulate" | "symbolic") && arch != "x64" {
        eprintln!("error: {cmd} supports x64 only (got {arch})"); exit(2);
    }
    if matches!(cmd, "decompile" | "verify" | "ir" | "analyze" | "flirt-build" | "flirt-scan" | "diff" | "similar" | "script" | "plugin")
        && !matches!(arch.as_str(), "x86" | "x64" | "16") {
        eprintln!("error: {cmd} supports x86/x64 only (got {arch})"); exit(2);
    }
    let mut sym = symbols::Symbols::load(bin);

    // (what asks the analysis of the binary goes through the session)
    if SESSION_COMMANDS.contains(&cmd) {
        let opt = OpenOptions { flirt: !args.iter().any(|a| a == "--no-flirt"), ..OpenOptions::default() };
        cmd_session(cmd, &args, Session::new(img, &opt));
        return;
    }

    match cmd {
        "analyze" => {
            let cache = flag_value(&args, "--cache");
            let result = report::analyze_cached(&img, cache.as_deref()).and_then(|r| {
                serde_json::to_string_pretty(&r).map_err(|e| e.to_string())
            });
            match result {
                Ok(json) => {
                    if let Some(path) = flag_value(&args, "--out") {
                        report::write_atomic(std::path::Path::new(&path), json.as_bytes())
                            .unwrap_or_else(|e| { eprintln!("error: {e}"); exit(1) });
                    } else { println!("{json}"); }
                }
                Err(e) => { eprintln!("error: {e}"); exit(1) }
            }
        }
        "ir" => {
            let va = args.get(3).unwrap_or_else(|| { eprintln!("usage: tapetum ir <bin> <va>"); exit(2) });
            match ir::lift(&img, parse_va(va)) {
                Ok(f) => println!("{}", serde_json::to_string_pretty(&f).unwrap()),
                Err(e) => { eprintln!("error: {e}"); exit(1) }
            }
        }
        "emulate" => {
            if args.len() < 4 {
                eprintln!("usage: tapetum emulate <bin> <va> [--steps n] [--trace]");
                exit(2);
            }
            let steps = flag_value(&args, "--steps").and_then(|v| v.parse().ok()).unwrap_or(10_000usize);
            let mut init = std::collections::BTreeMap::new();
            for a in &args[4..] {
                if let Some(kv) = a.strip_prefix("--") {
                    if let Some((reg, val)) = kv.split_once('=') {
                        let reg = reg.to_lowercase();
                        if ["rax","rbx","rcx","rdx","rsi","rdi","rbp","rsp","r8","r9","r10","r11","r12","r13","r14","r15"].contains(&reg.as_str()) {
                            if let Ok(v) = u64::from_str_radix(val.trim_start_matches("0x"), 16) {
                                init.insert(reg, v);
                            }
                        }
                    }
                }
            }
            cmd_emulate(&img, &parse_va(&args[3]), steps, args.iter().any(|a| a == "--trace"), &init);
        }
        "flirt-build" => {
            if args.len() < 5 {
                eprintln!("usage: tapetum flirt-build <bin> <module-name> <out.reasig>");
                exit(2);
            }
            cmd_flirt_build(&img, &args[3], &args[4]);
        }
        "flirt-scan" => {
            if args.len() < 4 {
                eprintln!("usage: tapetum flirt-scan <bin> <db.reasig> [--apply]");
                exit(2);
            }
            cmd_flirt_scan(&img, &mut sym, &args[3], args.iter().any(|a| a == "--apply"));
        }
        "bookmark" => {
            if args.len() < 4 {
                eprintln!("usage: tapetum bookmark <bin> <va> [name]");
                exit(2);
            }
            let va = parse_va(&args[3]);
            let name = args.get(4).cloned().unwrap_or_else(|| format!("bm_{va:x}"));
            match sym.bookmark(va, &name) {
                Ok(true) => println!("bookmark added at {va:#x} ({name})"),
                Ok(false) => println!("bookmark removed at {va:#x}"),
                Err(e) => {
                    eprintln!("error: {e}");
                    exit(1);
                }
            }
        }
        "dbg" => cmd_dbg(&img, &arch, &args),
        "symbolic" => cmd_symbolic(&img, &args),
        "plugin" => cmd_plugin(&img, &args),
        "diff" | "similar" => {
            if args.len() < 4 {
                eprintln!("usage: tapetum {cmd} <binA> <binB>");
                exit(2);
            }
            let img_b = match Image::load(&args[3]) {
                Ok(i) => i,
                Err(e) => {
                    eprintln!("error: {e}");
                    exit(1);
                }
            };
            if !matches!(img_b.arch(), "x86" | "x64") {
                eprintln!("error: {cmd} supports x86/x64 only (second input: {})", img_b.arch()); exit(2);
            }
            if cmd == "diff" {
                diff::print_diff(&img, &img_b);
            } else {
                let top = flag_value(&args, "--top").and_then(|v| v.parse().ok()).unwrap_or(20usize);
                diff::print_similar(&img, &img_b, top);
            }
        }
        "script" => {
            if args.len() < 4 {
                eprintln!("usage: tapetum script <bin> <file.rhai>");
                exit(2);
            }
            match script::run_script(&img, &args[3]) {
                Ok(v) => println!("{v}"),
                Err(e) => {
                    eprintln!("error: {e}");
                    exit(1);
                }
            }
        }
        "types" => cmd_types(&img, &args[3..]),
        "type-fn" => cmd_type_fn(&img, &args[3..]),
        _ => {
            eprintln!("unknown command {cmd}");
            exit(2);
        }
    }
}

fn flag_value(args: &[String], flag: &str) -> Option<String> {
    let prefix = format!("{flag}=");
    args.iter().enumerate().find_map(|(i, a)| {
        a.strip_prefix(&prefix).map(str::to_owned).or_else(|| {
            if a == flag { args.get(i + 1).filter(|v| !v.starts_with("--")).cloned() } else { None }
        })
    })
}

fn parse_va(s: &str) -> u64 {
    let s = s.trim_start_matches("0x");
    u64::from_str_radix(s, 16).unwrap_or_else(|_| {
        eprintln!("bad address {s}");
        exit(2);
    })
}

fn label<'a>(sym: &'a symbols::Symbols, img: &Image, va: u64) -> String {
    sym.name_of(va, img.image_base)
        .map(|s| s.to_string())
        .unwrap_or_else(|| img.name_at(va).unwrap_or_default().to_string())
}

fn cmd_dbg_serve(args: &[String]) {
    let listen = flag_value(args, "--listen").unwrap_or_else(|| "127.0.0.1".into());
    let port = flag_value(args, "--port").unwrap_or_else(|| "47632".into());
    let key = flag_value(args, "--key").unwrap_or_default();
    if let Err(e) = remote::serve(&format!("{listen}:{port}"), &key) {
        eprintln!("error: {e}");
        exit(1);
    }
}

fn debug_bits(arch: &str, img: &Image) -> u32 {
    match arch {
        "16" | "8086" | "dos" => 16,
        "x86" | "32" => 32,
        "x64" | "64" => 64,
        _ if dosdbg::is_pe(&img.data) => {
            if img.bitness() == 32 {
                32
            } else {
                64
            }
        }
        _ if img.data.starts_with(b"MZ") || arch == "16" => 16,
        _ if img.bitness() == 32 => 32,
        _ => 64,
    }
}

fn cmd_dbg(img: &Image, arch: &str, args: &[String]) {
    let bps = parse_bps(args);
    let hw = parse_hw(args);
    let mem = parse_mem(args);
    let hold = args.iter().any(|a| a == "--hold");
    let pid = flag_value(args, "--pid").map(|s| match s.parse::<u32>() {
        Ok(n) => n,
        Err(_) => {
            eprintln!("bad --pid {s}");
            exit(2);
        }
    });
    if bps.is_empty() && hw.is_empty() {
        eprintln!(
            "usage: tapetum dbg <bin> [--args \"a b\"] [--remote host:port] [--key k] [--hold] [--pid N] --bp=0xVA[,...] [--hwbp=0xVA] [--mem=VA:len]"
        );
        exit(2);
    }
    let extra = flag_value(args, "--args").unwrap_or_default();
    let bits = debug_bits(arch, img);
    if bits == 16 && (pid.is_some() || !hw.is_empty() || hold || !mem.is_empty()) {
        println!("16-bit emulator ignores --pid, --hwbp, --hold and --mem");
    }
    if bits == 16 && bps.is_empty() {
        eprintln!("16-bit emulator needs at least one --bp");
        exit(2);
    }
    let result = if let Some(addr) = flag_value(args, "--remote") {
        let key = flag_value(args, "--key").unwrap_or_default();
        let req = remote::DebugReq {
            bits,
            base: img.image_base,
            image_len: img.mapped.len() as u64,
            bps,
            path: img.path.clone(),
            args: extra,
            hold,
            pid: pid.unwrap_or(0),
            hw,
            mem,
        };
        remote::client_debug(&addr, &key, &req, &mut |s| println!("{s}"))
    } else if bits == 16 {
        dosdbg::debug_path(&img.path, &bps, &mut |s| println!("{s}"))
    } else {
        let opt = debugger::DebugOpt { hold, pid, hw, mem };
        debugger::debug_process(
            &img.path,
            img.image_base,
            img.mapped.len() as u64,
            &extra,
            &bps,
            &mut |s| println!("{s}"),
            &opt,
        )
    };
    match result {
        Ok(0) => {
            eprintln!("no breakpoint hit");
            exit(1);
        }
        Ok(_) => {}
        Err(e) => {
            eprintln!("error: {e}");
            exit(1);
        }
    }
}

fn parse_bps(args: &[String]) -> Vec<u64> {
    let mut out = Vec::new();
    for a in args {
        if let Some(rest) = a.strip_prefix("--bp=") {
            for p in rest.split(',') {
                if !p.is_empty() {
                    out.push(parse_va(p));
                }
            }
        }
    }
    out
}

fn parse_hw(args: &[String]) -> Vec<u64> {
    let mut out = Vec::new();
    for a in args {
        if let Some(rest) = a.strip_prefix("--hwbp=") {
            for p in rest.split(',') {
                if !p.is_empty() {
                    out.push(parse_va(p));
                }
            }
        }
    }
    out
}

fn parse_mem(args: &[String]) -> Vec<(u64, u32)> {
    let mut out = Vec::new();
    for a in args {
        if let Some(rest) = a.strip_prefix("--mem=") {
            let Some((va, len)) = rest.split_once(':') else {
                eprintln!("--mem needs VA:len");
                exit(2);
            };
            let n: u32 = if let Some(h) = len.trim().strip_prefix("0x") {
                u32::from_str_radix(h, 16).unwrap_or(0)
            } else {
                len.trim().parse().unwrap_or(0)
            };
            out.push((parse_va(va), n.min(64)));
        }
    }
    out
}

/// `dex-reach <a.dex,b.dex,…> <from> <sink>[,<sink>…] [--depth n]`: the
/// methods reachable by calls from the methods whose name contains `from`
/// (every dex of the app together, overloads merged by name: an
/// over-approximation), and each call into a method whose name contains a
/// sink, with the call path that reaches it.
fn cmd_dex_reach(args: &[String]) {
    if args.len() < 5 {
        eprintln!("usage: tapetum dex-reach <a.dex,b.dex,...> <from> <sink>[,<sink>...] [--depth n]");
        exit(2);
    }
    let paths: Vec<&str> = args[2].split(',').filter(|s| !s.is_empty()).collect();
    let sinks: Vec<&str> = args[4].split(',').filter(|s| !s.is_empty()).collect();
    let depth = flag_value(args, "--depth").and_then(|v| v.parse().ok()).unwrap_or(12);
    let reach = match dex::reach(&paths, &args[3], &sinks, depth) {
        Ok(r) => r,
        Err(e) => { eprintln!("error: {e}"); exit(1); }
    };
    println!("roots: {}", reach.roots);
    for (sink, path) in &reach.sinks {
        println!("SINK {sink}\n     via {}", path.join("\n      -> "));
    }
    println!("reached: {} method(s) with code, {} sink call(s)", reach.reached, reach.sinks.len());
    if args.iter().any(|a| a == "--strings") {
        for s in &reach.strings { println!("str {s:?}"); }
    }
}

fn cmd_dex(cmd: &str, path: &str, args: &[String]) {
    let data = match std::fs::read(path) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("error: {e}");
            exit(1);
        }
    };
    let dex = match dex::parse(&data) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("error: {e}");
            exit(1);
        }
    };
    match cmd {
        "strings" => {
            for (i, s) in dex.strings.iter().enumerate() {
                println!("{i:6}  {s}");
            }
        }
        // the methods that load a string containing the text, and the
        // callers of the methods whose name contains it
        "dex-refs" => {
            let text = args.get(3).unwrap_or_else(|| { eprintln!("usage: tapetum dex-refs <dex> <text>"); exit(2) });
            let refs = match dex::refs(path, text, args.iter().any(|a| a == "--body")) {
                Ok(r) => r,
                Err(e) => { eprintln!("error: {e}"); exit(1); }
            };
            for (method, s) in &refs.loads { println!("string  {method}  loads {s:?}"); }
            for (caller, callee) in &refs.calls { println!("call    {caller}  -> {callee}"); }
            // `--body`: what the matching methods themselves load and call
            for b in &refs.bodies {
                println!("== {}", b.method);
                for s in &b.loads { println!("   str  {s:?}"); }
                for c in &b.calls { println!("   call {c}"); }
            }
            eprintln!("{} method(s) with code", refs.methods_with_code);
        }
        "functions" => {
            println!("{} method(s)", dex.methods.len());
            for m in &dex.methods {
                println!("method {m}");
            }
            for c in &dex.classes {
                println!("class {c}");
            }
        }
        _ => match dex::report(path) {
            Ok(text) => print!("{text}"),
            Err(e) => {
                eprintln!("error: {e}");
                exit(1);
            }
        },
    }
}

fn cmd_symbolic(img: &Image, args: &[String]) {
    if args.len() < 4 {
        eprintln!("usage: tapetum symbolic <bin> <va> [--steps n] [--sym=reg]");
        exit(2);
    }
    let va = parse_va(&args[3]);
    let window = flag_value(args, "--steps")
        .and_then(|v| v.parse().ok())
        .unwrap_or(64usize)
        .clamp(1, 256);
    let code = img.rva_slice(va.saturating_sub(img.image_base) as usize, window).unwrap_or(&[]);
    if code.is_empty() {
        eprintln!("error: no bytes at {va:#x}");
        exit(1);
    }
    let syms: Vec<String> = args.iter().filter_map(|a| a.strip_prefix("--sym=").map(|s| s.to_string())).collect();
    let borrowed: Vec<&str> = syms.iter().map(|s| s.as_str()).collect();
    if !syms.is_empty() {
        eprintln!("note: --sym n'a plus d'effet, tous les registres partent symboliques");
    }
    println!("symbolic: solveur interne (pas Z3), {} octet(s) a {va:#x}", code.len());
    for (i, path) in symbolic::explore(code, va, &borrowed).iter().enumerate() {
        println!("path {i}: {path}");
    }
}

fn cmd_plugin(img: &Image, args: &[String]) {
    if args.len() < 4 {
        eprintln!("usage: tapetum plugin <bin> <file.rhai|builtin>");
        exit(2);
    }
    let arg = &args[3];
    let path = std::path::Path::new(arg);
    if !path.exists() {
        if let Some(v) = plugins::run_builtin(img, arg) {
            println!("{v}");
            return;
        }
    }
    match plugins::run_file(img, path) {
        Ok(v) => println!("{v}"),
        Err(e) => {
            eprintln!("error: {e}");
            exit(1);
        }
    }
}

fn cmd_types(img: &Image, rest: &[String]) {
    let mut ts = types::TypeStore::load(&img.path);
    if rest.is_empty() {
        let all = ts.all();
        if all.is_empty() {
            println!("no types");
            return;
        }
        for line in all {
            println!("{line}");
        }
        return;
    }
    if rest.len() < 3 {
        eprintln!("usage: tapetum types <bin> [<name> <struct|enum|typedef> <field:type,...>]");
        exit(2);
    }
    if let Err(e) = ts.set_type(&rest[0], &rest[1], &rest[2]) {
        eprintln!("error: {e}");
        exit(1);
    }
    if let Some(s) = ts.type_of(&rest[0]) {
        println!("{s}");
    }
}

fn cmd_type_fn(img: &Image, rest: &[String]) {
    if rest.len() < 3 {
        eprintln!("usage: tapetum type-fn <bin> <va> <ret> <name> [arg:type ...]");
        exit(2);
    }
    let va = parse_va(&rest[0]);
    let args: Vec<String> = rest[3..].to_vec();
    let mut ts = types::TypeStore::load(&img.path);
    if let Err(e) = ts.set_fn_sig(va, &rest[1], &rest[2], &args) {
        eprintln!("error: {e}");
        exit(1);
    }
    if let Some(s) = ts.fn_sig(va) {
        println!("{s}");
    }
}

/// The commands that ask the analysis: the session does the work, this only
/// prints (`--json` prints what a program reads).
fn cmd_session(cmd: &str, args: &[String], mut s: Session) {
    match cmd {
        "info" => cmd_info(&s, args),
        "functions" => cmd_functions(&s, args),
        "strings" => cmd_strings(&s, args),
        "symbols" => cmd_symbols(&s, args),
        "calls" => cmd_calls(&s, args),
        "switches" => cmd_switches(&s),
        "xrefs" => {
            let va = args.get(3).unwrap_or_else(|| { eprintln!("usage: tapetum xrefs <bin> <va|name>"); exit(2) });
            cmd_xrefs(&s, address_or_name(&s, va), args);
        }
        "disasm" => {
            let va = args.get(3).unwrap_or_else(|| { eprintln!("usage: tapetum disasm <bin> <va|name> [--count n]"); exit(2) });
            let n = flag_value(args, "--count").and_then(|v| v.parse().ok()).unwrap_or(60usize);
            cmd_disasm(&s, address_or_name(&s, va), n, args);
        }
        "search" => {
            let pattern = args.get(3).unwrap_or_else(|| { eprintln!("usage: tapetum search <bin> <hex-pattern>   (e.g. \"48 8B ?? 89\")"); exit(2) });
            cmd_search(&s, pattern, args);
        }
        "decompile" => {
            if args.len() < 4 {
                eprintln!("usage: tapetum decompile <bin> <va|--all> [--il] [--listing] [--out file]");
                exit(2);
            }
            cmd_decompile(&s, args);
        }
        "verify" => {
            if args.len() < 4 {
                eprintln!("usage: tapetum verify <bin> <va|name|--all> [--runs n] [--steps n] [-v]");
                exit(2);
            }
            cmd_verify(&s, args);
        }
        "rename" => {
            if args.len() < 5 {
                eprintln!("usage: tapetum rename <bin> <va|name> <name>");
                exit(2);
            }
            let va = address_or_name(&s, &args[3]);
            if let Err(e) = s.rename(va, &args[4]) {
                eprintln!("error: {e}");
                exit(1);
            }
            println!("renamed {va:#x} -> {}", args[4]);
        }
        "comment" => {
            if args.len() < 5 {
                eprintln!("usage: tapetum comment <bin> <va> <text...>");
                exit(2);
            }
            let (va, text) = (address_or_name(&s, &args[3]), args[4..].join(" "));
            if let Err(e) = s.comment(va, &text) {
                eprintln!("error: {e}");
                exit(1);
            }
            println!("comment at {va:#x}: {text}");
        }
        _ => unreachable!("{cmd} is not a session command"),
    }
}

/// A listing's `--filter`, `--offset` and `--limit`.
fn cli_list(args: &[String]) -> List {
    List {
        filter: flag_value(args, "--filter").unwrap_or_default(),
        offset: flag_value(args, "--offset").and_then(|v| v.parse().ok()).unwrap_or(0),
        limit: flag_value(args, "--limit").and_then(|v| v.parse().ok()),
    }
}

fn wants_json(args: &[String]) -> bool {
    args.iter().any(|a| a == "--json")
}

fn print_json<T: serde::Serialize>(value: &T) {
    println!("{}", serde_json::to_string_pretty(value).unwrap_or_else(|e| e.to_string()));
}

/// An address (`0x…`, bare hex, decimal), or the name of a function.
fn address_or_name(s: &Session, arg: &str) -> u64 {
    s.resolve(arg).unwrap_or_else(|e| { eprintln!("error: {e}"); exit(2) })
}

fn print_ranges(img: &Image, sym: &symbols::Symbols, funcs: &[(u64, u64)], arch_label: &str) {
    println!("{:<6} functions discovered ({arch_label})", funcs.len());
    println!("{:#018}  {:8}  NAME", "VA", "SIZE");
    for (start, end) in funcs {
        let name = label(sym, img, *start);
        let name = if name.is_empty() { format!("sub_{start:x}") } else { name };
        let dem = symbols_ext::demangle(&name)
            .map(|d| format!("  ; {d}"))
            .unwrap_or_default();
        println!("{:#018x}  {:8}  {name}{dem}", start, end.saturating_sub(*start));
    }
}

/// `info <bin>`: the file at a glance.
fn cmd_info(s: &Session, args: &[String]) {
    let i = s.info();
    if wants_json(args) {
        print_json(&i);
        return;
    }
    let rights = |read: bool, write: bool, execute: bool| format!("{}{}{}", if read { "r" } else { "-" }, if write { "w" } else { "-" }, if execute { "x" } else { "-" });
    println!("file       : {}", i.path);
    println!("format     : {} (arch {}, {}-bit{})", i.format.name(), i.arch, i.bitness, if i.little_endian { "" } else { ", big-endian" });
    println!("sha256     : {}", i.sha256);
    println!("image base : {:#x}", i.image_base);
    println!("entry      : {:#x}", i.entry);
    println!("sections   :  (name, range, code, rights)");
    for sec in &i.sections {
        let own = i.regions.iter().find(|r| r.va_start == sec.start && r.va_end == sec.end);
        println!("  {:10} {:#018x}-{:#018x} {} exec{}", sec.name, sec.start, sec.end, if sec.executable { "[X]" } else { "[ ]" },
            own.map(|r| format!("  {}", rights(r.read, r.write, r.execute))).unwrap_or_default());
    }
    // (the file's own sections, where a load section is a whole segment)
    if i.regions.len() > i.sections.len() {
        println!("regions    :");
        for r in &i.regions {
            println!("  {:24} {:#018x}-{:#018x} {}{}", r.name, r.va_start, r.va_end, rights(r.read, r.write, r.execute),
                if r.zerofill { "  (no bytes in the file)" } else { "" });
        }
    }
    let (n, l) = (i.imports.len(), i.libraries.len());
    println!("imports    : {n} symbol{}, from {l} librar{}", if n == 1 { "" } else { "s" }, if l == 1 { "y" } else { "ies" });
    if !i.libraries.is_empty() {
        println!("             {}", i.libraries.join(", "));
    }
    println!("exports    : {}", i.exports.len());
    println!("functions  : {} ({} named, {} thunks, {} recorded by the file, {} incomplete, {} never returning)",
        i.functions, i.named, i.thunks, i.recorded, i.incomplete, i.noreturn);
    println!("strings    : {}", i.strings);
    println!("analysis   : {}", i.abilities.describe(&i.arch));
    if let Some(gaps) = &i.gaps_left {
        println!("gaps       : {gaps}");
    }
    if let Some(clr) = &i.clr {
        print!("{clr}");
    }
}

/// `functions <bin>`: every function with its size, its callers and its name
/// (an ISA with discovery only: the starts and ends it found).
fn cmd_functions(s: &Session, args: &[String]) {
    let arch = s.img.arch();
    if s.an.is_none() {
        if !s.abilities.discovery {
            println!("function discovery is not implemented for {arch}; disasm works");
        } else {
            print_ranges(&s.img, &s.sym, &s.ranges, arch);
        }
        return;
    }
    let page = s.functions(&cli_list(args));
    if wants_json(args) {
        print_json(&page);
        return;
    }
    println!("{:<6} functions discovered{}", page.total,
        if s.flirt_matches == 0 { String::new() } else { format!(", {} library (FLIRT)", s.flirt_matches) });
    println!("{:#018}  {:8}  {:6}  NAME", "VA", "SIZE", "XREFS");
    for f in &page.rows {
        let dem = symbols_ext::demangle(&f.name)
            .map(|d| format!("  ; {d}"))
            .unwrap_or_default();
        println!("{:#018x}  {:8}  {:6}  {}{}{}{}{}{}", f.address, f.size, f.callers, f.name, dem,
            if f.entry { "  ; entry" } else { "" },
            if f.thunk.is_some() { "  ; thunk" } else { "" },
            if f.incomplete { "  ; incomplete" } else { "" },
            if f.noreturn { "  ; noreturn" } else { "" });
    }
    if page.rows.len() < page.total {
        println!("-- {} shown of {} (--offset, --limit)", page.rows.len(), page.total);
    }
    if let Some(clr) = dotnet::inspect(&s.img.data) {
        println!("clr {}  {} type(s)  {} method(s)  (metadata, not a C# decompiler)",
            clr.runtime, clr.types.len(), clr.methods.len());
        for t in &clr.types {
            println!("type {t}");
        }
        for (name, rva) in &clr.methods {
            if *rva == 0 {
                println!("method {name}  ; no CIL body");
            } else {
                println!("method {name}  {:#018x}", s.img.image_base + *rva as u64);
            }
        }
    }
}

/// `switches <bin>`: the switch tables. On x86 they are looked for over the
/// whole image as before; elsewhere (AArch64) they are the ones the
/// analysis read from the code while building the functions.
fn cmd_switches(s: &Session) {
    let jts: Vec<jumptable::JumpTable> = if matches!(s.img.arch(), "x86" | "x64" | "16") {
        jumptable::find_jump_tables(&s.img)
    } else {
        match s.switches() {
            Ok(found) => found.to_vec(),
            Err(e) => { eprintln!("error: {e}"); exit(2) }
        }
    };
    if jts.is_empty() {
        println!("no jump tables found");
        return;
    }
    for jt in &jts {
        println!(
            "switch at {:#018x}  table {:#018x}  {} cases  ({})",
            jt.switch_va, jt.table_va, jt.entries.len(),
            if jt.bounded { "bounded by cmp" } else { "unbounded: read while targets are code" }
        );
        for (i, t) in jt.entries.iter().enumerate() {
            // (a case that is a function the file names)
            let named = s.names.get(t).map(|n| format!("  {}", symbols_ext::demangle(n).unwrap_or_else(|| n.clone()))).unwrap_or_default();
            println!("    case {i:3}: {t:#018x}{named}");
        }
    }
}

/// `symbols <bin>`: exports, the symbol table, the DWARF names, the public
/// symbols of a PDB beside the file.
fn cmd_symbols(s: &Session, args: &[String]) {
    let kind = flag_value(args, "--kind");
    let all = s.symbols(&List::default(), kind.as_deref()).rows;
    let page = cli_list(args).cut(all.iter().cloned());
    if wants_json(args) {
        print_json(&page);
        return;
    }
    let mut counts: std::collections::BTreeMap<&str, usize> = Default::default();
    for sym in &all {
        *counts.entry(sym.kind).or_default() += 1;
    }
    for sym in &page.rows {
        let dem = symbols_ext::demangle(&sym.name)
            .map(|d| format!("  ; {d}"))
            .unwrap_or_default();
        println!("{:#018x}  {:6}  {}{}", sym.address, sym.kind, sym.name, dem);
    }
    let n = |kind: &str| counts.get(kind).copied().unwrap_or(0);
    println!("-- {} exports, {} symbols, {} DWARF symbols, {} PDB symbols", n("export"), n("symbol"), n("dwarf"), n("pdb"));
    if page.rows.len() < page.total {
        println!("-- {} shown of {} (--offset, --limit)", page.rows.len(), page.total);
    }
}

/// `strings <bin>`: the strings of the file (where the analysis tells them
/// from code: x86, AArch64; elsewhere every string found).
fn cmd_strings(s: &Session, args: &[String]) {
    let utf16_only = args.iter().any(|a| a == "--utf16");
    let min_len = flag_value(args, "--min-len").and_then(|v| v.parse().ok()).unwrap_or(4);
    let page = s.strings_matching(&cli_list(args), min_len);
    if wants_json(args) {
        print_json(&page);
        return;
    }
    // one string per line: control characters are escaped
    for st in &page.rows {
        if utf16_only && !st.utf16 { continue; }
        println!("{:#018x}  {}{:6}  {}", st.address, if st.utf16 { "u" } else { " " }, st.length, session::one_line(&st.text));
    }
}

/// `calls <bin> [--filter=t]`: who calls whom, a line for each pair.
fn cmd_calls(s: &Session, args: &[String]) {
    let calls = s.calls().unwrap_or_else(|e| { eprintln!("error: {e}"); exit(2) });
    let pairs: std::collections::BTreeSet<(u64, u64)> = calls.into_iter().map(|(caller, _, callee)| (caller, callee)).collect();
    let list = cli_list(args);
    let rows: Vec<(u64, String, u64, String)> = pairs.iter()
        .filter(|(a, b)| list.takes(*a, &s.name(*a)) || list.takes(*b, &s.name(*b)))
        .map(|(a, b)| (*a, s.name(*a), *b, s.name(*b)))
        .skip(list.offset).take(list.limit.unwrap_or(usize::MAX)).collect();
    if wants_json(args) {
        print_json(&serde_json::json!({ "total": pairs.len(), "pairs": rows.iter()
            .map(|(a, an, b, bn)| serde_json::json!({ "caller": a, "caller_name": an, "callee": b, "callee_name": bn })).collect::<Vec<_>>() }));
        return;
    }
    for (_, caller, _, callee) in &rows {
        println!("{caller} -> {callee}");
    }
}

/// `search <bin> "<hex bytes, ?? for any>" [--max n]`.
fn cmd_search(s: &Session, pattern: &str, args: &[String]) {
    let max = flag_value(args, "--max").and_then(|v| v.parse().ok()).unwrap_or(usize::MAX);
    let (hits, more) = s.search_within(pattern, max).unwrap_or_else(|e| { eprintln!("error: {e}"); exit(1) });
    for va in &hits {
        println!("{va:#018x}");
    }
    println!("{} match(es){}", hits.len(), if more { format!(" (--max {max}: there are more)") } else { String::new() });
}

/// `xrefs <bin> <va|name>`: every reference to an address.
fn cmd_xrefs(s: &Session, va: u64, args: &[String]) {
    let xrefs = s.xrefs_to(va).unwrap_or_else(|e| { eprintln!("error: {e}"); exit(2) });
    if wants_json(args) {
        print_json(&serde_json::json!({ "address": va, "name": s.describe(va), "xrefs": xrefs }));
        return;
    }
    let mut any = false;
    for x in &xrefs {
        any = true;
        if x.kind == "data" {
            println!("{:#018x}  data", x.from);
        } else {
            // (a reference from outside every function comes from `-`)
            let f = x.function.unwrap_or(0);
            println!("{:#018x}  {:5} from {} ({f:#x})", x.from, if x.kind == "call" { "call" } else { "jmp" }, x.function.map_or("-".to_string(), |f| s.name(f)));
        }
    }
    if !any {
        println!("no references to {va:#x}");
    }
}

/// `disasm <bin> <va|name> [--count n]`: the instructions from an address, in
/// the image's ISA; what a branch or an addressed datum is called, when it
/// has a name.
fn cmd_disasm(s: &Session, va: u64, count: usize, args: &[String]) {
    let section = s.img.section_of(va).map(|s| s.name.clone()).unwrap_or_else(|| "?".into());
    let list = match s.disasm(va, count) {
        Ok(list) => list,
        Err(e) => { println!("{e}"); return; }
    };
    if wants_json(args) {
        print_json(&serde_json::json!({ "address": va, "section": section, "count": list.len(), "instructions": list }));
        return;
    }
    println!("; section {section}");
    // (a function's start carries its name; elsewhere a name the file gives)
    match s.function_at(va) {
        Some(f) => println!("{}:", f.name),
        None => {
            let name = label(&s.sym, &s.img, va);
            if !name.is_empty() {
                println!("{name}:");
            }
        }
    }
    for i in &list {
        // (a name is worth a comment: `sub_…` and a bare address are not)
        let named = i.comment.as_deref().filter(|c| !c.starts_with("sub_"));
        match (i.target, named, i.bytes.is_empty()) {
            (Some(t), Some(n), _) => println!("{:#018x}  {:24} {:40} ; {n}({t:#x})", i.address, session::hex_bytes(&i.bytes), i.text),
            (_, _, true) => println!("{:#018x}  {}", i.address, i.text),
            (_, _, false) => println!("{:#018x}  {:24} {}", i.address, session::hex_bytes(&i.bytes), i.text),
        }
    }
}

/// `verify <bin> <va|--all> [--runs n]`: run each function's machine code
/// and its decompilation side by side (see `dec::verify`).
fn cmd_verify(s: &Session, args: &[String]) {
    use tapetum::dec::verify::{self, Verdict};
    let all = args.iter().any(|a| a == "--all");
    let target = if all { 0 } else { address_or_name(s, &args[3]) };
    let mut opts = verify::Options::default();
    if let Some(n) = flag_value(args, "--runs").and_then(|v| v.parse().ok()) { opts.runs = n; }
    if let Some(n) = flag_value(args, "--steps").and_then(|v| v.parse().ok()) { opts.max_steps = n; }
    let verbose = args.iter().any(|a| a == "-v" || a == "--verbose");
    std::thread::scope(|scope| {
        std::thread::Builder::new().stack_size(512 << 20).spawn_scoped(scope, || {
            let prog = s.program().unwrap_or_else(|e| { eprintln!("error: {e}"); exit(2) });
            let vas: Vec<u64> = if all {
                prog.an.functions.iter().filter(|f| f.thunk.is_none() && !prog.fragment_of.contains_key(&f.va)).map(|f| f.va).collect()
            } else { vec![target] };
            let t0 = std::time::Instant::now();
            let (mut agree, mut wrong, mut undef, mut unknown, mut failed) = (0usize, 0usize, 0usize, 0usize, 0usize);
            let (mut cov, mut tot) = (0usize, 0usize);
            let mut why: std::collections::BTreeMap<String, usize> = Default::default();
            let mut pads = 0usize;
            for va in vas {
                // exception cleanup runs only while unwinding, in its parent's
                // frame: not verifiable on its own, counted apart
                if all && verify::is_unwinding_code(&prog, va) {
                    pads += 1;
                    if verbose { println!("excluded   {va:#x} (exception cleanup part)"); }
                    continue;
                }
                let t1 = std::time::Instant::now();
                let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| verify::check(&prog, va, &opts)));
                // REA_DEC_TRACE: each function and its time, to find a slow one
                if std::env::var_os("REA_DEC_TRACE").is_some() { eprintln!("{va:#x} {:.3} s", t1.elapsed().as_secs_f64()); }
                let name = prog.ident(va);
                match r {
                    Ok(Ok(rep)) => {
                        let line = match &rep.verdict {
                            Verdict::Agree => {
                                agree += 1; cov += rep.covered; tot += rep.instructions;
                                format!("agree      {va:#x} {name}: {}/{} runs, {}/{} instructions executed", rep.conclusive, rep.runs, rep.covered, rep.instructions)
                            }
                            Verdict::Wrong { stage, run, what } => { wrong += 1; format!("WRONG      {va:#x} {name} [{stage}, run {run}]: {what}") }
                            Verdict::Undefined { stage, run, what } => { undef += 1; format!("UNDEFINED  {va:#x} {name} [{stage}, run {run}]: {what}") }
                            Verdict::Unknown(w) => {
                                unknown += 1;
                                // group the reasons: the text before any address
                                let key = w.split(" at 0x").next().unwrap_or(w).split(" 0x").next().unwrap_or(w).to_string();
                                *why.entry(key).or_default() += 1;
                                format!("unknown    {va:#x} {name}: {w}")
                            }
                        };
                        if !all || verbose || !matches!(rep.verdict, Verdict::Agree | Verdict::Unknown(_)) { println!("{line}"); }
                        if !all && !rep.unknown.is_empty() && matches!(rep.verdict, Verdict::Agree) {
                            for u in &rep.unknown { println!("  inconclusive run: {u}"); }
                        }
                    }
                    Ok(Err(e)) => { failed += 1; println!("error      {va:#x} {name}: {e}"); }
                    Err(_) => { failed += 1; println!("PANIC      {va:#x} {name}"); }
                }
            }
            if all {
                let n = agree + wrong + undef + unknown + failed;
                let pct = |k: usize| 100.0 * k as f64 / n.max(1) as f64;
                println!("functions      : {n} (thunks and {pads} exception cleanup parts or interrupt handlers excluded), {} runs each", opts.runs);
                println!("agree          : {agree} ({:.1} %), {:.1} % of their instructions executed", pct(agree), 100.0 * cov as f64 / tot.max(1) as f64);
                println!("wrong          : {wrong} ({:.1} %)", pct(wrong));
                println!("undefined      : {undef} ({:.1} %)", pct(undef));
                println!("inconclusive   : {unknown} ({:.1} %)", pct(unknown));
                println!("errors/panics  : {failed}");
                let mut why: Vec<(String, usize)> = why.into_iter().collect();
                why.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
                for (w, k) in why.iter().take(12) { println!("  {k:6}  {w}"); }
                println!("time           : {:.2} s", t0.elapsed().as_secs_f64());
            }
        }).expect("thread").join().ok();
    });
}

/// `decompile <bin> <va>`: C for one function; `--il` prints the optimized
/// IL, `--listing` the old per-instruction lift; `--all` decompiles every
/// function and prints totals (`--out file` keeps the C).
fn cmd_decompile(s: &Session, args: &[String]) {
    let all = args.iter().any(|a| a == "--all");
    if args.iter().any(|a| a == "--listing") && !all {
        return cmd_decompile_listing(&s.img, &s.sym, &address_or_name(s, &args[3]));
    }
    let il = args.iter().any(|a| a == "--il");
    let out = flag_value(args, "--out");
    let target = if all { 0 } else { address_or_name(s, &args[3]) };
    // deep call chains recurse through prototype inference
    std::thread::scope(|scope| {
        std::thread::Builder::new().stack_size(512 << 20).spawn_scoped(scope, || {
            let prog = s.program().unwrap_or_else(|e| { eprintln!("error: {e}"); exit(2) });
            if !all {
                if il {
                    match prog.dump(target) { Ok(t) => println!("{t}"), Err(e) => { eprintln!("error: {e}"); exit(2) } }
                    return;
                }
                if let Some(c) = s.sym.comment_of(target) { println!("/* {c} */"); }
                match prog.decompile(target) {
                    Ok(d) => {
                        println!("{}", d.text);
                        eprintln!("-- {} instructions -> {} lines, {} goto, {} __asm", d.stats.instructions, d.stats.lines, d.stats.gotos, d.stats.asm);
                    }
                    Err(e) => { eprintln!("error: {e}"); exit(2) }
                }
                return;
            }
            let t0 = std::time::Instant::now();
            let mut text = String::new();
            let (mut ok, mut failed, mut panicked) = (0usize, 0usize, 0usize);
            let mut tot = tapetum::dec::emit::Stats::default();
            let mut goto_free = 0usize;
            // thunks and out-of-line fragments (part of their parent) are not separate
            let vas: Vec<u64> = prog.an.functions.iter().filter(|f| f.thunk.is_none() && !prog.fragment_of.contains_key(&f.va)).map(|f| f.va).collect();
            println!("fragments      : {} merged into their parent", prog.fragment_of.len());
            let mut defined: Vec<(String, String)> = Vec::new();
            let mut seen_ident: std::collections::HashSet<String> = Default::default();
            for va in vas {
                // REA_DEC_TRACE: each function and its time, to find a slow one
                let t1 = std::time::Instant::now();
                let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| prog.decompile(va)));
                if std::env::var_os("REA_DEC_TRACE").is_some() { eprintln!("{va:#x} {:.3} s", t1.elapsed().as_secs_f64()); }
                match r {
                    Ok(Ok(d)) => {
                        ok += 1;
                        tot.lines += d.stats.lines; tot.gotos += d.stats.gotos; tot.asm += d.stats.asm;
                        tot.instructions += d.stats.instructions; tot.vars += d.stats.vars;
                        if d.stats.gotos == 0 { goto_free += 1; }
                        if out.is_some() {
                            // one definition per identifier (FLIRT can give two functions one name)
                            if seen_ident.insert(d.ident.clone()) { defined.push((d.ident.clone(), d.signature.clone())); text.push_str(&d.text); }
                            else { text.push_str(&format!("#if 0 /* {va:#x}: second function named {} */\n{}#endif\n", d.ident, d.text)); }
                            text.push('\n');
                        }
                    }
                    Ok(Err(e)) => { failed += 1; if out.is_some() { text.push_str(&format!("// {va:#x}: error: {e}\n\n")); } }
                    Err(_) => { panicked += 1; if out.is_some() { text.push_str(&format!("// {va:#x}: PANIC\n\n")); } }
                }
            }
            if let Some(p) = &out {
                let full = prog.preamble(&defined) + text.as_str();
                std::fs::write(p, &full).unwrap_or_else(|e| { eprintln!("error: {e}"); exit(1) });
            }
            let n = ok + failed + panicked;
            println!("functions      : {n} (thunks excluded)");
            println!("decompiled     : {ok}  errors: {failed}  panics: {panicked}");
            println!("goto-free      : {goto_free} ({:.1} %)", 100.0 * goto_free as f64 / ok.max(1) as f64);
            println!("instructions   : {}", tot.instructions);
            println!("C lines        : {} ({:.2} per instruction)", tot.lines, tot.lines as f64 / tot.instructions.max(1) as f64);
            println!("goto           : {}", tot.gotos);
            println!("__asm          : {} ({:.2} % of instructions)", tot.asm, 100.0 * tot.asm as f64 / tot.instructions.max(1) as f64);
            println!("time           : {:.2} s", t0.elapsed().as_secs_f64());
        }).expect("thread").join().ok();
    });
}

fn cmd_decompile_listing(img: &Image, sym: &symbols::Symbols, va: &u64) {
    let names = |v: u64| -> String {
        let mut n = label(sym, img, v);
        if n.is_empty() {
            n = symbols_ext::demangle(&format!("sub_{v:x}"))
                .map(|_| String::new())
                .unwrap_or_default();
        }
        // try demangling whatever we found
        if !n.is_empty() {
            if let Some(d) = symbols_ext::demangle(&n) {
                return d;
            }
        }
        n
    };
    let d = decompile::decompile(img, *va, &names).unwrap_or_else(|e| { eprintln!("error: {e}"); exit(2) });
    if let Some(sig) = types::TypeStore::load(&img.path).fn_sig(*va) {
        println!("{sig}");
    }
    if let Some(c) = sym.comment_of(*va) {
        println!("/* {c} */");
    }
    println!("{}", d.text);
    eprintln!("-- {} instructions, {} blocks", d.n_instructions, d.n_blocks);
}

fn cmd_emulate(img: &Image, va: &u64, steps: usize, trace: bool, init: &std::collections::BTreeMap<String, u64>) {
    let r = emulate::emulate(img, *va, steps, trace, init);
    for (k, v) in init {
        println!("init {k:<4} = {v:#x}");
    }
    println!("steps        : {}", r.steps);
    println!("stopped      : {}", r.stopped_reason);
    println!("final rip    : {:#x}", r.final_rip);
    println!("rax          : {:#x}", r.rax);
    println!("memory writes: {}", r.overlay_writes);
    println!("vector skip : {}", r.vector_skipped);
    println!("calls        : {}", r.call_log.len());
    for (i, (site, target)) in r.call_log.iter().take(30).enumerate() {
        println!("  call {:2}: {site:#x} -> {target:#x}", i + 1);
    }
    if let Some(t) = &r.trace {
        println!("-- trace (last 30) --");
        for line in t.iter().rev().take(30).rev() {
            println!("  {line}");
        }
    }
}

/// `flirt-lib <out.reasig> <lib>...`: signatures of the named functions of
/// static libraries (module = file stem), written to one database.
fn cmd_flirt_lib(args: &[String]) {
    if args.len() < 4 {
        eprintln!("usage: tapetum flirt-lib <out.reasig> <static.lib>...");
        exit(2);
    }
    let mut all = Vec::new();
    for lib in &args[3..] {
        let module = std::path::Path::new(lib).file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
        let data = match std::fs::read(lib).map_err(|e| e.to_string()) {
            Ok(d) => d,
            Err(e) => { eprintln!("error: {lib}: {e}"); exit(1) }
        };
        match flirt::build_from_archive(&data, &module) {
            Ok(sigs) => { eprintln!("{module}: {} signature(s)", sigs.len()); all.extend(sigs); }
            Err(e) => { eprintln!("error: {lib}: {e}"); exit(1) }
        }
    }
    flirt::mark_collisions(&mut all);
    match flirt::save(&all, &args[2]) {
        Ok(n) => println!("{n} signature(s) -> {}", args[2]),
        Err(e) => { eprintln!("error: {e}"); exit(1) }
    }
}

fn cmd_flirt_build(img: &Image, module: &str, out: &str) {
    let sigs = flirt::build(img, module);
    if sigs.is_empty() {
        eprintln!("no signatures built (no exports/functions?)");
        exit(1);
    }
    match flirt::save(&sigs, out) {
        Ok(n) => println!("wrote {n} signatures to {out} (module {module})"),
        Err(e) => {
            eprintln!("error: {e}");
            exit(1);
        }
    }
}

fn cmd_flirt_scan(img: &Image, sym: &mut symbols::Symbols, db: &str, apply: bool) {
    let sigs = match flirt::load(db) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error loading {db}: {e}");
            exit(1);
        }
    };
    let matches = flirt::scan(img, &sigs);
    if matches.is_empty() {
        println!("no matches against {} signatures", sigs.len());
        return;
    }
    for m in &matches {
        println!("{:#018x}  {}!{}  ({} bytes)", m.va, m.module, m.name, m.length);
    }
    println!("-- {}/{} functions matched", matches.len(), sigs.len());
    if apply {
        for m in &matches {
            let full = format!("{}!{}", m.module, m.name);
            let _ = sym.rename(m.va, img.image_base, &full);
        }
        println!("applied {} renames to {}", matches.len(), sym_path(img));
    }
}

fn sym_path(img: &Image) -> String {
    let mut p = std::path::PathBuf::from(&img.path);
    p.set_extension("rsym");
    p.to_string_lossy().to_string()
}
