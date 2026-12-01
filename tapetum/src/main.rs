//! tapetum — a reverse-engineering workbench in pure Rust.
//!
//! The command line prints what the library works out: every command that
//! asks a binary goes through `tapetum::session` (the engine the MCP server
//! and the window use too), and none decides what a function is called or
//! how it is found. `tapetum` alone, or `tapetum help`, lists the commands.

/// A command of the line: how it is written, what it gives, its options, an example.
struct Help {
    command: &'static str,
    line: &'static str,
    what: &'static str,
    options: &'static str,
    example: &'static str,
}

/// Every command. The first screen, `help <command>`, `help all` and the
/// command table of `docs/REFERENCE.md` (a test keeps them equal) come from it.
const HELP: &[Help] = &[
    Help { command: "explain", line: "explain <file> [--out file] [--json]", what: "The program in one reading: what it is, what it can do (the network, files, the registry, other processes, cryptography…), the texts worth a look, signs of packing, and where to start reading. Each fact comes with the function it comes from.", options: "--out file  the reading written there", example: "tapetum explain program.exe" },
    Help { command: "info", line: "info <file>", what: "What the file is: its format, its sections, the libraries it needs, how many functions and strings were found.", options: "", example: "tapetum info program.exe" },
    Help { command: "functions", line: "functions <file> [--filter=text] [--offset=n --limit=n] [--no-flirt]", what: "The functions: address, size, who calls them, name.", options: "--filter=text  only those whose address or name holds the text\n--offset=n --limit=n  one page of them\n--no-flirt  without the signature databases", example: "tapetum functions program.exe --filter strcmp" },
    Help { command: "decompile", line: "decompile <file> <address|name|--all> [--out file] [--il] [--listing]", what: "A function as C (x86, x86-64, x86-16); an address inside a function gives the function.", options: "--all  every function\n--out file  all of it in one file\n--il  the IR as it was structured\n--listing  the first lift, an instruction at a time", example: "tapetum decompile program.exe 0x140001ef0" },
    Help { command: "strings", line: "strings <file> [--filter=text] [--min-len n] [--utf16]", what: "The texts of the program, each with its address.", options: "--filter=text  only those holding the text\n--min-len n  the shortest length kept\n--utf16  the UTF-16 strings only", example: "tapetum strings program.exe --filter password" },
    Help { command: "xrefs", line: "xrefs <file> <address|name>", what: "Who uses an address: the calls, the jumps, the data references.", options: "", example: "tapetum xrefs program.exe strcmp" },
    Help { command: "calls", line: "calls <file> [--filter=text]", what: "Who calls whom: a line for each pair.", options: "--filter=text  only the pairs whose caller or callee holds the text", example: "tapetum calls program.exe --filter malloc" },
    Help { command: "disasm", line: "disasm <file> <address|name> [--count n]", what: "The assembly from an address.", options: "--count n  how many instructions", example: "tapetum disasm program.exe 0x140001ef0 --count 12" },
    Help { command: "symbols", line: "symbols <file> [--kind=export|symbol|dwarf|pdb] [--filter=text]", what: "The names the file gives: exports, the symbol table, DWARF, a PDB.", options: "--kind=…  one of them\n--filter=text  only the names holding the text", example: "tapetum symbols program.exe --kind=export" },
    Help { command: "search", line: "search <file> \"48 8B ?? 89\" [--max n]", what: "A byte pattern; ?? stands for any byte.", options: "--max n  how many addresses", example: "tapetum search program.exe \"48 8B ?? 89\"" },
    Help { command: "switches", line: "switches <file>", what: "The switch statements and their cases (x86, ARM64).", options: "", example: "tapetum switches program.exe" },
    Help { command: "verify", line: "verify <file> <address|name|--all> [--runs n] [--steps n] [-v]", what: "A function's machine code and its decompiled C run on the same inputs, and whether they agree; an address inside a function gives the function.", options: "--all  every function\n--runs n  how many sets of inputs (8)\n--steps n  how far each run goes\n-v  the parts left out", example: "tapetum verify program.exe --all" },
    Help { command: "diff", line: "diff <fileA> <fileB>", what: "Two programs compared: what they share, what differs.", options: "", example: "tapetum diff program-v1.exe program-v2.exe" },
    Help { command: "similar", line: "similar <fileA> <fileB> [--top n]", what: "The functions of A that have a look-alike in B, the closest first.", options: "--top n  how many", example: "tapetum similar program-v1.exe program-v2.exe --top 20" },
    Help { command: "firmware", line: "firmware <file>", what: "The containers found in a firmware image: ELF, PE, DEX, uImage, SquashFS, gzip, zip…", options: "", example: "tapetum firmware update.bin" },
    Help { command: "dex-refs", line: "dex-refs <app.dex> <text> [--body]", what: "Android: the methods that load a string, or call what the text names.", options: "--body  with the lines of the methods' code that match", example: "tapetum dex-refs classes.dex \"android.intent.action.VIEW\"" },
    Help { command: "dex-reach", line: "dex-reach <a.dex,b.dex,...> <from> <sink[,sink...]> [--depth n] [--strings]", what: "Android: whether a method can reach a dangerous one, across several DEX files.", options: "--depth n  how far to follow the calls (12)\n--strings  the strings met on the way", example: "tapetum dex-reach classes.dex Lcom/app/Main; sendSms" },
    Help { command: "rename", line: "rename <file> <address|name> <name>", what: "Name a function or an address. Kept beside the file, in <file>.rsym.", options: "", example: "tapetum rename program.exe 0x140001ef0 usage" },
    Help { command: "comment", line: "comment <file> <address> <text...>", what: "Comment an address (kept in <file>.rsym).", options: "", example: "tapetum comment program.exe 0x140001ef0 prints the usage" },
    Help { command: "bookmark", line: "bookmark <file> <address> [name]", what: "Mark an address, to find it again (kept in <file>.rsym).", options: "", example: "tapetum bookmark program.exe 0x140001ef0 usage" },
    Help { command: "types", line: "types <file> [<name> <struct|enum|typedef> <field:type,...>]", what: "The types of the file, or define a structure, an enum or a typedef (kept in <file>.rstype).", options: "", example: "tapetum types program.exe RECORD struct len:uint32,data:ptr" },
    Help { command: "type-fn", line: "type-fn <file> <address> <return type> <name> [arg:type ...]", what: "Give a function its prototype (kept in <file>.rstype).", options: "", example: "tapetum type-fn program.exe 0x140001ef0 int usage argc:int64_t argv:char**" },
    Help { command: "analyze", line: "analyze <file> [--out file.json] [--cache file.json]", what: "All the analysis as one JSON document: the functions, their references, the strings.", options: "--out file.json  write it there\n--cache file.json  reuse the document when the file did not change", example: "tapetum analyze program.exe --out program.json" },
    Help { command: "ir", line: "ir <file> <address>", what: "A function's IR and control-flow graph as JSON (x86).", options: "", example: "tapetum ir program.exe 0x140001ef0" },
    Help { command: "emulate", line: "emulate <file> <address> [--steps n] [--trace] [--rcx=0x10 ...]", what: "A function run on registers you choose, and what it leaves (x86-64).", options: "--steps n  how far\n--trace  each step\n--rcx=0x10 …  a register's starting value", example: "tapetum emulate program.exe 0x140003210 --rcx=0x10" },
    Help { command: "symbolic", line: "symbolic <file> <address> [--steps n]", what: "A function's result as an expression of its inputs, over a window of instructions.", options: "--steps n  how far", example: "tapetum symbolic program.exe 0x140003210" },
    Help { command: "script", line: "script <file> <script.rhai>", what: "A Rhai script run over the binary. A script has its limits (operations, calls, memory) and cannot take the machine.", options: "", example: "tapetum script program.exe count.rhai" },
    Help { command: "plugin", line: "plugin <file> <name|script.rhai>", what: "A plugin run over the binary: one of those `plugins` lists, or a script.", options: "", example: "tapetum plugin program.exe section-count" },
    Help { command: "plugins", line: "plugins", what: "The plugins there are.", options: "", example: "tapetum plugins" },
    Help { command: "flirt-build", line: "flirt-build <library> <module> <out.reasig>", what: "A signature database built from a program, to name its code inside another program.", options: "", example: "tapetum flirt-build msvcrt.dll msvcrt msvcrt.reasig" },
    Help { command: "flirt-lib", line: "flirt-lib <out.reasig> <static.lib>...", what: "A signature database built from static libraries.", options: "", example: "tapetum flirt-lib static.reasig libcmt.lib" },
    Help { command: "flirt-scan", line: "flirt-scan <file> <db.reasig> [--apply]", what: "The functions a signature database recognises.", options: "--apply  write their names beside the file", example: "tapetum flirt-scan program.exe msvcrt.reasig" },
    Help { command: "setup", line: "setup [--client claude|codex|gemini] [--project] [--dry-run] [--json]", what: "Connect your AI agent in one command (Claude Code, Codex, Gemini CLI): it gets tapetum's tools, and the skill that says which tool answers which question. It changes the agent's configuration.", options: "--client NAME  that agent alone\n--project  for this directory only, not for all your work (Gemini CLI always works in the directory it is in)\n--dry-run  say what would be done, do nothing", example: "tapetum setup" },
    Help { command: "mcp", line: "mcp", what: "The MCP server: an AI agent's way into tapetum (25 tools). `tapetum help mcp` says how to connect one.", options: "", example: "tapetum mcp" },
    Help { command: "ui", line: "ui [file]", what: "A native window: the functions, the strings, the disassembly and the C (Windows only).", options: "", example: "tapetum ui program.exe" },
    Help { command: "dbg", line: "dbg <file> --bp=0xVA[,...] [--args \"a b\"] [--remote host:port] [--key k] [--hold] [--pid N] [--hwbp=VA] [--mem=VA:len]", what: "A program run under the debugger, stopped where you say (Windows: x64, WOW64, 16-bit DOS).", options: "--bp=0xVA[,...]  breakpoints, by address\n--hwbp=VA  a hardware breakpoint\n--mem=VA:len  the memory shown at each stop\n--args \"…\"  the program's arguments\n--pid N  attach to a running process\n--remote host:port --key k  through a remote agent, dbg-serve\n--hold  leave the program running after the session", example: "tapetum dbg program.exe --bp=0x140001ef0" },
    Help { command: "dbg-serve", line: "dbg-serve [--listen 127.0.0.1] [--port 47632] [--key k]", what: "The debugger's remote agent: a tapetum on another machine connects to it.", options: "", example: "tapetum dbg-serve --port 47632" },
];

/// The first screen: five commands to start with, then where each goal leads.
const WELCOME: &str = "tapetum — see inside a binary: its functions, its strings, and C for each one

  tapetum explain program                  what it is and what it can do, in one reading
  tapetum info program                     what the file is, what it needs, what was found
  tapetum decompile program <address>      a function as C
  tapetum strings program --filter txt     the texts
  tapetum xrefs program <address>          who uses it

I want to…                                       Command
  know what a program is and what it can do →   explain
  know what a file is, and what it needs    →   info
  see what a program does, as C             →   decompile          (all of it: --all --out program.c)
  list its functions, find one by name      →   functions --filter
  find a text, and where the code uses it   →   strings --filter    then    xrefs
  see who calls whom                        →   calls    ·    xrefs
  read the assembly                         →   disasm
  search for bytes                          →   search \"48 8B ?? 89\"
  see the switch statements                 →   switches
  see the names the file gives              →   symbols
  check that the decompiled C is right      →   verify
  compare two versions of a program         →   diff    ·    similar
  look inside a firmware image              →   firmware
  Android: a .dex file                      →   dex-refs    ·    dex-reach
  keep my names and notes beside the file   →   rename  ·  comment  ·  bookmark  ·  types  ·  type-fn
  have everything as JSON                   →   analyze    ·    ir     (and --json on any listing)
  run a function on registers I choose      →   emulate    ·    symbolic
  script it                                 →   script    ·    plugin    ·    plugins
  name library code by its bytes            →   flirt-build  ·  flirt-lib  ·  flirt-scan
  let my AI agent use it                    →   setup                (then mcp; tapetum help mcp)
  debug a program, or open the window       →   dbg  ·  dbg-serve  ·  ui     (Windows)

Any file: PE (Windows), ELF (Linux), Mach-O (macOS), a DOS program, or a raw
blob (--arch=x64 --base=0x1000). Any address: 0x140001ef0, a decimal, or a
name. Any listing: --json.

More: tapetum help <command>  ·  tapetum help all  ·  tapetum help mcp";

const VERSION: &str = env!("CARGO_PKG_VERSION");

fn overview() -> String {
    format!("{WELCOME}\n\n{VERSION}  ·  https://github.com/serameza/tapetum  ·  Apache-2.0")
}

/// `help <command>`: how it is written, what it gives, its options, an example.
fn command_help(h: &Help) -> String {
    let mut out = format!("tapetum {}\n\n    {}\n", h.line, h.what);
    if !h.options.is_empty() {
        out.push_str("\n    Options:\n");
        for option in h.options.split('\n') {
            let (flag, what) = option.split_once("  ").unwrap_or((option, ""));
            out.push_str(&format!("      {flag:<28} {what}\n"));
        }
    }
    out.push_str(&format!("\n    Example:\n      {}\n", h.example));
    out
}

/// `help all`: every command, its line and what it gives.
fn all_help() -> String {
    let mut out = format!("tapetum {} — every command\n\nAny file: PE (Windows), ELF (Linux), Mach-O (macOS), a DOS program, or a raw blob (--arch=x64 --base=0x1000).\nAny address: 0x140001ef0, a decimal, or a name. The listings answer in JSON with --json.\n\n", VERSION);
    for h in HELP {
        out.push_str(&format!("  {}\n      {}\n", h.line, h.what));
        if !h.options.is_empty() {
            for option in h.options.split('\n') {
                out.push_str(&format!("      {option}\n"));
            }
        }
    }
    out.push_str("\nAn address is taken by a name too: one the file gives, a rename (`rename`), or sub_<address>.\n");
    out
}

/// `help --json`: the commands as a program reads them.
fn help_json() -> String {
    let list: Vec<serde_json::Value> = HELP.iter()
        .map(|h| serde_json::json!({ "command": h.command, "usage": h.line, "what": h.what, "options": h.options, "example": h.example }))
        .collect();
    serde_json::to_string_pretty(&serde_json::json!({ "version": VERSION, "commands": list })).unwrap()
}

/// `help mcp`: how an AI agent gets in.
const MCP_HELP: &str = "tapetum mcp — let an AI agent use tapetum

The server speaks the Model Context Protocol on stdin and stdout: 25 tools
(open a binary, its functions, who calls what, the strings, the decompiled C,
a decompilation checked, renames and comments). It starts no program, and it
marks everything read from a binary as untrusted.

The shortest way: tapetum setup does it for Claude Code, Codex and Gemini CLI
(it registers the server with the agent and writes the skill) — tapetum help setup.

By hand:
  Claude Code        claude mcp add tapetum -- tapetum mcp
  Codex              codex mcp add tapetum -- tapetum mcp
  Gemini CLI         gemini mcp add tapetum tapetum mcp
  Any other client, in its MCP configuration (the path of the executable when
  it is not on the PATH):
    { \"mcpServers\": { \"tapetum\": { \"command\": \"tapetum\", \"args\": [\"mcp\"] } } }

Then give the agent the tapetum skill, which tells it which tool answers which question:
  npx skills add serameza/tapetum";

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
const SESSION_COMMANDS: &[&str] = &["explain", "info", "functions", "strings", "xrefs", "disasm", "calls", "search", "switches", "symbols", "decompile", "verify", "rename", "comment"];

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let word = args.get(1).map(String::as_str);
    if matches!(word, None | Some("help") | Some("--help") | Some("-h")) {
        match args.get(2).map(String::as_str) {
            None => println!("{}", overview()),
            Some("all") => print!("{}", all_help()),
            Some("mcp") => println!("{MCP_HELP}"),
            Some("--json") => println!("{}", help_json()),
            Some(name) => match HELP.iter().find(|h| h.command == name) {
                Some(h) => print!("{}", command_help(h)),
                None => {
                    eprintln!("no help for `{name}`: `tapetum help` lists the commands");
                    exit(2);
                }
            },
        }
        return;
    }
    if matches!(word, Some("--version") | Some("-V")) {
        println!("tapetum {VERSION}");
        return;
    }
    if args.len() >= 2 && args[1] == "mcp" {
        // deep call chains recurse through prototype inference
        std::thread::Builder::new().stack_size(512 << 20).spawn(tapetum::mcp::serve).expect("thread").join().ok();
        return;
    }
    if args.len() >= 2 && args[1] == "setup" {
        // (no binary to open: flags alone)
        let (mut only, mut bad) = (None, None);
        let (mut project, mut dry, mut json) = (false, false, false);
        let mut i = 2;
        while i < args.len() {
            match args[i].as_str() {
                "--client" if i + 1 < args.len() && !args[i + 1].starts_with("--") => { only = Some(args[i + 1].clone()); i += 2; }
                "--project" => { project = true; i += 1; }
                "--dry-run" => { dry = true; i += 1; }
                "--json" => { json = true; i += 1; }
                other => { bad = Some(other.to_string()); i += 1; }
            }
        }
        if let Some(bad) = bad {
            eprintln!("error: `setup` does not take `{bad}`\nusage: tapetum setup [--client claude|codex|gemini] [--project] [--dry-run] [--json]\n  `tapetum help setup` says more");
            exit(2);
        }
        let outcomes = match tapetum::setup::run(only.as_deref(), project, dry) {
            Ok(o) => o,
            Err(e) => { eprintln!("error: {e}"); exit(2); }
        };
        if json { println!("{}", serde_json::to_string_pretty(&outcomes).unwrap()); } else { print!("{}", tapetum::setup::render(&outcomes)); }
        if !dry && !outcomes.iter().any(|o| o.status.starts_with("connected") || o.status == "already connected") { exit(1); }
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
        // (a command given without its file: say how it is written)
        match HELP.iter().find(|h| h.command == args[1]) {
            Some(h) => eprintln!("usage: tapetum {}\n  {}\n  `tapetum help {}` says more", h.line, h.what, h.command),
            None => eprintln!("{}", overview()),
        }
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
        eprintln!("note: --sym has no effect any more: every register starts symbolic");
    }
    println!("symbolic: own solver (no Z3), {} bytes at {va:#x}", code.len());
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
        "explain" => {
            let report = tapetum::explain::explain(&s);
            let mut body = if args.iter().any(|a| a == "--json") { serde_json::to_string_pretty(&report).unwrap() } else { tapetum::explain::render(&report) };
            // (one last newline, on the screen and in a file alike)
            if !body.ends_with('\n') { body.push('\n'); }
            match flag_value(args, "--out") {
                Some(path) => if let Err(e) = std::fs::write(&path, &body) { eprintln!("error: {e}"); exit(1); },
                None => print!("{body}"),
            }
        }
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

/// That address as the start of its function: an address inside a function
/// (the instruction `xrefs` points at, for instance) names the function.
fn function_start(s: &Session, arg: &str) -> u64 {
    let va = address_or_name(s, arg);
    s.function_containing(va).map_or(va, |f| f.va)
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
    let target = if all { 0 } else { function_start(s, &args[3]) };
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
        return cmd_decompile_listing(&s.img, &s.sym, &function_start(s, &args[3]));
    }
    let il = args.iter().any(|a| a == "--il");
    let out = flag_value(args, "--out");
    let target = if all { 0 } else { function_start(s, &args[3]) };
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
