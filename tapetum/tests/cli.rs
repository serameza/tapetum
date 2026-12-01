//! The command line end to end. Every command that asks a binary goes
//! through the session, so an ARM64 file gets what an x86 file gets.
mod common;
use common::{dex, elf, pe, Temp};
use serde_json::Value;
use std::process::{Command, Output};

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_tapetum")).args(args).output().unwrap()
}

/// What the command printed, it having succeeded.
fn ok(args: &[&str]) -> String {
    let out = run(args);
    assert!(out.status.success(), "{args:?}: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn json_of(text: &str) -> Value {
    serde_json::from_str(text).unwrap_or_else(|e| panic!("{e}: {text}"))
}

#[test]
fn help_lists_every_command() {
    let usage = ok(&["help"]);
    for command in ["info", "functions", "xrefs", "calls", "disasm", "strings", "symbols", "search", "switches", "decompile", "verify", "emulate",
        "rename", "comment", "bookmark", "types", "type-fn", "dex-refs", "dex-reach", "firmware", "diff", "similar", "dbg", "dbg-serve", "mcp", "ui",
        "script", "plugin", "symbolic", "setup", "flirt-lib", "flirt-build", "flirt-scan", "analyze", "ir", "plugins"] {
        assert!(usage.contains(command), "help does not tell {command}");
    }
    assert!(usage.contains("--json") && usage.contains("--arch=") && usage.contains("--base"));
    assert_eq!(ok(&[]), usage);
}

/// What `help --json` says, the only place a program can read the commands.
fn help_json() -> Vec<Value> {
    json_of(&ok(&["help", "--json"]))["commands"].as_array().unwrap().clone()
}

#[test]
fn help_of_a_command_says_how_what_options_and_an_example() {
    let all = ok(&["help", "all"]);
    for h in help_json() {
        let (command, line, example) = (h["command"].as_str().unwrap(), h["usage"].as_str().unwrap(), h["example"].as_str().unwrap());
        let text = ok(&["help", command]);
        if command == "mcp" {
            // (a topic: how to connect an agent, said below)
            assert!(text.starts_with("tapetum mcp"), "{text}");
            continue;
        }
        assert!(text.starts_with(&format!("tapetum {line}\n\n    ")), "{command}: {text}");
        assert!(text.contains(&format!("      {example}\n")), "{command}: {text}");
        assert!(text.ends_with('\n') && !text.contains("[]\n"), "{command}: {text}");
        assert!(all.contains(&format!("  {line}\n      {}\n", h["what"].as_str().unwrap())), "`help all` does not tell {command}");
        assert!(line.starts_with(command), "{command}: {line}");
    }
    assert!(ok(&["help", "mcp"]).contains("claude mcp add tapetum -- tapetum mcp"));
    assert!(ok(&["help", "mcp"]).contains("codex mcp add tapetum -- tapetum mcp"));
}

/// The command table of `docs/REFERENCE.md` is the program's: it cannot drift.
#[test]
fn the_reference_document_lists_the_commands_as_the_program_does() {
    let doc = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../docs/REFERENCE.md")).unwrap();
    // (a cell of the table: the pipes of a code span are escaped, the options are joined by <br>)
    let unescape = |cell: &str| cell.trim().replace("\\|", "|").replace("<br>", "\n").to_string();
    let mut rows = Vec::new();
    for line in doc.lines().filter(|l| l.starts_with("| `") && l.ends_with(" |")) {
        let cells: Vec<String> = line[2..line.len() - 2].split(" | ").map(unescape).collect();
        if cells.len() == 5 {
            rows.push(cells);
        }
    }
    let commands = help_json();
    assert_eq!(rows.len(), commands.len(), "the document has {} command rows, the program {}", rows.len(), commands.len());
    for (cells, h) in rows.iter().zip(&commands) {
        let said = |key: &str| h[key].as_str().unwrap().to_string();
        let code = |c: &str| c.trim_matches('`').to_string();
        assert_eq!(code(&cells[0]), said("command"), "{cells:?}");
        assert_eq!(code(&cells[1]), said("usage"), "{cells:?}");
        assert_eq!(cells[2], said("what"), "{cells:?}");
        assert_eq!(cells[3].replace('`', ""), if said("options").is_empty() { "none".to_string() } else { said("options") }, "{cells:?}");
        assert_eq!(code(&cells[4]), said("example"), "{cells:?}");
    }
}

#[test]
fn x86_commands_in_text_and_json() {
    let dir = Temp::new();
    let bin = dir.file("two.exe", &pe(0x8664));
    let (info, functions, xrefs, disasm) = ("info", "functions", "xrefs", "disasm");
    let text = ok(&[info, &bin]);
    assert!(text.contains("format     : PE (arch x64, 64-bit)") && text.contains("sha256     : ") && text.contains(".text      0x0000000140001000-0x0000000140001200 [X] exec  r-x"), "{text}");
    assert!(text.contains("functions  : 2 (") && text.contains("analysis   : can: function graphs and references, decompile"), "{text}");
    let info = json_of(&ok(&[info, &bin, "--json"]));
    assert_eq!((info["arch"].as_str().unwrap(), info["format"].as_str().unwrap(), info["functions"].as_u64().unwrap()), ("x64", "pe", 2));

    let text = ok(&[functions, &bin]);
    assert!(text.contains("functions discovered") && text.contains("0x0000000140001010         6       0  sub_140001010"), "{text}");
    let page = json_of(&ok(&[functions, &bin, "--json"]));
    assert_eq!((page["total"].as_u64().unwrap(), page["rows"][0]["address"].as_u64().unwrap(), page["rows"][0]["size"].as_u64().unwrap()), (2, 0x140001000, 11));
    assert_eq!(json_of(&ok(&[functions, &bin, "--filter=1010", "--json"]))["total"], 1);

    let text = ok(&[xrefs, &bin, "0x140001005"]);
    assert!(text.contains("0x0000000140001002  jmp   from sub_140001000 (0x140001000)"), "{text}");
    assert!(ok(&[xrefs, &bin, "140001000"]).contains("no references to 0x140001000"));
    assert_eq!(json_of(&ok(&[xrefs, &bin, "0x140001005", "--json"]))["xrefs"][0]["from"], 0x140001002u64);

    let text = ok(&[disasm, &bin, "sub_140001010", "--count", "2"]);
    assert!(text.contains("; section .text") && text.contains("sub_140001010:") && text.contains("mov eax,2Ah") && text.contains("ret"), "{text}");
    let listing = json_of(&ok(&[disasm, &bin, "0x140001010", "--json"]));
    assert_eq!((listing["instructions"][0]["text"].as_str().unwrap(), listing["instructions"][0]["bytes"][0].as_u64().unwrap()), ("mov eax,2Ah", 0xb8));

    assert!(ok(&["search", &bin, "B8 2A 00"]).contains("0x0000000140001010"));
    assert!(ok(&["search", &bin, "B8 2A", "--max", "1"]).contains("1 match(es) (--max 1: there are more)"));
    assert_eq!(json_of(&ok(&["strings", &bin, "--json"]))["total"], 0);
    assert_eq!(json_of(&ok(&["symbols", &bin, "--json"]))["total"], 0);
    assert!(ok(&["symbols", &bin, "--kind=pdb"]).contains("-- 0 exports, 0 symbols, 0 DWARF symbols, 0 PDB symbols"));
    assert!(ok(&["switches", &bin]).contains("no jump tables found"));

    // the decompiler, by address or by name; and checked against the code
    assert!(ok(&["decompile", &bin, "140001010"]).contains("return 0x2a;"));
    assert!(ok(&["decompile", &bin, "sub_140001010"]).contains("int sub_140001010(void)"));
    assert!(ok(&["verify", &bin, "sub_140001010"]).starts_with("agree"));
    assert!(ok(&["emulate", &bin, "0x140001010"]).contains("rax          : 0x2a"));

    // an unknown name is refused; a bad pattern too
    assert!(!run(&["decompile", &bin, "no_such_function"]).status.success());
    assert!(!run(&["search", &bin, "zz"]).status.success());
}

#[test]
fn arm64_gets_functions_xrefs_calls_and_disassembly() {
    let dir = Temp::new();
    let bin = dir.file("arm64.exe", &pe(0xaa64));
    let text = ok(&["functions", &bin]);
    assert!(text.contains("functions discovered") && text.contains("0x0000000140001020         8       0  sub_140001020")
        && text.contains("0x0000000140001000        20       1  sub_140001000  ; entry"), "{text}");
    assert_eq!(json_of(&ok(&["functions", &bin, "--json"]))["total"], 3);

    let text = ok(&["xrefs", &bin, "0x140001000"]);
    assert!(text.contains("0x0000000140001020  call  from sub_140001020 (0x140001020)"), "{text}");
    assert_eq!(ok(&["calls", &bin]), "sub_140001020 -> sub_140001000\n");

    // the listing names the target, and an address the instruction reads
    let text = ok(&["disasm", &bin, "0x140001020", "--count", "2"]);
    assert!(text.contains("bl 0x140001000") && text.contains("ret"), "{text}");
    let listing = json_of(&ok(&["disasm", &bin, "0x140001020", "--json"]));
    assert_eq!((listing["instructions"][0]["target"].as_u64().unwrap(), listing["instructions"][0]["comment"].as_str().unwrap()), (0x140001000, "sub_140001000"));

    // what this image cannot do is refused before anything is printed
    let out = run(&["decompile", &bin, "0x140001000"]);
    assert!(!out.status.success() && out.stdout.is_empty() && String::from_utf8_lossy(&out.stderr).contains("x86"));

    // a name given once is a name to every command
    assert_eq!(ok(&["rename", &bin, "0x140001000", "takes_a_word"]), "renamed 0x140001000 -> takes_a_word\n");
    assert!(dir.path().join("arm64.rsym").is_file());
    assert!(ok(&["xrefs", &bin, "takes_a_word"]).contains("call  from sub_140001020 (0x140001020)"));
    assert!(ok(&["functions", &bin, "--filter=takes"]).contains("0x0000000140001000") && ok(&["functions", &bin, "--filter=takes"]).lines().count() == 3);
    assert!(ok(&["disasm", &bin, "0x140001020", "--count", "1"]).contains("; takes_a_word(0x140001000)"));
    assert!(ok(&["comment", &bin, "takes_a_word", "the entry"]).contains("comment at 0x140001000: the entry"));
    let text = ok(&["info", &bin]);
    assert!(text.contains("format     : PE (arch arm64, 64-bit)") && text.contains("functions  : 3 (") && text.contains("cannot (arm64): decompile"), "{text}");
}

#[test]
fn signatures_and_types_reach_the_decompiler() {
    let dir = Temp::new();
    let bin = dir.file("two.exe", &pe(0x8664));
    assert_eq!(ok(&["type-fn", &bin, "0x140001010", "int", "answer"]), "int answer()\n");
    assert!(ok(&["decompile", &bin, "answer"]).contains("int answer("));
    // the signature's name is the function's name
    assert!(ok(&["functions", &bin, "--filter=answer"]).contains("0x0000000140001010"));
    assert_eq!(ok(&["types", &bin, "FILE", "struct", "fd:int,name:char*"]), "struct FILE { fd:int,name:char* }\n");
    assert!(ok(&["types", &bin]).contains("0x140001010  int answer()") && ok(&["types", &bin]).contains("struct FILE { fd:int,name:char* }"));
    assert!(ok(&["bookmark", &bin, "0x140001010", "look here"]).contains("bookmark added"));
}

#[test]
fn blobs_and_isas_without_an_analysis() {
    let dir = Temp::new();
    // the ARM64 code of the fixture, without its PE wrapper
    let code: Vec<u8> = pe(0xaa64)[0x200..0x248].to_vec();
    let blob = dir.file("code.bin", &code);
    let text = ok(&["functions", &blob, "--arch=arm64", "--base=0x1000"]);
    assert!(text.contains("functions discovered") && text.contains("0x0000000000001000"), "{text}");
    assert!(ok(&["disasm", &blob, "0x1020", "--arch=arm64", "--base=0x1000", "--count", "1"]).contains("bl 0x1000"));
    assert!(ok(&["info", &blob, "--arch=arm64", "--base=0x1000"]).contains("arch arm64"));

    // an ELF: the entry is a function
    let elf = dir.file("tiny.elf", &elf(0x100, false));
    assert!(ok(&["functions", &elf]).contains("0x0000000000400080"), "{}", ok(&["functions", &elf]));

    // an ISA nothing is known about: said, and the rest still answers
    let mut bytes = pe(0x8664);
    common::u16le(&mut bytes, 0x84, 0x0200);
    let ia64 = dir.file("ia64.exe", &bytes);
    assert!(ok(&["functions", &ia64]).contains("function discovery is not implemented for ia64"));
    let text = ok(&["info", &ia64]);
    assert!(text.contains("arch ia64") && text.contains("cannot (ia64): function graphs and references"), "{text}");
    assert!(!run(&["calls", &ia64]).status.success());
}

#[test]
fn dex_commands() {
    let dir = Temp::new();
    let dex = dir.file("classes.dex", &dex());
    let out = run(&["dex-refs", &dex, "foo", "--body"]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("string  LFoo;->foo  loads \"foo\"") && text.contains("call    LFoo;->foo  -> LFoo;->foo") && text.contains("== LFoo;->foo"), "{text}");
    assert!(String::from_utf8_lossy(&out.stderr).contains("1 method(s) with code"));
    let text = ok(&["dex-reach", &dex, "foo", "foo"]);
    assert!(text.contains("roots: 1") && text.contains("SINK LFoo;->foo") && text.contains("reached: 1 method(s) with code, 1 sink call(s)"), "{text}");
    assert!(ok(&["strings", &dex]).contains("foo"));
    assert!(!run(&["dex-reach", &dex, "foo"]).status.success());
}

/// An address inside a function — the instruction `xrefs` points at — names
/// the function for `decompile` and `verify`.
#[test]
fn an_address_inside_a_function_names_the_function() {
    let dir = Temp::new();
    let bin = dir.file("two.exe", &pe(0x8664));
    let whole = ok(&["decompile", &bin, "0x140001010"]);
    assert!(whole.contains("// 0x140001010"), "{whole}");
    assert_eq!(ok(&["decompile", &bin, "0x140001012"]), whole);
    assert_eq!(ok(&["decompile", &bin, "0x140001015"]), whole);
}

/// `explain`: what a program is, what it can do and with which functions,
/// its texts, its signs of packing, where to start — in text, in JSON, and
/// written to a file.
#[test]
fn explain_says_what_a_program_is_and_what_it_can_do() {
    let dir = Temp::new();
    let path = dir.file("tool.exe", &common::pe_with_imports());
    let text = ok(&["explain", &path]);
    assert!(text.starts_with("In short: A 64-bit PE: a command-line program of 3 584 bytes, made with Microsoft Visual C++. "), "{text}");
    assert!(text.contains("kind:                      a command-line program\n"), "{text}");
    assert!(text.contains("made with:                 Microsoft Visual C++ (the Rich header)\n"), "{text}");
    assert!(text.contains("built:                     2023-11-14 ("), "{text}");
    assert!(text.contains("digital signature:         none\n.NET:                      no\n"), "{text}");
    assert!(text.contains("needs:                     KERNEL32.dll: 2 imported functions\n"), "{text}");
    assert!(text.contains("  files          reads and writes files\n                 CreateFileW\n                 used by 0x140001000\n"), "{text}");
    assert!(text.contains("  anti-analysis  looks for a debugger or measures time (the compiler's own code often does)\n                 IsDebuggerPresent\n                 used by 0x140001020\n"), "{text}");
    assert!(text.contains("nothing found for: network, registry, runs programs, other processes, run-time code, services, cryptography, the machine, screen and keyboard, privileges\n"), "{text}");
    assert!(text.contains("  web address\n      0x00000001400020c0  \"http://example.com/update\"   read by 0x140001000\n"), "{text}");
    assert!(text.contains("  registry key\n      0x00000001400020e0  \"Software\\Microsoft\\Windows\\CurrentVersion\\Run\"\n"), "{text}");
    assert!(text.contains("Packing\n  a section is named `UPX0`: a packer's\n"), "{text}");
    assert!(text.contains("Where to start\n  0x0000000140001000                           the entry point\n"), "{text}");
    // the same reading for a program
    let report = json_of(&ok(&["explain", &path, "--json"]));
    assert_eq!(report["summary"], text.lines().next().unwrap().trim_start_matches("In short: "));
    let names: Vec<&str> = report["capabilities"].as_array().unwrap().iter().map(|c| c["name"].as_str().unwrap()).collect();
    assert_eq!(names, ["files", "anti-analysis"]);
    assert_eq!(report["capabilities"][0]["apis"], serde_json::json!(["CreateFileW"]));
    assert_eq!(report["capabilities"][0]["functions"][0], serde_json::json!([0x140001000u64, "sub_140001000"]));
    assert_eq!(report["packing"][0], "a section is named `UPX0`: a packer's");
    assert_eq!(report["texts"][0]["kind"], "web address");
    assert_eq!(report["start"][0][0], 0x140001000u64);
    // … and written where asked
    let out = dir.path().join("reading.txt");
    ok(&["explain", &path, "--out", out.to_str().unwrap()]);
    assert_eq!(std::fs::read_to_string(&out).unwrap(), text);
}

/// A file that imports nothing says so instead of listing what was not found.
#[test]
fn explain_says_when_there_is_nothing_imported() {
    let dir = Temp::new();
    let path = dir.file("tiny.elf", &elf(0x100, false));
    let text = ok(&["explain", &path]);
    assert!(text.starts_with("In short: A 64-bit ELF: a program of 256 bytes. "), "{text}");
    assert!(text.contains("kind:                      a program\n"), "{text}");
    assert!(text.contains("dynamic loader:            none: a static program\n"), "{text}");
    assert!(text.contains("  nothing to read in: the file imports no function"), "{text}");
    assert!(!text.contains("nothing found for") && !text.contains("nothing recognised"), "{text}");
    assert_eq!(json_of(&ok(&["explain", &path, "--json"]))["nothing_for"], serde_json::json!([]));
}

/// An agent that is not one: a program `name` on the `PATH` that writes the
/// words it is given to `$SETUP_LOG`, answers `answer`, and exits `code`.
fn fake_agent(bin: &std::path::Path, name: &str, answer: &str, code: i32) {
    let _ = std::fs::create_dir(bin);
    #[cfg(unix)]
    {
        let path = bin.join(name);
        std::fs::write(&path, format!("#!/bin/sh\nprintf '%s\\n' \"$@\" >> \"$SETUP_LOG\"\necho '{answer}'\nexit {code}\n")).unwrap();
        std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
    }
    #[cfg(windows)]
    std::fs::write(bin.join(format!("{name}.cmd")), format!("@echo off\r\necho %*>>\"%SETUP_LOG%\"\r\necho {answer}\r\nexit /b {code}\r\n")).unwrap();
}

/// `tapetum setup` with a home and a `PATH` of its own (the real one after
/// them when `rest`).
fn setup_in(bin: &std::path::Path, home: &std::path::Path, log: &std::path::Path, rest: bool) -> std::process::Command {
    let mut path = vec![bin.to_path_buf()];
    if rest { path.extend(std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default())); }
    let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_tapetum"));
    command.env("PATH", std::env::join_paths(path).unwrap()).env("USERPROFILE", home).env("HOME", home).env("SETUP_LOG", log);
    command
}

/// The words the fake agents were given, in the order they were.
fn given(log: &std::path::Path) -> Vec<String> {
    std::fs::read_to_string(log).unwrap_or_default().replace('"', "").split_whitespace().map(str::to_string).collect()
}

fn said(out: &Output) -> String {
    format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr))
}

/// `setup` connects an agent with the agent's own command, and writes it
/// the skill where it reads its skills.
#[test]
fn setup_connects_an_agent_with_its_own_command_and_writes_it_the_skill() {
    let dir = Temp::new();
    let (bin, home, log) = (dir.path().join("bin"), dir.path().join("home"), dir.path().join("log.txt"));
    let exe = env!("CARGO_BIN_EXE_tapetum");
    fake_agent(&bin, "claude", "Added stdio MCP server tapetum", 0);
    fake_agent(&bin, "gemini", "Added MCP server tapetum", 0);
    // for all the user's work: Claude Code keeps a server for that
    let out = setup_in(&bin, &home, &log, true).args(["setup", "--client", "claude", "--json"]).output().unwrap();
    assert!(out.status.success(), "{}", said(&out));
    let reading: Vec<Value> = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(reading.len(), 1);
    assert_eq!(reading[0]["status"], "connected");
    assert_eq!(reading[0]["command"], serde_json::json!(["mcp", "add", "-s", "user", "tapetum", "--", exe, "mcp"]));
    assert_eq!(given(&log), ["mcp", "add", "-s", "user", "tapetum", "--", exe, "mcp"]);
    assert_eq!(std::fs::read_to_string(home.join(".claude/skills/tapetum/SKILL.md")).unwrap(), include_str!("../../skills/tapetum/SKILL.md"));
    // for this directory alone
    let project = dir.path().join("project");
    std::fs::create_dir(&project).unwrap();
    let _ = std::fs::remove_file(&log);
    let out = setup_in(&bin, &home, &log, true).current_dir(&project).args(["setup", "--client", "claude", "--project"]).output().unwrap();
    assert!(out.status.success(), "{}", said(&out));
    assert_eq!(given(&log), ["mcp", "add", "-s", "project", "tapetum", "--", exe, "mcp"]);
    assert!(project.join(".claude/skills/tapetum/SKILL.md").is_file());
    // Gemini CLI keeps a server where it is, and takes no scope
    let _ = std::fs::remove_file(&log);
    let out = setup_in(&bin, &home, &log, true).current_dir(&project).args(["setup", "--client", "gemini"]).output().unwrap();
    let text = said(&out);
    assert!(out.status.success() && text.contains("connected") && text.contains("gemini mcp add tapetum"), "{text}");
    assert_eq!(given(&log), ["mcp", "add", "tapetum", exe, "mcp"]);
    assert!(project.join(".gemini/skills/tapetum/SKILL.md").is_file());
    assert!(!home.join(".gemini").exists());
}

/// A server registered already is registered again; an agent that is not
/// installed is said; a dry run runs nothing.
#[test]
fn setup_starts_over_says_what_is_missing_and_runs_nothing_on_a_dry_run() {
    let dir = Temp::new();
    let (bin, home, log) = (dir.path().join("bin"), dir.path().join("home"), dir.path().join("log.txt"));
    let exe = env!("CARGO_BIN_EXE_tapetum");
    fake_agent(&bin, "claude", "MCP server tapetum already exists in user config", 1);
    let add: Vec<String> = ["mcp", "add", "-s", "user", "tapetum", "--", exe, "mcp"].iter().map(|s| s.to_string()).collect();
    let mut expected = add.clone();
    expected.extend(["mcp", "remove", "-s", "user", "tapetum"].iter().map(|s| s.to_string()));
    expected.extend(add);
    let out = setup_in(&bin, &home, &log, true).args(["setup", "--client", "claude", "--json"]).output().unwrap();
    assert_eq!(json_of(&said(&out))[0]["status"], "already connected");
    assert_eq!(given(&log), expected);
    // (the tools work; the skill is there for them to be used well)
    assert!(home.join(".claude/skills/tapetum/SKILL.md").is_file());
    // not installed: said, and it fails
    let out = setup_in(&bin, &home, &log, false).args(["setup", "--client", "codex"]).output().unwrap();
    assert_eq!(out.status.code(), Some(1));
    let text = said(&out);
    assert!(text.contains("codex") && text.contains("Codex") && text.contains("not installed (not found on the PATH)"), "{text}");
    // a dry run runs nothing and writes nothing
    let out = setup_in(&bin, &home, &log, true).args(["setup", "--client", "claude", "--dry-run"]).output().unwrap();
    let text = said(&out);
    assert!(out.status.success() && text.contains("would connect") && text.contains("it would be written"), "{text}");
    // a name that is not an agent's, a flag that is not one
    assert_eq!(setup_in(&bin, &home, &log, true).args(["setup", "--client", "cursor"]).output().unwrap().status.code(), Some(2));
    assert_eq!(setup_in(&bin, &home, &log, true).args(["setup", "--please"]).output().unwrap().status.code(), Some(2));
}
