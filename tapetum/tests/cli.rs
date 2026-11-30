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
        "script", "plugin", "symbolic", "flirt-lib", "flirt-build", "flirt-scan", "analyze", "ir", "plugins"] {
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
