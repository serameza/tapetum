//! `tapetum mcp`: the protocol end to end (the real binary over stdio), and
//! every tool in-process (the server as a library).
mod common;
use common::{dex, pe, Temp};
use tapetum::mcp::Server;
use serde_json::{json, Value};
use std::io::Write;
use std::process::{Command, Stdio};

const TOOLS: [&str; 25] = [
    "open_binary", "close_binary", "get_binary_info", "explain_binary", "list_functions", "get_function", "decompile", "verify_decompilation", "disassemble",
    "xrefs", "call_graph", "list_strings", "search_bytes", "read_bytes", "list_symbols", "list_switches", "emulate", "rename", "set_comment",
    "set_function_signature", "list_comments", "scan_containers", "dex_info", "dex_refs", "dex_reach",
];

/// The real binary: every message, then the replies (one line each) in order.
fn over_stdio(msgs: &[String]) -> Vec<Value> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_tapetum")).arg("mcp")
        .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().unwrap();
    {
        let mut stdin = child.stdin.take().unwrap();
        for m in msgs { writeln!(stdin, "{m}").unwrap(); }
    }
    let out = child.wait_with_output().unwrap();
    String::from_utf8(out.stdout).unwrap().lines().map(|l| serde_json::from_str(l).unwrap_or_else(|e| panic!("{l:?}: {e}"))).collect()
}

fn call(id: u64, name: &str, args: Value) -> String {
    json!({ "jsonrpc": "2.0", "id": id, "method": "tools/call", "params": { "name": name, "arguments": args } }).to_string()
}

/// The text of a tool's result (panics with the whole reply when there is none).
fn text(result: &Value) -> &str {
    result["content"][0]["text"].as_str().unwrap_or_else(|| panic!("no text in {result}"))
}

/// A tool call's result.
fn called(reply: &Value) -> &Value {
    assert!(reply.get("result").is_some(), "{}", reply);
    &reply["result"]
}

#[test]
fn an_agent_opens_lists_decompiles_and_verifies_over_stdio() {
    let dir = Temp::new();
    let p = dir.file("two.exe", &pe(0x8664));
    let r = over_stdio(&[
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}"#.into(),
        r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#.into(),
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#.into(),
        call(3, "list_functions", json!({})),
        call(4, "open_binary", json!({ "path": p })),
        call(5, "list_functions", json!({})),
        call(6, "decompile", json!({ "function": "0x140001010" })),
        call(7, "verify_decompilation", json!({ "function": "0x140001000" })),
        call(8, "disassemble", json!({ "address": "0x140001010", "count": 2 })),
        call(9, "decompile", json!({ "function": "no_such_function" })),
        call(10, "no_such_tool", json!({})),
        r#"{"jsonrpc":"2.0","id":11,"method":"no/such/method"}"#.into(),
        r#"{"jsonrpc":"2.0","id":12,"method":"ping"}"#.into(),
    ]);
    // one reply per request, none for the notification
    assert_eq!(r.iter().map(|x| x["id"].as_u64().unwrap()).collect::<Vec<_>>(), (1..=12).collect::<Vec<_>>());
    assert_eq!(r[0]["result"]["protocolVersion"], "2025-03-26");
    let names: Vec<&str> = r[1]["result"]["tools"].as_array().unwrap().iter().map(|t| t["name"].as_str().unwrap()).collect();
    assert_eq!(names, TOOLS);
    // nothing open yet: a tool error, not a protocol error
    assert_eq!(r[2]["result"]["isError"], true);
    assert!(text(called(&r[3])).contains("2 functions"), "{}", text(called(&r[3])));
    assert_eq!(r[3]["result"]["structuredContent"]["arch"], "x64");
    assert!(text(called(&r[4])).contains("0x140001000") && text(called(&r[4])).contains("0x140001010"), "{}", text(called(&r[4])));
    assert_eq!(r[4]["result"]["structuredContent"]["total"], 2);
    assert!(text(called(&r[5])).contains("return 0x2a;"), "{}", text(called(&r[5])));
    assert_eq!(r[5]["result"]["_meta"]["untrusted_content"], true);
    assert!(text(called(&r[5])).starts_with(r[5]["result"]["structuredContent"]["code"].as_str().unwrap()));
    assert!(text(called(&r[6])).starts_with("agree"), "{}", text(called(&r[6])));
    assert!(text(called(&r[7])).contains("mov eax,2Ah") && text(called(&r[7])).contains("ret"), "{}", text(called(&r[7])));
    assert_eq!(r[8]["result"]["isError"], true);
    assert_eq!(r[9]["error"]["code"], -32602);
    assert_eq!(r[10]["error"]["code"], -32601);
    assert_eq!(r[11]["result"], json!({}));
}

#[test]
fn a_bad_line_a_batch_and_a_blank_line() {
    let r = over_stdio(&[
        "not json".into(),
        r#"{"jsonrpc":"2.0","id":7,"method":"ping"} {"jsonrpc":"2.0","id":8,"method":"ping"}"#.into(),
        String::new(),
        r#"[{"jsonrpc":"2.0","id":9,"method":"ping"},{"jsonrpc":"2.0","method":"notifications/cancelled"}]"#.into(),
    ]);
    // what is not JSON is one error line; two messages on one line are not JSON
    assert_eq!(r[0]["error"]["code"], -32700);
    assert_eq!(r[0]["id"], Value::Null);
    assert_eq!(r[1]["error"]["code"], -32700);
    // the blank line is nothing; the batch gets one reply, for its one request
    let batch = r[2].as_array().unwrap();
    assert_eq!(batch.len(), 1);
    assert_eq!(batch[0]["id"], 9);
}

// — in-process —

/// The server as a library: what a front-end embeds.
struct Agent { server: Server }

impl Agent {
    fn new() -> Agent { Agent { server: Server::new() } }

    /// A request; the whole reply.
    fn ask(&mut self, id: u64, method: &str, params: Value) -> Value {
        let line = json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params }).to_string();
        serde_json::from_str(&self.server.handle(&line).unwrap()).unwrap()
    }

    /// A tool call: its result (none but a tool error passes).
    fn tool(&mut self, name: &str, args: Value) -> Value {
        let r = self.ask(1, "tools/call", json!({ "name": name, "arguments": args }));
        assert!(r.get("result").is_some(), "{name}: {r}");
        let result = &r["result"];
        assert_eq!(result["_meta"]["untrusted_content"], true, "{name}");
        assert!(result["structuredContent"].is_object(), "{name}: {}", result);
        result.clone()
    }

    fn text(&mut self, name: &str, args: Value) -> String { text(&self.tool(name, args)).to_string() }

    /// A tool call that fails: what it says.
    fn fails(&mut self, name: &str, args: Value) -> String {
        let r = self.ask(1, "tools/call", json!({ "name": name, "arguments": args }));
        assert_eq!(r["result"]["isError"], true, "{name}: {r}");
        text(called(&r)).to_string()
    }

    fn open(&mut self, path: &str) -> String { self.text("open_binary", json!({ "path": path })) }
}

#[test]
fn every_reading_tool_answers_for_an_x86_image() {
    let dir = Temp::new();
    let p = dir.file("two.exe", &pe(0x8664));
    let mut a = Agent::new();
    assert!(a.fails("get_binary_info", json!({})).contains("no binary open"));
    assert!(a.text("open_binary", json!({ "path": p })).contains("arch x64 (64-bit)"));

    let info = a.tool("get_binary_info", json!({}));
    let t = text(&info);
    assert!(t.contains("two.exe  PE  arch x64 (64-bit)  base 0x140000000  entry 0x140001000") && t.contains("sha256 ") && t.contains("can: function graphs and references, decompile"), "{t}");
    assert_eq!(info["structuredContent"]["format"], json!("pe"));
    let text_region = info["structuredContent"]["regions"].as_array().unwrap().iter().find(|r| r["name"] == ".text").unwrap();
    assert_eq!((text_region["read"].as_bool(), text_region["write"].as_bool(), text_region["execute"].as_bool()), (Some(true), Some(false), Some(true)));

    let functions = a.tool("list_functions", json!({}));
    assert!(text(&functions).contains("0x140001000") && text(&functions).contains("0x140001010"));
    assert_eq!(functions["structuredContent"]["total"], 2);
    assert_eq!(functions["structuredContent"]["rows"][0]["name"], "sub_140001000");
    // a filter on the address, and on the name
    assert_eq!(a.tool("list_functions", json!({ "filter": "0x140001010" }))["structuredContent"]["total"], 1);
    assert_eq!(a.tool("list_functions", json!({ "filter": "1010", "limit": 1 }))["structuredContent"]["total"], 1);

    let detail = a.tool("get_function", json!({ "function": "0x140001000" }));
    let t = text(&detail);
    assert!(t.starts_with("0x140001000  sub_140001000  11 bytes, 3 blocks") && t.contains("called from (0):") && t.contains("calls (0):"), "{t}");
    assert_eq!(detail["structuredContent"]["function"]["address"], 0x140001000u64);

    let decompiled = a.tool("decompile", json!({ "function": 0x140001010u64 }));
    assert!(text(&decompiled).contains("return 0x2a;"));
    assert!(decompiled["structuredContent"]["code"].as_str().unwrap().contains("return 0x2a;"));
    assert!(a.text("verify_decompilation", json!({ "function": "0x140001000", "runs": 2 })).starts_with("agree"));

    let listing = a.tool("disassemble", json!({ "address": "0x140001000", "count": 4 }));
    assert!(text(&listing).contains("test ecx,ecx") && text(&listing).contains("mov eax,2Ah"), "{}", text(&listing));
    assert_eq!(listing["structuredContent"]["instructions"][0]["bytes"], json!([0x85, 0xc9]));
    assert_eq!(listing["structuredContent"]["instructions"][0]["address"], 0x140001000u64);

    assert!(a.text("xrefs", json!({ "address": "0x140001000" })).contains("no references to 0x140001000"));
    assert!(a.text("xrefs", json!({ "address": "0x140001005" })).contains("jump")); // the `je` inside the function

    assert!(a.text("call_graph", json!({})).contains("-- 0 pairs"));
    assert!(a.text("list_strings", json!({ "min_length": 1 })).starts_with("address             length text"));

    // (the pattern is in the code; the file's header region, mirrored at the low RVAs, holds it too)
    let found = a.tool("search_bytes", json!({ "pattern": "B8 2A 00 ?? 00" }));
    let addresses = found["structuredContent"]["addresses"].as_array().unwrap();
    assert!(addresses.contains(&json!(0x140001005u64)) && addresses.contains(&json!(0x140001010u64)), "{found}");
    assert!(a.text("search_bytes", json!({ "pattern": "B8 2A" })).contains("in sub_140001010"));
    assert_eq!(a.tool("search_bytes", json!({ "pattern": "B8 2A", "limit": 1 }))["structuredContent"]["more"], true);
    assert!(a.fails("search_bytes", json!({ "pattern": "ZZ" })).contains("bad pattern"));

    let bytes = a.tool("read_bytes", json!({ "address": 0x140001010u64, "length": 3 }));
    assert_eq!(bytes["structuredContent"]["hex"], "b82a00");
    assert_eq!(bytes["structuredContent"]["little_endian"]["u16"], 0x2ab8);
    assert_eq!(bytes["structuredContent"]["big_endian"]["u16"], 0xb82a);
    assert!(text(&bytes).contains("b8 2a 00"));

    assert_eq!(a.tool("list_symbols", json!({}))["structuredContent"]["total"], 0);
    assert_eq!(a.tool("list_symbols", json!({ "kind": "export" }))["structuredContent"]["total"], 0);
    assert!(a.text("list_switches", json!({})).contains("no switch table found"));
    assert_eq!(a.tool("list_comments", json!({}))["structuredContent"]["comments"], json!([]));

    let run = a.tool("emulate", json!({ "address": "0x140001010", "registers": { "rcx": "0x10", "rdx": 32 } }));
    assert_eq!(run["structuredContent"]["rax"], 42);
}

#[test]
fn arm64_functions_references_and_disassembly() {
    let dir = Temp::new();
    let p = dir.file("arm64.exe", &pe(0xaa64));
    let mut a = Agent::new();
    let opened = a.text("open_binary", json!({ "path": p }));
    assert!(opened.contains("3 functions") && opened.contains("arch arm64"), "{opened}");
    let info = a.tool("get_binary_info", json!({}));
    assert_eq!(info["structuredContent"]["abilities"]["functions"], true);
    assert_eq!(info["structuredContent"]["abilities"]["decompile"], false);
    assert!(text(&info).contains("cannot (arm64): decompile"), "{}", text(&info));

    let xrefs = a.text("xrefs", json!({ "address": "0x140001000" }));
    assert!(xrefs.contains("0x140001020  call   in sub_140001020 (0x140001020)"), "{xrefs}");
    let graph = a.text("call_graph", json!({}));
    assert!(graph.contains("sub_140001020 -> sub_140001000"), "{graph}");

    // an instruction names its target
    let listing = a.tool("disassemble", json!({ "address": "0x140001020", "count": 1 }));
    assert!(text(&listing).contains("0x140001000"), "{}", text(&listing));
    assert_eq!(listing["structuredContent"]["instructions"][0]["comment"], "sub_140001000");
    assert_eq!(listing["structuredContent"]["instructions"][0]["bytes"], json!([0xf8, 0xff, 0xff, 0x97]));

    let detail = a.text("get_function", json!({ "function": "0x140001020" }));
    assert!(detail.contains("called from (0)") && detail.contains("calls (1)") && detail.contains("0x140001020  ->  sub_140001000"), "{detail}");

    // what this image cannot do is said, as a tool error
    assert!(a.fails("decompile", json!({ "function": "0x140001000" })).contains("x86"));
    assert!(a.fails("emulate", json!({ "address": "0x140001000" })).contains("x86-64"));
}

/// An agent asks first what it is looking at: the reading says what the file
/// is, what it can do and through which functions — in text and in JSON.
#[test]
fn an_agent_starts_with_the_reading() {
    let dir = Temp::new();
    let p = dir.file("tool.exe", &common::pe_with_imports());
    let mut a = Agent::new();
    assert!(a.fails("explain_binary", json!({})).contains("no binary open"));
    a.open(&p);
    let reading = a.text("explain_binary", json!({}));
    assert!(reading.starts_with("In short: A 64-bit PE: a command-line program"), "{reading}");
    assert!(reading.contains("used by 0x140001020") && reading.contains("a section is named `UPX0`"), "{reading}");
    let report = a.tool("explain_binary", json!({}));
    assert_eq!(report["structuredContent"]["capabilities"][0]["name"], "files");
    assert_eq!(report["structuredContent"]["capabilities"][0]["functions"][0][0], 0x140001000u64);
    assert_eq!(report["structuredContent"]["texts"][0]["excerpt"], "http://example.com/update");
    assert_eq!(report["structuredContent"]["start"][0][2], "the entry point");
}

#[test]
fn a_failed_open_keeps_the_binary_open() {
    let dir = Temp::new();
    let p = dir.file("two.exe", &pe(0x8664));
    let junk = dir.file("junk.bin", b"not a program at all");
    let mut a = Agent::new();
    assert!(a.text("open_binary", json!({ "path": p })).contains("two.exe"));
    assert!(a.fails("open_binary", json!({ "path": dir.path().join("missing.exe").to_str().unwrap() })).contains("missing.exe"));
    a.fails("open_binary", json!({ "path": junk }));
    assert!(a.tool("get_binary_info", json!({}))["structuredContent"]["path"].as_str().unwrap().ends_with("two.exe"));
    // the junk, told what it is, opens instead
    assert!(a.text("open_binary", json!({ "path": junk, "arch": "x64", "base": "0x1000" })).contains("arch x64"));
    assert_eq!(a.tool("get_binary_info", json!({}))["structuredContent"]["format"], "raw");
    a.tool("close_binary", json!({}));
    assert!(a.fails("list_functions", json!({})).contains("no binary open"));
    assert!(a.text("close_binary", json!({})).contains("closed"));
}

#[test]
fn a_header_less_blob_opens_told_what_it_is() {
    let dir = Temp::new();
    let code: Vec<u8> = pe(0xaa64)[0x200..0x248].to_vec();
    let p = dir.file("code.bin", &code);
    let mut a = Agent::new();
    a.fails("open_binary", json!({ "path": p }));
    assert!(a.text("open_binary", json!({ "path": p, "arch": "arm64", "base": 0x1000 })).contains("arch arm64"));
    let listing = a.tool("disassemble", json!({ "address": "0x1020", "count": 1 }));
    assert_eq!(listing["structuredContent"]["instructions"][0]["comment"], "sub_1000");
    a.fails("open_binary", json!({ "path": p, "arch": "sparc" }));
}

#[test]
fn protocol_errors_are_not_tool_errors() {
    let mut a = Agent::new();
    let tools = a.ask(1, "tools/list", json!({}))["result"]["tools"].as_array().unwrap().clone();
    assert_eq!(tools.len(), TOOLS.len());
    for t in &tools {
        let name = t["name"].as_str().unwrap();
        for key in ["description", "inputSchema", "annotations"] { assert!(!t[key].is_null(), "{name}: {key}"); }
        // a tool that changes something says so
        let changes = matches!(name, "open_binary" | "close_binary" | "rename" | "set_comment" | "set_function_signature");
        assert_eq!(t["annotations"]["readOnlyHint"].as_bool().unwrap(), !changes, "{name}");
    }
    assert_eq!(a.ask(2, "tools/call", json!({ "name": "decompile_all", "arguments": {} }))["error"]["code"], -32602);
    assert_eq!(a.ask(3, "tools/call", json!({ "name": "list_functions", "arguments": [1, 2] }))["error"]["code"], -32602);
    assert_eq!(a.ask(4, "no/such/method", json!({}))["error"]["code"], -32601);
    // a protocol version that is not known gets the newest one the server speaks
    assert_eq!(a.ask(5, "initialize", json!({ "protocolVersion": "1999-01-01" }))["result"]["protocolVersion"], "2025-06-18");
    assert_eq!(a.ask(6, "ping", json!({}))["result"], json!({}));
    // what a tool reports is its result
    assert!(a.fails("open_binary", json!({})).contains("missing `path`"));
    assert!(a.fails("open_binary", json!({ "path": "" })).contains("missing `path`"));
    assert!(a.fails("search_bytes", json!({ "pattern": "90" })).contains("no binary open"));
    assert!(a.server.handle("").is_none());
    assert!(a.server.handle(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#).is_none());
}

#[test]
fn annotations_are_kept_and_used() {
    let dir = Temp::new();
    let p = dir.file("two.exe", &pe(0x8664));
    let mut a = Agent::new();
    a.open(&p);
    let renamed = a.tool("rename", json!({ "address": "0x140001000", "name": "give_answer" }));
    assert_eq!(renamed["structuredContent"]["name"], "give_answer");
    assert!(dir.path().join("two.rsym").is_file());
    assert_eq!(a.tool("list_functions", json!({ "filter": "give_answer" }))["structuredContent"]["total"], 1);
    // a name is an address to every tool
    assert!(a.text("get_function", json!({ "address": "give_answer" })).starts_with("0x140001000  give_answer"));
    assert!(a.text("decompile", json!({ "function": "give_answer" })).contains("give_answer"));
    assert!(a.text("xrefs", json!({ "address": 0x140001005u64 })).contains("jump   in give_answer (0x140001000)"));
    a.fails("rename", json!({ "address": "0x140001000" }));

    let commented = a.tool("set_comment", json!({ "address": "0x140001010", "text": "the answer" }));
    assert_eq!(commented["structuredContent"]["comment"], "the answer");
    assert_eq!(a.tool("list_comments", json!({}))["structuredContent"]["comments"], json!([[0x140001010u64, "the answer"]]));
    assert!(a.text("get_function", json!({ "function": "0x140001010" })).contains("/* the answer */"));

    // a prototype the decompiler follows: its name is the function's
    let typed = a.tool("set_function_signature", json!({ "address": "0x140001010", "return_type": "int", "name": "answer" }));
    assert_eq!(typed["structuredContent"]["used"], json!(true));
    assert!(text(&typed).contains("int answer()"), "{}", text(&typed));
    let decompiled = a.text("decompile", json!({ "function": "answer" }));
    assert!(decompiled.contains("int answer("), "{decompiled}");
    assert!(dir.path().join("two.rstype").is_file());
    // one the machine code disagrees with is kept, and said not to be used
    let unused = a.tool("set_function_signature", json!({ "address": "0x140001000", "return_type": "void", "name": "nothing", "arguments": [] }));
    assert_eq!(unused["structuredContent"]["used"], json!(false));
    assert!(text(&unused).contains("disagrees"), "{}", text(&unused));

    // a new session reads it all back
    let mut b = Agent::new();
    b.open(&p);
    let again = b.tool("list_functions", json!({ "filter": "answer" }));
    assert_eq!(again["structuredContent"]["total"], 1);
    assert_eq!(again["structuredContent"]["rows"][0]["address"], 0x140001010u64);
    assert_eq!(b.tool("list_comments", json!({}))["structuredContent"]["comments"].as_array().unwrap().len(), 1);
    assert_eq!(b.tool("get_function", json!({ "function": "answer" }))["structuredContent"]["function"]["signature"], "int answer()");
}

#[test]
fn dex_and_container_tools_work_without_an_open_binary() {
    let dir = Temp::new();
    let dex_path = dir.file("classes.dex", &dex());
    let exe_path = dir.file("two.exe", &pe(0x8664));
    let plain = dir.file("plain.txt", b"just text, nothing inside");
    let mut a = Agent::new();
    let info = a.tool("dex_info", json!({ "path": dex_path }));
    assert!(text(&info).contains("dex strings 2  types 1  methods 1  classes 1"), "{}", text(&info));
    assert_eq!(info["structuredContent"]["class_names"], json!(["LFoo;"]));

    let refs = a.tool("dex_refs", json!({ "path": dex_path, "text": "foo", "body": true }));
    let t = text(&refs);
    assert!(t.contains("string  LFoo;->foo  loads foo") && t.contains("call    LFoo;->foo  -> LFoo;->foo"), "{t}");
    assert_eq!(refs["structuredContent"]["bodies"][0]["method"], "LFoo;->foo");

    let reach = a.tool("dex_reach", json!({ "paths": [dex_path], "from": "foo", "sinks": "foo" }));
    let t = text(&reach);
    assert!(t.contains("roots: 1") && t.contains("SINK LFoo;->foo"), "{t}");
    assert_eq!(reach["structuredContent"]["reached"], 1);

    let scan = a.tool("scan_containers", json!({ "path": exe_path }));
    assert_eq!(scan["structuredContent"]["hits"][0]["kind"], "pe");
    assert!(a.text("scan_containers", json!({ "path": dex_path })).contains("dex"));
    assert!(a.text("scan_containers", json!({ "path": plain })).contains("no container header"));
    a.fails("dex_info", json!({ "path": plain }));
    assert!(a.fails("dex_reach", json!({ "paths": [], "from": "a", "sinks": [] })).contains("at least one"));
    assert!(a.fails("scan_containers", json!({ "path": dir.path().join("nope").to_str().unwrap() })).contains("nope"));
}
