//! Reusable binary-analysis engine. CLI lives in main.rs.
pub mod aarch64;
pub mod analysis;
#[cfg(windows)]
pub mod debugger;
#[cfg(not(windows))]
#[path = "debugger_unix.rs"]
pub mod debugger;
pub mod dec;
pub mod decompile;
pub mod dosdbg;
pub mod diff;
pub mod disasm_6502;
pub mod disasm_68k;
pub mod disasm_arc;
pub mod disasm_arm;
pub mod disasm_mips;
pub mod disasm_ppc;
pub mod disasm_riscv;
pub mod disasm_v850;
pub mod dex;
pub mod dotnet;
pub mod explain;
pub mod firmware;
pub mod linuxdbg;
pub mod mcp;
pub mod plugins;
pub mod symbolic;
pub mod emulate;
pub mod flirt;
pub mod image;
pub mod jumptable;
pub mod loaders;
pub mod realmode;
pub mod remote;
pub mod script;
pub mod search;
pub mod symbols;
pub mod symbols_ext;
pub mod types;
pub mod ir;
pub mod report;
pub mod session;
pub mod setup;
#[cfg(windows)]
pub mod ui;
#[cfg(not(windows))]
#[path = "ui_stub.rs"]
pub mod ui;
