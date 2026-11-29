# tapetum

**A reverse-engineering workbench in pure Rust: one analysis engine behind a
command line, an MCP server for AI agents, and a native window.**

Named after the *tapetum lucidum*, the reflective layer behind the retina that
lets nocturnal animals see in the dark.

[![CI](https://github.com/serameza/tapetum/actions/workflows/ci.yml/badge.svg)](https://github.com/serameza/tapetum/actions/workflows/ci.yml)
[![Licence: Apache-2.0](https://img.shields.io/badge/licence-Apache--2.0-blue.svg)](LICENSE)

tapetum reads a binary the way it is: PE, ELF, Mach-O, a DOS program or a raw
blob. It finds the functions, follows the code, names what the file and the
symbols that come with it name, lists the strings the code actually reads, and
on x86 it writes C back. It needs no other tool, no Java, no database: one
executable, and everything it learns is printed or kept in small text files
next to the binary.

Status: **0.1**. It works, it is tested, and both the output and the
interfaces will still change.

## Quick start

```
cargo build --release
target/release/tapetum info program.exe
target/release/tapetum functions program.exe
target/release/tapetum decompile program.exe 0x1400017b0
target/release/tapetum mcp          # an MCP server on stdin/stdout
```

A stable Rust toolchain is the only requirement. `tapetum` with no argument
lists every command.

## A session

On `lzfse.exe`, the native tool shipped with Ghidra 12.1.4 (the example binary
used throughout the tests):

```
$ tapetum info lzfse.exe
file       : lzfse.exe
format     : PE (arch x64, 64-bit)
sha256     : 6ea4781fee286d073c5050541081a5f31d3d6dd1df8b184242e519115fe7c40c
image base : 0x140000000
entry      : 0x140007328
sections   :  (name, range, code, rights)
  .text      0x0000000140001000-0x0000000140024c00 [X] exec  r-x
  .rdata     0x0000000140025000-0x0000000140034800 [ ] exec  r--
  ...
imports    : 86 symbols, from 1 library
exports    : 0
functions  : 688 (5 named, 19 thunks, 547 recorded by the file, 34 incomplete, 5 never returning)
strings    : 760
analysis   : can: function graphs and references, decompile, verify_decompilation, list_switches, emulate

$ tapetum xrefs lzfse.exe 0x1400259e0
0x0000000140001f06  data

$ tapetum decompile lzfse.exe 0x1400017b0
-- 458 instructions -> 241 lines, 0 goto, 0 __asm
// 0x1400017b0
int sub_1400017b0(uint32_t a1, uint64_t *a2, int a3)
{
    ...
```

688 functions in 135 ms on that file; `kernel32.dll` (2 651 functions) in
227 ms; a Linux `bash` (2 350) in 400 ms, on the development machine.

An address is written `0x1400017b0`, as bare hex, as a decimal, or by a name:
one the file gives, a rename, or `sub_<address>` as `functions` lists an
unnamed function. Every command that lists accepts `--filter`, `--offset`,
`--limit` and `--json`.

## What it does

| | |
|---|---|
| **Formats** | PE32, PE32+, ELF, Mach-O (thin), DOS MZ and COM; a header-less blob with `--arch` and `--base` |
| **Disassembly** | x86, x86-64 (iced-x86, NASM syntax), ARM64, ARM32, Thumb, MIPS, PowerPC, RISC-V, 6502, 68000, V850, ARC |
| **Analysis** | Function boundaries and control-flow graphs, cross-references (code and data), call graph, strings filtered by what the code reads, thunks, functions that never return, jump tables, pointers into code |
| **Decompiler** | x86-64 (Win64 and System V), x86-32, x86-16 to C: SSA, typed variables and pointers, structures, classes by RTTI, loops, switches |
| **Verification** | `verify` runs a function's machine code and its decompiled C side by side and says whether they agree |
| **Symbols** | Exports, symbol tables, PDB public symbols, DWARF; demangles C++ (GNU, and the common MSVC forms), Rust, and part of Swift |
| **Library names** | Function signatures in the FLIRT tradition, built from your own libraries |
| **Annotations** | Renames, comments and bookmarks in `<binary>.rsym`; structures, enums, typedefs and prototypes in `<binary>.rstype` |
| **Emulation** | Scalar x86-64: registers, flags, stack; and a small symbolic solver over a window of instructions |
| **DEX and .NET** | DEX strings, types, methods, classes; which methods load a string or call which, and reachability from a method to a sink across several DEX files; .NET: COR20 header and type names |
| **Firmware** | The container headers inside a firmware image (ELF, PE, DEX, uImage, FDT, SquashFS, gzip, xz, zip…) |
| **Debugging** | Windows: a local debugger for x64, WOW64 and DOS 16 bits (software and hardware breakpoints), and a remote agent |
| **Automation** | Rhai scripts and plugins, with resource limits; `diff` and `similar` of two binaries; JSON snapshots and IR |

### Per architecture

| | x86-64 | x86-32 | x86-16 | ARM64 | ARM32, Thumb, MIPS, PPC, RISC-V, 6502, 68000, V850, ARC |
|---|---|---|---|---|---|
| Disassembly | yes | yes | yes | yes | yes (subsets for 68000, V850, ARC) |
| Functions, CFG, xrefs, call graph, strings | yes | yes | yes | yes | boundaries only |
| Jump tables | yes | yes | yes | yes (clang and GCC forms) | no |
| Decompiler and `verify` | yes | yes | yes | no | no |
| Emulation | yes | no | no | no | no |

On ARM64 the functions come from the file's own records (`.pdata`, the FDEs of
`.eh_frame`, `LC_FUNCTION_STARTS`), from call targets and from stored
pointers; registers are followed to resolve `adrp` + `add` and GOT slots; the
pieces of a function that MSVC or clang-cl records in several unwind entries
are joined back.
The ARM64 decoder is checked instruction by instruction against `yaxpeax-arm`
by a test.

## One engine, three front-ends

`tapetum/src/session.rs` is the engine: a loaded image, its analysis, its
names, its types and its indexes, behind typed queries. The command line, the
MCP server and the window only print what it returns, so none of the three can
disagree about what a function is or how it is called.

### The MCP server

`tapetum mcp` speaks the Model Context Protocol on stdin and stdout (JSON-RPC
2.0; protocol versions 2024-11-05, 2025-03-26 and 2025-06-18). Twenty-four
tools, each answering in text and in JSON, with paged lists:

- open and close: `open_binary` (PE, ELF, Mach-O, DOS, a blob with `arch` and
  `base`), `close_binary`
- read: `get_binary_info`, `list_functions`, `get_function`, `disassemble`,
  `xrefs`, `call_graph`, `list_strings`, `list_symbols`, `list_switches`,
  `search_bytes`, `read_bytes`, `decompile`, `verify_decompilation`, `emulate`
- write, in `<binary>.rsym` and `<binary>.rstype`: `rename`, `set_comment`,
  `set_function_signature`, and `list_comments`
- without an open binary: `scan_containers`, `dex_info`, `dex_refs`, `dex_reach`

For a client configured by JSON:

```json
{
  "mcpServers": {
    "tapetum": { "command": "/path/to/tapetum", "args": ["mcp"] }
  }
}
```

With Claude Code: `claude mcp add tapetum -- /path/to/tapetum mcp`.

Three rules the server keeps, because a binary is not trustworthy: every
response carries `_meta.untrusted_content`, so a client knows that a string
read from the binary is data and not an instruction; an `open_binary` that
fails leaves the previous binary open; and a tool that fails answers with
`isError` rather than dropping the connection. The server does not start
programs.

### The window

`tapetum ui [binary]` opens a native Win32 window (Windows only) with the
functions, the strings, the sections, the disassembly and the decompiler
output of the open binary, for any architecture tapetum loads.

## Decompile, then check

A decompiler is only as good as what can be proved of it. `tapetum verify
<binary> <function|--all>` interprets the function's machine code and the C
that was decompiled from it on the same inputs (eight sets of registers and
memory by default) and compares their results and effects (returned values,
memory written, calls made): *concordant*, *wrong*, *undefined* (the code reads
a value that was never set), or *inconclusive* (a loop that did not end, an
instruction the machine does not model). On `lzfse.exe`:

```
$ tapetum verify lzfse.exe --all
functions      : 669 (thunks and 0 exception cleanup parts or interrupt handlers excluded), 8 runs each
undefined      : 8 (1.2 %)
inconclusive   : 12 (1.8 %)
errors/panics  : 0
```

No function is reported wrong. The emulator itself is tested against the real
processor (`tests/verify.rs`).

## Robustness

A binary is an untrusted input. Nothing in it is taken as a promise: a size
read from a header never sizes an allocation, a reader past what the image
maps returns nothing, and every walk driven by the file has an end of its own.
A malformed file gives an error or a partial result, never a crash or a hang.

`examples/fuzz.rs` is a deterministic mutation fuzzer that pushes each mutant
through every loader, the analysis, the decompiler, the IR, DWARF, the
demanglers, DEX, .NET, the firmware scanners and the raw decoders:

```
cargo run --profile fuzz --example fuzz -- 500 seed1.exe seed2.so
cargo run --profile fuzz --example fuzz -- 0 fuzz-out/<a saved input>   # replay
```

It found, and led to fixing, seven real defects during development, including
three in a dependency's Mach-O parsers. Each one has a regression test.
`cargo test --release` runs 258 tests on Windows and 248 on Linux: the ten that
compare the emulator with the real processor need Windows x86-64.

## Signature databases

tapetum names library code by signature, but ships no database: one is derived
from the code of the libraries it was built from. Build yours from the copies
you are entitled to use: `scripts/build-sigs.ps1` (Windows DLLs),
`tapetum flirt-build <binary> <module> <out.reasig>` (one binary at a time),
`tapetum flirt-lib <out.reasig> <static.lib>...` (static libraries). Details in
[`sigs/README.md`](sigs/README.md).

## Limits

- No ARM64 decompiler: `decompile` says so instead of guessing.
- ARM32, Thumb, MIPS, PowerPC and RISC-V get function boundaries, not graphs.
- An ARM64 `br` whose register is not read from a bounded table is left
  unresolved (that is what *incomplete* means in `info`).
- The MCP server is tested over a pipe and in-process, not yet with a real
  client.
- The window and the local debugger are Windows-only. The remote agent has
  Linux and macOS sources that have not been run.
- An image that needs more than 256 MiB mapped, and a fat Mach-O, are refused.

## Layout

```
tapetum/       the workbench: the engine (session.rs), the MCP server (mcp.rs),
               the analysis (analysis.rs, aarch64.rs), the decompiler (dec/),
               the loaders, the debugger, the window
lzfse/         a Rust port of Apple's LZFSE/LZVN codec
lzfse-cli/     a Rust port of its command-line tool
sigs/          how to build signature databases (none is shipped)
scripts/       build-sigs.ps1
```

## Licence

Apache-2.0, except `lzfse/` and `lzfse-cli/`, which are ports of Apple's
BSD-licensed sources and keep their licence and copyright notice. The notices
of the dependencies are in [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md).

[Contributing](CONTRIBUTING.md) · [Security policy](SECURITY.md)
