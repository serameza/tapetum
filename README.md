# tapetum

**A reverse-engineering workbench in pure Rust: one analysis engine behind a
command line, an MCP server for AI agents, and a native window.**

Named after the *tapetum lucidum*, the reflective layer behind the retina that
lets nocturnal animals see in the dark.

[![CI](https://github.com/serameza/tapetum/actions/workflows/ci.yml/badge.svg)](https://github.com/serameza/tapetum/actions/workflows/ci.yml)
[![Licence: Apache-2.0](https://img.shields.io/badge/licence-Apache--2.0-blue.svg)](LICENSE)

tapetum reads a binary the way it is: PE, ELF, Mach-O, a DOS program or a raw
blob, whichever system it was built for. It finds the functions, follows the
code, names what the file and the symbols that come with it name, lists the
strings the code actually reads, and on x86 it writes C back. It needs no
other tool, no Java, no database: one executable, and everything it learns is
printed or kept in small text files next to the binary. It runs on Windows,
Linux and macOS.

Status: **0.1**. It works, it is tested, and both the output and the
interfaces will still change.

## Quick start

A stable Rust toolchain is the only requirement, on Windows, Linux or macOS.

```
cargo build --release
# the executable is target/release/tapetum (tapetum.exe on Windows);
# `cargo install --path tapetum` puts it on the PATH
tapetum info program                  # a binary of any supported system
tapetum functions program
tapetum decompile program <address>   # an address `functions` lists
tapetum mcp                           # an MCP server on stdin/stdout
```

`tapetum` with no argument lists every command.

## Platforms

The engine is the same on every system: `/usr/bin/ls` analysed on Windows
gives the same 299 functions as on Linux, and a macOS binary gives the same
44 on both. What changes is what the host can do itself.

| | Windows | Linux | macOS |
|---|---|---|---|
| Command line, analysis, decompiler, MCP server, Rhai scripts | yes | yes | yes |
| `cargo test --release` | 262 | 252 | 252 |
| `verify`: the decompiled C run against the machine code | yes | no | no |
| Native window (`ui`) | yes | no | no |
| Local debugger (`dbg`): x64, WOW64, 16-bit DOS | yes | no | no |
| Remote debug agent (`dbg-serve`) | yes | built, never run | built, never run |

`verify` needs the real processor: it is tested on Windows x86-64, and the ten
tests that compare the emulator with the processor are the difference between
the counts. On macOS, tapetum is built and tested by continuous integration
only: it has not been run by hand on a Mac.

## A session

On `lzfse.exe`, the native tool shipped with Ghidra 12.1.4 (the example binary
used throughout the tests), on Windows:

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
functions  : 688 (5 named, 19 thunks, 547 recorded by the file, 2 incomplete, 5 never returning)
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

### On Linux

The same commands, on the program the shell runs, natively on Linux:

```
$ tapetum info /usr/bin/ls
file       : /usr/bin/ls
format     : ELF (arch x64, 64-bit)
image base : 0x0
entry      : 0x6d30
sections   :  (name, range, code, rights)
  LOADX      0x0000000000004000-0x0000000000018f41 [X] exec
  ...
regions    :
  .plt.sec                 0x00000000000046f0-0x0000000000004d70 r-x
  .text                    0x0000000000004d70-0x0000000000018f32 r-x
  ...
imports    : 120 symbols, from 2 libraries
             libselinux.so.1, libc.so.6
exports    : 7
functions  : 299 (115 named, 109 thunks, 186 recorded by the file, 2 incomplete, 16 never returning)
strings    : 612
analysis   : can: function graphs and references, decompile, verify_decompilation, list_switches, emulate

$ tapetum functions /usr/bin/ls --filter plt --limit 4
109    functions discovered
VA                  SIZE      XREFS   NAME
0x00000000000046b0        10      54  free@plt  ; thunk
0x00000000000046c0        10       8  strcmp@plt  ; thunk
0x00000000000046d0        10      29  malloc@plt  ; thunk
0x00000000000046e0        10       1  __cxa_finalize@plt  ; thunk
-- 4 shown of 109 (--offset, --limit)

$ tapetum xrefs /usr/bin/ls strcmp@plt
0x0000000000006358  call  from sub_4da0 (0x4da0)
0x000000000000717b  jmp   from sub_7130 (0x7130)
0x00000000000071d8  jmp   from sub_7190 (0x7190)
...

$ tapetum decompile /usr/bin/ls 0x9d10
-- 41 instructions -> 15 lines, 0 goto, 0 __asm
// 0x9d10
int64_t sub_9d10(uint64_t *a1, uint64_t *a2, int64_t a3)
{
    char *s;
    char *s2;
    int64_t v1;
    __m128 v2;
    int64_t v3;

    s = strrchr(*a1, '.');
    s2 = strrchr(*a2, '.');
    v1 = ((int64_t (*)())a3)(!s ? &g_1af54 : s, !s2 ? &g_1af54 : s2);
    if ((uint32_t)v1) {
        return v1;
    }
    return ((int64_t (*)())a3)(*a1, *a2);
}

$ tapetum switches /usr/bin/ls
switch at 0x0000000000004f55  table 0x0000000000019194  277 cases  (bounded by cmp)
    case   0: 0x0000000000005698
    case   1: 0x000000000000690c
    case   2: 0x0000000000006902
    ...
```

Each stub of the PLT is a function of its own, named after the import it
reaches. `strcmp` has 38 references in that program: 8 calls and 30 tail
calls (`jmp`), and each is listed as what it is.

### On a macOS binary

A program or a library of any supported system is read on any host. A macOS
ARM64 library (a Node add-on) on Linux:

```
$ tapetum info pty.node
file       : pty.node
format     : Mach-O (arch arm64, 64-bit)
image base : 0x0
...
imports    : 102 symbols, from 3 libraries
             self, /usr/lib/libc++.1.dylib, /usr/lib/libSystem.B.dylib
exports    : 11
functions  : 44 (44 named, 4 thunks, 43 recorded by the file, 3 incomplete, 2 never returning)
strings    : 383
analysis   : can: function graphs and references, list_switches
cannot (arm64): decompile, verify_decompilation, emulate

$ tapetum functions pty.node --filter Error --limit 3
8      functions discovered
VA                  SIZE      XREFS   NAME
0x0000000000000870       364     109  __ZN4Napi5Error3NewEP10napi_env__  ; Napi::Error::New(napi_env__*)  ; incomplete
0x00000000000009dc       100       0  __ZN4Napi5ErrorD1Ev  ; Napi::Error::~Error()
0x0000000000000f04        24      17  __ZN4Napi5Error5FatalEPKcS2_  ; Napi::Error::Fatal(char const*, char const*)  ; incomplete
...
```

On one development machine (a Ryzen 9 9950X): under Linux, 299 functions in
about 120 ms (`/usr/bin/ls`), 2 575 in 400 ms (`bash`), 3 850 in 730 ms
(`libc.so.6`); under Windows, 688 in 100 ms (`lzfse.exe`) and 2 651 in
180 ms (`kernel32.dll`).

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
| **Verification** | `verify` runs a function's machine code and its decompiled C side by side and says whether they agree (Windows) |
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

On x86, the functions come from what the file records (`.pdata`, the symbol
table, the FDEs of `.eh_frame`), from call targets and from stored pointers.
An indirect jump that goes through a function pointer (an import or GOT slot,
a vtable, a callback) is a tail call; one that reads a switch table is followed
to its cases. On ARM64 the functions come from the file's own records
(`.pdata`, the FDEs of `.eh_frame`, `LC_FUNCTION_STARTS`), from call targets
and from stored pointers; registers are followed to resolve `adrp` + `add`
and GOT slots; the pieces of a function that MSVC or clang-cl records in
several unwind entries are joined back. The ARM64 decoder is checked
instruction by instruction against `yaxpeax-arm` by a test.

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
<binary> <function|--all>` (Windows) interprets the function's machine code
and the C that was decompiled from it on the same inputs (eight sets of
registers and memory by default) and compares their results and effects
(returned values, memory written, calls made): *agree*, *wrong*, *undefined*
(the code reads a value that was never set), or *inconclusive* (a loop that
did not end, an instruction the machine does not model). On `lzfse.exe`:

```
$ tapetum verify lzfse.exe --all
functions      : 668 (thunks and 0 exception cleanup parts or interrupt handlers excluded), 8 runs each
agree          : 647 (96.9 %), 62.6 % of their instructions executed
wrong          : 0 (0.0 %)
undefined      : 8 (1.2 %)
inconclusive   : 13 (1.9 %)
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

It found, and led to fixing, nine real defects during development, including
three in a dependency's Mach-O parsers. Each one has a regression test.
`cargo test --release` runs 262 tests on Windows and 252 on Linux and macOS:
the ten that compare the emulator with the real processor need Windows x86-64.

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
- A function marked *incomplete* in `info` has a path the analysis could not
  follow: a switch whose table it could not read, or code a jump reaches
  outside what the file records. On ARM64, a `br` whose register is not read
  from a bounded table stays unresolved. A tail call through a function
  pointer is not incomplete: it is printed as a call.
- The scan of the bytes no function covers has a budget of two million
  instructions. A file whose sections lie about their extent (data declared as
  code) spends it: what is left is not looked at, and `info` says where.
- `verify` runs on Windows only.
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
