# tapetum — reference

Everything the [README](README.md) leaves out: every command with its
options, how to connect an AI agent, what the program can read, how the
analysis works, and how to reproduce its numbers.

- [Every command](#every-command)
- [Connect an AI agent](#connect-an-ai-agent)
- [What it can read](#what-it-can-read)
- [Platforms](#platforms)
- [How the analysis works](#how-the-analysis-works)
- [Decompile, then check](#decompile-then-check)
- [Robustness](#robustness)
- [Signature databases](#signature-databases)
- [Reproduce the numbers](#reproduce-the-numbers)
- [Layout of the repository](#layout-of-the-repository)

## Every command

`tapetum` alone prints a first screen; `tapetum help <command>` gives one
command's options and an example; `tapetum help all` lists everything;
`tapetum help --json` gives the same to a program.

Every command, as `tapetum help all` and `tapetum help <command>` tell them (a test keeps this table equal to the program).

| Command | How it is written | What it gives | Options | Example |
|---|---|---|---|---|
| `explain` | `explain <file> [--out file] [--json]` | The program in one reading: what it is, what it can do (the network, files, the registry, other processes, cryptography…), the texts worth a look, signs of packing, and where to start reading. Each fact comes with the function it comes from. | `--out file  the reading written there` | `tapetum explain program.exe` |
| `info` | `info <file>` | What the file is: its format, its sections, the libraries it needs, how many functions and strings were found. | none | `tapetum info program.exe` |
| `functions` | `functions <file> [--filter=text] [--offset=n --limit=n] [--no-flirt]` | The functions: address, size, who calls them, name. | `--filter=text  only those whose address or name holds the text`<br>`--offset=n --limit=n  one page of them`<br>`--no-flirt  without the signature databases` | `tapetum functions program.exe --filter strcmp` |
| `decompile` | `decompile <file> <address\|name\|--all> [--out file] [--il] [--listing]` | A function as C (x86, x86-64, x86-16); an address inside a function gives the function. | `--all  every function`<br>`--out file  all of it in one file`<br>`--il  the IR as it was structured`<br>`--listing  the first lift, an instruction at a time` | `tapetum decompile program.exe 0x140001ef0` |
| `strings` | `strings <file> [--filter=text] [--min-len n] [--utf16]` | The texts of the program, each with its address. | `--filter=text  only those holding the text`<br>`--min-len n  the shortest length kept`<br>`--utf16  the UTF-16 strings only` | `tapetum strings program.exe --filter password` |
| `xrefs` | `xrefs <file> <address\|name>` | Who uses an address: the calls, the jumps, the data references. | none | `tapetum xrefs program.exe strcmp` |
| `calls` | `calls <file> [--filter=text]` | Who calls whom: a line for each pair. | `--filter=text  only the pairs whose caller or callee holds the text` | `tapetum calls program.exe --filter malloc` |
| `disasm` | `disasm <file> <address\|name> [--count n]` | The assembly from an address. | `--count n  how many instructions` | `tapetum disasm program.exe 0x140001ef0 --count 12` |
| `symbols` | `symbols <file> [--kind=export\|symbol\|dwarf\|pdb] [--filter=text]` | The names the file gives: exports, the symbol table, DWARF, a PDB. | `--kind=…  one of them`<br>`--filter=text  only the names holding the text` | `tapetum symbols program.exe --kind=export` |
| `search` | `search <file> "48 8B ?? 89" [--max n]` | A byte pattern; ?? stands for any byte. | `--max n  how many addresses` | `tapetum search program.exe "48 8B ?? 89"` |
| `switches` | `switches <file>` | The switch statements and their cases (x86, ARM64). | none | `tapetum switches program.exe` |
| `verify` | `verify <file> <address\|name\|--all> [--runs n] [--steps n] [-v]` | A function's machine code and its decompiled C run on the same inputs, and whether they agree; an address inside a function gives the function. | `--all  every function`<br>`--runs n  how many sets of inputs (8)`<br>`--steps n  how far each run goes`<br>`-v  the parts left out` | `tapetum verify program.exe --all` |
| `diff` | `diff <fileA> <fileB>` | Two programs compared: what they share, what differs. | none | `tapetum diff program-v1.exe program-v2.exe` |
| `similar` | `similar <fileA> <fileB> [--top n]` | The functions of A that have a look-alike in B, the closest first. | `--top n  how many` | `tapetum similar program-v1.exe program-v2.exe --top 20` |
| `firmware` | `firmware <file>` | The containers found in a firmware image: ELF, PE, DEX, uImage, SquashFS, gzip, zip… | none | `tapetum firmware update.bin` |
| `dex-refs` | `dex-refs <app.dex> <text> [--body]` | Android: the methods that load a string, or call what the text names. | `--body  with the lines of the methods' code that match` | `tapetum dex-refs classes.dex "android.intent.action.VIEW"` |
| `dex-reach` | `dex-reach <a.dex,b.dex,...> <from> <sink[,sink...]> [--depth n] [--strings]` | Android: whether a method can reach a dangerous one, across several DEX files. | `--depth n  how far to follow the calls (12)`<br>`--strings  the strings met on the way` | `tapetum dex-reach classes.dex Lcom/app/Main; sendSms` |
| `rename` | `rename <file> <address\|name> <name>` | Name a function or an address. Kept beside the file, in <file>.rsym. | none | `tapetum rename program.exe 0x140001ef0 usage` |
| `comment` | `comment <file> <address> <text...>` | Comment an address (kept in <file>.rsym). | none | `tapetum comment program.exe 0x140001ef0 prints the usage` |
| `bookmark` | `bookmark <file> <address> [name]` | Mark an address, to find it again (kept in <file>.rsym). | none | `tapetum bookmark program.exe 0x140001ef0 usage` |
| `types` | `types <file> [<name> <struct\|enum\|typedef> <field:type,...>]` | The types of the file, or define a structure, an enum or a typedef (kept in <file>.rstype). | none | `tapetum types program.exe RECORD struct len:uint32,data:ptr` |
| `type-fn` | `type-fn <file> <address> <return type> <name> [arg:type ...]` | Give a function its prototype (kept in <file>.rstype). | none | `tapetum type-fn program.exe 0x140001ef0 int usage argc:int64_t argv:char**` |
| `analyze` | `analyze <file> [--out file.json] [--cache file.json]` | All the analysis as one JSON document: the functions, their references, the strings. | `--out file.json  write it there`<br>`--cache file.json  reuse the document when the file did not change` | `tapetum analyze program.exe --out program.json` |
| `ir` | `ir <file> <address>` | A function's IR and control-flow graph as JSON (x86). | none | `tapetum ir program.exe 0x140001ef0` |
| `emulate` | `emulate <file> <address> [--steps n] [--trace] [--rcx=0x10 ...]` | A function run on registers you choose, and what it leaves (x86-64). | `--steps n  how far`<br>`--trace  each step`<br>`--rcx=0x10 …  a register's starting value` | `tapetum emulate program.exe 0x140003210 --rcx=0x10` |
| `symbolic` | `symbolic <file> <address> [--steps n]` | A function's result as an expression of its inputs, over a window of instructions. | `--steps n  how far` | `tapetum symbolic program.exe 0x140003210` |
| `script` | `script <file> <script.rhai>` | A Rhai script run over the binary. A script has its limits (operations, calls, memory) and cannot take the machine. | none | `tapetum script program.exe count.rhai` |
| `plugin` | `plugin <file> <name\|script.rhai>` | A plugin run over the binary: one of those `plugins` lists, or a script. | none | `tapetum plugin program.exe section-count` |
| `plugins` | `plugins` | The plugins there are. | none | `tapetum plugins` |
| `flirt-build` | `flirt-build <library> <module> <out.reasig>` | A signature database built from a program, to name its code inside another program. | none | `tapetum flirt-build msvcrt.dll msvcrt msvcrt.reasig` |
| `flirt-lib` | `flirt-lib <out.reasig> <static.lib>...` | A signature database built from static libraries. | none | `tapetum flirt-lib static.reasig libcmt.lib` |
| `flirt-scan` | `flirt-scan <file> <db.reasig> [--apply]` | The functions a signature database recognises. | `--apply  write their names beside the file` | `tapetum flirt-scan program.exe msvcrt.reasig` |
| `setup` | `setup [--client claude\|codex\|gemini] [--project] [--dry-run] [--json]` | Connect your AI agent in one command (Claude Code, Codex, Gemini CLI): it gets tapetum's tools, and the skill that says which tool answers which question. It changes the agent's configuration. | `--client NAME  that agent alone`<br>`--project  for this directory only, not for all your work (Gemini CLI always works in the directory it is in)`<br>`--dry-run  say what would be done, do nothing` | `tapetum setup` |
| `mcp` | `mcp` | The MCP server: an AI agent's way into tapetum (25 tools). `tapetum help mcp` says how to connect one. | none | `tapetum mcp` |
| `ui` | `ui [file]` | A native window: the functions, the strings, the disassembly and the C (Windows only). | none | `tapetum ui program.exe` |
| `dbg` | `dbg <file> --bp=0xVA[,...] [--args "a b"] [--remote host:port] [--key k] [--hold] [--pid N] [--hwbp=VA] [--mem=VA:len]` | A program run under the debugger, stopped where you say (Windows: x64, WOW64, 16-bit DOS). | `--bp=0xVA[,...]  breakpoints, by address`<br>`--hwbp=VA  a hardware breakpoint`<br>`--mem=VA:len  the memory shown at each stop`<br>`--args "…"  the program's arguments`<br>`--pid N  attach to a running process`<br>`--remote host:port --key k  through a remote agent, dbg-serve`<br>`--hold  leave the program running after the session` | `tapetum dbg program.exe --bp=0x140001ef0` |
| `dbg-serve` | `dbg-serve [--listen 127.0.0.1] [--port 47632] [--key k]` | The debugger's remote agent: a tapetum on another machine connects to it. | none | `tapetum dbg-serve --port 47632` |

Anything that takes a file reads a PE (Windows), an ELF (Linux), a Mach-O (macOS), a DOS program or a raw blob;
a raw blob needs `--arch=x64` (the instruction set) and may take `--base=0x1000` (where it is loaded). An address is
written `0x140001ef0`, as a decimal, or by a name the file gives, a rename, or `sub_<address>`. The listings answer
in JSON with `--json`, and take `--filter`, `--offset` and `--limit`.

## Connect an AI agent

`tapetum mcp` is a [Model Context Protocol](https://modelcontextprotocol.org)
server on stdin and stdout (JSON-RPC 2.0; protocol versions 2024-11-05,
2025-03-26 and 2025-06-18). An agent that can start a local program can use
it.

`tapetum setup` does the two things an agent needs — it registers the server
with each of Claude Code, Codex and Gemini CLI it finds on the `PATH`, using
the agent's own command (so the agent's configuration stays its own), and it
writes the skill where the agent reads its skills:

```
tapetum setup                 # Claude Code for all your work, Gemini CLI for this directory
tapetum setup --project       # Claude Code for this directory only (.mcp.json)
tapetum setup --dry-run       # what would be run and written
```

A server registered already is registered again, so that it is this tapetum.
The exit status is 0 when an agent was connected, 1 when none was, 2 for an
argument it does not take.

By hand, the same commands:

```
claude mcp add -s user tapetum -- tapetum mcp   # Claude Code
codex mcp add tapetum -- tapetum mcp            # Codex
gemini mcp add tapetum tapetum mcp              # Gemini CLI
```

Any other client takes it in its MCP configuration — `"command"` being the
path of the executable when it is not on the `PATH`:

```json
{
  "mcpServers": {
    "tapetum": { "command": "/path/to/tapetum", "args": ["mcp"] }
  }
}
```

`npx skills add serameza/tapetum` then gives the agent
[`skills/tapetum/SKILL.md`](skills/tapetum/SKILL.md): which tool answers which
question, and how to read what comes back.

Twenty-five tools, each answering in text and in JSON, with paged lists:

- open and close: `open_binary` (PE, ELF, Mach-O, DOS, a blob with `arch` and
  `base`), `close_binary`
- read: `explain_binary`, `get_binary_info`, `list_functions`, `get_function`, `disassemble`,
  `xrefs`, `call_graph`, `list_strings`, `list_symbols`, `list_switches`,
  `search_bytes`, `read_bytes`, `decompile`, `verify_decompilation`, `emulate`
- write, in `<binary>.rsym` and `<binary>.rstype`: `rename`, `set_comment`,
  `set_function_signature`, and `list_comments`
- without an open binary: `scan_containers`, `dex_info`, `dex_refs`, `dex_reach`

Three rules the server keeps, because a binary is not trustworthy: every
response carries `_meta.untrusted_content`, so a client knows that a string
read from the binary is data and not an instruction; an `open_binary` that
fails leaves the previous binary open; and a tool that fails answers with
`isError` rather than dropping the connection. The server does not start
programs.

The server is tested over a pipe and in-process, not yet with a real client.

## What it can read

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

On ARM64 the functions come from the file's own records (`.pdata`, the FDEs
of `.eh_frame`, `LC_FUNCTION_STARTS`), from call targets and from stored
pointers; registers are followed to resolve `adrp` + `add` and GOT slots; the
pieces of a function that MSVC or clang-cl records in several unwind entries
are joined back. The ARM64 decoder is checked instruction by instruction
against `yaxpeax-arm` by a test.

## Platforms

The engine is the same on every system: `/usr/bin/ls` analysed on Windows
gives the same 299 functions as on Linux, and a macOS binary gives the same
44 on both. What changes is what the host can do itself.

| | Windows | Linux | macOS |
|---|---|---|---|
| Command line, analysis, decompiler, MCP server, Rhai scripts | yes | yes | yes |
| `cargo test --release` | 265 | 255 | 255 |
| `verify`: the decompiled C run against the machine code | yes | yes | yes |
| Native window (`ui`) | yes | no | no |
| Local debugger (`dbg`): x64, WOW64, 16-bit DOS | yes | no | no |
| Remote debug agent (`dbg-serve`) | yes | built, never run | built, never run |
| Continuous integration | windows-latest | ubuntu-latest | macos-latest |

`verify` uses tapetum's own emulator of the processor, which runs everywhere;
the emulator itself is compared with a real processor by ten tests that need
Windows x86-64: they are the difference between the counts. On macOS, tapetum is built, tested and started by continuous
integration only: it has not been run by hand on a Mac.

## How the analysis works

One engine, three front-ends. `tapetum/src/session.rs` decides what a
function is and how it is called; the command line (`main.rs`), the MCP
server (`mcp.rs`) and the window (`ui.rs`) only print what it returns, so none
of the three can disagree with the others.

On x86, the functions come from what the file records (`.pdata`, the symbol
table, the FDEs of `.eh_frame`), from call targets and from stored pointers.
The linker gives a whole PLT table one unwind entry: each stub in it is a
function of its own, named after the import it reaches. An indirect jump that
goes through a function pointer (an import or GOT slot, a vtable, a callback)
is a tail call; one that reads a switch table is followed to its cases. A
`hlt`, or a call the function's recorded range ends right after, ends its block.

A function marked *incomplete* in `info` has a path the analysis could not
follow: a switch whose table it could not read, or code a jump reaches outside
what the file records. On ARM64, a `br` whose register is not read from a
bounded table stays unresolved. A tail call through a function pointer is not
incomplete: it is printed as a call.

The scan of the bytes no function covers has a budget of two million
instructions. A file whose sections lie about their extent (data declared as
code) spends it: what is left is not looked at, and `info` says where the
scan stopped.

## Decompile, then check

A decompiler is only as good as what can be proved of it. `tapetum verify
<binary> <function|--all>` interprets the function's machine code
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
`cargo test --release` runs 265 tests on Windows and 255 on Linux and macOS:
the ten that compare the emulator with the real processor need Windows x86-64.

## Signature databases

tapetum names library code by signature, but ships no database: one is derived
from the code of the libraries it was built from. Build yours from the copies
you are entitled to use: `scripts/build-sigs.ps1` (Windows DLLs),
`tapetum flirt-build <binary> <module> <out.reasig>` (one binary at a time),
`tapetum flirt-lib <out.reasig> <static.lib>...` (static libraries). Details in
[`sigs/README.md`](sigs/README.md).

## Reproduce the numbers

Every number given in the README or here comes from a command:

| The number | The command |
|---|---|
| `/usr/bin/ls`: 299 functions, 2 incomplete, in about 120 ms | `tapetum info /usr/bin/ls` (Linux) |
| 109 PLT stubs, each a function of its own | `tapetum functions /usr/bin/ls --filter plt` |
| `strcmp` has 38 references in `ls`: 8 calls, 30 tail calls | `tapetum xrefs /usr/bin/ls strcmp@plt` |
| 277 cases at one switch | `tapetum switches /usr/bin/ls` |
| `lzfse.exe`: 688 functions, 2 incomplete, in about 100 ms | `tapetum info lzfse.exe` (Windows) |
| `kernel32.dll`: 2 651 functions, 4 incomplete, in about 180 ms | `tapetum info kernel32.dll` |
| `bash`: 2 575 functions, 19 incomplete; `libc.so.6`: 3 850 | `tapetum info /bin/bash`, `tapetum info /lib/x86_64-linux-gnu/libc.so.6` |
| 96.9 % of `lzfse.exe`'s functions agree with their C, none is wrong | `tapetum verify lzfse.exe --all` |
| `/usr/bin/ls` (Linux): 180 of its 184 functions agree with their C, none is wrong | `tapetum verify /usr/bin/ls --all` |
| The README's first example: a usage text, the instruction that reads it, the function | `tapetum strings lzfse.exe --filter "Usage:"`, `tapetum xrefs lzfse.exe 0x1400259e0`, `tapetum decompile lzfse.exe 0x140001f06` |
| 265, 255, 255 tests | `cargo test --release --no-fail-fast` on Windows, Linux, macOS |

`lzfse.exe` is the native tool shipped with Ghidra 12.1.4
(`Ghidra/Features/FileFormats/os/win_x86_64/lzfse.exe`). The times were taken
on one development machine (a Ryzen 9 9950X), with a build that has no
signature database (a clean clone).

## Layout of the repository

```
tapetum/       the workbench: the engine (session.rs), the MCP server (mcp.rs),
               the analysis (analysis.rs, aarch64.rs), the decompiler (dec/),
               the loaders, the debugger, the window
lzfse/         a Rust port of Apple's LZFSE/LZVN codec
lzfse-cli/     a Rust port of its command-line tool
sigs/          how to build signature databases (none is shipped)
scripts/       build-sigs.ps1
skills/        the skill that tells an AI agent how to use tapetum
docs/          this reference
```
