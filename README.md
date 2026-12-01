<div align="center">

**English** · [Français](README.fr.md)

<img src="docs/assets/tapetum-logo.svg" alt="tapetum" width="120" height="120">

# tapetum

### Know what a program does when you don't have its source.

**In one command, in a second — no project, no Java, one executable.**

[![CI](https://img.shields.io/github/actions/workflow/status/serameza/tapetum/ci.yml?style=for-the-badge&label=CI)](https://github.com/serameza/tapetum/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/serameza/tapetum?style=for-the-badge)](https://github.com/serameza/tapetum/releases/latest)
[![Licence](https://img.shields.io/badge/licence-Apache--2.0-blue?style=for-the-badge)](LICENSE)
[![Windows · Linux · macOS](https://img.shields.io/badge/Windows%20%7C%20Linux%20%7C%20macOS-4493F8?style=for-the-badge)](docs/REFERENCE.md#platforms)
[![MCP: 25 tools for your AI agent](https://img.shields.io/badge/MCP-25%20tools-8A2BE2?style=for-the-badge)](#use-it-from-your-ai-agent)

[See it work](#see-it-work) · [Get it](#get-it) · [Why tapetum](#why-tapetum) · [What you can ask](#what-you-can-ask) · [AI agent](#use-it-from-your-ai-agent) · [How it compares](#how-it-compares)

<br>

**Quick start**<br>
<code>tapetum explain <i>program</i></code> &nbsp; what a program is and what it can do<br>
<code>tapetum setup</code> &nbsp; connect your AI agent (Claude Code, Codex, Gemini CLI)

<br>

<img src="docs/assets/tapetum-terminal.png" alt="tapetum on a Windows program: explain says what the program is and what it can do, decompile writes a function as C, verify runs the machine code next to the C and says they agree" width="1000">

</div>

tapetum reads any program — Windows, Linux, macOS, a DOS executable, a chunk
of firmware — finds its functions, and writes them back as C you can read.
It is one executable: nothing else to install, no project to create, no Java,
no database. It runs in a terminal, and it has an MCP server built in, so your
AI agent can use it for you.

## See it work

A program prints a usage message. You have the program, not the source. Three
commands tell you where that message comes from and what the function does:

```
$ tapetum strings lzfse.exe --filter "Usage:"
0x00000001400259e0       69  Usage: %s -encode|-decode [-i input_file] [-o output_file] [-h] [-v]\n

$ tapetum xrefs lzfse.exe 0x1400259e0
0x0000000140001f06  data

$ tapetum decompile lzfse.exe 0x140001f06
// 0x140001ef0
int sub_140001ef0(int64_t a1, char **a2)
{
    char *v1;

    v1 = *a2;
    return sub_140001700(sub_14000ad20(2), "Usage: %s -encode|-decode [-i input_file] [-o output_file] [-h] [-v]\n", v1);
}
```

The text, the instruction that reads it, and the function as C: it prints the
program's name and its usage. (`lzfse.exe` is a Windows tool; the same
commands work on a Linux or a macOS binary.)

## Get it

**Download** the archive for your system from the
[latest release](https://github.com/serameza/tapetum/releases/latest) —
Windows, Linux (x64, arm64), macOS (Apple silicon, Intel) — unpack it, and put
`tapetum` on your `PATH`.

Or build it from the source, with a stable Rust toolchain:

```
cargo install --git https://github.com/serameza/tapetum tapetum
```

Then:

```
tapetum explain program    # what it is and what it can do, in one reading
tapetum info program      # what the file is, what it needs, what was found
tapetum setup               # your AI agent gets tapetum's tools, in one command
tapetum help              # everything else, by what you want to do
```

> [!TIP]
> Have an AI agent — Claude Code, Codex or Gemini CLI? `tapetum setup`
> connects it in one command, and gives it a skill that says which tool
> answers which question.

## Why tapetum

| When you want… | …tapetum is the one that |
|---|---|
| an answer now, not a working session | needs no project and no database: `tapetum decompile program 0x140001ef0` answers in a second (a 688-function program in 100 ms) |
| nothing else to install | is one executable: no Java, no Node, no analysis engine to set up |
| any program, from any system | reads PE, ELF, Mach-O, DOS and raw blobs; analyses x86, x86-64 and ARM64, disassembles nine more processors |
| to trust what you read | runs each function's machine code next to its C (`verify`) and says whether they agree |
| an AI agent to do it | gives it 25 tools over the Model Context Protocol, from the same executable; `tapetum setup` connects Claude Code, Codex or Gemini CLI |
| something small, open and local | is about ten megabytes, Apache-2.0, sends nothing anywhere, and keeps your names and notes in text files beside the binary |

## What you can ask

| The question | The command |
|---|---|
| What is this program? What can it do? Where do I start? | `tapetum explain program` |
| What is this file? What does it need? | `tapetum info program` |
| What does this program do? | `tapetum decompile program <address>` · every function: `tapetum decompile program --all --out program.c` |
| Which functions are in it? | `tapetum functions program --filter strcpy` |
| Where is this text used? | `tapetum strings program --filter password`, then `tapetum xrefs program <address>` |
| Who calls this function? What does it call? | `tapetum xrefs program <address>` · `tapetum calls program` |
| What are the cases of this switch? | `tapetum switches program` |
| What changed between two versions? | `tapetum diff program-v1 program-v2` |
| What is inside this firmware image? | `tapetum firmware update.bin` |
| Android: who loads this string? Can this method reach that one? | `tapetum dex-refs classes.dex <text>` · `tapetum dex-reach <classes.dex…> <from> <sink>` |
| Can I trust this C? | `tapetum verify program --all` |
| The same, for a script | `--json` on any listing · `tapetum analyze program` |

An address is `0x140001ef0`, a decimal, or a name the file gives (or one you
chose with `rename`). For `decompile` and `verify`, an address inside a
function names the function.

## A decompiler that shows its work

A decompiler can be wrong, quietly. `tapetum verify` runs a function's machine
code and its decompiled C on the same inputs and compares what they do. Here
on a Linux system program:

```
$ tapetum verify /usr/bin/ls --all
functions      : 184 (thunks and 0 exception cleanup parts or interrupt handlers excluded), 8 runs each
agree          : 180 (97.8 %), 48.6 % of their instructions executed
wrong          : 0 (0.0 %)
undefined      : 2 (1.1 %)
inconclusive   : 2 (1.1 %)
errors/panics  : 0
```

`undefined` is code that reads a value never set; `inconclusive` is a run that
did not end or met an instruction the machine does not model.

## Use it from your AI agent

The same executable is an MCP server. One command connects your agent —
Claude Code, Codex or Gemini CLI — and gives it a skill that says which tool
answers which question:

```
tapetum setup
```

It uses each agent's own command, so the agent's configuration stays its own;
`tapetum setup --dry-run` says what it would do. By hand:

```
claude mcp add tapetum -- tapetum mcp      # Claude Code
codex mcp add tapetum -- tapetum mcp       # Codex
gemini mcp add tapetum tapetum mcp         # Gemini CLI
```

Any other client takes it in its MCP configuration:

```json
{
  "mcpServers": {
    "tapetum": { "command": "/path/to/tapetum", "args": ["mcp"] }
  }
}
```

You can then ask in plain words — *what does this DLL do*, *where is this
string used* — and the agent has what it needs to open the binary and answer
with addresses.
`npx skills add serameza/tapetum` gives it the
[skill](skills/tapetum/SKILL.md) that says which tool answers which question.
Everything the server reads from a binary is marked as data, never as an
instruction to the agent.

## How it compares

| | What you install | Price | You work in |
|---|---|---|---|
| **tapetum** | one executable | free (Apache-2.0) | a terminal, or your AI agent (MCP built in) |
| Ghidra | Ghidra and Java | free (Apache-2.0) | its window, or scripts |
| IDA, Binary Ninja | the product | paid (editions with limits are free) | their window, or scripts |
| REA | Node.js, and for native code an installed Ghidra, Hopper or IDA | free (MIT) | your AI agent |

tapetum is the small one of the family. It reads the programs of every
system; it writes C for the x86 family alone (16, 32 and 64 bits) — for
ARM64 (phones, recent Macs) it finds the functions, who calls what and the
texts, without the C — and it does not try to replace Ghidra on a processor
it cannot read. Choose it when you want an answer in a terminal in a second,
when you cannot install a suite, or when your agent needs a tool that starts
at once.

## What it does not do

- Decompiled C for x86, x86-64 and x86-16 only. ARM64 gets functions and
  references; nine other processors get disassembly and function starts.
- No graphical interface beyond a small window on Windows: it is a terminal
  and a server.
- Version 0.1: the output and the commands can still change.

## Go further

[Reference: every command, formats, platforms, how the analysis works, how to
reproduce the numbers](docs/REFERENCE.md) ·
[Contributing](CONTRIBUTING.md) · [Security policy](SECURITY.md) ·
[Licence](LICENSE) (Apache-2.0, except `lzfse/` and `lzfse-cli/`, ports of
Apple's BSD-licensed code) ·
[Français](README.fr.md)
