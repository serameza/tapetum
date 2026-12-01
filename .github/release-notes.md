## What is new in 0.1.1

- **`tapetum explain program`** — the program in one reading: what it is, what it can do (the network, files, the registry, other processes…) and which functions do it, the texts worth a look, the signs of packing, and where to start reading. A second or two, no project, nothing to learn first.
- **`tapetum setup`** — connects your AI agent (Claude Code, Codex or Gemini CLI) in one command: the agent gets tapetum's tools, and a skill that says which tool answers which question. `tapetum setup --dry-run` says what it would do.
- An agent's reading too: the MCP server has a 25th tool, `explain_binary`.
- ARM64: an import stub is no longer glued to the stubs after it (on an Android library, 31 stubs hidden inside their neighbours are functions of their own again).

Download the archive for your system, unpack it, and put `tapetum` on your `PATH`. On macOS, a program that is not signed with an Apple developer certificate is refused the first time: allow it in *System Settings → Privacy & Security*, or run `xattr -d com.apple.quarantine tapetum`.

| System | Archive |
|---|---|
| Windows x64 | `tapetum-…-windows-x64.zip` |
| Linux x64, any distribution | `tapetum-…-linux-x64.tar.gz` |
| Linux arm64 | `tapetum-…-linux-arm64.tar.gz` |
| macOS on Apple silicon | `tapetum-…-macos-arm64.tar.gz` |
| macOS on Intel | `tapetum-…-macos-x64.tar.gz` |

Then:

```
tapetum explain program   # what it is and what it can do, in one reading
tapetum info program
tapetum decompile program <address>
tapetum help              # what to type, and where each goal leads
```

To let an AI agent use it: `tapetum setup`. By hand: `claude mcp add tapetum -- tapetum mcp`, or `codex mcp add tapetum -- tapetum mcp`.

Each archive holds the executable and the licences. `SHA256SUMS.txt` gives the checksum of each. Every binary here was built and started on that system by [the workflow](https://github.com/serameza/tapetum/actions/workflows/release.yml).
