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
tapetum info program
tapetum decompile program <address>
tapetum help            # what to type, and where each goal leads
```

To let an AI agent use it: `claude mcp add tapetum -- tapetum mcp`, or `codex mcp add tapetum -- tapetum mcp`.

Each archive holds the executable and the licences. `SHA256SUMS.txt` gives the checksum of each. Every binary here was built and started on that system by [the workflow](https://github.com/serameza/tapetum/actions/workflows/release.yml).
