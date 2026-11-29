# Security policy

## Scope

tapetum reads files that come from untrusted sources: the binary under
analysis, the symbol files next to it (`.rsym`, `.rstype`), signature
databases, DEX files, firmware images. Two rules cover that:

- A malformed input must give an error or a partial result. A crash, a panic,
  a hang or a runaway allocation on a crafted file is a bug.
- Nothing in an analysed file is executed by the read-only commands. The
  commands that do run code are opt-in and say so: `dbg` starts the binary as
  a real process under your account, `emulate` interprets scalar x86-64
  instructions (no system call is performed), `script` and `plugin` run a Rhai
  script under the script's resource limits (operation count, call depth,
  string and array size). Do not remove those limits.

## The parts with a trust model of their own

- **`dbg-serve` / `dbg --remote`**: a client that authenticates can start any
  program, or attach to any process, as the user running `dbg-serve`. The key
  travels in clear (there is no TLS). Use it on loopback or on a network you
  trust, and give it a key (`--key`) whenever it listens elsewhere.
- **The MCP server (`tapetum mcp`)**: it lets an agent read a binary and write
  annotations beside it (`rename`, `set_comment`, `set_function_signature`).
  It does not start programs. Everything an agent reads from the binary is
  marked as untrusted content in the responses: a string in a binary is data,
  never an instruction.
- **Signature databases** are text files read line by line; malformed lines are
  skipped.

## Reporting a vulnerability

Please do not open a public issue for something exploitable. Use GitHub's
private vulnerability reporting on the repository (Security → Report a
vulnerability), or contact the maintainer through their GitHub profile.
Include the tapetum version (tag or commit), the command, and the input file
if it can be shared; otherwise the smallest input that reproduces the problem.

A crash on a malformed file can usually be reported as an ordinary bug: attach
the file, or replay it with the fuzzer:

```
cargo run --profile fuzz --example fuzz -- 0 the-file
```
