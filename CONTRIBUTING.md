# Contributing

## Build and test

```
cargo build --release                      # must finish without a warning
cargo test --release --no-fail-fast        # all green, on Windows, Linux and macOS
cargo run --profile fuzz --example fuzz -- 200 <a few binaries you may mutate>
```

CI runs the build and the tests on the three systems for every push and pull
request. `--no-fail-fast` matters: without it cargo stops at the first test
binary that fails. The ten tests that compare the emulator with the real
processor need Windows x86-64; the other 255 run everywhere (`verify` itself,
which uses that emulator, runs everywhere too).

## The rules of the project

- **One engine, three front-ends.** `tapetum/src/session.rs` decides what a
  function is and how it is called. The command line (`main.rs`), the MCP
  server (`mcp.rs`) and the window (`ui.rs`) only print what the engine
  returns. A new analysis capability goes into the library, never into a
  front-end.
- **A file is not a promise.** Every number read from a binary is untrusted.
  A reader past what the image maps returns `None` (and a slice read may be
  shorter than asked: check its length). Any loop or recursion driven by a
  size taken from the file needs a bound of its own. A parser that may panic
  on malformed input runs behind `image::guarded`, and one that may loop or
  recurse without end is checked before it runs (see `macho_imports` and
  `macho_exports`).
- **Prove it.** A fix for a crash or a hang comes with the input that caused
  it, as small as it can be made, in `tests/regressions.rs`. A new decoder is
  checked against an independent one. A number given in the README comes with
  the command that reproduces it.
- **Do not remove the Rhai script limits** (`set_max_operations`,
  `set_max_call_levels`, `set_max_string_size`, `set_max_array_size`): they
  are what keeps a plugin from taking the machine hostage.
- **`lzfse/` and `lzfse-cli/` are ports of Apple's code and stay
  byte-compatible with it.** Their tests compare encodings; do not "improve"
  the format.
- Comments are in English and say *why*, or what the code established that is
  not obvious from it. The user-facing strings are in English too.

## Pull requests

Small, one thing at a time, with a test that fails without the change. Before
you push: no warning, every test green, and, for anything touching the
decompiler, `tapetum verify <binary> --all` prints no `WRONG` line on a binary
you tried it on.

Issues are welcome with the binary (or a minimal file), the command and its
output. A crash or a hang on a malformed file is a bug like any other; for
something that could be exploited, see [SECURITY.md](SECURITY.md).

## Licence of the contributions

By sending a pull request, you agree that your contribution is licensed under
the Apache License 2.0, the licence of the project, and you grant the project
owner a perpetual, irrevocable, worldwide, royalty-free right to use, modify,
sublicense and relicense your contribution under any terms, so that the project
can later be offered under other terms as well (a commercial licence, for
instance) without having to trace every contributor. You confirm that the
contribution is your own work, or that you may submit it under these terms.
