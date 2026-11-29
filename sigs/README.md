# Signature databases

tapetum names library code by signature: a hash of the function's whole body,
confirmed by a masked prefix (the bytes that do not change between builds are
kept, the relocated fields are masked out), and, when several names share a
body, by the names of the functions it calls. A database is a text file with
the extension `.reasig`, one signature per line:

```
body_hash<TAB>length<TAB>masked_hex<TAB>module<TAB>name<TAB>callee|callee...
```

## None is distributed here

A database is derived from the code of the libraries it was built from. Build
yours from the copies you are entitled to use:

- **Windows DLLs**: `scripts/build-sigs.ps1` builds one `<name>-x64.reasig`
  per DLL into this directory.

  ```
  powershell -NoProfile -ExecutionPolicy Bypass -File scripts\build-sigs.ps1
  powershell -NoProfile -ExecutionPolicy Bypass -File scripts\build-sigs.ps1 -Names kernel32,user32,ntdll
  ```

- **One binary at a time**: `tapetum flirt-build <binary> <module> <out.reasig>`
  takes the exported functions of a DLL (or the named functions of any binary).
- **Static libraries** (COFF archives, `.lib`): `tapetum flirt-lib <out.reasig>
  <a.lib> <b.lib>...` takes the functions named in each member. This is where
  signatures pay off most: a program linked against the static C runtime has
  no symbols left for them.

## Where tapetum looks, and what it does with them

It loads every `*<arch>*.reasig` it finds in the first of these directories
that holds any: `$REA_SIGS`, `./sigs`, `sigs` next to the executable, `sigs`
two levels above it (so a build in `target/release` finds this directory).
`tapetum functions` applies the names unless `--no-flirt` is given.

`tapetum flirt-scan <binary> <db.reasig>` lists the matches; with `--apply` it
writes them to `<binary>.rsym`. A body that fits several names is reported as
`unknown_libname`: library code, but which library function is not known.

One compiler version gives one set of signatures: a database built from the
static libraries of one Visual Studio version names the functions of programs
built with that version, and leaves the others as `sub_…`.
