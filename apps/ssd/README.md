# ssd

Fast, safe, zero-libc find-and-replace (the `sd` equivalent), written in
Sweat with no `unsafe` code (`"unsafe": "forbid"`).

```
ssd [OPTIONS] FIND REPLACE [FILE ...]
```

With no files (or a `-` operand), reads stdin and writes stdout.
Otherwise each file is rewritten in place — atomically, and only when
its content actually changes.

## Options

- `-F`, `--fixed-strings` — literal FIND and REPLACE, no regex escaping;
  binary-safe. Stdin is streamed (chunk carry handles matches spanning
  reads); files are processed whole.
- `-p`, `--preview` — print `--- FILE` headers and the would-be result
  to stdout without modifying any file. For each unchanged file nothing
  is printed.
- `-n N`, `--max-replacements N` (also `-nN`, `--max-replacements=N`) —
  cap replacements per file/input. `0` replaces nothing (regex and
  template are still validated).
- `-f FLAGS` — `i` case-insensitive, `m` multiline (`^`/`$` match at
  line boundaries). For `-F`, `i` is ASCII case folding.
- `--` stops option parsing. `--help`, `--version` (`ssd 0.1.0`).

In regex mode FIND is a `std.regex` pattern and REPLACE is a template:
`$0` whole match, `$1`..`$9` (and multi-digit) groups, `${1}` braced
groups, `$$` a literal `$`. Invalid patterns/templates exit 2 before
any input is processed. Regex mode is text-oriented; use `-F` for
arbitrary binary data.

## Safety

- **Atomic replacement:** updates are written with
  `std.fs.atomic_write_bytes` — a same-directory `O_EXCL` temp file,
  fsync, then rename over the destination. On any error the temp file
  is removed and the original is never truncated or corrupted.
  Replaced files are created owner-only (`0600`, as in
  `atomic_write_bytes`); safe Sweat has no portable chmod-by-path, so
  original permission bits are not preserved (replacements are never
  made more permissive).
- **No-match, no touch:** if the result equals the input, the file is
  not rewritten — mtime and inode are preserved.
- **Symlinks and non-regular files are refused** (checked with
  `symlink_metadata` before reading); a directory or missing file is
  an error (exit 1) and other files are still processed.
- Exit codes: `0` success, `1` I/O error, `2` invalid option, regex,
  template, or argument.

## Build & test

```
./build/sweat-stage2 build apps/ssd --release --strip --no-cache --human -o build/ssd
python3 tests/test_ssd.py
```
