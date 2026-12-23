# sloc

`sloc` is a fast, parallel, zero-libc source-line counter in the
tokei / blood-loc tradition. It walks directory trees (via
`packages/walk`), detects languages by filename and extension, and
counts physical lines as **code**, **comments**, or **blanks** with a
byte-level state machine — no per-line `String` allocations.

```sh
./build/sweat-stage2 build apps/sloc --release --strip --no-cache -o build/sloc

./build/sloc                                  # current directory
./build/sloc compiler/src apps/sloc/src       # several roots
./build/sloc --json --files .                 # structured output + per-file rows
./build/sloc -j 1 .                           # serial scanning (identical results)
./build/sloc --sort lines --hidden .
./build/sloc -e swt -e rs .                   # only Sweat/Rust files
./build/sloc -E 'vendor/*' .                  # exclude a glob (repeatable)
```

## Options

| Option | Meaning |
|---|---|
| `--json` | Emit `{"languages": {...}, "total": {...}}` JSON (keys are language names; values have `files`, `lines`, `code`, `comments`, `blanks`). |
| `--files` | Also emit a per-file breakdown (JSON `"files"` array, or indented rows in text mode), grouped by language, sorted by code descending then path. |
| `-j N`, `--threads N`, `--threads=N`, `-jN` | Worker threads for parallel file scanning (`0` = auto, default `min(cpu_count, 16)`). Results are identical for every thread count. |
| `--hidden`, `-H` | Include dotfiles and dot-directories (hidden files inside explicitly named roots are always counted). |
| `--no-ignore` | Do not read `.gitignore` files. `.git` directories are still skipped unless `--hidden` is also given. |
| `-e EXT`, `--ext EXT`, `--ext=EXT`, `-eEXT` | Only count files with this extension (repeatable; leading dot optional, case-insensitive). |
| `-E GLOB`, `--exclude GLOB`, `--exclude=GLOB`, `-EGLOB` | Exclude paths matching a glob tested against both the full path and the basename (repeatable). Directories are pruned. |
| `--sort code\|lines\|files\|name` | Language ordering (default `code`, descending; ties by name). `name` is alphabetical ascending. |
| `--help`, `--version` | Help (`sloc 0.1.0` for version). |

Exit status: `0` success, `1` an unreadable path/file was encountered
(counts for readable inputs are still printed), `2` invalid option.

## Counting rules

- **code** — the line contains any non-whitespace outside a comment
  (string literals count as code; `//` inside `"..."` is code).
- **comments** — no code, but the line has comment content or lies
  inside a block comment.
- **blanks** — whitespace only, and not inside a block comment or
  multiline string. Lines inside a multiline string count as code;
  lines inside a block comment count as comments.
- A line with code and a trailing comment is code. `lines` is always
  `code + comments + blanks`. A final line without a newline counts;
  an empty file has zero lines.
- Files containing a NUL byte are **binary and skipped entirely**
  (not counted as a file). Symlinks are not followed. `.git`
  directories are skipped by default.
- String handling: `"..."`/`'...'` with backslash escapes for C-like
  languages, Go backtick raw strings, Python/TOML triple-quoted
  strings, Rust raw strings (`r"..."`, `r#"..."#`, …) and Rust char
  literals vs lifetimes. Shell `#` only starts a comment at a word
  boundary. Block comments nest for **Sweat, Rust, Swift, Haskell**;
  `/* … */` is non-nested elsewhere; HTML/XML use `<!-- … -->`;
  Ruby `=begin`/`=end` blocks are recognised. Markdown and JSON have
  no comment syntax (all non-blank lines are code).

## Languages

Detected by exact filename (`Makefile`, `GNUmakefile`, `Dockerfile`,
`Dockerfile.*`, `CMakeLists.txt`) or extension: Sweat `.swt`, Rust
`.rs`, C `.c`/`.h`, C++ `.cc`/`.cpp`/`.cxx`/`.hpp`/`.hh`/`.hxx`,
Python `.py`/`.pyi`, JavaScript `.js`/`.mjs`/`.cjs`/`.jsx`,
TypeScript `.ts`/`.tsx`/`.mts`/`.cts`, Go `.go`, Shell
`.sh`/`.bash`/`.zsh`/`.ksh`, JSON `.json`, TOML `.toml`, YAML
`.yml`/`.yaml`, Markdown `.md`, HTML `.html`/`.htm`, CSS
`.css`/`.scss`, SQL `.sql`, Blood `.blood`, Zig `.zig`, Swift
`.swift`, Java `.java`, Kotlin `.kt`/`.kts`, Scala `.scala`/`.sc`,
Dart `.dart`, PHP `.php`, Ruby `.rb`, Perl `.pl`/`.pm`, Lua `.lua`,
Haskell `.hs`/`.lhs`, OCaml `.ml`/`.mli`, Elixir `.ex`/`.exs`,
Erlang `.erl`/`.hrl`, Vue `.vue`, XML `.xml`. Unknown extensions are
not counted.

## .gitignore subset

Unless `--no-ignore` is given, `.gitignore` files are read in each
traversed directory and apply to everything below it: blank lines
and `#` comments are skipped, `!` negates, a trailing `/` matches
directories only, patterns containing a `/` are anchored to the
`.gitignore`'s directory, and slash-free patterns match basenames at
any depth; the last matching pattern wins. Glob `*`/`?`/`[…]` work
within one path component (no `**` support), and files cannot be
re-included from inside an ignored directory. The global excludes
file (`core.excludesFile`, `.git/info/exclude`) is not read.

## Performance notes

Traversal uses `packages/walk`; counting streams each file through a
reusable 64 KiB buffer and a reusable line buffer (lines longer than
1 MiB are processed in segments with an 8-byte holdback), so the hot
loop allocates nothing per line. With `-j N > 1` and more than one
file, `parallel_collect` lanes count contiguous file ranges and the
results are merged in traversal order, making `-j1` and `-j4` output
byte-identical.
