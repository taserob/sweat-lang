# sbat

A fast, clean, human-readable, zero-libc syntax-highlighting `cat` in
native Sweat (`"unsafe": "forbid"`). Build and test from the repository root:

```sh
./build/sweat-stage2 build apps/sbat --release --strip --no-cache --human -o build/sbat
python3 tests/test_sbat.py
```

## Usage

```
sbat [OPTIONS] [FILE ...]
```

With no file, or a file named `-`, input is read from standard input.
Use `--` before files whose names start with a dash.

| Option | Meaning |
| --- | --- |
| `-p`, `--plain` | No header or line numbers. Combined with `--color` highlighting still applies; with `--color=never` output is byte-for-byte identical to the input. |
| `-n`, `--number` | Line numbers only (no header). |
| `--color=auto\|always\|never` | `auto` (default) colors only when stdout is a terminal and `NO_COLOR` is unset or empty. |
| `-l`, `--language LANG` | Force a syntax language (see `--list-languages`). |
| `-r`, `--line-range N:M` | Only print lines `N`–`M` (also `N`, `N:`, `:M`); repeatable. Gutter shows real line numbers. |
| `--list-languages` | List built-in languages and exit. |
| `--help`, `--version` | Print help (`sbat 0.1.0` for version) and exit 0. |

Short flags may be combined (`-pn`); `-l` and `-r` also accept attached
values (`-lpython`, `-r2:4`) and `--opt=value` forms.

Exit status is 0 on success, 1 when a file cannot be read (the remaining
files are still printed; each failure is reported on stderr as
`sbat: <path>: <message>`), and 2 for invalid options.

## Output

- Decorated mode (the default) prints a `File:` header and a line-number
  gutter (`   1 │ …`). `-n` prints only the gutter, `-p` prints neither.
  Gutter width is at least 4 and grows with the line number.
- Highlighting covers Sweat, Rust, Python, JavaScript/TypeScript, C/C++,
  Go, shell, JSON, TOML, YAML, Markdown, SQL, HTML, and CSS: keywords,
  types, strings, comments, numbers, JSON/YAML/TOML keys, CSS properties,
  Markdown headings/fences, and HTML tags. The language is chosen by file
  extension, then by a `#!` shebang for extensionless input, with plain
  text as the fallback.
- When decorating or coloring, C0 control bytes (including ESC) and DEL
  in the content are replaced with `?` (tab and carriage return pass, so
  CRLF files stay readable), so untrusted files cannot inject terminal
  escapes. The single exception is `--color=never` with `-p`, which
  passes bytes through untouched — exactly like `cat`.
- Decorated and colored modes terminate a final unterminated line with a
  newline; plain `--color=never` mode never adds or removes bytes.

Input is streamed in 64 KiB chunks and processed line by line, so memory
use does not grow with file size (only the current line is buffered).
