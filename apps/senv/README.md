# senv

A clean, fast, zero-libc `.env` parser, validator, differ, exporter, and
scoped command runner in native Sweat (`"unsafe": "forbid"`). Build and
test from the repository root:

```sh
./build/sweat-stage2 build apps/senv --release --strip --no-cache --human -o build/senv
python3 tests/test_senv.py
```

## Usage

```
senv <COMMAND> [OPTIONS]
```

| Command | Meaning |
| --- | --- |
| `check [--strict] [--allow-duplicates] [FILE ...]` | Parse and validate files (default `.env`). Diagnostics are `file:line: message` on stderr; exit 1 on any error. Duplicate keys are warnings (exit 0) unless `--strict`, and are silenced by `--allow-duplicates` (last value wins). |
| `get [-f FILE] [--raw] KEY` | Print one resolved value (newline-terminated, or exact with `--raw`/`-r`). Exit 1 when the key is missing. |
| `list [-f FILE] [--json] [--mask]` | List resolved `KEY=value` lines in file order, or a JSON object with `--json`. Repeated `-f` merges files, later values win. |
| `diff [--mask] FILE_A FILE_B` | Print sorted `-KEY` (removed), `+KEY` (added), and `~KEY=old -> new` (changed) lines. Exit 1 when files differ, 0 when identical. |
| `run [-f FILE ...] [--clear] -- CMD [ARGS ...]` | Run `CMD` with the loaded variables injected into its environment and propagate its exit status (128+signal when killed). `--clear` starts the child with an empty environment. `senv` itself never prints values in this mode. |

`--help` and `--version` (`senv 0.1.0`) work at the top level. Exit
statuses: 0 success, 1 validation/diff/missing-key/I/O error, 2 invalid
options. `--allow-duplicates` is accepted by every subcommand.

## `.env` syntax

- `KEY=VALUE` and `export KEY=VALUE` lines; blank lines and `#` comment
  lines are ignored. Keys start with a letter or underscore and may then
  contain letters, digits, `_`, and `.`.
- Single-quoted values are literal (no escapes, no expansion).
- Double-quoted values process `\n`, `\r`, `\t`, `\\`, `\"`, and `\$`;
  any other backslash escape is kept verbatim.
- Unquoted values are trimmed, an inline ` #…` comment (whitespace before
  `#`) is stripped, and a `#` without preceding whitespace stays in the value.
- `${VAR}` and `${VAR:-default}` expand in double-quoted and unquoted
  values. Lookup order is: keys defined in the input files, then the
  process environment, then the default (used when the variable is unset
  *or empty*), then the empty string. Defaults may nest (`${A:-${B}}`).
  Expansion is resolved as a graph, so forward references work, and
  cycles — including self-reference like `A=${A}` — are reported as
  `variable expansion cycle involving 'A'` diagnostics instead of hanging.
- Duplicate keys within one file are diagnosed (see `check`); with
  `--allow-duplicates` the last value wins. Across multiple `-f` files,
  later files override earlier ones.

## Masking

`--mask` (on `list` and `diff`) replaces values whose key name contains
`SECRET`, `TOKEN`, `KEY`, `PASS`, `PWD`, `CREDENTIAL`, `AUTH`,
`PRIVATE`, or `DSN` (case-insensitive) with `***`.
