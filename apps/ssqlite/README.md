# ssqlite

A standalone SQLite script runner and inspector in the spirit of the
`sqlite3` CLI, written in Sweat and backed by the built-in
zero-libc `std.sqlite` engine (SQLite Format v3 files with rollback
journals or WAL). See [journaling, revisions and secure deletion](../../docs/SQLITE.md).

```sh
./build/sweat-stage2 build apps/ssqlite --release --strip --no-cache --human -o build/ssqlite
build/ssqlite :memory: -c "CREATE TABLE t(a TEXT); INSERT INTO t VALUES('hi'); SELECT a FROM t;"
echo "SELECT 1+1 AS two;" | build/ssqlite :memory:
build/ssqlite data.db --table -c "SELECT * FROM t;"
python3 tests/test_ssqlite.py
```

## Usage

```
ssqlite [OPTIONS] [DB_PATH [SQL]]
```

- `DB_PATH` is a database file or `:memory:` (the default when omitted).
- SQL comes from, in the order given: positional `SQL` (the second
  positional argument), repeatable `-c SQL` / `--command SQL`, and
  `-f FILE` / `--file FILE` scripts. With none of those, SQL is read
  from stdin.
- `--readonly`, `-r` opens the database read-only (requires a file).

## Output formats

- `--tsv` (default): tab-separated values, no header unless `--header`.
- `--csv`: RFC 4180 CSV (CRLF line endings, minimal quoting).
- `--json`: a JSON array of objects, one object per row.
- `--ndjson`: one JSON object per line.
- `--table`: an aligned ASCII table; column headers are shown unless
  `--no-header` is given. Newlines inside values are shown as `\n`.
- `--header` / `--no-header` control header rows for `tsv`/`csv`/`table`
  (headers are on by default only for `--table`).
- NULL prints as empty in text modes and `null` in JSON modes. Blobs
  print as `X'…'` hex literals (a JSON string in JSON modes).

## Dot-commands

When a line starts with `.` (outside any statement), the following
commands are available in scripts from stdin, `-f`, and `-c`:

- `.tables` — list tables/views (one per line).
- `.schema [TABLE]` — print the stored `CREATE` statement(s).
- `.headers on|off` — toggle header rows.
- `.mode table|csv|json|ndjson|tsv` — set the output mode (`list` is an
  alias for `tsv`).
- `.quit`, `.exit` — stop processing further input.

## Script splitting and errors

Scripts are split into statements at top-level semicolons, respecting
single-quoted strings (`''` escapes), double-quoted and backtick/bracket
identifiers, `--` line comments, and `/* … */` block comments. A final
statement without a semicolon is executed. On error the message
`statement N: <engine message>` (N counting executed statements across
all inputs) is printed to stderr.

Exit status: `0` success, `1` SQL/DB/I/O error, `2` usage error.
`--help` and `--version` (`ssqlite 0.1.0`) print usage/version.
