# stoml

A fast, zero-libc TOML 1.0/1.1 query, edit, validate, and format tool
written in Sweat. Comments, blank lines, and key order are preserved by
`set`, `del`, and `fmt`: edits replace only the value span of the target
assignment, so trailing comments and surrounding structure survive
byte-for-byte.

## Usage

```
stoml <COMMAND> [OPTIONS] [ARGS] [FILE]
```

`FILE` omitted or `-` reads standard input. Exit codes: `0` success,
`1` missing key / validation / I/O error, `2` invalid option/usage.

| Command | Description |
|---|---|
| `stoml check [FILE]` | Validate TOML syntax (duplicate keys, invalid escapes, unclosed strings/arrays/tables, invalid numbers/dates, conflicting definitions). Errors are reported as `file:line:col: message` on stderr. |
| `stoml get [--raw\|-r] [--json] KEY [FILE]` | Print the value at a dotted key path such as `package.name`, `dependencies."foo.bar".version`, or `items[0].id`. Exit 1 if the key is missing. Strings print quoted by default, bare with `-r`, and as JSON with `--json`. |
| `stoml set [-i] [--string] KEY VALUE [FILE]` | Comment-preserving edit: replace an existing key's value in place, insert into the target `[section]`, an inline table, a dotted-key sibling group, or create a new section at end of file. `VALUE` is a TOML literal (`"str"`, `42`, `true`, `[1, 2]`); `--string` forces a quoted string. Without `-i` the edited document goes to stdout; with `-i` it is written atomically (temp file + rename). |
| `stoml del [-i] KEY [FILE]` | Remove a key (single- or multi-line value, or an entry inside an inline table), leaving sibling comments and keys intact. |
| `stoml fmt [-i] [--check] [FILE]` | Canonical formatting: `key = value` spacing, `[section]` header spacing, trailing-whitespace trim; comments and blank-line structure preserved (multiline string contents untouched). `--check` exits 1 if the file is not already formatted. |
| `stoml to-json [FILE]` | Convert to compact JSON: tables, inline tables, arrays of tables, dotted keys, all string forms, hex/octal/binary/underscored integers, floats (including `Infinity`/`NaN`), booleans, and RFC 3339 datetimes as ISO strings. |

## Build

```bash
./build/sweat-stage2 build apps/stoml --release --strip --no-cache --human -o build/stoml
```

## Tests

```bash
python3 tests/test_stoml.py   # requires build/stoml; uses Python tomllib as oracle
```
