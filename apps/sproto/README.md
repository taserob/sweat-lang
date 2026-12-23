# sproto

`sproto` is a zero-libc Protobuf v3 schema parser, validator, and Sweat code
generator (the Sweat analogue of Blood's `bproto`). It is written in Sweat
itself and follows the project safety lints
(`"unsafe": "forbid"`, `"unused_must_use": "deny"`).

## Usage

```
sproto [OPTIONS] SCHEMA.proto
```

| Option              | Meaning                                                                 |
| ------------------- | ----------------------------------------------------------------------- |
| `-o FILE`, `--out FILE` | Write generated Sweat module to `FILE` (default: stdout).         |
| `--module NAME`     | Generated Sweat module name (default: last `package` segment, else the schema file basename). |
| `--check`           | Parse and validate only; emit nothing.                                  |
| `--json`            | Emit the parsed schema AST as JSON instead of Sweat code.               |
| `-h`, `--help`      | Show help and exit 0.                                                   |
| `--version`         | Print `sproto 0.1.0` and exit 0.                                        |

Exit codes: `0` success, `1` unreadable input or schema/validation errors
(diagnostics are `file:line:col: error: message`), `2` usage errors.

## Supported proto3 surface

- `syntax = "proto3";` (required if present; `proto2` is rejected),
  `package`, `import` (recorded, not resolved — schemas are single-file),
  file/message/enum/field/oneof `option ...;` (including custom options and
  aggregate `{ ... }` values; only `packed` and `allow_alias` are interpreted).
- `//` and `/* ... */` comments, string escapes (`\n`, `\r`, `\t`, `\0`,
  `\xHH`), decimal and hex integer literals with `_` separators.
- `message` with nested messages/enums, `repeated`/`optional` fields,
  `oneof` groups, `map<K, V>` fields, and `reserved` number ranges
  (`a, b to c, d to max`) and names.
- `enum` with `option allow_alias = true`, negative values, and reserved
  ranges/names.
- All 16 scalar types: `int32`, `int64`, `uint32`, `uint64`, `sint32`,
  `sint64`, `bool`, `fixed32`, `fixed64`, `sfixed32`, `sfixed64`, `float`,
  `double`, `string`, `bytes`.

## Validation

`sproto` rejects (exit 1, source position included):

- duplicate field numbers or names within a message;
- field numbers `<= 0`, `19000..19999`, or `> 536870911`;
- fields colliding with `reserved` numbers or names (message and enum);
- duplicate enum value names, duplicate enum numbers without `allow_alias`,
  a first enum value other than `0`, values outside the `int32` range;
- duplicate type names after package qualification;
- unknown message/enum type references (scopes resolve outward, inner-first);
- map keys that are not integral/bool/string scalars;
- `required` fields and `extensions` (proto2 constructs);
- syntax errors, unterminated comments/strings/blocks.

## Generated Sweat code

For each message it generates a `pub struct` plus:

- `pub fn zero() -> T` — default-constructed value;
- `pub fn encode(ref self) -> Bytes` — Protobuf v3 wire format: varints
  (negatives sign-extended to 10 bytes), zigzag `sint32`/`sint64`,
  little-endian `fixed*`/`float`/`double`, length-delimited
  strings/bytes/submessages, packed repeated numeric fields by default
  (`[packed = false]` opts out), proto3 default-value omission;
- `pub fn decode(ref data: Bytes) fails String -> T` — accepting packed or
  unpacked repeated fields, skipping unknown fields by wire type
  (0/1/2/5 and nested groups 3/4), and rejecting truncated, overflowing, or
  otherwise malformed input with a `String` error. A repeated oneof member
  decodes into fields plus a `<oneof>_tag: Int` discriminator (`0` = unset,
  otherwise the 1-based member index).

For each enum it generates a `pub enum` and free functions
`<Enum>_to_int` / `<Enum>_from_int` (unknown numbers map to the first
declared case).

Type mapping: `int32/int64/sint32/sint64/sfixed32/sfixed64 -> Int`,
`uint32/fixed32 -> U32`, `uint64/fixed64 -> U64`, `float -> F32`,
`double -> F64`, `bool -> Bool`, `string -> String`, `bytes -> Bytes`.

Naming: package prefixes are stripped and dotted scopes are flattened
(`foo.bar.Baz` -> `Baz`, nested `Outer.Inner` -> `OuterInner`); field names
keep their spelling (Sweat keywords get a `_f` suffix); enum cases are
CamelCased with any `ENUMNAME_` prefix removed (`COLOR_RED` -> `Red`).
Generation fails if two names collide after this flattening.

## Limitations

- Message fields are by value, so schema type graphs must be acyclic.
- `uint64`/`fixed64` exceed `Int` range: they are stored as `U64`.
- Message-field presence is simplified: an empty submessage encodes as
  absent (singular fields), so `decode(encode(x))` round-trips but an
  explicitly-present empty submessage is indistinguishable from absent.
- `import`ed files are not read; cross-file types must be in the same file.
- String fields accept any bytes (decoded via `Bytes.as_string()`); writers
  should emit valid UTF-8.

## Building

```
./build/sweat-stage2 build apps/sproto --release --strip --no-cache --human -o build/sproto
```

Cross-compilation works for `aarch64-linux` and, with `--desktop-runtime`,
`macos-aarch64` and `windows-x64`.

## Tests

`tests/test_sproto.py` builds sproto, generates Sweat from rich schemas,
compiles and runs the generated code, checks wire bytes against an
independent Python reference encoder, and exercises `--check`, `--json`,
CLI behaviour, and validation errors.
