# Sweat Config (`.scfg` / `std.scfg`)

**Sweat Config (`.scfg`)** is Sweat's primary configuration language: whitespace-insensitive, human-readable, low-token for LLMs, interconnected via bounded acyclic graphs, and backed by an ultra-fast **16-byte-per-node** flat tape (`ScfgTape`) plus a zero-parse BLAKE3-verified binary format (`.scfgb`).

- **Zero-libc & Cross-Target**: Runs identically on Linux x86-64, Linux AArch64, and Wasm32 WASI.
- **`@forbid(unsafe)`-Clean Public API**: All fields of `ScfgTape`, `ScfgNode`, and `ScfgBlock` are private; every lookup is bounds-checked and strictly monotonic.
- **Zero-Copy & Zero-Alloc Lookups**: Unquoted keys, bare atoms, and unescaped strings remain `StringView` slices into the source buffer; repeated path and view lookups allocate **0 bytes**.

---

## 1. Syntax

`.scfg` is completely whitespace-insensitive: newlines, `,`, and `;` are optional everywhere, and trailing commas are allowed in objects and lists.

### Comments
```scfg
// Single-line comment
/* Block comment (supports /* nested */ comments) */
```

### Keys, Separators & Nesting
Keys are bare identifiers matching `[a-zA-Z_][a-zA-Z0-9_.-]*` or quoted strings (`"..."`, `r"..."`). The separator between key and value may be whitespace, `=`, or `:`:

```scfg
port 8080
host = "0.0.0.0"
tls: true

// Nested objects and lists (all on one line or multi-line)
server { host "127.0.0.1", port 8080; workers 4 }
origins [ "https://sweat.sh", "https://docs.sweat.sh", ]
```

### Named / Tagged Blocks
Named blocks attach a tag and label directly to an object body (`tag "name" { ... }` or `tag name { ... }`). Multiple blocks with the same tag coexist cleanly and are addressable both via `get_blocks(tag)` and by path (`service.api.port` or `route["/users/:id"].timeout`). Within a single object, a named block's tag cannot collide with a plain key of the same name (ensuring unambiguous path resolution and duplicate-free JSON export):

```scfg
service "api" {
  host "0.0.0.0"
  port 8080
}

route "/users/:id" {
  method GET
  timeout @server.timeout
}

route "/health" {
  method GET
  timeout 1s
}
```

### Rich Native Literals

| Type | Examples | Query Method |
|---|---|---|
| `Int` (checked `I64`) | `8080`, `1_000_000`, `-42`, `0xff_00`, `0b1010_0101`, `0o755` | `get_int` |
| `F64` (finite IEEE-754) | `4.8`, `-0.25`, `1_000.5`, `1.5e-3` | `get_f64` |
| `Bool` | `true`, `false` | `get_bool` |
| `null` | `null` | `kind(...) == SCFG_NULL` |
| `String` | `"hello\n"`, `r"C:\raw\path"`, `r#"a "b" c"#`, `"""multi\nline"""` | `get_str`, `get_str_view` |
| `Atom` (bare enum) | `GET`, `required`, `strict`, `production` | `get_str`, `get_str_view` |
| `Duration` (checked `I64` ns) | `50ns`, `250us`, `500ms`, `30s`, `1.5s`, `5m`, `2h` | `get_duration_ns`, `get_duration_ms` |
| `BytesSize` (checked `U64`) | `512b`, `64kb`, `16mb`, `4gb`, `64kib`, `16mib`, `4gib` | `get_bytes_size` |
| `Color` (packed `U32` RGBA) | `#f0a`, `#ff00aa`, `#ff00aa80` | `get_color_rgba`, `get_color_hex` |

String escapes inside `"..."` and `"""..."""`: `\"`, `\\`, `\/`, `\n`, `\r`, `\t`, `\b`, `\f`, `\0`, `\uXXXX` (including UTF-16 surrogate pairs), and `\u{XXXXXX}`.

---

## 2. Interconnected Acyclic Graph

### Layer Inheritance (`@extends` + `@delete`)
A document may extend one or more base layers at top level:

```scfg
@extends "base.scfg"
// or multiple layers applied left-to-right:
@extends ["design.scfg", "base.scfg"]
```

Merge rules (base -> overlay):
- Nested `{ ... }` objects and matching named blocks `(tag, name)` **deep-merge**.
- Scalars and `[ ... ]` lists **override** the base value.
- `key @delete` removes an inherited key; `tag "name" @delete` removes an inherited named block.
- Inherited `where` constraints stay active on overridden values unless the key is `@delete`d or re-constrained.
- Pure in-memory resolution (`parse_with_layers`) runs in 0 ms without filesystem I/O.
- Linux filesystem loading (`parse_file`) pins `base_dir` via `std.fs.Directory.open` and opens every file and `@extends` target via `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_XDEV)`, rejecting `..`, absolute paths, NUL bytes, backslashes, and symlinks.

### Typed DAG References (`@path.to.key`)
References resolve in a bounded topological pass after `@extends` merge and `@env` substitution:

```scfg
server {
  timeout 30s
  ports [8080, 8443]
}
route "/users/:id" {
  timeout @server.timeout
  primary_port @server.ports[0]
}
```

- Supports inherited keys, transitive chains, named blocks (`@service.api.port`, `@route["/users/:id"].timeout`), list elements (`@ports[0]` or `@ports.0`), and whole subtrees.
- Cycles (`a @b; b @a`, `a { self @a }`) fail with `SCFG_ERR_CYCLE`.
- Dangling paths fail with `SCFG_ERR_REF`.
- Bounded by `max_ref_hops` and `max_expanded_nodes` so DAG-expansion bombs abort cleanly with `SCFG_ERR_LIMIT`.

### Explicit Environment Lookup (`@env`)
Pure `parse(src)` never reads ambient process environment variables. Pass an explicit `Map[String, String]` (`parse_with_env`) or closure (`parse_with_env_fn`):

```scfg
host @env("APP_HOST", "127.0.0.1")
port @env("APP_PORT", 8080)          // parsed as Int because default is Int
timeout @env("APP_TIMEOUT", 15s)     // parsed as Duration
api_key @env("API_KEY")              // required: fails SCFG_ERR_ENV if missing
```

### Declarative Value Constraints (`where`)
Attach inline validation predicates directly to values:

```scfg
port 8080 where >= 1 && <= 65535
contrast 4.8 where >= 4.5
timeout 30s where >= 100ms && <= 5m
max_body 16mib where <= 64mib
mode prod where in [dev, staging, prod]
label "primary" where len >= 1 && len <= 64
workers @defaults.workers where in 1..=128
```

Supported operators: `==`, `!=`, `<`, `<=`, `>`, `>=`, `&&`, `||`, `!`, `( ... )`, `in [a, b, ...]`, `in lo..hi`, `in lo..=hi`, `len <op> N`, and `@ref` operands (e.g., `max_conn 100 where >= @min_conn`). Constraints are evaluated after `@extends`, `@env`, and `@ref` resolution; violations fail with `SCFG_ERR_CONSTRAINT`.

---

## 3. Memory Model, Limits & `.scfgb` Binary Format

### Flat 16-Byte `ScfgTapeEntry`
Every node in `ScfgTape` is a flat 16-byte struct (`@size_of(ScfgTapeEntry) == 16`):

```sweat
pub struct ScfgTapeEntry {
  pub tag: U8       // Node kind (0..=12)
  pub flags: U8     // 0 = zero-copy src slice, 1 = side-table string
  pub aux: U16      // Unit / color format hint
  pub extra: U32    // O(1) next_sibling skip index
  pub payload: U64  // Scalar value or packed (start: U32, len: U32) / count
}
```

### Hard Security Limits (`ScfgLimits`)
- `max_bytes` (default `16 MiB`; also caps cumulative expanded string bytes during `@extends`/`@env`/`@ref`)
- `max_depth` (default `64`, enforced uniformly across `.scfg`, `.scfgb`, `from_json`, and `from_toml`)
- `max_nodes` (default `500_000`)
- `max_extends_depth` (default `16`; also bounds total layer loads across `@extends` DAGs against diamond bombs)
- `max_ref_hops` (default `32`)
- `max_expanded_nodes` (default `500_000`)

### Zero-Parse Binary Format (`.scfgb`)
`to_binary(ref tape) -> Bytes` compacts all referenced strings into a single UTF-8 pool (stripping comments and whitespace) and writes:

| Offset | Size | Content |
|---|---|---|
| `0` | 5 B | Magic + version: `"SCFG\x01"` |
| `5` | 3 B | Reserved (`0, 0, 0`) |
| `8` | 4 B | `entry_count: U32` (LE) |
| `12` | 4 B | `pool_len: U32` (LE) |
| `16` | `entry_count * 16` B | Little-endian `ScfgTapeEntry` array |
| `16 + entry_count * 16` | `pool_len` B | Packed UTF-8 string pool |
| EOF - 32 | 32 B | BLAKE3-256 checksum over all preceding bytes |

`from_binary(ref data)` / `from_binary_with_limits(ref data, ref limits)` verifies the magic, exact byte length (checked 64-bit arithmetic), BLAKE3-256 digest, UTF-8 validity, UTF-8 span boundaries, and full iterative tree structure — rejecting any truncated, corrupted, tampered, or forged payload cleanly without panicking.

---

## 4. Realistic Interconnected Example

### `design.scfg`
```scfg
tokens {
  color {
    bg #0d1117
    surface #161b22
    accent #58a6ff
    danger #f85149cc
  }
  typography {
    font_sans "Inter, system-ui, sans-serif"
    base_px 16 where >= 12 && <= 24
  }
  a11y {
    min_contrast 4.5
    body_contrast 7.2 where >= @tokens.a11y.min_contrast
  }
}

defaults {
  timeout 15s where >= 100ms && <= 5m
  max_body 16mib where <= 128mib
  log_level info
}
```

### `app.scfg`
```scfg
@extends "design.scfg"

app {
  name "sweat-portal"
  env @env("APP_ENV", "production") where in ["development", "staging", "production"]
  theme_accent @tokens.color.accent
}

server {
  host @env("BIND_HOST", "0.0.0.0")
  port @env("BIND_PORT", 8080) where >= 1 && <= 65535
  timeout @defaults.timeout
  max_body @defaults.max_body
  tls { enabled true, min_version "1.3" }
}

service "api" {
  workers 8 where in 1..=64
  bind @server.host
  port @server.port
}

route "/users/:id" {
  method GET
  timeout @server.timeout
  cache_ttl 5m
}

route "/upload" {
  method POST
  timeout 2m
  max_body 64mib where <= 128mib
}
```

### Usage in Sweat (`@forbid(unsafe)`)
```sweat
use std.scfg (ScfgError, parse_file_with_env, to_binary, from_binary, to_json, format_canonical)

fn load_app(dir: String, ref env: Map[String, String]) io fails ScfgError -> Unit {
  let tape = parse_file_with_env(dir, "app.scfg", env)?
  let port = tape.get_int("server.port") else 8080
  let accent = tape.get_color_rgba("app.theme_accent") else 0u32
  let routes = tape.get_blocks("route")
  // Zero-alloc view read:
  let host_view = tape.get_str_view("server.host")
  // Binary cache round-trip:
  let blob = to_binary(tape)
  let cached = from_binary(blob)?
  // Ecosystem interop:
  let json_text = to_json(cached)
  let canonical = format_canonical(cached)
  let _ = (port, accent, routes, host_view, json_text, canonical)
}
```

---

## 5. `std.scfg` API Summary

- **Parsing**: `parse`, `parse_with_limits`, `parse_with_env`, `parse_with_env_fn`, `parse_with_layers`, `parse_with_layers_and_env`, `parse_with_layers_env_fn`, `parse_file`, `parse_file_with_env`, `parse_file_with_options`.
- **Path & Block Queries** (`ScfgTape`, `ScfgNode`, `ScfgBlock`): `get`, `get_str`, `get_str_view`, `get_int`, `get_f64`, `get_bool`, `get_duration_ns`, `get_duration_ms`, `get_bytes_size`, `get_color_rgba`, `get_color_hex`, `get_list`, `get_blocks`, `get_blocks_at`, `get_block`, `has`, `keys`, `keys_at`, `len`, `len_at`, `kind`, `entry_count`, `tape_bytes`.
- **Binary `.scfgb`**: `to_binary`, `from_binary`, `from_binary_with_limits`.
- **Bridges**: `to_json`, `from_json`, `from_json_with_limits`, `from_toml`, `from_toml_with_limits`, `format_canonical`, `format_color_hex`.
