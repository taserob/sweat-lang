# Development workflows

Use the Sweat 1.1 SDK. From a source checkout, run `make bootstrap`
and use `./build/sweat-stage2` for `sweat` in
these examples. See also [compile-time programming](METAPROGRAMMING.md)
and the [MCP server guide](../tools/sweat-mcp/README.md).

## Pin an installed compiler

Put one version or installation label on a line in `.sweat-version` in your
project. The compiler checks the working directory and then each parent.
The closest file wins. A pin equal to the running compiler version uses that
compiler. Give development builds distinct labels when they share a release
version.

```sh
/path/to/sdk/bin/sweat-install install --version dev-11
printf '%s\n' dev-11 > .sweat-version
sweat --version
```

The installer registers a link to the SDK's bin directory under
`$HOME/.local/share/sweat/toolchains`. For a custom installation, use
`sweat-install --prefix /absolute/prefix` and set `SWEAT_PREFIX` to that
prefix. Registration requires symlink support. A project can select a
registered label but cannot supply a path. Missing versions fail without a
download. Use `SWEAT_IGNORE_PIN=1` to run the current compiler explicitly.

## Install agent skills

```sh
sweat skills list --json
sweat skills show sweat-motion
sweat skills add sweat
sweat skills path sweat
sweat skills update
sweat skills install --global
sweat skills remove spack --global
```

The four bundled workflows cover the language, `sweat-mcp`, `sweat-motion`
and `spack`. Project skills live in `.agents/skills/NAME/SKILL.md` under
the working directory. Global skills use the same layout under the home
directory. `install` without a name writes all four. `update` refreshes
installed skills. Changes to the installed text invalidate its recorded
SHA-256 checksum, so replacement and removal stop to protect local edits.
Save customizations separately before reinstalling. No network is needed.

Maintainers run `make agent-dict` to regenerate the skill catalog, the
syntax node names and the public agent references. Run
`make check-dev-tools` to detect drift.

## Generate a typed HTML renderer

Create `card.html` containing the following fragment.

```html
<h1>{{name: String}}</h1>
<p>Messages remaining {{count: Int}}</p>
```

From a project whose package is named `demo`, run

```sh
sweat generate html card.html --module demo.card -o src/card.swt
sweat generate html card.html --module demo.card -o src/card.swt --check
```

Import `use demo.card (render)` and call `render("A & B", 5)`. The result
contains `A &amp; B`. The compiler checks argument count and types.
Arguments follow the order of the first occurrence of each name. Repeated
placeholders share an argument and must agree on the type. Supported types
are `String`, `Int`, `Bool` and `F64`.

Placeholders are for HTML text nodes. The generator escapes ampersands,
angle brackets and both quote characters. It rejects placeholders inside
tags and rejects templates containing script tags, style tags or HTML
comments. Supply trusted template markup. Escaping dynamic text does not
sanitize a template's own HTML.

## Generate a schema-checked SQL reader

Put a portable schema in `schema.sql` and a single query in `find.sql`.

```sql
CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT NOT NULL, email TEXT);
```

```sql
SELECT id, name, email FROM users WHERE id = :id;
```

```sh
sweat generate sql find.sql --schema schema.sql --module demo.users -o src/users.swt
sweat check .
```

The generator checks identifiers against the local DDL and produces
`query(ref db: Db, arg_id: Int) io fails DbError -> List[Record]`. The
result has `id: Int`, `name: String` and `email: Option[String]`. SQL
values travel through bound parameters. No database connection is needed
for generation. For PostgreSQL add the [postgres package](../packages/postgres/README.md)
and use `--postgres`. The generated query accepts an `inout Client`, binds
numbered parameters and returns typed records or a `PgError`.

The initial subset accepts plain `CREATE TABLE` declarations with inline
`NOT NULL`, `UNIQUE` and `PRIMARY KEY` constraints. Queries support an
explicit column list from one table and optional `column = :parameter`
predicates joined by `AND`. Use unquoted identifiers and unique parameter
names. Both backends support integer and text columns. SQLite also supports
`REAL` and `BLOB`. Joins, expressions and migrations need the ordinary
database API. Use a schema matching the deployed database.

For both generators, omit `-o` to print the module. With `-o`, existing
handwritten files are protected. Generated files carry a header and are
replaced on regeneration. Add the same command with `--check` to CI to
detect stale source without writing it.

## Reload a single function on Linux

Build a trusted ELF module using `sweat build game.swt --dylib -o game.so`.
Keep state in the host and export `sweat_hot_layout() -> U64` returning
`@layout_hash(State)`. In an unsafe I/O context, use the following pattern
with the [example module](../examples/hot-reload/game.swt).

```sweat
var slot = Reloader.open_function("game.so", "update", @layout_hash(State))?
// Between calls, handle poll errors and keep using the previous generation.
let _ = slot.poll() else false
let update = slot.function()?
c_call_void(update, addr_of(state), 1.0 / 60.0)
```

Each handle tracks its own generation. The compiler records parameter
layouts, passing modes, return layout and effects in an ELF symbol alias.
The loader checks that alias and the host's state layout before swapping
the image. A missing export or an incompatible replacement leaves the
previous function available. Other handles keep their current versions
until polled. The host must know the first export's actual C calling
convention. Resolve the pointer again after a swap and never swap while a
call is active. This uses the Linux x86-64 and ARM64 ELF loader and
requires trusted code. See the [reload tests](../tests/test_hotreload.py).

## Measure development workflows

Run `make bench-development` from a clean Linux x86-64 checkout with
Python 3 and Node.js with WASI support. The harness pins itself and its
children to the first available CPU. Use `taskset -c 9 make bench-development`
to choose CPU 9 on a machine that has it. The report in
`build/development-bench.json` includes raw nanoseconds, the median and
nearest-rank p95 over 41 samples after three warmups. To smoke-test the
workloads after building, run
`python3 tests/bench_development.py --runs 2 --warmup 1 --out build/smoke.json`.

- **Compiler.** Each round checks or builds a temporary copy of spack
  with caching disabled, repeats with a primed cache, then changes the
  version string and repeats with caching enabled. The harness checks
  cache traces and runs each edited executable to verify its version.
  Timings include process startup. OS file caches stay warm.
- **Agent tools.** Skills discovery and MCP tool listing include fresh
  process startup and exit. A separate measurement times symbol lookup,
  references and a rename preview over one persistent stdio connection.
  The harness checks both edits and verifies the source is unchanged.
- **Assets.** Four references to a generated 1,024-rule stylesheet exercise
  raw and gzip embedding in stripped Linux and WASI binaries. The harness
  counts stored copies and verifies the output byte for byte. These are
  size measurements on compressible text. Other inputs can vary widely.
- **Hot reload.** A Sweat host alternates between two prebuilt modules
  and times the validated swap, symbol lookup and first call. The host
  retains a counter. Each sample must match the expected counter and
  generation. Compilation and atomic file replacement occur outside the timer.
