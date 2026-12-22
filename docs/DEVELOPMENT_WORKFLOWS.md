# Development workflows

Use the Sweat 1.1 SDK. From a source checkout, run `make bootstrap`
and use `./build/sweat-stage2` for `sweat` in
these examples. See also [compile-time programming](METAPROGRAMMING.md)
and the [MCP server guide](../tools/sweat-mcp/README.md).

## Find a declaration offline

`sweat context` searches project declarations, the embedded standard
library and diagnostic explanations. It ranks exact names ahead of
incidental mentions in a signature or comment. For example, `std.math.pi`
finds the function first and `std.math.PI` finds the constant first.
The search also accepts `std.math pi` and falls back to case-insensitive
matches.

```sh
sweat context std.collections.lower_bound --budget 300
sweat context "std.math sqrt" --json --budget 300
sweat context E0801 --json
```

Pass `--path` to limit the project files scanned. The budget estimates one
token per four bytes, rounded up. A section that does not fit is skipped.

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

## Check public contracts

Save this example as `sample.swt` and use a compiler built from this
checkout. The caller must supply a nonnegative value.

```sweat
module sample

pub fn nonnegative(x: Int) -> Int {
  requires x >= 0
  ensures result >= 0
  x
}
```

Save the baseline before editing. Run the comparison after changing the
function. Both commands also accept a package directory.

```sh
sweat api-check sample.swt --contracts --snapshot sample.api
sweat api-check sample.swt --contracts --check sample.api --json
```

Use the same feature flags in both commands. Legacy snapshots cover public
signatures and effects. To include `requires` and `ensures` clauses, regenerate
the baseline with `--contracts`. The comparison ignores whitespace and comments
between tokens and preserves clause order. For example, changing `requires x >= 0`
to `requires x > 0` produces a `contracts_changed` entry with both versions
and exit status 1. Even a logically equivalent rewrite can require review.
The `breaking` field continues to flag removals and wider effects.

Use `sweat check sample.swt --verify-contracts --json` to run the static
verifier separately. A refuted clause produces E1910. Clauses the compiler
cannot prove stay in the generated runtime checks. Each item in `clauses`
has a one-based `line` and `col`. The `site` distinguishes a declaration
from a call. For a refuted call, `declaration` points back to the specific
clause so that two failures on one line can be reviewed independently.

Use `sweat check sample.swt --verify-contracts=direct --json` to include
proved and residual preconditions at direct calls too. For example:

```sweat
fn withdraw(balance: Int, amount: Int) -> Int {
  requires amount <= balance
  ensures result >= 0
  balance - amount
}
fn spend(n: Int) -> Int {
  withdraw(1000, 250) + withdraw(1000, n)
}
```

The report marks the first call `proved` and the second `residual`.
Changing `250` to `1250` gives `E1910` with `amount=1250`. Each total counts
rows in `clauses`; filter on `site` to separate calls from declarations.
The call checker uses integer and Boolean literals and parameter type bounds.
It visits direct calls in typed function and test bodies, including method
calls written as properties, without trying to prove that each call is
reachable. Indirect calls, dynamic dispatch, implicit operators, global
initializers and calls inside contract clauses are outside this report.
A successful call-site proof never removes the callee's runtime precondition.
Postconditions describe successful returns. If the verifier finds no such
return or cannot follow the control flow, it leaves the clause `residual`.

At a workspace root, `sweat check --workspace --verify-contracts --json`
returns one report in dependency order. Use `-p NAME` to check one member
and its dependencies. Identical findings from shared dependencies appear
once. Distinct call sites, failed clauses and counterexamples stay visible.
The verifier checks each selected member even with `--incremental` and
collects the report serially even with `-j`. A type error prevents a complete
report, so the command prints diagnostics only.

The verifier uses integer ranges from types, preconditions and guards to
bound products and quotients. For example, `requires n >= 0 && n <= 1000 && parts >= 2`
lets it prove `ensures n / parts <= 500`. It keeps a runtime check if
the expression in the clause could divide by zero or overflow its type.
For `x >= 0`, the verifier can also prove that the result of `x % 10` is
between 0 and 9. Remainder operations in clauses still run. Proving a bound
on `result` leaves checked arithmetic in the function body intact.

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

The bundled workflows cover the language, `sweat-mcp`, `sweat-motion`,
`spack` and `sweat-verify`. Project skills live in `.agents/skills/NAME/SKILL.md` under
the working directory. Global skills use the same layout under the home
directory. `install` without a name writes every bundled skill. `update` refreshes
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
Native libraries and objects without a Sweat process entry point see empty
argument and environment lists. Pass any required settings from the host.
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

## Inspect a stripped Linux build

Use the same target and optimization flags with `asm` and `build`.

```sh
sweat asm examples/hello --release --strip --fn main --target aarch64-linux
sweat asm tests/concurrency/reductions.swt --release --strip --opt-notes --json
```

Omitting `--strip` requests DWARF debug information, which can change the
instructions selected by the optimizer. With `--strip`, Sweat reads the
function names, addresses and sizes from the stripped ELF symbol table.
An inlined function may have no separate body. Use `--fn` or `--filter`
to match part of a function name or its mangled symbol. When a suitable
disassembler is unavailable, `asm` shows the machine code in hexadecimal.
With `--json --opt-notes`, stdout contains the function array and stderr
contains one JSON object per optimization note.

## Measure development workflows

Use `--timings` with `build`, `check` or `lint` to see where compilation
time goes. For example, compare a clean build with two cached builds.

```sh
sweat build examples/hello --timings --no-cache
sweat build examples/hello --timings --incremental
sweat build examples/hello --timings --incremental
```

On success stdout contains one JSON object. Diagnostics stay on stderr.
`phases_ns` lists the work performed in order, including cache hits.
`total_ns` is the sum of those elapsed times, starting after option parsing.
Workspaces report one aggregate `workspace` phase. `arena_peak_bytes`
measures the compiler arena's highest allocation offset. This includes
reserved table space and can exceed resident memory. Run
`check --verify-contracts` separately since it uses stdout for its report.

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
