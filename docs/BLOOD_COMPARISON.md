# Sweat and Blood

The [Blood repository](https://github.com/anomalyco/blood#readme) describes
the compiler and lists five tools. The checkout described by that README
does not include the compiler or standard library sources. This comparison
uses the documented features and the released Linux CLI binaries. It makes
no assumption about unpublished compiler internals.

## Language and tooling

| Area | What works in Sweat | Remaining differences |
|---|---|---|
| Typed effects and failures | [An executable example](../examples/capabilities/src/main.swt) uses `Files`, `Clock` and `fails IoError`. Tests supply handlers without performing I/O. | The standard library generally declares a broad `io` effect. Per-service handlers are explicit in application code. |
| Ownership and safety | [The specification](../SPEC.md) describes value semantics, scoped borrows, resource moves and deterministic drops. All four new app manifests forbid unsafe code. | The compiler, standard library, low-level packages and parts of `sgrep` still use unsafe operations. A package lint alone gives no guarantee about dependencies. |
| Refinements | `requires`, `ensures` and `example` express contracts and examples. | Sweat checks contracts at runtime and does not prove general refinement types. |
| Incremental checks | `sweat check --incremental` uses the compact binary `sweat-baseline-v5` cache to track per-item body digests, module interface hashes (`shared` tokens), `L2213` per-item import usage, and workspace dependency interface digests. Body-only edits skip checking unchanged user bodies, skip stdlib bodies during `check`/`lint`, and skip unchanged dependent workspace crates completely (zero lex/parse/sema). | Structural edits (signatures, types, imports, macros) re-check the affected module and dependents whose interface digest changed. Sweat does not persist separate serialized type tables across processes. |
| Affected tests | `sweat test --affected` fingerprints test bodies, per-item digests, and reachable functions. On body-only edits it checks only modified user items and demand-checked callees/stdlib, and skips native emission and execution when nothing is selected. | Structural shared declarations invalidate the suite conservatively. Changes to external data and environment variables require an ordinary test run. |

See the [compiler commands](../README.md#rechecking-a-project) and
[regression tests](../tests/test_affected.py) for the cache behavior.
For example, changing a helper selects callers through function values and
closures. A failing test keeps its previous baseline and runs again on the
next invocation. Each workspace member has an independent baseline.

### Measuring rechecks

Run `python3 tests/test_affected.py --benchmark` after `make bootstrap`.
The fixture contains 200 functions and 200 tests. It times full and cached
invocations in new compiler processes and reports medians after one warmup
and five measured runs. Each edit changes one function body. The harness
checks that only its test runs and that the other 199 are counted as
unchanged. The fixture uses local sources and gives no direct timing
comparison with Blood's compiler.

On the [Linux benchmark machine](../apps/BENCHMARKS.md), `python3 tests/test_affected.py --benchmark`
measured 16.55 ms for a cold check, 0.79 ms for an unchanged incremental check,
and 11.78 ms after a single function edit (checking 1 of 400 bodies). The cold
test run took 274.53 ms, an unchanged affected run took 0.79 ms, and an affected
run after a single function edit took 13.36 ms (down from 25.25 ms). On a
workspace with a library and a 500-function consumer crate, a body-only library
edit took 8.95 ms (4.15× faster than the 37.15 ms full recheck) because the
consumer crate was skipped via interface-hash caching.

The five-member `examples/taseos-sweat` workspace took 9.61 ms for an
unchanged `test --workspace --affected --json` invocation, measured with
the same warmup and run count after all four tests passed.

## Command-line tools

The [CLI guide](../apps/README.md) lists supported flags, examples and test
dependencies. The [local comparison](../apps/BENCHMARKS.md) uses the same
inputs for all three executables in each row. Results apply to those
workloads on x86-64 Linux. The tools use Linux system calls and have also
passed AArch64 Linux smoke tests under QEMU.

| Reference | Sweat implementation | Remaining differences |
|---|---|---|
| [bgrep](https://blood-lang.org/bgrep) | [sgrep](../apps/sgrep/README.md) supports parallel search, gzip and Zstandard inputs, `--json` NDJSON output matching `rg --json`, `-r`/`--replace` (`$0..$9`/`$$`), and `std.regex` Unicode `(?i)`/`(?:...)` case folding + lazy DFA. | PCRE2, multiline mode and non-UTF-8 encoding conversion remain unsupported. |
| [bfd](https://blood-lang.org/bfd) | [sfd](../apps/README.md#sfd) supports metadata filters, Git index search, command execution, `[a-z]`/`[!a-z]` glob character classes, ancestor/global/`.git/info/exclude` gitignores and `LS_COLORS`. | Ignore processing covers common Git rules rather than full Git cross-file priority edge cases. |
| [bdu](https://blood-lang.org/bdu) | [sdu](../apps/README.md#sdu) supports ranked reports, ncdu v1 import and export, `(dev, ino)` hardlink deduplication with duplicate counts/bytes, and a terminal browser. | Browsing begins when scanning finishes. In detailed reports the first path encountered gets the space for a hard-linked file. |
| [bjq](https://blood-lang.org/bjq) | [sjq](../apps/README.md#sjq) supports bindings, reductions, user definitions with filter parameters (`def f(g): ...`), `try`/`catch`/`?`/`error`, `while`/`until`/`limit`, `paths`/`getpath`/`setpath`/`delpaths`, `$ENV`/`env`, `@sh`, updates, F64 arithmetic/`%`/unary `-`/`std.math`, `and`/`or`/`not`/`elif`, `"\(...)"` interpolation and `sub`/`gsub` capture filters. | Module imports and streaming parser mode remain narrower than full jq. |
| [bawk](https://blood-lang.org/bawk) | [sawk](../apps/README.md#sawk) supports user functions, arrays, regex separators, `getline`, `>`/`>>` and shell pipe (`|` / `cmd | getline` / `--safe`) redirection with `close()`, scientific notation, and POSIX `printf`/`sprintf` flags and specifiers. | Full POSIX locale collation and `|&` coprocesses remain unsupported. |
