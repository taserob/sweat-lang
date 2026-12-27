# Sweat and Blood

## Blood 0.0.25 review · 27 December 2026

Blood [0.0.25](https://github.com/anomalyco/blood/releases/tag/v0.0.25)
is a patch release based on [0.0.24](https://github.com/anomalyco/blood/compare/v0.0.24...v0.0.25).
The review used the published source at `427981f4d5a53da52eaa1f70b75170bd23c2de46`.
Here is how each change relates to Sweat.

| Blood fix | Sweat behavior and verification |
|---|---|
| Loop-body temporary views (#8147) | Sweat previously rejected a successful `Result` or `Option` payload borrowed directly as a `dyn Trait` argument in a loop. The payload now lives through the synchronous call and drops once, including when a later argument fails. [Borrow tests](../tests/test_dyn_borrows.py) cover both loop forms, local container writes, destructor effects and rejected escapes. These cases ran on Linux x86-64, AArch64 under QEMU and WebAssembly. Standalone macOS ARM64 and Windows x64 still diagnose unsupported dynamic dispatch. |
| Ownership checking (#8148) | The checker caches whether a finalized type can carry a `Box` within one function. It checks actual owners, moves and borrows at each call. See [ownership cases](../tests/test_type_eff_2.py). |
| Test dependencies and derive permissions (#8143) | Sweat derives are built into the compiler. There are no external derive packages or `test_caps` grants. The [derive regression](../tests/test_derive_lengths.py) gates the type, width, helper and both tests with `@cfg(test)`. Ordinary code cannot see the helper in a production check. During tests an ordinary function still needs `io` to call it. |
| Cold trap locations across ThinLTO imports (#8352) | Sweat emits native instructions and source records directly. [Layout tests](../tests/test_hot_cold_layout.py) check the panic reason, source path, line and caller after packing identically named cold functions in two modules on both Linux architectures, with optimizations off and in stripped release builds. |
| Repeated layout and header requests (#8367) | The checker drains requested short-function bodies before defaulting unused templates. This also fixes a [mixed `Int`/`U64` specialization](../tests/test_short_functions.py). It indexes generic instances, verifies structural equality on lookup, preserves nominal arguments through aliases, and records only [imports used by each checked body](../tests/test_affected.py). |
| Release API baseline (#8331) | The [release check](RELEASE.md#comparing-public-interfaces) selects the greatest published stable version below the target and verifies the supplied commit. For 1.2.8 it selected `v1.2.7`, independently of the bootstrap seed. |

### Checking time

These local Linux x86-64 wall times compare the signed Sweat 1.2.7 compiler
with a development build after the fixes above (compiler SHA-256
`0442a55182525810f92a0b2bf82f3648a535f10a213d734a2e779f0551ffc885`).
Each row is the median in milliseconds of nine sequential pairs in randomized
order on CPU 12, after one warmup pair. Cold means `--no-cache` in a new
process. Initial incremental checks start with an empty cache. The edited
cases verify that the checker visits only one body.

| Workload | 1.2.7 | Development |
|---|---:|---:|
| 1,800 calls borrowing a box field, cold | 60.89 | 15.21 |
| 1,800 short functions, cold | 29.49 | 21.86 |
| 1,800 generic records with field defaults, cold | 62.60 | 39.54 |
| 1,800 imports, cold | 28.03 | 28.21 |
| Same imports, initial incremental | 116.35 | 22.51 |
| Same imports, one edit (1/3,600 bodies) | 36.80 | 23.69 |
| Recursive calls with a trait bound, cold | 52.88 | 54.30 |
| Same calls, initial incremental | 47.48 | 47.57 |
| Same calls, one edit (1/1,802 bodies) | 33.10 | 32.74 |
| Sweat compiler, cold | 1,494.19 | 1,523.42 |

The gains concentrate in the repeated-work fixtures. The compiler check
took about 2% longer in this run. Both compilers checked the same source.
To repeat on an available CPU, run `python3 tests/bench_check.py BEFORE AFTER
--cpu 12 --out check-times.json`. The output includes raw samples and both
compiler digests. These are Sweat checker measurements. The earlier CLI
comparisons below used Blood 0.0.19.

## Earlier reference

Blood's [0.0.19 release notes](https://github.com/anomalyco/blood/blob/2d107f137191b2c89b36998034017627a48fbf34/releases/pending/v0.0.19.md)
describe its first public pre-alpha. The 22 December 2026 source tree
includes the self-hosting compiler, standard library and tests. See the
[Blood, Odin and Goose review](LANGUAGE_COMPARISON.md) for implementation
ideas and acceptance tests for Sweat, including an assessment of
SWT-059 through SWT-095 against this tree. The CLI measurements
below use the earlier standalone Linux tools.

## Language and tooling

| Area | What works in Sweat | Remaining differences |
|---|---|---|
| Typed effects and failures | [An example](../examples/capabilities/src/main.swt) uses named effects and `fails IoError`. `std.caps` provides clocks, randomness, logging, file operations, [environment lookup and console streams](PROCESS_CAPS.md). The [service fixture](../packages/simulation/SERVICE_TESTING.md) (SWT-059) installs clock, file, environment, console and network fakes in one `handle`, rejects missing or cyclic dependencies before start, and releases in reverse order exactly once. | Many system calls still declare broad `io`. [ReplayFs](STORAGE_REPLAY.md) models selected storage operations. |
| Deterministic tests | [Property tests](../packages/property/README.md) shrink inputs and report a token for CLI and MCP replay (SWT-060). The runner checks test identity and schedule before launch. The selected property checks generator identity and bounds inside the replay process. [Simulation](../packages/simulation/README.md) replays scheduling choices, checks virtual timers, bounded replay transport (SWT-061), CAS/KV histories (SWT-062) and searches for starvation and impossible FIFO histories. Scoped per-operation allocation budgets (SWT-064) and opt-in per-site allocation attribution (SWT-065) are available on Linux under test metering ([memory budgets](TEST_ALLOCATIONS.md)). | Virtual time controls cooperative models. A separate loopback helper checks the transport fake. Replay needs a property written against `run_or_replay_with` and is single-package only. Site attribution folds sites past its bounded table into an explicit unknown bucket. |
| UI | The [runner](../packages/sweat-ui/RUNNER.md) combines a pure view with typed updates, focus, timers and revocable service replies (SWT-088). Native and scripted input share one bounded [event router](../packages/sweat-ui/ROUTER.md) with focus scopes and capture cancellation (SWT-075/076). Sweat includes [editors](../packages/sweat-ui/EDIT.md), [text layout](../packages/sweat-ui/TEXT.md), [assistive routing](../packages/sweat-ui/ACCESSIBILITY.md), [controls and scoped themes](../packages/sweat-ui/CONTROLS.md), [keyed layout and virtual rows](../packages/sweat-ui/LAYOUT.md), [scenario recording](../packages/sweat-ui/INSPECT.md) and a [terminal surface](../packages/sweat-ui/TERMINAL.md). The Wayland settings app uses [incremental CPU rendering](../packages/sweat-ui/CACHE.md), compositor-configured key repeat and generation-checked AT-SPI2 requests. | Software rendering is the default. Vulkan is optional. Linux testing includes isolated AT-SPI clients and compositor tests. Windows UIA and IMM32 and macOS AX and Cocoa have native smoke fixtures. Injected events cannot establish Narrator, VoiceOver or live input-method behavior. Pure text measurement still approximates Arabic joining, Indic reordering and ligatures. Physical key translation assumes a US layout. See the [per-item evidence](LANGUAGE_COMPARISON.md#swt-059-to-swt-095-in-this-tree). |
| Ownership and safety | [The specification](../SPEC.md) describes value semantics, scoped borrows, resource moves and deterministic drops. Disjoint mutable subranges are available as scoped `std.core` APIs, copy-in/copy-back and a zero-copy masked pair form (SWT-072), and the [pool](../packages/pool/README.md#move-only-payloads) stores move-only resources without copying them (SWT-068). | Simultaneous `inout` element borrows are still rejected (E1040), so neither SWT-072 form is simultaneous borrowing. Sweat's compiler, standard library and some packages use unsafe operations. A package lint alone gives no guarantee about dependencies. Blood documents [ownership gaps and native code permissions](https://github.com/anomalyco/blood/blob/2d107f137191b2c89b36998034017627a48fbf34/.github/SECURITY.md). |
| Contracts | `requires`, `ensures` and `example` express contracts and examples. [Static verification](DEVELOPMENT_WORKFLOWS.md#check-public-contracts) reports proved, refuted and residual clauses. | Both languages retain runtime checks. Blood's [direct call tests](https://github.com/anomalyco/blood/blob/2d107f137191b2c89b36998034017627a48fbf34/compiler/check/call_pre_bounds_tests.blood#L39-L52) demonstrate a limited proof for unsigned widening. Neither result establishes arbitrary contracts. |
| Incremental checks | `sweat check --incremental` tracks per-item body digests, import usage and dependency interface hashes. A body-only edit can skip unchanged user bodies and dependent workspace members. | Structural edits recheck the affected module and dependents whose interface digest changed. Blood tracks dependencies on [individual definitions and name lookups](https://github.com/anomalyco/blood/blob/2d107f137191b2c89b36998034017627a48fbf34/compiler/query/session/cutoff_tests.blood). |
| Affected tests | `sweat test --affected` fingerprints test bodies, per-item digests, and reachable functions. On body-only edits it checks only modified user items and demand-checked callees/stdlib, and skips native emission and execution when nothing is selected. | Structural shared declarations invalidate the suite conservatively. Changes to external data and environment variables require an ordinary test run. |

See the [compiler commands](../README.md#rechecking-a-project) and
[regression tests](../tests/test_affected.py) for the cache behavior.
For example, changing a helper selects callers through function values and
closures. A failing test keeps its previous baseline and runs again on the
next invocation. Each workspace member has an independent baseline.

### Service and UI boundaries

Blood's [test layers](https://github.com/anomalyco/blood/blob/2d107f137191b2c89b36998034017627a48fbf34/std/test/layers.blood)
and [UI package](https://github.com/anomalyco/blood/blob/2d107f137191b2c89b36998034017627a48fbf34/pkg/ui/README.md)
informed the service and message APIs. In Sweat a host can handle the
same effect with a live service or a deterministic fake, and the
[service fixture](../packages/simulation/SERVICE_TESTING.md) bundles the
five test fakes with checked setup/teardown ordering (SWT-059). A reducer
that performs an undeclared service operation fails type checking with
`E0801`. The [runner tests](../tests/test_ui_runner.py) cover this
rejection, bounded message dispatch, redraw and cleanup on headless
surfaces, plus the focus/timer/service commands of SWT-088. The
[semantics tests](../tests/test_ui_semantics.py) check names, roles,
parent cycles, focus order and layout across frames, and the
[accessibility tests](../tests/test_ui_accessibility.py) extend that to
value/checked/range state and generation-checked assistive routing
(SWT-082/083) — still as snapshot metadata until a platform adapter such
as the Linux [AT-SPI provider](../packages/sweat-ui/ATSPI.md) publishes
it. Native and scripted input now meet in the [router](../packages/sweat-ui/ROUTER.md)
(SWT-075/076); Win32/Cocoa extraction there is compile-verified only, and
the Linux desktop window that feeds it is documented separately
([desktop limits](../packages/sweat-ui/DESKTOP.md)).

[Parallel map](PARALLEL_MAP.md) can split independent calculations across
workers when the compiler can rule out reordered traps. On Linux, the
[Orca test](../tests/test_ui_orca.py) verifies speech through a silent
driver and the [Fcitx5 test](../tests/test_ui_live_ime.py) verifies
preedit, commits and cancellation. Open checks include Narrator and
VoiceOver sessions and live Windows/macOS IME sessions, as listed in
the [follow-up section of the language review](LANGUAGE_COMPARISON.md#swt-059-to-swt-095-in-this-tree).
Cross-compiled Mac and Windows binaries and cross-build checks on Linux
are not presented there as native host runs, and nothing above claims
those sessions have happened.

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

The five-member workspace fixture took 9.61 ms for an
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

## Sweat 1.2.0 CLI measurements (23 December 2026)

The single-threaded `sdu` summary now uses the directory scanner without
collecting individual output rows. Before this change, Sweat led on 25 of
27 medians. In the rerun it led on 27 of 27, with all output checks passing
and 717 of 810 individual pairs faster. On `tree_sb_1t` the medians were
9.787 ms for Sweat and 10.263 ms for Blood; on `tree_sk_1t` they were
9.804 ms and 10.332 ms. The closest result (`sha256_batch`, 60.098 vs
60.698 ms) was within about 1%. These are local CLI measurements, subject
to host noise. The harness checked `tree_b_1t` after sorting output lines.

### Earlier run (22 December 2026)

The table below records the earlier lab run (`final27h`). It covers
27 races: Blood's canonical 24 workloads (26 comparisons) plus 3
supplemental regex workloads (`corpus_log_regex_*`, marked below). Each
race ran 30 ABBA pairs after 3 warmups, with both tools pinned to CPU 12.
`median_ms` is `[sweat, blood]`; `blood_over_sweat` above 1 means Sweat
had the lower median. `Sweat wins` counts the ABBA pairs Sweat finished
first. Outputs were byte-identical for every race in the parity runs
(`check27*.json`, `parity_ok` true throughout), so the timings compare
the same work.

| Workload | Sweat (ms) | Blood (ms) | Blood / Sweat | Sweat wins |
|---|---:|---:|---:|---:|
| `corpus_log_regex_1t_pipe` (sgrep vs bgrep) (supplemental) | 15.39 | 16.24 | 1.05× | 24/30 |
| `corpus_log_regex_1t_count` (sgrep vs bgrep) (supplemental) | 11.86 | 12.00 | 1.01× | 21/30 |
| `corpus_log_regex_error_ms_1t` (sgrep vs bgrep) (supplemental) | 7.60 | 8.87 | 1.17× | 30/30 |
| `log_count` (sgrep vs bgrep) | 6.17 | 6.61 | 1.07× | 17/30 |
| `ndjson_select` (sjq vs bjq) | 11.76 | 20.52 | 1.74× | 30/30 |
| `ndjson_levels` (sjq vs bjq) | 10.18 | 17.99 | 1.77× | 30/30 |
| `json_array_select` (sjq vs bjq) | 16.91 | 17.24 | 1.02× | 15/30 |
| `tsv_sum` (sawk vs bawk2) | 12.14 | 16.62 | 1.37× | 30/30 |
| `csv_errors` (sawk vs bawk2) | 18.03 | 29.25 | 1.62× | 30/30 |
| `numeric_1t` (ssort vs bsort) | 12.75 | 15.24 | 1.19× | 30/30 |
| `reverse_1t` (ssort vs bsort) | 12.98 | 14.35 | 1.11× | 30/30 |
| `unique_1t` (ssort vs bsort) | 11.87 | 13.59 | 1.15× | 30/30 |
| `lex_1t` (ssort vs bsort) | 115.80 | 118.16 | 1.02× | 19/30 |
| `log_lines` (swc vs bwc) | 5.21 | 7.47 | 1.43× | 30/30 |
| `log_chars` (swc vs bwc) | 0.46 | 0.74 | 1.61× | 30/30 |
| `tsv_words` (swc vs bwc) | 1.47 | 1.73 | 1.18× | 26/30 |
| `log_filter` (ssed vs bsed) | 9.92 | 10.07 | 1.02× | 25/30 |
| `log_sub` (ssed vs bsed) | 55.64 | 57.51 | 1.03× | 23/30 |
| `log_delete` (ssed vs bsed) | 55.20 | 56.45 | 1.02× | 20/30 |
| `log_ere_multi` (ssed vs bsed) | 85.27 | 94.59 | 1.11× | 26/30 |
| `tree_count` (sgrep vs bgrep) | 27.27 | 27.63 | 1.01× | 25/30 |
| `unified50k` (sdiff vs bdiff) | 1.93 | 2.27 | 1.18× | 30/30 |
| `tree_b_1t` (sdu vs bdu) | 9.24 | 10.07 | 1.09× | 30/30 |
| `tree_sb_1t` (sdu vs bdu) | 9.04 | 9.72 | 1.08× | 30/30 |
| `tree_sk_1t` (sdu vs bdu) | 9.65 | 10.42 | 1.08× | 30/30 |
| `sha256_log50m` (ssha256sum vs bhash) | 24.71 | 24.91 | 1.01× | 20/30 |
| `sha256_batch` (ssha256sum vs bhash) | 57.80 | 57.92 | 1.00× | 21/30 |

Sweat had the lower median on all 27 races in this run, and on the
canonical 24 in every post-fix run (`final27d`, `final27e`, `final27g`
and `final27h` in the lab). The largest margins are the JSON, awk and
word-count workloads above 1.3×.

Read the thin margins with care. This is a local lab harness extending
[tests/cli_comparison](../tests/cli_comparison/README.md), with Blood
0.0.19 built from source at revision `2d107f1`, on a shared host under
load (5–8), not an isolated bench host. Margins such as `sha256_batch`
at ~1.00×, `corpus_log_regex_1t_count` at ~1.01× and `json_array_select`
at ~1.02× are within noise, and a few wins counts (for example
`json_array_select` at 15/30) show the ordering flipping between pairs
even where the median favours Sweat. Recheck small differences under
quieter conditions before drawing conclusions, as with the earlier
measurements linked above.
