# Sweat Language Index adapter tests

This directory holds the proposed standalone Sweat adapter for the
[Language Index](https://github.com/ParkerrDev/language-index) shared-tree
study, plus its generic proof/validation tests and independent verification
harness.

## Attribution and licence

- The 96 shared tree programs and the catalogue harness are from Language
  Index (`ParkerrDev/language-index`). No upstream file is vendored or
  modified here; the harness loads the adapter under the upstream package
  context with bytecode writes disabled.
- Sweat is licensed under the MIT License; see the Sweat repository `LICENSE`.
- The adapter follows the community-port submission rules assigned by
  `evaluation/matched/edition9.md` and `CONTRIBUTING.md` and records its
  choices in its opening docstring. As in BuildLang, the proposal uses the
  shared tree names and formatter-accepted one-line kernels. Confirm that
  interpretation with the maintainers before submission: Edition 6 used
  a `v` prefix. `VERSION`, `REVISION` and `DIGEST` stay
  blank until a published compiler release supports the emitted syntax/APIs;
  do not fabricate them from a local build.

## Files

- `sweat.py` — standalone catalogue adapter proposal (`kernels()`, `files()`,
  `build(folder, tools)`), based on the reviewed community port. It uses only
  upstream relative imports (`..cases`, `..emit`, `.step`).
- `test_sweat.py` — compact generic proof/validation tests: inclusive-loop
  bounds, `x - x/k` correlation, offsets, liveness, checked traps, `Int.min`
  literals, signed table indices, scalar and table compounds, separators, single-statement bodies,
  hoisting across removed loop declarations, full byte scans and nested loops,
  invalid and reserved names, unbound reads, `Bool`/`Int` mismatches,
  rule/structure checks, a synthetic replay of the schedule and scoring,
  and optional compiled probes.
- `verify.py` — independent verification harness. It checks exact canonical
  source bytes (length/SHA-256, and byte-for-byte against an optional
   reference), 96-kernel/driver structure, `fmt --check --no-cache`,
  `check --forbid-unsafe --no-cache --human`, `adapter.build()`, 102 checks
  of original and rewritten synthetic trees against independent expected
  values and trap reasons, all 33,940 official answers, a zero-allocation replay,
  5,675 single-input differential cases (304 traps), and 15 driver cases
  against the unmodified upstream baseline. The verifier pins the upstream
  translator, the 48 C source trees, emitted source, oracle files and both complete
  sequences of inputs and expected answers.
- `compare.py` — local replay of the two timed sessions against the four
  languages ahead of Sweat in Edition 10, published Sweat, the C anchor and
  optional additional entries. `--preflight-only` stops after the official
  checks below and writes `preflight.json` instead of timing.
  `test_compare_extra.py` checks extra entries,
  trial ordering and scoring against the pinned checkout.
  Run the independent validity checks above before comparing performance.

## Run

Use the trusted Language Index checkout specified below. From the Sweat
repository root:

```sh
python3 -B tests/language_index/verify.py \
  --index /path/to/language-index \
  --compiler /path/to/bin/sweat \
  --archive /path/to/canonical.swt

python3 -B tests/language_index/test_sweat.py \
  --index /path/to/language-index \
  --compiler /path/to/bin/sweat

python3 -B tests/language_index/test_compare_extra.py \
  --index /path/to/language-index
```

For `verify.py`, `--archive` is optional; it accepts a canonical `.swt` file,
a directory containing `tree-ranges.swt` or `adapters/tree-ranges.swt`, or a tar/tar.gz archive containing
`adapters/tree-ranges.swt`. Without it,
the harness still checks the canonical 12,610-byte source by SHA-256 and
verifies all structural counts. `--work-dir PATH` can pin an empty private work
directory used for HOME, `TMPDIR`, `XDG_CACHE_HOME`, `SWEAT_CACHE_DIR`, builds and temporary files; otherwise a fresh
temporary directory is created. For `test_sweat.py`, `LANGUAGE_INDEX` and
`SWEAT_COMPILER` can be set instead of its flags.

The compiler must support the emitted syntax and APIs (short functions,
zero-initialized `var name` locals,
single-statement bodies including nested loop controls, checked postfix updates,
`ArgView as Arg`, `s.size`/indexing, `StackBufWriter`, and `for`/`..=`/`..`
ranges). The adapter keeps the shared loop indices and each `s[i]` read,
including in full scans. A top-level `size = len(s)` cache read at most
three times is inlined as direct `s.size` reads (immutable parameter, bound
snapshotted once by counted loops). The verifier requires 33 inlined length
aliases and zero hoisted declarations across all 96 tasks. The two more
frequently read caches in `period` and `rotation` stay. The 111 declarations spelled `var name` initialize
an `Int` to zero on each execution. The emitter uses 60 checked postfix
updates and five compound assignments (four table updates and one
remainder). A leading integer literal in a table index gets an `i64`
suffix when needed to keep intermediate arithmetic signed. Builds use
`--release --strip --forbid-unsafe --no-cache`.
Sweat's `--strip` omits DWARF and retains the ELF symbol table. Both local
builds must be static x86-64 PIEs with no interpreter, dynamic segment or
writable executable segments, and a non-executable stack.

**Buffered output on panic.** The candidate flushes its writer when full and
at successful completion. If a later input panics, earlier lines still in
the buffer are lost. The published driver prints each line immediately.
The verifier checks this difference separately for `root`, `coins` and
`edit`, including the failing kernel and reason. All official inputs finish
normally and require byte-identical output and empty stderr.

**Allocation check.** `verify.py` builds a separate executable that reads
`std.rt.heap_alloc_count()` after the driver returns. All 288 official launches
must give the same answers with zero calls to the Sweat heap allocator. A
control launch copies the program name into an owned string and must trip the
same check. The count includes freed temporaries. It excludes the stack, direct
memory mappings and foreign allocators. The timed executable has no counter
probe; its memory score uses the upstream peak resident memory observer.

## Comparing suites locally

Use Linux x86-64. The Edition 10 archive records revision
`98ce25bee893b7c40051080bb499a0a75b86618c`. For replay use the later
checkout `5d0e76e2efe02ad5391d533cc29193fc14a7615a` containing the
Edition 10 collector, published data and scorer. Keep the
checkout, observer binaries, reference suites and archive read-only. This
command imports upstream Python and executes native programs. Run it in an
isolated environment with no network, a minimal environment, readable
`/proc`, and writable temporary and output directories. The script checks
identities and outputs; it does not provide a sandbox.

- `--archive` here is the original **compressed trial JSON**
  (`data/runs/20261220T101552296917Z.json.gz`), SHA-256
  `065aa2a0f70ee3afd6c062eb9bf135241be9fbfe688b902564d23092b909d000`.
- `--bin-dir` must contain executable files named `meter`, `peak`, `C`,
  `Metal`, `BuildLang`, `Omega`, `H0` and `Sweat`. The last six are the
  standalone **suite executables**. Build or recover them using the
  [upstream replay instructions](https://github.com/ParkerrDev/language-index/tree/5d0e76e2efe02ad5391d533cc29193fc14a7615a/evaluation/matched).
  The archive records the required observer and artifact hashes. Even a
  correct build with different bytes fails the comparison.
- Install `tiktoken==0.14.0` and populate `TIKTOKEN_CACHE_DIR` in advance
  for `o200k_base`, `cl100k_base` and `p50k_base`. Missing or mismatched
  cache entries stop the run before the tokenizer is loaded.
  The script verifies the collector protocol, scorer, generated sources
  and published token counts, then counts each candidate kernel separately.
- Choose a quiet logical CPU in your affinity mask, and a fresh output path
  outside the checkout. Keep the path length and environment constant across
  runs: argument and environment bytes can shift the stack by a page.

```sh
python3 -B tests/language_index/compare.py \
  --index /path/to/language-index --archive /path/to/edition10.json.gz \
  --bin-dir /path/to/reference-suites --compiler ./build/sweat-stage2 \
  --out /path/to/local-run-01 --cpu 2 --recompile --observe
```

`--observe` enables the upstream host sampler. Allow another physical core
in the parent affinity mask so the sampler can avoid the measured CPU.
The harness checks the sampler sources, replays the host report and matches
its trial windows to `rows.jsonl`. Keep the raw `conditions.json.processes.jsonl.gz`
private: it includes names and resource counters for visible processes.
Use a private PID namespace to limit visibility. Restricted `/sys` access
can leave gaps in the device and clock readings. The `host` field records
sampling risks and gaps, or is `null` if you omit `--observe`.
The default sampling interval is the upstream 1,000 ms. To measure sampler
overhead separately, use `--observe --observe-ms MS` with an integer from
250 to 60,000. The harness checks the trace interval against the requested
period and records it in `host.interval_ms`.
Report any non-default interval alongside its results; less frequent sampling
can miss short periods of contention.

`--recompile` adds an eighth entry: the unchanged published Sweat source
built with this compiler. It also runs the edge and driver checks on both
local builds before timing. Compare the recompilation with `Sweat` to isolate compiler and
standard library changes. Candidate timings also include the effects of
the new driver, particularly argument views and buffered output. Source
scores measure the emitted kernels, including their formatting, and exclude
the driver. All entries run with equal-length executable paths, the same
shuffled inputs and a common base environment limited to the collector settings
and private work directories. Each program has one warmup and
four timed launches per session, in reversed pairs. Each launch checks 160
answers and has a separate peak-memory observation. With `--recompile`,
expect 271,520 preliminary correctness answers, 7,680 rows including warmups
and 983,040 timed answers excluding warmups.

### Widening the field with `--extra`

Add `--extra NAME` (repeatable, exact Edition 10 archive name; quote names
with spaces or parentheses) to measure further entries in the same run. The
default field, candidate/recompiled distinction and report are unchanged when
`--extra` is absent; with extras, `ranks`, `index.rankRange`, sensitivity
margins and the paired statistics grow dynamically (comparisons against C:
one per measured entry except C; exploratory pairs: every unordered pair),
each extra adds 960 rows including warmups, and `report.json` gains an
`extras` list. Published Sweat and the recompiled source remain diagnostic
controls and are never ranked; extras are ranked.

Provide the reference executables in advance. The script builds only the
local Sweat entries and never downloads tools. It retains the published
relative order of all selected references, including the extras, and inserts
the local builds at reproducible positions in each pair.

- **Native suites** (`artifact == tool`, single `./` run path in the archive,
  e.g. `./suite` or Rust's `./target/release/suite`): put the exact suite
  binary in `--bin-dir` under its archive name (for example file `Alien`,
  file `C++`, file `Rattle`). Its SHA-256 must equal the archive artifact.
  Extracting a verified binary from the kit is one source, e.g. `Alien`,
  `Fire` and `ZeroLang` from `native/{aln,fire,0}` in
  `kit/bench-linux.zip`. The kit's stripped Gig and `-trimpath` Go builds do
  **not** match the archive and are refused, as are wrong-version rebuilds
  (e.g. Rust or Go from a different compiler release): collect the exact
  archived bytes (for example `Gig`, `Go`, `Rust`, `Pascal`, `Truss` or
  `Sigil`) or omit the entry. For multi-file builds, each generated file
  must match its archived hash. The upstream tokenizer measures either one
  file (Rust) or all files joined in generator order with a newline between
  them (Truss and Omega (CathedralOS)). Both the complete text hash and
  every kernel's token counts must match the published token records.
  Ultraviolet also needs the five files listed in `ULTRAVIOLET_RUNTIME`
  from the 0.4.0-alpha release's `linux/lib/` under
  `--bin-dir/artifacts/Ultraviolet/`. The harness checks these separate
  release pins and copies the files next to the suite for its `$ORIGIN`
  library lookup. The archive itself pins only the executable.
- **Single-file interpreters** (archive artifact is the one generated source
  file, archive run is a bare tool name plus literal flags, e.g.
  `gawk -f Suite.awk --`, `lua Suite.lua`): the tool's SHA-256 must equal the
  archive tool. Find it on `PATH`, or place the exact tool binary in
  `--bin-dir` under the tool token (for example `bawk` for
  `--extra 'Blood (bawk)'`, or an exact-version `node` for JavaScript).
  A `--bin-dir/<tool>` file, when present, must match — there is no fallback.
  The generated source is written into the private `work/NN/` folder and the
  tool is launched there through a same-length `suite` symlink, preserving
  the upstream argument order.
- **Catalogue runtimes** with a `{tools}/…` launcher: put the pinned
  executable and any required installation tree under
  `--bin-dir/tools/NAME/`, keeping the catalogue `TOOL` path. For example,
  `--extra Kujo` uses `tools/Kujo/kujo`. The archive tool digest and
  catalogue `DIGEST` must agree. The harness regenerates all flat source
  files. If `ARTIFACT` is a separate compiled file, supply it at
  `--bin-dir/artifacts/NAME/ARTIFACT` (e.g. `artifacts/Agentica/suite.agcb`
  or `artifacts/Vera/suite.wasm`).
- **Compiled scripts**: VibeLang uses the archived `node` launcher and
  `artifacts/VibeLang/suite.js`. Scheme uses `guile` and
  `artifacts/Scheme/suite.go`. Supply the runtime as for single-file
  interpreters. Only the exact archived Guile command is accepted, with
  `(load-compiled "./suite.go")` as a single argument. The harness checks
  both the generated source and the compiled payload.
- **JVM suites**: provide the archived `java` launcher with its working JDK,
  either via `PATH` or a `--bin-dir/java` symlink. Under `--bin-dir/artifacts/`
  provide `Java/Suite.class`, `Kotlin/suite.jar` or `Scala/Suite$.class`.
  Scala also requires `Scala/scala-library.jar` and `Scala/Suite.class`.
  The archive pins the object and library. The harness separately pins
  `Suite.class`, the static entry point reproduced by compiling the archived
  `Suite.scala` twice with `scalac` 2.13.16. The report labels the origin of
  each companion hash. Only the exact upstream JVM commands are accepted.

Input delivery follows the pinned catalogue `deliver()` function in the
official checks and both timed and resident-memory launches. Each extra's
`channel` is `argv`, `stdin` (e.g. Lumen or Tacit), or `env` (Hot).
`env_bytes` measures the common base environment before adding the per-launch
`MATCHED_ARGS` value for `env`. `RUN_ENV` overrides are rejected. Provide
runtime libraries through the isolated filesystem; the archive does not
identify every transitive library. Keep runtime trees read-only.

```sh
python3 -B tests/language_index/compare.py \
  --index /path/to/language-index --archive /path/to/edition10.json.gz \
  --bin-dir /path/to/reference-suites --compiler ./build/sweat-stage2 \
  --out /path/to/local-run-wide --cpu 2 --recompile --observe \
  --extra Alien --extra Fire --extra Lua --extra 'Blood (bawk)'
```

Refused before timing: unknown, duplicate, reference, candidate or unsafe
names; source, artifact, companion or tool SHA mismatches; arbitrary launch
commands, classpaths and environment overrides; unsupported layouts such as
.NET DLL trees and Idris's runtime
bundle; and fields over 99 entries (two-digit `work/NN/suite` paths).
The harness checks the regenerated sources, tokens and launch commands
against Edition 10. Native extras are copied to
equal-length `work/NN/suite` paths like the references; interpreter argv0s
are equal-length through the tool symlink, while generated source filenames
keep their upstream lengths. Every staged source, compiled payload and
companion file is checked before and after collection. Interpreter launches use the same 20-second
timed-launch timeout as the collector, so run `--preflight-only` (below)
before a timed run.

### Preflight-only validation (`--preflight-only`)

`--preflight-only` proves that a selected field is runnable before paying
for timed sessions. Use it for newly recovered overlays — for example Ada
or Pascal native suites and single-file Node (JavaScript/TypeScript) or Tcl
interpreter entries, when their archive tool hashes match — as well as for
the default field. It runs the same pre-timing path as a timed run:
archive and scorer identities, reference source/tool checks,
`classify_extras` for every `--extra`, the candidate source check, token
counts, the local builds, staging of every suite at an equal-length
`work/NN/suite` path, and `verify_official` for each staged suite,
followed by re-hashing the staged files and observers. It then writes
`preflight.json` and exits successfully without entering timed collection:
no `meter`/`peak` launches, `rows.jsonl`, timed `report.json`, scoring,
host sampler or CPU pinning. On any source, token, tool, staging or
official-answer mismatch it fails non-zero before writing the report, and
the fresh `--out` directory requirement is unchanged.

Flag semantics in preflight mode are explicit:

- `--observe` and `--observe-ms` are rejected (exit 2, before any I/O):
  the sampler brackets timed launches only. Omit both for preflight.
- `--recompile` is allowed and well-defined: the baseline is built and
  edge-checked, staged as `Sweat-recompiled`, put through
  `verify_official`, and recorded as `differential`.
- `--cpu` is accepted and validated against the affinity mask for symmetry
  with the timed command, but unused; no affinity is changed
  (`cpu_affinity_changed: false`).

```sh
python3 -B tests/language_index/compare.py \
  --index /path/to/language-index --archive /path/to/edition10.json.gz \
  --bin-dir /path/to/reference-suites --compiler ./build/sweat-stage2 \
  --out /path/to/local-preflight --cpu 2 --recompile \
  --extra Ada --extra Pascal --extra JavaScript --extra TypeScript --extra Tcl
```

`preflight.json` is distinct from the timed report and contains no costs,
ranks or row hashes. It records `preflight_only: true`, `timed: false`,
the staged `field` (including diagnostic entries) and `ranked_field`, the
`recompile` flag and `differential`, an `extras` list when `--extra` was
used, per-suite `artifacts` (staged `argv0`/`cwd`, executable and source
SHA-256, and interpreter tool details), `equal_length_argv0: true` with
`argv0_bytes`, token records, `checked` launch/answer totals with
`mismatches: 0`, `measured: {rows: 0, measured_answers: 0}`, and the
compiler, archive, protocol, tokenizer and harness identities. A timed
run with the same selection and output path length can then reuse the
verified staging layout.

In a timed run, `rows.jsonl` contains the raw observations in trial order.
The collector checks every trial key, output digest and cost, including warmups.
`harness/` preserves the compiler executable and exact Python sources.
`report.json` records compiler identity and flags, suite hashes, relative and original
launch paths, host details, tokenizer version and asset hashes, costs,
per-program measurements, token counts, paired tests and scores. With
`--recompile`, `differential` includes counts and a fingerprint of the edge
arguments, outputs and normalized panic signatures. The verifier checks this
fingerprint against a pinned value previously cross-checked with the published
Sweat 1.1.2 executable, so two local builds cannot silently agree on a changed
answer.
Use the executable SHA-256 to identify a local development compiler; its
version banner may still report the last release. The upstream scorer compares each cost with C on the same
program and weights the 24 families equally. The six cost columns are wall
time (ms), CPU time (ms), peak resident memory (KiB) and the three token
counts. Overall costs are medians across family geometric means. The
reported rank range omits one family at a time. It measures sensitivity to
program selection. `ranks` and `index.rankRange` cover the candidate, C and
the four leaders, plus any extras. Historical Sweat and its optional recompilation appear
as diagnostic controls with their own scores in `index.overall`.
`sensitivity` reports each session separately and the range of unrounded
candidate-minus-reference score margins when omitting each family in turn.

The statistical tests use **all locally measured executables** and compare
elapsed times across 24 families. In the default field without `--recompile` this gives 6 tests
against C and 21 exploratory pairs. With it there are 7 and 28. The upstream
analysis computes separate Holm adjustments and simultaneous intervals for
these two groups. For each `[a, b, test]` in `pairs`, the ratio is `a/b`,
`wins` counts families where `a` is faster, and `higher` means that `a`
takes **more** time. Edition 10 used 91 and 4,186 comparisons respectively.
Repeat close results on a quiet host. The local ranks and statistical tests
apply only to this subset; publishing a ranking requires fresh measurements
of the full field.

## Installing the adapter

After review, fill in the published compiler's `VERSION` (e.g. `1.2.3`),
`REVISION` (full commit ID) and `DIGEST` (executable SHA-256). Rerun the
verifier with that release. It rejects partial pins and a mismatched binary.
Copy `sweat.py` to `evaluation/matched/catalogue/sweat.py` in a new
Language Index edition (a changed catalogue module requires fresh timings and
a new edition). Keep these tests under Sweat's `tests/language_index/`.
