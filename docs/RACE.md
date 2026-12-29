# Native race detection

Run an inline test package on x86-64 Linux with instrumentation enabled.

```sh
build/sweat-stage2 test ./my-package --race --human
build/sweat-stage2 test ./my-package --race --filter cache --json
```

A conflict makes the command exit unsuccessfully and marks the affected
test as failed. The diagnostic on stderr identifies both accesses by kind,
logical thread number, source file, line and column. JSON mode keeps the
test summary on stdout. A failed test's `race.prior` and `race.current`
objects include `thread`, `access`, `bytes`, `file`, `line` and `column`.
An incomplete check sets `race.incomplete`. No memory addresses are
exported. For example, save this as `cache.swt`.

```sweat
module main
use std.thread (Thread)

test "cache update" {
  let value = Box.new(0)
  let worker = Thread.start(fn() -> Int {
    value.set(42)
    1
  })
  value.set(7)
  assert worker.join() == 1
}
```

Run `build/sweat-stage2 test cache.swt --race`. The two writes conflict
even when one worker finishes before the other accesses the box. Moving
`value.set(7)` below `join()` establishes an order and removes the race.

Each selected test runs in its own process. The runner checks one test
at a time, even with `-j`, so the trace belongs to a single test while
it runs. Use `--test-timeout-ms N` for a per-test deadline. `@ignore`,
`--ignored`, `--include-ignored` and `--fail-fast` work as in ordinary
test runs. An expected panic does not excuse a data race.

Human output sends individual results to stderr and totals to stdout.
`--format tap` and `--format junit` report the same test outcomes.

## What the detector observes

The native compiler inserts probes in test binaries for the following
operations. Ordinary builds have no race instrumentation.

- Direct reads and assignments of module globals, including compound
  assignments, and direct field and index projections of global data.
- `Box.get`, `Box.set`, direct box field accesses and `SyncMutex` payload
  reads and writes. A box or mutex payload uses its actual address range.
- Raw integer loads and stores of 1, 4 or 8 bytes, volatile integer reads
  and writes of 1, 2, 4 or 8 bytes, and both ranges of `copy_bytes`.
- Native thread creation and joins, successful `SyncMutex` locks and
  try-locks, unlocks, and integer atomics. Atomic probes preserve the
  order of atomic instructions with a trace-only lock. They model load
  as acquire, store as release, and successful read-modify-write as both.
- Successful `SyncChannel` transfers use the individual ring slot. A
  receive observes its matching send and the next send reusing that slot
  observes the prior receive. A blocking receive returning empty after
  closure observes the close.

The runner uses a private size-sealed memory file. Each child records
events in execution order. The compiler reads a private copy after the
test binary exits, validates the records and analyzes each test separately.
It compares thread vector clocks and per-byte read and write histories.
A read or write conflicts with an unordered write to any overlapping byte.
A write also conflicts with unordered reads. The first conflict in each
test is reported. Traced addresses serve only as lookup keys during
analysis.

## Scope and limits

- Select one package or source file. This mode disables optimization and
  cannot be combined with coverage, affected-only selection, fuzzing, sanitization,
  workspace execution, cross-compilation or stage0.
- The default trace holds 524,287 records for the selected tests combined.
  Set `SWEAT_RACE_MAX_MB` to a whole number from 1 to 256 to choose the
  trace size in MiB. The header and each record occupy 32 bytes apiece.
  Each test can create up to 255 worker threads in addition to its main thread.
  Per-test analysis bounds include 8 MiB of cumulative tracked byte ranges
  including initialization, 1,048,576 byte-address slots, 1,048,576 reader
  entries, 8,192 synchronization slots and bounded hash probing. A full
  table, trace overflow or invalid stream produces a failed check. Select
  fewer tests or reduce the exercised input size.
- Race checks change scheduling. They cover observed paths and supported
  operations only. Indirect accesses through borrowed parameters, other
  compiler intrinsics, direct syscall or foreign-code memory effects,
  custom synchronization, memory reclamation and arbitrary aliases may
  escape detection. Atomics model synchronization only, so mixing raw
  and atomic accesses to a single cell can go undetected. Unobserved
  synchronization and storage reuse may cause false positives. Tests
  execute with the caller's privileges and can manipulate their own
  observations. Use trusted test code.
- For reproducible schedule exploration and wait graphs, model a small
  workload with [concurrency_check](../packages/concurrency-check/README.md).

Run the regression suite with `python3 tests/test_race.py`.
