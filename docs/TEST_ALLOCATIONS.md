# Measuring and limiting heap allocations in unit tests

On Linux, use `sweat test --report-allocs` to find out how many heap
allocations each test makes. Measure a representative input first, then
choose a budget. For example:

```sh
sweat test packages/pool --filter frame --report-allocs --json
```

Human output includes `(allocations: N, alloc_bytes: M, peak_bytes: P,
copy_bytes: C)`. In JSON, read `tests[].allocations`,
`tests[].alloc_bytes`, `tests[].peak_bytes` and `tests[].copy_bytes`. A
zero records a measured allocation-free run. A missing field means no
count is available: ignored tests, `@should_panic`, early exits, panics,
timeouts, signals, budget failures and incomplete reports all omit it (a
report whose byte totals fail validation is discarded whole, never
paired with a count). With `--sanitize`, `peak_bytes` and `copy_bytes`
are omitted while `allocations` and `alloc_bytes` are still reported.
JUnit and TAP output keep their existing formats.

`alloc_bytes` is the cumulative payload size requested from the Sweat
heap allocator during the test, including fixture setup, helpers,
cleanup and worker threads. It distinguishes tests with equal allocation
counts but different sizes: one 4,096-byte allocation reports
`allocations: 1, alloc_bytes: 4096`, while one 64-byte allocation reports
`alloc_bytes: 64`. Freeing a block does not reduce the total. The total
saturates at 2^64-1 rather than wrapping. A zero-byte request adds zero,
even though the allocator rounds it up to a 16-byte block internally.

`peak_bytes` is the highest live allocator payload capacity reached at
any instant during the test: the sum over live blocks of each block's
payload capacity (its size-class or page-rounded allocation size minus
the per-block header). Holding two blocks at once therefore peaks
higher than allocating and freeing them one after another, even when
`alloc_bytes` is equal. Freeing a block reduces the live total, but the
recorded peak does not go down.

`copy_bytes` is the cumulative payload bytes copied by the runtime
`List.push` and `List.extend` when a list's storage grows or an existing
storage is detached (copied) to preserve shared contents. It counts only
those runtime copies of existing elements: writing a newly pushed value,
allocating the new storage, and copies made directly by user code are
not included.

The generated Linux test harness sends a single 72-byte validated record
over a separate pipe after a normal return, before checking for leaks.
This lets the runner report counts even on leak failures and when
captured output is truncated.
The pipe requires two additional descriptors in the runner. As with leak
checks, run only trusted tests: code in the test process can change its
own instrumentation. The MCP equivalent is `sweat_test` with
`report_allocs:true` and `SWEAT_MCP_EXEC=1`.

## Enforcing a budget

Use `sweat test --max-allocs N` to cap each selected test at N calls to the
Sweat heap allocator. A limit of zero catches even one temporary allocation.
For example, these commands exercise the frame tests and then the complete pool
package with different limits.

```sh
sweat test packages/pool --filter frame --max-allocs 10 --check-leaks
sweat test packages/pool --max-allocs=4100 --json
```

The first call beyond the limit stops the test. The command exits with status
1. JSON failures include `"reason":"allocation_limit"`, `max_allocs`, and the
one-based `allocation_attempt`. A budget failure takes precedence over
`@should_panic`. While the option is active, the runner reserves child exit
status 86 for that failure.

Use `sweat test --max-alloc-bytes N` to cap the cumulative requested bytes
(`alloc_bytes`) per selected test instead. The first request that pushes
the cumulative total past N stops the test with exit status 1 and
`"reason":"allocation_bytes_limit"` plus `max_alloc_bytes` in JSON; the
exact crossing total is not reported, because the test process exits at
the allocator entry. Status 87 is reserved for this failure while the
option is active. The limit is inclusive: a cumulative total of exactly
N passes. `--max-alloc-bytes` accepts decimal integers from 0 through
9223372036854775807 and may be combined with `--max-allocs` and
`--report-allocs`; whichever limit is crossed first stops the test.

Use `sweat test --max-peak-bytes N` to cap `peak_bytes` per selected
test instead. The first allocation that pushes the live payload
capacity past N stops the test with exit status 1 and
`"reason":"allocation_peak_limit"` plus `max_peak_bytes` in JSON; the
exact crossing peak is not reported, because the test process exits at
the allocator entry. Status 88 is reserved for this failure while the
option is active. The limit is inclusive: a peak of exactly N passes.

Use `sweat test --max-copy-bytes N` to cap `copy_bytes` per selected
test. The first runtime list copy that pushes the cumulative copied
payload past N stops the test with exit status 1 and
`"reason":"allocation_copy_limit"` plus `max_copy_bytes` in JSON; the
exact crossing total is not reported. Status 89 is reserved for this
failure while the option is active. The limit is inclusive: a copied
total of exactly N passes.

`--max-peak-bytes` and `--max-copy-bytes` accept decimal integers from
0 through 9223372036854775807, are Linux-only like `--report-allocs`,
cannot be combined with `--sanitize`, and may be combined with each
other, `--max-allocs`, `--max-alloc-bytes` and `--report-allocs`;
whichever limit is crossed first stops the test.

## Attributing bytes to source sites

Use `sweat test --report-alloc-sites` (Linux only, cannot be combined
with `--sanitize`, `--race`, `--doc`, `--list`, `--affected`,
`--stage0`, `--stress` or `--fuzz`) to split each test's totals by the
source location that requested them. It implies `--report-allocs`
metering. JSON adds `alloc_sites` (one entry per nonzero site:
`site_id`, `file`, `line`, `column`, `allocations`, `alloc_bytes`,
`copy_bytes`, `live_bytes`), `alloc_sites_truncated` and
`alloc_live_overflow`. Human output adds `alloc_sites: K` to the
measured summary. The site list always reconciles with the totals:
the per-site `alloc_bytes`, `copy_bytes` and `allocations` sum to
`alloc_bytes`, `copy_bytes` and `allocations`.

Attribution is tagged at generated call sites for `heap_alloc`, list
push/reserve/extend (including their runtime copies), and is charged
once per allocation, including allocations made by worker threads
joined inside the test. Work with no tagged site — runtime helpers,
thread machinery, string and buffer operations, direct mappings —
lands in the explicit unknown bucket (`site_id: 0`, `file: null`).
At most 63 distinct user sites are registered per test binary;
further distinct sites fold into the unknown bucket and
`alloc_sites_truncated` is `true`. `live_bytes` is the site's live
payload capacity when the test returns, reconstructed from a bounded
512-entry pointer map; frees whose allocation was never recorded
(startup blocks, map overflow) increment `alloc_live_overflow` and
their capacity stays unattributed. On AArch64 there is no installed
per-thread record to tag (Linux spawn passes no TLS pointer), so once
any thread has started (`MT_ACTIVE`), site loads report the unknown
bucket instead of risking another thread's site; work before the
first spawn still attributes exactly. On x86-64 the tag lives in the
per-thread record the allocator installs at spawn, so worker sites
stay separate. Test code can forge report frames like any other
instrumentation output: run trusted tests only.

Cross-target AArch64 tests are normally rejected, but with
`SWEAT_QEMU_AARCH64` set to the absolute path of a trusted qemu-aarch64 binary,
`sweat test --target aarch64-linux` emits the AArch64 harness locally
and runs each test child under qemu-user (the report pipe and output
descriptors carry over). Other cross combinations stay rejected.

## Scoping a budget to one operation

`std.rt` offers per-operation scopes for the warmed part of a test:

```swt
use std.rt (heap_alloc, heap_free, alloc_scope_begin, alloc_scope_end, alloc_scope_copies, alloc_scope_allocs)

fn warm_up() {
  let p = unsafe { heap_alloc(64usize) }
  unsafe { heap_free(p) }
}
fn render_frame() {
  var xs = List[Int]()
  for i in 0..100 { xs.push(i) }
  assert xs.len() == 100usize
}

test "frame" {
  warm_up()  // startup stays outside the measurement
  assert alloc_scope_begin(4096u64, 8192u64) == 1u64
  render_frame()  // worker threads joined here are included, charged once
  let bytes = alloc_scope_end()
  assert bytes == 1984u64
  assert alloc_scope_copies() == 960u64
  assert alloc_scope_allocs() == 5u64
}
```

The asserts above are the measured sample for this exact code under
`sweat test --report-allocs`: outside the scope the warm-up costs one
64-byte allocation (test total `alloc_bytes: 2048`); inside, growing
the list requests 64+128+256+512+1024 = 1984 bytes in 5 allocations
and copies 960 bytes. Worker threads joined inside the scope are
charged the same way: their allocations land in the scope counters
(and, with `--report-alloc-sites`, at their own tagged sites on
x86-64; see the AArch64 note above).

`alloc_scope_begin(max_alloc_bytes, max_copy_bytes)` returns 1 when
measurement is active and 0 when unavailable; then
`alloc_scope_end()` returns the scoped requested bytes (before it,
`alloc_scope_copies()` and `alloc_scope_allocs()` read the other
counters; after `end` they keep their final values until the next
`begin`). A scope is available only while test metering is on
(`--report-allocs`, `--report-alloc-sites`, or any `--max-*` budget):
in ordinary programs and other targets it returns 0 and measures
nothing. One scope may be active at a time per test process.

Crossing either budget stops the test at the offending allocation
with JSON `"reason":"allocation_scope_limit"`, `scope_kind`
(`"alloc_bytes"` or `"copy_bytes"`), `scope_limit`, `scope_current`
and `scope_site` (the tagged source location, or the unknown bucket;
`scope_kind`/`scope_site` are `null` when the overrun frame could not
be delivered). The budgets are inclusive: exactly at the limit
passes. The MCP equivalent is `sweat_test` with
`report_alloc_sites:true` and `SWEAT_MCP_EXEC=1`.

## What counts

Reporting and enforcement use the same counters. They start just before
the test runs and include fixture setup, helpers,
cleanup, and threads in that process. Freeing a block leaves the count,
the requested-byte total and the copied-byte total unchanged, and
reduces the live total behind `peak_bytes` (the recorded peak itself
stays).
Each parallel test gets its own budget. Direct memory mappings, `Buf` storage,
foreign allocators and separate processes fall outside the count. Changing the
target or optimization level may change how many allocations the program makes.

Use `--check-leaks` to check for live heap blocks after normal return. Use
`@realtime` for compile-time checks on a function. To measure only part of a
test, compare `std.rt.heap_alloc_count()` before and after that section.

The limits accept decimal integers from 0 through 9223372036854775807.
All of the options on this page require native unit tests with the
built-in allocator. They support `--workspace`, filters, parallel jobs
and coverage. None can be combined with `--doc`, `--list`, `--affected`,
`--stage0`, `--race`, `--stress` or `--fuzz`. Simulation arguments belong
to the model program. `--max-peak-bytes` and `--max-copy-bytes`
additionally cannot be combined with `--sanitize`.
