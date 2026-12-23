# Tuning concurrent Sweat programs

Start with a correctness check, then measure the release build on the machine
where the program will run. These tools target Linux x86-64 and AArch64.

```sh
make test-performance sprof
make bench-workloads
python3 tests/test_concurrency.py --repeat 100 --aarch64
python3 tests/test_concurrency.py --baseline-compiler /path/to/old/sweat --runs 21 --paired-interval
```

The optional AArch64 execution requires QEMU. The benchmark compares native
executables built from the same source with caching disabled. It alternates
the execution order and verifies every checksum. With at least ten paired
runs, `--paired-interval` shows the percentage change in median latency
and its 95% bootstrap interval. An interval spanning zero leaves the
direction uncertain. The chunk comparison uses only the current compiler.
Use at least 20 runs to distinguish the nearest-rank p95 from the maximum.
Use [sprof](../apps/sprof/README.md)
for process CPU, memory, I/O and scheduling counters. Use the
[workload runner](WORKLOADS.md) to compare throughput and p95 latency across
worker counts and input sizes. Set a regression threshold on a stable host
after establishing how much the numbers vary on that host.

For end-to-end timings including startup and piped output, use the
[CLI benchmark commands](../apps/README.md#checks-and-benchmarks).
Both `--benchmark` and `--scaling` accept `--runs` and `--output`.
The [Sweat Charts example](../examples/analytics/README.md#cli-scaling-tests)
renders the saved samples as an interactive HTML report.

## Find bottlenecks

Start with an input that has a known result. On Linux x86-64, run the
same program through [Studio](PROFILING.md) to locate expensive functions
or lock waits. Use a release binary for measurements. The trace probes
add work on every call and can change the order in which threads run.

```sh
./build/sweat-stage2 studio examples/adaptive-pipeline -o build/pipeline.html -- compiler/src/stdlib_src.swt 2 4
./build/sweat-stage2 test packages/render-graph --stress --repeat 100 --jobs 4 --timeout-ms 5000
```

| Observation | What to try | What to measure |
| --- | --- | --- |
| Increasing worker count raises lock time | Give each worker a private accumulator and merge once per batch | Throughput, longest wait and tail latency |
| Slow, discontiguous reads | Compare [io_uring](../packages/uring/README.md) with blocking positional reads at the same depth | Successful bytes per second and CPU time, separately for reads and writes |
| Allocation spikes on repeated frames | Compile the [render graph](../packages/render-graph/README.md) once and reuse compatible transient storage | Allocations, GPU timestamps and missed deadlines |
| Slow frames as draw count increases | Vary `--layers` in the [Vulkan example](../examples/vk-triangle/README.md#measuring-overdraw) at a fixed resolution | Compare host intervals with GPU timestamps and per-frame p99 |
| Wrong results under load | Repeat the smallest test with [stress](STRESS.md), then run [race](RACE.md) and [memory](SANITIZE.md) checks separately | Output checksums, timeouts and retained allocations |

For batched file I/O, compare `python3 tests/test_uring.py --require-ring --benchmark`
on a host with io_uring enabled. The benchmark uses warm files. Include
cold reads and durable writes in measurements if the application depends
on them. The faster read backend can still lose on writes.

## Parallel loops

Use `std.thread.parallel_for` for a single independent range. Reuse a
`TaskPool` when a server or simulation repeats the work. Each index is
visited once in an unspecified order. Workers claim contiguous chunks and
accumulate locally. The result is the wrapping sum of the returned integers.
Standalone loops count the calling thread as one worker. With one worker
they run locally without spawning a thread. A nested range on the same pool
runs on its calling worker.

```sweat
module ranges

use std.thread (TaskPool)
use std.rt (to_int)

fn main() io {
  let pool = TaskPool.new(4usize)
  for _ in 0..100 {
    let sum = pool.parallel_for(1000usize, fn(i: USize) -> Int {
      to_int(i)
    }) else panic("pool closed")
    assert sum == 499500
  }
  let batched = pool.parallel_chunks(1000usize, 128usize, fn(start: USize, end: USize) -> Int {
    var subtotal = 0
    for i in start..end { subtotal += to_int(i) }
    subtotal
  }) else panic("pool closed")
  assert batched == 499500
  pool.shutdown()
}
```

Use `parallel_chunks(workers, count, width, body)` or the pool method above
when the per-item callback costs more than the useful work. Each call gets
one disjoint range `[start, end)`. In this example there are seven ranges
of 128 items and a final range of 104. The width must be positive even when
the count is zero. An empty range makes no calls. Larger chunks reduce
callback overhead but can leave workers idle if expensive items cluster.

Use `parallel_collect(lanes, body)` for one result per partition. It returns
a list in lane order, even when later jobs finish first. Lane zero runs on
the caller. With zero lanes the list is empty and the callback never runs.
Each additional lane starts one OS thread, so choose a bounded worker
count independent of input size.

```sweat
module partitions

use std.thread (parallel_collect)

fn main() {
  let paths = parallel_collect(3usize, fn(i: USize) -> String { "part-{i}" })
  assert paths[0] == "part-0" && paths[2] == "part-2"
}
```

The call inherits the callback's invocation effects. Results must be
copyable and captured values must have pure cleanup. Synchronize any
shared mutable state. Only the order of the returned list is guaranteed.

Use `parallel_find` when you need the lowest matching index. Workers search
contiguous chunks. Each worker checks for an earlier match between groups
of up to 32 tests and skips the rest of its chunk if it finds one.
Earlier chunks still have to finish. A complete miss returns `none`. An
empty range makes no calls. A closed pool returns an error even for an
empty range, so callers can distinguish rejection from a miss.

```sweat
module search_example

use std.thread (TaskPool, parallel_find)

fn main() io {
  let matches = fn(i: USize) -> Bool { i == 17usize || i == 45usize }
  let first = parallel_find(4usize, 1000usize, matches)
  assert first.unwrap_or(1000usize) == 17usize

  let pool = TaskPool.new(4usize)
  match pool.parallel_find(1000usize, matches) {
    .ok(found) { assert found.unwrap_or(1000usize) == 17usize }
    .err(message) { panic(message) }
  }
  pool.shutdown()
}
```

Predicates may run concurrently and out of order. A worker can still test
later indices after another worker finds a match. Use independent tests and
synchronize shared state. For cheap predicates or frequent matches near
the start, a serial loop can be faster. Set `workers` to one for serial
evaluation or zero to use the available CPU count.

If you already manage the workers, give each one the same
`std.thread.ParallelRange` and a shared `AtomicInt` initialized to zero.
`ParallelRange.new(count, lanes, chunks_per_lane, body)` starts no threads.
The two positive sizing arguments cap the total number of chunks at
`lanes * chunks_per_lane`. Any worker can finish the remaining work.

```sweat
module cooperative

use std.thread (AtomicInt, ParallelRange, Thread)
use std.rt (to_int, wrapping_add)

fn main() io {
  let batch = ParallelRange.new(1000usize, 2usize, 16usize, fn(i: USize) -> Int {
    to_int(i)
  })
  let next = AtomicInt.new(0)
  let helper = Thread.start_io(fn() -> Int { batch.drain(next) })
  let here = batch.drain(next)
  assert wrapping_add(here, helper.join()) == 499500
}
```

Each `drain` returns the wrapping sum for just its own work. The cursor can
advance past the last chunk. Wait for every worker to finish before you
reset it to zero for another batch. Keep the same cursor for the entire
batch and synchronize any writes to shared data in the callback.

For tiny tasks a serial loop can win. Start with one worker and increase the
count until throughput stops improving or tail latency exceeds the budget.
Include thread startup costs in short-lived CLI measurements. For a long-lived
pool, measure steady state and shutdown independently. Before parking, an
idle pool worker checks the enqueue counter up to 128 more times. This
short polling interval can reduce sleep and wake calls during bursts.

## Run a callback once

Use `std.thread.Once` when multiple threads can start the same operation.
Copies share the guard. One caller runs its callback on the calling thread
and gets `true`. The others wait for completion and get `false`. After
completion, `call_once` only reads the guard before returning.

```sweat
use std.thread (AtomicInt, Once, Thread)

fn main() io {
  let start = Once.new()
  let result = AtomicInt.new(0)
  let init = fn() -> Unit { result.store(42) }
  let helper = Thread.start_io(fn() -> Int {
    let _ = start.call_once(init)
    result.load()
  })
  let _ = start.call_once(init)
  assert start.is_completed() && result.load() == 42
  assert helper.join() == 42
}
```

`is_completed()` is false while the callback runs. The callback must
return normally. Calling `call_once` recursively with the same guard
would wait for itself. Use a new guard for a new operation.

## Backpressure and shutdown

| Operation | Behavior |
|---|---|
| `SyncChannel.try_send(value)` | Returns false if full or closed. Consumes the supplied value on either outcome. It can contend on the internal lock. |
| `SyncChannel.try_send_or_return(value)` | Returns `none` on success or `some(value)` if full or closed. Retry with the returned value, including a resource. Like `try_send`, this can contend on the internal lock. |
| `SyncChannel.try_recv()` | Returns `none` when empty. A buffered value is still available after close. A nonempty channel can contend on the internal lock. |
| `pool.try_submit(task)` | Returns false if both queues are full or admission is closed. It never waits for queue capacity. |
| `pool.submit_checked(task)` | External producers can block for space. Returns false on rejection. |
| `pool.spawn_checked(task)` | Returns a handle for accepted work and `none` on rejection. |
| `pool.parallel_for(count, body)` | Returns `some(sum)` for a completed range. If no worker can be admitted for a nonempty range, returns `none`. |
| `pool.parallel_chunks(count, width, body)` | Same admission and wrapping sum as `parallel_for`, with one callback per chunk. |
| `pool.parallel_find(count, predicate)` | Returns `ok(some(index))` for a match, `ok(none)` for a miss and `err(message)` if the pool rejected the search. |

`submit` and `submit_to` discard rejection. A rejected legacy `spawn_task`
handle joins immediately with zero. Use `spawn_checked` to distinguish
rejection from a successful zero result. When a blocking submission from
a worker saturates its own pool, the worker can run the task inline.
Avoid holding locks that the submitted work will need.

Call `wait_idle` and `shutdown` from outside the pool. An idle observation
allows new submissions. Shutdown closes external admission, drains accepted
work and its nested submissions, then joins workers. Concurrent shutdown
callers wait for the same drain. Stop external producers before shutdown if
every submission must succeed. For nested work, use [`spawn_child`](NESTED_POOL.md) with
`ChildHandle.join_checked()` so the worker can run its own pending child.
Ordinary `TaskHandle.join()` waits passively. If every worker waits for
a queued task, the pool can stall. Avoid circular dependencies and bound
recursive submissions.

For a bounded stream, [Pipeline](../packages/pipeline/README.md) supports
deadlines, cancellation, batch transfers and queue statistics. Reuse
`recv_into` storage for throughput. For a single-item FIFO try `SyncChannel`
first. Low-level `AtomicInt.futex_wait_until` takes an absolute monotonic
deadline in nanoseconds. Recheck the predicate and deadline after every wake.

## Keep allocations out of the hot path

* `Map.keys()` and `Map.values()` return independent snapshots in matching
  order. When every entry is live, both snapshots share the backing lists
  without allocating. Changing the map or a snapshot can cause a copy.
  After removal, the methods filter out deleted entries until the next
  rehash. Release unneeded snapshots before updating large maps.
* Reuse a unique byte buffer with [read_into and write_prefix](IO_THROUGHPUT.md).
  Resume partial writes at the actual byte count. Use vectored I/O when data
  already lives in several buffers.
* Give each worker its own [Pool or FrameBuffers](../packages/pool/README.md).
  A retained alias can trigger a copy on mutation. Check allocation counts
  alongside wall time since bookkeeping has a cost.
* Track frame durations, missed deadlines and percentile bounds with
  [FrameMetrics](../packages/frame-metrics/README.md). The
  [Vulkan example](../examples/vk-triangle/README.md) reports host frame
  intervals and allocation counts. Measure on the intended GPU and display.
  With [shader reload](../packages/shader-reload/README.md) enabled, measure
  pipeline replacement frames separately from steady-state rendering.
* Run the [source audit](SAFETY_AUDIT.md) when adding dependencies. Keep
  compiler safety checks enabled in optimized builds.

On x86-64 Linux, a single-threaded executable using the built-in allocator
can put its first small blocks in the zero-filled page that already holds
the allocator's counters. With the mapping cache enabled, 3,424 bytes
remain for blocks, including their 16-byte headers. Requests over 2,048
bytes still use the large allocation path. When the page fills, the next
small block uses the usual 2 MiB mapping. This can save a system call and
a page fault on short runs, including under a low data limit. It does not
change allocation counts. Instrumentation, custom layouts, hardening,
threads, async and effects use their existing layouts.

## Reproduce the tuning checks

Build or save an earlier compiler as `$OLD`. The benchmark flags below
are optional and kept separate from correctness gates.

```sh
python3 tests/test_hotloop_opt.py --baseline-compiler "$OLD"
python3 tests/test_io_throughput.py --benchmark --baseline-compiler "$OLD"
python3 tests/test_pipeline.py --benchmark
python3 tests/test_memory_pool.py --benchmark
python3 tests/bench_workloads.py --baseline-compiler "$OLD" --workers 1,2,4,8 \
    --scale 2 --chunk-kib 64 --runs 21 --output /tmp/workloads.json
```

The integer test checks generated instructions as well as signed, unsigned
and narrow comparisons. On x86-64 and AArch64 the compiler recognizes
simple integer min/max expressions and conditional updates. Expressions with
side effects or trapping arithmetic still need their original control flow.

The concurrency benchmark includes three kinds of range work. Kind 0
sums 32,768 cheap terms. Kinds 1 and 2 have 4,096 iterations with uniform
and front-loaded compute costs respectively. The last number in a loop
label gives the worker count. Queue labels give workers followed by producers.
Each producer submits 8,192 tasks. The queue timer includes producer thread
creation and draining the pool, with worker creation and shutdown excluded.
The [channel benchmark](../tests/concurrency/poll.swt) measures one million
empty receive attempts and 250,000 successful pairs in each mode. The
[chunk benchmark](../tests/concurrency/chunks.swt) alternates the order
of per-item and batched callbacks on one four-worker pool. It runs both
variants with the current compiler so an older baseline needs no chunk API.

## Threaded allocation measurements

The Linux x86-64 runtime can reuse freed page mappings in threaded programs
using the default allocator. Seven size classes cover page-rounded sizes
from 4 KiB through 516 KiB, including the header for a 512 KiB buffer.
Each class holds up to eight mappings. One- and two-page requests also
share a reserve of 48 slots. The last class limits 129-page mappings to
six slots so that two entries remain available to serve 64-page requests.
A hit never exceeds twice the requested mapping size. On a full bin, a
larger mapping can replace the smallest eligible entry. Larger sizes
outside the bins share one slot.
The allocator releases its lock before clearing a reused block or calling
`mmap` or `munmap`. Reuse can reduce system calls while retaining memory
after the application frees a block. Measure peak and steady-state memory
separately when that tradeoff matters.

The [mapping test](../tests/concurrency/mappings.swt) starts eight threads
and makes 3,456 allocations across 18 request sizes from 2,049 bytes to
512 KiB. Each worker checks zeroed pages and verifies that two live
allocations keep their contents independent. The timer includes thread
startup and joins. The test also checks that all allocations were freed.

On an AMD Ryzen 9 8945HX with 32 logical CPUs running x86-64 Linux, the
allocator experiment reduced median mapping time from **60.552 ms to
29.011 ms**, a 2.09× speedup. Both compilers built the same release
fixtures. The baseline compiler came from `8357c26`. The harness alternated
execution order, discarded two warmups and checked each result. All times
below are milliseconds over 21 measured runs per build.

| Workload | Baseline median | New median | Baseline p95 | New p95 |
|---|---:|---:|---:|---:|
| Concurrent mappings | 60.552 | 29.011 | 76.370 | 35.153 |
| Cheap range, 1 worker | 0.274 | 0.297 | 0.370 | 0.375 |
| Cheap range, 4 workers | 1.332 | 1.371 | 1.534 | 1.560 |
| Uniform compute, 4 workers | 2.855 | 2.839 | 2.970 | 2.999 |
| Front-loaded compute, 4 workers | 2.835 | 2.820 | 3.178 | 2.963 |
| Queue, 1 worker and 1 producer | 2.401 | 2.480 | 2.605 | 5.830 |
| Queue, 4 workers and 1 producer | 2.762 | 2.829 | 6.691 | 7.701 |
| Queue, 4 workers and 4 producers | 20.954 | 22.051 | 23.528 | 24.579 |
| Queue, 8 workers and 4 producers | 24.360 | 24.660 | 26.866 | 27.906 |

All four queue medians rose. The largest tail change was the single-worker,
single-producer queue, where p95 rose from 2.605 to 5.830 ms. With 21
observations, p95 is the second-highest sample. Recheck queue latency on
the target machine before drawing conclusions about a service workload.

To repeat the comparison, point `$OLD` at a compiler built from
`8357c26` and run the current test sources.

```sh
python3 tests/test_concurrency.py --baseline-compiler "$OLD" --runs 21
```

## Local comparison against 883be1c

This earlier sample used an AMD Ryzen 9 8945HX with 32 logical CPUs on x86-64
Linux. Both compilers built the same release fixtures. These are median
milliseconds across 31 alternating runs for loops and queues and 21 runs
for mixed, JSON and streaming. The latter used `--scale 2 --chunk-kib 64`
and OS-cached input. The last column shows the new build's p95.

| Workload | Before | After | After p95 |
|---|---:|---:|---:|
| Cheap range, 4 workers | 37.678 | 1.055 | 1.393 |
| Uniform compute, 4 workers | 5.938 | 2.775 | 2.939 |
| Front-loaded compute, 4 workers | 3.728 | 2.838 | 3.349 |
| Queue, 4 workers and 1 producer | 6.803 | 2.759 | 5.668 |
| Queue, 4 workers and 4 producers | 31.538 | 22.818 | 25.045 |
| Stream, 4 workers per stage | 9.190 | 4.264 | 7.067 |
| Stream, 8 workers per stage | 9.115 | 5.618 | 9.814 |
| JSON, 4 workers per stage | 41.524 | 21.514 | 25.335 |
| JSON, 8 workers per stage | 24.951 | 13.823 | 14.958 |
| Mixed, 4 workers per stage | 47.415 | 30.397 | 36.301 |
| Mixed, 8 workers per stage | 38.014 | 37.648 | 48.872 |

The cheap loop mostly measures dispatch overhead. A single worker completed
that same loop in 0.252 ms. The mixed test runs five stages concurrently,
so eight workers per stage create 40 threads. Compare both throughput and
tail latency at several worker counts on your deployment hardware.

Use the same workload sources when comparing compilers. From a checkout
of the new version, run the following commands with a compiler built from
the baseline commit.

```sh
python3 tests/test_concurrency.py --baseline-compiler "$OLD" --runs 31
python3 tests/bench_workloads.py --baseline-compiler "$OLD" --workers 4,8 \
    --case mixed --case stream --case json --scale 2 --chunk-kib 64 --runs 21
python3 tests/bench_json.py --baseline-compiler "$OLD" --runs 11
python3 tests/bench_json.py --quotes --baseline-compiler "$OLD" --runs 15
```

The default JSON benchmark checks parsing and serialization. `--quotes`
checks `String.json_quote()` on 85,831 byte strings, including every
one-byte and two-byte input. It compares the decoded strings with Python's
UTF-8 replacement behavior and checks for byte-identical output across
builds. It then reports median batch time and allocations per call for ten
input shapes. Compare the same row across builds. Shorter inputs run more
times per batch. The measurements exclude input, output and two warmups.

## Compare standard library workloads with Go and Rust

Run `make bench-stdlib` on Linux with Python 3, Go, Rust, Node.js and
QEMU AArch64 available. The reference programs live under `tests/`.
The benchmarks check results before reporting local timings. They cover
different operations and should be interpreted separately.

* [List sorting](COLLECTIONS.md#sort-a-list) compares four input distributions.
* [Rank selection](COLLECTIONS.md#select-a-median-or-percentile) compares
  read-only p95 queries with fresh and reusable Rust buffers.
* [ASCII whitespace](ASCII_WHITESPACE.md) measures word counts and byte ranges.
* [Record scanning](IO_THROUGHPUT.md) covers bounded reads and delimiter scans.
* [Checked arithmetic](CHECKED_MATH.md) measures fallible integer operations.
* [Path compatibility](COMPATIBILITY_TESTS.md) checks POSIX semantics against
  Go and Rust and measures Sweat normalization time and allocations.
* [Sine synthesis](AUDIO_PERFORMANCE.md) compares scalar oscillators and
  checks WAV generation against reference samples.
* [Frustum culling](RENDER_PERFORMANCE.md) measures CPU visibility tests
  before submitting work to a graphics device.

### What changed on x86-64

The release compiler recognizes weighted sums of two F64 buffers, such as
`out[i] = a[i] * x + b[i] * y`. On supported CPUs it processes eight
elements per iteration with AVX2 or AVX-512F. A partial final group uses
the scalar loop. This lets the oscillator combine its phase tables without
a second pass over the output buffer.

With standard floating-point settings, eligible F64 sums and dot products
use eight consecutive scalar additions to the same accumulator. The
compiler can prepare independent products early while keeping the
original order of additions. The optional `--fast-math` flag allows
reassociation. Use `--no-simd` to compare against the portable path.

For small [fixed F64 arrays](FIXED_F64.md), the compiler can group
three-component updates and four independent divisions on AVX2 CPUs.
It preserves arithmetic order within each component.

A bounded recursive search over an inout array can reuse its arguments
across calls. The compiler checks that each index is a constant or a
fixed offset from the depth parameter. It can then combine leading zero
tests and reconstruct the indices after each call. Each recursive step
still reads the current array, including changes made by earlier calls.
Depths outside the proven range use the ordinary checked function.

A loop over interleaved I32 records of the form `[a, b, da, db]` can
update four records at once with AVX2. Each field adds its delta and
clamps the result between zero and a constant ceiling. The loop can also
reverse the affected deltas and increment a counter once per changed
record. If an addition or negation could overflow, execution resumes
at the first record of that group with the ordinary checked loop.
Incomplete groups use the same fallback.

Run `tests/test_recursive_arrays.py`, `tests/test_fixed_f64.py` and
`tests/test_packed_i32.py` with Python after `make bootstrap` to compare
the optimized and scalar paths.

For the exact local benchmark commands, machine and competing compiler
options, see the individual workload reports above. The measurements
compare particular implementations on a single CPU. They do not establish
a general ranking of compilers or languages.

## Optimizer evidence

`--opt-notes --json` writes one NDJSON object per reported optimization
decision or emitted check to stderr. The following passes carry a structured
`evidence` object. Human notes show pass, status, reason and detail.
Re-emit the notes for the exact function, target and build flags before
restructuring code around a missing proof.

| Pass | Targets | Trigger | `reason` | `evidence` |
|---|---|---|---|---|
| `int-set-or` | x86-64, AArch64 | `x == a \|\| x == b \|\| ...` or `x in [...]` with at least 3 literal terms, span `high - low` at most 62 | `verified_mask` | `line`, `terms`, `low`, `high`, `mask` (decimal string) |
| `byte-domain` | x86-64 SIMD | A byte predicate in a guarded count, search or while-skip loop that normalizes to at most 8 intervals | `verified_intervals` | `line`, `consumer` (`count`/`search`/`skip`), `helpers`, `complement`, `intervals` (`[[low, high], ...]`) |
| `byte-distance` | x86-64 SIMD | A sum of absolute differences between bytes, including adjacent bytes of the same sequence | `verified_offsets` | `line`, `sources`, `offsets` (signed byte displacements), `trailing` (bytes excluded from the loop end) |
| `checked-magnitude` | x86-64, AArch64 | `if x < 0 { -x } else { x }`, the `0 - x` form, and `Int.abs()` | `same_integer` | `negation_line` |
| `bounds-check` | `x86_64-linux`, `aarch64-linux` (native emitters) | Emitted trap branch for a built-in `List[T]`/`[T; N]` element read or write | `subscript` | `file`, `line`, `column` |
| `guard-proof` | `x86_64-linux`, `aarch64-linux` (native emitters) | Guarded-subscript candidate read with direct buffer/index bindings; applied when a guard proof elides the check, declined with the reason it was retained | `own_length_guard`, `fixed_length_guard`, `helper_all_calls_guarded`, `guard_other_buffer`, `guard_other_index`, `guard_fixed_length_mismatch`, `element_write`, `buffer_unstable`, `index_unstable`, `guard_body_unsafe`, `guard_body_mutates_buffer`, `guard_body_mutates_index`, `no_active_guard` | `file`, `line`, `column`, `buffer`, `index`, `guard`, `fixed_length` |

`bounds-check` is an emitted-branch observation, not an applied or
declined optimization decision: it has `status: "emitted"` even when a
fast path succeeded and only its scalar fallback needs the branch.
Only the native x86-64 and AArch64 emitters record it (verified on the
Linux targets above); the Wasm emitter records none. It can appear
under both `--release` and `--no-opt`, and places a note wherever that
emitter actually emitted the trap branch. The location is the start of
the subscript expression: `line` is one-based and `column` is a
one-based Unicode-scalar column (an astral character counts as one),
not a byte or UTF-16 column. Notes are written in code-emission order,
not source order, and one location can repeat across emissions
(fallbacks, inlining expansions, unrolling and nested subscripts on one
receiver). These are static sites; the notes cannot tell you how often
a branch runs.

The report covers built-in list and fixed-array element reads and
writes, including plain and compound assignment targets. It does not
record slice expressions themselves (`xs[a..b]`; indexing the slice
result is an ordinary list subscript and is recorded), hoisted
loop-entry guards (a loop-body or fallback access that still emits its
own trap branch is recorded), byte and string methods such as
`byte_at`, user-defined `index` dispatch, or code that is not emitted.
When a dominating guard or a range proof elides the branch nothing is
recorded, and whether a site is reported depends on the target, mode
and lowering shape — for example, x86-64 optimized lowering folds an
in-range literal fixed-array index that the AArch64 emitter still
lowers with a branch. An empty report therefore does not establish
that a program is free of checks. In `sweat_bit_audit` these emitted
observations are reported separately from the applied/declined
decision counts; see the [architecture guide](agent/architecture.md)
for the `complete`/`truncated` flags and the skipped library form.

SWT-047, SWT-070 and SWT-071 remove some of those branches instead of
emitting them, and `--opt-notes` now explains each decision. When a
read of `buf[idx]` is dominated by an explicit guard against the same
buffer's own length — `idx < buf.len()`, `idx < buf.len`, `idx < #buf`,
the reversed `buf.len() > idx`, the left conjunct of `&&` (in branch
and value position alike), or a `while idx < #buf` test whose body
never rebinds `idx` — and the proof is narrow, neither emitter repeats
the check: `buf` must be one named `let`/borrowed binding that nothing
in the program mutates, captures or addresses, `idx` must be one
stable `USize` binding under the same restrictions, and the guarded
region must contain no mutation of either binding and no `unsafe`,
inline asm, closure or handler. Fixed arrays use the same facts with
their compile-time length: `#arr` and `arr.len()` desugar to the
literal length, so `idx < #arr` — and any `idx < N` with `N` no larger
than the array's fixed length — proves the read, because a fixed
length cannot change.

`guard-proof` is the decision counterpart of the emitted-branch
`bounds-check` observation above, reported separately with
`applied`/`declined` status. Applied reasons are
`own_length_guard`, `fixed_length_guard` and
`helper_all_calls_guarded`. Declined notes name the buffer and index
bindings, the guard (or its absence) and the invalidation reason:
`guard_other_buffer` (a guard on `a` never authorizes `b[i]`),
`guard_other_index`, `guard_fixed_length_mismatch`,
`element_write`, `buffer_unstable`, `index_unstable`,
`guard_body_unsafe`, `guard_body_mutates_buffer`,
`guard_body_mutates_index`, or `no_active_guard`.

A bound can also cross a direct call (SWT-071). When a private,
non-exported helper takes a `ref`/owned list or fixed-array parameter
and a stable `USize` index parameter, declares no `inout` parameter
at all, and its body neither mutates those parameters nor contains
`unsafe`, asm, closures or handlers, the compiler scans every direct
call in the program: if each call passes exactly the actuals of an
active guard (an `if` body, an `&&` right operand, a stable-index
`while` body, or the fall-through after an early-exit guard) and the
helper is never taken as a value, called indirectly or recursively,
or called from a deferred context, the helper body inherits the
proof (`helper_all_calls_guarded`; fixed-array helpers report
`fixed_length_guard`). One unguarded, mismatched, mutating or
otherwise unknown call — including a callback use, a `pub` helper, or
an unproven call in the guarded region — retains the check in the
helper. The helper proof is region-local (nothing between guard and
call may change either binding, except the verified helper call
itself), so it still applies when passing the buffer by `ref`
disqualifies the stricter program-wide direct proof.

Reads only: element writes, `idx <= buf.len()`, guards on a different
buffer or index, the `else` arm, mutable `var` buffers/indexes
(including a list shortened after the guard) and `inout` buffers all
keep the ordinary checked path, so the first out-of-bounds trap still
fires at the subscript's own line, in the same order, on both
targets. In `tests/test_guarded_index.py` the proven reads drop from
two `bounds-check` notes each to zero on both Linux targets while
every negative form keeps at least one, helper assembly contains no
compare or panic branch for the proven helper, `--no-opt` output is
unchanged with the check retained, and the binary is byte-identical
with and without `--opt-notes`. Remaining limits: proofs apply to
optimized code only (`--no-opt` always retains), an inlined copy of a
helper does not inherit the call-site proof (only the standalone body
does), counted `while` loops that increment the index keep their
checks, and a direct read on the fall-through after an early-exit
guard keeps its check (helper calls in that position are covered).

For `int-set-or` the compiler checks every equality leaf against the
mask. For `byte-domain` it checks the intervals against a truth table
covering all 256 inputs. `helpers` counts calls the compiler could
interpret as part of the predicate. It accepts a single expression over
an owned integer argument, rejects contracts and nested calls, and keeps
the scalar code when analysis runs out of budget. A set wider than the
mask or a predicate needing more than 8 intervals also stays scalar.

For `byte-distance` the compiler checks both load addresses against the
typed loop and its bounds. For example, `sum i in a.size: (a[i] - b[i]).abs()`
on two `ArgView` values can process 16 bytes at a time. The vector prefix
stops before either input runs out. A shorter `b` still triggers the original
bounds error. If adding the prefix to the accumulator could overflow,
the scalar loop replays it from the original index and accumulator so the
first failing operation keeps its source location. With `--verify-codegen`,
an inconsistent mask, interval or address plan fails the build with
`E1401`. Otherwise, the compiler falls back to the scalar loop or expression.
