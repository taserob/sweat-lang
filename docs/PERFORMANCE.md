# Tuning concurrent Sweat programs

Start with a correctness check, then measure the release build on the machine
where the program will run. These tools target Linux x86-64 and AArch64.

```sh
make test-performance sprof
make bench-workloads
python3 tests/test_concurrency.py --repeat 100 --aarch64
python3 tests/test_concurrency.py --baseline-compiler /path/to/old/sweat --runs 21
```

The optional AArch64 execution requires QEMU. The benchmark compares native
executables built from the same source with caching disabled. It alternates
the execution order and verifies every checksum. Use at least 20 runs to
distinguish the nearest-rank p95 from the maximum. Use [sprof](../apps/sprof/README.md)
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
A nested range on the same pool runs on its calling worker.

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
  pool.shutdown()
}
```

For tiny tasks a serial loop can win. Start with one worker and increase the
count until throughput stops improving or tail latency exceeds the budget.
Include thread startup costs in short-lived CLI measurements. For a long-lived
pool, measure steady state and shutdown independently. Before parking, an
idle pool worker checks the enqueue counter up to 32 more times. This
short polling interval can reduce sleep and wake calls during bursts.

## Backpressure and shutdown

| Operation | Behavior |
|---|---|
| `SyncChannel.try_send(value)` | Returns false if full or closed. Consumes the supplied value on either outcome. It can contend on the internal lock. |
| `pool.try_submit(task)` | Returns false if both queues are full or admission is closed. It never waits for queue capacity. |
| `pool.submit_checked(task)` | External producers can block for space. Returns false on rejection. |
| `pool.spawn_checked(task)` | Returns a handle for accepted work and `none` on rejection. |
| `pool.parallel_for(count, body)` | Returns `some(sum)` for a completed range. If no worker can be admitted for a nonempty range, returns `none`. |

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

## Threaded allocation measurements

The Linux x86-64 runtime can reuse freed page mappings in threaded programs
using the default allocator. Seven size classes cover page-rounded sizes
from 4 KiB up to, but excluding, 512 KiB. Each class can hold eight mappings.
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
```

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
