# Bounded pipelines

`Pipeline[T]` is a fixed-capacity FIFO for multiple producer and consumer
threads on Linux. Use it when producers can outrun consumers and you need
batch transfers, cancellation, deadlines or queue metrics. For simple
one-at-a-time delivery, `std.thread.SyncChannel[T]` has less overhead.

Add a path dependency to `sweat.json`, adjusting the path for your app.

```json
{
  "name": "pipeline_demo",
  "dependencies": { "pipeline": { "path": "../../packages/pipeline" } },
  "lints": { "unsafe": "forbid", "unused_must_use": "deny" }
}
```

```sweat
module pipeline_demo.main

use pipeline (Pipeline, PipeError)
use std.thread (Thread)
use std.time (monotonic_ns)

fn main() io {
  let pipe: Pipeline[Int] = Pipeline.new(256usize)
  let worker = Thread.start_io(fn() -> Int {
    var total = 0
    loop {
      match pipe.recv_batch(64usize) {
        .ok(values) {
          for n in values { total += n }
        }
        .err(e) {
          if e == PipeError.closed { break }
          return -1
        }
      }
    }
    total
  })

  var data: List[Int] = List.empty()
  for i in 0..1000 { (inout data).push(i) }
  let deadline = monotonic_ns() + 1000000000u64
  var offset = 0usize
  while offset < data.len() {
    match pipe.send_batch_until(data, offset, deadline) {
      .ok(n) { offset += n }
      .err(_) {
        pipe.cancel()
        let _ = worker.join()
        return
      }
    }
  }
  pipe.close()
  assert worker.join() == 499500
  assert pipe.stats().received == 1000u64
}
```

## Semantics

* Choose a positive slot count. Zero panics. A slot holds one copyable
  Sweat value. Large strings and nested collections still use memory
  beyond the queue itself. Bound their sizes separately for untrusted input.
* A copy of a pipe shares the queue. `send(value)` waits for room and
  `recv()` waits for an item. The queue uses a mutex and separate futex
  wakeups for readers and writers. Sleepers recheck the queue after waking.
  Waiter order is unspecified. Keep at least one consumer able to run
  while producers are blocked, especially inside a fixed-size worker pool.
* `try_send(value)`, `try_recv()`, `try_send_batch(values, offset)`,
  `try_recv_batch(limit)` and `try_recv_into(inout buffer)` return
  `PipeError.would_block` if the lock is held or no item can move
  immediately. These methods never register a waiter. Batch methods
  retain the same range checks, partial transfer and shutdown behavior
  as their blocking counterparts.
* `send_batch(values, offset)` waits for one free slot, writes as many
  consecutive items as fit, and returns that count. Advance the offset
  by exactly that count on retry. At the end of the list it returns zero.
  A larger offset fails with `PipeError.invalid_range`.
* `recv_batch(limit)` returns a new list containing between one and
  `limit` items. It reserves space for the number of queued items it can
  transfer, so a large limit alone does not force a large allocation.
  `recv_into(inout buffer)` fills an existing list from the
  start and returns the number written. Read only this prefix. The suffix
  is unchanged. Use a uniquely owned buffer to avoid a copy-on-write
  allocation. For numeric types, booleans, strings and bytes the transfer
  writes directly into the buffer. Other payloads use temporary storage
  for the received prefix so that dropping a displaced resource can safely
  query the queue after the lock is released. Zero limit and zero-length
  buffers fail with `PipeError.invalid_range`.
* `send_until`, `recv_until`, `send_batch_until`, `recv_batch_until`
  and `recv_into_until` take a final absolute `U64` deadline from
  `std.time.monotonic_ns()`. If the queue is still unavailable at that
  deadline, they fail with `PipeError.timeout` without transferring data.
  Readiness or shutdown takes precedence when checking the queue. Mutex
  acquisition, scheduling and the transfer itself may extend past the
  deadline. These operations are unsuitable for hard real-time callbacks.
* After the last producer finishes, call `close()` to stop new sends and
  let receivers drain. Senders and drained receivers get `PipeError.closed`.
  Call `cancel()` to discard pending items, including after close. Both
  sides then get `PipeError.cancelled`. Both operations wake blocked
  threads and are idempotent. Consumers retain anything already received.
  Dropping a handle does not automatically close a shared queue.

`stats()` gives a consistent snapshot of `capacity`, `queued`, `peak`,
`sent`, `received`, `discarded`, `waiting_senders`, `waiting_receivers`,
`send_waits`, `recv_waits`, `send_timeouts`, `recv_timeouts`, `closed`
and `cancelled`. Wait counters count calls that registered for a wakeup
once, even across retries. Item counts satisfy
`sent = received + discarded + queued`.

## Validation

```sh
python3 tests/test_pipeline.py --repeat 20 --benchmark
python3 tests/test_pipeline.py --aarch64
```

The first command checks FIFO order, nonblocking batches, wakeups, deadlines,
cancellation, reentrant cleanup and exactly-once delivery. It also checks that
a fresh 128-integer batch needs at most one allocation and that transferring
128,000 integers through preallocated buffers needs none.
The optional benchmark times 200,000 ordered
integers using one producer and one consumer, verifies every value, and
reports allocations and median duration over seven runs after one warmup.
It includes thread startup and joining, excluding input and queue creation.
The AArch64 check requires QEMU.

## Adaptive batch processing

The `pipeline.adaptive` module runs repeated ranges of independent work on
Linux. The caller participates in each batch. The pool grows and shrinks
between batches, keeps existing helpers alive and joins the remaining
threads automatically when the pool goes out of scope.

```sweat
use pipeline.adaptive (AdaptivePool)
use std.compress (crc32)
use std.rt (to_int, wrapping_add)

fn process(ref batches: List[List[Bytes]]) io fails String -> Int {
  // Start with one worker and allow up to four. Target 2 ms p95 per batch.
  var pool = AdaptivePool.new(1usize, 4usize, 2000000u64)?
  var sum = 0
  for batch in batches {
    let value = (inout pool).parallel_for(batch.len(), fn(i: USize) -> Int {
      to_int(crc32(batch[i]))
    })
    sum = wrapping_add(sum, value)
  }
  sum
}
```

* Use `1 <= minimum <= maximum <= 256` and a positive budget in nanoseconds.
  The maximum includes the caller. Set equal bounds to fix the worker count.
  Choose the maximum for your machine and account for other concurrent pools.
  Helpers start lazily and only participate when there are enough items.
* `parallel_for(count, body)` calls the body once per index in `0..count`
  in unspecified order and returns the wrapping sum of its integer results.
  Each helper has one job slot and one result slot. With multiple workers,
  [`std.thread.ParallelRange`](../../docs/PERFORMANCE.md#parallel-loops)
  splits a batch into at most 64 chunks per participating worker and
  shares the work through a single counter. One worker runs the loop
  locally. Keep iterations independent. Waiting for another iteration
  can deadlock, particularly when running with one worker.
* Call `pool.window()` after a batch. It returns `some(WorkerWindow)` when
  that call closed a measurement window, otherwise `none`. The window
  reports `workers`, `next_workers`, `items_per_second` and `p95_ns`.
  `pool.workers()` returns the concurrency limit for the next batch.
* A window covers 20 nonempty batches with positive elapsed time. Each
  duration includes any resize, dispatch and completion waits. Time spent
  waiting for input outside the call is excluded. The second longest
  duration is the exact nearest-rank p95. Throughput uses total items
  divided by total elapsed time. These statistics use constant space.
* The tuner compares adjacent windows. Under budget, adding workers requires
  a 5% throughput gain. Removing workers allows up to 3% throughput loss.
  Meeting the budget wins over missing it. If both windows miss, a probe
  must improve p95 by at least 5%. Successful probes can double the step.
  A rejected probe restores the previous worker count and reverses direction.
  Repeated rejections increase the wait between probes from 2 to 16 windows.
* The latency budget guides the search. A probe can miss it. Use comparable
  batches, especially when costs vary by item. For a short run or a known
  workload, measure fixed counts first. The controller spends its first
  20 batches at the minimum and continues exploring after warmup.

For an existing executor, use `WorkerTuner.new(minimum, maximum, budget_ns)`
with one coordinator. Run the next batch at `tuner.workers()`, then call
`(inout tuner).record(items, elapsed_ns)` once on completion. The same
window and decision rules apply. The tuner itself spawns no threads.

The [file pipeline example](../../examples/adaptive-pipeline/) demonstrates
a bounded producer feeding an adaptive consumer. Check worker bounds,
latency decisions, exactly-once delivery, allocation counts, and file results
against Python's CRC32 implementation with

```sh
python3 tests/test_adaptive_pipeline.py --benchmark
python3 tests/test_adaptive_pipeline.py --aarch64
```
