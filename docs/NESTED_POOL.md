# Joining child tasks in a bounded pool

Use `TaskPool.spawn_child` when a worker needs a result from its own pool.
A worker joining an unclaimed child can run that child on its current
thread. This works even with one worker, or when every worker is a parent.

```sweat
module nested
use std.thread (TaskPool)

fn main() io {
  let pool = TaskPool.new(1usize)
  let parent = pool.spawn_task(fn() -> Int {
    let child = pool.spawn_child(fn() -> Int { 21 }) else {
      return 42
    }
    child.join() * 2
  })
  assert parent.join() == 42
  pool.shutdown()
}
```

For ordinary submissions with an external joiner, keep using
`spawn_task` or `spawn_checked`. Their `TaskHandle.join()` is a passive
wait and remains usable from pure code. Waiting on a queued task this way
inside the same pool can starve the pool. A child handle adds a private
single-item channel for claiming the callback and checks the pool's
worker IDs when helping is possible.

## Choosing a wait

| ChildHandle method | Effect | Behavior |
| --- | --- | --- |
| `join()` | `io` | Helps on a worker of the same pool, waits for the result and returns zero if already consumed. |
| `join_checked()` | `io` | Same helping behavior. Returns `Option.none` for an exhausted handle or if helping would exceed the depth limit. |
| `try_join()` | Pure | Takes a ready result immediately. Returns `Option.none` if none is available. |
| `wait()` | Pure | Waits passively and returns zero if already consumed. Use from outside the pool. |

Only one caller can consume the result, including across handle copies.
External threads and workers of another pool always wait passively on
blocking joins. A worker can claim only the requested child. It never
runs an unrelated task from the head of a queue to satisfy a join.

## Limits and shutdown

* `spawn_child` returns `Option.none` if admission is closed or the calling
  worker already has `MAX_CHILD_DEPTH` (16) active child callbacks. Use an
  iterative fallback or return an error. The limit counts active child
  frames per worker, so a deeper tree can span multiple workers.
* Passing an earlier handle down to the limit can require another frame.
  Use `join_checked()` there and leave an unclaimed child for another worker
  or a shallower caller. `join()` panics if helping would exceed the limit.
* Full queues can cause a worker to execute the child during
  `spawn_child` itself. An external submitter can block waiting for space.
  Release locks needed by the child before submitting it. A child that waits
  on its own parent can still deadlock. The depth check cannot bound arbitrary
  recursion in user code or guarantee stack space for large local values.
* Call `wait_idle()` and `shutdown()` outside the pool. Graceful shutdown
  rejects new external work while accepted workers can still submit children.
  The queued wrapper and the joining worker compete for one callback.
  The loser skips execution. A result may arrive before its queue entry
  drains, so inspect final submitted and completed counts after draining.

## Reproducing the checks

```sh
python3 tests/test_nested_pool.py --repeat 100 --benchmark
```

The test covers competing claims, blocked queue heads, all workers joining
at once, full queues, the depth limit, shutdown and live allocations. Add
`--aarch64` to check the release binary under QEMU or `--instrumented`
to run each scenario with `--race` and `--sanitize` on x86-64 Linux.
The benchmark reports
the median of nine timed batches after two warmups. Each batch runs 1,024
single-worker child submissions and joins, checks the sum and waits for the
queue to drain. The pool is created once before timing.

## Waiting and shutdown

A thread handle and all its copies share a single join result. Always call
`Thread.join()` at least once to reclaim the native stack. Concurrent
callers receive the same integer, including negative values. This differs
from a `TaskHandle`, whose result is consumed once. A thread must never
join itself.

From outside the pool, use `pool.wait_idle_until(deadline_ns)` with an
absolute deadline from `std.time.monotonic_ns()`. An already idle pool
succeeds even with a zero deadline. A timeout returns false, leaves
admission open and lets jobs keep running. A successful wait observes
one idle instant. Other producers can submit more work.

A worker is part of the work it would be waiting for. Its calls to
`wait_idle_until` and `shutdown_checked` return false on its own pool.
The latter leaves admission unchanged. The unchecked `wait_idle` and
`shutdown` report this programming error with a panic. External
`shutdown_checked()` callers drain the pool and wait for the same shutdown
to finish. This operation can wait indefinitely for a blocked callback.

## One-shot I/O and pool lifetime

On Linux, start an `EpollReactor` with an active pool. Keep exclusive
control of each watched descriptor until its callback finishes. Registration
sets the descriptor to nonblocking mode. If the kernel rejects a registration,
the reactor attempts to restore its original flags and retains the prior
watch. A successful replacement changes the registration number. An event
already returned by the kernel for the previous watch cannot claim the new
callback.

`remove_fd(fd)` unregisters the descriptor. It cannot recall work that
the reactor has already handed off for dispatch. Do not close and reuse a
descriptor while that work may still run. During teardown, stop producers,
call `reactor.stop()`, drain the pool from an external thread and then
close the descriptors. Stop waits for the reactor thread and releases its
internal descriptors. It can discard a pending event that could not yet
enter a saturated pool. Already admitted callbacks remain the pool's
responsibility.

## Concurrent HTTP shutdown

`HttpServer.serve_concurrent` and its TLS variant check for shutdown
between socket reads, including the idle period between requests.
Setting the stop flag in a handler closes the connection after its
response. Pending reads poll at intervals of at most 50 ms. This is
not a deadline for active handlers, TLS handshakes, partial TLS records
or writes. Keep finite socket timeouts and bound handler work.

The listener accepts at most 64 sockets per pass so ready connections
can be handled during bursts. If both worker queues are full, the server
closes the excess socket. An accepted connection may therefore end
without an HTTP response. Retry only operations safe to repeat.
The [load test](../tests/test_http_load.py) covers connection reuse,
disconnects, chunked requests, pipelining and shutdown with idle peers.
