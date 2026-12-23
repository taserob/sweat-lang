# Waiting for I/O with fibers

Use `fibers` on Linux x86-64 or ARM64 when many tasks spend most of
their time waiting. Each `run` starts a fixed group on the main thread.
All tasks in the group share one epoll instance. When every task is
parked, the driver sleeps in the kernel. A worker pool is optional.

Add `"fibers": {"path": "../packages/fibers"}` to the `dependencies`
in your `sweat.json`, adjusting the path to the SDK. This example waits
for a delayed message and collects results in spawn order:

```sweat
module notify.main

use fibers (Fiber, Mailbox, run_until)
use std.io (println)
use std.time (monotonic_ms)

fn main() async io {
  let inbox = Mailbox.new.[Int](1usize) else panic("mailbox unavailable")
  let results = run_until(2usize, monotonic_ms() + 1000u64, fn(task: Fiber) -> Int {
    if task.id() == 0usize {
      let item = inbox.recv(ref task) else { return -1 }
      return item
    }
    let _ = task.sleep_ms(5u64) else { return -1 }
    if !inbox.try_send(42) { return -1 }
    0
  }) else panic("group failed or timed out")
  assert results[0usize] == 42 && results[1usize] == 0
  println("received {results[0usize]}")
}
```

## Waits, cancellation and ownership

- `run(count, body)` has no timeout. `run_until` takes an **absolute**
  monotonic deadline in milliseconds; zero disables the deadline. The
  limit is 16,384 tasks per group. A timeout requests cancellation,
  waits for callbacks to return and then reports `IoError` 110.
- `task.cancel(index)` requests cancellation once. A parked task wakes
  and its wait reports error 125. Check `task.cancelled()` in CPU work
  and call `task.yield_now()` regularly. A callback that blocks or
  never yields can hold up the group, including deadline handling.
- `FiberStream.adopt(stream)` takes ownership of a connected
  `std.net.TcpStream`, invalidates its old aliases and sets nonblocking
  mode. `read(ref task, inout bytes, offset, length)` and
  `write(ref task, ref bytes, offset, length)` return a byte count.
  Handle short transfers. Dropping the stream closes the descriptor.
- For other nonblocking descriptors, use `task.readable(fd)` or
  `task.writable(fd)` and retry the operation on readiness. Keep the
  descriptor open until the wait returns. Only one wait per descriptor
  can be active in a group. A second registration fails. The package
  does not intercept calls to `std.net`'s existing async methods.
- `Mailbox` supports one waiting receiver and multiple producers.
  `try_send` returns false when full. Capacity is 1 to 65,536 values.
  Use a deadline or an explicit end message if producers can stop.
- `blocking(ref task, ref pool, job)` submits a synchronous function
  returning `Int` to a `std.thread.TaskPool`. A full or stopped pool
  returns error 11. An accepted job can finish after the caller is
  cancelled. Shut down the pool outside the group.

Each fiber reserves 64 KiB of stack plus a guard (4 KiB on x86-64,
64 KiB on ARM64). Large locals and deep recursion can exhaust this
stack. Each active timer uses one timerfd and each mailbox one eventfd.
Account for these in the process's file descriptor limit.

## Verification

`python3 tests/test_fibers.py --compiler build/sweat-stage2 --stress`
uses 10,000 connected Unix socket pairs. It verifies the kernel's
registration count, measures resident and virtual memory and idle CPU,
then wakes every reader and checks each response. The stress harness
needs at least 20,016 open descriptors. The default run uses 96 pairs.
When available, QEMU runs the ARM64 functional tests and 32 socket waits.
