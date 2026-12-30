# Multi-Core Async Fiber Runtime (`fibers`)

`fibers` is Sweat's zero-libc, `@forbid(unsafe)`-clean multi-core async fiber runtime for Linux x86-64 and AArch64.

## Key Capabilities

- **Thread-per-Core Multi-Core `Runtime`** (`Runtime.new()`, `Runtime.with_workers(n)`, `Runtime.with_config(cfg)`):
  - Each worker OS thread runs its own lock-free per-TID fiber scheduler (`BSS_SCHED_TLS`), 64-stack guarded freelist, chunked unlimited task slab, reusable idle fiber pool, least-loaded P2C task placement with idle work-stealing, and `io_uring` backend with automatic `epoll` fallback (including seccomp-blocked containers).
  - Plain `fn main() io` can drive async workloads via `rt.block_on(...)` or `block_on_value(ref rt, ...)` — no `async` required on `main`.
- **Zero-FD 4-Level Hierarchical Timing Wheel**:
  - `Fiber.sleep_ms` and `timeout_ms` use **zero** file descriptors per sleeping task (at most 1 `timerfd` per `io_uring` worker core and 0 `timerfd`s on `epoll`), enabling 100,000+ concurrent sleeping fibers inside a tiny FD footprint (`<= 3 * workers + 16`).
- **Multi-Core `SO_REUSEPORT` Networking**:
  - `FiberListener.bind_ipv4` binds a nonblocking `SO_REUSEPORT` TCP listener (supporting one listener per worker core on the same port).
  - `FiberStream` supports nonblocking `connect_ipv4`, `adopt`, `read`, `read_exact`, `write`, `write_all`, `set_nodelay`, and `shutdown`.
- **Zero-FD Async Sync Primitives & Structured Combinators**:
  - `Notify` (single stored permit + cancellation permit handoff)
  - `Semaphore` + RAII `SemaphorePermit` (fair FIFO, `Drop` returns permits)
  - `WatchSender[T]` / `WatchReceiver[T]` (`watch_channel`)
  - `BroadcastSender[T]` / `BroadcastReceiver[T]` (`broadcast_channel`, `BroadcastRecvError.lagged(U64)`)
  - `AsyncChannel[T]` / `AsyncSender[T]` / `AsyncReceiver[T]` (`async_channel`, bounded MPMC with direct same-core unpark fast path)
  - `Either[A, B]`, `select2`, `race`, `timeout_ms`, `join2`, `try_join2` (structured loser cancellation + mandatory drain/join, zero orphan fibers)
  - Instant cross-thread cancellation wake via `std.uring.CancelSource` / `CancelToken` (`fiber.with_cancel(tok)`).
- **Deterministic Seeded Mode**:
  - `Runtime.new_deterministic(seed)` runs a single-threaded reproducible scheduler with a virtual clock (60 s virtual sleeps finish in < 1 ms) and rolling `schedule_trace_hash()`.
- **100% Backwards Compatible**:
  - Existing single-threaded `run`, `run_until`, `Fiber`, `FiberStream`, `Mailbox`, and `blocking` APIs continue to work identically (with `Fiber.sleep_ms` upgraded to the zero-FD timing wheel).

## Quick Example

```sweat
module app.main

@forbid(unsafe)

use fibers (Fiber, Runtime, async_channel, select2, timeout_ms)
use std.io (println)

fn main() io {
  let rt = Runtime.with_workers(4usize) else panic("runtime")
  let ans = rt.block_on(fn(f: Fiber) async io -> Int {
    let (tx, rx) = async_channel.[Int](16usize) else panic("chan")
    let h = f.spawn_int(fn(f2: Fiber) async io -> Int {
      let _ = f2.sleep_ms(5u64)
      let _ = tx.send(ref f2, 42)
      1
    }) else panic("spawn")
    let v = timeout_ms(ref f, 1000u64, fn(f3: Fiber) async io fails IoError -> Int {
      rx.recv(ref f3)?
    }) else panic("timeout")
    let _ = h.join(ref f)
    v
  }) else panic("block_on")
  println("received {ans}")
}
```

## Verification

- Legacy & 10,000-socket stress suite (x86-64 + AArch64 QEMU):
  `python3 tests/test_fibers.py --compiler build/sweat-stage2 --stress`
- Multi-core runtime, 100k sleeping tasks, `SO_REUSEPORT` TCP/HTTP scaling, sync primitives, deterministic replay, seccomp `epoll` fallback, `--check-leaks`, `--hardened`, `@forbid(unsafe)`, and AArch64 QEMU parity:
  `python3 tests/test_async_runtime.py --compiler build/sweat-stage2`
