"""Comprehensive Multi-Core Async Fiber Runtime test suite and benchmarks.

Covers:
1. Multi-threaded native `scope { spawn ... }` (16 OS threads) + per-thread stack
   pool syscall reduction (>99% fewer mmap/munmap) + zero VMA/heap leaks.
2. Zero-FD async sync primitives & structured combinators (`Notify`, `Semaphore` +
   RAII `SemaphorePermit`, `Watch`, `Broadcast` + lag, `AsyncChannel` MPMC +
   same-core & cross-core ping-pong latency, `select2`/`race`/`timeout_ms`/
   `join2`/`try_join2`, `CancelToken` instant cross-thread wake, `spawn_blocking`)
   in a `@forbid(unsafe)` user app with `--release --hardened`, `--check-leaks`,
   and AArch64 QEMU parity.
3. Deterministic seeded replay (`Runtime.new_deterministic(42)`) + 60s virtual
   sleep in < 50 ms wall time.
4. `io_uring` vs `epoll` fallback parity, including real Linux seccomp-BPF
   blocking `io_uring_setup` (EPERM) with automatic `epoll` fallback.
5. 100,000 concurrent sleeping tasks benchmark (FD count <= 3*N + 16, exact wall
   time, KiB RSS / task, zero leaks).
6. Multi-core `SO_REUSEPORT` TCP/HTTP scaling (1,000 concurrent clients,
   workers=1 vs workers=N req/s & speedup).
"""

import argparse
import ctypes
import json
import os
from pathlib import Path
import re
import resource
import select
import shutil
import struct
import subprocess
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
FIBERS_PKG = ROOT / "packages/fibers"


def make_pkg(tmp: Path, name: str, main_src: str, forbid_unsafe: bool = True, extra_test_src: str | None = None) -> Path:
    d = tmp / name
    (d / "src").mkdir(parents=True, exist_ok=True)
    (d / "src/main.swt").write_text(main_src)
    if extra_test_src is not None:
        (d / "tests").mkdir(parents=True, exist_ok=True)
        (d / "tests/leak_test.swt").write_text(extra_test_src)
    cfg = {
        "name": name,
        "src": "src",
        "dependencies": {"fibers": {"path": str(FIBERS_PKG)}},
    }
    if forbid_unsafe:
        cfg["lints"] = {"unsafe": "forbid", "unused_must_use": "deny"}
    (d / "sweat.json").write_text(json.dumps(cfg))
    return d


def build_pkg(compiler: Path, pkg_dir: Path, out: Path, *flags: str) -> Path:
    cmd = [str(compiler), "build", str(pkg_dir), "--no-cache", "--human", *flags, "-o", str(out)]
    res = subprocess.run(cmd, capture_output=True, text=True, timeout=180)
    if res.returncode != 0:
        raise RuntimeError(f"build failed ({' '.join(cmd)}):\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}")
    return out


def install_seccomp_block_io_uring_setup():
    """preexec_fn that installs a Linux seccomp-BPF filter returning EPERM for io_uring_setup (425)."""
    libc = ctypes.CDLL("libc.so.6", use_errno=True)
    PR_SET_NO_NEW_PRIVS = 38
    PR_SET_SECCOMP = 22
    SECCOMP_MODE_FILTER = 2
    BPF_LD = 0x00
    BPF_W = 0x00
    BPF_ABS = 0x20
    BPF_JMP = 0x05
    BPF_JEQ = 0x10
    BPF_K = 0x00
    BPF_RET = 0x06
    SECCOMP_RET_ALLOW = 0x7FFF0000
    SECCOMP_RET_ERRNO = 0x00050000
    EPERM = 1
    SYS_IO_URING_SETUP = 425

    # struct sock_filter { u16 code; u8 jt; u8 jf; u32 k; }
    insns = [
        struct.pack("HBBI", BPF_LD | BPF_W | BPF_ABS, 0, 0, 0),  # load seccomp_data.nr
        struct.pack("HBBI", BPF_JMP | BPF_JEQ | BPF_K, 0, 1, SYS_IO_URING_SETUP),
        struct.pack("HBBI", BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ERRNO | EPERM),
        struct.pack("HBBI", BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ALLOW),
    ]
    raw_filter = b"".join(insns)
    buf = ctypes.create_string_buffer(raw_filter)

    class SockFprog(ctypes.Structure):
        _fields_ = [("len", ctypes.c_ushort), ("filter", ctypes.c_void_p)]

    prog = SockFprog(len=len(insns), filter=ctypes.addressof(buf))
    if libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
        raise OSError(ctypes.get_errno(), "prctl(PR_SET_NO_NEW_PRIVS) failed")
    if libc.prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, ctypes.byref(prog)) != 0:
        raise OSError(ctypes.get_errno(), "prctl(PR_SET_SECCOMP) failed")


# =============================================================================
# 1. Multi-thread scope { spawn } + Stack Pool Syscall Reduction + 0 Leaks/VMAs
# =============================================================================

MT_SCOPE_SRC = r'''module mt_scope.main

use std.env (args)
use std.fs (read_to_string)
use std.io (println)
use std.rt (async_yield, heap_live_count, to_int)
use std.thread (AtomicInt, SyncChannel, Thread)

fn count_vmas() io -> USize {
  let txt = read_to_string("/proc/self/maps") else { return 0usize }
  txt.split("\n").len()
}

fn leaf_task(x: Int, total: AtomicInt) async io -> Unit {
  async_yield()
  let _ = total.fetch_add(1 + (x & 0))
}

fn worker_waves(tid_idx: Int, waves: USize, fanout: USize, total: AtomicInt) async io -> Int {
  var w: USize = 0usize
  while w < waves {
    scope {
      var i: USize = 0usize
      while i < fanout {
        let v = tid_idx * 1000 + to_int(w * fanout + i)
        spawn leaf_task(v, total)
        i += 1usize
      }
    }
    w += 1usize
  }
  1
}

fn run_mt_stress() io -> Unit {
  let n_threads: USize = 16usize
  let waves: USize = 8usize
  let fanout: USize = 16usize
  let total = AtomicInt.new(0)
  let base_vmas = count_vmas()

  var threads: List[Thread] = List.with_capacity(n_threads)
  var t: USize = 0usize
  while t < n_threads {
    let tidx = to_int(t)
    let th = Thread.start_async_io(fn() async io -> Int {
      worker_waves(tidx, waves, fanout, total)
    })
    (inout threads).push(th)
    t += 1usize
  }
  t = 0usize
  while t < n_threads {
    assert threads[t].join() == 1
    t += 1usize
  }
  let expected = to_int(n_threads * waves * fanout)
  assert total.load() == expected
  let after_vmas = count_vmas()
  // All worker stacks & per-thread stack pools must be unmapped on thread exit.
  assert after_vmas <= base_vmas + 24usize
  println("MT_STRESS_OK tasks={total.load()} base_vmas={base_vmas} after_vmas={after_vmas}")
}

fn run_pool_bench() io -> Unit {
  // Spawn 4,992 tasks in 312 waves of 16 on one worker thread (fits in 64-stack pool).
  let total = AtomicInt.new(0)
  let th = Thread.start_async_io(fn() async io -> Int {
    worker_waves(0, 312usize, 16usize, total)
  })
  assert th.join() == 1
  assert total.load() == 4992
  println("POOL_BENCH_OK tasks={total.load()}")
}

fn run_cli() io -> Unit {
  let argv = args()
  if argv.len() >= 2usize && argv[1usize] == "pool" {
    run_pool_bench()
  } else {
    run_mt_stress()
  }
}

fn main() io {
  run_cli()
  let live = heap_live_count()
  if live != 0u64 { println("LEAKED_ALLOCS={live}") }
  assert live == 0u64
}
'''


def test_multithread_scope_and_stack_pool(compiler: Path, tmp: Path, qemu: str | None) -> None:
    print("\n[1/6] Multi-thread native scope { spawn } + stack pool syscall reduction...")
    pkg = make_pkg(tmp, "mt_scope", MT_SCOPE_SRC, forbid_unsafe=False)
    exe = build_pkg(compiler, pkg, tmp / "mt_scope_bin", "--release", "--hardened")
    out = subprocess.check_output([str(exe)], text=True, timeout=30)
    assert "MT_STRESS_OK tasks=2048" in out, out
    print("  x86-64 16-thread stress:", out.strip())

    # Measure mmap/munmap syscalls on 4,992 spawned tasks under strace.
    strace = shutil.which("strace")
    if strace:
        res = subprocess.run(
            [strace, "-f", "-e", "trace=mmap,munmap", str(exe), "pool"],
            capture_output=True, text=True, timeout=30, check=True,
        )
        assert "POOL_BENCH_OK tasks=4992" in res.stdout, res.stdout
        stack_mmaps = len(re.findall(r"\bmmap\([^,]+,\s*69632\b", res.stderr))
        stack_munmaps = len(re.findall(r"\bmunmap\([^,]+,\s*69632\b", res.stderr))
        reduction_pct = (1.0 - (stack_mmaps / 4992.0)) * 100.0
        print(f"  stack pool (4,992 tasks): 68 KiB stack mmaps={stack_mmaps}, munmaps={stack_munmaps} "
              f"({reduction_pct:.2f}% syscall reduction vs 4,992 unpooled)")
        assert stack_mmaps <= 32, f"expected <= 32 stack mmaps, got {stack_mmaps}"
        assert stack_mmaps == stack_munmaps, f"stack VMA leak: mmaps={stack_mmaps} != munmaps={stack_munmaps}"
    else:
        out2 = subprocess.check_output([str(exe), "pool"], text=True, timeout=30)
        assert "POOL_BENCH_OK tasks=4992" in out2, out2

    if qemu:
        arm = build_pkg(compiler, pkg, tmp / "mt_scope_arm", "--release", "--target", "aarch64-linux")
        out_arm = subprocess.check_output([qemu, str(arm)], text=True, timeout=60)
        assert "MT_STRESS_OK tasks=2048" in out_arm, out_arm
        print("  aarch64 QEMU 16-thread stress:", out_arm.strip())


# =============================================================================
# 2. All Sync Primitives, Combinators, CancelToken Wake, Blocking, Channel ns
# =============================================================================

SYNC_SUITE_SRC = r'''module sync_suite.main

@forbid(unsafe)

use fibers (
  AsyncChannel, BroadcastRecvError, Either, Fiber, IoBackend, Notify,
  Runtime, RuntimeConfig, Semaphore,
  async_channel, broadcast_channel, fiber_spawn, fiber_spawn_blocking,
  join2, race, select2, timeout_ms, try_join2, watch_channel
)
use std.env (args)
use std.io (println)
use std.rt (heap_live_count, to_int)
use std.thread (AtomicInt, SyncChannel, Thread)
use std.time (monotonic_ms, monotonic_ns, sleep_ms)
use std.uring (CancelSource)

resource struct DropCounter {
  hits: AtomicInt
}

impl Drop for DropCounter {
  fn drop(inout self) {
    let _ = self.hits.fetch_add(1)
  }
}

fn check_notify(ref f: Fiber) async io -> Unit {
  // Stored permit
  let n1 = Notify.new()
  n1.notify_one()
  let _ = n1.notified(ref f) else panic("stored permit")

  // Timeout on unnotified
  match n1.notified_timeout_ms(ref f, 10u64) {
    .ok(_) { panic("expected notify timeout") }
    .err(e) { assert e.code == 110 }
  }

  // notify_waiters wakes multiple cross-core tasks
  let n2 = Notify.new()
  let woke = AtomicInt.new(0)
  var hs: List[fibers.JoinHandle[Int]] = List.empty()
  var i: USize = 0usize
  while i < 8usize {
    let h = f.spawn_int(fn(fw: Fiber) async io -> Int {
      let _ = n2.notified(ref fw) else panic("notify_waiters")
      let _ = woke.fetch_add(1)
      1
    }) else panic("spawn")
    (inout hs).push(h)
    i += 1usize
  }
  let _ = f.sleep_ms(15u64) else panic("sleep")
  n2.notify_waiters()
  i = 0usize
  while i < hs.len() {
    let r = hs[i].join(ref f) else panic("join")
    assert r == 1
    i += 1usize
  }
  assert woke.load() == 8
}

fn check_semaphore(ref f: Fiber) async io -> Unit {
  let sem = Semaphore.new(3usize)
  assert sem.available_permits() == 3usize
  if true {
    let p1 = sem.try_acquire() else panic("try_acquire 1")
    assert p1.count() == 1usize
    let p2 = sem.acquire_many(ref f, 2usize) else panic("acquire_many 2")
    assert sem.available_permits() == 0usize
    assert sem.try_acquire().is_none()
    // Spawn waiter needing 2 permits while 0 available
    let got = AtomicInt.new(0)
    let entered = AtomicInt.new(0)
    let h = f.spawn_int(fn(fw: Fiber) async io -> Int {
      entered.store(1)
      match sem.acquire_many(ref fw, 2usize) {
        .ok(pw) {
          got.store(to_int(pw.count()))
          1
        }
        .err(e) {
          assert e.code == 125
          2
        }
      }
    }) else panic("spawn")
    while entered.load() == 0 {
      let _ = f.sleep_ms(1u64) else panic("wait entered")
    }
    let _ = f.sleep_ms(5u64) else panic("sleep")
    assert got.load() == 0
    h.abort()
    let hr = h.join(ref f) else panic("abort join")
    assert hr == 2
    let _ = p1
    let _ = p2
  }
  assert sem.available_permits() == 3usize

  // Verify RAII Drop returns permits and wakes FIFO waiter
  let sem2 = Semaphore.new(2usize)
  let stage = AtomicInt.new(0)
  let h1 = f.spawn_int(fn(fw: Fiber) async io -> Int {
    let _p = sem2.acquire_many(ref fw, 2usize) else panic("h1 acq")
    stage.store(1)
    let _ = fw.sleep_ms(15u64) else panic("h1 sleep")
    stage.store(2)
    10
  }) else panic("spawn h1")
  while stage.load() == 0 {
    let _ = f.sleep_ms(1u64) else panic("wait stage")
  }
  let p_after = sem2.acquire(ref f) else panic("main acq")
  assert stage.load() == 2
  let h1_res = h1.join(ref f) else panic("h1 join")
  assert h1_res == 10
  var p_mut = p_after
  assert (inout p_mut).forget() == 1usize
  assert sem2.available_permits() == 1usize
  sem2.close()
  assert sem2.is_closed()
  match sem2.acquire(ref f) {
    .ok(_) { panic("closed sem should fail") }
    .err(e) { assert e.code == 32 }
  }
}

fn check_watch(ref f: Fiber) async io -> Unit {
  let (tx, rx1) = watch_channel.[Int](10)
  let rx2 = tx.subscribe()
  assert rx1.borrow() == 10 && rx2.borrow() == 10
  assert !rx1.has_changed()

  let h = f.spawn_int(fn(fw: Fiber) async io -> Int {
    let _ = rx2.changed(ref fw) else panic("rx2 changed")
    let v1 = rx2.borrow()
    let _ = rx2.changed(ref fw) else panic("rx2 changed 2")
    let v2 = rx2.borrow_and_update()
    v1 * 100 + v2
  }) else panic("spawn watch")

  let _ = f.sleep_ms(5u64) else panic("sleep")
  let _ = tx.send(25) else panic("send 25")
  let _ = f.sleep_ms(5u64) else panic("sleep")
  let old = tx.send_replace(77)
  assert old == 25
  assert rx1.has_changed()
  assert rx1.borrow_and_update() == 77
  assert !rx1.has_changed()
  let wres = h.join(ref f) else panic("watch join")
  assert wres == 2577

  tx.close()
  match rx1.changed(ref f) {
    .ok(_) { panic("expected closed watch") }
    .err(e) { assert e.code == 32 }
  }
}

fn check_broadcast(ref f: Fiber) async io -> Unit {
  let (tx, rx1) = broadcast_channel.[Int](4usize) else panic("bcast")
  // Verify BroadcastReceiver Drop decrements active receiver_count.
  var di: Int = 0
  while di < 10 {
    let _tmp = tx.subscribe()
    di += 1
  }
  assert tx.receiver_count() == 1usize

  let rx2 = tx.subscribe()
  assert tx.receiver_count() == 2usize

  // Send 6 messages into cap=4 ring -> rx1 & rx2 lag by 2
  var i: Int = 1
  while i <= 6 {
    let rcnt = tx.send(i * 10) else panic("bcast send")
    assert rcnt == 2usize
    i += 1
  }

  match rx1.recv(ref f) {
    .ok(_) { panic("expected lag on rx1") }
    .err(e) {
      match e {
        .lagged(n) { assert n == 2u64 }
        _ { panic("wrong bcast err") }
      }
    }
  }
  // Subsequent recvs deliver the 4 retained messages: 30, 40, 50, 60
  var sum: Int = 0
  var k: Int = 0
  while k < 4 {
    let v = rx1.recv(ref f) else panic("bcast recv after lag")
    sum += v
    k += 1
  }
  assert sum == 180

  // Async wakeup on new broadcast message (transfer owned BroadcastReceiver via SyncChannel)
  let rch: SyncChannel[fibers.BroadcastReceiver[Int]] = SyncChannel.new(1usize)
  assert rch.try_send(rx2)
  let h = f.spawn_int(fn(fw: Fiber) async io -> Int {
    let my_rx = match rch.try_recv() {
      .some(r) { r }
      .none { panic("missing rx2") }
    }
    match my_rx.recv(ref fw) {
      .err(.lagged(n)) { assert n == 2u64 }
      _ { panic("rx2 expected lag") }
    }
    var acc: Int = 0
    var j: Int = 0
    while j < 5 {
      let v = my_rx.recv(ref fw) else panic("rx2 recv")
      acc += v
      j += 1
    }
    acc
  }) else panic("spawn rx2")
  let _ = f.sleep_ms(5u64) else panic("sleep")
  let _ = tx.send(70) else panic("send 70")
  let bres = h.join(ref f) else panic("bcast join")
  assert bres == 250
  assert tx.receiver_count() == 1usize
  tx.close()
  let last_v = rx1.recv(ref f) else panic("rx1 buffered 70 before closed")
  assert last_v == 70
  match rx1.recv(ref f) {
    .err(.closed) {}
    _ { panic("expected closed bcast") }
  }
}

fn check_async_channel_mpmc(ref f: Fiber) async io -> Unit {
  let (tx, rx) = async_channel.[Int](8usize) else panic("chan")
  let prods: USize = 4usize
  let per_prod: Int = 250
  var phs: List[fibers.JoinHandle[Int]] = List.empty()
  var p: USize = 0usize
  while p < prods {
    let base = to_int(p) * per_prod
    let h = f.spawn_int(fn(fw: Fiber) async io -> Int {
      var i: Int = 0
      while i < per_prod {
        let _ = tx.send(ref fw, base + i) else panic("mpmc send")
        i += 1
      }
      1
    }) else panic("spawn prod")
    (inout phs).push(h)
    p += 1usize
  }

  let cons: USize = 4usize
  let total_sum = AtomicInt.new(0)
  let total_cnt = AtomicInt.new(0)
  var chs: List[fibers.JoinHandle[Int]] = List.empty()
  var c: USize = 0usize
  while c < cons {
    let h = f.spawn_int(fn(fw: Fiber) async io -> Int {
      loop {
        match rx.recv(ref fw) {
          .ok(v) {
            let _ = total_sum.fetch_add(v)
            let _ = total_cnt.fetch_add(1)
          }
          .err(e) {
            assert e.code == 32
            break
          }
        }
      }
      1
    }) else panic("spawn cons")
    (inout chs).push(h)
    c += 1usize
  }

  p = 0usize
  while p < phs.len() {
    let pr = phs[p].join(ref f) else panic("prod join")
    assert pr == 1
    p += 1usize
  }
  tx.close()
  c = 0usize
  while c < chs.len() {
    let cr = chs[c].join(ref f) else panic("cons join")
    assert cr == 1
    c += 1usize
  }
  let n_total = to_int(prods) * per_prod
  assert total_cnt.load() == n_total
  let expected_sum = (n_total * (n_total - 1)) / 2
  assert total_sum.load() == expected_sum
}

fn check_combinators(ref f: Fiber) async io -> Unit {
  // select2: fast left wins, slow right MUST be cancelled & dropped BEFORE select2 returns!
  let loser_drops = AtomicInt.new(0)
  let r = select2(
    ref f,
    fn(fl: Fiber) async io fails IoError -> Int {
      fl.sleep_ms(5u64)?
      111
    },
    fn(fr: Fiber) async io fails IoError -> String {
      let _dc = DropCounter(hits: loser_drops)
      fr.sleep_ms(30000u64)?
      "too late"
    }
  ) else panic("select2")
  match r {
    .left(v) { assert v == 111 }
    .right(_) { panic("wrong select2 winner") }
  }
  // Loser must ALREADY be drained and dropped before select2 returned (0 orphan fibers!).
  assert loser_drops.load() == 1

  // race: right wins, left cancelled & dropped
  let left_drops = AtomicInt.new(0)
  let rv = race(
    ref f,
    fn(fa: Fiber) async io fails IoError -> Int {
      let _dc = DropCounter(hits: left_drops)
      fa.sleep_ms(30000u64)?
      1
    },
    fn(fb: Fiber) async io fails IoError -> Int {
      fb.sleep_ms(5u64)?
      222
    }
  ) else panic("race")
  assert rv == 222 && left_drops.load() == 1

  // timeout_ms: zero extra fibers, returns ETIMEDOUT (110)
  match timeout_ms(ref f, 15u64, fn(ft: Fiber) async io fails IoError -> Int {
    ft.sleep_ms(30000u64)?
    0
  }) {
    .ok(_) { panic("expected timeout") }
    .err(e) { assert e.code == 110 }
  }

  // join2
  let pair = join2(
    ref f,
    fn(fa: Fiber) async io -> Int {
      let _ = fa.sleep_ms(5u64)
      30
    },
    fn(fb: Fiber) async io -> Int {
      let _ = fb.sleep_ms(5u64)
      12
    }
  ) else panic("join2")
  assert pair.0 + pair.1 == 42

  // try_join2: first error cancels sibling & drops before returning!
  let sib_drops = AtomicInt.new(0)
  match try_join2(
    ref f,
    fn(fa: Fiber) async io fails IoError -> Int {
      fa.sleep_ms(5u64)?
      fail IoError(code: 13, message: "boom")
    },
    fn(fb: Fiber) async io fails IoError -> Int {
      let _dc = DropCounter(hits: sib_drops)
      fb.sleep_ms(30000u64)?
      99
    }
  ) {
    .ok(_) { panic("try_join2 should fail") }
    .err(e) { assert e.code == 13 }
  }
  assert sib_drops.load() == 1
}

fn check_cancel_token_and_blocking(ref f: Fiber) async io -> Unit {
  // Instant cross-thread CancelSource wake of a 30s sleeping fiber
  let csrc = CancelSource.new()
  let tok = csrc.token()
  let scoped = f.with_cancel(tok)
  let t0 = monotonic_ms()
  let killer = Thread.start_io(fn() io -> Int {
    sleep_ms(15u64)
    csrc.cancel()
    0
  })
  match scoped.sleep_ms(30000u64) {
    .ok(_) { panic("expected instant cancel") }
    .err(e) { assert e.code == 125 }
  }
  let elapsed = monotonic_ms() - t0
  let _ = killer.join()
  assert elapsed < 2000u64

  // Integrated spawn_blocking on TaskPool
  let bh = fiber_spawn_blocking(ref f, fn() io -> Int {
    sleep_ms(5u64)
    12345
  }) else panic("spawn_blocking")
  let bv = bh.join(ref f) else panic("join blocking")
  assert bv == 12345

  // Generic fiber_spawn returning String
  let sh = fiber_spawn(ref f, fn(fw: Fiber) async io -> String {
    let _ = fw.sleep_ms(2u64)
    "hello-generic"
  }) else panic("fiber_spawn")
  let sv = sh.join(ref f) else panic("join string")
  assert sv == "hello-generic"
}

fn bench_channel_ping_pong(ref f: Fiber, same_core: Bool, iters: Int) async io -> U64 {
  let (tx1, rx1) = async_channel.[Int](1usize) else panic("pp1")
  let (tx2, rx2) = async_channel.[Int](1usize) else panic("pp2")
  let target_worker = if same_core { f.worker_id() } else { 1usize }
  let peer = f.spawn_on_int(target_worker, fn(fp: Fiber) async io -> Int {
    var i: Int = 0
    while i < iters {
      let v = rx1.recv(ref fp) else panic("peer recv")
      let _ = tx2.send(ref fp, v + 1) else panic("peer send")
      i += 1
    }
    1
  }) else panic("spawn peer")

  let t0 = monotonic_ns()
  var i: Int = 0
  while i < iters {
    let _ = tx1.send(ref f, i) else panic("main send")
    let r = rx2.recv(ref f) else panic("main recv")
    assert r == i + 1
    i += 1
  }
  let dt = monotonic_ns() - t0
  let pr = peer.join(ref f) else panic("peer join")
  assert pr == 1
  dt / std.rt.to_u64(iters)
}

fn run_all(do_bench: Bool) io -> Unit {
  let rt = Runtime.with_workers(4usize) else panic("runtime")
  let res = rt.block_on(fn(f: Fiber) async io -> Int {
    check_notify(ref f)
    check_semaphore(ref f)
    check_watch(ref f)
    check_broadcast(ref f)
    check_async_channel_mpmc(ref f)
    check_combinators(ref f)
    check_cancel_token_and_blocking(ref f)
    if do_bench {
      let ns_same = bench_channel_ping_pong(ref f, true, 5000)
      let ns_cross = bench_channel_ping_pong(ref f, false, 5000)
      println("PINGPONG_NS same_core_rt={ns_same} cross_core_rt={ns_cross}")
    }
    99
  }) else panic("block_on")
  assert res == 99
}

fn main() io {
  let argv = args()
  let do_bench = argv.len() >= 2usize && argv[1usize] == "bench"
  run_all(do_bench)
  println("SYNC_SUITE_OK")
}
'''

LEAK_TEST_SRC = r'''module sync_suite.leak_test

@forbid(unsafe)

use fibers (
  Fiber, Notify, Runtime, Semaphore,
  async_channel, broadcast_channel, fiber_spawn_blocking,
  join2, race, select2, timeout_ms, watch_channel
)
use std.uring (CancelSource)

test "runtime_zero_leaks" {
  let rt = Runtime.with_workers(4usize) else panic("runtime")
  let ans = rt.block_on(fn(f: Fiber) async io -> Int {
    let n = Notify.new()
    n.notify_one()
    let _ = n.notified(ref f) else panic("notify")

    let sem = Semaphore.new(2usize)
    if true {
      let _p = sem.acquire(ref f) else panic("sem")
    }

    let (wtx, wrx) = watch_channel.[Int](1)
    let _ = wtx.send(2) else panic("watch")
    assert wrx.borrow_and_update() == 2

    let (btx, brx) = broadcast_channel.[Int](4usize) else panic("bcast")
    let _ = btx.send(7) else panic("bcast send")
    let bv0 = brx.recv(ref f) else panic("bcast recv")
    assert bv0 == 7

    let (tx, rx) = async_channel.[Int](4usize) else panic("chan")
    let h = f.spawn_int(fn(fw: Fiber) async io -> Int {
      let _ = fw.sleep_ms(2u64)
      let _ = tx.send(ref fw, 42)
      1
    }) else panic("spawn")
    let v = rx.recv(ref f) else panic("recv")
    let hr = h.join(ref f) else panic("join")
    assert hr == 1

    let r = race(
      ref f,
      fn(fa: Fiber) async io fails IoError -> Int { fa.sleep_ms(5000u64)?; 1 },
      fn(fb: Fiber) async io fails IoError -> Int { fb.sleep_ms(2u64)?; 2 }
    ) else panic("race")
    assert r == 2

    let p = join2(
      ref f,
      fn(fa: Fiber) async io -> Int { let _ = fa.yield_now(); 10 },
      fn(fb: Fiber) async io -> Int { let _ = fb.yield_now(); 20 }
    ) else panic("join2")
    assert p.0 + p.1 == 30

    let csrc = CancelSource.new()
    let f2 = f.with_cancel(csrc.token())
    csrc.cancel()
    assert f2.cancelled()

    let bh = fiber_spawn_blocking(ref f, fn() io -> Int { 5 }) else panic("blocking")
    let bv = bh.join(ref f) else panic("bjoin")
    v + bv
  }) else panic("block_on")
  assert ans == 47
}
'''


def test_sync_combinators_and_cancel_and_blocking(compiler: Path, tmp: Path, qemu: str | None) -> dict:
    print("\n[2/6] Sync primitives, combinators, CancelToken wake, blocking, @forbid(unsafe), --hardened, --check-leaks...")
    pkg = make_pkg(tmp, "sync_suite", SYNC_SUITE_SRC, forbid_unsafe=True, extra_test_src=LEAK_TEST_SRC)
    exe_hard = build_pkg(compiler, pkg, tmp / "sync_suite_hard", "--release", "--hardened")
    out_hard = subprocess.check_output([str(exe_hard)], text=True, timeout=60)
    assert "SYNC_SUITE_OK" in out_hard, out_hard

    exe = build_pkg(compiler, pkg, tmp / "sync_suite_bin", "--release")
    out = subprocess.check_output([str(exe), "bench"], text=True, timeout=60)
    assert "SYNC_SUITE_OK" in out, out
    m = re.search(r"PINGPONG_NS same_core_rt=(\d+) cross_core_rt=(\d+)", out)
    assert m, out
    same_ns = int(m.group(1))
    cross_ns = int(m.group(2))
    print(f"  x86-64 --release & --hardened @forbid(unsafe): PASS | AsyncChannel ping-pong (--release): "
          f"same-core={same_ns} ns/RT ({same_ns // 2} ns/op), cross-core={cross_ns} ns/RT ({cross_ns // 2} ns/op)")

    # Run `sweat test --check-leaks`
    res_leak = subprocess.run(
        [str(compiler), "test", str(pkg), "--check-leaks", "--human"],
        capture_output=True, text=True, timeout=90,
    )
    if res_leak.returncode != 0:
        raise RuntimeError(f"--check-leaks failed:\n{res_leak.stdout}\n{res_leak.stderr}")
    print("  sweat test --check-leaks: PASS (0 leaked allocations)")

    if qemu:
        arm = build_pkg(compiler, pkg, tmp / "sync_suite_arm", "--release", "--target", "aarch64-linux")
        out_arm = subprocess.check_output([qemu, str(arm)], text=True, timeout=90)
        assert "SYNC_SUITE_OK" in out_arm, out_arm
        print("  aarch64 QEMU full sync/combinators suite: PASS")
    return {"same_core_rt_ns": same_ns, "cross_core_rt_ns": cross_ns}


# =============================================================================
# 3. Deterministic Seeded Replay + Instant 60s Virtual Sleep
# =============================================================================

DETERMINISTIC_SRC = r'''module det_replay.main

@forbid(unsafe)

use fibers (Either, Fiber, Runtime, async_channel, select2, timeout_ms)
use std.env (args)
use std.io (println)
use std.rt (to_u64)
use std.time (monotonic_ms)

fn run_seed(seed: U64) io -> (Int, U64, U64, U64) {
  let t0 = monotonic_ms()
  let rt = Runtime.new_deterministic(seed) else panic("det rt")
  let ans = rt.block_on(fn(f: Fiber) async io -> Int {
    let (tx, rx) = async_channel.[Int](8usize) else panic("chan")
    var acc: Int = 0
    // 60,000 ms virtual sleep (must complete in < 50 ms real wall time!)
    let _ = f.sleep_ms(60000u64) else panic("60s virtual sleep")

    // Deterministic seeded select2 tie-breaks across 16 rounds
    var round: Int = 0
    while round < 16 {
      let pick = select2(
        ref f,
        fn(fl: Fiber) async io fails IoError -> Int {
          fl.sleep_ms(10u64)?
          1
        },
        fn(fr: Fiber) async io fails IoError -> Int {
          fr.sleep_ms(10u64)?
          2
        }
      ) else panic("det select2")
      match pick {
        .left(v) { acc = acc * 3 + v }
        .right(v) { acc = acc * 3 + v }
      }
      round += 1
    }

    // Multiple virtual-clock sleepers racing into a channel
    var hs: List[fibers.JoinHandle[Int]] = List.empty()
    var i: Int = 0
    while i < 8 {
      let idx = i
      let h = f.spawn_int(fn(fw: Fiber) async io -> Int {
        let _ = fw.sleep_ms(500u64) else panic("w sleep")
        let _ = tx.send(ref fw, idx + 1) else panic("send")
        idx
      }) else panic("spawn")
      (inout hs).push(h)
      i += 1
    }
    var order_hash: Int = 0
    i = 0
    while i < 8 {
      let v = rx.recv(ref f) else panic("recv")
      order_hash = order_hash * 13 + v
      i += 1
    }
    var j: USize = 0usize
    while j < hs.len() {
      let _ = hs[j].join(ref f) else panic("join")
      j += 1usize
    }

    // Virtual timeout_ms (10s virtual timeout in < 1 ms wall!)
    match timeout_ms(ref f, 10000u64, fn(ft: Fiber) async io fails IoError -> Int {
      ft.sleep_ms(90000u64)?
      0
    }) {
      .ok(_) { panic("expected virtual timeout") }
      .err(e) { assert e.code == 110 }
    }

    acc ^ order_hash
  }) else panic("det block_on")
  let vnow = rt.virtual_now_ms()
  let thash = rt.schedule_trace_hash()
  let wall = monotonic_ms() - t0
  (ans, vnow, thash, wall)
}

fn main() io {
  let r1 = run_seed(42u64)
  let r2 = run_seed(42u64)
  let r3 = run_seed(99u64)

  assert r1.0 == r2.0
  assert r1.1 == r2.1
  assert r1.2 == r2.2
  assert r1.1 >= 71000u64
  assert r1.3 < 500u64
  assert r1.2 != r3.2
  println("DET_OK seed42_out={r1.0} vnow_ms={r1.1} trace42={r1.2} trace99={r3.2} wall_ms={r1.3}")
}
'''


def test_deterministic_seeded_replay(compiler: Path, tmp: Path) -> None:
    print("\n[3/6] Deterministic seeded replay (seed=42 reproducible + 60s virtual sleep < 50ms)...")
    pkg = make_pkg(tmp, "det_replay", DETERMINISTIC_SRC, forbid_unsafe=True)
    exe = build_pkg(compiler, pkg, tmp / "det_replay_bin", "--release")
    out = subprocess.check_output([str(exe)], text=True, timeout=30)
    assert "DET_OK" in out, out
    m = re.search(r"wall_ms=(\d+)", out)
    assert m and int(m.group(1)) < 50, f"virtual 60s sleep too slow: {out}"
    print(" ", out.strip())


# =============================================================================
# 4. io_uring vs epoll Fallback Parity (including seccomp EPERM fallback)
# =============================================================================

BACKEND_PARITY_SRC = r'''module backend_parity.main

@forbid(unsafe)

use fibers (Fiber, FiberListener, FiberStream, IoBackend, Runtime, RuntimeConfig, async_channel)
use std.env (args)
use std.io (println)
use std.rt (to_int)
use std.thread (AtomicInt)
use std.uring (uring_supported)

fn backend_name(b: IoBackend) -> String {
  match b {
    .io_uring { "io_uring" }
    .epoll { "epoll" }
    .auto { "auto" }
  }
}

fn main() io {
  let argv = args()
  let mode = if argv.len() >= 2usize { argv[1usize] } else { "auto" }
  let want = if mode == "epoll" { IoBackend.epoll } else if mode == "io_uring" { IoBackend.io_uring } else { IoBackend.auto }
  let cfg = RuntimeConfig.with_backend(2usize, want)
  let rt = Runtime.with_config(cfg) else panic("runtime init")
  let active = backend_name(rt.active_backend())

  let ok = rt.block_on(fn(f: Fiber) async io -> Int {
    // 1. Timer wheel
    let _ = f.sleep_ms(5u64) else panic("sleep")

    // 2. TCP FiberListener + FiberStream echo across workers
    let port_atom = AtomicInt.new(0)
    let srv = f.spawn_on_int(1usize, fn(fs: Fiber) async io -> Int {
      let listener = FiberListener.bind_ipv4(127u8, 0u8, 0u8, 1u8, 0u32) else panic("bind")
      port_atom.store(to_int(listener.local_port()))
      let s = listener.accept(ref fs) else panic("accept")
      var buf = Bytes.from_string("........")
      let n = s.read_exact(ref fs, inout buf, 0usize, 8usize) else panic("read")
      assert n == 8usize
      let _ = s.write_all(ref fs, ref buf, 0usize, 8usize) else panic("write")
      to_int(n)
    }) else panic("spawn srv")

    while port_atom.load() == 0 {
      let _ = f.sleep_ms(1u64) else panic("wait port")
    }
    let port = std.rt.to_u32(port_atom.load())
    let cli = FiberStream.connect_ipv4(ref f, 127u8, 0u8, 0u8, 1u8, port) else panic("connect")
    let msg = Bytes.from_string("SWEAT_IO")
    let _ = cli.write_all(ref f, ref msg, 0usize, 8usize) else panic("cli write")
    var resp = Bytes.from_string("00000000")
    let rn = cli.read_exact(ref f, inout resp, 0usize, 8usize) else panic("cli read")
    assert rn == 8usize && resp.as_string() == "SWEAT_IO"
    let sres = srv.join(ref f) else panic("srv join")
    assert sres == 8

    // 3. Cross-core channel
    let (tx, rx) = async_channel.[Int](4usize) else panic("chan")
    let ch = f.spawn_on_int(1usize, fn(fc: Fiber) async io -> Int {
      let _ = tx.send(ref fc, 777) else panic("send")
      1
    }) else panic("spawn ch")
    let got = rx.recv(ref f) else panic("recv")
    let cres = ch.join(ref f) else panic("ch join")
    assert got == 777 && cres == 1
    1
  }) else panic("block_on")
  assert ok == 1
  let sup = if uring_supported() { "yes" } else { "no" }
  println("BACKEND_OK mode={mode} active={active} uring_supported={sup}")
}
'''


def test_io_uring_and_epoll_fallback_parity(compiler: Path, tmp: Path) -> None:
    print("\n[4/6] io_uring vs epoll parity (including live seccomp-BPF io_uring_setup EPERM fallback)...")
    pkg = make_pkg(tmp, "backend_parity", BACKEND_PARITY_SRC, forbid_unsafe=True)
    exe = build_pkg(compiler, pkg, tmp / "backend_parity_bin", "--release")

    out_auto = subprocess.check_output([str(exe), "auto"], text=True, timeout=30)
    assert "BACKEND_OK" in out_auto, out_auto
    print("  auto mode:   ", out_auto.strip())
    if "uring_supported=yes" in out_auto:
        assert "active=io_uring" in out_auto, out_auto

    out_epoll = subprocess.check_output([str(exe), "epoll"], text=True, timeout=30)
    assert "BACKEND_OK mode=epoll active=epoll" in out_epoll, out_epoll
    print("  epoll mode:  ", out_epoll.strip())

    # Now launch `auto` under a real seccomp-BPF filter blocking io_uring_setup with EPERM!
    out_seccomp = subprocess.check_output(
        [str(exe), "auto"],
        text=True,
        timeout=30,
        preexec_fn=install_seccomp_block_io_uring_setup,
    )
    assert "BACKEND_OK mode=auto active=epoll uring_supported=no" in out_seccomp, out_seccomp
    print("  seccomp EPERM:", out_seccomp.strip())


# =============================================================================
# 5. 100,000 Concurrent Sleeping Tasks Benchmark
# =============================================================================

SLEEP_100K_SRC = r'''module sleep_100k.main

@forbid(unsafe)

use fibers (Fiber, Runtime, RuntimeConfig)
use std.env (args)
use std.io (println)
use std.rt (to_int, to_usize)
use std.thread (AtomicInt)
use std.time (monotonic_ms)

fn main() io {
  let argv = args()
  let n_tasks: USize = if argv.len() >= 2usize { to_usize(argv[1usize].parse_int() else { 100000 }) } else { 100000usize }
  let n_workers: USize = if argv.len() >= 3usize { to_usize(argv[2usize].parse_int() else { 8 }) } else { 8usize }
  let sleep_dur: U64 = 250u64

  var cfg = RuntimeConfig.with_workers(n_workers)
  cfg.max_idle_fibers = 64usize
  let rt = Runtime.with_config(cfg) else panic("rt")
  let t0 = monotonic_ms()
  let entered = AtomicInt.new(0)
  let finished = AtomicInt.new(0)
  let done_flag = AtomicInt.new(0)
  let target = to_int(n_tasks)
  let handle = rt.handle()

  // Launch `n_tasks` tasks distributed evenly across all worker cores in parallel!
  let per_w = n_tasks / n_workers
  let rem = n_tasks % n_workers
  var launchers: List[fibers.JoinHandle[Int]] = List.with_capacity(n_workers)
  var w: USize = 0usize
  while w < n_workers {
    let cnt = per_w + (if w < rem { 1usize } else { 0usize })
    let widx = w
    let lh = handle.spawn_on_int(widx, fn(_fl: Fiber) async io -> Int {
      var i: USize = 0usize
      while i < cnt {
        handle.spawn_on_detached(widx, fn(f: Fiber) async io -> Unit {
          if entered.fetch_add(1) + 1 == target {
            println("SLEEPING")
          }
          let _ = f.sleep_ms(sleep_dur)
          if finished.fetch_add(1) + 1 == target {
            done_flag.store(1)
            done_flag.futex_wake(2147483647)
          }
        })
        i += 1usize
      }
      1
    })
    (inout launchers).push(lh)
    w += 1usize
  }

  while done_flag.load() == 0 {
    done_flag.futex_wait(0)
  }
  w = 0usize
  while w < launchers.len() {
    let _ = launchers[w].join_blocking() else panic("launcher join")
    w += 1usize
  }
  let wall_ms = monotonic_ms() - t0
  assert finished.load() == target
  println("DONE_100K tasks={finished.load()} workers={n_workers} wall_ms={wall_ms}")
}
'''


def test_100k_concurrent_sleeping_tasks(compiler: Path, tmp: Path) -> dict:
    print("\n[5/6] 100,000 concurrent sleeping tasks benchmark (FD count, wall time, KiB RSS/task)...")
    pkg = make_pkg(tmp, "sleep_100k", SLEEP_100K_SRC, forbid_unsafe=True)
    exe = build_pkg(compiler, pkg, tmp / "sleep_100k_bin", "--release")
    n_tasks = 100000
    n_workers = min(8, os.cpu_count() or 4)
    proc = subprocess.Popen(
        [str(exe), str(n_tasks), str(n_workers)],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    try:
        poller = select.poll()
        poller.register(proc.stdout, select.POLLIN)
        assert poller.poll(30000), "timed out waiting for SLEEPING barrier"
        line = proc.stdout.readline()
        assert line == "SLEEPING\n", f"unexpected barrier line: {line!r} (rc={proc.poll()})"
        # Brief pause so the very last task finishes calling sleep_ms() and parks.
        time.sleep(0.05)
        base = Path("/proc") / str(proc.pid)
        fd_count = len(list((base / "fd").iterdir()))
        status = dict(l.split(":", 1) for l in (base / "status").read_text().splitlines() if ":" in l)
        rss_kib = int(status["VmRSS"].split()[0])
        out, err = proc.communicate(timeout=30)
        assert proc.returncode == 0, f"rc={proc.returncode}, out={out}, err={err}"
        m = re.search(r"DONE_100K tasks=(\d+) workers=(\d+) wall_ms=(\d+)", out)
        assert m, f"missing DONE_100K: {out}"
        wall_ms = int(m.group(3))
        kib_per_task = rss_kib / n_tasks
        fd_limit = 3 * n_workers + 16
        print(f"  100,000 concurrent sleeping tasks ({n_workers} workers): "
              f"wall={wall_ms} ms, VmRSS={rss_kib} KiB ({kib_per_task:.2f} KiB/task), "
              f"FDs={fd_count} (limit <= {fd_limit})")
        assert fd_count <= fd_limit, f"too many FDs: {fd_count} > {fd_limit}"
        return {"tasks": n_tasks, "workers": n_workers, "wall_ms": wall_ms, "rss_kib": rss_kib,
                "kib_per_task": kib_per_task, "fd_count": fd_count}
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()


# =============================================================================
# 6. Multi-Core SO_REUSEPORT TCP/HTTP Scaling (1,000 Concurrent Clients)
# =============================================================================

HTTP_SCALING_SRC = r'''module http_scaling.main

@forbid(unsafe)

use fibers (Fiber, FiberListener, FiberStream, Runtime, RuntimeConfig)
use std.env (args)
use std.io (println)
use std.rt (to_int, to_u32, to_u64, to_usize)
use std.thread (AtomicInt, SyncChannel)
use std.time (monotonic_ms)

fn serve_client(f: Fiber, conn_ch: SyncChannel[FiberStream], req_len: USize, resp: Bytes, handled: AtomicInt) async io -> Unit {
  let stream = match conn_ch.try_recv() {
    .some(s) { s }
    .none { return }
  }
  let _ = stream.set_nodelay(true)
  var rbuf = Bytes.from_string("012345678901234567890123456789")
  loop {
    match stream.read_exact(ref f, inout rbuf, 0usize, req_len) {
      .ok(n) {
        if n < req_len { break }
        match stream.write_all(ref f, ref resp, 0usize, resp.len()) {
          .ok(_) {
            let _ = handled.fetch_add(1)
          }
          .err(_) { break }
        }
      }
      .err(_) { break }
    }
  }
}

fn run_benchmark(server_workers: USize, client_workers: USize, n_clients: USize, reqs_per_client: USize) io -> (U64, U64) {
  let req_str = "GET /ping HTTP/1.1\r\n\r\n"
  let resp_str = "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nPONG"
  let req_bytes = Bytes.from_string(req_str)
  let resp_bytes = Bytes.from_string(resp_str)
  let req_len = req_bytes.len()
  let resp_len = resp_bytes.len()

  // Start server Runtime with `server_workers` cores, each binding SO_REUSEPORT on the same port.
  let srv_rt = Runtime.with_workers(server_workers) else panic("srv rt")
  let srv_handle = srv_rt.handle()
  let port_atom = AtomicInt.new(0)
  let listeners_ready = AtomicInt.new(0)
  let handled = AtomicInt.new(0)

  // Worker 0 binds ephemeral port 0 first and publishes the concrete port.
  srv_handle.spawn_on_detached(0usize, fn(f: Fiber) async io -> Unit {
    let l0 = FiberListener.bind_ipv4(127u8, 0u8, 0u8, 1u8, 0u32) else panic("bind l0")
    port_atom.store(to_int(l0.local_port()))
    let _ = listeners_ready.fetch_add(1)
    loop {
      match l0.accept(ref f) {
        .ok(conn) {
          let ch: SyncChannel[FiberStream] = SyncChannel.new(1usize)
          let _ = ch.try_send(conn)
          srv_handle.spawn_on_detached(0usize, fn(fc: Fiber) async io -> Unit {
            serve_client(fc, ch, req_len, resp_bytes, handled)
          })
        }
        .err(_) { break }
      }
    }
  })

  while port_atom.load() == 0 {
    std.time.sleep_ms(1u64)
  }
  let port = to_u32(port_atom.load())

  // Workers 1..server_workers-1 each bind their own SO_REUSEPORT listener on `port`.
  var sw: USize = 1usize
  while sw < server_workers {
    let widx = sw
    srv_handle.spawn_on_detached(widx, fn(f: Fiber) async io -> Unit {
      let lw = FiberListener.bind_ipv4(127u8, 0u8, 0u8, 1u8, port) else panic("bind reuseport")
      let _ = listeners_ready.fetch_add(1)
      loop {
        match lw.accept(ref f) {
          .ok(conn) {
            let ch: SyncChannel[FiberStream] = SyncChannel.new(1usize)
            let _ = ch.try_send(conn)
            srv_handle.spawn_on_detached(widx, fn(fc: Fiber) async io -> Unit {
              serve_client(fc, ch, req_len, resp_bytes, handled)
            })
          }
          .err(_) { break }
        }
      }
    })
    sw += 1usize
  }

  while listeners_ready.load() < to_int(server_workers) {
    std.time.sleep_ms(1u64)
  }

  // Start separate multi-core client Runtime driving `n_clients` concurrent keep-alive connections!
  let cli_rt = Runtime.with_workers(client_workers) else panic("cli rt")
  let cli_handle = cli_rt.handle()
  let connected = AtomicInt.new(0)
  let start_go = AtomicInt.new(0)
  let completed_clients = AtomicInt.new(0)
  let all_done = AtomicInt.new(0)
  let target_clients = to_int(n_clients)

  var c: USize = 0usize
  while c < n_clients {
    let cw = c % client_workers
    cli_handle.spawn_on_detached(cw, fn(f: Fiber) async io -> Unit {
      let stream = FiberStream.connect_ipv4(ref f, 127u8, 0u8, 0u8, 1u8, port) else panic("connect")
      let _ = stream.set_nodelay(true)
      let _ = connected.fetch_add(1)
      while start_go.load() == 0 {
        let _ = f.sleep_ms(1u64)
      }
      var rbuf = Bytes.from_string("...........................................")
      var r: USize = 0usize
      while r < reqs_per_client {
        let _ = stream.write_all(ref f, ref req_bytes, 0usize, req_len) else panic("cli write")
        let got = stream.read_exact(ref f, inout rbuf, 0usize, resp_len) else panic("cli read")
        assert got == resp_len && rbuf[resp_len - 1usize] == 71u8
        r += 1usize
      }
      if completed_clients.fetch_add(1) + 1 == target_clients {
        all_done.store(1)
        all_done.futex_wake(2147483647)
      }
    })
    c += 1usize
  }

  while connected.load() < target_clients {
    std.time.sleep_ms(1u64)
  }
  let t0 = monotonic_ms()
  start_go.store(1)
  while all_done.load() == 0 {
    all_done.futex_wait(0)
  }
  let dt_ms = monotonic_ms() - t0
  let total_reqs = to_u64(n_clients * reqs_per_client)
  let eff_ms = if dt_ms == 0u64 { 1u64 } else { dt_ms }
  let rps = (total_reqs * 1000u64) / eff_ms
  assert handled.load() == to_int(total_reqs)
  (dt_ms, rps)
}

fn main() io {
  let argv = args()
  let sw = if argv.len() >= 2usize { to_usize(argv[1usize].parse_int() else { 1 }) } else { 1usize }
  let cw = if argv.len() >= 3usize { to_usize(argv[2usize].parse_int() else { 8 }) } else { 8usize }
  let clients = if argv.len() >= 4usize { to_usize(argv[3usize].parse_int() else { 1000 }) } else { 1000usize }
  let rpc = if argv.len() >= 5usize { to_usize(argv[4usize].parse_int() else { 50 }) } else { 50usize }
  let res = run_benchmark(sw, cw, clients, rpc)
  println("HTTP_OK server_workers={sw} clients={clients} total_reqs={clients * rpc} ms={res.0} rps={res.1}")
}
'''


def test_multicore_tcp_http_scaling(compiler: Path, tmp: Path) -> dict:
    print("\n[6/6] Multi-core SO_REUSEPORT TCP/HTTP scaling (1,000 concurrent clients, workers=1 vs workers=N)...")
    pkg = make_pkg(tmp, "http_scaling", HTTP_SCALING_SRC, forbid_unsafe=True)
    exe = build_pkg(compiler, pkg, tmp / "http_scaling_bin", "--release")
    n_cores = min(8, max(2, (os.cpu_count() or 4) // 2))
    client_workers = min(8, max(2, (os.cpu_count() or 4) // 2))
    clients = 1000
    rpc = 100  # 100,000 total HTTP keep-alive requests across 1,000 concurrent connections

    out1 = subprocess.check_output([str(exe), "1", str(client_workers), str(clients), str(rpc)], text=True, timeout=60)
    m1 = re.search(r"HTTP_OK server_workers=1 clients=\d+ total_reqs=(\d+) ms=(\d+) rps=(\d+)", out1)
    assert m1, out1
    rps1 = int(m1.group(3))
    ms1 = int(m1.group(2))
    print(f"  1 core  ({clients} concurrent clients, {clients * rpc} reqs): {ms1} ms -> {rps1:,} req/s")

    outn = subprocess.check_output([str(exe), str(n_cores), str(client_workers), str(clients), str(rpc)], text=True, timeout=60)
    mn = re.search(r"HTTP_OK server_workers=\d+ clients=\d+ total_reqs=(\d+) ms=(\d+) rps=(\d+)", outn)
    assert mn, outn
    rpsn = int(mn.group(3))
    msn = int(mn.group(2))
    speedup = rpsn / max(1, rps1)
    print(f"  {n_cores} cores ({clients} concurrent clients, {clients * rpc} reqs): {msn} ms -> {rpsn:,} req/s ({speedup:.2f}x speedup)")
    assert rpsn > rps1, f"expected multi-core speedup: {rpsn} <= {rps1}"
    return {"cores": n_cores, "clients": clients, "total_reqs": clients * rpc,
            "rps_1": rps1, "ms_1": ms1, "rps_n": rpsn, "ms_n": msn, "speedup": speedup}


# =============================================================================
# 7. Adversarial Audit Regressions (All #207 Verifier Findings)
# =============================================================================

AUDIT_REPRO_SRC = r'''module audit_repro.main

@forbid(unsafe)

use fibers (
  BroadcastRecvError, Either, Fiber, IoBackend, Notify, Runtime, RuntimeConfig,
  Semaphore, async_channel, broadcast_channel, select2, timeout_ms, watch_channel
)
use std.io (println)
use std.os (EventFd)
use std.rt (to_int, to_u64)
use std.thread (AtomicInt, SyncChannel)
use std.time (monotonic_ms, sleep_ms)
use std.uring (CancelSource)

fn test_wheel_cascades_and_overflow() io -> Unit {
  // #1a: L2 vs L1 (16400ms at t=0 + 16200ms at t=500 -> B wakes at exact t+16400, NOT 17.4 min late!)
  let rt1 = Runtime.new_deterministic(1u64) else panic("det1")
  let ok1 = rt1.block_on(fn(f: Fiber) async io -> Int {
    let t0 = f.now_ms()
    let b_wake = AtomicInt.new(0)
    let a_wake = AtomicInt.new(0)
    let hb = f.spawn_int(fn(fb: Fiber) async io -> Int {
      let _ = fb.sleep_ms(16400u64) else panic("b sleep")
      b_wake.store(to_int(fb.now_ms() - t0))
      1
    }) else panic("spawn b")
    let _ = f.sleep_ms(500u64) else panic("wait 500")
    let ha = f.spawn_int(fn(fa: Fiber) async io -> Int {
      let _ = fa.sleep_ms(16200u64) else panic("a sleep")
      a_wake.store(to_int(fa.now_ms() - t0))
      1
    }) else panic("spawn a")
    let _ = hb.join(ref f) else panic("join b")
    let _ = ha.join(ref f) else panic("join a")
    assert b_wake.load() == 16400
    assert a_wake.load() == 16700
    1
  }) else panic("det1 block_on")
  assert ok1 == 1

  // #1b: L1 vs L0 (260ms at t=0 + 200ms at t=100 -> B wakes at exact 260ms, 0ms late!)
  let rt2 = Runtime.new_deterministic(2u64) else panic("det2")
  let ok2 = rt2.block_on(fn(f: Fiber) async io -> Int {
    let t0 = f.now_ms()
    let b_wake = AtomicInt.new(0)
    let a_wake = AtomicInt.new(0)
    let hb = f.spawn_int(fn(fb: Fiber) async io -> Int {
      let _ = fb.sleep_ms(260u64) else panic("b2")
      b_wake.store(to_int(fb.now_ms() - t0))
      1
    }) else panic("spawn b2")
    let _ = f.sleep_ms(100u64) else panic("wait 100")
    let ha = f.spawn_int(fn(fa: Fiber) async io -> Int {
      let _ = fa.sleep_ms(200u64) else panic("a2")
      a_wake.store(to_int(fa.now_ms() - t0))
      1
    }) else panic("spawn a2")
    let _ = hb.join(ref f) else panic("join b2")
    let _ = ha.join(ref f) else panic("join a2")
    assert b_wake.load() == 260
    assert a_wake.load() == 300
    1
  }) else panic("det2 block_on")
  assert ok2 == 1

  // #2: Overflow bucket non-multiple deadline (>= 67,108,864 ms) completes without spinning!
  let rt3 = Runtime.new_deterministic(3u64) else panic("det3")
  let t_wall = monotonic_ms()
  let ok3 = rt3.block_on(fn(f: Fiber) async io -> Int {
    let t0 = f.now_ms()
    let _ = f.sleep_ms(67109364u64) else panic("overflow sleep")
    assert f.now_ms() - t0 == 67109364u64
    // #3: U64.max sleep inside select2 must NOT overflow-panic!
    let r = select2(
      ref f,
      fn(fl: Fiber) async io fails IoError -> Int {
        fl.sleep_ms(0xffffffffffffffffu64)?
        1
      },
      fn(fr: Fiber) async io fails IoError -> Int {
        fr.sleep_ms(5u64)?
        2
      }
    ) else panic("u64max select2")
    match r {
      .right(v) { assert v == 2 }
      .left(_) { panic("u64max should lose") }
    }
    1
  }) else panic("det3 block_on")
  assert ok3 == 1 && (monotonic_ms() - t_wall) < 500u64
  println("AUDIT_WHEEL_OK")
}

fn test_sync_edge_cases() io -> Unit {
  let rt = Runtime.new_deterministic(7u64) else panic("det_sync")
  let ok = rt.block_on(fn(f: Fiber) async io -> Int {
    // #4a: Notify 2 waiters, second times out -> first MUST still wake (no wgen id collision!)
    let n = Notify.new()
    let w1_done = AtomicInt.new(0)
    let h1 = f.spawn_int(fn(f1: Fiber) async io -> Int {
      let _ = n.notified(ref f1) else panic("n w1")
      w1_done.store(1)
      1
    }) else panic("spawn n1")
    let h2 = f.spawn_int(fn(f2: Fiber) async io -> Int {
      match n.notified_timeout_ms(ref f2, 10u64) {
        .ok(_) { panic("n2 should timeout") }
        .err(e) { assert e.code == 110 }
      }
      2
    }) else panic("spawn n2")
    let _ = f.sleep_ms(20u64) else panic("wait n2 timeout")
    let r2 = h2.join(ref f) else panic("n2 join")
    assert r2 == 2
    n.notify_one()
    let r1 = h1.join(ref f) else panic("n1 join")
    assert r1 == 1 && w1_done.load() == 1

    // #4b: Semaphore 2 waiters, second times out -> first MUST still wake + acquire_many(0) + saturating add
    let sem = Semaphore.new(0usize)
    let p0 = sem.acquire_many(ref f, 0usize) else panic("acq 0")
    assert p0.count() == 0usize
    let sh1 = f.spawn_int(fn(f1: Fiber) async io -> Int {
      let _p = sem.acquire(ref f1) else panic("sem w1")
      11
    }) else panic("spawn s1")
    let sh2 = f.spawn_int(fn(f2: Fiber) async io -> Int {
      match timeout_ms(ref f2, 10u64, fn(ft: Fiber) async io fails IoError -> Int {
        let _p = sem.acquire(ref ft)?
        0
      }) {
        .ok(_) { panic("s2 should timeout") }
        .err(e) { assert e.code == 110 }
      }
      22
    }) else panic("spawn s2")
    let _ = f.sleep_ms(20u64) else panic("wait s2")
    let sr2 = sh2.join(ref f) else panic("s2 join")
    assert sr2 == 22
    sem.add_permits(1usize)
    let sr1 = sh1.join(ref f) else panic("s1 join")
    assert sr1 == 11
    sem.add_permits(0xffffffffffffffffusize)
    assert sem.available_permits() == 0xffffffffffffffffusize

    // #5a: Notify notify_one with already-cancelled waiter must NOT double-store permit!
    let nd = Notify.new()
    let csrc_d = CancelSource.new()
    let tok_d = csrc_d.token()
    let hd = f.spawn_int(fn(fc: Fiber) async io -> Int {
      let sc = fc.with_cancel(tok_d)
      let _ = nd.notified(ref sc)
      1
    }) else panic("spawn nd")
    let _ = f.sleep_ms(5u64) else panic("sleep nd")
    csrc_d.cancel()
    nd.notify_one()
    let _ = hd.join(ref f)
    // Consume the single legitimate stored permit:
    let _ = nd.notified_timeout_ms(ref f, 5u64) else panic("expected 1 permit")
    // A second notified MUST time out (zero extra permit fabricated!):
    match nd.notified_timeout_ms(ref f, 5u64) {
      .ok(_) { panic("double permit fabricated by notify_one + cancel") }
      .err(e) { assert e.code == 110 }
    }

    // #5b: Notify notify_waiters with cancelled waiter must NOT fabricate stored permit!
    let nw = Notify.new()
    let csrc = CancelSource.new()
    let tok = csrc.token()
    let hc = f.spawn_int(fn(fc: Fiber) async io -> Int {
      let sc = fc.with_cancel(tok)
      let _ = nw.notified(ref sc)
      1
    }) else panic("spawn nw")
    let _ = f.sleep_ms(5u64) else panic("sleep nw")
    csrc.cancel()
    nw.notify_waiters()
    let _ = hc.join(ref f)
    match nw.notified_timeout_ms(ref f, 5u64) {
      .ok(_) { panic("spurious stored permit fabricated by notify_waiters") }
      .err(e) { assert e.code == 110 }
    }

    // #6: AsyncChannel cancel lost-wakeup handoff (R1 cancelled after wake -> R2 receives 99!)
    let (tx, rx) = async_channel.[Int](1usize) else panic("ac")
    let r1_cancel = CancelSource.new()
    let r1_tok = r1_cancel.token()
    let hr1 = f.spawn_int(fn(fr1: Fiber) async io -> Int {
      let sc = fr1.with_cancel(r1_tok)
      match rx.recv(ref sc) {
        .ok(v) { v }
        .err(e) { assert e.code == 125; -1 }
      }
    }) else panic("spawn r1")
    let hr2 = f.spawn_int(fn(fr2: Fiber) async io -> Int {
      let v = rx.recv(ref fr2) else panic("r2 recv")
      v
    }) else panic("spawn r2")
    let _ = f.sleep_ms(5u64) else panic("wait r1 r2")
    let _ = tx.send(ref f, 99) else panic("send 99")
    r1_cancel.cancel()
    let vr1 = hr1.join(ref f) else panic("join r1")
    let vr2 = hr2.join(ref f) else panic("join r2")
    assert (vr1 == -1 && vr2 == 99) || (vr1 == 99 && vr2 == -1)

    // #7: Repeated timed-out waits on Watch, Broadcast, AsyncChannel leak 0 waiters
    let (wtx, wrx) = watch_channel.[Int](1)
    let (btx, brx) = broadcast_channel.[Int](4usize) else panic("b7")
    let (ctx, crx) = async_channel.[Int](1usize) else panic("c7")
    var k: Int = 0
    while k < 2000 {
      let _ = timeout_ms(ref f, 1u64, fn(ft: Fiber) async io fails IoError -> Int {
        wrx.changed(ref ft)?
        1
      })
      let ft_b = f.with_timeout_ms(1u64)
      let _ = brx.recv(ref ft_b)
      let _ = timeout_ms(ref f, 1u64, fn(ft: Fiber) async io fails IoError -> Int {
        crx.recv(ref ft)?
      })
      k += 1
    }
    let _ = wtx
    let _ = btx
    let _ = ctx

    // #8: Dropping last BroadcastSender wakes blocked BroadcastReceiver with .closed!
    let br_ch: SyncChannel[fibers.BroadcastReceiver[Int]] = SyncChannel.new(1usize)
    let b8_ready = AtomicInt.new(0)
    var hb8_opt: Option[fibers.JoinHandle[Int]] = Option.none
    if true {
      let (btx8, brx8) = broadcast_channel.[Int](4usize) else panic("b8")
      assert br_ch.try_send(brx8)
      let hb8 = f.spawn_int(fn(fb: Fiber) async io -> Int {
        let my_r = match br_ch.try_recv() {
          .some(r) { r }
          .none { panic("no br8") }
        }
        b8_ready.store(1)
        match my_r.recv(ref fb) {
          .err(.closed) { 88 }
          _ { panic("expected closed on sender drop") }
        }
      }) else panic("spawn b8")
      hb8_opt = Option.some(hb8)
      let _ = f.sleep_ms(5u64) else panic("sleep b8")
      assert b8_ready.load() == 1
      let _ = btx8
    }
    // btx8 is now dropped at the end of `if true`, closing the channel and waking hb8!
    match hb8_opt {
      .some(hb8) {
        let b8v = hb8.join(ref f) else panic("join b8")
        assert b8v == 88
      }
      .none { panic("missing hb8") }
    }
    1
  }) else panic("det_sync block_on")
  assert ok == 1
  println("AUDIT_SYNC_OK")
}

fn test_cancel_hooks_and_abort_and_uring_cancel() io -> Unit {
  // #9: CancelToken.register_wake_hook fires AT MOST ONCE across repeated & parent+child cancel()
  let root = CancelSource.new()
  let child = root.child()
  let ctok = child.token()
  let calls = AtomicInt.new(0)
  let wid = ctok.register_wake_hook(fn() io -> Unit {
    let _ = calls.fetch_add(1)
  })
  assert wid != 0u64
  root.cancel()
  root.cancel()
  child.cancel()
  ctok.unregister_wake_hook(wid)
  assert calls.load() == 1

  // #10: Expired CancelToken after is_cancelled() still reports 110 (ETIMEDOUT), NOT 125!
  let rt = Runtime.with_workers(2usize) else panic("rt_audit")
  let ok = rt.block_on(fn(f: Fiber) async io -> Int {
    let esrc = CancelSource.with_timeout_ms(5u64)
    let etok = esrc.token()
    let _ = f.sleep_ms(20u64) else panic("wait expiry")
    assert etok.is_cancelled()
    assert !etok.is_flag_cancelled()
    let ef = f.with_cancel(etok)
    match ef.sleep_ms(5000u64) {
      .ok(_) { panic("expected expiry timeout") }
      .err(e) { assert e.code == 110 }
    }

    // #12: Under io_uring, timed-out readable(fd) must NOT cancel another concurrent readable(fd)
    if std.uring.uring_supported() {
      let ev = EventFd.new(0u32) else panic("efd")
      let efd = ev.as_raw_fd()
      let h_surv = f.spawn_on_int(0usize, fn(fs: Fiber) async io -> Int {
        let mask = fs.readable(efd) else panic("surviving readable killed!")
        to_int(mask)
      }) else panic("spawn surv")
      let h_to = f.spawn_on_int(0usize, fn(ft: Fiber) async io -> Int {
        match timeout_ms(ref ft, 15u64, fn(fx: Fiber) async io fails IoError -> Int {
          let _ = fx.readable(efd)?
          1
        }) {
          .ok(_) { 0 }
          .err(e) { assert e.code == 110; 110 }
        }
      }) else panic("spawn to")
      let r_to = h_to.join(ref f) else panic("join to")
      assert r_to == 110
      let _ = f.sleep_ms(10u64) else panic("sleep before signal")
      let _ = ev.signal(1u64) else panic("signal efd")
      let r_surv = h_surv.join(ref f) else panic("join surv")
      assert r_surv > 0
    }
    1
  }) else panic("rt_audit block_on")
  assert ok == 1

  // #11b: JoinHandle.abort() inside select2 + RuntimeHandle.cancel_all()
  let rt_c = Runtime.with_workers(2usize) else panic("rt_c")
  let h_sel = rt_c.spawn_fallible_int(fn(f: Fiber) async io fails IoError -> Int {
    let _ = select2(
      ref f,
      fn(fl: Fiber) async io fails IoError -> Int { fl.sleep_ms(30000u64)?; 1 },
      fn(fr: Fiber) async io fails IoError -> Int { fr.sleep_ms(30000u64)?; 2 }
    )?
    0
  })
  sleep_ms(15u64)
  h_sel.abort()
  match h_sel.join_blocking() {
    .ok(_) { panic("aborted select2 should fail") }
    .err(e) { assert e.code == 125 }
  }

  let h_all = rt_c.spawn_fallible_int(fn(f: Fiber) async io fails IoError -> Int {
    f.sleep_ms(30000u64)?
    0
  })
  sleep_ms(15u64)
  rt_c.handle().cancel_all()
  match h_all.join_blocking() {
    .ok(_) { panic("cancel_all task should fail") }
    .err(e) { assert e.code == 125 }
  }

  // Round-2 #1: cancel_all() MUST NOT corrupt idle_slots (Case A max_idle=64 & Case B max_idle=1)
  var ci: Int = 0
  while ci < 2 {
    var cfg_ca = RuntimeConfig.with_workers(1usize)
    cfg_ca.max_idle_fibers = if ci == 0 { 64usize } else { 1usize }
    cfg_ca.backend = if ci == 0 { IoBackend.auto } else { IoBackend.epoll }
    let rt_ca = Runtime.with_config(cfg_ca) else panic("rt_ca")
    // Prime idle_slots with 1 completed task
    let h0 = rt_ca.spawn_on_int(0usize, fn(_f: Fiber) async io -> Int { 7 })
    let r0 = h0.join_blocking() else panic("h0")
    assert r0 == 7
    sleep_ms(5u64)
    // Call cancel_all() repeatedly while idle runner is parked in idle_slots!
    rt_ca.handle().cancel_all()
    sleep_ms(5u64)
    rt_ca.handle().cancel_all()
    sleep_ms(5u64)
    // Now spawn 2 concurrent tasks on worker 0: both MUST complete (no duplicate/freed idle slot hang!)
    let ha = rt_ca.spawn_on_int(0usize, fn(f: Fiber) async io -> Int {
      let _ = f.sleep_ms(5u64)
      101
    })
    let hb = rt_ca.spawn_on_int(0usize, fn(f: Fiber) async io -> Int {
      let _ = f.sleep_ms(5u64)
      202
    })
    let ra = ha.join_blocking() else panic("ha after cancel_all")
    let rb = hb.join_blocking() else panic("hb after cancel_all")
    assert ra == 101 && rb == 202
    ci += 1
  }

  // Round-2 #2: io_uring cancel starvation under full ring saturation (ring_entries=64, 130 idle EventFds)
  if std.uring.uring_supported() {
    var cfg_sat = RuntimeConfig.with_backend(1usize, IoBackend.io_uring)
    cfg_sat.ring_entries = 64usize
    let rt_sat = Runtime.with_config(cfg_sat) else panic("rt_sat")
    let sat_ok = rt_sat.block_on(fn(f: Fiber) async io -> Int {
      var hs: List[fibers.JoinHandle[Int]] = List.with_capacity(130usize)
      var k: USize = 0usize
      while k < 130usize {
        let h = f.spawn_on_int(0usize, fn(fw: Fiber) async io -> Int {
          let ev = EventFd.new(0u32) else panic("sat efd")
          let efd = ev.as_raw_fd()
          match timeout_ms(ref fw, 30u64, fn(ft: Fiber) async io fails IoError -> Int {
            let _ = ft.readable(efd)?
            0
          }) {
            .ok(_) { 0 }
            .err(e) { assert e.code == 110; 1 }
          }
        }) else panic("spawn sat")
        (inout hs).push(h)
        k += 1usize
      }
      k = 0usize
      while k < hs.len() {
        let r = hs[k].join(ref f) else panic("join sat")
        assert r == 1
        k += 1usize
      }
      // Ring MUST NOT be wedged: an already-signaled EventFd(1) readable() completes immediately!
      let ev_ok = EventFd.new(1u32) else panic("ev_ok")
      let fd_ok = ev_ok.as_raw_fd()
      let mask = timeout_ms(ref f, 500u64, fn(ft: Fiber) async io fails IoError -> U32 {
        ft.readable(fd_ok)?
      }) else panic("ring wedged after saturation cancels!")
      assert mask > 0u32
      1
    }) else panic("sat block_on")
    assert sat_ok == 1
  }
  println("AUDIT_CANCEL_URING_OK")
}

fn main() io {
  test_wheel_cascades_and_overflow()
  test_sync_edge_cases()
  test_cancel_hooks_and_abort_and_uring_cancel()
  println("ALL_AUDIT_REPROS_OK")
}
'''

UNSOUND_THREAD_CAPTURE_SRC = r'''module bad_cap.main

@forbid(unsafe)

use std.thread (Thread)

fn main() async io {
  let ch = Channel.new.[Int](4)
  let t = Thread.start_async_io(fn() async io -> Int {
    ch.send(1)
    0
  })
  let _ = t.join()
}
'''


def test_adversarial_audit_reproducers(compiler: Path, tmp: Path) -> None:
    print("\n[7/7] Adversarial audit regressions (wheel cascades/overflow/U64.max, sync races, cancel_all/abort, io_uring cancel, Send soundness)...")
    test_src = AUDIT_REPRO_SRC.replace("fn main() io {", 'test "audit_repros_zero_leaks" {').replace(
        "module audit_repro.main", "module audit_repro.leak_test"
    )
    pkg = make_pkg(tmp, "audit_repro", AUDIT_REPRO_SRC, forbid_unsafe=True, extra_test_src=test_src)
    exe = build_pkg(compiler, pkg, tmp / "audit_repro_bin", "--release")
    out = subprocess.check_output([str(exe)], text=True, timeout=30)
    assert "ALL_AUDIT_REPROS_OK" in out, out
    print("  runtime/wheel/sync/uring/cancel audit repros:", " | ".join(out.strip().splitlines()))

    res_leak = subprocess.run(
        [str(compiler), "test", str(pkg), "--check-leaks", "--human"],
        capture_output=True, text=True, timeout=60,
    )
    assert res_leak.returncode == 0, f"audit --check-leaks failed:\n{res_leak.stdout}\n{res_leak.stderr}"
    print("  audit repros --check-leaks: PASS (0 leaked allocations)")

    # Verify #14: capturing single-threaded Channel or nested Mutex across Thread.start_async_io is rejected (E1205)
    bad_pkg = make_pkg(tmp, "bad_cap", UNSOUND_THREAD_CAPTURE_SRC, forbid_unsafe=True)
    res = subprocess.run(
        [str(compiler), "check", str(bad_pkg), "--human"],
        capture_output=True, text=True, timeout=30,
    )
    assert res.returncode != 0 and "E1205" in (res.stdout + res.stderr), (res.returncode, res.stdout, res.stderr)
    bad_mtx = (
        "module bad_mtx.main\n@forbid(unsafe)\nuse std.thread (Thread)\n"
        "struct Wrap { m: Mutex[Int] }\nfn main() async io {\n"
        "  let w = Wrap(m: Mutex.new.[Int](0))\n"
        "  let t = Thread.start_async_io(fn() async io -> Int { w.m.lock(); w.m.unlock(); 0 })\n"
        "  let _ = t.join()\n}\n"
    )
    bad_mtx_pkg = make_pkg(tmp, "bad_mtx", bad_mtx, forbid_unsafe=True)
    res2 = subprocess.run(
        [str(compiler), "check", str(bad_mtx_pkg), "--human"],
        capture_output=True, text=True, timeout=30,
    )
    assert res2.returncode != 0 and "E1205" in (res2.stdout + res2.stderr), (res2.returncode, res2.stdout, res2.stderr)
    print("  compiler Send soundness (Channel & nested Mutex capture in Thread.start_async_io -> E1205): PASS")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, default=ROOT / "build/sweat-stage2")
    args = parser.parse_args()
    compiler = args.compiler.resolve()
    assert compiler.exists(), f"compiler not found: {compiler}"
    nofile = resource.getrlimit(resource.RLIMIT_NOFILE)[0]
    assert nofile >= 4096, f"RLIMIT_NOFILE too low: {nofile}"
    qemu = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")

    with tempfile.TemporaryDirectory(prefix="sweat-async-rt-") as td:
        tmp = Path(td)
        test_multithread_scope_and_stack_pool(compiler, tmp, qemu)
        pp = test_sync_combinators_and_cancel_and_blocking(compiler, tmp, qemu)
        test_deterministic_seeded_replay(compiler, tmp)
        test_io_uring_and_epoll_fallback_parity(compiler, tmp)
        b100k = test_100k_concurrent_sleeping_tasks(compiler, tmp)
        bhttp = test_multicore_tcp_http_scaling(compiler, tmp)
        test_adversarial_audit_reproducers(compiler, tmp)

    print("\n=== ALL MULTI-CORE ASYNC FIBER RUNTIME TESTS & BENCHMARKS PASSED ===")
    print(f"  100k sleeping tasks: {b100k['wall_ms']} ms, {b100k['kib_per_task']:.2f} KiB/task, {b100k['fd_count']} FDs")
    print(f"  HTTP/1.1 1,000 clients: 1 core={bhttp['rps_1']:,} req/s vs {bhttp['cores']} cores={bhttp['rps_n']:,} req/s ({bhttp['speedup']:.2f}x)")
    print(f"  AsyncChannel ping-pong: same-core={pp['same_core_rt_ns']} ns/RT, cross-core={pp['cross_core_rt_ns']} ns/RT")


if __name__ == "__main__":
    main()
