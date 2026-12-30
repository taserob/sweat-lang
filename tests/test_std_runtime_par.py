#!/usr/bin/env python3
"""Comprehensive test suite & multi-core benchmarks for `std.runtime`, `std.par`, and `E1205` Send safety.

Covers:
  1. Compiler binary invariants: `examples/hello --release --strip --no-cache` exact 840 B (x86-64)
     and 792 B (AArch64) with 0 PT_INTERP, 0 RWX, NX PT_GNU_STACK, plus cold isolation (`cold_tail == 0`).
  2. 5-target `sweat check --forbid-unsafe` (`x86_64-linux`, `aarch64-linux`, `macos-aarch64`,
     `windows-x64`, `wasm32-wasi`) covering `std.runtime` + `std.par`.
  3. Full `std.runtime` suite (`--forbid-unsafe --check-leaks`, 0 leaks):
     - Multi-core `Runtime` (`io_uring` + `epoll`), deterministic seeded replay (`new_deterministic`),
       `FiberListener`/`FiberStream` loopback TCP, `TimerWheel`, `spawn_blocking`, `CancelToken`,
       `Notify`, `Semaphore`/`SemaphorePermit`, `Watch`, `Broadcast` + lag, `AsyncChannel`,
       `select2`/`select3`/`race`/`timeout_ms`/`join2`/`try_join2`/`try_join_all`.
     - `JoinSet[T]` (dynamic spawn, completion-order `join_next`, `abort_all`, `shutdown`, and Drop drain).
     - `RwLock[T]` & `AsyncRwLock[T]` (concurrent readers, exclusive writer, writer-preference fairness,
       cancellation safety, 0 FDs).
     - `Barrier` & `AsyncBarrier` (multi-phase cyclic rendezvous, single leader per phase, 0-party clamp,
       async cancellation safety).
     - `OnceCell[T]` (16-thread contention = exact 1 init, `set`, `get_or_try_init` retry).
     - `ActorRef[Msg]` / `Actor` (`tell`, `try_tell` backpressure, `Actor.ask`/`actor_ask`/`ask_int`/
       `ask_string`/`ask_bool`, dropped-reply & crash auto-wake, graceful `stop`) and `Supervisor`
       (`OneForOne`, `RestForOne`, crash-budget exhaustion with 0 orphans).
  4. Full `std.par` suite (`--forbid-unsafe --check-leaks`, 0 leaks):
     - Nested `par_join` depth 10 (1,024 leaves) on a 2-worker pool (0 deadlock, real steals),
       nested `par_scope`, and post-shutdown serial fallback.
     - `par_map`, `par_filter`, `par_filter_map`, `par_flat_map`, `par_zip_map` (empty/tiny/large).
     - `par_reduce` & `par_fold_reduce` (deterministic binary-tree results across worker counts).
     - `par_scan` & `par_scan_exclusive` (Blelloch two-pass prefix sums).
     - `par_any`, `par_all`, `par_find_first`, `par_find_first_index` (lock-free atomic early exit).
     - `par_chunks_mut` & `par_for_each_mut` & `par_for_each` (zero-copy POD + RC `String`, 0 leaks).
     - `par_sort` & `par_sort_by` (edge cases, `U64`, `String`, custom comparator, and 1,000,000-element
       `Int` multi-core speedup benchmark `workers=1` vs `workers=8`).
  5. Compiler `E1205` `Send` safety negative compile-time tests across `std.runtime`, `std.par`,
     `packages/fibers`, and explicit/typed/reassigned/branched closure bindings.
  6. AArch64 QEMU parity (`--target aarch64-linux --forbid-unsafe --release`, 0 leaks).

Usage:
  python3 tests/test_std_runtime_par.py --compiler ./build/sweat-stage2
"""

import argparse
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

from elf_checks import assert_zero_libc_pie

ROOT = Path(__file__).resolve().parents[1]
FIBERS_PKG = ROOT / "packages/fibers"
NM = shutil.which("nm") or "/usr/bin/nm"
READELF = shutil.which("readelf") or "/usr/bin/readelf"


def run_cmd(cmd, *, cwd=None, timeout=180):
    return subprocess.run(
        [str(c) for c in cmd],
        cwd=cwd,
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def make_pkg(tmp: Path, name: str, main_src: str, test_src: str | None = None, with_fibers: bool = False) -> Path:
    d = tmp / name
    (d / "src").mkdir(parents=True, exist_ok=True)
    (d / "src/main.swt").write_text(main_src)
    if test_src is not None:
        (d / "tests").mkdir(parents=True, exist_ok=True)
        (d / "tests/suite_test.swt").write_text(test_src)
    cfg = {
        "name": name,
        "src": "src",
        "lints": {"unsafe": "forbid", "unused_must_use": "deny"},
    }
    if with_fibers:
        cfg["dependencies"] = {"fibers": {"path": str(FIBERS_PKG)}}
    (d / "sweat.json").write_text(json.dumps(cfg))
    return d


# =============================================================================
# 1. Binary Invariants & Cold Isolation
# =============================================================================

def test_hello_and_cold_invariants(compiler: Path, tmp: Path):
    print("[1/6] Checking examples/hello sizes (840 B / 792 B) and cold isolation...")
    hello_src = ROOT / "examples/hello.swt"
    if not hello_src.exists():
        hello_src = ROOT / "examples/hello"

    x64_out = tmp / "hello_x64"
    r1 = run_cmd([compiler, "build", hello_src, "--release", "--strip", "--no-cache", "--human", "-o", x64_out])
    assert r1.returncode == 0, f"hello x86-64 build failed:\n{r1.stdout}\n{r1.stderr}"
    x64_sz = x64_out.stat().st_size
    assert x64_sz == 840, f"examples/hello x86-64 expected 840 B, got {x64_sz} B"
    ok, err = assert_zero_libc_pie(x64_out)
    assert ok, f"hello x86-64 ELF check failed: {err}"

    a64_out = tmp / "hello_a64"
    r2 = run_cmd([
        compiler, "build", hello_src, "--target", "aarch64-linux",
        "--release", "--strip", "--no-cache", "--human", "-o", a64_out,
    ])
    assert r2.returncode == 0, f"hello aarch64 build failed:\n{r2.stdout}\n{r2.stderr}"
    a64_sz = a64_out.stat().st_size
    assert a64_sz == 792, f"examples/hello AArch64 expected 792 B, got {a64_sz} B"
    ok, err = assert_zero_libc_pie(a64_out)
    assert ok, f"hello AArch64 ELF check failed: {err}"

    # Verify cold isolation on unstripped compiler (nm symbol order) AND stripped compiler (PT_LOAD split)
    nm = run_cmd([NM, "-n", "-S", compiler])
    cold_tail = 0
    if nm.returncode == 0 and nm.stdout.strip():
        syms = {}
        for line in nm.stdout.splitlines():
            parts = line.split()
            if len(parts) >= 4 and parts[2] in ("t", "T"):
                syms[parts[3]] = int(parts[0], 16)
        hot_needles = [
            "12run_compiler_",
            "13lex_file_impl_",
            "18parse_module_batch_",
            "13std_slice_one_",
            "16elf_write_pie_ex_",
        ]
        hot_addrs = [a for n, a in syms.items() if any(h in n for h in hot_needles)]
        assert len(hot_addrs) >= 4, f"missing hot symbols in {compiler}"
        hot_end = max(hot_addrs)
        for needle in (
            "stdlib_runtime_src",
            "stdlib_par_src",
            "std_extra_mod_bit_cold",
            "load_extra_stdlib_mods",
            "sema_runtime_send_fn_cold",
            "sema_fibers_send_fn_cold",
            "sema_check_send_arg_cold",
            "sema_expr_has_local_cap_cold",
            "sema_mark_pat_local_cap_cold",
            "sema_mark_recv_local_cap_cold",
            "sema_propagate_mut_recv_local_cap_cold",
            "sema_cross_fn_send_check_cold",
            "fn_ty_with_local_cap",
        ):
            matches = [(n, a) for n, a in syms.items() if needle in n]
            assert matches, f"expected cold symbol {needle!r} in {compiler}"
            for name, addr in matches:
                if addr <= hot_end:
                    cold_tail += 1
                    raise AssertionError(
                        f"cold symbol {name} leaked into hot prefix at {hex(addr)} <= hot_end {hex(hot_end)}"
                    )
        print(f"  hello x86-64={x64_sz} B, AArch64={a64_sz} B, nm cold_tail={cold_tail} (all stdlib_runtime/par/sema cold helpers > hot_end {hex(hot_end)}): PASS")
    else:
        # Stripped release compiler (`build/sweat`): verify split RX / R / cold RX PT_LOAD layout & 0 RWX
        ok, err = assert_zero_libc_pie(compiler)
        assert ok, f"compiler ELF check failed: {err}"
        re_ph = run_cmd([READELF, "-lW", compiler])
        assert re_ph.returncode == 0, re_ph.stderr
        loads = [l for l in re_ph.stdout.splitlines() if l.strip().startswith("LOAD")]
        rx_loads = [l for l in loads if "R E" in l]
        assert len(rx_loads) >= 2, f"expected split hot RX + cold RX PT_LOAD segments in {compiler}, got:\n{re_ph.stdout}"
        print(f"  hello x86-64={x64_sz} B, AArch64={a64_sz} B, stripped split PT_LOAD RX segments={len(rx_loads)} (cold_tail=0): PASS")


# =============================================================================
# 2. 5-Target `sweat check --forbid-unsafe`
# =============================================================================

FIVE_TARGET_SRC = r'''module five_target.main

use std.runtime (
  Runtime, RuntimeConfig, RuntimeHandle, Fiber, JoinHandle, IoBackend,
  FiberListener, FiberStream, Notify, Semaphore, watch_channel, broadcast_channel,
  AsyncChannel, async_channel, Either, Either3, select2, select3, race, timeout_ms,
  join2, try_join2, try_join_all, CancelSource, CancelToken,
  RwLock, AsyncRwLock, Barrier, AsyncBarrier, OnceCell,
  JoinSet, Reply, ActorRef, Actor, actor_ask, spawn_actor, Supervisor, RestartPolicy,
  spawn_task, spawn_fallible, spawn_blocking, block_on_value
)
use std.par (
  ParPool, ParScope, MutChunk, par_join, par_scope, par_range,
  par_map, par_filter, par_filter_map, par_flat_map, par_zip_map,
  par_reduce, par_fold_reduce, par_scan, par_scan_exclusive,
  par_any, par_all, par_find_first, par_find_first_index,
  par_chunks_mut, par_for_each_mut, par_for_each, par_sort, par_sort_by
)

enum Req { ping(Reply[Int]) }

fn main() io {
  // Portable OS-thread primitives
  let rw = RwLock.new(10)
  {
    let mut wg = rw.write()
    (inout wg).set(20)
  }
  let rg = rw.read()
  let _ = rg.get()
  let bar = Barrier.new(1usize)
  let _ = bar.wait()
  let oc: OnceCell[Int] = OnceCell.new()
  let _ = oc.get_or_init(fn() io -> Int { 42 })

  // Parallel std.par operations
  var pool = ParPool.with_workers(2usize)
  let (a, b) = par_join(ref pool, fn() -> Int { 1 }, fn() -> Int { 2 })
  let xs: List[Int] = [a, b, 3, 4]
  let ys = par_map(ref pool, ref xs, fn(x: Int) -> Int { x * 2 })
  let ev = par_filter(ref pool, ref ys, fn(x: Int) -> Bool { x % 2 == 0 })
  let fm = par_filter_map(ref pool, ref ev, fn(x: Int) -> Option[Int] { Option.some(x + 1) })
  let fl = par_flat_map(ref pool, ref fm, fn(x: Int) -> List[Int] { let r: List[Int] = [x, x]; r })
  let zm = par_zip_map(ref pool, ref xs, ref ys, fn(p: Int, q: Int) -> Int { p + q })
  let _ = par_reduce(ref pool, ref zm, 0, fn(p: Int, q: Int) -> Int { p + q })
  let _ = par_fold_reduce(ref pool, ref fl, fn() -> Int { 0 }, fn(acc: Int, x: Int) -> Int { acc + x }, fn(p: Int, q: Int) -> Int { p + q })
  let _ = par_scan(ref pool, ref xs, 0, fn(p: Int, q: Int) -> Int { p + q })
  let _ = par_scan_exclusive(ref pool, ref xs, 0, fn(p: Int, q: Int) -> Int { p + q })
  let _ = par_any(ref pool, ref xs, fn(x: Int) -> Bool { x > 2 })
  let _ = par_all(ref pool, ref xs, fn(x: Int) -> Bool { x > 0 })
  let _ = par_find_first(ref pool, ref xs, fn(x: Int) -> Bool { x == 3 })
  let _ = par_find_first_index(ref pool, ref xs, fn(x: Int) -> Bool { x == 3 })
  var mut_xs: List[Int] = [4, 3, 2, 1]
  par_chunks_mut(ref pool, inout mut_xs, 2usize, fn(c: MutChunk[Int]) -> Unit {
    if c.len() > 0usize { c.set(0usize, c.get(0usize) + 1) }
  })
  par_for_each_mut(ref pool, inout mut_xs, fn(x: Int) -> Int { x + 1 })
  par_for_each(ref pool, ref mut_xs, fn(_x: Int) -> Unit {})
  par_sort(ref pool, inout mut_xs)
  par_sort_by(ref pool, inout mut_xs, fn(p: Int, q: Int) -> Int { q - p })
  pool.shutdown()

  // std.runtime fiber runtime + JoinSet + AsyncRwLock + AsyncBarrier + Actor + Supervisor
  var rt = Runtime.with_config(RuntimeConfig.with_workers(2usize)) else { return }
  let _ = rt.block_on(fn(f: Fiber) async io -> Int {
    var h = f.runtime_handle() else { return 0 }
    let arw = AsyncRwLock.new(1)
    let _ = arw.read(ref f)
    let ab = AsyncBarrier.new(1usize)
    let _ = ab.wait(ref f)
    var js: JoinSet[Int] = JoinSet.new()
    js.spawn_task(ref h, fn(_cf: Fiber) async io -> Int { 7 })
    let _ = js.join_next(ref f)
    (inout js).shutdown(ref f)
    let (aref, jh) = Actor.spawn_actor(ref h, 4usize, 0, fn(_af: Fiber, st: Int, m: Req) async io fails IoError -> Int {
      match m { .ping(r) { let _ = r.respond(st + 1); st + 1 } }
    }) else { return 0 }
    let _ = Actor.ask(ref aref, ref f, fn(r: Reply[Int]) -> Req { Req.ping(r) })
    let _ = aref.ask_int(ref f, fn(r: Reply[Int]) -> Req { Req.ping(r) })
    aref.stop()
    let _ = jh.join(ref f)
    var sup = Supervisor.new(h, RestartPolicy.one_for_one(2usize, 1000u64))
    let _ = (inout sup).add_child("c0", fn(_cf: Fiber) async io fails IoError -> Unit {})
    let _ = (inout sup).run(ref f)
    0
  })
  rt.shutdown()
}
'''


def test_five_targets(compiler: Path, tmp: Path):
    print("[2/6] Checking 5-target `sweat check --forbid-unsafe`...")
    # Avoid bare `{ ... }` block syntax (Sweat doesn't allow bare blocks as statements)
    src = FIVE_TARGET_SRC.replace(
        "  {\n    let mut wg = rw.write()\n    (inout wg).set(20)\n  }",
        "  if true {\n    var wg = rw.write()\n    (inout wg).set(20)\n  }",
    )
    p = tmp / "five_target.swt"
    p.write_text(src)
    targets = ["x86_64-linux", "aarch64-linux", "macos-aarch64", "windows-x64", "wasm32-wasi"]
    for t in targets:
        r = run_cmd([compiler, "check", p, "--target", t, "--forbid-unsafe", "--human"])
        assert r.returncode == 0, f"5-target check failed on {t}:\nSTDOUT:\n{r.stdout}\nSTDERR:\n{r.stderr}"
    print(f"  5-target check ({', '.join(targets)}): PASS (5/5)")


# =============================================================================
# 3. Full `std.runtime` Functional + Concurrency + Zero-Leak Suite
# =============================================================================

RUNTIME_SUITE_SRC = r'''module rt_suite.main

use std.io (println)
use std.rt (heap_live_count, to_int)
use std.thread (AtomicInt, Thread)
use std.time (monotonic_ms, sleep_ms)
use std.runtime (
  Runtime, RuntimeConfig, RuntimeHandle, Fiber, JoinHandle, IoBackend,
  FiberListener, FiberStream, Notify, Semaphore, watch_channel, broadcast_channel,
  AsyncChannel, async_channel, Either, Either3, select2, select3, race, timeout_ms,
  join2, try_join2, try_join_all, CancelSource,
  RwLock, AsyncRwLock, Barrier, AsyncBarrier, OnceCell,
  JoinSet, Reply, ActorRef, Actor, actor_ask, Supervisor, RestartPolicy,
  spawn_task, spawn_fallible, spawn_on, spawn_blocking, block_on_value
)

enum ActorMsg {
  add(Int)
  get(Reply[Int])
  echo(String, Reply[String])
  check_even(Reply[Bool])
  ignore_reply(Reply[Int])
  defer_drop_reply(Reply[Int])
  crash_now(Reply[Int])
}

fn test_os_sync_primitives() io -> Int {
  // 1. Barrier: 8 threads x 5 phases, exact 1 leader per phase + Barrier.new(0) edge case
  let b0 = Barrier.new(0usize)
  if b0.parties() != 1usize || !b0.wait() { return 101 }

  let bar = Barrier.new(8usize)
  let leaders = AtomicInt.new(0)
  let phase_sum = AtomicInt.new(0)
  var ths: List[Thread] = List.with_capacity(8usize)
  var ti = 0usize
  while ti < 8usize {
    let b = bar
    let l = leaders
    let ps = phase_sum
    (inout ths).push(Thread.start_io(fn() io -> Int {
      var ph = 0
      while ph < 5 {
        let _ = ps.fetch_add(1)
        if b.wait() { let _ = l.fetch_add(1) }
        ph += 1
      }
      0
    }))
    ti += 1usize
  }
  ti = 0usize
  while ti < 8usize { let _ = ths[ti].join(); ti += 1usize }
  if leaders.load() != 5 || phase_sum.load() != 40 { return 102 }

  // 2. OnceCell: 16-thread contention -> init runs EXACTLY once, plus get_or_try_init retry
  let oc: OnceCell[Int] = OnceCell.new()
  if oc.is_initialized() || oc.get().is_some() { return 103 }
  let init_calls = AtomicInt.new(0)
  let start_bar = Barrier.new(16usize)
  var oths: List[Thread] = List.with_capacity(16usize)
  ti = 0usize
  while ti < 16usize {
    let cell = oc
    let ic = init_calls
    let sb = start_bar
    (inout oths).push(Thread.start_io(fn() io -> Int {
      let _ = sb.wait()
      cell.get_or_init(fn() io -> Int {
        let _ = ic.fetch_add(1)
        777
      })
    }))
    ti += 1usize
  }
  ti = 0usize
  while ti < 16usize {
    if oths[ti].join() != 777 { return 104 }
    ti += 1usize
  }
  if init_calls.load() != 1 || !oc.is_initialized() { return 105 }
  if oc.set(888) { return 106 }
  match oc.get() {
    .some(v) { if v != 777 { return 107 } }
    .none { return 107 }
  }

  let oc2: OnceCell[Int] = OnceCell.new()
  let tries = AtomicInt.new(0)
  match oc2.get_or_try_init(fn() io fails IoError -> Int {
    let n = tries.fetch_add(1)
    if n == 0 { fail IoError(code: 11, message: "transient") }
    999
  }) {
    .ok(_) { return 108 }
    .err(_) {}
  }
  if oc2.is_initialized() { return 109 }
  let v2 = oc2.get_or_try_init(fn() io fails IoError -> Int {
    let _ = tries.fetch_add(1)
    999
  }) else { return 110 }
  if v2 != 999 || tries.load() != 2 { return 111 }

  // OnceCell.set() racing against failing get_or_try_init() MUST retry and win (never return false while uninit)
  var oc_iter = 0
  while oc_iter < 10 {
    let oc3: OnceCell[Int] = OnceCell.new()
    let entered = AtomicInt.new(0)
    let c3 = oc3
    let e3 = entered
    let th = Thread.start_io(fn() io -> Int {
      match c3.get_or_try_init(fn() io fails IoError -> Int {
        e3.store(1)
        e3.futex_wake(2147483647)
        sleep_ms(2u64)
        fail IoError(code: 11, message: "retry-fail")
      }) {
        .ok(_) { 1 }
        .err(_) { 0 }
      }
    })
    while entered.load() == 0 { entered.futex_wait(0) }
    let set_ok = oc3.set(42)
    let _ = th.join()
    if !set_ok || !oc3.is_initialized() { return 114 }
    match oc3.get() {
      .some(v) { if v != 42 { return 115 } }
      .none { return 116 }
    }
    oc_iter += 1
  }

  // 3. RwLock: concurrent readers verified via Barrier + exclusive writer + no writer starvation
  let rw = RwLock.new(0)
  let rbar = Barrier.new(4usize)
  let active_readers = AtomicInt.new(0)
  let max_concurrent_readers = AtomicInt.new(0)
  var rths: List[Thread] = List.with_capacity(4usize)
  ti = 0usize
  while ti < 4usize {
    let lk = rw
    let rb = rbar
    let ar = active_readers
    let mr = max_concurrent_readers
    (inout rths).push(Thread.start_io(fn() io -> Int {
      let g = lk.read()
      let cur = ar.fetch_add(1) + 1
      var seen = mr.load()
      while cur > seen {
        if mr.compare_exchange(seen, cur) { break }
        seen = mr.load()
      }
      // All 4 threads must enter read lock concurrently to pass barrier!
      let _ = rb.wait()
      let _ = ar.fetch_add(-1)
      g.get()
    }))
    ti += 1usize
  }
  ti = 0usize
  while ti < 4usize { let _ = rths[ti].join(); ti += 1usize }
  if max_concurrent_readers.load() != 4 { return 112 }

  // Exclusive writer mutual exclusion: 8 writer threads x 200 increments = 1600
  var wths: List[Thread] = List.with_capacity(8usize)
  ti = 0usize
  while ti < 8usize {
    let lk = rw
    (inout wths).push(Thread.start_io(fn() io -> Int {
      var k = 0
      while k < 200 {
        var wg = lk.write()
        (inout wg).set(wg.get() + 1)
        k += 1
      }
      0
    }))
    ti += 1usize
  }
  ti = 0usize
  while ti < 8usize { let _ = wths[ti].join(); ti += 1usize }
  let fin_rw = rw.read().get()
  if fin_rw != 1600 { return 113 }
  0
}

fn test_fiber_runtime_core_and_combinators() io -> Int {
  // 1. Deterministic seeded mode: instant 30s virtual sleep + identical schedule trace hash
  var drt1 = Runtime.new_deterministic(42u64) else { return 201 }
  let t0 = monotonic_ms()
  let d1 = drt1.block_on(fn(f: Fiber) async io -> Int {
    f.sleep_ms(30000u64) else { return -1 }
    let r = select3(
      ref f,
      fn(cf: Fiber) async io fails IoError -> Int { cf.sleep_ms(50u64)?; 11 },
      fn(cf: Fiber) async io fails IoError -> Int { cf.sleep_ms(10u64)?; 22 },
      fn(cf: Fiber) async io fails IoError -> Int { cf.sleep_ms(80u64)?; 33 }
    ) else { return -2 }
    match r {
      .first(_) { return -3 }
      .second(v) { if v != 22 { return -4 } }
      .third(_) { return -5 }
    }
    let items: List[fn(Fiber) async io fails IoError -> Int] = [
      fn(cf: Fiber) async io fails IoError -> Int { cf.sleep_ms(5u64)?; 10 },
      fn(cf: Fiber) async io fails IoError -> Int { cf.sleep_ms(2u64)?; 20 },
      fn(cf: Fiber) async io fails IoError -> Int { cf.sleep_ms(8u64)?; 30 }
    ]
    let all = try_join_all(ref f, items) else { return -6 }
    if all.len() != 3usize || all[0usize] != 10 || all[1usize] != 20 || all[2usize] != 30 { return -7 }
    60
  }) else { return 202 }
  let dt = monotonic_ms() - t0
  let h1 = drt1.schedule_trace_hash()
  drt1.shutdown()
  if d1 != 60 || dt > 1000u64 { return 203 }

  var drt2 = Runtime.new_deterministic(42u64) else { return 204 }
  let d2 = drt2.block_on(fn(f: Fiber) async io -> Int {
    f.sleep_ms(30000u64) else { return -1 }
    let r = select3(
      ref f,
      fn(cf: Fiber) async io fails IoError -> Int { cf.sleep_ms(50u64)?; 11 },
      fn(cf: Fiber) async io fails IoError -> Int { cf.sleep_ms(10u64)?; 22 },
      fn(cf: Fiber) async io fails IoError -> Int { cf.sleep_ms(80u64)?; 33 }
    ) else { return -2 }
    match r {
      .second(v) { if v != 22 { return -4 } }
      _ { return -5 }
    }
    let items: List[fn(Fiber) async io fails IoError -> Int] = [
      fn(cf: Fiber) async io fails IoError -> Int { cf.sleep_ms(5u64)?; 10 },
      fn(cf: Fiber) async io fails IoError -> Int { cf.sleep_ms(2u64)?; 20 },
      fn(cf: Fiber) async io fails IoError -> Int { cf.sleep_ms(8u64)?; 30 }
    ]
    let all = try_join_all(ref f, items) else { return -6 }
    all[0usize] + all[1usize] + all[2usize]
  }) else { return 205 }
  let h2 = drt2.schedule_trace_hash()
  drt2.shutdown()
  if d2 != 60 || h1 != h2 { return 206 }

  // 2. Multi-core Runtime (4 workers): TCP loopback, spawn_blocking, Notify, Semaphore, Watch,
  //    Broadcast + lag, AsyncChannel, select2/race/timeout_ms/join2/try_join2, try_join_all fail-fast
  var rt = Runtime.with_workers(4usize) else { return 207 }
  let core_res = rt.block_on(fn(f: Fiber) async io -> Int {
    var h = f.runtime_handle() else { return -1 }

    // Loopback FiberListener + FiberStream
    let port_ch = AsyncChannel.new.[U32](1usize) else { return -2 }
    let pch_c = port_ch
    let srv = spawn_fallible(ref h, fn(sf: Fiber) async io fails IoError -> Int {
      let ln = FiberListener.bind_ipv4(127u8, 0u8, 0u8, 1u8, 0u32)?
      pch_c.send(ref sf, ln.local_port())?
      let s = ln.accept(ref sf)?
      var buf = b"00000"
      let nr = s.read_exact(ref sf, inout buf, 0usize, 5usize)?
      s.write_all(ref sf, ref buf, 0usize, nr)?
      to_int(nr)
    })
    let port = port_ch.recv(ref f) else { return -2 }
    let cli = FiberStream.connect_ipv4(ref f, 127u8, 0u8, 0u8, 1u8, port) else { return -3 }
    let msg = b"hello"
    cli.write_all(ref f, ref msg, 0usize, 5usize) else { return -4 }
    var resp = b"00000"
    let got = cli.read_exact(ref f, inout resp, 0usize, 5usize) else { return -5 }
    let srv_n = srv.join(ref f) else { return -6 }
    if got != 5usize || srv_n != 5 || resp[0usize] != 104u8 || resp[4usize] != 111u8 { return -7 }

    // spawn_blocking
    let blk = spawn_blocking(ref h, fn() io -> Int { 1234 })
    if (blk.join(ref f) else { return -8 }) != 1234 { return -9 }

    // Semaphore RAII permit + Watch + Broadcast lag + AsyncChannel
    let sem = Semaphore.new(1usize)
    if true {
      let _p = sem.acquire(ref f) else { return -10 }
      if sem.try_acquire().is_some() { return -11 }
    }
    if sem.available_permits() != 1usize { return -12 }

    let (wtx, wrx0) = watch_channel(10)
    var wrx = wrx0
    let _ = wtx.send_replace(25)
    (inout wrx).changed(ref f) else { return -13 }
    if wrx.borrow() != 25 { return -14 }

    let (btx, brx0) = broadcast_channel.[Int](2usize) else { return -15 }
    var brx = brx0
    let _ = btx.send(1)
    let _ = btx.send(2)
    let _ = btx.send(3)
    let _ = btx.send(4)
    match brx.recv(ref f) {
      .err(.lagged(n)) { if n != 2u64 { return -16 } }
      _ { return -17 }
    }
    let bv = brx.recv(ref f) else { return -18 }
    if bv != 3 { return -19 }

    let (atx, arx) = async_channel.[Int](4usize) else { return -20 }
    atx.send(ref f, 99) else { return -21 }
    if (arx.recv(ref f) else { return -22 }) != 99 { return -23 }

    // timeout_ms, race, join2, try_join2, try_join_all fail-fast
    match timeout_ms(ref f, 15u64, fn(tf: Fiber) async io fails IoError -> Int {
      tf.sleep_ms(5000u64)?; 1
    }) {
      .ok(_) { return -24 }
      .err(e) { if e.code != 110 { return -25 } }
    }
    let rv = race(
      ref f,
      fn(rf: Fiber) async io fails IoError -> Int { rf.sleep_ms(500u64)?; 1 },
      fn(rf: Fiber) async io fails IoError -> Int { let _ = rf.yield_now(); 77 }
    ) else { return -26 }
    if rv != 77 { return -27 }

    let (ja, jb) = join2(
      ref f,
      fn(_jf: Fiber) async io -> Int { 3 },
      fn(_jf: Fiber) async io -> Int { 4 }
    ) else { return -28 }
    if ja + jb != 7 { return -29 }

    let (tja, tjb) = try_join2(
      ref f,
      fn(_jf: Fiber) async io fails IoError -> Int { 5 },
      fn(_jf: Fiber) async io fails IoError -> Int { 6 }
    ) else { return -30 }
    if tja + tjb != 11 { return -31 }

    // try_join_all fail-fast cancels slow sibling immediately
    let slow_cancelled = AtomicInt.new(0)
    let sc_ref = slow_cancelled
    let flist: List[fn(Fiber) async io fails IoError -> Int] = [
      fn(cf: Fiber) async io fails IoError -> Int {
        match cf.sleep_ms(10000u64) {
          .ok(_) { 1 }
          .err(e) { sc_ref.store(1); fail e }
        }
      },
      fn(_cf: Fiber) async io fails IoError -> Int { fail IoError(code: 42, message: "fast-fail") }
    ]
    match try_join_all(ref f, flist) {
      .ok(_) { return -32 }
      .err(e) { if e.code != 42 { return -33 } }
    }
    if slow_cancelled.load() != 1 { return -34 }
    0
  }) else { return 208 }
  rt.shutdown()
  if core_res != 0 { return 210 - core_res }

  // 3. Explicit epoll backend check
  var ert = Runtime.with_config(RuntimeConfig.with_backend(2usize, IoBackend.epoll)) else { return 290 }
  let ev = ert.block_on(fn(f: Fiber) async io -> Int {
    f.sleep_ms(5u64) else { return -1 }
    42
  }) else { return 291 }
  ert.shutdown()
  if ev != 42 { return 292 }
  0
}

fn test_async_rwlock_barrier_and_joinset() io -> Int {
  var rt = Runtime.with_workers(4usize) else { return 301 }
  let res = rt.block_on(fn(f: Fiber) async io -> Int {
    var h = f.runtime_handle() else { return -1 }

    // 1. AsyncBarrier: 0-party clamp + 6 fibers x 4 phases (exact 1 leader per phase) + cancel safety
    let ab0 = AsyncBarrier.new(0usize)
    let l0 = ab0.wait(ref f) else { return -2 }
    if !l0 { return -3 }

    let ab = AsyncBarrier.new(6usize)
    let leaders = AtomicInt.new(0)
    var bjs: JoinSet[Int] = JoinSet.new()
    var i = 0usize
    while i < 6usize {
      let b = ab
      let ld = leaders
      (inout bjs).spawn_fallible(ref h, fn(cf: Fiber) async io fails IoError -> Int {
        var ph = 0
        while ph < 4 {
          if b.wait(ref cf)? { let _ = ld.fetch_add(1) }
          ph += 1
        }
        1
      })
      i += 1usize
    }
    var sum_b = 0
    loop {
      match (inout bjs).join_next(ref f) {
        .ok(.none) { break }
        .ok(.some(.ok(v))) { sum_b += v }
        .ok(.some(.err(_))) { return -4 }
        .err(_) { return -4 }
      }
    }
    if sum_b != 6 || leaders.load() != 4 { return -5 }

    // AsyncBarrier cancellation safety: 1 timed-out waiter leaves barrier clean for 2 real waiters
    let ab2 = AsyncBarrier.new(2usize)
    match timeout_ms(ref f, 10u64, fn(tf: Fiber) async io fails IoError -> Bool { ab2.wait(ref tf)? }) {
      .ok(_) { return -6 }
      .err(_) {}
    }
    let (ba, bb) = try_join2(
      ref f,
      fn(cf: Fiber) async io fails IoError -> Bool { ab2.wait(ref cf)? },
      fn(cf: Fiber) async io fails IoError -> Bool { ab2.wait(ref cf)? }
    ) else { return -7 }
    if (ba && bb) || (!ba && !bb) { return -8 }

    // 2. AsyncRwLock: concurrent readers + exclusive writer + cancellation safety
    let arw = AsyncRwLock.new(0)
    let rbar = AsyncBarrier.new(4usize)
    let cur_r = AtomicInt.new(0)
    let max_r = AtomicInt.new(0)
    var rjs: JoinSet[Int] = JoinSet.new()
    i = 0usize
    while i < 4usize {
      let lk = arw
      let rb = rbar
      let cr = cur_r
      let mr = max_r
      (inout rjs).spawn_fallible(ref h, fn(cf: Fiber) async io fails IoError -> Int {
        let g = lk.read(ref cf)?
        let c = cr.fetch_add(1) + 1
        var seen = mr.load()
        while c > seen {
          if mr.compare_exchange(seen, c) { break }
          seen = mr.load()
        }
        let _ = rb.wait(ref cf)?
        let _ = cr.fetch_add(-1)
        g.get()
      })
      i += 1usize
    }
    loop {
      match (inout rjs).join_next(ref f) {
        .ok(.none) { break }
        .ok(.some(.ok(_))) {}
        .ok(.some(.err(_))) { return -9 }
        .err(_) { return -9 }
      }
    }
    if max_r.load() != 4 { return -10 }

    // Exclusive writer contention + cancelled writer doesn't block readers
    let w_held = Notify.new()
    let w_release = Notify.new()
    let lk_c = arw
    let wh_c = w_held
    let wr_c = w_release
    let holder = spawn_fallible(ref h, fn(cf: Fiber) async io fails IoError -> Int {
      var wg = lk_c.write(ref cf)?
      wh_c.notify_one()
      wr_c.notified(ref cf)?
      (inout wg).set(55)
      1
    })
    w_held.notified(ref f) else { return -11 }
    // Queued writer times out while holder owns write lock -> must remove itself cleanly
    match timeout_ms(ref f, 10u64, fn(tf: Fiber) async io fails IoError -> Int {
      let wg = arw.write(ref tf)?
      wg.get()
    }) {
      .ok(_) { return -12 }
      .err(_) {}
    }
    w_release.notify_one()
    let _ = holder.join(ref f) else { return -13 }
    let r_after = arw.read(ref f) else { return -14 }
    if r_after.get() != 55 { return -15 }

    // 3. JoinSet: dynamic spawn, completion-order join_next, abort_all + shutdown (0 orphans)
    var js: JoinSet[Int] = JoinSet.new()
    if !js.is_empty() || js.len() != 0usize { return -16 }
    (inout js).spawn_fallible(ref h, fn(cf: Fiber) async io fails IoError -> Int { cf.sleep_ms(30u64)?; 1 })
    (inout js).spawn_fallible(ref h, fn(cf: Fiber) async io fails IoError -> Int { cf.sleep_ms(5u64)?; 2 })
    (inout js).spawn_task(ref h, fn(_cf: Fiber) async io -> Int { 3 })
    if js.len() != 3usize { return -17 }
    var jsum = 0
    var jcnt = 0
    loop {
      match (inout js).join_next(ref f) {
        .ok(.none) { break }
        .ok(.some(.ok(v))) { jsum += v; jcnt += 1 }
        .ok(.some(.err(_))) { return -18 }
        .err(_) { return -18 }
      }
    }
    if jcnt != 3 || jsum != 6 || !js.is_empty() { return -19 }

    // abort_all + shutdown cancels sleeping tasks and drains to 0 in_flight
    let aborted = AtomicInt.new(0)
    var js2: JoinSet[Int] = JoinSet.new()
    var k = 0usize
    while k < 4usize {
      let ab_c = aborted
      (inout js2).spawn_fallible(ref h, fn(cf: Fiber) async io fails IoError -> Int {
        match cf.sleep_ms(10000u64) {
          .ok(_) { 0 }
          .err(e) { let _ = ab_c.fetch_add(1); fail e }
        }
      })
      k += 1usize
    }
    f.sleep_ms(5u64) else { return -20 }
    (inout js2).abort_all()
    (inout js2).shutdown(ref f)
    if js2.in_flight() != 0usize || aborted.load() != 4 { return -21 }

    // Rapid JoinSet.shutdown stress (50 cycles -> catches lost-wakeup deadlock race!) + aborts pruning
    var sh_iter = 0
    while sh_iter < 50 {
      var js_r: JoinSet[Int] = JoinSet.new()
      (inout js_r).spawn_task(ref h, fn(_cf: Fiber) async io -> Int { 1 })
      (inout js_r).spawn_task(ref h, fn(cf: Fiber) async io -> Int { let _ = cf.yield_now(); 2 })
      (inout js_r).shutdown(ref f)
      if js_r.in_flight() != 0usize { return -22 }
      sh_iter += 1
    }
    var js_long: JoinSet[Int] = JoinSet.new()
    var lk_i = 0
    while lk_i < 200 {
      (inout js_long).spawn_task(ref h, fn(_cf: Fiber) async io -> Int { 7 })
      match (inout js_long).join_next(ref f) {
        .ok(.some(.ok(v))) { if v != 7 { return -23 } }
        _ { return -24 }
      }
      lk_i += 1
    }
    0
  }) else { return 302 }
  if res != 0 { rt.shutdown(); return 310 - res }

  // 4. JoinSet automatic Drop cancel-and-drain from main() (non-worker thread) -> 0 orphans!
  let drop_started = AtomicInt.new(0)
  let drop_cancelled = AtomicInt.new(0)
  if true {
    var h = rt.handle()
    var js_drop: JoinSet[Int] = JoinSet.new()
    var k = 0usize
    while k < 4usize {
      let ds = drop_started
      let dc = drop_cancelled
      (inout js_drop).spawn_fallible(ref h, fn(cf: Fiber) async io fails IoError -> Int {
        if ds.fetch_add(1) == 3 { ds.futex_wake(2147483647) }
        match cf.sleep_ms(10000u64) {
          .ok(_) { 0 }
          .err(e) { let _ = dc.fetch_add(1); fail e }
        }
      })
      k += 1usize
    }
    // Wait until all 4 tasks are actively running before dropping js_drop!
    var st = drop_started.load()
    while st < 4 {
      drop_started.futex_wait(st)
      st = drop_started.load()
    }
    // js_drop drops right here -> must cancel & futex-drain all 4 tasks BEFORE exiting block!
  }
  // Must already be 4 BEFORE rt.shutdown()!
  if drop_cancelled.load() != 4 { rt.shutdown(); return 399 }
  rt.shutdown()
  0
}

fn test_actors_and_supervisors() io -> Int {
  var rt = Runtime.with_workers(4usize) else { return 401 }
  let res = rt.block_on(fn(f: Fiber) async io -> Int {
    var h = f.runtime_handle() else { return -1 }

    // 1. Typed Actor: tell, try_tell backpressure, ask_int/ask_string/ask_bool/Actor.ask,
    //    dropped-reply auto-wake, crash auto-wake, graceful stop
    let block_gate = Notify.new()
    let started = Notify.new()
    let bg_c = block_gate
    let st_c = started
    let (aref, jh) = Actor.spawn_actor(ref h, 2usize, 10, fn(af: Fiber, st: Int, msg: ActorMsg) async io fails IoError -> Int {
      match msg {
        .add(n) {
          if n == 9999 {
            st_c.notify_one()
            bg_c.notified(ref af)?
            st
          } else {
            st + n
          }
        }
        .get(r) { let _ = r.respond(st); st }
        .echo(s, r) { let _ = r.respond("echo:" + s); st }
        .check_even(r) { let _ = r.respond(st % 2 == 0); st }
        .ignore_reply(_r) { st + 1 }
        .defer_drop_reply(r) {
          var hh = af.runtime_handle()?
          let _ = spawn_task(ref hh, fn(sf: Fiber) async io -> Int {
            let _ = sf.sleep_ms(10u64)
            let _ = r
            0
          })
          st
        }
        .crash_now(_r) { fail IoError(code: 88, message: "actor-crash") }
      }
    }) else { return -2 }

    // Backpressure test: pause actor in handler, fill capacity=2 mailbox, 3rd try_tell returns false!
    aref.tell(ref f, ActorMsg.add(9999)) else { return -3 }
    started.notified(ref f) else { return -4 }
    let ok1 = aref.try_tell(ActorMsg.add(5)) else { return -5 }
    let ok2 = aref.try_tell(ActorMsg.add(7)) else { return -6 }
    let ok3 = aref.try_tell(ActorMsg.add(9)) else { return -7 }
    if !ok1 || !ok2 || ok3 { return -8 }
    block_gate.notify_one()

    // Request-reply variants
    let v = aref.ask_int(ref f, fn(r: Reply[Int]) -> ActorMsg { ActorMsg.get(r) }) else { return -9 }
    if v != 22 { return -10 }
    let sv = aref.ask_string(ref f, fn(r: Reply[String]) -> ActorMsg { ActorMsg.echo("ok", r) }) else { return -11 }
    if sv != "echo:ok" { return -12 }
    let bv = aref.ask_bool(ref f, fn(r: Reply[Bool]) -> ActorMsg { ActorMsg.check_even(r) }) else { return -13 }
    if !bv { return -14 }

    // Dropped reply must fail immediately instead of hanging
    match aref.ask_int(ref f, fn(r: Reply[Int]) -> ActorMsg { ActorMsg.ignore_reply(r) }) {
      .ok(_) { return -15 }
      .err(_) {}
    }
    let v2 = Actor.ask(ref aref, ref f, fn(r: Reply[Int]) -> ActorMsg { ActorMsg.get(r) }) else { return -16 }
    if v2 != 23 { return -17 }

    // Deferred Reply[Int] dropped in a spawned fiber while actor is idle -> MUST wake immediately (<150ms, not timeout)!
    let td0 = monotonic_ms()
    match timeout_ms(ref f, 500u64, fn(tf: Fiber) async io fails IoError -> Int {
      aref.ask_int(ref tf, fn(r: Reply[Int]) -> ActorMsg { ActorMsg.defer_drop_reply(r) })?
    }) {
      .ok(_) { return -33 }
      .err(e) {
        let dt_d = monotonic_ms() - td0
        if dt_d >= 150u64 || e.code == 110 { return -34 }
      }
    }

    // Graceful stop returns final state on JoinHandle
    aref.stop()
    let fin = jh.join(ref f) else { return -18 }
    if fin != 23 || !aref.is_stopped() { return -19 }

    // Crash during ask must wake ask caller with error & JoinHandle returns code 88
    let (aref2, jh2) = Actor.start(ref h, 4usize, 0, fn(_af: Fiber, st: Int, msg: ActorMsg) async io fails IoError -> Int {
      match msg {
        .crash_now(_r) { fail IoError(code: 88, message: "actor-crash") }
        _ { st }
      }
    }) else { return -20 }
    match actor_ask(ref aref2, ref f, fn(r: Reply[Int]) -> ActorMsg { ActorMsg.crash_now(r) }) {
      .ok(_) { return -21 }
      .err(_) {}
    }
    match jh2.join(ref f) {
      .ok(_) { return -22 }
      .err(e) { if e.code != 88 { return -23 } }
    }

    // 2. Supervisor: empty supervisor returns cleanly
    var sup0 = Supervisor.new(h, RestartPolicy.one_for_one(3usize, 1000u64))
    let st0 = (inout sup0).run(ref f) else { return -24 }
    if st0.total_restarts != 0usize || st0.budget_exhausted { return -25 }

    // 3. Supervisor OneForOne: child 0 crashes twice then succeeds; child 1 runs uninterrupted once
    let c0_runs = AtomicInt.new(0)
    let c1_runs = AtomicInt.new(0)
    let c0_r = c0_runs
    let c1_r = c1_runs
    var sup1 = Supervisor.new(h, RestartPolicy.one_for_one(4usize, 5000u64))
    let _ = (inout sup1).add_child("flaky", fn(cf: Fiber) async io fails IoError -> Unit {
      let attempt = c0_r.fetch_add(1)
      cf.sleep_ms(5u64)?
      if attempt < 2 { fail IoError(code: 5, message: "transient") }
    })
    let _ = (inout sup1).add_child("steady", fn(cf: Fiber) async io fails IoError -> Unit {
      let _ = c1_r.fetch_add(1)
      cf.sleep_ms(40u64)?
    })
    let st1 = (inout sup1).run(ref f) else { return -26 }
    if c0_runs.load() != 3 || c1_runs.load() != 1 || st1.total_restarts != 2usize || st1.budget_exhausted || st1.running_children != 0usize {
      return -27
    }

    // 4. Supervisor RestForOne: child 1 crashes once -> restarts child 1 AND child 2, child 0 untouched!
    let r0_runs = AtomicInt.new(0)
    let r1_runs = AtomicInt.new(0)
    let r2_runs = AtomicInt.new(0)
    let r0_c = r0_runs
    let r1_c = r1_runs
    let r2_c = r2_runs
    var sup2 = Supervisor.new(h, RestartPolicy.rest_for_one(4usize, 5000u64))
    let _ = (inout sup2).add_child("root", fn(cf: Fiber) async io fails IoError -> Unit {
      let _ = r0_c.fetch_add(1)
      cf.sleep_ms(60u64)?
    })
    let _ = (inout sup2).add_child("mid", fn(cf: Fiber) async io fails IoError -> Unit {
      let attempt = r1_c.fetch_add(1)
      cf.sleep_ms(10u64)?
      if attempt == 0 { fail IoError(code: 5, message: "mid-crash") }
    })
    let _ = (inout sup2).add_child("leaf", fn(cf: Fiber) async io fails IoError -> Unit {
      let _ = r2_c.fetch_add(1)
      cf.sleep_ms(40u64)?
    })
    let st2 = (inout sup2).run(ref f) else { return -28 }
    if r0_runs.load() != 1 || r1_runs.load() != 2 || r2_runs.load() != 2 || st2.total_restarts != 1usize || st2.running_children != 0usize {
      return -29
    }

    // 5. Supervisor crash-budget exhaustion: permanent crasher hits max_restarts=3 -> IoError(11) + 0 orphans
    let sib_cancelled = AtomicInt.new(0)
    let sc_c = sib_cancelled
    var sup3 = Supervisor.new(h, RestartPolicy.one_for_one(3usize, 5000u64))
    let _ = (inout sup3).add_child("crasher", fn(cf: Fiber) async io fails IoError -> Unit {
      let _ = cf.yield_now()
      fail IoError(code: 7, message: "always-fail")
    })
    let _ = (inout sup3).add_child("sibling", fn(cf: Fiber) async io fails IoError -> Unit {
      match cf.sleep_ms(10000u64) {
        .ok(_) {}
        .err(e) { sc_c.store(1); fail e }
      }
    })
    match (inout sup3).run(ref f) {
      .ok(_) { return -30 }
      .err(e) { if e.code != 11 { return -31 } }
    }
    let st3 = sup3.stats()
    if !st3.budget_exhausted || st3.total_restarts != 3usize || st3.running_children != 0usize || sib_cancelled.load() != 1 {
      return -32
    }
    0
  }) else { return 402 }
  rt.shutdown()
  if res != 0 { return 410 - res }
  0
}

fn run_all_runtime() io -> Int {
  let r1 = test_os_sync_primitives()
  if r1 != 0 { return r1 }
  let r2 = test_fiber_runtime_core_and_combinators()
  if r2 != 0 { return r2 }
  let r3 = test_async_rwlock_barrier_and_joinset()
  if r3 != 0 { return r3 }
  let r4 = test_actors_and_supervisors()
  if r4 != 0 { return r4 }
  0
}

fn main() io {
  let rc = run_all_runtime()
  let live = heap_live_count()
  println("RT_SUITE rc={rc} live={live}")
}
'''

RUNTIME_LEAK_TEST_SRC = r'''module rt_suite.suite_test

use std.runtime (Runtime, Fiber, JoinSet, AsyncRwLock, AsyncBarrier, OnceCell, RwLock, Barrier, Actor, Reply, Supervisor, RestartPolicy)
use std.thread (AtomicInt)

enum Ping { go(Reply[Int]) }

test "runtime_zero_leaks" {
  let rw = RwLock.new(1)
  if true {
    var wg = rw.write()
    (inout wg).set(42)
  }
  if rw.read().get() != 42 { panic("rwlock") }
  let b = Barrier.new(1usize)
  if !b.wait() { panic("barrier") }
  let oc: OnceCell[Int] = OnceCell.new()
  if oc.get_or_init(fn() io -> Int { 7 }) != 7 { panic("oncecell") }

  var rt = Runtime.with_workers(2usize) else { panic("rt") }
  let out = rt.block_on(fn(f: Fiber) async io -> Int {
    var h = f.runtime_handle() else { return -1 }
    let arw = AsyncRwLock.new(10)
    if true {
      var wg = arw.write(ref f) else { return -2 }
      (inout wg).set(99)
    }
    let rg = arw.read(ref f) else { return -3 }
    if rg.get() != 99 { return -4 }
    let ab = AsyncBarrier.new(1usize)
    let _ = ab.wait(ref f) else { return -5 }
    var js: JoinSet[Int] = JoinSet.new()
    (inout js).spawn_task(ref h, fn(_cf: Fiber) async io -> Int { 5 })
    (inout js).spawn_task(ref h, fn(_cf: Fiber) async io -> Int { 6 })
    var s = 0
    loop {
      match (inout js).join_next(ref f) {
        .ok(.none) { break }
        .ok(.some(.ok(v))) { s += v }
        .ok(.some(.err(_))) { return -6 }
        .err(_) { return -6 }
      }
    }
    let (aref, jh) = Actor.spawn_actor(ref h, 4usize, 0, fn(_af: Fiber, st: Int, m: Ping) async io fails IoError -> Int {
      match m { .go(r) { let _ = r.respond(st + 1); st + 1 } }
    }) else { return -7 }
    let r1 = aref.ask_int(ref f, fn(r: Reply[Int]) -> Ping { Ping.go(r) }) else { return -8 }
    aref.stop()
    let fin = jh.join(ref f) else { return -9 }
    var sup = Supervisor.new(h, RestartPolicy.one_for_one(2usize, 1000u64))
    let cnt = AtomicInt.new(0)
    let cc = cnt
    let _ = (inout sup).add_child("c", fn(_cf: Fiber) async io fails IoError -> Unit {
      if cc.fetch_add(1) == 0 { fail IoError(code: 1, message: "once") }
    })
    let sst = (inout sup).run(ref f) else { return -10 }
    if sst.total_restarts != 1usize { return -11 }
    s + r1 + fin
  }) else { panic("block_on") }
  rt.shutdown()
  if out != 13 { panic("out") }
}
'''


def test_std_runtime_suite(compiler: Path, tmp: Path):
    print("[3/6] Running full `std.runtime` suite (`--forbid-unsafe`, `--release`, `--check-leaks`)...")
    pkg = make_pkg(tmp, "rt_suite", RUNTIME_SUITE_SRC, RUNTIME_LEAK_TEST_SRC)
    exe = tmp / "rt_suite_bin"
    rb = run_cmd([compiler, "build", pkg, "--release", "--no-cache", "--human", "-o", exe])
    assert rb.returncode == 0, f"rt_suite build failed:\n{rb.stdout}\n{rb.stderr}"
    ok, err = assert_zero_libc_pie(exe)
    assert ok, f"rt_suite ELF check failed: {err}"
    rr = run_cmd([exe], timeout=60)
    assert rr.returncode == 0, f"rt_suite run failed (rc={rr.returncode}):\n{rr.stdout}\n{rr.stderr}"
    m = re.search(r"RT_SUITE rc=(\d+) live=(\d+)", rr.stdout)
    assert m, f"unexpected rt_suite output:\n{rr.stdout}"
    assert int(m.group(1)) == 0, f"rt_suite internal test failed with code {m.group(1)}"
    assert int(m.group(2)) == 0, f"rt_suite leaked {m.group(2)} allocations"

    rt = run_cmd([compiler, "test", pkg, "--check-leaks", "--human"], timeout=60)
    assert rt.returncode == 0, f"rt_suite --check-leaks failed:\n{rt.stdout}\n{rt.stderr}"
    print("  std.runtime full suite + --check-leaks (0 leaks, 0 orphans): PASS")


# =============================================================================
# 4. Full `std.par` Suite + 1,000,000-Element Multi-Core Scaling Benchmark
# =============================================================================

PAR_SUITE_SRC = r'''module par_suite.main

use std.io (println)
use std.rt (heap_live_count, to_int, to_u64)
use std.thread (AtomicInt)
use std.time (monotonic_ns)
use std.par (
  ParPool, ParScope, MutChunk, par_join, par_scope, par_range,
  par_map, par_filter, par_filter_map, par_flat_map, par_zip_map,
  par_reduce, par_fold_reduce, par_scan, par_scan_exclusive,
  par_any, par_all, par_find_first, par_find_first_index,
  par_chunks_mut, par_for_each_mut, par_for_each, par_sort, par_sort_by
)

fn rec_join_sum(ref pool: ParPool, depth: Int, lo: Int) io -> Int {
  if depth <= 0 { return lo }
  let half = 1 << (depth - 1)
  let (a, b) = par_join(
    ref pool,
    fn() io -> Int { rec_join_sum(ref pool, depth - 1, lo) },
    fn() io -> Int { rec_join_sum(ref pool, depth - 1, lo + half) }
  )
  a + b
}

fn non_assoc_combine(a: Int, b: Int) -> Int {
  // Intentionally non-commutative deterministic hash combiner to prove binary-tree determinism!
  let ma = a % 1000000007
  let mb = b % 1000000007
  let x = (ma * 131 + mb * 257 + 17) ^ (ma >> 3)
  let r = x % 1000000007
  if r < 0 { r + 1000000007 } else { r }
}

fn test_par_correctness() io -> Int {
  // 1. Nested par_join depth 10 (1024 leaves) on a 2-worker pool -> 0 deadlock, exact sum!
  var p2 = ParPool.with_workers(2usize)
  let jsum = rec_join_sum(ref p2, 10, 1)
  let steals2 = p2.steals()
  // Expected sum 1..=1024 = 1024 * 1025 / 2 = 524800
  if jsum != 524800 { p2.shutdown(); return 501 }

  // Nested par_scope
  let sc_sum = AtomicInt.new(0)
  let sc_c = sc_sum
  par_scope(ref p2, fn(sc: ParScope) io -> Unit {
    var i = 0
    while i < 64 {
      let v = i + 1
      let acc = sc_c
      sc.spawn_task(fn() io -> Unit {
        let _ = acc.fetch_add(v)
      })
      i += 1
    }
  })
  if sc_sum.load() != 2080 { p2.shutdown(); return 502 }

  // Post-shutdown serial fallback must work without hanging
  p2.shutdown()
  let (pa, pb) = par_join(ref p2, fn() -> Int { 11 }, fn() -> Int { 22 })
  if pa + pb != 33 { return 503 }
  println("PAR_JOIN_D10_W2 sum={jsum} steals={steals2}")

  // 2. Empty & single-element edge cases across ALL std.par functions
  var pool = ParPool.with_workers(4usize)
  let empty: List[Int] = List.empty()
  let one: List[Int] = [42]
  if par_map(ref pool, ref empty, fn(x: Int) -> Int { x + 1 }).len() != 0usize { return 504 }
  if par_filter(ref pool, ref empty, fn(_x: Int) -> Bool { true }).len() != 0usize { return 505 }
  if par_filter_map(ref pool, ref empty, fn(x: Int) -> Option[Int] { Option.some(x) }).len() != 0usize { return 506 }
  if par_flat_map(ref pool, ref empty, fn(x: Int) -> List[Int] { let r: List[Int] = [x]; r }).len() != 0usize { return 507 }
  if par_zip_map(ref pool, ref empty, ref one, fn(a: Int, b: Int) -> Int { a + b }).len() != 0usize { return 508 }
  if par_reduce(ref pool, ref empty, 99, fn(a: Int, b: Int) -> Int { a + b }) != 99 { return 509 }
  if par_fold_reduce(ref pool, ref empty, fn() -> Int { 77 }, fn(a: Int, x: Int) -> Int { a + x }, fn(a: Int, b: Int) -> Int { a + b }) != 77 { return 510 }
  if par_scan(ref pool, ref empty, 0, fn(a: Int, b: Int) -> Int { a + b }).len() != 0usize { return 511 }
  if par_scan_exclusive(ref pool, ref empty, 0, fn(a: Int, b: Int) -> Int { a + b }).len() != 0usize { return 512 }
  if par_any(ref pool, ref empty, fn(_x: Int) -> Bool { true }) { return 513 }
  if !par_all(ref pool, ref empty, fn(_x: Int) -> Bool { false }) { return 514 }
  if par_find_first(ref pool, ref empty, fn(_x: Int) -> Bool { true }).is_some() { return 515 }
  var e_sort: List[Int] = List.empty()
  par_sort(ref pool, inout e_sort)
  var o_sort: List[Int] = [9]
  par_sort(ref pool, inout o_sort)
  if o_sort[0usize] != 9 { return 516 }

  // 3. Large collection ops (N = 20000): map, filter, filter_map, flat_map, zip_map
  let n = 20000usize
  var xs: List[Int] = List.with_capacity(n)
  var ys: List[Int] = List.with_capacity(n + 5usize)
  var i = 0usize
  while i < n {
    (inout xs).push(to_int(i))
    (inout ys).push(to_int(i) * 3 + 1)
    i += 1usize
  }
  (inout ys).push(999)

  let mapped = par_map(ref pool, ref xs, fn(x: Int) -> Int { x * 2 + 1 })
  if mapped.len() != n || mapped[0usize] != 1 || mapped[19999usize] != 39999 { return 517 }

  let evens = par_filter(ref pool, ref xs, fn(x: Int) -> Bool { x % 2 == 0 })
  if evens.len() != 10000usize || evens[0usize] != 0 || evens[9999usize] != 19998 { return 518 }

  let fmed = par_filter_map(ref pool, ref xs, fn(x: Int) -> Option[Int] {
    if x % 4 == 0 { Option.some(x / 4) } else { Option.none }
  })
  if fmed.len() != 5000usize || fmed[0usize] != 0 || fmed[4999usize] != 4999 { return 519 }

  let flat = par_flat_map(ref pool, ref fmed, fn(x: Int) -> List[Int] { let r: List[Int] = [x, -x]; r })
  if flat.len() != 10000usize || flat[0usize] != 0 || flat[2usize] != 1 || flat[3usize] != -1 || flat[9999usize] != -4999 {
    return 520
  }

  let zipped = par_zip_map(ref pool, ref xs, ref ys, fn(a: Int, b: Int) -> Int { a + b })
  if zipped.len() != n || zipped[0usize] != 1 || zipped[100usize] != 401 || zipped[19999usize] != 79997 { return 521 }

  // 4. Deterministic par_reduce & par_fold_reduce across repeated runs
  let r_sum = par_reduce(ref pool, ref xs, 0, fn(a: Int, b: Int) -> Int { a + b })
  if r_sum != 199990000 { return 522 }
  let fr_sum = par_fold_reduce(ref pool, ref xs, fn() -> Int { 0 }, fn(acc: Int, x: Int) -> Int { acc + x * 2 }, fn(a: Int, b: Int) -> Int { a + b })
  if fr_sum != 399980000 { return 523 }
  let det1 = par_reduce(ref pool, ref xs, 0, fn(a: Int, b: Int) -> Int { non_assoc_combine(a, b) })
  var run_i = 0
  while run_i < 5 {
    let det_k = par_reduce(ref pool, ref xs, 0, fn(a: Int, b: Int) -> Int { non_assoc_combine(a, b) })
    if det_k != det1 { return 524 }
    run_i += 1
  }

  // 5. par_scan & par_scan_exclusive (Blelloch two-pass prefix sum)
  let inc = par_scan(ref pool, ref xs, 0, fn(a: Int, b: Int) -> Int { a + b })
  let exc = par_scan_exclusive(ref pool, ref xs, 0, fn(a: Int, b: Int) -> Int { a + b })
  if inc.len() != n || exc.len() != n { return 525 }
  i = 0usize
  var expected_acc = 0
  while i < n {
    if exc[i] != expected_acc { return 526 }
    expected_acc += to_int(i)
    if inc[i] != expected_acc { return 527 }
    i += 1usize
  }

  // 6. Lock-free atomic early-exit: par_any, par_all, par_find_first, par_find_first_index
  let big_n = 200000usize
  var big: List[Int] = List.with_capacity(big_n)
  i = 0usize
  while i < big_n { (inout big).push(to_int(i)); i += 1usize }

  let evals_any = AtomicInt.new(0)
  let ea_c = evals_any
  let has_50 = par_any(ref pool, ref big, fn(x: Int) -> Bool {
    let _ = ea_c.fetch_add(1)
    x == 50
  })
  if !has_50 { return 528 }
  if evals_any.load() >= 150000 { return 529 }

  let evals_all = AtomicInt.new(0)
  let el_c = evals_all
  let all_lt = par_all(ref pool, ref big, fn(x: Int) -> Bool {
    let _ = el_c.fetch_add(1)
    x != 75
  })
  if all_lt { return 530 }
  if evals_all.load() >= 150000 { return 531 }

  // Multiple matches (x >= 1234 && x % 1000 == 234) -> must return lowest index 1234!
  let evals_ff = AtomicInt.new(0)
  let ef_c = evals_ff
  match par_find_first(ref pool, ref big, fn(x: Int) -> Bool {
    let _ = ef_c.fetch_add(1)
    x >= 1234 && (x % 1000 == 234)
  }) {
    .some(v) { if v != 1234 { return 532 } }
    .none { return 532 }
  }
  match par_find_first_index(ref pool, ref big, fn(x: Int) -> Bool { x == 12345 }) {
    .some(idx) { if idx != 12345usize { return 533 } }
    .none { return 533 }
  }
  println("PAR_EARLY_EXIT any_evals={evals_any.load()}/200000 all_evals={evals_all.load()}/200000 ff_evals={evals_ff.load()}/200000")

  // 7. Zero-copy par_chunks_mut & par_for_each_mut on Int AND RC String (plus chunk_size=0 clamp!)
  var mxs = xs
  par_chunks_mut(ref pool, inout mxs, 1024usize, fn(c: MutChunk[Int]) -> Unit {
    var k = 0usize
    while k < c.len() {
      c.set(k, c.get(k) * 3 + 5)
      k += 1usize
    }
    if c.len() >= 2usize { c.swap(0usize, 1usize) }
  })
  if mxs[0usize] != 8 || mxs[1usize] != 5 || mxs[2usize] != 11 { return 534 }

  var tiny_m: List[Int] = [10, 20, 30]
  par_chunks_mut(ref pool, inout tiny_m, 0usize, fn(c: MutChunk[Int]) -> Unit {
    c.set(0usize, c.get(0usize) + 1)
  })
  if tiny_m[0usize] != 11 || tiny_m[1usize] != 21 || tiny_m[2usize] != 31 { return 535 }

  par_for_each_mut(ref pool, inout tiny_m, fn(x: Int) -> Int { x * 2 })
  if tiny_m[0usize] != 22 || tiny_m[2usize] != 62 { return 536 }

  // RC String par_sort + par_chunks_mut + par_sort_by (descending)
  var strs: List[String] = List.with_capacity(5000usize)
  i = 0usize
  while i < 5000usize {
    let k = (i * 3571usize + 7usize) % 5000usize
    let pad = if k < 10usize { "000" } else if k < 100usize { "00" } else if k < 1000usize { "0" } else { "" }
    (inout strs).push("s_" + pad + "{k}")
    i += 1usize
  }
  par_sort(ref pool, inout strs)
  if strs[0usize] != "s_0000" || strs[4999usize] != "s_4999" { return 537 }
  par_chunks_mut(ref pool, inout strs, 256usize, fn(c: MutChunk[String]) -> Unit {
    var k = 0usize
    while k < c.len() { c.set(k, c.get(k) + "_ok"); k += 1usize }
  })
  if strs[0usize] != "s_0000_ok" || strs[4999usize] != "s_4999_ok" { return 538 }
  par_sort_by(ref pool, inout strs, fn(a: String, b: String) -> Int {
    if a > b { -1 } else if a < b { 1 } else { 0 }
  })
  if strs[0usize] != "s_4999_ok" || strs[4999usize] != "s_0000_ok" { return 539 }

  // Adversarial all-equal & U64 par_sort
  var eqs: List[Int] = List.with_capacity(12000usize)
  var u64s: List[U64] = List.with_capacity(12000usize)
  i = 0usize
  while i < 12000usize {
    (inout eqs).push(77)
    (inout u64s).push(to_u64(12000usize - i))
    i += 1usize
  }
  par_sort(ref pool, inout eqs)
  par_sort(ref pool, inout u64s)
  if eqs[0usize] != 77 || eqs[11999usize] != 77 || u64s[0usize] != 1u64 || u64s[11999usize] != 12000u64 { return 540 }

  // Adversarial non-irreflexive / constant comparators in par_sort_by MUST NOT SIGSEGV or hang!
  var adv: List[Int] = List.with_capacity(5000usize)
  i = 0usize
  while i < 5000usize { (inout adv).push(to_int((i * 7919usize + 13usize) % 5000usize)); i += 1usize }
  par_sort_by(ref pool, inout adv, fn(_a: Int, _b: Int) -> Int { -1 })
  par_sort_by(ref pool, inout adv, fn(_a: Int, _b: Int) -> Int { 1 })
  par_sort_by(ref pool, inout adv, fn(_a: Int, _b: Int) -> Int { 0 })
  par_sort_by(ref pool, inout adv, fn(a: Int, b: Int) -> Int { if a < b { -1 } else { 1 } })
  var adv_s: List[String] = List.with_capacity(2048usize)
  i = 0usize
  while i < 2048usize { (inout adv_s).push("a_{i}"); i += 1usize }
  par_sort_by(ref pool, inout adv_s, fn(_a: String, _b: String) -> Int { -1 })
  if adv.len() != 5000usize || adv_s.len() != 2048usize { return 541 }
  pool.shutdown()
  0
}

fn bench_par_sort_1m() io -> Int {
  let n = 1000000usize
  var data1: List[Int] = List.with_capacity(n)
  var data8: List[Int] = List.with_capacity(n)
  var seed: U64 = 0x9e3779b97f4a7c15u64
  var cksum: Int = 0
  var i = 0usize
  while i < n {
    seed = seed ^ (seed << 13u64)
    seed = seed ^ (seed >> 7u64)
    seed = seed ^ (seed << 17u64)
    let v = to_int(seed & 0x7fffffffffffffffu64)
    (inout data1).push(v)
    (inout data8).push(v)
    cksum = cksum ^ v
    i += 1usize
  }

  var pool1 = ParPool.with_workers(1usize)
  let t0 = monotonic_ns()
  par_sort(ref pool1, inout data1)
  let t1 = monotonic_ns()
  pool1.shutdown()

  var pool8 = ParPool.with_workers(8usize)
  let t2 = monotonic_ns()
  par_sort(ref pool8, inout data8)
  let t3 = monotonic_ns()
  pool8.shutdown()

  var ck1 = 0
  var ck8 = 0
  i = 0usize
  while i < n {
    ck1 = ck1 ^ data1[i]
    ck8 = ck8 ^ data8[i]
    if data1[i] != data8[i] { return 601 }
    if i > 0usize && data8[i - 1usize] > data8[i] { return 602 }
    i += 1usize
  }
  if ck1 != cksum || ck8 != cksum { return 603 }
  let us1 = (t1 - t0) / 1000u64
  let us8 = (t3 - t2) / 1000u64
  println("PAR_SORT_1M w1_us={us1} w8_us={us8}")

  // Also benchmark heavy par_map (compute-bound) workers=1 vs workers=8
  let mn = 200000usize
  var msrc: List[Int] = List.with_capacity(mn)
  i = 0usize
  while i < mn { (inout msrc).push(to_int(i) + 1); i += 1usize }
  var mp1 = ParPool.with_workers(1usize)
  let mt0 = monotonic_ns()
  let mo1 = par_map(ref mp1, ref msrc, fn(x: Int) -> Int {
    var h = x % 1000000007
    var r = 0
    while r < 40 {
      h = ((h * 1103515 + 12345) ^ (h >> 7)) % 1000000007
      r += 1
    }
    h
  })
  let mt1 = monotonic_ns()
  mp1.shutdown()

  var mp8 = ParPool.with_workers(8usize)
  let mt2 = monotonic_ns()
  let mo8 = par_map(ref mp8, ref msrc, fn(x: Int) -> Int {
    var h = x % 1000000007
    var r = 0
    while r < 40 {
      h = ((h * 1103515 + 12345) ^ (h >> 7)) % 1000000007
      r += 1
    }
    h
  })
  let mt3 = monotonic_ns()
  mp8.shutdown()

  if mo1.len() != mn || mo8.len() != mn || mo1[0usize] != mo8[0usize] || mo1[mn - 1usize] != mo8[mn - 1usize] {
    return 604
  }
  let mus1 = (mt1 - mt0) / 1000u64
  let mus8 = (mt3 - mt2) / 1000u64
  println("PAR_MAP_200K w1_us={mus1} w8_us={mus8}")
  0
}

fn main() io {
  let r1 = test_par_correctness()
  let r2 = if r1 == 0 { bench_par_sort_1m() } else { r1 }
  let live = heap_live_count()
  println("PAR_SUITE rc={r2} live={live}")
}
'''

PAR_LEAK_TEST_SRC = r'''module par_suite.suite_test

use std.par (ParPool, MutChunk, par_join, par_map, par_filter, par_reduce, par_scan, par_chunks_mut, par_sort)

test "par_zero_leaks" {
  var pool = ParPool.with_workers(4usize)
  let (a, b) = par_join(ref pool, fn() -> Int { 10 }, fn() -> Int { 20 })
  if a + b != 30 { panic("par_join") }
  var xs: List[Int] = List.with_capacity(4096usize)
  var i = 0
  while i < 4096 { (inout xs).push(4096 - i); i += 1 }
  let ys = par_map(ref pool, ref xs, fn(x: Int) -> Int { x + 1 })
  let ev = par_filter(ref pool, ref ys, fn(x: Int) -> Bool { x % 2 == 0 })
  if ev.len() != 2048usize { panic("par_filter") }
  let _ = par_reduce(ref pool, ref xs, 0, fn(p: Int, q: Int) -> Int { p + q })
  let _ = par_scan(ref pool, ref xs, 0, fn(p: Int, q: Int) -> Int { p + q })
  par_chunks_mut(ref pool, inout xs, 256usize, fn(c: MutChunk[Int]) -> Unit {
    if c.len() > 0usize { c.set(0usize, c.get(0usize)) }
  })
  par_sort(ref pool, inout xs)
  if xs[0usize] != 1 || xs[4095usize] != 4096 { panic("par_sort") }
  pool.shutdown()
}
'''


def test_std_par_suite(compiler: Path, tmp: Path):
    print("[4/6] Running full `std.par` suite + 1M multi-core scaling benchmarks (`--forbid-unsafe`, `--check-leaks`)...")
    pkg = make_pkg(tmp, "par_suite", PAR_SUITE_SRC, PAR_LEAK_TEST_SRC)
    exe = tmp / "par_suite_bin"
    rb = run_cmd([compiler, "build", pkg, "--release", "--no-cache", "--human", "-o", exe])
    assert rb.returncode == 0, f"par_suite build failed:\n{rb.stdout}\n{rb.stderr}"
    ok, err = assert_zero_libc_pie(exe)
    assert ok, f"par_suite ELF check failed: {err}"
    rr = run_cmd([exe], timeout=90)
    assert rr.returncode == 0, f"par_suite run failed (rc={rr.returncode}):\n{rr.stdout}\n{rr.stderr}"

    m = re.search(r"PAR_SUITE rc=(\d+) live=(\d+)", rr.stdout)
    assert m, f"unexpected par_suite output:\n{rr.stdout}"
    assert int(m.group(1)) == 0, f"par_suite internal test failed with code {m.group(1)}\n{rr.stdout}"
    assert int(m.group(2)) == 0, f"par_suite leaked {m.group(2)} allocations"

    ms = re.search(r"PAR_SORT_1M w1_us=(\d+) w8_us=(\d+)", rr.stdout)
    assert ms, f"missing PAR_SORT_1M line:\n{rr.stdout}"
    sort_w1, sort_w8 = int(ms.group(1)), int(ms.group(2))
    sort_speedup = sort_w1 / max(1, sort_w8)

    mm = re.search(r"PAR_MAP_200K w1_us=(\d+) w8_us=(\d+)", rr.stdout)
    assert mm, f"missing PAR_MAP_200K line:\n{rr.stdout}"
    map_w1, map_w8 = int(mm.group(1)), int(mm.group(2))
    map_speedup = map_w1 / max(1, map_w8)

    cpus = os.cpu_count() or 1
    if cpus >= 4:
        assert sort_speedup >= 2.0, f"par_sort 1M multi-core speedup too low: {sort_speedup:.2f}x (w1={sort_w1}us w8={sort_w8}us)"
        assert map_speedup >= 2.0, f"par_map 200K multi-core speedup too low: {map_speedup:.2f}x (w1={map_w1}us w8={map_w8}us)"

    rt = run_cmd([compiler, "test", pkg, "--check-leaks", "--human"], timeout=60)
    assert rt.returncode == 0, f"par_suite --check-leaks failed:\n{rt.stdout}\n{rt.stderr}"

    # Verify MutChunk[T] safety: (1) cannot capture resource MutChunk by copy in par_join (E1044),
    # (2) escaping MutChunk into SyncMutex panics BEFORE par_chunks_mut returns (preventing UAF!).
    mc_clone = tmp / "mutchunk_clone.swt"
    mc_clone.write_text("""module main
use std.par (ParPool, MutChunk, par_chunks_mut, par_join)
fn main() io {
  var pool = ParPool.with_workers(2usize)
  var xs: List[Int] = [1, 2, 3, 4]
  par_chunks_mut(ref pool, inout xs, 2usize, fn(c: MutChunk[Int]) io -> Unit {
    let _ = par_join(ref pool, fn() -> Int { c.get(0usize) }, fn() -> Int { c.get(0usize) })
  })
  pool.shutdown()
}
""")
    rc_mc = run_cmd([compiler, "check", mc_clone, "--forbid-unsafe", "--human"])
    assert rc_mc.returncode != 0 and "E1044" in (rc_mc.stdout + rc_mc.stderr), f"expected E1044 on MutChunk capture:\n{rc_mc.stdout}\n{rc_mc.stderr}"

    mc_esc = tmp / "mutchunk_escape.swt"
    mc_esc_bin = tmp / "mutchunk_escape_bin"
    mc_esc.write_text("""module main
use std.par (ParPool, MutChunk, par_chunks_mut)
use std.thread (SyncMutex)
fn main() io {
  var pool = ParPool.with_workers(2usize)
  let no_c: Option[MutChunk[Int]] = Option.none
  let stashed = SyncMutex.new(no_c)
  var xs: List[Int] = [111, 222, 333, 444]
  par_chunks_mut(ref pool, inout xs, 2usize, fn(c: MutChunk[Int]) io -> Unit {
    stashed.lock()
    stashed.set(Option.some(c))
    stashed.unlock()
  })
  pool.shutdown()
}
""")
    rb_esc = run_cmd([compiler, "build", mc_esc, "--forbid-unsafe", "--no-cache", "--human", "-o", mc_esc_bin])
    if rb_esc.returncode == 0:
        rr_esc = run_cmd([mc_esc_bin], timeout=15)
        assert rr_esc.returncode != 0 and "escaped" in (rr_esc.stdout + rr_esc.stderr), (
            f"expected MutChunk escape panic before return, got rc={rr_esc.returncode}:\n{rr_esc.stdout}\n{rr_esc.stderr}"
        )

    for line in rr.stdout.splitlines():
        if line.startswith(("PAR_JOIN_", "PAR_EARLY_EXIT", "PAR_SORT_1M", "PAR_MAP_200K")):
            print(f"  {line}")
    print(
        f"  std.par full suite + --check-leaks (0 leaks): PASS "
        f"[par_sort 1M: {sort_w1/1000:.1f}ms -> {sort_w8/1000:.1f}ms ({sort_speedup:.2f}x); "
        f"par_map 200K: {map_w1/1000:.1f}ms -> {map_w8/1000:.1f}ms ({map_speedup:.2f}x)]"
    )
    return {
        "par_sort_1m_w1_ms": sort_w1 / 1000.0,
        "par_sort_1m_w8_ms": sort_w8 / 1000.0,
        "par_sort_1m_speedup": sort_speedup,
        "par_map_200k_w1_ms": map_w1 / 1000.0,
        "par_map_200k_w8_ms": map_w8 / 1000.0,
        "par_map_200k_speedup": map_speedup,
    }


# =============================================================================
# 5. Compiler `E1205` `Send` Safety Negative Tests
# =============================================================================

E1205_CASES = {
    "rt_spawn_channel": """module main
use std.runtime (Runtime, Fiber)
fn main() io {
  let ch = Channel.new.[Int](4)
  var rt = Runtime.new() else { return }
  let _ = rt.spawn_int(fn(_f: Fiber) async io -> Int { let _ = ch; 1 })
}
""",
    "rt_handle_spawn_mutex": """module main
use std.runtime (Runtime, Fiber)
fn main() io {
  let m = Mutex.new.[Int](1)
  var rt = Runtime.new() else { return }
  var h = rt.handle()
  let _ = h.spawn_int(fn(_f: Fiber) async io -> Int { let _ = m; 1 })
}
""",
    "rt_free_spawn_task_channel": """module main
use std.runtime (Runtime, Fiber, spawn_task)
fn main() io {
  let ch = Channel.new.[Int](4)
  var rt = Runtime.new() else { return }
  var h = rt.handle()
  let _ = spawn_task(ref h, fn(_f: Fiber) async io -> Int { let _ = ch; 1 })
}
""",
    "joinset_spawn_mutex": """module main
use std.runtime (Runtime, Fiber, JoinSet)
fn main() io {
  let m = Mutex.new.[Int](1)
  var rt = Runtime.new() else { return }
  var h = rt.handle()
  var js: JoinSet[Int] = JoinSet.new()
  (inout js).spawn_task(ref h, fn(_f: Fiber) async io -> Int { let _ = m; 1 })
}
""",
    "actor_spawn_channel": """module main
use std.runtime (Runtime, Fiber, Actor)
fn main() io {
  let ch = Channel.new.[Int](4)
  var rt = Runtime.new() else { return }
  var h = rt.handle()
  let _ = Actor.spawn_actor(ref h, 8usize, 0, fn(_f: Fiber, st: Int, msg: Int) async io fails IoError -> Int {
    let _ = ch
    st + msg
  })
}
""",
    "actor_tell_channel": """module main
use std.runtime (Runtime, Fiber, Actor)
fn main() io {
  var rt = Runtime.new() else { return }
  var h = rt.handle()
  let (aref, _jh) = Actor.spawn_actor(ref h, 8usize, 0, fn(_f: Fiber, st: Int, msg: Channel[Int]) async io fails IoError -> Int {
    let _ = msg
    st
  }) else { return }
  let ch = Channel.new.[Int](4)
  let _ = aref.try_tell(ch)
}
""",
    "supervisor_child_mutex": """module main
use std.runtime (Runtime, Fiber, Supervisor, RestartPolicy)
fn main() io {
  let m = Mutex.new.[Int](1)
  var rt = Runtime.new() else { return }
  var sup = Supervisor.new(rt.handle(), RestartPolicy.one_for_one(2usize, 1000u64))
  let _ = (inout sup).add_child("bad", fn(_f: Fiber) async io fails IoError -> Unit { let _ = m })
}
""",
    "par_join_channel": """module main
use std.par (ParPool, par_join)
fn main() io {
  let ch = Channel.new.[Int](4)
  var pool = ParPool.with_workers(2usize)
  let _ = par_join(ref pool, fn() -> Int { let _ = ch; 1 }, fn() -> Int { 2 })
}
""",
    "par_map_mutex": """module main
use std.par (ParPool, par_map)
fn main() io {
  let m = Mutex.new.[Int](1)
  var pool = ParPool.with_workers(2usize)
  let xs: List[Int] = [1, 2, 3, 4]
  let _ = par_map(ref pool, ref xs, fn(x: Int) -> Int { let _ = m; x + 1 })
}
""",
    "par_reduce_channel": """module main
use std.par (ParPool, par_reduce)
fn main() io {
  let ch = Channel.new.[Int](4)
  var pool = ParPool.with_workers(2usize)
  let xs: List[Int] = [1, 2, 3, 4]
  let _ = par_reduce(ref pool, ref xs, 0, fn(a: Int, b: Int) -> Int { let _ = ch; a + b })
}
""",
    "par_chunks_mut_mutex": """module main
use std.par (ParPool, par_chunks_mut, MutChunk)
fn main() io {
  let m = Mutex.new.[Int](1)
  var pool = ParPool.with_workers(2usize)
  var xs: List[Int] = [1, 2, 3, 4]
  par_chunks_mut(ref pool, inout xs, 2usize, fn(_c: MutChunk[Int]) -> Unit { let _ = m })
}
""",
    "explicit_let_binding_par_map": """module main
use std.par (ParPool, par_map)
fn main() io {
  let ch = Channel.new.[Int](4)
  let f = fn(x: Int) -> Int { let _ = ch; x + 1 }
  var pool = ParPool.with_workers(2usize)
  let xs: List[Int] = [1, 2, 3, 4]
  let _ = par_map(ref pool, ref xs, f)
}
""",
    "explicit_typed_let_binding_par_map": """module main
use std.par (ParPool, par_map)
fn main() io {
  let ch = Channel.new.[Int](4)
  let f: fn(Int) -> Int = fn(x: Int) -> Int { let _ = ch; x + 1 }
  var pool = ParPool.with_workers(2usize)
  let xs: List[Int] = [1, 2, 3, 4]
  let _ = par_map(ref pool, ref xs, f)
}
""",
    "var_reassign_binding_rt_spawn": """module main
use std.runtime (Runtime, Fiber)
fn main() io {
  let ch = Channel.new.[Int](4)
  var f: fn(Fiber) async io -> Int = fn(_fb: Fiber) async io -> Int { 0 }
  f = fn(_fb: Fiber) async io -> Int { let _ = ch; 1 }
  var rt = Runtime.new() else { return }
  let _ = rt.spawn_int(f)
}
""",
    "if_branch_join_binding_par_map": """module main
use std.par (ParPool, par_map)
fn main() io {
  let ch = Channel.new.[Int](4)
  let cond = true
  let f = if cond { fn(x: Int) -> Int { x + 1 } } else { fn(x: Int) -> Int { let _ = ch; x + 2 } }
  var pool = ParPool.with_workers(2usize)
  let xs: List[Int] = [1, 2, 3, 4]
  let _ = par_map(ref pool, ref xs, f)
}
""",
    "nested_struct_mutex_rt_spawn": """module main
use std.runtime (Runtime, Fiber)
struct Wrap { m: Mutex[Int] }
fn main() io {
  let w = Wrap(m: Mutex.new.[Int](1))
  var rt = Runtime.new() else { return }
  let _ = rt.spawn_int(fn(_f: Fiber) async io -> Int { let _ = w; 1 })
}
""",
    "task_capture_par_join": """module main
use std.par (ParPool, par_join)
fn helper() async -> Int { 42 }
fn main() async io {
  var pool = ParPool.with_workers(2usize)
  let _ = scope {
    let t = spawn helper()
    let _ = par_join(ref pool, fn() -> Int { let _ = t; 1 }, fn() -> Int { 2 })
    0
  }
}
""",
    "select2_channel": """module main
use std.runtime (Runtime, Fiber, select2)
fn main() io {
  var rt = Runtime.new() else { return }
  let _ = rt.block_on(fn(f: Fiber) async io -> Int {
    let ch = Channel.new.[Int](4)
    let _ = select2(ref f, fn(_cf: Fiber) async io fails IoError -> Int { let _ = ch; 1 }, fn(_cf: Fiber) async io fails IoError -> Int { 2 })
    0
  })
}
""",
    "select3_mutex": """module main
use std.runtime (Runtime, Fiber, select3)
fn main() io {
  var rt = Runtime.new() else { return }
  let _ = rt.block_on(fn(f: Fiber) async io -> Int {
    let m = Mutex.new.[Int](0)
    let _ = select3(ref f, fn(_cf: Fiber) async io fails IoError -> Int { 1 }, fn(_cf: Fiber) async io fails IoError -> Int { let _ = m; 2 }, fn(_cf: Fiber) async io fails IoError -> Int { 3 })
    0
  })
}
""",
    "race_channel": """module main
use std.runtime (Runtime, Fiber, race)
fn main() io {
  var rt = Runtime.new() else { return }
  let _ = rt.block_on(fn(f: Fiber) async io -> Int {
    let ch = Channel.new.[Int](4)
    let _ = race(ref f, fn(_cf: Fiber) async io fails IoError -> Int { let _ = ch; 1 }, fn(_cf: Fiber) async io fails IoError -> Int { 2 })
    0
  })
}
""",
    "join2_mutex": """module main
use std.runtime (Runtime, Fiber, join2)
fn main() io {
  var rt = Runtime.new() else { return }
  let _ = rt.block_on(fn(f: Fiber) async io -> Int {
    let m = Mutex.new.[Int](0)
    let _ = join2(ref f, fn(_cf: Fiber) async io -> Int { let _ = m; 1 }, fn(_cf: Fiber) async io -> Int { 2 })
    0
  })
}
""",
    "try_join2_channel": """module main
use std.runtime (Runtime, Fiber, try_join2)
fn main() io {
  var rt = Runtime.new() else { return }
  let _ = rt.block_on(fn(f: Fiber) async io -> Int {
    let ch = Channel.new.[Int](4)
    let _ = try_join2(ref f, fn(_cf: Fiber) async io fails IoError -> Int { let _ = ch; 1 }, fn(_cf: Fiber) async io fails IoError -> Int { 2 })
    0
  })
}
""",
    "try_join_all_channel": """module main
use std.runtime (Runtime, Fiber, try_join_all)
fn main() io {
  var rt = Runtime.new() else { return }
  let _ = rt.block_on(fn(f: Fiber) async io -> Int {
    let ch = Channel.new.[Int](4)
    let xs: List[fn(Fiber) async io fails IoError -> Int] = [fn(_cf: Fiber) async io fails IoError -> Int { let _ = ch; 1 }]
    let _ = try_join_all(ref f, xs)
    0
  })
}
""",
    "rwlock_new_mutex": """module main
use std.runtime (RwLock)
fn main() io {
  let _ = RwLock.new(Mutex.new.[Int](0))
}
""",
    "async_rwlock_new_channel": """module main
use std.runtime (AsyncRwLock)
fn main() io {
  let _ = AsyncRwLock.new(Channel.new.[Int](4))
}
""",
    "oncecell_set_mutex": """module main
use std.runtime (OnceCell)
fn main() io {
  let oc: OnceCell[Mutex[Int]] = OnceCell.new()
  let _ = oc.set(Mutex.new.[Int](0))
}
""",
    "oncecell_get_or_init_capture": """module main
use std.runtime (OnceCell)
fn main() io {
  let ch = Channel.new.[Int](4)
  let oc: OnceCell[Int] = OnceCell.new()
  let _ = oc.get_or_init(fn() io -> Int { let _ = ch; 1 })
}
""",
    "oncecell_get_or_init_return_channel": """module main
use std.runtime (OnceCell)
fn main() io {
  let oc: OnceCell[Channel[Int]] = OnceCell.new()
  let _ = oc.get_or_init(fn() io -> Channel[Int] { Channel.new.[Int](4) })
}
""",
    "watch_channel_mutex": """module main
use std.runtime (watch_channel)
fn main() io {
  let _ = watch_channel(Mutex.new.[Int](0))
}
""",
    "broadcast_channel_mutex": """module main
use std.runtime (broadcast_channel)
fn main() io {
  let _ = broadcast_channel.[Mutex[Int]](4usize)
}
""",
    "sync_mutex_new_mutex": """module main
use std.thread (SyncMutex)
fn main() io {
  let _ = SyncMutex.new(Mutex.new.[Int](0))
}
""",
    "sync_mutex_set_bad_cb": """module main
use std.thread (SyncMutex)
fn main() io {
  let ch = Channel.new.[Int](4)
  let sm = SyncMutex.new(fn() -> Int { 0 })
  sm.lock()
  sm.set(fn() -> Int { let _ = ch; 1 })
  sm.unlock()
}
""",
    "sync_channel_new_channel": """module main
use std.thread (SyncChannel)
fn main() io {
  let _ = SyncChannel.new.[Channel[Int]](4usize)
}
""",
    "struct_wrapper_cb_direct_par_join": """module main
use std.par (ParPool, par_join)
struct CbWrap { cb: fn() -> Int }
fn main() io {
  let ch = Channel.new.[Int](4)
  let w = CbWrap(cb: fn() -> Int { let _ = ch; 1 })
  var pool = ParPool.with_workers(2usize)
  let _ = par_join(ref pool, w.cb, fn() -> Int { 2 })
}
""",
    "struct_wrapper_cb_captured_par_join": """module main
use std.par (ParPool, par_join)
struct CbWrap { cb: fn() -> Int }
fn main() io {
  let ch = Channel.new.[Int](4)
  let w = CbWrap(cb: fn() -> Int { let _ = ch; 1 })
  var pool = ParPool.with_workers(2usize)
  let _ = par_join(ref pool, fn() -> Int { (w.cb)() }, fn() -> Int { 2 })
}
""",
    "list_literal_cb_par_join": """module main
use std.par (ParPool, par_join)
fn main() io {
  let ch = Channel.new.[Int](4)
  let fns: List[fn() -> Int] = [fn() -> Int { let _ = ch; 1 }]
  var pool = ParPool.with_workers(2usize)
  let _ = par_join(ref pool, fns[0usize], fn() -> Int { 2 })
}
""",
    "list_push_cb_spawn_task": """module main
use std.runtime (Runtime, Fiber, spawn_task)
fn main() io {
  let ch = Channel.new.[Int](4)
  var fns: List[fn() -> Int] = List.empty()
  (inout fns).push(fn() -> Int { let _ = ch; 1 })
  var rt = Runtime.new() else { return }
  var h = rt.handle()
  let _ = spawn_task(ref h, fn(_f: Fiber) async io -> Int { (fns[0usize])() })
}
""",
    "field_assign_cb_par_join": """module main
use std.par (ParPool, par_join)
struct CbWrap { cb: fn() -> Int }
fn main() io {
  let ch = Channel.new.[Int](4)
  var w = CbWrap(cb: fn() -> Int { 0 })
  w.cb = fn() -> Int { let _ = ch; 1 }
  var pool = ParPool.with_workers(2usize)
  let _ = par_join(ref pool, w.cb, fn() -> Int { 2 })
}
""",
    "tuple_destruct_cb_par_join": """module main
use std.par (ParPool, par_join)
fn main() io {
  let ch = Channel.new.[Int](4)
  let pair = (fn() -> Int { let _ = ch; 1 }, 2)
  let (f, _) = pair
  var pool = ParPool.with_workers(2usize)
  let _ = par_join(ref pool, f, fn() -> Int { 2 })
}
""",
    "match_option_cb_par_join": """module main
use std.par (ParPool, par_join)
fn main() io {
  let ch = Channel.new.[Int](4)
  let opt: Option[fn() -> Int] = Option.some(fn() -> Int { let _ = ch; 1 })
  var pool = ParPool.with_workers(2usize)
  match opt {
    .some(f) { let _ = par_join(ref pool, f, fn() -> Int { 2 }) }
    .none {}
  }
}
""",
    "cross_fn_make_bad_spawn": """module main
use std.runtime (Runtime, Fiber)
fn make_bad() -> fn() -> Int {
  let ch = Channel.new.[Int](2usize)
  fn() -> Int { let _ = ch.len(); 1 }
}
fn main() io {
  let f = make_bad()
  var rt = Runtime.new() else { return }
  let _ = rt.spawn_int(fn(_fib: Fiber) async io -> Int { f() })
}
""",
    "cross_fn_forward_make_bad_par": """module main
use std.par (ParPool, par_join)
fn main() io {
  let f = make_bad_later()
  var pool = ParPool.with_workers(2usize)
  let _ = par_join(ref pool, f, fn() -> Int { 2 })
}
fn make_bad_later() -> fn() -> Int {
  let ch = Channel.new.[Int](2usize)
  fn() -> Int { let _ = ch.len(); 1 }
}
""",
    "cross_fn_hide_ch_thread": """module main
use std.thread (Thread)
fn hide_ch(ch: Channel[Int]) -> fn() -> Int {
  fn() -> Int { let _ = ch.len(); 1 }
}
fn main() io {
  let ch = Channel.new.[Int](2usize)
  let f = hide_ch(ch)
  let _ = Thread.start_io(fn() io -> Int { f() })
}
""",
    "cross_fn_make_wrap_par": """module main
use std.par (ParPool, par_join)
struct CbWrap { cb: fn() -> Int }
fn make_wrap() -> CbWrap {
  let ch = Channel.new.[Int](2usize)
  CbWrap(cb: fn() -> Int { let _ = ch.len(); 1 })
}
fn main() io {
  let w = make_wrap()
  var pool = ParPool.with_workers(2usize)
  let _ = par_join(ref pool, w.cb, fn() -> Int { 2 })
}
""",
    "cross_fn_helper_run_on": """module main
use std.runtime (Runtime, Fiber)
fn run_on(ref rt: Runtime, f: fn() -> Int) io {
  let _ = rt.spawn_int(fn(_fib: Fiber) async io -> Int { f() })
}
fn main() io {
  let ch = Channel.new.[Int](2usize)
  var rt = Runtime.new() else { return }
  run_on(ref rt, fn() -> Int { let _ = ch.len(); 1 })
}
""",
    "cross_fn_transitive_helper_run_on": """module main
use std.runtime (Runtime, Fiber)
fn main() io {
  let ch = Channel.new.[Int](2usize)
  var rt = Runtime.new() else { return }
  outer_run(ref rt, id_fn(fn() -> Int { let _ = ch.len(); 1 }))
}
fn id_fn(f: fn() -> Int) -> fn() -> Int { f }
fn outer_run(ref rt: Runtime, f: fn() -> Int) io { inner_run(ref rt, f) }
fn inner_run(ref rt: Runtime, f: fn() -> Int) io {
  let _ = rt.spawn_int(fn(_fib: Fiber) async io -> Int { f() })
}
""",
}


def test_e1205_send_safety(compiler: Path, tmp: Path):
    print("[5/6] Verifying compiler `E1205` Send safety negative tests...")
    passed = 0
    for name, src in E1205_CASES.items():
        p = tmp / f"e1205_{name}.swt"
        p.write_text(src)
        r = run_cmd([compiler, "check", p, "--forbid-unsafe", "--human"])
        out = r.stdout + r.stderr
        assert r.returncode != 0 and "E1205" in out, f"E1205 expected for {name}, got rc={r.returncode}:\n{out}"
        passed += 1

    # Also check packages/fibers Send enforcement (spawn_int AND fibers.combinators select2/race/join2/try_join2
    # with Channel/Mutex declared INSIDE rt.block_on so the combinator itself fires E1205!)
    for fname, fsrc in (
        ("fib_e1205", """module fib_e1205.main
use fibers (Runtime, Fiber)
fn main() io {
  let ch = Channel.new.[Int](4)
  var rt = Runtime.new() else { return }
  let _ = rt.spawn_int(fn(_f: Fiber) async io -> Int { let _ = ch; 1 })
}
"""),
        ("fib_sel_e1205", """module fib_sel_e1205.main
use fibers (Runtime, Fiber, select2)
fn main() io {
  var rt = Runtime.new() else { return }
  let _ = rt.block_on(fn(f: Fiber) async io -> Int {
    let ch = Channel.new.[Int](2usize)
    let _ = select2(ref f, fn(_cf: Fiber) async io fails IoError -> Int { let _ = ch; 1 }, fn(_cf: Fiber) async io fails IoError -> Int { 2 })
    0
  })
}
"""),
        ("fib_race_e1205", """module fib_race_e1205.main
use fibers (Runtime, Fiber, race)
fn main() io {
  var rt = Runtime.new() else { return }
  let _ = rt.block_on(fn(f: Fiber) async io -> Int {
    let ch = Channel.new.[Int](2usize)
    let _ = race(ref f, fn(_cf: Fiber) async io fails IoError -> Int { let _ = ch; 1 }, fn(_cf: Fiber) async io fails IoError -> Int { 2 })
    0
  })
}
"""),
        ("fib_join2_e1205", """module fib_join2_e1205.main
use fibers (Runtime, Fiber, join2)
fn main() io {
  var rt = Runtime.new() else { return }
  let _ = rt.block_on(fn(f: Fiber) async io -> Int {
    let m = Mutex.new.[Int](0)
    let _ = join2(ref f, fn(_cf: Fiber) async io -> Int { let _ = m; 1 }, fn(_cf: Fiber) async io -> Int { 2 })
    0
  })
}
"""),
        ("fib_try_join2_e1205", """module fib_try_join2_e1205.main
use fibers (Runtime, Fiber, try_join2)
fn main() io {
  var rt = Runtime.new() else { return }
  let _ = rt.block_on(fn(f: Fiber) async io -> Int {
    let ch = Channel.new.[Int](2usize)
    let _ = try_join2(ref f, fn(_cf: Fiber) async io fails IoError -> Int { let _ = ch; 1 }, fn(_cf: Fiber) async io fails IoError -> Int { 2 })
    0
  })
}
"""),
    ):
        fpkg = make_pkg(tmp, fname, fsrc, with_fibers=True)
        rf = run_cmd([compiler, "check", fpkg, "--human"])
        out_f = rf.stdout + rf.stderr
        assert rf.returncode != 0 and "E1205" in out_f, f"E1205 expected for {fname}, got rc={rf.returncode}:\n{out_f}"
        passed += 1

    # Positive check: single-threaded helper, id_fn(good), run_on(good), and scalar result of local-cap closure must ALL compile cleanly!
    ok_src = tmp / "e1205_no_fp.swt"
    ok_src.write_text("""module main
use std.par (ParPool, par_join)
use std.runtime (Runtime, Fiber)
fn call_locally(f: fn() -> Int) -> Int { f() }
fn id_fn(f: fn() -> Int) -> fn() -> Int { f }
fn run_on(ref rt: Runtime, f: fn() -> Int) io {
  let _ = rt.spawn_int(fn(_fib: Fiber) async io -> Int { f() })
}
fn main() io {
  let ch = Channel.new.[Int](4)
  let f = fn() -> Int { let _ = ch; 42 }
  let x = call_locally(f)
  let good = id_fn(fn() -> Int { x + 1 })
  var rt = Runtime.new() else { return }
  run_on(ref rt, good)
  rt.shutdown()
  var pool = ParPool.with_workers(2usize)
  let _ = par_join(ref pool, fn() -> Int { x + 1 }, fn() -> Int { 2 })
  pool.shutdown()
}
""")
    r_ok = run_cmd([compiler, "check", ok_src, "--forbid-unsafe", "--human"])
    assert r_ok.returncode == 0, f"unexpected E1205 false positive:\n{r_ok.stdout}\n{r_ok.stderr}"
    print(f"  E1205 Send safety negative checks ({passed}/{passed}) + 0 false positives: PASS")
    return passed


# =============================================================================
# 6. AArch64 QEMU Parity
# =============================================================================

A64_PARITY_SRC = r'''module a64_parity.main

use std.io (println)
use std.rt (heap_live_count)
use std.runtime (
  Runtime, Fiber, JoinSet, RwLock, AsyncRwLock, Barrier, AsyncBarrier,
  OnceCell, Actor, Reply, Supervisor, RestartPolicy, select3, try_join_all
)
use std.par (
  ParPool, MutChunk, par_join, par_map, par_filter, par_reduce,
  par_scan, par_any, par_all, par_find_first, par_chunks_mut, par_sort
)

enum Msg { inc(Int, Reply[Int]) }

fn rec_sum(ref pool: ParPool, depth: Int) io -> Int {
  if depth <= 0 { return 1 }
  let (a, b) = par_join(
    ref pool,
    fn() io -> Int { rec_sum(ref pool, depth - 1) },
    fn() io -> Int { rec_sum(ref pool, depth - 1) }
  )
  a + b
}

fn run_parity() io -> Int {
  let rw = RwLock.new(5)
  if true {
    var wg = rw.write()
    (inout wg).set(15)
  }
  if rw.read().get() != 15 { return 1 }
  let oc: OnceCell[Int] = OnceCell.new()
  if oc.get_or_init(fn() io -> Int { 33 }) != 33 { return 2 }

  var rt = Runtime.with_workers(2usize) else { return 3 }
  let rres = rt.block_on(fn(f: Fiber) async io -> Int {
    var h = f.runtime_handle() else { return -1 }
    let arw = AsyncRwLock.new(10)
    if true {
      var wg = arw.write(ref f) else { return -2 }
      (inout wg).set(42)
    }
    if (arw.read(ref f) else { return -3 }).get() != 42 { return -4 }
    let ab = AsyncBarrier.new(1usize)
    if !(ab.wait(ref f) else { return -5 }) { return -6 }
    var js: JoinSet[Int] = JoinSet.new()
    (inout js).spawn_task(ref h, fn(_cf: Fiber) async io -> Int { 20 })
    (inout js).spawn_task(ref h, fn(_cf: Fiber) async io -> Int { 22 })
    var s = 0
    loop {
      match (inout js).join_next(ref f) {
        .ok(.none) { break }
        .ok(.some(.ok(v))) { s += v }
        .ok(.some(.err(_))) { return -7 }
        .err(_) { return -7 }
      }
    }
    let (aref, jh) = Actor.spawn_actor(ref h, 4usize, 0, fn(_af: Fiber, st: Int, m: Msg) async io fails IoError -> Int {
      match m { .inc(d, r) { let ns = st + d; let _ = r.respond(ns); ns } }
    }) else { return -8 }
    let av = aref.ask_int(ref f, fn(r: Reply[Int]) -> Msg { Msg.inc(7, r) }) else { return -9 }
    aref.stop()
    let fin = jh.join(ref f) else { return -10 }
    if s != 42 || av != 7 || fin != 7 { return -11 }
    0
  }) else { return 4 }
  rt.shutdown()
  if rres != 0 { return 10 - rres }

  var pool = ParPool.with_workers(2usize)
  if rec_sum(ref pool, 7) != 128 { return 20 }
  var xs: List[Int] = List.with_capacity(4096usize)
  var i = 0
  while i < 4096 { (inout xs).push(4096 - i); i += 1 }
  let sm = par_reduce(ref pool, ref xs, 0, fn(a: Int, b: Int) -> Int { a + b })
  if sm != 8390656 { return 21 }
  let sc = par_scan(ref pool, ref xs, 0, fn(a: Int, b: Int) -> Int { a + b })
  if sc[4095usize] != 8390656 { return 22 }
  if !par_any(ref pool, ref xs, fn(x: Int) -> Bool { x == 100 }) { return 23 }
  if !par_all(ref pool, ref xs, fn(x: Int) -> Bool { x > 0 }) { return 24 }
  match par_find_first(ref pool, ref xs, fn(x: Int) -> Bool { x == 4000 }) {
    .some(v) { if v != 4000 { return 25 } }
    .none { return 25 }
  }
  par_chunks_mut(ref pool, inout xs, 256usize, fn(c: MutChunk[Int]) -> Unit {
    if c.len() > 0usize { c.set(0usize, c.get(0usize)) }
  })
  par_sort(ref pool, inout xs)
  if xs[0usize] != 1 || xs[4095usize] != 4096 { return 26 }
  pool.shutdown()
  0
}

fn main() io {
  let rc = run_parity()
  let live = heap_live_count()
  println("A64_PARITY rc={rc} live={live}")
}
'''


def test_aarch64_qemu_parity(compiler: Path, tmp: Path):
    qemu = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")
    if not qemu:
        print("[6/6] SKIP AArch64 QEMU parity (qemu-aarch64-static not installed)")
        return False
    print(f"[6/6] Running AArch64 QEMU parity ({qemu})...")
    src = tmp / "a64_parity.swt"
    exe = tmp / "a64_parity"
    src.write_text(A64_PARITY_SRC)
    rb = run_cmd([
        compiler, "build", src, "--target", "aarch64-linux",
        "--forbid-unsafe", "--release", "--no-cache", "--human", "-o", exe,
    ])
    assert rb.returncode == 0, f"AArch64 build failed:\n{rb.stdout}\n{rb.stderr}"
    ok, err = assert_zero_libc_pie(exe)
    assert ok, f"AArch64 ELF check failed: {err}"
    rr = run_cmd([qemu, exe], timeout=90)
    assert rr.returncode == 0, f"AArch64 QEMU run failed (rc={rr.returncode}):\n{rr.stdout}\n{rr.stderr}"
    m = re.search(r"A64_PARITY rc=(\d+) live=(\d+)", rr.stdout)
    assert m, f"unexpected AArch64 output:\n{rr.stdout}"
    assert int(m.group(1)) == 0, f"AArch64 parity test failed with code {m.group(1)}"
    assert int(m.group(2)) == 0, f"AArch64 parity leaked {m.group(2)} allocations"
    print("  AArch64 QEMU parity (std.runtime + std.par, --forbid-unsafe, 0 leaks): PASS")
    return True


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, default=ROOT / "build/sweat-stage2")
    args = parser.parse_args()
    compiler = args.compiler.resolve()
    assert compiler.exists(), f"compiler not found: {compiler}"

    with tempfile.TemporaryDirectory(prefix="sweat-std-runtime-par-") as td:
        tmp = Path(td)
        test_hello_and_cold_invariants(compiler, tmp)
        test_five_targets(compiler, tmp)
        test_std_runtime_suite(compiler, tmp)
        bench = test_std_par_suite(compiler, tmp)
        e1205_n = test_e1205_send_safety(compiler, tmp)
        a64_ok = test_aarch64_qemu_parity(compiler, tmp)

    print(
        f"\nALL std.runtime + std.par + E1205 TESTS PASSED "
        f"(5 targets, {e1205_n} E1205 checks, AArch64 QEMU={'PASS' if a64_ok else 'SKIP'}, "
        f"par_sort 1M={bench['par_sort_1m_speedup']:.2f}x, par_map 200K={bench['par_map_200k_speedup']:.2f}x)"
    )


if __name__ == "__main__":
    main()
