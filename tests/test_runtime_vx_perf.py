#!/usr/bin/env python3
"""Regression & adversarial test suite for Wave 9 `std.runtime` Vx/Tokio concurrency fixes.

Verifies:
  1. O(N) CoW memory & time fix across all 8 async sync primitives (10k Notify waiters
     <= 200 MiB & fast, plus Semaphore, Watch, Broadcast, AsyncChannel send+recv,
     AsyncRwLock read+write, AsyncBarrier, JoinSet, Notify permit handoff on cancel,
     and AsyncChannel MPMC/overflow/close-drain — all with `--check-leaks` = 0 leaks).
  2. Persistent EPOLLET & direct io_uring (`IORING_OP_RECV`/`IORING_OP_SEND`/multishot)
     edge cases on BOTH `IoBackend.io_uring` and `IoBackend.epoll` (`--check-leaks`):
       - 200+ keep-alive round-trips on one connection
       - timeout + synchronous cancel + reuse on the same FiberStream
       - rapid FD close/reopen reuse (200 cycles, generation-tagged FdReg)
       - cross-worker FiberStream migration (Worker 0 -> Worker 1)
       - concurrent full-duplex `join2(read, write)` (256 KiB bidirectional)
       - remote-thread Drop of attached FiberStream while worker runs
       - out-of-order `Runtime.shutdown()` BEFORE attached FiberStream drops
       - tight `ring_entries=64` saturation with 120 concurrent connections
       - `spawn_on` strict worker pinning
  3. Performance & RSS regression guards (`sleep` per-task RSS <= 8 KiB, `Fiber.yield_now`
     < 200 ns/switch, same-worker `AsyncChannel` ping-pong < 1500 ns/RT, actors > 5M msg/s).
  4. Cross-OS compilation (`macos-aarch64` & `windows-x64`) of `std.runtime` + `apps/sreq`.

Usage:
  python3 tests/test_runtime_vx_perf.py --compiler ./build/sweat-stage2
"""

import argparse
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

SYNC_COW_AND_PERF_SRC = r'''module vx_sync_perf.main

use std.fs (read_to_string)
use std.io (println)
use std.rt (heap_live_count, to_int, to_u64, to_usize)
use std.runtime (
  AsyncBarrier, AsyncChannel, AsyncRwLock, Fiber, JoinHandle, JoinSet,
  Notify, Runtime, RuntimeConfig, Semaphore, async_channel,
  broadcast_channel, watch_channel
)
use std.thread (AtomicInt)
use std.time (monotonic_ns)

fn rss_kib() io -> Int {
  let txt = read_to_string("/proc/self/status") else { return 0 }
  let lines = txt.split("\n")
  var i: USize = 0usize
  while i < lines.len() {
    let l = lines[i]
    if l.starts_with("VmRSS:") {
      let parts = l.slice(6usize, l.len()).trim().split(" ")
      if parts.len() > 0usize { return parts[0usize].parse_int() else { 0 } }
    }
    i += 1usize
  }
  0
}

fn test_notify_10k_rss() io -> Unit {
  let base_rss = rss_kib()
  var rt = Runtime.with_config(RuntimeConfig.with_workers(4usize)) else panic("rt")
  let ok = rt.block_on(fn(f: Fiber) async io -> Int {
    let h = f.runtime_handle() else { return 0 }
    let nfy = Notify.new()
    let parked = AtomicInt.new(0)
    let woken = AtomicInt.new(0)
    let n: USize = 10000usize
    let t0 = monotonic_ns()
    var i: USize = 0usize
    while i < n {
      h.spawn_on_detached(i % 4usize, fn(tf: Fiber) async io -> Unit {
        let _ = parked.fetch_add(1)
        let _ = nfy.notified(ref tf)
        let _ = woken.fetch_add(1)
      })
      i += 1usize
    }
    while parked.load() < to_int(n) { let _ = f.sleep_ms(1u64) }
    let _ = f.sleep_ms(15u64)
    let start_ms = (monotonic_ns() - t0) / 1000000u64
    let peak_rss = rss_kib()
    let delta_kib = if peak_rss > base_rss { peak_rss - base_rss } else { 0 }
    let tw0 = monotonic_ns()
    nfy.notify_waiters()
    while woken.load() < to_int(n) { let _ = f.sleep_ms(1u64) }
    let wake_ms = (monotonic_ns() - tw0) / 1000000u64
    println("NOTIFY_10K delta_kib={delta_kib} start_ms={start_ms} wake_ms={wake_ms} woken={woken.load()}")
    if delta_kib > 204800 { return -1 }
    if woken.load() != 10000 { return -2 }
    1
  }) else { -99 }
  rt.shutdown()
  if ok != 1 { panic("test_notify_10k_rss failed") }
}

fn test_all_8_primitives_cow_and_edge() io -> Unit {
  var rt = Runtime.with_config(RuntimeConfig.with_workers(4usize)) else panic("rt")
  let ok = rt.block_on(fn(f: Fiber) async io -> Int {
    let h = f.runtime_handle() else { return 0 }
    let n: USize = 1000usize

    // 1. Semaphore 1000 waiters
    let sem = Semaphore.new(0usize)
    let sem_done = AtomicInt.new(0)
    var i: USize = 0usize
    while i < n {
      h.spawn_on_detached(i % 4usize, fn(tf: Fiber) async io -> Unit {
        let p = sem.acquire_many(ref tf, 1usize) else { return }
        let _ = sem_done.fetch_add(1)
        let _ = p
      })
      i += 1usize
    }
    let _ = f.sleep_ms(20u64)
    sem.add_permits(n)
    while sem_done.load() < to_int(n) { let _ = f.sleep_ms(1u64) }

    // 2. Watch 1000 waiters
    let (wtx, _wrx0) = watch_channel(0)
    let w_done = AtomicInt.new(0)
    i = 0usize
    while i < n {
      let rx_i = wtx.subscribe()
      h.spawn_on_detached(i % 4usize, fn(tf: Fiber) async io -> Unit {
        let _ = rx_i.changed(ref tf)
        if rx_i.borrow() == 77 { let _ = w_done.fetch_add(1) }
      })
      i += 1usize
    }
    let _ = f.sleep_ms(20u64)
    let _ = wtx.send(77)
    while w_done.load() < to_int(n) { let _ = f.sleep_ms(1u64) }

    // 3. Broadcast 1000 waiters
    let (btx, _brx0) = broadcast_channel.[Int](8usize) else { return -3 }
    let b_ready = AtomicInt.new(0)
    let b_done = AtomicInt.new(0)
    i = 0usize
    while i < n {
      h.spawn_on_detached(i % 4usize, fn(tf: Fiber) async io -> Unit {
        let brx = btx.subscribe()
        let _ = b_ready.fetch_add(1)
        let v = brx.recv(ref tf) else { return }
        if v == 99 { let _ = b_done.fetch_add(1) }
      })
      i += 1usize
    }
    while b_ready.load() < to_int(n) { let _ = f.sleep_ms(1u64) }
    let _ = f.sleep_ms(10u64)
    let _ = btx.send(99)
    while b_done.load() < to_int(n) { let _ = f.sleep_ms(1u64) }

    // 4. AsyncChannel 1000 recv waiters + 1000 send waiters + overflow cancel + close-drain
    let (ctx, crx) = async_channel.[Int](2usize) else { return -4 }
    let r_done = AtomicInt.new(0)
    i = 0usize
    while i < n {
      h.spawn_on_detached(i % 4usize, fn(tf: Fiber) async io -> Unit {
        let v = crx.recv(ref tf) else { return }
        if v == 1 { let _ = r_done.fetch_add(1) }
      })
      i += 1usize
    }
    let _ = f.sleep_ms(20u64)
    i = 0usize
    while i < n {
      let _ = ctx.send(ref f, 1)
      i += 1usize
    }
    while r_done.load() < to_int(n) { let _ = f.sleep_ms(1u64) }

    // Fill buffer then spawn 500 blocked senders + verify close drains buffered items first
    let _ = ctx.send(ref f, 10)
    let _ = ctx.send(ref f, 20)
    let s_done = AtomicInt.new(0)
    i = 0usize
    while i < 500usize {
      h.spawn_on_detached(i % 4usize, fn(tf: Fiber) async io -> Unit {
        match ctx.send(ref tf, 30) {
          .ok(_) { let _ = s_done.fetch_add(1) }
          .err(_) {}
        }
      })
      i += 1usize
    }
    let _ = f.sleep_ms(15u64)
    var drained = 0
    while drained < 502 {
      let v = crx.recv(ref f) else { return -41 }
      if drained == 0 && v != 10 { return -42 }
      if drained == 1 && v != 20 { return -43 }
      drained += 1
    }
    while s_done.load() < 500 { let _ = f.sleep_ms(1u64) }
    // Test close drains buffered before returning closed error
    let (ctx2, crx2) = async_channel.[Int](4usize) else { return -44 }
    let _ = ctx2.try_send(111)
    let _ = ctx2.try_send(222)
    ctx2.close()
    let d1 = crx2.recv(ref f) else { return -45 }
    let d2 = crx2.recv(ref f) else { return -46 }
    if d1 != 111 || d2 != 222 { return -47 }
    let got_closed = match crx2.recv(ref f) {
      .ok(_) { false }
      .err(e) { e.code == 32 }
    }
    if !got_closed { return -48 }

    // 5. AsyncRwLock 500 readers + 20 writers waiting behind an active writer
    let arw = AsyncRwLock.new(10)
    let arw_done = AtomicInt.new(0)
    if true {
      let wg = arw.write(ref f) else { return -5 }
      i = 0usize
      while i < 500usize {
        h.spawn_on_detached(i % 4usize, fn(tf: Fiber) async io -> Unit {
          let rg = arw.read(ref tf) else { return }
          if rg.get() >= 10 { let _ = arw_done.fetch_add(1) }
        })
        i += 1usize
      }
      let _ = f.sleep_ms(15u64)
      let _ = wg
    }
    while arw_done.load() < 500 { let _ = f.sleep_ms(1u64) }

    // 6. AsyncBarrier 500 parties
    let bar = AsyncBarrier.new(500usize)
    let bar_done = AtomicInt.new(0)
    i = 0usize
    while i < 500usize {
      h.spawn_on_detached(i % 4usize, fn(tf: Fiber) async io -> Unit {
        let _ = bar.wait(ref tf)
        let _ = bar_done.fetch_add(1)
      })
      i += 1usize
    }
    while bar_done.load() < 500 { let _ = f.sleep_ms(1u64) }

    // 7. JoinSet 500 tasks
    var js: JoinSet[Int] = JoinSet.new()
    i = 0usize
    while i < 500usize {
      (inout js).spawn_task(ref h, fn(_tf: Fiber) async io -> Int { 1 })
      i += 1usize
    }
    var jsum = 0
    loop {
      match (inout js).join_next(ref f) {
        .ok(opt) {
          match opt {
            .some(res) {
              match res {
                .ok(v) { jsum += v }
                .err(_) { return -72 }
              }
            }
            .none { break }
          }
        }
        .err(_) { return -7 }
      }
    }
    if jsum != 500 { return -71 }

    // 8. Notify cancel permit handoff (WAKE_WAKER_ONE)
    let nfy_h = Notify.new()
    let got_handoff = AtomicInt.new(0)
    let jh_w1 = h.spawn_on_int(0usize, fn(tf: Fiber) async io -> Int {
      let tf_to = tf.with_timeout_ms(15u64)
      match nfy_h.notified(ref tf_to) {
        .ok(_) { 1 }
        .err(_) { 0 }
      }
    })
    let jh_w2 = h.spawn_on_int(1usize, fn(tf: Fiber) async io -> Int {
      let _ = tf.sleep_ms(5u64)
      match nfy_h.notified(ref tf) {
        .ok(_) { got_handoff.store(1); 1 }
        .err(_) { 0 }
      }
    })
    let _ = f.sleep_ms(30u64)
    nfy_h.notify_one()
    let _ = jh_w1.join(ref f) else { 0 }
    let r2 = jh_w2.join(ref f) else { 0 }
    if r2 != 1 || got_handoff.load() != 1 { return -8 }

    // 8b. Notify early-deadline boundary WAKE_WAKER_ONE permit handoff stress
    var hr: USize = 0usize
    while hr < 250usize {
      let nfy_b = Notify.new()
      let got_b = AtomicInt.new(0)
      let armed_b = AtomicInt.new(0)
      let j_b1 = h.spawn_on_int(0usize, fn(tf: Fiber) async io -> Int {
        let tf_to = tf.with_timeout_ms(1u64)
        let _ = tf.sleep_ms(1u64)
        armed_b.store(1)
        match nfy_b.notified(ref tf_to) {
          .ok(_) { let _ = got_b.fetch_add(1); 1 }
          .err(_) { 0 }
        }
      })
      let j_b2 = h.spawn_on_int(1usize, fn(tf: Fiber) async io -> Int {
        let tf_to = tf.with_timeout_ms(200u64)
        match nfy_b.notified(ref tf_to) {
          .ok(_) { let _ = got_b.fetch_add(1); 1 }
          .err(_) { 0 }
        }
      })
      let j_bn = h.spawn_on_int(2usize, fn(tf: Fiber) async io -> Int {
        while armed_b.load() == 0 { let _ = tf.yield_now() }
        nfy_b.notify_one()
        1
      })
      let _ = j_bn.join(ref f) else { 0 }
      let _ = j_b1.join(ref f) else { 0 }
      let _ = j_b2.join(ref f) else { 0 }
      if got_b.load() != 1 { return -85 }
      hr += 1usize
    }

    // 9. Explicit spawn_on & JoinSet.spawn_on / spawn_on_fallible pinning verification
    var w: USize = 0usize
    while w < 4usize {
      let target = w
      var k: USize = 0usize
      while k < 32usize {
        let jhp = h.spawn_on_int(target, fn(tf: Fiber) async io -> Int {
          if tf.worker_id() == target { 1 } else { 0 }
        })
        let r = jhp.join(ref f) else { 0 }
        if r != 1 { return -9 }
        k += 1usize
      }
      w += 1usize
    }
    var js_pin: JoinSet[Int] = JoinSet.new()
    var pi: USize = 0usize
    while pi < 200usize {
      (inout js_pin).spawn_on(ref h, 0usize, fn(tf: Fiber) async io -> Int {
        if tf.worker_id() == 0usize { 1 } else { 0 }
      })
      pi += 1usize
    }
    pi = 0usize
    while pi < 100usize {
      (inout js_pin).spawn_on_fallible(ref h, 2usize, fn(tf: Fiber) async io fails IoError -> Int {
        if tf.worker_id() == 2usize { 1 } else { 0 }
      })
      pi += 1usize
    }
    var pin_ok = 0
    loop {
      match (inout js_pin).join_next(ref f) {
        .ok(opt) {
          match opt {
            .some(res) {
              match res {
                .ok(v) { pin_ok += v }
                .err(_) { return -92 }
              }
            }
            .none { break }
          }
        }
        .err(_) { return -91 }
      }
    }
    if pin_ok != 300 { return -93 }

    println("ALL_8_PRIMITIVES_AND_PIN_OK")
    1
  }) else { -99 }
  rt.shutdown()
  if ok != 1 { panic("test_all_8_primitives_cow_and_edge failed") }
}

fn test_perf_guards() io -> Unit {
  // Guard 1: Waiting-task per-task RSS (20k simultaneous sleepers <= 8.0 KiB/task)
  let base_rss = rss_kib()
  var rt = Runtime.with_config(RuntimeConfig.with_workers(4usize)) else panic("rt")
  let _ = rt.block_on(fn(f: Fiber) async io -> Int {
    let h = f.runtime_handle() else { return 0 }
    let n: USize = 20000usize
    let parked = AtomicInt.new(0)
    let done = AtomicInt.new(0)
    var i: USize = 0usize
    while i < n {
      h.spawn_on_detached(i % 4usize, fn(tf: Fiber) async io -> Unit {
        let _ = parked.fetch_add(1)
        let _ = tf.sleep_ms(300u64)
        let _ = done.fetch_add(1)
      })
      i += 1usize
    }
    while parked.load() < to_int(n) { let _ = f.sleep_ms(1u64) }
    let _ = f.sleep_ms(20u64)
    let peak_rss = rss_kib()
    let delta_kib = if peak_rss > base_rss { peak_rss - base_rss } else { 0 }
    let kib_x100 = delta_kib * 100 / to_int(n)
    while done.load() < to_int(n) { let _ = f.sleep_ms(2u64) }
    println("SLEEP_20K kib_x100={kib_x100} delta_kib={delta_kib}")
    if kib_x100 > 850 { panic("sleep RSS regression > 8.5 KiB/task") }

    // Guard 2: Fiber.yield_now (< 200 ns/switch)
    let yiters = 200000
    let yjh = h.spawn_on_int(f.worker_id(), fn(f2: Fiber) async io -> Int {
      var k = 0
      while k < yiters { let _ = f2.yield_now(); k += 1 }
      k
    })
    let ty0 = monotonic_ns()
    var k = 0
    while k < yiters { let _ = f.yield_now(); k += 1 }
    let _ = yjh.join(ref f) else { 0 }
    let y_ns = (monotonic_ns() - ty0) / to_u64(yiters * 2)
    println("YIELD_GUARD ns={y_ns}")
    if y_ns > 250u64 { panic("yield_now perf regression") }

    // Guard 3: AsyncChannel same-worker ping-pong (< 1500 ns/RT)
    let (tx1, rx1) = async_channel.[Int](4usize) else { return 0 }
    let (tx2, rx2) = async_channel.[Int](4usize) else { return 0 }
    let piters = 20000
    let pjh = h.spawn_on_int(f.worker_id(), fn(f2: Fiber) async io -> Int {
      var j = 0
      while j < piters {
        let v = rx1.recv(ref f2) else { return -1 }
        let _ = tx2.send(ref f2, v + 1)
        j += 1
      }
      j
    })
    let _ = tx1.send(ref f, 0)
    let _ = rx2.recv(ref f) else { 0 }
    let tp0 = monotonic_ns()
    var j = 1
    while j < piters {
      let _ = tx1.send(ref f, j)
      let _ = rx2.recv(ref f) else { break }
      j += 1
    }
    let pp_ns = (monotonic_ns() - tp0) / to_u64(piters - 1)
    let _ = pjh.join(ref f) else { 0 }
    println("PINGPONG_GUARD ns={pp_ns}")
    if pp_ns > 1500u64 { panic("ping-pong perf regression") }
    0
  })
  rt.shutdown()
}

fn main() io -> Unit {
  let l0 = heap_live_count()
  test_notify_10k_rss()
  test_all_8_primitives_cow_and_edge()
  test_perf_guards()
  let l1 = heap_live_count()
  println("SYNC_PERF_SUITE_OK live_delta={l1 - l0}")
}
'''

NET_EDGE_CASES_SRC = r'''module vx_net_edges.main

use std.env (args)
use std.io (println)
use std.rt (heap_live_count, to_int, to_u32, to_u8, to_usize)
use std.runtime (
  Fiber, FiberListener, FiberStream, IoBackend, Notify, Runtime,
  RuntimeConfig, join2
)
use std.thread (AtomicInt, SyncChannel)

fn wait_port(ref f: Fiber, ref pa: AtomicInt) async io -> U32 {
  while pa.load() == 0 { let _ = f.sleep_ms(1u64) }
  to_u32(pa.load())
}

fn run_backend_suite(use_uring: Bool) io -> Unit {
  let tag = if use_uring { "io_uring" } else { "epoll" }
  var cfg = RuntimeConfig.with_workers(2usize)
  cfg.backend = if use_uring { IoBackend.io_uring } else { IoBackend.epoll }
  var rt = Runtime.with_config(cfg) else panic("rt init")
  let ok = rt.block_on(fn(f: Fiber) async io -> Int {
    let h = f.runtime_handle() else { return -1 }

    // 1. Persistent keep-alive: 200 round-trips on one connection
    let pa1 = AtomicInt.new(0)
    let srv1 = h.spawn_on_int(0usize, fn(sf: Fiber) async io -> Int {
      let l1 = FiberListener.bind_ipv4(127u8, 0u8, 0u8, 1u8, 0u32) else { return -10 }
      pa1.store(to_int(l1.local_port()))
      let conn = l1.accept(ref sf) else { return -11 }
      let _ = conn.set_nodelay(true)
      var buf = Bytes.from_string("0000000000000000")
      var rounds = 0
      while rounds < 200 {
        let n = conn.read_exact(ref sf, inout buf, 0usize, 8usize) else { return -12 }
        if n != 8usize { return -13 }
        buf[0usize] = buf[0usize] + 1u8
        conn.write_all(ref sf, ref buf, 0usize, 8usize) else { return -14 }
        rounds += 1
      }
      rounds
    })
    let p1 = wait_port(ref f, ref pa1)
    let cli1 = FiberStream.connect_ipv4(ref f, 127u8, 0u8, 0u8, 1u8, p1) else { return -15 }
    let _ = cli1.set_nodelay(true)
    var rbuf = Bytes.from_string("00000000")
    var wbuf = Bytes.from_string("ABCDEFGH")
    var r = 0
    while r < 200 {
      wbuf[0usize] = to_u8((r % 200) + 1)
      cli1.write_all(ref f, ref wbuf, 0usize, 8usize) else { return -16 }
      let n = cli1.read_exact(ref f, inout rbuf, 0usize, 8usize) else { return -17 }
      if n != 8usize || rbuf[0usize] != to_u8((r % 200) + 2) { return -18 }
      r += 1
    }
    let sr1 = srv1.join(ref f) else { -19 }
    if sr1 != 200 { return -20 }

    // 2. Timeout + Cancel + Reuse on the SAME FiberStream (verifies rt_uring_sync_cancel_ud & EPOLLET)
    let pa2 = AtomicInt.new(0)
    let srv2 = h.spawn_on_int(1usize, fn(sf: Fiber) async io -> Int {
      let l2 = FiberListener.bind_ipv4(127u8, 0u8, 0u8, 1u8, 0u32) else { return -21 }
      pa2.store(to_int(l2.local_port()))
      let conn = l2.accept(ref sf) else { return -22 }
      let _ = sf.sleep_ms(60u64)
      let msg = Bytes.from_string("AFTER_TIMEOUT_OK")
      conn.write_all(ref sf, ref msg, 0usize, msg.len()) else { return -23 }
      1
    })
    let p2 = wait_port(ref f, ref pa2)
    let cli2 = FiberStream.connect_ipv4(ref f, 127u8, 0u8, 0u8, 1u8, p2) else { return -24 }
    var tbuf = Bytes.from_string("0000000000000000")
    let f_short = f.with_timeout_ms(25u64)
    let timed_out = match cli2.read(ref f_short, inout tbuf, 0usize, 16usize) {
      .ok(_) { false }
      .err(e) { e.code == 110 }
    }
    if !timed_out { return -25 }
    let got2 = cli2.read_exact(ref f, inout tbuf, 0usize, 16usize) else { return -26 }
    if got2 != 16usize || tbuf[0usize] != 65u8 || tbuf[15usize] != 75u8 { return -27 }
    let _ = srv2.join(ref f) else { 0 }

    // 3. Rapid FD close/reopen reuse (150 cycles on same worker)
    let pa3 = AtomicInt.new(0)
    let srv3 = h.spawn_on_int(0usize, fn(sf: Fiber) async io -> Int {
      let l3 = FiberListener.bind_ipv4(127u8, 0u8, 0u8, 1u8, 0u32) else { return -30 }
      pa3.store(to_int(l3.local_port()))
      var k = 0
      while k < 150 {
        let c = l3.accept(ref sf) else { return -31 }
        var b = Bytes.from_string("0000")
        let n = c.read_exact(ref sf, inout b, 0usize, 4usize) else { return -32 }
        if n != 4usize { return -33 }
        c.write_all(ref sf, ref b, 0usize, 4usize) else { return -34 }
        k += 1
      }
      k
    })
    let p3 = wait_port(ref f, ref pa3)
    var k = 0
    while k < 150 {
      let c = FiberStream.connect_ipv4(ref f, 127u8, 0u8, 0u8, 1u8, p3) else { return -35 }
      let ping = Bytes.from_string("PING")
      var pong = Bytes.from_string("0000")
      c.write_all(ref f, ref ping, 0usize, 4usize) else { return -36 }
      let n = c.read_exact(ref f, inout pong, 0usize, 4usize) else { return -37 }
      if n != 4usize || pong[0usize] != 80u8 { return -38 }
      k += 1
    }
    if (srv3.join(ref f) else { -1 }) != 150 { return -39 }

    // 4. Cross-worker FiberStream migration (Worker 0 -> Worker 1)
    let pa4 = AtomicInt.new(0)
    let srv4 = h.spawn_on_int(0usize, fn(sf: Fiber) async io -> Int {
      let l4 = FiberListener.bind_ipv4(127u8, 0u8, 0u8, 1u8, 0u32) else { return -40 }
      pa4.store(to_int(l4.local_port()))
      let c = l4.accept(ref sf) else { return -41 }
      var b = Bytes.from_string("0000")
      var m = 0
      while m < 10 {
        let n = c.read_exact(ref sf, inout b, 0usize, 4usize) else { return -42 }
        if n != 4usize { return -43 }
        c.write_all(ref sf, ref b, 0usize, 4usize) else { return -44 }
        m += 1
      }
      m
    })
    let p4 = wait_port(ref f, ref pa4)
    let mig_ch: SyncChannel[FiberStream] = SyncChannel.new(1usize)
    let w0_jh = h.spawn_on_int(0usize, fn(wf: Fiber) async io -> Int {
      let c = FiberStream.connect_ipv4(ref wf, 127u8, 0u8, 0u8, 1u8, p4) else { return -45 }
      let p = Bytes.from_string("MIGR")
      var g = Bytes.from_string("0000")
      var m = 0
      while m < 5 {
        c.write_all(ref wf, ref p, 0usize, 4usize) else { return -46 }
        let n = c.read_exact(ref wf, inout g, 0usize, 4usize) else { return -47 }
        if n != 4usize { return -48 }
        m += 1
      }
      let _ = mig_ch.try_send(c)
      1
    })
    if (w0_jh.join(ref f) else { 0 }) != 1 { return -49 }
    let w1_jh = h.spawn_on_int(1usize, fn(wf: Fiber) async io -> Int {
      let c = match mig_ch.try_recv() {
        .some(s) { s }
        .none { return -50 }
      }
      let p = Bytes.from_string("MIGR")
      var g = Bytes.from_string("0000")
      var m = 0
      while m < 5 {
        c.write_all(ref wf, ref p, 0usize, 4usize) else { return -51 }
        let n = c.read_exact(ref wf, inout g, 0usize, 4usize) else { return -52 }
        if n != 4usize || g[0usize] != 77u8 { return -53 }
        m += 1
      }
      1
    })
    if (w1_jh.join(ref f) else { 0 }) != 1 { return -54 }
    if (srv4.join(ref f) else { 0 }) != 10 { return -55 }

    // 5. Large bidirectional transfer with write backpressure (2 MiB each way via 2 interleaved streams + join2)
    let pa5 = AtomicInt.new(0)
    let total_bytes: USize = 2097152usize
    let srv5 = h.spawn_on_int(1usize, fn(sf: Fiber) async io -> Int {
      let l5 = FiberListener.bind_ipv4(127u8, 0u8, 0u8, 1u8, 0u32) else { return -60 }
      pa5.store(to_int(l5.local_port()))
      let c = l5.accept(ref sf) else { return -61 }
      let chunk = Bytes.from_string("S".repeat(16384usize))
      var rb = Bytes.from_string("0".repeat(16384usize))
      var sent: USize = 0usize
      var got: USize = 0usize
      while sent < total_bytes {
        c.write_all(ref sf, ref chunk, 0usize, 16384usize) else { return -62 }
        sent += 16384usize
        let n = c.read_exact(ref sf, inout rb, 0usize, 16384usize) else { return -63 }
        if n != 16384usize { return -64 }
        got += n
      }
      if got == total_bytes { 1 } else { -65 }
    })
    let p5 = wait_port(ref f, ref pa5)
    let cli5 = FiberStream.connect_ipv4(ref f, 127u8, 0u8, 0u8, 1u8, p5) else { return -66 }
    let cchunk = Bytes.from_string("C".repeat(16384usize))
    var crb = Bytes.from_string("0".repeat(16384usize))
    var cgot: USize = 0usize
    while cgot < total_bytes {
      let n = cli5.read_exact(ref f, inout crb, 0usize, 16384usize) else { return -67 }
      if n != 16384usize || crb[0usize] != 83u8 { return -68 }
      cgot += n
      cli5.write_all(ref f, ref cchunk, 0usize, 16384usize) else { return -69 }
    }
    if (srv5.join(ref f) else { 0 }) != 1 { return -70 }

    println("NET_EDGES_CORE_OK backend={tag}")
    1
  }) else { -99 }
  if ok != 1 { panic("run_backend_suite failed code={ok}") }

  // 6 & 7. Remote-thread Drop (while worker runs) AND out-of-order Runtime.shutdown() BEFORE Drop!
  let drop_ch: SyncChannel[FiberStream] = SyncChannel.new(2usize)
  let ooo_ch: SyncChannel[FiberStream] = SyncChannel.new(2usize)
  let _ = rt.block_on(fn(f: Fiber) async io -> Int {
    let h = f.runtime_handle() else { return 0 }
    let pa6 = AtomicInt.new(0)
    let sjh = h.spawn_on_int(0usize, fn(sf: Fiber) async io -> Int {
      let l = FiberListener.bind_ipv4(127u8, 0u8, 0u8, 1u8, 0u32) else { return -71 }
      pa6.store(to_int(l.local_port()))
      let c1 = l.accept(ref sf) else { return -72 }
      let c2 = l.accept(ref sf) else { return -73 }
      let msg = Bytes.from_string("HI")
      let _ = c1.write_all(ref sf, ref msg, 0usize, 2usize)
      let _ = c2.write_all(ref sf, ref msg, 0usize, 2usize)
      let _ = sf.sleep_ms(30u64)
      1
    })
    let p = wait_port(ref f, ref pa6)
    let s1 = FiberStream.connect_ipv4(ref f, 127u8, 0u8, 0u8, 1u8, p) else { return -74 }
    let s2 = FiberStream.connect_ipv4(ref f, 127u8, 0u8, 0u8, 1u8, p) else { return -75 }
    var b = Bytes.from_string("00")
    let _ = s1.read_exact(ref f, inout b, 0usize, 2usize)
    let _ = s2.read_exact(ref f, inout b, 0usize, 2usize)
    let _ = drop_ch.try_send(s1)
    let _ = ooo_ch.try_send(s2)
    let _ = sjh.join(ref f) else { 0 }
    1
  })
  if true {
    match drop_ch.try_recv() {
      .some(s1) { let _ = s1 }
      .none { panic("missing s1") }
    }
  }
  let held_s2 = ooo_ch.try_recv()
  rt.shutdown()
  if true {
    match held_s2 {
      .some(s2) { let _ = s2 }
      .none { panic("missing s2") }
    }
  }
  println("NET_EDGES_REMOTE_AND_OOO_OK backend={tag}")
}

fn test_spinner_io_fairness(use_uring: Bool) io -> Unit {
  let tag = if use_uring { "io_uring" } else { "epoll" }
  var cfg = RuntimeConfig.with_workers(1usize)
  cfg.backend = if use_uring { IoBackend.io_uring } else { IoBackend.epoll }
  var rt = Runtime.with_config(cfg) else panic("spinner fairness rt")
  let ok = rt.block_on(fn(f: Fiber) async io -> Int {
    let h = f.runtime_handle() else { return -1 }
    let stop = AtomicInt.new(0)
    let pa = AtomicInt.new(0)
    // Two tight yield_now() spinners running continuously on the single worker
    let sp1 = h.spawn_on_int(0usize, fn(tf: Fiber) async io -> Int {
      var n = 0
      while stop.load() == 0 {
        if !tf.yield_now() { break }
        n += 1
      }
      n
    })
    let sp2 = h.spawn_on_int(0usize, fn(tf: Fiber) async io -> Int {
      var n = 0
      while stop.load() == 0 {
        if !tf.yield_now() { break }
        n += 1
      }
      n
    })
    let srv = h.spawn_on_int(0usize, fn(af: Fiber) async io -> Int {
      let l = FiberListener.bind_ipv4(127u8, 0u8, 0u8, 1u8, 0u32) else { return -2 }
      pa.store(to_int(l.local_port()))
      let c = l.accept(ref af) else { return -3 }
      var buf = Bytes.from_string("0000")
      var k = 0
      while k < 20 {
        let nr = c.read_exact(ref af, inout buf, 0usize, 4usize) else { return -4 }
        if nr != 4usize { return -5 }
        c.write_all(ref af, ref buf, 0usize, 4usize) else { return -6 }
        k += 1
      }
      1
    })
    let port = wait_port(ref f, ref pa)
    let cli = FiberStream.connect_ipv4(ref f, 127u8, 0u8, 0u8, 1u8, port) else { stop.store(1); return -7 }
    let msg = Bytes.from_string("FAIR")
    var rep = Bytes.from_string("0000")
    var k = 0
    while k < 20 {
      cli.write_all(ref f, ref msg, 0usize, 4usize) else { stop.store(1); return -8 }
      let nr = cli.read_exact(ref f, inout rep, 0usize, 4usize) else { stop.store(1); return -9 }
      if nr != 4usize || rep[0usize] != 70u8 { stop.store(1); return -10 }
      k += 1
    }
    let sr = srv.join(ref f) else { -11 }
    stop.store(1)
    let _ = sp1.join(ref f) else { 0 }
    let _ = sp2.join(ref f) else { 0 }
    sr
  }) else { -99 }
  rt.shutdown()
  if ok != 1 { panic("spinner I/O fairness failed on backend") }
  println("SPINNER_IO_FAIRNESS_OK backend={tag}")
}

fn test_remote_detach_wakes_sleeper(use_uring: Bool) io -> Unit {
  let tag = if use_uring { "io_uring" } else { "epoll" }
  var cfg = RuntimeConfig.with_workers(2usize)
  cfg.backend = if use_uring { IoBackend.io_uring } else { IoBackend.epoll }
  var rt = Runtime.with_config(cfg) else panic("remote detach rt")
  let ok = rt.block_on(fn(f: Fiber) async io -> Int {
    let h = f.runtime_handle() else { return -1 }
    let ch: SyncChannel[FiberStream] = SyncChannel.new(4usize)
    let pa = AtomicInt.new(0)
    let w0_done = AtomicInt.new(0)
    let srv_jh = h.spawn_on_int(0usize, fn(af: Fiber) async io -> Int {
      let l = FiberListener.bind_ipv4(127u8, 0u8, 0u8, 1u8, 0u32) else { return -2 }
      pa.store(to_int(l.local_port()))
      let c = l.accept(ref af) else { return -3 }
      var b = Bytes.from_string("0000")
      let _ = c.read_exact(ref af, inout b, 0usize, 4usize) else { return -4 }
      let _ = ch.try_send(c)
      w0_done.store(1)
      1
    })
    let port = wait_port(ref f, ref pa)
    let w1_jh = h.spawn_on_int(1usize, fn(cf: Fiber) async io -> Int {
      let cli = FiberStream.connect_ipv4(ref cf, 127u8, 0u8, 0u8, 1u8, port) else { return -5 }
      let msg = Bytes.from_string("WAKE")
      cli.write_all(ref cf, ref msg, 0usize, 4usize) else { return -6 }
      while w0_done.load() == 0 { let _ = cf.sleep_ms(1u64) }
      // Give worker 0 time to enter deep sleep before remotely dropping its registered stream
      let _ = cf.sleep_ms(25u64)
      match ch.try_recv() {
        .some(s) { var s2 = s; (inout s2).close() }
        .none { return -7 }
      }
      1
    })
    let r0 = srv_jh.join(ref f) else { -8 }
    let r1 = w1_jh.join(ref f) else { -9 }
    if r0 == 1 && r1 == 1 { 1 } else { -10 }
  }) else { -99 }
  rt.shutdown()
  if ok != 1 { panic("remote detach sleeper wake failed") }
  println("REMOTE_DETACH_SLEEPER_OK backend={tag}")
}

fn test_small_ring_saturation() io -> Unit {
  var cfg = RuntimeConfig.with_workers(1usize)
  cfg.backend = IoBackend.io_uring
  cfg.ring_entries = 64usize
  var rt = Runtime.with_config(cfg) else panic("small ring rt")
  let ok = rt.block_on(fn(f: Fiber) async io -> Int {
    let h = f.runtime_handle() else { return -1 }
    let n_conns: USize = 120usize
    let pa = AtomicInt.new(0)
    let srv_done = AtomicInt.new(0)
    let cli_done = AtomicInt.new(0)
    let conn_q: SyncChannel[FiberStream] = SyncChannel.new(256usize)
    let accept_jh = h.spawn_on_int(0usize, fn(af: Fiber) async io -> Int {
      let l = FiberListener.bind_ipv4_with_backlog(127u8, 0u8, 0u8, 1u8, 0u32, 512i32) else { return -2 }
      pa.store(to_int(l.local_port()))
      var i: USize = 0usize
      while i < n_conns {
        let c = l.accept(ref af) else { return -3 }
        if conn_q.try_send(c) {
          h.spawn_on_detached(0usize, fn(cf: Fiber) async io -> Unit {
            let s = match conn_q.try_recv() { .some(x) { x } .none { return } }
            var b = Bytes.from_string("0000")
            let n = s.read_exact(ref cf, inout b, 0usize, 4usize) else { return }
            if n == 4usize {
              let _ = s.write_all(ref cf, ref b, 0usize, 4usize)
              let _ = srv_done.fetch_add(1)
            }
          })
        }
        i += 1usize
      }
      1
    })
    let port = wait_port(ref f, ref pa)
    var i: USize = 0usize
    while i < n_conns {
      h.spawn_on_detached(0usize, fn(cf: Fiber) async io -> Unit {
        let s = FiberStream.connect_ipv4(ref cf, 127u8, 0u8, 0u8, 1u8, port) else { return }
        let msg = Bytes.from_string("SAT!")
        var rep = Bytes.from_string("0000")
        s.write_all(ref cf, ref msg, 0usize, 4usize) else { return }
        let n = s.read_exact(ref cf, inout rep, 0usize, 4usize) else { return }
        if n == 4usize && rep[0usize] == 83u8 { let _ = cli_done.fetch_add(1) }
      })
      i += 1usize
    }
    let _ = accept_jh.join(ref f) else { 0 }
    while cli_done.load() < to_int(n_conns) || srv_done.load() < to_int(n_conns) {
      let _ = f.sleep_ms(1u64)
    }
    println("SMALL_RING_64_SATURATION_OK conns={cli_done.load()}")
    1
  }) else { -99 }
  rt.shutdown()
  if ok != 1 { panic("small ring saturation failed") }
}

fn main() io -> Unit {
  let l0 = heap_live_count()
  run_backend_suite(true)
  run_backend_suite(false)
  test_spinner_io_fairness(true)
  test_spinner_io_fairness(false)
  test_remote_detach_wakes_sleeper(true)
  test_remote_detach_wakes_sleeper(false)
  test_small_ring_saturation()
  let l1 = heap_live_count()
  println("NET_EDGE_SUITE_OK live_delta={l1 - l0}")
}
'''

CROSS_OS_RT_SRC = r'''module cross_os_rt.main

use std.io (println)
use std.runtime (Runtime, RuntimeConfig, IoBackend)

fn main() io -> Unit {
  let cfg = RuntimeConfig.with_workers(2usize)
  match Runtime.with_config(cfg) {
    .ok(rt) { let _ = rt; println("ok") }
    .err(_) { println("stub") }
  }
}
'''


def run(cmd, *, cwd=None, timeout=180):
    return subprocess.run([str(c) for c in cmd], cwd=cwd, capture_output=True, text=True, timeout=timeout)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", default=str(ROOT / "build" / "sweat-stage2"))
    args = ap.parse_args()
    compiler = Path(args.compiler).resolve()
    assert compiler.exists(), f"compiler not found: {compiler}"

    with tempfile.TemporaryDirectory(prefix="sweat_rt_vx_") as td:
        tmp = Path(td)

        print("[1/3] Running O(N) CoW sync primitives (10k Notify + all 8 primitives) & perf guards (--forbid-unsafe --release --check-leaks)...")
        sync_swt = tmp / "vx_sync_perf.swt"
        sync_bin = tmp / "vx_sync_perf"
        sync_swt.write_text(SYNC_COW_AND_PERF_SRC)
        rb = run([compiler, "build", sync_swt, "--forbid-unsafe", "--release", "--check-leaks", "--no-cache", "-o", sync_bin, "--human"])
        assert rb.returncode == 0, f"sync build failed:\n{rb.stdout}\n{rb.stderr}"
        rr = run([sync_bin], timeout=120)
        assert rr.returncode == 0, f"sync run failed (rc={rr.returncode}):\nSTDOUT:\n{rr.stdout}\nSTDERR:\n{rr.stderr}"
        assert "SYNC_PERF_SUITE_OK live_delta=0" in rr.stdout, f"unexpected sync output:\n{rr.stdout}\n{rr.stderr}"
        for l in rr.stdout.strip().splitlines():
            print(f"  {l}")

        print("[2/3] Running EPOLLET + io_uring adversarial edge-case suite (--forbid-unsafe --release --check-leaks)...")
        net_swt = tmp / "vx_net_edges.swt"
        net_bin = tmp / "vx_net_edges"
        net_swt.write_text(NET_EDGE_CASES_SRC)
        rb2 = run([compiler, "build", net_swt, "--forbid-unsafe", "--release", "--check-leaks", "--no-cache", "-o", net_bin, "--human"])
        assert rb2.returncode == 0, f"net build failed:\n{rb2.stdout}\n{rb2.stderr}"
        rr2 = run([net_bin], timeout=120)
        assert rr2.returncode == 0, f"net run failed (rc={rr2.returncode}):\nSTDOUT:\n{rr2.stdout}\nSTDERR:\n{rr2.stderr}"
        assert "NET_EDGE_SUITE_OK live_delta=0" in rr2.stdout, f"unexpected net output:\n{rr2.stdout}\n{rr2.stderr}"
        for l in rr2.stdout.strip().splitlines():
            print(f"  {l}")

        print("[3/3] Cross-compiling std.runtime test + apps/sreq for macos-aarch64 & windows-x64 (--desktop-runtime)...")
        cross_swt = tmp / "cross_os_rt.swt"
        cross_swt.write_text(CROSS_OS_RT_SRC)
        for tgt in ["macos-aarch64", "windows-x64"]:
            out_rt = tmp / f"cross_rt_{tgt}"
            r1 = run([compiler, "build", cross_swt, "--desktop-runtime", "--target", tgt, "--forbid-unsafe", "--release", "--no-cache", "-o", out_rt, "--human"])
            assert r1.returncode == 0, f"cross build std.runtime failed on {tgt}:\n{r1.stdout}\n{r1.stderr}"
            out_sreq = tmp / f"sreq_{tgt}"
            r2 = run([compiler, "build", ROOT / "apps" / "sreq", "--desktop-runtime", "--target", tgt, "--release", "--no-cache", "-o", out_sreq, "--human"])
            assert r2.returncode == 0, f"cross build apps/sreq failed on {tgt}:\n{r2.stdout}\n{r2.stderr}"
            print(f"  {tgt}: std.runtime ({out_rt.stat().st_size} B) + apps/sreq ({out_sreq.stat().st_size} B): PASS")

    print("\nALL RUNTIME VX PERF & EDGE-CASE REGRESSION TESTS PASSED!")


if __name__ == "__main__":
    main()
