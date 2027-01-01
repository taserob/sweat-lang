#!/usr/bin/env python3
"""Adversarial regression & verification tests for Round-2 Memory Efficiency,
Binary Size, and std.runtime C4/C5 Safety & Concurrency.

Tests:
  [1/5] C4: Cross-worker FiberStream lossless pipelined migration, bidirectional
        AB/BA migration deadlock probe, concurrent Box[FiberStream] read/write/close,
        and concurrent FiberListener accept on BOTH io_uring and epoll (--check-leaks).
  [2/5] C5: External-thread WakeCtrl/Notify/AsyncChannel/Waker shutdown UAF storm
        and drop-with-queued-overflow-waiters leak verification (--check-leaks).
  [3/5] Allocator / THP / mremap: List[U64], List[String], Bytes growth via
        SYS_mremap, CoW safety when rc > 1, and 0 >=2MiB anonymous mmaps.
  [4/5] Compacted _SW_fp_round_slow (--no-simd): bit-exact IEEE-754 floor/ceil/trunc
        for F32 and F64 including -0.0, subnormals, 2^23/2^52 boundaries, +-Inf, NaN.
  [5/5] Binary invariants: examples/hello == 840 B (x86-64) / 792 B (AArch64),
        0 PT_INTERP, 0 RWX, NX PT_GNU_STACK.
"""
import argparse
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def run(cmd, timeout=90, env=None):
    return subprocess.run(
        [str(c) for c in cmd],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=timeout,
        env=env,
    )


C4_TEST_SRC = r"""module c4_adv
use std.io (println)
use std.rt (to_i32, to_int, to_u8, to_u64, to_usize)
use std.thread (AtomicInt, SyncChannel)
use std.runtime (
  Fiber, FiberListener, FiberStream, IoBackend,
  Runtime, RuntimeConfig, async_channel, join2
)

fn run_backend(backend: IoBackend, name: String) io fails IoError -> Unit {
  var cfg = RuntimeConfig.with_workers(4usize)
  cfg.backend = backend
  var rt = Runtime.with_config(cfg)?

  // 4a: Lossless pipelined cross-worker migration (64 x 512B chunks migrated across 4 workers on every read)
  let ok_a = rt.block_on_fallible(fn(f: Fiber) async io fails IoError -> Int {
    let h = f.runtime_handle() else { fail IoError(code: 1, message: "no handle") }
    let listener = FiberListener.bind_ipv4(127u8, 0u8, 0u8, 1u8, 0u32)?
    let port = listener.local_port()

    let sender = h.spawn_on_fallible_int(3usize, fn(fs: Fiber) async io fails IoError -> Int {
      var cli = FiberStream.connect_ipv4(ref fs, 127u8, 0u8, 0u8, 1u8, port)?
      let _ = cli.set_nodelay(true)
      // Send 64 sequenced 512-byte chunks = 32768 bytes with deliberate batching/pipelining
      var c: USize = 0usize
      while c < 64usize {
        var blk = Bytes.filled(512usize, 0u8)
        var j: USize = 0usize
        while j < 512usize {
          blk[j] = to_u8(((c * 31usize + j * 7usize + 13usize) & 255usize))
          j += 1usize
        }
        cli.write_all(ref fs, ref blk, 0usize, 512usize)?
        if (c & 7usize) == 7usize { fs.sleep_ms(1u64)? }
        c += 1usize
      }
      (inout cli).close()
      64
    })

    let srv = listener.accept(ref f)?
    // Pass srv across workers 0 -> 1 -> 2 -> 3 -> 0 ... reading uneven sizes (173 B) to force leftover pbuf bytes!
    let total_expected: USize = 64usize * 512usize
    let ch0: SyncChannel[FiberStream] = SyncChannel.new(2usize)
    let ch1: SyncChannel[FiberStream] = SyncChannel.new(2usize)
    let ch2: SyncChannel[FiberStream] = SyncChannel.new(2usize)
    let ch3: SyncChannel[FiberStream] = SyncChannel.new(2usize)
    let (done_tx, done_rx) = async_channel.[Int](8usize)?
    let bytes_seen = AtomicInt.new(0)
    let bad_bytes = AtomicInt.new(0)

    let _ = ch0.try_send(srv)
    let txs: List[SyncChannel[FiberStream]] = [ch1, ch2, ch3, ch0]
    let rxs: List[SyncChannel[FiberStream]] = [ch0, ch1, ch2, ch3]
    var w: USize = 0usize
    while w < 4usize {
      let rx = rxs[w]
      let next_tx = txs[w]
      let bs = bytes_seen
      let bb = bad_bytes
      let dtx = done_tx
      let wid = w
      let _ = h.spawn_on_fallible_int(wid, fn(fw: Fiber) async io fails IoError -> Int {
        var rbuf = Bytes.filled(173usize, 0u8)
        loop {
          match rx.try_recv() {
            .some(s) {
              var st = s
              let n = st.read(ref fw, inout rbuf, 0usize, 173usize)?
              if n == 0usize {
                (inout st).close()
                let _ = dtx.try_send(1)
                return 0
              }
              let base = to_usize(bs.fetch_add(to_int(n)))
              var k: USize = 0usize
              while k < n {
                let pos = base + k
                let c = pos / 512usize
                let j = pos % 512usize
                let exp = to_u8(((c * 31usize + j * 7usize + 13usize) & 255usize))
                if rbuf[k] != exp { let _ = bb.fetch_add(1) }
                k += 1usize
              }
              if !next_tx.try_send(st) {
                let _ = bb.fetch_add(1000)
                let _ = dtx.try_send(-1)
                return -1
              }
              ()
            }
            .none {
              if to_usize(bs.load()) >= total_expected {
                let _ = dtx.try_send(0)
                return 0
              }
              let _ = fw.yield_now()
              ()
            }
          }
        }
      })
      w += 1usize
    }
    var got_done = 0
    while got_done < 4 {
      let _ = done_rx.recv(ref f)?
      got_done += 1
    }
    let _ = sender.join(ref f)?
    if to_usize(bytes_seen.load()) != total_expected {
      fail IoError(code: 5, message: "migration lost or duplicated bytes")
    }
    if bad_bytes.load() != 0 {
      fail IoError(code: 5, message: "migration corrupted or reordered bytes")
    }
    1
  })?
  if ok_a != 1 { fail IoError(code: 5, message: "4a failed") }

  // 4b: Simultaneous bidirectional cross-worker migration (AB/BA deadlock probe)
  let ok_b = rt.block_on_fallible(fn(f: Fiber) async io fails IoError -> Int {
    let h = f.runtime_handle() else { fail IoError(code: 1, message: "no handle") }
    let l = FiberListener.bind_ipv4(127u8, 0u8, 0u8, 1u8, 0u32)?
    let port = l.local_port()
    let c1_j = h.spawn_on_fallible_int(2usize, fn(fc: Fiber) async io fails IoError -> Int {
      var s = FiberStream.connect_ipv4(ref fc, 127u8, 0u8, 0u8, 1u8, port)?
      let msg = Bytes.filled(32usize, 65u8)
      var i = 0
      while i < 40 {
        s.write_all(ref fc, ref msg, 0usize, 32usize)?
        i += 1
      }
      (inout s).close()
      1
    })
    let c2_j = h.spawn_on_fallible_int(3usize, fn(fc: Fiber) async io fails IoError -> Int {
      var s = FiberStream.connect_ipv4(ref fc, 127u8, 0u8, 0u8, 1u8, port)?
      let msg = Bytes.filled(32usize, 66u8)
      var i = 0
      while i < 40 {
        s.write_all(ref fc, ref msg, 0usize, 32usize)?
        i += 1
      }
      (inout s).close()
      1
    })
    let s1 = l.accept(ref f)?
    let s2 = l.accept(ref f)?
    let to_w0: SyncChannel[FiberStream] = SyncChannel.new(4usize)
    let to_w1: SyncChannel[FiberStream] = SyncChannel.new(4usize)
    let _ = to_w0.try_send(s1)
    let _ = to_w1.try_send(s2)
    let rem = AtomicInt.new(2)
    let j0 = h.spawn_on_fallible_int(0usize, fn(fw: Fiber) async io fails IoError -> Int {
      var b = Bytes.filled(32usize, 0u8)
      var got = 0
      loop {
        match to_w0.try_recv() {
          .some(s) {
            var st = s
            let n = st.read(ref fw, inout b, 0usize, 32usize)?
            if n == 0usize {
              (inout st).close()
              let _ = rem.fetch_add(-1)
            } else {
              got += to_int(n)
              let _ = to_w1.try_send(st)
            }
          }
          .none {
            if rem.load() <= 0 { return got }
            let _ = fw.yield_now()
          }
        }
      }
    })
    let j1 = h.spawn_on_fallible_int(1usize, fn(fw: Fiber) async io fails IoError -> Int {
      var b = Bytes.filled(32usize, 0u8)
      var got = 0
      loop {
        match to_w1.try_recv() {
          .some(s) {
            var st = s
            let n = st.read(ref fw, inout b, 0usize, 32usize)?
            if n == 0usize {
              (inout st).close()
              let _ = rem.fetch_add(-1)
            } else {
              got += to_int(n)
              let _ = to_w0.try_send(st)
            }
          }
          .none {
            if rem.load() <= 0 { return got }
            let _ = fw.yield_now()
          }
        }
      }
    })
    let g0 = j0.join(ref f)?
    let g1 = j1.join(ref f)?
    let _ = c1_j.join(ref f)?
    let _ = c2_j.join(ref f)?
    if g0 + g1 != 2560 { fail IoError(code: 5, message: "4b byte count mismatch") }
    1
  })?
  if ok_b != 1 { fail IoError(code: 5, message: "4b failed") }

  // 4c: 80-round active-recv cross-worker migrate/detach/close storm (stale CQEs + pbuf recycle + accept cleanup)
  let ok_c = rt.block_on_fallible(fn(f: Fiber) async io fails IoError -> Int {
    let h = f.runtime_handle() else { fail IoError(code: 1, message: "no handle") }
    let l = FiberListener.bind_ipv4(127u8, 0u8, 0u8, 1u8, 0u32)?
    let port = l.local_port()
    var cyc = 0
    while cyc < 80 {
      let c_cli = h.spawn_on_fallible_int(2usize, fn(fc: Fiber) async io fails IoError -> Int {
        var cs = FiberStream.connect_ipv4(ref fc, 127u8, 0u8, 0u8, 1u8, port)?
        let burst = Bytes.filled(1200usize, 90u8)
        let _ = cs.write_all(ref fc, ref burst, 0usize, 1200usize)
        let _ = cs.write_all(ref fc, ref burst, 0usize, 1200usize)
        (inout cs).close()
        1
      })
      let accepted = l.accept(ref f)?
      let handoff: SyncChannel[FiberStream] = SyncChannel.new(1usize)
      var pre = Bytes.filled(64usize, 0u8)
      let _ = accepted.read(ref f, inout pre, 0usize, 64usize)
      let _ = handoff.try_send(accepted)
      let closer = h.spawn_on_fallible_int(1usize, fn(fw: Fiber) async io fails IoError -> Int {
        match handoff.try_recv() {
          .some(s) {
            var st = s
            var b2 = Bytes.filled(128usize, 0u8)
            let _ = st.read(ref fw, inout b2, 0usize, 128usize)
            (inout st).close()
          }
          .none {}
        }
        1
      })
      let _ = closer.join(ref f)?
      let _ = c_cli.join(ref f)?
      cyc += 1
    }
    // 4d: Concurrent multi-worker accept on SO_REUSEPORT listeners + rapid close
    let ok_acc = AtomicInt.new(0)
    var acc_jhs: List[Int] = List.empty()
    let l2 = FiberListener.bind_ipv4(127u8, 0u8, 0u8, 1u8, 0u32)?
    let p2 = l2.local_port()
    var cli_n = 0
    while cli_n < 40 {
      let wid = to_usize(cli_n % 4)
      let _ = h.spawn_on_fallible_int(wid, fn(fc: Fiber) async io fails IoError -> Int {
        var cs = FiberStream.connect_ipv4(ref fc, 127u8, 0u8, 0u8, 1u8, p2)?
        let msg = Bytes.from_string("PING")
        cs.write_all(ref fc, ref msg, 0usize, 4usize)?
        var rep = Bytes.filled(4usize, 0u8)
        let got = cs.read_exact(ref fc, inout rep, 0usize, 4usize)?
        if got == 4usize && rep[0usize] == 80u8 { let _ = ok_acc.fetch_add(1) }
        (inout cs).close()
        1
      })
      cli_n += 1
    }
    var ac = 0
    while ac < 40 {
      let s = l2.accept(ref f)?
      let ch_acc: SyncChannel[FiberStream] = SyncChannel.new(1usize)
      let _ = ch_acc.try_send(s)
      let target_w = to_usize((ac + 1) % 4)
      let _ = h.spawn_on_fallible_int(target_w, fn(fw: Fiber) async io fails IoError -> Int {
        match ch_acc.try_recv() {
          .some(st) {
            var ss = st
            var b = Bytes.filled(4usize, 0u8)
            let n = ss.read_exact(ref fw, inout b, 0usize, 4usize)?
            if n == 4usize { ss.write_all(ref fw, ref b, 0usize, 4usize)? }
            (inout ss).close()
          }
          .none {}
        }
        1
      })
      ac += 1
    }
    var sp_w = 0
    while ok_acc.load() < 40 && sp_w < 5000 {
      f.sleep_ms(1u64)?
      sp_w += 1
    }
    if ok_acc.load() != 40 { fail IoError(code: 5, message: "4d multi-worker accept/migrate mismatch") }
    let _ = acc_jhs.len()
    1
  })?
  if ok_c != 1 { fail IoError(code: 5, message: "4c failed") }

  // 4e (Bug #2): Non-stop high-rate continuous streaming MRECV migration across 4 workers (128 KiB, 0 sleeps!)
  let ok_e = rt.block_on_fallible(fn(f: Fiber) async io fails IoError -> Int {
    let h = f.runtime_handle() else { fail IoError(code: 1, message: "no handle") }
    let l = FiberListener.bind_ipv4(127u8, 0u8, 0u8, 1u8, 0u32)?
    let port = l.local_port()
    let total_bytes: USize = 128usize * 1024usize
    let sender = h.spawn_on_fallible_int(3usize, fn(fs: Fiber) async io fails IoError -> Int {
      var cli = FiberStream.connect_ipv4(ref fs, 127u8, 0u8, 0u8, 1u8, port)?
      let _ = cli.set_nodelay(true)
      var blk = Bytes.filled(2048usize, 0u8)
      var off: USize = 0usize
      while off < total_bytes {
        var j: USize = 0usize
        while j < 2048usize {
          blk[j] = to_u8(((off + j) * 19usize + 7usize) & 255usize)
          j += 1usize
        }
        cli.write_all(ref fs, ref blk, 0usize, 2048usize)?
        off += 2048usize
      }
      (inout cli).close()
      1
    })
    let srv = l.accept(ref f)?
    let ch0: SyncChannel[FiberStream] = SyncChannel.new(2usize)
    let ch1: SyncChannel[FiberStream] = SyncChannel.new(2usize)
    let ch2: SyncChannel[FiberStream] = SyncChannel.new(2usize)
    let ch3: SyncChannel[FiberStream] = SyncChannel.new(2usize)
    let (done_tx, done_rx) = async_channel.[Int](8usize)?
    let seen = AtomicInt.new(0)
    let bad = AtomicInt.new(0)
    let _ = ch0.try_send(srv)
    let txs: List[SyncChannel[FiberStream]] = [ch1, ch2, ch3, ch0]
    let rxs: List[SyncChannel[FiberStream]] = [ch0, ch1, ch2, ch3]
    var w: USize = 0usize
    while w < 4usize {
      let rx = rxs[w]
      let ntx = txs[w]
      let s_cnt = seen
      let b_cnt = bad
      let dtx = done_tx
      let wid = w
      let _ = h.spawn_on_fallible_int(wid, fn(fw: Fiber) async io fails IoError -> Int {
        var rbuf = Bytes.filled(251usize, 0u8)
        loop {
          match rx.try_recv() {
            .some(s) {
              var st = s
              let n = st.read(ref fw, inout rbuf, 0usize, 251usize)?
              if n == 0usize {
                (inout st).close()
                let _ = dtx.try_send(1)
                return 0
              }
              let base = to_usize(s_cnt.fetch_add(to_int(n)))
              var k: USize = 0usize
              while k < n {
                let exp = to_u8(((base + k) * 19usize + 7usize) & 255usize)
                if rbuf[k] != exp { let _ = b_cnt.fetch_add(1) }
                k += 1usize
              }
              if !ntx.try_send(st) {
                let _ = b_cnt.fetch_add(1000)
                let _ = dtx.try_send(-1)
                return -1
              }
              ()
            }
            .none {
              if to_usize(s_cnt.load()) >= total_bytes {
                let _ = dtx.try_send(0)
                return 0
              }
              let _ = fw.yield_now()
              ()
            }
          }
        }
      })
      w += 1usize
    }
    var gd = 0
    while gd < 4 { let _ = done_rx.recv(ref f)?; gd += 1 }
    let _ = sender.join(ref f)?
    if to_usize(seen.load()) != total_bytes { fail IoError(code: 5, message: "4e lost/duped bytes under continuous MRECV migration") }
    if bad.load() != 0 { fail IoError(code: 5, message: "4e corrupted/reordered bytes under continuous MRECV migration") }
    1
  })?
  if ok_e != 1 { fail IoError(code: 5, message: "4e failed") }

  // 4f (Bug #3): Rapid close() + FD reuse storm (same-worker AND cross-worker!)
  let ok_f = rt.block_on_fallible(fn(f: Fiber) async io fails IoError -> Int {
    let h = f.runtime_handle() else { fail IoError(code: 1, message: "no handle") }
    let l = FiberListener.bind_ipv4(127u8, 0u8, 0u8, 1u8, 0u32)?
    let port = l.local_port()
    var reused_same = 0
    var cyc = 0
    while cyc < 150 {
      let c_old = h.spawn_on_fallible_int(2usize, fn(fc: Fiber) async io fails IoError -> Int {
        var s = FiberStream.connect_ipv4(ref fc, 127u8, 0u8, 0u8, 1u8, port)?
        let b1 = Bytes.filled(1usize, 42u8)
        let _ = s.write_all(ref fc, ref b1, 0usize, 1usize)
        fc.sleep_ms(2u64)?
        (inout s).close()
        1
      })
      var s_old = l.accept(ref f)?
      let old_fd = s_old.as_raw_fd()
      var one = Bytes.filled(1usize, 0u8)
      let _ = s_old.read_exact(ref f, inout one, 0usize, 1usize)?
      // MRECV is armed on Worker 0! Close s_old on Worker 0, then immediately open (c_new, s_new)
      // so either c_new or s_new deterministically reuses old_fd, and verify bidirectional 64B payloads!
      (inout s_old).close()
      let tag_byte = to_u8(((cyc * 13 + 7) & 255))
      let rep_byte = to_u8(((cyc * 17 + 3) & 255))
      let c_fd_box = AtomicInt.new(-1)
      let c_fd_ref = c_fd_box
      let c_new = h.spawn_on_fallible_int(3usize, fn(fc: Fiber) async io fails IoError -> Int {
        var s = FiberStream.connect_ipv4(ref fc, 127u8, 0u8, 0u8, 1u8, port)?
        c_fd_ref.store(to_int(s.as_raw_fd()))
        let _ = s.set_nodelay(true)
        let msg = Bytes.filled(64usize, tag_byte)
        s.write_all(ref fc, ref msg, 0usize, 64usize)?
        var rep = Bytes.filled(64usize, 0u8)
        let rn = s.read_exact(ref fc, inout rep, 0usize, 64usize)?
        (inout s).close()
        if rn != 64usize || rep[0usize] != rep_byte || rep[63usize] != rep_byte {
          fail IoError(code: 5, message: "4f client FD reuse stole/corrupted reply")
        }
        1
      })
      var s_new = l.accept(ref f)?
      var got = Bytes.filled(64usize, 0u8)
      let n = s_new.read_exact(ref f, inout got, 0usize, 64usize)?
      if n != 64usize { fail IoError(code: 5, message: "4f same-worker FD reuse stole bytes") }
      var k: USize = 0usize
      while k < 64usize {
        if got[k] != tag_byte { fail IoError(code: 5, message: "4f same-worker FD reuse corrupted bytes") }
        k += 1usize
      }
      let rep_msg = Bytes.filled(64usize, rep_byte)
      s_new.write_all(ref f, ref rep_msg, 0usize, 64usize)?
      if s_new.as_raw_fd() == old_fd || to_i32(c_fd_box.load()) == old_fd { reused_same += 1 }
      (inout s_new).close()
      let _ = c_new.join(ref f)?
      let _ = c_old.join(ref f)?
      cyc += 1
    }
    if reused_same == 0 { fail IoError(code: 5, message: "4f never observed FD reuse on same-worker") }

    // Cross-worker close() + FD reuse storm (150 cycles)
    cyc = 0
    while cyc < 150 {
      let c_old = h.spawn_on_fallible_int(2usize, fn(fc: Fiber) async io fails IoError -> Int {
        var s = FiberStream.connect_ipv4(ref fc, 127u8, 0u8, 0u8, 1u8, port)?
        let b1 = Bytes.filled(1usize, 99u8)
        let _ = s.write_all(ref fc, ref b1, 0usize, 1usize)
        let _ = fc.yield_now()
        (inout s).close()
        1
      })
      let s_old = l.accept(ref f)?
      var one = Bytes.filled(1usize, 0u8)
      let _ = s_old.read_exact(ref f, inout one, 0usize, 1usize)?
      let ch_close: SyncChannel[FiberStream] = SyncChannel.new(1usize)
      let _ = ch_close.try_send(s_old)
      // Worker 1 closes s_old (cross-worker!) while Worker 0 immediately accepts s_new!
      let j_close = h.spawn_on_fallible_int(1usize, fn(fw: Fiber) async io fails IoError -> Int {
        match ch_close.try_recv() {
          .some(s) { var ss = s; (inout ss).close() }
          .none {}
        }
        1
      })
      let tag_byte = to_u8(((cyc * 29 + 11) & 255))
      let c_new = h.spawn_on_fallible_int(3usize, fn(fc: Fiber) async io fails IoError -> Int {
        var s = FiberStream.connect_ipv4(ref fc, 127u8, 0u8, 0u8, 1u8, port)?
        let _ = s.set_nodelay(true)
        let msg = Bytes.filled(64usize, tag_byte)
        s.write_all(ref fc, ref msg, 0usize, 64usize)?
        (inout s).close()
        1
      })
      var s_new = l.accept(ref f)?
      var got = Bytes.filled(64usize, 0u8)
      let n = s_new.read_exact(ref f, inout got, 0usize, 64usize)?
      if n != 64usize { fail IoError(code: 5, message: "4f cross-worker FD reuse stole bytes") }
      var k: USize = 0usize
      while k < 64usize {
        if got[k] != tag_byte { fail IoError(code: 5, message: "4f cross-worker FD reuse corrupted bytes") }
        k += 1usize
      }
      (inout s_new).close()
      let _ = j_close.join(ref f)?
      let _ = c_new.join(ref f)?
      let _ = c_old.join(ref f)?
      cyc += 1
    }
    1
  })?
  if ok_f != 1 { fail IoError(code: 5, message: "4f failed") }

  // 4g (Bug #4): FiberListener cross-worker MACCEPT migration with queued accepted FDs + leftover Drop!
  let ok_g = rt.block_on_fallible(fn(f: Fiber) async io fails IoError -> Int {
    let h = f.runtime_handle() else { fail IoError(code: 1, message: "no handle") }
    let l = FiberListener.bind_ipv4(127u8, 0u8, 0u8, 1u8, 0u32)?
    let port = l.local_port()

    // Phase 1: Worker 0 accepts 1 client (arms MACCEPT on Worker 0)
    let c0 = h.spawn_on_fallible_int(2usize, fn(fc: Fiber) async io fails IoError -> Int {
      var s = FiberStream.connect_ipv4(ref fc, 127u8, 0u8, 0u8, 1u8, port)?
      let m = Bytes.from_string("A0")
      s.write_all(ref fc, ref m, 0usize, 2usize)?
      var r = Bytes.filled(2usize, 0u8)
      let n = s.read_exact(ref fc, inout r, 0usize, 2usize)?
      (inout s).close()
      if n == 2usize && r[0usize] == 65u8 { 1 } else { 0 }
    })
    var s0 = l.accept(ref f)?
    var b0 = Bytes.filled(2usize, 0u8)
    let _ = s0.read_exact(ref f, inout b0, 0usize, 2usize)?
    s0.write_all(ref f, ref b0, 0usize, 2usize)?
    (inout s0).close()
    if c0.join(ref f)? != 1 { fail IoError(code: 5, message: "4g phase 1 failed") }

    // Phase 2: 16 clients connect immediately and queue into Worker 0's MACCEPT FDREG_PB_CUR/OV!
    let ok16 = AtomicInt.new(0)
    var i = 0
    while i < 16 {
      let id_b = to_u8(65 + i)
      let ok_ref = ok16
      let _ = h.spawn_on_fallible_int(to_usize(2 + (i & 1)), fn(fc: Fiber) async io fails IoError -> Int {
        var s = FiberStream.connect_ipv4(ref fc, 127u8, 0u8, 0u8, 1u8, port)?
        let msg = Bytes.filled(4usize, id_b)
        s.write_all(ref fc, ref msg, 0usize, 4usize)?
        var rep = Bytes.filled(4usize, 0u8)
        let n = s.read_exact(ref fc, inout rep, 0usize, 4usize)?
        if n == 4usize && rep[0usize] == id_b { let _ = ok_ref.fetch_add(1) }
        (inout s).close()
        1
      })
      i += 1
    }
    // Give Worker 0 time so MACCEPT accepts all 16 and queues them into Worker 0's slot/CQ!
    f.sleep_ms(15u64)?

    // Migrate listener l from Worker 0 -> Worker 1!
    let ch_l1: SyncChannel[FiberListener] = SyncChannel.new(1usize)
    let ch_l2: SyncChannel[FiberListener] = SyncChannel.new(1usize)
    let ch_l3: SyncChannel[FiberListener] = SyncChannel.new(1usize)
    let _ = ch_l1.try_send(l)
    let j_w1 = h.spawn_on_fallible_int(1usize, fn(fw: Fiber) async io fails IoError -> Int {
      match ch_l1.try_recv() {
        .some(lis) {
          var k = 0
          while k < 16 {
            var s = lis.accept(ref fw)?
            var b = Bytes.filled(4usize, 0u8)
            let n = s.read_exact(ref fw, inout b, 0usize, 4usize)?
            if n == 4usize { s.write_all(ref fw, ref b, 0usize, 4usize)? }
            (inout s).close()
            k += 1
          }
          // Phase 3: Queue 8 more clients on Worker 1, then migrate Worker 1 -> Worker 2!
          let _ = ch_l2.try_send(lis)
          16
        }
        .none { fail IoError(code: 5, message: "4g missing listener on w1") }
      }
    })
    let got16 = j_w1.join(ref f)?
    if got16 != 16 { fail IoError(code: 5, message: "4g w1 accept count mismatch") }
    var sp = 0
    while ok16.load() < 16 && sp < 2000 { f.sleep_ms(1u64)?; sp += 1 }
    if ok16.load() != 16 { fail IoError(code: 5, message: "4g phase 2 clients got RST/EOF after MACCEPT migrate") }

    // Phase 3: Connect 8 clients while MACCEPT is armed on Worker 1, then accept on Worker 2!
    let ok8 = AtomicInt.new(0)
    i = 0
    while i < 8 {
      let id_b = to_u8(97 + i)
      let ok_ref = ok8
      let _ = h.spawn_on_fallible_int(0usize, fn(fc: Fiber) async io fails IoError -> Int {
        var s = FiberStream.connect_ipv4(ref fc, 127u8, 0u8, 0u8, 1u8, port)?
        let msg = Bytes.filled(4usize, id_b)
        s.write_all(ref fc, ref msg, 0usize, 4usize)?
        var rep = Bytes.filled(4usize, 0u8)
        let n = s.read_exact(ref fc, inout rep, 0usize, 4usize)?
        if n == 4usize && rep[0usize] == id_b { let _ = ok_ref.fetch_add(1) }
        (inout s).close()
        1
      })
      i += 1
    }
    f.sleep_ms(15u64)?
    let j_w2 = h.spawn_on_fallible_int(2usize, fn(fw: Fiber) async io fails IoError -> Int {
      match ch_l2.try_recv() {
        .some(lis) {
          var k = 0
          while k < 8 {
            var s = lis.accept(ref fw)?
            var b = Bytes.filled(4usize, 0u8)
            let n = s.read_exact(ref fw, inout b, 0usize, 4usize)?
            if n == 4usize { s.write_all(ref fw, ref b, 0usize, 4usize)? }
            (inout s).close()
            k += 1
          }
          let _ = ch_l3.try_send(lis)
          8
        }
        .none { fail IoError(code: 5, message: "4g missing listener on w2") }
      }
    })
    if j_w2.join(ref f)? != 8 { fail IoError(code: 5, message: "4g w2 accept count mismatch") }
    sp = 0
    while ok8.load() < 8 && sp < 2000 { f.sleep_ms(1u64)?; sp += 1 }
    if ok8.load() != 8 { fail IoError(code: 5, message: "4g phase 3 clients failed after W1->W2 migrate") }

    // Phase 4: Queue 4 clients on Worker 2, migrate to Worker 3, accept ONLY 2, then drop listener
    // with 2 leftover salvaged FDs still in META_LEFTOVER -> Drop must close them cleanly (0 leaks, 0 hang)!
    let done4 = AtomicInt.new(0)
    i = 0
    while i < 4 {
      let d_ref = done4
      let _ = h.spawn_on_fallible_int(0usize, fn(fc: Fiber) async io fails IoError -> Int {
        match FiberStream.connect_ipv4(ref fc, 127u8, 0u8, 0u8, 1u8, port) {
          .ok(s) {
            var ss = s
            var b = Bytes.filled(4usize, 0u8)
            let _ = ss.read(ref fc, inout b, 0usize, 4usize)
            (inout ss).close()
          }
          .err(_) {}
        }
        let _ = d_ref.fetch_add(1)
        1
      })
      i += 1
    }
    f.sleep_ms(15u64)?
    let j_w3 = h.spawn_on_fallible_int(3usize, fn(fw: Fiber) async io fails IoError -> Int {
      match ch_l3.try_recv() {
        .some(lis) {
          var s1 = lis.accept(ref fw)?
          (inout s1).close()
          var s2 = lis.accept(ref fw)?
          (inout s2).close()
          // lis drops right here with 2 leftover salvaged FDs still in META_LEFTOVER!
          2
        }
        .none { fail IoError(code: 5, message: "4g missing listener on w3") }
      }
    })
    if j_w3.join(ref f)? != 2 { fail IoError(code: 5, message: "4g w3 drop test failed") }
    sp = 0
    while done4.load() < 4 && sp < 2000 { f.sleep_ms(1u64)?; sp += 1 }
    if done4.load() != 4 { fail IoError(code: 5, message: "4g leftover FDs were not closed on listener drop") }
    1
  })?
  if ok_g != 1 { fail IoError(code: 5, message: "4g failed") }

  (inout rt).shutdown()
  println("C4_OK backend=" + name)
}

fn main() io {
  match run_backend(IoBackend.auto, "io_uring") { .ok(_) {} .err(e) { panic("uring c4 failed: " + e.message) } }
  match run_backend(IoBackend.epoll, "epoll") { .ok(_) {} .err(e) { panic("epoll c4 failed: " + e.message) } }
  println("C4_ALL_OK")
}
"""

C5_TEST_SRC = r"""module c5_adv
use std.io (println)
use std.rt (heap_live_count, to_int)
use std.thread (AtomicInt, Thread)
use std.runtime (
  AsyncChannel, Fiber, Notify, Runtime, RuntimeConfig, Semaphore
)

fn run_shutdown_storm(round: Int) io fails IoError -> Unit {
  var rt = Runtime.with_config(RuntimeConfig.with_workers(4usize))?
  let h = rt.handle()
  let nfy = Notify.new()
  let ch = AsyncChannel.[Int].new(1usize)?
  let sem = Semaphore.new(0usize)
  let parked = AtomicInt.new(0)
  let stop_hammer = AtomicInt.new(0)

  // Park 60 fibers on Notify (overflow RWQ_DATA!) + 60 on AsyncChannel (fast slot + overflow RWQ_DATA!) + 20 on Semaphore (Waker!)
  var i: USize = 0usize
  while i < 60usize {
    let n = nfy
    let p = parked
    let _ = h.spawn_on_fallible_int(i % 4usize, fn(f: Fiber) async io fails IoError -> Int {
      let _ = p.fetch_add(1)
      let _ = n.notified(ref f)
      0
    })
    let c = ch
    let p2 = parked
    let _ = h.spawn_on_fallible_int((i + 1usize) % 4usize, fn(f: Fiber) async io fails IoError -> Int {
      let _ = p2.fetch_add(1)
      let _ = c.recv(ref f)
      0
    })
    i += 1usize
  }
  var s: USize = 0usize
  while s < 20usize {
    let sm = sem
    let p3 = parked
    let _ = h.spawn_on_fallible_int(s % 4usize, fn(f: Fiber) async io fails IoError -> Int {
      let _ = p3.fetch_add(1)
      let _ = sm.acquire(ref f)
      0
    })
    s += 1usize
  }

  // Wait briefly until waiters have parked
  var spins = 0
  while parked.load() < 120 && spins < 50000 {
    spins += 1
  }

  // Launch 4 external OS threads hammering notify/send/close/permits CONCURRENTLY with rt.shutdown()!
  var threads: List[Thread] = List.empty()
  var t = 0
  while t < 4 {
    let n = nfy
    let c = ch
    let sm = sem
    let st = stop_hammer
    let tidx = t
    let th = Thread.start_io(fn() io -> Int {
      var k = 0
      while st.load() == 0 && k < 5000 {
        if tidx == 0 {
          n.notify_one()
        } else if tidx == 1 {
          if (k & 7) == 0 { n.notify_waiters() } else { n.notify_one() }
        } else if tidx == 2 {
          let _ = c.try_send(k)
          let _ = c.try_recv()
        } else {
          sm.add_permits(1usize)
          if k == 2500 { c.close() }
        }
        k += 1
      }
      k
    })
    (inout threads).push(th)
    t += 1
  }

  // Trigger shutdown RIGHT IN THE MIDDLE of external hammer storm!
  (inout rt).shutdown()
  stop_hammer.store(1)
  var ti: USize = 0usize
  while ti < threads.len() {
    let _ = threads[ti].join()
    ti += 1usize
  }
  if round == 0 { println("C5_STORM_ROUND0_OK") }
}

fn run_drop_inner() io fails IoError -> Unit {
  let nfy = Notify.new()
  let ch = AsyncChannel.[Int].new(1usize)?
  var rt = Runtime.with_config(RuntimeConfig.with_workers(2usize))?
  let h = rt.handle()
  let parked = AtomicInt.new(0)
  // Enqueue 40 waiters on Notify and 40 on AsyncChannel -> allocates RWQ_DATA overflow arrays
  var i: USize = 0usize
  while i < 40usize {
    let n = nfy
    let p = parked
    let _ = h.spawn_on_fallible_int(i % 2usize, fn(f: Fiber) async io fails IoError -> Int {
      let _ = p.fetch_add(1)
      let _ = n.notified(ref f)
      0
    })
    let c = ch
    let p2 = parked
    let _ = h.spawn_on_fallible_int((i + 1usize) % 2usize, fn(f: Fiber) async io fails IoError -> Int {
      let _ = p2.fetch_add(1)
      let _ = c.recv(ref f)
      0
    })
    i += 1usize
  }
  var sp = 0
  while parked.load() < 80 && sp < 50000 { sp += 1 }
  // Shut down runtime while waiters are queued, then drop Notify & AsyncChannel without ever calling notify/close!
  (inout rt).shutdown()
}

fn run_drop_with_waiters_leak_probe() io fails IoError -> Unit {
  // Warmup once to stabilize any one-time globals
  var rt0 = Runtime.with_config(RuntimeConfig.with_workers(2usize))?
  (inout rt0).shutdown()

  let live_before = heap_live_count()
  run_drop_inner()?
  let live_after = heap_live_count()
  if live_after != live_before {
    println("LEAK_DELTA={to_int(live_after) - to_int(live_before)}")
    fail IoError(code: 5, message: "Notify/AsyncChannel leaked queued waiters or WakeCtrl on drop")
  }
  println("C5_DROP_LEAK_PROBE_OK")
}

fn main() io {
  var r = 0
  while r < 8 {
    match run_shutdown_storm(r) { .ok(_) {} .err(e) { panic("c5 storm failed: " + e.message) } }
    r += 1
  }
  match run_drop_with_waiters_leak_probe() { .ok(_) {} .err(e) { panic("c5 leak probe failed: " + e.message) } }
  println("C5_ALL_OK")
}
"""

MREMAP_COW_SRC = r"""module mremap_cow
use std.io (println)
use std.rt (to_u8, to_u64)

fn main() io {
  // 1. Unique List[U64] growth past 64 KiB -> triggers SYS_mremap
  var xs: List[U64] = List.empty()
  var i: USize = 0usize
  while i < 524288usize {
    (inout xs).push(to_u64(i) * 2654435761u64 + 17u64)
    i += 1usize
  }
  i = 0usize
  while i < 524288usize {
    if xs[i] != to_u64(i) * 2654435761u64 + 17u64 { panic("list u64 mismatch") }
    i += 4093usize
  }

  // 2. CoW safety when rc > 1 past 64 KiB (MUST NOT mremap shared buffer in-place!)
  var a: List[U64] = List.empty()
  i = 0usize
  while i < 20000usize {
    (inout a).push(to_u64(i + 1usize))
    i += 1usize
  }
  let snap = a
  while i < 60000usize {
    (inout a).push(to_u64(i + 100000usize))
    i += 1usize
  }
  if snap.len() != 20000usize || a.len() != 60000usize { panic("cow len mismatch") }
  i = 0usize
  while i < 20000usize {
    if snap[i] != to_u64(i + 1usize) { panic("cow snap corrupted") }
    if a[i] != to_u64(i + 1usize) { panic("cow a prefix corrupted") }
    i += 97usize
  }
  if a[59999usize] != 159999u64 { panic("cow a tail mismatch") }

  // 3. Unique List[String] (non-Copy elements!) growth past 64 KiB
  var ss: List[String] = List.empty()
  i = 0usize
  while i < 12000usize {
    (inout ss).push("item_{i}")
    i += 1usize
  }
  if ss[0usize] != "item_0" || ss[11999usize] != "item_11999" { panic("list string mismatch") }

  // 4. Unique Bytes growth past 64 KiB
  var bs = Bytes.empty()
  i = 0usize
  while i < 300000usize {
    (inout bs).push(to_u8((i * 13usize + 5usize) & 255usize))
    i += 1usize
  }
  i = 0usize
  while i < 300000usize {
    if bs[i] != to_u8((i * 13usize + 5usize) & 255usize) { panic("bytes mismatch") }
    i += 1009usize
  }
  println("MREMAP_COW_OK")
}
"""

THP_PROOF_SRC = r"""module thp_proof
use std.io (println)
use std.rt (to_int)
use std.thread (Thread)

enum Tree {
  Leaf
  Node(Box[Tree], Box[Tree])
}

fn make_tree(d: Int) -> Box[Tree] {
  if d <= 0 { return Box.new(Tree.Leaf) }
  Box.new(Tree.Node(make_tree(d - 1), make_tree(d - 1)))
}

fn check_tree(t: Box[Tree]) -> Int {
  match t.get() {
    .Leaf { 1 }
    .Node(l, r) { 1 + check_tree(l) + check_tree(r) }
  }
}

fn main() io {
  var threads: List[Thread] = List.empty()
  var t = 0
  while t < 4 {
    let th = Thread.start(fn() -> Int {
      var acc = 0
      var r = 0
      while r < 4 {
        let tr = make_tree(13)
        acc += check_tree(tr)
        r += 1
      }
      var xs: List[Int] = List.empty()
      var k = 0
      while k < 4000 { (inout xs).push(k); k += 1 }
      acc + to_int(xs.len())
    })
    (inout threads).push(th)
    t += 1
  }
  var tot = 0
  var i: USize = 0usize
  while i < threads.len() { tot += threads[i].join(); i += 1usize }
  println("THP_PROOF_OK={tot}")
}
"""

FP_ROUND_SRC = r"""module fp_round_edge
use std.io (println)
use std.math (floor, ceil, trunc, floor_f32, ceil_f32, trunc_f32)
use std.rt (f64_bits, f64_from_bits, f32_bits, f32_from_bits)

fn check_f64(label: String, got: F64, exp: F64) -> Unit {
  let gb = f64_bits(got)
  let eb = f64_bits(exp)
  if gb != eb {
    panic("f64 mismatch {label} got={gb} exp={eb}")
  }
}

fn check_f32(label: String, got: F32, exp: F32) -> Unit {
  let gb = f32_bits(got)
  let eb = f32_bits(exp)
  if gb != eb {
    panic("f32 mismatch {label} got={gb} exp={eb}")
  }
}

fn main() io {
  let p0 = 0.0
  let n0 = f64_from_bits(0x8000000000000000u64)
  let sub_p = f64_from_bits(1u64)
  let sub_n = f64_from_bits(0x8000000000000001u64)
  let pinf = f64_from_bits(0x7ff0000000000000u64)
  let ninf = f64_from_bits(0xfff0000000000000u64)
  let qnan = f64_from_bits(0x7ff8000000000000u64)

  // F64 exact bit checks (including -0.0 preservation!)
  check_f64("fl_+0", floor(p0), p0)
  check_f64("fl_-0", floor(n0), n0)
  check_f64("ce_+0", ceil(p0), p0)
  check_f64("ce_-0", ceil(n0), n0)
  check_f64("tr_+0", trunc(p0), p0)
  check_f64("tr_-0", trunc(n0), n0)

  check_f64("fl_sub+", floor(sub_p), p0)
  check_f64("ce_sub+", ceil(sub_p), 1.0)
  check_f64("tr_sub+", trunc(sub_p), p0)
  check_f64("fl_sub-", floor(sub_n), -1.0)
  check_f64("ce_sub-", ceil(sub_n), n0)
  check_f64("tr_sub-", trunc(sub_n), n0)

  check_f64("fl_0.25", floor(0.25), p0)
  check_f64("ce_0.25", ceil(0.25), 1.0)
  check_f64("tr_0.25", trunc(0.25), p0)
  check_f64("fl_-0.25", floor(-0.25), -1.0)
  check_f64("ce_-0.25", ceil(-0.25), n0)
  check_f64("tr_-0.25", trunc(-0.25), n0)

  check_f64("fl_1.5", floor(1.5), 1.0)
  check_f64("ce_1.5", ceil(1.5), 2.0)
  check_f64("tr_1.5", trunc(1.5), 1.0)
  check_f64("fl_-1.5", floor(-1.5), -2.0)
  check_f64("ce_-1.5", ceil(-1.5), -1.0)
  check_f64("tr_-1.5", trunc(-1.5), -1.0)

  check_f64("fl_2.0", floor(2.0), 2.0)
  check_f64("ce_2.0", ceil(2.0), 2.0)
  check_f64("tr_2.0", trunc(2.0), 2.0)
  check_f64("fl_-2.0", floor(-2.0), -2.0)
  check_f64("ce_-2.0", ceil(-2.0), -2.0)
  check_f64("tr_-2.0", trunc(-2.0), -2.0)

  // Large boundary around 2^52
  let big_f = 4503599627370495.5
  let big_i = 4503599627370496.0
  let nbig_f = 0.0 - big_f
  let nbig_i = 0.0 - big_i
  check_f64("fl_big+", floor(big_f), 4503599627370495.0)
  check_f64("ce_big+", ceil(big_f), big_i)
  check_f64("tr_big+", trunc(big_f), 4503599627370495.0)
  check_f64("fl_big-", floor(nbig_f), nbig_i)
  check_f64("ce_big-", ceil(nbig_f), -4503599627370495.0)
  check_f64("tr_big-", trunc(nbig_f), -4503599627370495.0)
  check_f64("fl_2p52", floor(big_i), big_i)
  check_f64("ce_-2p52", ceil(nbig_i), nbig_i)
  check_f64("fl_+inf", floor(pinf), pinf)
  check_f64("ce_-inf", ceil(ninf), ninf)
  check_f64("tr_+inf", trunc(pinf), pinf)
  if floor(qnan) == floor(qnan) || ceil(qnan) == ceil(qnan) || trunc(qnan) == trunc(qnan) {
    panic("f64 nan must stay nan")
  }

  // F32 exact bit checks (including -0.0 preservation & 2^23 boundary!)
  let f32_p0 = 0.0f32
  let f32_n0 = f32_from_bits(0x80000000u32)
  let f32_sub_p = f32_from_bits(1u32)
  let f32_sub_n = f32_from_bits(0x80000001u32)
  let f32_pinf = f32_from_bits(0x7f800000u32)
  let f32_ninf = f32_from_bits(0xff800000u32)
  let f32_qnan = f32_from_bits(0x7fc00000u32)

  check_f32("f32_fl_+0", floor_f32(f32_p0), f32_p0)
  check_f32("f32_fl_-0", floor_f32(f32_n0), f32_n0)
  check_f32("f32_ce_-0", ceil_f32(f32_n0), f32_n0)
  check_f32("f32_tr_-0", trunc_f32(f32_n0), f32_n0)
  check_f32("f32_fl_sub+", floor_f32(f32_sub_p), f32_p0)
  check_f32("f32_ce_sub+", ceil_f32(f32_sub_p), 1.0f32)
  check_f32("f32_fl_sub-", floor_f32(f32_sub_n), -1.0f32)
  check_f32("f32_ce_sub-", ceil_f32(f32_sub_n), f32_n0)
  check_f32("f32_tr_sub-", trunc_f32(f32_sub_n), f32_n0)
  check_f32("f32_fl_-1.5", floor_f32(-1.5f32), -2.0f32)
  check_f32("f32_ce_-1.5", ceil_f32(-1.5f32), -1.0f32)
  check_f32("f32_tr_-1.5", trunc_f32(-1.5f32), -1.0f32)
  check_f32("f32_fl_2.7", floor_f32(2.7f32), 2.0f32)
  check_f32("f32_ce_2.7", ceil_f32(2.7f32), 3.0f32)
  check_f32("f32_tr_2.7", trunc_f32(2.7f32), 2.0f32)
  let f32_big = 8388607.5f32
  let f32_nbig = 0.0f32 - f32_big
  check_f32("f32_fl_big+", floor_f32(f32_big), 8388607.0f32)
  check_f32("f32_ce_big+", ceil_f32(f32_big), 8388608.0f32)
  check_f32("f32_fl_big-", floor_f32(f32_nbig), -8388608.0f32)
  check_f32("f32_ce_big-", ceil_f32(f32_nbig), -8388607.0f32)
  check_f32("f32_fl_+inf", floor_f32(f32_pinf), f32_pinf)
  check_f32("f32_ce_-inf", ceil_f32(f32_ninf), f32_ninf)
  if floor_f32(f32_qnan) == floor_f32(f32_qnan) || ceil_f32(f32_qnan) == ceil_f32(f32_qnan) {
    panic("f32 nan must stay nan")
  }
  println("FP_ROUND_EDGE_OK")
}
"""

ENOBUFS_SAT_SRC = r"""module enobufs_sat
use std.io (println)
use std.rt (to_int, to_u8, to_usize)
use std.thread (AtomicInt, SyncChannel)
use std.runtime (
  Fiber, FiberListener, FiberStream, IoBackend, Notify,
  Runtime, RuntimeConfig
)

fn main() io {
  var cfg = RuntimeConfig.with_workers(1usize)
  cfg.backend = IoBackend.auto
  var rt = match Runtime.with_config(cfg) {
    .ok(r) { r }
    .err(e) { panic("rt init failed: " + e.message) }
  }
  let res = rt.block_on_fallible(fn(f: Fiber) async io fails IoError -> Int {
    let h = f.runtime_handle() else { fail IoError(code: 1, message: "no handle") }
    let l = FiberListener.bind_ipv4(127u8, 0u8, 0u8, 1u8, 0u32)?
    let port = l.local_port()

    // 11 staggered waves x 18 sockets = 198 saturators, each sending 8 KiB (16 x 512 B = 288 pbufs/wave > 256 step).
    // With once-per-CQ-batch -ENOBUFS growth, initial RING_PBUF_PUB = round_up_64(198 + 64) = 320,
    // waves 0..7 deterministically step RING_PBUF_PUB up to the 2,048 cap, and waves 8..10 consume
    // EVERY remaining free pbuf so all 2,048 / 2,048 pbufs are occupied (0 free) before the 64
    // idle-after-ENOBUFS servers arm -> guaranteed fallback read() + 0 spin-livelock!
    let n_waves = 11
    let wave_sz = 18
    let n_sat = n_waves * wave_sz
    let n_idle = 64
    let drain_gate = Notify.new()
    let idle_send_gate = Notify.new()
    let open_wave = AtomicInt.new(-1)
    var wave_gates: List[Notify] = List.empty()
    var wi = 0
    while wi < n_waves {
      (inout wave_gates).push(Notify.new())
      wi += 1
    }
    let sat_ready = AtomicInt.new(0)
    let sat_armed = AtomicInt.new(0)
    let sat_sent = AtomicInt.new(0)
    let sat_ok = AtomicInt.new(0)
    let idle_ok = AtomicInt.new(0)
    let bad_bytes = AtomicInt.new(0)

    // Spawn 198 saturator clients (11 waves x 18)
    var i = 0
    while i < n_sat {
      let id_b = to_u8(((i * 7 + 3) & 255))
      let my_wave = i / wave_sz
      let wg = wave_gates[to_usize(my_wave)]
      let ow = open_wave
      let sr = sat_ready
      let ss = sat_sent
      let _ = h.spawn_on_fallible_int(0usize, fn(fc: Fiber) async io fails IoError -> Int {
        var s = FiberStream.connect_ipv4(ref fc, 127u8, 0u8, 0u8, 1u8, port)?
        let _ = s.set_nodelay(true)
        // 1-byte handshake so server arms MRECV
        let hs = Bytes.filled(1usize, id_b)
        s.write_all(ref fc, ref hs, 0usize, 1usize)?
        let _ = sr.fetch_add(1)
        // Wait for our staggered wave so each wave advances RING_PBUF_PUB cleanly up to 2,048
        while ow.load() < my_wave {
          wg.notified(ref fc)?
        }
        // Send 8 x 1024-byte blocks = 8192 bytes per socket (16 x 512 B pbufs/socket)
        var seg = 0
        while seg < 8 {
          let payload = Bytes.filled(1024usize, to_u8(((to_int(id_b) + seg) & 255)))
          s.write_all(ref fc, ref payload, 0usize, 1024usize)?
          seg += 1
        }
        let _ = ss.fetch_add(1)
        // Keep socket alive until server finishes draining
        var ack = Bytes.filled(1usize, 0u8)
        let _ = s.read(ref fc, inout ack, 0usize, 1usize)
        (inout s).close()
        1
      })
      i += 1
    }

    // Accept all 198 saturator servers
    i = 0
    while i < n_sat {
      let srv = l.accept(ref f)?
      let ch: SyncChannel[FiberStream] = SyncChannel.new(1usize)
      let _ = ch.try_send(srv)
      let dg = drain_gate
      let sa = sat_armed
      let so = sat_ok
      let bb = bad_bytes
      let _ = h.spawn_on_fallible_int(0usize, fn(fs: Fiber) async io fails IoError -> Int {
        match ch.try_recv() {
          .some(s) {
            var st = s
            var hs = Bytes.filled(1usize, 0u8)
            let hn = st.read_exact(ref fs, inout hs, 0usize, 1usize)?
            if hn != 1usize { let _ = bb.fetch_add(1); (inout st).close(); return 0 }
            let id_b = hs[0usize]
            let _ = sa.fetch_add(1)
            // Park BEFORE draining the 8 KiB so all 2,048 pbufs stay occupied!
            dg.notified(ref fs)?
            var buf = Bytes.filled(8192usize, 0u8)
            let got = st.read_exact(ref fs, inout buf, 0usize, 8192usize)?
            if got != 8192usize {
              let _ = bb.fetch_add(1)
            } else {
              var seg = 0
              while seg < 8 {
                let exp = to_u8(((to_int(id_b) + seg) & 255))
                var k: USize = 0usize
                while k < 1024usize {
                  if buf[to_usize(seg) * 1024usize + k] != exp { let _ = bb.fetch_add(1) }
                  k += 1usize
                }
                seg += 1
              }
              let _ = so.fetch_add(1)
            }
            (inout st).close()
          }
          .none {}
        }
        1
      })
      i += 1
    }

    // Wait until all 198 saturator servers have armed MRECV and all clients completed handshake
    var sp = 0
    while (sat_armed.load() < n_sat || sat_ready.load() < n_sat) && sp < 5000 {
      f.sleep_ms(1u64)?
      sp += 1
    }
    if sat_armed.load() != n_sat || sat_ready.load() != n_sat {
      fail IoError(code: 5, message: "saturators did not arm MRECV")
    }

    // Release staggered waves one at a time so RING_PBUF_PUB reaches 2,048 and 0 free pbufs remain
    var w = 0
    while w < n_waves {
      open_wave.store(w)
      wave_gates[to_usize(w)].notify_waiters()
      let want_sent = (w + 1) * wave_sz
      var wsp = 0
      while sat_sent.load() < want_sent && wsp < 5000 {
        wave_gates[to_usize(w)].notify_waiters()
        f.sleep_ms(1u64)?
        wsp += 1
      }
      if sat_sent.load() < want_sent {
        fail IoError(code: 5, message: "saturator wave did not finish sending")
      }
      // Let kernel deliver wave w packets and Worker 0 reap CQEs / advance RING_PBUF_PUB
      f.sleep_ms(4u64)?
      w += 1
    }
    // Final settle so all 2,048 pbufs are 100% occupied
    f.sleep_ms(8u64)?

    // Now open 64 idle-after-ENOBUFS connections whose clients wait on idle_send_gate!
    i = 0
    while i < n_idle {
      let id_b = to_u8(160 + i)
      let isg = idle_send_gate
      let _ = h.spawn_on_fallible_int(0usize, fn(fc: Fiber) async io fails IoError -> Int {
        var s = FiberStream.connect_ipv4(ref fc, 127u8, 0u8, 0u8, 1u8, port)?
        let _ = s.set_nodelay(true)
        isg.notified(ref fc)?
        let msg = Bytes.filled(8usize, id_b)
        s.write_all(ref fc, ref msg, 0usize, 8usize)?
        (inout s).close()
        1
      })
      i += 1
    }
    i = 0
    while i < n_idle {
      let srv = l.accept(ref f)?
      let ch: SyncChannel[FiberStream] = SyncChannel.new(1usize)
      let _ = ch.try_send(srv)
      let io_cnt = idle_ok
      let bb = bad_bytes
      let _ = h.spawn_on_fallible_int(0usize, fn(fs: Fiber) async io fails IoError -> Int {
        match ch.try_recv() {
          .some(s) {
            var st = s
            var buf = Bytes.filled(8usize, 0u8)
            // Pbuf ring is 100% EMPTY (2,048/2,048 occupied) and client hasn't sent yet!
            // Must NOT spin-livelock on -ENOBUFS; must wake via wait_io_uring_direct!
            let got = st.read_exact(ref fs, inout buf, 0usize, 8usize)?
            if got == 8usize && buf[0usize] == buf[7usize] && buf[0usize] >= 160u8 {
              let _ = io_cnt.fetch_add(1)
            } else {
              let _ = bb.fetch_add(1)
            }
            (inout st).close()
          }
          .none {}
        }
        1
      })
      i += 1
    }

    // Sleep 25ms while all 64 idle fibers are parked under 100% pbuf exhaustion (proves 0 livelock!)
    f.sleep_ms(25u64)?
    // Wake the 64 idle clients WHILE the 198 saturators STILL hold all 2,048 pbufs!
    idle_send_gate.notify_waiters()
    sp = 0
    while idle_ok.load() < n_idle && sp < 5000 {
      f.sleep_ms(1u64)?
      sp += 1
    }
    if idle_ok.load() != n_idle {
      fail IoError(code: 5, message: "idle sockets failed to read while pbuf ring exhausted")
    }

    // Now release the 198 saturators and verify EVERY single byte of all 198 x 8 KiB!
    drain_gate.notify_waiters()
    sp = 0
    while sat_ok.load() < n_sat && sp < 5000 {
      f.sleep_ms(1u64)?
      sp += 1
    }
    if sat_ok.load() != n_sat || bad_bytes.load() != 0 {
      fail IoError(code: 5, message: "saturator byte verification failed after ENOBUFS")
    }
    1
  })
  (inout rt).shutdown()
  match res {
    .ok(v) { if v != 1 { panic("enobufs_sat unexpected result") } }
    .err(e) { panic("enobufs_sat failed: " + e.message) }
  }
  println("ENOBUFS_SAT_OK")
}
"""

PBUF_BURST_RSS_SRC = r"""module pbuf_burst_rss
use std.fs (read_to_string)
use std.io (println)
use std.rt (to_int, to_u8)
use std.thread (AtomicInt, SyncChannel)
use std.runtime (
  Fiber, FiberListener, FiberStream, IoBackend, Notify,
  Runtime, RuntimeConfig
)

fn read_rss_anon_kb() io -> Int {
  let txt = read_to_string("/proc/self/status") else { return -1 }
  var line_start: USize = 0usize
  let n = txt.len()
  while line_start < n {
    var line_end = line_start
    while line_end < n && txt.byte_at(line_end) != 10u8 { line_end += 1usize }
    let line = txt.slice(line_start, line_end)
    if line.starts_with("RssAnon:") {
      var p: USize = 8usize
      let ln = line.len()
      while p < ln && (line.byte_at(p) == 32u8 || line.byte_at(p) == 9u8) { p += 1usize }
      var val = 0
      while p < ln {
        let ch = line.byte_at(p)
        if ch >= 48u8 && ch <= 57u8 {
          val = val * 10 + to_int(ch) - 48
          p += 1usize
        } else {
          break
        }
      }
      return val
    }
    line_start = line_end + 1usize
  }
  -1
}

fn main() io {
  var cfg = RuntimeConfig.with_workers(1usize)
  cfg.backend = IoBackend.auto
  var rt = match Runtime.with_config(cfg) {
    .ok(r) { r }
    .err(e) { panic("rt init failed: " + e.message) }
  }
  let res = rt.block_on_fallible(fn(f: Fiber) async io fails IoError -> Int {
    let h = f.runtime_handle() else { fail IoError(code: 1, message: "no handle") }
    let l = FiberListener.bind_ipv4(127u8, 0u8, 0u8, 1u8, 0u32)?
    let port = l.local_port()

    // 20 connections (RING_PBUF_PUB = 64 -> 32 KiB) receive a simultaneous 4 KiB burst (80 KiB = 160 pbufs).
    // First 8 conns consume the 64 pbufs, remaining 12 hit -ENOBUFS in the same CQ batch.
    // Once-per-CQ-batch growth MUST cap growth to 64 -> 128 (NOT jump to 2,048 = +1,024 KiB)!
    let n_conn = 20
    let n_cycles = 120
    let armed = AtomicInt.new(0)
    let cli_ready = AtomicInt.new(0)
    let burst_open = AtomicInt.new(0)
    let burst_sent = AtomicInt.new(0)
    let drain_open = AtomicInt.new(0)
    let done_cnt = AtomicInt.new(0)
    let bad_cnt = AtomicInt.new(0)
    let burst_gate = Notify.new()
    let drain_gate = Notify.new()

    var i = 0
    while i < n_conn {
      let id_b = to_u8(65 + i)
      let cr = cli_ready
      let bo = burst_open
      let bs = burst_sent
      let bg = burst_gate
      let dc = done_cnt
      let bc = bad_cnt
      let _ = h.spawn_on_fallible_int(0usize, fn(fc: Fiber) async io fails IoError -> Int {
        var s = FiberStream.connect_ipv4(ref fc, 127u8, 0u8, 0u8, 1u8, port)?
        let _ = s.set_nodelay(true)
        let burst = Bytes.filled(4096usize, id_b)
        let req = Bytes.filled(64usize, id_b)
        var rep = Bytes.filled(1usize, 0u8)
        let hs = Bytes.filled(1usize, id_b)
        s.write_all(ref fc, ref hs, 0usize, 1usize)?
        let _ = cr.fetch_add(1)
        while bo.load() == 0 { bg.notified(ref fc)? }
        s.write_all(ref fc, ref burst, 0usize, 4096usize)?
        let _ = bs.fetch_add(1)
        var ack = Bytes.filled(1usize, 0u8)
        let an = s.read_exact(ref fc, inout ack, 0usize, 1usize)?
        if an != 1usize || ack[0usize] != id_b { let _ = bc.fetch_add(1) }
        // Cycle 120 sequential 64-byte messages per conn (2,400 total > 2,048 pbufs)
        // so every published pbuf slot in the ring gets faulted into RssAnon!
        var c = 0
        while c < n_cycles {
          s.write_all(ref fc, ref req, 0usize, 64usize)?
          let rn = s.read_exact(ref fc, inout rep, 0usize, 1usize)?
          if rn != 1usize || rep[0usize] != id_b { let _ = bc.fetch_add(1) }
          c += 1
        }
        (inout s).close()
        let _ = dc.fetch_add(1)
        1
      })
      i += 1
    }

    i = 0
    while i < n_conn {
      let srv = l.accept(ref f)?
      let ch: SyncChannel[FiberStream] = SyncChannel.new(1usize)
      let _ = ch.try_send(srv)
      let ar = armed
      let do_flag = drain_open
      let dg = drain_gate
      let bc = bad_cnt
      let _ = h.spawn_on_fallible_int(0usize, fn(fs: Fiber) async io fails IoError -> Int {
        match ch.try_recv() {
          .some(s) {
            var st = s
            var b4 = Bytes.filled(4096usize, 0u8)
            var msg = Bytes.filled(64usize, 0u8)
            var hs = Bytes.filled(1usize, 0u8)
            let hn = st.read_exact(ref fs, inout hs, 0usize, 1usize)?
            if hn != 1usize { let _ = bc.fetch_add(1); (inout st).close(); return 0 }
            let id_b = hs[0usize]
            let _ = ar.fetch_add(1)
            while do_flag.load() == 0 { dg.notified(ref fs)? }
            let gn = st.read_exact(ref fs, inout b4, 0usize, 4096usize)?
            if gn != 4096usize || b4[0usize] != id_b || b4[4095usize] != id_b { let _ = bc.fetch_add(1) }
            let ack = Bytes.filled(1usize, id_b)
            st.write_all(ref fs, ref ack, 0usize, 1usize)?
            var c = 0
            while c < n_cycles {
              let mn = st.read_exact(ref fs, inout msg, 0usize, 64usize)?
              if mn != 64usize || msg[0usize] != id_b { let _ = bc.fetch_add(1) }
              st.write_all(ref fs, ref ack, 0usize, 1usize)?
              c += 1
            }
            (inout st).close()
          }
          .none {}
        }
        1
      })
      i += 1
    }

    var sp = 0
    while (armed.load() < n_conn || cli_ready.load() < n_conn) && sp < 5000 {
      f.sleep_ms(1u64)?
      sp += 1
    }
    if armed.load() != n_conn || cli_ready.load() != n_conn {
      fail IoError(code: 5, message: "pbuf_burst_rss setup timeout")
    }
    let rss_before = read_rss_anon_kb()

    burst_open.store(1)
    burst_gate.notify_waiters()
    sp = 0
    while burst_sent.load() < n_conn && sp < 5000 {
      burst_gate.notify_waiters()
      f.sleep_ms(1u64)?
      sp += 1
    }
    // Let all 20 bursts hit the 64-entry pbuf ring together (first 8 fill, remaining 12 hit -ENOBUFS)
    f.sleep_ms(10u64)?

    drain_open.store(1)
    drain_gate.notify_waiters()
    sp = 0
    while done_cnt.load() < n_conn && sp < 5000 {
      drain_gate.notify_waiters()
      f.sleep_ms(1u64)?
      sp += 1
    }
    if done_cnt.load() != n_conn || bad_cnt.load() != 0 {
      fail IoError(code: 5, message: "pbuf_burst_rss transfer failed")
    }
    let rss_after = read_rss_anon_kb()
    let delta = rss_after - rss_before
    println("PBUF_BURST_RSS_OK before={rss_before} after={rss_after} delta={delta}")
    1
  })
  (inout rt).shutdown()
  match res {
    .ok(v) { if v != 1 { panic("pbuf_burst_rss unexpected result") } }
    .err(e) { panic("pbuf_burst_rss failed: " + e.message) }
  }
}
"""


R4_MEM_SWEEP_SRC = r"""module r4_mem_sweep
use std.io (println)
use std.rt (to_u64)

@inline(never)
fn alloc_and_drop_16k() -> U64 {
  let b16 = Bytes.filled(16384usize, 4u8)
  to_u64(b16[0usize]) + to_u64(b16[16383usize])
}

fn main() io {
  // 1) 1 MiB allocation (< 2 MiB -> no MADV_NOHUGEPAGE)
  let b1 = Bytes.filled(1048576usize, 1u8)
  var acc: U64 = to_u64(b1[0usize]) + to_u64(b1[1048575usize])

  // 2) 4 MiB allocation (in [2 MiB, 24 MiB] -> MADV_NOHUGEPAGE via emit_large_mmap)
  let b4 = Bytes.filled(4194304usize, 2u8)
  acc += to_u64(b4[0usize]) + to_u64(b4[4194303usize])

  // 3) Grow List[U64] to 600_000 elems (~4.8 MiB -> MADV_NOHUGEPAGE via mremap helper)
  var lst: List[U64] = List.empty()
  var i: USize = 0usize
  while i < 600000usize {
    lst.push(to_u64(i))
    i += 1usize
  }
  acc += lst[599999usize]

  // 4) 28 MiB allocation (> 24 MiB -> stays THP-eligible, NO MADV_NOHUGEPAGE)
  let b28 = Bytes.filled(29360128usize, 3u8)
  acc += to_u64(b28[0usize]) + to_u64(b28[29360127usize])

  // 5) 16 KiB alloc + drop (>= 12288 lowered cache threshold -> MADV_DONTNEED on free)
  acc += alloc_and_drop_16k()

  println("R4_MEM_SWEEP_OK={acc}")
}
"""


def build_and_run(compiler, tmp, name, src, flags=("--release", "--no-cache", "--check-leaks")):
    sp = tmp / f"{name}.swt"
    bp = tmp / name
    sp.write_text(src)
    b = run([compiler, "build", sp, *flags, "-o", bp])
    assert b.returncode == 0, f"build {name} failed:\n{b.stdout}\n{b.stderr}"
    r = run([bp])
    assert r.returncode == 0, f"run {name} failed (rc={r.returncode}):\n{r.stdout}\n{r.stderr}"
    return bp, r.stdout, r.stderr


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", default=str(ROOT / "build" / "sweat-stage2"))
    args = ap.parse_args()
    compiler = args.compiler

    with tempfile.TemporaryDirectory(prefix="test_r2_eff_") as td:
        tmp = Path(td)

        print("[1/7] C4 adversarial cross-worker MRECV/MACCEPT migration + FD-reuse close storm + PBUF_RING strace (io_uring & epoll, --check-leaks)...")
        bp_c4, out, err = build_and_run(compiler, tmp, "c4_adv", C4_TEST_SRC)
        assert "C4_OK backend=io_uring" in out and "C4_OK backend=epoll" in out and "C4_ALL_OK" in out, out
        assert "leak" not in err.lower(), err
        # Verify via strace that IORING_REGISTER_PBUF_RING succeeds (= 0), 0 >=2MiB anon mmaps, and ALL 32 KiB + 1 MiB VMAs are munmapped!
        st_c4 = run(["strace", "-f", "-e", "trace=io_uring_register,mmap,munmap", bp_c4])
        assert st_c4.returncode == 0, st_c4.stderr[-1000:]
        st_lines = st_c4.stderr.splitlines()
        pbuf_reg = [l for l in st_lines if "IORING_REGISTER_PBUF_RING" in l]
        pbuf_unreg = [l for l in st_lines if "IORING_UNREGISTER_PBUF_RING" in l]
        assert len(pbuf_reg) >= 4, f"expected >=4 IORING_REGISTER_PBUF_RING calls, got {len(pbuf_reg)}"
        assert len(pbuf_unreg) == len(pbuf_reg), f"unbalanced PBUF_RING reg={len(pbuf_reg)} vs unreg={len(pbuf_unreg)}"
        # Ensure none failed with negative errno
        failed_reg = [l for l in pbuf_reg if ") = -" in l]
        assert not failed_reg, f"IORING_REGISTER_PBUF_RING failed: {failed_reg}"
        ring_addrs = set(re.findall(r"IORING_REGISTER_PBUF_RING,\s*\{ring_addr=(0x[0-9a-f]+)", st_c4.stderr))
        u_ring = set(re.findall(r"munmap\((0x[0-9a-f]+),\s*32768\b", st_c4.stderr))
        u_data = set(re.findall(r"munmap\((0x[0-9a-f]+),\s*1048576\b", st_c4.stderr))
        big_c4_mmaps = [
            int(m.group(1))
            for m in re.finditer(r"\bmmap\([^,]+,\s*(\d+),[^)]*MAP_ANONYMOUS", st_c4.stderr)
            if int(m.group(1)) >= 2 * 1024 * 1024
        ]
        assert len(big_c4_mmaps) == 0, f"unexpected >=2MiB anon mmaps in c4_adv: {big_c4_mmaps}"
        # Also verify every pbuf ring + data mmap is munmapped!
        assert len(ring_addrs) >= 4 and ring_addrs.issubset(u_ring), f"leaked 32KiB pbuf ring VMAs: rings={ring_addrs} unmapped={u_ring}"
        assert len(u_data) >= len(ring_addrs), f"leaked 1MiB pbuf data VMAs: rings={len(ring_addrs)} unmapped_data={len(u_data)}"
        print(f"  PASS: io_uring + epoll MRECV/MACCEPT lossless migration, FD-reuse close storm, PBUF_RING reg/unreg={len(pbuf_reg)}/{len(pbuf_unreg)} (0 leaked VMAs, 0 >=2MiB mmaps, 0 heap leaks)")

        print("[2/7] C5 adversarial WakeCtrl/Notify/AsyncChannel/Waker shutdown storm + drop-with-waiters leak probe (--check-leaks)...")
        _, out, err = build_and_run(compiler, tmp, "c5_adv", C5_TEST_SRC)
        assert "C5_STORM_ROUND0_OK" in out and "C5_DROP_LEAK_PROBE_OK" in out and "C5_ALL_OK" in out, out
        assert "leak" not in err.lower(), err
        print("  PASS: 8x external-thread shutdown storm + overflow RWQ drop probe (0 UAF, 0 leaks)")

        print("[3/7] Allocator mremap + CoW safety + zero >=2MiB anonymous mmaps (THP-proof)...")
        bp_mremap, out, err = build_and_run(compiler, tmp, "mremap_cow", MREMAP_COW_SRC)
        assert "MREMAP_COW_OK" in out and "leak" not in err.lower(), (out, err)
        st = run(["strace", "-f", "-e", "trace=mmap,mremap", bp_mremap])
        mremap_cnt = len(re.findall(r"\bmremap\(", st.stderr))
        big_mmaps = [
            int(m.group(1))
            for m in re.finditer(r"\bmmap\([^,]+,\s*(\d+),[^)]*MAP_ANONYMOUS", st.stderr)
            if int(m.group(1)) >= 2 * 1024 * 1024
        ]
        assert mremap_cnt >= 3, f"expected >=3 mremap calls, got {mremap_cnt}"
        assert len(big_mmaps) == 0, f"unexpected >=2MiB anonymous mmaps in mremap_cow: {big_mmaps}"

        bp_thp, out, err = build_and_run(compiler, tmp, "thp_proof", THP_PROOF_SRC)
        assert "THP_PROOF_OK=" in out and "leak" not in err.lower(), (out, err)
        st2 = run(["strace", "-f", "-e", "trace=mmap,madvise", bp_thp])
        big_mmaps2 = [
            int(m.group(1))
            for m in re.finditer(r"\bmmap\([^,]+,\s*(\d+),[^)]*MAP_ANONYMOUS", st2.stderr)
            if int(m.group(1)) >= 2 * 1024 * 1024
        ]
        assert len(big_mmaps2) == 0, f"unexpected >=2MiB anonymous mmaps in thp_proof: {big_mmaps2}"

        ualloc_madv_src = THP_PROOF_SRC.replace(
            "fn check_tree(t: Box[Tree]) -> Int {\n  match t.get() {\n    .Leaf { 1 }\n    .Node(l, r) { 1 + check_tree(l) + check_tree(r) }\n  }\n}",
            "fn check_tree(ref t: Tree) -> Int {\n  match t {\n    .Leaf { 1 }\n    .Node(l, r) { 1 + check_tree(l.get()) + check_tree(r.get()) }\n  }\n}",
        ).replace("check_tree(tr)", "check_tree(tr.get())").replace("make_tree(13)", "make_tree(15)")
        bp_ua, out_ua, err_ua = build_and_run(compiler, tmp, "ualloc_madv", ualloc_madv_src)
        assert "THP_PROOF_OK=" in out_ua and "leak" not in err_ua.lower(), (out_ua, err_ua)
        st_ua = run(["strace", "-f", "-e", "trace=mmap,madvise", bp_ua])
        ua_madv = len(re.findall(r"\bmadvise\([^,]+,\s*61440,\s*MADV_DONTNEED\)", st_ua.stderr))
        big_ua_mmaps = [
            int(m.group(1))
            for m in re.finditer(r"\bmmap\([^,]+,\s*(\d+),[^)]*MAP_ANONYMOUS", st_ua.stderr)
            if int(m.group(1)) >= 2 * 1024 * 1024
        ]
        assert ua_madv >= 1, f"expected _SW_ualloc MADV_DONTNEED calls on MT Box[Tree] churn, got {ua_madv}"
        assert len(big_ua_mmaps) == 0, f"unexpected >=2MiB anon mmaps in ualloc_madv: {big_ua_mmaps}"
        print(f"  PASS: mremap={mremap_cnt} calls (CoW safe, 0 leaks), _SW_ualloc MADV_DONTNEED={ua_madv}, >=2MiB anon mmaps=0 (THP-proof)")

        print("[4/7] Compacted _SW_fp_round_slow (--no-simd --release) bit-exact IEEE-754 suite...")
        _, out, err = build_and_run(
            compiler, tmp, "fp_round_edge", FP_ROUND_SRC,
            flags=("--release", "--no-simd", "--no-cache"),
        )
        assert "FP_ROUND_EDGE_OK" in out, (out, err)
        print("  PASS: bit-exact F32/F64 floor/ceil/trunc (-0.0, subnormals, 2^23/2^52, +-Inf, NaN)")

        print("[5/7] Binary invariants (examples/hello 840 B x86-64 / 792 B AArch64, 0 PT_INTERP, 0 RWX, NX stack)...")
        h_x64 = tmp / "hello_x64"
        h_a64 = tmp / "hello_a64"
        b1 = run([compiler, "build", ROOT / "examples" / "hello", "--release", "--strip", "--no-cache", "-o", h_x64])
        assert b1.returncode == 0, b1.stderr
        b2 = run([compiler, "build", ROOT / "examples" / "hello", "--release", "--strip", "--no-cache", "--target", "aarch64-linux", "-o", h_a64])
        assert b2.returncode == 0, b2.stderr
        sz_x64 = h_x64.stat().st_size
        sz_a64 = h_a64.stat().st_size
        assert sz_x64 == 840, f"hello x86-64 size {sz_x64} != 840"
        assert sz_a64 == 792, f"hello aarch64 size {sz_a64} != 792"
        re_out = run(["readelf", "-lW", h_x64]).stdout
        assert "INTERP" not in re_out, re_out
        assert "RWE" not in re_out, re_out
        assert "GNU_STACK" in re_out, re_out
        print(f"  PASS: hello x86-64={sz_x64} B, aarch64={sz_a64} B, 0 PT_INTERP, 0 RWX, NX GNU_STACK")

        print("[6/7] io_uring -ENOBUFS progressive growth anti-overgrowth + full 2,048-pbuf saturation & idle anti-livelock probe (--check-leaks)...")
        import time as _t
        _, out_b, err_b = build_and_run(compiler, tmp, "pbuf_burst_rss", PBUF_BURST_RSS_SRC)
        m_rss = re.search(r"PBUF_BURST_RSS_OK before=(\d+) after=(\d+) delta=(-?\d+)", out_b)
        assert m_rss and "leak" not in err_b.lower(), (out_b, err_b)
        rss_before_kb, rss_after_kb, rss_delta_kb = int(m_rss.group(1)), int(m_rss.group(2)), int(m_rss.group(3))
        assert rss_delta_kb <= 256, f"20-conn 4KiB burst overgrew PBUF_RING: RssAnon delta={rss_delta_kb} KiB (before={rss_before_kb}, after={rss_after_kb})"

        t0 = _t.monotonic()
        bp_eno, out, err = build_and_run(compiler, tmp, "enobufs_sat", ENOBUFS_SAT_SRC)
        dt = _t.monotonic() - t0
        assert "ENOBUFS_SAT_OK" in out and "leak" not in err.lower(), (out, err)
        assert dt < 15.0, f"enobufs_sat took {dt:.2f}s (possible -ENOBUFS spin livelock)"
        # Prove via strace that -ENOBUFS actually triggered fallback read() without spinning!
        st_eno = run(["strace", "-f", "-e", "trace=read,io_uring_enter", bp_eno])
        assert st_eno.returncode == 0, st_eno.stderr[-1000:]
        eagain_reads = len(re.findall(r"\bread\([^)]*\)\s*=\s*-1 EAGAIN", st_eno.stderr))
        ok_sock_reads = len(re.findall(r"\bread\([^)]*,\s*(?:[1-9]\d{0,3})\)\s*=\s*(?:[1-9]\d*)", st_eno.stderr))
        enters = len(re.findall(r"\bio_uring_enter\(", st_eno.stderr))
        assert ok_sock_reads >= 64, f"expected >=64 ENOBUFS fallback socket reads, got {ok_sock_reads} (eagain={eagain_reads})"
        assert enters < 2500, f"too many io_uring_enter calls ({enters}): possible -ENOBUFS livelock"
        print(f"  PASS: 20-conn 4KiB burst RssAnon +{rss_delta_kb}KiB (<=256KiB); 11x18=198x8KiB (>2,048 pbufs) saturation + 64 idle reads in {dt:.2f}s (fallback reads={ok_sock_reads}, eagain={eagain_reads}, enters={enters}, 0 leaks)")

        print("[7/7] Round-4 memory sweep: [2 MiB, 24 MiB] MADV_NOHUGEPAGE (mmap & mremap), >24 MiB THP-eligible, 12 KiB cache MADV_DONTNEED...")
        bp_r4, out_r4, err_r4 = build_and_run(compiler, tmp, "r4_mem_sweep", R4_MEM_SWEEP_SRC)
        assert "R4_MEM_SWEEP_OK=600019" in out_r4 and "leak" not in err_r4.lower(), (out_r4, err_r4)
        st_r4 = run(["strace", "-f", "-e", "trace=madvise", bp_r4])
        assert st_r4.returncode == 0, st_r4.stderr[-1000:]
        nohuge_lens = [int(m.group(1)) for m in re.finditer(r"\bmadvise\([^,]+,\s*(\d+),\s*MADV_NOHUGEPAGE\)", st_r4.stderr)]
        dontneed_lens = [int(m.group(1)) for m in re.finditer(r"\bmadvise\([^,]+,\s*(\d+),\s*MADV_DONTNEED\)", st_r4.stderr)]
        # Every MADV_NOHUGEPAGE must lie strictly inside [2 MiB, 24 MiB]:
        # 1 MiB (<2M) and 28 MiB (>24M) must NOT receive MADV_NOHUGEPAGE!
        assert len(nohuge_lens) >= 3, f"expected >=3 MADV_NOHUGEPAGE calls (4 MiB mmap + mremap 2M/4M+), got {nohuge_lens}\n{st_r4.stderr}"
        assert all(2 * 1024 * 1024 <= ln <= 24 * 1024 * 1024 for ln in nohuge_lens), f"out-of-range MADV_NOHUGEPAGE lengths: {nohuge_lens}"
        assert any(4 * 1024 * 1024 <= ln <= 5 * 1024 * 1024 for ln in nohuge_lens), f"missing 4 MiB mmap MADV_NOHUGEPAGE: {nohuge_lens}"
        assert any(12288 <= ln <= 24576 for ln in dontneed_lens), f"expected 16 KiB MADV_DONTNEED (>=12288 threshold), got {dontneed_lens}\n{st_r4.stderr}"
        print(f"  PASS: MADV_NOHUGEPAGE lens={nohuge_lens} (1 MiB & 28 MiB untouched), 16 KiB cache MADV_DONTNEED={dontneed_lens}, 0 leaks")

    print("\nALL ROUND-2 + ROUND-4 EFFICIENCY / MEMORY / C4 / C5 ADVERSARIAL TESTS PASSED!")


if __name__ == "__main__":
    main()
