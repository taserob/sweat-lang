#!/usr/bin/env python3
"""Comprehensive end-to-end test suite for:
  1. Zero-Libc Linux io_uring Core (`std.uring` + `std.os` raw syscalls):
     - Probe (`uring_supported`, `uring_probe_errno`), batched NOP & queue wrap
     - File WRITE / FSYNC / READ, vectored WRITEV / READV
     - Zero-copy `RegisteredBufPool` (`IORING_REGISTER_BUFFERS`, `WRITE_FIXED`, `READ_FIXED`, 0 steady-state allocs)
     - Standalone `TIMEOUT` and `IOSQE_IO_LINK` linked timeouts (both expired & fast-success paths)
     - Live TCP socket `ACCEPT`, `SEND`, `RECV`, `POLL_ADD`, `CLOSE`
     - Strict hygiene: 0 heap leaks (`--features leak-check`), 0 leaked FDs, 0 leaked VMAs, static zero-libc PIE
  2. Graceful Seccomp-Blocked Fallback (`-EPERM` on syscall 425):
     - `uring_supported() == false`, `uring_probe_errno() == 1`, `IoUring.new` fails cleanly without panicking
     - `HttpServer.serve_uring` seamlessly falls back to `epoll` (`serve_with_responder`) and serves live HTTP
  3. Structured Concurrency & Cancellation Scopes (`std.uring`):
     - `CancelSource` + `CancelToken` (lock-free atomic flags, 3-level hierarchy, sibling isolation, futex wakeup, deadlines)
     - `DeadlineScope` (tightest enclosing deadline inheritance, restoration on drop, 0 heap allocs, expiration)
     - `TaskScope` (`spawn_task`, `join_all`, `join_all_settled`, auto-cancel on first error, zero orphan threads on drop)
  4. Live `HttpServer.serve_uring` & `serve_with_responder_uring` (`std.http`):
     - Concurrent clients, HTTP/1.1 Keep-Alive, pipelining, chunked POST, 400/413/431, custom `ConnWriter`
     - Clean shutdown with 0 heap leaks and 0 leaked FDs
  5. Cross-Target `sweat check` (`aarch64-linux`, `macos-aarch64`, `windows-x64`, `wasm32`) + AArch64 build
  6. `examples/hello --release --strip` exact 840 B (x86-64) / 792 B (AArch64) invariant
"""

import argparse
import http.client
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time

from elf_checks import assert_zero_libc_pie

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_COMPILER = ROOT / "build" / "sweat-stage2"

PASS = 0
FAIL = 0


def check(cond: bool, label: str, detail: str = "") -> None:
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  [PASS] {label}")
    else:
        FAIL += 1
        print(f"  [FAIL] {label}")
        if detail:
            print(f"         {detail[:1000]}")


def run_cmd(cmd, cwd=None, timeout=60):
    return subprocess.run(
        [str(x) for x in cmd],
        cwd=cwd,
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def wait_for_port(proc, prefix="PORT=", timeout=10.0):
    deadline = time.monotonic() + timeout
    lines = []
    while time.monotonic() < deadline:
        line = proc.stdout.readline()
        if not line:
            if proc.poll() is not None:
                break
            time.sleep(0.01)
            continue
        lines.append(line.strip())
        m = re.search(re.escape(prefix) + r"(\d+)", line)
        if m:
            return int(m.group(1)), lines
    return None, lines


# ---------------------------------------------------------------------------
# Section 1: Real Linux io_uring Core Sweat Program (@forbid(unsafe))
# ---------------------------------------------------------------------------
URING_CORE_SRC = r"""@forbid(unsafe)
@deny(unused_must_use)
module test_uring_core

use std.uring (
  IoUring, RegisteredBufPool, Completion,
  uring_supported, uring_probe_errno,
  POLLIN, MSG_NOSIGNAL, SOCK_CLOEXEC,
  URING_ECANCELED, URING_ETIME
)
use std.fs (File, OpenFlags, read_dir, read_to_string)
use std.net (TcpListener, TcpStream)
use std.time (monotonic_ms)
use std.rt (heap_live_count, heap_alloc_count, to_u64, to_usize)

fn open_fd_count() io -> USize {
  let entries = read_dir("/proc/self/fd") else { return 0usize }
  entries.len()
}

fn vma_count() io -> USize {
  let txt = read_to_string("/proc/self/maps") else { return 0usize }
  txt.split("\n").len()
}

fn test_nop_and_wrap() io fails IoError -> Unit {
  var ring = IoUring.new(8usize)?
  assert ring.is_open()
  assert ring.sq_entries() >= 8usize
  assert ring.cq_entries() >= 8usize

  // 16 batched NOPs across two rounds on an 8-entry SQ (verifies wrap-around)
  var round: U64 = 0u64
  while round < 8u64 {
    var i: U64 = 0u64
    while i < 8u64 {
      let tag = round * 100u64 + i + 1u64
      (inout ring).prep_nop(tag)?
      i += 1u64
    }
    assert ring.pending_sqes() == 8usize
    let comps = (inout ring).submit_and_reap(8usize)?
    assert comps.len() == 8usize
    var sum: U64 = 0u64
    for c in comps {
      assert c.is_ok() && c.result == 0i32 && c.errno() == 0
      sum += c.user_data
    }
    let expected = round * 800u64 + 36u64
    assert sum == expected
    round += 1u64
  }
  assert ring.in_flight() == 0usize
}

fn test_file_rw_fsync_vectored(dir: String) io fails IoError -> Unit {
  let path = dir + "/uring_rw.bin"
  let flags = OpenFlags(read: true, write: true, create: true, resolve_beneath: false, mode: 384u32)
  var f = File.open(path, flags)?
  let fd = f.as_raw_fd()
  var ring = IoUring.new(16usize)?

  // 1. WRITE + FSYNC + READ
  let payload = b"hello-zero-libc-io-uring-2026!"
  (inout ring).prep_write(fd, 0u64, payload, 10u64)?
  let c1 = (inout ring).submit_and_reap(1usize)?
  assert c1.len() == 1usize && c1[0usize].user_data == 10u64 && c1[0usize].bytes_transferred() == payload.len()

  (inout ring).prep_fsync(fd, true, 11u64)?
  (inout ring).prep_fsync(fd, false, 12u64)?
  let cfs = (inout ring).submit_and_reap(2usize)?
  assert cfs.len() == 2usize && cfs[0usize].is_ok() && cfs[1usize].is_ok()

  (inout ring).prep_read(fd, 6u64, 18usize, 13u64)?
  let c2 = (inout ring).submit_and_reap(1usize)?
  assert c2.len() == 1usize && c2[0usize].user_data == 13u64
  assert c2[0usize].bytes_transferred() == 18usize
  assert String.from_bytes(c2[0usize].data) == "zero-libc-io-uring"

  // 2. WRITEV (scatter) + READV (gather)
  var chunks: List[Bytes] = List.empty()
  (inout chunks).push(b"AAA-")
  (inout chunks).push(b"BBBB-")
  (inout chunks).push(b"CCCCC")
  (inout ring).prep_writev(fd, 128u64, chunks, 20u64)?
  let cw = (inout ring).submit_and_reap(1usize)?
  assert cw.len() == 1usize && cw[0usize].user_data == 20u64 && cw[0usize].bytes_transferred() == 14usize

  var segs: List[USize] = List.empty()
  (inout segs).push(4usize)
  (inout segs).push(5usize)
  (inout segs).push(5usize)
  (inout ring).prep_readv(fd, 128u64, segs, 21u64)?
  let cr = (inout ring).submit_and_reap(1usize)?
  assert cr.len() == 1usize && cr[0usize].user_data == 21u64 && cr[0usize].bytes_transferred() == 14usize
  assert String.from_bytes(cr[0usize].data) == "AAA-BBBB-CCCCC"

  (inout f).close()
}

fn test_registered_buf_pool(dir: String) io fails IoError -> Unit {
  let path = dir + "/uring_fixed.bin"
  let flags = OpenFlags(read: true, write: true, create: true, resolve_beneath: false, mode: 384u32)
  var f = File.open(path, flags)?
  let fd = f.as_raw_fd()

  // Declare pool before ring so ring drops before pool on scope exit
  var pool = RegisteredBufPool.new(4usize, 4096usize)?
  assert pool.count() == 4usize && pool.buf_size() == 4096usize && pool.total_bytes() == 16384usize
  assert !pool.is_registered()

  var ring = IoUring.new(16usize)?
  (inout ring).register_buf_pool(inout pool)?
  assert pool.is_registered()

  // Double registration must fail cleanly with EBUSY (16)
  match (inout ring).register_buf_pool(inout pool) {
    .ok(_) { panic("expected double register failure") }
    .err(e) { assert e.code == 16 }
  }

  // Write into slot 1 at offset 16, write to file via WRITE_FIXED, read back into slot 2 via READ_FIXED
  let msg = b"REGISTERED_FIXED_ZERO_COPY_PAYLOAD"
  (inout pool).write_slot(1usize, 16usize, msg)?
  (inout pool).clear_slot(2usize)?

  // Steady-state zero-heap-allocation proof for READ_FIXED / WRITE_FIXED!
  let alloc_before = heap_alloc_count()
  (inout ring).prep_write_fixed(fd, 64u64, pool, 1usize, 16usize, msg.len(), 30u64)?
  let _ = (inout ring).submit_and_wait(1usize)?
  let cw = (inout ring).wait_cqe()?
  assert cw.user_data == 30u64 && cw.bytes_transferred() == msg.len()

  (inout ring).prep_read_fixed(fd, 64u64, pool, 2usize, 32usize, msg.len(), 31u64)?
  let _ = (inout ring).submit_and_wait(1usize)?
  let cr = (inout ring).wait_cqe()?
  assert cr.user_data == 31u64 && cr.bytes_transferred() == msg.len()
  let alloc_after = heap_alloc_count()
  assert alloc_after == alloc_before

  let back = pool.read_slot(2usize, 32usize, msg.len())?
  assert String.from_bytes(back) == "REGISTERED_FIXED_ZERO_COPY_PAYLOAD"
  assert pool.slot_byte_at(2usize, 32usize)? == 82u8

  // Bounds validation
  match (inout ring).prep_read_fixed(fd, 0u64, pool, 4usize, 0usize, 8usize, 32u64) {
    .ok(_) { panic("expected OOB buf_idx failure") }
    .err(e) { assert e.code == 22 }
  }

  // Unregister and re-register cleanly
  (inout ring).unregister_buf_pool(inout pool)?
  assert !pool.is_registered()
  (inout ring).register_buf_pool(inout pool)?
  assert pool.is_registered()
  (inout ring).unregister_buf_pool(inout pool)?
  (inout f).close()
}

fn test_registered_buf_pool_safety(dir: String) io fails IoError -> Unit {
  let path = dir + "/uring_fixed_safety.bin"
  let flags = OpenFlags(read: true, write: true, create: true, resolve_beneath: false, mode: 384u32)
  var f = File.open(path, flags)?
  let fd = f.as_raw_fd()

  // Seed file with known content
  var seed_ring = IoUring.new(8usize)?
  (inout seed_ring).prep_write(fd, 0u64, b"SAFE_FIXED_DMA_0123456789", 1u64)?
  let _ = (inout seed_ring).submit_and_reap(1usize)?
  (inout seed_ring).close()

  // 1a. Per-slot in-flight guard: busy slot rejects mutation/read/clear/double-DMA/unregister with EBUSY (16)
  if true {
    var pool = RegisteredBufPool.new(2usize, 4096usize)?
    var ring = IoUring.new(16usize)?
    (inout ring).register_buf_pool(inout pool)?
    (inout ring).prep_read_fixed(fd, 0u64, pool, 0usize, 0usize, 14usize, 200u64)?
    assert pool.slot_in_flight(0usize) && !pool.slot_in_flight(1usize)

    match (inout pool).write_slot(0usize, 0usize, b"x") {
      .ok(_) { panic("expected EBUSY on write_slot while in-flight") }
      .err(e) { assert e.code == 16 }
    }
    match pool.read_slot(0usize, 0usize, 4usize) {
      .ok(_) { panic("expected EBUSY on read_slot while in-flight") }
      .err(e) { assert e.code == 16 }
    }
    match pool.slot_byte_at(0usize, 0usize) {
      .ok(_) { panic("expected EBUSY on slot_byte_at while in-flight") }
      .err(e) { assert e.code == 16 }
    }
    match (inout pool).clear_slot(0usize) {
      .ok(_) { panic("expected EBUSY on clear_slot while in-flight") }
      .err(e) { assert e.code == 16 }
    }
    match (inout ring).prep_write_fixed(fd, 0u64, pool, 0usize, 0usize, 4usize, 201u64) {
      .ok(_) { panic("expected EBUSY on concurrent fixed op on same slot") }
      .err(e) { assert e.code == 16 }
    }
    match (inout ring).unregister_buf_pool(inout pool) {
      .ok(_) { panic("expected EBUSY on unregister_buf_pool while in-flight") }
      .err(e) { assert e.code == 16 }
    }
    match (inout ring).unregister_buffers() {
      .ok(_) { panic("expected EBUSY on unregister_buffers while in-flight") }
      .err(e) { assert e.code == 16 }
    }

    // Disjoint slot 1 remains safely accessible!
    (inout pool).write_slot(1usize, 0usize, b"OK")?
    assert String.from_bytes(pool.read_slot(1usize, 0usize, 2usize)?) == "OK"

    // Reap slot 0 -> guard clears and data is intact
    let cs = (inout ring).submit_and_reap(1usize)?
    assert cs.len() == 1usize && cs[0usize].bytes_transferred() == 14usize
    assert !pool.slot_in_flight(0usize)
    assert String.from_bytes(pool.read_slot(0usize, 0usize, 14usize)?) == "SAFE_FIXED_DMA"
    (inout ring).unregister_buf_pool(inout pool)?
  }

  // 1b. Drop RegisteredBufPool while registered & fixed SQE queued:
  // refcount keeps mem mapped until ring completes/unregisters; pool2 can register afterwards (no wedged EBUSY)!
  if true {
    var ring = IoUring.new(16usize)?
    if true {
      var doomed = RegisteredBufPool.new(2usize, 4096usize)?
      (inout ring).register_buf_pool(inout doomed)?
      (inout ring).prep_read_fixed(fd, 0u64, doomed, 0usize, 0usize, 14usize, 210u64)?
      // `doomed` drops here while registered & SQE references it!
    }
    let cs = (inout ring).submit_and_reap(1usize)?
    assert cs.len() == 1usize && cs[0usize].user_data == 210u64 && cs[0usize].bytes_transferred() == 14usize

    // Ring must NOT be permanently wedged: registering pool2 auto-unregisters the orphaned pool!
    var pool2 = RegisteredBufPool.new(2usize, 4096usize)?
    (inout ring).register_buf_pool(inout pool2)?
    assert pool2.is_registered()
    (inout ring).prep_read_fixed(fd, 0u64, pool2, 1usize, 0usize, 14usize, 211u64)?
    let cs2 = (inout ring).submit_and_reap(1usize)?
    assert cs2.len() == 1usize && cs2[0usize].bytes_transferred() == 14usize
    assert String.from_bytes(pool2.read_slot(1usize, 0usize, 14usize)?) == "SAFE_FIXED_DMA"
    (inout ring).unregister_buffers()?
    assert !pool2.is_registered()
  }

  // 1c. Drop RegisteredBufPool while a blocked socket READ_FIXED is actively in flight in kernel,
  // verify register_buf_pool rejects EBUSY, then ring.close() cancels+reaps+unmaps cleanly!
  if true {
    let ln = TcpListener.bind_ipv4(127u8, 0u8, 0u8, 1u8, 0u32)?
    let cli = TcpStream.connect_ipv4(127u8, 0u8, 0u8, 1u8, ln.local_port())?
    let srv = ln.accept()?
    var ring = IoUring.new(16usize)?
    if true {
      var doomed2 = RegisteredBufPool.new(2usize, 4096usize)?
      (inout ring).register_buf_pool(inout doomed2)?
      (inout ring).prep_read_fixed(srv.fd, 0u64, doomed2, 0usize, 0usize, 64usize, 220u64)?
      let _ = (inout ring).submit()?
      // `doomed2` drops while kernel READ_FIXED is actively blocked in flight!
    }
    var pool3 = RegisteredBufPool.new(2usize, 4096usize)?
    match (inout ring).register_buf_pool(inout pool3) {
      .ok(_) { panic("expected EBUSY while orphaned pool has in-flight kernel DMA") }
      .err(e) { assert e.code == 16 }
    }
    let t0 = monotonic_ms()
    (inout ring).close()
    assert monotonic_ms() - t0 < 1000u64
    srv.close()
    cli.close()
    ln.close()
  }

  (inout f).close()
}

fn test_submit_and_wait_validation_and_close_cancel() io fails IoError -> Unit {
  var ring = IoUring.new(8usize)?
  // Finding #3: min_complete > cq_entries -> EINVAL (22), never hangs!
  match (inout ring).submit_and_wait(ring.cq_entries() + 1usize) {
    .ok(_) { panic("expected EINVAL for min_complete > cq_entries") }
    .err(e) { assert e.code == 22 }
  }
  // min_complete > in_flight + unsubmitted -> EINVAL (22), never hangs!
  match (inout ring).submit_and_wait(1usize) {
    .ok(_) { panic("expected EINVAL for min_complete > in_flight") }
    .err(e) { assert e.code == 22 }
  }
  // Queue 2 NOPs, request min_complete=3 -> EINVAL while preserving pending_sqes == 2
  (inout ring).prep_nop(301u64)?
  (inout ring).prep_nop(302u64)?
  match (inout ring).submit_and_wait(3usize) {
    .ok(_) { panic("expected EINVAL for min_complete=3 with 2 ops") }
    .err(e) { assert e.code == 22 }
  }
  assert ring.pending_sqes() == 2usize
  let cs2 = (inout ring).submit_and_reap(2usize)?
  assert cs2.len() == 2usize

  // Underflow safety: 4 completed CQEs already ready, submit_and_wait(2) returns cleanly
  (inout ring).prep_nop(311u64)?
  (inout ring).prep_nop(312u64)?
  (inout ring).prep_nop(313u64)?
  (inout ring).prep_nop(314u64)?
  let _ = (inout ring).submit()?
  let _ = (inout ring).submit_and_wait(2usize)?
  let cs4 = (inout ring).reap_all()
  assert cs4.len() == 4usize
  (inout ring).close()

  // Finding #2: close() with long 10s TIMEOUT + blocked socket RECV cancels & reaps promptly
  let ln = TcpListener.bind_ipv4(127u8, 0u8, 0u8, 1u8, 0u32)?
  let cli = TcpStream.connect_ipv4(127u8, 0u8, 0u8, 1u8, ln.local_port())?
  let srv = ln.accept()?
  let t0 = monotonic_ms()
  if true {
    var r2 = IoUring.new(8usize)?
    (inout r2).prep_timeout_ms(10000u64, 0u64, 401u64)?
    (inout r2).prep_recv(srv.fd, 128usize, 0u32, 402u64)?
    let _ = (inout r2).submit()?
    // Drop invokes close() -> SYNC_CANCEL + reap before freeing staging buffers!
  }
  let dt = monotonic_ms() - t0
  assert dt < 1000u64
  srv.close()
  cli.close()
  ln.close()
}

fn test_timeout_and_linked_timeout() io fails IoError -> Unit {
  var ring = IoUring.new(16usize)?

  // 1. Standalone TIMEOUT (30 ms) -> completes with -ETIME (-62)
  let t0 = monotonic_ms()
  (inout ring).prep_timeout_ms(30u64, 0u64, 40u64)?
  let ct = (inout ring).submit_and_reap(1usize)?
  let elapsed1 = monotonic_ms() - t0
  assert ct.len() == 1usize && ct[0usize].user_data == 40u64
  assert ct[0usize].errno() == URING_ETIME
  assert elapsed1 >= 15u64 && elapsed1 < 2000u64

  // 2. Socket pair via loopback TCP for ACCEPT + POLL_ADD + SEND + RECV + LINK_TIMEOUT + CLOSE
  let ln = TcpListener.bind_ipv4(127u8, 0u8, 0u8, 1u8, 0u32)?
  let port = ln.local_port()

  // Queue IORING_OP_ACCEPT on listener before client connects
  (inout ring).prep_accept(ln.fd, SOCK_CLOEXEC, 50u64)?
  let _ = (inout ring).submit()?

  let cli = TcpStream.connect_ipv4(127u8, 0u8, 0u8, 1u8, port)?
  let ca = (inout ring).wait_cqe()?
  assert ca.user_data == 50u64 && ca.result >= 0i32
  let srv_fd = ca.result

  // 2a. Linked timeout EXPIRING on idle srv_fd RECV: RECV -> -ECANCELED, LINK_TIMEOUT -> -ETIME
  let t1 = monotonic_ms()
  (inout ring).prep_recv(srv_fd, 64usize, 0u32, 60u64)?
  (inout ring).prep_link_timeout_ms(40u64, 61u64)?
  let _ = (inout ring).submit_and_wait(2usize)?
  var got_recv_cancel = false
  var got_lt_fired = false
  var rem_c = 2usize
  while rem_c > 0usize {
    let cs = (inout ring).reap_all()
    if cs.len() == 0usize {
      let _ = (inout ring).submit_and_wait(1usize)?
      continue
    }
    for c in cs {
      if c.user_data == 60u64 {
        assert c.errno() == URING_ECANCELED
        got_recv_cancel = true
      } else if c.user_data == 61u64 {
        assert c.errno() == URING_ETIME || c.errno() == URING_ECANCELED
        got_lt_fired = true
      }
      rem_c -= 1usize
    }
  }
  let elapsed2 = monotonic_ms() - t1
  assert got_recv_cancel && got_lt_fired
  assert elapsed2 >= 20u64 && elapsed2 < 2000u64

  // 2b. SEND from client fd via io_uring + POLL_ADD on srv_fd + linked RECV succeeding BEFORE 3000ms timeout
  let msg = b"PING_VIA_IO_URING_SOCKET"
  (inout ring).prep_send(cli.fd, msg, MSG_NOSIGNAL, 70u64)?
  (inout ring).prep_poll_add(srv_fd, POLLIN, 71u64)?
  let _ = (inout ring).submit_and_wait(2usize)?
  var saw_send = false
  var saw_poll = false
  var n2 = 0usize
  while n2 < 2usize {
    let c = (inout ring).wait_cqe()?
    if c.user_data == 70u64 {
      assert c.bytes_transferred() == msg.len()
      saw_send = true
    } else if c.user_data == 71u64 {
      assert c.is_ok() && (c.result & 1i32) != 0i32
      saw_poll = true
    }
    n2 += 1usize
  }
  assert saw_send && saw_poll

  let t2 = monotonic_ms()
  (inout ring).prep_recv(srv_fd, 64usize, 0u32, 80u64)?
  (inout ring).prep_link_timeout_ms(3000u64, 81u64)?
  let _ = (inout ring).submit_and_wait(2usize)?
  var got_data = ""
  var got_lt_cancel = false
  var n3 = 0usize
  while n3 < 2usize {
    let c = (inout ring).wait_cqe()?
    if c.user_data == 80u64 {
      assert c.bytes_transferred() == msg.len()
      got_data = String.from_bytes(c.data)
    } else if c.user_data == 81u64 {
      assert c.errno() == URING_ECANCELED
      got_lt_cancel = true
    }
    n3 += 1usize
  }
  let elapsed3 = monotonic_ms() - t2
  assert got_data == "PING_VIA_IO_URING_SOCKET" && got_lt_cancel
  assert elapsed3 < 1500u64

  // 2c. Close srv_fd using IORING_OP_CLOSE
  let fd_before_close = open_fd_count()
  (inout ring).prep_close(srv_fd, 90u64)?
  let cc = (inout ring).submit_and_reap(1usize)?
  assert cc.len() == 1usize && cc[0usize].user_data == 90u64 && cc[0usize].result == 0i32
  let fd_after_close = open_fd_count()
  assert fd_after_close < fd_before_close

  cli.close()
  ln.close()
}

fn test_hygiene_stress() io fails IoError -> Unit {
  // Warm up once before measuring baseline FDs and VMAs
  if true {
    var r0 = IoUring.new(8usize)?
    var p0 = RegisteredBufPool.new(2usize, 4096usize)?
    (inout r0).register_buf_pool(inout p0)?
    (inout r0).prep_nop(1u64)?
    let _ = (inout r0).submit_and_reap(1usize)?
    (inout r0).unregister_buf_pool(inout p0)?
  }
  let fd_base = open_fd_count()
  let vma_base = vma_count()
  var round = 0
  while round < 32 {
    var p = RegisteredBufPool.new(2usize, 4096usize)?
    var r = IoUring.new(8usize)?
    (inout r).register_buf_pool(inout p)?
    // Submit an in-flight long timeout AND leave a pending write staging buffer on drop!
    (inout r).prep_timeout_ms(5000u64, 0u64, 1u64)?
    let _ = (inout r).submit()?
    (inout r).prep_nop(2u64)?
    // Drop ring + pool without reaping: must cancel, munmap, close, and free cleanly!
    round += 1
  }
  let fd_after = open_fd_count()
  let vma_after = vma_count()
  assert fd_after == fd_base
  // VMA count must not grow linearly with 32 rings + 32 pools (would be +96 VMAs if leaked!)
  assert vma_after <= vma_base + 4usize
}

fn run() io fails IoError -> Unit {
  let dir = std.env.arg_at(1usize) else { "." }
  assert uring_supported()
  assert uring_probe_errno() == 0
  test_nop_and_wrap()?
  test_file_rw_fsync_vectored(dir)?
  test_registered_buf_pool(dir)?
  test_registered_buf_pool_safety(dir)?
  test_submit_and_wait_validation_and_close_cancel()?
  test_timeout_and_linked_timeout()?
  test_hygiene_stress()?
}

fn main() io -> Unit {
  match run() {
    .ok(_) {}
    .err(e) {
      std.io.eprintln("URING_CORE_ERR code=" + String.from_int(e.code) + " msg=" + e.message)
      std.rt.exit(1i32)
    }
  }
  let live = heap_live_count()
  if live != 0u64 {
    std.io.eprintln("URING_CORE_LEAK live=" + String.from_u64(live))
    std.rt.exit(2i32)
  }
  std.io.println("URING_CORE_OK")
}
"""


# ---------------------------------------------------------------------------
# Section 2: Blocked io_uring_setup (Seccomp EPERM) Graceful Fallback Program
# ---------------------------------------------------------------------------
URING_SECCOMP_FALLBACK_SRC = r"""@forbid(unsafe)
@deny(unused_must_use)
module test_uring_seccomp_fallback

use std.uring (IoUring, uring_supported, uring_probe_errno)
use std.sandbox (seccomp_deny_syscalls)
use std.http (HttpServer, HttpServerConfig, HttpRequest, HttpResponse, http_response_text, http_uring_supported)
use std.thread (AtomicInt)
use std.rt (heap_live_count)

fn run() io fails IoError -> Unit {
  // Block Linux io_uring_setup (syscall 425) with EPERM (1)
  var denied: List[I32] = List.empty()
  (inout denied).push(425i32)
  seccomp_deny_syscalls(denied)?

  // Probes must handle -EPERM gracefully without panicking
  assert !uring_supported()
  assert uring_probe_errno() == 1
  assert !http_uring_supported()
  assert !HttpServer.uring_supported()

  match IoUring.new(8usize) {
    .ok(_) { panic("IoUring.new unexpectedly succeeded under seccomp") }
    .err(e) { assert e.code == 1 }
  }

  // HttpServer.serve_uring must automatically fall back to epoll (serve_with_responder)
  let srv = HttpServer.bind_ipv4(127u8, 0u8, 0u8, 1u8, 0u32)?
  let port = srv.local_port()
  std.io.println("PORT=" + String.from_u64(std.rt.to_u64(port)))
  var cfg = HttpServerConfig.new()
  cfg.workers = 2usize
  cfg.max_connections = 2
  cfg.io_timeout_ms = 3000u64
  let stop = AtomicInt.new(0)
  srv.serve_uring(cfg, stop, fn(req: HttpRequest) io -> HttpResponse {
    if req.path == "/stop" {
      stop.store(1)
      return http_response_text(200, "fallback-stopped")
    }
    http_response_text(200, "fallback-ok:" + req.path + ":" + req.body)
  })?
  srv.close()
}

fn main() io -> Unit {
  match run() {
    .ok(_) {}
    .err(e) {
      std.io.eprintln("FALLBACK_ERR code=" + String.from_int(e.code) + " msg=" + e.message)
      std.rt.exit(1i32)
    }
  }
  let live = heap_live_count()
  if live != 0u64 {
    std.io.eprintln("FALLBACK_LEAK live=" + String.from_u64(live))
    std.rt.exit(2i32)
  }
  std.io.println("FALLBACK_OK")
}
"""


# ---------------------------------------------------------------------------
# Section 3: Structured Concurrency & Cancellation Scopes (@forbid(unsafe))
# ---------------------------------------------------------------------------
STRUCTURED_CONCURRENCY_SRC = r"""@forbid(unsafe)
@deny(unused_must_use)
module test_structured_concurrency

use std.uring (
  CancelSource, CancelToken, DeadlineScope, TaskScope,
  current_deadline_ns, URING_ECANCELED, URING_ETIMEDOUT
)
use std.fs (read_to_string)
use std.thread (AtomicInt, Thread)
use std.time (monotonic_ns, monotonic_ms, sleep_ms)
use std.rt (heap_live_count, heap_alloc_count)

fn thread_count() io -> Int {
  let txt = read_to_string("/proc/self/status") else { return 0 }
  let lines = txt.split("\n")
  for ln in lines {
    if ln.starts_with("Threads:") {
      let rest = ln.slice(8usize, ln.len()).trim()
      return rest.parse_int() else 0
    }
  }
  0
}

fn wait_threads_settled(expected: Int) io -> Bool {
  // Linux kernel do_exit() wakes CLONE_CHILD_CLEARTID (exit_mm) slightly before
  // decrementing signal->nr_threads (exit_notify); poll briefly for kernel reap.
  let dl = monotonic_ms() + 500u64
  loop {
    if thread_count() == expected { return true }
    if monotonic_ms() >= dl { return false }
    sleep_ms(1u64)
  }
}

fn test_cancel_hierarchy_and_wait() io -> Unit {
  let root = CancelSource.new()
  let mid1 = root.child()
  let leaf = mid1.child()
  let mid2 = root.child()

  let t_root = root.token()
  let t_mid1 = mid1.token()
  let t_leaf = leaf.token()
  let t_mid2 = mid2.token()

  assert !t_root.is_flag_cancelled() && !t_mid1.is_flag_cancelled()
  assert !t_leaf.is_flag_cancelled() && !t_mid2.is_flag_cancelled()

  // Cancelling mid1 propagates to leaf, but NOT to root or sibling mid2
  mid1.cancel()
  assert t_mid1.is_flag_cancelled() && t_leaf.is_flag_cancelled()
  assert !t_root.is_flag_cancelled() && !t_mid2.is_flag_cancelled()
  match t_leaf.check() {
    .ok(_) { panic("expected leaf ECANCELED") }
    .err(e) { assert e.code == URING_ECANCELED }
  }

  // Child created AFTER cancellation observes cancelled immediately
  let late_child = mid1.child()
  assert late_child.token().is_flag_cancelled()

  // Thread waiting on mid2_tok.wait_cancelled() wakes immediately when root cancels!
  let woke = AtomicInt.new(0)
  let waiter = Thread.start_io(fn() io -> Int {
    t_mid2.wait_cancelled()
    woke.store(1)
    1
  })
  sleep_ms(15u64)
  assert woke.load() == 0
  let t0 = monotonic_ms()
  root.cancel()
  let _ = waiter.join()
  let dt = monotonic_ms() - t0
  assert woke.load() == 1 && dt < 1000u64
  assert t_root.is_cancelled() && t_mid2.is_cancelled()

  // Optional deadline_ns deterministic check + tightest parent deadline inheritance
  let p_dl = CancelSource.with_deadline_ns(1000u64)
  let c_looser = p_dl.child_with_deadline_ns(5000u64)
  let c_tighter = p_dl.child_with_deadline_ns(400u64)
  assert c_looser.deadline_ns() == 1000u64
  assert c_tighter.deadline_ns() == 400u64
  assert !c_looser.token().is_cancelled_at(999u64)
  assert c_looser.token().is_cancelled_at(1000u64)
  assert !c_tighter.token().is_cancelled_at(399u64)
  assert c_tighter.token().is_cancelled_at(400u64)

  // Finding #5: 4,000 sequential child scopes on a long-lived root must be O(N) & 0 parent leak
  let long_root = CancelSource.new()
  let live_before = heap_live_count()
  let t_loop0 = monotonic_ms()
  var ci = 0
  while ci < 4000 {
    let ch = long_root.child()
    let ct = ch.token()
    assert !ct.is_flag_cancelled()
    ci += 1
  }
  let dt_loop = monotonic_ms() - t_loop0
  let live_after = heap_live_count()
  assert live_after == live_before
  assert dt_loop < 1000u64
}

fn nested_deadline_spill(depth: Int, target: Int, outer_dl: U64) io -> Unit {
  if depth >= target {
    assert current_deadline_ns() == outer_dl
    return
  }
  // Looser inner timeouts inherit outer_dl while filling all 1024 .bss slots + spill heap
  let _d = DeadlineScope.with_timeout_ms(10000u64)
  nested_deadline_spill(depth + 1, target, outer_dl)
}

fn test_deadline_scope_ooo_and_spill(base_threads: Int) io -> Unit {
  assert current_deadline_ns() == 0u64
  // Finding #6a: Out-of-order drop / variable reassignment MUST NOT wipe live inner deadline!
  if true {
    var d1 = DeadlineScope.with_timeout_ms(5000u64)
    let d2 = DeadlineScope.with_timeout_ms(1000u64)
    let d2_ns = d2.deadline_ns()
    assert current_deadline_ns() == d2_ns
    d1 = DeadlineScope.with_timeout_ms(9000u64)
    assert current_deadline_ns() == d2_ns
    assert d1.deadline_ns() == d2_ns
  }
  assert current_deadline_ns() == 0u64

  // Finding #6b: >1024 concurrent scopes spill dynamically to heap and free back to 0 leaks!
  let live_before = heap_live_count()
  if true {
    let outer = DeadlineScope.with_timeout_ms(2000u64)
    nested_deadline_spill(0, 1100, outer.deadline_ns())
    assert current_deadline_ns() == outer.deadline_ns()
  }
  assert current_deadline_ns() == 0u64
  assert heap_live_count() == live_before

  // Finding #6c: Concurrent threads maintain completely isolated deadlines
  let ok_t1 = AtomicInt.new(0)
  let ok_t2 = AtomicInt.new(0)
  let th1 = Thread.start_io(fn() io -> Int {
    let d = DeadlineScope.with_timeout_ms(400u64)
    sleep_ms(20u64)
    if current_deadline_ns() == d.deadline_ns() && d.remaining_ms() <= 400u64 { ok_t1.store(1) }
    0
  })
  let th2 = Thread.start_io(fn() io -> Int {
    let d = DeadlineScope.with_timeout_ms(4000u64)
    sleep_ms(20u64)
    if current_deadline_ns() == d.deadline_ns() && d.remaining_ms() > 1000u64 { ok_t2.store(1) }
    0
  })
  let _ = th1.join()
  let _ = th2.join()
  assert ok_t1.load() == 1 && ok_t2.load() == 1
  assert current_deadline_ns() == 0u64
  assert wait_threads_settled(base_threads)
}

fn test_deadline_scope() io -> Unit {
  assert current_deadline_ns() == 0u64

  // Zero-heap-allocation proof for DeadlineScope enter/query/exit
  let alloc_before = heap_alloc_count()
  if true {
    let outer = DeadlineScope.with_timeout_ms(120u64)
    let outer_dl = outer.deadline_ns()
    assert outer_dl > 0u64 && current_deadline_ns() == outer_dl
    assert outer.remaining_ms() <= 120u64 && !outer.is_expired()

    if true {
      // Looser inner scope must inherit outer's tighter 120ms deadline!
      let inner_loose = DeadlineScope.with_timeout_ms(5000u64)
      assert inner_loose.deadline_ns() == outer_dl
      assert inner_loose.remaining_ms() <= 120u64
      assert current_deadline_ns() == outer_dl

      if true {
        // Tighter inner scope narrows deadline to 25ms
        let inner_tight = DeadlineScope.with_timeout_ms(25u64)
        assert inner_tight.deadline_ns() <= outer_dl
        assert inner_tight.remaining_ms() <= 25u64
        assert current_deadline_ns() == inner_tight.deadline_ns()
      }
      // Restored back to outer_dl after inner_tight drops
      assert current_deadline_ns() == outer_dl
    }
    assert current_deadline_ns() == outer_dl
  }
  assert current_deadline_ns() == 0u64
  let alloc_after = heap_alloc_count()
  assert alloc_after == alloc_before

  // Deterministic timestamp tests
  if true {
    let det = DeadlineScope.with_deadline_ns(100000000u64)
    assert !det.is_expired_at(99000000u64)
    assert det.remaining_ms_at(99000000u64) == 1u64
    assert det.remaining_ms_at(99500000u64) == 1u64
    assert det.is_expired_at(100000000u64)
    assert det.remaining_ms_at(100000000u64) == 0u64
  }

  // Real wall-clock expiration
  if true {
    let short_dl = DeadlineScope.with_timeout_ms(25u64)
    sleep_ms(40u64)
    assert short_dl.is_expired() && short_dl.remaining_ms() == 0u64
    match short_dl.check() {
      .ok(_) { panic("expected DeadlineScope ETIMEDOUT") }
      .err(e) { assert e.code == URING_ETIMEDOUT }
    }
  }
  assert current_deadline_ns() == 0u64
}

fn test_task_scope_happy_and_cancel_on_error(base_threads: Int) io fails IoError -> Unit {
  assert wait_threads_settled(base_threads)
  // 1. Happy path: 4 parallel tasks return ordered results [10, 20, 30, 40]
  if true {
    var scope = TaskScope.new()
    var i = 1
    while i <= 4 {
      let v = i * 10
      (inout scope).spawn_task(fn(tok: CancelToken) io fails IoError -> Int {
        tok.check()?
        sleep_ms(5u64)
        v
      })
      i += 1
    }
    assert scope.task_count() == 4usize
    let res = (inout scope).join_all()?
    assert res.len() == 4usize
    assert res[0usize] == 10 && res[1usize] == 20 && res[2usize] == 30 && res[3usize] == 40
    assert scope.completed_count() == 4 && scope.failed_count() == 0
    assert scope.is_cancelled()
  }

  // 2. Cancel-on-first-error: failing task cancels 3 blocked siblings promptly!
  let cancelled_seen = AtomicInt.new(0)
  let exited = AtomicInt.new(0)
  let t0 = monotonic_ms()
  if true {
    var scope = TaskScope.new()
    // Task 0 fails after 20ms
    (inout scope).spawn_task(fn(_tok: CancelToken) io fails IoError -> Int {
      sleep_ms(20u64)
      fail IoError(code: 42, message: "boom")
    })
    // Tasks 1..3 wait for cancellation (would hang if auto-cancel didn't fire!)
    var k = 0
    while k < 3 {
      (inout scope).spawn_task(fn(tok: CancelToken) io fails IoError -> Int {
        tok.wait_cancelled()
        let _ = cancelled_seen.fetch_add(1)
        let _ = exited.fetch_add(1)
        tok.check()?
        0
      })
      k += 1
    }
    match (inout scope).join_all() {
      .ok(_) { panic("expected join_all error") }
      .err(e) { assert e.code == 42 }
    }
  }
  let dt = monotonic_ms() - t0
  assert cancelled_seen.load() == 3 && exited.load() == 3
  assert dt < 2000u64
  assert wait_threads_settled(base_threads)

  // 3. Zero orphan threads on early scope Drop (WITHOUT calling join_all!)
  let drop_exited = AtomicInt.new(0)
  let t1 = monotonic_ms()
  if true {
    var scope = TaskScope.new()
    var k = 0
    while k < 4 {
      (inout scope).spawn_ok(fn(tok: CancelToken) io -> Int {
        tok.wait_cancelled()
        let _ = drop_exited.fetch_add(1)
        0
      })
      k += 1
    }
    sleep_ms(15u64)
    // Scope drops here without join_all(): MUST cancel and join all 4 threads!
  }
  let dt2 = monotonic_ms() - t1
  assert drop_exited.load() == 4
  assert dt2 < 2000u64
  assert wait_threads_settled(base_threads)

  // 4. TaskScope inherits enclosing DeadlineScope inside child threads
  let child_saw_dl = AtomicInt.new(0)
  if true {
    let dl = DeadlineScope.with_timeout_ms(200u64)
    let expected_dl = dl.deadline_ns()
    var scope = TaskScope.new()
    assert scope.deadline_ns() == expected_dl
    (inout scope).spawn_ok(fn(tok: CancelToken) io -> Int {
      if tok.deadline_ns() == expected_dl && current_deadline_ns() == expected_dl {
        child_saw_dl.store(1)
      }
      1
    })
    let rs = (inout scope).join_all()?
    assert rs.len() == 1usize && rs[0usize] == 1
  }
  assert child_saw_dl.load() == 1
  assert current_deadline_ns() == 0u64

  // 5. join_all_settled returns per-task outcomes cleanly
  if true {
    var scope = TaskScope.new()
    (inout scope).spawn_task(fn(_t: CancelToken) io fails IoError -> Int { 7 })
    (inout scope).spawn_task(fn(_t: CancelToken) io fails IoError -> Int { fail IoError(code: 99, message: "e") })
    let settled = (inout scope).join_all_settled()
    assert settled.len() == 2usize
    assert settled[0usize].is_ok()
    assert settled[1usize].is_err()
  }
  assert wait_threads_settled(base_threads)

  // 6. Finding #7: TaskScope.drop after join_all AND spawn_task after join_all
  let late_ran = AtomicInt.new(0)
  if true {
    var scope = TaskScope.new()
    (inout scope).spawn_ok(fn(_t: CancelToken) io -> Int { 1 })
    let rs1 = (inout scope).join_all()?
    assert rs1.len() == 1usize && rs1[0usize] == 1
    (inout scope).spawn_ok(fn(_t: CancelToken) io -> Int {
      late_ran.store(1)
      2
    })
    // Drop must join ONLY the newly spawned task (joined_until prevents double-join)
  }
  assert late_ran.load() == 1
  assert wait_threads_settled(base_threads)
}

fn main() io -> Unit {
  let base_threads = thread_count()
  test_cancel_hierarchy_and_wait()
  assert wait_threads_settled(base_threads)
  test_deadline_scope()
  test_deadline_scope_ooo_and_spill(base_threads)
  match test_task_scope_happy_and_cancel_on_error(base_threads) {
    .ok(_) {}
    .err(e) {
      std.io.eprintln("SCOPE_ERR code=" + String.from_int(e.code) + " msg=" + e.message)
      std.rt.exit(1i32)
    }
  }
  let live = heap_live_count()
  if live != 0u64 {
    std.io.eprintln("SCOPE_LEAK live=" + String.from_u64(live))
    std.rt.exit(2i32)
  }
  std.io.println("STRUCTURED_CONCURRENCY_OK")
}
"""


# ---------------------------------------------------------------------------
# Section 4: Live HttpServer.serve_uring & serve_with_responder_uring Server
# ---------------------------------------------------------------------------
HTTP_URING_SERVER_SRC = r"""@forbid(unsafe)
@deny(unused_must_use)
module test_http_uring_server

use std.http (
  HttpServer, HttpServerConfig, HttpRequest, HttpResponse, ConnWriter, HttpUpgradeInfo,
  http_response_text, http_response_json, http_uring_supported
)
use std.ws (WsConn)
use std.tls (TlsServerConfig)
use std.fs (File, OpenFlags, read_dir)
use std.time (sleep_ms)
use std.thread (AtomicInt)
use std.rt (heap_live_count, to_u64)

fn open_fd_count() io -> USize {
  let entries = read_dir("/proc/self/fd") else { return 0usize }
  entries.len()
}

fn run_handler_mode() io fails IoError -> Unit {
  assert http_uring_supported()
  assert HttpServer.uring_supported()
  let fd_before = open_fd_count()
  let srv = HttpServer.bind_ipv4(127u8, 0u8, 0u8, 1u8, 0u32)?
  let port = srv.local_port()
  std.io.println("PORT=" + String.from_u64(to_u64(port)))

  var cfg = HttpServerConfig.new()
  cfg.max_header_bytes = 2048usize
  cfg.max_body_bytes = 4096usize
  cfg.max_keepalive_requests = 16usize
  cfg.io_timeout_ms = 3000u64
  cfg.header_read_timeout_ms = 3000u64

  let stop = AtomicInt.new(0)
  let reqs = AtomicInt.new(0)
  srv.serve_uring(cfg, stop, fn(req: HttpRequest) io -> HttpResponse {
    let n = reqs.fetch_add(1) + 1
    if req.path == "/ping" {
      return http_response_text(200, "pong:" + String.from_int(n))
    }
    if req.path == "/echo" {
      return http_response_text(200, req.method + ":" + req.body)
    }
    if req.path == "/json" {
      return http_response_json(200, "{\"ok\":true,\"path\":\"/json\"}")
    }
    if req.path == "/shutdown" {
      stop.store(1)
      return http_response_text(200, "bye")
    }
    http_response_text(404, "not-found")
  })?
  srv.close()
  let fd_after = open_fd_count()
  assert fd_after == fd_before
}

fn run_responder_mode() io fails IoError -> Unit {
  let fd_before = open_fd_count()
  let file_path = std.env.arg_at(2usize) else { "" }
  let srv = HttpServer.bind_ipv4(127u8, 0u8, 0u8, 1u8, 0u32)?
  let port = srv.local_port()
  std.io.println("PORT=" + String.from_u64(to_u64(port)))

  var cfg = HttpServerConfig.new()
  cfg.workers = 4usize
  cfg.io_timeout_ms = 3000u64
  cfg.header_read_timeout_ms = 400u64
  let stop = AtomicInt.new(0)
  srv.serve_with_responder_uring(
    false,
    TlsServerConfig.empty(),
    cfg,
    stop,
    fn(req: HttpRequest, cw_in: ConnWriter) io -> ConnWriter {
      var cw = cw_in
      if req.path == "/chunked" {
        var hs: List[(String, String)] = List.empty()
        (inout hs).push(("Content-Type", "text/plain"))
        let _ = (inout cw).send_head(200, "OK", hs, Option.none, true, true)
        let _ = (inout cw).write_chunk_str("hello-")
        let _ = (inout cw).write_chunk_str("uring-")
        let _ = (inout cw).write_chunk_str("chunks")
        let _ = (inout cw).finish_chunks()
        return cw
      }
      if req.path == "/bytes" {
        var hs: List[(String, String)] = List.empty()
        (inout hs).push(("X-Mode", "uring-responder"))
        let body = b"BINARY_URING_PAYLOAD"
        let _ = (inout cw).send_bytes_response(200, "OK", hs, body, true)
        return cw
      }
      if req.path == "/sse" {
        let empty_h: List[(String, String)] = List.empty()
        let _ = (inout cw).start_sse(empty_h)
        let _ = (inout cw).write_sse_event("tick", "one", "1")
        sleep_ms(250u64)
        let _ = (inout cw).write_sse_event("tick", "two", "2")
        return cw
      }
      if req.path == "/file" && file_path.len() > 0usize {
        let fl = OpenFlags(read: true, write: false, create: false, resolve_beneath: false, mode: 0u32)
        match File.open(file_path, fl) {
          .ok(f0) {
            var f = f0
            var hs: List[(String, String)] = List.empty()
            (inout hs).push(("Content-Type", "application/octet-stream"))
            let _ = (inout cw).send_head(200, "OK", hs, Option.some(26u64), false, true)
            let _ = (inout cw).send_file_range(f.as_raw_fd(), 0u64, 26u64)
            (inout f).close()
          }
          .err(_) {
            let resp = http_response_text(404, "no-file")
            let _ = (inout cw).send_http_response(resp, true)
          }
        }
        return cw
      }
      if req.path == "/shutdown" {
        stop.store(1)
        cw.want_keep_alive = false
        let resp = http_response_text(200, "responder-bye")
        let _ = (inout cw).send_http_response(resp, true)
        return cw
      }
      let resp = http_response_text(404, "missing")
      let _ = (inout cw).send_http_response(resp, true)
      cw
    },
    true,
    fn(info: HttpUpgradeInfo) io -> Int {
      match WsConn.accept_from_upgrade(info) {
        .ok(w0) {
          var w = w0
          loop {
            match (inout w).recv_message() {
              .ok(om) {
                match om {
                  .none { break }
                  .some(m) {
                    if m.is_close() { break }
                    if m.is_text() {
                      let _ = (inout w).send_text("WS_ECHO:" + m.text())
                    }
                  }
                }
              }
              .err(_) { break }
            }
          }
          (inout w).close()
        }
        .err(_) {}
      }
      0
    }
  )?
  srv.close()
  let fd_after = open_fd_count()
  assert fd_after == fd_before
}

fn dispatch_http_uring() io fails IoError -> Unit {
  let mode = std.env.arg_at(1usize) else { "handler" }
  if mode == "responder" {
    run_responder_mode()?
  } else {
    run_handler_mode()?
  }
}

fn main() io -> Unit {
  match dispatch_http_uring() {
    .ok(_) {}
    .err(e) {
      std.io.eprintln("HTTP_URING_ERR code=" + String.from_int(e.code) + " msg=" + e.message)
      std.rt.exit(1i32)
    }
  }
  let live = heap_live_count()
  if live != 0u64 {
    std.io.eprintln("HTTP_URING_LEAK live=" + String.from_u64(live))
    std.rt.exit(2i32)
  }
  std.io.println("HTTP_URING_OK")
}
"""


# ---------------------------------------------------------------------------
# Section 5: Cross-Target Full API Type-Check Program (@forbid(unsafe))
# ---------------------------------------------------------------------------
CROSS_TARGET_SRC = r"""@forbid(unsafe)
@deny(unused_must_use)
module test_uring_cross_target

use std.uring (
  IoUring, RegisteredBufPool, Completion,
  CancelSource, CancelToken, DeadlineScope, TaskScope,
  uring_supported, uring_probe_errno, current_deadline_ns,
  POLLIN, MSG_NOSIGNAL, SOCK_CLOEXEC, OFFSET_CURRENT, IOSQE_IO_LINK
)
use std.http (HttpServer, HttpServerConfig, HttpRequest, HttpResponse, http_response_text, http_uring_supported)
use std.thread (AtomicInt)

fn check_api(srv: HttpServer) io fails IoError -> Unit {
  let _ = uring_supported()
  let _ = uring_probe_errno()
  let _ = http_uring_supported()
  let _ = HttpServer.uring_supported()
  let _ = current_deadline_ns()
  let _ = POLLIN
  let _ = MSG_NOSIGNAL
  let _ = SOCK_CLOEXEC
  let _ = OFFSET_CURRENT
  let _ = IOSQE_IO_LINK

  let src = CancelSource.with_timeout_ms(100u64)
  let child = src.child_with_timeout_ms(50u64)
  let tok = child.token()
  let _ = tok.is_cancelled()
  let _ = tok.is_flag_cancelled()
  let _ = tok.remaining_ms()
  src.cancel()

  let dl = DeadlineScope.with_timeout_ms(100u64)
  let _ = dl.remaining_ms()
  let _ = dl.is_expired()

  var ts = TaskScope.with_parent(src)
  (inout ts).spawn_task(fn(t: CancelToken) io fails IoError -> Int {
    t.check()?
    1
  })
  let _ = (inout ts).join_all()?

  var ring = IoUring.new(8usize)?
  var pool = RegisteredBufPool.new(2usize, 1024usize)?
  let _ = pool.slot_in_flight(0usize)
  (inout ring).register_buf_pool(inout pool)?
  (inout ring).prep_nop(1u64)?
  (inout ring).prep_timeout_ms(10u64, 0u64, 2u64)?
  (inout ring).prep_link_timeout_ms(10u64, 3u64)?
  let _ = (inout ring).submit_and_reap(1usize)?
  (inout ring).unregister_buffers()?
  (inout ring).register_buf_pool(inout pool)?
  (inout ring).unregister_buf_pool(inout pool)?

  let stop = AtomicInt.new(1)
  srv.serve_uring(HttpServerConfig.new(), stop, fn(_req: HttpRequest) io -> HttpResponse {
    http_response_text(200, "ok")
  })?
}

fn main() io -> Unit {
  let _ = uring_supported()
}
"""


def test_section_1_uring_core(compiler: Path, td: Path) -> None:
    print("\n=== Section 1: Real Linux io_uring Core (@forbid(unsafe), --check-leaks, 0 FDs/VMAs) ===")
    src = td / "uring_core.swt"
    src.write_text(URING_CORE_SRC, encoding="utf-8")

    # 1a. Build with --forbid-unsafe --features leak-check and run
    bin_lc = td / "uring_core_lc"
    r = run_cmd([compiler, "build", src, "--forbid-unsafe", "--features", "leak-check", "--no-cache", "-o", bin_lc, "--human"])
    check(r.returncode == 0, "compile io_uring core (--forbid-unsafe --features leak-check)", r.stdout + r.stderr)
    if r.returncode == 0:
        work = td / "core_work"
        work.mkdir(exist_ok=True)
        rr = run_cmd([bin_lc, work], timeout=30)
        check(rr.returncode == 0 and "URING_CORE_OK" in rr.stdout,
              "run io_uring core (NOP/wrap/RW/FSYNC/RWV/RegisteredBufPool 0-alloc/TIMEOUT/LINK_TIMEOUT/socket/0 leaks/0 FDs/0 VMAs)",
              f"rc={rr.returncode} out={rr.stdout!r} err={rr.stderr!r}")

    # 1b. Release stripped zero-libc PIE build + execution
    bin_rel = td / "uring_core_rel"
    r2 = run_cmd([compiler, "build", src, "--forbid-unsafe", "--release", "--strip", "--no-cache", "-o", bin_rel, "--human"])
    check(r2.returncode == 0, "compile io_uring core (--release --strip)", r2.stdout + r2.stderr)
    if r2.returncode == 0:
        ok_pie, pie_err = assert_zero_libc_pie(str(bin_rel))
        check(ok_pie, "io_uring core binary is zero-libc static PIE (0 PT_INTERP, 0 RWX, NX stack)", pie_err)
        work2 = td / "core_work_rel"
        work2.mkdir(exist_ok=True)
        rr2 = run_cmd([bin_rel, work2], timeout=30)
        check(rr2.returncode == 0 and "URING_CORE_OK" in rr2.stdout,
              "run io_uring core (--release --strip)",
              f"rc={rr2.returncode} out={rr2.stdout!r} err={rr2.stderr!r}")


def test_section_2_seccomp_fallback(compiler: Path, td: Path) -> None:
    print("\n=== Section 2: Seccomp-Blocked io_uring_setup (-EPERM) Graceful Fallback ===")
    src = td / "uring_fallback.swt"
    src.write_text(URING_SECCOMP_FALLBACK_SRC, encoding="utf-8")
    bin_p = td / "uring_fallback"
    r = run_cmd([compiler, "build", src, "--forbid-unsafe", "--features", "leak-check", "--no-cache", "-o", bin_p, "--human"])
    check(r.returncode == 0, "compile seccomp fallback probe (--forbid-unsafe --features leak-check)", r.stdout + r.stderr)
    if r.returncode != 0:
        return

    proc = subprocess.Popen([str(bin_p)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        port, lines = wait_for_port(proc, timeout=10.0)
        check(port is not None, "seccomp-blocked serve_uring bound port and entered epoll fallback", f"lines={lines}")
        if port is not None:
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            conn.request("POST", "/hello", body=b"via-epoll")
            resp1 = conn.getresponse()
            b1 = resp1.read().decode()
            conn.close()
            check(resp1.status == 200 and b1 == "fallback-ok:/hello:via-epoll",
                  "seccomp-blocked serve_uring served live HTTP POST via epoll fallback",
                  f"status={resp1.status} body={b1!r}")

            conn2 = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            conn2.request("GET", "/stop")
            resp2 = conn2.getresponse()
            b2 = resp2.read().decode()
            conn2.close()
            check(resp2.status == 200 and b2 == "fallback-stopped",
                  "seccomp-blocked serve_uring handled /stop cleanly",
                  f"status={resp2.status} body={b2!r}")

        out, err = proc.communicate(timeout=10)
        check(proc.returncode == 0 and "FALLBACK_OK" in out,
              "seccomp-blocked process exited cleanly with 0 leaks",
              f"rc={proc.returncode} out={out!r} err={err!r}")
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()


def test_section_3_structured_concurrency(compiler: Path, td: Path) -> None:
    print("\n=== Section 3: CancelToken Hierarchy, DeadlineScope & TaskScope (0 Leaks, 0 Orphans) ===")
    src = td / "structured_conc.swt"
    src.write_text(STRUCTURED_CONCURRENCY_SRC, encoding="utf-8")
    bin_p = td / "structured_conc"
    r = run_cmd([compiler, "build", src, "--forbid-unsafe", "--features", "leak-check", "--no-cache", "-o", bin_p, "--human"])
    check(r.returncode == 0, "compile structured concurrency suite (--forbid-unsafe --features leak-check)", r.stdout + r.stderr)
    if r.returncode != 0:
        return
    rr = run_cmd([bin_p], timeout=30)
    check(rr.returncode == 0 and "STRUCTURED_CONCURRENCY_OK" in rr.stdout,
          "run CancelToken hierarchy + DeadlineScope (0-alloc, inheritance) + TaskScope (cancel-on-error, 0 orphans, 0 leaks)",
          f"rc={rr.returncode} out={rr.stdout!r} err={rr.stderr!r}")

    # Also test under `sweat test --forbid-unsafe --check-leaks`!
    inline_test = td / "inline_scope_test.swt"
    inline_test.write_text(r"""@forbid(unsafe)
module inline_uring_test

use std.uring (CancelSource, CancelToken, DeadlineScope, TaskScope, uring_supported, IoUring)

test "cancel_and_deadline_scope" {
  let root = CancelSource.new()
  let child = root.child()
  let tok = child.token()
  assert !tok.is_flag_cancelled()
  root.cancel()
  assert tok.is_flag_cancelled()

  let outer = DeadlineScope.with_timeout_ms(100u64)
  let inner = DeadlineScope.with_timeout_ms(5000u64)
  assert inner.deadline_ns() == outer.deadline_ns()
  assert inner.remaining_ms() <= 100u64
}

test "task_scope_and_uring_nop" {
  var sc = TaskScope.new()
  (inout sc).spawn_ok(fn(_t: CancelToken) io -> Int { 11 })
  (inout sc).spawn_ok(fn(_t: CancelToken) io -> Int { 22 })
  let rs = (inout sc).join_all() else panic("join")
  assert rs.len() == 2usize && rs[0usize] == 11 && rs[1usize] == 22

  if uring_supported() {
    var ring = IoUring.new(8usize) else panic("ring")
    (inout ring).prep_nop(9u64) else panic("nop")
    let cs = (inout ring).submit_and_reap(1usize) else panic("reap")
    assert cs.len() == 1usize && cs[0usize].user_data == 9u64 && cs[0usize].result == 0i32
  }
}
""", encoding="utf-8")
    rt = run_cmd([compiler, "test", inline_test, "--forbid-unsafe", "--check-leaks", "--human"], timeout=60)
    check(rt.returncode == 0, "sweat test --forbid-unsafe --check-leaks passes on std.uring", rt.stdout + rt.stderr)


def test_section_4_http_serve_uring(compiler: Path, td: Path) -> None:
    print("\n=== Section 4: Live HttpServer.serve_uring & serve_with_responder_uring ===")
    src = td / "http_uring_srv.swt"
    src.write_text(HTTP_URING_SERVER_SRC, encoding="utf-8")
    bin_p = td / "http_uring_srv"
    r = run_cmd([compiler, "build", src, "--forbid-unsafe", "--features", "leak-check", "--no-cache", "-o", bin_p, "--human"])
    check(r.returncode == 0, "compile HttpServer.serve_uring test (--forbid-unsafe --features leak-check)", r.stdout + r.stderr)
    if r.returncode != 0:
        return

    # 4a. Handler mode (`serve_uring`)
    proc = subprocess.Popen([str(bin_p), "handler"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        port, lines = wait_for_port(proc, timeout=10.0)
        check(port is not None, "serve_uring started and printed listening port", f"lines={lines}")
        if port is not None:
            # Keep-Alive: 5 sequential requests over ONE persistent connection
            ka_conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            ka_ok = True
            for i in range(5):
                ka_conn.request("GET", "/ping")
                resp = ka_conn.getresponse()
                body = resp.read().decode()
                if resp.status != 200 or not body.startswith("pong:"):
                    ka_ok = False
                    break
            ka_conn.close()
            check(ka_ok, "serve_uring handled 5 HTTP/1.1 Keep-Alive requests on one socket")

            # Concurrent multi-threaded GET + POST requests (8 threads x 4 requests)
            errors = []
            def worker(wid: int):
                try:
                    c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                    for j in range(4):
                        payload = f"w{wid}-req{j}".encode()
                        c.request("POST", "/echo", body=payload)
                        rp = c.getresponse()
                        bd = rp.read().decode()
                        if rp.status != 200 or bd != f"POST:w{wid}-req{j}":
                            errors.append(f"w{wid}/{j}: {rp.status} {bd!r}")
                    c.close()
                except Exception as exc:
                    errors.append(f"w{wid}: {exc!r}")

            threads = [threading.Thread(target=worker, args=(i,)) for i in range(8)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=15)
            check(not errors, "serve_uring handled 32 concurrent Keep-Alive POST requests (8 threads x 4)", str(errors[:5]))

            # HTTP/1.1 Pipelining: two requests in a single TCP sendall
            with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
                piped = (
                    b"GET /json HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n"
                    b"GET /ping HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
                )
                sock.sendall(piped)
                raw = b""
                while True:
                    ch = sock.recv(4096)
                    if not ch:
                        break
                    raw += ch
            check(raw.count(b"HTTP/1.1 200 OK") == 2 and b'{"ok":true,"path":"/json"}' in raw and b"pong:" in raw,
                  "serve_uring handled pipelined HTTP/1.1 requests",
                  f"raw={raw!r}")

            # Transfer-Encoding: chunked POST
            with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
                chunked_req = (
                    b"POST /echo HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
                    b"5\r\nhello\r\n6\r\n-uring\r\n0\r\n\r\n"
                )
                sock.sendall(chunked_req)
                raw = b""
                while True:
                    ch = sock.recv(4096)
                    if not ch:
                        break
                    raw += ch
            check(b"HTTP/1.1 200 OK" in raw and b"POST:hello-uring" in raw,
                  "serve_uring decoded Transfer-Encoding: chunked POST body",
                  f"raw={raw!r}")

            # Finding #4d: Trickled incremental chunked POST (many tiny chunks + ext + trailer, O(N) not O(N^2))
            with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                hdr = b"POST /echo HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
                sock.sendall(hdr[:20])
                sock.sendall(hdr[20:])
                expected_chunks = []
                for idx in range(200):
                    piece = f"{idx % 10}x".encode()
                    expected_chunks.append(piece)
                    frame = b"2;ext=1\r\n" + piece + b"\r\n"
                    sock.sendall(frame[:4])
                    sock.sendall(frame[4:])
                sock.sendall(b"0\r\nX-Trailer: ok\r\n\r\n")
                raw_tr = b""
                while True:
                    ch = sock.recv(4096)
                    if not ch:
                        break
                    raw_tr += ch
            want_body = b"POST:" + b"".join(expected_chunks)
            check(b"HTTP/1.1 200 OK" in raw_tr and want_body in raw_tr,
                  "serve_uring incremental O(N) trickled chunked POST (200 split chunks + ext + trailer)",
                  f"len={len(raw_tr)}")

            # Exact CRLF-boundary 1-, 2-, 3-, and 4-byte trickle across headers + chunked body + trailers
            trickle_payload = (
                b"POST /echo HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
                b"3\r\nabc\r\n4\r\ndefg\r\n0\r\nX-Tr: ok\r\n\r\n"
            )
            for step in (1, 2, 3, 4):
                with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
                    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                    for pos in range(0, len(trickle_payload), step):
                        sock.sendall(trickle_payload[pos:pos + step])
                        time.sleep(0.0005)
                    raw_s = b""
                    while True:
                        ch = sock.recv(4096)
                        if not ch:
                            break
                        raw_s += ch
                check(b"HTTP/1.1 200 OK" in raw_s and b"POST:abcdefg" in raw_s,
                      f"serve_uring handles {step}-byte trickled headers+chunks+trailers across CRLF boundaries",
                      f"raw={raw_s!r}")

            # Explicit split right after \r\n in request line and in trailer line
            with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                for seg in (
                    b"POST /echo HTTP/1.1\r\n",
                    b"Host: x\r\n",
                    b"Transfer-Encoding: chunked\r\n",
                    b"Connection: close\r\n",
                    b"\r\n",
                    b"3\r\n",
                    b"xyz\r\n",
                    b"0\r\n",
                    b"X-Tr1: a\r\n",
                    b"X-Tr2: b\r\n",
                    b"\r\n",
                ):
                    sock.sendall(seg)
                    time.sleep(0.002)
                raw_crlf = b""
                while True:
                    ch = sock.recv(4096)
                    if not ch:
                        break
                    raw_crlf += ch
            check(b"HTTP/1.1 200 OK" in raw_crlf and b"POST:xyz" in raw_crlf,
                  "serve_uring handles packet splits directly after CRLF in headers & trailers",
                  f"raw={raw_crlf!r}")

            # Bare LF right after a valid CRLF packet boundary MUST still be rejected with 400!
            with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                sock.sendall(b"GET /ping HTTP/1.1\r\n")
                time.sleep(0.002)
                sock.sendall(b"\nHost: x\r\n\r\n")
                r_lf_after_crlf = sock.recv(4096)
            check(b"400 Bad Request" in r_lf_after_crlf,
                  "serve_uring rejects bare LF immediately after a CRLF packet boundary with 400",
                  f"r={r_lf_after_crlf!r}")

            # Smuggling check on incremental parser: CL+TE and bare LF in chunk size -> 400
            with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
                sock.sendall(b"POST /echo HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n")
                r_clte = sock.recv(4096)
            check(b"400 Bad Request" in r_clte, "serve_uring rejects CL+TE smuggling with 400", f"r={r_clte!r}")

            with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
                sock.sendall(b"POST /echo HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n5\nhello\r\n0\r\n\r\n")
                r_blf = sock.recv(4096)
            check(b"400 Bad Request" in r_blf, "serve_uring rejects bare LF in chunked size with 400", f"r={r_blf!r}")

            # Protocol error checks: 400 (missing Host), 413 (body > 4096), 431 (header > 2048)
            with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
                sock.sendall(b"GET /ping HTTP/1.1\r\n\r\n")
                r400 = sock.recv(4096)
            check(b"400 Bad Request" in r400, "serve_uring rejects HTTP/1.1 missing Host with 400", f"r400={r400!r}")

            with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
                sock.sendall(b"POST /echo HTTP/1.1\r\nHost: localhost\r\nContent-Length: 99999\r\n\r\n")
                r413 = sock.recv(4096)
            check(b"413 " in r413, "serve_uring rejects oversized Content-Length with 413", f"r413={r413!r}")

            with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
                sock.sendall(b"GET /ping HTTP/1.1\r\nHost: localhost\r\nX-Big: " + b"A" * 2500 + b"\r\n\r\n")
                r431 = sock.recv(4096)
            check(b"431 " in r431, "serve_uring rejects oversized headers with 431", f"r431={r431!r}")

            # Graceful shutdown
            c_stop = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            c_stop.request("GET", "/shutdown")
            r_stop = c_stop.getresponse()
            b_stop = r_stop.read().decode()
            c_stop.close()
            check(r_stop.status == 200 and b_stop == "bye", "serve_uring /shutdown returned 200 bye")

        out, err = proc.communicate(timeout=10)
        check(proc.returncode == 0 and "HTTP_URING_OK" in out,
              "serve_uring shut down cleanly with 0 heap leaks and 0 leaked FDs",
              f"rc={proc.returncode} out={out!r} err={err!r}")
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()

    # 4b. Responder mode (`serve_with_responder_uring` with ConnWriter + non-blocking WS/SSE/file + ASYNC_CANCEL)
    sample_file = td / "sendfile_sample.bin"
    sample_file.write_bytes(b"ABCDEFGHIJKLMNOPQRSTUVWXYZ")
    proc2 = subprocess.Popen([str(bin_p), "responder", str(sample_file)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        port2, lines2 = wait_for_port(proc2, timeout=10.0)
        check(port2 is not None, "serve_with_responder_uring started", f"lines={lines2}")
        if port2 is not None:
            c = http.client.HTTPConnection("127.0.0.1", port2, timeout=5)
            c.request("GET", "/bytes")
            rb = c.getresponse()
            db = rb.read()
            check(rb.status == 200 and db == b"BINARY_URING_PAYLOAD" and rb.getheader("X-Mode") == "uring-responder",
                  "serve_with_responder_uring ConnWriter.send_bytes_response via io_uring SEND",
                  f"status={rb.status} body={db!r}")

            c.request("GET", "/chunked")
            rc = c.getresponse()
            dc = rc.read().decode()
            check(rc.status == 200 and dc == "hello-uring-chunks",
                  "serve_with_responder_uring ConnWriter chunked response via io_uring SEND",
                  f"status={rc.status} body={dc!r}")

            c.request("GET", "/file")
            rf = c.getresponse()
            df = rf.read()
            check(rf.status == 200 and df == b"ABCDEFGHIJKLMNOPQRSTUVWXYZ",
                  "serve_with_responder_uring ConnWriter.send_file_range via io_uring SEND",
                  f"status={rf.status} body={df!r}")
            c.close()

            # Finding #4c: Open a live WebSocket AND a slow 250ms SSE stream simultaneously;
            # verify 10 concurrent HTTP GET /bytes complete promptly (< 200ms) with ZERO reactor stall!
            ws_sock = socket.create_connection(("127.0.0.1", port2), timeout=5)
            ws_key = "dGhlIHNhbXBsZSBub25jZQ=="
            ws_sock.sendall(
                f"GET /ws HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                f"Sec-WebSocket-Key: {ws_key}\r\nSec-WebSocket-Version: 13\r\n\r\n".encode()
            )
            ws_hdr = b""
            while b"\r\n\r\n" not in ws_hdr:
                ws_hdr += ws_sock.recv(1024)
            check(b"101 Switching Protocols" in ws_hdr,
                  "serve_with_responder_uring upgraded WebSocket on dedicated worker thread",
                  f"ws_hdr={ws_hdr!r}")

            def send_masked_ws(sock, opcode: int, payload: bytes):
                mask = b"\x12\x34\x56\x78"
                masked = bytes(b ^ mask[i & 3] for i, b in enumerate(payload))
                sock.sendall(bytes([0x80 | opcode, 0x80 | len(payload)]) + mask + masked)

            send_masked_ws(ws_sock, 1, b"ping-ws")
            ws_fr = ws_sock.recv(64)
            check(len(ws_fr) >= 2 and ws_fr[2:2 + ws_fr[1]] == b"WS_ECHO:ping-ws",
                  "serve_with_responder_uring live WebSocket echoed frame while staying open",
                  f"ws_fr={ws_fr!r}")

            sse_result = {}
            def sse_client():
                try:
                    sc = http.client.HTTPConnection("127.0.0.1", port2, timeout=5)
                    sc.request("GET", "/sse")
                    sr = sc.getresponse()
                    sse_result["status"] = sr.status
                    sse_result["body"] = sr.read().decode()
                    sc.close()
                except Exception as exc:
                    sse_result["err"] = repr(exc)

            sse_th = threading.Thread(target=sse_client)
            sse_th.start()
            time.sleep(0.04)

            # While BOTH WebSocket AND /sse (sleeping 250ms) are active, run 10 HTTP GET /bytes!
            t_conc = time.monotonic()
            conc_ok = True
            c_fast = http.client.HTTPConnection("127.0.0.1", port2, timeout=5)
            for _ in range(10):
                c_fast.request("GET", "/bytes")
                r_fast = c_fast.getresponse()
                if r_fast.status != 200 or r_fast.read() != b"BINARY_URING_PAYLOAD":
                    conc_ok = False
                    break
            c_fast.close()
            dt_conc = time.monotonic() - t_conc
            check(conc_ok and dt_conc < 0.20,
                  f"serve_with_responder_uring served 10 HTTP GETs in {dt_conc*1000:.1f}ms while WS + SSE were active (0 reactor stall)",
                  f"conc_ok={conc_ok} dt={dt_conc:.3f}s")

            sse_th.join(timeout=5)
            check(sse_result.get("status") == 200 and "data: one" in sse_result.get("body", "") and "data: two" in sse_result.get("body", ""),
                  "serve_with_responder_uring streamed both SSE events cleanly on worker thread",
                  str(sse_result))

            # Verify WebSocket is STILL alive, then close cleanly
            send_masked_ws(ws_sock, 1, b"still-alive")
            ws_fr2 = ws_sock.recv(64)
            check(len(ws_fr2) >= 2 and ws_fr2[2:2 + ws_fr2[1]] == b"WS_ECHO:still-alive",
                  "live WebSocket stayed responsive after concurrent HTTP & SSE traffic",
                  f"ws_fr2={ws_fr2!r}")
            send_masked_ws(ws_sock, 8, b"\x03\xe8")
            ws_sock.close()

            # Finding #4e: Idle Slowloris connection is cancelled via IORING_OP_ASYNC_CANCEL on deadline expiry
            slow_sock = socket.create_connection(("127.0.0.1", port2), timeout=5)
            slow_sock.sendall(b"GET /bytes HTTP/1.1\r\nHost: local")
            t_slow = time.monotonic()
            slow_sock.settimeout(2.0)
            slow_closed = False
            try:
                if slow_sock.recv(64) == b"":
                    slow_closed = True
            except (ConnectionResetError, BrokenPipeError):
                slow_closed = True
            except socket.timeout:
                slow_closed = False
            dt_slow = time.monotonic() - t_slow
            slow_sock.close()
            check(slow_closed and dt_slow < 1.5,
                  f"serve_with_responder_uring cancelled & closed Slowloris connection via ASYNC_CANCEL in {dt_slow*1000:.0f}ms",
                  f"closed={slow_closed} dt={dt_slow:.3f}s")

            c_sd = http.client.HTTPConnection("127.0.0.1", port2, timeout=5)
            c_sd.request("GET", "/shutdown")
            rs = c_sd.getresponse()
            ds = rs.read().decode()
            c_sd.close()
            check(rs.status == 200 and ds == "responder-bye", "serve_with_responder_uring /shutdown ok")

        out2, err2 = proc2.communicate(timeout=10)
        check(proc2.returncode == 0 and "HTTP_URING_OK" in out2,
              "serve_with_responder_uring shut down cleanly with 0 heap leaks and 0 leaked FDs",
              f"rc={proc2.returncode} out={out2!r} err={err2!r}")
    finally:
        if proc2.poll() is None:
            proc2.kill()
            proc2.wait()


def test_section_5_cross_targets(compiler: Path, td: Path) -> None:
    print("\n=== Section 5: Cross-Target sweat check & AArch64 Binary Build ===")
    src = td / "uring_cross.swt"
    src.write_text(CROSS_TARGET_SRC, encoding="utf-8")

    for target in ["x86_64-linux", "aarch64-linux", "macos-aarch64", "windows-x64", "wasm32"]:
        r = run_cmd([compiler, "check", src, "--target", target, "--human"])
        check(r.returncode == 0, f"sweat check --target {target} (@forbid(unsafe) std.uring + serve_uring)", r.stdout + r.stderr)

    # Also build AArch64 release binary for structured concurrency + uring core
    a64_src = td / "a64_conc.swt"
    a64_src.write_text(STRUCTURED_CONCURRENCY_SRC, encoding="utf-8")
    a64_bin = td / "a64_conc"
    rb = run_cmd([compiler, "build", a64_src, "--target", "aarch64-linux", "--forbid-unsafe", "--release", "--strip", "--no-cache", "-o", a64_bin, "--human"])
    check(rb.returncode == 0, "build AArch64 Linux structured concurrency binary (--forbid-unsafe --release --strip)", rb.stdout + rb.stderr)

    a64_core_src = td / "a64_uring_core.swt"
    a64_core_src.write_text(URING_CORE_SRC, encoding="utf-8")
    a64_core_bin = td / "a64_uring_core"
    rb2 = run_cmd([compiler, "build", a64_core_src, "--target", "aarch64-linux", "--forbid-unsafe", "--release", "--strip", "--no-cache", "-o", a64_core_bin, "--human"])
    check(rb2.returncode == 0, "build AArch64 Linux io_uring core binary (--forbid-unsafe --release --strip)", rb2.stdout + rb2.stderr)

    qemu = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")
    if qemu and rb.returncode == 0:
        rq = run_cmd([qemu, a64_bin], timeout=30)
        check(rq.returncode == 0 and "STRUCTURED_CONCURRENCY_OK" in rq.stdout,
              "run AArch64 structured concurrency binary under qemu-aarch64-static",
              f"rc={rq.returncode} out={rq.stdout!r} err={rq.stderr!r}")


def test_section_6_hello_size_invariant(compiler: Path, td: Path) -> None:
    print("\n=== Section 6: examples/hello --release --strip Size Invariant ===")
    hello_src = ROOT / "examples" / "hello"
    h64 = td / "hello_x64"
    r1 = run_cmd([compiler, "build", hello_src, "--release", "--strip", "--no-cache", "-o", h64, "--human"])
    check(r1.returncode == 0 and h64.stat().st_size == 840,
          f"examples/hello x86-64 exact 840 B (got {h64.stat().st_size if h64.exists() else 'missing'} B)",
          r1.stdout + r1.stderr)
    if h64.exists():
        ok_pie, pie_err = assert_zero_libc_pie(str(h64))
        check(ok_pie, "examples/hello x86-64 zero-libc PIE invariant", pie_err)

    ha64 = td / "hello_a64"
    r2 = run_cmd([compiler, "build", hello_src, "--target", "aarch64-linux", "--release", "--strip", "--no-cache", "-o", ha64, "--human"])
    check(r2.returncode == 0 and ha64.stat().st_size == 792,
          f"examples/hello AArch64 exact 792 B (got {ha64.stat().st_size if ha64.exists() else 'missing'} B)",
          r2.stdout + r2.stderr)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, default=DEFAULT_COMPILER)
    opts = parser.parse_args()
    compiler = opts.compiler.resolve()
    if not compiler.exists():
        print(f"Compiler not found: {compiler}", file=sys.stderr)
        return 2

    with tempfile.TemporaryDirectory(prefix="sweat-std-uring-") as tmp:
        td = Path(tmp)
        test_section_1_uring_core(compiler, td)
        test_section_2_seccomp_fallback(compiler, td)
        test_section_3_structured_concurrency(compiler, td)
        test_section_4_http_serve_uring(compiler, td)
        test_section_5_cross_targets(compiler, td)
        test_section_6_hello_size_invariant(compiler, td)

    print(f"\nSummary (test_std_uring_scope): {PASS} passed, {FAIL} failed")
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
