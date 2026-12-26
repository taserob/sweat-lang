#!/usr/bin/env python3
"""Tests for configurable Linux thread stack sizes.

Covers, on x86-64 (native) and AArch64 (qemu-aarch64-static):
  * normalize_thread_stack_bytes rounding/limits per architecture
    (x86-64 rounds to 4 KiB pages; AArch64 Linux rounds to 64 KiB so the
    usable size holds on 4 KiB/16 KiB/64 KiB kernel pages),
  * valid sized spawns (pure and io callbacks) with bounded recursion,
  * typed IoError(EINVAL) for invalid sizes from the safe API, and a null
    handle (with the closure env dropped) from the raw intrinsic,
  * callback-local Drop running exactly once,
  * guard-page evidence: /proc/self/maps shows a PROT_NONE guard page of
    exactly one page granularity immediately below the usable mapping,
    and stack overflow faults instead of silently corrupting memory,
  * setup-failure cleanup: a disposable child installs a seccomp filter
    denying the stack mmap, guard mprotect, or clone (after a priming
    spawn), then both the safe API (typed ENOMEM / IoError 12) and the raw
    intrinsic (null handle) must fail without invoking the callback,
    without running its local Drop guard, and with heap-live count, fd
    count, and /proc/self/maps line count back at baseline (the scoped
    heap-string capture is freed exactly once, proving the closure-env
    destructor ran). On x86-64 the cleanup is also verified in an
    strace trace when strace is available (munmap of the partial stack,
    no clone after a failed mprotect). Fault-injection modes are skipped
    (not failed) when child seccomp is unavailable -- e.g. QEMU user
    mode returns ENOSYS for a guest seccomp filter; for AArch64 under
    QEMU an adaptive host-strace injection fallback (invocation numbers
    measured from a first traced run, verified against the injected
    lines) is tried instead and likewise skipped on any mismatch,
  * cross-target rejection (wasm32/macOS/Windows) and type/effect errors,
  * stack-depth treating sized spawns as thread-spawn roots,
  * generic owned results via SizedThread[T] (structural, scalar and
    resource results, io variant, invalid-size and seccomp-denied spawn
    failure cleanup, consuming join, drop-join cleanup dropping the
    pending result exactly once, io-drop effect rejection,
    cross-target rejection).
"""

import argparse
import json
import re
import shutil
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]


def run_cmd(cmd, timeout=180):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)


def build(compiler, src, out, extra=(), expect_ok=True):
    cmd = [str(compiler), "build", str(src), "--no-cache", *extra, "-o", str(out)]
    r = run_cmd(cmd)
    if expect_ok:
        assert r.returncode == 0, f"build failed cmd={cmd}\nstdout:\n{r.stdout}\nstderr:\n{r.stderr}"
    return r


def run_binary(path, arch, argv=()):
    if arch == "aarch64":
        qemu = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")
        assert qemu, "qemu-aarch64-static not found"
        return run_cmd([qemu, str(path), *argv], timeout=180)
    return run_cmd([str(path), *argv], timeout=180)


def arch_args(arch):
    return [] if arch == "x86_64" else ["--target", "aarch64-linux"]


def page_bytes(arch):
    # Matches THREAD_STACK_PAGE_BYTES in std.thread (and the guard size).
    return 4096 if arch == "x86_64" else 65536


MAIN_TEMPLATE = """module stacktest.main

use std.io (println)
use std.proc (exit)
use std.rt (to_i32, to_int)
use std.thread (Thread, normalize_thread_stack_bytes, THREAD_STACK_PAGE_BYTES,
  THREAD_STACK_GUARD_BYTES, THREAD_STACK_MIN_BYTES, THREAD_STACK_MAX_BYTES,
  THREAD_STACK_DEFAULT_BYTES)

fn deep(n: Int) -> Int {
  var pad: [U8; 1024] = [0u8; 1024]
  pad[0usize] = 1u8
  pad[1023usize] = 1u8
  if n <= 0 { return 0 }
  return deep(n - 1) + to_int(pad[0usize]) + to_int(pad[1023usize]) - 1
}

fn one() -> Int { 1 }

fn norm_ok(req: USize, want: USize) -> Bool {
  match normalize_thread_stack_bytes(req) {
    .ok(v) { v == want }
    .err(_e) { false }
  }
}

fn norm_err(req: USize) -> Bool {
  match normalize_thread_stack_bytes(req) {
    .ok(_v) { false }
    .err(e) { e.code == 22 }
  }
}

fn run() io fails IoError -> Int {
  var failures = 0
  if THREAD_STACK_PAGE_BYTES != {page}usize { failures += 1 }
  if THREAD_STACK_GUARD_BYTES != {page}usize { failures += 1 }
  if THREAD_STACK_MIN_BYTES != 65536usize { failures += 1 }
  if THREAD_STACK_MAX_BYTES != 16777216usize { failures += 1 }
  if THREAD_STACK_DEFAULT_BYTES != 262144usize { failures += 1 }
{norm_checks}
  if !norm_err(0usize) { failures += 1 }
  if !norm_err(16777217usize) { failures += 1 }
  if !norm_err(18446744073709551615usize) { failures += 1 }
  println("normalize done")

  let t_default = Thread.start(fn() -> Int { deep(40) })
  if t_default.join() != 40 { failures += 1 }

  let t64 = Thread.start_with_stack_size(65536usize, fn() -> Int { deep(20) })?
  if t64.join() != 20 { failures += 1 }

  let t256 = Thread.start_with_stack_size(262144usize, fn() -> Int { deep(60) })?
  if t256.join() != 60 { failures += 1 }

  let t1m = Thread.start_with_stack_size(1048576usize, fn() -> Int { deep(400) })?
  if t1m.join() != 400 { failures += 1 }

  let t2m = Thread.start_with_stack_size(2097152usize, fn() -> Int { deep(800) })?
  if t2m.join() != 800 { failures += 1 }

  let t4m = Thread.start_with_stack_size(4194304usize, fn() -> Int { deep(1600) })?
  if t4m.join() != 1600 { failures += 1 }

  let tio = Thread.start_io_with_stack_size(1048576usize, fn() -> Int {
    println("io worker")
    deep(100)
  })?
  if tio.join() != 100 { failures += 1 }

  let bad0 = Thread.start_with_stack_size(0usize, one)
  match bad0 {
    .ok(_t) { failures += 1 }
    .err(e) { if e.code != 22 { failures += 1 } }
  }
  let badbig = Thread.start_with_stack_size(16777217usize, one)
  match badbig {
    .ok(_t) { failures += 1 }
    .err(e) { if e.code != 22 { failures += 1 } }
  }
  let bad_io = Thread.start_io_with_stack_size(0usize, one)
  match bad_io {
    .ok(_t) { failures += 1 }
    .err(e) { if e.code != 22 { failures += 1 } }
  }

  if failures == 0 {
    println("STACKTEST PASS")
    0
  } else {
    println("STACKTEST FAIL")
    1
  }
}

fn main() io {
  match run() {
    .ok(code) { exit(to_i32(code)) }
    .err(_e) { println("unexpected error"); exit(2) }
  }
}
"""

DROPS_SOURCE = """module drops.main
use std.io (println)
use std.proc (exit)
use std.rt (thread_spawn_sized_raw, thread_join_raw, int_from_ptr, to_i32, to_int, heap_live_count)
use std.thread (Thread)

struct Guard { count: Box[Int] }
impl Drop for Guard { fn drop(inout self) { self.count.set(self.count.get() + 1) } }

fn run() io fails IoError -> Int {
  var failures = 0
  // A Drop guard created inside the callback drops exactly once, on the
  // worker thread, before join() returns the result.
  var d1 = Box.new(0)
  let t1 = Thread.start_with_stack_size(262144usize, fn() -> Int {
    let g = Guard(count: d1)
    g.count.get() + 41
  })?
  if t1.join() != 41 { failures += 1 }
  if d1.get() != 1 { failures += 1 }
  println("local-guard drops={d1.get()}")

  // A valid raw sized spawn returns a handle joinable via thread_join_raw.
  var d2 = Box.new(0)
  let hok = unsafe { thread_spawn_sized_raw(fn() -> Int {
    let g = Guard(count: d2)
    g.count.get() + 20
  }, 262144usize) }
  if int_from_ptr(hok) == 0usize { failures += 1 }
  let v = unsafe { thread_join_raw(hok) }
  if v != 20 { failures += 1 }
  if d2.get() != 1 { failures += 1 }
  println("raw-ok drops={d2.get()} v={v}")

  // An out-of-range raw spawn returns a null handle and drops the closure
  // env (net heap-live count unchanged) instead of starting a thread.
  let live_with_s = heap_live_count()
  let s = "heap-string-for-env-drop-probe-0123456789"
  let hnull = unsafe { thread_spawn_sized_raw(fn() -> Int { to_int(s.len()) }, 0usize) }
  if int_from_ptr(hnull) != 0usize { failures += 1 }
  let live_after = heap_live_count()
  println("heap with_s={live_with_s} after_raw_invalid={live_after}")
  if live_after != live_with_s { failures += 1 }

  if failures == 0 { println("DROPS PASS"); 0 } else { println("DROPS FAIL"); 1 }
}

fn main() io {
  match run() {
    .ok(c) { exit(to_i32(c)) }
    .err(e) { println("unexpected err {e.code}"); exit(2) }
  }
}
"""

SETUPFAIL_SOURCE = r"""module setupfail.main
use std.io (println)
use std.proc (exit)
use std.env (args)
use std.rt (to_i32, to_int, heap_live_count, thread_spawn_sized_raw, thread_join_raw, int_from_ptr)
use std.sandbox (seccomp_deny_syscalls)
use std.thread (Thread)
use std.fs (File, OpenFlags, read_dir)

struct Guard { count: Box[Int] }
impl Drop for Guard { fn drop(inout self) { self.count.set(self.count.get() + 1) } }

struct AttemptResult {
  spawn_ok: Bool
  spawn_code: Int
  raw_null: Bool
  raw_v: Int
  heap_with_s: Int
  heap_after_safe: Int
  heap_after_raw: Int
}

fn fd_count() io -> Int {
  match read_dir("/proc/self/fd") {
    .ok(f) { to_int(f.len()) }
    .err(_) { -1 }
  }
}

fn one() -> Int { 1 }

fn maps_count() io -> Int {
  // read_to_string needs a new mmap on ARM64. Keep this probe in a
  // small allocation class even after the child denies all mmap calls.
  var f = File.open("/proc/self/maps", OpenFlags(read: true, resolve_beneath: false)) else { return -1 }
  var buf = Bytes.filled(512usize, 0u8)
  var n = 0
  loop {
    let count = f.read(inout buf) else { return -1 }
    if count == 0usize { return n }
    var i = 0usize
    while i < count {
      if buf[i] == 10u8 { n += 1 }
      i += 1usize
    }
  }
}

// The heap-string capture lives only for this call: after it returns, its
// buffer must be freed exactly once. A failure path that frees the closure
// env without running its destructor would leak one capture reference.
fn attempts(ran: Box[Int], drops: Box[Int]) io -> AttemptResult {
  let head = "heap-string-capture-setup-failure-"
  let tail = "0123456789"
  let s = head + tail
  var r = AttemptResult(spawn_ok: false, spawn_code: -1, raw_null: false,
    raw_v: -1, heap_with_s: -1, heap_after_safe: -1, heap_after_raw: -1)
  r.heap_with_s = to_int(heap_live_count())
  match Thread.start_with_stack_size(262144usize, fn() -> Int {
    ran.set(ran.get() + 1)
    let g = Guard(count: drops)
    to_int(s.len()) - to_int(s.len()) + 5 + g.count.get()
  }) {
    .ok(t) {
      r.spawn_ok = true
      let v = t.join()
      println("SAFE OK v={v} ran={ran.get()} drops={drops.get()}")
    }
    .err(e) {
      r.spawn_code = e.code
      println("SAFE ERR code={e.code} msg={e.message} ran={ran.get()} drops={drops.get()}")
    }
  }
  r.heap_after_safe = to_int(heap_live_count())
  let h = unsafe { thread_spawn_sized_raw(fn() -> Int {
    ran.set(ran.get() + 1)
    let g = Guard(count: drops)
    to_int(s.len()) - to_int(s.len()) + 7 + g.count.get()
  }, 262144usize) }
  r.raw_null = int_from_ptr(h) == 0usize
  if !r.raw_null {
    let joined = unsafe { thread_join_raw(h) }
    r.raw_v = joined
  }
  r.heap_after_raw = to_int(heap_live_count())
  println("RAW null={r.raw_null} v={r.raw_v} heap={r.heap_after_raw} heap_with_s={r.heap_with_s} ran={ran.get()} drops={drops.get()}")
  r
}

fn main() io {
  let mode = args()[1]
  var failures = 0
  match Thread.start_with_stack_size(262144usize, one) {
    .ok(t) { if t.join() != 1 { failures += 1 } }
    .err(e) { println("PRIME ERR code={e.code} msg={e.message}"); failures += 1 }
  }
  println("PRIME done failures={failures} heap={heap_live_count()} fd={fd_count()}")

  var ran = Box.new(0)
  var drops = Box.new(0)
  let heap_before_block = to_int(heap_live_count())
  let fd_before = fd_count()
  let maps_before = maps_count()
  assert fd_before > 0 && maps_before > 0
  println("BEFORE mode={mode} heap={heap_before_block} fd={fd_before} maps={maps_before}")

  if mode != "control" {
    var calls: List[I32] = List.empty()
    var nr = 0i32
    if mode == "mmap" { nr = {NR_MMAP}i32 }
    if mode == "mprotect" { nr = {NR_MPROTECT}i32 }
    if mode == "clone" { nr = {NR_CLONE}i32 }
    calls.push(nr)
    match seccomp_deny_syscalls(calls) {
      .ok(_u) { println("FILTER installed nr={nr}") }
      .err(e) { println("FILTERERR code={e.code} msg={e.message}"); exit(3) }
    }
  }

  let r = attempts(ran, drops)
  let heap_after_block = to_int(heap_live_count())
  println("AFTERSAFE ok={r.spawn_ok} code={r.spawn_code} heap_after_safe={r.heap_after_safe} heap_with_s={r.heap_with_s} heap_before_block={heap_before_block} heap_after_block={heap_after_block} heap_after_raw={r.heap_after_raw} fd={fd_count()} fd_before={fd_before} maps={maps_count()} maps_before={maps_before} ran={ran.get()} drops={drops.get()}")
  if r.spawn_ok {
    if mode == "control" {
      if ran.get() != 2 { failures += 1 }
      if r.raw_null { failures += 1 }
      if r.heap_after_safe != r.heap_with_s { failures += 1 }
      if r.heap_after_raw != r.heap_with_s { failures += 1 }
      if heap_after_block != heap_before_block { failures += 1 }
    }
  } else {
    if r.spawn_code != 12 { failures += 1 }
    if !r.raw_null { failures += 1 }
    if r.heap_after_safe != r.heap_with_s { failures += 1 }
    if r.heap_after_raw != r.heap_with_s { failures += 1 }
    if heap_after_block != heap_before_block { failures += 1 }
    if ran.get() != 0 { failures += 1 }
    if drops.get() != 0 { failures += 1 }
  }
  if fd_count() != fd_before { failures += 1 }
  if maps_count() != maps_before { failures += 1 }
  println("SETUPFAIL DONE mode={mode} failures={failures}")
  exit(to_i32(failures))
}
"""

MAPS_SOURCE = """module maps.main
use std.fs (read_to_string)
use std.io (println)
use std.time (sleep_ms)
use std.thread (Thread)
fn main() io fails IoError {
  let t = Thread.start_io_with_stack_size(1048576usize, fn() io -> Int {
    sleep_ms(800u64)
    3
  })?
  sleep_ms(200u64)
  let maps = read_to_string("/proc/self/maps")?
  println("MAPS-BEGIN")
  println(maps)
  println("MAPS-END")
  assert t.join() == 3
}
"""

CRASH_TEMPLATE = """module crash.main
use std.rt (to_int)
use std.thread (Thread)
fn deep(n: Int) -> Int {
  var pad: [U8; 1024] = [0u8; 1024]
  pad[0usize] = 1u8
  pad[1023usize] = 1u8
  if n <= 0 { return 0 }
  deep(n - 1) + to_int(pad[0usize])
}
fn main() {
{body}}
"""

MIN_SIZED_SOURCE = """module t.main
use std.thread (Thread)
fn w() -> Int { 7 }
fn main() io fails IoError {
  let t = Thread.start_with_stack_size(262144usize, w)?
  assert t.join() == 7
}
"""

EFFBAD_SOURCE = """module effbad.main
use std.io (println)
use std.thread (Thread)
fn run() {
  let t = Thread.start_with_stack_size(262144usize, fn() -> Int { println("x"); 1 })
  let _ = t
}
fn main() { run() }
"""

TYPEBAD_SOURCE = """module typebad.main
use std.thread (Thread)
fn main() io fails IoError {
  let t = Thread.start_with_stack_size(262144usize, fn() -> String { "x" })?
  let _ = t
}
"""

STACKDEPTH_SOURCE = """module sdtest.main
use std.rt (to_int)
use std.thread (Thread)
@inline(never)
fn worker() -> Int {
  var buf: [U8; 1024] = [0u8; 1024]
  buf[0usize] = 7u8
  to_int(buf[0usize])
}
fn main() io fails IoError {
  let t = Thread.start_with_stack_size(1048576usize, worker)?
  assert t.join() == 7
}
"""

# Generic owned results: SizedThread[T] moves one result out of a
# sized worker over a capacity-one SyncChannel. Covers structural (String),
# scalar (deep Int on a 1 MiB stack), and resource (Guard) results, the io
# variant (including an io Drop guard local to the worker), moving the
# handle through returns and by-value calls, and invalid-size failures
# (EINVAL before any channel allocation, heap back at the with-capture
# baseline, callback never run, worker-local Guard never created).
GENERIC_SOURCE = """module genmain.main
use std.io (println)
use std.rt (heap_live_count, to_int)
use std.thread (SizedThread)

resource struct Guard { count: Box[Int] }
impl Drop for Guard { fn drop(inout self) { self.count.set(self.count.get() + 1) } }

resource struct IoGuard { count: Box[Int] }
impl Drop for IoGuard { fn drop(inout self) io { self.count.set(self.count.get() + 1) } }

fn deep(n: Int) -> Int {
  var pad: [U8; 1024] = [0u8; 1024]
  pad[0usize] = 1u8
  pad[1023usize] = 1u8
  if n <= 0 { return 0 }
  return deep(n - 1) + to_int(pad[0usize]) + to_int(pad[1023usize]) - 1
}

fn named() -> String { "named-result" }

fn guard_inner(drops: Box[Int]) io -> Int {
  match SizedThread.start_with_stack_size(262144usize, fn() -> Guard {
    let g = Guard(count: drops)
    g
  }) {
    .err(e) { println("guard spawn err {e.code}"); return 90 }
    .ok(h) {
      let held = h.join()
      if held.count.get() != 0 { return 91 }
      if drops.get() != 0 { return 92 }
      return 0
    }
  }
}

fn spawn_string() io fails IoError -> SizedThread[String] {
  SizedThread.start_with_stack_size(262144usize, fn() -> String { "moved-handle" })?
}

fn join_string(h: SizedThread[String]) -> Bool { h.join() == "moved-handle" }

fn attempt_bad(runs: Box[Int], drops: Box[Int], size: USize, want_code: Int) io -> Int {
  let head = "heap-string-capture-generic-sized-"
  let tail = "0123456789"
  let s = head + tail
  let with_s = heap_live_count()
  var code = -1
  match SizedThread.start_with_stack_size(size, fn() -> Guard {
    runs.set(runs.get() + 1)
    let g = Guard(count: drops)
    let _len = to_int(s.len())
    g
  }) {
    .ok(_h) { code = 90 }
    .err(e) { code = e.code }
  }
  let after = heap_live_count()
  println("bad size={size} with_s={with_s} after={after} code={code} runs={runs.get()} drops={drops.get()}")
  if code != want_code { return 91 }
  if after != with_s { return 92 }
  if runs.get() != 0 { return 93 }
  if drops.get() != 0 { return 94 }
  0
}

fn run() io -> Int {
  var failures = 0
  match SizedThread.start_with_stack_size(262144usize, fn() -> String { "hello-sized-generic" }) {
    .err(e) { println("str err {e.code}"); failures += 1 }
    .ok(h) { let v = h.join(); if v != "hello-sized-generic" { failures += 1 } }
  }
  match SizedThread.start_with_stack_size(262144usize, named) {
    .err(_) { failures += 1 }
    .ok(h) { if h.join() != "named-result" { failures += 1 } }
  }
  match SizedThread.start_with_stack_size(1048576usize, fn() -> Int { deep(100) }) {
    .err(_) { failures += 1 }
    .ok(h) { if h.join() != 100 { failures += 1 } }
  }
  var drops = Box.new(0)
  let rg = guard_inner(drops)
  println("guard inner={rg} drops={drops.get()}")
  if rg != 0 { failures += 1 }
  if drops.get() != 1 { failures += 1 }
  match SizedThread.start_io_with_stack_size(262144usize, fn() io -> String {
    println("io worker")
    "io-result"
  }) {
    .err(e) { println("io err {e.code}"); failures += 1 }
    .ok(h) { if h.join() != "io-result" { failures += 1 } }
  }
  var iodrops = Box.new(0)
  match SizedThread.start_io_with_stack_size(262144usize, fn() io -> Int {
    let g = IoGuard(count: iodrops)
    g.count.get() + 7
  }) {
    .err(_) { failures += 1 }
    .ok(h) { if h.join() != 7 { failures += 1 } }
  }
  println("iodrops={iodrops.get()}")
  if iodrops.get() != 1 { failures += 1 }
  match spawn_string() {
    .err(_) { failures += 1 }
    .ok(h) { if !join_string(h) { failures += 1 } }
  }
  var runs = Box.new(0)
  var drops2 = Box.new(0)
  let rb = attempt_bad(runs, drops2, 0usize, 22)
  println("attempt_bad0={rb}")
  if rb != 0 { failures += 1 }
  var runs3 = Box.new(0)
  var drops3 = Box.new(0)
  let rbig = attempt_bad(runs3, drops3, 16777217usize, 22)
  println("attempt_big={rbig}")
  if rbig != 0 { failures += 1 }
  if failures == 0 { println("GENERIC PASS"); 0 } else { println("GENERIC FAIL"); 1 }
}

fn main() io {
  let code = run()
  if code == 0 { println("GENERIC DONE") }
}
"""

# Runtime spawn failure (seccomp-denied mmap/mprotect/clone after a priming
# spawn) for generic results: typed ENOMEM (12), callback never runs, its
# worker-local Guard never drops, heap back at the with-capture baseline.
GENERIC_SETUPFAIL_SOURCE = r"""module gensetup.main
use std.io (println)
use std.proc (exit)
use std.env (args)
use std.rt (to_i32, to_int, heap_live_count)
use std.sandbox (seccomp_deny_syscalls)
use std.thread (SizedThread)

resource struct Guard { count: Box[Int] }
impl Drop for Guard { fn drop(inout self) { self.count.set(self.count.get() + 1) } }

fn attempt(runs: Box[Int], drops: Box[Int]) io -> Int {
  let head = "heap-string-capture-generic-seccomp-"
  let tail = "0123456789"
  let s = head + tail
  let with_s = heap_live_count()
  var code = -1
  var ok_v = -1
  match SizedThread.start_with_stack_size(262144usize, fn() -> Int {
    runs.set(runs.get() + 1)
    let g = Guard(count: drops)
    let n = to_int(s.len())
    g.count.get() + n - n + 5
  }) {
    .ok(h) { ok_v = h.join() }
    .err(e) { code = e.code }
  }
  let after = heap_live_count()
  println("ATTEMPT with_s={with_s} after={after} code={code} ok_v={ok_v} runs={runs.get()} drops={drops.get()}")
  if code == 12 && after == with_s && runs.get() == 0 && drops.get() == 0 { return 0 }
  if code == -1 && ok_v == 5 && after == with_s && runs.get() == 1 { return 0 }
  91
}

fn main() io {
  let mode = args()[1]
  var runs = Box.new(0)
  var drops = Box.new(0)
  match SizedThread.start_with_stack_size(262144usize, fn() -> Int { 1 }) {
    .ok(h) { assert h.join() == 1 }
    .err(e) { println("PRIME ERR code={e.code}"); exit(to_i32(90)) }
  }
  if mode != "control" {
    var calls: List[I32] = List.empty()
    var nr = 0i32
    if mode == "mmap" { nr = {NR_MMAP}i32 }
    if mode == "mprotect" { nr = {NR_MPROTECT}i32 }
    if mode == "clone" { nr = {NR_CLONE}i32 }
    calls.push(nr)
    match seccomp_deny_syscalls(calls) {
      .ok(_u) { println("FILTER installed nr={nr}") }
      .err(e) { println("FILTERERR code={e.code} msg={e.message}"); exit(to_i32(3)) }
    }
  }
  let r = attempt(runs, drops)
  println("GENSETUP DONE mode={mode} failures={r}")
  exit(to_i32(r))
}
"""

GENERIC_MIN_SOURCE = """module tgen.main
use std.thread (SizedThread)
fn w() -> String { "x" }
fn main() io fails IoError {
  let t = SizedThread.start_with_stack_size(262144usize, w)?
  assert t.join() == "x"
}
"""

GENERIC_EFFBAD_SOURCE = """module geneffbad.main
use std.io (println)
use std.thread (SizedThread)
fn main() io fails IoError {
  let t = SizedThread.start_with_stack_size(262144usize, fn() -> Int { println("x"); 1 })?
  assert t.join() == 1
}
"""

GENERIC_TWICE_JOIN_SOURCE = """module gentwice.main
use std.thread (SizedThread)
fn main() io fails IoError {
  let t = SizedThread.start_with_stack_size(262144usize, fn() -> Int { 1 })?
  let a = t.join()
  let b = t.join()
  assert a == b
}
"""

# Discarded SizedThread handles: Drop joins the worker (reclaiming the
# stack mapping) and the pending result is dropped exactly once, on
# ordinary scope exit, early return, and failure propagation alike.
# Heap and /proc/self/maps line counts return to baseline in each case.
GENERIC_DROP_SOURCE = """module gendrop.main
use std.io (println)
use std.fs (read_to_string)
use std.rt (heap_live_count)
use std.thread (SizedThread)

resource struct Guard { count: Box[Int] }
impl Drop for Guard { fn drop(inout self) { self.count.set(self.count.get() + 1) } }

resource struct IoGuard { count: Box[Int] }
impl Drop for IoGuard { fn drop(inout self) io { self.count.set(self.count.get() + 1) } }

fn maps_count() io -> Int {
  match read_to_string("/proc/self/maps") {
    .ok(m) {
      var n = 0
      var i = 0usize
      while i < m.len() { if m.byte_at(i) == 10u8 { n += 1 }; i += 1usize }
      n
    }
    .err(_) { -1 }
  }
}

fn discard(drops: Box[Int]) io -> Int {
  match SizedThread.start_with_stack_size(262144usize, fn() -> Guard { Guard(count: drops) }) {
    .ok(_h) { 0 }
    .err(e) { e.code }
  }
}

fn early_return(drops: Box[Int]) io -> Int {
  match SizedThread.start_with_stack_size(262144usize, fn() -> Guard { Guard(count: drops) }) {
    .err(e) { return e.code }
    .ok(_h) { return 5 }
  }
}

fn fail_after_spawn(drops: Box[Int]) io fails IoError -> Int {
  let h = SizedThread.start_with_stack_size(262144usize, fn() -> Guard { Guard(count: drops) })?
  let _ = h
  fail IoError(code: 99, message: "boom")
}

fn discard_long(drops: Box[Int]) io -> Int {
  match SizedThread.start_with_stack_size(1048576usize, fn() -> Guard {
    var total = 0
    var i = 0
    while i < 200000 { total += i % 7; i += 1 }
    Guard(count: drops)
  }) {
    .ok(_h) { 0 }
    .err(e) { e.code }
  }
}

fn io_discard(drops: Box[Int]) io -> Int {
  match SizedThread.start_io_with_stack_size(262144usize, fn() io -> IoGuard { IoGuard(count: drops) }) {
    .ok(_h) { 0 }
    .err(e) { e.code }
  }
}

fn io_join(drops: Box[Int]) io -> Int {
  match SizedThread.start_io_with_stack_size(262144usize, fn() io -> IoGuard { IoGuard(count: drops) }) {
    .err(e) { e.code }
    .ok(h) { let g = h.join_io(); g.count.get() }
  }
}

fn run() io -> Int {
  var failures = 0
  var d1 = Box.new(0)
  var d2 = Box.new(0)
  var d3 = Box.new(0)
  var d4 = Box.new(0)
  var d5 = Box.new(0)
  var d6 = Box.new(0)
  var d0 = Box.new(0)
  match SizedThread.start_with_stack_size(262144usize, fn() -> Int { 1 }) {
    .err(e) { println("prime err {e.code}"); return 90 }
    .ok(h) { if h.join() != 1 { return 91 } }
  }
  if discard(d0) != 0 { return 92 }
  let h0 = heap_live_count()
  let _mwarm = maps_count()
  let m0 = maps_count()
  let r1 = discard(d1)
  let h1 = heap_live_count(); let m1 = maps_count()
  println("discard r={r1} drops={d1.get()} heap={h1}/{h0} maps={m1}/{m0}")
  if r1 != 0 || d1.get() != 1 || h1 != h0 || m1 != m0 { failures += 1 }
  let r2 = early_return(d2)
  let h2 = heap_live_count(); let m2 = maps_count()
  println("early r={r2} drops={d2.get()} heap={h2}/{h0} maps={m2}/{m0}")
  if r2 != 5 || d2.get() != 1 || h2 != h0 || m2 != m0 { failures += 1 }
  let r3 = fail_after_spawn(d3)
  let h3 = heap_live_count(); let m3 = maps_count()
  println("failpath err={r3.is_err()} drops={d3.get()} heap={h3}/{h0} maps={m3}/{m0}")
  if !r3.is_err() || d3.get() != 1 || h3 != h0 || m3 != m0 { failures += 1 }
  let r4 = discard_long(d4)
  let h4 = heap_live_count(); let m4 = maps_count()
  println("long r={r4} drops={d4.get()} heap={h4}/{h0} maps={m4}/{m0}")
  if r4 != 0 || d4.get() != 1 || h4 != h0 || m4 != m0 { failures += 1 }
  let r5 = io_discard(d5)
  let h5 = heap_live_count(); let m5 = maps_count()
  println("io_discard r={r5} drops={d5.get()} heap={h5}/{h0} maps={m5}/{m0}")
  if r5 != 0 || d5.get() != 1 || h5 != h0 || m5 != m0 { failures += 1 }
  let r6 = io_join(d6)
  let h6 = heap_live_count(); let m6 = maps_count()
  println("io_join r={r6} drops={d6.get()} heap={h6}/{h0} maps={m6}/{m0}")
  if r6 != 0 || d6.get() != 1 || h6 != h0 || m6 != m0 { failures += 1 }
  if failures == 0 { println("GENERIC DROP PASS"); 0 } else { println("GENERIC DROP FAIL"); 1 }
}

fn main() io {
  let code = run()
  if code == 0 { println("GENERIC DROP DONE") }
}
"""

GENERIC_IO_PURE_DROP_SOURCE = """module geniodrop.main
use std.thread (SizedThread)
resource struct IoGuard { count: Box[Int] }
impl Drop for IoGuard { fn drop(inout self) io { self.count.set(self.count.get() + 1) } }
fn get(drops: Box[Int]) io fails IoError -> SizedThread[IoGuard] {
  SizedThread.start_io_with_stack_size(262144usize, fn() io -> IoGuard { IoGuard(count: drops) })?
}
fn pure_drop(h: SizedThread[IoGuard]) {
  let _ = h
}
fn main() io fails IoError {
  var d = Box.new(0)
  pure_drop(get(d)?)
}
"""

GENERIC_IO_PURE_JOIN_SOURCE = """module geniojoin.main
use std.thread (SizedThread)
resource struct IoGuard { count: Box[Int] }
impl Drop for IoGuard { fn drop(inout self) io { self.count.set(self.count.get() + 1) } }
fn main() io fails IoError {
  var d = Box.new(0)
  match SizedThread.start_io_with_stack_size(262144usize, fn() io -> IoGuard { IoGuard(count: d) }) {
    .err(e) { assert e.code == 999 }
    .ok(h) { let _g = h.join() }
  }
}
"""


def check_main(compiler, tmp, arch):
    page = page_bytes(arch)
    cases = [
        (1, 65536), (4096, 65536), (65535, 65536), (65536, 65536),
        (65537, 65536 + page), (262144, 262144), (1048576, 1048576),
        (1048577, 1048576 + page), (4194304, 4194304), (16777216, 16777216),
    ]
    norm_checks = "\n".join(
        f"  if !norm_ok({req}usize, {want}usize) {{ failures += 1 }}"
        for req, want in cases
    )
    src = tmp / f"main_{arch}.swt"
    src.write_text(MAIN_TEMPLATE.replace("{page}", str(page))
                   .replace("{norm_checks}", norm_checks))
    exe = tmp / f"main_{arch}"
    build(compiler, src, exe,
          [*arch_args(arch), "--forbid-unsafe", "--deny-unused-must-use"])
    r = run_binary(exe, arch)
    assert r.returncode == 0 and "STACKTEST PASS" in r.stdout, (
        f"[{arch}] main test rc={r.returncode}\nstdout:\n{r.stdout}\nstderr:\n{r.stderr}")
    print(f"[PASS] main sized-spawn behavior ({arch})")


def check_drops(compiler, tmp, arch):
    src = tmp / f"drops_{arch}.swt"
    src.write_text(DROPS_SOURCE)
    exe = tmp / f"drops_{arch}"
    build(compiler, src, exe, arch_args(arch))
    r = run_binary(exe, arch)
    assert r.returncode == 0 and "DROPS PASS" in r.stdout, (
        f"[{arch}] drops rc={r.returncode}\nstdout:\n{r.stdout}\nstderr:\n{r.stderr}")
    print(f"[PASS] callback drops and raw-invalid null handle ({arch})")


def parse_maps(text):
    body = text.split("MAPS-BEGIN", 1)[1].split("MAPS-END", 1)[0]
    entries = []
    for line in body.splitlines():
        parts = line.split()
        if len(parts) < 2 or "-" not in parts[0]:
            continue
        lo, hi = parts[0].split("-", 1)
        entries.append((int(lo, 16), int(hi, 16), parts[1]))
    return entries


def check_maps(compiler, tmp, arch):
    page = page_bytes(arch)
    src = tmp / f"maps_{arch}.swt"
    src.write_text(MAPS_SOURCE)
    exe = tmp / f"maps_{arch}"
    build(compiler, src, exe, arch_args(arch))
    r = run_binary(exe, arch)
    assert r.returncode == 0, f"[{arch}] maps rc={r.returncode}\n{r.stdout}\n{r.stderr}"
    entries = parse_maps(r.stdout)
    found = False
    for i, (lo, hi, perms) in enumerate(entries):
        # A PROT_NONE guard of exactly one page granularity immediately
        # below a writable mapping holding at least the requested usable
        # 1 MiB. (The writable VMA may be merged with a neighbour on some
        # kernels, so its length is checked with >=, not ==.)
        if perms.startswith("---") and hi - lo == page and i + 1 < len(entries):
            nlo, nhi, nperms = entries[i + 1]
            if nlo == hi and nperms == "rw-p" and nhi - nlo >= 1048576:
                found = True
    assert found, f"[{arch}] no guard+usable mapping pair (page={page}) in:\n{r.stdout}"
    print(f"[PASS] guard/mapping evidence in /proc/self/maps ({arch}, guard={page})")


def check_guard_crashes(compiler, tmp, arch):
    cases = {
        # Default 256 KiB stack: ~400 KiB of 1 KiB frames must fault on the guard.
        "default": "  let t = Thread.start(fn() -> Int { deep(400) })\n  assert t.join() == 400\n",
        # Explicit 64 KiB stack: ~100 KiB of frames must fault on the guard.
        "sized64": "  let t = Thread.start_with_stack_size(65536usize, fn() -> Int { deep(100) })?\n  assert t.join() == 100\n",
    }
    for name, body in cases.items():
        src = tmp / f"crash_{name}_{arch}.swt"
        src.write_text(CRASH_TEMPLATE.replace("{body}", body))
        exe = tmp / f"crash_{name}_{arch}"
        extra = arch_args(arch)
        if name == "sized64":
            src.write_text(src.read_text().replace(
                "fn main() {", "fn main() io fails IoError {"))
        build(compiler, src, exe, extra)
        r = run_binary(exe, arch)
        assert r.returncode in (-11, 139), (
            f"[{arch}] {name} overflow should fault on guard page, rc={r.returncode}\n"
            f"stdout:\n{r.stdout}\nstderr:\n{r.stderr}")
        print(f"[PASS] stack overflow faults on guard page ({arch}, {name})")


SETUPFAIL_NRS = {"x86_64": (9, 10, 56), "aarch64": (222, 226, 220)}
SETUPFAIL_MODES = ("mmap", "mprotect", "clone")


def _kv(line):
    return dict(re.findall(r"(\w+)=([^\s]+)", line))


def _segment(stdout, marker):
    for line in stdout.splitlines():
        if line.startswith(marker):
            return _kv(line)
    return {}


def _assert_setupfail_clean(arch, mode, stdout, where):
    after = _segment(stdout, "AFTERSAFE ")
    raw = _segment(stdout, "RAW ")
    ctx = (f"[{arch}] setup-failure {mode} ({where}) rc/stdout:\n{stdout}")
    assert after.get("ok") == "false" and after.get("code") == "12", ctx
    assert raw.get("null") == "true", ctx
    # Env and handle allocations are gone immediately after each attempt,
    # and the scoped heap-string capture is freed exactly once once its
    # scope exits (back to the pre-capture baseline).
    assert after["heap_after_safe"] == after["heap_with_s"], ctx
    assert after["heap_after_raw"] == after["heap_with_s"], ctx
    assert raw["heap"] == after["heap_with_s"], ctx
    assert after["heap_after_block"] == after["heap_before_block"], ctx
    assert after["fd"] == after["fd_before"] and after["maps"] == after["maps_before"], ctx
    assert after["ran"] == "0" and after["drops"] == "0", ctx
    assert raw["ran"] == "0" and raw["drops"] == "0", ctx


def _run_strace(argv, trace_path, inject=None):
    """Run argv under strace; return (result, trace_lines) or None."""
    strace = shutil.which("strace")
    if not strace:
        return None
    cmd = [strace, "-f", "-qq", "-e", "trace=mmap,mprotect,munmap,clone,clone3"]
    if inject:
        cmd.append(f"--inject={inject}")
    cmd += ["-o", str(trace_path), *argv]
    try:
        r = run_cmd(cmd, timeout=180)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if not trace_path.is_file():
        return None
    return r, trace_path.read_text(errors="replace").splitlines()


def _x64_trace_evidence(mode, lines):
    """Verify partial-stack cleanup in a native x86-64 trace.

    Returns True (verified), False (contradicted), or None (unparseable).
    """
    total, guard = "266240", "4096"
    stack_mmaps = [l for l in lines if re.search(rf"mmap\(NULL, {total},", l)]
    if not stack_mmaps:
        return None
    clone_ok_idx = [i for i, l in enumerate(lines) if re.search(r"clone\(.*\) = \d+$", l.rstrip())]
    if mode == "mmap":
        if sum("= -1" in l for l in stack_mmaps) < 2:
            return None
        return len(clone_ok_idx) == 1  # priming spawn only
    if mode == "mprotect":
        fails = [i for i, l in enumerate(lines)
                 if re.search(rf"mprotect\(0x[0-9a-f]+, {guard}, PROT_NONE\) = -1", l)]
        if len(fails) < 2:
            return None
        for i in fails[:2]:
            addr = re.search(r"mprotect\((0x[0-9a-f]+),", lines[i]).group(1)
            if not any(f"munmap({addr}, {total})" in l for l in lines[i + 1:]):
                return False
        return not any(i > fails[0] for i in clone_ok_idx)
    # clone
    ok, last_base, clone_fails = True, None, 0
    for i, l in enumerate(lines):
        m = re.search(rf"mmap\(NULL, {total},.*= (0x[0-9a-f]+)\s*$", l)
        if m:
            last_base = m.group(1)
        elif re.search(r"clone\(.*\) = -1", l):
            clone_fails += 1
            ok = ok and last_base is not None and any(
                f"munmap({last_base}, {total})" in x for x in lines[i + 1:])
            if not ok:
                return False
    return True if clone_fails >= 2 else None


def _x64_target_failed(mode, lines):
    total, guard = "266240", "4096"
    if mode == "mmap":
        return any(re.search(rf"mmap\(NULL, {total},.*= -1", l) for l in lines)
    if mode == "mprotect":
        return any(re.search(rf"mprotect\(0x[0-9a-f]+, {guard}, PROT_NONE\) = -1", l) for l in lines)
    return any(re.search(r"clone\(.*\) = -1", l) for l in lines)


def _a64_trace_ordinals(lines):
    """Per-mode (2nd, 3rd) invocation numbers of the guest stack syscalls.

    Invocation numbers are counted per tracee (the QEMU main thread) from
    a plain traced control run, so they adapt to the QEMU version at hand.
    """
    counts, hits = {}, {"mmap": [], "mprotect": [], "clone3": []}
    for line in lines:
        m = re.match(r"(\d+) (\w+)\(", line)
        if not m or m.group(2) not in hits:
            continue
        pid, sys_name = m.groups()
        key = (pid, sys_name)
        counts[key] = counts.get(key, 0) + 1
        hit = (sys_name == "mmap" and "mmap(NULL, 327680," in line) or \
            (sys_name == "mprotect" and re.search(r"mprotect\(0x[0-9a-f]+, 65536, PROT_NONE\)", line)) or \
            (sys_name == "clone3" and "stack_size=0x40180" in line)
        if hit:
            hits[sys_name].append((pid, counts[key]))
    out = {}
    for sys_name, found in hits.items():
        if not found:
            continue
        pid = found[0][0]
        ords = [n for p, n in found if p == pid]
        if len(ords) >= 3:
            out[sys_name] = (ords[1], ords[2])  # safe attempt, raw attempt
    return out


def _a64_injected_count(mode, lines):
    if mode == "mmap":
        pat = lambda l: "mmap(NULL, 327680," in l
    elif mode == "mprotect":
        pat = lambda l: bool(re.search(r"mprotect\(0x[0-9a-f]+, 65536, PROT_NONE\)", l))
    else:
        pat = lambda l: "clone3(" in l and "stack_size=0x40180" in l
    return sum(1 for l in lines if pat(l) and "(INJECTED)" in l)


def _check_a64_host_injection(exe, tmp, mode, cache):
    """Fallback for AArch64-under-QEMU: host strace injection.

    QEMU user mode returns ENOSYS for a guest seccomp filter, so deny the
    host syscall that QEMU translates the guest stack operation to.
    Invocation ordinals are measured from a first traced control run and
    the second run is only trusted when its trace shows INJECTED failures
    on the exact guest stack arguments; any mismatch is a skip.
    """
    strace = shutil.which("strace")
    qemu = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")
    if not strace or not qemu:
        print("[SKIP] aarch64 setup-failure host injection: strace/qemu unavailable")
        return
    if "ordinals" not in cache:
        first = _run_strace([qemu, str(exe), "control"], tmp / "setupfail_a64_trace1.txt")
        cache["ordinals"] = _a64_trace_ordinals(first[1]) if first and \
            first[0].returncode == 0 and "SAFE OK" in first[0].stdout else {}
    sys_name = "clone3" if mode == "clone" else mode
    span = cache["ordinals"].get(sys_name)
    if not span:
        print(f"[SKIP] aarch64 setup-failure {mode}: guest stack {mode} not found in traced control run")
        return
    when = f"{span[0]}..{span[1]}"
    err = "EAGAIN" if sys_name == "clone3" else "ENOMEM"
    spec = f"{sys_name}:error={err}:when={when}"
    traced = _run_strace([qemu, str(exe), "control"],
                         tmp / f"setupfail_a64_inj_{mode}.txt", inject=spec)
    if traced is None or _a64_injected_count(mode, traced[1]) < 2:
        print(f"[SKIP] aarch64 setup-failure {mode}: injection did not land on guest stack {mode} (counts shifted)")
        return
    r, _lines = traced
    assert r.returncode == 0 and "failures=0" in r.stdout, (
        f"[aarch64] host-injected {mode} cleanup failed rc={r.returncode}\n{r.stdout}\n{r.stderr}")
    _assert_setupfail_clean("aarch64", mode, r.stdout, "host-strace-injected")
    print(f"[PASS] setup failure cleanup, {mode} denied (aarch64, host-strace injected)")


def check_setup_failures(compiler, tmp, arch):
    nr_mmap, nr_mprotect, nr_clone = SETUPFAIL_NRS[arch]
    src = tmp / f"setupfail_{arch}.swt"
    src.write_text(SETUPFAIL_SOURCE
                   .replace("{NR_MMAP}", str(nr_mmap))
                   .replace("{NR_MPROTECT}", str(nr_mprotect))
                   .replace("{NR_CLONE}", str(nr_clone)))
    exe = tmp / f"setupfail_{arch}"
    build(compiler, src, exe, arch_args(arch))

    r = run_binary(exe, arch, ["control"])
    ctx = f"[{arch}] setup-failure control rc={r.returncode}\nstdout:\n{r.stdout}\nstderr:\n{r.stderr}"
    assert r.returncode == 0 and "SAFE OK" in r.stdout and "RAW null=false" in r.stdout, ctx
    after = _segment(r.stdout, "AFTERSAFE ")
    assert after.get("ok") == "true" and after["ran"] == "2" and after["drops"] == "2", ctx
    assert after["heap_after_safe"] == after["heap_with_s"] == after["heap_after_raw"], ctx
    assert after["heap_after_block"] == after["heap_before_block"], ctx
    print(f"[PASS] setup-failure probe control spawn (no filter) ({arch})")

    a64_cache = {}
    for mode in SETUPFAIL_MODES:
        r = run_binary(exe, arch, [mode])
        out = r.stdout + r.stderr
        if "FILTERERR" in out:
            if arch == "aarch64":
                _check_a64_host_injection(exe, tmp, mode, a64_cache)
            else:
                print(f"[SKIP] setup-failure {mode} ({arch}): child seccomp unavailable")
            continue
        if "SAFE OK" in out:
            # Filter installed but the spawn still succeeded. Only a trace
            # proving the target syscall actually failed distinguishes a
            # runtime that ignored the failure (a defect) from a filter
            # that was not enforced (inconclusive).
            if arch == "x86_64":
                traced = _run_strace([str(exe), mode], tmp / f"setupfail_{mode}_trace.txt")
                if traced and _x64_target_failed(mode, traced[1]) and "SAFE OK" in traced[0].stdout:
                    raise AssertionError(
                        f"[{arch}] {mode} syscall failed but spawn succeeded:\n{traced[0].stdout}")
            print(f"[SKIP] setup-failure {mode} ({arch}): filter installed but not enforced")
            continue
        assert r.returncode == 0 and "SAFE ERR" in out and "failures=0" in out, (
            f"[{arch}] setup-failure {mode} rc={r.returncode}\nstdout:\n{r.stdout}\nstderr:\n{r.stderr}")
        _assert_setupfail_clean(arch, mode, r.stdout, "guest-seccomp")
        if arch == "x86_64":
            traced = _run_strace([str(exe), mode], tmp / f"setupfail_{mode}_trace.txt")
            if traced is None:
                print("[SKIP] strace trace verification unavailable")
            else:
                verdict = _x64_trace_evidence(mode, traced[1])
                if verdict is None:
                    print(f"[SKIP] strace trace for {mode} unparseable; probe checks already passed")
                else:
                    assert verdict, f"[{arch}] {mode} strace trace contradicts cleanup:\n" + \
                        "\n".join(traced[1])
                    print(f"[PASS] strace trace cleanup evidence ({mode})")
        print(f"[PASS] setup failure cleanup, {mode} denied ({arch})")


def check_generic(compiler, tmp, arch):
    src = tmp / f"generic_{arch}.swt"
    src.write_text(GENERIC_SOURCE)
    exe = tmp / f"generic_{arch}"
    build(compiler, src, exe,
          [*arch_args(arch), "--forbid-unsafe", "--deny-unused-must-use"])
    r = run_binary(exe, arch)
    assert r.returncode == 0 and "GENERIC PASS" in r.stdout, (
        f"[{arch}] generic sized results rc={r.returncode}\nstdout:\n{r.stdout}\nstderr:\n{r.stderr}")
    print(f"[PASS] generic owned sized results, drops, invalid-size cleanup ({arch})")


def check_generic_drop(compiler, tmp, arch):
    src = tmp / f"gendrop_{arch}.swt"
    src.write_text(GENERIC_DROP_SOURCE)
    exe = tmp / f"gendrop_{arch}"
    build(compiler, src, exe,
          [*arch_args(arch), "--forbid-unsafe", "--deny-unused-must-use"])
    r = run_binary(exe, arch)
    assert r.returncode == 0 and "GENERIC DROP PASS" in r.stdout, (
        f"[{arch}] discarded SizedThread cleanup rc={r.returncode}\nstdout:\n{r.stdout}\nstderr:\n{r.stderr}")
    print(f"[PASS] discarded SizedThread joins on drop, result dropped once, heap/maps reclaimed ({arch})")


def check_generic_setupfailures(compiler, tmp, arch):
    nr_mmap, nr_mprotect, nr_clone = SETUPFAIL_NRS[arch]
    src = tmp / f"gensetup_{arch}.swt"
    src.write_text(GENERIC_SETUPFAIL_SOURCE
                   .replace("{NR_MMAP}", str(nr_mmap))
                   .replace("{NR_MPROTECT}", str(nr_mprotect))
                   .replace("{NR_CLONE}", str(nr_clone)))
    exe = tmp / f"gensetup_{arch}"
    build(compiler, src, exe, arch_args(arch))
    r = run_binary(exe, arch, ["control"])
    assert r.returncode == 0 and "GENSETUP DONE" in r.stdout and "failures=0" in r.stdout \
        and "ok_v=5" in r.stdout and "runs=1" in r.stdout, (
        f"[{arch}] generic setup-failure control rc={r.returncode}\nstdout:\n{r.stdout}\nstderr:\n{r.stderr}")
    print(f"[PASS] generic setup-failure probe control spawn ({arch})")
    for mode in SETUPFAIL_MODES:
        r = run_binary(exe, arch, [mode])
        out = r.stdout + r.stderr
        if "FILTERERR" in out:
            # Guest seccomp unavailable (e.g. QEMU user mode ENOSYS): the
            # x86-64 denied modes below pin the same runtime drop path.
            print(f"[SKIP] generic setup-failure {mode} ({arch}): child seccomp unavailable")
            continue
        if "ok_v=5" in out:
            print(f"[SKIP] generic setup-failure {mode} ({arch}): filter installed but not enforced")
            continue
        seg = _segment(out, "ATTEMPT ")
        ctx = f"[{arch}] generic setup-failure {mode} rc={r.returncode}\nstdout:\n{out}"
        assert r.returncode == 0 and "failures=0" in out, ctx
        assert seg.get("code") == "12" and seg.get("ok_v") == "-1", ctx
        assert seg["after"] == seg["with_s"], ctx
        assert seg["runs"] == "0" and seg["drops"] == "0", ctx
        print(f"[PASS] generic setup failure cleanup, {mode} denied ({arch})")


def check_cross_target(compiler, tmp):
    src = tmp / "min_sized.swt"
    src.write_text(MIN_SIZED_SOURCE)
    gen_src = tmp / "min_generic.swt"
    gen_src.write_text(GENERIC_MIN_SOURCE)
    for target, needle in (
        ("wasm32", "E1401"),
        ("macos-aarch64", "unsupported"),
        ("windows-x64", "unsupported"),
    ):
        r = build(compiler, src, tmp / f"cross_{target}",
                  ["--target", target], expect_ok=False)
        out = r.stdout + r.stderr
        assert r.returncode != 0 and needle in out, (
            f"[{target}] expected rejection containing {needle!r}, rc={r.returncode}\n{out}")
        print(f"[PASS] cross-target rejection ({target})")
        r = build(compiler, gen_src, tmp / f"crossgen_{target}",
                  ["--target", target], expect_ok=False)
        out = r.stdout + r.stderr
        assert r.returncode != 0 and needle in out, (
            f"[{target}] generic sized thread expected rejection containing {needle!r}, "
            f"rc={r.returncode}\n{out}")
        print(f"[PASS] generic cross-target rejection ({target})")

    eff = tmp / "effbad.swt"
    eff.write_text(EFFBAD_SOURCE)
    r = build(compiler, eff, tmp / "effbad", expect_ok=False)
    out = r.stdout + r.stderr
    assert r.returncode != 0 and "io" in out, f"effect error missing:\n{out}"
    print("[PASS] io callback rejected for non-io sized spawn")

    geff = tmp / "geneffbad.swt"
    geff.write_text(GENERIC_EFFBAD_SOURCE)
    r = build(compiler, geff, tmp / "geneffbad", expect_ok=False)
    out = r.stdout + r.stderr
    assert r.returncode != 0 and "fn() io" in out, f"generic effect error missing:\n{out}"
    print("[PASS] io callback rejected for pure generic sized spawn")

    twice = tmp / "gentwice.swt"
    twice.write_text(GENERIC_TWICE_JOIN_SOURCE)
    r = build(compiler, twice, tmp / "gentwice", expect_ok=False)
    out = r.stdout + r.stderr
    assert r.returncode != 0 and "E1044" in out and "moved resource" in out, (
        f"second generic join must be a moved-resource error:\n{out}")
    print("[PASS] second SizedThread join rejected (moved resource)")

    iodrop = tmp / "geniodrop.swt"
    iodrop.write_text(GENERIC_IO_PURE_DROP_SOURCE)
    r = build(compiler, iodrop, tmp / "geniodrop", expect_ok=False)
    out = r.stdout + r.stderr
    assert r.returncode != 0 and "E0801" in out, (
        f"pure-context destruction of an io-drop SizedThread must be rejected:\n{out}")
    print("[PASS] pure-context drop of io-result SizedThread rejected (E0801)")

    iojoin = tmp / "geniojoin.swt"
    iojoin.write_text(GENERIC_IO_PURE_JOIN_SOURCE)
    r = build(compiler, iojoin, tmp / "geniojoin", expect_ok=False)
    out = r.stdout + r.stderr
    assert r.returncode != 0 and "E0801" in out, (
        f"pure join of an io-drop result must be rejected (use join_io):\n{out}")
    print("[PASS] pure join of io-drop result rejected (E0801, use join_io)")

    typ = tmp / "typebad.swt"
    typ.write_text(TYPEBAD_SOURCE)
    r = build(compiler, typ, tmp / "typebad", expect_ok=False)
    out = r.stdout + r.stderr
    assert r.returncode != 0 and "fn() -> Int" in out, f"type error missing:\n{out}"
    print("[PASS] non-Int-returning callback rejected")


def check_stack_depth(compiler, tmp):
    src = tmp / "stackdepth.swt"
    src.write_text(STACKDEPTH_SOURCE)
    for target in ("x86_64", "aarch64"):
        r = run_cmd([str(compiler), "stack-depth", str(src),
                     "--target", target, "--json"])
        assert r.returncode == 0, f"stack-depth [{target}] rc={r.returncode}\n{r.stdout}\n{r.stderr}"
        report = json.loads(r.stdout)
        roots = [x for x in report.get("roots", [])
                 if x.get("kind") == "thread_spawn" and "worker" in x.get("name", "")]
        assert roots, f"[{target}] no thread_spawn root for worker: {report.get('roots')}"
        frames = {f["name"]: f["frame_bytes"] for f in report.get("top_frames", [])}
        assert any("worker" in name and size >= 1024 for name, size in frames.items()), frames
        print(f"[PASS] stack-depth sized thread_spawn root ({target})")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--compiler", type=Path, default=ROOT / "build/sweat-stage2")
    compiler = parser.parse_args().compiler.resolve()
    assert compiler.is_file(), f"compiler not found: {compiler}"

    with TemporaryDirectory() as td:
        tmp = Path(td)
        for arch in ("x86_64", "aarch64"):
            check_main(compiler, tmp, arch)
            check_generic(compiler, tmp, arch)
            check_generic_drop(compiler, tmp, arch)
            check_generic_setupfailures(compiler, tmp, arch)
            check_drops(compiler, tmp, arch)
            check_maps(compiler, tmp, arch)
            check_guard_crashes(compiler, tmp, arch)
            check_setup_failures(compiler, tmp, arch)
        check_cross_target(compiler, tmp)
        check_stack_depth(compiler, tmp)
    print("test_thread_stacks: PASS")


if __name__ == "__main__":
    main()
