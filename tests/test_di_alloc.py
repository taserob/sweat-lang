#!/usr/bin/env python3
"""End-to-end tests for First-Class Explicit Allocators (`std.alloc`) and
Composable Effect-Based Dependency Injection (`std.caps` + `std.alloc`).

Covers:
  1. Composable row-polymorphic DI (`effect E`) across 6+ nested handlers
     (`std.caps` mocks/production + `Ask[T]`/`State[T]` + `std.alloc` + user effects),
     inner handler shadowing/override, and static `E0801` effect soundness.
  2. `Layout`, `AllocError`, `AllocBlock`, and all 5 concrete allocators
     (`SystemAllocator`, `BumpAllocator`/`ArenaAllocator`, `FixedBufferAllocator` +
     `StackBufferAllocator`, `TrackingAllocator`/`AllocTracker`, `FailingAllocator`/`AllocFault`)
     plus user-defined `@forbid(unsafe)` custom `Allocator` lifted via `with_allocator`.
  3. `@realtime`-verified zero-heap allocation with `StackBufferAllocator[[U8; 1024]]`
     and zero-syscall `FixedBufferAllocator` checks (`heap_alloc_count()` invariant).
  4. Explicit-allocator & effect-injected containers (`AllocBytes`, `AllocList[T]`/`AllocVec[T]`,
     `AllocBox[T]`) with scalars, structs, and heap-managed `String`/`Bytes` under
     `--forbid-unsafe` and `--check-leaks` (0 leaks).
  5. End-to-end `@forbid(unsafe)` service `handle_request(...) Clock, Logger, Alloc -> Result[String, AppError]`
     tested with `AllocTracker`, exhaustive `AllocFault` OOM fault injection at every
     allocation point (verifying 0 leaks on partial failure), `BumpAllocator` O(1) teardown,
     byte-budget boundary checks, and production handlers.
  6. Cross-target parity: native x86-64, AArch64 under QEMU, Wasm32 under Node WASI,
     plus zero-overhead `examples/hello --strip` binary-size check (840 B / 792 B).
"""
import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SWEAT = os.environ.get("SWEAT_BIN", os.path.join(ROOT, "build", "sweat-stage2"))
QEMU_A64 = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")
NODE = shutil.which("node")

PASS = 0
FAIL = 0


def ok(name):
    global PASS
    PASS += 1
    print(f"  [PASS] {name}")


def fail(name, detail=""):
    global FAIL
    FAIL += 1
    print(f"  [FAIL] {name}: {detail}")


def check(cond, name, detail=""):
    if cond:
        ok(name)
    else:
        fail(name, detail)


def run_cmd(cmd, timeout=60, cwd=None):
    return subprocess.run(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=timeout,
        cwd=cwd,
    )


def run_wasm_wasi(wasm_path):
    script = f"""
const fs = require('fs');
const {{ WASI }} = require('wasi');
const buf = fs.readFileSync({wasm_path!r});
if (!WebAssembly.validate(buf)) {{
  console.error('WebAssembly.validate failed');
  process.exit(2);
}}
const wasi = new WASI({{ version: 'preview1' }});
const mod = new WebAssembly.Module(buf);
const inst = new WebAssembly.Instance(mod, wasi.getImportObject());
const rc = wasi.start(inst);
if (rc) process.exit(rc);
"""
    return run_cmd([NODE, "--no-warnings", "-e", script])


def build_and_run(td, name, src, extra_build_flags=None, runner=None, expect_rc=0):
    fpath = os.path.join(td, f"{name}.swt")
    bpath = os.path.join(td, f"{name}.bin")
    with open(fpath, "w") as f:
        f.write(src)
    cmd = [SWEAT, "build", fpath, "--no-cache", "-o", bpath, "--human"] + (extra_build_flags or [])
    br = run_cmd(cmd, timeout=90)
    if br.returncode != 0:
        return None, bpath, f"build failed (rc={br.returncode}): {br.stderr.strip()}"
    rr = run_cmd((runner or []) + [bpath])
    if expect_rc is not None and rr.returncode != expect_rc:
        return rr, bpath, f"expected rc={expect_rc}, got rc={rr.returncode}; out={rr.stdout!r}; err={rr.stderr!r}"
    return rr, bpath, None


def expect_diag(td, name, src, code, needle=None):
    fpath = os.path.join(td, f"{name}.swt")
    with open(fpath, "w") as f:
        f.write(src)
    r = run_cmd([SWEAT, "check", fpath, "--no-cache", "--json"])
    codes = []
    out = r.stdout + "\n" + r.stderr
    for line in out.splitlines():
        line = line.strip()
        if line.startswith("{"):
            try:
                codes.append(json.loads(line).get("code", ""))
            except json.JSONDecodeError:
                pass
    matched = r.returncode != 0 and code in codes and (needle is None or needle in out)
    check(matched, f"diag {name} -> {code}", f"rc={r.returncode}, codes={codes}, err={out[:400]!r}")


CORE_SUITE_SRC = r"""@forbid(unsafe)
@deny(unused_must_use)
module di_alloc_core_test

use std.alloc (
  Layout, AllocError, AllocBlock, Allocator,
  SystemAllocator, BumpAllocator, ArenaAllocator, arena_allocator,
  FixedBufferAllocator, StackBufferAllocator,
  TrackingAllocator, AllocStats, system_tracker, AllocTracker,
  FailingAllocator, system_failing_after, system_byte_budget, AllocFault,
  Alloc, alloc_block, alloc_zeroed_block, realloc_block, dealloc_block,
  with_allocator, with_system_alloc, with_bump_alloc, with_bump_alloc_in,
  with_fixed_alloc, with_fixed_alloc_in,
  with_tracking_alloc, with_alloc_tracker, with_tracked_system_alloc,
  with_failing_alloc, with_alloc_fault, with_fail_after_alloc, with_budget_alloc,
  AllocBytes, AllocList, AllocVec, AllocBox,
  alloc_bytes_with_capacity, alloc_bytes_from_bytes, alloc_bytes_from_str,
  alloc_bytes_reserve, alloc_bytes_push, alloc_bytes_append_bytes, alloc_bytes_append_str, alloc_bytes_free,
  alloc_list_with_capacity, alloc_list_reserve, alloc_list_push, alloc_list_free,
  alloc_box_new, alloc_box_into_inner, alloc_box_free
)
use std.caps (
  Clock, Random, Logger, FileSystem, Environment, Console, Storage,
  FakeClock, LogEntry, LogCapture, MemoryFs, FakeEnv, FakeConsole, ReplayFs,
  Ask, State, ask, provide, get_state, set_state, provide_state,
  log_info, log_warn, log_error, env_or, console_write_stdout_line,
  with_fixed_clock, with_seeded_random, with_capture_logger, with_memory_fs,
  with_fake_environment, with_fake_console, with_replay_storage, with_mock_caps,
  provide_clock, provide_random, provide_logger, provide_null_logger,
  provide_fs, provide_env, provide_console, provide_storage
)
use std.io (println)
use std.rt (heap_live_count, heap_alloc_count, to_int)

/* ---- Custom user-defined service effects ---- */

effect Db {
  fn fetch(key: String) -> Option[String]
}

effect Auth {
  fn current_user() -> String
}

fn with_mem_db[T, effect E](ref store: Map[String, String], body: fn() Db, E -> T) E -> T {
  handle {
    body()
  } with Db {
    fn fetch(key, resume) { resume(store.get(key)) }
  }
}

fn with_auth[T, effect E](user: String, body: fn() Auth, E -> T) E -> T {
  handle {
    body()
  } with Auth {
    fn current_user(resume) { resume(user) }
  }
}

/* ---- Custom user-defined @forbid(unsafe) Allocator ---- */

struct MinAlignAllocator[A] {
  inner: A
  min_align: USize
  calls: USize
}

impl[A] MinAlignAllocator[A] {
  fn new(inner: A, min_align: USize) -> MinAlignAllocator[A] {
    MinAlignAllocator(inner: inner, min_align: min_align, calls: 0usize)
  }
}

impl[A: Allocator] Allocator for MinAlignAllocator[A] {
  fn alloc(inout self, layout: Layout) -> Result[AllocBlock, AllocError] {
    self.calls += 1usize
    let al = if layout.align < self.min_align { self.min_align } else { layout.align }
    let upgraded = match Layout.new(layout.size, al) {
      .ok(l) { l }
      .err(e) { return Result.err(e) }
    }
    (inout self.inner).alloc(upgraded)
  }

  fn alloc_zeroed(inout self, layout: Layout) -> Result[AllocBlock, AllocError] {
    self.calls += 1usize
    let al = if layout.align < self.min_align { self.min_align } else { layout.align }
    let upgraded = match Layout.new(layout.size, al) {
      .ok(l) { l }
      .err(e) { return Result.err(e) }
    }
    (inout self.inner).alloc_zeroed(upgraded)
  }

  fn realloc(inout self, block: AllocBlock, new_layout: Layout) -> Result[AllocBlock, AllocError] {
    self.calls += 1usize
    let al = if new_layout.align < self.min_align { self.min_align } else { new_layout.align }
    let upgraded = match Layout.new(new_layout.size, al) {
      .ok(l) { l }
      .err(e) { return Result.err(e) }
    }
    (inout self.inner).realloc(block, upgraded)
  }

  fn dealloc(inout self, block: AllocBlock) -> Unit {
    (inout self.inner).dealloc(block)
  }
}

/* ---- Real-time verified zero-heap stack allocator function ---- */

@realtime
fn realtime_stack_work() -> Int {
  var st = StackBufferAllocator.[[U8; 1024]].new()
  let l1 = Layout.new(64usize, 16usize) else { return -1 }
  let b1 = (inout st).alloc_zeroed(l1) else { return -2 }
  if b1.addr() % 16usize != 0usize { return -3 }
  if (b1.read_u8(0usize) else 99u8) != 0u8 { return -4 }
  let _ = b1.write_u8(0usize, 42u8)
  let _ = b1.write_u8(63usize, 7u8)
  let l2 = Layout.new(128usize, 16usize) else { return -5 }
  let b2 = (inout st).realloc(b1, l2) else { return -6 }
  let v0 = b2.read_u8(0usize) else 0u8
  let v63 = b2.read_u8(63usize) else 0u8
  (inout st).dealloc(b2)
  /* Tip deallocation reclaimed space back to at most initial 16-byte alignment pad */
  if st.used() > 15usize { return -7 }
  st.reset()
  if st.used() != 0usize { return -7 }
  /* Deterministic OOM when exceeding 1024 bytes */
  let huge = Layout.new(2048usize, 8usize) else { return -8 }
  let oom = match (inout st).alloc(huge) {
    .ok(_) { false }
    .err(e) { e == AllocError.out_of_memory }
  }
  if !oom { return -9 }
  to_int(v0) + to_int(v63)
}

/* ---- 1. Layout & SystemAllocator ---- */

fn test_layout_and_system() -> Bool {
  /* Invalid layouts rejected */
  let bad0 = match Layout.new(16usize, 0usize) { .err(e) { e == AllocError.invalid_layout } .ok(_) { false } }
  let bad3 = match Layout.new(16usize, 3usize) { .err(e) { e == AllocError.invalid_layout } .ok(_) { false } }
  let bad_big = match Layout.new(USize.max, 8usize) { .err(e) { e == AllocError.invalid_layout } .ok(_) { false } }
  let bad_arr = match Layout.array.[U64](USize.max / 2usize) { .err(e) { e == AllocError.invalid_layout } .ok(_) { false } }
  if !bad0 || !bad3 || !bad_big || !bad_arr { return false }

  let l_u64 = Layout.of.[U64]()
  if l_u64.size != 8usize || l_u64.align != 8usize || !l_u64.is_valid() { return false }
  let l_arr = Layout.array.[U64](5usize) else { return false }
  if l_arr.size != 40usize || l_arr.align != 8usize { return false }
  let l_pad = Layout.new(5usize, 8usize) else { return false }
  let padded = l_pad.padded_size() else { return false }
  if padded != 8usize { return false }

  var sys = SystemAllocator.new()

  /* Zero-sized allocation performs 0 heap allocations */
  let h0 = heap_alloc_count()
  let zlay = Layout.new(0usize, 16usize) else { return false }
  let zblk = (inout sys).alloc(zlay) else { return false }
  if !zblk.is_empty() || zblk.addr() % 16usize != 0usize { return false }
  (inout sys).dealloc(zblk)
  if heap_alloc_count() != h0 { return false }

  /* Normal + over-aligned allocations (8, 16, 32, 64, 256, 4096) */
  let aligns = [8usize, 16usize, 32usize, 64usize, 256usize, 4096usize]
  var i: USize = 0usize
  while i < aligns.len() {
    let al = aligns[i]
    let lay = Layout.new(96usize, al) else { return false }
    let blk = (inout sys).alloc_zeroed(lay) else { return false }
    if blk.size() != 96usize || blk.align() != al || blk.addr() % al != 0usize {
      (inout sys).dealloc(blk)
      return false
    }
    if (blk.read_u8(0usize) else 1u8) != 0u8 || (blk.read_u8(95usize) else 1u8) != 0u8 {
      (inout sys).dealloc(blk)
      return false
    }
    let _ = blk.write_u8(0usize, 0xABu8)
    let _ = blk.write_u8(95usize, 0xCDu8)
    let lay2 = Layout.new(256usize, al) else {
      (inout sys).dealloc(blk)
      return false
    }
    let blk2 = (inout sys).realloc(blk, lay2) else { return false }
    let preserved = blk2.addr() % al == 0usize &&
      (blk2.read_u8(0usize) else 0u8) == 0xABu8 &&
      (blk2.read_u8(95usize) else 0u8) == 0xCDu8
    /* Shrink realloc */
    let lay3 = Layout.new(32usize, al) else {
      (inout sys).dealloc(blk2)
      return false
    }
    let blk3 = (inout sys).realloc(blk2, lay3) else { return false }
    let shrunk = blk3.size() == 32usize && (blk3.read_u8(0usize) else 0u8) == 0xABu8
    (inout sys).dealloc(blk3)
    if !preserved || !shrunk { return false }
    i += 1usize
  }
  true
}

/* ---- 2. BumpAllocator / ArenaAllocator ---- */

fn test_bump_and_arena() -> Bool {
  var bump: ArenaAllocator = arena_allocator(512usize)
  if bump.capacity() != 512usize || bump.used() != 0usize || bump.remaining() != 512usize { return false }

  let l1 = Layout.new(24usize, 8usize) else { return false }
  let b1 = (inout bump).alloc_zeroed(l1) else { return false }
  let _ = b1.write_u8(0usize, 11u8)
  let mark = bump.checkpoint()
  let used_at_mark = bump.used()

  let l2 = Layout.new(64usize, 32usize) else { return false }
  let b2 = (inout bump).alloc(l2) else { return false }
  if b2.addr() % 32usize != 0usize { return false }
  let _ = b2.write_u8(0usize, 77u8)

  /* In-place tip realloc grows without moving base address! */
  let b2_addr = b2.addr()
  let l2_grow = Layout.new(128usize, 32usize) else { return false }
  let b2g = (inout bump).realloc(b2, l2_grow) else { return false }
  if b2g.addr() != b2_addr || (b2g.read_u8(0usize) else 0u8) != 77u8 { return false }

  /* Rollback rewinds back to mark while keeping high_water */
  let hw = bump.high_water()
  if !bump.rollback(mark) || bump.used() != used_at_mark || bump.high_water() != hw { return false }

  /* Rejects future checkpoint */
  let _ = (inout bump).alloc(l1)
  let later = bump.checkpoint()
  let _ = bump.rollback(mark)
  if bump.rollback(later) { return false }

  /* Deterministic OOM when exceeding capacity */
  let too_big = Layout.new(1024usize, 8usize) else { return false }
  let got_oom = match (inout bump).alloc(too_big) {
    .ok(_) { false }
    .err(e) { e == AllocError.out_of_memory }
  }
  if !got_oom { return false }

  bump.reset()
  bump.used() == 0usize && bump.remaining() == 512usize && bump.high_water() == hw
}

/* ---- 3. FixedBufferAllocator & StackBufferAllocator (Zero Syscalls / @realtime) ---- */

fn test_fixed_and_stack() -> Bool {
  if realtime_stack_work() != 49 { return false }

  var fixed = FixedBufferAllocator.new(256usize)
  /* Measure global heap allocations during fixed-buffer operations: MUST BE 0! */
  let before_heap = heap_alloc_count()
  let l1 = Layout.new(32usize, 8usize) else { return false }
  let a = (inout fixed).alloc_zeroed(l1) else { return false }
  let b = (inout fixed).alloc_zeroed(l1) else { return false }
  /* LIFO tip deallocation reclaims b */
  let used_with_b = fixed.used()
  (inout fixed).dealloc(b)
  if fixed.used() >= used_with_b { return false }
  /* Deterministic OOM when requesting more than remaining */
  let big = Layout.new(256usize, 8usize) else { return false }
  let oom = match (inout fixed).alloc(big) {
    .ok(_) { false }
    .err(e) { e == AllocError.out_of_memory }
  }
  (inout fixed).dealloc(a)
  fixed.reset()
  let after_heap = heap_alloc_count()
  if !oom || before_heap != after_heap || fixed.used() != 0usize { return false }

  /* StackBufferAllocator performs 0 global heap allocs even INCLUDING construction */
  let s_before = heap_alloc_count()
  let r = realtime_stack_work()
  let s_after = heap_alloc_count()
  r == 49 && s_before == s_after
}

/* ---- 4. TrackingAllocator & FailingAllocator (Direct & Composed Wrappers) ---- */

fn test_tracking_and_failing() -> Bool {
  /* Exact byte & count accounting across alloc, grow realloc, shrink realloc, dealloc */
  var tr = system_tracker()
  let l64 = Layout.new(64usize, 8usize) else { return false }
  let l128 = Layout.new(128usize, 8usize) else { return false }
  let l32 = Layout.new(32usize, 8usize) else { return false }

  let b1 = (inout tr).alloc(l64) else { return false }
  if tr.live_allocs() != 1usize || tr.active_bytes() != 64usize || tr.peak_bytes() != 64usize { return false }
  let b2 = (inout tr).realloc(b1, l128) else { return false }
  if tr.live_allocs() != 1usize || tr.active_bytes() != 128usize || tr.peak_bytes() != 128usize || tr.total_reallocs() != 1usize { return false }
  let b3 = (inout tr).realloc(b2, l32) else { return false }
  if tr.live_allocs() != 1usize || tr.active_bytes() != 32usize || tr.peak_bytes() != 128usize || !tr.has_leaks() { return false }
  let leak_err = match tr.check_leaks() { .err(_) { true } .ok(_) { false } }
  (inout tr).dealloc(b3)
  let clean_ok = match tr.check_leaks() { .ok(_) { true } .err(_) { false } }
  if !leak_err || !clean_ok || tr.live_allocs() != 0usize || tr.active_bytes() != 0usize || tr.total_bytes_allocated() != tr.total_bytes_freed() {
    return false
  }

  /* FailingAllocator: fail_after(2) */
  var fl = system_failing_after(2usize)
  let f1 = (inout fl).alloc(l32) else { return false }
  let f2 = (inout fl).alloc(l32) else { return false }
  let f3_oom = match (inout fl).alloc(l32) { .err(e) { e == AllocError.out_of_memory } .ok(_) { false } }
  (inout fl).dealloc(f2)
  (inout fl).dealloc(f1)
  if !f3_oom || fl.attempts() != 3usize || fl.succeeded() != 2usize || fl.failures() != 1usize || fl.active_bytes() != 0usize {
    return false
  }

  /* FailingAllocator: byte budget cap + budget reuse after dealloc! */
  var bg = system_byte_budget(100usize)
  let g1 = (inout bg).alloc(l64) else { return false }
  let g2_cap = match (inout bg).alloc(l64) { .err(e) { e == AllocError.budget_exceeded } .ok(_) { false } }
  (inout bg).dealloc(g1)
  let g3 = (inout bg).alloc(l64) else { return false }
  (inout bg).dealloc(g3)
  if !g2_cap || bg.active_bytes() != 0usize || bg.failures() != 1usize { return false }

  /* Nested wrapper composition: TrackingAllocator[FailingAllocator[FixedBufferAllocator]] */
  var nested = TrackingAllocator.new(FailingAllocator.with_byte_budget(FixedBufferAllocator.new(256usize), 96usize))
  let n1 = (inout nested).alloc(l64) else { return false }
  let n2_fail = match (inout nested).alloc(l64) { .err(e) { e == AllocError.budget_exceeded } .ok(_) { false } }
  (inout nested).dealloc(n1)
  nested.assert_no_leaks()
  n2_fail && nested.failed_allocs() == 1usize && nested.peak_bytes() == 64usize
}

/* ---- 5. Explicit-Allocator Containers: Direct Mode & Effect Mode ---- */

@derive(Debug, Eq)
struct Item {
  id: Int
  label: String
}

fn test_containers_direct_and_effect() -> Bool {
  /* A. Direct mode with zero handler overhead (TrackingAllocator[SystemAllocator]) */
  var tr = system_tracker()
  var bytes = alloc_bytes_from_str(inout tr, "hello") else { return false }
  let _ = alloc_bytes_append_bytes(inout bytes, inout tr, b"-")
  let _ = alloc_bytes_append_str(inout bytes, inout tr, "world")
  let _ = alloc_bytes_push(inout bytes, inout tr, 33u8)
  if bytes.to_string() != "hello-world!" || bytes.len() != 12usize { return false }
  let _ = (inout bytes).set(0usize, 72u8)
  if (bytes.get(0usize) else 0u8) != 72u8 { return false }
  alloc_bytes_free(inout bytes, inout tr)
  /* Idempotent double-free */
  alloc_bytes_free(inout bytes, inout tr)

  var list: AllocVec[Item] = alloc_list_with_capacity.[Item, TrackingAllocator[SystemAllocator]](inout tr, 2usize) else { return false }
  var i = 0
  while i < 12 {
    let _ = alloc_list_push(inout list, inout tr, Item(id: i, label: "item-{i}"))
    i += 1
  }
  if list.len() != 12usize { return false }
  let old5 = (inout list).replace(5usize, Item(id: 500, label: "replaced-5")) else { return false }
  if old5.id != 5 || old5.label != "item-5" { return false }
  let got5 = list.get(5usize) else { return false }
  if got5.id != 500 || got5.label != "replaced-5" { return false }
  let popped = (inout list).pop() else { return false }
  if popped.id != 11 || list.len() != 11usize { return false }
  let snap = list.to_list()
  if snap.len() != 11usize || snap[0usize].label != "item-0" { return false }
  alloc_list_free(inout list, inout tr)
  alloc_list_free(inout list, inout tr)

  var bx = alloc_box_new(inout tr, Item(id: 9, label: "boxed-item")) else { return false }
  if !bx.is_live() { return false }
  let prev_b = (inout bx).replace(Item(id: 10, label: "updated-box")) else { return false }
  if prev_b.id != 9 { return false }
  let taken = alloc_box_into_inner(inout bx, inout tr) else { return false }
  if taken.id != 10 || bx.is_live() { return false }
  alloc_box_free(inout bx, inout tr)

  tr.assert_no_leaks()
  if tr.peak_bytes() == 0usize || tr.total_allocs() == 0usize { return false }

  /* B. Custom @forbid(unsafe) allocator lifted into `effect Alloc` via `with_allocator` */
  var custom = MinAlignAllocator.new(SystemAllocator.new(), 64usize)
  let aligned_ok = with_allocator(inout custom, fn() {
    let lay = Layout.new(32usize, 4usize) else { return false }
    let blk = alloc_block(lay) else { return false }
    let ok_al = blk.addr() % 64usize == 0usize
    dealloc_block(blk)
    ok_al
  })
  if !aligned_ok || custom.calls != 1usize { return false }

  /* C. Effect-injected containers via `with_tracked_system_alloc` */
  let (eff_ok, stats) = with_tracked_system_alloc(fn() {
    var b = AllocBytes.from_bytes(b"abc") else { return false }
    defer { (inout b).free() }
    let _ = (inout b).append_str("def")
    var xs: AllocList[String] = AllocList.[String].with_capacity(2usize) else { return false }
    defer { (inout xs).free() }
    let _ = (inout xs).push("s0")
    let _ = (inout xs).push("s1")
    let _ = (inout xs).push("s2")
    let _ = (inout xs).push("s3")
    let _ = (inout xs).push("s4")
    var bx2 = AllocBox.new("effect-box") else { return false }
    defer { (inout bx2).free() }
    b.to_string() == "abcdef" && (xs.get(4usize) else "") == "s4" && (bx2.get() else "") == "effect-box"
  })
  eff_ok && !stats.has_leaks() && stats.peak_bytes > 0usize && stats.total_reallocs >= 1usize
}

/* ---- 6. Deep Composable DI Nesting (std.caps + Ask + State + Db + Auth + Alloc) ---- */

fn deep_service_op() Clock, Random, Logger, FileSystem, Environment, Console, Ask[String], State[Int], Db, Auth, Alloc -> String {
  let user = perform Auth.current_user()
  let tenant = ask.[String]()
  let seq = get_state.[Int]()
  set_state(seq + 1)
  let env_mode = match env_or("MODE", "dev") { .ok(v) { v } .err(_) { "err" } }
  let db_val = perform Db.fetch("greeting") else "default"
  let ts = perform Clock.monotonic_ns()
  let r = perform Random.next_u64()
  log_info("tenant={tenant} user={user} seq={seq} mode={env_mode} ts={ts}")
  let _ = perform FileSystem.write_bytes("/out.txt", "{db_val}:{user}".as_bytes())
  let _ = console_write_stdout_line("handled:{tenant}:{seq}")
  var buf = AllocBytes.from_str(tenant) else { return "oom" }
  defer { (inout buf).free() }
  let _ = (inout buf).append_str("/{user}/{db_val}/{env_mode}/{ts}/{r > 0u64}")
  buf.to_string()
}

fn test_deep_di_composition() -> Bool {
  let clk = FakeClock.new(1000000u64, 777u64)
  let cap = LogCapture.new()
  let fs = MemoryFs.new()
  let env = FakeEnv.new()
  let _ = env.set("MODE", "test")
  let con = FakeConsole.new(b"")
  var db_map: Map[String, String] = Map.empty()
  db_map.set("greeting", "welcome")
  let tracker = AllocTracker.new()

  /* Nest 11 independent dependency layers with ZERO explicit type annotations! */
  let (report, final_seq) = provide("acme", fn() {
    provide_state(10, fn() {
      provide_clock(clk, fn() {
        provide_random(42u64, fn() {
          provide_logger(cap, fn() {
            provide_fs(fs, fn() {
              provide_env(env, fn() {
                provide_console(con, fn() {
                  with_mem_db(db_map, fn() {
                    with_auth("alice", fn() {
                      with_alloc_tracker(tracker, fn() {
                        deep_service_op()
                      })
                    })
                  })
                })
              })
            })
          })
        })
      })
    })
  })
  tracker.assert_no_leaks()
  let file_ok = match fs.read("/out.txt") {
    .ok(bs) { String.from_bytes(bs) == "welcome:alice" }
    .err(_) { false }
  }
  let stdout_ok = String.from_bytes(con.stdout_bytes()) == "handled:acme:10\n"

  /* Shadowing / override test: inner handlers override outer and restore on exit */
  let clk2 = FakeClock.new(0u64, 999u64)
  let shadow_ok = provide("outer", fn() {
    with_fixed_clock(clk, fn() {
      let a = ask.[String]()
      let t1 = perform Clock.monotonic_ns()
      let (b, t2) = provide("inner", fn() {
        with_fixed_clock(clk2, fn() {
          (ask.[String](), perform Clock.monotonic_ns())
        })
      })
      let c = ask.[String]()
      let t3 = perform Clock.monotonic_ns()
      a == "outer" && b == "inner" && c == "outer" && t1 == 777u64 && t2 == 999u64 && t3 == 777u64
    })
  })

  /* Multi-effect with_mock_caps composed with Alloc + Ask + null logger override */
  let mock_plus_alloc = provide("combo", fn() {
    with_mock_caps(clk, 9u64, cap, fs, fn() {
      with_bump_alloc(2048usize, fn() {
        provide_null_logger(fn() { log_info("silenced") })
        var b = AllocBytes.from_str(ask.[String]()) else { return false }
        let _ = (inout b).append_str("-ok")
        b.to_string() == "combo-ok" && perform Clock.monotonic_ns() == 777u64
      })
    })
  })

  report == "acme/alice/welcome/test/777/true" &&
    final_seq == 11 &&
    cap.len() == 1usize &&
    file_ok &&
    stdout_ok &&
    shadow_ok &&
    mock_plus_alloc
}

/* ---- 7. End-to-End @forbid(unsafe) Service Example: Clock + Logger + Alloc ---- */

@derive(Debug, Eq)
enum AppError {
  empty_request
  oom(AllocError)
}

@derive(Debug, Eq)
struct Summary {
  count: USize
  total_bytes: USize
}

fn handle_request(req_id: String, ref items: List[String]) Clock, Logger, Alloc -> Result[String, AppError] {
  if items.is_empty() {
    return Result.err(AppError.empty_request)
  }
  let start_ns = perform Clock.monotonic_ns()
  log_info("req={req_id} start items={items.len()}")

  /* Allocation #1: growable list of uppercased/prefixed records */
  var records: AllocList[String] = match AllocList.[String].with_capacity(items.len()) {
    .ok(v) { v }
    .err(e) {
      log_error("req={req_id} oom records")
      return Result.err(AppError.oom(e))
    }
  }
  defer { (inout records).free() }

  /* Allocation #2: byte buffer assembling response payload */
  var payload = match AllocBytes.with_capacity(32usize) {
    .ok(b) { b }
    .err(e) {
      log_error("req={req_id} oom payload")
      return Result.err(AppError.oom(e))
    }
  }
  defer { (inout payload).free() }

  var total_bytes: USize = 0usize
  var i: USize = 0usize
  while i < items.len() {
    let entry = "{req_id}:{items[i]}"
    match (inout records).push(entry) {
      .ok(_) {}
      .err(e) { return Result.err(AppError.oom(e)) }
    }
    if i > 0usize {
      match (inout payload).push(44u8) {
        .ok(_) {}
        .err(e) { return Result.err(AppError.oom(e)) }
      }
    }
    match (inout payload).append_str(entry) {
      .ok(_) {}
      .err(e) { return Result.err(AppError.oom(e)) }
    }
    total_bytes += entry.len()
    i += 1usize
  }

  /* Allocation #3: boxed summary */
  var summary = match AllocBox.new(Summary(count: records.len(), total_bytes: total_bytes)) {
    .ok(b) { b }
    .err(e) {
      log_error("req={req_id} oom summary")
      return Result.err(AppError.oom(e))
    }
  }
  defer { (inout summary).free() }

  let s = summary.get() else Summary(count: 0usize, total_bytes: 0usize)
  let elapsed = perform Clock.monotonic_ns() - start_ns
  log_info("req={req_id} done count={s.count} bytes={s.total_bytes} elapsed_ns={elapsed}")
  Result.ok("{payload.to_string()}|n={s.count}|b={s.total_bytes}")
}

fn test_service_end_to_end() -> Bool {
  var items: List[String] = List.empty()
  items.push("alpha")
  items.push("beta")
  items.push("gamma-long-payload-to-force-buffer-growth")

  /* Mode 1: TrackingAllocator (AllocTracker) — 0 leaks + exact byte budget! */
  let clk1 = FakeClock.new(1000u64, 5000u64)
  let cap1 = LogCapture.new()
  let tr1 = AllocTracker.new()
  let res1 = with_fixed_clock(clk1, fn() {
    with_capture_logger(cap1, fn() {
      with_alloc_tracker(tr1, fn() {
        handle_request("r1", items)
      })
    })
  })
  tr1.assert_no_leaks()
  let expected = "r1:alpha,r1:beta,r1:gamma-long-payload-to-force-buffer-growth|n=3|b=59"
  let ok1 = match res1 { .ok(v) { v == expected } .err(_) { false } }
  if !ok1 || cap1.len() != 2usize || tr1.peak_bytes() == 0usize || tr1.total_allocs() < 3usize {
    return false
  }
  let exact_peak = tr1.peak_bytes()

  /* Mode 2: Exhaustive FailingAllocator fault injection at EVERY allocation k = 0..3! */
  var k: USize = 0usize
  while k < 4usize {
    let clk_f = FakeClock.new(0u64, 0u64)
    let cap_f = LogCapture.new()
    let fault = AllocFault.fail_after(k)
    let rf = with_fixed_clock(clk_f, fn() {
      with_capture_logger(cap_f, fn() {
        with_alloc_fault(fault, fn() {
          handle_request("rf", items)
        })
      })
    })
    /* Every partial failure MUST return AppError.oom(out_of_memory) AND leak ZERO blocks! */
    let got_oom = match rf {
      .err(ae) {
        match ae {
          .oom(e) { e == AllocError.out_of_memory }
          _ { false }
        }
      }
      .ok(_) { false }
    }
    if !got_oom || fault.live_allocs() != 0usize || fault.active_bytes() != 0usize {
      return false
    }
    k += 1usize
  }

  /* Mode 3: Byte budget boundary — (exact_peak - 1) fails with budget_exceeded, exact_peak + margin succeeds! */
  let clk_b = FakeClock.new(0u64, 0u64)
  let cap_b = LogCapture.new()
  let tight = with_fixed_clock(clk_b, fn() {
    with_capture_logger(cap_b, fn() {
      with_budget_alloc(exact_peak - 1usize, fn() {
        handle_request("rb", items)
      })
    })
  })
  let tight_err = match tight {
    .err(ae) {
      match ae {
        .oom(e) { e == AllocError.budget_exceeded }
        _ { false }
      }
    }
    .ok(_) { false }
  }
  if !tight_err { return false }

  let loose = with_fixed_clock(clk_b, fn() {
    with_capture_logger(cap_b, fn() {
      with_budget_alloc(exact_peak + 64usize, fn() {
        handle_request("r1", items)
      })
    })
  })
  let loose_ok = match loose { .ok(v) { v == expected } .err(_) { false } }
  if !loose_ok { return false }

  /* Mode 4: BumpAllocator (O(1) arena teardown!) + FixedBufferAllocator + SystemAllocator */
  let clk_a = FakeClock.new(0u64, 0u64)
  let cap_a = LogCapture.new()
  let res_bump = with_fixed_clock(clk_a, fn() {
    with_capture_logger(cap_a, fn() {
      with_bump_alloc(4096usize, fn() {
        handle_request("r1", items)
      })
    })
  })
  let res_fixed = with_fixed_clock(clk_a, fn() {
    with_capture_logger(cap_a, fn() {
      with_fixed_alloc(4096usize, fn() {
        handle_request("r1", items)
      })
    })
  })
  let res_sys = with_fixed_clock(clk_a, fn() {
    with_capture_logger(cap_a, fn() {
      with_system_alloc(fn() {
        handle_request("r1", items)
      })
    })
  })
  let ok_bump = match res_bump { .ok(v) { v == expected } .err(_) { false } }
  let ok_fixed = match res_fixed { .ok(v) { v == expected } .err(_) { false } }
  let ok_sys = match res_sys { .ok(v) { v == expected } .err(_) { false } }
  ok_bump && ok_fixed && ok_sys
}

test "explicit allocators and composable DI" {
  assert test_layout_and_system()
  assert test_bump_and_arena()
  assert test_fixed_and_stack()
  assert test_tracking_and_failing()
  assert test_containers_direct_and_effect()
  assert test_deep_di_composition()
  assert test_service_end_to_end()
}

fn main() io {
  assert test_layout_and_system()
  assert test_bump_and_arena()
  assert test_fixed_and_stack()
  assert test_tracking_and_failing()
  assert test_containers_direct_and_effect()
  assert test_deep_di_composition()
  assert test_service_end_to_end()
  assert heap_live_count() == 0
  println("di-alloc-all-ok")
}
"""

PROD_COMPOSED_SRC = r"""@forbid(unsafe)
@deny(unused_must_use)
module di_alloc_prod_test

use std.alloc (Alloc, AllocBytes, AllocError, with_system_alloc, with_bump_alloc)
use std.caps (Clock, Logger, with_system_clock, with_std_logger, log_info)
use std.log (LOG_INFO)
use std.io (println)
use std.rt (heap_live_count)

fn prod_job() Clock, Logger, Alloc -> Result[String, AllocError] {
  let ts = perform Clock.monotonic_ns()
  log_info("prod-job ts={ts}")
  var b = match AllocBytes.from_str("prod:") {
    .ok(v) { v }
    .err(e) { return Result.err(e) }
  }
  defer { (inout b).free() }
  match (inout b).append_str("ok") {
    .ok(_) {}
    .err(e) { return Result.err(e) }
  }
  Result.ok(b.to_string())
}

fn run_prod_checks() io -> Bool {
  let r1 = with_system_clock(fn() {
    with_std_logger("di-alloc-prod", LOG_INFO, fn() {
      with_system_alloc(fn() {
        prod_job()
      })
    })
  })
  let r2 = with_system_clock(fn() {
    with_std_logger("di-alloc-prod", LOG_INFO, fn() {
      with_bump_alloc(2048usize, fn() {
        prod_job()
      })
    })
  })
  let ok1 = match r1 { .ok(v) { v == "prod:ok" } .err(_) { false } }
  let ok2 = match r2 { .ok(v) { v == "prod:ok" } .err(_) { false } }
  ok1 && ok2
}

fn main() io {
  assert run_prod_checks()
  assert heap_live_count() == 0
  println("di-alloc-prod-ok")
}
"""


def main():
    global SWEAT
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--compiler", default=SWEAT)
    args = ap.parse_args()
    SWEAT = args.compiler

    if not os.path.exists(SWEAT):
        print(f"ERROR: compiler not found at {SWEAT}", file=sys.stderr)
        sys.exit(2)

    with tempfile.TemporaryDirectory(prefix="sweat-di-alloc-") as td:
        print("=== 1. Native x86-64: Explicit Allocators + Composable DI (--forbid-unsafe, --check-leaks) ===")
        rr, bpath, err = build_and_run(td, "di_alloc_core", CORE_SUITE_SRC, extra_build_flags=["--forbid-unsafe"])
        ph = run_cmd(["readelf", "-l", bpath]) if err is None else None
        static_pie = ph is not None and ph.returncode == 0 and "INTERP" not in ph.stdout and "GNU_STACK" in ph.stdout
        check(
            err is None and rr.stdout.strip() == "di-alloc-all-ok" and static_pie,
            "native x86-64 full suite (5 allocators, @realtime stack, containers, 11-layer DI, service E2E, 0 leaks)",
            err or f"out={rr.stdout!r}, static_pie={static_pie}",
        )

        core_path = os.path.join(td, "di_alloc_core.swt")
        lr = run_cmd([SWEAT, "test", core_path, "--check-leaks", "--forbid-unsafe", "--no-cache"], timeout=120)
        check(
            lr.returncode == 0,
            "sweat test --check-leaks --forbid-unsafe (0 leaks)",
            (lr.stdout + lr.stderr)[-600:],
        )

        print("\n=== 2. Composed Production Handlers (Clock + Logger + Alloc) ===")
        pr, _, perr = build_and_run(td, "di_alloc_prod", PROD_COMPOSED_SRC, extra_build_flags=["--forbid-unsafe"])
        check(
            perr is None and pr.stdout.strip() == "di-alloc-prod-ok" and "di-alloc-prod" in pr.stderr,
            "production handler nesting (with_system_clock + with_std_logger + with_system_alloc/with_bump_alloc)",
            perr or f"out={pr.stdout!r}, err={pr.stderr!r}",
        )

        print("\n=== 3. Static Effect & Safety Soundness (E0801 / E1801 / E1901) ===")
        expect_diag(
            td,
            "unhandled_alloc",
            """@forbid(unsafe)
module bad_alloc
use std.alloc (Alloc, AllocBytes)
fn bad() -> Unit {
  let _ = AllocBytes.with_capacity(16usize)
}
fn main() {}
""",
            "E0801",
            "Alloc",
        )
        expect_diag(
            td,
            "unhandled_nested_db",
            """@forbid(unsafe)
module bad_nested
use std.alloc (with_system_alloc, AllocBytes)
use std.caps (Clock, FakeClock, with_fixed_clock)
effect Db { fn ping() -> Int }
fn main() {
  let clk = FakeClock.new(0u64, 0u64)
  let _ = with_fixed_clock(clk, fn() {
    with_system_alloc(fn() {
      let _ = perform Clock.monotonic_ns()
      let _ = AllocBytes.with_capacity(8usize)
      perform Db.ping()
    })
  })
}
""",
            "E0801",
            "Db",
        )
        expect_diag(
            td,
            "forbid_unsafe_raw_ptr",
            """@forbid(unsafe)
module bad_raw
use std.alloc (AllocBlock)
fn bad(b: AllocBlock) -> RawPtr {
  b.as_ptr()
}
fn main() {}
""",
            "E1801",
        )
        expect_diag(
            td,
            "realtime_rejects_system_alloc",
            """module bad_rt
use std.alloc (SystemAllocator, Allocator, Layout)
@realtime
fn bad() -> Bool {
  var s = SystemAllocator.new()
  let l = Layout.bytes(16usize) else { return false }
  match (inout s).alloc(l) {
    .ok(b) { (inout s).dealloc(b); true }
    .err(_) { false }
  }
}
fn main() {}
""",
            "E1901",
        )

        print("\n=== 4. Cross-Target Parity (AArch64 QEMU & Wasm32 WASI) ===")
        a64_out = os.path.join(td, "di_alloc_core.a64")
        ba64 = run_cmd(
            [SWEAT, "build", core_path, "--target", "aarch64", "--forbid-unsafe", "--no-cache", "-o", a64_out, "--human"],
            timeout=90,
        )
        if ba64.returncode == 0 and QEMU_A64:
            ra64 = run_cmd([QEMU_A64, a64_out])
            check(
                ra64.returncode == 0 and ra64.stdout.strip() == "di-alloc-all-ok",
                "aarch64-linux full suite under QEMU (0 leaks)",
                f"rc={ra64.returncode}, out={ra64.stdout!r}, err={ra64.stderr!r}",
            )
        else:
            check(ba64.returncode == 0, "aarch64-linux compile", ba64.stderr.strip())

        wasm_out = os.path.join(td, "di_alloc_core.wasm")
        bw = run_cmd(
            [SWEAT, "build", core_path, "--target", "wasm32", "--forbid-unsafe", "--no-cache", "-o", wasm_out, "--human"],
            timeout=90,
        )
        if bw.returncode == 0 and NODE:
            rw = run_wasm_wasi(wasm_out)
            check(
                rw.returncode == 0 and rw.stdout.strip() == "di-alloc-all-ok",
                "wasm32-wasi full suite under Node WASI (0 leaks)",
                f"rc={rw.returncode}, out={rw.stdout!r}, err={rw.stderr!r}",
            )
        else:
            check(bw.returncode == 0, "wasm32-wasi compile", bw.stderr.strip())

        print("\n=== 5. Qualified `std.alloc.*` & Documented Guide Example ===")
        qual_src = """@forbid(unsafe)
module di_alloc_qualified
use std.io (println)
use std.rt (heap_live_count)

fn check_qual() -> Bool {
  var b = std.alloc.BumpAllocator.new(256usize)
  let lay = std.alloc.Layout.bytes(16usize) else { return false }
  let blk = std.alloc.with_bump_alloc_in(inout b, fn() {
    std.alloc.alloc_zeroed_block(lay)
  })
  match blk {
    .ok(x) { x.size() == 16usize && b.used() == 16usize }
    .err(_) { false }
  }
}

fn main() io {
  assert check_qual()
  assert heap_live_count() == 0
  println("qual-ok")
}
"""
        qr, _, qerr = build_and_run(td, "di_alloc_qualified", qual_src, extra_build_flags=["--forbid-unsafe"])
        check(
            qerr is None and qr.stdout.strip() == "qual-ok",
            "qualified `std.alloc.*` without `use` declaration (--forbid-unsafe, 0 leaks)",
            qerr or f"out={qr.stdout!r}",
        )

        print("\n=== 6. Zero-Overhead Invariant (examples/hello --strip) ===")
        hello_dir = os.path.join(ROOT, "examples", "hello")
        if os.path.exists(hello_dir):
            h_x64 = os.path.join(td, "hello_x64")
            bx = run_cmd([SWEAT, "build", hello_dir, "--release", "--strip", "--no-cache", "-o", h_x64, "--human"])
            sz_x64 = os.path.getsize(h_x64) if bx.returncode == 0 and os.path.exists(h_x64) else -1
            check(bx.returncode == 0 and sz_x64 == 840, f"examples/hello --strip x86-64 == 840 B (got {sz_x64} B)", bx.stderr.strip())

            h_a64 = os.path.join(td, "hello_a64")
            ba = run_cmd([SWEAT, "build", hello_dir, "--target", "aarch64", "--release", "--strip", "--no-cache", "-o", h_a64, "--human"])
            sz_a64 = os.path.getsize(h_a64) if ba.returncode == 0 and os.path.exists(h_a64) else -1
            check(ba.returncode == 0 and sz_a64 == 792, f"examples/hello --strip aarch64 == 792 B (got {sz_a64} B)", ba.stderr.strip())

    print(f"\nSummary: {PASS} passed, {FAIL} failed")
    sys.exit(0 if FAIL == 0 else 1)


if __name__ == "__main__":
    main()
