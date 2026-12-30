#!/usr/bin/env python3
"""Tests for:
  1. CRITICAL @forbid(unsafe) AllocBlock UAF / double-free static rejection (E1044)
     + runtime generational/owner invalidation on rollback, reset, Drop, cross-allocator.
  2. Blood/Vale-inspired 128-bit Generational References (std.gen):
     GenRef[T], GenArena[T], @realtime FixedGenArena[T, B], ABA/retirement/cross-arena
     safety, and std.caps.StaleRef algebraic effect recovery & abort.
  3. Unboxed POD specialization in Deque[T], LruCache[K, V], AllocList[T], AllocBox[T]:
     50%+ slot-size and real OS RSS (VmHWM) drop vs boxed Option[T], plus cross-target
     parity (x86-64, AArch64 QEMU, Wasm32 Node WASI) and 0 memory leaks.
"""
import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_COMPILER = str(ROOT / "build" / "sweat-stage2")

passed = 0
failed = 0


def check(cond: bool, label: str, detail: str = "") -> None:
    global passed, failed
    if cond:
        passed += 1
        print(f"  [PASS] {label}")
    else:
        failed += 1
        print(f"  [FAIL] {label}" + (f": {detail}" if detail else ""))


def run_cmd(cmd, cwd=None, timeout=60):
    return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=timeout)


def expect_diag(compiler: str, td: Path, name: str, src: str, expected_code: str):
    p = td / f"{name}.swt"
    p.write_text(src)
    r = run_cmd([compiler, "check", str(p), "--json", "--no-cache"])
    out = (r.stdout or "") + "\n" + (r.stderr or "")
    codes = []
    for line in out.splitlines():
        line = line.strip()
        if line.startswith("{"):
            try:
                codes.append(json.loads(line).get("code", ""))
            except json.JSONDecodeError:
                pass
    check(
        r.returncode != 0 and expected_code in codes,
        f"static diag {name} -> {expected_code}",
        f"rc={r.returncode} codes={codes} out={out[:400]!r}",
    )


CORE_GEN_UAF_SRC = r"""@forbid(unsafe)
@deny(unused_must_use)
module gen_arena_uaf_test

use std.alloc (
  Layout, AllocError, AllocBlock, Allocator,
  SystemAllocator, BumpAllocator, FixedBufferAllocator, StackBufferAllocator,
  AllocBytes, AllocList, AllocBox,
  alloc_bytes_from_str, alloc_bytes_free,
  alloc_list_with_capacity, alloc_list_push, alloc_list_free,
  alloc_box_new, alloc_box_into_inner, alloc_box_free
)
use std.gen (GenRef, GenArena, FixedGenArena, gen_with_mut)
use std.caps (StaleRef, with_stale_ref_default, with_stale_ref_counter)
use std.collections (Deque, LruCache)
use std.rt (heap_alloc_count, to_usize, to_int)

struct Record {
  id: Int
  name: String
}

fn bump_escape_block() -> AllocBlock {
  var bump = BumpAllocator.new(256usize)
  let lay = Layout.bytes(32usize) else { return AllocBlock.zero_sized() }
  let blk = (inout bump).alloc_zeroed(lay) else { return AllocBlock.zero_sized() }
  let _ = blk.write_u8(0usize, 0x5Au8)
  blk
}

fn fixed_escape_block() -> AllocBlock {
  var fixed = FixedBufferAllocator.new(256usize)
  let lay = Layout.bytes(32usize) else { return AllocBlock.zero_sized() }
  let blk = (inout fixed).alloc_zeroed(lay) else { return AllocBlock.zero_sized() }
  let _ = blk.write_u8(0usize, 0xA5u8)
  blk
}

fn stack_escape_block() -> AllocBlock {
  var st = StackBufferAllocator.[[U8; 256]].new()
  let lay = Layout.bytes(32usize) else { return AllocBlock.zero_sized() }
  let blk = (inout st).alloc_zeroed(lay) else { return AllocBlock.zero_sized() }
  let _ = blk.write_u8(0usize, 0x77u8)
  blk
}

fn stack_clobber_frame(depth: Int) -> Int {
  var pad: [U8; 256] = [0xCCu8; 256]
  if depth <= 0 { return to_int(pad[0usize]) }
  stack_clobber_frame(depth - 1) + to_int(pad[1usize])
}

fn test_alloc_block_runtime_uaf() -> Bool {
  /* 1. BumpAllocator rollback invalidates previously issued AllocBlock */
  var bump = BumpAllocator.new(512usize)
  let mark = bump.checkpoint()
  let l32 = Layout.bytes(32usize) else { return false }
  let l64 = Layout.bytes(64usize) else { return false }
  let b1 = (inout bump).alloc_zeroed(l32) else { return false }
  if !b1.is_valid() || !b1.write_u8(0usize, 77u8) { return false }
  if (b1.read_u8(0usize) else 0u8) != 77u8 { return false }
  let copied = b1.to_bytes()
  if copied.len() != 32usize || copied[0usize] != 77u8 { return false }

  if !bump.rollback(mark) { return false }
  if b1.is_valid() { return false }
  if b1.read_u8(0usize).is_some() { return false }
  if b1.write_u8(0usize, 99u8) { return false }
  if !b1.to_bytes().is_empty() { return false }
  let stale_realloc = match (inout bump).realloc(b1, l64) {
    .err(e) { e == AllocError.stale_block }
    .ok(_) { false }
  }
  if !stale_realloc { return false }

  /* 2. BumpAllocator reset invalidates live AllocBlock */
  let b2 = (inout bump).alloc_zeroed(l32) else { return false }
  if !b2.is_valid() { return false }
  bump.reset()
  if b2.is_valid() || b2.read_u8(0usize).is_some() || b2.write_u8(0usize, 1u8) { return false }

  /* 3. Cross-allocator protection: BumpAllocator block passed to SystemAllocator fails safely */
  let b3 = (inout bump).alloc_zeroed(l32) else { return false }
  var sys = SystemAllocator.new()
  let cross_err = match (inout sys).realloc(b3, l64) {
    .err(e) { e == AllocError.stale_block }
    .ok(_) { false }
  }
  if !cross_err { return false }

  /* 4. Dropping BumpAllocator, FixedBufferAllocator, or StackBufferAllocator invalidates escaped AllocBlock */
  let esc_bump = bump_escape_block()
  if esc_bump.is_valid() || esc_bump.read_u8(0usize).is_some() || esc_bump.write_u8(0usize, 1u8) {
    return false
  }
  let esc_fixed = fixed_escape_block()
  if esc_fixed.is_valid() || esc_fixed.read_u8(0usize).is_some() || esc_fixed.write_u8(0usize, 1u8) {
    return false
  }
  let esc_stack = stack_escape_block()
  let _ = stack_clobber_frame(2)
  if esc_stack.is_valid() || esc_stack.read_u8(0usize).is_some() || esc_stack.write_u8(0usize, 1u8) {
    return false
  }

  /* 4b. StackBufferAllocator local reset & drop invalidation */
  var st_loc = StackBufferAllocator.[[U8; 256]].new()
  let sb = (inout st_loc).alloc_zeroed(l32) else { return false }
  if !sb.is_valid() || !sb.write_u8(0usize, 0x33u8) { return false }
  st_loc.reset()
  if sb.is_valid() || sb.read_u8(0usize).is_some() || sb.write_u8(0usize, 1u8) { return false }
  st_loc.invalidate()

  /* 5. FixedBufferAllocator rollback/reset invalidation */
  var fx = FixedBufferAllocator.new(256usize)
  let fmark = fx.checkpoint()
  let fb = (inout fx).alloc_zeroed(l32) else { return false }
  if !fb.is_valid() { return false }
  if !fx.rollback(fmark) { return false }
  if fb.is_valid() || fb.read_u8(0usize).is_some() { return false }

  /* 6. AllocBytes bulk to_bytes() roundtrip */
  var ab = alloc_bytes_from_str(inout sys, "bulk-copy-bytes-check") else { return false }
  let s_back = ab.to_string()
  alloc_bytes_free(inout ab, inout sys)
  if s_back != "bulk-copy-bytes-check" { return false }

  /* 7. Full 4096-slot epoch table saturation: fails closed, NEVER evicts or clobbers live slots */
  var live: List[BumpAllocator] = List.with_capacity(4096usize)
  var a0 = BumpAllocator.try_new(64usize) else { return false }
  let b0 = (inout a0).alloc_zeroed(l32) else { return false }
  if !b0.is_valid() || !b0.write_u8(0usize, 0x42u8) { return false }
  var filled: USize = 1usize
  while filled < 4100usize {
    match BumpAllocator.try_new(64usize) {
      .ok(ba) {
        (inout live).push(ba)
        filled += 1usize
      }
      .err(e) {
        if e != AllocError.out_of_memory { return false }
        break
      }
    }
  }
  /* Must saturate cleanly without evicting a0 or b0 */
  if !b0.is_valid() || (b0.read_u8(0usize) else 0u8) != 0x42u8 { return false }
  /* Additional BumpAllocator.try_new & StackBufferAllocator.alloc must fail closed */
  let extra_bump_oom = match BumpAllocator.try_new(64usize) {
    .err(e) { e == AllocError.out_of_memory }
    .ok(_) { false }
  }
  if !extra_bump_oom { return false }
  var extra_stack = StackBufferAllocator.[[U8; 64]].new()
  let extra_stack_oom = match (inout extra_stack).alloc(l32) {
    .err(e) { e == AllocError.out_of_memory }
    .ok(_) { false }
  }
  extra_stack.reset()
  if !extra_stack_oom || !b0.is_valid() || (b0.read_u8(0usize) else 0u8) != 0x42u8 { return false }
  /* Dropping one live allocator releases its slot via CAS so a new allocator immediately succeeds */
  let _ = (inout live).pop()
  var recycled = BumpAllocator.try_new(64usize) else { return false }
  let brec = (inout recycled).alloc_zeroed(l32) else { return false }
  if !brec.is_valid() || !b0.is_valid() { return false }
  /* Resetting a0 invalidates b0 without touching recycled's slot */
  a0.reset()
  if b0.is_valid() || !brec.is_valid() { return false }
  true
}

@realtime
fn realtime_fixed_gen_arena_work() -> Int {
  var a = FixedGenArena.[Int, [U8; 4]].new()
  var b = FixedGenArena.[Int, [U8; 4]].new()
  let r0 = (inout a).insert(10) else { return -10 }
  let r1 = (inout a).insert(20) else { return -11 }
  let r2 = (inout a).insert(30) else { return -12 }
  let r3 = (inout a).insert(40) else { return -13 }
  if !a.is_full() || (inout a).insert(50).is_some() { return -14 }

  /* Cross-arena check */
  if b.contains(r0) || b.get(r0).is_some() { return -15 }

  /* ABA safety: remove r1, reinsert reuses slot with bumped gen */
  let popped = (inout a).remove(r1) else { return -16 }
  if popped != 20 || a.contains(r1) || a.get(r1).is_some() { return -17 }
  let r1_new = (inout a).insert(200) else { return -18 }
  if r1_new.slot != r1.slot || r1_new.gen != r1.gen + 1u32 { return -19 }
  if a.get(r1).is_some() { return -20 }
  if (a.get(r1_new) else 0) != 200 { return -21 }

  /* set & clear invalidation */
  if !(inout a).set(r2, 300) { return -22 }
  let sum = (a.get(r0) else 0) + (a.get(r1_new) else 0) + (a.get(r2) else 0) + (a.get(r3) else 0)
  (inout a).clear()
  if a.len() != 0usize || a.contains(r0) || a.contains(r1_new) || a.contains(r2) || a.contains(r3) {
    return -23
  }
  sum
}

fn test_gen_arena_full() -> Bool {
  /* 1. Exact 128-bit GenRef size + Eq + Hash (Map key) */
  if @size_of(GenRef[Int]) != 16 { return false }
  if !GenRef.[Int].nil().is_nil() { return false }

  var a1 = GenArena.[Record].with_capacity(8usize)
  var a2 = GenArena.[Record].new()
  if a1.arena_tag() == a2.arena_tag() { return false }

  let r1 = (inout a1).insert(Record(id: 1, name: "alpha"))
  let r2 = (inout a1).insert(Record(id: 2, name: "beta"))
  if r1.is_nil() || r1 == r2 || a1.len() != 2usize { return false }

  var labels: Map[GenRef[Record], String] = Map.empty()
  (inout labels).set(r1, "first")
  (inout labels).set(r2, "second")
  if (labels.get(r1) else "") != "first" || (labels.get(r2) else "") != "second" { return false }

  /* Cross-arena rejection */
  if a2.contains(r1) || a2.get(r1).is_some() || (inout a2).remove(r1).is_some() { return false }

  /* gen_with_mut & with_mut */
  let prev_id = gen_with_mut(inout a1, r1, fn(rec: Record) -> (Record, Int) {
    (Record(id: rec.id + 100, name: rec.name + "-mut"), rec.id)
  }) else { return false }
  if prev_id != 1 { return false }
  let g1 = a1.get(r1) else { return false }
  if g1.id != 101 || g1.name != "alpha-mut" { return false }

  if !(inout a1).with_mut(r2, fn(rec: Record) -> Record {
    Record(id: rec.id * 10, name: rec.name + "-upd")
  }) { return false }
  let g2 = a1.get(r2) else { return false }
  if g2.id != 20 || g2.name != "beta-upd" { return false }

  /* Remove & ABA protection */
  let rem1 = (inout a1).remove(r1) else { return false }
  if rem1.name != "alpha-mut" || a1.contains(r1) || a1.get(r1).is_some() { return false }
  let r1_reused = (inout a1).insert(Record(id: 3, name: "gamma"))
  if r1_reused.slot != r1.slot || r1_reused.gen != r1.gen + 1u32 { return false }
  if a1.get(r1).is_some() { return false }
  if (a1.get(r1_reused) else Record(id: 0, name: "")).name != "gamma" { return false }

  /* Slot retirement at u32::MAX (prevents ABA wrap-around permanently) */
  let r_max = (inout a1).set_slot_max_gen_for_test(r1_reused) else { return false }
  let _ = (inout a1).remove(r_max)
  if a1.retired_count() != 1usize { return false }
  let r_fresh = (inout a1).insert(Record(id: 4, name: "delta"))
  if r_fresh.slot == r_max.slot { return false }

  /* Blood-style StaleRef effect: lexical handle on outer resource arena,
     non-resuming abort handler, AND with_stale_ref_counter with local arena */
  var c0: USize = 0usize
  let live_ok = handle {
    match a1.get_or_stale(r_fresh) {
      .some(v) { v.name == "delta" }
      .none { false }
    }
  } with StaleRef {
    fn stale(_tag, _slot, _expected, _actual, resume) {
      c0 += 1usize
      resume(())
    }
  }
  if !live_ok || c0 != 0usize { return false }

  var c1: USize = 0usize
  let stale_none = handle {
    let x = a1.get_or_stale(r1)
    let y = a2.get_or_stale(r_fresh)
    x.is_none() && y.is_none()
  } with StaleRef {
    fn stale(_tag, _slot, _expected, _actual, resume) {
      c1 += 1usize
      resume(())
    }
  }
  if !stale_none || c1 != 2usize { return false }

  let (local_none, local_cnt) = with_stale_ref_counter(fn() {
    var la = GenArena.[Int].new()
    let lr = (inout la).insert(99)
    let _ = (inout la).remove(lr)
    let got = la.get_or_stale(lr)
    got.is_none()
  })
  if !local_none || local_cnt != 1usize { return false }

  let default_none = with_stale_ref_default(fn() {
    var la = GenArena.[Int].new()
    let lr = (inout la).insert(7)
    let _ = (inout la).remove(lr)
    let got = la.get_or_stale(lr)
    got.is_none()
  })
  if !default_none { return false }

  let aborted_code = handle {
    let _ = a1.get_or_stale(r1)
    0
  } with StaleRef {
    fn stale(tag, slot, expected, actual, _resume) {
      if tag == a1.arena_tag() && slot == r1.slot && expected == 1u32 && actual == 0u32 { 777 } else { -1 }
    }
  }
  if aborted_code != 777 { return false }

  /* @realtime FixedGenArena performs ZERO heap allocations! */
  let h0 = heap_alloc_count()
  let rt_sum = realtime_fixed_gen_arena_work()
  let h1 = heap_alloc_count()
  if rt_sum != 550 || h0 != h1 { return false }

  (inout a1).clear()
  a1.is_empty() && !a1.contains(r_fresh)
}

fn test_pod_unboxing_and_sizes() -> Bool {
  /* 1. Deque[Int] slot == 8 B (50% of 16 B Option[Int]); Deque[U8] == 1 B */
  if Deque.[Int].slot_bytes() != 8usize { return false }
  if Deque.[U8].slot_bytes() != 1usize { return false }
  if Deque.[U32].slot_bytes() != 4usize { return false }

  var dq: Deque[Int] = Deque.with_capacity(64usize)
  var i = 0
  while i < 200 {
    (inout dq).push_back(i)
    i += 1
  }
  if dq.len() != 200usize { return false }
  if (dq.pop_front() else -1) != 0 || (dq.pop_back() else -1) != 199 { return false }
  (inout dq).push_front(999)
  if (dq.front() else -1) != 999 { return false }
  (inout dq).clear()
  if !dq.is_empty() { return false }

  /* 2. LruCache[Int, Int] entry slot == 16 B (50% of 32 B Option[Int]+Option[Int]) */
  if LruCache.[Int, Int].entry_slot_bytes() != 16usize { return false }
  var lru: LruCache[Int, Int] = LruCache.new(4usize)
  let _ = (inout lru).put(1, 10)
  let _ = (inout lru).put(2, 20)
  let _ = (inout lru).put(3, 30)
  let _ = (inout lru).put(4, 40)
  if ((inout lru).get(1) else 0) != 10 { return false }
  let _ = (inout lru).put(5, 50)
  /* Key 2 was LRU and evicted */
  if lru.contains_key(2) || !lru.contains_key(1) || (lru.peek(5) else 0) != 50 { return false }
  if ((inout lru).remove(3) else 0) != 30 { return false }

  /* 3. AllocList[Int] exact backing bytes == cap * 8 (50% of Option[Int] cap * 16) */
  var sys = SystemAllocator.new()
  var xs = alloc_list_with_capacity.[Int, SystemAllocator](inout sys, 1024usize) else { return false }
  if xs.backing_bytes() != 8192usize {
    alloc_list_free(inout xs, inout sys)
    return false
  }
  var k = 0
  while k < 1024 {
    let _ = alloc_list_push(inout xs, inout sys, k * 3)
    k += 1
  }
  if (xs.get(100usize) else -1) != 300 || (xs.pop() else -1) != 3069 {
    alloc_list_free(inout xs, inout sys)
    return false
  }
  (inout xs).clear()
  if !xs.is_empty() {
    alloc_list_free(inout xs, inout sys)
    return false
  }
  alloc_list_free(inout xs, inout sys)

  /* 4. AllocBox[Int] POD unboxing */
  var bx = alloc_box_new(inout sys, 12345) else { return false }
  let got = bx.get() else { return false }
  let taken = alloc_box_into_inner(inout bx, inout sys) else { return false }
  alloc_box_free(inout bx, inout sys)
  got == 12345 && taken == 12345
}

fn main() io -> Unit {
  if !test_alloc_block_runtime_uaf() {
    std.io.eprintln("FAIL: test_alloc_block_runtime_uaf")
    std.rt.exit(1i32)
  }
  if !test_gen_arena_full() {
    std.io.eprintln("FAIL: test_gen_arena_full")
    std.rt.exit(2i32)
  }
  if !test_pod_unboxing_and_sizes() {
    std.io.eprintln("FAIL: test_pod_unboxing_and_sizes")
    std.rt.exit(3i32)
  }
  std.io.println("GEN_ARENA_UAF_OK")
}
"""


RSS_BENCH_TEMPLATE = r"""@forbid(unsafe)
module rss_bench

use std.collections (Deque)
use std.alloc (SystemAllocator, alloc_list_with_capacity, alloc_list_push, alloc_list_free)
use std.fs (read_to_string)

fn read_vmhwm_kb() io -> String {
  let status = read_to_string("/proc/self/status") else { return "0" }
  for line in status.split("\n") {
    if line.starts_with("VmHWM:") {
      return line
    }
  }
  "VmHWM: 0 kB"
}

fn main() io -> Unit {
  let n: USize = 524288usize
  var dq: Deque[__ELEM_TY__] = Deque.with_capacity(n)
  var sys = SystemAllocator.new()
  var al = alloc_list_with_capacity.[__ELEM_TY__, SystemAllocator](inout sys, n) else { return }
  var i: USize = 0usize
  while i < n {
    (inout dq).push_back(__MAKE_VAL__)
    let _ = alloc_list_push(inout al, inout sys, __MAKE_VAL__)
    i += 1usize
  }
  let hwm = read_vmhwm_kb()
  let dlen = dq.len()
  let albytes = al.backing_bytes()
  alloc_list_free(inout al, inout sys)
  std.io.println("LEN={dlen} AL_BYTES={albytes} {hwm}")
}
"""


def parse_vmhwm_kb(out: str) -> int:
    for tok in out.split():
        if tok.isdigit():
            pass
    idx = out.find("VmHWM:")
    if idx < 0:
        return 0
    parts = out[idx:].split()
    return int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", default=DEFAULT_COMPILER)
    args = ap.parse_args()
    compiler = args.compiler

    with tempfile.TemporaryDirectory(prefix="sweat-gen-uaf-") as tmp:
        td = Path(tmp)

        print("=== 1. Static @forbid(unsafe) AllocBlock UAF / Double-Free Rejection (E1044) ===")
        expect_diag(
            compiler,
            td,
            "uaf_read_after_dealloc",
            """@forbid(unsafe)
module bad_uaf
use std.alloc (SystemAllocator, Allocator, Layout)
fn main() -> Unit {
  var sys = SystemAllocator.new()
  let lay = Layout.bytes(32usize) else { return }
  let blk = (inout sys).alloc(lay) else { return }
  (inout sys).dealloc(blk)
  let _ = blk.read_u8(0usize)
}
""",
            "E1044",
        )
        expect_diag(
            compiler,
            td,
            "double_free_alloc_block",
            """@forbid(unsafe)
module bad_df
use std.alloc (SystemAllocator, Allocator, Layout)
fn main() -> Unit {
  var sys = SystemAllocator.new()
  let lay = Layout.bytes(32usize) else { return }
  let blk = (inout sys).alloc(lay) else { return }
  (inout sys).dealloc(blk)
  (inout sys).dealloc(blk)
}
""",
            "E1044",
        )
        expect_diag(
            compiler,
            td,
            "copy_alloc_block_alias",
            """@forbid(unsafe)
module bad_copy
use std.alloc (SystemAllocator, Allocator, Layout)
fn main() -> Unit {
  var sys = SystemAllocator.new()
  let lay = Layout.bytes(32usize) else { return }
  let b1 = (inout sys).alloc(lay) else { return }
  let b2 = b1
  (inout sys).dealloc(b1)
  (inout sys).dealloc(b2)
}
""",
            "E1044",
        )
        expect_diag(
            compiler,
            td,
            "copy_gen_arena_resource",
            """@forbid(unsafe)
module bad_gen_copy
use std.gen (GenArena)
fn main() -> Unit {
  var a = GenArena.[Int].new()
  let _ = (inout a).insert(1)
  let b = a
  let _ = a.len()
  let _ = b.len()
}
""",
            "E1044",
        )
        expect_diag(
            compiler,
            td,
            "copy_stack_buffer_allocator",
            """@forbid(unsafe)
module bad_stack_copy
use std.alloc (StackBufferAllocator)
fn main() -> Unit {
  var s1 = StackBufferAllocator.[[U8; 64]].new()
  let s2 = s1
  let _ = s1.used()
  let _ = s2.used()
}
""",
            "E1044",
        )

        print("\n=== 2. Native x86-64: Runtime UAF + GenArena + @realtime FixedGenArena + POD Unboxing (0 leaks) ===")
        core_src = td / "gen_uaf_core.swt"
        core_src.write_text(CORE_GEN_UAF_SRC)
        exe_x64 = td / "gen_uaf_x64"
        r = run_cmd([compiler, "build", str(core_src), "--release", "--forbid-unsafe", "--check-leaks", "--no-cache", "-o", str(exe_x64)])
        check(r.returncode == 0, "compile native x86-64 --forbid-unsafe --check-leaks", r.stderr[:400])
        if r.returncode == 0:
            rr = run_cmd([str(exe_x64)])
            check(
                rr.returncode == 0 and "GEN_ARENA_UAF_OK" in rr.stdout,
                "run native x86-64 core suite (0 leaks)",
                f"rc={rr.returncode} out={rr.stdout!r} err={rr.stderr!r}",
            )

        print("\n=== 3. Measured 50% RSS / Backing-Memory Drop on POD Deque[Int] & AllocList[Int] ===")
        unboxed_src = td / "rss_unboxed.swt"
        boxed_src = td / "rss_boxed.swt"
        unboxed_src.write_text(RSS_BENCH_TEMPLATE.replace("__ELEM_TY__", "Int").replace("__MAKE_VAL__", "42"))
        boxed_src.write_text(RSS_BENCH_TEMPLATE.replace("__ELEM_TY__", "Option[Int]").replace("__MAKE_VAL__", "Option.some(42)"))
        unboxed_exe = td / "rss_unboxed"
        boxed_exe = td / "rss_boxed"
        ru = run_cmd([compiler, "build", str(unboxed_src), "--release", "--no-cache", "-o", str(unboxed_exe)])
        rb = run_cmd([compiler, "build", str(boxed_src), "--release", "--no-cache", "-o", str(boxed_exe)])
        check(ru.returncode == 0 and rb.returncode == 0, "compile POD vs boxed RSS benchmark", ru.stderr + rb.stderr)
        if ru.returncode == 0 and rb.returncode == 0:
            ou = run_cmd([str(unboxed_exe)]).stdout.strip()
            ob = run_cmd([str(boxed_exe)]).stdout.strip()
            hwm_u = parse_vmhwm_kb(ou)
            hwm_b = parse_vmhwm_kb(ob)
            ratio = (hwm_b / hwm_u) if hwm_u > 0 else 0.0
            check(
                "AL_BYTES=4194304" in ou and hwm_u > 0 and hwm_b > 0 and ratio >= 1.8,
                f"POD Deque[Int]+AllocList[Int] RSS drop ({hwm_u} KiB vs {hwm_b} KiB = {ratio:.2f}x; exact 8 B/elem backing)",
                f"unboxed={ou!r}, boxed={ob!r}",
            )

        print("\n=== 4. Cross-Target Parity (AArch64 QEMU & Wasm32 Node WASI) ===")
        exe_a64 = td / "gen_uaf_a64"
        ra = run_cmd([compiler, "build", str(core_src), "--target", "aarch64-linux", "--release", "--forbid-unsafe", "--check-leaks", "--no-cache", "-o", str(exe_a64)])
        check(ra.returncode == 0, "compile aarch64-linux", ra.stderr[:400])
        if ra.returncode == 0 and shutil.which("qemu-aarch64-static"):
            qa = run_cmd(["qemu-aarch64-static", str(exe_a64)])
            check(qa.returncode == 0 and "GEN_ARENA_UAF_OK" in qa.stdout, "run aarch64-linux under QEMU (0 leaks)", qa.stderr[:300])

        exe_wasm = td / "gen_uaf.wasm"
        rw = run_cmd([compiler, "build", str(core_src), "--target", "wasm32", "--release", "--forbid-unsafe", "--no-cache", "-o", str(exe_wasm)])
        check(rw.returncode == 0, "compile wasm32", rw.stderr[:400])
        if rw.returncode == 0 and shutil.which("node"):
            runner = td / "run_wasi.mjs"
            runner.write_text(
                "import fs from 'node:fs'; import { WASI } from 'node:wasi';\n"
                "const wasi = new WASI({ version: 'preview1', args: ['test'], env: {} });\n"
                "const mod = await WebAssembly.compile(fs.readFileSync(process.argv[2]));\n"
                "const inst = await WebAssembly.instantiate(mod, wasi.getImportObject());\n"
                "wasi.start(inst);\n"
            )
            nw = run_cmd(["node", str(runner), str(exe_wasm)])
            check(nw.returncode == 0 and "GEN_ARENA_UAF_OK" in nw.stdout, "run wasm32 under Node WASI", nw.stderr[:300])

    print(f"\nSummary (test_gen_arena_uaf): {passed} passed, {failed} failed")
    sys.exit(0 if failed == 0 else 1)


if __name__ == "__main__":
    main()
