#!/usr/bin/env python3
"""
Phase-2 Runtime Performance, Minimum-Memory Allocator, Word-Wide Hash,
AArch64 Allocator Parity, and Image SIMD Verification & Benchmark Suite.

Verifies:
  1. 4 KiB Slab Class (class 8) & Page-Boundary-Safe List/Bytes Growth:
     - 2048 x 4096 B live buffers stay well under 12 MiB VmRSS (vs >16.4 MiB with
       the old 4096+16 -> 8192 B 2-page cliff), zero overlap, dirty reuse zeroing,
       and `heap_live_count() == 0`.
     - 1024 Bytes + 512 List[Int] buffers growing past 4 KiB / 8 KiB / 16 KiB stay
       page-boundary-safe, with `_SW_alloc_raw` skip-zero paths (String concat,
       CoW detach, List push/reserve/filled) verified leak-free and stale-free
       under normal and `--check-leaks` builds.
  2. AArch64 Allocator Parity (`--target aarch64-linux` via `qemu-aarch64-static`):
     - Single-threaded O(1) CLZ slab classes (0..8 incl. 4096 B), multi-class
       mapping bins, page-0 `.bss` `first_slab`, `_SW_alloc_raw`, page-safe growth.
     - Multi-threaded 4x4 producer-consumer stress across 16..8192 B exercising
       `TPIDR_EL0` TLS slab cache, half-drain, batch-take, thread-exit release,
       and `_SW_alloc_flush` with exact `heap_live_count() == 0`.
  3. Deterministic 8-Byte Word-Wide `_SW_hash_bytes`:
     - Exact 64-bit hash match across x86-64 `--release`, AArch64 `--release`,
       and the Python reference formula for every length 0..65, 127..131, 255..257,
       1024, and 4096 (testing 0/1/2/3/4/5/6/7-byte tails and word loops), plus
       throughput measurement (MB/s).
  4. `std.image` Pixel SIMD (`box_blur`, `gaussian_blur`, `blit`, `blit_blend(.SrcOver)`):
     - 100% bit-exact checksum parity across x86-64 `--release` (AVX2/SSE2),
       x86-64 `--release --no-simd` (scalar), and AArch64 `--release` (NEON via QEMU)
       covering opaque, transparent, semi-transparent (all alphas 0..255), odd widths,
       clipping, varying alpha channels in blur, and radii 1/2/5/17/64, with 0 leaks.
     - Latency & speedup benchmark for 512x512 `box_blur(5)` and 512x512 `blit`
       comparing `--release` (AVX2/SSE2) vs `--release --no-simd`.
  5. Binary Size & ELF Security Invariants:
     - `examples/hello --release --strip --no-cache` == 840 B (x86-64) / 792 B (AArch64),
       0 PT_INTERP, 0 RWX, NX PT_GNU_STACK.
"""

import argparse
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
from elf_checks import assert_zero_libc_pie

PASS = 0
FAIL = 0


def check(cond: bool, name: str, detail: str = "") -> None:
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  [PASS] {name}")
    else:
        FAIL += 1
        print(f"  [FAIL] {name}")
        if detail:
            print(f"         {detail}")


def find_qemu_aarch64() -> str:
    for cand in ("qemu-aarch64-static", "qemu-aarch64"):
        p = shutil.which(cand)
        if p:
            return p
    return ""


def compile_src(compiler: str, src_path: Path, out_path: Path, extra_flags=None):
    cmd = [compiler, "build", str(src_path), "--no-cache", "-o", str(out_path)]
    if extra_flags:
        cmd.extend(extra_flags)
    res = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True, timeout=180)
    return res.returncode == 0, res.stdout + res.stderr


def run_cmd(cmd, timeout=180):
    res = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True, timeout=timeout)
    return res.returncode == 0, res.stdout, res.stderr


def ref_hash_bytes(data: bytes) -> int:
    """Exact reference for deterministic 8-byte word-wide _SW_hash_bytes."""
    mask = (1 << 64) - 1
    h = 0xa0761d6478bd642f ^ len(data)
    mult1 = 0xe7037ed1a0b428db
    mult2 = 0x94d049bb133111eb
    n = len(data)
    i = 0
    while n - i >= 8:
        w = struct.unpack_from("<Q", data, i)[0]
        h = ((h ^ w) * mult1) & mask
        h ^= (h >> 27)
        i += 8
    rem = n - i
    if rem != 0:
        tail = 0
        if rem >= 4:
            tail = struct.unpack_from("<I", data, i)[0]
            i += 4
            rem -= 4
            shift = 32
        else:
            shift = 0
        if rem >= 2:
            tail |= struct.unpack_from("<H", data, i)[0] << shift
            i += 2
            rem -= 2
            shift += 16
        if rem >= 1:
            tail |= data[i] << shift
        h = ((h ^ tail) * mult1) & mask
        h ^= (h >> 27)
    h ^= (h >> 32)
    h = (h * mult2) & mask
    h ^= (h >> 32)
    return h


ALLOC_RSS_SRC = r'''module perf_mem_alloc_rss

use std.io (println)
use std.fs (read_to_string)
use std.rt (
  heap_alloc, heap_free, heap_live_count, heap_alloc_count, heap_free_count,
  load_u8, load_u64, store_u8, store_u64, ptr_from_int, int_from_ptr,
  to_u8, to_u64, to_usize, to_int
)

fn read_vm_rss_kib() io -> Int {
  let txt = read_to_string("/proc/self/status") else ""
  var pos = 0usize
  let n = txt.len()
  let bs = txt.as_bytes()
  while pos + 6usize < n {
    if bs[pos] == 86u8 && bs[pos + 1usize] == 109u8 && bs[pos + 2usize] == 82u8 && bs[pos + 3usize] == 83u8 && bs[pos + 4usize] == 83u8 && bs[pos + 5usize] == 58u8 {
      var p = pos + 6usize
      while p < n && (bs[p] == 32u8 || bs[p] == 9u8) { p += 1usize }
      var val = 0
      while p < n && bs[p] >= 48u8 && bs[p] <= 57u8 {
        val = val * 10 + to_int(bs[p] - 48u8)
        p += 1usize
      }
      return val
    }
    while pos < n && bs[pos] != 10u8 { pos += 1usize }
    if pos < n { pos += 1usize }
  }
  -1
}

fn test_4k_slab_rss() io -> Int {
  /* First verify dirty-reuse zero-init for class 8 (4081..4096 B) */
  for sz in [4081usize, 4088usize, 4095usize, 4096usize] {
    unsafe {
      let p = heap_alloc(sz)
      var i = 0usize
      while i < sz {
        store_u8(p, i, to_u8((i & 255usize) | 1usize))
        i += 1usize
      }
      let p_addr = int_from_ptr(p)
      heap_free(p)
      let q = heap_alloc(sz)
      assert int_from_ptr(q) == p_addr
      var j = 0usize
      while j + 8usize <= sz {
        assert load_u64(q, j) == 0u64
        j += 8usize
      }
      while j < sz {
        assert load_u8(q, j) == 0u8
        j += 1usize
      }
      heap_free(q)
    }
  }

  let count = 2048usize
  var ptrs: List[USize] = List.with_capacity(count)
  var k = 0usize
  while k < count {
    let p = unsafe { heap_alloc(4096usize) }
    unsafe {
      store_u64(p, 0usize, to_u64(k) ^ 0x1122334455667788u64)
      store_u64(p, 4088usize, to_u64(k) ^ 0x8877665544332211u64)
    }
    (inout ptrs).push(int_from_ptr(p))
    k += 1usize
  }
  let rss = read_vm_rss_kib()
  k = 0usize
  while k < count {
    let p = unsafe { ptr_from_int(ptrs[k]) }
    unsafe {
      assert load_u64(p, 0usize) == (to_u64(k) ^ 0x1122334455667788u64)
      assert load_u64(p, 4088usize) == (to_u64(k) ^ 0x8877665544332211u64)
      heap_free(p)
    }
    k += 1usize
  }
  rss
}

fn test_growth_cap_and_raw() io -> Int {
  /* 1024 Bytes pushed to 4080 B + 512 List[Int] pushed to 510 elems (4080 B) */
  var b_list: List[Bytes] = List.with_capacity(1024usize)
  var i = 0usize
  while i < 1024usize {
    var b = Bytes.empty()
    var j = 0usize
    while j < 4080usize {
      (inout b).push(to_u8((i + j) & 255usize))
      j += 1usize
    }
    (inout b_list).push(b)
    i += 1usize
  }
  var l_list: List[List[Int]] = List.with_capacity(512usize)
  i = 0usize
  while i < 512usize {
    var xs: List[Int] = List.empty()
    var j = 0usize
    while j < 510usize {
      (inout xs).push(to_int(i * 1000usize + j))
      j += 1usize
    }
    (inout l_list).push(xs)
    i += 1usize
  }
  let rss = read_vm_rss_kib()

  /* Spot-check integrity across all buffers */
  i = 0usize
  while i < 1024usize {
    assert b_list[i].len() == 4080usize
    assert b_list[i][0usize] == to_u8(i & 255usize)
    assert b_list[i][4079usize] == to_u8((i + 4079usize) & 255usize)
    i += 1usize
  }
  i = 0usize
  while i < 512usize {
    assert l_list[i].len() == 510usize
    assert l_list[i][0usize] == to_int(i * 1000usize)
    assert l_list[i][509usize] == to_int(i * 1000usize + 509usize)
    i += 1usize
  }

  /* Exercise _SW_alloc_raw callers: String concat, CoW detach, List.reserve/filled, large growth */
  var big_b = Bytes.empty()
  for k in 0usize..20000usize {
    (inout big_b).push(to_u8((k * 13usize + 7usize) & 255usize))
  }
  var cow_b = big_b
  cow_b[0usize] = 0xaau8
  cow_b[19999usize] = 0x55u8
  assert big_b[0usize] == 7u8
  assert cow_b[0usize] == 0xaau8
  assert cow_b[19999usize] == 0x55u8

  var filled = List.filled(4096usize, 42)
  assert filled[0usize] == 42 && filled[4095usize] == 42

  var s = "hello"
  for _k in 0usize..64usize {
    s = s + "_sweat"
  }
  assert s.len() == 5usize + 64usize * 6usize

  var res_l: List[Int] = List.with_capacity(512usize)
  (inout res_l).reserve(2048usize)
  for k in 0usize..2048usize {
    (inout res_l).push(to_int(k * 3usize))
  }
  assert res_l[2047usize] == 6141
  rss
}

fn main() io -> Unit {
  let args = std.env.args()
  let base_live = heap_live_count()
  if args.len() >= 2usize && args[1usize] == "grow" {
    let rss_grow = test_growth_cap_and_raw()
    let delta = heap_live_count() - base_live
    assert delta == 0
    println("RSS_GROW_1536_KIB={rss_grow}")
    println("LIVE={delta}")
    return
  }
  let rss_4k = test_4k_slab_rss()
  let delta = heap_live_count() - base_live
  assert delta == 0
  println("RSS_4K_2048_KIB={rss_4k}")
  println("LIVE={delta}")
}
'''


A64_ALLOC_MT_SRC = r'''module a64_alloc_parity

use std.io (println)
use std.thread (Thread, AtomicInt, SyncChannel)
use std.rt (
  heap_alloc, heap_free, heap_live_count, heap_alloc_count, heap_free_count,
  load_u8, load_u64, store_u8, store_u64, ptr_from_int, int_from_ptr,
  to_u8, to_u64, to_usize
)

struct BlkMsg {
  addr: USize
  sz: USize
}

fn check_single_thread() -> Unit {
  /* Every slab class 0..8 (16..4096) + large mmap bins (8192..262144) */
  for sz in [1usize, 16usize, 17usize, 32usize, 64usize, 128usize, 256usize, 512usize, 1024usize, 2048usize, 4081usize, 4096usize, 8192usize, 16384usize, 32768usize, 65536usize, 262144usize] {
    unsafe {
      let p = heap_alloc(sz)
      var i = 0usize
      while i < sz {
        assert load_u8(p, i) == 0u8
        store_u8(p, i, to_u8(((i * 7usize + sz) & 255usize) | 1usize))
        i += 1usize
      }
      heap_free(p)
      let q = heap_alloc(sz)
      assert load_u8(q, 0usize) == 0u8
      assert load_u8(q, sz - 1usize) == 0u8
      heap_free(q)
    }
  }
  /* Page-safe growth + _SW_alloc_raw CoW & String concat */
  var b = Bytes.empty()
  for i in 0usize..9000usize {
    (inout b).push(to_u8(i & 255usize))
  }
  var b2 = b
  b2[4095usize] = 0xeeu8
  assert b[4095usize] == 255u8 && b2[4095usize] == 0xeeu8
  var s = "a64"
  for _i in 0usize..20usize { s = s + "_ok" }
  assert s.len() == 63usize
}

fn check_mt_4x4() -> Unit {
  let ch: SyncChannel[BlkMsg] = SyncChannel.new(512usize)
  let remaining = AtomicInt.new(4)
  let per_prod = 140usize
  var prods: List[Thread] = List.empty()
  var cons: List[Thread] = List.empty()

  for pid in 0usize..4usize {
    let my_pid = pid
    (inout prods).push(Thread.start(fn() -> Int {
      let sizes: [USize; 7] = [16usize, 64usize, 256usize, 1024usize, 2048usize, 4096usize, 8192usize]
      var k = 0usize
      while k < per_prod {
        let sz = sizes[(my_pid + k) % 7usize]
        unsafe {
          let p = heap_alloc(sz)
          assert load_u64(p, 0usize) == 0u64
          store_u64(p, 0usize, to_u64(sz))
          store_u8(p, sz - 1usize, 0x5au8)
          assert ch.send(BlkMsg(addr: int_from_ptr(p), sz: sz))
        }
        k += 1usize
      }
      if remaining.fetch_add(-1) == 1 {
        ch.close()
      }
      1
    }))
  }

  for _cid in 0usize..4usize {
    (inout cons).push(Thread.start(fn() -> Int {
      loop {
        let msg = ch.recv() else { break }
        unsafe {
          let p = ptr_from_int(msg.addr)
          assert load_u64(p, 0usize) == to_u64(msg.sz)
          assert load_u8(p, msg.sz - 1usize) == 0x5au8
          heap_free(p)
        }
      }
      1
    }))
  }

  for t in prods { let _ = t.join() }
  for t in cons { let _ = t.join() }
}

fn main() io -> Unit {
  check_single_thread()
  assert heap_live_count() == 0
  check_mt_4x4()
  let live = heap_live_count()
  assert live == 0
  assert heap_alloc_count() == heap_free_count()
  println("A64_ALLOC_PARITY=OK live={live}")
}
'''


HASH_SRC = r'''module hash_bytes_check

use std.io (println)
use std.time (monotonic_ns)
use std.rt (hash_val, to_u8, to_u64, to_usize, to_int)

fn make_key(n: USize, seed: USize) -> String {
  var b = Bytes.with_capacity(n)
  var i = 0usize
  while i < n {
    let v = ((i * 131usize + seed * 17usize + 33usize) % 94usize) + 33usize
    (inout b).push(to_u8(v))
    i += 1usize
  }
  b.as_string()
}

fn main() io -> Unit {
  /* Emit exact hash for every edge length */
  var lens: List[USize] = List.empty()
  var l = 0usize
  while l <= 65usize {
    (inout lens).push(l)
    l += 1usize
  }
  for x in [127usize, 128usize, 129usize, 130usize, 131usize, 255usize, 256usize, 257usize, 1024usize, 4096usize] {
    (inout lens).push(x)
  }
  var idx = 0usize
  while idx < lens.len() {
    let n = lens[idx]
    let sd = idx + 1usize
    let k = make_key(n, sd)
    let h = to_u64(hash_val(k))
    println("H|{n}|{sd}|{h}")
    idx += 1usize
  }

  /* Verify Map[String, Int] correctness across 512 keys of varied lengths */
  var m: Map[String, Int] = Map.empty()
  for i in 0usize..512usize {
    let k = make_key((i % 73usize) + 1usize, i + 100usize)
    let _ = (inout m).insert(k, to_int(i * 7usize + 3usize))
  }
  assert m.len() == 512usize
  for i in 0usize..512usize {
    let k = make_key((i % 73usize) + 1usize, i + 100usize)
    match m.get(k) {
      .some(v) { assert v == to_int(i * 7usize + 3usize) }
      .none { assert false }
    }
  }

  /* Throughput benchmark on 4 KiB key (50,000 hashes = 204.8 MB) */
  let big = make_key(4096usize, 999usize)
  var acc = 0u64
  let t0 = monotonic_ns()
  var it = 0usize
  while it < 50000usize {
    acc = acc ^ to_u64(hash_val(big))
    it += 1usize
  }
  let dt = monotonic_ns() - t0
  println("HASH_BENCH_NS={dt} ACC={acc}")
}
'''


IMAGE_SIMD_SRC = r'''@forbid(unsafe)
module img_simd_check

use std.io (println)
use std.time (monotonic_ns)
use std.rt (heap_live_count, to_u8, to_u32, to_u64, to_i32, to_usize, wrapping_mul)
use std.image (Image, BlendMode, rgba)

fn fnv64(ref b: Bytes) -> U64 {
  var h: U64 = 14695981039346656037u64
  var i = 0usize
  while i < b.len() {
    h = wrapping_mul(h ^ to_u64(b[i]), 1099511628211u64)
    i += 1usize
  }
  h
}

fn make_rgba_img(w: U32, h: U32, seed: U32) -> Image {
  var img = Image.new(w, h)
  var y = 0u32
  while y < h {
    var x = 0u32
    while x < w {
      let v = x * 37u32 + y * 91u32 + seed * 17u32
      let r = to_u8((v * 3u32 + 11u32) & 255u32)
      let g = to_u8((v * 7u32 + 53u32) & 255u32)
      let b = to_u8((v * 11u32 + 97u32) & 255u32)
      /* Exercise sa == 0, sa == 255, and every semi-transparent value 1..254 */
      let mode = (x + y * 3u32 + seed) & 7u32
      let a = if mode == 0u32 { 0u8 } else if mode == 1u32 { 255u8 } else { to_u8((x * 13u32 + y * 29u32 + seed) & 255u32) }
      (inout img).set_pixel(x, y, rgba(r, g, b, a))
      x += 1u32
    }
    y += 1u32
  }
  img
}

fn run_correctness() -> U64 {
  var sig: U64 = 0u64

  /* 1. Exhaustive straight-alpha blit across odd/even/AVX2/SSE2/NEON widths */
  for w in [1u32, 2u32, 3u32, 4u32, 5u32, 7u32, 8u32, 9u32, 15u32, 16u32, 17u32, 31u32, 33u32, 64u32, 129u32] {
    var dst = make_rgba_img(w, 13u32, 1u32)
    let src = make_rgba_img(w, 13u32, 2u32)
    (inout dst).blit(src, 0i32, 0i32)
    sig = wrapping_mul(sig ^ fnv64(dst.pixels), 1099511628211u64)

    /* Clipped negative offset + SrcOver via blit_blend */
    var dst2 = make_rgba_img(w, 13u32, 3u32)
    (inout dst2).blit_blend(src, -2i32, 1i32, BlendMode.SrcOver)
    sig = wrapping_mul(sig ^ fnv64(dst2.pixels), 1099511628211u64)
  }

  /* All-transparent & all-opaque fast-path spans */
  var dst_fast = make_rgba_img(73u32, 9u32, 4u32)
  let trans = Image.new_rgba(73u32, 9u32, rgba(123u8, 45u8, 67u8, 0u8))
  let snap0 = fnv64(dst_fast.pixels)
  (inout dst_fast).blit(trans, 0i32, 0i32)
  assert fnv64(dst_fast.pixels) == snap0
  let opaque = Image.new_rgba(73u32, 9u32, rgba(210u8, 120u8, 30u8, 255u8))
  (inout dst_fast).blit(opaque, 0i32, 0i32)
  assert fnv64(dst_fast.pixels) == fnv64(opaque.pixels)

  /* 2. Box blur across w < 2r+1, w == 2r+1, w > 2r+1 and varying alpha */
  for w in [1u32, 3u32, 5u32, 6u32, 11u32, 17u32, 64u32, 131u32] {
    let im = make_rgba_img(w, 29u32, 5u32)
    for r in [1u32, 2u32, 5u32, 17u32] {
      let bl = im.box_blur(r)
      sig = wrapping_mul(sig ^ fnv64(bl.pixels), 1099511628211u64)
    }
  }
  /* Larger radius 64 + 3-pass gaussian_blur */
  let im_g = make_rgba_img(137u32, 71u32, 9u32)
  let b64 = im_g.box_blur(64u32)
  let gb = im_g.gaussian_blur(4u32)
  sig = wrapping_mul(sig ^ fnv64(b64.pixels), 1099511628211u64)
  sig = wrapping_mul(sig ^ fnv64(gb.pixels), 1099511628211u64)
  sig
}

fn run_bench() io -> Unit {
  let src = make_rgba_img(512u32, 512u32, 11u32)
  var dst = make_rgba_img(512u32, 512u32, 12u32)
  /* Warmup */
  (inout dst).blit(src, 0i32, 0i32)
  let _ = src.box_blur(5u32)

  let t0 = monotonic_ns()
  var chk_blit = 0u64
  for _it in 0usize..20usize {
    (inout dst).blit(src, 0i32, 0i32)
  }
  let blit_ns = monotonic_ns() - t0
  chk_blit = fnv64(dst.pixels)

  let t1 = monotonic_ns()
  var chk_blur = 0u64
  for _it in 0usize..10usize {
    let bl = src.box_blur(5u32)
    chk_blur = chk_blur ^ fnv64(bl.pixels)
  }
  let blur_ns = monotonic_ns() - t1

  println("BENCH_BLIT_20X_NS={blit_ns} CHK={chk_blit}")
  println("BENCH_BLUR_10X_NS={blur_ns} CHK={chk_blur}")
}

fn main() io -> Unit {
  let sig = run_correctness()
  let live0 = heap_live_count()
  assert live0 == 0
  println("IMG_SIMD_SIG={sig}")
  run_bench()
  let live1 = heap_live_count()
  assert live1 == 0
  println("IMG_SIMD_LIVE={live1}")
}
'''


MT_PEAK_TEST_SRC = r'''module mt_peak_test

use std.thread (Thread)
use std.rt (heap_alloc, heap_free, store_u64, ptr_from_int, int_from_ptr)

test "mt_peak_slab_metering" {
  /* Pre-warm and exercise MT slab allocations across 2 threads; each holds 20 x 1024 B live */
  var ts: List[Thread] = List.empty()
  for _ in 0..2 {
    (inout ts).push(Thread.start(fn() -> Int {
      var live: List[USize] = List.with_capacity(24usize)
      for _k in 0usize..20usize {
        unsafe {
          let p = heap_alloc(1024usize)
          store_u64(p, 0usize, 1u64)
          (inout live).push(int_from_ptr(p))
        }
      }
      /* Free and re-alloc a few blocks to hit TLS slab reuse if TLS were active */
      for k in 0usize..8usize {
        unsafe {
          heap_free(ptr_from_int(live[k]))
          let q = heap_alloc(1024usize)
          store_u64(q, 0usize, 2u64)
          live[k] = int_from_ptr(q)
        }
      }
      for k in 0usize..20usize {
        unsafe { heap_free(ptr_from_int(live[k])) }
      }
      1
    }))
  }
  for t in ts { let _ = t.join() }
}
'''


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", default=str(ROOT / "build" / "sweat-stage2"))
    args = ap.parse_args()
    compiler = args.compiler
    qemu_a64 = find_qemu_aarch64()

    with tempfile.TemporaryDirectory(prefix="sweat_perf_rt_") as td:
        tdir = Path(td)

        # ---- 1. 4 KiB Slab & Growth Cap RSS + _SW_alloc_raw ----
        print("=== 1. 4 KiB Slab & Page-Boundary-Safe Growth RSS + _SW_alloc_raw ===")
        alloc_src = tdir / "alloc_rss.swt"
        alloc_src.write_text(ALLOC_RSS_SRC)
        alloc_bin = tdir / "alloc_rss"
        ok, out = compile_src(compiler, alloc_src, alloc_bin, ["--release"])
        check(ok, "build alloc_rss --release", out)
        if ok:
            rok, rout, rerr = run_cmd([str(alloc_bin)])
            check(rok, "run alloc_rss 4K slab --release", rerr + rout)
            kv = {}
            for line in rout.splitlines():
                if "=" in line:
                    k, v = line.split("=", 1)
                    kv[k.strip()] = v.strip()
            rss_4k = int(kv.get("RSS_4K_2048_KIB", "-1"))
            live1 = int(kv.get("LIVE", "-1"))
            check(0 < rss_4k < 10500, f"2048 x 4096 B live VmRSS < 10.5 MiB (got {rss_4k} KiB vs >16400 KiB old)")
            check(live1 == 0, f"alloc_rss 4K slab heap_live_count == 0 (got {live1})")

            rok2, rout2, rerr2 = run_cmd([str(alloc_bin), "grow"])
            check(rok2, "run alloc_rss growth cap --release", rerr2 + rout2)
            kv2 = {}
            for line in rout2.splitlines():
                if "=" in line:
                    k, v = line.split("=", 1)
                    kv2[k.strip()] = v.strip()
            rss_grow = int(kv2.get("RSS_GROW_1536_KIB", "-1"))
            live2 = int(kv2.get("LIVE", "-1"))
            check(0 < rss_grow < 9000, f"1024 Bytes + 512 List[Int] 4080 B live VmRSS < 9 MiB (got {rss_grow} KiB vs >12288 KiB old)")
            check(live2 == 0, f"alloc_rss growth cap heap_live_count == 0 (got {live2})")

        alloc_leak_bin = tdir / "alloc_rss_leaks"
        ok_lk, out_lk = compile_src(compiler, alloc_src, alloc_leak_bin, ["--check-leaks"])
        check(ok_lk, "build alloc_rss --check-leaks", out_lk)
        if ok_lk:
            rok, rout, rerr = run_cmd([str(alloc_leak_bin)])
            rok2, rout2, rerr2 = run_cmd([str(alloc_leak_bin), "grow"])
            check(rok and rok2, "run alloc_rss --check-leaks (0 leaks with _SW_alloc_raw)", rerr + rout + rerr2 + rout2)

        # ---- 2. AArch64 Allocator Parity ----
        print("\n=== 2. AArch64 Allocator Parity (CLZ + TPIDR_EL0 TLS + Multi-Class Bins) ===")
        a64_src = tdir / "a64_alloc.swt"
        a64_src.write_text(A64_ALLOC_MT_SRC)
        a64_bin = tdir / "a64_alloc"
        ok, out = compile_src(compiler, a64_src, a64_bin, ["--target", "aarch64-linux", "--release"])
        check(ok, "build a64_alloc --target aarch64-linux --release", out)
        if ok:
            assert_zero_libc_pie(a64_bin)
            check(True, "a64_alloc is zero-libc static PIE with NX stack")
            if qemu_a64:
                rok, rout, rerr = run_cmd([qemu_a64, str(a64_bin)])
                check(rok and "A64_ALLOC_PARITY=OK live=0" in rout, "run a64_alloc MT 4x4 + 4K slab via QEMU", rerr + rout)
            else:
                print("  [SKIP] qemu-aarch64 not found")

        # ---- 2b. MT --max-peak-bytes Metering (no TLS bypass) ----
        mt_peak_src = tdir / "mt_peak_test.swt"
        mt_peak_src.write_text(MT_PEAK_TEST_SRC)
        r_fail = subprocess.run(
            [compiler, "test", str(mt_peak_src), "--max-peak-bytes", "8192", "--json"],
            cwd=str(ROOT), capture_output=True, text=True, timeout=180,
        )
        check(
            r_fail.returncode != 0 and "allocation_peak_limit" in (r_fail.stdout + r_fail.stderr),
            "sweat test --max-peak-bytes 8192 rejects MT 2x20 KiB slab peak (no TLS bypass)",
            r_fail.stdout + r_fail.stderr,
        )
        r_pass = subprocess.run(
            [compiler, "test", str(mt_peak_src), "--max-peak-bytes", "262144", "--json"],
            cwd=str(ROOT), capture_output=True, text=True, timeout=180,
        )
        check(
            r_pass.returncode == 0,
            "sweat test --max-peak-bytes 262144 passes MT slab peak test",
            r_pass.stdout + r_pass.stderr,
        )

        # ---- 3. Word-Wide _SW_hash_bytes Cross-Arch Parity & Throughput ----
        print("\n=== 3. Word-Wide _SW_hash_bytes Cross-Arch Bit-Exactness & Throughput ===")
        hash_src = tdir / "hash_check.swt"
        hash_src.write_text(HASH_SRC)
        hash_x64 = tdir / "hash_x64"
        hash_a64 = tdir / "hash_a64"
        ok_x, out_x = compile_src(compiler, hash_src, hash_x64, ["--release"])
        ok_a, out_a = compile_src(compiler, hash_src, hash_a64, ["--target", "aarch64-linux", "--release"])
        check(ok_x, "build hash_check x86-64 --release", out_x)
        check(ok_a, "build hash_check aarch64 --release", out_a)
        x64_hashes = {}
        a64_hashes = {}
        if ok_x:
            rok, rout, rerr = run_cmd([str(hash_x64)])
            check(rok, "run hash_check x86-64", rerr + rout)
            bench_ns = 0
            for line in rout.splitlines():
                if line.startswith("H|"):
                    _, n_s, seed_s, h_s = line.split("|")
                    n = int(n_s)
                    seed = int(seed_s)
                    x64_hashes[(n, seed)] = int(h_s)
                elif line.startswith("HASH_BENCH_NS="):
                    bench_ns = int(line.split()[0].split("=")[1])
            mismatches = 0
            for (n, seed), got in x64_hashes.items():
                key = bytes((((i * 131 + seed * 17 + 33) % 94) + 33) for i in range(n))
                exp = ref_hash_bytes(key)
                if got != exp:
                    mismatches += 1
            check(len(x64_hashes) == 76 and mismatches == 0, f"x86-64 _SW_hash_bytes matches exact 64-bit spec on all {len(x64_hashes)} lengths (mismatches={mismatches})")
            mb_s = (50000 * 4096) / (bench_ns / 1e9) / 1e6 if bench_ns > 0 else 0.0
            check(bench_ns > 0, f"x86-64 _SW_hash_bytes 4 KiB throughput: {mb_s:.1f} MB/s ({bench_ns / 1e6:.2f} ms for 204.8 MB)")
        if ok_a and qemu_a64:
            rok, rout, rerr = run_cmd([qemu_a64, str(hash_a64)])
            check(rok, "run hash_check aarch64 via QEMU", rerr + rout)
            for line in rout.splitlines():
                if line.startswith("H|"):
                    _, n_s, seed_s, h_s = line.split("|")
                    a64_hashes[(int(n_s), int(seed_s))] = int(h_s)
            check(a64_hashes == x64_hashes and len(a64_hashes) == 76, f"AArch64 _SW_hash_bytes 100% bit-identical to x86-64 ({len(a64_hashes)}/76)")

        # ---- 4. std.image SIMD (box_blur, gaussian_blur, blit) ----
        print("\n=== 4. std.image Pixel SIMD (box_blur, gaussian_blur, blit) ===")
        img_src = tdir / "img_simd.swt"
        img_src.write_text(IMAGE_SIMD_SRC)
        img_x64 = tdir / "img_x64"
        img_nosimd = tdir / "img_nosimd"
        img_a64 = tdir / "img_a64"
        ok_x, out_x = compile_src(compiler, img_src, img_x64, ["--release"])
        ok_ns, out_ns = compile_src(compiler, img_src, img_nosimd, ["--release", "--no-simd"])
        ok_a, out_a = compile_src(compiler, img_src, img_a64, ["--target", "aarch64-linux", "--release"])
        check(ok_x, "build img_simd x86-64 --release (AVX2/SSE2)", out_x)
        check(ok_ns, "build img_simd x86-64 --release --no-simd", out_ns)
        check(ok_a, "build img_simd aarch64 --release (NEON)", out_a)

        def parse_img_out(text):
            d = {}
            for line in text.splitlines():
                if line.startswith("IMG_SIMD_SIG="):
                    d["sig"] = line.split("=")[1].strip()
                elif line.startswith("BENCH_BLIT_20X_NS="):
                    parts = line.split()
                    d["blit_ns"] = int(parts[0].split("=")[1])
                    d["blit_chk"] = parts[1].split("=")[1]
                elif line.startswith("BENCH_BLUR_10X_NS="):
                    parts = line.split()
                    d["blur_ns"] = int(parts[0].split("=")[1])
                    d["blur_chk"] = parts[1].split("=")[1]
                elif line.startswith("IMG_SIMD_LIVE="):
                    d["live"] = int(line.split("=")[1])
            return d

        dx, dns, da = {}, {}, {}
        if ok_x:
            rok, rout, rerr = run_cmd([str(img_x64)])
            check(rok, "run img_simd x86-64 --release", rerr + rout)
            dx = parse_img_out(rout)
            check(dx.get("live") == 0, "img_simd x86-64 0 heap leaks")
        if ok_ns:
            rok, rout, rerr = run_cmd([str(img_nosimd)])
            check(rok, "run img_simd x86-64 --no-simd", rerr + rout)
            dns = parse_img_out(rout)
        if ok_a and qemu_a64:
            rok, rout, rerr = run_cmd([qemu_a64, str(img_a64)])
            check(rok, "run img_simd aarch64 NEON via QEMU", rerr + rout)
            da = parse_img_out(rout)
        if dx and dns:
            check(
                dx.get("sig") == dns.get("sig")
                and dx.get("blit_chk") == dns.get("blit_chk")
                and dx.get("blur_chk") == dns.get("blur_chk"),
                f"x86-64 AVX2/SSE2 bit-exact vs --no-simd (sig={dx.get('sig')})",
                f"simd={dx} nosimd={dns}",
            )
            blit_sp = dns["blit_ns"] / max(1, dx["blit_ns"])
            blur_sp = dns["blur_ns"] / max(1, dx["blur_ns"])
            check(
                blit_sp > 1.2,
                f"512x512 blit(SrcOver) SIMD speedup: {blit_sp:.2f}x ({dx['blit_ns']/20e6:.3f} ms vs {dns['blit_ns']/20e6:.3f} ms/frame)",
            )
            check(
                blur_sp > 1.2,
                f"512x512 box_blur(5) SIMD speedup: {blur_sp:.2f}x ({dx['blur_ns']/10e6:.3f} ms vs {dns['blur_ns']/10e6:.3f} ms/frame)",
            )
        if dx and da:
            check(
                dx.get("sig") == da.get("sig")
                and dx.get("blit_chk") == da.get("blit_chk")
                and dx.get("blur_chk") == da.get("blur_chk"),
                f"AArch64 NEON bit-exact vs x86-64 AVX2/SSE2 (sig={da.get('sig')})",
                f"x64={dx} a64={da}",
            )

        # ---- 5. examples/hello Binary Size & ELF Invariants ----
        print("\n=== 5. examples/hello Size & Zero-Libc ELF Invariants ===")
        h_x64 = tdir / "hello_x64"
        h_a64 = tdir / "hello_a64"
        ok1, out1 = compile_src(compiler, ROOT / "examples" / "hello", h_x64, ["--release", "--strip"])
        ok2, out2 = compile_src(compiler, ROOT / "examples" / "hello", h_a64, ["--target", "aarch64-linux", "--release", "--strip"])
        check(ok1 and h_x64.stat().st_size == 840, f"examples/hello x86-64 --strip == 840 B (got {h_x64.stat().st_size if ok1 else -1})", out1)
        check(ok2 and h_a64.stat().st_size == 792, f"examples/hello aarch64 --strip == 792 B (got {h_a64.stat().st_size if ok2 else -1})", out2)
        if ok1:
            assert_zero_libc_pie(h_x64)
            check(True, "examples/hello x86-64 zero-libc PIE / 0 RWX / NX stack")
        if ok2:
            assert_zero_libc_pie(h_a64)
            check(True, "examples/hello aarch64 zero-libc PIE / 0 RWX / NX stack")

    print(f"\ntest_perf_mem_rt summary: {PASS} passed, {FAIL} failed")
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
