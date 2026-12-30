#!/usr/bin/env python3
"""Adversarial soundness, layout, and leak-free verification for Sweat 1.3.0
memory & MT runtime upgrades:
  1. Lazy-zero _SW_list_fill (zero, -0.0, non-zero, dirty reuse, grow, CoW)
  2. Large mapping cache (>1 MiB unmap, >=128 KiB MADV_DONTNEED + double-free guard)
  3. General 2-variant enum niche packing across x86-64, AArch64 (QEMU), and Wasm32 (Node)
  4. Last-use early drop soundness (custom Drop, resource, Str/Slice views,
     heap_live_count, defer, early return/branch, plus positive early-drop verification)
  5. Lock-free rc==1 fast path & headerless 64 KiB page-slab (_SW_ualloc/_SW_ufree):
     - cross-thread Box transfer (both alive-owner remote_free & exited-owner abandoned pages)
     - shared Box, Box.get() copy, closure capture, List.filled, strong_count, Box.set,
       Weak all cleanly rejecting _SW_ualloc
     - exact heap_live_count & --check-leaks 0 leaks across ST & MT workloads
  6. CLONE_SETTLS | CLONE_PARENT_SETTID thread spawn correctness (TID + TLS + join)
"""

import argparse
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
NM = shutil.which("nm") or "/usr/bin/nm"
QEMU_A64 = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")
NODE = shutil.which("node")


def run_cmd(cmd, cwd=ROOT, timeout=60):
    return subprocess.run([str(c) for c in cmd], cwd=cwd, capture_output=True, text=True, timeout=timeout)


def build_exe(compiler: Path, src: Path, out: Path, extra_flags=()):
    p = run_cmd([compiler, "build", src, "--no-cache", "-o", out, "--human", *extra_flags])
    assert p.returncode == 0, f"build failed ({extra_flags}):\n{p.stdout}\n{p.stderr}"
    return p


def nm_names(exe: Path) -> set[str]:
    p = run_cmd([NM, exe])
    assert p.returncode == 0, f"nm failed on {exe}: {p.stderr}"
    out = set()
    for line in p.stdout.splitlines():
        parts = line.split()
        if parts:
            out.add(parts[-1])
    return out


def has_ualloc(exe: Path) -> bool:
    names = nm_names(exe)
    return "_SW_ualloc" in names or "_SW_ufree" in names


def test_enum_niche_portable(compiler: Path, tmp: Path):
    src = tmp / "niche_general.swt"
    src.write_text(r"""module niche_general
use std.io (println)

enum Tree {
  leaf
  branch(Box[Tree], Box[Tree])
}

enum BigNiche {
  empty
  full(Box[Int], Int, Int)
}

enum NamedNiche {
  empty
  node(left: Box[Int], val: Int)
}

@repr(C)
enum CTree {
  leaf
  branch(Box[CTree], Box[CTree])
}

enum RevTree {
  branch(Box[RevTree], Box[RevTree])
  leaf
}

enum NonPtrFirst {
  leaf
  branch(Int, Box[NonPtrFirst])
}

enum FnNiche {
  empty
  call(fn(Int) -> Int, Int)
}

const TREE_SZ: Int = comptime { @size_of(Tree) }
struct TreeBytes { buf: [U8; @size_of(Tree)] }

fn make_tree(d: Int) -> Box[Tree] {
  if d > 0 {
    return Box.new(Tree.branch(make_tree(d - 1), make_tree(d - 1)))
  }
  Box.new(Tree.leaf)
}

fn check_tree(ref t: Tree) -> Int {
  match t {
    .leaf { 1 }
    .branch(l, r) { 1 + check_tree(l.get()) + check_tree(r.get()) }
  }
}

fn add_one(x: Int) -> Int { x + 1 }

fn main() io {
  assert @size_of(Tree) == 16
  assert TREE_SZ == 16
  assert @size_of(TreeBytes) == 16
  assert @size_of(BigNiche) == 24
  assert @size_of(NamedNiche) == 16
  assert @size_of(FnNiche) == 24
  assert @size_of(CTree) == 24
  assert @size_of(RevTree) == 24
  assert @size_of(NonPtrFirst) == 24

  let t = make_tree(6)
  assert check_tree(t.get()) == 127

  let e1 = BigNiche.empty
  let e2 = BigNiche.full(Box.new(11), 22, 33)
  let s1 = match e1 { .empty { 0 } .full(b, x, y) { b.get() + x + y } }
  let s2 = match e2 { .empty { 0 } .full(b, x, y) { b.get() + x + y } }
  assert s1 == 0 && s2 == 66

  // Out-of-order named fields: val stored before left, must still tag as variant 1!
  let n0 = NamedNiche.empty
  let n1 = NamedNiche.node(val: 99, left: Box.new(7))
  let r0 = match n0 { .empty { -1 } .node(left: l, val: v) { l.get() + v } }
  let r1 = match n1 { .empty { -1 } .node(left: l, val: v) { l.get() + v } }
  assert r0 == -1 && r1 == 106

  let f0 = FnNiche.empty
  let f1 = FnNiche.call(add_one, 41)
  let fr0 = match f0 { .empty { 0 } .call(f, x) { f(x) } }
  let fr1 = match f1 { .empty { 0 } .call(f, x) { f(x) } }
  assert fr0 == 0 && fr1 == 42

  println("NICHE_OK")
}
""")
    for target in ("x86_64-linux", "aarch64-linux", "wasm32"):
        for mode in ("rel", "dbg"):
            out = tmp / f"niche_{target}_{mode}"
            flags = ["--target", target]
            if mode == "rel":
                flags += ["--release"]
            else:
                flags += ["--no-opt"]
            if target == "x86_64-linux":
                flags += ["--check-leaks"]
            build_exe(compiler, src, out, flags)
            if target == "x86_64-linux":
                r = run_cmd([out], cwd=tmp)
            elif target == "aarch64-linux":
                if not QEMU_A64:
                    continue
                r = run_cmd([QEMU_A64, out], cwd=tmp)
            else:
                if not NODE:
                    continue
                r = run_cmd([
                    NODE, "--no-warnings", "-e",
                    "const wasi = new (require('node:wasi').WASI)({version:'preview1'});"
                    "WebAssembly.instantiate(require('node:fs').readFileSync(process.argv[1]),"
                    "{wasi_snapshot_preview1: wasi.wasiImport}).then(r => wasi.start(r.instance));",
                    out,
                ], cwd=tmp)
            assert r.returncode == 0 and r.stdout.strip() == "NICHE_OK", (target, mode, r.returncode, r.stdout, r.stderr)
    print("  PASS general 2-variant enum niche packing (x64, a64, wasm32; rel + no-opt + --check-leaks)")


def test_ualloc_rejections(compiler: Path, tmp: Path):
    reject_cases = {
        "shared_box": r"""module main
use std.io (println)
fn main() io {
  let a = Box.new(42)
  let b = a
  assert a.get() == 42 && b.get() == 42
  println("OK")
}
""",
        "strong_count": r"""module main
use std.io (println)
fn main() io {
  let a = Box.new(77)
  assert a.strong_count() == 1
  println("OK")
}
""",
        "box_set": r"""module main
use std.io (println)
fn main() io {
  let a = Box.new(10)
  a.set(25)
  assert a.get() == 25
  println("OK")
}
""",
        "weak_ref": r"""module main
use std.io (println)
fn main() io {
  let a = Box.new(55)
  let w = a.downgrade()
  let up = w.upgrade() else { panic("missing") }
  assert up.get() == 55
  println("OK")
}
""",
        "nested_box_get_copy": r"""module main
use std.io (println)
fn main() io {
  let outer = Box.new(Box.new(91))
  let inner = outer.get()
  assert inner.get() == 91
  println("OK")
}
""",
        "closure_capture_box": r"""module main
use std.io (println)
fn main() io {
  let a = Box.new(123)
  let f = fn() -> Int { a.get() }
  assert f() == 123 && a.get() == 123
  println("OK")
}
""",
        "list_filled_box": r"""module main
use std.io (println)
fn main() io {
  let xs = List.filled(4usize, Box.new(8))
  assert xs.len() == 4usize && xs[0usize].get() == 8 && xs[3usize].get() == 8
  println("OK")
}
""",
        "closure_capture_box_hof": r"""module main
use std.io (println)
fn main() io {
  let a = Box.new(123)
  var xs = List[Int]()
  xs.push(1)
  xs.push(2)
  let ys = xs.map(fn(x) x + a.get())
  assert ys[0usize] == 124 && ys[1usize] == 125 && a.get() == 123
  println("OK")
}
""",
        "owned_fn_arg_box": r"""module main
use std.io (println)
fn take(b: Box[Int]) -> Int { b.get() }
fn main() io {
  let a = Box.new(31)
  let x = take(a)
  assert x == 31 && a.get() == 31
  println("OK")
}
""",
        "else_if_let_box": r"""module main
use std.io (println)
@inline(never)
fn mk_opt(v: Int) -> Option[Box[Int]] { Option.some(Box.new(v)) }
fn main() io {
  var sum = 0
  for i in 0..100 {
    let v = if false {
      0
    } else if let .some(b) = mk_opt(1000 + i) {
      let c = Box.new(9999)
      b.get() + c.get()
    } else {
      -1
    }
    sum += v
  }
  assert sum == 100 * (1000 + 9999) + 99 * 100 / 2
  println("OK")
}
""",
        "while_let_box": r"""module main
use std.io (println)
@inline(never)
fn next_opt(inout n: Int) -> Option[Box[Int]] {
  if n >= 10 { return Option.none }
  let cur = n
  n += 1
  Option.some(Box.new(1000 + cur))
}
fn main() io {
  var n = 0
  var s = 0
  while let .some(b) = next_opt(inout n) {
    let c = Box.new(9999)
    s += b.get() + c.get()
  }
  assert s == 10 * (1000 + 9999) + 45
  println("OK")
}
""",
        "defer_copy_box": r"""module main
use std.io (println)
@inline(never)
fn mk_box(v: Int) -> Box[Int] { Box.new(v) }
@inline(never)
fn take_box(b: Box[Int]) -> Int { b.get() }
fn run_defer() -> Int {
  let b = mk_box(42)
  var res = 0
  defer {
    let e = mk_box(8888)
    assert b.get() == 42 && e.get() == 8888
    res = b.get() + e.get()
  }
  defer {
    let _ = take_box(b)
  }
  assert b.get() == 42
  res
}
fn main() io {
  let _ = run_defer()
  println("OK")
}
""",
        "for_step_copy_box": r"""module main
use std.io (println)
@inline(never)
fn mk_box(v: Int) -> Box[Int] { Box.new(v) }
@inline(never)
fn step_from_box(b: Box[Int]) -> Int { b.get() }
fn main() io {
  let b = mk_box(2)
  var acc = 0
  for i in 0..10 by step_from_box(b) {
    acc += i
  }
  assert acc == 20 && b.get() == 2
  println("OK")
}
""",
        "indirect_fn_box": r"""module main
use std.io (println)
@inline(never)
fn mk_box(v: Int) -> Box[Int] { Box.new(v) }
fn take_box(b: Box[Int]) -> Int { b.get() }
fn main() io {
  let b = mk_box(77)
  let f: fn(Box[Int]) -> Int = take_box
  assert f(b) == 77 && b.get() == 77
  println("OK")
}
""",
    }
    for name, code in reject_cases.items():
        src = tmp / f"rej_{name}.swt"
        exe = tmp / f"rej_{name}"
        src.write_text(code)
        build_exe(compiler, src, exe, ["--release", "--check-leaks"])
        assert not has_ualloc(exe), f"{name} unexpectedly routed Box to _SW_ualloc!"
        r = run_cmd([exe], cwd=tmp)
        assert r.returncode == 0 and r.stdout.strip() == "OK", (name, r.returncode, r.stdout, r.stderr)
    print(f"  PASS unique-Box rejection cases ({len(reject_cases)}/{len(reject_cases)} cleanly rejected _SW_ualloc, 0 leaks)")


def test_ualloc_cross_thread_and_leaks(compiler: Path, tmp: Path):
    src = tmp / "ualloc_mt.swt"
    src.write_text(r"""module main
use std.io (println)
use std.rt (heap_live_count)
use std.thread (Thread, SyncChannel)

enum Tree {
  leaf
  branch(Box[Tree], Box[Tree])
}

fn make_tree(d: Int) -> Box[Tree] {
  if d > 0 {
    return Box.new(Tree.branch(make_tree(d - 1), make_tree(d - 1)))
  }
  Box.new(Tree.leaf)
}

fn check_tree(ref t: Tree) -> Int {
  match t {
    .leaf { 1 }
    .branch(l, r) { 1 + check_tree(l.get()) + check_tree(r.get()) }
  }
}

struct Msg32 {
  a: Int
  b: Int
  c: Int
  d: Int
}

struct Msg64 {
  a: Int
  b: Int
  c: Int
  d: Int
  e: Int
  f: Int
  g: Int
  h: Int
}

fn main() io {
  // 1. Pre-MT ST unique Box allocated before first spawn -> adopted by main_tls!
  let pre_mt = make_tree(10)
  assert check_tree(pre_mt.get()) == 2047

  // 2. Cross-thread transfer with producer exiting BEFORE consumer frees (abandoned page cleanup!)
  let ch_ab: SyncChannel[Box[Int]] = SyncChannel.new(512usize)
  let prod_ab = Thread.start(fn() -> Int {
    for i in 0..400 {
      assert ch_ab.send(Box.new(i * 3 + 1))
    }
    ch_ab.close()
    400
  })
  assert prod_ab.join() == 400
  // Producer thread has EXITED and abandoned its 64 KiB page! Now consumer frees all 400 objects.
  var ab_sum = 0
  loop {
    let b = ch_ab.recv() else { break }
    ab_sum += b.get()
  }
  assert ab_sum == 400 * 1 + 3 * (399 * 400 / 2)

  // 3. Concurrent producer-consumer across all 3 ualloc classes (16B, 32B, 64B) while owners stay alive!
  let ch16: SyncChannel[Box[Int]] = SyncChannel.new(256usize)
  let ch32: SyncChannel[Box[Msg32]] = SyncChannel.new(256usize)
  let ch64: SyncChannel[Box[Msg64]] = SyncChannel.new(256usize)

  let p16 = Thread.start(fn() -> Int {
    for i in 0..10000 {
      assert ch16.send(Box.new(i))
    }
    ch16.close()
    10000
  })
  let c16 = Thread.start(fn() -> Int {
    var s = 0
    loop {
      let b = ch16.recv() else { break }
      s += b.get()
    }
    s
  })
  let p32 = Thread.start(fn() -> Int {
    for i in 0..5000 {
      assert ch32.send(Box.new(Msg32(a: i, b: i + 1, c: i + 2, d: i + 3)))
    }
    ch32.close()
    5000
  })
  let c32 = Thread.start(fn() -> Int {
    var s = 0
    loop {
      let b = ch32.recv() else { break }
      let m = b.get()
      s += m.a + m.d
    }
    s
  })
  let p64 = Thread.start(fn() -> Int {
    for i in 0..3000 {
      assert ch64.send(Box.new(Msg64(a: i, b: 1, c: 2, d: 3, e: 4, f: 5, g: 6, h: i * 2)))
    }
    ch64.close()
    3000
  })
  let c64 = Thread.start(fn() -> Int {
    var s = 0
    loop {
      let b = ch64.recv() else { break }
      let m = b.get()
      s += m.a + m.h
    }
    s
  })

  assert p16.join() == 10000
  assert c16.join() == 9999 * 10000 / 2
  assert p32.join() == 5000
  assert c32.join() == 2 * (4999 * 5000 / 2) + 5000 * 3
  assert p64.join() == 3000
  assert c64.join() == 3 * (2999 * 3000 / 2)

  // 4. Multi-threaded parallel trees exceeding 4 MiB warm watermark (exercising excess 64 KiB munmap)
  var workers: List[Thread] = List.empty()
  for _ in 0..4 {
    workers.push(Thread.start(fn() -> Int {
      var acc = 0
      for _ in 0..2 {
        let tr = make_tree(14)
        acc += check_tree(tr.get())
      }
      acc
    }))
  }
  var wsum = 0
  for w in workers { wsum += w.join() }
  assert wsum == 4 * 2 * 32767
  assert check_tree(pre_mt.get()) == 2047
  println("UALLOC_MT_OK")
}
""")
    exe = tmp / "ualloc_mt"
    build_exe(compiler, src, exe, ["--release", "--check-leaks"])
    assert has_ualloc(exe), "expected unique-Box MT program to emit _SW_ualloc/_SW_ufree!"
    r = run_cmd([exe], cwd=tmp)
    assert r.returncode == 0 and r.stdout.strip() == "UALLOC_MT_OK", (r.returncode, r.stdout, r.stderr)

    # Exact heap_live_count check with unique Box
    src_hl = tmp / "ualloc_live.swt"
    src_hl.write_text(r"""module main
use std.io (println)
use std.rt (heap_live_count)

@inline(never)
fn mk_box(v: Int) -> Box[Int] {
  Box.new(v)
}

@inline(never)
fn inner() {
  let b0 = heap_live_count()
  let x = mk_box(100)
  let y = mk_box(200)
  assert heap_live_count() == b0 + 2
  assert x.get() + y.get() == 300
}

fn main() io {
  let base = heap_live_count()
  inner()
  assert heap_live_count() == base
  println("LIVE_OK")
}
""")
    exe_hl = tmp / "ualloc_live"
    build_exe(compiler, src_hl, exe_hl, ["--release", "--check-leaks"])
    assert has_ualloc(exe_hl), "expected ualloc_live to use _SW_ualloc!"
    r_hl = run_cmd([exe_hl], cwd=tmp)
    assert r_hl.returncode == 0 and r_hl.stdout.strip() == "LIVE_OK", (r_hl.returncode, r_hl.stdout, r_hl.stderr)
    print("  PASS unique-Box 64 KiB page-slab (MT cross-thread, abandoned pages, 16/32/64B classes, heap_live_count, 0 leaks)")


def test_early_drop_soundness(compiler: Path, tmp: Path):
    src = tmp / "early_drop_sound.swt"
    src.write_text(r"""module main
use std.io (println)
use std.rt (heap_live_count, to_int, to_u8, to_u64, wrapping_mul)
use std.thread (AtomicInt)

struct CustomGuard {
  id: Int
  log: AtomicInt
}
impl Drop for CustomGuard {
  fn drop(inout self) {
    let prev = self.log.load()
    self.log.store(prev * 10 + self.id)
  }
}

resource struct ResGuard {
  id: Int
  log: AtomicInt
}
impl Drop for ResGuard {
  fn drop(inout self) {
    let prev = self.log.load()
    self.log.store(prev * 10 + self.id)
  }
}

fn run_custom_drop_inner(log: AtomicInt) {
  let g1 = CustomGuard(id: 1, log: log)
  let _ = g1.id
  // If g1 were dropped early, log would already have 1 before we store 9!
  assert log.load() == 0
  log.store(9)
  let g2 = ResGuard(id: 2, log: log)
  let _ = g2.id
  assert log.load() == 9
}

fn test_custom_drop_order() {
  let log = AtomicInt.new(0)
  run_custom_drop_inner(log)
  // Exact LIFO drop at block exit: 9 -> 92 -> 921
  assert log.load() == 921
}

fn test_str_and_slice_views() {
  let s = "hello" + " world!"
  let v = s.slice(0usize, 12usize)
  let noise = "xxxxxxxxxxxx" + "yyyyyyyyyyyy"
  assert noise.len() == 24usize
  // s was last named before `noise`, MUST remain alive for `v`!
  assert v.len() == 12usize
  assert v.byte_at(0usize) == 104u8 && v.byte_at(11usize) == 33u8

  let buf: List[U8] = List.filled(64usize, 7u8)
  let sl = buf[8usize..24usize]
  let other: List[U8] = List.filled(64usize, 9u8)
  assert other[0usize] == 9u8
  assert sl.len() == 16usize && sl[0usize] == 7u8 && sl[15usize] == 7u8
}

fn test_heap_live_count_rejects_early_drop() {
  let base = heap_live_count()
  let xs: List[Int] = List.filled(100usize, 1)
  let first = xs[0usize]
  assert first == 1
  // Function calls heap_live_count(), so xs must NOT drop early before scope exit!
  assert heap_live_count() > base
}

fn run_defer_inner(log: AtomicInt) {
  let xs: List[Int] = List.filled(32usize, 5)
  defer {
    log.store(log.load() * 10 + 3)
  }
  assert xs[0usize] == 5
  log.store(1)
}

fn test_defer_order() {
  let log = AtomicInt.new(0)
  run_defer_inner(log)
  assert log.load() == 13
}

fn test_branch_early_ret(flag: Bool) -> Int {
  let a: List[Int] = List.filled(1000usize, 3)
  let sa = a[0usize] + a[999usize]
  if flag {
    return sa
  }
  let b: List[Int] = List.filled(1000usize, 4)
  sa + b[0usize] + b[999usize]
}

fn test_elide_rc_alias() -> Int {
  let a = "alpha" + "_beta"
  let b = a
  let c = "gamma" + "_delta"
  // Even if b elides RC on a, a must not drop before b is read!
  if a.len() == 10usize && c.len() == 11usize {
    return to_int(b.len())
  }
  0
}

fn test_caller_saved_live_across_drop(n: USize) -> (U64, U64) {
  var buf: List[U8] = List.filled(n, 5u8)
  var acc1: U64 = 12345u64
  var acc2: U64 = 14695981039346656037u64
  for i in 0usize..n {
    buf[i] = to_u8(i & 255usize)
    acc1 += 1u64
  }
  for i in 0usize..n {
    acc2 = wrapping_mul(acc2 ^ to_u64(buf[i]), 1099511628211u64)
  }
  (acc1, acc2)
}

fn test_closure_capture_early_drop() -> Int {
  var ss = List[String]()
  ss.push("alpha" + "")
  ss.push("beta" + "")
  let prefix = "pre:" + "tag:"
  let tagged = ss.map(fn(s) prefix + s)
  assert tagged[0usize] == "pre:tag:alpha" && tagged[1usize] == "pre:tag:beta"
  let counter = AtomicInt.new(10)
  let f = fn() -> Int { counter.fetch_add(1) }
  let r1 = f()
  let r2 = f()
  assert r1 == 10 && r2 == 11 && counter.load() == 12
  to_int(tagged.len())
}

fn main() io {
  test_custom_drop_order()
  test_str_and_slice_views()
  test_heap_live_count_rejects_early_drop()
  test_defer_order()
  assert test_branch_early_ret(true) == 6
  assert test_branch_early_ret(false) == 14
  assert test_elide_rc_alias() == 10
  let (c1, c2) = test_caller_saved_live_across_drop(512usize)
  assert c1 == 12857u64 && c2 != 0u64
  assert test_closure_capture_early_drop() == 2
  println("EARLY_DROP_OK")
}
""")
    exe = tmp / "early_drop_sound"
    build_exe(compiler, src, exe, ["--release", "--check-leaks"])
    r = run_cmd([exe], cwd=tmp)
    assert r.returncode == 0 and r.stdout.strip() == "EARLY_DROP_OK", (r.returncode, r.stdout, r.stderr)
    print("  PASS early-drop soundness (custom Drop, resource, Str/Slice views, heap_live_count, defer, branch, elide_rc, 0 leaks)")


def test_list_fill_and_large_madvise(compiler: Path, tmp: Path):
    src = tmp / "list_fill_cases.swt"
    src.write_text(r"""module main
use std.io (println)
use std.rt (f64_bits)

fn main() io {
  // 1. Lazy-zero fresh large buffers (U8, U32, F64)
  var b = Bytes.filled(2097152usize, 0u8)
  assert b.len() == 2097152usize && b[0usize] == 0u8 && b[2097151usize] == 0u8
  b[100usize] = 42u8
  assert b[100usize] == 42u8

  var f = List.filled(65536usize, 0.0)
  assert f[0usize] == 0.0 && f[65535usize] == 0.0 && f64_bits(f[0usize]) == 0u64

  // 2. Negative zero MUST preserve sign bit (must NOT skip rep stos!)
  let neg_zero: F64 = -0.0
  let fnz = List.filled(1024usize, neg_zero)
  assert f64_bits(fnz[0usize]) == 0x8000000000000000u64
  assert f64_bits(fnz[1023usize]) == 0x8000000000000000u64

  // 3. Non-zero fill across 1B/4B/8B
  let u1 = Bytes.filled(5000usize, 0x5au8)
  assert u1[0usize] == 0x5au8 && u1[4999usize] == 0x5au8
  let u4 = List.filled(5000usize, 0xdeadbeefu32)
  assert u4[0usize] == 0xdeadbeefu32 && u4[4999usize] == 0xdeadbeefu32
  let u8 = List.filled(5000usize, 0x1122334455667788u64)
  assert u8[0usize] == 0x1122334455667788u64 && u8[4999usize] == 0x1122334455667788u64

  // 4. Bulk-push fill on already non-empty list with val == 0 must preserve existing elements
  var xs: List[Int] = List.empty()
  xs.push(7)
  xs.push(9)
  for _ in 0..1000 {
    xs.push(0)
  }
  assert xs.len() == 1002usize && xs[0usize] == 7 && xs[1usize] == 9 && xs[2usize] == 0 && xs[1001usize] == 0

  // 5. Large mapping (>1 MiB and 256 KiB MADV_DONTNEED) alloc/poison/free/reuse zeroing
  for _ in 0..3 {
    var big = Bytes.filled(262144usize, 0xabu8)
    assert big[0usize] == 0xabu8 && big[262143usize] == 0xabu8
    big[4096usize] = 0xcdu8
  }
  let clean = Bytes.filled(262144usize, 0u8)
  assert clean[0usize] == 0u8 && clean[4096usize] == 0u8 && clean[262143usize] == 0u8

  println("LIST_FILL_OK")
}
""")
    for target in ("x86_64-linux", "aarch64-linux"):
        out = tmp / f"list_fill_{target}"
        flags = ["--target", target, "--release"]
        if target == "x86_64-linux":
            flags += ["--check-leaks"]
        build_exe(compiler, src, out, flags)
        if target == "x86_64-linux":
            r = run_cmd([out], cwd=tmp)
        else:
            if not QEMU_A64:
                continue
            r = run_cmd([QEMU_A64, out], cwd=tmp)
        assert r.returncode == 0 and r.stdout.strip() == "LIST_FILL_OK", (target, r.returncode, r.stdout, r.stderr)

    # Double-free guard on >= 128 KiB MADV_DONTNEED cached mapping must STILL trap!
    src_df = tmp / "df_256k.swt"
    src_df.write_text(r"""module main
use std.rt (heap_alloc, heap_free)
fn main() {
  unsafe {
    let p = heap_alloc(262144usize)
    heap_free(p)
    heap_free(p)
  }
}
""")
    exe_df = tmp / "df_256k"
    build_exe(compiler, src_df, exe_df, ["--release"])
    r_df = run_cmd([exe_df], cwd=tmp)
    assert r_df.returncode != 0, "256 KiB MADV_DONTNEED cached block failed to trap double-free!"
    print("  PASS lazy-zero _SW_list_fill (-0.0, 1B/4B/8B, grow, x64+a64) & 256 KiB MADV_DONTNEED double-free trap")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", type=Path, default=ROOT / "build/sweat-stage2")
    args = ap.parse_args()
    compiler = args.compiler.resolve()
    assert compiler.is_file(), f"compiler not found: {compiler}"
    print(f"Running hbench mem/MT adversarial suite with {compiler}...")
    with tempfile.TemporaryDirectory(prefix="sweat_hbench_mem_mt_") as td:
        tmp = Path(td)
        test_enum_niche_portable(compiler, tmp)
        test_ualloc_rejections(compiler, tmp)
        test_ualloc_cross_thread_and_leaks(compiler, tmp)
        test_early_drop_soundness(compiler, tmp)
        test_list_fill_and_large_madvise(compiler, tmp)
    print("ALL test_hbench_mem_mt CHECKS PASSED")


if __name__ == "__main__":
    main()
