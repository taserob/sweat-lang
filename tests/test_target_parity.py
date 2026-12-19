#!/usr/bin/env python3
"""Comprehensive Target Parity Test Suite (Wave 3).

Verifies all four Wave 3 Target Parity deliverables end-to-end:
  1. Zero-Libc Static PIE Size Invariants:
     - examples/hello --strip == 840 B (x86-64) & 792 B (AArch64), 0 PT_INTERP, 0 SWLN
  2. AArch64 Wave 2 Parity (verified under /usr/bin/qemu-aarch64-static, 0 heap leaks):
     - Drop trait & `with ... as` RAII (LIFO, drop flags, Enter, wildcard drops, early return/?/fail/break)
     - Box[T] & Weak[T] split strong/weak RC (recursive AST, cycles, 2047-node tree, MT ARMv8.0 LL/SC atomics)
     - Operator overloading (Add/Sub/Mul/Div/Rem/Neg/Eq/Ord + compound +=..%= on heap structs)
     - @derive(Eq, Hash, Json, Debug) on enums (Map[Enum, T], json.parse, recursive Box)
     - Custom Iterator trait (owned & inout, break/continue/early return, DropIter)
     - Executable contracts (requires/ensures/result/old + trapping backtrace checks)
     - SyncMutex[T] & SyncChannel[T] across OS threads (AArch64 SYS_futex=98 + LL/SC atomics)
     - All 8 List HOFs (map/filter/fold/sort/sort_by/any/all/find, stability, fn-refs, F64/F32/String/Struct)
     - Algebraic effects (tail-resumptive O(1) stack 5000 performs, non-tail deep handlers, nested handlers,
       deep abort unwinding w/ 0 leaks, 4-OS-thread per-TID TLS effects w/ 0 leaks)
     - comptime evaluation, reflection intrinsics (NK_EX_CT_LIST), hygienic macros
     - On-demand .sweat_line PIE panic backtraces (X29 FP walk: assert, panic, OOB, div0, shift, overflow, contracts)
  3. Wasm32 Wave 2 Parity (verified via Node WebAssembly.validate + WASI, 0 heap leaks):
     - Drop/with, Box/Weak, operator overloading, enum @derive, custom Iterator, contracts (+ unreachable traps),
       all 8 List HOFs, comptime/reflection/macros, zero-import Wave 2 library
  4. Native macOS ARM64 Mach-O (--target macos-aarch64) & Windows x86-64 PE32+ (--target windows-x64):
     - Strict Python header/segment/section/load-command/IAT parsers + llvm-objdump disassembly
  5. Opt-In C FFI Linking (--link-c, -l, -L, -Wl,, .o/.a/.so) & `sweat bindgen <header.h>`:
     - Live compiled C .so/.a/.o libraries called from Sweat via generated bindings + cache separation
"""

import argparse
import os
import re
import shutil
import sqlite3
import struct
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
QEMU_A64 = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64") or "/usr/bin/qemu-aarch64"
NODE = shutil.which("node") or "/usr/bin/node"
READELF = shutil.which("readelf") or "/usr/bin/readelf"
LLVM_OBJDUMP = shutil.which("llvm-objdump") or "/usr/bin/llvm-objdump"
CC = shutil.which("cc") or "/usr/bin/cc"
AR = shutil.which("ar") or "/usr/bin/ar"

passed = 0
failed = 0


def check(cond, name, detail=""):
    global passed, failed
    if cond:
        passed += 1
        print(f"  [PASS] {name}")
    else:
        failed += 1
        print(f"  [FAIL] {name}")
        if detail:
            print(f"         {detail}")


def run_cmd(args, cwd=None, timeout=90):
    return subprocess.run(args, cwd=cwd, capture_output=True, text=True, timeout=timeout)


def make_pkg(td, name, src, kind=None):
    d = os.path.join(td, name)
    os.makedirs(os.path.join(d, "src"), exist_ok=True)
    if kind:
        manifest = f'{{"name":"{name}","version":"0.1.0","entry":"src/main.swt","kind":"{kind}"}}\n'
    else:
        manifest = f'{{"name":"{name}","version":"0.1.0","entry":"src/main.swt"}}\n'
    with open(os.path.join(d, "sweat.json"), "w") as f:
        f.write(manifest)
    with open(os.path.join(d, "src", "main.swt"), "w") as f:
        f.write(src)
    return d


def make_a64_file(td, name, src):
    p = os.path.join(td, name + ".swt")
    with open(p, "w") as f:
        f.write(src)
    return p


def build_a64(compiler, target_path, out_path, extra_args=None):
    cmd = [compiler, "build", target_path, "--target", "aarch64", "--no-cache", "-o", out_path, "--human"]
    if extra_args:
        cmd.extend(extra_args)
    return run_cmd(cmd)


def run_a64(bin_path, timeout=90):
    return run_cmd([QEMU_A64, bin_path], timeout=timeout)


def run_a64_suite(compiler, td):
    print("\n" + "=" * 72)
    print("PART A: AArch64 Wave 2 Feature Parity & .sweat_line PIE Backtraces (QEMU)")
    print("=" * 72)

    # A0. Stripped hello binary invariant + ZERO SWLN bytes
    hello_dir = os.path.join(ROOT, "examples", "hello")
    hx = os.path.join(td, "hello_x64_strip")
    ha = os.path.join(td, "hello_a64_strip")
    bx = run_cmd([compiler, "build", hello_dir, "--strip", "--no-cache", "-o", hx, "--human"])
    ba = build_a64(compiler, hello_dir, ha, ["--strip"])
    sz_x = os.path.getsize(hx) if bx.returncode == 0 else -1
    sz_a = os.path.getsize(ha) if ba.returncode == 0 else -1
    raw_a = open(ha, "rb").read() if ba.returncode == 0 else b""
    ph_a = run_cmd([READELF, "-l", ha]).stdout if ba.returncode == 0 else ""
    ra = run_a64(ha) if ba.returncode == 0 else ba
    check(
        bx.returncode == 0 and sz_x == 840,
        f"A0a. x86-64 examples/hello --strip == 840 B (got {sz_x} B)",
        bx.stderr,
    )
    check(
        ba.returncode == 0 and sz_a == 792 and b"SWLN" not in raw_a
        and "INTERP" not in ph_a and ra.returncode == 0 and ra.stdout.strip() == "Hello, world!",
        f"A0b. AArch64 examples/hello --strip == 792 B, 0 PT_INTERP, 0 SWLN, QEMU ok (got {sz_a} B)",
        ba.stderr + ra.stderr,
    )

    abi_source = os.path.join(ROOT, "tests", "fixtures", "linux_abi.swt")
    for target, runner in (("x86_64-linux", []), ("aarch64-linux", [QEMU_A64])):
        work = os.path.join(td, target)
        os.mkdir(work)
        binary = os.path.join(work, "abi")
        built = run_cmd([compiler, "build", abi_source, "--target", target, "--no-cache", "-o", binary])
        ran = run_cmd([*runner, binary], cwd=work) if built.returncode == 0 else built
        ok = False
        if ran.returncode == 0:
            with sqlite3.connect(f"file:{work}/abi.sqlite?mode=ro", uri=True) as db:
                ok = db.execute("SELECT n FROM sample").fetchall() == [(37,)]
        check(ok and ran.stdout.strip() == "linux ABI ok",
              f"Filesystem, poll, epoll and SQLite interoperation on {target}", ran.stderr)

    # Force a literal beyond ADR's 1 MiB range and exercise pattern locals
    # after the compiler has recomputed instruction and stack layouts.
    large_src = """module main
use std.rt (str_len)
fn padding() -> String { "PADDING" }
fn counts(total: USize, matched: USize) -> (USize, USize, USize) {
  (total, matched, total - matched)
}
fn main() -> Unit {
  assert str_len(padding()) == 1048576usize
  let (total, matched, skipped) = counts(3usize, 1usize)
  assert total == 3usize && matched == 1usize && skipped == 2usize
}
""".replace("PADDING", "x" * 1048576)
    large_path = make_a64_file(td, "large_image", large_src)
    large_bin = os.path.join(td, "large_image")
    built = build_a64(compiler, large_path, large_bin)
    ran = run_a64(large_bin) if built.returncode == 0 else built
    check(ran.returncode == 0, "AArch64 large image literals and tuple destructuring", ran.stderr)

    shift_src = """module main
use std.io (println)
fn i8_case(value: I8, count: I8) -> Bool {
  (value << count) < 0i8
}
fn i16_case(value: I16, count: I16) -> Bool {
  (value << count) < 0i16
}
fn i32_case(value: I32, count: I32) -> Bool {
  (value << count) < 0i32
}
fn u16_case(value: U16, count: U16) -> Bool {
  (value << count) == 0u16
}
fn main() io -> Unit {
  if i8_case(64i8, 1i8) { println("i8 ok") }
  if i16_case(16384i16, 1i16) { println("i16 ok") }
  if i32_case(1073741824i32, 1i32) { println("i32 ok") }
  if u16_case(32768u16, 1u16) { println("u16 ok") }
}
"""
    shift_path = make_a64_file(td, "narrow_shift", shift_src)
    shift_bin = os.path.join(td, "narrow_shift")
    built = build_a64(compiler, shift_path, shift_bin)
    ran = run_a64(shift_bin) if built.returncode == 0 else built
    check(ran.returncode == 0 and ran.stdout.splitlines() == ["i8 ok", "i16 ok", "i32 ok", "u16 ok"],
          "AArch64 variable left shifts retain their declared width and sign", ran.stderr + ran.stdout)

    # A1. Drop trait & with RAII (LIFO, drop flags, Enter, wildcard, early return/?/fail/break, 0 leaks)
    print("\n--- A1. AArch64 Drop Trait & with RAII ---")
    a1_src = r"""
module main

use std.io (println)
use std.rt (heap_live_count)
use std.thread (AtomicInt)

struct Guard {
  id: Int
  log: Box[List[Int]]
  label: String
}

impl Drop for Guard {
  fn drop(inout self) -> Unit {
    var xs = self.log.get()
    xs.push(self.id)
    self.log.set(xs)
  }
}

struct Session {
  token: String
  log: Box[List[Int]]
}

struct Handle {
  id: Int
  log: Box[List[Int]]
}

impl Drop for Session {
  fn drop(inout self) -> Unit {
    var xs = self.log.get()
    xs.push(900)
    self.log.set(xs)
  }
}

impl Drop for Handle {
  fn drop(inout self) -> Unit {
    var xs = self.log.get()
    xs.push(self.id)
    self.log.set(xs)
  }
}

impl Enter for Session {
  type Output = Handle
  fn enter(ref self) -> Handle {
    var xs = self.log.get()
    xs.push(100)
    self.log.set(xs)
    Handle(id: 200, log: self.log)
  }
}

enum Wrap {
  empty
  full(Guard)
}

fn early_ret_with(log: Box[List[Int]], bail: Bool) -> Int {
  with Guard(id: 10, log: log, label: "outer-" + "g") as _ {
    with Guard(id: 20, log: log, label: "inner-" + "g") as g2 {
      if bail {
        return 77
      }
      let _ = g2.id
    }
    return 88
  }
}

fn may_fail(ok: Bool) fails String -> Int {
  if !ok {
    fail "nope-" + "err"
  }
  42
}

fn try_in_with(log: Box[List[Int]], ok: Bool) fails String -> Int {
  with Guard(id: 30, log: log, label: "try-" + "g") as _ {
    let v = may_fail(ok)?
    v + 1
  }
}

fn run_a1() -> Unit {
  let empty_list: List[Int] = List.empty()
  let log = Box.new(empty_list)

  /* LIFO & conditional drop flag */
  if true {
    let g1 = Guard(id: 1, log: log, label: "a" + "1")
    let g2 = Guard(id: 2, log: log, label: "b" + "2")
    let _ = g1.id + g2.id
  }
  assert log.get().len() == 2usize
  assert log.get().get(0usize).unwrap_or(0) == 2
  assert log.get().get(1usize).unwrap_or(0) == 1

  /* Enter + Handle + Session LIFO */
  if true {
    let r = with Session(token: "tok" + "1", log: log) as h {
      assert h.id == 200
      99
    }
    assert r == 99
  }
  let xs = log.get()
  assert xs.len() == 5usize
  assert xs.get(2usize).unwrap_or(0) == 100
  assert xs.get(3usize).unwrap_or(0) == 200
  assert xs.get(4usize).unwrap_or(0) == 900

  /* Early return from nested with */
  assert early_ret_with(log, true) == 77
  let xs2 = log.get()
  assert xs2.len() == 7usize
  assert xs2.get(5usize).unwrap_or(0) == 20
  assert xs2.get(6usize).unwrap_or(0) == 10

  /* ? propagation drops with guard cleanly */
  var failed_ok = false
  match try_in_with(log, false) {
    .ok(_) { assert false }
    .err(msg) {
      assert msg == "nope-err"
      failed_ok = true
    }
  }
  assert failed_ok
  assert log.get().get(7usize).unwrap_or(0) == 30

  /* Enum holding Drop + List[Guard] */
  if true {
    let w = Wrap.full(Guard(id: 40, log: log, label: "enum" + "g"))
    match w {
      .full(g) { assert g.id == 40 }
      .empty { assert false }
    }
  }
  assert log.get().get(8usize).unwrap_or(0) == 40

  if true {
    var gs: List[Guard] = List.empty()
    gs.push(Guard(id: 51, log: log, label: "l" + "1"))
    gs.push(Guard(id: 52, log: log, label: "l" + "2"))
  }
  assert log.get().len() == 11usize
}

fn main() io -> Unit {
  run_a1()
  assert heap_live_count() == 0
  println("A1_OK")
}
"""
    p1 = make_a64_file(td, "a1_drop_with", a1_src)
    b1 = os.path.join(td, "a1_drop_with_bin")
    c1 = build_a64(compiler, p1, b1)
    r1 = run_a64(b1) if c1.returncode == 0 else c1
    check(c1.returncode == 0 and r1.returncode == 0 and r1.stdout.strip() == "A1_OK",
          "A1. Drop & with RAII (LIFO, Enter, early return, ?, enum Drop, List[Guard], 0 leaks)",
          c1.stderr + r1.stderr)

    # A2. Box[T] & Weak[T] split RC (recursive AST, cycle, 2047-node tree, MT LL/SC atomics, 0 leaks)
    print("\n--- A2. AArch64 Box[T] & Weak[T] Split RC (incl. MT LL/SC Atomics) ---")
    a2_src = r"""
module main

use std.io (println)
use std.rt (heap_live_count)
use std.thread (Thread)

enum Tree {
  leaf(Int)
  branch(Box[Tree], Box[Tree])
}

fn make_tree(depth: Int, seed: Int) -> Box[Tree] {
  if depth == 0 {
    return Box.new(Tree.leaf(seed))
  }
  Box.new(Tree.branch(make_tree(depth - 1, seed * 2), make_tree(depth - 1, seed * 2 + 1)))
}

fn sum_tree(ref t: Tree) -> Int {
  match t {
    .leaf(v) { v }
    .branch(l, r) { sum_tree(l.get()) + sum_tree(r.get()) }
  }
}

struct Node {
  val: Int
  tag: String
  parent: Weak[Node]
  child: Option[Box[Node]]
}

fn run_a2() -> Unit {
  /* 1. 2047-node binary tree */
  let big = make_tree(10, 1)
  assert sum_tree(big.get()) > 0

  /* 2. Parent-child cycle broken via Weak[Node] */
  var w_keep: Weak[Node] = Weak.empty()
  if true {
    let p = Box.new(Node(val: 10, tag: "root" + "!", parent: Weak.empty(), child: Option.none))
    let pw = p.downgrade()
    assert p.strong_count() == 1
    assert p.weak_count() == 1
    let c = Box.new(Node(val: 20, tag: "child" + "!", parent: pw, child: Option.none))
    var pv = p.get()
    pv.child = Option.some(c)
    p.set(pv)
    /* Auto-deref field & upgrade */
    assert p.val == 10
    match p.child {
      .some(cb) {
        assert cb.val == 20
        match cb.parent.upgrade() {
          .some(up) { assert up.val == 10 }
          .none { assert false }
        }
      }
      .none { assert false }
    }
    w_keep = p.downgrade()
    assert w_keep.strong_count() == 1
  }
  /* After block, strong_count == 0, upgrade returns none, cycle freed cleanly */
  assert w_keep.strong_count() == 0
  assert w_keep.upgrade().is_none()

  /* 3. Multi-threaded ARMv8.0 LL/SC atomic Box/Weak stress across 4 OS threads */
  let shared = Box.new("shared-" + "payload")
  let s1 = shared
  let s2 = shared
  let w1 = shared.downgrade()
  let w2 = shared.downgrade()
  let t1 = Thread.start(fn() -> Int {
    var i = 0
    var acc = 0
    while i < 200 {
      let c = s1
      if c.get() == "shared-payload" { acc += 1 }
      i += 1
    }
    acc
  })
  let t2 = Thread.start(fn() -> Int {
    var i = 0
    var acc = 0
    while i < 200 {
      let w = s2.downgrade()
      match w.upgrade() {
        .some(b) { if b.get() == "shared-payload" { acc += 1 } }
        .none {}
      }
      i += 1
    }
    acc
  })
  let t3 = Thread.start(fn() -> Int {
    var i = 0
    var acc = 0
    while i < 200 {
      match w1.upgrade() {
        .some(b) { if b.get() == "shared-payload" { acc += 1 } }
        .none {}
      }
      i += 1
    }
    acc
  })
  let t4 = Thread.start(fn() -> Int {
    var i = 0
    var acc = 0
    while i < 200 {
      let wc = w2
      if wc.strong_count() >= 1 { acc += 1 }
      i += 1
    }
    acc
  })
  assert t1.join() == 200
  assert t2.join() == 200
  assert t3.join() == 200
  assert t4.join() == 200
}

fn main() io -> Unit {
  run_a2()
  assert heap_live_count() == 0
  println("A2_OK")
}
"""
    p2 = make_a64_file(td, "a2_box_weak", a2_src)
    b2 = os.path.join(td, "a2_box_weak_bin")
    c2 = build_a64(compiler, p2, b2)
    r2 = run_a64(b2) if c2.returncode == 0 else c2
    check(c2.returncode == 0 and r2.returncode == 0 and r2.stdout.strip() == "A2_OK",
          "A2. Box[T] & Weak[T] (2047-node tree, cycles, auto-deref, 4-thread LL/SC atomics, 0 leaks)",
          c2.stderr + r2.stderr)

    # A3. Operator overloading, enum @derive(Eq, Hash, Json, Debug), custom Iterator, comptime/macros
    print("\n--- A3. AArch64 Ops, Enum @derive, Custom Iterator, Comptime/Macros ---")
    a3_src = r"""
module main

use std.io (println)
use std.rt (heap_live_count)
use std.json (parse)

macro twice(x) {
  ($x) + ($x)
}

comptime fn ct_fib(n: Int) -> Int {
  if n <= 1 { return n }
  ct_fib(n - 1) + ct_fib(n - 2)
}

const FIB10: Int = comptime ct_fib(10)

struct Vec2 {
  x: Int
  y: Int
  name: String
}

impl Add for Vec2 {
  fn add(ref self, other: Vec2) -> Vec2 {
    Vec2(x: self.x + other.x, y: self.y + other.y, name: self.name + "+" + other.name)
  }
}
impl Sub for Vec2 {
  fn sub(ref self, other: Vec2) -> Vec2 {
    Vec2(x: self.x - other.x, y: self.y - other.y, name: self.name + "-" + other.name)
  }
}
impl Mul for Vec2 {
  fn mul(ref self, other: Vec2) -> Vec2 {
    Vec2(x: self.x * other.x, y: self.y * other.y, name: self.name + "*")
  }
}
impl Div for Vec2 {
  fn div(ref self, other: Vec2) -> Vec2 {
    Vec2(x: self.x / other.x, y: self.y / other.y, name: self.name + "/")
  }
}
impl Rem for Vec2 {
  fn rem(ref self, other: Vec2) -> Vec2 {
    Vec2(x: self.x % other.x, y: self.y % other.y, name: self.name + "%")
  }
}
impl Neg for Vec2 {
  fn neg(ref self) -> Vec2 {
    Vec2(x: -self.x, y: -self.y, name: "-" + self.name)
  }
}
impl Eq for Vec2 {
  fn eq(ref self, ref other: Vec2) -> Bool {
    self.x == other.x && self.y == other.y
  }
}
impl Ord for Vec2 {
  fn cmp(ref self, ref other: Vec2) -> Int {
    if self.x != other.x { return self.x - other.x }
    self.y - other.y
  }
}

@derive(Eq, Hash, Json, Debug)
enum Expr {
  zero
  lit(Int)
  pair(a: Int, label: String)
  add(Box[Expr], Box[Expr])
}

struct StepRange {
  cur: Int
  stop: Int
  step: Int
}

impl Iterator for StepRange {
  type Item = Int
  fn next(inout self) -> Option[Int] {
    if self.cur >= self.stop {
      return Option.none
    }
    let v = self.cur
    self.cur += self.step
    Option.some(v)
  }
}

fn run_a3() -> Unit {
  /* 1. Operator overloading + compound assignment on heap structs */
  var a = Vec2(x: 10, y: 20, name: "a" + "0")
  let b = Vec2(x: 3, y: 4, name: "b" + "0")
  assert (a + b) == Vec2(x: 13, y: 24, name: "")
  assert (a - b) == Vec2(x: 7, y: 16, name: "")
  assert (a * b) == Vec2(x: 30, y: 80, name: "")
  assert (a / b) == Vec2(x: 3, y: 5, name: "")
  assert (a % b) == Vec2(x: 1, y: 0, name: "")
  assert (-b) == Vec2(x: -3, y: -4, name: "")
  assert b < a && a > b && b <= a && a >= b && a != b
  a += b
  assert a.x == 13 && a.y == 24
  a -= b
  assert a.x == 10 && a.y == 20

  /* 2. @derive(Eq, Hash, Json, Debug) on recursive enum + Map[Expr, Int] */
  let e1 = Expr.add(Box.new(Expr.lit(2)), Box.new(Expr.pair(a: 3, label: "hi" + "!")))
  let e2 = Expr.add(Box.new(Expr.lit(2)), Box.new(Expr.pair(a: 3, label: "hi" + "!")))
  let e3 = Expr.zero
  assert e1 == e2
  assert e1 != e3
  var mp: Map[Expr, Int] = Map.empty()
  mp.set(e1, 100)
  mp.set(e3, 200)
  assert mp.get(e2).unwrap_or(0) == 100
  assert mp.get(Expr.zero).unwrap_or(0) == 200
  let j = e1.to_json()
  assert j.len() > 10usize
  let jp = parse(j)
  assert jp.is_ok()
  let dbg = "{e1}"
  assert dbg.len() > 5usize

  /* 3. Custom Iterator (owned & inout) */
  var sum1 = 0
  for v in StepRange(cur: 1, stop: 10, step: 2) {
    sum1 += v
  }
  assert sum1 == 25
  var sr = StepRange(cur: 0, stop: 20, step: 3)
  var sum2 = 0
  for v in inout sr {
    if v >= 9 { break }
    sum2 += v
  }
  assert sum2 == 9
  assert sr.cur == 12

  /* 4. comptime, reflection (@type_name, @field_names NK_EX_CT_LIST), hygienic macro */
  assert FIB10 == 55
  assert twice!(21) == 42
  assert @type_name(Vec2) == "Vec2"
  assert @field_count(Vec2) == 3
  let fnames = @field_names(Vec2)
  assert fnames.len() == 3usize
  assert fnames.get(0usize).unwrap_or("") == "x"
  assert fnames.get(2usize).unwrap_or("") == "name"
}

fn main() io -> Unit {
  run_a3()
  assert heap_live_count() == 0
  println("A3_OK")
}
"""
    p3 = make_a64_file(td, "a3_ops_enum_iter", a3_src)
    b3 = os.path.join(td, "a3_ops_enum_iter_bin")
    c3 = build_a64(compiler, p3, b3)
    r3 = run_a64(b3) if c3.returncode == 0 else c3
    check(c3.returncode == 0 and r3.returncode == 0 and r3.stdout.strip() == "A3_OK",
          "A3. Ops, enum @derive(Eq,Hash,Json,Debug), Map[Enum,T], Iterator, comptime/macros (0 leaks)",
          c3.stderr + r3.stderr)

    # A4. SyncMutex[T] & SyncChannel[T] (futex=98 + LL/SC) + All 8 List HOFs
    print("\n--- A4. AArch64 SyncMutex, SyncChannel & All 8 List HOFs ---")
    a4_src = r"""
module main

use std.io (println)
use std.rt (heap_live_count)
use std.thread (Thread, SyncMutex, SyncChannel)

struct Rec {
  key: Int
  tag: String
}

fn triple(x: Int) -> Int { x * 3 }

fn run_a4() -> Unit {
  /* 1. All 8 List HOFs (Int, F64, String, Struct stability, MF_FN_REF, 0 leaks) */
  var xs: List[Int] = List.empty()
  xs.push(5)
  xs.push(1)
  xs.push(4)
  xs.push(2)
  xs.push(3)
  let m1 = xs.map(triple)
  assert m1.len() == 5usize && m1.get(0usize).unwrap_or(0) == 15 && m1.get(4usize).unwrap_or(0) == 9
  let fl = xs.filter(fn(x: Int) -> Bool { x % 2 == 0 })
  assert fl.len() == 2usize && fl.get(0usize).unwrap_or(0) == 4 && fl.get(1usize).unwrap_or(0) == 2
  let sm = xs.fold(0, fn(acc: Int, x: Int) -> Int { acc + x })
  assert sm == 15
  let so = xs.sort()
  assert so.get(0usize).unwrap_or(0) == 1 && so.get(4usize).unwrap_or(0) == 5
  let sd = xs.sort_by(fn(a: Int, b: Int) -> Int { b - a })
  assert sd.get(0usize).unwrap_or(0) == 5 && sd.get(4usize).unwrap_or(0) == 1
  assert xs.any(fn(x: Int) -> Bool { x == 4 }) && !xs.any(fn(x: Int) -> Bool { x == 9 })
  assert xs.all(fn(x: Int) -> Bool { x > 0 }) && !xs.all(fn(x: Int) -> Bool { x < 5 })
  assert xs.find(fn(x: Int) -> Bool { x > 3 }).unwrap_or(0) == 5
  assert xs.find(fn(x: Int) -> Bool { x > 9 }).is_none()

  /* F64 sort + String sort + stable struct sort_by */
  var fs: List[F64] = List.empty()
  fs.push(3.5)
  fs.push(-1.25)
  fs.push(0.5)
  let fso = fs.sort()
  assert fso.get(0usize).unwrap_or(0.0) == -1.25 && fso.get(2usize).unwrap_or(0.0) == 3.5

  var ws: List[String] = List.empty()
  ws.push("pear" + "!")
  ws.push("apple" + "!")
  ws.push("banana" + "!")
  let wso = ws.sort()
  assert wso.get(0usize).unwrap_or("") == "apple!" && wso.get(2usize).unwrap_or("") == "pear!"

  var rs: List[Rec] = List.empty()
  rs.push(Rec(key: 2, tag: "first" + "2"))
  rs.push(Rec(key: 1, tag: "only" + "1"))
  rs.push(Rec(key: 2, tag: "second" + "2"))
  let rso = rs.sort_by(fn(a: Rec, b: Rec) -> Bool { a.key < b.key })
  assert rso.get(0usize).unwrap_or(Rec(key: 0, tag: "")).tag == "only1"
  assert rso.get(1usize).unwrap_or(Rec(key: 0, tag: "")).tag == "first2"
  assert rso.get(2usize).unwrap_or(Rec(key: 0, tag: "")).tag == "second2"

  /* 2. SyncMutex[Int] + SyncMutex[Rec] across 4 OS threads */
  let mtx = SyncMutex.new(0)
  assert mtx.try_lock() && !mtx.try_lock()
  mtx.unlock()
  let smtx = SyncMutex.new(Rec(key: 0, tag: "init" + "!"))
  let m1 = mtx
  let m2 = mtx
  let m3 = mtx
  let m4 = mtx
  let s1 = smtx
  let s2 = smtx
  let t1 = Thread.start(fn() -> Int {
    var i = 0
    while i < 250 { m1.lock(); m1.set(m1.get() + 1); m1.unlock(); i += 1 }
    1
  })
  let t2 = Thread.start(fn() -> Int {
    var i = 0
    while i < 250 { m2.lock(); m2.set(m2.get() + 1); m2.unlock(); i += 1 }
    2
  })
  let t3 = Thread.start(fn() -> Int {
    var i = 0
    while i < 250 {
      m3.lock(); m3.set(m3.get() + 1); m3.unlock()
      s1.lock()
      let cur = s1.get()
      s1.set(Rec(key: cur.key + 1, tag: "t3-" + "ok"))
      s1.unlock()
      i += 1
    }
    3
  })
  let t4 = Thread.start(fn() -> Int {
    var i = 0
    while i < 250 {
      m4.lock(); m4.set(m4.get() + 1); m4.unlock()
      s2.lock()
      let cur = s2.get()
      s2.set(Rec(key: cur.key + 1, tag: "t4-" + "ok"))
      s2.unlock()
      i += 1
    }
    4
  })
  assert t1.join() == 1 && t2.join() == 2 && t3.join() == 3 && t4.join() == 4
  assert mtx.get() == 1000
  assert smtx.get().key == 500

  /* 3. Bounded MPMC SyncChannel[String] (cap=3) across 2 producers + 2 consumers + unread drop */
  let ch: SyncChannel[String] = SyncChannel.new(3usize)
  assert ch.try_recv().is_none()
  let p_a = ch
  let p_b = ch
  let c_a = ch
  let c_b = ch
  let tp1 = Thread.start(fn() -> Int {
    var i = 0
    while i < 20 { assert p_a.send("item-" + "a"); i += 1 }
    20
  })
  let tp2 = Thread.start(fn() -> Int {
    var i = 0
    while i < 20 { assert p_b.send("item-" + "b"); i += 1 }
    20
  })
  let tc1 = Thread.start(fn() -> Int {
    var got = 0
    while got < 20 {
      match c_a.recv() {
        .some(v) { assert v.len() == 6usize; got += 1 }
        .none { break }
      }
    }
    got
  })
  let tc2 = Thread.start(fn() -> Int {
    var got = 0
    while got < 20 {
      match c_b.recv() {
        .some(v) { assert v.len() == 6usize; got += 1 }
        .none { break }
      }
    }
    got
  })
  assert tp1.join() == 20 && tp2.join() == 20
  assert tc1.join() + tc2.join() == 40
  ch.close()
  assert ch.is_closed() && !ch.send("late" + "!")
  /* Channel dropped with unread heap strings -> 0 leaks */
  if true {
    let q: SyncChannel[String] = SyncChannel.new(2usize)
    assert q.send("unread-" + "1")
    assert q.send("unread-" + "2")
    assert q.len() == 2usize
  }
}

fn main() io -> Unit {
  run_a4()
  assert heap_live_count() == 0
  println("A4_OK")
}
"""
    # Fix inline semicolons in a4_src -> newlines for Sweat parser
    a4_src = a4_src.replace("; ", "\n      ")
    p4 = make_a64_file(td, "a4_sync_hof", a4_src)
    b4 = os.path.join(td, "a4_sync_hof_bin")
    c4 = build_a64(compiler, p4, b4)
    r4 = run_a64(b4) if c4.returncode == 0 else c4
    check(c4.returncode == 0 and r4.returncode == 0 and r4.stdout.strip() == "A4_OK",
          "A4. SyncMutex[T], SyncChannel[T] (futex+LL/SC, 4 threads) & all 8 List HOFs (0 leaks)",
          c4.stderr + r4.stderr)

    # A5. Algebraic Effects (tail-resumptive O(1) stack, non-tail, nested, abort unwind 0 leaks, 4-thread TLS)
    print("\n--- A5. AArch64 Algebraic Effects (Context Switch + MT TLS + Abort 0 Leaks) ---")
    a5_src = r"""
module main

use std.io (println)
use std.rt (heap_live_count)
use std.thread (Thread)

effect State[T] {
  fn get() -> T
  fn put(v: T) -> Unit
}

effect Abort {
  fn fail_now(code: Int) -> Int
}

effect Yield {
  fn emit(x: Int) -> Int
}

struct EffGuard {
  tag: String
  log: Box[List[Int]]
  id: Int
}

impl Drop for EffGuard {
  fn drop(inout self) -> Unit {
    var xs = self.log.get()
    xs.push(self.id)
    self.log.set(xs)
  }
}

fn counter_loop(n: Int) State[Int] -> Int {
  var i = 0
  while i < n {
    let cur = perform State[Int].get()
    perform State[Int].put(cur + 1)
    i += 1
  }
  perform State[Int].get()
}

fn deep_abort(depth: Int, log: Box[List[Int]]) Abort -> Int {
  let g = EffGuard(tag: "frame-" + "guard", log: log, id: depth)
  var tmp: List[String] = List.empty()
  tmp.push(g.tag + "!")
  if depth == 0 {
    return perform Abort.fail_now(42)
  }
  let sub = deep_abort(depth - 1, log)
  sub + 1
}

fn nested_eff() State[Int], Yield -> Int {
  let a = perform State[Int].get()
  let b = perform Yield.emit(a + 5)
  perform State[Int].put(b)
  perform State[Int].get()
}

fn run_a5() -> Unit {
  /* 1. Tail-resumptive O(1) stack: 5000 performs */
  var st = 10
  let r1 = handle {
    counter_loop(5000)
  } with State[Int] {
    fn get(resume) { resume(st) }
    fn put(v, resume) {
      st = v
      resume(())
    }
  }
  assert r1 == 5010 && st == 5010

  /* 2. Aborting handler across 8 frames drops all EffGuards in LIFO order with 0 leaks */
  let empty_l: List[Int] = List.empty()
  let log = Box.new(empty_l)
  let r2 = handle {
    deep_abort(7, log)
  } with Abort {
    fn fail_now(code, resume) { code * 10 }
  }
  assert r2 == 420
  assert log.get().len() == 8usize
  assert log.get().get(0usize).unwrap_or(-1) == 0
  assert log.get().get(7usize).unwrap_or(-1) == 7

  /* 3. Non-tail deep handler + nested State/Yield handlers */
  var s2 = 100
  let r3 = handle {
    handle {
      nested_eff()
    } with Yield {
      fn emit(x, resume) {
        let rest = resume(x * 2)
        rest + 7
      }
    }
  } with State[Int] {
    fn get(resume) { resume(s2) }
    fn put(v, resume) {
      s2 = v
      resume(())
    }
  }
  assert r3 == 217 && s2 == 210

  /* 4. Multi-threaded per-TID TLS effects across 4 OS threads (0 leaks) */
  let t1 = Thread.start(fn() -> Int {
    var x = 1
    handle { counter_loop(500) } with State[Int] {
      fn get(resume) { resume(x) }
      fn put(v, resume) {
        x = v
        resume(())
      }
    }
  })
  let t2 = Thread.start(fn() -> Int {
    var x = 2
    handle { counter_loop(500) } with State[Int] {
      fn get(resume) { resume(x) }
      fn put(v, resume) {
        x = v
        resume(())
      }
    }
  })
  let t3 = Thread.start(fn() -> Int {
    var x = 3
    handle { counter_loop(500) } with State[Int] {
      fn get(resume) { resume(x) }
      fn put(v, resume) {
        x = v
        resume(())
      }
    }
  })
  let t4 = Thread.start(fn() -> Int {
    let el: List[Int] = List.empty()
    let tlog = Box.new(el)
    let rv = handle { deep_abort(4, tlog) } with Abort {
      fn fail_now(code, resume) { code + 100 }
    }
    assert tlog.get().len() == 5usize
    rv
  })
  assert t1.join() == 501 && t2.join() == 502 && t3.join() == 503 && t4.join() == 142
}

fn main() io -> Unit {
  run_a5()
  assert heap_live_count() == 0
  println("A5_OK")
}
"""
    p5 = make_a64_file(td, "a5_effects", a5_src)
    b5 = os.path.join(td, "a5_effects_bin")
    c5 = build_a64(compiler, p5, b5)
    r5 = run_a64(b5) if c5.returncode == 0 else c5
    check(c5.returncode == 0 and r5.returncode == 0 and r5.stdout.strip() == "A5_OK",
          "A5. Algebraic effects (5000 tail-resumptive, non-tail, nested, abort Drop LIFO, 4-thread TLS, 0 leaks)",
          c5.stderr + r5.stderr)

    # A6. Executable contracts (passing + trapping) & On-Demand .sweat_line PIE Panic Backtraces
    print("\n--- A6. AArch64 Contracts & On-Demand .sweat_line PIE Backtraces ---")
    a6_ok_src = r"""
module main

use std.io (println)
use std.rt (heap_live_count)

fn bump(inout x: Int, delta: Int) -> Int {
  requires delta > 0
  ensures result == old(x) + delta && x == result
  x += delta
  x
}

fn main() io -> Unit {
  var v = 10
  assert bump(inout v, 5) == 15
  assert v == 15
  assert heap_live_count() == 0
  println("A6_PASS_OK")
}
"""
    p6_ok = make_a64_file(td, "a6_contracts_ok", a6_ok_src)
    b6_ok = os.path.join(td, "a6_contracts_ok_bin")
    c6_ok = build_a64(compiler, p6_ok, b6_ok)
    r6_ok = run_a64(b6_ok) if c6_ok.returncode == 0 else c6_ok
    check(c6_ok.returncode == 0 and r6_ok.returncode == 0 and r6_ok.stdout.strip() == "A6_PASS_OK",
          "A6a. Passing requires/ensures/old(...) contracts on AArch64 (0 leaks)",
          c6_ok.stderr + r6_ok.stderr)

    bt_cases = [
        (
            "a6_bt_assert",
            r"""module main
fn inner(x: Int) -> Int {
  assert x > 0
  x
}
fn middle(x: Int) -> Int {
  inner(x - 1)
}
fn outer(x: Int) -> Int {
  middle(x)
}
fn main() -> Unit {
  let _ = outer(1)
}
""",
            "panic: assertion failed at ",
            ["in inner", "#0 inner (", "#1 middle (", "#2 outer (", "#3 main ("],
            "A6b. AArch64 PIE backtrace: 4-frame assert failure",
        ),
        (
            "a6_bt_panic",
            r"""module main
use std.rt (panic)
fn leaf() -> Unit {
  panic("boom-a64\n")
}
fn mid() -> Unit {
  leaf()
}
fn main() -> Unit {
  mid()
}
""",
            "panic: boom-a64 at ",
            ["in leaf", "#0 leaf (", "#1 mid (", "#2 main ("],
            "A6c. AArch64 PIE backtrace: explicit std.rt.panic(msg)",
        ),
        (
            "a6_bt_oob",
            r"""module main
fn pick(i: USize) -> Int {
  let a: [Int; 3] = [10, 20, 30]
  a[i]
}
fn main() -> Unit {
  let _ = pick(5usize)
}
""",
            "panic: index out of bounds at ",
            ["in pick", "#0 pick (", "#1 main ("],
            "A6d. AArch64 PIE backtrace: index out of bounds",
        ),
        (
            "a6_bt_div0",
            r"""module main
fn divide(a: Int, b: Int) -> Int {
  a / b
}
fn main() -> Unit {
  let _ = divide(10, 0)
}
""",
            "panic: division by zero at ",
            ["in divide", "#0 divide (", "#1 main ("],
            "A6e. AArch64 PIE backtrace: division by zero",
        ),
        (
            "a6_bt_shift",
            r"""module main
fn sh(x: Int, n: Int) -> Int {
  x << n
}
fn main() -> Unit {
  let _ = sh(1, 64)
}
""",
            "panic: shift out of range at ",
            ["in sh", "#0 sh (", "#1 main ("],
            "A6f. AArch64 PIE backtrace: shift out of range",
        ),
        (
            "a6_bt_requires",
            r"""module main
fn checked(x: Int) -> Int {
  requires x > 0
  x * 2
}
fn main() -> Unit {
  let _ = checked(-3)
}
""",
            "panic: precondition violated [E2008] blame=caller at ",
            ["in checked", "#0 checked (", "#1 main ("],
            "A6g. AArch64 PIE backtrace: violated requires contract",
        ),
        (
            "a6_bt_ensures",
            r"""module main
fn bad_post(x: Int) -> Int {
  ensures result > old(x)
  x
}
fn main() -> Unit {
  let _ = bad_post(5)
}
""",
            "panic: postcondition violated [E2009] blame=callee at ",
            ["in bad_post", "#0 bad_post (", "#1 main ("],
            "A6h. AArch64 PIE backtrace: violated ensures/old contract",
        ),
    ]
    for cname, csrc, want_pfx, want_subs, label in bt_cases:
        cp = make_a64_file(td, cname, csrc)
        cb = os.path.join(td, cname + "_bin")
        bc = build_a64(compiler, cp, cb)
        rc = run_a64(cb) if bc.returncode == 0 else bc
        ok = (
            bc.returncode == 0
            and rc.returncode == 101
            and want_pfx in rc.stderr
            and all(s in rc.stderr for s in want_subs)
        )
        check(ok, label, f"rc={rc.returncode} stderr={rc.stderr!r} build_err={bc.stderr!r}")


# ========================================================================
# PART B: Wasm32 Wave 2 Feature Parity (Node WebAssembly.validate + WASI)
# ========================================================================

def build_wasm(compiler, pkg_dir, out_path):
    return run_cmd([compiler, "build", pkg_dir, "--target", "wasm32", "--no-cache", "-o", out_path, "--human"])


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
    return run_cmd([NODE, "-e", script])


def run_wasm_expect_unreachable(wasm_path):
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
try {{
  wasi.start(inst);
  console.error('ERROR: expected unreachable trap, but exited normally');
  process.exit(3);
}} catch (e) {{
  const msg = String(e && e.message || e);
  if (e instanceof WebAssembly.RuntimeError && msg.includes('unreachable')) {{
    console.log('TRAPPED_UNREACHABLE');
    process.exit(0);
  }}
  console.error('ERROR: unexpected exception: ' + e);
  process.exit(4);
}}
"""
    return run_cmd([NODE, "-e", script])


def build_and_run_wasm(compiler, td, name, src, expected_out, label):
    pkg = make_pkg(td, name, src)
    out = os.path.join(td, f"{name}.wasm")
    b = build_wasm(compiler, pkg, out)
    if b.returncode != 0:
        check(False, label, f"build failed:\n{b.stderr}\n{b.stdout}")
        return
    r = run_wasm_wasi(out)
    sz = os.path.getsize(out)
    check(
        r.returncode == 0 and r.stdout.strip() == expected_out,
        f"{label} ({sz} B)",
        f"rc={r.returncode} stdout={r.stdout!r} stderr={r.stderr!r}",
    )



def run_wasm_suite(compiler, td):
    os.makedirs(td, exist_ok=True)
    print("\n" + "=" * 72)
    print("PART B: Wasm32 Wave 2 Feature Parity (Node WebAssembly + WASI)")
    print("=" * 72)
    # =====================================================================
    print("=== 1. Wasm32 Custom Destructors (Drop) & with RAII Blocks ===")
    drop_src = """
use std.io (print)
use std.rt (heap_live_count)

struct Log {
  events: List[Int]
}

struct Guard {
  id: Int
  label: String
  log: Box[Log]
}

impl Drop for Guard {
  fn drop(inout self) {
self.log.events.push(self.id)
  }
}

fn consume_guard(g: Guard) -> Int {
  let id = g.id
  id
}

fn rewrap_guard(g: Guard, new_id: Int) -> Guard {
  let lg = g.log
  Guard(id: new_id, label: "rewrap-" + g.label, log: lg)
}

fn early_ret_drop(log: Box[Log], flag: Bool) -> Int {
  let g1 = Guard(id: 10, label: "a", log: log)
  if flag {
let g2 = Guard(id: 11, label: "b", log: log)
return g1.id + g2.id
  }
  99
}

struct MyErr { code: Int }

fn maybe_fail(ok_flag: Bool) fails MyErr -> Int {
  if !ok_flag {
fail MyErr(code: 7)
  }
  42
}

fn try_fail_drop(log: Box[Log], ok_flag: Bool) fails MyErr -> Int {
  let g = Guard(id: 20, label: "try", log: log)
  let v = maybe_fail(ok_flag)?
  v + g.id
}

fn cond_move(log: Box[Log], do_move: Bool) -> Int {
  let g = Guard(id: 30, label: "cond", log: log)
  if do_move {
return consume_guard(g)
  }
  0
}

struct Holder {
  g: Guard
  tag: Int
}

struct GenGuard[T] {
  id: Int
  payload: T
  log: Box[Log]
}

impl[T] Drop for GenGuard[T] {
  fn drop(inout self) {
self.log.events.push(self.id)
  }
}

struct Lock {
  id: Int
  log: Box[Log]
}

impl Enter for Lock {
  fn enter(inout self) -> Unit {
self.log.events.push(self.id)
  }
}

impl Drop for Lock {
  fn drop(inout self) {
self.log.events.push(0 - self.id)
  }
}

struct Pool {
  handle: Int
  log: Box[Log]
}

impl Enter for Pool {
  fn enter(inout self) -> Int {
self.log.events.push(self.handle)
self.handle * 10
  }
}

impl Drop for Pool {
  fn drop(inout self) {
self.log.events.push(0 - self.handle)
  }
}

fn with_early_return(log: Box[Log]) -> Int {
  with Lock(id: 50, log: log) as lk {
if lk.id == 50 {
  return 123
}
0
  }
}

fn with_try_fail(log: Box[Log]) fails MyErr -> Int {
  with Lock(id: 60, log: log) as _ {
let v = maybe_fail(false)?
v
  }
}

enum DropEnum {
  alive(id: Int, msg: String, log: Box[Log])
  dead(Int, Box[Log])
}

impl Drop for DropEnum {
  fn drop(inout self) {
match self {
  .alive(id: i, msg: _, log: lg) {
    var ml = lg
    ml.events.push(i)
  }
  .dead(i, lg) {
    var ml = lg
    ml.events.push(i)
  }
}
  }
}

struct StrPool {
  prefix: String
  log: Box[Log]
}

impl Enter for StrPool {
  fn enter(inout self) -> String {
self.log.events.push(90)
self.prefix + ":open"
  }
}

impl Drop for StrPool {
  fn drop(inout self) {
self.log.events.push(-90)
  }
}

struct GuardPool {
  log: Box[Log]
}

impl Enter for GuardPool {
  fn enter(inout self) -> Guard {
self.log.events.push(100)
Guard(id: -101, label: "handle", log: self.log)
  }
}

impl Drop for GuardPool {
  fn drop(inout self) {
self.log.events.push(-100)
  }
}

struct ZeroDrop {}

impl Drop for ZeroDrop {
  fn drop(inout self) {
/* 0-size Drop struct: verifies 0-size slot + drop-flag + param + expr discard */
  }
}

fn take_zero_drop(z: ZeroDrop) -> Int {
  let _ = z
  7
}

fn run_all() io {
  var log = Box.new(Log(events: List.empty()))
  let z0 = ZeroDrop()
  assert take_zero_drop(z0) == 7
  let _ = ZeroDrop()

  /* 1a. LIFO scope exit */
  if true {
let _a = Guard(id: 1, label: "one", log: log)
let _b = Guard(id: 2, label: "two", log: log)
  }
  assert log.events.len() == 2usize
  assert log.events[0] == 2 && log.events[1] == 1

  /* 1b. Overwrite & self-transforming overwrite */
  if true {
var g = Guard(id: 3, label: "v1", log: log)
g = Guard(id: 4, label: "v2", log: log)
assert log.events.len() == 3usize && log.events[2] == 3
g = rewrap_guard(g, 5)
assert log.events.len() == 4usize && log.events[3] == 4
  }
  assert log.events.len() == 5usize && log.events[4] == 5

  /* 1c. Early return LIFO drops */
  assert early_ret_drop(log, true) == 21
  assert log.events.len() == 7usize && log.events[5] == 11 && log.events[6] == 10

  /* 1d. ? / fail propagation */
  assert try_fail_drop(log, false).is_err()
  assert log.events.len() == 8usize && log.events[7] == 20
  assert try_fail_drop(log, true).is_ok()
  assert log.events.len() == 9usize && log.events[8] == 20

  /* 1e. Conditional move drop flag */
  assert cond_move(log, true) == 30
  assert log.events.len() == 10usize && log.events[9] == 30
  assert cond_move(log, false) == 0
  assert log.events.len() == 11usize && log.events[10] == 30

  /* 1f. Match moving resource out of Option */
  if true {
let og = Option.some(Guard(id: 40, label: "opt", log: log))
match og {
  .some(inner) { assert inner.id == 40 }
  .none { assert false }
}
assert log.events.len() == 12usize && log.events[11] == 40
  }
  assert log.events.len() == 12usize

  /* 1g. Nested Drop struct + Generic impl[T] Drop */
  if true {
let h = Holder(g: Guard(id: 41, label: "held", log: log), tag: 9)
assert h.tag == 9
let gg = GenGuard.[String](id: 42, payload: "hello", log: log)
assert gg.payload == "hello"
  }
  assert log.events.len() == 14usize && log.events[12] == 42 && log.events[13] == 41

  /* 1h. with block as value expr + break in loop */
  let wval = with Guard(id: 45, label: "raii", log: log) as g {
g.id = 46
g.id + 100
  }
  assert wval == 146
  assert log.events.len() == 15usize && log.events[14] == 46

  var bi = 0
  while bi < 3 {
bi += 1
with Guard(id: 47, label: "brk", log: log) as _ {
  if bi == 2 { break }
}
  }
  assert bi == 2
  assert log.events.len() == 17usize && log.events[15] == 47 && log.events[16] == 47

  /* 1i. with Enter -> Unit (early return & ? fail) */
  assert with_early_return(log) == 123
  assert log.events.len() == 19usize && log.events[17] == 50 && log.events[18] == -50
  assert with_try_fail(log).is_err()
  assert log.events.len() == 21usize && log.events[19] == 60 && log.events[20] == -60

  /* 1j. with Enter -> handle + nested with */
  let pval = with Pool(handle: 70, log: log) as h {
with Lock(id: 71, log: log) as _ { h + 5 }
  }
  assert pval == 705
  assert log.events.len() == 25usize
  assert log.events[21] == 70 && log.events[22] == 71 && log.events[23] == -71 && log.events[24] == -70

  /* 1k. Custom Drop on enum */
  if true {
let _e1 = DropEnum.alive(id: 80, msg: "hello", log: log)
let _e2 = DropEnum.dead(81, log)
  }
  assert log.events.len() == 27usize && log.events[25] == 81 && log.events[26] == 80

  /* 1l. Enter returning droppable String handle */
  let hlen = with StrPool(prefix: "conn", log: log) as conn_name {
assert conn_name == "conn:open"
conn_name.len()
  }
  assert hlen == 9usize
  assert log.events.len() == 29usize && log.events[27] == 90 && log.events[28] == -90

  /* 1m. Deferred wildcard drops in `with ... as _` */
  let n0 = log.events.len()
  with Guard(id: 201, label: "wild-guard", log: log) as _ {
log.events.push(200)
  }
  assert log.events[n0] == 200 && log.events[n0 + 1usize] == 201

  let n1 = log.events.len()
  with GuardPool(log: log) as _ {
log.events.push(220)
  }
  assert log.events[n1] == 100 && log.events[n1 + 1usize] == 220 && log.events[n1 + 2usize] == -101 && log.events[n1 + 3usize] == -100

  let n2 = log.events.len()
  with (Guard(id: 241, label: "g1", log: log), Guard(id: 242, label: "g2", log: log)) as (a, _) {
let _ = consume_guard(a)
log.events.push(240)
  }
  assert log.events[n2] == 241 && log.events[n2 + 1usize] == 240 && log.events[n2 + 2usize] == 242

  /* 1n. Unique List[Guard] push/index/pop/drop + if let / while let + with continue */
  let n3 = log.events.len()
  if true {
var gs: List[Guard] = List.empty()
gs.push(Guard(id: 251, label: "a", log: log))
gs.push(Guard(id: 252, label: "b", log: log))
assert gs[0].id == 251
match gs.pop() {
  .some(popped) { assert popped.id == 252 }
  .none { assert false }
}
assert log.events.len() == n3 + 1usize && log.events[n3] == 252
  }
  assert log.events.len() == n3 + 2usize && log.events[n3 + 1usize] == 251

  let n4 = log.events.len()
  if true {
let og2 = Option.some(Guard(id: 260, label: "iflet", log: log))
if let .some(g) = og2 {
  assert g.id == 260
}
assert log.events.len() == n4 + 1usize && log.events[n4] == 260
  }
  assert log.events.len() == n4 + 1usize

  let n5 = log.events.len()
  if true {
var gs2: List[Guard] = List.empty()
gs2.push(Guard(id: 261, label: "w1", log: log))
gs2.push(Guard(id: 262, label: "w2", log: log))
var wsum = 0
while let .some(g) = gs2.pop() {
  wsum += g.id
}
assert wsum == 523
assert log.events.len() == n5 + 2usize && log.events[n5] == 262 && log.events[n5 + 1usize] == 261
  }

  let n6 = log.events.len()
  var ci = 0
  while ci < 3 {
ci += 1
with Guard(id: 270 + ci, label: "cont", log: log) as _ {
  if ci == 2 { continue }
}
  }
  assert log.events.len() == n6 + 3usize
  assert log.events[n6] == 271 && log.events[n6 + 1usize] == 272 && log.events[n6 + 2usize] == 273

  print("drop-with-ok")
}

fn main() io {
  run_all()
  assert heap_live_count() == 0
}
"""
    build_and_run_wasm(
        compiler, td, "w_drop_with", drop_src, "drop-with-ok",
        "Drop trait & with RAII (LIFO, drop flags, Enter, enum Drop, List[Guard], 0 leaks)",
    )

    # =====================================================================
    print("\n=== 2. Wasm32 Heap Indirection (Box[T] & Weak[T]) ===")
    box_src = """
use std.io (print)
use std.rt (heap_live_count)

enum Expr {
  lit(Int)
  neg(Box[Expr])
  add(Box[Expr], Box[Expr])
  mul(Box[Expr], Box[Expr])
}

impl Expr {
  fn eval(ref self) -> Int {
match self {
  .lit(v) { v }
  .neg(e) { 0 - e.eval() }
  .add(l, r) { l.eval() + r.eval() }
  .mul(l, r) { l.eval() * r.eval() }
}
  }
}

fn eval_box_match(b: Box[Expr]) -> Int {
  match b {
.lit(v) { v }
.neg(e) { 0 - e.eval() }
.add(l, r) { l.eval() + r.eval() }
.mul(l, r) { l.eval() * r.eval() }
  }
}

struct ListNode {
  val: Int
  next: Option[Box[ListNode]]
}

fn sum_list(cur: Option[Box[ListNode]]) -> Int {
  match cur {
.none { 0 }
.some(node) { node.val + sum_list(node.next) }
  }
}

struct TreeNode {
  name: String
  parent: Weak[TreeNode]
  children: List[Box[TreeNode]]
}

struct DropItem {
  tag: Int
  counter: Box[Int]
}

impl Drop for DropItem {
  fn drop(inout self) {
self.counter.set(self.counter.get() + self.tag)
  }
}

struct Dept {
  title: String
  members: List[Box[Person]]
}

struct Person {
  name: String
  dept: Weak[Dept]
}

struct BinTree {
  val: Int
  left: Option[Box[BinTree]]
  right: Option[Box[BinTree]]
}

fn make_tree(depth: Int, v: Int) -> Box[BinTree] {
  if depth <= 0 {
return Box.new(BinTree(val: v, left: Option.none, right: Option.none))
  }
  Box.new(BinTree(
val: v,
left: Option.some(make_tree(depth - 1, v)),
right: Option.some(make_tree(depth - 1, v))
  ))
}

fn count_tree(t: Box[BinTree]) -> Int {
  let lc = match t.left {
.none { 0 }
.some(l) { count_tree(l) }
  }
  let rc = match t.right {
.none { 0 }
.some(r) { count_tree(r) }
  }
  t.val + lc + rc
}

struct BoxCounter {
  n: Int
}

impl BoxCounter {
  fn peek(ref self) -> Int { self.n }
  fn inc(inout self, d: Int) { self.n += d }
  fn take_val(self) -> Int { self.n }
}

fn run_all() io {
  /* 2a. Recursive enum AST + auto-deref match */
  let e = Box.new(Expr.mul(
Box.new(Expr.add(Box.new(Expr.lit(3)), Box.new(Expr.lit(4)))),
Box[Expr](Expr.neg(Box.new(Expr.lit(6))))
  ))
  assert e.eval() == -42
  assert eval_box_match(e) == -42
  assert e.strong_count() == 1u64
  assert e.weak_count() == 0u64

  /* 2b. Recursive linked list + field read/write */
  var n3 = Box.new(ListNode(val: 30, next: Option.none))
  var n2 = Box.new(ListNode(val: 20, next: Option.some(n3)))
  var n1 = Box.new(ListNode(val: 10, next: Option.some(n2)))
  n2.val = 25
  assert sum_list(Option.some(n1)) == 65

  /* 2c. Box.get / set / strong_count / auto-deref == & fmt & Box[List[Int]] */
  let bi = Box.new(100)
  let bi2 = bi
  assert bi.strong_count() == 2u64
  bi2.set(200)
  assert bi.get() == 200
  assert bi == Box.new(200)
  assert bi != Box.new(199)
  assert "{bi}" == "200"
  let bs = Box.new("hel" + "lo")
  assert bs == Box.new("hello")
  assert "{bs}" == "hello"
  var bl = Box.new(List[Int]())
  bl.push(10)
  bl.push(20)
  let bl_snap = bl.get()
  assert bl.len() == 2usize && bl_snap[0] == 10 && bl_snap[1] == 20

  /* 2c2. Auto-deref method calls on Box[T]: ref self, inout self, owned self, temps & Weak clones */
  var ctr = Box.new(BoxCounter(n: 5))
  ctr.inc(3)
  assert ctr.peek() == 8
  assert ctr.take_val() == 8
  assert ctr.peek() == 8
  assert Box.new(42).get() == 42
  assert Option.some(Box.new(9)) == Option.some(Box.new(9))
  assert Option.some(Box.new(9)) != Option.some(Box.new(10))
  let ew: Weak[Int] = Weak.empty()
  assert ew.strong_count() == 0u64 && ew.weak_count() == 0u64 && ew.upgrade().is_none()
  var wc1: Weak[Int] = Weak.empty()
  var wc2: Weak[Int] = Weak.empty()
  if true {
let bx = Box.new(123)
wc1 = bx.downgrade()
wc2 = wc1
assert bx.weak_count() == 2u64
  }
  assert wc1.strong_count() == 0u64 && wc1.weak_count() == 2u64
  assert wc2.upgrade().is_none()

  /* 2d. Cyclic parent <-> child graph via Weak -> 0 leaks */
  var dangling: Weak[TreeNode] = Weak.empty()
  if true {
var root = Box.new(TreeNode(name: "root", parent: Weak.empty(), children: List.empty()))
let wroot = root.downgrade()
assert root.strong_count() == 1u64 && root.weak_count() == 1u64
let c1 = Box.new(TreeNode(name: "child-1", parent: wroot, children: List.empty()))
let c2 = Box.new(TreeNode(name: "child-2", parent: root.downgrade(), children: List.empty()))
root.children.push(c1)
root.children.push(c2)
assert root.weak_count() == 3u64
match root.children[0].parent.upgrade() {
  .some(p) {
    assert p.name == "root"
    assert p.strong_count() == 2u64
  }
  .none { assert false }
}
assert root.strong_count() == 1u64
dangling = root.downgrade()
  }
  assert dangling.strong_count() == 0u64
  assert dangling.weak_count() == 1u64
  assert dangling.upgrade().is_none()
  assert dangling.upgrade() == Option.none

  /* 2e. Box[DropItem] runs inner Drop while Weak survives */
  let drops = Box.new(0)
  var wd: Weak[DropItem] = Weak.empty()
  if true {
let b = Box.new(DropItem(tag: 77, counter: drops))
wd = b.downgrade()
assert drops.get() == 0
  }
  assert drops.get() == 77
  assert wd.upgrade().is_none()

  /* 2f. Mutually recursive Dept <-> Person cycle */
  var wdept: Weak[Dept] = Weak.empty()
  if true {
var eng = Box.new(Dept(title: "eng", members: List.empty()))
eng.members.push(Box.new(Person(name: "alice", dept: eng.downgrade())))
eng.members.push(Box.new(Person(name: "bob", dept: eng.downgrade())))
match eng.members[1].dept.upgrade() {
  .some(d) { assert d.title == "eng" }
  .none { assert false }
}
wdept = eng.downgrade()
  }
  assert wdept.upgrade().is_none()

  /* 2g. 2047-node binary tree stress test */
  let bt = make_tree(10, 1)
  assert count_tree(bt) == 2047

  print("box-weak-ok")
}

fn main() io {
  run_all()
  assert heap_live_count() == 0
}
"""
    build_and_run_wasm(
        compiler, td, "w_box_weak", box_src, "box-weak-ok",
        "Box[T] & Weak[T] (AST, linked list, cycles, DropItem, auto-deref, 2047-node tree, 0 leaks)",
    )

    # =====================================================================
    print("\n=== 3. Wasm32 Operator Overloading (Add/Sub/Mul/Div/Rem/Neg/Eq/Ord) ===")
    ops_src = """
use std.io (print)
use std.rt (heap_live_count)

enum Ordering {
  less
  equal
  greater
}

struct Vec2 {
  x: Int
  y: Int
}

impl Add for Vec2 {
  type Output = Vec2
  fn add(ref self, other: Vec2) -> Self.Output {
Vec2(x: self.x + other.x, y: self.y + other.y)
  }
}

impl Sub for Vec2 {
  fn sub(ref self, other: Vec2) -> Vec2 {
Vec2(x: self.x - other.x, y: self.y - other.y)
  }
}

impl Mul for Vec2 {
  fn mul(ref self, other: Vec2) -> Vec2 {
Vec2(x: self.x * other.x, y: self.y * other.y)
  }
}

impl Mul[Int] for Vec2 {
  fn mul(ref self, s: Int) -> Vec2 {
Vec2(x: self.x * s, y: self.y * s)
  }
}

impl Div[Int] for Vec2 {
  fn div(ref self, s: Int) -> Vec2 {
Vec2(x: self.x / s, y: self.y / s)
  }
}

impl Rem[Int] for Vec2 {
  fn rem(ref self, s: Int) -> Vec2 {
Vec2(x: self.x % s, y: self.y % s)
  }
}

impl Neg for Vec2 {
  fn neg(ref self) -> Vec2 {
Vec2(x: 0 - self.x, y: 0 - self.y)
  }
}

impl Eq for Vec2 {
  fn eq(ref self, ref other: Vec2) -> Bool {
self.x == other.x && self.y == other.y
  }
}

struct Score { pts: Int }
impl Ord for Score {
  fn cmp(ref self, ref other: Score) -> Ordering {
if self.pts < other.pts { Ordering.less }
else if self.pts > other.pts { Ordering.greater }
else { Ordering.equal }
  }
}

struct Temp { c: Int }
impl Ord for Temp {
  fn cmp(ref self, ref other: Temp) -> Int {
self.c - other.c
  }
}

struct Weight { kg: Int }
impl Ord for Weight {
  fn lt(ref self, ref other: Weight) -> Bool {
self.kg < other.kg
  }
}

struct BigLabel {
  tag: String
  a: Int
  b: Int
}

impl Add for BigLabel {
  fn add(ref self, ref other: BigLabel) -> BigLabel {
BigLabel(tag: self.tag + "+" + other.tag, a: self.a + other.a, b: self.b + other.b)
  }
}

impl Eq for BigLabel {
  fn eq(ref self, ref other: BigLabel) -> Bool {
self.tag == other.tag && self.a == other.a && self.b == other.b
  }
}

struct Tracked {
  id: Int
  drops: Box[Int]
}

impl Drop for Tracked {
  fn drop(inout self) {
self.drops.set(self.drops.get() + 1)
  }
}

impl Eq for Tracked {
  fn eq(ref self, ref other: Tracked) -> Bool {
self.id == other.id
  }
}

fn run_all() io {
  let a = Vec2(x: 3, y: 4)
  let b = Vec2(x: 1, y: 2)
  assert a + b == Vec2(x: 4, y: 6)
  assert a - b == Vec2(x: 2, y: 2)
  assert a * b == Vec2(x: 3, y: 8)
  assert a * 3 == Vec2(x: 9, y: 12)
  assert (a * 3) / 3 == a
  assert Vec2(x: 10, y: 7) % 4 == Vec2(x: 2, y: 3)
  assert -a == Vec2(x: -3, y: -4)
  assert a != b
  assert (a + b) * 2 - (-b) == Vec2(x: 9, y: 14)

  var acc = Vec2(x: 1, y: 2)
  acc += Vec2(x: 5, y: 6)
  acc -= Vec2(x: 1, y: 1)
  acc *= 2
  acc /= 2
  acc %= 4
  assert acc == Vec2(x: 1, y: 3)

  let s1 = Score(pts: 10)
  let s2 = Score(pts: 20)
  let s3 = Score(pts: 10)
  assert s1 < s2 && s1 <= s2 && s1 <= s3 && s2 > s1 && s2 >= s1 && s1 >= s3
  assert !(s2 < s1) && !(s1 > s2)
  var cur_s = Score(pts: 0)
  var wcnt = 0
  while cur_s < Score(pts: 4) {
cur_s = Score(pts: cur_s.pts + 1)
wcnt += 1
  }
  assert wcnt == 4

  let t1 = Temp(c: -5)
  let t2 = Temp(c: 15)
  assert t1 < t2 && t1 <= t2 && t2 > t1 && t2 >= t1 && !(t1 > t2)

  let w1 = Weight(kg: 50)
  let w2 = Weight(kg: 80)
  let w3 = Weight(kg: 50)
  assert w1 < w2 && w1 <= w2 && w1 <= w3 && w2 > w1 && w2 >= w1 && w1 >= w3
  assert !(w2 <= w1) && !(w1 > w3)

  var l1 = BigLabel(tag: "alpha", a: 10, b: 20)
  let l2 = BigLabel(tag: "beta", a: 30, b: 40)
  l1 += l2
  assert l1 == BigLabel(tag: "alpha+beta", a: 40, b: 60)

  let dcnt = Box.new(0)
  if true {
let tr1 = Tracked(id: 7, drops: dcnt)
let tr2 = Tracked(id: 7, drops: dcnt)
let tr3 = Tracked(id: 8, drops: dcnt)
assert tr1 == tr2 && tr1 != tr3 && dcnt.get() == 0
  }
  assert dcnt.get() == 3

  print("ops-ok")
}

fn main() io {
  run_all()
  assert heap_live_count() == 0
}
"""
    build_and_run_wasm(
        compiler, td, "w_ops", ops_src, "ops-ok",
        "Operator overloading (+,-,*,/,%,neg,==,!=,Ord enum/Int/lt,+=/-=/*=/%=,BigLabel,Drop Eq, 0 leaks)",
    )

    # =====================================================================
    print("\n=== 4. Wasm32 @derive(Eq, Hash, Json, Debug) on enums ===")
    enum_src = """
use std.io (print)
use std.rt (heap_live_count)
use std.core (Map)
use std.json (parse)

@derive(Eq, Hash, Json, Debug)
enum Color {
  red
  green
  blue
}

@derive(Eq, Hash, Json, Debug)
enum Shape {
  point
  circle(r: Int)
  rect(w: Int, h: Int)
  pair(Int, String)
}

@derive(Eq, Hash, Json, Debug)
enum Maybe[T] {
  nothing
  just(T)
}

@derive(Eq, Hash, Json, Debug)
enum Expr {
  lit(Int)
  neg(Box[Expr])
  add(Box[Expr], Box[Expr])
}

@derive(Eq, Hash, Json, Debug)
enum Envelope {
  empty
  colored(Color, Shape)
}

@derive(Eq, Hash, Json)
enum OptBox {
  none_case
  some_case(Option[Box[Color]], Option[String], F64)
}

@derive(Eq, Hash, Json)
enum OptBoxInt {
  empty
  full(Option[Box[Color]], Option[String], Box[String], Bool, Int)
}

fn run_all() io {
  let c1 = Color.red
  let c2 = Color.red
  let c3 = Color.blue
  assert c1 == c2 && c1 != c3
  assert c1.hash() == c2.hash()
  assert c1.debug() == "Color.red"
  assert "{c3}" == "Color.blue"
  let cj = c1.to_json()
  assert cj == "\\"red\\""
  assert parse(cj).is_ok()

  let s1 = Shape.rect(w: 3, h: 4)
  let s2 = Shape.rect(w: 3, h: 4)
  let s3 = Shape.circle(r: 5)
  let s4 = Shape.pair(9, "hi")
  assert s1 == s2 && s1 != s3
  assert s1.debug() == "Shape.rect(w: 3, h: 4)"
  assert s3.debug() == "Shape.circle(r: 5)"
  assert s4.debug() == "Shape.pair(9, hi)"
  assert Shape.point.debug() == "Shape.point"
  assert parse(s1.to_json()).is_ok()
  assert parse(s3.to_json()).is_ok()
  assert parse(s4.to_json()).is_ok()
  assert parse(Shape.point.to_json()).is_ok()

  var mp: Map[Shape, String] = Map.empty()
  (inout mp).set(Shape.point, "origin")
  (inout mp).set(Shape.circle(r: 5), "ball")
  (inout mp).set(Shape.rect(w: 3, h: 4), "box")
  (inout mp).set(Shape.pair(9, "hi"), "tuple")
  assert (mp.get(Shape.point) else "") == "origin"
  assert (mp.get(Shape.circle(r: 5)) else "") == "ball"
  assert (mp.get(Shape.rect(w: 3, h: 4)) else "") == "box"
  assert (mp.get(Shape.pair(9, "hi")) else "") == "tuple"
  assert mp.get(Shape.circle(r: 6)).is_none()

  let m1 = Maybe.[Int].just(42)
  let m2 = Maybe.[Int].just(42)
  let m3: Maybe[Int] = Maybe.[Int].nothing
  assert m1 == m2 && m1 != m3
  assert m1.debug() == "Maybe.just(42)" && m3.debug() == "Maybe.nothing"
  assert parse(m1.to_json()).is_ok() && parse(m3.to_json()).is_ok()

  let env1 = Envelope.colored(Color.green, Shape.rect(w: 2, h: 8))
  let env2 = Envelope.colored(Color.green, Shape.rect(w: 2, h: 8))
  let env3 = Envelope.colored(Color.red, Shape.rect(w: 2, h: 8))
  assert env1 == env2 && env1 != env3
  assert env1.hash() == env2.hash()
  assert env1.debug() == "Envelope.colored(Color.green, Shape.rect(w: 2, h: 8))"
  assert parse(env1.to_json()).is_ok()

  let e1 = Expr.add(Box.new(Expr.lit(1)), Box.new(Expr.neg(Box.new(Expr.lit(2)))))
  let e2 = Expr.add(Box.new(Expr.lit(1)), Box.new(Expr.neg(Box.new(Expr.lit(2)))))
  let e3 = Expr.add(Box.new(Expr.lit(1)), Box.new(Expr.lit(2)))
  assert e1 == e2 && e1 != e3
  assert e1.hash() == e2.hash()
  assert e1.debug() == "Expr.add(Expr.lit(1), Expr.neg(Expr.lit(2)))"
  assert parse(e1.to_json()).is_ok()

  let ob1 = OptBox.some_case(Option.some(Box.new(Color.green)), Option.some("ok"), 2.5)
  let ob2 = OptBox.some_case(Option.some(Box.new(Color.green)), Option.some("ok"), 2.5)
  let ob3 = OptBox.some_case(Option.none, Option.none, 2.5)
  assert ob1 == ob2 && ob1 != ob3
  assert ob1.hash() == ob2.hash()
  assert ob1.to_json() == "{\\"some_case\\":[\\"green\\",\\"ok\\",2.500000]}"
  assert ob3.to_json() == "{\\"some_case\\":[null,null,2.500000]}"

  let obi1 = OptBoxInt.full(Option.some(Box.new(Color.blue)), Option.some("hi"), Box.new("boxed"), true, 99)
  let obi2 = OptBoxInt.full(Option.some(Box.new(Color.blue)), Option.some("hi"), Box.new("boxed"), true, 99)
  let obi3 = OptBoxInt.full(Option.none, Option.none, Box.new("other"), false, 0)
  assert obi1 == obi2 && obi1 != obi3
  assert obi1.hash() == obi2.hash()
  assert parse(obi1.to_json()).is_ok()
  assert parse(obi3.to_json()).is_ok()

  print("enum-derive-ok")
}

fn main() io {
  run_all()
  assert heap_live_count() == 0
}
"""
    build_and_run_wasm(
        compiler, td, "w_enum_derive", enum_src, "enum-derive-ok",
        "@derive(Eq, Hash, Json, Debug) on enums (unit/named/generic/nested/Box/Option/F64/Map/json.parse, 0 leaks)",
    )

    # =====================================================================
    print("\n=== 5. Wasm32 Custom Iterator Trait ===")
    iter_src = """
use std.io (print)
use std.rt (heap_live_count)

trait Iterator {
  type Item
  fn next(inout self) -> Option[Self.Item]
}

struct RangeStep {
  cur: Int
  end: Int
  step: Int
}

impl Iterator for RangeStep {
  type Item = Int
  fn next(inout self) -> Option[Self.Item] {
if self.cur >= self.end {
  return Option.none
}
let v = self.cur
self.cur += self.step
Option.some(v)
  }
}

struct RepeatStr {
  prefix: String
  idx: Int
  limit: Int
}

impl Iterator for RepeatStr {
  type Item = String
  fn next(inout self) -> Option[String] {
if self.idx >= self.limit {
  return Option.none
}
let k = self.idx
self.idx += 1
Option.some("{self.prefix}-{k}")
  }
}

struct DropIter {
  cur: Int
  end: Int
  dropped: Box[Int]
}

impl Iterator for DropIter {
  type Item = Int
  fn next(inout self) -> Option[Int] {
if self.cur >= self.end {
  return Option.none
}
let v = self.cur
self.cur += 1
Option.some(v)
  }
}

impl Drop for DropIter {
  fn drop(inout self) {
self.dropped.set(self.dropped.get() + 1)
  }
}

struct PairIter[T] {
  first: T
  second: T
  state: Int
}

impl[T] Iterator for PairIter[T] {
  type Item = T
  fn next(inout self) -> Option[Self.Item] {
if self.state == 0 {
  self.state = 1
  return Option.some(self.first)
}
if self.state == 1 {
  self.state = 2
  return Option.some(self.second)
}
Option.none
  }
}

fn early_return_iter(dropped: Box[Int]) -> Int {
  let it = DropIter(cur: 1, end: 100, dropped: dropped)
  for x in it {
if x == 3 {
  return x * 10
}
  }
  0
}

fn run_all() io {
  var sum = 0
  for x in RangeStep(cur: 0, end: 10, step: 2) {
if x == 4 { continue }
sum += x
  }
  assert sum == 16

  var rs = RangeStep(cur: 1, end: 10, step: 2)
  var part1 = 0
  for x in inout rs {
part1 += x
if x == 5 { break }
  }
  assert part1 == 9
  var part2 = 0
  for x in (inout rs) {
part2 += x
  }
  assert part2 == 16

  var prod_sum = 0
  for a in RangeStep(cur: 1, end: 4, step: 1) {
for b in RangeStep(cur: 10, end: 30, step: 10) {
  prod_sum += a * b
}
  }
  assert prod_sum == 180

  var joined = ""
  for s in RepeatStr(prefix: "item", idx: 0, limit: 3) {
joined = joined + s + ";"
  }
  assert joined == "item-0;item-1;item-2;"
  for _ in RepeatStr(prefix: "drop", idx: 0, limit: 4) {}

  var gcat = ""
  for s in PairIter.[String](first: "foo", second: "bar", state: 0) {
gcat = gcat + s
  }
  assert gcat == "foobar"

  let dc = Box.new(0)
  var dsum = 0
  for x in DropIter(cur: 1, end: 5, dropped: dc) {
dsum += x
if x == 2 { break }
  }
  assert dsum == 3 && dc.get() == 1
  assert early_return_iter(dc) == 30
  assert dc.get() == 2

  print("iter-ok")
}

fn main() io {
  run_all()
  assert heap_live_count() == 0
}
"""
    build_and_run_wasm(
        compiler, td, "w_iter", iter_src, "iter-ok",
        "Custom Iterator trait (owned, inout break/resume, nested, String, generic, DropIter, 0 leaks)",
    )

    # =====================================================================
    print("\n=== 6. Wasm32 Executable Contracts (requires, ensures, old, unreachable traps) ===")
    contracts_ok_src = """
use std.io (print)
use std.rt (heap_live_count)

fn safe_div(a: Int, b: Int) -> Int {
  requires b != 0
  ensures result * b + (a % b) == a
  a / b
}

fn clamp_pos(x: Int) -> Int {
  ensures result >= 0
  if x < 0 {
return 0
  }
  x
}

fn bump(inout n: Int, delta: Int) {
  requires delta > 0
  ensures n == old(n) + delta
  n += delta
}

fn append_tag(inout s: String, tag: String) -> String {
  requires tag.len() > 0usize
  ensures result == old(s) + ":" + tag
  ensures s == result
  s = s + ":" + tag
  s
}

struct BadInput { msg: String }

fn parse_pos(x: Int) fails BadInput -> Int {
  requires x > -100
  ensures result > 0
  if x <= 0 {
fail BadInput(msg: "non-positive")
  }
  x
}

fn run_all() io {
  assert safe_div(20, 3) == 6
  assert clamp_pos(-5) == 0
  assert clamp_pos(9) == 9
  var x = 10
  bump(inout x, 5)
  assert x == 15
  var msg = "hello"
  let out = append_tag(inout msg, "world")
  assert out == "hello:world" && msg == "hello:world"
  let result = 7
  let old = 8
  assert result + old == 15
  assert (parse_pos(5) else -1) == 5
  assert parse_pos(0).is_err()
  print("contracts-ok")
}

fn main() io {
  run_all()
  assert heap_live_count() == 0
}
"""
    build_and_run_wasm(
        compiler, td, "w_contracts_ok", contracts_ok_src, "contracts-ok",
        "Passing requires + ensures (result, old(Int), old(String), fails Ok/Err, 0 leaks)",
    )

    contract_traps = [
        ("req_fail", "violated `requires` traps with Wasm unreachable", """
fn must_pos(x: Int) -> Int {
  requires x > 0
  x
}
fn main() {
  let _ = must_pos(-1)
}
"""),
        ("ens_implicit", "violated `ensures` (implicit return) traps with Wasm unreachable", """
fn buggy_abs(x: Int) -> Int {
  ensures result >= 0
  x
}
fn main() {
  let _ = buggy_abs(-7)
}
"""),
        ("ens_early", "violated `ensures` (early return) traps with Wasm unreachable", """
fn buggy_early(x: Int) -> Int {
  ensures result > 0
  if x < 0 {
return x
  }
  x + 1
}
fn main() {
  let _ = buggy_early(-3)
}
"""),
        ("ens_old", "violated `ensures` with `old(...)` traps with Wasm unreachable", """
fn buggy_inc(inout n: Int) {
  ensures n == old(n) + 1
  n += 2
}
fn main() {
  var k = 5
  buggy_inc(inout k)
}
"""),
    ]
    for cname, clabel, csrc in contract_traps:
        cp = make_pkg(td, f"w_ctrap_{cname}", csrc)
        cw = os.path.join(td, f"w_ctrap_{cname}.wasm")
        bc = build_wasm(compiler, cp, cw)
        if bc.returncode != 0:
            check(False, clabel, f"build failed: {bc.stderr}")
            continue
        rc = run_wasm_expect_unreachable(cw)
        check(
            rc.returncode == 0 and rc.stdout.strip() == "TRAPPED_UNREACHABLE",
            clabel,
            f"rc={rc.returncode} stdout={rc.stdout!r} stderr={rc.stderr!r}",
        )

    # =====================================================================
    print("\n=== 7. Wasm32 List[T] Higher-Order Operations (all 8 HOFs) ===")
    hofs_src = """
use std.io (print)
use std.rt (heap_live_count, to_int, str_len)

struct Item {
  key: Int
  label: String
}

struct BigRec {
  id: Int
  score: Int
  name: String
  note: String
}

fn ref_str_len(ref s: String) -> Int {
  to_int(str_len(s))
}

fn double_i(x: Int) -> Int { x * 2 }
fn is_even(x: Int) -> Bool { x % 2 == 0 }
fn add_i(acc: Int, x: Int) -> Int { acc + x }
fn cmp_desc(a: Int, b: Int) -> Int { b - a }
fn is_gt_four(x: Int) -> Bool { x > 4 }
fn is_pos(x: Int) -> Bool { x > 0 }
fn shout(s: String) -> String { s + "!" }
fn is_long(s: String) -> Bool { s.len() >= 4usize }
fn join_dash(acc: String, s: String) -> String {
  if acc.is_empty() { s } else { acc + "-" + s }
}
fn cmp_str_len_desc(a: String, b: String) -> Bool { a.len() > b.len() }

fn run_hofs() io {
  var xs = List[Int]()
  xs.push(5)
  xs.push(2)
  xs.push(4)
  xs.push(1)
  xs.push(3)

  let mapped_ref = xs.map(double_i)
  assert mapped_ref.len() == 5usize && mapped_ref[0] == 10 && mapped_ref[4] == 6

  let evens_ref = xs.filter(is_even)
  assert evens_ref.len() == 2usize && evens_ref[0] == 2 && evens_ref[1] == 4

  let sum_ref = xs.fold(0, add_i)
  assert sum_ref == 15

  let sorted_asc = xs.sort()
  assert sorted_asc[0] == 1 && sorted_asc[1] == 2 && sorted_asc[2] == 3 && sorted_asc[3] == 4 && sorted_asc[4] == 5
  assert xs[0] == 5

  let sorted_desc = xs.sort_by(cmp_desc)
  assert sorted_desc[0] == 5 && sorted_desc[1] == 4 && sorted_desc[4] == 1

  assert xs.any(is_gt_four) && !evens_ref.any(is_gt_four)
  assert xs.all(is_pos) && !xs.all(is_even)
  match xs.find(is_even) {
.some(v) { assert v == 2 }
.none { assert false }
  }
  assert xs.find(fn(x) x > 100).is_none()

  let mult = 10
  let bias = 3
  let pipe = xs.filter(fn(x) x >= 2).map(fn(x) {
if x == 2 { return 999 }
x * mult + bias
  }).sort()
  assert pipe.len() == 4usize && pipe[0] == 33 && pipe[1] == 43 && pipe[2] == 53 && pipe[3] == 999

  let empty = List[Int]()
  assert empty.map(double_i).is_empty()
  assert empty.filter(is_even).is_empty()
  assert empty.fold(42, add_i) == 42
  assert empty.sort().is_empty()
  assert empty.sort_by(cmp_desc).is_empty()
  assert !empty.any(is_pos) && empty.all(is_pos) && empty.find(is_pos).is_none()

  var fs = List[F64]()
  fs.push(3.5)
  fs.push(-1.25)
  fs.push(0.0)
  fs.push(2.0)
  let sfs = fs.sort()
  assert sfs[0] == -1.25 && sfs[1] == 0.0 && sfs[2] == 2.0 && sfs[3] == 3.5

  var ss = List[String]()
  ss.push("cherry" + "")
  ss.push("fig" + "")
  ss.push("apple" + "")
  ss.push("banana" + "")
  ss.push("date" + "")

  let prefix = "p:" + "tag:"
  let tagged = ss.map(fn(s) prefix + s)
  assert tagged[0] == "p:tag:cherry" && tagged[2] == "p:tag:apple"
  assert ss.map(shout)[1] == "fig!"
  assert ss.filter(is_long).len() == 4usize
  let sorted_s = ss.sort()
  assert sorted_s[0] == "apple" && sorted_s[4] == "fig"
  let by_len = ss.sort_by(cmp_str_len_desc)
  assert by_len[0] == "cherry" && by_len[4] == "fig"
  let joined = sorted_s.fold("", join_dash)
  assert joined == "apple-banana-cherry-date-fig"
  let target_pre = "ban" + ""
  assert ss.any(fn(s) s.starts_with(target_pre)) && ss.all(fn(s) s.len() >= 3usize)
  match ss.find(fn(s) s.starts_with(target_pre)) {
.some(found) { assert found == "banana" }
.none { assert false }
  }

  var items = List[Item]()
  items.push(Item(key: 2, label: "first-" + "2"))
  items.push(Item(key: 1, label: "only-" + "1"))
  items.push(Item(key: 2, label: "second-" + "2"))
  items.push(Item(key: 3, label: "only-" + "3"))
  items.push(Item(key: 2, label: "third-" + "2"))
  let dir = 1
  let stable_sorted = items.sort_by(fn(a, b) (a.key - b.key) * dir)
  assert stable_sorted[0].label == "only-1"
  assert stable_sorted[1].label == "first-2"
  assert stable_sorted[2].label == "second-2"
  assert stable_sorted[3].label == "third-2"
  assert stable_sorted[4].label == "only-3"
  let total_key = stable_sorted.fold(0, fn(acc, it) acc + it.key)

  var big = List[Int]()
  var seed = 1234567
  var k = 0
  while k < 200 {
seed = (seed * 1103515245 + 12345) & 0x7fffffff
big.push(seed % 97 - 48)
k += 1
  }
  let sbig = big.sort()
  assert sbig.len() == 200usize
  var bi = 1usize
  while bi < sbig.len() {
assert sbig[bi - 1usize] <= sbig[bi]
bi += 1usize
  }
  assert big.fold(0, add_i) == sbig.fold(0, add_i)

  var recs = List[BigRec]()
  recs.push(BigRec(id: 3, score: 30, name: "n" + "3", note: "desc-" + "three"))
  recs.push(BigRec(id: 1, score: 10, name: "n" + "1", note: "desc-" + "one"))
  recs.push(BigRec(id: 2, score: 20, name: "n" + "2", note: "desc-" + "two"))
  let boosted = recs.map(fn(r) BigRec(id: r.id, score: r.score + 5, name: r.name + "!", note: r.note))
  let s_recs = boosted.sort_by(fn(a, b) a.id - b.id)
  assert s_recs[0].id == 1 && s_recs[0].score == 15 && s_recs[2].note == "desc-three"
  let big_fold = s_recs.fold(BigRec(id: 0, score: 0, name: "", note: ""), fn(acc, r) BigRec(
id: acc.id + r.id,
score: acc.score + r.score,
name: acc.name + r.name,
note: r.note
  ))
  assert big_fold.id == 6 && big_fold.score == 75 && big_fold.name == "n1!n2!n3!"
  assert s_recs.filter(fn(r) r.score >= 25).len() == 2usize
  assert s_recs.any(fn(r) r.name == "n2!") && s_recs.all(fn(r) r.score >= 15)
  match s_recs.find(fn(r) r.id == 2) {
.some(r) { assert r.note == "desc-two" }
.none { assert false }
  }

  let fvar: fn(Int) -> Int = double_i
  assert xs.map(fvar)[0] == 10
  let slens = ss.map(ref_str_len)
  assert slens[0] == 6 && slens[1] == 3

  /* Fallible callback on List.map -> List[Result[Int, String]] */
  let res_list = xs.map(fn(x: Int) fails String -> Int {
if x == 4 { fail "bad-" + "four" }
x * 3
  })
  assert res_list.len() == 5usize && res_list[0].is_ok() && res_list[2].is_err()

  print("list-hofs-ok:{sum_ref}:{joined}:{total_key}")
}

fn main() io {
  run_hofs()
  assert heap_live_count() == 0
}
"""
    build_and_run_wasm(
        compiler, td, "w_list_hofs", hofs_src,
        "list-hofs-ok:15:apple-banana-cherry-date-fig:10",
        "List[T] all 8 HOFs (Int/F64/String/Struct/BigRec, fn-refs, stability, 200-elem sort, fails map, 0 leaks)",
    )

    # =====================================================================
    print("\n=== 8. Wasm32 comptime, Reflection Intrinsics & Hygienic Macros ===")
    meta_src = """
use std.io (print)
use std.rt (heap_live_count)

struct Pair {
  a: Int
  b: Int
}

struct Mixed {
  flag: Bool
  count: Int
  tag: U8
}

enum Op {
  add(Int, Int)
  sub(Int, Int)
  neg(Int)
}

comptime fn ct_fact(n: Int) -> Int {
  if n <= 1 { return 1 }
  n * ct_fact(n - 1)
}

comptime fn ct_squares() -> [Int; 8] {
  var arr = [0, 0, 0, 0, 0, 0, 0, 0]
  for i in 0..8 {
arr[i] = i * i
  }
  arr
}

comptime fn eval_op(op: Op) -> Int {
  match op {
.add(a, b) { a + b }
.sub(a, b) { a - b }
.neg(x) { -x }
  }
}

comptime fn ct_banner(label: String, n: Int) -> String {
  label + "=" + String.from_int(ct_fact(n))
}

const FACT_10: Int = comptime ct_fact(10)
const SQUARES: [Int; 8] = comptime { ct_squares() }
const BANNER: String = comptime ct_banner("fact10", 10)
const PAIR_FIELDS_CSV: String = comptime { @field_names(Pair).join(",") }

fn size_of_t[T]() -> Int { @size_of(T) }
fn name_of_t[T]() -> String { @type_name(T) }

macro assert_eq(a, b) {
  let __lhs = $a
  let __rhs = $b
  if __lhs != __rhs {
panic("assert_eq failed")
  }
}

macro swap(a, b) {
  let tmp = $a
  $a = $b
  $b = tmp
}

macro double(x) { $x + $x }
macro quadruple(x) { double(double($x)) }

macro def_adder(name, delta) {
  fn $name(v: Int) -> Int {
v + $delta
  }
}

def_adder(add_ten, 10)
def_adder!(add_hundred, 100)

fn run_meta() io {
  assert FACT_10 == 3628800
  assert SQUARES[0] == 0 && SQUARES[5] == 25 && SQUARES[7] == 49
  assert BANNER == "fact10=3628800"
  assert PAIR_FIELDS_CSV == "a,b"
  assert comptime eval_op(Op.add(17, 25)) == 42
  assert comptime eval_op(Op.neg(99)) == -99

  /* Dual runtime call to comptime fn */
  var x = 3
  x += 2
  assert ct_fact(x) == 120

  /* Reflection + NK_EX_CT_LIST materialization */
  assert @type_name(Pair) == "Pair"
  assert @size_of(Pair) == 16 && @align_of(Pair) == 8
  assert @field_count(Mixed) == 3 && @field_count(Int) == 0
  assert size_of_t.[Pair]() == 16
  assert name_of_t.[Mixed]() == "Mixed"
  let fnames = @field_names(Mixed)
  assert fnames.len() == 3usize && fnames[0] == "flag" && fnames[1] == "count" && fnames[2] == "tag"
  let empty_f = @field_names(Int)
  assert empty_f.len() == 0usize

  /* Hygienic macros */
  let __lhs = 42
  let __rhs = 42
  assert_eq(__lhs, __rhs)
  assert_eq!(__lhs + 1, 43)
  var tmp = 100
  var other = 200
  swap(tmp, other)
  assert_eq(tmp, 200)
  assert_eq(other, 100)
  assert_eq(quadruple(2 + 3), 20)
  assert_eq(add_ten(5), 15)
  assert_eq(add_hundred(5), 105)

  print("meta-ok:{PAIR_FIELDS_CSV}:{BANNER}")
}

fn main() io {
  run_meta()
  assert heap_live_count() == 0
}
"""
    build_and_run_wasm(
        compiler, td, "w_meta", meta_src, "meta-ok:a,b:fact10=3628800",
        "comptime evaluation, reflection intrinsics (NK_EX_CT_LIST) & hygienic macros (0 leaks)",
    )

    # Also verify zero-import exported library using Wave 2 features (comptime + contracts + op overload)
    w2lib_src = """
struct Pt {
  x: Int
  y: Int
}

impl Add for Pt {
  fn add(ref self, other: Pt) -> Pt {
Pt(x: self.x + other.x, y: self.y + other.y)
  }
}

comptime fn ct_scale(n: Int) -> Int { n * 3 }
const K: Int = comptime ct_scale(7)

export "C" fn checked_vec_sum(a: Int, b: Int) -> Int {
  requires a >= 0 && b >= 0
  ensures result == a + b + K
  let p = Pt(x: a, y: K) + Pt(x: b, y: 0)
  p.x + p.y
}
"""
    w2lib_pkg = make_pkg(td, "w2lib", w2lib_src, kind="lib")
    w2lib_out = os.path.join(td, "w2lib.wasm")
    bw2 = build_wasm(compiler, w2lib_pkg, w2lib_out)
    if bw2.returncode != 0:
        check(False, "Zero-import Wave 2 library (contracts + Add + comptime)", bw2.stderr)
    else:
        lib_js = f"""
const fs = require('fs');
const buf = fs.readFileSync({w2lib_out!r});
if (!WebAssembly.validate(buf)) process.exit(2);
const mod = new WebAssembly.Module(buf);
if (WebAssembly.Module.imports(mod).length !== 0) {{
  console.error('unexpected imports:', WebAssembly.Module.imports(mod));
  process.exit(3);
}}
const inst = new WebAssembly.Instance(mod, {{}});
const ok = inst.exports.checked_vec_sum(10n, 5n) === 36n;
let trapped = false;
try {{
  inst.exports.checked_vec_sum(-1n, 5n);
}} catch (e) {{
  trapped = (e instanceof WebAssembly.RuntimeError && String(e.message).includes('unreachable'));
}}
if (!ok || !trapped) {{
  console.error('ok=' + ok + ' trapped=' + trapped);
  process.exit(4);
}}
console.log('w2lib-ok');
"""
        rl = run_cmd([NODE, "-e", lib_js])
        check(
            rl.returncode == 0 and rl.stdout.strip() == "w2lib-ok",
            f"Zero-import Wave 2 library (contracts + Add + comptime + unreachable trap, {os.path.getsize(w2lib_out)} B)",
            f"rc={rl.returncode} stdout={rl.stdout!r} stderr={rl.stderr!r}",
        )


# ========================================================================
# PART C & D: Native Mach-O ARM64, PE32+ x86-64, --link-c & sweat bindgen
# ========================================================================

def build(compiler, target_path, out_path, extra_args=None):
    cmd = [compiler, "build", target_path, "--no-cache", "-o", out_path, "--human"]
    if extra_args:
        cmd.extend(extra_args)
    return run_cmd(cmd)


# =========================================================================
# Strict Mach-O 64-bit ARM64 Binary Parser
# =========================================================================
def parse_macho_arm64(path):
    with open(path, "rb") as f:
        data = f.read()
    assert len(data) >= 32, f"truncated mach-o header: {len(data)}"
    magic, cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags, reserved = struct.unpack_from("<IIIIIIII", data, 0)
    assert magic == 0xFEEDFACF, f"bad MH_MAGIC_64: {magic:#x}"
    assert cputype == 0x0100000C, f"bad CPU_TYPE_ARM64: {cputype:#x}"
    assert cpusubtype == 0, f"bad CPU_SUBTYPE_ARM64_ALL: {cpusubtype:#x}"
    assert filetype == 2, f"bad MH_EXECUTE: {filetype}"
    assert flags == 0x00200085, f"bad mach flags: {flags:#x}"
    assert reserved == 0, f"non-zero reserved: {reserved}"
    assert sizeofcmds % 8 == 0, f"sizeofcmds not 8B aligned: {sizeofcmds}"
    assert 32 + sizeofcmds <= len(data), "load commands exceed file"

    pos = 32
    end_cmds = 32 + sizeofcmds
    cmds = {}
    segments = {}
    sections = []
    for _ in range(ncmds):
        assert pos + 8 <= end_cmds, "truncated load command"
        cmd, cmdsize = struct.unpack_from("<II", data, pos)
        assert cmdsize >= 8 and cmdsize % 8 == 0, f"invalid cmdsize {cmdsize} for cmd {cmd:#x}"
        assert pos + cmdsize <= end_cmds, f"cmd {cmd:#x} overflows sizeofcmds"
        cmds[cmd] = (pos, cmdsize)

        if cmd == 0x19:  # LC_SEGMENT_64
            segname_raw, vmaddr, vmsize, fileoff, filesize, maxprot, initprot, nsects, segflags = struct.unpack_from(
                "<16sQQQQIIII", data, pos + 8
            )
            segname = segname_raw.split(b"\x00", 1)[0].decode("ascii")
            assert cmdsize == 72 + 80 * nsects, f"segment {segname} cmdsize mismatch"
            assert fileoff + filesize <= len(data), f"segment {segname} exceeds file"
            seg_sects = []
            spos = pos + 72
            for _s in range(nsects):
                sname_r, seg_r, saddr, ssize, soff, salign, sreloff, snreloc, sflags, r1, r2, r3 = struct.unpack_from(
                    "<16s16sQQIIIIIIII", data, spos
                )
                sname = sname_r.split(b"\x00", 1)[0].decode("ascii")
                sseg = seg_r.split(b"\x00", 1)[0].decode("ascii")
                assert sseg == segname, f"section {sname} seg mismatch {sseg} != {segname}"
                sec_info = {
                    "sectname": sname,
                    "segname": sseg,
                    "addr": saddr,
                    "size": ssize,
                    "offset": soff,
                    "align": salign,
                    "flags": sflags,
                }
                seg_sects.append(sec_info)
                sections.append(sec_info)
                spos += 80
            segments[segname] = {
                "vmaddr": vmaddr,
                "vmsize": vmsize,
                "fileoff": fileoff,
                "filesize": filesize,
                "maxprot": maxprot,
                "initprot": initprot,
                "nsects": nsects,
                "sections": seg_sects,
            }
        pos += cmdsize

    assert pos == end_cmds, f"load commands ended at {pos}, expected {end_cmds}"

    # Verify required segments
    for req in ("__PAGEZERO", "__TEXT", "__DATA", "__LINKEDIT"):
        assert req in segments, f"missing segment {req}"
    pz = segments["__PAGEZERO"]
    assert pz["vmaddr"] == 0 and pz["vmsize"] == 0x100000000 and pz["maxprot"] == 0 and pz["initprot"] == 0
    tx = segments["__TEXT"]
    assert tx["vmaddr"] == 0x100000000 and tx["fileoff"] == 0
    assert tx["vmsize"] % 0x4000 == 0 and tx["filesize"] == tx["vmsize"]
    assert tx["maxprot"] == 5 and tx["initprot"] == 5
    da = segments["__DATA"]
    assert da["vmaddr"] == 0x100000000 + tx["vmsize"] and da["vmaddr"] % 0x4000 == 0
    assert da["vmsize"] % 0x4000 == 0 and da["maxprot"] == 3 and da["initprot"] == 3
    le = segments["__LINKEDIT"]
    assert le["vmaddr"] == da["vmaddr"] + da["vmsize"] and le["maxprot"] == 1 and le["initprot"] == 1

    # Verify LC_MAIN
    assert 0x80000028 in cmds, "missing LC_MAIN"
    mpos, _ = cmds[0x80000028]
    entryoff, stacksize = struct.unpack_from("<QQ", data, mpos + 8)
    text_sec = [s for s in tx["sections"] if s["sectname"] == "__text"][0]
    assert text_sec["offset"] <= entryoff < text_sec["offset"] + text_sec["size"], f"entryoff {entryoff} outside __text"
    assert text_sec["flags"] == 0x80000400, f"bad __text flags {text_sec['flags']:#x}"

    # Verify LC_LOAD_DYLINKER
    assert 0x0E in cmds, "missing LC_LOAD_DYLINKER"
    dpos, dsz = cmds[0x0E]
    name_off = struct.unpack_from("<I", data, dpos + 8)[0]
    dylinker = data[dpos + name_off : dpos + dsz].split(b"\x00", 1)[0].decode("ascii")
    assert dylinker == "/usr/lib/dyld", f"bad dylinker: {dylinker}"

    # Verify LC_LOAD_DYLIB
    assert 0x0C in cmds, "missing LC_LOAD_DYLIB"
    lpos, lsz = cmds[0x0C]
    lname_off = struct.unpack_from("<I", data, lpos + 8)[0]
    dylib = data[lpos + lname_off : lpos + lsz].split(b"\x00", 1)[0].decode("ascii")
    assert dylib == "/usr/lib/libSystem.B.dylib", f"bad dylib: {dylib}"

    # Verify LC_BUILD_VERSION
    assert 0x32 in cmds, "missing LC_BUILD_VERSION"
    bpos, _ = cmds[0x32]
    platform, minos, sdk, ntools = struct.unpack_from("<IIII", data, bpos + 8)
    assert platform == 1 and minos == 0x000C0000 and sdk == 0x000E0000 and ntools == 0

    # Verify LC_DYLD_CHAINED_FIXUPS header inside __LINKEDIT
    assert 0x80000034 in cmds, "missing LC_DYLD_CHAINED_FIXUPS"
    fpos, _ = cmds[0x80000034]
    foff, fsz = struct.unpack_from("<II", data, fpos + 8)
    assert le["fileoff"] <= foff and foff + fsz <= le["fileoff"] + le["filesize"]
    fver, starts_off, imp_off, sym_off, imp_cnt, imp_fmt, sym_fmt = struct.unpack_from("<IIIIIII", data, foff)
    assert fver == 0 and starts_off == 32 and imp_fmt == 1 and sym_fmt == 0
    seg_cnt = struct.unpack_from("<I", data, foff + starts_off)[0]
    assert seg_cnt == 4

    # Verify LC_SYMTAB + LC_DYSYMTAB and extract symbol names
    assert 0x02 in cmds and 0x0B in cmds, "missing LC_SYMTAB or LC_DYSYMTAB"
    spos, _ = cmds[0x02]
    symoff, nsyms, stroff, strsize = struct.unpack_from("<IIII", data, spos + 8)
    assert nsyms >= 1
    assert le["fileoff"] <= symoff and symoff + nsyms * 16 <= le["fileoff"] + le["filesize"]
    assert le["fileoff"] <= stroff and stroff + strsize <= le["fileoff"] + le["filesize"]
    sym_names = []
    for si in range(nsyms):
        n_strx, n_type, n_sect, n_desc, n_value = struct.unpack_from("<IBBHQ", data, symoff + si * 16)
        assert n_strx < strsize
        nm = data[stroff + n_strx : stroff + strsize].split(b"\x00", 1)[0].decode("ascii")
        sym_names.append((nm, n_type, n_sect, n_value))
    assert any(nm == "_main" and (nt & 0x0F) == 0x0F for nm, nt, ns, nv in sym_names), f"_main missing: {sym_names}"

    return {
        "data": data,
        "segments": segments,
        "sections": sections,
        "entryoff": entryoff,
        "symbols": sym_names,
    }


# =========================================================================
# Strict PE32+ (x86-64) Binary Parser
# =========================================================================
def parse_pe32plus_x64(path):
    with open(path, "rb") as f:
        data = f.read()
    assert len(data) >= 0x200, f"truncated PE: {len(data)}"
    assert data[:2] == b"MZ", f"bad DOS magic: {data[:2]!r}"
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    assert e_lfanew == 0x80, f"unexpected e_lfanew: {e_lfanew:#x}"
    assert data[e_lfanew : e_lfanew + 4] == b"PE\x00\x00", "missing PE\\0\\0 signature"

    # COFF File Header (20 bytes)
    coff_off = e_lfanew + 4
    machine, nsects, ts, symtab, nsyms, opt_sz, chars = struct.unpack_from("<HHIIIHH", data, coff_off)
    assert machine == 0x8664, f"bad COFF machine: {machine:#x}"
    assert nsects == 3, f"expected 3 sections, got {nsects}"
    assert opt_sz == 240, f"expected SizeOfOptionalHeader 240, got {opt_sz}"
    assert chars == 0x0022, f"bad Characteristics: {chars:#x}"

    # PE32+ Optional Header (240 bytes)
    opt_off = coff_off + 20
    (
        magic, lmajor, lminor, sz_code, sz_idata, sz_udata, entry_rva, base_code,
        image_base, sect_align, file_align, os_maj, os_min, img_maj, img_min,
        sub_maj, sub_min, win32_ver, sz_image, sz_headers, csum, subsys, dll_chars,
        stk_res, stk_com, heap_res, heap_com, loader_flags, num_dd
    ) = struct.unpack_from("<HBBIIIIIQIIHHHHHHIIIIHHQQQQII", data, opt_off)

    assert magic == 0x020B, f"bad PE32+ magic: {magic:#x}"
    assert image_base == 0x0000000140000000, f"bad ImageBase: {image_base:#x}"
    assert sect_align == 0x1000 and file_align == 0x200
    assert entry_rva >= 0x1000, f"bad AddressOfEntryPoint: {entry_rva:#x}"
    assert subsys == 3, f"bad Subsystem: {subsys}"
    assert dll_chars == 0x8160, f"bad DllCharacteristics: {dll_chars:#x}"
    assert sz_headers == 0x200, f"bad SizeOfHeaders: {sz_headers:#x}"
    assert sz_image % sect_align == 0, f"SizeOfImage not aligned: {sz_image:#x}"
    assert num_dd == 16, f"expected 16 data directories, got {num_dd}"

    dd_off = opt_off + 112
    data_dirs = [struct.unpack_from("<II", data, dd_off + i * 8) for i in range(16)]
    imp_rva, imp_sz = data_dirs[1]
    iat_rva, iat_sz = data_dirs[12]
    assert imp_rva > 0 and imp_sz >= 40, f"invalid Import Table DD: {data_dirs[1]}"
    assert iat_rva > 0 and iat_sz >= 56, f"invalid IAT DD: {data_dirs[12]}"

    # Section Headers
    sh_off = opt_off + opt_sz
    sections = {}
    for i in range(nsects):
        nm_r, vsize, rva, raw_sz, raw_off, p_rel, p_ln, n_rel, n_ln, schars = struct.unpack_from(
            "<8sIIIIIIHHI", data, sh_off + i * 40
        )
        nm = nm_r.split(b"\x00", 1)[0].decode("ascii")
        assert raw_off % file_align == 0 and raw_sz % file_align == 0
        assert rva % sect_align == 0
        assert raw_off + raw_sz <= len(data)
        sections[nm] = {
            "vsize": vsize,
            "rva": rva,
            "raw_sz": raw_sz,
            "raw_off": raw_off,
            "chars": schars,
        }

    for req in (".text", ".rdata", ".idata"):
        assert req in sections, f"missing PE section {req}"
    assert sections[".text"]["rva"] == 0x1000 and sections[".text"]["chars"] == 0x60000020
    assert sections[".rdata"]["chars"] == 0x40000040
    assert sections[".idata"]["chars"] in (0xC0000040, 0x40000040)

    def rva_to_off(rva):
        for s in sections.values():
            if s["rva"] <= rva < s["rva"] + max(s["vsize"], s["raw_sz"]):
                return s["raw_off"] + (rva - s["rva"])
        raise AssertionError(f"RVA {rva:#x} not in any section")

    # Parse IMAGE_IMPORT_DESCRIPTORs
    idt_file = rva_to_off(imp_rva)
    imports = {}
    didx = 0
    while True:
        oft, ts_d, fwd, name_rva, ft = struct.unpack_from("<IIIII", data, idt_file + didx * 20)
        if oft == 0 and name_rva == 0 and ft == 0:
            break
        dll_off = rva_to_off(name_rva)
        dll_name = data[dll_off : dll_off + 64].split(b"\x00", 1)[0].decode("ascii")
        ilt_off = rva_to_off(oft)
        iat_off = rva_to_off(ft)
        funcs = []
        k = 0
        while True:
            ilt_e = struct.unpack_from("<Q", data, ilt_off + k * 8)[0]
            iat_e = struct.unpack_from("<Q", data, iat_off + k * 8)[0]
            assert ilt_e == iat_e, f"ILT != IAT at index {k}"
            if ilt_e == 0:
                break
            assert (ilt_e & (1 << 63)) == 0, "expected import by name"
            hn_off = rva_to_off(ilt_e)
            assert hn_off % 2 == 0, "Hint/Name entry not 2-byte aligned"
            _hint = struct.unpack_from("<H", data, hn_off)[0]
            fnm = data[hn_off + 2 : hn_off + 66].split(b"\x00", 1)[0].decode("ascii")
            funcs.append(fnm)
            k += 1
        imports[dll_name.lower()] = funcs
        didx += 1

    assert "kernel32.dll" in imports, f"kernel32.dll missing from imports: {imports}"
    expected_k32 = [
        "GetStdHandle",
        "WriteFile",
        "ExitProcess",
        "GetProcessHeap",
        "HeapAlloc",
        "VirtualAlloc",
        "HeapFree",
        "VirtualFree",
        "LoadLibraryA",
        "GetProcAddress",
        "FreeLibrary",
        "CreateThread",
        "WaitForSingleObject",
        "CloseHandle",
        "InitializeSRWLock",
        "AcquireSRWLockExclusive",
        "TryAcquireSRWLockExclusive",
        "ReleaseSRWLockExclusive",
    ]
    assert imports["kernel32.dll"] == expected_k32, f"unexpected kernel32 imports: {imports['kernel32.dll']}"

    return {
        "data": data,
        "entry_rva": entry_rva,
        "sections": sections,
        "imports": imports,
        "iat_rva": iat_rva,
        "rva_to_off": rva_to_off,
    }



def run_macho_pe_ffi_suite(compiler, td):
    os.makedirs(td, exist_ok=True)
    print("\n" + "=" * 72)
    print("PART C & D: Native Mach-O ARM64, PE32+ x86-64, --link-c & sweat bindgen")
    print("=" * 72)
    # Both alignments of __text must load the same literal from __const.
    for label, padding in (("aligned", ""), ("padded", "let _ = 5")):
        source = make_a64_file(td, "macho-literal-" + label,
                               'module main\nuse std.io (println)\nfn main() io {\n' + padding
                               + '\nprintln("macho-literal")\n}\n')
        artifact = os.path.join(td, "macho-literal-" + label)
        result = build(compiler, source, artifact, ["--target", "macos-aarch64", "--no-opt"])
        found = False
        if result.returncode == 0:
            info = parse_macho_arm64(artifact)
            sections = {sec["sectname"]: sec for sec in info["sections"]}
            code, data = sections["__text"], sections["__const"]
            image = info["data"]
            literal = image[data["offset"]:data["offset"] + data["size"]].index(b"macho-literal")
            for off in range(0, code["size"] - 4, 4):
                adrp, add = struct.unpack_from("<II", image, code["offset"] + off)
                if adrp & 0x9F00001F != 0x90000000 or add & 0xFFC003FF != 0x91000000:
                    continue
                pages = ((adrp >> 29) & 3) | (((adrp >> 5) & 0x7FFFF) << 2)
                if pages & (1 << 20):
                    pages -= 1 << 21
                target = ((code["addr"] + off) & ~0xFFF) + (pages << 12) + ((add >> 10) & 0xFFF)
                if target == data["addr"] + literal:
                    found = True
                    break
        check(found, f"Mach-O {label} text resolves the literal address inside __const", result.stderr)

    arithmetic = os.path.join(ROOT, "tests", "fixtures", "checked_arithmetic.swt")
    for target in ("macos-aarch64", "windows-x64", "uefi-x64"):
        artifact = os.path.join(td, "patterns-" + target)
        result = build(compiler, arithmetic, artifact, ["--target", target])
        check(result.returncode == 0, f"Enum patterns, tuple bindings and collection loops build on {target}", result.stderr)

    parity = os.path.join(ROOT, "tests", "fixtures", "nonlinux_parity.swt")
    for target in ("x86_64-linux", "aarch64-linux", "macos-aarch64", "windows-x64", "uefi-x64"):
        artifact = os.path.join(td, "nonlinux-parity-" + target)
        result = build(compiler, parity, artifact, ["--target", target])
        check(result.returncode == 0, f"Full feature-parity fixture builds on {target}", result.stderr)
        if result.returncode == 0:
            if target == "x86_64-linux":
                ran = run_cmd([artifact])
                check(ran.returncode == 0 and ran.stdout.strip() == "NONLINUX_PARITY_OK",
                      "Full feature-parity fixture runs on x86_64-linux", ran.stdout + ran.stderr)
            elif target == "aarch64-linux" and shutil.which("qemu-aarch64-static"):
                ran = run_cmd(["qemu-aarch64-static", artifact])
                check(ran.returncode == 0 and ran.stdout.strip() == "NONLINUX_PARITY_OK",
                      "Full feature-parity fixture runs on aarch64-linux (QEMU)", ran.stdout + ran.stderr)
            elif target == "macos-aarch64":
                minfo = parse_macho_arm64(artifact)
                od = run_cmd(["llvm-objdump", "--macho", "--private-headers", "--chained-fixups", "-d", artifact])
                check(
                    od.returncode == 0
                    and any(s["sectname"] == "__got" for s in minfo["sections"])
                    and "fsqrt" in od.stdout
                    and "blr\tx16" in od.stdout
                    and "prfm\tpldl1keep" in od.stdout
                    and "ucvtf" in od.stdout
                    and "fcvtzs" in od.stdout,
                    "Mach-O ARM64 parity binary disassembles fsqrt, closure blr x16, prfm, ucvtf/fcvtzs & dyld GOT",
                    od.stderr,
                )
            elif target == "windows-x64":
                _ = parse_pe32plus_x64(artifact)
                od = run_cmd(["llvm-objdump", "-p", "-d", artifact])
                check(
                    od.returncode == 0
                    and "sqrtsd" in od.stdout
                    and "sqrtss" in od.stdout
                    and "callq\t*%r11" in od.stdout
                    and "prefetcht0" in od.stdout
                    and "prefetchw" in od.stdout
                    and "cvttsd2si" in od.stdout
                    and "rolb" in od.stdout
                    and "rolw" in od.stdout,
                    "Windows PE32+ parity binary disassembles sqrtsd/sqrtss, closure callq *%r11, prefetch, narrow rot",
                    od.stderr,
                )

    unknown_ext = make_a64_file(td, "unknown_extern",
                                'module main\nextern "C" { fn unknown_foreign_sym(x: Int) -> Int }\n'
                                'fn main() { let _ = unsafe { unknown_foreign_sym(1) } }\n')
    for target in ("macos-aarch64", "windows-x64", "uefi-x64"):
        artifact = os.path.join(td, "unknown-ext-" + target)
        result = build(compiler, unknown_ext, artifact, ["--target", target])
        check(result.returncode != 0 and "E1401" in result.stderr and not os.path.exists(artifact),
              f"Unknown extern \"C\" function diagnoses E1401 (no silent 0) on {target}", result.stderr)

    resource_variant = (
        "struct Guard { id: U32 }\n"
        "impl Drop for Guard { fn drop(inout self) {} }\n"
        "enum Packet { item(Guard) }\n"
    )
    for name, definitions, entry in (
        ("borrowed_resource_match", resource_variant
         + "fn inspect(ref value: Packet) -> U32 { match value { .item(g) { g.id } } }",
         "let value = Packet.item(Guard(id: 2u32)); assert inspect(value) == 2u32"),
    ):
        source = make_a64_file(td, name, "module main\nenum Item { val(Int) }\n"
                               + definitions + "\nfn main() { " + entry + " }\n")
        for target in ("macos-aarch64", "windows-x64", "uefi-x64"):
            artifact = os.path.join(td, name + "-" + target)
            result = build(compiler, source, artifact, ["--target", target])
            check(result.returncode != 0 and "E1401" in result.stderr and not os.path.exists(artifact),
                  f"{target} diagnoses unsupported {name} without publishing an artifact", result.stderr)

    # Full heap Box[T]/Weak[T], atomic RC, List[String] iteration, List HOFs, and hardware atomics
    # are supported across macOS ARM64, Windows x64, and UEFI x64.
    for name, definitions, entry in (
        ("owned_element_iteration", "",
         'let items: List[String] = List.empty(); for s in items { let _ = s }'),
        ("recursive_string_list", "struct Node { children: List[Node], name: String }",
         'var roots: List[Node] = List.empty(); roots.push(Node(children: List.empty(), name: "root"))'),
        ("boxed_resource_variant", resource_variant,
         "let b = Box.new(Packet.item(Guard(id: 2u32))); let _ = b.strong_count()"),
        ("box_return",
         "fn escape() -> Box[Item] { Box.new(Item.val(4)) }",
         "let b = escape(); let _ = b.strong_count()"),
        ("box_copy", "",
         "let b = Box.new(Item.val(4)); let other = b; let _ = other.strong_count()"),
        ("box_by_value", "fn take(b: Box[Item]) -> U64 { b.strong_count() }",
         "let b = Box.new(Item.val(4)); let _ = take(b)"),
        ("box_downgrade", "",
         "let b = Box.new(Item.val(4)); let w = b.downgrade(); let _ = w.upgrade()"),
        ("box_owned_payload", "enum Owned { value(String) }",
         'let b = Box.new(Owned.value("owned")); let _ = b.strong_count()'),
    ):
        source = make_a64_file(td, name, "module main\nenum Item { val(Int) }\n"
                               + definitions + "\nfn main() { " + entry + " }\n")
        for target in ("macos-aarch64", "windows-x64", "uefi-x64"):
            artifact = os.path.join(td, name + "-" + target)
            result = build(compiler, source, artifact, ["--target", target])
            check(result.returncode == 0 and os.path.exists(artifact),
                  f"{target} supports heap Box/Weak & owned-element {name}", result.stderr)

    # OS threading (pthread / Win32 CreateThread), SyncMutex (pthread_mutex / SRWLOCK),
    # hardware atomics, and full List HOFs on macOS ARM64 & Windows x64 (and E1401 on UEFI).
    desktop_rt = make_a64_file(td, "desktop_rt_parity", """module main
use std.rt (atomic_load_i64, atomic_store_i64, atomic_fetch_add_i64, atomic_cas_i64, heap_alloc, heap_free, thread_spawn_raw, thread_join_raw)
use std.thread (SyncMutex)
fn main() io -> Unit {
  let mx = SyncMutex.new(41)
  mx.lock()
  mx.set(mx.get() + 1)
  mx.unlock()
  if mx.try_lock() { mx.unlock() }
  var xs: List[Int] = List.empty()
  xs.push(3)
  xs.push(1)
  xs.push(2)
  let ys = xs.map(fn(x: Int) -> Int { x + 1 }).filter(fn(x: Int) -> Bool { x >= 3 }).sort()
  let _ = ys.fold(0, fn(a: Int, b: Int) -> Int { a + b })
  var ss: List[String] = List.empty()
  ss.push("a")
  ss.push("b")
  let _ = ss.join("-")
  unsafe {
    let mem = heap_alloc(8usize)
    atomic_store_i64(mem, 10)
    let tid = thread_spawn_raw(fn() -> Int {
      unsafe { atomic_fetch_add_i64(mem, 7) }
    })
    let _ = thread_join_raw(tid)
    let _ = atomic_cas_i64(mem, 17, 20)
    let _ = atomic_load_i64(mem)
    heap_free(mem)
  }
}
""")
    uefi_thr = os.path.join(td, "desktop_rt_uefi.efi")
    r_ut = build(compiler, desktop_rt, uefi_thr, ["--target", "uefi-x64"])
    check(r_ut.returncode != 0 and "E1401" in r_ut.stderr and not os.path.exists(uefi_thr),
          "uefi-x64 diagnoses E1401 for OS threading / SyncMutex", r_ut.stderr)
    mac_rt = os.path.join(td, "desktop_rt_mac.macho")
    r_mrt = build(compiler, desktop_rt, mac_rt, ["--target", "macos-aarch64"])
    od_m = run_cmd([LLVM_OBJDUMP, "-d", "--syms", mac_rt]) if r_mrt.returncode == 0 and LLVM_OBJDUMP else None
    check(
        r_mrt.returncode == 0
        and (od_m is None or (od_m.returncode == 0
                              and "_pthread_create" in od_m.stdout
                              and "_pthread_mutex_lock" in od_m.stdout
                              and "ldaxr" in od_m.stdout
                              and "stlxr" in od_m.stdout)),
        "macos-aarch64 builds OS threads, SyncMutex, List HOFs, and ARM64 LL/SC atomics",
        r_mrt.stderr or (od_m.stderr if od_m else ""),
    )
    win_rt = os.path.join(td, "desktop_rt_win.exe")
    r_wrt = build(compiler, desktop_rt, win_rt, ["--target", "windows-x64"])
    od_w = run_cmd([LLVM_OBJDUMP, "-p", "-d", win_rt]) if r_wrt.returncode == 0 and LLVM_OBJDUMP else None
    check(
        r_wrt.returncode == 0
        and (od_w is None or (od_w.returncode == 0
                              and "CreateThread" in od_w.stdout
                              and "AcquireSRWLockExclusive" in od_w.stdout
                              and "xaddq" in od_w.stdout
                              and "cmpxchgq" in od_w.stdout)),
        "windows-x64 builds OS threads, SRWLOCK SyncMutex, List HOFs, and x86-64 lock atomics",
        r_wrt.stderr or (od_w.stderr if od_w else ""),
    )

    for name, pattern in (
        ("missing", "(a, _) | (0, _)"),
        ("extra", "(0, _) | (a, _)"),
        ("different_names", "(a, _) | (_, b)"),
        ("different_types", "(a, _) | (_, a)"),
        ("duplicate", "(a, a) | (a, a)"),
    ):
        source = make_a64_file(td, "or-" + name,
                               "module main\nfn main() { match (1i16, 2u8) { " + pattern + " { } _ { } } }\n")
        result = run_cmd([compiler, "check", source, "--json"])
        check(result.returncode != 0 and "E0601" in result.stderr,
              f"Type checker diagnoses {name} OR-pattern bindings", result.stderr)

    resource = make_a64_file(td, "or-resource", """module main
struct Guard { id: Int }
impl Drop for Guard { fn drop(inout self) -> Unit {} }
enum Item {
  left(Guard)
  right(Guard)
}
fn get(x: Item) -> Int {
  match x { .left(g) | .right(g) { g.id } }
}
fn main() { assert get(Item.right(Guard(id: 8))) == 8 }
""")
    result = run_cmd([compiler, "check", resource, "--json"])
    check(result.returncode != 0 and "E1044" in result.stderr,
          "Move-only OR patterns report unsupported alternative-dependent drops", result.stderr)

    # =================================================================
    # 1. Zero-Libc Static PIE Size & No-PT_INTERP Invariants
    # =================================================================
    print("=== 1. Zero-Libc Static PIE Invariants (Default Build Untouched) ===")
    hello_dir = os.path.join(ROOT, "examples", "hello")
    h_x64 = os.path.join(td, "hello_x64")
    h_a64 = os.path.join(td, "hello_a64")

    bx64 = build(compiler, hello_dir, h_x64, ["--strip"])
    ba64 = build(compiler, hello_dir, h_a64, ["--target", "aarch64", "--strip"])
    sz_x64 = os.path.getsize(h_x64) if bx64.returncode == 0 else -1
    sz_a64 = os.path.getsize(h_a64) if ba64.returncode == 0 else -1
    rx64 = run_cmd([h_x64]) if bx64.returncode == 0 else bx64
    ph_x64 = run_cmd([READELF, "-h", "-l", h_x64]) if bx64.returncode == 0 else bx64
    ph_a64 = run_cmd([READELF, "-h", "-l", h_a64]) if ba64.returncode == 0 else ba64

    check(
        bx64.returncode == 0 and sz_x64 == 840 and rx64.returncode == 0
        and rx64.stdout == "Hello, world!\n" and "INTERP" not in ph_x64.stdout and "DYN" in ph_x64.stdout,
        f"x86-64 examples/hello --strip == 840 B static PIE, 0 PT_INTERP (got {sz_x64} B)",
        bx64.stderr or rx64.stderr,
    )
    check(
        ba64.returncode == 0 and sz_a64 == 792 and "INTERP" not in ph_a64.stdout
        and "DYN" in ph_a64.stdout and "AArch64" in ph_a64.stdout,
        f"AArch64 examples/hello --strip == 792 B static PIE, 0 PT_INTERP (got {sz_a64} B)",
        ba64.stderr,
    )

    # =================================================================
    # 2. Native macOS ARM64 Mach-O Emitter
    # =================================================================
    print("\n=== 2. Native macOS ARM64 Mach-O Emitter ===")
    macho_hello = os.path.join(td, "hello_macos_arm64")
    bm = build(compiler, hello_dir, macho_hello, ["--target", "macos-aarch64"])
    check(bm.returncode == 0 and os.path.exists(macho_hello), "build examples/hello --target macos-aarch64", bm.stderr)

    try:
        mp = parse_macho_arm64(macho_hello)
        const_sec = [s for s in mp["segments"]["__TEXT"]["sections"] if s["sectname"] == "__const"][0]
        const_bytes = mp["data"][const_sec["offset"] : const_sec["offset"] + const_sec["size"]]
        check(
            b"Hello, world!" in const_bytes and mp["entryoff"] > 0,
            "strict Python Mach-O 64-bit parser (headers, 4 segs, chained fixups, symtab, LC_MAIN, dylinker, libSystem, __const)",
            f"const_bytes={const_bytes!r}",
        )
    except Exception as e:
        check(False, "strict Python Mach-O 64-bit parser", str(e))

    od_m = run_cmd([LLVM_OBJDUMP, "--macho", "--private-headers", "--syms", "--chained-fixups", "-d", macho_hello])
    check(
        od_m.returncode == 0
        and "MH_MAGIC_64" in od_m.stdout
        and "ARM64" in od_m.stdout
        and "__PAGEZERO" in od_m.stdout
        and "__TEXT" in od_m.stdout
        and "__DATA" in od_m.stdout
        and "__LINKEDIT" in od_m.stdout
        and "LC_MAIN" in od_m.stdout
        and "LC_LOAD_DYLINKER" in od_m.stdout
        and "/usr/lib/dyld" in od_m.stdout
        and "LC_LOAD_DYLIB" in od_m.stdout
        and "/usr/lib/libSystem.B.dylib" in od_m.stdout
        and "LC_DYLD_CHAINED_FIXUPS" in od_m.stdout
        and "svc\t#0x80" in od_m.stdout
        and "_main:" in od_m.stdout,
        "llvm-objdump --macho --private-headers --syms --chained-fixups -d validates hello Mach-O ARM64",
        od_m.stderr or od_m.stdout[:400],
    )

    # Complex multi-function Sweat program for macOS ARM64 (functions, control flow, structs, alloc, assert, print/println)
    complex_src = """module app
use std.io (println, print)
use std.rt (heap_alloc, buf_alloc, store_u64, load_u64)

struct Pair {
  a: Int
  b: Int
}

fn fib(n: Int) -> Int {
  if n <= 1 {
return n
  }
  fib(n - 1) + fib(n - 2)
}

fn sum_loop(limit: Int) -> Int {
  var acc = 0
  for i in 0..limit {
if i % 2 == 0 {
  acc += i
}
  }
  var k = 3
  while k > 0 {
acc += k
k -= 1
  }
  acc
}

fn main() io -> Unit {
  let p = Pair(a: fib(7), b: sum_loop(10))
  assert p.a == 13
  assert p.b == 26
  unsafe {
let mem = heap_alloc(128usize)
store_u64(mem, 0usize, 42u64)
assert load_u64(mem, 0usize) == 42u64
let b = buf_alloc(65536usize)
store_u64(b.ptr, 0usize, 99u64)
assert load_u64(b.ptr, 0usize) == 99u64
  }
  print("status=")
  println("ok")
}
"""
    complex_f = os.path.join(td, "complex.swt")
    with open(complex_f, "w") as f:
        f.write(complex_src)

    macho_cpx = os.path.join(td, "complex_macos")
    bmc = build(compiler, complex_f, macho_cpx, ["--target", "aarch64-apple-darwin"])
    check(bmc.returncode == 0, "build complex multi-fn program --target aarch64-apple-darwin", bmc.stderr)
    try:
        mp2 = parse_macho_arm64(macho_cpx)
        od_m2 = run_cmd([LLVM_OBJDUMP, "--macho", "--private-headers", "-d", macho_cpx])
        check(
            od_m2.returncode == 0 and "bl\t" in od_m2.stdout and "#0xc5" in od_m2.stdout and "svc\t#0x80" in od_m2.stdout,
            "complex Mach-O ARM64 passes parser + llvm-objdump (recursion, loops, Darwin mmap=197/write=4/exit=1)",
            od_m2.stderr or od_m2.stdout[:400],
        )
    except Exception as e:
        check(False, "complex Mach-O ARM64 parser check", str(e))

    # Zero-rodata Mach-O program (only 1 section in __TEXT) + remaining target aliases
    empty_f = os.path.join(td, "empty.swt")
    with open(empty_f, "w") as f:
        f.write("fn main() -> Unit {}\n")
    macho_empty = os.path.join(td, "empty_macos")
    bme = build(compiler, empty_f, macho_empty, ["--target", "darwin-arm64"])
    try:
        mpe = parse_macho_arm64(macho_empty)
        od_me = run_cmd([LLVM_OBJDUMP, "--macho", "--private-headers", "-d", macho_empty])
        check(
            bme.returncode == 0 and mpe["segments"]["__TEXT"]["nsects"] == 1 and od_me.returncode == 0,
            "zero-rodata Mach-O ARM64 (--target darwin-arm64) emits 1 section in __TEXT and passes llvm-objdump",
            bme.stderr or od_me.stderr,
        )
    except Exception as e:
        check(False, "zero-rodata Mach-O ARM64", str(e))

    # =================================================================
    # 3. Native Windows x86-64 PE32+ Emitter
    # =================================================================
    print("\n=== 3. Native Windows x86-64 PE32+ Emitter ===")
    pe_hello = os.path.join(td, "hello_win64.exe")
    bp = build(compiler, hello_dir, pe_hello, ["--target", "windows-x64"])
    check(bp.returncode == 0 and os.path.exists(pe_hello), "build examples/hello --target windows-x64", bp.stderr)

    try:
        pp = parse_pe32plus_x64(pe_hello)
        rd = pp["sections"][".rdata"]
        rd_bytes = pp["data"][rd["raw_off"] : rd["raw_off"] + rd["vsize"]]
        check(
            b"Hello, world!" in rd_bytes and pp["entry_rva"] == 0x1000,
            "strict Python PE32+ parser (MZ, PE\\0\\0, 0x8664, 0x020b, .text/.rdata/.idata, kernel32.dll 6 imports)",
            f"rd_bytes={rd_bytes!r}",
        )
    except Exception as e:
        check(False, "strict Python PE32+ parser", str(e))

    od_p = run_cmd([LLVM_OBJDUMP, "-p", "-d", pe_hello])
    hello_iat_base = 0x140000000 + pp["iat_rva"]
    check(
        od_p.returncode == 0
        and "coff-x86-64" in od_p.stdout
        and "kernel32.dll" in od_p.stdout
        and "GetStdHandle" in od_p.stdout
        and "WriteFile" in od_p.stdout
        and "ExitProcess" in od_p.stdout
        and "GetProcessHeap" in od_p.stdout
        and "HeapAlloc" in od_p.stdout
        and "VirtualAlloc" in od_p.stdout
        and "LoadLibraryA" in od_p.stdout
        and "GetProcAddress" in od_p.stdout
        and "FreeLibrary" in od_p.stdout
        and "subq\t$0x28, %rsp" in od_p.stdout
        and "callq\t*" in od_p.stdout
        and f"# {hello_iat_base:#x}" in od_p.stdout
        and f"# {hello_iat_base + 8:#x}" in od_p.stdout
        and f"# {hello_iat_base + 16:#x}" in od_p.stdout,
        "llvm-objdump -p -d validates PE32+ headers, kernel32.dll imports, Win64 shadow space & IAT callq *(rip)",
        od_p.stderr or od_p.stdout[:500],
    )

    # Complex multi-function Sweat program for Windows x64 (exercises HeapAlloc + VirtualAlloc + WriteFile + ExitProcess!)
    pe_cpx = os.path.join(td, "complex_win64.exe")
    bpc = build(compiler, complex_f, pe_cpx, ["--target", "x86_64-pc-windows-msvc"])
    check(bpc.returncode == 0, "build complex multi-fn program --target x86_64-pc-windows-msvc", bpc.stderr)
    try:
        pp2 = parse_pe32plus_x64(pe_cpx)
        iat_base = 0x140000000 + pp2["iat_rva"]
        heap_alloc_va = f"# {iat_base + 4 * 8:#x}"
        virt_alloc_va = f"# {iat_base + 5 * 8:#x}"
        od_p2 = run_cmd([LLVM_OBJDUMP, "-p", "-d", pe_cpx])
        check(
            od_p2.returncode == 0
            and heap_alloc_va in od_p2.stdout
            and virt_alloc_va in od_p2.stdout
            and "subq\t$0x28, %rsp" in od_p2.stdout,
            f"complex PE32+ disassembles real HeapAlloc ({heap_alloc_va}) & VirtualAlloc ({virt_alloc_va}) IAT calls",
            od_p2.stderr or od_p2.stdout[-600:],
        )
    except Exception as e:
        check(False, "complex PE32+ parser check", str(e))

    # Check win64 alias
    pe_alias = os.path.join(td, "alias_win64.exe")
    bpa = build(compiler, empty_f, pe_alias, ["--target", "win64"])
    try:
        _ = parse_pe32plus_x64(pe_alias)
        check(bpa.returncode == 0, "--target win64 alias emits valid PE32+", bpa.stderr)
    except Exception as e:
        check(False, "--target win64 alias", str(e))

    # ABI regression tests: inout/ref address-passing (struct, scalar, ref String method) & 10-arg stack passing
    abi_src = """module abi_check
use std.rt (to_int)

struct Pair {
  a: Int
  b: Int
}

fn bump(inout p: Pair, d: Int) -> Unit {
  p.a += d
  p.b += d
}

fn read_ref(ref p: Pair) -> Int {
  p.a + p.b
}

fn inc_scalar(inout x: Int) -> Unit {
  x = x + 1
}

fn ref_str_len(ref s: String) -> USize {
  s.len()
}

fn sum_ten(a1: Int, a2: Int, a3: Int, a4: Int, a5: Int, a6: Int, a7: Int, a8: Int, a9: Int, a10: Int) -> Int {
  a1 + a2 + a3 + a4 + a5 + a6 + a7 + a8 + a9 + a10
}

fn main() io -> Unit {
  var p = Pair(a: 10, b: 20)
  bump(inout p, 5)
  var x = read_ref(p)
  inc_scalar(inout x)
  let msg = "hello"
  let n = ref_str_len(msg)
  let s = sum_ten(1, 2, 3, 4, 5, 6, 7, 8, 9, 10)
  assert x == 41
  assert n == 5usize
  assert s == 55
}
"""
    abi_f = os.path.join(td, "abi_check.swt")
    with open(abi_f, "w") as f:
        f.write(abi_src)

    # Mach-O ARM64 ABI regression verification
    macho_abi = os.path.join(td, "abi_macos")
    bma = build(compiler, abi_f, macho_abi, ["--target", "macos-aarch64", "--no-cache"])
    check(bma.returncode == 0, "build ABI regression program --target macos-aarch64", bma.stderr)
    try:
        _ = parse_macho_arm64(macho_abi)
        od_ma = run_cmd([LLVM_OBJDUMP, "--macho", "-d", macho_abi])
        txt_ma = od_ma.stdout
        # Split disassembly per function symbol
        ma_funcs = {}
        cur_fn = None
        for ln in txt_ma.splitlines():
            m_hdr = re.match(r"^(?:[0-9a-f]+\s+<([^>]+)>|(_[^:\s]+)):", ln)
            if m_hdr:
                cur_fn = m_hdr.group(1) or m_hdr.group(2)
                ma_funcs[cur_fn] = []
            elif cur_fn is not None:
                ma_funcs[cur_fn].append(ln)
        main_ma = "\n".join(v for k, v in ma_funcs.items() if "4main_" in k for v in v)
        inc_ma = "\n".join(v for k, v in ma_funcs.items() if "inc_scalar" in k for v in v)
        sum10_ma = "\n".join(v for k, v in ma_funcs.items() if "sum_ten" in k for v in v)
        rsl_ma = "\n".join(v for k, v in ma_funcs.items() if "ref_str_len" in k for v in v)
        # 1. inout/ref calls in main MUST pass stack addresses via `sub x0, x29, #...` (>= 4 addr-takes: bump, read_ref, inc_scalar, ref_str_len)
        #    AND ref_str_len MUST deref `ref s` (`ldur x9, [x29, #-0x8]` + `ldur x0, [x9]`) when calling `s.len()`!
        sub_addrs = re.findall(r"sub\s+x0,\s*x29,\s*#0x[0-9a-f]+", main_ma)
        check(
            od_ma.returncode == 0
            and len(sub_addrs) >= 4
            and "ldur\tx10, [x29, #-0x8]" in inc_ma
            and "ldur\tx0, [x10]" in inc_ma
            and "ldur\tx9, [x29, #-0x8]" in rsl_ma
            and "ldur\tx0, [x9]" in rsl_ma,
            "Mach-O ARM64 passes inout/ref by address (`sub x0, x29, #off`), derefs scalar inout & ref String method",
            f"sub_addrs={sub_addrs}, inc_ma={inc_ma[:400]}, rsl_ma={rsl_ma[:300]}",
        )
        # 2. 10-arg call: caller spills args 9-10 to [sp] and [sp, #0x8], frame >= max_local + 16, callee loads [x29, #0x10] and [x29, #0x18]
        m_fsz = re.search(r"sub\s+sp,\s*sp,\s*#(0x[0-9a-f]+)", main_ma)
        ma_fsz = int(m_fsz.group(1), 16) if m_fsz else 0
        ma_locals = [int(h, 16) for h in re.findall(r"\[x29,\s*#-(0x[0-9a-f]+)\]", main_ma)]
        ma_max_loc = max(ma_locals) if ma_locals else 0
        check(
            "stur\tx9, [sp]" in main_ma
            and "stur\tx9, [sp, #0x8]" in main_ma
            and "ldur\tx9, [x29, #0x10]" in sum10_ma
            and "ldur\tx9, [x29, #0x18]" in sum10_ma
            and ma_fsz >= ma_max_loc + 16
            and ma_fsz % 16 == 0,
            f"Mach-O ARM64 10-arg stack passing ([sp],[sp,#8] -> [x29,#16],[x29,#24], frame={ma_fsz:#x} >= local={ma_max_loc:#x}+0x10)",
            f"fsz={ma_fsz:#x} max_loc={ma_max_loc:#x}",
        )
    except Exception as e:
        check(False, "Mach-O ARM64 ABI regression verification", str(e))

    # PE32+ x86-64 ABI regression verification
    pe_abi = os.path.join(td, "abi_win64.exe")
    bpa2 = build(compiler, abi_f, pe_abi, ["--target", "windows-x64", "--no-cache"])
    check(bpa2.returncode == 0, "build ABI regression program --target windows-x64", bpa2.stderr)
    try:
        _ = parse_pe32plus_x64(pe_abi)
        od_pa = run_cmd([LLVM_OBJDUMP, "-d", pe_abi])
        txt_pa = od_pa.stdout
        # Split PE .text functions by `pushq %rbp` prologue
        pe_blocks = re.split(r"(?=\n[0-9a-f]+:\s+55\s+pushq\s+%rbp)", txt_pa)
        # Find main (contains 0x48(%rsp) store and multiple leaq -0x...(%rbp), %rax)
        pe_main_blocks = [b for b in pe_blocks if "0x48(%rsp)" in b]
        pe_sum10_blocks = [b for b in pe_blocks if "0x58(%rbp)" in b]
        pe_inc_blocks = [b for b in pe_blocks if "movq\t(%r11), %rax" in b]
        main_pe = pe_main_blocks[0] if pe_main_blocks else ""
        sum10_pe = pe_sum10_blocks[0] if pe_sum10_blocks else ""
        leas_pe = re.findall(r"leaq\s+-0x[0-9a-f]+\(%rbp\),\s*%rax", main_pe)
        check(
            od_pa.returncode == 0
            and len(leas_pe) >= 4
            and len(pe_inc_blocks) >= 1,
            "PE32+ x86-64 passes inout/ref by address (`leaq -off(%rbp), %rax`) & derefs scalar inout param",
            f"leas={leas_pe}, inc_blocks={len(pe_inc_blocks)}",
        )
        m_sub = re.search(r"subq\s+\$(0x[0-9a-f]+),\s*%rsp", main_pe)
        pe_fsz = int(m_sub.group(1), 16) if m_sub else 0
        pe_locals = [int(h, 16) for h in re.findall(r"-(0x[0-9a-f]+)\(%rbp\)", main_pe)]
        pe_max_loc = max(pe_locals) if pe_locals else 0
        # 6 stack args occupy [rsp+0x20..rsp+0x50) -> caller frame must be >= max_local + 0x50 (0 overlap!)
        check(
            "movq\t%r10, 0x20(%rsp)" in main_pe
            and "movq\t%r10, 0x48(%rsp)" in main_pe
            and "movq\t0x30(%rbp), %r10" in sum10_pe
            and "movq\t0x58(%rbp), %r10" in sum10_pe
            and pe_fsz >= pe_max_loc + 0x50
            and pe_fsz % 16 == 0,
            f"PE32+ x86-64 10-arg stack passing (0x20..0x48(%rsp) -> 0x30..0x58(%rbp), frame={pe_fsz:#x} >= local={pe_max_loc:#x}+0x50, 0 overlap)",
            f"pe_fsz={pe_fsz:#x} pe_max_loc={pe_max_loc:#x}",
        )
    except Exception as e:
        check(False, "PE32+ x86-64 ABI regression verification", str(e))

    # =================================================================
    # 4. End-to-End C FFI (`sweat bindgen` + `--link-c` + .so / .a / .o)
    # =================================================================
    print("\n=== 4. Live C Library + `sweat bindgen` + `--link-c` (.so, .a, .o, libc) ===")
    hdr_path = os.path.join(td, "mylib.h")
    c_main_path = os.path.join(td, "mylib.c")
    c_extra_path = os.path.join(td, "extra.c")

    with open(hdr_path, "w") as f:
        f.write("""\
#ifndef MYLIB_H
#define MYLIB_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

/* Multi-line header comment
   testing #define, enum, typedef, struct, and prototypes */
#define MYLIB_MAGIC 100
#define MYLIB_HEX_MASK 0x1FUL
#define MYLIB_SHIFTED (1 << 5)
#define MYLIB_NEG (-12)
#define MYLIB_COMBINED (MYLIB_MAGIC + MYLIB_SHIFTED)
#define MYLIB_MACRO_FN(a, b) ((a) + (b))

#ifdef __cplusplus
extern "C" {
#endif

typedef uint32_t my_flags_t;
typedef int64_t my_i64_t;

enum StatusCode {
STATUS_OK = 0,
STATUS_WARN,
STATUS_ERR = 10,
STATUS_FATAL
};

typedef enum {
OP_ADD = 1,
OP_SUB = 2,
OP_MUL = 3
} OpKind;

struct Point {
int32_t x;
int32_t y;
};

typedef struct _Box2D {
struct Point min_pt;
struct Point max_pt;
uint8_t tag[4];
} Box2D;

typedef int (*cmp_cb_t)(int, int);

extern int32_t mylib_compute(OpKind op, int32_t a, int32_t b);
__attribute__((visibility("default"))) double mylib_weighted_sum(double a, double b, double w);
struct Point mylib_make_point(int32_t x, int32_t y);
int32_t mylib_point_dot_val(struct Point p, struct Point q);
void mylib_point_scale_ptr(struct Point *p, int32_t factor);
size_t mylib_str_checksum(const char *s);
int32_t mylib_kw_params(int32_t type, my_flags_t in, int32_t);
int32_t mylib_box_area(const Box2D *b);
void mylib_noop(void);
int32_t mylib_variadic_dummy(const char *fmt, ...);
my_i64_t extra_combine(my_i64_t a, my_i64_t b);

static inline int32_t mylib_inline_only(int32_t x) {
return x * 3;
}

#ifdef __cplusplus
}
#endif
#endif
""")

    with open(c_main_path, "w") as f:
        f.write("""\
#include "mylib.h"

int32_t mylib_compute(OpKind op, int32_t a, int32_t b) {
if (op == OP_ADD) return a + b;
if (op == OP_SUB) return a - b;
if (op == OP_MUL) return a * b;
return 0;
}

double mylib_weighted_sum(double a, double b, double w) {
return a * w + b * (1.0 - w);
}

struct Point mylib_make_point(int32_t x, int32_t y) {
struct Point p;
p.x = x;
p.y = y;
return p;
}

int32_t mylib_point_dot_val(struct Point p, struct Point q) {
return p.x * q.x + p.y * q.y;
}

void mylib_point_scale_ptr(struct Point *p, int32_t factor) {
p->x *= factor;
p->y *= factor;
}

size_t mylib_str_checksum(const char *s) {
size_t acc = 0;
while (*s) {
    acc += (unsigned char)(*s);
    s++;
}
return acc;
}

int32_t mylib_kw_params(int32_t type, my_flags_t in, int32_t third) {
return type + (int32_t)in + third;
}

int32_t mylib_box_area(const Box2D *b) {
int32_t dx = b->max_pt.x - b->min_pt.x;
int32_t dy = b->max_pt.y - b->min_pt.y;
return dx * dy + (int32_t)b->tag[0];
}

void mylib_noop(void) {}

int32_t mylib_variadic_dummy(const char *fmt, ...) {
return fmt ? (int32_t)(unsigned char)fmt[0] : -1;
}
""")

    with open(c_extra_path, "w") as f:
        f.write("""\
#include "mylib.h"

my_i64_t extra_combine(my_i64_t a, my_i64_t b) {
return a * 1000 + b;
}
""")

    # Compile shared library libmylib.so, static archive libmylib.a, and extra.o
    lib_so = os.path.join(td, "libmylib.so")
    mylib_o = os.path.join(td, "mylib.o")
    lib_a = os.path.join(td, "libmylib.a")
    extra_o = os.path.join(td, "extra.o")

    c1 = run_cmd([CC, "-shared", "-fPIC", "-O2", c_main_path, "-o", lib_so])
    c2 = run_cmd([CC, "-c", "-fPIC", "-O2", c_main_path, "-o", mylib_o])
    c3 = run_cmd([AR, "rcs", lib_a, mylib_o])
    c4 = run_cmd([CC, "-c", "-fPIC", "-O2", c_extra_path, "-o", extra_o])
    check(
        c1.returncode == 0 and c2.returncode == 0 and c3.returncode == 0 and c4.returncode == 0,
        "compile real C libraries (libmylib.so, libmylib.a, extra.o)",
        c1.stderr + c2.stderr + c3.stderr + c4.stderr,
    )

    # Run `sweat bindgen mylib.h -o bindings.swt` and also test stdout mode
    bindings_path = os.path.join(td, "bindings.swt")
    bg_out = run_cmd([compiler, "bindgen", hdr_path, "-o", bindings_path])
    bg_stdout = run_cmd([compiler, "bindgen", hdr_path])
    check(bg_out.returncode == 0 and bg_stdout.returncode == 0, "sweat bindgen runs cleanly (file & stdout modes)", bg_out.stderr + bg_stdout.stderr)

    with open(bindings_path) as f:
        btxt = f.read()
    check(btxt == bg_stdout.stdout, "sweat bindgen -o output matches stdout output byte-for-byte")
    check(
        "pub const MYLIB_MAGIC: Int = 100" in btxt
        and "pub const MYLIB_HEX_MASK: Int = 31" in btxt
        and "pub const MYLIB_SHIFTED: Int = 32" in btxt
        and "pub const MYLIB_NEG: Int = -12" in btxt
        and "pub const MYLIB_COMBINED: Int = 132" in btxt
        and "MYLIB_MACRO_FN" not in btxt
        and "pub const MYLIB_H:" not in btxt
        and "pub const STATUS_OK: I32 = 0i32" in btxt
        and "pub const STATUS_WARN: I32 = 1i32" in btxt
        and "pub const STATUS_ERR: I32 = 10i32" in btxt
        and "pub const STATUS_FATAL: I32 = 11i32" in btxt
        and "pub struct Point {" in btxt
        and "pub struct Box2D {" in btxt
        and "pub tag: [U8; 4]" in btxt
        and 'extern "C" {' in btxt
        and "fn mylib_compute(op: I32, a: I32, b: I32) -> I32" in btxt
        and "fn mylib_weighted_sum(a: F64, b: F64, w: F64) -> F64" in btxt
        and "fn mylib_make_point(x: I32, y: I32) -> Point" in btxt
        and "fn mylib_point_dot_val(p: Point, q: Point) -> I32" in btxt
        and "fn mylib_point_scale_ptr(p: RawPtr, factor: I32) -> Unit" in btxt
        and "fn mylib_str_checksum(s: RawPtr) -> USize" in btxt
        and "fn mylib_kw_params(type_: I32, in_: U32, arg2: I32) -> I32" in btxt
        and "fn mylib_noop() -> Unit" in btxt
        and "fn mylib_variadic_dummy(fmt: RawPtr) -> I32" in btxt
        and "mylib_inline_only" not in btxt,
        "sweat bindgen accurately maps #define, enum, typedef, nested struct, fixed array, keywords, unnamed/void/variadic params",
        btxt,
    )

    chk_bg = run_cmd([compiler, "check", bindings_path, "--human"])
    check(chk_bg.returncode == 0, "generated bindings.swt passes `sweat check` with 0 errors", chk_bg.stderr)

    # Build & RUN Sweat program using generated bindings!
    app_path = os.path.join(td, "ffi_app.swt")
    with open(app_path, "w") as f:
        f.write("""\
use std.io (println)
use std.core (cstr_alloc)
use std.rt (heap_alloc, heap_free, load_u32, store_u32, store_u8, f64_to_int, to_int)

""")
        f.write(btxt)
        f.write("""
fn main() io -> Unit {
  assert MYLIB_MAGIC == 100
  assert MYLIB_HEX_MASK == 31
  assert MYLIB_SHIFTED == 32
  assert MYLIB_NEG == -12
  assert MYLIB_COMBINED == 132
  assert STATUS_OK == 0i32
  assert STATUS_WARN == 1i32
  assert STATUS_ERR == 10i32
  assert STATUS_FATAL == 11i32

  let r_add = unsafe { mylib_compute(OP_ADD, 19i32, 23i32) }
  let r_mul = unsafe { mylib_compute(OP_MUL, 6i32, 7i32) }
  assert r_add == 42i32
  assert r_mul == 42i32

  let ws = unsafe { mylib_weighted_sum(10.0, 20.0, 0.25) }
  /* 10*0.25 + 20*0.75 = 2.5 + 15.0 = 17.5 -> *10 = 175 */
  assert f64_to_int(ws * 10.0) == 175

  /* Struct returned & passed by VALUE */
  let p1 = unsafe { mylib_make_point(3i32, 4i32) }
  assert p1.x == 3i32 && p1.y == 4i32
  let p2 = Point(x: 5i32, y: 6i32)
  let dot = unsafe { mylib_point_dot_val(p1, p2) }
  assert dot == 39i32

  /* Struct passed by POINTER */
  let pbuf = unsafe { heap_alloc(8usize) }
  unsafe {
store_u32(pbuf, 0usize, 7u32)
store_u32(pbuf, 4usize, 9u32)
mylib_point_scale_ptr(pbuf, 3i32)
  }
  let sx = unsafe { load_u32(pbuf, 0usize) }
  let sy = unsafe { load_u32(pbuf, 4usize) }
  unsafe { heap_free(pbuf) }
  assert sx == 21u32 && sy == 27u32

  /* Nested struct + fixed array passed by pointer */
  let bbuf = unsafe { heap_alloc(20usize) }
  unsafe {
store_u32(bbuf, 0usize, 2u32)   /* min_pt.x */
store_u32(bbuf, 4usize, 3u32)   /* min_pt.y */
store_u32(bbuf, 8usize, 10u32)  /* max_pt.x */
store_u32(bbuf, 12usize, 8u32)  /* max_pt.y */
store_u8(bbuf, 16usize, 5u8)    /* tag[0] */
  }
  let area = unsafe { mylib_box_area(bbuf) }
  unsafe { heap_free(bbuf) }
  /* (10-2)*(8-3) + 5 = 45 */
  assert area == 45i32

  /* String / const char* */
  let cs = unsafe { cstr_alloc("ABC") }
  let csum = unsafe { mylib_str_checksum(cs) }
  let vret = unsafe { mylib_variadic_dummy(cs) }
  unsafe { heap_free(cs) }
  /* 65 + 66 + 67 = 198 */
  assert csum == 198usize
  assert vret == 65i32

  /* Keyword & unnamed params + void fn + extra.o symbol */
  let kw = unsafe { mylib_kw_params(10i32, 20u32, 30i32) }
  assert kw == 60i32
  unsafe { mylib_noop() }
  let comb = unsafe { extra_combine(12, 345) }
  assert comb == 12345

  println("ffi-bindgen-ok:" + String.from_int(to_int(dot)) + ":" + String.from_int(to_int(area)) + ":" + String.from_int(comb))
}
""")

    # 4a. Link with shared library (--link-c -L<td) -Wl,-rpath,<td) -lmylib extra.o)
    bin_so = os.path.join(td, "ffi_so_bin")
    b_so = build(
        compiler, app_path, bin_so,
        ["--link-c", f"-L{td}", f"-Wl,-rpath,{td}", "-lmylib", extra_o],
    )
    r_so = run_cmd([bin_so]) if b_so.returncode == 0 else b_so
    check(
        b_so.returncode == 0 and r_so.returncode == 0 and r_so.stdout.strip() == "ffi-bindgen-ok:39:45:12345",
        "live Sweat binary linked against libmylib.so + extra.o (--link-c -L -Wl,-rpath -lmylib) runs & passes all assertions",
        b_so.stderr or r_so.stderr or repr(r_so.stdout),
    )

    # 4b. Link with static archive + object file (positional libmylib.a + extra.o with --link-c)
    bin_a = os.path.join(td, "ffi_a_bin")
    b_a = build(compiler, app_path, bin_a, ["--link-c", lib_a, extra_o])
    r_a = run_cmd([bin_a]) if b_a.returncode == 0 else b_a
    check(
        b_a.returncode == 0 and r_a.returncode == 0 and r_a.stdout.strip() == "ffi-bindgen-ok:39:45:12345",
        "live Sweat binary linked against positional libmylib.a + extra.o (--link-c) runs & passes all assertions",
        b_a.stderr or r_a.stderr or repr(r_a.stdout),
    )

    # 4c. Opt-in `--link-c` alone calling standard libc (strlen) with NO -l flags
    libc_f = os.path.join(td, "libc_only.swt")
    libc_bin = os.path.join(td, "libc_only.bin")
    with open(libc_f, "w") as f:
        f.write("""\
use std.io (println)
use std.core (cstr_alloc)
use std.rt (heap_free, to_int)

extern "C" {
  fn strlen(s: RawPtr) -> USize
}

fn main() io -> Unit {
  let cs = unsafe { cstr_alloc("sweat-link-c") }
  let n = unsafe { strlen(cs) }
  unsafe { heap_free(cs) }
  assert n == 12usize
  println("libc-ok:" + String.from_int(to_int(n)))
}
""")
    b_lc = build(compiler, libc_f, libc_bin, ["--link-c"])
    r_lc = run_cmd([libc_bin]) if b_lc.returncode == 0 else b_lc
    ph_lc = run_cmd([READELF, "-l", libc_bin]) if b_lc.returncode == 0 else b_lc
    check(
        b_lc.returncode == 0 and r_lc.returncode == 0
        and r_lc.stdout.strip() == "libc-ok:12" and "INTERP" in ph_lc.stdout,
        "--link-c alone dynamically links libc (strlen) without any -l flag",
        b_lc.stderr or r_lc.stderr or repr(r_lc.stdout),
    )

    # 4d. Multi-file package with `sweat bindgen --module ffi_pkg.bindings -o src/bindings.swt`
    pkg_dir = os.path.join(td, "ffi_pkg")
    os.makedirs(os.path.join(pkg_dir, "src"), exist_ok=True)
    with open(os.path.join(pkg_dir, "sweat.json"), "w") as f:
        f.write('{"name":"ffi_pkg","version":"0.1.0","src":"src"}\n')
    bg_mod = run_cmd([compiler, "bindgen", hdr_path, "--module", "ffi_pkg.bindings", "-o", os.path.join(pkg_dir, "src", "bindings.swt")])
    with open(os.path.join(pkg_dir, "src", "main.swt"), "w") as f:
        f.write("""\
module ffi_pkg.main
use std.io (println)
use ffi_pkg.bindings (MYLIB_COMBINED, STATUS_FATAL, Point)

fn main() io -> Unit {
  let pt = Point(x: 10i32, y: 20i32)
  assert MYLIB_COMBINED == 132
  assert STATUS_FATAL == 11i32
  assert pt.x + pt.y == 30i32
  println("pkg-bindgen-ok")
}
""")
    pkg_bin = os.path.join(td, "ffi_pkg_bin")
    b_pkg = build(compiler, pkg_dir, pkg_bin)
    r_pkg = run_cmd([pkg_bin]) if b_pkg.returncode == 0 else b_pkg
    ph_pkg = run_cmd([READELF, "-l", pkg_bin]) if b_pkg.returncode == 0 else b_pkg
    check(
        bg_mod.returncode == 0 and b_pkg.returncode == 0 and r_pkg.returncode == 0
        and r_pkg.stdout.strip() == "pkg-bindgen-ok" and "INTERP" not in ph_pkg.stdout,
        "multi-file package using `sweat bindgen --module` builds as pure zero-libc static PIE (0 PT_INTERP)",
        bg_mod.stderr + b_pkg.stderr + r_pkg.stderr,
    )

    # 4e. Build cache separates targets & --link-c cleanly
    cdir = os.path.join(td, "cache")
    c_elf = os.path.join(td, "c_elf")
    c_macho = os.path.join(td, "c_macho")
    c_pe = os.path.join(td, "c_pe")
    c_linkc = os.path.join(td, "c_linkc")
    r1 = run_cmd([compiler, "build", hello_dir, "--cache-dir", cdir, "-o", c_elf, "--human"])
    r2 = run_cmd([compiler, "build", hello_dir, "--cache-dir", cdir, "--target", "macos-aarch64", "-o", c_macho, "--human"])
    r3 = run_cmd([compiler, "build", hello_dir, "--cache-dir", cdir, "--target", "windows-x64", "-o", c_pe, "--human"])
    r4 = run_cmd([compiler, "build", hello_dir, "--cache-dir", cdir, "--link-c", "-o", c_linkc, "--human"])
    m_elf = open(c_elf, "rb").read(4) if r1.returncode == 0 else b""
    m_mac = open(c_macho, "rb").read(4) if r2.returncode == 0 else b""
    m_pe = open(c_pe, "rb").read(2) if r3.returncode == 0 else b""
    ph_c_elf = run_cmd([READELF, "-l", c_elf]).stdout if r1.returncode == 0 else ""
    ph_c_lc = run_cmd([READELF, "-l", c_linkc]).stdout if r4.returncode == 0 else ""
    check(
        r1.returncode == 0 and r2.returncode == 0 and r3.returncode == 0 and r4.returncode == 0
        and m_elf == b"\x7fELF" and m_mac == b"\xcf\xfa\xed\xfe" and m_pe == b"MZ"
        and "INTERP" not in ph_c_elf and "INTERP" in ph_c_lc,
        "build cache keys cleanly separate x86_64-linux PIE, macos-aarch64 Mach-O, windows-x64 PE32+, and --link-c",
        r1.stderr + r2.stderr + r3.stderr + r4.stderr,
    )


def run_codegen_diff_suite(compiler: str, td: str):
    os.makedirs(td, exist_ok=True)
    print("\n========================================================================")
    print("PART E: 7-Configuration Differential Parity (x64, a64, wasm32 x opt modes)")
    print("========================================================================")

    diff_src = """\
module main

use std.io (println)
use std.rt (f64_bits, f64_to_int, heap_live_count, to_f32, to_f64, to_int)

fn tco_sum(n: Int, acc: Int) -> Int {
  if n <= 0 { acc } else { tco_sum(n - 1, acc + n) }
}

enum Step {
  done(Int)
  more(Int, Int, String)
}

fn tco_match(st: Step) -> Int {
  match st {
    .done(v) { v }
    .more(n, acc, tag) {
      if n <= 0 {
        acc + to_int(tag.len())
      } else {
        tco_match(Step.more(n - 1, acc + 1, "ok"))
      }
    }
  }
}

fn tco_unit(n: Int, inout out: Int) -> Unit {
  if n <= 0 {
    return
  }
  out += 1
  tco_unit(n - 1, inout out)
}

fn zero_f64(x: F64) -> F64 { x - x }

fn run_parity() io -> Unit {
  /* F1: Unsigned integer -> F64 / F32 above I64::MAX + single-rounding boundary */
  let umax: U64 = 18446744073709551615u64
  let top_bit: U64 = 1u64 << 63
  let usz_top: USize = 1usize << 63
  let odd_half: U64 = (1u64 << 63) + 1025u64
  let f32_hi: U64 = (1u64 << 63) + (1u64 << 39) + 1u64
  println("{f64_bits(to_f64(umax))} {f64_bits(to_f64(top_bit))} {f64_bits(to_f64(usz_top))} {f64_bits(to_f64(odd_half))} {f64_bits(to_f64(to_f32(f32_hi)))}")

  /* F2: Saturating f64_to_int(...) on NaN, +-Inf, 2^63, -2^63, +-1e100 */
  let z = zero_f64(1.0)
  let nan = z / z
  let pinf = 1.0 / z
  let ninf = -1.0 / z
  let two63 = to_f64(top_bit)
  let neg_two63 = 0.0 - two63
  println("{f64_to_int(nan)} {f64_to_int(pinf)} {f64_to_int(ninf)} {f64_to_int(two63)} {f64_to_int(neg_two63)} {f64_to_int(1.0e100)} {f64_to_int(-1.0e100)} {f64_to_int(-42.9)}")

  /* F3: COW loop hoist must not mutate aliased snapshots in for/while/history */
  var xs = List[Int]()
  xs.push(1)
  xs.push(2)
  xs.push(3)
  var snap_sum = 0
  for i in 0usize..xs.len() {
    let snap = xs
    xs[i] = 9
    snap_sum += snap[i]
  }
  var ys = List[Int]()
  ys.push(4)
  ys.push(5)
  ys.push(6)
  var wi: USize = 0usize
  var w_sum = 0
  while wi < ys.len() {
    let snap = ys
    ys[wi] = 8
    w_sum += snap[wi]
    wi += 1usize
  }
  var zs = List[Int]()
  zs.push(0)
  zs.push(0)
  zs.push(0)
  var hist: List[List[Int]] = List.empty()
  for k in 0usize..3usize {
    hist.push(zs)
    zs[k] = 1
  }
  println("{snap_sum} {w_sum} {hist[0usize][0usize]}{hist[0usize][1usize]}{hist[0usize][2usize]} {hist[1usize][0usize]}{hist[1usize][1usize]}{hist[1usize][2usize]} {hist[2usize][0usize]}{hist[2usize][1usize]}{hist[2usize][2usize]}")

  /* F4: Strict IEEE-754 SIMD loop order & 2-round mul+add */
  var arr: List[F64] = List.empty()
  arr.push(1.0e16)
  for _ in 0..16 {
    arr.push(1.0)
  }
  arr.push(-1.0e16)
  var s = 0.0
  for i in 0usize..arr.len() {
    s = s + arr[i]
  }
  var va: List[F64] = List.empty()
  var vb: List[F64] = List.empty()
  var vc: List[F64] = List.empty()
  let big = to_f64(1u64 << 27) + 1.0
  for idx in 0..16 {
    va.push(big)
    vb.push(big)
    vc.push(0.0 - (big * big))
    let _ = idx
  }
  var saxpy_acc = 0.0
  for i in 0usize..16usize {
    vc[i] = va[i] * vb[i] + vc[i]
    saxpy_acc = saxpy_acc + vc[i]
  }
  println("{f64_bits(s)} {f64_bits(saxpy_acc)}")

  /* L2: Deep self-TCO across all targets including wasm32-wasi */
  let ts = tco_sum(50000, 0)
  let tm = tco_match(Step.more(25000, 0, "hi" + "!"))
  var tu = 0
  tco_unit(30000, inout tu)
  println("{ts} {tm} {tu}")
}

fn main() io -> Unit {
  run_parity()
  assert heap_live_count() == 0
}
"""
    src_path = os.path.join(td, "diff_parity.swt")
    with open(src_path, "w") as f:
        f.write(diff_src)

    configs = [
        ("x86_64", []),
        ("x86_64 --release", ["--release"]),
        ("x86_64 --no-opt", ["--no-opt"]),
        ("aarch64-linux", ["--target", "aarch64-linux"]),
        ("aarch64-linux --release", ["--target", "aarch64-linux", "--release"]),
        ("wasm32-wasi", ["--target", "wasm32-wasi"]),
        ("wasm32-wasi --release", ["--target", "wasm32-wasi", "--release"]),
    ]
    outputs = {}
    for idx, (label, flags) in enumerate(configs):
        ext = ".wasm" if "wasm32" in label else ""
        out_bin = os.path.join(td, f"diff_{idx}{ext}")
        b = build(compiler, src_path, out_bin, ["--no-cache", *flags])
        if b.returncode != 0:
            check(False, f"7-config differential build [{label}]", b.stderr)
            continue
        if "aarch64" in label:
            r = run_a64(out_bin)
        elif "wasm32" in label:
            r = run_wasm_wasi(out_bin)
        else:
            r = run_cmd([out_bin])
        outputs[label] = (r.returncode, r.stdout.strip())
        check(r.returncode == 0, f"7-config differential run [{label}]", r.stderr)

    uniq = set(outputs.values())
    expected_lines = [
        # umax->2^64 (4895412794951729152), 2^63 (4890909195324358656), odd_half 2^63+1025 single-rounded up (4890909195324358657), f32_hi->2^63+2^40 (4890909195861229568)
        "4895412794951729152 4890909195324358656 4890909195324358656 4890909195324358657 4890909195861229568",
        "0 9223372036854775807 -9223372036854775808 9223372036854775807 -9223372036854775808 9223372036854775807 -9223372036854775808 -42",
        "6 15 000 100 110",
        "0 0",
        "1250025000 25002 30000",
    ]
    ref_rc, ref_out = next(iter(uniq)) if len(uniq) == 1 else (-1, "")
    check(
        len(uniq) == 1 and ref_rc == 0 and ref_out == "\n".join(expected_lines),
        "Bit-exact 7-config parity (F1 U64->F64/F32, F2 sat f64.to_int, F3 COW hoist, F4 IEEE-754 SIMD, L2 Wasm TCO)",
        f"outputs={outputs}",
    )


def run_section_constants(compiler, td):
    source = os.path.join(td, "section_test.swt")
    with open(source, "w") as stream:
        stream.write("""module section_test
use std.rt (load_u32)
@section(".rodata.values")
pub const VALUES: [U32; 3] = [13u32, 23u32, 37u32]
fn main() io {
  unsafe {
    let p = addr_of(VALUES[0])
    assert p == addr_of(VALUES[0])
    assert load_u32(p, 4usize) == 23u32
  }
  assert VALUES[2] == 37u32
}
""")
    for arch in ("x86_64-linux", "aarch64-linux"):
        label = f"Section constants keep a stable address and initialized contents [{arch}]"
        exe = os.path.join(td, "section_test")
        result = build(compiler, source, exe, ["--target", arch, "--release", "--no-cache"])
        if result.returncode:
            check(False, label, result.stderr)
            continue
        ran = run_a64(exe) if arch == "aarch64-linux" else run_cmd([exe])
        check(ran.returncode == 0, label, ran.stderr)


def run_partial_cleanup(compiler, td):
    source = os.path.join(ROOT, "tests", "fixtures", "partial_cleanup.swt")
    for arch in ("x86_64-linux", "aarch64-linux"):
        for mode in ("--release", "--no-opt"):
            label = f"Partial argument and aggregate cleanup on success and failure [{arch} {mode}]"
            exe = os.path.join(td, "partial_cleanup")
            result = build(compiler, source, exe, ["--target", arch, "--features", "leak-check", "--no-cache", mode])
            if result.returncode:
                check(False, label, result.stderr)
                continue
            ran = run_a64(exe) if arch == "aarch64-linux" else run_cmd([exe])
            check(ran.returncode == 0, label, ran.stderr)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", default=os.path.join(ROOT, "build", "sweat-stage2"))
    args = ap.parse_args()
    compiler = os.path.abspath(args.compiler)
    if not os.path.exists(compiler):
        print(f"ERROR: compiler not found: {compiler}", file=sys.stderr)
        return 2

    with tempfile.TemporaryDirectory(prefix="sweat_target_parity_") as td:
        a64_td = os.path.join(td, "a64")
        os.makedirs(a64_td, exist_ok=True)
        run_section_constants(compiler, td)
        run_partial_cleanup(compiler, td)
        run_a64_suite(compiler, a64_td)
        run_wasm_suite(compiler, os.path.join(td, "wasm"))
        run_macho_pe_ffi_suite(compiler, os.path.join(td, "macho_pe_ffi"))
        run_codegen_diff_suite(compiler, os.path.join(td, "codegen_diff"))

    print(f"\n=== Target Parity Suite Summary: {passed} passed, {failed} failed ===")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
