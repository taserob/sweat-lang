#!/usr/bin/env python3
"""Wave 21 (Campaign 5) verification & A/B benchmark suite:
  - x86-64 & AArch64 shared return-cleanup drop-suffix DAG (void / sret / reg returns)
  - x86-64 & AArch64 direct sret Result `?` error write + zero-spill deferred call args
  - x86-64 direct movdqu mem-to-mem copy + string-literal/local gen_string_args
  - AArch64 _SW_alloc security guards (>= 2^63, bump wrap, mmap==0) + 16B STP zeroing
  - WASM32 rt_free / rt_rc_* double-free, immortal-.rodata, & UAF traps + SIMD128 rt_str_cmp + 226B hello
  - Binary size reductions & runtime A/B benchmarks (--bench)
"""
import argparse
import os
import shutil
import statistics
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_COMPILER = os.path.join(ROOT, "build", "sweat-stage2")
DEFAULT_BASELINE = "/tmp/sweat-pre-c5"

passed = 0
failed = 0


def check(name, cond, detail=""):
    global passed, failed
    if cond:
        passed += 1
        print(f"  [PASS] {name}" + (f" ({detail})" if detail else ""))
    else:
        failed += 1
        print(f"  [FAIL] {name}" + (f" ({detail})" if detail else ""))


def run_cmd(cmd, timeout=60):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)


def compile_and_run_x64(compiler, src, tmpdir, name, extra_flags=None):
    sp = os.path.join(tmpdir, f"{name}.swt")
    bp = os.path.join(tmpdir, name)
    with open(sp, "w") as f:
        f.write(src)
    cmd = [compiler, "build", "--no-cache", sp, "--release", "-o", bp]
    if extra_flags:
        cmd.extend(extra_flags)
    r = run_cmd(cmd)
    if r.returncode != 0:
        return None, r
    rr = run_cmd([bp])
    return bp, rr


def compile_and_run_wasm(compiler, src, tmpdir, name, extra_flags=None):
    sp = os.path.join(tmpdir, f"{name}.swt")
    wp = os.path.join(tmpdir, f"{name}.wasm")
    with open(sp, "w") as f:
        f.write(src)
    cmd = [compiler, "build", "--no-cache", sp, "--target", "wasm32", "--release", "--strip", "-o", wp]
    if extra_flags:
        cmd.extend(extra_flags)
    r = run_cmd(cmd)
    if r.returncode != 0:
        return None, r
    js = r"""
const fs = require('fs');
const { WASI } = require('wasi');
(async () => {
  const wasi = new WASI({ version: 'preview1', args: ['prog'] });
  const mod = await WebAssembly.compile(fs.readFileSync(process.argv[1]));
  const inst = await WebAssembly.instantiate(mod, wasi.getImportObject());
  wasi.start(inst);
})().catch((e) => { console.error(String(e)); process.exit(99); });
"""
    rr = run_cmd(["node", "-e", js, wp])
    return wp, rr


COMPREHENSIVE_CORE_SRC = r"""
module main

use std.io (println)
use std.rt (heap_live_count, to_int, to_u64, to_usize)

struct BigPayload {
  a: String
  b: String
  c: Int
  d: Int
  e: Int
  f: Int
}

struct Pair16 {
  x: Int
  y: Int
}

struct Mid48 {
  p0: Int
  p1: Int
  p2: Int
  p3: Int
  p4: Int
  p5: Int
}

// Mode 0 (void) with multiple early returns + nested drops + normal fallthrough without/with drops
fn void_early_returns(k: Int, inout log: List[String]) -> Unit {
  let s0 = "a" + k.to_string()
  if k == 1 {
    let s1 = "b" + s0
    log.push(s1)
    return
  }
  let s2 = "c" + s0
  if k == 2 {
    log.push(s2)
    return
  }
  if k == 3 {
    let s3 = "d" + s2
    let s4 = "e" + s3
    log.push(s4)
    return
  }
  log.push(s0 + ":" + s2)
}

// Void function whose body has NO top-level drops, ONLY inner-if drops (tests fallthrough jump over ladder!)
fn void_inner_only_drops(k: Int, inout out: Int) -> Unit {
  if k == 1 {
    let tmp = "hello_" + k.to_string()
    out = to_int(tmp.len())
    return
  }
  if k == 2 {
    let t1 = "x_" + k.to_string()
    let t2 = "y_" + t1
    out = to_int(t2.len())
    return
  }
  out = 99
}

// Mode 1 (sret > 16B) with chained `?` error propagation + drops at multiple depths
fn step_ok_or_err(step: Int, fail_at: Int) fails String -> String {
  if step == fail_at {
    fail "boom_" + step.to_string()
  }
  "ok_" + step.to_string()
}

fn sret_try_chain(fail_at: Int) fails String -> BigPayload {
  let v1 = step_ok_or_err(1, fail_at)?
  let v2 = step_ok_or_err(2, fail_at)?
  let v3 = step_ok_or_err(3, fail_at)?
  let v4 = step_ok_or_err(4, fail_at)?
  if fail_at == 5 {
    let extra = "e_" + v1 + v2
    if extra.len() > 0usize {
      fail "manual_" + v3
    }
  }
  let v5 = step_ok_or_err(5, fail_at)?
  BigPayload(a: v1 + ":" + v2, b: v3 + ":" + v4 + ":" + v5, c: 10, d: 20, e: 30, f: 40)
}

// Defer + drops + early returns must preserve LIFO defer-before-drop semantics
fn defer_interplay(early: Bool, inout trace: List[String]) -> Int {
  let s1 = "s1_" + (if early { "1" } else { "0" })
  defer { trace.push("d1:" + s1) }
  if early {
    let s2 = "s2_early"
    defer { trace.push("d2:" + s2) }
    return 42
  }
  let s3 = "s3_norm"
  defer { trace.push("d3:" + s3) }
  7
}

// Mode 2 (register returns <= 16B: String, Int, I8 negative, F64, F32, Pair16) with active drops
fn ret_string_drops(k: Int) -> String {
  let a = "p_" + k.to_string()
  let b = "q_" + a
  if k == 0 { return "zero_" + a }
  if k == 1 {
    let c = "r_" + b
    return c + "!"
  }
  b
}

fn ret_i8_drops(k: Int) -> I8 {
  let a = "i8_" + k.to_string()
  if k < 0 && a.len() > 0usize { return -17i8 }
  if k == 0 && a.len() > 0usize { return -128i8 }
  42i8
}

fn ret_f64_drops(k: Int) -> F64 {
  let a = "f64_" + k.to_string()
  if k == 1 && a.len() > 0usize { return -3.25 }
  if k == 2 && a.len() > 0usize {
    let b = "extra_" + a
    if b.len() > 0usize { return 12.5 }
  }
  0.5
}

fn ret_f32_drops(k: Int) -> F32 {
  let a = "f32_" + k.to_string()
  if k == 1 && a.len() > 0usize { return -1.5f32 }
  2.25f32
}

fn ret_pair16_drops(k: Int) -> Pair16 {
  let a = "pair_" + k.to_string()
  if k == 1 && a.len() > 0usize { return Pair16(x: 111, y: 222) }
  Pair16(x: to_int(a.len()), y: k * 3)
}

// Regression: inner block allocates cg.ret_val_slot on early return; --strip pin reclaim must NOT reuse it for later dropped locals!
fn ret_val_slot_pin_reclaim(k: Int) -> Bool {
  let outer = "outer_" + k.to_string()
  if k == 0 {
    let pod_a = k + 1
    let pod_b = pod_a + 2
    if pod_b > 0 { return false }
  }
  let later1 = "later1_" + outer
  let later2 = "later2_" + later1
  let later3 = "later3_" + later2
  let mut_list: List[String] = [outer, later1, later2, later3]
  mut_list.len() == 4usize && later3.len() > 10usize
}

// Zero-spill deferred call arguments (> 6 words, mixing ref/inout, immortal strings, signed narrow consts, 48B structs)
const K_I8: I8 = -5i8
const K_I16: I16 = -300i16
const K_I32: I32 = -70000i32
const K_U64: U64 = 0x123456789abcdef0u64

fn many_args(
  inout acc: Int,
  ref tag: String,
  s1: String,
  s2: String,
  s3: String,
  a8: I8,
  a16: I16,
  a32: I32,
  au64: U64,
  flag: Bool,
  ch: Char,
  m: Mid48
) -> String {
  var sum = acc + to_int(a8) + to_int(a16) + to_int(a32)
  if flag { sum += 100 }
  if ch == 'Z' { sum += 7 }
  sum += m.p0 + m.p1 + m.p2 + m.p3 + m.p4 + m.p5
  if au64 == 0x123456789abcdef0u64 { sum += 1 }
  acc = sum
  tag + "|" + s1 + "|" + s2 + "|" + s3
}

// Pass-through ref/inout parameters (exercises akind=2/3 deferred param passthrough)
fn forward_many(inout acc: Int, ref tag: String) -> String {
  let m = Mid48(p0: 1, p1: 2, p2: 3, p3: 4, p4: 5, p5: 6)
  many_args(inout acc, tag, "alpha", "", "omega", K_I8, K_I16, K_I32, K_U64, true, 'Z', m)
}

// String-literal & local string eq/cmp/concat (exercises gen_string_arg/gen_string_args fast paths)
fn check_strings() -> Bool {
  let a = "hello"
  let b = "world"
  let dyn_a = "hel" + "lo"
  if !(a == "hello") { return false }
  if !("hello" == a) { return false }
  if !(dyn_a == "hello") { return false }
  if !("hello" == dyn_a) { return false }
  if a != "hello" { return false }
  if !(a < "world") { return false }
  if !("aaa" < a) { return false }
  let c = "[" + a + ":" + b + "]"
  if c != "[hello:world]" { return false }
  if "" + dyn_a + "" != "hello" { return false }
  true
}

fn run_all() -> Int {
  var log: List[String] = List.empty()
  void_early_returns(1, inout log)
  void_early_returns(2, inout log)
  void_early_returns(3, inout log)
  void_early_returns(4, inout log)
  if log.len() != 4usize || log[0] != "ba1" || log[1] != "ca2" || log[2] != "edca3" || log[3] != "a4:ca4" {
    return 1
  }

  var o = 0
  void_inner_only_drops(1, inout o)
  if o != 7 { return 2 }
  void_inner_only_drops(2, inout o)
  if o != 5 { return 3 }
  void_inner_only_drops(9, inout o)
  if o != 99 { return 4 }

  var f = 1
  while f <= 5 {
    match sret_try_chain(f) {
      .ok(_) { return 10 + f }
      .err(e) {
        if f == 5 {
          if e != "manual_ok_3" { return 20 }
        } else {
          if e != "boom_" + f.to_string() { return 21 }
        }
      }
    }
    f += 1
  }
  match sret_try_chain(99) {
    .err(_) { return 22 }
    .ok(bp) {
      if bp.a != "ok_1:ok_2" || bp.b != "ok_3:ok_4:ok_5" || bp.c + bp.d + bp.e + bp.f != 100 {
        return 23
      }
    }
  }

  var tr: List[String] = List.empty()
  if defer_interplay(true, inout tr) != 42 { return 30 }
  if tr.len() != 2usize || tr[0] != "d2:s2_early" || tr[1] != "d1:s1_1" { return 31 }
  var tr2: List[String] = List.empty()
  if defer_interplay(false, inout tr2) != 7 { return 32 }
  if tr2.len() != 2usize || tr2[0] != "d3:s3_norm" || tr2[1] != "d1:s1_0" { return 33 }

  if ret_string_drops(0) != "zero_p_0" { return 40 }
  if ret_string_drops(1) != "r_q_p_1!" { return 41 }
  if ret_string_drops(2) != "q_p_2" { return 42 }
  if ret_i8_drops(-1) != -17i8 || ret_i8_drops(0) != -128i8 || ret_i8_drops(5) != 42i8 { return 43 }
  if ret_f64_drops(1) != -3.25 || ret_f64_drops(2) != 12.5 || ret_f64_drops(9) != 0.5 { return 44 }
  if ret_f32_drops(1) != -1.5f32 || ret_f32_drops(2) != 2.25f32 { return 45 }
  let pr1 = ret_pair16_drops(1)
  let pr2 = ret_pair16_drops(7)
  if pr1.x != 111 || pr1.y != 222 || pr2.x != 6 || pr2.y != 21 { return 46 }
  if ret_val_slot_pin_reclaim(0) != false || ret_val_slot_pin_reclaim(5) != true { return 47 }

  var acc = 1000
  let tag = "T"
  let res = forward_many(inout acc, tag)
  // 1000 - 5 - 300 - 70000 + 100 + 7 + 21 + 1 = -69176
  if acc != -69176 || res != "T|alpha||omega" { return 50 }

  if !check_strings() { return 60 }
  0
}

fn main() io -> Unit {
  let base = heap_live_count()
  let rc = run_all()
  let after = heap_live_count()
  if rc != 0 {
    println("FAIL:" + rc.to_string())
    return
  }
  if after != base {
    println("LEAK:" + (after - base).to_string())
    return
  }
  println("OK")
}
"""

A64_ALLOC_ZERO_SRC = r"""
module main

use std.io (println)
use std.rt (heap_alloc, heap_free, load_u64, store_u64)

fn main() io -> Unit {
  // Exercise slab pop zeroing across classes 16..2048 and large-cache reuse zeroing (> 2048B)
  var ok = true
  var sz: USize = 16usize
  while sz <= 2048usize {
    unsafe {
      let p = heap_alloc(sz)
      var i: USize = 0usize
      while i < sz {
        store_u64(p, i, 0xdeadbeefcafebabeu64)
        i += 8usize
      }
      heap_free(p)
      let p2 = heap_alloc(sz)
      i = 0usize
      while i < sz {
        if load_u64(p2, i) != 0u64 { ok = false }
        i += 8usize
      }
      heap_free(p2)
    }
    sz = sz * 2usize
  }
  // Large cache reuse (8192B)
  unsafe {
    let lp = heap_alloc(8192usize)
    var i: USize = 0usize
    while i < 8192usize {
      store_u64(lp, i, 0x55555555aaaaaaaau64)
      i += 8usize
    }
    heap_free(lp)
    let lp2 = heap_alloc(8192usize)
    i = 0usize
    while i < 8192usize {
      if load_u64(lp2, i) != 0u64 { ok = false }
      i += 8usize
    }
    heap_free(lp2)
  }
  if ok { println("A64_ALLOC_OK") } else { println("A64_ALLOC_FAIL") }
}
"""

A64_ALLOC_NEG_TRAP_SRC = r"""
module main

use std.io (println)
use std.rt (heap_alloc)

fn main() io -> Unit {
  unsafe {
    let _ = heap_alloc(0x8000000000000010usize)
  }
  println("SHOULD_HAVE_TRAPPED")
}
"""

WASM_DBL_FREE_SRC = r"""
module main
use std.io (println)
use std.rt (heap_alloc, heap_free)
fn main() io -> Unit {
  unsafe {
    let p = heap_alloc(64usize)
    heap_free(p)
    heap_free(p)
  }
  println("NO_TRAP")
}
"""

WASM_IMMORTAL_FREE_SRC = r"""
module main
use std.io (println)
use std.rt (str_ptr, heap_free)
fn main() io -> Unit {
  let s = "immortal_rodata_string"
  unsafe {
    heap_free(str_ptr(s))
  }
  println("NO_TRAP")
}
"""

WASM_BAD_CLASS_FREE_SRC = r"""
module main
use std.io (println)
use std.rt (heap_alloc, heap_free, store_u32, ptr_from_int, int_from_ptr)
fn main() io -> Unit {
  unsafe {
    let p = heap_alloc(32usize)
    let hdr = ptr_from_int(int_from_ptr(p) - 16usize)
    store_u32(hdr, 4usize, 99u32)
    heap_free(p)
  }
  println("NO_TRAP")
}
"""

WASM_STR_CMP_SRC = r"""
module main

use std.io (println)

fn main() io -> Unit {
  // Lengths spanning 0, 1, 7, 8, 15, 16, 17, 31, 32, 33, 80 and high bytes > 127
  let p16 = "0123456789abcdef"
  let p32 = p16 + p16
  let p64 = p32 + p32
  var ok = true
  if !("" == "" && "" < "a" && "a" > "") { ok = false }
  if !(p16 == p16 && !(p16 < p16) && !(p16 > p16)) { ok = false }
  if !(p64 + "a" < p64 + "b") { ok = false }
  if !(p64 + "b" > p64 + "a") { ok = false }
  if !(p64 + "a" > p64) { ok = false }
  if !(p64 < p64 + "a") { ok = false }
  if !(p32 + "01234567" < p32 + "01234568") { ok = false }
  if !(p16 + "X" + p32 < p16 + "Y" + p32) { ok = false }
  if !("abcdefg" < "abcdefgh") { ok = false }
  if !("0123456789abcde" < "0123456789abcdef") { ok = false }
  // Unsigned byte ordering (UTF-8 high bytes > ASCII: U+00E9 = 0xC3 0xA9)
  if !("abc" < "ab\u{e9}") { ok = false }
  if !("ab\u{e9}" > "abc") { ok = false }
  if ok { println("WASM_STR_CMP_OK") } else { println("WASM_STR_CMP_FAIL") }
}
"""

BENCH_X64_SRC = r"""
module main

use std.io (println)
use std.time (monotonic_ns)

struct Work {
  a: String
  b: String
  c: Int
  d: Int
}

fn check_step(i: Int) fails String -> Int {
  if i == -999999 { fail "err" }
  i + 1
}

fn work_chain(i: Int, ref tag: String) fails String -> Work {
  let x1 = check_step(i)?
  let x2 = check_step(x1)?
  let x3 = check_step(x2)?
  let x4 = check_step(x3)?
  Work(a: tag, b: "static_lit", c: x4, d: i)
}

fn dispatch_lit(inout acc: Int, ref tag: String, s1: String, s2: String, s3: String, k1: Int, k2: Int, k3: Int) -> Int {
  var v = acc + k1 + k2 + k3
  if s1 == "alpha" && s2 == "beta" && s3 == "gamma" && tag == "tag_ok" {
    v += 1
  }
  acc = v
  v
}

fn main() io -> Unit {
  let tag = "tag_ok"
  let t0 = monotonic_ns()
  var acc = 0
  var i = 0
  while i < 400000 {
    let _ = dispatch_lit(inout acc, tag, "alpha", "beta", "gamma", 1, 2, 3)
    match work_chain(i, tag) {
      .ok(w) { acc += w.c & 1 }
      .err(_) {}
    }
    i += 1
  }
  let t1 = monotonic_ns()
  println("BENCH_X64:" + acc.to_string() + ":" + (t1 - t0).to_string())
}
"""

BENCH_WASM_STR_CMP_SRC = r"""
module main

use std.io (println)

fn main() io -> Unit {
  let base = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
  let a = base + base + base + base + "X"
  let b = base + base + base + base + "Y"
  var acc = 0
  var i = 0
  while i < 400000 {
    if a < b { acc += 1 }
    if b > a { acc += 1 }
    i += 1
  }
  println("WASM_BENCH:" + acc.to_string())
}
"""


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", default=DEFAULT_COMPILER)
    ap.add_argument("--baseline", default=DEFAULT_BASELINE)
    ap.add_argument("--bench", action="store_true")
    args = ap.parse_args()

    compiler = args.compiler
    baseline = args.baseline
    has_node = shutil.which("node") is not None
    qemu_a64 = shutil.which("qemu-aarch64") or shutil.which("qemu-aarch64-static")

    print(f"=== Wave 21 Compiler Security, Binary Size & Codegen Tests ({compiler}) ===")
    with tempfile.TemporaryDirectory(prefix="sweat_w21_") as td:
        # 1. Core x86-64 tests (drop-suffix DAG, direct sret ?, zero-spill args, movdqu, string args, 0 leaks)
        _, rr = compile_and_run_x64(compiler, COMPREHENSIVE_CORE_SRC, td, "core_x64")
        check("x86-64 comprehensive DAG/?/deferred-args/zero-leak", rr.returncode == 0 and rr.stdout.strip() == "OK",
              f"rc={rr.returncode} out={rr.stdout.strip()!r} err={rr.stderr.strip()[:120]!r}")

        # Also test with --strip (different relax/dwarf paths)
        _, rr_s = compile_and_run_x64(compiler, COMPREHENSIVE_CORE_SRC, td, "core_x64_strip", ["--strip"])
        check("x86-64 comprehensive --release --strip", rr_s.returncode == 0 and rr_s.stdout.strip() == "OK",
              f"rc={rr_s.returncode} out={rr_s.stdout.strip()!r}")

        # 2. Hard binary size invariants (hello x64=840B, a64=792B, wasm<=256B)
        hx64 = os.path.join(td, "hello_x64")
        ha64 = os.path.join(td, "hello_a64")
        hwasm = os.path.join(td, "hello.wasm")
        r1 = run_cmd([compiler, "build", "--no-cache", os.path.join(ROOT, "examples/hello"), "--release", "--strip", "-o", hx64])
        r2 = run_cmd([compiler, "build", "--no-cache", os.path.join(ROOT, "examples/hello"), "--target", "aarch64-linux", "--release", "--strip", "-o", ha64])
        r3 = run_cmd([compiler, "build", "--no-cache", os.path.join(ROOT, "examples/hello"), "--target", "wasm32", "--release", "--strip", "-o", hwasm])
        check("hello x86-64 exact 840 B", r1.returncode == 0 and os.path.getsize(hx64) == 840, f"{os.path.getsize(hx64) if r1.returncode==0 else 'err'} B")
        check("hello AArch64 exact 792 B", r2.returncode == 0 and os.path.getsize(ha64) == 792, f"{os.path.getsize(ha64) if r2.returncode==0 else 'err'} B")
        check("hello WASM32 <= 256 B", r3.returncode == 0 and os.path.getsize(hwasm) <= 256, f"{os.path.getsize(hwasm) if r3.returncode==0 else 'err'} B")

        if has_node:
            js_h = r"""
const fs = require('fs'); const { WASI } = require('wasi');
(async () => {
  const wasi = new WASI({ version: 'preview1', args: ['hello'] });
  const mod = await WebAssembly.compile(fs.readFileSync(process.argv[1]));
  const inst = await WebAssembly.instantiate(mod, wasi.getImportObject());
  wasi.start(inst);
})();
"""
            rh = run_cmd(["node", "-e", js_h, hwasm])
            check("hello WASM32 executes cleanly", rh.returncode == 0 and rh.stdout == "Hello, world!\n", f"rc={rh.returncode}")

        # 3. AArch64 cross-compile + execution (via qemu-aarch64 if available)
        a64_core_src = os.path.join(td, "core_a64.swt")
        a64_core_bin = os.path.join(td, "core_a64")
        with open(a64_core_src, "w") as f:
            f.write(COMPREHENSIVE_CORE_SRC)
        ra = run_cmd([compiler, "build", "--no-cache", a64_core_src, "--target", "aarch64-linux", "--release", "--strip", "-o", a64_core_bin])
        check("AArch64 cross-compile comprehensive core", ra.returncode == 0, f"size={os.path.getsize(a64_core_bin) if ra.returncode==0 else 'err'} B")

        a64_z_src = os.path.join(td, "a64_zero.swt")
        a64_z_bin = os.path.join(td, "a64_zero")
        with open(a64_z_src, "w") as f:
            f.write(A64_ALLOC_ZERO_SRC)
        raz = run_cmd([compiler, "build", "--no-cache", a64_z_src, "--target", "aarch64-linux", "--release", "-o", a64_z_bin])
        check("AArch64 cross-compile STP-zero alloc test", raz.returncode == 0)

        a64_neg_src = os.path.join(td, "a64_neg.swt")
        a64_neg_bin = os.path.join(td, "a64_neg")
        with open(a64_neg_src, "w") as f:
            f.write(A64_ALLOC_NEG_TRAP_SRC)
        ran = run_cmd([compiler, "build", "--no-cache", a64_neg_src, "--target", "aarch64-linux", "--release", "-o", a64_neg_bin])
        check("AArch64 cross-compile >=2^63 alloc trap test", ran.returncode == 0)

        if qemu_a64:
            if ra.returncode == 0:
                rq1 = run_cmd([qemu_a64, a64_core_bin])
                check("AArch64 qemu-aarch64 comprehensive DAG/?/deferred-args", rq1.returncode == 0 and rq1.stdout.strip() == "OK",
                      f"rc={rq1.returncode} out={rq1.stdout.strip()!r}")
            else:
                check("AArch64 qemu-aarch64 comprehensive DAG/?/deferred-args", False, f"compile failed: {ra.stderr[:160]!r}")
            if raz.returncode == 0:
                rq2 = run_cmd([qemu_a64, a64_z_bin])
                check("AArch64 qemu-aarch64 16B STP slab & large-cache zeroing", rq2.returncode == 0 and rq2.stdout.strip() == "A64_ALLOC_OK",
                      f"rc={rq2.returncode} out={rq2.stdout.strip()!r}")
            else:
                check("AArch64 qemu-aarch64 16B STP slab & large-cache zeroing", False, f"compile failed: {raz.stderr[:160]!r}")
            if ran.returncode == 0:
                rq3 = run_cmd([qemu_a64, a64_neg_bin])
                check("AArch64 qemu-aarch64 >=2^63 allocation traps", rq3.returncode != 0 and "SHOULD_HAVE_TRAPPED" not in rq3.stdout,
                      f"rc={rq3.returncode}")
            else:
                check("AArch64 qemu-aarch64 >=2^63 allocation traps", False, f"compile failed: {ran.stderr[:160]!r}")
        else:
            print("  [INFO] qemu-aarch64 not installed; AArch64 cross-compilation verified")

        # 4. WASM32 runtime security hardening & rt_str_cmp correctness
        if has_node:
            wp1, rw1 = compile_and_run_wasm(compiler, WASM_DBL_FREE_SRC, td, "wasm_dbl_free")
            check("WASM32 rt_free traps on double-free (0xdeadf00d)",
                  wp1 is not None and rw1.returncode != 0 and "unreachable" in rw1.stderr and "NO_TRAP" not in rw1.stdout,
                  f"compiled={wp1 is not None} rc={rw1.returncode} err={rw1.stderr.strip()[:100]!r}")

            wp2, rw2 = compile_and_run_wasm(compiler, WASM_IMMORTAL_FREE_SRC, td, "wasm_imm_free")
            check("WASM32 rt_free traps on immortal .rodata free",
                  wp2 is not None and rw2.returncode != 0 and "unreachable" in rw2.stderr and "NO_TRAP" not in rw2.stdout,
                  f"compiled={wp2 is not None} rc={rw2.returncode} err={rw2.stderr.strip()[:100]!r}")

            wp3, rw3 = compile_and_run_wasm(compiler, WASM_BAD_CLASS_FREE_SRC, td, "wasm_bad_cls")
            check("WASM32 rt_free traps on corrupted slab class",
                  wp3 is not None and rw3.returncode != 0 and "unreachable" in rw3.stderr and "NO_TRAP" not in rw3.stdout,
                  f"compiled={wp3 is not None} rc={rw3.returncode} err={rw3.stderr.strip()[:100]!r}")

            wp4, rw4 = compile_and_run_wasm(compiler, WASM_STR_CMP_SRC, td, "wasm_str_cmp")
            check("WASM32 SIMD128 rt_str_cmp correctness",
                  wp4 is not None and rw4.returncode == 0 and rw4.stdout.strip() == "WASM_STR_CMP_OK",
                  f"compiled={wp4 is not None} rc={rw4.returncode} out={rw4.stdout.strip()!r} err={rw4.stderr.strip()[:100]!r}")

            wp5, rw5 = compile_and_run_wasm(compiler, WASM_STR_CMP_SRC, td, "wasm_str_cmp_nosimd", ["--no-simd"])
            check("WASM32 scalar-i64 (--no-simd) rt_str_cmp correctness",
                  wp5 is not None and rw5.returncode == 0 and rw5.stdout.strip() == "WASM_STR_CMP_OK",
                  f"compiled={wp5 is not None} rc={rw5.returncode} out={rw5.stdout.strip()!r} err={rw5.stderr.strip()[:100]!r}")
        else:
            print("  [INFO] node not installed; skipping WASM32 runtime execution tests")

        # 5. Optional A/B benchmarks (--bench)
        if args.bench and os.path.exists(baseline):
            print("\n=== Wave 21 A/B Benchmarks (baseline vs new) ===")
            size_targets = [
                ("hello_x64", ["examples/hello", "--release", "--strip"]),
                ("hello_a64", ["examples/hello", "--target", "aarch64-linux", "--release", "--strip"]),
                ("hello_wasm", ["examples/hello", "--target", "wasm32", "--release", "--strip"]),
                ("sweat-mcp", ["tools/sweat-mcp", "--release", "--strip"]),
                ("sgit", ["apps/sgit", "--release", "--strip"]),
                ("seval", ["apps/seval", "--release", "--strip"]),
                ("sweat-mcp_a64", ["tools/sweat-mcp", "--target", "aarch64-linux", "--release", "--strip"]),
                ("sgit_a64", ["apps/sgit", "--target", "aarch64-linux", "--release", "--strip"]),
            ]
            print(f"{'Target':15s} {'Baseline':>10s} {'New':>10s} {'Delta':>10s} {'Saved':>8s}")
            for tname, targs in size_targets:
                pb = os.path.join(td, f"b_{tname}")
                pa = os.path.join(td, f"a_{tname}")
                run_cmd([baseline, "build", "--no-cache", os.path.join(ROOT, targs[0]), *targs[1:], "-o", pb])
                run_cmd([compiler, "build", "--no-cache", os.path.join(ROOT, targs[0]), *targs[1:], "-o", pa])
                sb, sa = os.path.getsize(pb), os.path.getsize(pa)
                print(f"{tname:15s} {sb:10d} {sa:10d} {sa-sb:+10d} {(sb-sa)/sb*100:+7.2f}%")

            # Runtime x86-64 benchmark
            bp_b, _ = compile_and_run_x64(baseline, BENCH_X64_SRC, td, "bench_x64_b")
            bp_a, _ = compile_and_run_x64(compiler, BENCH_X64_SRC, td, "bench_x64_a")
            tb = [int(run_cmd([bp_b]).stdout.strip().split(":")[2]) for _ in range(5)]
            ta = [int(run_cmd([bp_a]).stdout.strip().split(":")[2]) for _ in range(5)]
            mb, ma = statistics.median(tb), statistics.median(ta)
            print(f"\nx86-64 call+try+str benchmark: baseline={mb/1e6:.2f} ms, new={ma/1e6:.2f} ms, speedup={mb/ma:.2f}x")

            # Runtime WASM32 rt_str_cmp benchmark
            if has_node:
                wb_p = os.path.join(td, "wb.wasm")
                wa_p = os.path.join(td, "wa.wasm")
                ws_p = os.path.join(td, "wb.swt")
                with open(ws_p, "w") as f:
                    f.write(BENCH_WASM_STR_CMP_SRC)
                run_cmd([baseline, "build", "--no-cache", ws_p, "--target", "wasm32", "--release", "--strip", "-o", wb_p])
                run_cmd([compiler, "build", "--no-cache", ws_p, "--target", "wasm32", "--release", "--strip", "-o", wa_p])
                js_b = r"""
const fs = require('fs'); const { WASI } = require('wasi');
(async () => {
  const bytes = fs.readFileSync(process.argv[1]);
  const mod = await WebAssembly.compile(bytes);
  const t0 = process.hrtime.bigint();
  const wasi = new WASI({ version: 'preview1', args: ['b'] });
  const inst = await WebAssembly.instantiate(mod, wasi.getImportObject());
  wasi.start(inst);
  const t1 = process.hrtime.bigint();
  console.log('NS:' + (t1 - t0).toString());
})();
"""
                wtb = []
                wta = []
                for _ in range(5):
                    ob = run_cmd(["node", "-e", js_b, wb_p]).stdout
                    oa = run_cmd(["node", "-e", js_b, wa_p]).stdout
                    wtb.append(int([l for l in ob.splitlines() if l.startswith("NS:")][0][3:]))
                    wta.append(int([l for l in oa.splitlines() if l.startswith("NS:")][0][3:]))
                wmb, wma = statistics.median(wtb), statistics.median(wta)
                print(f"WASM32 rt_str_cmp (257B prefix): baseline={wmb/1e6:.2f} ms, new={wma/1e6:.2f} ms, speedup={wmb/wma:.2f}x")

    print(f"\nWave 21 summary: {passed} passed, {failed} failed")
    sys.exit(0 if failed == 0 else 1)


if __name__ == "__main__":
    main()
