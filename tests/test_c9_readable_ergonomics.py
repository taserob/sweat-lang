#!/usr/bin/env python3
"""Campaign 9 Track A: Comprehensive tests for Human-Readable Language Ergonomics.

Covers:
  1. Contextual readable boolean operators (`and`, `or`, `not`)
  2. Contextual inclusive range operator (`a to b`)
  3. Parallel tuple assignment (`a, b = e1, e2`) and declarations (`a, b := e1, e2`, `var a, b = e1, e2`)
  4. Compile-time string & bytes literal containment (`x in "aeiou"`, `x in b"aeiou"`, Char & Unicode)
  5. 100% backward compatibility (`or`, `and`, `not`, `to` as identifiers/fields/params)
  6. x86-64 `--release` `bt` bitmask disassembly audit (U8, Int, Char)
  7. Negative diagnostic tests (interpolated containment, arity mismatch, immutable target, type mismatch)
  8. Readable Language Index kernels (q6, q9, q12, q15, q16, q42, q66, q67, q80, q86) vs Python reference
  9. Full cross-target parity under `@forbid(unsafe)` with `heap_live_count() == 0`:
     x86-64 (`--release`, `--no-opt`), AArch64 (QEMU), WASM32 (Node WASI).
"""

import argparse
import csv
import os
import re
import shutil
import subprocess
import sys
import tempfile
from bisect import bisect_left

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_COMPILER = os.environ.get("SWEAT", os.path.join(ROOT, "build", "sweat-stage2"))
QEMU = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")
NODE = shutil.which("node")
OBJDUMP = shutil.which("objdump") or shutil.which("llvm-objdump")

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


def run_cmd(args, timeout=60):
    return subprocess.run(args, capture_output=True, text=True, timeout=timeout)


def run_cross_target(compiler, td, name, src, expect_stdout=None):
    """Build and run across x86-64 (--release & --no-opt), AArch64 (QEMU), and WASM32 (Node)."""
    sf = os.path.join(td, f"{name}.swt")
    with open(sf, "w", encoding="utf-8") as f:
        f.write(src)

    # 1. x86-64 --release
    b_rel = os.path.join(td, f"{name}_x64_rel")
    r = run_cmd([compiler, "build", sf, "--release", "--no-cache", "-o", b_rel, "--human"])
    if r.returncode != 0:
        check(False, f"{name} [x86-64 --release build]", r.stderr.strip())
        return None
    e_rel = run_cmd([b_rel])
    check(e_rel.returncode == 0, f"{name} [x86-64 --release run]",
          f"rc={e_rel.returncode} err={e_rel.stderr.strip()}")
    if e_rel.returncode != 0:
        return None
    out_rel = e_rel.stdout.strip()
    if expect_stdout is not None:
        check(out_rel == expect_stdout, f"{name} [x86-64 --release output]",
              f"got {out_rel!r}, want {expect_stdout!r}")

    # 2. x86-64 --no-opt
    b_no = os.path.join(td, f"{name}_x64_noopt")
    r2 = run_cmd([compiler, "build", sf, "--no-opt", "--no-cache", "-o", b_no, "--human"])
    if r2.returncode != 0:
        check(False, f"{name} [x86-64 --no-opt build]", r2.stderr.strip())
    else:
        e_no = run_cmd([b_no])
        check(e_no.returncode == 0 and e_no.stdout.strip() == out_rel,
              f"{name} [x86-64 --no-opt parity]",
              f"rc={e_no.returncode} got={e_no.stdout.strip()!r} want={out_rel!r} err={e_no.stderr.strip()}")

    # 3. AArch64 (QEMU) --release & --no-opt
    if QEMU:
        b_a64 = os.path.join(td, f"{name}_a64_rel")
        ra = run_cmd([compiler, "build", sf, "--target", "aarch64-linux", "--release", "--no-cache", "-o", b_a64, "--human"])
        if ra.returncode != 0:
            check(False, f"{name} [AArch64 --release build]", ra.stderr.strip())
        else:
            ea = run_cmd([QEMU, b_a64])
            check(ea.returncode == 0 and ea.stdout.strip() == out_rel,
                  f"{name} [AArch64 --release QEMU parity]",
                  f"rc={ea.returncode} got={ea.stdout.strip()!r} want={out_rel!r} err={ea.stderr.strip()}")

        b_a64_no = os.path.join(td, f"{name}_a64_noopt")
        ra2 = run_cmd([compiler, "build", sf, "--target", "aarch64-linux", "--no-opt", "--no-cache", "-o", b_a64_no, "--human"])
        if ra2.returncode != 0:
            check(False, f"{name} [AArch64 --no-opt build]", ra2.stderr.strip())
        else:
            ea2 = run_cmd([QEMU, b_a64_no])
            check(ea2.returncode == 0 and ea2.stdout.strip() == out_rel,
                  f"{name} [AArch64 --no-opt QEMU parity]",
                  f"rc={ea2.returncode} got={ea2.stdout.strip()!r} want={out_rel!r} err={ea2.stderr.strip()}")

    # 4. WASM32 (Node WASI) --release & --no-opt
    if NODE:
        for mode_label, mode_flag in [("release", "--release"), ("no-opt", "--no-opt")]:
            w_path = os.path.join(td, f"{name}_{mode_label}.wasm")
            rw = run_cmd([compiler, "build", sf, "--target", "wasm32", mode_flag, "--no-cache", "-o", w_path, "--human"])
            if rw.returncode != 0:
                check(False, f"{name} [WASM32 --{mode_label} build]", rw.stderr.strip())
                continue
            runner = os.path.join(td, f"{name}_{mode_label}_run.mjs")
            with open(runner, "w", encoding="utf-8") as rf:
                rf.write(
                    "import fs from 'fs'; import { WASI } from 'wasi';\n"
                    f"const wasi = new WASI({{ version: 'preview1', args: [{name!r}], env: {{}} }});\n"
                    f"const mod = await WebAssembly.compile(fs.readFileSync({w_path!r}));\n"
                    "const inst = await WebAssembly.instantiate(mod, wasi.getImportObject());\n"
                    "wasi.start(inst);\n"
                )
            ew = run_cmd([NODE, runner])
            check(ew.returncode == 0 and ew.stdout.strip() == out_rel,
                  f"{name} [WASM32 --{mode_label} Node parity]",
                  f"rc={ew.returncode} got={ew.stdout.strip()!r} want={out_rel!r} err={ew.stderr.strip()}")

    return b_rel


# =============================================================================
# 1. Core features suite (all 4 features, @forbid(unsafe), heap_live_count == 0)
# =============================================================================

CORE_FEATURES_SRC = r'''@forbid(unsafe)
module c9_core

use std.io (println)
use std.rt (heap_live_count, to_int)

// Compile-time constants using all 4 readable features
pub const C_LOGIC: Bool = true and not false or false
pub const C_PREC: Bool = false and true or true
pub const C_PREC2: Bool = true or true and false
pub const C_RANGE_SUM: Int = sum i in 1 to 10: i
pub const C_STR_CHAR: Bool = 'a' in "aeiou"
pub const C_STR_UTF8: Bool = 'é' in "éàü"
pub const C_STR_INT: Bool = 101 in "aeiou"
pub const C_BYTES_U8: Bool = 105u8 in b"aeiou"
pub const C_EMPTY: Bool = 97 in ""

fn bump(inout calls: Int, v: Int) -> Int {
  calls += 1
  v
}

fn bump_bool(inout calls: Int, v: Bool) -> Bool {
  calls += 1
  v
}

struct Pair {
  pub x: Int
  pub y: Int
}

impl Pair {
  fn swap_self(inout self) {
    self.x, self.y = self.y, self.x
  }
}

// Short functions exercising readable ops, `to`, parallel `:=` / `=`, and `"..."`
short_logic x -> Bool = x > 0 and not (x == 5) or x == -1
short_range n = sum i in 1 to n: i
short_fib n = a, b := 0, 1 for _ in n a, b = b, (a + b) % 1000003 a
short_fib_semi n = a, b := 0, 1; for _ in n { a, b = b, (a + b) % 1000003 }; a
short_fib_named n -> a = b := 1 for _ in n: a, b = b, (a + b) % 1000003
short_vowel c: U8 -> Bool = c in "aeiou"

fn gen_vowel[T](c: T) -> Bool {
  c in "aeiou"
}

fn test_boolean_ops() -> Int {
  assert C_LOGIC
  assert C_PREC
  assert C_PREC2

  // Precedence: `not` == `!`, `and` == `&&`, `or` == `||`
  let t = true
  let f = false
  assert (not f and t) == (!f && t)
  assert (not t and f) == (!t && f)
  assert (t or f and f) == (t || f && f)
  assert (f and t or t) == (f && t || t)
  assert (not (t and f)) == !(t && f)
  assert (not(t and f)) == !(t && f)
  assert (not t == f) == (!t == f)
  assert (not f == t) == (!f == t)
  assert (not not t) == t
  assert (not !t) == t
  assert (!not t) == t
  assert (t && f or t) == true
  assert (f || t and t) == true

  // Array of Bool with prefix `not`
  let flags = [true, false, true, false]
  assert not flags[1] and flags[0] and not flags[3]
  assert not (flags[0] == false)

  // Short-circuit evaluation guarantees
  var calls = 0
  let r1 = false and bump_bool(inout calls, true)
  assert not r1 and calls == 0
  let r2 = true or bump_bool(inout calls, false)
  assert r2 and calls == 0
  let r3 = true and bump_bool(inout calls, true)
  assert r3 and calls == 1
  let r4 = false or bump_bool(inout calls, true)
  assert r4 and calls == 2

  // Multiline trailing continuation with `and` / `or`
  let ml = (1 < 2) and
    (2 < 3) or
    false
  assert ml

  // Ternary, bare control bodies, short functions
  let tern = t and not f ? 42 : 0
  assert tern == 42
  var acc = 0
  if t and not f acc += 7
  if f or not t acc += 100 else acc += 3
  assert acc == 10
  assert short_logic(3) and not short_logic(5) and short_logic(-1) and not short_logic(0)

  // Reductions with `and`/`or`/`not`
  let cnt = count i in 1 to 20: i % 2 == 0 and not (i % 4 == 0)
  assert cnt == 5
  cnt + acc + calls
}

fn test_inclusive_to() -> Int {
  assert C_RANGE_SUM == 55
  var s1 = 0
  for i in 1 to 10 { s1 += i }
  assert s1 == 55

  var s2 = 0
  for i = 1 to 10 by 2 { s2 += i }
  assert s2 == 25

  var s3 = 0
  for i in -3 to 3 { s3 += i }
  assert s3 == 0

  // Empty range when lo > hi, single element when lo == hi
  var empty_cnt = 0
  for _ in 5 to 2 { empty_cnt += 1 }
  assert empty_cnt == 0
  var one_cnt = 0
  for i in 5 to 5 { one_cnt += i }
  assert one_cnt == 5

  // Typed ranges (U8, USize)
  var u8_sum: Int = 0
  for b in 1u8 to 5u8 { u8_sum += b as Int }
  assert u8_sum == 15
  var us_sum: USize = 0usize
  for u in 0usize to 4usize { us_sum += u }
  assert us_sum == 10usize

  // Expressions as range endpoints
  let lo = 2
  let hi = 4
  var expr_sum = 0
  for i in lo + 1 to hi * 2 { expr_sum += i }
  assert expr_sum == 33

  // Containment with `to`
  assert 0 in 0 to 9 and 9 in 0 to 9 and not (10 in 0 to 9) and not (-1 in 0 to 9)
  let ch_m: Char = 'm'
  let ch_z: Char = 'z'
  let ch_a: Char = 'A'
  assert ch_m in 'a' to 'z' and ch_z in 'a' to 'z' and not (ch_a in 'a' to 'z')
  assert ch_a in 'A' to 'Z'

  // Reductions + short function
  assert short_range(10) == 55
  assert (max i in 1 to 6: i * i) == 36
  assert (all i in 1 to 5: i in 1 to 5)
  assert (any i in 1 to 5: i == 4)
  assert not (any i in 1 to 5: i == 6)

  s1 + s2 + one_cnt + expr_sum
}

fn test_parallel_assignment() -> Int {
  // Basic parallel `:=` and parallel swap
  a, b := 10, 20
  a, b = b, a
  assert a == 20 and b == 10

  // Parallel `var` declaration
  var p, q = 3, 7
  p, q = q * 2, p + q
  assert p == 14 and q == 10

  // 3-way and 4-way rotation
  x, y, z := 1, 2, 3
  x, y, z = y, z, x
  assert x == 2 and y == 3 and z == 1
  w1, w2, w3, w4 := 10, 20, 30, 40
  w1, w2, w3, w4 = w4, w1, w2, w3
  assert w1 == 40 and w2 == 10 and w3 == 20 and w4 == 30

  // Shadowing with parallel `:=` reads outer bindings first
  if true {
    a, b := b + 1, a + 2
    assert a == 11 and b == 22
  }
  assert a == 20 and b == 10

  // Array index swap and field swap and tuple-element swap
  var arr = [100, 200, 300, 400]
  let idx0 = 0
  let idx2 = 2
  arr[idx0], arr[idx2] = arr[idx2], arr[idx0]
  assert arr[0] == 300 and arr[2] == 100

  var pt = Pair(x: 5, y: 9)
  pt.x, pt.y = pt.y, pt.x
  assert pt.x == 9 and pt.y == 5
  pt.swap_self()
  assert pt.x == 5 and pt.y == 9

  var tup = (11, 22)
  tup.0, tup.1 = tup.1, tup.0
  assert tup.0 == 22 and tup.1 == 11

  // Narrow integer literal coercion in parallel assignment
  var u: U8 = 1u8
  var v: U8 = 2u8
  u, v = 3, 4
  assert u == 3u8 and v == 4u8
  u, v = 0, u
  assert u == 0u8 and v == 3u8

  // Evaluation order: all RHS evaluated left-to-right before writes
  var order = 0
  var calls = 0
  var t1 = 1
  var t2 = 2
  t1, t2 = bump(inout calls, 10) + t2, bump(inout calls, 20) + t1
  assert calls == 2 and t1 == 12 and t2 == 21
  order += t1 + t2

  // Bare control body parallel assignment
  var m = 1
  var n = 9
  if m < n m, n = n, m
  assert m == 9 and n == 1
  if false m, n = 0, 0 else m, n = m + 1, n + 2
  assert m == 10 and n == 3

  // Heap / RC String and List swap (leak check via heap_live_count == 0 in main)
  if true {
    var s1 = "al" + "pha"
    var s2 = "be" + "ta"
    s1, s2 = s2, s1
    assert s1 == "beta" and s2 == "alpha"
    var xs1: List[Int] = List.empty()
    var xs2: List[Int] = List.empty()
    xs1.push(1)
    xs2.push(2)
    xs2.push(3)
    xs1, xs2 = xs2, xs1
    assert xs1.len() == 2usize and xs2.len() == 1usize and xs1[0usize] == 2 and xs2[0usize] == 1
  }

  // Short function Fibonacci variants
  assert short_fib(10) == 55
  assert short_fib_semi(10) == 55
  assert short_fib_named(10) == 55
  assert short_fib(30) == 832040

  // Tuple destructuring `let (k1, k2) = ...` unchanged
  let (k1, k2) = (7, 8)
  assert k1 == 7 and k2 == 8

  order + m + n + short_fib(10)
}

fn test_string_bytes_containment() -> Int {
  assert C_STR_CHAR and C_STR_UTF8 and C_STR_INT and C_BYTES_U8 and not C_EMPTY

  // U8, Int, I32, USize with "..." and b"..."
  let b_a: U8 = 97u8
  let b_b: U8 = 98u8
  assert b_a in "aeiou" and not (b_b in "aeiou")
  assert b_a in b"aeiou" and not (b_b in b"aeiou")
  assert 101 in "aeiou" and not (102 in "aeiou")
  assert 105i32 in "aeiou" and not (106i32 in "aeiou")
  assert 111usize in "aeiou" and not (112usize in "aeiou")
  assert 117u32 in b"aeiou" and not (118u32 in b"aeiou")

  // Escapes and raw bytes (0x00, 0x7f, 0xff)
  assert 32u8 in " \t\n\r" and 9u8 in " \t\n\r" and 10u8 in " \t\n\r" and 13u8 in " \t\n\r"
  assert not (65u8 in " \t\n\r")
  assert 0u8 in b"\x00\x7f\xff" and 127u8 in b"\x00\x7f\xff" and 255u8 in b"\x00\x7f\xff"
  assert not (1u8 in b"\x00\x7f\xff")

  // Deduplication, 1-char, 2-char, raw string with braces
  assert 97 in "aaaa" and not (98 in "aaaa")
  assert 97 in "a" and not (98 in "a")
  assert 98 in "ab" and not (99 in "ab")
  assert 123u8 in r"a{y}" and 125u8 in r"a{y}" and 121u8 in r"a{y}" and not (122u8 in r"a{y}")

  // Char LHS: ASCII, Latin-1 UTF-8, Greek, 4-byte emoji
  let ca: Char = 'a'
  let cz: Char = 'z'
  assert ca in "aeiou" and not (cz in "aeiou")
  let ce: Char = 'é'
  let cu: Char = 'ü'
  let cx: Char = 'x'
  assert ce in "éàü" and cu in "éàü" and not (cx in "éàü")
  let cl: Char = 'λ'
  let cg: Char = 'Ω'
  assert cl in "αβγλ" and not (cg in "αβγλ")
  let cr: Char = '🚀'
  let cw: Char = '🌊'
  assert cr in "🎉🚀🔥" and not (cw in "🎉🚀🔥")

  // Generic function instantiated for U8, Int, and Char, plus short function!
  assert gen_vowel(97u8) and not gen_vowel(98u8)
  assert gen_vowel(101) and not gen_vowel(102)
  assert gen_vowel('u') and not gen_vowel('q')
  assert short_vowel(105u8) and not short_vowel(122u8)

  // Single-evaluation guarantee on LHS (both empty and non-empty)
  var calls = 0
  let hit = bump(inout calls, 117) in "aeiou"
  assert hit and calls == 1
  let miss_empty = bump(inout calls, 97) in ""
  assert not miss_empty and calls == 2
  let miss_bempty = bump(inout calls, 97) in b""
  assert not miss_bempty and calls == 3

  // Scanning a String's bytes and chars
  let msg = "Education 123"
  var vc = 0
  for i in 0usize to msg.len() - 1usize {
    if msg.byte_at(i) in "AEIOUaeiou" { vc += 1 }
  }
  assert vc == 5

  vc + calls
}

fn main() io {
  let r1 = test_boolean_ops()
  let r2 = test_inclusive_to()
  let r3 = test_parallel_assignment()
  let r4 = test_string_bytes_containment()
  assert heap_live_count() == 0
  println("C9_CORE:{r1}:{r2}:{r3}:{r4}")
}
'''

# =============================================================================
# 2. Backward compatibility suite (`or`, `and`, `not`, `to` as identifiers)
# =============================================================================

BACKCOMPAT_SRC = r'''@forbid(unsafe)
module c9_backcompat

use std.io (println)
use std.rt (heap_live_count, to_int)

@cfg(not(target_os = "plan9"))
fn cfg_guard_ok() -> Int { 7 }

struct Envelope {
  pub from: Int
  pub to: Int
  pub or: Int
  pub and: Int
  pub not: Int
}

fn route(from: Int, to: Int, or: Int, and: Int, not: Int) -> Int {
  from + to * 2 + or * 3 + and * 5 + not * 7
}

fn lerp_like(self_r: U32, other_r: U32) -> Int {
  let rr = self_r
  let or = other_r
  (rr as Int + or as Int) / 2
}

// Short functions using `or`, `to`, `not` as local variable names without semicolons
short_or_var x = var or a := x or = 1 a + or
short_or_tail x = var or a := x or
short_legacy_fib n -> a = b := 1 for _ in n: t := (a + b) % 1000003 a = b b = t
short_var_list n = var a, b a = n b = n + 1 a + b

fn main() io {
  // `or`, `and`, `not`, `to` as locals, fields, args, expressions, assignments
  var or = 5
  var and = 3
  var not = 10
  var to = 4
  assert or == 5 and and == 3 and not == 10 and to == 4
  assert or - 1 == 4
  assert not - 1 == 9
  assert not + 2 == 12
  assert not * 2 == 20
  assert not == 10
  assert to + or == 9

  or = 6
  or += 1
  or++
  or--
  assert or == 7

  not = 11
  not++
  not--
  assert not == 11

  to = 8
  to++
  assert to == 9

  // Bare control body assigning to `or`, `and`, `not`, `to`
  let flag = true
  if flag or = 12
  if flag and = 13
  if flag not = 14
  if flag to = 15
  assert or == 12 and and == 13 and not == 14 and to == 15

  // Boolean variables named `not`, `or`, `and` combined with contextual ops
  if true {
    let not = true
    let or = false
    let and = true
    assert not and and
    assert not or or
    assert not or and
    assert (not not) == false
    assert (not or) == true
    assert (not and) == false
    assert (or or and) == true
  }

  // `for i in 0..to` and `for i in 0..not by 2`
  var s = 0
  for i in 0..to { s += i }
  assert s == 105
  var s2 = 0
  for i in 0..not by 2 { s2 += i }
  assert s2 == 42

  // Struct fields and function params
  let env = Envelope(from: 1, to: 2, or: 3, and: 4, not: 5)
  assert env.to == 2 and env.or == 3 and env.and == 4 and env.not == 5
  let rt = route(env.from, env.to, env.or, env.and, env.not)
  assert rt == 1 + 4 + 9 + 20 + 35

  // Indexed `for i, x in arr` still works
  let xs = [10, 20, 30]
  var ix = 0
  for i, x in xs { ix += to_int(i) * 100 + x }
  assert ix == 360

  let lr = lerp_like(100u32, 200u32)
  assert lr == 150
  assert short_or_var(41) == 42
  assert short_or_tail(99) == 0
  assert short_legacy_fib(10) == 55
  assert short_var_list(5) == 11
  assert cfg_guard_ok() == 7

  assert heap_live_count() == 0
  println("BACKCOMPAT_OK:{rt}:{s}:{s2}:{ix}:{lr}")
}
'''

# =============================================================================
# 3. Disassembly audit source (`c in "aeiou"` -> single `bt` on U8, Int, Char)
# =============================================================================

DISASM_SRC = r'''@forbid(unsafe)
module c9_bt_audit

use std.io (println)

@inline(never)
fn vowel_u8(c: U8) -> Bool {
  c in "aeiou"
}

@inline(never)
fn vowel_int(c: Int) -> Bool {
  c in "aeiou"
}

@inline(never)
fn vowel_char(c: Char) -> Bool {
  c in "aeiou"
}

@inline(never)
fn vowel_bytes(c: U8) -> Bool {
  c in b"aeiou"
}

fn main() io {
  if vowel_u8(97u8) and vowel_int(101) and vowel_char('i') and vowel_bytes(111u8) and not vowel_char('z') {
    println("BT_OK")
  }
}
'''

# =============================================================================
# 4. Readable Language Index Kernels (q6, q9, q12, q15, q16, q42, q66, q67, q80, q86)
# =============================================================================

# Exact Python references matching Language Index specification
def ref_q6(n):
    a, b = 0, 1
    for _ in range(n):
        a, b = b, (a + b) % 1000003
    return a

def ref_q9(n):
    ring = list(range(n))
    pos = 0
    while len(ring) > 1:
        pos = (pos + 6) % len(ring)
        ring.pop(pos)
    return ring[0]

def ref_q12(s):
    return len(s.split())

def ref_q15(s):
    return len(next(csv.reader([s])))

def ref_q16(s):
    return len(re.findall(r"[a-z][A-Z]", s))

def ref_q42(s):
    tails = []
    for a in map(int, s):
        i = bisect_left(tails, a)
        tails[i:i + 1] = [a]
    return len(tails)

def ref_q66(s):
    bs = s.encode("ascii")
    table = list(range(10))
    v = 10
    for i in range(0, len(bs), 2):
        a = table[bs[i] - 48]
        b = table[bs[i + 1] - 48]
        if a != b:
            v -= 1
            for j in range(10):
                if table[j] == b:
                    table[j] = a
    return v

def ref_q67(s):
    bs = s.encode("ascii")
    table = [0] * 10
    table[0] = 1
    for _ in range(9):
        for i in range(0, len(bs), 2):
            if table[bs[i] - 48] == 1:
                table[bs[i + 1] - 48] = 1
    return table[9]

def ref_q80(n):
    table = [0] * (n + 1)
    table[0] = 1
    for i in range(1, n + 1):
        for j in range(i, n + 1):
            table[j] = (table[j] + table[j - i]) % 1000003
    return table[n]

def ref_q86(s):
    return sum(1 for c in s if c in "aeiou")


KERNELS_SRC = r'''@forbid(unsafe)
module c9_kernels

use std.io (println)
use std.rt (heap_live_count, to_int)

// q6: Fibonacci mod 1000003 using parallel `:=` and parallel `=`
q6 n = a, b := 0, 1 for _ in n a, b = b, (a + b) % 1000003 a

// q9: Josephus (step 7) using inclusive `2 to n`
q9 n = v := 0 for i in 2 to n v = (v + 7) % i v

// q12: ASCII words using `not`, `and`, `or`, `in " \t\n\r"`
fn q12(ref s: String) -> Int {
  let n = s.len()
  if n == 0usize { return 0 }
  count i in 0usize to n - 1usize: not (s.byte_at(i) in " \t\n\r") and (i == 0usize or s.byte_at(i - 1usize) in " \t\n\r")
}

// q15: CSV field count using parallel `var` and `and`
fn q15(ref s: String) -> Int {
  let n = s.len()
  if n == 0usize { return 0 }
  var q, v = 0, 1
  for i in 0usize to n - 1usize {
    let c = s.byte_at(i)
    if c == 34u8 {
      q = 1 - q
    } else if c == 44u8 and q == 0 {
      v += 1
    }
  }
  v
}

// q16: Lowercase-to-uppercase transitions using `to`, `and`, `in lo to hi`
fn q16(ref s: String) -> Int {
  let n = s.len()
  if n < 2usize { return 0 }
  count i in 0usize to n - 2usize: s.byte_at(i) in 97u8 to 122u8 and s.byte_at(i + 1usize) in 65u8 to 90u8
}

// q42: Longest increasing subsequence (digits) using `to` and `and`
fn q42(ref s: String) -> Int {
  let n = s.len()
  if n == 0usize { return 0 }
  var dp[257]
  var best = 0
  for i in 0usize to n - 1usize {
    var cur = 1
    let si = s.byte_at(i)
    if i > 0usize {
      for j in 0usize to i - 1usize {
        if s.byte_at(j) < si and dp[j] + 1 > cur {
          cur = dp[j] + 1
        }
      }
    }
    dp[i] = cur
    best max= cur
  }
  best
}

// q66: Connected components on 10 vertices using `0 to 9` and `not`
fn q66(ref s: String) -> Int {
  var table[10]
  for i in 0 to 9 { table[i] = i }
  var v = 10
  let n = s.len()
  if n >= 2usize {
    for i in 0usize to n - 2usize by 2usize {
      a, b := table[(s.byte_at(i) - 48u8) as Int], table[(s.byte_at(i + 1usize) - 48u8) as Int]
      if not (a == b) {
        v -= 1
        for j in 0 to 9 {
          if table[j] == b { table[j] = a }
        }
      }
    }
  }
  v
}

// q67: Reachability from 0 to 9 on 10 vertices using `1 to 9` and `to ... by 2`
fn q67(ref s: String) -> Int {
  var table[10]
  table[0] = 1
  let n = s.len()
  if n >= 2usize {
    for _ in 1 to 9 {
      for i in 0usize to n - 2usize by 2usize {
        if table[(s.byte_at(i) - 48u8) as Int] == 1 {
          table[(s.byte_at(i + 1usize) - 48u8) as Int] = 1
        }
      }
    }
  }
  table[9]
}

// q80: Integer partitions mod 1000003 using `1 to n` and `i to n`
fn q80(n: Int) -> Int {
  var table[257]
  table[0] = 1
  for i in 1 to n {
    for j in i to n {
      table[j] = (table[j] + table[j - i]) % 1000003
    }
  }
  table[n]
}

// q86: Vowel count using `c in "aeiou"` (compiles to 1-instruction `bt` bitmask)
fn q86(ref s: String) -> Int {
  let n = s.len()
  if n == 0usize { return 0 }
  count i in 0usize to n - 1usize: s.byte_at(i) in "aeiou"
}

fn run_kernels() io {
  let r6 = "{q6(0)},{q6(1)},{q6(10)},{q6(50)}"
  let r9 = "{q9(1)},{q9(7)},{q9(41)},{q9(100)}"
  let s12a = "  hello\tworld\n\rfoo   bar  "
  let s12b = "   \t\n  "
  let r12 = "{q12(ref s12a)},{q12(ref s12b)}"
  let s15a = "a,\"b,c\",d,\"e,f,g\""
  let s15b = "single"
  let r15 = "{q15(ref s15a)},{q15(ref s15b)}"
  let s16a = "camelCaseWordXMLParserTest"
  let s16b = "alllower"
  let r16 = "{q16(ref s16a)},{q16(ref s16b)}"
  let s42a = "314159265358979323846"
  let s42b = "9876543210"
  let r42 = "{q42(ref s42a)},{q42(ref s42b)}"
  let s66a = "0112234567"
  let s66b = "012345678912345678"
  let r66 = "{q66(ref s66a)},{q66(ref s66b)}"
  let s67a = "011223344556677889"
  let s67b = "011223456778"
  let r67 = "{q67(ref s67a)},{q67(ref s67b)}"
  let r80 = "{q80(1)},{q80(5)},{q80(20)},{q80(60)}"
  let s86a = "the quick brown fox jumps over the lazy dog"
  let s86b = "rhythm"
  let r86 = "{q86(ref s86a)},{q86(ref s86b)}"
  println("q6={r6}|q9={r9}|q12={r12}|q15={r15}|q16={r16}|q42={r42}|q66={r66}|q67={r67}|q80={r80}|q86={r86}")
}

fn main() io {
  run_kernels()
  assert heap_live_count() == 0
}
'''


def expected_kernels_output():
    r6 = ",".join(str(ref_q6(n)) for n in (0, 1, 10, 50))
    r9 = ",".join(str(ref_q9(n)) for n in (1, 7, 41, 100))
    r12 = ",".join(str(ref_q12(s)) for s in ("  hello\tworld\n\rfoo   bar  ", "   \t\n  "))
    r15 = ",".join(str(ref_q15(s)) for s in ('a,"b,c",d,"e,f,g"', "single"))
    r16 = ",".join(str(ref_q16(s)) for s in ("camelCaseWordXMLParserTest", "alllower"))
    r42 = ",".join(str(ref_q42(s)) for s in ("314159265358979323846", "9876543210"))
    r66 = ",".join(str(ref_q66(s)) for s in ("0112234567", "012345678912345678"))
    r67 = ",".join(str(ref_q67(s)) for s in ("011223344556677889", "011223456778"))
    r80 = ",".join(str(ref_q80(n)) for n in (1, 5, 20, 60))
    r86 = ",".join(str(ref_q86(s)) for s in ("the quick brown fox jumps over the lazy dog", "rhythm"))
    return f"q6={r6}|q9={r9}|q12={r12}|q15={r15}|q16={r16}|q42={r42}|q66={r66}|q67={r67}|q80={r80}|q86={r86}"


# =============================================================================
# 5. Negative diagnostic cases
# =============================================================================

NEGATIVE_CASES = [
    ("interp_brace_in_containment", "E0200",
     'module neg1\nfn f(c: U8, y: String) -> Bool { c in "a{y}" }\n'),
    ("interp_dollar_brace_in_containment", "E0200",
     'module neg2\nfn f(c: U8, y: String) -> Bool { c in "a${y}" }\n'),
    ("interp_dollar_num_in_containment", "E0200",
     'module neg2b\nfn f(c: U8) -> Bool { c in "a${1}" }\n'),
    ("parallel_assign_too_few_rhs", "E0200",
     'module neg3\nfn f() { var a = 1; var b = 2; a, b = 1 }\n'),
    ("parallel_assign_too_many_rhs", "E0200",
     'module neg4\nfn f() { var a = 1; var b = 2; a, b = 1, 2, 3 }\n'),
    ("parallel_coloneq_too_few_rhs", "E0200",
     'module neg5\nfn f() { a, b := 1 }\n'),
    ("parallel_var_single_rhs", "E0200",
     'module neg6\nfn f() { var a, b = 1 }\n'),
    ("parallel_assign_immutable_let", "E06",
     'module neg7\nfn f() { let a = 1; var b = 2; a, b = 3, 4 }\n'),
    ("string_lhs_in_string_containment", "E0601",
     'module neg8\nfn f(s: String) -> Bool { s in "aeiou" }\n'),
    ("char_lhs_in_bytes_containment", "E0601",
     'module neg9\nfn f(c: Char) -> Bool { c in b"aeiou" }\n'),
    ("chained_string_containment", "E0210",
     'module neg10\nfn f(c: U8) -> Bool { c in "ae" in "ae" }\n'),
]


def extract_fn_disasm(disasm, fn_substr):
    lines = disasm.splitlines()
    out = []
    inside = False
    for line in lines:
        if re.match(r"^[0-9a-f]+ <.*>:", line):
            inside = fn_substr in line
        if inside:
            out.append(line)
    return "\n".join(out)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", default=DEFAULT_COMPILER)
    args = ap.parse_args()
    compiler = os.path.abspath(args.compiler)
    print(f"Campaign 9 Track A (Human-Readable Ergonomics) tests with {compiler}")
    print(f"  Targets: x86-64 (--release, --no-opt)"
          f"{', AArch64 (QEMU)' if QEMU else ''}"
          f"{', WASM32 (Node)' if NODE else ''}")

    with tempfile.TemporaryDirectory(prefix="sweat_c9_") as td:
        print("\n[1/5] Core 4 features (all targets, @forbid(unsafe), zero heap leaks):")
        run_cross_target(compiler, td, "c9_core", CORE_FEATURES_SRC, "C9_CORE:17:118:101:8")

        print("\n[2/5] Backward compatibility (`or`, `and`, `not`, `to` as identifiers):")
        run_cross_target(compiler, td, "c9_backcompat", BACKCOMPAT_SRC, "BACKCOMPAT_OK:69:105:42:360:150")

        print("\n[3/5] x86-64 --release disassembly audit (`c in \"aeiou\"` -> `bt` bitmask):")
        bt_bin = run_cross_target(compiler, td, "c9_bt_audit", DISASM_SRC, "BT_OK")
        if bt_bin and OBJDUMP:
            d = run_cmd([OBJDUMP, "-d", bt_bin]).stdout
            for fn_name in ("vowel_u8", "vowel_int", "vowel_char", "vowel_bytes"):
                body = extract_fn_disasm(d, fn_name)
                has_bt = bool(re.search(r"\bbt[q]?\b", body))
                has_call = bool(re.search(r"\bcall[q]?\b", body))
                check(has_bt and not has_call,
                      f"x86-64 --release `{fn_name}` emits `bt` bitmask with 0 runtime calls",
                      body)

        print("\n[4/5] Readable Language Index kernels (q6, q9, q12, q15, q16, q42, q66, q67, q80, q86):")
        want_k = expected_kernels_output()
        run_cross_target(compiler, td, "c9_kernels", KERNELS_SRC, want_k)

        print("\n[5/5] Negative diagnostic tests:")
        for cname, want_code, src in NEGATIVE_CASES:
            sf = os.path.join(td, f"{cname}.swt")
            with open(sf, "w", encoding="utf-8") as f:
                f.write(src)
            r = run_cmd([compiler, "check", sf, "--no-cache", "--human"])
            combined = r.stdout + "\n" + r.stderr
            check(r.returncode != 0 and want_code in combined,
                  f"negative `{cname}` rejects with {want_code}",
                  f"rc={r.returncode} out={combined.strip()[:300]}")

    print(f"\nSummary: {passed} passed, {failed} failed.")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
