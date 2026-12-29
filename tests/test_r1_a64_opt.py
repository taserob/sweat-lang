#!/usr/bin/env python3
"""Round 1-B (AArch64 Backend Optimization) comprehensive verification & A/B benchmark suite.

Verifies:
  1. examples/hello exact 792 B (AArch64) & 840 B (x86-64), 0 PT_INTERP, 0 RWX, NX PT_GNU_STACK.
  2. PIE-safe O(1) jump tables for dense `match` (signed negative, U64 anti-wrap 1<<32, Char,
     OR-patterns, duplicate tags first-arm-wins, unit & payload enums with drops/bindings,
     ref/Box enums, break/continue/return, aggregate & tail-return matches) + llvm-objdump check
     + PF_R non-executable .rodata check + --emit-obj check.
  3. Branchless CSEL for pure trap-free scalar if/else (min/max/clamp int & float, nested else-if)
     + strict trap preservation (div-by-0, checked overflow, OOB index, OOB shift)
     + TBZ/TBNZ single-bit test-and-branch + MADD/MSUB fusion + UBFM bitmask peepholes.
  4. Exact 8-lane NEON dot_f32_blocks bit-exact IEEE-754 parity vs x86-64 & --no-simd across 0..1536.
  5. NEON integer SIMD auto-vectorization (I32/U32/I64/U64/U8 wrapping & bitwise, for & while,
     binary, broadcast, reductions, aliasing) + OOB & negative-start trap preservation.
  6. A/B QEMU timing benchmarks & AArch64 stripped binary size comparisons vs /tmp/sweat-pre-c7 (--bench).
"""
import argparse
import os
import re
import shutil
import statistics
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_COMPILER = os.path.join(ROOT, "build", "sweat-stage2")
DEFAULT_BASELINE = "/tmp/sweat-pre-c7"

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


def find_qemu_a64():
    return shutil.which("qemu-aarch64") or shutil.which("qemu-aarch64-static")


def find_objdump():
    return shutil.which("llvm-objdump") or shutil.which("aarch64-linux-gnu-objdump")


def run_cmd(cmd, timeout=60):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)


def check_elf_security(path, label, require_separate_ro=False):
    r = run_cmd(["readelf", "-lW", path])
    check(f"{label}: readelf -lW", r.returncode == 0)
    out = r.stdout
    has_interp = "INTERP" in out
    has_rwx = any("RWE" in line for line in out.splitlines() if "LOAD" in line)
    has_nx_stack = any("GNU_STACK" in line and "RW " in line and "RWE" not in line for line in out.splitlines())
    check(f"{label}: 0 PT_INTERP, 0 RWX, NX PT_GNU_STACK", (not has_interp) and (not has_rwx) and has_nx_stack)
    if require_separate_ro:
        has_ro_load = any(
            re.search(r"^\s*LOAD\s+.*\sR\s+0x", line) is not None
            for line in out.splitlines()
        )
        check(f"{label}: separate non-executable PF_R .rodata PT_LOAD", has_ro_load)


def build_and_run_matrix(compiler, src, tmpdir, name, qemu, extra_flags=None):
    """Compile and run on x86-64 --release, aarch64 --release, aarch64 --no-opt, aarch64 --no-simd."""
    sp = os.path.join(tmpdir, f"{name}.swt")
    with open(sp, "w") as f:
        f.write(src)
    extra = extra_flags or []
    configs = [
        ("x64_rel", ["--release"] + extra, []),
        ("a64_rel", ["--target", "aarch64-linux", "--release"] + extra, [qemu]),
        ("a64_noopt", ["--target", "aarch64-linux", "--no-opt"] + extra, [qemu]),
        ("a64_nosimd", ["--target", "aarch64-linux", "--release", "--no-simd"] + extra, [qemu]),
    ]
    bins = {}
    outs = {}
    for cname, flags, runner in configs:
        bp = os.path.join(tmpdir, f"{name}_{cname}")
        r = run_cmd([compiler, "build", "--no-cache", "--human", sp, *flags, "-o", bp])
        if r.returncode != 0:
            check(f"{name} [{cname}] build", False, r.stderr.strip()[:240])
            return bins, outs
        bins[cname] = bp
        rr = run_cmd([*runner, bp])
        if rr.returncode != 0:
            check(f"{name} [{cname}] run", False, f"rc={rr.returncode} err={rr.stderr.strip()[:200]}")
            return bins, outs
        outs[cname] = rr.stdout
    ref = outs["x64_rel"]
    check(f"{name}: a64 --release == x64 --release", outs["a64_rel"] == ref, f"{len(ref.splitlines())} lines")
    check(f"{name}: a64 --release == a64 --no-opt", outs["a64_rel"] == outs["a64_noopt"])
    check(f"{name}: a64 --release == a64 --no-simd", outs["a64_rel"] == outs["a64_nosimd"])
    return bins, outs


def disasm_fn(objdump, bin_path, substr):
    r = run_cmd([objdump, "-d", bin_path])
    assert r.returncode == 0, r.stderr
    lines = r.stdout.splitlines()
    collecting = False
    out = []
    for line in lines:
        if re.match(r"^[0-9a-f]+\s+<.*>:$", line):
            collecting = substr in line
        if collecting:
            out.append(line)
    return "\n".join(out)


# =============================================================================
# Test 1: Jump Tables Source
# =============================================================================
JUMPTABLE_SRC = r"""module jt_test
@forbid(unsafe)
use std.io (println)
use std.rt (heap_live_count, to_u64, to_int)

enum Color {
  Red
  Green
  Blue
  Yellow
  Cyan
  Magenta
  White
  Black
}

enum Msg {
  Ping(Int)
  Text(String)
  Pair(Int, String)
  Empty
  Code(Int)
  Tagged(String, Int)
}

struct BigRes {
  a: Int
  b: Int
  c: Int
  tag: String
}

@inline(never)
fn match_signed_neg(x: Int) -> Int {
  var acc = 1
  match x {
    -10 { acc = x * 3 - 7 }
    -9 { acc = x * 2 + 1 }
    -8 | -7 { acc = x * 5 }
    -5 { acc = 555 }
    -4 { acc = 444 }
    -1 { acc = -111 }
    0 { acc = 1000 }
    1 { acc = 1001 }
    2 { acc = 1002 }
    other { acc = other + 9000 }
  }
  acc
}

@inline(never)
fn match_u64_antiwrap(x: U64) -> U64 {
  var out = 0u64
  match x {
    0u64 { out = 11u64 }
    1u64 { out = 22u64 }
    2u64 { out = 33u64 }
    3u64 { out = 44u64 }
    4u64 { out = 55u64 }
    5u64 { out = 66u64 }
    6u64 { out = 77u64 }
    _ { out = 999u64 }
  }
  out
}

@inline(never)
fn match_char_dense(c: Char) -> Int {
  var score = 0
  match c {
    'a' { score = 10 }
    'b' { score = 20 }
    'c' | 'd' { score = 35 }
    'e' { score = 50 }
    'f' { score = 60 }
    'g' { score = 70 }
    'h' { score = 80 }
    _ { score = -1 }
  }
  score
}

@inline(never)
fn match_dup_first_wins(x: Int) -> Int {
  var r = 0
  match x {
    0 { r = 10 }
    1 { r = 20 }
    2 { r = 30 }
    1 { r = 999 }
    3 { r = 40 }
    4 { r = 50 }
    2 | 5 { r = 60 }
    _ { r = -9 }
  }
  r
}

@inline(never)
fn match_unit_enum(c: Color) -> Int {
  var v = 0
  match c {
    .Red { v = 1 }
    .Green { v = 2 }
    .Blue { v = 4 }
    .Yellow | .Cyan { v = 8 }
    .Magenta { v = 16 }
    .White { v = 32 }
    .Black { v = 64 }
  }
  v
}

@inline(never)
fn match_payload_enum(m: Msg) -> Int {
  match m {
    .Ping(n) { n * 7 + 1 }
    .Text(s) { to_int(s.len()) * 13 + 2 }
    .Pair(k, s) { k * 100 + to_int(s.len()) }
    .Empty { 42 }
    .Code(c) { c - 5 }
    .Tagged(s, v) { to_int(s.len()) * 1000 + v }
  }
}

@inline(never)
fn match_payload_or_bind_fallback(m: Msg) -> Int {
  match m {
    .Ping(x) | .Code(x) { x + 1 }
    .Text(s) { to_int(s.len()) }
    .Pair(k, _) { k }
    .Empty { 0 }
    .Tagged(_, v) { v }
  }
}

@inline(never)
fn match_ref_enum(ref m: Msg) -> Int {
  match ref m {
    .Ping(n) { n + 10 }
    .Text(s) { to_int(s.len()) + 20 }
    .Pair(k, s) { k + to_int(s.len()) + 30 }
    .Empty { 40 }
    .Code(c) { c + 50 }
    .Tagged(s, v) { to_int(s.len()) + v + 60 }
  }
}

@inline(never)
fn match_box_enum(b: Box[Msg]) -> Int {
  match b {
    .Ping(n) { n * 2 }
    .Text(s) { to_int(s.len()) * 3 }
    .Pair(k, s) { k + to_int(s.len()) }
    .Empty { 7 }
    .Code(c) { c * 4 }
    .Tagged(s, v) { v + to_int(s.len()) }
  }
}

@inline(never)
fn match_slot_aggregate(x: Int) -> BigRes {
  match x {
    0 { BigRes(a: 1, b: 2, c: 3, tag: "zero" + "!") }
    1 { BigRes(a: 4, b: 5, c: 6, tag: "one" + "!") }
    2 { BigRes(a: 7, b: 8, c: 9, tag: "two" + "!") }
    3 { BigRes(a: 10, b: 11, c: 12, tag: "three" + "!") }
    4 { BigRes(a: 13, b: 14, c: 15, tag: "four" + "!") }
    _ { BigRes(a: -1, b: -2, c: -3, tag: "other" + "!") }
  }
}

@inline(never)
fn match_ctrl_flow(xs: List[Int]) -> Int {
  var total = 0
  for i in 0usize..xs.len() {
    let v = xs[i]
    match v {
      0 { continue }
      1 { total += 10 }
      2 { total += 20 }
      3 { total += 30 }
      4 { total += 40 }
      5 { break }
      6 { return total + 500 }
      _ { total += 1 }
    }
    total += 100
  }
  total
}

@inline(never)
fn match_guard_fallback(x: Int) -> Int {
  match x {
    0 { 1 }
    1 { 2 }
    2 if x > 1 { 22 }
    3 { 4 }
    4 { 5 }
    5 { 6 }
    _ { 0 }
  }
}

fn run_all() io {
  // 1. Signed negative range & boundaries
  let s_inputs = List.from([-100, -11, -10, -9, -8, -7, -6, -5, -4, -3, -2, -1, 0, 1, 2, 3, 100])
  var s_sum = 0
  for i in 0usize..s_inputs.len() {
    let v = match_signed_neg(s_inputs[i])
    s_sum += v
    println("s {s_inputs[i]} {v}")
  }
  println("s_sum {s_sum}")

  // 2. Unsigned U64 anti-wrap (1<<32 MUST NOT wrap to arm 0!)
  let u_inputs = List.from([0u64, 1u64, 3u64, 6u64, 7u64, 1u64 << 32u64, (1u64 << 32u64) + 3u64, 0xffffffffffffffffu64])
  for i in 0usize..u_inputs.len() {
    let v = match_u64_antiwrap(u_inputs[i])
    println("u {i} {v}")
  }

  // 3. Char dense match
  let chars = List.from(['a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'i', 'A', '0'])
  for i in 0usize..chars.len() {
    let v = match_char_dense(chars[i])
    println("c {i} {v}")
  }

  // 4. Duplicate tags (first arm wins)
  for k in -1..7 {
    let v = match_dup_first_wins(k)
    println("d {k} {v}")
  }

  // 5. Unit enum
  let cols = List.from([Color.Red, Color.Green, Color.Blue, Color.Yellow, Color.Cyan, Color.Magenta, Color.White, Color.Black])
  var csum = 0
  for i in 0usize..cols.len() {
    csum += match_unit_enum(cols[i])
  }
  println("col {csum}")

  // 6. Payload enum with owned heap strings + ref + Box
  let dyn1 = "hel" + "lo"
  let dyn2 = "wor" + "ld!"
  let m1 = Msg.Ping(9)
  let m2 = Msg.Text(dyn1)
  let m3 = Msg.Pair(4, dyn2)
  let m4 = Msg.Empty
  let m5 = Msg.Code(99)
  let m6 = Msg.Tagged("abc" + "def", 17)
  println("ref {match_ref_enum(ref m1)} {match_ref_enum(ref m2)} {match_ref_enum(ref m3)} {match_ref_enum(ref m4)} {match_ref_enum(ref m5)} {match_ref_enum(ref m6)}")
  println("own {match_payload_enum(m1)} {match_payload_enum(m2)} {match_payload_enum(m3)} {match_payload_enum(m4)} {match_payload_enum(m5)} {match_payload_enum(m6)}")
  println("pob {match_payload_or_bind_fallback(Msg.Ping(7))} {match_payload_or_bind_fallback(Msg.Code(19))} {match_payload_or_bind_fallback(Msg.Text(\"hi\" + \"!\"))}")
  let b1 = Box.new(Msg.Text("box" + "ed"))
  let b2 = Box.new(Msg.Code(12))
  let b3 = Box.new(Msg.Empty)
  println("box {match_box_enum(b1)} {match_box_enum(b2)} {match_box_enum(b3)}")

  // 7. Aggregate/slot match
  for k in 0..6 {
    let br = match_slot_aggregate(k)
    println("agg {k} {br.a} {br.b} {br.c} {br.tag}")
  }

  // 8. Control flow (break/continue/return)
  let cf1 = List.from([0, 1, 2, 0, 3, 5, 4])
  let cf2 = List.from([1, 4, 6, 2])
  let cf3 = List.from([9, 0, 2, 4])
  println("cf {match_ctrl_flow(cf1)} {match_ctrl_flow(cf2)} {match_ctrl_flow(cf3)}")

  // 9. Guarded fallback
  println("gf {match_guard_fallback(0)} {match_guard_fallback(2)} {match_guard_fallback(5)} {match_guard_fallback(9)}")
}

fn main() io {
  run_all()
  assert heap_live_count() == 0
  println("LEAK_FREE")
}
"""

# =============================================================================
# Test 2: Branchless CSEL, TBZ/TBNZ, MADD/MSUB, UBFM + Trap Preservation
# =============================================================================
CSEL_PEEPHOLE_SRC = r"""module csel_test
@forbid(unsafe)
use std.io (println)
use std.rt (wrapping_add, wrapping_sub, wrapping_mul, f64_bits, f64_from_bits)

@inline(never)
fn clamp_i64(x: Int, lo: Int, hi: Int) -> Int {
  if x < lo { lo } else if x > hi { hi } else { x }
}

@inline(never)
fn clamp_const_i64(x: Int) -> Int {
  if x < 0 { 0 } else if x > 255 { 255 } else { x }
}

@inline(never)
fn clamp_f64(x: F64, lo: F64, hi: F64) -> F64 {
  if x < lo { lo } else if x > hi { hi } else { x }
}

@inline(never)
fn select_trap_free(flag: Bool, a: Int, b: Int) -> Int {
  if flag { wrapping_add(a, 7) } else { b & 255 }
}

@inline(never)
fn select_guarded_div(cond: Bool, a: Int, b: Int) -> Int {
  if cond { a / b } else { 42 }
}

@inline(never)
fn select_guarded_ovf(cond: Bool, a: Int, b: Int) -> Int {
  if cond { a + b } else { 99 }
}

@inline(never)
fn select_guarded_oob(cond: Bool, ref xs: List[Int], idx: USize) -> Int {
  if cond { xs[idx] } else { 77 }
}

@inline(never)
fn select_guarded_shift(cond: Bool, a: Int, sh: Int) -> Int {
  if cond { a << sh } else { 55 }
}

@inline(never)
fn test_bit_branch(x: U64) -> Int {
  var acc = 0
  if (x & (1u64 << 5u64)) != 0u64 { acc += 1 }
  if (x & (1u64 << 42u64)) != 0u64 { acc += 2 }
  if ((x >> 13u64) & 1u64) == 0u64 { acc += 4 }
  if (x & 1u64) == 1u64 { acc += 8 }
  if (x & 0x8000000000000000u64) != 0u64 { acc += 16 }
  acc
}

@inline(never)
fn test_madd_msub(a: Int, b: Int, c: Int) -> Int {
  let x = wrapping_add(wrapping_mul(a, b), c)
  let y = wrapping_sub(c, wrapping_mul(a, b))
  let z = wrapping_add(c, wrapping_mul(a, b))
  wrapping_add(x, wrapping_sub(z, y))
}

@inline(never)
fn change(inout x: Int) -> Int {
  x += 10
  7
}

@inline(never)
fn madd_order(n: Int) {
  var x = n
  let first = wrapping_add(wrapping_mul(x, 3), change(inout x))
  assert first == 13 && x == 12
  x = n
  let second = wrapping_add(x, wrapping_mul(change(inout x), 3))
  assert second == 23 && x == 12
  x = n
  let third = wrapping_sub(x, wrapping_mul(3, change(inout x)))
  assert third == -19 && x == 12
  x = n
  // The later read must see the write in each of the opposite orders.
  assert wrapping_add(change(inout x), wrapping_mul(x, 3)) == 43
  x = n
  assert wrapping_add(wrapping_mul(3, change(inout x)), x) == 33
}

@inline(never)
fn test_madd_loop(n: Int) -> U64 {
  var acc = 1u64
  for i in 0..n {
    let k = if i < 0 { 0u64 } else { 3u64 }
    acc = wrapping_add(acc, wrapping_mul(k, 7u64))
  }
  acc
}

@inline(never)
fn test_mask_ubfm(x: U64) -> U64 {
  let a = x & 0xffu64
  let b = x & 0x7fffu64
  let c = x & 0x7fffffffffffffffu64
  a ^ b ^ (c >> 32u64)
}

fn main() io {
  // Clamp int & const
  let pts = List.from([-100, -1, 0, 1, 50, 255, 256, 1000])
  for i in 0usize..pts.len() {
    let p = pts[i]
    println("cl {p} {clamp_i64(p, 10, 200)} {clamp_const_i64(p)}")
  }
  // Clamp float including NaN and -0.0
  let nan = f64_from_bits(0x7ff8000000000000u64)
  let fpts = List.from([-5.0, 0.0, 0.5, 1.0, 9.0, nan])
  for i in 0usize..fpts.len() {
    let r = clamp_f64(fpts[i], 0.0, 1.0)
    println("cf {i} {f64_bits(r)}")
  }
  // Pure select
  println("sel {select_trap_free(true, 100, 511)} {select_trap_free(false, 100, 511)}")
  // Trap preservation (NONE of these may trap when cond == false!)
  let xs = List.from([10, 20, 30])
  println("trp {select_guarded_div(false, 10, 0)} {select_guarded_div(true, 10, 2)}")
  println("trp2 {select_guarded_ovf(false, 9223372036854775807, 1)} {select_guarded_ovf(true, 10, 20)}")
  println("trp3 {select_guarded_oob(false, xs, 999usize)} {select_guarded_oob(true, xs, 2usize)}")
  println("trp4 {select_guarded_shift(false, 1, 100)} {select_guarded_shift(true, 1, 5)}")

  // Bit branch
  let bvals = List.from([0u64, 1u64, 32u64, 1u64 << 13u64, 1u64 << 42u64, 0x8000000000000000u64, 0xffffffffffffffffu64, 0x8000040000002021u64])
  for i in 0usize..bvals.len() {
    println("bit {i} {test_bit_branch(bvals[i])}")
  }

  // MADD / MSUB
  madd_order(2)
  println("ma {test_madd_msub(3, 5, 11)} {test_madd_msub(-7, 13, 100)} {test_madd_msub(9223372036854775807, 3, 5)}")
  println("ml {test_madd_loop(100)}")

  // UBFM bitmask
  println("mk {test_mask_ubfm(0xdeadbeefcafebabeu64)} {test_mask_ubfm(0xffffffffffffffffu64)}")
}
"""

# =============================================================================
# Test 3: Trap-Must-Fire Verification Sources
# =============================================================================
TRAP_DIV_SRC = r"""module trap_div
@forbid(unsafe)
@inline(never)
fn f(cond: Bool, a: Int, b: Int) -> Int {
  if cond { a / b } else { 42 }
}
fn main() {
  let _ = f(true, 10, 0)
}
"""

TRAP_OVF_SRC = r"""module trap_ovf
@forbid(unsafe)
@inline(never)
fn f(cond: Bool, a: Int, b: Int) -> Int {
  if cond { a + b } else { 99 }
}
fn main() {
  let _ = f(true, 9223372036854775807, 1)
}
"""

TRAP_PRODUCT_SRC = r"""module trap_product
@forbid(unsafe)
@inline(never)
fn product(a: Int, b: Int, c: Int) -> Int { a * b + c }
fn main() {
  // The mathematical sum fits, but the multiply must trap first.
  let _ = product(9223372036854775807, 2, -9223372036854775807)
}
"""

TRAP_SIMD_OOB_SRC = r"""module trap_simd_oob
@forbid(unsafe)
use std.rt (wrapping_add)
@inline(never)
fn add_bad(ref a: List[I32], ref b: List[I32], inout c: List[I32], n: USize) {
  for i in 0usize..n {
    c[i] = wrapping_add(a[i], b[i])
  }
}
fn main() {
  let a = List.filled(16usize, 1i32)
  let b = List.filled(16usize, 2i32)
  var c = List.filled(16usize, 0i32)
  add_bad(a, b, inout c, 20usize)
}
"""

TRAP_SIMD_NEG_SRC = r"""module trap_simd_neg
@forbid(unsafe)
use std.rt (wrapping_add)
@inline(never)
fn add_neg(ref a: List[I32], inout c: List[I32], start: Int, n: Int) {
  for i in start..n {
    c[i] = wrapping_add(a[i], 1i32)
  }
}
fn main() {
  let a = List.filled(16usize, 1i32)
  var c = List.filled(16usize, 0i32)
  add_neg(a, inout c, -2, 10)
}
"""

TRAP_SIMD_WHILE_OOB_SRC = r"""module trap_simd_woob
@forbid(unsafe)
@inline(never)
fn xor_bad(inout buf: List[U8], n: USize) {
  var i = 0usize
  while i < n {
    buf[i] = buf[i] ^ 0x5au8
    i += 1usize
  }
}
fn main() {
  var buf = List.filled(64usize, 1u8)
  xor_bad(inout buf, 70usize)
}
"""

# =============================================================================
# Test 4: Exact 8-Lane NEON dot_f32 (0..1536)
# =============================================================================
DOT_F32_SRC = r"""module dot_f32_r1
@forbid(unsafe)
use std.io (println)
use std.math (dot_f32)
use std.rt (to_f32, f32_bits)

fn main() io {
  var a: List[F32] = List.empty()
  var b: List[F32] = List.empty()
  for i in 0..1550 {
    let av = to_f32(((i * 73 + 17) % 199) - 99) / 13.0f32
    let bv = to_f32(((i * 37 + 11) % 157) - 78) / 19.0f32
    a.push(av)
    b.push(bv)
  }
  let lens = List.from([
    0usize, 1usize, 2usize, 3usize, 4usize, 5usize, 6usize, 7usize,
    8usize, 9usize, 15usize, 16usize, 17usize, 23usize, 24usize, 31usize,
    32usize, 33usize, 63usize, 64usize, 65usize, 97usize, 127usize, 128usize,
    129usize, 255usize, 256usize, 511usize, 512usize, 1023usize, 1024usize,
    1535usize, 1536usize
  ])
  for li in 0usize..lens.len() {
    let n = lens[li]
    for off in 0usize..8usize {
      let r1 = f32_bits(dot_f32(a, off, b, 7usize - off, n))
      let r2 = f32_bits(dot_f32(a, off, a, off, n))
      println("{n} {off} {r1} {r2}")
    }
  }
}
"""

# =============================================================================
# Test 5: NEON Integer SIMD Auto-Vectorization (I32/U32/I64/U64/U8, for & while)
# =============================================================================
INT_SIMD_SRC = r"""module int_simd_test
@forbid(unsafe)
use std.io (println)
use std.rt (to_i32, to_u32, to_u64, to_u8, to_int, wrapping_add, wrapping_sub, wrapping_mul)

@inline(never)
fn vadd_i32_for(ref a: List[I32], ref b: List[I32], inout c: List[I32], n: USize) {
  for i in 0usize..n { c[i] = wrapping_add(a[i], b[i]) }
}

@inline(never)
fn vadd_i32_inplace(inout a: List[I32], ref b: List[I32], n: USize) {
  for i in 0usize..n { a[i] = wrapping_add(a[i], b[i]) }
}

@inline(never)
fn vsub_i32_while(ref a: List[I32], ref b: List[I32], inout c: List[I32], n: USize) {
  var i = 0usize
  while i < n {
    c[i] = wrapping_sub(a[i], b[i])
    i += 1usize
  }
}

@inline(never)
fn vmul_u32_for(ref a: List[U32], ref b: List[U32], inout c: List[U32], n: USize) {
  for i in 0usize..n { c[i] = wrapping_mul(a[i], b[i]) }
}

@inline(never)
fn vadd_i64_for(ref a: List[Int], ref b: List[Int], inout c: List[Int], n: USize) {
  for i in 0usize..n { c[i] = wrapping_add(a[i], b[i]) }
}

@inline(never)
fn vsub_u64_while(ref a: List[U64], ref b: List[U64], inout c: List[U64], n: USize) {
  var i = 0usize
  while i < n {
    c[i] = wrapping_sub(a[i], b[i])
    i += 1usize
  }
}

@inline(never)
fn vxor_u64_for(ref a: List[U64], ref b: List[U64], inout c: List[U64], n: USize) {
  for i in 0usize..n { c[i] = a[i] ^ b[i] }
}

@inline(never)
fn vand_u64_k(inout a: List[U64], mask: U64, n: USize) {
  for i in 0usize..n { a[i] = a[i] & mask }
}

@inline(never)
fn vor_u64_k(inout a: List[U64], bits: U64, n: USize) {
  for i in 0usize..n { a[i] = a[i] | bits }
}

@inline(never)
fn vxor_u8_inplace(inout buf: List[U8], key: U8, n: USize) {
  for i in 0usize..n { buf[i] = buf[i] ^ key }
}

@inline(never)
fn vmask_u8_while(inout buf: List[U8], mask: U8, n: USize) {
  var i = 0usize
  while i < n {
    buf[i] = buf[i] & mask
    i += 1usize
  }
}

@inline(never)
fn vsub_k_i32(ref a: List[I32], k: I32, inout c: List[I32], n: USize) {
  for i in 0usize..n { c[i] = wrapping_sub(k, a[i]) }
}

@inline(never)
fn sum_i32_for(ref a: List[I32], n: USize) -> I32 {
  var acc = 0i32
  for i in 0usize..n { acc = wrapping_add(acc, a[i]) }
  acc
}

@inline(never)
fn sum_i64_while(ref a: List[Int], n: USize) -> Int {
  var acc = 0
  var i = 0usize
  while i < n {
    acc = wrapping_add(acc, a[i])
    i += 1usize
  }
  acc
}

@inline(never)
fn xor_u8_reduce(ref a: List[U8], n: USize) -> U8 {
  var acc = 0u8
  for i in 0usize..n { acc = acc ^ a[i] }
  acc
}

@inline(never)
fn and_u64_reduce(ref a: List[U64], n: USize) -> U64 {
  var acc = 0xffffffffffffffffu64
  for i in 0usize..n { acc = acc & a[i] }
  acc
}

fn main() io {
  let lens = List.from([0usize, 1usize, 3usize, 4usize, 7usize, 8usize, 9usize, 15usize, 16usize, 31usize, 32usize, 33usize, 64usize, 71usize, 128usize, 137usize])
  for li in 0usize..lens.len() {
    let n = lens[li]
    var a32: List[I32] = List.empty()
    var b32: List[I32] = List.empty()
    var c32: List[I32] = List.filled(n, 0i32)
    var au32: List[U32] = List.empty()
    var bu32: List[U32] = List.empty()
    var cu32: List[U32] = List.filled(n, 0u32)
    var a64: List[Int] = List.empty()
    var b64: List[Int] = List.empty()
    var c64: List[Int] = List.filled(n, 0)
    var au64: List[U64] = List.empty()
    var bu64: List[U64] = List.empty()
    var cu64: List[U64] = List.filled(n, 0u64)
    var u8b: List[U8] = List.empty()
    for i in 0usize..n {
      let ii = to_int(i)
      // Include wraparound extremes (I32.max, I64.max, 0u64)
      let v32 = if i == 0usize { 2147483647i32 } else if i == 1usize { -2147483648i32 } else { to_i32(ii * 9973 - 50000) }
      let w32 = if i == 0usize { 5i32 } else if i == 1usize { 7i32 } else { to_i32(ii * 3137 + 12345) }
      a32.push(v32)
      b32.push(w32)
      au32.push(to_u32(ii * 100003 + 7))
      bu32.push(to_u32(ii * 77711 + 19))
      let v64 = if i == 0usize { 9223372036854775807 } else { ii * 1000000007 - 5000000 }
      let w64 = if i == 0usize { 99 } else { ii * 33333331 + 17 }
      a64.push(v64)
      b64.push(w64)
      au64.push(wrapping_add(wrapping_mul(to_u64(ii), 0x9e3779b97f4a7c15u64), 0x123456789abcdef0u64))
      bu64.push(wrapping_add(wrapping_mul(to_u64(ii), 0xbf58476d1ce4e5b9u64), 0xfedcba9876543210u64))
      u8b.push(to_u8((ii * 37 + 13) & 255))
    }
    vadd_i32_for(a32, b32, inout c32, n)
    let h1 = sum_i32_for(c32, n)
    vsub_i32_while(a32, b32, inout c32, n)
    let h2 = sum_i32_for(c32, n)
    vsub_k_i32(a32, 1000i32, inout c32, n)
    let h2b = sum_i32_for(c32, n)
    vmul_u32_for(au32, bu32, inout cu32, n)
    var h3 = 0u32
    for i in 0usize..n { h3 = wrapping_add(h3, cu32[i]) }
    vadd_i64_for(a64, b64, inout c64, n)
    let h4 = sum_i64_while(c64, n)
    vsub_u64_while(au64, bu64, inout cu64, n)
    var h5 = 0u64
    for i in 0usize..n { h5 = h5 ^ cu64[i] }
    vxor_u64_for(au64, bu64, inout cu64, n)
    vand_u64_k(inout cu64, 0x0f0f0f0f0f0f0f0fu64, n)
    vor_u64_k(inout cu64, 0x0010001000100010u64, n)
    let h6 = and_u64_reduce(cu64, n)
    var h6b = 0u64
    for i in 0usize..n { h6b = wrapping_add(h6b, cu64[i]) }
    vxor_u8_inplace(inout u8b, 0xa5u8, n)
    let h7 = xor_u8_reduce(u8b, n)
    vmask_u8_while(inout u8b, 0x7fu8, n)
    var h8 = 0u64
    for i in 0usize..n { h8 = wrapping_add(h8, to_u64(u8b[i])) }
    // Test in-place aliasing: a32[i] = wrapping_add(a32[i], b32[i])
    vadd_i32_inplace(inout a32, b32, n)
    let h9 = sum_i32_for(a32, n)
    println("{n}: {h1} {h2} {h2b} {h3} {h4} {h5} {h6} {h6b} {h7} {h8} {h9}")
  }
}
"""

# =============================================================================
# Test 6: A/B QEMU Benchmarks
# =============================================================================
BENCH_SRC = r"""module bench_r1b
@forbid(unsafe)
use std.io (println)
use std.math (dot_f32)
use std.rt (to_f32, f32_bits, to_i32, to_u64, to_u8, to_int, wrapping_add, wrapping_sub, wrapping_mul)

@inline(never)
fn dispatch_op(op: Int, acc: Int, x: Int) -> Int {
  match op {
    0 { wrapping_add(acc, x) }
    1 { wrapping_sub(acc, x) }
    2 { acc ^ x }
    3 { wrapping_add(acc, x << 1) }
    4 { wrapping_sub(acc, x >> 1) }
    5 { wrapping_add(acc, x & 255) }
    6 { wrapping_add(acc, wrapping_mul(x, 3)) }
    7 { wrapping_sub(acc, wrapping_mul(x, 5)) }
    8 { acc ^ wrapping_add(x, 17) }
    9 { wrapping_add(acc, x | 7) }
    10 { wrapping_add(acc, x ^ 0x55) }
    11 { wrapping_sub(acc, x & 1023) }
    12 { wrapping_add(acc, x >> 2) }
    13 { wrapping_add(acc, wrapping_mul(x, 7)) }
    14 { acc ^ (x << 2) }
    15 { wrapping_sub(acc, x | 3) }
    16 { wrapping_add(acc, x & 63) }
    17 { wrapping_add(acc, wrapping_mul(x, 11)) }
    18 { wrapping_sub(acc, x ^ 0x33) }
    19 { acc ^ (x >> 3) }
    20 { wrapping_add(acc, x << 3) }
    21 { wrapping_sub(acc, wrapping_mul(x, 13)) }
    22 { wrapping_add(acc, x & 4095) }
    23 { acc ^ wrapping_sub(x, 9) }
    24 { wrapping_add(acc, x | 15) }
    25 { wrapping_sub(acc, x >> 4) }
    26 { wrapping_add(acc, wrapping_mul(x, 17)) }
    27 { acc ^ (x & 31) }
    28 { wrapping_add(acc, x << 4) }
    29 { wrapping_sub(acc, wrapping_mul(x, 19)) }
    30 { wrapping_add(acc, x ^ 0xaa) }
    31 { wrapping_sub(acc, x & 127) }
    _ { acc }
  }
}

@inline(never)
fn bench_jumptable(iters: Int) -> Int {
  var acc = 1
  for i in 0..iters {
    acc = dispatch_op(i & 31, acc, i)
  }
  acc
}

@inline(never)
fn bench_dot_f32(iters: Int) -> U32 {
  var a: List[F32] = List.empty()
  var b: List[F32] = List.empty()
  for i in 0..4096 {
    a.push(to_f32((i % 97) - 48) / 17.0f32)
    b.push(to_f32((i % 53) - 26) / 13.0f32)
  }
  var last = 0u32
  for _ in 0..iters {
    last = last ^ f32_bits(dot_f32(a, 0usize, b, 0usize, 4096usize))
  }
  last
}

@inline(never)
fn clamp_v(x: Int, lo: Int, hi: Int) -> Int {
  if x < lo { lo } else if x > hi { hi } else { x }
}

@inline(never)
fn bench_csel(iters: Int) -> Int {
  var acc = 0
  var s = 1234567
  for i in 0..iters {
    s = wrapping_add(wrapping_mul(s, 1103515245), 12345)
    let x = (s >> 16) & 1023
    let c = clamp_v(x, 100, 900)
    let d = if (s & 32) != 0 { c } else { 1000 - c }
    acc = wrapping_add(acc, d)
  }
  acc
}

@inline(never)
fn bench_int_simd(iters: Int) -> U64 {
  let n = 4096usize
  var a = List.filled(n, 17i32)
  var b = List.filled(n, 29i32)
  var c = List.filled(n, 0i32)
  var bytes = List.filled(16384usize, 0x3cu8)
  var acc = 0u64
  for _ in 0..iters {
    for i in 0usize..n { c[i] = wrapping_add(a[i], b[i]) }
    for i in 0usize..n { a[i] = wrapping_sub(c[i], b[i]) }
    for i in 0usize..16384usize { bytes[i] = bytes[i] ^ 0xa5u8 }
    for i in 0usize..16384usize { bytes[i] = bytes[i] & 0x7fu8 }
    var s = 0i32
    for i in 0usize..n { s = wrapping_add(s, c[i]) }
    acc = wrapping_add(acc, to_u64(to_int(s)) ^ to_u64(bytes[0usize]))
  }
  acc
}

fn main() io {
  let r1 = bench_jumptable(800000)
  let r2 = bench_dot_f32(400)
  let r3 = bench_csel(1000000)
  let r4 = bench_int_simd(400)
  println("{r1} {r2} {r3} {r4}")
}
"""

BENCH_SPLIT_TMPL = r"""module bench_single
@forbid(unsafe)
use std.io (println)
use std.math (dot_f32)
use std.rt (to_f32, f32_bits, to_i32, to_u64, to_u8, to_int, wrapping_add, wrapping_sub, wrapping_mul)
{body}
"""


def run_bench_suite(compiler, baseline, qemu, tmpdir):
    print("\n=== 6. A/B QEMU Benchmarks & Binary Sizes vs Baseline ===")
    if not os.path.exists(baseline):
        print(f"  [SKIP] baseline {baseline} not found")
        return

    # 6a. Stripped AArch64 binary sizes (same source compiled by baseline vs new)
    targets = [
        ("examples/hello (aarch64)", "examples/hello", ["--target", "aarch64-linux", "--release", "--strip"]),
        ("examples/hello (x86-64)", "examples/hello", ["--release", "--strip"]),
        ("apps/sgrep (aarch64)", "apps/sgrep", ["--target", "aarch64-linux", "--release", "--strip"]),
        ("examples/tase-httpd (aarch64)", "examples/tase-httpd", ["--target", "aarch64-linux", "--release", "--strip"]),
        ("compiler (aarch64)", "compiler", ["--target", "aarch64-linux", "--release", "--strip"]),
    ]
    print("  Binary Size Comparison (same source, --release --strip):")
    for label, target_path, flags in targets:
        b_out = os.path.join(tmpdir, "sz_base_" + re.sub(r"\W+", "_", label))
        n_out = os.path.join(tmpdir, "sz_new_" + re.sub(r"\W+", "_", label))
        r1 = run_cmd([baseline, "build", "--no-cache", os.path.join(ROOT, target_path), *flags, "-o", b_out], timeout=120)
        r2 = run_cmd([compiler, "build", "--no-cache", os.path.join(ROOT, target_path), *flags, "-o", n_out], timeout=120)
        check(f"size build {label}", r1.returncode == 0 and r2.returncode == 0)
        if r1.returncode == 0 and r2.returncode == 0:
            sb = os.path.getsize(b_out)
            sn = os.path.getsize(n_out)
            delta = sn - sb
            pct = (delta / sb * 100.0) if sb else 0.0
            print(f"    {label:32s}: base={sb:>10d} B  new={sn:>10d} B  delta={delta:+8d} B ({pct:+.2f}%)")
            check(f"no size regression {label}", sn <= sb, f"{sb} -> {sn}")

    # 6b. Individual A/B QEMU runtime benchmarks (median of 5 runs)
    kernels = [
        ("jumptable_64arm", """
@inline(never)
fn dispatch_op64(op: Int, acc: Int, x: Int) -> Int {
  match op {
    0 { wrapping_add(acc, x) }
    1 { wrapping_sub(acc, x) }
    2 { acc ^ x }
    3 { wrapping_add(acc, x << 1) }
    4 { wrapping_sub(acc, x >> 1) }
    5 { wrapping_add(acc, x & 255) }
    6 { wrapping_add(acc, wrapping_mul(x, 3)) }
    7 { wrapping_sub(acc, wrapping_mul(x, 5)) }
    8 { acc ^ wrapping_add(x, 17) }
    9 { wrapping_add(acc, x | 7) }
    10 { wrapping_add(acc, x ^ 0x55) }
    11 { wrapping_sub(acc, x & 1023) }
    12 { wrapping_add(acc, x >> 2) }
    13 { wrapping_add(acc, wrapping_mul(x, 7)) }
    14 { acc ^ (x << 2) }
    15 { wrapping_sub(acc, x | 3) }
    16 { wrapping_add(acc, x & 63) }
    17 { wrapping_add(acc, wrapping_mul(x, 11)) }
    18 { wrapping_sub(acc, x ^ 0x33) }
    19 { acc ^ (x >> 3) }
    20 { wrapping_add(acc, x << 3) }
    21 { wrapping_sub(acc, wrapping_mul(x, 13)) }
    22 { wrapping_add(acc, x & 4095) }
    23 { acc ^ wrapping_sub(x, 9) }
    24 { wrapping_add(acc, x | 15) }
    25 { wrapping_sub(acc, x >> 4) }
    26 { wrapping_add(acc, wrapping_mul(x, 17)) }
    27 { acc ^ (x & 31) }
    28 { wrapping_add(acc, x << 4) }
    29 { wrapping_sub(acc, wrapping_mul(x, 19)) }
    30 { wrapping_add(acc, x ^ 0xaa) }
    31 { wrapping_sub(acc, x & 127) }
    32 { wrapping_add(acc, x + 0) }
    33 { wrapping_sub(acc, x ^ 0x11) }
    34 { acc ^ (x << 5) }
    35 { wrapping_add(acc, x >> 5) }
    36 { wrapping_sub(acc, x & 511) }
    37 { wrapping_add(acc, wrapping_mul(x, 23)) }
    38 { wrapping_sub(acc, wrapping_mul(x, 29)) }
    39 { acc ^ wrapping_add(x, 31) }
    40 { wrapping_add(acc, x | 31) }
    41 { wrapping_add(acc, x ^ 0x77) }
    42 { wrapping_sub(acc, x & 2047) }
    43 { wrapping_add(acc, x >> 6) }
    44 { wrapping_add(acc, wrapping_mul(x, 31)) }
    45 { acc ^ (x << 6) }
    46 { wrapping_sub(acc, x | 63) }
    47 { wrapping_add(acc, x & 15) }
    48 { wrapping_add(acc, wrapping_mul(x, 37)) }
    49 { wrapping_sub(acc, x ^ 0x99) }
    50 { acc ^ (x >> 7) }
    51 { wrapping_add(acc, x << 7) }
    52 { wrapping_sub(acc, wrapping_mul(x, 41)) }
    53 { wrapping_add(acc, x & 8191) }
    54 { acc ^ wrapping_sub(x, 19) }
    55 { wrapping_add(acc, x | 127) }
    56 { wrapping_sub(acc, x >> 8) }
    57 { wrapping_add(acc, wrapping_mul(x, 43)) }
    58 { acc ^ (x & 7) }
    59 { wrapping_add(acc, x << 8) }
    60 { wrapping_sub(acc, wrapping_mul(x, 47)) }
    61 { wrapping_add(acc, x ^ 0xcc) }
    62 { wrapping_sub(acc, x & 3) }
    63 { acc ^ wrapping_add(x, 63) }
    _ { acc }
  }
}
fn main() io {
  var acc = 1
  for i in 0..3000000 { acc = dispatch_op64(i & 63, acc, i) }
  println("{acc}")
}
"""),
        ("jumptable_32arm", """
@inline(never)
fn dispatch_op(op: Int, acc: Int, x: Int) -> Int {
  match op {
    0 { wrapping_add(acc, x) }
    1 { wrapping_sub(acc, x) }
    2 { acc ^ x }
    3 { wrapping_add(acc, x << 1) }
    4 { wrapping_sub(acc, x >> 1) }
    5 { wrapping_add(acc, x & 255) }
    6 { wrapping_add(acc, wrapping_mul(x, 3)) }
    7 { wrapping_sub(acc, wrapping_mul(x, 5)) }
    8 { acc ^ wrapping_add(x, 17) }
    9 { wrapping_add(acc, x | 7) }
    10 { wrapping_add(acc, x ^ 0x55) }
    11 { wrapping_sub(acc, x & 1023) }
    12 { wrapping_add(acc, x >> 2) }
    13 { wrapping_add(acc, wrapping_mul(x, 7)) }
    14 { acc ^ (x << 2) }
    15 { wrapping_sub(acc, x | 3) }
    16 { wrapping_add(acc, x & 63) }
    17 { wrapping_add(acc, wrapping_mul(x, 11)) }
    18 { wrapping_sub(acc, x ^ 0x33) }
    19 { acc ^ (x >> 3) }
    20 { wrapping_add(acc, x << 3) }
    21 { wrapping_sub(acc, wrapping_mul(x, 13)) }
    22 { wrapping_add(acc, x & 4095) }
    23 { acc ^ wrapping_sub(x, 9) }
    24 { wrapping_add(acc, x | 15) }
    25 { wrapping_sub(acc, x >> 4) }
    26 { wrapping_add(acc, wrapping_mul(x, 17)) }
    27 { acc ^ (x & 31) }
    28 { wrapping_add(acc, x << 4) }
    29 { wrapping_sub(acc, wrapping_mul(x, 19)) }
    30 { wrapping_add(acc, x ^ 0xaa) }
    31 { wrapping_sub(acc, x & 127) }
    _ { acc }
  }
}
fn main() io {
  var acc = 1
  for i in 0..3000000 { acc = dispatch_op(i & 31, acc, i) }
  println("{acc}")
}
"""),
        ("neon_dot_f32_4096", """
fn main() io {
  var a: List[F32] = List.empty()
  var b: List[F32] = List.empty()
  for i in 0..4096 {
    a.push(to_f32((i % 97) - 48) / 17.0f32)
    b.push(to_f32((i % 53) - 26) / 13.0f32)
  }
  var acc = 0u32
  for _ in 0..2000 { acc = acc ^ f32_bits(dot_f32(a, 0usize, b, 0usize, 4096usize)) }
  println("{acc}")
}
"""),
        ("csel_clamp_tbz_madd", """
@inline(never)
fn clamp_v(x: Int, lo: Int, hi: Int) -> Int {
  if x < lo { lo } else if x > hi { hi } else { x }
}
fn main() io {
  var acc = 0
  var s = 1234567
  for _ in 0..4000000 {
    s = wrapping_add(wrapping_mul(s, 1103515245), 12345)
    let x = (s >> 16) & 1023
    let c = clamp_v(x, 100, 900)
    let d = if (s & 32) != 0 { c } else { 1000 - c }
    acc = wrapping_add(acc, d)
  }
  println("{acc}")
}
"""),
        ("neon_int_simd_i32_u8", """
fn main() io {
  let n = 4096usize
  var a = List.filled(n, 17i32)
  var b = List.filled(n, 29i32)
  var c = List.filled(n, 0i32)
  var bytes = List.filled(16384usize, 0x3cu8)
  var acc = 0u64
  for _ in 0..1500 {
    for i in 0usize..n { c[i] = wrapping_add(a[i], b[i]) }
    for i in 0usize..n { a[i] = wrapping_sub(c[i], b[i]) }
    for i in 0usize..16384usize { bytes[i] = bytes[i] ^ 0xa5u8 }
    for i in 0usize..16384usize { bytes[i] = bytes[i] & 0x7fu8 }
    var s = 0i32
    for i in 0usize..n { s = wrapping_add(s, c[i]) }
    acc = wrapping_add(acc, to_u64(to_int(s)) ^ to_u64(bytes[0usize]))
  }
  println("{acc}")
}
"""),
    ]
    print("  QEMU AArch64 A/B Timing (median of 5 runs):")
    for kname, kbody in kernels:
        sp = os.path.join(tmpdir, f"bench_{kname}.swt")
        with open(sp, "w") as f:
            f.write(BENCH_SPLIT_TMPL.format(body=kbody))
        b_bin = os.path.join(tmpdir, f"bench_{kname}_base")
        n_bin = os.path.join(tmpdir, f"bench_{kname}_new")
        rb = run_cmd([baseline, "build", "--no-cache", sp, "--target", "aarch64-linux", "--release", "-o", b_bin])
        rn = run_cmd([compiler, "build", "--no-cache", sp, "--target", "aarch64-linux", "--release", "-o", n_bin])
        check(f"bench build {kname}", rb.returncode == 0 and rn.returncode == 0)
        if rb.returncode != 0 or rn.returncode != 0:
            continue
        t_base = []
        t_new = []
        out_b = out_n = ""
        for _ in range(5):
            t0 = time.perf_counter()
            r = run_cmd([qemu, b_bin])
            t_base.append((time.perf_counter() - t0) * 1000.0)
            out_b = r.stdout.strip()
            t0 = time.perf_counter()
            r = run_cmd([qemu, n_bin])
            t_new.append((time.perf_counter() - t0) * 1000.0)
            out_n = r.stdout.strip()
        check(f"bench parity {kname}", out_b == out_n, f"out={out_n}")
        mb = statistics.median(t_base)
        mn = statistics.median(t_new)
        sp_x = mb / mn if mn > 0 else 0.0
        print(f"    {kname:26s}: base={mb:7.1f} ms  new={mn:7.1f} ms  speedup={sp_x:5.2f}x")


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--compiler", default=DEFAULT_COMPILER)
    p.add_argument("--baseline", default=DEFAULT_BASELINE)
    p.add_argument("--bench", action="store_true")
    args = p.parse_args()

    qemu = find_qemu_a64()
    objdump = find_objdump()
    if not qemu:
        print("ERROR: qemu-aarch64 / qemu-aarch64-static not found", file=sys.stderr)
        sys.exit(1)
    if not objdump:
        print("ERROR: llvm-objdump / aarch64-linux-gnu-objdump not found", file=sys.stderr)
        sys.exit(1)

    print(f"=== Round 1-B AArch64 Backend Optimization Suite ({args.compiler}) ===")
    with tempfile.TemporaryDirectory(prefix="sweat_r1b_") as td:
        # 1. examples/hello exact sizes & security invariants
        print("\n=== 1. examples/hello Exact Sizes & Security Invariants ===")
        h_a64 = os.path.join(td, "hello_a64")
        h_x64 = os.path.join(td, "hello_x64")
        r1 = run_cmd([args.compiler, "build", "--no-cache", os.path.join(ROOT, "examples/hello"),
                      "--target", "aarch64-linux", "--release", "--strip", "-o", h_a64])
        r2 = run_cmd([args.compiler, "build", "--no-cache", os.path.join(ROOT, "examples/hello"),
                      "--release", "--strip", "-o", h_x64])
        check("hello AArch64 builds", r1.returncode == 0)
        check("hello x86-64 builds", r2.returncode == 0)
        check("hello AArch64 exact 792 B", os.path.getsize(h_a64) == 792, f"{os.path.getsize(h_a64)} B")
        check("hello x86-64 exact 840 B", os.path.getsize(h_x64) == 840, f"{os.path.getsize(h_x64)} B")
        check_elf_security(h_a64, "hello_a64")
        check_elf_security(h_x64, "hello_x64")
        rh = run_cmd([qemu, h_a64])
        check("hello AArch64 executes cleanly", rh.returncode == 0 and rh.stdout.strip() == "Hello, world!")

        # 2. PIE-safe O(1) Jump Tables
        print("\n=== 2. PIE-safe O(1) Jump Tables for Dense match ===")
        jt_bins, jt_outs = build_and_run_matrix(args.compiler, JUMPTABLE_SRC, td, "jumptable", qemu)
        if "a64_rel" in jt_bins:
            check("jumptable leak-free", "LEAK_FREE" in jt_outs["a64_rel"])
            check_elf_security(jt_bins["a64_rel"], "jumptable_a64", require_separate_ro=True)
            for fn in ("match_signed_neg", "match_u64_antiwrap", "match_char_dense",
                       "match_dup_first_wins", "match_unit_enum", "match_payload_enum",
                       "match_slot_aggregate", "match_ctrl_flow"):
                asm = disasm_fn(objdump, jt_bins["a64_rel"], fn)
                has_ldrsw = "ldrsw" in asm and "lsl #2" in asm
                has_adr0 = re.search(r"\badr\s+x2,", asm) is not None
                has_br = re.search(r"\bbr\s+x1\b", asm) is not None
                check(f"objdump {fn}: O(1) ldrsw+adr+br jump table emitted", has_ldrsw and has_adr0 and has_br)
            # Verify --emit-obj succeeds for jump-table module on AArch64
            jt_obj = os.path.join(td, "jumptable.o")
            ro = run_cmd([args.compiler, "build", "--no-cache", os.path.join(td, "jumptable.swt"),
                          "--target", "aarch64-linux", "--release", "--emit-obj", "-o", jt_obj])
            check("jumptable --emit-obj AArch64 builds cleanly", ro.returncode == 0 and os.path.getsize(jt_obj) > 0)

        # 3. Branchless CSEL, Trap Preservation, TBZ/TBNZ, MADD/MSUB, UBFM
        print("\n=== 3. Branchless CSEL, Trap Preservation, TBZ/TBNZ, MADD/MSUB ===")
        cp_bins, _ = build_and_run_matrix(args.compiler, CSEL_PEEPHOLE_SRC, td, "csel_peep", qemu)
        if "a64_rel" in cp_bins:
            check_elf_security(cp_bins["a64_rel"], "csel_peep_a64")
            cl_asm = disasm_fn(objdump, cp_bins["a64_rel"], "clamp_i64")
            cl_csels = len(re.findall(r"\bcsel\b", cl_asm))
            cl_cond_br = len(re.findall(r"\b(b\.(lt|gt|le|ge|eq|ne|hs|lo|hi|ls)|cbz|cbnz)\b", cl_asm))
            check("objdump clamp_i64: >=2 csel and 0 branches", cl_csels >= 2 and cl_cond_br == 0,
                  f"csel={cl_csels} br={cl_cond_br}")

            clc_asm = disasm_fn(objdump, cp_bins["a64_rel"], "clamp_const_i64")
            check("objdump clamp_const_i64: branchless csel with xzr",
                  len(re.findall(r"\bcsel\b", clc_asm)) >= 2 and "xzr" in clc_asm)

            clf_asm = disasm_fn(objdump, cp_bins["a64_rel"], "clamp_f64")
            check("objdump clamp_f64: branchless fcmp+csel",
                  "fcmp" in clf_asm and len(re.findall(r"\bcsel\b", clf_asm)) >= 2)

            tb_asm = disasm_fn(objdump, cp_bins["a64_rel"], "test_bit_branch")
            tb_cnt = len(re.findall(r"\b(tbz|tbnz)\b", tb_asm))
            check("objdump test_bit_branch: emits tbz/tbnz", tb_cnt >= 5, f"tbz/tbnz={tb_cnt}")

            ma_asm = disasm_fn(objdump, cp_bins["a64_rel"], "test_madd_msub")
            check("objdump test_madd_msub: emits madd and msub",
                  "madd" in ma_asm and "msub" in ma_asm)

            ml_asm = disasm_fn(objdump, cp_bins["a64_rel"], "test_madd_loop")
            check("objdump test_madd_loop: in-place GPR madd", "madd" in ml_asm)

            mk_asm = disasm_fn(objdump, cp_bins["a64_rel"], "test_mask_ubfm")
            check("objdump test_mask_ubfm: single-insn and/ubfm masks",
                  ("and\t" in mk_asm and "#0x" in mk_asm) or "ubfm" in mk_asm or "uxtb" in mk_asm)

        # Verify traps DO still fire when the trapping arm is taken
        for tname, tsrc in [
            ("trap_div", TRAP_DIV_SRC),
            ("trap_ovf", TRAP_OVF_SRC),
            ("trap_product", TRAP_PRODUCT_SRC),
            ("trap_simd_oob", TRAP_SIMD_OOB_SRC),
            ("trap_simd_neg", TRAP_SIMD_NEG_SRC),
            ("trap_simd_woob", TRAP_SIMD_WHILE_OOB_SRC),
        ]:
            sp = os.path.join(td, f"{tname}.swt")
            bp = os.path.join(td, f"{tname}_a64")
            with open(sp, "w") as f:
                f.write(tsrc)
            rb = run_cmd([args.compiler, "build", "--no-cache", sp, "--target", "aarch64-linux", "--release", "-o", bp])
            check(f"{tname}: builds", rb.returncode == 0)
            if rb.returncode == 0:
                rr = run_cmd([qemu, bp])
                check(f"{tname}: traps as expected under QEMU", rr.returncode != 0, f"rc={rr.returncode}")

        # 4. Exact 8-lane NEON dot_f32 (0..1536)
        print("\n=== 4. Exact 8-Lane NEON dot_f32_blocks (0..1536) ===")
        dot_bins, _ = build_and_run_matrix(args.compiler, DOT_F32_SRC, td, "dot_f32_r1", qemu)
        if "a64_rel" in dot_bins and "a64_nosimd" in dot_bins:
            d_rel = disasm_fn(objdump, dot_bins["a64_rel"], "dot_f32")
            d_sc = disasm_fn(objdump, dot_bins["a64_nosimd"], "dot_f32")
            check("objdump dot_f32 --release: NEON fmul.4s + fadd.4s + ext + faddp (0 fmla!)",
                  "fmul" in d_rel and ".4s" in d_rel and "faddp" in d_rel and "ext" in d_rel and "fmla" not in d_rel)
            check("objdump dot_f32 --no-simd: no NEON .4s vector ops", ".4s" not in d_sc)

        # 5. NEON Integer SIMD Auto-Vectorization
        print("\n=== 5. NEON Integer SIMD Auto-Vectorization (I32/U32/I64/U64/U8) ===")
        is_bins, _ = build_and_run_matrix(args.compiler, INT_SIMD_SRC, td, "int_simd", qemu)
        if "a64_rel" in is_bins and "a64_nosimd" in is_bins:
            check_elf_security(is_bins["a64_rel"], "int_simd_a64")
            checks_asm = [
                ("vadd_i32_for", r"\badd\s+v\d+\.4s"),
                ("vsub_i32_while", r"\bsub\s+v\d+\.4s"),
                ("vmul_u32_for", r"\bmul\s+v\d+\.4s"),
                ("vadd_i64_for", r"\badd\s+v\d+\.2d"),
                ("vsub_u64_while", r"\bsub\s+v\d+\.2d"),
                ("vxor_u64_for", r"\beor\s+v\d+\.16b"),
                ("vand_u64_k", r"\band\s+v\d+\.16b"),
                ("vor_u64_k", r"\borr\s+v\d+\.16b"),
                ("vxor_u8_inplace", r"\beor\s+v\d+\.16b"),
                ("vmask_u8_while", r"\band\s+v\d+\.16b"),
                ("sum_i32_for", r"\badd\s+v\d+\.4s"),
                ("sum_i64_while", r"\badd\s+v\d+\.2d"),
                ("xor_u8_reduce", r"\beor\s+v\d+\.16b"),
                ("and_u64_reduce", r"\band\s+v\d+\.16b"),
            ]
            for fn, pat in checks_asm:
                a_rel = disasm_fn(objdump, is_bins["a64_rel"], fn)
                a_sc = disasm_fn(objdump, is_bins["a64_nosimd"], fn)
                check(f"objdump {fn}: NEON {pat} in --release & absent in --no-simd",
                      re.search(pat, a_rel) is not None and re.search(pat, a_sc) is None)

        # 6. Optional A/B QEMU Benchmarks
        if args.bench:
            run_bench_suite(args.compiler, args.baseline, qemu, td)

    print(f"\nRound 1-B summary: {passed} passed, {failed} failed")
    sys.exit(0 if failed == 0 else 1)


if __name__ == "__main__":
    main()
