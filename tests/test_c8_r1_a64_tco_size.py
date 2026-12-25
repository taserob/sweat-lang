#!/usr/bin/env python3
"""Campaign 8, Round 1-B (AArch64 Sibling TCO, Direct 16B Copy Args & Compact Codegen)
verification and A/B benchmark suite.

Verifies:
  1. examples/hello exact 792 B (AArch64) & 840 B (x86-64), 0 PT_INTERP, 0 RWX, NX PT_GNU_STACK.
  2. AArch64 Sibling Tail-Call Optimization (`b callee`):
     - 500,000-deep mutual tail recursion (2-way, 3-way, arg swap, Unit + inout forwarding,
       16B Copy struct forwarding) in O(1) stack under qemu-aarch64-static.
     - 8-GPR-arg & 8-FPR-arg tail calls, if/match tail expressions, base-case `ref self` method.
     - Negative soundness tests (active droppable local + Drop order, active LIFO defer,
       ref/inout to caller stack local, addr_of stack buffer, safe ref-wrapper pointer,
       sret >16B return, >16B by-value arg, >8 GPR / >8 FP stack args, fails) with 0 leaks
       and bit-exact parity vs x86-64 --release and AArch64 --no-opt.
     - llvm-objdump checks: `b <callee>` (0 `bl`) on TCO fns and `bl` on negative cases.
  3. Direct 9-16 B Copy Aggregate Call-Arg Loading (`ldp x0, x1, ...`):
     - Pair16, (Int, Int), StringView locals/params into GPR pairs and stack spill.
     - Aliasing soundness when a later argument mutates the struct via `inout`.
     - llvm-objdump check: direct `ldp` into arg regs with 0 stack-to-stack memcpy.
  4. Frameless Tail-Match Direct Dispatch (`br` / `b`):
     - Dense 8-arm scalar, 16B Pair16, unit enum (with cycle arg swaps & const args),
       signed negative keys, U64 anti-wrap (1<<32), and single-call forwarding trampoline.
     - llvm-objdump checks: 0 `stp x29, x30`, 0 `bl`, PIE `br` jump table + direct `b <callee>`.
  5. Compact Cold Trap Deduplication & AArch64 Peepholes:
     - `cbz`/`cbnz`, single-insn bitmask immediates, paired `stp`/`ldp` callee saves,
       and X16 page-anchor reuse on large frames.
     - Exact SWLN panic line numbers & reasons on deduplicated & same-line multi-kind trap
       stubs under both `--release` and `--release --strip`.
  6. A/B stripped binary sizes & QEMU AArch64 timing benchmarks vs /tmp/sweat-pre-c8 (--bench).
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
DEFAULT_BASELINE = "/tmp/sweat-pre-c8"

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


def run_cmd(cmd, timeout=90):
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
    """Compile and run on x86-64 --release, aarch64 --release, aarch64 --no-opt."""
    sp = os.path.join(tmpdir, f"{name}.swt")
    with open(sp, "w") as f:
        f.write(src)
    extra = extra_flags or []
    configs = [
        ("x64_rel", ["--release"] + extra, []),
        ("a64_rel", ["--target", "aarch64-linux", "--release"] + extra, [qemu]),
        ("a64_noopt", ["--target", "aarch64-linux", "--no-opt"] + extra, [qemu]),
    ]
    bins = {}
    outs = {}
    for cname, flags, runner in configs:
        bp = os.path.join(tmpdir, f"{name}_{cname}")
        r = run_cmd([compiler, "build", "--no-cache", "--human", sp, *flags, "-o", bp])
        if r.returncode != 0:
            check(f"{name} [{cname}] build", False, r.stderr.strip()[:300])
            return bins, outs
        bins[cname] = bp
        rr = run_cmd([*runner, bp])
        if rr.returncode != 0:
            check(f"{name} [{cname}] run", False, f"rc={rr.returncode} err={rr.stderr.strip()[:240]}")
            return bins, outs
        outs[cname] = rr.stdout
    ref = outs["x64_rel"]
    check(f"{name}: a64 --release == x64 --release", outs["a64_rel"] == ref, f"{len(ref.splitlines())} lines")
    check(f"{name}: a64 --release == a64 --no-opt", outs["a64_rel"] == outs["a64_noopt"])
    return bins, outs


def disasm_fn(objdump, bin_path, substr):
    r = run_cmd([objdump, "-d", "--no-show-raw-insn", bin_path])
    if r.returncode != 0:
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
# 1. Sibling TCO Parity + Soundness Negative Tests
# =============================================================================
TCO_PARITY_SRC = r"""module tco_parity
use std.io (println)
use std.rt (heap_live_count, to_int, to_u8, to_u64, to_usize, addr_of, load_u8)

struct Pair16 {
  a: Int
  b: Int
}

impl Pair16 {
  @inline(never)
  fn sum(ref self) -> Int {
    self.a * 3 + self.b * 5
  }
}

struct Big32 {
  a: Int
  b: Int
  c: Int
  d: Int
}

struct DropLog {
  events: List[Int]
}

struct Guard {
  id: Int
  label: String
  log: Box[DropLog]
}

impl Drop for Guard {
  fn drop(inout self) {
    self.log.events.push(self.id)
  }
}

struct MyErr {
  code: Int
}

// --- Positive sibling TCO cases ---
@inline(never)
fn even_rec(n: Int) -> Bool {
  if n == 0 { return true }
  odd_rec(n - 1)
}

@inline(never)
fn odd_rec(n: Int) -> Bool {
  if n == 0 { return false }
  even_rec(n - 1)
}

@inline(never)
fn ring_a(n: Int, acc: Int) -> Int {
  if n <= 0 { return acc }
  ring_b(n - 1, acc + n)
}

@inline(never)
fn ring_b(n: Int, acc: Int) -> Int {
  if n <= 0 { return acc + 1 }
  ring_c(n - 1, acc + n * 2)
}

@inline(never)
fn ring_c(n: Int, acc: Int) -> Int {
  if n <= 0 { return acc + 2 }
  ring_a(n - 1, acc + n * 3)
}

@inline(never)
fn swap_a(a: Int, b: Int, n: Int) -> Int {
  if n == 0 { return a * 1000 + b }
  swap_b(b, a + 1, n - 1)
}

@inline(never)
fn swap_b(a: Int, b: Int, n: Int) -> Int {
  if n == 0 { return a * 1000 - b }
  swap_a(b + 2, a, n - 1)
}

@inline(never)
fn gpr8_a(a0: Int, a1: Int, a2: Int, a3: Int, a4: Int, a5: Int, a6: Int, a7: Int) -> Int {
  if a0 <= 0 { return a1 + a2 * 2 + a3 * 3 + a4 * 4 + a5 * 5 + a6 * 6 + a7 * 7 }
  gpr8_b(a0 - 1, a2, a3, a4, a5, a6, a7, a1 + 1)
}

@inline(never)
fn gpr8_b(a0: Int, a1: Int, a2: Int, a3: Int, a4: Int, a5: Int, a6: Int, a7: Int) -> Int {
  if a0 <= 0 { return a1 * 7 + a2 * 6 + a3 * 5 + a4 * 4 + a5 * 3 + a6 * 2 + a7 }
  gpr8_a(a0 - 1, a7, a1, a2, a3, a4, a5, a6 + 2)
}

@inline(never)
fn fpr8_a(a0: F64, a1: F64, a2: F64, a3: F64, a4: F64, a5: F64, a6: F64, a7: F64, n: Int) -> F64 {
  if n <= 0 { return a0 + a1 * 2.0 + a2 * 3.0 + a3 * 4.0 + a4 * 5.0 + a5 * 6.0 + a6 * 7.0 + a7 * 8.0 }
  fpr8_b(a1, a2, a3, a4, a5, a6, a7, a0 + 0.25, n - 1)
}

@inline(never)
fn fpr8_b(a0: F64, a1: F64, a2: F64, a3: F64, a4: F64, a5: F64, a6: F64, a7: F64, n: Int) -> F64 {
  if n <= 0 { return a0 * 8.0 + a1 * 7.0 + a2 * 6.0 + a3 * 5.0 + a4 * 4.0 + a5 * 3.0 + a6 * 2.0 + a7 }
  fpr8_a(a7, a0, a1, a2, a3, a4, a5, a6 + 0.5, n - 1)
}

@inline(never)
fn unit_a(inout acc: Int, n: Int) -> Unit {
  if n <= 0 { return }
  acc += n
  unit_b(inout acc, n - 1)
}

@inline(never)
fn unit_b(inout acc: Int, n: Int) -> Unit {
  if n <= 0 { return }
  acc += n * 2
  unit_a(inout acc, n - 1)
}

@inline(never)
fn pair_a(p: Pair16, n: Int) -> Int {
  if n == 0 { return p.sum() }
  pair_b(Pair16(a: p.b, b: p.a + 1), n - 1)
}

@inline(never)
fn pair_b(p: Pair16, n: Int) -> Int {
  if n == 0 { return p.a * 11 + p.b * 13 }
  pair_a(Pair16(a: p.b + 2, b: p.a), n - 1)
}

@inline(never)
fn tail_match_a(tag: Int, x: Int) -> Int {
  match tag {
    0 { swap_a(x, 3, 5) }
    1 { ring_a(12, x) }
    _ { pair_a(Pair16(a: x, b: tag), 4) }
  }
}

// --- Negative soundness cases (MUST NOT unsoundly TCO) ---
@inline(never)
fn record_event(log: Box[DropLog], ev: Int) -> Int {
  log.events.push(ev)
  ev * 2
}

@inline(never)
fn neg_drop_order(log: Box[DropLog], x: Int) -> Int {
  let _g = Guard(id: 200, label: "drop-" + x.to_string(), log: log)
  return record_event(log, 100)
}

@inline(never)
fn neg_defer_order(log: Box[DropLog]) -> Int {
  defer { log.events.push(20) }
  defer { log.events.push(30) }
  return record_event(log, 10)
}

@inline(never)
fn read_ref_local(ref x: Int) -> Int {
  x * 17 + 3
}

@inline(never)
fn neg_ref_local(v: Int) -> Int {
  let local = v + 5
  return read_ref_local(ref local)
}

@inline(never)
fn tail_sum_raw(p: RawPtr, n: USize) -> Int {
  var s = 0
  var i = 0usize
  while i < n {
    let b = unsafe { load_u8(p, i) }
    s += to_int(b)
    i += 1usize
  }
  s
}

@inline(never)
fn neg_addr_of_buf(seed: Int) -> Int {
  var buf: [U8; 32] = [0u8; 32]
  var i = 0usize
  while i < 32usize {
    buf[i] = to_u8((seed + to_int(i) * 3) & 255)
    i += 1usize
  }
  let p = unsafe { addr_of(buf[4usize]) }
  return tail_sum_raw(p, 16usize)
}

@inline(never)
fn safe_buf_ptr(ref buf: [U8; 16]) -> RawPtr {
  unsafe { addr_of(buf[2usize]) }
}

@inline(never)
fn neg_safe_ref_wrapper(seed: Int) -> Int {
  var buf: [U8; 16] = [0u8; 16]
  var i = 0usize
  while i < 16usize {
    buf[i] = to_u8((seed + to_int(i) * 7) & 255)
    i += 1usize
  }
  let p = safe_buf_ptr(ref buf)
  return tail_sum_raw(p, 8usize)
}

@inline(never)
fn make_big32(x: Int) -> Big32 {
  Big32(a: x, b: x + 1, c: x + 2, d: x + 3)
}

@inline(never)
fn neg_sret_big(x: Int) -> Big32 {
  return make_big32(x * 2)
}

@inline(never)
fn sum_big32(b: Big32) -> Int {
  b.a + b.b * 2 + b.c * 3 + b.d * 4
}

@inline(never)
fn neg_big_arg(x: Int) -> Int {
  let b = Big32(a: x, b: x + 10, c: x + 20, d: x + 30)
  return sum_big32(b)
}

@inline(never)
fn sum_ten_gprs(a0: Int, a1: Int, a2: Int, a3: Int, a4: Int, a5: Int, a6: Int, a7: Int, a8: Int, a9: Int) -> Int {
  a0 + a1 * 2 + a2 * 3 + a3 * 4 + a4 * 5 + a5 * 6 + a6 * 7 + a7 * 8 + a8 * 9 + a9 * 10
}

@inline(never)
fn neg_ten_gprs(x: Int) -> Int {
  return sum_ten_gprs(x, x + 1, x + 2, x + 3, x + 4, x + 5, x + 6, x + 7, x + 8, x + 9)
}

@inline(never)
fn sum_ten_fprs(a0: F64, a1: F64, a2: F64, a3: F64, a4: F64, a5: F64, a6: F64, a7: F64, a8: F64, a9: F64) -> F64 {
  a0 + a1 + a2 + a3 + a4 + a5 + a6 + a7 + a8 * 2.0 + a9 * 3.0
}

@inline(never)
fn neg_ten_fprs(x: F64) -> F64 {
  return sum_ten_fprs(x, x + 1.0, x + 2.0, x + 3.0, x + 4.0, x + 5.0, x + 6.0, x + 7.0, x + 8.0, x + 9.0)
}

@inline(never)
fn maybe_fail_inner(x: Int) fails MyErr -> Int {
  if x < 0 { fail MyErr(code: 99) }
  x * 3 + 1
}

@inline(never)
fn neg_fails_outer(x: Int) fails MyErr -> Int {
  let v = maybe_fail_inner(x)?
  return v
}

fn run_tests() io -> Unit {
  println("even={even_rec(400)} odd={odd_rec(401)} e3={even_rec(3)}")
  println("ring={ring_a(300, 7)}")
  println("swap={swap_a(11, 22, 250)}")
  println("gpr8={gpr8_a(120, 1, 2, 3, 4, 5, 6, 7)}")
  println("fpr8={fpr8_a(1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0, 60)}")
  var uacc = 0
  unit_a(inout uacc, 300)
  println("unit={uacc}")
  println("pair={pair_a(Pair16(a: 5, b: 9), 200)} {pair_a(Pair16(a: 5, b: 9), 0)}")
  println("tmatch={tail_match_a(0, 7)},{tail_match_a(1, 7)},{tail_match_a(2, 7)}")

  let dlog = Box.new(DropLog(events: List.empty()))
  let dr = neg_drop_order(dlog, 42)
  println("drop={dr}:{dlog.events[0]},{dlog.events[1]}")

  let dflog = Box.new(DropLog(events: List.empty()))
  let dfr = neg_defer_order(dflog)
  println("defer={dfr}:{dflog.events[0]},{dflog.events[1]},{dflog.events[2]}")

  println("ref_local={neg_ref_local(36)}")
  println("addr_of={neg_addr_of_buf(13)}")
  println("safe_wrap={neg_safe_ref_wrapper(19)}")
  println("dec_str={1234567890.to_string()},{(-987654321).to_string()}")
  let b32 = neg_sret_big(15)
  println("sret={b32.a},{b32.b},{b32.c},{b32.d}")
  println("big_arg={neg_big_arg(7)}")
  println("ten_gprs={neg_ten_gprs(5)}")
  println("ten_fprs={neg_ten_fprs(1.5)}")
  let ok_r = match neg_fails_outer(10) { .ok(v) { v } .err(e) { -e.code } }
  let er_r = match neg_fails_outer(-3) { .ok(v) { v } .err(e) { -e.code } }
  println("fails={ok_r},{er_r}")
}

fn main() io -> Unit {
  run_tests()
  if heap_live_count() == 0 {
    println("LEAK_FREE")
  } else {
    println("LEAK={heap_live_count()}")
  }
}
"""


# =============================================================================
# 2. 500,000-Deep Mutual Tail Recursion (O(1) Stack under QEMU AArch64)
# =============================================================================
TCO_DEEP_500K_SRC = r"""module tco_500k
use std.io (println)

struct Pair16 {
  a: Int
  b: Int
}

@inline(never)
fn even_500k(n: Int) -> Bool {
  if n == 0 { return true }
  odd_500k(n - 1)
}

@inline(never)
fn odd_500k(n: Int) -> Bool {
  if n == 0 { return false }
  even_500k(n - 1)
}

@inline(never)
fn ring_a(n: Int, acc: Int) -> Int {
  if n == 0 { return acc }
  ring_b(n - 1, acc + 1)
}

@inline(never)
fn ring_b(n: Int, acc: Int) -> Int {
  if n == 0 { return acc }
  ring_c(n - 1, acc + 2)
}

@inline(never)
fn ring_c(n: Int, acc: Int) -> Int {
  if n == 0 { return acc }
  ring_a(n - 1, acc + 3)
}

@inline(never)
fn swap_a(a: Int, b: Int, n: Int) -> Int {
  if n == 0 { return a + b }
  swap_b(b, a + 1, n - 1)
}

@inline(never)
fn swap_b(a: Int, b: Int, n: Int) -> Int {
  if n == 0 { return a + b }
  swap_a(b + 2, a, n - 1)
}

@inline(never)
fn unit_a(inout acc: Int, n: Int) -> Unit {
  if n == 0 { return }
  acc += 1
  unit_b(inout acc, n - 1)
}

@inline(never)
fn unit_b(inout acc: Int, n: Int) -> Unit {
  if n == 0 { return }
  acc += 2
  unit_a(inout acc, n - 1)
}

@inline(never)
fn pair_a(p: Pair16, n: Int) -> Int {
  if n == 0 { return p.a + p.b }
  pair_b(Pair16(a: p.b, b: p.a + 1), n - 1)
}

@inline(never)
fn pair_b(p: Pair16, n: Int) -> Int {
  if n == 0 { return p.a + p.b }
  pair_a(Pair16(a: p.b + 2, b: p.a), n - 1)
}

fn main() io -> Unit {
  let e = even_500k(500000)
  let o = odd_500k(500001)
  let r = ring_a(500001, 0)
  let s = swap_a(10, 20, 500000)
  var u = 0
  unit_a(inout u, 500000)
  let p = pair_a(Pair16(a: 3, b: 7), 500000)
  println("{e},{o},{r},{s},{u},{p}")
}
"""


# =============================================================================
# 3. Direct 9-16 B Copy Aggregate Call-Arg Loading (`ldp`) + Aliasing Soundness
# =============================================================================
COPY16_SRC = r"""module copy16_args
@forbid(unsafe)
use std.io (println)
use std.rt (to_int)

struct Pair16 {
  a: Int
  b: Int
}

struct Small12 {
  x: U64
  y: U32
}

@inline(never)
fn sink_two_pairs(p1: Pair16, p2: Pair16) -> Int {
  p1.a * 3 + p1.b * 5 + p2.a * 7 + p2.b * 11
}

@inline(never)
fn fwd_two_pairs(p1: Pair16, p2: Pair16) -> Int {
  let a = sink_two_pairs(p1, p2)
  let b = sink_two_pairs(p2, p1)
  a + b
}

@inline(never)
fn sink_five_pairs(p1: Pair16, p2: Pair16, p3: Pair16, p4: Pair16, p5: Pair16) -> Int {
  p1.a + p1.b * 2 + p2.a * 3 + p2.b * 4 + p3.a * 5 + p3.b * 6 + p4.a * 7 + p4.b * 8 + p5.a * 9 + p5.b * 10
}

@inline(never)
fn fwd_five_pairs(p1: Pair16, p2: Pair16, p3: Pair16, p4: Pair16, p5: Pair16) -> Int {
  let r = sink_five_pairs(p1, p2, p3, p4, p5)
  r + 1
}

@inline(never)
fn sink_tuple_pair(t: (Int, Int), s: Small12) -> Int {
  let (x, y) = t
  x * 13 + y * 17 + to_int(s.x) * 19 + to_int(s.y) * 23
}

@inline(never)
fn fwd_tuple_and_small12(t: (Int, Int), s: Small12) -> Int {
  let v = sink_tuple_pair(t, s)
  v * 2
}

@inline(never)
fn sink_alias(p: Pair16, m: Int) -> Int {
  p.a * 1000 + p.b * 100 + m
}

@inline(never)
fn bump_pair(inout p: Pair16) -> Int {
  p.a += 77
  p.b += 88
  p.a + p.b
}

@inline(never)
fn test_aliasing(a: Int, b: Int) -> Int {
  var p = Pair16(a: a, b: b)
  // Arg 1 MUST observe pre-mutation p=(a, b), even though Arg 2 mutates `inout p`!
  let r1 = sink_alias(p, bump_pair(inout p))
  let r2 = p.a * 10 + p.b
  r1 + r2
}

fn main() io -> Unit {
  let p1 = Pair16(a: 2, b: 3)
  let p2 = Pair16(a: 5, b: 7)
  let p3 = Pair16(a: 11, b: 13)
  let p4 = Pair16(a: 17, b: 19)
  let p5 = Pair16(a: 23, b: 29)
  println("two={fwd_two_pairs(p1, p2)}")
  println("five={fwd_five_pairs(p1, p2, p3, p4, p5)}")
  println("tup={fwd_tuple_and_small12((4, 9), Small12(x: 6u64, y: 8u32))}")
  println("alias={test_aliasing(1, 2)}")
}
"""


# =============================================================================
# 4. Frameless Tail-Match Direct Dispatch (`br` / `b`)
# =============================================================================
FRAMELESS_DISPATCH_SRC = r"""module frameless_dispatch
@forbid(unsafe)
use std.io (println)

struct Pair16 {
  a: Int
  b: Int
}

enum Op {
  Op0
  Op1
  Op2
  Op3
  Op4
  Op5
  Op6
  Op7
}

@inline(never) fn h0(x: Int) -> Int { x + 11 }
@inline(never) fn h1(x: Int) -> Int { x * 2 + 13 }
@inline(never) fn h2(x: Int) -> Int { x * 3 - 17 }
@inline(never) fn h3(x: Int) -> Int { x * 5 + 19 }
@inline(never) fn h4(x: Int) -> Int { x * 7 - 23 }
@inline(never) fn h5(x: Int) -> Int { x * 11 + 29 }
@inline(never) fn h6(x: Int) -> Int { x * 13 - 31 }
@inline(never) fn h7(x: Int) -> Int { x * 17 + 37 }
@inline(never) fn hdef(x: Int) -> Int { x - 99 }

@inline(never)
fn dispatch_scalar(id: Int, payload: Int) -> Int {
  match id {
    0 { h0(payload) }
    1 { h1(payload) }
    2 { h2(payload) }
    3 { h3(payload) }
    4 { h4(payload) }
    5 { h5(payload) }
    6 { h6(payload) }
    7 { h7(payload) }
    _ { hdef(payload) }
  }
}

@inline(never) fn hp0(p: Pair16) -> Int { p.a + p.b }
@inline(never) fn hp1(p: Pair16) -> Int { p.a - p.b }
@inline(never) fn hp2(p: Pair16) -> Int { p.a * 2 + p.b }
@inline(never) fn hp3(p: Pair16) -> Int { p.a + p.b * 3 }
@inline(never) fn hp4(p: Pair16) -> Int { p.a * 4 - p.b }
@inline(never) fn hp5(p: Pair16) -> Int { p.b * 5 - p.a }
@inline(never) fn hp6(p: Pair16) -> Int { p.a * 7 + p.b * 2 }
@inline(never) fn hp7(p: Pair16) -> Int { p.a * 3 + p.b * 9 }

@inline(never)
fn dispatch_pair16(id: Int, p: Pair16) -> Int {
  match id {
    0 { hp0(p) }
    1 { hp1(p) }
    2 { hp2(p) }
    3 { hp3(p) }
    4 { hp4(p) }
    5 { hp5(p) }
    6 { hp6(p) }
    _ { hp7(p) }
  }
}

@inline(never) fn hb0(a: Int, b: Int) -> Int { a * 10 + b }
@inline(never) fn hb1(a: Int, b: Int) -> Int { a * 10 - b }
@inline(never) fn hb2(a: Int, b: Int) -> Int { a + b * 10 }
@inline(never) fn hb3(a: Int, b: Int) -> Int { a * 3 + b * 7 }

@inline(never)
fn dispatch_enum(op: Op, a: Int, b: Int) -> Int {
  match op {
    .Op0 { hb0(a, b) }
    .Op1 { hb0(b, a) }
    .Op2 { hb1(a, b) }
    .Op3 { hb1(b, a) }
    .Op4 { hb2(a, 77) }
    .Op5 { hb2(88, b) }
    .Op6 { hb3(b, a) }
    .Op7 { hb3(a, b) }
  }
}

@inline(never)
fn dispatch_neg(id: Int, x: Int) -> Int {
  match id {
    -4 { h0(x) }
    -3 { h1(x) }
    -2 { h2(x) }
    -1 { h3(x) }
    0 { h4(x) }
    1 { h5(x) }
    2 { h6(x) }
    _ { hdef(x) }
  }
}

@inline(never)
fn dispatch_u64(id: U64, x: Int) -> Int {
  match id {
    0u64 { h0(x) }
    1u64 { h1(x) }
    2u64 { h2(x) }
    3u64 { h3(x) }
    4u64 { h4(x) }
    5u64 { h5(x) }
    _ { hdef(x) }
  }
}

@inline(never)
fn fwd_swap(a: Int, b: Int) -> Int {
  hb0(b, a)
}

fn main() io -> Unit {
  var s1 = 0
  for i in -2..10 {
    s1 += dispatch_scalar(i, i * 3 + 5)
  }
  var s2 = 0
  for i in -1..9 {
    s2 += dispatch_pair16(i, Pair16(a: i + 10, b: i * 2 + 3))
  }
  let s3 = (dispatch_enum(Op.Op0, 3, 5) + dispatch_enum(Op.Op1, 3, 5) +
            dispatch_enum(Op.Op2, 3, 5) + dispatch_enum(Op.Op3, 3, 5) +
            dispatch_enum(Op.Op4, 3, 5) + dispatch_enum(Op.Op5, 3, 5) +
            dispatch_enum(Op.Op6, 3, 5) + dispatch_enum(Op.Op7, 3, 5))
  var s4 = 0
  for i in -6..5 {
    s4 += dispatch_neg(i, i + 20)
  }
  let s5 = dispatch_u64(0u64, 5) + dispatch_u64(5u64, 5) + dispatch_u64((1u64 << 32u64) | 2u64, 5)
  let s6 = fwd_swap(4, 9)
  println("{s1},{s2},{s3},{s4},{s5},{s6}")
}
"""


# =============================================================================
# 5. Peepholes & Compact Prologue / Large-Frame X16 Page-Anchor Reuse
# =============================================================================
PEEPHOLE_SRC = r"""module peep_test
@forbid(unsafe)
use std.io (println)
use std.rt (to_int)

@inline(never)
fn test_cbz_cbnz(a: Int, b: U64) -> Int {
  var out = 0
  if a == 0 { out += 10 } else { out += 20 }
  if a != 0 { out += 30 } else { out += 40 }
  if b <= 0u64 { out += 50 } else { out += 60 }
  if b > 0u64 { out += 70 } else { out += 80 }
  out
}

@inline(never)
fn test_bitmask_consts(x: U64) -> U64 {
  let a = x & 0x5555555555555555u64
  let b = x | 0x0101010101010101u64
  let c = a ^ 0x0f0f0f0f0f0f0f0fu64
  let d = 0x5555555555555555u64
  (b ^ c) + d
}

@inline(never)
fn leaf_bump(x: Int) -> Int { x * 3 + 1 }

@inline(never)
fn test_callee_save_pairs(a: Int, b: Int, c: Int, d: Int, e: Int, f: Int) -> Int {
  let x1 = leaf_bump(a)
  let x2 = leaf_bump(b)
  let x3 = leaf_bump(c)
  let x4 = leaf_bump(d)
  let x5 = leaf_bump(e)
  let x6 = leaf_bump(f)
  a + b + c + d + e + f + x1 + x2 + x3 + x4 + x5 + x6
}

@inline(never)
fn test_large_frame_x16(n: Int) -> Int {
  var pad: [Int; 48] = [0; 48]
  var v0 = n + 1
  var v1 = n + 2
  var v2 = n + 3
  var v3 = n + 4
  var v4 = n + 5
  var v5 = n + 6
  var v6 = n + 7
  var v7 = n + 8
  var v8 = n + 9
  var v9 = n + 10
  var v10 = n + 11
  var v11 = n + 12
  var v12 = n + 13
  var v13 = n + 14
  pad[0] = v0 + v10
  pad[10] = v1 + v11
  pad[20] = v2 + v12
  pad[30] = v3 + v13
  let t = v0 + v1 + v2 + v3 + v4 + v5 + v6 + v7 + v8 + v9 + v10 + v11 + v12 + v13
  t + pad[0] + pad[10] + pad[20] + pad[30]
}

fn main() io -> Unit {
  println("cbz={test_cbz_cbnz(0, 0u64)},{test_cbz_cbnz(5, 9u64)}")
  println("mask={test_bitmask_consts(0x123456789abcdef0u64)}")
  println("pairs={test_callee_save_pairs(1, 2, 3, 4, 5, 6)}")
  println("lframe={test_large_frame_x16(10)}")
}
"""


# =============================================================================
# 6. Deduplicated Cold Trap Stubs & Exact SWLN Backtrace Line Numbers
# =============================================================================
# Fixed line numbers matter here! We verify exact reported line numbers in stderr.
TRAP_LINE_SRC = """module trap_lines
@forbid(unsafe)
use std.io (println)
use std.env (args)

@inline(never)
fn trigger_trap(mode: Int, a: Int, b: Int, idx: USize) -> Int {
  let arr: [Int; 4] = [10, 20, 30, 40]
  if mode == 1 {
    return (a + b) + (a * 2)
  }
  if mode == 2 {
    return (a / b) + (a + 1) + arr[idx]
  }
  if mode == 3 {
    return a - b
  }
  0
}

fn main() io -> Unit {
  let av = args()
  let m = if av.len() > 1usize {
    let s = av[1usize]
    if s == "ovf1" { 1 }
    else if s == "div2" { 2 }
    else if s == "ovf2" { 3 }
    else if s == "oob2" { 4 }
    else { 5 }
  } else { 0 }
  if m == 1 {
    println("{trigger_trap(1, 9223372036854775800, 100, 0usize)}")
  } else if m == 2 {
    println("{trigger_trap(2, 100, 0, 0usize)}")
  } else if m == 3 {
    println("{trigger_trap(2, 9223372036854775807, 1, 0usize)}")
  } else if m == 4 {
    println("{trigger_trap(2, 100, 2, 9usize)}")
  } else if m == 5 {
    println("{trigger_trap(3, -9223372036854775807 - 1, 1, 0usize)}")
  }
}
"""


# =============================================================================
# 7. A/B Benchmarks (Size + QEMU Timing)
# =============================================================================
BENCH_DISPATCH_SRC = r"""module bench_dispatch
@forbid(unsafe)
use std.io (println)

@inline(never) fn h0(x: Int) -> Int { x + 11 }
@inline(never) fn h1(x: Int) -> Int { x * 2 + 13 }
@inline(never) fn h2(x: Int) -> Int { x * 3 + 17 }
@inline(never) fn h3(x: Int) -> Int { x * 5 + 19 }
@inline(never) fn h4(x: Int) -> Int { x * 7 + 23 }
@inline(never) fn h5(x: Int) -> Int { x * 11 + 29 }
@inline(never) fn h6(x: Int) -> Int { x * 13 + 31 }
@inline(never) fn h7(x: Int) -> Int { x * 17 + 37 }

@inline(never)
fn dispatch(id: Int, payload: Int) -> Int {
  match id {
    0 { h0(payload) }
    1 { h1(payload) }
    2 { h2(payload) }
    3 { h3(payload) }
    4 { h4(payload) }
    5 { h5(payload) }
    6 { h6(payload) }
    _ { h7(payload) }
  }
}

fn main() io -> Unit {
  var acc = 1
  for i in 0..2000000 {
    acc = dispatch(i & 7, acc & 1048575)
  }
  println("{acc}")
}
"""

BENCH_MUTUAL_TCO_SRC = r"""module bench_mutual_tco
@forbid(unsafe)
use std.io (println)

@inline(never)
fn ping(n: Int, a: Int, b: Int) -> Int {
  if n == 0 { return a + b }
  pong(n - 1, b, a + 3)
}

@inline(never)
fn pong(n: Int, a: Int, b: Int) -> Int {
  if n == 0 { return a + b }
  ping(n - 1, b + 5, a)
}

fn main() io -> Unit {
  var acc = 0
  for r in 0..400 {
    acc += ping(4000, r, r + 1)
  }
  println("{acc}")
}
"""

BENCH_COPY16_SRC = r"""module bench_copy16
@forbid(unsafe)
use std.io (println)

struct Pair16 {
  a: Int
  b: Int
}

@inline(never)
fn combine_pairs(p1: Pair16, p2: Pair16) -> Int {
  (p1.a + p1.b) + (p2.a + p2.b)
}

@inline(never)
fn forward_pairs(p1: Pair16, p2: Pair16) -> Int {
  let x = combine_pairs(p1, p2)
  let y = combine_pairs(p2, p1)
  x + y
}

fn main() io -> Unit {
  var acc = 0
  for i in 0..1500000 {
    let p1 = Pair16(a: i & 65535, b: (i + 1) & 65535)
    let p2 = Pair16(a: (i + 2) & 65535, b: acc & 65535)
    acc += forward_pairs(p1, p2)
  }
  println("{acc}")
}
"""


def run_bench_suite(compiler, baseline, qemu, tmpdir):
    print(f"\n=== 6. A/B Benchmarks (baseline={baseline} vs new={compiler}) ===")
    if not os.path.exists(baseline):
        print(f"  [SKIP] baseline {baseline} not found")
        return

    print("  AArch64 --release --strip Binary Sizes:")
    size_targets = [
        ("examples/hello", os.path.join(ROOT, "examples/hello")),
        ("apps/sgrep", os.path.join(ROOT, "apps/sgrep")),
        ("examples/tase-httpd", os.path.join(ROOT, "examples/tase-httpd")),
        ("compiler", os.path.join(ROOT, "compiler")),
    ]
    for label, src in size_targets:
        b_out = os.path.join(tmpdir, f"sz_{label.replace('/', '_')}_base")
        n_out = os.path.join(tmpdir, f"sz_{label.replace('/', '_')}_new")
        rb = run_cmd([baseline, "build", "--no-cache", src, "--target", "aarch64-linux", "--release", "--strip", "-o", b_out], timeout=180)
        rn = run_cmd([compiler, "build", "--no-cache", src, "--target", "aarch64-linux", "--release", "--strip", "-o", n_out], timeout=180)
        if rb.returncode != 0 or rn.returncode != 0:
            check(f"bench size {label}", False, f"base_rc={rb.returncode} new_rc={rn.returncode}")
            continue
        bs, ns = os.path.getsize(b_out), os.path.getsize(n_out)
        diff = ns - bs
        pct = (100.0 * diff / bs) if bs else 0.0
        print(f"    {label:22s}: base={bs:10,d} B  new={ns:10,d} B  delta={diff:+10,d} B ({pct:+.2f}%)")
        if label == "examples/hello":
            check("bench size examples/hello exact 792 B", ns == 792, f"{ns} B")
        else:
            check(f"bench size {label} reduced", ns < bs, f"{diff:+,d} B ({pct:+.2f}%)")

    print("\n  QEMU AArch64 A/B Timing (median of 5 runs):")
    kernels = [
        ("frameless_dispatch_2M", BENCH_DISPATCH_SRC),
        ("mutual_tco_400x4000", BENCH_MUTUAL_TCO_SRC),
        ("copy16_arg_fwd_1.5M", BENCH_COPY16_SRC),
    ]
    for kname, ksrc in kernels:
        sp = os.path.join(tmpdir, f"bench_{kname}.swt")
        with open(sp, "w") as f:
            f.write(ksrc)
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
        print(f"    {kname:24s}: base={mb:7.1f} ms  new={mn:7.1f} ms  speedup={sp_x:5.2f}x")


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

    print(f"=== Campaign 8 Round 1-B AArch64 TCO & Compact Codegen Suite ({args.compiler}) ===")
    with tempfile.TemporaryDirectory(prefix="sweat_c8_r1b_") as td:
        # 1. examples/hello Exact Sizes & Security Invariants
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

        # 2. AArch64 Sibling Tail-Call Optimization & Soundness Negative Tests
        print("\n=== 2. Sibling TCO (500k Mutual Recursion, Parity, Soundness & Objdump) ===")
        tco_bins, tco_outs = build_and_run_matrix(args.compiler, TCO_PARITY_SRC, td, "tco_parity", qemu)
        if "a64_rel" in tco_bins:
            out = tco_outs["a64_rel"]
            check("tco_parity: 0 heap leaks", "LEAK_FREE" in out)
            check("tco_parity: drop order preserved (callee 100 before Guard 200)", "drop=200:100,200" in out)
            check("tco_parity: defer LIFO order preserved (callee 10, defer 30, defer 20)", "defer=20:10,30,20" in out)
            check_elf_security(tco_bins["a64_rel"], "tco_parity_a64")
            for fn, callee in [
                ("even_rec", "odd_rec"),
                ("odd_rec", "even_rec"),
                ("ring_a", "ring_b"),
                ("ring_b", "ring_c"),
                ("ring_c", "ring_a"),
                ("swap_a", "swap_b"),
                ("gpr8_a", "gpr8_b"),
                ("fpr8_a", "fpr8_b"),
                ("unit_a", "unit_b"),
                ("pair_a", "pair_b"),
            ]:
                asm = disasm_fn(objdump, tco_bins["a64_rel"], fn)
                has_b = re.search(rf"\bb\s+[^\n]*<{re.escape(callee)}|b\s+[^\n]*{re.escape(callee)}", asm) is not None
                has_bl = re.search(rf"\bbl\s+[^\n]*{re.escape(callee)}", asm) is not None
                check(f"objdump {fn}: sibling tail-branch `b <{callee}>` (0 bl to callee)", has_b and not has_bl)
            for fn in ("neg_drop_order", "neg_defer_order", "neg_ref_local", "neg_addr_of_buf",
                       "neg_safe_ref_wrapper", "neg_sret_big", "neg_big_arg", "neg_ten_gprs", "neg_ten_fprs"):
                asm = disasm_fn(objdump, tco_bins["a64_rel"], fn)
                has_bl = re.search(r"\bbl\s+", asm) is not None
                check(f"objdump {fn}: unsound TCO rejected (uses `bl`)", has_bl)

        # 500,000-deep mutual tail recursion under QEMU AArch64 (both --release and --release --strip)
        sp500 = os.path.join(td, "tco_500k.swt")
        with open(sp500, "w") as f:
            f.write(TCO_DEEP_500K_SRC)
        for tag, extra in [("rel", []), ("strip", ["--strip"])]:
            bp500 = os.path.join(td, f"tco_500k_{tag}")
            rb = run_cmd([args.compiler, "build", "--no-cache", sp500, "--target", "aarch64-linux", "--release", *extra, "-o", bp500])
            check(f"tco_500k [{tag}] builds", rb.returncode == 0, rb.stderr.strip()[:200])
            if rb.returncode == 0:
                rr = run_cmd([qemu, bp500])
                # Expected: even(500000)=true, odd(500001)=true, ring(500001)=166667*(1+2+3)=1000002,
                # swap(10,20,500000)=10+20+250000*(1+2)=750030, unit(500000)=250000*(1+2)=750000,
                # pair(3,7,500000)=10+250000*(1+2)=750010
                expected = "true,true,1000002,750030,750000,750010"
                check(f"tco_500k [{tag}] O(1) stack 500k mutual TCO under QEMU",
                      rr.returncode == 0 and rr.stdout.strip() == expected,
                      f"rc={rr.returncode} out={rr.stdout.strip()}")

        # 3. Direct 9-16 B Copy Aggregate Call-Arg Loading (`ldp`)
        print("\n=== 3. Direct 9-16 B Copy Aggregate Call-Arg Loading (`ldp`) ===")
        c16_bins, c16_outs = build_and_run_matrix(args.compiler, COPY16_SRC, td, "copy16", qemu)
        if "a64_rel" in c16_bins:
            # Verify aliasing output: p=(1,2) -> bump=(78,90, sum=168), r1=1*1000+2*100+168=1368, r2=78*10+90=870 -> 2238
            check("copy16: aliasing soundness exact value", "alias=2238" in c16_outs["a64_rel"])
            asm_fwd = disasm_fn(objdump, c16_bins["a64_rel"], "fwd_two_pairs")
            has_ldp_x01 = re.search(r"\bldp\s+x0,\s*x1,\s*\[x29", asm_fwd) is not None
            has_ldp_x23 = re.search(r"\bldp\s+x2,\s*x3,\s*\[x29", asm_fwd) is not None
            has_memcpy = re.search(r"\bstp\s+x11,\s*x16,", asm_fwd) is not None
            check("objdump fwd_two_pairs: direct `ldp x0, x1` & `ldp x2, x3` with 0 stack-to-stack memcpy",
                  has_ldp_x01 and has_ldp_x23 and not has_memcpy)

        # 4. Frameless Tail-Match Direct Dispatch (`br` / `b`)
        print("\n=== 4. Frameless Tail-Match Direct Dispatch (`br` / `b`) ===")
        fd_bins, _ = build_and_run_matrix(args.compiler, FRAMELESS_DISPATCH_SRC, td, "frameless_dispatch", qemu)
        if "a64_rel" in fd_bins:
            check_elf_security(fd_bins["a64_rel"], "frameless_dispatch_a64", require_separate_ro=True)
            for fn, need_br in [
                ("dispatch_scalar", True),
                ("dispatch_pair16", True),
                ("dispatch_enum", True),
                ("dispatch_neg", True),
                ("dispatch_u64", True),
                ("fwd_swap", False),
            ]:
                asm = disasm_fn(objdump, fd_bins["a64_rel"], fn)
                no_frame = "stp\tx29, x30" not in asm and "stp x29, x30" not in asm
                no_bl = re.search(r"\bbl\s+", asm) is None
                has_b = re.search(r"\bb\s+0x[0-9a-f]+\s+<", asm) is not None
                has_br = (not need_br) or (re.search(r"\bbr\s+x\d+\b", asm) is not None)
                check(f"objdump {fn}: frameless (0 stp x29/x30, 0 bl, {'br+' if need_br else ''}direct b)",
                      no_frame and no_bl and has_b and has_br)

        # 5. Peepholes & Compact Cold Trap Deduplication (Exact SWLN Line Numbers)
        print("\n=== 5. Compact Cold Trap Deduplication & AArch64 Peepholes ===")
        pp_bins, _ = build_and_run_matrix(args.compiler, PEEPHOLE_SRC, td, "peep_test", qemu)
        if "a64_rel" in pp_bins:
            cbz_asm = disasm_fn(objdump, pp_bins["a64_rel"], "test_cbz_cbnz")
            has_cbz = re.search(r"\bcbz\b", cbz_asm) is not None
            has_cbnz = re.search(r"\bcbnz\b", cbz_asm) is not None
            no_cmp0_beq = re.search(r"cmp\s+x\d+,\s*#0x0\n[^\n]*b\.(eq|ne|ls|hi)", cbz_asm) is None
            check("objdump test_cbz_cbnz: emits cbz & cbnz (0 cmp#0 + b.eq/ne/ls/hi)", has_cbz and has_cbnz and no_cmp0_beq)

            mk_asm = disasm_fn(objdump, pp_bins["a64_rel"], "test_bitmask_consts")
            has_bitmask = (re.search(r"\b(and|orr|eor|mov)\s+x\d+,.*#0x5555555555555555", mk_asm) is not None or
                           re.search(r"\b(and|orr|eor|mov)\s+x\d+,.*#0x101010101010101", mk_asm) is not None)
            check("objdump test_bitmask_consts: single-insn AArch64 logical bitmask immediate", has_bitmask)

            pr_asm = disasm_fn(objdump, pp_bins["a64_rel"], "test_callee_save_pairs")
            has_pair_save = re.search(r"\bstp\s+x19,\s*x20,", pr_asm) is not None
            has_pair_rest = re.search(r"\bldp\s+x19,\s*x20,", pr_asm) is not None
            check("objdump test_callee_save_pairs: paired stp/ldp callee-saved regs", has_pair_save and has_pair_rest)

            lf_asm = disasm_fn(objdump, pp_bins["a64_rel"], "test_large_frame_x16")
            page_subs = len(re.findall(r"sub\s+x16,\s*x29,\s*#0x1,\s*lsl\s*#12", lf_asm))
            x16_mem = len(re.findall(r"\b(ldr|str)\s+[xw]\d+,\s*\[x16,", lf_asm))
            check("objdump test_large_frame_x16: X16 4KiB page-anchor reused across accesses",
                  page_subs >= 1 and x16_mem > page_subs, f"page_subs={page_subs} x16_mem={x16_mem}")

        # Exact SWLN panic line numbers on deduplicated & same-line multi-kind trap stubs
        tl_sp = os.path.join(td, "trap_lines.swt")
        with open(tl_sp, "w") as f:
            f.write(TRAP_LINE_SRC)
        # Verify exact source line numbers dynamically so the check is self-documenting
        tl_lines = TRAP_LINE_SRC.splitlines()
        ln_ovf1 = next(i + 1 for i, l in enumerate(tl_lines) if "(a + b) + (a * 2)" in l)
        ln_multi = next(i + 1 for i, l in enumerate(tl_lines) if "(a / b) + (a + 1) + arr[idx]" in l)
        ln_ovf3 = next(i + 1 for i, l in enumerate(tl_lines) if "return a - b" in l)

        for tag, extra in [("rel", []), ("strip", ["--strip"])]:
            tl_bin = os.path.join(td, f"trap_lines_{tag}")
            rb = run_cmd([args.compiler, "build", "--no-cache", tl_sp, "--target", "aarch64-linux", "--release", *extra, "-o", tl_bin])
            check(f"trap_lines [{tag}] builds", rb.returncode == 0, rb.stderr.strip()[:200])
            if rb.returncode != 0:
                continue
            cases = [
                ("ovf1", "overflow", ln_ovf1),
                ("div2", "division by zero", ln_multi),
                ("ovf2", "overflow", ln_multi),
                ("oob2", "out of bounds", ln_multi),
                ("ovf3", "overflow", ln_ovf3),
            ]
            for arg, reason, want_ln in cases:
                rr = run_cmd([qemu, tl_bin, arg])
                combined = rr.stdout + rr.stderr
                ok_rc = rr.returncode != 0
                ok_reason = reason in combined.lower()
                ok_line = f":{want_ln}" in combined
                check(f"trap_lines [{tag}] {arg}: rc!=0, reason='{reason}', exact line :{want_ln}",
                      ok_rc and ok_reason and ok_line,
                      combined.strip().replace("\n", " | ")[:160])

        # 6. Optional A/B Benchmarks
        if args.bench:
            run_bench_suite(args.compiler, args.baseline, qemu, td)

    print(f"\nCampaign 8 Round 1-B summary: {passed} passed, {failed} failed")
    sys.exit(0 if failed == 0 else 1)


if __name__ == "__main__":
    main()
