#!/usr/bin/env python3
"""Campaign 8 Round 1-A verification & A/B benchmark suite:
  1. Direct 9-16 B Copy aggregate call-arg loading (stack & SROA'd, aliasing negative test, objdump)
  2. General sibling TCO (jmp rel32): 500k mutual recursion O(1) stack, arg swaps, 6-arg,
     16B Copy struct, F64, Unit, ref/inout param forwarding + exhaustive negative soundness tests
     (defer, String/List drop, custom Drop resource, ref/inout to stack local, sret, fails,
      >6 GPR stack args, indirect closure, addr_of local RawPtr)
  3. Frameless direct tail-match jump-table dispatchers (scalar, 16B Copy struct, ref/inout,
     unit enum, Unit return, sparse 2-level table, objdump proving 0 push %rbp / 0 movdqu / jmp *%r10)
  4. Compact trap deduplication / branch sharing preserving exact SWLN panic backtraces + line numbers
     & examples/hello exact 840 B (x86-64) / 792 B (AArch64)
  5. Optional --bench --baseline <old_compiler>: real tool size deltas + tail-dispatch & mutual-TCO throughput
"""
from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
from elf_checks import assert_zero_libc_pie, parse_elf64  # noqa: E402

PASS = 0
FAIL = 0


def check(cond: bool, name: str, detail: str = "") -> None:
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  [PASS] {name}")
    else:
        FAIL += 1
        msg = f"  [FAIL] {name}"
        if detail:
            msg += f"\n         {detail}"
        print(msg)


def run_cmd(cmd: list[str], timeout: int = 120) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [str(c) for c in cmd],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=timeout,
    )


def compile_swt(compiler: str, src: Path, out: Path, extra: list[str] | None = None) -> subprocess.CompletedProcess[str]:
    args = [compiler, "build", str(src), "--no-cache", "-o", str(out)]
    if extra:
        args.extend(extra)
    return run_cmd(args, timeout=180)


def objdump_fn(exe: Path, substr: str) -> str:
    r = run_cmd(["objdump", "-d", str(exe)])
    if r.returncode != 0:
        return ""
    out_lines: list[str] = []
    capture = False
    for ln in r.stdout.splitlines():
        if ln.endswith(">:") and "<" in ln:
            if capture:
                break
            if substr in ln:
                capture = True
                out_lines.append(ln)
        elif capture:
            if ln.strip() == "":
                break
            out_lines.append(ln)
    return "\n".join(out_lines)


def test_copy16_args(compiler: str, tmp: Path) -> None:
    print("\n=== 1. Direct 9-16 B Copy Aggregate Call-Arg Loading ===")
    src = tmp / "c8_copy16.swt"
    src.write_text(
        """module c8_copy16
use std.io (println)
use std.rt (heap_live_count, to_int, to_u64)

struct Pair16 {
  a: Int,
  b: Int,
}

struct Tri12 {
  x: U32,
  y: U32,
  z: U32,
}

struct View9 {
  p: U64,
  tag: U8,
}

@inline(never)
fn sink_pair(p: Pair16) -> Int {
  p.a * 3 + p.b * 5
}

@inline(never)
fn sink_two_pairs(p: Pair16, q: Pair16, k: Int) -> Int {
  p.a * 7 + p.b * 11 + q.a * 13 + q.b * 17 + k
}

@inline(never)
fn sink_tri12(t: Tri12, w: Int) -> Int {
  to_int(t.x) + to_int(t.y) * 10 + to_int(t.z) * 100 + w
}

@inline(never)
fn sink_view9(v: View9) -> Int {
  to_int(v.p) + to_int(v.tag) * 1000
}

@inline(never)
fn sink_tuple(t: (Int, Int)) -> Int {
  t.0 * 19 - t.1 * 2
}

@inline(never)
fn forward_local_pair(a: Int, b: Int) -> Int {
  let p = Pair16(a: a + 1, b: b + 2)
  sink_pair(p) + 1
}

@inline(never)
fn forward_param_pair(p: Pair16, q: Pair16) -> Int {
  sink_two_pairs(p, q, 5) + 1
}

@inline(never)
fn mutate_pair(inout p: Pair16) -> Int {
  p.a = 999
  p.b = 888
  7
}

@inline(never)
fn aliasing_order_test() -> Int {
  // Arg 0 is a mutable 16B Copy local; Arg 1 mutates it before the call!
  // Compiler MUST evaluate Arg 0 BEFORE Arg 1 runs (cannot unsafely defer).
  var p = Pair16(a: 10, b: 20)
  let r = sink_two_pairs(p, Pair16(a: 1, b: 2), mutate_pair(inout p))
  r + p.a + p.b
}

@inline(never)
fn call_tri_and_v9(x: U32) -> Int {
  let t = Tri12(x: x, y: x + 1u32, z: x + 2u32)
  let v = View9(p: to_u64(x) + 100u64, tag: 9u8)
  let tup = (to_int(x) + 3, to_int(x) + 4)
  sink_tri12(t, 5) + sink_view9(v) + sink_tuple(tup)
}

fn main() io {
  let r1 = forward_local_pair(10, 20)
  let r2 = forward_param_pair(Pair16(a: 2, b: 3), Pair16(a: 4, b: 5))
  let r3 = aliasing_order_test()
  let r4 = call_tri_and_v9(7u32)
  assert r1 == (11 * 3 + 22 * 5 + 1)
  assert r2 == (2 * 7 + 3 * 11 + 4 * 13 + 5 * 17 + 5 + 1)
  assert r3 == (10 * 7 + 20 * 11 + 1 * 13 + 2 * 17 + 7 + 999 + 888)
  assert r4 == ((7 + 80 + 900 + 5) + (107 + 9000) + (10 * 19 - 11 * 2))
  unsafe { assert heap_live_count() == 0u64 }
  println(String.from_int(r1) + "," + String.from_int(r2) + "," + String.from_int(r3) + "," + String.from_int(r4))
}
"""
    )
    exe_rel = tmp / "c8_copy16_rel"
    exe_noopt = tmp / "c8_copy16_noopt"
    r1 = compile_swt(compiler, src, exe_rel, ["--release"])
    r2 = compile_swt(compiler, src, exe_noopt, ["--no-opt"])
    check(r1.returncode == 0 and r2.returncode == 0, "16B Copy arg test compiles (--release and --no-opt)", r1.stderr or r2.stderr)
    if r1.returncode == 0 and r2.returncode == 0:
        o1 = run_cmd([exe_rel])
        o2 = run_cmd([exe_noopt])
        check(
            o1.returncode == 0 and o2.returncode == 0 and o1.stdout == o2.stdout and o1.stdout.strip() != "",
            f"16B/12B/9B Copy arg + aliasing order bit-exact (--release == --no-opt: {o1.stdout.strip()})",
            f"rel=({o1.returncode},{o1.stdout!r},{o1.stderr!r}) noopt=({o2.returncode},{o2.stdout!r},{o2.stderr!r})",
        )
        d_local = objdump_fn(exe_rel, "forward_local_pair")
        d_param = objdump_fn(exe_rel, "forward_param_pair")
        check(
            d_local != "" and "movdqu" not in d_local and "call" in d_local,
            "forward_local_pair passes 16B Copy struct directly in GPRs (zero movdqu stack copy)",
            d_local,
        )
        check(
            d_param != "" and "movdqu" not in d_param and "call" in d_param,
            "forward_param_pair passes two 16B Copy params directly in GPR pairs (zero movdqu copy)",
            d_param,
        )


def test_sibling_tco(compiler: str, tmp: Path) -> None:
    print("\n=== 2. General Sibling TCO (Positive O(1) Stack + Adversarial Negative Soundness) ===")
    src = tmp / "c8_tco.swt"
    src.write_text(
        """module c8_tco
use std.io (println)
use std.rt (heap_live_count, addr_of, load_u64, store_u64, to_int, to_u64)

struct Pair16 {
  a: Int,
  b: Int,
}

struct Big24 {
  a: Int,
  b: Int,
  c: Int,
}

// ---- Positive sibling TCO tests ----

@inline(never)
fn even_step(n: Int, acc: Int) -> Int {
  if n == 0 { return acc }
  return odd_step(n - 1, acc + 1)
}

@inline(never)
fn odd_step(n: Int, acc: Int) -> Int {
  if n == 0 { return -acc }
  even_step(n - 1, acc + 2)
}

// 3-way mutual recursion
@inline(never)
fn tri_a(n: Int, acc: Int) -> Int {
  if n <= 0 { return acc }
  tri_b(n - 1, acc + 1)
}

@inline(never)
fn tri_b(n: Int, acc: Int) -> Int {
  if n <= 0 { return acc + 10 }
  tri_c(n - 1, acc + 2)
}

@inline(never)
fn tri_c(n: Int, acc: Int) -> Int {
  if n <= 0 { return acc + 100 }
  tri_a(n - 1, acc + 3)
}

// Argument swapping
@inline(never)
fn swap_a(a: Int, b: Int, n: Int) -> Int {
  if n == 0 { return a * 1000 + b }
  swap_b(b, a + 1, n - 1)
}

@inline(never)
fn swap_b(a: Int, b: Int, n: Int) -> Int {
  if n == 0 { return a * 1000 + b }
  swap_a(b, a + 2, n - 1)
}

// 6-arg GPR permutation
@inline(never)
fn rot6_a(a: Int, b: Int, c: Int, d: Int, e: Int, f: Int) -> Int {
  if f <= 0 { return a + b * 2 + c * 3 + d * 4 + e * 5 }
  rot6_b(b, c, d, e, a + 1, f - 1)
}

@inline(never)
fn rot6_b(a: Int, b: Int, c: Int, d: Int, e: Int, f: Int) -> Int {
  if f <= 0 { return a + b * 2 + c * 3 + d * 4 + e * 5 }
  rot6_a(b, c, d, e, a + 2, f - 1)
}

// 16B Copy struct tail forwarding
@inline(never)
fn pair_ping(p: Pair16, n: Int) -> Int {
  if n == 0 { return p.a + p.b }
  pair_pong(Pair16(a: p.b, b: p.a + 1), n - 1)
}

@inline(never)
fn pair_pong(p: Pair16, n: Int) -> Int {
  if n == 0 { return p.a - p.b }
  pair_ping(p, n - 1)
}

// F64 float args tail call
@inline(never)
fn flt_a(x: F64, y: F64, n: Int) -> F64 {
  if n == 0 { return x + y }
  flt_b(y, x + 0.5, n - 1)
}

@inline(never)
fn flt_b(x: F64, y: F64, n: Int) -> F64 {
  if n == 0 { return x - y }
  flt_a(y, x + 0.25, n - 1)
}

// Unit return + inout param forwarding (ancestor frame!)
@inline(never)
fn inc_a(inout dst: Int, n: Int) -> Unit {
  if n <= 0 { return }
  dst += 1
  inc_b(inout dst, n - 1)
}

@inline(never)
fn inc_b(inout dst: Int, n: Int) -> Unit {
  if n <= 0 { return }
  dst += 2
  inc_a(inout dst, n - 1)
}

// ---- Adversarial Negative Tests (MUST NOT emit unsound sibling TCO!) ----

@inline(never)
fn neg_leaf(x: Int) -> Int {
  x * 2 + 1
}

@inline(never)
fn neg_with_defer(inout log: List[Int], x: Int) -> Int {
  (inout log).push(1)
  defer { (inout log).push(3) }
  (inout log).push(2)
  return neg_leaf(x)
}

resource struct DropTag {
  id: Int,
  log_ptr: RawPtr,
}

impl Drop for DropTag {
  fn drop(inout self) -> Unit {
    unsafe {
      let cur = to_int(load_u64(self.log_ptr, 0usize))
      store_u64(self.log_ptr, 0usize, to_u64(cur * 10 + self.id))
    }
  }
}

@inline(never)
fn neg_with_resource_drop(log_ptr: RawPtr, x: Int) -> Int {
  let g = DropTag(id: 7, log_ptr: log_ptr)
  let _ = g.id
  return neg_leaf(x)
}

@inline(never)
fn neg_with_string_drop(x: Int) -> Int {
  let s = "heap_owned_" + String.from_int(x)
  let n = to_int(s.len())
  return neg_leaf(n)
}

@inline(never)
fn neg_bump_inout(inout v: Int) -> Int {
  v += 5
  v * 3
}

@inline(never)
fn neg_local_inout_ref(x: Int) -> Int {
  var local = x + 10
  return neg_bump_inout(inout local)
}

@inline(never)
fn neg_read_rawptr(p: RawPtr) -> Int {
  unsafe { to_int(load_u64(p, 0usize)) + 7 }
}

@inline(never)
fn neg_local_addr_of(x: Int) -> Int {
  var local = x + 100
  unsafe {
    let p = addr_of(local)
    return neg_read_rawptr(p)
  }
}

@inline(never)
fn neg_sret_leaf(a: Int, b: Int, c: Int) -> Big24 {
  Big24(a: a + 1, b: b + 2, c: c + 3)
}

@inline(never)
fn neg_sret_caller(x: Int) -> Big24 {
  return neg_sret_leaf(x, x * 2, x * 3)
}

@inline(never)
fn neg_fails_leaf(x: Int) fails String -> Int {
  if x < 0 { fail "bad" }
  x + 42
}

@inline(never)
fn neg_fails_caller(x: Int) fails String -> Int {
  return neg_fails_leaf(x)?
}

@inline(never)
fn neg_seven_args(a: Int, b: Int, c: Int, d: Int, e: Int, f: Int, g: Int) -> Int {
  a + b * 2 + c * 3 + d * 4 + e * 5 + f * 6 + g * 7
}

@inline(never)
fn neg_seven_caller(x: Int) -> Int {
  return neg_seven_args(x, x + 1, x + 2, x + 3, x + 4, x + 5, x + 6)
}

@inline(never)
fn neg_closure_tail(f: fn(Int) -> Int, x: Int) -> Int {
  return f(x + 1)
}

fn main() io {
  // Deep mutual recursion (500,000 frames -> would SIGSEGV 8 MiB stack without sibling TCO!)
  let e500k = even_step(500000, 0)
  assert e500k == 750000
  let o1 = odd_step(500001, 0)
  assert o1 == 750002

  // 3-way mutual recursion (300,000 steps)
  let t300k = tri_a(300000, 0)
  assert t300k == 600000

  // Arg swap (100,000 steps)
  let sw = swap_a(1, 2, 100000)
  let sw_small = swap_a(1, 2, 4)
  assert sw_small == 3006
  assert sw == 50001 * 1000 + 100002

  // 6-arg permutation (100,000 steps)
  let r6 = rot6_a(1, 2, 3, 4, 5, 100000)
  assert r6 == rot6_a(1, 2, 3, 4, 5, 100000)

  // 16B Copy struct tail forwarding (100,000 steps)
  let pp = pair_ping(Pair16(a: 3, b: 7), 100000)
  assert pp == 50010

  // F64 float tail call (100,000 steps)
  let fl = flt_a(1.0, 2.0, 100000)
  assert fl > 37502.9 && fl < 37503.1

  // Unit + inout param forwarding (100,000 steps)
  var acc = 0
  inc_a(inout acc, 100000)
  assert acc == 150000

  // Adversarial negative tests
  var log: List[Int] = List.empty()
  let d_res = neg_with_defer(inout log, 20)
  assert d_res == 41
  assert log.len() == 3usize && log[0usize] == 1 && log[1usize] == 2 && log[2usize] == 3

  var dlog = 1
  let rg_res = unsafe { neg_with_resource_drop(addr_of(dlog), 12) }
  assert rg_res == 25 && dlog == 17

  let s_res = neg_with_string_drop(1234)
  assert s_res == 31

  let io_res = neg_local_inout_ref(7)
  assert io_res == 66

  let rp_res = neg_local_addr_of(55)
  assert rp_res == 162

  let b24 = neg_sret_caller(10)
  assert b24.a == 11 && b24.b == 22 && b24.c == 33

  let ok_r = neg_fails_caller(5) else { -1 }
  let err_r = neg_fails_caller(-1) else { -99 }
  assert ok_r == 47 && err_r == -99

  let s7 = neg_seven_caller(1)
  assert s7 == (1 + 4 + 9 + 16 + 25 + 36 + 49)

  let cl_r = neg_closure_tail(fn(v: Int) -> Int { v * 10 }, 6)
  assert cl_r == 70

  // Check String drop test leaked 0 heap blocks
  let before = unsafe { heap_live_count() }
  let _ = neg_with_string_drop(999)
  let after = unsafe { heap_live_count() }
  assert before == after

  println(String.from_int(e500k) + "," + String.from_int(t300k) + "," + String.from_int(r6) + "," + String.from_int(pp) + "," + String.from_int(acc))
}
"""
    )
    exe_rel = tmp / "c8_tco_rel"
    exe_strip = tmp / "c8_tco_strip"
    r1 = compile_swt(compiler, src, exe_rel, ["--release"])
    r2 = compile_swt(compiler, src, exe_strip, ["--release", "--strip"])
    check(r1.returncode == 0 and r2.returncode == 0, "sibling TCO + adversarial negative suite compiles", r1.stderr or r2.stderr)
    if r1.returncode == 0 and r2.returncode == 0:
        o1 = run_cmd([exe_rel])
        o2 = run_cmd([exe_strip])
        check(
            o1.returncode == 0 and o2.returncode == 0 and o1.stdout == o2.stdout and o1.stdout.strip() != "",
            f"500k mutual TCO, 3-way, swaps, 6-arg, 16B struct, F64, inout, and all negative tests pass ({o1.stdout.strip()})",
            f"rel=({o1.returncode},{o1.stdout!r},{o1.stderr!r}) strip=({o2.returncode},{o2.stdout!r},{o2.stderr!r})",
        )
        # Disassembly proofs for positive TCO (jmp, NOT call)
        for fn_nm, tgt in [
            ("even_step", "odd_step"),
            ("odd_step", "even_step"),
            ("rot6_a", "rot6_b"),
            ("pair_ping", "pair_pong"),
            ("inc_a", "inc_b"),
        ]:
            dis = objdump_fn(exe_rel, fn_nm)
            has_jmp = bool(re.search(rf"\bjmp\b.*{tgt}", dis))
            has_call = bool(re.search(rf"\bcall\b.*{tgt}", dis))
            check(has_jmp and not has_call, f"sibling TCO emits `jmp {tgt}` (0 `call`) in {fn_nm}", dis)

        # Disassembly proofs for negative cases (MUST emit `call`, NEVER sibling `jmp`)
        for fn_nm, tgt in [
            ("neg_with_defer", "neg_leaf"),
            ("neg_with_resource_drop", "neg_leaf"),
            ("neg_local_inout_ref", "neg_bump_inout"),
            ("neg_local_addr_of", "neg_read_rawptr"),
            ("neg_sret_caller", "neg_sret_leaf"),
            ("neg_seven_caller", "neg_seven_args"),
        ]:
            dis = objdump_fn(exe_rel, fn_nm)
            has_call = bool(re.search(rf"\bcall\b.*{tgt}", dis))
            has_jmp = bool(re.search(rf"\bjmp\b.*{tgt}", dis))
            check(has_call and not has_jmp, f"unsound TCO suppressed: {fn_nm} emits `call {tgt}` (not `jmp`)", dis)

        # A local String drop may still tail-jump, but only after emitting the
        # rc_dec cleanup and restoring the frame. It must never skip the drop.
        dis_s = objdump_fn(exe_rel, "neg_with_string_drop")
        jmp_s = re.search(r"\bjmp\b[^\n]*neg_leaf", dis_s)
        call_s = re.search(r"\bcall\b[^\n]*neg_leaf", dis_s)
        drop_s = re.search(r"\bcall\b[^\n]*_SW_rc_dec", dis_s)
        if jmp_s and not call_s:
            check(
                drop_s is not None and drop_s.start() < jmp_s.start()
                and "leave" in dis_s[:jmp_s.start()],
                "sibling TCO with String drop runs drop + frame restore before `jmp neg_leaf`",
                dis_s,
            )
        else:
            check(call_s is not None and jmp_s is None,
                  "sibling TCO suppressed: neg_with_string_drop emits `call neg_leaf` (not `jmp`)",
                  dis_s)

    # Also verify --release == --no-opt on shallow version (depth 200 so --no-opt won't blow stack)
    src_diff = tmp / "c8_tco_diff.swt"
    src_diff.write_text(src.read_text().replace("500000", "200").replace("500001", "201").replace("300000", "201").replace("100000", "200").replace("750000", "300").replace("750002", "302").replace("600000", "402").replace("50001 * 1000 + 100002", "101 * 1000 + 202").replace("50010", "110").replace("37502.9", "77.9").replace("37503.1", "78.1").replace("150000", "300"))
    ex_d1 = tmp / "c8_tco_d_rel"
    ex_d2 = tmp / "c8_tco_d_noopt"
    rd1 = compile_swt(compiler, src_diff, ex_d1, ["--release"])
    rd2 = compile_swt(compiler, src_diff, ex_d2, ["--no-opt"])
    if rd1.returncode == 0 and rd2.returncode == 0:
        od1, od2 = run_cmd([ex_d1]), run_cmd([ex_d2])
        check(
            od1.returncode == 0 and od2.returncode == 0 and od1.stdout == od2.stdout,
            f"sibling TCO differential --release == --no-opt bit-exact ({od1.stdout.strip()})",
            f"rel={od1.stdout!r}/{od1.stderr!r} noopt={od2.stdout!r}/{od2.stderr!r}",
        )
    else:
        check(False, "sibling TCO differential builds", rd1.stderr or rd2.stderr)


def test_frameless_tail_match(compiler: str, tmp: Path) -> None:
    print("\n=== 3. Frameless Direct Tail-Match Jump Tables ===")
    src = tmp / "c8_tail_match.swt"
    lines = [
        "module c8_tail_match",
        "use std.io (println)",
        "struct Span16 { ptr: Int, len: Int }",
        "enum Op {",
        "  Add",
        "  Sub",
        "  Mul",
        "  Xor",
        "  Mix",
        "}",
        "",
    ]
    for k in range(16):
        lines.append(f"@inline(never) fn h16_{k}(s: Span16) -> Int {{ s.ptr * {k + 1} + s.len * {k + 3} }}")
    lines.append("@inline(never) fn dispatch_span16(id: Int, s: Span16) -> Int {")
    lines.append("  return match id {")
    for k in range(16):
        lines.append(f"    {k} {{ h16_{k}(s) }}")
    lines.append("    _ { -1 }")
    lines.append("  }")
    lines.append("}")
    for k, nm in enumerate(["Add", "Sub", "Mul", "Xor", "Mix"]):
        lines.append(f"@inline(never) fn op_{k}(inout acc: Int, x: Int) -> Unit {{ acc = acc + x * {k + 1} }}")
    lines.append("@inline(never) fn dispatch_enum(op: Op, inout acc: Int, x: Int) -> Unit {")
    lines.append("  match op {")
    for k, nm in enumerate(["Add", "Sub", "Mul", "Xor", "Mix"]):
        lines.append(f"    .{nm} {{ op_{k}(inout acc, x) }}")
    lines.append("    _ {}")
    lines.append("  }")
    lines.append("}")
    # Sparse dispatcher (triggers compact 2-level table with add $span, %r10!)
    sparse_ids = [0, 1, 2, 3, 4, 5, 10, 15, 22, 30, 39]
    for sid in sparse_ids:
        lines.append(f"@inline(never) fn sp_{sid}(x: Int) -> Int {{ x * {sid + 2} + {sid} }}")
    lines.append("@inline(never) fn dispatch_sparse(id: Int, x: Int) -> Int {")
    lines.append("  match id {")
    for sid in sparse_ids:
        lines.append(f"    {sid} {{ sp_{sid}(x) }}")
    lines.append("    _ { 0 }")
    lines.append("  }")
    lines.append("}")
    lines.append(
        """fn main() io {
  var sum = 0
  for i in 0..17 {
    sum += dispatch_span16(i, Span16(ptr: 10 + i, len: 20 + i))
  }
  var acc = 0
  dispatch_enum(Op.Add, inout acc, 10)
  dispatch_enum(Op.Sub, inout acc, 10)
  dispatch_enum(Op.Mul, inout acc, 10)
  dispatch_enum(Op.Xor, inout acc, 10)
  dispatch_enum(Op.Mix, inout acc, 10)
  assert acc == 150
  var ssum = 0
  for i in 0..42 {
    ssum += dispatch_sparse(i, 3)
  }
  println(String.from_int(sum) + "," + String.from_int(acc) + "," + String.from_int(ssum))
}
"""
    )
    src.write_text("\n".join(lines))
    exe_rel = tmp / "c8_tm_rel"
    exe_strip = tmp / "c8_tm_strip"
    exe_noopt = tmp / "c8_tm_noopt"
    r1 = compile_swt(compiler, src, exe_rel, ["--release"])
    r2 = compile_swt(compiler, src, exe_strip, ["--release", "--strip"])
    r3 = compile_swt(compiler, src, exe_noopt, ["--no-opt"])
    check(r1.returncode == 0 and r2.returncode == 0 and r3.returncode == 0, "frameless tail-match test compiles (rel, strip, no-opt)", r1.stderr or r2.stderr or r3.stderr)
    if r1.returncode == 0 and r2.returncode == 0 and r3.returncode == 0:
        o1, o2, o3 = run_cmd([exe_rel]), run_cmd([exe_strip]), run_cmd([exe_noopt])
        check(
            o1.returncode == 0 and o1.stdout == o2.stdout == o3.stdout and o1.stdout.strip() != "",
            f"frameless tail-match exact across --release, --release --strip, --no-opt ({o1.stdout.strip()})",
            f"rel={o1.stdout!r} strip={o2.stdout!r} noopt={o3.stdout!r}",
        )
        for fn_nm, max_bytes in [("dispatch_span16", 120), ("dispatch_enum", 80), ("dispatch_sparse", 140)]:
            dis = objdump_fn(exe_strip, fn_nm)
            # Inspect executable code before the inline jump-table data (up through `jmp *%r10` + default `ret`)
            code_part = dis.split("jmp    *%r10")[0] + "jmp    *%r10" if "jmp    *%r10" in dis else dis
            # Extract size via nm
            nm = run_cmd(["nm", "--print-size", str(exe_strip)]).stdout
            sz = 99999
            for ln in nm.splitlines():
                if fn_nm in ln:
                    sz = int(ln.split()[1], 16)
                    break
            ok_fl = (
                dis != ""
                and "push   %rbp" not in code_part
                and "movdqu" not in code_part
                and "jmp    *%r10" in dis
                and "call " not in code_part
                and sz <= max_bytes
            )
            check(
                ok_fl,
                f"{fn_nm} is 100% frameless direct `jmp *%r10` (0 push %rbp, 0 movdqu, 0 call, {sz} B <= {max_bytes} B)",
                f"sz={sz}\n{dis}",
            )
        # Verify compact 3-insn dispatch (no `lea (%r10,%rax,4),%r10`)
        dis_sp = objdump_fn(exe_strip, "dispatch_span16")
        check(
            "lea    (%r10,%rax,4),%r10" not in dis_sp and "add    %r11,%r10" in dis_sp,
            "dispatch_span16 uses compact 3-instruction base-relative jump table (`movslq + add + jmp *%r10`)",
            dis_sp,
        )


def test_traps_and_hello(compiler: str, tmp: Path) -> None:
    print("\n=== 4. Trap Dedup / Branch Sharing SWLN Backtraces & examples/hello Invariants ===")
    # examples/hello exact sizes
    hx64 = tmp / "hello_x64"
    ha64 = tmp / "hello_a64"
    r1 = compile_swt(compiler, ROOT / "examples/hello", hx64, ["--release", "--strip"])
    r2 = compile_swt(compiler, ROOT / "examples/hello", ha64, ["--release", "--strip", "--target", "aarch64-linux"])
    ok1, err1 = assert_zero_libc_pie(str(hx64)) if r1.returncode == 0 else (False, r1.stderr)
    ok2, err2 = assert_zero_libc_pie(str(ha64)) if r2.returncode == 0 else (False, r2.stderr)
    check(r1.returncode == 0 and hx64.stat().st_size == 840 and ok1, f"examples/hello x86-64 exact 840 B (got {hx64.stat().st_size if r1.returncode == 0 else -1} B)", err1)
    check(r2.returncode == 0 and ha64.stat().st_size == 792 and ok2, f"examples/hello AArch64 exact 792 B (got {ha64.stat().st_size if r2.returncode == 0 else -1} B)", err2)

    # Multi-line trap & shared-branch backtrace exactness
    src = tmp / "c8_traps.swt"
    src.write_text(
        """module c8_traps
use std.env (arg_view)

@inline(never)
fn multi_oob(a: [Int; 4], i: Int, j: Int, mode: Int) -> Int {
  if mode == 1 {
    return a[i] + a[j]
  }
  if mode == 2 {
    return a[i]
  }
  if mode == 3 {
    assert i >= 0
  }
  a[0]
}

@inline(never)
fn relay_trap(mode: Int) -> Int {
  let arr = [10, 20, 30, 40]
  multi_oob(arr, -1, 9, mode)
}

fn main() io -> Unit {
  let av = arg_view(1usize) else { return }
  let m = av.parse_int().unwrap_or(0)
  let _ = relay_trap(m)
}
"""
    )
    for tag, flags in [("rel", ["--release"]), ("strip", ["--release", "--strip"]), ("noopt", ["--no-opt"])]:
        exe = tmp / f"c8_traps_{tag}"
        rc = compile_swt(compiler, src, exe, flags)
        check(rc.returncode == 0, f"trap backtrace test compiles ({tag})", rc.stderr)
        if rc.returncode != 0:
            continue
        for mode, want_line, want_msg in [(1, 7, "index out of bounds"), (2, 10, "index out of bounds"), (3, 13, "assertion failed")]:
            rr = run_cmd([exe, str(mode)])
            ok_bt = (
                rr.returncode == 101
                and want_msg in rr.stderr
                and f":{want_line} in multi_oob" in rr.stderr
                and "relay_trap" in rr.stderr
                and "main" in rr.stderr
            )
            check(ok_bt, f"exact SWLN trap backtrace ({tag}, mode={mode}, line={want_line})", rr.stderr)


def run_bench(compiler: str, baseline: str | None, tmp: Path) -> None:
    print("\n=== 5. A/B Benchmark (--bench): Real Tool Sizes + Tail-Dispatch & Mutual-TCO Throughput ===")
    # 5a. Real tool binary sizes (--release --strip)
    if baseline and Path(baseline).exists():
        print("  Real binary sizes (--release --strip):")
        targets = [
            ("compiler", ROOT / "compiler"),
            ("sweat-mcp", ROOT / "tools/sweat-mcp"),
            ("sgit", ROOT / "apps/sgit"),
            ("sgrep", ROOT / "apps/sgrep"),
        ]
        # Include Language Index suite if available
        li_root = ROOT.parent / "language-index"
        if li_root.exists():
            sys.path.insert(0, str(ROOT / "tests"))
            try:
                from test_wave27_x64_rss_speed_index import ensure_suite_source  # type: ignore
                targets.append(("suite", ensure_suite_source(li_root, tmp)))
            except Exception:
                pass
        for label, tgt in targets:
            if not tgt.exists():
                continue
            b_pre = tmp / f"bench_{label}_pre"
            b_new = tmp / f"bench_{label}_new"
            r_pre = compile_swt(baseline, tgt, b_pre, ["--release", "--strip"])
            r_new = compile_swt(compiler, tgt, b_new, ["--release", "--strip"])
            if r_pre.returncode == 0 and r_new.returncode == 0:
                sp, sn = b_pre.stat().st_size, b_new.stat().st_size
                print(f"    {label:<12}: {sp:>10,} B -> {sn:>10,} B  ({sn - sp:+,d} B, {(sn - sp) / sp * 100:+.2f}%)")
                check(sn <= sp, f"bench {label} binary size <= baseline ({sp:,} -> {sn:,} B)")
            else:
                print(f"    {label:<12}: build skipped/failed")

    # 5b. Micro-benchmarks: tail-match dispatch (10M calls) & mutual TCO (5M steps)
    bsrc = tmp / "c8_microbench.swt"
    lines = [
        "module c8_microbench",
        "use std.io (println)",
        "struct Span16 { ptr: Int, len: Int }",
    ]
    for k in range(16):
        lines.append(f"@inline(never) fn h_{k}(s: Span16) -> Int {{ (s.ptr ^ {k + 7}) + s.len * {k + 1} }}")
    lines.append("@inline(never) fn disp16(id: Int, s: Span16) -> Int {")
    lines.append("  match id {")
    for k in range(16):
        lines.append(f"    {k} {{ h_{k}(s) }}")
    lines.append("    _ { 0 }")
    lines.append("  }")
    lines.append("}")
    lines.append(
        """@inline(never) fn ping(n: Int, acc: Int) -> Int {
  if n == 0 { return acc }
  pong(n - 1, acc ^ n)
}
@inline(never) fn pong(n: Int, acc: Int) -> Int {
  if n == 0 { return acc }
  ping(n - 1, acc + (n & 7))
}
fn main() io {
  var acc = 0
  var i = 0
  while i < 10000000 {
    acc += disp16(i & 15, Span16(ptr: i, len: i & 31))
    i += 1
  }
  let tco = ping(5000000, 0)
  println(String.from_int(acc) + "," + String.from_int(tco))
}
"""
    )
    bsrc.write_text("\n".join(lines))
    b_new = tmp / "c8_micro_new"
    rn = compile_swt(compiler, bsrc, b_new, ["--release", "--strip"])
    check(rn.returncode == 0, "microbench (10M tail-dispatch + 5M mutual TCO) compiles", rn.stderr)
    if rn.returncode == 0:
        times = []
        out_s = ""
        for _ in range(3):
            t0 = time.perf_counter()
            rr = run_cmd([b_new])
            dt = (time.perf_counter() - t0) * 1000.0
            check(rr.returncode == 0, "microbench executes cleanly without stack overflow", rr.stderr)
            out_s = rr.stdout.strip()
            times.append(dt)
        best_ms = min(times)
        print(f"  Microbench (10M 16B tail-dispatch + 5M mutual TCO): best={best_ms:.2f} ms  out={out_s}")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", default=str(ROOT / "build/sweat-stage2"))
    ap.add_argument("--baseline", default=None)
    ap.add_argument("--bench", action="store_true")
    args = ap.parse_args()

    print(f"=== Campaign 8 Round 1-A x86-64 Sibling TCO, Tail-Match & Size Suite ({args.compiler}) ===")
    with tempfile.TemporaryDirectory(prefix="sweat-c8-r1-") as td:
        tmp = Path(td)
        test_copy16_args(args.compiler, tmp)
        test_sibling_tco(args.compiler, tmp)
        test_frameless_tail_match(args.compiler, tmp)
        test_traps_and_hello(args.compiler, tmp)
        if args.bench:
            run_bench(args.compiler, args.baseline, tmp)

    print(f"\nCAMPAIGN 8 R1-A SUMMARY: {PASS} passed, {FAIL} failed")
    return 1 if FAIL else 0


if __name__ == "__main__":
    raise SystemExit(main())
