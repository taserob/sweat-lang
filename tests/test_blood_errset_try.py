#!/usr/bin/env python3
"""Tests for Blood-inspired Structural Multi-Error Sets (`fails { E1, E2 }`)
and contextual `try { ... } catch { ... }` expressions.
"""
import os
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
COMPILER = os.environ.get("SWEAT_BIN", os.path.join(ROOT, "build", "sweat-stage2"))


def run_cmd(cmd, cwd=None, timeout=60):
    return subprocess.run(cmd, cwd=cwd or ROOT, capture_output=True, text=True, timeout=timeout)


def build_and_run(src, check_leaks=False, extra_flags=None):
    with tempfile.TemporaryDirectory(prefix="sw_errset_") as td:
        src_path = os.path.join(td, "main.swt")
        bin_path = os.path.join(td, "main_bin")
        with open(src_path, "w") as f:
            f.write(src)
        cmd = [COMPILER, "build", src_path, "--no-cache", "-o", bin_path]
        if check_leaks:
            cmd.append("--check-leaks")
        if extra_flags:
            cmd.extend(extra_flags)
        res = run_cmd(cmd)
        if res.returncode != 0:
            return (False, res.stdout + res.stderr, None)
        r = run_cmd([bin_path])
        if r.returncode != 0:
            return (False, f"exit={r.returncode}\nstdout={r.stdout}\nstderr={r.stderr}", r.returncode)
        return (True, r.stdout, 0)


def check_expect_err(src, err_code):
    with tempfile.TemporaryDirectory(prefix="sw_errset_neg_") as td:
        src_path = os.path.join(td, "main.swt")
        with open(src_path, "w") as f:
            f.write(src)
        res = run_cmd([COMPILER, "check", src_path, "--no-cache", "--human"])
        out = res.stdout + res.stderr
        assert res.returncode != 0, f"expected compile error {err_code}, but check succeeded:\n{out}"
        assert err_code in out, f"expected {err_code} in diagnostics, got:\n{out}"


def test_order_invariance_dedup_singleton_flatten():
    src = """
module errset_canon
use std.io (println)

struct ErrA { code: Int }
struct ErrB { msg: String }
struct ErrC { tag: Int }

fn f_ab(k: Int) fails { ErrA, ErrB } -> Int {
  if k == 1 { fail ErrA(code: 10) }
  if k == 2 { fail ErrB(msg: "boom") }
  42
}

// Reversed order must be identical type to { ErrA, ErrB }
fn f_ba(k: Int) fails { ErrB, ErrA } -> Int {
  f_ab(k)?
}

// Deduplication: { ErrA, ErrA } == ErrA
fn f_single(k: Int) fails { ErrA, ErrA } -> Int {
  if k == 1 { fail ErrA(code: 7) }
  99
}

// Singleton: { ErrA } == ErrA (compatible with plain `fails ErrA`)
fn f_plain(k: Int) fails ErrA -> Int {
  f_single(k)?
}

// Nested error set flattening: { { ErrA, ErrB }, ErrC } == { ErrA, ErrB, ErrC }
fn f_abc(k: Int) fails { ErrA, ErrB, ErrC } -> Int {
  if k == 3 { fail ErrC(tag: 30) }
  let x = f_ba(k)?
  x + 1
}

fn describe_abc(k: Int) -> String {
  match f_abc(k) {
    .ok(v) { "ok=" + String.from_int(v) }
    .err(e) {
      match e {
        .ErrA(a) { "A:" + String.from_int(a.code) }
        .ErrB(b) { "B:" + b.msg }
        .ErrC(c) { "C:" + String.from_int(c.tag) }
      }
    }
  }
}

fn main() io {
  println(describe_abc(0))
  println(describe_abc(1))
  println(describe_abc(2))
  println(describe_abc(3))
  let p = match f_plain(1) {
    .ok(v) { v }
    .err(e) { e.code }
  }
  println("plain=" + String.from_int(p))
}
"""
    ok, out, _ = build_and_run(src, check_leaks=True)
    assert ok, f"failed:\n{out}"
    lines = [l.strip() for l in out.strip().splitlines()]
    assert lines == ["ok=43", "A:10", "B:boom", "C:30", "plain=7"], f"unexpected: {lines}"
    print("PASS: test_order_invariance_dedup_singleton_flatten")


def test_subset_widening_heap_payloads():
    src = """
module errset_widen
use std.io (println)

struct ParseErr { text: String }
struct IoErr { path: String }
struct NetErr { host: String }

fn parse_step(k: Int) fails ParseErr -> Int {
  if k == 1 { fail ParseErr(text: "bad-int-" + String.from_int(k)) }
  10
}

fn io_step(k: Int) fails IoErr -> Int {
  if k == 2 { fail IoErr(path: "/tmp/missing-" + String.from_int(k)) }
  20
}

fn mid_step(k: Int) fails { ParseErr, IoErr } -> Int {
  let a = parse_step(k)?
  let b = io_step(k)?
  a + b
}

// Subset widening: { ParseErr, IoErr } -> { NetErr, ParseErr, IoErr }
fn top_step(k: Int) fails { NetErr, IoErr, ParseErr } -> Int {
  if k == 3 { fail NetErr(host: "edge-" + String.from_int(k)) }
  let m = mid_step(k)?
  m * 2
}

fn run_case(k: Int) -> String {
  match top_step(k) {
    .ok(v) { "ok=" + String.from_int(v) }
    .err(e) {
      match e {
        .ParseErr(p) { "P:" + p.text }
        .IoErr(i) { "I:" + i.path }
        .NetErr(n) { "N:" + n.host }
      }
    }
  }
}

fn main() io {
  println(run_case(0))
  println(run_case(1))
  println(run_case(2))
  println(run_case(3))
}
"""
    ok, out, _ = build_and_run(src, check_leaks=True)
    assert ok, f"failed:\n{out}"
    lines = [l.strip() for l in out.strip().splitlines()]
    assert lines == ["ok=60", "P:bad-int-1", "I:/tmp/missing-2", "N:edge-3"], f"unexpected: {lines}"
    print("PASS: test_subset_widening_heap_payloads (with --check-leaks)")


def test_try_catch_multi_error_and_single():
    src = """
module try_catch_basic
use std.io (println)

struct ParseErr { msg: String }
struct IoErr { code: Int }

fn parse_n(k: Int) fails ParseErr -> Int {
  if k == 1 { fail ParseErr(msg: "nan") }
  100
}

fn read_n(k: Int) fails IoErr -> Int {
  if k == 2 { fail IoErr(code: 404) }
  200
}

fn eval_multi(k: Int) -> String {
  let out = try {
    let a = parse_n(k)?
    let b = read_n(k)?
    "sum=" + String.from_int(a + b)
  } catch {
    .ParseErr(p) { "caught-parse:" + p.msg }
    .IoErr(e) if e.code == 404 { "caught-404" }
    .IoErr(e) { "caught-io:" + String.from_int(e.code) }
  }
  out
}

fn eval_single(k: Int) -> String {
  try {
    let v = parse_n(k)?
    "ok=" + String.from_int(v)
  } catch e {
    "single=" + e.msg
  }
}

fn main() io {
  println(eval_multi(0))
  println(eval_multi(1))
  println(eval_multi(2))
  println(eval_single(0))
  println(eval_single(1))
}
"""
    ok, out, _ = build_and_run(src, check_leaks=True)
    assert ok, f"failed:\n{out}"
    lines = [l.strip() for l in out.strip().splitlines()]
    assert lines == ["sum=300", "caught-parse:nan", "caught-404", "ok=100", "single=nan"], f"unexpected: {lines}"
    print("PASS: test_try_catch_multi_error_and_single (with --check-leaks)")


def test_try_catch_nested_and_refail():
    src = """
module try_catch_nested
use std.io (println)

struct ErrA { v: Int }
struct ErrB { v: Int }
struct ErrC { v: Int }

fn step_a(k: Int) fails ErrA -> Int {
  if k == 1 { fail ErrA(v: 11) }
  1
}

fn step_b(k: Int) fails ErrB -> Int {
  if k == 2 { fail ErrB(v: 22) }
  2
}

fn outer_fn(k: Int) fails { ErrB, ErrC } -> Int {
  let inner = try {
    let a = step_a(k)?
    let b = step_b(k)?
    if k == 3 { fail ErrC(v: 33) }
    a + b
  } catch {
    .ErrA(ea) { ea.v + 100 }
    .ErrB(eb) { fail eb }
    .ErrC(ec) { fail ec }
  }
  inner
}

fn main() io {
  for k in 0..4 {
    let s = match outer_fn(k) {
      .ok(v) { "ok=" + String.from_int(v) }
      .err(e) {
        match e {
          .ErrB(b) { "B=" + String.from_int(b.v) }
          .ErrC(c) { "C=" + String.from_int(c.v) }
        }
      }
    }
    println(s)
  }
}
"""
    ok, out, _ = build_and_run(src, check_leaks=True)
    assert ok, f"failed:\n{out}"
    lines = [l.strip() for l in out.strip().splitlines()]
    assert lines == ["ok=3", "ok=111", "B=22", "C=33"], f"unexpected: {lines}"
    print("PASS: test_try_catch_nested_and_refail")


def test_try_catch_with_linear_and_errdefer():
    src = """
module try_catch_linear
use std.io (println)

linear struct Tx { id: Int }
impl Tx {
  fn commit(self) io { println("commit:" + String.from_int(self.id)) }
  fn rollback(self) io { println("rollback:" + String.from_int(self.id)) }
}

struct DbErr { msg: String }

fn maybe_fail(flag: Bool) fails DbErr -> Int {
  if flag { fail DbErr(msg: "conflict") }
  7
}

fn run_tx(id: Int, should_fail: Bool) io -> String {
  try {
    let tx = Tx(id: id)
    errdefer tx.rollback()
    let v = maybe_fail(should_fail)?
    tx.commit()
    "ok=" + String.from_int(v)
  } catch e {
    "err=" + e.msg
  }
}

fn main() io {
  println(run_tx(1, false))
  println(run_tx(2, true))
}
"""
    ok, out, _ = build_and_run(src, check_leaks=True)
    assert ok, f"failed:\n{out}"
    lines = [l.strip() for l in out.strip().splitlines()]
    assert lines == ["commit:1", "ok=7", "rollback:2", "err=conflict"], f"unexpected: {lines}"
    print("PASS: test_try_catch_with_linear_and_errdefer")


def test_try_catch_non_exhaustive_e0901():
    src = """
module try_catch_non_exh

struct ErrA { v: Int }
struct ErrB { v: Int }

fn fa() fails ErrA -> Int { fail ErrA(v: 1) }
fn fb() fails ErrB -> Int { fail ErrB(v: 2) }

fn bad() -> Int {
  try {
    let a = fa()?
    let b = fb()?
    a + b
  } catch {
    .ErrA(x) { x.v }
  }
}

fn main() {}
"""
    check_expect_err(src, "E0901")
    print("PASS: test_try_catch_non_exhaustive_e0901")


def test_errset_incompatible_lift_errors():
    src_try = """
module errset_incompat_try

struct ErrA { v: Int }
struct ErrB { v: Int }
struct ErrC { v: Int }

fn fc() fails ErrC -> Int { fail ErrC(v: 3) }

fn bad() fails { ErrA, ErrB } -> Int {
  fc()?
}

fn main() {}
"""
    check_expect_err(src_try, "E0621")
    src_fail = """
module errset_incompat_fail

struct ErrA { v: Int }
struct ErrB { v: Int }
struct ErrC { v: Int }

fn bad() fails { ErrA, ErrB } -> Int {
  fail ErrC(v: 3)
}

fn main() {}
"""
    check_expect_err(src_fail, "E0601")
    print("PASS: test_errset_incompatible_lift_errors")


def test_nested_errset_flatten_and_fmt():
    src = """module errset_nested_fmt
use std.io (println)

struct ErrA { v: Int }
struct ErrB { v: Int }
struct ErrC { v: Int }

fn nested_f(k: Int) fails { { ErrA, ErrB }, ErrC } -> Int {
  if k == 1 { fail ErrA(v: 1) }
  if k == 2 { fail ErrB(v: 2) }
  if k == 3 { fail ErrC(v: 3) }
  9
}

fn flat_f(k: Int) fails { ErrC, ErrA, ErrB } -> Int {
  nested_f(k)?
}

fn main() io {
  let out = try {
    let x = flat_f(2)?
    x
  } catch {
    .ErrA(a) { a.v }
    .ErrB(b) { b.v * 10 }
    .ErrC(c) { c.v * 100 }
  }
  println("out=" + String.from_int(out))
}
"""
    ok, out, _ = build_and_run(src, check_leaks=True)
    assert ok, f"failed:\n{out}"
    assert out.strip() == "out=20", f"unexpected: {out!r}"
    with tempfile.TemporaryDirectory(prefix="sw_fmt_") as td:
        p = os.path.join(td, "f.swt")
        with open(p, "w") as f:
            f.write(src)
        r = run_cmd([COMPILER, "fmt", p, "--check"])
        assert r.returncode == 0, f"fmt --check failed:\n{r.stdout}\n{r.stderr}"
    print("PASS: test_nested_errset_flatten_and_fmt")


def test_try_catch_local_var_drops_no_leak():
    src = """
module try_catch_drops
use std.io (println)

struct FailMsg { s: String }

fn boom(k: Int) fails FailMsg -> String {
  if k == 1 { fail FailMsg(s: "exploded") }
  "fine"
}

fn work(k: Int) -> String {
  try {
    let local_s = "temp-" + String.from_int(k)
    let r = boom(k)?
    local_s + ":" + r
  } catch e {
    "recovered:" + e.s
  }
}

fn main() io {
  println(work(0))
  println(work(1))
}
"""
    ok, out, _ = build_and_run(src, check_leaks=True)
    assert ok, f"failed:\n{out}"
    lines = [l.strip() for l in out.strip().splitlines()]
    assert lines == ["temp-0:fine", "recovered:exploded"], f"unexpected: {lines}"
    print("PASS: test_try_catch_local_var_drops_no_leak (with --check-leaks)")


def main():
    test_order_invariance_dedup_singleton_flatten()
    test_subset_widening_heap_payloads()
    test_try_catch_multi_error_and_single()
    test_try_catch_nested_and_refail()
    test_try_catch_with_linear_and_errdefer()
    test_try_catch_non_exhaustive_e0901()
    test_errset_incompatible_lift_errors()
    test_nested_errset_flatten_and_fmt()
    test_try_catch_local_var_drops_no_leak()
    print("ALL_BLOOD_ERRSET_TRY_TESTS_PASSED")


if __name__ == "__main__":
    main()
