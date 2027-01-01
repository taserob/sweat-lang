#!/usr/bin/env python3
"""Comprehensive regression tests for Round-2 Readability, Ergonomics,
Formatter, Diagnostics, and Stdlib features."""

import json
import os
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SWEAT = os.environ.get("SWEAT_BIN", os.path.join(ROOT, "build", "sweat-stage2"))

PASS = 0
FAIL = 0


def ok(name):
    global PASS
    PASS += 1
    print(f"  [PASS] {name}")


def fail(name, detail=""):
    global FAIL
    FAIL += 1
    print(f"  [FAIL] {name}: {detail}")


def check(cond, name, detail=""):
    if cond:
        ok(name)
    else:
        fail(name, detail)


def run_cmd(cmd, stdin_data=None, timeout=60):
    return subprocess.run(
        cmd,
        input=stdin_data,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=timeout,
    )


def test_formatter():
    print("\n=== 1. Formatter bugfixes (ternary :, unary -, multiline ternary) ===")
    cases = [
        ("ternary spaced", "fn f(a: Bool, b: Int, c: Int) -> Int {\n  a ? b : c\n}\n",
         "fn f(a: Bool, b: Int, c: Int) -> Int {\n  a ? b : c\n}\n"),
        ("ternary tight", "fn f(a: Bool, b: Int, c: Int) -> Int {\n  a?b:c\n}\n",
         "fn f(a: Bool, b: Int, c: Int) -> Int {\n  a ? b : c\n}\n"),
        ("ternary with postfix try", "fn f(a: Bool) fails Int -> Int {\n  a ? foo()? : 0\n}\n",
         "fn f(a: Bool) fails Int -> Int {\n  a ? foo()? : 0\n}\n"),
        ("ternary with try field access", "fn f(a: Bool) fails Int -> Int {\n  a ? foo()?.bar : 0\n}\n",
         "fn f(a: Bool) fails Int -> Int {\n  a ? foo()?.bar : 0\n}\n"),
        ("ternary with named struct args", "fn f(a: Bool) -> Point {\n  a ? Point(x: 1, y: 2) : Point(x: 3, y: 4)\n}\n",
         "fn f(a: Bool) -> Point {\n  a ? Point(x: 1, y: 2) : Point(x: 3, y: 4)\n}\n"),
        ("nested ternary", "fn f(a: Bool, b: Bool) -> Int {\n  a ? b ? 1 : 2 : 3\n}\n",
         "fn f(a: Bool, b: Bool) -> Int {\n  a ? b ? 1 : 2 : 3\n}\n"),
        ("postfix try + named arg + label", "fn f() {\n  foo(a?, b: 1)\n  outer: loop { break }\n}\n",
         "fn f() {\n  foo(a?, b: 1)\n  outer: loop { break }\n}\n"),
        ("unary minus after ternary ?", "fn f(a: Bool, x: Int) -> Int {\n  a ? -x : -1\n}\n",
         "fn f(a: Bool, x: Int) -> Int {\n  a ? -x : -1\n}\n"),
        ("binary minus after postfix ?", "fn f() fails Int -> Int {\n  parse_int(s)? - 1\n}\n",
         "fn f() fails Int -> Int {\n  parse_int(s)? - 1\n}\n"),
        ("unary minus after fn(x)", "fn f(xs: List[Int]) -> List[Int] {\n  xs.map(fn(x) -x)\n}\n",
         "fn f(xs: List[Int]) -> List[Int] {\n  xs.map(fn(x) -x)\n}\n"),
        ("unary minus after and/or/not", "fn f(a: Bool, x: Int) -> Bool {\n  a and -x < 0 or -x > 5\n}\n",
         "fn f(a: Bool, x: Int) -> Bool {\n  a and -x < 0 or -x > 5\n}\n"),
        ("multiline ternary hanging indent", "fn f(a: Bool) -> Int {\n  a\n  ? 1\n  : 2\n}\n",
         "fn f(a: Bool) -> Int {\n  a\n    ? 1\n    : 2\n}\n"),
        ("multiline ternary with unary minus", "fn f(a: Bool) -> Int {\n  a\n    ? -1\n    : -2\n}\n",
         "fn f(a: Bool) -> Int {\n  a\n    ? -1\n    : -2\n}\n"),
        ("postfix try in guarded sum reduction", "fn f() fails String -> Int {\n  sum x = g()? if x > 0: x\n}\n",
         "fn f() fails String -> Int {\n  sum x = g()? if x > 0: x\n}\n"),
        ("postfix try in guarded count reduction", "fn f() fails String -> Int {\n  count i in get_xs()? if i > 0: i > 0\n}\n",
         "fn f() fails String -> Int {\n  count i in get_xs()? if i > 0: i > 0\n}\n"),
        ("postfix try before in + ternary", "fn f() fails String -> Int {\n  ok()? in 0..5 ? 1 : 2\n}\n",
         "fn f() fails String -> Int {\n  ok()? in 0..5 ? 1 : 2\n}\n"),
        ("postfix try before as + ternary", "fn f() fails String -> Int {\n  ok()? as I64 == 1 ? 1 : 2\n}\n",
         "fn f() fails String -> Int {\n  ok()? as I64 == 1 ? 1 : 2\n}\n"),
        ("postfix try before and/or/is + ternary", "fn f(c: Bool) fails String -> Int {\n  let a = ok()? and c ? 1 : 2\n  let b = ok()? or c ? 3 : 4\n  let d = ok()? is .some(v) ? v : 0\n  a + b + d\n}\n",
         "fn f(c: Bool) fails String -> Int {\n  let a = ok()? and c ? 1 : 2\n  let b = ok()? or c ? 3 : 4\n  let d = ok()? is .some(v) ? v : 0\n  a + b + d\n}\n"),
        ("postfix try binary minus in reduction header", "fn f() fails String -> Int {\n  sum x = g()? - 1: x\n}\n",
         "fn f() fails String -> Int {\n  sum x = g()? - 1: x\n}\n"),
        ("ternary with if-block then branch", "fn f(a: Bool, c: Bool) -> Int {\n  a ? if c { 1 } else { 2 } : 3\n}\n",
         "fn f(a: Bool, c: Bool) -> Int {\n  a ? if c { 1 } else { 2 } : 3\n}\n"),
    ]
    for label, inp, exp in cases:
        r = run_cmd([SWEAT, "fmt", "--stdin"], stdin_data=inp)
        check(r.returncode == 0 and r.stdout == exp, f"fmt: {label}", f"got={r.stdout!r} exp={exp!r}")
        r2 = run_cmd([SWEAT, "fmt", "--stdin"], stdin_data=r.stdout)
        check(r2.returncode == 0 and r2.stdout == exp, f"fmt idempotent: {label}", f"got={r2.stdout!r}")


def test_runtime_features(td):
    print("\n=== 2. Runtime features (if/while let tuple, @derive(Json), sum/product, Lines, Map.update, tuple ord, sort_by_key) ===")
    src = r'''module ergonomics_e2e
use std.io (println, stdin_lines, BufReader)
use std.json (parse)
use std.rt (heap_live_count, to_int)

@derive(Json)
struct Row {
  name: String
  val: U64
}

@derive(Json)
struct JsonHolder {
  rows: List[Row]
  empty_rows: List[Row]
  nums: List[Int]
  strs: List[String]
  nested_lists: List[List[Int]]
  opt_rows: Option[List[Row]]
  opt_none: Option[List[Row]]
  box_rows: Box[List[Row]]
  nested_opt: Option[Option[Int]]
  nested_box: Box[Box[Int]]
  raw: List[U8]
  opt_raw: Option[List[U8]]
  arr_raw: [List[U8]; 2]
}

struct Score { v: Int }
impl Score {
  pub fn lt(ref self, ref other: Score) -> Bool { self.v < other.v }
}

struct Acc {
  count: Int = 0
  vals: List[Int] = List.empty()
}

struct PairIter { i: Int }
impl PairIter {
  fn next(inout self) -> Option[(String, (Int, Int))] {
    if self.i >= 3 { return Option.none }
    let c = self.i
    self.i += 1
    Option.some(("k{c}", (c, c * 10)))
  }
}

fn fallible_pair(ok: Bool) fails String -> (Int, String) {
  if !ok { fail "bad" }
  (7, "ok")
}

fn check_ref_tuple(ref a: (Int, String), ref b: (Int, String)) -> Bool {
  a < b
}

fn mutate_tup(inout t: (Int, Int)) -> (Int, Int) {
  t = (10, 10)
  (5, 5)
}

fn run_suite() io fails String {
  // Decimal formatting edge cases
  assert String.from_int(0) == "0"
  assert String.from_int(-1) == "-1"
  assert String.from_int(99999999) == "99999999"
  assert String.from_int(100000000) == "100000000"
  assert String.from_int(Int.min) == "-9223372036854775808"
  assert String.from_int(Int.max) == "9223372036854775807"
  assert String.from_u64(0u64) == "0"
  assert String.from_u64(U64.max) == "18446744073709551615"

  // Tuple destructuring in if let / while let (Option & Result, nested tuples, wildcards)
  var got_kv = ""
  if let (k, v) = "host=localhost".split_once("=") {
    got_kv = "{k}:{v}"
  }
  assert got_kv == "host:localhost"
  var got_res = 0
  if let (n, s) = fallible_pair(true) {
    got_res = n + to_int(s.len())
  }
  assert got_res == 9
  var pit = PairIter(i: 0)
  var sum_v = 0
  while let (_, (idx, scaled)) = (inout pit).next() {
    sum_v += idx + scaled
  }
  assert sum_v == 33

  // @derive(Json) on List[T], Option/Box nesting, and List[U8] hex preservation
  let jh = JsonHolder(
    rows: List.from([Row(name: "a", val: 7u64), Row(name: "b", val: 9u64)]),
    empty_rows: List.empty(),
    nums: List.from([1, 2, 3]),
    strs: List.from(["x", "y"]),
    nested_lists: List.from([List.from([1, 2]), List.from([3])]),
    opt_rows: Option.some(List.from([Row(name: "c", val: 1u64)])),
    opt_none: Option.none,
    box_rows: Box.new(List.from([Row(name: "d", val: 2u64)])),
    nested_opt: Option.some(Option.some(42)),
    nested_box: Box.new(Box.new(99)),
    raw: List.from([0xdeu8, 0xadu8, 0xbeu8, 0xefu8]),
    opt_raw: Option.some(List.from([0x0au8, 0xffu8])),
    arr_raw: [List.from([0x01u8]), List.from([0x02u8])]
  )
  let js = jh.to_json()
  assert js.contains("\"empty_rows\":[]")
  assert js.contains("\"nums\":[1,2,3]")
  assert js.contains("\"nested_lists\":[[1,2],[3]]")
  assert js.contains("\"opt_none\":null")
  assert js.contains("\"nested_opt\":42")
  assert js.contains("\"nested_box\":99")
  assert js.contains("\"raw\":\"deadbeef\"")
  assert js.contains("\"opt_raw\":\"0aff\"")
  assert js.contains("\"arr_raw\":[\"01\",\"02\"]")
  let _ = parse(js)?

  // sum / product numeric inference
  let u64s = List.from([10u64, 20u64, 30u64])
  assert (sum x = u64s: x) == 60u64
  assert (product x = u64s: x) == 6000u64
  let u32s = List.from([2u32, 3u32, 4u32])
  assert (sum x = u32s: x) == 9u32
  assert (product x = u32s: x) == 24u32
  let us = List.from([2usize, 3usize, 5usize])
  assert (sum x = us: x) == 10usize
  let f64s = List.from([1.5, 2.5, 4.0])
  assert (sum x = f64s: x) == 8.0
  assert (product x = f64s: x) == 15.0
  let f32s = List.from([1.5f32, 2.0f32, 3.0f32])
  assert (sum x = f32s: x) == 6.5f32
  assert (product x = f32s: x) == 9.0f32
  let empty_f64: List[F64] = List.empty()
  assert (sum x = empty_f64: x) == 0.0
  assert (product x = empty_f64: x) == 1.0
  let expected_f32: F32 = sum _ = 0..3: 1.5
  assert expected_f32 == 4.5f32
  let mat = List.from([List.from([1u64, 2u64]), List.from([3u64, 4u64])])
  assert (sum row = mat: sum x = row: x) == 10u64

  // std.io.stdin_lines() and Lines.err() / take_err()
  var lines_got: List[String] = List.empty()
  for line in stdin_lines() { lines_got.push(line) }
  assert lines_got.len() == 3usize && lines_got[0usize] == "one" && lines_got[1usize] == "two" && lines_got[2usize] == "three"

  var bad_lines = BufReader.new(-1).lines()
  var bad_count = 0
  for _ in inout bad_lines { bad_count += 1 }
  assert bad_count == 0
  assert bad_lines.err().is_some()
  let taken = (inout bad_lines).take_err()
  assert taken.is_some() && bad_lines.err().is_none()
  (inout bad_lines).close()

  // Unique-owner Map.update (RC == 1 proof via Box.strong_count), lazy Map.update_or + tombstones, Map.merge
  var mb: Map[String, Box[Int]] = Map.empty()
  (inout mb).set("a", Box.new(10))
  (inout mb).set("b", Box.new(20))
  (inout mb).set("dead", Box.new(0))
  let _ = (inout mb).remove("dead")
  (inout mb).update("a", Box.new(0), fn(b) {
    assert b.strong_count() == 1u64
    Box.new(b.get() + 1)
  })
  (inout mb).update("b", Box.new(0), fn(b) {
    assert b.strong_count() == 1u64
    Box.new(b.get() + 2)
  })
  assert mb.get("a").unwrap().get() == 11 && mb.get("b").unwrap().get() == 22
  (inout mb).update_or("a", fn() { assert false; Box.new(0) }, fn(b) {
    assert b.strong_count() == 1u64
    Box.new(b.get() + 3)
  })
  (inout mb).update_or("b", fn() { assert false; Box.new(0) }, fn(b) {
    assert b.strong_count() == 1u64
    Box.new(b.get() + 4)
  })
  (inout mb).update_or("c", fn() Box.new(30), fn(b) {
    assert b.strong_count() == 1u64
    Box.new(b.get() + 5)
  })
  assert mb.get("a").unwrap().get() == 14 && mb.get("b").unwrap().get() == 26 && mb.get("c").unwrap().get() == 35
  let _ = (inout mb).merge("a", Box.new(100), fn(old, inc) {
    assert old.strong_count() == 1u64
    Box.new(old.get() + inc.get())
  })
  assert mb.get("a").unwrap().get() == 114

  var m: Map[String, Acc] = Map.empty()
  for i in 1..12 {
    (inout m).update("k", Acc(), fn(g) {
        var a = g
        a.count += 1
        a.vals.push(i)
        a
    })
  }
  let fin = m.get("k").unwrap()
  assert fin.count == 11 && fin.vals.len() == 11usize && fin.vals[0usize] == 1 && fin.vals[10usize] == 11

  var m2: Map[String, List[Int]] = Map.empty()
  (inout m2).set("dead", List.from([0]))
  (inout m2).set("keep", List.from([77]))
  let _ = (inout m2).remove("dead")
  for i in 0..4 {
    (inout m2).update_or("a", fn() List.from([10]), fn(xs) { var y = xs; y.push(i); y })
    (inout m2).update_or("b", fn() List.from([20]), fn(xs) { var y = xs; y.push(i * 2); y })
  }
  assert m2.get("a").unwrap().len() == 5usize
  assert m2.get("b").unwrap().len() == 5usize
  assert m2.get("keep").unwrap()[0usize] == 77

  var m3: Map[String, List[Int]] = Map.empty()
  let _ = (inout m3).merge("m", List.from([1]), fn(a, b) { var r = a; r.extend(b); r })
  let _ = (inout m3).merge("m", List.from([2, 3]), fn(a, b) { var r = a; r.extend(b); r })
  assert m3.get("m").unwrap().len() == 3usize

  // Lexicographic tuple <, <=, >, >= (incl. IEEE-754 NaN, Bool, nested, Ord-only, ref, eval order)
  assert (1, 2) < (1, 3) && !((1, 3) < (1, 2))
  assert (1, 2) <= (1, 2) && !((1, 2) < (1, 2))
  assert (2, 0) > (1, 99) && (2, 0) >= (2, 0)
  assert () <= () && () >= () && !(() < ()) && !(() > ())
  assert (1u64, "a") < (1u64, "b") && (1u64, "b") > (1u64, "a")
  assert ((1, "a"), 2.0) < ((1, "a"), 3.0) && ((1, "a"), 2.0) < ((1, "b"), 1.0)
  assert (false, 9) < (true, 0) && (true, 1) <= (true, 2)
  assert (Score(v: 1), 9) < (Score(v: 2), 0) && (Score(v: 2), 1) < (Score(v: 2), 2)
  let nan = 0.0 / 0.0
  assert !((nan, 0) < (1.0, 1)) && !((nan, 0) <= (1.0, 1))
  assert !((nan, 0) > (1.0, 1)) && !((nan, 0) >= (1.0, 1))
  assert !(((nan, 0), 0) < ((1.0, 0), 1)) && !((1.0, nan) <= (1.0, 1.0))
  let t1 = (1, "abc")
  let t2 = (1, "abd")
  assert check_ref_tuple(t1, t2)
  var tm = (1, 1)
  assert tm < mutate_tup(inout tm) && tm == (10, 10)

  // List[(...)].sort(), List[Ord].sort(), List.sort_by_key (tuple key + stability + Bool key)
  let sp = List.from([(2, "b"), (1, "z"), (1, "a"), (2, "a")]).sort()
  assert sp[0usize] == (1, "a") && sp[1usize] == (1, "z") && sp[2usize] == (2, "a") && sp[3usize] == (2, "b")
  let ss = List.from([Score(v: 3), Score(v: 1), Score(v: 2)]).sort()
  assert ss[0usize].v == 1 && ss[1usize].v == 2 && ss[2usize].v == 3
  let items = List.from([("b", 2, 10u64), ("a", 2, 10u64), ("c", 1, 5u64), ("d", 2, 20u64)])
  let sorted = items.sort_by_key(fn(r) (-r.1, U64.max - r.2, r.0))
  assert sorted[0usize].0 == "d" && sorted[1usize].0 == "a" && sorted[2usize].0 == "b" && sorted[3usize].0 == "c"
  let sf = List.from([("t1", true), ("f1", false), ("t2", true), ("f2", false)]).sort_by_key(fn(r) r.1)
  assert sf[0usize].0 == "f1" && sf[1usize].0 == "f2" && sf[2usize].0 == "t1" && sf[3usize].0 == "t2"
}

fn main() io fails String {
  let live0 = unsafe { heap_live_count() }
  run_suite()?
  let live1 = unsafe { heap_live_count() }
  assert live1 == live0
  println("E2E_OK")
}
'''
    fp = os.path.join(td, "e2e.swt")
    bp = os.path.join(td, "e2e")
    open(fp, "w").write(src)
    b = run_cmd([SWEAT, "build", fp, "-o", bp, "--human"])
    check(b.returncode == 0, "build e2e (x86_64)", b.stderr + b.stdout)
    if b.returncode == 0:
        r = run_cmd([bp], stdin_data="one\r\ntwo\nthree\n")
        check(r.returncode == 0 and r.stdout.strip() == "E2E_OK", "run e2e (x86_64, 0 leaks)", f"rc={r.returncode} out={r.stdout!r} err={r.stderr!r}")
    for tgt in ("aarch64", "wasm32"):
        bo = os.path.join(td, f"e2e_{tgt}")
        c = run_cmd([SWEAT, "build", fp, "--target", tgt, "-o", bo, "--human"])
        check(c.returncode == 0, f"cross-build e2e ({tgt})", c.stderr + c.stdout)

    # Standalone use std.io (stdin_lines) without mentioning BufReader
    fp2 = os.path.join(td, "stdin_only.swt")
    bp2 = os.path.join(td, "stdin_only")
    open(fp2, "w").write(
        "module stdin_only\nuse std.io (println, stdin_lines)\nfn main() io {\n"
        "  var n = 0\n  for _ in stdin_lines() { n += 1 }\n  println(\"{n}\")\n}\n"
    )
    b2 = run_cmd([SWEAT, "build", fp2, "--forbid-unsafe", "-o", bp2, "--human"])
    check(b2.returncode == 0, "standalone stdin_lines() build", b2.stderr)
    if b2.returncode == 0:
        r2 = run_cmd([bp2], stdin_data="a\nb\n")
        check(r2.returncode == 0 and r2.stdout.strip() == "2", "standalone stdin_lines() run", r2.stdout + r2.stderr)


def test_log_report_idiomatic(td):
    print("\n=== 3. Idiomatic 01_log_report (<= 59 SLOC, fmt --check, --forbid-unsafe) ===")
    prog = '''module log_report
use std.io (println, stdin_lines)

@derive(Json)
struct Row {
  service: String
  count: USize
  errors: Int
  avg_ms: U64
  p95_ms: U64
}

@derive(Json)
struct Report {
  matched: Int
  filtered: Int
  malformed: Int
  services: List[Row]
}

struct Acc {
  errors: Int = 0
  lats: List[U64] = List.empty()
}

fn main() io {
  var matched = 0
  var filtered = 0
  var malformed = 0
  var groups: Map[String, Acc] = Map.empty()
  for raw in stdin_lines() {
    let line = raw.trim()
    if line.is_empty() { continue }
    let f = line.split(" ")
    if f.len() != 5usize || (f[1usize] != "INFO" && f[1usize] != "WARN" && f[1usize] != "ERROR") {
      malformed += 1
      continue
    }
    let lat = f[4usize].parse_u64() else { malformed += 1; continue }
    if f[1usize] == "INFO" && lat < 100u64 { filtered += 1; continue }
    matched += 1
    let is_err = f[1usize] == "ERROR"
    (inout groups).update(f[2usize], Acc(), fn(g) {
        var a = g
        if is_err { a.errors += 1 }
        a.lats.push(lat)
        a
    })
  }
  var rows: List[Row] = List.empty()
  for (svc, g) in groups.entries() {
    let lats = g.lats.sort()
    let n = lats.len()
    let p95 = lats[((n * 95usize + 99usize) / 100usize) - 1usize]
    let avg = (sum x = lats: x) / (n as U64)
    rows.push(Row(service: svc, count: n, errors: g.errors, avg_ms: avg, p95_ms: p95))
  }
  let sorted = rows.sort_by_key(fn(r) (-r.errors, U64.max - r.p95_ms, r.service))
  let rep = Report(matched: matched, filtered: filtered, malformed: malformed, services: sorted)
  println("RESULT={rep.to_json()}")
}
'''
    sloc = sum(1 for ln in prog.splitlines() if ln.strip() and not ln.strip().startswith("//"))
    max_len = max(len(ln) for ln in prog.splitlines())
    check(sloc <= 59 and max_len <= 118, f"01_log_report SLOC={sloc} <= 59, max_len={max_len} <= 118")
    fp = os.path.join(td, "log_report.swt")
    bp = os.path.join(td, "log_report")
    open(fp, "w").write(prog)
    fc = run_cmd([SWEAT, "fmt", fp, "--check", "--human"])
    check(fc.returncode == 0, "01_log_report fmt --check", fc.stdout + fc.stderr)
    b = run_cmd([SWEAT, "build", fp, "--release", "--strip", "--forbid-unsafe", "-o", bp, "--human"])
    check(b.returncode == 0, "01_log_report release --forbid-unsafe build", b.stderr + b.stdout)
    if b.returncode == 0:
        sample = "\n".join([
            "2026-01-01 INFO auth ok 20",
            "2026-01-01 INFO auth slow 150",
            "2026-01-01 ERROR auth fail 250",
            "2026-01-01 WARN billing retry 120",
            "2026-01-01 ERROR billing timeout 300",
            "2026-01-01 ERROR api boom 100",
            "bad line",
            "2026-01-01 DEBUG api nope 10",
            "2026-01-01 ERROR api badlat xyz",
        ]) + "\n"
        r = run_cmd([bp], stdin_data=sample)
        out = r.stdout.strip()
        check(r.returncode == 0 and out.startswith("RESULT="), "01_log_report execution", out + r.stderr)
        if out.startswith("RESULT="):
            data = json.loads(out[len("RESULT="):])
            check(
                data["matched"] == 5 and data["filtered"] == 1 and data["malformed"] == 3
                and [s["service"] for s in data["services"]] == ["billing", "auth", "api"]
                and data["services"][1]["avg_ms"] == 200,
                "01_log_report exact JSON output",
                str(data),
            )


def test_explain_and_diagnostics(td):
    print("\n=== 4. sweat explain (E1205, L2401..L2403) + high-ROI diagnostics & auto-fixes ===")
    r_list = run_cmd([SWEAT, "explain", "--list", "--json"])
    check(r_list.returncode == 0, "explain --list --json", r_list.stderr)
    codes = {e["code"] for e in json.loads(r_list.stdout)}
    for code in ("E1205", "L2401", "L2402", "L2403"):
        check(code in codes, f"explain --list includes {code}")
        r = run_cmd([SWEAT, "explain", code, "--json"])
        check(r.returncode == 0 and json.loads(r.stdout)["code"] == code, f"explain {code} --json", r.stderr)

    # for c in str hint
    fp = os.path.join(td, "for_str.swt")
    open(fp, "w").write("module t\nfn f(s: String) {\n  for c in s { let _ = c }\n}\n")
    r = run_cmd([SWEAT, "check", fp, "--human"])
    check(
        r.returncode != 0 and "s.as_bytes()" in r.stderr and "s.codepoints()" in r.stderr and "0usize..#s" in r.stderr,
        "for c in str diagnostic hint",
        r.stderr,
    )

    # Option.none() auto-fix
    fp = os.path.join(td, "opt_none.swt")
    open(fp, "w").write("module t\nfn f() -> Option[Int] {\n  Option.none()\n}\n")
    run_cmd([SWEAT, "fix", fp, "--human"])
    fixed = open(fp).read()
    check(
        "Option.none\n" in fixed and "Option.none()" not in fixed and run_cmd([SWEAT, "check", fp]).returncode == 0,
        "Option.none() auto-fix",
        fixed,
    )

    # match => recovery + auto-fix
    fp = os.path.join(td, "match_arrow.swt")
    open(fp, "w").write("module t\nfn f(x: Int) -> Int {\n  match x {\n    1 => 2,\n    2 => { 4 }\n    _ => 3\n  }\n}\n")
    rc = run_cmd([SWEAT, "check", fp, "--human"])
    check("expected `}` to close function body" not in rc.stderr, "match => no cascade error", rc.stderr)
    run_cmd([SWEAT, "fix", fp, "--human"])
    fixed = open(fp).read()
    check("=>" not in fixed and run_cmd([SWEAT, "check", fp]).returncode == 0, "match => auto-fix", fixed)

    # range mismatch diagnostic + auto-fix
    fp = os.path.join(td, "range_lit.swt")
    open(fp, "w").write("module t\nfn f(xs: List[Int]) {\n  for i in 0i64..xs.len() { let _ = i }\n}\n")
    rc = run_cmd([SWEAT, "check", fp, "--human"])
    check("0usize..xs.len()" in rc.stderr, "range mismatch hint", rc.stderr)
    run_cmd([SWEAT, "fix", fp, "--human"])
    fixed = open(fp).read()
    check("0usize..xs.len()" in fixed and run_cmd([SWEAT, "check", fp]).returncode == 0, "range literal auto-fix", fixed)

    # non-literal Int..USize range hint
    fp = os.path.join(td, "range_var.swt")
    open(fp, "w").write("module t\nfn f(xs: List[Int]) {\n  let s = 0\n  for i in s..xs.len() { let _ = i }\n}\n")
    rc = run_cmd([SWEAT, "check", fp, "--human"])
    check("start is `Int`" in rc.stderr and "end is `USize`" in rc.stderr and "to_usize" in rc.stderr, "range var hint", rc.stderr)


def main():
    global SWEAT
    if len(sys.argv) >= 3 and sys.argv[1] == "--compiler":
        SWEAT = os.path.abspath(sys.argv[2])
    if not os.path.exists(SWEAT):
        print(f"ERROR: compiler not found at {SWEAT}")
        return 1
    print(f"Running test_readability_ergonomics.py using {SWEAT}")
    test_formatter()
    with tempfile.TemporaryDirectory(prefix="sweat_readability_") as td:
        test_runtime_features(td)
        test_log_report_idiomatic(td)
        test_explain_and_diagnostics(td)
    print(f"\nTOTAL: {PASS} passed, {FAIL} failed")
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
