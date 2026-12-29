#!/usr/bin/env python3
"""Comprehensive tests for Algebraic Effects & Handlers and Compile-Time Metaprogramming.

Tests:
  1. Algebraic Effects & Handlers (State, generic Ask[T], tail-resumptive O(1) stack,
     non-tail deep handlers, aborting handlers with heap values & nested/composed handlers,
     0 heap leaks, static PIE + no PT_INTERP, E0801 static effect checking).
  2. Compile-time evaluation (`comptime fn`, `comptime { ... }`, `comptime <expr>`,
     lookup tables, structs/strings/loops/recursion, zero runtime overhead / DCE proof,
     E1302 compile-fail checks).
  3. Compile-time reflection (`@type_name`, `@size_of`, `@align_of`, `@field_count`,
     `@field_names`, inside generics and `comptime`, 0 heap leaks).
  4. Hygienic compile-time `macro` definitions (`assert_eq`, gensym non-capture proof,
     expression/statement/item macros, precedence safety, nested macro expansion,
     `m(...)` & `m!(...)` invocation, 0 heap leaks).
"""
import argparse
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


def run_cmd(cmd, stdin_data=None, env=None, cwd=None, timeout=20):
    return subprocess.run(
        cmd,
        input=stdin_data,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=env,
        cwd=cwd,
        timeout=timeout,
    )


def build_and_run(td, name, src, args=None, expect_rc=0, extra_build_flags=None):
    fpath = os.path.join(td, f"{name}.swt")
    bpath = os.path.join(td, f"{name}.bin")
    with open(fpath, "w") as f:
        f.write(src)
    cmd = [SWEAT, "build", fpath, "--no-cache", "-o", bpath, "--human"] + (extra_build_flags or [])
    br = run_cmd(cmd)
    if br.returncode != 0:
        return None, bpath, f"build failed (rc={br.returncode}): {br.stderr.strip()}"
    rr = run_cmd([bpath] + (args or []))
    if expect_rc is not None and rr.returncode != expect_rc:
        return rr, bpath, f"expected rc={expect_rc}, got rc={rr.returncode}; stdout={rr.stdout!r}; stderr={rr.stderr!r}"
    return rr, bpath, None


def check_diag(td, name, src, expect_code, extra_flags=None):
    fpath = os.path.join(td, f"{name}.swt")
    with open(fpath, "w") as f:
        f.write(src)
    r = run_cmd([SWEAT, "check", fpath, "--json"] + (extra_flags or []))
    codes = []
    for line in r.stderr.splitlines():
        line = line.strip()
        if line.startswith("{"):
            try:
                codes.append(json.loads(line).get("code", ""))
            except json.JSONDecodeError:
                pass
    check(
        r.returncode > 0 and expect_code in codes,
        f"diag {name} -> {expect_code}",
        f"rc={r.returncode}, codes={codes}, stderr={r.stderr.strip()[:300]}",
    )


def check_comptime_places(td):
    # Evaluate before the functions are checked, after checking, and at
    # runtime. A saved borrow can outlive a resize of either the caller's
    # list or the evaluator's variable table (initially 128 entries).
    calls = """module ct_calls
const EARLY: Bool = comptime calls()
fn first(a: [Int; 2], i: Int) -> Int { a[i] }
fn borrowed(ref a: [Int; 2], i: Int) -> Int { a[i] }
fn add(inout x: Int, n: Int) -> Int { x += n; x }
fn pair(inout x: Int, inout y: Int) -> Int { x++; y += 2; return x + y }
fn recur(inout x: Int, n: Int) -> Int {
  if n == 0 { return x }
  x++
  recur(inout x, n - 1)
}
fn calls() -> Bool {
  var a = [1, 2]
  let owned = first(a, if true { a[0] = 3; 0 } else { 1 })
  let implicit = borrowed(a, if true { a = [5, 6]; 0 } else { 1 })
  let explicit = borrowed(ref a, if true { a[0] = 7; 0 } else { 1 })
  let temp = borrowed(if true { a } else { [0, 1] }, if true { a[0] = 9; 0 } else { 1 })
  if owned != 1 || implicit != 5 || explicit != 7 || temp != 7 { return false }
  var x = 2
  let grown = add(inout x, if true {
    LOCALS
    x = 4
    3
  } else { 2 })
  if x != 7 || grown != x { return false }
  let v = pair(inout a[0], inout a[1])
  if v != 18 || a != [10, 8] { return false }
  let w = recur(inout a[1], 4)
  if w != 12 || a != [10, 12] { return false }
  let u = add(inout a[0], add(inout a[0], 3))
  u == 26 && a[0] == u
}
fn main() {
  let late = comptime calls()
  assert EARLY && late && calls()
}
""".replace("LOCALS", "\n    ".join(f"let _v{i} = {i}" for i in range(140)))
    snapshots = """module ct_snapshots
enum Stamp { pair([Int; 2], Int) }
fn snapshots() -> Bool {
  var a = [1, 2]
  let stamp = Stamp.pair(a, if true { a[0] = 3; 0 } else { 1 })
  let x = match stamp { .pair(xs, i) { xs[i] } }
  let y = (if true { a } else { [5, 6] })[if true { a[0] = 4; 0 } else { 1 }]
  if x != 1 || y != 3 || a[0] != 4 { return false }
  if a != (if true { a[0] = 5; [4, 2] } else { a }) { return false }
  let z = match a {
    _ if (if true { a[0] = 7; false } else { true }) { 0 }
    saved { saved[0] }
  }
  var total = 0
  for i in (if true { a } else { [1, 2] }) { total += i; a[1] = 10 }
  if z != 5 || total != 9 || a[1] != 10 { return false }
  var s = "abc"
  if !s.starts_with(if true { s = "xyz"; "a" } else { "x" }) { return false }
  if s.byte_at(if true { s = "abc"; 0usize } else { 1usize }) != 97u8 { return false }
  var words: List[String] = List.empty()
  words.push("old")
  words.push(if true { words = List.empty(); words.push("new"); "tail" } else { "x" })
  let text = words.join(if true { words[0] = "now"; "-" } else { "_" })
  text == "now-tail"
}
fn main() {
  let folded = comptime snapshots()
  assert folded && snapshots()
}
"""
    patterns = """module ct_patterns
const EARLY: Int = comptime steps()
const FIRST: Option[U8] = comptime Option.some(128 << 1)
const LAST: Result[Int, U8] = comptime Result.err(128 << 1)
enum Step {
  take(Int)
  stop
}
fn get(i: Int) -> Option[Int] { if i < 3 { Option.some(1) } else { Option.none } }
fn step(i: Int) -> Result[Int, Int] { if i < 5 { Result.ok(1) } else { Result.err(2) } }
fn steps() -> Int {
  var x = 0
  let i = 10
  while let false = x != 0 { x++; break }
  while let .take(i) = if x < 2 { Step.take(1) } else { Step.stop } { x += i }
  while let i = get(x) { x += i; continue }
  while let i = step(x) { x += i }
  while let (i, true) = (1, x < 6) { x += i }
  if let _ = get(x) { return 0 }
  if let _ = step(x) { return 0 }
  x + i
}
fn jumps(flag: Bool) -> Int {
  var v = 0
  for i in 5 {
    while let .some(j) = if flag && i == 1 { continue } else { get(4) } { v += j }
    match i {
      _ if (if flag && i == 3 { break } else { false }) { return 0 }
      _ { v += 10 }
    }
  }
  v
}
fn main() {
  let late = comptime steps()
  let a = comptime jumps(true)
  let b = comptime jumps(false)
  assert EARLY == 16 && late == EARLY && steps() == EARLY
  assert a == 20 && b == 50 && jumps(true) == a && jumps(false) == b
  if let v = FIRST { assert v == 0 } else { assert false }
  if let .err(e) = LAST { assert e == 0 } else { assert false }
}
"""
    for name, source in (("ct_calls", calls), ("ct_snapshots", snapshots), ("ct_patterns", patterns)):
        for flag in ("--release", "--no-opt"):
            _, _, err = build_and_run(td, name, source, extra_build_flags=[flag, "--verify-codegen"])
            check(err is None, f"{name} matches runtime under {flag}", err)

    # Invalid selectors trap before later operands. A valid saved selector
    # is checked again only after all remaining operands have completed.
    template = """module ct_order
fn update(inout x: Int, y: Int) -> Int { x += y; x }
fn read(ref x: Int, y: Int) -> Int { x + y }
fn clear(inout a: List[Int]) -> Int { a = List.empty(); 0 }
fn later() -> Int { panic("later") }
fn main() {
  let _ = comptime {
    var a: List[Int] = List.empty()
    a.push(1)
    EXPR
  }
}
"""
    bounds = "comptime list index out of bounds"
    for name, expr, message in (
        ("index_first", "a[1] = later()", bounds),
        ("before_grow", "a[1] += if true { a.push(2); 1 } else { 0 }", bounds),
        ("nested", "var b = [[1, 2]]; b[1][later()] += later()", "comptime array index out of bounds"),
        ("ref_first", "read(a[1], later())", bounds),
        ("inout_first", "update(inout a[1], later())", bounds),
        ("assign_recheck", "a[0] += clear(inout a)", bounds),
        ("ref_recheck", "read(a[0], clear(inout a))", bounds),
        ("inout_recheck", "update(inout a[0], clear(inout a))", bounds),
        ("rhs_first", "a[0] = if true { a = List.empty(); later() } else { 0 }", "comptime panic reached"),
        ("overflow", "a[0] += if true { a[0] = Int.max; 1 } else { 0 }", "comptime signed addition overflow"),
    ):
        path = os.path.join(td, "ct_order_" + name + ".swt")
        with open(path, "w") as f:
            f.write(template.replace("EXPR", expr))
        r = run_cmd([SWEAT, "check", path, "--no-cache", "--json"])
        diagnostics = [json.loads(line) for line in r.stderr.splitlines() if line.startswith("{")]
        errors = [(d["code"], d["message"]) for d in diagnostics if d["severity"] == "error"]
        check(r.returncode == 1 and errors == [("E1302", message)], "comptime order: " + name, r.stderr[:600])


def check_comptime_values(td):
    aggregates = r"""module ct_aggregates
use std.rt (to_int)
enum Label {
  point(x: Int, y: Int)
  missing
}
const BEFORE: Bool = comptime values()
const RAW: Bytes = b"\x00\xffA"
const FOLDED: List[U8] = comptime [0, 255, 65]
const COPY: Bytes = comptime {
  var xs = FOLDED
  xs[0] = RAW[2]
  xs
}
const NO_ROW: Option[[U8; TWO]] = comptime no_row()
const FAILED: Result[Option[[U8; 1+1]], String] = comptime failed()
const EMPTY: List[[U8; 2]] = comptime empty_rows()
const NONE: [[U8; TWO]; 0] = comptime []
const POINT: Label = comptime label()
fn size() -> Int { 2 }
fn no_row() -> Option[[U8; comptime size()]] { Option.none }
fn failed() -> Result[Option[[U8; TWO]], String] { Result.ok(Option.none) }
fn empty_rows() -> List[[U8; 1+1]] { List.empty() }
fn label() -> Label {
  var n = 0
  Label.point(y: if true { n++; n } else { 8 }, x: if true { n++; n } else { 9 })
}
fn label_value(p: Label) -> Int {
  match p { .point(x, y) { x*10+y } .missing { 0 } }
}
fn values() -> Bool {
  let TWO = 9
  let row: [U8; TWO] = [128 << 1; comptime { TWO }]
  var a = [(row, 1); 2]
  var xs = List.from(a)
  a[0].0[1] = 4
  xs[1].0[0] = 5
  let ys: List[(U8, Int)] = [(128 << 1, 2); 3]
  let words: List[String] = ["one", "two"]
  let opt: Option[Bytes] = Option.some([128 << 1, 1])
  if let bytes = opt { if bytes[0] != 0 { return false } } else { return false }
  if TWO != 9 || #row != 2usize || row[0] != 0 || words.join("-") != "one-two" { return false }
  if a[1].0[0] != 0 || a[0].0[1] != 4 || xs[0].0[1] != 0 || xs[1].0[0] != 5 { return false }
  let v = label_value(label())
  var ch = 'd'
  ch min= 'b'
  ch max= 'c'
  ch == 'c' && v == 21 && to_int(ys[0].0) == 0 && ys[2].1 == 2
}
fn main() {
  let after = comptime values()
  assert BEFORE && after && values()
  let raw = comptime RAW
  let copy = comptime COPY
  assert raw[0] == 0 && raw[1] == 255 && raw[2] == 65
  assert FOLDED[0] == 0 && copy[0] == 65 && copy[1] == 255
  let none = comptime no_row()
  assert none == NO_ROW && #EMPTY == 0usize && #NONE == 0usize
  let nested = comptime failed()
  if let opt = nested { assert opt == NO_ROW } else { assert false }
  if let opt = FAILED { assert opt == NO_ROW } else { assert false }
  let named = comptime label()
  assert label_value(named) == 21 && label_value(POINT) == 21
}
const TWO: Int = 2
"""
    returns = """module ct_returns
use std.rt (to_int)
const BEFORE: Int = comptime compute()
const NESTED: Int = comptime { let a = comptime { return 3 }; a + 4 }
const NARROW: U8 = comptime { return 500 - 499 }
fn compute() -> Int {
  let a = comptime { if true { return 3 } 8 }
  let b = comptime { return true }
  if b { a + 4 } else { 0 }
}
fn unit(x: Unit) -> Int { 1 }
fn probe(x: U8) -> Int {
  let nested = comptime {
    var y = 5
    let v = comptime { y++; return 3 }
    let z = loop { let n = comptime { return 4 }; break n + 1 }
    let q: U8 = comptime { return 500 - 499 }
    y + v + z + to_int(q)
  }
  let wide = comptime { if false { return 1u16 } return 1u8 }
  let narrow = comptime { for i in 0u8..0u8 { return i } return 128 << 1 }
  let query = comptime { let n: @type_of(x) = 128 << 1; if n == 0 { return (1u8, 2) } (3u8, 4) }
  let bare = comptime { return }
  let from_arg = comptime { let _ = panic(if true { return 7 } else { "never" }); 0 }
  assert nested == 15 && wide + 255 == 256 && narrow == 0 && unit(bare) == 1
  assert to_int(query.0) == 1 && query.1 == 2 && from_arg == 7
  x as Int
}
fn main() {
  let after = comptime compute()
  assert BEFORE == 7 && NESTED == 7 && NARROW == 1 && after == 7 && compute() == 7
  assert probe(3) == 3
}
"""
    choices = """module ct_static_choices
use std.rt (to_int)
const EARLY: Int = comptime evaluate()
type Needed = [U8; EARLY]
struct Row { small: U8, large: U16 }
fn never() -> U8 { panic("query operand executed") }
fn inactive() -> Bool { panic("discarded predicate executed") }
fn evaluate() -> Int {
  var sum = 0
  comptime for key in @field_names(Row) {
    let v: @field_type(Row, key) = 128 << 1
    let row = [v; @size_of(@type_of(v))]
    comptime if @size_of(@type_of(v)) == 1 {
      assert key == "small" && #row == 1usize && row[0] == 0
    } else if key == "large" {
      assert #row == 2usize && row[1] == 256
    } else if inactive() { missing() }
    let n = comptime {
      comptime if key == "small" { if false { return never() } }
      return 128 << 1
    }
    sum += to_int(n)
    comptime for inner in @field_names(Row) {
      comptime if inner == key { sum += @size_of(@field_type(Row, key)) }
    }
  }
  let x = 4u16
  if let x = Option.some(1u8) {
    comptime if @size_of(@type_of(x)) == 1 { sum++ } else { missing() }
  }
  match Option.some(1u8) {
    .some(x) if (comptime if @size_of(@type_of(x)) == 1 { true } else { missing() }) { sum++ }
    _ { panic("wrong arm") }
  }
  comptime if @size_of(@type_of(x)) == 2 { sum++ } else { missing() }
  let y: @type_of(never()) = 128 << 1
  let z = loop {
    comptime for key in @field_names(Row) {
      comptime if key == "large" { break 1 }
    }
    break 0
  }
  sum + to_int(y) + z
}
fn main() {
  let late = comptime evaluate()
  assert EARLY == 263 && late == EARLY && evaluate() == EARLY
  assert @len_of(Needed) == EARLY
}
"""
    for name, source in (("ct_aggregates", aggregates), ("ct_returns", returns),
                         ("ct_static_choices", choices)):
        for flag in ("--no-opt", "--release"):
            _, _, err = build_and_run(td, name, source, extra_build_flags=[flag, "--verify-codegen"])
            check(err is None, f"{name} matches runtime under {flag}", err)

    for name, body in (
        ("wrong_return", "if false { return true } 1"),
        ("wrong_fallthrough", "if true { return 1 } false"),
        ("bare_return", "if false { return } 1"),
        ("nested_return", "let a = comptime { if false { return false } 1 }; a"),
        ("nested_break", "loop { let a = comptime { if false { break } 1 }; break a }"),
        ("inactive", "if true { 3 } else { let q: U8 = false; 1 }"),
        ("unit_payload", "if true { Option.some(()) } else { Option.some(1u8) }"),
        ("wrong_length", "let a: [Int; 3] = [1; 2]; #a"),
    ):
        check_diag(td, "ct_" + name, "fn main() { let _ = comptime { " + body + " } }\n", "E0601")

    for name, body, reason in (
        ("huge", "let a = [(); 16777216]; #a", "step limit"),
        ("nested_budget", "let a = [[1; 2048]; 2048]; #a", "step limit"),
        ("bad_count", "let a = [1; true]; #a", "invalid array repeat length"),
        ("nested_range", "let x: U8 = comptime { return 256 }; x", "out of range"),
        ("narrow_zero", "let a: [U16; 0] = [255u8 + 1u8; 0]; #a", "overflow"),
        ("narrow_array", "let a = [1u8, 255 + 1, 2u16]; a[1]", "overflow"),
        ("narrow_cast", "(255u8 + 1u8) as U16", "overflow"),
        ("lossy_cast", "1u16 as U8", "lossy `as` cast"),
        ("break_width", "loop { if false { break 1u8 } break 255 + 1 }", "overflow"),
        ("return_width", "if false { return 1u8 } 255 + 1", "overflow"),
    ):
        path = os.path.join(td, "ct_" + name + ".swt")
        with open(path, "w") as f:
            f.write("fn main() { let _ = comptime { " + body + " } }\n")
        r = run_cmd([SWEAT, "check", path, "--no-cache", "--json"])
        diagnostics = [json.loads(line) for line in r.stderr.splitlines() if line.startswith("{")]
        errors = [d for d in diagnostics if d["severity"] == "error"]
        check(r.returncode == 1 and len(errors) == 1 and errors[0]["code"] == "E1302"
              and reason in errors[0]["message"], "comptime diagnostic: " + name, r.stderr[:600])


def check_handler_results(td):
    # `resume` takes the operation result but returns the handle result.
    # Early exits (including bare returns) must agree with the latter.
    template = """module main
effect Ask[T] { fn ask(x: Int) -> T }
fn main() {
  let answer = handle {
    BODY
  } with Ask[String] SHOTS {
    fn ask(x, resume) { CLAUSE }
  }
  assert answer
}
"""
    body = 'let text = perform Ask[String].ask(1)\n    text == "ok"'
    loop = "loop { let _ = perform Ask[String].ask(1) }"

    def program(clause, expr=body, shots=""):
        return template.replace("BODY", expr).replace("CLAUSE", clause).replace("SHOTS", shots)

    for name, clause in (
        ("abort_op_type", 'return "ok"'),
        ("bare_abort", "return"),
        ("conditional_abort", 'if x > 0 { return "ok" }\n      resume("ok")'),
        ("match_abort", 'match x { 1 { return "ok" } _ { true } }'),
        ("resume_argument", "return resume(true)"),
    ):
        check_diag(td, name, program(clause), "E0601")
    check_diag(td, "multi_abort", program('return "ok"', shots="multishot"), "E0601")
    check_diag(td, "conflicting_abort", program('if x > 0 { return true }\n      "ok"', loop), "E0601")
    check_diag(td, "discarded_resume", program(
        'if x > 0 { return true }\n      let _ = resume("ok")', loop), "E0601")
    for name, text in (
        ("abort_correct_type", program("return true")),
        ("return_resume", program('return resume("ok")')),
        ("infer_abort", program("return true", loop)),
        ("infer_resume", program('if x > 0 { return true }\n      resume("ok")', loop)),
    ):
        _, _, err = build_and_run(td, name, text, extra_build_flags=["--release", "--strip"])
        check(err is None, name, err)


def main():
    global SWEAT
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", default=SWEAT)
    args = ap.parse_args()
    SWEAT = args.compiler

    if not os.path.exists(SWEAT):
        print(f"ERROR: compiler not found at {SWEAT}", file=sys.stderr)
        sys.exit(2)

    with tempfile.TemporaryDirectory(prefix="sweat-eff-meta-") as td:
        print("=== 1. Algebraic Effects & Handlers ===")
        check_handler_results(td)

        check_diag(td, "missing_operation", """module missing_operation
fn main() { perform Missing() }
""", "E0200")
        check_diag(td, "missing_parameter_type", """module missing_parameter_type
fn declared(x) {}
""", "E0608")
        check_diag(td, "effect_parameter_limit", """module effect_parameter_limit
effect Columns[A, B, C, D, E] {
  fn last() -> E
}
""", "E0601")

        guard_program = """module main
struct Guard { log: Box[Int] }
impl Drop for Guard { fn drop(inout self) { self.log.set(self.log.get() + 1) } }
effect Next { fn get() -> Int }
fn take(g: Guard) {}
fn read(ref g: Guard) -> Int { g.log.get() }
fn run(log: Box[Int]) {
  let g = Guard(log: log)
  let n = handle {
    BODY
    perform Next.get()
  } with Next {
    fn get(resume) {
      ARM
      resume(2)
    }
  }
  assert n == 2 && log.get() == 0
}
fn main() {
  let log = Box.new(0)
  run(log)
  assert log.get() == 1
}
"""
        borrow = "assert read(ref g) == 0"
        for body, arm, label in (("take(g)", borrow, "body"), (borrow, "take(g)", "arm")):
            src = guard_program.replace("BODY", body).replace("ARM", arm)
            check_diag(td, "move_borrowed_handler_" + label, src, "E1048")
        src = guard_program.replace("BODY", borrow).replace("ARM", borrow)
        moved = src.replace("  let n = handle", "  take(g)\n  let n = handle")
        check_diag(td, "capture_moved_handler_resource", moved, "E1044")
        check_diag(td, "handler_respects_outer_borrow", """module main
effect Next { fn get() -> Int }
fn inc(inout value: Int) { value += 1 }
fn main() {
  var n = 1
  let saved = ref n
  let answer = handle {
    inc(inout n)
    perform Next.get()
  } with Next {
    fn get(resume) { resume(3) }
  }
  let _ = saved
  assert n == answer
}
""", "E1048")
        rr, _, err = build_and_run(td, "borrow_handler_resource", src)
        check(err is None, "handler body and operation can borrow an outer owner's value", str(err))

        # 1.1 Basic State effect + helper functions + zero leaks + static PIE check
        r, bpath, err = build_and_run(
            td,
            "eff_state",
            """module eff_state
use std.io (println)
use std.rt (heap_live_count)

effect State {
  fn get() -> Int
  fn put(v: Int)
}

fn inc(by: Int) State -> Int {
  let cur = perform State.get()
  perform State.put(cur + by)
  perform State.get()
}

fn compute() State -> Int {
  let a = inc(10)
  let b = inc(5)
  let c = inc(27)
  a + b + c
}

fn main() io {
  var st = 0
  let res = handle {
    compute()
  } with State {
    fn get(resume) {
      resume(st)
    }
    fn put(v, resume) {
      st = v
      resume(())
    }
  }
  assert res == 10 + 15 + 42
  assert st == 42
  assert heap_live_count() == 0
  println("state-ok:" + String.from_int(res) + ":" + String.from_int(st))
}
""",
        )
        ph = run_cmd(["readelf", "-l", bpath]) if err is None else None
        is_static_pie = ph is not None and ph.returncode == 0 and "INTERP" not in ph.stdout and "GNU_STACK" in ph.stdout
        check(
            err is None and r.stdout.strip() == "state-ok:67:42" and is_static_pie,
            "State effect (get/put, outer local mutation, static PIE, 0 leaks)",
            err or f"out={r.stdout!r}, static_pie={is_static_pie}",
        )

        # 1.2 Generic effect Ask[T] instantiated at Int and String simultaneously
        r, _, err = build_and_run(
            td,
            "eff_generic_ask",
            """module eff_generic_ask
use std.io (println)
use std.rt (heap_live_count)

effect Ask[T] {
  fn ask() -> T
}

fn greet_times() Ask[Int], Ask[String] -> String {
  let n = perform Ask[Int].ask()
  let who = perform Ask[String].ask()
  var out = ""
  for _ in 0..n {
    if out.len() > 0usize {
      out = out + ","
    }
    out = out + who
  }
  out
}

fn run_ask() -> String {
  let prefix = "hi-" + "sweat"
  handle {
    handle {
      greet_times()
    } with Ask[Int] {
      fn ask(resume) {
        resume(3)
      }
    }
  } with Ask[String] {
    fn ask(resume) {
      resume(prefix + "!")
    }
  }
}

fn main() io {
  let s = run_ask()
  assert s == "hi-sweat!,hi-sweat!,hi-sweat!"
  println(s)
  let live = heap_live_count()
  assert live == 1
}
""",
        )
        # Note: s is still alive at `let live = heap_live_count()`; verify 0 after inner block
        r2, _, err2 = build_and_run(
            td,
            "eff_generic_ask_zero",
            """module eff_generic_ask_zero
use std.io (println)
use std.rt (heap_live_count)

effect Ask[T] {
  fn ask() -> T
}

fn greet_times() Ask[Int], Ask[String] -> String {
  let n = perform Ask[Int].ask()
  let who = perform Ask[String].ask()
  var out = ""
  for _ in 0..n {
    if out.len() > 0usize {
      out = out + ","
    }
    out = out + who
  }
  out
}

fn test_generic() -> Bool {
  let prefix = "hi-" + "sweat"
  let s = handle {
    handle {
      greet_times()
    } with Ask[Int] {
      fn ask(resume) {
        resume(3)
      }
    }
  } with Ask[String] {
    fn ask(resume) {
      resume(prefix + "!")
    }
  }
  s == "hi-sweat!,hi-sweat!,hi-sweat!"
}

fn main() io {
  assert test_generic()
  assert heap_live_count() == 0
  println("ask-generic-ok")
}
""",
        )
        check(
            err is None and err2 is None and r2.stdout.strip() == "ask-generic-ok",
            "Generic effect Ask[T] (Ask[Int] + Ask[String] nested, 0 leaks)",
            (err or "") + (err2 or "") + (r2.stdout if r2 else ""),
        )

        # 1.3 Tail-resumptive O(1) stack stress test (10,000 performs in a loop)
        r, _, err = build_and_run(
            td,
            "eff_tail_stress",
            """module eff_tail_stress
use std.io (println)
use std.rt (heap_live_count)

effect Counter {
  fn next() -> Int
  fn add(d: Int)
}

fn run_loop(n: Int) Counter -> Int {
  var sum = 0
  for _ in 0..n {
    perform Counter.add(1)
    sum += perform Counter.next()
  }
  sum
}

fn main() io {
  var c = 0
  let total = handle {
    run_loop(10000)
  } with Counter {
    fn next(resume) {
      resume(c)
    }
    fn add(d, resume) {
      c += d
      resume()
    }
  }
  assert c == 10000
  assert total == 10000 * 10001 / 2
  assert heap_live_count() == 0
  println("tail-ok:" + String.from_int(total))
}
""",
        )
        check(
            err is None and r.stdout.strip() == "tail-ok:50005000",
            "Tail-resumptive O(1)-stack stress (20,000 performs, 0 leaks)",
            err or f"out={r.stdout!r}",
        )

        # 1.4 Non-tail-resumptive deep handlers (post-processing Int and heap String results)
        r, _, err = build_and_run(
            td,
            "eff_nontail_deep",
            """module eff_nontail_deep
use std.io (println)
use std.rt (heap_live_count)

effect Emit {
  fn emit(x: Int) -> Int
}

effect Tag {
  fn tag(name: String) -> String
}

fn do_emits() Emit -> Int {
  let a = perform Emit.emit(1)
  let b = perform Emit.emit(2)
  let c = perform Emit.emit(3)
  a + b + c
}

fn do_tags() Tag -> String {
  let a = perform Tag.tag("x" + "1")
  let b = perform Tag.tag("y" + "2")
  a + "+" + b
}

fn check_deep() -> Bool {
  /* Deep non-tail handler wraps each resume result: (((base)*2 + 1)*2 + 2)*2 + 3 */
  let v = handle {
    do_emits()
  } with Emit {
    fn emit(x, resume) {
      let rest = resume(x * 10)
      rest * 2 + x
    }
  }
  /* a=10, b=20, c=30 -> base=60. After c: 60*2+3=123; after b: 123*2+2=248; after a: 248*2+1=497 */
  if v != 497 {
    return false
  }
  let s = handle {
    do_tags()
  } with Tag {
    fn tag(name, resume) {
      let inner = resume("<" + name + ">")
      "[" + name + ":" + inner + "]"
    }
  }
  s == "[x1:[y2:<x1>+<y2>]]"
}

fn main() io {
  assert check_deep()
  assert heap_live_count() == 0
  println("nontail-deep-ok")
}
""",
        )
        check(
            err is None and r.stdout.strip() == "nontail-deep-ok",
            "Non-tail deep handlers (Int + heap String post-processing, 0 leaks)",
            err or f"out={r.stdout!r}",
        )

        # 1.5 Aborting handler unwinding deep call frames holding heap Strings, Lists, structs, multi-arg temps
        r, _, err = build_and_run(
            td,
            "eff_abort_noleak",
            """module eff_abort_noleak
use std.io (println)
use std.rt (heap_live_count)

effect Fail {
  fn raise(msg: String) -> Int
}

struct Holder {
  title: String
  items: List[String]
}

fn consume_pair(a: String, b: Int) -> String {
  a + ":" + String.from_int(b)
}

fn level2(prefix: String) Fail -> String {
  let local_s = prefix + "-level2-heap"
  var xs = List.empty.[String]()
  xs.push("alpha" + "-1")
  xs.push("beta" + "-2")
  let h = Holder(title: local_s + "-title", items: xs)
  /* Also test multi-arg temp ("temp-arg-" + prefix) alive while arg2 aborts! */
  let _ = consume_pair("temp-arg-" + prefix, perform Fail.raise("boom:" + h.title))
  "unreachable"
}

fn level1(n: Int) Fail -> String {
  let s1 = "frame-" + String.from_int(n)
  if n == 0 {
    return level2(s1)
  }
  var keep = List.empty.[String]()
  keep.push(s1 + "-item")
  let sub = level1(n - 1)
  s1 + "/" + sub
}

fn run_abort_test() -> String {
  handle {
    level1(4)
  } with Fail {
    fn raise(msg) {
      "caught(" + msg + ")"
    }
  }
}

fn main() io {
  var ok_all = true
  for _ in 0..20 {
    let out = run_abort_test()
    if out != "caught(boom:frame-0-level2-heap-title)" {
      ok_all = false
    }
  }
  assert ok_all
  assert heap_live_count() == 0
  println("abort-0leak-ok")
}
""",
        )
        check(
            err is None and r.stdout.strip() == "abort-0leak-ok",
            "Aborting handler across deep heap frames + multi-arg temps (0 leaks)",
            err or f"out={r.stdout!r}",
        )

        # 1.6 Composed/nested & chained handlers (State + Log + Fail) + outer abort from inner body & inner op
        r, _, err = build_and_run(
            td,
            "eff_composed",
            """module eff_composed
use std.io (println)
use std.rt (heap_live_count)

effect State {
  fn get() -> Int
  fn put(v: Int)
}

effect Log {
  fn log(msg: String)
}

effect Fail {
  fn abort(reason: String) -> Int
}

fn workflow(fail_at: Int) State, Log, Fail -> Int {
  var scratch = List.empty.[String]()
  for i in 1..=5 {
    let cur = perform State.get()
    let nxt = cur + i
    perform State.put(nxt)
    let entry = "step-" + String.from_int(i) + "=" + String.from_int(nxt)
    scratch.push(entry)
    perform Log.log(entry)
    if i == fail_at {
      let _ = perform Fail.abort("stopped-at-" + String.from_int(i))
    }
  }
  perform State.get()
}

fn test_chained_normal() -> Bool {
  var st = 0
  var logs = List.empty.[String]()
  let res = handle {
    workflow(99)
  } with State {
    fn get(resume) { resume(st) }
    fn put(v, resume) {
      st = v
      resume()
    }
  } with Log {
    fn log(msg, resume) {
      logs.push(msg)
      resume()
    }
  } with Fail {
    fn abort(reason) { -1 }
  }
  res == 15 && st == 15 && logs.len() == 5usize && logs[4] == "step-5=15"
}

fn test_chained_abort_across_nested() -> Bool {
  var st = 0
  var logs = List.empty.[String]()
  var err_msg = ""
  let res = handle {
    workflow(3)
  } with State {
    fn get(resume) { resume(st) }
    fn put(v, resume) {
      st = v
      resume()
    }
  } with Log {
    fn log(msg, resume) {
      logs.push(msg)
      resume()
    }
  } with Fail {
    fn abort(reason) {
      err_msg = reason
      -999
    }
  }
  res == -999 && st == 6 && logs.len() == 3usize && err_msg == "stopped-at-3"
}

fn test_outer_abort_from_inner_op() -> Bool {
  var count = 0
  let res = handle {
    handle {
      let inner_heap = "alive-" + "in-body"
      perform Log.log(inner_heap)
      100
    } with Log {
      fn log(msg, resume) {
        count += 1
        let op_heap = "alive-" + msg
        let _ = perform Fail.abort("op-failed:" + op_heap)
        resume()
      }
    }
  } with Fail {
    fn abort(reason) {
      if reason == "op-failed:alive-alive-in-body" { 777 } else { -1 }
    }
  }
  res == 777 && count == 1
}

fn main() io {
  assert test_chained_normal()
  assert test_chained_abort_across_nested()
  assert test_outer_abort_from_inner_op()
  assert heap_live_count() == 0
  println("composed-ok")
}
""",
        )
        check(
            err is None and r.stdout.strip() == "composed-ok",
            "Composed/chained State+Log+Fail handlers + cross-fiber abort (0 leaks)",
            err or f"out={r.stdout!r}",
        )

        # 1.6b Non-tail handler aborting on 2nd perform + large (>16B) struct/List return + inout param capture + nested same-effect shadowing
        r, _, err = build_and_run(
            td,
            "eff_adversarial",
            """module eff_adversarial
use std.io (println)
use std.rt (heap_live_count)

effect Step {
  fn step(tag: String, data: List[Int]) -> BigRes
}

effect State {
  fn get() -> Int
  fn put(v: Int)
}

struct BigRes {
  label: String
  extra: String
  nums: List[Int]
  code: Int
}

fn make_big(tag: String, code: Int) -> BigRes {
  var xs = List.empty.[Int]()
  xs.push(code)
  xs.push(code * 2)
  BigRes(label: "big-" + tag, extra: "ext-" + tag, nums: xs, code: code)
}

/* 1. Non-tail handler where 1st perform resumes, 2nd perform ABORTS -> 1st handler post-processes abort result! */
fn two_steps() Step -> BigRes {
  var d1 = List.empty.[Int]()
  d1.push(10)
  let r1 = perform Step.step("first", d1)
  let hold = "held-" + r1.label
  var d2 = List.empty.[Int]()
  d2.push(20)
  let r2 = perform Step.step("second", d2)
  BigRes(label: hold + "+" + r2.label, extra: "done", nums: r2.nums, code: r1.code + r2.code)
}

fn test_nontail_then_abort() -> Bool {
  var calls = 0
  let res = handle {
    two_steps()
  } with Step {
    fn step(tag, data, resume) {
      calls += 1
      if calls == 1 {
        let inner = resume(make_big(tag, data[0]))
        BigRes(label: "wrapped(" + inner.label + ")", extra: inner.extra, nums: inner.nums, code: inner.code + 100)
      } else {
        /* Abort on 2nd perform without calling resume! */
        make_big("aborted-" + tag, data[0] + 5)
      }
    }
  }
  calls == 2 && res.label == "wrapped(big-aborted-second)" && res.code == 125 && res.nums.len() == 2usize && res.nums[1] == 50
}

/* 2. Capturing inout parameters + closure inside handle body + shadowing same effect State */
fn run_with_inout(inout acc: Int, inout log: List[String]) -> Int {
  let outer_val = handle {
    let a = perform State.get()
    perform State.put(a + 10)
    /* Shadow State with an inner handler! */
    let inner_val = handle {
      let x = perform State.get()
      perform State.put(x + 7)
      let f = fn(k: Int) -> Int { k + acc }
      perform State.get() + f(1)
    } with State {
      fn get(resume) { resume(100) }
      fn put(v, resume) {
        log.push("inner:" + String.from_int(v))
        resume()
      }
    }
    let after = perform State.get()
    inner_val + after
  } with State {
    fn get(resume) { resume(acc) }
    fn put(v, resume) {
      acc = v
      log.push("outer:" + String.from_int(v))
      resume()
    }
  }
  outer_val
}

fn test_inout_shadow() -> Bool {
  var acc = 5
  var log = List.empty.[String]()
  let v = run_with_inout(inout acc, inout log)
  /* outer put -> acc=15; inner get=100, put(107) ignored by stateless get->100, f(1)=1+15=16 -> inner_val=116; after=15 -> v=131 */
  acc == 15 && v == 131 && log.len() == 2usize && log[0] == "outer:15" && log[1] == "inner:107"
}

fn main() io {
  assert test_nontail_then_abort()
  assert test_inout_shadow()
  assert heap_live_count() == 0
  println("eff-adv-ok")
}
""",
        )
        check(
            err is None and r.stdout.strip() == "eff-adv-ok",
            "Adversarial effects (non-tail->abort, >16B struct/List args & returns, inout capture, same-effect shadowing, 0 leaks)",
            err or f"out={r.stdout!r}",
        )

        # 1.6c Combined user effects + built-in io + fails E
        r, _, err = build_and_run(
            td,
            "eff_with_fails_io",
            """module eff_with_fails_io
use std.io (println)
use std.rt (heap_live_count)

effect Config {
  fn limit() -> Int
}

fn checked_val(x: Int) io fails String Config -> Int {
  let lim = perform Config.limit()
  if x > lim {
    fail "exceeded:" + String.from_int(x)
  }
  x * 2
}

fn test_fails_io() io -> Bool {
  let ok_r = handle {
    checked_val(4)
  } with Config {
    fn limit(resume) { resume(10) }
  }
  let err_r = handle {
    checked_val(15)
  } with Config {
    fn limit(resume) { resume(10) }
  }
  var ok_v = 0
  match ok_r {
    .ok(v) { ok_v = v }
    .err(_) { ok_v = -1 }
  }
  var err_s = ""
  match err_r {
    .ok(_) { err_s = "none" }
    .err(e) { err_s = e }
  }
  ok_v == 8 && err_s == "exceeded:15"
}

fn main() io {
  assert test_fails_io()
  assert heap_live_count() == 0
  println("eff-fails-io-ok")
}
""",
        )
        check(
            err is None and r.stdout.strip() == "eff-fails-io-ok",
            "Combined user effects + built-in io + fails E (0 leaks)",
            err or f"out={r.stdout!r}",
        )

        # 1.6d One-shot continuation safety (double resume in tail position traps cleanly with exit 101) + generic fn with handle/perform
        r, _, err = build_and_run(
            td,
            "eff_double_resume_trap",
            """module eff_double_resume_trap
effect Ping {
  fn ping() -> Int
}
fn main() {
  let _ = handle {
    perform Ping.ping() + 1
  } with Ping {
    fn ping(resume) {
      let _ = resume(10)
      resume(20)
    }
  }
}
""",
            expect_rc=101,
        )
        check(
            err is None and r.returncode == 101,
            "One-shot continuation enforces single resume (tail double-resume traps with exit 101)",
            err or f"rc={r.returncode}",
        )

        r, _, err = build_and_run(
            td,
            "eff_generic_fn_handle",
            """module eff_generic_fn_handle
use std.io (println)
use std.rt (heap_live_count)

effect Ask[T] {
  fn get() -> T
}

fn with_val[T](v: T) -> T {
  handle {
    perform Ask[T].get()
  } with Ask[T] {
    fn get(resume) { resume(v) }
  }
}

fn check_gen_handle() -> Bool {
  let a = with_val.[Int](42)
  let b = with_val.[String]("gen-" + "eff")
  a == 42 && b == "gen-eff"
}

fn main() io {
  assert check_gen_handle()
  assert heap_live_count() == 0
  println("eff-gen-fn-ok")
}
""",
        )
        check(
            err is None and r.stdout.strip() == "eff-gen-fn-ok",
            "Generic function monomorphizing `handle`/`perform Ask[T]` (Int & String, 0 leaks)",
            err or f"out={r.stdout!r}",
        )

        # Arguments and handler bodies can be the only references to globals.
        r, _, err = build_and_run(
            td, "effglobals",
            """module effglobals
use std.io (println)
var ARG: Int = 12
var BODY: Int = 30

effect Add[T] {
  fn adjust(n: T) -> T
}

fn compute() unsafe -> Int {
  let answer = handle {
    perform Add[Int].adjust(ARG)
  } with Add[Int] {
    fn adjust(n, resume) { resume(n + BODY) }
  }
  answer
}
fn main() io {
  let answer = unsafe { compute() }
  assert answer == 42
  println("{answer}")
}
""",
            extra_build_flags=["--release", "--strip"],
        )
        check(
            err is None and r.stdout.strip() == "42",
            "Retain globals referenced only by perform arguments and handler clauses",
            err or f"out={r.stdout!r}",
        )

        # 1.7 Compile-fail tests for static effect checking (E0801)
        check_diag(
            td,
            "eff_unhandled_perform",
            """module eff_unhandled_perform
effect State {
  fn get() -> Int
}
fn bad() -> Int {
  perform State.get()
}
fn main() {}
""",
            "E0801",
        )
        check_diag(
            td,
            "eff_unhandled_call",
            """module eff_unhandled_call
effect State {
  fn get() -> Int
}
fn needs_state() State -> Int {
  perform State.get()
}
fn caller() -> Int {
  needs_state()
}
fn main() {}
""",
            "E0801",
        )
        check_diag(
            td,
            "eff_main_unhandled",
            """module eff_main_unhandled
effect State {
  fn get() -> Int
}
fn main() State {
  let _ = perform State.get()
}
""",
            "E0801",
        )
        check_diag(
            td,
            "eff_missing_op",
            """module eff_missing_op
effect State {
  fn get() -> Int
  fn put(v: Int)
}
fn main() {
  let _ = handle {
    perform State.get()
  } with State {
    fn get(resume) { resume(0) }
  }
}
""",
            "E0801",
        )
        check_diag(
            td,
            "eff_generic_mismatch",
            """module eff_generic_mismatch
effect Ask[T] {
  fn ask() -> T
}
fn main() {
  let _ = handle {
    perform Ask[String].ask()
  } with Ask[Int] {
    fn ask(resume) { resume(1) }
  }
}
""",
            "E0801",
        )

        print("\n=== 2. Compile-Time Evaluation (`comptime`) ===")

        # 2.1 comptime fn (factorial, fib, lookup table, bitwise, loops, structs, strings) + zero runtime cost proof
        r, bpath, err = build_and_run(
            td,
            "comptime_eval",
            """module comptime_eval
use std.io (println)
use std.rt (heap_live_count)

struct Pair {
  a: Int
  b: Int
}

comptime fn ct_fact_only_at_compile_time(n: Int) -> Int {
  if n <= 1 {
    return 1
  }
  n * ct_fact_only_at_compile_time(n - 1)
}

comptime fn ct_fib(n: Int) -> Int {
  var a = 0
  var b = 1
  for _ in 0..n {
    let t = a + b
    a = b
    b = t
  }
  a
}

comptime fn ct_squares() -> [Int; 8] {
  var arr = [0, 0, 0, 0, 0, 0, 0, 0]
  for i in 0..8 {
    arr[i] = i * i
  }
  arr
}

comptime fn ct_hash_mix(x: Int) -> Int {
  ((x ^ 0x55aa) << 2) | (x & 7)
}

comptime fn ct_make_pair(x: Int) -> Pair {
  Pair(a: x + 1, b: x * 2)
}

comptime fn ct_banner(label: String, n: Int) -> String {
  label + "=" + String.from_int(ct_fact_only_at_compile_time(n))
}

const DEAD_AND: Bool = false && (1 / 0 == 0)
const DEAD_OR: Bool = true || (1 / 0 == 0)
const FACT_10: Int = comptime ct_fact_only_at_compile_time(10)
const SQUARES: [Int; 8] = comptime { ct_squares() }
const BANNER: String = comptime ct_banner("fact10", 10)

fn main() io {
  let f10 = comptime ct_fact_only_at_compile_time(10)
  let fib12 = comptime { ct_fib(12) }
  let mix = comptime ct_hash_mix(42)
  let p = comptime ct_make_pair(20)
  let s = comptime {
    var acc = 0
    for i in 1..=10 {
      if i % 2 == 0 {
        acc += i
      }
    }
    acc
  }
  assert !DEAD_AND && DEAD_OR
  let shifted = comptime { 256i64 << 1u8 }
  let signed_shift = comptime { -256i64 >> 2u8 }
  assert shifted == 512i64 && signed_shift == -64i64
  assert FACT_10 == 3628800
  assert f10 == 3628800
  assert fib12 == 144
  assert mix == (((42 ^ 0x55aa) << 2) | (42 & 7))
  assert p.a == 21 && p.b == 40
  assert s == 30
  assert SQUARES[0] == 0 && SQUARES[5] == 25 && SQUARES[7] == 49
  assert BANNER == "fact10=3628800"
  assert heap_live_count() == 0
  println("comptime-ok:" + BANNER + ":" + String.from_int(fib12))
}
""",
        )
        # Verify ct_fact_only_at_compile_time was completely folded away & absent from ELF symtab!
        sym_r = run_cmd(["readelf", "-sW", bpath]) if err is None else None
        folded_away = sym_r is not None and sym_r.returncode == 0 and "ct_fact_only_at_compile_time" not in sym_r.stdout
        check(
            err is None and r.stdout.strip() == "comptime-ok:fact10=3628800:144" and folded_away,
            "comptime fn/block/expr (factorial, fib, lookup table, structs, strings, 0 runtime code/DCE)",
            err or f"out={r.stdout!r}, folded_away={folded_away}",
        )

        # Run identical source at compile time and at runtime. Unsuffixed
        # literals must acquire the destination width before a shift or add.
        widths = """module ct_widths
struct Tiny { value: U8 }
enum Cell { small(U8) }
const EARLY: Bool = comptime argument(128)
comptime fn argument(x: U8) -> Bool { (x << 1) == 0 }
comptime fn high(x: U64) -> Bool { x > 1 }
comptime fn shifted(explicit: Bool) -> U8 {
  if explicit { return 128 << 1 }
  if argument(128) { 64 << 2 } else { 1 }
}
comptime fn storage() -> Bool {
  var x: U8 = 0
  x = 128
  let y: I8 = 64 << 1
  var xs: [U8; 2] = [128, 0]
  xs[1] = 128
  var items: List[U8] = List.empty()
  items.push(128)
  let tiny = Tiny(value: 128 << 1)
  let cell = Cell.small(128)
  let ok = match cell { .small(v) { (v << 1) == 0 } }
  let scalar = ok && (x << 1) == 0 && y == -128 && tiny.value == 0
  scalar && (xs[0] << 1) == 0 && (xs[1] << 1) == 0 && (items[0] << 1) == 0
}
fn main() {
  let a = comptime storage()
  let b = comptime high(18446744073709551615)
  let c = comptime shifted(true)
  let d = comptime shifted(false)
  assert EARLY && argument(128)
  assert a && storage()
  assert b && high(18446744073709551615)
  assert c == 0 && shifted(true) == c
  assert d == 0 && shifted(false) == d
}
"""
        ranges = """module ct_ranges
comptime fn count() -> Int {
  var n = 0
  for _ in 9223372036854775806..=9223372036854775807 { n += 1 }
  for _ in 9223372036854775807u64..=9223372036854775808u64 { n += 10 }
  for _ in 18446744073709551615u64..=18446744073709551615u64 { n += 100 }
  for _ in 18446744073709551615u64..0u64 { n += 1000 }
  for _ in -1..1 { n += 10000 }
  n
}
fn main() {
  let computed = comptime count()
  assert computed == 20122 && count() == computed
}
"""
        for name, src in [("ct_widths", widths), ("ct_ranges", ranges)]:
            for flag in ["--no-opt", "--release"]:
                _, _, err = build_and_run(td, name, src, extra_build_flags=[flag])
                check(err is None, f"{name} matches runtime under {flag}", err)

        check_comptime_places(td)
        check_comptime_values(td)

        # 2.1b Advanced comptime (enum + match + while + loop/break + tuples + negative ints + dual compile/runtime comptime fn)
        r, _, err = build_and_run(
            td,
            "comptime_adv",
            """module comptime_adv
use std.io (println)
use std.rt (heap_live_count)

enum Op {
  add(Int, Int)
  sub(Int, Int)
  neg(Int)
}

comptime fn eval_op(op: Op) -> Int {
  match op {
    .add(a, b) { a + b }
    .sub(a, b) { a - b }
    .neg(x) { -x }
  }
}

comptime fn sum_while(n: Int) -> Int {
  var i = 0
  var acc = 0
  while i <= n {
    acc += i
    i += 1
  }
  acc
}

comptime fn find_first_cube_over(lim: Int) -> (Int, Int) {
  var k = 1
  let found = loop {
    if k * k * k > lim {
      break k
    }
    k += 1
  }
  (found, found * found * found)
}

fn main() io {
  let r1 = comptime eval_op(Op.add(17, 25))
  let r2 = comptime eval_op(Op.neg(99))
  let r3 = comptime sum_while(10)
  let (t0, t1) = comptime find_first_cube_over(100)
  /* Also call comptime fn at runtime! */
  var rt_n = 5
  rt_n += 5
  let r4 = sum_while(rt_n)
  assert r1 == 42
  assert r2 == -99
  assert r3 == 55
  assert r4 == 55
  assert t0 == 5 && t1 == 125
  assert heap_live_count() == 0
  println("comptime-adv-ok:" + String.from_int(r2) + ":" + String.from_int(t1))
}
""",
        )
        check(
            err is None and r.stdout.strip() == "comptime-adv-ok:-99:125",
            "Advanced comptime (enum/match, while, loop/break, tuples, negative ints, dual compile/runtime call, 0 leaks)",
            err or f"out={r.stdout!r}",
        )

        # 2.2 Compile-fail tests for illegal comptime operations (E1302)
        # Evaluate lexical names before falling back to the prelude or a
        # module declaration. A callee has its own locals and type names.
        bounds = """module comptime_shadow
struct Bounds { min: Int, max: Int }
const LIMIT: Int = 77
fn answer() -> Int { 42 }
"""
        for case, signature, expression in (
            ("integer_type", "Int: Bounds", "Int.max"),
            ("module_const", "LIMIT: Int", "LIMIT"),
            ("function", "answer: Int", "answer()"),
        ):
            check_diag(
                td, "comptime_shadows_" + case,
                bounds + f"fn f({signature}) -> Int {{ comptime {{ {expression} }} }}\nfn main() {{}}\n",
                "E1302",
            )
        _, _, error = build_and_run(td, "comptime_own_scope", bounds + """
comptime fn builtin() -> Int { Int.min + Int.max }
comptime fn parameter(Int: Bounds) -> Int { Int.max + Int.min }
fn caller(Int: Bounds, LIMIT: Int) -> Int {
  let a = comptime { let Int = Bounds(min: -11, max: 13); Int.max + Int.min }
  let b = comptime { let LIMIT = 3; LIMIT }
  let c = comptime builtin()
  a + b + c + Int.max + LIMIT
}
const C: Int = comptime parameter(Bounds(min: -11, max: 13))
fn main() {
  let b = Bounds(min: -11, max: 13)
  assert C == 2
  assert caller(b, 2) == 19
  if C == 2 { let U64 = b; assert U64.max == 13 }
  assert comptime { U64.max } == 18446744073709551615u64
}
""")
        check("comptime locals shadow builtins only in their own lexical frame", error is None, error)
        check_diag(
            td,
            "comptime_runtime_var",
            """module comptime_runtime_var
fn main() {
  let rt = 42
  let _ = comptime { rt + 1 }
}
""",
            "E1302",
        )
        check_diag(
            td,
            "comptime_io_call",
            """module comptime_io_call
use std.io (println)
fn main() io {
  let _ = comptime {
    println("nope")
    1
  }
}
""",
            "E1302",
        )
        check_diag(
            td,
            "comptime_unsafe_block",
            """module comptime_unsafe_block
fn main() unsafe {
  let _ = comptime {
    unsafe { 1 }
  }
}
""",
            "E1302",
        )
        check_diag(
            td,
            "comptime_fn_io",
            """module comptime_fn_io
use std.io (println)
comptime fn bad_io() io -> Int {
  println("illegal")
  1
}
fn main() {}
""",
            "E1302",
        )
        check_diag(
            td,
            "comptime_div_zero",
            """module comptime_div_zero
fn main() {
  let _ = comptime { 10 / 0 }
}
""",
            "E1302",
        )
        check_diag(
            td,
            "comptime_div_ovf",
            """module comptime_div_ovf
fn main() {
  let _ = comptime { (-9223372036854775807 - 1) / -1 }
}
""",
            "E1302",
        )
        check_diag(
            td,
            "comptime_shift_oob",
            """module comptime_shift_oob
fn main() {
  let _ = comptime { 1 << 64 }
}
""",
            "E1302",
        )
        check_diag(
            td,
            "comptime_structural_custom_eq",
            """module comptime_structural_custom_eq
struct E {
  v: Int
  tag: Int
}
impl Eq for E {
  fn eq(ref self, ref o: E) -> Bool {
    self.v == o.v
  }
}
fn main() {
  let _ = comptime { [E(v: 1, tag: 10)] == [E(v: 1, tag: 99)] }
}
""",
            "E1302",
        )
        check_diag(
            td,
            "comptime_overload_custom_eq",
            """module comptime_overload_custom_eq
struct E {
  v: Int
  tag: Int
}
impl Eq for E {
  fn eq(ref self, ref o: E) -> Bool {
    self.v == o.v
  }
}
fn main() {
  let _ = comptime { E(v: 1, tag: 10) == E(v: 1, tag: 99) }
}
""",
            "E1302",
        )
        check_diag(td, "comptime_inherent_eq", """module comptime_inherent_eq
struct E { n: Int }
impl E { fn eq(ref self, ref other: E) -> Bool { true } }
fn main() { let _ = comptime { (0, [E(n: 1)]) != (0, [E(n: 2)]) } }
""", "E1302")
        _, _, err = build_and_run(td, "comptime_scalar_eq_ok", """module comptime_scalar_eq_ok
fn main() {
  let a = comptime { [1, 2] == [1, 2] }
  let b = comptime { (1, "x") == (1, "x") }
  let c = comptime { [1, 2] != [1, 3] }
  assert a && b && c
}
""")
        check(err is None, "scalar aggregate equality still folds in comptime", err)
        check_diag(
            td,
            "comptime_effect_perform",
            """module comptime_effect_perform
effect E {
  fn op() -> Int
}
fn main() {
  let _ = handle {
    comptime { perform E.op() }
  } with E {
    fn op(resume) { resume(1) }
  }
}
""",
            "E1302",
        )

        print("\n=== 3. Compile-Time Type Reflection Intrinsics ===")

        r, _, err = build_and_run(
            td,
            "reflect_test",
            """module reflect_test
use std.io (println)
use std.rt (heap_live_count)

struct Point {
  x: Int
  y: Int
}

struct Mixed {
  flag: Bool
  count: Int
  tag: U8
}

fn size_of_t[T]() -> Int {
  @size_of(T)
}

fn name_of_t[T]() -> String {
  @type_name(T)
}

fn field_count_t[T]() -> Int {
  @field_count(T)
}

const POINT_FIELD_CSV: String = comptime { @field_names(Point).join(",") }
const MIXED_SZ: Int = comptime @size_of(Mixed)

fn check_reflection() -> Bool {
  if @type_name(Int) != "Int" { return false }
  if @type_name(Bool) != "Bool" { return false }
  if @type_name(String) != "String" { return false }
  if @type_name(Point) != "Point" { return false }
  if @size_of(U8) != 1 || @align_of(U8) != 1 { return false }
  if @size_of(Int) != 8 || @align_of(Int) != 8 { return false }
  if @size_of(Point) != 16 || @align_of(Point) != 8 { return false }
  if @field_count(Point) != 2 { return false }
  if @field_count(Mixed) != 3 { return false }
  if @field_count(Int) != 0 { return false }
  if size_of_t.[Point]() != 16 { return false }
  if name_of_t.[Mixed]() != "Mixed" { return false }
  if field_count_t.[Mixed]() != 3 { return false }
  if POINT_FIELD_CSV != "x,y" { return false }
  if MIXED_SZ != @size_of(Mixed) { return false }
  let fnames = @field_names(Mixed)
  if fnames.len() != 3usize { return false }
  if fnames[0] != "flag" || fnames[1] != "count" || fnames[2] != "tag" { return false }
  let empty_f = @field_names(Int)
  if empty_f.len() != 0usize { return false }
  true
}

fn main() io {
  assert check_reflection()
  assert heap_live_count() == 0
  println("reflect-ok:" + POINT_FIELD_CSV + ":" + String.from_int(MIXED_SZ))
}
""",
        )
        check(
            err is None and r.stdout.strip() == "reflect-ok:x,y:24",
            "Reflection intrinsics (@type_name/@size_of/@align_of/@field_count/@field_names, generics, comptime, 0 leaks)",
            err or f"out={r.stdout!r}",
        )

        # 3.2 Reflection on tuples, arrays, generic structs
        r, _, err = build_and_run(
            td,
            "reflect_more",
            """module reflect_more
use std.io (println)
use std.rt (heap_live_count)

struct Box[T] {
  value: T
  tag: Int
}

fn check_more() -> Bool {
  if @size_of([Int; 4]) != 32 || @align_of([Int; 4]) != 8 { return false }
  if @size_of((Int, Bool)) != 16 { return false }
  if @field_count((Int, Bool)) != 2 { return false }
  if @field_count(Box[Int]) != 2 { return false }
  if @size_of(Box[Int]) != 16 { return false }
  let bnames = @field_names(Box[String])
  if bnames.len() != 2usize || bnames[0] != "value" || bnames[1] != "tag" { return false }
  if @type_name([U8; 4]) != "[U8; 4]" { return false }
  true
}

fn main() io {
  assert check_more()
  assert heap_live_count() == 0
  println("reflect-more-ok")
}
""",
        )
        check(
            err is None and r.stdout.strip() == "reflect-more-ok",
            "Reflection on arrays, tuples, and generic structs (0 leaks)",
            err or f"out={r.stdout!r}",
        )

        print("\n=== 4. Hygienic Compile-Time `macro` Definitions ===")

        # 4.1 Hygienic assert_eq + gensym non-capture proof + expression/statement/item/nested macros
        r, _, err = build_and_run(
            td,
            "macro_hygiene",
            """module macro_hygiene
use std.io (println)
use std.rt (heap_live_count)

macro assert_eq(a, b) {
  let __lhs = $a
  let __rhs = $b
  if __lhs != __rhs {
    panic("assert_eq failed")
  }
}

macro double(x) {
  $x + $x
}

macro max_of(a, b) {
  {
    let __ma = $a
    let __mb = $b
    if __ma > __mb { __ma } else { __mb }
  }
}

macro swap(a, b) {
  let tmp = $a
  $a = $b
  $b = tmp
}

macro quadruple(x) {
  double(double($x))
}

macro def_adder(name, delta) {
  fn $name(v: Int) -> Int {
    v + $delta
  }
}

def_adder(add_ten, 10)
def_adder!(add_hundred, 100)

fn check_macros() -> Bool {
  /* Hygiene test 1: caller defines __lhs and __rhs AND passes them into assert_eq! */
  let __lhs = 42
  let __rhs = 42
  assert_eq(__lhs, __rhs)
  assert_eq!(__lhs + 1, 43)
  if __lhs != 42 || __rhs != 42 { return false }

  /* Hygiene test 2: caller has `tmp` AND calls `swap(tmp, other)`! */
  var tmp = 100
  var other = 200
  swap(tmp, other)
  if tmp != 200 || other != 100 { return false }

  /* Precedence safety in expression macros */
  let d = double(1 + 2) * 3
  assert_eq(d, 18)
  let q = quadruple(2 + 3)
  assert_eq(q, 20)

  /* Expression macro with macro-local bindings */
  let __ma = 999
  let m = max_of(12, 34)
  assert_eq(m, 34)
  assert_eq(__ma, 999)

  /* Heap String hygiene (0 leaks) */
  let s1 = "hel" + "lo"
  let s2 = "he" + "llo"
  assert_eq(s1, s2)

  /* Item macros */
  assert_eq(add_ten(5), 15)
  assert_eq(add_hundred(5), 105)
  true
}

fn main() io {
  assert check_macros()
  assert heap_live_count() == 0
  println("macro-hygiene-ok")
}
""",
        )
        check(
            err is None and r.stdout.strip() == "macro-hygiene-ok",
            "Hygienic macros (assert_eq, gensym non-capture, swap, expr/item/nested macros, ! syntax, 0 leaks)",
            err or f"out={r.stdout!r}",
        )

        # 4.2 Verify assert_eq macro actually traps (exit 101) on mismatch!
        r, _, err = build_and_run(
            td,
            "macro_assert_eq_fail",
            """module macro_assert_eq_fail
macro assert_eq(a, b) {
  let __lhs = $a
  let __rhs = $b
  if __lhs != __rhs { panic("assert_eq failed") }
}
fn main() {
  assert_eq(10, 20)
}
""",
            expect_rc=101,
        )
        check(
            err is None and r.returncode == 101,
            "Hygienic assert_eq macro panics with exit 101 on mismatch",
            err or f"rc={r.returncode}",
        )

        # 4.3 Macro defined AFTER caller, nested parens/commas in args, `for` loop hygiene, macro inside handle & comptime, and E0605 arg-count mismatch
        r, _, err = build_and_run(
            td,
            "macro_adv",
            """module macro_adv
use std.io (println)
use std.rt (heap_live_count)

effect Counter {
  fn bump() -> Int
}

fn add2(x: Int, y: Int) -> Int {
  x + y
}

fn main() io {
  /* Call macro BEFORE its definition (forward prescan!) with commas inside nested args */
  let arr = [3, 4]
  check_eq_later(add2(1, 2), arr[0])

  /* Hygienic `for i in 0..n` does not collide with caller's `i` */
  let i = 777
  var acc = 0
  repeat3(acc += 10)
  check_eq_later(i, 777)
  check_eq_later(acc, 30)

  /* Macro inside handle block & comptime block */
  var cnt = 0
  let hv = handle {
    let a = perform Counter.bump()
    let b = perform Counter.bump()
    check_eq_later(a, 1)
    check_eq_later(b, 2)
    a + b
  } with Counter {
    fn bump(resume) {
      cnt += 1
      resume(cnt)
    }
  }
  let cv = comptime { sum_pair(19, 23) }
  check_eq_later(hv, 3)
  check_eq_later(cv, 42)
  assert heap_live_count() == 0
  println("macro-adv-ok")
}

macro check_eq_later(a, b) {
  let __l = $a
  let __r = $b
  if __l != __r {
    panic("check_eq_later failed")
  }
}

macro repeat3(body) {
  for i in 0..3 {
    $body
  }
}

macro sum_pair(x, y) {
  $x + $y
}
""",
        )
        check(
            err is None and r.stdout.strip() == "macro-adv-ok",
            "Advanced macros (forward def, nested comma args, `for` hygiene, inside handle & comptime, 0 leaks)",
            err or f"out={r.stdout!r}",
        )
        check_diag(
            td,
            "macro_bad_arity",
            """module macro_bad_arity
macro pair_sum(a, b) { $a + $b }
fn main() {
  let _ = pair_sum(1)
}
""",
            "E0605",
        )

        # One error must stop pending sibling expansions. Interpolation
        # reparses the string after the containing macro parser returns.
        limits = {
            "expr": "macro a() { a!() + a!() }\nfn main() { let _ = a!() }",
            "items": "macro a() { b!() b!() }\nmacro b() { a!() a!() }\na!()\nfn main() {}",
            "string": 'macro a() { "{a!()}{a!()}" }\nfn main() { let _ = a!() }',
            "mutual": 'macro a() { "{b!()}" }\nmacro b() { a!() }\nfn main() { let _ = b!() }',
            "arguments": ("macro d(x) { $x + $x }\nfn main() { let _ = "
                          + "d!(" * 22 + "1" + ")" * 22 + " }"),
            "tokens": ("macro repeated(x) { " + " + ".join(["$x"] * 1024)
                       + " }\nfn main() { let _ = repeated!(" + "+".join(["1"] * 512) + ") }"),
        }
        for name, src in limits.items():
            path = os.path.join(td, f"macro_limit_{name}.swt")
            with open(path, "w") as f:
                f.write(src + "\n")
            r = run_cmd([SWEAT, "check", path, "--json", "--no-cache"])
            codes = [json.loads(line).get("code") for line in r.stderr.splitlines() if line.startswith("{")]
            check(r.returncode == 1 and codes == ["E1501"], f"shared macro limit: {name}", r.stderr[:400])

        print("\n=== 5. Regression Tests (Effect Soundness, Comptime Overflow/Depth, Multithreaded TLS, Generic Comptime) ===")
        # 5.1 Effect soundness: first-class fn value, HOF .map(), closure effect decl, trait impl effect mismatch
        check_diag(
            td,
            "eff_fn_ref_bypass",
            """module eff_fn_ref_bypass
effect Ask { fn ask() -> Int }
fn needs_ask() Ask -> Int { perform Ask.ask() }
fn main() {
  let g = needs_ask
  let _ = g()
}
""",
            "E0801",
        )
        check_diag(
            td,
            "eff_hof_map_bypass",
            """module eff_hof_map_bypass
effect Ask { fn ask() -> Int }
fn bump(x: Int) Ask -> Int { x + perform Ask.ask() }
fn apply(f: fn(Int) -> Int, x: Int) -> Int { f(x) }
fn main() {
  var xs = List.empty.[Int]()
  xs.push(1)
  let _ = xs.map(bump)
  let _ = apply(bump, 1)
}
""",
            "E0801",
        )
        check_diag(
            td,
            "eff_closure_user_eff",
            """module eff_closure_user_eff
effect Ask { fn ask() -> Int }
fn main() {
  let f = fn(x: Int) Ask -> Int { x + perform Ask.ask() }
  let _ = f(1)
}
""",
            "E0801",
        )
        check_diag(
            td,
            "eff_trait_impl_mismatch",
            """module eff_trait_impl_mismatch
effect Ask { fn ask() -> Int }
trait Runner {
  fn run(self) -> Int
}
struct Bad { v: Int }
impl Runner for Bad {
  fn run(self) Ask -> Int { self.v + perform Ask.ask() }
}
fn main() {}
""",
            "E0801",
        )

        # 5.2 `return` inside handle body rejected (E0601), while `return` inside handler op clause works (0 leaks)
        check_diag(
            td,
            "eff_return_in_handle_body",
            """module eff_return_in_handle_body
effect Ask { fn ask() -> Int }
fn bad() -> Int {
  handle {
    return 42
  } with Ask {
    fn ask(resume) { resume(1) }
  }
}
fn main() { let _ = bad() }
""",
            "E0601",
        )
        r, _, err = build_and_run(
            td,
            "eff_return_in_handler_op",
            """module eff_return_in_handler_op
use std.io (println)
use std.rt (heap_live_count, to_int)

effect Gate { fn check(x: Int) -> Int }

fn run_gate(limit: Int) -> Int {
  handle {
    let s = "held-" + String.from_int(limit)
    let a = perform Gate.check(5)
    let b = perform Gate.check(20)
    a + b + to_int(s.len())
  } with Gate {
    fn check(x, resume) {
      if x > limit {
        return 999
      }
      resume(x * 2)
    }
  }
}

fn main() io {
  assert run_gate(10) == 999
  assert run_gate(30) == 50 + 7
  assert heap_live_count() == 0
  println("ret-in-op-ok")
}
""",
        )
        check(
            err is None and r.stdout.strip() == "ret-in-op-ok",
            "`return` inside handler op clause cleanly aborts/returns with 0 leaks",
            err or f"out={r.stdout!r}",
        )

        # 5.3 Comptime infinite/deep recursion must fail cleanly with E1302 (no SIGSEGV), while depth-50 succeeds
        check_diag(
            td,
            "ct_infinite_recursion",
            """module ct_infinite_recursion
comptime fn inf(n: Int) -> Int { inf(n + 1) }
fn main() {
  let _ = comptime { inf(0) }
}
""",
            "E1302",
        )
        check_diag(
            td,
            "ct_deep_recursion_200",
            """module ct_deep_recursion_200
comptime fn rec(n: Int) -> Int {
  if n == 0 { 0 } else { 1 + rec(n - 1) }
}
fn main() {
  let _ = comptime { rec(200) }
}
""",
            "E1302",
        )
        r, _, err = build_and_run(
            td,
            "ct_recursion_50_ok",
            """module ct_recursion_50_ok
use std.io (println)
comptime fn rec(n: Int) -> Int {
  if n == 0 { 0 } else { 1 + rec(n - 1) }
}
fn main() io {
  let v = comptime { rec(50) }
  assert v == 50
  println("ct-rec50-ok")
}
""",
        )
        check(
            err is None and r.stdout.strip() == "ct-rec50-ok",
            "Comptime recursion depth 50 succeeds while depth 200/infinite cleanly emit E1302",
            err or f"out={r.stdout!r}",
        )

        # 5.4 Comptime checked integer arithmetic overflow/underflow & narrowing (E1302) + explicit wrapping OK
        for tname, expr in [
            ("ct_ovf_i64_add", "9223372036854775807 + 1"),
            ("ct_ovf_u64_sub", "0u64 - 1u64"),
            ("ct_ovf_i64_mul", "100000000000 * 100000000000"),
            ("ct_ovf_u8_add", "255u8 + 1u8"),
            ("ct_ovf_u8_sub", "0u8 - 1u8"),
            ("ct_ovf_i8_add", "127i8 + 1i8"),
            ("ct_ovf_i32_mul", "100000i32 * 100000i32"),
            ("ct_ovf_i64_neg_min", "let m = -9223372036854775807 - 1\n  -m"),
            ("ct_ovf_u8_operand_range", "255u8 + 256"),
            ("ct_ovf_let_narrow", "let x: U8 = 300\n  x"),
            ("ct_ovf_assign", "var x: U8 = 0\n  x = 255\n  x += 1\n  x == 0"),
            ("ct_ovf_intermediate", "let x: U8 = (255 + 1) - 1\n  x == 255"),
            ("ct_shift_width", "var x: U8 = 0\n  x = 1\n  (x << 8) == 0"),
        ]:
            check_diag(
                td,
                tname,
                f"""module {tname}
fn main() {{
  let _ = comptime {{
  {expr}
  }}
}}
""",
                "E1302",
            )
        r, _, err = build_and_run(
            td,
            "ct_wrapping_and_min_ok",
            """module ct_wrapping_and_min_ok
use std.io (println)
use std.rt (wrapping_add, wrapping_sub, wrapping_mul)

fn main() io {
  let w1: U8 = comptime { wrapping_add(255u8, 1u8) }
  let w2: U8 = comptime { wrapping_sub(0u8, 1u8) }
  let w3: U8 = comptime { wrapping_mul(100u8, 3u8) }
  let m8: I8 = comptime { -128i8 }
  let m16: I16 = comptime { -32768i16 }
  let m32: I32 = comptime { -2147483648i32 }
  let m64: Int = comptime { -9223372036854775807 - 1 }
  assert w1 == 0u8
  assert w2 == 255u8
  assert w3 == 44u8
  assert m8 == -128i8
  assert m16 == -32768i16
  assert m32 == -2147483648i32
  assert m64 == -9223372036854775807 - 1
  println("ct-wrap-min-ok")
}
""",
        )
        check(
            err is None and r.stdout.strip() == "ct-wrap-min-ok",
            "Comptime explicit wrapping_* at narrow widths + signed MIN literals succeed",
            err or f"out={r.stdout!r}",
        )

        # 5.5 Multi-threaded algebraic effects (per-TID TLS handler stack, concurrent stateful + aborting + main outer handle, 0 leaks)
        r, _, err = build_and_run(
            td,
            "eff_multithreaded_tls",
            """module eff_multithreaded_tls
use std.io (println)
use std.thread (Thread)
use std.rt (heap_live_count, to_int)

effect Counter {
  fn inc() -> Int
}

effect Abort {
  fn stop(msg: String) -> Never
}

fn work_counter(n: Int) Counter -> Int {
  var s = 0
  for _ in 0..n {
    s += perform Counter.inc()
  }
  s
}

fn work_abort(tid: Int, trigger: Int) Abort Counter -> Int {
  var held = List.empty.[String]()
  var acc = 0
  for i in 0..20 {
    held.push("t" + String.from_int(tid) + ":" + String.from_int(i))
    acc += perform Counter.inc()
    if i == trigger {
      perform Abort.stop("abort-t" + String.from_int(tid))
    }
  }
  acc + to_int(held.len())
}

fn run_mt_effects() io -> Bool {
  /* Main thread enters an outer handle BEFORE spawning worker threads, then performs AFTER join */
  var main_c = 100
  let main_res = handle {
    let pre = perform Counter.inc()
    var ok_all = true
    for round in 0..3 {
      var threads = List[Thread]()
      for tid in 0..4 {
        let r_id = round
        let t_id = tid
        let t = Thread.start(fn() -> Int {
          var c = 0
          let sum = handle {
            work_counter(500)
          } with Counter {
            fn inc(resume) {
              c += 1
              resume(c)
            }
          }
          /* Also run concurrent nested stateful + aborting handlers holding heap Strings/Lists */
          var c2 = 0
          let aborted = handle {
            handle {
              work_abort(t_id, 5 + (r_id % 3))
            } with Counter {
              fn inc(resume) {
                c2 += 1
                resume(c2)
              }
            }
          } with Abort {
            fn stop(msg, _resume) {
              to_int(msg.len())
            }
          }
          if sum == 125250 && aborted == 8 { 1 } else { 0 }
        })
        threads.push(t)
      }
      var passed = 0
      for i in 0usize..threads.len() {
        passed += threads[i].join()
      }
      if passed != 4 {
        ok_all = false
      }
    }
    let post = perform Counter.inc()
    if ok_all && pre == 101 && post == 102 { 1 } else { 0 }
  } with Counter {
    fn inc(resume) {
      main_c += 1
      resume(main_c)
    }
  }
  main_res == 1
}

fn main() io {
  assert run_mt_effects()
  assert heap_live_count() == 0
  println("eff-mt-tls-ok")
}
""",
        )
        check(
            err is None and r.stdout.strip() == "eff-mt-tls-ok",
            "Multi-threaded Thread.start concurrent stateful + aborting effect handlers + main outer handle (0 leaks)",
            err or f"out={r.stdout!r}",
        )

        # 5.6 Generic comptime reflection & arithmetic (TypeSubst propagation)
        r, _, err = build_and_run(
            td,
            "ct_generic_reflection",
            """module ct_generic_reflection
use std.io (println)
use std.rt (heap_live_count)

struct Pair {
  a: Int
  b: Int
}

fn buf_bytes[T]() -> Int {
  comptime { @size_of(T) * 4 }
}

fn type_tag[T]() -> String {
  comptime { "type:" + @type_name(T) }
}

fn test_gen_ct() -> Bool {
  let b1 = buf_bytes.[Int]()
  let b2 = buf_bytes.[Pair]()
  let t1 = type_tag.[Int]()
  let t2 = type_tag.[Pair]()
  b1 == 32 && b2 == 64 && t1 == "type:Int" && t2 == "type:Pair"
}

fn main() io {
  assert test_gen_ct()
  assert heap_live_count() == 0
  println("ct-generic-ok")
}
""",
        )
        check(
            err is None and r.stdout.strip() == "ct-generic-ok",
            "Generic `comptime` with `@size_of(T)` and `@type_name(T)` substituted per monomorphization (0 leaks)",
            err or f"out={r.stdout!r}",
        )

        print("\n=== 6. Zero-Overhead Invariant Check (examples/hello --strip == 840 bytes) ===")
        hbin = os.path.join(td, "hello_strip")
        hb = run_cmd([SWEAT, "build", os.path.join(ROOT, "examples", "hello"), "--strip", "--no-cache", "-o", hbin])
        hsz = os.path.getsize(hbin) if hb.returncode == 0 and os.path.exists(hbin) else -1
        hr = run_cmd([hbin]) if hb.returncode == 0 else None
        hph = run_cmd(["readelf", "-l", hbin]) if hb.returncode == 0 else None
        check(
            hb.returncode == 0 and hsz == 840 and hr is not None and hr.stdout == "Hello, world!\n" and hph is not None and "INTERP" not in hph.stdout,
            f"examples/hello --strip stays exact 840 bytes with zero PT_INTERP (got {hsz}B)",
            hb.stderr if hb.returncode != 0 else f"size={hsz}",
        )

    print(f"\nTOTAL: {PASS} passed, {FAIL} failed")
    sys.exit(0 if FAIL == 0 else 1)


if __name__ == "__main__":
    main()
