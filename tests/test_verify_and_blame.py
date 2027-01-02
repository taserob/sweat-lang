#!/usr/bin/env python3
"""End-to-end tests for Tier 1/2 agent-language features:
- api-check authority/effect diffing (effect_widened / effect_narrowed)
- safety-audit proved_safe vs trusted assumption ledger & `sweat review`
- structured runtime contract blame ([E2008] blame=caller, [E2009] blame=callee)
- pure-Sweat integer interval contract verifier (`--verify-contracts`, E1910, proved elision)
- `@deterministic` (E1902), `L2218` unused effect, `L2223` literal-provenance SQL
- `sweat query similar` AST-shape clone detection
- `sweat test --deny-ambient-io` (E1903) and `@allow_ambient_io`
"""

import argparse
import itertools
import json
import operator
import platform
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

PASS = 0
FAIL = 0


def check(cond, name, detail=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  PASS: {name}")
    else:
        FAIL += 1
        print(f"  FAIL: {name}")
        if detail:
            print(f"        {detail}")


def run(cmd, cwd=None):
    return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True)


def write(path: Path, text: str):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


# Exercise both return paths, ties, negative operands and the U8 endpoints.
# Prevent inlining so the binary checks cannot pass through dead-code removal.
RANGE_CONTRACTS = """module ranges
use std.rt (to_int)
@inline(never)
fn minimum(a: Int, b: Int) -> Int {
  ensures result <= a && result <= b
  if a < b { a } else { b }
}
@inline(never)
fn maximum(a: Int, b: Int) -> Int {
  ensures result >= a && result >= b
  if a > b { return a }
  b
}
@inline(never)
fn distance(a: Int, b: Int) -> Int {
  ensures result >= 0
  if a > b { return a - b }
  b - a
}
@inline(never)
fn clamp_else(x: Int) -> Int {
  ensures result >= 0
  if x >= 0 {} else { return 0 }
  x
}
@inline(never)
fn copied(x: Int) -> Int {
  ensures result >= 0
  let y = x
  if y < 0 { return 0 }
  x
}
@inline(never)
fn asserted(x: Int) -> Int {
  ensures result >= 0
  assert x >= 0
  x
}
@inline(never)
fn widened(x: U8) -> Int {
  ensures result >= 1 && result <= 511
  to_int(x) * 2 + 1
}
@inline(never)
fn distinct(x: Int) -> Int {
  ensures result == 1 || result == 7
  if x == 0 { 1 } else { 7 }
}
@inline(never)
fn area(w: U8, h: U8) -> Int {
  ensures result >= 0 && result <= 65025
  to_int(w) * to_int(h)
}
@inline(never)
fn product(x: Int, y: Int) -> Int {
  requires x >= -8 && x <= 8 && y >= -8 && y <= 8
  ensures x * y >= -64 && x * y <= 64
  ensures result >= -64 && result <= 64
  x * y
}
@inline(never)
fn quotient(x: Int, y: Int) -> Int {
  requires x >= -15 && x <= 17 && y >= -4 && y <= -2
  ensures x / y >= -8 && x / y <= 7
  ensures result >= -8 && result <= 7
  x / y
}
@inline(never)
fn split(n: Int, parts: Int) -> Int {
  requires n >= 0 && n <= 1000 && parts >= 2
  ensures n / parts <= 500
  n / parts
}
@inline(never)
fn digit(x: Int) -> Int {
  ensures result >= -9 && result <= 9
  x % 10
}
@inline(never)
fn signed_digit(x: Int, d: Int) -> Int {
  requires x >= 0 && d >= -5 && d <= -2
  ensures result >= 0 && result <= 4
  x % d
}
@inline(never)
fn min_divisor(x: Int) -> Int {
  ensures result >= -9223372036854775807
  x % -9223372036854775808
}
@inline(never)
fn wide_digit(x: U64) -> U64 {
  ensures result < 10u64
  x % 10u64
}
fn main() {
  var x = -8
  while x <= 8 {
    var y = -8
    while y <= 8 {
      let lo = minimum(x, y)
      let hi = maximum(x, y)
      assert lo <= x && lo <= y && hi >= x && hi >= y
      assert distance(x, y) == hi - lo
      assert product(x, y) == x * y
      y += 1
    }
    let c = clamp_else(x)
    assert c >= 0 && copied(x) == c && asserted(c) == c
    let d = distinct(x)
    assert d == 1 || d == 7
    x += 1
  }
  assert widened(0u8) == 1 && widened(255u8) == 511
  assert area(0u8, 255u8) == 0 && area(255u8, 255u8) == 65025
  assert quotient(-15, -2) == 7 && quotient(17, -2) == -8
  assert split(1000, 2) == 500 && split(0, 3) == 0
  assert digit(Int.min) == -8 && digit(Int.max) == 7
  assert signed_digit(9, -5) == 4 && signed_digit(6, -2) == 0
  assert min_divisor(Int.min) == 0 && min_divisor(Int.max) == Int.max
  assert wide_digit(18446744073709551615u64) == 5u64
}
"""


def verify_handler_contracts(sw, root):
    path = root / "edges.swt"
    source = """module edges
effect Ask { fn ask(x: Int) -> Int }
fn gate(n: Int) -> Int {
  requires n > 0
  n
}
fn inspect() -> Int {
  ensures result > 0
  handle {
    let x = gate(-1)
    x + perform Ask.ask(gate(-2))
  } with Ask {
    fn ask(v, resume) { resume(gate(v) + gate(-3)) }
  }
}
fn other() async -> Int {
  assert gate(-4) > 0
  let _ = "number {gate(-5)}"
  let _ = [gate(-6); 2]
  let v = loop { break gate(-7) }
  with gate(-8) as _ { assert v > 0 }
  let ch: Channel[Int] = Channel.new(1usize)
  select {
    _ = ch.recv() { gate(-9) }
    default { gate(-10) }
  }
}
fn main() {}
"""
    cmd = [sw, "check", str(path), "--json"]
    write(path, source)
    r = run(cmd)
    check(r.returncode == 0 and not r.stderr,
          "ordinary check leaves nested preconditions to runtime", r.stdout + r.stderr)
    r = run(cmd + ["--verify-contracts"])
    report = json.loads(r.stdout)
    calls = [(c["line"], c["counterexample"]) for c in report["clauses"] if c["site"] == "call"]
    expected = [(i, f"n=-{j}") for j, i in enumerate((10, 11, 13, 17, 18, 19, 20, 21, 24, 25), 1)]
    check(r.returncode == 1 and r.stderr.count("E1910") == 10
          and report["refuted"] == 10 and calls == expected,
          "handle, perform, resume and nested expressions report each bad call exactly once", r.stdout + r.stderr)
    write(path, source.replace("gate(-", "gate("))
    r = run(cmd + ["--verify-contracts"])
    report = json.loads(r.stdout)
    check(r.returncode == 0 and not r.stderr and report["proved"] == report["refuted"] == 0
          and [(c["fn"], c["status"]) for c in report["clauses"]] == [("gate", "residual"), ("inspect", "residual")],
          "valid arguments pass while dynamic arguments and the handler result stay unproved", r.stdout + r.stderr)


def verify_imported_contracts(sw, root):
    ws = root / "method contracts"
    write(ws / "sweat.json", '{"workspace":{"members":["bounds","consumer"]}}')
    write(ws / "bounds/sweat.json", '{"name":"bounds"}')
    write(ws / "consumer/sweat.json", '{"name":"consumer","dependencies":{"bounds":{"path":"../bounds"}}}')
    write(ws / "consumer/src/lib.swt", """module consumer
use bounds (Gate)
effect Ask { fn ask() -> Int }
pub fn calls() Ask -> Int {
  let g = Gate(item: 1)
  let inside = fn() -> Int { g.take(-8) }
  inside() + g.take(-9) + perform Ask.ask()
}
""")
    lib = ws / "bounds/src/lib.swt"
    source = """module bounds
pub struct Gate[T] { pub item: T }
impl[T] Gate[T] {
  pub fn take(ref self, n: Int) -> Int {
    GUARD
    n
  }
}
"""
    cmd = [sw, "check", str(ws), "--workspace", "--incremental", "--verify-contracts", "--json"]
    write(lib, source.replace("    GUARD\n", ""))
    r = run(cmd)
    check(r.returncode == 0 and json.loads(r.stdout) == dict(proved=0, refuted=0, residual=0, clauses=[]),
          "a workspace without contracts still reports zero counts", r.stdout + r.stderr)
    write(lib, source.replace("GUARD", "requires n > 0"))
    r = run(cmd)
    rows = json.loads(r.stdout)["clauses"]
    check(r.returncode == 1 and r.stderr.count("E1910") == 2
          and [c["counterexample"] for c in rows if c["site"] == "call"] == ["n=-8", "n=-9"],
          "imported generic method contracts apply inside closures and effectful functions", r.stdout + r.stderr)


def verify_workspace_contracts(sw, root):
    ws = root / "contract workspace"
    members = ["bounds", "left", "right"]
    write(ws / "sweat.json", json.dumps({"workspace": {"members": members}}))
    for name in members:
        manifest = {"name": name}
        if name != "bounds":
            manifest["dependencies"] = {"bounds": {"path": "../bounds"}}
        write(ws / name / "sweat.json", json.dumps(manifest))
    lib = ws / "bounds/src/lib.swt"
    write(lib, """module bounds
pub fn pct(x: Int) -> Int {
  requires x >= 0 && x <= 100
  ensures result <= 100
  x
}
pub fn default_pct() -> Int { pct(12) }
pub fn wrong[T](item: T) -> Int {
  ensures result > 0
  0
}
""")

    def caller(name, body):
        write(ws / name / "src/lib.swt", f"module {name}\nuse bounds (pct, wrong)\npub fn call() -> Int {{ {body} }}\n")

    caller("left", "pct(-5)")
    caller("right", "pct(10)")
    cmd = [sw, "check", str(ws)]
    base = [*cmd, "--workspace", "--incremental"]
    plain = run([*base, "--json"])
    direct = run([sw, "check", str(ws / "left"), "--verify-contracts", "--json"])
    for opts in ([], ["--workspace", "-p", "left"], ["--workspace", "-j", "2", "--incremental"]):
        r = run([*cmd, *opts, "--verify-contracts", "--json"])
        check(r.returncode == direct.returncode == 1 and "E1910" in r.stderr
              and (r.stdout, r.stderr) == (direct.stdout, direct.stderr),
              f"workspace verifies cross-package calls once with {opts}", r.stdout + r.stderr)
    again = run([*base, "--json"])
    check(plain.returncode == again.returncode == 0 and not plain.stdout and not again.stdout,
          "ordinary incremental checks stay independent of contract diagnostics", again.stderr)
    selected = run([*base, "-p", "right", "--verify-contracts", "--human"])
    check(selected.returncode == 0 and selected.stdout == "contracts: 1 proved, 0 refuted, 1 residual\n",
          "package selection includes its dependencies and excludes siblings", selected.stdout + selected.stderr)
    r = run([*base, "-j", "2", "--verify-contracts=direct", "--json"])
    report = json.loads(r.stdout)
    calls = [(Path(c["file"]).parents[1].name, c["status"]) for c in report["clauses"] if c["site"] == "call"]
    check(r.returncode == 1 and r.stderr.count("E1910") == 1
          and (report["proved"], report["refuted"], report["residual"]) == (3, 1, 1)
          and sorted(calls) == [("bounds", "proved"), ("left", "refuted"), ("right", "proved")],
          "direct call coverage includes shared dependency sites exactly once", r.stdout + r.stderr)

    caller("left", "pct(5)")
    verified = [*base, "--verify-contracts"]
    clean = run([*verified, "--json"])
    check(clean.returncode == 0 and len(json.loads(clean.stdout)["clauses"]) == 2,
          "an edit clears a refuted call and shared declarations appear once", clean.stdout + clean.stderr)
    # A generic dependency can acquire its first concrete body in a consumer.
    for name in ("left", "right"):
        caller(name, "wrong(3)")
    for fmt in ("--json", "--human"):
        r = run([*verified, fmt])
        summary = "contracts: 1 proved, 1 refuted, 1 residual\n"
        if fmt == "--json":
            report = json.loads(r.stdout)
            ok = len(report["clauses"]) == 3 and report["refuted"] == 1
        else:
            ok = r.stdout == summary
        check(r.returncode == 1 and ok and "wrong" in r.stderr and r.stderr.count("E1910") == 1,
              f"workspace reports a shared specialization once in {fmt}", r.stdout + r.stderr)
    caller("right", '"type error"')
    r = run([*verified, "--json"])
    check(r.returncode == 1 and "E0601" in r.stderr and not r.stdout,
          "a member type error suppresses the incomplete report", r.stdout + r.stderr)


def verify_clause_report(sw, root):
    # Both calls are on one line. The first violates two distinct clauses.
    pkg = root / "report package"
    bounds = pkg / "src/bounds.swt"
    main = pkg / "src/main.swt"
    write(pkg / "sweat.json", '{"name":"probe","version":"0.1.0","src":"src"}\n')
    write(bounds, """module probe.bounds
pub fn bounded(x: Int) -> Int {
  requires x > 0
  requires x > 2
  ensures result > 3
  ensures result > 0
  x
}
""")
    write(main, """module probe.main
use probe.bounds (bounded)
fn main() {
  let _ = bounded(-1) + bounded(1)
}
""")
    cmd = [sw, "check", str(pkg)]
    ordinary = run([*cmd, "--json"])
    check(ordinary.returncode == 0 and not ordinary.stdout, "normal checks skip contract reporting")
    r = run([*cmd, "--verify-contracts", "--json"])
    report = json.loads(r.stdout)
    clauses = report["clauses"]
    statuses = [c["status"] for c in clauses]
    check(
        r.returncode == 1 and len(clauses) == 7 and all(c["fn"] == "bounded" for c in clauses)
        and all(report[k] == statuses.count(k) for k in ("proved", "refuted", "residual")),
        "contract totals match declarations and refuted calls", r.stdout + r.stderr,
    )
    declarations = [c for c in clauses if c["site"] == "declaration"]
    check(
        all(c["file"] == str(bounds) and c["col"] == 3 for c in declarations)
        and [(c["line"], c["kind"], c["status"]) for c in declarations] == [
            (3, "requires", "residual"), (4, "requires", "residual"),
            (5, "ensures", "residual"), (6, "ensures", "proved"),
        ],
        "residual and proved clauses identify their declaration sites", r.stdout,
    )
    calls = [c for c in clauses if c["site"] == "call"]
    diagnostics = [json.loads(line) for line in r.stderr.splitlines()]
    check(
        all(c["file"] == str(main) and c["line"] == 4 and c["kind"] == "requires"
            and c["status"] == "refuted" and c["declaration"]["file"] == str(bounds)
            and c["declaration"]["col"] == 3 for c in calls)
        and [(c["col"], c["declaration"]["line"], c["counterexample"]) for c in calls]
        == [(11, 3, "x=-1"), (11, 4, "x=-1"), (25, 4, "x=1")]
        and [d["primary"]["start"]["col"] for d in diagnostics if d["code"] == "E1910"] == [11, 11, 25],
        "same-line calls link to each failed precondition across files", r.stdout + r.stderr,
    )
    human = run([*cmd, "--verify-contracts", "--human"])
    check(
        human.returncode == 1 and human.stdout.strip() == "contracts: 1 proved, 3 refuted, 3 residual"
        and human.stderr.count("E1910") == 3,
        "human summaries and error counts agree with the JSON report", human.stdout + human.stderr,
    )
    binary = root / "report-bin"
    build = run([sw, "build", str(pkg), "--release", "--strip", "--no-cache", "-o", str(binary)])
    rr = run([str(binary)]) if build.returncode == 0 else build
    check(
        build.returncode == 0 and not build.stdout and rr.returncode == 101 and "[E2008] blame=caller" in rr.stderr,
        "ordinary builds preserve precondition traps without emitting reports", build.stdout + rr.stderr,
    )

    src = root / "probe.swt"
    cmd = [sw, "check", str(src), "--verify-contracts", "--json"]
    # A structural equality with a custom element Eq calls user code, so an
    # ensures clause containing it stays residual (and runs at runtime) even
    # when the other disjunct is proved.
    write(src, """use std.io (print)
struct EqCounter {
  v: Int
  hits: Box[Int]
}
impl Eq for EqCounter {
  fn eq(ref self, ref o: EqCounter) -> Bool {
    self.hits.set(self.hits.get() + 1)
    self.v == o.v
  }
}
@inline(never)
fn structural(a: [EqCounter; 1], b: [EqCounter; 1], n: Int) -> Int {
  requires n >= 0
  ensures (a == b) || n >= 0
  n
}
fn main() io {
  let hits = Box.new(0)
  let a = [EqCounter(v: 1, hits: hits)]
  let b = [EqCounter(v: 2, hits: hits)]
  let r = structural(a, b, 3)
  print("r={r} hits={hits.get()}\\n")
}
""")
    r = run([*cmd, "--json"])
    report = json.loads(r.stdout)
    statuses = [c["status"] for c in report["clauses"]]
    check(
        r.returncode == 0 and statuses == ["residual", "residual"],
        "structural-eq ensures clause is not proved/elided", r.stdout + r.stderr)
    binary = root / "structural-bin"
    build = run([sw, "build", str(src), "--no-cache", "-o", str(binary)])
    rr = run([str(binary)]) if build.returncode == 0 else build
    check(
        build.returncode == 0 and rr.returncode == 0 and rr.stdout.strip() == "r=3 hits=1",
        "runtime ensures check still runs the element Eq method", build.stdout + build.stderr + rr.stdout + rr.stderr)
    write(src, """fn amount(n: Int, d: Int) -> Int {
  requires n * d <= 3
  requires 3 >= n * d
  requires !(n * d > 3)
  requires !(3 < n * d)
  requires n * d == 3
  requires 3 == n * d
  requires d - n >= -3
  requires -3 <= d - n
  requires n < 3
  n
}
fn main() { let _ = amount(10, 2) }
""")
    r = run(cmd)
    report = json.loads(r.stdout)
    calls = [c for c in report["clauses"] if c["site"] == "call"]
    errors = [json.loads(line) for line in r.stderr.splitlines()]
    expected = ["20"] * 6 + ["-8", "-8", "n=10"]
    check(
        r.returncode == 1 and report["refuted"] == len(errors) == len(expected)
        and [c["counterexample"] for c in calls] == expected
        and all(d["code"] == "E1910" and d["message"].endswith(f"(counterexample: {value})")
                for d, value in zip(errors, expected)),
        "direct, reversed and negated comparisons show the computed value and retain named witnesses",
        r.stdout + r.stderr,
    )

    write(src, "fn main() {}\n")
    r = run(cmd)
    check(r.returncode == 0 and json.loads(r.stdout) == {"proved": 0, "refuted": 0, "residual": 0, "clauses": []},
          "a valid program without contracts still has an empty report", r.stdout + r.stderr)
    for expr, code in [("(result > 0", "E0204"), ("result", "E0601")]:
        write(src, f"fn broken() -> Int {{\n  ensures {expr}\n  0\n}}\n")
        r = run(cmd)
        check(r.returncode == 1 and not r.stdout and code in r.stderr,
              f"{code} prevents a misleading verification report", r.stdout + r.stderr)


def verify_direct_calls(sw, root):
    src = root / "direct.swt"
    cmd = [sw, "check", str(src), "--verify-contracts=direct"]
    write(src, "fn main() {}\n")
    r = run([*cmd, "--json"])
    check(r.returncode == 0 and json.loads(r.stdout) == dict(proved=0, refuted=0, residual=0, clauses=[]),
          "direct coverage emits an empty report without contracts", r.stdout + r.stderr)

    write(src, """@inline(never)
fn withdraw(balance: Int, amount: Int) -> Int {
  requires amount <= balance
  ensures result >= 0
  balance - amount
}
fn spend(n: Int) -> Int {
  withdraw(1000, 250) + withdraw(1000, n) + withdraw(1000, 1250)
}
fn main() { let _ = spend(50) }
""")
    r = run([*cmd, "--json"])
    report = json.loads(r.stdout)
    rows = report["clauses"]
    calls = [c for c in rows if c["site"] == "call"]
    check(r.returncode == 1 and r.stderr.count("E1910") == 1
          and (report["proved"], report["refuted"], report["residual"]) == (2, 1, 2)
          and [c["status"] for c in calls] == ["proved", "residual", "refuted"]
          and [c["col"] for c in calls] == [3, 25, 45]
          and all(c["line"] == 8 and c["declaration"]["line"] == 3 for c in calls)
          and calls[-1]["counterexample"] == "amount=1250",
          "distinguishes literal, unknown and invalid withdrawals at their call sites", r.stdout + r.stderr)
    human = run([*cmd, "--human"])
    check(human.returncode == 1 and human.stdout == "contracts: 2 proved, 1 refuted, 2 residual\n"
          and human.stderr.count("E1910") == 1 and "amount=1250" in human.stderr,
          "direct call summaries count each row and diagnose only refutations", human.stdout + human.stderr)
    legacy = run([*cmd[:-1], "--verify-contracts", "--json"])
    check(legacy.returncode == 1 and json.loads(legacy.stdout)["clauses"]
          == [c for c in rows if c["site"] == "declaration" or c["status"] == "refuted"],
          "legacy reports still list declarations and refuted calls only", legacy.stdout + legacy.stderr)
    exe = root / "spend"
    build = run([sw, "build", str(src), "--release", "--strip", "-o", str(exe)])
    rr = run([str(exe)]) if build.returncode == 0 else build
    check(rr.returncode == 101 and "[E2008] blame=caller" in rr.stderr and b"E2009" not in exe.read_bytes(),
          "the declaration proof removes only the postcondition; bad calls still trap", rr.stderr)

    write(src, """macro ok() { sub(b: 1, a: 2) }
fn sub(a: Int, b: Int) -> Int {
  requires a >= 0
  requires b >= 0
  a - b
}
impl Int {
  fn take(self, amount: Int) -> Int {
    requires self >= 0
    requires amount <= self
    self - amount
  }
}
fn small(n: U64) -> Int {
  requires n < 100u64
  0
}
fn run(n: Int) -> Int {
  let indirect = sub
  let _ = indirect(-1, 3)
  let _ = ok!()
  let _ = sub(b: 1, a: -2)
  let _ = (-1i64).take(-2)
  let _ = (3i64).take(4)
  let _ = n.take(1)
  small(18446744073709551615u64)
}
""")
    r = run([*cmd, "--json"])
    calls = [(c["fn"], c["status"], c.get("counterexample"))
             for c in json.loads(r.stdout)["clauses"] if c["site"] == "call"]
    check(r.returncode == 1 and r.stderr.count("E1910") == 3 and calls == [
        ("sub", "proved", None), ("sub", "proved", None),
        ("sub", "proved", None), ("sub", "refuted", "b=-2"),
        ("take", "refuted", "self=-1"), ("take", "proved", None),
        ("take", "proved", None), ("take", "refuted", "amount=4"),
        ("take", "residual", None), ("take", "residual", None),
        ("small", "residual", None),
    ], "formal positions follow lowering, including self; indirect and wide arguments stay conservative",
          r.stdout + r.stderr)

    write(src, """impl Int {
  fn positive(self) -> Int {
    requires self > 0
    self
  }
}
fn exercise(n: Int) {
  let _ = (3i64).positive
  let _ = n.positive
  let _ = (-1i64).positive
  let _ = (-2i64).positive()
}
fn main() { exercise(1) }
""")
    r = run([*cmd, "--json"])
    rows = json.loads(r.stdout)["clauses"]
    calls = [c for c in rows if c["site"] == "call"]
    check(r.returncode == 1 and r.stderr.count("E1910") == 2
          and [(c["line"], c["status"], c.get("counterexample")) for c in calls] == [
              (8, "proved", None), (9, "residual", None),
              (10, "refuted", "self=-1"), (11, "refuted", "self=-2")],
          "property and explicit method calls check the receiver once", r.stdout + r.stderr)
    legacy = run([*cmd[:-1], "--verify-contracts", "--json"])
    check(legacy.returncode == 1 and json.loads(legacy.stdout)["clauses"]
          == [c for c in rows if c["site"] == "declaration" or c["status"] == "refuted"],
          "legacy verification catches refuted properties", legacy.stdout + legacy.stderr)
    build = run([sw, "build", str(src), "--release", "--strip", "-o", str(exe)])
    rr = run([str(exe)]) if build.returncode == 0 else build
    check(rr.returncode == 101 and "[E2008] blame=caller" in rr.stderr and "positive" in rr.stderr,
          "implicit property checks are enforced at runtime", rr.stderr)


def verify_conservative_returns(sw, root, qemu):
    # A borrowed parameter may change through an escaped pointer even without
    # an assignment in the function being verified.
    support = """use std.rt (addr_of, store_u64, wrapping_sub)
fn address(ref x: Int) -> RawPtr { unsafe { addr_of(x) } }
fn change(p: RawPtr) { unsafe { store_u64(p, 0usize, wrapping_sub(0u64, 5u64)) } }
impl Int { fn mutate(ref self) { change(address(self)) } }
fn nope() -> Bool { false }
fn noop() {}
"""
    cases = [
        ("borrowed", "x: Int", "3", "Int", "requires x >= 0\n  ensures result >= 0\n  change(address(x))\n  x", "E2009"),
        ("receiver", "x: Int", "3", "Int", "requires x >= 0\n  ensures result >= 0\n  x.mutate()\n  x", "E2009"),
        ("unreachable", "", "", "Int", 'ensures result >= 0\n  panic("stop")\n  -1', "panic: stop"),
        ("panic_branch", "", "", "Int", 'ensures result > 0\n  if true { panic("stop") }\n  -1', "panic: stop"),
        ("panic_assign", "", "", "Int", 'ensures result >= 0\n  var x = 0\n  x = panic("stop")\n  -1', "panic: stop"),
        ("panic_let", "", "", "Int",
         'ensures result >= 0\n  let y = if true { panic("stop") } else { 1 }\n  -1', "panic: stop"),
        ("panic_order", "x: Int, y: Int", "2, 2", "Int",
         'ensures result >= 0\n  if x == y { if x < y { return -1 } }\n  panic("stop")', "panic: stop"),
        ("while_break", "c: Bool", "true", "Unit", "ensures !c\n  while true { if c { break } }", "E2009"),
        ("no_value", "", "", "U8", 'ensures result < 0u8\n  panic("stop")', "panic: stop"),
        ("unit_then", "c: Bool", "false", "Unit", "ensures c\n  if c { noop() }", "E2009"),
        ("unit_else", "c: Bool", "true", "Unit", "ensures !c\n  if c { } else { noop() }", "E2009"),
        ("unit_return", "c: Bool", "false", "Unit", "ensures c\n  return if c { noop() } else { }", "E2009"),
        ("unit_stmt", "c: Bool", "false", "Unit", "ensures c\n  if c { noop() } else { let _ = nope() }", "E2009"),
        ("assert_call", "", "", "Int", "ensures result >= 0\n  assert nope()\n  -1", "assertion failed"),
        ("assert_expr", "", "", "Int",
         "ensures result >= 0\n  let y = if true { assert false; -1 } else { -1 }\n  y", "assertion failed"),
        ("narrow_neg", "x: I8", "-128i8", "I8", "requires x == -128i8\n  ensures result < 0i8\n  -x", "integer overflow"),
        ("rem_zero", "x: Int, d: Int", "7, 0", "Int", "ensures x % d >= 0\n  x", "division by zero"),
        ("rem_overflow", "x: Int", "Int.min", "Int", "ensures x % -1 == 0\n  x", "integer overflow"),
        ("rem_body", "x: I8", "-128i8", "I8", "ensures result == 0i8\n  x % -1i8", "integer overflow"),
    ]
    for name, params, args, ty, body, trap in cases:
        src = root / f"check_{name}.swt"
        write(src, support + f"@inline(never)\nfn f({params}) -> {ty} {{\n  {body}\n}}\n"
              f"fn main() {{ let _ = f({args}) }}\n")
        r = run([sw, "check", str(src), "--verify-contracts", "--json"])
        sound_refute = name in ("unit_then", "unit_else", "unit_return")
        want_rc = 1 if sound_refute else 0
        want_status = "refuted" if sound_refute else "residual"
        check(r.returncode == want_rc and json.loads(r.stdout)["clauses"][-1]["status"] == want_status,
              f"{name} leaves the postcondition {want_status}", r.stdout + r.stderr)
        for arch, runner in [("x86_64", []), ("aarch64", [qemu])]:
            if runner and not qemu:
                continue
            exe = root / f"{name}-{arch}"
            build = run([sw, "build", str(src), "--target", f"{arch}-linux", "--release", "--strip", "-o", str(exe)])
            rr = run([*runner, str(exe)]) if build.returncode == 0 else build
            check(rr.returncode == 101 and trap in rr.stderr, f"{name} retains {trap} on {arch}", rr.stderr)

    src = root / "fallthrough.swt"
    write(src, """fn spin() -> U8 {
  ensures result < 0u8
  loop {}
}
fn fail_only() fails String -> U8 {
  ensures result < 0u8
  fail "no result"
}
fn spin_while() -> Int {
  ensures result >= 0
  while true {}
  -1
}
fn only_positive(x: Int) -> Int {
  ensures result > 0
  if x <= 0 { panic("stop") }
  x
}
fn guarded_return(c: Bool) {
  ensures c
  if !c { panic("stop") }
  return
}
""")
    r = run([sw, "check", str(src), "--verify-contracts", "--json"])
    check(r.returncode == 0 and {c["fn"]: c["status"] for c in json.loads(r.stdout)["clauses"]} == {
        "spin": "residual", "fail_only": "residual", "spin_while": "residual",
        "only_positive": "proved", "guarded_return": "proved",
    }, "postconditions use only paths that return successfully", r.stdout + r.stderr)


def verify_branch_matrix(sw, root):
    # An independent finite oracle can disprove an invalid verifier verdict.
    # It cannot establish a proof over all Int inputs, so allow residuals.
    ops = {"<": operator.lt, "<=": operator.le, "==": operator.eq,
           "!=": operator.ne, ">": operator.gt, ">=": operator.ge}
    exprs = {
        "x": lambda x, y: x,
        "y": lambda x, y: y,
        "x - y": operator.sub,
        "y - x": lambda x, y: y - x,
        "0": lambda x, y: 0,
    }
    functions = []
    outcomes = {}
    for cmp, left, right, post, rhs in itertools.product(ops, exprs, exprs, ops, ("x", "y", "0")):
        name = f"f{len(functions)}"
        functions.append(
            f"fn {name}(x: Int, y: Int) -> Int {{\n  ensures result {post} {rhs}\n"
            f"  if x {cmp} y {{ return {left} }}\n  {right}\n}}\n"
        )
        outcomes[name] = {
            ops[post](exprs[left if ops[cmp](x, y) else right](x, y), exprs[rhs](x, y))
            for x, y in itertools.product(range(-3, 4), repeat=2)
        }
    src = root / "matrix.swt"
    write(src, "".join(functions))
    r = run([sw, "check", str(src), "--verify-contracts", "--json"])
    report = json.loads(r.stdout)
    verdicts = {c["fn"]: c["status"] for c in report["clauses"]}
    bad = [
        name for name, status in verdicts.items()
        if status != "residual" and outcomes[name] != {status == "proved"}
    ]
    check(
        r.returncode == 1 and verdicts.keys() == outcomes.keys() and not bad,
        f"branch matrix agrees on 49 pairs per clause ({report['proved']} proved, {report['refuted']} refuted)",
        str(bad[:10]) if bad else r.stderr[:500],
    )


def verify_ranges(sw, root, qemu):
    src = root / "ranges.swt"
    write(src, RANGE_CONTRACTS)
    r = run([sw, "check", str(src), "--verify-contracts", "--json"])
    j = json.loads(r.stdout)
    check(
        r.returncode == 0 and j["proved"] == 18 and j["residual"] == 4 and j["refuted"] == 0
        and all(c["status"] == ("proved" if c["kind"] == "ensures" else "residual") for c in j["clauses"]),
        "guards, copies, checked arithmetic and per-return relations prove all postconditions",
        r.stdout + r.stderr,
    )
    host = platform.machine().lower()
    for arch in ("x86_64", "aarch64"):
        binary = root / f"ranges-{arch}"
        r = run([sw, "build", str(src), "--target", f"{arch}-linux", "--release", "--strip", "-o", str(binary)])
        check(
            r.returncode == 0 and b"E2009" not in binary.read_bytes() and b"E2008" in binary.read_bytes(),
            f"proved postconditions elided on {arch}",
            r.stderr,
        )
        if r.returncode == 0 and (arch == host or (arch == "aarch64" and qemu)):
            rr = run([str(binary)] if arch == host else [qemu, str(binary)])
            check(rr.returncode == 0, f"range checks agree with runtime assertions on {arch}", rr.stderr)

    # Isolate each trap so a preceding violation cannot mask a later one.
    cases = [
        ("direct", "x: Int", "1", "requires x > 0\n  ensures result >= 0\n  x = -10\n  x"),
        ("guard", "x: Int", "1", "ensures result >= 0\n  if x < 0 { return 0 }\n  x = -10\n  x"),
        ("borrow", "x: Int", "1", "ensures result >= 0\n  if x < 0 { return 0 }\n  neg(inout x)\n  x"),
        (
            "nested", "x: Int", "-4",
            "ensures result >= 0\n  let y = if x < -1 { if x < -3 { return -1 }\n    1 } else { 0 }\n  y",
        ),
        (
            "shadow", "x: Int", "1",
            "ensures result >= 0\n  if x < 0 { return 0 }\n  if x > 0 { let x = -1\n    return x }\n  x",
        ),
        ("wrong_min", "x: Int, y: Int", "3, 2", "ensures result <= x && result <= y\n  if x < y { x } else { x }"),
        ("wrong_distance", "x: Int, y: Int", "3, 2", "ensures result >= 0\n  if x > y { return y - x }\n  y - x"),
        ("cast", "x: U64", "18446744073709551615u64", "ensures result >= 0\n  std.rt.to_int(x)"),
        ("overflow", "x: Int", "9223372036854775807", "requires x >= 0\n  ensures result + 1 > 0\n  x"),
        (
            "overflow_mul", "x: Int, y: Int", "9223372036854775807, 2",
            "requires x >= 1 && y >= 1 && y <= 2\n  ensures x * y >= 0\n  0",
        ),
        (
            "overflow_div", "x: Int, y: Int", "-9223372036854775808, -1",
            "requires y >= -2 && y <= -1\n  ensures x / y <= 9223372036854775807\n  0",
        ),
        (
            "overflow_byte", "x: U8, y: U8", "16u8, 16u8",
            "requires x <= 16u8 && y <= 16u8\n  ensures x * y >= 0u8\n  0",
        ),
        (
            "overflow_narrow", "x: I8, y: I8", "-128i8, -1i8",
            "requires y >= -2i8 && y <= -1i8\n  ensures x / y <= 127i8\n  0",
        ),
        (
            "zero_divisor", "x: Int, y: Int", "7, 0",
            "requires x >= 0 && y >= 0\n  ensures x / y >= 0\n  0",
        ),
        (
            "mutated_divisor", "x: Int, y: Int", "7, 2",
            "requires x >= 0 && y > 0\n  ensures x / y >= 0\n  y = -1\n  0",
        ),
        (
            "wide_dividend", "x: U64, y: U64", "18446744073709551615u64, 1u64",
            "requires y > 0u64\n  ensures x / y <= 9223372036854775807u64\n  0",
        ),
        (
            "wrong_quotient", "x: Int, y: Int", "-15, -2",
            "requires x >= -15 && x <= 17 && y >= -4 && y <= -2\n  ensures result <= 6\n  x / y",
        ),
        (
            "overflow_sub", "x: Int, y: Int", "9223372036854775807, -1",
            "ensures result >= 0\n  if x > y { return x - y }\n  y - x",
        ),
    ]
    for name, params, args, body in cases:
        src = root / f"{name}.swt"
        write(
            src,
            "module counter\nfn neg(inout x: Int) { x = -2 }\n@inline(never)\n"
            f"fn {name}({params}) -> Int {{\n  {body}\n}}\nfn main() {{ let _ = {name}({args}) }}\n",
        )
        r = run([sw, "check", str(src), "--verify-contracts", "--json"])
        j = json.loads(r.stdout)
        # A proof about a successful difference must leave the subtraction trap intact.
        # Pure returning postcondition violations on trap-free paths are soundly refuted.
        if name == "overflow_sub":
            expected, want_rc = "proved", 0
        elif name in ("direct", "guard", "nested", "shadow", "wrong_quotient"):
            expected, want_rc = "refuted", 1
        else:
            expected, want_rc = "residual", 0
        check(
            r.returncode == want_rc and j["clauses"][-1]["status"] == expected,
            f"{name} is {expected}",
            r.stdout + r.stderr,
        )
        binary = root / name
        r = run([sw, "build", str(src), "--release", "--strip", "-o", str(binary)])
        if r.returncode:
            check(False, f"{name} builds", r.stderr)
            continue
        rr = run([str(binary)])
        error = "integer overflow" if name.startswith("overflow") else "[E2009] blame=callee"
        if name == "zero_divisor":
            error = "division by zero"
        check(rr.returncode == 101 and error in rr.stderr, f"{name} retains {error}", rr.stderr)

    # Only the first call violates a well-defined precondition. Arithmetic
    # traps at the last two calls must stay runtime checks.
    src = root / "quotient_calls.swt"
    write(src, """fn ratio(n: Int, d: Int) -> Int {
  requires n / d <= 3
  n
}
fn main() {
  let _ = ratio(10, 2)
  let _ = ratio(9, 3)
  let _ = ratio(7, 0)
  let _ = ratio(-9223372036854775808, -1)
}
""")
    r = run([sw, "check", str(src), "--verify-contracts", "--json"])
    j = json.loads(r.stdout)
    check(
        r.returncode == 1 and j["refuted"] == 1 and j["residual"] == 1 and "E1910" in r.stderr
        and [c["line"] for c in j["clauses"] if c["site"] == "call"] == [6],
        "the verifier distinguishes a refuted quotient from an undefined one", r.stdout + r.stderr,
    )

    src = root / "refuted.swt"
    write(src, "fn negative() -> Int {\n  ensures result >= 0\n  -1\n}\n")
    r = run([sw, "check", str(src), "--verify-contracts", "--json"])
    j = json.loads(r.stdout)
    check(
        r.returncode == 1 and j["refuted"] == 1 and j["clauses"][0]["counterexample"] == "result=-1"
        and "E1910" in r.stderr,
        "a definite postcondition violation still reports the concrete result",
        r.stdout + r.stderr,
    )


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", default="./build/sweat-stage2")
    args = ap.parse_args()
    sw = str(Path(args.compiler).resolve())
    qemu = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")

    with tempfile.TemporaryDirectory(prefix="sweat_tier12_") as td:
        root = Path(td)

        # 1. api-check effect diffing
        print("\n[1] api-check effect diffing")
        api_src = root / "api.swt"
        snap = root / "api.snap"
        write(api_src, "module api\npub fn compute(x: Int) -> Int { x + 1 }\npub fn fetch() io -> Int { 1 }\n")
        r = run([sw, "api-check", str(api_src), "--snapshot", str(snap)])
        check(r.returncode == 0, "snapshot created", r.stderr)

        write(
            api_src,
            "module api\npub fn compute(x: Int) io -> Int { x + 1 }\npub fn fetch() -> Int { 1 }\n",
        )
        r = run([sw, "api-check", str(api_src), "--check", str(snap), "--json"])
        j = json.loads(r.stdout)
        check(
            r.returncode == 1
            and j["breaking"] is True
            and len(j["effect_widened"]) == 1
            and "io" in j["effect_widened"][0]["added"]
            and len(j["effect_narrowed"]) == 1
            and "io" in j["effect_narrowed"][0]["removed"]
            and j["removed"] == []
            and j["added"] == [],
            "detects effect_widened (breaking) and effect_narrowed (non-breaking)",
            r.stdout + r.stderr,
        )

        # 2. safety-audit ledger + sweat review
        print("\n[2] safety-audit ledger + sweat review")
        rev_src = root / "rev.swt"
        write(
            rev_src,
            "module rev\n"
            "@deterministic\n"
            "pub fn clamp_pos(x: Int) -> Int {\n"
            "  requires x >= 0\n"
            "  ensures result >= 0\n"
            "  x\n"
            "}\n"
            "@realtime_assume\n"
            "pub fn rt_helper() -> Int { 7 }\n",
        )
        r = run([sw, "safety-audit", str(rev_src), "--json"])
        aj = json.loads(r.stdout)
        check(
            r.returncode == 0
            and aj["ledger"]["proved_count"] >= 1
            and aj["ledger"]["trusted_count"] >= 1
            and any(e["kind"] == "deterministic" for e in aj["ledger"]["proved_safe"])
            and any(e["kind"] == "realtime_assume" for e in aj["ledger"]["trusted"]),
            "safety-audit populates proved_safe and trusted assumption ledger",
            r.stdout + r.stderr,
        )
        r = run([sw, "review", str(rev_src), "--json"])
        rj = json.loads(r.stdout)
        check(
            r.returncode == 0
            and rj["public_fns"] == 2
            and rj["contracts"] == 2
            and rj["ledger"]["proved_count"] >= 1
            and rj["ledger"]["trusted_count"] >= 1,
            "sweat review combines API, effects, contracts, and assumption ledger",
            r.stdout + r.stderr,
        )

        # 3. Runtime contract blame (E2008 caller / E2009 callee) on x86-64 (+ AArch64 if qemu available)
        print("\n[3] Runtime contract blame [E2008] / [E2009]")
        req_src = root / "req_fail.swt"
        write(
            req_src,
            "module req_fail\n"
            "fn need_pos(x: Int) -> Int {\n"
            "  requires x > 0\n"
            "  x\n"
            "}\n"
            "fn main() io -> Unit {\n"
            "  let a = -3\n"
            "  var b = a\n"
            "  b = b - 1\n"
            "  let _ = need_pos(b)\n"
            "}\n",
        )
        req_bin = root / "req_fail"
        rc = run([sw, "build", str(req_src), "-o", str(req_bin), "--human"])
        check(rc.returncode == 0, "builds req_fail x86-64", rc.stderr)
        rr = run([str(req_bin)])
        check(
            rr.returncode != 0 and "[E2008]" in rr.stderr and "blame=caller" in rr.stderr,
            "requires violation prints [E2008] blame=caller on x86-64",
            rr.stderr,
        )

        ens_src = root / "ens_fail.swt"
        write(
            ens_src,
            "module ens_fail\n"
            "fn bad_abs(x: Int) -> Int {\n"
            "  ensures result >= 0\n"
            "  var y = x\n"
            "  y = y - 1\n"
            "  y\n"
            "}\n"
            "fn main() io -> Unit {\n"
            "  let _ = bad_abs(-2)\n"
            "}\n",
        )
        ens_bin = root / "ens_fail"
        rc = run([sw, "build", str(ens_src), "-o", str(ens_bin), "--human"])
        check(rc.returncode == 0, "builds ens_fail x86-64", rc.stderr)
        rr = run([str(ens_bin)])
        check(
            rr.returncode != 0 and "[E2009]" in rr.stderr and "blame=callee" in rr.stderr,
            "ensures violation prints [E2009] blame=callee on x86-64",
            rr.stderr,
        )

        if qemu:
            req_a64 = root / "req_fail_a64"
            rc = run([sw, "build", str(req_src), "--target", "aarch64-linux", "-o", str(req_a64), "--human"])
            check(rc.returncode == 0, "builds req_fail aarch64", rc.stderr)
            rr = run([qemu, str(req_a64)])
            check(
                rr.returncode != 0 and "[E2008]" in rr.stderr and "blame=caller" in rr.stderr,
                "requires violation prints [E2008] blame=caller on AArch64",
                rr.stderr,
            )

        # 4. Pure-Sweat contract verifier (--verify-contracts, E1910, proved elision)
        print("\n[4] Contract verifier (--verify-contracts & E1910)")
        cv_src = root / "cv.swt"
        write(
            cv_src,
            "module cv\n"
            "fn ok_inc(x: U8) -> Int {\n"
            "  requires x >= 0u8\n"
            "  ensures result >= 1\n"
            "  std.rt.to_int(x) + 1\n"
            "}\n"
            "fn pct(x: Int) -> Int {\n"
            "  requires x >= 0 && x <= 100\n"
            "  x\n"
            "}\n"
            "fn bad_call() -> Int {\n"
            "  pct(-5)\n"
            "}\n",
        )
        r = run([sw, "check", str(cv_src), "--verify-contracts", "--json"])
        cvj = json.loads(r.stdout)
        check(
            r.returncode == 1
            and cvj["proved"] >= 1
            and cvj["refuted"] >= 1
            and "E1910" in r.stderr
            and "blame=caller" in r.stderr,
            "--verify-contracts proves valid clause, refutes pct(-5) with E1910 blame=caller",
            r.stdout + r.stderr,
        )

        # Proved-clause elision produces no [E2008]/[E2009] trap string in binary
        el_src = root / "elide.swt"
        write(
            el_src,
            "module elide\n"
            "fn always_pos(x: Int) -> Int {\n"
            "  requires x >= 0\n"
            "  ensures result >= 0\n"
            "  x + 1\n"
            "}\n"
            "fn main() -> Unit { let _ = always_pos(5) }\n",
        )
        el_bin = root / "elide_bin"
        r = run([sw, "build", str(el_src), "--release", "--strip", "-o", str(el_bin), "--human"])
        check(r.returncode == 0, "builds elide_bin", r.stderr)
        raw = el_bin.read_bytes()
        check(b"E2009" not in raw, "proved ensures clause is elided from binary", f"size={len(raw)}")

        verify_clause_report(sw, root)
        verify_direct_calls(sw, root)
        verify_conservative_returns(sw, root, qemu)
        verify_workspace_contracts(sw, root)
        verify_imported_contracts(sw, root)
        verify_handler_contracts(sw, root)
        verify_ranges(sw, root, qemu)
        verify_branch_matrix(sw, root)

        # 5. @deterministic (E1902)
        print("\n[5] @deterministic (E1902)")
        det_bad = root / "det_bad.swt"
        write(
            det_bad,
            "module det_bad\n"
            "use std.io (println)\n"
            "@deterministic\n"
            "fn bad_det() io -> Unit {\n"
            "  println(\"hi\")\n"
            "}\n"
            "fn main() io -> Unit { bad_det() }\n",
        )
        r = run([sw, "check", str(det_bad), "--json"])
        check(r.returncode == 1 and "E1902" in r.stderr, "@deterministic rejects io with E1902", r.stderr)

        det_ok = root / "det_ok.swt"
        write(
            det_ok,
            "module det_ok\n"
            "@deterministic\n"
            "fn pure_add(a: Int, b: Int) -> Int { a + b }\n"
            "fn main() -> Unit { let _ = pure_add(2, 3) }\n",
        )
        r = run([sw, "check", str(det_ok), "--human"])
        check(r.returncode == 0, "@deterministic accepts pure function", r.stderr)

        # 6. L2218 unused effect lint
        print("\n[6] L2218 unused declared effect lint")
        ue_src = root / "ue.swt"
        write(ue_src, "module ue\npub fn add(a: Int, b: Int) io -> Int { a + b }\n")
        r = run([sw, "lint", str(ue_src), "--json"])
        check(r.returncode == 0 and "L2218" in r.stderr, "sweat lint flags unused io effect with L2218", r.stderr)
        r = run([sw, "check", str(ue_src), "--human"])
        check(r.returncode == 0 and "L2218" not in r.stderr, "default sweat check does not emit L2218", r.stderr)

        # 7. L2223 literal-provenance SQL lint
        print("\n[7] L2223 literal-provenance SQL lint")
        sql_src = root / "sql_bad.swt"
        write(
            sql_src,
            "module sql_bad\n"
            "use std.sqlite (Db)\n"
            "fn bad(ref db: Db, name: String) io -> Unit {\n"
            "  let q = \"SELECT * FROM t WHERE name = '\" + name + \"'\"\n"
            "  let _ = db.exec(q)\n"
            "}\n"
            "fn good(ref db: Db) io -> Unit {\n"
            "  let _ = db.exec(\"SELECT 1\")\n"
            "}\n",
        )
        r = run([sw, "lint", str(sql_src), "--strict-security", "--json"])
        check(
            "L2223" in r.stderr and r.stderr.count("L2223") == 1,
            "L2223 flags dynamic SQL once and permits literal SQL",
            r.stderr,
        )

        # 8. sweat query similar
        print("\n[8] sweat query similar")
        sim_src = root / "sim.swt"
        write(
            sim_src,
            "module sim\n"
            "fn add_one(x: Int) -> Int { x + 1 }\n"
            "fn bump(y: Int) -> Int { y + 99 }\n"
            "fn mul_two(z: Int) -> Int { z * 2 }\n"
            "fn width() -> Int { @size_of(Int) }\n"
            "fn alignment() -> Int { @align_of(Int) }\n"
            "fn fields() -> Int { @field_count(Int) }\n",
        )
        r = run([sw, "query", "similar", str(sim_src)])
        sj = json.loads(r.stdout)
        check(
            r.returncode == 0
            and len(sj["clusters"]) == 1
            and sj["clusters"][0]["count"] == 2
            and {f["name"] for f in sj["clusters"][0]["functions"]} == {"add_one", "bump"},
            "sweat query similar clusters renamed/re-literalized clones",
            r.stdout + r.stderr,
        )

        # 9. sweat test --deny-ambient-io
        print("\n[9] sweat test --deny-ambient-io (E1903)")
        t_bad = root / "t_bad.swt"
        write(
            t_bad,
            "module t_bad\n"
            "use std.io (println)\n"
            "test \"prints\" {\n"
            "  println(\"ambient\")\n"
            "}\n",
        )
        r = run([sw, "test", str(t_bad), "--deny-ambient-io", "--json"])
        check(
            r.returncode == 1 and "E1903" in r.stderr and "with_mock_caps" in r.stderr,
            "--deny-ambient-io rejects ambient io with E1903 and with_mock_caps hint",
            r.stderr,
        )
        t_ok = root / "t_ok.swt"
        write(
            t_ok,
            "module t_ok\n"
            "use std.io (println)\n"
            "@allow_ambient_io\n"
            "test \"allowed\" {\n"
            "  println(\"ok\")\n"
            "}\n"
            "test \"pure\" {\n"
            "  assert(2 + 2 == 4)\n"
            "}\n",
        )
        r = run([sw, "test", str(t_ok), "--deny-ambient-io", "--json"])
        check(
            r.returncode == 0 and "E1903" not in r.stderr,
            "@allow_ambient_io opts a test out while pure tests pass",
            r.stdout + r.stderr,
        )

    print(f"\nTOTAL: {PASS} passed, {FAIL} failed")
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
