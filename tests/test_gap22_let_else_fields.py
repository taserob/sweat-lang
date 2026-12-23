"""GAP-22: refutable `let ... else` and contextual field names.

`let pat = e else { ... }` with a refutable pattern and no type
annotation runs the else block (which must diverge, E0601) when the
pattern does not match; on a match the bindings scope over the
following statements of the enclosing list. Sequential let-else
statements are flat: they must not consume nesting depth per
statement. A plain binding keeps the `else` unwrap reading, and an
annotated refutable pattern keeps it too (E0902).

`scope`/`dyn`/`pkg` are contextual names (see
test_gap22_contextual_names.py for the full widening): bindings,
parameters and methods with those names are accepted there; the
keyword forms (`scope { ... }`, `dyn Trait`, `pub(pkg)`) still win
in their own positions.

The ownership group pins let-else against the integrated drop and
borrowed-`dyn` rules: payloads and scrutinee temporaries drop exactly
once on match, mismatch, `break`, and scope exit, and moving a `dyn`
owner after extraction stays E1048.
"""

import argparse
import json
from pathlib import Path
import subprocess
import tempfile


def run(compiler, *args, timeout=60):
    return subprocess.run([str(compiler), *map(str, args)], capture_output=True,
                          text=True, timeout=timeout)


def diagnostics(compiler, path):
    p = run(compiler, "check", path, "--no-cache", "--json")
    items = []
    for line in (p.stdout + p.stderr).splitlines():
        line = line.strip()
        if line.startswith("{"):
            try:
                items.append(json.loads(line))
            except Exception:
                pass
    return p, items


def expect_ok(compiler, temp, name, source):
    path = temp / f"{name}.swt"
    path.write_text(source)
    p, items = diagnostics(compiler, path)
    assert p.returncode == 0, (name, items)
    return path


def expect_reject(compiler, temp, name, source, code):
    path = temp / f"{name}.swt"
    path.write_text(source)
    p, items = diagnostics(compiler, path)
    assert p.returncode > 0, (name, items)
    assert any(d.get("code") == code for d in items), (name, items)


def run_program(compiler, temp, name, source):
    path = expect_ok(compiler, temp, name, source)
    out = temp / f"{name}-bin"
    p = run(compiler, "build", path, "--no-cache", "--human", "-o", out)
    assert p.returncode == 0, p.stderr
    r = subprocess.run([str(out)], capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr
    return r.stdout.splitlines()


SEMANTIC = """module gap22sem
use std.io (println)
struct S {
  pub scope: Int
  pub dyn: Int
  pub pkg: Int
}
enum Ev {
  item(scope: Int, other: Int)
  empty
}
fn get_it(o: Option[Int]) -> Int {
  let .some(v) = o else { return 0 }
  v + 1
}
fn named(e: Ev) -> Int {
  let .item(scope: v, other: w) = e else { return 0 }
  v + w
}
fn plain(o: Option[Int]) -> Int {
  let x = o else { return 9 }
  x
}
fn main() io {
  println("{get_it(Option.some(41))}")
  println("{get_it(Option.none)}")
  println("{named(Ev.item(scope: 5, other: 6))}")
  println("{named(Ev.empty)}")
  println("{plain(Option.some(3))}")
  println("{plain(Option.none)}")
  var s = S(scope: 1, dyn: 2, pkg: 3)
  s.scope = 10
  s.dyn = 20
  println("{s.scope + s.dyn + s.pkg}")
}
"""

SEQ48 = ("module seq48\n\nfn f(o: Option[Int]) -> Int {\n"
         + "  let .some(v) = o else { return 0 }\n" * 48
         + "  v\n}\n")


def test_semantics(compiler, temp):
    lines = run_program(compiler, temp, "semantic", SEMANTIC)
    assert lines == ["42", "0", "11", "0", "3", "9", "33"], lines


def test_sequential_depth(compiler, temp):
    # 48 flat let-else statements: no synthetic nesting charge.
    expect_ok(compiler, temp, "seq48", SEQ48)


def test_negatives(compiler, temp):
    expect_reject(compiler, temp, "nodivge", """module n1
fn f(o: Option[Int]) -> Int {
  let .some(v) = o else { 7 }
  v
}
""", "E0601")
    expect_reject(compiler, temp, "elsebinding", """module n2
fn f(o: Option[Int]) -> Int {
  let .some(v) = o else { return v }
  v
}
""", "E0401")
    expect_reject(compiler, temp, "annotated", """module n3
fn f(o: Option[Int]) -> Int {
  let .some(v): Int = o else { return 0 }
  v
}
""", "E0902")
    # Contextual names (names31 widening): parameter, method, and
    # binding spellings of `scope`/`dyn`/`pkg` are accepted now; the
    # full matrix lives in test_gap22_contextual_names.py.
    expect_ok(compiler, temp, "kwparam", """module n4
fn f(scope: Int) -> Int {
  scope
}
""")
    expect_ok(compiler, temp, "kwmethod", """module n5
struct S {
  pub name: Int
}
impl S {
  fn dyn(ref self) -> Int {
    1
  }
}
""")
    expect_ok(compiler, temp, "kwbinding", """module n6
fn f() -> Int {
  let pkg = 1
  pkg
}
""")
    # A borrowed `dyn` extracted by let-else keeps the owner's borrow
    # for the enclosing scope: moving the owner afterwards is E1048,
    # exactly as for the plain `else` unwrap spelling.
    expect_reject(compiler, temp, "dynmove", OWN_HDR + """
fn f() -> Int {
  let owner = Owned(n: 7)
  let held: dyn Read = ref owner
  let od: Option[dyn Read] = Option.some(held)
  let .some(d) = od else { return 0 }
  eat(owner)
  d.read()
}
""", "E1048")
    # Storing the extracted borrowed `dyn` in a struct field is E1042.
    expect_reject(compiler, temp, "dynfield", OWN_HDR + """
struct Holder { d: dyn Read }
fn f() -> Int {
  let owner = Owned(n: 7)
  let held: dyn Read = ref owner
  let od: Option[dyn Read] = Option.some(held)
  var h = Holder(d: held)
  let .some(d) = od else { return 0 }
  h.d = d
  d.read()
}
""", "E1042")


OWN_HDR = """module n7
trait Read { fn read(ref self) -> Int }
struct Owned { n: Int }
impl Read for Owned { fn read(ref self) -> Int { self.n } }
impl Drop for Owned { fn drop(inout self) { } }
fn eat(x: Owned) {}
"""


def test_ownership(compiler, temp):
    # Drop counts are exact on every let-else path: payload moved out
    # and dropped once (match), scrutinee temporary dropped once
    # (tuple-pattern mismatch), bindings dropped at iteration end and
    # pre-let resources dropped on `break`, and a `dyn` owner dropped
    # once at scope exit. An explicit `;` after the else block also
    # terminates the statement.
    lines = run_program(compiler, temp, "ownership", OWN_PROGRAM)
    assert lines == ["7 7", "5 7", "2 2", "211", "3"], lines


OWN_PROGRAM = """module gap22own
use std.io (println)
trait Read { fn read(ref self) -> Int }
var drops: Int = 0
struct Owned { n: Int }
impl Read for Owned { fn read(ref self) -> Int { self.n } }
impl Drop for Owned { fn drop(inout self) { drops = drops * 10 + self.n } }
fn eat(x: Owned) {}
fn dyn_ok() -> Int {
  drops = 0
  let owner = Owned(n: 7)
  let held: dyn Read = ref owner
  let od: Option[dyn Read] = Option.some(held)
  let .some(d) = od else { return 0 }
  d.read()
}
fn dyn_none() -> Int {
  drops = 0
  let owner = Owned(n: 7)
  let od: Option[dyn Read] = Option.none
  let .some(d) = od else { eat(owner); return 5 }
  d.read()
}
fn pick(k: Int) -> Option[Owned] {
  if k == 2 { Option.none } else { Option.some(Owned(n: 1)) }
}
fn break_case() -> Int {
  drops = 0
  var total = 0
  for k in 0..5 {
    let .some(r) = pick(k) else { break }
    total += r.n
  }
  total * 100 + drops
}
fn tuple_case(first: Int) -> Int {
  drops = 0
  var pair = (first, Owned(n: 2))
  let (1, r) = pair else { return drops }
  eat(r)
  drops
}
fn semi_case(o: Option[Int]) -> Int {
  let .some(v) = o else { return 0 };
  v
}
fn main() io {
  println("{dyn_ok()} {drops}")
  println("{dyn_none()} {drops}")
  println("{tuple_case(1)} {tuple_case(2)}")
  println("{break_case()}")
  println("{semi_case(Option.some(3))}")
}
"""


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", required=True)
    args = ap.parse_args()
    compiler = Path(args.compiler)
    passed = 0
    failed = 0
    groups = [("semantics", test_semantics),
              ("sequential-depth", test_sequential_depth),
              ("negatives", test_negatives),
              ("ownership-dyn", test_ownership)]
    with tempfile.TemporaryDirectory() as td:
        temp = Path(td)
        for name, fn in groups:
            try:
                fn(compiler, temp)
                print(f"PASS {name}")
                passed += 1
            except Exception as exc:
                print(f"FAIL {name}: {exc}")
                failed += 1
    print(f"{passed} passed, {failed} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
