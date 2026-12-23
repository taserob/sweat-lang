"""GAP-22 remaining: `scope`/`dyn`/`pkg` as contextual names everywhere.

Syntax28 made the three words field names only. This suite pins the
remaining widening: they are also ordinary names for bindings and
pattern variables, parameters (including closure parameters), type
names, functions and methods, enum variants, loop variables, and
named results. The three keyword meanings still win in their own
positions: `scope { ... }` is a scope block (and keeps `E0220` as an
argument), `dyn Trait` in type position is a dynamic type (a bare
`dyn` is the type named `dyn`), and `pub(pkg)` stays package
visibility (`pub(pkg) pkg: Int` is a field named `pkg`). No other
keyword becomes a name: `match`/`else`/`loop`/`if` bindings, fields,
parameters, and types stay `E0200`, and `io` stays `E0205`.
Formatting round-trips every spelling, and `--stage0` accepts the
names exactly as it accepts the syntax28 field spellings (same AST).
"""

import argparse
import json
from pathlib import Path
import subprocess
import tempfile


def run(compiler, *args, timeout=60):
    return subprocess.run([str(compiler), *map(str, args)], capture_output=True,
                          text=True, timeout=timeout)


def diagnostics(compiler, path, *extra):
    p = run(compiler, "check", path, "--no-cache", "--json", *extra)
    items = []
    for line in (p.stdout + p.stderr).splitlines():
        line = line.strip()
        if line.startswith("{"):
            try:
                items.append(json.loads(line))
            except Exception:
                pass
    return p, items


def expect_ok(compiler, temp, name, source, *extra):
    path = temp / f"{name}.swt"
    path.write_text(source)
    p, items = diagnostics(compiler, path, *extra)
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


PARAMS_LOCALS = """module ctxnames1
use std.io (println)
fn f(scope: Int, dyn: Int, pkg: Int) -> Int { scope + dyn + pkg }
fn main() io {
  let scope = 1
  let dyn = 2
  var pkg = 3
  pkg = 4
  scope := 10
  let (dyn2, pkg2) = (0, 0)
  println("{f(scope, dyn, pkg)} {dyn2 + pkg2}")
}
"""

FIELDS_TYPES_METHODS = """module ctxnames2
use std.io (println)
struct pkg { v: Int }
struct dyn { v: Int }
struct scope { v: Int }
struct S {
  pub scope: Int
  pub dyn: Int
  pub(pkg) pkg: Int
}
enum Ev {
  pkg(Int)
  empty
}
struct M { v: Int
  pub scope: Int }
impl M {
  fn dyn(ref self) -> Int { self.v + self.scope }
  fn pkg(ref self) -> Int { self.v }
}
fn get(e: Ev) -> Int {
  let .pkg(v) = e else { return 0 }
  v
}
fn suml(xs: List[dyn]) -> Int {
  var t = 0
  for d in xs { t += d.v }
  t
}
fn main() io {
  let a: pkg = pkg(v: 1)
  let b: dyn = dyn(v: 2)
  let c: scope = scope(v: 3)
  var s = S(scope: 10, dyn: 20, pkg: 3)
  s.scope = 11
  let m = M(v: 5, scope: 2)
  println("{a.v + b.v + c.v}")
  println("{s.scope + s.dyn + s.pkg}")
  println("{m.dyn()} {m.pkg()} {m.scope}")
  println("{get(Ev.pkg(4))} {get(Ev.empty)}")
  println("{suml([dyn(v: 1), dyn(v: 2)])}")
}
"""

LOOPS_CLOSURES = """module ctxnames3
use std.io (println)
fn apply(f: fn(Int) -> Int, dyn: Int) -> Int { f(dyn) }
fn main() io {
  var t = 0
  for scope in 0..3 { t += scope }
  for dyn, pkg in [10, 20] { t += pkg }
  println("{t}")
  println("{apply(fn(scope: Int) -> Int { scope * 2 }, 21)}")
}
"""

KEYWORD_FORMS = """module ctxnames4
use std.io (println)
trait Read { fn read(ref self) -> Int }
struct Owned { n: Int }
impl Read for Owned { fn read(ref self) -> Int { self.n } }
struct dyn { v: Int }
fn g(n: Int) -> dyn: Int { dyn = n * 2 }
pkg(x: Int) = x + 1
addone dyn: Int = dyn + 1
fn scope() -> Int { 11 }
fn main() async io {
  let owner = Owned(n: 7)
  let held: dyn Read = ref owner
  let d: dyn = dyn(v: 4)
  let scope2 = 5
  scope { println("blk") }
  println("{held.read() + d.v}")
  println("{true ? scope2 : 0} {g(21)} {pkg(41)} {addone(41)} {scope()}")
}
"""


def test_semantics(compiler, temp):
    lines = run_program(compiler, temp, "paramslocals", PARAMS_LOCALS)
    assert lines == ["16 0"], lines
    lines = run_program(compiler, temp, "fieldstypes", FIELDS_TYPES_METHODS)
    assert lines == ["6", "34", "7 5 2", "4 0", "3"], lines
    # A local named `dyn` reads its fields normally (kept separate:
    # a local sharing a type's name also shadows that type's
    # constructor in the same body, for ordinary names too).
    lines = run_program(compiler, temp, "vardyn", """module ctxnames2b
use std.io (println)
struct S { scope: Int }
fn main() io {
  let dyn = S(scope: 9)
  println("{dyn.scope}")
}
""")
    assert lines == ["9"], lines
    lines = run_program(compiler, temp, "loopsclosures", LOOPS_CLOSURES)
    assert lines == ["33", "42"], lines
    lines = run_program(compiler, temp, "keywordforms", KEYWORD_FORMS)
    assert lines == ["blk", "11", "5 42 42 42 11"], lines


def test_negatives(compiler, temp):
    expect_reject(compiler, temp, "matchbinding", """module n1
fn f() -> Int {
  let match = 1
  match
}
""", "E0200")
    expect_reject(compiler, temp, "elsefield", """module n2
struct S { pub else: Int }
""", "E0200")
    expect_reject(compiler, temp, "matchfield", """module n3
struct S { pub match: Int }
""", "E0200")
    expect_reject(compiler, temp, "loopfn", """module n4
fn loop() -> Int { 1 }
""", "E0200")
    expect_reject(compiler, temp, "matchparam", """module n5
fn f(match: Int) -> Int { match }
""", "E0200")
    expect_reject(compiler, temp, "matchtype", """module n6
fn f() -> Int {
  let x: match = 1
  x
}
""", "E0200")
    expect_reject(compiler, temp, "undefscope", """module n7
fn f() -> Int { scope }
""", "E0401")
    expect_reject(compiler, temp, "undefdyntype", """module n8
fn f() -> Int {
  let x: dyn = 1
  x
}
""", "E0401")
    expect_reject(compiler, temp, "undeffield", """module n9
struct S { pub x: Int }
fn f(s: S) -> Int { s.scope }
""", "E0401")
    expect_reject(compiler, temp, "iobinding", """module n10
fn f() -> Int {
  let io = 1
  io
}
""", "E0205")
    expect_reject(compiler, temp, "scopearg", """module n11
use std.io (println)
fn takes(x: Int) -> Int { x }
fn main() async io {
  let y = takes(scope { 1 })
  println("{y}")
}
""", "E0220")


FMT_SRC = """module ctxfmt
use std.io (println)
struct dyn { v: Int }
struct S { pub scope: Int
 pub dyn: Int
 pub(pkg) pkg: Int }
fn f(scope: Int, dyn: Int, pkg: Int) -> Int { scope + dyn + pkg }
fn g(n: Int) -> dyn: Int { dyn = n * 2 }
fn main() async io { let scope = 1
 var s = S(scope: 1, dyn: 2, pkg: 3)
 s.scope = 10
 scope { println("blk") }
 let d: dyn = dyn(v: 4)
 println("{f(scope, 2, 3)} {s.scope + s.dyn + s.pkg} {g(21)} {d.v}") }
"""


def test_format_roundtrip(compiler, temp):
    path = temp / "fmtctx.swt"
    path.write_text(FMT_SRC)
    p = run(compiler, "fmt", path)
    assert p.returncode == 0, (p.stdout, p.stderr)
    out = path.read_text()
    for needle in ("let scope = 1", "s.scope = 10",
                   'scope { println("blk") }', "let d: dyn = dyn(v: 4)",
                   "pub(pkg) pkg: Int", "fn g(n: Int) -> dyn: Int"):
        assert needle in out, (needle, out)
    again = run(compiler, "fmt", path)
    assert again.returncode == 0, (again.stdout, again.stderr)
    assert path.read_text() == out
    chk = run(compiler, "fmt", path, "--check")
    assert chk.returncode == 0, (chk.stdout, chk.stderr)
    p2, items = diagnostics(compiler, path)
    assert p2.returncode == 0, items


def test_stage0(compiler, temp):
    # Same AST as ordinary identifiers: the stage0 subset accepts the
    # contextual spellings exactly as it accepts syntax28's field ones.
    expect_ok(compiler, temp, "stage0ctx", """module s0ctx
struct S { pub pkg: Int }
fn f(scope: Int, dyn: Int) -> Int { scope + dyn }
fn main() -> Unit {
  let s = S(pkg: 1)
  let x = f(s.pkg, 2)
}
""", "--stage0")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", required=True)
    args = ap.parse_args()
    compiler = Path(args.compiler)
    passed = 0
    failed = 0
    groups = [("semantics", test_semantics),
              ("negatives", test_negatives),
              ("format-roundtrip", test_format_roundtrip),
              ("stage0", test_stage0)]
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
