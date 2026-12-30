"""GAP-13 / E0200: leading `.method`, `+`, `&&`, `||` and `|` continuations.

A synthetic newline SEMI directly before one of those starters is elided
by the owning expression loop (postfix / arithmetic / and / or).  Every
expectation below was measured against the pre-change compiler: programs
that were valid keep their exact diagnostics, and the newly accepted
spellings must build, run with the same values as their one-line forms,
and survive `fmt` round trips.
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


def expect_ok(compiler, temp, name, source):
    path = temp / f"{name}.swt"
    path.write_text(source)
    p, items = diagnostics(compiler, path)
    assert p.returncode == 0, (name, items)
    return path


def expect_reject(compiler, temp, name, source, code, line=None, contains=None):
    path = temp / f"{name}.swt"
    path.write_text(source)
    p, items = diagnostics(compiler, path)
    assert p.returncode > 0, (name, items)
    assert any(d.get("code") == code and
               (line is None or d["primary"]["start"]["line"] == line) and
               (contains is None or contains in d.get("message", ""))
               for d in items), (name, items)
    return items


SEMANTIC = """module cont_sem
use std.io (println)
const K: Int = 40
  + 2
struct Box {
  pub v: Int
}
impl Box {
  pub fn plus(self, n: Int) -> Int { self.v + n }
  pub fn boxed(self) -> Box { Box(v: self.v) }
}
enum E {
  A
  B(Int)
  C
}
fn main() io {
  let s = "hello"
  let n = s
    .len()
  println("n={n}")
  let m = s.len()
    + 2usize
  println("m={m}")
  var x = 10
  x = x
    + 5
  println("x={x}")
  let b = 6
    | 3
  println("b={b}")
  let c = 1
    + 2
    + 3
  println("c={c}")
  let p = 2
    + 3 * 4
  println("p={p}")
  let r = 12
    | 3 + 1
  println("r={r}")
  let bx = Box(v: 7)
  let y = bx
    .plus(1)
    + 2
  println("y={y}")
  let z = bx
    .boxed()
    .v
  println("z={z}")
  if s.len() == 5usize
    && true { println("and-ok") } else { println("and-bad") }
  if false
    || s.len() == 5usize { println("or-ok") }
  let w = match E.B(7) {
    .A { 100 }
    .B(n) { n
      + 1 }
    .C { 200 }
  }
  println("w={w}")
  let orp = match E.C {
    .A | .C { 55 }
    .B(n) { n }
  }
  println("orp={orp}")
  println("k={K}")
}
"""

SEMANTIC_EXPECTED = [
    "n=5", "m=7", "x=15", "b=7", "c=6", "p=14", "r=12", "y=10", "z=7",
    "and-ok", "or-ok", "w=8", "orp=55", "k=42",
]


def test_semantics(compiler, temp):
    path = expect_ok(compiler, temp, "semantic", SEMANTIC)
    out = temp / "semantic-bin"
    p = run(compiler, "build", path, "--no-cache", "--human", "-o", out)
    assert p.returncode == 0, p.stderr
    r = subprocess.run([str(out)], capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr
    assert r.stdout.splitlines() == SEMANTIC_EXPECTED, r.stdout


def test_positions(compiler, temp):
    # return, assignment, if/while conditions, assert, guard, scrutinee.
    expect_ok(compiler, temp, "ret_dot", """module m
fn f(s: String) -> USize {
  return s
    .len()
}
""")
    expect_ok(compiler, temp, "ret_and", """module m
fn f(a: Bool, b: Bool) -> Bool {
  return a
    && b
}
""")
    expect_ok(compiler, temp, "scrutinee", """module m
fn f(s: String) -> Int {
  match s
    .len() {
    4usize { 44 }
    _ { 0 }
  }
}
""")
    expect_ok(compiler, temp, "guard_plus", """module m
fn f() -> Int {
  match Option.some(3) {
    .some(n) if n
      + 1 == 4 { 77 }
    .some(n) { n }
    .none { 0 }
  }
}
""")
    expect_ok(compiler, temp, "comments_between", """module m
fn f(s: String) -> USize {
  s // trav

    .len()
}
""")
    expect_ok(compiler, temp, "crlf", "module m\r\nfn f(s: String) -> USize {\r\n  s\r\n    .len()\r\n}\r\n")
    # Integer-suffix relaxation: a single underscore may precede an
    # explicit suffix, including across a leading continuation.
    expect_ok(compiler, temp, "suffix_cont", """module m
fn f() -> U32 {
  0xdfff_u32
    + 1u32
}
""")


def test_preserved_rejections(compiler, temp):
    # Explicit `;` is a hard boundary (`.len()` parses as shorthand enum call, rejected by sema).
    expect_reject(compiler, temp, "semi_dot", """module m
fn f(s: String) -> USize {
  s;
    .len()
}
""", "E0601", 4, "cannot infer enum type")
    expect_reject(compiler, temp, "semi_plus", """module m
fn f() -> Int {
  let x = 1;
    + 2
}
""", "E0200", 4, "expected expression")
    # Bare `return` boundary: `.A` on the next line is not its operand.
    expect_reject(compiler, temp, "bare_return", """module m
enum E {
  A
}
fn f() -> E {
  return
  .A
}
""", "E0601", 6, "bare `return`")
    # Trailing binary operator continuation is valid since 1.2.2 (Wave A);
    # trailing dot member continuation remains rejected here.
    expect_ok(compiler, temp, "trail_plus", """module m
fn f() -> Int {
  1 +
    2
}
""")
    expect_reject(compiler, temp, "trail_dot", """module m
fn f(s: String) -> USize {
  s.
    len()
}
""", "E0200", None, "expected identifier")
    # Short functions stay one-line (the multiline guard owns the span).
    expect_reject(compiler, temp, "short_cont", "module m\nf(x) = x\n  + 1\n",
                  "E0200", None, None)
    # Or-patterns are patterns, not bitwise-or expressions.
    expect_reject(compiler, temp, "or_pat_lead", """module m
enum E {
  A
  B
  C
}
fn f(e: E) -> Int {
  match e {
    .A
      | .B { 1 }
    .C { 0 }
  }
}
""", "E0200", None, None)
    # `++` on the next line is not a binary `+` continuation.
    expect_reject(compiler, temp, "inc_next_line", """module m
fn f() -> Int {
  var x = 1
  x
  ++
  x
}
""", "E0200", 5, "expected expression")
    # A leading `+` still cannot start a statement.
    expect_reject(compiler, temp, "plus_stmt", """module m
fn f() -> Int {
  +2
}
""", "E0200", 3, "expected expression")


def test_macro_boundaries(compiler, temp):
    # Continuation after a macro invocation (user tokens) works...
    path = expect_ok(compiler, temp, "macro_after", """module m
use std.io (println)
macro double(x) {
  $x + $x
}
fn main() io {
  var v = 21
  let a = double!(v)
    + 1
  println("a={a}")
}
""")
    out = temp / "macro_after-bin"
    p = run(compiler, "build", path, "--no-cache", "--human", "-o", out)
    assert p.returncode == 0, p.stderr
    r = subprocess.run([str(out)], capture_output=True, text=True, timeout=30)
    assert r.returncode == 0 and r.stdout == "a=43\n", r.stdout
    # ...but a continuation inside the macro template does not attach `.len()` to `$s`
    # (macro token streams are untouched, so `.len()` is parsed as an unattached shorthand enum call).
    items = expect_reject(compiler, temp, "macro_inside", """module m
macro badlen(s) {
  let __l = $s
    .len()
  __l
}
fn main() { let c = badlen!("abcd") }
""", "E0601", 4, "cannot infer enum type")
    assert items[0]["primary"]["start"]["col"] == 5, items


def test_depth_parity(compiler, temp):
    same_line = ("module m\nstruct B { pub v: Int }\n"
                 "impl B { pub fn m(self) -> B { self } }\n"
                 "fn f(b: B) -> Int {\n  b" + ".m()" * 80 + ".v\n}\n")
    leading = ("module m\nstruct B { pub v: Int }\n"
               "impl B { pub fn m(self) -> B { self } }\n"
               "fn f(b: B) -> Int {\n  b\n" + "    .m()\n" * 80 + "    .v\n}\n")
    expect_reject(compiler, temp, "depth_same", same_line, "E0204")
    expect_reject(compiler, temp, "depth_lead", leading, "E0204")


def test_fmt_roundtrip(compiler, temp):
    path = expect_ok(compiler, temp, "fmt_src", SEMANTIC)
    first = run(compiler, "fmt", path, "--stdout")
    assert first.returncode == 0, first.stderr
    again = temp / "fmt_src_fmt.swt"
    again.write_text(first.stdout)
    second = run(compiler, "fmt", again, "--stdout")
    assert second.returncode == 0, second.stderr
    assert second.stdout == first.stdout
    check = run(compiler, "fmt", again, "--check")
    assert check.returncode == 0, check.stderr
    p, _ = diagnostics(compiler, again)
    assert p.returncode == 0


def test_stage0_unchanged(compiler, temp):
    # Programs in the old spelling keep their `--stage0` outcome; the
    # continuation spelling is the same AST, so it checks the same way.
    old = expect_ok(compiler, temp, "stage0_old", """module m
fn main() -> Unit {
  let x = 1 + 2
  let y = x * 3
}
""")
    p, _ = diagnostics(compiler, old, "--stage0")
    assert p.returncode == 0
    new = expect_ok(compiler, temp, "stage0_new", """module m
fn main() -> Unit {
  let x = 1
    + 2
  let y = x * 3
}
""")
    p, _ = diagnostics(compiler, new, "--stage0")
    assert p.returncode == 0


def test_span_fidelity(compiler, temp):
    # The diagnostic span joins the receiver and the continued call,
    # starting on the receiver's line exactly like the one-line form.
    items = expect_reject(compiler, temp, "span_err", """module m
fn f(s: String) -> String {
  let x: String = s
    .len()
  x
}
""", "E0601", 3, "type mismatch")
    start = items[0]["primary"]["start"]
    end = items[0]["primary"]["end"]
    assert (start["line"], start["col"]) == (3, 19), items
    assert (end["line"], end["col"]) == (4, 11), items


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", default="build/sweat-stage2")
    compiler = Path(ap.parse_args().compiler).resolve()
    with tempfile.TemporaryDirectory() as temp:
        temp = Path(temp)
        test_semantics(compiler, temp)
        test_positions(compiler, temp)
        test_preserved_rejections(compiler, temp)
        test_macro_boundaries(compiler, temp)
        test_depth_parity(compiler, temp)
        test_fmt_roundtrip(compiler, temp)
        test_stage0_unchanged(compiler, temp)
        test_span_fidelity(compiler, temp)
    print("GAP-13 E0200 leading continuations passed")


if __name__ == "__main__":
    main()
