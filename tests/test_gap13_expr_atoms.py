"""GAP-13 / E0220: ordinary `if` and `match` as atoms.

An ordinary `if` (else-if chains, `if let`) and a `match` may appear as
call arguments, assignment right-hand sides, and nested operands; their
braced bodies end at `}`, so the following `,`, `)`, operator, or
statement keeps a single owner. Every other compound keeps the E0220
extraction rule. Under `--stage0`, `if`/`match` keep that rule in
argument and nested positions. Leading continuations after the closing
`}` bind for `.seg`/`+`/`|`/`&&`/`||` starters; other continuations
after `}` bind only on the brace's own line, so a following `(...)` or
`-x` statement is never swallowed. Statement-initial `if`/`match` is
unchanged (compound statement form), as are bare single-statement
bodies, ternary branch rules, short functions, macro-template leading
continuations, and the depth limit.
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


def expect_reject(compiler, temp, name, source, code, *extra):
    path = temp / f"{name}.swt"
    path.write_text(source)
    p, items = diagnostics(compiler, path, *extra)
    assert p.returncode > 0, (name, items)
    assert any(d.get("code") == code for d in items), (name, items)
    return path


SEMANTIC = """module expr_sem
use std.io (println)
struct Box {
  pub v: Int
}
impl Box {
  pub fn plus(self, n: Int) -> Int { self.v + n }
}
fn pick(c: Bool, x: Int) -> Int {
  let a = if c { 10 } else { 20 }
  let b = match x { 1 { 100 } _ { 200 } }
  a + b
}
fn braced_next(x: Int) -> Int {
  let v = match x { 1 { 10 } _ { 20 } }
  (v)
}
fn main() io {
  println("{pick(true, 1)}")
  println("{pick(false, 9)}")
  var v = 0
  v = match 2 { 2 { 7 } _ { 8 } }
    + 1
  println("{v}")
  var w = 0
  w = if false { 1 } else { 2 }
    + 3
  println("{w}")
  let bx = match 1 { 1 { Box(v: 41) } _ { Box(v: 0) } }
    .plus(1)
  println("{bx}")
  let t = (match 3 { 3 { 30 } _ { 0 } }, if true { 5 } else { 6 })
  println("{t.0 + t.1}")
  let arr = [10, 20, 30]
  println("{arr[match 2 { 2 { 1 } _ { 0 } }]}")
  let n3 = [1, 2, 3].len()
  println("{n3}")
  let bytes = b"\\x41\\x42"
  println("{bytes.len()}")
  if match 1 { 1 { true } _ { false } }
    && true { println("and-ok") }
  println("{braced_next(9)}")
}
"""

SEMANTIC_EXPECTED = [
    "110", "220", "8", "5", "42", "35", "20", "3", "2", "and-ok", "20",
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
    # Nested operands, scrutinees, index/tuple/array elements, parens.
    expect_ok(compiler, temp, "pos1", """module m
fn f(c: Bool, x: Int) -> Int {
  let a = [10, 20, 30]
  1 + match x { 1 { a[if c { 0 } else { 1 }] } _ { 0 } }
}
""")
    expect_ok(compiler, temp, "pos2", """module m
fn f(x: Int) -> Int {
  match match x { 1 { 1 } _ { 2 } } { 1 { 10 } _ { 20 } }
}
""")
    expect_ok(compiler, temp, "pos3", """module m
fn f(c: Bool) -> Int {
  match if c { 1 } else { 2 } { 1 { 10 } _ { 20 } }
}
""")
    expect_ok(compiler, temp, "pos4", """module m
fn f(c: Bool, x: Int) -> Int {
  return match x { 1 { (if c { 10 } else { 20 }) } _ { 0 } }
}
""")
    # Staged assignment places: the destination index is evaluated
    # once, before a compound (if/match) right-hand side runs.
    expect_ok(compiler, temp, "staged_idx", """module m
fn next(inout i: USize) -> USize { let s = i; i += 1usize; s }
fn f(c: Bool) -> Int {
  var ns: List[Int] = List.from([10, 20])
  var i = 0usize
  ns[next(inout i)] = if c { 41 } else { 42 }
  assert i == 1usize
  ns[0]
}
""")
    # An explicit `;` after a braced right-hand side terminates it.
    expect_ok(compiler, temp, "braced_semi", """module m
fn f(c: Bool) -> Int {
  let v = if c { 1 } else { 2 };
  v
}
""")
    # else-if chain and if-let as arguments.
    expect_ok(compiler, temp, "pos5", """module m
fn g(x: Int) -> Int { x }
fn f(x: Int) -> Int {
  g(if x == 1 { 10 } else if x == 2 { 20 } else { 30 })
}
""")
    expect_ok(compiler, temp, "pos6", """module m
fn g(x: Int) -> Int { x }
fn f(o: Option[Int]) -> Int {
  g(if let .some(n) = o { n } else { 0 })
}
""")


def test_preserved_rejections(compiler, temp):
    # Every other compound keeps E0220 as argument and as nested operand.
    for name, expr in [
        ("while", "while true { 1 }"),
        ("loop", "loop { 1 }"),
        ("for", "for i in 0..3 { i }"),
        ("scope", "scope { 1 }"),
        ("unsafe", "unsafe { 1 }"),
    ]:
        expect_reject(compiler, temp, f"arg_{name}", f"""module m
fn g(x: Int) -> Int {{ x }}
fn f() -> Int {{ g({expr}) }}
""", "E0220")
        expect_reject(compiler, temp, f"nest_{name}", f"""module m
fn f() -> Int {{ 1 + {expr} }}
""", "E0220")
    # Statement-initial forms still end at `}`: a same-line operator
    # after a statement `if`/`match` is not part of the statement.
    expect_reject(compiler, temp, "stmt_if", """module m
fn f(c: Bool) -> Int { if c { 1 } else { 2 } + 3 }
""", "E0200")
    expect_reject(compiler, temp, "stmt_match", """module m
fn f(x: Int) -> Int { match x { 1 { 10 } _ { 20 } } + 1 }
""", "E0200")
    # Ternary branches starting with a compound still need parentheses.
    expect_reject(compiler, temp, "tern_match", """module m
fn f(c: Bool, x: Int) -> Int { c ? match x { 1 { 10 } _ { 20 } } : 3 }
""", "E0200")
    expect_ok(compiler, temp, "tern_paren", """module m
fn f(c: Bool, x: Int) -> Int { c ? (match x { 1 { 10 } _ { 20 } }) : 3 }
""")
    # Bare single-statement bodies still cannot hold a call statement.
    expect_reject(compiler, temp, "bare_body", """module m
fn g(x: Int) -> Int { x }
fn f(c: Bool, x: Int) -> Int { if c g(match x { 1 { 10 } _ { 20 } }) else g(3) }
""", "E0200")
    # A nested control as a bare-body assignment/return RHS keeps the
    # baseline E0220 (braces required), parenthesized or not.
    expect_reject(compiler, temp, "bare_rhs", """module m
fn f(c: Bool, d: Bool, inout x: Int) {
  if c x = if d { 1 } else { 2 }
}
""", "E0220")
    expect_reject(compiler, temp, "bare_ret", """module m
fn f(c: Bool, d: Bool) -> Int {
  if c return match 1 { 1 { 10 } _ { 20 } }
  0
}
""", "E0220")
    # Typed (not parse) rejections stay typed.
    expect_reject(compiler, temp, "inout_match", """module m
fn g(inout x: Int) -> Int { x }
fn f(x: Int) -> Int { g(inout match x { 1 { 10 } _ { 20 } }) }
""", "E0660")
    expect_reject(compiler, temp, "noelse_if", """module m
fn g(x: Int) -> Int { x }
fn f(c: Bool) -> Int { g(if c { 1 }) }
""", "E0601")
    expect_reject(compiler, temp, "unknown_name", """module m
fn g(x: Int) -> Int { x }
fn f(c: Bool) -> Int { g(if c { missing } else { 2 }) }
""", "E0401")


def test_stage0(compiler, temp):
    expect_reject(compiler, temp, "s0_if", """module m
fn g(x: Int) -> Int { x }
fn f(c: Bool) -> Int { g(if c { 1 } else { 2 }) }
""", "E0220", "--stage0")
    expect_reject(compiler, temp, "s0_match", """module m
fn g(x: Int) -> Int { x }
fn f(x: Int) -> Int { g(match x { 1 { 10 } _ { 20 } }) }
""", "E0220", "--stage0")
    # The pre-existing compound RHS spelling is unchanged under --stage0.
    expect_ok(compiler, temp, "s0_let", """module m
fn f(x: Int) -> Int { let v = match x { 1 { 10 } _ { 20 } }; v }
""", "--stage0")


def test_short_and_macro(compiler, temp):
    expect_ok(compiler, temp, "short_ok", "module m\nf(x) = match x { 1 { 10 } _ { 20 } }\n")
    expect_reject(compiler, temp, "short_ml", """module m
f(x) = match x {
  1 { 10 }
  _ { 20 }
}
""", "E0200")
    expect_reject(compiler, temp, "short_cont", "module m\nf(x) = x\n  + 1\n", "E0200")
    # A match argument inside a macro template parses; a leading
    # continuation inside the template keeps its baseline diagnostic.
    expect_ok(compiler, temp, "macro_arg", """module m
fn g(x: Int) -> Int { x }
macro wrap(x) { g(match $x { 1 { 10 } _ { 20 } }) }
fn f(x: Int) -> Int { wrap!(x) }
""")
    expect_reject(compiler, temp, "macro_cont", """module m
macro badlen(s) {
  let __l = $s
    .len()
  __l
}
fn main() { let c = badlen!("abcd") }
""", "E0200")


def test_depth(compiler, temp):
    deep10 = ('module m\nfn f(x: Int) -> Int { '
              + ''.join('match x { 1 { ' for _ in range(10)) + '42'
              + ' } _ { 0 } }' * 10 + ' }\n')
    expect_ok(compiler, temp, "depth10", deep10)
    deep90 = ('module m\nfn f(x: Int) -> Int { '
              + ''.join('match x { 1 { ' for _ in range(90)) + '42'
              + ' } _ { 0 } }' * 90 + ' }\n')
    expect_reject(compiler, temp, "depth90", deep90, "E0204")


def test_fmt(compiler, temp):
    # Single-line forms are fmt-stable byte for byte.
    single = """module m
fn g(x: Int) -> Int { x }
fn f(c: Bool, x: Int) -> Int {
  g(if c { 1 } else { 2 }) + g(match x { 1 { 10 } _ { 20 } })
}
"""
    path = expect_ok(compiler, temp, "fmt_single", single)
    p = run(compiler, "fmt", path, "--check", "--human")
    assert p.returncode == 0, (p.stdout, p.stderr)
    # Multiline forms reach a fixed point and still parse/run.
    multi = temp / "fmt_multi.swt"
    multi.write_text(SEMANTIC)
    run(compiler, "fmt", multi, "--human")
    once = multi.read_text()
    run(compiler, "fmt", multi, "--human")
    assert multi.read_text() == once
    p = run(compiler, "fmt", multi, "--check", "--human")
    assert p.returncode == 0, (p.stdout, p.stderr)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", default="build/sweat-stage2")
    compiler = Path(ap.parse_args().compiler).resolve()
    with tempfile.TemporaryDirectory() as temp:
        temp = Path(temp)
        test_semantics(compiler, temp)
        test_positions(compiler, temp)
        test_preserved_rejections(compiler, temp)
        test_stage0(compiler, temp)
        test_short_and_macro(compiler, temp)
        test_depth(compiler, temp)
        test_fmt(compiler, temp)
    print("GAP-13 if/match atoms passed")


if __name__ == "__main__":
    main()
