#!/usr/bin/env python3
"""Fixed array reflection, empty Option initialization and bounded stacks."""
import argparse
import json
from pathlib import Path
import subprocess
import tempfile

from sweat_cases import Cases

ROOT = Path(__file__).resolve().parents[1]
STACK = ROOT / "tests/fixtures/fixed_stack.swt"

SHAPES = """
type A = [Int; 7]
const WIDTH: Int = @len_of(A)
type Slots[A] = [Option[@element_type(A)]; @len_of(A)]
struct Layout[A] { data: [U8; comptime { @len_of(A) + 1 }] }
const BYTES: Int = @size_of(Layout[[U16; 4]]) + @size_of(Layout[[Bool; 2]])
fn filled[A](ref xs: A) -> [@element_type(A); @len_of(A) + 1] {
  [xs[0]; 1 + @len_of(A)]
}
fn vacant[A]() -> Slots[A] { [Option.none; @len_of(A)] }
fn flags[A](ref xs: A) -> [Bool; @len_of(@type_of(xs)) + 1] {
  let f: [Bool; 1 + @len_of(@type_of(xs))] = [false; @len_of(@type_of(xs)) + 1]
  f
}
fn shadow[A](ref xs: A) -> [Int; 7] {
  let A = [1, 2, 3, 4, 5, 6, 7]
  let out: [Int; @len_of(@type_of(A))] = [9; @len_of(@type_of(A))]
  out
}
fn never_run() -> [U8; 2] { panic("evaluated type operand") }
trait Tag {}
struct Wrap[T] { v: T }
impl[T] Tag for Wrap[[T; @len_of([Bool; 3])]] {}
fn main() {
  assert BYTES == 8 && WIDTH == 7
  let small = filled([1u8, 2u8])
  let large = filled([4, 3, 2, 1])
  let n: @element_type(@type_of(small)) = small[2]
  assert n == 1u8 && #large == 5usize && large[4] == 4
  let a: Slots[[String; 3]] = vacant.[[String; 3]]()
  let b: Slots[[U8; 1]] = vacant.[[U8; 1]]()
  let c: Slots[[Unit; 9]] = vacant.[[Unit; 9]]()
  let d: Slots[[String; 0]] = vacant.[[String; 0]]()
  assert a[0].is_none() && a[2].is_none() && b[0].is_none()
  assert c[8].is_none() && #d == 0usize
  let w: [U8; 2u32] = [3u8; 2usize]
  assert w[1] == 3u8
  let p: [Int; @len_of(@type_of(never_run()))] = [1; @len_of(@type_of(w))]
  assert p[1] == 1
  let f: [Bool; 3] = flags(w)
  let g: [Bool; 6] = flags(large)
  assert !f[2] && !g[5] && shadow(w)[6] == 9
  let inner = [1; comptime { let w = [7, 8, 9]; @len_of(@type_of(w)) }]
  assert #inner == 3usize
}
"""


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--compiler", type=Path, default=ROOT / "build/sweat-stage2")
    with tempfile.TemporaryDirectory() as directory:
        cases = Cases(parser.parse_args().compiler, directory)
        cases.run(STACK)
        for target in ("windows-x64", "macos-aarch64"):
            cases.build(STACK, target, ("--desktop-runtime", "--release", "--strip"))
        cases.run(cases.source("shapes", SHAPES), desktop=True)
        cases.run(cases.source("basic", """
use std.collections (FixedStack)
fn main() {
  var s = FixedStack[[Int; 3]].new()
  assert s.try_push(123)
  let value = s.pop() else { panic("missing value") }
  assert value == 123
}
"""), desktop=True)
        run = subprocess.run([cases.compiler, "test", STACK, "--check-leaks", "--max-allocs", "0",
                              "--report-allocs", "--format", "json"], cwd=directory, timeout=60,
                             text=True, capture_output=True)
        assert run.returncode == 0, run
        results = json.loads(run.stdout)["tests"]
        assert len(results) == 2 and all(t["allocations"] == 0 for t in results), results

        for i, expr in enumerate(("true", '"three"', "0.0", "'a'", "comptime { false }", "1 == 1")):
            cases.reject(f"decl_{i}", f"struct Bad {{ data: [Int; {expr}] }}\nfn main() {{}}\n", "E1301")
            cases.reject(f"repeat_{i}", f"fn main() {{ let _x = [1; {expr}] }}\n", "E0601")
        for i, expr in enumerate(("Int", "String", "List[Int]", "(Int, Int)")):
            cases.reject(f"query_{i}", f"type Bad = @element_type({expr})\nfn main() {{}}\n", "E1301")
        cases.reject("forward", """
fn f(xs: [Int; @len_of(@type_of(ys))], ys: [Bool; 2]) {}
fn main() {}
""", "E1302")
        cases.reject("shadow_length", """
fn f[A](ref xs: A) -> [Int; 3] {
  let A = [1, 2, 3, 4, 5, 6, 7]
  [0; @len_of(@type_of(A))]
}
fn main() { let _r = f([1, 2, 3]) }
""", "E0601")
        # A computed projection is not an invertible impl head. Never
        # swallow it during alias expansion or bind the module's A/T.
        for i, pattern in enumerate((
            "@element_type(T)", "Elem[T]", "Nested[T]", "[Int; @len_of(T)]",
            "[Int; 1 + @len_of(T)]", "[Int; comptime { @len_of(T) }]", "Sized[T]",
        )):
            for overlap in ("", "impl[U] Tag for Wrap[U] {}"):
                cases.reject(f"impl_{i}_{bool(overlap)}", """
trait Tag {}
struct Wrap[T] { v: T }
type T = [Int; 2]
type A = [U8; 4]
type Elem[A] = @element_type(A)
type Nested[B] = (Int, Elem[B])
type Sized[A] = [Int; @len_of(A)]
impl[T] Tag for Wrap[%s] {}
%s
fn main() {}
""" % (pattern, overlap), "E0601", only=True)
        bad = "comptime { if true { @len_of(A) } else { absent() } }"
        for i, code in enumerate((
            f"struct S[A] {{ xs: [Int; {bad}] }}\nconst B: Int = @size_of(S[[Int; 2]])\nfn main() {{}}",
            f"struct S[A] {{ xs: [Int; {bad}] }}\nfn main() {{ let _n = @size_of(S[[Int; 2]]) }}",
            f"fn f[A](xs: A) {{ let _x = [0; {bad}] }}\nfn main() {{ f([1, 2]) }}",
        )):
            cases.reject(f"untaken_{i}", code + "\n", "E0401")
        cases.reject("global", "var a: [Option[String]; 2] = [Option.none; 2]\nfn main() {}\n", "E1042")
        for i, value in enumerate((
            "alias", "fake.none", "empty()", 'Option.some("x")',
            "if true { Option.none } else { alias }", "[Option.none; 1]",
        )):
            ty = "[Option[String]; 1]" if value.startswith("[") else "Option[String]"
            cases.reject(f"noncopy_{i}", """
struct Holder { none: Option[String] }
fn empty() -> Option[String] { Option.none }
fn main() {
  let alias: Option[String] = Option.none
  let fake = Holder(none: alias)
  let _a: [%s; 2] = [%s; 2]
}
""" % (ty, value), "E1042")
        cases.reject("shadow", """
struct Holder { none: Option[String] }
fn main() {
  let Option = Holder(none: Option.none)
  let _a = [Option.none; 2]
}
""", "E1042")
        cases.reject("join", """
fn main() {
  let _a = if true { [Option.none; 2] } else { [Option.some("x"); 2] }
}
""", "E1042")
        prelude = """use std.collections (FixedStack)
resource struct Lease { id: Int }
fn main() {
  var s = FixedStack[[Lease; 1]].new()
"""
        for name, action, error in (
            ("private", "s.size = 7usize", "E0401"),
            ("reuse", "let x = Lease(id: 3); assert s.try_push(x); let _y = x", "E1044"),
            ("wrong", "let _ = s.try_push(4)", "E0601"),
        ):
            cases.reject(name, prelude + action + "\n}\n", error)
        # The generic method is checked when instantiated for this resource.
        cases.reject("peek", prelude + "let _x = s.peek()\n}\n", "E1044",
                     primary_file=Path("<std>/collections.swt"))
        print("FixedStack capacity, ownership, allocation and array reflection checks passed")


if __name__ == "__main__":
    main()
