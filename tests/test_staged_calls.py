"""Borrowed arguments use the current owner and the original index."""
import argparse
import tempfile
from pathlib import Path

from sweat_cases import Cases

ROOT = Path(__file__).resolve().parents[1]

PAIR = """
struct Pair { a: Int, b: Int }
fn two(inout a: Int, inout b: Int) { a += 1; b += 2 }
fn parent(inout p: Pair, ref n: Int) {}
fn overlap(ref n: Int, inout p: List[Pair]) {}
"""


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--compiler", type=Path, default=ROOT / "build/sweat-stage2")
    with tempfile.TemporaryDirectory() as directory:
        cases = Cases(parser.parse_args().compiler, directory)
        cases.run(ROOT / "tests/fixtures/staged_calls.swt")
        cases.run(ROOT / "tests/fixtures/operator_places.swt")
        cases.run(cases.source("split", PAIR + """
fn check(inout a: Int, snapshot: List[Pair]) { a = 7; assert snapshot[0].a == 2 }
fn main() {
  var xs: List[Pair] = List.empty()
  xs.push(Pair(a: 1, b: 2))
  let i = 0usize
  let old = xs
  two(inout xs[i].a, inout xs[i].b)
  check(inout xs[i].a, xs)
  assert xs[0].a == 7 && xs[0].b == 4 && old[0].a == 1 && old[0].b == 2
}
"""), desktop=True)
        # The first check precedes later argument effects. A second check is
        # needed if the owner has shrunk in the meantime.
        for name, index, stdout in (("initial", 1, ""), ("shrunk", 0, "shrink\n")):
            cases.run(cases.source(name, """
use std.io (println)
fn shrink(inout xs: List[Int]) io -> Int { println("shrink"); xs = List.empty(); 0 }
fn write(inout a: Int, v: Int) { a = v }
fn main() io {
  var xs: List[Int] = List.empty()
  xs.push(5)
  write(inout xs[%d], shrink(inout xs))
}
""" % index), stdout=stdout, panic=f"index out of bounds at {directory}/{name}.swt:8")
        for name, expr in (
            ("same", "two(inout xs[i].a, inout xs[i].a)"),
            ("uncertain", "two(inout xs[i].a, inout xs[j].a)"),
            ("ancestor", "parent(inout xs[i], ref xs[i].a)"),
            ("whole", "overlap(ref xs[i].a, inout xs)"),
            ("indirect", "two(inout p.a, inout q.b)"),
        ):
            cases.reject(name, PAIR + """
fn main() {
  var xs: List[Pair] = List.empty()
  let i = 0usize
  let j = 1usize
  let p = Box.new(Pair(a: 0, b: 1))
  let q = p
  %s
}
""" % expr, "E1040")
        for name, expr in (
            ("move_after", "use_slot(inout xs[0].id, consume(xs))"),
            ("move_reader", "read_slot(ref xs[0].id, consume(xs))"),
            ("move_push", "xs.push(Ticket(id: consume(xs)))"),
        ):
            cases.reject(name, """
struct Ticket { id: Int }
impl Drop for Ticket { fn drop(inout self) {} }
fn use_slot(inout slot: Int, n: Int) {}
fn read_slot(ref slot: Int, n: Int) {}
fn consume(xs: List[Ticket]) -> Int { 0 }
fn main() {
  var xs: List[Ticket] = List.empty()
  xs.push(Ticket(id: 1))
  %s
}
""" % expr, "E1044")
        for name, body, code in (
            ("overlap_op", "var x = A(n: 1); let _ = x + x", "E1040"),
            ("overlap_assign", "var x = A(n: 1); x += x", "E1040"),
            ("immutable_op", "let x = A(n: 1); let _ = x - 1", "E0660"),
            ("immutable_rhs", "let x = A(n: 1); let _ = A(n: 2) + x", "E0660"),
            ("held_op", "var x = A(n: 1); let r = ref x; let _ = x - 1; let _ = r.n", "E1048"),
            ("boxed_op", "let p = Box.new(P(a: A(n: 1))); let q = p; let _ = p.a + q.a", "E1040"),
            ("moved_op", "let x = R(n: 2); let _ = x + eat(x)", "E1044"),
            ("moved_left", "let x = R(n: 2); let _ = x - x.n", "E1044"),
            ("borrowed_move", "let x = R(n: 2); let r = ref x; let _ = r - 1", "E1044"),
            ("reverse_move", "let x = R(n: 2); let y = R(n: 4); let _ = x > y; let _ = x.n", "E1044"),
        ):
            cases.reject(name, """
struct A { n: Int }
struct P { a: A }
impl A {
  fn add(ref self, inout other: A) -> A { other.n += self.n; other }
  fn sub(inout self, n: Int) -> Int { self.n -= n; self.n }
}
struct R { n: Int }
impl Drop for R { fn drop(inout self) {} }
impl R {
  fn add(ref self, n: Int) -> Int { self.n + n }
  fn sub(self, n: Int) -> Int { self.n - n }
  fn lt(ref self, other: R) -> Bool { self.n < other.n }
}
fn eat(x: R) -> Int { x.n }
fn main() { %s }
""" % body, code)
        print("Overlapping places and moves of pending owners rejected")


if __name__ == "__main__":
    main()
