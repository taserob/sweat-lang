#!/usr/bin/env python3
"""Contextual inference for Option/List/Result placeholders.

`Option.none`, `List.empty()` and `Result.ok`/`err` with one missing type
argument take their type from the expected type at typed sites, from a
concrete sibling branch at joins, from the fallback of `unwrap_or`, or
from a typed `List[T]` literal site. Genuine `Unit` values and mismatched
payloads still fail, and inference never flows through an unannotated
variable. Each program runs on x86-64, AArch64 (QEMU when available) and
wasm (Node when available), unoptimized and `--release --strip`.
"""

import argparse
import tempfile
from pathlib import Path

from sweat_cases import Cases

ROOT = Path(__file__).resolve().parents[1]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--compiler", type=Path, default=ROOT / "build/sweat-stage2")
    with tempfile.TemporaryDirectory() as directory:
        cases = Cases(parser.parse_args().compiler, directory)

        cases.run(cases.source("unwrap_inference", """
fn errstep(inout n: Int) -> String { n = n * 10 + 1; "x" }
fn fbstep(inout n: Int) -> Int { n = n * 10 + 2; 20 }
fn main() {
  assert Result.err("x").unwrap_or(7) == 7
  assert Result.err(404).unwrap_or("fallback") == "fallback"
  assert Option.none.unwrap_or(7) == 7
  let ok_of_err: Option[Int] = Result.err("x").ok()
  let ok_of_ok: Option[Int] = Result.ok(3).ok()
  assert ok_of_err.is_none() && ok_of_ok.unwrap_or(9) == 3
  var log = 0
  let ordered = Result.err(errstep(inout log)).unwrap_or(fbstep(inout log))
  assert ordered == 20 && log == 12
}
"""))

        cases.run(cases.source("branch_joins", """
enum Shape {
  circle(r: Int)
  empty
}
fn classify(c: Bool) -> Int {
  let r = if c { Result.err("x") } else { Result.ok(3) }
  match r {
    .ok(v) if v > 0 { v }
    .ok(v) { 0 }
    .err(e) { -1 }
  }
}
fn concrete_tup() -> (Result[Int, String], Int) { (Result.ok(5), 2) }
fn main() {
  let none_first = if true { Option.none } else { Option.some(1) }
  let some_first = if false { Option.none } else { Option.some(1) }
  let err_first = if true { Result.err("x") } else { Result.ok(3) }
  let ok_first = if false { Result.err("x") } else { Result.ok(3) }
  assert none_first.unwrap_or(9) == 9 && some_first.unwrap_or(9) == 1
  assert err_first.unwrap_or(7) == 7 && ok_first.unwrap_or(7) == 3
  let three_none = match 1 { 0 { Option.none } 1 { Option.some(5) } _ { Option.none } }
  let three_err = match 0 { 0 { Result.err("x") } 1 { Result.ok(5) } _ { Result.err("y") } }
  let tern = true ? Option.none: Option.some(1)
  assert three_none.unwrap_or(9) == 5 && three_err.unwrap_or(9) == 9 && tern.unwrap_or(9) == 9
  let nested = if true { Option.some(Option.none) } else { Option.some(Option.some(1)) }
  assert nested.unwrap_or(Option.some(9)).unwrap_or(8) == 8
  let tup = if true { (Result.err("x"), 1) } else { concrete_tup() }
  assert tup.0.unwrap_or(7) == 7 && tup.1 == 1
  // Both arms marked inside a tuple: each position is determined by
  // the complementary marked arm, so the join succeeds component-wise.
  let tup_both = if true { (Result.err("x"), 1) } else { (Result.ok(3), 2) }
  assert tup_both.0.unwrap_or(7) == 7 && tup_both.1 == 1
  let tup_both_m = match 1 { 0 { (Result.err("x"), 1) } _ { (Result.ok(3), 2) } }
  let tup_both_t = false ? (Result.err("x"), 1) : (Result.ok(3), 2)
  assert tup_both_m.0.unwrap_or(7) == 3 && tup_both_t.0.unwrap_or(7) == 3
  let opt_tup = if true { (Option.none, 1) } else { (Option.some(4), 2) }
  assert opt_tup.0.unwrap_or(9) == 9
  // Nested marked payloads: Option[Result[..]] and arrays of them infer
  // their missing sides from each other across the join.
  let nested_res = if true { Option.some(Result.err("x")) } else { Option.some(Result.ok(3)) }
  assert nested_res.unwrap_or(Result.ok(9)).unwrap_or(8) == 8
  let deep = if false { [Option.some(Result.err("x"))] } else { [Option.some(Result.ok(3))] }
  assert deep[0usize].unwrap_or(Result.ok(9)).unwrap_or(8) == 3
  let arr = [Option.none, Option.some(1)]
  assert arr[0usize].unwrap_or(9) == 9 && arr[1usize].unwrap_or(9) == 1
  assert classify(false) == 3 && classify(true) == -1
  // Same-side Result tails: every arm supplies the same side, so merging
  // that side (against an identical provisional missing side) resolves
  // nested marked payloads such as `List.empty()`.
  let ok_empty = if true { Result.ok(List.empty()) } else { Result.ok(List.from([9])) }
  assert ok_empty.unwrap_or(List.from([7])).len() == 0usize
  let err_empty = if false { Result.err(List.empty()) } else { Result.err(List.from(["x"])) }
  assert err_empty.is_err()
  let ok_tup = if true { (Result.ok(List.empty()), 1) } else { (Result.ok(List.from([3])), 2) }
  assert ok_tup.0.unwrap_or(List.empty()).len() == 0usize
  let shape = if false { Option.none } else { Option.some(Shape.circle(r: 3)) }
  match shape.unwrap_or(Shape.empty) {
    .circle(r) { assert r == 3 }
    .empty { assert false }
  }
}
"""))

        cases.run(cases.source("typed_sites", """
struct OptBox { x: Option[Int] }
struct ResBox { r: Result[Int, String] }
fn take_opt(x: Option[Int]) -> Int { x.unwrap_or(-1) }
fn take_res(r: Result[Int, String]) -> Int { r.unwrap_or(7) }
fn opt_none_ret() -> Option[Int] { Option.none }
fn wrap[T](v: T) -> List[T] { [v] }
fn take_g_len[T](xs: List[T]) -> USize { xs.len() }
fn main() {
  assert take_opt(Option.none) == -1 && take_opt(Option.some(3)) == 3
  assert opt_none_ret().unwrap_or(9) == 9
  assert take_res(Result.err("x")) == 7 && take_res(Result.ok(2)) == 2
  let boxed = OptBox(x: Option.none)
  let res_box = ResBox(r: Result.err("x"))
  assert boxed.x.unwrap_or(9) == 9 && res_box.r.unwrap_or(7) == 7
  let wrapped = wrap(3)
  assert wrapped[0usize] == 3
  assert take_g_len.[Int]([1, 2]) == 2usize
}
"""))

        cases.run(cases.source("list_literals", """
use std.rt (heap_live_count)
fn step(inout n: Int) -> Int { n += 1; n }
fn take_list_len(xs: List[Int]) -> USize { xs.len() }
fn list_lit_ret() -> List[Int] { [10, 20] }
fn make_words() -> List[String] { var y: List[String] = ["a"]; y }
fn heap_work() -> Bool {
  var xs = if true { List.empty() } else { make_words() }
  xs.push("hello")
  xs[0usize] == "hello"
}
fn main() {
  assert take_list_len([1, 2, 3]) == 3usize && take_list_len([]) == 0usize
  assert list_lit_ret()[1usize] == 20
  var nested: List[List[Int]] = [[1, 2], [], [3]]
  nested[0usize].push(9)
  nested[1usize].push(8)
  assert nested[0usize][2usize] == 9 && nested[1usize][0usize] == 8
  var rep: List[Int] = [7; 3]
  rep.push(9)
  var matrix: List[List[Int]] = List.empty()
  matrix.push([4, 5])
  assert rep[3usize] == 9 && matrix[0usize][1usize] == 5
  var rs: List[Result[Int, String]] = [Result.ok(1), Result.err("x")]
  assert rs[0usize].unwrap_or(9) == 1 && rs[1usize].unwrap_or(9) == 9
  let wrapped: Option[List[Int]] = Option.some([6])
  assert wrapped.unwrap_or(List.empty()).len() == 1usize
  var log = 0
  var ordered: List[Int] = [step(inout log), step(inout log)]
  assert log == 2 && ordered[0usize] == 1 && ordered[1usize] == 2
  let live = heap_live_count()
  assert heap_work()
  assert heap_live_count() == live
  var bytes: List[U8] = [3]
  assert bytes[0usize] == 3u8
}
"""))

        cases.run(cases.source("marked_move", """
var events: Int = 0
struct Stamp { id: Int }
impl Drop for Stamp {
  fn drop(inout self) io { events = events * 10 + self.id }
}
fn main() io {
  events = 0
  let r = if true { Result.err(Stamp(id: 3)) } else { Result.ok(1) }
  match r {
    .ok(v) { assert v == 1 }
    .err(t) { assert t.id == 3 }
  }
  assert events == 3
  let o = if true { Option.some(Stamp(id: 4)) } else { Option.none }
  match o {
    .some(t) { assert t.id == 4 }
    .none { assert false }
  }
  assert events == 34
}
"""))

        cases.run(cases.source("loop_break_joins", """
fn main() {
  var n = 0
  let x = loop {
    n += 1
    if n == 1 { break Option.none }
    break Option.some(2)
  }
  assert x.unwrap_or(9) == 9
  var m = 0
  let r = loop {
    m += 1
    if m == 1 { break Result.err("x") }
    break Result.ok(3)
  }
  assert r.unwrap_or(7) == 7
}
"""))

        # Same-side breaks repeated three times before the opposite side:
        # every prior break node must be patched, not just the newest.
        # Tuple second components make a stale provisional break type
        # observable (they land at the wrong offset), and Stamp drops
        # pin the drop count on every path.
        cases.run(cases.source("loop_break_same_side", """
var events: Int = 0
struct Stamp { id: Int }
impl Drop for Stamp {
  fn drop(inout self) io { events = events * 10 + self.id }
}
fn pick_opt_tup(n: Int) -> Int {
  let t = loop {
    if n == 1 { break (Option.none, 111) }
    if n == 2 { break (Option.none, 222) }
    if n == 3 { break (Option.none, 333) }
    break (Option.some(7), 444)
  }
  assert t.1 == n * 111
  match t.0 {
    .some(v) { v }
    .none { 0 }
  }
}
fn pick_res_tup(n: Int) -> Int {
  let t = loop {
    if n == 1 { break (Result.err(11), 111) }
    if n == 2 { break (Result.err(22), 222) }
    break (Result.ok("ok-string"), 333)
  }
  assert t.1 == n * 111
  match t.0 {
    .ok(s) { assert s == "ok-string"; 42 }
    .err(e) { assert e == n * 11; -1 }
  }
}
fn pick_opt_stamp(n: Int) io -> Int {
  let x = loop {
    if n == 1 { break Option.none }
    if n == 2 { break Option.none }
    break Option.some(Stamp(id: 7))
  }
  match x {
    .some(t) { assert t.id == 7; 70 }
    .none { 0 }
  }
}
fn pick_res_list(n: Int) -> Int {
  let r = loop {
    if n == 1 { break Result.ok(List.empty()) }
    if n == 2 { break Result.ok(List.empty()) }
    if n == 3 { break Result.ok(List.from([4, 5])) }
    break Result.err("bad-error-string")
  }
  match r {
    .ok(xs) { assert xs.len() == (n == 3 ? 2usize : 0usize); 1 }
    .err(e) { assert e == "bad-error-string"; -1 }
  }
}
fn main() io {
  assert pick_opt_tup(1) == 0 && pick_opt_tup(2) == 0 && pick_opt_tup(3) == 0 && pick_opt_tup(4) == 7
  assert pick_res_tup(1) == -1 && pick_res_tup(2) == -1 && pick_res_tup(3) == 42
  events = 0
  assert pick_opt_stamp(1) == 0 && events == 0
  assert pick_opt_stamp(2) == 0 && events == 0
  assert pick_opt_stamp(3) == 70 && events == 7
  assert pick_res_list(1) == 1 && pick_res_list(2) == 1 && pick_res_list(3) == 1 && pick_res_list(4) == -1
}
"""))

        # Arrays with three or more ambiguous elements before a concrete
        # one: inference must fill every element, in order.
        cases.run(cases.source("array_same_side", """
var events: Int = 0
struct Stamp { id: Int }
impl Drop for Stamp {
  fn drop(inout self) io { events = events * 10 + self.id }
}
fn run_stamp_array() io -> Int {
  let a = [Option.none, Option.none, Option.some(Stamp(id: 9))]
  assert a[0usize].is_none() && a[1usize].is_none() && a[2usize].is_some()
  9
}
fn main() io {
  let a = [Option.none, Option.none, Option.some(1), Option.none]
  assert a[0usize].unwrap_or(9) == 9 && a[1usize].unwrap_or(9) == 9 && a[2usize].unwrap_or(9) == 1 && a[3usize].unwrap_or(9) == 9
  let r = [Result.err("first-error-string"), Result.err("second-error-string"), Result.err("third-error-string"), Result.ok(42)]
  assert r[3usize].unwrap_or(-1) == 42
  match r[0usize] {
    .err(e) { assert e == "first-error-string" }
    .ok(v) { assert v == -999 }
  }
  match r[1usize] {
    .err(e) { assert e == "second-error-string" }
    .ok(v) { assert v == -999 }
  }
  match r[2usize] {
    .err(e) { assert e == "third-error-string" }
    .ok(v) { assert v == -999 }
  }
  let t = [(Option.none, 111), (Option.none, 222), (Option.some(7), 333)]
  assert t[0usize].1 == 111 && t[1usize].1 == 222 && t[2usize].1 == 333 && t[2usize].0.unwrap_or(9) == 7
  let lists = [List.empty(), List.empty(), List.from([1])]
  assert lists[0usize].len() == 0usize && lists[1usize].len() == 0usize && lists[2usize][0usize] == 1
  events = 0
  assert run_stamp_array() == 9 && events == 9
}
"""))

        resource = """
struct Ticket { log: RawPtr, id: U32 }
impl Drop for Ticket {
  fn drop(inout self) {
    unsafe {
      let prev = std.rt.load_u32(self.log, 0usize)
      std.rt.store_u32(self.log, 0usize, prev * 10u32 + self.id)
    }
  }
}
"""
        for name, code, source in [
            # A genuine Unit ok payload must not join an Int ok payload.
            ("genuine_unit", "E0601", """
fn uv() -> Unit {}
fn main() {
  let x = if true { Result.ok(uv()) } else { Result.ok(3) }
  assert x.unwrap_or(7) == 7
}
"""),
            ("diff_err_types", "E0601", """
fn main() {
  let x = if true { Result.err("x") } else { Result.err(3) }
  assert x.unwrap_or(7) == 7
}
"""),
            ("list_elem_mismatch", "E0601", """
fn main() {
  var xs: List[Int] = [1, "s"]
  assert xs.len() == 2usize
}
"""),
            # Same-side Result merge must not invent a payload type: an
            # `Int` ok payload cannot join a nested `List.empty()`.
            ("ok_empty_vs_int", "E0601", """
fn main() {
  let r = if true { Result.ok(List.empty()) } else { Result.ok(9) }
  assert r.is_ok()
}
"""),
            ("list_u8_range", "E0601", """
fn main() {
  var xs: List[U8] = [300]
  assert xs[0usize] == 44u8
}
"""),
            ("ok_bad_fallback", "E0601", """
fn main() {
  let v = Result.ok(1).unwrap_or("x")
  assert v == 1
}
"""),
            # Component-wise merge must not invent a type: a String ok
            # payload cannot join an Int fallback through a tuple.
            ("tuple_both_mismatch", "E0601", """
fn main() {
  let t = if true { (Result.err("x"), 1) } else { (Result.ok("s"), 2) }
  assert t.0.unwrap_or(7) == 7
}
"""),
            # Inference does not flow through an unannotated variable:
            # `r` keeps its provisional Result[Unit, String] type.
            ("var_receiver", "E0601", """
fn main() {
  let r = Result.err("x")
  assert r.unwrap_or(7) == 7
}
"""),
            ("array_payload_conflict", "E0601", """
fn main() {
  let a = [Option.none, Option.some(1), Option.some("s")]
  assert a.len() == 3usize
}
"""),
            # A local named `List` shadows the type: the literal must not
            # be lowered to the shadowed `List.from`.
            ("shadowed_list", "E0601", """
fn take_l(xs: List[Int]) -> USize { xs.len() }
fn main() {
  var List = 3
  assert take_l([1, 2]) == 2usize && List == 3
}
"""),
            ("bare_empty_var", "E0630", """
fn main() {
  let xs = List.empty()
  assert xs.len() == 0usize
}
"""),
            # A bare `List.empty()` must not leak a silent `List[Unit]`
            # through a generic struct field, a closure tail, or a
            # `loop` break value either.
            ("bare_empty_generic_struct", "E0630", """
struct P[T] { xs: List[T] }
fn main() {
  let p = P(xs: List.empty())
  assert p.xs.len() == 0usize
}
"""),
            ("bare_empty_closure", "E0630", """
fn main() {
  let f = fn() { List.empty() }
  assert f().len() == 0usize
}
"""),
            ("bare_empty_loop_break", "E0630", """
fn main() {
  let xs = loop { break List.empty() }
  assert xs.len() == 0usize
}
"""),
            # Repeated bare `List.empty()` breaks/elements must still be
            # rejected, never silently joined into a `List[Unit]`.
            ("both_empty_array", "E0630", """
fn main() {
  let a = [List.empty(), List.empty(), List.empty()]
  assert a.len() == 3usize
}
"""),
            # Each arm fits independently. The three payloads combined
            # exceed even a U32, and must produce a diagnostic in check.
            ("merged_tuple_layout_overflow", "E0601", """
fn pick(n: Int) -> Int {
  let t = if n == 1 {
    (Option.some([[0u64; 16777216]; 15]), Option.none, Option.none)
  } else if n == 2 {
    (Option.none, Option.some([[0u64; 16777216]; 15]), Option.none)
  } else {
    (Option.none, Option.none, Option.some([[0u64; 16777216]; 15]))
  }
  0
}
fn main() { assert pick(1) == 0 }
"""),
            ("both_empty_loop_breaks", "E0630", """
fn main() {
  let xs = loop {
    if true { break List.empty() }
    break List.empty()
  }
  assert xs.len() == 0usize
}
"""),
            ("bare_empty_for", "E0630", """
fn main() {
  for x in List.empty() { assert x == 0 }
}
"""),
            # No silent `List[Unit]`: element-free operations on a bare
            # `List.empty()` still need a type from somewhere.
            ("bare_empty_len", "E0630", """
fn main() {
  assert List.empty().len() == 0usize
}
"""),
            ("bare_empty_len_prop", "E0630", """
fn main() {
  assert List.empty().len == 0usize
}
"""),
            ("bare_empty_index", "E0630", """
fn main() {
  let x = List.empty()[0usize]
  assert x == 0
}
"""),
            ("bare_empty_get", "E0630", """
fn main() {
  assert List.empty().get(0usize).is_none()
}
"""),
            ("both_empty_join", "E0630", """
fn main() {
  let xs = if true { List.empty() } else { List.empty() }
  assert xs.len() == 0usize
}
"""),
            ("listfrom_bare_empty_len", "E0630", """
fn main() {
  assert List.from([List.empty()]).len() == 1usize
}
"""),
            ("none_unwrap_bare_empty_fb", "E0630", """
fn main() {
  let xs = Option.none.unwrap_or(List.empty())
  assert xs.len() == 0usize
}
"""),
            ("io_effect_missing", "E0801", """
use std.io (println)
fn iofb() io -> Int { println("fb"); 7 }
fn noio() -> Int { Result.err("x").unwrap_or(iofb()) }
fn main() io { assert noio() == 7 }
"""),
            # Linear-resource elements cannot be copied into a list
            # literal's `List.from` clone.
            ("list_resource", "E0601", resource + """
fn main() {
  var log = 0u32
  let p = unsafe { std.rt.addr_of(log) }
  var xs: List[Ticket] = [Ticket(log: p, id: 1u32)]
  assert xs.len() == 1usize
}
"""),
        ]:
            cases.reject(name, source, code)
        print("Contextual Option/List/Result inference passed; invalid uses rejected")


if __name__ == "__main__":
    main()
