#!/usr/bin/env python3
"""Contextual inference for numeric widths and Option/List/Result placeholders.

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

        # Module constants run before the function bodies are checked. The
        # unselected arm establishes the width used by a later assignment.
        cases.run(cases.source("folded_joins", """
use std.rt (to_int)
const EARLY: Bool = comptime test_joins()
fn byte(x: U8) -> U8 { x }
fn present(o: Option[U8]) -> Bool {
  if let x = o { x == 0 } else { false }
}
fn test_joins() -> Bool {
  let x = 5
  var pair = if true {
    (Option.none, Result.err("missing"))
  } else {
    let (x, y) = (1u8, 2u8)
    (Option.some(x), Result.ok(y))
  }
  pair.0 = Option.some(128 << 1)
  pair.1 = Result.ok(128 << 1)
  if !present(pair.0) || x != 5 { return false }
  if let z = pair.1 { if z != 0 { return false } } else { return false }
  let absent = Option.[U8].none
  var selected = match absent { .none { Option.none } .some(x) { Option.some(x) } }
  selected = Option.some(128 << 1)
  var branch = if let x = absent { Option.some(x) } else { Option.none }
  branch = Option.some(128 << 1)
  if !present(selected) || !present(branch) { return false }
  var nested = loop {
    let k = loop { break 2 }
    if let x = absent { break Option.some(x) }
    if k == 2 { break Option.none }
  }
  nested = Option.some(128 << 1)
  var guarded = loop {
    match absent {
      .some(x) if (if false { break Option.some(x) } else { false }) {}
      _ { break Option.none }
    }
  }
  guarded = Option.some(128 << 1)
  if !present(nested) || !present(guarded) { return false }
  var table = [Option.none, Option.some(1u8)]
  table[0] = Option.some(128 << 1)
  var q = if true { List.empty() } else { List.from([byte(1), 128 << 1]) }
  q.push(128 << 1)
  var chosen = if true { Option.none } else if false { Option.none } else {
    Option.some(byte(if true { panic("unselected") } else { 1 }))
  }
  chosen = Option.some(128 << 1)
  if !present(table[0]) || !present(chosen) || q[0] != 0 { return false }
  var signed = if true { Option.none } else { Option.some(-1i8) }
  signed = Option.some(64 << 1)
  if let z = signed { to_int(z) == -128 } else { false }
}
fn main() {
  let late = comptime test_joins()
  let inline = comptime {
    var a = if true { Option.none } else { Option.some(1u8) }
    a = Option.some(128 << 1)
    present(a)
  }
  assert EARLY && late && inline && test_joins()
}
"""))

        cases.run(cases.source("folded_widths", """
use std.rt (to_int)
const EARLY: Bool = comptime widths()
fn widths() -> Bool {
  let to_u16 = 7
  var v = if true { 1u8 } else { 5u16 }
  v += 255
  var a = [1u8, 128 << 1, 3u16, 128 << 1]
  a[1] += 256
  let b: [U16; 3] = [1u8, 128 << 1, 3u16]
  let c = if true { List.from([1u8, 128 << 1, 3u16]) } else { List.empty() }
  if to_u16 != 7 || v != 256 || a[1] != 256 || a[3] != 256 { return false }
  if b[1] != 256 || c[1] != 0 { return false }
  var d = [1 + 1, 2u8]
  d[0] = 128 << 1
  let t = (1, 0u8)
  let bytes = [1u8, 0u8]
  let z = Option.some(0u8)
  let s = 64i8
  let wide: Int = s << 1
  let u = (128 << 1) as U8
  let w = (128u8 << 1) as U16
  to_int(d[0]) == 0 && t == (1, 128 << 1) && bytes == [1, 128 << 1] &&
    z == Option.some(128 << 1) && wide == -128 && u == 0 && w == 0
}
fn main() {
  let late = comptime widths()
  assert EARLY && late && widths()
}
"""))

        # Force the same source while collecting layouts, after checking
        # declarations, and at runtime. Only the first break supplies a
        # width to its successors; ordinary if arms are checked separately.
        cases.run(cases.source("ordered_widths", """
use std.rt (to_int)
const EARLY: Int = comptime exercise()
type Required = [U8; EARLY]
comptime fn Width(T: type) -> type { if @size_of(T) > 1 { U8 } else { U16 } }
fn exercise() -> Int {
  let x: Width[U16] = 2
  let y: Width[U8] = 2
  let a = loop {
    if false { break x }
    let inside = loop { if false { break y } break 128 << 1 }
    assert inside == 256
    break (128 << 1) + 1
  }
  let b = loop {
    match true { false { break x } true { break 128 << 1 } }
  }
  let c = if true { 128 << 1 } else { x }
  let d = comptime { if true { 128 << 1 } else { let z: Width[U16] = 2; return z + 1 } }
  let e = comptime { match true { true { (128 << 1, Option.none) } _ { return (1u8, Option.some(1u8)) } } }
  let f = comptime { for i in 0..0u8 { return i } 128 << 1 }
  let g = comptime { comptime if false { return 1u8 } 128 << 1 }
  assert a == 1 && b == 0 && c == 256 && d == 0 && e.0 == 0
  assert e.1 == Option.[U8].none && f == 0 && g == 256
  var xs = List.[Width[U16]]()
  xs.push(128 << 1)
  var ys = List.empty.[Width[U8]]()
  ys.push(128 << 1)
  to_int(a) + to_int(xs[0]) + to_int(ys[0])
}
fn main() {
  let late = comptime exercise()
  assert EARLY == 257 && late == EARLY && exercise() == EARLY
  assert @len_of(Required) == EARLY
}
"""))

        # A flat additive chain can contain more terms than the limit on
        # nested expressions. Its first operand still determines the width
        # of the result, and any exit inside it precedes later exits.
        chain = "+1-1" * 64
        cases.run(cases.source("long_widths", """
use std.rt (to_int)
const EARLY: Int = comptime exercise()
type Required = [U8; EARLY]
fn exercise() -> Int {
  let a = [1u8$chain, 128 << 1, 3u16]
  let b = loop { if false { break 1u8$short } break 128 << 1 }
  let c = comptime { if false { return 1i8$short } 64 << 1 }
  let d = loop { let _ = (if false { break 1u8 } else { 1 })$nested; break 128 << 1 }
  let e = comptime { let _ = (if false { return 1u8 } else { 1 })$nested; 128 << 1 }
  let f = 1u8$chain
  let g: @type_of(f) = 128 << 1
  to_int(a[1]) + to_int(b) + to_int(c) + 128 + to_int(d) + to_int(e) + to_int(g)
}
fn main() {
  let late = comptime exercise()
  assert EARLY == 0 && late == 0 && exercise() == 0
  assert @len_of(Required) == 0
}
""".replace("$chain", chain).replace("$short", "+1-1" * 62).replace("$nested", "+1-1" * 61)))
        for name, expr, message in (("sum", "255 + 1", "overflow"), ("shift", "1 << 8", "range")):
            error = cases.reject("long_trap_" + name, """
const BAD: U16 = comptime {
  let a = [1u8""" + chain + ", " + expr + """, 3u16]
  a[1]
}
fn main() {}
""", "E1302", only=True)
            assert message in error["message"], error

        # Resolve the count while the alias declarations are still
        # unchecked. A projected alias can depend on another alias inside
        # a generic argument. Field names are shared between instantiations
        # but their types can differ. None of the queried functions may run.
        flat = "".join(f"type Flat{i} = Flat{i+1}\n" for i in range(150))
        projected = "".join(f"type Proj{i} = @element_type([Same[Proj{i+1}]; 1])\n" for i in range(48))
        fields = "".join(f'struct Cell{i}[T] {{ x: @element_type([@field_type(Cell{i+1}[T], "x"); 1]) }}\n'
                         for i in range(48))
        cases.run(cases.source("alias_widths", """
use std.rt (to_int)
type Same[T] = T
""" + flat + projected + fields + """
type Flat150 = U8
type Proj48 = I8
struct Cell48[T] { x: T }
fn byte() -> Flat0 { panic("unselected") }
fn small() -> Proj0 { panic("unselected") }
fn cell[T](x: T) -> Cell0[T] { panic("unselected") }
const EARLY: Int = comptime exercise()
type Required = [U8; EARLY]
fn exercise() -> Int {
  let x = loop { if false { break byte() } break 128 << 1 }
  let y = comptime { if false { return small() } 64 << 1 }
  let narrow = loop { if false { break cell(1u8).x } break 128 << 1 }
  let wide: @type_of(cell(1u16).x) = 128 << 1
  assert wide == 256
  to_int(x) + to_int(y) + 128 + to_int(narrow)
}
fn main() {
  let late = comptime exercise()
  assert EARLY == 0 && late == 0 && exercise() == 0
  assert @len_of(Required) == 0
}
"""))

        # An inner break and its enclosing operand contribute to the
        # same result. The first concrete break supplies the width even
        # if the other path was checked first. No operand runs twice.
        cases.run(cases.source("nested_breaks", """
use std.rt (to_int)
type Required = [U8; EARLY]
const EARLY: Int = comptime exercise(false)
comptime fn Same(T: type) -> type { if @size_of(T) > 0 { T } else { U8 } }
fn same[T](x: T) -> Same[T] { panic("unselected") }
fn exercise(flag: Bool) -> Int {
  var n = 0
  let a = loop { break if flag { n++; break -1i8 } else { n++; 64 << 1 } }
  let b = loop { break match flag { false { 128 << 1 } _ { break 2u8 } } }
  let c = loop { break if flag { break (1u8, [1u8; 2]) } else { (128 << 1, [128 << 1; 2]) } }
  let d = loop { break if flag { break Result.ok(1u8) } else { Result.err(true) } }
  let e = loop { break if false { break same(Option.some(1u8)) } else { Option.some(128 << 1) } }
  let f = loop { break if !flag { if false { 1u8 } else { 128 << 1 } } else { break 2u8 } }
  let g = loop { break ((if flag { break (7u8, true) } else { (128 << 1) >> 1 }), false) }
  let h = loop { break [match flag { true { break [3u8; 2] } _ { 128 << 1 } }; 2] }
  let i = loop {
    break (if true { if false { 1u8 } else { 128 << 1 } } else { break same((1u8, [2u16; 3])) },
      [1u8, 128 << 1, 3u16])
  }
  assert n == 1 && @size_of(@type_of(a)) == 1 && @size_of(@type_of(b)) == 1
  assert e == Option.some(0u8) && @type_name(@type_of(d)) == "Result[U8, Bool]"
  assert i.0 == 0 && i.1[1] == 0
  if flag {
    assert a == -1 && b == 2 && c.0 == 1 && c.1[1] == 1 && f == 2
    assert g.0 == 7 && g.1 && h[0] == 3 && h[1] == 3
  } else {
    assert a == -128 && b == 0 && c.0 == 0 && c.1[1] == 0 && f == 0
    assert g.0 == 0 && !g.1 && h[0] == 0 && h[1] == 0
  }
  if let k = d { to_int(k) } else { 7 }
}
fn main() {
  let late = comptime exercise(true)
  assert EARLY == 7 && @len_of(Required) == EARLY && exercise(false) == EARLY
  assert late == 1 && exercise(true) == late
}
"""))
        for name, expr, code in (
                ("bare", "if flag { break } else { 7 }", "E0904"),
                ("kind", "if flag { break true } else { 2i16 }", "E0601"),
                ("size", "if flag { break -1i8 } else { 2i16 }", "E0601"),
                ("range", "if flag { break 1u8 } else { 256 }", "E0601"),
                ("cast", "if flag { break 1u8 } else { 1u8 as Int }", "E0601"),
                ("layout", 'if flag { break 7i8 } else { "text" }', "E0601")):
            cases.reject("break_" + name,
                         "fn f(flag: Bool) { let _ = loop { break " + expr + " } }\n",
                         code, only=True)

        # A previous break supplies the whole collection type. A nested
        # break can constrain a result without changing the arithmetic of
        # a row that already has the required storage type.
        cases.run(cases.source("break_rows", """
use std.rt (to_int)
type Required = [U8; EARLY]
const EARLY: Int = comptime exercise(false)
comptime fn Same(T: type) -> type { if @size_of(T) > 0 { T } else { U8 } }
fn same[T](x: T) -> Same[T] { panic("unselected") }
fn fixed() -> Result[[U16; 3], Unit] { Result.ok([1, 2, 3]) }
fn either() -> Result[[U16; 3], Bool] { Result.ok([1, 2, 3]) }
fn exercise(flag: Bool) -> Int {
  let a = loop {
    if false { break ((if flag { same(either()) } else { Result.ok([1u8, 2u16, 3u16]) }), true) }
    break (Result.ok([1u8, 128 << 1, 3u16]), false)
  }
  let b = loop {
    if false { break Option.some(if flag { same(either()) } else { Result.ok([1u8, 2u16, 3u16]) }) }
    break Option.some(Result.ok([1u8, 255 + 1, 3u16]))
  }
  let c = loop { break if flag { break fixed() } else { Result.ok([1u8, 128 << 1, 3u16]) } }
  let d = loop {
    break match flag {
      false { [Result.ok([1u8, 128 << 1, 3u16]); 1] }
      true { break [same(fixed()); 1] }
    }
  }
  let e = loop {
    break if !flag {
      if flag { break Option.some([1u8; 2]) }
      Option.some([128 << 1; 2])
    } else { Option.some([2u8; 2]) }
  }
  let first = if let x = a.0 { to_int(x[1]) } else { -1 }
  let second = if let result = b {
    if let x = result { to_int(x[1]) } else { -1 }
  } else { -1 }
  let third = if let x = c { to_int(x[1]) } else { -1 }
  let fourth = if let x = d[0] { to_int(x[1]) } else { -1 }
  assert first == 256 && second == 256 && third == 0 && fourth == 0
  assert e == Option.some([0u8; 2])
  first + second + third + fourth
}
fn main() {
  let late = comptime exercise(false)
  assert EARLY == 512 && @len_of(Required) == EARLY && late == EARLY && exercise(false) == late
}
"""))
        for name, expr, message in (("sum", "255 + 1", "overflow"), ("shift", "1 << 8", "range")):
            error = cases.reject("break_field_trap_" + name, """
const BAD: Int = comptime {
  let z = loop { break (if false { break (1u8, true) } else { (""" + expr + """) - 1 }, false) }
  if z.0 == 255 { 1 } else { 0 }
}
fn main() {}
""", "E1302", only=True)
            assert message in error["message"], error
            error = cases.reject("break_trap_" + name, """
fn either() -> Result[[U16; 3], Bool] { Result.ok([1, 2, 3]) }
const BAD: Int = comptime {
  let z = loop { break if false { break either() } else { Result.ok([1u8, """ + expr + """, 3u16]) } }
  if let x = z { if x[1] == 256 { 1 } else { 0 } } else { -1 }
}
fn main() {}
""", "E1302", only=True)
            assert message in error["message"], error

        # An explicit return supplies context to later result positions.
        # An array in an earlier arm has already inferred its element type.
        cases.run(cases.source("return_rows", """
use std.rt (to_int)
type Required = [U8; EARLY]
const EARLY: Int = comptime exercise()
comptime fn Same(T: type) -> type { if @size_of(T) > 0 { T } else { U8 } }
fn same[T](x: T) -> Same[T] { panic("unselected") }
fn row() -> [U16; 3] { [1, 2, 3] }
fn exercise() -> Int {
  let a = comptime { if true { [1u8, 128 << 1, 3u16] } else { return row() } }
  let b = comptime { if false { return row() } else { [1u8, 128 << 1, 3u16] } }
  let c = comptime {
    return match true {
      true { Option.some([1u8, 128 << 1, 3u16]) }
      _ { return same(Option.some(row())) }
    }
  }
  let d = comptime { if false { return (row(), true) } ([1u8, 255 + 1, 3u16], false) }
  let e = comptime {
    return ([1u8, 128 << 1, 3u16], if false { return (row(), true) } else { false })
  }
  let f = comptime { return [1u8, 128 << 1, if false { return row() } else { 3u16 }] }
  let g = comptime { loop { if false { return row() } break [1u8, 128 << 1, 3u16] } }
  let h = comptime { if true { comptime { return [1u8, 128 << 1, 3u16] } } else { return row() } }
  let i = comptime { if false { return row() } loop { break [1u8, 128 << 1, 3u16] } }
  let third = if let x = c { to_int(x[1]) } else { -1 }
  assert a[1] == 0 && b[1] == 256 && third == 0 && d.0[1] == 256
  assert e.0[1] == 0 && !e.1 && f[1] == 0 && g[1] == 0 && h[1] == 0 && i[1] == 256
  to_int(a[1]) + to_int(b[1]) + third + to_int(d.0[1])
}
fn checked(arg: Int) -> Int {
  let a = comptime {
    let dummy: @type_of(arg) = 0
    if dummy == 0 { [1u8, 128 << 1, 3u16] } else { return row() }
  }
  to_int(a[1])
}
fn main() {
  let late = comptime exercise()
  assert EARLY == 512 && @len_of(Required) == EARLY && late == EARLY && exercise() == late
  assert checked(7) == 0
}
"""))
        for name, expr, message in (("sum", "255 + 1", "overflow"), ("shift", "1 << 8", "range")):
            error = cases.reject("return_trap_" + name, """
fn row() -> [U16; 3] { [1, 2, 3] }
const BAD: Int = comptime {
  let z = comptime { return if true { [1u8, """ + expr + """, 3u16] } else { return row() } }
  if z[1] == 256 { 1 } else { 0 }
}
fn main() {}
""", "E1302", only=True)
            assert message in error["message"], error
            error = cases.reject("return_element_trap_" + name, """
fn row() -> [U16; 3] { [1, 2, 3] }
const BAD: Int = comptime {
  let z = comptime { return [1u8, """ + expr + """, if false { return row() } else { 3u16 }] }
  if z[1] == 256 { 1 } else { 0 }
}
fn main() {}
""", "E1302", only=True)
            assert message in error["message"], error

        # A type function may hide a pattern's payload or the element
        # giving the next shift its width. An unselected call must never run.
        cases.run(cases.source("deferred_widths", """
use std.rt (to_int)
type Required = [U8; EARLY]
const EARLY: Int = comptime exercise()
comptime fn Maybe(T: type) -> type { if @size_of(T) == 1 { Option[U8] } else { Option[U16] } }
comptime fn Pair(T: type) -> type { if @size_of(T) == 1 { (U8, U16) } else { (U16, U8) } }
comptime fn Row(T: type) -> type { if @size_of(T) == 1 { [U8; 2] } else { [U16; 2] } }
fn maybe[T](x: T) -> Maybe[T] { panic("operand") }
fn pair[T](x: T) -> Pair[T] { panic("operand") }
fn row[T](x: T) -> Row[T] { panic("operand") }
fn exercise() -> Int {
  let a = comptime { if false { if let x = maybe(1u8) { return x } } 128 << 1 }
  let b = comptime { if false { let (x, y) = pair(1u16); return x } 128 << 1 }
  let c = comptime { if false { for i, x in row(1u8) { return x } } 128 << 1 }
  let d = comptime { if false { match maybe(1u8) { .some(x) { return x } _ {} } } 128 << 1 }
  assert a == 0 && b == 256 && c == 0 && d == 0
  let xs = [(if true { 1u8 } else { row(1u8)[0] }), 128 << 1, 1u16, 128 << 1, 1u32]
  let ys = List.from([(if true { 1u8 } else { List.from(row(1u8))[0] }), 128 << 1, 2u16])
  assert @size_of(@type_of(xs[1])) == 4 && @size_of(@type_of(ys[1])) == 2
  assert xs[1] == 0 && xs[3] == 256 && ys[1] == 0
  to_int(b) + to_int(xs[3]) + to_int(ys[1])
}
fn main() {
  let late = comptime exercise()
  assert EARLY == 512 && late == EARLY && exercise() == EARLY && @len_of(Required) == EARLY
}
"""))

        # An element can supply a width before its final storage type
        # is known. When that element is a row, its type applies to
        # every entry in the next row, including the arms of a branch.
        cases.run(cases.source("nested_widths", """
use std.rt (to_int)
type Required = [U8; EARLY]
const EARLY: Int = comptime exercise()
comptime fn Same(T: type) -> type { if @size_of(T) != 0 { T } else { U8 } }
fn same[T](x: T) -> Same[T] { panic("unselected") }
fn exercise() -> Int {
  let a = [(if true { 1u8 } else { same(1u8) }),
           (if true { 128 << 1 } else { 2u16 }), 3u32]
  let b = [(if true { 1u8 } else { same(1u8) }),
           (if true { 128 << 1 } else { 2u16 }) + (if true { 128 << 1 } else { 2u16 }), 3u32]
  let c = if true { loop { if false { break same(1u8) } break 128 << 1 } } else { 2u16 }
  let d = if true { 1 + 128u8 << 1 } else { 2u16 }
  assert a[1] == 0 && b[1] == 256 && c == 0 && d == 2
  let pairs = [(if true { (1u8, true) } else { same((1u8, true)) }), (128 << 1, false)]
  let rows = [(if true { [1u8, 128 << 1, 2u16] } else { same([1u8, 2u16, 3u16]) }),
              [1u8, 128 << 1, 2u16], [1u8, (if true { 255 + 1 } else { 2u16 }), 3u16]]
  let lists = [(if false { same(List.from([1u8])) } else { List.from([1u8]) }),
               List.from([(if true { 128 << 1 } else { 2u8 })])]
  assert rows[0][1] == 0 && rows[1][1] == 256 && rows[2][1] == 256
  assert pairs[1].0 == 0 && lists[1][0] == 0
  to_int(b[1]) + to_int(rows[2][1]) + to_int(d)
}
fn main() {
  let late = comptime exercise()
  assert EARLY == 514 && @len_of(Required) == EARLY && late == EARLY && exercise() == late
}
"""))

        # Result.ok's missing error side stays provisional across a join
        # with the same Unit payload. A binding or a complete middle row
        # fixes the type for subsequent rows. The unused calls must not run.
        cases.run(cases.source("partial_rows", """
use std.rt (to_int)
type Required = [U8; EARLY]
const EARLY: Int = comptime exercise()
comptime fn Same(T: type) -> type { if @size_of(T) > 0 { T } else { U8 } }
fn same[T](x: T) -> Same[T] { panic("unselected") }
fn fixed() -> Result[[U16; 3], Unit] { Result.ok([1, 2, 3]) }
fn exercise() -> Int {
  let nested = [((if true { Result.ok([1u8, 2u16, 3u16]) } else { same(fixed()) }), true),
                (Result.ok([1u8, 128 << 1, 3u16]), false)]
  let sibling = [([1u8, 2u16, 3u16], Option.some(if false { same(fixed()) }
                                                  else { Result.ok([1u8, 2u16, 3u16]) })),
                 ([1u8, 128 << 1, 3u16], Option.some(Result.ok([1u8, 2u16, 3u16])))]
  let rows = [(if true { Result.ok([1u8, 2u16, 3u16]) }
               else { same(Result.ok([1u8, 2u16, 3u16])) }),
              Result.ok([1u8, 128 << 1, 3u16]), fixed(), Result.ok([1u8, 255 + 1, 3u16])]
  let unit = [(if true { Result.ok([1u8, 2u16, 3u16]) } else { same(fixed()) }),
              Result.ok([1u8, 128 << 1, 3u16])]
  let bound = Result.ok([1u8, 2u16, 3u16])
  let complete = [(if true { bound } else { same(bound) }),
                  Result.ok([1u8, 1 << 8, 3u16])]
  let a = if let x = rows[1] { to_int(x[1]) } else { -1 }
  let b = if let x = rows[3] { to_int(x[1]) } else { -1 }
  let c = if let x = unit[1] { to_int(x[1]) } else { -1 }
  let d = if let x = complete[1] { to_int(x[1]) } else { -1 }
  let e = if let x = nested[1].0 { to_int(x[1]) } else { -1 }
  assert a == 0 && b == 256 && c == 0 && d == 256
  assert e == 0 && sibling[1].0[1] == 0
  a + b + c + d
}
fn main() {
  let late = comptime exercise()
  assert EARLY == 512 && @len_of(Required) == EARLY && late == EARLY && exercise() == late
}
"""))
        for name, expr, message in (("sum", "255 + 1", "overflow"), ("shift", "1 << 8", "range")):
            error = cases.reject("partial_trap_" + name, """
comptime fn Same(T: type) -> type { if @size_of(T) > 0 { T } else { U8 } }
fn same[T](x: T) -> Same[T] { panic("unselected") }
const BAD: Int = comptime {
  let rows = [(if false { same(Result.ok([1u8, 2u16, 3u16])) }
               else { Result.ok([1u8, 2u16, 3u16]) }),
              Result.ok([1u8, """ + expr + """, 3u16])]
  if let x = rows[1] { if x[1] == 256 { 1 } else { 0 } } else { -1 }
}
fn main() {}
""", "E1302", only=True)
            assert message in error["message"], error

        # Generic inference can revisit the same argument after lowering
        # conversions. A source call still resolves to the user's function.
        cases.run(cases.source("generic_widening", """
fn to_u16(x: U8) -> U16 { 77 }
fn to_u32(x: String) -> String { x }
fn id[T](v: T) -> T { v }
fn read[T](ref v: T) -> T { v }
struct Ops {}
impl Ops { fn keep[T](v: T) -> T { v } }
fn step(inout count: Int) -> U8 { count += 1; 128 }
fn widen(ref x: U8) -> U16 { id(x as U16) }
fn main() {
  var calls = 0
  let x = id(id((128 << 1) as U8))
  let y = read([1u8, (if true { step(inout calls) << 1 } else { 2u16 }), 3u32])
  let z = Ops.keep([1u8, 128 << 1, 2u16, 128 << 1, 3u32])
  assert x == 0 && @size_of(@type_of(x)) == 1
  assert y[1] == 0 && calls == 1 && z[1] == 0 && z[3] == 256
  assert id(1u8 as U16) == 1 && id(1u8 as U32) == 1
  assert id(id(((128 << 1) as U8) as U16)) == 0
  assert id(if true { 1u8 } else { 3u16 }) == 1 && widen(3u8) == 3
  assert to_u16(1) == 77 && to_u32("ok") == "ok"
}
"""))
        for name, expr, panic in (("sum", "255 + 1", "integer overflow"),
                                  ("shift", "1 << 8", "shift out of range")):
            cases.run(cases.source("generic_trap_" + name, """
use std.rt (to_u16)
fn id[T](v: T) -> T { v }
fn main() {
  let xs = id([1u8, """ + expr + """, 2u16])
  assert xs[1] == 256
}
"""), panic=panic)
        cases.reject("generic_cast_place", """
fn write[T](inout v: T, x: T) { v = x }
fn main() { var a = 1u8; write(inout (a as U8), 2u8) }
""", "E0660")
        cases.reject("generic_cast_alias", """
fn mix[T](v: T, inout x: U8, ref y: U8) { x = y }
fn main() { var a = 1u8; mix(1u8 as U16, inout a, a) }
""", "E1040")
        # Borrowing a cast borrows a temporary. Check both a later argument
        # and a callee writing the source, with a real borrow as a control.
        cases.run(cases.source("borrow_cast", """
fn read(ref old: U8, ignored: U8) -> U8 { old }
fn change(inout value: U8) -> U8 { value = 91; value }
fn next_index(inout calls: Int) -> USize { calls += 1; 0usize }
fn replace[T](ref old: T, inout slot: T, value: T) -> T {
  slot = value
  old
}
fn checked(arg: Int) -> U8 {
  comptime {
    var calls: @type_of(arg) = 0
    var xs = List.from([17u8])
    let first = read(ref (xs[next_index(inout calls)] as U8), change(inout xs[0]))
    assert calls == 1 && xs[0] == 91
    first
  }
}
fn main() {
  var a = 17u8
  assert read(a as U8, change(inout a)) == 17 && a == 91
  a = 17
  assert read(a, change(inout a)) == 91
  var calls = 0
  var xs = List.from([17u8])
  assert read(ref (xs[next_index(inout calls)] as U8), change(inout xs[0])) == 17
  assert calls == 1 && xs[0] == 91 && checked(1) == 17
  var pair = (-8i8, 2.5f32)
  assert replace(pair.0 as I8, inout pair.0, 3i8) == -8i8 && pair.0 == 3i8
  assert replace(pair.1 as F32, inout pair.1, 4.5f32) == 2.5f32 && pair.1 == 4.5f32
}
"""))
        cases.run(cases.source("borrow_packed_cast", """
@repr(C, packed)
struct Packet { tag: U8, size: U32 }
fn read[T](ref x: T) -> T { x }
fn main() {
  let packet = Packet(tag: 0, size: 123)
  assert read(packet.size as U32) == 123
  assert @type_name(@type_of(read(panic("unevaluated") as U8))) == "U8"
}
"""))
        cases.reject("address_of_cast", """
use std.rt (addr_of)
fn f(x: U8) unsafe -> RawPtr { addr_of(x as U8) }
""", "E0601")
        cases.run(cases.source("cast_diverging_call", """
fn stop() -> Never { panic("cast-stop") }
fn id[T](x: T) -> T { x }
fn main() {
  assert @type_name(@type_of(id(id(stop() as U8)))) == "U8"
  let got = stop() as I8
  assert got == 1i8
}
"""), panic="cast-stop")
        cases.reject("nested_fold_overflow", """
const VALUE: U16 = comptime { if true { if true { 255 + 1 } else { 1u8 } } else { 2u16 } }
fn main() {}
""", "E1302")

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
