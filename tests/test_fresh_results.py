#!/usr/bin/env python3
"""SWT-050 / SWT-073: fresh fixed aggregates are built at their destination.

Eligible returns (drop-free scalar array/tuple/struct literals, repeats
and direct calls; SWT-073 adds nested drop-free aggregate literals)
skip the temporary-plus-copy lowering on both native targets.
Everything else -- calls in elements at any depth, aggregate
identifiers, borrows and ``inout`` reads, drop types, enums,
aggregate repeats, odd-sized repeats, ``fails``/``ensures`` returns --
keeps the ordinary lowering, and the asm checks below assert that
negative controls still copy in release. Every program runs under
--no-opt and --release on x86-64 and AArch64 (and wasm32 where a runner
exists) through sweat_cases.Cases, which is the no-opt equivalence
check. The asm checks count bulk-copy instructions to prove the copied
bytes are gone (and still present for the negative controls).
"""
import argparse
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
from sweat_cases import Cases

CORE = """
use std.io (println)
struct Quad { a: Int, b: Int, c: Int, d: Int }
@inline(never)
fn make(cond: Bool, base: Int) -> [Int; 8] {
  if cond {
    return [base, base + 1, base + 2, base + 3, base + 4, base + 5, base + 6, base + 7]
  }
  return [9; 8]
}
@inline(never)
fn tailish(cond: Bool, base: Int) -> [Int; 8] {
  return if cond { [base, base, base, base, base, base, base, base] } else { [1; 8] }
}
fn wrap(cond: Bool, base: Int) -> [Int; 8] {
  return make(cond, base)
}
@inline(never)
fn quad(base: Int) -> Quad {
  return Quad(a: base, b: base + 1, c: base + 2, d: base + 3)
}
@inline(never)
fn triple(base: Int) -> (Int, Int, Int) {
  return (base, base * 2, base * 3)
}
@inline(never)
fn reversed_local() -> [Int; 8] {
  let b = [1, 2, 3, 4, 5, 6, 7, 8]
  return [b[7], b[6], b[5], b[4], b[3], b[2], b[1], b[0]]
}
fn reversed(a: [Int; 8]) -> [Int; 8] {
  return [a[7], a[6], a[5], a[4], a[3], a[2], a[1], a[0]]
}
fn sum8(a: [Int; 8]) -> Int {
  var s = 0
  for i in 0usize..8usize { s += a[i] }
  s
}
fn main() io {
  println("${sum8(make(true, 10))}")
  println("${sum8(make(false, 10))}")
  println("${sum8(wrap(true, 20))}")
  println("${sum8(tailish(true, 3))}")
  println("${sum8(tailish(false, 3))}")
  let q = quad(10)
  println("${q.a + q.b + q.c + q.d}")
  let t = triple(5)
  println("${t.0 + t.1 + t.2}")
  println("${sum8(reversed_local())}")
  println("${reversed([0, 1, 2, 3, 4, 5, 6, 7])[0]}")
}
"""
CORE_OUT = "$108\n$72\n$188\n$24\n$8\n$46\n$30\n$36\n$7\n"

DROPS_ORDER = """
use std.io (println)
var log: Int = 0
struct Lease { id: Int }
impl Drop for Lease {
  fn drop(inout self) { log = log * 10 + self.id }
}
fn bump() -> Int {
  log += 100
  log / 100
}
@inline(never)
fn with_local(cond: Bool) -> [Int; 8] {
  let _lease = Lease(id: 7)
  if cond {
    return [1, 2, 3, 4, 5, 6, 7, 8]
  }
  return [8, 7, 6, 5, 4, 3, 2, 1]
}
fn next(inout c: Int) -> Int { c += 1; c }
fn call_order() -> [Int; 4] {
  var n = 0
  [next(inout n), next(inout n), next(inout n), next(inout n)]
}
fn main() io {
  let a = with_local(true)
  println("${a[0] + a[7]} ${log}")
  let b = with_local(false)
  println("${b[0] + b[7]} ${log}")
  let leases = [Lease(id: 1), Lease(id: 2), Lease(id: 3)]
  println("${leases[0].id + leases[1].id + leases[2].id} ${log}")
  let o = call_order()
  println("${o[0]}${o[1]}${o[2]}${o[3]}")
  let _ = bump()
  println("${log}")
}
"""
DROPS_ORDER_OUT = "$9 $7\n$9 $77\n$6 $77\n$1$2$3$4\n$177\n"

ALIASING = """
use std.io (println)
fn read_buf(inout buf: [Int; 8]) -> [Int; 8] {
  buf[0] = 99
  return [buf[0], buf[1], buf[2], buf[3], buf[4], buf[5], buf[6], buf[7]]
}
fn sum8(a: [Int; 8]) -> Int {
  var s = 0
  for i in 0usize..8usize { s += a[i] }
  s
}
fn main() io {
  var v = [0, 1, 2, 3, 4, 5, 6, 7]
  let r = read_buf(inout v)
  println("${r[0]} ${sum8(r)} ${v[0]} ${sum8(v)}")
  v = [r[7], r[6], r[5], r[4], r[3], r[2], r[1], r[0]]
  println("${sum8(v)} ${v[0]}")
}
"""
ALIASING_OUT = "$99 $127 $99 $127\n$127 $7\n"

TRAP = """
use std.io (println)
@inline(never)
fn trap_at(a: [Int; 8], i: USize) -> [Int; 8] {
  return [a[0], a[i], a[2], a[3], a[4], a[5], a[6], a[7]]
}
fn main() io {
  println("before")
  let r = trap_at([1, 2, 3, 4, 5, 6, 7, 8], 9usize)
  println("${r[0]}")
}
"""

FAILS_ENSURES = """
use std.io (println)
error Stop
fn may_fail(cond: Bool) fails Stop -> [Int; 8] {
  if cond { fail Stop }
  return [1, 2, 3, 4, 5, 6, 7, 8]
}
@inline(never)
fn ensured(base: Int) -> [Int; 8] {
  ensures result[0] == base
  return [base, base + 1, base + 2, base + 3, base + 4, base + 5, base + 6, base + 7]
}
fn sum8(a: [Int; 8]) -> Int {
  var s = 0
  for i in 0usize..8usize { s += a[i] }
  s
}
fn main() io {
  let good = may_fail(false) else { panic("unexpected failure") }
  println("${sum8(good)}")
  match may_fail(true) {
    .ok(_) { println("bad") }
    .err(_) { println("err") }
  }
  println("${sum8(ensured(10))}")
}
"""
FAILS_ENSURES_OUT = "$36\nerr\n$108\n"

NESTED_CORE = """
use std.io (println)
use std.rt (to_int)
struct Point { x: Int, y: Int }
struct Size { w: Int, h: Int }
struct Rect { origin: Point, size: Size, tag: Int }
struct Header { seq: Int, kind: Int, len: Int }
struct Packet { header: Header, word0: Int, word1: Int }
struct Row { tag: Int, cells: [Int; 4] }
struct Mid { a: Int, b: Int }
struct Inner { mid: Mid, c: Int }
struct Outer { inner: Inner, d: Int, e: Int }
struct FPoint { x: F64, y: F64 }
struct FRect { origin: FPoint, scale: F64, tag: Int }
struct Misc { flag: Bool, small: U8, ratio: F32, count: Int }
struct OuterMisc { misc: Misc, tail: U64 }
struct ShortInner { ok: Bool, v: Int }
struct ShortOuter { inner: ShortInner, tail: Int, extra: Int }
@inline(never)
fn make_rect(base: Int) -> Rect {
  return Rect(origin: Point(x: base, y: base + 1), size: Size(w: base + 2, h: base + 3), tag: base + 4)
}
@inline(never)
fn make_rect_shuffled(base: Int) -> Rect {
  return Rect(tag: base + 40, size: Size(h: base + 3, w: base + 2), origin: Point(y: base + 1, x: base))
}
@inline(never)
fn make_rect_if(cond: Bool, base: Int) -> Rect {
  return if cond {
    Rect(origin: Point(x: base, y: base + 1), size: Size(w: base + 2, h: base + 3), tag: base + 4)
  } else {
    Rect(origin: Point(x: 1, y: 2), size: Size(w: 3, h: 4), tag: 5)
  }
}
@inline(never)
fn make_packet(seq: Int) -> Packet {
  return Packet(header: Header(seq: seq, kind: seq + 100, len: seq + 200), word0: seq + 300, word1: seq + 400)
}
@inline(never)
fn make_row(base: Int) -> Row {
  return Row(tag: base + 9, cells: [base; 4])
}
@inline(never)
fn make_row_zero(base: Int) -> Row {
  return Row(tag: base + 9, cells: [0; 4])
}
@inline(never)
fn make_points(base: Int) -> [Point; 3] {
  return [Point(x: base, y: base + 1), Point(x: base + 2, y: base + 3), Point(x: base + 4, y: base + 5)]
}
@inline(never)
fn make_pair(base: Int) -> ((Int, Int, Int), (Int, Int)) {
  return ((base, base + 1, base + 2), (base + 3, base + 4))
}
@inline(never)
fn make_grid(base: Int) -> [[Int; 4]; 2] {
  return [[base, base + 1, base + 2, base + 3], [base + 4, base + 5, base + 6, base + 7]]
}
@inline(never)
fn make_outer(base: Int) -> Outer {
  return Outer(inner: Inner(mid: Mid(a: base, b: base + 1), c: base + 2), d: base + 3, e: base + 4)
}
@inline(never)
fn make_mixed(base: Int) -> (Point, (Int, Size)) {
  return (Point(x: base, y: base + 1), (base + 2, Size(w: base + 3, h: base + 4)))
}
@inline(never)
fn make_frect(base: F64) -> FRect {
  return FRect(origin: FPoint(x: base, y: base * 2.0), scale: base + 0.5, tag: 7)
}
@inline(never)
fn make_misc() -> OuterMisc {
  return OuterMisc(misc: Misc(flag: true, small: 7u8, ratio: 0.5f32, count: 42), tail: 9u64)
}
@inline(never)
fn make_short(cond: Bool, base: Int) -> ShortOuter {
  return ShortOuter(inner: ShortInner(ok: cond && (100 / (base - 10) > 1), v: base), tail: base + 1, extra: base + 2)
}
@inline(never)
fn rect_from_local() -> Rect {
  let a = [0, 1, 2, 3, 4, 5, 6, 7]
  return Rect(origin: Point(x: a[7], y: a[0]), size: Size(w: a[1], h: a[2]), tag: a[3])
}
fn main() io {
  let r = make_rect(10)
  println("${r.origin.x + r.origin.y + r.size.w + r.size.h + r.tag}")
  let rs = make_rect_shuffled(10)
  println("${rs.origin.x + rs.origin.y + rs.size.w + rs.size.h + rs.tag}")
  let ri = make_rect_if(true, 10)
  println("${ri.origin.x + ri.origin.y + ri.size.w + ri.size.h + ri.tag}")
  let rf = make_rect_if(false, 10)
  println("${rf.origin.x + rf.origin.y + rf.size.w + rf.size.h + rf.tag}")
  let p = make_packet(5)
  println("${p.header.seq + p.header.kind + p.header.len + p.word0 + p.word1}")
  let row = make_row(20)
  println("${row.tag + row.cells[0] + row.cells[1] + row.cells[2] + row.cells[3]}")
  let rowz = make_row_zero(20)
  println("${rowz.tag + rowz.cells[0] + rowz.cells[3]}")
  let pts = make_points(30)
  println("${pts[0].x + pts[0].y + pts[1].x + pts[1].y + pts[2].x + pts[2].y}")
  let pr = make_pair(40)
  println("${pr.0.0 + pr.0.1 + pr.0.2 + pr.1.0 + pr.1.1}")
  let g = make_grid(50)
  println("${g[0][0] + g[0][3] + g[1][0] + g[1][3]}")
  let o = make_outer(60)
  println("${o.inner.mid.a + o.inner.mid.b + o.inner.c + o.d + o.e}")
  let m = make_mixed(70)
  println("${m.0.x + m.0.y + m.1.0 + m.1.1.w + m.1.1.h}")
  let ro = rect_from_local()
  println("${ro.origin.x + ro.origin.y + ro.size.w + ro.size.h + ro.tag}")
  let fr = make_frect(1.5)
  println("${fr.origin.x} ${fr.origin.y} ${fr.scale} ${fr.tag}")
  let om = make_misc()
  println("${om.misc.flag} ${to_int(om.misc.small)} ${om.misc.count} ${om.misc.ratio} ${to_int(om.tail)}")
  let sc1 = make_short(false, 10)
  println("${sc1.inner.ok} ${sc1.inner.v + sc1.tail + sc1.extra}")
  let sc2 = make_short(true, 20)
  println("${sc2.inner.ok} ${sc2.inner.v + sc2.tail + sc2.extra}")
}
"""
NESTED_CORE_OUT = "$60\n$96\n$60\n$15\n$1025\n$109\n$29\n$195\n$210\n$214\n$310\n$360\n$13\n$1.500000 $3.000000 $2.000000 $7\n$true $7 $42 $0.500000 $9\n$false $33\n$true $63\n"

NESTED_ALIASING = """
use std.io (println)
struct Point { x: Int, y: Int }
struct Size { w: Int, h: Int }
struct Rect { origin: Point, size: Size, tag: Int }
fn read_grid(inout buf: [[Int; 4]; 2]) -> [[Int; 4]; 2] {
  buf[0][0] = 99
  buf[1][3] = 88
  return [[buf[0][0], buf[0][1], buf[0][2], buf[0][3]], [buf[1][0], buf[1][1], buf[1][2], buf[1][3]]]
}
fn read_flat(inout buf: [Int; 8]) -> Rect {
  buf[0] = 77
  return Rect(origin: Point(x: buf[0], y: buf[1]), size: Size(w: buf[2], h: buf[3]), tag: buf[7])
}
fn bump_rect(inout r: Rect) -> Rect {
  r.origin.x = 99
  r.tag = 55
  return Rect(origin: Point(x: r.origin.x, y: r.origin.y), size: Size(w: r.size.w, h: r.size.h), tag: r.tag)
}
@inline(never)
fn with_local_inner(base: Int) -> Rect {
  let o = Point(x: base, y: base + 1)
  return Rect(origin: o, size: Size(w: base + 2, h: base + 3), tag: base + 4)
}
@inline(never)
fn read_ref(ref buf: [Int; 8]) -> Rect {
  return Rect(origin: Point(x: buf[0], y: buf[1]), size: Size(w: buf[2], h: buf[3]), tag: buf[7])
}
fn sum_grid(g: [[Int; 4]; 2]) -> Int {
  var s = 0
  for row in g { for v in row { s += v } }
  s
}
fn main() io {
  var g = [[1, 2, 3, 4], [5, 6, 7, 8]]
  let r = read_grid(inout g)
  println("${r[0][0]} ${r[1][3]} ${sum_grid(r)} ${g[0][0]} ${g[1][3]} ${sum_grid(g)}")
  var v = [0, 1, 2, 3, 4, 5, 6, 7]
  let rect = read_flat(inout v)
  println("${rect.origin.x} ${rect.origin.y} ${rect.size.w} ${rect.size.h} ${rect.tag} ${v[0]}")
  var rr = Rect(origin: Point(x: 1, y: 2), size: Size(w: 3, h: 4), tag: 5)
  let rr2 = bump_rect(inout rr)
  println("${rr2.origin.x} ${rr2.tag} ${rr.origin.x} ${rr.tag}")
  let v2 = [10, 11, 12, 13, 14, 15, 16, 17]
  let rref = read_ref(ref v2)
  println("${rref.origin.x} ${rref.origin.y} ${rref.size.w} ${rref.tag}")
  let wl = with_local_inner(10)
  println("${wl.origin.x + wl.origin.y + wl.size.w + wl.size.h + wl.tag}")
}
"""
NESTED_ALIASING_OUT = "$99 $88 $214 $99 $88 $214\n$77 $1 $2 $3 $7 $77\n$99 $55 $99 $55\n$10 $11 $12 $17\n$60\n"

NESTED_DROPS_ORDER = """
use std.io (println)
var log: Int = 0
struct Point { x: Int, y: Int }
struct Size { w: Int, h: Int }
struct Rect { origin: Point, size: Size, tag: Int }
struct Header { seq: Int, kind: Int, len: Int }
struct Packet { header: Header, word0: Int, word1: Int }
struct Lease { id: Int }
impl Drop for Lease {
  fn drop(inout self) { log = log * 10 + self.id }
}
struct Named { point: Point, lease: Lease }
@inline(never)
fn with_local(cond: Bool) -> Rect {
  let _lease = Lease(id: 7)
  if cond {
    return Rect(origin: Point(x: 1, y: 2), size: Size(w: 3, h: 4), tag: 8)
  }
  return Rect(origin: Point(x: 8, y: 7), size: Size(w: 6, h: 5), tag: 9)
}
fn next(inout c: Int) -> Int { c += 1; c }
@inline(never)
fn call_order_nested() -> Packet {
  var n = 0
  return Packet(header: Header(seq: next(inout n), kind: next(inout n), len: next(inout n)), word0: next(inout n), word1: next(inout n))
}
@inline(never)
fn make_named(base: Int) -> Named {
  return Named(point: Point(x: base, y: base + 1), lease: Lease(id: 3))
}
fn consume_named() -> Int {
  let named = make_named(10)
  return named.point.x + named.point.y + named.lease.id
}
fn main() io {
  let a = with_local(true)
  println("${a.origin.x + a.tag} ${log}")
  let b = with_local(false)
  println("${b.origin.x + b.tag} ${log}")
  let o = call_order_nested()
  println("${o.header.seq}${o.header.kind}${o.header.len}${o.word0}${o.word1}")
  let named = make_named(10)
  println("${named.point.x + named.point.y + named.lease.id} ${log}")
  println("${consume_named()} ${log}")
}
"""
NESTED_DROPS_ORDER_OUT = "$9 $7\n$17 $77\n$1$2$3$4$5\n$24 $77\n$24 $773\n"

NESTED_TRAP_INDEX = """
use std.io (println)
struct Point { x: Int, y: Int }
struct Size { w: Int, h: Int }
struct Rect { origin: Point, size: Size, tag: Int }
@inline(never)
fn trap_at(i: USize) -> Rect {
  let a = [1, 2, 3, 4, 5, 6, 7, 8]
  return Rect(origin: Point(x: a[0], y: a[1]), size: Size(w: a[i], h: a[3]), tag: a[4])
}
fn main() io {
  println("before")
  let r = trap_at(9usize)
  println("${r.origin.x}")
}
"""

NESTED_TRAP_DIV_FIRST = """
use std.io (println)
struct Point { x: Int, y: Int }
struct Size { w: Int, h: Int }
struct Rect { origin: Point, size: Size, tag: Int }
@inline(never)
fn trap_at(i: USize, base: Int) -> Rect {
  let a = [1, 2, 3, 4, 5, 6, 7, 8]
  return Rect(origin: Point(x: 100 / (base - 10), y: a[1]), size: Size(w: a[i], h: a[3]), tag: a[4])
}
fn main() io {
  println("before")
  let r = trap_at(9usize, 10)
  println("${r.origin.x}")
}
"""

NESTED_TRAP_INDEX_FIRST = """
use std.io (println)
struct Point { x: Int, y: Int }
struct Size { w: Int, h: Int }
struct Rect { origin: Point, size: Size, tag: Int }
@inline(never)
fn trap_at(i: USize, base: Int) -> Rect {
  let a = [1, 2, 3, 4, 5, 6, 7, 8]
  return Rect(origin: Point(x: a[i], y: a[1]), size: Size(w: 100 / (base - 10), h: a[3]), tag: a[4])
}
fn main() io {
  println("before")
  let r = trap_at(9usize, 10)
  println("${r.origin.x}")
}
"""

NESTED_TRAP_OVERFLOW = """
use std.io (println)
struct Point { x: Int, y: Int }
struct Size { w: Int, h: Int }
struct Rect { origin: Point, size: Size, tag: Int }
@inline(never)
fn make_overflow(base: Int) -> Rect {
  return Rect(origin: Point(x: base + 1, y: base), size: Size(w: base, h: base), tag: base)
}
fn main() io {
  println("before")
  let r = make_overflow(Int.max)
  println("${r.origin.x}")
}
"""

NESTED_FAILS_ENSURES = """
use std.io (println)
struct Point { x: Int, y: Int }
struct Size { w: Int, h: Int }
struct Rect { origin: Point, size: Size, tag: Int }
error Stop
fn may_fail(cond: Bool) fails Stop -> Rect {
  if cond { fail Stop }
  return Rect(origin: Point(x: 1, y: 2), size: Size(w: 3, h: 4), tag: 5)
}
@inline(never)
fn ensured(base: Int) -> Rect {
  ensures result.origin.x == base
  ensures result.tag == base + 4
  return Rect(origin: Point(x: base, y: base + 1), size: Size(w: base + 2, h: base + 3), tag: base + 4)
}
fn main() io {
  let good = may_fail(false) else { panic("unexpected failure") }
  println("${good.origin.x + good.origin.y + good.size.w + good.size.h + good.tag}")
  match may_fail(true) {
    .ok(_) { println("bad") }
    .err(_) { println("err") }
  }
  let e = ensured(10)
  println("${e.origin.x + e.origin.y + e.size.w + e.size.h + e.tag}")
}
"""
NESTED_FAILS_ENSURES_OUT = "$15\nerr\n$60\n"

NESTED_NEGATIVE = """
use std.io (println)
use std.rt (to_int)
struct Point { x: Int, y: Int }
enum Choice {
  none
  some(Int)
}
struct WithEnum { choice: Choice, a: Int, b: Int }
struct Odd { tag: Int, cells: [U8; 3], tail: Int }
struct Labelled { point: Point, name: String }
@inline(never)
fn make_rep_points() -> [Point; 3] {
  return [Point(x: 1, y: 2); 3]
}
@inline(never)
fn with_enum(base: Int) -> WithEnum {
  return WithEnum(choice: Choice.some(base), a: base + 1, b: base + 2)
}
@inline(never)
fn with_odd(base: Int) -> Odd {
  return Odd(tag: base, cells: [7u8; 3], tail: base + 1)
}
@inline(never)
fn with_label(base: Int) -> Labelled {
  return Labelled(point: Point(x: base, y: base + 1), name: "abc")
}
fn choice_val(c: Choice) -> Int {
  match c {
    .none { 0 }
    .some(v) { v }
  }
}
fn main() io {
  let pts = make_rep_points()
  println("${pts[0].x + pts[2].y}")
  let e = with_enum(10)
  println("${choice_val(e.choice) + e.a + e.b}")
  let o = with_odd(20)
  println("${o.tag + o.tail + to_int(o.cells[0]) + to_int(o.cells[2])}")
  let l = with_label(30)
  println("${l.point.x + l.point.y}")
}
"""
NESTED_NEGATIVE_OUT = "$3\n$33\n$55\n$61\n"


def asm_text(compiler, source, fn_name, flags, target=None):
    cmd = [compiler, "asm", source, "--fn", fn_name, *flags]
    if target:
        cmd += ["--target", target]
    p = subprocess.run(cmd, text=True, capture_output=True, timeout=120)
    assert p.returncode == 0, (fn_name, flags, target, p)
    return p.stdout + p.stderr


def copied_bytes_x64(text):
    # One 16-byte movdqu store to the sret destination per chunk.
    return 16 * text.count("movdqu XMMWORD PTR [rdi")


def copied_bytes_a64(text):
    # One 16-byte ldp/stp pair through the copy registers per chunk.
    return 16 * text.count("stp\tx11, x16, [x10")


def asm_checks(compiler, source):
    eligible = ["make", "tailish", "wrap", "quad", "triple", "reversed_local"]
    for fn_name in eligible:
        rel_x = asm_text(compiler, source, fn_name, ("--release",))
        assert copied_bytes_x64(rel_x) == 0, (fn_name, "x86-64 release still copies")
        rel_a = asm_text(compiler, source, fn_name, ("--release",), "aarch64-linux")
        assert copied_bytes_a64(rel_a) == 0, (fn_name, "aarch64 release still copies")
        noopt_x = asm_text(compiler, source, fn_name, ("--no-opt",))
        # The no-opt lowering materializes a temporary and copies it out;
        # on x86-64 that is a rep movsb (or a copy call), on AArch64 the
        # ldp/stp copy idiom. Either way the release count must drop to 0
        # while the no-opt text is a different, larger function body.
        noopt_a = asm_text(compiler, source, fn_name, ("--no-opt",), "aarch64-linux")
        assert copied_bytes_a64(noopt_a) > 0 or "rep" in noopt_x, (fn_name, "no-opt baseline copy not found")
    print("fresh_results: asm copy counts passed")


def assert_no_copy(compiler, source, fn_name):
    rel_x = asm_text(compiler, source, fn_name, ("--release",))
    assert copied_bytes_x64(rel_x) == 0, (fn_name, "x86-64 release still copies")
    rel_a = asm_text(compiler, source, fn_name, ("--release",), "aarch64-linux")
    assert copied_bytes_a64(rel_a) == 0, (fn_name, "aarch64 release still copies")


def assert_still_copies(compiler, source, fn_name):
    # Negative controls: the ordinary temporary lowering is retained, so
    # the release asm must still contain a bulk copy on both targets.
    rel_x = asm_text(compiler, source, fn_name, ("--release",))
    assert copied_bytes_x64(rel_x) > 0, (fn_name, "x86-64 negative control stopped copying")
    rel_a = asm_text(compiler, source, fn_name, ("--release",), "aarch64-linux")
    assert copied_bytes_a64(rel_a) > 0, (fn_name, "aarch64 negative control stopped copying")


def nested_asm_checks(compiler, sources):
    # SWT-073 eligible: nested struct/array/tuple literals, a nested
    # scalar repeat at a nonzero offset, shuffled struct fields, a
    # distributed tail-if, and a trapping nested literal (fresh path,
    # partial stores stay unobservable because the trap aborts).
    for fn_name in ("make_rect", "make_rect_shuffled", "make_rect_if",
                    "make_packet", "make_row", "make_row_zero",
                    "make_points", "make_pair", "make_grid", "make_outer",
                    "make_mixed", "rect_from_local", "make_frect", "make_misc",
                    "make_short"):
        assert_no_copy(compiler, sources["core"], fn_name)
    assert_no_copy(compiler, sources["drops"], "with_local")
    assert_no_copy(compiler, sources["trap_index"], "trap_at")
    assert_no_copy(compiler, sources["trap_div"], "trap_at")
    assert_no_copy(compiler, sources["trap_overflow"], "make_overflow")
    # Negative controls: every shape the plan refuses must keep copying.
    for fn_name in ("read_grid", "read_flat", "bump_rect", "read_ref",
                    "with_local_inner"):
        assert_still_copies(compiler, sources["aliasing"], fn_name)
    for fn_name in ("call_order_nested", "make_named"):
        assert_still_copies(compiler, sources["drops"], fn_name)
    for fn_name in ("may_fail", "ensured"):
        assert_still_copies(compiler, sources["fails"], fn_name)
    for fn_name in ("make_rep_points", "with_enum", "with_odd", "with_label"):
        assert_still_copies(compiler, sources["negative"], fn_name)
    print("fresh_results: SWT-073 nested asm copy counts passed")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--compiler", type=Path, default=ROOT / "build/sweat-stage2")
    args = parser.parse_args()
    compiler = Path(args.compiler).resolve()
    with tempfile.TemporaryDirectory() as directory:
        cases = Cases(compiler, directory)
        cases.run(cases.source("fresh_core", CORE), stdout=CORE_OUT)
        cases.run(cases.source("fresh_drops", DROPS_ORDER), stdout=DROPS_ORDER_OUT)
        cases.run(cases.source("fresh_aliasing", ALIASING), stdout=ALIASING_OUT)
        cases.run(cases.source("fresh_fails", FAILS_ENSURES), stdout=FAILS_ENSURES_OUT)
        cases.run(cases.source("fresh_trap", TRAP), stdout="before\n", panic="index out of bounds")
        asm_checks(compiler, cases.source("fresh_asm", CORE))
        nested_sources = {
            "core": cases.source("fresh_nested_core", NESTED_CORE),
            "aliasing": cases.source("fresh_nested_aliasing", NESTED_ALIASING),
            "drops": cases.source("fresh_nested_drops", NESTED_DROPS_ORDER),
            "fails": cases.source("fresh_nested_fails", NESTED_FAILS_ENSURES),
            "negative": cases.source("fresh_nested_negative", NESTED_NEGATIVE),
            "trap_index": cases.source("fresh_nested_trap_index", NESTED_TRAP_INDEX),
            "trap_div": cases.source("fresh_nested_trap_div", NESTED_TRAP_DIV_FIRST),
            "trap_overflow": cases.source("fresh_nested_trap_overflow", NESTED_TRAP_OVERFLOW),
        }
        cases.run(nested_sources["core"], stdout=NESTED_CORE_OUT)
        cases.run(nested_sources["aliasing"], stdout=NESTED_ALIASING_OUT)
        cases.run(nested_sources["drops"], stdout=NESTED_DROPS_ORDER_OUT)
        cases.run(nested_sources["fails"], stdout=NESTED_FAILS_ENSURES_OUT)
        cases.run(nested_sources["negative"], stdout=NESTED_NEGATIVE_OUT)
        cases.run(nested_sources["trap_index"], stdout="before\n", panic="index out of bounds")
        cases.run(nested_sources["trap_div"], stdout="before\n", panic="division by zero")
        cases.run(cases.source("fresh_nested_trap_index_first", NESTED_TRAP_INDEX_FIRST),
                  stdout="before\n", panic="index out of bounds")
        cases.run(nested_sources["trap_overflow"], stdout="before\n", panic="integer overflow")
        nested_asm_checks(compiler, nested_sources)


if __name__ == "__main__":
    main()
