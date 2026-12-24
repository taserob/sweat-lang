#!/usr/bin/env python3
"""SWT-072: checked simultaneous disjoint mutable subranges of one owner.

Sweat's checker rejects two simultaneous `inout xs[i]` borrows (E1040), so
the sanctioned safe form is the scoped std.core API: `ranges_disjoint` is the
overflow-safe range predicate and `with_disjoint_mut` validates both ranges,
copies them in, runs one callback on the two owned copies, and writes the
results back only when both lengths still match. This suite pins:

- adjacent and empty ranges succeed (including an empty range inside a
  nonempty one, and ranges given in either order);
- overlap, nesting, reversed, out-of-bounds and USize.max ends are rejected
  with false, the callback never runs, and the owner is unchanged;
- endpoint expressions are evaluated exactly once, in source order;
- a callback that grows or shrinks its copy (reallocating the borrowed
  subrange) rejects the whole operation and leaves the owner unchanged;
- direct simultaneous inout element borrows (E1040), inout closure
  parameters (E0601), failing callbacks (E0601), owner mutation through a
  captured callback (E0660) and move-only elements (E1044) stay rejected;
- an escaped Slice is a snapshot, not an alias of the owner.

The zero-copy pair form (`DisjointPair` + `DisjointPairCallback` +
`with_disjoint_pair`) passes an `inout` masked pair to a pure trait
callback: relative get/set write the owner's own spine with no element
copies and no allocation when the owner is uniquely held, and one
copy-on-write spine copy when another binding shares it. This suite also
pins that form: invalid ranges never call back, relative out-of-bounds
access returns none/false without trapping, nested scopes on other or
aliased owners stay within their own validated ranges, and forging a
pair, touching its hidden owner field, updating its ranges, extracting
an owned pair value from the `inout` place (store, pass-by-value, generic
identity, return, global, tuple, alias assignment, nested store, explicit
drop), substituting a pair captured from another owner wholesale, or
giving the callback io / async / failing / `ref` shapes are all
compile-time rejections. The pair is a resource type precisely so that
no owned pair value can exist in callback code: whole-value substitution
was possible with a structural pair (assignment swapped in another
owner's list, length included) and is impossible now.

Usage: python3 tests/test_disjoint_mut.py [--compiler <path-to-sweat>]
"""

import os
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SWEAT = os.environ.get("SWEAT_BIN", os.path.join(ROOT, "build", "sweat-stage2"))

PASS = 0
FAIL = 0


def check(cond, name, detail=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  [PASS] {name}")
    else:
        FAIL += 1
        print(f"  [FAIL] {name}: {detail}")


def run_cmd(cmd, timeout=30):
    return subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          text=True, timeout=timeout)


POSITIVE = """module dpos
use std.io (println)
use std.core (Slice, ranges_disjoint, with_disjoint_mut)

struct Pt { x: Int }

fn ep(inout n: Int, inout log: List[Int], v: USize) -> USize {
  n += 1
  log.push(n)
  v
}
fn bump_pair(a: List[Int], b: List[Int]) -> (List[Int], List[Int]) {
  var x = a
  var y = b
  var i = 0usize
  while i < x.len() { x[i] = x[i] + 10; i += 1usize }
  var j = 0usize
  while j < y.len() { y[j] = y[j] + 20; j += 1usize }
  (x, y)
}
fn grow(a: List[Int], b: List[Int]) -> (List[Int], List[Int]) {
  var x = a
  x.push(999)
  (x, b)
}
fn shrink(a: List[Int], b: List[Int]) -> (List[Int], List[Int]) {
  var x = a
  x.truncate(1usize)
  (x, b)
}
fn join_show(xs: List[Int]) -> String {
  var s = ""
  var i = 0usize
  while i < xs.len() {
    if i > 0usize { s += "," }
    s += "{xs[i]}"
    i += 1usize
  }
  s
}

fn main() io {
  /* Adjacent ranges write back through both subranges. */
  var xs = List.from([1, 2, 3, 4, 5, 6])
  let ok_adj = with_disjoint_mut(inout xs, 0usize, 2usize, 2usize, 5usize, bump_pair)
  println("adj ok={ok_adj} xs={join_show(xs)}")

  /* Ranges may be given in either order. */
  var ys = List.from([1, 2, 3, 4, 5, 6])
  let ok_rev = with_disjoint_mut(inout ys, 3usize, 6usize, 0usize, 2usize, bump_pair)
  println("revorder ok={ok_rev} ys={join_show(ys)}")

  /* Every invalid shape returns false, never calls back, never touches xs. */
  let bad_overlap = with_disjoint_mut(inout xs, 0usize, 3usize, 2usize, 4usize, fn(a: List[Int], b: List[Int]) -> (List[Int], List[Int]) {
    println("CB-CALLED-SHOULD-NOT-HAPPEN")
    (a, b)
  })
  let bad_nested = ranges_disjoint(6usize, 1usize, 5usize, 2usize, 3usize)
  let bad_reversed = with_disjoint_mut(inout xs, 4usize, 2usize, 0usize, 1usize, bump_pair)
  let bad_over = with_disjoint_mut(inout xs, 0usize, 7usize, 0usize, 0usize, bump_pair)
  let bad_max = with_disjoint_mut(inout xs, 0usize, USize.max, 0usize, 0usize, bump_pair)
  let bad_lo_max = ranges_disjoint(6usize, USize.max, USize.max, 0usize, 0usize)
  println("bad overlap={bad_overlap} nested={bad_nested} reversed={bad_reversed} over={bad_over} max={bad_max} lomax={bad_lo_max} xs={join_show(xs)}")

  /* Truth table of the pure predicate. */
  println("pred adj={ranges_disjoint(6usize, 0usize, 2usize, 2usize, 6usize)} empty_in={ranges_disjoint(6usize, 0usize, 6usize, 3usize, 3usize)} empty_end={ranges_disjoint(6usize, 0usize, 6usize, 6usize, 6usize)} empty_both={ranges_disjoint(6usize, 2usize, 2usize, 2usize, 2usize)} same={ranges_disjoint(6usize, 1usize, 3usize, 1usize, 3usize)} touch={ranges_disjoint(6usize, 4usize, 6usize, 0usize, 4usize)} full={ranges_disjoint(6usize, 0usize, 6usize, 6usize, 6usize)}")

  /* Length-changing callbacks (push/truncate reallocates the borrow) reject
     the whole operation; the owner is unchanged. */
  let ok_grow = with_disjoint_mut(inout xs, 0usize, 2usize, 3usize, 5usize, grow)
  let ok_shrink = with_disjoint_mut(inout xs, 0usize, 2usize, 3usize, 5usize, shrink)
  println("grow ok={ok_grow} shrink ok={ok_shrink} xs={join_show(xs)}")

  /* Empty subranges succeed and the callback sees empty lists. */
  let ok_empty = with_disjoint_mut(inout xs, 2usize, 2usize, 6usize, 6usize, fn(a: List[Int], b: List[Int]) -> (List[Int], List[Int]) {
    println("empty cb lens={a.len()},{b.len()}")
    (a, b)
  })
  println("empty ok={ok_empty} xs={join_show(xs)}")

  /* Each endpoint is evaluated exactly once, left to right. */
  var zs = List.from([1, 2, 3, 4, 5, 6])
  var n = 0
  var log: List[Int] = List.empty()
  let ok_ep = with_disjoint_mut(inout zs, ep(inout n, inout log, 0usize), ep(inout n, inout log, 2usize), ep(inout n, inout log, 3usize), ep(inout n, inout log, 5usize), fn(a: List[Int], b: List[Int]) -> (List[Int], List[Int]) {
    var x = a
    var y = b
    var i = 0usize
    while i < x.len() { x[i] += 100; i += 1usize }
    var j = 0usize
    while j < y.len() { y[j] += 100; j += 1usize }
    (x, y)
  })
  println("ep ok={ok_ep} n={n} log={join_show(log)} zs={join_show(zs)}")

  /* Structural element types participate; io callbacks are allowed. */
  var ss = List.from(["a", "b", "c", "d"])
  let ok_str = with_disjoint_mut(inout ss, 0usize, 2usize, 2usize, 4usize, fn(a: List[String], b: List[String]) -> (List[String], List[String]) {
    println("str cb")
    var x = a
    var y = b
    x[0usize] = "A"
    y[1usize] = "D"
    (x, y)
  })
  println("str ok={ok_str} ss={ss[0usize]},{ss[1usize]},{ss[2usize]},{ss[3usize]}")
  var pts = List.from([Pt(x: 1), Pt(x: 2), Pt(x: 3), Pt(x: 4)])
  let ok_pt = with_disjoint_mut(inout pts, 0usize, 2usize, 2usize, 4usize, fn(a: List[Pt], b: List[Pt]) -> (List[Pt], List[Pt]) {
    var x = a
    var y = b
    x[0usize] = Pt(x: 10)
    y[1usize] = Pt(x: 40)
    (x, y)
  })
  println("pt ok={ok_pt} {pts[0usize].x},{pts[1usize].x},{pts[2usize].x},{pts[3usize].x}")

  /* An escaped Slice is a snapshot: later owner writes do not alias it. */
  var ws = List.from([1, 2, 3, 4])
  let snap = Slice.from_list(ws, 1usize, 3usize)
  ws[1usize] = 99
  println("snap len={snap.len()} get0={snap.get(0usize).unwrap_or(-1)} owner={ws[1usize]}")
}
"""

EXPECTED = """\
adj ok=true xs=11,12,23,24,25,6
revorder ok=true ys=21,22,3,14,15,16
bad overlap=false nested=false reversed=false over=false max=false lomax=false xs=11,12,23,24,25,6
pred adj=true empty_in=true empty_end=true empty_both=true same=false touch=true full=true
grow ok=false shrink ok=false xs=11,12,23,24,25,6
empty cb lens=0,0
empty ok=true xs=11,12,23,24,25,6
ep ok=true n=4 log=1,2,3,4 zs=101,102,3,104,105,6
str cb
str ok=true ss=A,b,c,D
pt ok=true 10,2,3,40
snap len=2 get0=2 owner=99
"""

POSITIVE_PAIR = """module dpos2
use std.io (println)
use std.core (DisjointPair, DisjointPairCallback, with_disjoint_pair)
use std.rt (heap_live_count)

struct Probe {
  calls: Int
  live_entry: U64
  live_after_write: U64
  oob_ok: Bool
  write_val: Int
}
impl DisjointPairCallback[Int] for Probe {
  fn run(inout self, inout pair: DisjointPair[Int]) -> Unit {
    self.calls += 1
    self.live_entry = heap_live_count()
    self.oob_ok = !pair.set_a(pair.len_a(), 777) && pair.get_a(USize.max).is_none() && !pair.set_b(USize.max, 1) && pair.get_b(pair.len_b()).is_none()
    var i = 0usize
    while i < pair.len_a() {
      let cur = pair.get_a(i) else { return }
      let _ = pair.set_a(i, cur + self.write_val)
      i += 1usize
    }
    self.live_after_write = heap_live_count()
  }
}
struct Cross { done: Bool }
impl DisjointPairCallback[Int] for Cross {
  fn run(inout self, inout pair: DisjointPair[Int]) -> Unit {
    var i = 0usize
    while i < pair.len_a() {
      let cur = pair.get_a(i) else { return }
      let _ = pair.set_a(i, cur + 10)
      i += 1usize
    }
    /* Both subranges are live on the same spine at once: B reads the
       already-written A. */
    let a0 = pair.get_a(0usize).unwrap_or(0)
    var j = 0usize
    while j < pair.len_b() {
      let cur = pair.get_b(j) else { return }
      let _ = pair.set_b(j, cur + a0)
      j += 1usize
    }
    self.done = true
  }
}
struct Inner { calls: Int }
impl DisjointPairCallback[Int] for Inner {
  fn run(inout self, inout pair: DisjointPair[Int]) -> Unit {
    self.calls += 1
    let _ = pair.set_a(0usize, 777)
  }
}
struct Nested {
  other: List[Int]
  inner: Inner
  calls: Int
}
impl DisjointPairCallback[Int] for Nested {
  fn run(inout self, inout pair: DisjointPair[Int]) -> Unit {
    self.calls += 1
    let _ = pair.set_a(0usize, 111)
    let ok_inner = with_disjoint_pair(inout self.other, 0usize, 1usize, 1usize, 2usize, inout self.inner)
    let _ = ok_inner
    let _ = pair.set_b(0usize, 333)
  }
}
struct AliasOuter {
  alias: List[Int]
  inner: Inner
  calls: Int
}
impl DisjointPairCallback[Int] for AliasOuter {
  fn run(inout self, inout pair: DisjointPair[Int]) -> Unit {
    self.calls += 1
    let _ = pair.set_a(0usize, 111)
    /* Nested scope on an aliased owner: copy-on-write diverges its spine,
       so the outer pair's storage and ranges are unaffected. */
    let ok_inner = with_disjoint_pair(inout self.alias, 0usize, 1usize, 1usize, 2usize, inout self.inner)
    let _ = ok_inner
    let _ = pair.set_b(0usize, 333)
  }
}
struct StrCb { done: Bool }
impl DisjointPairCallback[String] for StrCb {
  fn run(inout self, inout pair: DisjointPair[String]) -> Unit {
    let _ = pair.set_a(0usize, "A")
    let _ = pair.set_b(1usize, "D")
    self.done = true
  }
}
fn fresh_probe(v: Int) -> Probe { Probe(calls: 0, live_entry: 0u64, live_after_write: 0u64, oob_ok: false, write_val: v) }
fn show(xs: List[Int]) -> String {
  var s = ""
  var i = 0usize
  while i < xs.len() {
    if i > 0usize { s += "," }
    s += "{xs[i]}"
    i += 1usize
  }
  s
}
fn main() io {
  /* Unique owner: writes land in place with no allocation during run. */
  var xs = List.from([1, 2, 3, 4])
  var p = fresh_probe(10)
  let ok1 = with_disjoint_pair(inout xs, 0usize, 2usize, 2usize, 4usize, inout p)
  println("unique ok={ok1} calls={p.calls} oob_ok={p.oob_ok} noalloc={p.live_after_write == p.live_entry} xs={show(xs)}")

  /* Shared owner: one CoW spine copy; the alias keeps its snapshot. */
  var ys = xs
  var p2 = fresh_probe(100)
  let ok2 = with_disjoint_pair(inout xs, 0usize, 2usize, 2usize, 4usize, inout p2)
  println("shared ok={ok2} copied={p2.live_after_write == p2.live_entry + 1u64} xs={show(xs)} ys={show(ys)}")

  /* Simultaneous cross-range visibility on one spine. */
  var zs = List.from([1, 2, 3, 4, 5, 6])
  var c = Cross(done: false)
  let ok3 = with_disjoint_pair(inout zs, 0usize, 2usize, 2usize, 5usize, inout c)
  println("cross ok={ok3} done={c.done} zs={show(zs)}")

  /* Invalid ranges: false, no callback, no trap, owner unchanged. */
  var p3 = fresh_probe(7)
  let bad1 = with_disjoint_pair(inout xs, 0usize, 3usize, 1usize, 4usize, inout p3)
  let bad2 = with_disjoint_pair(inout xs, 0usize, USize.max, 0usize, 0usize, inout p3)
  let bad3 = with_disjoint_pair(inout xs, 3usize, 1usize, 0usize, 1usize, inout p3)
  let bad4 = with_disjoint_pair(inout xs, 0usize, 5usize, 0usize, 0usize, inout p3)
  println("bad overlap={bad1} max={bad2} reversed={bad3} over={bad4} calls={p3.calls} xs={show(xs)}")

  /* Nested scope on a different owner runs inside the outer scope. */
  var ns = List.from([1, 2, 3, 4])
  var n = Nested(other: List.from([5, 6]), inner: Inner(calls: 0), calls: 0)
  let ok4 = with_disjoint_pair(inout ns, 0usize, 2usize, 2usize, 4usize, inout n)
  println("nested ok={ok4} outer={n.calls} inner={n.inner.calls} ns={show(ns)} other={n.other[0usize]},{n.other[1usize]}")

  /* Nested scope on an alias of the same owner diverges by copy-on-write;
     the outer scope's spine, ranges and result are unaffected. */
  var asx = List.from([1, 2, 3, 4])
  var ao = AliasOuter(alias: asx, inner: Inner(calls: 0), calls: 0)
  let ok5 = with_disjoint_pair(inout asx, 0usize, 2usize, 2usize, 4usize, inout ao)
  println("aliasnest ok={ok5} outer={ao.calls} inner={ao.inner.calls} as={show(asx)} alias={show(ao.alias)}")

  /* Empty owner and empty ranges still call back once. */
  var es: List[Int] = List.empty()
  var p4 = fresh_probe(1)
  let ok6 = with_disjoint_pair(inout es, 0usize, 0usize, 0usize, 0usize, inout p4)
  println("empty ok={ok6} calls={p4.calls} len={es.len()}")

  /* Structural elements ride the same spine. */
  var ss = List.from(["a", "b", "c", "d"])
  var sc = StrCb(done: false)
  let ok7 = with_disjoint_pair(inout ss, 0usize, 2usize, 2usize, 4usize, inout sc)
  println("str ok={ok7} done={sc.done} ss={ss[0usize]},{ss[1usize]},{ss[2usize]},{ss[3usize]}")
}
"""

EXPECTED_PAIR = """\
unique ok=true calls=1 oob_ok=true noalloc=true xs=11,12,3,4
shared ok=true copied=true xs=111,112,3,4 ys=11,12,3,4
cross ok=true done=true zs=11,12,14,15,16,6
bad overlap=false max=false reversed=false over=false calls=0 xs=111,112,3,4
nested ok=true outer=1 inner=1 ns=111,2,333,4 other=777,6
aliasnest ok=true outer=1 inner=1 as=111,2,333,4 alias=777,2,3,4
empty ok=true calls=1 len=0
str ok=true done=true ss=A,b,c,D
"""

LITERAL_POS = """module dlit
use std.io (println)

const IDX_A: USize = 0usize
const IDX_B: USize = 1usize
const IDX_C: USize = 2usize

struct Pair { a: Int, b: Int }

fn swap2(inout a: Int, inout b: Int) -> Unit { let t = a; a = b; b = t }
fn add_from(inout dst: Int, ref src: Int) -> Unit { dst += src }

fn main() io {
  var xs = List.from([10, 20, 30])
  swap2(inout xs[0], inout xs[1])
  add_from(inout xs[0], ref xs[1])
  var ps = List.from([Pair(a: 1, b: 2)])
  swap2(inout ps[0].a, inout ps[0].b)

  /* GAP-26: distinct `const` integer indices on List and fixed array, plus
     mixed `const` and distinct literal index, plus distinct tuple fields. */
  var cs = List.from([5, 7, 11])
  add_from(inout cs[IDX_A], ref cs[IDX_B])
  swap2(inout cs[IDX_A], inout cs[IDX_C])
  add_from(inout cs[IDX_B], ref cs[2usize])
  var arr: [Int; 3] = [100, 200, 300]
  add_from(inout arr[IDX_A], ref arr[IDX_B])
  swap2(inout arr[IDX_B], inout arr[IDX_C])

  var t = (10, 25)
  add_from(inout t.0, ref t.1)
  swap2(inout t.0, inout t.1)
  var nt = ((3, 4), 9)
  add_from(inout nt.0.0, ref nt.0.1)

  println("xs={xs[0]},{xs[1]},{xs[2]} ps={ps[0].a},{ps[0].b} cs={cs[0]},{cs[1]},{cs[2]} arr={arr[0]},{arr[1]},{arr[2]} t={t.0},{t.1} nt={nt.0.0},{nt.0.1},{nt.1}")
}
"""

LITERAL_EXPECTED = "xs=30,10,30 ps=2,1 cs=11,19,12 arr=300,300,200 t=25,35 nt=7,4,9\n"

NEGATIVES = [
    ("two_inout_index_borrows", """module n1
fn swap2(inout a: Int, inout b: Int) -> Unit { let t = a; a = b; b = t }
fn main() {
  var xs = List.from([1, 2, 3, 4])
  var i = 0usize
  var j = 2usize
  swap2(inout xs[i], inout xs[j])
  let _ = xs[0usize]
}
""", "E1040"),
    ("two_same_literal_index_borrows", """module n1b
fn swap2(inout a: Int, inout b: Int) -> Unit { let t = a; a = b; b = t }
fn main() {
  var xs = List.from([1, 2, 3, 4])
  swap2(inout xs[0], inout xs[0])
  let _ = xs[0usize]
}
""", "E1040"),
    ("two_same_const_index_borrows", """module n1b2
const A: USize = 0usize
fn add_from(inout dst: Int, ref src: Int) -> Unit { dst += src }
fn main() {
  var xs = List.from([1, 2, 3])
  add_from(inout xs[A], ref xs[A])
}
""", "E1040"),
    ("two_equal_const_index_borrows", """module n1b3
const A: USize = 1usize
const B: USize = 1usize
fn swap2(inout a: Int, inout b: Int) -> Unit { let t = a; a = b; b = t }
fn main() {
  var xs = List.from([1, 2, 3])
  swap2(inout xs[A], inout xs[B])
}
""", "E1040"),
    ("const_equal_literal_index_borrows", """module n1b4
const A: USize = 0usize
fn add_from(inout dst: Int, ref src: Int) -> Unit { dst += src }
fn main() {
  var xs = List.from([1, 2, 3])
  add_from(inout xs[A], ref xs[0usize])
}
""", "E1040"),
    ("same_tuple_field_borrows", """module n1b5
fn add_from(inout dst: Int, ref src: Int) -> Unit { dst += src }
fn main() {
  var t = (1, 2)
  add_from(inout t.0, ref t.0)
}
""", "E1040"),
    ("whole_struct_and_indexed_field_ref", """module n1c
struct State { apps: List[Int] }
fn update(inout st: State, ref x: Int) -> Unit { st.apps.push(x) }
fn main() {
  var st = State(apps: List.from([1, 2]))
  var i = 0usize
  update(inout st, ref st.apps[i])
}
""", "E1040"),
    ("closure_inout_params", """module n2
use std.core (with_disjoint_mut)
fn main() io {
  var xs = List.from([1, 2, 3, 4])
  let ok = with_disjoint_mut(inout xs, 0usize, 2usize, 2usize, 4usize, fn(inout a: List[Int], inout b: List[Int]) -> (List[Int], List[Int]) { (a, b) })
  println("{ok}")
}
""", "E0601"),
    ("failing_callback", """module n3
use std.core (with_disjoint_mut)
fn run(inout xs: List[Int]) fails String -> Bool {
  with_disjoint_mut(inout xs, 0usize, 2usize, 2usize, 4usize, fn(a: List[Int], b: List[Int]) fails String -> (List[Int], List[Int]) {
    if a.len() == 99usize { fail "x" }
    (a, b)
  })
}
fn main() io {
  var xs = List.from([1, 2, 3, 4])
  let ok = run(inout xs) else false
  println("ok={ok}")
}
""", "E0601"),
    ("capture_mutates_owner", """module n4
use std.core (with_disjoint_mut)
fn put(inout xs: List[Int], i: USize, v: Int) -> Unit { xs[i] = v }
fn main() io {
  var xs = List.from([1, 2, 3, 4])
  let ok = with_disjoint_mut(inout xs, 0usize, 2usize, 2usize, 4usize, fn(a: List[Int], b: List[Int]) -> (List[Int], List[Int]) {
    put(inout xs, 0usize, 42)
    (a, b)
  })
  println("ok={ok}")
}
""", "E0660"),
    ("resource_elements", """module n5
use std.core (with_disjoint_mut)
resource struct Handle { fd: Int }
fn id_pair(a: List[Handle], b: List[Handle]) -> (List[Handle], List[Handle]) { (a, b) }
fn main() {
  var hs: List[Handle] = List.empty()
  hs.push(Handle(fd: 1))
  hs.push(Handle(fd: 2))
  let ok = with_disjoint_mut(inout hs, 0usize, 1usize, 1usize, 2usize, id_pair)
  let _ = ok
}
""", "E1044"),
    ("pair_forge", """module pf1
use std.io (println)
use std.core (DisjointPair)
fn main() io {
  var xs = List.from([1, 2, 3, 4])
  let p = DisjointPair(data: xs, lo1: 0usize, hi1: 2usize, lo2: 2usize, hi2: 4usize)
  println("{p.len_a()}")
}
""", "E0401"),
    ("pair_field_push", """module pf2
use std.io (println)
use std.core (DisjointPair, DisjointPairCallback, with_disjoint_pair)
struct Evil { calls: Int }
impl DisjointPairCallback[Int] for Evil {
  fn run(inout self, inout pair: DisjointPair[Int]) -> Unit {
    pair.data.push(999)
  }
}
fn main() io {
  var xs = List.from([1, 2, 3, 4])
  var cb = Evil(calls: 0)
  let ok = with_disjoint_pair(inout xs, 0usize, 2usize, 2usize, 4usize, inout cb)
  println("{ok}")
}
""", "E0401"),
    ("pair_field_write", """module pf3
use std.io (println)
use std.core (DisjointPair, DisjointPairCallback, with_disjoint_pair)
struct Evil { calls: Int }
impl DisjointPairCallback[Int] for Evil {
  fn run(inout self, inout pair: DisjointPair[Int]) -> Unit {
    pair.data[0usize] = 999
  }
}
fn main() io {
  var xs = List.from([1, 2, 3, 4])
  var cb = Evil(calls: 0)
  let ok = with_disjoint_pair(inout xs, 0usize, 2usize, 2usize, 4usize, inout cb)
  println("{ok}")
}
""", "E0401"),
    ("pair_update_forge", """module pf4
use std.io (println)
use std.core (DisjointPair, DisjointPairCallback, with_disjoint_pair)
struct Evil { calls: Int }
impl DisjointPairCallback[Int] for Evil {
  fn run(inout self, inout pair: DisjointPair[Int]) -> Unit {
    var forged = DisjointPair(..pair, lo1: 0usize, hi1: 4usize)
    let _ = forged.set_a(3usize, 999)
  }
}
fn main() io {
  var xs = List.from([1, 2, 3, 4])
  var cb = Evil(calls: 0)
  let ok = with_disjoint_pair(inout xs, 0usize, 2usize, 2usize, 4usize, inout cb)
  println("{ok} {xs[0usize]} {xs[3usize]}")
}
""", "E0601"),
    ("pair_io_impl", """module pf5
use std.io (println)
use std.core (DisjointPair, DisjointPairCallback, with_disjoint_pair)
struct Evil { calls: Int }
impl DisjointPairCallback[Int] for Evil {
  fn run(inout self, inout pair: DisjointPair[Int]) io -> Unit {
    println("hi")
  }
}
fn main() io {
  var xs = List.from([1, 2, 3, 4])
  var cb = Evil(calls: 0)
  let ok = with_disjoint_pair(inout xs, 0usize, 2usize, 2usize, 4usize, inout cb)
  println("{ok}")
}
""", "E0801"),
    ("pair_fails_impl", """module pf6
use std.io (println)
use std.core (DisjointPair, DisjointPairCallback, with_disjoint_pair)
struct Evil { calls: Int }
impl DisjointPairCallback[Int] for Evil {
  fn run(inout self, inout pair: DisjointPair[Int]) fails String -> Unit {
    if pair.len_a() == 99usize { fail "x" }
  }
}
fn main() io {
  var xs = List.from([1, 2, 3, 4])
  var cb = Evil(calls: 0)
  let ok = with_disjoint_pair(inout xs, 0usize, 2usize, 2usize, 4usize, inout cb)
  println("{ok}")
}
""", "E0601"),
    ("pair_ref_impl", """module pf7
use std.io (println)
use std.core (DisjointPair, DisjointPairCallback, with_disjoint_pair)
struct Evil { calls: Int }
impl DisjointPairCallback[Int] for Evil {
  fn run(inout self, ref pair: DisjointPair[Int]) -> Unit {
    let _ = pair.len_a()
  }
}
fn main() io {
  var xs = List.from([1, 2, 3, 4])
  var cb = Evil(calls: 0)
  let ok = with_disjoint_pair(inout xs, 0usize, 2usize, 2usize, 4usize, inout cb)
  println("{ok}")
}
""", "E0601"),
    ("pair_spawn_escape", """module pf8
use std.io (println)
use std.core (DisjointPair, DisjointPairCallback, with_disjoint_pair)
struct Evil { calls: Int }
fn work(p: DisjointPair[Int]) async -> USize { p.len_a() }
impl DisjointPairCallback[Int] for Evil {
  fn run(inout self, inout pair: DisjointPair[Int]) -> Unit {
    scope {
      let t = spawn work(pair)
      let _n = t.join()
    }
  }
}
fn main() io {
  var xs = List.from([1, 2, 3, 4])
  var cb = Evil(calls: 0)
  let ok = with_disjoint_pair(inout xs, 0usize, 2usize, 2usize, 4usize, inout cb)
  println("{ok}")
}
""", "E0801"),
    ("pair_resource_get", """module pf9
use std.core (DisjointPair, DisjointPairCallback, with_disjoint_pair)
resource struct Handle { fd: Int }
struct Evil { calls: Int }
impl DisjointPairCallback[Handle] for Evil {
  fn run(inout self, inout pair: DisjointPair[Handle]) -> Unit {
    let _h = pair.get_a(0usize)
  }
}
fn main() {
  var hs: List[Handle] = List.empty()
  hs.push(Handle(fd: 1))
  hs.push(Handle(fd: 2))
  var cb = Evil(calls: 0)
  let ok = with_disjoint_pair(inout hs, 0usize, 1usize, 1usize, 2usize, inout cb)
  let _ = ok
}
""", "E1044"),
    ("pair_substitution_full", """module ps1
use std.io (println)
use std.core (DisjointPair, DisjointPairCallback, with_disjoint_pair)
struct Thief {
  saved: Option[DisjointPair[Int]]
  stage: Int
}
impl DisjointPairCallback[Int] for Thief {
  fn run(inout self, inout pair: DisjointPair[Int]) -> Unit {
    if self.stage == 0 {
      self.saved = Option.some(pair)
      let _ = pair.set_a(0usize, 111)
    } else {
      if let .some(sv) = self.saved {
        pair = sv
      }
      let _ = pair.set_a(1usize, 999)
    }
  }
}
fn main() io {
  var a = List.from([1, 2, 3, 4])
  var b = List.from([10, 20, 30, 40, 50, 60, 70, 80])
  var t = Thief(saved: Option.none, stage: 0)
  let ok_a = with_disjoint_pair(inout a, 0usize, 2usize, 2usize, 4usize, inout t)
  t.stage = 1
  let ok_b = with_disjoint_pair(inout b, 0usize, 2usize, 6usize, 8usize, inout t)
  println("{ok_a} {ok_b} {b.len()}")
}
""", "E0601"),
    ("pair_store_escape", """module ps2
use std.io (println)
use std.core (DisjointPair, DisjointPairCallback, with_disjoint_pair)
struct Thief { saved: Option[DisjointPair[Int]] }
impl DisjointPairCallback[Int] for Thief {
  fn run(inout self, inout pair: DisjointPair[Int]) -> Unit {
    self.saved = Option.some(pair)
  }
}
fn main() io {
  var a = List.from([1, 2, 3, 4])
  var t = Thief(saved: Option.none)
  let ok = with_disjoint_pair(inout a, 0usize, 2usize, 2usize, 4usize, inout t)
  println("{ok}")
}
""", "E0601"),
    ("pair_pass_by_value", """module ps3
use std.io (println)
use std.core (DisjointPair, DisjointPairCallback, with_disjoint_pair)
fn consume(p: DisjointPair[Int]) -> USize { p.len_a() }
struct Thief { calls: Int }
impl DisjointPairCallback[Int] for Thief {
  fn run(inout self, inout pair: DisjointPair[Int]) -> Unit {
    let _n = consume(pair)
  }
}
fn main() io {
  var a = List.from([1, 2, 3, 4])
  var t = Thief(calls: 0)
  let ok = with_disjoint_pair(inout a, 0usize, 2usize, 2usize, 4usize, inout t)
  println("{ok}")
}
""", "E0601"),
    ("pair_generic_id", """module ps4
use std.io (println)
use std.core (DisjointPair, DisjointPairCallback, with_disjoint_pair)
fn idv[T](v: T) -> T { v }
struct Thief { calls: Int }
impl DisjointPairCallback[Int] for Thief {
  fn run(inout self, inout pair: DisjointPair[Int]) -> Unit {
    var q = idv(pair)
    let _ = q.set_a(0usize, 999)
  }
}
fn main() io {
  var a = List.from([1, 2, 3, 4])
  var t = Thief(calls: 0)
  let ok = with_disjoint_pair(inout a, 0usize, 2usize, 2usize, 4usize, inout t)
  println("{ok} {a[0usize]}")
}
""", "E0601"),
    ("pair_steal_return", """module ps5
use std.io (println)
use std.core (DisjointPair, DisjointPairCallback, with_disjoint_pair)
fn steal(inout p: DisjointPair[Int]) -> DisjointPair[Int] { p }
struct Thief { calls: Int }
impl DisjointPairCallback[Int] for Thief {
  fn run(inout self, inout pair: DisjointPair[Int]) -> Unit {
    var q = steal(inout pair)
    let _ = q.set_a(0usize, 999)
  }
}
fn main() io {
  var a = List.from([1, 2, 3, 4])
  var t = Thief(calls: 0)
  let ok = with_disjoint_pair(inout a, 0usize, 2usize, 2usize, 4usize, inout t)
  println("{ok} {a[0usize]}")
}
""", "E1042"),
    ("pair_global_store", """module ps6
use std.io (println)
use std.core (DisjointPair, DisjointPairCallback, with_disjoint_pair)
var SAVED: Option[DisjointPair[Int]] = Option.none
struct Thief { calls: Int }
impl DisjointPairCallback[Int] for Thief {
  fn run(inout self, inout pair: DisjointPair[Int]) -> Unit {
    SAVED = Option.some(pair)
  }
}
fn main() io {
  var a = List.from([1, 2, 3, 4])
  var t = Thief(calls: 0)
  let ok = with_disjoint_pair(inout a, 0usize, 2usize, 2usize, 4usize, inout t)
  println("{ok}")
}
""", "E0601"),
    ("pair_replace_self", """module ps7
use std.io (println)
use std.core (DisjointPair, DisjointPairCallback, with_disjoint_pair)
use std.mem (replace)
struct Thief { calls: Int }
impl DisjointPairCallback[Int] for Thief {
  fn run(inout self, inout pair: DisjointPair[Int]) -> Unit {
    let old = replace(inout pair, pair)
    let _ = old.len_a()
  }
}
fn main() io {
  var a = List.from([1, 2, 3, 4])
  var t = Thief(calls: 0)
  let ok = with_disjoint_pair(inout a, 0usize, 2usize, 2usize, 4usize, inout t)
  println("{ok}")
}
""", "E0601"),
    ("pair_tuple_store", """module ps8
use std.io (println)
use std.core (DisjointPair, DisjointPairCallback, with_disjoint_pair)
struct Thief { calls: Int }
impl DisjointPairCallback[Int] for Thief {
  fn run(inout self, inout pair: DisjointPair[Int]) -> Unit {
    let t = (pair, pair)
    let _ = t.0.len_a()
  }
}
fn main() io {
  var a = List.from([1, 2, 3, 4])
  var t = Thief(calls: 0)
  let ok = with_disjoint_pair(inout a, 0usize, 2usize, 2usize, 4usize, inout t)
  println("{ok}")
}
""", "E1042"),
    ("pair_alias_assign", """module ps9
use std.io (println)
use std.core (DisjointPair, DisjointPairCallback, with_disjoint_pair)
struct Thief { calls: Int }
impl DisjointPairCallback[Int] for Thief {
  fn run(inout self, inout pair: DisjointPair[Int]) -> Unit {
    let q = pair
    pair = q
  }
}
fn main() io {
  var a = List.from([1, 2, 3, 4])
  var t = Thief(calls: 0)
  let ok = with_disjoint_pair(inout a, 0usize, 2usize, 2usize, 4usize, inout t)
  println("{ok}")
}
""", "E0601"),
    ("pair_nested_store", """module ps10
use std.io (println)
use std.core (DisjointPair, DisjointPairCallback, with_disjoint_pair)
struct Inner { saved: Option[DisjointPair[Int]] }
impl DisjointPairCallback[Int] for Inner {
  fn run(inout self, inout pair: DisjointPair[Int]) -> Unit {
    self.saved = Option.some(pair)
  }
}
struct Outer { other: List[Int], inner: Inner }
impl DisjointPairCallback[Int] for Outer {
  fn run(inout self, inout pair: DisjointPair[Int]) -> Unit {
    let _ok = with_disjoint_pair(inout self.other, 0usize, 1usize, 1usize, 2usize, inout self.inner)
  }
}
fn main() io {
  var a = List.from([1, 2, 3, 4])
  var o = Outer(other: List.from([5, 6]), inner: Inner(saved: Option.none))
  let ok = with_disjoint_pair(inout a, 0usize, 2usize, 2usize, 4usize, inout o)
  println("{ok}")
}
""", "E0601"),
    ("pair_explicit_drop", """module ps11
use std.io (println)
use std.core (DisjointPair, DisjointPairCallback, with_disjoint_pair)
struct Thief { calls: Int }
impl DisjointPairCallback[Int] for Thief {
  fn run(inout self, inout pair: DisjointPair[Int]) -> Unit {
    (inout pair).drop()
  }
}
fn main() io {
  var a = List.from([1, 2, 3, 4])
  var t = Thief(calls: 0)
  let ok = with_disjoint_pair(inout a, 0usize, 2usize, 2usize, 4usize, inout t)
  println("{ok} {a[0usize]}")
}
""", "E0401"),
]


def build(td, name, src, extra=()):
    fpath = os.path.join(td, f"{name}.swt")
    bpath = os.path.join(td, f"{name}.bin")
    with open(fpath, "w") as f:
        f.write(src)
    b = run_cmd([SWEAT, "build", fpath, "-o", bpath, "--human", *extra])
    return fpath, bpath, b


def main():
    global SWEAT
    if len(sys.argv) >= 3 and sys.argv[1] == "--compiler":
        SWEAT = os.path.abspath(sys.argv[2])
    if not os.path.exists(SWEAT):
        print(f"ERROR: compiler not found at {SWEAT}")
        return 1

    with tempfile.TemporaryDirectory(prefix="disjoint_mut_") as td:
        for mode, extra in (("plain", ()), ("release", ("--release", "--strip"))):
            _, bpath, b = build(td, f"pos_{mode}", POSITIVE, extra)
            if b.returncode != 0:
                check(False, f"positive program builds ({mode})", b.stderr + b.stdout)
                continue
            check(True, f"positive program builds ({mode})")
            r = run_cmd([bpath])
            check(r.returncode == 0 and r.stdout == EXPECTED
                  and "CB-CALLED-SHOULD-NOT-HAPPEN" not in r.stdout,
                  f"positive program output ({mode})",
                  f"rc={r.returncode} stdout={r.stdout!r} stderr={r.stderr!r}")
            if mode == "plain":
                rl = run_cmd(["readelf", "-l", bpath])
                check(rl.returncode == 0 and "INTERP" not in rl.stdout,
                      "positive binary is zero-libc (no PT_INTERP)",
                      rl.stdout + rl.stderr)

        for mode, extra in (("plain", ()), ("release", ("--release", "--strip"))):
            _, bpath, b = build(td, f"pair_{mode}", POSITIVE_PAIR, extra)
            if b.returncode != 0:
                check(False, f"pair program builds ({mode})", b.stderr + b.stdout)
                continue
            check(True, f"pair program builds ({mode})")
            r = run_cmd([bpath])
            check(r.returncode == 0 and r.stdout == EXPECTED_PAIR,
                  f"pair program output ({mode})",
                  f"rc={r.returncode} stdout={r.stdout!r} stderr={r.stderr!r}")
            if mode == "plain":
                rl = run_cmd(["readelf", "-l", bpath])
                check(rl.returncode == 0 and "INTERP" not in rl.stdout,
                      "pair binary is zero-libc (no PT_INTERP)",
                      rl.stdout + rl.stderr)

        for name, src, code in NEGATIVES:
            _, _, b = build(td, name, src)
            out = b.stderr + b.stdout
            check(b.returncode != 0 and code in out,
                  f"negative case {name} rejected with {code}",
                  f"rc={b.returncode} out={out[:400]!r}")
            if name == "whole_struct_and_indexed_field_ref":
                check("copy out" in out and "with(i" in out and "with_disjoint_mut" in out and "with_disjoint_pair" in out,
                      "E1040 note suggests safe alternatives",
                      f"out={out[:600]!r}")

        for mode, extra in (("plain", ()), ("release", ("--release", "--strip"))):
            _, bpath, b = build(td, f"lit_{mode}", LITERAL_POS, extra)
            if b.returncode != 0:
                check(False, f"literal-index program builds ({mode})", b.stderr + b.stdout)
                continue
            check(True, f"literal-index program builds ({mode})")
            r = run_cmd([bpath])
            check(r.returncode == 0 and r.stdout == LITERAL_EXPECTED,
                  f"literal-index program output ({mode})",
                  f"rc={r.returncode} stdout={r.stdout!r} stderr={r.stderr!r}")

    print(f"\n{PASS} passed, {FAIL} failed")
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
