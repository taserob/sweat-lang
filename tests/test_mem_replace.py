"""GAP-22 `std.mem.replace`: ownership exchange across places and backends.

Accepts pin exact drop counts (unique ids in a global `drops` sum) and, where
tags are runtime strings, heap balance. Negatives pin the fail-closed value
and slot-index restrictions, including owned (`self` by value) receivers,
which move the slot root during value evaluation and must not exchange.
"""
import argparse
import tempfile
from pathlib import Path

from sweat_cases import Cases

ROOT = Path(__file__).resolve().parents[1]

# A drop-counting resource whose tags are short (SSO) unless noted; drop ids
# are unique so sums identify exactly which instances were dropped.
SECRET = """
use std.mem (replace)
struct Secret { id: Int, tag: String }
var drops: Int = 0
impl Drop for Secret { fn drop(inout self) { drops += self.id } }
fn sec(id: Int) -> Secret { Secret(id: id, tag: "t") }
"""


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--compiler", type=Path, default=ROOT / "build/sweat-stage2")
    with tempfile.TemporaryDirectory() as directory:
        cases = Cases(parser.parse_args().compiler, directory)

        cases.run(cases.source("replace_index_order", """
use std.mem (replace)
fn bump(inout i: USize) -> Int { i += 1usize; 99 }
fn main() {
  var xs: List[Int] = List.empty()
  xs.push(10); xs.push(20)
  let before = xs
  var i = 0usize
  let old = replace(inout xs[i], bump(inout i))
  assert i == 1usize && old == 10 && xs[0] == 99 && xs[1] == 20
  assert before[0] == 10
  var indices: List[USize] = List.empty()
  indices.push(1usize)
  let last = replace(inout xs[indices[0]], bump(inout indices[0]))
  assert indices[0] == 2usize && last == 20 && xs[1] == 99
}
"""), desktop=True)
        for name, value in (("replace_before_fail", "risky()?"), ("replace_before_io", "announce()")):
            cases.run(cases.source(name, """
use std.mem (replace)
use std.io (println)
error E
fn risky() fails E -> Int { fail E }
fn announce() io -> Int { println("value"); 2 }
fn change(inout xs: List[Int]) io fails E -> Int {
  replace(inout xs[1usize], %s)
}
fn main() io {
  var xs: List[Int] = List.empty()
  xs.push(1)
  let _ = change(inout xs)
}
""" % value), panic=f"index out of bounds at {directory}/{name}.swt:8")

        # Tuple element slot + whole-local move of another local, exact drops.
        cases.run(cases.source("tuple_and_whole", SECRET + """
fn main() io {
  if true {
    var t = (7, sec(1))
    let old = replace(inout t.1, sec(2))
    assert old.id == 1 && t.0 == 7 && t.1.id == 2 && drops == 0
    var x = sec(10)
    var y = sec(20)
    let old2 = replace(inout x, y)
    assert old2.id == 10 && x.id == 20 && drops == 0
    let _ = replace(inout x, sec(30))
    assert drops == 20
  }
  assert drops == 63
}
"""))
        # Box nested in a List, slot through box deref + tuple projection.
        cases.run(cases.source("box_in_list", SECRET + """
struct HP { pair: (Int, Secret), tag: Int }
fn main() io {
  if true {
    var xs: List[Box[HP]] = List.empty()
    xs.push(Box.new(HP(pair: (5, sec(1)), tag: 9)))
    let old = replace(inout xs[0usize].pair.1, sec(2))
    assert old.id == 1 && xs[0usize].pair.1.id == 2 && xs[0usize].pair.0 == 5
  }
  assert drops == 3
}
"""))
        # inout parameter slot; a `ref` receiver in the value is a plain read.
        cases.run(cases.source("inout_and_ref_receiver", SECRET + """
struct Holder { secret: Secret, nw: Secret }
impl Holder {
  pub fn make_secret(ref self) -> Secret { sec(7) }
}
fn f(inout h: Holder) -> Secret { replace(inout h.secret, h.make_secret()) }
fn main() io {
  if true {
    var h = Holder(secret: sec(1), nw: sec(2))
    let old = f(inout h)
    assert old.id == 1 && h.secret.id == 7 && h.nw.id == 2 && drops == 0
  }
  assert drops == 10
}
"""))
        # String field self-value is a retain copy (not a move): balanced,
        # and CoW aliases are unaffected by later mutation of the slot.
        cases.run(cases.source("string_self_field_cow", """
use std.mem (replace)
use std.rt (heap_live_count)
struct HS { s: String, other: String }
fn text() -> String { "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" + "b" }
fn main() io {
  assert heap_live_count() == 0u64
  if true {
    var h = HS(s: text(), other: text())
    let old = replace(inout h.s, h.s)
    assert old.len() == 33usize && h.s.len() == 33usize
    h.s = h.s + "!"
    assert h.s.len() == 34usize && h.other.len() == 33usize && old.len() == 33usize
  }
  assert heap_live_count() == 0u64
}
"""))
        # Scalar results in nested contexts (index, call arg, tuple) and a
        # slot index that reads the slot root itself.
        cases.run(cases.source("nested_scalar", """
use std.mem (replace)
fn plus(v: Int) -> Int { v + 1 }
fn main() io {
  var x = 1
  var ys: List[Int] = List.empty()
  ys.push(0); ys.push(0); ys.push(0)
  ys[replace(inout x, 41)] = 9
  assert x == 41 && ys[1] == 9
  let a = plus(replace(inout x, 100))
  assert a == 42 && x == 100
  let t = (replace(inout x, 7), replace(inout x, 8))
  assert t.0 == 100 && t.1 == 7 && x == 8
  var xs: List[Int] = List.empty()
  xs.push(1); xs.push(0); xs.push(2)
  let old = replace(inout xs[xs[0usize]], 99)
  assert old == 0 && xs[1usize] == 99
}
"""))
        cases.run(cases.source("scalar_tuple_desktop", """
use std.mem (replace)
fn main() io {
  var t = (1, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
  let old = replace(inout t.1, "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
  assert old.len() == 32usize && t.1.len() == 32usize && t.0 == 1
}
"""), desktop=True)
        # A failure inside a partially built tuple value temp drops the
        # completed element once and leaves the slot untouched.
        cases.run(cases.source("partial_fail_value", SECRET + """
error E1
fn risky() fails E1 -> Int { fail E1 }
fn wrap(inout slot: (Secret, Int)) fails E1 -> (Secret, Int) {
  replace(inout slot, (sec(2), risky()?))
}
fn main() io {
  var t = (sec(1), 0)
  match wrap(inout t) {
    .ok(_) { assert false }
    .err(_) { assert t.0.id == 1 && drops == 2 }
  }
}
"""))

        # --- Negatives -------------------------------------------------
        # Whole-root self-value moves the slot into the value temp.
        cases.reject("whole_self", SECRET + """
fn main() io {
  var x = sec(1)
  let old = replace(inout x, x)
  assert old.id == 1
}
""", "E1048")
        # Owned receiver method moves the slot root during value evaluation.
        cases.reject("owned_receiver_whole", SECRET + """
impl Secret {
  pub fn fresh(self) -> Secret { sec(7) }
}
fn main() io {
  var x = sec(1)
  let old = replace(inout x, x.fresh())
  assert old.id == 1
}
""", "E1048")
        # Owned receiver on an ancestor of a field slot.
        cases.reject("owned_receiver_ancestor", SECRET + """
struct Holder { secret: Secret, nw: Secret }
impl Holder {
  pub fn make_secret(self) -> Secret { sec(7) }
}
fn main() io {
  var h = Holder(secret: sec(1), nw: sec(2))
  let old = replace(inout h.secret, h.make_secret())
  assert old.id == 1
}
""", "E1048")
        # Owned property getter (zero-arg owned method) on the slot root.
        cases.reject("owned_property", SECRET + """
impl Secret {
  pub fn fresh(self) -> Secret { sec(7) }
}
fn main() io {
  var x = sec(1)
  let old = replace(inout x, x.fresh)
  assert old.id == 1
}
""", "E1048")
        # A resource field self-value is a stock partial move (E1044).
        cases.reject("self_field_secret", SECRET + """
struct Holder { secret: Secret, nw: Secret }
fn main() io {
  var h = Holder(secret: sec(1), nw: sec(2))
  let old = replace(inout h.secret, h.secret)
  assert old.id == 1
}
""", "E1044")
        # User code in a slot index is evaluated with the slot staged.
        cases.reject("index_call", SECRET + """
fn pick() -> USize { 0usize }
fn main() io {
  var xs: List[Secret] = List.empty()
  xs.push(sec(1))
  let old = replace(inout xs[pick()], sec(2))
  assert old.id == 1
}
""", "E1048")
        # Temporary slots have no named mutable place.
        cases.reject("temporary_slot", SECRET + """
struct Holder { secret: Secret }
fn mk() -> Holder { Holder(secret: sec(1)) }
fn main() io {
  let old = replace(inout mk().secret, sec(2))
  assert old.id == 1
}
""", "E0601")
        # A `ref` parameter slot is not a mutable place.
        cases.reject("ref_param_slot", SECRET + """
fn f(ref t: (Int, Secret)) -> Secret { replace(inout t.1, sec(2)) }
fn main() io {
  var t = (7, sec(1))
  let old = f(ref t)
  assert old.id == 1
}
""", "E0660")
        # Compound assignment reloads its destination after the RHS, so a
        # scalar self-replace stays sequential and balanced.
        cases.run(cases.source("compound_self_scalar", """
use std.mem (replace)
fn main() io {
  var x = 10
  x += replace(inout x, 100)
  assert x == 110
}
"""))
        # Indexed assignment materializes the RHS into a temporary first,
        # so replacing the very element being assigned is also safe: the
        # returned old element is then stored back.
        cases.run(cases.source("index_self_assign", """
use std.mem (replace)
fn main() io {
  var xs: List[Int] = List.empty()
  xs.push(10); xs.push(20)
  xs[0usize] = replace(inout xs[0usize], 99)
  assert xs[0usize] == 10 && xs[1usize] == 20
}
"""))
        # An overloaded operator on a disjoint stored field may run while
        # replacing a sibling field.
        cases.run(cases.source("value_op_disjoint_field", SECRET + """
struct Wv { n: Int }
impl Wv { pub fn add(inout self, rhs: Int) -> Secret { self.n += rhs; sec(9) } }
struct H { secret: Secret, wv: Wv }
fn main() io {
  if true {
    var h = H(secret: sec(1), wv: Wv(n: 10))
    let old = replace(inout h.secret, h.wv + 1)
    assert old.id == 1 && h.secret.id == 9 && h.wv.n == 11 && drops == 0
  }
  assert drops == 10
}
"""))

        # --- Negatives: exclusive slot (moved / borrowed / packed) ----------
        # A live `ref` binding of the slot root blocks the exchange.
        cases.reject("live_borrow", SECRET + """
fn main() io {
  var x = sec(1)
  let r = ref x
  let old = replace(inout x, sec(2))
  assert old.id == 1 && r.id == 2
}
""", "E1048")
        # A live borrow of the parent blocks a field exchange too.
        cases.reject("live_borrow_parent", SECRET + """
struct Holder { secret: Secret, nw: Secret }
fn main() io {
  var h = Holder(secret: sec(1), nw: sec(2))
  let r = ref h
  let old = replace(inout h.secret, sec(3))
  assert old.id == 1 && r.nw.id == 2
}
""", "E1048")
        # Passing the slot by `ref` into the value would borrow it during
        # evaluation, before the exchange.
        cases.reject("value_ref_arg_slot", SECRET + """
fn peek(ref s: Secret) -> Secret { sec(s.id + 8) }
fn main() io {
  var x = sec(1)
  let old = replace(inout x, peek(ref x))
  assert old.id == 1
}
""", "E1048")
        # A moved whole slot (plain or through a moved parent) is not a
        # valid slot.
        cases.reject("moved_slot", SECRET + """
fn main() io {
  var x = sec(1)
  var y = x
  let old = replace(inout x, sec(2))
  assert old.id == 1 && y.id == 1
}
""", "E1044")
        cases.reject("moved_parent_slot", SECRET + """
struct Holder { secret: Secret, nw: Secret }
fn main() io {
  var h = Holder(secret: sec(1), nw: sec(2))
  var y = h
  let old = replace(inout h.secret, sec(3))
  assert old.id == 1 && y.secret.id == 1
}
""", "E1044")
        # An aligned field of a packed struct has no aligned address to
        # exchange through.
        cases.reject("packed_field_slot", """
use std.mem (replace)
@repr(C, packed)
struct P { a: U8, v: Int }
fn main() io {
  var p = P(a: 1u8, v: 10)
  let old = replace(inout p.v, 20)
  assert old == 10 && p.v == 20
}
""", "E1703")
        # Plain assignment straight into the replaced destination would
        # reuse that address as the result temporary and leak the old
        # value; bind the result first instead.
        cases.reject("self_assign_whole", SECRET + """
fn main() io {
  var x = sec(1)
  x = replace(inout x, sec(2))
  assert x.id == 1
}
""", "E1048")
        cases.reject("self_assign_field", SECRET + """
struct Holder { secret: Secret, nw: Secret }
fn main() io {
  var h = Holder(secret: sec(1), nw: sec(2))
  h.secret = replace(inout h.secret, sec(3))
  assert h.secret.id == 1
}
""", "E1048")
        # Sibling borrowed arguments of the enclosing call alias the slot
        # that a `replace` argument exchanges.
        cases.reject("enclosing_inout_alias", SECRET + """
fn bump(inout s: Secret, old: Secret) -> Int { s.id = s.id + 100; old.id }
fn main() io {
  var x = sec(1)
  let n = bump(inout x, replace(inout x, sec(2)))
  assert n == 1 && x.id == 102
}
""", "E1040")
        cases.reject("enclosing_ref_alias", SECRET + """
fn pair2(ref s: Secret, old: Secret) -> Int { s.id + old.id }
fn main() io {
  var x = sec(1)
  let n = pair2(ref x, replace(inout x, sec(2)))
  assert n == 3 && x.id == 2
}
""", "E1040")
        # An `inout` operator overload on the slot's parent runs user code
        # against the parent while the value is being produced.
        cases.reject("value_op_inout_parent", SECRET + """
struct W { n: Int, secret: Secret }
impl W { pub fn add(inout self, rhs: Int) -> Secret { self.n += rhs; sec(9) } }
fn main() io {
  var w = W(n: 10, secret: sec(1))
  let old = replace(inout w.secret, w + 1)
  assert old.id == 1
}
""", "E1048")
        # An overloaded operator in a slot index runs user code while the
        # slot address is staged.
        cases.reject("index_op_overload", """
use std.mem (replace)
struct K { v: USize }
impl K { pub fn add(inout self, rhs: USize) -> USize { self.v += rhs; self.v } }
fn main() io {
  var xs: List[Int] = List.empty()
  xs.push(10); xs.push(20)
  var k = K(v: 0usize)
  let old = replace(inout xs[k + 1usize], 99)
  assert old == 20 && xs[1usize] == 99
}
""", "E1048")
        # Assignment to a disjoint field may store the exchanged value:
        # the destination and the slot are different places.
        cases.run(cases.source("field_assign_disjoint_replace", SECRET + """
struct Holder { secret: Secret, nw: Secret }
fn main() io {
  if true {
    var h = Holder(secret: sec(1), nw: sec(10))
    h.nw = replace(inout h.secret, sec(3))
    assert h.nw.id == 1 && h.secret.id == 3 && drops == 10
  }
  assert drops == 14
}
"""))
        # Box-field assignment materializes the RHS first, like list
        # indexing, so storing the old box content back is balanced.
        cases.run(cases.source("box_field_self_assign", SECRET + """
struct Holder { secret: Secret, n: Int }
fn main() io {
  if true {
    var b = Box.new(Holder(secret: sec(1), n: 7))
    b.secret = replace(inout b.secret, sec(2))
    assert b.secret.id == 1 && b.n == 7
  }
  assert drops == 3
}
"""))
        # Repeated exchange of the same slot in a loop (optimizer and
        # register-allocation barriers must keep every exchange).
        cases.run(cases.source("loop_replace", SECRET + """
fn main() io {
  if true {
    var x = sec(1)
    for i in 0..3 {
      let old = replace(inout x, sec(10 + i))
      var want = 9 + i
      if i == 0 { want = 1 }
      assert old.id == want
    }
    assert x.id == 12
  }
  assert drops == 34
}
"""))
        # A disjoint replace as the value of another replace moves the
        # exchanged temporary instead of copying it.
        cases.run(cases.source("nested_disjoint_value", SECRET + """
fn main() io {
  if true {
    var x = sec(1)
    var y = sec(10)
    let oldy = replace(inout y, replace(inout x, sec(2)))
    assert oldy.id == 10 && y.id == 1 && x.id == 2
  }
  assert drops == 13
}
"""))
        # Two exchanges of one slot in a tuple run left to right.
        cases.run(cases.source("two_replaces_tuple", SECRET + """
fn main() io {
  if true {
    var x = sec(1)
    let t = (replace(inout x, sec(2)), replace(inout x, sec(3)))
    assert t.0.id == 1 && t.1.id == 2 && x.id == 3
  }
  assert drops == 6
}
"""))
        # A failure after a disjoint inner exchange drops the inner old
        # value once, commits that exchange, and leaves the outer slot.
        cases.run(cases.source("disjoint_nested_fail", SECRET + """
error E1
fn risky() fails E1 -> Int { fail E1 }
fn wrap(inout a: Secret, inout b: Secret) fails E1 -> Secret {
  replace(inout a, sec(replace(inout b, sec(20)).id + risky()?))
}
fn main() io {
  var a = sec(1)
  var b = sec(10)
  match wrap(inout a, inout b) {
    .ok(_) { assert false }
    .err(_) { assert a.id == 1 && b.id == 20 && drops == 10 }
  }
}
"""))
        # Slice and global slots have no stable named place to exchange.
        cases.reject("slice_slot", """
use std.mem (replace)
fn main() io {
  var xs: List[Int] = List.empty()
  xs.push(1); xs.push(2)
  let old = replace(inout xs[0..1], 9)
  assert old == 1
}
""", "E1048")
        cases.reject("global_slot", """
use std.mem (replace)
var g: Int = 1
fn main() io {
  let old = replace(inout g, 2)
  assert old == 1 && g == 2
}
""", "E0601")

        # --- Borrowed `dyn` destinations must obey the same lifetime
        # gate as assignment (`check_dyn_storage`): only a variable in
        # this scope may receive a borrowed trait object by exchange.
        dyn = """
module main
use std.mem (replace)
trait Read { fn read(ref self) -> Int }
struct Item { n: Int }
impl Read for Item { fn read(ref self) -> Int { self.n } }
struct Holder { d: dyn Read }
"""
        cases.reject("dyn_inout_field", dyn + """
fn bad(inout h: Holder, d: dyn Read) { let _ = replace(inout h.d, d) }
fn main() {}
""", "E1042")
        cases.reject("dyn_inner_scope_owner", dyn + """
fn main() {
  var x = Item(n: 1)
  var d: dyn Read = ref x
  if true { let y = Item(n: 2); let r: dyn Read = ref y; let _ = replace(inout d, r) }
  assert d.read() == 2
}
""", "E1042")
        cases.reject("dyn_list_element", dyn + """
fn main() {
  var x = Item(n: 1)
  var ds: List[dyn Read] = List.empty()
  ds.push(ref x)
  if true { let y = Item(n: 2); let _ = replace(inout ds[0], ref y) }
  assert ds[0].read() == 2
}
""", "E1042")
        cases.reject("dyn_local_field", dyn + """
fn main() {
  var x = Item(n: 1)
  var y = Item(n: 2)
  var h = Holder(d: ref x)
  let _ = replace(inout h.d, ref y)
  assert h.d.read() == 2
}
""", "E1042")
        cases.reject("dyn_tuple_slot", dyn + """
fn main() {
  var x = Item(n: 1)
  var t: (Int, dyn Read) = (0, ref x)
  if true { let y = Item(n: 2); let _ = replace(inout t.1, ref y) }
  assert t.1.read() == 2
}
""", "E1042")
        cases.reject("dyn_generic_slot", dyn + """
fn put[T](inout slot: T, v: T) { let _ = replace(inout slot, v) }
fn bad(inout h: Holder, d: dyn Read) { put(inout h.d, d) }
fn main() {}
""", "E1042")
        cases.reject("dyn_aggregate_copy", dyn + """
fn bad(inout h: Holder, src: Holder) { let _ = replace(inout h.d, src.d) }
fn main() {}
""", "E1042")
        # The assignment-analogous positive: a same-scope local variable
        # may be exchanged with another borrowed trait object.
        cases.run(cases.source("dyn_same_scope_local", dyn + """
fn bad(din: dyn Read) -> Int {
  var x = Item(n: 1)
  var d: dyn Read = ref x
  let old = replace(inout d, din)
  assert old.read() == 1 && d.read() == din.read()
  d.read()
}
fn main() {
  let x = Item(n: 3)
  assert bad(ref x) == 3
}
"""))
        # --- Audit follow-ups: enclosing-call alias check coverage -------
        # Operator overloads are calls too: a ref/inout operand handed to
        # the operator together with a slot exchanged for the other
        # operand must be rejected exactly like a plain function call.
        cases.reject("enclosing_operator_ref_alias", SECRET + """
struct W { secret: Secret }
impl W { pub fn add(ref self, rhs: Secret) -> Int { self.secret.id + rhs.id } }
fn main() io {
  var w = W(secret: sec(1))
  let n = w + replace(inout w.secret, sec(2))
  assert n == 3
}
""", "E1040")
        cases.reject("enclosing_operator_inout_alias", SECRET + """
struct W { secret: Secret }
impl W { pub fn add(inout self, rhs: Secret) -> Int { self.secret.id = self.secret.id + 100; rhs.id } }
fn main() io {
  var w = W(secret: sec(1))
  let n = w + replace(inout w.secret, sec(2))
  assert n == 1 && w.secret.id == 102
}
""", "E1040")
        cases.reject("enclosing_eq_alias", SECRET + """
struct W { secret: Secret }
impl W { pub fn eq(ref self, rhs: W) -> Bool { self.secret.id == rhs.secret.id } }
fn main() io {
  var w = W(secret: sec(1))
  let b = w == replace(inout w, W(secret: sec(2)))
  assert b == false
}
""", "E1040")
        # A replace evaluated for the receiver exchanges before the call,
        # so a sibling ref argument aliasing the slot is the same hazard
        # as a replace evaluated for an argument.
        cases.reject("replace_in_receiver_ref_sibling", SECRET + """
impl Secret { pub fn peek2(ref self, ref other: Secret) -> Int { other.id } }
fn main() io {
  var x = sec(1)
  let n = replace(inout x, sec(2)).peek2(ref x)
  assert n == 2
}
""", "E1040")
        # Compound assignment reloads its destination after the RHS, so
        # an operator compound self-replace stays sequential and balanced:
        # the add mutates the reloaded (new) value, its result replaces
        # it (dropping the mutated value), and the returned old value is
        # consumed as the add operand.
        cases.run(cases.source("compound_operator_self_replace", SECRET + """
struct Acc { secret: Secret }
impl Acc { pub fn add(inout self, rhs: Acc) -> Acc { self.secret.id = self.secret.id + 100; Acc(secret: sec(7)) } }
fn main() io {
  if true {
    var a = Acc(secret: sec(1))
    a += replace(inout a, Acc(secret: sec(2)))
    assert a.secret.id == 7 && drops == 103
  }
  assert drops == 110
}
"""))
        # Option[Secret] whole-slot exchange: payload drop follows the
        # variant actually returned, in both directions.
        cases.run(cases.source("option_slot_exact_drops", SECRET + """
fn main() io {
  if true {
    var o: Option[Secret] = Option.some(sec(1))
    let old = replace(inout o, Option.some(sec(2)))
    match old { .some(s) { assert s.id == 1 } .none { assert false } }
    assert drops == 1
    let old2 = replace(inout o, Option.none)
    match old2 { .some(s) { assert s.id == 2 } .none { assert false } }
    assert drops == 3
  }
  assert drops == 3
}
"""))
        # A `?` failing after a replace argument was evaluated drops the
        # returned old value exactly once; the exchange stays committed.
        cases.run(cases.source("fail_after_replace_call_arg", SECRET + """
error E1
fn risky() fails E1 -> Int { fail E1 }
fn wrap(old: Secret, n: Int) fails E1 -> Int { old.id + n }
fn eval(inout x: Secret) fails E1 -> Int { wrap(replace(inout x, sec(2)), risky()?)? }
fn main() io {
  var t = sec(1)
  match eval(inout t) {
    .ok(_) { assert false }
    .err(_) { assert t.id == 2 && drops == 1 }
  }
}
"""))
        # Zero-sized slots exchange no bytes; a sibling element proves the
        # slot address and result temporary are still formed correctly.
        cases.run(cases.source("zst_tuple_slot", SECRET + """
struct Z { u: Unit }
impl Drop for Z { fn drop(inout self) { drops += 1 } }
fn main() io {
  if true {
    var t = (Z(u: ()), 7)
    let old = replace(inout t.0, Z(u: ()))
    assert t.1 == 7 && drops == 0
    let u = replace(inout t.1, 8)
    assert u == 7 && t.1 == 8
    let _ = old
    assert drops == 1
  }
  assert drops == 2
}
"""))
        cases.run(cases.source("zst_drop", SECRET + """
struct Z { u: Unit }
impl Drop for Z { fn drop(inout self) { drops += 1 } }
fn consume(v: Z) { let _ = v }
fn main() io {
  if true {
    let a = Z(u: ())
    var b = a
    let old = replace(inout b, Z(u: ()))
    assert drops == 0
    consume(old)
    assert drops == 1
    let _ = replace(inout b, Z(u: ()))
    assert drops == 2
    var xs: List[Z] = List.empty()
    xs.push(Z(u: ()))
    xs.push(b)
    assert drops == 2 && xs.len() == 2usize
  }
  assert drops == 4
}
"""))
        cases.run(cases.source("zst_transfer", SECRET + """
var calls: Int = 0
struct Z { u: Unit }
impl Drop for Z { fn drop(inout self) { drops += 1 } }
fn make() -> Z { calls += 1; Z(u: ()) }
fn choose(c: Bool) -> Z { if c { make() } else { return make() } }
fn main() io {
  if true {
    var a = choose(true)
    assert calls == 1 && drops == 0
    a = make()
    assert calls == 2 && drops == 1
    let b = choose(false)
    a = b
    assert calls == 3 && drops == 2
    let old = replace(inout a, make())
    assert calls == 4 && drops == 2
    let boxed = Box.new(make())
    assert calls == 5 && drops == 2
  }
  assert drops == 5
}
"""))
        cases.run(cases.source("zst_call_and_fallback", SECRET + """
struct Z { u: Unit }
impl Drop for Z { fn drop(inout self) { drops += 1 } }
error E
fn risky() fails E -> Z { fail E }
fn consume(z: Z) { let _ = z }
fn identity[T](z: T) -> T { z }
fn stop(z: Z, x: Z) { assert false }
fn partial() fails E -> Unit {
  stop(identity(Z(u: ())), risky()?)
}
fn main() {
  if true {
    let z = risky() else { Z(u: ()) }
    assert drops == 0
    consume(if false { Z(u: ()) } else { z })
    assert drops == 1
    assert partial().is_err()
    assert drops == 2
    var xs: List[Z] = List.empty()
    xs.push(Z(u: ()))
    xs[0] = identity(Z(u: ()))
    assert drops == 3
  }
  assert drops == 4
}
"""))
        print("std.mem.replace ownership, nesting and restriction checks passed")


if __name__ == "__main__":
    main()
