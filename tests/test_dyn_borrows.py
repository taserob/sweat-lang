"""Borrowed trait objects stay inside the lifetime of their concrete owner."""
import argparse
import tempfile
from pathlib import Path

from sweat_cases import Cases

ROOT = Path(__file__).resolve().parents[1]
TYPES = """module main
trait Read { fn read(ref self) -> Int }
struct Item { n: Int }
impl Read for Item { fn read(ref self) -> Int { self.n } }
struct Holder { d: dyn Read }
struct Row { item: Item }
fn visit(d: dyn Read) -> Int { d.read() }
"""
RESOURCE = """
var drops: Int = 0
struct Owned { text: String }
impl Read for Owned {
  fn read(ref self) -> Int { assert self.text == "alive"; 7 }
}
impl Drop for Owned { fn drop(inout self) { drops += 1 } }
fn make_owned() -> Owned { Owned(text: "al" + "ive") }
fn eat(x: Owned) {}
"""
RUN = """
var shared: Item = Item(n: 40)
fn global_reader() -> dyn Read { ref shared }
fn make(n: Int) -> Item { Item(n: n) }
fn borrow(inout item: Item) -> Int {
  let local: dyn Read = ref item
  local.read()
}
fn plus(d: dyn Read, n: Int) -> Int { d.read() + n }
fn fail_now() fails Int -> Int { fail 53 }
fn early() fails Int -> Int { plus(ref make_owned(), fail_now()?) }
fn scoped() {
  let owner = make_owned()
  if true {
    let held: dyn Read = ref owner
    let h = Holder(d: held)
    assert visit(h.d) == 7 && drops == 0
  }
  eat(owner)
}
fn main() {
  scoped()
  assert drops == 1
  let first = visit(make_owned())
  assert first == 7 && drops == 2
  let second = visit(ref make_owned())
  assert second == 7 && drops == 3
  match early() { .err(code) { assert code == 53 } .ok(_) { assert false } }
  assert drops == 4
  var x = Item(n: 1)
  assert borrow(inout x) == 1
  let xs = [Row(item: Item(n: 2)), Row(item: Item(n: 3))]
  let a: dyn Read = ref xs[1].item
  let b: dyn Read = ref make(4)
  var d: dyn Read = ref x
  assert d.read() == 1
  d = a
  var readers: List[dyn Read] = List.empty()
  readers.push(ref xs[0].item)
  (inout readers).push(a)
  readers.push(b)
  var sum = 0
  for r in readers { sum += r.read() }
  assert sum == 9 && d.read() == 3 && global_reader().read() == 40
  var items: List[Item] = List.empty()
  items.push(Item(n: 9))
  assert visit(items[0]) == 9
  items.push(Item(n: 10))
  assert visit(ref items[1]) == 10
}
"""

TRY_ARGUMENT = """
fn open(good: Bool) fails Int -> Owned {
  if good { return make_owned() }
  fail 42
}
fn maybe(good: Bool) -> Option[Owned] {
  if good { return Option.some(make_owned()) }
  Option.none
}
fn twice(d: dyn Read) -> Int {
  var xs: List[Holder] = List.empty()
  xs.push(Holder(d: d))
  xs.push(Holder(d: d))
  xs[0].d.read() + xs[1].d.read()
}
fn together(first: dyn Read, second: dyn Read) -> Int {
  twice(first) + twice(second)
}
fn results() fails Int -> Unit {
  var i = 0
  while i < 10 {
    assert twice(ref open(true)?) == 14
    i++
    assert drops == i
  }
  for j in 0..10 {
    assert together(open(true)?, ref open(true)?) == 28
    assert drops == 12 + 2*j
  }
  let _ = together(open(true)?, ref open(false)?)
}
fn options() -> Option[Int] {
  for _ in 0..3 { assert twice(maybe(true)?) == 14 }
  Option.some(together(ref maybe(true)?, maybe(false)?))
}
fn main() {
  match results() { .err(code) { assert code == 42 } .ok(_) { assert false } }
  assert drops == 31
  assert options().is_none()
  assert drops == 35
}
"""

SAME_CALL = """
var one: Item = Item(n: 1)
var two: Item = Item(n: 2)
fn pair(d: dyn Read, v: Int) -> Int { d.read() + v }
fn bump(inout x: Item) -> Int { x.n += 1; 1 }
fn inc(d: dyn Read, inout other: Item) { other.n += d.read() }
fn change(inout x: Owned) -> Int { x = make_owned(); 2 }
fn index(inout i: USize) -> USize { let before = i; i += 1usize; before }
fn replace_all(inout xs: List[Item]) -> Int {
  xs = List.from([Item(n: 42)])
  for i in 0..64 { xs.push(Item(n: -1)) }
  1
}
fn main() {
  // A direct dyn argument, like a ref argument, binds the current owner
  // after evaluating later arguments. The index is evaluated only once.
  var x = Item(n: 3)
  assert pair(ref x, bump(inout x)) == 5
  assert pair(x, bump(inout x)) == 6
  var i = 0usize
  var xs = List.from([Item(n: 11)])
  assert pair(ref xs[index(inout i)], replace_all(inout xs)) == 43
  assert i == 1usize
  xs[0].n = 20
  assert pair(xs[0], replace_all(inout xs)) == 43
  var y = make_owned()
  assert pair(ref y, change(inout y)) == 9 && drops == 1
  eat(y)
  assert drops == 2
  inc(ref one, inout two)
  assert two.n == 3
}
"""


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--compiler", type=Path, default=ROOT / "build/sweat-stage2")
    with tempfile.TemporaryDirectory() as tmp:
        cases = Cases(parser.parse_args().compiler, tmp)
        cases.run(cases.source("dyn_local", TYPES + RESOURCE + RUN))
        cases.run(cases.source("dyn_try_argument", TYPES + RESOURCE + TRY_ARGUMENT))
        cases.run(cases.source("dyn_same_call", TYPES + RESOURCE + SAME_CALL))
        for name, idx, stdout in (("dyn_initial", 1, ""), ("dyn_final", 0, "shrink\n")):
            source = cases.source(name, TYPES.replace("module main", "module main\nuse std.io (println)") + """
fn pair(d: dyn Read, v: Int) -> Int { d.read() + v }
fn shrink(inout xs: List[Item]) io -> Int { println("shrink"); xs = List.empty(); 0 }
fn main() io {
  var xs = List.from([Item(n: 3)])
  let _ = pair(ref xs[%d], shrink(inout xs))
}
""" % idx)
            line = source.read_text().split("let _ = pair")[0].count("\n") + 1
            cases.run(source, stdout=stdout, panic=f"index out of bounds at {source}:{line}")
        for name, body, code in (
            ("move_during_call", "pair(ref x, consume(x))", "E1044"),
            ("writer", "both(ref x, inout x)", "E1040"),
            ("writer_bare", "both(x, inout x)", "E1040"),
            ("writer_global", "globals(ref g, inout g)", "E1040"),
            ("nested_holder", "held(Holder(d: ref x), change(inout x))", "E1048"),
        ):
            cases.reject(name, TYPES + RESOURCE + """
var g: Item = Item(n: 1)
fn consume(x: Owned) -> Int { 1 }
fn change(inout x: Owned) -> Int { x = make_owned(); 2 }
fn pair(d: dyn Read, v: Int) {}
fn held(h: Holder, v: Int) {}
fn both(d: dyn Read, inout x: Owned) {}
fn globals(d: dyn Read, inout x: Item) {}
fn main() { var x = make_owned(); %s }
""" % body, code)
        for name, source in {
            "return_local": "fn bad() -> dyn Read { let x = Item(n: 1); ref x }",
            "return_param": "fn bad(d: dyn Read) -> dyn Read { d }",
            "return_ref": "fn bad(ref x: Item) -> dyn Read { return ref x }",
            "return_list": """fn bad(d: dyn Read) -> List[dyn Read] {
  var xs: List[dyn Read] = List.empty(); xs.push(d); xs
}""",
            "generic": "fn copy[T](a: T) -> T { a }\nfn bad(d: dyn Read) { let _ = copy(Holder(d: d)) }",
            "nested": """fn bad(h: Holder) -> Option[([Holder; 1], Int)] {
  Option.some(([h], 1))
}""",
            "overwrite": "fn bad(inout h: Holder, d: dyn Read) { h.d = d }",
            "stash": "var saved: Option[dyn Read] = Option.none\nfn bad(d: dyn Read) { saved = Option.some(d) }",
            "list_param": "fn bad(inout xs: List[dyn Read], d: dyn Read) { xs.push(d) }",
            "list_extend": "fn bad(inout xs: List[Holder], ys: List[Holder]) { xs.extend(ys) }",
            "pattern": """fn bad(opt: Option[dyn Read], inout h: Holder) {
  match opt { .some(d) { h = Holder(d: d) } .none {} }
}""",
            "box": "fn bad(d: dyn Read) { let b = Box.new(Holder(d: d)); let _ = b.get() }",
            "channel": "fn bad(d: dyn Read) async { let c: Channel[Holder] = Channel.new(1usize); c.send(Holder(d: d)) }",
            "closure": "fn bad(h: Holder) { let cb = fn() -> Int { h.d.read() }; let _ = cb() }",
            "callback": "fn bad() { let cb = fn() -> dyn Read { let x = Item(n: 1); ref x }; let _ = cb() }",
            "perform": "effect Inspect { fn see(x: Holder) -> Int }\nfn bad(h: Holder) Inspect -> Int { perform Inspect.see(h) }",
            "resume": """effect Ask { fn get() -> Holder }
fn bad() -> Int {
  handle { let h = perform Ask.get(); h.d.read() } with Ask {
    fn get(resume) { let x = Item(n: 1); resume(Holder(d: ref x)) }
  }
}""",
        }.items():
            cases.reject(name, TYPES + source + "\nfn main() {}\n", "E1042")
        for name, body in {
            "arm": "let d: dyn Read = if true { let y = Item(n: 2); ref y } else { ref x }",
            "copy_out": "var d: dyn Read = ref x; if true { let y = Item(n: 2); let r: dyn Read = ref y; d = r }",
            "push_out": "var xs: List[dyn Read] = List.empty(); if true { let y = Item(n: 2); xs.push(ref y) }",
            "loop": "let d = loop { let y = Item(n: 2); let r: dyn Read = ref y; break r }",
            "list_element": "let xs = List.from([x]); let d: dyn Read = ref xs[0]",
            "box_field": "let b = Box.new(Row(item: x)); let d: dyn Read = ref b.item",
            "temporary": "let d: dyn Read = ref make_owned()",
        }.items():
            cases.reject(name, TYPES + RESOURCE + "\nfn main() { let x = Item(n: 1); " + body + " }\n", "E1042")
        for name, body in {
            "try_local": "let d: dyn Read = ref open(true)?",
            "try_push": "var xs: List[dyn Read] = List.empty(); xs.push(ref open(true)?)",
            "try_outer": "var xs: List[Holder] = List.empty(); for _ in 0..2 { xs.push(Holder(d: ref open(true)?)) }",
            "try_return": "return ref open(true)?",
        }.items():
            ty = "dyn Read" if name == "try_return" else "Unit"
            cases.reject(name, TYPES + RESOURCE + TRY_ARGUMENT
                         + f"fn bad() fails Int -> {ty} {{ {body} }}\n", "E1042")
        cases.reject("try_drop_io", TYPES + """
struct Loud { n: Int }
impl Read for Loud { fn read(ref self) -> Int { self.n } }
impl Drop for Loud { fn drop(inout self) io {} }
fn open() fails Int -> Loud { Loud(n: 7) }
fn bad() fails Int -> Int { visit(open()?) }
fn main() {}
""", "E0801")
        for name, body in {
            "move": "let d: dyn Read = ref x; eat(x)",
            "move_holder": "let h = Holder(d: ref x); eat(x)",
            "move_push": "var ds: List[dyn Read] = List.empty(); ds.push(ref x); eat(x)",
            "move_assign": "var d: dyn Read = ref y; d = ref x; eat(x)",
            "mutate": "let d: dyn Read = ref x; x.text = \"gone\"",
        }.items():
            cases.reject(name, TYPES + RESOURCE + "\nfn main() { var x = make_owned(); let y = Item(n: 1); " + body + " }\n", "E1048")
        cases.reject("spawn", TYPES + """
fn task(h: Holder) async { let _ = h.d.read() }
fn main() async { let x = Item(n: 2); scope { spawn task(Holder(d: ref x)) } }
""", "E1203")
        for receiver in ("self", "inout self"):
            cases.reject("receiver", TYPES.replace("ref self", receiver) + "\nfn main() {}\n", "E0601")
        print("Borrowed trait object escapes, owner moves and invalid receivers rejected")


if __name__ == "__main__":
    main()
