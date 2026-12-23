"""Execution order, receiver lifetimes and trap sites of Sweat loop expressions."""
import argparse
from pathlib import Path
import platform
import shutil
import tempfile

from test_backends import run_wasm_wasi
from test_short_functions import expect_reject, run


PROGRAM = """@forbid(unsafe)
module reductions
use std.io (println)
use std.rt (heap_live_count, to_int)

const CT: Int = comptime {
  var visits
  let found = any i=4 for j=3 if i==0 {
    visits++
    j==1
  }
  let total = sum i=5 if i!=0 {
    visits++
    6/i
  }
  if found { total*100+visits } else { -1 }
}

comptime fn indexed() -> Int {
  var total
  for i,x=[10,20,30] { total += to_int(i)+x }
  total
}
const INDEXED: Int = comptime indexed()
const NESTED: Int = comptime {
  let rows = [[1,2],[3,4]]
  sum i,row=rows for j,x=row if i!=j: x
}

var drops: Int = 0
resource struct Ticket { n: Int }
impl Drop for Ticket { fn drop(inout self) { drops++ } }
fn paid(t: Ticket) -> [Int; 3] { [t.n, 4, 5] }
fn owned(t: Ticket) -> List[Int] { List.filled(3usize, t.n) }
fn tick(inout visits: Int) -> Int { visits++; 3 }
fn fixed(inout visits: Int) -> [Int; 3] { visits++; [visits, 4, 5] }
fn empty(inout visits: Int) -> [Int; 0] { visits++; [] }
fn values(inout visits: Int) -> List[Int] { visits++; List.filled(3usize, visits) }
fn choose(inout visits: Int) -> Int { visits++; 0 }

// SPEC 12.4: a reduction `if` guard shields the entire colon body,
// pre-statements included, on every guard-false iteration.
guard_sum n = var v sum i=n if i>=2: v+=10 v
guard_shield n = var t sum i=n if i>=2: t=10/i t
csv_fields s = var quoted 1+(count i=s: if i==34 quoted=1-quoted i==44&&quoted==0)
window s = var v max i=#s: v+=s[i]-48 if i>=5 v-=s[i-5]-48 i>=4?v:0

var lengths: Int = 0
var reads: Int = 0
struct Source { n: USize }
impl Source {
  fn len(ref self) -> USize { lengths++; self.n }
  fn index(ref self, i: USize) -> Int { reads++; to_int(i) }
}

var gens: Int = 0
var marks: Int = 0
fn make_list[T](x: T) -> List[T] { gens++; List.filled(3usize, x) }
fn measure[T](x: T) -> Int {
  let n = #make_list(x)
  let s = sum i,_=make_list(x): to_int(i)
  to_int(n) * 10 + s
}
struct Wrap[T] { items: List[T] }
fn wrap_measure[T](w: Wrap[T]) -> Int {
  let n = #w.items
  let s = sum i,_=w.items: to_int(i)
  to_int(n) * 10 + s
}
fn make_source(inout c: Int) -> Source { c++; Source(n: 3usize) }
fn mark(x: Int) -> Int { marks++; x }
fn pick7(inout c: Int) -> Int { c++; 7 }
struct Table { rows: [[Int; 2]; 3] }
impl Table {
  fn index(ref self, i: USize) -> [Int; 2] { reads++; self.rows[i] }
}
fn pick_row(inout c: Int) -> USize { c++; if c == 1 { 1usize } else { 2usize } }
fn via_ref_list(ref xs: List[Int]) -> Int {
  let a = sum i,x=ref xs: to_int(i) + x
  let n = #ref xs
  a + to_int(n)
}
fn via_ref_arr(ref xs: [Int; 3]) -> Int {
  let a = sum i,x=ref xs: to_int(i) + x
  let n = #ref xs
  a + to_int(n)
}
fn ref_and_join_checks() -> Bool {
  var rlist = List.from([10, 20, 30])
  var rarr = [10, 20, 30]
  var ys = List.from([1, 2])
  var zs = List.from([10, 20, 30])
  let picked = if true { ref zs } else { ref ys }
  let joined = sum i,x=picked: to_int(i) + x
  let picked2 = if false { ref zs } else { ref ys }
  let joined2 = sum i,x=picked2: to_int(i) + x
  via_ref_list(ref rlist) == 66 && via_ref_arr(ref rarr) == 66 && joined == 63 && #picked == 3usize && joined2 == 4
}
@repr(C, packed)
struct Pkt { tag: U8, bytes: [U8; 3] }

fn controls() {
  assert CT == 1206
  assert INDEXED == 63 && NESTED == 5
  let total_ct = comptime { sum i,x=[10,20,30]: to_int(i)+x }
  assert total_ct == 63
  var visits, starts
  let total = sum i=5 if i>=2 {
    let t = Ticket(n: i)
    visits++
    t.n
  }
  assert total == 9 && visits == 3 && drops == 3
  let guarded = count i=4 for j=5 if j>0 {
    let n = 6/j
    n>i
  }
  assert guarded == 10
  visits = 0
  let found = any a=5 for b=tick(inout starts) for c=tick(inout starts) {
    let t = Ticket(n: c)
    visits++
    a==0 && b==0 && t.n==1
  }
  assert found && starts == 2 && visits == 2 && drops == 5
  let nope = all i=3 for j=tick(inout starts) {
    visits++
    i==0 && j==0
  }
  assert !nope && starts == 3 && visits == 4
  let skipped = all i=4 for j=3 if false {
    visits++
    6/(i+j)>0
  }
  assert skipped && visits == 4
  let stopped = any i=4 for j=3 {
    if i==0 { break }
    if j==0 { continue }
    visits++
    true
  }
  assert stopped && visits == 5
  let source = Source(n: 4usize)
  let some = any i=#source: source[i]==1
  assert some && lengths == 1 && reads == 2
  let none = all i=1usize..#source: source[i]<4
  assert none && lengths == 2 && reads == 5
  let pairs = [(1, 3), (2, 7)]
  let hi = max (a,b)=pairs: a+b
  let neg = max(-20) (a,b)=pairs: a-b
  assert hi == 9 && neg == -2
  let __fori = 8
  let __forv = 23
  let nested = sum i=3 for j=i: (sum k=j+1: __fori+__forv)
  assert nested == 124
  assert guard_sum(4) == 30
  assert guard_shield(4) == 8
  assert csv_fields([34, 97, 44, 98, 34, 44, 99]) == 2
  assert window([49, 50, 51, 52, 53]) == 15
}

fn sequences() {
  let live = heap_live_count()
  var hits
  let a = sum i,x=fixed(inout hits): to_int(i)+x
  assert a == 13 && hits == 1
  let b = sum i,x=values(inout hits): to_int(i)+x
  assert b == 9 && hits == 2
  var seen
  for _,_ = fixed(inout hits) { seen++ }
  for _,_ = empty(inout hits) { seen++ }
  assert seen == 3 && hits == 4
  let length = #fixed(inout hits)
  assert length == 3usize && hits == 5
  let matrix = [[2, 4], [6, 8]]
  let row = sum _,x=matrix[choose(inout hits)]: x
  assert row == 6 && hits == 6
  let xs = [7,6,5,4]
  let pos = all i=#xs: xs[i]>0
  let shadow = sum xs,x=xs: to_int(xs)+x
  assert pos && shadow == 28
  let bytes = sum i,b=b"ABC": to_int(i)+to_int(b)
  assert bytes == 201
  let count_before = drops
  let paid_total = sum _,x=paid(Ticket(n: 3)): x
  assert paid_total == 12 && drops == count_before+1
  let n = #owned(Ticket(n: 9))
  assert n == 3usize && drops == count_before+2
  let first = any _,x=values(inout hits): x==7
  assert first && hits == 7
  let before_len = lengths
  let nw = #make_source(inout hits)
  assert nw == 3usize && hits == 8 && lengths == before_len + 1
  let table = Table(rows: [[1, 2], [6, 8], [100, 200]])
  let before_reads = reads
  var tc = 0
  let trow = sum _,x=table[pick_row(inout tc)]: x
  assert trow == 14 && tc == 1 && reads == before_reads + 1
  assert measure(7) == 33 && gens == 2
  assert measure(true) == 33 && gens == 4
  assert wrap_measure(Wrap(items: List.filled(2usize, 5))) == 21
  assert ref_and_join_checks()
  let shadow_hits = sum hits,x=fixed(inout hits): to_int(hits) + x
  assert shadow_hits == 21 && hits == 9
  let pkt = Pkt(tag: 1u8, bytes: [65u8, 66u8, 67u8])
  let pbytes = sum i,b=pkt.bytes: to_int(i) + to_int(b)
  assert pbytes == 201 && #pkt.bytes == 3usize
  let big_hit = pick7(inout hits) in [__BIG_MARK__]
  assert big_hit && hits == 10 && marks == 8
  let big_total = sum i=200 if i in [__BIG_EVEN__]: 1
  assert big_total == 100
  assert heap_live_count() == live
}

fn main() io {
  controls()
  sequences()
  println("ok")
}
"""
PROGRAM = PROGRAM.replace("__BIG_MARK__", ",".join(f"mark({i})" for i in range(200)))
PROGRAM = PROGRAM.replace("__BIG_EVEN__", ",".join(str(2 * i) for i in range(200)))


LENGTHS = """@forbid(unsafe)
module lengths
use std.io (println)
use std.collections (Deque)
struct Bag[T] { items: List[T] }
impl[T] Bag[T] { fn len(ref self) -> USize { self.items.len() } }
fn length[T](x: T) -> USize { #x }
fn main() io {
  var queue: Deque[Int] = Deque.empty()
  queue.push_back(1)
  queue.push_back(2)
  var map: Map[String, Int] = Map.empty()
  map.set("a", 1)
  let bag = Bag.[Int](items: List.from([7, 8, 9]))
  // No preceding `.len()` may be needed to instantiate the impl.
  assert #queue == 2usize && length(map) == 1usize && #bag == 3usize
  assert #map == 1usize && length(bag) == 3usize
  println("ok")
}
"""

GLOBALS = """@forbid(unsafe)
module snapshots
use std.io (println)
use std.rt (to_int)
var g: [Int; 3] = [10, 20, 30]
fn change() { g[2] = 99 }
fn main() io {
  var total
  for x = g { total += x; change() }
  assert total == 60 && g[2] == 99
  g = [10, 20, 30]
  let indexed = sum i,x=g { g[2] = 99; to_int(i)+x }
  assert indexed == 63 && g[2] == 99
  g = [10, 20, 30]
  let borrowed = sum x=ref g { change(); x }
  assert borrowed == 60
  g = [10, 20, 30]
  let counted = sum i=#g { change(); g[i] }
  assert counted == 129
  println("ok")
}
"""


VIEWS = """@forbid(unsafe)
module views
use std.env (arg_view, ArgView)
use std.io (println)
fn view(inout hits: Int, s: ArgView) -> ArgView { hits++; s }
fn replace(inout s: ArgView) -> Int {
  sum x=s {
    s = s.subslice(1usize, s.len())
    x
  }
}
fn replace_ref(inout s: ArgView) -> Int {
  sum x=ref s {
    s = s.subslice(1usize, s.len())
    x
  }
}
fn main() io {
  let s = arg_view(1usize) else { return }
  let __forv = 42
  let __fori = 9
  var hits
  let a = sum i,b=view(inout hits,s): i+b
  let b = sum c=view(inout hits,s): __forv+c
  let c = sum x=s: __fori+x
  let d = sum s,x=s: s+x
  assert a == 201 && b == 324 && c == 225 && d == 201 && hits == 2
  var current = s
  let t = replace(inout current)
  assert t == 198 && current.is_empty()
  let e = sum i,b=ref s: i+b
  var current2 = s
  let t2 = replace_ref(inout current2)
  assert e == 201 && t2 == 198 && current2.is_empty()
  println("ok")
}
"""


REFDIRECT = """@forbid(unsafe)
module refdirect
use std.io (println)
use std.rt (to_int)
fn direct_list(ref xs: List[Int]) -> Int { sum x=ref xs: x }
fn direct_arr(ref xs: [Int; 3]) -> Int { sum x=ref xs: x }
fn direct_bytes(ref xs: Bytes) -> Int { sum b=ref xs: to_int(b) }
fn main() io {
  var xs = List.from([10, 20, 30])
  assert direct_list(ref xs) == 60
  var arr = [10, 20, 30]
  assert direct_arr(ref arr) == 60
  var bs = Bytes.from([10u8, 20u8, 30u8])
  assert direct_bytes(ref bs) == 60
  println("ok")
}
"""

TRAPMAKER = """@forbid(unsafe)
module trapmaker
use std.io (println)
fn make(inout hits: Int) -> [Int; 2] {
  hits++
  let rows = [[1, 2], [3, 4]]
  rows[9]
}
fn main() io {
  var hits = 0
  let total = sum _,x=make(inout hits): x
  println("{total} {hits}")
}
"""

TRAPLEN = """@forbid(unsafe)
module traplen
use std.io (println)
use std.rt (to_int)
struct Source { n: USize }
impl Source {
  fn len(ref self) -> USize { if self.n == 0usize { panic("empty source") } self.n }
  fn index(ref self, i: USize) -> Int { to_int(i) }
}
fn make() -> Source { Source(n: 0usize) }
fn main() io {
  let n = #make()
  println("{n}")
}
"""


def targets():
    yield [], []
    qemu = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")
    if platform.machine() == "x86_64" and qemu:
        yield ["--target", "aarch64-linux"], [qemu]
    if shutil.which("node"):
        yield ["--target", "wasm32"], None


def exercise(compiler, root, name, source, *, args=(), trap=None):
    src, out = root / f"{name}.swt", root / name
    src.write_text(source)
    for flags, runner in targets():
        if runner is None and (args or trap):
            continue  # Native argv and source-line backtraces.
        for mode in (["--release", "--strip"], ["--no-opt"]):
            p = run(compiler, "build", src, "--human", "--no-cache", *mode, *flags, "-o", out)
            assert p.returncode == 0, (name, flags, mode, p.stderr)
            r = run_wasm_wasi(str(out)) if runner is None else run(*runner, out, *args)
            if trap:
                reason, site = trap
                line = next(i for i, s in enumerate(source.splitlines(), 1) if site in s)
                assert r.returncode == 101 and reason in r.stderr and f"{src}:{line} " in r.stderr, r
            else:
                assert r.returncode == 0 and r.stdout == "ok\n", (name, flags, mode, r)


def rejections(compiler, root):
    for name, body, code in (
        ("borrow", "var xs=[1,2]; for i,x=xs { xs[i]=x }", "E1048"),
        ("borrow_field", "var xs=[[1,2]]; for i,x=xs[0] { xs[0][i]=x }", "E1048"),
        ("dup", "for x,x=[1,2] { let _ = x }", "E0601"),
        ("immutable", "let _ = all i=3 { i++; true }", "E0660"),
        ("guard", "let _ = sum i=3 if 1: i", "E0601"),
        ("predicate", "let _ = any i=3: i", "E0601"),
        ("ctstep", "let _ = comptime { sum x=[1,2] by 2: x }", "E1302"),
        ("ctindices", "let _ = comptime { sum i,x=0..3: 1 }", "E1302"),
        ("deep", "let _ = any i=1 " + "for j=1 " * 100 + ": true", "E0204"),
        ("join_mut", "var zs=List.from([10, 20]); var ys=List.from([1, 2]); let r=if true { ref zs } else { ref ys }; for i,x=r { zs.push(99); let _ = i+x }", "E1048"),
    ):
        expect_reject(compiler, root, name, f"module m\nfn main() {{ {body} }}\n", code)
    expect_reject(compiler, root, "packed_words",
                  "module m\n@repr(C, packed) struct Pkt { tag: U8, u: U8, words: [U32; 2] }\n"
                  "fn main() { let p = Pkt(tag: 1u8, u: 2u8, words: [10u32, 20u32]); let _ = sum _,_=p.words: 1 }\n",
                  "E1703")
    expect_reject(compiler, root, "view_indexed_mut",
                  "module m\nuse std.env (ArgView)\n"
                  "fn f(inout s: ArgView) -> Int { sum i,x=s { s = s.subslice(1usize, s.len()); i + x } }\n"
                  "fn main() {}\n",
                  "E1048")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", default="build/sweat-stage2")
    compiler = Path(parser.parse_args().compiler).resolve()
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        exercise(compiler, root, "reductions", PROGRAM)
        exercise(compiler, root, "lengths", LENGTHS)
        exercise(compiler, root, "snapshots", GLOBALS)
        exercise(compiler, root, "views", VIEWS, args=("ABC",))
        for name, reason, body, site in (
            ("guarded", "division by zero", "sum i=4 if i>0 {\n    let k = 6/(i-2)\n    k\n  }", "6/(i-2)"),
            ("overflow", "integer overflow", "sum i=2 {\n    i==0 ? Int.max : 1\n  }", "Int.max"),
            ("length", "index out of bounds", "#rows[k]", "#rows"),
            ("receiver", "index out of bounds", "sum _,_=rows[k]: 1", "rows[k]"),
        ):
            source = f"module m\nfn main() {{\n  let rows=[[0]]\n  let k=1\n  let _ = {body}\n}}\n"
            exercise(compiler, root, name, source, trap=(reason, site))
        exercise(compiler, root, "receivertrap", TRAPMAKER, trap=("index out of bounds", "rows[9]"))
        exercise(compiler, root, "lentrap", TRAPLEN, trap=("empty source", 'panic("empty source")'))
        rejections(compiler, root)
        exercise(compiler, root, "refdirect", REFDIRECT)
    print("Reduction order, ownership, snapshots, diagnostics and exact traps passed")


if __name__ == "__main__":
    main()
