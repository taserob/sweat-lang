"""Execution order, receiver lifetimes and trap sites of Sweat loop expressions."""
import argparse
import operator
from pathlib import Path
import platform
import re
import shutil
import subprocess
import tempfile

from test_backends import run_wasm_wasi
from test_short_functions import diagnostics, expect_reject, run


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
  fn positive(ref self) -> Bool { reads++; self.n>0usize }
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
  let links = chain.positive i=3 {
    assert i>0
    Source(n: 1usize)
  }
  assert links == 3 && reads == 2
  reads = 0
  var scores
  let winner = argmax i=4 for j=2 if i!=1 {
    scores++
    j-i
  }
  assert winner == 0 && scores == 6
  assert (argmin i=4: i%2) == 0
  assert (argmax i=2: Int.min) == 0 && (argmin i=2: Int.max) == 0
  assert (argmin(83) i=3 if i<0: 9/i) == 83 && (argmax i=0: i) == -1
  assert (argmax(9usize) i,x=[2,8,8]: x) == 1usize
  assert (sum.square i=4: i-2) == 6 && (sum.abs i=4: i-2) == 4
  assert (sum exclusive sum i=5 if i%2==0: i+1) == 5
  assert (max exclusive sum i=2 for j=2: i+j) == 2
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

SEARCHES = """@forbid(unsafe)
module searches
use std.io (println)

fn find(n: Int) -> Int { n+1 }
fn min(n: Int) -> Int { n-1 }
fn product(n: Int) -> Int { n*2 }
fn streak(n: Int) -> Int { n+2 }
fn chain(n: Int) -> Int { n+3 }
fn mark(inout trace: Int, x: Int) -> Int { trace = 10*trace+x; x }
const FIRST: Int = comptime { find i=1..10 for j=3: i+j==7 }
const BEST: Int = comptime { streak i=10: i%4!=3 }
const SERIES: Int = comptime { chain i=4: 12/i>1 }
const LOW: Int = comptime { min(9) x=[3,7,4]: x }
const PROD: Int = comptime { product i=1..=4: i }

fn main() io {
  assert find(9)==10 && min(3)==2 && product(8)==16 && streak(2)==4
  assert FIRST==5 && BEST==3 && LOW==3 && PROD==24
  assert (product i=0: i)==1
  assert (product i=1..7 by 2: i)==15
  assert (product i=3 for j=3 if i==j: i+j+1)==15
  assert (min i=1..=5: i)==0 && (min i=-5..0: i)==-5
  assert (min(10) (a,b)=[(2,3),(4,7)]: a+b)==5
  assert (find i=0: true)==-1 && (find(5) i=1: false)==5
  assert (find x=[5,2,4]: x%2==0)==2
  assert (find(99usize) i,x=[5,2,4]: x%2==0)==1usize
  assert (find i=10 if i>0: 12/i==4)==3
  assert (find i=1..=Int.max: i==1||1/(i-2)>0)==1
  var trace
  let hit = find(mark(inout trace, 1)) i=mark(inout trace, 3) for j=mark(inout trace, 2) {
    if i==0 { break }
    j==0
  }
  assert hit==1 && trace==1322
  let shadowed = find i=2..5 for i=3 { i==1 }
  assert shadowed==2
  let shadowed2 = find i=3..6 { let i = 8; i==8 }
  assert shadowed2==3
  trace=0
  let negative = find i=-1..3 for j=4 for k=3 {
    trace++
    if k==0 { continue }
    k==1
  }
  assert trace==2 && negative == -1
  trace=0
  let p = product i=4 { trace++; i }
  assert p==0 && trace==4
  trace=0
  let best = streak(mark(inout trace, 1)) i=mark(inout trace, 5): i!=0&&i!=3
  assert best==3 && trace==15
  var reset = 7
  let snapshot = streak(reset) i=3 { reset++; i==1 }
  assert snapshot==8 && reset==10
  assert (streak i=0: true)==0 && (streak(1) i=0: true)==0
  assert (streak i=7 if i!=3: i!=2)==3
  assert (streak i=2 for j=3: i+j!=0)==5
  assert (streak(1) i=3: false)==1
  assert (streak(5) i=2: true)==2
  assert (streak(1) i=4: i==0||i==1||i==3)==2
  assert chain(3)==6 && SERIES==4
  assert (chain i=0: 10/i==0)==0 && (chain i=1: 10/i==0)==1
  assert (chain i=-4..2: i!=0)==4
  assert (chain i=3..9 by 2: i!=5)==2
  assert (chain i=7 if i>1: 4/(i-2)>0)==5
  assert (chain i=5 if i>10: 1/i==1)==0
  assert (chain i=3 for j=2: i!=1||j!=0)==4
  assert (chain bits b=31: b==1)==5
  assert (chain x=[0,2,4,6]: 8/x>0)==4
  assert (chain x=[1,2,3,4]: false)==1
  trace=0
  let linked = chain i=10 if i>=2 {
    trace++
    let d = 12/(i-2)
    if i==4 { continue }
    if i==7 { break }
    d>1
  }
  assert trace==5 && linked==4
  println("ok")
}
"""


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


SCALED = """@forbid(unsafe)
module scaled
use std.io (println)

const CT: Int = comptime {
  product while k=1..=3 over k: k+1
}
const CODE: Int = comptime { pack 10 i=1..4 mod 13:i }
fn mark(inout log: Int, x: Int) -> Int { log=10*log+x; x }
fn advance(inout x: Int) { x++ }
fn mod(x: Int) -> Int { x+1 }
dispatch calculate(k, n) {
  each i = n
  span rest = 1..n
  0 product over i+1:i+2
  1 sum while 1..= mod i:7
  2 product 1..=4 over i:i+1
  3 sum rest mod n:i
  4 sum mod=3:mod
  5 sum while mod 7:i
  6 sum while if i>1 mod 7:i
  7 sum while by 2 mod 7:i
  _ sum over=3:over
}
fn main() io {
  assert CT==4 && mod(2)==3
  assert CODE==6
  var base=10
  let sequence = pack base d=1..4 {
    base++
    d
  }
  assert sequence==123 && base==13
  let folded = pack base d=1..4 mod base {
    let base = d
    base
  }
  assert folded==3
  assert (pack 10 i=0 mod 0:i)==0
  assert (pack 10 i=1..4 mod 13:-i)==-6
  assert (pack 10 i=1..4 mod i+2:i)==3
  assert (pack 10 i=2 for j=2:i*2+j)==123
  assert (pack 10 digits d=902:d)==209
  assert (pack 10 i=1..4 over 2:i)==6
  var denom=1
  let packed = pack 10 i=1..4 mod denom {
    defer advance(inout denom)
    if i==2 { continue }
    i
  }
  assert packed==1 && denom==4
  assert calculate(0,5)==6 && calculate(1,4)==1 && calculate(2,7)==5
  assert calculate(3,4)==2 && calculate(4,9)==3 && calculate(5,5)==3
  assert calculate(6,4)==5 && calculate(7,5)==6 && calculate(8,4)==3
  assert (product i=0 over 0:i)==1 && (sum i=2 if false mod 0:i)==0
  assert (sum i=2 mod 5: -7)== -4 && (product i=2 over -2:5)==5
  assert (sum i=2 for j=3 mod 7: i+j)==2
  assert (sum digits d=321 mod 4:d)==2
  var log
  let ordered = product i=3 if i>0 over mark(inout log, 2) {
    if i==1 { continue }
    mark(inout log, 8)
  }
  assert ordered==4 && log==82
  var limit=5
  let live = sum while i=0..limit {
    limit--
    i
  }
  assert live==3 && limit==2
  let divisor=3
  let scoped = sum i=2 over divisor {
    let divisor=12
    divisor
  }
  assert scoped==5
  var factor=1
  let cleaned = sum i=2 over factor {
    defer advance(inout factor)
    12
  }
  assert cleaned==6 && factor==3
  assert (sum while i=1, i<7 by 2 if i!=3 mod 5:i)==1
  assert (product while i=Int.max..=Int.max mod 0 { if i>0 { break }; i })==1
  println("ok")
}
"""


DIGITS = """@forbid(unsafe)
module positional
use std.io (println)

const CT: Int = comptime {
  sum digits d in 507 for bits b=d: b
}
fn source(inout hits: Int, n: Int) -> Int { hits++; n }
fn digits(bits: Int) -> Int { bits * 10 }
fn divisions(exact: Int) -> Int { exact * 2 }
fn divides(x: Int) -> Int { x+1 }
call_divides n = x:=n divides(x)
is_factor(flag,n) -> Bool = flag divides n
subtract(divides) = x:=1 divides-1
strip_power(n,d) = x:=n if x==0 return 0 while x/=d exactly x
strip_two n = x:=n while x/=2 exactly x
fn trace(inout path: Int, k: Int) -> Int { path=path*10+k; k }
fn change(inout d: Int) -> Int { d=4; 9 }
dispatch traverse(which, number) -> total {
  var x = number
  digits of x
  each idx = number
  span bits = 0..number
  0 sum bits
  1 pack bits(8)
  2 pack digits
  3 x+=1 sum quotients(3)
  4 for digits d:total+=d
  5 steps(1) divisions(7)
  6 steps exact divisions(3)
  7 sum digits d:d
  8 sum bits:idx
  9 sum bits of=7:of
  10 x=0 pack bits(4) of number
  11 sum quotients(2) q:q
  12 for digits d {x=0 total+=d}
  13 sum bits=3:bits
  14 sum digits of:of
  _ sum digits
}
dispatch direct(k, num) {
  digits of num
  0 sum bits
  _ steps exact divisions(2)
}
fn first_even(n: Int) -> Int {
  for digits d in n { if d%2 == 0 return d }
  -1
}
dispatch pack(which, n) -> v {
  var x = n
  each i = n
  0 sum bits b=x:b
  1 for bits(8) b=x:v=v*2+b
  2 for digits d=x v=v*10+d
  3 sum for digits d=i:d
  4 find(11) digits d=x:d>2
  5 max(-1) bits(4) b=x:b
  6 pack bits(8) of x
  7 sum quotients(5) of x
  8 pack digits of x
  _ sum digits(3) d=x:d
}
fn main() io {
  assert CT == 5
  assert digits(5) == 50 && (sum bits=4: bits) == 6
  assert (sum digits=4: digits) == 6
  assert (sum bits b in 0: 1/b) == 0
  assert (count digits _=Int.min: true) == 0
  assert (sum bits b in Int.max: b) == 63
  assert (sum bits(64) b in Int.min: b) == -1
  assert (sum digits(20) d=Int.min:d) == -89
  assert (sum digits d=9025 if d%2==1:d) == 14
  assert first_even(14037) == 0 && first_even(573) == -1
  assert pack(0,25)==3 && pack(0,-1)==0
  assert pack(1,25)==152 && pack(1,-25)== -152
  assert pack(2,12030)==3021 && pack(2,0)==0
  assert pack(3,12)==48 && pack(4,8171)==7 && pack(4,12)==11
  assert pack(5,0)==0 && pack(99,4321)==6
  assert pack(6,-25)== -152 && pack(7,125)==31 && pack(8,12030)==3021
  assert (sum bits of=7:of)==3 && (sum digits of in 12:of)==3
  assert (sum bits of Int.max)==63 && (sum bits(64) of Int.min)== -1
  assert (pack bits(64) of Int.min)== -1 && (pack digits(4) of -72)== -2700
  assert (pack digits of Int.min)==0 && (sum digits of 19 + 1)==11
  assert (sum digits of (19 + 1))==2 && (pack bits of 0)==0
  assert (sum quotients(2) of Int.max)==Int.max-63
  assert (sum quotients(2) of Int.min)==0
  assert (sum quotients(9223372036854775807) of Int.max)==1
  assert (sum quotients(3) q=28:q)==13
  assert (count quotients(3) q=28:q==0)==1
  assert (sum quotients(2) q=13 for bits b=q:b)==5
  var digit = 17
  var reduction = 123
  var calls
  assert (pack digits(0) of source(inout calls, 42))==0 && calls==1
  assert (sum bits of source(inout calls, digit))==2 && calls==2
  for quotients(10) q in source(inout calls, reduction) {
    reduction=0
    if q==12 continue
    digit+=q
  }
  assert calls==3 && digit==18 && reduction==0
  assert divisions(9)==18
  assert call_divides(8)==9 && subtract(5)==4
  assert is_factor(2,6) && !is_factor(3,7)
  let byte=8u8
  assert 2 divides byte && byte divides 16u8
  assert traverse(0,7)==3 && traverse(1,-25)== -152 && traverse(2,270)==72
  assert traverse(3,26)==13 && traverse(4,123)==6
  assert traverse(5,48)==2 && traverse(5,49)==3 && traverse(5,-49)==1
  assert traverse(6,-81)==4 && traverse(7,103)==4 && traverse(8,5)==10
  assert traverse(9,1)==3 && traverse(10,3)==12 && traverse(11,15)==11
  assert traverse(12,123)==6 && traverse(13,17)==3 && traverse(99,34)==7
  assert traverse(14,73)==10
  assert direct(0,Int.max)==63 && direct(1,Int.min)==63
  assert (steps(1) divisions(2) of Int.max)==63
  assert (steps(1) divisions(2) of Int.min)==1
  assert (steps(1) divisions(2) of 0)==1
  assert (steps exact divisions(10) of -1000)==3
  assert (steps exact divisions(9223372036854775807) of Int.max)==1
  assert (steps(Int.max) exact divisions(2) of 1)==Int.max
  var path
  assert (steps(trace(inout path,2)) divisions(2) of trace(inout path,8))==5 && path==28
  path=0
  assert trace(inout path,3) divides trace(inout path,9) && path==39
  var divisor=3
  assert divisor divides change(inout divisor) && divisor==4
  assert !(3 divides -8) && 7 divides 0 && 2 divides Int.min
  assert strip_power(-72,3)== -8 && strip_power(72,-2)== -9
  assert strip_power(0,0)==0 && strip_power(11,7)==11
  assert strip_two(Int.min)== -1 && strip_two(72)==9
  var divides=81
  let exactly=3
  while divides/=exactly exactly
  assert divides==1
  let exact=false
  while exact divides/=2
  assert divides==1
  var hits
  let empty = sum digits(0) d=source(inout hits,91):d
  assert hits == 1 && empty == 0
  let found = find(-1) digits d=source(inout hits,342) for bits b=source(inout hits,d) {
    b==1
  }
  assert hits==3 && found==2
  var y = 10947
  var z
  for digits d=y {
    y=0
    if d==4 continue
    if d==0 break
    z=z*10+d
  }
  assert y==0 && z==79
  var remaining = 52
  for bits(9) bit in remaining {
    if bit==0 continue
    remaining++
  }
  assert remaining==55
  let d = 406
  assert (sum digits d=d: d) == 10 && d==406
  assert (sum i=4 for digits d=source(inout hits,i): d)==6 && hits==7
  assert (sum digits d=302 for digits x=d if x>1:x)==5
  assert (sum digits d=231 { if d==1 continue; d })==5
  assert (any bits(3) bit=4: bit==1)
  assert (all digits d=1111: d==1)
  println("ok")
}
"""


PROGRESS = """@forbid(unsafe)
module progression
use std.io (println)

const CHECKED: Int = comptime {
  var v
  while i = 1, i*i < 50 by 2 {
    if i==3 { continue }
    v += i
  }
  v
}
fn mark(inout trace: Int, v: Int) -> Int { trace=trace*10+v; v }
fn exit_early() -> Int {
  while i=Int.max..=Int.max { return i }
  0
}
fn defer_check(inout value: Int, i: Int) { value=value*10+i }
fn main() io {
  assert CHECKED==13 && exit_early()==Int.max
  var trace
  var total
  let i = 1
  while i = mark(inout trace, i)..mark(inout trace, 4) {
    total += i
  }
  assert trace==14444 && total==6 && i==1
  var last = 10
  total = 0
  while j=0..=last {
    last-=2
    total+=j
  }
  assert total==6 && last==2
  total = 0
  while j=1..8 by 2 {
    if j==3 { j++; continue }
    total+=j
  }
  assert total==7
  total = 0
  while j=0..7 {
    defer defer_check(inout total, j)
    if j==1 { continue }
    if j==4 { break }
    let j=9
    assert j==9
  }
  assert total==1234
  while k=Int.max..=Int.max { break }
  while k=Int.max, false { continue }
  total=0
  while j=0..4 {
    while q=0..4 { if q==1 continue; if q==3 break; total+=j }
  }
  assert total==12
  var advance=true
  while by=2, by<=5 {
    if by==4 { advance=false; continue }
    total+=by
  }
  assert !advance && total==22
  println("ok")
}
"""


SHORT_BODIES = """@forbid(unsafe)
module short_bodies
use std.io (println)

even n = var max if 2 divides n max=n max
odd n = var min if 2 divides n min=1 else min=n min
both(a: Bool, b: Bool) = var min if a and b min=2 min
either(a: Bool, b: Bool) = var max if a or b max=3 max
conjunction(c: Bool) = var min if c and [true][0] min=6 min
alternative(c: Bool) = var max if c or [false][0] max=7 max
indexed(c: Bool) = var and[2],or[2],to[2] if c and[0]=2 if c or[0]=3 if c to[0]=4 and[0]+or[0]+to[0]
endpoint n = var max for i=1 to [n][0] max=i max
inside n = var min if n in 1 to [4][0] min=n min
last n = var max for i=1 to n max=i max
contains n = var min if n in 0 to n min=9 min
neg(c: Bool) = var max if not c max = 4 max
named(not: Bool) = var v if not v max=5 v
parameter min= min + 1
result_name n -> max = 1: for i=n: max+=i
result_context n -> scope: Int = 1: for i=n: scope+=i
locals n = var a var scope, dyn[2], effect dyn[0]=n a+scope+dyn[0]+effect
assign n = var by for i=n by=i by
update n = var by for i=0..n by+=i by
highest n = var by while i=0..n by max=i by
inc n = var by for i=n by++ by
dec n = var by while i=0, i<n by-- by+1
test_dec n = var by for i=n by-- n==0?9:by<0?by:0
twice n = var by for i=0..n by-- by-- if n>1 by++ by
after n = var by q:=2 for i=n by-- by,q=q,by by-q
choice n = var by for i=n by-- if n>0 {by} else {1}
branches n = var by while i=0..n by-- if n>0 {by++} else {by--} by+=n by
stores n = var by for i=n by-- if n>0 {by+=n+1} else {by=7} by+=n by
several n = var by for i=n by-- if n>0 {by+=n.abs(); by+=n as Int} else {by=1} by+=1 by
switch n = var by for i=n by-- match n {4 {by+=sum j=n {j}} _ {by+=[2][0]}} by+=n by
swap n = var by q:=7 for i=n by-- if n>0 {by,q=q,by} else {by-=1} by+=q by
inner n = var by for i=n by-- if n>0 {while by<1 {by++}} else {by-=1} by+=n by
digits n = var by for i=n by-- if n>0 {by+=sum bits of n} else {by+=comptime 1} by+=n by
divisions n = var by for i=n by-- if n>0 {by+=steps divisions(2) of n} else {return 7} by+=n by
exit_if n = var by for i=n by-- if n>0 {return by} else {by+=1} by+=n by
exit_match n = var by for i=n by-- match n {4 {by+=1} -2 {return 2} _ {return n}} by+=n by
exit_inner n = var by for i=n by-- if n>0 {if n>1 {by+=2} else {return by}} else {return 3} by+=n by
exit_arms n = var by for i=n by-- if n>0 {match n {4 {by+=1} _ {return by}}} else {return 3} by+=n by
predicate n = var by for i=n by-- if if n>0 {true} else {false} {by+=1} else {return 7} by+=n by
fn tap(inout hits: Int) -> Int { hits++; 0 }
once n = var by[1],hits for i=n by[tap(inout hits)]-- hits*10+by[0]
reduce n = var by while i=0..n by-- sum j=n:j+by
added n = var by for i=n by-- by+if true {1} else {2}
step_count n = var by for i=n by-- steps j while j<n {by++}
project n = x:=(n,0) x.0-- x.0
consecutive n = x:=(n,0) x.0-- x.0+=2 x.0
grouped n = x:=(n,0); ((x).0)-- x.0
element n = x:=[(n,0)]; (x)[0].0-- x[0].0
plain n = x:=n; (x)-- x
glued n = x:=(n,0) x.0--x.0
split n = x:=(n,0) x.0- -x.0
arithmetic n = (n+1)-- n
separated n = x:=n x--; (x)
arm n -> v = n:if n>0: v++ else: v--
cell n = var by[1] for i=n by[0]=i by[0]
pair n = var by v:=1 for i=n by,v=v,by+v by
stride n = var v for i=8 by --n v+=i v
spaced n = var v for i=8 by -- n {v+=i} v
subtract n = var v for i=8 by -- n--1 v+=i v
reduced n = var v for i=n by -- sum j=2 {j+1} v+=i v
conditional n = var v for i=n by -- if n>4 {2} else {1} v+=i v
step_once n = var v for i=n by -- if n>0 {v++; 2} else {1} v+=i v
step_value n = var v for i=n by -- if n>0 {v+=1 2} else {1} v+=i v
step_sum n = var v for i=n by -- if sum j=2 {j}==1 {2} else {1} v+=i v
step_match n = var v for i=n by -- match n {0 {1} _ {v+=1; 2}} {v+=i} v
step_loop n = var v for i=n by -- if n>0 {v+=steps j while j<n 2} else {1} v+=i v
step_exit n = var v for i=n by -- if n>0 {return 7} else {2} v+=i v
step_return n = var v for i=n by -- if n>4 {v+=1 return v+n} else {2} v+=i v
step_nested n = var v for i=n by -- match n {4 {z:=n return if z>2 {7} else {1}} _ {if n>0 {2} else {1}}} v+=i v
step_probe n = var v,hits for i=n by -- match n {0 {1} _ {tap(inout hits)+2}} v+=i hits*10+v
counted n = var v for i=n by -- steps j while j<2 v+=i v
array_stride n = var max for i=n by [2][0] max=i max
by_name n = by:=2 var v for i=n by by v+=i v
macro make_dec(name, place) {
  $name(n) = var $place for i=n $place-- $place+1
}
make_dec!(decrement, by)
macro make_body(name, body) { $name(n) = $body }
make_body!(from_arg, var by for i=4 by-- by+1)
macro diff(x, y) { $x--$y }
rotate n = var a b:=1 steps i while i<n&&a<3:a,b=b,a+b
lookup n = var t[8] t[3]=42 t[(sum i=n: i)]
nested n = var t[8] t[3]=21 t[sum i=(sum j=n: j): i]
guarded n = var t[8] t[3]=19 t[sum i=n if i==3 ? true : false : i]
seeded n = max((sum i=n: i)) j, y=[0,1]: y
paired n = var t[8] t[3]=23 t[max(n) (a,b)=[(1,2),(2,1)]: a+b]
pattern n = var t[8] t[3]=27 t[sum (i) in 0..n: i]
bound n = var t[8] t[3]=29 t[max (i)=n: i]
sum(n)=n+1
called n = var t[8] t[3]=31 t[sum(n)]
repeated n = var t[8] t[3]=33 var q t[sum i=n: q=[i; 2][0];(q)]
signed n = var t[8] t[3]=35 var q t[(sum i=n: q=i;-q+2)]
braced n = var t[8] t[3]=37 var q t[sum i=n {q=i;-q+2}]
literal n -> USize = #  "abc" + #  #"xyz"# + #  ##"q"## + # b"ab"
fn sizes() -> USize {
  let s = "xy"
  #  "abc" + #  #"xyz"# + #  s
}

fn ordinary(c: Bool, n: Int) -> Int {
  var min = 1
  if not c min = 2
  if 2 divides n min=n
  var divides = 0
  if c divides max=7
  min + divides
}

fn counters(n: Int) -> Int {
  var by
  for i in n by += i
  while j = 0..n by--
  for k in 0..n by 2 by++
  by
}

dispatch body(k, n) -> v {
  digits of n
  each i = n
  0 var max hi:=5 if n in 0 .. hi max=n max
  1 var min hi:=5 if n in 0 ..= hi min=n min
  2 b:=1 for: v,b=b,v+b
  3 b:=1 for: if i>0: v,b=b,v+b
  4 b:=1 for bits bit: v,b=b,v+b+bit
  5 b:=1 for 1.. if i>0 v,b=b,v+b
  6 for 1.. v max=i
  7 var t[8] t[3]=42 t[(sum: i)]
  8 b:=1 for 1.. v,b=b,v+b
  9 var t[8] t[3]=7 t[(sum j, x=[1,2]: x)]
  10 var t[8] t[3]=9 t[max(0) ..4: i]
  11 by:=3 for 1 .. by : v+=i
  12 mod:=3 sum .. mod by 2 : i
  13 over:=3 sum .. over if i>1 : i
  14 var t[8] for 1 .. t[i]=i t[2]
  15 for 1.. return i
  16 var max by:=3 if n in 0 .. by max=n max
  17 var min over:=3 if n in 0 ..= over min=n min
  18 var max mod:=3 if n in 0 .. mod max=n max
  19 var t[8] t[2]=4 t[sum bits bit: bit]
  20 sum digits(3) d: d
  21 sum 1 .. by 2 mod 7 : i
  22 var scope for 1.. scope=i scope
  23 mod:=3 for 1.. by mod-1:v+=i
  24 over:=3 count 1.. by over-1:i>1
  25 by:=4 sum ..by over 2:i
  26 var by for 1.. by=i by
  27 var by while 1.. by++ by
  28 var by for 1.. by-- by
  29 var by[1] while 0.. by[0] max=i by[0]
  30 by:=2 for 0.. by (by) v+=i
  31 for by=n v+=by
  32 var by b:=1 for 0.. by,b=b,by+b by
  33 by:=2 for 0..by by by v+=i
  34 var by for 0.. by 2 by+=i by
  35 var by for 0.. by-- sum j=n {j+by}
  36 var by while 1.. by-- if n>2 by++ by
  37 for 0.. by -- 1+sum j=2 {j} v+=i
  _ 0
}

fn main() io {
  assert even(8)==8 && even(3)==0 && odd(7)==7 && odd(4)==1
  assert both(true,true)==2 && both(true,false)==0 && either(false,true)==3
  assert conjunction(true)==6 && conjunction(false)==0 && alternative(true)==7 && alternative(false)==0
  assert indexed(true)==9 && indexed(false)==0 && endpoint(3)==3 && inside(4)==4 && inside(5)==0
  assert last(4)==4 && last(0)==0 && contains(3)==9 && contains(-2)==0
  assert neg(false)==4 && neg(true)==0 && named(true)==5 && named(false)==0
  assert parameter(3)==4 && result_name(4)==7 && result_context(4)==7 && locals(8)==8
  assert assign(4)==3 && update(4)==6 && highest(4)==3 && inc(4)==4 && dec(4)== -3
  assert test_dec(4)== -4 && test_dec(0)==9 && twice(4)== -4 && twice(1)== -2
  assert after(4)==6 && choice(4)== -4 && choice(0)==1 && reduce(4)== -10
  assert branches(4)==1 && branches(0)== -1 && step_once(6)==7 && step_once(0)==0
  assert stores(4)==5 && stores(0)==7 && step_value(6)==7 && step_sum(6)==6
  assert several(4)==5 && several(0)==2 && switch(4)==6 && switch(3)==2
  assert swap(4)==3 && swap(0)==6 && inner(4)==5 && inner(0)== -1
  assert digits(5)==2 && digits(0)==1 && divisions(8)==3 && divisions(0)==7
  assert exit_if(4)== -4 && exit_if(0)==1 && exit_match(4)==1 && exit_match(-2)==2
  assert exit_inner(4)==2 && exit_inner(1)== -1 && exit_inner(0)==3
  assert exit_arms(4)==1 && exit_arms(2)== -2 && predicate(4)==1 && predicate(0)==7
  assert once(4)==36 && once(0)==0 && step_match(6)==7 && step_loop(6)==12
  assert step_exit(4)==7 && step_exit(0)==0 && step_probe(6)==16 && step_probe(0)==0
  assert step_return(5)==6 && step_return(4)==2 && step_nested(4)==7 && step_nested(5)==6
  assert added(4)== -3 && step_count(4)==4 && step_count(0)==0
  assert project(3)==2 && grouped(3)==2 && element(3)==2 && plain(3)==2 && consecutive(3)==4
  assert glued(3)==6 && split(3)==6 && arithmetic(3)==7 && separated(3)==2
  assert arm(3)==4 && arm(0)== -1
  assert cell(4)==3 && pair(4)==3 && counters(4)==4 && counters(0)==0
  assert stride(2)==12 && spaced(3)==9 && array_stride(6)==4 && by_name(5)==6
  assert subtract(2)==9 && reduced(8)==9 && conditional(6)==6 && conditional(4)==6 && counted(5)==6
  assert decrement(4)== -3 && from_arg(5)== -3 && diff!(4,3)==7
  assert ordinary(false,3)==2 && ordinary(true,6)==13 && ordinary(true,3)==8
  assert rotate(10)==4 && rotate(2)==2 && lookup(3)==42 && nested(3)==21
  assert guarded(4)==19 && guarded(2)==0 && seeded(4)==6 && seeded(0)==1
  assert paired(2)==23 && paired(4)==0 && pattern(3)==27 && bound(4)==29 && called(2)==31
  assert repeated(3)==33 && signed(3)==35 && braced(3)==37
  assert literal(0)==9usize && sizes()==8usize
  assert body(0,4)==4 && body(0,5)==0 && body(1,5)==5 && body(1,6)==0
  assert body(2,6)==8 && body(3,6)==5 && body(4,3)==2 && body(5,6)==5
  assert body(6,6)==5 && body(7,3)==42 && body(8,6)==5
  assert body(9,0)==7 && body(10,5)==9
  assert body(11,5)==3 && body(12,6)==2 && body(13,6)==2
  assert body(14,4)==2 && body(15,4)==1 && body(15,0)==0
  assert body(16,2)==2 && body(17,3)==3 && body(18,2)==2
  assert body(19,5)==4 && body(20,1234)==9 && body(21,6)==2 && body(22,4)==3
  assert body(23,6)==9 && body(24,6)==2 && body(25,8)==2
  assert body(26,4)==3 && body(27,4)==3 && body(28,4)== -3 && body(29,4)==3
  assert body(30,6)==6 && body(31,4)==6 && body(32,6)==8
  assert body(33,7)==0 && body(34,6)==6
  assert body(35,4)== -10 && body(36,4)== -2 && body(37,6)==6
  println("ok")
}
"""


STEPS = """@forbid(unsafe)
module steps_test
use std.io (println)

const LENGTH: Int = comptime { steps i while i*i<50 }
const DECIMALS: Int = comptime {
  var n=706
  steps while n>0 { n/=10 }
}
fn steps(x: Int) -> Int { x+9 }
fn mark(inout path: Int, digit: Int) { path=path*10+digit }
fn start(inout calls: Int) -> Int { calls++; 3 }
fn stop_early() -> Int {
  steps(Int.max) i while true { return i }
}
bits n = x:=n steps while x>0:x/=2
limit n = steps(2) p while p*p<=n
dispatch search(key, n) {
  var x=n
  each i=n
  0 steps(1) while x>127:x/=128
  1 steps k while k<n&&k<6
  2 sum:steps k while k<i
  3 steps j while x>j:x--
  4 steps while x>1:if x%2==0 x/=2 else x--
  5 steps k while k<x:if k==0 k++ else if k==2 x-- else x-=2
  _ steps(Int.max) k while false
}
fn main() io {
  assert LENGTH==8 && DECIMALS==3
  assert steps(1)==10 && bits(32)==6 && bits(-5)==0
  assert limit(100)==11 && stop_early()==Int.max
  assert search(0,128)==2 && search(0,1)==1
  assert search(1,12)==6 && search(1,-1)==0
  assert search(2,5)==10 && search(3,7)==4
  assert search(4,17)==5 && search(5,7)==4
  assert search(9,111)==Int.max
  var path
  let k=4
  let seen=steps(k) k while k<10 {
    defer mark(inout path, k)
    if k==4 continue
    if k==5 k++
    if k==7 break
  }
  assert path==467 && seen==7 && k==4
  var calls
  let z=steps(start(inout calls)) i while false
  assert z==3 && calls==1
  let changed=steps(start(inout calls)) i while i<7 {
    i++
    let i=21
    assert i==21
  }
  assert changed==7 && calls==2
  var value=30
  let count=steps(-1) while value>0 {
    value/=2
    if value>1 continue
    if value==0 break
  }
  assert value==0 && count==3
  let items=[1,2,3]
  let it=steps j while j<3&&items[j]<3
  assert it==2
  println("ok")
}
"""


LIVE_SEARCH = """@forbid(unsafe)
module live_search
use std.io (println)
use std.rt (heap_live_count)

const LAST: Int = comptime { find(0) k=9 down 0:k%4==0 }
const FIRST: Int = comptime { find i=1 while i<20:i>4->i*i }
fn mark(inout path: Int, digit: Int) -> Int { path=path*10+digit; digit }
fn record(inout path: Int, digit: Int) { path=path*10+digit }
fn names() {
  let name = find("missing") i=1 while i<5 {
    let text = "row {i}"
    i==3
  } -> text
  assert name=="row 3"
}
fn stop() -> Int {
  find i=Int.max while true {
    return 42
    false
  }
}
dispatch scan(key, ref data: [Int; 4]) {
  var n=2
  each i, [prev, x, next]=data
  0 steps .. while i<4&&x>0
  1 steps(1) .. while i<4&&x==prev:n++
  2 find:x==2->next
  3 all inout n while n<4:data[n]<5?1:0
  _ find(0) k=4 down 0:all ..k:x>0
}
fn main() io {
  let a=[2,2,0,3]
  assert scan(0,ref a)==2 && scan(1,ref a)==2 && scan(2,ref a)==2
  assert scan(3,ref a)==1 && scan(4,ref a)==2
  assert LAST==8 && FIRST==25 && stop()==42
  assert (all i=Int.max while false: false)
  assert !(any i=Int.min down Int.min: true)
  assert (find i=Int.max while true: true)==Int.max
  assert (find i=3: false->1/(i-i)) == -1
  var path
  let projected = find(mark(inout path,1)) i=mark(inout path,2) for j=3 {
    let t=i+j+3
    t==4
  } -> mark(inout path,t)
  assert path==124 && projected==4
  var k=5
  var limit=1
  let found = find(9) inout k down limit {
    if k==5 { limit=3; continue }
    k==2
  }
  assert k==3 && found==9
  let hit = any inout k while k<9 if k!=3 { k==5 }
  assert hit && k==5
  let ended = all inout k while true { break; true }
  assert ended && k==5
  let saved = find inout k while true { k++; true }
  assert saved==5 && k==6
  let changed = find inout k while true { k++; true } -> k
  assert changed==7 && k==7
  var offset=5usize
  let index=find(0usize) inout offset down 0usize { offset<4usize }
  assert offset==3usize && index==3usize
  path=0
  let direct = find i=4 down 0 {
    defer record(inout path,i)
    i==2
  } -> mark(inout path,9)
  assert direct==9 && path==4392
  path=0
  let with_continue = any i=1 while i<4 {
    defer record(inout path,i)
    if i==2 continue
    i==3
  }
  assert with_continue && path==123
  let live=heap_live_count()
  names()
  assert heap_live_count()==live
  println("ok")
}
"""


BISECT = """@forbid(unsafe)
module narrow
use std.io (println)

const LOW: Int = comptime { bisect i=-9..2: i < -4 }
const HIGH: Int = comptime { bisect last k=100: k*k <= 80 }
fn bisect(n: Int) -> Int { n+2 }
fn mark(inout path: Int, n: Int) -> Int { path=path*10+n; n }
fn note(inout path: Int, n: Int) { path=path*10+n }
fn early() -> Int {
  bisect m=9 {
    if m==7 return 27
    m<8
  }
}
// Deliberately shadow an outer binding and keep it in both bounds.
fn shadow(m: Int) -> Int {
  let got = bisect m=m-1..m+4 { m>0 }
  got-m
}
dispatch cut(key, n) {
  each i=n
  0 bisect last mid=n+1:mid*mid<=n
  1 bisect last=n:last<3
  2 sum:bisect pivot in i:pivot<2
  _ bisect last point in 1..n:point<4
}
fn main() io {
  assert LOW == -4 && HIGH == 8 && bisect(4) == 6 && early() == 27
  assert shadow(5)==4 && cut(0,80)==8 && cut(0,81)==9 && cut(0,-4)==0
  assert cut(1,6)==3 && cut(2,5)==7 && cut(3,8)==3
  for begin in -12..=12 {
    for end in -12..=12 {
      for limit in -16..=16 {
        let first = bisect k=begin..end: k<limit
        let last = bisect last k in begin..end { k<=limit }
        let upper = if limit<end { limit } else { end }
        let previous = if limit<end { limit } else { end-1 }
        assert first==(if upper>begin { upper } else { begin })
        assert last==(if previous>begin { previous } else { begin })
      }
    }
  }
  var path
  let answer = bisect k=mark(inout path,1)..mark(inout path,9) {
    defer note(inout path,k)
    k<7
  }
  assert path==19576 && answer==7
  path=0
  let sentinel=bisect last k=mark(inout path,9)..mark(inout path,1) {
    note(inout path,k)
    true
  }
  assert path==91 && sentinel==9
  var visits
  path=0
  let stopped = bisect i=8 {
    defer note(inout path, i)
    visits++
    if visits==1 continue
    if visits==3 break
    true
  }
  assert stopped==5 && path==446 && visits==3
  let a = [1, 2, 2, 3, 5]
  let pos = bisect k=5: a[k]>=0 && a[k]<2
  assert pos==1
  var edge=12
  let lazy = bisect k=edge {
    edge=0
    let k=k+1
    k<=9
  }
  assert lazy==9 && edge==0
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


def short_bodies(compiler, root):
    """Format and execute the same controls both ways, including named operators."""
    exercise(compiler, root, "short_bodies", SHORT_BODIES)
    path = root / "short_bodies.swt"
    args = ("fmt", path, "--no-cache", "--width", "40")
    p = run(compiler, *args)
    assert p.returncode == 0, p.stderr
    formatted = path.read_text()
    for fragment in (
        "if 2 divides n max=n", "if 2 divides n min=1", "if not c max = 4",
        "if not c min = 2", "if not v max=5", "if c divides max= 7",
        "parameter min = min+1", "result_name n->max=1:for i=n:max+=i",
        "result_context n->scope: Int=1:for i=n:scope+=i",
        "for i=n by=i by", "for i=0..n by+=i by", "while i=0..n by max=i by",
        "for i=n by++ by", "while i=0, i<n by-- by+1", "for i=n by[0]=i by[0]",
        "for i=n by-- n==0?9:by<0?by:0", "for i=n by-- by, q=q, by by-q",
        "for i=8 by-- n- -1 v+=i v", "for i=n by-- sum j=2 {j+1} v+=i v",
        "x.0-- x.0", "((x).0)-- x.0", "(x)[0].0-- x[0].0", "x.0- -x.0", "x--; (x)",
        "$place-- $place", "for i = 4 by-- by + 1", "$x--$y",
        "for i=n by, v=v, by+v by", "for i=n by[2][0] max=i max",
        "for 1.. by=i by", "while 1.. by++ by", "for 1.. by-- by",
        "for 0.. by, b=b, by+b by", "for 0..by by by v+=i", "for by=n v+=by",
        "var a var scope,dyn[2],effect",
        "if c and [true][0] min=6", "if c or [false][0] max=7",
        "if c and[0]=2 if c or[0]=3 if c to[0]=4", "1 to [n][0] max=i", "n in 1 to [4][0] min=n",
        '# "abc"+# #"xyz"#+# ##"q"##+#b"ab"', '# "abc" + # #"xyz"# + #s',
        "steps i while i<n&&a<3:a, b=b, a+b", "t[(sum i=n:i)]",
        "t[sum i=(sum j=n:j):i]", "if n in 0..hi max=n", "if n in 0..=hi min=n",
        "for:v, b=b, v+b", "for:if i>0:v, b=b, v+b", "for bits bit:v, b=b, v+b+bit",
        "for 1.. if i>0 v, b=b, v+b", "for 1.. v max=i", "for 1.. v, b=b, v+b",
        "t[(sum:i)]", "t[(sum j,x=[1, 2]:x)]", "t[max(0) ..4:i]",
        "t[sum i=n if i==3?true:false:i]", "max((sum i=n:i)) j,y=[0, 1]:y",
        "t[max(n) (a, b)=[(1, 2), (2, 1)]:a+b]", "t[sum (i) in 0..n:i]",
        "t[max (i)=n:i]", "sum(n) = n+1", "t[sum(n)]",
        "t[sum i=n:q=[i;2][0]; (q)]", "t[(sum i=n:q=i; -q+2)]", "t[sum i=n {q=i; -q+2}]",
        "for 1..by:v+=i", "sum ..mod by 2:i", "sum ..over if i>1:i",
        "for 1.. t[i]=i", "for 1.. return i", "if n in 0..by max=n",
        "if n in 0..=over min=n", "if n in 0..mod max=n", "t[sum bits bit:bit]",
        "sum digits(3) d:d", "sum 1.. by 2 mod 7:i", "for 1.. scope=i",
        "for 1.. by mod-1:v+=i", "count 1.. by over-1:i>1", "sum ..by over 2:i",
    ):
        assert fragment in formatted, (fragment, formatted)
    assert run(compiler, *args, "--check").returncode == 0
    exercise(compiler, root, "formatted_bodies", formatted)
    # Spacing is significant for the fixed-size array shorthand. Even a
    # second consecutive declaration must keep the original diagnostic.
    path.write_text("module bad\nf n = var a var scope [2] n\n")
    assert run(compiler, *args).returncode == 0
    assert "var a var scope [2]" in path.read_text()
    p = run(compiler, "check", path, "--human", "--no-cache")
    assert p.returncode != 0 and "E0200" in p.stderr, p
    for i, tail in enumerate(("by--by", "by-- (by)", "by-- -1", "by-- [by][0]", "by-- by<0?1:")):
        expect_reject(compiler, root, f"by_tail{i}", f"module m\nf n = var by for i=n {tail}\n", "E0200")
    for i, tail in enumerate(("x-- -1", "x-- (x)", "x-- [x][0]", "x++ -1", "x++ (x)", "x++ [x][0]")):
        expect_reject(compiler, root, f"post_tail{i}", f"module m\nf n = x:=n {tail}\n", "E0200")
    # Mark the colon that should own the sole diagnostic.
    for body in ("for i=n@:", "while i=0..n@:", "if n>0@: else:v=1", "if n>0:v++ else@:", "sum i=n@:",
                 "var by for i=n by-- sum j=n@:", "bisect j=n@:", "all j=n@:", "t:=[0] t[sum i=n@:]",
                 "steps j while j<n@:", "sum i=n@:/*empty*/"):
        line = f"f n->v={body}"
        path.write_text(f"module m\n{line.replace('@', '')}\n")
        p, items = diagnostics(compiler, path)
        errors = [d for d in items if d["severity"] == "error"]
        assert p.returncode > 0 and len(errors) == 1, (body, errors)
        err = errors[0]
        assert err["code"] == "E0200" and "expected statements after `:`" in err["message"], err
        start = err["primary"]["start"]
        assert start["line"] == 2 and start["col"] == line.index("@") + 1, (body, start)
    # A failed initializer must not swallow the next short declaration.
    path.write_text("module m\nf n->v=sum i=n:\ng n->x: Int=steps j while j<n:\nh n=\n")
    p, items = diagnostics(compiler, path)
    errors = [d for d in items if d["severity"] == "error"]
    assert p.returncode > 0 and [(d["code"], d["primary"]["start"]["line"]) for d in errors] == [
        ("E0200", 2), ("E0200", 3), ("E0200", 4)
    ], errors
    assert "short function body after `=`" in errors[-1]["message"], errors


def adjacent_runs(compiler, root):
    """All adjacent orderings, parity, guarded loads, and both overflow edges."""
    ops = [("==", operator.eq), ("!=", operator.ne), ("<", operator.lt),
           ("<=", operator.le), (">", operator.gt), (">=", operator.ge)]
    tests = []
    for i, (symbol, compare) in enumerate(ops):
        tests += [(f"s[i-1]{symbol}s[i]", compare, i), (f"s[i]{symbol}s[i-1]", compare, i)]
    tests += [("s[i]%2!=s[i-1]%2", operator.ne, 1), ("(s[i-1]&1)==s[i]%2", operator.eq, 2)]
    source = ["module runs", "use std.env (ArgView, arg_view)", "use std.io (println)"]
    for j, (expr, _, reset) in enumerate(tests):
        guard = "i>=1" if j % 2 else "i>0"
        source.append(f"@inline(never) fn run{j}(s: ArgView) -> Int {{ "
                      f"streak({reset}) i=#s: {guard}&&{expr} }}")
    source += ["""@inline(never) fn increment(s: ArgView, v: Int) -> Int {
  for i in 1..#s {
    if i>0 && s[i]==s[i-1] {
      v++
    } else { v = 4 }
  }
  v
}
@inline(never) fn distinct(s: ArgView, t: ArgView) -> Int {
  streak(1) i=#s: i>0 && s[i]==t[i-1]
}
@inline(never) fn shifted(s: ArgView) -> Int {
  streak(1) i=#s: i>0 && s[i]==s[i-2]
}
fn main() io {
  let s = arg_view(1usize) else { return }
  let t = arg_view(2usize) else { return }
  if t.size==1 { println("{increment(s, Int.max)}"); return }
  if t.size==2 { println("{shifted(s)}"); return }
  if t.size==3 { println("{distinct(s, t)}"); return }""",
               '  println("' + " ".join(f"{{run{j}(s)}}" for j in range(len(tests))) + '")', "}"]
    src, out = root / "runs.swt", root / "runs"
    src.write_text("\n".join(source) + "\n")
    cases = {}
    for data in (b"", b"A", b"AA", b"ABAAB", b"ABBCDD", b"\xff\x7f\x80\x01" * 16,
                 bytes(range(1, 256)), bytes(range(255, 0, -1)), b"\x80" * 257):
        want = []
        for expr, compare, reset in tests:
            best = current = 0
            for i, byte in enumerate(data):
                x, y = data[i - 1], byte
                if "%" in expr:
                    x, y = x % 2, y % 2
                if expr.startswith("s[i]"):
                    x, y = y, x
                current = current + 1 if i and compare(x, y) else reset
                best = max(best, current)
            want.append(best)
        cases[data] = " ".join(map(str, want)) + "\n"
    for flags, runner in targets():
        if runner is None:
            continue
        traces = {}
        for mode in (["--no-opt"], ["--release", "--strip"]):
            p = run(compiler, "build", src, "--no-cache", "--verify-codegen", *mode, *flags, "-o", out)
            assert p.returncode == 0, p
            if not flags and "--strip" in mode and platform.machine() == "x86_64" and shutil.which("objdump"):
                asm = run("objdump", "-d", out).stdout
                for j in range(len(tests)):
                    fn = re.search(rf"^[0-9a-f]+ <\S+run{j}_\w+>:\n(.+?)(?:\n\n|\Z)", asm, re.M | re.S)
                    assert fn and re.search(r"cmov\w+\s+%\w+,%rdx", fn[1]), (j, fn and fn[1])

            def check(data, t, answer=None):
                r = subprocess.run([*runner, out, data, t], capture_output=True, timeout=10)
                if answer is not None:
                    assert r.returncode == 0 and not r.stderr and r.stdout == answer.encode(), (data, t, r)
                else:
                    reason = b"integer overflow" if len(t) == 1 else b"ArgView.byte_at out of bounds"
                    assert r.returncode == 101 and not r.stdout and reason in r.stderr, (data, t, r)
                    assert traces.setdefault((data, t), r.stderr) == r.stderr, r

            for data, want in cases.items():
                check(data, b"", want)
            check(b"AB", b"x", "4\n")
            check(b"AA", b"x")
            check(b"AA", b"xx")
            check(b"ABCB", b"BCB", "4\n")
            check(b"AAAAA", b"AAA")


def rejections(compiler, root):
    for name, body, code in (
        ("borrow", "var xs=[1,2]; for i,x=xs { xs[i]=x }", "E1048"),
        ("borrow_field", "var xs=[[1,2]]; for i,x=xs[0] { xs[0][i]=x }", "E1048"),
        ("dup", "for x,x=[1,2] { let _ = x }", "E0601"),
        ("immutable", "let _ = all i=3 { i++; true }", "E0660"),
        ("guard", "let _ = sum i=3 if 1: i", "E0601"),
        ("scaledtype", "let _ = product i=2 over true:i", "E0601"),
        ("scaledmin", "let _ = min i=2 mod 3:i", "E0200"),
        ("scaledstep", "let _ = sum while i=1..5 by 0 mod 3:i", "E0200"),
        ("scaledname", "let _ = sum while _=1..5:2", "E0200"),
        ("predicate", "let _ = any i=3: i", "E0601"),
        ("findpredicate", "let _ = find i=3: i", "E0601"),
        ("findwild", "let _ = find _=3: true", "E0200"),
        ("argminwild", "let _ = argmin _=3: 1", "E0200"),
        ("argmaxscore", "let _ = argmax i=3: i==1", "E0601"),
        ("findtuple", "let _ = find (x,y)=[(1,2)]: true", "E0200"),
        ("findindexwild", "let _ = find _,x=[1,2]: x==1", "E0200"),
        ("findseed", "let _ = find(true) i=3: i==0", "E0601"),
        ("projection_type", "let _ = find i=2: true->false", "E0601"),
        ("live_type", "let _ = all i=2 while i: true", "E0601"),
        ("live_immutable", "let i=1; let _ = any inout i while true: true", "E0660"),
        ("live_missing", "let _ = find inout i: true", "E0200"),
        ("live_nested", "let _ = find j=2 for i=3 down 0: true", "E0200"),
        ("live_range", "let _ = find i=1..3 down 0: true", "E0200"),
        ("live_wild", "let _ = all _=1 while false: true", "E0200"),
        ("live_step", "let _ = all i=1 by 2 while true: false", "E0200"),
        ("immutable_bit", "for bits b=3 { b++ }", "E0660"),
        ("immutable_digit", "let _ = sum digits d=3 { d=0; d }", "E0660"),
        ("find_digit_wild", "let _ = find digits _=3: true", "E0200"),
        ("wrong_bit_type", "for bits b=true { let _ = b }", "E0601"),
        ("wrong_digit_type", "let _ = sum digits d=1u64: d", "E0601"),
        ("wrong_width", "let _ = sum bits(2u8) b=3: b", "E0200"),
        ("width_overflow", "for digits(9223372036854775808) d=3 { let _=d }", "E0200"),
        ("digit_parallel", "par for digits d=9 { let _=d }", "E0200"),
        ("bits_simd", "simd for bits b=9 { let _=b }", "E0200"),
        ("digit_step", "let _ = sum digits d=4 by 3: d", "E0200"),
        ("divisor_one", "let _ = sum quotients(1) of 9", "E0200"),
        ("divisor_zero", "for quotients(0) q=9 { let _=q }", "E0200"),
        ("divisor_suffix", "let _ = sum quotients(2u8) q=9:q", "E0200"),
        ("immutable_quotient", "for quotients(2) q=9 { q++ }", "E0660"),
        ("pack_type", "let _ = pack bits of true", "E0601"),
        ("pack_width", "let _ = pack digits(2u8) of 1", "E0200"),
        ("division_step_one", "let _ = steps divisions(1) of 1", "E0200"),
        ("division_step_zero", "let _ = steps exact divisions(0) of 1", "E0200"),
        ("division_step_suffix", "let _ = steps divisions(2u8) of 1", "E0200"),
        ("division_seed_type", "let _ = steps(true) divisions(2) of 3", "E0601"),
        ("division_input_type", "let _ = steps exact divisions(2) of true", "E0601"),
        ("exact_missing", "var x=4; while x/=2", "E0200"),
        ("exact_marker", "var x=4; while x/=2 once", "E0200"),
        ("exact_expression", "var x=4; while x/=1+1 exactly", "E0200"),
        ("exact_immutable", "let x=4; while x/=2 exactly", "E0660"),
        ("exact_type", "var x=true; while x/=2 exactly", "E0601"),
        ("divides_chain", "let _=2 divides 8==true", "E0210"),
        ("divides_type", "let _=true divides 8", "E0601"),
        ("progress_unnamed", "while _=1..3 {}", "E0200"),
        ("progress_missing", "while i=1 {}", "E0200"),
        ("progress_initial", "while i=true, false {}", "E0601"),
        ("progress_type", "while i=0u64..5u64 {}", "E0601"),
        ("progress_test", "while i=1, i+1 {}", "E0601"),
        ("progress_value", "while i=0..3 { i }", "E0650"),
        ("progress_scope", "while i=1..4 {}; let _=i", "E0401"),
        ("progress_zero", "while i=1..3 by 0 {}", "E0200"),
        ("progress_dynamic", "let n=2; while i=1..3 by n {}", "E0200"),
        ("progress_negations", "let n=2; while i=1..3 by --n {}", "E0200"),
        ("progress_index", "while i=1..3 by [2][0] {}", "E0200"),
        ("progress_parentheses", "while i=1..3 by (2) {}", "E0200"),
        ("progress_suffix", "while i=1..3 by 2i64 {}", "E0200"),
        ("progress_large", "while i=1..3 by 9223372036854775808 {}", "E0200"),
        ("progress_negative", "while i=1..3 by -1 {}", "E0200"),
        ("steps_unnamed", "let _ = steps _ while false {}", "E0200"),
        ("steps_missing", "let _ = steps while false", "E0200"),
        ("steps_tail", "let _ = steps i while i<3:", "E0200"),
        ("steps_value", "let _ = steps i while i<4 { i }", "E0650"),
        ("steps_if_value", "let _ = steps i while i<4 { if i==1 { i } else { 3 } }", "E0650"),
        ("steps_test", "let _ = steps i while i+1", "E0601"),
        ("steps_seed", "let _ = steps(true) i while false", "E0601"),
        ("steps_scope", "let _ = steps j while j<4; let _ = j", "E0401"),
        ("bisect_unnamed", "let _ = bisect _=5: true", "E0200"),
        ("bisect_open", "let _ = bisect i=1..=6: i<5", "E0200"),
        ("bisect_step", "let _ = bisect m=3 by 2: true", "E0200"),
        ("bisect_guard", "let _ = bisect last m=5 if m!=2: false", "E0200"),
        ("bisect_nested", "let _ = bisect i=2 for j=3: true", "E0200"),
        ("bisect_initial", "let _ = bisect i=true..4: false", "E0601"),
        ("bisect_integer", "let _ = bisect i=3usize: true", "E0601"),
        ("bisect_predicate", "let _ = bisect i=5: i", "E0601"),
        ("bisect_unit", "let _ = bisect i=5 { let t=i }", "E0601"),
        ("bisect_scope", "let _ = bisect i=5 { i<2 }; let _ = i", "E0401"),
        ("bisect_immutable", "let _ = bisect m=6 { m++; true }", "E0660"),
        ("streakpredicate", "let _ = streak i=4: i", "E0601"),
        ("chainpredicate", "let _ = chain i=1: i", "E0601"),
        ("chainbody", "let _ = chain i=4 { let x = i }", "E0601"),
        ("streakseed", "let _ = streak(false) i=4: i==0", "E0601"),
        ("badproduct", "let _ = product x=[1,2]: x==1", "E0601"),
        ("badmin", "let _ = min(0) i=4: true", "E0601"),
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
        exercise(compiler, root, "scaled", SCALED)
        exercise(compiler, root, "searches", SEARCHES)
        exercise(compiler, root, "digits", DIGITS)
        exercise(compiler, root, "progress", PROGRESS)
        exercise(compiler, root, "steps", STEPS)
        short_bodies(compiler, root)
        exercise(compiler, root, "live_search", LIVE_SEARCH)
        exercise(compiler, root, "bisect", BISECT)
        exercise(compiler, root, "lengths", LENGTHS)
        exercise(compiler, root, "snapshots", GLOBALS)
        exercise(compiler, root, "views", VIEWS, args=("ABC",))
        adjacent_runs(compiler, root)
        for name, reason, body, site in (
            ("guarded", "division by zero", "sum i=4 if i>0 {\n    let k = 6/(i-2)\n    k\n  }", "6/(i-2)"),
            ("overflow", "integer overflow", "sum i=2 {\n    i==0 ? Int.max : 1\n  }", "Int.max"),
            ("productoverflow", "integer overflow", "product i=2 {\n    i==0 ? Int.max : 2\n  }", "Int.max"),
            ("scaledoverflow", "integer overflow", "product i=2 over 1/(k-i) {\n    i==0 ? Int.max : 2\n  }", "Int.max"),
            ("packmul", "integer overflow", "pack 2 i=2 {\n    i==0 ? Int.max : 1/(i-k)\n  }", "Int.max"),
            ("packadd", "integer overflow", "pack 1 i=2 over 1/(k-i) {\n    i==0 ? Int.max : 1\n  }", "Int.max"),
            ("packpre", "division by zero", "pack 2 i=2 {\n    let a=1/(i-k)\n    Int.max+a\n  }", "1/(i-k)"),
            ("scaledsigned", "integer overflow", "sum i=1 over -k: Int.min", "over -k"),
            ("scaledzero", "division by zero", "product i=2 mod k-i:i", "mod k-i"),
            ("scaledlast", "integer overflow", "sum while i=Int.max..=Int.max mod 3: i", "sum while"),
            ("scaledcontinue", "integer overflow", "product while i=Int.max..=Int.max over 0 { if i>0 { continue }; i }", "product while"),
            ("streakoverflow", "integer overflow", "streak(Int.max) i=2 {\n    i==1\n  }", "i==1"),
            ("chaintrap", "division by zero", "chain i=2 {\n    let v = 8/(i-k)\n    v>0\n  }", "8/(i-k)"),
            ("argmaxscore", "division by zero", "argmax i=3: 1/(i-k)", "1/(i-k)"),
            ("argminmiss", "division by zero", "argmin(1/(k-1)) i=0: i", "k-1"),
            ("prefixlast", "integer overflow", "sum exclusive sum i=2: Int.max-i", "Int.max-i"),
            ("prefixorder", "integer overflow", "sum exclusive sum i=3: i==0?Int.max:0/(2-i)", "Int.max"),
            ("stepslast", "integer overflow", "steps(Int.max) i while i==Int.max", "steps("),
            ("stepscont", "integer overflow", "steps(Int.max) while true { continue }", "steps("),
            ("stepstest", "division by zero", "steps i while 2/(i-k)> -5", "2/(i-k)"),
            ("stepsbody", "division by zero", "steps i while i<3 {\n    let _=2/(i-k)\n  }", "2/(i-k)"),
            ("bisectcheck", "integer overflow", "bisect last i=Int.max..Int.max: false", "bisect last"),
            ("bisectsum", "integer overflow", "bisect i=Int.max-1..Int.max: false", "bisect i="),
            ("bisectlow", "integer overflow", "bisect i=Int.min..Int.min+2: true", "bisect i="),
            ("bisecttest", "division by zero", "bisect i=2 {\n    12/(i-k)>0\n  }", "12/(i-k)"),
            ("findseed", "division by zero", "find(1/(k-1)) i=0: true", "k-1"),
            ("findprojection", "division by zero", "find i=2: i==k->1/(i-k)", "1/(i-k)"),
            ("findlast", "integer overflow", "find i=Int.max while true: false", "find i="),
            ("findguard", "integer overflow", "any i=Int.max while true if false: true", "any i="),
            ("finddown", "integer overflow", "find i=1 down 0 { i=Int.min; continue; false }", "find i="),
            ("digitsource", "division by zero", "sum digits(0) d=1/(k-1): d", "k-1"),
            ("packsource", "division by zero", "pack bits(0) of (1/(k-1))", "k-1"),
            ("packoverflow", "integer overflow", "pack bits(64) of k", "pack bits"),
            ("packdecimal", "integer overflow", "pack digits of (1999999999999999998+k)", "pack digits"),
            ("exactzero", "integer overflow", "steps(Int.max-1) exact divisions(3) of (k-1)", "steps("),
            ("divideszero", "division by zero", "(k-1) divides 9", "divides 9"),
            ("dividesorder", "integer overflow", "(Int.max+k) divides (9/(k-1))", "Int.max+k"),
            ("dividesoverflow", "integer overflow", "(-k) divides Int.min", "divides Int.min"),
            ("stepdivision", "integer overflow", "steps(Int.max) divisions(3) of (k+2)", "steps("),
            ("stepseedfirst", "division by zero", "steps(1/(k-1)) divisions(2) of (Int.max+k)", "k-1"),
            ("digitbody", "integer overflow", "sum digits d=11 {\n    d * Int.max\n  }", "d * Int.max"),
            ("bitfilter", "division by zero", "sum bits b=2 if b==0 {\n    k/b\n  }", "k/b"),
            ("length", "index out of bounds", "#rows[k]", "#rows"),
            ("receiver", "index out of bounds", "sum _,_=rows[k]: 1", "rows[k]"),
        ):
            source = f"module m\nfn main() {{\n  let rows=[[0]]\n  let k=1\n  let _ = {body}\n}}\n"
            exercise(compiler, root, name, source, trap=(reason, site))
        exercise(compiler, root, "receivertrap", TRAPMAKER, trap=("index out of bounds", "rows[9]"))
        exercise(compiler, root, "updatezero", "module m\nfn main() {\n  var x=3\n  var d\n  while x/=d exactly\n}\n",
                 trap=("division by zero", "x/=d"))
        exercise(compiler, root, "dividesviews", """module m
dispatch f(k,n) {
  view d = n + 1
  view x = n / k
  _ flag d divides x
}
fn main() { assert f(0,Int.max)==1 }
""", trap=("integer overflow", "d divides x"))
        exercise(compiler, root, "divideswindow", """module m
dispatch f(k,n) {
  var t[1]
  each i = n
  view d = t[i]
  view x = i / 0
  _ count 1..:d divides x
}
fn main() { assert f(0,2)==1 }
""", trap=("index out of bounds", "d divides x"))
        exercise(compiler, root, "lentrap", TRAPLEN, trap=("empty source", 'panic("empty source")'))
        for label, loop in (
            ("finalstep", "while i=Int.max..=Int.max { total+=1 }"),
            ("nextstep", "while i=Int.max..=Int.max { continue }"),
            ("laststride", "while i=Int.max-1..Int.max by 2 { total+=1 }"),
            ("changed", "while i=0, i<2 { i=Int.max }"),
        ):
            source = f"module m\nfn main() {{\n  var total\n  {loop}\n}}\n"
            exercise(compiler, root, label, source, trap=("integer overflow", "while i="))
        rejections(compiler, root)
        exercise(compiler, root, "refdirect", REFDIRECT)
    print("Reduction order, ownership, snapshots, diagnostics and exact traps passed")


if __name__ == "__main__":
    main()
