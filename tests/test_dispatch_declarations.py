"""Short dispatch arms, shared declarations and default iteration clauses."""

import argparse
import json
from pathlib import Path
import platform
import re
import shutil
import subprocess
import tempfile

from test_affected import selected
from test_backends import run_wasm_wasi
from test_short_functions import diagnostics, expect_reject, lsp_exchange, run


PROGRAM = """@forbid(unsafe)
module routes

use std.io (println)
use std.rt (to_int)

// The contextual names are still ordinary identifiers outside their forms.
fn dispatch(each: Int) -> Int { each+1 }
fn case1(x: Int) -> Int { x+2 }
fn span(x: Int) -> Int { x-1 }
fn find(x: Int) -> Int { x+7 }
fn at(n: Int) -> Int { n+1 }
fn position(inout visits: Int) -> Int { visits++; 1 }

dispatch positioned(key, ref data: [Int; 4]) -> total {
  var bins[4], visits
  each i, [prev, x, next] = data
  view slot = bins[i]
  each j, [back, y, ahead] = data
  view column = bins[j]
  0 at 1:prev+x+next
  1 at i=position(inout visits):x+x+visits
  2 at 0:slot=7 i++ slot=9 i-- slot
  3 sum:at j=3-to_int(i):x*y
  4 for {at j=to_int(i):if j==1 continue if j==3 break column=x total+=column}
  5 at i=Int.max:if i>3 return 8 next
  6 at 0 {slot=11} at 1 {slot=13} at 0:slot
  7 at 2:at j=i-1:back+y+ahead
  8 at(5)
  9 at:=3 total=at visits=2 total+visits
  _ at i=2:while i>0:total+=x i--
}

pub dispatch choose(key: Int, n) -> answer {
  var input = n
  var bins[4], steps
  each i = n
  -9223372036854775808 key
  -7 input++ input
  0 while input>0:input/=2 answer++
  1 bins[2]+=n bins[2]
  2 bins[2]
  3 if n>0 answer+=n else answer--
  4 if n>0 {n+1} else {-1}
  5 sum:i
  6 for by 2:answer+=i
  7 if n>0 {answer=n return} 4
  8 if n>0 return choose(1, n) steps++
  9 steps=n for:steps+=i answer+=steps
  10 case1(dispatch(n))
  11 if n>0 return 1 else return 2
  12 max(-1):i
  13 sum 1..-1:i
  14 count 1.. by 2:i<5
  15 product 2..=:i
  16 sum 1..=-1 by 2:i
  17 for 2..=:answer+=i
  18 find(n) 1..:i*i>=n
  19 min(17) 2..=:n-i
  20 while 2..=:answer=(answer+7)%i
  21 while:if i==1 i++ answer+=i
  22 while 1..-1 by 2:answer+=i
  23 while i=1, i*i<=n answer+=i
  24 for answer+=i
  25 for answer++
  26 for bins[i]=i+1 bins[2]
  27 for while answer<i answer++
  28 while if answer<2 {true} else {false} {answer++}
  29 for return i+1 99
  30 var sum for sum max=i sum
  31 for j=3 answer+=j
  32 while input--1<4 input++ input
  33 for break 7
  34 for continue 8
  35 var count count+=1 for count++ count
  36 while input/=2 exactly input
  9223372036854775807 key
  _ key+n
}

dispatch samples(code, ref s: [Int; 4]) -> out {
  each i, [prev, x, next] = s
  span pairs = 0..#s by 2
  span inside = 1..#s-1
  span middle = 1..=#s-2
  0 sum:x
  1 count 1..:prev<x
  2 sum 1..-1:prev+2*x+next
  3 max 1.. if x>prev:x-prev
  4 sum by 2:x*next
  5 count:i==0||prev!=x
  6 any:x==s[0]||next>0?1:0
  7 all:x!=s[0]&&prev==0?1:0
  8 for {if i==0 return x out+=prev} -1
  9 sum for j=i:s[j]+x
  10 for ..-1:out+=next
  11 sum:x+(sum j=i:s[j])
  12 count 1..-1:prev<x&&next<x
  13 streak(1):i>0&&x==prev
  14 streak 1..:x>prev
  15 to_int(find(9usize) ..-1:x>next)
  16 sum pairs:x*next
  17 for inside:out+=prev+2*x+next
  18 sum middle if x>prev:x-prev
  19 max pairs for j=2:x+next+j
  20 to_int(find(9usize) inside:x>next)
  21 for pairs=4 out+=pairs
  22 sum inside=4:inside
  23 for pairs out+=next
  24 var inside out=find(1) inside++ out+inside
  25 chain:prev==x
  26 chain inside:prev>x
  27 chain if i>0:x<=prev
  28 chain pairs:x>=s[i-2]
  _ -1
}

dispatch spans(k, inout n: Int) -> total {
  each i = n
  view odd = i % 2
  span odds = 1..=n by 2
  span ends = 0..n-1
  span last = 9223372036854775806..=n by 2
  span scope = 0..n
  0 sum odds:odd
  1 for odds {n=2 total+=i} for odds:total+=i
  2 if n<0 return 42 sum ends:i
  3 count last:i==9223372036854775806
  4 for ends {if i==1 return span(i)} 99
  5 sum scope:i
  6 while {if i==1 n=2 total+=i}
  _ 0
}

dispatch bump(k, inout n: Int, ref by: Int) {
  var saved = n
  1 n+=by saved
  _ n
}

dispatch packet(k, ref data: [Int; 4], inout n: Int) {
  view size = #data
  view half = #data / 2
  view next = n + 1
  view code = k & 15
  view quotient = k / n
  each i, byte = data
  0 saved:=next n+=2 saved+next
  1 sum if i<half:byte
  2 count:i+1==size
  3 if n==0 return 81 quotient
  18 code
  _ to_int(size)
}

dispatch seeds(key, n) -> value {
  var last = -1
  var cursor = 0x10
  var low = -9223372036854775808
  var high = 9223372036854775807
  each pos = n
  0 for {last++ cursor+=2} cursor+last
  1 sum:pos+cursor
  2 low
  3 high
  _ last
}

dispatch change(k, inout a: [Int; 4]) {
  each i, v = a
  0 for {v+=1} sum:v
  _ 0
}

dispatch bins(k, inout data: [Int; 4], inout totals: [Int; 4]) -> hits {
  var counts[4]
  each i, [prior, x, after] = data
  view digit = x - 1
  view bucket = counts[digit]
  view retained = totals[digit]
  view previous = counts[prior]
  view current = totals[i]
  0 max:bucket++ bucket
  1 sum:bucket
  2 for {retained+=x} sum:current
  3 sum:old:=retained x=1 retained-old
  4 count:i==0||previous==0
  _ for:if x in 1..=4 {bucket++ hits+=bucket}
}

dispatch wide(k, inout data: [Int; 7]) {
  each i, [far, prior, _, value, _, ahead, last] = data
  view delta = value - prior
  view nearby = last > value
  view first = i == 0
  view raised = value + 1
  0 sum 3..-3:far+prior+value+ahead+last
  1 sum 2..-2:prior+ahead
  2 count:i<3||far<value
  3 for 2..-2 {prior=value} sum:value
  5 sum 2..:delta
  6 count:i>=4||nearby
  7 sum if first:raised
  8 sum 2.. for j=2:delta+j
  9 for {old:=raised value+=2 if raised!=old+2 return -1} sum:raised
  _ sum:for j=2 {if i>5 return value+j} value
}

dispatch steps(k, n) {
  each i = n
  view parity = i & 1
  view begin = i == 0
  0 sum:parity
  1 count:begin||i>3
  _ parity:=n parity
}

dispatch widest(k, ref data: [Int; 16]) {
  each i, [head, __WIDE__, tail] = data
  0 sum 15..:head
  _ sum ..-15:tail
}

dispatch label(k, n) -> String {
  var t = n
  view back = n - 1
  0 "key={k}, value={t}"
  1 "before={back}"
  _ "other"
}

dispatch flags(k, b: Bool) -> Bool {
  0 b
  _ !b
}

dispatch ranged(k, n) -> result {
  var copy = k
  each i = n
  -9223372036854775808..=-9223372036854775807 {
    copy
    -1
  }
  -2..=2 {
    n+10
    // Blank and comment-only lines have no key.

    -n
    if n>0 result+=n else result--
    copy+=n copy
    sum:i
  }
  0x10..=16 {
    n
  }
  17 k
  9223372036854775806..=9223372036854775807 {
    k-1
    copy
  }
  _ 42
}

dispatch describe(k, ref data: [Int; 3]) -> String {
  each i, [before, here, after] = data
  each j, other = data
  1 for 1..-1 {return "{i}: {before}, {here}, {after}"} "empty"
  2 for {for i+1.. {return "{here} and {other}"}} "empty"
  _ "other"
}

dispatch neighbors(k, inout data: [Int; 4]) -> v {
  var row[4]
  each i, [prev, x, next] = data
  view slot = row[i]
  span even = 0..#data by 2
  each j, [back, y, following] = data
  view column = row[j]
  view delta = y - back
  span odd = 1..#data by 2
  0 count for ..i:y<x
  1 count for i+1..:x>y
  2 count 1..:all 1..i:x!=y||prev!=back
  3 sum even for odd:x*y
  4 sum for i..:column+=x column
  5 for {slot=x} sum for ..=i:column
  6 for {for ..i {if y==x return x}} -1
  7 sum ..-1 for i+1.. if j>i:delta+next
  8 count for ..i:j==0||back<=y
  9 for {for i.. {y+=x break}} sum:x
  10 sum for h=2 for ..i:h+x+y
  11 sum for i..-1 by 2:following
  12 count:all i..:x<=y
  13 count for i.. if x==y:i==j
  14 sum:(sum ..i:y)+(sum i+1..:y)
  15 sum for ..i if j<i:y
  _ 0
}

dispatch lattice(k, n, inout stop) -> v {
  each i = n
  each j = n
  each h = stop
  0 sum for ..i for ..j:1
  1 sum for ..=i for j..=i:1
  2 for {for ..i {for ..j {v+=1}}}
  3 while {while i..stop {stop-- v++}}
  4 for {for i..stop {stop-- v++}}
  5 sum ..4 for i+1..4:j-i
  6 sum for ..i:sum j+1..i:h
  7 sum for j2=2 for ..i:j+j2
  8 sum j2=2 for ..n:j2+i
  9 sum 1.. for i-1..i:j
  10 for 1.. v+=i
  11 count ..=n:i==n
  12 sum for ..i for ..j:i+j+h
  13 sum for ..i if j<i:i+j
  14 sum for ..i:sum j..i:h
  _ 0
}

dispatch levels(k, n) {
  each a = n
  each b = n
  each c = n
  each d = n
  each e = n
  each f = n
  each g = n
  each h = n
  1 sum for for for for for for for:a+b+c+d+e+f+g+h
  _ sum for for for for for for for:h
}

dispatch repeated(k, n) -> v {
  each _ = n
  _ for:v++
}

dispatch comparePositions(k, n) -> v {
  each i = n
  span odd = 1..=n by 2
  each j = n
  0 count before:j<i
  1 count after:i<j
  2 sum odd before:i*10+j
  3 sum odd after:i*10+j
  4 sum.square after if j>i:i-j
  5 find(9) before:j==1
  6 sum after:v=v*10+i v
  7 count after=3:after>=0
  8 sum.square ..3:i-1
  _ sum exclusive sum:i+1
}

fn pack(mod: Int) -> Int { mod+2 }
fn coefficients(base: Int, m: Int) -> Int {
  pack base base=1..4 mod m {
    let m = base
    m
  }
}
dispatch joinValues(k, ref data: [Int; 3]) {
  each i, [prev, x, next] = data
  span front = 0..#data-1
  each j, y = data
  0 pack 10:x
  1 pack 10 mod 13:x
  2 pack 10 if i!=1:x
  3 pack 10 if i>4 mod 0:x
  4 pack 10 front mod 7:x
  5 pack 10 ..2 mod 7:x
  6 pack 10 mod x+2:x
  7 pack 10 after:y-x
  _ pack 10 1..:x-prev
}
fn main() io {
  assert pack(5)==7 && coefficients(10,13)==6
  assert (pack 10 mod=1..4:mod)==123
  assert joinValues(0,[1,2,3])==123 && joinValues(1,[1,2,3])==6
  assert joinValues(2,[1,2,3])==13 && joinValues(3,[1,2,3])==0
  assert joinValues(4,[1,2,3])==5 && joinValues(5,[1,2,3])==5
  assert joinValues(6,[1,2,3])==3 && joinValues(7,[1,2,3])==121
  assert joinValues(8,[1,2,3])==11
  assert comparePositions(0, 4) == 6 && comparePositions(1, 4) == 6
  assert comparePositions(0, 0) == 0 && comparePositions(1, 1) == 0
  assert comparePositions(2, 5) == 135 && comparePositions(3, 5) == 63
  assert comparePositions(4, 4) == 20 && comparePositions(5, 3) == 2
  assert comparePositions(6, 3) == 1 && comparePositions(7, 1) == 3
  assert comparePositions(8, 4) == 2 && comparePositions(9, 4) == 10
  assert choose(-9223372036854775808, 0) == -9223372036854775808
  assert choose(9223372036854775807, 0) == 9223372036854775807
  assert choose(-7, 17) == 18
  assert choose(0, 16) == 5
  assert choose(0, -1) == 0
  assert choose(1, 11) == 11
  assert choose(1, 2) == 2
  assert choose(2, 2) == 0
  assert choose(3, 7) == 7 && choose(3, 0) == -1
  assert choose(4, 3) == 4 && choose(4, 0) == -1
  assert choose(5, 4) == 6 && choose(5, -1) == 0
  assert choose(6, 5) == 6
  assert choose(7, 9) == 9 && choose(7, 0) == 4
  assert choose(8, 23) == 23 && choose(8, 0) == 0
  assert choose(9, 3) == 13
  assert choose(10, 2) == 5
  assert choose(11, -1) == 2
  assert choose(12, 0) == -1 && choose(12, 8) == 7
  assert choose(13, 2) == 0 && choose(13, 6) == 10
  assert choose(14, 10) == 2
  assert choose(15, 5) == 120 && choose(15, -1) == 1
  assert choose(16, 7) == 9 && choose(16, 8) == 16
  assert choose(17, 5) == 14 && choose(17, 2) == 2
  assert choose(18, 7) == 3 && choose(18, 1) == 1
  assert choose(19, 2) == 0 && choose(19, 1) == 17
  assert choose(20, 5) == 3 && choose(20, 0) == 0
  assert choose(21, 5) == 9 && choose(22, 7) == 9 && choose(23, 9) == 6
  assert choose(24, 4) == 6 && choose(24, -2) == 0
  assert choose(25, 5) == 5 && choose(26, 4) == 3
  assert choose(27, 4) == 3 && choose(28, 0) == 2
  assert choose(29, 0) == 99 && choose(29, 3) == 1
  assert choose(30, 7) == 6 && choose(31, 6) == 3
  assert choose(32, 1) == 3 && choose(32, 7) == 7
  assert choose(33, 3) == 7 && choose(34, 3) == 8
  assert choose(35, 5) == 6 && choose(36, 24) == 3
  assert choose(37, 2) == 39
  var a = [1, 5, 3, 3]
  assert positioned(0,a)==9 && positioned(1,a)==11 && positioned(2,a)==7
  assert positioned(3,a)==36 && positioned(4,a)==4 && positioned(5,a)==8
  assert positioned(6,a)==11 && positioned(7,a)==9 && positioned(8,a)==6
  assert positioned(9,a)==5 && positioned(10,a)==8
  assert samples(0, a) == 12
  assert samples(1, a) == 1
  assert samples(2, a) == 28
  assert samples(3, a) == 4
  assert samples(4, a) == 14
  assert samples(5, a) == 3
  assert samples(6, a) == 1
  assert samples(7, a) == 0
  assert samples(8, a) == 1
  assert samples(9, a) == 36
  assert samples(10, a) == 11
  assert samples(11, a) == 28
  assert samples(12, a) == 1
  assert samples(13, a) == 2
  assert samples(14, a) == 1
  assert samples(15, a) == 1
  assert samples(16, a) == 14 && samples(17, a) == 28
  assert samples(18, a) == 4 && samples(19, a) == 7 && samples(20, a) == 1
  assert samples(21, a) == 6 && samples(22, a) == 6 && samples(23, a) == 8
  assert samples(24, a) == 9
  assert samples(25, a) == 2 && samples(26, a) == 2
  assert samples(27, a) == 3 && samples(28, a) == 2
  assert samples(99, a) == -1
  var limit = 7
  assert spans(0, inout limit) == 4
  assert spans(5, inout limit) == 21
  assert spans(4, inout limit) == 0
  assert spans(6, inout limit) == 1 && limit == 2
  limit=7
  assert spans(1, inout limit) == 17 && limit == 2
  limit=Int.min
  assert spans(2, inout limit) == 42 && spans(0, inout limit) == 0
  limit=Int.max
  assert spans(3, inout limit) == 1
  assert change(0, inout a) == 16 && a[0] == 2 && a[3] == 4
  var input = [1, 3, 3, 2]
  var totals = [0; 4]
  assert bins(0, inout input, inout totals) == 2
  assert bins(1, inout input, inout totals) == 0
  assert bins(4, inout input, inout totals) == 4
  assert bins(2, inout input, inout totals) == 9
  assert totals[0] == 1 && totals[1] == 2 && totals[2] == 6
  assert bins(3, inout input, inout totals) == -11
  input = [-1, 1, 1, 9]
  assert bins(5, inout input, inout totals) == 3
  var samples7 = [1, 2, 3, 4, 5, 6, 7]
  assert wide(0, inout samples7) == 20
  assert wide(1, inout samples7) == 24
  assert wide(2, inout samples7) == 7
  assert wide(5, inout samples7) == 10
  assert wide(6, inout samples7) == 7
  assert wide(7, inout samples7) == 2
  assert wide(8, inout samples7) == 25
  assert wide(3, inout samples7) == 34 && samples7[1] == 4
  assert wide(4, inout samples7) == 7
  assert wide(9, inout samples7) == 55
  assert steps(0, 7) == 3 && steps(1, 7) == 4 && steps(2, 11) == 11
  let samples16 = [2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17]
  assert widest(0, samples16) == 2 && widest(1, samples16) == 17
  var num = 3
  assert bump(1, inout num, 4) == 3 && num == 7
  assert bump(2, inout num, 4) == 7 && num == 7
  assert packet(0, a, inout num) == 18 && num == 9
  assert packet(1, a, inout num) == 8 && packet(2, a, inout num) == 1
  assert packet(18, a, inout num) == 2 && packet(99, a, inout num) == 4
  num=0
  assert packet(3, a, inout num) == 81
  num=Int.max
  assert packet(3, a, inout num) == 0
  assert seeds(0, 3) == 24 && seeds(0, 0) == 15
  assert seeds(1, 3) == 51 && seeds(4, 3) == -1
  assert seeds(2, 0) == Int.min && seeds(3, 0) == Int.max
  assert label(0, 23) == "key=0, value=23" && label(9, 12) == "other"
  assert label(1, 23) == "before=22"
  assert flags(0, true) && !flags(6, true)
  assert ranged(-9223372036854775808, 2) == -9223372036854775808
  assert ranged(-9223372036854775807, 2) == -1
  assert ranged(-2, 7) == 17 && ranged(-1, 7) == -7
  assert ranged(0, 7) == 7 && ranged(0, 0) == -1
  assert ranged(1, 7) == 8 && ranged(2, 7) == 21
  assert ranged(16, 7) == 7 && ranged(17, 7) == 17
  assert ranged(9223372036854775806, 0) == 9223372036854775805
  assert ranged(9223372036854775807, 0) == 9223372036854775807
  assert ranged(18, 7) == 42
  assert describe(1, [17, 5, 7]) == "1: 17, 5, 7"
  assert describe(2, [17, 5, 7]) == "17 and 5"
  var rows = [1, 5, 3, 3]
  assert neighbors(0, inout rows) == 3
  assert neighbors(1, inout rows) == 2
  assert neighbors(2, inout rows) == 3
  assert neighbors(3, inout rows) == 32
  assert neighbors(4, inout rows) == 52
  assert neighbors(5, inout rows) == 28
  assert neighbors(6, inout rows) == 3
  assert neighbors(7, inout rows) == 24
  assert neighbors(8, inout rows) == 5
  assert neighbors(10, inout rows) == 78
  assert neighbors(11, inout rows) == 14
  assert neighbors(12, inout rows) == 3
  assert neighbors(13, inout rows) == 4
  assert neighbors(14, inout rows) == 36
  assert neighbors(15, inout rows) == 16
  assert neighbors(9, inout rows) == 24 && rows[1] == 10
  var stop = 4
  assert lattice(0, 5, inout stop) == 10
  assert lattice(1, 5, inout stop) == 35
  assert lattice(2, 5, inout stop) == 10
  assert lattice(3, 4, inout stop) == 3 && stop == 1
  stop = 4
  assert lattice(4, 4, inout stop) == 4 && stop == 0
  assert lattice(5, 0, inout stop) == 10
  assert lattice(6, 5, inout stop) == 20
  assert lattice(7, 4, inout stop) == 14
  assert lattice(8, 4, inout stop) == 16
  assert lattice(9, 4, inout stop) == 3
  assert lattice(10, 4, inout stop) == 6
  assert lattice(11, 4, inout stop) == 1
  assert lattice(12, 5, inout stop) == 60
  assert lattice(13, 4, inout stop) == 18
  assert lattice(14, 4, inout stop) == 10
  assert repeated(0, 7) == 7
  assert levels(0, 2) == 128 && levels(1, 2) == 1024
  println("ok")
}
""".replace("__WIDE__", ", ".join(["_"] * 29))

INVALID = [
    ("pack_bad_type", "f(k,n: Bool) {\n  _ pack n i=3:i", "expected `Int`"),
    ("pack_bad_mod", "f(k,n) {\n  _ pack 10 i=n mod true:i", "matching numeric types"),
    ("pack_missing_clause", "f(k,n) {\n  _ pack 10 mod n:1", None),
    ("steps_wild", "f(k,n) {\\n  each _ = n\\n  _ steps .. while false", "named `each` index"),
    ("discard_pair", "f(k,n) {\n  each _=n\n  each j=n\n  _ sum after:j", "named outer index"),
    ("discard_argmax", "f(k,n) {\n  each _=n\n  _ argmax:n", "named first binding"),
    ("mismatched_pair", "f(k,n) {\n  each i=n\n  each j=k\n  _ sum before:i+j", "same extent"),
    ("single_pair", "f(k,n) {\n  each i=n\n  _ sum after:i", None),
    ("digit_unknown", "f(k,n) {\\n  digits of other\\n  _ 0", "digit source"),
    ("digit_array", "f(k,n) {\\n  var xs[2]\\n  digits of xs\\n  _ 0", "digit source"),
    ("digit_param", "f(k,n: Bool) {\\n  digits of n\\n  _ 0", "digit source"),
    ("digit_shadow", "f(k,n) {\\n  var x=n\\n  digits of x\\n  _ sum bits x:x", "redeclares"),
    ("digit_twice", "f(k,n) {\\n  digits of n\\n  digits of k\\n  _ 0", None),
    ("digit_leak", "f(k,n) {\\n  digits of n\\n  _ sum bits\\n}\\ndispatch g(k,n) {\\n  _ sum bits", None),
    ("missing_key", "f() {\\n  _ 0", "integer selector"),
    ("selector_type", "f(k: U8) {\\n  0 0\\n  _ 1", "selector"),
    ("selector_ref", "f(ref k) {\\n  _ 0", "selector"),
    ("parameter", "f(k, k) {\\n  _ 0", "duplicate dispatch binding"),
    ("result", "f(k, n) -> n {\\n  _ 0", "duplicate dispatch binding"),
    ("local", "f(k, n) {\\n  var n\\n  _ 0", "duplicate dispatch binding"),
    ("locals", "f(k) {\\n  var a, a\\n  _ 0", "duplicate dispatch binding"),
    ("initializer", "f(k) {\\n  var a = 3/k\\n  _ 0", "dispatch locals"),
    ("default_large", "f(k) {\\n  var a = 9223372036854775808\\n  _ 0", "dispatch locals"),
    ("default_small", "f(k) {\\n  var a = -9223372036854775809\\n  _ 0", "dispatch locals"),
    ("default_suffix", "f(k) {\\n  var a = 3u64\\n  _ a", "dispatch locals"),
    ("default_neg_suffix", "f(k) {\\n  var a = -3i32\\n  _ 0", "dispatch locals"),
    ("default_neg_param", "f(k) {\\n  var a = -k\\n  _ a", "dispatch locals"),
    ("array", "f(k) {\\n  var a[k]\\n  _ 0", "dispatch locals"),
    ("each_source", "f(k, n) {\\n  each i = other\\n  _ 0", "source"),
    ("at_wrong", "f(k,n) {\\n  each i=n\\n  _ at j=1:j", None),
    ("at_wild", "f(k,n) {\\n  each _=n\\n  _ at 0:1", "named `each` index"),
    ("at_missing", "f(k,n) {\\n  each i=n\\n  _ at 0:", "statements"),
    ("at_rebind", "f(k,n) {\\n  each i=n\\n  _ at 1:var i i", "cannot rebind"),
    ("at_type", "f(k,n) {\\n  each i=n\\n  _ at i=true:i", "mismatch"),
    ("at_scope", "f(k,n) {\\n  each i=n\\n  _ at 0 {i++} i", None),
    ("at_levels", "f(k,n) {\\n  each i=n\\n  _ at 0:at 1:i", "cannot rebind"),
    ("each_name", "f(k, n) {\\n  each i, [x, x, y] = n\\n  _ 0", "distinct"),
    ("each_even", "f(k, n) {\\n  each i, [a, b, c, d] = n\\n  _ 0", "odd number"),
    ("each_short", "f(k, n) {\\n  each i, [a] = n\\n  _ 0", "odd number"),
    ("each_wide", "f(k, n) {\\n  each i, [" + "_, " * 32 + "a] = n\\n  _ 0", "at most 31"),
    ("each_duplicate", "f(k, n) {\\n  each i, [a, _, b, _, a] = n\\n  _ 0", "distinct"),
    ("each_outer", "f(k, n) {\\n  each i, [a, _, b, _, k] = n\\n  _ 0", "conflict"),
    ("each_outer_shadow", "f(k, n) {\\n  each i, [a, _, b, _, c] = n\\n  _ sum:var a a", "cannot rebind"),
    ("each_capture", "f(k, n) -> v {\\n  each i, v = n\\n  _ 0", "conflict"),
    ("each_rebind", "f(k, n) {\\n  each i = n\\n  0 sum:var i i\\n  _ 0", "cannot rebind"),
    ("each_nested", "f(k, n) {\\n  each i = n\\n  0 sum:sum:i\\n  _ 0", "cannot rebind"),
    ("each_levels", "f(k, n) {\\n" + "".join(f"  each i{i} = n\\n" for i in range(9)) + "  _ 0", "at most 8"),
    ("each_index_duplicate", "f(k,n) {\\n  each i = n\\n  each i = n\\n  _ 0", "conflict"),
    ("each_index_view", "f(k,n) {\\n  each i = n\\n  view diff = i-1\\n  each diff = n\\n  _ 0", "conflict"),
    ("each_span_view", "f(k,n) {\\n  each i = n\\n  span rest = 1..n\\n  each j = n\\n  view rest = j+1\\n  _ 0", "conflict"),
    ("each_elem_alias", "f(k,n) {\\n  each i, x = n\\n  each j, [x, y, z] = n\\n  _ 0", "conflict"),
    ("each_nested_view", "f(k,n) {\\n  each i = n\\n  each j = n\\n  view diff = j-i\\n  _ 0", "view operand"),
    ("each_nested_source", "f(k,n) {\\n  each i = n\\n  each j = i\\n  _ 0", "source"),
    ("each_nested_scope", "f(k,n) {\\n  each i = n\\n  each j = n\\n  _ sum:j", None),
    ("each_nested_bound", "f(k,n) {\\n  each i = n\\n  each j = n\\n  _ sum for ..j:j", None),
    ("each_nested_shadow", "f(k,n) {\\n  each i = n\\n  each j = n\\n  _ sum for ..i:var i j", "cannot rebind"),
    ("each_nested_shadow2", "f(k,n) {\\n  each i = n\\n  each j = n\\n  _ sum for ..i:var j i", "cannot rebind"),
    ("each_nested_excess", "f(k,n) {\\n  each i = n\\n  each j = n\\n  _ sum for ..i for ..j:j", "cannot rebind"),
    ("each_nested_span", "f(k,n) {\\n  each i = n\\n  each j = n\\n  span tail = 1..n\\n  _ sum tail:i", None),
    ("each_bound", "f(k, n) {\\n  each i = n\\n  0 sum 1..-n:i\\n  _ 0", "trailing positions"),
    ("progress_nested", "f(k, n) -> v {\\n  each i = n\\n  _ while:while:v+=i", "cannot rebind"),
    ("progress_shadow", "f(k, n) -> v {\\n  each i = n\\n  _ while:var i v+=i", "cannot rebind"),
    ("progress_stride", "f(k, n) -> v {\\n  each i = n\\n  _ while 1.. by 0:v+=i", "positive"),
    ("progress_bound", "f(k, n) -> v {\\n  each i = n\\n  _ while 1..-n:v+=i", "trailing positions"),
    ("view_source", "f(k, n) {\\n  each i = n\\n  view j = n - 1\\n  _ 0", "view operand"),
    ("param_view_source", "f(k,n) {\\n  view x = #missing\\n  _ 0", "dispatch parameter"),
    ("param_view_operand", "f(k,n) {\\n  view x = k + other\\n  _ 0", "dispatch parameter"),
    ("param_view_local", "f(k,n) {\\n  var v = n\\n  view x = v - 1\\n  _ 0", "dispatch parameter"),
    ("param_view_chain", "f(k,n) {\\n  view x = n - 1\\n  view y = x + 1\\n  _ 0", "dispatch parameter"),
    ("param_view_identity", "f(k,n) {\\n  view x = n\\n  _ x", "single operation"),
    ("param_view_expr", "f(k,n) {\\n  view x = n + 1 + 2\\n  _ x", "after a parameter view"),
    ("param_view_decl", "f(k,n) {\\n  view n = k - 1\\n  _ 0", "distinct"),
    ("param_view_placeholder", "f(k,n) {\\n  view _ = k - 1\\n  _ 0", "distinct"),
    ("param_view_duplicate", "f(k,n) {\\n  view y = n - 1\\n  view y = k + 1\\n  _ 0", "distinct"),
    ("param_view_each", "f(k,n) {\\n  view i = n - 1\\n  each i = n\\n  _ 0", "conflict"),
    ("param_view_alias", "f(k,n) {\\n  view y = n - 1\\n  each i = n\\n  view y = i+1\\n  _ 0", "conflict"),
    ("param_view_shadow", "f(k,n) {\\n  view y = n - 1\\n  _ sum y=n:y", "redeclares"),
    ("param_view_store", "f(k,n) {\\n  view y = n - 1\\n  _ y=1 y", None),
    ("param_view_limit", "f(k,n) {\\n" + "".join(f"  view v{i} = n + 1\\n" for i in range(32)) + "  _ 0", "at most 31"),
    ("view_missing", "f(k, n) {\\n  each i = n\\n  view j = i + other\\n  _ 0", "view operand"),
    ("view_name", "f(k, n) {\\n  each i = n\\n  view i = i + 1\\n  _ 0", "distinct"),
    ("view_placeholder", "f(k, n) {\\n  each i = n\\n  view _ = i + 1\\n  _ 0", "distinct"),
    ("view_index", "f(k, n) {\\n  each i, x = n\\n  view x = i + 1\\n  _ 0", "distinct"),
    ("view_duplicate", "f(k, n) {\\n  each i = n\\n  view x = i + 1\\n  view x = i + 2\\n  _ 0", "duplicate view"),
    ("view_common", "f(k, n) -> v {\\n  each i = n\\n  view v = i + 1\\n  _ 0", "conflict"),
    ("view_shadow", "f(k, n) {\\n  each i = n\\n  view plus = i + 1\\n  _ sum:plus:=0 plus", "cannot rebind"),
    ("view_chain", "f(k, n) {\\n  each i = n\\n  view plus = i + 1\\n  view twice = plus + 1\\n  _ 0", "view operand"),
    ("view_excess", "f(k, n) {\\n  each i = n\\n" + "".join(f"  view u{i} = i + 1\\n" for i in range(32)) + "  _ 0", "at most 31"),
    ("view_expr", "f(k, n) {\\n  each i = n\\n  view j = i + 1 * 3\\n  _ 0", "single view operation"),
    ("view_identity", "f(k, n) {\\n  each i = n\\n  view j = i\\n  _ 0", "arithmetic operator"),
    ("view_store", "f(k, n) {\\n  each i = n\\n  view j = i + 1\\n  _ for {j=2} 0", None),
    ("view_outside", "f(k, n) {\\n  each i = n\\n  view j = i + 1\\n  _ j", None),
    ("view_scalar", "f(k, n) {\\n  each i = n\\n  view slot = n[i]\\n  _ 0", "fixed-array"),
    ("view_captured", "f(k,n) {\\n  each i = n\\n  view slot = a[i]\\n  _ var a[4] sum:slot", "fixed-array"),
    ("view_forward", "f(k,n) {\\n  var a[4]\\n  each i = n\\n  view slot = a[j]\\n  view j = i+1\\n  _ 0", "earlier"),
    ("view_recursive", "f(k,n) {\\n  var a[4]\\n  each i = n\\n  view slot = a[slot]\\n  _ 0", "earlier"),
    ("view_bool_key", "f(k,n) {\\n  var a[4]\\n  each i = n\\n  view valid = i<4\\n  view slot = a[valid]\\n  _ 0", "earlier"),
    ("view_place_key", "f(k,n) {\\n  var a[4]\\n  each i = n\\n  view slot = a[i]\\n  view x = a[slot]\\n  _ 0", "earlier"),
    ("view_place_shape", "f(k,n) {\\n  var a[4]\\n  each i = n\\n  view slot = a[i+1]\\n  _ 0", "view index"),
    ("view_place_ref", "f(k,ref a: [Int; 3]) {\\n  each i, x = a\\n  view slot = a[i]\\n  _ for {slot++} 0", None),
    ("view_place_shadow", "f(k,n) {\\n  var a[4]\\n  each i = n\\n  view slot = a[i]\\n  _ sum:var a[3] slot", "redeclares"),
    ("span_outside", "f(k,n) {\\n  span odds = 1..n by 2\\n  _ 0", None),
    ("span_unbound", "f(k,n) {\\n  each i = n\\n  _ sum missing:i", None),
    ("span_value", "f(k,n) {\\n  each i = n\\n  span odds = 1..n by 2\\n  _ odds", None),
    ("span_placeholder", "f(k,n) {\\n  each i = n\\n  span _ = 1..n\\n  _ 0", "distinct"),
    ("span_by", "f(k,n) {\\n  each i = n\\n  span by = 1..n\\n  _ 0", "distinct"),
    ("span_element", "f(k,n) {\\n  each i, x = n\\n  span x = 1..#n\\n  _ 0", "distinct"),
    ("span_index", "f(k,n) {\\n  each i = n\\n  span i = 1..n\\n  _ 0", "distinct"),
    ("span_view", "f(k,n) {\\n  each i = n\\n  view odd = i%2\\n  span odd = 1..n\\n  _ 0", "distinct"),
    ("span_param", "f(k,n) {\\n  each i = n\\n  span n = 1..n\\n  _ 0", "conflict"),
    ("span_common", "f(k,n) -> v {\\n  each i = n\\n  span v = 1..n\\n  _ 0", "conflict"),
    ("span_duplicate", "f(k,n) {\\n  each i = n\\n  span part = 1..n\\n  span part = 2..n\\n  _ 0", "duplicate span"),
    ("span_limit", "f(k,n) {\\n  each i = n\\n" + "".join(f"  span part{i} = 1..n\\n" for i in range(32)) + "  _ 0", "at most 31"),
    ("span_start", "f(k,n) {\\n  each i = n\\n  span part = k..n\\n  _ 0", "literal"),
    ("span_wrong_source", "f(k,n) {\\n  each i = n\\n  span part = 1..k\\n  _ 0", "extent"),
    ("span_length", "f(k,n) {\\n  each i = n\\n  span part = 1..#n\\n  _ 0", "extent"),
    ("span_no_length", "f(k,n) {\\n  each i, x = n\\n  span part = 1..n\\n  _ 0", "extent"),
    ("span_skip", "f(k,n) {\\n  each i = n\\n  span part = 1..n-k\\n  _ 0", "literal"),
    ("span_negative", "f(k,n) {\\n  each i = n\\n  span part = 1..n by -1\\n  _ 0", "positive"),
    ("span_zero", "f(k,n) {\\n  each i = n\\n  span part = 1..n by 0\\n  _ 0", "positive"),
    ("span_step", "f(k,n) {\\n  each i = n\\n  span part = 1..n by k\\n  _ 0", "positive"),
    ("span_override", "f(k,n) {\\n  each i = n\\n  span part = 1..n by 2\\n  _ sum part by 3:i", None),
    ("span_nested", "f(k,n) {\\n  each i = n\\n  span part = 1..n by 2\\n  _ sum part:sum part:i", "cannot rebind"),
    ("arm_rebind", "f(k) -> v {\\n  0 v:=4 v\\n  _ 0", "redeclares"),
    ("unbound", "f(k, n) {\\n  each i = n\\n  0 i\\n  _ 0", None),
    ("no_default", "f(k) {\\n  0 1", "final `_`"),
    ("default_first", "f(k) {\\n  _ 0\\n  1 1", "last"),
    ("duplicate_default", "f(k) {\\n  _ 0\\n  _ 1", "last"),
    ("duplicate", "f(k) {\\n  2 7\\n  0x02 1\\n  _ 0", "duplicate dispatch key"),
    ("negative", "f(k) {\\n  -2 7\\n  -2 1\\n  _ 0", "duplicate dispatch key"),
    ("negative_zero", "f(k) {\\n  -0 7\\n  0 1\\n  _ 0", "duplicate dispatch key"),
    ("oversized", "f(k) {\\n  9223372036854775808 7\\n  _ 0", "Int"),
    ("undersized", "f(k) {\\n  -9223372036854775809 7\\n  _ 0", "Int"),
    ("overflow", "f(k) {\\n  18446744073709551616 7\\n  _ 0", "Int"),
    ("suffix", "f(k) {\\n  1u32 7\\n  _ 0", "unsuffixed"),
    ("empty_arm", "f(k) {\\n  1\\n  _ 0", "arm body"),
    ("empty_fallback", "f(k) {\\n  _", "arm body"),
    ("key_type", "f(k) {\\n  false 1\\n  _ 0", "integer"),
    ("wrong_return", "f(k) {\\n  1 true\\n  _ 0", "mismatch"),
    ("multiline", "f(k) {\\n  0 if k>0 {\\n    return 1\\n  } 0\\n  _ 1", "one line"),
    ("multiline_header", "f(k,\\n  x) {\\n  _ 0", "one line"),
    ("descending", "f(k) {\\n  1..=-1 {\\n    -1\\n  }\\n  _ 0", "ascending"),
    ("empty_range", "f(k) {\\n  0..=0 {\\n  }\\n  _ 0", "too few"),
    ("range_short", "f(k) {\\n  0..=2 {\\n    1\\n    2\\n  }\\n  _ 0", "too few"),
    ("range_long", "f(k) {\\n  0..=0 {\\n    1\\n    2\\n  }\\n  _ 0", "too many"),
    ("range_full", "f(k) {\\n  -9223372036854775808..=9223372036854775807 {\\n    1\\n  }\\n  _ 0", "too few"),
    ("range_max", "f(k) {\\n  1..=9223372036854775808 {\\n    1\\n  }\\n  _ 0", "Int"),
    ("range_suffix", "f(k) {\\n  1..=2u8 {\\n    1\\n    2\\n  }\\n  _ 0", "unsuffixed"),
    ("range_same_line", "f(k) {\\n  1..=1 { 1 }\\n  _ 0", "separate lines"),
    ("range_exclusive", "f(k) {\\n  1..2 {\\n    1\\n  }\\n  _ 0", None),
    ("range_overlap", "f(k) {\\n  -1..=0 {\\n    2\\n    3\\n  }\\n  -0..=1 {\\n    0\\n    1\\n  }\\n  _ 0", "duplicate dispatch key"),
    ("range_duplicate", "f(k) {\\n  2 0\\n  1..=0x2 {\\n    1\\n    2\\n  }\\n  _ 0", "duplicate dispatch key"),
    ("range_after_default", "f(k) {\\n  _ 1\\n  1..=1 {\\n    2\\n  }", "last"),
    ("nested_shadow", "f(k, n) {\\n  1 if k>0 {let n = 4 return n} 1\\n  _ 0", "redeclares"),
    ("tuple_shadow", "f(k) -> v {\\n  1 let (v, other) = (1, 2) other+v\\n  _ 0", "redeclares"),
    ("closure_shadow", "f(k) {\\n  var y\\n  1 let add = fn(y: Int) -> Int { y+1 } add(1)\\n  _ 0", "redeclares"),
    ("each_shadow", "f(k, ref a: [Int; 3]) {\\n  each i, x = a\\n  1 sum:let (z, x) = (1, 2) z+x\\n  _ 0", "cannot rebind"),
]


def functional(compiler, work):
    path = work / "routes.swt"
    path.write_text(PROGRAM)
    p, items = diagnostics(compiler, path)
    assert p.returncode == 0 and not items, (p.stderr, items)
    # The implicit repetition in seeds has no written index. An explicit
    # binding in the same arm should still get the ordinary unused warning.
    explicit = work / "explicit.swt"
    explicit.write_text(PROGRAM.replace("for {last++", "for unused=n {last++"))
    p, items = diagnostics(compiler, explicit)
    assert p.returncode == 0 and [d["code"] for d in items] == ["L2211"], (p.stderr, items)
    # Flat reductions consume the depth budget just like nested loops.
    expect_reject(compiler, work, "nested_depth", PROGRAM.replace(
        "for for:h", "for " * 80 + "for:h"), code="E0204")
    targets = [("native", [])]
    qemu = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")
    if platform.machine() == "x86_64" and qemu:
        targets.append(("aarch64-linux", [qemu]))
    if shutil.which("node"):
        targets.append(("wasm32", None))
    for target, runner in targets:
        flags = [] if target == "native" else ["--target", target]
        for mode in (["--no-opt"], ["--release", "--strip"]):
            out = work / "routes"
            p = run(compiler, "build", path, "--no-cache", "--human", *flags, *mode, "-o", out)
            assert p.returncode == 0, (target, mode, p.stderr)
            r = (run_wasm_wasi(str(out)) if runner is None else
                 subprocess.run([*runner, str(out)], capture_output=True, text=True, timeout=20))
            assert r.returncode == 0 and r.stdout == "ok\n", (target, mode, r)
        print(f"dispatch: {target} checked and release passed")
    for target in ("windows-x64", "macos-aarch64"):
        p = run(compiler, "build", path, "--target", target, "--no-cache", "--human",
                "--release", "--desktop-runtime", "-o", work / target)
        assert p.returncode == 0, (target, p.stderr)


def formatting(compiler, work):
    src = """module formatting

pub dispatch price(k,n)->v {
var running = n
var bins[32]
digits   of   running
view   previous=n-1
each i=n
view first=i==0
view slot=bins[i]
span odd=1 ..= n   by   2
each other = n
view column=bins[other]
span part=2..n
-1     k  +  n
2 sum  1..  if i % 2 == 0 : i + running
3  for  by 2 : v += running + i // running total
4 max(-1) :i
5 ..= 6 {
for  by  2 : v += i + running + running + running + running
sum  1..-1 : running + i
}
7 sum..-1 : i
8 max(-2)..-2 : i
9 sum j = running .. n : j
10 product  2 ..=  : i
11 find(n)  1 ..  : i*i >= n
12 min(18)  1 ..= -1 by 2 : n - i
13 streak(1) : i > 2
14 count : first
15 min(21)   odd   if i>1 : i
16 for  odd :  v += i
17 sum  odd  for j=i : j
18 max : slot++  slot
19 sum  bits  bit = n : bit
20 for  digits(4)  d =n : v+= d
21 find(-2) digits d=n : d > 0
22 chain : i > 1
23 while : i++ v+=i
24 while  2 ..= : v+=i
25 while j = 2 , j*j <= n v+=j
26 while 1..-1 by 2 : v+= i
27 steps(2) j while  j*j<=n
28 steps   while running>1:  running/= 2
29 steps cursor while cursor < running : running--
30 count  for  ..i : other < i
31 sum  for  i + 1 ..  by 2 : column
32 sum  for  i .. : other
33 count  ..=n : i==n
34 while  ..n : while i .. n : v += other
35 sum odd  for  part : i + other
36 for  1 .. v += i
37 bisect   last   mid = n + 1 : mid * mid <= n
38 bisect  last in 1 .. n  : last < 3
39 sum  quotients(5)  of   n
40 pack  bits(24)   of n
41 sum quotients(3) q=n : q
42 steps(1)  divisions(7)
43 steps  exact divisions(2)
44 pack  bits(6)
45 for  digits  d : v+=d
46 steps(1) ..  while i<n && slot >0
47 find(0) q = n down 0 : q>2 ->  q-1
48 all inout  running while running<10:running>1 ? 1 : 0
49 at  3 : slot
50 sum : at other = i + 1 : column
51 product   over i + 1 :  i + 2
52 sum  while  2 ..=   mod i : 3
53 product   1 ..= 5 over i  : n + 1 - i
54 sum  while  j = 1 .. n by 2  mod  7 : j
55 sum . square  ..3 : i - 2
56 argmax(7)  odd after : i - other
57 sum   exclusive   sum  : i
58 count  before : i>other
59 sum . square  after  mod  11 : i - other
60 if  2  divides  running {while running /= 2  exactly} v=running
61 pack  7  mod  19  : i + 2
62 pack  n  j = n : j
63 pack  3  odd mod 11 : i
64 for   running += i  running
65 for bins[ i ] = i
66 for  if i > 0 v++
67 for  running++  running
_  -1
}

fn normal(x: Int) -> Int { x + 1 }
"""
    path = work / "formatting.swt"
    path.write_text(src)
    fmt = ("fmt", path, "--width", "40", "--no-cache")
    p = run(compiler, *fmt)
    assert p.returncode == 0, p.stderr
    lines = path.read_text().splitlines()
    assert lines[2:84] == [
        "pub dispatch price(k, n) -> v {", "  var running = n", "  var bins[32]", "  digits of running", "  view previous = n - 1", "  each i = n",
        "  view first = i == 0", "  view slot = bins[i]", "  span odd = 1..=n by 2",
        "  each other = n", "  view column = bins[other]", "  span part = 2..n",
        "  -1 k+n", "  2 sum 1.. if i%2==0:i+running",
        "  3 for by 2:v+=running+i // running total", "  4 max(-1):i",
        "  5..=6 {", "    for by 2:v+=i+running+running+running+running",
        "    sum 1..-1:running+i", "  }", "  7 sum ..-1:i", "  8 max(-2) ..-2:i",
        "  9 sum j=running..n:j", "  10 product 2..=:i", "  11 find(n) 1..:i*i>=n",
        "  12 min(18) 1..=-1 by 2:n-i", "  13 streak(1):i>2", "  14 count:first",
        "  15 min(21) odd if i>1:i", "  16 for odd:v+=i", "  17 sum odd for j=i:j",
        "  18 max:slot++ slot", "  19 sum bits bit=n:bit", "  20 for digits(4) d=n:v+=d",
        "  21 find(-2) digits d=n:d>0", "  22 chain:i>1", "  23 while:i++ v+=i",
        "  24 while 2..=:v+=i", "  25 while j=2, j*j<=n v+=j", "  26 while 1..-1 by 2:v+=i",
        "  27 steps(2) j while j*j<=n", "  28 steps while running>1:running/=2",
        "  29 steps cursor while cursor<running:running--",
        "  30 count for ..i:other<i", "  31 sum for i+1.. by 2:column",
        "  32 sum for i..:other", "  33 count ..=n:i==n",
        "  34 while ..n:while i..n:v+=other", "  35 sum odd for part:i+other",
        "  36 for 1.. v+=i",
        "  37 bisect last mid=n+1:mid*mid<=n", "  38 bisect last in 1..n:last<3",
        "  39 sum quotients(5) of n", "  40 pack bits(24) of n", "  41 sum quotients(3) q=n:q",
        "  42 steps(1) divisions(7)", "  43 steps exact divisions(2)", "  44 pack bits(6)", "  45 for digits d:v+=d",
        "  46 steps(1) .. while i<n&&slot>0", "  47 find(0) q=n down 0:q>2 -> q-1",
        "  48 all inout running while running<10:running>1?1:0",
        "  49 at 3:slot", "  50 sum:at other=i+1:column",
        "  51 product over i+1:i+2", "  52 sum while 2..= mod i:3",
        "  53 product 1..=5 over i:n+1-i", "  54 sum while j=1..n by 2 mod 7:j",
        "  55 sum.square ..3:i-2", "  56 argmax(7) odd after:i-other",
        "  57 sum exclusive sum:i", "  58 count before:i>other",
        "  59 sum.square after mod 11:i-other",
        "  60 if 2 divides running {while running/=2 exactly} v=running",
        "  61 pack 7 mod 19:i+2", "  62 pack n j=n:j",
        "  63 pack 3 odd mod 11:i",
        "  64 for running+=i running", "  65 for bins[i]=i",
        "  66 for if i>0 v++", "  67 for running++ running",
        "  _ -1",
    ], lines
    assert run(compiler, *fmt, "--check").returncode == 0
    assert run(compiler, "check", path, "--no-cache").returncode == 0


EDITOR = """module editor
/// Choose a calculation.
@must_use
pub dispatch act(key, number) -> answer {
  var saved = number
  digits of saved
  each idx = number
  0..=2 {
    saved+=number saved
    next_number(number)
    sum:idx+number
  }
  4 answer+=number
  5 sum digits(3) decimal=number:decimal+decimal
  6 for bits flag=number:answer+=flag
  7 while 1..=:answer+=idx
  8 while cursor=1, cursor<number answer+=cursor
  9 steps(1) scan while scan<number:scan+=2
  10 bisect last mid=number:mid*mid<=number
  11 bisect probe in 2..number:probe<5
  12 sum quotients(3) quotient=number:quotient
  13 pack bits(8) of number
  14 sum quotients(5) of number
  15 pack digits
  16 steps exact divisions(3)
  17 find atIndex=number down 0:atIndex<3 -> atIndex+1
  18 all inout saved while saved<10:saved>0?1:0
  _ key+saved
}
fn next_number(n: Int) -> Int { n + 1 }
dispatch window(which, ref data: [Int; 3]) {
  var bins[8]
  view limit = #data
  view unusedHalf = #data / 2
  view nextKey = which + 1
  each pos, [far, prev, value, next, ahead] = data
  view slope = value - prev
  view first = pos == 0
  view spare = ahead - prev
  view keyIndex = value - 1
  view bucket = bins[keyIndex]
  view unused = bins[slope]
  view direct = data[pos]
  span interior = 1..#data-1
  each column, [earlier, other, later] = data
  view difference = other - earlier
  view mark = bins[column]
  view unusedLater = later + 1
  span suffix = 1..#data
  1 sum interior:slope
  2 for {if pos==0 return value+ahead else if pos==2 return far} -1
  3 count:first||slope>0
  4 for interior {return value} 0
  5 max:bucket++ bucket
  6 sum:direct+bins[0]
  7 count:pos+1<limit
  8 if limit>0 return nextKey 0
  9 count for ..pos:value>other
  10 sum interior for suffix:mark+=difference mark+value
  11 sum for pos+1..:other
  12 count for ..pos:column==0||earlier==value
  13 sum:sum pos..:other
  14 steps .. while pos<3&&value>0
  15 find:value>0 -> data[pos]+value
  16 at 1:prev+value
  17 sum:at column=1:other+mark
  _ sum ..-1:next+value
}
fn main() { assert act(0, 4) == 8 }
"""


def tooling(compiler, work):
    path = work / "editor.swt"
    path.write_text(EDITOR)
    outdir = work / "doc"
    p = run(compiler, "doc", path, "--out", outdir, "--document-private-items")
    assert p.returncode == 0, p
    doc = (outdir / "editor.md").read_text()
    sig = "pub fn act(key: Int, number: Int) -> Int"
    assert sig in doc and "Choose a calculation." in doc and "$case" not in doc, doc
    p = run(compiler, "inspect", path, "--json")
    assert p.returncode == 0 and "$case" not in p.stdout, p
    funcs = json.loads(p.stdout)["modules"][0]["functions"]
    assert funcs[0]["must_use"] and funcs[0]["signature"] == sig, funcs
    names = ["act", "next_number", "window", "main"]
    assert [f["name"] for f in funcs] == names

    def query(cmd, *args):
        p = run(compiler, "query", cmd, path, *args)
        assert p.returncode == 0 and "$case" not in p.stdout, p
        return json.loads(p.stdout)

    assert [f["name"] for f in query("outline")["modules"][0]["items"]] == names
    calls = query("callees", "act")["callees"]
    assert calls == query("callers", "next_number")["callers"], calls
    assert [(c["caller"], c["callee"], c["line"]) for c in calls] == [("act", "next_number", 10)]
    assert [f["name"] for f in query("effect_set", "act")["functions"]] == ["act"]
    assert query("failure_points", "act") == {"failure_points": []}
    first, = query("hash", "act")["hashes"]
    path.write_text(EDITOR.replace("idx+number", "idx-number"))
    second, = query("hash", "act")["hashes"]
    assert first["interface_hash"] == second["interface_hash"]
    assert first["body_hash"] != second["body_hash"]
    path.write_text(EDITOR)
    requests = [("symbols", "documentSymbol", {})]
    expected = {}
    for word in ("act", "key", "number", "answer", "saved", "idx", "data", "prev", "value", "next", "pos", "far", "ahead", "first", "slope", "interior", "bins", "keyIndex", "bucket", "direct", "which", "nextKey", "limit", "decimal", "flag", "cursor", "scan",
                 "column", "earlier", "other", "later", "difference", "mark", "suffix", "mid", "probe", "quotient", "atIndex"):
        spans = [(i, m.start(), m.end()) for i, line in enumerate(EDITOR.splitlines())
                 for m in re.finditer(rf"\b{word}\b", line)]
        expected[word] = spans
        for n, (line, col, _) in enumerate([spans[0], spans[-1]]):
            at = {"position": {"line": line, "character": col}}
            requests.extend([
                ((word, n, "decl"), "definition", at),
                ((word, n, "refs"), "references", {**at, "context": {"includeDeclaration": True}}),
                ((word, n, "edits"), "rename", {**at, "newName": "renamed"}),
            ])
    result = lsp_exchange(compiler, path, EDITOR, requests)
    assert [s["name"] for s in result["symbols"]] == names

    def span(entry):
        r = entry["range"]
        return (r["start"]["line"], r["start"]["character"], r["end"]["character"])

    for word, spans in expected.items():
        for n in range(2):
            assert span(result[word, n, "decl"]) == spans[0], (word, n, result[word, n, "decl"])
            refs = result[word, n, "refs"]
            assert sorted(map(span, refs)) == spans, (word, refs)
            edits = result[word, n, "edits"]["changes"][path.as_uri()]
            assert sorted(map(span, edits)) == spans and all(e["newText"] == "renamed" for e in edits), (word, edits)
    expect_reject(compiler, work, "ignored", EDITOR.replace("assert act(0, 4) == 8", "act(0, 4)"),
                  code="E1802", line=EDITOR.count("\n", 0, EDITOR.index("assert act(")) + 1)
    expect_reject(compiler, work, "attr", EDITOR.replace("@must_use", "@inline(always)"),
                  contains="code-generation attributes")
    print("dispatch: documentation, inspection, queries and cross-arm editor operations passed")


def incremental(compiler, work):
    path = work / "selection.swt"
    source = """fn offset() -> Int { 1 }
dispatch calc(key, n) {
  var bins[8]
  view next = n+1
  each i = n
  view parity = i % 2
  view slot = bins[parity]
  span part = 1..n
  each j = n
  view adjacent = j + 1
  1..=2 {
    sum part for ..i:slot++ slot+next+adjacent
    n*n
  }
  _ 0
}
test "changed" { assert calc(2, 4) > 0 }
test "other" { assert true }
"""
    path.write_text(source)
    selected(compiler, work, path, ["changed", "other"], 0)
    selected(compiler, work, path, [], 2)
    source = source.replace("next = n+1", "next = n+2")
    path.write_text(source)
    selected(compiler, work, path, ["changed"], 1)
    selected(compiler, work, path, [], 2)
    source = source.replace("bins[parity]", "bins[i]")
    path.write_text(source)
    selected(compiler, work, path, ["changed"], 1)
    selected(compiler, work, path, [], 2)
    source = source.replace("part = 1..n", "part = 0..n by 2")
    path.write_text(source)
    selected(compiler, work, path, ["changed"], 1)
    selected(compiler, work, path, [], 2)
    source = source.replace("adjacent = j + 1", "adjacent = j + 2")
    path.write_text(source)
    selected(compiler, work, path, ["changed"], 1)
    selected(compiler, work, path, [], 2)
    # Adding nodes renumbers generated symbols. That must not break
    # the old edge to the dispatcher or hide a new edge from the arm.
    changed = source.replace("n*n", "n*n+offset()")
    path.write_text(changed)
    selected(compiler, work, path, ["changed"], 1)
    path.write_text(changed.replace("{ 1 }", "{ 2 }"))
    selected(compiler, work, path, ["changed"], 1)
    selected(compiler, work, path, [], 2)
    path.write_text(changed.replace("n*n+offset()", "n-n"))
    selected(compiler, work, path, ["changed"], 1, fails=True)


def traps(compiler, work):
    path, exe = work / "traps.swt", work / "traps"
    path.write_text("""module traps
use std.env (arg_view, ArgView)
dispatch test_key(k, s: ArgView) -> total {
  var bins[8]
  view tooLarge = #s + 9223372036854775807
  view bad = k / 0
  each i, [far, before, x, after, later] = s
  view delta = x - far
  view quotient = x / i
  view overflow = x + 9223372036854775807
  view ahead = later - x
  view bucket = bins[x]
  view earlier = bins[before]
  view invalid = bins[overflow]
  view unsafeDiv = bins[quotient]
  span including = 0..=#s
  each j, [back, y, next] = s
  view inner = y - back
  view divide = y / j
  view row = bins[y]
  0 count:i==0||before!=x
  1 sum:before
  2 sum:after
  3 for:total+=9223372036854775807
  4 sum:x/(i-i)
  5 sum:far
  6 sum:later
  7 sum 0..=:x
  8 sum:delta
  9 sum:quotient
  10 sum:overflow
  11 sum:ahead
  12 count:i<2||delta==0
  13 sum including:x
  15 max:bucket++ bucket
  16 sum:earlier
  17 sum:invalid
  18 for:unsafeDiv++
  19 count:i==0||x>=8||earlier>0
  20 tooLarge
  21 if #s==0 return 0 bad
  22 count:i==0||tooLarge==0
  23 while:if i==0 i+=2 total+=x
  24 while:i+=3 total+=x
  25 while:if i==0 i=Int.max
  26 sum for ..i:inner
  27 count for ..i:j==0||inner!=0
  28 sum for i..:divide
  29 sum for ..=i:row
  30 sum for i+9223372036854775807..:j
  31 count for i+1..:i==0||back==x
  32 at 0:if #s==0 return 0 before
  33 at i=Int.max:if #s==0 return 0 after
  34 at i=0:if #s==0 return 0 bucket++
  35 at i=0:if #s==0 return 0 at j=i:divide
  36 at i=Int.max:if i>3 return 0 later
  37 sum before:inner
  38 sum after:next
  39 sum.square before:divide
  40 argmin after:next
  41 pack 9223372036854775807 mod 11:i==0?x:quotient/(i-1)
  42 pack 2 mod 0:x
  43 pack 1:9223372036854775807
  _ 0
}
dispatch trimmed(k, n) {
  each i = n
  span cut = 0..n-1
  14 sum cut:i
  _ 0
}
fn main() io {
  let k = arg_view(1usize) else { return }
  let s = arg_view(2usize) else { return }
  let _ = test_key(k.parse_int().unwrap_or(0), s)
  let _ = trimmed(k.parse_int().unwrap_or(0), Int.min)
}
""")
    targets = [([], [])]
    qemu = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")
    if platform.machine() == "x86_64" and qemu:
        targets.append((["--target", "aarch64-linux"], [qemu]))
    for target, runner in targets:
        for flags in (["--no-opt"], ["--release", "--strip", "--verify-codegen"]):
            p = run(compiler, "build", path, "--forbid-unsafe", "--no-cache", "--human",
                    *target, *flags, "-o", exe)
            assert p.returncode == 0, p.stderr
            for k in (*range(14), *range(15, 44)):
                assert run(*runner, exe, k, "").returncode == (101 if k in (7, 13) else 0)
                r = run(*runner, exe, k, "aba")
                assert (r.returncode == 0) == (k in (0, 12, 19, 23, 27, 31, 36)), (target, flags, k, r)
                if k not in (0, 12, 19, 23, 27, 31, 36):
                    assert r.returncode == 101 and "panic" in r.stderr.lower(), (k, r)
                    line = next(i for i, s in enumerate(path.read_text().splitlines(), 1) if s.startswith(f"  {k} "))
                    assert f" test_key ({path}:{line})" in r.stderr, (k, r)
                    if k in (17, 20, 22, 25, 30, 33, 41, 43):
                        assert "integer overflow" in r.stderr, r
                    if k in (18, 21, 28, 35, 39, 42):
                        assert "division by zero" in r.stderr, r
                    assert "$case" not in r.stderr, (k, r)
            r = run(*runner, exe, 14, "")
            line = path.read_text().splitlines().index("  14 sum cut:i") + 1
            assert r.returncode == 101 and f" trimmed ({path}:{line})" in r.stderr, r


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, default=Path("build/sweat-stage2"))
    compiler = parser.parse_args().compiler.resolve()
    with tempfile.TemporaryDirectory(prefix="sweat-dispatch-") as tmp:
        work = Path(tmp)
        functional(compiler, work)
        formatting(compiler, work)
        tooling(compiler, work)
        incremental(compiler, work)
        for name, body, contains in INVALID:
            source = "module bad\n\ndispatch " + body.replace("\\n", "\n") + "\n}\nfn main() {}\n"
            expect_reject(compiler, work, name, source, contains=contains)
        traps(compiler, work)
    print(f"dispatch: formatter, {len(INVALID)} rejections and lazy traps passed")


if __name__ == "__main__":
    main()
