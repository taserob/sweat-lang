"""Dynamic-modulus remainder strength reduction (R4/R7).

A whole-function relational proof (opt_bounded_var_remainder) shows
0 <= dividend < K*m for a loop-invariant positive Int modulus m, letting
codegen replace IDIV with K-1 conditional subtractions. The dividend keeps
its original checked arithmetic; sites the proof cannot establish keep the
generic guarded division with identical results and trap behavior.

Covered shapes: loop counters (for/while, incl. the &&-refined right
operand), a tracked best index, constants added to a counter, scaled
counters, transfer through another variable, branch joins, an exact
modulus form (a = m-1), recurrences whose backedge bound comes from the
remainder itself, and early-return guards. Mutation/aliasing (reassigned
modulus, inout calls, shadowed modulus, call in the dividend) and
unprovable dividends must retain the guarded fallback. For a growing
modulus, compare batched additions with independent scalar steps.
"""
import argparse
import platform
import shutil
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MIN = -(1 << 63)
MAX = (1 << 63) - 1

SOURCE = r'''
use std.env (ArgView as Arg, arg_view)
use std.io (println)
@inline(never)
fn vrot(s: Arg) -> Int {
  size := s.size
  var best = 0
  for i in 1..size {
    var j = 0
    while j < size && s[(i + j) % size] == s[(best + j) % size] { j++ }
    if j < size && s[(i + j) % size] < s[(best + j) % size] { best = i }
  }
  best
}
@inline(never)
fn vsums(m: Int) -> Int {
  var acc = 0
  for i in 0..m {
    for j in 0..m { acc += (i + j) % m; acc += (i + 2) % m }
  }
  acc
}
@inline(never)
fn vwhile(m: Int) -> Int {
  var acc = 0
  var i = 0
  while i < m {
    var j = 0
    while j < m && (i + j) % m != 999999 { acc += (i + j) % m; j++ }
    i++
  }
  acc
}
@inline(never)
fn vwhileguard(m: Int) -> Int {
  var acc = 0
  if m >= 1 {
    var i = 0
    while i < m {
      var j = 0
      while j < m && (i + j) % m != 999999 { acc += (i + j) % m; j++ }
      i++
    }
  }
  acc
}
@inline(never)
fn vwrap3(m: Int) -> Int {
  var acc = 0
  for i in 0..m { for j in 0..m { for k in 0..m { acc += (i + j + k) % m } } }
  acc
}
@inline(never)
fn vnegdiv(m: Int, x: Int) -> Int {
  var acc = 0
  for i in 0..3 { acc += (x + i) % m }
  acc
}
@inline(never)
fn vguarddiv(m: Int, x: Int) -> Int {
  var acc = 0
  if x >= 0 { for j in 0..m { acc += (x + j) % m } }
  acc
}
@inline(never)
fn vmutmod(m: Int) -> Int {
  var mm = m
  var acc = 0
  for i in 0..m { acc += (i + mm) % mm; mm += 1 }
  acc
}
fn vbump(inout a: Int) { a += 1 }
@inline(never)
fn vinoutmod(m: Int) -> Int {
  var mm = m
  var acc = 0
  for i in 0..3 { vbump(inout mm); acc += (i + mm) % mm }
  acc
}
@inline(never)
fn vshadow(m: Int) -> Int {
  var acc = 0
  for i in 0..m {
    let m = i + 2
    for j in 0..3 { acc += (j + i) % m }
  }
  acc
}
fn vshift(x: Int) -> Int { x + 1 }
@inline(never)
fn vcalldiv(m: Int, v: Int) -> Int {
  var acc = 0
  for i in 0..m { acc += (vshift(v) + i) % m }
  acc
}
@inline(never)
fn vcondassign(m: Int, flag: Bool) -> Int {
  var acc = 0
  if m >= 0 {
    var a = 0
    if flag { a = m - 1 } else { a = 1 }
    for j in 0..m { acc += (a + j) % m }
  }
  acc
}
@inline(never)
fn vcond2(m: Int, flag: Bool) -> Int {
  var acc = 0
  if m >= 0 {
    var a = 0
    if flag { a = m - 1 } else { a = m - 1 }
    for j in 0..m { acc += (a + j) % m }
  }
  acc
}
@inline(never)
fn vnestn(m: Int) -> Int {
  var acc = 0
  for i in 0..m {
    let n = m - 1
    for j in 0..n { acc += (i + j) % m }
  }
  acc
}
@inline(never)
fn vrecwrap(m: Int) -> Int {
  var acc = 0
  if m > 0 {
    var a = 0
    for i in 0..m { a = (a + i) % m; acc += a }
  }
  acc
}
@inline(never)
fn vrecearly(m: Int) -> Int {
  var acc = 0
  if m <= 0 { return 0 }
  var a = 0
  for i in 0..m { a = (a + i) % m; acc += a }
  acc
}
@inline(never)
fn vmul3(m: Int) -> Int {
  var acc = 0
  for i in 0..m { acc += (i * 3) % m; acc += ((i + 1) * 2) % m }
  acc
}
@inline(never)
fn vtransfer(m: Int) -> Int {
  var acc = 0
  let k = m - 1
  for j in 0..m { if j < k { acc += (j + j) % m } }
  acc
}
@inline(never)
fn vsubone(m: Int) -> Int {
  var acc = 0
  for i in 0..m { for j in 0..m { acc += (i + j - 1) % m } }
  acc
}
@inline(never)
fn vmuldiv(m: Int, x: Int) -> Int {
  var acc = 0
  for i in 0..m { acc += (i * 2) % m; acc += (x * 2 + i) % m }
  acc
}
@inline(never)
fn vtot(n0: Int) -> Int {
  var n = n0
  var v = n
  var p = 2
  while p * p <= n {
    if n % p == 0 { v -= v / p; while n % p == 0 { n /= p } }
    p++
  }
  if n > 1 { v -= v / n }
  v
}
@inline(never)
fn vchangediv(n: Int, d: Int) -> Int {
  var i = 1
  var v = 0
  while v < 2 { if v == 1 { i = d } v++ }
  n / i + n % i
}
@inline(never)
fn vendpoint(n: Int, v: Int, step: Int) -> Int {
  for i in 0..n { if i == 0 { return (v + step) % n } }
  77
}
@inline(never)
fn vrolling(v0: Int, step: Int, count: Int) -> Int {
  var v = v0
  var d = 2
  while d <= count { v = (v + step) % d; d++ }
  v
}
@inline(never)
fn vpostloop(n: Int, x: Int) -> Int {
  var v = 0
  for i in 0..n { v += (x + i) % n }
  v
}
@inline(never)
fn vaffine(m: Int) -> Int {
  // A negative dividend produces a negative remainder. This comparison
  // cannot prove a positive modulus without an independent bound on m.
  let a = (2 * m - 1) % 10
  if a < m { (a + 0) % m } else { 0 }
}
@inline(never)
fn vaffineguard(m: Int) -> Int {
  if m <= 0 { return 0 }
  let a = (2 * m - 1) % 10
  if a < m { (a + 1) % m } else { 0 }
}
@inline(never)
fn vplain(m: Int, x: Int) -> Int {
  if m > 0 && x >= 0 && x < m { return x % m }
  -1
}
@inline(never)
fn vplainloop(m: Int) -> Int {
  if m <= 0 { return -1 }
  var v = 0
  for i in 0..m {
    let next = v + i
    v = next % m
  }
  v
}
@inline(never)
fn vplainfour(m: Int, x: Int) -> Int {
  if m > 0 && x >= 0 && x < m {
    let twice = x * 2
    let four = twice * 2
    return twice % m + four % m
  }
  -1
}
@inline(never)
fn vplaintwo(m: Int, x: Int) -> Int {
  if m > 0 && x >= 0 && x < m {
    let saved = x * 2 + x
    return saved % m
  }
  -1
}
@inline(never)
fn vplainjoin(m: Int, flag: Bool) -> Int {
  if m <= 0 { return -1 }
  var next = m
  if flag { next = 999 }
  next % m
}
fn overwrite(inout x: Int) -> Int { x = 999; 1 }
@inline(never)
fn vplainpoke(m: Int, x: Int) -> Int {
  if m > 0 && x >= 0 && x < m && overwrite(inout x) == 1 { return x % m }
  -1
}
@inline(never)
fn vplainstride(m: Int) -> Int {
  if m <= 0 { return -1 }
  var x = 0
  var a = 0
  for i in 0..2 by overwrite(inout x) { a += x % m }
  a + x % m
}
@inline(never)
fn vplainshadow(m: Int) -> Int {
  if m <= 0 { return -1 }
  let x = m
  var a = 0
  if m > 1 {
    let x = 999
    a += x % m
  }
  a + x % m
}
fn main() io {
  let s = arg_view(1usize) else { println("nos"); return }
  println("rot={vrot(s)}")
  for m in [-3, 0, 1, 2, 3, 5, 7] {
    println("m={m} sums={vsums(m)} while={vwhile(m)} wguard={vwhileguard(m)} mut={vmutmod(m)}")
  }
  for m in [1, 2, 3, 4, 5, 6] { println("w3 m={m} {vwrap3(m)}") }
  for x in [-100, -7, -1, 0, 1, 9, 100] {
    println("x={x} neg={vnegdiv(7, x)} neg3={vnegdiv(3, x)} guard={vguarddiv(7, x)} call={vcalldiv(7, x)}")
  }
  for m in [1, 2, 5] {
    println("im m={m} {vinoutmod(m)} shadow={vshadow(m)} cond={vcondassign(m, true)} cond2={vcond2(m, false)} nest={vnestn(m)} recw={vrecwrap(m)} rece={vrecearly(m)} sub={vsubone(m)} mul={vmuldiv(m, 10)} mul3={vmul3(m)} trans={vtransfer(m)}")
  }
  println("condneg={vcondassign(-3, true)} nest0={vnestn(0)} nest1={vnestn(1)} rec0={vrecearly(0)} recneg={vrecwrap(-4)}")
  for n in [-5, 0, 1, 2, 12, 97, 99999999] { println("tot n={n} {vtot(n)}") }
  for d in [-7, -1, 1, 2, 13] { println("chg d={d} {vchangediv(100, d)} {vchangediv(-100, d)} {vchangediv(-9223372036854775807, d)}") }
  for n in [1, 2, 3, 7, 9223372036854775807] {
    println("ep n={n} {vendpoint(n, 20, 3)} {vendpoint(n, -20, 3)} {vendpoint(n, 20, -25)}")
  }
  println("epneg={vendpoint(-1, Int.min, 0)} ball={vendpoint(0, 7, 1)}")
  for c in [0, 1, 2, 9] { println("roll c={c} {vrolling(-50, 7, c)} {vrolling(50, -7, c)}") }
  for n in [1, 2, 5] { println("post n={n} {vpostloop(n, -9)}") }
  for m in -24..25 {
    if m != 0 { println("affine m={m} {vaffine(m)} {vaffineguard(m)}") }
    println("local m={m} {vplainloop(m)} {vplainjoin(m, true)} {vplainjoin(m, false)} {vplainstride(m)} {vplainshadow(m)}")
    for x in [-1, 0, 1, 6, 23, 24] {
      println("x={x} {vplain(m, x)} {vplainfour(m, x)} {vplaintwo(m, x)} {vplainpoke(m, x)}")
    }
  }
}
'''

TRAPS = {
    "split_sum_overflow": (r'''
@inline(never)
fn f(i: Int, v: Int, n: Int) -> Int {
  while i < n {
    v += 7
    v %= i
    i++
  }
  v
}
fn main() io { println("{f(Int.max - 4, Int.max - 13, Int.max)}") }
''', "integer overflow"),
    "split_product_overflow": (r'''
@inline(never)
fn f(i: Int, v: Int, n: Int) -> Int {
  while i < n {
    v *= i
    v %= 109
    i++
  }
  v
}
fn main() io { println("{f(2, Int.max, 20)}") }
''', "integer overflow"),
    "split_zero": (r'''
@inline(never)
fn f(i: Int, v: Int, n: Int) -> Int {
  while i < n {
    v += 11
    v %= i
    i++
  }
  v
}
fn main() io { println("{f(-5, 0, 12)}") }
''', "division by zero"),
    "growing_sum": (r'''
@inline(never)
fn f(i: Int, v: Int, n: Int) -> Int {
  while i < n {
    v = (v + 7) % i
    i++
  }
  v
}
fn main() io { println("{f(Int.max - 4, Int.max - 13, Int.max)}") }
''', "integer overflow"),
    "growing_end": (r'''
@inline(never)
fn f(i: Int, n: Int) -> Int {
  var v
  while i <= n {
    v = (v + 2) % i
    i++
  }
  v
}
fn main() io { println("{f(Int.max - 80, Int.max)}") }
''', "integer overflow"),
    "growing_zero": (r'''
@inline(never)
fn f(i: Int, n: Int) -> Int {
  var v
  while i <= n { v = (3 + v) % i; i++ }
  v
}
fn main() io { println("{f(-4, 30)}") }
''', "division by zero"),
    "clearmod": (r'''
fn clear(inout x: Int) { x = 0 }
@inline(never)
fn f(m: Int) -> Int {
  var mm = m
  var acc = 0
  for i in 0..3 { clear(inout mm); acc += (i + 1) % mm }
  acc
}
fn main() io { println("{f(5)}") }
''', "division by zero"),
    "setzero": (r'''
@inline(never)
fn f(m: Int) -> Int {
  var mm = m
  var acc = 0
  for i in 0..m { acc += (i + 1) % mm; mm = 0 }
  acc
}
fn main() io { println("{f(3)}") }
''', "division by zero"),
    "postloopdiv": (r'''
@inline(never)
fn f(n: Int, x: Int) -> Int {
  var v = 0
  for i in 0..n { v += (x + i) % n }
  (x + 1) % n + v
}
fn main() io { println("{f(0, 7)}") }
''', "division by zero"),
    "minneg1": (r'''
@inline(never)
fn f() -> Int {
  var mm = 0 - 1
  var x = Int.min
  var acc = 0
  for i in 0..2 { acc += (x + i) % mm }
  acc
}
fn main() io { println("{f()}") }
''', "integer overflow"),
    "addovf": (r'''
@inline(never)
fn f(m: Int) -> Int {
  var i = 9223372036854775806
  var j = 2
  var acc = 0
  for k in 0..2 { acc += (i + j) % m }
  acc
}
fn main() io { println("{f(7)}") }
''', "integer overflow"),
    "constremdiv": (r'''
@inline(never)
fn f(m: Int) -> Int {
  let d = ((m + m - 1) % 7) + 1
  100 / d + 100 % d
}
fn main() io { println("{f(0)}") }
''', "division by zero"),
    "plainsum": (r'''
@inline(never)
fn f(m: Int, x: Int) -> Int {
  if m > 0 && x >= 0 && x < m {
    let y = x + x
    return y % m
  }
  0
}
fn main() io { println("{f(Int.max, Int.max - 1)}") }
''', "integer overflow"),
    "plainzero": (r'''
@inline(never)
fn f(m: Int, x: Int) -> Int { x % m }
fn main() io { println("{f(0, 1)}") }
''', "division by zero"),
    "plainmin": (r'''
@inline(never)
fn f(m: Int, x: Int) -> Int { x % m }
fn main() io { println("{f(-1, Int.min)}") }
''', "integer overflow"),
    "affinemodzero": (r'''
@inline(never)
fn f(m: Int) -> Int {
  let a = (2 * m - 1) % 10
  if a < m { (a + 0) % m } else { 0 }
}
fn main() io { println("{f(0)}") }
''', "division by zero"),
}

MODES = [("debug", ["--no-opt"]), ("release", ["--release", "--strip"]), ("g", ["--release", "-g"])]
# Sites the proof must strength-reduce (no IDIV left) / must leave guarded.
REDUCED = ["vrot", "vsums", "vwhile", "vwhileguard", "vwrap3", "vcond2", "vnestn",
           "vrecwrap", "vrecearly", "vmul3", "vtransfer", "vaffineguard",
           "vplainloop", "vplainfour", "vplaintwo"]
GUARDED = ["vnegdiv", "vmutmod", "vinoutmod", "vshadow", "vcalldiv", "vcondassign",
           "vsubone", "vchangediv", "vaffine", "vplainjoin", "vplainpoke", "vplainstride"]


def rem(a, b):
    q = abs(a) // abs(b)
    if (a < 0) != (b < 0):
        q = -q
    return a - q * b


def rot(s):
    size = len(s)
    best = 0
    for i in range(1, size):
        j = 0
        while j < size and s[(i + j) % size] == s[(best + j) % size]:
            j += 1
        if j < size and s[(i + j) % size] < s[(best + j) % size]:
            best = i
    return best


def expected(s):
    out = [f"rot={rot(s)}"]
    for m in (-3, 0, 1, 2, 3, 5, 7):
        r = range(max(m, 0))
        sums = sum(rem(i + j, m) + rem(i + 2, m) for i in r for j in r)
        wh = sum(rem(i + j, m) for i in r for j in r)
        wg = wh if m >= 1 else 0
        mu = 0
        mm = m
        for i in r:
            mu += rem(i + mm, mm)
            mm += 1
        out.append(f"m={m} sums={sums} while={wh} wguard={wg} mut={mu}")
    for m in (1, 2, 3, 4, 5, 6):
        out.append(f"w3 m={m} {sum(rem(i + j + k, m) for i in range(m) for j in range(m) for k in range(m))}")
    for x in (-100, -7, -1, 0, 1, 9, 100):
        out.append(
            f"x={x} neg={sum(rem(x + i, 7) for i in range(3))} "
            f"neg3={sum(rem(x + i, 3) for i in range(3))} "
            f"guard={sum(rem(x + j, 7) for j in range(7)) if x >= 0 else 0} "
            f"call={sum(rem(x + 1 + i, 7) for i in range(7))}")
    for m in (1, 2, 5):
        im = 0
        mm = m
        for i in range(3):
            mm += 1
            im += rem(i + mm, mm)
        sh = sum(rem(j + i, i + 2) for i in range(m) for j in range(3))
        cond = sum(rem(m - 1 + j, m) for j in range(m))
        cond2 = sum(rem(m - 1 + j, m) for j in range(m))
        nest = sum(rem(i + j, m) for i in range(m) for j in range(m - 1))
        a = acc = 0
        for i in range(m):
            a = rem(a + i, m)
            acc += a
        sub = sum(rem(i + j - 1, m) for i in range(m) for j in range(m))
        mul = sum(rem(i * 2, m) + rem(20 + i, m) for i in range(m))
        mul3 = sum(rem(i * 3, m) + rem((i + 1) * 2, m) for i in range(m))
        trans = sum(rem(2 * j, m) for j in range(m) if j < m - 1)
        out.append(
            f"im m={m} {im} shadow={sh} cond={cond} cond2={cond2} nest={nest} "
            f"recw={acc} rece={acc} sub={sub} mul={mul} mul3={mul3} trans={trans}")
    out.append("condneg=0 nest0=0 nest1=0 rec0=0 recneg=0")

    def tot(n):
        x = v = n
        p = 2
        while p * p <= x:
            if x % p == 0:
                v -= v // p
                while x % p == 0:
                    x //= p
            p += 1
        if x > 1:
            v -= v // x
        return v

    for n in (-5, 0, 1, 2, 12, 97, 99999999):
        out.append(f"tot n={n} {tot(n)}")
    for d in (-7, -1, 1, 2, 13):
        def qr(x):
            return (x - rem(x, d)) // d + rem(x, d)
        out.append(f"chg d={d} {qr(100)} {qr(-100)} {qr(-MAX)}")
    for n in (1, 2, 3, 7, MAX):
        out.append(f"ep n={n} {rem(23, n)} {rem(-17, n)} {rem(-5, n)}")
    out.append("epneg=77 ball=77")
    for c in (0, 1, 2, 9):
        def roll(v0, step):
            v = v0
            d = 2
            while d <= c:
                v = rem(v + step, d)
                d += 1
            return v
        out.append(f"roll c={c} {roll(-50, 7)} {roll(50, -7)}")
    for n in (1, 2, 5):
        out.append(f"post n={n} {sum(rem(-9 + i, n) for i in range(n))}")
    for m in range(-24, 25):
        if m:
            a = rem(2 * m - 1, 10)
            out.append(f"affine m={m} {rem(a, m) if a < m else 0} {rem(a + 1, m) if m > 0 and a < m else 0}")
        local = (sum(range(m)) % m, 999 % m, 0, 3 * (999 % m), 999 % m) if m > 0 else (-1,) * 5
        out.append(f"local m={m} " + " ".join(map(str, local)))
        for x in (-1, 0, 1, 6, 23, 24):
            row = (x, (2*x) % m + (4*x) % m, (3*x) % m, 999 % m) if 0 <= x < m else (-1,) * 4
            out.append(f"x={x} " + " ".join(map(str, row)))
    return out


def build(compiler, src, exe, *flags):
    subprocess.run([str(compiler), "build", str(src), "--human", "--no-cache",
                    "-o", str(exe), *flags], check=True, capture_output=True, text=True)


def split_modulus(compiler, work):
    source = work / "split.swt"
    source.write_text("""module split
use std.io (println)
const D: Int = 1019
@inline(never)
fn split_add(i: Int, v: Int, n: Int) -> (Int, Int) {
  while i <= n { v += 11; v %= i; i++ }
  (v, i)
}
@inline(never)
fn split_mul(i: Int, v: Int, n: Int) -> (Int, Int) {
  while i < n { v *= i; v %= D; i++ }
  (v, i)
}
@inline(never)
fn scaled_add(n: Int) -> Int { sum while k=2..=n mod k:11 }
@inline(never)
fn scaled_mul(n: Int) -> Int { product while k=2..n mod D:k }
@inline(never)
fn positive(v: Int, d: Int, n: Int) -> Int {
  if d < 1 { return -77 }
  for _ in 0..n { v %= d }
  v
}
@inline(never)
fn other_slot(i: Int, v: Int, n: Int) -> Int {
  var r = 100001
  while i <= n { v += 11; r %= i; i++ }
  v + r
}
@inline(never)
fn shifted(i: Int, v: Int, n: Int) -> Int {
  while i <= n { v += 11; v %= i+1; i++ }
  v
}
@inline(never)
fn separate(i: Int, inout v: Int, n: Int) {
  while i <= n { v += 11; v %= i; i++ }
}
fn main() io {
  for start in [-100, 1, 2, 13, 92, 22000] {
    for seed in [-77, 0, 1, 5, 1018, 1019, 1033] {
      for length in 0..66 {
        let a = split_add(start, seed, start+length)
        let b = split_mul(start, seed, start+length)
        println("{a.0} {a.1} {b.0} {b.1}")
      }
    }
  }
  for n in 0..257 { println("{scaled_add(n)} {scaled_mul(n)}") }
  for d in [-1, 0, 1, 2, 5, 4294967299, 4611686018427387904, Int.max] {
    for v in [Int.min, -11, -1, 0, 1, 4, 5, 6, 9, 10, 11, 4294967298, 4294967299, Int.max] {
      println("{positive(v, d, 0)} {positive(v, d, 1)} {positive(v, d, 3)}")
    }
  }
  var v = 3
  separate(44, inout v, 119)
  println("{v} {other_slot(44, 3, 119)} {shifted(44, 3, 119)}")
}
""")
    expected_rows = []
    for start in (-100, 1, 2, 13, 92, 22000):
        for seed in (-77, 0, 1, 5, 1018, 1019, 1033):
            for length in range(66):
                stop = start + length
                a = b = seed
                for i in range(start, stop):
                    a = rem(a + 11, i)
                    b = rem(b * i, 1019)
                expected_rows.append(f"{rem(a + 11, stop)} {stop+1} {b} {stop}")
    for n in range(257):
        a, b = 0, 1
        for i in range(2, n+1):
            a = rem(a + 11, i)
            if i < n:
                b = rem(b * i, 1019)
        expected_rows.append(f"{a} {b}")
    for d in (-1, 0, 1, 2, 5, 4294967299, 1 << 62, MAX):
        for value in (MIN, -11, -1, 0, 1, 4, 5, 6, 9, 10, 11, 4294967298, 4294967299, MAX):
            r = rem(value, d) if d > 0 else -77
            expected_rows.append(f"{value if d > 0 else -77} {r} {r}")
    v, r, w = 3, 100001, 3
    for i in range(44, 120):
        v, r, w = rem(v+11, i), rem(r, i), rem(w+11, i+1)
    expected_rows.append(f"{v} {3 + 11*76 + r} {w}")
    for mode, flags in MODES:
        exe = work / f"split-{mode}"
        build(compiler, source, exe, *flags, "--verify-codegen")
        got = subprocess.check_output([exe], text=True, timeout=30).splitlines()
        assert len(got) == len(expected_rows)
        for j, (actual, want) in enumerate(zip(got, expected_rows)):
            assert actual == want, (mode, j, actual, want)
        if mode == "release" and platform.machine() == "x86_64" and shutil.which("objdump"):
            from test_stack_depth import x64_instructions
            fast = ("scaled_add", "split_add")
            for name in (*fast, "other_slot", "shifted", "separate"):
                ops = x64_instructions(exe, name)
                assert any(op[0] == "cmova" for op in ops) == (name in fast), (name, ops)
            for name in ("scaled_mul", "split_mul"):
                ops = x64_instructions(exe, name)
                assert sum(op[0] == "imul" for op in ops) >= 6, (name, ops)
            ops = [op[0] for op in x64_instructions(exe, "positive")]
            assert ops.count("jb") >= 2 and "jl" in ops and "idiv" in ops, ops
        print(f"{mode} passed {len(got)} split modular updates, reductions and near misses")


def growing_modulus(compiler, work):
    native = platform.system() == "Linux" and platform.machine() == "x86_64"
    source = work / "growing.swt"
    code = ["module growing", "use std.io (println)"]
    calls, expected_rows = [], []
    for step in (1, 2, 3, 7, 8, 13, 127, 128):
        code.append(f"const STEP{step}: Int = {step}")
        for inclusive in (False, True):
            name = f"grow{step}{'le' if inclusive else 'lt'}"
            test = "<=" if inclusive else "<"
            add = f"STEP{step} + v" if inclusive else f"v + {step}"
            code.append(f"""@inline(never)
fn {name}(start: Int, value: Int, n: Int) -> (Int, Int) {{
  var i = start
  var v = value
  while i {test} n {{ v = ({add}) % i; i++ }}
  (v, i)
}}""")
            # Both live-outs matter. Probe the exact step where the sum
            # reaches i, empty and negative ranges, and full-width counters.
            calls.append(f"""  for start in [Int.min, -100, 1, 2, 7, 23, 128, 997, 4294967301, Int.max - 64] {{
    for seed in [Int.min, -128, -1, 0, 1, 5, 21, 126, 996, 4294967298] {{
      for length in [0, 1, 2, 3, 8, 23, 63] {{
        let pair = {name}(start, seed, start + length)
        println("{{pair.0}} {{pair.1}}")
      }}
    }}
  }}""")
            for start in (MIN, -100, 1, 2, 7, 23, 128, 997, 4294967301, MAX - 64):
                for seed in (MIN, -128, -1, 0, 1, 5, 21, 126, 996, 4294967298):
                    for length in (0, 1, 2, 3, 8, 23, 63):
                        value = seed
                        end = start + length + inclusive
                        for i in range(start, end):
                            value = rem(value + step, i)
                        expected_rows.append(f"{value} {end}")
    code.append("""@inline(never)
fn changed(i: Int, v: Int, n: Int) -> Int {
  while i <= n { v = (v + 7) % i; n -= 2; i++ }
  v
}
@inline(never)
fn borrowed(i: Int, inout v: Int, n: Int) {
  while i < n { v = (v + 7) % i; i++ }
}
@inline(never)
fn different(i: Int, v: Int, n: Int) -> Int {
  while i <= n { v = (v + 7) % n; i++ }
  v
}
@inline(never)
fn stride(i: Int, v: Int, n: Int) -> Int {
  while i <= n { v = (v + 7) % i; i += 2 }
  v
}""")
    calls.append("""  var value = 3
  borrowed(41, inout value, 112)
  println("{value} {changed(41, 3, 112)} {different(41, 3, 112)} {stride(41, 3, 112)}")""")

    def reference(values):
        v = 3
        for divisor in values:
            v = rem(v + 7, divisor)
        return v

    expected_rows.append(" ".join(str(reference(values)) for values in (
        range(41, 112), range(41, 65), [112] * 72, range(41, 113, 2))))
    source.write_text("\n".join([*code, "fn main() io {", *calls, "}"]) + "\n")
    for mode, flags in MODES:
        exe = work / f"growing-{mode}"
        build(compiler, source, exe, *flags, "--verify-codegen")
        got = subprocess.check_output([exe], text=True, timeout=30).splitlines()
        assert len(got) == len(expected_rows)
        for j, (actual, want) in enumerate(zip(got, expected_rows)):
            assert actual == want, (mode, j, actual, want)
        if native and mode == "release" and shutil.which("objdump"):
            from test_stack_depth import x64_instructions
            fast = {"grow7lt", "grow7le", "grow127lt"}
            for name in (*sorted(fast), "grow128le", "changed", "borrowed", "different", "stride"):
                ops = x64_instructions(exe, name)
                assert any(op[0] == "cmova" for op in ops) == (name in fast), (name, ops)
        print(f"{mode} passed {len(got)-1} growing-modulus pairs and four near misses")

    if not native:
        return
    # Huge non-wrapping prefixes exercise the full-width reciprocal and the
    # product before the scalar step. A single wrap gives an independent
    # closed-form expectation even at the first unbatchable iteration.
    wide = []
    for step in (1, 2, 3, 7, 8, 13, 127):
        start = MAX // 2
        length = (start - 2) // max(1, step - 1)
        for extra in (0, 1):
            end = start + length + extra
            value = step * (length + extra) % (end - 1)
            wide.append(f"  assert grow{step}lt({start}, 0, {end}).0 == {value}")
            wide.append(f"  assert grow{step}le({start}, 0, {end-1}).0 == {value}")
    source.write_text("\n".join([*code, "fn main() io {", *wide, "}"]) + "\n")
    exe = work / "growing-wide"
    build(compiler, source, exe, "--release", "--strip", "--verify-codegen")
    subprocess.run([exe], timeout=5, check=True)
    print(f"release passed {len(wide)} wide growing-modulus checks")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--compiler", type=Path, default=ROOT / "build/sweat-stage2")
    args = parser.parse_args()
    if not __debug__:
        parser.error("Python assertions required")
    compiler = args.compiler.resolve()
    strings = ["", "a", "ab", "aa", "ababab", "banana", "zyxwvutsrqponmlk",
               "aaaaabaaaaab", "thequickbrownfoxjumpsoverthelazydog"]
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        growing_modulus(compiler, work)
        split_modulus(compiler, work)
        src = work / "bounded_var.swt"
        src.write_text(SOURCE)
        for mode, flags in MODES:
            exe = work / f"bounded-{mode}"
            build(compiler, src, exe, *flags)
            for s in strings:
                got = subprocess.run([str(exe), s], capture_output=True, text=True,
                                     timeout=30).stdout.splitlines()
                want = expected(s)
                assert got == want, (mode, s, len(got), len(want),
                                     [(g, w) for g, w in zip(got, want) if g != w])
            print(f"{mode} passed dynamic-modulus remainder values")
            if mode == "release" and shutil.which("objdump"):
                from test_stack_depth import x64_instructions
                for name in REDUCED:
                    ops = x64_instructions(exe, name)
                    assert ops is not None and not any(op[0] == "idiv" for op in ops), (name, ops)
                    assert any(op[0] == "cmovb" for op in ops), (name, ops)
                for name in GUARDED:
                    ops = x64_instructions(exe, name)
                    assert ops is not None and any(op[0] == "idiv" for op in ops), (name, ops)
                # Count straight-line sites only. The loop may be unrolled.
                for name, divs, subs in (("vplain", 0, 0), ("vplaintwo", 0, 2),
                                         ("vplainfour", 0, 4), ("vplainshadow", 1, 1)):
                    ops = [op[0] for op in x64_instructions(exe, name)]
                    assert (ops.count("idiv"), ops.count("cmovb")) == (divs, subs), (name, ops)
                print("release passed IDIV elision / guarded-fallback shape checks")
        for name, (body, reason) in TRAPS.items():
            tsrc = work / f"trap-{name}.swt"
            tsrc.write_text("use std.io (println)\n" + body)
            trace = None
            for mode, flags in MODES:
                exe = work / f"trap-{name}-{mode}"
                build(compiler, tsrc, exe, *flags)
                p = subprocess.run([str(exe)], capture_output=True, text=True, timeout=20)
                assert p.returncode == 101 and reason in p.stderr, (name, mode, p.returncode, p.stdout, p.stderr)
                if trace is None:
                    trace = p.stderr
                assert trace == p.stderr, (name, mode, trace, p.stderr)
            print(f"trap {name} passed ({reason}) in all modes")


if __name__ == "__main__":
    main()
