#!/usr/bin/env python3
"""Focused regression tests for x86-64 hot-loop codegen, spill elimination,
Copy-struct alias elimination, tail-jump match dispatch, and bit-test lowering.

Every functional test is differential (--release --strip vs --no-opt) and
verifies both exact runtime semantics (including OOB, overflow, trap order,
negative signed remainders, and mutated-source loop snapshots) and the
intended x86-64 machine code shape via objdump.
"""

import argparse
import os
import platform
import re
import reprlib
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OBJDUMP = shutil.which("objdump") or "/usr/bin/objdump"
NM = shutil.which("nm") or "/usr/bin/nm"

passed = 0
failed = 0


def check(cond, name, detail=""):
    global passed, failed
    if cond:
        passed += 1
        print(f"  [PASS] {name}")
    else:
        failed += 1
        print(f"  [FAIL] {name}")
        if detail:
            print(f"         {detail}")


def run_cmd(args, timeout=60):
    return subprocess.run(args, capture_output=True, text=True, timeout=timeout)


def find_symbol(binary, substr):
    r = run_cmd([NM, binary])
    if r.returncode != 0:
        return None
    # Prefer a symbol whose function name is exactly `substr` (the trailing
    # `_<8 hex>` is the mangling hash) over a longer name sharing a prefix.
    exact = re.compile(rf"(?:^|[_0-9]){re.escape(substr)}_[0-9a-f]{{8}}$")
    fallback = None
    for line in r.stdout.splitlines():
        parts = line.split()
        if len(parts) >= 3 and substr in parts[2]:
            if fallback is None:
                fallback = parts[2]
            if exact.search(parts[2]):
                return parts[2]
    return fallback


def disasm_symbol(binary, substr):
    sym = find_symbol(binary, substr)
    if not sym or not os.path.isfile(OBJDUMP):
        return ""
    r = run_cmd([OBJDUMP, "-d", "--disassemble=" + sym, binary])
    return r.stdout if r.returncode == 0 else ""


def build_pair(compiler, td, name, src):
    sf = os.path.join(td, f"{name}.swt")
    with open(sf, "w") as f:
        f.write(src)
    rel = os.path.join(td, f"{name}_rel")
    plain = os.path.join(td, f"{name}_noopt")
    r1 = run_cmd([compiler, "build", sf, "--no-cache", "--release", "--strip", "-o", rel, "--human"])
    r2 = run_cmd([compiler, "build", sf, "--no-cache", "--no-opt", "-o", plain, "--human"])
    if r1.returncode != 0 or r2.returncode != 0:
        return None, None, (r1.stderr + r2.stderr).strip()
    return rel, plain, ""


def differential(compiler, td, name, src, argsets):
    rel, plain, err = build_pair(compiler, td, name, src)
    check(rel is not None, f"{name}: builds", err)
    if rel is None:
        return None, None
    for args in argsets:
        a = run_cmd([rel] + args)
        b = run_cmd([plain] + args)
        check(
            a.returncode == 0 and b.returncode == 0 and a.stdout == b.stdout,
            f"{name}: identical output for args={reprlib.repr(args)}",
            f"rel rc={a.returncode} out={a.stdout!r} err={a.stderr[:200]!r} | "
            f"noopt rc={b.returncode} out={b.stdout!r} err={b.stderr[:200]!r}",
        )
    return rel, plain


def check_trap(rel, plain, name, args, expected_substr=""):
    a = run_cmd([rel] + args)
    b = run_cmd([plain] + args)
    ok = a.returncode != 0 and b.returncode != 0
    if expected_substr:
        ok = ok and (expected_substr in a.stderr.lower()) and (expected_substr in b.stderr.lower())
    check(
        ok,
        f"{name}: traps identically for args={reprlib.repr(args)}",
        f"rel rc={a.returncode} err={a.stderr[:200]!r} | noopt rc={b.returncode} err={b.stderr[:200]!r}",
    )


def check_cell_pairs(compiler, td):
    """Only a successful read of an unchanged subscript can be forwarded."""
    src = """module cell_pairs
use std.env (ArgView, arg_view)
use std.io (println)

const BASE: Int = 48
@inline(never)
fn after_store(s: ArgView) -> Int {
  var a = [0; 208]
  var v = 0
  for i in 0..s.size {
    a[s[i] - BASE] += 1
    v max= a[s[i] - 48]
  }
  v
}

@inline(never)
fn before_store(s: ArgView) -> Int {
  var a = [0; 208]
  var v = 0
  for i in 0..s.size {
    v += a[s[i] - BASE]
    a[s[i] - BASE] -= 2
  }
  v
}

var reads: Int = 0
struct Changing { pos: Int }
impl Changing {
  fn index(ref self, i: Int) -> Int { reads++; self.pos + reads + i }
}

@inline(never)
fn direct(mode: Int, k: Int, seed: Int, initial: Int) -> Int {
  var a = [0; 64]
  var b = [7; 64]
  a[1] = seed
  var v = initial
  if mode == 2 {
    v += a[k - 1]
    a[k - 1] += 1
  } else if mode == 3 {
    a[k - 1] += 1
    v -= a[k - 1]
  } else if mode == 4 {
    v min= a[k]
    a[k] -= 1
  } else if mode == 5 {
    a[k] += 3
    v = a[k]
  } else if mode == 6 {
    v += a[v]
    a[v] += 1
  } else if mode == 7 {
    a[k] += 1
    v += a[k + 1]
  } else if mode == 8 {
    a[k] += 1
    v += b[k]
  } else if mode == 9 {
    let c = Changing(pos: 0)
    v += a[c[k]]
    a[c[k]] += 1
    v += reads
  } else {
    let old = b[v]
    v += a[k]
    a[k] += 1
    return old + b[v]
  }
  v + a[2]
}

fn main() io {
  let mode = arg_view(1usize).unwrap().parse_int().unwrap()
  let s = arg_view(2usize).unwrap()
  let seed = arg_view(3usize).unwrap().parse_int().unwrap()
  let initial = arg_view(4usize).unwrap().parse_int().unwrap()
  let v = if mode == 0 { after_store(s) } else if mode == 1 { before_store(s) } else {
    direct(mode, s.parse_int().unwrap(), seed, initial)
  }
  println("{v}")
}
"""
    inputs = [[str(mode), s, "0", "0"] for mode in (0, 1)
              for s in ("", "0", "006655050", b"\xff\xfe\xff", bytes(range(48, 256)))]
    inputs += [[str(m), str(k), "4", "1"] for m, k in
               ((2, 2), (3, 2), (4, 1), (5, 1), (6, 0), (7, 0), (8, 1), (9, 0), (10, 1))]
    rel, plain = differential(compiler, td, "cell_pairs", src, inputs)
    if rel is None:
        return
    for fn in ("after_store", "before_store"):
        asm = disasm_symbol(rel, fn)
        check(len(re.findall(r"sub\s+\$0x30,%eax", asm)) == 1 and
              len(re.findall(r"\(%.+?,%rax,8\),%rdx", asm)) == 1 and
              len(re.findall(r"%rdx,.*\(%.+?,%rax,8\)", asm)) == 1,
              f"{fn}: one checked key, one element load and one store", asm)
    lo, hi = -(2**63), 2**63 - 1
    for mode, key, seed, initial, reason in (
        (0, "0/", 0, 0, "bounds"), (1, "/", 0, 0, "bounds"),
        (2, 0, hi, hi, "bounds"), (3, 65, hi, lo, "bounds"),
        (2, lo, hi, hi, "overflow"), (3, lo, hi, lo, "overflow"),
        (2, 2, hi, 1, "overflow"), (2, 2, hi, 0, "overflow"),
        (3, 2, hi, lo, "overflow"), (3, 2, 1, lo, "overflow"),
        (4, 1, lo, 0, "overflow"), (5, 1, hi, 0, "overflow"),
        (6, 0, 63, 1, "bounds"), (7, 63, 0, 0, "bounds"),
        (9, 62, 0, 0, "bounds"), (10, 1, 63, 1, "bounds"),
    ):
        args = list(map(str, (mode, key, seed, initial)))
        a, b = (run_cmd([binary, *args]) for binary in (rel, plain))
        check(a.returncode != 0 and (a.returncode, a.stdout, a.stderr) ==
              (b.returncode, b.stdout, b.stderr) and reason in a.stderr.lower(),
              f"cell pairs: first trap and exact frames for {args!r}",
              f"release: {a.stderr!r} no-opt: {b.stderr!r}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", default=os.path.join(ROOT, "build", "sweat-stage2"))
    args = ap.parse_args()
    compiler = args.compiler

    if platform.machine() not in ("x86_64", "AMD64"):
        print("Skipping x86-64 hot-loop codegen tests on non-x86_64 host.")
        return 0

    with tempfile.TemporaryDirectory(prefix="sweat_hot_loops_") as td:
        check_cell_pairs(compiler, td)
        src_saves = """module test_leaf_saves
use std.env (arg_view, ArgView)
use std.io (println)
use std.rt (to_int)

@inline(never)
fn accumulate(n: Int, step: Int) -> Int {
  var a = n
  var b = 0
  var c = 1
  var d = 2
  while a > 0 {
    b += a
    c += b
    d += c
    a -= step
  }
  d
}

@inline(never)
fn quotients(n: Int, step: Int) -> Int {
  var a = n
  var b = 0
  var c = 1
  while a > 0 {
    b += a % step
    c += b
    a /= step
  }
  c
}

@inline(never)
fn histogram(s: ArgView) -> Int {
  var counts: [Int; 16] = [0; 16]
  var v = 0
  for i in 0..to_int(s.len()) {
    let k = s[i] - 48
    counts[k] += 1
    v += counts[k]
  }
  v
}

// Keep the incoming third through sixth arguments live, exercise CL
// and RDX, and use both a base and scaled index to access local storage.
@inline(never)
fn mix(n: Int, step: Int, a: Int, b: Int, c: Int, d: Int) -> Int {
  var cells: [Int; 32] = [0; 32]
  var v = b
  var w = d
  for i in 0..32 {
    let index = (i + a) & 31
    cells[index] = (v >> (i & 7)) + w
    w = (w + (c ^ i)) % 337
    v = (v + cells[(index+b)&31] + n % step) % 1019
  }
  a+b+c+d+v+w
}

@inline(never)
fn byte_probe(s: ArgView, pos: Int) -> Int {
  var i = pos
  var t = 0
  while i > 0 {
    i -= 1
    t += s[i]
  }
  t
}

fn main() io {
  let n = arg_view(1usize).unwrap().parse_int().unwrap()
  let step = arg_view(2usize).unwrap().parse_int().unwrap()
  let s = arg_view(3usize).unwrap()
  println("{quotients(n, step)}")
  println("{accumulate(n, step)}")
  println("{histogram(s)}")
  println("{mix(n, step, 29, 31, -137, 977)}")
  println("{byte_probe(s, step % 5)}")
}
"""
        rel, plain = differential(compiler, td, "leaf_saves", src_saves, [
            ["17", "3", "998822319"], ["0", "5", ""], ["300", "8", "010101"],
            ["-32769", "9", "2345"], ["877", "11", "1234"],
        ])
        if rel is not None:
            asm = disasm_symbol(rel, "accumulate")
            check("ret" in asm and not re.search(r"(push|pop)\s+%r(bx|1[2-5])", asm),
                  "leaf accumulators use available caller-saved registers", asm)
            check(not re.search(r"mov\s+%rdi,%r[89]\b", asm),
                  "leaf keeps the first parameter in its incoming register", asm)
            check_trap(rel, plain, "leaf implicit divide registers", ["8", "0", "a"], "division by zero")
            check_trap(rel, plain, "leaf overflow before bounds", [str(2**63 - 1), "2", "a"], "overflow")
            check_trap(rel, plain, "leaf indexed load", ["9", "3", "12a"], "out of bounds")
            check_trap(rel, plain, "leaf cold byte operands", ["9", "4", "1"], "argview.byte_at out of bounds")
            line = src_saves.splitlines().index("    t += s[i]") + 1
            trap = run_cmd([rel, "9", "4", "1"])
            check(trap.returncode == 101 and "byte_probe" in trap.stderr and f":{line}" in trap.stderr,
                  "leaf cold byte check keeps its caller and source line", trap.stderr)
            line = src_saves.splitlines().index("    c += b") + 1
            trap = run_cmd([rel, str(2**63 - 1), "2", "a"])
            check(trap.returncode == 101 and "accumulate" in trap.stderr and f":{line}" in trap.stderr,
                  "leaf prologue shortening preserves the overflow source line", trap.stderr)

        src_search = """module test_search
use std.env (arg_view)
use std.io (println)

@inline(never)
fn product_search(start: Int, factor: Int) -> Int {
  var i = start
  while factor * i % 97 != 17 { i++ }
  i
}

@inline(never)
fn probe(inout calls: Int, i: Int) -> Int { calls++; i }

@inline(never)
fn observable(factor: Int) -> Int {
  var calls = 0
  var i = 0
  while probe(inout calls, i) * factor % 97 != 17 { i++ }
  calls
}

@inline(never)
fn square_search(start: Int) -> Int {
  var i = start
  while i * i % 97 != 4 { i++ }
  i
}

fn main() io {
  let start = arg_view(1usize).unwrap().parse_int().unwrap()
  let factor = arg_view(2usize).unwrap().parse_int().unwrap()
  println("{product_search(start, factor)}")
  assert observable(1) == 18
  assert square_search(3) == 95
}
"""
        # Hits in all four lanes, negative signed remainder, crossing
        # the guarded 31-bit range, and a large factor with nonzero high bits.
        pairs = [(17 - lane, 1) for lane in range(4)]
        pairs += [(0, k) for k in range(1, 97)]
        pairs += [(-80, 1), (-17, -1), (2**31 - 1, 1), (2**31, 1),
                  (2**31 - 3, 2**31 - 1), (1, 2**32 + 1)]
        rel, plain = differential(compiler, td, "search", src_search,
                                  [[str(i), str(k)] for i, k in pairs])
        if rel:
            body = disasm_symbol(rel, "product_search")
            guarded = re.search(r"shr\s+\$0x1f", body) is not None
            quotient_path = "jno" in body and body.count("jbe") >= 4
            euclid_path = (len(re.findall(r"\bdiv\b", body)) >= 2 and
                           "cmovs" in body and re.search(r"\bjo\b", body) is not None)
            check(guarded and (quotient_path or euclid_path),
                  "product search: guarded modular-inverse fast path with checked scalar fallback", body)
            for i, k in [(2**63 - 1, 1), (2**63 - 1, 2), (1, 2**63 - 1),
                         (-2**63, -1)]:
                check_trap(rel, plain, "product search overflow", [str(i), str(k)], "overflow")

        # 1. Direct fixed-array compound assignment + OOB & overflow traps + zero xmm15
        src_compound = """module test_compound
use std.env (arg_view, ArgView)
use std.io (println)
use std.rt (to_u64)

@inline(never)
fn max_degree_signed(s: ArgView) -> Int {
  var table = [0; 257]
  var best = 0
  for k in s {
    table[k - 48] += 1
    let v = table[k - 48]
    if v > best { best = v }
  }
  best
}

@inline(never)
fn compound_forms(s: ArgView, step: Int) -> Int {
  var table = [0; 257]
  var utable = [0u64; 257]
  for k in s {
    table[k - 48] += step
    table[k - 48] -= 1
    utable[k - 48] += to_u64(step)
    utable[k - 48] -= 1u64
  }
  var total = 0
  for i in 0..10 {
    total += table[i]
    if utable[i] > 0u64 { total += 1 }
  }
  total
}

@inline(never)
fn trap_case(mode: Int, idx: Int, init_v: Int, delta: Int) -> Int {
  var table = [0; 16]
  var utable = [0u64; 16]
  if mode == 0 {
    table[idx - 48] += delta
    return table[0]
  }
  if mode == 1 {
    table[0] = init_v
    table[idx - 48] += delta
    return table[0]
  }
  if mode == 2 {
    table[0] = init_v
    table[idx - 48] -= delta
    return table[0]
  }
  if mode == 3 {
    utable[0] = 18446744073709551615u64
    utable[idx - 48] += 1u64
    return 1
  }
  utable[0] = 0u64
  utable[idx - 48] -= 1u64
  1
}

fn main() io -> Unit {
  let mode = arg_view(1usize).unwrap().parse_int().unwrap_or(0)
  if mode == 100 {
    let s = arg_view(2usize).unwrap()
    let step = arg_view(3usize).unwrap().parse_int().unwrap_or(2)
    println("{max_degree_signed(s)}:{compound_forms(s, step)}")
    return
  }
  let idx = arg_view(2usize).unwrap().parse_int().unwrap_or(48)
  let init_v = arg_view(3usize).unwrap().parse_int().unwrap_or(0)
  let delta = arg_view(4usize).unwrap().parse_int().unwrap_or(1)
  println("{trap_case(mode, idx, init_v, delta)}")
}
"""
        rel, plain = differential(
            compiler, td, "compound_assign", src_compound,
            [
                ["100", "0123456789012000", "3"],
                ["100", "99999", "5"],
                ["100", "", "2"],
                ["1", "48", "100", "23"],
                ["2", "48", "100", "23"],
            ],
        )
        if rel is not None:
            # Verify trap preservation: OOB low, OOB high, signed overflow, signed underflow, unsigned overflow, unsigned underflow, index overflow
            check_trap(rel, plain, "compound OOB negative (47-48=-1)", ["0", "47", "0", "1"], "out of bounds")
            check_trap(rel, plain, "compound OOB high (64-48=16)", ["0", "64", "0", "1"], "out of bounds")
            check_trap(rel, plain, "compound signed overflow", ["1", "48", "9223372036854775807", "1"], "overflow")
            check_trap(rel, plain, "compound signed underflow", ["2", "48", "-9223372036854775808", "1"], "overflow")
            check_trap(rel, plain, "compound unsigned overflow", ["3", "48", "0", "1"], "overflow")
            check_trap(rel, plain, "compound unsigned underflow", ["4", "48", "0", "1"], "overflow")
            check_trap(rel, plain, "compound index sub overflow", ["0", "-9223372036854775808", "0", "1"], "overflow")
            asm = disasm_symbol(rel, "max_degree_signed")
            check("xmm15" not in asm, "max_degree_signed: zero xmm15 ArgView copy", asm[:600])
            check("shl" not in asm, "max_degree_signed: direct SIB update (no shl+spill address calc)", asm[:600])
            direct_inc = (re.search(r"\bincq\s+[^\n]*\(%rbp,%rax,8\)", asm) is not None or
                          re.search(r"\binc\s+%rdx\b", asm) is not None)
            check(direct_inc and re.search(r"\bjo\b", asm) is not None,
                  "max_degree_signed: direct checked inc on array element", asm[:600])

        # A byte minus 48 can address 208 entries. With just 207 entries
        # the byte 255 still needs an upper-bound check. Exercise the
        # three access forms as the first failing operation independently.
        src_difference = """module index_difference
use std.env (ArgView, arg_view)
use std.io (println)
use std.rt (to_int, to_u8, to_usize)

const BASE: Int = 48
@inline(never)
fn biased(s: ArgView, mode: Int, step: Int) -> Int {
  var a = [0; 208]
  if mode == 0 { return a[s[0] - BASE] }
  if mode == 1 { a[s[0] - 48] = 9 }
  if mode == 2 { a[s[0] - 48] += step }
  if mode == 3 { a[s[0] - 48] += step + 1 }
  if mode == 4 { return a[to_int(s.byte_at(0usize)) - 48] }
  if mode == 5 { return a[to_int(to_u8(step)) - 2147483647] }
  if mode == 6 { return a[to_usize(s[0]) - 48usize] }
  if mode == 7 { return a[step - 48] }
  if mode == 8 {
    var x = s[0]
    x = step
    return a[x - 48]
  }
  a[s[0] - 48]
}

@inline(never)
fn short_array(s: ArgView) -> Int {
  var a = [0; 207]
  a[s[0] - 48] += 1
  a[206]
}

@inline(never)
fn biased_values(n: Int) -> Int {
  var a = [0; 208]
  for i in 48..n {
    let k = to_int(to_u8(i))
    a[k - 48] = i
    a[k - 48] -= 48
  }
  var total = 0
  for i in 0..208 { total += a[i] }
  total
}

fn main() io {
  let mode = arg_view(1usize).unwrap().parse_int().unwrap()
  let s = arg_view(2usize).unwrap()
  let step = arg_view(3usize).unwrap().parse_int().unwrap()
  let v = if mode == 9 { short_array(s) } else if mode == 10 { biased_values(step) } else { biased(s, mode, step) }
  println("{v}")
}
"""
        rel, plain = differential(compiler, td, "index_difference", src_difference, [
            [str(mode), byte, "7"] for mode in (0, 1, 2, 3, 4, 6) for byte in ("0", b"\xff")
        ] + [["9", b"\xfe", "0"], ["10", "", "256"], ["7", "0", "255"], ["8", "0", "48"]])
        if rel is not None:
            asm = disasm_symbol(rel, "biased")
            check(re.search(r"sub\s+\$0x30,%eax\n[^\n]*\bjb\b", asm) is not None,
                  "index difference: 32-bit subtract branches on borrow", asm)
            check(run_cmd([rel, "10", "", "256"]).stdout == f"{sum(range(208))}\n",
                  "index difference: every valid result addresses the right cell")
            for mode, s, step, reason in [
                *((m, "/", 2**63 - 1, "bounds") for m in (0, 1, 2, 3, 4)),
                *((m, "", 2**63 - 1, "byte_at") for m in (0, 1, 2, 3, 4)),
                (3, "0", 2**63 - 1, "overflow"), (5, "", 255, "bounds"),
                (6, "/", 0, "overflow"), (7, "0", -(2**63), "overflow"),
                (8, "0", 2**32 + 48, "bounds"), (9, b"\xff", 0, "bounds"),
            ]:
                args = [str(mode), s, str(step)]
                a, b = (run_cmd([binary, *args]) for binary in (rel, plain))
                check(a.returncode != 0 and (a.returncode, a.stdout, a.stderr) ==
                      (b.returncode, b.stdout, b.stderr) and reason in a.stderr.lower(),
                      f"index difference: first trap, message and frames for {args!r}",
                      f"release: {a.stderr!r} no-opt: {b.stderr!r}")

        # 2. Binary-op spill elimination (q80 fixed_arithmetic + R10 fallback) & trap order
        src_binop = """module test_binop
use std.env (arg_view)
use std.io (println)

@inline(never)
fn partition_sum(n: Int) -> Int {
  var table = [0; 257]
  table[0] = 1
  for i in 1..=n { table[i] = 0 }
  for i in 1..=n {
    for j in i..=n {
      table[j] = (table[j] + table[j - i]) % 1000003
    }
  }
  table[n]
}

@inline(never)
fn binop_mix(a: Int, b: Int, c: Int) -> Int {
  var t = [10, 20, 30, 40, 50, 60, 70, 80]
  let s1 = t[a] + t[b]
  let s2 = t[b] - t[c]
  let s3 = t[a] * t[c]
  let s4 = t[a] ^ t[b]
  let cmp = if t[a] > t[b] { 1 } else { 0 }
  s1 + s2 + s3 + s4 + cmp
}

@inline(never)
fn trap_order(mode: Int, a: Int, b: Int) -> Int {
  var t = [1, 2, 3, 4]
  if mode == 0 {
    // Left OOB must fire before right div-by-zero
    return t[a] + (10 / b)
  }
  if mode == 1 {
    // Left OOB must fire before right OOB/overflow
    return t[a] - t[b]
  }
  if mode == 2 {
    t[0] = 9223372036854775807
    t[1] = 1
    return t[a] + t[b]
  }
  if t[a] > t[b] { 1 } else { 0 }
}

fn main() io -> Unit {
  let mode = arg_view(1usize).unwrap().parse_int().unwrap_or(0)
  let a = arg_view(2usize).unwrap().parse_int().unwrap_or(0)
  let b = arg_view(3usize).unwrap().parse_int().unwrap_or(0)
  if mode == 10 {
    println("{partition_sum(a)}")
  } else if mode == 11 {
    let c = arg_view(4usize).unwrap().parse_int().unwrap_or(0)
    println("{binop_mix(a, b, c)}")
  } else {
    println("{trap_order(mode, a, b)}")
  }
}
"""
        rel, plain = differential(
            compiler, td, "binop_spill", src_binop,
            [
                ["10", "0", "0"],
                ["10", "10", "0"],
                ["10", "250", "0"],
                ["11", "0", "3", "7"],
                ["11", "5", "2", "1"],
                ["3", "3", "1"],
                ["3", "1", "3"],
            ],
        )
        if rel is not None:
            check_trap(rel, plain, "binop left OOB before right div-by-zero", ["0", "9", "0"], "out of bounds")
            check_trap(rel, plain, "binop right div-by-zero when left valid", ["0", "2", "0"], "division by zero")
            check_trap(rel, plain, "binop sub left OOB", ["1", "-1", "2"], "out of bounds")
            check_trap(rel, plain, "binop sub right OOB", ["1", "2", "9"], "out of bounds")
            check_trap(rel, plain, "binop add overflow on array elements", ["2", "0", "1"], "overflow")
            check_trap(rel, plain, "compare right OOB", ["3", "1", "9"], "out of bounds")
            asm = disasm_symbol(rel, "partition_sum")
            # A hoisted base names the same stack array. Require the
            # indexed memory operand and verify the origin of that base.
            base = re.search(r"lea\s+-0x[0-9a-f]+\(%rbp\),(%r\w+)", asm)
            address = r"-0x[0-9a-f]+\(%rbp"
            if base:
                address = rf"(?:{address}|\({base[1]})"
            check(
                re.search(rf"add\s+{address},%r\w+,[48]\),%[er]\w+", asm) is not None,
                "partition_sum: folds table[j] directly into add memory operand (zero stack spill)",
                asm[:1200],
            )
            check(
                re.search(r"mov\s+%rax,-0x810\(%rbp\)", asm) is None,
                "partition_sum: no stack spill slot -0x810(%rbp)",
                asm[:1200],
            )

        # 3. Copy-struct aliasing soundness: mutated ArgView + addr_of distinctness + q74 leaf
        src_alias = """module test_alias
use std.env (arg_view, ArgView)
use std.io (println)
use std.rt (addr_of)

struct Pair {
  a: Int
  b: Int
}

@inline(never)
fn sum_with_len(s: ArgView) -> Int {
  var x = 0
  var sq = 0
  for i in s {
    x += i
    sq += i * i
  }
  s.size * sq - x * x
}

@inline(never)
fn mutate_view_in_loop(s: ArgView, other: ArgView) -> Int {
  var total = 0
  for c in s {
    s = other
    total += c
  }
  total + s.size
}

@inline(never)
fn distinct_addr_of(x: Int) -> Int {
  let p = Pair(a: x, b: x + 1)
  let q = p
  let r = p
  let same = unsafe { addr_of(q) == addr_of(r) }
  if same { -1 } else { q.a + r.b }
}

fn main() io -> Unit {
  let s1 = arg_view(1usize).unwrap()
  let s2 = arg_view(2usize).unwrap()
  println("{sum_with_len(s1)}:{mutate_view_in_loop(s1, s2)}:{distinct_addr_of(10)}")
}
"""
        rel, plain = differential(
            compiler, td, "copy_alias", src_alias,
            [
                ["abc", "zzzzzzzz"],
                ["", "hello"],
                ["1234567890", "x"],
            ],
        )
        if rel is not None:
            asm = disasm_symbol(rel, "sum_with_len")
            check("xmm15" not in asm, "sum_with_len: zero xmm15 copy on unmutated ArgView even with s.size", asm[:600])

        # 4. Tail-jump match dispatch (dense + sparse holes + literal/call wildcard + ArgView)
        src_tail = """module test_tail
use std.env (arg_view, ArgView)
use std.io (println)

@inline(never) fn f0(n: Int) -> Int { n + 10 }
@inline(never) fn f1(n: Int) -> Int { n + 20 }
@inline(never) fn f2(n: Int) -> Int { n + 30 }
@inline(never) fn f3(n: Int) -> Int { n + 40 }
@inline(never) fn f4(n: Int) -> Int { n + 50 }
@inline(never) fn f5(n: Int) -> Int { n + 60 }
@inline(never) fn f_wild(n: Int) -> Int { n * 3 + 7 }

@inline(never)
fn dispatch_sparse(k: Int, n: Int) -> Int {
  match k {
    10 { f0(n) }
    11 { f1(n) }
    13 { f2(n) }
    15 { f3(n) }
    16 { f4(n) }
    18 { f5(n) }
    _ { -7 }
  }
}

@inline(never)
fn dispatch_wild_call(n: Int, k: Int) -> Int {
  match k {
    0 { f0(n) }
    1 { f1(n) }
    2 { f2(n) }
    3 { f3(n) }
    4 { f4(n) }
    5 { f5(n) }
    _ { f_wild(n) }
  }
}

@inline(never) fn g0(s: ArgView) -> Int { s.size + 1 }
@inline(never) fn g1(s: ArgView) -> Int { s.size + 2 }
@inline(never) fn g2(s: ArgView) -> Int { s.size + 3 }
@inline(never) fn g3(s: ArgView) -> Int { s.size + 4 }
@inline(never) fn g4(s: ArgView) -> Int { s.size + 5 }
@inline(never) fn g5(s: ArgView) -> Int { s.size + 6 }

@inline(never)
fn dispatch_view(k: Int, s: ArgView) -> Int {
  match k {
    100 { g0(s) }
    101 { g1(s) }
    102 { g2(s) }
    103 { g3(s) }
    105 { g4(s) }
    106 { g5(s) }
    _ { 0 }
  }
}

fn main() io -> Unit {
  let s = arg_view(1usize).unwrap()
  var acc = 0
  for k in 8..22 {
    acc += dispatch_sparse(k, 5)
  }
  for k in -2..9 {
    acc += dispatch_wild_call(4, k)
  }
  for k in 99..109 {
    acc += dispatch_view(k, s)
  }
  println("{acc}")
}
"""
        rel, plain = differential(compiler, td, "tail_match", src_tail, [["hello"], [""]])
        if rel is not None:
            for fn_name in ("dispatch_sparse", "dispatch_wild_call", "dispatch_view"):
                asm = disasm_symbol(rel, fn_name)
                # Inspect only instructions before the table (up to the first ret/jmpq *%r10)
                head = asm.split("\n")[:20]
                head_txt = "\n".join(head)
                check("jmp" in head_txt and "%r10" in head_txt, f"{fn_name}: emits indirect tail jmp *%r10", head_txt)
                check("push   %rbp" not in head_txt, f"{fn_name}: frameless (no push %rbp)", head_txt)
                check("call   *%r10" not in head_txt, f"{fn_name}: no call *%r10", head_txt)

        # 5. `test reg, 1` lowering (positive + negative signed + multi-bit mask) + cold magic-div + q47 lea
        src_bits = """module test_bits
use std.env (arg_view, ArgView)
use std.io (println)

@inline(never)
fn modpower_like(n: Int) -> Int {
  var v = 1
  var x = n
  var b = 37
  while x > 0 {
    if x % 2 == 1 {
      v = v * b % 1000003
    }
    b = b * b % 1000003
    x /= 2
  }
  v
}

@inline(never)
fn parity_checks(x: Int) -> Int {
  var out = 0
  if x % 2 == 1 { out += 1 }
  if x % 2 != 1 { out += 2 }
  if (x & 1) == 1 { out += 4 }
  if (x & 1) != 1 { out += 8 }
  if (x & 4) == 4 { out += 16 }
  if (x & 3) == 1 { out += 32 }
  let b1 = if (x & 1) == 1 { 64 } else { 0 }
  let b2 = if (x % 2) == 1 { 128 } else { 0 }
  out + b1 + b2
}

@inline(never)
fn binary_mod7(s: ArgView) -> Int {
  var v = 0
  for i in s {
    v = (v * 2 + i - 48) % 7
  }
  v
}

@inline(never)
fn edit_like(s: ArgView) -> Int {
  var table = [0; 257]
  let half = s.size / 2
  let width = s.size - half
  for j in 0..width + 1 { table[j] = j }
  for i in 1..=half {
    var diag = table[0]
    table[0] = i
    for j in 1..=width {
      let old = table[j]
      var v = diag
      if s[i - 1] != s[half + j - 1] { v += 1 }
      if old + 1 < v { v = old + 1 }
      if table[j - 1] + 1 < v { v = table[j - 1] + 1 }
      table[j] = v
      diag = old
    }
  }
  table[width]
}

fn main() io -> Unit {
  let n = arg_view(1usize).unwrap().parse_int().unwrap_or(0)
  let s = arg_view(2usize).unwrap()
  println("{modpower_like(n)}:{parity_checks(n)}:{binary_mod7(s)}:{edit_like(s)}")
}
"""
        rel, plain = differential(
            compiler, td, "bit_and_peephole", src_bits,
            [
                ["0", "10110101"],
                ["1", "00000"],
                ["-1", "~~~xyz"],
                ["-2", "abcdefabxdey"],
                ["-3", "0123456789"],
                ["-4", "a"],
                ["3", "111111111111"],
                ["4", ""],
                ["5", "abcdefabcdef"],
                ["1000000000000000000", "1010101010101010"],
            ],
        )
        if rel is not None:
            asm_mp = disasm_symbol(rel, "modpower_like")
            check(
                # A coalesced first parameter remains in RDI (DIL for TEST).
                re.search(r"test\s+\$0x1,%(?:r\w+|dil)\b", asm_mp) is not None,
                "modpower_like: emits test $0x1,%reg for non-negative x % 2 == 1",
                asm_mp[:800],
            )
            asm_bin = disasm_symbol(rel, "binary_mod7")
            check(
                "movabs" not in asm_bin.split("cmp")[0],
                "binary_mod7: magic constant not hoisted before fast-path cmp",
                asm_bin[:800],
            )
            asm_ed = disasm_symbol(rel, "edit_like")
            check(
                re.search(r"lea\s+0x1\(%r(15|di)\),%rax", asm_ed) is not None,
                "edit_like: emits lea 0x1(%reg),%rax instead of mov+inc",
                asm_ed[:1200],
            )

    print(f"\n=== Hot-Loop Codegen Tests: {passed} passed, {failed} failed ===")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
