#!/usr/bin/env python3
"""Dedicated AArch64 indexed-memory lowering regression and adversarial tests.

Covers:
  * Indexed compound assignments on fixed arrays/lists (scaled LDR/STR, no
    address spill slots) and exact checked-overflow / min / max semantics.
  * Constant fixed-array indices folded into [x29, #disp] with no bounds test.
  * Local list/Bytes headers loaded directly from X29 with LDP (data+length),
    and frame-resident list header pointer folding.
  * Projected struct/list fields, CoW alias isolation, and side-effect order
    for non-cheap indices/RHS (bounds/overflow trap ordering).
  * Differential AArch64 --release / --no-opt / --release --no-simd and x86-64.
  * Trap parity for OOB fixed/list accesses, narrow and wide overflow, and
    index-expression overflow.
"""
import argparse
import os
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_COMPILER = os.path.join(ROOT, "build", "sweat-stage2")
QEMU = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")
OBJDUMP = shutil.which("llvm-objdump")

passed = 0
failed = 0


def check(name, cond, detail=""):
    global passed, failed
    if cond:
        passed += 1
        print(f"  [PASS] {name}")
    else:
        failed += 1
        print(f"  [FAIL] {name}" + (f" ({detail})" if detail else ""))


def run(cmd, timeout=120):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)


def build(compiler, td, name, src, flags, a64=False):
    sf = os.path.join(td, name + ".swt")
    with open(sf, "w") as f:
        f.write(src)
    out = os.path.join(td, name + ("_a64" if a64 else "_x64"))
    cmd = [compiler, "build", sf, "--no-cache", "--human", "-o", out]
    if a64:
        cmd += ["--target", "aarch64-linux"]
    cmd += flags
    r = run(cmd)
    if r.returncode != 0:
        return None, (r.stdout + r.stderr).strip()[-600:]
    return out, ""


def run_bin(path, a64=False):
    cmd = ([QEMU] if a64 else []) + [path]
    return run(cmd, timeout=60)


def fn_asm(asm, needle):
    lines = asm.splitlines()
    out = []
    inside = False
    for line in lines:
        if re.match(r"^[0-9a-f]+\s+<.*>:$", line):
            if inside:
                break
            inside = needle in line
        if inside:
            out.append(line)
    return "\n".join(out)


MAIN_SRC = r'''module a64_indexed_mem
use std.io (println)
use std.rt (to_int, to_u8, to_usize)

struct Holder {
  vals: [Int; 8]
  bytes: List[U8]
}

// A 24-byte stride requires a multiply. The register holding the
// offset loop's data pointer must survive loading this stride.
struct Triple {
  a: Int
  b: Int
  c: Int
}

@inline(never)
fn offset_for(ref rows: List[Triple], base: USize, n: USize) -> Int {
  var total = 0
  for i in n {
    let row = rows[base + i]
    total += row.a + row.b + row.c
  }
  total
}

@inline(never)
fn offset_while(ref rows: List[Triple], base: USize, n: USize) -> Int {
  var total = 0
  var i = 0usize
  while i < n {
    total += rows[base + i].b
    i++
  }
  total
}

struct Sample {
  label: U8
  delta: I8
  x: F32
  y: F64
}

@inline(never)
fn inspect_sample(ref rows: List[Sample], i: USize) {
  let sample = rows[i]
  assert sample.label == 250u8 && sample.delta == -7i8
  assert sample.x == 2.5f32 && sample.y == -1.25
}

fn projected_values() {
  var rows = List.filled(20usize, Triple(a: 0, b: 0, c: 0))
  for i in #rows {
    let x = to_int(i)
    rows[i] = Triple(a: x, b: x * 3, c: x * 5)
  }
  assert offset_for(rows, 3, 10) == 675
  assert offset_while(rows, 3, 10) == 225
  let old = rows
  var log = 0
  rows[idx_effect(inout log)].b = rhs_effect(inout log)
  assert log == 12 && rows[2].b == 5 && old[2].b == 6
  let saved = rows.get(19) else { panic("missing row") }
  let last = rows.pop() else { panic("empty rows") }
  assert saved.c == 95 && last.b == 57 && #rows == 19 && #old == 20
  var grid = List.filled(2usize, rows)
  grid[1][2].c = 99
  assert grid[1][2].c == 99 && grid[0][2].c == 10 && rows[2].c == 10
  let samples = List.filled(3usize, Sample(label: 250, delta: -7, x: 2.5f32, y: -1.25))
  inspect_sample(samples, 1)
}

@inline(never)
fn compound_fixed(n: Int) -> Int {
  var a = [0; 16]
  for i in 0usize..16usize { a[i] = to_int(i) * 2 }
  var sum = 0
  for _ in 0..n {
    for i in 0usize..16usize {
      a[i] += 3
      a[i] -= 1
      a[i] max= 10
      a[i] min= 9
      sum += a[i]
    }
  }
  a[3] = a[3] + 7
  sum += a[3]
  sum + a[5]
}

@inline(never)
fn compound_list(n: Int) -> Int {
  var xs = List.from([1,2,3,4,5,6,7,8])
  var sum = 0
  for i in 0usize..8usize {
    xs[i] += n
    sum += xs[i]
  }
  let copy = xs
  xs[2] += 100
  xs[3] *= 2
  assert copy[2] == 3 + n && copy[3] == 4 + n
  sum + copy[2] + xs[3]
}

@inline(never)
fn list_reads(seed: Int) -> Int {
  var b = Bytes.filled(16usize, 0u8)
  for i in 0usize..16usize { b[i] = to_u8((i + to_usize(seed)) & 255usize) }
  var sum = 0
  for i in 0usize..15usize {
    sum += to_int(b[i]) + to_int(b[i + 1usize])
  }
  sum
}

@inline(never)
fn list_direct(seed: Int) -> Int {
  let b = Bytes.filled(8usize, 3u8)
  let xs = List.from([1,2,3,4,5,6,7,8])
  let i = to_usize(seed & 7)
  let j = (i + 1usize) & 7usize
  to_int(b[i]) + to_int(b[j]) + xs[i]
}

@inline(never)
fn list_slow_ok() -> Int {
  var b = Bytes.filled(10usize, 0u8)
  for i in 0usize..11usize {
    if i == 10usize { break }
    b[i] = to_u8(i + 1usize)
  }
  var sum = 0
  for i in 0usize..11usize {
    if i == 10usize { break }
    sum += to_int(b[i])
  }
  sum
}

@inline(never)
fn constant_fixed(x: Int) -> Int {
  var a = [1,2,3,4,5,6,7,8]
  let v = a[3]
  a[5] = v + x
  a[7] = a[5] + a[3]
  a[3] + a[5] + a[7]
}

@inline(never)
fn idx_effect(inout log: Int) -> USize {
  log = log * 10 + 1
  2usize
}

@inline(never)
fn rhs_effect(inout log: Int) -> Int {
  log = log * 10 + 2
  5
}

@inline(never)
fn side_order() -> Int {
  var a = [10,20,30,40]
  var log = 0
  a[idx_effect(inout log)] += rhs_effect(inout log)
  let v = a[2]
  log * 1000 + v
}

@inline(never)
fn rhs_call(x: Int) -> Int { x + 1 }

@inline(never)
fn call_rhs_store() -> Int {
  var a = [1,2,3,4]
  var xs = List.from([5,6,7,8])
  a[1] += rhs_call(10)
  xs[2] = rhs_call(20)
  a[1] + xs[2]
}

@inline(never)
fn cow_list() -> Int {
  var xs = List.from([10,20,30,40])
  let ys = xs
  xs[1] += 5
  xs[2] *= 2
  assert ys[1] == 20 && ys[2] == 30
  xs[1] + xs[2] + ys[1]
}

@inline(never)
fn struct_idx(i: USize) -> Int {
  var h = Holder(vals: [1,2,3,4,5,6,7,8], bytes: List.from([1u8,2u8,3u8,4u8]))
  h.vals[i] += 2
  h.bytes[i] += 1u8
  h.vals[i] + to_int(h.bytes[i])
}

@inline(never)
fn narrow_compound(i: USize, x: U8) -> Int {
  var b = [250u8, 1u8, 2u8, 3u8]
  var s = [-120i8, 1i8, 2i8, 3i8]
  b[i] += 3u8
  s[i] += -5i8
  to_int(b[i]) + to_int(s[i]) * 1000
}

fn main() io {
  projected_values()
  var total = 0
  total += compound_fixed(3)
  total += compound_list(4)
  total += list_reads(7)
  total += list_direct(5)
  total += list_slow_ok()
  total += constant_fixed(9)
  total += side_order()
  total += call_rhs_store()
  total += cow_list()
  total += struct_idx(2usize)
  total += narrow_compound(0usize, 1u8)
  println("{total}")
}
'''

TRAPS = [
    ("projected_field_oob", r'''module t
struct Item { value: Int }
@inline(never)
fn rhs() -> Int { panic("rhs evaluated before bounds check") }
fn main() {
  var values = List.filled(3usize, Item(value: 1))
  values[3].value = rhs()
}
''', "index out of bounds"),
    ("offset_stride_oob", r'''module t
struct Item { a: Int; b: Int; c: Int }
@inline(never)
fn read_rows(ref items: List[Item], base: USize, n: USize) -> Int {
  var total = 0
  for i in n { let row = items[base + i]; total += row.c }
  total
}
fn main() {
  let items = List.filled(4usize, Item(a: 1, b: 2, c: 3))
  let _ = read_rows(items, 2, 3)
}
''', "index out of bounds"),
    ("fixed_oob_compound", r'''module t
@inline(never)
fn touch(inout a: [Int; 4], i: USize) { a[i] += 1 }
fn main() { var a = [1,2,3,4]; touch(inout a, 4usize) }
''', "bounds"),
    ("fixed_const_oob", r'''module t
@inline(never)
fn touch(inout a: [Int; 4]) { a[4] += 1 }
fn main() { var a = [1,2,3,4]; touch(inout a) }
''', "bounds"),
    ("fixed_oob_read", r'''module t
@inline(never)
fn touch(ref a: [Int; 4], i: USize) -> Int { a[i] }
fn main() { let a = [1,2,3,4]; let _ = touch(a, 4usize) }
''', "bounds"),
    ("list_oob_compound", r'''module t
@inline(never)
fn touch(inout xs: List[Int], i: USize) { xs[i] += 1 }
fn main() { var xs = List.from([1,2,3]); touch(inout xs, 3usize) }
''', "bounds"),
    ("list_oob_store", r'''module t
@inline(never)
fn touch(inout xs: List[Int], i: USize) { xs[i] = 9 }
fn main() { var xs = List.from([1,2,3]); touch(inout xs, 3usize) }
''', "bounds"),
    ("int_overflow_compound", r'''module t
@inline(never)
fn touch(inout a: [Int; 2], i: USize) { a[i] += 1 }
fn main() { var a = [Int.max, 0]; touch(inout a, 0usize) }
''', "overflow"),
    ("u8_overflow_compound", r'''module t
@inline(never)
fn touch(inout a: [U8; 2], i: USize) { a[i] += 1u8 }
fn main() { var a = [255u8, 0u8]; touch(inout a, 0usize) }
''', "overflow"),
    ("i8_overflow_compound", r'''module t
@inline(never)
fn touch(inout a: [I8; 2], i: USize) { a[i] += -1i8 }
fn main() { var a = [-128i8, 0i8]; touch(inout a, 0usize) }
''', "overflow"),
    ("index_add_overflow", r'''module t
@inline(never)
fn touch(inout a: [Int; 4], i: USize) { a[i + 1usize] += 1 }
fn main() { var a = [1,2,3,4]; touch(inout a, USize.max) }
''', "overflow"),
    ("list_short_write_loop", r'''module t
use std.rt (to_u8)
@inline(never)
fn touch() {
  var b = Bytes.filled(14usize, 0u8)
  for i in 0usize..15usize { b[i] = to_u8(i) }
}
fn main() { touch() }
''', "bounds"),
    ("list_short_read_loop", r'''module t
use std.rt (to_int)
@inline(never)
fn touch() -> Int {
  let b = Bytes.filled(14usize, 7u8)
  var sum = 0
  for i in 0usize..15usize { sum += to_int(b[i]) }
  sum
}
fn main() { let _ = touch() }
''', "bounds"),
]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", default=DEFAULT_COMPILER)
    args = ap.parse_args()
    compiler = os.path.abspath(args.compiler)
    print(f"Testing AArch64 indexed memory lowering with {compiler}...")
    with tempfile.TemporaryDirectory(prefix="sweat_a64_idx_") as td:
        x64_rel, err = build(compiler, td, "idx_x64", MAIN_SRC, ["--release", "--strip"])
        check("x86-64 reference builds", x64_rel is not None, err)
        if x64_rel is None:
            sys.exit(1)
        x64_out = run_bin(x64_rel)
        check("x86-64 reference runs", x64_out.returncode == 0, x64_out.stderr[:200])
        ref = x64_out.stdout

        if not QEMU:
            print("  [SKIP] qemu-aarch64 not installed")
        else:
            a64_cfgs = [
                ("a64_rel", ["--release", "--strip"]),
                ("a64_noopt", ["--no-opt"]),
                ("a64_nosimd", ["--release", "--no-simd"]),
            ]
            bins = {}
            for tag, flags in a64_cfgs:
                p, e = build(compiler, td, "idx_" + tag, MAIN_SRC, flags, a64=True)
                check(f"{tag} builds", p is not None, e)
                if p is None:
                    continue
                bins[tag] = p
                r = run_bin(p, a64=True)
                check(f"{tag} matches x86-64 output", r.returncode == 0 and r.stdout == ref,
                      f"rc={r.returncode} out={r.stdout!r} err={r.stderr[:160]!r}")

            if "a64_rel" in bins and OBJDUMP:
                r = run([OBJDUMP, "-d", "--no-show-raw-insn", bins["a64_rel"]])
                asm = r.stdout if r.returncode == 0 else ""
                cf = fn_asm(asm, "compound_fixed")
                check("compound_fixed uses scaled indexed LDR/STR",
                      bool(re.search(r"\bldr\s+x\d+, \[x\d+, x\d+, lsl #3\]", cf)) and
                      bool(re.search(r"\bstr\s+x\d+, \[x\d+, x\d+, lsl #3\]", cf)),
                      cf[:500])
                check("compound_fixed keeps address in registers (no scaled-add address temp)",
                      not re.search(r"\badd\s+x\d+, x\d+, x\d+, lsl #3\b", cf))
                cfx = fn_asm(asm, "constant_fixed")
                imm = r"-?(?:0x[0-9a-f]+|\d+)"
                check("constant_fixed folds fixed indices into X29 displacements",
                      bool(re.search(rf"\b(?:ldr|ldur)\s+x\d+, \[x29, #{imm}\]", cfx)) and
                      bool(re.search(rf"\b(?:str|stur)\s+x\d+, \[x29, #{imm}\]", cfx)) and
                      not re.search(r"\b(?:ldr|ldur|str|stur)b?\s+[wx]\d+, \[x\d+, x\d+(?:, lsl #\d+)?\]", cfx))
                lr = fn_asm(asm, "list_direct")
                check("list_direct loads local list header pair with LDP from X29",
                      bool(re.search(rf"\bldp\s+x\d+, x\d+, \[x29, #{imm}\]", lr)) and
                      bool(re.search(r"\bldrb\s+w\d+, \[x\d+, x\d+\]", lr)),
                      lr[:500])
                co = fn_asm(asm, "cow_list")
                check("cow_list still detaches shared backing (calls _SW_cow_unique)",
                      "_SW_cow_unique" in co)
                st = fn_asm(asm, "struct_idx")
                check("struct_idx folds projected fields into indexed LDR/STR",
                      bool(re.search(r"\b(ldr|ldrb)\s+[wx]\d+, \[x\d+, x\d+(?:, lsl #3)?\]", st)) and
                      bool(re.search(r"\b(str|strb)\s+[wx]\d+, \[x\d+, x\d+(?:, lsl #3)?\]", st)))

            for name, src, want in TRAPS:
                rel, e1 = build(compiler, td, name + "_rel", src, ["--release"], a64=True)
                no, e2 = build(compiler, td, name + "_no", src, ["--no-opt"], a64=True)
                check(f"{name} builds (release/no-opt)", rel is not None and no is not None, e1 + e2)
                if rel is None or no is None:
                    continue
                r1 = run_bin(rel, a64=True)
                r2 = run_bin(no, a64=True)
                ok = (r1.returncode != 0 and r2.returncode != 0 and
                      want in r1.stderr.lower() and want in r2.stderr.lower())
                check(f"{name} traps identically ({want})", ok,
                      f"rel rc={r1.returncode} err={r1.stderr[:160]!r} | no rc={r2.returncode} err={r2.stderr[:160]!r}")

    print(f"\n{passed} passed, {failed} failed")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
