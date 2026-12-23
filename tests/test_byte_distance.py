#!/usr/bin/env python3
"""Check byte-distance reductions, including both page boundaries and trap order."""

import argparse
import json
from pathlib import Path
import platform
import re
import shutil
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[1]
MAX = 2**63 - 1
SOURCE = r'''module distance
use std.env (ArgView, arg_view)
use std.io (println)
use std.rt (addr_of, ptr_from_int, store_u8, store_u64, syscall, to_f64, to_int, to_u8, to_u64, to_usize)

@inline(never)
fn pair(a: ArgView, b: ArgView, init: Int) -> Int {
  var total = init
  for i in a.size {
    let d = a[i] - b[i]
    total += d.abs()
  }
  total
}

@inline(never)
fn swapped(a: ArgView, b: ArgView) -> Int {
  sum i in a.size: (b[i] - a[i]).abs()
}

@inline(never)
fn saved(a: ArgView, b: ArgView) -> Int {
  let n = a.size
  var total = 0
  var i = 0
  while i < n {
    var d = a[i] - b[i]
    let positive = d < 0 ? -d : d
    total += positive
    i++
  }
  total + i
}

@inline(never)
fn magnitude(x: Int) -> Int { if x >= 0 { x } else { 0 - x } }

@inline(never)
fn previous(a: ArgView) -> Int {
  var total = 0
  for i in 1..a.size { total += magnitude(a[i] - a[i - 1]) }
  total
}

@inline(never)
fn windowed(a: ArgView) -> Int {
  var total = 0
  for i in 2..a.size - 3 { total += (a[i - 2] - a[i + 3]).abs() }
  total
}

@inline(never)
fn forward(a: String) -> Int {
  var total = 0
  for i in 0usize..a.len() - 1usize {
    let d = to_int(a.byte_at(i + 1usize)) - to_int(a.byte_at(i))
    total += d.abs()
  }
  total
}

@inline(never)
fn strings(a: String, b: String) -> Int {
  var total = 0
  var i = 0usize
  while i < a.len() {
    total += (to_int(a.byte_at(i)) - to_int(b.byte_at(i))).abs()
    i++
  }
  total
}

@inline(never)
fn live(a: ArgView, b: ArgView, seed: Int) -> Int {
  var p = seed + 1
  var q = seed + 2
  var r = seed + 3
  let s = seed + 4
  var f = to_f64(seed) * 0.5
  var total = 0
  for j in 0..3 {
    for i in a.size { total += (a[i] - b[i]).abs() }
    p += j
    q += total
    f += 0.25
  }
  if f > 0.0 { r += 5 }
  total + p + q + r + s
}

@inline(never)
fn change_bound(a: ArgView, b: ArgView) -> Int {
  var n = a.size
  var i = 0
  while i < n {
    n += (a[i] - b[i]).abs()
    i++
  }
  n
}

@inline(never)
fn guarded(x: Int) -> Int {
  requires x >= 0
  if x < 0 { -x } else { x }
}

@inline(never)
fn contract(a: ArgView, b: ArgView) -> Int {
  var total = 0
  for i in a.size { total += guarded(a[i] - b[i]) }
  total
}

@inline(never)
fn unused(a: ArgView, b: ArgView) -> Int {
  var total = 0
  for i in a.size {
    let ignored = b[i]
    total += (a[i] - a[i]).abs()
  }
  total
}

@inline(never)
fn shifted(a: ArgView, b: ArgView) -> Int {
  var total = 0
  for i in a.size { total += (a[i] - b[i + 1]).abs() }
  total
}

@inline(never)
fn step_two(a: ArgView, b: ArgView) -> Int {
  var total = 0
  for i in 0..a.size by 2 { total += (a[i] - b[i]).abs() }
  total
}

@inline(never)
fn tick(inout calls: Int, x: Int) -> Int {
  calls += 1
  x.abs()
}

@inline(never)
fn effects(a: ArgView, b: ArgView) -> Int {
  var calls = 0
  var total = 0
  for i in a.size { total += tick(inout calls, a[i] - b[i]) }
  total + calls
}

// Give each source its own page, with inaccessible pages on both sides.
// The second source ends exactly at its page boundary even when shorter.
fn pages(original: ArgView, short: Int) unsafe io {
  let area = syscall(9, 0, 20480, 3, 34, -1, 0)
  assert area > 0
  for j in 0..3 { assert syscall(10, area + j * 8192, 4096, 0, 0, 0, 0) == 0 }
  let first = area + 4096
  let last = area + 16384
  let src = ptr_from_int(to_usize(first))
  let dst = ptr_from_int(to_usize(last - 256))
  var a = original
  var b = original
  for i in 0usize..256usize {
    store_u8(src, i, to_u8(i))
    store_u8(dst, i, to_u8(i))
  }
  store_u64(addr_of(a), 0usize, to_u64(first))
  if short >= 0 {
    store_u64(addr_of(a), 8usize, 96u64)
    store_u64(addr_of(b), 0usize, to_u64(last - short))
    store_u64(addr_of(b), 8usize, to_u64(short))
    println("{pair(a, b, 0)}")
    return
  }
  for n in 0..=96 {
    store_u64(addr_of(a), 8usize, to_u64(n))
    store_u64(addr_of(b), 0usize, to_u64(last - n))
    store_u64(addr_of(b), 8usize, to_u64(n))
    assert pair(a, b, 0) == n * (256 - n)
    assert swapped(a, b) == n * (256 - n)
    assert pair(b, b, 0) == 0
    assert previous(a) == (n > 0 ? n - 1 : 0)
    assert windowed(b) == (n > 5 ? 5 * (n - 5) : 0)
  }
  store_u64(addr_of(a), 8usize, 256u64)
  store_u64(addr_of(b), 0usize, to_u64(last - 256))
  store_u64(addr_of(b), 8usize, 256u64)
  for j in 0usize..256usize {
    for i in 0usize..256usize { store_u8(dst, i, to_u8(j)) }
    println("{pair(a, b, 0)}")
  }
  assert syscall(11, area, 20480, 0, 0, 0, 0) == 0
}

fn number(i: USize) io -> Int {
  let v = arg_view(i) else { return 0 }
  v.parse_int().unwrap_or(0)
}

fn main() io {
  let mode = number(1usize)
  let x = number(2usize)
  let a = arg_view(3usize) else { return }
  let b = arg_view(4usize) else { return }
  if mode == 1 { println("{pair(a, b, x)}"); return }
  if mode == 2 { println("{swapped(a, b)}"); return }
  if mode == 3 { println("{change_bound(a, b)}"); return }
  if mode == 4 { println("{contract(a, b)}"); return }
  if mode == 5 { println("{unused(a, b)}"); return }
  if mode == 6 { println("{shifted(a, b)}"); return }
  if mode == 7 { println("{forward(a.to_string())}"); return }
  if mode == 8 { unsafe { pages(a, x) }; return }
  if mode == 9 { println("{strings(a.to_string(), b.to_string())}"); return }
  println("{pair(a, b, 0)} {swapped(a, b)} {saved(a, b)} {previous(a)} {windowed(a)}")
  println("{strings(a.to_string(), b.to_string())} {live(a, b, x)} {step_two(a, b)} {effects(a, b)}")
  if a.size > 0 { println("{forward(a.to_string())}") }
}
'''


EXPECTED = {
    "pair": (2, [0, 0], 0), "swapped": (2, [0, 0], 0), "saved": (2, [0, 0], 0),
    "previous": (1, [0, -1], 0), "windowed": (1, [-2, 3], 3),
    "forward": (1, [1, 0], 1), "strings": (2, [0, 0], 0),
}


def check_emission(exe, notes, simd):
    declined = {"change_bound", "contract", "unused", "shifted", "step_two", "effects"}
    applied = set()
    for row in notes:
        if row.get("pass") != "byte-distance":
            continue
        name = row["fn"]
        assert simd and name not in declined and row["status"] == "applied", row
        assert row["reason"] == "verified_offsets", row
        evidence = row["evidence"]
        if name in EXPECTED:
            assert (evidence["sources"], evidence["offsets"], evidence["trailing"]) == EXPECTED[name], row
            assert "+=" in SOURCE.splitlines()[evidence["line"] - 1] or name == "swapped", row
        applied.add(name)
    if simd:
        assert set(EXPECTED) <= applied, (set(EXPECTED) - applied, applied)
    dump = shutil.which("objdump") or shutil.which("llvm-objdump")
    if not dump:
        return
    asm = subprocess.check_output([dump, "-d", "-Mintel", exe], text=True)
    for fn in set(EXPECTED) | declined:
        match = re.search(rf"^[\da-f]+ <\S*{len(fn)}{fn}_[\da-f]+>:\n(.+?)(?:\n\n|\Z)", asm, re.M | re.S)
        assert match, fn
        body = match[1]
        assert ("psadbw" in body) == (fn in applied), (fn, body)
        if fn in applied:
            assert re.search(r"movdqu\s+xmm0,.*movdqu\s+xmm1,.*psadbw\s+xmm0,\s*xmm1.*"
                             r"paddq\s+xmm2,\s*xmm0.*pshufd.*paddq.*\bjo\b", body, re.S), body


def run(exe, mode, x=0, a=b"", b=b""):
    p = subprocess.run([exe, str(mode), str(x), a, b], capture_output=True, timeout=10)
    return p.returncode, p.stdout, p.stderr


def values(exe):
    for size in (*range(35), 47, 48, 63, 64, 65, 255, 256, 257, 4097):
        a = bytes((73 * i + 19) % 255 + 1 for i in range(size))
        b = bytes((149 * i + 227) % 255 + 1 for i in range(size + size % 3))
        seed = 5 if size % 2 else -5
        differences = [abs(x - y) for x, y in zip(a, b)]
        total = sum(differences)
        prev = sum(abs(x - y) for x, y in zip(a, a[1:]))
        window = sum(abs(x - y) for x, y in zip(a, a[5:]))
        live = 9 * total + 4 * seed + 13 + (5 if seed > 0 else 0)
        want = f"{total} {total} {total + size} {prev} {window}\n"
        want += f"{total} {live} {sum(differences[::2])} {total + size}\n"
        if size:
            want += f"{prev}\n"
        got = run(exe, 0, seed, a, b)
        assert got == (0, want.encode(), b""), (size, want, got)
    exhaustive = "".join(f"{sum(abs(i - j) for i in range(256))}\n" for j in range(256))
    assert run(exe, 8, -1) == (0, exhaustive.encode(), b"")
    for start in (-MAX - 1, -1, 0, MAX - 254 * 40, MAX):
        a, b = b"\xff" * 40, b"\x01" * 40
        if start == MAX:
            b = a
        want = start + sum(abs(x - y) for x, y in zip(a, b))
        assert run(exe, 1, start, a, b) == (0, f"{want}\n".encode(), b"")


def traps(exe, source):
    a, b = b"\xff" * 65, b"\x01" * 65
    cases = [
        ((3, 0, a, b), "ArgView.byte_at out of bounds", "n += (a[i]"),
        ((4, 0, b, a), "precondition", "requires x >= 0"),
        ((5, 0, a, b[:32]), "ArgView.byte_at out of bounds", "ignored = b[i]"),
        ((6, 0, a, b), "ArgView.byte_at out of bounds", "b[i + 1]"),
        ((7,), "integer overflow", "0usize..a.len() - 1usize"),
        ((9, 0, a, b[:33]), "String.byte_at out of bounds", "to_int(b.byte_at(i))"),
    ]
    for length in (0, 1, 15, 16, 17, 31, 32, 33, 63, 64):
        # Where both an overflow and an invalid read are possible, the
        # scalar loop must report whichever happens first.
        cases.extend([
            ((1, MAX - 254 * length, a, b), "integer overflow", "total += d.abs()"),
            ((1, MAX - 254 * length, a, b[:length]), "ArgView.byte_at out of bounds", "let d = a[i] - b[i]"),
            ((2, 0, a, b[:length]), "ArgView.byte_at out of bounds", "sum i in a.size"),
            ((8, length), "ArgView.byte_at out of bounds", "let d = a[i] - b[i]"),
        ])
    for args, message, needle in cases:
        code, out, err = run(exe, *args)
        line = next(i for i, text in enumerate(SOURCE.splitlines(), 1) if needle in text)
        assert code == 101 and not out and message.encode() in err, (args, code, out, err)
        assert f"{source}:{line})".encode() in err, (args, line, err)
        yield err


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--compiler", type=Path, default=ROOT / "build/sweat-stage2")
    cc = ap.parse_args().compiler.resolve()
    if platform.system() != "Linux" or platform.machine() != "x86_64":
        print("Byte-distance tests require x86-64 Linux")
        return
    with tempfile.TemporaryDirectory(prefix="sweat-distance-") as td:
        src, exe = Path(td) / "distance.swt", Path(td) / "distance"
        src.write_text(SOURCE)
        reference = None
        for flags in (("--no-opt",), ("-g",), ("--release", "--strip", "--no-simd"), ("--release", "--strip")):
            result = subprocess.run([cc, "build", src, "--no-cache", *flags, "--verify-codegen", "--opt-notes",
                                     "--json", "-o", exe], capture_output=True, text=True, timeout=90)
            assert result.returncode == 0, (result.stdout, result.stderr[-2000:])
            notes = (json.loads(line) for line in result.stderr.splitlines() if line.startswith("{"))
            check_emission(exe, notes, flags == ("--release", "--strip"))
            values(exe)
            errors = list(traps(exe, src))
            if reference is None:
                reference = errors
            for got, want in zip(errors, reference, strict=True):
                assert got == want, (flags, got, want)
            print(*flags, "passed 65,536 byte pairs, page guards, live registers and", len(errors), "exact traps")


if __name__ == "__main__":
    main()
