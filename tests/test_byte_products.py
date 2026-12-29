#!/usr/bin/env python3
"""Verify bounded SIMD products against checked, ordered scalar evaluation."""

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
MIN = -2**63

SOURCE = r'''module products
use std.env (ArgView, arg_view)
use std.io (println)
use std.rt (addr_of, ptr_from_int, store_u8, store_u64, syscall, to_int, to_u8, to_u64, to_usize)

@inline(never)
fn reversed(s: ArgView, seed: Int) -> Int {
  var v = seed
  for i in 0..#s by 2 { v += (s[i+1] - s[i] + 7).square() }
  v
}

@inline(never)
fn pairs(s: ArgView, seed: Int) -> Int {
  var v = seed
  for i in 0..#s by 2 { v += (s[i+1] - 71) * (s[i] + 13) }
  v
}

@inline(never)
fn lagged(s: ArgView, seed: Int) -> Int {
  var v = seed
  for i in 3..#s { v = v + (s[i] - 53) * (s[i-3] - 53) }
  v
}

@inline(never)
fn stencil(s: ArgView, seed: Int) -> Int {
  var v = seed
  for i in 1..#s - 1 { v += (s[i-1] + s[i+1] - 2 * s[i] + 2).square() }
  v
}

@inline(never)
fn negative(s: ArgView) -> Int {
  var v = 0
  for i in 1..#s { v += (2 - s[i] * 2) * (s[i-1] - 200) }
  v
}

@inline(never)
fn repeated(s: ArgView) -> Int {
  var v = 0
  for i in 1..#s { v += (s[i] - s[i] + s[i-1]) * (s[i-1] - 200) }
  v
}

@inline(never)
fn strings(s: String) -> Int {
  var v = 0
  for i in 3usize..s.len() { v += (to_int(s.byte_at(i)) - 30) * to_int(s.byte_at(i - 3usize)) }
  v
}

@inline(never)
fn clipped(s: ArgView) -> Int {
  var v = 0
  for end in 0..#s {
    for i in 0..end by 2 { v += (s[i+1] - s[i]).square() }
  }
  v
}

@inline(never)
fn too_wide(s: ArgView) -> Int {
  var v = 0
  for i in 0..#s { v += (2 * s[i] + 3).square() }
  v
}

@inline(never)
fn overread(s: ArgView) -> Int {
  var v = 0
  for i in 0..#s { v += (s[i+1] - s[i+1] + s[i]) * s[i] }
  v
}

@inline(never)
fn mismatch(a: ArgView, b: ArgView) -> Int {
  var v = 0
  for i in 0..#a { v += a[i] * b[i] }
  v
}

@inline(never)
fn other_bound(s: ArgView, n: Int) -> Int {
  var v = 0
  for i in 0..n { v += s[i].square() }
  v
}

@inline(never)
fn checked(x: Int) -> Int {
  requires x != 0
  x * x
}

@inline(never)
fn precondition(s: ArgView) -> Int {
  var v = 0
  for i in 0..#s { v += checked(s[i] - 48) }
  v
}

fn show(s: ArgView) io {
  println("{lagged(s, 0)} {stencil(s, 0)} {negative(s)} {repeated(s)} {too_wide(s)}")
  if #s % 2 == 0 { println("{reversed(s, 0)} {pairs(s, 0)}") }
}

// Pin each end to an inaccessible page in turn. Empty views may point at
// an inaccessible page; all 256 byte values, including NUL, are valid.
fn pages(original: ArgView) unsafe io {
  let area = syscall(9, 0, 12288, 3, 34, -1, 0)
  assert area > 0
  assert syscall(10, area, 4096, 0, 0, 0, 0) == 0
  assert syscall(10, area + 8192, 4096, 0, 0, 0, 0) == 0
  let first = area + 4096
  let p = ptr_from_int(to_usize(first))
  for i in 0usize..4096usize { store_u8(p, i, to_u8(73usize * i + 19usize)) }
  var s = original
  for n in 0..=256 {
    store_u64(addr_of(s), 8usize, to_u64(n))
    store_u64(addr_of(s), 0usize, to_u64(first))
    show(s)
    store_u64(addr_of(s), 0usize, to_u64(first + 4096 - n))
    show(s)
  }
  assert syscall(11, area, 12288, 0, 0, 0, 0) == 0
}

fn main() io {
  let a = arg_view(1usize) else { return }
  let b = arg_view(2usize) else { return }
  let s = arg_view(3usize) else { return }
  let mode = a.parse_int().unwrap_or(-1)
  let seed = b.parse_int().unwrap_or(0)
  if mode == 0 { show(s); println("{strings(s.to_string())}"); return }
  if mode == 1 { unsafe { pages(s) }; return }
  let value = match mode {
    2 { reversed(s, seed) }
    3 { pairs(s, seed) }
    4 { lagged(s, seed) }
    5 { stencil(s, seed) }
    6 { clipped(s) }
    7 { overread(s) }
    8 { mismatch(s, a) }
    9 { other_bound(s, #s + 1) }
    _ { precondition(s) }
  }
  println("{value}")
}
'''


def products(mode, s):
    if mode == 2:
        return ((b-a+7)**2 for a, b in zip(s[::2], s[1::2]))
    if mode == 3:
        return ((b-71)*(a+13) for a, b in zip(s[::2], s[1::2]))
    if mode == 4:
        return ((a-53)*(b-53) for a, b in zip(s, s[3:]))
    assert mode == 5
    return ((a+c-2*b+2)**2 for a, b, c in zip(s, s[1:], s[2:]))


def show(s):
    negative = sum((2-b*2)*(a-200) for a, b in zip(s, s[1:]))
    repeated = sum(a*(a-200) for a in s[:-1])
    wide = sum((2*a+3)**2 for a in s)
    text = f"{sum(products(4, s))} {sum(products(5, s))} {negative} {repeated} {wide}\n"
    if len(s) % 2 == 0:
        text += f"{sum(products(2, s))} {sum(products(3, s))}\n"
    return text


def cases():
    page = bytes((i*73 + 19) & 255 for i in range(4096))
    yield 1, 0, b"", "".join(show(v) for n in range(257) for v in (page[:n], page[4096-n:]))
    for n in (*range(35), 63, 64, 65, 4095, 4096, 4097, 4104, 8191, 8192, 8193, 8208, 32768):
        s = bytes((i * 137 + n) % 255 + 1 for i in range(n))
        string = sum((b-30)*a for a, b in zip(s, s[3:]))
        yield 0, 0, s, show(s) + f"{string}\n"
        if n <= 65:
            total = sum((s[i+1]-s[i])**2 for end in range(n) for i in range(0, end, 2))
            yield 6, 0, s, f"{total}\n"
    for mode in range(2, 6):
        for seed in (MIN, MIN+1, -(2**62)-1, -(2**62), -1, 0, 2**62-1, 2**62, MAX-1, MAX):
            for s in (b"\xff\x01" * 40, b"\xfe\x8d\xfe\x01" * 21, b"\xff" * 33,
                      b"\x02\x01\x01\x01\x01\xfa\xfa\xfa" * 2):
                total = seed
                for term in products(mode, s):
                    total += term
                    if not MIN <= total <= MAX:
                        yield mode, seed, s, b"integer overflow"
                        break
                else:
                    if mode in (2, 3) and len(s) % 2:
                        yield mode, seed, s, b"ArgView.byte_at out of bounds"
                    else:
                        yield mode, seed, s, f"{total}\n"
    for mode in (7, 8, 9):
        yield mode, 0, b"x" * 64, b"ArgView.byte_at out of bounds"
    yield 10, 0, b"x" * 31 + b"0", b"precondition"


def check_emission(exe, log, simd):
    expected = {"reversed": (2, True, 2), "pairs": (2, False, 2), "lagged": (1, False, 2),
                "stencil": (1, True, 3), "negative": (1, False, 2), "repeated": (1, False, 4),
                "strings": (1, False, 2)}
    applied = set()
    for row in map(json.loads, (line for line in log.splitlines() if line.startswith("{"))):
        if row.get("pass") != "byte-product":
            continue
        name = row["fn"]
        assert simd and row["status"] == "applied" and row["reason"] == "verified_factors", row
        evidence = row["evidence"]
        assert name in expected or name == "clipped", row
        if name in expected:
            assert tuple(evidence[k] for k in ("stride", "square", "reads")) == expected[name], row
        assert "v " in SOURCE.splitlines()[evidence["line"] - 1], row
        applied.add(name)
    if simd:
        assert expected.keys() <= applied, expected.keys() - applied
    dump = shutil.which("objdump") or shutil.which("llvm-objdump")
    if not dump:
        return
    asm = subprocess.check_output([dump, "-d", "-Mintel", exe], text=True)
    assert len(re.findall(r"\bpmaddwd\b", asm)) == len(applied)
    for name in applied:
        body = re.search(rf"^[\da-f]+ <\S*{len(name)}{name}_[\da-f]+>:\n(.+?)(?:\n\n|\Z)", asm, re.M | re.S)[1]
        assert re.search(r"\bsub\s+rcx,.*\bjle\b.*\bshr\s+rcx,.*\bje\b.*\badd\s+rax,\s*rax.*"
                         r"\bjo\b.*\bpmaddwd\b.*\bpaddd\b.*\bpshufd\b.*\bpshufd\b.*\bjo\b", body, re.S), body
        assert ("movdqu" if name in ("reversed", "pairs", "clipped") else "punpcklbw") in body, body


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, default=ROOT / "build/sweat-stage2")
    compiler = parser.parse_args().compiler.resolve()
    if platform.system() != "Linux" or platform.machine() != "x86_64":
        print("Byte product tests require x86-64 Linux")
        return
    with tempfile.TemporaryDirectory(prefix="sweat-byte-products-") as tmp:
        source = Path(tmp) / "products.swt"
        exe = Path(tmp) / "products"
        source.write_text(SOURCE)
        tests = list(cases())
        reference = {}
        for flags in (("--no-opt",), ("--release", "--no-simd"), ("--release",)):
            result = subprocess.run([compiler, "build", source, *flags, "--strip", "--no-cache",
                                     "--verify-codegen", "--opt-notes", "--json", "-o", exe],
                                    text=True, capture_output=True, timeout=60)
            assert result.returncode == 0, result.stderr[-2000:]
            check_emission(exe, result.stderr, flags == ("--release",))
            for i, (mode, seed, s, expected) in enumerate(tests):
                got = subprocess.run([exe, str(mode), str(seed), s], capture_output=True, timeout=10)
                if isinstance(expected, bytes):
                    assert got.returncode == 101 and not got.stdout and expected in got.stderr, (i, got)
                    assert got.stderr == reference.setdefault(i, got.stderr), (i, got.stderr, reference[i])
                else:
                    assert (got.returncode, got.stdout, got.stderr) == (0, expected.encode(), b""), (i, got)
            print(*flags, "passed", len(tests), "byte product cases including page guards and", len(reference), "exact traps")


if __name__ == "__main__":
    main()
