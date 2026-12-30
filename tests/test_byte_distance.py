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

fn power(x: Int) -> Int { x * x }

@inline(never)
fn squares(a: ArgView) -> Int {
  var total = 0
  for i in 1..a.size { total += power(a[i] - a[i - 1]) }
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
    assert squares(a) == (n > 0 ? n - 1 : 0)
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
  println("{pair(a, b, 0)} {swapped(a, b)} {saved(a, b)} {previous(a)} {windowed(a)} {squares(a)}")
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
    declined = {"change_bound", "contract", "unused", "shifted", "step_two", "effects", "squares"}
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
        if fn == "squares" and simd:
            # Seed doubling guards every prefix. The checked scalar tail
            # still reports overflow at the original accumulation site.
            assert re.search(r"\badd\s+rax,\s*rax.*\bjo\b.*\bpmaddwd\b.*"
                             r"\bimul\s+rax,\s*rax.*\badd\b.*\bjo\b", body, re.S), body
            assert len(re.findall(r"\bjo\b", body)) == 2, body
        if fn in applied:
            if fn in ("swapped", "previous", "windowed", "forward"):
                assert re.search(r"movdqu\s+xmm0,.*movdqu\s+xmm1,.*psadbw\s+xmm0,\s*xmm1.*"
                                 r"paddq\s+xmm2,\s*xmm0.*pshufd.*paddq.*movq\s+rax,\s*xmm0\n"
                                 r"[^\n]*\badd\s+r\w+,\s*rax\b", body, re.S), body
            else:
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
        squares = sum((x - y) ** 2 for x, y in zip(a, a[1:]))
        want = f"{total} {total} {total + size} {prev} {window} {squares}\n"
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


def run_wasm_wasi(node, wasm_path):
    script = f"""
const fs = require('fs');
const {{ WASI }} = require('wasi');
const buf = fs.readFileSync({str(wasm_path)!r});
if (!WebAssembly.validate(buf)) {{
  console.error('WebAssembly.validate failed');
  process.exit(2);
}}
const wasi = new WASI({{ version: 'preview1' }});
const mod = new WebAssembly.Module(buf);
const inst = new WebAssembly.Instance(mod, wasi.getImportObject());
const rc = wasi.start(inst);
if (rc) process.exit(rc);
"""
    return subprocess.run([node, "--no-warnings", "-e", script], capture_output=True, text=True, timeout=120)


LAST_DIFF_SOURCE = r'''module last_diff_test

use std.io (println)
use std.rt (
  addr_of, copy_bytes, heap_alloc, heap_free, heap_live_count,
  load_u8, mem_last_diff, store_u8, to_u8, to_usize, zeroed_bytes
)
use std.core (ptr_off)

@realtime
fn rt_last_diff(a: RawPtr, b: RawPtr, n: USize) unsafe -> USize {
  mem_last_diff(a, b, n)
}

fn check_large(n: USize) unsafe -> Unit {
  let raw_a = heap_alloc(n + 64usize)
  let raw_b = heap_alloc(n + 64usize)
  for i in 0usize..n + 64usize {
    let v = to_u8((i * 73usize + 19usize) % 251usize)
    store_u8(raw_a, i, v)
    store_u8(raw_b, i, v)
  }
  // Test multiple unaligned offset pairs on large buffers (e.g. 4096, 8640 HiDPI 2160px row).
  let a_offs = [0usize, 1usize, 7usize, 15usize, 17usize, 31usize]
  let b_offs = [0usize, 3usize, 11usize, 16usize, 29usize, 33usize]
  for oi in 0usize..6usize {
    let ao = a_offs[oi]
    let bo = b_offs[oi]
    let pa = ptr_off(raw_a, ao)
    let pb = ptr_off(raw_b, bo)
    // Sentinel mismatches right before and after [0..n) must not affect mem_last_diff.
    if ao > 0usize { store_u8(raw_a, ao - 1usize, load_u8(raw_b, bo) ^ 0xffu8) }
    store_u8(raw_a, ao + n, load_u8(raw_b, bo + n) ^ 0xffu8)
    for i in 0usize..n {
      let v = to_u8((i * 131usize + oi * 17usize + 5usize) % 256usize)
      store_u8(pa, i, v)
      store_u8(pb, i, v)
    }
    assert mem_last_diff(pa, pb, n) == n
    assert rt_last_diff(pa, pb, n) == n
    let positions = [
      0usize, 1usize, 2usize, 3usize, 4usize, 7usize, 8usize, 15usize, 16usize, 17usize,
      31usize, 32usize, 33usize, 63usize, 64usize, 65usize,
      n / 2usize - 1usize, n / 2usize, n / 2usize + 1usize,
      n - 65usize, n - 64usize, n - 63usize, n - 33usize, n - 32usize, n - 31usize,
      n - 17usize, n - 16usize, n - 15usize, n - 9usize, n - 8usize, n - 7usize,
      n - 4usize, n - 3usize, n - 2usize, n - 1usize
    ]
    for pi in 0usize..positions.len() {
      let pos = positions[pi]
      let orig = load_u8(pb, pos)
      // Flip both low bit (0x01) and high bit (0x80) cases.
      let mask = if pi % 2usize == 0usize { 0x01u8 } else { 0x80u8 }
      store_u8(pb, pos, orig ^ mask)
      assert mem_last_diff(pa, pb, n) == n - 1usize - pos
      // Also introduce an earlier diff at index 0 (and pos/2): must still return rightmost diff.
      if pos > 0usize {
        let orig0 = load_u8(pb, 0usize)
        let mid = pos / 2usize
        let origm = load_u8(pb, mid)
        store_u8(pb, 0usize, orig0 ^ 0xffu8)
        if mid != pos && mid != 0usize { store_u8(pb, mid, origm ^ 0x55u8) }
        assert mem_last_diff(pa, pb, n) == n - 1usize - pos
        store_u8(pb, 0usize, orig0)
        if mid != pos && mid != 0usize { store_u8(pb, mid, origm) }
      }
      store_u8(pb, pos, orig)
    }
    if ao > 0usize { store_u8(raw_a, ao - 1usize, load_u8(raw_b, bo)) }
    store_u8(raw_a, ao + n, load_u8(raw_b, bo + n))
  }
  heap_free(raw_a)
  heap_free(raw_b)
}

fn check_bytes_api() -> Unit {
  // Check clamping and slicing edge cases on Bytes.last_diff_suffix.
  let empty = Bytes.empty()
  assert empty.last_diff_suffix(empty, 0usize, 0usize, 0usize) == 0usize
  assert empty.last_diff_suffix(empty, 0usize, 0usize, 10usize) == 0usize

  var a = zeroed_bytes(200usize)
  var b = zeroed_bytes(200usize)
  for i in 0usize..200usize {
    a[i] = 0x42u8
    b[i] = 0x42u8
  }
  assert a.last_diff_suffix(b, 200usize, 0usize, 10usize) == 0usize
  assert a.last_diff_suffix(b, 0usize, 200usize, 10usize) == 0usize
  assert a.last_diff_suffix(b, 205usize, 0usize, 10usize) == 0usize
  assert a.last_diff_suffix(b, 0usize, 205usize, 10usize) == 0usize
  assert a.last_diff_suffix(b, 10usize, 10usize, 0usize) == 0usize
  assert a.last_diff_suffix(b, 10usize, 10usize, 9999usize) == 190usize
  assert a.last_diff_suffix(b, 50usize, 10usize, 9999usize) == 150usize
  assert a.last_diff_suffix(b, 10usize, 60usize, 9999usize) == 140usize
  // Put a mismatch at b[10 + 100] (within [10..160) when comparing a[50..200] vs b[10..160]):
  b[110usize] = 0x99u8
  assert a.last_diff_suffix(b, 50usize, 10usize, 9999usize) == 49usize
  // Put a mismatch at a[10 + 139] (last byte of clamped len 140 for a_off=10, b_off=60):
  a[149usize] = 0x77u8
  assert a.last_diff_suffix(b, 10usize, 60usize, 9999usize) == 0usize
  a[149usize] = 0x42u8
  b[110usize] = 0x42u8

  // Exhaustive lengths 0..=140 via Bytes.last_diff_suffix with unaligned offsets & surrounding noise.
  for n in 0usize..=140usize {
    let a_off = (n * 7usize + 3usize) % 33usize
    let b_off = (n * 11usize + 5usize) % 33usize
    // Put deliberate mismatches immediately outside the compared window.
    if a_off > 0usize { a[a_off - 1usize] = 0xaa_u8 }
    if b_off > 0usize { b[b_off - 1usize] = 0x55_u8 }
    a[a_off + n] = 0xde_u8
    b[b_off + n] = 0xad_u8
    for i in 0usize..n {
      let v = to_u8((i * 53usize + n * 13usize + 1usize) % 256usize)
      a[a_off + i] = v
      b[b_off + i] = v
    }
    assert a.last_diff_suffix(b, a_off, b_off, n) == n
    // Also test clamped len when buffer ends right after a_off + n (via a short copy).
    if n > 0usize {
      for pos in 0usize..n {
        let orig = b[b_off + pos]
        b[b_off + pos] = orig ^ 0x81u8
        assert a.last_diff_suffix(b, a_off, b_off, n) == n - 1usize - pos
        // Earlier diff must not shadow rightmost diff.
        if pos > 0usize {
          let orig0 = b[b_off]
          b[b_off] = orig0 ^ 0x40u8
          assert a.last_diff_suffix(b, a_off, b_off, n) == n - 1usize - pos
          b[b_off] = orig0
        }
        b[b_off + pos] = orig
      }
    }
  }

  // Large HiDPI 2160px row (8640 bytes) through safe Bytes.last_diff_suffix API.
  var row_a = zeroed_bytes(8640usize)
  var row_b = zeroed_bytes(8640usize)
  for i in 0usize..8640usize {
    let v = to_u8((i * 29usize + 7usize) % 256usize)
    row_a[i] = v
    row_b[i] = v
  }
  assert row_a.last_diff_suffix(row_b, 0usize, 0usize, 8640usize) == 8640usize
  assert row_a.last_diff_suffix(row_b, 0usize, 0usize, 99999usize) == 8640usize
  row_b[0usize] = row_b[0usize] ^ 1u8
  assert row_a.last_diff_suffix(row_b, 0usize, 0usize, 8640usize) == 8639usize
  row_b[4320usize] = row_b[4320usize] ^ 0x80u8
  assert row_a.last_diff_suffix(row_b, 0usize, 0usize, 8640usize) == 4319usize
  row_b[8575usize] = row_b[8575usize] ^ 0x10u8
  assert row_a.last_diff_suffix(row_b, 0usize, 0usize, 8640usize) == 64usize
  row_b[8639usize] = row_b[8639usize] ^ 0x01u8
  assert row_a.last_diff_suffix(row_b, 0usize, 0usize, 8640usize) == 0usize
  // Slice excluding the last differing byte sees 8575 as rightmost diff within [0..8639).
  assert row_a.last_diff_suffix(row_b, 0usize, 0usize, 8639usize) == 63usize
}

fn check_exhaustive_raw() unsafe -> Unit {
  let cap = 220usize
  let raw_a = heap_alloc(cap)
  let raw_b = heap_alloc(cap)
  for n in 0usize..=140usize {
    let ao = n % 33usize
    let bo = (32usize - (n % 33usize)) % 33usize
    let pa = ptr_off(raw_a, ao)
    let pb = ptr_off(raw_b, bo)
    for i in 0usize..n {
      let v = to_u8((i * 19usize + n * 3usize) % 256usize)
      store_u8(pa, i, v)
      store_u8(pb, i, v)
    }
    assert mem_last_diff(pa, pb, n) == n
    for pos in 0usize..n {
      let orig = load_u8(pb, pos)
      store_u8(pb, pos, orig ^ 0xffu8)
      assert mem_last_diff(pa, pb, n) == n - 1usize - pos
      if pos > 0usize {
        let orig0 = load_u8(pb, 0usize)
        store_u8(pb, 0usize, orig0 ^ 0x01u8)
        assert mem_last_diff(pa, pb, n) == n - 1usize - pos
        store_u8(pb, 0usize, orig0)
      }
      store_u8(pb, pos, orig)
    }
  }
  heap_free(raw_a)
  heap_free(raw_b)
}

fn run_all() io -> Unit {
  unsafe {
    check_exhaustive_raw()
    check_large(4096usize)
    check_large(8640usize)
  }
  check_bytes_api()
  println("LAST_DIFF_OK")
}

fn main() io -> Unit {
  let h0 = heap_live_count()
  run_all()
  assert heap_live_count() == h0
}
'''


LAST_DIFF_GUARD_TEMPLATE = r'''module last_diff_guard

use std.io (println)
use std.rt (load_u8, mem_last_diff, ptr_from_int, store_u8, syscall, to_u8, to_usize)

const SYS_MMAP: Int = __SYS_MMAP__
const SYS_MPROTECT: Int = __SYS_MPROTECT__
const SYS_MUNMAP: Int = __SYS_MUNMAP__

fn check_pair(pa: RawPtr, pb: RawPtr, n: USize) unsafe -> Unit {
  for i in 0usize..n {
    let v = to_u8((i * 97usize + n * 13usize + 3usize) % 256usize)
    store_u8(pa, i, v)
    store_u8(pb, i, v)
  }
  assert mem_last_diff(pa, pb, n) == n
  if n == 0usize { return }
  // Always test start, end, and every boundary around 1/4/8/16/32/64 bytes.
  if n <= 140usize {
    for pos in 0usize..n {
      let orig = load_u8(pb, pos)
      store_u8(pb, pos, orig ^ 0x80u8)
      assert mem_last_diff(pa, pb, n) == n - 1usize - pos
      if pos > 0usize {
        let orig0 = load_u8(pb, 0usize)
        store_u8(pb, 0usize, orig0 ^ 0x01u8)
        assert mem_last_diff(pa, pb, n) == n - 1usize - pos
        store_u8(pb, 0usize, orig0)
      }
      store_u8(pb, pos, orig)
    }
  } else {
    let probes = [
      0usize, 1usize, 3usize, 4usize, 7usize, 8usize, 15usize, 16usize, 17usize,
      31usize, 32usize, 33usize, 63usize, 64usize, 65usize,
      n / 2usize, n - 65usize, n - 64usize, n - 63usize, n - 33usize, n - 32usize,
      n - 31usize, n - 17usize, n - 16usize, n - 15usize, n - 8usize, n - 4usize,
      n - 2usize, n - 1usize
    ]
    for pi in 0usize..probes.len() {
      let pos = probes[pi]
      let orig = load_u8(pb, pos)
      store_u8(pb, pos, orig ^ 0xffu8)
      assert mem_last_diff(pa, pb, n) == n - 1usize - pos
      store_u8(pb, pos, orig)
    }
  }
}

fn main() io -> Unit {
  unsafe {
    // 9-page layout (36864 bytes):
    //   page 0:    PROT_NONE (guard immediately BEFORE A)
    //   pages 1-3: RW 12288B (buffer A)
    //   page 4:    PROT_NONE (guard immediately AFTER A and BEFORE B)
    //   pages 5-7: RW 12288B (buffer B)
    //   page 8:    PROT_NONE (guard immediately AFTER B)
    let total = 36864
    let area = syscall(SYS_MMAP, 0, total, 3, 34, -1, 0)
    assert area > 0
    assert syscall(SYS_MPROTECT, area, 4096, 0, 0, 0, 0) == 0
    assert syscall(SYS_MPROTECT, area + 16384, 4096, 0, 0, 0, 0) == 0
    assert syscall(SYS_MPROTECT, area + 32768, 4096, 0, 0, 0, 0) == 0

    let guard_a = ptr_from_int(to_usize(area))
    let guard_b = ptr_from_int(to_usize(area + 16384))
    // Zero-length call pointing straight at PROT_NONE pages must not touch memory.
    assert mem_last_diff(guard_a, guard_b, 0usize) == 0usize

    let a_start = area + 4096
    let a_end = area + 16384
    let b_start = area + 20480
    let b_end = area + 32768

    // Test every length 0..=140 plus 256, 512, 4096, 8640 at ALL four guard-edge placements:
    //   (start, start), (end, end), (start, end), (end, start).
    for n in 0usize..=140usize {
      let pa_lo = ptr_from_int(to_usize(a_start))
      let pa_hi = ptr_from_int(to_usize(a_end) - n)
      let pb_lo = ptr_from_int(to_usize(b_start))
      let pb_hi = ptr_from_int(to_usize(b_end) - n)
      check_pair(pa_lo, pb_lo, n)
      check_pair(pa_hi, pb_hi, n)
      check_pair(pa_lo, pb_hi, n)
      check_pair(pa_hi, pb_lo, n)
    }
    let big = [256usize, 512usize, 4096usize, 8640usize]
    for bi in 0usize..big.len() {
      let n = big[bi]
      let pa_lo = ptr_from_int(to_usize(a_start))
      let pa_hi = ptr_from_int(to_usize(a_end) - n)
      let pb_lo = ptr_from_int(to_usize(b_start))
      let pb_hi = ptr_from_int(to_usize(b_end) - n)
      check_pair(pa_lo, pb_lo, n)
      check_pair(pa_hi, pb_hi, n)
      check_pair(pa_lo, pb_hi, n)
      check_pair(pa_hi, pb_lo, n)
    }

    // Exact full-page (4096B) buffers flanked by PROT_NONE on BOTH sides simultaneously!
    let area2 = syscall(SYS_MMAP, 0, 20480, 3, 34, -1, 0)
    assert area2 > 0
    assert syscall(SYS_MPROTECT, area2, 4096, 0, 0, 0, 0) == 0
    assert syscall(SYS_MPROTECT, area2 + 8192, 4096, 0, 0, 0, 0) == 0
    assert syscall(SYS_MPROTECT, area2 + 16384, 4096, 0, 0, 0, 0) == 0
    check_pair(ptr_from_int(to_usize(area2 + 4096)), ptr_from_int(to_usize(area2 + 12288)), 4096usize)

    assert syscall(SYS_MUNMAP, area2, 20480, 0, 0, 0, 0) == 0
    assert syscall(SYS_MUNMAP, area, total, 0, 0, 0, 0) == 0
  }
  println("LAST_DIFF_GUARD_OK")
}
'''


def test_last_diff(cc):
    with tempfile.TemporaryDirectory(prefix="sweat-last-diff-") as td:
        td = Path(td)
        src = td / "last_diff.swt"
        src.write_text(LAST_DIFF_SOURCE)

        # 1. x86-64 default (AVX2/SSE2) and --no-simd, plus debug/--no-opt.
        dump = shutil.which("objdump") or shutil.which("llvm-objdump")
        for label, flags in (
            ("x86-64 --no-opt", ("--no-opt",)),
            ("x86-64 --release --strip", ("--release", "--strip")),
            ("x86-64 --release --strip --no-simd", ("--release", "--strip", "--no-simd")),
        ):
            exe = td / f"last_diff_{label.replace(' ', '_').replace('-', '_')}"
            r = subprocess.run([cc, "build", src, "--no-cache", *flags, "-o", exe],
                               capture_output=True, text=True, timeout=90)
            assert r.returncode == 0, (label, r.stdout, r.stderr[-2000:])
            run_r = subprocess.run([exe], capture_output=True, text=True, timeout=60)
            assert run_r.returncode == 0 and "LAST_DIFF_OK" in run_r.stdout, (label, run_r.returncode, run_r.stdout, run_r.stderr)
            if dump and "--release" in flags:
                asm = subprocess.check_output([dump, "-d", "-Mintel", exe], text=True)
                if "--no-simd" in flags:
                    assert not any(reg in asm for reg in ("xmm", "ymm", "zmm")), (label, "unexpected SIMD reg in --no-simd")
                else:
                    assert "vpcmpeqb" in asm and "vzeroupper" in asm and "pcmpeqb" in asm, (label, "expected AVX2/SSE2 instructions")
            print(f"last_diff {label}: PASS")

        # 2. x86-64 guard-page tests (PROT_NONE immediately before start AND immediately after end).
        guard_x64_src = td / "last_diff_guard_x64.swt"
        guard_x64_src.write_text(
            LAST_DIFF_GUARD_TEMPLATE
            .replace("__SYS_MMAP__", "9")
            .replace("__SYS_MPROTECT__", "10")
            .replace("__SYS_MUNMAP__", "11")
        )
        for label, flags in (
            ("x86-64 guard default", ("--release", "--strip")),
            ("x86-64 guard --no-simd", ("--release", "--strip", "--no-simd")),
        ):
            exe = td / f"guard_{label.replace(' ', '_').replace('-', '_')}"
            r = subprocess.run([cc, "build", guard_x64_src, "--no-cache", *flags, "-o", exe],
                               capture_output=True, text=True, timeout=90)
            assert r.returncode == 0, (label, r.stdout, r.stderr[-2000:])
            run_r = subprocess.run([exe], capture_output=True, text=True, timeout=60)
            assert run_r.returncode == 0 and "LAST_DIFF_GUARD_OK" in run_r.stdout, (label, run_r.returncode, run_r.stdout, run_r.stderr)
            print(f"last_diff {label}: PASS")

        # 3. AArch64 (NEON 64B/16B + scalar --no-simd + guard pages) via QEMU if available.
        qemu = shutil.which("qemu-aarch64") or shutil.which("qemu-aarch64-static")
        if qemu:
            guard_a64_src = td / "last_diff_guard_a64.swt"
            guard_a64_src.write_text(
                LAST_DIFF_GUARD_TEMPLATE
                .replace("__SYS_MMAP__", "222")
                .replace("__SYS_MPROTECT__", "226")
                .replace("__SYS_MUNMAP__", "215")
            )
            for label, target_src, flags, needle in (
                ("aarch64 NEON", src, ("--target", "aarch64-linux", "--release"), "LAST_DIFF_OK"),
                ("aarch64 --no-simd", src, ("--target", "aarch64-linux", "--release", "--no-simd"), "LAST_DIFF_OK"),
                ("aarch64 guard NEON", guard_a64_src, ("--target", "aarch64-linux", "--release"), "LAST_DIFF_GUARD_OK"),
                ("aarch64 guard --no-simd", guard_a64_src, ("--target", "aarch64-linux", "--release", "--no-simd"), "LAST_DIFF_GUARD_OK"),
            ):
                exe = td / f"a64_{label.replace(' ', '_').replace('-', '_')}"
                r = subprocess.run([cc, "build", target_src, "--no-cache", *flags, "-o", exe],
                                   capture_output=True, text=True, timeout=90)
                assert r.returncode == 0, (label, r.stdout, r.stderr[-2000:])
                run_r = subprocess.run([qemu, exe], capture_output=True, text=True, timeout=120)
                assert run_r.returncode == 0 and needle in run_r.stdout, (label, run_r.returncode, run_r.stdout, run_r.stderr)
                print(f"last_diff {label}: PASS")
        else:
            print("last_diff aarch64: SKIP (qemu-aarch64 not installed)")

        # 4. WASM32 (SIMD128 + scalar --no-simd) via node if available.
        node = shutil.which("node")
        if node:
            for label, flags, want_simd in (
                ("wasm32 SIMD128", ("--target", "wasm32", "--release"), True),
                ("wasm32 --no-simd", ("--target", "wasm32", "--release", "--no-simd"), False),
            ):
                wasm_out = td / f"w_{label.replace(' ', '_').replace('-', '_')}.wasm"
                r = subprocess.run([cc, "build", src, "--no-cache", *flags, "-o", wasm_out],
                                   capture_output=True, text=True, timeout=90)
                assert r.returncode == 0, (label, r.stdout, r.stderr[-2000:])
                raw = wasm_out.read_bytes()
                if want_simd:
                    assert 0xfd in raw, (label, "expected SIMD128 0xfd prefix in wasm")
                run_r = run_wasm_wasi(node, wasm_out)
                assert run_r.returncode == 0 and "LAST_DIFF_OK" in run_r.stdout, (label, run_r.returncode, run_r.stdout, run_r.stderr)
                print(f"last_diff {label}: PASS")
        else:
            print("last_diff wasm32: SKIP (node not installed)")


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
    test_last_diff(cc)


if __name__ == "__main__":
    main()
