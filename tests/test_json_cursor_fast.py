#!/usr/bin/env python3
"""Focused regression checks for std.json.JsonCursor fast paths.

Exercises unescaped/escaped string boundaries, object key/field matching,
integer scanning, array counting, invalid input rejection, and state bits at
depth >= 64. Runs on x86-64 and AArch64 under QEMU.
"""
import argparse
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
QEMU = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")

SRC = r'''@forbid(unsafe)
module json_cursor_fast_test

use std.io (println)
use std.json (JsonCursor)
use std.rt (to_u8, to_usize)

fn push_rep(inout b: Bytes, c: U8, n: USize) {
  for _ in 0usize..n { b.push(c) }
}

fn plain_json_string(n: USize) -> String {
  var b = Bytes.with_capacity(n + 2usize)
  b.push(34u8)
  push_rep(inout b, 97u8, n)
  b.push(34u8)
  String.from_bytes(b)
}

fn quoted_seq(prefix: USize, ref seq: Bytes, suffix: USize) -> String {
  var b = Bytes.with_capacity(prefix + seq.len() + suffix + 2usize)
  b.push(34u8)
  push_rep(inout b, 97u8, prefix)
  for i in 0usize..seq.len() { b.push(seq[i]) }
  push_rep(inout b, 98u8, suffix)
  b.push(34u8)
  String.from_bytes(b)
}

fn seq1(a: U8) -> Bytes {
  var b = Bytes.with_capacity(1usize)
  b.push(a)
  b
}

fn seq2(a: U8, c: U8) -> Bytes {
  var b = Bytes.with_capacity(2usize)
  b.push(a); b.push(c)
  b
}

fn seq4(a: U8, b1: U8, c: U8, d: U8) -> Bytes {
  var b = Bytes.with_capacity(4usize)
  b.push(a); b.push(b1); b.push(c); b.push(d)
  b
}

fn rep_string(c: U8, n: USize) -> String {
  var x = Bytes.with_capacity(n)
  push_rep(inout x, c, n)
  String.from_bytes(x)
}

fn cycle_key(n: USize) -> String {
  var k = Bytes.with_capacity(n)
  for i in 0usize..n { k.push(to_u8(97usize + to_usize(i % 26usize))) }
  String.from_bytes(k)
}

fn expect_skip_err(src: String) {
  var c = JsonCursor.new(src)
  assert c.skip_value().is_err()
}

fn expect_string_err(src: String) {
  var c1 = JsonCursor.new(src)
  assert c1.read_string().is_err()
  var c2 = JsonCursor.new(src)
  assert c2.read_string_len().is_err()
  var c3 = JsonCursor.new(src)
  assert c3.skip_value().is_err()
  var c4 = JsonCursor.new(src)
  assert c4.read_string_view().is_err()
}

fn expect_int_err(src: String) {
  var c = JsonCursor.new(src)
  assert c.read_int().is_err()
}

fn check_plain_strings() fails String -> Unit {
  for n in 0usize..22usize {
    let raw = plain_json_string(n)
    let want = rep_string(97u8, n)
    var c1 = JsonCursor.new(raw)
    assert c1.read_string_len()? == n
    c1.expect_eof()?
    var c2 = JsonCursor.new(raw)
    assert c2.read_string()? == want
    var c3 = JsonCursor.new(raw)
    let sv = c3.read_string_view()?
    assert sv.len() == n && sv.to_string() == want
    var c4 = JsonCursor.new(raw)
    c4.skip_value()?
    c4.expect_eof()?
    var c5 = JsonCursor.new("[" + raw + "]")
    assert c5.count_array()? == 1usize
    c5.expect_eof()?
  }
  // Escaped and non-ASCII strings at the 8-byte fast-path boundary.
  let offs: [USize; 7] = [0usize, 1usize, 3usize, 6usize, 7usize, 8usize, 15usize]
  for i in 0usize..7usize {
    let off = offs[i]
    let esc = quoted_seq(off, seq2(92u8, 120u8), 9usize)
    expect_skip_err(esc)
    let esc_ok = quoted_seq(off, seq2(92u8, 110u8), 9usize)
    let expected_esc = rep_string(97u8, off) + "\n" + rep_string(98u8, 9usize)
    var ce = JsonCursor.new(esc_ok)
    assert ce.read_string()? == expected_esc
    var cel = JsonCursor.new(esc_ok)
    assert cel.read_string_len()? == expected_esc.len()
    let uni = seq2(0xc3u8, 0xa9u8) // e-acute
    let uni_ok = quoted_seq(off, uni, 9usize)
    var cu = JsonCursor.new(uni_ok)
    let su = cu.read_string()?
    assert su.len() == off + 2usize + 9usize
    assert su.byte_at(off) == 0xc3u8 && su.byte_at(off + 1usize) == 0xa9u8
    var cul = JsonCursor.new(uni_ok)
    assert cul.read_string_len()? == off + 2usize + 9usize
  }
  // Unterminated strings of every short length.
  for n in 0usize..12usize {
    var b = Bytes.with_capacity(n + 1usize)
    b.push(34u8)
    push_rep(inout b, 97u8, n)
    expect_string_err(String.from_bytes(b))
  }
  // Unescaped control bytes and invalid UTF-8 at boundary offsets.
  var bad_seqs: List[Bytes] = List.empty()
  bad_seqs.push(seq1(0u8))
  bad_seqs.push(seq1(31u8))
  bad_seqs.push(seq1(0x80u8))
  bad_seqs.push(seq2(0xc0u8, 0x80u8))
  bad_seqs.push(seq4(0xf4u8, 0x90u8, 0x80u8, 0x80u8))
  for si in 0usize..bad_seqs.len() {
    for oi in 0usize..7usize {
      expect_string_err(quoted_seq(offs[oi], bad_seqs[si], 9usize))
    }
  }
  // Invalid escapes/surrogates remain rejected.
  expect_string_err("\"\\x20\"")
  expect_string_err("\"\\uD800\"")
  expect_string_err("\"\\uDC00\"")
  expect_string_err("\"\\uD800\\u0041\"")
  expect_string_err("\"\\u12G4\"")
  expect_string_err("\"abc\\")
}

fn check_fields() fails String -> Unit {
  // Keys of lengths 0..17, including boundaries around 8 and 64.
  for n in 0usize..18usize {
    var b = Bytes.with_capacity(n + 8usize)
    b.push(123u8); b.push(34u8)
    for i in 0usize..n { b.push(to_u8(97usize + to_usize(i % 26usize))) }
    b.extend("\":1}")
    let src = String.from_bytes(b)
    let key = cycle_key(n)
    var c = JsonCursor.new(src)
    c.enter_object()?
    assert c.next_field()?
    assert c.field_eq(key)
    assert !c.field_eq("different")
    assert c.field_name() == key
    assert c.field_view().to_string() == key
    assert c.read_int()? == 1
    assert !c.next_field()?
    c.expect_eof()?
  }
  // Escaped and non-ASCII keys, and keys longer than the 64-byte block scan.
  var long_key = Bytes.with_capacity(80usize)
  for i in 0usize..80usize { long_key.push(to_u8(65usize + to_usize(i % 26usize))) }
  var kb = Bytes.with_capacity(160usize)
  kb.extend("{\"a\\u0062\":1,\"")
  for i in 0usize..80usize { kb.push(long_key[i]) }
  kb.extend("\":2,\"")
  kb.push(0xc3u8); kb.push(0xa9u8)
  kb.extend("\":3}")
  var c = JsonCursor.new(String.from_bytes(kb))
  c.enter_object()?
  assert c.next_field()? && c.field_eq("ab") && c.field_name() == "ab" && c.read_int()? == 1
  assert c.next_field()? && c.field_name().len() == 80usize && c.field_eq(String.from_bytes(long_key)) && c.read_int()? == 2
  assert c.next_field()? && c.field_eq("é") && c.read_int()? == 3
  assert !c.next_field()?
  c.expect_eof()?
  // Malformed keys/controls.
  var bad = JsonCursor.new("{\"bad\n\":1}")
  bad.enter_object()?
  assert bad.next_field().is_err()
  var bad2 = JsonCursor.new("{\"unterminated:1}")
  bad2.enter_object()?
  assert bad2.next_field().is_err()
  var bad3 = JsonCursor.new("{\"a\\x\":1}")
  bad3.enter_object()?
  assert bad3.next_field().is_err()
}

fn check_numbers() fails String -> Unit {
  let vals: [Int; 10] = [0, 1, 9, 10, 99, 100, 999999, 1000000, 9999999, 1048575]
  for i in 0usize..10usize {
    let v = vals[i]
    let s = String.from_int(v)
    var c = JsonCursor.new(s)
    assert c.read_int()? == v
    c.expect_eof()?
    var ca = JsonCursor.new("[" + s + "]")
    ca.enter_array()?
    assert ca.next_element()?
    assert ca.read_int()? == v
    assert !ca.next_element()?
    ca.expect_eof()?
  }
  var c8 = JsonCursor.new("12345678")
  assert c8.read_int()? == 12345678
  var c18 = JsonCursor.new("9223372036854775807")
  assert c18.read_int()? == Int.max
  var cmin = JsonCursor.new("-9223372036854775808")
  assert cmin.read_int()? == Int.min
  expect_int_err("9223372036854775808")
  expect_int_err("18446744073709551616")
  expect_int_err("01")
  expect_int_err("-01")
  expect_int_err("1.")
  expect_int_err("1e2")
  expect_int_err("1E2")
  expect_int_err("+1")
  expect_int_err("-")
  expect_int_err(".5")
  // Delimiters accepted/rejected as before.
  var cd = JsonCursor.new("[12345,6]")
  cd.enter_array()?
  assert cd.next_element()? && cd.read_int()? == 12345
  assert cd.next_element()? && cd.read_int()? == 6
  assert !cd.next_element()?
  cd.expect_eof()?
  var ce = JsonCursor.new(" 42 \n")
  assert ce.read_int()? == 42
  ce.expect_eof()?
}

fn check_arrays() fails String -> Unit {
  let src = "[\"a\",\"\",\"abc\\ndef\",\"0123456789abcdef\",\"é😀\",1,true,null,{\"k\":2},[3]]"
  var c = JsonCursor.new(src)
  assert c.count_array()? == 10usize
  c.expect_eof()?
  let src2 = "[\"one\",\"two\\u0021\",\"three\",\"\"]"
  var c2 = JsonCursor.new(src2)
  assert c2.count_array()? == 4usize
  c2.expect_eof()?
  expect_skip_err("[,\"]")
  expect_skip_err("[\"a\",]")
  expect_skip_err("[\"unterminated]")
  expect_skip_err("[\"bad\n\"]")
  expect_skip_err("[\"a\" \"b\"]")
  expect_skip_err("[")
  var bad_utf = quoted_seq(3usize, seq1(0x80u8), 5usize)
  expect_skip_err("[" + bad_utf + "]")
}

fn check_high_depth() fails String -> Unit {
  // 66 nested objects exercises kind/state bits at depth 64 and 65.
  var b = Bytes.with_capacity(600usize)
  for _ in 0usize..66usize { b.extend("{\"a\":") }
  b.extend("{\"k\":\"v\",\"n\":123}")
  for _ in 0usize..66usize { b.push(125u8) }
  var c = JsonCursor.new(String.from_bytes(b))
  for _ in 0usize..66usize {
    c.enter_object()?
    assert c.next_field()?
    assert c.field_eq("a")
  }
  c.enter_object()?
  assert c.next_field()? && c.field_eq("k") && c.read_string()? == "v"
  assert c.next_field()? && c.field_eq("n") && c.read_int()? == 123
  assert !c.next_field()?
  for _ in 0usize..66usize {
    assert !c.next_field()?
  }
  c.expect_eof()?
  // 66 nested arrays exercises array state bits above depth 63.
  var ab = Bytes.with_capacity(200usize)
  for _ in 0usize..66usize { ab.extend("[") }
  ab.extend("\"x\"")
  for _ in 0usize..66usize { ab.extend("]") }
  var ca = JsonCursor.new(String.from_bytes(ab))
  for _ in 0usize..66usize {
    ca.enter_array()?
    assert ca.next_element()?
  }
  assert ca.read_string()? == "x"
  for _ in 0usize..66usize {
    assert !ca.next_element()?
  }
  ca.expect_eof()?
}

fn main() io {
  check_plain_strings() else { panic("JSON_CURSOR_FAST_PLAIN_FAIL") }
  check_fields() else { panic("JSON_CURSOR_FAST_FIELDS_FAIL") }
  check_numbers() else { panic("JSON_CURSOR_FAST_NUMBERS_FAIL") }
  check_arrays() else { panic("JSON_CURSOR_FAST_ARRAYS_FAIL") }
  check_high_depth() else { panic("JSON_CURSOR_FAST_DEPTH_FAIL") }
  println("JSON_CURSOR_FAST_OK")
}
'''

def run(cmd, timeout=120):
    return subprocess.run([str(x) for x in cmd], capture_output=True, text=True, timeout=timeout)

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--compiler", type=Path, default=ROOT / "build/sweat-stage2")
    args = ap.parse_args()
    compiler = args.compiler.resolve()
    if not compiler.exists():
        print(f"ERROR: compiler not found at {compiler}", file=sys.stderr)
        return 2
    with tempfile.TemporaryDirectory(prefix="sweat-json-cursor-fast-") as td:
        work = Path(td)
        src = work / "test.swt"
        src.write_text(SRC)
        x64 = work / "test_x64"
        b = run([compiler, "build", src, "--release", "--strip", "--no-cache",
                 "--forbid-unsafe", "-o", x64, "--human"])
        if b.returncode != 0:
            print(b.stdout + b.stderr)
            return 1
        r = run([x64])
        if r.returncode != 0 or "JSON_CURSOR_FAST_OK" not in r.stdout:
            print("x86-64 FAILED:\n" + r.stdout + r.stderr)
            return 1
        print("  [PASS] x86-64 JsonCursor fast paths and malformed rejection")
        if QEMU:
            a64 = work / "test_a64"
            b = run([compiler, "build", src, "--target", "aarch64-linux", "--release",
                     "--strip", "--no-cache", "--forbid-unsafe", "-o", a64, "--human"])
            if b.returncode != 0:
                print(b.stdout + b.stderr)
                return 1
            r = run([QEMU, a64])
            if r.returncode != 0 or "JSON_CURSOR_FAST_OK" not in r.stdout:
                print("AArch64 FAILED:\n" + r.stdout + r.stderr)
                return 1
            print("  [PASS] AArch64 QEMU JsonCursor fast paths and malformed rejection")
        else:
            print("  [SKIP] qemu-aarch64-static not found")
    print("JSON_CURSOR_FAST: PASS")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
