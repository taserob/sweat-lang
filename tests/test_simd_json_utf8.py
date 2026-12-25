#!/usr/bin/env python3
"""Comprehensive correctness and benchmark suite for Track 3 SIMD stdlib boosts
in `std.core` / `std.unicode` (UTF-8 / ASCII / case) and `std.json` (parsing,
escaping, whitespace, `json_quote`, serialization).

Covers:
  1. Exhaustive RFC 3629 UTF-8 validation across lengths 0..130:
     pure ASCII, 2/3/4-byte valid boundaries, overlong encodings, UTF-16
     surrogates (U+D800..U+DFFF), > U+10FFFF, lone continuations, truncated
     tails, sub-slice range checks, mixed ASCII+Unicode, `is_ascii`,
     `utf8_char_count`, `to_lowercase`/`to_uppercase`/`to_casefold` (including
     zero-allocation ASCII no-op fast paths and Greek Final Sigma), `str_width`,
     and `grapheme_count`.
  2. Exhaustive RFC 8259 JSON parsing & serialization:
     plain strings (lengths 0..130), escaped strings with stack->heap growth
     across all single-char escapes and `\\uXXXX` + surrogate pairs, all 32
     control bytes 0x00..0x1F rejected everywhere (plain, escaped, unterminated,
     whitespace), strict UTF-8 in plain & escaped strings, duplicate-key
     rejection (including escaped equivalents), repeated-key array objects,
     depth/node/byte limits, `parse_rfc8259_strict` error codes, `value_span`/
     `value_raw`, and `json_quote` / `serialize()` roundtrips + `\\ufffd`
     replacement on invalid UTF-8.
  3. Cross-target verification:
     - x86-64 (`--release`, `--no-opt`, `--release --no-simd`)
     - AArch64 (`--target aarch64 --release` and `--no-opt`, executed via QEMU if present)
     - WASM32 (`--target wasm32 --release` and `--no-opt`, executed via Node WASI if present)
  4. `examples/hello --release --strip` size invariant (840 B x86-64 / 792 B AArch64).
  5. Optional `--bench` (with optional `--baseline-compiler`) comparing before vs after.
"""
import argparse
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from statistics import median

ROOT = Path(__file__).resolve().parents[1]
QEMU = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")
NODE = shutil.which("node")

CORRECTNESS_SRC = r'''module simd_json_utf8_test
use std.io (println)
use std.json (
  parse, parse_bounded, parse_unique_bounded, parse_unique_limited,
  parse_rfc8259_strict, JsonLimits, J_OBJ, J_ARR, J_STR, JSON_MAX_DEPTH
)
use std.rt (heap_alloc_count, heap_live_count, to_int, to_u8, to_usize)
use std.unicode (
  is_valid_utf8, is_valid_utf8_str, utf8_char_count,
  to_lowercase, to_uppercase, to_casefold, str_width, grapheme_count
)

fn make_ascii(len: USize, ch: U8) -> Bytes {
  var b = Bytes.with_capacity(len)
  for _ in 0usize..len { b.push(ch) }
  b
}

fn push_bytes(inout dst: Bytes, ref src: Bytes) {
  for i in 0usize..src.len() { dst.push(src[i]) }
}

fn make_with_seq(prefix_len: USize, ref seq: Bytes, suffix_len: USize) -> Bytes {
  var b = Bytes.with_capacity(prefix_len + seq.len() + suffix_len)
  for i in 0usize..prefix_len { b.push(to_u8(97usize + (i % 26usize))) }
  push_bytes(inout b, seq)
  for i in 0usize..suffix_len { b.push(to_u8(65usize + (i % 26usize))) }
  b
}

fn seq1(a: U8) -> Bytes {
  var b = Bytes.with_capacity(1usize)
  b.push(a)
  b
}

fn seq2(a: U8, b1: U8) -> Bytes {
  var b = Bytes.with_capacity(2usize)
  b.push(a); b.push(b1)
  b
}

fn seq3(a: U8, b1: U8, c: U8) -> Bytes {
  var b = Bytes.with_capacity(3usize)
  b.push(a); b.push(b1); b.push(c)
  b
}

fn seq4(a: U8, b1: U8, c: U8, d: U8) -> Bytes {
  var b = Bytes.with_capacity(4usize)
  b.push(a); b.push(b1); b.push(c); b.push(d)
  b
}

fn test_utf8_and_unicode() {
  // 1. Pure ASCII across all lengths 0..=130 (hits 0,1,15,16,17,31,32,33,63,64,65,128)
  for n in 0usize..131usize {
    var b = Bytes.with_capacity(n)
    for i in 0usize..n { b.push(to_u8(97usize + (i % 26usize))) }
    assert is_valid_utf8(b)
    assert b.is_valid_utf8_range(0usize, n)
    let s = String.from_bytes(b)
    assert is_valid_utf8_str(s)
    assert s.is_valid_utf8()
    assert s.is_ascii()
    assert utf8_char_count(s) == n
    assert str_width(s) == n
    assert grapheme_count(s) == n
    // Zero-alloc no-op fast path for already-lowercase ASCII
    let a0 = heap_alloc_count()
    let lo = to_lowercase(s)
    let a1 = heap_alloc_count()
    assert lo == s
    assert a1 == a0
    let up = to_uppercase(s)
    assert up.len() == n
    // Zero-alloc no-op fast path for already-uppercase ASCII
    let a2 = heap_alloc_count()
    let up2 = to_uppercase(up)
    let a3 = heap_alloc_count()
    assert up2 == up
    assert a3 == a2
    assert to_lowercase(up) == s
    assert to_casefold(up) == s
  }

  // 2. Valid boundary codepoints at offsets 0, 1, 2, 14, 15, 16, 17, 31, 32, 33, 63, 64
  var valid_seqs: List[Bytes] = List.empty()
  valid_seqs.push(seq2(0xc2u8, 0x80u8))                 // U+0080 (min 2-byte)
  valid_seqs.push(seq2(0xdfu8, 0xbfu8))                 // U+07FF (max 2-byte)
  valid_seqs.push(seq3(0xe0u8, 0xa0u8, 0x80u8))         // U+0800 (min 3-byte)
  valid_seqs.push(seq3(0xedu8, 0x9fu8, 0xbfu8))         // U+D7FF (pre-surrogate)
  valid_seqs.push(seq3(0xeeu8, 0x80u8, 0x80u8))         // U+E000 (post-surrogate)
  valid_seqs.push(seq3(0xefu8, 0xbfu8, 0xbfu8))         // U+FFFF (max 3-byte)
  valid_seqs.push(seq4(0xf0u8, 0x90u8, 0x80u8, 0x80u8)) // U+10000 (min 4-byte)
  valid_seqs.push(seq4(0xf4u8, 0x8fu8, 0xbfu8, 0xbfu8)) // U+10FFFF (max Unicode)

  let offsets: [USize; 12] = [0usize, 1usize, 2usize, 14usize, 15usize, 16usize, 17usize, 31usize, 32usize, 33usize, 63usize, 64usize]
  let suffixes: [USize; 5] = [0usize, 1usize, 15usize, 16usize, 33usize]

  for si in 0usize..valid_seqs.len() {
    for oi in 0usize..12usize {
      let off = offsets[oi]
      for xi in 0usize..5usize {
        let suf = suffixes[xi]
        let buf = make_with_seq(off, valid_seqs[si], suf)
        assert is_valid_utf8(buf)
        let s = String.from_bytes(buf)
        assert is_valid_utf8_str(s)
        assert !s.is_ascii()
        assert utf8_char_count(s) == off + 1usize + suf
        // Cutting mid-rune MUST be rejected by is_valid_utf8_range!
        assert !buf.is_valid_utf8_range(0usize, off + 1usize)
        assert !buf.is_valid_utf8_range(off + 1usize, buf.len() - (off + 1usize))
        assert buf.is_valid_utf8_range(off, valid_seqs[si].len())
      }
    }
  }

  // 3. Exhaustive invalid UTF-8 sequences at every SIMD boundary offset
  var bad_seqs: List[Bytes] = List.empty()
  // Lone continuation bytes
  bad_seqs.push(seq1(0x80u8))
  bad_seqs.push(seq1(0xbfu8))
  // Overlong 2-byte
  bad_seqs.push(seq2(0xc0u8, 0x80u8))
  bad_seqs.push(seq2(0xc0u8, 0xafu8))
  bad_seqs.push(seq2(0xc1u8, 0xbfu8))
  // Overlong 3-byte
  bad_seqs.push(seq3(0xe0u8, 0x80u8, 0x80u8))
  bad_seqs.push(seq3(0xe0u8, 0x9fu8, 0xbfu8))
  // UTF-16 surrogates U+D800..U+DFFF
  bad_seqs.push(seq3(0xedu8, 0xa0u8, 0x80u8)) // U+D800
  bad_seqs.push(seq3(0xedu8, 0xadu8, 0xbfu8)) // U+DB7F
  bad_seqs.push(seq3(0xedu8, 0xafu8, 0xbfu8)) // U+DBFF
  bad_seqs.push(seq3(0xedu8, 0xb0u8, 0x80u8)) // U+DC00
  bad_seqs.push(seq3(0xedu8, 0xbfu8, 0xbfu8)) // U+DFFF
  // Overlong 4-byte
  bad_seqs.push(seq4(0xf0u8, 0x80u8, 0x80u8, 0x80u8))
  bad_seqs.push(seq4(0xf0u8, 0x8fu8, 0xbfu8, 0xbfu8))
  // Beyond U+10FFFF
  bad_seqs.push(seq4(0xf4u8, 0x90u8, 0x80u8, 0x80u8))
  bad_seqs.push(seq4(0xf5u8, 0x80u8, 0x80u8, 0x80u8))
  bad_seqs.push(seq1(0xf8u8))
  bad_seqs.push(seq1(0xfeu8))
  bad_seqs.push(seq1(0xffu8))
  // Truncated multi-byte sequences followed by ASCII (or EOF)
  bad_seqs.push(seq1(0xc2u8))
  bad_seqs.push(seq2(0xe2u8, 0x82u8))
  bad_seqs.push(seq2(0xf0u8, 0x90u8))
  bad_seqs.push(seq3(0xf0u8, 0x90u8, 0x80u8))
  bad_seqs.push(seq3(0xf4u8, 0x8fu8, 0xbfu8))

  for bi in 0usize..bad_seqs.len() {
    for oi in 0usize..12usize {
      let off = offsets[oi]
      // At end of buffer (truncated tail check!)
      let tail_buf = make_with_seq(off, bad_seqs[bi], 0usize)
      assert !is_valid_utf8(tail_buf)
      assert !String.from_bytes(tail_buf).is_valid_utf8()
      // Followed by ASCII (mid-buffer invalid sequence!)
      let mid_buf = make_with_seq(off, bad_seqs[bi], 20usize)
      assert !is_valid_utf8(mid_buf)
      assert !String.from_bytes(mid_buf).is_valid_utf8()
    }
  }

  // 4. Mixed ASCII + Unicode case mapping & Greek Final Sigma
  assert to_lowercase("ΣΣ ΑΣ\u{301} ΣΑ") == "σς ας\u{301} σα"
  assert to_uppercase("straße") == "STRASSE"
  assert to_lowercase("HELLO_WORLD_0123456789_ABCDEFGHIJKLMNOPQRSTUVWXYZ") == "hello_world_0123456789_abcdefghijklmnopqrstuvwxyz"
  assert to_uppercase("hello_world_0123456789_abcdefghijklmnopqrstuvwxyz") == "HELLO_WORLD_0123456789_ABCDEFGHIJKLMNOPQRSTUVWXYZ"
  // Alternating single ASCII + multibyte
  let alt = "aébéçédéeéfégehéiéjékélé"
  assert is_valid_utf8_str(alt)
  assert !alt.is_ascii()
  assert utf8_char_count(alt) == 24usize
}

fn json_must_fail(raw: String) {
  match parse(raw) {
    .ok(_) { panic("expected JSON parse failure") }
    .err(_) {}
  }
}

fn wrap_json_str(ref inner: Bytes) -> String {
  var b = Bytes.with_capacity(inner.len() + 2usize)
  b.push(34u8)
  push_bytes(inout b, inner)
  b.push(34u8)
  String.from_bytes(b)
}

fn test_json() {
  // 1. Plain strings of every length 0..=130 + json_quote & serialize roundtrip
  for n in 0usize..131usize {
    var raw = Bytes.with_capacity(n)
    for i in 0usize..n { raw.push(to_u8(48usize + (i % 74usize))) }
    // Replace any accidental '"' (34) or '\\' (92) with 'x'
    for i in 0usize..n {
      if raw[i] == 34u8 || raw[i] == 92u8 { raw[i] = 120u8 }
    }
    let s = String.from_bytes(raw)
    let quoted = s.json_quote()
    assert quoted == wrap_json_str(raw)
    let doc = parse(quoted) else panic("plain parse")
    assert doc.as_str(doc.root).unwrap_or("") == s
    assert doc.serialize() == quoted
  }

  // 2. Escaped strings with clean segments of varying lengths around escapes
  let seg_lens: [USize; 10] = [0usize, 1usize, 7usize, 8usize, 15usize, 16usize, 24usize, 31usize, 32usize, 70usize]
  for i in 0usize..10usize {
    let pre = String.from_bytes(make_ascii(seg_lens[i], 97u8))
    let mid = String.from_bytes(make_ascii(seg_lens[9usize - i], 98u8))
    let suf = String.from_bytes(make_ascii(seg_lens[i], 99u8))
    let expected = pre + "\n\"\\\t\r\u{8}\u{c}/" + mid + "🚀é世\0" + suf
    let quoted = expected.json_quote()
    let doc = parse(quoted) else panic("escaped roundtrip")
    assert doc.as_str(doc.root).unwrap_or("") == expected
    assert doc.serialize() == quoted
  }

  // 3. Explicit \\uXXXX and surrogate pair decoding
  let u_doc = parse("\"\\u0000\\u001f\\u0041\\u007f\\u0080\\u07ff\\u0800\\u4e16\\uD83D\\uDE80\\uD800\\uDC00\\uDBFF\\uDFFF\"") else panic("unicode escapes")
  let u_s = u_doc.as_str(u_doc.root).unwrap_or("")
  assert u_s.len() == 26usize
  assert u_s.byte_at(0usize) == 0u8
  assert u_s.byte_at(1usize) == 31u8
  assert u_s.byte_at(2usize) == 65u8
  assert u_s.byte_at(3usize) == 127u8
  assert is_valid_utf8_str(u_s)
  assert utf8_char_count(u_s) == 11usize

  // Invalid escapes & surrogates MUST fail
  json_must_fail("\"\\a\"")
  json_must_fail("\"\\x20\"")
  json_must_fail("\"\\u123\"")
  json_must_fail("\"\\u123G\"")
  json_must_fail("\"abc\\")
  json_must_fail("\"\\uD800\"")
  json_must_fail("\"\\uD800\\u0041\"")
  json_must_fail("\"\\uDC00\"")
  json_must_fail("\"\\uDC00\\uD800\"")
  json_must_fail("\"unterminated")
  json_must_fail("\"0123456789012345678901234567890123456789")

  // 4. ALL 32 control bytes 0x00..=0x1F rejected in plain, escaped, unterminated & whitespace
  let ctrl_offs: [USize; 6] = [0usize, 5usize, 15usize, 16usize, 24usize, 40usize]
  for c in 0u8..32u8 {
    let cs = seq1(c)
    for oi in 0usize..6usize {
      let off = ctrl_offs[oi]
      // Plain string with unescaped control byte
      let pbuf = make_with_seq(off, cs, 10usize)
      json_must_fail(wrap_json_str(pbuf))
      // Unterminated string with control byte
      var ubuf = Bytes.with_capacity(pbuf.len() + 1usize)
      ubuf.push(34u8)
      push_bytes(inout ubuf, pbuf)
      json_must_fail(String.from_bytes(ubuf))
      // After an escape in an escaped string
      var ebuf = Bytes.with_capacity(pbuf.len() + 4usize)
      ebuf.push(34u8); ebuf.push(92u8); ebuf.push(110u8)
      push_bytes(inout ebuf, pbuf)
      ebuf.push(34u8)
      json_must_fail(String.from_bytes(ebuf))
    }
    // Control byte as JSON whitespace outside strings (only 9, 10, 13 valid!)
    if c != 9u8 && c != 10u8 && c != 13u8 {
      var ws = Bytes.with_capacity(16usize)
      ws.push(10u8)
      for _ in 0..8 { ws.push(32u8) }
      ws.push(c)
      ws.push(49u8)
      json_must_fail(String.from_bytes(ws))
    }
  }

  // 5. Strict UTF-8 inside plain and escaped JSON strings
  var bad_utf8: List[Bytes] = List.empty()
  bad_utf8.push(seq1(0x80u8))
  bad_utf8.push(seq2(0xc0u8, 0x80u8))
  bad_utf8.push(seq3(0xedu8, 0xa0u8, 0x80u8))
  bad_utf8.push(seq4(0xf4u8, 0x90u8, 0x80u8, 0x80u8))
  bad_utf8.push(seq2(0xe2u8, 0x82u8))
  for bi in 0usize..bad_utf8.len() {
    for oi in 0usize..6usize {
      let off = ctrl_offs[oi]
      let pbuf = make_with_seq(off, bad_utf8[bi], 20usize)
      json_must_fail(wrap_json_str(pbuf))
      // Before escape
      var e1 = Bytes.with_capacity(pbuf.len() + 4usize)
      e1.push(34u8)
      push_bytes(inout e1, pbuf)
      e1.push(92u8); e1.push(110u8); e1.push(34u8)
      json_must_fail(String.from_bytes(e1))
      // After escape
      var e2 = Bytes.with_capacity(pbuf.len() + 4usize)
      e2.push(34u8); e2.push(92u8); e2.push(110u8)
      push_bytes(inout e2, pbuf)
      e2.push(34u8)
      json_must_fail(String.from_bytes(e2))
      // json_quote MUST replace invalid UTF-8 with \ufffd and produce valid JSON!
      let q = String.from_bytes(pbuf).json_quote()
      let qdoc = parse(q) else panic("json_quote must always produce valid JSON")
      let qs = qdoc.as_str(qdoc.root).unwrap_or("")
      assert is_valid_utf8_str(qs)
      assert qs.contains("\u{fffd}")
    }
  }

  // 6. Valid UTF-8 in plain and escaped JSON strings
  let v_plain = "\"café 0123456789012345678901234567890123456789 日本語 🚀\""
  let vdoc = parse(v_plain) else panic("valid utf8 json")
  assert vdoc.as_str(vdoc.root).unwrap_or("") == "café 0123456789012345678901234567890123456789 日本語 🚀"
  let v_esc = "\"prefix café \\n 0123456789012345678901234567890123456789 日本語 \\\"🚀\\\"\""
  let vedoc = parse(v_esc) else panic("valid utf8 escaped json")
  assert vedoc.as_str(vedoc.root).unwrap_or("") == "prefix café \n 0123456789012345678901234567890123456789 日本語 \"🚀\""

  // 7. Duplicate keys, escaped duplicate keys, array repeated-key reuse, strict errors & caps
  let dup_ok = parse("{\"a\":1,\"a\":2}") else panic("dup allowed in parse")
  assert dup_ok.as_int(dup_ok.obj_get(dup_ok.root, "a").unwrap_or(-1)).unwrap_or(-1) == 2

  match parse_unique_bounded("{\"a\":1,\"a\":2}", 100usize) {
    .ok(_) { panic("dup must fail") }
    .err(m) { assert m == "duplicate JSON object key" }
  }
  match parse_unique_bounded("{\"a\":1,\"\\u0061\":2}", 100usize) {
    .ok(_) { panic("escaped dup must fail") }
    .err(m) { assert m == "duplicate JSON object key" }
  }
  // Repeated objects in array where first has escaped key, second has plain key
  let arr_raw = "[{\"k\\n1\":1,\"k2\":\"v1\"},{\"k\\n1\":2,\"k2\":\"v2\"},{\"k1\":3,\"k2\":\"v3\"}]"
  let adoc = parse_unique_bounded(arr_raw, 100usize) else panic("array objects")
  assert adoc.arr_len(adoc.root) == 3usize
  let o0 = adoc.arr_get(adoc.root, 0usize).unwrap_or(-1)
  let o1 = adoc.arr_get(adoc.root, 1usize).unwrap_or(-1)
  let o2 = adoc.arr_get(adoc.root, 2usize).unwrap_or(-1)
  assert adoc.as_int(adoc.obj_get(o0, "k\n1").unwrap_or(-1)).unwrap_or(-1) == 1
  assert adoc.as_int(adoc.obj_get(o1, "k\n1").unwrap_or(-1)).unwrap_or(-1) == 2
  assert adoc.as_int(adoc.obj_get(o2, "k1").unwrap_or(-1)).unwrap_or(-1) == 3

  // Node cap & byte cap & strict JsonError codes & spans
  let lim = JsonLimits(max_bytes: 32usize, max_nodes: 3usize)
  match parse_rfc8259_strict("[1,2,3]", lim) {
    .ok(_) { panic("node cap must fail") }
    .err(e) { assert e.code == 2 }
  }
  match parse_rfc8259_strict("{\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\":1}", lim) {
    .ok(_) { panic("byte cap must fail") }
    .err(e) { assert e.code == 2 && e.offset == 32usize }
  }
  match parse_rfc8259_strict("{\"x\":1,\"x\":2}", JsonLimits(max_bytes: 64usize, max_nodes: 64usize)) {
    .ok(_) { panic("dup strict must fail") }
    .err(e) { assert e.code == 3 }
  }
  match parse_rfc8259_strict("  \"hello\"  extra", JsonLimits(max_bytes: 64usize, max_nodes: 64usize)) {
    .ok(_) { panic("trailing must fail") }
    .err(e) { assert e.code == 4 }
  }
  // Depth limit: 128 nested arrays OK, 129 fails with code 5
  var d128 = Bytes.with_capacity(256usize)
  for _ in 0..JSON_MAX_DEPTH { d128.push(91u8) }
  for _ in 0..JSON_MAX_DEPTH { d128.push(93u8) }
  let ok128 = parse_rfc8259_strict(String.from_bytes(d128), JsonLimits(max_bytes: 1024usize, max_nodes: 1024usize)) else panic("depth 128")
  assert ok128.nodes.len() == 128usize
  var d129 = Bytes.with_capacity(258usize)
  for _ in 0..(JSON_MAX_DEPTH + 1) { d129.push(91u8) }
  for _ in 0..(JSON_MAX_DEPTH + 1) { d129.push(93u8) }
  match parse_rfc8259_strict(String.from_bytes(d129), JsonLimits(max_bytes: 1024usize, max_nodes: 1024usize)) {
    .ok(_) { panic("depth 129 must fail") }
    .err(e) { assert e.code == 5 }
  }

  // Pretty-printed whitespace (8+ spaces after newlines) & exact value_raw spans
  let pretty = "{\n            \"greeting\":   \"hello\\nworld\",\n            \"long_key_0123456789_abcdef\": [1, 2, 3]\n        }"
  let pdoc = parse_unique_limited(pretty, JsonLimits(max_bytes: 1024usize, max_nodes: 64usize)) else panic("pretty")
  let gid = pdoc.obj_get(pdoc.root, "greeting").unwrap_or(-1)
  assert pdoc.as_str(gid).unwrap_or("") == "hello\nworld"
  assert pdoc.value_raw(pretty, gid).unwrap_or("") == "\"hello\\nworld\""

  // Empty string json_quote zero-alloc & StringView boundary quoting
  let qa0 = heap_alloc_count()
  let eq = "".json_quote()
  let qa1 = heap_alloc_count()
  assert eq == "\"\"" && qa1 == qa0
  let vstr = "012345678901234567890123456789🚀"
  assert vstr.view(0usize, 30usize).json_quote() == "\"012345678901234567890123456789\""
  assert vstr.view(0usize, 32usize).json_quote() == "\"012345678901234567890123456789\\ufffd\""
}

fn main() io {
  test_utf8_and_unicode()
  test_json()
  assert heap_live_count() == 0
  println("SIMD_JSON_UTF8_OK")
}
'''

BENCH_SRC = r'''module simd_json_utf8_bench
use std.fs (read_to_string)
use std.io (println)
use std.json (parse_unique_bounded)
use std.rt (heap_live_count)
use std.time (monotonic_ns)
use std.unicode (is_valid_utf8_str, utf8_char_count, to_lowercase, to_uppercase)

fn repeat_str(s: String, count: USize) -> String {
  var b = Bytes.with_capacity(s.len() * count)
  for _ in 0usize..count { b.extend(s) }
  String.from_bytes(b)
}

fn run_bench() io {
  let ascii_1m = repeat_str("abcdefghijklmnopqrstuvwxyz0123456789_ -.,;:!?()[]{}<>/@#$%^&*+=\n", 16384usize)
  let upper_1m = repeat_str("ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_ -.,;:!?()[]{}<>/@#$%^&*+=\n", 16384usize)
  let mixed_1m = repeat_str("The quick brown fox jumps over the lazy dog — café naïve résumé 日本語 🚀! ", 13000usize)
  let clean_1m = repeat_str("0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_-", 16384usize)
  let dict_raw = read_to_string("docs/agent/dictionary.json") else panic("missing docs/agent/dictionary.json")

  var plain_buf = Bytes.with_capacity(2000000usize)
  plain_buf.push(91u8)
  let chunk_plain = repeat_str("abcdefghijklmnopqrstuvwxyz0123456789_ABCDEFGHIJKLMNOPQRSTUVWXYZ ", 30usize)
  for i in 0..1000 {
    if i > 0 { plain_buf.push(44u8) }
    plain_buf.push(34u8); plain_buf.extend(chunk_plain); plain_buf.push(34u8)
  }
  plain_buf.push(93u8)
  let plain_json = String.from_bytes(plain_buf)

  var esc_buf = Bytes.with_capacity(2000000usize)
  esc_buf.push(91u8)
  let chunk_esc = "line0\\n" + repeat_str("fn example_func(x: Int) -> Int { x + 1 } // comment text here ", 8usize) + "\\\"quoted\\\"\\n" + repeat_str("more clean payload bytes without escapes 0123456789 ", 20usize)
  for i in 0..1200 {
    if i > 0 { esc_buf.push(44u8) }
    esc_buf.push(34u8); esc_buf.extend(chunk_esc); esc_buf.push(34u8)
  }
  esc_buf.push(93u8)
  let esc_json = String.from_bytes(esc_buf)

  var utf_buf = Bytes.with_capacity(2100000usize)
  utf_buf.push(91u8)
  let chunk_utf = "café " + repeat_str("The quick brown fox jumps over the lazy dog 0123456789 ", 36usize) + " 🚀"
  for i in 0..1000 {
    if i > 0 { utf_buf.push(44u8) }
    utf_buf.push(34u8); utf_buf.extend(chunk_utf); utf_buf.push(34u8)
  }
  utf_buf.push(93u8)
  let utf_json = String.from_bytes(utf_buf)

  // Warmup
  assert is_valid_utf8_str(ascii_1m)
  assert is_valid_utf8_str(mixed_1m)
  let d0 = parse_unique_bounded(dict_raw, 500000usize) else panic("dict parse")
  var acc = d0.nodes.len()

  var t0 = monotonic_ns()
  for _ in 0..50 { assert is_valid_utf8_str(ascii_1m) }
  let utf8_ascii = (monotonic_ns() - t0) / 50u64

  t0 = monotonic_ns()
  for _ in 0..50 { assert is_valid_utf8_str(mixed_1m) }
  let utf8_mixed = (monotonic_ns() - t0) / 50u64

  t0 = monotonic_ns()
  for _ in 0..50 { acc += utf8_char_count(mixed_1m) }
  let charcount_mixed = (monotonic_ns() - t0) / 50u64

  t0 = monotonic_ns()
  for _ in 0..50 { acc += to_lowercase(ascii_1m).len() }
  let tolower_noop = (monotonic_ns() - t0) / 50u64

  t0 = monotonic_ns()
  for _ in 0..50 { acc += to_uppercase(upper_1m).len() }
  let toupper_noop = (monotonic_ns() - t0) / 50u64

  t0 = monotonic_ns()
  for _ in 0..20 {
    let d = parse_unique_bounded(dict_raw, 500000usize) else panic("dict")
    acc += d.nodes.len()
  }
  let dict_parse = (monotonic_ns() - t0) / 20u64

  t0 = monotonic_ns()
  for _ in 0..20 { acc += d0.serialize().len() }
  let dict_ser = (monotonic_ns() - t0) / 20u64

  t0 = monotonic_ns()
  for _ in 0..15 {
    let d = parse_unique_bounded(plain_json, 50000usize) else panic("plain")
    acc += d.nodes.len()
  }
  let plain_parse = (monotonic_ns() - t0) / 15u64

  t0 = monotonic_ns()
  for _ in 0..15 {
    let d = parse_unique_bounded(esc_json, 50000usize) else panic("esc")
    acc += d.nodes.len()
  }
  let esc_parse = (monotonic_ns() - t0) / 15u64

  t0 = monotonic_ns()
  for _ in 0..15 {
    let d = parse_unique_bounded(utf_json, 50000usize) else panic("utf")
    acc += d.nodes.len()
  }
  let utf_parse = (monotonic_ns() - t0) / 15u64

  t0 = monotonic_ns()
  for _ in 0..50 { acc += clean_1m.json_quote().len() }
  let quote_clean = (monotonic_ns() - t0) / 50u64

  t0 = monotonic_ns()
  for _ in 0..50 { acc += ascii_1m.json_quote().len() }
  let quote_sparse = (monotonic_ns() - t0) / 50u64

  t0 = monotonic_ns()
  for _ in 0..50 { acc += mixed_1m.json_quote().len() }
  let quote_utf8 = (monotonic_ns() - t0) / 50u64

  println("utf8_ascii_1m {utf8_ascii}")
  println("utf8_mixed_1m {utf8_mixed}")
  println("charcount_mixed_1m {charcount_mixed}")
  println("tolower_noop_1m {tolower_noop}")
  println("toupper_noop_1m {toupper_noop}")
  println("dict_parse_630k {dict_parse}")
  println("dict_ser_630k {dict_ser}")
  println("plain_json_2m {plain_parse}")
  println("esc_json_2m {esc_parse}")
  println("utf_json_2m {utf_parse}")
  println("quote_clean_1m {quote_clean}")
  println("quote_sparse_1m {quote_sparse}")
  println("quote_utf8_1m {quote_utf8}")
  assert acc > 0usize
}

fn main() io {
  run_bench()
  assert heap_live_count() == 0
}
'''


def run_cmd(cmd, timeout=60, cwd=ROOT):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, cwd=cwd)


def run_wasm_wasi(wasm_path: Path):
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
    return run_cmd([NODE, "--no-warnings", "-e", script])


def verify_correctness(compiler: Path, work: Path):
    src = work / "test_simd_json_utf8.swt"
    src.write_text(CORRECTNESS_SRC)

    passed = 0
    failed = 0

    def check(cond, label, detail=""):
        nonlocal passed, failed
        if cond:
            passed += 1
            print(f"  PASS  {label}")
        else:
            failed += 1
            print(f"  FAIL  {label}: {detail}", file=sys.stderr)

    # 1. x86-64: --release, --no-opt, --release --no-simd
    for tag, flags in [
        ("x86-64 --release", ["--release"]),
        ("x86-64 --no-opt", ["--no-opt"]),
        ("x86-64 --release --no-simd", ["--release", "--no-simd"]),
    ]:
        out = work / f"test_{tag.replace(' ', '_').replace('-', '_')}"
        b = run_cmd([str(compiler), "build", str(src), "--no-cache", "--human", *flags, "-o", str(out)])
        check(b.returncode == 0, f"build {tag}", b.stderr)
        if b.returncode == 0:
            r = run_cmd([str(out)])
            check(r.returncode == 0 and r.stdout.strip() == "SIMD_JSON_UTF8_OK",
                  f"run {tag}", f"rc={r.returncode} out={r.stdout!r} err={r.stderr!r}")

    # 2. AArch64: build --release and --no-opt (and execute via QEMU if installed)
    for tag, flags in [
        ("aarch64 --release", ["--target", "aarch64", "--release"]),
        ("aarch64 --no-opt", ["--target", "aarch64", "--no-opt"]),
    ]:
        out = work / f"test_{tag.replace(' ', '_').replace('-', '_')}"
        b = run_cmd([str(compiler), "build", str(src), "--no-cache", "--human", *flags, "-o", str(out)])
        check(b.returncode == 0 and out.exists() and out.stat().st_size > 0, f"build {tag}", b.stderr)
        if b.returncode == 0 and QEMU:
            r = run_cmd([QEMU, str(out)])
            check(r.returncode == 0 and r.stdout.strip() == "SIMD_JSON_UTF8_OK",
                  f"run {tag} (qemu)", f"rc={r.returncode} out={r.stdout!r} err={r.stderr!r}")

    # 3. WASM32: build --release and --no-opt (and execute via Node WASI if installed)
    for tag, flags in [
        ("wasm32 --release", ["--target", "wasm32", "--release"]),
        ("wasm32 --no-opt", ["--target", "wasm32", "--no-opt"]),
    ]:
        out = work / f"test_{tag.replace(' ', '_').replace('-', '_')}.wasm"
        b = run_cmd([str(compiler), "build", str(src), "--no-cache", "--human", *flags, "-o", str(out)])
        check(b.returncode == 0 and out.exists() and out.read_bytes()[:4] == b"\x00asm", f"build {tag}", b.stderr)
        if b.returncode == 0 and NODE:
            r = run_wasm_wasi(out)
            check(r.returncode == 0 and r.stdout.strip() == "SIMD_JSON_UTF8_OK",
                  f"run {tag} (node WASI)", f"rc={r.returncode} out={r.stdout!r} err={r.stderr!r}")

    # 4. examples/hello --release --strip exact binary size invariant
    hello_x64 = work / "hello_x64"
    hello_a64 = work / "hello_a64"
    bx = run_cmd([str(compiler), "build", "examples/hello", "--no-cache", "--release", "--strip", "-o", str(hello_x64)])
    ba = run_cmd([str(compiler), "build", "examples/hello", "--target", "aarch64", "--no-cache", "--release", "--strip", "-o", str(hello_a64)])
    sx = hello_x64.stat().st_size if bx.returncode == 0 and hello_x64.exists() else -1
    sa = hello_a64.stat().st_size if ba.returncode == 0 and hello_a64.exists() else -1
    check(bx.returncode == 0 and sx == 840, f"examples/hello x86-64 --release --strip == 840 B (got {sx} B)", bx.stderr)
    check(ba.returncode == 0 and sa == 792, f"examples/hello aarch64 --release --strip == 792 B (got {sa} B)", ba.stderr)

    print(f"\nCorrectness summary: {passed} passed, {failed} failed")
    return failed == 0


def run_benchmark(compiler: Path, baseline: Path | None, work: Path, runs: int):
    src = work / "bench.swt"
    src.write_text(BENCH_SRC)
    bins = {}
    for label, comp in [("after", compiler), *([("before", baseline)] if baseline else [])]:
        out = work / f"bench_{label}"
        r = run_cmd([str(comp), "build", str(src), "--no-cache", "--release", "--strip", "--human", "-o", str(out)])
        if r.returncode != 0:
            raise RuntimeError(f"Failed building {label} benchmark:\n{r.stderr}")
        bins[label] = out

    order = list(bins.keys())
    samples: dict[tuple[str, str], list[float]] = {}
    metrics: list[str] = []
    for trial in range(runs + 1):
        seq = order if trial % 2 == 0 else list(reversed(order))
        for label in seq:
            r = run_cmd([str(bins[label])])
            if r.returncode != 0:
                raise RuntimeError(f"Benchmark {label} failed:\n{r.stderr}")
            for line in r.stdout.strip().splitlines():
                name, ns_s = line.split()
                if name not in metrics:
                    metrics.append(name)
                if trial >= 1:
                    samples.setdefault((name, label), []).append(int(ns_s) / 1000.0)

    print("\nBenchmark (median microseconds):")
    if baseline:
        print(f"  {'metric':20s} {'before (us)':>12s} {'after (us)':>12s} {'speedup':>10s}")
        for m in metrics:
            b_med = median(samples[(m, "before")])
            a_med = median(samples[(m, "after")])
            sp = b_med / a_med if a_med > 0 else 0.0
            print(f"  {m:20s} {b_med:12.1f} {a_med:12.1f} {sp:9.2f}x")
    else:
        print(f"  {'metric':20s} {'after (us)':>12s}")
        for m in metrics:
            a_med = median(samples[(m, "after")])
            print(f"  {m:20s} {a_med:12.1f}")


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--compiler", type=Path, default=ROOT / "build/sweat-stage2")
    ap.add_argument("--baseline-compiler", type=Path)
    ap.add_argument("--bench", action="store_true")
    ap.add_argument("--runs", type=int, default=5)
    opts = ap.parse_args()

    compiler = opts.compiler.resolve()
    baseline = opts.baseline_compiler.resolve() if opts.baseline_compiler else None
    with tempfile.TemporaryDirectory(prefix="sweat-simd-json-utf8-") as td:
        work = Path(td)
        ok = verify_correctness(compiler, work)
        if not ok:
            sys.exit(1)
        if opts.bench:
            run_benchmark(compiler, baseline, work, opts.runs)


if __name__ == "__main__":
    main()
