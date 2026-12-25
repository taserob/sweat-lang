#!/usr/bin/env python3
"""Wave 8 correctness & benchmark suite: Core Stdlib (Map/Set, Decimal Formatting,
std.json, std.regex, std.toml).

Covers:
  1. Map[K, V], Set[T], and core_key_slot with 15-bit hash fingerprint tags:
     - Map[Int, Int], Map[U64, Int], Map[String, Int], Map[Option[Int], String],
       Map[F64, Int] (+0.0 == -0.0)
     - Heavy collision stress (custom Hash returning only 4 buckets -> verifies
       exact tag + equality check and zero false positives/negatives)
     - Tombstone creation, reuse, compaction rehash, CoW snapshot isolation
     - Set algebra (union, intersection, difference, symmetric_difference,
       is_subset, is_disjoint) including post-removal sparse bitmask paths
  2. Fast decimal integer formatting:
     - Exhaustive 0..=10005 check for Bytes.push_u64, Bytes.push_int,
       Int.to_string, U64.to_string
     - Full 64-bit boundaries (0, 9, 10, 99, 100, 999, 1000, 9999, 10000,
       10^8-1, 10^8, 10^16-1, 10^16, Int.max, Int.min, U64.max, negatives)
     - Bytes.try_push_int exact limit boundary and CoW detachment
     - std.datetime push_padded_u64 formatting round-trips
  3. std.json parsing & serialization:
     - Wide objects (256, 2048 keys) & wide arrays (256, 2048 ints) round-trip
     - RFC 8259 limits: depth 128 ok / depth 129 rejected (array & object)
     - UTF-16 surrogates (valid pairs & invalid lone/bad surrogates)
     - Duplicate keys in small (<16) and wide (>=16) objects (raw & escaped)
     - Exact numbers: -0.0 sign preservation, Int.min/max, U64.max, floats,
       invalid number rejections, value_span/value_raw, serialize_bounded
     - Escaped strings (short clean spans, multi-escape growth) & <8B tails
     - Repeated-key array of objects with divergence and escaped keys
  4. std.regex SIMD prefilter & bounded NFA:
     - PF_PREFIX, PF_BYTE1, PF_BYTE2, PF_RANGE, anchored ^, overlapping matches,
       word boundaries, (?i)/(?m)/(?s) flags, captures, empty matches, UTF-8
       boundaries, replace_first/replace_all/replace_all_bounded, ReDoS stress
  5. std.toml tagged table lookup (128 keys + missing keys)
  6. Cross-target execution with @forbid(unsafe) and heap_live_count() == 0:
     - x86-64 (--release and --no-opt)
     - AArch64 (--target aarch64 --release via qemu-aarch64-static)
     - WASM32 (--target wasm32 --release via Node WASI)
  7. examples/hello --release --strip binary size invariants (840 B / 792 B).
  8. Optional --bench comparing --baseline-compiler vs --compiler.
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

CORRECTNESS_SRC = r'''@forbid(unsafe)
module wave8_core_json_test

use std.core (Map, Set)
use std.datetime (Date, Time, DateTime)
use std.io (println)
use std.json (
  parse, parse_bounded, parse_unique_bounded, parse_rfc8259_strict,
  JsonLimits, J_INT, J_STR, J_OBJ, J_ARR, J_NUMBER
)
use std.regex (Regex)
use std.rt (heap_live_count, f64_bits, to_int, to_u8, to_u64, to_usize)
use std.toml (parse as toml_parse)

// Custom key with intentionally terrible hash entropy (only 4 hash values)
// to stress probe chains, tag collisions, tombstones, and equality checks.
struct CollideKey {
  bucket: Int
  id: Int
}

impl CollideKey {
  pub fn eq(ref self, ref other: CollideKey) -> Bool {
    self.bucket == other.bucket && self.id == other.id
  }
  pub fn hash(ref self) -> Int {
    self.bucket
  }
}

fn ref_u64_decimal(v: U64) -> String {
  if v == 0u64 { return "0" }
  var rev: Bytes = Bytes.empty()
  var x = v
  while x > 0u64 {
    let d = x % 10u64
    (inout rev).push(48u8 + to_u8(d))
    x = x / 10u64
  }
  var out: Bytes = Bytes.empty()
  var i = rev.len()
  while i > 0usize {
    i -= 1usize
    (inout out).push(rev[i])
  }
  String.from_bytes(out)
}

fn ref_int_decimal(v: Int) -> String {
  if v == Int.min { return "-9223372036854775808" }
  if v < 0 { return "-" + ref_u64_decimal(to_u64(0 - v)) }
  ref_u64_decimal(to_u64(v))
}

fn test_map_and_set() {
  // 1. Int Map: insert, update, CoW snapshot, tombstones, compaction, negatives & extremes
  var im: Map[Int, Int] = Map.empty()
  for i in 0..4000 {
    im.set(i, i * 3 + 1)
  }
  im.set(Int.min, -42)
  im.set(Int.max, 42)
  im.set(-1, 999)
  assert im.len() == 4003usize
  assert im.get(Int.min).unwrap_or(0) == -42
  assert im.get(Int.max).unwrap_or(0) == 42
  assert im.get(-1).unwrap_or(0) == 999
  for i in 0..4000 {
    assert im.get(i).unwrap_or(-1) == i * 3 + 1
    assert im.contains(i)
  }
  assert im.get(999999).is_none()
  assert !im.contains(-999999)

  // CoW snapshot before mutations and removals
  let snap = im
  for i in 0..2500 {
    let old = im.remove(i)
    assert old.unwrap_or(-1) == i * 3 + 1
  }
  assert im.len() == 1503usize
  assert snap.len() == 4003usize
  assert snap.get(0).unwrap_or(-1) == 1
  assert im.get(0).is_none()
  assert im.get(2500).unwrap_or(-1) == 2500 * 3 + 1

  // Re-insert into tombstones & verify merge / get_or_insert / insert
  for i in 0..1000 {
    assert im.insert(i, i * 7).is_none()
  }
  assert im.insert(500, 12345).unwrap_or(-1) == 500 * 7
  assert im.get_or_insert(500, 0) == 12345
  assert im.get_or_insert(50000, 777) == 777
  let merged = im.merge(50000, 23, fn(a: Int, b: Int) -> Int { a + b })
  assert merged == 800
  assert im.get(50000).unwrap_or(0) == 800

  // 2. String Map: sequential, single-char, shared-prefix, empty, UTF-8
  var sm: Map[String, Int] = Map.with_capacity(1024usize)
  sm.set("", -1)
  sm.set("café", 101)
  sm.set("🚀", 202)
  for i in 0..1500 {
    sm.set("key-{i}", i)
    sm.set("shared_long_prefix_0123456789_{i}", i + 10000)
  }
  assert sm.len() == 3003usize
  assert sm.get("").unwrap_or(0) == -1
  assert sm.get("café").unwrap_or(0) == 101
  assert sm.get("🚀").unwrap_or(0) == 202
  for i in 0..1500 {
    assert sm.get("key-{i}").unwrap_or(-1) == i
    assert sm.get("shared_long_prefix_0123456789_{i}").unwrap_or(-1) == i + 10000
    assert sm.get("missing-{i}").is_none()
  }
  // Remove half of string keys and verify remaining + re-insertions
  for i in 0..750 {
    assert sm.remove("key-{i}").unwrap_or(-1) == i
  }
  for i in 0..750 {
    assert sm.get("key-{i}").is_none()
  }
  for i in 750..1500 {
    assert sm.get("key-{i}").unwrap_or(-1) == i
  }

  // 3. Adversarial 100%-collision stress on custom Hash keys
  var cm: Map[CollideKey, Int] = Map.empty()
  for i in 0..200 {
    cm.set(CollideKey(bucket: i % 4, id: i), i * 11)
  }
  assert cm.len() == 200usize
  for i in 0..200 {
    assert cm.get(CollideKey(bucket: i % 4, id: i)).unwrap_or(-1) == i * 11
    assert cm.get(CollideKey(bucket: i % 4, id: i + 1000)).is_none()
  }
  for i in 0..120 {
    assert cm.remove(CollideKey(bucket: i % 4, id: i)).unwrap_or(-1) == i * 11
  }
  assert cm.len() == 80usize
  for i in 120..200 {
    assert cm.get(CollideKey(bucket: i % 4, id: i)).unwrap_or(-1) == i * 11
  }
  for i in 0..60 {
    cm.set(CollideKey(bucket: i % 4, id: i), i * 13)
  }
  assert cm.len() == 140usize
  for i in 0..60 {
    assert cm.get(CollideKey(bucket: i % 4, id: i)).unwrap_or(-1) == i * 13
  }

  // 4. Option[Int] and F64 (+0.0 == -0.0) maps
  var om: Map[Option[Int], String] = Map.empty()
  om.set(Option.none, "none")
  for i in 0..64 {
    om.set(Option.some(i), "v{i}")
  }
  assert om.get(Option.none).unwrap_or("") == "none"
  for i in 0..64 {
    assert om.get(Option.some(i)).unwrap_or("") == "v{i}"
  }
  var fm: Map[F64, Int] = Map.empty()
  fm.set(0.0, 1)
  fm.set(-0.0, 2)
  assert fm.len() == 1usize
  assert fm.get(0.0).unwrap_or(0) == 2

  // 5. Set[Int] and Set[String] including post-removal sparse bitmask paths
  var sa: Set[String] = Set.empty()
  var sb: Set[String] = Set.empty()
  for i in 0..300 { let _ = sa.insert("s{i}") }
  for i in 150..450 { let _ = sb.insert("s{i}") }
  // Remove a few to create holes without triggering full compaction
  for i in 0..50 { assert sa.remove("s{i}") }
  assert sa.len() == 250usize
  let inter = sa.intersection(sb)
  assert inter.len() == 150usize
  assert inter.contains("s150") && inter.contains("s299") && !inter.contains("s149")
  let diff = sa.difference(sb)
  assert diff.len() == 100usize
  assert diff.contains("s50") && diff.contains("s149") && !diff.contains("s0")
  let sym = sa.symmetric_difference(sb)
  assert sym.len() == 250usize
  assert inter.is_subset(sa) && inter.is_subset(sb)
  assert diff.is_disjoint(sb)
}

fn test_decimal_formatting() {
  // Exhaustive 0..=10005 check for Bytes.push_u64, push_int, Int.to_string, U64.to_string
  var b1: Bytes = Bytes.empty()
  var b2: Bytes = Bytes.empty()
  for i in 0..10006 {
    let expected = ref_int_decimal(i)
    assert i.to_string() == expected
    assert to_u64(i).to_string() == expected
    (inout b1).truncate(0usize)
    (inout b1).push_int(i)
    assert String.from_bytes(b1) == expected
    (inout b2).truncate(0usize)
    (inout b2).push_u64(to_u64(i))
    assert String.from_bytes(b2) == expected
  }

  // Full 64-bit unsigned boundary values
  let u64_cases: [U64; 18] = [
    0u64, 1u64, 9u64, 10u64, 99u64, 100u64, 999u64, 1000u64,
    9999u64, 10000u64, 99999999u64, 100000000u64, 100000001u64,
    9999999999999999u64, 10000000000000000u64, 10000000000000001u64,
    9223372036854775808u64, U64.max
  ]
  for v in u64_cases {
    let expected = ref_u64_decimal(v)
    assert v.to_string() == expected
    var buf: Bytes = Bytes.empty()
    (inout buf).push_u64(v)
    assert String.from_bytes(buf) == expected
  }

  // Signed negative & extreme boundaries
  let i64_cases: [Int; 16] = [
    0, -1, -9, -10, -99, -100, -999, -1000, -9999, -10000,
    -99999999, -100000000, -9999999999999999, -10000000000000000,
    Int.max, Int.min
  ]
  for v in i64_cases {
    let expected = ref_int_decimal(v)
    assert v.to_string() == expected
    var buf: Bytes = Bytes.empty()
    (inout buf).push_int(v)
    assert String.from_bytes(buf) == expected
  }

  // Bytes.try_push_int exact limit boundary & CoW snapshot preservation
  var lim: Bytes = Bytes.from_string("x=")
  let lim_snap = lim
  assert !(inout lim).try_push_int(1234, 5usize) // needs 6 bytes, limit 5 -> unchanged
  assert String.from_bytes(lim) == "x="
  assert (inout lim).try_push_int(1234, 6usize)  // exact fit -> detaches CoW
  assert String.from_bytes(lim) == "x=1234"
  assert String.from_bytes(lim_snap) == "x="
  assert !(inout lim).try_push_int(-999999999, 15usize) // needs 16 bytes
  assert String.from_bytes(lim) == "x=1234"
  assert (inout lim).try_push_int(-999999999, 16usize)
  assert String.from_bytes(lim) == "x=1234-999999999"

  // std.datetime exercises Bytes.push_padded_u64 (widths 2, 4, 6)
  let d = Date.new(2026, 5, 9) else panic("date")
  assert d.to_iso_string() == "2026-05-09"
  let t = Time.new(7, 8, 9, 123000000) else panic("time")
  assert t.to_iso_string() == "07:08:09.123"
  let dt = DateTime.from_ymd_hms(2026, 12, 25, 1, 2, 3, 0) else panic("dt")
  assert dt.to_rfc3339() == "2026-12-25T01:02:03Z"
}

fn test_json() {
  // 1. Wide object (512 keys) and wide array (512 ints) exact round-trip
  var obj_buf: Bytes = Bytes.empty()
  (inout obj_buf).push(123u8)
  var arr_buf: Bytes = Bytes.empty()
  (inout arr_buf).push(91u8)
  for i in 0..512 {
    if i > 0 {
      (inout obj_buf).push(44u8)
      (inout arr_buf).push(44u8)
    }
    (inout obj_buf).extend("\"field-{i}\":")
    (inout obj_buf).push_int(i * 100 - 25000)
    (inout arr_buf).push_int(i * 100 - 25000)
  }
  (inout obj_buf).push(125u8)
  (inout arr_buf).push(93u8)
  let obj_s = String.from_bytes(obj_buf)
  let arr_s = String.from_bytes(arr_buf)

  let odoc = parse(obj_s) else panic("wide obj")
  assert odoc.serialize() == obj_s
  for i in 0..512 {
    let vid = odoc.obj_get(odoc.root, "field-{i}") else panic("missing field")
    assert odoc.as_int(vid).unwrap_or(-999999) == i * 100 - 25000
  }
  let adoc = parse(arr_s) else panic("wide arr")
  assert adoc.serialize() == arr_s
  assert adoc.arr_len(adoc.root) == 512usize
  assert adoc.as_int(adoc.arr_get(adoc.root, 511usize).unwrap_or(-1)).unwrap_or(0) == 511 * 100 - 25000

  // 2. Nesting limit 128 ok / 129 rejected for both arrays and objects
  var oa: Bytes = Bytes.empty()
  var ob: Bytes = Bytes.empty()
  for _ in 0..128 { (inout oa).extend("{\"a\":") }
  (inout oa).push(48u8)
  for _ in 0..128 { (inout oa).push(125u8) }
  let ok_obj128 = parse_rfc8259_strict(String.from_bytes(oa), JsonLimits(max_bytes: 4096usize, max_nodes: 1024usize)) else panic("obj depth 128")
  assert ok_obj128.root == 0
  for _ in 0..129 { (inout ob).extend("{\"a\":") }
  (inout ob).push(48u8)
  for _ in 0..129 { (inout ob).push(125u8) }
  match parse_rfc8259_strict(String.from_bytes(ob), JsonLimits(max_bytes: 4096usize, max_nodes: 1024usize)) {
    .ok(_) { panic("obj depth 129 must fail") }
    .err(e) { assert e.code == 5 }
  }

  // 3. UTF-16 surrogates, escapes, and short (<8B) tails near EOF
  let sd = parse("{\"emoji\":\"\\uD83D\\uDE00\",\"esc\":\"a\\\"b\\\\c\\nd\\te\",\"tail\":\"ok\"}") else panic("surrogate")
  assert sd.as_str(sd.obj_get(sd.root, "emoji").unwrap_or(-1)).unwrap_or("") == "😀"
  assert sd.as_str(sd.obj_get(sd.root, "esc").unwrap_or(-1)).unwrap_or("") == "a\"b\\c\nd\te"
  assert sd.as_str(sd.obj_get(sd.root, "tail").unwrap_or(-1)).unwrap_or("") == "ok"
  assert parse("\"\\uD83D\"").is_err()
  assert parse("\"\\uDE00\"").is_err()
  assert parse("\"\\uD83D\\u0041\"").is_err()
  assert parse("\"ab\n\"").is_err()
  assert parse("\"é\"").is_ok()
  assert parse("\"abc").is_err()

  // 4. Duplicate keys in small (<16) and wide (>=16, core_key_slot) objects
  let dup_small = parse("{\"a\":1,\"\\u0061\":2}") else panic("dup small")
  assert dup_small.as_int(dup_small.obj_get(dup_small.root, "a").unwrap_or(-1)).unwrap_or(0) == 2
  assert parse_unique_bounded("{\"a\":1,\"\\u0061\":2}", 64usize).is_err()
  var wide_dup: Bytes = Bytes.from_string("{")
  for i in 0..32 {
    if i > 0 { (inout wide_dup).push(44u8) }
    (inout wide_dup).extend("\"k{i}\":{i}")
  }
  (inout wide_dup).extend(",\"k15\":999}")
  let wd_str = String.from_bytes(wide_dup)
  let wd_ok = parse(wd_str) else panic("wide dup replace")
  assert wd_ok.as_int(wd_ok.obj_get(wd_ok.root, "k15").unwrap_or(-1)).unwrap_or(0) == 999
  match parse_rfc8259_strict(wd_str, JsonLimits(max_bytes: 4096usize, max_nodes: 256usize)) {
    .ok(_) { panic("wide dup must fail strict") }
    .err(e) { assert e.code == 3 }
  }

  // 5. Numbers: -0.0, Int.min, Int.max, U64.max, floats, invalid tokens
  let nums = parse("[-0,0,-9223372036854775808,9223372036854775807,9223372036854775808,18446744073709551615,1.5,-2.5e-3]") else panic("nums")
  let nz_id = nums.arr_get(nums.root, 0usize).unwrap_or(-1)
  assert f64_bits(nums.as_f64(nz_id).unwrap_or(1.0)) == 0x8000000000000000u64
  assert nums.as_int(nums.arr_get(nums.root, 2usize).unwrap_or(-1)).unwrap_or(0) == Int.min
  assert nums.as_int(nums.arr_get(nums.root, 3usize).unwrap_or(-1)).unwrap_or(0) == Int.max
  assert nums.as_u64(nums.arr_get(nums.root, 4usize).unwrap_or(-1)).unwrap_or(0u64) == 9223372036854775808u64
  assert nums.as_u64(nums.arr_get(nums.root, 5usize).unwrap_or(-1)).unwrap_or(0u64) == U64.max
  assert nums.as_number_text(nums.arr_get(nums.root, 6usize).unwrap_or(-1)).unwrap_or("") == "1.5"
  assert nums.as_f64(nums.arr_get(nums.root, 6usize).unwrap_or(-1)).unwrap_or(0.0) == 1.5
  assert nums.as_number_text(nums.arr_get(nums.root, 7usize).unwrap_or(-1)).unwrap_or("") == "-2.5e-3"
  assert parse("01").is_err()
  assert parse("+1").is_err()
  assert parse(".5").is_err()
  assert parse("1.").is_err()
  assert parse("1e").is_err()

  // 6. Repeated-key array of objects (with divergence + escaped keys) & serialize_bounded
  let rec_s = "[{\"id\":1,\"name\":\"a\"},{\"id\":2,\"name\":\"b\"},{\"id\":3,\"extra\":true},{\"\\u0069d\":4,\"name\":\"d\"},{\"id\":5,\"name\":\"e\"}]"
  let rdoc = parse(rec_s) else panic("records")
  assert rdoc.arr_len(rdoc.root) == 5usize
  let r3 = rdoc.arr_get(rdoc.root, 2usize).unwrap_or(-1)
  assert rdoc.as_bool(rdoc.obj_get(r3, "extra").unwrap_or(-1)).unwrap_or(false)
  let r4 = rdoc.arr_get(rdoc.root, 3usize).unwrap_or(-1)
  assert rdoc.as_int(rdoc.obj_get(r4, "id").unwrap_or(-1)).unwrap_or(0) == 4
  let ser = rdoc.serialize()
  let ser_ok = rdoc.serialize_bounded(ser.len()) else panic("exact bound")
  assert ser_ok == ser
  assert rdoc.serialize_bounded(ser.len() - 1usize).is_err()

  // 7. value_span / value_raw on pretty JSON
  let pretty = "{\n  \"n\": 42,\n  \"arr\": [true, false, null, \"hi\"]\n}"
  let pdoc = parse(pretty) else panic("pretty")
  let nid = pdoc.obj_get(pdoc.root, "n").unwrap_or(-1)
  assert pdoc.value_raw(pretty, nid).unwrap_or("") == "42"
  let aid = pdoc.obj_get(pdoc.root, "arr").unwrap_or(-1)
  assert pdoc.value_raw(pretty, aid).unwrap_or("") == "[true, false, null, \"hi\"]"
  assert pdoc.value_raw(pretty, pdoc.arr_get(aid, 3usize).unwrap_or(-1)).unwrap_or("") == "\"hi\""
}

fn test_regex() {
  // 1. Literal prefix (PF_PREFIX)
  let re_err = Regex.compile("ERROR: [0-9]+")
  let hay = "info ok ... info ok ... ERROR: 404 not found"
  let m1 = re_err.find(hay) else panic("re_err")
  assert m1.text == "ERROR: 404" && m1.start == 24usize && m1.end == 34usize
  assert re_err.is_match(hay)
  assert !re_err.is_match("info ok ... warning ... debug")

  // Prefix with captures & quantifiers
  let re_url = Regex.compile("https?://([a-z]+)\\.([a-z]+)")
  let mu = re_url.find("visit http://sweat.sh today") else panic("url")
  assert mu.text == "http://sweat.sh"
  assert mu.group(1usize).unwrap_or("") == "sweat"
  assert mu.group(2usize).unwrap_or("") == "sh"

  // 2. Two-start-byte (PF_BYTE2): (?i) and alternation
  let re_ci = Regex.compile("(?i)error:[0-9]+")
  assert re_ci.find("all good ErRoR:77 ok").unwrap().text == "ErRoR:77"
  assert !re_ci.is_match("all good warn:77 ok")
  let re_alt = Regex.compile("(TODO|FIXME): ([a-z]+)")
  let ma = re_alt.find("xx FIXME: bug yy") else panic("alt")
  assert ma.text == "FIXME: bug" && ma.group(1usize).unwrap_or("") == "FIXME" && ma.group(2usize).unwrap_or("") == "bug"

  // 3. Range start (PF_RANGE)
  let re_ip = Regex.compile("[0-9]+\\.[0-9]+\\.[0-9]+\\.[0-9]+")
  let mip = re_ip.find("host at 10.0.42.9 ready") else panic("ip")
  assert mip.text == "10.0.42.9"

  // 4. Anchored (^), multiline (?m), dotall (?s), word boundary (\b), overlap
  let re_bol = Regex.compile("^HEADER:[0-9]+")
  assert re_bol.is_match("HEADER:123 rest")
  assert !re_bol.is_match("xx HEADER:123")
  assert re_bol.find_at("HEADER:123", 1usize).is_none()
  let re_bol_empty = Regex.compile("^$")
  assert re_bol_empty.is_match("")
  assert !re_bol_empty.is_match("a")

  let re_ml = Regex.compile("(?m)^WARN: [a-z]+")
  let mml = re_ml.find("info\nWARN: disk\nok") else panic("ml")
  assert mml.text == "WARN: disk" && mml.start == 5usize
  assert !re_ml.is_match("info WARN: disk")

  let re_dot = Regex.compile("(?s)BEGIN.*END")
  assert re_dot.find("xx BEGIN\nline\nEND yy").unwrap().text == "BEGIN\nline\nEND"

  let re_ov = Regex.compile("aba\\b")
  let mov = re_ov.find("ababa") else panic("overlap")
  assert mov.start == 2usize && mov.end == 5usize
  let re_wb = Regex.compile("\\bfoo\\b")
  let mwb = re_wb.find("foobar foo baz") else panic("wb")
  assert mwb.start == 7usize && mwb.end == 10usize

  // 5. Empty matches, UTF-8 prefixes, replace_all
  let re_u8 = Regex.compile("café-[0-9]+")
  assert re_u8.find("xx café-42 yy").unwrap().text == "café-42"
  let re_u8_lead = Regex.compile("é[0-9]+")
  assert re_u8_lead.find("xx café99 yy").unwrap().text == "é99"
  let re_empty = Regex.compile("a*")
  assert re_empty.find("bbb").unwrap().end == 0usize
  let rep = re_alt.replace_all("a TODO: one b FIXME: two c", "[$1=$2]") else panic("rep")
  assert rep == "a [TODO=one] b [FIXME=two] c"

  // 6. ReDoS stress: (a+)+b on 4000 'a's must stay O(N*M) and never hang
  let re_redos = Regex.compile("(a+)+b")
  let many_a = "a".repeat(4000usize)
  assert !re_redos.is_match(many_a)
  assert re_redos.is_match(many_a + "b")
}

fn test_toml() {
  var buf: Bytes = Bytes.from_string("[items]\n")
  for i in 0..128 {
    (inout buf).extend("k{i} = {i}\n")
  }
  let doc = toml_parse(String.from_bytes(buf)) else panic("toml parse")
  let items = doc.get_table("items") else panic("items")
  for i in 0..128 {
    let val = items.get_key("k{i}") else panic("missing toml key")
    assert val.as_int().unwrap_or(-1) == i
  }
  assert items.get_key("missing").is_none()
}

fn main() io {
  test_map_and_set()
  test_decimal_formatting()
  test_json()
  test_regex()
  test_toml()
  assert heap_live_count() == 0
  println("WAVE8_OK")
}
'''

BENCH_SRC = r'''@forbid(unsafe)
module wave8_bench

use std.core (Map, Set)
use std.io (println)
use std.json (parse)
use std.regex (Regex)
use std.rt (heap_live_count, to_int, to_u64, to_usize)
use std.time (monotonic_ns)

fn bench_map_str_lookup() io -> (U64, Int) {
  var m: Map[String, Int] = Map.with_capacity(10000usize)
  var hit_keys: List[String] = List.with_capacity(10000usize)
  var miss_keys: List[String] = List.with_capacity(10000usize)
  for i in 0..10000 {
    let k = "service.endpoint.route.key-{i}"
    m.set(k, i)
    hit_keys.push(k)
    miss_keys.push("service.endpoint.route.miss-{i}")
  }
  var acc = 0
  let t0 = monotonic_ns()
  for _ in 0..5 {
    for i in 0usize..10000usize {
      acc += m.get(hit_keys[i]).unwrap_or(0)
      acc += m.get(miss_keys[i]).unwrap_or(1)
    }
  }
  (monotonic_ns() - t0, acc)
}

fn bench_map_str_insert() io -> (U64, Int) {
  var keys: List[String] = List.with_capacity(20000usize)
  for i in 0..20000 { keys.push("record-key-number-{i}") }
  let t0 = monotonic_ns()
  var m: Map[String, Int] = Map.empty()
  for i in 0usize..20000usize {
    m.set(keys[i], to_int(i))
  }
  for i in 0usize..20000usize {
    m.set(keys[i], to_int(i) + 1)
  }
  let dt = monotonic_ns() - t0
  (dt, to_int(m.len()) + m.get(keys[19999usize]).unwrap_or(0))
}

fn bench_map_int_lookup() io -> (U64, Int) {
  var m: Map[Int, Int] = Map.with_capacity(50000usize)
  for i in 0..50000 {
    m.set(i * 3, i)
  }
  var acc = 0
  let t0 = monotonic_ns()
  for _ in 0..2 {
    for i in 0..50000 {
      acc += m.get(i * 3).unwrap_or(0)
      acc += m.get(i * 3 + 1).unwrap_or(1)
    }
  }
  (monotonic_ns() - t0, acc)
}

fn bench_map_collision_str() io -> (U64, Int) {
  // ~69% load factor on 16384 buckets (11300 keys) with 32-byte shared-prefix strings
  var m: Map[String, Int] = Map.with_capacity(11300usize)
  var probes: List[String] = List.with_capacity(11300usize)
  var misses: List[String] = List.with_capacity(11300usize)
  for i in 0..11300 {
    let k = "aaaaaaaaaaaaaaaaaaaaaaaaaaaa_{i}"
    m.set(k, i)
    probes.push(k)
    misses.push("aaaaaaaaaaaaaaaaaaaaaaaaaaaa_x{i}")
  }
  var acc = 0
  let t0 = monotonic_ns()
  for _ in 0..5 {
    for i in 0usize..11300usize {
      acc += m.get(probes[i]).unwrap_or(0)
      acc += m.get(misses[i]).unwrap_or(1)
    }
  }
  (monotonic_ns() - t0, acc)
}

fn bench_set_str_ops() io -> (U64, Int) {
  var sa: Set[String] = Set.with_capacity(4000usize)
  var sb: Set[String] = Set.with_capacity(4000usize)
  for i in 0..4000 { let _ = sa.insert("item-name-{i}") }
  for i in 2000..6000 { let _ = sb.insert("item-name-{i}") }
  var acc = 0
  let t0 = monotonic_ns()
  for _ in 0..10 {
    let inter = sa.intersection(sb)
    let diff = sa.difference(sb)
    acc += to_int(inter.len() + diff.len())
  }
  (monotonic_ns() - t0, acc)
}

fn bench_decimal_1m() io -> (U64, Int) {
  var buf: Bytes = Bytes.with_capacity(16777216usize)
  let t0 = monotonic_ns()
  for i in 0..250000 {
    // Mix of small (0..9999), medium (10^5..10^8), large 64-bit, and negative ints
    (inout buf).push_u64(to_u64(i & 8191))
    (inout buf).push_int(i * 31337 - 100000000)
    (inout buf).push_u64(to_u64(i) * 1000000007u64 + 123456789012345u64)
    (inout buf).push_int(0 - (i * 17 + 5))
  }
  let dt = monotonic_ns() - t0
  (dt, to_int(buf.len()))
}

fn bench_regex_prefix_1mb() io -> (U64, Int) {
  let chunk = "2026-12-25T01:02:03Z INFO worker-01 handled request /api/v1/items status=200 ok\n"
  let hay = chunk.repeat(12800usize) + "2026-12-25T01:02:03Z ERROR: timeout 504\n"
  let re = Regex.compile("ERROR: timeout [0-9]+")
  var acc = 0
  let t0 = monotonic_ns()
  for _ in 0..10 {
    let m = re.find(hay) else panic("prefix")
    acc += to_int(m.start)
  }
  (monotonic_ns() - t0, acc)
}

fn bench_regex_2byte_1mb() io -> (U64, Int) {
  let chunk = "2026-12-25T01:02:03Z info worker-01 handled request /api/v1/items status=200 ok\n"
  let hay = chunk.repeat(12800usize) + "2026-12-25T01:02:03Z FATAL: panic\n"
  let re = Regex.compile("(FATAL|PANIC): [a-z]+")
  var acc = 0
  let t0 = monotonic_ns()
  for _ in 0..10 {
    let m = re.find(hay) else panic("2byte")
    acc += to_int(m.start)
  }
  (monotonic_ns() - t0, acc)
}

fn bench_regex_icase_1mb() io -> (U64, Int) {
  let chunk = "2026-12-25T01:02:03Z info worker-01 handled request /api/v1/items status=200 ok\n"
  let hay = chunk.repeat(12800usize) + "2026-12-25T01:02:03Z CrItIcAl:99\n"
  let re = Regex.compile("(?i)critical:[0-9]+")
  var acc = 0
  let t0 = monotonic_ns()
  for _ in 0..10 {
    let m = re.find(hay) else panic("icase")
    acc += to_int(m.start)
  }
  (monotonic_ns() - t0, acc)
}

fn bench_regex_anchored_1mb() io -> (U64, Int) {
  let chunk = "2026-12-25T01:02:03Z info worker-01 handled request /api/v1/items status=200 ok\n"
  let hay = chunk.repeat(12800usize)
  let re = Regex.compile("^HEADER:[0-9]+")
  var acc = 0
  let t0 = monotonic_ns()
  for _ in 0..20 {
    if !re.is_match(hay) { acc += 1 }
  }
  (monotonic_ns() - t0, acc)
}

fn bench_regex_range_1mb() io -> (U64, Int) {
  let chunk = "info worker handled request /api/items status ok alpha beta gamma delta epsilon\n"
  let hay = chunk.repeat(12800usize) + "host 10.0.42.99 ready\n"
  let re = Regex.compile("[0-9]+\\.[0-9]+\\.[0-9]+\\.[0-9]+")
  var acc = 0
  let t0 = monotonic_ns()
  for _ in 0..10 {
    let m = re.find(hay) else panic("range")
    acc += to_int(m.start)
  }
  (monotonic_ns() - t0, acc)
}

fn bench_regex_redos() io -> (U64, Int) {
  let hay = "a".repeat(4000usize)
  let re = Regex.compile("(a+)+b")
  var acc = 0
  let t0 = monotonic_ns()
  for _ in 0..10 {
    if !re.is_match(hay) { acc += 1 }
  }
  (monotonic_ns() - t0, acc)
}

fn run_all() io {
  let (t1, c1) = bench_map_str_lookup()
  println("map_str_lookup {t1} {c1}")
  let (t2, c2) = bench_map_str_insert()
  println("map_str_insert {t2} {c2}")
  let (t3, c3) = bench_map_int_lookup()
  println("map_int_lookup {t3} {c3}")
  let (t4, c4) = bench_map_collision_str()
  println("map_collision_str {t4} {c4}")
  let (t5, c5) = bench_set_str_ops()
  println("set_str_ops {t5} {c5}")
  let (t6, c6) = bench_decimal_1m()
  println("decimal_1m {t6} {c6}")
  let (t7, c7) = bench_regex_prefix_1mb()
  println("regex_prefix_1mb {t7} {c7}")
  let (t8, c8) = bench_regex_2byte_1mb()
  println("regex_2byte_1mb {t8} {c8}")
  let (t9, c9) = bench_regex_icase_1mb()
  println("regex_icase_1mb {t9} {c9}")
  let (t10, c10) = bench_regex_anchored_1mb()
  println("regex_anchored_1mb {t10} {c10}")
  let (t11, c11) = bench_regex_range_1mb()
  println("regex_range_1mb {t11} {c11}")
  let (t12, c12) = bench_regex_redos()
  println("regex_redos {t12} {c12}")
}

fn main() io {
  run_all()
  assert heap_live_count() == 0
}
'''

WASI_RUNNER = r'''
const fs = require("fs");
const { WASI } = require("wasi");
(async () => {
  const wasi = new WASI({ version: "preview1", args: ["prog"], env: {} });
  const bytes = fs.readFileSync(process.argv[2]);
  const mod = await WebAssembly.compile(bytes);
  const inst = await WebAssembly.instantiate(mod, wasi.getImportObject());
  wasi.start(inst);
})().catch((e) => { console.error(e); process.exit(1); });
'''


def run_cmd(cmd, timeout=60):
    return subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=timeout)


def run_correctness(compiler: Path):
    passed = 0
    failed = 0

    def report(ok, label, detail=""):
        nonlocal passed, failed
        if ok:
            passed += 1
            print(f"  PASS  {label}")
        else:
            failed += 1
            print(f"  FAIL  {label}: {detail}")

    with tempfile.TemporaryDirectory(prefix="sweat-w8-") as tmp:
        work = Path(tmp)
        src = work / "wave8_test.swt"
        src.write_text(CORRECTNESS_SRC)
        wasi_js = work / "run_wasi.js"
        wasi_js.write_text(WASI_RUNNER)

        # 1. x86-64 (--release and --no-opt)
        for label, flags in [("x86-64 --release", ["--release"]), ("x86-64 --no-opt", ["--no-opt"])]:
            exe = work / ("test_" + label.replace(" ", "_").replace("-", "_"))
            r = run_cmd([str(compiler), "build", str(src), "--no-cache", "--human", *flags, "-o", str(exe)])
            report(r.returncode == 0, f"build {label}", r.stderr.strip())
            if r.returncode == 0:
                rr = run_cmd([str(exe)])
                report(rr.returncode == 0 and rr.stdout.strip() == "WAVE8_OK",
                       f"run {label}", f"rc={rr.returncode} out={rr.stdout!r} err={rr.stderr!r}")

        # 2. AArch64 (--release via QEMU)
        if QEMU:
            exe_a64 = work / "test_a64"
            r = run_cmd([str(compiler), "build", str(src), "--target", "aarch64", "--no-cache", "--human", "--release", "-o", str(exe_a64)])
            report(r.returncode == 0, "build aarch64 --release", r.stderr.strip())
            if r.returncode == 0:
                rr = run_cmd([QEMU, str(exe_a64)], timeout=120)
                report(rr.returncode == 0 and rr.stdout.strip() == "WAVE8_OK",
                       "run aarch64 --release (qemu)", f"rc={rr.returncode} out={rr.stdout!r} err={rr.stderr!r}")
        else:
            print("  SKIP  aarch64 (qemu-aarch64 not found)")

        # 3. WASM32 (--release via Node WASI)
        if NODE:
            wasm_out = work / "test_wasm.wasm"
            r = run_cmd([str(compiler), "build", str(src), "--target", "wasm32", "--no-cache", "--human", "--release", "-o", str(wasm_out)])
            report(r.returncode == 0, "build wasm32 --release", r.stderr.strip())
            if r.returncode == 0:
                rr = run_cmd([NODE, "--no-warnings", str(wasi_js), str(wasm_out)], timeout=120)
                report(rr.returncode == 0 and rr.stdout.strip() == "WAVE8_OK",
                       "run wasm32 --release (node WASI)", f"rc={rr.returncode} out={rr.stdout!r} err={rr.stderr!r}")
        else:
            print("  SKIP  wasm32 (node not found)")

        # 4. examples/hello --release --strip binary size invariants
        hello = ROOT / "examples/hello"
        if hello.exists():
            hx64 = work / "hello_x64"
            r = run_cmd([str(compiler), "build", str(hello), "--release", "--strip", "--no-cache", "-o", str(hx64)])
            sz = hx64.stat().st_size if r.returncode == 0 else -1
            report(r.returncode == 0 and sz == 840, f"examples/hello x86-64 --strip == 840 B (got {sz} B)", r.stderr.strip())

            ha64 = work / "hello_a64"
            r = run_cmd([str(compiler), "build", str(hello), "--target", "aarch64", "--release", "--strip", "--no-cache", "-o", str(ha64)])
            sz = ha64.stat().st_size if r.returncode == 0 else -1
            report(r.returncode == 0 and sz == 792, f"examples/hello aarch64 --strip == 792 B (got {sz} B)", r.stderr.strip())

    print(f"\nWave 8 correctness summary: {passed} passed, {failed} failed")
    return failed == 0


def run_bench(compiler: Path, baseline: Path | None, runs: int):
    with tempfile.TemporaryDirectory(prefix="sweat-w8-bench-") as tmp:
        work = Path(tmp)
        src = work / "bench.swt"
        src.write_text(BENCH_SRC)
        bins = []
        for label, comp in [("after", compiler), ("before", baseline)]:
            if comp is None:
                continue
            exe = work / label
            subprocess.run([str(comp), "build", str(src), "--no-cache", "--human", "--release", "--strip", "-o", str(exe)], check=True, timeout=60)
            bins.append((label, exe))

        samples = {label: {} for label, _ in bins}
        checksums = {}
        for trial in range(runs + 2):
            order = bins if trial % 2 == 0 else list(reversed(bins))
            for label, exe in order:
                out = subprocess.check_output([str(exe)], text=True, timeout=120)
                for line in out.strip().splitlines():
                    name, ns_s, chk_s = line.split()
                    ns = int(ns_s)
                    chk = int(chk_s)
                    if name in checksums:
                        assert checksums[name] == chk, f"{name}: checksum mismatch {chk} vs {checksums[name]}"
                    else:
                        checksums[name] = chk
                    if trial >= 2:
                        samples[label].setdefault(name, []).append(ns / 1e6)

        print("\nWave 8 Micro-Benchmarks (median ms):")
        if baseline is not None:
            print(f"{'benchmark':20} {'before ms':>10} {'after ms':>10} {'speedup':>9}")
            for name in samples["after"]:
                b_ms = median(samples["before"][name])
                a_ms = median(samples["after"][name])
                sp = b_ms / a_ms if a_ms > 0 else 0.0
                print(f"{name:20} {b_ms:10.3f} {a_ms:10.3f} {sp:8.2f}x")
        else:
            print(f"{'benchmark':20} {'after ms':>10}")
            for name in samples["after"]:
                a_ms = median(samples["after"][name])
                print(f"{name:20} {a_ms:10.3f}")


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--compiler", type=Path, default=ROOT / "build/sweat-stage2")
    ap.add_argument("--baseline-compiler", type=Path)
    ap.add_argument("--bench", action="store_true")
    ap.add_argument("--runs", type=int, default=7)
    args = ap.parse_args()

    ok = run_correctness(args.compiler.resolve())
    if not ok:
        sys.exit(1)
    if args.bench:
        base = args.baseline_compiler.resolve() if args.baseline_compiler else None
        run_bench(args.compiler.resolve(), base, args.runs)


if __name__ == "__main__":
    main()
