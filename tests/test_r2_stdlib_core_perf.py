#!/usr/bin/env python3
"""Round 2-A correctness, adversarial security, zero-leak & A/B benchmark suite
for core stdlib throughput optimizations:
  - std.json (parse, serialize, serialize_bounded)
  - std.http (parse_http_request, parse_http_response)
  - std.regex (literal / prefix / char-class / DFA / Pike VM / captures / ReDoS)
  - std.core.Map & Set (32-bit buckets, fast hashing, tombstones, CoW, 0 leaks)

Usage:
  python3 tests/test_r2_stdlib_core_perf.py --compiler ./build/sweat-stage2
  python3 tests/test_r2_stdlib_core_perf.py --compiler ./build/sweat-stage2 \\
      --bench --baseline /tmp/sweat-pre-c7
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
module r2_stdlib_core_test

use std.core (Map, Set)
use std.http (parse_http_request, parse_http_response)
use std.io (println)
use std.json (
  parse, parse_bounded, parse_unique_bounded, parse_rfc8259_strict,
  JsonLimits, J_NULL, J_BOOL, J_INT, J_NUMBER, J_STR, J_ARR, J_OBJ
)
use std.regex (Regex)
use std.rt (heap_live_count, f64_bits, to_int, to_u8, to_u64, to_usize)

// Deliberately pathological constant-hash key to stress collision chains,
// 7-bit fingerprint tag collisions, tombstones, compaction, and CoW.
struct ConstHashKey {
  id: Int
}

impl ConstHashKey {
  pub fn eq(ref self, ref other: ConstHashKey) -> Bool {
    self.id == other.id
  }
  pub fn hash(ref self) -> Int {
    42
  }
}

fn check_json_ok(s: String) -> Bool {
  match parse(s) {
    .ok(_) { true }
    .err(_) { false }
  }
}

fn check_json_err(s: String) -> Bool {
  match parse(s) {
    .ok(_) { false }
    .err(_) { true }
  }
}

fn test_json() io {
  // 1. Escapes, Unicode, UTF-16 surrogates, and long SWAR strings (>64 bytes)
  let esc_json = "{\"q\":\"a\\\"b\\\\c\\/d\\be\\ff\\ng\\rh\\ti\",\"u\":\"\\u0041\\u00e9\\u4e2d\",\"emoji\":\"\\uD83D\\uDE00\",\"long\":\"0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_tail\"}"
  let doc = parse(esc_json).unwrap()
  let root = doc.root
  assert doc.as_str(doc.obj_get(root, "q").unwrap()).unwrap() == "a\"b\\c/d\u{0008}e\u{000c}f\ng\rh\ti"
  assert doc.as_str(doc.obj_get(root, "u").unwrap()).unwrap() == "A\u{00e9}\u{4e2d}"
  assert doc.as_str(doc.obj_get(root, "emoji").unwrap()).unwrap() == "\u{1f600}"
  assert doc.as_str(doc.obj_get(root, "long").unwrap()).unwrap() == "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_tail"

  // Round-trip serialization + serialize_bounded exact byte boundary
  let ser = doc.serialize()
  let doc_rt = parse(ser).unwrap()
  assert doc_rt.serialize() == ser
  let exact = doc.serialize_bounded(ser.len()).unwrap()
  assert exact == ser
  if ser.len() > 0usize {
    match doc.serialize_bounded(ser.len() - 1usize) {
      .ok(_) { assert false }
      .err(_) {}
    }
  }

  // 2. Surrogate & escape & control-char & invalid UTF-8 rejections (RFC 8259)
  assert check_json_err("\"\\uD800\"")             // lone high surrogate
  assert check_json_err("\"\\uDC00\"")             // lone low surrogate
  assert check_json_err("\"\\uDC00\\uD800\"")      // reversed pair
  assert check_json_err("\"\\uD83D\\u0041\"")      // high + non-low
  assert check_json_err("\"\\u123\"")              // truncated \u
  assert check_json_err("\"\\u123g\"")             // bad hex
  assert check_json_err("\"\\x41\"")               // invalid escape
  assert check_json_err("\"unterminated")
  assert check_json_err("\"a\nb\"")                // raw LF control char
  assert check_json_err("\"a\tb\"")                // raw TAB control char
  assert check_json_err("\"a\rb\"")                // raw CR control char
  // Check raw control byte 0x01 and invalid UTF-8 byte 0xFF
  var ctrl_b = Bytes.from_string("\"a")
  (inout ctrl_b).push(1u8)
  (inout ctrl_b).push(34u8)
  assert check_json_err(ctrl_b.as_string())
  var bad_utf8 = Bytes.from_string("\"a")
  (inout bad_utf8).push(0xffu8)
  (inout bad_utf8).push(34u8)
  assert check_json_err(bad_utf8.as_string())

  // 3. Invalid numbers & exact numeric fidelity (-0.0, Int.min/max, U64.max, value_raw)
  assert check_json_err("01")
  assert check_json_err("-01")
  assert check_json_err(".5")
  assert check_json_err("1.")
  assert check_json_err("1e")
  assert check_json_err("1e+")
  assert check_json_err("+1")
  assert check_json_err("-")
  assert check_json_err("NaN")
  assert check_json_err("Infinity")
  assert check_json_err("[1,]")
  assert check_json_err("{\"a\":1,}")
  assert check_json_err("true false")

  let num_src = "[-0.0, 0.0, -9223372036854775808, 9223372036854775807, 18446744073709551615, 1.5e2]"
  let ndoc = parse(num_src).unwrap()
  let nroot = ndoc.root
  let neg_zero = ndoc.as_f64(ndoc.arr_get(nroot, 0usize).unwrap()).unwrap()
  let pos_zero = ndoc.as_f64(ndoc.arr_get(nroot, 1usize).unwrap()).unwrap()
  assert f64_bits(neg_zero) == 0x8000000000000000u64
  assert f64_bits(pos_zero) == 0u64
  assert ndoc.as_int(ndoc.arr_get(nroot, 2usize).unwrap()).unwrap() == -9223372036854775807 - 1
  assert ndoc.as_int(ndoc.arr_get(nroot, 3usize).unwrap()).unwrap() == 9223372036854775807
  assert ndoc.value_raw(num_src, ndoc.arr_get(nroot, 4usize).unwrap()).unwrap() == "18446744073709551615"
  assert ndoc.value_raw(num_src, ndoc.arr_get(nroot, 5usize).unwrap()).unwrap() == "1.5e2"
  assert ndoc.serialize() == "[-0.0,0.0,-9223372036854775808,9223372036854775807,18446744073709551615,1.5e2]"

  // 4. Nesting depth limits: 128 ok, 129 rejected (array and object)
  var arr128 = Bytes.with_capacity(260usize)
  var arr129 = Bytes.with_capacity(260usize)
  for _ in 0..128 { (inout arr128).push(91u8) }
  for _ in 0..128 { (inout arr128).push(93u8) }
  for _ in 0..129 { (inout arr129).push(91u8) }
  for _ in 0..129 { (inout arr129).push(93u8) }
  assert check_json_ok(arr128.as_string())
  assert check_json_err(arr129.as_string())

  var obj128 = Bytes.with_capacity(800usize)
  var obj129 = Bytes.with_capacity(800usize)
  for _ in 0..128 { (inout obj128).extend("{\"a\":") }
  (inout obj128).extend("0")
  for _ in 0..128 { (inout obj128).push(125u8) }
  for _ in 0..129 { (inout obj129).extend("{\"a\":") }
  (inout obj129).extend("0")
  for _ in 0..129 { (inout obj129).push(125u8) }
  assert check_json_ok(obj128.as_string())
  assert check_json_err(obj129.as_string())

  // 5. Duplicate keys (small <16, wide >16, raw & escaped) under strict/unique modes
  match parse_unique_bounded("{\"a\":1,\"a\":2}", 4096usize) {
    .ok(_) { assert false }
    .err(_) {}
  }
  match parse_rfc8259_strict("{\"a\":1,\"\\u0061\":2}", JsonLimits(max_bytes: 65536usize, max_nodes: 4096usize)) {
    .ok(_) { assert false }
    .err(_) {}
  }
  var wide_dup = Bytes.with_capacity(512usize)
  (inout wide_dup).push(123u8)
  for i in 0..24 {
    if i > 0 { (inout wide_dup).push(44u8) }
    (inout wide_dup).extend("\"k")
    (inout wide_dup).push_int(i)
    (inout wide_dup).extend("\":")
    (inout wide_dup).push_int(i)
  }
  (inout wide_dup).extend(",\"k12\":999}")
  match parse_unique_bounded(wide_dup.as_string(), 4096usize) {
    .ok(_) { assert false }
    .err(_) {}
  }

  // 6. Repeated-object & nested-array schema reuse + divergence + escaped-key guard
  var rep = Bytes.with_capacity(8192usize)
  (inout rep).push(91u8)
  for i in 0..64 {
    if i > 0 { (inout rep).push(44u8) }
    if i == 30 {
      // Schema divergence: reordered keys + different types
      (inout rep).extend("{\"extra\":true,\"id\":30,\"role\":\"admin\",\"score\":3.25,\"tags\":[\"x\",\"y\",\"z\"]}")
    } else if i == 40 {
      // Escaped key that must not confuse prior-key raw match
      (inout rep).extend("{\"\\u0069d\":40,\"role\":\"member\",\"score\":98.5,\"tags\":[\"alpha\",\"beta\"]}")
    } else {
      (inout rep).extend("{\"id\":")
      (inout rep).push_int(i)
      (inout rep).extend(",\"role\":\"member\",\"score\":98.5,\"tags\":[\"alpha\",\"beta\"]}")
    }
  }
  (inout rep).push(93u8)
  let rep_src = rep.as_string()
  let rep_doc = parse(rep_src).unwrap()
  let rarr = rep_doc.root
  assert rep_doc.arr_len(rarr) == 64usize
  for i in 0usize..64usize {
    let elem = rep_doc.arr_get(rarr, i).unwrap()
    assert rep_doc.as_int(rep_doc.obj_get(elem, "id").unwrap()).unwrap() == to_int(i)
    if i == 30usize {
      assert rep_doc.as_str(rep_doc.obj_get(elem, "role").unwrap()).unwrap() == "admin"
      assert rep_doc.as_bool(rep_doc.obj_get(elem, "extra").unwrap()).unwrap() == true
    } else {
      assert rep_doc.as_str(rep_doc.obj_get(elem, "role").unwrap()).unwrap() == "member"
      let tags = rep_doc.obj_get(elem, "tags").unwrap()
      assert rep_doc.arr_len(tags) == 2usize
      assert rep_doc.as_str(rep_doc.arr_get(tags, 0usize).unwrap()).unwrap() == "alpha"
      assert rep_doc.as_str(rep_doc.arr_get(tags, 1usize).unwrap()).unwrap() == "beta"
    }
  }
  let rep_ser = rep_doc.serialize()
  let rep_rt = parse(rep_ser).unwrap()
  assert rep_rt.serialize() == rep_ser
}

fn test_http() io {
  // 1. All 24 interned header keys (mixed case) + rehash verification:
  //    proves every precomputed map_hash_str digest matches live map_hash_str!
  let all_hdrs_raw = "POST /api/v2/items?x=1 HTTP/1.1\r\n" +
    "Host: api.example.com\r\n" +
    "Date: Fri, 25 Dec 2026 12:00:00 GMT\r\n" +
    "ETag: \"v1-abc\"\r\n" +
    "Accept: */*\r\n" +
    "Server: sweat-httpd\r\n" +
    "Cookie: sid=42\r\n" +
    "Origin: https://example.com\r\n" +
    "Upgrade: websocket\r\n" +
    "Referer: https://example.com/home\r\n" +
    "Location: /moved\r\n" +
    "User-Agent: sweat-test/1.0\r\n" +
    "Connection: keep-alive\r\n" +
    "Content-Type: application/json\r\n" +
    "X-Request-Id: req-999\r\n" +
    "Cache-Control: no-cache\r\n" +
    "Authorization: Bearer tok123\r\n" +
    "Content-Length: 11\r\n" +
    "Accept-Encoding: gzip\r\n" +
    "Accept-Language: en-US\r\n" +
    "X-Forwarded-For: 203.0.113.7\r\n" +
    "Transfer-Encoding: chunked\r\n" +
    "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n" +
    "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n" +
    "Sec-WebSocket-Version: 13\r\n" +
    "X-Custom-Header-Name: custom-val\r\n" +
    "\r\nhello world"
  let req = parse_http_request(all_hdrs_raw)
  assert req.method == "POST"
  assert req.path == "/api/v2/items?x=1"
  assert req.body == "hello world"
  assert req.headers.len() == 25usize
  let expected_keys: List[String] = [
    "host", "date", "etag", "accept", "server", "cookie", "origin",
    "upgrade", "referer", "location", "user-agent", "connection",
    "content-type", "x-request-id", "cache-control", "authorization",
    "content-length", "accept-encoding", "accept-language",
    "x-forwarded-for", "transfer-encoding", "sec-websocket-key",
    "sec-websocket-accept", "sec-websocket-version", "x-custom-header-name"
  ]
  for i in 0usize..expected_keys.len() {
    let k = expected_keys[i]
    assert req.headers.contains(k)
  }
  assert req.headers.get("host").unwrap() == "api.example.com"
  assert req.headers.get("accept").unwrap() == "*/*"
  assert req.headers.get("connection").unwrap() == "keep-alive"
  assert req.headers.get("content-type").unwrap() == "application/json"
  assert req.headers.get("cache-control").unwrap() == "no-cache"
  assert req.headers.get("accept-encoding").unwrap() == "gzip"
  assert req.headers.get("transfer-encoding").unwrap() == "chunked"
  assert req.headers.get("sec-websocket-version").unwrap() == "13"
  assert req.headers.get("x-custom-header-name").unwrap() == "custom-val"
  // Rehash recomputes map_hash_str on every key; every key must remain found and removable!
  var hcopy = req.headers
  (inout hcopy).rehash(128usize)
  for i in 0usize..expected_keys.len() {
    let k = expected_keys[i]
    assert hcopy.get(k).is_some()
    assert (inout hcopy).remove(k).is_some()
  }
  assert hcopy.is_empty()

  // 2. All interned methods + status texts + interned values
  let methods: List[String] = ["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS", "CONNECT", "MKCOL"]
  for i in 0usize..methods.len() {
    let m = methods[i]
    let r = parse_http_request(m + " / HTTP/1.1\r\nHost: x\r\n\r\n")
    assert r.method == m
    assert r.path == "/"
  }
  let r_ok = parse_http_response("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nConnection: close\r\nCache-Control: no-store\r\nContent-Length: 0\r\n\r\n")
  assert r_ok.status == 200 && r_ok.status_text == "OK"
  assert r_ok.headers.get("content-type").unwrap() == "text/plain"
  assert r_ok.headers.get("connection").unwrap() == "close"
  assert r_ok.headers.get("cache-control").unwrap() == "no-store"
  assert r_ok.headers.get("content-length").unwrap() == "0"
  assert parse_http_response("HTTP/1.1 201 Created\r\nContent-Type: text/html\r\n\r\n<p>hi</p>").status_text == "Created"
  assert parse_http_response("HTTP/1.1 404 Not Found\r\n\r\n").status_text == "Not Found"
  assert parse_http_response("HTTP/1.1 204 No Content\r\n\r\n").status_text == "No Content"
  assert parse_http_response("HTTP/1.1 400 Bad Request\r\n\r\n").status_text == "Bad Request"
  assert parse_http_response("HTTP/1.1 418 I'm a teapot\r\n\r\n").status_text == "I'm a teapot"

  // 3. Smuggling & RFC 9110/9112 adversarial header validation
  //    - space before colon rejected
  //    - invalid tchar in header name rejected
  //    - bare CR / \r\r\n inside header value rejected
  //    - control char (0x07, 0x00, 0x7f DEL) inside header value rejected
  //    - valid tchar symbols (!#$%&'*+-.^_`|~) accepted & OWS trimmed
  var adv = Bytes.from_string(
    "GET /sec HTTP/1.1\r\n" +
    "Host: good.test\r\n" +
    "Bad Space: 1\r\n" +
    "Bad(Paren): 2\r\n" +
    "Bare-CR: abc\rdef\r\n" +
    "Double-CR: xyz\r\r\n" +
    "Bell-Ctrl: hi"
  )
  (inout adv).push(7u8)
  (inout adv).extend("there\r\nDel-Ctrl: hi")
  (inout adv).push(127u8)
  (inout adv).extend("there\r\nNul-Ctrl: hi")
  (inout adv).push(0u8)
  (inout adv).extend("there\r\nValid!#$%&'*+-.^_`|~: \t val\twith\ttab \t \r\n\r\nbody")
  let areq = parse_http_request(adv.as_string())
  assert areq.headers.get("host").unwrap() == "good.test"
  assert areq.headers.get("bad space").is_none()
  assert areq.headers.get("bad(paren)").is_none()
  assert areq.headers.get("bare-cr").is_none()
  assert areq.headers.get("double-cr").is_none()
  assert areq.headers.get("bell-ctrl").is_none()
  assert areq.headers.get("del-ctrl").is_none()
  assert areq.headers.get("nul-ctrl").is_none()
  assert areq.headers.get("valid!#$%&'*+-.^_`|~").unwrap() == "val\twith\ttab"
  assert areq.headers.len() == 2usize
  assert areq.body == "body"

  // 4. Duplicate handshake headers comma-joined vs normal header overwrite
  let dup_req = parse_http_request(
    "GET /ws HTTP/1.1\r\n" +
    "Host: a.test\r\nHost: b.test\r\n" +
    "Connection: keep-alive\r\nConnection: Upgrade\r\n" +
    "Upgrade: h2c\r\nUpgrade: websocket\r\n" +
    "Sec-WebSocket-Key: k1\r\nSec-WebSocket-Key: k2\r\n" +
    "Sec-WebSocket-Version: 13\r\nSec-WebSocket-Version: 8\r\n" +
    "X-Dup: first\r\nX-Dup: second\r\n\r\n"
  )
  assert dup_req.headers.get("host").unwrap() == "a.test,b.test"
  assert dup_req.headers.get("connection").unwrap() == "keep-alive,Upgrade"
  assert dup_req.headers.get("upgrade").unwrap() == "h2c,websocket"
  assert dup_req.headers.get("sec-websocket-key").unwrap() == "k1,k2"
  assert dup_req.headers.get("sec-websocket-version").unwrap() == "13,8"
  assert dup_req.headers.get("x-dup").unwrap() == "second"

  // 5. Header cap (128): 135 headers -> 128 stored AND body after \r\n\r\n intact
  var many = Bytes.from_string("GET /cap HTTP/1.1\r\n")
  for i in 0..135 {
    (inout many).extend("X-H-")
    (inout many).push_int(i)
    (inout many).extend(": v")
    (inout many).push_int(i)
    (inout many).extend("\r\n")
  }
  (inout many).extend("\r\nTAIL_BODY")
  let mreq = parse_http_request(many.as_string())
  assert mreq.headers.len() == 128usize
  assert mreq.headers.get("x-h-0").unwrap() == "v0"
  assert mreq.headers.get("x-h-127").unwrap() == "v127"
  assert mreq.headers.get("x-h-128").is_none()
  assert mreq.body == "TAIL_BODY"

  // 6. Long header name (>64 and >128 bytes), bare-LF fallback, \n\n response separator
  let long_name = "X-Long-Header-Name-0123456789-ABCDEFGHIJKLMNOPQRSTUVWXYZ-0123456789-ABCDEFGHIJKLMNOPQRSTUVWXYZ"
  let long_req = parse_http_request("GET /long HTTP/1.1\r\n" + long_name + ": ok\r\n\r\n")
  assert long_req.headers.get("x-long-header-name-0123456789-abcdefghijklmnopqrstuvwxyz-0123456789-abcdefghijklmnopqrstuvwxyz").unwrap() == "ok"

  let lf_resp = parse_http_response("HTTP/1.1 200 OK\nX-Test: 1\n\nlf-body")
  assert lf_resp.status == 200 && lf_resp.headers.get("x-test").unwrap() == "1" && lf_resp.body == "lf-body"

  // When both \n\n and \r\n\r\n appear, \r\n\r\n wins
  let mixed_resp = parse_http_response("HTTP/1.1 200 OK\r\nX-A: 1\n\nX-B: 2\r\n\r\nreal-body")
  assert mixed_resp.body == "real-body"
  assert mixed_resp.headers.get("x-a").unwrap() == "1"
  assert mixed_resp.headers.get("x-b").unwrap() == "2"

  // Empty & minimal inputs do not crash
  let empty_req = parse_http_request("")
  assert empty_req.method == "" && empty_req.path == "/" && empty_req.headers.is_empty() && empty_req.body == ""
  let empty_resp = parse_http_response("")
  assert empty_resp.status == 0 && empty_resp.headers.is_empty() && empty_resp.body == ""
}

fn test_regex() io {
  // 1. Literal, prefix+class, class+class, bitmap prefilter, alternation
  let r_lit = Regex.compile("foo=123")
  let m_lit = r_lit.find("xxx foo=123 yyy").unwrap()
  assert m_lit.start == 4usize && m_lit.end == 11usize && m_lit.text == "foo=123"

  let r_pref = Regex.compile("foo=[0-9]+")
  let m_pref = r_pref.find("bar=1 foo=98765 baz").unwrap()
  assert m_pref.text == "foo=98765"

  let r_cls = Regex.compile("[a-z]+=[0-9]+")
  let m_cls = r_cls.find("... alpha=42 beta=99").unwrap()
  assert m_cls.text == "alpha=42"
  let m_cls2 = r_cls.find_at("... alpha=42 beta=99", m_cls.end).unwrap()
  assert m_cls2.text == "beta=99"

  let r_word = Regex.compile("\\w+")
  assert r_word.find("--- hello_42!").unwrap().text == "hello_42"

  let r_alt = Regex.compile("foo|bar|baz")
  assert r_alt.find("xx bar yy").unwrap().text == "bar"

  // 2. Subtle DFA vs Pike leftmost-first semantics (must match Pike VM exactly!)
  assert Regex.compile("").find("abc").unwrap().text == ""
  assert Regex.compile("a*").find("bbb").unwrap().text == ""
  assert Regex.compile("a*").find("aaab").unwrap().text == "aaa"
  assert Regex.compile("a?").find("ab").unwrap().text == "a"
  assert Regex.compile("a??").find("ab").unwrap().text == ""
  assert Regex.compile("a+?").find("aaa").unwrap().text == "a"
  assert Regex.compile("a*?b").find("aaab").unwrap().text == "aaab"
  assert Regex.compile("a(?:bc)?").find("ab").unwrap().text == "a"
  assert Regex.compile("a(?:bc)?").find("abac").unwrap().text == "a"
  assert Regex.compile("a(?:bc)?").find("abc").unwrap().text == "abc"
  // Leftmost-first alternation (non-DFA fallback)
  assert Regex.compile("a|ab").find("ab").unwrap().text == "a"
  assert Regex.compile("ab|a").find("ab").unwrap().text == "ab"
  assert Regex.compile("(?:a)?(?:ab)?").find("ab").unwrap().text == "a"
  assert Regex.compile("a+ab").find("aaab").unwrap().text == "aaab"
  assert Regex.compile("a{0,3}").find("aaaa").unwrap().text == "aaa"

  // 3. Captures, flags (?i)(?m)(?s), anchors ^/$, UTF-8 boundaries, expand
  let r_cap = Regex.compile("([a-z]+)=([0-9]+)")
  let mc = r_cap.find("k=123").unwrap()
  assert mc.group(1usize).unwrap() == "k"
  assert mc.group(2usize).unwrap() == "123"
  assert mc.expand("$2:$1").unwrap() == "123:k"

  let r_ic = Regex.compile("(?i)hello")
  assert r_ic.find("say HeLLo!").unwrap().text == "HeLLo"

  let r_ml = Regex.compile("(?m)^line2$")
  assert r_ml.find("line1\nline2\nline3").unwrap().text == "line2"

  let r_dot = Regex.compile("(?s)a.b")
  assert r_dot.find("a\nb").unwrap().text == "a\nb"

  let r_anc = Regex.compile("^foo$")
  assert r_anc.find("foo").is_some()
  assert r_anc.find("xfoo").is_none()
  assert r_anc.find("foox").is_none()

  // UTF-8 multi-byte scalar matching & invalid mid-codepoint find_at offset
  let utf8_s = "caf\u{00e9}=7"
  assert Regex.compile("caf.=[0-9]").find(utf8_s).unwrap().text == utf8_s
  assert Regex.compile("a").find_at("\u{00e9}a", 1usize).is_none()

  // 4. Adversarial ReDoS resilience (must complete linearly without backtracking blowup)
  let many_a = Bytes.filled(4096usize, 97u8)
  let s_a = many_a.as_string()
  assert Regex.compile("(a+)+b").find(s_a).is_none()
  assert Regex.compile("(?:a+)+b").find(s_a).is_none()
  assert Regex.compile("(a|a)*b").find(s_a).is_none()
  assert Regex.compile("((a|b)*)*c").find(s_a).is_none()
  assert Regex.compile("a+b").find(s_a).is_none()
}

fn test_map() io {
  // 1. Int keys: sequential, multiplicative, negatives, boundaries, updates
  var mi: Map[Int, Int] = Map.empty()
  for i in 0..20000 {
    let k = i * 2654435761
    (inout mi).set(k, i)
  }
  assert mi.len() == 20000usize
  var isum = 0
  for i in 0..20000 {
    let k = i * 2654435761
    isum += mi.get(k).unwrap()
  }
  assert isum == 199990000
  (inout mi).set(-9223372036854775807 - 1, -1)
  (inout mi).set(9223372036854775807, 1)
  assert mi.get(-9223372036854775807 - 1).unwrap() == -1
  assert mi.get(9223372036854775807).unwrap() == 1
  // Overwrite existing key
  (inout mi).set(0, 777777)
  assert mi.get(0).unwrap() == 777777
  assert mi.len() == 20002usize

  // 2. U64 keys
  var mu: Map[U64, Int] = Map.empty()
  (inout mu).set(0u64, 1)
  (inout mu).set(U64.max, 2)
  (inout mu).set(1u64 << 63u64, 3)
  assert mu.get(0u64).unwrap() == 1
  assert mu.get(U64.max).unwrap() == 2
  assert mu.get(1u64 << 63u64).unwrap() == 3

  // 3. String keys (lengths 0..64 + common-prefix suffix stress + Unicode)
  var ms: Map[String, Int] = Map.empty()
  (inout ms).set("", 999)
  (inout ms).set("a", 1)
  (inout ms).set("ab", 2)
  (inout ms).set("abc", 3)
  (inout ms).set("abcd", 4)
  (inout ms).set("abcdefgh", 8)
  (inout ms).set("abcdefghijklmnop", 16)
  (inout ms).set("caf\u{00e9}-\u{1f600}", 77)
  for i in 0..5000 {
    (inout ms).set("service.endpoint.route.key-" + i.to_string(), i)
  }
  assert ms.get("").unwrap() == 999
  assert ms.get("abcdefgh").unwrap() == 8
  assert ms.get("abcdefghijklmnop").unwrap() == 16
  assert ms.get("caf\u{00e9}-\u{1f600}").unwrap() == 77
  for i in 0..5000 {
    assert ms.get("service.endpoint.route.key-" + i.to_string()).unwrap() == i
  }
  assert ms.get("service.endpoint.route.miss-42").is_none()

  // 4. Pathological 100% hash collisions (256 distinct keys all hashing to 42)
  var mc: Map[ConstHashKey, Int] = Map.empty()
  for i in 0..256 {
    (inout mc).set(ConstHashKey(id: i), i * 10)
  }
  assert mc.len() == 256usize
  for i in 0..256 {
    assert mc.get(ConstHashKey(id: i)).unwrap() == i * 10
  }
  // Remove half (tombstones + compaction rehash), then re-insert
  for i in 0..128 {
    assert (inout mc).remove(ConstHashKey(id: i * 2)).unwrap() == i * 20
  }
  assert mc.len() == 128usize
  for i in 0..128 {
    assert mc.get(ConstHashKey(id: i * 2)).is_none()
    assert mc.get(ConstHashKey(id: i * 2 + 1)).unwrap() == (i * 2 + 1) * 10
  }
  for i in 0..128 {
    (inout mc).set(ConstHashKey(id: i * 2), i * 100)
  }
  assert mc.len() == 256usize
  for i in 0..128 {
    assert mc.get(ConstHashKey(id: i * 2)).unwrap() == i * 100
  }

  // 5. Tombstone reuse, grow_at clear & restore, CoW snapshot isolation
  var m1: Map[Int, String] = Map.with_capacity(32usize)
  for i in 0..30 { (inout m1).set(i, "v" + i.to_string()) }
  let snap = m1
  let ks_snap = m1.keys()
  let vs_snap = m1.values()
  // Mutate m1 while snap, ks_snap, vs_snap share backing buffers
  assert (inout m1).remove(5).unwrap() == "v5"
  assert (inout m1).remove(6).unwrap() == "v6"
  (inout m1).set(5, "reused5")
  (inout m1).set(999, "brandnew")
  (inout m1).set(0, "updated0")
  assert m1.get(5).unwrap() == "reused5"
  assert m1.get(6).is_none()
  assert m1.get(999).unwrap() == "brandnew"
  assert m1.get(0).unwrap() == "updated0"
  // Snapshot must remain completely unmodified!
  assert snap.len() == 30usize
  assert snap.get(0).unwrap() == "v0"
  assert snap.get(5).unwrap() == "v5"
  assert snap.get(6).unwrap() == "v6"
  assert snap.get(999).is_none()
  assert ks_snap.len() == 30usize && vs_snap.len() == 30usize && vs_snap[0usize] == "v0"

  // Also test detaching keys/vals when buckets RC == 1 (only keys() cloned!)
  var m_solo: Map[Int, Int] = Map.with_capacity(16usize)
  for i in 0..6 { (inout m_solo).set(i, i * 2) }
  let k_only = m_solo.keys()
  let v_only = m_solo.values()
  (inout m_solo).set(7, 14)
  (inout m_solo).set(0, 999)
  assert k_only.len() == 6usize && v_only.len() == 6usize && v_only[0usize] == 0
  assert m_solo.get(7).unwrap() == 14 && m_solo.get(0).unwrap() == 999

  // 6. insert / get_or_insert / merge / clear / Set ops
  var mm: Map[String, Int] = Map.empty()
  assert (inout mm).insert("a", 1).is_none()
  assert (inout mm).insert("a", 2).unwrap() == 1
  assert (inout mm).get_or_insert("a", 99) == 2
  assert (inout mm).get_or_insert("b", 99) == 99
  assert (inout mm).merge("b", 1, fn(old: Int, add: Int) -> Int { old + add }) == 100
  (inout mm).clear()
  assert mm.is_empty()

  var s1: Set[String] = Set.empty()
  var s2: Set[String] = Set.empty()
  for i in 0..200 { let _ = (inout s1).insert("item-" + i.to_string()) }
  for i in 100..300 { let _ = (inout s2).insert("item-" + i.to_string()) }
  assert s1.union(s2).len() == 300usize
  assert s1.intersection(s2).len() == 100usize
  assert s1.difference(s2).len() == 100usize
  assert s1.symmetric_difference(s2).len() == 200usize
}

fn main() io {
  test_json()
  assert heap_live_count() == 0
  test_http()
  assert heap_live_count() == 0
  test_regex()
  assert heap_live_count() == 0
  test_map()
  assert heap_live_count() == 0
  println("R2_STDLIB_CORE_CORRECTNESS_OK=1 LEAK_FREE=1")
}
'''

BENCH_SRC = r'''module r2_stdlib_core_bench

use std.core (Map)
use std.http (parse_http_request, parse_http_response)
use std.io (println)
use std.json (parse)
use std.regex (Regex)
use std.rt (heap_live_count, to_int, to_usize)
use std.time (monotonic_ns)

fn build_json_payload() -> String {
  // 5,000 realistic 5-field objects (~446 KB, 30,001 nodes)
  var b = Bytes.with_capacity(460000usize)
  (inout b).push(91u8)
  for i in 0..5000 {
    if i > 0 { (inout b).push(44u8) }
    (inout b).extend("{\"id\":")
    (inout b).push_int(i)
    (inout b).extend(",\"name\":\"user_")
    (inout b).push_int(i)
    (inout b).extend("\",\"email\":\"user_")
    (inout b).push_int(i)
    (inout b).extend("@example.com\",\"active\":true,\"score\":98.5}")
  }
  (inout b).push(93u8)
  b.as_string()
}

fn bench_json(payload: String) io -> (U64, U64, U64, Int, USize) {
  // Measure steady-state best-of-5 parse and best-of-10 serialize / serialize_bounded
  // so single-shot OS preemption jitter does not distort sub-millisecond timings.
  var jp_best: U64 = 999999999999u64
  var chk = 0
  for _ in 0..5 {
    let t0 = monotonic_ns()
    let d = parse(payload).unwrap()
    let t1 = monotonic_ns()
    if t1 - t0 < jp_best { jp_best = t1 - t0 }
    if chk == 0 {
      let root = d.root
      let n = d.arr_len(root)
      let first_id = d.as_int(d.obj_get(d.arr_get(root, 0usize).unwrap(), "id").unwrap()).unwrap()
      let last_id = d.as_int(d.obj_get(d.arr_get(root, 4999usize).unwrap(), "id").unwrap()).unwrap()
      chk = to_int(n) + first_id + last_id
    }
  }
  let doc = parse(payload).unwrap()
  let _ = doc.serialize()
  var js_best: U64 = 999999999999u64
  var jsb_best: U64 = 999999999999u64
  var ser_len: USize = 0usize
  for _ in 0..10 {
    let t0 = monotonic_ns()
    let ser = doc.serialize()
    let t1 = monotonic_ns()
    let ser_b = doc.serialize_bounded(1048576usize).unwrap()
    let t2 = monotonic_ns()
    if t1 - t0 < js_best { js_best = t1 - t0 }
    if t2 - t1 < jsb_best { jsb_best = t2 - t1 }
    assert ser.len() == ser_b.len()
    ser_len = ser.len()
  }
  (jp_best, js_best, jsb_best, chk + to_int(ser_len), payload.len())
}

fn bench_http_req() io -> (U64, Int) {
  let raw = "POST /api/v1/orders?limit=50 HTTP/1.1\r\n" +
    "Host: api.example.com\r\n" +
    "User-Agent: sweat-bench/1.0\r\n" +
    "Accept: */*\r\n" +
    "Connection: keep-alive\r\n" +
    "Content-Type: application/json\r\n" +
    "Content-Length: 27\r\n" +
    "\r\n{\"item\":\"widget\",\"qty\":42}"
  let t0 = monotonic_ns()
  var chk = 0
  for _ in 0..50000 {
    let r = parse_http_request(raw)
    chk += to_int(r.headers.len()) + to_int(r.path.len()) + to_int(r.body.len())
  }
  let dt = monotonic_ns() - t0
  (dt, chk)
}

fn bench_http_resp() io -> (U64, Int) {
  let raw = "HTTP/1.1 200 OK\r\n" +
    "Server: sweat-httpd\r\n" +
    "Content-Type: application/json\r\n" +
    "Content-Length: 27\r\n" +
    "Cache-Control: no-cache\r\n" +
    "Connection: keep-alive\r\n" +
    "\r\n{\"status\":\"ok\",\"count\":42}"
  let t0 = monotonic_ns()
  var chk = 0
  for _ in 0..50000 {
    let r = parse_http_response(raw)
    chk += r.status + to_int(r.headers.len()) + to_int(r.body.len())
  }
  let dt = monotonic_ns() - t0
  (dt, chk)
}

fn build_regex_haystack() -> String {
  // 32,768 hits of "foo=123 " = exactly 262,144 bytes (256 KiB)
  var b = Bytes.with_capacity(262144usize)
  for _ in 0..32768 {
    (inout b).extend("foo=123 ")
  }
  b.as_string()
}

fn bench_regex_pattern(hay: String, pat: String) io -> (U64, Int) {
  let rx = Regex.compile(pat)
  let n = hay.len()
  let t0 = monotonic_ns()
  var pos = 0usize
  var hits = 0
  var sum = 0
  while pos < n {
    match rx.find_at(hay, pos) {
      .some(m) {
        hits += 1
        sum += to_int(m.end - m.start)
        pos = m.end
      }
      .none { break }
    }
  }
  let dt = monotonic_ns() - t0
  (dt, hits * 100 + sum)
}

fn bench_map_int() io -> (U64, U64, Int) {
  var m: Map[Int, Int] = Map.empty()
  let t0 = monotonic_ns()
  var i = 0
  while i < 100000 {
    (inout m).set(i * 2654435761, i)
    i += 1
  }
  let t1 = monotonic_ns()
  var sum = 0
  i = 0
  while i < 100000 {
    match m.get(i * 2654435761) {
      .some(v) { sum += v }
      .none {}
    }
    i += 1
  }
  let t2 = monotonic_ns()
  (t1 - t0, t2 - t1, sum)
}

fn bench_map_str() io -> (U64, U64, Int) {
  var keys: List[String] = List.with_capacity(20000usize)
  for i in 0..20000 {
    (inout keys).push("service.endpoint.route.key-" + i.to_string())
  }
  var m: Map[String, Int] = Map.empty()
  let t0 = monotonic_ns()
  for i in 0usize..20000usize {
    (inout m).set(keys[i], to_int(i))
  }
  let t1 = monotonic_ns()
  var sum = 0
  for i in 0usize..20000usize {
    match m.get(keys[i]) {
      .some(v) { sum += v }
      .none {}
    }
  }
  let t2 = monotonic_ns()
  (t1 - t0, t2 - t1, sum)
}

fn run_suite(emit: Bool) io {
  let payload = build_json_payload()
  let (jp_ns, js_ns, jsb_ns, j_chk, j_bytes) = bench_json(payload)
  let (hrq_ns, hrq_chk) = bench_http_req()
  let (hrp_ns, hrp_chk) = bench_http_resp()
  let hay = build_regex_haystack()
  let (rl_ns, rl_chk) = bench_regex_pattern(hay, "foo=123")
  let (rp_ns, rp_chk) = bench_regex_pattern(hay, "foo=[0-9]+")
  let (rc_ns, rc_chk) = bench_regex_pattern(hay, "[a-z]+=[0-9]+")
  let (mi_ins, mi_get, mi_chk) = bench_map_int()
  let (ms_ins, ms_get, ms_chk) = bench_map_str()
  if emit {
    println("json_parse_427k " + (jp_ns / 1000u64).to_string() + " " + j_chk.to_string() + " " + j_bytes.to_string())
    println("json_serialize_427k " + (js_ns / 1000u64).to_string() + " " + j_chk.to_string() + " " + j_bytes.to_string())
    println("json_ser_bounded_427k " + (jsb_ns / 1000u64).to_string() + " " + j_chk.to_string() + " " + j_bytes.to_string())
    println("http_req_50k " + (hrq_ns / 1000u64).to_string() + " " + hrq_chk.to_string() + " 0")
    println("http_resp_50k " + (hrp_ns / 1000u64).to_string() + " " + hrp_chk.to_string() + " 0")
    println("regex_lit_256k " + (rl_ns / 1000u64).to_string() + " " + rl_chk.to_string() + " 262144")
    println("regex_pref_256k " + (rp_ns / 1000u64).to_string() + " " + rp_chk.to_string() + " 262144")
    println("regex_cls_256k " + (rc_ns / 1000u64).to_string() + " " + rc_chk.to_string() + " 262144")
    println("map_int_100k_ins " + (mi_ins / 1000u64).to_string() + " " + mi_chk.to_string() + " 0")
    println("map_int_100k_get " + (mi_get / 1000u64).to_string() + " " + mi_chk.to_string() + " 0")
    println("map_int_100k_tot " + ((mi_ins + mi_get) / 1000u64).to_string() + " " + mi_chk.to_string() + " 0")
    println("map_str_20k_tot " + ((ms_ins + ms_get) / 1000u64).to_string() + " " + ms_chk.to_string() + " 0")
  }
}

fn main() io {
  // Warm up allocator / page faults before timed run, then assert 0 leaks.
  run_suite(false)
  assert heap_live_count() == 0
  run_suite(true)
  assert heap_live_count() == 0
}
'''

WASI_RUNNER = r'''
const fs = require("fs");
const { WASI } = require("wasi");
(async () => {
  const wasi = new WASI({ version: "preview1", args: ["prog"], env: {} });
  const mod = await WebAssembly.compile(fs.readFileSync(process.argv[2]));
  const inst = await WebAssembly.instantiate(mod, { wasi_snapshot_preview1: wasi.wasiImport });
  wasi.start(inst);
})().catch((e) => { console.error(e); process.exit(1); });
'''


def run_cmd(cmd, **kwargs):
    return subprocess.run(cmd, text=True, capture_output=True, **kwargs)


def run_correctness(compiler: Path) -> int:
    passed = 0
    failed = 0

    def check(label: str, ok: bool, detail: str = ""):
        nonlocal passed, failed
        if ok:
            print(f"  PASS  {label}")
            passed += 1
        else:
            print(f"  FAIL  {label}: {detail}", file=sys.stderr)
            failed += 1

    with tempfile.TemporaryDirectory(prefix="r2_stdlib_core_") as td:
        tmp = Path(td)
        src = tmp / "r2_stdlib_core_test.swt"
        src.write_text(CORRECTNESS_SRC)

        # 1. x86-64 --release and --no-opt
        for flag in ("--release", "--no-opt"):
            out_bin = tmp / f"test_x64_{flag.lstrip('-')}"
            r = run_cmd([str(compiler), "build", str(src), flag, "--no-cache", "-o", str(out_bin)])
            check(f"build x86-64 {flag}", r.returncode == 0, r.stderr.strip())
            if r.returncode == 0:
                rr = run_cmd([str(out_bin)])
                ok = rr.returncode == 0 and "R2_STDLIB_CORE_CORRECTNESS_OK=1 LEAK_FREE=1" in rr.stdout
                check(f"run x86-64 {flag} (0 leaks)", ok, rr.stderr.strip() or rr.stdout.strip())

        # 2. AArch64 --release (QEMU)
        out_a64 = tmp / "test_a64"
        r = run_cmd([str(compiler), "build", str(src), "--target", "aarch64-linux", "--release", "--no-cache", "-o", str(out_a64)])
        check("build aarch64 --release", r.returncode == 0, r.stderr.strip())
        if r.returncode == 0 and QEMU:
            rr = run_cmd([QEMU, str(out_a64)])
            ok = rr.returncode == 0 and "R2_STDLIB_CORE_CORRECTNESS_OK=1 LEAK_FREE=1" in rr.stdout
            check("run aarch64 --release (qemu, 0 leaks)", ok, rr.stderr.strip() or rr.stdout.strip())

        # 3. WASM32 --release (Node WASI)
        out_wasm = tmp / "test_wasm.wasm"
        r = run_cmd([str(compiler), "build", str(src), "--target", "wasm32", "--release", "--no-cache", "-o", str(out_wasm)])
        check("build wasm32 --release", r.returncode == 0, r.stderr.strip())
        if r.returncode == 0 and NODE:
            runner = tmp / "run_wasi.js"
            runner.write_text(WASI_RUNNER)
            rr = run_cmd([NODE, str(runner), str(out_wasm)])
            ok = rr.returncode == 0 and "R2_STDLIB_CORE_CORRECTNESS_OK=1 LEAK_FREE=1" in rr.stdout
            check("run wasm32 --release (node WASI, 0 leaks)", ok, rr.stderr.strip() or rr.stdout.strip())

        # 4. examples/hello --release --strip exact sizes
        hello_x64 = tmp / "hello_x64"
        r = run_cmd([str(compiler), "build", str(ROOT / "examples/hello"), "--release", "--strip", "--no-cache", "-o", str(hello_x64)])
        sz_x64 = hello_x64.stat().st_size if r.returncode == 0 else -1
        check(f"examples/hello x86-64 --strip == 840 B (got {sz_x64} B)", r.returncode == 0 and sz_x64 == 840, r.stderr.strip())

        hello_a64 = tmp / "hello_a64"
        r = run_cmd([str(compiler), "build", str(ROOT / "examples/hello"), "--target", "aarch64-linux", "--release", "--strip", "--no-cache", "-o", str(hello_a64)])
        sz_a64 = hello_a64.stat().st_size if r.returncode == 0 else -1
        check(f"examples/hello aarch64 --strip == 792 B (got {sz_a64} B)", r.returncode == 0 and sz_a64 == 792, r.stderr.strip())

    print(f"\nRound 2-A correctness summary: {passed} passed, {failed} failed")
    return 0 if failed == 0 else 1


def parse_bench_output(stdout: str):
    out = {}
    for line in stdout.strip().splitlines():
        parts = line.split()
        if len(parts) == 4:
            out[parts[0]] = (int(parts[1]), int(parts[2]), int(parts[3]))
    return out


def run_bench(compiler: Path, baseline: Path, runs: int) -> int:
    with tempfile.TemporaryDirectory(prefix="r2_stdlib_bench_") as td:
        tmp = Path(td)
        src = tmp / "bench.swt"
        src.write_text(BENCH_SRC)
        bin_new = tmp / "bench_new"
        bin_old = tmp / "bench_old"

        for label, comp, out_bin in (("baseline", baseline, bin_old), ("candidate", compiler, bin_new)):
            r = run_cmd([str(comp), "build", str(src), "--release", "--no-cache", "-o", str(out_bin)])
            if r.returncode != 0:
                print(f"FAIL build {label} benchmark: {r.stderr}", file=sys.stderr)
                return 1

        old_samples = {}
        new_samples = {}
        old_meta = {}
        new_meta = {}

        # Interleaved A/B execution eliminates thermal/background drift bias.
        for _ in range(runs):
            ro = run_cmd([str(bin_old)])
            if ro.returncode != 0:
                print(f"FAIL run baseline benchmark: {ro.stderr}", file=sys.stderr)
                return 1
            rn = run_cmd([str(bin_new)])
            if rn.returncode != 0:
                print(f"FAIL run candidate benchmark: {rn.stderr}", file=sys.stderr)
                return 1
            po = parse_bench_output(ro.stdout)
            pn = parse_bench_output(rn.stdout)
            for k, (us, chk, nbytes) in po.items():
                old_samples.setdefault(k, []).append(us)
                old_meta[k] = (chk, nbytes)
            for k, (us, chk, nbytes) in pn.items():
                new_samples.setdefault(k, []).append(us)
                new_meta[k] = (chk, nbytes)

        print(f"\nRound 2-A Interleaved A/B Benchmark ({runs} runs, median & best us):")
        print(f"{'workload':24s} {'base med':>10s} {'new med':>10s} {'speedup':>8s}  {'base min':>10s} {'new min':>10s} {'notes'}")
        print("-" * 92)
        mismatches = 0
        for k in old_samples:
            o_chk, o_bytes = old_meta[k]
            n_chk, n_bytes = new_meta[k]
            if o_chk != n_chk or o_bytes != n_bytes:
                print(f"MISMATCH on {k}: baseline=({o_chk},{o_bytes}) vs candidate=({n_chk},{n_bytes})", file=sys.stderr)
                mismatches += 1
            o_med = median(old_samples[k])
            n_med = median(new_samples[k])
            o_min = min(old_samples[k])
            n_min = min(new_samples[k])
            sp = (o_med / n_med) if n_med > 0 else 0.0
            note = ""
            if n_bytes > 0 and k.startswith("json_"):
                mb_s = (n_bytes / 1e6) / (n_med / 1e6) if n_med > 0 else 0.0
                base_mb_s = (o_bytes / 1e6) / (o_med / 1e6) if o_med > 0 else 0.0
                note = f"{base_mb_s:.1f} -> {mb_s:.1f} MB/s"
            print(f"{k:24s} {o_med:8.0f}us {n_med:8.0f}us {sp:7.2f}x  {o_min:8.0f}us {n_min:8.0f}us  {note}")

        if mismatches > 0:
            return 1
        print("\nAll A/B benchmark checksums matched identically (0 heap leaks).")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--compiler", type=Path, default=ROOT / "build/sweat-stage2")
    ap.add_argument("--bench", action="store_true", help="Run A/B benchmark suite")
    ap.add_argument("--baseline", type=Path, default=Path("/tmp/sweat-pre-c7"),
                    help="Baseline compiler binary for --bench")
    ap.add_argument("--runs", type=int, default=5, help="Interleaved A/B runs")
    args = ap.parse_args()

    compiler = args.compiler.resolve()
    if not compiler.exists():
        print(f"ERROR: compiler not found: {compiler}", file=sys.stderr)
        return 2

    rc = run_correctness(compiler)
    if rc != 0:
        return rc

    if args.bench:
        baseline = args.baseline.resolve()
        if not baseline.exists():
            print(f"ERROR: baseline compiler not found: {baseline}", file=sys.stderr)
            return 2
        rc = run_bench(compiler, baseline, args.runs)
    return rc


if __name__ == "__main__":
    sys.exit(main())
