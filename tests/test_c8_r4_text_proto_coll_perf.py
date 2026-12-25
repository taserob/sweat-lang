#!/usr/bin/env python3
"""
Campaign 8 Round 4-B: Text Formats, Datetime, Unicode, Wire Protocols & Collections
Correctness, Adversarial Hardening, Cross-Target Parity & A/B Perf Suite.

Verifies:
  1. Correctness, adversarial/malformed rejection, and 0 heap leaks (`heap_live_count() == 0`) across:
     - std.datetime (RFC 3339, RFC 2822, ISO Date/Time/LocalDateTime, leap years, pre-1970, bad inputs)
     - std.unicode (UTF-8 validation, char_count, to/from_codepoints, categories, overlong/surrogate/out-of-range)
     - std.xml (XmlReader, parse_document DOM, namespaces, escape_text/attr, XmlWriter, XXE/depth/malformed)
     - std.toml (parse, parse_with_limits, to_toml_string, dup keys, depth/size caps, bare CR, overflow)
     - std.quic (varint 1/2/4/8B + overflow/trunc, frames, HP mask, short packet, QPACK, HTTP/3)
     - std.mail (qp_encode/decode, dot_stuff, RFC 5322 build/parse, CRLF injection & bad QP rejection)
     - std.collections (Deque wraparound/reserve/clear, BitSet word ops, BTreeMap CoW, BloomFilter,
       UnionFind, dijkstra, toposort, lower_bound/upper_bound)
  2. Cross-target bit-exact parity (@forbid(unsafe)):
     - x86_64-linux --release (zero-libc static PIE ELF)
     - x86_64-linux --no-opt
     - aarch64-linux --release (qemu-aarch64-static)
     - wasm32 --release (Node WASI)
     - Differential parity vs --baseline (if provided)
  3. Binary size & ELF security gate: examples/hello --release --strip == 840 B (x86-64) / 792 B (AArch64).
  4. --bench: A/B throughput/latency benchmarks vs --baseline (default /tmp/sweat-pre-c8).
"""

import argparse
import os
import statistics
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
from elf_checks import assert_zero_libc_pie
from test_backends import NODE, QEMU, run_wasm_wasi

PASS = 0
FAIL = 0


def check(cond: bool, name: str, detail: str = ""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  [PASS] {name}")
    else:
        FAIL += 1
        print(f"  [FAIL] {name}")
        if detail:
            print(f"         {detail}")


PARITY_SRC = r'''@forbid(unsafe)
module c8_r4_parity

use std.io (println)
use std.rt (heap_live_count, to_u8, to_u32, to_u64, to_int, to_usize, wrapping_add, wrapping_mul)
use std.datetime (
  Date, Time, DateTime, OffsetDateTime, LocalDateTime,
  is_leap_year, days_in_month, days_from_civil, civil_from_days,
  parse_rfc3339, parse_rfc3339_utc, format_rfc3339, format_rfc3339_offset,
  parse_rfc2822, format_rfc2822, format_rfc2822_offset,
  parse_local_date, parse_local_time, parse_local_datetime
)
use std.unicode (
  is_valid_utf8, is_valid_utf8_str, is_valid_scalar, encode_utf8, char_to_utf8,
  utf8_char_count, to_codepoints, from_codepoints,
  general_category, is_letter, is_decimal_digit, is_ident_start, is_ident_continue,
  to_lowercase, to_uppercase
)
use std.xml (XmlReader, XmlWriter, parse_document, escape_text, escape_attr)
use std.toml (parse, parse_with_limits, to_toml_string)
use std.quic (
  varint_len, varint_push, varint_encode, varint_decode,
  derive_initial_secrets, make_packet_nonce, header_protect_mask,
  protect_short_packet, unprotect_short_packet,
  QuicFrame, encode_frame, decode_frames,
  Http3Header, qpack_encode_headers, qpack_decode_headers,
  h3_encode_frame, h3_decode_frames,
  h3_encode_request_bytes, h3_parse_request,
  h3_encode_response_bytes, h3_parse_response
)
use std.mail (
  EmailMessage, qp_encode, qp_decode, dot_stuff, parse_rfc5322,
  validate_header_safe, validate_smtp_addr, validate_header_name
)
use std.collections (
  Deque, BitSet, BTreeMap, BloomFilter, UnionFind,
  dijkstra, toposort, lower_bound, upper_bound
)

fn is_err_dt(s: String) -> Bool {
  match parse_rfc3339(s) {
    .ok(_) { false }
    .err(_) { true }
  }
}

fn is_err_r2822(s: String) -> Bool {
  match parse_rfc2822(s) {
    .ok(_) { false }
    .err(_) { true }
  }
}

fn is_err_xml(s: String) -> Bool {
  match parse_document(s) {
    .ok(_) { false }
    .err(_) { true }
  }
}

fn is_err_toml(s: String) -> Bool {
  match parse(s) {
    .ok(_) { false }
    .err(_) { true }
  }
}

fn check_datetime() io -> U64 {
  var acc: U64 = 0u64

  assert is_leap_year(2000) && is_leap_year(2024) && !is_leap_year(1900) && !is_leap_year(2025)
  assert days_in_month(2024, 2) == 29 && days_in_month(2025, 2) == 28 && days_in_month(2025, 4) == 30 && days_in_month(2025, 7) == 31

  let cases: List[String] = List.from([
    "1970-01-01T00:00:00Z",
    "2026-12-25T17:06:31Z",
    "2024-02-29T23:59:59.123456789Z",
    "2024-02-29t01:02:03.5+05:30",
    "1969-12-31T23:59:59Z",
    "1900-03-01 08:15:30-07:00",
    "0001-01-01T00:00:00Z",
    "9999-12-31T23:59:59.999999999+00:00",
    "2025-07-04T12:00:00.000100-04:00"
  ])
  var i: USize = 0usize
  while i < cases.len() {
    match parse_rfc3339(cases[i]) {
      .ok(odt) {
        let fmt = odt.to_rfc3339()
        match parse_rfc3339(fmt) {
          .ok(odt2) {
            assert odt2.datetime.secs == odt.datetime.secs
            assert odt2.datetime.nanos == odt.datetime.nanos
            assert odt2.offset_secs == odt.offset_secs
          }
          .err(_) { assert false }
        }
        let ufmt = format_rfc3339(odt.datetime)
        match parse_rfc3339_utc(ufmt) {
          .ok(dt2) {
            assert dt2.secs == odt.datetime.secs && dt2.nanos == odt.datetime.nanos
          }
          .err(_) { assert false }
        }
        let d_iso = odt.date().to_iso_string()
        let t_iso = odt.time().to_iso_string()
        match parse_local_date(d_iso) {
          .ok(d2) { assert d2.year == odt.date().year && d2.month == odt.date().month && d2.day == odt.date().day }
          .err(_) { assert false }
        }
        match parse_local_time(t_iso) {
          .ok(t2) { assert t2.hour == odt.time().hour && t2.minute == odt.time().minute && t2.second == odt.time().second && t2.nanos == odt.time().nanos }
          .err(_) { assert false }
        }
        acc = wrapping_add(wrapping_mul(acc, 131u64), to_u64(odt.datetime.secs) ^ to_u64(odt.datetime.nanos) ^ to_u64(fmt.len()))
      }
      .err(_) { assert false }
    }
    i += 1usize
  }

  /* RFC 2822 valid + round-trip */
  let r2822_cases: List[String] = List.from([
    "Thu, 01 Jan 1970 00:00:00 +0000",
    "Fri, 25 Dec 2026 11:06:31 -0600",
    "Thu, 29 Feb 2024 12:34:56 +0530",
    "Sun, 31 Dec 2023 23:59:59 GMT",
    "04 Jul 2025 09:05:00 EST"
  ])
  i = 0usize
  while i < r2822_cases.len() {
    match parse_rfc2822(r2822_cases[i]) {
      .ok(odt) {
        let s2 = odt.to_rfc2822()
        match parse_rfc2822(s2) {
          .ok(odt2) {
            assert odt2.datetime.secs == odt.datetime.secs && odt2.offset_secs == odt.offset_secs
          }
          .err(_) { assert false }
        }
        acc = wrapping_add(wrapping_mul(acc, 131u64), to_u64(odt.datetime.secs) ^ to_u64(s2.len()))
      }
      .err(_) { assert false }
    }
    i += 1usize
  }

  /* Adversarial invalid RFC 3339 & RFC 2822 inputs */
  assert is_err_dt("")
  assert is_err_dt("2025-02-29T00:00:00Z")
  assert is_err_dt("2024-02-30T00:00:00Z")
  assert is_err_dt("2024-13-01T00:00:00Z")
  assert is_err_dt("2024-00-10T00:00:00Z")
  assert is_err_dt("2024-01-01T24:00:00Z")
  assert is_err_dt("2024-01-01T00:60:00Z")
  assert is_err_dt("2024-01-01T00:00:60Z")
  assert is_err_dt("2024-01-01T00:00:00+24:00")
  assert is_err_dt("2024-01-01T00:00:00+00:60")
  assert is_err_dt("2024-01-01T00:00:00.Z")
  assert is_err_dt("2024-01-01T00:00:00Zextra")
  assert is_err_dt("2024-01-01T00:00:00")
  assert is_err_dt("202a-01-01T00:00:00Z")
  assert is_err_r2822("")
  assert is_err_r2822("Not, 01 Jan 2024 00:00:00 +0000")
  assert is_err_r2822("Mon, 31 Feb 2024 00:00:00 +0000")
  assert is_err_r2822("Mon, 01 Foo 2024 00:00:00 +0000")
  assert is_err_r2822("Mon, 01 Jan 2024 25:00:00 +0000")

  println("DT_ACC=" + String.from_u64(acc))
  acc
}

fn push_bytes_arr(arr: List[U8]) -> Bytes {
  var b = Bytes.with_capacity(arr.len())
  var i: USize = 0usize
  while i < arr.len() {
    (inout b).push(arr[i])
    i += 1usize
  }
  b
}

fn check_unicode() io -> U64 {
  var acc: U64 = 0u64

  /* Pure ASCII across SWAR boundaries (0..100 bytes) */
  var ascii_b = Bytes.with_capacity(128usize)
  var k: USize = 0usize
  while k < 100usize {
    let s = String.from_bytes(ascii_b.copy_range(0usize, ascii_b.len()))
    assert is_valid_utf8(ascii_b)
    assert is_valid_utf8_str(s)
    assert utf8_char_count(s) == k
    let cps = to_codepoints(s)
    assert cps.len() == k
    assert from_codepoints(cps) == s
    acc = wrapping_add(acc, to_u64(cps.len()))
    (inout ascii_b).push(to_u8(32usize + (k % 95usize)))
    k += 1usize
  }

  /* Mixed ASCII + 2-byte + 3-byte + 4-byte UTF-8 at SWAR boundary offsets */
  let prefix32 = "0123456789abcdef0123456789abcdef"
  let samples: List[String] = List.from([
    "",
    "hello world",
    prefix32 + "café naïve résumé — 日本語 🚀✨ " + prefix32,
    "é" + prefix32,
    "0123456é" + prefix32,
    "01234567é" + prefix32,
    "0123456789abcdef0123456789abcde🚀" + prefix32,
    "αβγδεζηθικλμνξοπρστυφχψω 🌍🌎🌏"
  ])
  var si: USize = 0usize
  while si < samples.len() {
    let s = samples[si]
    assert is_valid_utf8_str(s)
    let cps = to_codepoints(s)
    assert utf8_char_count(s) == cps.len()
    let rebuilt = from_codepoints(cps)
    assert rebuilt == s
    var enc = Bytes.empty()
    var ci: USize = 0usize
    while ci < cps.len() {
      assert encode_utf8(cps[ci], inout enc)
      assert char_to_utf8(cps[ci]).len() >= 1usize
      acc = wrapping_add(wrapping_mul(acc, 31u64), to_u64(cps[ci]))
      ci += 1usize
    }
    assert String.from_bytes(enc) == s
    si += 1usize
  }

  /* Categories & ASCII fast tables */
  assert is_letter(65u32) && is_letter(122u32) && !is_letter(48u32)
  assert is_decimal_digit(48u32) && is_decimal_digit(57u32) && !is_decimal_digit(65u32)
  assert is_ident_start(95u32) && is_ident_start(65u32) && !is_ident_start(48u32)
  assert is_ident_continue(48u32) && is_ident_continue(95u32)
  assert general_category(65u32) != general_category(97u32)
  assert to_lowercase("HeLLo-123_XYZ") == "hello-123_xyz"
  assert to_uppercase("HeLLo-123_xyz") == "HELLO-123_XYZ"

  /* Adversarial invalid UTF-8: overlongs, surrogates, >U+10FFFF, truncated, stray cont */
  let bad_seqs: List[List[U8]] = List.from([
    List.from([0x80u8]),
    List.from([0xbfu8]),
    List.from([0xc0u8, 0x80u8]),
    List.from([0xc1u8, 0xbfu8]),
    List.from([0xc2u8]),
    List.from([0xc2u8, 0x41u8]),
    List.from([0xe0u8, 0x80u8, 0x80u8]),
    List.from([0xe0u8, 0x9fu8, 0xbfu8]),
    List.from([0xedu8, 0xa0u8, 0x80u8]),
    List.from([0xedu8, 0xbfu8, 0xbfu8]),
    List.from([0xe2u8, 0x82u8]),
    List.from([0xf0u8, 0x80u8, 0x80u8, 0x80u8]),
    List.from([0xf0u8, 0x8fu8, 0xbfu8, 0xbfu8]),
    List.from([0xf4u8, 0x90u8, 0x80u8, 0x80u8]),
    List.from([0xf5u8, 0x80u8, 0x80u8, 0x80u8]),
    List.from([0xf0u8, 0x9fu8, 0x98u8]),
    List.from([0xfeu8]),
    List.from([0xffu8])
  ])
  var bi: USize = 0usize
  while bi < bad_seqs.len() {
    let raw = push_bytes_arr(bad_seqs[bi])
    assert !is_valid_utf8(raw)
    /* Also embed after 33 ASCII bytes so 32-byte SWAR runs before hitting bad byte */
    let pad_s = prefix32 + "A"
    var padded = pad_s.as_bytes()
    (inout padded).extend(raw)
    assert !is_valid_utf8(padded)
    bi += 1usize
  }
  assert !is_valid_scalar(0xd800u32) && !is_valid_scalar(0xdfffu32) && !is_valid_scalar(0x110000u32)
  var dummy = Bytes.empty()
  assert !encode_utf8(0xd800u32, inout dummy)
  assert !encode_utf8(0x110000u32, inout dummy)
  assert char_to_utf8(0xd800u32) == "\u{fffd}"

  println("UNI_ACC=" + String.from_u64(acc))
  acc
}

fn check_xml_toml() io -> U64 {
  var acc: U64 = 0u64

  /* XML: writer -> escape -> DOM + streaming reader round-trip */
  var w = XmlWriter.new()
  (inout w).xml_decl("1.0", "UTF-8")
  (inout w).start_element("catalog")
  (inout w).attr("xmlns:bk", "urn:books")
  (inout w).attr("note", "a < b & c > \"d\" 'e'\t\n")
  var j = 0
  while j < 10 {
    (inout w).start_element("bk:item")
    (inout w).attr("id", String.from_int(j))
    (inout w).text("Book #" + String.from_int(j) + " & <title> > ok")
    (inout w).end_element()
    j += 1
  }
  (inout w).cdata("raw ]]> split & kept")
  (inout w).comment("clean comment")
  let xml_str = (inout w).finish()

  assert escape_text("plain ascii text without specials 0123456789") == "plain ascii text without specials 0123456789"
  assert escape_text("a & b < c > d") == "a &amp; b &lt; c &gt; d"
  assert escape_attr("plain_attr_0123456789") == "plain_attr_0123456789"
  assert escape_attr("x=\"1\" & '2'\n") == "x=&quot;1&quot; &amp; &apos;2&apos;&#10;"

  match parse_document(xml_str) {
    .ok(doc) {
      assert doc.node_count() >= 20usize
      assert doc.name(doc.root_id()) == "catalog"
      acc = wrapping_add(acc, to_u64(doc.node_count()))
    }
    .err(_) { assert false }
  }

  /* Adversarial XML rejections */
  assert is_err_xml("")
  assert is_err_xml("<a><b></a></b>")
  assert is_err_xml("<a attr=\"unterminated>")
  assert is_err_xml("<a>bad ]]> text</a>")
  assert is_err_xml("<!DOCTYPE x [<!ENTITY lol \"abc\">]><x>&lol;</x>")
  assert is_err_xml("<a>\x01</a>")
  var deep_xml = Bytes.empty()
  var d = 0
  while d < 300 { (inout deep_xml).extend("<a>"); d += 1 }
  d = 0
  while d < 300 { (inout deep_xml).extend("</a>"); d += 1 }
  assert is_err_xml(String.from_bytes(deep_xml))

  /* TOML: parse -> serialize -> reparse */
  let toml_src = "# config comment with unicode café\n" +
    "title = \"Sweat TOML Test\"\n" +
    "count = 1_000_000\n" +
    "hex_v = 0xdead_beef\n" +
    "ratio = 3.141592653589793\n" +
    "flag = true\n" +
    "ts = 2026-12-25T17:06:31.5Z\n" +
    "lit = 'C:\\Users\\sweat\\path'\n" +
    "ml = \"\"\"\nline one\nline \"two\"\n\"\"\"\n" +
    "[server]\n" +
    "host = \"127.0.0.1\"\n" +
    "ports = [80, 443, 8443]\n" +
    "meta = { env = \"prod\", retries = 3 }\n" +
    "[[workers]]\nname = \"w0\"\nthreads = 4\n" +
    "[[workers]]\nname = \"w1\"\nthreads = 8\n"

  match parse(toml_src) {
    .ok(doc) {
      let ser = to_toml_string(doc)
      match parse(ser) {
        .ok(doc2) {
          let ser2 = to_toml_string(doc2)
          assert ser == ser2
          acc = wrapping_add(wrapping_mul(acc, 131u64), to_u64(ser.len()))
        }
        .err(_) { assert false }
      }
    }
    .err(_) { assert false }
  }

  /* Adversarial TOML rejections */
  assert is_err_toml("a = 1\na = 2\n")
  assert is_err_toml("a = 9999999999999999999999999999\n")
  assert is_err_toml("d = 2025-02-29\n")
  assert is_err_toml("s = \"bad\x01ctrl\"\n")
  assert is_err_toml("a = 1\r b = 2\n")
  assert is_err_toml("a = 01\n")
  assert is_err_toml("a = 1.\n")
  assert is_err_toml("a = 1e\n")
  match parse_with_limits("a = [[[[[1]]]]]\n", 2, 1024usize) {
    .ok(_) { assert false }
    .err(_) {}
  }

  println("XML_TOML_ACC=" + String.from_u64(acc))
  acc
}

fn check_proto() io -> U64 {
  var acc: U64 = 0u64

  /* QUIC varint boundary round-trip */
  let vvals: List[U64] = List.from([
    0u64, 1u64, 63u64, 64u64, 16383u64, 16384u64,
    1073741823u64, 1073741824u64, 4611686018427387903u64
  ])
  var vi: USize = 0usize
  while vi < vvals.len() {
    let v = vvals[vi]
    match varint_encode(v) {
      .ok(enc) {
        assert enc.len() == varint_len(v)
        match varint_decode(enc, 0usize) {
          .ok(dec) {
            assert dec.value == v && dec.next_pos == enc.len()
            acc = wrapping_add(wrapping_mul(acc, 131u64), dec.value)
          }
          .err(_) { assert false }
        }
      }
      .err(_) { assert false }
    }
    vi += 1usize
  }
  /* Adversarial QUIC varint overflow & truncation */
  match varint_encode(4611686018427387904u64) {
    .ok(_) { assert false }
    .err(_) {}
  }
  let trunc_v = push_bytes_arr(List.from([0x80u8, 0x01u8]))
  match varint_decode(trunc_v, 0usize) {
    .ok(_) { assert false }
    .err(_) {}
  }

  /* QUIC frames + HP mask + short packet AEAD round-trip */
  var fbuf = Bytes.empty()
  let payload_s = "hello-quic-stream-payload-0123456789abcdef".as_bytes()
  match encode_frame(inout fbuf, QuicFrame.ping()) { .ok(_) {} .err(_) { assert false } }
  match encode_frame(inout fbuf, QuicFrame.ack(42u64, 7u64)) { .ok(_) {} .err(_) { assert false } }
  match encode_frame(inout fbuf, QuicFrame.crypto(0u64, payload_s)) { .ok(_) {} .err(_) { assert false } }
  match encode_frame(inout fbuf, QuicFrame.stream(4u64, 128u64, true, payload_s)) { .ok(_) {} .err(_) { assert false } }
  match decode_frames(fbuf) {
    .ok(fs) {
      assert fs.len() == 4usize
      assert fs[3].stream_id == 4u64 && fs[3].offset == 128u64 && fs[3].fin && fs[3].data.len() == payload_s.len()
      acc = wrapping_add(acc, to_u64(fs.len()))
    }
    .err(_) { assert false }
  }

  let dcid = "12345678".as_bytes()
  let init_sec = derive_initial_secrets(dcid)
  let sample = "0123456789abcdef".as_bytes()
  match header_protect_mask(init_sec.client_keys, sample) {
    .ok(mask) {
      assert mask.len() == 5usize
      acc = wrapping_add(wrapping_mul(acc, 131u64), to_u64(mask[0]) ^ to_u64(mask[4]))
    }
    .err(_) { assert false }
  }
  let nonce = make_packet_nonce(init_sec.client_keys.iv, 12345u64)
  assert nonce.len() == 12usize
  match protect_short_packet(dcid, 7u64, fbuf, init_sec.client_keys) {
    .ok(pkt) {
      match unprotect_short_packet(pkt, dcid.len(), init_sec.client_keys) {
        .ok(up) {
          assert up.pn == 7u64 && up.payload.len() == fbuf.len()
          acc = wrapping_add(acc, to_u64(pkt.len()))
        }
        .err(_) { assert false }
      }
    }
    .err(_) { assert false }
  }

  /* HTTP/3 + QPACK static & literal & sensitive headers */
  var hdrs: List[Http3Header] = List.empty()
  (inout hdrs).push(Http3Header(name: "content-type", value: "application/json"))
  (inout hdrs).push(Http3Header(name: "accept-encoding", value: "gzip, deflate, br"))
  (inout hdrs).push(Http3Header(name: "x-request-id", value: "req-9988776655"))
  (inout hdrs).push(Http3Header(name: "authorization", value: "Bearer secret-token"))
  let body = "{\"ok\":true,\"items\":[1,2,3]}".as_bytes()
  match h3_encode_request_bytes("POST", "https", "api.example.com", "/v1/events", hdrs, body) {
    .ok(wire) {
      match h3_parse_request(0u64, wire) {
        .ok(req) {
          assert req.method == "POST" && req.scheme == "https" && req.authority == "api.example.com" && req.path == "/v1/events"
          assert req.headers.len() == 4usize && req.body.len() == body.len()
          acc = wrapping_add(wrapping_mul(acc, 131u64), to_u64(wire.len()))
        }
        .err(_) { assert false }
      }
    }
    .err(_) { assert false }
  }
  match h3_encode_response_bytes(200, hdrs, body) {
    .ok(rwire) {
      match h3_parse_response(rwire) {
        .ok(resp) {
          assert resp.status == 200 && resp.headers.len() == 4usize && resp.body.len() == body.len()
          acc = wrapping_add(acc, to_u64(rwire.len()))
        }
        .err(_) { assert false }
      }
    }
    .err(_) { assert false }
  }

  /* Adversarial QPACK Huffman invalid padding */
  let bad_qpack = push_bytes_arr(List.from([0x00u8, 0x00u8, 0x28u8, 0x01u8, 0x00u8, 0x81u8, 0x00u8]))
  match qpack_decode_headers(bad_qpack) {
    .ok(_) { assert false }
    .err(_) {}
  }

  /* std.mail: QP, dot_stuff, RFC 5322, CRLF injection reject */
  let qp_src = "Hello = café world!\r\nLine 2 with trailing space   \r\n.dot-line\r\n".as_bytes()
  let qp_s = qp_encode(qp_src)
  match qp_decode(qp_s) {
    .ok(dec) { assert dec.len() == qp_src.len() }
    .err(_) { assert false }
  }
  match qp_decode("bad=ZZhex") { .ok(_) { assert false } .err(_) {} }
  match qp_decode("trunc=A") { .ok(_) { assert false } .err(_) {} }

  let ds = dot_stuff("line1\r\n.hidden\r\n..double\r\n")
  assert ds.contains("\r\n..hidden\r\n...double\r\n")

  let msg = EmailMessage.new("alice@example.com", "bob@example.com", "Campaign 8 Report")
    .with_date("Fri, 25 Dec 2026 17:06:31 +0000")
    .with_text("Body line 1\r\nBody line 2\r\n")
  match msg.to_rfc5322() {
    .ok(raw) {
      match parse_rfc5322(raw) {
        .ok(parsed) {
          assert parsed.subject == "Campaign 8 Report"
          acc = wrapping_add(wrapping_mul(acc, 131u64), to_u64(raw.len()))
        }
        .err(_) { assert false }
      }
    }
    .err(_) { assert false }
  }
  match validate_header_safe("ok\r\nBcc: evil@attacker.tld") { .ok(_) { assert false } .err(_) {} }
  match validate_smtp_addr("a@b.com\r\nRCPT TO:<c@d.com>") { .ok(_) { assert false } .err(_) {} }
  match validate_header_name("Bad Header") { .ok(_) { assert false } .err(_) {} }

  println("PROTO_ACC=" + String.from_u64(acc))
  acc
}

fn check_collections() io -> U64 {
  var acc: U64 = 0u64

  /* Deque: both power-of-2 and non-power-of-2 capacities + owned Strings */
  var dq: Deque[Int] = Deque.with_capacity(13usize)
  assert dq.capacity() == 13usize
  var i = 0
  while i < 100 {
    (inout dq).push_back(i)
    (inout dq).push_front(-i - 1)
    if i % 3 == 0 {
      let a = (inout dq).pop_front().unwrap_or(0)
      let b = (inout dq).pop_back().unwrap_or(0)
      acc = wrapping_add(acc, to_u64(a + b))
    }
    i += 1
  }
  assert dq.len() > 0usize
  (inout dq).clear()
  assert dq.is_empty()

  var sdq: Deque[String] = Deque.empty()
  i = 0
  while i < 40 {
    (inout sdq).push_back("s-" + String.from_int(i))
    (inout sdq).push_front("p-" + String.from_int(i))
    i += 1
  }
  assert (inout sdq).pop_front().unwrap_or("") == "p-39"
  assert (inout sdq).pop_back().unwrap_or("") == "s-39"
  (inout sdq).clear()
  assert sdq.is_empty()

  /* BitSet across sizes 0, 1, 63, 64, 65, 255, 256, 257, 1000 */
  let bsizes: [USize; 9] = [0usize, 1usize, 63usize, 64usize, 65usize, 255usize, 256usize, 257usize, 1000usize]
  var bi: USize = 0usize
  while bi < 9usize {
    let nb = bsizes[bi]
    var a = BitSet.new(nb)
    var b = BitSet.new(nb)
    assert a.is_empty() && !a.any()
    if nb > 0usize {
      var bit: USize = 0usize
      while bit < nb {
        if bit % 3usize == 0usize { (inout a).set(bit) }
        if bit % 5usize == 0usize { (inout b).set(bit) }
        bit += 1usize
      }
      var u = a
      (inout u).union_with(b)
      var inter = a
      (inout inter).intersect_with(b)
      var diff = a
      (inout diff).diff_with(b)
      var xr = a
      (inout xr).xor_with(b)
      assert inter.is_subset(a) && inter.is_subset(b) && a.is_subset(u) && b.is_subset(u)
      assert u.count_ones() == a.count_ones() + b.count_ones() - inter.count_ones()
      assert xr.count_ones() == u.count_ones() - inter.count_ones()
      assert diff.count_ones() == a.count_ones() - inter.count_ones()
      var ones_walk: USize = 0usize
      var cur = u.first_set_bit()
      while cur.is_some() {
        let p = cur.unwrap_or(0usize)
        assert u.contains(p)
        ones_walk += 1usize
        cur = u.next_set_bit(p + 1usize)
      }
      assert ones_walk == u.count_ones()
      let full = BitSet.with_ones(nb)
      assert full.all() && full.count_ones() == nb
      acc = wrapping_add(wrapping_mul(acc, 131u64), to_u64(u.count_ones() + xr.count_ones()))
    }
    bi += 1usize
  }

  /* BTreeMap: Int + String + CoW isolation */
  var bt: BTreeMap[Int, Int] = BTreeMap.empty()
  i = 0
  while i < 400 {
    let k = (i * 97 + 13) % 400
    let _ = (inout bt).insert(k, k * 10 + 1)
    i += 1
  }
  assert bt.len() == 400usize
  let snap = bt
  i = 0
  while i < 200 {
    let old = (inout bt).remove(i * 2)
    assert old.unwrap_or(-1) == (i * 2) * 10 + 1
    i += 1
  }
  assert bt.len() == 200usize && snap.len() == 400usize
  assert snap.get(100).unwrap_or(-1) == 1001 && bt.get(100).is_none()
  assert bt.get(101).unwrap_or(-1) == 1011
  acc = wrapping_add(acc, to_u64(bt.len() + snap.len()))

  /* BloomFilter, UnionFind, dijkstra, toposort, lower_bound/upper_bound */
  var bf = BloomFilter.new(4096usize, 4u32)
  i = 0
  while i < 50 {
    let s = "item-" + String.from_int(i)
    (inout bf).insert_str(s)
    i += 1
  }
  i = 0
  while i < 50 {
    let s = "item-" + String.from_int(i)
    assert bf.contains_str(s)
    i += 1
  }
  assert bf.count_ones() > 0usize

  var uf = UnionFind.new(64usize)
  var ui: USize = 0usize
  while ui + 2usize < 64usize {
    let _ = (inout uf).union(ui, ui + 2usize)
    ui += 1usize
  }
  assert uf.component_count() == 2usize
  assert (inout uf).connected(0usize, 62usize) && !(inout uf).connected(0usize, 1usize)

  var adj: List[List[(USize, U64)]] = List.empty()
  var vi: USize = 0usize
  while vi < 16usize {
    var row: List[(USize, U64)] = List.empty()
    if vi + 1usize < 16usize { (inout row).push((vi + 1usize, to_u64(vi + 1usize))) }
    if vi + 2usize < 16usize { (inout row).push((vi + 2usize, to_u64(vi * 2usize + 1usize))) }
    (inout adj).push(row)
    vi += 1usize
  }
  let dists = dijkstra(adj, 0usize)
  assert dists[15usize].unwrap_or(0u64) > 0u64
  acc = wrapping_add(acc, dists[15usize].unwrap_or(0u64))

  var dag: List[List[USize]] = List.empty()
  vi = 0usize
  while vi < 8usize {
    var row: List[USize] = List.empty()
    if vi + 1usize < 8usize { (inout row).push(vi + 1usize) }
    (inout dag).push(row)
    vi += 1usize
  }
  match toposort(dag) {
    .some(ord) { assert ord.len() == 8usize && ord[0usize] == 0usize && ord[7usize] == 7usize }
    .none { assert false }
  }

  var sorted: List[Int] = List.with_capacity(200usize)
  i = 0
  while i < 200 { (inout sorted).push(i * 2); i += 1 }
  assert lower_bound(sorted, 100) == 50usize && upper_bound(sorted, 100) == 51usize
  assert lower_bound(sorted, 101) == 51usize && upper_bound(sorted, 101) == 51usize

  println("COLL_ACC=" + String.from_u64(acc))
  acc
}

fn run_all() io -> Unit {
  let _ = check_datetime()
  let _ = check_unicode()
  let _ = check_xml_toml()
  let _ = check_proto()
  let _ = check_collections()
}

pub fn main() io -> Unit {
  run_all()
  let live = heap_live_count()
  println("LIVE=" + String.from_u64(live))
  assert live == 0u64
}
'''


BENCH_SRC = r'''module c8_r4_bench

use std.io (println)
use std.rt (heap_live_count, to_u8, to_u32, to_u64, to_int, to_usize, wrapping_add, wrapping_mul)
use std.time (monotonic_ns)
use std.datetime (
  DateTime,
  parse_rfc3339, format_rfc3339, parse_rfc2822, format_rfc2822
)
use std.unicode (
  is_valid_utf8, is_valid_utf8_str, utf8_char_count, to_codepoints, from_codepoints
)
use std.xml (XmlReader, parse_document, escape_text)
use std.toml (parse, to_toml_string)
use std.quic (
  varint_push, varint_decode,
  derive_initial_secrets, header_protect_mask,
  QuicFrame, encode_frame, decode_frames,
  Http3Header, h3_encode_request_bytes, h3_parse_request
)
use std.mail (EmailMessage, qp_encode, qp_decode, dot_stuff, parse_rfc5322)
use std.collections (
  Deque, BitSet, BTreeMap, UnionFind, dijkstra, lower_bound
)

fn emit(name: String, ns: U64, work: U64, unit: String) io -> Unit {
  println("BENCH " + name + " ns=" + String.from_u64(ns) + " work=" + String.from_u64(work) + " unit=" + unit)
}

fn build_ascii_1mb() -> Bytes {
  let chunk = "The quick brown fox jumps over the lazy dog 0123456789!@#$%^&*()\n"
  let target: USize = 1048576usize
  var b = Bytes.with_capacity(target + 128usize)
  while b.len() < target {
    (inout b).extend(chunk)
  }
  b.copy_range(0usize, target)
}

fn build_utf8_256k() -> String {
  let chunk = "Hello world 0123456789 café naïve 日本語 🚀 fast-path ASCII run here!\n"
  let target: USize = 262144usize
  var b = Bytes.with_capacity(target + 128usize)
  while b.len() < target {
    (inout b).extend(chunk)
  }
  String.from_bytes(b)
}

fn build_xml_doc(items: Int) -> String {
  var b = Bytes.with_capacity(to_usize(items) * 140usize + 256usize)
  (inout b).extend("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<catalog version=\"2.0\">\n")
  var i = 0
  while i < items {
    (inout b).extend("  <product id=\"")
    (inout b).extend(String.from_int(i))
    (inout b).extend("\" sku=\"SKU-00")
    (inout b).extend(String.from_int(i))
    (inout b).extend("\" active=\"true\"><name>Widget Item ")
    (inout b).extend(String.from_int(i))
    (inout b).extend("</name><price>19.99</price></product>\n")
    i += 1
  }
  (inout b).extend("</catalog>\n")
  String.from_bytes(b)
}

fn build_toml_doc(sections: Int) -> String {
  var b = Bytes.with_capacity(to_usize(sections) * 260usize + 256usize)
  (inout b).extend("# Generated TOML benchmark config\ntitle = \"Sweat Perf Bench\"\n")
  var i = 0
  while i < sections {
    (inout b).extend("\n[service_")
    (inout b).extend(String.from_int(i))
    (inout b).extend("]\nname = \"svc-")
    (inout b).extend(String.from_int(i))
    (inout b).extend("\"\nhost = \"10.0.")
    (inout b).extend(String.from_int(i % 250))
    (inout b).extend(".1\"\nport = ")
    (inout b).extend(String.from_int(8000 + i))
    (inout b).extend("\nenabled = true\nrate = 1.25\ncreated = 2026-12-25T17:06:31Z\ntags = [\"prod\", \"v2\", \"edge\"]\n")
    i += 1
  }
  String.from_bytes(b)
}

fn run_bench() io -> U64 {
  var sink: U64 = 0u64

  /* 1. rfc3339_parse_100k */
  let dt_strs: List[String] = List.from([
    "2026-12-25T17:06:31Z",
    "2024-02-29T23:59:59.123456Z",
    "2025-07-04T12:30:45+05:30",
    "1999-12-31T23:59:59-08:00"
  ])
  var t0 = monotonic_ns()
  var i = 0
  while i < 100000 {
    match parse_rfc3339(dt_strs[to_usize(i & 3)]) {
      .ok(odt) { sink = wrapping_add(sink, to_u64(odt.datetime.secs) ^ to_u64(odt.datetime.nanos)) }
      .err(_) { assert false }
    }
    i += 1
  }
  emit("rfc3339_parse_100k", monotonic_ns() - t0, 100000u64, "Mops/s")

  /* 2. rfc3339_format_100k */
  var dts: List[DateTime] = List.empty()
  (inout dts).push(DateTime(secs: 1798218391, nanos: 0))
  (inout dts).push(DateTime(secs: 1709251199, nanos: 123456000))
  (inout dts).push(DateTime(secs: 1751632245, nanos: 500000000))
  (inout dts).push(DateTime(secs: 946684799, nanos: 0))
  t0 = monotonic_ns()
  i = 0
  while i < 100000 {
    let s = format_rfc3339(dts[to_usize(i & 3)])
    sink = wrapping_add(sink, to_u64(s.len()))
    i += 1
  }
  emit("rfc3339_format_100k", monotonic_ns() - t0, 100000u64, "Mops/s")

  /* 2b. rfc2822_parse_fmt_50k */
  let r28_strs: List[String] = List.from([
    "Fri, 25 Dec 2026 17:06:31 +0000",
    "Thu, 29 Feb 2024 23:59:59 -0500"
  ])
  t0 = monotonic_ns()
  i = 0
  while i < 50000 {
    match parse_rfc2822(r28_strs[to_usize(i & 1)]) {
      .ok(odt) {
        let s = format_rfc2822(odt.datetime)
        sink = wrapping_add(sink, to_u64(odt.datetime.secs) ^ to_u64(s.len()))
      }
      .err(_) { assert false }
    }
    i += 1
  }
  emit("rfc2822_parse_fmt_50k", monotonic_ns() - t0, 50000u64, "Mops/s")

  /* 3. utf8_valid_1mb (50 x 1 MiB ASCII + 20 x 256 KiB mixed UTF-8) */
  let u1mb = build_ascii_1mb()
  let u256k = build_utf8_256k()
  let u256k_b = u256k.as_bytes()
  t0 = monotonic_ns()
  i = 0
  while i < 50 {
    if is_valid_utf8(u1mb) { sink = wrapping_add(sink, 1u64) }
    i += 1
  }
  emit("utf8_valid_1mb", monotonic_ns() - t0, to_u64(u1mb.len()) * 50u64, "MB/s")

  t0 = monotonic_ns()
  i = 0
  while i < 40 {
    if is_valid_utf8(u256k_b) { sink = wrapping_add(sink, 1u64) }
    sink = wrapping_add(sink, to_u64(utf8_char_count(u256k)))
    i += 1
  }
  emit("utf8_mixed_valid_cnt", monotonic_ns() - t0, to_u64(u256k.len()) * 40u64, "MB/s")

  /* 4. utf8_codepoints_256k (to_codepoints + from_codepoints + utf8_char_count x 10) */
  t0 = monotonic_ns()
  i = 0
  while i < 10 {
    let cc = utf8_char_count(u256k)
    let cps = to_codepoints(u256k)
    let back = from_codepoints(cps)
    sink = wrapping_add(sink, to_u64(cc + cps.len() + back.len()))
    i += 1
  }
  emit("utf8_codepoints_256k", monotonic_ns() - t0, to_u64(u256k.len()) * 10u64, "MB/s")

  /* 5. xml_parse_bench (~250 KB XML x 5 DOM + 5 streaming) */
  let xml_doc = build_xml_doc(2000)
  t0 = monotonic_ns()
  i = 0
  while i < 5 {
    match parse_document(xml_doc) {
      .ok(doc) { sink = wrapping_add(sink, to_u64(doc.node_count())) }
      .err(_) { assert false }
    }
    var r = XmlReader.new(xml_doc)
    var evs: U64 = 0u64
    loop {
      match (inout r).next() {
        .ok(ev) {
          evs = wrapping_add(evs, 1u64)
          match ev {
            .Eof { break }
            _ {}
          }
        }
        .err(_) { assert false }
      }
    }
    sink = wrapping_add(sink, evs)
    i += 1
  }
  emit("xml_parse_bench", monotonic_ns() - t0, to_u64(xml_doc.len()) * 10u64, "MB/s")

  /* 6. toml_parse_bench (~120 KB TOML x 5 parse + 5 serialize) */
  let toml_doc = build_toml_doc(500)
  t0 = monotonic_ns()
  i = 0
  while i < 5 {
    match parse(toml_doc) {
      .ok(doc) {
        let ser = to_toml_string(doc)
        sink = wrapping_add(sink, to_u64(ser.len()))
      }
      .err(_) { assert false }
    }
    i += 1
  }
  emit("toml_parse_bench", monotonic_ns() - t0, to_u64(toml_doc.len()) * 5u64, "MB/s")

  /* 7. proto_encode_decode_50k (QUIC varint + frames + HP + H3/QPACK + Mail QP/dot_stuff) */
  let dcid = "12345678".as_bytes()
  let qsec = derive_initial_secrets(dcid)
  let qsample = "0123456789abcdef".as_bytes()
  let spayload = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".as_bytes()
  var h3_hdrs: List[Http3Header] = List.empty()
  (inout h3_hdrs).push(Http3Header(name: "content-type", value: "application/json"))
  (inout h3_hdrs).push(Http3Header(name: "accept", value: "*/*"))
  (inout h3_hdrs).push(Http3Header(name: "x-trace-id", value: "trace-9876543210"))
  let h3_body = "{\"ok\":true}".as_bytes()
  let qp_raw = "Hello = world! Line 1\r\n.Line 2 with café and some normal ASCII text 0123456789\r\n".as_bytes()

  t0 = monotonic_ns()
  /* 50,000 QUIC varint push+decode cycles (3 varints/cycle = 150k varints) */
  var vbuf = Bytes.with_capacity(400000usize)
  i = 0
  while i < 50000 {
    let v0 = to_u64(i & 63)
    let v1 = to_u64(64 + (i & 16319))
    let v2 = to_u64(16384 + i * 17)
    match varint_push(inout vbuf, v0) { .ok(_) {} .err(_) { assert false } }
    match varint_push(inout vbuf, v1) { .ok(_) {} .err(_) { assert false } }
    match varint_push(inout vbuf, v2) { .ok(_) {} .err(_) { assert false } }
    i += 1
  }
  var vpos: USize = 0usize
  let vlen = vbuf.len()
  while vpos < vlen {
    match varint_decode(vbuf, vpos) {
      .ok(d) { sink = wrapping_add(sink, d.value); vpos = d.next_pos }
      .err(_) { assert false }
    }
  }
  /* 5,000 QUIC frames + HP mask + H3/QPACK + Mail QP round-trips */
  i = 0
  while i < 5000 {
    var fbuf = Bytes.with_capacity(128usize)
    match encode_frame(inout fbuf, QuicFrame.stream(4u64, to_u64(i * 64), false, spayload)) { .ok(_) {} .err(_) { assert false } }
    match decode_frames(fbuf) {
      .ok(fs) { sink = wrapping_add(sink, to_u64(fs[0].data.len())) }
      .err(_) { assert false }
    }
    match header_protect_mask(qsec.client_keys, qsample) {
      .ok(m) { sink = wrapping_add(sink, to_u64(m[0])) }
      .err(_) { assert false }
    }
    match h3_encode_request_bytes("GET", "https", "api.example.com", "/v1/status", h3_hdrs, h3_body) {
      .ok(wire) {
        match h3_parse_request(0u64, wire) {
          .ok(req) { sink = wrapping_add(sink, to_u64(req.headers.len())) }
          .err(_) { assert false }
        }
      }
      .err(_) { assert false }
    }
    let qpe = qp_encode(qp_raw)
    match qp_decode(qpe) {
      .ok(qpd) { sink = wrapping_add(sink, to_u64(qpd.len())) }
      .err(_) { assert false }
    }
    i += 1
  }
  emit("proto_encode_decode_50k", monotonic_ns() - t0, 50000u64, "kops/s")

  /* 8. collections_bench (Deque + BitSet + BTreeMap + UnionFind/Dijkstra) */
  let t_coll_all = monotonic_ns()

  /* 8a. Deque 200k push/pop */
  t0 = monotonic_ns()
  var dq: Deque[Int] = Deque.empty()
  i = 0
  while i < 200000 {
    (inout dq).push_back(i)
    if dq.len() > 1024usize {
      sink = wrapping_add(sink, to_u64((inout dq).pop_front().unwrap_or(0)))
    }
    i += 1
  }
  while !dq.is_empty() {
    sink = wrapping_add(sink, to_u64((inout dq).pop_front().unwrap_or(0)))
  }
  emit("coll_deque_200k", monotonic_ns() - t0, 200000u64, "Mops/s")

  /* 8b. BitSet 65536-bit word ops x 1000 */
  var bs1 = BitSet.new(65536usize)
  var bs2 = BitSet.new(65536usize)
  var bi: USize = 0usize
  while bi < 65536usize {
    if bi % 3usize == 0usize { (inout bs1).set(bi) }
    if bi % 5usize == 0usize { (inout bs2).set(bi) }
    bi += 1usize
  }
  t0 = monotonic_ns()
  i = 0
  while i < 1000 {
    (inout bs1).xor_with(bs2)
    (inout bs1).union_with(bs2)
    let c = bs1.count_ones()
    let nx = bs1.next_set_bit(32000usize).unwrap_or(0usize)
    sink = wrapping_add(sink, to_u64(c + nx))
    i += 1
  }
  emit("coll_bitset_64k_1k", monotonic_ns() - t0, 1000u64, "kops/s")

  /* 8c. BTreeMap 20k insert + 20k lookup + 10k remove */
  t0 = monotonic_ns()
  var bt: BTreeMap[Int, Int] = BTreeMap.empty()
  i = 0
  while i < 20000 {
    let k = (i * 7919 + 17) % 20000
    let _ = (inout bt).insert(k, i)
    i += 1
  }
  i = 0
  while i < 20000 {
    sink = wrapping_add(sink, to_u64(bt.get(i).unwrap_or(0)))
    i += 1
  }
  i = 0
  while i < 10000 {
    sink = wrapping_add(sink, to_u64((inout bt).remove(i * 2).unwrap_or(0)))
    i += 1
  }
  emit("coll_btreemap_20k", monotonic_ns() - t0, 50000u64, "Mops/s")

  /* 8d. UnionFind + Dijkstra + lower_bound */
  var adj: List[List[(USize, U64)]] = List.empty()
  var vn: USize = 0usize
  while vn < 2000usize {
    var row: List[(USize, U64)] = List.empty()
    if vn + 1usize < 2000usize { (inout row).push((vn + 1usize, to_u64((vn % 17usize) + 1usize))) }
    if vn + 7usize < 2000usize { (inout row).push((vn + 7usize, to_u64((vn % 31usize) + 3usize))) }
    if vn + 29usize < 2000usize { (inout row).push((vn + 29usize, to_u64((vn % 13usize) + 5usize))) }
    (inout adj).push(row)
    vn += 1usize
  }
  var sarr: List[Int] = List.with_capacity(4096usize)
  i = 0
  while i < 4096 { (inout sarr).push(i * 3); i += 1 }

  t0 = monotonic_ns()
  var uf = UnionFind.new(10000usize)
  var ui: USize = 0usize
  while ui + 1usize < 10000usize {
    let _ = (inout uf).union(ui, (ui * 131usize + 7usize) % 10000usize)
    ui += 1usize
  }
  i = 0
  while i < 5 {
    let dists = dijkstra(adj, 0usize)
    sink = wrapping_add(sink, dists[1999usize].unwrap_or(0u64))
    i += 1
  }
  i = 0
  while i < 50000 {
    sink = wrapping_add(sink, to_u64(lower_bound(sarr, (i * 19) % 12288)))
    i += 1
  }
  emit("coll_graph_search", monotonic_ns() - t0, 50000u64, "Mops/s")

  emit("collections_bench", monotonic_ns() - t_coll_all, 1u64, "ops/s")

  sink
}

pub fn main() io -> Unit {
  let sink = run_bench()
  let live = heap_live_count()
  println("SINK=" + String.from_u64(sink))
  println("LIVE=" + String.from_u64(live))
  assert live == 0u64
}
'''


def compile_src(compiler: str, src_path: Path, out_path: Path, extra_flags=None):
    cmd = [compiler, "build", str(src_path), "-o", str(out_path)]
    if extra_flags:
        cmd.extend(extra_flags)
    res = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True, timeout=180)
    return res.returncode == 0, res.stdout + res.stderr


def run_bin(cmd, timeout=180):
    res = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True, timeout=timeout)
    return res.returncode == 0, res.stdout, res.stderr


def parse_bench(stdout: str):
    rows = {}
    sink = ""
    live = ""
    for ln in stdout.splitlines():
        if ln.startswith("BENCH "):
            parts = ln.split()
            name = parts[1]
            kv = dict(p.split("=", 1) for p in parts[2:])
            rows[name] = (int(kv["ns"]), int(kv["work"]), kv["unit"])
        elif ln.startswith("SINK="):
            sink = ln.split("=", 1)[1].strip()
        elif ln.startswith("LIVE="):
            live = ln.split("=", 1)[1].strip()
    return rows, sink, live


def test_hello_invariants(compiler: str, td: Path):
    print("\n=== 2. Binary Size & Zero-Libc ELF Security Invariants ===")
    h_x64 = td / "hello_x64"
    ok, msg = compile_src(compiler, ROOT / "examples/hello", h_x64, ["--release", "--strip", "--no-cache"])
    check(ok, "build examples/hello x86-64 --release --strip", msg)
    if ok:
        sz = h_x64.stat().st_size
        check(sz == 840, f"examples/hello x86-64 --strip == 840 B (got {sz})")
        assert_zero_libc_pie(str(h_x64))
        check(True, "examples/hello x86-64 zero-libc PIE (0 PT_INTERP, 0 RWX, NX PT_GNU_STACK)")
    h_a64 = td / "hello_a64"
    ok2, msg2 = compile_src(compiler, ROOT / "examples/hello", h_a64, ["--target", "aarch64-linux", "--release", "--strip", "--no-cache"])
    check(ok2, "build examples/hello AArch64 --release --strip", msg2)
    if ok2:
        sz2 = h_a64.stat().st_size
        check(sz2 == 792, f"examples/hello AArch64 --strip == 792 B (got {sz2})")


def test_cross_target_parity(compiler: str, baseline: str, td: Path):
    print("\n=== 1. Cross-Target Text/Proto/Collections Parity, Adversarial Inputs & 0 Leaks ===")
    src = td / "c8_r4_parity.swt"
    src.write_text(PARITY_SRC)

    # x86-64 --release
    b_rel = td / "parity_x64_rel"
    ok, msg = compile_src(compiler, src, b_rel, ["--release", "--no-cache"])
    check(ok, "build x86_64-linux --release (@forbid(unsafe))", msg)
    if not ok:
        return
    assert_zero_libc_pie(str(b_rel))
    check(True, "x86_64-linux --release zero-libc static PIE / NX ELF")
    ok_r, out_rel, err_r = run_bin([str(b_rel)])
    check(ok_r and "LIVE=0" in out_rel, "run x86_64-linux --release: parity + adversarial + 0 leaks", err_r or out_rel)

    # x86-64 --no-opt
    b_noopt = td / "parity_x64_noopt"
    ok, msg = compile_src(compiler, src, b_noopt, ["--no-opt", "--no-cache"])
    check(ok, "build x86_64-linux --no-opt", msg)
    if ok:
        ok_r, out_noopt, err_r = run_bin([str(b_noopt)])
        check(ok_r and out_noopt == out_rel, "x86_64-linux --no-opt bit-exact parity + 0 leaks", err_r or out_noopt)

    # AArch64 QEMU
    if QEMU:
        b_a64 = td / "parity_a64"
        ok, msg = compile_src(compiler, src, b_a64, ["--target", "aarch64-linux", "--release", "--no-cache"])
        check(ok, "build aarch64-linux --release", msg)
        if ok:
            ok_r, out_a64, err_r = run_bin([QEMU, str(b_a64)], timeout=180)
            check(ok_r and out_a64 == out_rel, "aarch64-linux QEMU bit-exact parity + 0 leaks", err_r or out_a64)

    # WASM32 Node WASI
    if NODE:
        b_wasm = td / "parity.wasm"
        ok, msg = compile_src(compiler, src, b_wasm, ["--target", "wasm32", "--release", "--no-cache"])
        check(ok, "build wasm32 --release", msg)
        if ok:
            w = run_wasm_wasi(str(b_wasm))
            check(w.returncode == 0 and w.stdout == out_rel, "wasm32 Node WASI bit-exact parity + 0 leaks", w.stderr or w.stdout)

    # Differential parity vs --baseline
    if baseline and os.path.exists(baseline):
        b_base = td / "parity_baseline"
        ok, msg = compile_src(baseline, src, b_base, ["--release", "--no-cache"])
        check(ok, f"build parity suite with baseline ({baseline})", msg)
        if ok:
            ok_r, out_base, err_r = run_bin([str(b_base)])
            check(
                ok_r and out_base == out_rel,
                "bit-exact differential parity vs baseline across datetime/unicode/xml/toml/quic/mail/collections",
                err_r or f"base:\n{out_base}\nnew:\n{out_rel}",
            )


def run_ab_bench(compiler: str, baseline: str, td: Path, runs: int):
    print(f"\n=== 3. A/B Latency & Throughput Benchmarks (median of {runs} runs, --release) ===")
    src = td / "c8_r4_bench.swt"
    src.write_text(BENCH_SRC)
    new_bin = td / "bench_new"
    ok, msg = compile_src(compiler, src, new_bin, ["--release", "--no-cache"])
    check(ok, "build C8 R4 benchmark with new compiler", msg)
    if not ok:
        return

    base_bin = None
    if baseline and os.path.exists(baseline):
        base_bin = td / "bench_base"
        ok_b, msg_b = compile_src(baseline, src, base_bin, ["--release", "--no-cache"])
        check(ok_b, f"build C8 R4 benchmark with baseline ({baseline})", msg_b)
        if not ok_b:
            base_bin = None

    def collect(bin_path: Path):
        samples = {}
        units = {}
        works = {}
        sink = ""
        live = ""
        for _ in range(runs):
            ok_r, out, err = run_bin([str(bin_path)], timeout=180)
            if not ok_r:
                raise RuntimeError(f"bench run failed: {err}\n{out}")
            rows, s, lv = parse_bench(out)
            sink, live = s, lv
            for k, (ns, w, u) in rows.items():
                samples.setdefault(k, []).append(ns)
                units[k] = u
                works[k] = w
        med = {k: statistics.median(v) for k, v in samples.items()}
        return med, works, units, sink, live

    new_med, works, units, new_sink, new_live = collect(new_bin)
    check(new_live == "0", f"benchmark exited with 0 heap leaks (LIVE={new_live})")
    base_med = None
    if base_bin:
        base_med, _, _, base_sink, base_live = collect(base_bin)
        check(new_sink == base_sink, f"benchmark bit-exact SINK parity ({new_sink} == {base_sink})")
        check(base_live == "0", f"baseline benchmark exited with 0 heap leaks (LIVE={base_live})")

    print(f"\n  {'Benchmark':<26} {'Baseline (ms)':>14} {'Optimized (ms)':>15} {'Speedup':>9}")
    print("  " + "-" * 69)
    for name in new_med:
        ms_new = new_med[name] / 1e6
        if base_med and name in base_med:
            ms_base = base_med[name] / 1e6
            sp = base_med[name] / new_med[name]
            print(f"  {name:<26} {ms_base:>11.2f} ms {ms_new:>12.2f} ms {sp:>8.2f}x")
        else:
            print(f"  {name:<26} {'N/A':>14} {ms_new:>12.2f} ms {'':>9}")


def main():
    default_base = "/tmp/sweat-pre-c8" if os.path.exists("/tmp/sweat-pre-c8") else ""
    ap = argparse.ArgumentParser(description="Campaign 8 Round 4-B Text/Proto/Collections Perf & Parity Suite")
    ap.add_argument("--compiler", default=str(ROOT / "build/sweat-stage2"))
    ap.add_argument("--baseline", default=default_base)
    ap.add_argument("--bench", action="store_true")
    ap.add_argument("--runs", type=int, default=3)
    args = ap.parse_args()

    compiler = str(Path(args.compiler).resolve())
    if not os.path.exists(compiler):
        print(f"ERROR: compiler not found at {compiler}", file=sys.stderr)
        sys.exit(2)

    with tempfile.TemporaryDirectory(prefix="sweat_c8_r4_") as td_s:
        td = Path(td_s)
        test_cross_target_parity(compiler, args.baseline, td)
        test_hello_invariants(compiler, td)
        if args.bench:
            run_ab_bench(compiler, args.baseline, td, args.runs)

    print(f"\n========================================")
    print(f"test_c8_r4_text_proto_coll_perf: {PASS} passed, {FAIL} failed")
    print(f"========================================")
    sys.exit(0 if FAIL == 0 else 1)


if __name__ == "__main__":
    main()
