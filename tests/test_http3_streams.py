#!/usr/bin/env python3
"""Integrated HTTP/3 control/QPACK stream regressions for std.quic.

Each scenario connects a raw QUIC peer to a Sweat HTTP/3 endpoint on
loopback. Python encodes the HTTP/3 frames and QPACK instructions
independently. The scenario table specifies the expected public API
errors. Selected cases also verify the peer's application close code.

  python3 tests/test_http3_streams.py --compiler build/sweat-stage2 --only 6,33
"""

import argparse
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


# ---------------------------------------------------------------------------
# Independent wire builders (QUIC varints RFC 9000, QPACK prefixed ints
# RFC 9204).  Cross-checked in check_wire_oracle().
# ---------------------------------------------------------------------------

def varint(v):
    if v < 0 or v > 4611686018427387903:
        raise ValueError("varint out of range: %r" % v)
    if v <= 63:
        return bytes([v])
    if v <= 16383:
        return bytes([0x40 | (v >> 8), v & 255])
    if v <= 1073741823:
        return bytes([0x80 | ((v >> 24) & 63), (v >> 16) & 255,
                      (v >> 8) & 255, v & 255])
    return bytes([0xC0 | ((v >> 56) & 63), (v >> 48) & 255, (v >> 40) & 255,
                  (v >> 32) & 255, (v >> 24) & 255, (v >> 16) & 255,
                  (v >> 8) & 255, v & 255])


def varint2(v):
    """Non-canonical two-byte varint encoding of a small value."""
    assert 0 <= v <= 16383
    return bytes([0x40 | (v >> 8), v & 255])


def pint(value, prefix_bits, mask):
    max_prefix = (1 << prefix_bits) - 1
    if value < max_prefix:
        return bytes([mask | value])
    out = bytearray([mask | max_prefix])
    rem = value - max_prefix
    while rem >= 128:
        out.append((rem & 127) | 128)
        rem >>= 7
    out.append(rem)
    return bytes(out)


def pstr(data, prefix_bits, mask):
    if isinstance(data, str):
        data = data.encode()
    return pint(len(data), prefix_bits, mask) + data


def h3frame(ftype, payload, type_noncanon=False, len_noncanon=False):
    tb = varint2(ftype) if type_noncanon else varint(ftype)
    lb = varint2(len(payload)) if len_noncanon else varint(len(payload))
    return tb + lb + payload


def settings_payload(pairs):
    return b"".join(varint(k) + varint(v) for k, v in pairs)


def settings_frame(pairs, **kw):
    return h3frame(4, settings_payload(pairs), **kw)


def set_cap(n):
    return pint(n, 5, 0x20)


def insert_literal(name, value):
    return pstr(name, 5, 0x40) + pstr(value, 7, 0x00)


def idx_static(i):
    return pint(i, 6, 0xC0)


def lit_name_static(i, v):
    return pint(i, 4, 0x50) + pstr(v, 7, 0x00)


def dyn_rel(r):
    return pint(r, 6, 0x80)


def qpack_section(ric, base, reps, maxcap=4096):
    if ric == 0:
        enc = 0
    else:
        enc = (ric % (2 * (maxcap // 32))) + 1
    if base >= ric:
        prefix = pint(enc, 8, 0x00) + pint(base - ric, 7, 0x00)
    else:
        prefix = pint(enc, 8, 0x00) + pint(ric - base - 1, 7, 0x80)
    return prefix + b"".join(reps)


def pseudo_reps():
    # :method GET (17), :scheme https (23), :authority localhost (name 0),
    # :path /ok (name 1)
    return [idx_static(17), idx_static(23),
            lit_name_static(0, b"localhost"), lit_name_static(1, b"/ok")]


# -- shared wire constants ---------------------------------------------------
SETTINGS_4096 = settings_frame([(1, 4096), (7, 0)])
CTRL_4096 = b"\x00" + SETTINGS_4096
CTRL_4096_TWICE = b"\x00" + SETTINGS_4096 + SETTINGS_4096
CTRL_OMITTED_CAP = b"\x00" + settings_frame([(7, 0)])
CTRL_CAP40 = b"\x00" + settings_frame([(1, 40), (7, 0)])

_F2_FULL = b"\x00" + settings_frame([(1, 4096), (7, 0)],
                                   type_noncanon=True, len_noncanon=True)
F2_A, F2_B, F2_C, F2_D = _F2_FULL[:2], _F2_FULL[2:4], _F2_FULL[4:7], _F2_FULL[7:]

_ENC_FRAG_FULL = varint2(2) + set_cap(4096) + insert_literal(b"x-custom", b"three")

INSERT_XA1 = insert_literal(b"x-a", b"1")
INSERT_XB2 = insert_literal(b"x-b", b"2")

REQ_STATIC = h3frame(1, qpack_section(0, 0, pseudo_reps()))
REQ_DYN_XCUSTOM = h3frame(1, qpack_section(1, 1, pseudo_reps() + [dyn_rel(0)]))
REQ_RIC1_STATIC_ONLY = h3frame(1, qpack_section(1, 1, pseudo_reps()))
REQ_RIC2_REF_ABS0 = h3frame(1, qpack_section(2, 2, pseudo_reps() + [dyn_rel(1)]))

DEC_INC100_FULL = b"\x03" + pint(100, 6, 0x00)

TOKENS = {
    "CTRL_4096": CTRL_4096,
    "CTRL_4096_TWICE": CTRL_4096_TWICE,
    "CTRL_OMITTED_CAP": CTRL_OMITTED_CAP,
    "CTRL_CAP40": CTRL_CAP40,
    "SETTINGS_4096_FRAME": SETTINGS_4096,
    "F2_A": F2_A, "F2_B": F2_B, "F2_C": F2_C, "F2_D": F2_D,
    "FRAG_CTRL_TYPE_A": b"\x40",
    "FRAG_CTRL_TYPE_B": b"\x00" + SETTINGS_4096,
    "ENC_FRAG_A": _ENC_FRAG_FULL[:1],
    "ENC_FRAG_B": _ENC_FRAG_FULL[1:11],
    "ENC_FRAG_C": _ENC_FRAG_FULL[11:],
    "UNKNOWN_FULL": varint(64) + b"ignore-me-unknown",
    "REQ_STATIC": REQ_STATIC,
    "REQ_DYN": REQ_DYN_XCUSTOM,
    "REQ_RIC1_STATIC": REQ_RIC1_STATIC_ONLY,
    "REQ_RIC2_ABS0": REQ_RIC2_REF_ABS0,
    "REQ_FRAG_A": REQ_STATIC[:4],
    "REQ_FRAG_B": REQ_STATIC[4:9],
    "REQ_FRAG_C": REQ_STATIC[9:],
    "CTRL_DUP_ID": b"\x00" + settings_frame([(1, 4096), (1, 0), (7, 0)]),
    "CTRL_RESERVED_ID": b"\x00" + settings_frame([(2, 0), (1, 4096)]),
    "CTRL_TRUNC_PAIR": b"\x00" + h3frame(4, b"\x01"),
    "CTRL_GOAWAY_FIRST": b"\x00" + h3frame(7, varint(0)),
    "GOAWAY_FRAME": h3frame(7, varint(0)),
    "GOAWAY_EMPTY": h3frame(7, b""),
    "GOAWAY_TRAILING": h3frame(7, b"\x00\x00"),
    "GOAWAY_INCREASE": h3frame(7, varint(0)) + h3frame(7, varint(1)),
    "GOAWAY_TRUNCATED": h3frame(7, b"\x40"),
    "GREASE_FRAME": h3frame(0x1F00, b"g"),
    "OVERSIZED_CTRL": b"\x00" + varint(4) + varint(65537) + b"\x01\x02",
    "ENC_STREAM_EMPTY": b"\x02",
    "ENC_SETCAP4096": b"\x02" + set_cap(4096),
    "ENC_SETCAP4097": b"\x02" + set_cap(4097),
    "ENC_INSERT_XA1": b"\x02" + INSERT_XA1,
    "ENC_DUP0": b"\x02" + set_cap(4096) + b"\x00",
    "ENC_SENSITIVE": b"\x02" + set_cap(4096)
                     + insert_literal(b"authorization", b"secretvalue"),
    "ENC_FIN_A": b"\x02" + set_cap(4096) + INSERT_XA1[:3],
    "ENC_FIN_B": INSERT_XA1[3:],
    "ENC_TWO_INS": b"\x02" + set_cap(4096) + INSERT_XA1 + INSERT_XB2,
    "DEC_TYPE_ONLY": b"\x03",
    "DEC_INC0": b"\x03\x00",
    "DEC_INC1": b"\x03\x01",
    "DEC_INC1_CONT": b"\x01",
    "DEC_INC2": b"\x03\x02",
    "DEC_ACK0": b"\x03\x80",
    "DEC_INC100_A": DEC_INC100_FULL[:2],
    "DEC_INC100_B": DEC_INC100_FULL[2:],
    "DEC_FRAG_TYPE_A": b"\x40",
    "DEC_FRAG_TYPE_B": b"\x03\x00",
    "CTRL_EMPTY_SETTINGS": b"\x00" + h3frame(4, b""),
    "CTRL_TOO_MANY_SETTINGS": b"\x00" + settings_frame(
        [(1000 + i, 0) for i in range(129)]),
    "ENC_OVERSIZE_ENTRY": b"\x02" + set_cap(40)
                          + insert_literal(b"x-custom", b"0123456789"),
}


def check_wire_oracle():
    assert varint(4096).hex() == "5000", varint(4096).hex()
    assert varint2(4).hex() == "4004"
    assert set_cap(4096).hex() == "3fe11f", set_cap(4096).hex()
    assert SETTINGS_4096.hex() == "04050150000700", SETTINGS_4096.hex()
    dyn = qpack_section(1, 1, [])
    assert dyn[:2].hex() == "0200", dyn.hex()
    assert insert_literal(b"x-custom", b"three")[:1].hex() == "48"
    assert insert_literal(b"x-custom", b"three")[9:10].hex() == "05"
    assert pint(100, 6, 0x00).hex() == "3f25", pint(100, 6, 0x00).hex()
    assert DEC_INC100_FULL.hex() == "033f25"
    assert varint(64).hex() == "4040"


# ---------------------------------------------------------------------------
# Scenario table: (id, name, victim_dynamic, good_requests, terminal_code)
# terminal_code 0 = success path (good_requests answered, then close).
# ---------------------------------------------------------------------------
SCENARIOS = [
    (1,  "frag_settings_bytewise",          True,  1, 0),
    (2,  "frag_settings_varint_splits",     False, 1, 0),
    (3,  "frag_ctrl_stream_type",           True,  1, 0),
    (4,  "frag_encoder_type_dynamic_req",   True,  1, 0),
    (5,  "unknown_and_empty_uni_ignored",   True,  1, 0),
    (6,  "dup_control_stream",              True,  0, 259),
    (7,  "dup_encoder_stream",              True,  0, 259),
    (8,  "dup_decoder_stream",              True,  0, 259),
    (9,  "dup_control_frag_type",           True,  0, 259),
    (10, "repeat_settings_split",           True,  0, 261),
    (11, "repeat_settings_same_chunk",      False, 0, 261),
    (12, "settings_duplicate_id",           True,  0, 265),
    (13, "settings_reserved_id",            True,  0, 265),
    (14, "settings_truncated_pair",         True,  0, 262),
    (15, "missing_settings_goaway_first",   True,  0, 266),
    (16, "oversized_control_frame",         True,  0, 262),
    (17, "goaway_after_settings_ok",        True,  1, 0),
    (18, "goaway_empty_payload",            True,  0, 262),
    (19, "critical_fin_control",            True,  0, 260),
    (20, "critical_fin_encoder_mid_insert", True,  0, 260),
    (21, "critical_fin_decoder_empty_tail", True,  0, 260),
    (22, "critical_fin_control_empty_tail", True,  0, 260),
    (23, "enc_insert_before_setcap",        True,  0, 221),
    (24, "enc_setcap_above_advertised",     True,  0, 222),
    (25, "enc_setcap_fixed_victim",         False, 0, 222),
    (26, "enc_duplicate_of_nothing",        True,  0, 223),
    (27, "enc_insert_sensitive_name",       True,  0, 220),
    (28, "dec_insert_count_zero",           True,  0, 514),
    (29, "dec_insert_count_too_large",      True,  0, 514),
    (30, "dec_ack_unknown_stream",          True,  0, 514),
    (31, "dec_insert_count_frag_too_large", True,  0, 514),
    (32, "dec_frag_type_inc_zero",          True,  0, 514),
    (33, "dec_valid_then_invalid_inc",      True,  2, 514),
    (34, "ric_unreceived",                  True,  0, 224),
    (35, "ric_on_fixed_victim",             False, 0, 224),
    (36, "ric_mismatch",                    True,  0, 224),
    (37, "static_fallback_peer_omitted_cap", True, 1, 0),
    (38, "static_fallback_peer_small_cap",  True,  1, 0),
    (39, "frag_request_bidi_headers",       True,  1, 0),
    (40, "grease_frame_after_settings",     True,  1, 0),
    (41, "conn_close_app_surfacing",        True,  0, 261),
    (42, "empty_settings_ok",               True,  1, 0),
    (43, "settings_too_many_ids",           True,  0, 265),
    (44, "enc_entry_over_capacity",         True,  0, 221),
    (45, "goaway_trailing_bytes",          True,  0, 262),
    (46, "goaway_increasing_id",           True,  0, 264),
    (47, "goaway_truncated_id",            True,  0, 262),
]


def dispatch_code():
    lines = []
    for i, (sid, name, dyn, good, err) in enumerate(SCENARIOS):
        kw = "dyn = true; " if dyn else ""
        body = '%sname = "%s"; good = %dusize; err = %d;' % (kw, name, good, err)
        prefix = "if" if i == 0 else "else if"
        lines.append("  %s scen == %d { %s }" % (prefix, sid, body))
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Sweat fixture.  One binary; argv[4] selects the scenario so Python can
# isolate hangs/panics per scenario.  The raw peer thread is hand-written
# per scenario id; the victim runner is generic over the table above.
# ---------------------------------------------------------------------------
SWEAT_TEMPLATE = r'''module main
use std.env (args)
use std.fs (read_to_string)
use std.io (println)
use std.quic (QuicStreamConnection, QuicClient, QuicStreamListener, Http3Connection, Http3Server, Http3Client,
  Http3Header, QpackMode, h3_decode_frames, qpack_decode_headers)
use std.rt (heap_live_count, to_u8, to_int, to_u64)
use std.thread (Thread)
use std.time (sleep_ms)
use std.tls (TlsConfig, TlsServerConfig)

fn hx(s: String) -> Bytes {
  let bs = s.as_bytes()
  var out = Bytes.empty()
  var i = 0usize
  while i < bs.len() {
    var v = 0
    var j = 0usize
    while j < 2usize {
      let c = bs[i + j]
      var d = 0
      if c >= 48u8 && c <= 57u8 { d = to_int(c - 48u8) }
      else if c >= 97u8 && c <= 102u8 { d = to_int(c - 97u8) + 10 }
      else if c >= 65u8 && c <= 70u8 { d = to_int(c - 65u8) + 10 }
      v = v * 16 + d
      j += 1usize
    }
    out.push(to_u8(v))
    i += 2usize
  }
  out
}

fn expect(cond: Bool, name: String) io -> Int {
  if cond {
    println("PASS " + name)
    0
  } else {
    println("FAIL " + name)
    1
  }
}

fn try_w(inout c: QuicStreamConnection, id: U64, hexs: String, fin: Bool) io -> Int {
  match (inout c).write_stream(id, hx(hexs), fin, 1800u32) {
    .ok(_) { 0 }
    .err(_) { 1 }
  }
}

fn try_wb(inout c: QuicStreamConnection, id: U64, ref data: Bytes, fin: Bool) io -> Int {
  match (inout c).write_stream(id, data, fin, 1800u32) {
    .ok(_) { 0 }
    .err(_) { 1 }
  }
}

fn open_uni_s(inout c: QuicStreamConnection) -> U64 {
  match (inout c).open_uni_stream() {
    .ok(v) { v }
    .err(_) { 999999u64 }
  }
}

fn open_bidi_s(inout c: QuicStreamConnection) -> U64 {
  match (inout c).open_bidi_stream() {
    .ok(v) { v }
    .err(_) { 999999u64 }
  }
}

fn pause() io -> Unit { sleep_ms(80u64) }

fn expect_close_code(inout c: QuicStreamConnection, want: Int) io -> Int {
  var n = 0
  while n < 50 {
    n += 1
    match (inout c).read_any(2500u32) {
      .ok(_) { }
      .err(e) {
        if e.code == want { return 0 }
        return 51
      }
    }
  }
  52
}

fn drain_resp(inout c: QuicStreamConnection, id: U64) io -> Int {
  var bad = 0
  var done = false
  var n = 0
  while !done && n < 100 {
    n += 1
    match (inout c).read_stream(id, 3000u32) {
      .ok(m) { if m.fin { done = true } }
      .err(_) {
        bad = 1
        done = true
      }
    }
  }
  if !done { bad = 1 }
  bad
}

fn drain_static(inout c: QuicStreamConnection, id: U64) io -> Int {
  var data = Bytes.empty()
  var done = false
  var n = 0
  while !done && n < 100 {
    n += 1
    match (inout c).read_stream(id, 3000u32) {
      .ok(m) {
        (inout data).extend(m.data)
        if m.fin { done = true }
      }
      .err(_) { return 9 }
    }
  }
  if !done { return 9 }
  let frames = match h3_decode_frames(data) {
    .ok(v) { v }
    .err(_) { return 6 }
  }
  for f in frames {
    if f.frame_type == 1u64 {
      match qpack_decode_headers(f.payload) {
        .ok(hs) {
          var st = false
          var sv = false
          for h in hs {
            if h.name == ":status" && h.value == "200" { st = true }
            if h.name == "server" && h.value == "Sweat streams server" { sv = true }
          }
          if st && sv { return 0 }
          return 8
        }
        .err(_) { return 7 }
      }
    }
  }
  6
}

fn run_one(scen: Int, name: String, dyn: Bool, good: USize, err: Int,
           ca: String, cert: String, key: String) io -> Int {
  var bad = 0
  let ca_pem = read_to_string(ca) else panic("ca")
  let cert_pem = read_to_string(cert) else panic("cert")
  let key_pem = read_to_string(key) else panic("key")
  var scfg = TlsServerConfig.from_pem(cert_pem, key_pem) else panic("server-config")
  scfg.alpn_protocols.push("h3")
  var listener = Http3Server.bind_ipv4(127u8, 0u8, 0u8, 1u8, 0u32, scfg) else panic("bind")
  let port = listener.local_port()
  let worker = Thread.start(fn() io -> Int {
    var cfg = TlsConfig.with_ca_pem("localhost", ca_pem)
    cfg.alpn_protocols.push("h3")
    var c = match QuicClient.connect_verified_ipv4(127u8, 0u8, 0u8, 1u8, port, cfg, 4000u32) {
      .ok(v) { v }
      .err(_) { return 42 }
    }
    var wbad = 0
    if scen == 1 {
      let u = open_uni_s(inout c)
      if u == 999999u64 { return 31 }
      let all = hx("__CTRL_4096__")
      var i = 0usize
      while i < all.len() {
        var one = Bytes.empty()
        one.push(all[i])
        wbad += try_wb(inout c, u, one, false)
        sleep_ms(20u64)
        i += 1usize
      }
      let b = open_bidi_s(inout c)
      if b == 999999u64 { return 31 }
      wbad += try_w(inout c, b, "__REQ_STATIC__", true)
      wbad += drain_resp(inout c, b)
      return wbad
    } else if scen == 2 {
      let u = open_uni_s(inout c)
      if u == 999999u64 { return 31 }
      wbad += try_w(inout c, u, "__F2_A__", false)
      pause()
      wbad += try_w(inout c, u, "__F2_B__", false)
      pause()
      wbad += try_w(inout c, u, "__F2_C__", false)
      pause()
      wbad += try_w(inout c, u, "__F2_D__", false)
      pause()
      let b = open_bidi_s(inout c)
      if b == 999999u64 { return 31 }
      wbad += try_w(inout c, b, "__REQ_STATIC__", true)
      wbad += drain_resp(inout c, b)
      return wbad
    } else if scen == 3 {
      let u = open_uni_s(inout c)
      if u == 999999u64 { return 31 }
      wbad += try_w(inout c, u, "__FRAG_CTRL_TYPE_A__", false)
      pause()
      wbad += try_w(inout c, u, "__FRAG_CTRL_TYPE_B__", false)
      pause()
      let b = open_bidi_s(inout c)
      if b == 999999u64 { return 31 }
      wbad += try_w(inout c, b, "__REQ_STATIC__", true)
      wbad += drain_resp(inout c, b)
      return wbad
    } else if scen == 4 {
      let u = open_uni_s(inout c)
      if u == 999999u64 { return 31 }
      wbad += try_w(inout c, u, "__CTRL_4096__", false)
      pause()
      let e = open_uni_s(inout c)
      if e == 999999u64 { return 31 }
      wbad += try_w(inout c, e, "__ENC_FRAG_A__", false)
      pause()
      wbad += try_w(inout c, e, "__ENC_FRAG_B__", false)
      pause()
      wbad += try_w(inout c, e, "__ENC_FRAG_C__", false)
      pause()
      let b = open_bidi_s(inout c)
      if b == 999999u64 { return 31 }
      wbad += try_w(inout c, b, "__REQ_DYN__", true)
      wbad += drain_resp(inout c, b)
      return wbad
    } else if scen == 5 {
      let u1 = open_uni_s(inout c)
      if u1 == 999999u64 { return 31 }
      wbad += try_w(inout c, u1, "__UNKNOWN_FULL__", false)
      pause()
      wbad += try_w(inout c, u1, "", true)
      let u2 = open_uni_s(inout c)
      if u2 == 999999u64 { return 31 }
      wbad += try_w(inout c, u2, "", true)
      pause()
      let u3 = open_uni_s(inout c)
      if u3 == 999999u64 { return 31 }
      wbad += try_w(inout c, u3, "__CTRL_4096__", false)
      pause()
      let b = open_bidi_s(inout c)
      if b == 999999u64 { return 31 }
      wbad += try_w(inout c, b, "__REQ_STATIC__", true)
      wbad += drain_resp(inout c, b)
      return wbad
    } else if scen == 6 {
      let u1 = open_uni_s(inout c)
      if u1 == 999999u64 { return 31 }
      wbad += try_w(inout c, u1, "__CTRL_4096__", false)
      pause()
      let u2 = open_uni_s(inout c)
      if u2 == 999999u64 { return 31 }
      wbad += try_w(inout c, u2, "__CTRL_4096__", false)
      sleep_ms(150u64)
      return 0
    } else if scen == 7 {
      let u1 = open_uni_s(inout c)
      if u1 == 999999u64 { return 31 }
      wbad += try_w(inout c, u1, "__CTRL_4096__", false)
      pause()
      let u2 = open_uni_s(inout c)
      if u2 == 999999u64 { return 31 }
      wbad += try_w(inout c, u2, "__ENC_SETCAP4096__", false)
      pause()
      let u3 = open_uni_s(inout c)
      if u3 == 999999u64 { return 31 }
      wbad += try_w(inout c, u3, "__ENC_SETCAP4096__", false)
      sleep_ms(150u64)
      return 0
    } else if scen == 8 {
      let u1 = open_uni_s(inout c)
      if u1 == 999999u64 { return 31 }
      wbad += try_w(inout c, u1, "__CTRL_4096__", false)
      pause()
      let u2 = open_uni_s(inout c)
      if u2 == 999999u64 { return 31 }
      wbad += try_w(inout c, u2, "__DEC_TYPE_ONLY__", false)
      pause()
      let u3 = open_uni_s(inout c)
      if u3 == 999999u64 { return 31 }
      wbad += try_w(inout c, u3, "__DEC_TYPE_ONLY__", false)
      sleep_ms(150u64)
      return 0
    } else if scen == 9 {
      let u1 = open_uni_s(inout c)
      if u1 == 999999u64 { return 31 }
      wbad += try_w(inout c, u1, "__CTRL_4096__", false)
      pause()
      let u2 = open_uni_s(inout c)
      if u2 == 999999u64 { return 31 }
      wbad += try_w(inout c, u2, "__FRAG_CTRL_TYPE_A__", false)
      pause()
      wbad += try_w(inout c, u2, "__FRAG_CTRL_TYPE_B__", false)
      sleep_ms(150u64)
      return 0
    } else if scen == 10 {
      let u = open_uni_s(inout c)
      if u == 999999u64 { return 31 }
      wbad += try_w(inout c, u, "__CTRL_4096__", false)
      pause()
      wbad += try_w(inout c, u, "__SETTINGS_4096_FRAME__", false)
      sleep_ms(150u64)
      return 0
    } else if scen == 11 {
      let u = open_uni_s(inout c)
      if u == 999999u64 { return 31 }
      wbad += try_w(inout c, u, "__CTRL_4096_TWICE__", false)
      sleep_ms(150u64)
      return 0
    } else if scen == 12 {
      let u = open_uni_s(inout c)
      if u == 999999u64 { return 31 }
      wbad += try_w(inout c, u, "__CTRL_DUP_ID__", false)
      sleep_ms(150u64)
      return 0
    } else if scen == 13 {
      let u = open_uni_s(inout c)
      if u == 999999u64 { return 31 }
      wbad += try_w(inout c, u, "__CTRL_RESERVED_ID__", false)
      sleep_ms(150u64)
      return 0
    } else if scen == 14 {
      let u = open_uni_s(inout c)
      if u == 999999u64 { return 31 }
      wbad += try_w(inout c, u, "__CTRL_TRUNC_PAIR__", false)
      sleep_ms(150u64)
      return 0
    } else if scen == 15 {
      let u = open_uni_s(inout c)
      if u == 999999u64 { return 31 }
      wbad += try_w(inout c, u, "__CTRL_GOAWAY_FIRST__", false)
      sleep_ms(150u64)
      return 0
    } else if scen == 16 {
      let u = open_uni_s(inout c)
      if u == 999999u64 { return 31 }
      wbad += try_w(inout c, u, "__OVERSIZED_CTRL__", false)
      sleep_ms(150u64)
      return 0
    } else if scen == 17 {
      let u = open_uni_s(inout c)
      if u == 999999u64 { return 31 }
      wbad += try_w(inout c, u, "__CTRL_4096__", false)
      pause()
      wbad += try_w(inout c, u, "__GOAWAY_FRAME__", false)
      pause()
      let b = open_bidi_s(inout c)
      if b == 999999u64 { return 31 }
      wbad += try_w(inout c, b, "__REQ_STATIC__", true)
      wbad += drain_resp(inout c, b)
      return wbad
    } else if scen == 18 || scen == 45 || scen == 46 || scen == 47 {
      let u = open_uni_s(inout c)
      if u == 999999u64 { return 31 }
      wbad += try_w(inout c, u, "__CTRL_4096__", false)
      pause()
      let frame = if scen == 45 { "__GOAWAY_TRAILING__" }
                  else if scen == 46 { "__GOAWAY_INCREASE__" }
                  else if scen == 47 { "__GOAWAY_TRUNCATED__" }
                  else { "__GOAWAY_EMPTY__" }
      wbad += try_w(inout c, u, frame, false)
      sleep_ms(150u64)
      return 0
    } else if scen == 19 {
      let u = open_uni_s(inout c)
      if u == 999999u64 { return 31 }
      wbad += try_w(inout c, u, "__CTRL_4096__", true)
      sleep_ms(150u64)
      return 0
    } else if scen == 20 {
      let u1 = open_uni_s(inout c)
      if u1 == 999999u64 { return 31 }
      wbad += try_w(inout c, u1, "__CTRL_4096__", false)
      pause()
      let u2 = open_uni_s(inout c)
      if u2 == 999999u64 { return 31 }
      wbad += try_w(inout c, u2, "__ENC_FIN_A__", false)
      pause()
      wbad += try_w(inout c, u2, "__ENC_FIN_B__", true)
      sleep_ms(150u64)
      return 0
    } else if scen == 21 {
      let u1 = open_uni_s(inout c)
      if u1 == 999999u64 { return 31 }
      wbad += try_w(inout c, u1, "__CTRL_4096__", false)
      pause()
      let u2 = open_uni_s(inout c)
      if u2 == 999999u64 { return 31 }
      wbad += try_w(inout c, u2, "__DEC_TYPE_ONLY__", false)
      pause()
      wbad += try_w(inout c, u2, "", true)
      sleep_ms(150u64)
      return 0
    } else if scen == 22 {
      let u = open_uni_s(inout c)
      if u == 999999u64 { return 31 }
      wbad += try_w(inout c, u, "__CTRL_4096__", false)
      pause()
      wbad += try_w(inout c, u, "", true)
      sleep_ms(150u64)
      return 0
    } else if scen == 23 {
      let u1 = open_uni_s(inout c)
      if u1 == 999999u64 { return 31 }
      wbad += try_w(inout c, u1, "__CTRL_4096__", false)
      pause()
      let u2 = open_uni_s(inout c)
      if u2 == 999999u64 { return 31 }
      wbad += try_w(inout c, u2, "__ENC_INSERT_XA1__", false)
      sleep_ms(150u64)
      return expect_close_code(inout c, 513)
    } else if scen == 24 {
      let u1 = open_uni_s(inout c)
      if u1 == 999999u64 { return 31 }
      wbad += try_w(inout c, u1, "__CTRL_4096__", false)
      pause()
      let u2 = open_uni_s(inout c)
      if u2 == 999999u64 { return 31 }
      wbad += try_w(inout c, u2, "__ENC_SETCAP4097__", false)
      sleep_ms(150u64)
      return 0
    } else if scen == 25 {
      let u1 = open_uni_s(inout c)
      if u1 == 999999u64 { return 31 }
      wbad += try_w(inout c, u1, "__CTRL_4096__", false)
      pause()
      let u2 = open_uni_s(inout c)
      if u2 == 999999u64 { return 31 }
      wbad += try_w(inout c, u2, "__ENC_SETCAP4096__", false)
      sleep_ms(150u64)
      return 0
    } else if scen == 26 {
      let u1 = open_uni_s(inout c)
      if u1 == 999999u64 { return 31 }
      wbad += try_w(inout c, u1, "__CTRL_4096__", false)
      pause()
      let u2 = open_uni_s(inout c)
      if u2 == 999999u64 { return 31 }
      wbad += try_w(inout c, u2, "__ENC_DUP0__", false)
      sleep_ms(150u64)
      return 0
    } else if scen == 27 {
      let u1 = open_uni_s(inout c)
      if u1 == 999999u64 { return 31 }
      wbad += try_w(inout c, u1, "__CTRL_4096__", false)
      pause()
      let u2 = open_uni_s(inout c)
      if u2 == 999999u64 { return 31 }
      wbad += try_w(inout c, u2, "__ENC_SENSITIVE__", false)
      sleep_ms(150u64)
      return 0
    } else if scen == 28 {
      let u1 = open_uni_s(inout c)
      if u1 == 999999u64 { return 31 }
      wbad += try_w(inout c, u1, "__CTRL_4096__", false)
      pause()
      let u2 = open_uni_s(inout c)
      if u2 == 999999u64 { return 31 }
      wbad += try_w(inout c, u2, "__DEC_INC0__", false)
      sleep_ms(150u64)
      return expect_close_code(inout c, 514)
    } else if scen == 29 {
      let u1 = open_uni_s(inout c)
      if u1 == 999999u64 { return 31 }
      wbad += try_w(inout c, u1, "__CTRL_4096__", false)
      pause()
      let u2 = open_uni_s(inout c)
      if u2 == 999999u64 { return 31 }
      wbad += try_w(inout c, u2, "__DEC_INC2__", false)
      sleep_ms(150u64)
      return 0
    } else if scen == 30 {
      let u1 = open_uni_s(inout c)
      if u1 == 999999u64 { return 31 }
      wbad += try_w(inout c, u1, "__CTRL_4096__", false)
      pause()
      let u2 = open_uni_s(inout c)
      if u2 == 999999u64 { return 31 }
      wbad += try_w(inout c, u2, "__DEC_ACK0__", false)
      sleep_ms(150u64)
      return 0
    } else if scen == 31 {
      let u1 = open_uni_s(inout c)
      if u1 == 999999u64 { return 31 }
      wbad += try_w(inout c, u1, "__CTRL_4096__", false)
      pause()
      let u2 = open_uni_s(inout c)
      if u2 == 999999u64 { return 31 }
      wbad += try_w(inout c, u2, "__DEC_INC100_A__", false)
      pause()
      wbad += try_w(inout c, u2, "__DEC_INC100_B__", false)
      sleep_ms(150u64)
      return 0
    } else if scen == 32 {
      let u1 = open_uni_s(inout c)
      if u1 == 999999u64 { return 31 }
      wbad += try_w(inout c, u1, "__CTRL_4096__", false)
      pause()
      let u2 = open_uni_s(inout c)
      if u2 == 999999u64 { return 31 }
      wbad += try_w(inout c, u2, "__DEC_FRAG_TYPE_A__", false)
      pause()
      wbad += try_w(inout c, u2, "__DEC_FRAG_TYPE_B__", false)
      sleep_ms(150u64)
      return 0
    } else if scen == 33 {
      let u1 = open_uni_s(inout c)
      if u1 == 999999u64 { return 31 }
      wbad += try_w(inout c, u1, "__CTRL_4096__", false)
      pause()
      let b1 = open_bidi_s(inout c)
      if b1 == 999999u64 { return 31 }
      wbad += try_w(inout c, b1, "__REQ_STATIC__", true)
      wbad += drain_resp(inout c, b1)
      let d = open_uni_s(inout c)
      if d == 999999u64 { return 31 }
      wbad += try_w(inout c, d, "__DEC_INC1__", false)
      pause()
      let b2 = open_bidi_s(inout c)
      if b2 == 999999u64 { return 31 }
      wbad += try_w(inout c, b2, "__REQ_STATIC__", true)
      wbad += drain_resp(inout c, b2)
      wbad += try_w(inout c, d, "__DEC_INC1_CONT__", false)
      sleep_ms(180u64)
      return wbad
    } else if scen == 34 {
      let u1 = open_uni_s(inout c)
      if u1 == 999999u64 { return 31 }
      wbad += try_w(inout c, u1, "__CTRL_4096__", false)
      pause()
      let b = open_bidi_s(inout c)
      if b == 999999u64 { return 31 }
      wbad += try_w(inout c, b, "__REQ_DYN__", true)
      sleep_ms(150u64)
      return 0
    } else if scen == 35 {
      let u1 = open_uni_s(inout c)
      if u1 == 999999u64 { return 31 }
      wbad += try_w(inout c, u1, "__CTRL_4096__", false)
      pause()
      let b = open_bidi_s(inout c)
      if b == 999999u64 { return 31 }
      wbad += try_w(inout c, b, "__REQ_RIC1_STATIC__", true)
      sleep_ms(150u64)
      return 0
    } else if scen == 36 {
      let u1 = open_uni_s(inout c)
      if u1 == 999999u64 { return 31 }
      wbad += try_w(inout c, u1, "__CTRL_4096__", false)
      pause()
      let u2 = open_uni_s(inout c)
      if u2 == 999999u64 { return 31 }
      wbad += try_w(inout c, u2, "__ENC_TWO_INS__", false)
      pause()
      let b = open_bidi_s(inout c)
      if b == 999999u64 { return 31 }
      wbad += try_w(inout c, b, "__REQ_RIC2_ABS0__", true)
      sleep_ms(150u64)
      return 0
    } else if scen == 37 {
      let u = open_uni_s(inout c)
      if u == 999999u64 { return 31 }
      wbad += try_w(inout c, u, "__CTRL_OMITTED_CAP__", false)
      pause()
      let b = open_bidi_s(inout c)
      if b == 999999u64 { return 31 }
      wbad += try_w(inout c, b, "__REQ_STATIC__", true)
      wbad += drain_static(inout c, b)
      return wbad
    } else if scen == 38 {
      let u = open_uni_s(inout c)
      if u == 999999u64 { return 31 }
      wbad += try_w(inout c, u, "__CTRL_CAP40__", false)
      pause()
      let b = open_bidi_s(inout c)
      if b == 999999u64 { return 31 }
      wbad += try_w(inout c, b, "__REQ_STATIC__", true)
      wbad += drain_static(inout c, b)
      return wbad
    } else if scen == 39 {
      let u = open_uni_s(inout c)
      if u == 999999u64 { return 31 }
      wbad += try_w(inout c, u, "__CTRL_4096__", false)
      pause()
      let b = open_bidi_s(inout c)
      if b == 999999u64 { return 31 }
      wbad += try_w(inout c, b, "__REQ_FRAG_A__", false)
      pause()
      wbad += try_w(inout c, b, "__REQ_FRAG_B__", false)
      pause()
      wbad += try_w(inout c, b, "__REQ_FRAG_C__", true)
      wbad += drain_resp(inout c, b)
      return wbad
    } else if scen == 40 {
      let u = open_uni_s(inout c)
      if u == 999999u64 { return 31 }
      wbad += try_w(inout c, u, "__CTRL_4096__", false)
      pause()
      wbad += try_w(inout c, u, "__GREASE_FRAME__", false)
      pause()
      let b = open_bidi_s(inout c)
      if b == 999999u64 { return 31 }
      wbad += try_w(inout c, b, "__REQ_STATIC__", true)
      wbad += drain_resp(inout c, b)
      return wbad
    } else if scen == 42 {
      let u = open_uni_s(inout c)
      if u == 999999u64 { return 31 }
      wbad += try_w(inout c, u, "__CTRL_EMPTY_SETTINGS__", false)
      pause()
      let b = open_bidi_s(inout c)
      if b == 999999u64 { return 31 }
      wbad += try_w(inout c, b, "__REQ_STATIC__", true)
      wbad += drain_resp(inout c, b)
      return wbad
    } else if scen == 43 {
      let u = open_uni_s(inout c)
      if u == 999999u64 { return 31 }
      wbad += try_w(inout c, u, "__CTRL_TOO_MANY_SETTINGS__", false)
      sleep_ms(150u64)
      return 0
    } else if scen == 44 {
      let u1 = open_uni_s(inout c)
      if u1 == 999999u64 { return 31 }
      wbad += try_w(inout c, u1, "__CTRL_4096__", false)
      pause()
      let u2 = open_uni_s(inout c)
      if u2 == 999999u64 { return 31 }
      wbad += try_w(inout c, u2, "__ENC_OVERSIZE_ENTRY__", false)
      sleep_ms(150u64)
      return expect_close_code(inout c, 513)
    }
    wbad
  })
  var mode = QpackMode.fixed
  if dyn { mode = QpackMode.dynamic }
  var s = (inout listener).accept_with_qpack(mode, 4000u32) else panic("accept")
  var idx = 0usize
  var failed = false
  while idx < good && !failed {
    match (inout s).recv_request(5000u32) {
      .ok(q) {
        bad += expect(q.method == "GET" && q.path == "/ok",
                       name + "_good_request_" + String.from_u64(to_u64(idx)))
        if scen == 4 {
          var found = false
          for h in q.headers {
            if h.name == "x-custom" && h.value == "three" { found = true }
          }
          bad += expect(found, name + "_dynamic_x_custom")
        }
        var hs: List[Http3Header] = List.empty()
        hs.push(Http3Header(name: "server", value: "Sweat streams server"))
        match (inout s).send_response(q.stream_id, 200, hs, Bytes.empty(), 4000u32) {
          .ok(_) { }
          .err(e) {
            println("INFO " + name + " send_response code=" + String.from_u64(to_u64(e.code)))
            bad += expect(false, name + "_send_response")
          }
        }
        if scen == 33 && idx == 1usize {
          bad += expect(s.qpack_stats().references > 0u64, name + "_dyn_ref_after_ack")
        }
      }
      .err(e) {
        println("INFO " + name + " good_request code=" + String.from_u64(to_u64(e.code)) + " msg=" + e.message)
        bad += expect(false, name + "_good_request_err")
        failed = true
      }
    }
    idx += 1usize
  }
  if err != 0 {
    match (inout s).recv_request(5000u32) {
      .ok(q) {
        bad += expect(false, name + "_expected_err_got_ok")
        var hs: List[Http3Header] = List.empty()
        hs.push(Http3Header(name: "server", value: "Sweat streams server"))
        match (inout s).send_response(q.stream_id, 200, hs, Bytes.empty(), 2000u32) {
          .ok(_) { }
          .err(_) { }
        }
        if scen == 6 || scen == 9 || scen == 10 || scen == 11 || scen == 22 {
          bad += expect(s.peer_settings_received(), name + "_settings_before_err")
        }
      }
      .err(e) {
        println("INFO " + name + " terminal code=" + String.from_u64(to_u64(e.code)) +
                " expected=" + String.from_u64(to_u64(err)) + " msg=" + e.message)
        bad += expect(e.code == err, name + "_terminal_code")
        if scen == 6 || scen == 9 || scen == 10 || scen == 11 || scen == 22 {
          bad += expect(s.peer_settings_received(), name + "_settings_before_err")
        }
        if scen == 12 || scen == 13 || scen == 14 || scen == 15 || scen == 16 || scen == 19 || scen == 43 {
          bad += expect(!s.peer_settings_received(), name + "_settings_not_received")
        }
      }
    }
  } else {
    bad += expect(s.peer_settings_received(), name + "_settings_received")
  }
  if scen == 20 || scen == 23 || scen == 27 || scen == 44 {
    bad += expect(s.qpack_stats().decoder_bytes == 0u64, name + "_decoder_bytes_zero")
  }
  if scen == 21 {
    bad += expect(s.qpack_stats().references == 0u64 && s.qpack_stats().encoder_bytes == 0u64, name + "_sender_untouched")
  }
  if scen == 4 {
    bad += expect(s.qpack_stats().decoder_bytes > 0u64, name + "_decoder_bytes_pos")
  }
  if scen == 33 {
    bad += expect(s.qpack_stats().encoder_bytes > 0u64, name + "_encoder_bytes_pos")
  }
  if scen == 37 || scen == 38 {
    let st = s.qpack_stats()
    bad += expect(st.encoder_bytes == 0u64 && st.references == 0u64,
                  name + "_static_fallback_stats")
  }
  if scen == 17 {
    match s.peer_goaway_id() {
      .some(v) { bad += expect(v == 0u64, name + "_goaway_zero") }
      .none { bad += expect(false, name + "_goaway_zero") }
    }
  }
  let raw_ret = worker.join()
  println("INFO " + name + " raw_ret=" + String.from_u64(to_u64(raw_ret)))
  bad += expect(raw_ret == 0, name + "_raw_ret_zero")
  s.close()
  bad
}

fn run_inverted(ca: String, cert: String, key: String) io -> Int {
  var bad = 0
  let ca_pem = read_to_string(ca) else panic("ca")
  let cert_pem = read_to_string(cert) else panic("cert")
  let key_pem = read_to_string(key) else panic("key")
  var scfg = TlsServerConfig.from_pem(cert_pem, key_pem) else panic("server-config")
  scfg.alpn_protocols.push("h3")
  var listener = QuicStreamListener.bind_ipv4(127u8, 0u8, 0u8, 1u8, 0u32, scfg) else panic("bind")
  let port = listener.local_port()
  let worker = Thread.start(fn() io -> Int {
    var cfg = TlsConfig.with_ca_pem("localhost", ca_pem)
    cfg.alpn_protocols.push("h3")
    var cc = match Http3Client.connect_ipv4_with_qpack(127u8, 0u8, 0u8, 1u8, port, cfg, QpackMode.fixed, 4000u32) {
      .ok(v) { v }
      .err(_) { return 42 }
    }
    var hs: List[Http3Header] = List.empty()
    match cc.request("GET", "localhost", "/ok", hs, Bytes.empty(), 4000u32) {
      .ok(_) {
        println("INFO conn_close_app_surfacing got_ok")
        return 100
      }
      .err(e) {
        println("INFO conn_close_app_surfacing code=" + String.from_u64(to_u64(e.code)) + " expected=261 msg=" + e.message)
        if e.code == 261 { return 0 }
        return 1
      }
    }
  })
  var lc = (inout listener).accept(6000u32) else panic("raw-accept")
  var seen = false
  var n = 0
  while !seen && n < 100 {
    n += 1
    match (inout lc).read_any(6000u32) {
      .ok(m) { if m.stream_id == 0u64 { seen = true } }
      .err(_) { n = 100 }
    }
  }
  bad += expect(seen, "conn_close_app_surfacing_raw_saw_request")
  lc.close_app(261u64, "")
  sleep_ms(300u64)
  let rc = worker.join()
  println("INFO conn_close_app_surfacing raw_rc=" + String.from_u64(to_u64(rc)))
  bad += expect(rc == 0, "conn_close_app_surfacing_code_261")
  bad
}

fn run_scen(scen: Int, ca: String, cert: String, key: String) io -> Int {
  if scen == 41 { return run_inverted(ca, cert, key) }
  var name = "unknown"
  var dyn = false
  var good = 0usize
  var err = 0
__DISPATCH__
  run_one(scen, name, dyn, good, err, ca, cert, key)
}

fn main() io {
  let argv = args()
  let scen = match argv[4usize].parse_int() {
    .some(v) { v }
    .none { panic("scen") }
  }
  let bad = run_scen(scen, argv[1usize], argv[2usize], argv[3usize])
  if bad == 0 {
    println("SCEN_PASS")
  } else {
    println("SCEN_FAIL_" + String.from_u64(to_u64(bad)))
  }
}
'''


def sweat_program():
    src = SWEAT_TEMPLATE
    src = src.replace("__DISPATCH__", dispatch_code())
    for token, data in TOKENS.items():
        src = src.replace("__%s__" % token, data.hex())
    leftover = [w for w in src.split() if w.startswith("__") and w.endswith("__")]
    assert not leftover, leftover[:5]
    return src


def run_cmd(cmd, timeout):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, default=ROOT / "build" / "sweat-stage2")
    parser.add_argument("--only", default=None,
                        help="comma-separated scenario ids to run (default: all)")
    parser.add_argument("--timeout-per-scenario", type=int, default=30)
    parser.add_argument("--keep-temp", action="store_true",
                        help="keep the temporary build directory")
    args = parser.parse_args()

    check_wire_oracle()
    compiler = args.compiler.resolve()
    if not (compiler.is_file()):
        print("compiler not found: %s" % compiler, file=sys.stderr)
        return 2
    from test_net_server import make_ca_and_leaf

    only = None
    if args.only:
        only = {int(x) for x in args.only.split(",") if x.strip()}
    selected = [s for s in SCENARIOS if only is None or s[0] in only]

    if not selected or (only and len(selected) != len(only)):
        parser.error("unknown scenario id")
    tmp = Path(tempfile.mkdtemp(prefix="h3streams-"))
    try:
        ca, cert, key = make_ca_and_leaf(str(tmp), "ed25519", "h3streams")
        src = tmp / "h3_streams.swt"
        src.write_text(sweat_program())
        exe = tmp / "h3_streams"
        try:
            r = run_cmd([str(compiler), "build", str(src), "--forbid-unsafe",
                         "--deny-unused-must-use", "--no-cache", "--human",
                         "--release", "-o", str(exe)], timeout=300)
        except subprocess.TimeoutExpired:
            print("BUILD TIMEOUT", file=sys.stderr)
            return 2
        if r.returncode != 0:
            print("BUILD FAILED\n" + r.stdout + r.stderr, file=sys.stderr)
            return 2

        total_pass = 0
        total_fail = 0
        problems = []
        for sid, name, _dyn, _good, _err in selected:
            try:
                r = run_cmd([str(exe), ca, cert, key, str(sid)],
                            timeout=args.timeout_per_scenario)
                out = r.stdout or ""
                passes = [ln for ln in out.splitlines() if ln.startswith("PASS ")]
                fails = [ln for ln in out.splitlines() if ln.startswith("FAIL ")]
                infos = [ln for ln in out.splitlines() if ln.startswith("INFO ")]
                total_pass += len(passes)
                total_fail += len(fails)
                ok = ("SCEN_PASS" in out and not fails and r.returncode == 0)
                print("scen %d %s: %s (pass=%d fail=%d rc=%d)"
                      % (sid, name, "PASS" if ok else "FAIL",
                         len(passes), len(fails), r.returncode))
                for ln in infos:
                    print("  " + ln)
                for ln in fails:
                    print("  " + ln)
                    problems.append("%s: %s" % (name, ln))
                if not ok and not fails:
                    tail = (out + (r.stderr or ""))[-500:]
                    problems.append("%s: no SCEN_PASS rc=%d tail=%r"
                                    % (name, r.returncode, tail))
                    print("  tail: " + tail.replace("\n", "\\n"))
                if r.returncode != 0 and r.stderr:
                    print("  stderr: " + r.stderr.strip()[-500:])
            except subprocess.TimeoutExpired:
                total_fail += 1
                problems.append("%s: TIMEOUT after %ds"
                                % (name, args.timeout_per_scenario))
                print("scen %d %s: TIMEOUT" % (sid, name))

        print("\nH3_STREAMS SUMMARY: %s (pass=%d fail=%d scenarios=%d)"
              % ("PASS" if not problems and total_fail == 0 else "FAIL",
                 total_pass, total_fail, len(selected)))
        if problems:
            print("CORRECTNESS PROBLEMS:")
            for p in problems:
                print("  - " + p)
        return 1 if problems or total_fail else 0
    finally:
        if args.keep_temp:
            print("kept temp dir: %s" % tmp)
        else:
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
