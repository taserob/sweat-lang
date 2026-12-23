#!/usr/bin/env python3
"""Defensive tests for the static (zero-capacity) QPACK codec in std.quic.

The Python side is an independent implementation of the small subset of
RFC 9204 needed here: prefixed integers, static-table references, raw
string literals, the HTTP/3 SETTINGS frame in
``h3_encode_settings_stream``, and QUIC varints.  It constructs the RFC
9204 Appendix B.1 / RFC 7541 Appendix C Huffman vectors itself, parses
every byte the Sweat encoder emits (including the never-indexed ``N``
bit), and feeds malformed blocks to the Sweat decoder expecting a
QuicError code -- never a panic/trap.  A single Sweat harness runs all
decode, encode and settings cases in one process, so a trap on any
malformed input fails the run instead of being reported as an error.

Scope is deliberately the static helpers that precede
``h3_encode_frame`` in std.quic: dynamic-table capacity stays zero
(SETTINGS_QPACK_MAX_TABLE_CAPACITY = 0, SETTINGS_QPACK_BLOCKED_STREAMS
= 0), so RFC 9204 field sections that reference a dynamic table must
be rejected.  Huffman decoding supports symbols 32..126 only; other
symbols (controls, DEL, >= 128, EOS) must error cleanly.

Usage: python3 tests/test_qpack.py --compiler ./build/sweat-stage2
The AArch64 build is also compiled and, when qemu-aarch64[-static] is
available, executed under QEMU; pass --no-aarch64 to skip that target.
"""

import argparse
import json
import shutil
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

# RFC 9204 Appendix A static table (indices 0..98), transcribed for the
# independent parser below; not read from the implementation.
STATIC_TABLE = [
    (":authority", ""), (":path", "/"), ("age", "0"), ("content-disposition", ""),
    ("content-length", "0"), ("cookie", ""), ("date", ""), ("etag", ""),
    ("if-modified-since", ""), ("if-none-match", ""), ("last-modified", ""),
    ("link", ""), ("location", ""), ("referer", ""), ("set-cookie", ""),
    (":method", "CONNECT"), (":method", "DELETE"), (":method", "GET"),
    (":method", "HEAD"), (":method", "OPTIONS"), (":method", "POST"),
    (":method", "PUT"), (":scheme", "http"), (":scheme", "https"),
    (":status", "103"), (":status", "200"), (":status", "304"),
    (":status", "404"), (":status", "503"), ("accept", "*/*"),
    ("accept", "application/dns-message"), ("accept-encoding", "gzip, deflate, br"),
    ("accept-ranges", "bytes"), ("access-control-allow-headers", "cache-control"),
    ("access-control-allow-headers", "content-type"), ("access-control-allow-origin", "*"),
    ("cache-control", "max-age=0"), ("cache-control", "max-age=2592000"),
    ("cache-control", "max-age=604800"), ("cache-control", "no-cache"),
    ("cache-control", "no-store"), ("cache-control", "public, max-age=31536000"),
    ("content-encoding", "br"), ("content-encoding", "gzip"),
    ("content-type", "application/dns-message"), ("content-type", "application/javascript"),
    ("content-type", "application/json"), ("content-type", "application/x-www-form-urlencoded"),
    ("content-type", "image/gif"), ("content-type", "image/jpeg"),
    ("content-type", "image/png"), ("content-type", "text/css"),
    ("content-type", "text/html; charset=utf-8"), ("content-type", "text/plain"),
    ("content-type", "text/plain;charset=utf-8"), ("range", "bytes=0-"),
    ("strict-transport-security", "max-age=31536000"),
    ("strict-transport-security", "max-age=31536000; includesubdomains"),
    ("strict-transport-security", "max-age=31536000; includesubdomains; preload"),
    ("vary", "accept-encoding"), ("vary", "origin"),
    ("x-content-type-options", "nosniff"), ("x-xss-protection", "1; mode=block"),
    (":status", "100"), (":status", "204"), (":status", "206"), (":status", "302"),
    (":status", "400"), (":status", "403"), (":status", "421"), (":status", "425"),
    (":status", "500"), ("accept-language", ""),
    ("access-control-allow-credentials", "FALSE"), ("access-control-allow-credentials", "TRUE"),
    ("access-control-allow-headers", "*"), ("access-control-allow-methods", "get"),
    ("access-control-allow-methods", "get, post, options"),
    ("access-control-allow-methods", "options"), ("access-control-expose-headers", "content-length"),
    ("access-control-request-headers", "content-type"), ("access-control-request-method", "get"),
    ("access-control-request-method", "post"), ("alt-svc", "clear"),
    ("authorization", ""), ("content-security-policy", "script-src 'none'; object-src 'none'; base-uri 'none'"),
    ("early-data", "1"), ("expect-ct", ""), ("forwarded", ""), ("if-range", ""),
    ("origin", ""), ("purpose", "prefetch"), ("server", ""), ("timing-allow-origin", "*"),
    ("upgrade-insecure-requests", "1"), ("user-agent", ""), ("x-forwarded-for", ""),
    ("x-frame-options", "deny"), ("x-frame-options", "sameorigin"),
]
assert len(STATIC_TABLE) == 99


# --------------------------------------------------------------------------
# Independent RFC 9204 primitives (Python)
# --------------------------------------------------------------------------

def pref_enc(value, prefix_bits, mask):
    """RFC 7541 Section 5.1 prefixed integer with the given first-byte mask."""
    max_prefix = (1 << prefix_bits) - 1
    if value < max_prefix:
        return bytes([mask | value])
    out = bytearray([mask | max_prefix])
    rest = value - max_prefix
    while rest >= 128:
        out.append((rest & 127) | 128)
        rest >>= 7
    out.append(rest)
    return bytes(out)


def pref_dec(data, pos, prefix_bits):
    if pos >= len(data):
        raise AssertionError("prefixed integer truncated in encoder output")
    max_prefix = (1 << prefix_bits) - 1
    value = data[pos] & max_prefix
    pos += 1
    if value < max_prefix:
        return value, pos
    shift = 0
    while True:
        assert pos < len(data) and shift <= 56, "prefixed integer overlong in encoder output"
        byte = data[pos]
        pos += 1
        value += (byte & 127) << shift
        if not byte & 128:
            return value, pos
        shift += 7


def indexed(idx):
    return pref_enc(idx, 6, 0xC0)


def name_ref(idx, value=b"", never=False, huffman=None):
    raw = huffman if huffman is not None else value
    return (pref_enc(idx, 4, 0x70 if never else 0x50)
            + pref_enc(len(raw), 7, 0x80 if huffman is not None else 0x00) + raw)


def literal(name, value, never=False, name_huffman=None, value_huffman=None):
    name_raw = name_huffman if name_huffman is not None else name
    mask = 0x20 | (0x10 if never else 0) | (0x08 if name_huffman is not None else 0)
    out = pref_enc(len(name_raw), 3, mask) + name_raw
    value_raw = value_huffman if value_huffman is not None else value
    return out + pref_enc(len(value_raw), 7, 0x80 if value_huffman is not None else 0x00) + value_raw


def block(*fields):
    """Encoded field section prefix: Required Insert Count 0, Base 0."""
    return pref_enc(0, 8, 0) + pref_enc(0, 7, 0) + b"".join(fields)


def parse_string(data, pos, prefix_bits):
    # The H bit sits immediately above the length prefix bits.
    assert pos < len(data), "string truncated in encoder output"
    assert not data[pos] & (1 << prefix_bits), "encoder must not Huffman-encode"
    length, pos = pref_dec(data, pos, prefix_bits)
    raw = data[pos:pos + length]
    assert len(raw) == length, "string overruns encoder output"
    return raw.decode("utf-8"), pos + length


def parse_qpack(data):
    """Parse static-mode encoder output into (name, value, form, never)."""
    ric, pos = pref_dec(data, 0, 8)
    assert ric == 0, f"Required Insert Count {ric}, want 0 at capacity 0"
    assert pos < len(data), "missing Delta Base"
    assert not data[pos] & 0x80, "Delta Base sign set in encoder output"
    delta, pos = pref_dec(data, pos, 7)
    assert delta == 0, f"Delta Base {delta}, want 0"
    fields = []
    while pos < len(data):
        byte = data[pos]
        if byte & 0x80:
            assert byte & 0x40, "encoder emitted a dynamic indexed field line"
            idx, pos = pref_dec(data, pos, 6)
            assert idx < len(STATIC_TABLE), f"static index {idx} out of range"
            name, value = STATIC_TABLE[idx]
            fields.append((name, value, "indexed", False))
        elif byte & 0xC0 == 0x40:
            never = bool(byte & 0x20)
            assert byte & 0x10, "encoder emitted a dynamic name reference"
            idx, pos = pref_dec(data, pos, 4)
            assert idx < len(STATIC_TABLE), f"static name index {idx} out of range"
            value, pos = parse_string(data, pos, 7)
            fields.append((STATIC_TABLE[idx][0], value, "name_ref", never))
        elif byte & 0xE0 == 0x20:
            never = bool(byte & 0x10)
            name, pos = parse_string(data, pos, 3)
            value, pos = parse_string(data, pos, 7)
            fields.append((name, value, "literal", never))
        else:
            raise AssertionError(f"encoder emitted unsupported form byte {byte:#x}")
    return fields


def quic_varint_encode(value):
    if value < 64:
        return bytes([value])
    if value < 16384:
        return (value | 0x4000).to_bytes(2, "big")
    if value < 1073741824:
        return (value | 0x80000000).to_bytes(4, "big")
    return (value | 0xC000000000000000).to_bytes(8, "big")


def quic_varint_decode(data, pos):
    length = 1 << (data[pos] >> 6)
    value = int.from_bytes(data[pos:pos + length], "big") & ((1 << (8 * length - 2)) - 1)
    return value, pos + length


def parse_settings_stream(data):
    stream_id, pos = quic_varint_decode(data, 0)
    assert stream_id == 0, f"control stream id {stream_id}"
    frame_type, pos = quic_varint_decode(data, pos)
    assert frame_type == 4, f"SETTINGS frame type {frame_type}"
    frame_len, pos = quic_varint_decode(data, pos)
    end = pos + frame_len
    assert end == len(data), "trailing bytes after SETTINGS frame"
    pairs = []
    while pos < end:
        key, pos = quic_varint_decode(data, pos)
        value, pos = quic_varint_decode(data, pos)
        pairs.append((key, value))
    assert pos == end
    return pairs


# --------------------------------------------------------------------------
# Cases
# --------------------------------------------------------------------------

# RFC 7541 Appendix C.4 Huffman byte strings (independent of the code
# under test, which only supports the symbols they contain).
HUFF_WWW_EXAMPLE_COM = bytes.fromhex("f1e3c2e5f23a6ba0ab90f4ff")
HUFF_NO_CACHE = bytes.fromhex("a8eb10649cbf")
HUFF_CUSTOM_KEY = bytes.fromhex("25a849e95ba97d7f")
HUFF_CUSTOM_VALUE = bytes.fromhex("25a849e95bb8e8b4bf")
# RFC 9204 Appendix B.1: static :path name reference, Base 0.
RFC9204_B1 = bytes.fromhex("0000510b2f696e6465782e68746d6c")
# RFC 9204 Appendix B.2 field section (dynamic table, capacity 220):
# must be rejected in zero-capacity mode, not decoded.
RFC9204_B2 = bytes.fromhex("03811011")

# (label, block, ("ok", [(name, value), ...]) | ("err", quic_error_code))
DECODE_CASES = [
    ("empty-block", block(), ("ok", [])),
    ("rfc9204-b1", RFC9204_B1, ("ok", [(":path", "/index.html")])),
    ("indexed-method-get", block(indexed(17)), ("ok", [(":method", "GET")])),
    ("indexed-status-200", block(indexed(25)), ("ok", [(":status", "200")])),
    ("indexed-boundary-98", block(indexed(98)), ("ok", [("x-frame-options", "sameorigin")])),
    ("name-ref-authority", block(name_ref(0, b"www.example.com")),
     ("ok", [(":authority", "www.example.com")])),
    ("name-ref-never-cookie", block(name_ref(5, b"a=b", never=True)),
     ("ok", [("cookie", "a=b")])),
    ("name-ref-never-auth-empty", block(name_ref(84, b"", never=True)),
     ("ok", [("authorization", "")])),
    ("literal-never-api-key", block(literal(b"x-api-key", b"secret", never=True)),
     ("ok", [("x-api-key", "secret")])),
    ("literal-custom", block(literal(b"x-custom", b"value")),
     ("ok", [("x-custom", "value")])),
    ("literal-peer-case", block(literal(b"X-Custom", b"V")),
     ("ok", [("X-Custom", "V")])),
    ("huffman-www", block(name_ref(0, huffman=HUFF_WWW_EXAMPLE_COM)),
     ("ok", [(":authority", "www.example.com")])),
    ("huffman-no-cache", block(name_ref(36, huffman=HUFF_NO_CACHE)),
     ("ok", [("cache-control", "no-cache")])),
    ("huffman-custom", block(literal(b"", b"", name_huffman=HUFF_CUSTOM_KEY,
                                     value_huffman=HUFF_CUSTOM_VALUE)),
     ("ok", [("custom-key", "custom-value")])),
    ("huffman-a", block(name_ref(1, huffman=b"\x1f")), ("ok", [(":path", "a")])),
    ("huffman-empty", block(name_ref(1, huffman=b"")), ("ok", [(":path", "")])),
    ("value-len-127", block(literal(b"x-127", b"c" * 127)), ("ok", [("x-127", "c" * 127)])),
    ("value-len-128", block(literal(b"x-128", b"a" * 128)), ("ok", [("x-128", "a" * 128)])),
    ("value-len-300", block(literal(b"x-long", b"b" * 300)), ("ok", [("x-long", "b" * 300)])),
    ("multi-field", block(indexed(17), name_ref(5, b"x=1", never=True),
                          literal(b"x-api-key", b"k", never=True), indexed(25)),
     ("ok", [(":method", "GET"), ("cookie", "x=1"), ("x-api-key", "k"), (":status", "200")])),
    # No dynamic references: RFC 9204 allows any (non-negative) Base.
    ("nonzero-delta-base", bytes([0, 5]) + indexed(17), ("ok", [(":method", "GET")])),
    ("count-128", block(*([indexed(17)] * 128)), ("ok", [(":method", "GET")] * 128)),
    # --- malformed inputs: each must return the given QuicError code ---
    ("err-empty-block", b"", ("err", 205)),
    ("err-one-byte-block", b"\x00", ("err", 205)),
    ("err-ric-truncated", bytes([0xFF, 0x80, 0x80]), ("err", 201)),
    ("err-ric-overflow", bytes([0xFF] * 10 + [0x01]), ("err", 201)),
    ("err-rfc9204-b2-dynamic", RFC9204_B2, ("err", 206)),
    ("err-ric-nonzero", b"\x01\x00", ("err", 206)),
    ("err-negative-base", b"\x00\x80" + indexed(17), ("err", 206)),
    ("err-delta-truncated", b"\x00\xff", ("err", 201)),
    ("err-missing-value-string", block(b"\x20"), ("err", 203)),
    ("err-index-truncated-int", block(b"\xff"), ("err", 201)),
    ("err-string-len-truncated-int", block(bytes([0x51, 0xFF])), ("err", 201)),
    ("err-string-truncated", block(bytes([0x51, 10]) + b"abc"), ("err", 204)),
    ("err-name-truncated", block(bytes([0x25]) + b"ab"), ("err", 204)),
    ("err-string-len-65537", block(bytes([0x51]) + pref_enc(65537, 7, 0)), ("err", 204)),
    ("err-string-len-2pow60", block(bytes([0x51]) + pref_enc(1 << 60, 7, 0)), ("err", 204)),
    ("err-huffman-ff16", block(name_ref(0, huffman=b"\xff" * 16)), ("err", 202)),
    ("err-huffman-ff2", block(name_ref(0, huffman=b"\xff\xff")), ("err", 202)),
    # RFC 7541 symbol 0 (13-bit code 0x1ff8) plus 111 padding: unsupported.
    ("err-huffman-nul", block(name_ref(0, huffman=bytes.fromhex("ffc7"))), ("err", 202)),
    # 'a' (5-bit code 00011) with 000 padding instead of 111.
    ("err-huffman-bad-padding", block(name_ref(1, huffman=b"\x18")), ("err", 202)),
    ("err-huffman-truncated", block(bytes([0x50, 0x8C]) + b"\x01\x02\x03"), ("err", 204)),
    ("err-static-index-99", block(indexed(99)), ("err", 208)),
    ("err-static-index-1337", block(indexed(1337)), ("err", 208)),
    ("err-static-name-index-99", block(name_ref(99, b"x")), ("err", 208)),
    ("err-dynamic-indexed", block(b"\x80"), ("err", 206)),
    ("err-dynamic-name-ref", block(bytes([0x40, 0x00])), ("err", 206)),
    ("err-postbase-indexed", block(b"\x10"), ("err", 209)),
    ("err-postbase-name-ref", block(b"\x00"), ("err", 209)),
    ("err-count-129", block(*([indexed(17)] * 129)), ("err", 207)),
]

# (label, [(input name, value)], [(decoded name, value, form, never-indexed)])
ENCODE_CASES = [
    ("auth-bearer", [("authorization", "Bearer abc123")],
     [("authorization", "Bearer abc123", "name_ref", True)]),
    ("auth-empty", [("authorization", "")],
     [("authorization", "", "name_ref", True)]),
    ("auth-caps", [("AUTHORIZATION", "Bearer caps")],
     [("authorization", "Bearer caps", "name_ref", True)]),
    ("proxy-auth", [("proxy-authorization", "Basic cHc=")],
     [("proxy-authorization", "Basic cHc=", "literal", True)]),
    ("proxy-auth-empty", [("proxy-authorization", "")],
     [("proxy-authorization", "", "literal", True)]),
    ("cookie-value", [("cookie", "session=abc; HttpOnly")],
     [("cookie", "session=abc; HttpOnly", "name_ref", True)]),
    ("cookie-empty", [("cookie", "")], [("cookie", "", "name_ref", True)]),
    ("set-cookie-value", [("set-cookie", "id=1; Path=/")],
     [("set-cookie", "id=1; Path=/", "name_ref", True)]),
    ("set-cookie-empty", [("set-cookie", "")],
     [("set-cookie", "", "name_ref", True)]),
    ("api-key", [("x-api-key", "secret-key")],
     [("x-api-key", "secret-key", "literal", True)]),
    ("api-key-caps-empty", [("X-Api-Key", "")],
     [("x-api-key", "", "literal", True)]),
    ("auth-token", [("x-auth-token", "tok")],
     [("x-auth-token", "tok", "literal", True)]),
    ("access-token", [("x-access-token", "tok2")],
     [("x-access-token", "tok2", "literal", True)]),
    ("access-token-caps-empty", [("X-ACCESS-TOKEN", "")],
     [("x-access-token", "", "literal", True)]),
    # Non-sensitive fields keep their previous static-table choices.
    ("method-get", [(":method", "GET")], [(":method", "GET", "indexed", False)]),
    ("method-patch", [(":method", "PATCH")], [(":method", "PATCH", "name_ref", False)]),
    ("path-index", [(":path", "/index.html")], [(":path", "/index.html", "name_ref", False)]),
    ("content-type-json", [("content-type", "application/json")],
     [("content-type", "application/json", "indexed", False)]),
    ("content-length-0", [("content-length", "0")],
     [("content-length", "0", "indexed", False)]),
    ("frame-options-98", [("x-frame-options", "sameorigin")],
     [("x-frame-options", "sameorigin", "indexed", False)]),
    ("accept-encoding", [("accept-encoding", "gzip, deflate, br")],
     [("accept-encoding", "gzip, deflate, br", "indexed", False)]),
    ("cache-control-nocache", [("cache-control", "no-cache")],
     [("cache-control", "no-cache", "indexed", False)]),
    ("custom-literal", [("x-custom-h3", "zero-libc")],
     [("x-custom-h3", "zero-libc", "literal", False)]),
    ("combined", [(":method", "GET"), ("authorization", "Bearer z"), ("cookie", ""),
                  ("x-api-key", "k"), ("x-custom", "v"), (":status", "200")],
     [(":method", "GET", "indexed", False), ("authorization", "Bearer z", "name_ref", True),
      ("cookie", "", "name_ref", True), ("x-api-key", "k", "literal", True),
      ("x-custom", "v", "literal", False), (":status", "200", "indexed", False)]),
]

EXPECTED_SETTINGS = b"".join(quic_varint_encode(v) for v in (0, 4, 4, 1, 0, 7, 0))


# --------------------------------------------------------------------------
# Sweat harness generation
# --------------------------------------------------------------------------

def sweat_source():
    lines = [
        "use std.quic (qpack_decode_headers, qpack_encode_headers, h3_encode_settings_stream, Http3Header)",
        "use std.io (println)",
        "",
        "fn show_decode_case(idx: Int, ref blk: Bytes) io {",
        '  println("decode-case {idx}")',
        "  match qpack_decode_headers(blk) {",
        "    .ok(v) {",
        '      println("ok {v.len()}")',
        '      for h in v { println("{h.name}={h.value}") }',
        "    }",
        '    .err(e) { println("err {e.code}") }',
        "  }",
        "}",
        "",
        "fn show_encode_case(idx: Int, ref headers: List[Http3Header]) io {",
        '  println("encode-case {idx}")',
        "  let enc = qpack_encode_headers(headers)",
        '  println("len {enc.len()}")',
        '  for x in enc { println("{x}") }',
        "  match qpack_decode_headers(enc) {",
        "    .ok(v) {",
        '      println("rt-ok {v.len()}")',
        '      for h in v { println("{h.name}={h.value}") }',
        "    }",
        '    .err(e) { println("rt-err {e.code}") }',
        "  }",
        "}",
        "",
        "fn show_settings() io {",
        '  println("settings-case")',
        "  match h3_encode_settings_stream() {",
        "    .ok(v) {",
        '      println("len {v.len()}")',
        '      for x in v { println("{x}") }',
        "    }",
        '    .err(e) { println("err {e.code}") }',
        "  }",
        "}",
        "",
        "fn main() io {",
        "  var blk = Bytes.empty()",
    ]
    for idx, (label, data, _expected) in enumerate(DECODE_CASES):
        lines.append(f"  // decode {idx} {label}")
        lines.append("  blk = Bytes.empty()")
        for byte in data:
            lines.append(f"  (inout blk).push({byte}u8)")
        lines.append(f"  show_decode_case({idx}, blk)")
    lines += ["  var hs: List[Http3Header] = List.empty()"]
    for idx, (label, headers, _expected) in enumerate(ENCODE_CASES):
        lines.append(f"  // encode {idx} {label}")
        lines.append("  hs = List.empty()")
        for name, value in headers:
            lines.append("  (inout hs).push(Http3Header(name: "
                         f"{json.dumps(name)}, value: {json.dumps(value)}))")
        lines.append(f"  show_encode_case({idx}, hs)")
    lines += ["  show_settings()", '  println("done")', "}", ""]
    return "\n".join(lines)


# --------------------------------------------------------------------------
# Output validation
# --------------------------------------------------------------------------

class Cursor:
    def __init__(self, text):
        self.lines = text.splitlines()
        self.pos = 0

    def next(self, what):
        assert self.pos < len(self.lines), f"output ended before {what}"
        line = self.lines[self.pos]
        self.pos += 1
        return line

    def expect(self, want, what):
        got = self.next(what)
        assert got == want, f"{what}: got {got!r}, want {want!r}"

    def done(self):
        assert self.pos == len(self.lines), f"trailing output: {self.lines[self.pos:]!r}"


def split_header(line):
    name, sep, value = line.partition("=")
    assert sep, f"malformed header line {line!r}"
    return (name, value)


def validate(text, target):
    cur = Cursor(text)
    for idx, (label, _data, expected) in enumerate(DECODE_CASES):
        cur.expect(f"decode-case {idx}", f"[{target}] decode case {idx} {label}")
        kind, want = expected
        status = cur.next(f"[{target}] decode case {idx} {label} status")
        if kind == "err":
            assert status == f"err {want}", \
                f"[{target}] decode {label}: got {status!r}, want err {want}"
        else:
            assert status == f"ok {len(want)}", \
                f"[{target}] decode {label}: got {status!r}, want ok {len(want)}"
            got = [split_header(cur.next(f"[{target}] decode {label} header")) for _ in want]
            assert got == list(want), f"[{target}] decode {label}: got {got!r}, want {want!r}"
    for idx, (label, _headers, expected) in enumerate(ENCODE_CASES):
        cur.expect(f"encode-case {idx}", f"[{target}] encode case {idx} {label}")
        status = cur.next(f"[{target}] encode case {idx} {label} length")
        assert status.startswith("len "), f"[{target}] encode {label}: {status!r}"
        length = int(status.split()[1])
        data = bytes(int(cur.next(f"[{target}] encode {label} byte")) for _ in range(length))
        got = parse_qpack(data)
        assert got == list(expected), \
            f"[{target}] encode {label}: independent parse {got!r}, want {list(expected)!r} (bytes {data.hex()})"
        status = cur.next(f"[{target}] encode {label} round-trip status")
        assert status == f"rt-ok {len(expected)}", \
            f"[{target}] encode {label} round-trip: {status!r}"
        rt = [split_header(cur.next(f"[{target}] encode {label} round-trip header"))
              for _ in expected]
        want_headers = [(name, value) for name, value, _form, _never in expected]
        assert rt == want_headers, \
            f"[{target}] encode {label} round-trip headers: got {rt!r}, want {want_headers!r}"
    cur.expect("settings-case", f"[{target}] settings case")
    status = cur.next(f"[{target}] settings status")
    assert status.startswith("len "), f"[{target}] settings: {status!r}"
    length = int(status.split()[1])
    data = bytes(int(cur.next(f"[{target}] settings byte")) for _ in range(length))
    assert data == EXPECTED_SETTINGS, \
        f"[{target}] settings bytes {data.hex()}, want {EXPECTED_SETTINGS.hex()}"
    pairs = parse_settings_stream(data)
    assert pairs == [(1, 0), (7, 0)], \
        f"[{target}] settings pairs {pairs!r}, want QPACK capacity/blocked streams both 0"
    cur.expect("done", f"[{target}] completion marker")
    cur.done()


def build_and_run(compiler, work, source_path, source, name, flags, runner, target):
    source_path.write_text(source, encoding="utf-8")
    exe = work / name
    build = subprocess.run(
        [str(compiler), "build", str(source_path), "--no-cache", "--human", *flags, "-o", str(exe)],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=180)
    assert build.returncode == 0, \
        f"[{target}] compile failed (rc={build.returncode}):\n{build.stdout}\n{build.stderr}"
    if runner is None:
        print(f"[{target}] compiled; execution skipped (no QEMU runner found)")
        return
    run = subprocess.run([*runner, str(exe)], stdout=subprocess.PIPE,
                         stderr=subprocess.PIPE, text=True, timeout=60)
    assert run.returncode == 0, \
        f"[{target}] harness trapped or failed (rc={run.returncode}):\n{run.stdout}\n{run.stderr}"
    validate(run.stdout, target)
    print(f"[{target}] passed {len(DECODE_CASES)} decode cases, "
          f"{len(ENCODE_CASES)} encode cases and the settings check")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, default=ROOT / "build/sweat-stage2",
                        help="Sweat compiler binary (default: build/sweat-stage2)")
    parser.add_argument("--no-aarch64", action="store_true",
                        help="skip the AArch64/QEMU target")
    opts = parser.parse_args()
    compiler = opts.compiler.expanduser().resolve()
    if not compiler.is_file():
        parser.error(f"compiler not found: {compiler}")

    source = sweat_source()
    tmp_root = "/tmp/opencode" if Path("/tmp/opencode").is_dir() else None
    with tempfile.TemporaryDirectory(prefix="sweat-qpack-", dir=tmp_root) as tmp:
        work = Path(tmp)
        build_and_run(compiler, work, work / "qpack_native.swt", source,
                      "qpack-native", [], [], "native")
        if not opts.no_aarch64:
            qemu = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")
            runner = [qemu] if qemu else None
            build_and_run(compiler, work, work / "qpack_aarch64.swt", source,
                          "qpack-aarch64", ["--release", "--strip", "--target", "aarch64-linux"],
                          runner, "aarch64-linux")
    print("QPACK static codec passed (zero dynamic-table capacity)")


if __name__ == "__main__":
    main()
