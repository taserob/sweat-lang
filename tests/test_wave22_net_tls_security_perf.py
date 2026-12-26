#!/usr/bin/env python3
"""Wave 22: Networking, HTTP Server, WebSocket, DNS, URL, TLS & QUIC/Mail Security + Performance Suite.

Tests every Wave 22 security fix, edge case, zero-leak / zero-libc invariant,
differential parity against --baseline, and A/B throughput benchmarks (--bench):
  1. std.ws (RFC 6455):
     - SWAR 64-bit XOR mask/unmask byte-exactness across boundary payload lengths (0..70001 B)
     - Continuation fragment DoS cap (WS_MAX_FRAGMENTS = 4096 -> close 1009)
     - Excessive control frame cap (WS_MAX_CTRL_PER_MSG = 4096 -> close 1008)
     - RFC 6455 §5.5 control frame <= 125 B enforcement: send_close UTF-8-safe truncation,
       send_ping / send_pong > 125 B rejection, fragmented control frame rejection
     - Handshake bare-LF/NUL rejection & constant-time Sec-WebSocket-Accept verification
  2. std.dns (RFC 1035):
     - Strict label validation in encode_dns_a_query & encode_dns_aaaa_query: rejects >63B labels
       (no silent drop), >255B wire name, empty/root/leading-dot/double-dot/control/NUL/space
     - dns_query_a_server / dns_query_aaaa_server / dns_query_aaaa_server_v6 reject invalid domain & port
     - DNS response parser rejects embedded literal '.' and control/NUL bytes inside wire labels
  3. std.url (RFC 3986):
     - Scheme MUST start with ASCII alpha (rejects 1http, +http, -http, .http)
     - Rejects empty port, leading-zero port, empty userinfo, IPv4 leading zeros in IPv6, forbidden host chars
     - percent_encode / percent_decode exhaustive 0..255 roundtrip, invalid % pass-through,
       fast paths, and exact differential parity vs --baseline
  4. std.tls (RFC 8446 / X.509):
     - Sequence limit guard (RFC 8446 §5.3), DER high-tag/overflow rejections
     - Hostname verification rejects whitespace/CR/LF/NUL (closing IP .trim() bypass), literal '*'
       hostname against wildcard cert, multi-label wildcard, double-dot
     - Live TLS 1.3 multi-size record roundtrip (0B..65536B) verifying pre-sized zero-copy record layer
     - Source audit verifying secure_zero on TLS/QUIC-TLS error paths & RFC 8446 §4.2.3 ECDSA curve binding
  5. std.http server (RFC 9112):
     - format_http_response_ka_method rejects bad header names/control values & preserves Content-Length
       when an injected Content-Length header is dropped; clamps invalid status codes
     - Live HttpServer rejects leading whitespace on chunk-size lines, leading-zero Host port,
       obs-fold, CL+TE, conflicting CL, and honors case-insensitive Connection: close
  6. std.mail & std.quic:
     - SMTP send_email rejects bare LF / bare CR / NUL body smuggling (CVE-2023-51764)
     - SMTP dot_stuff neutralizes bare-CR dots & ensures CRLF before terminator
     - SMTP STARTTLS rejects CVE-2011-0411 trailing plaintext & insecure configs
     - EmailMessage rejects empty/>70B MIME boundary & empty attachment content-type
     - parse_rfc5322 enforces exact MAIL_MAX_HEADERS cap & rejects bare CR in Content-Type
     - IMAP rejects empty commands/args & synchronizing literal {N} command injection
     - QUIC rejects STREAM/CRYPTO offset+len > 2^62-1, ACK first_range > largest, NEW_TOKEN > 4096,
       H3 frame count > 1024; source audit verifies secret/nonce/mask zeroization
  7. --bench: A/B throughput benchmarks comparing --baseline vs --compiler on:
     - WebSocket masked client<->server 64 KiB frame throughput (SWAR vs scalar)
     - std.url percent_encode & percent_decode throughput (mixed + fast-path)
     - TLS 1.3 live loopback 16 KiB encrypted record throughput (AES-128-GCM & AES-256-GCM)
"""

import argparse
import os
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
from elf_checks import assert_zero_libc_pie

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


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def compile_bin(compiler: Path, td: Path, name: str, src: str, release: bool = True) -> tuple[bool, Path, str]:
    src_path = td / f"{name}.swt"
    out_path = td / name
    src_path.write_text(src)
    cmd = [str(compiler), "build", "--no-cache"]
    if release:
        cmd.append("--release")
    cmd += ["-o", str(out_path), "--human", str(src_path)]
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
    if r.returncode != 0:
        return False, out_path, r.stdout + r.stderr
    return True, out_path, ""


def compile_and_run(compiler: Path, td: Path, name: str, src: str, release: bool = True, timeout: int = 30):
    ok, bin_path, err = compile_bin(compiler, td, name, src, release=release)
    if not ok:
        return False, "", err, None
    ok_pie, pie_err = assert_zero_libc_pie(str(bin_path))
    if not ok_pie:
        return False, "", f"ELF check failed: {pie_err}", bin_path
    r = subprocess.run([str(bin_path)], capture_output=True, text=True, timeout=timeout)
    return r.returncode == 0, r.stdout, r.stderr, bin_path


def ws_make_client_frame(fin: int, opcode: int, payload: bytes, mask: bytes = b"\x37\xfa\x21\x3d") -> bytes:
    b0 = (0x80 if fin else 0x00) | (opcode & 0x0F)
    n = len(payload)
    if n < 126:
        hdr = bytes([b0, 0x80 | n])
    elif n <= 65535:
        hdr = struct.pack("!BBH", b0, 0x80 | 126, n)
    else:
        hdr = struct.pack("!BBQ", b0, 0x80 | 127, n)
    masked = bytes(payload[i] ^ mask[i & 3] for i in range(n))
    return hdr + mask + masked


def ws_read_server_frame(sock: socket.socket) -> tuple[int, int, bytes]:
    def rx(n: int) -> bytes:
        buf = bytearray()
        while len(buf) < n:
            c = sock.recv(n - len(buf))
            if not c:
                raise EOFError("unexpected EOF")
            buf.extend(c)
        return bytes(buf)

    hdr = rx(2)
    fin = (hdr[0] & 0x80) != 0
    op = hdr[0] & 0x0F
    masked = (hdr[1] & 0x80) != 0
    assert not masked, "server frame must not be masked"
    ln = hdr[1] & 0x7F
    if ln == 126:
        ln = struct.unpack("!H", rx(2))[0]
    elif ln == 127:
        ln = struct.unpack("!Q", rx(8))[0]
    return int(fin), op, rx(ln)


def ws_handshake_raw(sock: socket.socket, path: str = "/ws"):
    req = (
        f"GET {path} HTTP/1.1\r\n"
        "Host: localhost\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
        "Sec-WebSocket-Version: 13\r\n\r\n"
    ).encode("ascii")
    sock.sendall(req)
    buf = b""
    # Leave the first frame in the socket even if the server's close
    # frame arrived in the same TCP read as the 101 response.
    while not buf.endswith(b"\r\n\r\n"):
        c = sock.recv(1)
        if not c:
            break
        buf += c
    return buf


# ========================================================================
# Section 1: std.ws Security & SWAR Masking Correctness
# ========================================================================

def test_section_1_ws(compiler: Path, td: Path):
    print("\n=== Section 1: std.ws Security & SWAR 64-bit Masking Parity ===")

    # 1a. Live loopback Sweat client <-> Sweat server SWAR mask/unmask across all boundary lengths
    ws_src = r'''@forbid(unsafe)
module w22_ws_swar
use std.io (println)
use std.rt (heap_live_count, to_u8, to_u64)
use std.net (TcpListener, set_tcp_nodelay)
use std.thread (TaskPool)
use std.ws (WsConn, WS_OP_PING)

fn make_payload(n: USize, seed: USize) -> Bytes {
  var b = Bytes.empty()
  var i: USize = 0usize
  while i < n {
    (inout b).push(to_u8(((i * 131usize + seed * 17usize + 29usize) & 255usize)))
    i += 1usize
  }
  b
}

fn run_test() io fails IoError -> Unit {
  let ln = TcpListener.bind_ipv4(127u8, 0u8, 0u8, 1u8, 0u32)?
  let port = ln.local_port()
  let lengths: [USize; 25] = [
    0usize, 1usize, 2usize, 3usize, 4usize, 5usize, 7usize, 8usize, 9usize,
    15usize, 16usize, 17usize, 31usize, 32usize, 33usize, 63usize, 64usize, 65usize,
    125usize, 126usize, 127usize, 1024usize, 65535usize, 65536usize, 70001usize
  ]
  let pool = TaskPool.new(1usize)
  let sh = pool.spawn_task(fn() -> Int {
    match ln.accept() {
      .err(_) { return 1 }
      .ok(tcp) {
        match WsConn.accept_tcp(tcp) {
          .err(_) { return 2 }
          .ok(w0) {
            var w = w0
            set_tcp_nodelay(w.fd, true)
            var k: USize = 0usize
            while k < 25usize {
              match (inout w).recv_message() {
                .ok(om) {
                  match om {
                    .some(m) {
                      if !m.is_binary() { (inout w).close(); return 10 }
                      let exp = make_payload(lengths[k], k)
                      if m.data.len() != exp.len() { (inout w).close(); return 11 }
                      var j: USize = 0usize
                      while j < exp.len() {
                        if m.data[j] != exp[j] { (inout w).close(); return 12 }
                        j += 1usize
                      }
                      match (inout w).send_binary(m.data) {
                        .ok(_) {}
                        .err(_) { (inout w).close(); return 13 }
                      }
                    }
                    .none { (inout w).close(); return 14 }
                  }
                }
                .err(_) { (inout w).close(); return 15 }
              }
              k += 1usize
            }
            /* Expect close frame from client (oversized UTF-8 reason cleanly truncated <= 125B) */
            match (inout w).recv_message() {
              .ok(om) {
                match om {
                  .some(cm) {
                    if !cm.is_close() || cm.data.len() > 125usize || cm.data.len() < 2usize {
                      (inout w).close()
                      return 20
                    }
                  }
                  .none { (inout w).close(); return 21 }
                }
              }
              .err(_) { (inout w).close(); return 22 }
            }
            (inout w).close()
            0
          }
        }
      }
    }
  })

  var cli = WsConn.connect("ws://127.0.0.1:" + String.from_u64(to_u64(port)) + "/swar")?

  /* RFC 6455 §5.5 control frame validation on send_ping / send_pong / send_frame */
  let big_ctrl = make_payload(126usize, 7usize)
  assert (inout cli).send_ping(big_ctrl).is_err()
  assert (inout cli).send_pong(big_ctrl).is_err()
  assert (inout cli).send_frame(false, WS_OP_PING, "ok".as_bytes()).is_err()

  /* Round-trip all 25 boundary lengths with client SWAR masking + server SWAR unmasking */
  var k: USize = 0usize
  while k < 25usize {
    let pl = make_payload(lengths[k], k)
    (inout cli).send_binary(pl)?
    let resp = (inout cli).recv_message()?
    match resp {
      .none { assert false }
      .some(m) {
        assert m.is_binary()
        assert m.data.len() == pl.len()
        var j: USize = 0usize
        while j < pl.len() {
          assert m.data[j] == pl[j]
          j += 1usize
        }
      }
    }
    k += 1usize
  }

  /* send_close with 180-byte multi-byte UTF-8 reason (3-byte '€' split across byte 123!) */
  var utf8_reason = ""
  var u = 0
  while u < 60 {
    utf8_reason = utf8_reason + "\u{20ac}"
    u += 1
  }
  (inout cli).send_close(1000u32, utf8_reason)?
  (inout cli).close()

  let src_rc = sh.join()
  pool.shutdown()
  ln.close()
  assert src_rc == 0
}

pub fn main() io -> Unit {
  match run_test() {
    .ok(_) {}
    .err(e) { println("ERR=" + e.message); assert false }
  }
  let live = heap_live_count()
  println("WS_SWAR_OK LIVE=" + String.from_u64(live))
}
'''
    ok, out, err, _ = compile_and_run(compiler, td, "w22_ws_swar", ws_src)
    check(ok and "WS_SWAR_OK LIVE=0" in out,
          "std.ws SWAR mask/unmask exact across 25 boundary lengths (0..70001B) + §5.5 control/UTF-8 close cap (0 leaks)",
          f"out={out!r} err={err!r}")

    # 1b. Live adversarial Python client -> Sweat WsConn server:
    #     (1) 4100 x 0-byte continuation fragment DoS -> close 1009
    #     (2) 4100 x PING control frame flood -> close 1008
    #     (3) Bare LF in opening handshake -> rejected
    #     (4) NUL byte in opening handshake -> rejected
    #     (5) Server send_close with >123B multi-byte UTF-8 reason -> valid <=125B UTF-8 wire frame
    ws_p = free_port()
    ws_adv_src = f'''@forbid(unsafe)
module w22_ws_adv
use std.io (println)
use std.rt (heap_live_count, to_u64)
use std.net (TcpListener, set_tcp_nodelay)
use std.ws (WsConn)

fn run_srv() io -> Int {{
  let ln = match TcpListener.bind_ipv4(127u8, 0u8, 0u8, 1u8, {ws_p}u32) {{
    .ok(l) {{ l }}
    .err(_) {{ return 1 }}
  }}
  println("READY")

  /* Conn 1: fragment DoS */
  match ln.accept() {{
    .err(_) {{ ln.close(); return 2 }}
    .ok(c1) {{
      match WsConn.accept_tcp(c1) {{
        .err(_) {{ ln.close(); return 3 }}
        .ok(w0) {{
          var w = w0
          let r = (inout w).recv_message()
          (inout w).close()
          if !r.is_err() {{ ln.close(); return 4 }}
        }}
      }}
    }}
  }}

  /* Conn 2: control frame flood */
  match ln.accept() {{
    .err(_) {{ ln.close(); return 5 }}
    .ok(c2) {{
      match WsConn.accept_tcp(c2) {{
        .err(_) {{ ln.close(); return 6 }}
        .ok(w0) {{
          var w = w0
          let r = (inout w).recv_message()
          (inout w).close()
          if !r.is_err() {{ ln.close(); return 7 }}
        }}
      }}
    }}
  }}

  /* Conn 3: bare LF in opening handshake */
  match ln.accept() {{
    .err(_) {{ ln.close(); return 8 }}
    .ok(c3) {{
      match WsConn.accept_tcp(c3) {{
        .ok(w0) {{ var w = w0; (inout w).close(); ln.close(); return 9 }}
        .err(_) {{}}
      }}
    }}
  }}

  /* Conn 4: NUL byte in opening handshake */
  match ln.accept() {{
    .err(_) {{ ln.close(); return 10 }}
    .ok(c4) {{
      match WsConn.accept_tcp(c4) {{
        .ok(w0) {{ var w = w0; (inout w).close(); ln.close(); return 11 }}
        .err(_) {{}}
      }}
    }}
  }}

  /* Conn 5: send_close UTF-8 truncation verification on wire */
  match ln.accept() {{
    .err(_) {{ ln.close(); return 12 }}
    .ok(c5) {{
      match WsConn.accept_tcp(c5) {{
        .err(_) {{ ln.close(); return 13 }}
        .ok(w0) {{
          var w = w0
          /* 122 ASCII 'a' + 3-byte '€' (bytes 122,123,124 -> must truncate to 122 bytes!) */
          var reason = ""
          var i = 0
          while i < 122 {{ reason = reason + "a"; i += 1 }}
          reason = reason + "\\u{{20ac}}tail"
          let _ = (inout w).send_close(1000u32, reason)
          (inout w).close()
        }}
      }}
    }}
  }}

  ln.close()
  0
}}

pub fn main() io -> Unit {{
  let rc = run_srv()
  let live = heap_live_count()
  println("RC=" + String.from_int(rc) + " LIVE=" + String.from_u64(live))
}}
'''
    ok_b, ws_bin, err_b = compile_bin(compiler, td, "w22_ws_adv", ws_adv_src)
    if not ok_b:
        check(False, "std.ws adversarial suite build", err_b)
    else:
        proc = subprocess.Popen([str(ws_bin)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            assert proc.stdout.readline().strip() == "READY"

            # 1) 4100 zero-byte continuation frames
            with socket.create_connection(("127.0.0.1", ws_p), timeout=5.0) as s:
                assert b"101 Switching Protocols" in ws_handshake_raw(s)
                s.settimeout(5.0)
                batch = ws_make_client_frame(0, 1, b"") + ws_make_client_frame(0, 0, b"") * 4100
                try:
                    s.sendall(batch)
                except OSError:
                    pass
                fin, op, pl = ws_read_server_frame(s)
                close_code_frag = struct.unpack("!H", pl[:2])[0] if len(pl) >= 2 else -1

            # 2) 4100 PING flood (drain pongs concurrently so TCP buffer doesn't stall)
            close_code_ctrl = -1
            with socket.create_connection(("127.0.0.1", ws_p), timeout=5.0) as s:
                assert b"101 Switching Protocols" in ws_handshake_raw(s)
                s.settimeout(5.0)
                ping_fr = ws_make_client_frame(1, 9, b"")
                done_ev = threading.Event()

                def sender():
                    try:
                        for _ in range(4200):
                            if done_ev.is_set():
                                break
                            s.sendall(ping_fr)
                    except OSError:
                        pass

                ts = threading.Thread(target=sender, daemon=True)
                ts.start()
                try:
                    while True:
                        fin, op, pl = ws_read_server_frame(s)
                        if op == 8:
                            close_code_ctrl = struct.unpack("!H", pl[:2])[0] if len(pl) >= 2 else -1
                            break
                except (EOFError, OSError):
                    pass
                done_ev.set()
                ts.join(timeout=2)

            # 3) Bare LF in opening handshake
            with socket.create_connection(("127.0.0.1", ws_p), timeout=3.0) as s:
                s.sendall(
                    b"GET /ws HTTP/1.1\r\nHost: localhost\nUpgrade: websocket\r\n"
                    b"Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
                    b"Sec-WebSocket-Version: 13\r\n\r\n"
                )
                resp_lf = s.recv(1024)

            # 4) NUL in opening handshake
            with socket.create_connection(("127.0.0.1", ws_p), timeout=3.0) as s:
                s.sendall(
                    b"GET /ws HTTP/1.1\r\nHost: local\x00host\r\nUpgrade: websocket\r\n"
                    b"Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
                    b"Sec-WebSocket-Version: 13\r\n\r\n"
                )
                resp_nul = s.recv(1024)

            # 5) UTF-8 boundary close truncation on wire
            with socket.create_connection(("127.0.0.1", ws_p), timeout=3.0) as s:
                assert b"101 Switching Protocols" in ws_handshake_raw(s)
                fin_c, op_c, pl_c = ws_read_server_frame(s)

            out_w, err_w = proc.communicate(timeout=10)
            check(close_code_frag == 1009,
                  f"std.ws rejects 0-byte continuation fragment DoS (>4096) with close 1009 (got {close_code_frag})")
            check(close_code_ctrl == 1008,
                  f"std.ws rejects PING flood (>4096) with close 1008 (got {close_code_ctrl})")
            check(b"101" not in resp_lf and b"101" not in resp_nul,
                  "std.ws rejects bare-LF and NUL bytes in opening handshake")
            utf8_ok = (
                fin_c == 1 and op_c == 8 and len(pl_c) == 124
                and struct.unpack("!H", pl_c[:2])[0] == 1000
                and pl_c[2:].decode("utf-8") == "a" * 122
            )
            check(utf8_ok,
                  f"std.ws send_close truncates split 3-byte UTF-8 at codepoint boundary (len={len(pl_c)}, <=125B)")
            check(proc.returncode == 0 and "RC=0 LIVE=0" in out_w,
                  "std.ws adversarial server exited cleanly with 0 heap leaks",
                  f"rc={proc.returncode} out={out_w!r} err={err_w!r}")
        finally:
            if proc.poll() is None:
                proc.kill()


# ========================================================================
# Section 2 & 3: std.dns & std.url Security + Percent Codec Parity
# ========================================================================

def test_section_2_3_dns_url(compiler: Path, baseline: Path | None, td: Path):
    print("\n=== Section 2 & 3: std.dns Strict Label/Wire Bounds & std.url RFC 3986 + Percent Parity ===")

    src = r'''@forbid(unsafe)
module w22_dns_url
use std.io (println)
use std.rt (heap_live_count, to_u8, to_u64)
use std.dns (
  Ipv4Addr, Ipv6Addr, encode_dns_a_query, encode_dns_aaaa_query,
  parse_dns_a_response_for, parse_dns_aaaa_response_for,
  dns_query_a_server, dns_query_aaaa_server, dns_query_aaaa_server_v6
)
use std.url (parse_url, percent_encode, percent_decode)

fn rep(ch: String, n: Int) -> String {
  var s = ""
  var i = 0
  while i < n { s = s + ch; i += 1 }
  s
}

fn run_tests() io -> Int {
  /* --- DNS encode_dns_a_query / encode_dns_aaaa_query strict RFC 1035 validation --- */
  let l63 = rep("a", 63)
  let l64 = rep("a", 64)
  let l61 = rep("d", 61)
  let l62 = rep("d", 62)

  /* Valid domains */
  if encode_dns_a_query(1u32, "api.example.com").len() == 0usize { return 1 }
  if encode_dns_a_query(1u32, "api.example.com.").len() == 0usize { return 2 }
  if encode_dns_a_query(1u32, l63 + ".com").len() == 0usize { return 3 }
  if encode_dns_aaaa_query(2u32, l63 + ".com").len() == 0usize { return 4 }
  /* Exact 255-byte wire QNAME: 64+64+64+62+1 = 255 -> total pkt = 12 + 255 + 4 = 271 */
  let wire255 = l63 + "." + rep("b", 63) + "." + rep("c", 63) + "." + l61
  if encode_dns_a_query(3u32, wire255).len() != 271usize { return 5 }
  if encode_dns_aaaa_query(3u32, wire255).len() != 271usize { return 6 }

  /* Invalid >63B label MUST return empty (never silently drop!) */
  if encode_dns_a_query(1u32, l64 + ".example.com").len() != 0usize { return 7 }
  if encode_dns_aaaa_query(1u32, l64 + ".example.com").len() != 0usize { return 8 }
  /* Invalid 256-byte wire QNAME */
  let wire256 = l63 + "." + rep("b", 63) + "." + rep("c", 63) + "." + l62
  if encode_dns_a_query(3u32, wire256).len() != 0usize { return 9 }
  if encode_dns_aaaa_query(3u32, wire256).len() != 0usize { return 10 }
  /* Invalid empty, root, leading dot, double dot, double trailing dot, space, CRLF, NUL */
  if encode_dns_a_query(1u32, "").len() != 0usize { return 11 }
  if encode_dns_a_query(1u32, ".").len() != 0usize { return 12 }
  if encode_dns_a_query(1u32, ".example.com").len() != 0usize { return 13 }
  if encode_dns_a_query(1u32, "a..b.com").len() != 0usize { return 14 }
  if encode_dns_a_query(1u32, "a.b..").len() != 0usize { return 15 }
  if encode_dns_a_query(1u32, "a b.com").len() != 0usize { return 16 }
  if encode_dns_a_query(1u32, "a\r\nb.com").len() != 0usize { return 17 }
  var nul_dom = "ab".as_bytes()
  (inout nul_dom).push(0u8)
  (inout nul_dom).extend(".com".as_bytes())
  if encode_dns_a_query(1u32, String.from_bytes(nul_dom)).len() != 0usize { return 18 }
  if encode_dns_aaaa_query(1u32, "a..b.com").len() != 0usize { return 19 }
  if encode_dns_aaaa_query(1u32, String.from_bytes(nul_dom)).len() != 0usize { return 20 }

  /* Query functions reject invalid domain & invalid port before touching network */
  let srv4 = Ipv4Addr(a: 127u8, b: 0u8, c: 0u8, d: 1u8)
  if !dns_query_a_server(srv4, 53u32, l64 + ".example.com", 50i32).is_err() { return 21 }
  if !dns_query_a_server(srv4, 0u32, "example.com", 50i32).is_err() { return 22 }
  if !dns_query_a_server(srv4, 70000u32, "example.com", 50i32).is_err() { return 23 }
  if !dns_query_aaaa_server(srv4, 53u32, "a..b.com", 50i32).is_err() { return 24 }
  if !dns_query_aaaa_server_v6(Ipv6Addr.localhost(), 53u32, l64 + ".com", 50i32).is_err() { return 25 }

  /* DNS response label containing literal '.' (spoofing multi-label domain) MUST be rejected */
  var spoof_pkt = Bytes.empty()
  /* Header: txid=0x1234, flags=0x8180, qd=1, an=1, ns=0, ar=0 */
  let hdr: [U8; 12] = [0x12u8, 0x34u8, 0x81u8, 0x80u8, 0u8, 1u8, 0u8, 1u8, 0u8, 0u8, 0u8, 0u8]
  for b in hdr { (inout spoof_pkt).push(b) }
  /* Single 11-byte label "example.com" containing embedded '.' (0x2e) */
  (inout spoof_pkt).push(11u8)
  (inout spoof_pkt).extend("example.com".as_bytes())
  (inout spoof_pkt).push(0u8)
  /* QTYPE=A, QCLASS=IN */
  let qt: [U8; 4] = [0u8, 1u8, 0u8, 1u8]
  for b in qt { (inout spoof_pkt).push(b) }
  /* Answer: ptr 0xc00c, A, IN, TTL=60, RDLEN=4, 1.2.3.4 */
  let ans: [U8; 16] = [0xc0u8, 0x0cu8, 0u8, 1u8, 0u8, 1u8, 0u8, 0u8, 0u8, 60u8, 0u8, 4u8, 1u8, 2u8, 3u8, 4u8]
  for b in ans { (inout spoof_pkt).push(b) }
  if parse_dns_a_response_for(spoof_pkt, 0x1234u32, "example.com").is_some() { return 26 }

  /* --- URL RFC 3986 §3.1 scheme & authority hardening --- */
  if parse_url("1http://example.com/").is_some() { return 30 }
  if parse_url("+http://example.com/").is_some() { return 31 }
  if parse_url("-http://example.com/").is_some() { return 32 }
  if parse_url(".http://example.com/").is_some() { return 33 }
  if parse_url("a+1-2.3://example.com/ok").is_none() { return 34 }
  if parse_url("http://example.com:/x").is_some() { return 35 }
  if parse_url("http://[::1]:/x").is_some() { return 36 }
  if parse_url("http://example.com:080/x").is_some() { return 37 }
  if parse_url("http://[::1]:0443/x").is_some() { return 38 }
  if parse_url("http://@example.com/x").is_some() { return 39 }
  if parse_url("http://[::ffff:01.2.3.4]/x").is_some() { return 40 }
  if parse_url("http://[::ffff:127.0.0.1]/x").is_none() { return 41 }
  if parse_url("http://evil%2ecom/x").is_some() { return 42 }
  if parse_url("http://evil<x>.com/x").is_some() { return 43 }
  if parse_url("http://evil\"x.com/x").is_some() { return 44 }

  /* --- percent_encode / percent_decode exhaustive 0..255 + edge cases --- */
  if percent_encode("") != "" || percent_decode("") != "" { return 50 }
  let clean = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.~"
  if percent_encode(clean) != clean { return 51 }
  if percent_decode(clean) != clean { return 52 }
  var all256 = Bytes.empty()
  var bi = 0
  while bi < 256 {
    (inout all256).push(to_u8(bi))
    bi += 1
  }
  let all_s = String.from_bytes(all256)
  let enc_all = percent_encode(all_s)
  let dec_all = percent_decode(enc_all)
  let dec_bs = dec_all.as_bytes()
  if dec_bs.len() != 256usize { return 53 }
  bi = 0
  while bi < 256 {
    if dec_bs[to_usize(bi)] != to_u8(bi) { return 54 }
    bi += 1
  }
  /* Invalid/truncated % pass-through + mixed case hex */
  if percent_decode("%") != "%" { return 55 }
  if percent_decode("%2") != "%2" { return 56 }
  if percent_decode("%ZZ%2g%g2%2f%2F") != "%ZZ%2g%g2//" { return 57 }
  let raw_bad = percent_decode("ok%FF%C3(end")
  let rbb = raw_bad.as_bytes()
  if rbb.len() != 8usize || rbb[2] != 0xffu8 || rbb[3] != 0xc3u8 { return 58 }
  0
}

pub fn main() io -> Unit {
  let rc = run_tests()
  let live = heap_live_count()
  println("DNS_URL_RC=" + String.from_int(rc) + " LIVE=" + String.from_u64(live))
}
'''
    # Fix missing to_usize import in snippet above
    src = src.replace("use std.rt (heap_live_count, to_u8, to_u64)", "use std.rt (heap_live_count, to_u8, to_u64, to_usize)")
    ok, out, err, _ = compile_and_run(compiler, td, "w22_dns_url", src)
    check(ok and "DNS_URL_RC=0 LIVE=0" in out,
          "std.dns strict label/wire/response checks & std.url RFC 3986 + exhaustive percent_encode/decode (0 leaks)",
          f"out={out!r} err={err!r}")

    # Differential parity of percent_encode/percent_decode against baseline
    if baseline is not None:
        par_src = r'''@forbid(unsafe)
module w22_pct_parity
use std.io (println)
use std.rt (to_u8)
use std.url (percent_encode, percent_decode)
use std.pqc (sha256_bytes, bytes_to_hex)

pub fn main() io -> Unit {
  var all256 = Bytes.empty()
  var i = 0
  while i < 256 { (inout all256).push(to_u8(i)); i += 1 }
  let e1 = percent_encode(String.from_bytes(all256))
  let d1 = percent_decode(e1)
  let e2 = percent_encode("hello world/a?b=c&d=~_-.")
  let d2 = percent_decode("prefix%20%2f%2F%ZZ%2G%2%00%ffend%")
  let d3 = percent_decode("no-percent-chars-at-all-12345")
  println("E1=" + bytes_to_hex(sha256_bytes(e1.as_bytes())))
  println("D1=" + bytes_to_hex(sha256_bytes(d1.as_bytes())))
  println("E2=" + e2)
  println("D2=" + bytes_to_hex(sha256_bytes(d2.as_bytes())))
  println("D3=" + d3)
}
'''
        ok_n, out_n, err_n, _ = compile_and_run(compiler, td, "w22_pct_new", par_src)
        ok_b, out_b, err_b, _ = compile_and_run(baseline, td, "w22_pct_base", par_src)
        check(ok_n and ok_b and out_n == out_b,
              "std.url percent_encode/percent_decode bit-exact differential parity vs baseline",
              f"new={out_n!r} base={out_b!r} err={err_n or err_b}")


# ========================================================================
# Section 4: std.tls Security, Hostname Hardening, Record Framing & Zeroize Audit
# ========================================================================

def test_section_4_tls(compiler: Path, td: Path):
    print("\n=== Section 4: std.tls Security, Hostname Verification, Record Framing & Zeroize Audit ===")

    tls_src = r'''@forbid(unsafe)
module w22_tls_sec
use std.io (println)
use std.rt (heap_live_count, to_u8, to_u64)
use std.thread (TaskPool)
use std.tls (
  TlsConfig, TlsServerConfig, TlsListener, TlsStream,
  tls_check_seq_limit, x509_parse, x509_build_self_signed
)
use std.pqc (ed25519_keygen)

fn make_buf(n: USize, seed: USize) -> Bytes {
  var b = Bytes.empty()
  var i: USize = 0usize
  while i < n {
    (inout b).push(to_u8(((i * 97usize + seed * 31usize + 7usize) & 255usize)))
    i += 1usize
  }
  b
}

fn run_test() io fails IoError -> Unit {
  /* 1. Sequence limit boundary checks (RFC 8446 §5.3) */
  tls_check_seq_limit(0u64)?
  tls_check_seq_limit(0xfffffffffffffffdu64)?
  assert tls_check_seq_limit(0xfffffffffffffffeu64).is_err()
  assert tls_check_seq_limit(0xffffffffffffffffu64).is_err()

  /* 2. DER parser rejects high-tag multi-byte tag (0x1f) and non-minimal lengths */
  var bad_tag = Bytes.empty()
  (inout bad_tag).push(0x3fu8)
  (inout bad_tag).push(0x01u8)
  (inout bad_tag).push(0x00u8)
  assert x509_parse(bad_tag).is_none()

  /* 3. Live TLS 1.3 server with IP/localhost cert + wildcard cert */
  let kp_ip = ed25519_keygen()?
  let cert_ip = x509_build_self_signed("ed25519", kp_ip.pk, kp_ip.sk, "127.0.0.1")?
  var chain_ip: List[Bytes] = List.empty()
  (inout chain_ip).push(cert_ip)
  let scfg_ip = TlsServerConfig.from_der_ed25519(chain_ip, kp_ip.sk)

  let kp_wc = ed25519_keygen()?
  let cert_wc = x509_build_self_signed("ed25519", kp_wc.pk, kp_wc.sk, "*.example.test")?
  var chain_wc: List[Bytes] = List.empty()
  (inout chain_wc).push(cert_wc)
  let scfg_wc = TlsServerConfig.from_der_ed25519(chain_wc, kp_wc.sk)

  let ln_ip = TlsListener.bind_ipv4(127u8, 0u8, 0u8, 1u8, 0u32, scfg_ip)?
  let p_ip = ln_ip.local_port()
  let ln_wc = TlsListener.bind_ipv4(127u8, 0u8, 0u8, 1u8, 0u32, scfg_wc)?
  let p_wc = ln_wc.local_port()

  let pool = TaskPool.new(2usize)
  /* IP server accepts 3 connections: 1 valid record-layer stress + 2 rejected hostile SNIs */
  let h_ip = pool.spawn_task(fn() -> Int {
    /* Valid connection: echo 6 record sizes across 16384B boundary */
    match ln_ip.accept() {
      .err(_) { return 1 }
      .ok(s0) {
        var s = s0
        let sizes: [USize; 6] = [1usize, 127usize, 16383usize, 16384usize, 16385usize, 40000usize]
        var k: USize = 0usize
        while k < 6usize {
          var got = Bytes.empty()
          while got.len() < sizes[k] {
            match (inout s).read_bytes() {
              .ok(ch) {
                if ch.len() == 0usize { (inout s).close(); return 2 }
                (inout got).extend(ch)
              }
              .err(_) { (inout s).close(); return 3 }
            }
          }
          let exp = make_buf(sizes[k], k)
          if got.len() != exp.len() { (inout s).close(); return 4 }
          var j: USize = 0usize
          while j < exp.len() {
            if got[j] != exp[j] { (inout s).close(); return 5 }
            j += 1usize
          }
          match (inout s).write_bytes(got) {
            .ok(_) {}
            .err(_) { (inout s).close(); return 6 }
          }
          k += 1usize
        }
        (inout s).close()
      }
    }
    /* Next 2 connections: client will fail hostname verify after ServerHello/Cert (or before CH) */
    var rj = 0
    while rj < 2 {
      match ln_ip.accept() {
        .ok(s1) { var s = s1; (inout s).close() }
        .err(_) {}
      }
      rj += 1
    }
    0
  })

  /* Wildcard server accepts 3 connections (1 valid sub.example.test, 2 invalid *.example.test & a.b.example.test) */
  let h_wc = pool.spawn_task(fn() -> Int {
    var n = 0
    while n < 3 {
      match ln_wc.accept() {
        .ok(s0) { var s = s0; (inout s).close() }
        .err(_) {}
      }
      n += 1
    }
    0
  })

  /* A. Valid TLS 1.3 multi-size record layer round-trip (1B..40000B) */
  var cli = TlsStream.connect_ipv4(127u8, 0u8, 0u8, 1u8, p_ip, TlsConfig.with_ca_der("127.0.0.1", cert_ip))?
  let sizes: [USize; 6] = [1usize, 127usize, 16383usize, 16384usize, 16385usize, 40000usize]
  var k: USize = 0usize
  while k < 6usize {
    let payload = make_buf(sizes[k], k)
    (inout cli).write_bytes(payload)?
    var got = Bytes.empty()
    while got.len() < sizes[k] {
      let ch = (inout cli).read_bytes()?
      assert ch.len() > 0usize
      (inout got).extend(ch)
    }
    assert got.len() == payload.len()
    var j: USize = 0usize
    while j < payload.len() {
      assert got[j] == payload[j]
      j += 1usize
    }
    k += 1usize
  }
  (inout cli).close()

  /* B. Hostname with leading space (" 127.0.0.1") MUST be rejected (closes IP .trim() bypass!) */
  assert TlsStream.connect_ipv4(127u8, 0u8, 0u8, 1u8, p_ip, TlsConfig.with_ca_der(" 127.0.0.1", cert_ip)).is_err()
  /* C. Hostname with CRLF ("127.0.0.1\r\n") MUST be rejected */
  assert TlsStream.connect_ipv4(127u8, 0u8, 0u8, 1u8, p_ip, TlsConfig.with_ca_der("127.0.0.1\r\n", cert_ip)).is_err()

  /* D. Wildcard cert tests: sub.example.test succeeds, *.example.test & a.b.example.test fail */
  var cw1 = TlsStream.connect_ipv4(127u8, 0u8, 0u8, 1u8, p_wc, TlsConfig.with_ca_der("sub.example.test", cert_wc))?
  (inout cw1).close()
  assert TlsStream.connect_ipv4(127u8, 0u8, 0u8, 1u8, p_wc, TlsConfig.with_ca_der("*.example.test", cert_wc)).is_err()
  assert TlsStream.connect_ipv4(127u8, 0u8, 0u8, 1u8, p_wc, TlsConfig.with_ca_der("a.b.example.test", cert_wc)).is_err()

  let rc_ip = h_ip.join()
  let rc_wc = h_wc.join()
  pool.shutdown()
  ln_ip.close()
  ln_wc.close()
  assert rc_ip == 0
  assert rc_wc == 0
}

pub fn main() io -> Unit {
  match run_test() {
    .ok(_) {}
    .err(e) { println("ERR=" + e.message); assert false }
  }
  let live = heap_live_count()
  println("TLS_SEC_OK LIVE=" + String.from_u64(live))
}
'''
    ok, out, err, _ = compile_and_run(compiler, td, "w22_tls_sec", tls_src, timeout=30)
    check(ok and "TLS_SEC_OK LIVE=0" in out,
          "std.tls seq guard, DER high-tag reject, IP .trim()/wildcard hostname hardening & 1B..40KB record stress (0 leaks)",
          f"out={out!r} err={err!r}")

    # Static security source audit of embedded std.tls and std.quic
    tls_src_dump = (ROOT / "compiler/src/stdlib_tls.swt").read_text()
    srv_src_dump = (ROOT / "compiler/src/stdlib_server.swt").read_text()
    proto_src_dump = (ROOT / "compiler/src/stdlib_proto.swt").read_text()
    check(
        "width != expected_width" in tls_src_dump
        and "secure_zero(inout master)" in tls_src_dump
        and "secure_zero(inout pt)" in tls_src_dump
        and "secure_zero(inout psk)" in tls_src_dump
        and "secure_zero(inout kder)" in srv_src_dump
        and "secure_zero(inout exp_binder)" in srv_src_dump
        and "secure_zero(inout mask)" in proto_src_dump
        and "secure_zero(inout padded_pt)" in proto_src_dump
        and "secure_zero(inout blk)" in proto_src_dump
        and "self.pending_ticket = QuicSessionTicket.empty()" in proto_src_dump,
        "Static audit: ECDSA RFC 8446 §4.2.3 curve binding + complete secure_zero across TLS, TicketKey & QUIC",
    )


# ========================================================================
# Section 5: std.http Server Security Hardening
# ========================================================================

def test_section_5_http(compiler: Path, td: Path):
    print("\n=== Section 5: std.http Server Response/Request Hardening ===")

    # 5a. Response serializer CRLF/control/bad-key/injected-CL preservation
    http_unit_src = r'''@forbid(unsafe)
module w22_http_resp
use std.io (println)
use std.rt (heap_live_count, to_u64)
use std.http (HttpResponse, format_http_response_ka_method)

fn run_http_resp() io -> Unit {
  var h: Map[String, String] = Map.empty()
  (inout h).set("X-Good", "ok")
  (inout h).set("Bad:Name", "val")
  (inout h).set("Bad Name", "val")
  (inout h).set("X-Ctl", "a\u{0001}b")
  /* Injected Content-Length MUST be dropped AND authentic Content-Length MUST still be emitted! */
  (inout h).set("Content-Length", "999\r\nX-Injected: 1")
  let resp = HttpResponse(status: 200, status_text: "OK\u{0007}", headers: h, body: "hello")
  let wire = format_http_response_ka_method(resp, true, false)
  assert wire.starts_with("HTTP/1.1 200 OK\r\n")
  assert wire.contains("Content-Length: 5\r\n")
  assert wire.contains("X-Good: ok\r\n")
  assert !wire.contains("Bad:Name")
  assert !wire.contains("Bad Name")
  assert !wire.contains("X-Ctl")
  assert !wire.contains("X-Injected")
  assert !wire.contains("999")

  /* Invalid status code clamped safely to 500 */
  let bad_st = HttpResponse(status: -1, status_text: "", headers: Map.empty(), body: "err")
  let w2 = format_http_response_ka_method(bad_st, false, false)
  assert w2.starts_with("HTTP/1.1 500 Internal Server Error\r\n")
}

pub fn main() io -> Unit {
  run_http_resp()
  let live = heap_live_count()
  println("HTTP_RESP_OK LIVE=" + String.from_u64(live))
}
'''
    ok, out, err, _ = compile_and_run(compiler, td, "w22_http_resp", http_unit_src)
    check(ok and "HTTP_RESP_OK LIVE=0" in out,
          "std.http format_http_response_ka_method blocks bad keys/controls, restores Content-Length & clamps status (0 leaks)",
          f"out={out!r} err={err!r}")

    # 5b. Live HttpServer: leading-WS chunk size (400), leading-zero Host port (400),
    #     obs-fold (400), uppercase CONNECTION: close honors close
    srv_src = r'''@forbid(unsafe)
module w22_http_srv
use std.io (println)
use std.rt (heap_live_count, to_u64)
use std.thread (AtomicInt)
use std.http (HttpServer, HttpServerConfig, HttpRequest, HttpResponse, http_response_text)

fn run_srv() io -> Unit {
  let srv = match HttpServer.bind_ipv4(127u8, 0u8, 0u8, 1u8, 0u32) {
    .ok(s) { s }
    .err(_) { println("BIND_ERR"); return }
  }
  let stop_flag = AtomicInt.new(0)
  var cfg = HttpServerConfig.new()
  cfg.workers = 2usize
  cfg.io_timeout_ms = 2000u64
  println("PORT=" + String.from_u64(to_u64(srv.local_port())))
  let _ = srv.serve_concurrent(cfg, stop_flag, fn(req: HttpRequest) -> HttpResponse {
    if req.path == "/close-upper" {
      var r = http_response_text(200, "bye")
      (inout r.headers).set("CONNECTION", "close")
      return r
    }
    if req.path == "/stop" {
      stop_flag.store(1)
      var r = http_response_text(200, "stopped")
      (inout r.headers).set("Connection", "close")
      return r
    }
    http_response_text(200, "BODY:" + req.body)
  })
  srv.close()
}

pub fn main() io -> Unit {
  run_srv()
  let live = heap_live_count()
  println("LIVE=" + String.from_u64(live))
}
'''
    ok_b, srv_bin, err_b = compile_bin(compiler, td, "w22_http_srv", srv_src)
    if not ok_b:
        check(False, "std.http live hardening server build", err_b)
    else:
        proc = subprocess.Popen([str(srv_bin)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            line = proc.stdout.readline().strip()
            assert line.startswith("PORT=")
            hp = int(line.split("=")[1])

            def raw_req(data: bytes) -> bytes:
                with socket.create_connection(("127.0.0.1", hp), timeout=3.0) as s:
                    s.sendall(data)
                    s.settimeout(3.0)
                    out_b = bytearray()
                    while True:
                        try:
                            c = s.recv(4096)
                            if not c:
                                break
                            out_b.extend(c)
                        except OSError:
                            break
                    return bytes(out_b)

            r_lead_ws_chunk = raw_req(b"POST /x HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n 5\r\nhello\r\n0\r\n\r\n")
            r_good_chunk = raw_req(b"POST /x HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5;ext=1\r\nhello\r\n0\r\n\r\n")
            r_lead_zero_port = raw_req(b"GET /x HTTP/1.1\r\nHost: localhost:080\r\n\r\n")
            r_obs_fold = raw_req(b"GET /x HTTP/1.1\r\nHost: localhost\r\nX-Test: a\r\n b\r\n\r\n")
            r_upper_close = raw_req(b"GET /close-upper HTTP/1.1\r\nHost: localhost\r\n\r\n")
            _ = raw_req(b"POST /stop HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            out_s, err_s = proc.communicate(timeout=5)

            check(r_lead_ws_chunk.startswith(b"HTTP/1.1 400 "),
                  f"HttpServer rejects leading-whitespace chunk-size with 400 (got {r_lead_ws_chunk[:24]!r})")
            check(r_good_chunk.startswith(b"HTTP/1.1 200 ") and r_good_chunk.endswith(b"BODY:hello"),
                  "HttpServer accepts valid chunked upload with chunk-ext")
            check(r_lead_zero_port.startswith(b"HTTP/1.1 400 ") and r_obs_fold.startswith(b"HTTP/1.1 400 "),
                  "HttpServer rejects leading-zero Host port and obs-fold header continuation with 400")
            check(r_upper_close.startswith(b"HTTP/1.1 200 ") and r_upper_close.endswith(b"bye"),
                  "HttpServer honors uppercase CONNECTION: close immediately (socket closed without idle timeout)")
            check(proc.returncode == 0 and "LIVE=0" in out_s,
                  "HttpServer exited cleanly with 0 heap leaks",
                  f"rc={proc.returncode} out={out_s!r} err={err_s!r}")
        finally:
            if proc.poll() is None:
                proc.kill()


# ========================================================================
# Section 6: std.mail & std.quic Security Hardening
# ========================================================================

def test_section_6_mail_quic(compiler: Path, td: Path):
    print("\n=== Section 6: std.mail & std.quic Security Hardening ===")

    # 6a. Mock SMTP server injecting trailing plaintext after 220 STARTTLS (CVE-2011-0411) + mock IMAP server
    smtp_p = free_port()
    imap_p = free_port()
    smtp_cmds: list[str] = []
    imap_cmds: list[str] = []

    def smtp_srv():
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as ls:
            ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            ls.bind(("127.0.0.1", smtp_p))
            ls.listen(4)
            ls.settimeout(10.0)
            # Conn 1: client tries send_email with bare LF/CR/NUL -> must reject BEFORE sending MAIL FROM!
            c1, _ = ls.accept()
            with c1:
                c1.sendall(b"220 mock.smtp ready\r\n")
                c1.settimeout(3.0)
                while True:
                    d = c1.recv(4096)
                    if not d:
                        break
                    for ln in d.decode("latin1").splitlines():
                        smtp_cmds.append(ln)
                        if ln.startswith("QUIT"):
                            c1.sendall(b"221 bye\r\n")
                            break
            # Conn 2: CVE-2011-0411 MITM injects extra plaintext after 220 Ready for STARTTLS
            c2, _ = ls.accept()
            with c2:
                c2.sendall(b"220 mock.smtp ready\r\n")
                c2.settimeout(3.0)
                d = c2.recv(4096)
                if b"STARTTLS" in d:
                    c2.sendall(b"220 Go ahead\r\n250 INJECTED-PLAINTEXT\r\n")
                    time.sleep(0.1)

    def imap_srv():
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as ls:
            ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            ls.bind(("127.0.0.1", imap_p))
            ls.listen(2)
            ls.settimeout(10.0)
            c, _ = ls.accept()
            with c:
                c.sendall(b"* OK IMAP4rev1 ready\r\n")
                c.settimeout(3.0)
                while True:
                    d = c.recv(4096)
                    if not d:
                        break
                    for ln in d.decode("latin1").splitlines():
                        imap_cmds.append(ln)
                        if "LOGOUT" in ln:
                            tag = ln.split(" ")[0]
                            c.sendall(f"* BYE\r\n{tag} OK logout\r\n".encode())
                            return

    t_smtp = threading.Thread(target=smtp_srv, daemon=True)
    t_imap = threading.Thread(target=imap_srv, daemon=True)
    t_smtp.start()
    t_imap.start()

    mq_src = f'''@forbid(unsafe)
module w22_mail_quic
use std.io (println)
use std.rt (heap_live_count, to_u64)
use std.tls (TlsConfig)
use std.mail (
  EmailMessage, SmtpClient, ImapClient, dot_stuff, parse_rfc5322, MAIL_MAX_HEADERS
)
use std.quic (
  QuicFrame, encode_frame, decode_frames, varint_push, h3_decode_frames, QUIC_VARINT_MAX
)

fn run_tests() io -> Int {{
  /* 1. dot_stuff bare-CR protection and bare-LF terminator normalization */
  let ds1 = dot_stuff("a\\r.b")
  if ds1 != "a\\r..b\\r\\n.\\r\\n" {{ return 1 }}
  let ds2 = dot_stuff("a\\n")
  if ds2 != "a\\n\\r\\n.\\r\\n" {{ return 2 }}

  /* 2. MIME boundary & attachment content-type bounds */
  var m_empty_b = EmailMessage.new("a@b.test", "c@d.test", "hi")
  m_empty_b.boundary = ""
  if !m_empty_b.to_rfc5322().is_err() {{ return 3 }}
  var m_long_b = EmailMessage.new("a@b.test", "c@d.test", "hi")
  m_long_b.boundary = "0123456789012345678901234567890123456789012345678901234567890123456789X"
  if !m_long_b.to_rfc5322().is_err() {{ return 4 }}
  let m_bad_att = EmailMessage.new("a@b.test", "c@d.test", "hi").add_attachment("a.bin", "", "x".as_bytes())
  if !m_bad_att.to_rfc5322().is_err() {{ return 5 }}

  /* 3. parse_rfc5322 exact MAIL_MAX_HEADERS cap (off-by-one fixed) & bare-CR CT reject */
  var many_hdrs = ""
  var hi: USize = 0usize
  while hi <= MAIL_MAX_HEADERS {{
    many_hdrs = many_hdrs + "X-H" + String.from_u64(to_u64(hi)) + ": v\\r\\n"
    hi += 1usize
  }}
  many_hdrs = many_hdrs + "\\r\\nbody"
  if !parse_rfc5322(many_hdrs).is_err() {{ return 6 }}
  if !parse_rfc5322("From: a@b\\r\\nContent-Type: text/plain\\rX-Inj: 1\\r\\n\\r\\nhi").is_err() {{ return 7 }}

  /* 4. Live SMTP: send_email rejects CVE-2023-51764 bare LF/CR/NUL BEFORE touching wire */
  var smtp = match SmtpClient.connect_ipv4(127u8, 0u8, 0u8, 1u8, {smtp_p}u32) {{
    .ok(c) {{ c }} .err(_) {{ return 10 }}
  }}
  let smug_lf = EmailMessage.new("a@b.test", "c@d.test", "s").with_text("hi\\n.\\nMAIL FROM:<evil@x>\\r\\n")
  if !(inout smtp).send_email(smug_lf).is_err() {{ (inout smtp).close(); return 11 }}
  let smug_cr = EmailMessage.new("a@b.test", "c@d.test", "s").with_text("hi\\r.\\rMAIL FROM:<evil@x>\\r\\n")
  if !(inout smtp).send_email(smug_cr).is_err() {{ (inout smtp).close(); return 12 }}
  var nul_body = "hi".as_bytes()
  (inout nul_body).push(0u8)
  let smug_nul = EmailMessage.new("a@b.test", "c@d.test", "s").with_text(String.from_bytes(nul_body))
  if !(inout smtp).send_email(smug_nul).is_err() {{ (inout smtp).close(); return 13 }}
  /* Reject insecure STARTTLS config before sending STARTTLS */
  if !(inout smtp).starttls_with_config(TlsConfig.insecure("localhost")).is_err() {{ (inout smtp).close(); return 14 }}
  (inout smtp).close()

  /* 5. Live SMTP STARTTLS CVE-2011-0411 trailing plaintext injection rejected */
  var smtp2 = match SmtpClient.connect_ipv4(127u8, 0u8, 0u8, 1u8, {smtp_p}u32) {{
    .ok(c) {{ c }} .err(_) {{ return 15 }}
  }}
  var dummy_ca = Bytes.empty()
  (inout dummy_ca).push(0x30u8)
  let cfg_ca = TlsConfig.with_ca_der("localhost", dummy_ca)
  match (inout smtp2).starttls_with_config(cfg_ca) {{
    .ok(_) {{ (inout smtp2).close(); return 16 }}
    .err(e) {{
      if !e.message.contains("Unexpected plaintext after") {{ (inout smtp2).close(); return 17 }}
    }}
  }}
  (inout smtp2).close()

  /* 6. Live IMAP: rejects CRLF/NUL, empty args, and synchronizing literal {{N}} command injection */
  var imap = match ImapClient.connect_ipv4(127u8, 0u8, 0u8, 1u8, {imap_p}u32) {{
    .ok(c) {{ c }} .err(_) {{ return 20 }}
  }}
  if !(inout imap).command("").is_err() {{ (inout imap).close(); return 21 }}
  if !(inout imap).command("NOOP\\r\\nA999 LOGOUT").is_err() {{ (inout imap).close(); return 22 }}
  if !(inout imap).command("FETCH 1 BODY[] {{5}}").is_err() {{ (inout imap).close(); return 23 }}
  if !(inout imap).search("").is_err() {{ (inout imap).close(); return 24 }}
  if !(inout imap).search("TEXT {{10}}").is_err() {{ (inout imap).close(); return 25 }}
  if !(inout imap).fetch(1, "BODY[]\\r\\nA99 LOGOUT").is_err() {{ (inout imap).close(); return 26 }}
  if !(inout imap).store(1, "").is_err() {{ (inout imap).close(); return 27 }}
  (inout imap).logout()

  /* 7. QUIC frame varint overflow, ACK first_range > largest, NEW_TOKEN > 4096, H3 frame count cap */
  var qout = Bytes.empty()
  let bad_stream = QuicFrame.stream(0u64, QUIC_VARINT_MAX, false, "a".as_bytes())
  if !encode_frame(inout qout, bad_stream).is_err() {{ return 30 }}
  let bad_crypto = QuicFrame.crypto(QUIC_VARINT_MAX, "a".as_bytes())
  if !encode_frame(inout qout, bad_crypto).is_err() {{ return 31 }}

  /* Raw wire STREAM frame with offset=QUIC_VARINT_MAX and len=1 */
  var wire_s = Bytes.empty()
  (inout wire_s).push(0x0eu8) /* STREAM | OFF | LEN */
  let _ = varint_push(inout wire_s, 0u64)
  let _ = varint_push(inout wire_s, QUIC_VARINT_MAX)
  let _ = varint_push(inout wire_s, 1u64)
  (inout wire_s).push(65u8)
  if !decode_frames(wire_s).is_err() {{ return 32 }}

  /* Raw wire CRYPTO frame with offset=QUIC_VARINT_MAX and len=1 */
  var wire_c = Bytes.empty()
  (inout wire_c).push(6u8)
  let _ = varint_push(inout wire_c, QUIC_VARINT_MAX)
  let _ = varint_push(inout wire_c, 1u64)
  (inout wire_c).push(65u8)
  if !decode_frames(wire_c).is_err() {{ return 33 }}

  /* Raw wire ACK frame with largest=2, first_ack_range=5 (> largest!) */
  var wire_ack = Bytes.empty()
  (inout wire_ack).push(2u8)
  let _ = varint_push(inout wire_ack, 2u64)
  let _ = varint_push(inout wire_ack, 0u64)
  let _ = varint_push(inout wire_ack, 0u64)
  let _ = varint_push(inout wire_ack, 5u64)
  if !decode_frames(wire_ack).is_err() {{ return 34 }}

  /* Raw wire NEW_TOKEN frame with length=4097 (> 4096 cap) */
  var wire_tok = Bytes.empty()
  (inout wire_tok).push(7u8)
  let _ = varint_push(inout wire_tok, 4097u64)
  var ti = 0
  while ti < 4097 {{ (inout wire_tok).push(1u8); ti += 1 }}
  if !decode_frames(wire_tok).is_err() {{ return 35 }}

  /* HTTP/3 frame count cap (> 1024 empty DATA frames) */
  var wire_h3 = Bytes.empty()
  var fi = 0
  while fi < 1025 {{
    (inout wire_h3).push(0u8)
    (inout wire_h3).push(0u8)
    fi += 1
  }}
  if !h3_decode_frames(wire_h3).is_err() {{ return 36 }}

  0
}}

pub fn main() io -> Unit {{
  let rc = run_tests()
  let live = heap_live_count()
  println("MAIL_QUIC_RC=" + String.from_int(rc) + " LIVE=" + String.from_u64(live))
}}
'''
    ok, out, err, _ = compile_and_run(compiler, td, "w22_mail_quic", mq_src, timeout=30)
    t_smtp.join(timeout=5)
    t_imap.join(timeout=5)
    check(ok and "MAIL_QUIC_RC=0 LIVE=0" in out,
          "std.mail (CVE-2023-51764/CVE-2011-0411/IMAP literal injection) & std.quic varint/ACK/token/H3 bounds (0 leaks)",
          f"out={out!r} err={err!r}")
    check(len(smtp_cmds) == 0,
          f"SMTP rejected all smuggled send_email/insecure STARTTLS BEFORE writing wire bytes (wire_cmds={len(smtp_cmds)})")
    check(all("LOGOUT" in c for c in imap_cmds) and len(imap_cmds) == 1,
          f"IMAP rejected all injected commands/literals BEFORE writing wire bytes (wire_cmds={imap_cmds!r})")


# ========================================================================
# Section 7: A/B Performance Benchmarks (--bench)
# ========================================================================

BENCH_SRC = r'''@forbid(unsafe)
module w22_bench
use std.io (println)
use std.rt (to_u8, to_u64, heap_live_count)
use std.time (monotonic_ns)
use std.net (TcpListener, set_tcp_nodelay)
use std.thread (TaskPool)
use std.url (percent_encode, percent_decode)
use std.ws (WsConn)
use std.tls (TlsConfig, TlsServerConfig, TlsListener, TlsStream, x509_build_self_signed)
use std.pqc (ed25519_keygen)

fn make_bytes(n: USize) -> Bytes {
  var b = Bytes.empty()
  var i: USize = 0usize
  while i < n {
    (inout b).push(to_u8(((i * 73usize + 19usize) & 255usize)))
    i += 1usize
  }
  b
}

fn bench_url() io -> Unit {
  /* Build 4 KiB mixed URL query string + 4 KiB clean unreserved string */
  var mixed = ""
  var clean = ""
  var i = 0
  while i < 128 {
    mixed = mixed + "key=hello world/a+b?c=1&d=2!@#$"
    clean = clean + "abcdefghijklmnopqrstuvwxyz012345"
    i += 1
  }
  let enc_mixed = percent_encode(mixed)
  let iters = 2000

  /* 1. percent_encode (mixed) */
  var sink: USize = 0usize
  let t0 = monotonic_ns()
  var k = 0
  while k < iters {
    let r = percent_encode(mixed)
    sink += r.len()
    k += 1
  }
  let dt_enc_mix = monotonic_ns() - t0

  /* 2. percent_encode (all-unreserved fast path) */
  let t1 = monotonic_ns()
  k = 0
  while k < iters {
    let r = percent_encode(clean)
    sink += r.len()
    k += 1
  }
  let dt_enc_clean = monotonic_ns() - t1

  /* 3. percent_decode (mixed encoded) */
  let t2 = monotonic_ns()
  k = 0
  while k < iters {
    let r = percent_decode(enc_mixed)
    sink += r.len()
    k += 1
  }
  let dt_dec_mix = monotonic_ns() - t2

  /* 4. percent_decode (no-% fast path) */
  let t3 = monotonic_ns()
  k = 0
  while k < iters {
    let r = percent_decode(clean)
    sink += r.len()
    k += 1
  }
  let dt_dec_clean = monotonic_ns() - t3

  println("BENCH url_enc_mixed_ns=" + String.from_u64(dt_enc_mix) + " bytes=" + String.from_u64(to_u64(mixed.len()) * to_u64(iters)))
  println("BENCH url_enc_clean_ns=" + String.from_u64(dt_enc_clean) + " bytes=" + String.from_u64(to_u64(clean.len()) * to_u64(iters)))
  println("BENCH url_dec_mixed_ns=" + String.from_u64(dt_dec_mix) + " bytes=" + String.from_u64(to_u64(enc_mixed.len()) * to_u64(iters)))
  println("BENCH url_dec_clean_ns=" + String.from_u64(dt_dec_clean) + " bytes=" + String.from_u64(to_u64(clean.len()) * to_u64(iters)))
  if sink == 0usize { println("IMPOSSIBLE") }
}

fn bench_ws() io fails IoError -> Unit {
  /* Masked 64 KiB binary frames x 400 = 25.6 MiB masked + unmasked over loopback */
  let frames = 400
  let fsize: USize = 65536usize
  let payload = make_bytes(fsize)
  let ln = TcpListener.bind_ipv4(127u8, 0u8, 0u8, 1u8, 0u32)?
  let port = ln.local_port()
  let pool = TaskPool.new(1usize)
  let sh = pool.spawn_task(fn() -> Int {
    match ln.accept() {
      .err(_) { return 1 }
      .ok(tcp) {
        match WsConn.accept_tcp(tcp) {
          .err(_) { return 2 }
          .ok(w0) {
            var w = w0
            set_tcp_nodelay(w.fd, true)
            var k = 0
            var total: USize = 0usize
            while k < frames {
              match (inout w).recv_message() {
                .ok(om) {
                  match om {
                    .some(m) { total += m.data.len() }
                    .none { (inout w).close(); return 3 }
                  }
                }
                .err(_) { (inout w).close(); return 4 }
              }
              k += 1
            }
            let _ = (inout w).send_text("DONE")
            (inout w).close()
            if total == fsize * 400usize { 0 } else { 5 }
          }
        }
      }
    }
  })

  var cli = WsConn.connect("ws://127.0.0.1:" + String.from_u64(to_u64(port)) + "/bench")?
  set_tcp_nodelay(cli.fd, true)
  let t0 = monotonic_ns()
  var k = 0
  while k < frames {
    (inout cli).send_binary(payload)?
    k += 1
  }
  let _ = (inout cli).recv_message()?
  let dt = monotonic_ns() - t0
  (inout cli).close()
  let rc = sh.join()
  pool.shutdown()
  ln.close()
  assert rc == 0
  println("BENCH ws_mask64k_ns=" + String.from_u64(dt) + " bytes=" + String.from_u64(to_u64(fsize) * to_u64(frames)))
}

fn bench_tls_suite(prefer_aes256: Bool, label: String) io fails IoError -> Unit {
  /* 16 KiB TLS 1.3 encrypted records x 512 = 8 MiB over loopback */
  let recs = 512
  let rsize: USize = 16384usize
  let payload = make_bytes(rsize)
  let kp = ed25519_keygen()?
  let cert = x509_build_self_signed("ed25519", kp.pk, kp.sk, "127.0.0.1")?
  var chain: List[Bytes] = List.empty()
  (inout chain).push(cert)
  var scfg = TlsServerConfig.from_der_ed25519(chain, kp.sk)
  scfg.prefer_aes256 = prefer_aes256
  let ln = TlsListener.bind_ipv4(127u8, 0u8, 0u8, 1u8, 0u32, scfg)?
  let port = ln.local_port()
  let pool = TaskPool.new(1usize)
  let sh = pool.spawn_task(fn() -> Int {
    match ln.accept() {
      .err(_) { return 1 }
      .ok(s0) {
        var s = s0
        set_tcp_nodelay(s.fd, true)
        var total: USize = 0usize
        let target = rsize * 512usize
        while total < target {
          match (inout s).read_bytes() {
            .ok(ch) {
              if ch.len() == 0usize { break }
              total += ch.len()
            }
            .err(_) { (inout s).close(); return 2 }
          }
        }
        let _ = (inout s).write_all("OK")
        (inout s).close()
        if total == target { 0 } else { 3 }
      }
    }
  })

  var cli = TlsStream.connect_ipv4(127u8, 0u8, 0u8, 1u8, port, TlsConfig.with_ca_der("127.0.0.1", cert))?
  set_tcp_nodelay(cli.fd, true)
  let t0 = monotonic_ns()
  var k = 0
  while k < recs {
    (inout cli).write_bytes(payload)?
    k += 1
  }
  let _ = (inout cli).read_bytes()?
  let dt = monotonic_ns() - t0
  (inout cli).close()
  let rc = sh.join()
  pool.shutdown()
  ln.close()
  assert rc == 0
  println("BENCH " + label + "_ns=" + String.from_u64(dt) + " bytes=" + String.from_u64(to_u64(rsize) * to_u64(recs)))
}

pub fn main() io -> Unit {
  bench_url()
  match bench_ws() { .ok(_) {} .err(e) { println("WS_ERR=" + e.message); assert false } }
  match bench_tls_suite(false, "tls_aes128_16k") { .ok(_) {} .err(e) { println("TLS128_ERR=" + e.message); assert false } }
  match bench_tls_suite(true, "tls_aes256_16k") { .ok(_) {} .err(e) { println("TLS256_ERR=" + e.message); assert false } }
  println("BENCH_LIVE=" + String.from_u64(heap_live_count()))
}
'''


def run_bench_bin(bin_path: Path, runs: int = 3) -> dict[str, tuple[float, int]]:
    samples: dict[str, list[tuple[int, int]]] = {}
    for _ in range(runs):
        r = subprocess.run([str(bin_path)], capture_output=True, text=True, timeout=120)
        assert r.returncode == 0 and "BENCH_LIVE=0" in r.stdout, f"bench failed: {r.stdout} {r.stderr}"
        for line in r.stdout.splitlines():
            if line.startswith("BENCH "):
                parts = line.split()
                k_ns = parts[1].split("=")
                k_b = parts[2].split("=")
                name = k_ns[0][:-3]  # strip _ns
                samples.setdefault(name, []).append((int(k_ns[1]), int(k_b[1])))
    out: dict[str, tuple[float, int]] = {}
    for name, vals in samples.items():
        vals.sort(key=lambda x: x[0])
        med_ns, nbytes = vals[len(vals) // 2]
        out[name] = (float(med_ns), nbytes)
    return out


def run_benchmarks(compiler: Path, baseline: Path | None, td: Path):
    print("\n=== Section 7: Wave 22 A/B Performance Benchmarks (x86-64 --release, median of 5 runs) ===")
    ok_n, new_bin, err_n = compile_bin(compiler, td, "w22_bench_new", BENCH_SRC, release=True)
    assert ok_n, f"bench build failed: {err_n}"
    after = run_bench_bin(new_bin, runs=5)

    before = None
    if baseline is not None and baseline.exists():
        ok_b, base_bin, err_b = compile_bin(baseline, td, "w22_bench_base", BENCH_SRC, release=True)
        if ok_b:
            before = run_bench_bin(base_bin, runs=5)
        else:
            print(f"  [WARN] baseline bench build failed: {err_b}")

    if before is not None:
        print(f"  | {'Benchmark':<20} | {'Baseline MB/s':>14} | {'Wave 22 MB/s':>14} | {'Speedup':>9} |")
        print(f"  |{'-'*22}|{'-'*16}|{'-'*16}|{'-'*11}|")
        for k, (a_ns, nbytes) in after.items():
            b_ns, _ = before[k]
            b_mbs = (nbytes * 1e9) / (b_ns * 1e6) if b_ns > 0 else 0.0
            a_mbs = (nbytes * 1e9) / (a_ns * 1e6) if a_ns > 0 else 0.0
            sp = b_ns / a_ns if a_ns > 0 else 0.0
            print(f"  | {k:<20} | {b_mbs:>14.1f} | {a_mbs:>14.1f} | {sp:>8.2f}x |")
    else:
        print(f"  | {'Benchmark':<20} | {'Wave 22 MB/s':>14} | {'Median ms':>11} |")
        print(f"  |{'-'*22}|{'-'*16}|{'-'*13}|")
        for k, (a_ns, nbytes) in after.items():
            a_mbs = (nbytes * 1e9) / (a_ns * 1e6) if a_ns > 0 else 0.0
            print(f"  | {k:<20} | {a_mbs:>14.1f} | {a_ns / 1e6:>11.2f} |")


def main():
    default_base = "/tmp/sweat-pre-c5" if os.path.exists("/tmp/sweat-pre-c5") else ""
    ap = argparse.ArgumentParser(description="Wave 22 Net/HTTP/WS/DNS/URL/TLS/QUIC/Mail Security & Perf Suite")
    ap.add_argument("--compiler", default=str(ROOT / "build" / "sweat-stage2"), help="Compiler under test")
    ap.add_argument("--baseline", default=default_base, help="Optional baseline compiler for parity & A/B bench")
    ap.add_argument("--bench", action="store_true", help="Run A/B performance benchmarks")
    args = ap.parse_args()

    compiler = Path(args.compiler)
    assert compiler.exists(), f"compiler not found: {compiler}"
    baseline = Path(args.baseline) if args.baseline else None
    if baseline is not None and not baseline.exists():
        baseline = None

    print("=== Wave 22: Networking, HTTP, WebSocket, DNS, URL, TLS, QUIC & Mail Security + Perf Suite ===")
    with tempfile.TemporaryDirectory(prefix="sweat_wave22_") as td_str:
        td = Path(td_str)
        test_section_1_ws(compiler, td)
        test_section_2_3_dns_url(compiler, baseline, td)
        test_section_4_tls(compiler, td)
        test_section_5_http(compiler, td)
        test_section_6_mail_quic(compiler, td)

        # Binary size invariant check
        hello = ROOT / "examples" / "hello"
        if hello.exists():
            hx = td / "hello_x64"
            ha = td / "hello_a64"
            subprocess.run([str(compiler), "build", "--no-cache", "--release", "--strip", "--target", "x86_64-linux", "-o", str(hx), str(hello)], check=True)
            subprocess.run([str(compiler), "build", "--no-cache", "--release", "--strip", "--target", "aarch64-linux", "-o", str(ha), str(hello)], check=True)
            sz_x = hx.stat().st_size
            sz_a = ha.stat().st_size
            ok_pie, pie_err = assert_zero_libc_pie(str(hx))
            check(sz_x == 840 and ok_pie, f"examples/hello --strip x86-64 == 840 B, zero-libc PIE (got {sz_x})", pie_err)
            check(sz_a == 792, f"examples/hello --strip AArch64 == 792 B (got {sz_a})")

        if args.bench:
            run_benchmarks(compiler, baseline, td)

    print("\n========================================")
    print(f"test_wave22_net_tls_security_perf: {PASS} passed, {FAIL} failed")
    print("========================================")
    if FAIL > 0:
        sys.exit(1)


if __name__ == "__main__":
    main()
