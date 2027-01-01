#!/usr/bin/env python3
"""Comprehensive static, safety-audit, leak-check, and live loopback E2E test suite
for `packages/net-async` (Sweat's zero-libc, 100% `@forbid(unsafe)` async networking suite).

Suites:
  0. Package check, lint (0 warnings), strict safety-audit (100% @forbid(unsafe)),
     inline unit tests with `--check-leaks --report-allocs`, and ELF zero-libc checks.
  1. Live loopback non-blocking Async TLS 1.3 (`FiberTlsStream` & `FiberTlsListener`):
     concurrent handshakes on multi-core `fibers.Runtime`, ALPN `"h2"`, SNI, CA & SPKI
     pinning, bad-pin / bad-hostname rejection, multi-record >48 KiB transfer, clean
     `close_notify` teardown, and 0 leaks.
  2. Live loopback RFC 9113 HTTP/2 (`H2Server` & `H2Client`):
     50 concurrent multiplexed streams over 1 TLS `"h2"` connection (out-of-order
     completion), >128 KiB flow-control `WINDOW_UPDATE`, HPACK dynamic table + Huffman
     + PING round-trip, and live anti-DoS attacks (HPACK bomb, CONTINUATION flood,
     rapid RST_STREAM flood, invalid even stream ID, zero WINDOW_UPDATE -> GOAWAY).
  3. Live loopback Pooled Keep-Alive `AsyncHttpClient`:
     20 requests reusing <= 2 TCP sockets, chunked transfer encoding, strict
     `max_response_bytes` cap, exponential-backoff retry on 503 (idempotent GET only,
     POST not retried), timeout & `CancelToken` abort, SSRF rejection, cross-origin
     redirect `Authorization`/`Cookie` stripping vs same-origin preservation, and
     automatic HTTPS ALPN `"h2"` multiplexing.
  4. Live loopback Async UDP DNS Resolver against local Python mock UDP DNS server:
     A & AAAA + CNAME compression, spoofed TXID rejection, compression pointer loop
     rejection, bounded TTL cache hit, and concurrent fiber lookups.
  5. Live loopback Typed Binary Multiplexed RPC (`RpcServer` & `RpcClient` + `sproto`):
     real `sproto`-generated Protobuf v3 codecs, 32 concurrent multiplexed calls over
     TCP and TLS 1.3 (out-of-order completion), per-call `DEADLINE_EXCEEDED`, live
     wire `CANCEL` propagation (`CANCELLED`), pre-allocation oversized-frame rejection
     (`RESOURCE_EXHAUSTED`), and typed RPC over HTTP/2 (`rpc_call_h2_typed`).
"""

import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

ROOT = Path(__file__).resolve().parents[1]
FIBERS_PKG = ROOT / "packages/fibers"
NET_ASYNC_PKG = ROOT / "packages/net-async"


def run_cmd(cmd: list[str], timeout: int = 180, cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, cwd=str(cwd or ROOT))


def check_elf_zero_libc(binary: Path) -> None:
    data = binary.read_bytes()
    assert data[:4] == b"\x7fELF", f"not an ELF binary: {binary}"
    assert data[4] == 2, "expected ELF64"
    e_phoff = struct.unpack_from("<Q", data, 32)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", data, 54)
    PT_INTERP = 3
    PT_GNU_STACK = 0x6474E551
    PF_X, PF_W, PF_R = 1, 2, 4
    saw_gnu_stack = False
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        p_type, p_flags = struct.unpack_from("<II", data, off)
        assert p_type != PT_INTERP, f"unexpected PT_INTERP (not zero-libc!): {binary}"
        assert not ((p_flags & PF_W) and (p_flags & PF_X)), f"RWX segment found in {binary}"
        if p_type == PT_GNU_STACK:
            saw_gnu_stack = True
            assert (p_flags & PF_X) == 0, f"executable PT_GNU_STACK in {binary}"
    assert saw_gnu_stack, f"missing NX PT_GNU_STACK in {binary}"


def make_test_pkg(tmp: Path, name: str, main_src: str, extra_files: dict[str, str] | None = None) -> Path:
    d = tmp / name
    (d / "src").mkdir(parents=True, exist_ok=True)
    (d / "src/main.swt").write_text(main_src)
    if extra_files:
        for rel, content in extra_files.items():
            p = d / "src" / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(content)
    cfg = {
        "name": name,
        "src": "src",
        "dependencies": {
            "fibers": {"path": str(FIBERS_PKG)},
            "net_async": {"path": str(NET_ASYNC_PKG)},
        },
        "lints": {"unsafe": "forbid", "unused_must_use": "deny"},
    }
    (d / "sweat.json").write_text(json.dumps(cfg))
    return d


def build_pkg(compiler: Path, pkg_dir: Path, out: Path) -> Path:
    res = run_cmd([str(compiler), "build", str(pkg_dir), "--no-cache", "--human", "-o", str(out)], timeout=180)
    if res.returncode != 0:
        raise RuntimeError(f"build failed for {pkg_dir.name}:\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}")
    return out


# =============================================================================
# Suite 0: Static Check, Lint (0 Warnings), Strict Safety Audit, Unit Tests
# =============================================================================

def suite_0_static_and_unit(compiler: Path) -> int:
    print("[Suite 0] check, lint, safety-audit --strict, unit tests --check-leaks ...")
    r_chk = run_cmd([str(compiler), "check", str(NET_ASYNC_PKG)])
    if r_chk.returncode != 0:
        raise RuntimeError(f"sweat check failed:\n{r_chk.stdout}\n{r_chk.stderr}")

    r_lint_fib = run_cmd([str(compiler), "lint", "--deny-warnings", str(FIBERS_PKG)])
    if r_lint_fib.returncode != 0 or (r_lint_fib.stdout + r_lint_fib.stderr).strip():
        raise RuntimeError(f"sweat lint --deny-warnings failed on packages/fibers:\n{r_lint_fib.stdout}\n{r_lint_fib.stderr}")

    r_lint = run_cmd([str(compiler), "lint", "--deny-warnings", str(NET_ASYNC_PKG)])
    if r_lint.returncode != 0 or (r_lint.stdout + r_lint.stderr).strip():
        raise RuntimeError(f"sweat lint --deny-warnings failed on packages/net-async:\n{r_lint.stdout}\n{r_lint.stderr}")

    r_aud = run_cmd([str(compiler), "safety-audit", str(NET_ASYNC_PKG), "--strict"])
    if r_aud.returncode != 0:
        raise RuntimeError(f"safety-audit --strict failed:\n{r_aud.stdout}\n{r_aud.stderr}")
    aud_out = r_aud.stdout + r_aud.stderr
    assert "0 safety-boundary finding(s)" in aud_out, f"unexpected safety-audit output:\n{aud_out}"
    assert "0 trusted assumption(s)" in aud_out, f"unexpected trusted assumptions:\n{aud_out}"

    r_tst = run_cmd([str(compiler), "test", str(NET_ASYNC_PKG), "--check-leaks", "--report-allocs"])
    if r_tst.returncode != 0:
        raise RuntimeError(f"sweat test --check-leaks failed:\n{r_tst.stdout}\n{r_tst.stderr}")
    tst_out = r_tst.stdout + r_tst.stderr
    assert "0 failed" in tst_out, f"unit test failure:\n{tst_out}"
    assert "leak" not in tst_out.lower(), f"leak reported:\n{tst_out}"
    # Parse passed unit test count
    passed = 0
    for ln in tst_out.splitlines():
        if ln.startswith("test result:"):
            parts = ln.split()
            passed = int(parts[2])
    print(f"  PASS Suite 0: check=OK, lint=0 warnings, safety-audit=100% @forbid(unsafe), unit_tests={passed} (0 leaks)")
    return passed


# =============================================================================
# Suite 1: Non-Blocking Async TLS 1.3 E2E (Multi-Core, ALPN h2, SPKI Pin, 48KiB)
# =============================================================================

TLS_E2E_SRC = r'''module tls_e2e.main

@forbid(unsafe)

use fibers (Fiber, JoinHandle, Runtime)
use net_async (FiberTlsListener, FiberTlsStream, spki_sha256_from_cert_der)
use std.io (println)
use std.pqc (ct_eq)
use std.rt (heap_live_count, to_int, to_u8, to_u32, to_usize)
use std.thread (AtomicInt, SyncChannel)
use std.tls (TlsConfig, TlsServerConfig)
use std.uring (CancelSource, DeadlineScope)

fn make_payload(seed: U8, len: USize) -> Bytes {
  var out = Bytes.with_capacity(len)
  var i: USize = 0usize
  while i < len {
    (inout out).push(to_u8((to_usize(seed) + i * 31usize) & 255usize))
    i += 1usize
  }
  out
}

fn run_tls_e2e() io -> Unit {
  let rt = Runtime.with_workers(4usize) else panic("runtime")
  let srv_cfg = TlsServerConfig.self_signed_ed25519("localhost") else panic("self-signed")
  let srv_cfg = srv_cfg.with_alpn("h2").with_alpn("http/1.1")
  let leaf_der = srv_cfg.leaf_cert_der()
  let pin = spki_sha256_from_cert_der(ref leaf_der) else panic("spki pin")

  let ok = rt.block_on(fn(f: Fiber) async io -> Int {
    let cancel_src = CancelSource.new()
    let srv_tok = cancel_src.token()
    let port_atom = AtomicInt.new(0)
    let srv_handled = AtomicInt.new(0)
    let sni_ok_cnt = AtomicInt.new(0)
    let alpn_ok_cnt = AtomicInt.new(0)

    let scfg_copy = srv_cfg
    let srv_jh = f.spawn_unit(fn(sf: Fiber) async io -> Unit {
      let listener = FiberTlsListener.bind_ipv4(127u8, 0u8, 0u8, 1u8, 0u32, scfg_copy) else panic("tls bind")
      port_atom.store(to_int(listener.local_port()))
      let scoped = sf.with_cancel(srv_tok)
      let active = AtomicInt.new(0)
      loop {
        match listener.accept_tcp(ref scoped) {
          .ok(tcp) {
            let ch: SyncChannel[fibers.FiberStream] = SyncChannel.new(1usize)
            let _ = ch.try_send(tcp)
            let _ = active.fetch_add(1)
            let ccfg = scfg_copy
            let _ = sf.spawn_detached(fn(cf: Fiber) async io -> Unit {
              if let raw = ch.try_recv() {
                match FiberTlsStream.accept_stream(raw, ref cf, ref ccfg) {
                  .ok(tls_in) {
                    var tls = tls_in
                    if tls.sni() == "localhost" { let _ = sni_ok_cnt.fetch_add(1) }
                    if tls.alpn() == "h2" { let _ = alpn_ok_cnt.fetch_add(1) }
                    // Echo all bytes until clean TLS close_notify EOF
                    loop {
                      match (inout tls).read_chunk(ref cf, 16384usize) {
                        .ok(chunk) {
                          if chunk.len() == 0usize { break }
                          match (inout tls).write_bytes(ref cf, ref chunk) {
                            .ok(_) {}
                            .err(_) { break }
                          }
                        }
                        .err(_) { break }
                      }
                    }
                    (inout tls).close(ref cf)
                    let _ = srv_handled.fetch_add(1)
                  }
                  .err(_) {}
                }
              }
              let _ = active.fetch_add(-1)
            })
          }
          .err(_) { break }
        }
      }
      while active.load() > 0 {
        let _ = sf.sleep_ms(5u64)
      }
    }) else panic("spawn tls srv")

    while port_atom.load() == 0 {
      let _ = f.sleep_ms(1u64)
    }
    let port = to_u32(port_atom.load())

    // 1. Launch 12 concurrent TLS 1.3 clients (6 CA-verified, 6 SPKI-pinned) transferring 48 KiB each
    let n_clients: USize = 12usize
    let payload_len: USize = 49152usize
    var handles: List[JoinHandle[Int]] = List.with_capacity(n_clients)
    var i: USize = 0usize
    while i < n_clients {
      let idx = i
      let use_pin = (i & 1usize) == 1usize
      var ca_list: List[Bytes] = List.empty()
      var pin_list: List[Bytes] = List.empty()
      if use_pin {
        (inout pin_list).push(pin)
      } else {
        (inout ca_list).push(leaf_der)
      }
      var alpns: List[String] = List.empty()
      (inout alpns).push("h2")
      (inout alpns).push("http/1.1")
      let ccfg = TlsConfig(
        server_name: "localhost",
        verify: true,
        insecure_skip_verify: false,
        ca_certs_der: ca_list,
        enable_mlkem1024: false,
        enable_hybrid_mlkem1024: false,
        alpn_protocols: alpns,
        spki_pins: pin_list
      )
      let jh = f.spawn_int(fn(cf: Fiber) async io -> Int {
        var cli = FiberTlsStream.connect_ipv4(ref cf, 127u8, 0u8, 0u8, 1u8, port, ccfg) else { return -1 }
        if cli.alpn() != "h2" { return -2 }
        let msg = make_payload(to_u8(idx + 1usize), payload_len)
        let _ = (inout cli).write_bytes(ref cf, ref msg) else { return -3 }
        let _ = (inout cli).shutdown(ref cf) else { return -4 }
        var got = Bytes.with_capacity(payload_len)
        loop {
          let chunk = (inout cli).read_chunk(ref cf, 16384usize) else { return -5 }
          if chunk.len() == 0usize { break }
          (inout got).extend(chunk)
        }
        (inout cli).close(ref cf)
        if !ct_eq(got, msg) { return -6 }
        1
      }) else panic("spawn client")
      (inout handles).push(jh)
      i += 1usize
    }

    var passed: Int = 0
    i = 0usize
    while i < handles.len() {
      let r = handles[i].join(ref f) else panic("join cli")
      assert r == 1
      passed += 1
      i += 1usize
    }
    assert passed == 12

    // 2. Verify wrong SPKI pin is rejected
    var bad_pin = pin.copy_range(0usize, pin.len())
    bad_pin[0] = bad_pin[0] ^ 0xffu8
    var bad_pins: List[Bytes] = List.empty()
    (inout bad_pins).push(bad_pin)
    var alpn_h2: List[String] = List.empty()
    (inout alpn_h2).push("h2")
    let bad_pin_cfg = TlsConfig(
      server_name: "localhost",
      verify: true,
      insecure_skip_verify: false,
      ca_certs_der: List.empty(),
      enable_mlkem1024: false,
      enable_hybrid_mlkem1024: false,
      alpn_protocols: alpn_h2,
      spki_pins: bad_pins
    )
    assert FiberTlsStream.connect_ipv4(ref f, 127u8, 0u8, 0u8, 1u8, port, bad_pin_cfg).is_err()

    // 3. Verify wrong hostname is rejected under CA verification
    var ca_only: List[Bytes] = List.empty()
    (inout ca_only).push(leaf_der)
    let bad_host_cfg = TlsConfig(
      server_name: "wrong.example.test",
      verify: true,
      insecure_skip_verify: false,
      ca_certs_der: ca_only,
      enable_mlkem1024: false,
      enable_hybrid_mlkem1024: false,
      alpn_protocols: alpn_h2,
      spki_pins: List.empty()
    )
    assert FiberTlsStream.connect_ipv4(ref f, 127u8, 0u8, 0u8, 1u8, port, bad_host_cfg).is_err()

    // 4. Verify post-quantum hybrid X25519+ML-KEM-1024 + ML-DSA-87 non-blocking TLS 1.3 + ALPN "http/1.1"
    let pq_srv_cfg = TlsServerConfig.self_signed_mldsa87("localhost") else panic("mldsa87 cert")
    let pq_srv_cfg = pq_srv_cfg.with_alpn("http/1.1")
    let pq_leaf = pq_srv_cfg.leaf_cert_der()
    let pq_port = AtomicInt.new(0)
    let pq_jh = f.spawn_int(fn(sf: Fiber) async io -> Int {
      let ln = FiberTlsListener.bind_ipv4(127u8, 0u8, 0u8, 1u8, 0u32, pq_srv_cfg) else { return -1 }
      pq_port.store(to_int(ln.local_port()))
      var s = ln.accept(ref sf) else { return -2 }
      if s.alpn() != "http/1.1" { return -3 }
      let got = (inout s).read_chunk(ref sf, 64usize) else { return -4 }
      let _ = (inout s).write_bytes(ref sf, ref got) else { return -5 }
      (inout s).close(ref sf)
      1
    }) else panic("spawn pq")
    while pq_port.load() == 0 { let _ = f.sleep_ms(1u64) }
    var pq_ca: List[Bytes] = List.empty()
    (inout pq_ca).push(pq_leaf)
    var pq_alpn: List[String] = List.empty()
    (inout pq_alpn).push("http/1.1")
    let pq_cli_cfg = TlsConfig(
      server_name: "localhost",
      verify: true,
      insecure_skip_verify: false,
      ca_certs_der: pq_ca,
      enable_mlkem1024: false,
      enable_hybrid_mlkem1024: true,
      alpn_protocols: pq_alpn,
      spki_pins: List.empty()
    )
    var pq_cli = FiberTlsStream.connect_ipv4(ref f, 127u8, 0u8, 0u8, 1u8, to_u32(pq_port.load()), pq_cli_cfg) else panic("pq connect")
    assert pq_cli.alpn() == "http/1.1"
    let pq_msg = b"pqc-hybrid-tls13"
    let _ = (inout pq_cli).write_bytes(ref f, ref pq_msg) else panic("pq write")
    let pq_got = (inout pq_cli).read_chunk(ref f, 64usize) else panic("pq read")
    assert ct_eq(pq_got, pq_msg)
    (inout pq_cli).close(ref f)
    assert (pq_jh.join(ref f) else panic("pq join")) == 1

    cancel_src.cancel()
    let _ = srv_jh.join(ref f)
    assert srv_handled.load() == 12
    assert sni_ok_cnt.load() == 12
    assert alpn_ok_cnt.load() == 12
    1
  }) else panic("block_on")
  assert ok == 1
  println("TLS_E2E_OK clients=12 bytes_per_client=49152 alpn=h2+http/1.1 pqc_hybrid=ok spki_pin=ok rejections=2")
}

fn main() io {
  run_tls_e2e()
  let live = heap_live_count()
  if live != 0u64 { println("LEAKED_ALLOCS={live}") }
  assert live == 0u64
}
'''


def suite_1_tls_e2e(compiler: Path, tmp: Path) -> None:
    print("[Suite 1] Live loopback Async TLS 1.3 E2E (12 concurrent clients, ALPN h2, SPKI pin, 48 KiB, 0 leaks) ...")
    pkg = make_test_pkg(tmp, "tls_e2e", TLS_E2E_SRC)
    bin_path = build_pkg(compiler, pkg, tmp / "tls_e2e_bin")
    check_elf_zero_libc(bin_path)
    res = run_cmd([str(bin_path)], timeout=60)
    if res.returncode != 0 or "TLS_E2E_OK" not in res.stdout:
        raise RuntimeError(f"Suite 1 failed:\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}")
    print(f"  PASS Suite 1: {res.stdout.strip()} (0 PT_INTERP, 0 RWX, 0 leaks)")


# =============================================================================
# Suite 2: RFC 9113 HTTP/2 Multiplexing (50 Streams), >128 KiB Flow Control & Anti-DoS
# =============================================================================

H2_E2E_SRC = r'''module h2_e2e.main

@forbid(unsafe)

use fibers (Fiber, FiberListener, FiberStream, IoBackend, JoinHandle, Runtime, RuntimeConfig)
use net_async (
  AsyncStream, FiberTlsListener, H2Client, H2Config, H2Header, H2Request,
  H2Response, H2Server,
  H2_ERR_COMPRESSION_ERROR, H2_ERR_ENHANCE_YOUR_CALM, H2_ERR_FLOW_CONTROL_ERROR, H2_ERR_PROTOCOL_ERROR,
  H2_FLAG_END_HEADERS, H2_FLAG_END_STREAM,
  H2_FRAME_CONTINUATION, H2_FRAME_GOAWAY, H2_FRAME_HEADERS, H2_FRAME_RST_STREAM,
  H2_FRAME_SETTINGS, H2_FRAME_WINDOW_UPDATE, H2_PREFACE_STR,
  h2_encode_frame, h2_encode_rst_stream, h2_encode_settings, h2_encode_window_update,
  h2_serve_connection, h2_try_decode_frame
)
use std.io (println)
use std.pqc (ct_eq)
use std.rt (heap_live_count, to_int, to_u8, to_u32, to_usize)
use std.thread (AtomicInt)
use std.tls (TlsConfig, TlsServerConfig)
use std.uring (CancelSource, DeadlineScope)

fn make_big_body(len: USize) -> Bytes {
  var b = Bytes.with_capacity(len)
  var i: USize = 0usize
  while i < len {
    (inout b).push(to_u8((i * 17usize + 3usize) & 255usize))
    i += 1usize
  }
  b
}

fn read_goaway_error_code(ref f: Fiber, ref tcp: FiberStream) async io -> U32 {
  var buf = Bytes.empty()
  var pos: USize = 0usize
  var tmp = Bytes.filled(4096usize, 0u8)
  var tries: USize = 0usize
  while tries < 32usize {
    let n = tcp.read(ref f, inout tmp, 0usize, tmp.len()) else { break }
    if n == 0usize { break }
    (inout buf).extend(tmp.copy_range(0usize, n))
    loop {
      match h2_try_decode_frame(ref buf, inout pos, 65536u32) {
        .ok(opt) {
          match opt {
            .some(fr) {
              if fr.frame_type == H2_FRAME_GOAWAY && fr.payload.len() >= 8usize {
                return (to_u32(fr.payload[4]) << 24u32)
                  | (to_u32(fr.payload[5]) << 16u32)
                  | (to_u32(fr.payload[6]) << 8u32)
                  | to_u32(fr.payload[7])
              }
            }
            .none { break }
          }
        }
        .err(_) { return 999u32 }
      }
    }
    tries += 1usize
  }
  999u32
}

fn run_dos_attack(ref f: Fiber, port: U32, attack_frames: Bytes) async io -> U32 {
  var tcp = FiberStream.connect_ipv4(ref f, 127u8, 0u8, 0u8, 1u8, port) else panic("dos connect")
  let pref = H2_PREFACE_STR.as_bytes()
  let empty_set: List[(U32, U32)] = List.empty()
  var wire = pref.copy_range(0usize, pref.len())
  (inout wire).extend(h2_encode_settings(ref empty_set))
  (inout wire).extend(attack_frames)
  let _ = tcp.write_all(ref f, ref wire, 0usize, wire.len())
  let code = read_goaway_error_code(ref f, ref tcp)
  (inout tcp).close()
  code
}

fn run_h2_e2e() io -> Unit {
  let rt = Runtime.with_workers(4usize) else panic("runtime")
  let tls_srv_cfg = TlsServerConfig.self_signed_ed25519("localhost") else panic("self-signed")
  let tls_srv_cfg = tls_srv_cfg.with_alpn("h2")
  let leaf_der = tls_srv_cfg.leaf_cert_der()

  let ok = rt.block_on(fn(f: Fiber) async io -> Int {
    // Part A & B: TLS 1.3 ALPN "h2" server with 50 concurrent multiplexed streams + >128 KiB flow control
    let tls_cancel = CancelSource.new()
    let tls_tok = tls_cancel.token()
    let tls_port = AtomicInt.new(0)
    let scfg = tls_srv_cfg
    let srv_jh = f.spawn_unit(fn(sf: Fiber) async io -> Unit {
      let ln = FiberTlsListener.bind_ipv4(127u8, 0u8, 0u8, 1u8, 0u32, scfg) else panic("h2 tls bind")
      tls_port.store(to_int(ln.local_port()))
      let server = H2Server.default()
      server.serve_tls(ref sf, ref ln, tls_tok, fn(hf: Fiber, req: H2Request) async io -> H2Response {
        if req.path == "/big" {
          // Echo the full 196 KiB body back to test bidirectional WINDOW_UPDATE flow control
          var hs: List[H2Header] = List.empty()
          (inout hs).push(H2Header(name: "x-echo-len", value: "{req.body.len()}"))
          return H2Response(status: 200, headers: hs, body: req.body)
        }
        if req.path.starts_with("/slow/") {
          let _ = hf.sleep_ms(35u64)
        }
        var hs: List[H2Header] = List.empty()
        (inout hs).push(H2Header(name: "x-req-path", value: req.path))
        // Echo custom header back to verify HPACK dynamic table & Huffman round-trip
        var i: USize = 0usize
        while i < req.headers.len() {
          if req.headers[i].name == "x-hpack-check" {
            (inout hs).push(H2Header(name: "x-hpack-echo", value: req.headers[i].value))
          }
          i += 1usize
        }
        H2Response(status: 200, headers: hs, body: req.path.as_bytes())
      })
    }) else panic("spawn h2 srv")

    while tls_port.load() == 0 { let _ = f.sleep_ms(1u64) }
    let port = to_u32(tls_port.load())

    var ca_list: List[Bytes] = List.empty()
    (inout ca_list).push(leaf_der)
    var alpns: List[String] = List.empty()
    (inout alpns).push("h2")
    let c_tls_cfg = TlsConfig(
      server_name: "localhost",
      verify: true,
      insecure_skip_verify: false,
      ca_certs_der: ca_list,
      enable_mlkem1024: false,
      enable_hybrid_mlkem1024: false,
      alpn_protocols: alpns,
      spki_pins: List.empty()
    )
    let client = H2Client.connect_tls(ref f, 127u8, 0u8, 0u8, 1u8, port, c_tls_cfg, H2Config.default()) else panic("h2 connect")

    // PING round-trip
    let ping_in = b"SWEAT_H2"
    let ping_out = client.ping(ref f, ping_in) else panic("ping")
    assert ct_eq(ping_in, ping_out)

    // 50 concurrent multiplexed streams over ONE connection with out-of-order completion!
    let fast_done_before_slow = AtomicInt.new(0)
    let slow_done = AtomicInt.new(0)
    var jhs: List[JoinHandle[Int]] = List.with_capacity(50usize)
    var i: USize = 0usize
    while i < 50usize {
      let idx = i
      let is_slow = (i & 1usize) == 1usize
      let c_ref = client
      let jh = f.spawn_int(fn(cf: Fiber) async io -> Int {
        let path = if is_slow { "/slow/{idx}" } else { "/fast/{idx}" }
        var req = H2Request.get("localhost", path)
        (inout req.headers).push(H2Header(name: "x-hpack-check", value: "www.example.com/shared-dynamic-header"))
        let resp = c_ref.request(ref cf, req) else { return -1 }
        if resp.status != 200 { return -2 }
        if String.from_bytes(resp.body) != path { return -3 }
        var saw_echo = false
        var hi: USize = 0usize
        while hi < resp.headers.len() {
          if resp.headers[hi].name == "x-hpack-echo" && resp.headers[hi].value == "www.example.com/shared-dynamic-header" {
            saw_echo = true
          }
          hi += 1usize
        }
        if !saw_echo { return -4 }
        if is_slow {
          let _ = slow_done.fetch_add(1)
        } else {
          if slow_done.load() == 0 {
            let _ = fast_done_before_slow.fetch_add(1)
          }
        }
        1
      }) else panic("spawn h2 req")
      (inout jhs).push(jh)
      i += 1usize
    }
    i = 0usize
    while i < jhs.len() {
      let r = jhs[i].join(ref f) else panic("join h2 req")
      assert r == 1
      i += 1usize
    }
    // At least several fast streams MUST have completed before the slow 35ms streams!
    assert fast_done_before_slow.load() > 0

    // Flow control WINDOW_UPDATE test on 196 KiB body (> 3x default 65535 window!)
    let big_len: USize = 200704usize
    let big = make_big_body(big_len)
    let big_resp = client.request(ref f, H2Request.post("localhost", "/big", big)) else panic("big h2 req")
    assert big_resp.status == 200
    assert big_resp.body.len() == big_len
    assert ct_eq(big_resp.body, big)

    client.close(ref f)
    tls_cancel.cancel()
    let _ = srv_jh.join(ref f)

    // Part C: Anti-DoS Attack Tests against live H2Server over TCP (tight caps for fast deterministic checks)
    let dos_cancel = CancelSource.new()
    let dos_tok = dos_cancel.token()
    let dos_port = AtomicInt.new(0)
    let dos_jh = f.spawn_unit(fn(sf: Fiber) async io -> Unit {
      let ln = FiberListener.bind_ipv4(127u8, 0u8, 0u8, 1u8, 0u32) else panic("dos bind")
      dos_port.store(to_int(ln.local_port()))
      var cfg = H2Config.default()
      cfg.max_header_list_size = 512usize
      cfg.max_continuation_frames = 3usize
      cfg.max_rst_streams = 5usize
      let srv = H2Server.new(cfg)
      srv.serve_tcp(ref sf, ref ln, dos_tok, fn(_hf: Fiber, _req: H2Request) async io -> H2Response {
        H2Response.ok_text("ok")
      })
    }) else panic("spawn dos srv")

    while dos_port.load() == 0 { let _ = f.sleep_ms(1u64) }
    let dport = to_u32(dos_port.load())

    // Attack 1: HPACK bomb (index 62 repeated -> expands > 512 bytes) -> COMPRESSION_ERROR
    var bomb_block = Bytes.empty()
    (inout bomb_block).push(0x40u8)
    (inout bomb_block).push(1u8)
    (inout bomb_block).push(97u8)
    (inout bomb_block).push(127u8)
    (inout bomb_block).push(73u8) // 127 + 73 = 200
    var k: USize = 0usize
    while k < 200usize { (inout bomb_block).push(120u8); k += 1usize }
    k = 0usize
    while k < 12usize { (inout bomb_block).push(0xbeu8); k += 1usize } // index 62 x 12
    let atk1 = h2_encode_frame(H2_FRAME_HEADERS, H2_FLAG_END_HEADERS | H2_FLAG_END_STREAM, 1u32, ref bomb_block)
    let ec1 = run_dos_attack(ref f, dport, atk1)
    assert ec1 == H2_ERR_COMPRESSION_ERROR

    // Attack 2: CONTINUATION flood (> 3 CONTINUATION frames) -> ENHANCE_YOUR_CALM
    var atk2 = Bytes.empty()
    let tiny = b"\x82"
    (inout atk2).extend(h2_encode_frame(H2_FRAME_HEADERS, 0u8, 1u32, ref tiny))
    k = 0usize
    while k < 5usize {
      (inout atk2).extend(h2_encode_frame(H2_FRAME_CONTINUATION, 0u8, 1u32, ref tiny))
      k += 1usize
    }
    let ec2 = run_dos_attack(ref f, dport, atk2)
    assert ec2 == H2_ERR_ENHANCE_YOUR_CALM

    // Attack 3: Rapid RST_STREAM flood (> 5 resets) -> ENHANCE_YOUR_CALM
    var atk3 = Bytes.empty()
    let min_req = b"\x82\x86\x84" // :method GET, :scheme http, :path /
    k = 0usize
    while k < 8usize {
      let sid = to_u32(1usize + k * 2usize)
      (inout atk3).extend(h2_encode_frame(H2_FRAME_HEADERS, H2_FLAG_END_HEADERS, sid, ref min_req))
      (inout atk3).extend(h2_encode_rst_stream(sid, 8u32))
      k += 1usize
    }
    let ec3 = run_dos_attack(ref f, dport, atk3)
    assert ec3 == H2_ERR_ENHANCE_YOUR_CALM

    // Attack 4: Invalid client stream ID (even ID 2) -> PROTOCOL_ERROR
    let atk4 = h2_encode_frame(H2_FRAME_HEADERS, H2_FLAG_END_HEADERS | H2_FLAG_END_STREAM, 2u32, ref min_req)
    let ec4 = run_dos_attack(ref f, dport, atk4)
    assert ec4 == H2_ERR_PROTOCOL_ERROR

    // Attack 5: Zero-increment WINDOW_UPDATE -> PROTOCOL_ERROR
    let atk5 = h2_encode_window_update(0u32, 0u32)
    let ec5 = run_dos_attack(ref f, dport, atk5)
    assert ec5 == H2_ERR_PROTOCOL_ERROR

    // Attack 6: Overflowing WINDOW_UPDATE (> 0x7fffffff) -> FLOW_CONTROL_ERROR
    let atk6 = h2_encode_window_update(0u32, 2147483647u32)
    let ec6 = run_dos_attack(ref f, dport, atk6)
    assert ec6 == H2_ERR_FLOW_CONTROL_ERROR

    dos_cancel.cancel()
    let _ = dos_jh.join(ref f)
    println("H2_E2E_OK streams=50 fast_first={fast_done_before_slow.load()} big_bytes={big_len} dos_checks=6")
    1
  }) else panic("block_on")
  assert ok == 1

  // Part D: Verify identical H2 multiplexing works cleanly on explicit epoll backend (no EEXIST!)
  let ep_rt = Runtime.with_config(RuntimeConfig.with_backend(2usize, IoBackend.epoll)) else panic("epoll rt")
  let ep_ok = ep_rt.block_on(fn(f: Fiber) async io -> Int {
    let cancel = CancelSource.new()
    let tok = cancel.token()
    let p_atom = AtomicInt.new(0)
    let sjh = f.spawn_unit(fn(sf: Fiber) async io -> Unit {
      let ln = FiberListener.bind_ipv4(127u8, 0u8, 0u8, 1u8, 0u32) else panic("ep bind")
      p_atom.store(to_int(ln.local_port()))
      let srv = H2Server.default()
      srv.serve_tcp(ref sf, ref ln, tok, fn(_hf: Fiber, req: H2Request) async io -> H2Response {
        H2Response.ok_text("epoll:" + req.path)
      })
    }) else panic("spawn ep")
    while p_atom.load() == 0 { let _ = f.sleep_ms(1u64) }
    let cli = H2Client.connect_tcp(ref f, 127u8, 0u8, 0u8, 1u8, to_u32(p_atom.load()), H2Config.default()) else panic("ep cli")
    var k: Int = 0
    while k < 10 {
      let r = cli.request(ref f, H2Request.get("localhost", "/ep/{k}")) else panic("ep req")
      assert r.status == 200 && String.from_bytes(r.body) == "epoll:/ep/{k}"
      k += 1
    }
    cli.close(ref f)
    cancel.cancel()
    let _ = sjh.join(ref f)
    1
  }) else panic("ep block_on")
  assert ep_ok == 1
}

fn main() io {
  run_h2_e2e()
  let live = heap_live_count()
  if live != 0u64 { println("LEAKED_ALLOCS={live}") }
  assert live == 0u64
}
'''


def suite_2_h2_e2e(compiler: Path, tmp: Path) -> None:
    print("[Suite 2] Live loopback HTTP/2 E2E (50 mux streams, out-of-order, 196 KiB WINDOW_UPDATE, 5 anti-DoS attacks, 0 leaks) ...")
    pkg = make_test_pkg(tmp, "h2_e2e", H2_E2E_SRC)
    bin_path = build_pkg(compiler, pkg, tmp / "h2_e2e_bin")
    res = run_cmd([str(bin_path)], timeout=60)
    if res.returncode != 0 or "H2_E2E_OK" not in res.stdout:
        raise RuntimeError(f"Suite 2 failed:\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}")
    print(f"  PASS Suite 2: {res.stdout.strip()} (0 leaks)")


# =============================================================================
# Suite 3: Pooled Keep-Alive AsyncHttpClient (Live Python Keep-Alive Servers + H2 TLS)
# =============================================================================

class CountingHttpServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, addr, handler):
        self.accept_count = 0
        self.lock = threading.Lock()
        self.flaky_get_hits = 0
        self.flaky_post_hits = 0
        self.other_port = 0
        self.inspected_headers: list[dict[str, str]] = []
        super().__init__(addr, handler)

    def get_request(self):
        conn, addr = super().get_request()
        with self.lock:
            self.accept_count += 1
        return conn, addr


class PoolTestHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format, *args):
        pass

    def _send_bytes(self, code: int, body: bytes, extra_headers: dict[str, str] | None = None):
        self.send_response(code)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "keep-alive")
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        srv: CountingHttpServer = self.server  # type: ignore[assignment]
        if self.path.startswith("/ping/"):
            self._send_bytes(200, f"pong:{self.path}".encode())
        elif self.path == "/pool-accepts":
            with srv.lock:
                cnt = srv.accept_count
            self._send_bytes(200, str(cnt).encode())
        elif self.path == "/close-after":
            body = b"closing-now"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)
            self.close_connection = True
        elif self.path == "/chunked":
            chunks = [b"chunk-one-", b"chunk-two-", b"done!"]
            self.send_response(200)
            self.send_header("Transfer-Encoding", "chunked")
            self.send_header("Connection", "keep-alive")
            self.end_headers()
            for ch in chunks:
                self.wfile.write(f"{len(ch):x}\r\n".encode() + ch + b"\r\n")
            self.wfile.write(b"0\r\n\r\n")
            self.wfile.flush()
        elif self.path == "/big":
            self._send_bytes(200, b"X" * 2048)
        elif self.path == "/flaky":
            with srv.lock:
                srv.flaky_get_hits += 1
                hit = srv.flaky_get_hits
            if hit <= 2:
                self._send_bytes(503, b"try again")
            else:
                self._send_bytes(200, b"recovered-on-3")
        elif self.path == "/slow":
            time.sleep(1.5)
            try:
                self._send_bytes(200, b"too-late")
            except OSError:
                pass
        elif self.path == "/redir-cross":
            self._send_bytes(302, b"", {"Location": f"http://127.0.0.1:{srv.other_port}/inspect"})
        elif self.path == "/redir-same":
            self._send_bytes(302, b"", {"Location": "/inspect"})
        elif self.path == "/inspect":
            hdrs = {k.lower(): v for k, v in self.headers.items()}
            with srv.lock:
                srv.inspected_headers.append(hdrs)
            auth = hdrs.get("authorization", "ABSENT")
            cookie = hdrs.get("cookie", "ABSENT")
            keep = hdrs.get("x-keep", "ABSENT")
            self._send_bytes(200, f"auth={auth}|cookie={cookie}|keep={keep}".encode())
        else:
            self._send_bytes(404, b"not found")

    def do_POST(self):
        srv: CountingHttpServer = self.server  # type: ignore[assignment]
        cl = int(self.headers.get("Content-Length", "0"))
        _ = self.rfile.read(cl) if cl > 0 else b""
        if self.path == "/flaky-post":
            with srv.lock:
                srv.flaky_post_hits += 1
            self._send_bytes(503, b"no-retry-post")
        else:
            self._send_bytes(200, b"posted")


CLIENT_E2E_SRC = r'''module client_e2e.main

@forbid(unsafe)

use fibers (Fiber, Runtime)
use net_async (
  AsyncHttpClient, AsyncHttpClientConfig, AsyncHttpRequest,
  FiberTlsListener, H2Request, H2Response, H2Server, HttpVersion
)
use std.env (args)
use std.io (println)
use std.rt (heap_live_count, to_int, to_u32)
use std.thread (AtomicInt)
use std.tls (TlsConfig, TlsServerConfig)
use std.uring (CancelSource, DeadlineScope)

fn test_deadline_scope_get(ref cli: AsyncHttpClient, ref f: Fiber, url: String) async io -> Int {
  let _dl = DeadlineScope.with_timeout_ms(70u64)
  match cli.get(ref f, url) {
    .err(e) { e.code }
    .ok(_) { 0 }
  }
}

fn run_client_e2e(port_a: U32, port_b: U32) io -> Unit {
  let rt = Runtime.with_workers(4usize) else panic("runtime")
  let ok = rt.block_on(fn(f: Fiber) async io -> Int {
    // 1. Default public SSRF-hardened client MUST reject loopback & IMDS
    let pub_cli = AsyncHttpClient.default()
    match pub_cli.get(ref f, "http://127.0.0.1:{port_a}/ping/0") {
      .err(e) { assert e.code == 13 }
      .ok(_) { assert false }
    }
    match pub_cli.get(ref f, "http://169.254.169.254/latest/meta-data/") {
      .err(e) { assert e.code == 13 }
      .ok(_) { assert false }
    }
    pub_cli.close(ref f)

    // 2. Pooled keep-alive client against Origin A & Origin B
    var cfg = AsyncHttpClientConfig.default()
    cfg.allow_private_ips = true
    cfg.max_conns_per_host = 2usize
    cfg.max_retries = 3usize
    cfg.retry_base_ms = 10u64
    cfg.retry_max_ms = 40u64
    let cli = AsyncHttpClient.new(cfg)

    // 20 requests -> MUST reuse <= 2 TCP connections!
    var i: Int = 0
    while i < 20 {
      let r = cli.get(ref f, "http://127.0.0.1:{port_a}/ping/{i}") else panic("pool get")
      assert r.status == 200
      assert r.body_string() == "pong:/ping/{i}"
      i += 1
    }
    let st_pool = cli.stats()
    assert st_pool.connections_created <= 2
    assert st_pool.connections_reused >= 18
    // Confirm server-side accepted TCP socket count is ALSO <= 2!
    let r_acc = cli.get(ref f, "http://127.0.0.1:{port_a}/pool-accepts") else panic("pool accepts")
    let srv_accepts_20 = r_acc.body_string().parse_int() else panic("parse accepts")
    assert srv_accepts_20 <= 2

    // Server closing a connection (`Connection: close`) evicts cleanly and next request opens a fresh socket
    let r_cl = cli.get(ref f, "http://127.0.0.1:{port_a}/close-after") else panic("close-after")
    assert r_cl.status == 200 && r_cl.body_string() == "closing-now"
    let r_after = cli.get(ref f, "http://127.0.0.1:{port_a}/ping/99") else panic("after close")
    assert r_after.status == 200 && r_after.body_string() == "pong:/ping/99"

    // DeadlineScope propagation without explicit per-request timeout_ms
    let dl_err_code = test_deadline_scope_get(ref cli, ref f, "http://127.0.0.1:{port_a}/slow")
    assert dl_err_code == 110

    // Chunked transfer encoding
    let rc = cli.get(ref f, "http://127.0.0.1:{port_a}/chunked") else panic("chunked")
    assert rc.status == 200 && rc.body_string() == "chunk-one-chunk-two-done!"

    // Strict max_response_bytes cap
    let req_cap = AsyncHttpRequest.get("http://127.0.0.1:{port_a}/big").with_max_response_bytes(256usize)
    match cli.send(ref f, req_cap) {
      .err(e) { assert e.code == 27 }
      .ok(_) { assert false }
    }

    // Backoff retry on 503 for idempotent GET
    let rf = cli.get(ref f, "http://127.0.0.1:{port_a}/flaky") else panic("flaky retry")
    assert rf.status == 200 && rf.body_string() == "recovered-on-3"
    assert cli.stats().retries_performed >= 2

    // Non-idempotent POST must NOT retry on 503 by default
    let rp = cli.post(ref f, "http://127.0.0.1:{port_a}/flaky-post", b"payload") else panic("flaky post")
    assert rp.status == 503

    // Timeout enforcement on /slow
    let req_to = AsyncHttpRequest.get("http://127.0.0.1:{port_a}/slow").with_timeout_ms(80u64)
    match cli.send(ref f, req_to) {
      .err(e) { assert e.code == 110 }
      .ok(_) { assert false }
    }

    // CancelToken abort on /slow
    let csrc = CancelSource.new()
    let ctok = csrc.token()
    let trigger = f.spawn_unit(fn(tf: Fiber) async io -> Unit {
      let _ = tf.sleep_ms(40u64)
      csrc.cancel()
    }) else panic("spawn cancel")
    let req_can = AsyncHttpRequest.get("http://127.0.0.1:{port_a}/slow").with_cancel(ctok)
    match cli.send(ref f, req_can) {
      .err(e) { assert e.code == 125 }
      .ok(_) { assert false }
    }
    let _ = trigger.join(ref f)

    // Cross-origin redirect (Origin A -> Origin B) MUST strip Authorization & Cookie
    let req_cross = AsyncHttpRequest.get("http://127.0.0.1:{port_a}/redir-cross")
      .with_header("Authorization", "Bearer top-secret")
      .with_header("Cookie", "sid=secret-cookie")
      .with_header("X-Keep", "preserve-me")
    let r_cross = cli.send(ref f, req_cross) else panic("cross redir")
    assert r_cross.status == 200
    assert r_cross.body_string() == "auth=ABSENT|cookie=ABSENT|keep=preserve-me"

    // Same-origin redirect (Origin A -> Origin A) preserves Authorization & Cookie
    let req_same = AsyncHttpRequest.get("http://127.0.0.1:{port_a}/redir-same")
      .with_header("Authorization", "Bearer same-origin-ok")
      .with_header("X-Keep", "still-here")
    let r_same = cli.send(ref f, req_same) else panic("same redir")
    assert r_same.status == 200
    assert r_same.body_string() == "auth=Bearer same-origin-ok|cookie=ABSENT|keep=still-here"

    cli.close(ref f)

    // 3. Automatic HTTPS ALPN "h2" selection & multiplexing via AsyncHttpClient
    let tls_srv_cfg = TlsServerConfig.self_signed_ed25519("127.0.0.1") else panic("h2 cert")
    let tls_srv_cfg = tls_srv_cfg.with_alpn("h2").with_alpn("http/1.1")
    let leaf = tls_srv_cfg.leaf_cert_der()
    let h2_cancel = CancelSource.new()
    let h2_tok = h2_cancel.token()
    let h2_port = AtomicInt.new(0)
    let h2_srv_jh = f.spawn_unit(fn(sf: Fiber) async io -> Unit {
      let ln = FiberTlsListener.bind_ipv4(127u8, 0u8, 0u8, 1u8, 0u32, tls_srv_cfg) else panic("h2 bind")
      h2_port.store(to_int(ln.local_port()))
      let srv = H2Server.default()
      srv.serve_tls(ref sf, ref ln, h2_tok, fn(_hf: Fiber, req: H2Request) async io -> H2Response {
        H2Response.ok_text("h2:" + req.path)
      })
    }) else panic("spawn h2")
    while h2_port.load() == 0 { let _ = f.sleep_ms(1u64) }
    let hp = to_u32(h2_port.load())

    var ca_l: List[Bytes] = List.empty()
    (inout ca_l).push(leaf)
    var h2_cfg = AsyncHttpClientConfig.default()
    h2_cfg.allow_private_ips = true
    h2_cfg.tls_config = Option.some(TlsConfig(
      server_name: "127.0.0.1",
      verify: true,
      insecure_skip_verify: false,
      ca_certs_der: ca_l,
      enable_mlkem1024: false,
      enable_hybrid_mlkem1024: false,
      alpn_protocols: List.empty(),
      spki_pins: List.empty()
    ))
    let h2_cli = AsyncHttpClient.new(h2_cfg)
    var hi: Int = 0
    while hi < 5 {
      let hr = h2_cli.get(ref f, "https://127.0.0.1:{hp}/item/{hi}") else panic("h2 client get")
      assert hr.status == 200
      assert hr.version == HttpVersion.http2
      assert hr.body_string() == "h2:/item/{hi}"
      hi += 1
    }
    let h2_st = h2_cli.stats()
    assert h2_st.h2_connections_created == 1
    assert h2_st.h2_requests_multiplexed == 4
    h2_cli.close(ref f)
    h2_cancel.cancel()
    let _ = h2_srv_jh.join(ref f)

    println("CLIENT_E2E_OK conns_created={st_pool.connections_created} reused={st_pool.connections_reused} h2_mux={h2_st.h2_requests_multiplexed}")
    1
  }) else panic("block_on")
  assert ok == 1
}

fn run_cli() io -> Unit {
  let argv = args()
  assert argv.len() >= 3usize
  let pa = to_u32(argv[1usize].parse_int() else panic("port_a"))
  let pb = to_u32(argv[2usize].parse_int() else panic("port_b"))
  run_client_e2e(pa, pb)
}

fn main() io {
  run_cli()
  let live = heap_live_count()
  if live != 0u64 { println("LEAKED_ALLOCS={live}") }
  assert live == 0u64
}
'''


def suite_3_client_e2e(compiler: Path, tmp: Path) -> None:
    print("[Suite 3] Live loopback Pooled AsyncHttpClient E2E (pool reuse <=2, retries, cancel, SSRF, redirect stripping, H2 ALPN) ...")
    pkg = make_test_pkg(tmp, "client_e2e", CLIENT_E2E_SRC)
    bin_path = build_pkg(compiler, pkg, tmp / "client_e2e_bin")

    srv_b = CountingHttpServer(("127.0.0.1", 0), PoolTestHandler)
    srv_a = CountingHttpServer(("127.0.0.1", 0), PoolTestHandler)
    port_a = srv_a.server_address[1]
    port_b = srv_b.server_address[1]
    srv_a.other_port = port_b

    th_a = threading.Thread(target=srv_a.serve_forever, daemon=True)
    th_b = threading.Thread(target=srv_b.serve_forever, daemon=True)
    th_a.start()
    th_b.start()
    try:
        res = run_cmd([str(bin_path), str(port_a), str(port_b)], timeout=60)
        if res.returncode != 0 or "CLIENT_E2E_OK" not in res.stdout:
            raise RuntimeError(f"Suite 3 failed:\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}")
        # Verify non-idempotent POST hit server ONLY once (not retried)
        assert srv_a.flaky_post_hits == 1, f"expected POST hits=1, got {srv_a.flaky_post_hits}"
        assert srv_a.flaky_get_hits == 3, f"expected GET flaky hits=3, got {srv_a.flaky_get_hits}"
        # Verify Origin B received stripped headers
        assert len(srv_b.inspected_headers) == 1
        assert "authorization" not in srv_b.inspected_headers[0]
        assert "cookie" not in srv_b.inspected_headers[0]
        assert srv_b.inspected_headers[0].get("x-keep") == "preserve-me"
        print(f"  PASS Suite 3: {res.stdout.strip()} (srv_a_accepts={srv_a.accept_count}, flaky_post_hits=1, 0 leaks)")
    finally:
        srv_a.shutdown()
        srv_b.shutdown()
        srv_a.server_close()
        srv_b.server_close()


# =============================================================================
# Suite 4: Async UDP DNS Resolver against Local Python Mock UDP DNS Server
# =============================================================================

def dns_parse_question(pkt: bytes) -> tuple[int, str, int, int]:
    txid = struct.unpack_from("!H", pkt, 0)[0]
    off = 12
    labels = []
    while off < len(pkt):
        ln = pkt[off]
        off += 1
        if ln == 0:
            break
        labels.append(pkt[off:off + ln].decode("ascii"))
        off += ln
    qtype, qclass = struct.unpack_from("!HH", pkt, off)
    return txid, ".".join(labels).lower(), qtype, off + 4


def dns_encode_name(name: str) -> bytes:
    out = bytearray()
    for lbl in name.strip(".").split("."):
        b = lbl.encode("ascii")
        out.append(len(b))
        out.extend(b)
    out.append(0)
    return bytes(out)


def dns_build_reply(txid: int, qsection: bytes, answers: list[bytes], rcode: int = 0) -> bytes:
    flags = 0x8180 | (rcode & 0x0F)
    hdr = struct.pack("!HHHHHH", txid, flags, 1, len(answers), 0, 0)
    return hdr + qsection + b"".join(answers)


class MockUdpDnsServer:
    def __init__(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.settimeout(0.1)
        self.port = self.sock.getsockname()[1]
        self.stop_ev = threading.Event()
        self.query_counts: dict[str, int] = {}
        self.thread = threading.Thread(target=self._loop, daemon=True)

    def start(self):
        self.thread.start()

    def stop(self):
        self.stop_ev.set()
        self.thread.join(timeout=2.0)
        self.sock.close()

    def _loop(self):
        while not self.stop_ev.is_set():
            try:
                data, peer = self.sock.recvfrom(1500)
            except socket.timeout:
                continue
            except OSError:
                break
            if len(data) < 12:
                continue
            txid, qname, qtype, q_end = dns_parse_question(data)
            qsection = data[12:q_end]
            key = f"{qname}:{qtype}"
            self.query_counts[key] = self.query_counts.get(key, 0) + 1

            if qname == "app.local.test" and qtype == 1:
                # CNAME app.local.test -> real.local.test, then A real.local.test = 203.0.113.42 (TTL 60)
                cname_rdata = dns_encode_name("real.local.test")
                ans1 = b"\xc0\x0c" + struct.pack("!HHIH", 5, 1, 60, len(cname_rdata)) + cname_rdata
                # Offset of cname_rdata inside reply: 12 + len(qsection) + 12
                real_off = 12 + len(qsection) + 12
                ptr_real = struct.pack("!H", 0xC000 | real_off)
                ans2 = ptr_real + struct.pack("!HHIH", 1, 1, 60, 4) + bytes([203, 0, 113, 42])
                self.sock.sendto(dns_build_reply(txid, qsection, [ans1, ans2]), peer)
            elif qname == "v6.local.test" and qtype == 28:
                ip6 = socket.inet_pton(socket.AF_INET6, "2001:db8::cafe:1")
                ans = b"\xc0\x0c" + struct.pack("!HHIH", 28, 1, 60, 16) + ip6
                self.sock.sendto(dns_build_reply(txid, qsection, [ans]), peer)
            elif qname == "spoof.local.test" and qtype == 1:
                # Send spoofed wrong-TXID reply first, then genuine matching reply!
                bogus_ans = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + bytes([198, 51, 100, 99])
                self.sock.sendto(dns_build_reply(txid ^ 0x5555, qsection, [bogus_ans]), peer)
                time.sleep(0.005)
                real_ans = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + bytes([203, 0, 113, 7])
                self.sock.sendto(dns_build_reply(txid, qsection, [real_ans]), peer)
            elif qname == "loop.local.test" and qtype == 1:
                # Malicious self-referencing compression pointer in answer owner (points to itself!)
                ans_off = 12 + len(qsection)
                self_ptr = struct.pack("!H", 0xC000 | ans_off)
                malicious = self_ptr + struct.pack("!HHIH", 1, 1, 60, 4) + bytes([1, 2, 3, 4])
                self.sock.sendto(dns_build_reply(txid, qsection, [malicious]), peer)
            elif qname == "cached.local.test" and qtype == 1:
                ans = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 120, 4) + bytes([198, 51, 100, 55])
                self.sock.sendto(dns_build_reply(txid, qsection, [ans]), peer)
            elif qname == "retry.local.test" and qtype == 1:
                # Drop first UDP query silently, answer on second attempt to verify bounded retry!
                if self.query_counts[key] >= 2:
                    ans = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + bytes([203, 0, 113, 88])
                    self.sock.sendto(dns_build_reply(txid, qsection, [ans]), peer)
            else:
                self.sock.sendto(dns_build_reply(txid, qsection, [], rcode=3), peer)


DNS_E2E_SRC = r'''module dns_e2e.main

@forbid(unsafe)

use fibers (Fiber, Runtime)
use net_async (AsyncDnsConfig, AsyncDnsResolver)
use std.env (args)
use std.io (println)
use std.rt (heap_live_count, to_u16)

fn run_dns_e2e(port: U16) io -> Unit {
  let rt = Runtime.with_workers(4usize) else panic("runtime")
  let ok = rt.block_on(fn(f: Fiber) async io -> Int {
    var cfg = AsyncDnsConfig.with_server_ipv4(127u8, 0u8, 0u8, 1u8, port)
    cfg.timeout_ms = 200u64
    cfg.max_retries = 0usize
    let resolver = AsyncDnsResolver.new(cfg)

    // 1. Concurrent A (with CNAME compression) and AAAA queries
    let r1 = resolver
    let jh_a = f.spawn_int(fn(cf: Fiber) async io -> Int {
      let addrs = r1.resolve_a(ref cf, "app.local.test") else { return -1 }
      if addrs.len() != 1usize || addrs[0usize].to_string() != "203.0.113.42" { return -2 }
      1
    }) else panic("spawn a")
    let r2 = resolver
    let jh_aaaa = f.spawn_int(fn(cf: Fiber) async io -> Int {
      let addrs = r2.resolve_aaaa(ref cf, "v6.local.test") else { return -1 }
      if addrs.len() != 1usize || addrs[0usize].to_string() != "2001:db8::cafe:1" { return -2 }
      1
    }) else panic("spawn aaaa")
    assert (jh_a.join(ref f) else panic("join a")) == 1
    assert (jh_aaaa.join(ref f) else panic("join aaaa")) == 1

    // 2. Spoofed TXID packet discarded; genuine matching packet accepted
    let sp = resolver.resolve_a(ref f, "spoof.local.test") else panic("spoof test")
    assert sp.len() == 1usize && sp[0usize].to_string() == "203.0.113.7"
    assert resolver.stats().spoofed_dropped >= 1

    // 3. Compression pointer loop packet dropped safely without hanging
    let loop_res = resolver.resolve_a(ref f, "loop.local.test")
    assert loop_res.is_err()
    assert resolver.stats().malformed_dropped >= 1

    // 4. Bounded TTL cache hit: query cached.local.test twice -> 1 miss, 1 hit
    let c1 = resolver.resolve_a(ref f, "cached.local.test") else panic("cache 1")
    let c2 = resolver.resolve_a(ref f, "cached.local.test") else panic("cache 2")
    assert c1.len() == 1usize && c1[0usize].to_string() == "198.51.100.55"
    assert c2.len() == 1usize && c2[0usize].to_string() == "198.51.100.55"

    // 5. Bounded retry recovery when 1st UDP datagram is dropped
    var rcfg = AsyncDnsConfig.with_server_ipv4(127u8, 0u8, 0u8, 1u8, port)
    rcfg.timeout_ms = 60u64
    rcfg.max_retries = 2usize
    let retry_res = AsyncDnsResolver.new(rcfg)
    let rr = retry_res.resolve_a(ref f, "retry.local.test") else panic("dns retry")
    assert rr.len() == 1usize && rr[0usize].to_string() == "203.0.113.88"
    assert retry_res.stats().queries_sent == 2

    let st = resolver.stats()
    assert st.cache_hits == 1
    println("DNS_E2E_OK hits={st.cache_hits} spoofed_dropped={st.spoofed_dropped} malformed_dropped={st.malformed_dropped} retry_ok=1")
    1
  }) else panic("block_on")
  assert ok == 1
}

fn run_cli() io -> Unit {
  let argv = args()
  assert argv.len() >= 2usize
  let port = to_u16(argv[1usize].parse_int() else panic("port"))
  run_dns_e2e(port)
}

fn main() io {
  run_cli()
  let live = heap_live_count()
  if live != 0u64 { println("LEAKED_ALLOCS={live}") }
  assert live == 0u64
}
'''


def suite_4_dns_e2e(compiler: Path, tmp: Path) -> None:
    print("[Suite 4] Live loopback Async UDP DNS E2E (A + AAAA + CNAME, spoofed TXID, pointer loop, TTL cache, 0 leaks) ...")
    pkg = make_test_pkg(tmp, "dns_e2e", DNS_E2E_SRC)
    bin_path = build_pkg(compiler, pkg, tmp / "dns_e2e_bin")

    dns_srv = MockUdpDnsServer()
    dns_srv.start()
    try:
        res = run_cmd([str(bin_path), str(dns_srv.port)], timeout=30)
        if res.returncode != 0 or "DNS_E2E_OK" not in res.stdout:
            raise RuntimeError(f"Suite 4 failed:\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}")
        assert dns_srv.query_counts.get("cached.local.test:1", 0) == 1, (
            f"expected TTL cache hit (only 1 server query), got {dns_srv.query_counts}"
        )
        print(f"  PASS Suite 4: {res.stdout.strip()} (server_cached_queries=1, 0 leaks)")
    finally:
        dns_srv.stop()


# =============================================================================
# Suite 5: Typed Binary Multiplexed RPC + Real `sproto` Codecs + HTTP/2 RPC
# =============================================================================

PROTO_SCHEMA = r'''syntax = "proto3";
package echo.v1;

message EchoReq {
  int32 id = 1;
  string text = 2;
  int32 delay_ms = 3;
}

message EchoResp {
  int32 id = 1;
  string reply = 2;
}
'''

RPC_E2E_SRC = r'''module rpc_e2e.main

@forbid(unsafe)

use fibers (Fiber, FiberListener, FiberStream, JoinHandle, Runtime)
use net_async (
  FiberTlsListener, H2Client, H2Config, H2Request, H2Response, H2Server,
  RPC_MSG_GOAWAY, RPC_MSG_REQUEST,
  RpcClient, RpcConfig, RpcContext, RpcError, RpcServer, RpcStatus,
  rpc_call_h2_typed, rpc_call_typed, rpc_dispatch_h2, rpc_try_decode_frame
)
use rpc_e2e.pb (EchoReq, EchoResp)
use std.io (println)
use std.rt (heap_live_count, to_int, to_u8, to_u32, to_u64)
use std.thread (AtomicInt)
use std.tls (TlsConfig, TlsServerConfig)
use std.uring (CancelSource, DeadlineScope)

fn rpc_handler(f: Fiber, ctx: RpcContext, body: Bytes, server_saw_cancel: AtomicInt) async io fails RpcError -> Bytes {
  if ctx.method == "echo.v1.Echo/Say" {
    let req = match EchoReq.decode(body) {
      .ok(r) { r }
      .err(m) { fail RpcError.invalid_argument(m) }
    }
    if req.delay_ms > 0 {
      match f.sleep_ms(to_u64(req.delay_ms)) {
        .ok(_) {}
        .err(e) {
          if e.code == 125 {
            let _ = server_saw_cancel.fetch_add(1)
            fail RpcError.cancelled("server observed wire CANCEL")
          }
          fail RpcError.deadline_exceeded("server deadline exceeded")
        }
      }
    }
    let resp = EchoResp(id: req.id, reply: "echo:" + req.text)
    return resp.encode()
  }
  fail RpcError.new(RpcStatus.not_found, "unknown method: " + ctx.method)
}

fn run_rpc_e2e() io -> Unit {
  let rt = Runtime.with_workers(4usize) else panic("runtime")
  let tls_srv_cfg = TlsServerConfig.self_signed_ed25519("localhost") else panic("rpc cert")
  let tls_srv_cfg = tls_srv_cfg.with_alpn("h2")
  let leaf = tls_srv_cfg.leaf_cert_der()

  let ok = rt.block_on(fn(f: Fiber) async io -> Int {
    // 1. Binary RPC over TLS 1.3 (32 concurrent multiplexed sproto calls, out-of-order, deadline, cancel)
    let cancel_src = CancelSource.new()
    let srv_tok = cancel_src.token()
    let tls_port = AtomicInt.new(0)
    let server_saw_cancel = AtomicInt.new(0)
    let scfg = tls_srv_cfg
    let srv_jh = f.spawn_unit(fn(sf: Fiber) async io -> Unit {
      let ln = FiberTlsListener.bind_ipv4(127u8, 0u8, 0u8, 1u8, 0u32, scfg) else panic("rpc tls bind")
      tls_port.store(to_int(ln.local_port()))
      let srv = RpcServer.new(RpcConfig.with_max_frame_size(4096usize))
      srv.serve_tls(ref sf, ref ln, srv_tok, fn(hf: Fiber, ctx: RpcContext, body: Bytes) async io fails RpcError -> Bytes {
        rpc_handler(hf, ctx, body, server_saw_cancel)?
      })
    }) else panic("spawn rpc tls srv")

    while tls_port.load() == 0 { let _ = f.sleep_ms(1u64) }
    let tport = to_u32(tls_port.load())

    var ca_l: List[Bytes] = List.empty()
    (inout ca_l).push(leaf)
    let c_tls = TlsConfig(
      server_name: "localhost",
      verify: true,
      insecure_skip_verify: false,
      ca_certs_der: ca_l,
      enable_mlkem1024: false,
      enable_hybrid_mlkem1024: false,
      alpn_protocols: List.empty(),
      spki_pins: List.empty()
    )
    let cli = RpcClient.connect_tls(ref f, 127u8, 0u8, 0u8, 1u8, tport, c_tls, RpcConfig.with_max_frame_size(4096usize)) else panic("rpc connect")

    // 32 concurrent multiplexed typed sproto calls with out-of-order completion!
    let fast_before_slow = AtomicInt.new(0)
    let slow_finished = AtomicInt.new(0)
    var jhs: List[JoinHandle[Int]] = List.with_capacity(32usize)
    var i: Int = 0
    while i < 32 {
      let id = i
      let is_slow = (i & 1) == 1
      let c_ref = cli
      let jh = f.spawn_int(fn(cf: Fiber) async io -> Int {
        let req = EchoReq(id: id, text: "msg-{id}", delay_ms: if is_slow { 35 } else { 0 })
        let resp = rpc_call_typed.[EchoReq, EchoResp](
          ref c_ref,
          ref cf,
          "echo.v1.Echo/Say",
          req,
          fn(r: EchoReq) -> Bytes { r.encode() },
          fn(b: Bytes) fails String -> EchoResp { EchoResp.decode(b)? },
          2000u64
        ) else { return -1 }
        if resp.id != id || resp.reply != "echo:msg-{id}" { return -2 }
        if is_slow {
          let _ = slow_finished.fetch_add(1)
        } else {
          if slow_finished.load() == 0 { let _ = fast_before_slow.fetch_add(1) }
        }
        1
      }) else panic("spawn rpc call")
      (inout jhs).push(jh)
      i += 1
    }
    var j: USize = 0usize
    while j < jhs.len() {
      assert (jhs[j].join(ref f) else panic("join rpc")) == 1
      j += 1usize
    }
    assert fast_before_slow.load() > 0

    // Structured status codes: NOT_FOUND and INVALID_ARGUMENT
    match cli.call(ref f, "unknown.Svc/Missing", Bytes.empty(), 1000u64) {
      .err(re) { assert re.status == RpcStatus.not_found }
      .ok(_) { assert false }
    }
    // Truncated varint bytes trigger protobuf decode error -> INVALID_ARGUMENT
    match cli.call(ref f, "echo.v1.Echo/Say", b"\x08\xff\xff", 1000u64) {
      .err(re) { assert re.status == RpcStatus.invalid_argument }
      .ok(_) { assert false }
    }

    // Per-call deadline exceeded (handler sleeps 500ms, call timeout = 60ms)
    let slow_req = EchoReq(id: 99, text: "slow", delay_ms: 500)
    match rpc_call_typed.[EchoReq, EchoResp](
      ref cli,
      ref f,
      "echo.v1.Echo/Say",
      slow_req,
      fn(r: EchoReq) -> Bytes { r.encode() },
      fn(b: Bytes) fails String -> EchoResp { EchoResp.decode(b)? },
      60u64
    ) {
      .err(re) { assert re.status == RpcStatus.deadline_exceeded }
      .ok(_) { assert false }
    }

    // Explicit CancelToken cancellation + wire CANCEL propagation to server handler
    let call_cancel = CancelSource.new()
    let call_tok = call_cancel.token()
    let trig = f.spawn_unit(fn(tf: Fiber) async io -> Unit {
      let _ = tf.sleep_ms(30u64)
      call_cancel.cancel()
    }) else panic("spawn cancel trig")
    let f_cancel = f.with_cancel(call_tok)
    let cancel_req = EchoReq(id: 100, text: "abort-me", delay_ms: 2000)
    match rpc_call_typed.[EchoReq, EchoResp](
      ref cli,
      ref f_cancel,
      "echo.v1.Echo/Say",
      cancel_req,
      fn(r: EchoReq) -> Bytes { r.encode() },
      fn(b: Bytes) fails String -> EchoResp { EchoResp.decode(b)? },
      5000u64
    ) {
      .err(re) { assert re.status == RpcStatus.cancelled }
      .ok(_) { assert false }
    }
    let _ = trig.join(ref f)
    // Give server driver a brief moment to process CANCEL and wake handler
    var wait_c: Int = 0
    while server_saw_cancel.load() == 0 && wait_c < 50 {
      let _ = f.sleep_ms(5u64)
      wait_c += 1
    }
    assert server_saw_cancel.load() >= 1

    cli.close(ref f)
    cancel_src.cancel()
    let _ = srv_jh.join(ref f)

    // 2. Oversized-frame rejection on TCP RpcServer (header claims 100 MiB > max_frame_size 2048)
    let tcp_cancel = CancelSource.new()
    let tcp_tok = tcp_cancel.token()
    let tcp_port = AtomicInt.new(0)
    let tcp_srv_jh = f.spawn_unit(fn(sf: Fiber) async io -> Unit {
      let ln = FiberListener.bind_ipv4(127u8, 0u8, 0u8, 1u8, 0u32) else panic("rpc tcp bind")
      tcp_port.store(to_int(ln.local_port()))
      let srv = RpcServer.new(RpcConfig.with_max_frame_size(2048usize))
      srv.serve_tcp(ref sf, ref ln, tcp_tok, fn(hf: Fiber, ctx: RpcContext, body: Bytes) async io fails RpcError -> Bytes {
        rpc_handler(hf, ctx, body, server_saw_cancel)?
      })
    }) else panic("spawn tcp rpc srv")
    while tcp_port.load() == 0 { let _ = f.sleep_ms(1u64) }
    let rport = to_u32(tcp_port.load())

    var raw = FiberStream.connect_ipv4(ref f, 127u8, 0u8, 0u8, 1u8, rport) else panic("raw connect")
    // 16-byte header claiming payload_len = 104857600 (100 MiB)
    var evil_hdr = Bytes.with_capacity(16usize)
    (inout evil_hdr).push(0x06u8)
    (inout evil_hdr).push(0x40u8)
    (inout evil_hdr).push(0x00u8)
    (inout evil_hdr).push(0x00u8)
    (inout evil_hdr).push(RPC_MSG_REQUEST)
    (inout evil_hdr).push(0u8)
    (inout evil_hdr).push(0u8)
    (inout evil_hdr).push(0u8)
    (inout evil_hdr).push(0u8)
    (inout evil_hdr).push(0u8)
    (inout evil_hdr).push(0u8)
    (inout evil_hdr).push(1u8)
    (inout evil_hdr).push(0u8)
    (inout evil_hdr).push(0u8)
    (inout evil_hdr).push(0u8)
    (inout evil_hdr).push(0u8)
    let _ = raw.write_all(ref f, ref evil_hdr, 0usize, evil_hdr.len())
    var rbuf = Bytes.filled(256usize, 0u8)
    let rn = raw.read(ref f, inout rbuf, 0usize, rbuf.len()) else panic("read goaway")
    (inout rbuf).truncate(rn)
    var rpos: USize = 0usize
    let ga = match rpc_try_decode_frame(ref rbuf, inout rpos, 4096usize) {
      .ok(opt) { opt else panic("expected goaway frame") }
      .err(_) { panic("failed to decode server goaway") }
    }
    assert ga.msg_type == RPC_MSG_GOAWAY
    assert ga.status == RpcStatus.resource_exhausted
    (inout raw).close()

    tcp_cancel.cancel()
    let _ = tcp_srv_jh.join(ref f)

    // 3. Typed sproto RPC over HTTP/2 (`rpc_call_h2_typed` + `rpc_dispatch_h2`)
    let h2_cancel = CancelSource.new()
    let h2_tok = h2_cancel.token()
    let h2_port = AtomicInt.new(0)
    let h2_jh = f.spawn_unit(fn(sf: Fiber) async io -> Unit {
      let ln = FiberListener.bind_ipv4(127u8, 0u8, 0u8, 1u8, 0u32) else panic("rpc h2 bind")
      h2_port.store(to_int(ln.local_port()))
      let srv = H2Server.default()
      srv.serve_tcp(ref sf, ref ln, h2_tok, fn(hf: Fiber, req: H2Request) async io -> H2Response {
        rpc_dispatch_h2(ref hf, req, 65536usize, fn(cf: Fiber, ctx: RpcContext, body: Bytes) async io fails RpcError -> Bytes {
          rpc_handler(cf, ctx, body, server_saw_cancel)?
        })
      })
    }) else panic("spawn rpc h2 srv")
    while h2_port.load() == 0 { let _ = f.sleep_ms(1u64) }
    let hp = to_u32(h2_port.load())

    let h2_cli = H2Client.connect_tcp(ref f, 127u8, 0u8, 0u8, 1u8, hp, H2Config.default()) else panic("h2 rpc cli")
    let h2_req = EchoReq(id: 777, text: "over-h2-sproto", delay_ms: 0)
    let h2_resp = rpc_call_h2_typed.[EchoReq, EchoResp](
      ref h2_cli,
      ref f,
      "localhost",
      "echo.v1.Echo/Say",
      h2_req,
      fn(r: EchoReq) -> Bytes { r.encode() },
      fn(b: Bytes) fails String -> EchoResp { EchoResp.decode(b)? },
      2000u64,
      65536usize
    ) else panic("h2 typed rpc")
    assert h2_resp.id == 777 && h2_resp.reply == "echo:over-h2-sproto"
    h2_cli.close(ref f)
    h2_cancel.cancel()
    let _ = h2_jh.join(ref f)

    println("RPC_E2E_OK mux_calls=32 fast_first={fast_before_slow.load()} srv_cancel={server_saw_cancel.load()} oversized=rejected h2_sproto=ok")
    1
  }) else panic("block_on")
  assert ok == 1
}

fn main() io {
  run_rpc_e2e()
  let live = heap_live_count()
  if live != 0u64 { println("LEAKED_ALLOCS={live}") }
  assert live == 0u64
}
'''


def suite_5_rpc_e2e(compiler: Path, tmp: Path) -> None:
    print("[Suite 5] Live loopback Typed Binary RPC + real `sproto` Protobuf + HTTP/2 RPC E2E (32 mux calls, deadline, cancel, oversized, 0 leaks) ...")
    # Build sproto to generate real Protobuf v3 Sweat codecs!
    sproto_bin = tmp / "sproto_bin"
    r_sp = run_cmd([str(compiler), "build", str(ROOT / "apps/sproto"), "--no-cache", "--human", "-o", str(sproto_bin)], timeout=180)
    if r_sp.returncode != 0:
        raise RuntimeError(f"failed to build sproto:\n{r_sp.stdout}\n{r_sp.stderr}")

    proto_file = tmp / "echo.proto"
    proto_file.write_text(PROTO_SCHEMA)
    pb_out = tmp / "pb.swt"
    r_gen = run_cmd([str(sproto_bin), "--module", "rpc_e2e.pb", "-o", str(pb_out), str(proto_file)], timeout=30)
    if r_gen.returncode != 0:
        raise RuntimeError(f"sproto codegen failed:\n{r_gen.stdout}\n{r_gen.stderr}")

    pkg = make_test_pkg(tmp, "rpc_e2e", RPC_E2E_SRC, extra_files={"pb.swt": pb_out.read_text()})
    bin_path = build_pkg(compiler, pkg, tmp / "rpc_e2e_bin")
    check_elf_zero_libc(bin_path)
    res = run_cmd([str(bin_path)], timeout=60)
    if res.returncode != 0 or "RPC_E2E_OK" not in res.stdout:
        raise RuntimeError(f"Suite 5 failed:\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}")
    print(f"  PASS Suite 5: {res.stdout.strip()} (0 PT_INTERP, 0 RWX, 0 leaks)")


# =============================================================================
# Suite 6: Adversarial Protocol, Security & Lifecycle Regression Suite (All 18 Fixes)
# =============================================================================

class RawAdversarialHttp1Server:
    """Raw-socket HTTP/1.1 test server capable of sending chunked trailers,
    trailing smuggled bytes past Content-Length, 100 Continue interim responses,
    3xx bodies, and cross-origin redirect inspection."""

    def __init__(self, other_port: int = 0):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(32)
        self.sock.settimeout(0.1)
        self.port = self.sock.getsockname()[1]
        self.other_port = other_port
        self.stop_ev = threading.Event()
        self.thread = threading.Thread(target=self._accept_loop, daemon=True)

    def start(self):
        self.thread.start()

    def stop(self):
        self.stop_ev.set()
        self.thread.join(timeout=2.0)
        self.sock.close()

    def _accept_loop(self):
        while not self.stop_ev.is_set():
            try:
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            t = threading.Thread(target=self._handle_conn, args=(conn,), daemon=True)
            t.start()

    def _recv_req(self, conn: socket.socket, buf: bytearray):
        while b"\r\n\r\n" not in buf:
            chunk = conn.recv(4096)
            if not chunk:
                return None
            buf.extend(chunk)
        idx = buf.index(b"\r\n\r\n")
        head = bytes(buf[:idx]).decode("latin1")
        del buf[:idx + 4]
        lines = head.split("\r\n")
        parts = lines[0].split(" ")
        method = parts[0]
        path = parts[1] if len(parts) > 1 else "/"
        hdrs: dict[str, str] = {}
        for ln in lines[1:]:
            if ":" in ln:
                k, v = ln.split(":", 1)
                hdrs[k.strip().lower()] = v.strip()
        cl = int(hdrs.get("content-length", "0"))
        while len(buf) < cl:
            chunk = conn.recv(4096)
            if not chunk:
                break
            buf.extend(chunk)
        body = bytes(buf[:cl])
        del buf[:cl]
        return method, path, hdrs, body

    def _handle_conn(self, conn: socket.socket):
        conn.settimeout(2.0)
        buf = bytearray()
        try:
            while not self.stop_ev.is_set():
                req = self._recv_req(conn, buf)
                if req is None:
                    break
                method, path, hdrs, _ = req
                if path == "/chunked-trailer":
                    # Chunk body itself contains \r\n\r\n, followed by real trailer header!
                    chunk_body = b"before\r\n\r\nafter"
                    resp = (
                        b"HTTP/1.1 200 OK\r\n"
                        b"Transfer-Encoding: chunked\r\n"
                        b"Connection: keep-alive\r\n\r\n"
                        + f"{len(chunk_body):x}\r\n".encode()
                        + chunk_body
                        + b"\r\n0\r\nX-Trailer: trailing-val\r\n\r\n"
                    )
                    conn.sendall(resp)
                elif path == "/cl-extra":
                    # Content-Length: 5 followed immediately by smuggled trailing bytes on the wire!
                    resp = (
                        b"HTTP/1.1 200 OK\r\n"
                        b"Content-Length: 5\r\n"
                        b"Connection: keep-alive\r\n\r\n"
                        b"helloEXTRA_SMUGGLED_GARBAGE\r\n\r\n"
                    )
                    conn.sendall(resp)
                elif path == "/interim-100":
                    resp = (
                        b"HTTP/1.1 100 Continue\r\n\r\n"
                        b"HTTP/1.1 200 OK\r\n"
                        b"Content-Length: 13\r\n"
                        b"Connection: keep-alive\r\n\r\n"
                        b"real-200-body"
                    )
                    conn.sendall(resp)
                elif path == "/clean":
                    body = b"clean-ok"
                    conn.sendall(
                        f"HTTP/1.1 200 OK\r\nContent-Length: {len(body)}\r\nConnection: keep-alive\r\n\r\n".encode()
                        + body
                    )
                elif path == "/redir-with-body":
                    noise = b"REDIRECT_NOISE"
                    conn.sendall(
                        f"HTTP/1.1 302 Found\r\nLocation: /final-stream\r\nContent-Length: {len(noise)}\r\nConnection: keep-alive\r\n\r\n".encode()
                        + noise
                    )
                elif path == "/final-stream":
                    body = b"FINAL_STREAM_OK"
                    conn.sendall(
                        f"HTTP/1.1 200 OK\r\nContent-Length: {len(body)}\r\nConnection: keep-alive\r\n\r\n".encode()
                        + body
                    )
                elif path == "/redir-file":
                    conn.sendall(
                        b"HTTP/1.1 302 Found\r\nLocation: file:///etc/passwd\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n"
                    )
                elif path == "/redir-post-cross":
                    loc = f"http://127.0.0.1:{self.other_port}/inspect-all"
                    conn.sendall(
                        f"HTTP/1.1 302 Found\r\nLocation: {loc}\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n".encode()
                    )
                elif path == "/inspect-all":
                    h_val = hdrs.get("host", "ABSENT")
                    k_val = hdrs.get("x-api-key", "ABSENT")
                    cl_val = hdrs.get("content-length", "ABSENT")
                    body = f"m={method}|host={h_val}|apikey={k_val}|cl={cl_val}".encode()
                    conn.sendall(
                        f"HTTP/1.1 200 OK\r\nContent-Length: {len(body)}\r\nConnection: keep-alive\r\n\r\n".encode()
                        + body
                    )
                else:
                    body = f"path={path}".encode()
                    conn.sendall(
                        f"HTTP/1.1 200 OK\r\nContent-Length: {len(body)}\r\nConnection: keep-alive\r\n\r\n".encode()
                        + body
                    )
        except OSError:
            pass
        finally:
            conn.close()


def h2_py_frame(ftype: int, flags: int, sid: int, payload: bytes) -> bytes:
    n = len(payload)
    hdr = bytes([(n >> 16) & 0xFF, (n >> 8) & 0xFF, n & 0xFF, ftype, flags]) + struct.pack("!I", sid & 0x7FFFFFFF)
    return hdr + payload


class EvilH2Server:
    """Raw TCP HTTP/2 server that serves 3 adversarial behaviors on sequential connections:
    conn 0: sends DATA+END_STREAM before HEADERS
    conn 1: sends unsolicited PUSH_PROMISE
    conn 2: sends HEADERS with content-length: 50 + 5-byte DATA + END_STREAM
    """

    def __init__(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.sock.settimeout(0.1)
        self.port = self.sock.getsockname()[1]
        self.stop_ev = threading.Event()
        self.conn_idx = 0
        self.thread = threading.Thread(target=self._loop, daemon=True)

    def start(self):
        self.thread.start()

    def stop(self):
        self.stop_ev.set()
        self.thread.join(timeout=2.0)
        self.sock.close()

    def _loop(self):
        while not self.stop_ev.is_set():
            try:
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            mode = self.conn_idx
            self.conn_idx += 1
            t = threading.Thread(target=self._serve, args=(conn, mode), daemon=True)
            t.start()

    def _serve(self, conn: socket.socket, mode: int):
        conn.settimeout(2.0)
        try:
            # Read 24-byte preface + client SETTINGS + HEADERS
            data = b""
            while len(data) < 24:
                c = conn.recv(4096)
                if not c:
                    return
                data += c
            # Send empty server SETTINGS
            conn.sendall(h2_py_frame(0x04, 0x00, 0, b""))
            # Wait briefly for client HEADERS frame to arrive
            time.sleep(0.02)
            try:
                conn.recv(4096)
            except socket.timeout:
                pass
            if mode == 0:
                # DATA + END_STREAM before any HEADERS on stream 1!
                conn.sendall(h2_py_frame(0x00, 0x01, 1, b"evil-no-headers"))
            elif mode == 1:
                # Unsolicited PUSH_PROMISE on stream 1 promising stream 2!
                conn.sendall(h2_py_frame(0x05, 0x04, 1, struct.pack("!I", 2) + b"\x82"))
            else:
                # Response HEADERS with :status 200 (0x88) + content-length: 50, then 5-byte DATA!
                # Literal header without indexing, static index 28 ("content-length"): 0x0f 0x0d 0x02 '5' '0'
                hblock = b"\x88\x0f\x0d\x0250"
                conn.sendall(h2_py_frame(0x01, 0x04, 1, hblock))
                conn.sendall(h2_py_frame(0x00, 0x01, 1, b"short"))
            time.sleep(0.1)
        except OSError:
            pass
        finally:
            conn.close()


class AdversarialUdpDnsServer:
    def __init__(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.settimeout(0.1)
        self.port = self.sock.getsockname()[1]
        self.stop_ev = threading.Event()
        self.query_counts: dict[str, int] = {}
        self.thread = threading.Thread(target=self._loop, daemon=True)

    def start(self):
        self.thread.start()

    def stop(self):
        self.stop_ev.set()
        self.thread.join(timeout=2.0)
        self.sock.close()

    def _loop(self):
        while not self.stop_ev.is_set():
            try:
                data, peer = self.sock.recvfrom(1500)
            except socket.timeout:
                continue
            except OSError:
                break
            if len(data) < 12:
                continue
            txid, qname, qtype, q_end = dns_parse_question(data)
            qsection = data[12:q_end]
            key = f"{qname}:{qtype}"
            self.query_counts[key] = self.query_counts.get(key, 0) + 1

            if qname == "cname0.local.test" and qtype == 1:
                # CNAME with TTL=0 -> real0.local.test, A with TTL=60
                cname_rdata = dns_encode_name("real0.local.test")
                ans1 = b"\xc0\x0c" + struct.pack("!HHIH", 5, 1, 0, len(cname_rdata)) + cname_rdata
                real_off = 12 + len(qsection) + 12
                ptr_real = struct.pack("!H", 0xC000 | real_off)
                ans2 = ptr_real + struct.pack("!HHIH", 1, 1, 60, 4) + bytes([203, 0, 113, 10])
                self.sock.sendto(dns_build_reply(txid, qsection, [ans1, ans2]), peer)
            elif qname == "tc.local.test" and qtype == 1:
                # TC=1 truncated response
                hdr = struct.pack("!HHHHHH", txid, 0x8380, 1, 1, 0, 0)
                ans = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + bytes([203, 0, 113, 11])
                self.sock.sendto(hdr + qsection + ans, peer)
            elif qname == "msbttl.local.test" and qtype == 1:
                # RFC 2181 MSB-set TTL (0x8000003c) -> must be treated as TTL=0 (uncached)
                ans = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 0x8000003C, 4) + bytes([203, 0, 113, 12])
                self.sock.sendto(dns_build_reply(txid, qsection, [ans]), peer)
            elif qname == "flood.local.test" and qtype == 1:
                # Blast 120 wrong-TXID spoofed packets rapidly!
                bogus_ans = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + bytes([198, 51, 100, 1])
                pkt = dns_build_reply(txid ^ 0x1234, qsection, [bogus_ans])
                for _ in range(120):
                    try:
                        self.sock.sendto(pkt, peer)
                    except OSError:
                        break
            elif qname == "cap1.local.test" and qtype == 1:
                ans = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + bytes([203, 0, 113, 21])
                self.sock.sendto(dns_build_reply(txid, qsection, [ans]), peer)
            elif qname == "cap2.local.test" and qtype == 1:
                ans = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + bytes([203, 0, 113, 22])
                self.sock.sendto(dns_build_reply(txid, qsection, [ans]), peer)
            elif qname == "cap3.local.test" and qtype == 28:
                ip6 = socket.inet_pton(socket.AF_INET6, "2001:db8::23")
                ans = b"\xc0\x0c" + struct.pack("!HHIH", 28, 1, 60, 16) + ip6
                self.sock.sendto(dns_build_reply(txid, qsection, [ans]), peer)
            else:
                self.sock.sendto(dns_build_reply(txid, qsection, [], rcode=3), peer)


ADV_E2E_SRC = r'''module adv_e2e.main

@forbid(unsafe)

use fibers (Fiber, FiberListener, FiberStream, Runtime)
use net_async (
  AsyncDnsConfig, AsyncDnsResolver,
  AsyncHttpClient, AsyncHttpClientConfig, AsyncHttpRequest,
  FiberTlsListener, FiberTlsStream,
  H2Client, H2Config, H2Header, H2Request, H2Response, H2Server,
  H2_ERR_PROTOCOL_ERROR, H2_ERR_REFUSED_STREAM,
  H2_FLAG_END_HEADERS, H2_FLAG_END_STREAM,
  H2_FRAME_DATA, H2_FRAME_GOAWAY, H2_FRAME_HEADERS, H2_FRAME_PING,
  H2_FRAME_PUSH_PROMISE, H2_FRAME_RST_STREAM, H2_FRAME_WINDOW_UPDATE, H2_PREFACE_STR,
  HpackEncoder,
  RPC_MSG_CANCEL, RPC_MSG_GOAWAY, RPC_MSG_REQUEST, RPC_MSG_RESPONSE,
  RpcClient, RpcConfig, RpcContext, RpcError, RpcServer, RpcStatus,
  h2_encode_frame, h2_encode_ping, h2_encode_settings, h2_encode_window_update, h2_try_decode_frame,
  rpc_call_h2, rpc_dispatch_h2, rpc_encode_frame, rpc_encode_request_payload, rpc_try_decode_frame,
  spki_sha256_from_cert_der
)
use std.env (args)
use std.io (println)
use std.pqc (ct_eq)
use std.rt (heap_live_count, to_int, to_u8, to_u16, to_u32, to_usize)
use std.thread (AtomicInt, SyncMutex)
use std.time (monotonic_ms)
use std.tls (TlsConfig, TlsServerConfig)
use std.uring (CancelSource, DeadlineScope)

fn read_first_error_code(ref f: Fiber, ref tcp: FiberStream) async io -> (U8, U32) {
  var buf = Bytes.empty()
  var pos: USize = 0usize
  var tmp = Bytes.filled(4096usize, 0u8)
  var tries: USize = 0usize
  while tries < 32usize {
    let n = tcp.read(ref f, inout tmp, 0usize, tmp.len()) else { break }
    if n == 0usize { break }
    (inout buf).extend(tmp.copy_range(0usize, n))
    loop {
      match h2_try_decode_frame(ref buf, inout pos, 65536u32) {
        .ok(opt) {
          match opt {
            .some(fr) {
              if fr.frame_type == H2_FRAME_GOAWAY && fr.payload.len() >= 8usize {
                let ec = (to_u32(fr.payload[4]) << 24u32)
                  | (to_u32(fr.payload[5]) << 16u32)
                  | (to_u32(fr.payload[6]) << 8u32)
                  | to_u32(fr.payload[7])
                return (H2_FRAME_GOAWAY, ec)
              }
              if fr.frame_type == H2_FRAME_RST_STREAM && fr.payload.len() == 4usize {
                let ec = (to_u32(fr.payload[0]) << 24u32)
                  | (to_u32(fr.payload[1]) << 16u32)
                  | (to_u32(fr.payload[2]) << 8u32)
                  | to_u32(fr.payload[3])
                return (H2_FRAME_RST_STREAM, ec)
              }
            }
            .none { break }
          }
        }
        .err(_) { return (255u8, 999u32) }
      }
    }
    tries += 1usize
  }
  (255u8, 999u32)
}

fn send_h2_attack(ref f: Fiber, port: U32, send_init_settings: Bool, frames: Bytes) async io -> (U8, U32) {
  var tcp = FiberStream.connect_ipv4(ref f, 127u8, 0u8, 0u8, 1u8, port) else panic("adv h2 connect")
  let pref = H2_PREFACE_STR.as_bytes()
  var wire = pref.copy_range(0usize, pref.len())
  if send_init_settings {
    let empty_set: List[(U32, U32)] = List.empty()
    (inout wire).extend(h2_encode_settings(ref empty_set))
  }
  (inout wire).extend(frames)
  let _ = tcp.write_all(ref f, ref wire, 0usize, wire.len())
  let res = read_first_error_code(ref f, ref tcp)
  (inout tcp).close()
  res
}

fn test_expired_deadline_client(ref cli: AsyncHttpClient, ref f: Fiber, url: String) async io -> Int {
  let _dl = DeadlineScope.with_timeout_ms(15u64)
  let _ = f.sleep_ms(30u64)
  match cli.get(ref f, url) {
    .err(e) { e.code }
    .ok(_) { 0 }
  }
}

fn test_expired_deadline_rpc(ref cli: RpcClient, ref f: Fiber) async io -> RpcStatus {
  let _dl = DeadlineScope.with_timeout_ms(15u64)
  let _ = f.sleep_ms(30u64)
  match cli.call(ref f, "adv/Fast", Bytes.empty(), 2000u64) {
    .err(re) { re.status }
    .ok(_) { RpcStatus.ok }
  }
}

fn run_adv_e2e(http_a: U32, evil_h2: U32, dns_port: U16) io -> Unit {
  let rt = Runtime.with_workers(4usize) else panic("runtime")
  let ok = rt.block_on(fn(f: Fiber) async io -> Int {
    // =========================================================================
    // A. TLS 1.3 Regressions (#1 truncation, #2 empty server_name, #3 SPKI+CA, #4 poison)
    // =========================================================================
    let tls_srv_cfg = TlsServerConfig.self_signed_ed25519("localhost") else panic("adv tls cert")
    let leaf_der = tls_srv_cfg.leaf_cert_der()
    let pin = spki_sha256_from_cert_der(ref leaf_der) else panic("spki")

    // #1 + #4: Server sends encrypted bytes then drops TCP without close_notify!
    let t_port = AtomicInt.new(0)
    let trunc_srv = f.spawn_unit(fn(sf: Fiber) async io -> Unit {
      let ln = FiberTlsListener.bind_ipv4(127u8, 0u8, 0u8, 1u8, 0u32, tls_srv_cfg) else panic("t bind")
      t_port.store(to_int(ln.local_port()))
      var s = ln.accept(ref sf) else { return }
      let msg = b"partial-before-trunc"
      let _ = (inout s).write_bytes(ref sf, ref msg)
      // Deliberately return without calling close()/shutdown() -> TCP FIN with NO close_notify!
    }) else panic("spawn trunc srv")
    while t_port.load() == 0 { let _ = f.sleep_ms(1u64) }
    var ca_l: List[Bytes] = List.empty()
    (inout ca_l).push(leaf_der)
    let tls_cli_cfg = TlsConfig(
      server_name: "localhost",
      verify: true,
      insecure_skip_verify: false,
      ca_certs_der: ca_l,
      enable_mlkem1024: false,
      enable_hybrid_mlkem1024: false,
      alpn_protocols: List.empty(),
      spki_pins: List.empty()
    )
    var tcli = FiberTlsStream.connect_ipv4(ref f, 127u8, 0u8, 0u8, 1u8, to_u32(t_port.load()), tls_cli_cfg) else panic("t cli")
    let first_chunk = (inout tcli).read_chunk(ref f, 64usize) else panic("read first")
    assert ct_eq(first_chunk, b"partial-before-trunc")
    // Next read MUST fail with code 104 (truncation without close_notify), NOT clean 0usize EOF!
    match (inout tcli).read_chunk(ref f, 64usize) {
      .err(e) { assert e.code == 104 }
      .ok(_) { assert false }
    }
    // Stream MUST now be poisoned: further reads and writes MUST fail!
    assert (inout tcli).read_chunk(ref f, 64usize).is_err()
    let probe = b"after-poison"
    assert (inout tcli).write_bytes(ref f, ref probe).is_err()
    (inout tcli).close(ref f)
    let _ = trunc_srv.join(ref f)

    // #2 & #3: Empty server_name rejected; combined SPKI pin + CA enforces hostname!
    let v_port = AtomicInt.new(0)
    let v_cancel = CancelSource.new()
    let v_tok = v_cancel.token()
    let v_srv = f.spawn_unit(fn(sf: Fiber) async io -> Unit {
      let ln = FiberTlsListener.bind_ipv4(127u8, 0u8, 0u8, 1u8, 0u32, tls_srv_cfg) else panic("v bind")
      v_port.store(to_int(ln.local_port()))
      let scoped = sf.with_cancel(v_tok)
      let sc = tls_srv_cfg
      loop {
        match ln.accept_tcp(ref scoped) {
          .ok(raw_tcp) {
            match FiberTlsStream.accept_stream(raw_tcp, ref scoped, ref sc) {
              .ok(s_in) {
                var s = s_in
                (inout s).close(ref sf)
              }
              .err(_) {}
            }
          }
          .err(_) { break }
        }
      }
    }) else panic("spawn v srv")
    while v_port.load() == 0 { let _ = f.sleep_ms(1u64) }
    let vp = to_u32(v_port.load())

    let empty_sni_cfg = TlsConfig(
      server_name: "",
      verify: true,
      insecure_skip_verify: false,
      ca_certs_der: ca_l,
      enable_mlkem1024: false,
      enable_hybrid_mlkem1024: false,
      alpn_protocols: List.empty(),
      spki_pins: List.empty()
    )
    assert FiberTlsStream.connect_ipv4(ref f, 127u8, 0u8, 0u8, 1u8, vp, empty_sni_cfg).is_err()

    var pin_l: List[Bytes] = List.empty()
    (inout pin_l).push(pin)
    let pin_and_ca_bad_host = TlsConfig(
      server_name: "wrong.example.test",
      verify: true,
      insecure_skip_verify: false,
      ca_certs_der: ca_l,
      enable_mlkem1024: false,
      enable_hybrid_mlkem1024: false,
      alpn_protocols: List.empty(),
      spki_pins: pin_l
    )
    assert FiberTlsStream.connect_ipv4(ref f, 127u8, 0u8, 0u8, 1u8, vp, pin_and_ca_bad_host).is_err()

    let pin_and_ca_ok = TlsConfig(
      server_name: "localhost",
      verify: true,
      insecure_skip_verify: false,
      ca_certs_der: ca_l,
      enable_mlkem1024: false,
      enable_hybrid_mlkem1024: false,
      alpn_protocols: List.empty(),
      spki_pins: pin_l
    )
    var ok_tls = FiberTlsStream.connect_ipv4(ref f, 127u8, 0u8, 0u8, 1u8, vp, pin_and_ca_ok) else panic("pin+ca ok")
    (inout ok_tls).close(ref f)
    v_cancel.cancel()
    let _ = v_srv.join(ref f)

    // =========================================================================
    // B. HTTP/2 Regressions (#5 CL, #6 headers, #7 MAX_CONCURRENT_STREAMS HPACK,
    //    #8 PUSH_PROMISE/idle WU/init SETTINGS/DATA-before-HEADERS, #9 small win, #10 shutdown)
    // =========================================================================
    let h2_cancel = CancelSource.new()
    let h2_tok = h2_cancel.token()
    let h2_port = AtomicInt.new(0)
    let cl_bad_hits = AtomicInt.new(0)
    let h2_srv_jh = f.spawn_unit(fn(sf: Fiber) async io -> Unit {
      let ln = FiberListener.bind_ipv4(127u8, 0u8, 0u8, 1u8, 0u32) else panic("h2 adv bind")
      h2_port.store(to_int(ln.local_port()))
      var hcfg = H2Config.default()
      hcfg.max_concurrent_streams = 1u32
      hcfg.initial_window_size = 8192u32
      let srv = H2Server.new(hcfg)
      srv.serve_tcp(ref sf, ref ln, h2_tok, fn(hf: Fiber, req: H2Request) async io -> H2Response {
        if req.path == "/cl-bad" {
          let _ = cl_bad_hits.fetch_add(1)
          return H2Response.ok_text("should-not-run")
        }
        if req.path == "/hold" {
          let _ = hf.sleep_ms(60u64)
          return H2Response.ok_text("held")
        }
        if req.path == "/echo-body" {
          return H2Response(status: 200, headers: List.empty(), body: req.body)
        }
        var i: USize = 0usize
        while i < req.headers.len() {
          if req.headers[i].name == "x-sync-hdr" {
            return H2Response.ok_text(req.headers[i].value)
          }
          i += 1usize
        }
        H2Response.ok_text("ok")
      })
    }) else panic("spawn adv h2")
    while h2_port.load() == 0 { let _ = f.sleep_ms(1u64) }
    let hp = to_u32(h2_port.load())

    // #5: HEADERS with content-length: 100 + 3-byte DATA + END_STREAM -> PROTOCOL_ERROR, handler not invoked
    var enc1 = HpackEncoder.new(4096usize)
    var cl_hs: List[H2Header] = List.empty()
    (inout cl_hs).push(H2Header(name: ":method", value: "POST"))
    (inout cl_hs).push(H2Header(name: ":scheme", value: "http"))
    (inout cl_hs).push(H2Header(name: ":path", value: "/cl-bad"))
    (inout cl_hs).push(H2Header(name: "content-length", value: "100"))
    let cl_hb = (inout enc1).encode(ref cl_hs)
    var cl_atk = h2_encode_frame(H2_FRAME_HEADERS, H2_FLAG_END_HEADERS, 1u32, ref cl_hb)
    let short_d = b"abc"
    (inout cl_atk).extend(h2_encode_frame(H2_FRAME_DATA, H2_FLAG_END_STREAM, 1u32, ref short_d))
    let (_, cl_ec) = send_h2_attack(ref f, hp, true, cl_atk)
    assert cl_ec == H2_ERR_PROTOCOL_ERROR
    assert cl_bad_hits.load() == 0

    // #6: Bad header name ("x-bad name") and bad value (" leading") -> GOAWAY(PROTOCOL_ERROR)
    var enc2 = HpackEncoder.new(4096usize)
    var bn_hs: List[H2Header] = List.empty()
    (inout bn_hs).push(H2Header(name: ":method", value: "GET"))
    (inout bn_hs).push(H2Header(name: ":scheme", value: "http"))
    (inout bn_hs).push(H2Header(name: ":path", value: "/"))
    (inout bn_hs).push(H2Header(name: "x-bad name", value: "1"))
    let bn_hb = (inout enc2).encode(ref bn_hs)
    let (_, bn_ec) = send_h2_attack(ref f, hp, true, h2_encode_frame(H2_FRAME_HEADERS, H2_FLAG_END_HEADERS | H2_FLAG_END_STREAM, 1u32, ref bn_hb))
    assert bn_ec == H2_ERR_PROTOCOL_ERROR

    var enc3 = HpackEncoder.new(4096usize)
    var bv_hs: List[H2Header] = List.empty()
    (inout bv_hs).push(H2Header(name: ":method", value: "GET"))
    (inout bv_hs).push(H2Header(name: ":scheme", value: "http"))
    (inout bv_hs).push(H2Header(name: ":path", value: "/"))
    (inout bv_hs).push(H2Header(name: "x-val", value: " leading"))
    let bv_hb = (inout enc3).encode(ref bv_hs)
    let (_, bv_ec) = send_h2_attack(ref f, hp, true, h2_encode_frame(H2_FRAME_HEADERS, H2_FLAG_END_HEADERS | H2_FLAG_END_STREAM, 1u32, ref bv_hb))
    assert bv_ec == H2_ERR_PROTOCOL_ERROR

    // #8a: Client PUSH_PROMISE -> GOAWAY(PROTOCOL_ERROR)
    let pp_pl = b"\x00\x00\x00\x02\x82"
    let (pp_ft, pp_ec) = send_h2_attack(ref f, hp, true, h2_encode_frame(H2_FRAME_PUSH_PROMISE, H2_FLAG_END_HEADERS, 1u32, ref pp_pl))
    assert pp_ft == H2_FRAME_GOAWAY && pp_ec == H2_ERR_PROTOCOL_ERROR

    // #8b: WINDOW_UPDATE on idle stream 99 -> GOAWAY(PROTOCOL_ERROR)
    let (wu_ft, wu_ec) = send_h2_attack(ref f, hp, true, h2_encode_window_update(99u32, 1024u32))
    assert wu_ft == H2_FRAME_GOAWAY && wu_ec == H2_ERR_PROTOCOL_ERROR

    // #8c: Missing initial SETTINGS (sending PING first) -> GOAWAY(PROTOCOL_ERROR)
    let ping8 = b"12345678"
    let (ns_ft, ns_ec) = send_h2_attack(ref f, hp, false, h2_encode_ping(false, ref ping8))
    assert ns_ft == H2_FRAME_GOAWAY && ns_ec == H2_ERR_PROTOCOL_ERROR

    // #7: MAX_CONCURRENT_STREAMS=1 refusal MUST preserve HPACK dynamic table sync!
    var raw_sync = FiberStream.connect_ipv4(ref f, 127u8, 0u8, 0u8, 1u8, hp) else panic("sync conn")
    let empty_set: List[(U32, U32)] = List.empty()
    var sync_w = H2_PREFACE_STR.as_bytes()
    (inout sync_w).extend(h2_encode_settings(ref empty_set))
    var s_enc = HpackEncoder.new(4096usize)
    // Stream 1: /hold (occupies the 1 concurrent slot for 60ms)
    var s1_hs: List[H2Header] = List.empty()
    (inout s1_hs).push(H2Header(name: ":method", value: "GET"))
    (inout s1_hs).push(H2Header(name: ":scheme", value: "http"))
    (inout s1_hs).push(H2Header(name: ":path", value: "/hold"))
    let s1_hb = (inout s_enc).encode(ref s1_hs)
    (inout sync_w).extend(h2_encode_frame(H2_FRAME_HEADERS, H2_FLAG_END_HEADERS | H2_FLAG_END_STREAM, 1u32, ref s1_hb))
    // Stream 3: refused by MAX_CONCURRENT_STREAMS=1, inserts x-sync-hdr: dyn42 into dynamic table!
    var s3_hs: List[H2Header] = List.empty()
    (inout s3_hs).push(H2Header(name: ":method", value: "GET"))
    (inout s3_hs).push(H2Header(name: ":scheme", value: "http"))
    (inout s3_hs).push(H2Header(name: ":path", value: "/refused"))
    (inout s3_hs).push(H2Header(name: "x-sync-hdr", value: "dyn42"))
    let s3_hb = (inout s_enc).encode(ref s3_hs)
    (inout sync_w).extend(h2_encode_frame(H2_FRAME_HEADERS, H2_FLAG_END_HEADERS | H2_FLAG_END_STREAM, 3u32, ref s3_hb))
    let _ = raw_sync.write_all(ref f, ref sync_w, 0usize, sync_w.len())
    // Wait until server refuses stream 3 AND completes stream 1 (100ms > 60ms)
    let _ = f.sleep_ms(110u64)
    // Now send Stream 5 referencing Stream 3's dynamic entry (x-sync-hdr: dyn42) via s_enc!
    var s5_hs: List[H2Header] = List.empty()
    (inout s5_hs).push(H2Header(name: ":method", value: "GET"))
    (inout s5_hs).push(H2Header(name: ":scheme", value: "http"))
    (inout s5_hs).push(H2Header(name: ":path", value: "/check"))
    (inout s5_hs).push(H2Header(name: "x-sync-hdr", value: "dyn42"))
    let s5_hb = (inout s_enc).encode(ref s5_hs)
    let s5_fr = h2_encode_frame(H2_FRAME_HEADERS, H2_FLAG_END_HEADERS | H2_FLAG_END_STREAM, 5u32, ref s5_hb)
    let _ = raw_sync.write_all(ref f, ref s5_fr, 0usize, s5_fr.len())
    // Read server frames: MUST observe RST_STREAM(3, REFUSED_STREAM) and DATA(5, "dyn42") with ZERO GOAWAY!
    var rbuf = Bytes.empty()
    var rpos: USize = 0usize
    var saw_rst3 = false
    var saw_s5_dyn42 = false
    var saw_goaway = false
    var rtmp = Bytes.filled(4096usize, 0u8)
    let read_scoped = f.with_timeout_ms(500u64)
    while !saw_s5_dyn42 && !saw_goaway {
      let rn = raw_sync.read(ref read_scoped, inout rtmp, 0usize, rtmp.len()) else { break }
      if rn == 0usize { break }
      (inout rbuf).extend(rtmp.copy_range(0usize, rn))
      loop {
        match h2_try_decode_frame(ref rbuf, inout rpos, 65536u32) {
          .ok(opt) {
            match opt {
              .some(fr) {
                if fr.frame_type == H2_FRAME_RST_STREAM && fr.stream_id == 3u32 && fr.payload.len() == 4usize {
                  let ec = (to_u32(fr.payload[0]) << 24u32) | (to_u32(fr.payload[1]) << 16u32) | (to_u32(fr.payload[2]) << 8u32) | to_u32(fr.payload[3])
                  if ec == H2_ERR_REFUSED_STREAM { saw_rst3 = true }
                } else if fr.frame_type == H2_FRAME_DATA && fr.stream_id == 5u32 {
                  if ct_eq(fr.payload, b"dyn42") { saw_s5_dyn42 = true }
                } else if fr.frame_type == H2_FRAME_GOAWAY {
                  saw_goaway = true
                }
              }
              .none { break }
            }
          }
          .err(_) { saw_goaway = true; break }
        }
      }
    }
    (inout raw_sync).close()
    assert saw_rst3 && saw_s5_dyn42 && !saw_goaway

    // #9: Small initial_window_size = 8192 transfers 24 KiB cleanly BOTH before and after SETTINGS ACK!
    var small_cfg = H2Config.default()
    small_cfg.initial_window_size = 8192u32
    let h2_small = H2Client.connect_tcp(ref f, 127u8, 0u8, 0u8, 1u8, hp, small_cfg) else panic("small win cli")
    var big24 = Bytes.with_capacity(24576usize)
    var bi: USize = 0usize
    while bi < 24576usize { (inout big24).push(to_u8(bi & 255usize)); bi += 1usize }
    let f_to = f.with_timeout_ms(2000u64)
    let r24a = h2_small.request(ref f_to, H2Request.post("localhost", "/echo-body", big24)) else panic("24k pre-ack win")
    assert r24a.status == 200 && ct_eq(r24a.body, big24)
    let _ = h2_small.ping(ref f_to, b"SYNCWIN!") else panic("sync ping")
    let r24b = h2_small.request(ref f_to, H2Request.post("localhost", "/echo-body", big24)) else panic("24k steady 8k win")
    assert r24b.status == 200 && ct_eq(r24b.body, big24)

    // #10: Cancel H2Server while `h2_small` is STILL OPEN and idle -> MUST exit promptly (< 500ms)!
    let t0_h2 = monotonic_ms()
    h2_cancel.cancel()
    let _ = h2_srv_jh.join(ref f)
    assert monotonic_ms() - t0_h2 < 500u64
    h2_small.close(ref f)

    // #8d/#5 client-side: EvilH2Server tests (DATA before HEADERS, PUSH_PROMISE, CL mismatch)
    let e_cli0 = H2Client.connect_tcp(ref f, 127u8, 0u8, 0u8, 1u8, evil_h2, H2Config.default()) else panic("evil0")
    assert e_cli0.request(ref f, H2Request.get("localhost", "/no-hdrs")).is_err()
    e_cli0.close(ref f)
    let e_cli1 = H2Client.connect_tcp(ref f, 127u8, 0u8, 0u8, 1u8, evil_h2, H2Config.default()) else panic("evil1")
    assert e_cli1.request(ref f, H2Request.get("localhost", "/push")).is_err()
    e_cli1.close(ref f)
    let e_cli2 = H2Client.connect_tcp(ref f, 127u8, 0u8, 0u8, 1u8, evil_h2, H2Config.default()) else panic("evil2")
    match e_cli2.request(ref f, H2Request.get("localhost", "/bad-cl")) {
      .err(e) { assert e.code == 71 }
      .ok(_) { assert false }
    }
    e_cli2.close(ref f)

    // =========================================================================
    // C. AsyncHttpClient Regressions (#11 pool poisoning x3, #12 Host/CL redirect,
    //    #13 ?query#frag + file:///, #14 pooled H2 per-req cap + 3xx stream + expired DeadlineScope)
    // =========================================================================
    var ccfg = AsyncHttpClientConfig.default()
    ccfg.allow_private_ips = true
    ccfg.max_conns_per_host = 1usize
    ccfg.max_retries = 0usize
    let cli = AsyncHttpClient.new(ccfg)

    // #11a: Chunked body containing \r\n\r\n + trailer header MUST NOT poison next pooled request!
    let rt1 = cli.get(ref f, "http://127.0.0.1:{http_a}/chunked-trailer") else panic("chunked trailer")
    assert rt1.status == 200 && rt1.body_string() == "before\r\n\r\nafter"
    let rt2 = cli.get(ref f, "http://127.0.0.1:{http_a}/clean") else panic("after trailer")
    assert rt2.status == 200 && rt2.body_string() == "clean-ok"

    // #11b: Content-Length with trailing smuggled bytes MUST NOT pool dirty socket!
    let rc1 = cli.get(ref f, "http://127.0.0.1:{http_a}/cl-extra") else panic("cl extra")
    assert rc1.status == 200 && rc1.body_string() == "hello"
    let rc2 = cli.get(ref f, "http://127.0.0.1:{http_a}/clean") else panic("after cl extra")
    assert rc2.status == 200 && rc2.body_string() == "clean-ok"

    // #11c: 100 Continue followed by 200 OK MUST skip 100 and keep pool clean!
    let r100 = cli.get(ref f, "http://127.0.0.1:{http_a}/interim-100") else panic("interim 100")
    assert r100.status == 200 && r100.body_string() == "real-200-body"
    let r100_next = cli.get(ref f, "http://127.0.0.1:{http_a}/clean") else panic("after 100")
    assert r100_next.status == 200 && r100_next.body_string() == "clean-ok"

    // #12: Cross-origin POST->302->GET strips Host, X-Api-Key, AND Content-Length!
    let post_cross = AsyncHttpRequest.post("http://127.0.0.1:{http_a}/redir-post-cross", b"12345")
      .with_header("Host", "origin-a.internal")
      .with_header("X-Api-Key", "top-secret-key")
      .with_header("Content-Length", "5")
    let r_pc = cli.send(ref f, post_cross) else panic("post cross redir")
    assert r_pc.status == 200
    assert r_pc.body_string().starts_with("m=GET|host=127.0.0.1:")
    assert r_pc.body_string().contains("|apikey=ABSENT|cl=ABSENT")

    // #13: ?query#frag normalizes to /?a=1 and file:/// redirect rejected!
    let r_qf = cli.get(ref f, "http://127.0.0.1:{http_a}?a=1#frag") else panic("qf")
    assert r_qf.status == 200 && r_qf.body_string() == "path=/?a=1"
    match cli.get(ref f, "http://127.0.0.1:{http_a}/redir-file") {
      .err(e) { assert e.code == 22 }
      .ok(_) { assert false }
    }

    // #14b: send_streaming suppresses 3xx redirect body!
    let streamed = SyncMutex.new(Bytes.empty())
    let r_str = cli.send_streaming(
      ref f,
      AsyncHttpRequest.get("http://127.0.0.1:{http_a}/redir-with-body"),
      fn(ch: Bytes) fails IoError -> Unit {
        streamed.lock()
        var acc = streamed.get()
        streamed.set(Bytes.empty())
        (inout acc).extend(ch)
        streamed.set(acc)
        streamed.unlock()
      }
    ) else panic("stream redir")
    assert r_str.status == 200
    streamed.lock()
    let got_stream = streamed.get()
    streamed.set(Bytes.empty())
    streamed.unlock()
    assert String.from_bytes(got_stream) == "FINAL_STREAM_OK"

    // #14c: Already-expired DeadlineScope fails immediately with code 110!
    assert test_expired_deadline_client(ref cli, ref f, "http://127.0.0.1:{http_a}/clean") == 110
    cli.close(ref f)

    // #14a: Pooled H2Client respects differing per-request max_response_bytes!
    let h2p_cancel = CancelSource.new()
    let h2p_tok = h2p_cancel.token()
    let h2p_port = AtomicInt.new(0)
    let h2p_srv = f.spawn_unit(fn(sf: Fiber) async io -> Unit {
      let ln = FiberListener.bind_ipv4(127u8, 0u8, 0u8, 1u8, 0u32) else panic("h2p bind")
      h2p_port.store(to_int(ln.local_port()))
      let srv = H2Server.default()
      srv.serve_tcp(ref sf, ref ln, h2p_tok, fn(_hf: Fiber, req: H2Request) async io -> H2Response {
        if req.path == "/small" {
          return H2Response.ok_text("0123456789abcdef")
        }
        var b512 = Bytes.filled(512usize, 65u8)
        H2Response(status: 200, headers: List.empty(), body: b512)
      })
    }) else panic("spawn h2p")
    while h2p_port.load() == 0 { let _ = f.sleep_ms(1u64) }
    let h2pp = to_u32(h2p_port.load())
    var h2c_cfg = AsyncHttpClientConfig.default()
    h2c_cfg.allow_private_ips = true
    h2c_cfg.force_h2c = true
    let h2_pool_cli = AsyncHttpClient.new(h2c_cfg)
    // Req 1: tight cap 64 on 16-byte /small -> OK
    let pr1 = h2_pool_cli.send(ref f, AsyncHttpRequest.get("http://127.0.0.1:{h2pp}/small").with_max_response_bytes(64usize)) else panic("pr1")
    assert pr1.status == 200 && pr1.body.len() == 16usize
    // Req 2 on SAME pooled H2 connection: larger cap 4096 on 512-byte /medium -> MUST SUCCEED!
    let pr2 = h2_pool_cli.send(ref f, AsyncHttpRequest.get("http://127.0.0.1:{h2pp}/medium").with_max_response_bytes(4096usize)) else panic("pr2")
    assert pr2.status == 200 && pr2.body.len() == 512usize
    // Req 3 on SAME pooled H2 connection: tight cap 64 on 512-byte /medium -> MUST FAIL code 27!
    match h2_pool_cli.send(ref f, AsyncHttpRequest.get("http://127.0.0.1:{h2pp}/medium").with_max_response_bytes(64usize)) {
      .err(e) { assert e.code == 27 }
      .ok(_) { assert false }
    }
    assert h2_pool_cli.stats().h2_connections_created == 1
    assert h2_pool_cli.stats().h2_requests_multiplexed == 2
    h2_pool_cli.close(ref f)
    h2p_cancel.cancel()
    let _ = h2p_srv.join(ref f)

    // =========================================================================
    // D. Async UDP DNS Regressions (#15 CNAME TTL=0, TC=1, MSB TTL, double-dots;
    //    #16 spoof flood cap + combined A/AAAA cache capacity)
    // =========================================================================
    var dcfg = AsyncDnsConfig.with_server_ipv4(127u8, 0u8, 0u8, 1u8, dns_port)
    dcfg.timeout_ms = 120u64
    dcfg.max_retries = 0usize
    dcfg.cache_capacity = 2usize
    let dns = AsyncDnsResolver.new(dcfg)

    // #15d: Double-dot name rejected immediately
    match dns.resolve_a(ref f, "..dots..test..") {
      .err(e) { assert e.code == 22 }
      .ok(_) { assert false }
    }
    // #15a: CNAME TTL=0 not cached (two queries -> 0 cache hits)
    let cn1 = dns.resolve_a(ref f, "cname0.local.test") else panic("cn1")
    let cn2 = dns.resolve_a(ref f, "cname0.local.test") else panic("cn2")
    assert cn1[0usize].to_string() == "203.0.113.10" && cn2[0usize].to_string() == "203.0.113.10"
    assert dns.stats().cache_hits == 0

    // #15b: TC=1 rejected as malformed
    assert dns.resolve_a(ref f, "tc.local.test").is_err()
    assert dns.stats().malformed_dropped >= 1

    // #15c: MSB-set TTL treated as 0 (uncached)
    let msb1 = dns.resolve_a(ref f, "msbttl.local.test") else panic("msb1")
    let msb2 = dns.resolve_a(ref f, "msbttl.local.test") else panic("msb2")
    assert msb1[0usize].to_string() == "203.0.113.12" && msb2[0usize].to_string() == "203.0.113.12"
    assert dns.stats().cache_hits == 0

    // #16a: Fast spoofed UDP flood aborts cleanly via packet cap (code 71) without spinning!
    let t0_fl = monotonic_ms()
    match dns.resolve_a(ref f, "flood.local.test") {
      .err(e) { assert e.code == 71 || e.code == 110 }
      .ok(_) { assert false }
    }
    assert monotonic_ms() - t0_fl < 300u64

    // #16b: Combined A + AAAA cache capacity = 2 evicts oldest A when 3rd (AAAA) entry inserted
    let _ = dns.resolve_a(ref f, "cap1.local.test") else panic("cap1")
    let _ = dns.resolve_a(ref f, "cap2.local.test") else panic("cap2")
    let _ = dns.resolve_aaaa(ref f, "cap3.local.test") else panic("cap3")
    let hits_before = dns.stats().cache_hits
    // cap1 must have been evicted by cap3 (AAAA)!
    let _ = dns.resolve_a(ref f, "cap1.local.test") else panic("cap1 re")
    assert dns.stats().cache_hits == hits_before

    // =========================================================================
    // E. Binary RPC Regressions (#17 expired DeadlineScope; #18 dup call_id,
    //    unknown msg_type -> GOAWAY, server shutdown on idle conn, H2 CRLF sanitize)
    // =========================================================================
    let rpc_cancel = CancelSource.new()
    let rpc_tok = rpc_cancel.token()
    let rpc_port = AtomicInt.new(0)
    let dup_canceled = AtomicInt.new(0)
    let rpc_srv_jh = f.spawn_unit(fn(sf: Fiber) async io -> Unit {
      let ln = FiberListener.bind_ipv4(127u8, 0u8, 0u8, 1u8, 0u32) else panic("rpc adv bind")
      rpc_port.store(to_int(ln.local_port()))
      let srv = RpcServer.default()
      srv.serve_tcp(ref sf, ref ln, rpc_tok, fn(hf: Fiber, ctx: RpcContext, _body: Bytes) async io fails RpcError -> Bytes {
        if ctx.method == "adv/Slow" {
          match hf.sleep_ms(1000u64) {
            .ok(_) { return b"done" }
            .err(_) {
              let _ = dup_canceled.fetch_add(1)
              fail RpcError.cancelled("canceled")
            }
          }
        }
        b"fast-ok"
      })
    }) else panic("spawn rpc adv")
    while rpc_port.load() == 0 { let _ = f.sleep_ms(1u64) }
    let rp = to_u32(rpc_port.load())

    // #17: Already-expired DeadlineScope immediately fails DEADLINE_EXCEEDED!
    let rcli = RpcClient.connect_tcp(ref f, 127u8, 0u8, 0u8, 1u8, rp, RpcConfig.default()) else panic("rcli")
    assert test_expired_deadline_rpc(ref rcli, ref f) == RpcStatus.deadline_exceeded

    // #18a: Duplicate active call_id=77 -> 2nd rejected immediately with INVALID_ARGUMENT, CANCEL(77) cancels 1st
    var raw_dup = FiberStream.connect_ipv4(ref f, 127u8, 0u8, 0u8, 1u8, rp) else panic("dup conn")
    let slow_m = "adv/Slow"
    let empty_b = Bytes.empty()
    let slow_pl = rpc_encode_request_payload(ref slow_m, ref empty_b) else panic("enc pl")
    var dup_wire = rpc_encode_frame(RPC_MSG_REQUEST, RpcStatus.ok, 0u16, 77u32, 0u32, ref slow_pl)
    (inout dup_wire).extend(rpc_encode_frame(RPC_MSG_REQUEST, RpcStatus.ok, 0u16, 77u32, 0u32, ref slow_pl))
    let _ = raw_dup.write_all(ref f, ref dup_wire, 0usize, dup_wire.len())
    var dbuf = Bytes.filled(512usize, 0u8)
    let dn = raw_dup.read(ref f, inout dbuf, 0usize, dbuf.len()) else panic("read dup resp")
    (inout dbuf).truncate(dn)
    var dpos: USize = 0usize
    let dfr = match rpc_try_decode_frame(ref dbuf, inout dpos, 4096usize) {
      .ok(opt) { opt else panic("expected dup resp") }
      .err(_) { panic("decode dup resp") }
    }
    assert dfr.msg_type == RPC_MSG_RESPONSE && dfr.call_id == 77u32 && dfr.status == RpcStatus.invalid_argument
    // Now send CANCEL for call_id=77 -> cancels the 1st active call cleanly
    let cancel77 = rpc_encode_frame(RPC_MSG_CANCEL, RpcStatus.cancelled, 0u16, 77u32, 0u32, ref empty_b)
    let _ = raw_dup.write_all(ref f, ref cancel77, 0usize, cancel77.len())
    var wc: Int = 0
    while dup_canceled.load() == 0 && wc < 50 { let _ = f.sleep_ms(5u64); wc += 1 }
    assert dup_canceled.load() == 1
    (inout raw_dup).close()

    // #18b: Unknown msg_type = 99 -> server sends GOAWAY(INVALID_ARGUMENT)
    var raw_unk = FiberStream.connect_ipv4(ref f, 127u8, 0u8, 0u8, 1u8, rp) else panic("unk conn")
    let unk_fr = rpc_encode_frame(99u8, RpcStatus.ok, 0u16, 1u32, 0u32, ref empty_b)
    let _ = raw_unk.write_all(ref f, ref unk_fr, 0usize, unk_fr.len())
    var ubuf = Bytes.filled(256usize, 0u8)
    let un = raw_unk.read(ref f, inout ubuf, 0usize, ubuf.len()) else panic("read unk ga")
    (inout ubuf).truncate(un)
    var upos: USize = 0usize
    let ufr = match rpc_try_decode_frame(ref ubuf, inout upos, 4096usize) {
      .ok(opt) { opt else panic("expected unk goaway") }
      .err(_) { panic("decode unk goaway") }
    }
    assert ufr.msg_type == RPC_MSG_GOAWAY && ufr.status == RpcStatus.invalid_argument
    (inout raw_unk).close()

    // #18c: Cancel RpcServer while `rcli` is STILL OPEN and idle -> exits promptly (< 500ms)!
    let t0_rpc = monotonic_ms()
    rpc_cancel.cancel()
    let _ = rpc_srv_jh.join(ref f)
    assert monotonic_ms() - t0_rpc < 500u64
    rcli.close(ref f)

    // #18d: rpc_dispatch_h2 sanitizes CRLF/CTL from error message without killing shared H2 connection!
    let rh2_cancel = CancelSource.new()
    let rh2_tok = rh2_cancel.token()
    let rh2_port = AtomicInt.new(0)
    let rh2_srv = f.spawn_unit(fn(sf: Fiber) async io -> Unit {
      let ln = FiberListener.bind_ipv4(127u8, 0u8, 0u8, 1u8, 0u32) else panic("rh2 bind")
      rh2_port.store(to_int(ln.local_port()))
      let srv = H2Server.default()
      srv.serve_tcp(ref sf, ref ln, rh2_tok, fn(hf: Fiber, req: H2Request) async io -> H2Response {
        rpc_dispatch_h2(ref hf, req, 4096usize, fn(_cf: Fiber, ctx: RpcContext, _b: Bytes) async io fails RpcError -> Bytes {
          if ctx.method == "adv/DirtyErr" {
            fail RpcError.invalid_argument("bad\r\nInjected: 1\x07 ")
          }
          b"still-healthy"
        })
      })
    }) else panic("spawn rh2")
    while rh2_port.load() == 0 { let _ = f.sleep_ms(1u64) }
    let rh2_cli = H2Client.connect_tcp(ref f, 127u8, 0u8, 0u8, 1u8, to_u32(rh2_port.load()), H2Config.default()) else panic("rh2 cli")
    match rpc_call_h2(ref rh2_cli, ref f, "localhost", "adv/DirtyErr", Bytes.empty(), 2000u64, 4096usize) {
      .err(re) {
        assert re.status == RpcStatus.invalid_argument
        assert !re.message.contains("\r") && !re.message.contains("\n")
      }
      .ok(_) { assert false }
    }
    // Shared H2 connection MUST still be healthy for next RPC!
    let ok_after = rpc_call_h2(ref rh2_cli, ref f, "localhost", "adv/Ok", Bytes.empty(), 2000u64, 4096usize) else panic("rh2 still ok")
    assert ct_eq(ok_after, b"still-healthy")
    rh2_cli.close(ref f)
    rh2_cancel.cancel()
    let _ = rh2_srv.join(ref f)

    println("ADV_E2E_OK all_18_regressions_verified=true")
    1
  }) else panic("block_on")
  assert ok == 1
}

fn run_cli() io -> Unit {
  let argv = args()
  assert argv.len() >= 4usize
  let http_a = to_u32(argv[1usize].parse_int() else panic("http_a"))
  let evil_h2 = to_u32(argv[2usize].parse_int() else panic("evil_h2"))
  let dns_p = to_u16(argv[3usize].parse_int() else panic("dns_p"))
  run_adv_e2e(http_a, evil_h2, dns_p)
}

fn main() io {
  run_cli()
  let live = heap_live_count()
  if live != 0u64 { println("LEAKED_ALLOCS={live}") }
  assert live == 0u64
}
'''


def suite_6_adversarial_regressions(compiler: Path, tmp: Path) -> None:
    print("[Suite 6] Live adversarial security & protocol regression suite (all 18 audit fixes, 0 leaks) ...")
    pkg = make_test_pkg(tmp, "adv_e2e", ADV_E2E_SRC)
    bin_path = build_pkg(compiler, pkg, tmp / "adv_e2e_bin")
    check_elf_zero_libc(bin_path)

    http_b = RawAdversarialHttp1Server()
    http_a = RawAdversarialHttp1Server(other_port=http_b.port)
    evil_h2 = EvilH2Server()
    adv_dns = AdversarialUdpDnsServer()
    http_b.start()
    http_a.start()
    evil_h2.start()
    adv_dns.start()
    try:
        res = run_cmd([str(bin_path), str(http_a.port), str(evil_h2.port), str(adv_dns.port)], timeout=60)
        if res.returncode != 0 or "ADV_E2E_OK" not in res.stdout:
            raise RuntimeError(f"Suite 6 failed:\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}")
        # Verify server-side DNS query counts for uncached CNAME TTL=0 & MSB-set TTL
        assert adv_dns.query_counts.get("cname0.local.test:1", 0) == 2, f"expected 2 cname0 queries: {adv_dns.query_counts}"
        assert adv_dns.query_counts.get("msbttl.local.test:1", 0) == 2, f"expected 2 msbttl queries: {adv_dns.query_counts}"
        assert adv_dns.query_counts.get("cap1.local.test:1", 0) == 2, f"expected cap1 evicted (2 queries): {adv_dns.query_counts}"
        print(f"  PASS Suite 6: {res.stdout.strip()} (0 PT_INTERP, 0 RWX, 0 leaks)")
    finally:
        http_a.stop()
        http_b.stop()
        evil_h2.stop()
        adv_dns.stop()


def main() -> int:
    ap = argparse.ArgumentParser(description="End-to-end verification suite for packages/net-async")
    ap.add_argument("--compiler", default=str(ROOT / "build/sweat-stage2"), help="Path to sweat compiler")
    args = ap.parse_args()
    compiler = Path(args.compiler)
    if not compiler.exists():
        print(f"ERROR: compiler not found at {compiler}", file=sys.stderr)
        return 1

    t0 = time.monotonic()
    unit_passed = suite_0_static_and_unit(compiler)
    with tempfile.TemporaryDirectory(prefix="sweat_net_async_") as td:
        tmp = Path(td)
        suite_1_tls_e2e(compiler, tmp)
        suite_2_h2_e2e(compiler, tmp)
        suite_3_client_e2e(compiler, tmp)
        suite_4_dns_e2e(compiler, tmp)
        suite_5_rpc_e2e(compiler, tmp)
        suite_6_adversarial_regressions(compiler, tmp)
    dt = time.monotonic() - t0
    print(f"\nALL NET-ASYNC SUITES PASSED (7/7 suites, {unit_passed} inline unit tests + 6 live loopback E2E suites) in {dt:.2f}s!")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
