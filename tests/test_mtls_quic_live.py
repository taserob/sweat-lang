#!/usr/bin/env python3
"""Live QUIC client-certificate (mTLS) test for std.tls/std.quic (GAP-06).

Disposable Ed25519 credentials are generated per run with the openssl CLI and
used only on IPv4 loopback against an OpenSSL QUIC server (the existing
tests/fixtures/quic/openssl_server.swt fixture, "mtls" mode) that requires a
client certificate. Sweat is the client under test
(QuicClient.connect_verified_ipv4_with_identity); OpenSSL is the independent
peer that issues CertificateRequest and verifies CertificateVerify/Finished.

Requires OpenSSL QUIC server support (libssl) and --link-c -lssl -lcrypto for
the fixture server, exactly like tests/test_t3_proto_taseos.py. Skips with a
clear message when libssl is unavailable.
"""

import argparse
import os
import select
import subprocess
import sys
import tempfile

if __package__:
    from .test_mtls_client import make_creds
else:
    from test_mtls_client import make_creds

PASS = 0
FAIL = 0


def check(cond, name, detail=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  [PASS] {name}")
    else:
        FAIL += 1
        print(f"         [FAIL] {name} :: {detail}")


def run(cmd, timeout=60):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)


CLIENT_SRC = r'''
module main
use std.env (args)
use std.fs (read_to_string)
use std.io (println)
use std.quic (QuicClient)
use std.rt (to_u32)
use std.tls (TlsConfig, ClientIdentity)

fn read_pem(path: String) io -> String {
  match read_to_string(path) {
    .err(_) { "" }
    .ok(s) { s }
  }
}

fn main() io -> Unit {
  let a = args()
  var port = 0u32
  match a[1].parse_int() {
    .none { println("FAIL port"); return }
    .some(v) { port = to_u32(v) }
  }
  var cfg = TlsConfig.with_ca_pem("localhost", read_pem(a[2]))
  cfg.alpn_protocols.push("sweat")
  if a.len() >= 6usize && a[5] == "noident" {
    match QuicClient.connect_verified_ipv4(127u8, 0u8, 0u8, 1u8, port, cfg, 5000u32) {
      .err(e) { println("FAIL " + e.message) }
      .ok(c) {
        var conn = c
        println("UNEXPECTED_OK alpn=" + conn.alpn)
        conn.close()
      }
    }
    return
  }
  match ClientIdentity.from_ed25519_pem(read_pem(a[3]), read_pem(a[4])) {
    .err(e) { println("CONFIG_FAIL " + e.message) }
    .ok(id) {
      match QuicClient.connect_verified_ipv4_with_identity(127u8, 0u8, 0u8, 1u8, port, cfg, id, 8000u32) {
        .err(e) { println("FAIL " + e.message) }
        .ok(c) {
          var conn = c
          match conn.write_all(b"verified!", true, 8000u32) {
            .err(e) { println("FAIL write " + e.message) }
            .ok(_) {
              var reply = Bytes.empty()
              var failed = false
              loop {
                match conn.read(8000u32) {
                  .err(e) { println("FAIL read " + e.message); failed = true }
                  .ok(m) {
                    for byte in m.data { reply.push(byte) }
                    if m.fin { break }
                  }
                }
                if failed { break }
              }
              if !failed {
                println("QUIC_MTLS_OK alpn=" + conn.alpn + " reply=" + String.from_bytes(reply))
              }
            }
          }
          conn.close()
        }
      }
    }
  }
}
'''


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", default="./build/sweat-stage2")
    args = ap.parse_args()
    compiler = os.path.abspath(args.compiler)
    if not os.path.exists(compiler):
        print(f"Compiler not found: {compiler}", file=sys.stderr)
        sys.exit(2)
    import ctypes
    try:
        library = ctypes.CDLL("libssl.so")
    except OSError:
        print("  [SKIP] OpenSSL link library unavailable")
        return
    if not hasattr(library, "OSSL_QUIC_server_method"):
        print("  [SKIP] OpenSSL library lacks QUIC server support")
        return

    fixtures = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures", "quic")
    with tempfile.TemporaryDirectory(prefix="sweat_quic_mtls_") as td:
        p = make_creds(td, include_invalid=False)

        def build(name, src_text, extra=()):
            sp = os.path.join(td, f"{name}.swt")
            bp = os.path.join(td, name)
            with open(sp, "w") as f:
                f.write(src_text)
            r = run([compiler, "build", sp, "--forbid-unsafe", "--deny-unused-must-use",
                     "-o", bp, "--human", *extra])
            assert r.returncode == 0, (name, r.stdout, r.stderr)
            return bp

        client = build("quic_mtls_client", CLIENT_SRC)
        server_src = os.path.join(fixtures, "openssl_server.swt")
        server = os.path.join(td, "openssl_quic_mtls_server")
        r = run([compiler, "build", server_src, "--no-cache", "--human",
                 "--link-c", "-lssl", "-lcrypto", "-o", server])
        assert r.returncode == 0, (r.stdout, r.stderr)

        def exchange(client_args, mode="mtls"):
            proc = subprocess.Popen([server, p("srv.pem"), p("srv.key"), mode, p("ca1.pem")],
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            try:
                ready, _, _ = select.select([proc.stdout], [], [], 10)
                assert ready, "server did not start"
                line = proc.stdout.readline().strip()
                assert line.startswith("PORT="), line
                result = run([client, line[5:], *client_args], timeout=30)
                assert result.returncode == 0, result
                out = result.stdout.strip()
                try:
                    so, se = proc.communicate(timeout=10)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    so, se = proc.communicate(timeout=10)
                return out, proc.returncode, so, se
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=10)

        out, rc, so, se = exchange([p("ca1.pem"), p("cli.pem"), p("cli.key")])
        check(out.startswith("QUIC_MTLS_OK alpn=sweat") and "peer reply" in out and rc == 0
              and "CLIENT_CERT_OK" in so and "OPENSSL_VERIFIED" in so,
              "QUIC mTLS success vs OpenSSL (client cert verified, stream exchanged)", f"{out} {so} {se}")

        out, rc, so, se = exchange([p("ca1.pem"), p("cli.pem"), p("cli.key"), "noident"])
        check(out.startswith("FAIL ") and "CLIENT_CERT_OK" not in so and "OPENSSL_VERIFIED" not in so,
              "QUIC no-identity vs cert-required server refused", f"{out} {so} {se}")

        out, rc, so, se = exchange([p("ca1.pem"), p("cli.pem"), p("cli.key")], mode="stream")
        check(out.startswith("FAIL") and "did not request" in out,
              "QUIC identity vs non-requesting server refused (no downgrade)", out)

    print(f"\nQUIC MTLS SUMMARY: {PASS} passed, {FAIL} failed")
    sys.exit(0 if FAIL == 0 else 1)


if __name__ == "__main__":
    main()
