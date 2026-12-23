#!/usr/bin/env python3
"""TLS 1.3 client-certificate (mTLS) client-side tests for std.tls/std.quic.

Disposable credentials are generated per run with the openssl CLI and used
only on loopback against a stock OpenSSL (Python ssl) server. Covers the
authenticated success path plus peer name/trust/ALPN failures, config
refusals (insecure config, absent/cleared identity, unsupported or
mismatched key, invalid/expired certificate), and ClientIdentity move-only
semantics.
"""

import argparse
import base64
import os
import socket
import ssl
import subprocess
import sys
import tempfile
import threading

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
use std.rt (to_u32)
use std.tls (TlsConfig, TlsStream, ClientIdentity, pem_decode_private_key, pem_decode_certs)

fn read_pem(path: String) io -> String {
  match read_to_string(path) {
    .err(_) { "" }
    .ok(s) { s }
  }
}

fn one_connect(port: U32, cfg: TlsConfig) io fails IoError -> String {
  var tls = TlsStream.connect_ipv4(127u8, 0u8, 0u8, 1u8, port, cfg)?
  (inout tls).write_all("GET / HTTP/1.0\r\nHost: localhost\r\n\r\n")?
  let body = (inout tls).read_chunk()?
  let out = "OK peer_cn=" + tls.peer_cn + " alpn=" + tls.alpn + " body=" + body
  (inout tls).close()
  out
}

fn one_connect_id(port: U32, cfg: TlsConfig, ref identity: ClientIdentity) io fails IoError -> String {
  var tls = TlsStream.connect_ipv4_with_identity(127u8, 0u8, 0u8, 1u8, port, cfg, identity)?
  (inout tls).write_all("GET / HTTP/1.0\r\nHost: localhost\r\n\r\n")?
  let body = (inout tls).read_chunk()?
  let out = "OK peer_cn=" + tls.peer_cn + " alpn=" + tls.alpn + " body=" + body
  (inout tls).close()
  out
}

fn make_identity(mode: String, cert_path: String, key_path: String) io fails IoError -> ClientIdentity {
  if mode == "pkcs8" {
    match pem_decode_private_key(read_pem(key_path)) {
      .none { fail IoError(code: 22, message: "no pkcs8 der") }
      .some(der) { ClientIdentity.from_ed25519_pkcs8_der(pem_decode_certs(read_pem(cert_path)), der)? }
    }
  } else {
    ClientIdentity.from_ed25519_pem(read_pem(cert_path), read_pem(key_path))?
  }
}

fn run() io -> String {
  let a = args()
  if a.len() < 5usize { return "FAIL args" }
  let mode = a[1]
  var port = 0u32
  match a[2].parse_int() {
    .none { return "FAIL port" }
    .some(v) { port = to_u32(v) }
  }
  let server_name = a[3]
  var cfg = TlsConfig.with_ca_pem(server_name, read_pem(a[4]))
  if mode == "insecure" {
    cfg = TlsConfig.insecure(server_name)
  }
  if a.len() >= 8usize && a[7].len() > 0usize {
    cfg.alpn_protocols.push(a[7])
  }
  if mode == "noidentity" {
    match one_connect(port, cfg) {
      .err(e) { "FAIL " + e.message }
      .ok(s) { s }
    }
  } else {
    if a.len() < 7usize { return "FAIL args-identity" }
    match make_identity(mode, a[5], a[6]) {
      .err(e) { "CONFIG_FAIL " + e.message }
      .ok(id) {
        var identity = id
        if mode == "cleared" {
          (inout identity).zeroize()
        }
        match one_connect_id(port, cfg, identity) {
          .err(e) { "FAIL " + e.message }
          .ok(s) { s }
        }
      }
    }
  }
}

fn main() io -> Unit {
  println(run())
}
'''

QUIC_REFUSAL_SRC = r'''
module main
use std.env (args)
use std.fs (read_to_string)
use std.io (println)
use std.tls (TlsConfig, ClientIdentity, QuicTlsClient)

fn read_pem(path: String) io -> String {
  match read_to_string(path) {
    .err(_) { "" }
    .ok(s) { s }
  }
}

fn main() io -> Unit {
  let a = args()
  let mode = a[1]
  var cfg = if mode == "insecure" {
    TlsConfig.insecure("localhost")
  } else {
    TlsConfig.with_ca_pem("localhost", read_pem(a[2]))
  }
  cfg.alpn_protocols.push("tase-huddle/1")
  match ClientIdentity.from_ed25519_pem(read_pem(a[3]), read_pem(a[4])) {
    .err(e) { println("CONFIG_FAIL " + e.message) }
    .ok(id) {
      var identity = id
      if mode == "cleared" {
        (inout identity).zeroize()
      }
      match QuicTlsClient.start_with_identity(cfg, Bytes.empty(), identity) {
        .err(e) { println("CONFIG_FAIL " + e.message) }
        .ok(_) { println("UNEXPECTED_OK") }
      }
    }
  }
}
'''

MOVE_PROBE_SRC = r'''
module main
use std.io (println)
use std.tls (ClientIdentity)

fn take_id(id: ClientIdentity) -> ClientIdentity { id }

fn main() io -> Unit {
  let certs: List[Bytes] = List.empty()
  match ClientIdentity.from_ed25519_der(certs, Bytes.empty()) {
    .err(_) { println("never") }
    .ok(id) {
      let a = take_id(id)
      let b = take_id(id)
      println("should-not-compile")
    }
  }
}
'''


def openssl(*args):
    r = run(["openssl", *args])
    assert r.returncode == 0, (args, r.stdout, r.stderr)


def make_creds(td, *, include_invalid=True):
    def p(n):
        return os.path.join(td, n)

    def ext(name, text):
        with open(p(name), "w") as f:
            f.write(text)

    ext("srv_ext.cnf", "subjectAltName=DNS:localhost,IP:127.0.0.1\nbasicConstraints=CA:FALSE\n"
                       "keyUsage=digitalSignature\nextendedKeyUsage=serverAuth\n")
    ext("cli_ext.cnf", "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=clientAuth\n")
    for ca in ("ca1", "ca2"):
        openssl("genpkey", "-algorithm", "ED25519", "-out", p(f"{ca}.key"))
        openssl("req", "-new", "-x509", "-key", p(f"{ca}.key"), "-out", p(f"{ca}.pem"),
                "-days", "2", "-subj", f"/CN=mtls-{ca}",
                "-addext", "basicConstraints=critical,CA:TRUE",
                "-addext", "keyUsage=critical,keyCertSign,cRLSign")
    openssl("genpkey", "-algorithm", "ED25519", "-out", p("srv.key"))
    openssl("req", "-new", "-key", p("srv.key"), "-out", p("srv.csr"), "-subj", "/CN=localhost")
    openssl("x509", "-req", "-in", p("srv.csr"), "-CA", p("ca1.pem"), "-CAkey", p("ca1.key"),
            "-CAcreateserial", "-out", p("srv.pem"), "-days", "2", "-extfile", p("srv_ext.cnf"))
    openssl("genpkey", "-algorithm", "ED25519", "-out", p("cli.key"))
    openssl("req", "-new", "-key", p("cli.key"), "-out", p("cli.csr"), "-subj", "/CN=mtls-client")
    openssl("x509", "-req", "-in", p("cli.csr"), "-CA", p("ca1.pem"), "-CAkey", p("ca1.key"),
            "-CAcreateserial", "-out", p("cli.pem"), "-days", "2", "-extfile", p("cli_ext.cnf"))
    if not include_invalid:
        return p
    openssl("genpkey", "-algorithm", "ED25519", "-out", p("cli2.key"))
    openssl("genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", p("cli_rsa.key"))
    openssl("req", "-new", "-key", p("cli_rsa.key"), "-out", p("cli_rsa.csr"), "-subj", "/CN=rsa-client")
    openssl("x509", "-req", "-in", p("cli_rsa.csr"), "-CA", p("ca1.pem"), "-CAkey", p("ca1.key"),
            "-CAcreateserial", "-out", p("cli_rsa.pem"), "-days", "2", "-extfile", p("cli_ext.cnf"))
    with open(p("garbage.pem"), "w") as f:
        f.write("-----BEGIN CERTIFICATE-----\naGVsbG8gd29ybGQ=\n-----END CERTIFICATE-----\n")
    # Expired leaf: DER-patch plentiful notAfter UTCTime of cli.pem to 2021.
    der = bytearray(base64.b64decode("".join(
        ln.strip() for ln in open(p("cli.pem")) if not ln.startswith("-----"))))
    hits = [i for i in range(len(der) - 14) if der[i] == 0x17 and der[i + 1] == 0x0D and der[i + 14] == 0x5A]
    assert len(hits) >= 2
    na = hits[1] + 2
    der[na:na + 13] = b"210101000000Z"
    b64 = base64.b64encode(bytes(der)).decode()
    with open(p("cli_exp.pem"), "w") as f:
        f.write("-----BEGIN CERTIFICATE-----\n" +
                "\n".join(b64[j:j + 64] for j in range(0, len(b64), 64)) +
                "\n-----END CERTIFICATE-----\n")
    return p


class Server:
    def __init__(self, cert, key, verify_ca=None, cert_required=False, alpn=None):
        self.result = {"peercert": None, "error": None}
        self.lsock = socket.socket()
        self.lsock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.lsock.bind(("127.0.0.1", 0))
        self.lsock.listen(2)
        self.port = self.lsock.getsockname()[1]
        self.thread = threading.Thread(target=self._serve, kwargs=dict(
            cert=cert, key=key, verify_ca=verify_ca, cert_required=cert_required, alpn=alpn), daemon=True)

    def start(self):
        self.thread.start()

    def _serve(self, cert, key, verify_ca, cert_required, alpn):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.maximum_version = ssl.TLSVersion.TLSv1_3
        ctx.load_cert_chain(cert, key)
        if verify_ca:
            ctx.load_verify_locations(cafile=verify_ca)
        ctx.verify_mode = ssl.CERT_REQUIRED if cert_required else ssl.CERT_NONE
        if alpn:
            ctx.set_alpn_protocols(alpn)
        self.lsock.settimeout(25)
        try:
            raw, _ = self.lsock.accept()
            raw.settimeout(15)
            try:
                conn = ctx.wrap_socket(raw, server_side=True)
                self.result["peercert"] = conn.getpeercert()
                conn.recv(4096)
                conn.sendall(b"mtls-ok\n")
                conn.close()
            except Exception as e:
                self.result["error"] = f"{type(e).__name__}: {e}"
                raw.close()
        except Exception as e:
            self.result["error"] = self.result["error"] or f"{type(e).__name__}: {e}"
        finally:
            self.lsock.close()

    def join(self):
        self.thread.join(30)
        return self.result


def peercert_cn(pc):
    if not pc:
        return ""
    for rdn in pc.get("subject", ()):
        for k, v in rdn:
            if k == "commonName":
                return v
    return ""


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", default="./build/sweat-stage2")
    args = ap.parse_args()
    compiler = os.path.abspath(args.compiler)
    if not os.path.exists(compiler):
        print(f"Compiler not found: {compiler}", file=sys.stderr)
        sys.exit(2)

    with tempfile.TemporaryDirectory(prefix="sweat_mtls_") as td:
        p = make_creds(td)

        def build(name, src):
            sp = os.path.join(td, f"{name}.swt")
            bp = os.path.join(td, name)
            with open(sp, "w") as f:
                f.write(src)
            r = run([compiler, "build", sp, "--forbid-unsafe", "--deny-unused-must-use", "-o", bp, "--human"])
            assert r.returncode == 0, (name, r.stdout, r.stderr)
            return bp

        client = build("mtls_client", CLIENT_SRC)
        quic_refusal = build("quic_refusal", QUIC_REFUSAL_SRC)

        def run_client(*a):
            r = run([client, *a], timeout=25)
            return r.stdout.strip()

        def serve_and_run(client_args, **srv_kw):
            srv = Server(p("srv.pem"), p("srv.key"), **srv_kw)
            srv.start()
            out = run_client(*client_args(srv.port))
            return out, srv.join()

        # Move-only: a second by-value use of a consumed identity must fail.
        probe_src = os.path.join(td, "move_probe.swt")
        with open(probe_src, "w") as f:
            f.write(MOVE_PROBE_SRC)
        r = run([compiler, "build", probe_src, "--forbid-unsafe", "--deny-unused-must-use",
                 "-o", os.path.join(td, "move_probe"), "--human"])
        check(r.returncode != 0 and "E1044" in (r.stdout + r.stderr), "ClientIdentity is move-only",
              f"rc={r.returncode}")

        # Authenticated success against a server requiring a client cert.
        out, res = serve_and_run(
            lambda port: ["mtls", str(port), "localhost", p("ca1.pem"), p("cli.pem"), p("cli.key"), "tase-huddle/1"],
            verify_ca=p("ca1.pem"), cert_required=True, alpn=["tase-huddle/1"])
        check(out.startswith("OK ") and "mtls-ok" in out and "peer_cn=localhost" in out
              and "alpn=tase-huddle/1" in out, "mTLS success (peer name, ALPN)", out)
        check(peercert_cn(res["peercert"]) == "mtls-client", "server sees client CN", str(res))

        # Direct PKCS#8 DER construction succeeds the same way.
        out, res = serve_and_run(
            lambda port: ["pkcs8", str(port), "localhost", p("ca1.pem"), p("cli.pem"), p("cli.key"), "tase-huddle/1"],
            verify_ca=p("ca1.pem"), cert_required=True, alpn=["tase-huddle/1"])
        check(out.startswith("OK "), "mTLS via PKCS#8 DER constructor", out)

        # Identity configured but server does not request it: refuse, no downgrade.
        out, res = serve_and_run(
            lambda port: ["mtls", str(port), "localhost", p("ca1.pem"), p("cli.pem"), p("cli.key"), "tase-huddle/1"],
            cert_required=False, alpn=["tase-huddle/1"])
        check(out.startswith("FAIL") and "did not request" in out, "no-request identity refused", out)

        # Missing identity against a requiring server, and legacy plain TLS.
        out, res = serve_and_run(
            lambda port: ["noidentity", str(port), "localhost", p("ca1.pem"), "", "", "tase-huddle/1"],
            verify_ca=p("ca1.pem"), cert_required=True, alpn=["tase-huddle/1"])
        check(out.startswith("FAIL"), "missing client cert rejected", out)
        out, res = serve_and_run(
            lambda port: ["noidentity", str(port), "localhost", p("ca1.pem"), "", "", "tase-huddle/1"],
            cert_required=False, alpn=["tase-huddle/1"])
        check(out.startswith("OK "), "legacy no-identity TLS still works", out)

        # Wrong trust root and wrong authenticated peer name.
        out, res = serve_and_run(
            lambda port: ["mtls", str(port), "localhost", p("ca2.pem"), p("cli.pem"), p("cli.key"), "tase-huddle/1"],
            cert_required=False, alpn=["tase-huddle/1"])
        check(out.startswith("FAIL"), "wrong CA rejected", out)
        out, res = serve_and_run(
            lambda port: ["mtls", str(port), "wrong.example", p("ca1.pem"), p("cli.pem"), p("cli.key"), "tase-huddle/1"],
            cert_required=False, alpn=["tase-huddle/1"])
        check(out.startswith("FAIL"), "wrong server name rejected", out)

        # ALPN: an unoffered protocol is never accepted.
        out, res = serve_and_run(
            lambda port: ["mtls", str(port), "localhost", p("ca1.pem"), p("cli.pem"), p("cli.key"), "tase-huddle/1"],
            verify_ca=p("ca1.pem"), cert_required=True, alpn=["other/1"])
        check(out.startswith("FAIL") or "alpn= " in out, "ALPN mismatch not accepted", out)

        # Config refusals (no successful handshake expected).
        out, res = serve_and_run(
            lambda port: ["insecure", str(port), "localhost", p("ca1.pem"), p("cli.pem"), p("cli.key"), "tase-huddle/1"],
            verify_ca=p("ca1.pem"), cert_required=True, alpn=["tase-huddle/1"])
        check(out.startswith("FAIL") and "requires verified server authentication" in out,
              "insecure config + identity refused", out)
        out = run_client("cleared", "1", "localhost", p("ca1.pem"), p("cli.pem"), p("cli.key"), "tase-huddle/1")
        check(out.startswith("FAIL") and "absent or cleared" in out, "cleared identity refused", out)
        out = run_client("mtls", "1", "localhost", p("ca1.pem"), p("cli_rsa.pem"), p("cli_rsa.key"), "tase-huddle/1")
        check(out.startswith("CONFIG_FAIL"), "RSA client key unsupported", out)
        out = run_client("mtls", "1", "localhost", p("ca1.pem"), p("cli.pem"), p("cli2.key"), "tase-huddle/1")
        check(out.startswith("CONFIG_FAIL"), "mismatched client key rejected", out)
        out = run_client("mtls", "1", "localhost", p("ca1.pem"), p("garbage.pem"), p("cli.key"), "tase-huddle/1")
        check(out.startswith("CONFIG_FAIL"), "invalid certificate rejected", out)
        out = run_client("mtls", "1", "localhost", p("ca1.pem"), p("cli_exp.pem"), p("cli.key"), "tase-huddle/1")
        check(out.startswith("CONFIG_FAIL"), "expired certificate rejected", out)

        # QUIC: identity with insecure or cleared credentials is refused
        # at construction (full-flight QUIC mTLS needs a requesting server).
        r = run([quic_refusal, "insecure", p("ca1.pem"), p("cli.pem"), p("cli.key")], timeout=25)
        check(r.stdout.strip().startswith("CONFIG_FAIL"), "QUIC insecure identity refused", r.stdout)
        r = run([quic_refusal, "cleared", p("ca1.pem"), p("cli.pem"), p("cli.key")], timeout=25)
        check(r.stdout.strip().startswith("CONFIG_FAIL"), "QUIC cleared identity refused", r.stdout)

    print(f"\nMTLS SUMMARY: {PASS} passed, {FAIL} failed")
    sys.exit(0 if FAIL == 0 else 1)


if __name__ == "__main__":
    main()
