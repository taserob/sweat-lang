#!/usr/bin/env python3
"""Optional OpenSSL-backed P-256 client-certificate (mTLS) tests (GAP-06).

Disposable credentials are generated per run with the openssl CLI and used
only on loopback. The Sweat client under test selects the provider
explicitly (`ClientIdentity.from_openssl_p256_*`), built with
`--features openssl-p256 --link-c -lcrypto` on Linux x86_64; OpenSSL is the
independent peer (Python ssl server, `openssl s_server`, and the QUIC
fixture) that issues CertificateRequest and verifies CertificateVerify.
Also covers clean construction failures (strict PKCS#8 import: trailing
bytes, oversized DER, traditional SEC1, wrong family, provider
private/pairwise mismatch), the feature-off stub (default zero-libc
build), and scheme refusal (no downgrade).

Skips with a clear message when libcrypto / the openssl CLI is unavailable.
"""

import argparse
import base64
import ctypes
import os
import platform
import select
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time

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

fn one_connect_id(port: U32, cfg: TlsConfig, ref identity: ClientIdentity) io fails IoError -> String {
  var tls = TlsStream.connect_ipv4_with_identity(127u8, 0u8, 0u8, 1u8, port, cfg, identity)?
  (inout tls).write_all("GET / HTTP/1.0\r\nHost: localhost\r\n\r\n")?
  let body = (inout tls).read_chunk()?
  let out = "OK peer_cn=" + tls.peer_cn + " body=" + body
  (inout tls).close()
  out
}

fn make_identity(mode: String, cert_path: String, key_path: String) io fails IoError -> ClientIdentity {
  if mode == "trailing" || mode == "oversized" {
    match pem_decode_private_key(read_pem(key_path)) {
      .none { fail IoError(code: 22, message: "no pkcs8 der") }
      .some(der) {
        var d2 = der
        if mode == "trailing" {
          d2.push(0u8)
        } else {
          var i = 0usize
          while i < 20000usize { d2.push(0u8); i += 1usize }
        }
        ClientIdentity.from_openssl_p256_pkcs8_der(pem_decode_certs(read_pem(cert_path)), d2)?
      }
    }
  } else if mode == "pkcs8" {
    match pem_decode_private_key(read_pem(key_path)) {
      .none { fail IoError(code: 22, message: "no pkcs8 der") }
      .some(der) { ClientIdentity.from_openssl_p256_pkcs8_der(pem_decode_certs(read_pem(cert_path)), der)? }
    }
  } else {
    ClientIdentity.from_openssl_p256_pem(read_pem(cert_path), read_pem(key_path))?
  }
}

fn run() io -> String {
  let a = args()
  if a.len() < 6usize { return "FAIL args" }
  let mode = a[1]
  var port = 0u32
  match a[2].parse_int() {
    .none { return "FAIL port" }
    .some(v) { port = to_u32(v) }
  }
  var cfg = TlsConfig.with_ca_pem("localhost", read_pem(a[3]))
  if mode == "insecure" {
    cfg = TlsConfig.insecure("localhost")
  }
  match make_identity(mode, a[4], a[5]) {
    .err(e) { "CONFIG_FAIL " + e.message }
    .ok(id) {
      var identity = id
      if mode == "cleared" {
        identity.zeroize()
      }
      match one_connect_id(port, cfg, identity) {
        .err(e) { "FAIL " + e.message }
        .ok(s) { s }
      }
    }
  }
}

fn main() io -> Unit {
  println(run())
}
'''

QUIC_CLIENT_SRC = r'''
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
  match ClientIdentity.from_openssl_p256_pem(read_pem(a[3]), read_pem(a[4])) {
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


def openssl(*args):
    r = run(["openssl", *args])
    assert r.returncode == 0, (args, r.stdout, r.stderr)


def make_creds(td):
    def p(n):
        return os.path.join(td, n)

    def ext(name, text):
        with open(p(name), "w") as f:
            f.write(text)

    ext("srv_ext.cnf", "subjectAltName=DNS:localhost,IP:127.0.0.1\nbasicConstraints=CA:FALSE\n"
                       "keyUsage=digitalSignature\nextendedKeyUsage=serverAuth\n")
    ext("cli_ext.cnf", "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=clientAuth\n")
    openssl("genpkey", "-algorithm", "ED25519", "-out", p("ca.key"))
    openssl("req", "-new", "-x509", "-key", p("ca.key"), "-out", p("ca.pem"),
            "-days", "2", "-subj", "/CN=p256-mtls-ca",
            "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign")
    openssl("genpkey", "-algorithm", "ED25519", "-out", p("srv.key"))
    openssl("req", "-new", "-key", p("srv.key"), "-out", p("srv.csr"), "-subj", "/CN=localhost")
    openssl("x509", "-req", "-in", p("srv.csr"), "-CA", p("ca.pem"), "-CAkey", p("ca.key"),
            "-CAcreateserial", "-out", p("srv.pem"), "-days", "2", "-extfile", p("srv_ext.cnf"))
    # P-256 client leaf + key, a second P-256 key, a P-384 pair, an Ed25519 pair.
    openssl("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-out", p("cli256.key"))
    openssl("req", "-new", "-key", p("cli256.key"), "-out", p("cli256.csr"), "-subj", "/CN=p256-client")
    openssl("x509", "-req", "-in", p("cli256.csr"), "-CA", p("ca.pem"), "-CAkey", p("ca.key"),
            "-CAcreateserial", "-out", p("cli256.pem"), "-days", "2", "-extfile", p("cli_ext.cnf"))
    openssl("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-out", p("cli256other.key"))
    openssl("req", "-new", "-key", p("cli256other.key"), "-out", p("cli256other.csr"), "-subj", "/CN=p256-other")
    openssl("x509", "-req", "-in", p("cli256other.csr"), "-CA", p("ca.pem"), "-CAkey", p("ca.key"),
            "-CAcreateserial", "-out", p("cli256other.pem"), "-days", "2", "-extfile", p("cli_ext.cnf"))
    # Same cli256 key material in traditional SEC1 ("BEGIN EC PRIVATE KEY").
    openssl("ec", "-in", p("cli256.key"), "-out", p("cli256_sec1.key"))
    openssl("genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", p("cli_rsa.key"))
    # Tampered PKCS#8: cli256 private scalar with cli256other's public point
    # substituted (leaf pub then matches cli256other.pem, so only the
    # provider pairwise check can reject it).
    def pub_point(keypath):
        derpath = keypath + ".pub.der"
        openssl("pkey", "-in", keypath, "-pubout", "-outform", "DER", "-out", derpath)
        spki = open(derpath, "rb").read()
        i = spki.find(b"\x00\x04")
        assert i >= 0
        return spki[i + 1:i + 66]

    def pem_der(path):
        return base64.b64decode("".join(
            ln.strip() for ln in open(path) if not ln.startswith("-----")))

    own_point = pub_point(p("cli256.key"))
    other_point = pub_point(p("cli256other.key"))
    kder = pem_der(p("cli256.key"))
    assert kder.count(own_point) == 1 and other_point not in kder
    tampered = kder.replace(own_point, other_point)
    tb64 = base64.b64encode(tampered).decode()
    with open(p("cli256_tampered.key"), "w") as f:
        f.write("-----BEGIN PRIVATE KEY-----\n" +
                "\n".join(tb64[j:j + 64] for j in range(0, len(tb64), 64)) +
                "\n-----END PRIVATE KEY-----\n")
    openssl("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:secp384r1", "-out", p("cli384.key"))
    openssl("req", "-new", "-key", p("cli384.key"), "-out", p("cli384.csr"), "-subj", "/CN=p384-client")
    openssl("x509", "-req", "-in", p("cli384.csr"), "-CA", p("ca.pem"), "-CAkey", p("ca.key"),
            "-CAcreateserial", "-out", p("cli384.pem"), "-days", "2", "-extfile", p("cli_ext.cnf"))
    openssl("genpkey", "-algorithm", "ED25519", "-out", p("cli25519.key"))
    openssl("req", "-new", "-key", p("cli25519.key"), "-out", p("cli25519.csr"), "-subj", "/CN=ed25519-client")
    openssl("x509", "-req", "-in", p("cli25519.csr"), "-CA", p("ca.pem"), "-CAkey", p("ca.key"),
            "-CAcreateserial", "-out", p("cli25519.pem"), "-days", "2", "-extfile", p("cli_ext.cnf"))
    with open(p("garbage.pem"), "w") as f:
        f.write("-----BEGIN CERTIFICATE-----\naGVsbG8gd29ybGQ=\n-----END CERTIFICATE-----\n")
    # Expired leaf: DER-patch the notAfter UTCTime of cli256.pem to 2021.
    der = bytearray(base64.b64decode("".join(
        ln.strip() for ln in open(p("cli256.pem")) if not ln.startswith("-----"))))
    hits = [i for i in range(len(der) - 14) if der[i] == 0x17 and der[i + 1] == 0x0D and der[i + 14] == 0x5A]
    assert len(hits) >= 2
    na = hits[1] + 2
    der[na:na + 13] = b"210101000000Z"
    b64 = base64.b64encode(bytes(der)).decode()
    with open(p("cli256_exp.pem"), "w") as f:
        f.write("-----BEGIN CERTIFICATE-----\n" +
                "\n".join(b64[j:j + 64] for j in range(0, len(b64), 64)) +
                "\n-----END CERTIFICATE-----\n")
    return p


class Server:
    def __init__(self, cert, key, verify_ca=None, cert_required=False):
        self.result = {"peercert": None, "error": None}
        self.lsock = socket.socket()
        self.lsock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.lsock.bind(("127.0.0.1", 0))
        self.lsock.listen(2)
        self.port = self.lsock.getsockname()[1]
        self.thread = threading.Thread(target=self._serve, kwargs=dict(
            cert=cert, key=key, verify_ca=verify_ca, cert_required=cert_required), daemon=True)

    def start(self):
        self.thread.start()

    def _serve(self, cert, key, verify_ca, cert_required):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.maximum_version = ssl.TLSVersion.TLSv1_3
        ctx.load_cert_chain(cert, key)
        if verify_ca:
            ctx.load_verify_locations(cafile=verify_ca)
        ctx.verify_mode = ssl.CERT_REQUIRED if cert_required else ssl.CERT_NONE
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


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", default="./build/sweat-stage2")
    args = ap.parse_args()
    compiler = os.path.abspath(args.compiler)
    if not os.path.exists(compiler):
        print(f"Compiler not found: {compiler}", file=sys.stderr)
        sys.exit(2)
    if platform.system() != "Linux" or platform.machine() != "x86_64":
        print("  [SKIP] P-256 adapter requires a Linux x86-64 host")
        return
    if not shutil.which("openssl"):
        print("  [SKIP] openssl CLI unavailable")
        print("\nMTLS P256 OPENSSL SUMMARY: 0 passed, 0 failed (skipped)")
        return
    try:
        lib = ctypes.CDLL("libcrypto.so")
        if not hasattr(lib, "EVP_PKEY_CTX_new_from_pkey"):
            print("  [SKIP] OpenSSL 3 required")
            return
    except OSError:
        print("  [SKIP] OpenSSL link library unavailable")
        print("\nMTLS P256 OPENSSL SUMMARY: 0 passed, 0 failed (skipped)")
        return

    feat = ["--features", "openssl-p256", "--link-c", "-lcrypto"]
    with tempfile.TemporaryDirectory(prefix="sweat_mtls_p256_") as td:
        p = make_creds(td)

        def build(name, src, extra):
            sp = os.path.join(td, f"{name}.swt")
            bp = os.path.join(td, name)
            with open(sp, "w") as f:
                f.write(src)
            r = run([compiler, "build", sp, "--forbid-unsafe", "--deny-unused-must-use",
                     "-o", bp, "--human", *extra])
            assert r.returncode == 0, (name, r.stdout, r.stderr)
            return bp

        client = build("mtls_p256_client", CLIENT_SRC, feat)

        def run_client(*a):
            r = run([client, *a], timeout=25)
            assert r.returncode == 0, (r.returncode, r.stdout, r.stderr)
            return r.stdout.strip()

        def serve_and_run(client_args, **srv_kw):
            srv = Server(p("srv.pem"), p("srv.key"), **srv_kw)
            srv.start()
            out = run_client(*client_args(srv.port))
            return out, srv.join()

        # Authenticated success against a server requiring a client cert.
        out, res = serve_and_run(
            lambda port: ["pem", str(port), p("ca.pem"), p("cli256.pem"), p("cli256.key")],
            verify_ca=p("ca.pem"), cert_required=True)
        check(out.startswith("OK ") and "mtls-ok" in out and "peer_cn=localhost" in out,
              "P-256 mTLS success (PEM constructor)", out)
        check(peercert_cn(res["peercert"]) == "p256-client", "server sees P-256 client CN", str(res))

        out, res = serve_and_run(
            lambda port: ["pkcs8", str(port), p("ca.pem"), p("cli256.pem"), p("cli256.key")],
            verify_ca=p("ca.pem"), cert_required=True)
        check(out.startswith("OK "), "P-256 mTLS via PKCS#8 DER constructor", out)

        # Insecure configuration with an identity is refused before credentials.
        out, res = serve_and_run(
            lambda port: ["insecure", str(port), p("ca.pem"), p("cli256.pem"), p("cli256.key")],
            verify_ca=p("ca.pem"), cert_required=True)
        check(out.startswith("FAIL") and "requires verified server authentication" in out,
              "insecure config + P-256 identity refused", out)

        # Cleared identity is refused without any downgrade.
        out = run_client("cleared", "1", p("ca.pem"), p("cli256.pem"), p("cli256.key"))
        check(out.startswith("FAIL") and "absent or cleared" in out, "cleared P-256 identity refused", out)

        # Construction failures: mismatched / wrong-curve / wrong-leaf / expired / garbage.
        out = run_client("pem", "1", p("ca.pem"), p("cli256.pem"), p("cli256other.key"))
        check(out.startswith("CONFIG_FAIL"), "mismatched P-256 key rejected", out)
        out = run_client("pem", "1", p("ca.pem"), p("cli384.pem"), p("cli384.key"))
        check(out.startswith("CONFIG_FAIL"), "P-384 key+leaf rejected (P-256 only)", out)
        out = run_client("pem", "1", p("ca.pem"), p("cli384.pem"), p("cli256.key"))
        check(out.startswith("CONFIG_FAIL"), "P-256 key with P-384 leaf rejected", out)
        out = run_client("pem", "1", p("ca.pem"), p("cli25519.pem"), p("cli256.key"))
        check(out.startswith("CONFIG_FAIL"), "P-256 key with Ed25519 leaf rejected", out)
        out = run_client("pem", "1", p("ca.pem"), p("cli256_exp.pem"), p("cli256.key"))
        check(out.startswith("CONFIG_FAIL"), "expired P-256 leaf rejected", out)
        out = run_client("pem", "1", p("ca.pem"), p("garbage.pem"), p("cli256.key"))
        check(out.startswith("CONFIG_FAIL"), "garbage certificate rejected", out)
        # Strict PKCS#8 import (provider decoder + exact consumption + checks).
        out = run_client("trailing", "1", p("ca.pem"), p("cli256.pem"), p("cli256.key"))
        check(out.startswith("CONFIG_FAIL"), "trailing garbage after PKCS#8 rejected", out)
        out = run_client("oversized", "1", p("ca.pem"), p("cli256.pem"), p("cli256.key"))
        check(out.startswith("CONFIG_FAIL"), "oversized PKCS#8 DER rejected", out)
        with open(p("cli256.key")) as source, open(p("oversized.pem"), "w") as dest:
            dest.write(" " * 32768 + source.read())
        out = run_client("pem", "1", p("ca.pem"), p("cli256.pem"), p("oversized.pem"))
        check(out.startswith("CONFIG_FAIL") and "32 KiB" in out, "oversized PEM refused before decoding", out)
        out = run_client("pem", "1", p("ca.pem"), p("cli256.pem"), p("cli256_sec1.key"))
        check(out.startswith("CONFIG_FAIL"), "traditional SEC1 key rejected", out)
        out = run_client("pem", "1", p("ca.pem"), p("cli256.pem"), p("cli_rsa.key"))
        check(out.startswith("CONFIG_FAIL"), "RSA key rejected (wrong family)", out)
        out = run_client("pem", "1", p("ca.pem"), p("cli256other.pem"), p("cli256_tampered.key"))
        check(out.startswith("CONFIG_FAIL"), "priv/pub mismatch rejected (pairwise check)", out)

        # openssl s_server: scheme negotiation for client authentication.
        help_out = run(["openssl", "s_server", "-help"])
        if "client_sigalgs" in (help_out.stdout + help_out.stderr):
            def s_server_exchange(sigalgs):
                port = free_port()
                logpath = os.path.join(td, f"sserver_{sigalgs.replace('/', '_')}.log")
                with open(logpath, "w") as log:
                    proc = subprocess.Popen(
                        ["openssl", "s_server", "-accept", f"127.0.0.1:{port}", "-tls1_3",
                         "-cert", p("srv.pem"), "-key", p("srv.key"), "-CAfile", p("ca.pem"),
                         "-Verify", "1", "-verify_return_error", "-naccept", "1",
                         "-client_sigalgs", sigalgs],
                        stdin=subprocess.PIPE, stdout=log, stderr=subprocess.STDOUT, text=True)
                    try:
                        time.sleep(1.0)
                        cproc = subprocess.Popen(
                            [client, "pem", str(port), p("ca.pem"), p("cli256.pem"), p("cli256.key")],
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                        time.sleep(0.5)
                        try:
                            proc.stdin.write("hello\n")
                            proc.stdin.flush()
                        except BrokenPipeError:
                            pass
                        out = cproc.communicate(timeout=15)[0].strip()
                        try:
                            proc.stdin.close()
                        except BrokenPipeError:
                            pass
                        proc.wait(timeout=10)
                    finally:
                        if proc.poll() is None:
                            proc.kill()
                            proc.wait(timeout=10)
                with open(logpath) as f:
                    return out, f.read()

            out, log = s_server_exchange("ecdsa_secp256r1_sha256")
            check(out.startswith("OK ") and "CN=p256-client" in log and "verify return:1" in log,
                  "s_server accepts ecdsa_secp256r1_sha256 client auth", f"{out} :: {log[-400:]}")
            out, log = s_server_exchange("Ed25519")
            check(out.startswith("FAIL") and "does not accept" in out,
                  "s_server offering only Ed25519 refused (no downgrade)", out)
        else:
            print("  [SKIP] openssl s_server lacks -client_sigalgs (scheme checks skipped)")

        # Feature-off build: stub fails cleanly, binary stays zero-libc static.
        plain = build("mtls_p256_client_plain", CLIENT_SRC, [])
        r = run([plain, "pem", "1", p("ca.pem"), p("cli256.pem"), p("cli256.key")], timeout=25)
        check(r.stdout.strip().startswith("CONFIG_FAIL") and "openssl-p256" in r.stdout,
              "default build rejects P-256 constructor (stub)", r.stdout.strip())
        if shutil.which("readelf"):
            rr = run(["readelf", "-l", plain])
            check("INTERP" not in rr.stdout, "default build has no PT_INTERP", rr.stdout[:200])

        # QUIC loopback against the OpenSSL fixture peer (best effort by libssl).
        try:
            library = ctypes.CDLL("libssl.so")
            quic_ok = hasattr(library, "OSSL_QUIC_server_method")
        except OSError:
            quic_ok = False
        if quic_ok:
            quic_client = build("quic_p256_client", QUIC_CLIENT_SRC, feat)
            fixtures = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures", "quic")
            server_bin = os.path.join(td, "openssl_quic_p256_server")
            r = run([compiler, "build", os.path.join(fixtures, "openssl_server.swt"),
                     "--no-cache", "--human", "--link-c", "-lssl", "-lcrypto", "-o", server_bin])
            assert r.returncode == 0, (r.stdout, r.stderr)
            proc = subprocess.Popen([server_bin, p("srv.pem"), p("srv.key"), "mtls", p("ca.pem")],
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            try:
                ready, _, _ = select.select([proc.stdout], [], [], 10)
                assert ready, "QUIC server did not start"
                line = proc.stdout.readline().strip()
                assert line.startswith("PORT="), line
                r = run([quic_client, line[5:], p("ca.pem"), p("cli256.pem"), p("cli256.key")], timeout=30)
                out = r.stdout.strip()
                try:
                    so, se = proc.communicate(timeout=10)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    so, se = proc.communicate(timeout=10)
                check(out.startswith("QUIC_MTLS_OK alpn=sweat") and "peer reply" in out
                      and proc.returncode == 0 and "CLIENT_CERT_OK" in so and "OPENSSL_VERIFIED" in so,
                      "QUIC P-256 mTLS success vs OpenSSL", f"{out} {so} {se}")
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=10)
        else:
            print("  [SKIP] OpenSSL library lacks QUIC server support (QUIC check skipped)")

    print(f"\nMTLS P256 OPENSSL SUMMARY: {PASS} passed, {FAIL} failed")
    sys.exit(0 if FAIL == 0 else 1)


if __name__ == "__main__":
    main()
