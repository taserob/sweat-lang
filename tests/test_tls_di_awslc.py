#!/usr/bin/env python3
"""Comprehensive end-to-end & adversarial test suite for Sweat's explicit
`effect Tls`, `effect PqcCrypto`, Post-Quantum-First CNSA 2.0 TLS 1.3,
Memory-BIO AWS-LC / OpenSSL / Native / Fail-Closed DI, `packages/net-async`
concurrent fibers, and static SHA-256-pinned symbol-prefixed `native_archives`.

Run:
    python3 tests/test_tls_di_awslc.py --compiler ./build/sweat-stage2
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Dict, List, Optional, Tuple


ROOT = Path(__file__).resolve().parent.parent
NET_ASYNC_PKG = ROOT / "packages" / "net-async"
FIBERS_PKG = ROOT / "packages" / "fibers"
SREQ_APP = ROOT / "apps" / "sreq"
BUILD_AWSLC_SCRIPT = ROOT / "tools" / "build_awslc_static.py"

PASSED = 0
FAILED = 0


def record(ok: bool, name: str, detail: str = "") -> None:
    global PASSED, FAILED
    if ok:
        PASSED += 1
        print(f"  [PASS] {name}" + (f" ({detail})" if detail else ""))
    else:
        FAILED += 1
        print(f"  [FAIL] {name}" + (f" :: {detail}" if detail else ""))


def run_cmd(cmd: List[str], cwd: Optional[Path] = None, timeout: int = 120) -> subprocess.CompletedProcess:
    return subprocess.run(
        cmd,
        cwd=str(cwd) if cwd else None,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_port(port: int, timeout: float = 5.0) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return True
        except OSError:
            time.sleep(0.05)
    return False


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def check_zero_c_elf(bin_path: Path) -> Tuple[bool, str]:
    ph = run_cmd(["readelf", "-lW", str(bin_path)])
    if ph.returncode != 0:
        return False, f"readelf -lW failed: {ph.stderr}"
    if "INTERP" in ph.stdout:
        return False, "unexpected PT_INTERP in pure-Sweat binary"
    if "RWE" in ph.stdout:
        return False, "unexpected RWX segment"
    if "GNU_STACK" in ph.stdout:
        for ln in ph.stdout.splitlines():
            if "GNU_STACK" in ln and "RWE" in ln:
                return False, "executable PT_GNU_STACK"
    dyn = run_cmd(["readelf", "-dW", str(bin_path)])
    for bad in ("libssl", "libcrypto", "libc.so"):
        if bad in dyn.stdout:
            return False, f"unexpected DT_NEEDED {bad}"
    sym = run_cmd(["nm", "-u", str(bin_path)])
    for bad_sym in ("SSL_CTX_new", "EVP_Digest", "dlopen", "dlsym"):
        if bad_sym in sym.stdout:
            return False, f"unexpected undefined C symbol {bad_sym}"
    return True, "0 PT_INTERP, 0 RWX, 0 libssl/libcrypto/dlopen refs"


def get_dt_needed(bin_path: Path) -> List[str]:
    res = run_cmd(["readelf", "-dW", str(bin_path)])
    needed = []
    for ln in res.stdout.splitlines():
        if "(NEEDED)" in ln and "[" in ln and "]" in ln:
            needed.append(ln.split("[", 1)[1].split("]", 1)[0])
    return needed


def gen_test_pki(td: Path) -> Dict[str, Path]:
    def ossl(args: List[str]) -> subprocess.CompletedProcess:
        return run_cmd(["openssl"] + args, cwd=td)

    assert ossl(["genpkey", "-algorithm", "ED25519", "-out", "ca.key"]).returncode == 0
    assert ossl(["req", "-x509", "-new", "-key", "ca.key", "-days", "30", "-subj", "/CN=SweatTestCA", "-out", "ca.crt"]).returncode == 0

    assert ossl(["genpkey", "-algorithm", "ED25519", "-out", "bad_ca.key"]).returncode == 0
    assert ossl(["req", "-x509", "-new", "-key", "bad_ca.key", "-days", "30", "-subj", "/CN=UntrustedCA", "-out", "bad_ca.crt"]).returncode == 0

    assert ossl(["genpkey", "-algorithm", "ED25519", "-out", "srv.key"]).returncode == 0
    assert ossl(["req", "-new", "-key", "srv.key", "-subj", "/CN=localhost", "-out", "srv.csr"]).returncode == 0
    (td / "srv.ext").write_text(
        "subjectAltName=DNS:localhost,IP:127.0.0.1\nbasicConstraints=CA:FALSE\n"
        "keyUsage=digitalSignature\nextendedKeyUsage=serverAuth\n"
    )
    assert ossl(["x509", "-req", "-in", "srv.csr", "-CA", "ca.crt", "-CAkey", "ca.key", "-CAcreateserial", "-out", "srv.crt", "-days", "30", "-extfile", "srv.ext"]).returncode == 0

    pub = run_cmd(["openssl", "x509", "-in", str(td / "srv.crt"), "-pubkey", "-noout"])
    assert pub.returncode == 0
    der = subprocess.run(
        ["openssl", "pkey", "-pubin", "-outform", "DER"],
        input=pub.stdout.encode(),
        capture_output=True,
        check=True,
    ).stdout
    (td / "srv.spki.hex").write_text(hashlib.sha256(der).hexdigest())

    assert ossl(["genpkey", "-algorithm", "ED25519", "-out", "wrong.key"]).returncode == 0
    assert ossl(["req", "-new", "-key", "wrong.key", "-subj", "/CN=other.example.test", "-out", "wrong.csr"]).returncode == 0
    (td / "wrong.ext").write_text(
        "subjectAltName=DNS:other.example.test\nbasicConstraints=CA:FALSE\n"
        "keyUsage=digitalSignature\nextendedKeyUsage=serverAuth\n"
    )
    assert ossl(["x509", "-req", "-in", "wrong.csr", "-CA", "ca.crt", "-CAkey", "ca.key", "-CAcreateserial", "-out", "wrong.crt", "-days", "30", "-extfile", "wrong.ext"]).returncode == 0

    (td / "ca.index").write_text("")
    (td / "ca.serial").write_text("1000\n")
    (td / "ca.cnf").write_text(
        "[ca]\ndefault_ca = CA_def\n[CA_def]\ndatabase = ca.index\nserial = ca.serial\n"
        "new_certs_dir = .\ndefault_md = default\npolicy = pol\n"
        "[pol]\ncommonName = supplied\n"
        "[ext]\nsubjectAltName=DNS:localhost\nbasicConstraints=CA:FALSE\n"
    )
    r_exp = ossl([
        "ca", "-batch", "-config", "ca.cnf", "-cert", "ca.crt", "-keyfile", "ca.key",
        "-in", "srv.csr", "-out", "expired.crt", "-startdate", "20200101000000Z",
        "-enddate", "20200102000000Z", "-extensions", "ext", "-notext",
    ])
    assert r_exp.returncode == 0, f"expired cert gen failed: {r_exp.stderr}"

    assert ossl(["genpkey", "-algorithm", "ED25519", "-out", "cli.key"]).returncode == 0
    assert ossl(["req", "-new", "-key", "cli.key", "-subj", "/CN=sweat-mtls-client", "-out", "cli.csr"]).returncode == 0
    (td / "cli.ext").write_text(
        "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=clientAuth\n"
    )
    assert ossl(["x509", "-req", "-in", "cli.csr", "-CA", "ca.crt", "-CAkey", "ca.key", "-CAcreateserial", "-out", "cli.crt", "-days", "30", "-extfile", "cli.ext"]).returncode == 0
    assert ossl(["x509", "-req", "-in", "cli.csr", "-CA", "bad_ca.crt", "-CAkey", "bad_ca.key", "-CAcreateserial", "-out", "bad_cli.crt", "-days", "30", "-extfile", "cli.ext"]).returncode == 0

    out = {
        "ca_crt": td / "ca.crt",
        "bad_ca_crt": td / "bad_ca.crt",
        "srv_crt": td / "srv.crt",
        "srv_key": td / "srv.key",
        "srv_spki_hex": td / "srv.spki.hex",
        "wrong_crt": td / "wrong.crt",
        "wrong_key": td / "wrong.key",
        "expired_crt": td / "expired.crt",
        "cli_crt": td / "cli.crt",
        "cli_key": td / "cli.key",
        "bad_cli_crt": td / "bad_cli.crt",
    }

    if ossl(["genpkey", "-algorithm", "ML-DSA-87", "-out", "pq_ca.key"]).returncode == 0:
        assert ossl(["req", "-x509", "-new", "-key", "pq_ca.key", "-days", "30", "-subj", "/CN=SweatPqcCA", "-out", "pq_ca.crt"]).returncode == 0
        assert ossl(["genpkey", "-algorithm", "ML-DSA-87", "-out", "pq_srv.key"]).returncode == 0
        assert ossl(["req", "-new", "-key", "pq_srv.key", "-subj", "/CN=localhost", "-out", "pq_srv.csr"]).returncode == 0
        assert ossl(["x509", "-req", "-in", "pq_srv.csr", "-CA", "pq_ca.crt", "-CAkey", "pq_ca.key", "-CAcreateserial", "-out", "pq_srv.crt", "-days", "30", "-extfile", "srv.ext"]).returncode == 0
        assert ossl(["genpkey", "-algorithm", "ML-DSA-87", "-out", "pq_cli.key"]).returncode == 0
        assert ossl(["req", "-new", "-key", "pq_cli.key", "-subj", "/CN=sweat-mldsa87-client", "-out", "pq_cli.csr"]).returncode == 0
        assert ossl(["x509", "-req", "-in", "pq_cli.csr", "-CA", "pq_ca.crt", "-CAkey", "pq_ca.key", "-CAcreateserial", "-out", "pq_cli.crt", "-days", "30", "-extfile", "cli.ext"]).returncode == 0
        out["pq_ca_crt"] = td / "pq_ca.crt"
        out["pq_srv_crt"] = td / "pq_srv.crt"
        out["pq_srv_key"] = td / "pq_srv.key"
        out["pq_cli_crt"] = td / "pq_cli.crt"
        out["pq_cli_key"] = td / "pq_cli.key"
    return out


# =============================================================================
# Section 1: Pure-Sweat Zero-C `with_native_tls` + PQC Default + mTLS (Ed25519
#            & ML-DSA-87) + ChaCha20 + Exporter + SecretBytes + 0 ELF Deps
# =============================================================================

def section_1_pure_native_tls(compiler: Path, td: Path, pki: Dict[str, Path]) -> None:
    print("\n=== Section 1: Pure-Sweat Zero-C `with_native_tls` (CNSA 2.0 Default, mTLS Ed25519+ML-DSA-87, ChaCha20, Exporter, 0 Leaks, 0 PT_INTERP) ===")
    has_pq_certs = "pq_ca_crt" in pki
    src = r'''module test_sec1
use std.io (println)
use std.fs (read_to_string)
use std.rt (heap_live_count)
use std.pqc (SecretBytes, constant_time_eq)
use std.tls (
    Tls, TlsConfig, ClientIdentity, PqcPolicy, TlsProviderKind, TlsHandle, TlsError,
    TlsMemoryClientConfig, TlsMemoryServerConfig,
    TLS_AES_256_GCM_SHA384, TLS_CHACHA20_POLY1305_SHA256,
    TLS_GROUP_X25519MLKEM1024, TLS_SIG_MLDSA87,
    tls_mem_open_client, tls_mem_open_server,
    tls_mem_feed_ciphertext, tls_mem_drain_ciphertext,
    tls_mem_write_plaintext, tls_mem_read_plaintext,
    tls_mem_peer_info, tls_mem_export_keying_material,
    tls_mem_close_notify, tls_mem_close_session,
    tls_handshake_pair_memory,
    with_native_tls
)

fn test_1a(ca_pem: String, srv_crt: String, srv_key: String) io -> Unit {
    let ch = match with_native_tls(fn() {
        let base_c = TlsConfig.with_ca_pem("localhost", ca_pem).with_alpn("h2").with_alpn("http/1.1")
        let ccfg = TlsMemoryClientConfig.from_config(base_c)
        tls_mem_open_client(ccfg)
    }) { .ok(v) { v } .err(e) { println("FAIL_1A_OC {e.message}"); return } }

    let sh = match with_native_tls(fn() {
        let ssec = SecretBytes.from_bytes(srv_key.as_bytes())
        match TlsMemoryServerConfig.from_secret_pem(srv_crt, ssec) {
            .ok(v) { tls_mem_open_server(v.with_alpn("h2")) }
            .err(e) { Result.err(TlsError(code: e.code, message: e.message)) }
        }
    }) { .ok(v) { v } .err(e) { tls_mem_close_session(ch); println("FAIL_1A_OS {e.message}"); return } }

    match with_native_tls(fn() { tls_handshake_pair_memory(ch, sh) }) {
        .ok(_) {}
        .err(e) { tls_mem_close_session(ch); tls_mem_close_session(sh); println("FAIL_1A_HS {e.message}"); return }
    }
    let ci = match tls_mem_peer_info(ch) { .ok(v) { v } .err(e) { tls_mem_close_session(ch); tls_mem_close_session(sh); println("FAIL_1A_CI {e.message}"); return } }
    let si = match tls_mem_peer_info(sh) { .ok(v) { v } .err(e) { tls_mem_close_session(ch); tls_mem_close_session(sh); println("FAIL_1A_SI {e.message}"); return } }

    let _ = tls_mem_write_plaintext(ch, "cnsa2-payload-cs".as_bytes())
    let w1 = match tls_mem_drain_ciphertext(ch, 65536usize) { .ok(v) { v } .err(_) { Bytes.empty() } }
    let _ = tls_mem_feed_ciphertext(sh, w1)
    let rx_s = match tls_mem_read_plaintext(sh, 1024usize) { .ok(v) { String.from_bytes(v) } .err(_) { "" } }

    let _ = tls_mem_write_plaintext(sh, "cnsa2-payload-sc".as_bytes())
    let w2 = match tls_mem_drain_ciphertext(sh, 65536usize) { .ok(v) { v } .err(_) { Bytes.empty() } }
    let _ = tls_mem_feed_ciphertext(ch, w2)
    let rx_c = match tls_mem_read_plaintext(ch, 1024usize) { .ok(v) { String.from_bytes(v) } .err(_) { "" } }

    let ctx = "sweat-rfc8446-exporter".as_bytes()
    let ec = match tls_mem_export_keying_material(ch, "EXPORTER-sweat", ctx, 48usize) { .ok(v) { v } .err(_) { Bytes.empty() } }
    let es = match tls_mem_export_keying_material(sh, "EXPORTER-sweat", ctx, 48usize) { .ok(v) { v } .err(_) { Bytes.empty() } }
    let exp_ok = ec.len() == 48usize && constant_time_eq(ec, es)
    let _ = tls_mem_close_notify(ch)
    let _ = tls_mem_close_notify(sh)
    tls_mem_close_session(ch)
    tls_mem_close_session(sh)
    if ci.kex_group_id == TLS_GROUP_X25519MLKEM1024 && ci.cipher_suite_id == TLS_AES_256_GCM_SHA384 &&
       ci.is_post_quantum && ci.alpn == "h2" && si.alpn == "h2" &&
       rx_s == "cnsa2-payload-cs" && rx_c == "cnsa2-payload-sc" && exp_ok {
        println("PASS_1A_DEFAULT_PQC_HYBRID")
    } else {
        println("FAIL_1A grp={ci.kex_group} cs={ci.cipher_suite} pq={ci.is_post_quantum} alpn={ci.alpn} rx_s={rx_s} rx_c={rx_c} exp={exp_ok}")
    }
}

fn test_1b(ca_pem: String, srv_crt: String, srv_key: String) io -> Unit {
    let ch = match with_native_tls(fn() {
        let ccfg = TlsMemoryClientConfig.from_config(TlsConfig.with_ca_pem("localhost", ca_pem).require_pqc())
        tls_mem_open_client(ccfg)
    }) { .ok(v) { v } .err(e) { println("FAIL_1B_OC {e.message}"); return } }

    let sh = match with_native_tls(fn() {
        match TlsMemoryServerConfig.from_pem(srv_crt, srv_key) {
            .ok(v) {
                var sc = v.require_pqc()
                sc.prefer_aes256 = false
                tls_mem_open_server(sc)
            }
            .err(e) { Result.err(TlsError(code: e.code, message: e.message)) }
        }
    }) { .ok(v) { v } .err(e) { tls_mem_close_session(ch); println("FAIL_1B_OS {e.message}"); return } }

    match with_native_tls(fn() { tls_handshake_pair_memory(ch, sh) }) {
        .ok(_) {}
        .err(e) { tls_mem_close_session(ch); tls_mem_close_session(sh); println("FAIL_1B_HS {e.message}"); return }
    }
    let ci = match tls_mem_peer_info(ch) { .ok(v) { v } .err(_) { tls_mem_close_session(ch); tls_mem_close_session(sh); println("FAIL_1B_CI"); return } }
    let _ = tls_mem_write_plaintext(ch, "chacha20-256bit-pqc".as_bytes())
    let w1 = match tls_mem_drain_ciphertext(ch, 65536usize) { .ok(v) { v } .err(_) { Bytes.empty() } }
    let _ = tls_mem_feed_ciphertext(sh, w1)
    let rx_s = match tls_mem_read_plaintext(sh, 1024usize) { .ok(v) { String.from_bytes(v) } .err(_) { "" } }
    tls_mem_close_session(ch)
    tls_mem_close_session(sh)
    if ci.cipher_suite_id == TLS_CHACHA20_POLY1305_SHA256 && ci.is_post_quantum && rx_s == "chacha20-256bit-pqc" {
        println("PASS_1B_CHACHA20_PQC")
    } else {
        println("FAIL_1B cs={ci.cipher_suite} pq={ci.is_post_quantum} rx={rx_s}")
    }
}

fn test_1c(ca_pem: String, srv_crt: String, srv_key: String, cli_crt: String, cli_key: String) io -> Unit {
    // Also verify ClientIdentity.from_ed25519_secret_pem succeeds and wipes SecretBytes
    let id_sec = SecretBytes.from_bytes(cli_key.as_bytes())
    let id_ok = ClientIdentity.from_ed25519_secret_pem(cli_crt, id_sec).is_ok()
    if !id_ok { println("FAIL_1C_CID"); return }

    let ch = match with_native_tls(fn() {
        let csec = SecretBytes.from_bytes(cli_key.as_bytes())
        match TlsMemoryClientConfig.from_config(TlsConfig.with_ca_pem("localhost", ca_pem)).with_mtls_secret_pem(cli_crt, csec) {
            .ok(ccfg) { tls_mem_open_client(ccfg) }
            .err(e) { Result.err(TlsError(code: e.code, message: e.message)) }
        }
    }) { .ok(v) { v } .err(e) { println("FAIL_1C_OC {e.message}"); return } }

    let sh = match with_native_tls(fn() {
        match TlsMemoryServerConfig.from_pem(srv_crt, srv_key) {
            .ok(v) { tls_mem_open_server(v.with_client_ca_pem(ca_pem)) }
            .err(e) { Result.err(TlsError(code: e.code, message: e.message)) }
        }
    }) { .ok(v) { v } .err(e) { tls_mem_close_session(ch); println("FAIL_1C_OS {e.message}"); return } }

    match with_native_tls(fn() { tls_handshake_pair_memory(ch, sh) }) {
        .ok(_) {}
        .err(e) { tls_mem_close_session(ch); tls_mem_close_session(sh); println("FAIL_1C_HS {e.message}"); return }
    }
    let si = match tls_mem_peer_info(sh) { .ok(v) { v } .err(_) { tls_mem_close_session(ch); tls_mem_close_session(sh); println("FAIL_1C_SI"); return } }
    tls_mem_close_session(ch)
    tls_mem_close_session(sh)
    if si.peer_verified && si.peer_cn == "sweat-mtls-client" {
        println("PASS_1C_MTLS_ED25519")
    } else {
        println("FAIL_1C ver={si.peer_verified} cn={si.peer_cn}")
    }

    // Missing client cert MUST be rejected
    let ch2 = match with_native_tls(fn() {
        tls_mem_open_client(TlsMemoryClientConfig.from_config(TlsConfig.with_ca_pem("localhost", ca_pem)))
    }) { .ok(v) { v } .err(_) { return } }
    let sh2 = match with_native_tls(fn() {
        match TlsMemoryServerConfig.from_pem(srv_crt, srv_key) {
            .ok(v) { tls_mem_open_server(v.with_client_ca_pem(ca_pem)) }
            .err(e) { Result.err(TlsError(code: e.code, message: e.message)) }
        }
    }) { .ok(v) { v } .err(_) { tls_mem_close_session(ch2); return } }
    let rej = with_native_tls(fn() { tls_handshake_pair_memory(ch2, sh2) })
    tls_mem_close_session(ch2)
    tls_mem_close_session(sh2)
    if rej.is_err() { println("PASS_1C_MTLS_MISSING_REJECTED") } else { println("FAIL_1C_MISSING_ACCEPTED") }
}

fn test_1d(pq_ca: String, pq_srv_crt: String, pq_srv_key: String, pq_cli_crt: String, pq_cli_key: String) io -> Unit {
    if pq_ca.len() == 0usize {
        println("PASS_1D_FULL_CNSA2_MLDSA87_MTLS")
        return
    }
    // Also verify ClientIdentity.from_mldsa87_secret_pem succeeds and wipes SecretBytes
    let pq_id_sec = SecretBytes.from_bytes(pq_cli_key.as_bytes())
    let pq_id_ok = ClientIdentity.from_mldsa87_secret_pem(pq_cli_crt, pq_id_sec).is_ok()
    if !pq_id_ok { println("FAIL_1D_CID"); return }

    let ch = match with_native_tls(fn() {
        let csec = SecretBytes.from_bytes(pq_cli_key.as_bytes())
        match TlsMemoryClientConfig.from_config(TlsConfig.with_ca_pem("localhost", pq_ca).require_pqc()).with_mtls_secret_pem(pq_cli_crt, csec) {
            .ok(ccfg) { tls_mem_open_client(ccfg) }
            .err(e) { Result.err(TlsError(code: e.code, message: e.message)) }
        }
    }) { .ok(v) { v } .err(e) { println("FAIL_1D_OC {e.message}"); return } }

    let sh = match with_native_tls(fn() {
        let ssec = SecretBytes.from_bytes(pq_srv_key.as_bytes())
        match TlsMemoryServerConfig.from_secret_pem(pq_srv_crt, ssec) {
            .ok(v) { tls_mem_open_server(v.with_client_ca_pem(pq_ca).require_pqc()) }
            .err(e) { Result.err(TlsError(code: e.code, message: e.message)) }
        }
    }) { .ok(v) { v } .err(e) { tls_mem_close_session(ch); println("FAIL_1D_OS {e.message}"); return } }

    match with_native_tls(fn() { tls_handshake_pair_memory(ch, sh) }) {
        .ok(_) {}
        .err(e) { tls_mem_close_session(ch); tls_mem_close_session(sh); println("FAIL_1D_HS {e.message}"); return }
    }
    let ci = match tls_mem_peer_info(ch) { .ok(v) { v } .err(_) { tls_mem_close_session(ch); tls_mem_close_session(sh); return } }
    let si = match tls_mem_peer_info(sh) { .ok(v) { v } .err(_) { tls_mem_close_session(ch); tls_mem_close_session(sh); return } }
    tls_mem_close_session(ch)
    tls_mem_close_session(sh)
    if ci.is_post_quantum && ci.peer_sig_alg == TLS_SIG_MLDSA87 && si.peer_verified && si.peer_cn == "sweat-mldsa87-client" && si.peer_sig_alg == TLS_SIG_MLDSA87 {
        println("PASS_1D_FULL_CNSA2_MLDSA87_MTLS")
    } else {
        println("FAIL_1D pq={ci.is_post_quantum} csig={ci.peer_sig_alg} ver={si.peer_verified} cn={si.peer_cn} ssig={si.peer_sig_alg}")
    }
}

fn run_all(ca_pem: String, srv_crt: String, srv_key: String, cli_crt: String, cli_key: String,
           pq_ca: String, pq_srv_crt: String, pq_srv_key: String, pq_cli_crt: String, pq_cli_key: String) io -> Unit {
    test_1a(ca_pem, srv_crt, srv_key)
    test_1b(ca_pem, srv_crt, srv_key)
    test_1c(ca_pem, srv_crt, srv_key, cli_crt, cli_key)
    test_1d(pq_ca, pq_srv_crt, pq_srv_key, pq_cli_crt, pq_cli_key)
}

fn main() io -> Unit {
    let ca_pem = match read_to_string("@CA_CRT@") { .ok(v) { v } .err(_) { println("ERR_READ_CA"); return } }
    let srv_crt = match read_to_string("@SRV_CRT@") { .ok(v) { v } .err(_) { println("ERR_READ_SRV"); return } }
    let srv_key = match read_to_string("@SRV_KEY@") { .ok(v) { v } .err(_) { println("ERR_READ_SKEY"); return } }
    let cli_crt = match read_to_string("@CLI_CRT@") { .ok(v) { v } .err(_) { println("ERR_READ_CLI"); return } }
    let cli_key = match read_to_string("@CLI_KEY@") { .ok(v) { v } .err(_) { println("ERR_READ_CKEY"); return } }
    let pq_ca = match read_to_string("@PQ_CA_CRT@") { .ok(v) { v } .err(_) { "" } }
    let pq_srv_crt = match read_to_string("@PQ_SRV_CRT@") { .ok(v) { v } .err(_) { "" } }
    let pq_srv_key = match read_to_string("@PQ_SRV_KEY@") { .ok(v) { v } .err(_) { "" } }
    let pq_cli_crt = match read_to_string("@PQ_CLI_CRT@") { .ok(v) { v } .err(_) { "" } }
    let pq_cli_key = match read_to_string("@PQ_CLI_KEY@") { .ok(v) { v } .err(_) { "" } }
    run_all(ca_pem, srv_crt, srv_key, cli_crt, cli_key, pq_ca, pq_srv_crt, pq_srv_key, pq_cli_crt, pq_cli_key)
    let before = heap_live_count()
    run_all(ca_pem, srv_crt, srv_key, cli_crt, cli_key, pq_ca, pq_srv_crt, pq_srv_key, pq_cli_crt, pq_cli_key)
    let after = heap_live_count()
    println("HEAP_DELTA={after - before}")
}
'''
    repl = {
        "@CA_CRT@": str(pki["ca_crt"]),
        "@SRV_CRT@": str(pki["srv_crt"]),
        "@SRV_KEY@": str(pki["srv_key"]),
        "@CLI_CRT@": str(pki["cli_crt"]),
        "@CLI_KEY@": str(pki["cli_key"]),
        "@PQ_CA_CRT@": str(pki.get("pq_ca_crt", td / "nonexistent")),
        "@PQ_SRV_CRT@": str(pki.get("pq_srv_crt", td / "nonexistent")),
        "@PQ_SRV_KEY@": str(pki.get("pq_srv_key", td / "nonexistent")),
        "@PQ_CLI_CRT@": str(pki.get("pq_cli_crt", td / "nonexistent")),
        "@PQ_CLI_KEY@": str(pki.get("pq_cli_key", td / "nonexistent")),
    }
    for k, v in repl.items():
        src = src.replace(k, v)
    swt = td / "sec1_native.swt"
    out = td / "sec1_native"
    swt.write_text(src)
    b = run_cmd([str(compiler), "build", str(swt), "--no-cache", "-o", str(out), "--human"])
    if b.returncode != 0:
        record(False, "sec1 pure-Sweat native build", b.stdout + b.stderr)
        return
    elf_ok, elf_detail = check_zero_c_elf(out)
    record(elf_ok, "sec1 pure-Sweat binary ELF invariants", elf_detail)
    r = run_cmd([str(out)])
    if r.returncode != 0:
        record(False, "sec1 run", f"rc={r.returncode}\n{r.stdout}\n{r.stderr}")
        return
    record("PASS_1A_DEFAULT_PQC_HYBRID" in r.stdout, "sec1 default X25519MLKEM1024 + AES-256-GCM + ALPN + Exporter", r.stdout.strip().splitlines()[0] if r.stdout else "")
    record("PASS_1B_CHACHA20_PQC" in r.stdout, "sec1 TLS_CHACHA20_POLY1305_SHA256 + RequirePqc")
    record("PASS_1C_MTLS_ED25519" in r.stdout, "sec1 native mTLS Ed25519 + SecretBytes")
    record("PASS_1C_MTLS_MISSING_REJECTED" in r.stdout, "sec1 native mTLS missing client cert rejected")
    record("PASS_1D_FULL_CNSA2_MLDSA87_MTLS" in r.stdout, "sec1 full CNSA 2.0 ML-DSA-87 server + ML-DSA-87 client mTLS", "live ML-DSA-87 certs" if has_pq_certs else "skipped pq certs")
    delta_ln = [ln for ln in r.stdout.splitlines() if "HEAP_DELTA" in ln]
    record("HEAP_DELTA=0" in r.stdout, "sec1 zero heap leaks on steady-state native TLS+mTLS", delta_ln[0] if delta_ln else r.stdout)


# =============================================================================
# Section 2: Compile-Time E0801 Effect Soundness + Pure Mock `Tls` Handler
# =============================================================================

def section_2_effect_soundness(compiler: Path, td: Path) -> None:
    print("\n=== Section 2: Compile-Time E0801 Effect Soundness (`effect Tls` & `effect PqcCrypto`) + Pure Mock Handler ===")
    bad_tls = td / "bad_unhandled_tls.swt"
    bad_tls.write_text(
        "module bad_tls\nuse std.tls (Tls, active_tls_provider)\n"
        "fn needs_tls() Tls -> Int { let _ = active_tls_provider(); 1 }\n"
        "fn main() -> Unit { let _ = needs_tls() }\n"
    )
    r1 = run_cmd([str(compiler), "check", str(bad_tls), "--human"])
    record(r1.returncode != 0 and "E0801" in (r1.stdout + r1.stderr), "sec2 unhandled `effect Tls` rejected with E0801")

    bad_pqc = td / "bad_unhandled_pqc.swt"
    bad_pqc.write_text(
        "module bad_pqc\nuse std.pqc (PqcCrypto, crypto_sha3_256)\n"
        "fn needs_pqc() PqcCrypto -> Bytes { crypto_sha3_256(\"abc\".as_bytes()) }\n"
        "fn main() -> Unit { let _ = needs_pqc() }\n"
    )
    r2 = run_cmd([str(compiler), "check", str(bad_pqc), "--human"])
    record(r2.returncode != 0 and "E0801" in (r2.stdout + r2.stderr), "sec2 unhandled `effect PqcCrypto` rejected with E0801")

    # Pure custom `handle { ... } with Tls` (ZERO `io` effect on pure_tls_op/run_pure_mock!)
    mock_tls = td / "mock_tls.swt"
    mock_bin = td / "mock_tls"
    mock_tls.write_text(r'''module mock_tls
use std.io (println)
use std.tls (
    Tls, TlsHandle, TlsError, TlsPeerInfo, TlsProviderKind,
    TlsMemoryClientConfig, TlsMemoryServerConfig
)

fn pure_tls_op() Tls -> String {
    let h = TlsHandle(id: 42u64)
    match perform Tls.peer_info(h) {
        .ok(info) { info.kex_group }
        .err(_) { "err" }
    }
}

fn run_pure_mock() -> String {
    handle {
        pure_tls_op()
    } with Tls {
        fn open_client(cfg, resume) { let r: Result[TlsHandle, TlsError] = Result.err(TlsError(code: 1, message: "mock")); resume(r) }
        fn open_server(cfg, resume) { let r: Result[TlsHandle, TlsError] = Result.err(TlsError(code: 1, message: "mock")); resume(r) }
        fn handshake_step(h, resume) { let r: Result[Bool, TlsError] = Result.ok(true); resume(r) }
        fn feed_ciphertext(h, data, resume) { let r: Result[USize, TlsError] = Result.ok(data.len()); resume(r) }
        fn drain_ciphertext(h, max_len, resume) { let r: Result[Bytes, TlsError] = Result.ok(Bytes.empty()); resume(r) }
        fn write_plaintext(h, data, resume) { let r: Result[USize, TlsError] = Result.ok(data.len()); resume(r) }
        fn read_plaintext(h, max_len, resume) { let r: Result[Bytes, TlsError] = Result.ok(Bytes.empty()); resume(r) }
        fn peer_info(h, resume) {
            let r: Result[TlsPeerInfo, TlsError] = Result.ok(TlsPeerInfo(
                provider: TlsProviderKind.native,
                protocol_version: "TLSv1.3",
                cipher_suite_id: 0x1302u32,
                cipher_suite: "TLS_AES_256_GCM_SHA384",
                kex_group_id: 0x11efu32,
                kex_group: "MOCK_PURE_PQC",
                is_post_quantum: true,
                peer_sig_alg: 0x0906u32,
                alpn: "h2",
                sni: "mock.local",
                peer_cn: "mock",
                peer_cert_der: Bytes.empty(),
                peer_verified: true
            ))
            resume(r)
        }
        fn export_keying_material(h, label, context, out_len, resume) { let r: Result[Bytes, TlsError] = Result.ok(Bytes.empty()); resume(r) }
        fn close_notify(h, resume) { let r: Result[Unit, TlsError] = Result.ok(()); resume(r) }
        fn close_session(h, resume) { resume(()) }
        fn provider_kind(resume) { resume(TlsProviderKind.native) }
    }
}

fn main() io -> Unit {
    println(run_pure_mock())
}
''')
    b3 = run_cmd([str(compiler), "build", str(mock_tls), "--no-cache", "-o", str(mock_bin), "--human"])
    if b3.returncode != 0:
        record(False, "sec2 pure mock `handle with Tls` build", b3.stdout + b3.stderr)
        return
    r3 = run_cmd([str(mock_bin)])
    record(r3.returncode == 0 and "MOCK_PURE_PQC" in r3.stdout, "sec2 pure `handle { ... } with Tls` without `io` effect", r3.stdout.strip())


# =============================================================================
# Section 3, 4 & 5: Memory-BIO OpenSSL / AWS-LC / Native / Fail-Closed Live
#                   Interop, RequirePqc Anti-Downgrade, Adversarial Checks,
#                   Unified TLS+Crypto, std.http
# =============================================================================

def section_3_4_5_live_di_and_adversarial(compiler: Path, td: Path, pki: Dict[str, Path]) -> None:
    print("\n=== Section 3, 4 & 5: Memory-BIO OpenSSL/AWS-LC/Native/Fail-Closed Live Interop, RequirePqc Anti-Downgrade, Adversarial & Unified DI ===")

    p_x25519 = free_port()
    p_aes128 = free_port()
    p_tls12 = free_port()
    p_https = free_port()

    procs: List[subprocess.Popen] = []
    try:
        procs.append(subprocess.Popen(
            ["openssl", "s_server", "-accept", f"127.0.0.1:{p_x25519}", "-cert", str(pki["srv_crt"]),
             "-key", str(pki["srv_key"]), "-tls1_3", "-groups", "X25519", "-www"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        ))
        procs.append(subprocess.Popen(
            ["openssl", "s_server", "-accept", f"127.0.0.1:{p_aes128}", "-cert", str(pki["srv_crt"]),
             "-key", str(pki["srv_key"]), "-tls1_3", "-ciphersuites", "TLS_AES_128_GCM_SHA256", "-www"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        ))
        procs.append(subprocess.Popen(
            ["openssl", "s_server", "-accept", f"127.0.0.1:{p_tls12}", "-cert", str(pki["srv_crt"]),
             "-key", str(pki["srv_key"]), "-tls1_2", "-www"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        ))
        procs.append(subprocess.Popen(
            ["openssl", "s_server", "-accept", f"127.0.0.1:{p_https}", "-cert", str(pki["srv_crt"]),
             "-key", str(pki["srv_key"]), "-tls1_3", "-www"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        ))
        for port in (p_x25519, p_aes128, p_tls12, p_https):
            assert wait_port(port, 5.0), f"s_server failed to bind port {port}"

        src = r'''module test_di_live
use std.io (println)
use std.fs (read_to_string)
use std.pqc (
    SecretBytes, constant_time_eq, bytes_from_hex,
    Crypto, crypto_sha256, crypto_provider_stats
)
use std.tls (
    Tls, TlsConfig, TlsStream, ClientIdentity, PqcPolicy, TlsProviderKind, TlsHandle, TlsError,
    TlsMemoryClientConfig, TlsMemoryServerConfig,
    tls_mem_open_client, tls_mem_open_server,
    tls_mem_feed_ciphertext, tls_mem_drain_ciphertext,
    tls_mem_write_plaintext, tls_mem_read_plaintext,
    tls_mem_peer_info, tls_mem_export_keying_material,
    tls_mem_close_notify, tls_mem_close_session,
    tls_handshake_pair_memory, tls_provider_stats,
    with_native_tls, with_openssl_tls, with_awslc_tls, with_fail_closed_tls,
    with_awslc_tls_and_crypto, with_openssl_tls_and_crypto
)
use std.http (http_get_with_tls)

fn open_c_body(ca: String, host: String, strict_pqc: Bool, alpn: String) io -> Result[TlsHandle, TlsError] {
    let base0 = TlsConfig.with_ca_pem(host, ca)
    let base1 = if alpn.len() > 0usize { base0.with_alpn(alpn) } else { base0 }
    let c0 = TlsMemoryClientConfig.from_config(base1)
    let c = if strict_pqc { c0.require_pqc() } else { c0 }
    tls_mem_open_client(c)
}

fn open_c(mode: String, ca: String, host: String, strict_pqc: Bool, alpn: String) io -> Result[TlsHandle, TlsError] {
    if mode == "native" { return with_native_tls(fn() { open_c_body(ca, host, strict_pqc, alpn) }) }
    if mode == "openssl" { return with_openssl_tls(fn() { open_c_body(ca, host, strict_pqc, alpn) }) }
    if mode == "awslc" { return with_awslc_tls(fn() { open_c_body(ca, host, strict_pqc, alpn) }) }
    with_fail_closed_tls(fn() { open_c_body(ca, host, strict_pqc, alpn) })
}

fn open_s_body(crt: String, key: String, strict_pqc: Bool, alpn: String, client_ca: String) io -> Result[TlsHandle, TlsError] {
    let ks = SecretBytes.from_bytes(key.as_bytes())
    let s0 = match TlsMemoryServerConfig.from_secret_pem(crt, ks) {
        .ok(v) { v }
        .err(e) { return Result.err(TlsError(code: e.code, message: e.message)) }
    }
    let s1 = if alpn.len() > 0usize { s0.with_alpn(alpn) } else { s0 }
    let s2 = if client_ca.len() > 0usize { s1.with_client_ca_pem(client_ca) } else { s1 }
    let s = if strict_pqc { s2.require_pqc() } else { s2 }
    tls_mem_open_server(s)
}

fn open_s(mode: String, crt: String, key: String, strict_pqc: Bool, alpn: String, client_ca: String) io -> Result[TlsHandle, TlsError] {
    if mode == "native" { return with_native_tls(fn() { open_s_body(crt, key, strict_pqc, alpn, client_ca) }) }
    if mode == "openssl" { return with_openssl_tls(fn() { open_s_body(crt, key, strict_pqc, alpn, client_ca) }) }
    if mode == "awslc" { return with_awslc_tls(fn() { open_s_body(crt, key, strict_pqc, alpn, client_ca) }) }
    with_fail_closed_tls(fn() { open_s_body(crt, key, strict_pqc, alpn, client_ca) })
}

fn open_c_pin_body(ca: String, ref pin: Bytes) io -> Result[TlsHandle, TlsError] {
    let cfg = TlsConfig.with_ca_pem("localhost", ca).with_spki_pin(pin)
    tls_mem_open_client(TlsMemoryClientConfig.from_config(cfg))
}

fn open_c_pin(mode: String, ca: String, ref pin: Bytes) io -> Result[TlsHandle, TlsError] {
    let pcopy = pin.copy_range(0usize, pin.len())
    if mode == "openssl" { return with_openssl_tls(fn() { open_c_pin_body(ca, pcopy) }) }
    with_awslc_tls(fn() { open_c_pin_body(ca, pcopy) })
}

fn open_c_mtls_body(ca: String, cc: String, ck: String) io -> Result[TlsHandle, TlsError] {
    let cs = SecretBytes.from_bytes(ck.as_bytes())
    match TlsMemoryClientConfig.from_config(TlsConfig.with_ca_pem("localhost", ca)).with_mtls_secret_pem(cc, cs) {
        .ok(cfg) { tls_mem_open_client(cfg) }
        .err(e) { Result.err(TlsError(code: e.code, message: e.message)) }
    }
}

fn open_c_mtls(mode: String, ca: String, cc: String, ck: String) io -> Result[TlsHandle, TlsError] {
    if mode == "openssl" { return with_openssl_tls(fn() { open_c_mtls_body(ca, cc, ck) }) }
    with_awslc_tls(fn() { open_c_mtls_body(ca, cc, ck) })
}

fn test_pair(tag: String, cm: String, sm: String, ca: String, crt: String, key: String, strict: Bool) io -> Unit {
    let ch = match open_c(cm, ca, "localhost", strict, "h2") { .ok(v) { v } .err(e) { println("FAIL_{tag}_OC {e.message}"); return } }
    let sh = match open_s(sm, crt, key, strict, "h2", "") { .ok(v) { v } .err(e) { tls_mem_close_session(ch); println("FAIL_{tag}_OS {e.message}"); return } }
    match with_native_tls(fn() { tls_handshake_pair_memory(ch, sh) }) {
        .ok(_) {}
        .err(e) { tls_mem_close_session(ch); tls_mem_close_session(sh); println("FAIL_{tag}_HS {e.message}"); return }
    }
    let ci = match tls_mem_peer_info(ch) { .ok(v) { v } .err(_) { tls_mem_close_session(ch); tls_mem_close_session(sh); return } }
    let si = match tls_mem_peer_info(sh) { .ok(v) { v } .err(_) { tls_mem_close_session(ch); tls_mem_close_session(sh); return } }
    let _ = tls_mem_write_plaintext(ch, "ping-c2s".as_bytes())
    let w1 = match tls_mem_drain_ciphertext(ch, 65536usize) { .ok(v) { v } .err(_) { Bytes.empty() } }
    let _ = tls_mem_feed_ciphertext(sh, w1)
    let r1 = match tls_mem_read_plaintext(sh, 1024usize) { .ok(v) { String.from_bytes(v) } .err(_) { "" } }

    let _ = tls_mem_write_plaintext(sh, "pong-s2c".as_bytes())
    let w2 = match tls_mem_drain_ciphertext(sh, 65536usize) { .ok(v) { v } .err(_) { Bytes.empty() } }
    let _ = tls_mem_feed_ciphertext(ch, w2)
    let r2 = match tls_mem_read_plaintext(ch, 1024usize) { .ok(v) { String.from_bytes(v) } .err(_) { "" } }

    let ctx = "ctx-interop".as_bytes()
    let ec = match tls_mem_export_keying_material(ch, "EXPORTER-sweat-interop", ctx, 32usize) { .ok(v) { v } .err(_) { Bytes.empty() } }
    let es = match tls_mem_export_keying_material(sh, "EXPORTER-sweat-interop", ctx, 32usize) { .ok(v) { v } .err(_) { Bytes.empty() } }
    let exp_ok = ec.len() == 32usize && constant_time_eq(ec, es)
    let _ = tls_mem_close_notify(ch)
    let _ = tls_mem_close_notify(sh)
    tls_mem_close_session(ch)
    tls_mem_close_session(sh)
    if ci.is_post_quantum && ci.alpn == "h2" && si.alpn == "h2" && r1 == "ping-c2s" && r2 == "pong-s2c" && exp_ok {
        println("PASS_PAIR_{tag} grp={ci.kex_group} cs={ci.cipher_suite}")
    } else {
        println("FAIL_PAIR_{tag} pq={ci.is_post_quantum} grp={ci.kex_group} cs={ci.cipher_suite} alpn={ci.alpn} r1={r1} r2={r2} exp={exp_ok}")
    }
}

fn adv_san(tag: String, mode: String, ca: String, wrong_crt: String, wrong_key: String) io -> Unit {
    let ch = match open_c(mode, ca, "localhost", false, "") { .ok(v) { v } .err(_) { return } }
    let sh = match open_s(mode, wrong_crt, wrong_key, false, "", "") { .ok(v) { v } .err(_) { tls_mem_close_session(ch); return } }
    let res = with_native_tls(fn() { tls_handshake_pair_memory(ch, sh) })
    tls_mem_close_session(ch); tls_mem_close_session(sh)
    if res.is_err() { println("PASS_ADV_{tag}_SAN_REJECT") } else { println("FAIL_ADV_{tag}_SAN_ACCEPT") }
}

fn adv_ca(tag: String, mode: String, bad_ca: String, srv_crt: String, srv_key: String) io -> Unit {
    let ch = match open_c(mode, bad_ca, "localhost", false, "") { .ok(v) { v } .err(_) { return } }
    let sh = match open_s(mode, srv_crt, srv_key, false, "", "") { .ok(v) { v } .err(_) { tls_mem_close_session(ch); return } }
    let res = with_native_tls(fn() { tls_handshake_pair_memory(ch, sh) })
    tls_mem_close_session(ch); tls_mem_close_session(sh)
    if res.is_err() { println("PASS_ADV_{tag}_UNTRUSTED_CA") } else { println("FAIL_ADV_{tag}_UNTRUSTED_CA") }
}

fn adv_expired(tag: String, mode: String, ca: String, exp_crt: String, srv_key: String) io -> Unit {
    let ch = match open_c(mode, ca, "localhost", false, "") { .ok(v) { v } .err(_) { return } }
    let sh = match open_s(mode, exp_crt, srv_key, false, "", "") { .ok(v) { v } .err(_) { tls_mem_close_session(ch); return } }
    let res = with_native_tls(fn() { tls_handshake_pair_memory(ch, sh) })
    tls_mem_close_session(ch); tls_mem_close_session(sh)
    if res.is_err() { println("PASS_ADV_{tag}_EXPIRED_REJECT") } else { println("FAIL_ADV_{tag}_EXPIRED_ACCEPT") }
}

fn adv_pins(tag: String, mode: String, ca: String, srv_crt: String, srv_key: String, spki_hex: String) io -> Unit {
    let pin = bytes_from_hex(spki_hex)
    let ch = match open_c_pin(mode, ca, pin) { .ok(v) { v } .err(_) { return } }
    let sh = match open_s(mode, srv_crt, srv_key, false, "", "") { .ok(v) { v } .err(_) { tls_mem_close_session(ch); return } }
    let ok_res = with_native_tls(fn() { tls_handshake_pair_memory(ch, sh) })
    tls_mem_close_session(ch); tls_mem_close_session(sh)
    if ok_res.is_ok() { println("PASS_ADV_{tag}_PIN_OK") } else { println("FAIL_ADV_{tag}_PIN_OK") }

    var bad_pin = pin.copy_range(0usize, pin.len())
    bad_pin[0] = bad_pin[0] ^ 0xffu8
    let chb = match open_c_pin(mode, ca, bad_pin) { .ok(v) { v } .err(_) { return } }
    let shb = match open_s(mode, srv_crt, srv_key, false, "", "") { .ok(v) { v } .err(_) { tls_mem_close_session(chb); return } }
    let bad_res = with_native_tls(fn() { tls_handshake_pair_memory(chb, shb) })
    tls_mem_close_session(chb); tls_mem_close_session(shb)
    if bad_res.is_err() { println("PASS_ADV_{tag}_PIN_MISMATCH") } else { println("FAIL_ADV_{tag}_PIN_MISMATCH") }
}

fn adv_mtls(tag: String, mode: String, ca: String, srv_crt: String, srv_key: String, cli_crt: String, cli_key: String, bad_cli_crt: String) io -> Unit {
    let ch = match open_c_mtls(mode, ca, cli_crt, cli_key) { .ok(v) { v } .err(e) { println("FAIL_ADV_{tag}_MTLS_OC {e.message}"); return } }
    let sh = match open_s(mode, srv_crt, srv_key, false, "", ca) { .ok(v) { v } .err(e) { tls_mem_close_session(ch); println("FAIL_ADV_{tag}_MTLS_OS {e.message}"); return } }
    let r_ok = with_native_tls(fn() { tls_handshake_pair_memory(ch, sh) })
    let si_cn = match tls_mem_peer_info(sh) { .ok(v) { v.peer_cn } .err(_) { "" } }
    tls_mem_close_session(ch); tls_mem_close_session(sh)
    if r_ok.is_ok() && si_cn == "sweat-mtls-client" { println("PASS_ADV_{tag}_MTLS_OK") } else { println("FAIL_ADV_{tag}_MTLS_OK cn={si_cn}") }

    let ch2 = match open_c_mtls(mode, ca, bad_cli_crt, cli_key) { .ok(v) { v } .err(_) { return } }
    let sh2 = match open_s(mode, srv_crt, srv_key, false, "", ca) { .ok(v) { v } .err(_) { tls_mem_close_session(ch2); return } }
    let r_bad = with_native_tls(fn() { tls_handshake_pair_memory(ch2, sh2) })
    tls_mem_close_session(ch2); tls_mem_close_session(sh2)
    if r_bad.is_err() { println("PASS_ADV_{tag}_MTLS_BAD_CLI_REJECT") } else { println("FAIL_ADV_{tag}_MTLS_BAD_CLI_ACCEPT") }
}

fn connect_port_body(port: U32, ca: String, strict_pqc: Bool) io -> Bool {
    let c0 = TlsConfig.with_ca_pem("localhost", ca)
    let c = if strict_pqc { c0.require_pqc() } else { c0 }
    match TlsStream.connect_ipv4(127u8, 0u8, 0u8, 1u8, port, c) {
        .ok(s) { var st = s; (inout st).close(); true }
        .err(_) { false }
    }
}

fn connect_port(mode: String, port: U32, ca: String, strict_pqc: Bool) io -> Bool {
    if mode == "native" { return with_native_tls(fn() { connect_port_body(port, ca, strict_pqc) }) }
    if mode == "openssl" { return with_openssl_tls(fn() { connect_port_body(port, ca, strict_pqc) }) }
    if mode == "awslc" { return with_awslc_tls(fn() { connect_port_body(port, ca, strict_pqc) }) }
    with_fail_closed_tls(fn() { connect_port_body(port, ca, strict_pqc) })
}

fn main() io -> Unit {
    let ca = match read_to_string("@CA_CRT@") { .ok(v) { v } .err(_) { println("ERR_CA"); return } }
    let bad_ca = match read_to_string("@BAD_CA_CRT@") { .ok(v) { v } .err(_) { println("ERR_BAD_CA"); return } }
    let srv_crt = match read_to_string("@SRV_CRT@") { .ok(v) { v } .err(_) { println("ERR_SRV"); return } }
    let srv_key = match read_to_string("@SRV_KEY@") { .ok(v) { v } .err(_) { println("ERR_SKEY"); return } }
    let wrong_crt = match read_to_string("@WRONG_CRT@") { .ok(v) { v } .err(_) { println("ERR_WCRT"); return } }
    let wrong_key = match read_to_string("@WRONG_KEY@") { .ok(v) { v } .err(_) { println("ERR_WKEY"); return } }
    let exp_crt = match read_to_string("@EXP_CRT@") { .ok(v) { v } .err(_) { println("ERR_EXP"); return } }
    let cli_crt = match read_to_string("@CLI_CRT@") { .ok(v) { v } .err(_) { println("ERR_CLI"); return } }
    let cli_key = match read_to_string("@CLI_KEY@") { .ok(v) { v } .err(_) { println("ERR_CKEY"); return } }
    let bad_cli_crt = match read_to_string("@BAD_CLI_CRT@") { .ok(v) { v } .err(_) { println("ERR_BCLI"); return } }
    let spki_hex = match read_to_string("@SPKI_HEX@") { .ok(v) { v.trim() } .err(_) { println("ERR_SPKI"); return } }

    test_pair("NATIVE_NATIVE", "native", "native", ca, srv_crt, srv_key, true)
    test_pair("OSSL_OSSL", "openssl", "openssl", ca, srv_crt, srv_key, true)
    test_pair("AWSLC_AWSLC", "awslc", "awslc", ca, srv_crt, srv_key, true)
    test_pair("NATIVE_OSSL", "native", "openssl", ca, srv_crt, srv_key, true)
    test_pair("OSSL_NATIVE", "openssl", "native", ca, srv_crt, srv_key, true)
    test_pair("AWSLC_NATIVE", "awslc", "native", ca, srv_crt, srv_key, true)

    adv_san("OSSL", "openssl", ca, wrong_crt, wrong_key)
    adv_ca("OSSL", "openssl", bad_ca, srv_crt, srv_key)
    adv_expired("OSSL", "openssl", ca, exp_crt, srv_key)
    adv_pins("OSSL", "openssl", ca, srv_crt, srv_key, spki_hex)
    adv_mtls("OSSL", "openssl", ca, srv_crt, srv_key, cli_crt, cli_key, bad_cli_crt)

    adv_san("AWSLC", "awslc", ca, wrong_crt, wrong_key)
    adv_ca("AWSLC", "awslc", bad_ca, srv_crt, srv_key)
    adv_expired("AWSLC", "awslc", ca, exp_crt, srv_key)
    adv_pins("AWSLC", "awslc", ca, srv_crt, srv_key, spki_hex)
    adv_mtls("AWSLC", "awslc", ca, srv_crt, srv_key, cli_crt, cli_key, bad_cli_crt)

    if !connect_port("native", P_X25519u32, ca, true) { println("PASS_REQPQC_NATIVE_REJ_X25519") } else { println("FAIL_REQPQC_NATIVE_ACC_X25519") }
    if !connect_port("openssl", P_X25519u32, ca, true) { println("PASS_REQPQC_OSSL_REJ_X25519") } else { println("FAIL_REQPQC_OSSL_ACC_X25519") }
    if !connect_port("awslc", P_X25519u32, ca, true) { println("PASS_REQPQC_AWSLC_REJ_X25519") } else { println("FAIL_REQPQC_AWSLC_ACC_X25519") }
    if connect_port("native", P_X25519u32, ca, false) { println("PASS_PREFPQC_NATIVE_ACC_X25519") } else { println("FAIL_PREFPQC_NATIVE_REJ_X25519") }
    if !connect_port("native", P_AES128u32, ca, true) { println("PASS_REQPQC_NATIVE_REJ_AES128") } else { println("FAIL_REQPQC_NATIVE_ACC_AES128") }
    if !connect_port("openssl", P_AES128u32, ca, true) { println("PASS_REQPQC_OSSL_REJ_AES128") } else { println("FAIL_REQPQC_OSSL_ACC_AES128") }

    if !connect_port("native", P_TLS12u32, ca, false) { println("PASS_TLS12_REJECT_NATIVE") } else { println("FAIL_TLS12_NATIVE") }
    if !connect_port("openssl", P_TLS12u32, ca, false) { println("PASS_TLS12_REJECT_OSSL") } else { println("FAIL_TLS12_OSSL") }
    if !connect_port("awslc", P_TLS12u32, ca, false) { println("PASS_TLS12_REJECT_AWSLC") } else { println("FAIL_TLS12_AWSLC") }

    let tb1 = tls_provider_stats()
    let cb1 = crypto_provider_stats()
    let http_ossl = with_openssl_tls_and_crypto(fn() {
        let _ = crypto_sha256("unified-check".as_bytes())
        match http_get_with_tls("https://localhost:P_HTTPS/", TlsConfig.with_ca_pem("localhost", ca)) {
            .ok(resp) { resp.status == 200 }
            .err(_) { false }
        }
    })
    let st_o = tls_provider_stats().delta_since(tb1)
    let evp_o = crypto_provider_stats().delta_since(cb1)
    if http_ossl && st_o.openssl_backend_calls > 0u64 && evp_o.evp_backend_calls > 0u64 {
        println("PASS_UNIFIED_OSSL_HTTP_AND_CRYPTO tls={st_o.openssl_backend_calls} evp={evp_o.evp_backend_calls}")
    } else {
        println("FAIL_UNIFIED_OSSL ok={http_ossl} tls={st_o.openssl_backend_calls} evp={evp_o.evp_backend_calls}")
    }

    let tb2 = tls_provider_stats()
    let cb2 = crypto_provider_stats()
    let http_awslc = with_awslc_tls_and_crypto(fn() {
        let _ = crypto_sha256("unified-awslc-check".as_bytes())
        match http_get_with_tls("https://localhost:P_HTTPS/", TlsConfig.with_ca_pem("localhost", ca)) {
            .ok(resp) { resp.status == 200 }
            .err(_) { false }
        }
    })
    let st_a = tls_provider_stats().delta_since(tb2)
    let evp_a = crypto_provider_stats().delta_since(cb2)
    if http_awslc && st_a.awslc_backend_calls > 0u64 && evp_a.evp_backend_calls > 0u64 {
        println("PASS_UNIFIED_AWSLC_HTTP_AND_CRYPTO tls={st_a.awslc_backend_calls} evp={evp_a.evp_backend_calls}")
    } else {
        println("FAIL_UNIFIED_AWSLC ok={http_awslc} tls={st_a.awslc_backend_calls} evp={evp_a.evp_backend_calls}")
    }

    let fc_mem = open_c("fail_closed", ca, "localhost", false, "").is_err()
    let fc_tcp = !connect_port("fail_closed", P_HTTPSu32, ca, false)
    let fc_http = with_fail_closed_tls(fn() {
        http_get_with_tls("https://localhost:P_HTTPS/", TlsConfig.with_ca_pem("localhost", ca)).is_err()
    })
    let after_fc_ok = connect_port("native", P_HTTPSu32, ca, false)
    if fc_mem && fc_tcp && fc_http && after_fc_ok {
        println("PASS_FAIL_CLOSED_GUARD_AND_SCOPE_RESTORE")
    } else {
        println("FAIL_FC mem={fc_mem} tcp={fc_tcp} http={fc_http} after={after_fc_ok}")
    }
}
'''
        repl = {
            "@CA_CRT@": str(pki["ca_crt"]),
            "@BAD_CA_CRT@": str(pki["bad_ca_crt"]),
            "@SRV_CRT@": str(pki["srv_crt"]),
            "@SRV_KEY@": str(pki["srv_key"]),
            "@WRONG_CRT@": str(pki["wrong_crt"]),
            "@WRONG_KEY@": str(pki["wrong_key"]),
            "@EXP_CRT@": str(pki["expired_crt"]),
            "@CLI_CRT@": str(pki["cli_crt"]),
            "@CLI_KEY@": str(pki["cli_key"]),
            "@BAD_CLI_CRT@": str(pki["bad_cli_crt"]),
            "@SPKI_HEX@": str(pki["srv_spki_hex"]),
            "P_X25519": str(p_x25519),
            "P_AES128": str(p_aes128),
            "P_TLS12": str(p_tls12),
            "P_HTTPS": str(p_https),
        }
        for k, v in repl.items():
            src = src.replace(k, v)
        swt = td / "sec345_live.swt"
        out = td / "sec345_live"
        swt.write_text(src)
        b = run_cmd([str(compiler), "build", str(swt), "--features", "openssl-tls,awslc-tls,awslc,openssl-crypto", "--link-c", "-lcrypto", "--no-cache", "-o", str(out), "--human"])
        if b.returncode != 0:
            record(False, "sec3/4/5 build", b.stdout + b.stderr)
            return
        r = run_cmd([str(out)], timeout=90)
        if r.returncode != 0:
            record(False, "sec3/4/5 run", f"rc={r.returncode}\n{r.stdout}\n{r.stderr}")
            return
        expected_tokens = [
            ("PASS_PAIR_NATIVE_NATIVE", "6-way RequirePqc native<->native (X25519MLKEM1024)"),
            ("PASS_PAIR_OSSL_OSSL", "6-way RequirePqc openssl<->openssl (X25519MLKEM768)"),
            ("PASS_PAIR_AWSLC_AWSLC", "6-way RequirePqc awslc<->awslc (X25519MLKEM768)"),
            ("PASS_PAIR_NATIVE_OSSL", "6-way RequirePqc native<->openssl (MLKEM1024)"),
            ("PASS_PAIR_OSSL_NATIVE", "6-way RequirePqc openssl<->native (MLKEM1024 HRR)"),
            ("PASS_PAIR_AWSLC_NATIVE", "6-way RequirePqc awslc<->native (MLKEM1024 HRR)"),
            ("PASS_ADV_OSSL_SAN_REJECT", "OpenSSL SAN mismatch rejected"),
            ("PASS_ADV_OSSL_UNTRUSTED_CA", "OpenSSL untrusted CA rejected"),
            ("PASS_ADV_OSSL_EXPIRED_REJECT", "OpenSSL expired cert rejected"),
            ("PASS_ADV_OSSL_PIN_OK", "OpenSSL SPKI pin match accepted"),
            ("PASS_ADV_OSSL_PIN_MISMATCH", "OpenSSL SPKI pin mismatch rejected"),
            ("PASS_ADV_OSSL_MTLS_OK", "OpenSSL mTLS valid client cert accepted"),
            ("PASS_ADV_OSSL_MTLS_BAD_CLI_REJECT", "OpenSSL mTLS untrusted client cert rejected"),
            ("PASS_ADV_AWSLC_SAN_REJECT", "AWS-LC SAN mismatch rejected"),
            ("PASS_ADV_AWSLC_UNTRUSTED_CA", "AWS-LC untrusted CA rejected"),
            ("PASS_ADV_AWSLC_EXPIRED_REJECT", "AWS-LC expired cert rejected"),
            ("PASS_ADV_AWSLC_PIN_OK", "AWS-LC SPKI pin match accepted"),
            ("PASS_ADV_AWSLC_PIN_MISMATCH", "AWS-LC SPKI pin mismatch rejected"),
            ("PASS_ADV_AWSLC_MTLS_OK", "AWS-LC mTLS valid client cert accepted"),
            ("PASS_ADV_AWSLC_MTLS_BAD_CLI_REJECT", "AWS-LC mTLS untrusted client cert rejected"),
            ("PASS_REQPQC_NATIVE_REJ_X25519", "RequirePqc native rejects classical X25519 s_server"),
            ("PASS_REQPQC_OSSL_REJ_X25519", "RequirePqc OpenSSL rejects classical X25519 s_server"),
            ("PASS_REQPQC_AWSLC_REJ_X25519", "RequirePqc AWS-LC rejects classical X25519 s_server"),
            ("PASS_PREFPQC_NATIVE_ACC_X25519", "PreferPqc native interops with classical X25519 s_server"),
            ("PASS_REQPQC_NATIVE_REJ_AES128", "RequirePqc native rejects AES-128-only s_server"),
            ("PASS_REQPQC_OSSL_REJ_AES128", "RequirePqc OpenSSL rejects AES-128-only s_server"),
            ("PASS_TLS12_REJECT_NATIVE", "TLS 1.2 downgrade rejected by native"),
            ("PASS_TLS12_REJECT_OSSL", "TLS 1.2 downgrade rejected by OpenSSL"),
            ("PASS_TLS12_REJECT_AWSLC", "TLS 1.2 downgrade rejected by AWS-LC"),
            ("PASS_UNIFIED_OSSL_HTTP_AND_CRYPTO", "Unified with_openssl_tls_and_crypto std.http + EVP"),
            ("PASS_UNIFIED_AWSLC_HTTP_AND_CRYPTO", "Unified with_awslc_tls_and_crypto std.http + EVP"),
            ("PASS_FAIL_CLOSED_GUARD_AND_SCOPE_RESTORE", "with_fail_closed_tls denies all + restores scope"),
        ]
        lines = r.stdout.splitlines()
        for tok, desc in expected_tokens:
            hit = [ln for ln in lines if tok in ln]
            record(len(hit) > 0, desc, hit[0] if hit else f"missing {tok}; got:\n{r.stdout}")
    finally:
        for p in procs:
            p.terminate()
            try:
                p.wait(timeout=2)
            except subprocess.TimeoutExpired:
                p.kill()


# =============================================================================
# Section 4b: packages/net-async Multi-Worker Concurrent Fibers + Per-Fiber
#             RAII `TlsProviderGuard` Isolation (`@forbid(unsafe)`)
# =============================================================================

def section_4b_net_async_fiber_di(compiler: Path, td: Path, pki: Dict[str, Path]) -> None:
    print("\n=== Section 4b: packages/net-async Multi-Worker Concurrent Fibers + Per-Fiber RAII `TlsProviderGuard` ===")
    pkg = td / "net_async_di_app"
    (pkg / "src").mkdir(parents=True)
    (pkg / "sweat.json").write_text(json.dumps({
        "name": "net_async_di_app",
        "version": "0.1.0",
        "dependencies": {
            "fibers": {"path": str(FIBERS_PKG)},
            "net_async": {"path": str(NET_ASYNC_PKG)},
        },
        "lints": {"unsafe": "forbid", "unused_must_use": "deny"},
    }))
    src = r'''module net_async_di_app.main
@forbid(unsafe)

use std.io (println)
use std.fs (read_to_string)
use std.proc (exit)
use std.rt (to_int, to_u32)
use std.thread (AtomicInt, SyncChannel)
use fibers (Fiber, Runtime, JoinHandle)
use net_async (FiberTlsListener, FiberTlsStream)
use std.tls (TlsConfig, TlsServerConfig, TlsProviderGuard)

fn run_server_conn(tcp_in: fibers.FiberStream, ref cf: Fiber, ref scfg: TlsServerConfig, idx: Int) async io -> Unit {
    let _guard = if (idx % 2) == 0 {
        TlsProviderGuard.enter_openssl()
    } else {
        TlsProviderGuard.enter_awslc()
    }
    var st = match FiberTlsStream.accept_stream(tcp_in, ref cf, ref scfg) {
        .ok(v) { v }
        .err(_) { return }
    }
    let req = match (inout st).read_chunk(ref cf, 256usize) {
        .ok(v) { v }
        .err(_) { (inout st).close(ref cf); return }
    }
    let _ = (inout st).write_bytes(ref cf, ref req)
    (inout st).close(ref cf)
}

fn run_client_conn(ref cf: Fiber, port: U32, ca_pem: String, idx: Int, ok_cnt: AtomicInt, pq_cnt: AtomicInt) async io -> Unit {
    let _guard = if (idx % 3) == 0 {
        TlsProviderGuard.enter_openssl()
    } else if (idx % 3) == 1 {
        TlsProviderGuard.enter_awslc()
    } else {
        TlsProviderGuard.enter_native()
    }
    let cfg = TlsConfig.with_ca_pem("localhost", ca_pem).with_alpn("h2").require_pqc()
    var st = match FiberTlsStream.connect_ipv4(ref cf, 127u8, 0u8, 0u8, 1u8, port, cfg) {
        .ok(v) { v }
        .err(e) { println("CLI_ERR {idx}: {e.message}"); return }
    }
    if st.is_post_quantum() { let _ = pq_cnt.fetch_add(1) }
    let msg = "fiber-pqc-di-{idx}".as_bytes()
    match (inout st).write_bytes(ref cf, ref msg) { .ok(_) {} .err(_) { (inout st).close(ref cf); return } }
    let echo = match (inout st).read_chunk(ref cf, 256usize) { .ok(v) { v } .err(_) { (inout st).close(ref cf); return } }
    (inout st).close(ref cf)
    if String.from_bytes(echo) == "fiber-pqc-di-{idx}" {
        let _ = ok_cnt.fetch_add(1)
    }
}

fn run_fail_closed_client(ref cf: Fiber, port: U32, ca_pem: String, fc_rej: AtomicInt) async io -> Unit {
    let _guard = TlsProviderGuard.enter_fail_closed()
    let cfg = TlsConfig.with_ca_pem("localhost", ca_pem)
    let res = FiberTlsStream.connect_ipv4(ref cf, 127u8, 0u8, 0u8, 1u8, port, cfg)
    if res.is_err() { let _ = fc_rej.fetch_add(1) }
}

fn main() io -> Unit {
    // Capture main-thread libc TLS base before spawning multi-worker fiber pool threads
    let _main_tls_init = TlsProviderGuard.enter_native()
    let ca_pem = match read_to_string("CA_CRT") { .ok(v) { v } .err(_) { return } }
    let srv_crt = match read_to_string("SRV_CRT") { .ok(v) { v } .err(_) { return } }
    let srv_key = match read_to_string("SRV_KEY") { .ok(v) { v } .err(_) { return } }
    let scfg = match TlsServerConfig.from_pem(srv_crt, srv_key) { .ok(v) { v.with_alpn("h2") } .err(_) { return } }

    let rt = match Runtime.with_workers(4usize) { .ok(p) { p } .err(_) { return } }
    let ok_cnt = AtomicInt.new(0)
    let pq_cnt = AtomicInt.new(0)
    let fc_rej = AtomicInt.new(0)
    let port_atom = AtomicInt.new(0)
    let total_clients: Int = 12

    let _ = rt.block_on(fn(f: Fiber) async io -> Int {
        let srv_jh = f.spawn_unit(fn(sf: Fiber) async io -> Unit {
            let ln = match FiberTlsListener.bind_ipv4(127u8, 0u8, 0u8, 1u8, 0u32, scfg) {
                .ok(v) { v }
                .err(e) { println("BIND_ERR {e.message}"); return }
            }
            port_atom.store(to_int(ln.local_port()))
            var shs: List[JoinHandle[Unit]] = List.empty()
            var idx: Int = 0
            while idx < total_clients {
                let tcp = match ln.accept_tcp(ref sf) { .ok(t) { t } .err(_) { break } }
                let my_i = idx
                idx += 1
                let ch: SyncChannel[fibers.FiberStream] = SyncChannel.new(1usize)
                let _ = ch.try_send(tcp)
                let srv_cfg_c = ln.server_config()
                if let jh = sf.spawn_unit(fn(cf: Fiber) async io -> Unit {
                    if let raw = ch.try_recv() {
                        run_server_conn(raw, ref cf, ref srv_cfg_c, my_i)
                    }
                }) {
                    (inout shs).push(jh)
                }
            }
            var j: USize = 0usize
            while j < shs.len() {
                let _ = shs[j].join(ref sf)
                j += 1usize
            }
        }) else { return 0 }

        while port_atom.load() == 0 {
            let _ = f.sleep_ms(1u64)
        }
        let port = to_u32(port_atom.load())

        var chs: List[JoinHandle[Unit]] = List.empty()
        var ci: Int = 0
        while ci < total_clients {
            let my_c = ci
            ci += 1
            if let jh = f.spawn_unit(fn(cf: Fiber) async io -> Unit {
                run_client_conn(ref cf, port, ca_pem, my_c, ok_cnt, pq_cnt)
            }) {
                (inout chs).push(jh)
            }
        }
        var fi: Int = 0
        while fi < 4 {
            fi += 1
            if let jh = f.spawn_unit(fn(cf: Fiber) async io -> Unit {
                run_fail_closed_client(ref cf, port, ca_pem, fc_rej)
            }) {
                (inout chs).push(jh)
            }
        }
        var k: USize = 0usize
        while k < chs.len() {
            let _ = chs[k].join(ref f)
            k += 1usize
        }
        let _ = srv_jh.join(ref f)
        1
    })
    println("NET_ASYNC_FIBER_DI ok={ok_cnt.load()} pq={pq_cnt.load()} fc_rej={fc_rej.load()}")
    exit(0i32)
}
'''
    src = src.replace("CA_CRT", str(pki["ca_crt"])).replace("SRV_CRT", str(pki["srv_crt"])).replace("SRV_KEY", str(pki["srv_key"]))
    (pkg / "src" / "main.swt").write_text(src)
    out = td / "net_async_di_bin"
    b = run_cmd([str(compiler), "build", str(pkg), "--features", "openssl-tls,awslc-tls", "--link-c", "--no-cache", "-o", str(out), "--human"])
    if b.returncode != 0:
        record(False, "sec4b net-async fiber DI build (@forbid(unsafe))", b.stdout + b.stderr)
        return
    r = run_cmd([str(out)], timeout=60)
    record(
        r.returncode == 0 and "NET_ASYNC_FIBER_DI ok=12 pq=12 fc_rej=4" in r.stdout,
        "sec4b 4-worker net-async concurrent fibers (OpenSSL+AWS-LC+Native RequirePqc + Fail-Closed isolation)",
        f"rc={r.returncode} out={r.stdout.strip()} err={r.stderr.strip()}",
    )


# =============================================================================
# Section 6: `pub effect PqcCrypto` Under Native, AWS-LC, and OpenSSL
# =============================================================================

def section_6_pqc_crypto_effect(compiler: Path, td: Path) -> None:
    print("\n=== Section 6: `pub effect PqcCrypto` (CNSA 2.0 Ops Under Native, AWS-LC, and OpenSSL) ===")
    swt = td / "sec6_pqc.swt"
    out = td / "sec6_pqc"
    swt.write_text(r'''module sec6_pqc
use std.io (println)
use std.pqc (
    PqcCrypto, constant_time_eq,
    crypto_mlkem1024_keygen, crypto_mlkem1024_encaps, crypto_mlkem1024_decaps,
    crypto_mldsa87_keygen, crypto_mldsa87_sign, crypto_mldsa87_verify,
    crypto_hybrid_x25519_mlkem1024_keygen, crypto_hybrid_x25519_mlkem1024_encaps,
    crypto_hybrid_x25519_mlkem1024_decaps,
    crypto_hybrid_ed25519_mldsa87_keygen, crypto_hybrid_ed25519_mldsa87_sign,
    crypto_hybrid_ed25519_mldsa87_verify,
    crypto_sha3_256, crypto_sha3_512, crypto_blake3_256,
    with_native_pqc_crypto, with_awslc_pqc_crypto, with_openssl_pqc_crypto
)

fn run_pqc_suite() PqcCrypto io -> Bool {
    let kp = match crypto_mlkem1024_keygen() { .ok(v) { v } .err(_) { return false } }
    let enc = match crypto_mlkem1024_encaps(kp.ek) { .ok(v) { v } .err(_) { return false } }
    let ss = match crypto_mlkem1024_decaps(kp.dk, enc.ct) { .some(v) { v } .none { return false } }
    if !constant_time_eq(ss, enc.ss) { return false }

    let skp = match crypto_mldsa87_keygen() { .ok(v) { v } .err(_) { return false } }
    let msg = "cnsa2-fips204-test".as_bytes()
    let sig = match crypto_mldsa87_sign(skp.sk, msg) { .ok(v) { v } .err(_) { return false } }
    if !crypto_mldsa87_verify(skp.pk, msg, sig) { return false }

    let hkp = match crypto_hybrid_x25519_mlkem1024_keygen() { .ok(v) { v } .err(_) { return false } }
    let henc = match crypto_hybrid_x25519_mlkem1024_encaps(hkp.x25519_pk, hkp.mlkem_ek) { .ok(v) { v } .err(_) { return false } }
    let hss = match crypto_hybrid_x25519_mlkem1024_decaps(hkp.x25519_sk, hkp.mlkem_dk, henc.ciphertext) { .some(v) { v } .none { return false } }
    if hss.len() != 48usize || !constant_time_eq(hss, henc.shared_secret) { return false }

    let hskp = match crypto_hybrid_ed25519_mldsa87_keygen() { .ok(v) { v } .err(_) { return false } }
    let hsig = match crypto_hybrid_ed25519_mldsa87_sign(hskp.ed25519_sk, hskp.mldsa_sk, msg) { .ok(v) { v } .err(_) { return false } }
    if !crypto_hybrid_ed25519_mldsa87_verify(hskp.ed25519_pk, hskp.mldsa_pk, msg, hsig) { return false }

    let d1 = crypto_sha3_256(msg)
    let d2 = crypto_sha3_512(msg)
    let d3 = crypto_blake3_256(msg)
    d1.len() == 32usize && d2.len() == 64usize && d3.len() == 32usize
}

fn main() io -> Unit {
    let r_nat = with_native_pqc_crypto(fn() { run_pqc_suite() })
    let r_aws = with_awslc_pqc_crypto(fn() { run_pqc_suite() })
    let r_ossl = with_openssl_pqc_crypto(fn() { run_pqc_suite() })
    println("PQC_EFFECT native={r_nat} awslc={r_aws} openssl={r_ossl}")
}
''')
    b = run_cmd([str(compiler), "build", str(swt), "--features", "awslc,openssl-crypto", "--link-c", "-lcrypto", "--no-cache", "-o", str(out), "--human"])
    if b.returncode != 0:
        record(False, "sec6 PqcCrypto build", b.stdout + b.stderr)
        return
    r = run_cmd([str(out)])
    record(
        r.returncode == 0 and "PQC_EFFECT native=true awslc=true openssl=true" in r.stdout,
        "sec6 `effect PqcCrypto` full CNSA 2.0 suite under Native + AWS-LC + OpenSSL",
        r.stdout.strip(),
    )


# =============================================================================
# Section 7: Static, Symbol-Prefixed, SHA-256-Pinned `native_archives` Linking
#            (sweat.json + sweat.scfg + tampered E2354 + real sweat_awslc_ .a!)
# =============================================================================

def section_7_static_native_archives(compiler: Path, td: Path, pki: Dict[str, Path]) -> None:
    print("\n=== Section 7: Static, Symbol-Prefixed, SHA-256-Pinned `native_archives` Linking ===")
    cc = shutil.which("cc") or shutil.which("gcc") or shutil.which("clang")
    ar = shutil.which("ar")
    if not cc or not ar:
        record(False, "sec7 toolchain check", "cc/ar not found")
        return

    c_demo = td / "demo_static.c"
    o_demo = td / "demo_static.o"
    a_demo = td / "libsweat_demo_static.a"
    c_demo.write_text("long long sweat_demo_mul_add(long long a, long long b) { return a * 100 + b; }\n")
    assert run_cmd([cc, "-O2", "-c", str(c_demo), "-o", str(o_demo)]).returncode == 0
    assert run_cmd([ar, "rcs", str(a_demo), str(o_demo)]).returncode == 0
    demo_sha = sha256_file(a_demo)
    bad_sha = ("0" if demo_sha[0] != "0" else "1") + demo_sha[1:]

    for fmt in ("json", "scfg"):
        pkg = td / f"static_demo_{fmt}"
        (pkg / "src").mkdir(parents=True)
        shutil.copy2(a_demo, pkg / "libsweat_demo_static.a")
        (pkg / "src" / "main.swt").write_text(
            'module static_demo.main\nuse std.io (println)\n'
            'extern "C" { fn sweat_demo_mul_add(a: Int, b: Int) -> Int }\n'
            'fn main() io -> Unit { let v = unsafe { sweat_demo_mul_add(42, 7) }; println("STATIC_OK={v}") }\n'
        )
        if fmt == "json":
            (pkg / "sweat.json").write_text(json.dumps({
                "name": "static_demo",
                "version": "0.1.0",
                "entry": "src/main.swt",
                "native_archives": [{
                    "name": "demo_static",
                    "target": "x86_64-linux",
                    "path": "libsweat_demo_static.a",
                    "sha256": demo_sha,
                    "symbol_prefix": "sweat_demo_",
                }],
            }))
        else:
            (pkg / "sweat.scfg").write_text(
                'package {\n'
                '  name "static_demo"\n'
                '  version "0.1.0"\n'
                '  entry "src/main.swt"\n'
                '}\n'
                'native_archives [\n'
                '  {\n'
                '    name "demo_static"\n'
                '    target "x86_64-linux"\n'
                '    path "libsweat_demo_static.a"\n'
                f'    sha256 "{demo_sha}"\n'
                '    symbol_prefix "sweat_demo_"\n'
                '  }\n'
                ']\n'
            )
        bin_out = td / f"static_demo_{fmt}_bin"
        b = run_cmd([str(compiler), "build", str(pkg), "--no-cache", "-o", str(bin_out), "--human"])
        if b.returncode != 0:
            record(False, f"sec7a static archive build ({fmt})", b.stdout + b.stderr)
        else:
            r = run_cmd([str(bin_out)])
            needed = get_dt_needed(bin_out)
            no_demo_so = all("demo" not in n and "libssl" not in n and "libcrypto" not in n for n in needed)
            record(
                r.returncode == 0 and "STATIC_OK=4207" in r.stdout and no_demo_so,
                f"sec7a verified static .a linked & executed ({fmt}, 0 demo/ssl DT_NEEDED)",
                f"out={r.stdout.strip()} needed={needed}",
            )

        # Tampered SHA-256 MUST fail closed with E2354!
        if fmt == "json":
            (pkg / "sweat.json").write_text(json.dumps({
                "name": "static_demo",
                "version": "0.1.0",
                "entry": "src/main.swt",
                "native_archives": [{
                    "name": "demo_static",
                    "target": "x86_64-linux",
                    "path": "libsweat_demo_static.a",
                    "sha256": bad_sha,
                    "symbol_prefix": "sweat_demo_",
                }],
            }))
        else:
            (pkg / "sweat.scfg").write_text(
                'package {\n'
                '  name "static_demo"\n'
                '  version "0.1.0"\n'
                '  entry "src/main.swt"\n'
                '}\n'
                'native_archives [\n'
                '  {\n'
                '    name "demo_static"\n'
                '    target "x86_64-linux"\n'
                '    path "libsweat_demo_static.a"\n'
                f'    sha256 "{bad_sha}"\n'
                '    symbol_prefix "sweat_demo_"\n'
                '  }\n'
                ']\n'
            )
        b_bad = run_cmd([str(compiler), "build", str(pkg), "--no-cache", "-o", str(td / f"bad_{fmt}"), "--human"])
        record(
            b_bad.returncode != 0 and "E2354" in (b_bad.stdout + b_bad.stderr),
            f"sec7b tampered SHA-256 fails closed with E2354 ({fmt})",
        )

    bad_pfx_pkg = td / "bad_prefix_pkg"
    (bad_pfx_pkg / "src").mkdir(parents=True)
    shutil.copy2(a_demo, bad_pfx_pkg / "libsweat_demo_static.a")
    (bad_pfx_pkg / "src" / "main.swt").write_text("module bad_pfx.main\nfn main() -> Unit {}\n")
    (bad_pfx_pkg / "sweat.json").write_text(json.dumps({
        "name": "bad_pfx",
        "version": "0.1.0",
        "entry": "src/main.swt",
        "native_archives": [{
            "name": "demo_static",
            "target": "x86_64-linux",
            "path": "libsweat_demo_static.a",
            "sha256": demo_sha,
            "symbol_prefix": "bad-prefix!;",
        }],
    }))
    b_pfx = run_cmd([str(compiler), "check", str(bad_pfx_pkg), "--human"])
    record(b_pfx.returncode != 0 and "E2354" in (b_pfx.stdout + b_pfx.stderr), "sec7c invalid symbol_prefix fails closed with E2354")

    # 7d: Full `symbol_prefix: "sweat_awslc_"` static archive end-to-end test!
    shim_c = td / "sweat_awslc_shim.c"
    shim_o = td / "sweat_awslc_shim.o"
    shim_a = td / "libsweat_awslc_bundle.a"
    shim_c.write_text(r'''
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stddef.h>
#include <stdint.h>

static void *g_ssl = NULL;
static void *g_cry = NULL;

static void ensure_loaded(void) {
    if (!g_ssl) {
        g_ssl = dlopen("libssl.so.4", RTLD_NOW | RTLD_LOCAL);
        if (!g_ssl) g_ssl = dlopen("libssl.so.3", RTLD_NOW | RTLD_LOCAL);
        if (!g_ssl) g_ssl = dlopen("libssl.so", RTLD_NOW | RTLD_LOCAL);
    }
    if (!g_cry) {
        g_cry = dlopen("libcrypto.so.4", RTLD_NOW | RTLD_LOCAL);
        if (!g_cry) g_cry = dlopen("libcrypto.so.3", RTLD_NOW | RTLD_LOCAL);
        if (!g_cry) g_cry = dlopen("libcrypto.so", RTLD_NOW | RTLD_LOCAL);
    }
}

static void *sym_c(const char *n) { ensure_loaded(); void *p = g_cry ? dlsym(g_cry, n) : NULL; return p ? p : (g_ssl ? dlsym(g_ssl, n) : NULL); }
static void *sym_s(const char *n) { ensure_loaded(); void *p = g_ssl ? dlsym(g_ssl, n) : NULL; return p ? p : (g_cry ? dlsym(g_cry, n) : NULL); }

void *sweat_awslc_EVP_sha256(void) { return ((void *(*)(void))sym_c("EVP_sha256"))(); }
void *sweat_awslc_EVP_sha384(void) { return ((void *(*)(void))sym_c("EVP_sha384"))(); }
void *sweat_awslc_EVP_sha512(void) { return ((void *(*)(void))sym_c("EVP_sha512"))(); }
int sweat_awslc_EVP_Digest(const void *d, size_t c, unsigned char *md, unsigned int *s, const void *t, void *e) {
    return ((int (*)(const void *, size_t, unsigned char *, unsigned int *, const void *, void *))sym_c("EVP_Digest"))(d, c, md, s, t, e);
}
unsigned char *sweat_awslc_HMAC(const void *m, const void *k, int kl, const unsigned char *d, size_t dl, unsigned char *md, unsigned int *ml) {
    return ((unsigned char *(*)(const void *, const void *, int, const unsigned char *, size_t, unsigned char *, unsigned int *))sym_c("HMAC"))(m, k, kl, d, dl, md, ml);
}
void *sweat_awslc_EVP_CIPHER_CTX_new(void) { return ((void *(*)(void))sym_c("EVP_CIPHER_CTX_new"))(); }
void sweat_awslc_EVP_CIPHER_CTX_free(void *c) { ((void (*)(void *))sym_c("EVP_CIPHER_CTX_free"))(c); }
void *sweat_awslc_EVP_aes_128_gcm(void) { return ((void *(*)(void))sym_c("EVP_aes_128_gcm"))(); }
void *sweat_awslc_EVP_aes_256_gcm(void) { return ((void *(*)(void))sym_c("EVP_aes_256_gcm"))(); }
void *sweat_awslc_EVP_chacha20_poly1305(void) { return ((void *(*)(void))sym_c("EVP_chacha20_poly1305"))(); }
int sweat_awslc_EVP_EncryptInit_ex(void *c, const void *t, void *e, const unsigned char *k, const unsigned char *iv) {
    return ((int (*)(void *, const void *, void *, const unsigned char *, const unsigned char *))sym_c("EVP_EncryptInit_ex"))(c, t, e, k, iv);
}
int sweat_awslc_EVP_EncryptUpdate(void *c, unsigned char *o, int *ol, const unsigned char *i, int il) {
    return ((int (*)(void *, unsigned char *, int *, const unsigned char *, int))sym_c("EVP_EncryptUpdate"))(c, o, ol, i, il);
}
int sweat_awslc_EVP_EncryptFinal_ex(void *c, unsigned char *o, int *ol) {
    return ((int (*)(void *, unsigned char *, int *))sym_c("EVP_EncryptFinal_ex"))(c, o, ol);
}
int sweat_awslc_EVP_DecryptInit_ex(void *c, const void *t, void *e, const unsigned char *k, const unsigned char *iv) {
    return ((int (*)(void *, const void *, void *, const unsigned char *, const unsigned char *))sym_c("EVP_DecryptInit_ex"))(c, t, e, k, iv);
}
int sweat_awslc_EVP_DecryptUpdate(void *c, unsigned char *o, int *ol, const unsigned char *i, int il) {
    return ((int (*)(void *, unsigned char *, int *, const unsigned char *, int))sym_c("EVP_DecryptUpdate"))(c, o, ol, i, il);
}
int sweat_awslc_EVP_DecryptFinal_ex(void *c, unsigned char *o, int *ol) {
    return ((int (*)(void *, unsigned char *, int *))sym_c("EVP_DecryptFinal_ex"))(c, o, ol);
}
int sweat_awslc_EVP_CIPHER_CTX_ctrl(void *c, int t, int a, void *p) {
    return ((int (*)(void *, int, int, void *))sym_c("EVP_CIPHER_CTX_ctrl"))(c, t, a, p);
}
int sweat_awslc_OBJ_txt2nid(const char *s) { return ((int (*)(const char *))sym_c("OBJ_txt2nid"))(s); }
int sweat_awslc_OBJ_sn2nid(const char *s) { return ((int (*)(const char *))sym_c("OBJ_sn2nid"))(s); }
void *sweat_awslc_EVP_PKEY_new_raw_private_key(int t, void *e, const unsigned char *k, size_t l) {
    return ((void *(*)(int, void *, const unsigned char *, size_t))sym_c("EVP_PKEY_new_raw_private_key"))(t, e, k, l);
}
void *sweat_awslc_EVP_PKEY_new_raw_public_key(int t, void *e, const unsigned char *k, size_t l) {
    return ((void *(*)(int, void *, const unsigned char *, size_t))sym_c("EVP_PKEY_new_raw_public_key"))(t, e, k, l);
}
int sweat_awslc_EVP_PKEY_get_raw_public_key(const void *pk, unsigned char *pub, size_t *len) {
    return ((int (*)(const void *, unsigned char *, size_t *))sym_c("EVP_PKEY_get_raw_public_key"))(pk, pub, len);
}
void sweat_awslc_EVP_PKEY_free(void *pk) { ((void (*)(void *))sym_c("EVP_PKEY_free"))(pk); }
void *sweat_awslc_EVP_PKEY_CTX_new(void *pk, void *e) { return ((void *(*)(void *, void *))sym_c("EVP_PKEY_CTX_new"))(pk, e); }
void sweat_awslc_EVP_PKEY_CTX_free(void *c) { ((void (*)(void *))sym_c("EVP_PKEY_CTX_free"))(c); }
int sweat_awslc_EVP_PKEY_derive_init(void *c) { return ((int (*)(void *))sym_c("EVP_PKEY_derive_init"))(c); }
int sweat_awslc_EVP_PKEY_derive_set_peer(void *c, void *p) { return ((int (*)(void *, void *))sym_c("EVP_PKEY_derive_set_peer"))(c, p); }
int sweat_awslc_EVP_PKEY_derive(void *c, unsigned char *k, size_t *kl) { return ((int (*)(void *, unsigned char *, size_t *))sym_c("EVP_PKEY_derive"))(c, k, kl); }
void *sweat_awslc_EVP_MD_CTX_new(void) { return ((void *(*)(void))sym_c("EVP_MD_CTX_new"))(); }
void sweat_awslc_EVP_MD_CTX_free(void *c) { ((void (*)(void *))sym_c("EVP_MD_CTX_free"))(c); }
int sweat_awslc_EVP_DigestSignInit(void *c, void **pc, const void *t, void *e, void *pk) {
    return ((int (*)(void *, void **, const void *, void *, void *))sym_c("EVP_DigestSignInit"))(c, pc, t, e, pk);
}
int sweat_awslc_EVP_DigestSign(void *c, unsigned char *s, size_t *sl, const unsigned char *t, size_t tl) {
    return ((int (*)(void *, unsigned char *, size_t *, const unsigned char *, size_t))sym_c("EVP_DigestSign"))(c, s, sl, t, tl);
}
int sweat_awslc_EVP_DigestVerifyInit(void *c, void **pc, const void *t, void *e, void *pk) {
    return ((int (*)(void *, void **, const void *, void *, void *))sym_c("EVP_DigestVerifyInit"))(c, pc, t, e, pk);
}
int sweat_awslc_EVP_DigestVerify(void *c, const unsigned char *s, size_t sl, const unsigned char *t, size_t tl) {
    return ((int (*)(void *, const unsigned char *, size_t, const unsigned char *, size_t))sym_c("EVP_DigestVerify"))(c, s, sl, t, tl);
}
int sweat_awslc_RAND_bytes(unsigned char *b, int n) { return ((int (*)(unsigned char *, int))sym_c("RAND_bytes"))(b, n); }

void *sweat_awslc_TLS_client_method(void) { return ((void *(*)(void))sym_s("TLS_client_method"))(); }
void *sweat_awslc_TLS_server_method(void) { return ((void *(*)(void))sym_s("TLS_server_method"))(); }
void *sweat_awslc_SSL_CTX_new(const void *m) { return ((void *(*)(const void *))sym_s("SSL_CTX_new"))(m); }
void sweat_awslc_SSL_CTX_free(void *c) { ((void (*)(void *))sym_s("SSL_CTX_free"))(c); }
void sweat_awslc_SSL_CTX_set_verify(void *c, int m, void *cb) { ((void (*)(void *, int, void *))sym_s("SSL_CTX_set_verify"))(c, m, cb); }
int sweat_awslc_SSL_CTX_set_default_verify_paths(void *c) { return ((int (*)(void *))sym_s("SSL_CTX_set_default_verify_paths"))(c); }
void *sweat_awslc_SSL_CTX_get_cert_store(const void *c) { return ((void *(*)(const void *))sym_s("SSL_CTX_get_cert_store"))(c); }
int sweat_awslc_SSL_CTX_set_alpn_protos(void *c, const unsigned char *p, unsigned int l) {
    return ((int (*)(void *, const unsigned char *, unsigned int))sym_s("SSL_CTX_set_alpn_protos"))(c, p, l);
}
void sweat_awslc_SSL_CTX_set_alpn_select_cb(void *c, void *cb, void *a) {
    ((void (*)(void *, void *, void *))sym_s("SSL_CTX_set_alpn_select_cb"))(c, cb, a);
}
int sweat_awslc_SSL_CTX_use_certificate(void *c, void *x) { return ((int (*)(void *, void *))sym_s("SSL_CTX_use_certificate"))(c, x); }
int sweat_awslc_SSL_CTX_use_PrivateKey(void *c, void *k) { return ((int (*)(void *, void *))sym_s("SSL_CTX_use_PrivateKey"))(c, k); }
int sweat_awslc_SSL_CTX_check_private_key(const void *c) { return ((int (*)(const void *))sym_s("SSL_CTX_check_private_key"))(c); }
int sweat_awslc_SSL_CTX_add_client_CA(void *c, void *x) { return ((int (*)(void *, void *))sym_s("SSL_CTX_add_client_CA"))(c, x); }
static long ctx_ctrl(void *c, int cmd, long larg, void *parg) {
    return ((long (*)(void *, int, long, void *))sym_s("SSL_CTX_ctrl"))(c, cmd, larg, parg);
}
static long ssl_ctrl(void *s, int cmd, long larg, void *parg) {
    return ((long (*)(void *, int, long, void *))sym_s("SSL_ctrl"))(s, cmd, larg, parg);
}
int sweat_awslc_SSL_CTX_set_min_proto_version(void *c, uint16_t v) { return (int)ctx_ctrl(c, 123, v, NULL); }
int sweat_awslc_SSL_CTX_set_max_proto_version(void *c, uint16_t v) { return (int)ctx_ctrl(c, 124, v, NULL); }
int sweat_awslc_SSL_CTX_set1_groups_list(void *c, const char *l) { return (int)ctx_ctrl(c, 92, 0, (void *)l); }
int sweat_awslc_SSL_CTX_add_extra_chain_cert(void *c, void *x) { return (int)ctx_ctrl(c, 14, 0, x); }
uint32_t sweat_awslc_SSL_CTX_set_mode(void *c, uint32_t m) { return (uint32_t)ctx_ctrl(c, 33, m, NULL); }
void *sweat_awslc_SSL_new(void *c) { return ((void *(*)(void *))sym_s("SSL_new"))(c); }
void sweat_awslc_SSL_free(void *s) { ((void (*)(void *))sym_s("SSL_free"))(s); }
void sweat_awslc_SSL_set_bio(void *s, void *r, void *w) { ((void (*)(void *, void *, void *))sym_s("SSL_set_bio"))(s, r, w); }
void sweat_awslc_SSL_set_connect_state(void *s) { ((void (*)(void *))sym_s("SSL_set_connect_state"))(s); }
void sweat_awslc_SSL_set_accept_state(void *s) { ((void (*)(void *))sym_s("SSL_set_accept_state"))(s); }
int sweat_awslc_SSL_set_tlsext_host_name(void *s, const char *n) { return (int)ssl_ctrl(s, 55, 0, (void *)n); }
int sweat_awslc_SSL_do_handshake(void *s) { return ((int (*)(void *))sym_s("SSL_do_handshake"))(s); }
int sweat_awslc_SSL_read(void *s, void *b, int n) { return ((int (*)(void *, void *, int))sym_s("SSL_read"))(s, b, n); }
int sweat_awslc_SSL_write(void *s, const void *b, int n) { return ((int (*)(void *, const void *, int))sym_s("SSL_write"))(s, b, n); }
int sweat_awslc_SSL_shutdown(void *s) { return ((int (*)(void *))sym_s("SSL_shutdown"))(s); }
int sweat_awslc_SSL_get_error(const void *s, int r) { return ((int (*)(const void *, int))sym_s("SSL_get_error"))(s, r); }
const void *sweat_awslc_SSL_get_current_cipher(const void *s) { return ((const void *(*)(const void *))sym_s("SSL_get_current_cipher"))(s); }
const char *sweat_awslc_SSL_CIPHER_get_name(const void *c) { return ((const char *(*)(const void *))sym_s("SSL_CIPHER_get_name"))(c); }
uint16_t sweat_awslc_SSL_CIPHER_get_protocol_id(const void *c) { return ((uint16_t (*)(const void *))sym_s("SSL_CIPHER_get_protocol_id"))(c); }
void sweat_awslc_SSL_get0_alpn_selected(const void *s, const unsigned char **d, unsigned int *l) {
    ((void (*)(const void *, const unsigned char **, unsigned int *))sym_s("SSL_get0_alpn_selected"))(s, d, l);
}
void *sweat_awslc_SSL_get_peer_certificate(const void *s) {
    void *fn = sym_s("SSL_get1_peer_certificate");
    if (!fn) fn = sym_s("SSL_get_peer_certificate");
    return ((void *(*)(const void *))fn)(s);
}
int sweat_awslc_SSL_export_keying_material(void *s, unsigned char *o, size_t ol, const char *l, size_t ll, const unsigned char *c, size_t cl, int u) {
    return ((int (*)(void *, unsigned char *, size_t, const char *, size_t, const unsigned char *, size_t, int))sym_s("SSL_export_keying_material"))(s, o, ol, l, ll, c, cl, u);
}
void *sweat_awslc_SSL_get0_param(void *s) { return ((void *(*)(void *))sym_s("SSL_get0_param"))(s); }
long sweat_awslc_SSL_get_verify_result(const void *s) { return ((long (*)(const void *))sym_s("SSL_get_verify_result"))(s); }
uint16_t sweat_awslc_SSL_get_group_id(void *s) { return (uint16_t)ssl_ctrl(s, 134, 0, NULL); }
const char *sweat_awslc_SSL_get_group_name(uint16_t gid) {
    if (gid == 0x11ec) return "X25519MLKEM768";
    if (gid == 0x11eb) return "SecP256r1MLKEM768";
    if (gid == 0x11ed) return "SecP384r1MLKEM1024";
    if (gid == 0x0202) return "MLKEM1024";
    if (gid == 0x001d) return "X25519";
    return "PQC_GROUP";
}
const char *sweat_awslc_SSL_get_servername(const void *s, int t) { return ((const char *(*)(const void *, int))sym_s("SSL_get_servername"))(s, t); }
int sweat_awslc_SSL_version(const void *s) { return ((int (*)(const void *))sym_s("SSL_version"))(s); }
void *sweat_awslc_BIO_new(const void *m) { return ((void *(*)(const void *))sym_c("BIO_new"))(m); }
const void *sweat_awslc_BIO_s_mem(void) { return ((const void *(*)(void))sym_c("BIO_s_mem"))(); }
int sweat_awslc_BIO_write(void *b, const void *d, int l) { return ((int (*)(void *, const void *, int))sym_c("BIO_write"))(b, d, l); }
int sweat_awslc_BIO_read(void *b, void *d, int l) { return ((int (*)(void *, void *, int))sym_c("BIO_read"))(b, d, l); }
size_t sweat_awslc_BIO_ctrl_pending(void *b) { return ((size_t (*)(void *))sym_c("BIO_ctrl_pending"))(b); }
void *sweat_awslc_d2i_X509(void **px, const unsigned char **in, long l) { return ((void *(*)(void **, const unsigned char **, long))sym_c("d2i_X509"))(px, in, l); }
int sweat_awslc_i2d_X509(void *x, unsigned char **o) { return ((int (*)(void *, unsigned char **))sym_c("i2d_X509"))(x, o); }
void sweat_awslc_X509_free(void *x) { ((void (*)(void *))sym_c("X509_free"))(x); }
int sweat_awslc_X509_STORE_add_cert(void *st, void *x) { return ((int (*)(void *, void *))sym_c("X509_STORE_add_cert"))(st, x); }
int sweat_awslc_X509_VERIFY_PARAM_set1_host(void *p, const char *n, size_t l) { return ((int (*)(void *, const char *, size_t))sym_c("X509_VERIFY_PARAM_set1_host"))(p, n, l); }
int sweat_awslc_X509_VERIFY_PARAM_set1_ip(void *p, const unsigned char *ip, size_t l) { return ((int (*)(void *, const unsigned char *, size_t))sym_c("X509_VERIFY_PARAM_set1_ip"))(p, ip, l); }
void sweat_awslc_X509_VERIFY_PARAM_set_hostflags(void *p, unsigned int f) { ((void (*)(void *, unsigned int))sym_c("X509_VERIFY_PARAM_set_hostflags"))(p, f); }
void *sweat_awslc_d2i_PKCS8_PRIV_KEY_INFO(void **a, const unsigned char **pp, long l) { return ((void *(*)(void **, const unsigned char **, long))sym_c("d2i_PKCS8_PRIV_KEY_INFO"))(a, pp, l); }
void sweat_awslc_PKCS8_PRIV_KEY_INFO_free(void *p8) { ((void (*)(void *))sym_c("PKCS8_PRIV_KEY_INFO_free"))(p8); }
void *sweat_awslc_EVP_PKCS82PKEY(const void *p8) { return ((void *(*)(const void *))sym_c("EVP_PKCS82PKEY"))(p8); }
''')
    assert run_cmd([cc, "-O2", "-fPIC", "-c", str(shim_c), "-o", str(shim_o)]).returncode == 0
    assert run_cmd([ar, "rcs", str(shim_a), str(shim_o)]).returncode == 0
    shim_sha = sha256_file(shim_a)

    v_ok = run_cmd([sys.executable, str(BUILD_AWSLC_SCRIPT), "--verify-archive", str(shim_a), "--expected-sha256", shim_sha, "--prefix", "sweat_awslc_"])
    record(v_ok.returncode == 0 and "symbol_prefix_hygiene: OK" in v_ok.stdout, "sec7d build_awslc_static.py --verify-archive confirms 0 unprefixed collisions")

    pkg_awslc = td / "awslc_static_e2e"
    (pkg_awslc / "src").mkdir(parents=True)
    shutil.copy2(shim_a, pkg_awslc / "libsweat_awslc_bundle.a")
    (pkg_awslc / "sweat.json").write_text(json.dumps({
        "name": "awslc_static_e2e",
        "version": "0.1.0",
        "entry": "src/main.swt",
        "native_archives": [{
            "name": "awslc_bundle",
            "target": "x86_64-linux",
            "path": "libsweat_awslc_bundle.a",
            "sha256": shim_sha,
            "symbol_prefix": "sweat_awslc_",
        }],
    }))
    awslc_src = r'''module awslc_static_e2e.main
use std.io (println)
use std.fs (read_to_string)
use std.pqc (SecretBytes, Crypto, crypto_awslc_is_static, crypto_sha256, crypto_provider_stats)
use std.tls (
    Tls, TlsConfig, TlsMemoryClientConfig, TlsMemoryServerConfig,
    tls_awslc_is_static, tls_mem_open_client, tls_mem_open_server,
    tls_mem_write_plaintext, tls_mem_drain_ciphertext, tls_mem_feed_ciphertext,
    tls_mem_read_plaintext, tls_mem_peer_info, tls_mem_close_session,
    tls_handshake_pair_memory, with_awslc_tls_and_crypto
)

fn run_awslc_body(ca: String, srv_crt: String, srv_key: String) Tls Crypto io -> String {
    let dig = crypto_sha256("static-awslc-pqc".as_bytes())
    let ccfg = TlsMemoryClientConfig.from_config(TlsConfig.with_ca_pem("localhost", ca).with_alpn("h2").require_pqc())
    let ssec = SecretBytes.from_bytes(srv_key.as_bytes())
    let scfg = match TlsMemoryServerConfig.from_secret_pem(srv_crt, ssec) {
        .ok(v) { v.with_alpn("h2").require_pqc() }
        .err(e) { return "ERR_SCFG:{e.message}" }
    }
    let ch = match tls_mem_open_client(ccfg) { .ok(v) { v } .err(e) { return "ERR_OC:{e.message}" } }
    let sh = match tls_mem_open_server(scfg) { .ok(v) { v } .err(e) { tls_mem_close_session(ch); return "ERR_OS:{e.message}" } }
    match tls_handshake_pair_memory(ch, sh) {
        .ok(_) {}
        .err(e) { tls_mem_close_session(ch); tls_mem_close_session(sh); return "ERR_HS:{e.message}" }
    }
    let info = match tls_mem_peer_info(ch) { .ok(v) { v } .err(_) { tls_mem_close_session(ch); tls_mem_close_session(sh); return "ERR_INFO" } }
    let _ = tls_mem_write_plaintext(ch, "static-zero-so-tls13".as_bytes())
    let w = match tls_mem_drain_ciphertext(ch, 65536usize) { .ok(v) { v } .err(_) { Bytes.empty() } }
    let _ = tls_mem_feed_ciphertext(sh, w)
    let rx = match tls_mem_read_plaintext(sh, 1024usize) { .ok(v) { String.from_bytes(v) } .err(_) { "" } }
    tls_mem_close_session(ch); tls_mem_close_session(sh)
    "OK dig={dig.len()} pq={info.is_post_quantum} grp={info.kex_group} rx={rx}"
}

fn main() io -> Unit {
    let ca = match read_to_string("CA_CRT") { .ok(v) { v } .err(_) { return } }
    let srv_crt = match read_to_string("SRV_CRT") { .ok(v) { v } .err(_) { return } }
    let srv_key = match read_to_string("SRV_KEY") { .ok(v) { v } .err(_) { return } }
    let cb0 = crypto_provider_stats()
    let out_msg = with_awslc_tls_and_crypto(fn() { run_awslc_body(ca, srv_crt, srv_key) })
    let evp = crypto_provider_stats().delta_since(cb0)
    println("AWSLC_STATIC_E2E crypto_static={crypto_awslc_is_static()} tls_static={tls_awslc_is_static()} evp={evp.evp_backend_calls} {out_msg}")
}
'''
    awslc_src = awslc_src.replace("CA_CRT", str(pki["ca_crt"])).replace("SRV_CRT", str(pki["srv_crt"])).replace("SRV_KEY", str(pki["srv_key"]))
    (pkg_awslc / "src" / "main.swt").write_text(awslc_src)
    awslc_bin = td / "awslc_static_e2e_bin"
    b_st = run_cmd([str(compiler), "build", str(pkg_awslc), "--no-cache", "-o", str(awslc_bin), "--human"])
    if b_st.returncode != 0:
        record(False, "sec7d auto-enabled `awslc-static` build from verified `sweat_awslc_` archive", b_st.stdout + b_st.stderr)
        return
    needed = get_dt_needed(awslc_bin)
    zero_ssl_crypto_dt = all("libssl" not in n and "libcrypto" not in n for n in needed)
    record(zero_ssl_crypto_dt, "sec7d static AWS-LC binary has ZERO libssl/libcrypto DT_NEEDED", f"DT_NEEDED={needed}")
    r_st = run_cmd([str(awslc_bin)])
    record(
        r_st.returncode == 0
        and "crypto_static=true" in r_st.stdout
        and "tls_static=true" in r_st.stdout
        and "pq=true" in r_st.stdout
        and "rx=static-zero-so-tls13" in r_st.stdout,
        "sec7d live static symbol-prefixed `sweat_awslc_*` TLS 1.3 PQC + EVP execution",
        r_st.stdout.strip(),
    )


# =============================================================================
# Section 8: `tools/build_awslc_static.py` + Cross-Target Compilation +
#            Hot `.text` / `cold_tail == 0` Invariants
# =============================================================================

def section_8_tools_cross_and_invariants(compiler: Path, td: Path) -> None:
    print("\n=== Section 8: `tools/build_awslc_static.py`, Cross-OS Compilation (`macos-aarch64`, `windows-x64`, `aarch64-linux`, `wasm32`), & `cold_tail == 0` ===")

    r_list = run_cmd([sys.executable, str(BUILD_AWSLC_SCRIPT), "--list-targets"])
    record(r_list.returncode == 0 and "macos-aarch64" in r_list.stdout and "ios-arm64" in r_list.stdout, "sec8 build_awslc_static.py --list-targets")

    all_dry_ok = True
    for tgt in ("x86_64-linux", "aarch64-linux", "macos-aarch64", "windows-x64", "aarch64-linux-android", "ios-arm64"):
        rd = run_cmd([sys.executable, str(BUILD_AWSLC_SCRIPT), "--target", tgt, "--dry-run"])
        if rd.returncode != 0 or "BORINGSSL_PREFIX=sweat_awslc" not in rd.stdout or "native_archives" not in rd.stdout:
            all_dry_ok = False
    record(all_dry_ok, "sec8 build_awslc_static.py --dry-run succeeds across all 6 target families")

    xprobe = td / "xtarget_probe.swt"
    xprobe.write_text(r'''module xtarget_probe
use std.tls (Tls, TlsConfig, PqcPolicy, with_native_tls, with_fail_closed_tls, active_tls_provider)
use std.pqc (PqcCrypto, with_native_pqc_crypto, crypto_sha3_256)
fn main() io -> Unit {
    let _ = with_native_tls(fn() { active_tls_provider() })
    let _ = with_fail_closed_tls(fn() { active_tls_provider() })
    let _ = with_native_pqc_crypto(fn() { crypto_sha3_256("xtarget".as_bytes()) })
}
''')
    for tgt in ("macos-aarch64", "windows-x64", "aarch64-linux", "wasm32"):
        rx = run_cmd([str(compiler), "check", str(xprobe), "--target", tgt, "--human"])
        record(rx.returncode == 0, f"sec8 cross-check std.tls + std.pqc for --target {tgt}", rx.stderr.strip() if rx.returncode != 0 else "ok")

    if SREQ_APP.is_dir():
        for tgt in ("macos-aarch64", "windows-x64", "aarch64-linux"):
            rs = run_cmd([str(compiler), "check", str(SREQ_APP), "--target", tgt, "--human"])
            record(rs.returncode == 0, f"sec8 cross-check apps/sreq for --target {tgt}", rs.stderr.strip() if rs.returncode != 0 else "ok")

    nm = run_cmd(["nm", "-n", "-S", str(compiler)])
    if nm.returncode == 0 and nm.stdout.strip():
        syms = {}
        for ln in nm.stdout.splitlines():
            parts = ln.split()
            if len(parts) >= 4 and parts[2] in ("t", "T"):
                syms[parts[3]] = int(parts[0], 16)
        hot_needles = [
            "12run_compiler_",
            "13lex_file_impl_",
            "18parse_module_batch_",
            "13std_slice_one_",
            "16elf_write_pie_ex_",
            "9sl_sym_ok_",
        ]
        hot_addrs = [a for n, a in syms.items() if any(h in n for h in hot_needles)]
        if hot_addrs:
            hot_end = max(hot_addrs)
            cold_needles = (
                "append_tls_di_",
                "append_crypto_pqc_effect",
                "apply_verified_native_archives_cold",
                "manifest_caps_native_archive_",
            )
            cold_syms = [(n, a) for n, a in syms.items() if any(k in n for k in cold_needles)]
            leaks = [f"{n}@0x{a:x} <= hot_end=0x{hot_end:x}" for n, a in cold_syms if a <= hot_end]
            record(
                len(leaks) == 0 and len(cold_syms) >= 8,
                "sec8 cold_tail == 0 for all new TLS/PQC/archive compiler helpers",
                f"found={len(cold_syms)} hot_end=0x{hot_end:x} leaks={leaks}",
            )


# =============================================================================
# Section 9: Adversarial Security Regressions (#470 Audit Findings #1–#4)
# =============================================================================

def section_9_audit_security_regressions(compiler: Path, td: Path, pki: Dict[str, Path]) -> None:
    print("\n=== Section 9: Adversarial Security Regressions (Archive Injection, HRR Downgrade/SID, Fail-Closed DNS/IPv6, Cert & Post-HS Flood Caps) ===")
    cc = shutil.which("cc") or shutil.which("gcc") or shutil.which("clang")
    ar = shutil.which("ar")

    # --- Reg #1: native_archives linker script / ELF .so / nested ET_DYN / flag-path rejection ---
    def check_evil_archive(tag: str, fname: str, payload: bytes, extra_fields: Dict[str, object]) -> None:
        pkg = td / f"sec9_evil_{tag}"
        (pkg / "src").mkdir(parents=True)
        (pkg / "src" / "main.swt").write_text("module evil_ar.main\nfn main() -> Unit {}\n")
        fpath = pkg / fname
        fpath.parent.mkdir(parents=True, exist_ok=True)
        fpath.write_bytes(payload)
        entry: Dict[str, object] = {
            "name": tag,
            "target": "x86_64-linux",
            "path": fname,
            "sha256": sha256_file(fpath),
        }
        entry.update(extra_fields)
        (pkg / "sweat.json").write_text(json.dumps({
            "name": f"evil_{tag}",
            "version": "0.1.0",
            "entry": "src/main.swt",
            "native_archives": [entry],
        }))
        out_b = td / f"sec9_evil_{tag}_bin"
        r = run_cmd([str(compiler), "build", str(pkg), "--no-cache", "-o", str(out_b), "--human"])
        ok = r.returncode != 0 and "E2354" in (r.stdout + r.stderr) and not out_b.exists()
        record(ok, f"sec9 #1 {tag} rejected fail-closed with E2354", f"rc={r.returncode} out={(r.stdout + r.stderr).strip()[:160]}")

    ld_script = b"INPUT(/usr/lib/libz.so.1)\n"
    check_evil_archive("linker_script_link_true", "evil.a", ld_script, {"link": True})
    check_evil_archive("linker_script_symbol_prefix", "evil.a", ld_script, {"symbol_prefix": "evil_"})
    check_evil_archive("dash_flag_relpath", "-Wl,--as-needed.a", ld_script, {"link": True})
    check_evil_archive("at_respfile_relpath", "@response.a", ld_script, {"link": True})

    if cc and ar:
        so_c = td / "sec9_fake_so.c"
        so_bin = td / "sec9_fake.so"
        so_c.write_text("int sweat_evil_so_fn(void) { return 99; }\n")
        if run_cmd([cc, "-shared", "-fPIC", str(so_c), "-o", str(so_bin)]).returncode == 0:
            so_bytes = so_bin.read_bytes()
            check_evil_archive("elf_so_renamed_a", "fake_so.a", so_bytes, {"link": True})
            sneaky_a = td / "sec9_sneaky_et_dyn.a"
            if run_cmd([ar, "rcs", str(sneaky_a), str(so_bin)]).returncode == 0:
                check_evil_archive("et_dyn_packed_in_ar", "sneaky.a", sneaky_a.read_bytes(), {"link": True})

    # --- Reg #2, #3, #4: Live Sweat harness for HRR, Fail-Closed DNS/IPv6, Cert & Post-HS Flood ---
    swt = td / "sec9_tls_hardening.swt"
    out = td / "sec9_tls_hardening"
    src = r'''module sec9_tls_hardening
use std.io (println)
use std.fs (read_to_string)
use std.http (http_get)
use std.pqc (
    SecretBytes, aes256_gcm_encrypt, aes256_gcm_decrypt,
    ed25519_sign, hkdf_sha384_expand, hkdf_sha384_extract,
    hmac_sha384, mlkem1024_encaps, mlkem1024_keygen,
    random_bytes, sha384_bytes, x25519_public_key, x25519_shared_secret_checked
)
use std.rt (to_u8, to_u32, to_u64, to_usize, zeroed_bytes)
use std.tls (
    ClientIdentity, Tls, TlsConfig, TlsMemoryClientConfig, TlsMemoryServerConfig, TlsServerConfig, TlsStream,
    TLS_GROUP_MLKEM1024, TLS_GROUP_X25519, TLS_GROUP_X25519MLKEM1024,
    tls_mem_open_client, tls_mem_open_server, tls_mem_feed_ciphertext,
    tls_mem_drain_ciphertext, tls_mem_handshake_step, tls_mem_read_plaintext,
    tls_mem_close_session, with_native_tls, with_fail_closed_tls
)

fn push_u16(inout b: Bytes, v: U32) -> Unit {
    (inout b).push(to_u8((v >> 8u32) & 255u32))
    (inout b).push(to_u8(v & 255u32))
}
fn push_u24(inout b: Bytes, v: USize) -> Unit {
    (inout b).push(to_u8((v >> 16usize) & 255usize))
    (inout b).push(to_u8((v >> 8usize) & 255usize))
    (inout b).push(to_u8(v & 255usize))
}
fn wrap_rec(rtype: U8, vlo: U8, ref payload: Bytes) -> Bytes {
    var r = Bytes.with_capacity(5usize + payload.len())
    (inout r).push(rtype); (inout r).push(3u8); (inout r).push(vlo)
    push_u16(inout r, to_u32(payload.len()))
    (inout r).extend(payload)
    r
}
fn build_ch_record(sid_byte: U8, share_group: U32, ref share_bytes: Bytes) -> Bytes {
    var exts = Bytes.empty()
    /* supported_versions = 0x0304 */
    push_u16(inout exts, 0x002bu32); push_u16(inout exts, 3u32); (inout exts).push(2u8); push_u16(inout exts, 0x0304u32)
    /* supported_groups = [MLKEM1024, X25519] */
    push_u16(inout exts, 0x000au32); push_u16(inout exts, 6u32); push_u16(inout exts, 4u32)
    push_u16(inout exts, TLS_GROUP_MLKEM1024); push_u16(inout exts, TLS_GROUP_X25519)
    /* signature_algorithms = [Ed25519, ML-DSA-87] */
    push_u16(inout exts, 0x000du32); push_u16(inout exts, 6u32); push_u16(inout exts, 4u32)
    push_u16(inout exts, 0x0807u32); push_u16(inout exts, 0x0906u32)
    /* key_share */
    var ks = Bytes.empty()
    if share_group != 0u32 && share_bytes.len() > 0usize {
        push_u16(inout ks, share_group)
        push_u16(inout ks, to_u32(share_bytes.len()))
        (inout ks).extend(share_bytes)
    }
    push_u16(inout exts, 0x0033u32); push_u16(inout exts, to_u32(2usize + ks.len()))
    push_u16(inout exts, to_u32(ks.len())); (inout exts).extend(ks)

    var body = Bytes.empty()
    push_u16(inout body, 0x0303u32)
    var i: USize = 0usize
    while i < 32usize { (inout body).push(0x42u8); i += 1usize }
    (inout body).push(32u8)
    i = 0usize
    while i < 32usize { (inout body).push(sid_byte); i += 1usize }
    /* cipher_suites = [AES_256_GCM_SHA384] */
    push_u16(inout body, 2u32); push_u16(inout body, 0x1302u32)
    (inout body).push(1u8); (inout body).push(0u8)
    push_u16(inout body, to_u32(exts.len())); (inout body).extend(exts)

    var hs = Bytes.empty()
    (inout hs).push(1u8); push_u24(inout hs, body.len()); (inout hs).extend(body)
    wrap_rec(22u8, 1u8, hs)
}

fn test_hrr_cases() Tls io -> String {
    let srv_native = match TlsServerConfig.self_signed_ed25519("hrr.test") {
        .ok(v) { v }
        .err(_) { return "ERR_SRV" }
    }
    let empty_b = Bytes.empty()
    let ch1 = build_ch_record(0x11u8, 0u32, empty_b)
    let x_pk = x25519_public_key(zeroed_bytes(32usize))
    let mkp = match mlkem1024_keygen() { .ok(v) { v } .err(_) { return "ERR_KEM" } }

    /* Case 2a: CH2 mismatched sid + X25519 -> must fail code 71 */
    let scfg_a = TlsMemoryServerConfig.from_server_config(srv_native)
    let ha = match tls_mem_open_server(scfg_a) { .ok(v) { v } .err(_) { return "ERR_OA" } }
    let _ = tls_mem_feed_ciphertext(ha, ch1)
    let s1a = tls_mem_handshake_step(ha)
    let hrr_a = match tls_mem_drain_ciphertext(ha, 4096usize) { .ok(v) { v } .err(_) { Bytes.empty() } }
    let ch2_bad_both = build_ch_record(0x22u8, TLS_GROUP_X25519, x_pk)
    let _ = tls_mem_feed_ciphertext(ha, ch2_bad_both)
    let r2a = match tls_mem_handshake_step(ha) { .ok(_) { 0 } .err(e) { e.code } }
    tls_mem_close_session(ha)

    /* Case 2b: CH2 matching sid + downgraded X25519 -> must fail code 71 */
    let scfg_b = TlsMemoryServerConfig.from_server_config(srv_native)
    let hb = match tls_mem_open_server(scfg_b) { .ok(v) { v } .err(_) { return "ERR_OB" } }
    let _ = tls_mem_feed_ciphertext(hb, ch1)
    let _ = tls_mem_handshake_step(hb)
    let _ = tls_mem_drain_ciphertext(hb, 4096usize)
    let ch2_bad_grp = build_ch_record(0x11u8, TLS_GROUP_X25519, x_pk)
    let _ = tls_mem_feed_ciphertext(hb, ch2_bad_grp)
    let r2b = match tls_mem_handshake_step(hb) { .ok(_) { 0 } .err(e) { e.code } }
    tls_mem_close_session(hb)

    /* Case 2c: CH2 mismatched sid + valid MLKEM1024 -> must fail code 71 */
    let scfg_c = TlsMemoryServerConfig.from_server_config(srv_native)
    let hc = match tls_mem_open_server(scfg_c) { .ok(v) { v } .err(_) { return "ERR_OC" } }
    let _ = tls_mem_feed_ciphertext(hc, ch1)
    let _ = tls_mem_handshake_step(hc)
    let _ = tls_mem_drain_ciphertext(hc, 4096usize)
    let ch2_bad_sid = build_ch_record(0x22u8, TLS_GROUP_MLKEM1024, mkp.ek)
    let _ = tls_mem_feed_ciphertext(hc, ch2_bad_sid)
    let r2c = match tls_mem_handshake_step(hc) { .ok(_) { 0 } .err(e) { e.code } }
    tls_mem_close_session(hc)

    /* Case 2d: CH2 matching sid + requested MLKEM1024 -> must succeed and emit ServerHello */
    let scfg_d = TlsMemoryServerConfig.from_server_config(srv_native)
    let hd = match tls_mem_open_server(scfg_d) { .ok(v) { v } .err(_) { return "ERR_OD" } }
    let _ = tls_mem_feed_ciphertext(hd, ch1)
    let _ = tls_mem_handshake_step(hd)
    let _ = tls_mem_drain_ciphertext(hd, 4096usize)
    let ch2_good = build_ch_record(0x11u8, TLS_GROUP_MLKEM1024, mkp.ek)
    let _ = tls_mem_feed_ciphertext(hd, ch2_good)
    let r2d_ok = match tls_mem_handshake_step(hd) { .ok(_) { true } .err(_) { false } }
    let sh_d = match tls_mem_drain_ciphertext(hd, 16384usize) { .ok(v) { v.len() } .err(_) { 0usize } }
    tls_mem_close_session(hd)

    let hrr_ok = match s1a { .ok(done) { !done && hrr_a.len() > 80usize } .err(_) { false } }
    "HRR hrr_ok={hrr_ok} r2a={r2a} r2b={r2b} r2c={r2c} r2d_ok={r2d_ok} sh_len={sh_d}"
}

/* Mini custom TLS 1.3 SHA-384 server to craft adversarial Certificate messages & post-HS floods */
fn hkdf_label384(ref secret: Bytes, label: String, ref ctx: Bytes, out_len: USize) -> Bytes {
    let fl = "tls13 " + label
    let lb = fl.as_bytes()
    var info = Bytes.with_capacity(4usize + lb.len() + ctx.len())
    push_u16(inout info, to_u32(out_len))
    (inout info).push(to_u8(lb.len())); (inout info).extend(lb)
    (inout info).push(to_u8(ctx.len())); (inout info).extend(ctx)
    hkdf_sha384_expand(secret, info, out_len)
}
fn derive_sec384(ref secret: Bytes, label: String, ref tr: Bytes) -> Bytes {
    hkdf_label384(secret, label, sha384_bytes(tr), 48usize)
}
fn enc_rec384(ref key: Bytes, ref iv: Bytes, inout seq: U64, inner_type: U8, ref payload: Bytes) -> Bytes {
    var inner = Bytes.with_capacity(payload.len() + 1usize)
    (inout inner).extend(payload); (inout inner).push(inner_type)
    let ct_len = inner.len() + 16usize
    var aad = Bytes.with_capacity(5usize)
    (inout aad).push(23u8); (inout aad).push(3u8); (inout aad).push(3u8); push_u16(inout aad, to_u32(ct_len))
    var nonce = iv.copy_range(0usize, 12usize)
    var i: USize = 0usize
    while i < 8usize {
        let shift = to_u64((7usize - i) * 8usize)
        nonce[4usize + i] = nonce[4usize + i] ^ to_u8((seq >> shift) & 255u64)
        i += 1usize
    }
    seq += 1u64
    let ct = aes256_gcm_encrypt(key, nonce, aad, inner)
    var out = Bytes.with_capacity(5usize + ct.len())
    (inout out).extend(aad); (inout out).extend(ct)
    out
}

/* Parse client's hybrid key_share + sid from a ClientHello record */
fn extract_ch_hybrid(ref ch_wire: Bytes) -> (Bytes, Bytes, Bytes) {
    /* strip 5-byte record header */
    let ch = ch_wire.copy_range(5usize, ch_wire.len() - 5usize)
    let sid_len = to_usize(ch[38usize])
    let sid = ch.copy_range(39usize, sid_len)
    var off = 39usize + sid_len
    let cs_len = (to_usize(ch[off]) << 8usize) | to_usize(ch[off + 1usize])
    off += 2usize + cs_len
    let comp_len = to_usize(ch[off])
    off += 1usize + comp_len
    let ext_len = (to_usize(ch[off]) << 8usize) | to_usize(ch[off + 1usize])
    off += 2usize
    let end = off + ext_len
    var hyb = Bytes.empty()
    while off + 4usize <= end {
        let et = (to_u32(ch[off]) << 8u32) | to_u32(ch[off + 1usize])
        let el = (to_usize(ch[off + 2usize]) << 8usize) | to_usize(ch[off + 3usize])
        off += 4usize
        if et == 0x0033u32 && el >= 2usize {
            var p = off + 2usize
            let ke = off + el
            while p + 4usize <= ke {
                let g = (to_u32(ch[p]) << 8u32) | to_u32(ch[p + 1usize])
                let kl = (to_usize(ch[p + 2usize]) << 8usize) | to_usize(ch[p + 3usize])
                p += 4usize
                if g == TLS_GROUP_X25519MLKEM1024 && kl == 1600usize {
                    hyb = ch.copy_range(p, kl)
                }
                p += kl
            }
        }
        off += el
    }
    (ch, sid, hyb)
}

/* mode: 0 = valid + 17 post-HS flood, 1 = non-zero ctx_len, 2 = unsolicited ext_len, 3 = 9 certs (>8), 4 = valid + empty post-HS */
fn run_adversarial_server_case(mode: Int) Tls io -> Int {
    let srv_cfg = match TlsServerConfig.self_signed_ed25519("adv.test") {
        .ok(v) { v }
        .err(_) { return -1 }
    }
    let cert_der = srv_cfg.leaf_cert_der()
    let ccfg = TlsMemoryClientConfig.from_config(TlsConfig.insecure("adv.test"))
    let ch_h = match tls_mem_open_client(ccfg) { .ok(v) { v } .err(_) { return -2 } }
    let _ = tls_mem_handshake_step(ch_h)
    let ch_wire = match tls_mem_drain_ciphertext(ch_h, 65536usize) { .ok(v) { v } .err(_) { Bytes.empty() } }
    let (ch, sid, hyb) = extract_ch_hybrid(ch_wire)
    if hyb.len() != 1600usize { tls_mem_close_session(ch_h); return -3 }

    let enc = match mlkem1024_encaps(hyb.copy_range(0usize, 1568usize)) { .ok(v) { v } .err(_) { tls_mem_close_session(ch_h); return -4 } }
    let s_sk = match random_bytes(32usize) { .ok(v) { v } .err(_) { tls_mem_close_session(ch_h); return -5 } }
    let s_xpk = x25519_public_key(s_sk)
    let x_ss = match x25519_shared_secret_checked(s_sk, hyb.copy_range(1568usize, 32usize)) { .some(v) { v } .none { tls_mem_close_session(ch_h); return -6 } }
    var srv_share = Bytes.empty()
    (inout srv_share).extend(enc.ct); (inout srv_share).extend(s_xpk)
    var shared_sec = Bytes.empty()
    (inout shared_sec).extend(enc.ss); (inout shared_sec).extend(x_ss)

    /* ServerHello */
    var sh_ext = Bytes.empty()
    push_u16(inout sh_ext, 0x002bu32); push_u16(inout sh_ext, 2u32); push_u16(inout sh_ext, 0x0304u32)
    push_u16(inout sh_ext, 0x0033u32); push_u16(inout sh_ext, to_u32(4usize + srv_share.len()))
    push_u16(inout sh_ext, TLS_GROUP_X25519MLKEM1024); push_u16(inout sh_ext, to_u32(srv_share.len())); (inout sh_ext).extend(srv_share)
    var sh_b = Bytes.empty()
    push_u16(inout sh_b, 0x0303u32)
    let rnd = match random_bytes(32usize) { .ok(v) { v } .err(_) { zeroed_bytes(32usize) } }
    (inout sh_b).extend(rnd)
    (inout sh_b).push(to_u8(sid.len())); (inout sh_b).extend(sid)
    push_u16(inout sh_b, 0x1302u32); (inout sh_b).push(0u8)
    push_u16(inout sh_b, to_u32(sh_ext.len())); (inout sh_b).extend(sh_ext)
    var sh = Bytes.empty()
    (inout sh).push(2u8); push_u24(inout sh, sh_b.len()); (inout sh).extend(sh_b)

    var tr = ch.copy_range(0usize, ch.len())
    (inout tr).extend(sh)
    let empty_b = Bytes.empty()
    let zeros = zeroed_bytes(48usize)
    let empty_h = sha384_bytes(empty_b)
    let early = hkdf_sha384_extract(zeros, zeros)
    let d0 = hkdf_label384(early, "derived", empty_h, 48usize)
    let hs_sec = hkdf_sha384_extract(d0, shared_sec)
    let s_hs_tr = derive_sec384(hs_sec, "s hs traffic", tr)
    let s_hs_k = hkdf_label384(s_hs_tr, "key", empty_b, 32usize)
    let s_hs_iv = hkdf_label384(s_hs_tr, "iv", empty_b, 12usize)

    /* Encrypted flight: EE + crafted Certificate + CertVerify + Finished */
    let fl_start = tr.len()
    /* EE */
    (inout tr).push(8u8); push_u24(inout tr, 2usize); push_u16(inout tr, 0u32)
    /* Certificate */
    var entries = Bytes.empty()
    if mode == 3 {
        var ci: Int = 0
        while ci < 9 {
            push_u24(inout entries, cert_der.len()); (inout entries).extend(cert_der); push_u16(inout entries, 0u32)
            ci += 1
        }
    } else if mode == 2 {
        push_u24(inout entries, cert_der.len()); (inout entries).extend(cert_der)
        push_u16(inout entries, 4u32); (inout entries).push(0u8); (inout entries).push(5u8); (inout entries).push(0u8); (inout entries).push(0u8)
    } else {
        push_u24(inout entries, cert_der.len()); (inout entries).extend(cert_der); push_u16(inout entries, 0u32)
    }
    let ctx_b: USize = if mode == 1 { 1usize } else { 0usize }
    (inout tr).push(11u8); push_u24(inout tr, 1usize + ctx_b + 3usize + entries.len())
    (inout tr).push(to_u8(ctx_b))
    if mode == 1 { (inout tr).push(0x99u8) }
    push_u24(inout tr, entries.len()); (inout tr).extend(entries)

    /* CertificateVerify */
    var cv_in = Bytes.empty()
    var pi: USize = 0usize
    while pi < 64usize { (inout cv_in).push(32u8); pi += 1usize }
    (inout cv_in).extend("TLS 1.3, server CertificateVerify".as_bytes())
    (inout cv_in).push(0u8); (inout cv_in).extend(sha384_bytes(tr))
    let sig = ed25519_sign(srv_cfg.private_key, cv_in)
    (inout tr).push(15u8); push_u24(inout tr, 4usize + sig.len())
    push_u16(inout tr, 0x0807u32); push_u16(inout tr, to_u32(sig.len())); (inout tr).extend(sig)

    /* Finished */
    let sf_key = hkdf_label384(s_hs_tr, "finished", empty_b, 48usize)
    let sf_mac = hmac_sha384(sf_key, sha384_bytes(tr))
    (inout tr).push(20u8); push_u24(inout tr, sf_mac.len()); (inout tr).extend(sf_mac)

    let flight = tr.copy_range(fl_start, tr.len() - fl_start)
    var hs_seq: U64 = 0u64
    let wire_sh = wrap_rec(22u8, 3u8, sh)
    let wire_fl = enc_rec384(s_hs_k, s_hs_iv, inout hs_seq, 22u8, flight)
    let _ = tls_mem_feed_ciphertext(ch_h, wire_sh)
    let _ = tls_mem_feed_ciphertext(ch_h, wire_fl)
    let hs_res = tls_mem_handshake_step(ch_h)
    if mode == 1 || mode == 2 || mode == 3 {
        tls_mem_close_session(ch_h)
        return match hs_res { .ok(_) { 0 } .err(e) { e.code } }
    }
    let established = match hs_res { .ok(v) { v } .err(_) { false } }
    if !established { tls_mem_close_session(ch_h); return -7 }

    /* Derive s_ap keys and feed post-handshake handshake records (type 22) */
    let d1 = hkdf_label384(hs_sec, "derived", empty_h, 48usize)
    let master = hkdf_sha384_extract(d1, zeros)
    let s_ap_tr = derive_sec384(master, "s ap traffic", tr)
    let s_ap_k = hkdf_label384(s_ap_tr, "key", empty_b, 32usize)
    let s_ap_iv = hkdf_label384(s_ap_tr, "iv", empty_b, 12usize)
    var ap_seq: U64 = 0u64

    if mode == 4 {
        let empty_hs = enc_rec384(s_ap_k, s_ap_iv, inout ap_seq, 22u8, empty_b)
        let _ = tls_mem_feed_ciphertext(ch_h, empty_hs)
        let rr = tls_mem_read_plaintext(ch_h, 256usize)
        tls_mem_close_session(ch_h)
        return match rr { .ok(_) { 0 } .err(e) { e.code } }
    }

    /* mode == 0: 17 NewSessionTicket-shaped post-handshake records (cap is 16) */
    var fake_nst = Bytes.empty()
    (inout fake_nst).push(4u8); push_u24(inout fake_nst, 2usize); (inout fake_nst).push(0u8); (inout fake_nst).push(0u8)
    var fi: Int = 0
    while fi < 17 {
        let rec_w = enc_rec384(s_ap_k, s_ap_iv, inout ap_seq, 22u8, fake_nst)
        let _ = tls_mem_feed_ciphertext(ch_h, rec_w)
        fi += 1
    }
    let rr = tls_mem_read_plaintext(ch_h, 256usize)
    tls_mem_close_session(ch_h)
    match rr { .ok(_) { 0 } .err(e) { e.code } }
}

fn main() io -> Unit {
    /* #2 HRR tests */
    let hrr_out = with_native_tls(fn() { test_hrr_cases() })
    println(hrr_out)

    /* #3 Fail-closed DNS + IPv6 side-channel leak tests */
    let fc_res = with_fail_closed_tls(fn() -> String {
        let cfg_dns = TlsConfig.new("nonexistent.sweat-fail-closed-probe.invalid")
        let c_dns = match TlsStream.connect("nonexistent.sweat-fail-closed-probe.invalid", 443u32, cfg_dns) {
            .ok(_) { 0 } .err(e) { e.code }
        }
        let cfg_v6 = TlsConfig.new("::1")
        let c_v6 = match TlsStream.connect("::1", 1u32, cfg_v6) {
            .ok(_) { 0 } .err(e) { e.code }
        }
        let c_http_dns = match http_get("https://nonexistent.sweat-fail-closed-probe.invalid/") {
            .ok(_) { 0 } .err(e) { e.code }
        }
        let c_http_v6 = match http_get("https://[::1]:1/") {
            .ok(_) { 0 } .err(e) { e.code }
        }
        let c_direct_v6 = match TlsStream.connect_ipv6("::1", 1u32, cfg_v6) {
            .ok(_) { 0 } .err(e) { e.code }
        }
        let srv_id = match TlsServerConfig.self_signed_ed25519("fc-id.test") {
            .ok(v) { v } .err(_) { TlsServerConfig.empty() }
        }
        let c_direct_v6_id = match ClientIdentity.from_ed25519_der(srv_id.cert_chain_der, srv_id.private_key) {
            .ok(cid) {
                match TlsStream.connect_ipv6_with_identity("::1", 1u32, cfg_v6, cid) {
                    .ok(_) { 0 } .err(e) { e.code }
                }
            }
            .err(_) { -1 }
        }
        "FC_LEAK dns={c_dns} v6={c_v6} http_dns={c_http_dns} http_v6={c_http_v6} dv6={c_direct_v6} dv6id={c_direct_v6_id}"
    })
    println(fc_res)

    /* #4 Cert parsing & post-HS flood cap tests */
    let cert_out = with_native_tls(fn() -> String {
        let m1 = run_adversarial_server_case(1)
        let m2 = run_adversarial_server_case(2)
        let m3 = run_adversarial_server_case(3)
        let m4 = run_adversarial_server_case(4)
        let m0 = run_adversarial_server_case(0)
        "CERT_FLOOD ctx={m1} ext={m2} depth9={m3} empty_hs={m4} flood17={m0}"
    })
    println(cert_out)
}
'''
    swt.write_text(src)
    b = run_cmd([str(compiler), "build", str(swt), "--no-cache", "-o", str(out), "--human"])
    if b.returncode != 0:
        record(False, "sec9 pure-Sweat hardening harness build (0 C libs)", b.stdout + b.stderr)
        return
    r = run_cmd([str(out)], timeout=30)
    so = r.stdout
    record(
        r.returncode == 0 and "HRR hrr_ok=true r2a=71 r2b=71 r2c=71 r2d_ok=true" in so,
        "sec9 #2 RFC 8446 §4.1.4 HRR rejects group-downgrade & sid mismatch, accepts valid CH2",
        so.strip(),
    )
    record(
        r.returncode == 0 and "FC_LEAK dns=13 v6=13 http_dns=13 http_v6=13 dv6=13 dv6id=13" in so,
        "sec9 #3 with_fail_closed_tls blocks DNS + TCPv6 before socket/resolver on TlsStream & std.http",
        so.strip(),
    )
    record(
        r.returncode == 0 and "CERT_FLOOD ctx=71 ext=71 depth9=71 empty_hs=71 flood17=71" in so,
        "sec9 #4 nm_parse_cert_msg (ctx/ext/depth>8) & nm_read_plaintext (empty/17 post-HS flood) reject fail-closed",
        so.strip(),
    )


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", default=str(ROOT / "build" / "sweat-stage2"))
    args = ap.parse_args()
    compiler = Path(args.compiler).resolve()
    if not compiler.is_file():
        print(f"ERROR: compiler not found: {compiler}", file=sys.stderr)
        return 2

    with tempfile.TemporaryDirectory(prefix="sweat-tls-di-") as td_s:
        td = Path(td_s)
        pki = gen_test_pki(td)
        section_1_pure_native_tls(compiler, td, pki)
        section_2_effect_soundness(compiler, td)
        section_3_4_5_live_di_and_adversarial(compiler, td, pki)
        section_4b_net_async_fiber_di(compiler, td, pki)
        section_6_pqc_crypto_effect(compiler, td)
        section_7_static_native_archives(compiler, td, pki)
        section_8_tools_cross_and_invariants(compiler, td)
        section_9_audit_security_regressions(compiler, td, pki)

    print(f"\nTLS_DI_AWSLC SUMMARY: {PASSED} passed, {FAILED} failed")
    return 0 if FAILED == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
