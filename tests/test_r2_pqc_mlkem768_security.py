#!/usr/bin/env python3
"""Round-2 Comprehensive Verification & Security Regression Suite:
1. NIST FIPS 203 ACVP ML-KEM-768 KATs + validation + FO implicit rejection + hybrid X25519MLKEM768
2. Bit-for-bit Bidirectional OpenSSL 4.1.1 ML-KEM-768 Cross-Verification
3. Local TLS 1.3 X25519MLKEM768 + RFC 8446 Client/Server/QUIC HRR Interop (sync + memory-BIO + net-async + OpenSSL)
4. Live Public-Internet Zero-C HTTPS (cloudflare.com & google.com, sync std.tls + async net-async)
5. Targeted Security Regression Tests for C3, H1, H2, H3, H4, M1, M2, M3, M4
"""
import argparse
import hashlib
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FIBERS_PKG = ROOT / "packages" / "fibers"
NET_ASYNC_PKG = ROOT / "packages" / "net-async"

PASSED = 0
FAILED = 0


def check(cond: bool, msg: str, detail: str = "") -> None:
    global PASSED, FAILED
    if cond:
        PASSED += 1
        print(f"  [PASS] {msg}")
    else:
        FAILED += 1
        print(f"  [FAIL] {msg}" + (f" -- {detail}" if detail else ""))


def run_cmd(cmd, *, cwd=ROOT, timeout=120, input_bytes=None):
    return subprocess.run(
        [str(x) for x in cmd],
        cwd=str(cwd),
        input=input_bytes,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=timeout,
    )


def verify_zero_libc_pie(exe: Path, label: str) -> None:
    r = run_cmd(["readelf", "-lW", exe])
    out = r.stdout.decode("utf-8", "replace")
    ok = (r.returncode == 0 and "INTERP" not in out and "RWE" not in out and "GNU_STACK" in out)
    check(ok, f"{label}: zero-libc static PIE (0 PT_INTERP, 0 RWX, NX GNU_STACK)", out[:300])


def build_sweat(compiler: Path, src_path: Path, exe_path: Path, *, forbid_unsafe=True, check_leaks=True, release=True):
    cmd = [compiler, "build", src_path, "--no-cache", "--human", "-o", exe_path]
    if release:
        cmd.append("--release")
    if forbid_unsafe:
        cmd.append("--forbid-unsafe")
    if check_leaks:
        cmd.append("--check-leaks")
    r = run_cmd(cmd, timeout=180)
    if r.returncode != 0:
        raise RuntimeError(
            f"build failed for {src_path}:\nSTDOUT:\n{r.stdout.decode('utf-8','replace')}\n"
            f"STDERR:\n{r.stderr.decode('utf-8','replace')}"
        )
    return exe_path


def make_net_async_pkg(tmp: Path, name: str, main_src: str) -> Path:
    d = tmp / name
    (d / "src").mkdir(parents=True, exist_ok=True)
    (d / "src" / "main.swt").write_text(main_src)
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


def free_ports(n: int) -> list[int]:
    socks = []
    ports = []
    try:
        for _ in range(n):
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.bind(("127.0.0.1", 0))
            socks.append(s)
            ports.append(s.getsockname()[1])
    finally:
        for s in socks:
            s.close()
    return ports


def wait_port(port: int, timeout: float = 5.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return True
        except OSError:
            time.sleep(0.05)
    return False


def gen_self_signed_cert(td: Path, alg: str = "ed25519", cn: str = "localhost") -> tuple[Path, Path]:
    crt = td / f"{alg}.crt.pem"
    key = td / f"{alg}.key.pem"
    cfg = td / f"{alg}.cnf"
    cfg.write_text(
        f"[req]\ndistinguished_name=dn\nx509_extensions=v3\nprompt=no\n"
        f"[dn]\nCN={cn}\n"
        f"[v3]\nbasicConstraints=CA:TRUE\nkeyUsage=digitalSignature,keyCertSign\n"
        f"extendedKeyUsage=serverAuth,clientAuth\n"
        f"subjectAltName=DNS:{cn},IP:127.0.0.1\n"
    )
    if alg == "ecdsa":
        cmd = ["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
               "-nodes", "-days", "30", "-config", str(cfg), "-keyout", str(key), "-out", str(crt)]
    elif alg == "rsa":
        cmd = ["openssl", "req", "-x509", "-newkey", "rsa:2048",
               "-nodes", "-days", "30", "-config", str(cfg), "-keyout", str(key), "-out", str(crt)]
    else:
        cmd = ["openssl", "req", "-x509", "-newkey", alg,
               "-nodes", "-days", "30", "-config", str(cfg), "-keyout", str(key), "-out", str(crt)]
    r = run_cmd(cmd)
    if r.returncode != 0:
        raise RuntimeError(f"openssl req failed: {r.stderr.decode('utf-8','replace')}")
    return crt, key


def parse_openssl_pkey_hex_field(text: str, field: str) -> bytes:
    lines = text.splitlines()
    out = []
    inside = False
    for ln in lines:
        if ln.strip() == f"{field}:":
            inside = True
            continue
        if inside:
            if ln.startswith("    ") or ln.startswith("\t"):
                out.append(ln.strip().replace(":", ""))
            else:
                break
    return bytes.fromhex("".join(out))


# =============================================================================
# Section 1 & 2: NIST FIPS 203 ACVP ML-KEM-768 KATs + OpenSSL 4.1.1 Bidirectional
# =============================================================================
def test_mlkem768_kats_and_openssl(compiler: Path, td: Path) -> None:
    print("\n=== 1 & 2. FIPS 203 ML-KEM-768 ACVP KATs + OpenSSL 4.1.1 Bidirectional Cross-Check ===")
    # Generate OpenSSL 4.1.1 reference artifacts for deterministic & randomized cross-checks
    seed_d = bytes.fromhex("662f991d44c84d2580dd89393968ec2ddd33b905195c3596ec5293cd714f78cb")
    seed_z = bytes.fromhex("c843f5583d31b7593c28859da3a127764d124352b6a7cc5b87d74ffc22894e05")
    msg_m = bytes.fromhex("e6fdbf2bfa64beeac0fc8b546bdf79004a222e0aa372258f1f403246603258de")

    # OpenSSL deterministic ML-KEM-768 keygen with ACVP tcId=26 (d || z)
    k_pem = td / "mlkem768_acvp26.pem"
    pub_pem = td / "mlkem768_acvp26.pub.pem"
    r = run_cmd(["openssl", "genpkey", "-algorithm", "ML-KEM-768",
                 "-pkeyopt", f"hexseed:{(seed_d + seed_z).hex()}", "-out", k_pem])
    assert r.returncode == 0, r.stderr.decode()
    run_cmd(["openssl", "pkey", "-in", k_pem, "-pubout", "-out", pub_pem])
    pkey_txt = run_cmd(["openssl", "pkey", "-in", k_pem, "-text", "-noout"]).stdout.decode()
    ossl_ek = parse_openssl_pkey_hex_field(pkey_txt, "ek")
    ossl_dk = parse_openssl_pkey_hex_field(pkey_txt, "dk")
    assert len(ossl_ek) == 1184 and len(ossl_dk) == 2400

    # OpenSSL deterministic encap with msg_m
    ct_det = td / "ct_det.bin"
    ss_det = td / "ss_det.bin"
    r = run_cmd(["openssl", "pkeyutl", "-encap", "-pubin", "-inkey", pub_pem,
                 "-pkeyopt", f"hexikme:{msg_m.hex()}", "-out", ct_det, "-secret", ss_det])
    assert r.returncode == 0, r.stderr.decode()
    ossl_ct_det = ct_det.read_bytes()
    ossl_ss_det = ss_det.read_bytes()

    # OpenSSL randomized encap -> Sweat decaps
    ct_rand = td / "ct_rand.bin"
    ss_rand = td / "ss_rand.bin"
    r = run_cmd(["openssl", "pkeyutl", "-encap", "-pubin", "-inkey", pub_pem,
                 "-out", ct_rand, "-secret", ss_rand])
    assert r.returncode == 0, r.stderr.decode()
    ossl_ct_rand = ct_rand.read_bytes()
    ossl_ss_rand = ss_rand.read_bytes()

    # OpenSSL implicit rejection on mutated ciphertext
    ct_bad = bytearray(ossl_ct_det)
    ct_bad[42] ^= 0x5a
    ct_bad_path = td / "ct_bad.bin"
    ss_bad_path = td / "ss_bad.bin"
    ct_bad_path.write_bytes(bytes(ct_bad))
    r = run_cmd(["openssl", "pkeyutl", "-decap", "-inkey", k_pem,
                 "-in", ct_bad_path, "-secret", ss_bad_path])
    assert r.returncode == 0, r.stderr.decode()
    ossl_ss_bad = ss_bad_path.read_bytes()

    src = f'''module main
use std.io (println)
use std.pqc (
  bytes_from_hex, bytes_to_hex, ct_eq, sha256_bytes, shake256,
  mlkem768_keygen_derand, mlkem768_keygen, mlkem768_encaps_derand, mlkem768_encaps_derand_checked,
  mlkem768_encaps, mlkem768_decaps, mlkem768_decaps_checked,
  mlkem768_validate_ek, mlkem768_validate_dk,
  hybrid_x25519_mlkem768_keygen, hybrid_x25519_mlkem768_encaps, hybrid_x25519_mlkem768_decaps
)

pub fn main() io -> Unit {{
  /* 1. NIST ACVP FIPS 203 ML-KEM-768 keyGen tcId=26 & tcId=27 exact SHA-256 digests */
  let d26 = bytes_from_hex("662f991d44c84d2580dd89393968ec2ddd33b905195c3596ec5293cd714f78cb")
  let z26 = bytes_from_hex("c843f5583d31b7593c28859da3a127764d124352b6a7cc5b87d74ffc22894e05")
  let kp26 = mlkem768_keygen_derand(d26, z26)
  assert kp26.ek.len() == 1184usize && kp26.dk.len() == 2400usize
  assert mlkem768_validate_ek(kp26.ek) && mlkem768_validate_dk(kp26.dk)
  assert bytes_to_hex(sha256_bytes(kp26.ek)) == "1d36fae0368a910719b0a7f18524d0c4d4bad9f531a6b83d1b61ad2c37e1b165"
  assert bytes_to_hex(sha256_bytes(kp26.dk)) == "c9080ab64d442e821563837d4212f611ee0f7cdeca271e7f9623a4c7dd2c5a6a"
  assert bytes_to_hex(sha256_bytes(kp26.ek)) == "{hashlib.sha256(ossl_ek).hexdigest()}"
  assert bytes_to_hex(sha256_bytes(kp26.dk)) == "{hashlib.sha256(ossl_dk).hexdigest()}"

  let d27 = bytes_from_hex("114f6e375c8201cc037e3ce2d216cf42f6a7735c4658375fe5ac3c697d487073")
  let z27 = bytes_from_hex("2c8bf6441a8488118b48fe0c8ec4bd4cd0d10f69642d41089488bbe5948d1402")
  let kp27 = mlkem768_keygen_derand(d27, z27)
  assert bytes_to_hex(sha256_bytes(kp27.ek)) == "eed5e021198e42d9377bdea151e5058aa6bde31175434d011405f915e6d2015e"
  assert bytes_to_hex(sha256_bytes(kp27.dk)) == "cb323f4adfbd38964ad902f6870a79994015a1ef9eeb06c590b138a48ceaa530"

  /* 2. Deterministic encaps & decaps bit-for-bit vs OpenSSL 4.1.1 */
  let m = bytes_from_hex("{msg_m.hex()}")
  let enc_det = mlkem768_encaps_derand(kp26.ek, m)
  assert enc_det.ct.len() == 1088usize && enc_det.ss.len() == 32usize
  assert bytes_to_hex(sha256_bytes(enc_det.ct)) == "{hashlib.sha256(ossl_ct_det).hexdigest()}"
  assert bytes_to_hex(enc_det.ss) == "{ossl_ss_det.hex()}"
  let ss_dec = mlkem768_decaps(kp26.dk, enc_det.ct)
  assert ct_eq(ss_dec, enc_det.ss)

  /* 3. OpenSSL randomized encaps -> Sweat decaps */
  let ossl_ct_r = bytes_from_hex("{ossl_ct_rand.hex()}")
  let ossl_ss_r = bytes_from_hex("{ossl_ss_rand.hex()}")
  let ss_from_ossl = mlkem768_decaps(kp26.dk, ossl_ct_r)
  assert ct_eq(ss_from_ossl, ossl_ss_r)

  /* 4. Mutated ciphertext -> exact FIPS 203 FO implicit rejection matching OpenSSL & SHAKE256(z || ct) */
  let ct_bad = bytes_from_hex("{bytes(ct_bad).hex()}")
  let ss_bad = mlkem768_decaps(kp26.dk, ct_bad)
  assert bytes_to_hex(ss_bad) == "{ossl_ss_bad.hex()}"
  var zc = Bytes.with_capacity(32usize + ct_bad.len())
  (inout zc).extend(z26)
  (inout zc).extend(ct_bad)
  assert ct_eq(ss_bad, shake256(zc, 32usize))

  /* 5. Invalid ek (>= 3329 coeff, wrong len) and invalid dk (H(ek) tamper, wrong len) */
  var bad_ek = kp26.ek.copy_range(0usize, 1184usize)
  bad_ek[0] = 0x01u8
  bad_ek[1] = 0x0du8 /* c0 = 3329 == q */
  assert !mlkem768_validate_ek(bad_ek)
  assert mlkem768_encaps_derand_checked(bad_ek, m).is_none()
  assert mlkem768_encaps(bad_ek).is_err()
  assert !mlkem768_validate_ek(kp26.ek.copy_range(0usize, 1183usize))

  var bad_dk = kp26.dk.copy_range(0usize, 2400usize)
  bad_dk[2336] = bad_dk[2336] ^ 1u8 /* tamper H(ek) */
  assert !mlkem768_validate_dk(bad_dk)
  assert mlkem768_decaps_checked(bad_dk, enc_det.ct).is_none()
  assert !mlkem768_validate_dk(kp26.dk.copy_range(0usize, 2399usize))

  /* 6. Sweat randomized encaps -> emit for OpenSSL decap verification */
  let sw_enc = mlkem768_encaps(kp26.ek) else panic("sw_enc")
  let sw_dec = mlkem768_decaps(kp26.dk, sw_enc.ct)
  assert ct_eq(sw_dec, sw_enc.ss)
  println("SWEAT_CT=" + bytes_to_hex(sw_enc.ct))
  println("SWEAT_SS=" + bytes_to_hex(sw_enc.ss))

  /* 7. Hybrid X25519+ML-KEM-768 (std.pqc) round-trip + tamper */
  let hkp = hybrid_x25519_mlkem768_keygen() else panic("hkp")
  assert hkp.x25519_pk.len() == 32usize && hkp.x25519_sk.len() == 32usize && hkp.mlkem_ek.len() == 1184usize && hkp.mlkem_dk.len() == 2400usize
  let henc = hybrid_x25519_mlkem768_encaps(hkp.x25519_pk, hkp.mlkem_ek) else panic("henc")
  assert henc.ciphertext.len() == 1120usize && henc.shared_secret.len() == 32usize
  let hdec = hybrid_x25519_mlkem768_decaps(hkp.x25519_sk, hkp.mlkem_dk, henc.ciphertext) else panic("hdec")
  assert ct_eq(hdec, henc.shared_secret)
  var bad_hct = henc.ciphertext.copy_range(0usize, henc.ciphertext.len())
  bad_hct[0] = bad_hct[0] ^ 1u8
  let hdec_bad = hybrid_x25519_mlkem768_decaps(hkp.x25519_sk, hkp.mlkem_dk, bad_hct) else panic("hdec_bad")
  assert !ct_eq(hdec_bad, henc.shared_secret)

  /* 8. Fresh randomized ML-KEM-768 keygen round-trip */
  let rkp = mlkem768_keygen() else panic("rkp")
  let renc = mlkem768_encaps(rkp.ek) else panic("renc")
  let rdec = mlkem768_decaps(rkp.dk, renc.ct)
  assert ct_eq(rdec, renc.ss)
  println("MLKEM768_KAT_OK")
}}
'''
    p = td / "mlkem768_kat.swt"
    exe = td / "mlkem768_kat"
    p.write_text(src)
    build_sweat(compiler, p, exe)
    verify_zero_libc_pie(exe, "mlkem768_kat")
    res = run_cmd([exe])
    out = res.stdout.decode("utf-8", "replace")
    err = res.stderr.decode("utf-8", "replace")
    check(res.returncode == 0 and "MLKEM768_KAT_OK" in out,
          "NIST ACVP ML-KEM-768 KATs + OpenSSL->Sweat + FO implicit rejection + invalid ek/dk + hybrid X25519MLKEM768 (0 leaks)",
          f"rc={res.returncode} err={err}")
    # Verify Sweat randomized encaps -> OpenSSL 4.1.1 decap!
    m_ct = re.search(r"SWEAT_CT=([0-9a-f]+)", out)
    m_ss = re.search(r"SWEAT_SS=([0-9a-f]+)", out)
    assert m_ct and m_ss
    sw_ct_p = td / "sw_ct.bin"
    ossl_ss_from_sw = td / "ossl_ss_from_sw.bin"
    sw_ct_p.write_bytes(bytes.fromhex(m_ct.group(1)))
    r_d = run_cmd(["openssl", "pkeyutl", "-decap", "-inkey", k_pem, "-in", sw_ct_p, "-secret", ossl_ss_from_sw])
    check(r_d.returncode == 0 and ossl_ss_from_sw.read_bytes().hex() == m_ss.group(1),
          "Bidirectional OpenSSL 4.1.1 decap of fresh Sweat ML-KEM-768 ciphertext matches bit-for-bit",
          r_d.stderr.decode())


# =============================================================================
# Section 3: Local TLS 1.3 X25519MLKEM768 + RFC 8446 Client/Server/QUIC HRR Interop
# =============================================================================
def test_local_tls_hrr_interop(compiler: Path, td: Path) -> None:
    print("\n=== 3. Local TLS 1.3 X25519MLKEM768 & RFC 8446 HRR Interop (Sync, Memory-BIO, net-async, QUIC, OpenSSL) ===")
    ec_crt, ec_key = gen_self_signed_cert(td, "ecdsa", "localhost")
    rsa_crt, rsa_key = gen_self_signed_cert(td, "rsa", "localhost")

    # 3a. OpenSSL s_server -groups X25519MLKEM768 (1-RTT), -stateless (cookie HRR), -groups MLKEM1024 (group HRR), -verify 1 (CertificateRequest)
    procs = []
    try:
        p_768, p_hrr_cookie, p_hrr_grp, p_cert_req = free_ports(4)
        procs.append(subprocess.Popen(
            ["openssl", "s_server", "-accept", f"127.0.0.1:{p_768}", "-tls1_3",
             "-groups", "X25519MLKEM768", "-cert", str(ec_crt), "-key", str(ec_key), "-www"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
        ))
        procs.append(subprocess.Popen(
            ["openssl", "s_server", "-accept", f"127.0.0.1:{p_hrr_cookie}", "-tls1_3",
             "-stateless", "-groups", "X25519MLKEM768", "-cert", str(rsa_crt), "-key", str(rsa_key), "-www"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
        ))
        procs.append(subprocess.Popen(
            ["openssl", "s_server", "-accept", f"127.0.0.1:{p_hrr_grp}", "-tls1_3",
             "-groups", "MLKEM1024", "-cert", str(ec_crt), "-key", str(ec_key), "-www"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
        ))
        procs.append(subprocess.Popen(
            ["openssl", "s_server", "-accept", f"127.0.0.1:{p_cert_req}", "-tls1_3",
             "-groups", "X25519MLKEM768", "-verify", "1", "-cert", str(ec_crt), "-key", str(ec_key), "-www"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
        ))
        for pt in (p_768, p_hrr_cookie, p_hrr_grp, p_cert_req):
            assert wait_port(pt), f"openssl s_server failed to bind {pt}"

        # Sync client tests against all 4 OpenSSL servers + Sweat ML-DSA-65 server + QUIC HRR!
        ec_pem = ec_crt.read_text()
        rsa_pem = rsa_crt.read_text()
        sync_src = f'''module main
use std.io (println)
use std.net (TcpListener)
use std.thread (Thread)
use std.tls (
  TlsConfig, TlsServerConfig, TlsStream, QuicTlsClient, QuicTlsServer,
  TLS_GROUP_X25519MLKEM768, TLS_GROUP_X25519MLKEM1024, TLS_GROUP_MLKEM1024,
  TLS_AES_256_GCM_SHA384, TLS_SIG_MLDSA65,
  tls_group_name, tls_is_pqc_group_id
)

fn http_req(port: U32, ca_pem: String, enable_m1024: Bool, want_grp: U32) io -> Int {{
  var cfg = TlsConfig.with_ca_pem("localhost", ca_pem).require_pqc()
  cfg.enable_mlkem1024 = enable_m1024
  var s = TlsStream.connect_ipv4(127u8, 0u8, 0u8, 1u8, port, cfg) else {{ return 1 }}
  if !s.is_post_quantum || s.negotiated_group != want_grp {{
    (inout s).close()
    return 2
  }}
  let _ = (inout s).write_all("GET / HTTP/1.0\\r\\nHost: localhost\\r\\n\\r\\n") else {{ (inout s).close(); return 3 }}
  let resp = (inout s).read_chunk() else {{ (inout s).close(); return 4 }}
  (inout s).close()
  if !resp.contains("HTTP/1.0 200") {{ return 5 }}
  0
}}

pub fn main() io -> Unit {{
  let ec_pem = {json.dumps(ec_pem)}
  let rsa_pem = {json.dumps(rsa_pem)}

  assert http_req({p_768}u32, ec_pem, false, TLS_GROUP_X25519MLKEM768) == 0
  println("SYNC_OSSL_X25519MLKEM768_OK")
  assert http_req({p_hrr_cookie}u32, rsa_pem, false, TLS_GROUP_X25519MLKEM768) == 0
  println("SYNC_OSSL_HRR_COOKIE_OK")
  assert http_req({p_hrr_grp}u32, ec_pem, true, TLS_GROUP_MLKEM1024) == 0
  println("SYNC_OSSL_HRR_GROUP_OK")
  assert http_req({p_cert_req}u32, ec_pem, false, TLS_GROUP_X25519MLKEM768) == 0
  println("SYNC_OSSL_CERT_REQ_OK")

  /* M4: ML-DSA-65 Sweat server <-> Sync Sweat client (X25519MLKEM768 when 1024 disabled) */
  var scfg65 = TlsServerConfig.self_signed_mldsa65("localhost") else panic("mldsa65")
  scfg65.require_pqc = true
  let cert65 = scfg65.leaf_cert_der()
  let ln = TcpListener.bind_ipv4(127u8, 0u8, 0u8, 1u8, 0u32) else panic("bind")
  let port65 = ln.local_port()
  let t65 = Thread.start(fn() io -> Int {{
    var cfg = TlsConfig.with_ca_der("localhost", cert65).require_pqc()
    cfg.enable_hybrid_mlkem1024 = false
    var cli = TlsStream.connect_ipv4(127u8, 0u8, 0u8, 1u8, port65, cfg) else {{ return 1 }}
    if cli.negotiated_group != TLS_GROUP_X25519MLKEM768 || cli.peer_sig_alg != TLS_SIG_MLDSA65 || !cli.is_post_quantum {{
      (inout cli).close(); return 2
    }}
    let got = (inout cli).read_chunk() else {{ (inout cli).close(); return 3 }}
    (inout cli).close()
    if got != "MLDSA65-768-OK" {{ return 4 }}
    0
  }})
  let raw = ln.accept() else panic("accept65")
  var srv = TlsStream.accept(raw, scfg65) else panic("tls accept65")
  assert srv.negotiated_group == TLS_GROUP_X25519MLKEM768
  let _ = (inout srv).write_all("MLDSA65-768-OK") else panic("wr65")
  (inout srv).close()
  assert t65.join() == 0
  ln.close()
  println("SYNC_MLDSA65_X25519MLKEM768_OK")

  /* QUIC Client HRR (0x11ec in CH1 -> server requests HRR 0x11ef -> client emits CH2 with 0x11ef -> full QUIC TLS handshake!) */
  var qcfg = TlsConfig.with_ca_der("localhost", cert65).require_pqc()
  (inout qcfg.alpn_protocols).push("h3")
  let ctp = b"\\x01\\x01\\x01"
  let stp = b"\\x02\\x01\\x02"
  var qcli = QuicTlsClient.start(qcfg, ctp) else panic("qcli start")
  /* Construct a valid RFC 8446 HelloRetryRequest asking for X25519MLKEM1024 (0x11ef) with a cookie */
  let hrr_rnd: [U8; 32] = [
    0xcfu8, 0x21u8, 0xadu8, 0x74u8, 0xe5u8, 0x9au8, 0x61u8, 0x11u8,
    0xbeu8, 0x1du8, 0x8cu8, 0x02u8, 0x1eu8, 0x65u8, 0xb8u8, 0x91u8,
    0xc2u8, 0xa2u8, 0x11u8, 0x16u8, 0x7au8, 0xbbu8, 0x8cu8, 0x5eu8,
    0x07u8, 0x9eu8, 0x09u8, 0xe2u8, 0xc8u8, 0xa8u8, 0x33u8, 0x9cu8
  ]
  var hrr_body = Bytes.empty()
  (inout hrr_body).push(3u8); (inout hrr_body).push(3u8)
  var ri: USize = 0usize
  while ri < 32usize {{ (inout hrr_body).push(hrr_rnd[ri]); ri += 1usize }}
  (inout hrr_body).push(0u8) /* empty sid for QUIC */
  (inout hrr_body).push(0x13u8); (inout hrr_body).push(0x02u8) /* TLS_AES_256_GCM_SHA384 */
  (inout hrr_body).push(0u8)
  /* extensions: supported_versions(0x002b)=0x0304 (6B) + key_share(0x0033)=0x11ef (6B) + cookie(0x002c)="ck12" (10B) = 22B */
  (inout hrr_body).push(0u8); (inout hrr_body).push(22u8)
  (inout hrr_body).push(0u8); (inout hrr_body).push(0x2bu8); (inout hrr_body).push(0u8); (inout hrr_body).push(2u8); (inout hrr_body).push(3u8); (inout hrr_body).push(4u8)
  (inout hrr_body).push(0u8); (inout hrr_body).push(0x33u8); (inout hrr_body).push(0u8); (inout hrr_body).push(2u8); (inout hrr_body).push(0x11u8); (inout hrr_body).push(0xefu8)
  (inout hrr_body).push(0u8); (inout hrr_body).push(0x2cu8); (inout hrr_body).push(0u8); (inout hrr_body).push(6u8); (inout hrr_body).push(0u8); (inout hrr_body).push(4u8)
  (inout hrr_body).extend("ck12".as_bytes())
  var hrr_msg = Bytes.empty()
  (inout hrr_msg).push(2u8)
  (inout hrr_msg).push(0u8); (inout hrr_msg).push(0u8); (inout hrr_msg).push(40u8 + 22u8) /* wait compute len */
  hrr_msg[1] = 0u8
  hrr_msg[2] = 0u8
  hrr_msg[3] = 62u8 /* 2 + 32 + 1 + 2 + 1 + 2 + 22 = 62 */
  (inout hrr_msg).extend(hrr_body)
  assert QuicTlsClient.is_hello_retry_request(hrr_msg)
  let ch2 = (inout qcli).handle_hello_retry_request(hrr_msg) else panic("qcli hrr")
  assert ch2.len() > 1600usize
  /* Second HRR must be rejected! */
  assert (inout qcli).handle_hello_retry_request(hrr_msg).is_err()
  println("QUIC_CLIENT_HRR_OK")
}}
'''
        p_sync = td / "sync_interop.swt"
        exe_sync = td / "sync_interop"
        p_sync.write_text(sync_src)
        build_sweat(compiler, p_sync, exe_sync)
        res = run_cmd([exe_sync])
        out = res.stdout.decode("utf-8", "replace")
        err = res.stderr.decode("utf-8", "replace")
        check(res.returncode == 0
              and "SYNC_OSSL_X25519MLKEM768_OK" in out
              and "SYNC_OSSL_HRR_COOKIE_OK" in out
              and "SYNC_OSSL_HRR_GROUP_OK" in out
              and "SYNC_OSSL_CERT_REQ_OK" in out
              and "SYNC_MLDSA65_X25519MLKEM768_OK" in out
              and "QUIC_CLIENT_HRR_OK" in out,
              "Sync TLS 1.3 OpenSSL X25519MLKEM768 + Cookie HRR + Group HRR + CertReq + ML-DSA-65 + QUIC Client HRR (0 leaks)",
              f"rc={res.returncode} out={out} err={err}")

        # 3b. net-async FiberTlsStream client against OpenSSL X25519MLKEM768, Cookie HRR, Group HRR, ECDSA/RSA-PSS, CertificateRequest, AND C3 require_pqc server!
        na_src = f'''module na_interop.main
use fibers (Fiber, Runtime)
use net_async.tls (FiberTlsListener, FiberTlsStream)
use std.io (println)
use std.rt (to_int, to_u32)
use std.thread (AtomicInt)
use std.tls (
  TlsConfig, TlsServerConfig,
  TLS_GROUP_X25519MLKEM768, TLS_GROUP_MLKEM1024, TLS_AES_256_GCM_SHA384
)

fn na_http(ref f: Fiber, port: U32, ca_pem: String, enable_m1024: Bool, want_grp: U32) async io -> Int {{
  var cfg = TlsConfig.with_ca_pem("localhost", ca_pem).require_pqc()
  cfg.enable_mlkem1024 = enable_m1024
  var s = FiberTlsStream.connect_ipv4(ref f, 127u8, 0u8, 0u8, 1u8, port, cfg) else {{ return 1 }}
  if !s.is_post_quantum() || s.negotiated_group() != want_grp {{
    (inout s).close(ref f)
    return 2
  }}
  let req = b"GET / HTTP/1.0\\r\\nHost: localhost\\r\\n\\r\\n"
  let _ = (inout s).write_bytes(ref f, ref req) else {{ (inout s).close(ref f); return 3 }}
  let resp = (inout s).read_chunk(ref f, 4096usize) else {{ (inout s).close(ref f); return 4 }}
  (inout s).close(ref f)
  if !String.from_bytes(resp).contains("HTTP/1.0 200") {{ return 5 }}
  0
}}

pub fn main() io -> Unit {{
  let ec_pem = {json.dumps(ec_pem)}
  let rsa_pem = {json.dumps(rsa_pem)}
  let rt = Runtime.with_workers(2usize) else panic("runtime")
  let _ = rt.block_on(fn(f: Fiber) async io -> Int {{
    /* OpenSSL interop: ECDSA X25519MLKEM768, RSA-PSS Cookie HRR, ECDSA Group HRR (MLKEM1024), CertificateRequest */
    assert na_http(ref f, {p_768}u32, ec_pem, false, TLS_GROUP_X25519MLKEM768) == 0
    assert na_http(ref f, {p_hrr_cookie}u32, rsa_pem, false, TLS_GROUP_X25519MLKEM768) == 0
    assert na_http(ref f, {p_hrr_grp}u32, ec_pem, true, TLS_GROUP_MLKEM1024) == 0
    assert na_http(ref f, {p_cert_req}u32, ec_pem, false, TLS_GROUP_X25519MLKEM768) == 0
    println("NET_ASYNC_OSSL_768_HRR_ECDSA_RSAPSS_CERTREQ_OK")

    /* C3: net-async FiberTlsListener require_pqc rejects classical X25519, accepts X25519MLKEM768 + ML-DSA-65! */
    var scfg = TlsServerConfig.self_signed_mldsa65("localhost") else panic("mldsa65")
    scfg.require_pqc = true
    let cert_der = scfg.leaf_cert_der()
    let srv_port = AtomicInt.new(0)
    let jh = f.spawn_int(fn(sf: Fiber) async io -> Int {{
      let ln = FiberTlsListener.bind_ipv4(127u8, 0u8, 0u8, 1u8, 0u32, scfg) else {{ return -1 }}
      srv_port.store(to_int(ln.local_port()))
      /* Conn 1: PQC X25519MLKEM768 -> MUST accept */
      var s1 = ln.accept(ref sf) else {{ return -2 }}
      if !s1.is_post_quantum() || s1.negotiated_group() != TLS_GROUP_X25519MLKEM768 || s1.cipher_suite() != TLS_AES_256_GCM_SHA384 {{
        (inout s1).close(ref sf); return -3
      }}
      let okb = b"C3-PQC-OK"
      let _ = (inout s1).write_bytes(ref sf, ref okb) else {{ (inout s1).close(ref sf); return -4 }}
      (inout s1).close(ref sf)
      /* Conn 2: Classical X25519-only -> MUST reject (C3 fix!) */
      let r2 = ln.accept(ref sf)
      if r2.is_ok() {{ return -5 }}
      1
    }}) else panic("spawn c3")
    while srv_port.load() == 0 {{ let _ = f.sleep_ms(1u64) }}
    let sp = to_u32(srv_port.load())
    var pq_cfg = TlsConfig.with_ca_der("localhost", cert_der).require_pqc()
    pq_cfg.enable_hybrid_mlkem1024 = false
    var c1 = FiberTlsStream.connect_ipv4(ref f, 127u8, 0u8, 0u8, 1u8, sp, pq_cfg) else panic("c1")
    assert c1.is_post_quantum() && c1.negotiated_group() == TLS_GROUP_X25519MLKEM768
    let got1 = (inout c1).read_chunk(ref f, 64usize) else panic("rd1")
    assert String.from_bytes(got1) == "C3-PQC-OK"
    (inout c1).close(ref f)

    var cls_cfg = TlsConfig.with_ca_der("localhost", cert_der)
    cls_cfg.enable_hybrid_mlkem768 = false
    cls_cfg.enable_hybrid_mlkem1024 = false
    cls_cfg.enable_mlkem1024 = false
    let c2 = FiberTlsStream.connect_ipv4(ref f, 127u8, 0u8, 0u8, 1u8, sp, cls_cfg)
    assert c2.is_err()
    assert (jh.join(ref f) else panic("join c3")) == 1
    println("NET_ASYNC_C3_REQUIRE_PQC_AND_MLDSA65_OK")
    0
  }}) else panic("rt")
}}
'''
        pkg_na = make_net_async_pkg(td, "na_interop", na_src)
        exe_na = td / "na_interop_bin"
        build_sweat(compiler, pkg_na, exe_na, forbid_unsafe=False)
        verify_zero_libc_pie(exe_na, "net_async_interop")
        res = run_cmd([exe_na])
        out = res.stdout.decode("utf-8", "replace")
        err = res.stderr.decode("utf-8", "replace")
        check(res.returncode == 0
              and "NET_ASYNC_OSSL_768_HRR_ECDSA_RSAPSS_CERTREQ_OK" in out
              and "NET_ASYNC_C3_REQUIRE_PQC_AND_MLDSA65_OK" in out,
              "net-async OpenSSL X25519MLKEM768 + Cookie/Group HRR + ECDSA/RSA-PSS + CertReq + C3 RequirePqc + ML-DSA-65 (0 leaks)",
              f"rc={res.returncode} out={out} err={err}")
    finally:
        for p in procs:
            p.terminate()
            try:
                p.wait(timeout=3)
            except subprocess.TimeoutExpired:
                p.kill()

    # 3c. openssl s_client -groups X25519MLKEM768 <-> Sweat sync server AND net-async FiberTlsListener!
    srv_src = '''module main
use std.env (args)
use std.io (println)
use std.net (TcpListener)
use std.tls (TlsServerConfig, TlsStream, TLS_GROUP_X25519MLKEM768, tls_group_name)

pub fn main() io -> Unit {
  var scfg = TlsServerConfig.self_signed_ed25519("localhost") else panic("ed25519")
  scfg.require_pqc = true
  let ln = TcpListener.bind_ipv4(127u8, 0u8, 0u8, 1u8, 0u32) else panic("bind")
  println("PORT=" + String.from_u64(to_u64(ln.local_port())))
  let raw = ln.accept() else panic("accept")
  var s = TlsStream.accept(raw, scfg) else panic("tls accept")
  assert s.negotiated_group == TLS_GROUP_X25519MLKEM768 && s.is_post_quantum
  let _ = (inout s).write_all("SWEAT-768-SRV-OK\\n") else panic("write")
  (inout s).close()
  ln.close()
  println("SRV_GROUP=" + tls_group_name(s.negotiated_group))
}
'''
    srv_src = srv_src.replace("use std.io (println)", "use std.io (println)\nuse std.rt (to_u64)")
    p_srv = td / "sw_srv.swt"
    exe_srv = td / "sw_srv"
    p_srv.write_text(srv_src)
    build_sweat(compiler, p_srv, exe_srv)
    proc_srv = subprocess.Popen([str(exe_srv)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        line = proc_srv.stdout.readline().strip()
        assert line.startswith("PORT="), f"bad srv start: {line}"
        sp = int(line.split("=")[1])
        r_cli = run_cmd(["openssl", "s_client", "-connect", f"127.0.0.1:{sp}",
                         "-servername", "localhost", "-tls1_3", "-groups", "X25519MLKEM768", "-ign_eof"],
                        input_bytes=b"")
        cli_out = r_cli.stdout.decode("utf-8", "replace")
        srv_rest = proc_srv.stdout.read()
        proc_srv.wait(timeout=5)
        check(proc_srv.returncode == 0
              and "SRV_GROUP=X25519MLKEM768" in srv_rest
              and "SWEAT-768-SRV-OK" in cli_out
              and "X25519MLKEM768" in cli_out,
              "openssl s_client -groups X25519MLKEM768 <-> Sweat require_pqc server (0 leaks)",
              f"srv_rc={proc_srv.returncode} srv={srv_rest} cli={cli_out[:300]}")
    finally:
        if proc_srv.poll() is None:
            proc_srv.kill()


# =============================================================================
# Section 4: Live Public-Internet Zero-C HTTPS (cloudflare.com & google.com)
# =============================================================================
def test_live_internet_pqc(compiler: Path, td: Path) -> None:
    print("\n=== 4. Live Public-Internet Zero-C HTTPS (cloudflare.com & google.com, Sync + net-async) ===")
    # 4a. Sync std.tls
    sync_live = '''module main
use std.io (println)
use std.tls (TlsConfig, TlsStream, TLS_GROUP_X25519MLKEM768, tls_group_name, tls_cipher_suite_name)

fn probe(host: String) io -> Int {
  let cfg = TlsConfig.with_system_roots(host) else { return 1 }
  var s = TlsStream.connect(host, 443u32, cfg) else { return 2 }
  let gname = tls_group_name(s.negotiated_group)
  let cname = tls_cipher_suite_name(s.cipher_suite)
  let pq = s.is_post_quantum
  let req = "HEAD / HTTP/1.1\\r\\nHost: " + host + "\\r\\nConnection: close\\r\\nUser-Agent: sweat-pqc/1.3\\r\\n\\r\\n"
  let _ = (inout s).write_all(req) else { (inout s).close(); return 3 }
  let resp = (inout s).read_chunk() else { (inout s).close(); return 4 }
  (inout s).close()
  let http_ok = resp.starts_with("HTTP/1.1 ") || resp.starts_with("HTTP/1.0 ")
  println("SYNC_LIVE host=" + host + " group=" + gname + " cipher=" + cname + " pq=" + String.from_bool(pq) + " http=" + String.from_bool(http_ok))
  if !pq || gname != "X25519MLKEM768" || s.negotiated_group != TLS_GROUP_X25519MLKEM768 || !http_ok { return 5 }
  0
}

pub fn main() io -> Unit {
  assert probe("cloudflare.com") == 0
  assert probe("google.com") == 0
  println("SYNC_LIVE_PQC_OK")
}
'''
    p_sl = td / "sync_live.swt"
    exe_sl = td / "sync_live"
    p_sl.write_text(sync_live)
    build_sweat(compiler, p_sl, exe_sl)
    verify_zero_libc_pie(exe_sl, "sync_live_https")
    r_sl = run_cmd([exe_sl], timeout=30)
    out_sl = r_sl.stdout.decode("utf-8", "replace")
    check(r_sl.returncode == 0 and "SYNC_LIVE_PQC_OK" in out_sl,
          f"Sync zero-C HTTPS to cloudflare.com & google.com negotiated X25519MLKEM768 (0 leaks): {' | '.join(out_sl.strip().splitlines()[:2])}",
          f"rc={r_sl.returncode} out={out_sl} err={r_sl.stderr.decode()}")

    # 4b. Async packages/net-async (FiberTlsStream + std.dns)
    na_live = '''module na_live.main
use fibers (Fiber, Runtime)
use net_async.tls (FiberTlsStream)
use std.dns (resolve_ipv4)
use std.io (println)
use std.tls (TlsConfig, TLS_GROUP_X25519MLKEM768, tls_group_name, tls_cipher_suite_name)

fn probe_async(ref f: Fiber, host: String) async io -> Int {
  let cfg = TlsConfig.with_system_roots(host) else { return 1 }
  let ip = resolve_ipv4(host) else { return 2 }
  var s = FiberTlsStream.connect_ipv4(ref f, ip.a, ip.b, ip.c, ip.d, 443u32, cfg) else { return 4 }
  let grp = s.negotiated_group()
  let gname = tls_group_name(grp)
  let cname = tls_cipher_suite_name(s.cipher_suite())
  let pq = s.is_post_quantum()
  let req = ("HEAD / HTTP/1.1\\r\\nHost: " + host + "\\r\\nConnection: close\\r\\nUser-Agent: sweat-net-async/1.3\\r\\n\\r\\n").as_bytes()
  let _ = (inout s).write_bytes(ref f, ref req) else { (inout s).close(ref f); return 5 }
  let resp = (inout s).read_chunk(ref f, 2048usize) else { (inout s).close(ref f); return 6 }
  (inout s).close(ref f)
  let rstr = String.from_bytes(resp)
  let http_ok = rstr.starts_with("HTTP/1.1 ") || rstr.starts_with("HTTP/1.0 ")
  println("ASYNC_LIVE host=" + host + " group=" + gname + " cipher=" + cname + " pq=" + String.from_bool(pq) + " http=" + String.from_bool(http_ok))
  if !pq || gname != "X25519MLKEM768" || grp != TLS_GROUP_X25519MLKEM768 || !http_ok { return 7 }
  0
}

pub fn main() io -> Unit {
  let rt = Runtime.with_workers(2usize) else panic("runtime")
  let _ = rt.block_on(fn(f: Fiber) async io -> Int {
    assert probe_async(ref f, "cloudflare.com") == 0
    assert probe_async(ref f, "google.com") == 0
    println("ASYNC_LIVE_PQC_OK")
    0
  }) else panic("rt")
}
'''
    pkg_nl = make_net_async_pkg(td, "na_live", na_live)
    exe_nl = td / "na_live_bin"
    build_sweat(compiler, pkg_nl, exe_nl, forbid_unsafe=False)
    verify_zero_libc_pie(exe_nl, "net_async_live_https")
    r_nl = run_cmd([exe_nl], timeout=30)
    out_nl = r_nl.stdout.decode("utf-8", "replace")
    check(r_nl.returncode == 0 and "ASYNC_LIVE_PQC_OK" in out_nl,
          f"Async net-async zero-C HTTPS to cloudflare.com & google.com negotiated X25519MLKEM768 (0 leaks): {' | '.join(out_nl.strip().splitlines()[:2])}",
          f"rc={r_nl.returncode} out={out_nl} err={r_nl.stderr.decode()}")


# =============================================================================
# Section 5: Targeted Security Regression Tests (H1, H2, H3, H4, M1, M2, M3, M4)
# =============================================================================
def test_security_regressions(compiler: Path, td: Path) -> None:
    print("\n=== 5. Security Regression Tests (H1, H2, H3, H4, M1, M2, M3, M4) ===")

    # 5a. H2 compile-time rejection of unsupported Secret[UserStruct] in BOTH std.zeroize and std.pqc!
    for mod_name, body in [
        ("std.zeroize", "use std.zeroize (Secret)\nstruct Bad { a: String }\npub fn main() -> Unit { let _ = Secret.new(Bad(a: \"hi\")) }\n"),
        ("std.pqc", "use std.pqc (Secret)\nstruct Bad { a: String }\npub fn main() -> Unit { let s = Secret.new(Bad(a: \"hi\")); s.wipe() }\n"),
    ]:
        bp = td / f"bad_secret_{mod_name.replace('.','_')}.swt"
        bp.write_text("module main\n" + body)
        r = run_cmd([compiler, "check", bp, "--human"])
        comb = r.stdout.decode() + r.stderr.decode()
        check(r.returncode != 0 and "Secret[T] only supports" in comb,
              f"H2: {mod_name}.Secret[UserStruct] rejected at compile time (no silent no-op)",
              comb[:240])

    # 5b. H1 + H2 runtime (CoW secure_zero_in_place, defer on abort, locked_bytes grow + panic-not-truncate, expose_secret_mut old wipe)
    h1h2_src = '''module main
use std.io (println)
use std.pqc (
  secure_zero_in_place,
  SecretBytes as PqcSecretBytes, Secret as PqcSecret,
  expose_secret_bytes_mut as pqc_expose_secret_bytes_mut,
  expose_secret_mut as pqc_expose_secret_mut
)
use std.rt (addr_of, int_from_ptr, load_u8, ptr_from_int, str_ptr)
use std.zeroize (
  SecretBytes, Secret,
  expose_bytes, expose_bytes_mut, expose_locked_bytes, expose_locked_bytes_mut, expose_secret_mut
)

effect Abort {
  fn stop() -> Int
}

pub fn main() io -> Unit {
  /* H1: secure_zero_in_place wipes backing heap buffer even when aliased (does not detach CoW copy!) */
  var orig = "ABCDEFGH".as_bytes()
  let alias = orig
  let ptr = unsafe { addr_of(alias[0usize]) }
  secure_zero_in_place(inout orig)
  assert orig.len() == 0usize
  var i: USize = 0usize
  while i < 8usize {
    let b = unsafe { load_u8(ptr, i) }
    assert b == 0u8
    i += 1usize
  }
  println("H1_IN_PLACE_ZERO_OK")

  /* H2a: std.zeroize.expose_bytes defer wipes transient copy in memory even on non-resuming effect abort! */
  let sb = SecretBytes.from_bytes("TOP_SECRET_H2_DEFER_KEY_0123456789_ABCDEFGHIJKLMNOPQRS".as_bytes())
  let abort_addr = Box.new(0usize)
  let _ = handle {
    expose_bytes(sb, fn(b: Bytes) Abort -> Int {
      let pa = unsafe { int_from_ptr(addr_of(b[0usize])) }
      abort_addr.set(pa)
      let _ = perform Abort.stop()
      0
    })
  } with Abort {
    fn stop() { -1 }
  }
  let p_ab = unsafe { ptr_from_int(abort_addr.get()) }
  var ai: USize = 8usize
  while ai < 48usize {
    let zb = unsafe { load_u8(p_ab, ai) }
    assert zb == 0u8
    ai += 1usize
  }
  /* H2a2: expose_bytes_mut returning same buffer (b, 1) MUST still wipe transient buffer via defer! */
  var sb_mut = SecretBytes.from_bytes("SAME_BUF_RETURN_SECRET_0123456789_ABCDEFGHIJKLMNOPQRST".as_bytes())
  let mut_addr = Box.new(0usize)
  let _ = expose_bytes_mut(inout sb_mut, fn(b: Bytes) -> (Bytes, Int) {
    let pa = unsafe { int_from_ptr(addr_of(b[0usize])) }
    mut_addr.set(pa)
    (b, 1)
  })
  let p_mut = unsafe { ptr_from_int(mut_addr.get()) }
  var mi: USize = 8usize
  while mi < 48usize {
    let zb = unsafe { load_u8(p_mut, mi) }
    assert zb == 0u8
    mi += 1usize
  }
  println("H2_DEFER_ABORT_OK")

  /* H2b: expose_locked_bytes_mut grows locked_len cleanly within page without truncation! */
  var lb = SecretBytes.locked(3usize) else panic("locked")
  assert lb.len() == 3usize
  let _ = expose_locked_bytes_mut(inout lb, fn(b_in: Bytes) -> (Bytes, Int) {
    let b = "abcdefghijklmnop".as_bytes()
    (b, 1)
  })
  assert lb.len() == 16usize
  let ok_grow = expose_locked_bytes(lb, fn(b: Bytes) -> Bool {
    String.from_bytes(b) == "abcdefghijklmnop"
  })
  assert ok_grow
  println("H2_LOCKED_GROW_OK")

  /* H2c: Secret[[U8; 1184]] compiles, wipes old value on expose_secret_mut */
  var sarr = Secret.new([0x5au8; 1184])
  let _ = expose_secret_mut(inout sarr, fn(v_in: [U8; 1184]) -> ([U8; 1184], Int) {
    var v = v_in
    v[0] = 0xa5u8
    (v, 1)
  })
  var ps = PqcSecret.new(0x12345678u64)
  let _ = pqc_expose_secret_mut(inout ps, fn(_v: U64) -> (U64, Int) { (0x87654321u64, 1) })
  ps.wipe()

  /* H2d (#548 #6): std.pqc.expose_secret_bytes_mut & expose_secret_mut returning same buffer MUST wipe! */
  var psb = PqcSecretBytes.new("PQC_SAME_BUF_BYTES_MUT_0123456789_ABCDEFGHIJKLMNOPQRST".as_bytes())
  let pbm_addr = Box.new(0usize)
  let _ = pqc_expose_secret_bytes_mut(inout psb, fn(b: Bytes) -> (Bytes, Int) {
    let pa = unsafe { int_from_ptr(addr_of(b[0usize])) }
    pbm_addr.set(pa)
    (b, 1)
  })
  let p_pbm = unsafe { ptr_from_int(pbm_addr.get()) }
  var pi: USize = 8usize
  while pi < 48usize {
    let zb = unsafe { load_u8(p_pbm, pi) }
    assert zb == 0u8
    pi += 1usize
  }
  psb.wipe()

  var pss = PqcSecret.new("PQC_SAME_BUF_STR_MUT_0123456789_ABCDEFGHIJKLMNOPQRSTUV")
  let psm_addr = Box.new(0usize)
  let _ = pqc_expose_secret_mut(inout pss, fn(s: String) -> (String, Int) {
    let pa = unsafe { int_from_ptr(str_ptr(s)) }
    psm_addr.set(pa)
    (s, 1)
  })
  let p_psm = unsafe { ptr_from_int(psm_addr.get()) }
  var si2: USize = 8usize
  while si2 < 48usize {
    let zb = unsafe { load_u8(p_psm, si2) }
    assert zb == 0u8
    si2 += 1usize
  }
  pss.wipe()
  println("H2_POD_SECRET_OK")
}
'''
    p_h1h2 = td / "h1h2.swt"
    exe_h1h2 = td / "h1h2"
    p_h1h2.write_text(h1h2_src)
    build_sweat(compiler, p_h1h2, exe_h1h2, forbid_unsafe=False)
    r = run_cmd([exe_h1h2])
    out = r.stdout.decode()
    check(r.returncode == 0
          and "H1_IN_PLACE_ZERO_OK" in out
          and "H2_DEFER_ABORT_OK" in out
          and "H2_LOCKED_GROW_OK" in out
          and "H2_POD_SECRET_OK" in out,
          "H1 & H2: secure_zero_in_place aliasing + defer wipe on abort + locked grow + Secret[[U8; 1184]] (0 leaks)",
          f"rc={r.returncode} out={out} err={r.stderr.decode()}")

    # H2d: expose_locked_bytes_mut panics instead of silently truncating when growing > map_len (4096 B)
    h2_trunc_src = '''module main
use std.zeroize (SecretBytes, expose_locked_bytes_mut)
pub fn main() io -> Unit {
  var lb = SecretBytes.locked(5usize) else panic("locked")
  let _ = expose_locked_bytes_mut(inout lb, fn(b_in: Bytes) -> (Bytes, Int) {
    var b = b_in
    var i: USize = 0usize
    while i < 5000usize { (inout b).push(0x41u8); i += 1usize }
    (b, 0)
  })
}
'''
    p_t = td / "h2_trunc.swt"
    exe_t = td / "h2_trunc"
    p_t.write_text(h2_trunc_src)
    build_sweat(compiler, p_t, exe_t, check_leaks=False)
    rt = run_cmd([exe_t])
    check(rt.returncode != 0 and "exceeds locked memory page capacity" in rt.stderr.decode(),
          "H2: expose_locked_bytes_mut panics instead of silently truncating > map_len",
          rt.stderr.decode()[:200])

    # 5c. H3 + H4 + M1 + M3 + M4 combined zero-leak pure-Sweat regression binary!
    sec_src = '''module main
use std.io (println)
use std.pqc (
  aes256_gcm_encrypt, aes256_gcm_decrypt, ct_eq, random_bytes, sha256_bytes, sha384_bytes
)
use std.quic (
  Http3Header, QuicFrame, QuicServerInitial,
  QUIC_PKT_INITIAL, QUIC_V1_VERSION,
  derive_initial_secrets, encode_frame, protect_long_packet,
  h3_encode_frame, h3_encode_request_bytes, h3_encode_response_bytes,
  h3_parse_request, h3_parse_response, qpack_encode_headers,
  H3_FRAME_DATA, H3_FRAME_HEADERS, H3_FRAME_SETTINGS
)
use std.rt (to_u8, to_u32, to_u64, to_usize)
use std.tls (
  PqcPolicy, QuicTicketKey, QuicTlsClient, QuicTlsServer,
  TlsConfig, TlsServerConfig,
  TLS_AES_128_GCM_SHA256, TLS_AES_256_GCM_SHA384,
  TLS_GROUP_X25519, TLS_GROUP_X25519MLKEM768,
  quic_parse_new_session_ticket_for_cipher,
  x509_parse
)

fn push16(inout b: Bytes, v: U32) -> Unit {
  (inout b).push(to_u8((v >> 8u32) & 255u32))
  (inout b).push(to_u8(v & 255u32))
}

fn push24(inout b: Bytes, v: USize) -> Unit {
  (inout b).push(to_u8((v >> 16usize) & 255usize))
  (inout b).push(to_u8((v >> 8usize) & 255usize))
  (inout b).push(to_u8(v & 255usize))
}

fn build_ch_with_exts(ref exts: Bytes) -> Bytes {
  var body = Bytes.empty()
  (inout body).push(3u8); (inout body).push(3u8)
  var i: USize = 0usize
  while i < 32usize { (inout body).push(0x33u8); i += 1usize }
  (inout body).push(0u8)
  push16(inout body, 2u32); push16(inout body, TLS_AES_256_GCM_SHA384)
  (inout body).push(1u8); (inout body).push(0u8)
  push16(inout body, to_u32(exts.len()))
  (inout body).extend(exts)
  var msg = Bytes.empty()
  (inout msg).push(1u8)
  push24(inout msg, body.len())
  (inout msg).extend(body)
  msg
}

pub fn main() io -> Unit {
  /* === H3: QUIC 0-RTT Anti-Replay, Binder-Before-Strike, Age, Exact SNI, SHA-384 48B PSK, RequirePqc === */
  var tk = QuicTicketKey.generate() else panic("tk")
  var scfg = TlsServerConfig.self_signed_ed25519("api.example") else panic("srv")
  scfg = scfg.with_alpn("h3")
  scfg.require_pqc = true
  let cert_der = scfg.leaf_cert_der()
  let ctp = b"\\x01\\x01\\x01"
  let stp = b"\\x02\\x01\\x02"
  let res384 = random_bytes(48usize) else panic("res384")
  let nst384 = tk.mint_new_session_ticket_for_cipher(TLS_AES_256_GCM_SHA384, res384, "h3", "api.example", 600u32, 16384u32) else panic("mint384")
  let t384 = quic_parse_new_session_ticket_for_cipher(TLS_AES_256_GCM_SHA384, nst384, res384, "h3", "api.example", stp) else panic("parse384")
  assert t384.psk.len() == 48usize && t384.cipher_suite == TLS_AES_256_GCM_SHA384

  var ccfg = TlsConfig.with_ca_der("api.example", cert_der).require_pqc()
  (inout ccfg.alpn_protocols).push("h3")
  let qcli = QuicTlsClient.start_0rtt(ccfg, ctp, t384) else panic("start_0rtt 384")

  /* H3a: Unauthenticated attacker corrupts psk_binder (last byte of CH) -> MUST NOT burn victim tid! */
  let victim_ch = qcli.client_hello()
  var bad_binder_ch = victim_ch.copy_range(0usize, victim_ch.len())
  bad_binder_ch[bad_binder_ch.len() - 1usize] = bad_binder_ch[bad_binder_ch.len() - 1usize] ^ 0xffu8
  let s_bad = QuicTlsServer.start_with_tickets(scfg, bad_binder_ch, stp, inout tk) else panic("srv bad binder")
  assert !s_bad.early_data_accepted

  /* Now legitimate victim CH arrives -> MUST STILL be accepted (attacker did not burn strike register)! */
  let s_ok = QuicTlsServer.start_with_tickets(scfg, victim_ch, stp, inout tk) else panic("srv victim")
  assert s_ok.early_data_accepted && s_ok.cipher_suite == TLS_AES_256_GCM_SHA384 && s_ok.negotiated_group == TLS_GROUP_X25519MLKEM768

  /* H3b: Replaying the SAME valid CH a 2nd time -> MUST reject 0-RTT! */
  let s_rep = QuicTlsServer.start_with_tickets(scfg, victim_ch, stp, inout tk) else panic("srv replay")
  assert !s_rep.early_data_accepted

  /* H3c: Flood >140 distinct 0-RTT tickets -> victim tid MUST NOT be evicted from time-windowed strike register! */
  var fi: Int = 0
  while fi < 140 {
    let nst_f = tk.mint_new_session_ticket_for_cipher(TLS_AES_256_GCM_SHA384, res384, "h3", "api.example", 600u32, 16384u32) else panic("mf")
    let tf = quic_parse_new_session_ticket_for_cipher(TLS_AES_256_GCM_SHA384, nst_f, res384, "h3", "api.example", stp) else panic("pf")
    let qf = QuicTlsClient.start_0rtt(ccfg, ctp, tf) else panic("qf")
    let sf = QuicTlsServer.start_with_tickets(scfg, qf.client_hello(), stp, inout tk) else panic("sf")
    assert sf.early_data_accepted
    fi += 1
  }
  let s_rep2 = QuicTlsServer.start_with_tickets(scfg, victim_ch, stp, inout tk) else panic("srv replay2")
  assert !s_rep2.early_data_accepted

  /* H3d: Bad obfuscated_ticket_age (way outside 10s window) -> MUST reject 0-RTT! */
  let nst_age = tk.mint_new_session_ticket_for_cipher(TLS_AES_256_GCM_SHA384, res384, "h3", "api.example", 600u32, 16384u32) else panic("mage")
  var t_age = quic_parse_new_session_ticket_for_cipher(TLS_AES_256_GCM_SHA384, nst_age, res384, "h3", "api.example", stp) else panic("page")
  t_age.ticket_age_add = t_age.ticket_age_add + 500000u32 /* +500s skew */
  let q_age = QuicTlsClient.start_0rtt(ccfg, ctp, t_age) else panic("qage")
  let s_age = QuicTlsServer.start_with_tickets(scfg, q_age.client_hello(), stp, inout tk) else panic("sage")
  assert !s_age.early_data_accepted

  /* H3e: Cross-SNI replay (ticket minted for "api.example", resumed with "other.example") -> MUST reject 0-RTT! */
  let nst_sni = tk.mint_new_session_ticket_for_cipher(TLS_AES_256_GCM_SHA384, res384, "h3", "api.example", 600u32, 16384u32) else panic("msni")
  let t_sni = quic_parse_new_session_ticket_for_cipher(TLS_AES_256_GCM_SHA384, nst_sni, res384, "h3", "api.example", stp) else panic("psni")
  var ccfg_other = TlsConfig.with_ca_der("other.example", cert_der).require_pqc()
  (inout ccfg_other.alpn_protocols).push("h3")
  let q_sni = QuicTlsClient.start_0rtt(ccfg_other, ctp, t_sni) else panic("qsni")
  let s_sni = QuicTlsServer.start_with_tickets(scfg, q_sni.client_hello(), stp, inout tk) else panic("ssni")
  assert !s_sni.early_data_accepted

  /* H3f: 128-bit PSK ticket rejected under RequirePqc (client & server)! */
  let res128 = random_bytes(32usize) else panic("res128")
  let nst128 = tk.mint_new_session_ticket_for_cipher(TLS_AES_128_GCM_SHA256, res128, "h3", "api.example", 600u32, 16384u32) else panic("m128")
  let t128 = quic_parse_new_session_ticket_for_cipher(TLS_AES_128_GCM_SHA256, nst128, res128, "h3", "api.example", stp) else panic("p128")
  assert QuicTlsClient.start_0rtt(ccfg, ctp, t128).is_err()
  var ccfg_pref = TlsConfig.with_ca_der("api.example", cert_der)
  (inout ccfg_pref.alpn_protocols).push("h3")
  let q128 = QuicTlsClient.start_0rtt(ccfg_pref, ctp, t128) else panic("q128")
  assert QuicTlsServer.start_with_tickets(scfg, q128.client_hello(), stp, inout tk).is_err()
  println("H3_QUIC_0RTT_OK")

  /* === H4: HTTP/3 Strict RFC 9114 Header & Frame Validation === */
  var ok_hdrs: List[Http3Header] = List.empty()
  (inout ok_hdrs).push(Http3Header(name: "content-length", value: "5"))
  (inout ok_hdrs).push(Http3Header(name: "te", value: "trailers"))
  let ok_wire = h3_encode_request_bytes("POST", "https", "example.com", "/ok", ok_hdrs, b"hello") else panic("enc ok")
  let ok_req = h3_parse_request(0u64, ok_wire) else panic("parse ok")
  assert ok_req.method == "POST" && ok_req.body.len() == 5usize

  /* CRLF, NUL, hop-by-hop, leading space, bad te, mismatched CL */
  let bad_pairs = [
    Http3Header(name: "x-evil", value: "a\\r\\nb"),
    Http3Header(name: "x-nul", value: "a\\0b"),
    Http3Header(name: "transfer-encoding", value: "chunked"),
    Http3Header(name: "connection", value: "keep-alive"),
    Http3Header(name: "upgrade", value: "websocket"),
    Http3Header(name: "x-sp", value: " leading"),
    Http3Header(name: "te", value: "gzip"),
    Http3Header(name: "content-length", value: "99")
  ]
  for bh in bad_pairs {
    var bl: List[Http3Header] = List.empty()
    (inout bl).push(bh)
    let bw = h3_encode_request_bytes("POST", "https", "example.com", "/", bl, b"hello") else panic("bw")
    assert h3_parse_request(0u64, bw).is_err()
  }

  /* Raw wire QPACK literal field line with uppercase header name "X-Upper" MUST fail! */
  var base_q = qpack_encode_headers([
    Http3Header(name: ":method", value: "GET"),
    Http3Header(name: ":scheme", value: "https"),
    Http3Header(name: ":path", value: "/")
  ])
  (inout base_q).push(0x27u8) /* literal name, H=0, N=0, len=7 */
  (inout base_q).extend("X-Upper".as_bytes())
  (inout base_q).push(0x01u8) /* value len=1 */
  (inout base_q).push(118u8)  /* 'v' */
  let raw_upper = h3_encode_frame(H3_FRAME_HEADERS, base_q) else panic("raw_upper")
  assert h3_parse_request(0u64, raw_upper).is_err()

  /* Pseudo-header in trailer HEADERS frame MUST fail! */
  var tr_hdrs: List[Http3Header] = List.empty()
  (inout tr_hdrs).push(Http3Header(name: ":path", value: "/admin"))
  let tr_frame = h3_encode_frame(H3_FRAME_HEADERS, qpack_encode_headers(tr_hdrs)) else panic("trf")
  var req_with_bad_tr = ok_wire.copy_range(0usize, ok_wire.len())
  (inout req_with_bad_tr).extend(tr_frame)
  assert h3_parse_request(0u64, req_with_bad_tr).is_err()

  /* Valid trailer followed by 2nd trailer HEADERS OR trailing DATA MUST fail! */
  var good_tr: List[Http3Header] = List.empty()
  (inout good_tr).push(Http3Header(name: "x-checksum", value: "abc"))
  let gtr_f = h3_encode_frame(H3_FRAME_HEADERS, qpack_encode_headers(good_tr)) else panic("gtrf")
  var req_with_tr = ok_wire.copy_range(0usize, ok_wire.len())
  (inout req_with_tr).extend(gtr_f)
  let _ = h3_parse_request(0u64, req_with_tr) else panic("valid trailer should pass")
  var req_dup_tr = req_with_tr.copy_range(0usize, req_with_tr.len())
  (inout req_dup_tr).extend(gtr_f)
  assert h3_parse_request(0u64, req_dup_tr).is_err()
  var req_data_after_tr = req_with_tr.copy_range(0usize, req_with_tr.len())
  let df = h3_encode_frame(H3_FRAME_DATA, b"x") else panic("df")
  (inout req_data_after_tr).extend(df)
  assert h3_parse_request(0u64, req_data_after_tr).is_err()

  /* DATA before initial HEADERS and SETTINGS on request stream MUST fail! */
  var data_first = df.copy_range(0usize, df.len())
  (inout data_first).extend(ok_wire)
  assert h3_parse_request(0u64, data_first).is_err()
  let sf = h3_encode_frame(H3_FRAME_SETTINGS, Bytes.empty()) else panic("sf")
  var set_on_req = ok_wire.copy_range(0usize, ok_wire.len())
  (inout set_on_req).extend(sf)
  assert h3_parse_request(0u64, set_on_req).is_err()

  /* #548 #7: Duplicate :authority with empty 1st, whitespace in :method/:path/:authority, bad :scheme, forbidden trailers & response te */
  let dup_empty_auth = h3_encode_frame(H3_FRAME_HEADERS, qpack_encode_headers([
    Http3Header(name: ":method", value: "GET"),
    Http3Header(name: ":scheme", value: "https"),
    Http3Header(name: ":authority", value: ""),
    Http3Header(name: ":authority", value: "evil.example"),
    Http3Header(name: ":path", value: "/")
  ])) else panic("dea")
  assert h3_parse_request(0u64, dup_empty_auth).is_err()

  let bad_method_ws = h3_encode_request_bytes("GET /admin HTTP/1.1", "https", "example.com", "/", List.empty(), Bytes.empty()) else panic("bmw")
  assert h3_parse_request(0u64, bad_method_ws).is_err()
  let bad_path_ws = h3_encode_request_bytes("GET", "https", "example.com", "/a HTTP/1.1", List.empty(), Bytes.empty()) else panic("bpw")
  assert h3_parse_request(0u64, bad_path_ws).is_err()
  let bad_auth_ws = h3_encode_request_bytes("GET", "https", "a b", "/", List.empty(), Bytes.empty()) else panic("baw")
  assert h3_parse_request(0u64, bad_auth_ws).is_err()
  let bad_scheme = h3_encode_request_bytes("GET", "1https", "example.com", "/", List.empty(), Bytes.empty()) else panic("bsch")
  assert h3_parse_request(0u64, bad_scheme).is_err()

  for bad_tr_h in [
    Http3Header(name: "content-length", value: "999"),
    Http3Header(name: "host", value: "evil.example"),
    Http3Header(name: "te", value: "trailers")
  ] {
    var tl: List[Http3Header] = List.empty()
    (inout tl).push(bad_tr_h)
    let tf = h3_encode_frame(H3_FRAME_HEADERS, qpack_encode_headers(tl)) else panic("btf")
    var rq_t = ok_wire.copy_range(0usize, ok_wire.len())
    (inout rq_t).extend(tf)
    assert h3_parse_request(0u64, rq_t).is_err()
  }

  /* Response :status strict 3-digit 100..599 + forbidden response te & response trailer content-length */
  let ok_resp_w = h3_encode_response_bytes(200, List.empty(), b"ok") else panic("r200")
  let ok_resp = h3_parse_response(ok_resp_w) else panic("pr200")
  assert ok_resp.status == 200
  var resp_te_l: List[Http3Header] = List.empty()
  (inout resp_te_l).push(Http3Header(name: "te", value: "trailers"))
  let resp_te_w = h3_encode_response_bytes(200, resp_te_l, Bytes.empty()) else panic("rte")
  assert h3_parse_response(resp_te_w).is_err()
  var rtr_cl: List[Http3Header] = List.empty()
  (inout rtr_cl).push(Http3Header(name: "content-length", value: "999"))
  var resp_bad_tr = ok_resp_w.copy_range(0usize, ok_resp_w.len())
  (inout resp_bad_tr).extend(h3_encode_frame(H3_FRAME_HEADERS, qpack_encode_headers(rtr_cl)) else panic("rtrf"))
  assert h3_parse_response(resp_bad_tr).is_err()
  for bad_st in [99, 600, 1000, 0] {
    let bw = h3_encode_response_bytes(bad_st, List.empty(), Bytes.empty()) else panic("br")
    assert h3_parse_response(bw).is_err()
  }
  println("H4_HTTP3_RFC9114_OK")

  /* === M1: AES-256-GCM normal sanity === */
  let k32 = random_bytes(32usize) else panic("k32")
  let n12 = random_bytes(12usize) else panic("n12")
  let gct = aes256_gcm_encrypt(k32, n12, b"aad", b"plaintext-m1")
  let gpt = aes256_gcm_decrypt(k32, n12, b"aad", gct) else panic("gpt")
  assert ct_eq(gpt, b"plaintext-m1")
  println("M1_AESGCM_OK")

  /* === M3: QuicServerInitial sparse CRYPTO gap DoS & 0-RTT validation === */
  let odcid = b"odcid123"
  let scid = b"scid5678"
  var ikeys = derive_initial_secrets(odcid)
  var p0_pl = Bytes.empty()
  encode_frame(inout p0_pl, QuicFrame.crypto(0u64, b"\\x01\\x00\\x01\\x00abcd")) else panic("enc0")
  while p0_pl.len() < 1160usize { (inout p0_pl).push(0u8) }
  let pkt0 = protect_long_packet(QUIC_PKT_INITIAL, QUIC_V1_VERSION, odcid, scid, Bytes.empty(), 0u64, p0_pl, ikeys.client_keys) else panic("pkt0")
  var qsi = QuicServerInitial.start(pkt0) else panic("qsi start")
  /* Bogus 0-RTT packet (wrong version / truncated) silently dropped without buffering or failing */
  var bogus_0rtt = Bytes.empty()
  (inout bogus_0rtt).push(0xd0u8); (inout bogus_0rtt).push(0u8); (inout bogus_0rtt).push(0u8); (inout bogus_0rtt).push(0u8)
  (inout bogus_0rtt).push(2u8); (inout bogus_0rtt).push(0u8); (inout bogus_0rtt).push(0u8)
  assert (inout qsi).receive(bogus_0rtt).is_ok()
  /* Sparse 1-byte CRYPTO frame at offset 30000 (> 16384 gap cap on Initial) MUST be rejected! */
  var p1_pl = Bytes.empty()
  encode_frame(inout p1_pl, QuicFrame.crypto(30000u64, b"X")) else panic("enc1")
  while p1_pl.len() < 1160usize { (inout p1_pl).push(0u8) }
  let pkt1 = protect_long_packet(QUIC_PKT_INITIAL, QUIC_V1_VERSION, odcid, scid, Bytes.empty(), 1u64, p1_pl, ikeys.client_keys) else panic("pkt1")
  assert (inout qsi).receive(pkt1).is_err()
  (inout ikeys).zeroize_all()
  println("M3_QUIC_DOS_OK")

  /* === M4: parse_client_hello SNI/dup key_share & X.509 version/trailing-tag strict checks === */
  /* Bad SNI with wildcard '*' */
  var e_sni = Bytes.empty()
  push16(inout e_sni, 0x0000u32); push16(inout e_sni, 10u32); push16(inout e_sni, 8u32)
  (inout e_sni).push(0u8); push16(inout e_sni, 5u32); (inout e_sni).extend("*.bad".as_bytes())
  push16(inout e_sni, 0x002bu32); push16(inout e_sni, 3u32); (inout e_sni).push(2u8); push16(inout e_sni, 0x0304u32)
  assert QuicTlsServer.start(scfg, build_ch_with_exts(e_sni), stp).is_err()

  /* Duplicate X25519 key_share -> MUST fail */
  var e_dup = Bytes.empty()
  push16(inout e_dup, 0x002bu32); push16(inout e_dup, 3u32); (inout e_dup).push(2u8); push16(inout e_dup, 0x0304u32)
  var ks_dup = Bytes.empty()
  push16(inout ks_dup, TLS_GROUP_X25519); push16(inout ks_dup, 32u32); (inout ks_dup).extend(random_bytes(32usize) else panic("r"))
  push16(inout ks_dup, TLS_GROUP_X25519); push16(inout ks_dup, 32u32); (inout ks_dup).extend(random_bytes(32usize) else panic("r"))
  push16(inout e_dup, 0x0033u32); push16(inout e_dup, to_u32(ks_dup.len() + 2usize)); push16(inout e_dup, to_u32(ks_dup.len()))
  (inout e_dup).extend(ks_dup)
  assert QuicTlsServer.start(scfg, build_ch_with_exts(e_dup), stp).is_err()

  /* Wrong X25519 key_share length (31 instead of 32) -> MUST fail */
  var e_len = Bytes.empty()
  push16(inout e_len, 0x002bu32); push16(inout e_len, 3u32); (inout e_len).push(2u8); push16(inout e_len, 0x0304u32)
  var ks_bad = Bytes.empty()
  push16(inout ks_bad, TLS_GROUP_X25519); push16(inout ks_bad, 31u32); (inout ks_bad).extend(random_bytes(31usize) else panic("r"))
  push16(inout e_len, 0x0033u32); push16(inout e_len, to_u32(ks_bad.len() + 2usize)); push16(inout e_len, to_u32(ks_bad.len()))
  (inout e_len).extend(ks_bad)
  assert QuicTlsServer.start(scfg, build_ch_with_exts(e_len), stp).is_err()

  /* X.509 explicit v1 ([0] INTEGER 0) MUST fail! Take cert_der and flip version byte 0x02 -> 0x00 in TBS [0] */
  assert x509_parse(cert_der).is_some()
  var bad_v1 = cert_der.copy_range(0usize, cert_der.len())
  /* Locate A0 03 02 01 02 near start of cert_der */
  var found_v3 = false
  var vi: USize = 0usize
  while vi + 5usize <= 32usize && vi + 5usize <= bad_v1.len() {
    if bad_v1[vi] == 0xa0u8 && bad_v1[vi + 1usize] == 3u8 && bad_v1[vi + 2usize] == 2u8 && bad_v1[vi + 3usize] == 1u8 && bad_v1[vi + 4usize] == 2u8 {
      bad_v1[vi + 4usize] = 0u8 /* explicit v1 -> forbidden by DER! */
      found_v3 = true
      break
    }
    vi += 1usize
  }
  assert found_v3
  assert x509_parse(bad_v1).is_none()
  println("M4_PARSE_CH_AND_X509_OK")
}
'''
    p_sec = td / "sec_reg.swt"
    exe_sec = td / "sec_reg"
    p_sec.write_text(sec_src)
    build_sweat(compiler, p_sec, exe_sec)
    verify_zero_libc_pie(exe_sec, "sec_reg")
    r = run_cmd([exe_sec])
    out = r.stdout.decode()
    check(r.returncode == 0
          and "H3_QUIC_0RTT_OK" in out
          and "H4_HTTP3_RFC9114_OK" in out
          and "M1_AESGCM_OK" in out
          and "M3_QUIC_DOS_OK" in out
          and "M4_PARSE_CH_AND_X509_OK" in out,
          "H3 (QUIC 0-RTT anti-replay/age/SNI/48B PSK/RequirePqc) + H4 (HTTP/3 RFC 9114) + M1 + M3 + M4 (0 leaks)",
          f"rc={r.returncode} out={out} err={r.stderr.decode()}")


# =============================================================================
# Section 6: Adversarial HRR, Key-Share Stripping, Oversized Cookie & QUIC EE (#548 #1-#4)
# =============================================================================
def test_hrr_and_keyshare_adversarial(compiler: Path, td: Path) -> None:
    print("\n=== 6. Adversarial HRR / Key-Share Stripping / Oversized Cookie / QUIC EE (#548 #1-#4) ===")
    import struct, threading

    HRR_RND = bytes.fromhex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")

    def recv_exact(conn, n):
        buf = bytearray()
        while len(buf) < n:
            chunk = conn.recv(n - len(buf))
            if not chunk:
                return bytes(buf)
            buf.extend(chunk)
        return bytes(buf)

    def read_ch(conn):
        # Reassemble one ClientHello handshake message across 1+ TLS plaintext records
        hs = bytearray()
        while True:
            hdr = recv_exact(conn, 5)
            if len(hdr) < 5:
                return bytes(hs)
            rlen = struct.unpack("!H", hdr[3:5])[0]
            body = recv_exact(conn, rlen)
            if hdr[0] == 20:
                continue  # skip middlebox CCS
            hs.extend(body)
            if len(hs) >= 4:
                mlen = (hs[1] << 16) | (hs[2] << 8) | hs[3]
                if len(hs) >= 4 + mlen:
                    return bytes(hs[:4 + mlen])

    def parse_ch_sid_and_shares(ch):
        sid_len = ch[38]
        sid = ch[39:39 + sid_len]
        off = 39 + sid_len
        cs_len = struct.unpack("!H", ch[off:off + 2])[0]
        off += 2 + cs_len
        comp_len = ch[off]
        off += 1 + comp_len
        ext_len = struct.unpack("!H", ch[off:off + 2])[0]
        off += 2
        end = off + ext_len
        shares = {}
        while off + 4 <= end:
            et, el = struct.unpack("!HH", ch[off:off + 4])
            off += 4
            if et == 0x0033 and el >= 2:
                kp = off + 2
                ke = off + el
                while kp + 4 <= ke:
                    g, kl = struct.unpack("!HH", ch[kp:kp + 4])
                    kp += 4
                    shares[g] = ch[kp:kp + kl]
                    kp += kl
            off += el
        return sid, shares

    def make_sh_rec(rnd, sid, cipher, exts_bytes):
        body = b"\x03\x03" + rnd + bytes([len(sid)]) + sid + struct.pack("!H", cipher) + b"\x00" + struct.pack("!H", len(exts_bytes)) + exts_bytes
        hs = b"\x02" + struct.pack("!I", len(body))[1:] + body
        out = bytearray()
        for i in range(0, len(hs), 16384):
            chunk = hs[i:i + 16384]
            out.extend(b"\x16\x03\x03" + struct.pack("!H", len(chunk)) + chunk)
        return bytes(out)

    # Start a Python mock TLS server handling 4 distinct adversarial modes on 4 ports:
    # 0: No-op HRR requesting already-sent 0x11ec without cookie (#548 #1)
    # 1: Unsent 0x0202 in SH1 directly (stripping X25519 from 0x11ef without HRR, #548 #2)
    # 2: HRR requesting 0x0202 -> capture CH1 0x11ef ek & CH2 0x0202 ek to verify fresh keypair (#548 #2)
    # 3: HRR with 64000-byte cookie (#548 #3)
    captured = {"fresh_keys": []}
    mock_ports = free_ports(4)
    stop_ev = threading.Event()
    srv_socks = []
    threads = []

    def serve_mode(sock, mode):
        sock.settimeout(0.2)
        while not stop_ev.is_set():
            try:
                conn, _ = sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                conn.settimeout(2.0)
                ch1 = read_ch(conn)
                if len(ch1) < 44:
                    continue
                sid, shares1 = parse_ch_sid_and_shares(ch1)
                if mode == 0:
                    exts = struct.pack("!HHH", 0x002b, 2, 0x0304) + struct.pack("!HHH", 0x0033, 2, 0x11ec)
                    conn.sendall(make_sh_rec(HRR_RND, sid, 0x1302, exts))
                elif mode == 1:
                    # Craft valid-length 1568B ML-KEM-1024 ciphertext (all zeros) in SH1 with group=0x0202!
                    fake_ct = b"\x00" * 1568
                    exts = struct.pack("!HHH", 0x002b, 2, 0x0304) + struct.pack("!HHHH", 0x0033, 4 + 1568, 0x0202, 1568) + fake_ct
                    conn.sendall(make_sh_rec(b"\x42" * 32, sid, 0x1302, exts))
                elif mode == 2:
                    exts = struct.pack("!HHH", 0x002b, 2, 0x0304) + struct.pack("!HHH", 0x0033, 2, 0x0202)
                    conn.sendall(make_sh_rec(HRR_RND, sid, 0x1302, exts))
                    ch2 = read_ch(conn)
                    if len(ch2) >= 44:
                        _, shares2 = parse_ch_sid_and_shares(ch2)
                        ek1 = shares1.get(0x11ef, b"")[:1568]
                        ek2 = shares2.get(0x0202, b"")
                        captured["fresh_keys"].append((len(ek1), len(ek2), ek1 != ek2))
                elif mode == 3:
                    ck = b"C" * 64000
                    exts = struct.pack("!HHH", 0x002b, 2, 0x0304) + struct.pack("!HHH", 0x002c, 2 + len(ck), len(ck)) + ck
                    conn.sendall(make_sh_rec(HRR_RND, sid, 0x1302, exts))
                time.sleep(0.05)
            except Exception:
                pass
            finally:
                try:
                    conn.close()
                except Exception:
                    pass

    for idx, pt in enumerate(mock_ports):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("127.0.0.1", pt))
        s.listen(8)
        srv_socks.append(s)
        t = threading.Thread(target=serve_mode, args=(s, idx), daemon=True)
        t.start()
        threads.append(t)

    try:
        # 6a. Sync std.tls + memory-BIO + QuicTlsClient adversarial tests (#1, #2, #3, #4)
        adv_sync_src = f'''module main
use std.io (println)
use std.pqc (hmac_sha384, hkdf_sha384_expand, hkdf_sha384_extract, random_bytes, sha384_bytes)
use std.rt (to_u8, to_u32, to_usize)
use std.tls (
  QuicTicketKey, QuicTlsClient, QuicTlsServer,
  TlsConfig, TlsMemoryClientConfig, TlsServerConfig, TlsStream,
  TLS_AES_256_GCM_SHA384, TLS_GROUP_X25519MLKEM768, TLS_GROUP_X25519MLKEM1024, TLS_GROUP_MLKEM1024,
  quic_parse_new_session_ticket_for_cipher,
  tls_mem_close_session, tls_mem_drain_ciphertext, tls_mem_feed_ciphertext,
  tls_mem_handshake_step, tls_mem_open_client, with_native_tls
)

fn push16(inout b: Bytes, v: U32) -> Unit {{
  (inout b).push(to_u8((v >> 8u32) & 255u32))
  (inout b).push(to_u8(v & 255u32))
}}
fn push24(inout b: Bytes, v: USize) -> Unit {{
  (inout b).push(to_u8((v >> 16usize) & 255usize))
  (inout b).push(to_u8((v >> 8usize) & 255usize))
  (inout b).push(to_u8(v & 255usize))
}}
fn make_hrr_msg(ref sid: Bytes, grp: U32) -> Bytes {{
  let rnd: [U8; 32] = [
    0xcfu8, 0x21u8, 0xadu8, 0x74u8, 0xe5u8, 0x9au8, 0x61u8, 0x11u8,
    0xbeu8, 0x1du8, 0x8cu8, 0x02u8, 0x1eu8, 0x65u8, 0xb8u8, 0x91u8,
    0xc2u8, 0xa2u8, 0x11u8, 0x16u8, 0x7au8, 0xbbu8, 0x8cu8, 0x5eu8,
    0x07u8, 0x9eu8, 0x09u8, 0xe2u8, 0xc8u8, 0xa8u8, 0x33u8, 0x9cu8
  ]
  var exts = Bytes.empty()
  push16(inout exts, 0x002bu32); push16(inout exts, 2u32); push16(inout exts, 0x0304u32)
  push16(inout exts, 0x0033u32); push16(inout exts, 2u32); push16(inout exts, grp)
  var body = Bytes.empty()
  (inout body).push(3u8); (inout body).push(3u8)
  var i: USize = 0usize
  while i < 32usize {{ (inout body).push(rnd[i]); i += 1usize }}
  (inout body).push(to_u8(sid.len()))
  (inout body).extend(sid)
  push16(inout body, TLS_AES_256_GCM_SHA384)
  (inout body).push(0u8)
  push16(inout body, to_u32(exts.len()))
  (inout body).extend(exts)
  var msg = Bytes.empty()
  (inout msg).push(2u8)
  push24(inout msg, body.len())
  (inout msg).extend(body)
  msg
}}

fn hkdf384_label(ref sec: Bytes, label: String, ref ctx: Bytes, out_len: USize) -> Bytes {{
  var info = Bytes.empty()
  push16(inout info, to_u32(out_len))
  let fl = "tls13 " + label
  (inout info).push(to_u8(fl.len()))
  (inout info).extend(fl.as_bytes())
  (inout info).push(to_u8(ctx.len()))
  (inout info).extend(ctx)
  hkdf_sha384_expand(sec, info, out_len)
}}

pub fn main() io -> Unit {{
  var cfg = TlsConfig.insecure("localhost").require_pqc()
  cfg.enable_hybrid_mlkem768 = true
  cfg.enable_hybrid_mlkem1024 = true
  cfg.enable_mlkem1024 = true

  /* #1 Sync: no-op HRR requesting already-sent 0x11ec MUST fail with already-sent error */
  match TlsStream.connect_ipv4(127u8, 0u8, 0u8, 1u8, {mock_ports[0]}u32, cfg) {{
    .ok(s_in) {{ var s = s_in; (inout s).close(); panic("sync accepted noop HRR") }}
    .err(e) {{ assert e.message.contains("already sent") }}
  }}
  /* #2 Sync: SH1 returning unsent 0x0202 without HRR MUST fail BEFORE decapsulation */
  match TlsStream.connect_ipv4(127u8, 0u8, 0u8, 1u8, {mock_ports[1]}u32, cfg) {{
    .ok(s_in) {{ var s = s_in; (inout s).close(); panic("sync accepted unsent 0x0202") }}
    .err(e) {{ assert e.message.contains("not sent in ClientHello") }}
  }}
  /* #2 Sync fresh keygen on HRR 0x0202 (server closes after capturing CH2) */
  let _ = TlsStream.connect_ipv4(127u8, 0u8, 0u8, 1u8, {mock_ports[2]}u32, cfg)
  /* #3 Sync: 64000-byte HRR cookie rejected cleanly */
  match TlsStream.connect_ipv4(127u8, 0u8, 0u8, 1u8, {mock_ports[3]}u32, cfg) {{
    .ok(s_in) {{ var s = s_in; (inout s).close(); panic("sync accepted 64k cookie") }}
    .err(e) {{ assert e.message.contains("too long") }}
  }}
  println("ADV_SYNC_1_2_3_OK")

  /* #1 Memory-BIO: no-op HRR requesting 0x11ec rejected */
  let ch_h = with_native_tls(fn() {{ tls_mem_open_client(TlsMemoryClientConfig.from_config(cfg)) }}) else panic("mem open")
  let _ = tls_mem_handshake_step(ch_h)
  let ch_wire = tls_mem_drain_ciphertext(ch_h, 65536usize) else panic("drain")
  let sid = ch_wire.copy_range(44usize, to_usize(ch_wire[43]))
  let hrr_noop = make_hrr_msg(sid, TLS_GROUP_X25519MLKEM768)
  var rec = Bytes.empty()
  (inout rec).push(22u8); (inout rec).push(3u8); (inout rec).push(3u8); push16(inout rec, to_u32(hrr_noop.len()))
  (inout rec).extend(hrr_noop)
  let _ = tls_mem_feed_ciphertext(ch_h, rec)
  let st = tls_mem_handshake_step(ch_h)
  tls_mem_close_session(ch_h)
  assert st.is_err()
  println("ADV_MEM_1_OK")

  /* #1 & #4 QuicTlsClient: no-op HRR 0x11ec rejected; AND after valid HRR 0x11ef, EE with early_data (0x002a) rejected! */
  var tk = QuicTicketKey.generate() else panic("tk")
  var scfg = TlsServerConfig.self_signed_ed25519("api.example") else panic("scfg")
  scfg = scfg.with_alpn("h3")
  scfg.require_pqc = true
  let cert_der = scfg.leaf_cert_der()
  let res384 = random_bytes(48usize) else panic("res")
  let stp = b"\\x02\\x01\\x02"
  let ctp = b"\\x01\\x01\\x01"
  let nst = tk.mint_new_session_ticket_for_cipher(TLS_AES_256_GCM_SHA384, res384, "h3", "api.example", 600u32, 16384u32) else panic("nst")
  let t384 = quic_parse_new_session_ticket_for_cipher(TLS_AES_256_GCM_SHA384, nst, res384, "h3", "api.example", stp) else panic("t384")
  var qcfg = TlsConfig.with_ca_der("api.example", cert_der).require_pqc()
  qcfg.enable_mlkem1024 = true
  (inout qcfg.alpn_protocols).push("h3")

  /* #1 QUIC no-op HRR for 0x11ec MUST fail */
  var qc1 = QuicTlsClient.start_0rtt(qcfg, ctp, t384) else panic("qc1")
  assert (inout qc1).handle_hello_retry_request(make_hrr_msg(Bytes.empty(), TLS_GROUP_X25519MLKEM768)).is_err()

  /* #4 QUIC HRR for 0x11ef -> PSK SH2 -> EE with early_data (0x002a) MUST fail in finish()! */
  var qc4 = QuicTlsClient.start_0rtt(qcfg, ctp, t384) else panic("qc4")
  let ch1_q = qc4.client_hello()
  let hrr_11ef = make_hrr_msg(Bytes.empty(), TLS_GROUP_X25519MLKEM1024)
  let ch2_q = (inout qc4).handle_hello_retry_request(hrr_11ef) else panic("qc4 hrr")
  /* Build synthetic ServerHello2 + EncryptedExtensions(with early_data 0x002a) + Finished */
  /* Extract CH2 0x11ef key_share to encapsulate properly */
  let sid_l2 = to_usize(ch2_q[38])
  var p2 = 39usize + sid_l2
  let cs_l2 = (to_usize(ch2_q[p2]) << 8usize) | to_usize(ch2_q[p2 + 1usize])
  p2 += 2usize + cs_l2
  p2 += 1usize + to_usize(ch2_q[p2])
  let ext_l2 = (to_usize(ch2_q[p2]) << 8usize) | to_usize(ch2_q[p2 + 1usize])
  p2 += 2usize
  let end2 = p2 + ext_l2
  var hyb1024 = Bytes.empty()
  while p2 + 4usize <= end2 {{
    let et = (to_u32(ch2_q[p2]) << 8u32) | to_u32(ch2_q[p2 + 1usize])
    let el = (to_usize(ch2_q[p2 + 2usize]) << 8usize) | to_usize(ch2_q[p2 + 3usize])
    p2 += 4usize
    if et == 0x0033u32 && el >= 6usize {{
      hyb1024 = ch2_q.copy_range(p2 + 6usize, 1600usize)
    }}
    p2 += el
  }}
  assert hyb1024.len() == 1600usize
  let enc10 = std.pqc.mlkem1024_encaps(hyb1024.copy_range(0usize, 1568usize)) else panic("enc10")
  let sx_sk = random_bytes(32usize) else panic("sxsk")
  let sx_pk = std.pqc.x25519_public_key(sx_sk)
  let sx_ss = std.pqc.x25519_shared_secret_checked(sx_sk, hyb1024.copy_range(1568usize, 32usize)) else panic("sxss")
  var srv_share = Bytes.with_capacity(1600usize)
  (inout srv_share).extend(enc10.ct); (inout srv_share).extend(sx_pk)
  var sh_exts = Bytes.empty()
  push16(inout sh_exts, 0x002bu32); push16(inout sh_exts, 2u32); push16(inout sh_exts, 0x0304u32)
  push16(inout sh_exts, 0x0033u32); push16(inout sh_exts, 1604u32); push16(inout sh_exts, TLS_GROUP_X25519MLKEM1024); push16(inout sh_exts, 1600u32); (inout sh_exts).extend(srv_share)
  push16(inout sh_exts, 0x0029u32); push16(inout sh_exts, 2u32); push16(inout sh_exts, 0u32)
  var sh_body = Bytes.empty()
  (inout sh_body).push(3u8); (inout sh_body).push(3u8)
  (inout sh_body).extend(random_bytes(32usize) else panic("srnd"))
  (inout sh_body).push(0u8)
  push16(inout sh_body, TLS_AES_256_GCM_SHA384)
  (inout sh_body).push(0u8)
  push16(inout sh_body, to_u32(sh_exts.len()))
  (inout sh_body).extend(sh_exts)
  var sh2 = Bytes.empty()
  (inout sh2).push(2u8); push24(inout sh2, sh_body.len()); (inout sh2).extend(sh_body)
  let (_, s_hs_tr) = (inout qc4).server_hello(sh2) else panic("qc4 sh2")
  /* Build EE with ALPN="h3", QUIC TP, AND forbidden early_data (0x002a) + valid Server Finished */
  var ee_exts = Bytes.empty()
  push16(inout ee_exts, 0x0010u32); push16(inout ee_exts, 5u32); push16(inout ee_exts, 3u32); (inout ee_exts).push(2u8); (inout ee_exts).extend("h3".as_bytes())
  push16(inout ee_exts, 57u32); push16(inout ee_exts, to_u32(stp.len())); (inout ee_exts).extend(stp)
  push16(inout ee_exts, 0x002au32); push16(inout ee_exts, 0u32)
  var ee_msg = Bytes.empty()
  (inout ee_msg).push(8u8); push24(inout ee_msg, ee_exts.len() + 2usize); push16(inout ee_msg, to_u32(ee_exts.len())); (inout ee_msg).extend(ee_exts)
  /* Reconstruct transcript = message_hash(ch1_q) || hrr_11ef || ch2_q || sh2 || ee_msg */
  let ch1_h = sha384_bytes(ch1_q)
  var tr = Bytes.empty()
  (inout tr).push(254u8); push24(inout tr, 48usize); (inout tr).extend(ch1_h)
  (inout tr).extend(hrr_11ef); (inout tr).extend(ch2_q); (inout tr).extend(sh2); (inout tr).extend(ee_msg)
  let sf_key = hkdf384_label(s_hs_tr, "finished", Bytes.empty(), 48usize)
  let sf_mac = hmac_sha384(sf_key, sha384_bytes(tr))
  var sf_msg = Bytes.empty()
  (inout sf_msg).push(20u8); push24(inout sf_msg, 48usize); (inout sf_msg).extend(sf_mac)
  var flight = ee_msg
  (inout flight).extend(sf_msg)
  match (inout qc4).finish(flight) {{
    .ok(_) {{ panic("QUIC accepted early_data in EE after HRR!") }}
    .err(e) {{ assert e.message.contains("early_data") && e.message.contains("HelloRetryRequest") }}
  }}
  println("ADV_QUIC_1_4_OK")
}}
'''
        p_as = td / "adv_sync.swt"
        exe_as = td / "adv_sync"
        p_as.write_text(adv_sync_src)
        build_sweat(compiler, p_as, exe_as)
        r_as = run_cmd([exe_as])
        out_as = r_as.stdout.decode()
        check(r_as.returncode == 0
              and "ADV_SYNC_1_2_3_OK" in out_as
              and "ADV_MEM_1_OK" in out_as
              and "ADV_QUIC_1_4_OK" in out_as,
              "#548 #1-#4 (sync/mem/QUIC): noop HRR, unsent 0x0202 SH1, 64k cookie, QUIC EE early_data after HRR rejected (0 leaks)",
              f"rc={r_as.returncode} out={out_as} err={r_as.stderr.decode()}")

        # 6b. net-async adversarial tests (#1, #2, #3)
        adv_na_src = f'''module adv_na.main
use fibers (Fiber, Runtime)
use net_async.tls (FiberTlsStream)
use std.io (println)
use std.tls (TlsConfig)

pub fn main() io -> Unit {{
  let rt = Runtime.with_workers(2usize) else panic("rt")
  let _ = rt.block_on(fn(f: Fiber) async io -> Int {{
    var cfg = TlsConfig.insecure("localhost").require_pqc()
    cfg.enable_hybrid_mlkem768 = true
    cfg.enable_hybrid_mlkem1024 = true
    cfg.enable_mlkem1024 = true

    /* #1 net-async: no-op HRR requesting already-sent 0x11ec MUST fail */
    match FiberTlsStream.connect_ipv4(ref f, 127u8, 0u8, 0u8, 1u8, {mock_ports[0]}u32, cfg) {{
      .ok(s_in) {{ var s = s_in; (inout s).close(ref f); panic("na accepted noop HRR") }}
      .err(e) {{ assert e.message.contains("already sent") }}
    }}
    /* #2 net-async: SH1 returning unsent 0x0202 without HRR MUST fail BEFORE decapsulation */
    match FiberTlsStream.connect_ipv4(ref f, 127u8, 0u8, 0u8, 1u8, {mock_ports[1]}u32, cfg) {{
      .ok(s_in) {{ var s = s_in; (inout s).close(ref f); panic("na accepted unsent 0x0202") }}
      .err(e) {{ assert e.message.contains("not sent in ClientHello") }}
    }}
    /* #2 net-async: fresh ML-KEM-1024 keypair on HRR 0x0202 */
    let _ = FiberTlsStream.connect_ipv4(ref f, 127u8, 0u8, 0u8, 1u8, {mock_ports[2]}u32, cfg)
    /* #3 net-async: 64000-byte HRR cookie rejected cleanly (NO 16-bit exts.len() wrap!) */
    match FiberTlsStream.connect_ipv4(ref f, 127u8, 0u8, 0u8, 1u8, {mock_ports[3]}u32, cfg) {{
      .ok(s_in) {{ var s = s_in; (inout s).close(ref f); panic("na accepted 64k cookie") }}
      .err(e) {{ assert e.message.contains("too long") }}
    }}
    println("ADV_NET_ASYNC_1_2_3_OK")
    0
  }}) else panic("rt")
}}
'''
        pkg_ana = make_net_async_pkg(td, "adv_na", adv_na_src)
        exe_ana = td / "adv_na_bin"
        build_sweat(compiler, pkg_ana, exe_ana, forbid_unsafe=False)
        r_ana = run_cmd([exe_ana])
        out_ana = r_ana.stdout.decode()
        check(r_ana.returncode == 0 and "ADV_NET_ASYNC_1_2_3_OK" in out_ana,
              "#548 #1-#3 (net-async): noop HRR, unsent 0x0202 SH1, 64k HRR cookie rejected cleanly (0 leaks)",
              f"rc={r_ana.returncode} out={out_ana} err={r_ana.stderr.decode()}")

        # Verify BOTH sync and net-async generated a FRESH ML-KEM-1024 ek on HRR (0x11ef -> 0x0202)!
        fk = captured["fresh_keys"]
        check(len(fk) == 2 and all(a == 1568 and b == 1568 and diff for a, b, diff in fk),
              f"#548 #2: sync + net-async generate fresh ML-KEM-1024 keypair on HRR 0x11ef->0x0202 (no cross-scheme reuse): {fk}",
              str(fk))
    finally:
        stop_ev.set()
        for s in srv_socks:
            try:
                s.close()
            except Exception:
                pass
        for t in threads:
            t.join(timeout=2)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", default=str(ROOT / "build/sweat-stage2"))
    ap.add_argument("--live-internet", action="store_true",
                    help="Run live public-internet PQC HTTPS checks (cloudflare.com & google.com); also enabled via SWEAT_LIVE_INTERNET=1")
    ap.add_argument("--skip-live-internet", action="store_true",
                    help="Force-skip live public-internet checks (default in offline CI)")
    args = ap.parse_args()
    compiler = Path(args.compiler)
    run_live = (args.live_internet or os.environ.get("SWEAT_LIVE_INTERNET") == "1") and not args.skip_live_internet
    with tempfile.TemporaryDirectory(prefix="sweat_r2_pqc_") as td_s:
        td = Path(td_s)
        test_mlkem768_kats_and_openssl(compiler, td)
        test_local_tls_hrr_interop(compiler, td)
        if run_live:
            test_live_internet_pqc(compiler, td)
        else:
            print("\n=== 4. Live Public-Internet Zero-C HTTPS [SKIPPED: pass --live-internet or SWEAT_LIVE_INTERNET=1] ===")
        test_security_regressions(compiler, td)
        test_hrr_and_keyshare_adversarial(compiler, td)
    print(f"\nR2_PQC_MLKEM768_SECURITY SUMMARY: {PASSED} passed, {FAILED} failed")
    return 0 if FAILED == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
