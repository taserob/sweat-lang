#!/usr/bin/env python3
"""Comprehensive end-to-end test suite for pure zero-libc Sweat cryptography,
UDP DNS, std.url, TLS 1.3 (classical & post-quantum CNSA 2.0), and HTTPS.

Cross-verifies:
  1. SHA-384, SHA-256, HMAC, HKDF, AES-128-GCM
  2. RFC 8032 Ed25519 (official vectors + bidirectional OpenSSL 3.6.5 + malleability)
  3. FIPS 204 ML-DSA-87 (bidirectional OpenSSL 3.6.5 + deterministic/hedged/context + tamper)
  4. std.url + std.dns (mock UDP RFC 1035 server, /etc/hosts, /etc/resolv.conf, timeout)
  5. std.tls + std.http https:// against live openssl s_server -tls1_3
     (Ed25519 CA, ML-DSA-87 + MLKEM1024 PQ TLS 1.3, AES-256-GCM-SHA384 & AES-128-GCM-SHA256,
      IPv4 SAN, wrong-CA/hostname rejection, insecure mode, HTTP/1.1 GET/POST/chunked/>32KiB)
  6. Static PIE zero-libc (no PT_INTERP), 0 heap leaks, and 840-byte hello --strip.
"""

import argparse
import hashlib
import hmac
import os
import json
from pathlib import Path
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time

from elf_checks import assert_zero_libc_pie

PASS = 0
FAIL = 0


def check(cond, name, detail=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  [PASS] {name}")
    else:
        FAIL += 1
        print(f"  [FAIL] {name}")
        if detail:
            print(f"         {detail}")


def run_cmd(cmd, **kwargs):
    return subprocess.run(cmd, capture_output=True, text=True, **kwargs)


def compile_and_run(sweat_bin, td, name, source, timeout=20):
    src_path = os.path.join(td, f"{name}.swt")
    bin_path = os.path.join(td, f"{name}.bin")
    with open(src_path, "w") as f:
        f.write(source)
    b = run_cmd([sweat_bin, "build", src_path, "-o", bin_path, "--human"])
    if b.returncode != 0:
        return False, "", f"build failed: {b.stdout}\n{b.stderr}"
    ok_pie, pie_err = assert_zero_libc_pie(bin_path)
    if not ok_pie:
        return False, "", pie_err
    r = run_cmd([bin_path], timeout=timeout)
    if r.returncode != 0:
        return False, r.stdout, f"run rc={r.returncode}: {r.stdout}\n{r.stderr}"
    return True, r.stdout, ""


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def make_ca_and_leaf(td, alg, prefix, cn="localhost", san="DNS:localhost,IP:127.0.0.1"):
    ca_key = os.path.join(td, f"{prefix}_ca.key")
    ca_cert = os.path.join(td, f"{prefix}_ca.pem")
    srv_key = os.path.join(td, f"{prefix}_srv.key")
    srv_csr = os.path.join(td, f"{prefix}_srv.csr")
    srv_cert = os.path.join(td, f"{prefix}_srv.pem")
    ext_f = os.path.join(td, f"{prefix}_ext.cnf")
    with open(ext_f, "w") as f:
        f.write(f"subjectAltName={san}\nbasicConstraints=CA:FALSE\n")
    subprocess.run(["openssl", "genpkey", "-algorithm", alg, "-out", ca_key], check=True, capture_output=True)
    subprocess.run(
        ["openssl", "req", "-new", "-x509", "-key", ca_key, "-out", ca_cert, "-days", "1", "-subj", f"/CN={prefix}-CA"],
        check=True, capture_output=True
    )
    subprocess.run(["openssl", "genpkey", "-algorithm", alg, "-out", srv_key], check=True, capture_output=True)
    subprocess.run(
        ["openssl", "req", "-new", "-key", srv_key, "-out", srv_csr, "-subj", f"/CN={cn}"],
        check=True, capture_output=True
    )
    subprocess.run(
        ["openssl", "x509", "-req", "-in", srv_csr, "-CA", ca_cert, "-CAkey", ca_key, "-CAcreateserial",
         "-out", srv_cert, "-days", "1", "-extfile", ext_f],
        check=True, capture_output=True
    )
    return ca_cert, srv_key, srv_cert


def wait_port(port, timeout=3.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        s = socket.socket()
        try:
            s.connect(("127.0.0.1", port))
            s.close()
            return True
        except OSError:
            s.close()
            time.sleep(0.05)
    return False


def test_sha_hmac_aes128(sweat_bin, td):
    print("\n=== 1. Pure Zero-Libc SHA-384, SHA-256, HMAC, HKDF & AES-128-GCM ===")
    long_msg = "sweat-tls13-hash-block-" * 10
    key = b"secret-key-for-hmac-test"
    data = b"payload-for-hmac-verification"
    h384_empty = hashlib.sha384(b"").hexdigest()
    h384_long = hashlib.sha384(long_msg.encode()).hexdigest()
    h256_empty = hashlib.sha256(b"").hexdigest()
    h256_long = hashlib.sha256(long_msg.encode()).hexdigest()
    hm384 = hmac.new(key, data, hashlib.sha384).hexdigest()
    hm256 = hmac.new(key, data, hashlib.sha256).hexdigest()

    hkdf_checks = []
    for bits in (256, 384, 512):
        digest = getattr(hashlib, f"sha{bits}")
        width = bits // 8
        prk = hmac.digest(key, data, digest)
        previous = b""
        blocks = bytearray()
        for counter in range(1, 256):
            previous = hmac.digest(prk, previous + data + bytes([counter]), digest)
            blocks.extend(previous)
        hkdf_checks.append(f"  let prk{bits} = hkdf_sha{bits}_extract(k, d)")
        for length in (0, 1, width, width + 1, width * 255):
            checksum = hashlib.sha256(blocks[:length]).hexdigest()
            hkdf_checks.append(
                f'  assert bytes_to_hex(sha256_bytes(hkdf_sha{bits}_expand(prk{bits}, d, {length}usize))) == "{checksum}"')
        hkdf_checks.append(f"  assert hkdf_sha{bits}_expand(prk{bits}, d, {width * 255 + 1}usize).len() == 0usize")

    src = f'''module test_hash_aes
use std.io (println)
use std.rt (heap_live_count)
use std.pqc (
  sha384_hex, sha256_hex, sha256_bytes, hmac_sha384, hmac_sha256,
  hkdf_sha512_extract, hkdf_sha512_expand,
  hkdf_sha384_extract, hkdf_sha384_expand, hkdf_sha256_extract, hkdf_sha256_expand,
  aes128_gcm_encrypt, aes128_gcm_decrypt,
  bytes_from_hex, bytes_to_hex, constant_time_eq
)

fn run_tests() -> Unit {{
  assert sha384_hex("") == "{h384_empty}"
  assert sha384_hex("{long_msg}") == "{h384_long}"
  assert sha256_hex("") == "{h256_empty}"
  assert sha256_hex("{long_msg}") == "{h256_long}"
  let k = "{key.decode()}".as_bytes()
  let d = "{data.decode()}".as_bytes()
  assert bytes_to_hex(hmac_sha384(k, d)) == "{hm384}"
  assert bytes_to_hex(hmac_sha256(k, d)) == "{hm256}"
{chr(10).join(hkdf_checks)}
  let ak = bytes_from_hex("000102030405060708090a0b0c0d0e0f")
  let nonce = bytes_from_hex("00112233445566778899aabb")
  let aad = "tls-1.3-record-aad".as_bytes()
  let pt = "pure zero-libc AES-128-GCM plaintext message!".as_bytes()
  var ct = aes128_gcm_encrypt(ak, nonce, aad, pt)
  match aes128_gcm_decrypt(ak, nonce, aad, ct) {{
    .none {{ assert false }}
    .some(dec) {{ assert constant_time_eq(dec, pt) }}
  }}
  ct[5] = ct[5] ^ 0x80u8
  assert aes128_gcm_decrypt(ak, nonce, aad, ct).is_none()
}}

pub fn main() io -> Unit {{
  run_tests()
  assert heap_live_count() == 0u64
  println("SHA_AES128_OK")
}}
'''
    ok, out, err = compile_and_run(sweat_bin, td, "t_sha_aes", src)
    check(ok and "SHA_AES128_OK" in out, "SHA-384/SHA-256/HMAC/HKDF/AES-128-GCM (zero-libc PIE, 0 leaks)", err or out)


def test_ed25519(sweat_bin, td):
    print("\n=== 2. Pure Zero-Libc RFC 8032 Ed25519 (OpenSSL 3.6.5 Bidirectional Cross-Verification) ===")
    msg = b"RFC 8032 pure zero-libc Sweat Ed25519 cross-check!"
    msg_f = os.path.join(td, "ed_msg.bin")
    with open(msg_f, "wb") as f:
        f.write(msg)

    ed_priv = os.path.join(td, "ed_priv.pem")
    ed_pub = os.path.join(td, "ed_pub.pem")
    ed_pub_der = os.path.join(td, "ed_pub.der")
    ed_priv_der = os.path.join(td, "ed_priv.der")
    ed_sig_f = os.path.join(td, "ed_ossl.sig")
    subprocess.run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", ed_priv], check=True, capture_output=True)
    subprocess.run(["openssl", "pkey", "-in", ed_priv, "-pubout", "-out", ed_pub], check=True, capture_output=True)
    subprocess.run(["openssl", "pkey", "-in", ed_pub, "-pubin", "-outform", "DER", "-out", ed_pub_der], check=True, capture_output=True)
    subprocess.run(["openssl", "pkey", "-in", ed_priv, "-outform", "DER", "-out", ed_priv_der], check=True, capture_output=True)
    subprocess.run(["openssl", "pkeyutl", "-sign", "-inkey", ed_priv, "-rawin", "-in", msg_f, "-out", ed_sig_f], check=True, capture_output=True)

    ossl_seed = open(ed_priv_der, "rb").read()[-32:]
    ossl_pk = open(ed_pub_der, "rb").read()[-32:]
    ossl_sig = open(ed_sig_f, "rb").read()

    # RFC 8032 Section 7.1 Test Vectors 1, 2, 3
    tv1_sk = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
    tv1_pk = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
    tv1_sig = "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"

    tv2_sk = "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb"
    tv2_pk = "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"
    tv2_sig = "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"

    tv3_sk = "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7"
    tv3_pk = "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025"
    tv3_sig = "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"

    src = f'''module test_ed25519
use std.io (println)
use std.rt (heap_live_count)
use std.pqc (
  bytes_from_hex, bytes_to_hex, constant_time_eq,
  ed25519_public_key, ed25519_keypair_from_seed, ed25519_keygen, ed25519_sign, ed25519_verify
)

fn run_tests() io fails IoError -> Unit {{
  /* RFC 8032 §7.1 TV1 (empty) */
  let s1 = bytes_from_hex("{tv1_sk}")
  let pk1 = ed25519_public_key(s1)
  assert bytes_to_hex(pk1) == "{tv1_pk}"
  let empty: Bytes = Bytes.empty()
  let sig1 = ed25519_sign(s1, empty)
  assert bytes_to_hex(sig1) == "{tv1_sig}"
  assert ed25519_verify(pk1, empty, sig1)

  /* RFC 8032 §7.1 TV2 (0x72) */
  let s2 = bytes_from_hex("{tv2_sk}")
  let pk2 = ed25519_public_key(s2)
  assert bytes_to_hex(pk2) == "{tv2_pk}"
  let m2 = bytes_from_hex("72")
  let sig2 = ed25519_sign(s2, m2)
  assert bytes_to_hex(sig2) == "{tv2_sig}"
  assert ed25519_verify(pk2, m2, sig2)

  /* RFC 8032 §7.1 TV3 (0xaf82) */
  let s3 = bytes_from_hex("{tv3_sk}")
  let pk3 = ed25519_public_key(s3)
  assert bytes_to_hex(pk3) == "{tv3_pk}"
  let m3 = bytes_from_hex("af82")
  let sig3 = ed25519_sign(s3, m3)
  assert bytes_to_hex(sig3) == "{tv3_sig}"
  assert ed25519_verify(pk3, m3, sig3)

  /* OpenSSL 3.6.5 seed -> exact pk & sig match + verify */
  let msg = "{msg.decode()}".as_bytes()
  let o_seed = bytes_from_hex("{ossl_seed.hex()}")
  let o_pk = bytes_from_hex("{ossl_pk.hex()}")
  let o_sig = bytes_from_hex("{ossl_sig.hex()}")
  let kp_o = ed25519_keypair_from_seed(o_seed)
  assert constant_time_eq(kp_o.pk, o_pk)
  let s_sig = ed25519_sign(kp_o.sk, msg)
  assert constant_time_eq(s_sig, o_sig)
  assert ed25519_verify(o_pk, msg, o_sig)

  /* Tamper & RFC 8032 malleability rejections */
  var bad_sig = bytes_from_hex("{ossl_sig.hex()}")
  bad_sig[0] = bad_sig[0] ^ 1u8
  assert !ed25519_verify(o_pk, msg, bad_sig)
  let wrong_msg = "tampered message".as_bytes()
  assert !ed25519_verify(o_pk, wrong_msg, o_sig)
  /* Non-canonical S >= L (set top byte of S to 0x20 > 0x10) */
  var mal_s = bytes_from_hex("{ossl_sig.hex()}")
  mal_s[63] = 0x20u8
  assert !ed25519_verify(o_pk, msg, mal_s)
  /* Non-canonical y >= 2^255 - 19 (ed ff ... ff 7f) */
  let bad_pk = bytes_from_hex("edffffffffffffffffffffffffffff7f00000000000000000000000000000000")
  assert !ed25519_verify(bad_pk, msg, o_sig)
  let bad_y_pk = bytes_from_hex("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f")
  assert !ed25519_verify(bad_y_pk, msg, o_sig)

  /* Fresh Sweat keypair + sign -> OpenSSL verifies */
  let kp = ed25519_keygen()?
  let sig_new = ed25519_sign(kp.sk, msg)
  assert ed25519_verify(kp.pk, msg, sig_new)
  println("PK:" + bytes_to_hex(kp.pk))
  println("SIG:" + bytes_to_hex(sig_new))
}}

pub fn main() io -> Unit {{
  let r = run_tests()
  assert r.is_ok()
  assert heap_live_count() == 0u64
  println("ED25519_OK")
}}
'''
    ok, out, err = compile_and_run(sweat_bin, td, "t_ed25519", src)
    check(ok and "ED25519_OK" in out, "Ed25519 RFC 8032 TV1-3 + OpenSSL->Sweat + tamper/malleability (zero-libc PIE, 0 leaks)", err or out)
    if ok:
        vals = dict(line.split(":", 1) for line in out.splitlines() if ":" in line)
        spki = bytes.fromhex("302a300506032b6570032100") + bytes.fromhex(vals["PK"])
        spki_f = os.path.join(td, "sweat_ed_pub.der")
        sig_f = os.path.join(td, "sweat_ed.sig")
        open(spki_f, "wb").write(spki)
        open(sig_f, "wb").write(bytes.fromhex(vals["SIG"]))
        v = run_cmd(["openssl", "pkeyutl", "-verify", "-pubin", "-keyform", "DER", "-inkey", spki_f, "-rawin", "-in", msg_f, "-sigfile", sig_f])
        check(v.returncode == 0, "OpenSSL 3.6.5 verifies Sweat-generated Ed25519 keypair & signature", v.stderr + v.stdout)


def test_mldsa87(sweat_bin, td):
    print("\n=== 3. Pure Zero-Libc FIPS 204 ML-DSA-87 (OpenSSL 3.6.5 Bidirectional Cross-Verification) ===")
    msg = b"FIPS 204 ML-DSA-87 CNSA 2.0 pure zero-libc Sweat verification message!"
    long_msg = b"ML-DSA-87 multi-block SHAKE256 message! " * 12  # 480 bytes
    msg_f = os.path.join(td, "ml_msg.bin")
    one_f = os.path.join(td, "ml_one.bin")
    long_f = os.path.join(td, "ml_long.bin")
    open(msg_f, "wb").write(msg)
    open(one_f, "wb").write(b"x")
    open(long_f, "wb").write(long_msg)

    ml_priv = os.path.join(td, "ml_priv.pem")
    ml_pub = os.path.join(td, "ml_pub.pem")
    ml_pub_der = os.path.join(td, "ml_pub.der")
    ml_sig_hedged = os.path.join(td, "ml_hedged.sig")
    ml_sig_det = os.path.join(td, "ml_det.sig")
    ml_sig_one = os.path.join(td, "ml_one.sig")
    ml_sig_long = os.path.join(td, "ml_long.sig")
    ml_sig_ctx = os.path.join(td, "ml_ctx.sig")

    subprocess.run(["openssl", "genpkey", "-algorithm", "ML-DSA-87", "-out", ml_priv], check=True, capture_output=True)
    subprocess.run(["openssl", "pkey", "-in", ml_priv, "-pubout", "-out", ml_pub], check=True, capture_output=True)
    subprocess.run(["openssl", "pkey", "-in", ml_pub, "-pubin", "-outform", "DER", "-out", ml_pub_der], check=True, capture_output=True)
    subprocess.run(["openssl", "pkeyutl", "-sign", "-inkey", ml_priv, "-rawin", "-in", msg_f, "-out", ml_sig_hedged], check=True, capture_output=True)
    subprocess.run(["openssl", "pkeyutl", "-sign", "-inkey", ml_priv, "-rawin", "-pkeyopt", "deterministic:1", "-in", msg_f, "-out", ml_sig_det], check=True, capture_output=True)
    subprocess.run(["openssl", "pkeyutl", "-sign", "-inkey", ml_priv, "-rawin", "-in", one_f, "-out", ml_sig_one], check=True, capture_output=True)
    subprocess.run(["openssl", "pkeyutl", "-sign", "-inkey", ml_priv, "-rawin", "-in", long_f, "-out", ml_sig_long], check=True, capture_output=True)
    subprocess.run(["openssl", "pkeyutl", "-sign", "-inkey", ml_priv, "-rawin", "-pkeyopt", "context-string:sweat-cnsa2", "-in", msg_f, "-out", ml_sig_ctx], check=True, capture_output=True)

    ossl_pk = open(ml_pub_der, "rb").read()[-2592:]
    txt = subprocess.run(["openssl", "pkey", "-in", ml_priv, "-text", "-noout"], capture_output=True, text=True, check=True).stdout
    seed_hex = ""
    in_seed = False
    for line in txt.splitlines():
        if line.strip() == "seed:":
            in_seed = True
            continue
        if in_seed:
            if not line.startswith("    "):
                break
            seed_hex += line.strip().replace(":", "")
    ossl_seed = bytes.fromhex(seed_hex)
    sig_hedged = open(ml_sig_hedged, "rb").read()
    sig_det = open(ml_sig_det, "rb").read()
    sig_one = open(ml_sig_one, "rb").read()
    sig_long = open(ml_sig_long, "rb").read()
    sig_ctx = open(ml_sig_ctx, "rb").read()

    src = f'''module test_mldsa87
use std.io (println)
use std.rt (heap_live_count)
use std.pqc (
  bytes_from_hex, bytes_to_hex, constant_time_eq,
  mldsa87_keygen_derand, mldsa87_keygen,
  mldsa87_sign_det, mldsa87_sign, mldsa87_sign_internal,
  mldsa87_verify, mldsa87_verify_ctx
)

fn run_tests() io fails IoError -> Unit {{
  let msg = "{msg.decode()}".as_bytes()
  let empty: Bytes = Bytes.empty()
  let one_b = "x".as_bytes()
  let lmsg = "{long_msg.decode()}".as_bytes()
  let ctx = "sweat-cnsa2".as_bytes()
  let o_seed = bytes_from_hex("{ossl_seed.hex()}")
  let o_pk = bytes_from_hex("{ossl_pk.hex()}")
  let o_hedged = bytes_from_hex("{sig_hedged.hex()}")
  let o_det = bytes_from_hex("{sig_det.hex()}")
  let o_one = bytes_from_hex("{sig_one.hex()}")
  let o_long = bytes_from_hex("{sig_long.hex()}")
  let o_ctx = bytes_from_hex("{sig_ctx.hex()}")

  /* 1. Exact keygen + deterministic sign match against OpenSSL 3.6.5 */
  let kp_o = mldsa87_keygen_derand(o_seed)
  assert kp_o.pk.len() == 2592usize
  assert kp_o.sk.len() == 4896usize
  assert constant_time_eq(kp_o.pk, o_pk)
  let s_det = mldsa87_sign_det(kp_o.sk, msg)
  assert s_det.len() == 4627usize
  assert constant_time_eq(s_det, o_det)
  let s_empty = mldsa87_sign_det(kp_o.sk, empty)
  assert mldsa87_verify(kp_o.pk, empty, s_empty)

  /* 2. Verify OpenSSL 3.6.5 hedged, 1-byte, multi-block, and context-string signatures */
  assert mldsa87_verify(o_pk, msg, o_hedged)
  assert mldsa87_verify(o_pk, one_b, o_one)
  assert mldsa87_verify(o_pk, lmsg, o_long)
  assert mldsa87_verify_ctx(o_pk, msg, ctx, o_ctx)
  assert !mldsa87_verify(o_pk, msg, o_ctx)

  /* 3. Tamper rejection (c_tilde, z, hints, malformed hint trailing byte) */
  var bad1 = bytes_from_hex("{sig_hedged.hex()}")
  bad1[5] = bad1[5] ^ 1u8
  assert !mldsa87_verify(o_pk, msg, bad1)
  var bad2 = bytes_from_hex("{sig_hedged.hex()}")
  bad2[500] = bad2[500] ^ 1u8
  assert !mldsa87_verify(o_pk, msg, bad2)
  var bad3 = bytes_from_hex("{sig_hedged.hex()}")
  bad3[4626] = 99u8
  assert !mldsa87_verify(o_pk, msg, bad3)

  /* 4. Fresh Sweat ML-DSA-87 keygen + hedged sign -> OpenSSL verifies */
  let kp2 = mldsa87_keygen()?
  let sig2 = mldsa87_sign(kp2.sk, msg)?
  assert mldsa87_verify(kp2.pk, msg, sig2)
  println("PK:" + bytes_to_hex(kp2.pk))
  println("SIG:" + bytes_to_hex(sig2))
}}

pub fn main() io -> Unit {{
  let r = run_tests()
  assert r.is_ok()
  assert heap_live_count() == 0u64
  println("MLDSA87_OK")
}}
'''
    ok, out, err = compile_and_run(sweat_bin, td, "t_mldsa87", src)
    check(ok and "MLDSA87_OK" in out, "ML-DSA-87 FIPS 204 keygen/det/hedged/ctx/tamper vs OpenSSL 3.6.5 (zero-libc PIE, 0 leaks)", err or out)
    if ok:
        vals = dict(line.split(":", 1) for line in out.splitlines() if ":" in line)
        spki = bytes.fromhex("30820a32300b060960864801650304031303820a2100") + bytes.fromhex(vals["PK"])
        spki_f = os.path.join(td, "sweat_ml_pub.der")
        sig_f = os.path.join(td, "sweat_ml.sig")
        open(spki_f, "wb").write(spki)
        open(sig_f, "wb").write(bytes.fromhex(vals["SIG"]))
        v = run_cmd(["openssl", "pkeyutl", "-verify", "-pubin", "-keyform", "DER", "-inkey", spki_f, "-rawin", "-in", msg_f, "-sigfile", sig_f])
        check(v.returncode == 0, "OpenSSL 3.6.5 verifies Sweat-generated ML-DSA-87 keypair & hedged signature", v.stderr + v.stdout)


def test_dns_and_url(sweat_bin, td):
    print("\n=== 4. Pure Zero-Libc std.url & UDP DNS Resolver (std.dns) ===")
    # Start mock UDP DNS server on localhost
    dns_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    dns_sock.bind(("127.0.0.1", 0))
    dns_port = dns_sock.getsockname()[1]
    dns_sock.settimeout(8.0)

    # Silent UDP socket to test timeout handling
    silent_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    silent_sock.bind(("127.0.0.1", 0))
    silent_port = silent_sock.getsockname()[1]

    records = {
        "api.sweat.local": [b"\x7f\x00\x00\x01", b"\x0a\x0b\x0c\x0d"],
        "tls.sweat.local": [b"\xc0\xa8\x2a\x07"],
    }

    def serve_dns():
        for _ in range(4):
            try:
                data, addr = dns_sock.recvfrom(1500)
            except socket.timeout:
                break
            txid = data[:2]
            pos = 12
            labels = []
            while pos < len(data) and data[pos] != 0:
                ln = data[pos]
                pos += 1
                labels.append(data[pos:pos + ln].decode("ascii"))
                pos += ln
            pos += 1
            qname = ".".join(labels).lower()
            question = data[12:pos + 4]
            ips = records.get(qname)
            if ips:
                hdr = txid + struct.pack("!HHHHH", 0x8180, 1, len(ips), 0, 0)
                ans = b""
                for ipb in ips:
                    ans += b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 120, 4) + ipb
                dns_sock.sendto(hdr + question + ans, addr)
            else:
                hdr = txid + struct.pack("!HHHHH", 0x8183, 1, 0, 0, 0)
                dns_sock.sendto(hdr + question, addr)
        dns_sock.close()

    thr = threading.Thread(target=serve_dns, daemon=True)
    thr.start()

    hosts_f = os.path.join(td, "mock_hosts")
    open(hosts_f, "w").write("# test hosts\n127.0.0.1 localhost mockhost.test\n10.99.0.1 cache.internal # inline\n")

    src = f'''module test_dns_url
use std.io (println)
use std.rt (heap_live_count)
use std.url (Url, parse_url, percent_encode, percent_decode)
use std.dns (
  Ipv4Addr, parse_ipv4, parse_hosts_content, lookup_hosts_file,
  parse_resolv_conf, system_nameservers,
  dns_query_a_server, resolve_ipv4_with_server, resolve_ipv4
)

fn run_tests() io fails IoError -> Unit {{
  /* std.url */
  match parse_url("HTTPS://user:pass@Example.ORG:8443/a/b?k=v&x=1#frag") {{
    .none {{ assert false }}
    .some(u) {{
      assert u.scheme == "https"
      assert u.host == "Example.ORG"
      assert u.port == 8443u32
      assert u.path == "/a/b"
      assert u.query == "k=v&x=1"
      assert u.fragment == "frag"
      assert u.request_target() == "/a/b?k=v&x=1"
      assert u.host_header() == "Example.ORG:8443"
      assert u.to_string() == "https://Example.ORG:8443/a/b?k=v&x=1#frag"
    }}
  }}
  match parse_url("http://[::1]:8080/ipv6") {{
    .none {{ assert false }}
    .some(u) {{
      assert u.host == "::1"
      assert u.port == 8080u32
      assert u.path == "/ipv6"
    }}
  }}
  match parse_url("https://sweat-lang.org") {{
    .none {{ assert false }}
    .some(u) {{
      assert u.port == 443u32
      assert u.path == "/"
      assert u.host_header() == "sweat-lang.org"
    }}
  }}
  assert parse_url("http://bad:99999/").is_none()
  assert parse_url("missing-scheme").is_none()
  let enc = percent_encode("a b+c/d?e=f&~_-.")
  assert enc == "a%20b%2Bc%2Fd%3Fe%3Df%26~_-."
  assert percent_decode(enc) == "a b+c/d?e=f&~_-."

  /* std.dns parsing & /etc/hosts + /etc/resolv.conf */
  assert parse_ipv4("127.0.0.1").unwrap_or(Ipv4Addr(a: 0u8, b: 0u8, c: 0u8, d: 0u8)).to_string() == "127.0.0.1"
  assert parse_ipv4("256.0.0.1").is_none()
  assert parse_ipv4("1.2.3").is_none()
  assert lookup_hosts_file("{hosts_f}", "MOCKHOST.TEST").unwrap_or(Ipv4Addr(a: 0u8, b: 0u8, c: 0u8, d: 0u8)).to_string() == "127.0.0.1"
  assert lookup_hosts_file("{hosts_f}", "cache.internal").unwrap_or(Ipv4Addr(a: 0u8, b: 0u8, c: 0u8, d: 0u8)).to_string() == "10.99.0.1"
  let sys_ns = system_nameservers()
  let _ = sys_ns.len()
  let r_lit = resolve_ipv4("127.0.0.1")?
  assert r_lit.to_string() == "127.0.0.1"
  let r_loc = resolve_ipv4("localhost")?
  assert r_loc.to_string() == "127.0.0.1"
  let nss = parse_resolv_conf("# comment\\nnameserver 8.8.8.8\\nnameserver ::1\\nnameserver 1.1.1.1 ; cf\\n")
  assert nss.len() == 2usize
  assert nss[0].to_string() == "8.8.8.8"
  assert nss[1].to_string() == "1.1.1.1"

  /* Live UDP mock DNS queries */
  let srv = Ipv4Addr(a: 127u8, b: 0u8, c: 0u8, d: 1u8)
  let r1 = dns_query_a_server(srv, {dns_port}u32, "api.sweat.local", 2000i32)?
  assert r1.len() == 2usize
  assert r1[0].to_string() == "127.0.0.1"
  assert r1[1].to_string() == "10.11.12.13"
  let r2 = resolve_ipv4_with_server("tls.sweat.local", srv, {dns_port}u32)?
  assert r2.to_string() == "192.168.42.7"
  let r_nx = dns_query_a_server(srv, {dns_port}u32, "missing.sweat.local", 2000i32)?
  assert r_nx.len() == 0usize
  /* Timeout against silent UDP socket */
  let r_to = dns_query_a_server(srv, {silent_port}u32, "timeout.sweat.local", 150i32)
  assert r_to.is_err()
}}

pub fn main() io -> Unit {{
  let r = run_tests()
  assert r.is_ok()
  assert heap_live_count() == 0u64
  println("DNS_URL_SUITE_OK")
}}
'''
    ok, out, err = compile_and_run(sweat_bin, td, "t_dns_url", src)
    silent_sock.close()
    check(ok and "DNS_URL_SUITE_OK" in out, "std.url + pure zero-libc UDP DNS resolver (mock server, /etc/hosts, resolv.conf, timeout, 0 leaks)", err or out)


def test_tls13_and_https(sweat_bin, td):
    print("\n=== 5. Pure Zero-Libc TLS 1.3 & std.http https:// (Live OpenSSL 3.6.5 Servers) ===")
    ed_ca, ed_key, ed_cert = make_ca_and_leaf(td, "ED25519", "ed", cn="localhost", san="DNS:localhost,IP:127.0.0.1")
    wrong_ca, _, _ = make_ca_and_leaf(td, "ED25519", "wrong", cn="localhost", san="DNS:localhost")
    ml_ca, ml_key, ml_cert = make_ca_and_leaf(td, "ML-DSA-87", "ml", cn="localhost", san="DNS:localhost,IP:127.0.0.1")

    # 1. openssl s_server -tls1_3 with Ed25519 + TLS_AES_256_GCM_SHA384 (6 connections)
    p_ed256 = free_port()
    srv_ed256 = subprocess.Popen(
        ["openssl", "s_server", "-accept", f"127.0.0.1:{p_ed256}", "-cert", ed_cert, "-key", ed_key,
         "-tls1_3", "-groups", "x25519", "-ciphersuites", "TLS_AES_256_GCM_SHA384", "-naccept", "6", "-www"],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT
    )
    # 2. openssl s_server -tls1_3 with Ed25519 + TLS_AES_128_GCM_SHA256 (1 connection)
    p_ed128 = free_port()
    srv_ed128 = subprocess.Popen(
        ["openssl", "s_server", "-accept", f"127.0.0.1:{p_ed128}", "-cert", ed_cert, "-key", ed_key,
         "-tls1_3", "-groups", "x25519", "-ciphersuites", "TLS_AES_128_GCM_SHA256", "-naccept", "1", "-www"],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT
    )
    # 3. openssl s_server -tls1_3 with FULL POST-QUANTUM CNSA 2.0 (MLKEM1024 + ML-DSA-87 + TLS_AES_256_GCM_SHA384)
    p_pq = free_port()
    srv_pq = subprocess.Popen(
        ["openssl", "s_server", "-accept", f"127.0.0.1:{p_pq}", "-cert", ml_cert, "-key", ml_key,
         "-tls1_3", "-groups", "MLKEM1024", "-ciphersuites", "TLS_AES_256_GCM_SHA384", "-naccept", "1", "-www"],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT
    )

    # 4. HTTPS HTTP/1.1 app server (GET, POST, chunked encoding, >32 KiB multi-record payload!)
    p_https_app = free_port()
    def run_https_app():
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.load_cert_chain(ed_cert, ed_key)
        ls = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        ls.bind(("127.0.0.1", p_https_app))
        ls.listen(5)
        ls.settimeout(12.0)
        for _ in range(4):
            try:
                conn, _ = ls.accept()
            except socket.timeout:
                break
            with ctx.wrap_socket(conn, server_side=True) as tls:
                chunks = []
                total_need = None
                while True:
                    d = tls.recv(8192)
                    if not d:
                        break
                    chunks.append(d)
                    buf = b"".join(chunks)
                    if b"\r\n\r\n" in buf:
                        h, _, bpart = buf.partition(b"\r\n\r\n")
                        if total_need is None:
                            cl = 0
                            for ln in h.decode("latin1").split("\r\n")[1:]:
                                if ln.lower().startswith("content-length:"):
                                    cl = int(ln.split(":", 1)[1].strip())
                            total_need = len(h) + 4 + cl
                        if len(buf) >= total_need:
                            break
                req = b"".join(chunks).decode("utf-8", "replace")
                head, _, body = req.partition("\r\n\r\n")
                first = head.splitlines()[0] if head else ""
                parts = first.split(" ")
                method = parts[0] if len(parts) > 0 else "GET"
                target = parts[1] if len(parts) > 1 else "/"
                if target == "/chunked":
                    resp = (
                        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
                        "6\r\nsweat-\r\n5\r\ntls13\r\n0\r\n\r\n"
                    )
                    tls.sendall(resp.encode("utf-8"))
                elif target == "/large":
                    # Echo back length and sha256 + 36 KiB body to exercise multi-record TLS 1.3!
                    big = "Z" * 36000
                    rb = f"len={len(body)}:{big}"
                    resp = f"HTTP/1.1 200 OK\r\nContent-Length: {len(rb)}\r\nConnection: close\r\n\r\n{rb}"
                    tls.sendall(resp.encode("utf-8"))
                elif method == "POST":
                    rb = f"post:{target}:{body}"
                    resp = f"HTTP/1.1 200 OK\r\nContent-Length: {len(rb)}\r\nConnection: close\r\n\r\n{rb}"
                    tls.sendall(resp.encode("utf-8"))
                else:
                    rb = f"get:{target}"
                    resp = f"HTTP/1.1 200 OK\r\nContent-Length: {len(rb)}\r\nConnection: close\r\n\r\n{rb}"
                    tls.sendall(resp.encode("utf-8"))
        ls.close()

    # 5. Plaintext HTTP/1.1 server to verify http:// via http_get / http_post
    p_plain = free_port()
    def run_plain_http():
        ls = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        ls.bind(("127.0.0.1", p_plain))
        ls.listen(2)
        ls.settimeout(12.0)
        try:
            conn, _ = ls.accept()
            req = conn.recv(4096).decode("utf-8", "replace")
            first = req.splitlines()[0]
            rb = f"plain:{first.split(' ')[1]}"
            conn.sendall(f"HTTP/1.1 200 OK\r\nContent-Length: {len(rb)}\r\nConnection: close\r\n\r\n{rb}".encode())
            conn.close()
        except socket.timeout:
            pass
        ls.close()

    t_https = threading.Thread(target=run_https_app, daemon=True)
    t_plain = threading.Thread(target=run_plain_http, daemon=True)
    t_https.start()
    t_plain.start()
    time.sleep(0.5)

    ed_ca_pem = open(ed_ca).read().replace("\n", "\\n")
    wrong_ca_pem = open(wrong_ca).read().replace("\n", "\\n")
    ml_ca_pem = open(ml_ca).read().replace("\n", "\\n")

    src = f'''module test_tls13_https
use std.io (println)
use std.rt (heap_live_count)
use std.tls (
  TlsConfig, TlsStream,
  TLS_AES_256_GCM_SHA384, TLS_AES_128_GCM_SHA256,
  TLS_GROUP_X25519, TLS_GROUP_MLKEM1024,
  TLS_SIG_ED25519, TLS_SIG_MLDSA87
)
use std.http (http_get, http_get_with_tls, http_post_with_tls, http_get_insecure)

fn run_tests() io fails IoError -> Unit {{
  let ed_ca = "{ed_ca_pem}"
  let wrong_ca = "{wrong_ca_pem}"
  let ml_ca = "{ml_ca_pem}"

  /* 1. Ed25519 CA verified + TLS_AES_256_GCM_SHA384 against openssl s_server -tls1_3 -www */
  let r1 = http_get_with_tls("https://localhost:{p_ed256}/", TlsConfig.with_ca_pem("localhost", ed_ca))?
  assert r1.status == 200
  assert r1.body.contains("s_server")

  /* 2. IPv4 SAN verification (no SNI sent for IP literal) */
  let r_ip = http_get_with_tls("https://127.0.0.1:{p_ed256}/", TlsConfig.with_ca_pem("127.0.0.1", ed_ca))?
  assert r_ip.status == 200

  /* 3. Wrong CA rejected */
  let r_wca = http_get_with_tls("https://localhost:{p_ed256}/", TlsConfig.with_ca_pem("localhost", wrong_ca))
  assert r_wca.is_err()

  /* 4. Hostname mismatch rejected */
  let r_whost = http_get_with_tls("https://localhost:{p_ed256}/", TlsConfig.with_ca_pem("other.example", ed_ca))
  assert r_whost.is_err()

  /* 5. Default strict mode rejects untrusted local CA */
  let r_def = http_get("https://localhost:{p_ed256}/")
  assert r_def.is_err()

  /* 6. Opt-in insecure mode succeeds */
  let r_ins = http_get_insecure("https://localhost:{p_ed256}/")?
  assert r_ins.status == 200

  /* 7. TLS_AES_128_GCM_SHA256 (0x1301) against openssl s_server -tls1_3 */
  var tls128 = TlsStream.connect("localhost", {p_ed128}u32, TlsConfig.with_ca_pem("localhost", ed_ca))?
  assert tls128.cipher_suite == TLS_AES_128_GCM_SHA256
  assert tls128.negotiated_group == TLS_GROUP_X25519
  assert tls128.peer_sig_alg == TLS_SIG_ED25519
  (inout tls128).write_all("GET / HTTP/1.1\\r\\nHost: localhost\\r\\nConnection: close\\r\\n\\r\\n")?
  let c128 = (inout tls128).read_chunk()?
  assert c128.contains("200 ok")
  (inout tls128).close()

  /* 8. Full CNSA 2.0 Post-Quantum TLS 1.3: MLKEM1024 + ML-DSA-87 + TLS_AES_256_GCM_SHA384 */
  var cfg_pq = TlsConfig.with_ca_pem("localhost", ml_ca)
  cfg_pq.enable_mlkem1024 = true
  var tls_pq = TlsStream.connect("localhost", {p_pq}u32, cfg_pq)?
  assert tls_pq.cipher_suite == TLS_AES_256_GCM_SHA384
  assert tls_pq.negotiated_group == TLS_GROUP_MLKEM1024
  assert tls_pq.peer_sig_alg == TLS_SIG_MLDSA87
  assert tls_pq.peer_cn == "localhost"
  (inout tls_pq).write_all("GET / HTTP/1.1\\r\\nHost: localhost\\r\\nConnection: close\\r\\n\\r\\n")?
  let cpq = (inout tls_pq).read_chunk()?
  assert cpq.contains("200 ok")
  (inout tls_pq).close()

  /* 9. Real HTTP/1.1 GET, POST, chunked encoding, and >32 KiB multi-record transfer over HTTPS */
  let rg = http_get_with_tls("https://localhost:{p_https_app}/api?v=2", TlsConfig.with_ca_pem("localhost", ed_ca))?
  assert rg.status == 200
  assert rg.body == "get:/api?v=2"

  let rp = http_post_with_tls("https://localhost:{p_https_app}/echo", "hello-https-post", TlsConfig.with_ca_pem("localhost", ed_ca))?
  assert rp.status == 200
  assert rp.body == "post:/echo:hello-https-post"

  let rc = http_get_with_tls("https://localhost:{p_https_app}/chunked", TlsConfig.with_ca_pem("localhost", ed_ca))?
  assert rc.status == 200
  assert rc.body == "sweat-tls13"

  var big_req = ""
  var bi: USize = 0usize
  while bi < 2500usize {{
    big_req = big_req + "0123456789"
    bi += 1usize
  }}
  let rbig = http_post_with_tls("https://localhost:{p_https_app}/large", big_req, TlsConfig.with_ca_pem("localhost", ed_ca))?
  assert rbig.status == 200
  assert rbig.body.starts_with("len=25000:ZZZZZZ")
  assert rbig.body.len() == 36010usize

  /* 10. Plaintext http:// URL via std.http */
  let rpl = http_get("http://127.0.0.1:{p_plain}/plain-check")?
  assert rpl.status == 200
  assert rpl.body == "plain:/plain-check"
}}

pub fn main() io -> Unit {{
  let r = run_tests()
  match r {{
    .ok(_) {{}}
    .err(e) {{
      println("TLS_ERR:" + e.message)
      assert false
    }}
  }}
  assert heap_live_count() == 0u64
  println("TLS13_HTTPS_SUITE_OK")
}}
'''
    try:
        ok, out, err = compile_and_run(sweat_bin, td, "t_tls13_https", src, timeout=25)
    finally:
        for proc in (srv_ed256, srv_ed128, srv_pq):
            proc.terminate()
            try:
                proc.wait(timeout=2)
            except Exception:
                proc.kill()
    check(
        ok and "TLS13_HTTPS_SUITE_OK" in out,
        "TLS 1.3 (X25519+Ed25519, MLKEM1024+ML-DSA-87 PQ, AES-256/128-GCM, CA/SAN/hostname verify, GET/POST/chunked/36KiB, zero-libc PIE, 0 leaks)",
        err or out
    )


def test_adversarial_tls_x509(sweat_bin, td):
    print("\n=== 6. Adversarial TLS 1.3 & X.509 Security Tests (BasicConstraints, Validity, Wildcards, Chains, Groups) ===")
    root_key = os.path.join(td, "adv_root.key")
    root_cert = os.path.join(td, "adv_root.pem")
    subprocess.run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", root_key], check=True, capture_output=True)
    subprocess.run(
        ["openssl", "req", "-new", "-x509", "-key", root_key, "-out", root_cert, "-days", "30", "-subj", "/CN=AdvRootCA"],
        check=True, capture_output=True
    )

    def sign_cert(prefix, issuer_cert, issuer_key, subj, ext_text, not_before=None, not_after=None):
        k = os.path.join(td, f"{prefix}.key")
        csr = os.path.join(td, f"{prefix}.csr")
        c = os.path.join(td, f"{prefix}.pem")
        ef = os.path.join(td, f"{prefix}.ext")
        open(ef, "w").write(ext_text)
        subprocess.run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", k], check=True, capture_output=True)
        subprocess.run(["openssl", "req", "-new", "-key", k, "-out", csr, "-subj", subj], check=True, capture_output=True)
        cmd = ["openssl", "x509", "-req", "-in", csr, "-CA", issuer_cert, "-CAkey", issuer_key, "-CAcreateserial", "-out", c, "-extfile", ef]
        if not_before and not_after:
            cmd += ["-not_before", not_before, "-not_after", not_after]
        else:
            cmd += ["-days", "5"]
        subprocess.run(cmd, check=True, capture_output=True)
        return k, c

    # 1. CA:FALSE leaf forgery: Root -> attacker(CA:FALSE) -> forged_bank(localhost)
    att_k, att_c = sign_cert("att_leaf", root_cert, root_key, "/CN=attacker.example", "basicConstraints=critical,CA:FALSE\nsubjectAltName=DNS:attacker.example\n")
    forged_k, forged_c = sign_cert("forged_bank", att_c, att_k, "/CN=bank.example", "basicConstraints=critical,CA:FALSE\nsubjectAltName=DNS:bank.example,DNS:localhost\n")
    forged_chain = os.path.join(td, "forged_chain.pem")
    open(forged_chain, "w").write(open(forged_c).read() + open(att_c).read())

    # 2. Valid 3-cert chain: Root -> Inter(CA:TRUE, pathlen:0) -> Leaf(localhost)
    int_k, int_c = sign_cert("inter_ca", root_cert, root_key, "/CN=AdvInterCA", "basicConstraints=critical,CA:TRUE,pathlen:0\n")
    leaf3_k, leaf3_c = sign_cert("leaf3", int_c, int_k, "/CN=localhost", "basicConstraints=critical,CA:FALSE\nsubjectAltName=DNS:localhost,IP:127.0.0.1\n")
    valid3_chain = os.path.join(td, "valid3_chain.pem")
    open(valid3_chain, "w").write(open(leaf3_c).read() + open(int_c).read())

    # 3. Expired leaf cert (2019..2020)
    exp_k, exp_c = sign_cert("exp_leaf", root_cert, root_key, "/CN=localhost", "basicConstraints=critical,CA:FALSE\nsubjectAltName=DNS:localhost\n", "190101000000Z", "200102000000Z")

    # 4. Future not-yet-valid GeneralizedTime leaf cert (2055..2056)
    fut_k, fut_c = sign_cert("fut_leaf", root_cert, root_key, "/CN=localhost", "basicConstraints=critical,CA:FALSE\nsubjectAltName=DNS:localhost\n", "20550101000000Z", "20560101000000Z")

    # 5. SAN-present IP-only cert with CN=localhost (must NOT fall back to CN for DNS "localhost")
    iponly_k, iponly_c = sign_cert("iponly", root_cert, root_key, "/CN=localhost", "basicConstraints=critical,CA:FALSE\nsubjectAltName=IP:127.0.0.1\n")

    # 6. Degenerate wildcard (*.com) vs valid wildcard (*.sweat.test)
    badwc_k, badwc_c = sign_cert("badwc", root_cert, root_key, "/CN=*.com", "basicConstraints=critical,CA:FALSE\nsubjectAltName=DNS:*.com\n")
    goodwc_k, goodwc_c = sign_cert("goodwc", root_cert, root_key, "/CN=*.sweat.test", "basicConstraints=critical,CA:FALSE\nsubjectAltName=DNS:*.sweat.test\n")

    procs = []
    def start_srv(cert_f, key_f, naccept=1, groups="x25519", chain_f=None):
        p = free_port()
        cmd = ["openssl", "s_server", "-accept", f"127.0.0.1:{p}", "-cert", cert_f, "-key", key_f,
               "-tls1_3", "-groups", groups, "-ciphersuites", "TLS_AES_256_GCM_SHA384", "-naccept", str(naccept), "-www"]
        if chain_f:
            cmd += ["-cert_chain", chain_f]
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        procs.append(proc)
        return p

    p_forged = start_srv(forged_c, forged_k, naccept=1, chain_f=att_c)
    p_valid3 = start_srv(leaf3_c, leaf3_k, naccept=3, groups="MLKEM1024:x25519", chain_f=int_c)
    p_exp = start_srv(exp_c, exp_k, naccept=1)
    p_fut = start_srv(fut_c, fut_k, naccept=1)
    legacy_key, legacy_cert = sign_cert("legacy", root_cert, root_key, "/CN=localhost",
                                        "basicConstraints=critical,CA:FALSE\n")
    p_legacy = start_srv(legacy_cert, legacy_key)
    p_iponly = start_srv(iponly_c, iponly_k, naccept=2)
    p_badwc = start_srv(badwc_c, badwc_k, naccept=1)
    p_goodwc = start_srv(goodwc_c, goodwc_k, naccept=2)
    time.sleep(0.5)

    root_pem = open(root_cert).read().replace("\n", "\\n")
    src = f'''module test_adv_tls
use std.io (println)
use std.rt (heap_live_count)
use std.tls (TlsConfig, TlsStream, TLS_GROUP_X25519)
use std.http (http_get_with_tls)

fn run_tests() io fails IoError -> Unit {{
  let ca = "{root_pem}"

  /* 1. CA:FALSE leaf forgery chain MUST be rejected */
  let r_forged = http_get_with_tls("https://localhost:{p_forged}/", TlsConfig.with_ca_pem("bank.example", ca))
  assert r_forged.is_err()

  /* 2. Valid 3-cert Root->Inter(CA:TRUE)->Leaf chain MUST succeed (also verifies non-MLKEM client avoids HRR on MLKEM1024:x25519 server) */
  var t3 = TlsStream.connect_ipv4(127u8, 0u8, 0u8, 1u8, {p_valid3}u32, TlsConfig.with_ca_pem("localhost", ca))?
  assert t3.negotiated_group == TLS_GROUP_X25519
  (inout t3).write_all("GET / HTTP/1.1\\r\\nHost: localhost\\r\\nConnection: close\\r\\n\\r\\n")?
  let b3 = (inout t3).read_chunk()?
  assert b3.contains("200 ok")
  (inout t3).close()

  /* 2b. Same 3-cert chain via http_get_with_tls */
  let r3 = http_get_with_tls("https://localhost:{p_valid3}/", TlsConfig.with_ca_pem("localhost", ca))?
  assert r3.status == 200

  /* 2c. Empty server_name in strict verify mode MUST be rejected */
  let r_empty = TlsStream.connect_ipv4(127u8, 0u8, 0u8, 1u8, {p_valid3}u32, TlsConfig.with_ca_pem("", ca))
  assert r_empty.is_err()

  /* 3. Expired cert (notAfter 2020) MUST be rejected */
  let r_exp = http_get_with_tls("https://localhost:{p_exp}/", TlsConfig.with_ca_pem("localhost", ca))
  assert r_exp.is_err()

  /* 4. Future not-yet-valid GeneralizedTime cert (notBefore 2055) MUST be rejected */
  let r_fut = http_get_with_tls("https://localhost:{p_fut}/", TlsConfig.with_ca_pem("localhost", ca))
  assert r_fut.is_err()

  /* 5. SAN present (IP:127.0.0.1 only) with CN=localhost: DNS "localhost" MUST be rejected, IP "127.0.0.1" MUST pass */
  let r_cnfb = TlsStream.connect_ipv4(127u8, 0u8, 0u8, 1u8, {p_iponly}u32, TlsConfig.with_ca_pem("localhost", ca))
  assert r_cnfb.is_err()
  var t_ip = TlsStream.connect_ipv4(127u8, 0u8, 0u8, 1u8, {p_iponly}u32, TlsConfig.with_ca_pem("127.0.0.1", ca))?
  (inout t_ip).write_all("GET / HTTP/1.1\\r\\nHost: 127.0.0.1\\r\\nConnection: close\\r\\n\\r\\n")?
  let _ = (inout t_ip).read_chunk()?
  (inout t_ip).close()

  match TlsStream.connect_ipv4(127u8, 0u8, 0u8, 1u8, {p_legacy}u32, TlsConfig.with_ca_pem("localhost", ca)) {{
    .ok(_) {{ assert false }}
    .err(e) {{ assert e.message.contains("hostname verification failed") }}
  }}

  /* 6. Degenerate wildcard *.com MUST be rejected */
  let r_bwc = TlsStream.connect_ipv4(127u8, 0u8, 0u8, 1u8, {p_badwc}u32, TlsConfig.with_ca_pem("foo.com", ca))
  assert r_bwc.is_err()

  /* 7. Valid wildcard *.sweat.test accepts api.sweat.test, rejects a.b.sweat.test */
  var t_gwc = TlsStream.connect_ipv4(127u8, 0u8, 0u8, 1u8, {p_goodwc}u32, TlsConfig.with_ca_pem("api.sweat.test", ca))?
  (inout t_gwc).write_all("GET / HTTP/1.1\\r\\nHost: api.sweat.test\\r\\nConnection: close\\r\\n\\r\\n")?
  let _ = (inout t_gwc).read_chunk()?
  (inout t_gwc).close()
  let r_deep = TlsStream.connect_ipv4(127u8, 0u8, 0u8, 1u8, {p_goodwc}u32, TlsConfig.with_ca_pem("a.b.sweat.test", ca))
  assert r_deep.is_err()
}}

pub fn main() io -> Unit {{
  let r = run_tests()
  match r {{
    .ok(_) {{}}
    .err(e) {{
      println("ADV_ERR:" + e.message)
      assert false
    }}
  }}
  assert heap_live_count() == 0u64
  println("ADV_TLS_X509_OK")
}}
'''
    try:
        ok, out, err = compile_and_run(sweat_bin, td, "t_adv_tls", src, timeout=25)
    finally:
        for proc in procs:
            proc.terminate()
            try:
                proc.wait(timeout=2)
            except Exception:
                proc.kill()
    check(
        ok and "ADV_TLS_X509_OK" in out,
        "Adversarial X.509/TLS 1.3 (CA:FALSE forgery rejected, 3-cert CA:TRUE chain accepted, expired/future rejected, strict SAN/wildcard/empty-host/groups, 0 leaks)",
        err or out
    )


def test_hello_size(sweat_bin, td):
    print("\n=== 7. Binary Size Invariant (examples/hello --strip == 840 bytes) ===")
    out_bin = os.path.join(td, "hello-strip")
    b = run_cmd([sweat_bin, "build", "examples/hello", "--strip", "-o", out_bin, "--human"])
    sz = os.path.getsize(out_bin) if b.returncode == 0 else -1
    check(b.returncode == 0 and sz == 840, f"examples/hello --strip == 840 bytes (got {sz})", b.stderr)


def test_rsa_tls(sweat_bin, td):
    ca, key, cert = make_ca_and_leaf(td, "RSA", "rsa")
    ca_der = subprocess.check_output(["openssl", "x509", "-in", ca, "-outform", "DER"])
    def issue(issuer_cert, issuer_key, digest, options):
        cmd = ["openssl", "x509", "-req", "-in", os.path.join(td, "rsa_srv.csr"),
               "-CA", issuer_cert, "-CAkey", issuer_key, "-set_serial", "73",
               "-extfile", os.path.join(td, "rsa_ext.cnf"), "-days", "1", "-" + digest,
               "-outform", "DER"]
        for option in options:
            cmd.extend(["-sigopt", option])
        return subprocess.run(cmd, capture_output=True, check=True).stdout.hex()

    def der(tag, content):
        size = len(content)
        length = size.to_bytes(max(1, (size.bit_length() + 7) // 8), "big")
        if size >= 128:
            length = bytes([128 + len(length)]) + length
        return bytes([tag]) + length + content

    def fields(content):
        offset = 0
        while offset < len(content):
            tag, size = content[offset:offset+2]
            offset += 2
            if size >= 128:
                count = size - 128
                size = int.from_bytes(content[offset:offset+count], "big")
                offset += count
            yield tag, content[offset:offset+size]
            offset += size
        assert offset == len(content)

    def explicit_trailer(cert_der, signer, digest, spki=False, signature_alg=None):
        # OpenSSL omits the default when signing. Re-sign the exact bytes covered
        # by the certificate after adding its required-to-recognize alternate encoding.
        [(seq, cert_body)] = fields(cert_der)
        [(tbs_tag, tbs_body), (alg_tag, alg_body), (sig_tag, _)] = fields(cert_body)

        def append_trailer(algorithm):
            [(oid, identifier), (params, contents)] = fields(algorithm)
            return der(oid, identifier) + der(params, contents + bytes.fromhex("a303020101"))

        tbs = list(fields(tbs_body))
        if spki:
            key_tag, key_body = tbs[6]  # v3 TBSCertificate.subjectPublicKeyInfo
            [(key_alg_tag, key_alg), (bits_tag, bits)] = fields(key_body)
            tbs[6] = key_tag, der(key_alg_tag, append_trailer(key_alg)) + der(bits_tag, bits)
        # Inner and outer signature identifiers must match byte-for-byte.
        assert tbs[2] == (alg_tag, alg_body)
        alg = append_trailer(alg_body) if signature_alg is None else signature_alg
        tbs[2] = alg_tag, alg
        signed = der(tbs_tag, b"".join(der(tag, value) for tag, value in tbs))
        signature = subprocess.run(["openssl", "dgst", "-" + digest, "-sign", signer,
                                    "-sigopt", "rsa_padding_mode:pss", "-sigopt", "rsa_pss_saltlen:digest"],
                                   input=signed, capture_output=True, check=True).stdout
        return der(seq, signed + der(alg_tag, alg) + der(sig_tag, b"\0" + signature)), alg

    ca_key = os.path.join(td, "rsa_ca.key")
    checks = []
    for digest in ("sha256", "sha384", "sha512"):
        for options in (["rsa_padding_mode:pkcs1"], ["rsa_padding_mode:pss", "rsa_pss_saltlen:digest"]):
            leaf = issue(ca, ca_key, digest, options)
            checks.append(f'  verify_leaf(bytes_from_hex("{leaf}"), roots, true)')
    for options in (["rsa_padding_mode:pss", "rsa_pss_saltlen:8"],
                    ["rsa_padding_mode:pss", "rsa_pss_saltlen:digest", "rsa_mgf1_md:sha384"]):
        leaf = issue(ca, ca_key, "sha256", options)
        checks.append(f'  verify_leaf(bytes_from_hex("{leaf}"), roots, false)')

    # Exercise a partial high limb and a small public exponent in the PSS path.
    for bits, exponent, accepted in ((1024, 65537, False), (2050, 3, True), (3072, 65537, True)):
        key_path = os.path.join(td, f"issuer_{bits}.key")
        cert_path = os.path.join(td, f"issuer_{bits}.pem")
        subprocess.run(["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", f"rsa_keygen_bits:{bits}",
                        "-pkeyopt", f"rsa_keygen_pubexp:{exponent}", "-out", key_path], check=True, capture_output=True)
        subprocess.run(["openssl", "req", "-new", "-x509", "-key", key_path, "-days", "1",
                        "-subj", f"/CN=CA-{bits}", "-addext", "basicConstraints=critical,CA:TRUE",
                        "-out", cert_path], check=True, capture_output=True)
        issuer_der = subprocess.check_output(["openssl", "x509", "-in", cert_path, "-outform", "DER"]).hex()
        leaf = issue(cert_path, key_path, "sha256", ["rsa_padding_mode:pss", "rsa_pss_saltlen:digest"])
        checks.append(f'  roots[0] = bytes_from_hex("{issuer_der}")')
        checks.append(f'  verify_leaf(bytes_from_hex("{leaf}"), roots, {str(accepted).lower()})')
    live = [("rsae", 0x0804 + i, digest, key, cert) for i, digest in enumerate(("sha256", "sha384", "sha512"))]
    for i, digest in enumerate(("sha256", "sha384", "sha512")):
        pss_key = Path(td, f"{digest}-pss.key")
        pss_root = Path(td, f"{digest}-pss-ca.pem")
        csr = Path(td, f"{digest}-pss.csr")
        leaf_cert = Path(td, f"{digest}-pss.pem")
        # Exercise absent key parameters, an omitted default salt minimum of 20,
        # and an explicit minimum smaller than the digest.
        restrictions = []
        if i:
            for opt in (f"rsa_pss_keygen_md:{digest}", f"rsa_pss_keygen_mgf1_md:{digest}",
                        f"rsa_pss_keygen_saltlen:{20 if i == 1 else 48}"):
                restrictions.extend(["-pkeyopt", opt])
        for command in (
            ["genpkey", "-algorithm", "RSA-PSS", "-pkeyopt", "rsa_keygen_bits:2048", *restrictions, "-out", pss_key],
            ["req", "-x509", "-new", "-key", pss_key, "-"+digest, "-subj", "/CN=PSS-CA", "-days", "1",
             "-addext", "basicConstraints=critical,CA:TRUE", "-out", pss_root],
            ["req", "-new", "-key", pss_key, "-"+digest, "-subj", "/CN=localhost", "-out", csr],
            ["x509", "-req", "-in", csr, "-CA", ca, "-CAkey", ca_key, "-set_serial", str(70+i),
             "-sha256", "-days", "1", "-extfile", Path(td, "rsa_ext.cnf"), "-out", leaf_cert],
        ):
            subprocess.run(["openssl", *command], check=True, capture_output=True)
        anchor = subprocess.check_output(["openssl", "x509", "-in", pss_root, "-outform", "DER"])
        leaf = issue(pss_root, pss_key, digest, ["rsa_padding_mode:pss", "rsa_pss_saltlen:digest"])
        checks.extend([f'  roots[0] = bytes_from_hex("{anchor.hex()}")',
                       f'  verify_leaf(bytes_from_hex("{leaf}"), roots, true)'])
        # SHA-384's restricted key omits the salt minimum, SHA-512's encodes it.
        if i:
            alternate_leaf, explicit_alg = explicit_trailer(bytes.fromhex(leaf), pss_key, digest)
            alternate_anchor, _ = explicit_trailer(anchor, pss_key, digest, spki=True, signature_alg=explicit_alg)
            checks.extend([f'  roots[0] = bytes_from_hex("{alternate_anchor.hex()}")',
                           f'  verify_leaf(bytes_from_hex("{alternate_leaf.hex()}"), roots, true)'])
        if i == 2:
            # Tighten the trust anchor's SPKI minimum beyond the signature's salt length.
            spki = subprocess.check_output(["openssl", "pkey", "-in", pss_key, "-pubout", "-outform", "DER"])
            salt = bytes.fromhex("a203020130")
            assert spki.count(salt) == 1 and anchor.count(spki) == 1
            tightened = anchor.replace(spki, spki.replace(salt, bytes.fromhex("a203020141")))
            checks.extend([f'  roots[0] = bytes_from_hex("{tightened.hex()}")',
                           f'  verify_leaf(bytes_from_hex("{leaf}"), roots, false)'])
        live.append(("pss", 0x0809 + i, digest, pss_key, leaf_cert))
    now = int(time.time())
    chain = f"""module rsa_chain
use std.pqc (bytes_from_hex)
use std.tls (x509_verify_chain)
use std.rt (heap_live_count)
fn verify_leaf(leaf: Bytes, ref roots: List[Bytes], accepted: Bool) {{
  var peers: List[Bytes] = List.empty()
  peers.push(leaf)
  assert x509_verify_chain(peers, roots, {now}) == accepted
  var changed = leaf
  let last = changed.len() - 1usize
  changed[last] = changed[last] ^ 1u8
  peers[0] = changed
  assert !x509_verify_chain(peers, roots, {now})
}}
fn check_chains() {{
  var roots: List[Bytes] = List.empty()
  roots.push(bytes_from_hex("{ca_der.hex()}"))
{chr(10).join(checks)}
}}
fn main() {{ check_chains(); assert heap_live_count() == 0u64 }}
"""
    ok, out, err = compile_and_run(sweat_bin, td, "rsa_chain", chain)
    check(ok, "OpenSSL RSA SHA-2 chains, PSS parameters, key sizes, exponents, signature mismatch and heap balance", err or out)

    schemes = [(ident, f"rsa_pss_{family}_{digest}:rsa_pkcs1_sha256", key, cert)
               for family, ident, digest, key, cert in live]
    check_tls_schemes(sweat_bin, td, ca, schemes, "authenticated OpenSSL HTTP for all six RSA-PSS handshake schemes")


def check_tls_schemes(sweat_bin, td, ca, live, label):
    servers = []
    requests = []
    try:
        for scheme, sigalgs, server_key, server_cert in live:
            port = free_port()
            # The matching PKCS#1 scheme permits the leaf's certificate signature.
            servers.append(subprocess.Popen(
                ["openssl", "s_server", "-accept", f"127.0.0.1:{port}", "-cert", server_cert,
                 "-key", server_key, "-tls1_3", "-groups", "x25519", "-sigalgs",
                 sigalgs, "-alpn", "http/1.1", "-naccept", "1", "-www"],
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
            requests.append(f"  request({port}u32, {scheme}u32, ca)?")
        ca_pem = Path(ca).read_text()
        client = f"""module tls_schemes
use std.tls (TlsConfig, TlsStream)
fn request(port: U32, scheme: U32, ca: String) io fails IoError {{
  var cfg = TlsConfig.with_ca_pem("localhost", ca)
  cfg.alpn_protocols.push("example/1")
  cfg.alpn_protocols.push("http/1.1")
  var stream = TlsStream.connect("127.0.0.1", port, cfg)?
  assert stream.peer_sig_alg == scheme
  assert stream.alpn == "http/1.1"
  stream.write_all("GET / HTTP/1.0\\r\\nHost: localhost\\r\\n\\r\\n")?
  let response = stream.read_chunk()?
  assert response.contains("200 ok")
  stream.close()
}}
fn main() io fails IoError {{
  let ca = {json.dumps(ca_pem)}
{chr(10).join(requests)}
}}
"""
        ok, out, err = compile_and_run(sweat_bin, td, "tls_schemes", client)
        check(ok, label, err or out)
    finally:
        for server in servers:
            if server.poll() is None:
                server.terminate()
            server.wait(timeout=5)


def test_ecdsa_tls(sweat_bin, td):
    ca, _, _ = make_ca_and_leaf(td, "RSA", "ec_issuer")
    ca_key = Path(td, "ec_issuer_ca.key")
    ext = Path(td, "ec_issuer_ext.cnf")
    checks = []
    schemes = []

    def openssl(*args):
        return subprocess.run(["openssl", *args], check=True, capture_output=True).stdout

    for index, curve in enumerate(("prime256v1", "secp384r1", "secp521r1")):
        key, issuer, csr, leaf = (Path(td, curve + suffix) for suffix in (".key", "-ca.pem", ".csr", ".pem"))
        openssl("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:" + curve, "-out", key)
        openssl("req", "-x509", "-key", key, "-subj", "/CN=EC-" + curve, "-days", "1",
                "-addext", "basicConstraints=critical,CA:TRUE", "-out", issuer)
        openssl("req", "-new", "-key", key, "-subj", "/CN=localhost", "-out", csr)
        openssl("x509", "-req", "-in", csr, "-CA", ca, "-CAkey", ca_key, "-set_serial", "17",
                "-extfile", ext, "-sha256", "-days", "1", "-out", leaf)
        sha = ("sha256", "sha384", "sha512")[index]
        name = "secp256r1" if index == 0 else curve
        schemes.append((0x0403 + index * 0x100, f"ecdsa_{name}_{sha}:rsa_pkcs1_sha256", key, leaf))
        root = openssl("x509", "-in", issuer, "-outform", "DER")
        for digest in ("sha256", "sha384", "sha512"):
            der = openssl("x509", "-req", "-in", csr, "-CA", issuer, "-CAkey", key, "-set_serial", "18",
                          "-extfile", ext, "-" + digest, "-days", "1", "-outform", "DER")
            checks.append(f'  check_cert(bytes_from_hex("{root.hex()}"), bytes_from_hex("{der.hex()}"))')
    program = """module ec_chains
use std.tls (x509_verify_chain)
use std.pqc (bytes_from_hex)
use std.rt (heap_live_count)
fn check_cert(root: Bytes, cert: Bytes) {
  var roots: List[Bytes] = List.empty()
  roots.push(root)
  var chain: List[Bytes] = List.empty()
  chain.push(cert)
  assert x509_verify_chain(chain, roots, NOW)
  var changed = cert
  let last = changed.len() - 1usize
  changed[last] = changed[last] ^ 1u8
  chain[0] = changed
  assert !x509_verify_chain(chain, roots, NOW)
}
fn main() {
CHECKS
  assert heap_live_count() == 0u64
}
""".replace("NOW", str(int(time.time()))).replace("CHECKS", "\n".join(checks))
    ok, out, err = compile_and_run(sweat_bin, td, "ec_chains", program)
    check(ok, "OpenSSL ECDSA certificate chains verify for all nine curve and SHA-2 combinations", err or out)
    check_tls_schemes(sweat_bin, td, ca, schemes, "authenticated OpenSSL HTTP for all three ECDSA handshake schemes")


def test_x509_certificate_purposes(sweat_bin, td):
    key = os.path.join(td, "purposes.key")
    subprocess.run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", key],
                   check=True, capture_output=True)
    cases = [
        ("digitalSignature", "serverAuth", [], True),
        ("digitalSignature", "clientAuth", [], False),
        ("keyCertSign", "serverAuth", [], False),
        ("digitalSignature", "anyExtendedKeyUsage", [], True),
        ("digitalSignature", "serverAuth", ["-addext", "certificatePolicies=1.2.3.4"], True),
        ("digitalSignature", "serverAuth", ["-addext", "certificatePolicies=critical,1.2.3.4"], False),
    ]
    assertions = []
    for i, (ku, eku, extra, permitted) in enumerate(cases):
        der = subprocess.check_output([
            "openssl", "req", "-new", "-x509", "-key", key, "-days", "1",
            "-subj", "/CN=purpose.test", "-addext", "basicConstraints=critical,CA:FALSE",
            "-addext", "subjectAltName=DNS:purpose.test", "-addext", f"keyUsage=critical,{ku}",
            "-addext", f"extendedKeyUsage={eku}", *extra, "-outform", "DER",
        ])
        assertions.extend([
            f'  let der{i} = bytes_from_hex("{der.hex()}")',
            f'  assert x509_parse(der{i}).is_some()',
            f'  var pins{i}: List[Bytes] = List.empty()',
            f'  (inout pins{i}).push(der{i})',
            f'  assert x509_verify_chain(pins{i}, pins{i}, {int(time.time())}) == {str(permitted).lower()}',
        ])
    src = ("module purposes\nuse std.pqc (bytes_from_hex)\n"
           "use std.tls (x509_parse, x509_verify_chain)\nfn main() {\n"
           + "\n".join(assertions) + "\n}\n")
    ok, out, err = compile_and_run(sweat_bin, td, "x509_purposes", src)
    check(ok, "TLS certificate pins respect key usage, server purpose and critical extensions", err or out)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", default="./build/sweat-stage2")
    args = ap.parse_args()
    sweat_bin = os.path.abspath(args.compiler)
    if not os.path.exists(sweat_bin):
        print(f"Compiler not found: {sweat_bin}", file=sys.stderr)
        sys.exit(2)

    with tempfile.TemporaryDirectory() as td:
        test_sha_hmac_aes128(sweat_bin, td)
        test_ed25519(sweat_bin, td)
        test_mldsa87(sweat_bin, td)
        test_dns_and_url(sweat_bin, td)
        test_tls13_and_https(sweat_bin, td)
        test_adversarial_tls_x509(sweat_bin, td)
        test_x509_certificate_purposes(sweat_bin, td)
        test_rsa_tls(sweat_bin, td)
        test_ecdsa_tls(sweat_bin, td)
        test_hello_size(sweat_bin, td)

    print(f"\nCRYPTO+TLS SUMMARY: {PASS} passed, {FAIL} failed")
    sys.exit(0 if FAIL == 0 else 1)


if __name__ == "__main__":
    main()
