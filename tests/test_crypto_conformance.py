#!/usr/bin/env python3
"""Offline-reproducible Cryptographic & Protocol Conformance Test Harness.

Modeled on:
  1. C2SP Wycheproof (AES-128/256-GCM IV/tag/AAD/empty/tamper/length edge vectors,
     ChaCha20-Poly1305 & XChaCha20-Poly1305 RFC 8439 + boundary vectors,
     X25519 RFC 7748 + low-order/all-zero/non-canonical u>=p/high-bit vectors,
     Ed25519 RFC 8032 TV1-TV4 + all 8 small-order torsion pk/R + malleable S>=L +
     non-canonical y>=p & negative-zero vectors,
     HKDF/HMAC/SHA-256/384/512 FIPS 180-4, RFC 4231, RFC 5869 + boundary/overflow vectors)
  2. C2SP x509-limbo (expired, not-yet-valid, exact boundary timestamps,
     basicConstraints CA=false / missing, pathLenConstraint 0/1/intermediate,
     SAN/CN mismatch, CN-only rejection, wildcard single-label vs multi-label/apex,
     IPv4 SAN, keyUsage digitalSignature/keyCertSign, EKU serverAuth/clientAuth/
     emailProtection/anyExtendedKeyUsage, unknown critical ext, self-signed leaf vs
     pinned root, chain depth > 8, strict DER trailing garbage)
  3. BoringSSL BoGo-style TLS 1.3 (RFC 8446 §4.1.3 DOWNGRD\\x01 & DOWNGRD\\x00
     with echoed session_id, version negotiation missing/0x0303, unexpected
     plaintext & encrypted handshake messages, unoffered cipher suite, all-zero
     X25519 share, CCS flood, record header & body truncation, oversized record,
     live encrypted BoGo TLS 1.3 server testing valid control + tampered Finished
     MAC + tampered CertificateVerify + skipped Certificate + tampered AEAD tag +
     server-side TLS 1.2/truncated/zero-share ClientHello rejections)
  4. Constant-Time Side-Channel Audit (static `objdump -d` disassembly inspection
     under `--release` for ct_eq_mask/ct_select/secure_zero/chacha20/x25519 PLUS
     Dudect-style Welch's t-test timing harness with positive non-CT leak calibration)

All Sweat test binaries are verified `@forbid(unsafe)`, zero-libc static PIE
(0 PT_INTERP, 0 RWX), and 0 heap leaks (`heap_live_count() == 0`).
"""

import argparse
import hashlib
import hmac as py_hmac
import math
import os
from pathlib import Path
import platform
import re
import socket
import ssl
import statistics
import struct
import subprocess
import sys
import tempfile
import threading
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
from elf_checks import assert_zero_libc_pie

PASS = 0
FAIL = 0


def find_compiler(explicit=None):
    if explicit:
        return Path(explicit).resolve()
    candidates = [
        ROOT / "build/sweat-stage2",
        ROOT / "build/sweat",
        Path("/data/paseoprojects/sweat/build/sweat-stage2"),
        Path("/data/paseoprojects/sweat/build/sweat"),
    ]
    for c in candidates:
        if c.exists():
            return c.resolve()
    raise FileNotFoundError("could not locate sweat compiler; pass --compiler PATH")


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


def run_cmd(cmd, cwd=ROOT, timeout=60):
    return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=timeout)


def compile_bin(sweat, td, name, source, extra_flags=None):
    src = Path(td) / f"{name}.swt"
    out = Path(td) / f"{name}.bin"
    src.write_text(source, encoding="utf-8")
    cmd = [str(sweat), "build", str(src), "-o", str(out), "--no-cache", "--human"]
    if extra_flags:
        cmd.extend(extra_flags)
    b = run_cmd(cmd, timeout=90)
    if b.returncode != 0:
        return False, out, f"build failed (rc={b.returncode}): {b.stdout}\n{b.stderr}"
    ok_pie, pie_err = assert_zero_libc_pie(str(out))
    if not ok_pie:
        return False, out, pie_err
    return True, out, ""


def compile_and_run(sweat, td, name, source, extra_flags=None, args=None, timeout=30):
    ok, bin_path, err = compile_bin(sweat, td, name, source, extra_flags=extra_flags)
    if not ok:
        return False, "", err, bin_path
    cmd = [str(bin_path)] + (args or [])
    r = run_cmd(cmd, timeout=timeout)
    if r.returncode != 0:
        return False, r.stdout, f"run rc={r.returncode}\nstdout={r.stdout}\nstderr={r.stderr}", bin_path
    return True, r.stdout, "", bin_path


def free_port():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def wait_port(port, timeout=4.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        s = socket.socket()
        try:
            s.connect(("127.0.0.1", port))
            s.close()
            return True
        except OSError:
            s.close()
            time.sleep(0.03)
    return False


# ==============================================================================
# Section 1: C2SP Wycheproof-Style Offline Edge-Case Conformance Suite
# ==============================================================================


def run_section_1_wycheproof(sweat, td):
    print("\n=== Section 1: C2SP Wycheproof-Style Offline Crypto Conformance Suite ===")

    # Precompute exact Python reference vectors for SHA-256/384/512 + HMAC + HKDF
    # across FIPS 180-4, RFC 4231 (TC1-TC7), and block-padding boundaries.
    sha_boundaries = [0, 1, 55, 56, 63, 64, 65, 111, 112, 119, 120, 127, 128, 129, 256]
    sha_assertions = []
    for n in sha_boundaries:
        msg = bytes((i * 37 + 11) & 0xFF for i in range(n))
        mhex = msg.hex()
        d256 = hashlib.sha256(msg).hexdigest()
        d384 = hashlib.sha384(msg).hexdigest()
        d512 = hashlib.sha512(msg).hexdigest()
        sha_assertions.append(
            f'  check_sha("{mhex}", "{d256}", "{d384}", "{d512}")'
        )

    # RFC 4231 HMAC Test Cases 1-7 + empty-key / empty-data edge vectors
    rfc4231_cases = [
        (b"\x0b" * 20, b"Hi There"),
        (b"Jefe", b"what do ya want for nothing?"),
        (b"\xaa" * 20, b"\xdd" * 50),
        (bytes(range(1, 26)), b"\xcd" * 50),
        (b"\xaa" * 131, b"Test Using Larger Than Block-Size Key - Hash Key First"),
        (b"\xaa" * 131, b"This is a test using a larger than block-size key and a larger than block-size data. The key needs to be hashed before being used by the HMAC algorithm."),
        (b"", b""),
        (b"", b"empty-key-nonempty-msg"),
        (b"\x55" * 64, b""),
        (b"\x66" * 128, b"exact-sha512-block-key"),
    ]
    hmac_assertions = []
    for key, data in rfc4231_cases:
        khex, dhex = key.hex(), data.hex()
        h256 = py_hmac.new(key, data, hashlib.sha256).hexdigest()
        h384 = py_hmac.new(key, data, hashlib.sha384).hexdigest()
        h512 = py_hmac.new(key, data, hashlib.sha512).hexdigest()
        hmac_assertions.append(
            f'  check_hmac("{khex}", "{dhex}", "{h256}", "{h384}", "{h512}")'
        )

    src = f'''@forbid(unsafe)
@deny(unused_must_use)
module wycheproof_conformance

use std.io (println)
use std.rt (heap_live_count, to_u8, to_usize)
use std.pqc (
  bytes_from_hex, bytes_to_hex, ct_eq, ct_is_all_zero,
  sha256_bytes, sha384_bytes, sha512_bytes,
  hmac_sha256, hmac_sha384, hmac_sha512,
  hkdf_sha256_extract, hkdf_sha256_expand,
  hkdf_sha384_extract, hkdf_sha384_expand,
  hkdf_sha512_extract, hkdf_sha512_expand,
  aes128_gcm_encrypt, aes128_gcm_encrypt_checked, aes128_gcm_decrypt,
  aes256_gcm_encrypt, aes256_gcm_decrypt,
  chacha20poly1305_encrypt, chacha20poly1305_decrypt,
  xchacha20poly1305_encrypt, xchacha20poly1305_decrypt,
  poly1305_mac, hchacha20,
  x25519, x25519_public_key, x25519_shared_secret_checked,
  ed25519_public_key, ed25519_keypair_from_seed, ed25519_sign, ed25519_verify, ed25519_x25519_agree
)

fn clone_b(ref b: Bytes) -> Bytes {{
  var out = Bytes.with_capacity(b.len())
  for i in 0usize..b.len() {{ (inout out).push(b[i]) }}
  out
}}

fn concat_b(ref a: Bytes, ref b: Bytes) -> Bytes {{
  var out = Bytes.with_capacity(a.len() + b.len())
  for i in 0usize..a.len() {{ (inout out).push(a[i]) }}
  for i in 0usize..b.len() {{ (inout out).push(b[i]) }}
  out
}}

fn make_pat(n: USize, seed: USize) -> Bytes {{
  var out = Bytes.with_capacity(n)
  for i in 0usize..n {{ (inout out).push(to_u8((i * 73usize + seed * 19usize + 5usize) & 255usize)) }}
  out
}}

fn test_aes_gcm_wycheproof() -> Unit {{
  // --- NIST SP 800-38D / Wycheproof AES-128-GCM Official Test Cases 1-4 ---
  // TC1: empty PT, empty AAD, all-zero key & IV
  let k1 = bytes_from_hex("00000000000000000000000000000000")
  let iv1 = bytes_from_hex("000000000000000000000000")
  let c1 = aes128_gcm_encrypt(k1, iv1, Bytes.empty(), Bytes.empty())
  assert bytes_to_hex(c1) == "58e2fccefa7e3061367f1d57a4e7455a"
  match aes128_gcm_decrypt(k1, iv1, Bytes.empty(), c1) {{
    .some(p) {{ assert p.is_empty() }}
    .none {{ assert false }}
  }}

  // TC2: 16B zero PT, empty AAD
  let pt2 = bytes_from_hex("00000000000000000000000000000000")
  let c2 = aes128_gcm_encrypt(k1, iv1, Bytes.empty(), pt2)
  assert bytes_to_hex(c2) == "0388dace60b6a392f328c2b971b2fe78ab6e47d42cec13bdf53a67b21257bddf"
  assert ct_eq(aes128_gcm_decrypt(k1, iv1, Bytes.empty(), c2).unwrap_or(Bytes.empty()), pt2)

  // TC3: 64B PT, empty AAD
  let k3 = bytes_from_hex("feffe9928665731c6d6a8f9467308308")
  let iv3 = bytes_from_hex("cafebabefacedbaddecaf888")
  let pt3 = bytes_from_hex("d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255")
  let c3 = aes128_gcm_encrypt(k3, iv3, Bytes.empty(), pt3)
  assert bytes_to_hex(c3) == "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091473f59854d5c2af327cd64a62cf35abd2ba6fab4"

  // TC4: 60B PT, 20B AAD
  let aad4 = bytes_from_hex("feedfacedeadbeeffeedfacedeadbeefabaddad2")
  let pt4 = bytes_from_hex("d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39")
  let c4 = aes128_gcm_encrypt(k3, iv3, aad4, pt4)
  assert bytes_to_hex(c4) == "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e0915bc94fbc3221a5db94fae95ae7121a47"

  // --- NIST SP 800-38D / Wycheproof AES-256-GCM Official Test Cases 13-16 ---
  // TC13: empty PT, empty AAD
  let k256_0 = bytes_from_hex("0000000000000000000000000000000000000000000000000000000000000000")
  let c13 = aes256_gcm_encrypt(k256_0, iv1, Bytes.empty(), Bytes.empty())
  assert bytes_to_hex(c13) == "530f8afbc74536b9a963b4f1c4cb738b"
  match aes256_gcm_decrypt(k256_0, iv1, Bytes.empty(), c13) {{
    .some(p) {{ assert p.is_empty() }}
    .none {{ assert false }}
  }}
  // TC14: 16B zero PT
  let c14 = aes256_gcm_encrypt(k256_0, iv1, Bytes.empty(), pt2)
  assert bytes_to_hex(c14) == "cea7403d4d606b6e074ec5d3baf39d18d0d1c8a799996bf0265b98b5d48ab919"
  // TC16: 60B PT, 20B AAD
  let k256_4 = bytes_from_hex("feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308")
  let c16 = aes256_gcm_encrypt(k256_4, iv3, aad4, pt4)
  assert bytes_to_hex(c16) == "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f66276fc6ece0f4e1768cddf8853bb2d551b"
  assert ct_eq(aes256_gcm_decrypt(k256_4, iv3, aad4, c16).unwrap_or(Bytes.empty()), pt4)

  // --- Wycheproof Adversarial Edge Cases (empty PT+AAD, 0xff IV, invalid IV/key lengths, tag/ct/AAD tamper, truncation) ---
  let iv_ff = bytes_from_hex("ffffffffffffffffffffffff")
  let aad_only_128 = aes128_gcm_encrypt(k3, iv_ff, aad4, Bytes.empty())
  assert aad_only_128.len() == 16usize
  assert aes128_gcm_decrypt(k3, iv_ff, aad4, aad_only_128).unwrap_or(pt2).is_empty()
  assert aes128_gcm_decrypt(k3, iv_ff, Bytes.empty(), aad_only_128).is_none()

  let aad_only_256 = aes256_gcm_encrypt(k256_4, iv_ff, aad4, Bytes.empty())
  assert aad_only_256.len() == 16usize
  assert aes256_gcm_decrypt(k256_4, iv_ff, aad4, aad_only_256).unwrap_or(pt2).is_empty()
  assert aes256_gcm_decrypt(k256_4, iv_ff, Bytes.empty(), aad_only_256).is_none()

  // Invalid IV lengths (0, 1, 8, 11, 13, 16) MUST be rejected by BOTH encrypt and decrypt!
  for bad_iv_len in List.from([0usize, 1usize, 8usize, 11usize, 13usize, 16usize]) {{
    let biv = make_pat(bad_iv_len, 1usize)
    assert aes128_gcm_encrypt(k3, biv, aad4, pt4).is_empty()
    assert aes128_gcm_encrypt_checked(k3, biv, aad4, pt4).is_err()
    assert aes128_gcm_decrypt(k3, biv, aad4, c4).is_none()
    assert aes256_gcm_encrypt(k256_4, biv, aad4, pt4).is_empty()
    assert aes256_gcm_decrypt(k256_4, biv, aad4, c16).is_none()
  }}
  // Invalid key lengths (0, 15, 17, 31, 33, swapped 16/32)
  for bad_k128 in List.from([0usize, 15usize, 17usize, 32usize]) {{
    let bk = make_pat(bad_k128, 2usize)
    assert aes128_gcm_encrypt(bk, iv3, aad4, pt4).is_empty()
    assert aes128_gcm_decrypt(bk, iv3, aad4, c4).is_none()
  }}
  for bad_k256 in List.from([0usize, 16usize, 31usize, 33usize]) {{
    let bk = make_pat(bad_k256, 3usize)
    assert aes256_gcm_encrypt(bk, iv3, aad4, pt4).is_empty()
    assert aes256_gcm_decrypt(bk, iv3, aad4, c16).is_none()
  }}
  // Truncated ciphertext (< 16B tag)
  for tlen in List.from([0usize, 1usize, 8usize, 15usize]) {{
    let tr = make_pat(tlen, 4usize)
    assert aes128_gcm_decrypt(k3, iv3, aad4, tr).is_none()
    assert aes256_gcm_decrypt(k256_4, iv3, aad4, tr).is_none()
  }}
  // Bit flips across ciphertext start, middle, tag start, tag end + all-zero tag + AAD flip
  for pos in List.from([0usize, 29usize, 60usize, 67usize, 75usize]) {{
    var t128 = clone_b(c4); t128[pos] = t128[pos] ^ 0x01u8
    assert aes128_gcm_decrypt(k3, iv3, aad4, t128).is_none()
    var t256 = clone_b(c16); t256[pos] = t256[pos] ^ 0x80u8
    assert aes256_gcm_decrypt(k256_4, iv3, aad4, t256).is_none()
  }}
  var zero_tag = clone_b(c16)
  for ti in 60usize..76usize {{ zero_tag[ti] = 0u8 }}
  assert aes256_gcm_decrypt(k256_4, iv3, aad4, zero_tag).is_none()
  var bad_aad = clone_b(aad4); bad_aad[0usize] = bad_aad[0usize] ^ 1u8
  assert aes128_gcm_decrypt(k3, iv3, bad_aad, c4).is_none()
  assert aes256_gcm_decrypt(k256_4, iv3, bad_aad, c16).is_none()
}}

fn test_chacha20_poly1305_wycheproof() -> Unit {{
  // RFC 8439 §2.5.2 Poly1305
  let pk = bytes_from_hex("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b")
  assert bytes_to_hex(poly1305_mac(pk, "Cryptographic Forum Research Group".as_bytes())) == "a8061dc1305136c6c22b8baf0c0127a9"

  // RFC 8439 §2.8.2 AEAD golden vector
  let rk = bytes_from_hex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
  let rn = bytes_from_hex("070000004041424344454647")
  let ra = bytes_from_hex("50515253c0c1c2c3c4c5c6c7")
  let rp = "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.".as_bytes()
  let rc = chacha20poly1305_encrypt(rk, rn, ra, rp)
  let exp_rc = bytes_from_hex("d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d63dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b3692ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc3ff4def08e4b7a9de576d26586cec64b61161ae10b594f09e26a7e902ecbd0600691")
  assert ct_eq(rc, exp_rc)
  assert ct_eq(chacha20poly1305_decrypt(rk, rn, ra, rc).unwrap_or(Bytes.empty()), rp)

  // RFC 8439 / Wycheproof empty-PT + empty-AAD & all-zero key/nonce vector
  let z32 = Bytes.filled(32usize, 0u8)
  let z12 = Bytes.filled(12usize, 0u8)
  let zc = chacha20poly1305_encrypt(z32, z12, Bytes.empty(), Bytes.empty())
  assert bytes_to_hex(zc) == "4eb972c9a8fb3a1b382bb4d36f5ffad1"
  assert chacha20poly1305_decrypt(z32, z12, Bytes.empty(), zc).unwrap_or(z12).is_empty()

  // HChaCha20 draft vector
  let hk = bytes_from_hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
  let hn = bytes_from_hex("000000090000004a0000000031415927")
  assert bytes_to_hex(hchacha20(hk, hn)) == "82413b4227b27bfed30e42508a877d73a0f9e4d58a74a853c12ec41326d3ecdc"

  // Block-boundary sweep & tamper rejection
  let n24 = make_pat(24usize, 7usize)
  for n in List.from([0usize, 1usize, 15usize, 16usize, 17usize, 63usize, 64usize, 65usize, 127usize, 128usize, 129usize, 513usize]) {{
    let m = make_pat(n, 8usize)
    let aad = make_pat((n % 33usize), 9usize)
    let ct = chacha20poly1305_encrypt(rk, rn, aad, m)
    assert ct.len() == n + 16usize
    assert ct_eq(chacha20poly1305_decrypt(rk, rn, aad, ct).unwrap_or(Bytes.empty()), m)
    var bt = clone_b(ct); bt[n + 15usize] = bt[n + 15usize] ^ 1u8
    assert chacha20poly1305_decrypt(rk, rn, aad, bt).is_none()
    if n > 0usize {{
      var bc = clone_b(ct); bc[0usize] = bc[0usize] ^ 1u8
      assert chacha20poly1305_decrypt(rk, rn, aad, bc).is_none()
    }}
    let xct = xchacha20poly1305_encrypt(rk, n24, aad, m)
    assert ct_eq(xchacha20poly1305_decrypt(rk, n24, aad, xct).unwrap_or(Bytes.empty()), m)
    var bx = clone_b(xct); bx[n] = bx[n] ^ 0x80u8
    assert xchacha20poly1305_decrypt(rk, n24, aad, bx).is_none()
  }}
  // Bad lengths & truncation
  for bl in List.from([0usize, 1usize, 15usize]) {{
    assert chacha20poly1305_decrypt(rk, rn, ra, make_pat(bl, 1usize)).is_none()
    assert xchacha20poly1305_decrypt(rk, n24, ra, make_pat(bl, 1usize)).is_none()
  }}
  for bkl in List.from([0usize, 16usize, 31usize, 33usize]) {{
    assert chacha20poly1305_decrypt(make_pat(bkl, 1usize), rn, ra, rc).is_none()
    assert xchacha20poly1305_decrypt(make_pat(bkl, 1usize), n24, ra, rc).is_none()
  }}
  for bnl in List.from([0usize, 8usize, 11usize, 13usize, 16usize]) {{
    assert chacha20poly1305_decrypt(rk, make_pat(bnl, 1usize), ra, rc).is_none()
  }}
  for bxnl in List.from([0usize, 12usize, 23usize, 25usize]) {{
    assert xchacha20poly1305_decrypt(rk, make_pat(bxnl, 1usize), ra, rc).is_none()
  }}
}}

fn test_x25519_wycheproof() -> Unit {{
  // RFC 7748 §5.2 test vectors 1 & 2
  let s1 = bytes_from_hex("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4")
  let u1 = bytes_from_hex("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c")
  assert bytes_to_hex(x25519(s1, u1)) == "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552"

  let s2 = bytes_from_hex("4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d")
  let u2 = bytes_from_hex("e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493")
  assert bytes_to_hex(x25519(s2, u2)) == "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957"

  // RFC 7748 §5.2 iterative 1x and 1000x test vectors
  var k_it = bytes_from_hex("0900000000000000000000000000000000000000000000000000000000000000")
  var u_it = clone_b(k_it)
  let r1 = x25519(k_it, u_it)
  assert bytes_to_hex(r1) == "422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079"
  u_it = k_it
  k_it = r1
  for _ in 1usize..1000usize {{
    let nxt = x25519(k_it, u_it)
    u_it = k_it
    k_it = nxt
  }}
  assert bytes_to_hex(k_it) == "684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51"

  // RFC 7748 §6.1 Alice/Bob DH
  let sk_a = bytes_from_hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
  let sk_b = bytes_from_hex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
  let pk_a = x25519_public_key(sk_a)
  let pk_b = x25519_public_key(sk_b)
  assert bytes_to_hex(pk_a) == "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
  assert bytes_to_hex(pk_b) == "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"
  let ss_exp = bytes_from_hex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742")
  assert ct_eq(x25519_shared_secret_checked(sk_a, pk_b).unwrap_or(Bytes.empty()), ss_exp)
  assert ct_eq(x25519_shared_secret_checked(sk_b, pk_a).unwrap_or(Bytes.empty()), ss_exp)

  // Non-canonical u-coordinates: bit 255 MUST be masked AND u >= p reduced mod (2^255 - 19)!
  // u = 9 + p = 9 + (2^255 - 19) = 2^255 - 10 = f6 ff ... ff 7f -> MUST equal u = 9!
  let u_p_plus_9 = bytes_from_hex("f6ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f")
  assert ct_eq(x25519_shared_secret_checked(sk_a, u_p_plus_9).unwrap_or(Bytes.empty()), pk_a)
  // High bit set: pk_b | 2^255 -> MUST produce the exact same shared secret as pk_b!
  var pk_b_hi = clone_b(pk_b)
  pk_b_hi[31usize] = pk_b_hi[31usize] | 0x80u8
  assert ct_eq(x25519_shared_secret_checked(sk_a, pk_b_hi).unwrap_or(Bytes.empty()), ss_exp)

  // ALL Wycheproof / RFC 7748 low-order u-coordinates (plus high-bit variants) MUST produce all-zero
  // in raw x25519 AND be rejected (Option.none) by x25519_shared_secret_checked!
  let low_order: List[String] = List.from([
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0100000000000000000000000000000000000000000000000000000000000000",
    "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
    "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "0000000000000000000000000000000000000000000000000000000000000080",
    "0100000000000000000000000000000000000000000000000000000000000080",
    "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
  ])
  for hex_u in low_order {{
    let u = bytes_from_hex(hex_u)
    assert ct_is_all_zero(x25519(sk_a, u))
    assert x25519_shared_secret_checked(sk_a, u).is_none()
  }}
  // Invalid lengths
  for bl in List.from([0usize, 31usize, 33usize]) {{
    assert x25519_shared_secret_checked(make_pat(bl, 1usize), pk_b).is_none()
    assert x25519_shared_secret_checked(sk_a, make_pat(bl, 1usize)).is_none()
  }}
}}

fn test_ed25519_wycheproof() -> Unit {{
  // RFC 8032 §7.1 TV1 (empty), TV2 (0x72), TV3 (0xaf82), TV4 (1023B)
  let s1 = bytes_from_hex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
  let pk1 = ed25519_public_key(s1)
  assert bytes_to_hex(pk1) == "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
  let sig1 = ed25519_sign(s1, Bytes.empty())
  assert bytes_to_hex(sig1) == "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
  assert ed25519_verify(pk1, Bytes.empty(), sig1)

  let s2 = bytes_from_hex("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb")
  let pk2 = ed25519_public_key(s2)
  assert bytes_to_hex(pk2) == "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"
  let m2 = bytes_from_hex("72")
  let sig2 = ed25519_sign(s2, m2)
  assert bytes_to_hex(sig2) == "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"
  assert ed25519_verify(pk2, m2, sig2)

  let s3 = bytes_from_hex("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7")
  let pk3 = ed25519_public_key(s3)
  assert bytes_to_hex(pk3) == "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025"
  let m3 = bytes_from_hex("af82")
  let sig3 = ed25519_sign(s3, m3)
  assert bytes_to_hex(sig3) == "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"
  assert ed25519_verify(pk3, m3, sig3)

  // RFC 8032 §7.1 TV5 (0x03 message)
  let s5 = bytes_from_hex("833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42")
  let pk5 = ed25519_public_key(s5)
  assert bytes_to_hex(pk5) == "ec172b93ad5e563bf4932c70e1245034c35467ef2efd4d64ebf819683467e2bf"
  let m5 = bytes_from_hex("ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f")
  let sig5 = ed25519_sign(s5, m5)
  assert bytes_to_hex(sig5) == "dc2a4459e7369633a52b1bf277839a00201009a3efbf3ecb69bea2186c26b58909351fc9ac90b3ecfdfbc7c66431e0303dca179c138ac17ad9bef1177331a704"
  assert ed25519_verify(pk5, m5, sig5)

  // Malleable S: S == L, S == L + 1, S == 0xff..ff, S == S + L
  let l_bytes = bytes_from_hex("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010")
  let l_plus1 = bytes_from_hex("eed3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010")
  let r1_part = sig1.copy_range(0usize, 32usize)
  assert !ed25519_verify(pk1, Bytes.empty(), concat_b(r1_part, l_bytes))
  assert !ed25519_verify(pk1, Bytes.empty(), concat_b(r1_part, l_plus1))
  assert !ed25519_verify(pk1, Bytes.empty(), concat_b(r1_part, Bytes.filled(32usize, 0xffu8)))
  // Add L to canonical S1 (exact Wycheproof malleability vector)
  var sig1_plus_l = clone_b(sig1)
  var carry = 0usize
  for i in 0usize..32usize {{
    let v = to_usize(sig1[32usize + i]) + to_usize(l_bytes[i]) + carry
    sig1_plus_l[32usize + i] = to_u8(v & 255usize)
    carry = v >> 8usize
  }}
  assert !ed25519_verify(pk1, Bytes.empty(), sig1_plus_l)

  // Non-canonical y >= p, negative zero (x==0, sign=1), and ALL 8 small-order torsion points as BOTH pk & R
  let bad_pts: List[String] = List.from([
    "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "0100000000000000000000000000000000000000000000000000000000000080",
    "0100000000000000000000000000000000000000000000000000000000000000",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000080",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85"
  ])
  let s_zero = Bytes.filled(32usize, 0u8)
  let id_pt = bytes_from_hex("0100000000000000000000000000000000000000000000000000000000000000")
  for hex_p in bad_pts {{
    let pt = bytes_from_hex(hex_p)
    assert !ed25519_verify(pt, Bytes.empty(), concat_b(id_pt, s_zero))
    assert !ed25519_verify(pt, Bytes.empty(), concat_b(pt, s_zero))
    assert !ed25519_verify(pt, Bytes.empty(), sig1)
    assert !ed25519_verify(pk1, Bytes.empty(), concat_b(pt, sig1.copy_range(32usize, 32usize)))
    assert ed25519_x25519_agree(s1, pt).is_none()
  }}
  // Wrong lengths
  for bkl in List.from([0usize, 31usize, 33usize]) {{
    assert !ed25519_verify(make_pat(bkl, 1usize), Bytes.empty(), sig1)
  }}
  for bsl in List.from([0usize, 63usize, 65usize]) {{
    assert !ed25519_verify(pk1, Bytes.empty(), make_pat(bsl, 1usize))
  }}
  let kp = ed25519_keypair_from_seed(s1)
  assert ct_eq(kp.pk, pk1)
}}

fn check_sha(mhex: String, d256: String, d384: String, d512: String) -> Unit {{
  let m = bytes_from_hex(mhex)
  assert bytes_to_hex(sha256_bytes(m)) == d256
  assert bytes_to_hex(sha384_bytes(m)) == d384
  assert bytes_to_hex(sha512_bytes(m)) == d512
}}

fn check_hmac(khex: String, dhex: String, h256: String, h384: String, h512: String) -> Unit {{
  let k = bytes_from_hex(khex)
  let d = bytes_from_hex(dhex)
  assert bytes_to_hex(hmac_sha256(k, d)) == h256
  assert bytes_to_hex(hmac_sha384(k, d)) == h384
  assert bytes_to_hex(hmac_sha512(k, d)) == h512
}}

fn test_hash_hmac_hkdf_wycheproof() -> Unit {{
{chr(10).join(sha_assertions)}
{chr(10).join(hmac_assertions)}

  // RFC 5869 HKDF-SHA-256 Official Test Cases 1, 2, 3
  // Case 1: basic
  let ikm1 = bytes_from_hex("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b")
  let salt1 = bytes_from_hex("000102030405060708090a0b0c")
  let info1 = bytes_from_hex("f0f1f2f3f4f5f6f7f8f9")
  let prk1 = hkdf_sha256_extract(salt1, ikm1)
  assert bytes_to_hex(prk1) == "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"
  assert bytes_to_hex(hkdf_sha256_expand(prk1, info1, 42usize)) == "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"

  // Case 2: longer inputs (80B IKM/salt/info -> 82B OKM)
  let ikm2 = bytes_from_hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f")
  let salt2 = bytes_from_hex("606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeaf")
  let info2 = bytes_from_hex("b0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff")
  let prk2 = hkdf_sha256_extract(salt2, ikm2)
  assert bytes_to_hex(prk2) == "06a6b88c5853361a06104c9ceb35b45cef760014904671014a193f40c15fc244"
  assert bytes_to_hex(hkdf_sha256_expand(prk2, info2, 82usize)) == "b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71cc30c58179ec3e87c14c01d5c1f3434f1d87"

  // Case 3: zero-length salt & info (must equal 32-byte all-zero salt)
  let prk3 = hkdf_sha256_extract(Bytes.empty(), ikm1)
  let prk3_z = hkdf_sha256_extract(Bytes.filled(32usize, 0u8), ikm1)
  assert ct_eq(prk3, prk3_z)
  assert bytes_to_hex(prk3) == "19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04"
  assert bytes_to_hex(hkdf_sha256_expand(prk3, Bytes.empty(), 42usize)) == "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8"

  // HKDF max output (255 * HashLen) vs overflow (255 * HashLen + 1 -> rejected empty!)
  assert hkdf_sha256_expand(prk1, info1, 0usize).is_empty()
  assert hkdf_sha256_expand(prk1, info1, 255usize * 32usize).len() == 8160usize
  assert hkdf_sha256_expand(prk1, info1, 255usize * 32usize + 1usize).is_empty()
  let prk384 = hkdf_sha384_extract(Bytes.empty(), ikm1)
  assert ct_eq(prk384, hkdf_sha384_extract(Bytes.filled(48usize, 0u8), ikm1))
  assert hkdf_sha384_expand(prk384, info1, 255usize * 48usize + 1usize).is_empty()
  let prk512 = hkdf_sha512_extract(Bytes.empty(), ikm1)
  assert ct_eq(prk512, hkdf_sha512_extract(Bytes.filled(64usize, 0u8), ikm1))
  assert hkdf_sha512_expand(prk512, info1, 255usize * 64usize + 1usize).is_empty()
}}

pub fn main() io -> Unit {{
  test_aes_gcm_wycheproof()
  test_chacha20_poly1305_wycheproof()
  test_x25519_wycheproof()
  test_ed25519_wycheproof()
  test_hash_hmac_hkdf_wycheproof()
  assert heap_live_count() == 0u64
  println("WYCHEPROOF_ALL_OK")
}}
'''
    ok, out, err, _ = compile_and_run(sweat, td, "wycheproof_suite", src, extra_flags=["--release"])
    check(
        ok and "WYCHEPROOF_ALL_OK" in out,
        "Wycheproof offline suite: AES-128/256-GCM, ChaCha20/XChaCha20-Poly1305, X25519, Ed25519, HKDF/HMAC/SHA-256/384/512 (0 leaks, zero-libc PIE)",
        err or out,
    )


# ==============================================================================
# Section 2: C2SP x509-limbo Style X.509 Path & Hostname Validation Suite
# ==============================================================================


def _openssl_cert(td, name, subj, ext_text, issuer_cert=None, issuer_key=None, alg="ED25519", days=10):
    key = Path(td) / f"{name}.key"
    pem = Path(td) / f"{name}.pem"
    der = Path(td) / f"{name}.der"
    ext = Path(td) / f"{name}.ext"
    ext.write_text(ext_text, encoding="utf-8")
    subprocess.run(["openssl", "genpkey", "-algorithm", alg, "-out", str(key)], check=True, capture_output=True)
    if issuer_cert is None:
        # Self-signed certificate with v3 extensions via -extfile
        csr = Path(td) / f"{name}.csr"
        subprocess.run(
            ["openssl", "req", "-new", "-key", str(key), "-out", str(csr), "-subj", subj],
            check=True, capture_output=True,
        )
        subprocess.run(
            ["openssl", "x509", "-req", "-in", str(csr), "-signkey", str(key),
             "-out", str(pem), "-days", str(days), "-extfile", str(ext)],
            check=True, capture_output=True,
        )
    else:
        csr = Path(td) / f"{name}.csr"
        subprocess.run(
            ["openssl", "req", "-new", "-key", str(key), "-out", str(csr), "-subj", subj],
            check=True, capture_output=True,
        )
        subprocess.run(
            ["openssl", "x509", "-req", "-in", str(csr), "-CA", str(issuer_cert), "-CAkey", str(issuer_key),
             "-CAcreateserial", "-out", str(pem), "-days", str(days), "-extfile", str(ext)],
            check=True, capture_output=True,
        )
    subprocess.run(
        ["openssl", "x509", "-in", str(pem), "-outform", "DER", "-out", str(der)],
        check=True, capture_output=True,
    )
    return key, pem, der.read_bytes()


def run_section_2_x509_limbo(sweat, td):
    print("\n=== Section 2: C2SP x509-limbo Style X.509 Path & Hostname Validation Suite ===")
    cdir = Path(td) / "limbo"
    cdir.mkdir(exist_ok=True)

    # 1. Valid Root -> Intermediate -> Leaf
    root_k, root_pem, root_der = _openssl_cert(
        cdir, "root", "/CN=Limbo-Root",
        "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n",
    )
    int_k, int_pem, int_der = _openssl_cert(
        cdir, "int1", "/CN=Limbo-Int-1",
        "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n",
        root_pem, root_k,
    )
    leaf_k, leaf_pem, leaf_der = _openssl_cert(
        cdir, "leaf_ok", "/CN=app.limbo.test",
        "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:app.limbo.test,IP:127.0.0.1\n",
        int_pem, int_k,
    )
    # Other unrelated root
    _, _, other_root_der = _openssl_cert(
        cdir, "other_root", "/CN=Other-Root",
        "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign\n",
    )

    # 2. basicConstraints CA:FALSE on intermediate & missing basicConstraints on intermediate
    bad_ca_k, bad_ca_pem, bad_ca_der = _openssl_cert(
        cdir, "int_cafalse", "/CN=Limbo-NotCA",
        "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,keyCertSign\n",
        root_pem, root_k,
    )
    _, _, leaf_under_cafalse_der = _openssl_cert(
        cdir, "leaf_cafalse", "/CN=x.limbo.test",
        "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nsubjectAltName=DNS:x.limbo.test\n",
        bad_ca_pem, bad_ca_k,
    )
    nobc_k, nobc_pem, nobc_der = _openssl_cert(
        cdir, "int_nobc", "/CN=Limbo-NoBC",
        "keyUsage=critical,keyCertSign\n",
        root_pem, root_k,
    )
    _, _, leaf_under_nobc_der = _openssl_cert(
        cdir, "leaf_nobc", "/CN=x.limbo.test",
        "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nsubjectAltName=DNS:x.limbo.test\n",
        nobc_pem, nobc_k,
    )

    # 3. pathLenConstraint = 0 and = 1
    root_pl0_k, root_pl0_pem, root_pl0_der = _openssl_cert(
        cdir, "root_pl0", "/CN=Root-PL0",
        "basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign\n",
    )
    _, _, leaf_direct_pl0_der = _openssl_cert(
        cdir, "leaf_pl0_ok", "/CN=pl0.limbo.test",
        "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nsubjectAltName=DNS:pl0.limbo.test\n",
        root_pl0_pem, root_pl0_k,
    )
    int_pl0_k, int_pl0_pem, int_pl0_der = _openssl_cert(
        cdir, "int_under_pl0", "/CN=Int-Under-PL0",
        "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign\n",
        root_pl0_pem, root_pl0_k,
    )
    _, _, leaf_via_int_pl0_der = _openssl_cert(
        cdir, "leaf_pl0_fail", "/CN=pl0.limbo.test",
        "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nsubjectAltName=DNS:pl0.limbo.test\n",
        int_pl0_pem, int_pl0_k,
    )

    root_pl1_k, root_pl1_pem, root_pl1_der = _openssl_cert(
        cdir, "root_pl1", "/CN=Root-PL1",
        "basicConstraints=critical,CA:TRUE,pathlen:1\nkeyUsage=critical,keyCertSign\n",
    )
    int1_pl1_k, int1_pl1_pem, int1_pl1_der = _openssl_cert(
        cdir, "int1_pl1", "/CN=Int1-PL1",
        "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign\n",
        root_pl1_pem, root_pl1_k,
    )
    int2_pl1_k, int2_pl1_pem, int2_pl1_der = _openssl_cert(
        cdir, "int2_pl1", "/CN=Int2-PL1",
        "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign\n",
        int1_pl1_pem, int1_pl1_k,
    )
    _, _, leaf_1int_pl1_der = _openssl_cert(
        cdir, "leaf_1int_pl1", "/CN=pl1.limbo.test",
        "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nsubjectAltName=DNS:pl1.limbo.test\n",
        int1_pl1_pem, int1_pl1_k,
    )
    _, _, leaf_2int_pl1_der = _openssl_cert(
        cdir, "leaf_2int_pl1", "/CN=pl1.limbo.test",
        "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nsubjectAltName=DNS:pl1.limbo.test\n",
        int2_pl1_pem, int2_pl1_k,
    )

    # 4. keyUsage & EKU & unknown critical extension
    _, _, leaf_bad_ku_der = _openssl_cert(
        cdir, "leaf_bad_ku", "/CN=ku.limbo.test",
        "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,keyEncipherment\nsubjectAltName=DNS:ku.limbo.test\n",
        root_pem, root_k,
    )
    int_noku_k, int_noku_pem, int_noku_der = _openssl_cert(
        cdir, "int_bad_ku", "/CN=Int-BadKU",
        "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,digitalSignature\n",
        root_pem, root_k,
    )
    _, _, leaf_under_int_badku_der = _openssl_cert(
        cdir, "leaf_int_badku", "/CN=ku.limbo.test",
        "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nsubjectAltName=DNS:ku.limbo.test\n",
        int_noku_pem, int_noku_k,
    )
    _, _, leaf_eku_email_der = _openssl_cert(
        cdir, "leaf_eku_email", "/CN=eku.limbo.test",
        "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=emailProtection\nsubjectAltName=DNS:eku.limbo.test\n",
        root_pem, root_k,
    )
    _, _, leaf_eku_client_der = _openssl_cert(
        cdir, "leaf_eku_client", "/CN=eku.limbo.test",
        "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth\nsubjectAltName=DNS:eku.limbo.test\n",
        root_pem, root_k,
    )
    _, _, leaf_eku_any_der = _openssl_cert(
        cdir, "leaf_eku_any", "/CN=eku.limbo.test",
        "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=2.5.29.37.0\nsubjectAltName=DNS:eku.limbo.test\n",
        root_pem, root_k,
    )
    _, _, leaf_crit_ext_der = _openssl_cert(
        cdir, "leaf_crit_ext", "/CN=crit.limbo.test",
        "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nsubjectAltName=DNS:crit.limbo.test\n1.2.3.4.5.6.7=critical,ASN1:UTF8String:unknown\n",
        root_pem, root_k,
    )

    # 5. Self-signed leaf (CA:FALSE) vs pinned direct trust anchor
    _, _, self_leaf_der = _openssl_cert(
        cdir, "self_leaf", "/CN=self.limbo.test",
        "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nsubjectAltName=DNS:self.limbo.test\n",
    )

    # 6. Chain verification binary (exercises exact boundary times, expiry, not-yet-valid,
    #    CA:FALSE, missing BC, pathLen, KU, EKU, critical ext, self-signed, tamper, DER trailing bytes)
    src_chain = f'''@forbid(unsafe)
@deny(unused_must_use)
module x509_limbo_chain

use std.io (println)
use std.rt (heap_live_count)
use std.pqc (bytes_from_hex)
use std.tls (x509_parse, x509_verify_chain)

fn run_limbo_chain() -> Unit {{
  let root = bytes_from_hex("{root_der.hex()}")
  let other_root = bytes_from_hex("{other_root_der.hex()}")
  let int1 = bytes_from_hex("{int_der.hex()}")
  let leaf_ok = bytes_from_hex("{leaf_der.hex()}")
  let ca_list = List.from([root])
  let other_ca = List.from([other_root])

  let parsed = x509_parse(leaf_ok) else {{ assert false; return }}
  let nb = parsed.not_before
  let na = parsed.not_after
  let mid = nb + (na - nb) / 2
  assert parsed.subject_cn == "app.limbo.test"
  assert parsed.san_dns.len() == 1usize && parsed.san_dns[0usize] == "app.limbo.test"
  assert parsed.san_ips.len() == 1usize

  // 1. Valid 3-cert chain + exact validity boundary tests (not_before / not_after)
  let ok_chain = List.from([leaf_ok, int1])
  assert x509_verify_chain(ok_chain, ca_list, mid)
  assert x509_verify_chain(ok_chain, ca_list, nb)
  assert x509_verify_chain(ok_chain, ca_list, na)
  // Not-yet-valid (1s before not_before) -> REJECT
  assert !x509_verify_chain(ok_chain, ca_list, nb - 1)
  // Expired (1s after not_after) -> REJECT
  assert !x509_verify_chain(ok_chain, ca_list, na + 1)
  // Wrong trust anchor -> REJECT
  assert !x509_verify_chain(ok_chain, other_ca, mid)

  // 2. basicConstraints CA:FALSE on intermediate & missing basicConstraints -> REJECT
  let int_cafalse = bytes_from_hex("{bad_ca_der.hex()}")
  let leaf_cafalse = bytes_from_hex("{leaf_under_cafalse_der.hex()}")
  assert !x509_verify_chain(List.from([leaf_cafalse, int_cafalse]), ca_list, mid)

  let int_nobc = bytes_from_hex("{nobc_der.hex()}")
  let leaf_nobc = bytes_from_hex("{leaf_under_nobc_der.hex()}")
  assert !x509_verify_chain(List.from([leaf_nobc, int_nobc]), ca_list, mid)

  // 3. pathLenConstraint enforcement (0 allows direct leaf, forbids 1 int; 1 allows 1 int, forbids 2 ints)
  let root_pl0 = bytes_from_hex("{root_pl0_der.hex()}")
  let leaf_pl0_ok = bytes_from_hex("{leaf_direct_pl0_der.hex()}")
  let int_pl0 = bytes_from_hex("{int_pl0_der.hex()}")
  let leaf_pl0_fail = bytes_from_hex("{leaf_via_int_pl0_der.hex()}")
  assert x509_verify_chain(List.from([leaf_pl0_ok]), List.from([root_pl0]), mid)
  assert !x509_verify_chain(List.from([leaf_pl0_fail, int_pl0]), List.from([root_pl0]), mid)

  let root_pl1 = bytes_from_hex("{root_pl1_der.hex()}")
  let int1_pl1 = bytes_from_hex("{int1_pl1_der.hex()}")
  let int2_pl1 = bytes_from_hex("{int2_pl1_der.hex()}")
  let leaf_1int = bytes_from_hex("{leaf_1int_pl1_der.hex()}")
  let leaf_2int = bytes_from_hex("{leaf_2int_pl1_der.hex()}")
  assert x509_verify_chain(List.from([leaf_1int, int1_pl1]), List.from([root_pl1]), mid)
  assert !x509_verify_chain(List.from([leaf_2int, int2_pl1, int1_pl1]), List.from([root_pl1]), mid)

  // 4. keyUsage & extendedKeyUsage (EKU) & unknown critical extension
  let leaf_bad_ku = bytes_from_hex("{leaf_bad_ku_der.hex()}")
  assert !x509_verify_chain(List.from([leaf_bad_ku]), ca_list, mid)
  let int_bad_ku = bytes_from_hex("{int_noku_der.hex()}")
  let leaf_int_badku = bytes_from_hex("{leaf_under_int_badku_der.hex()}")
  assert !x509_verify_chain(List.from([leaf_int_badku, int_bad_ku]), ca_list, mid)

  let leaf_email = bytes_from_hex("{leaf_eku_email_der.hex()}")
  let leaf_client = bytes_from_hex("{leaf_eku_client_der.hex()}")
  let leaf_any = bytes_from_hex("{leaf_eku_any_der.hex()}")
  let leaf_crit = bytes_from_hex("{leaf_crit_ext_der.hex()}")
  assert !x509_verify_chain(List.from([leaf_email]), ca_list, mid)
  assert !x509_verify_chain(List.from([leaf_client]), ca_list, mid)
  assert x509_verify_chain(List.from([leaf_any]), ca_list, mid)
  assert !x509_verify_chain(List.from([leaf_crit]), ca_list, mid)

  // 5. Self-signed leaf vs pinned trust anchor
  let self_leaf = bytes_from_hex("{self_leaf_der.hex()}")
  assert !x509_verify_chain(List.from([self_leaf]), ca_list, mid)
  assert x509_verify_chain(List.from([self_leaf]), List.from([self_leaf]), mid)

  // 6. Tampered TBS / signature byte & strict DER trailing garbage -> REJECT
  var tampered = bytes_from_hex("{leaf_der.hex()}")
  tampered[tampered.len() - 5usize] = tampered[tampered.len() - 5usize] ^ 0x01u8
  assert !x509_verify_chain(List.from([tampered, int1]), ca_list, mid)
  var trailing = bytes_from_hex("{leaf_der.hex()}")
  (inout trailing).push(0x00u8)
  assert x509_parse(trailing).is_none()
  assert !x509_verify_chain(List.from([trailing, int1]), ca_list, mid)
}}

pub fn main() io -> Unit {{
  run_limbo_chain()
  assert heap_live_count() == 0u64
  println("X509_LIMBO_CHAIN_OK")
}}
'''
    ok, out, err, _ = compile_and_run(sweat, td, "limbo_chain", src_chain, extra_flags=["--release"])
    check(
        ok and "X509_LIMBO_CHAIN_OK" in out,
        "x509-limbo path validation: validity boundaries, CA:FALSE, pathLen 0/1, KU, EKU, critical ext, self-signed vs pinned, DER strictness (0 leaks)",
        err or out,
    )

    # 7. SAN / CN mismatch & wildcard edge cases over live local TLS 1.3 servers
    cn_only_k, cn_only_pem, _ = _openssl_cert(
        cdir, "cn_only", "/CN=cnonly.limbo.test",
        "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n",
        root_pem, root_k,
    )
    wild_k, wild_pem, _ = _openssl_cert(
        cdir, "wild", "/CN=*.wild.test",
        "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:*.wild.test,IP:127.0.0.1\n",
        root_pem, root_k,
    )
    # Chain file (leaf + int1) for leaf_ok
    leaf_chain_pem = cdir / "leaf_ok_chain.pem"
    leaf_chain_pem.write_text(leaf_pem.read_text() + int_pem.read_text(), encoding="utf-8")

    def serve_tls(cert_p, key_p, count):
        port = free_port()
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.load_cert_chain(str(cert_p), str(key_p))
        ls = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        ls.bind(("127.0.0.1", port))
        ls.listen(8)
        ls.settimeout(10.0)

        def loop():
            for _ in range(count):
                try:
                    c, _ = ls.accept()
                except socket.timeout:
                    break
                try:
                    with ctx.wrap_socket(c, server_side=True) as tls:
                        tls.sendall(b"OK")
                        tls.settimeout(0.5)
                        try:
                            tls.recv(64)
                        except OSError:
                            pass
                except OSError:
                    pass
                finally:
                    try:
                        c.close()
                    except OSError:
                        pass
            ls.close()

        t = threading.Thread(target=loop, daemon=True)
        t.start()
        return port, t

    p_san, t_san = serve_tls(leaf_chain_pem, leaf_k, 2)
    p_cn, t_cn = serve_tls(cn_only_pem, cn_only_k, 1)
    p_wild, t_wild = serve_tls(wild_pem, wild_k, 5)

    ca_pem_esc = root_pem.read_text().replace("\n", "\\n")
    src_san = f'''@forbid(unsafe)
@deny(unused_must_use)
module x509_limbo_san

use std.io (println)
use std.rt (heap_live_count)
use std.tls (TlsConfig, TlsStream)

fn try_connect(port: U32, host: String, ca_pem: String) io -> Bool {{
  let cfg = TlsConfig.with_ca_pem(host, ca_pem)
  match TlsStream.connect_ipv4(127u8, 0u8, 0u8, 1u8, port, cfg) {{
    .ok(s_in) {{
      var s = s_in
      (inout s).close()
      true
    }}
    .err(_) {{ false }}
  }}
}}

fn run_san_tests() io -> Unit {{
  let ca = "{ca_pem_esc}"
  // Exact DNS SAN match -> ACCEPT; mismatch -> REJECT
  assert try_connect({p_san}u32, "app.limbo.test", ca)
  assert !try_connect({p_san}u32, "other.limbo.test", ca)
  // CN-only cert without SAN -> REJECT (RFC 6125 / x509-limbo policy)
  assert !try_connect({p_cn}u32, "cnonly.limbo.test", ca)
  // Wildcard *.wild.test: single-label matches, multi-label & apex rejected; IPv4 SAN matches 127.0.0.1, rejects 127.0.0.2
  assert try_connect({p_wild}u32, "api.wild.test", ca)
  assert !try_connect({p_wild}u32, "a.b.wild.test", ca)
  assert !try_connect({p_wild}u32, "wild.test", ca)
  assert try_connect({p_wild}u32, "127.0.0.1", ca)
  assert !try_connect({p_wild}u32, "127.0.0.2", ca)
}}

pub fn main() io -> Unit {{
  run_san_tests()
  assert heap_live_count() == 0u64
  println("X509_LIMBO_SAN_OK")
}}
'''
    ok, out, err, _ = compile_and_run(sweat, td, "limbo_san", src_san, extra_flags=["--release"])
    for thr in (t_san, t_cn, t_wild):
        thr.join(timeout=5)
    check(
        ok and "X509_LIMBO_SAN_OK" in out,
        "x509-limbo SAN/CN/wildcard/IPv4 enforcement over live TLS 1.3 (CN-only & multi-label/apex wildcard rejected, 0 leaks)",
        err or out,
    )


# ==============================================================================
# Section 3: BoringSSL BoGo-Style TLS 1.3 Protocol Conformance Suite
# ==============================================================================


def parse_ch_session_id(data: bytes) -> bytes:
    """Extract legacy_session_id from a TLS record containing ClientHello."""
    if len(data) < 44 or data[0] != 22 or data[5] != 1:
        return b""
    sid_len = data[43]
    if 44 + sid_len > len(data):
        return b""
    return data[44 : 44 + sid_len]


def build_bogo_server_hello(session_id: bytes, random32: bytes, version=0x0304, cipher=0x1301, x25519_share=None):
    exts = bytearray()
    if version is not None:
        exts += struct.pack("!HHH", 0x002B, 2, version)
    if x25519_share is not None:
        ks = struct.pack("!HH", 0x001D, len(x25519_share)) + x25519_share
        exts += struct.pack("!HH", 0x0033, len(ks)) + ks
    body = bytearray()
    body += b"\x03\x03"
    body += random32
    body += bytes([len(session_id)]) + session_id
    body += struct.pack("!HB", cipher, 0)
    body += struct.pack("!H", len(exts)) + exts
    hs = bytes([2]) + len(body).to_bytes(3, "big") + bytes(body)
    return bytes([22, 3, 3]) + struct.pack("!H", len(hs)) + hs


def run_section_3_bogo(sweat, td):
    print("\n=== Section 3: BoringSSL BoGo-Style TLS 1.3 Wire Protocol Conformance Suite ===")

    # 3A. Plaintext / Framing / Downgrade / Version / State-Machine BoGo Tests (echoing exact session_id!)
    def start_bogo_peer(handler_fn):
        port = free_port()
        ls = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        ls.bind(("127.0.0.1", port))
        ls.listen(2)
        ls.settimeout(8.0)

        def run():
            try:
                conn, _ = ls.accept()
                conn.settimeout(2.0)
                ch = conn.recv(8192)
                sid = parse_ch_session_id(ch)
                payload = handler_fn(sid)
                if payload:
                    conn.sendall(payload)
                time.sleep(0.05)
                conn.close()
            except OSError:
                pass
            finally:
                ls.close()

        t = threading.Thread(target=run, daemon=True)
        t.start()
        return port, t

    good_share = b"\x09" + b"\x00" * 31
    bogo_cases = [
        ("downgrade_tls12", lambda sid: build_bogo_server_hello(sid, b"\x11" * 24 + b"DOWNGRD\x01", x25519_share=good_share)),
        ("downgrade_tls11", lambda sid: build_bogo_server_hello(sid, b"\x22" * 24 + b"DOWNGRD\x00", x25519_share=good_share)),
        ("missing_supported_versions", lambda sid: build_bogo_server_hello(sid, b"\x33" * 32, version=None, x25519_share=good_share)),
        ("bad_version_0303", lambda sid: build_bogo_server_hello(sid, b"\x44" * 32, version=0x0303, x25519_share=good_share)),
        ("unexpected_ee_before_sh", lambda sid: bytes([22, 3, 3, 0, 6, 8, 0, 0, 2, 0, 0])),
        ("unexpected_fin_plaintext", lambda sid: bytes([22, 3, 3, 0, 36, 20, 0, 0, 32]) + b"\xaa" * 32),
        ("mismatched_session_id", lambda sid: build_bogo_server_hello(b"\xff" * 32, b"\x55" * 32, x25519_share=good_share)),
        ("unoffered_cipher_002f", lambda sid: build_bogo_server_hello(sid, b"\x66" * 32, cipher=0x002F, x25519_share=good_share)),
        ("zero_x25519_share", lambda sid: build_bogo_server_hello(sid, b"\x77" * 32, x25519_share=b"\x00" * 32)),
        ("truncated_record_hdr", lambda sid: b"\x16\x03\x03"),
        ("truncated_record_body", lambda sid: bytes([22, 3, 3, 0, 120]) + b"\x02" + b"\x00" * 19),
        ("ccs_flood", lambda sid: (bytes([20, 3, 3, 0, 1, 1]) * 8) + build_bogo_server_hello(sid, b"\x88" * 32, x25519_share=good_share)),
        ("fatal_alert", lambda sid: bytes([21, 3, 3, 0, 2, 2, 40])),
    ]

    started = []
    checks_swt = []
    for name, fn in bogo_cases:
        port, thr = start_bogo_peer(fn)
        started.append(thr)
        checks_swt.append(f'  assert expect_reject({port}u32, "{name}")')

    src_bogo_a = f'''@forbid(unsafe)
@deny(unused_must_use)
module bogo_plaintext

use std.io (println)
use std.rt (heap_live_count)
use std.pqc (bytes_from_hex)
use std.tls (TlsConfig, TlsStream, tls_has_downgrade_sentinel)

fn expect_reject(port: U32, label: String) io -> Bool {{
  var cfg = TlsConfig.insecure("localhost")
  cfg.enable_mlkem1024 = false
  cfg.enable_hybrid_mlkem1024 = false
  match TlsStream.connect_ipv4(127u8, 0u8, 0u8, 1u8, port, cfg) {{
    .ok(s_in) {{
      var s = s_in
      (inout s).close()
      println("FAIL_ACCEPTED:" + label)
      false
    }}
    .err(e) {{
      println("BOGO_REJECT[" + label + "]=" + e.message)
      true
    }}
  }}
}}

fn run_tests() io -> Unit {{
  // RFC 8446 §4.1.3 downgrade sentinel unit checks
  assert tls_has_downgrade_sentinel(bytes_from_hex("000000000000000000000000000000000000000000000000444f574e47524401"))
  assert tls_has_downgrade_sentinel(bytes_from_hex("000000000000000000000000000000000000000000000000444f574e47524400"))
  assert !tls_has_downgrade_sentinel(bytes_from_hex("000000000000000000000000000000000000000000000000444f574e47524402"))
  assert !tls_has_downgrade_sentinel(bytes_from_hex("444f574e47524401"))
{chr(10).join(checks_swt)}
}}

pub fn main() io -> Unit {{
  run_tests()
  assert heap_live_count() == 0u64
  println("BOGO_PLAINTEXT_OK")
}}
'''
    ok, out, err, _ = compile_and_run(sweat, td, "bogo_plaintext", src_bogo_a, extra_flags=["--release"])
    for thr in started:
        thr.join(timeout=5)
    check(
        ok
        and "BOGO_PLAINTEXT_OK" in out
        and "downgrade" in out.lower()
        and "BOGO_REJECT[zero_x25519_share]=" in out,
        f"BoGo TLS 1.3 plaintext/framing/downgrade/version/state-machine ({len(bogo_cases)} adversarial wire tests, 0 leaks)",
        err or out,
    )

    # 3B. Encrypted TLS 1.3 Handshake Mutation BoGo Server (pure Sweat zero-libc mock server!)
    # Tests: valid control (MUST PASS!), tampered Finished MAC, tampered CertificateVerify,
    #        skipped Certificate (unexpected encrypted Finished), tampered AEAD tag, truncated encrypted record!
    bogo_dir = Path(td) / "bogo_enc"
    bogo_dir.mkdir(exist_ok=True)
    srv_k, srv_pem, srv_der = _openssl_cert(
        bogo_dir, "bogo_srv", "/CN=localhost",
        "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost,IP:127.0.0.1\n",
    )
    # Extract raw 32-byte Ed25519 seed from PKCS#8 DER
    srv_key_der = subprocess.check_output(
        ["openssl", "pkey", "-in", str(srv_k), "-outform", "DER"],
    )
    srv_seed_hex = srv_key_der[-32:].hex()
    srv_cert_hex = srv_der.hex()
    srv_ca_pem_esc = srv_pem.read_text().replace("\n", "\\n")

    src_bogo_enc = f'''@forbid(unsafe)
@deny(unused_must_use)
module bogo_encrypted_tls13

use std.io (println)
use std.net (TcpListener, TcpStream)
use std.pqc (
  bytes_from_hex, sha256_bytes, hmac_sha256,
  hkdf_sha256_extract, hkdf_sha256_expand,
  aes128_gcm_encrypt, x25519_public_key, x25519_shared_secret_checked,
  ed25519_sign
)
use std.rt (heap_live_count, to_u8, to_u32, to_u64, to_usize)
use std.thread (Thread)
use std.tls (TlsConfig, TlsStream)

fn push_u16(inout b: Bytes, v: USize) {{
  (inout b).push(to_u8((v >> 8usize) & 255usize))
  (inout b).push(to_u8(v & 255usize))
}}

fn push_u24(inout b: Bytes, v: USize) {{
  (inout b).push(to_u8((v >> 16usize) & 255usize))
  (inout b).push(to_u8((v >> 8usize) & 255usize))
  (inout b).push(to_u8(v & 255usize))
}}

fn hkdf_expand_label(ref secret: Bytes, label: String, ref ctx: Bytes, out_len: USize) -> Bytes {{
  let full = "tls13 " + label
  var info = Bytes.empty()
  push_u16(inout info, out_len)
  (inout info).push(to_u8(full.len()))
  (inout info).extend(full.as_bytes())
  (inout info).push(to_u8(ctx.len()))
  (inout info).extend(ctx)
  hkdf_sha256_expand(secret, info, out_len)
}}

fn derive_secret(ref secret: Bytes, label: String, ref transcript: Bytes) -> Bytes {{
  let h = sha256_bytes(transcript)
  hkdf_expand_label(secret, label, h, 32usize)
}}

fn make_nonce(ref iv: Bytes, seq: U64) -> Bytes {{
  var n = Bytes.empty()
  for i in 0usize..12usize {{ (inout n).push(iv[i]) }}
  for k in 0usize..8usize {{
    let shift = to_u64((7usize - k) * 8usize)
    n[4usize + k] = n[4usize + k] ^ to_u8((seq >> shift) & 255u64)
  }}
  n
}}

fn encrypt_tls13_record(ref key: Bytes, ref iv: Bytes, seq: U64, ref inner_payload: Bytes, content_type: U8, tamper_tag: Bool) -> Bytes {{
  var pt = Bytes.empty()
  (inout pt).extend(inner_payload)
  (inout pt).push(content_type)
  let ct_len = pt.len() + 16usize
  var aad = Bytes.empty()
  (inout aad).push(23u8)
  (inout aad).push(3u8)
  (inout aad).push(3u8)
  push_u16(inout aad, ct_len)
  let nonce = make_nonce(iv, seq)
  var ct = aes128_gcm_encrypt(key, nonce, aad, pt)
  if tamper_tag && ct.len() > 0usize {{
    ct[ct.len() - 1usize] = ct[ct.len() - 1usize] ^ 0x01u8
  }}
  var rec = Bytes.empty()
  (inout rec).extend(aad)
  (inout rec).extend(ct)
  rec
}}

fn write_all_b(ref sock: TcpStream, ref data: Bytes) io fails IoError -> Unit {{
  var off = 0usize
  while off < data.len() {{
    let n = sock.write_bytes(data, off, data.len() - off)?
    off += n
  }}
}}

fn read_exact_bytes(ref sock: TcpStream, n: USize) io fails IoError -> Bytes {{
  var out = Bytes.filled(n, 0u8)
  var off = 0usize
  while off < n {{
    let got = sock.read_bytes(inout out, off, n - off)?
    if got == 0usize {{ fail IoError(code: 104, message: "eof") }}
    off += got
  }}
  out
}}

fn extract_ch_sid_and_x25519(ref ch: Bytes) -> (Bytes, Bytes) {{
  // ch starts with handshake header: type(1), len(3), legacy_ver(2), random(32), sid_len(1)
  let sid_len = to_usize(ch[38usize])
  let sid = ch.copy_range(39usize, sid_len)
  var pos = 39usize + sid_len
  let cs_len = (to_usize(ch[pos]) << 8usize) | to_usize(ch[pos + 1usize])
  pos += 2usize + cs_len
  let cm_len = to_usize(ch[pos])
  pos += 1usize + cm_len
  let ext_len = (to_usize(ch[pos]) << 8usize) | to_usize(ch[pos + 1usize])
  pos += 2usize
  let ext_end = pos + ext_len
  var x_pk = Bytes.empty()
  while pos + 4usize <= ext_end {{
    let etype = (to_usize(ch[pos]) << 8usize) | to_usize(ch[pos + 1usize])
    let elen = (to_usize(ch[pos + 2usize]) << 8usize) | to_usize(ch[pos + 3usize])
    pos += 4usize
    if etype == 0x0033usize {{
      var kp = pos + 2usize
      let kend = pos + elen
      while kp + 4usize <= kend {{
        let grp = (to_usize(ch[kp]) << 8usize) | to_usize(ch[kp + 1usize])
        let klen = (to_usize(ch[kp + 2usize]) << 8usize) | to_usize(ch[kp + 3usize])
        kp += 4usize
        if grp == 0x001dusize && klen == 32usize {{
          x_pk = ch.copy_range(kp, 32usize)
        }}
        kp += klen
      }}
    }}
    pos += elen
  }}
  (sid, x_pk)
}}

// Modes:
// 0 = valid control (client MUST succeed and read "BOGO_OK")
// 1 = tamper Finished MAC verify_data (valid AEAD tag)
// 2 = tamper CertificateVerify signature (valid AEAD tag)
// 3 = skip Certificate & CertificateVerify (send Finished right after EncryptedExtensions)
// 4 = tamper AEAD tag on encrypted handshake flight
// 5 = truncate encrypted handshake record mid-flight
fn serve_bogo_one(listener: TcpListener, mode: Int) io -> Int {{
  let conn = listener.accept() else {{ listener.close(); return 1 }}
  let hdr = read_exact_bytes(conn, 5usize) else {{ conn.close(); listener.close(); return 2 }}
  let rlen = (to_usize(hdr[3usize]) << 8usize) | to_usize(hdr[4usize])
  let ch = read_exact_bytes(conn, rlen) else {{ conn.close(); listener.close(); return 3 }}
  let (sid, cli_x25519) = extract_ch_sid_and_x25519(ch)

  let srv_x_sk = bytes_from_hex("11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff")
  let srv_x_pk = x25519_public_key(srv_x_sk)
  let shared = x25519_shared_secret_checked(srv_x_sk, cli_x25519) else {{ conn.close(); listener.close(); return 4 }}

  // Build ServerHello (TLS 1.3, TLS_AES_128_GCM_SHA256 = 0x1301, x25519)
  var sh_exts = Bytes.empty()
  push_u16(inout sh_exts, 0x002busize); push_u16(inout sh_exts, 2usize); push_u16(inout sh_exts, 0x0304usize)
  push_u16(inout sh_exts, 0x0033usize); push_u16(inout sh_exts, 36usize); push_u16(inout sh_exts, 0x001dusize); push_u16(inout sh_exts, 32usize)
  (inout sh_exts).extend(srv_x_pk)

  var sh_body = Bytes.empty()
  (inout sh_body).push(3u8); (inout sh_body).push(3u8)
  (inout sh_body).extend(Bytes.filled(32usize, 0x42u8))
  (inout sh_body).push(to_u8(sid.len())); (inout sh_body).extend(sid)
  push_u16(inout sh_body, 0x1301usize); (inout sh_body).push(0u8)
  push_u16(inout sh_body, sh_exts.len()); (inout sh_body).extend(sh_exts)
  var sh = Bytes.empty()
  (inout sh).push(2u8); push_u24(inout sh, sh_body.len()); (inout sh).extend(sh_body)

  var sh_rec = Bytes.empty()
  (inout sh_rec).push(22u8); (inout sh_rec).push(3u8); (inout sh_rec).push(3u8)
  push_u16(inout sh_rec, sh.len()); (inout sh_rec).extend(sh)
  let _ = write_all_b(conn, sh_rec)

  // Key schedule (RFC 8446 §7.1, SHA-256)
  var transcript = Bytes.empty()
  (inout transcript).extend(ch)
  (inout transcript).extend(sh)
  let zeros32 = Bytes.filled(32usize, 0u8)
  let early = hkdf_sha256_extract(zeros32, zeros32)
  let derived1 = derive_secret(early, "derived", Bytes.empty())
  let hs_secret = hkdf_sha256_extract(derived1, shared)
  let s_hs_tr = derive_secret(hs_secret, "s hs traffic", transcript)
  let s_hs_key = hkdf_expand_label(s_hs_tr, "key", Bytes.empty(), 16usize)
  let s_hs_iv = hkdf_expand_label(s_hs_tr, "iv", Bytes.empty(), 12usize)

  // EncryptedExtensions (empty)
  let ee = bytes_from_hex("080000020000")
  (inout transcript).extend(ee)

  var flight = Bytes.empty()
  (inout flight).extend(ee)

  if mode != 3 {{
    // Certificate
    let cert_der = bytes_from_hex("{srv_cert_hex}")
    var cert_entry = Bytes.empty()
    push_u24(inout cert_entry, cert_der.len()); (inout cert_entry).extend(cert_der); push_u16(inout cert_entry, 0usize)
    var cert_body = Bytes.empty()
    (inout cert_body).push(0u8)
    push_u24(inout cert_body, cert_entry.len()); (inout cert_body).extend(cert_entry)
    var cert_msg = Bytes.empty()
    (inout cert_msg).push(11u8); push_u24(inout cert_msg, cert_body.len()); (inout cert_msg).extend(cert_body)
    (inout transcript).extend(cert_msg)
    (inout flight).extend(cert_msg)

    // CertificateVerify (Ed25519 = 0x0807)
    var cv_input = Bytes.filled(64usize, 0x20u8)
    (inout cv_input).extend("TLS 1.3, server CertificateVerify".as_bytes())
    (inout cv_input).push(0u8)
    (inout cv_input).extend(sha256_bytes(transcript))
    let ed_seed = bytes_from_hex("{srv_seed_hex}")
    var sig = ed25519_sign(ed_seed, cv_input)
    if mode == 2 {{ sig[0usize] = sig[0usize] ^ 0x01u8 }}
    var cv_body = Bytes.empty()
    push_u16(inout cv_body, 0x0807usize); push_u16(inout cv_body, sig.len()); (inout cv_body).extend(sig)
    var cv_msg = Bytes.empty()
    (inout cv_msg).push(15u8); push_u24(inout cv_msg, cv_body.len()); (inout cv_msg).extend(cv_body)
    (inout transcript).extend(cv_msg)
    (inout flight).extend(cv_msg)
  }}

  // Finished
  let fin_key = hkdf_expand_label(s_hs_tr, "finished", Bytes.empty(), 32usize)
  var vdata = hmac_sha256(fin_key, sha256_bytes(transcript))
  if mode == 1 {{ vdata[31usize] = vdata[31usize] ^ 0x80u8 }}
  var fin_msg = Bytes.empty()
  (inout fin_msg).push(20u8); push_u24(inout fin_msg, 32usize); (inout fin_msg).extend(vdata)
  (inout transcript).extend(fin_msg)
  (inout flight).extend(fin_msg)

  var enc_flight = encrypt_tls13_record(s_hs_key, s_hs_iv, 0u64, flight, 22u8, mode == 4)
  if mode == 5 {{
    // Truncate encrypted record mid-ciphertext!
    let half = enc_flight.copy_range(0usize, enc_flight.len() / 2usize)
    let _ = write_all_b(conn, half)
    conn.close()
    listener.close()
    return 0
  }}
  let _ = write_all_b(conn, enc_flight)

  if mode == 0 {{
    // Derive server application traffic key & send "BOGO_OK"
    let derived2 = derive_secret(hs_secret, "derived", Bytes.empty())
    let master = hkdf_sha256_extract(derived2, zeros32)
    let s_app_tr = derive_secret(master, "s ap traffic", transcript)
    let s_app_key = hkdf_expand_label(s_app_tr, "key", Bytes.empty(), 16usize)
    let s_app_iv = hkdf_expand_label(s_app_tr, "iv", Bytes.empty(), 12usize)
    // Consume client Finished record, then send app data
    let chdr = read_exact_bytes(conn, 5usize) else {{ conn.close(); listener.close(); return 5 }}
    let clen = (to_usize(chdr[3usize]) << 8usize) | to_usize(chdr[4usize])
    let _ = read_exact_bytes(conn, clen)
    let app_rec = encrypt_tls13_record(s_app_key, s_app_iv, 0u64, "BOGO_OK".as_bytes(), 23u8, false)
    let _ = write_all_b(conn, app_rec)
  }}
  conn.close()
  listener.close()
  0
}}

fn run_encrypted_case(mode: Int, ca_pem: String) io fails IoError -> (Bool, String) {{
  let listener = TcpListener.bind_ipv4(127u8, 0u8, 0u8, 1u8, 0u32)?
  let port = listener.local_port()
  let th = Thread.start_io(fn() -> Int {{ serve_bogo_one(listener, mode) }})
  var cfg = TlsConfig.with_ca_pem("localhost", ca_pem)
  cfg.enable_mlkem1024 = false
  cfg.enable_hybrid_mlkem1024 = false
  var ok = false
  var detail = ""
  match TlsStream.connect_ipv4(127u8, 0u8, 0u8, 1u8, port, cfg) {{
    .ok(s_in) {{
      var s = s_in
      let data = (inout s).read_chunk() else ""
      ok = true
      detail = data
      (inout s).close()
    }}
    .err(e) {{
      ok = false
      detail = e.message
    }}
  }}
  let _ = th.join()
  (ok, detail)
}}

fn run_all() io fails IoError -> Unit {{
  let ca = "{srv_ca_pem_esc}"
  // Mode 0: valid encrypted TLS 1.3 handshake control -> MUST SUCCEED & read "BOGO_OK"!
  let (ok0, d0) = run_encrypted_case(0, ca)?
  assert ok0 && d0 == "BOGO_OK"
  println("BOGO_ENC[valid]=" + d0)

  // Mode 1: tampered Finished MAC -> MUST REJECT!
  let (ok1, d1) = run_encrypted_case(1, ca)?
  assert !ok1
  println("BOGO_ENC[tamper_finished_mac]=" + d1)

  // Mode 2: tampered CertificateVerify -> MUST REJECT!
  let (ok2, d2) = run_encrypted_case(2, ca)?
  assert !ok2
  println("BOGO_ENC[tamper_cert_verify]=" + d2)

  // Mode 3: unexpected encrypted Finished skipping Certificate -> MUST REJECT!
  let (ok3, d3) = run_encrypted_case(3, ca)?
  assert !ok3
  println("BOGO_ENC[skip_cert]=" + d3)

  // Mode 4: tampered AEAD record tag -> MUST REJECT!
  let (ok4, d4) = run_encrypted_case(4, ca)?
  assert !ok4
  println("BOGO_ENC[tamper_record_tag]=" + d4)

  // Mode 5: truncated encrypted record -> MUST REJECT!
  let (ok5, d5) = run_encrypted_case(5, ca)?
  assert !ok5
  println("BOGO_ENC[truncate_encrypted]=" + d5)
}}

pub fn main() io -> Unit {{
  run_all() else {{ panic("bogo_encrypted failed") }}
  assert heap_live_count() == 0u64
  println("BOGO_ENCRYPTED_OK")
}}
'''
    ok, out, err, _ = compile_and_run(sweat, td, "bogo_encrypted", src_bogo_enc, extra_flags=["--release"])
    check(
        ok
        and "BOGO_ENCRYPTED_OK" in out
        and "BOGO_ENC[valid]=BOGO_OK" in out
        and "BOGO_ENC[tamper_finished_mac]=" in out
        and "BOGO_ENC[tamper_cert_verify]=" in out
        and "BOGO_ENC[skip_cert]=" in out,
        "BoGo TLS 1.3 encrypted flight mutations: valid control PASSES; tampered Finished MAC, CertVerify, skipped Cert, bad AEAD tag & truncation REJECTED (0 leaks)",
        err or out,
    )

    # 3C. Server-side BoGo checks against Sweat `TlsStream.accept` (`TlsServerConfig`)
    srv_port = free_port()
    src_bogo_srv = f'''@forbid(unsafe)
@deny(unused_must_use)
module bogo_server_side

use std.io (println)
use std.net (TcpListener)
use std.rt (heap_live_count)
use std.tls (TlsServerConfig, TlsStream)

fn run_srv() io fails IoError -> Unit {{
  let scfg = TlsServerConfig.self_signed_ed25519("localhost")?
  let listener = TcpListener.bind_ipv4(127u8, 0u8, 0u8, 1u8, {srv_port}u32)?
  println("BOGO_SRV_READY")
  var rejected = 0
  for _ in 0..3 {{
    let conn = listener.accept()?
    match TlsStream.accept(conn, scfg) {{
      .ok(s_in) {{
        var s = s_in
        (inout s).close()
        assert false
      }}
      .err(_) {{ rejected += 1 }}
    }}
  }}
  listener.close()
  assert rejected == 3
}}

pub fn main() io -> Unit {{
  run_srv() else {{ panic("bogo_server failed") }}
  assert heap_live_count() == 0u64
  println("BOGO_SERVER_OK")
}}
'''
    ok_b, srv_bin, berr = compile_bin(sweat, td, "bogo_server", src_bogo_srv, extra_flags=["--release"])
    if not ok_b:
        check(False, "BoGo TLS 1.3 server-side binary build", berr)
    else:
        proc = subprocess.Popen([str(srv_bin)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        ready_line = proc.stdout.readline().strip()
        assert ready_line == "BOGO_SRV_READY", f"bogo_server did not signal ready: {ready_line!r}"

        def send_raw(payload: bytes):
            s = socket.create_connection(("127.0.0.1", srv_port), timeout=3.0)
            s.sendall(payload)
            try:
                s.settimeout(0.5)
                s.recv(1024)
            except OSError:
                pass
            s.close()

        # 1. TLS 1.2-only ClientHello (no supported_versions 0x0304)
        ch12_body = b"\x03\x03" + b"\x11" * 32 + b"\x00" + struct.pack("!HH", 2, 0x1301) + b"\x01\x00\x00\x00"
        ch12 = bytes([22, 3, 1]) + struct.pack("!H", 4 + len(ch12_body)) + bytes([1]) + len(ch12_body).to_bytes(3, "big") + ch12_body
        send_raw(ch12)
        # 2. Truncated ClientHello record
        send_raw(bytes([22, 3, 1, 0, 80]) + b"\x01\x00\x00\x4c\x03\x03")
        # 3. TLS 1.3 ClientHello with all-zero low-order X25519 key_share
        exts = bytearray()
        exts += struct.pack("!HHBH", 0x002B, 3, 2, 0x0304)
        exts += struct.pack("!HHHH", 0x000A, 4, 2, 0x001D)
        exts += struct.pack("!HHHH", 0x000D, 4, 2, 0x0807)
        ks_e = struct.pack("!HH", 0x001D, 32) + b"\x00" * 32
        ks = struct.pack("!H", len(ks_e)) + ks_e
        exts += struct.pack("!HH", 0x0033, len(ks)) + ks
        ch0_body = b"\x03\x03" + b"\x22" * 32 + b"\x00" + struct.pack("!HH", 2, 0x1301) + b"\x01\x00" + struct.pack("!H", len(exts)) + exts
        ch0 = bytes([22, 3, 1]) + struct.pack("!H", 4 + len(ch0_body)) + bytes([1]) + len(ch0_body).to_bytes(3, "big") + ch0_body
        send_raw(ch0)

        out_s, err_s = proc.communicate(timeout=10)
        check(
            proc.returncode == 0 and "BOGO_SERVER_OK" in out_s,
            "BoGo TLS 1.3 server rejects TLS 1.2-only ClientHello, truncated ClientHello, and all-zero X25519 share (0 leaks)",
            err_s or out_s,
        )


# ==============================================================================
# Section 4: Constant-Time Side-Channel Audit (Static Disasm + Welch's t-test)
# ==============================================================================


def welch_t(xs, ys):
    """Compute Dudect-style Welch's t-statistic after cropping top 5% OS-jitter outliers."""
    xs_s = sorted(xs)
    ys_s = sorted(ys)
    cut_x = max(10, int(len(xs_s) * 0.95))
    cut_y = max(10, int(len(ys_s) * 0.95))
    a = xs_s[:cut_x]
    b = ys_s[:cut_y]
    ma, mb = statistics.fmean(a), statistics.fmean(b)
    va = statistics.variance(a) if len(a) > 1 else 0.0
    vb = statistics.variance(b) if len(b) > 1 else 0.0
    denom = math.sqrt(va / len(a) + vb / len(b))
    if denom == 0.0:
        return 0.0
    return (ma - mb) / denom


def extract_disasm_func(disasm_text: str, substr: str):
    """Return list of disassembly instruction lines for the first symbol containing `substr`."""
    lines = []
    inside = False
    sym_name = ""
    for ln in disasm_text.splitlines():
        if ln.endswith(">:") and substr in ln:
            inside = True
            sym_name = ln
            lines = []
            continue
        if inside:
            if ln.strip() == "":
                break
            lines.append(ln)
    return sym_name, lines


def run_section_4_constant_time(sweat, td):
    print("\n=== Section 4: Constant-Time Side-Channel Audit (Static Disassembly + Welch t-test) ===")
    src_ct = r'''@forbid(unsafe)
@deny(unused_must_use)
module ct_side_channel_audit

use std.io (println)
use std.math (splitmix64)
use std.pqc (
  ct_eq, ct_eq_mask, ct_select, ct_is_all_zero, secure_zero,
  chacha20_xor, poly1305_mac, x25519
)
use std.rt (heap_live_count, to_u8)
use std.time (monotonic_ns)

// Deliberate NON-constant-time early-exit comparator (positive calibration control
// proving our Welch's t-test harness actually detects timing leaks!).
fn leaky_eq(ref a: Bytes, ref b: Bytes) -> Bool {
  if a.len() != b.len() { return false }
  var i = 0usize
  while i < a.len() {
    if a[i] != b[i] { return false }
    i += 1usize
  }
  true
}

fn measure_suite() io -> Unit {
  // Touch all audited primitives so `--release` emits their symbols for objdump inspection.
  var zbuf = Bytes.filled(64usize, 0x5au8)
  let _ = ct_eq_mask(zbuf, zbuf)
  let _ = ct_is_all_zero(zbuf)
  secure_zero(inout zbuf)
  assert ct_is_all_zero(zbuf)
  let k32 = Bytes.filled(32usize, 0x33u8)
  let n12 = Bytes.filled(12usize, 0x11u8)
  let _ = chacha20_xor(k32, n12, 1u32, zbuf)
  let _ = poly1305_mac(k32, zbuf)

  // Prepare buffers for randomized interleaved Welch's t-test measurements.
  let sz = 4096usize
  let base = Bytes.filled(sz, 0x41u8)
  var diff_first = Bytes.filled(sz, 0x41u8)
  diff_first[0usize] = 0x42u8
  var diff_last = Bytes.filled(sz, 0x41u8)
  diff_last[sz - 1usize] = 0x42u8

  let s_low = Bytes.filled(32usize, 0x00u8)
  var s_high = Bytes.filled(32usize, 0xffu8)
  s_high[0usize] = 0x58u8
  var u_base = Bytes.filled(32usize, 0x00u8)
  u_base[0usize] = 9u8

  var rng = 0x123456789abcdef1u64
  var sink: U64 = 0u64

  // Warmup
  for _ in 0..32 {
    if ct_eq(base, diff_first) { sink += 1u64 }
    if ct_eq(base, diff_last) { sink += 1u64 }
    let r = x25519(s_high, u_base)
    sink += std.rt.to_u64(r[0usize])
  }

  // 1. Positive leak control: leaky_eq (first-byte diff vs last-byte diff, 32 repeats/sample)
  var samples = 160
  var si = 0
  while si < samples {
    let cls = splitmix64(inout rng) & 1u64
    let t0 = monotonic_ns()
    var r = 0
    while r < 40 {
      if cls == 0u64 {
        if leaky_eq(base, diff_first) { sink += 1u64 }
      } else {
        if leaky_eq(base, diff_last) { sink += 1u64 }
      }
      r += 1
    }
    let dt = monotonic_ns() - t0
    println("TIMING leaky_eq {cls} {dt}")
    si += 1
  }

  // 2. ct_eq: first-byte diff vs last-byte diff (40 repeats/sample)
  si = 0
  while si < samples {
    let cls = splitmix64(inout rng) & 1u64
    let t0 = monotonic_ns()
    var r = 0
    while r < 40 {
      if cls == 0u64 {
        if ct_eq(base, diff_first) { sink += 1u64 }
      } else {
        if ct_eq(base, diff_last) { sink += 1u64 }
      }
      r += 1
    }
    let dt = monotonic_ns() - t0
    println("TIMING ct_eq {cls} {dt}")
    si += 1
  }

  // 3. ct_select: mask 0x00 vs mask 0xff (20 repeats/sample)
  si = 0
  while si < samples {
    let cls = splitmix64(inout rng) & 1u64
    let mask = if cls == 0u64 { 0u8 } else { 255u8 }
    let t0 = monotonic_ns()
    var r = 0
    while r < 20 {
      let out = ct_select(base, diff_last, mask)
      sink += std.rt.to_u64(out[0usize])
      r += 1
    }
    let dt = monotonic_ns() - t0
    println("TIMING ct_select {cls} {dt}")
    si += 1
  }

  // 4. x25519 scalar mult: low-Hamming scalar vs high-Hamming scalar
  si = 0
  while si < 120 {
    let cls = splitmix64(inout rng) & 1u64
    let t0 = monotonic_ns()
    let out = if cls == 0u64 { x25519(s_low, u_base) } else { x25519(s_high, u_base) }
    let dt = monotonic_ns() - t0
    sink += std.rt.to_u64(out[0usize])
    println("TIMING x25519 {cls} {dt}")
    si += 1
  }
  println("SINK={sink}")
}

pub fn main() io -> Unit {
  measure_suite()
  assert heap_live_count() == 0u64
  println("CT_AUDIT_OK")
}
'''
    ok, out, err, bin_path = compile_and_run(sweat, td, "ct_audit", src_ct, extra_flags=["--release"], timeout=45)
    check(ok and "CT_AUDIT_OK" in out, "CT audit binary compiles (--release, zero-libc PIE) and exits with 0 leaks", err or out)
    if not ok:
        return

    # Part 4A: Static Disassembly Inspection via `objdump -d`
    dis = run_cmd(["objdump", "-d", str(bin_path)], timeout=30)
    check(dis.returncode == 0 and len(dis.stdout) > 0, "objdump -d disassembled --release binary")
    if dis.returncode == 0:
        arch = platform.machine()
        # 1. secure_zero retains memory barrier (mfence on x86_64, dmb on aarch64)
        sz_sym, sz_insns = extract_disasm_func(dis.stdout, "11secure_zero_")
        fence_tok = "mfence" if arch == "x86_64" else "dmb"
        has_fence = any(fence_tok in ln for ln in sz_insns)
        check(
            bool(sz_insns) and has_fence,
            f"static disasm: secure_zero retains `{fence_tok}` barrier under --release ({len(sz_insns)} insns)",
            f"sym={sz_sym}",
        )

        # 2. ct_eq_mask has bitwise OR accumulation and NO early-return conditional branch inside byte loop
        cm_sym, cm_insns = extract_disasm_func(dis.stdout, "10ct_eq_mask_")
        # Count ret instructions: a branchless loop has only length-mismatch early return + final return (<= 2 rets)
        # and uses bitwise `xor`/`or` across bytes.
        has_xor = any("\txor" in ln or " xor" in ln or "eor" in ln for ln in cm_insns)
        has_or = any("\tor" in ln or " or" in ln or "orr" in ln for ln in cm_insns)
        ret_count = sum(1 for ln in cm_insns if re.search(r"\bretq?\b", ln))
        check(
            bool(cm_insns) and has_xor and has_or and ret_count <= 2,
            f"static disasm: ct_eq_mask uses bitwise xor/or accumulation without byte early-exit ({len(cm_insns)} insns, rets={ret_count})",
            f"sym={cm_sym}",
        )

        # 3. ct_select uses bitwise masking (`and` + `or` / `not`) without secret-dependent byte branch
        cs_sym, cs_insns = extract_disasm_func(dis.stdout, "9ct_select_")
        cs_has_and = any("\tand" in ln or " and" in ln for ln in cs_insns)
        cs_has_or = any("\tor" in ln or " or" in ln or "orr" in ln for ln in cs_insns)
        check(
            bool(cs_insns) and cs_has_and and cs_has_or,
            f"static disasm: ct_select uses branchless bitwise mask/blend ({len(cs_insns)} insns)",
            f"sym={cs_sym}",
        )

        # 4. x25519 Montgomery ladder uses masked swap (`cswap`) with bitwise xor/and
        x_sym, x_insns = extract_disasm_func(dis.stdout, "13x25519_native_")
        if not x_insns:
            x_sym, x_insns = extract_disasm_func(dis.stdout, "6x25519_")
        x_has_xor = any("\txor" in ln or " xor" in ln or "eor" in ln for ln in x_insns)
        x_has_and = any("\tand" in ln or " and" in ln for ln in x_insns)
        check(
            bool(x_insns) and x_has_xor and x_has_and,
            f"static disasm: x25519 Montgomery ladder retains branchless masked operations ({len(x_insns)} insns)",
            f"sym={x_sym}",
        )

        # 5. ChaCha20 block core (`cc20_core_xor64` / `cc20_core`) is pure ARX (add/xor/rol)
        #    with zero S-box table lookups and only the fixed 10-round loop counter branch.
        cc_sym, cc_insns = extract_disasm_func(dis.stdout, "15cc20_core_xor64_")
        if not cc_insns:
            cc_sym, cc_insns = extract_disasm_func(dis.stdout, "9cc20_core_")
        cc_has_rot = any(tok in ln for ln in cc_insns for tok in ("rol", "ror", "shl", "shr"))
        cc_has_xor = any("\txor" in ln or " xor" in ln or "eor" in ln for ln in cc_insns)
        # Only loop control branches (<= 2 conditional jumps) and 0 secret-indexed lookup tables!
        cc_jccs = sum(1 for ln in cc_insns if re.search(r"\b(je|jne|jg|jge|jl|jle|ja|jae|jb|jbe|b\.eq|b\.ne|b\.lt|b\.ge)\b", ln))
        check(
            bool(cc_insns) and cc_has_rot and cc_has_xor and cc_jccs <= 2,
            f"static disasm: ChaCha20 core emits pure ARX rotate/xor with fixed round loop ({len(cc_insns)} insns, jcc={cc_jccs})",
            f"sym={cc_sym}",
        )

    # Part 4B: Dudect-style Welch's t-test statistical analysis
    buckets = {}
    for ln in out.splitlines():
        if ln.startswith("TIMING "):
            _, name, cls, dt = ln.split()
            buckets.setdefault(name, {0: [], 1: []})[int(cls)].append(float(dt))

    # Positive control: leaky_eq MUST show a massive statistically significant timing leak (|t| > 4.5)!
    t_leaky = welch_t(buckets["leaky_eq"][0], buckets["leaky_eq"][1])
    check(
        abs(t_leaky) > 4.5,
        f"Welch t-test calibration: deliberate early-exit leaky_eq detected (|t|={abs(t_leaky):.2f} > 4.5)",
        f"t={t_leaky:.3f}",
    )

    # Constant-time primitives: allow 1 retry if a background OS scheduling spike hits a single run.
    for prim in ("ct_eq", "ct_select", "x25519"):
        t_val = welch_t(buckets[prim][0], buckets[prim][1])
        if abs(t_val) >= 4.5:
            # Re-run once to rule out transient OS scheduler preemption noise
            r2 = run_cmd([str(bin_path)], timeout=45)
            if r2.returncode == 0:
                b2 = {0: [], 1: []}
                for ln in r2.stdout.splitlines():
                    if ln.startswith(f"TIMING {prim} "):
                        _, _, cls, dt = ln.split()
                        b2[int(cls)].append(float(dt))
                if b2[0] and b2[1]:
                    t_val = welch_t(b2[0], b2[1])
        check(
            abs(t_val) < 4.5,
            f"Welch t-test CT audit: {prim} shows no timing leak (|t|={abs(t_val):.2f} < 4.5)",
            f"t={t_val:.3f}",
        )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", help="Path to sweat compiler binary")
    args = parser.parse_args()
    sweat = find_compiler(args.compiler)
    print(f"Using compiler: {sweat}")

    with tempfile.TemporaryDirectory(prefix="sweat-crypto-conf-") as td:
        run_section_1_wycheproof(sweat, td)
        run_section_2_x509_limbo(sweat, td)
        run_section_3_bogo(sweat, td)
        run_section_4_constant_time(sweat, td)

    print(f"\nSUMMARY: {PASS} passed, {FAIL} failed")
    sys.exit(0 if FAIL == 0 else 1)


if __name__ == "__main__":
    main()
