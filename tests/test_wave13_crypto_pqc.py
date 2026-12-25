#!/usr/bin/env python3
"""Wave 13 Post-Quantum Cryptography, Keccak/SHA-3, Ed25519 & Crypto Acceleration Suite.

Comprehensive KAT, differential parity, security, cross-target, and benchmark suite for `std.pqc`:
  1. NIST FIPS 204 ML-DSA-65 & ML-DSA-87:
     - Constant-time Montgomery/Barrett NTT/INTT & division-free FIPS 204 Decompose/HighBits
     - 4 deterministic seeds each (varying rejection counts), empty/short/multi-block messages,
       empty/short/max-255B contexts, deterministic & hedged internal `rnd` signing,
       `MlDsa65SigningKey` owner parity, and strict rejection of tampered `c_tilde`, `z`
       boundaries, bad hints, wrong msg/ctx, and malformed `sk` eta.
     - OpenSSL bidirectional cross-verification (when installed OpenSSL supports ML-DSA-65/87).
  2. NIST FIPS 203 ML-KEM-1024:
     - Deterministic keygen/encaps/decaps across multiple seeds, implicit rejection on tampered
       ciphertext, and rejection of non-canonical `ek` (>= 3329).
  3. RFC 8032 Ed25519 & Ed25519->X25519 agreement:
     - RFC 8032 TV1-TV3 exact vectors + additional seeds & multi-block messages
     - Constant-time Ref10 10-limb comb basepoint scalar mult + Straus/wNAF public verify
     - Rejects malleable `S + L`, non-canonical `y >= p`, `x == 0 && sign == 1`, small-order
       points, and tampered messages/signatures.
  4. FIPS 202 SHA-3/SHAKE, FIPS 180-4 SHA-256/SHA-384/HMAC/HKDF, RFC 8439 Poly1305 &
     ChaCha20/HChaCha20/ChaCha20-Poly1305/XChaCha20-Poly1305, RFC 7693 BLAKE2b, BLAKE3, Argon2id:
     - Verified against Python `hashlib`/`hmac`/HKDF references, RFC 8439/XChaCha golden vectors,
       block-boundary & AVX2-chunk-boundary lengths (0..64 KiB), and tamper rejections.
  5. Exact byte-for-byte differential parity against `--baseline` (when provided).
  6. Cross-target `@forbid(unsafe)` parity, `--strict-security` lint, zero-libc static PIE ELF,
     and zero heap leaks (`heap_live_count() == 0`):
     - `x86_64-linux --release`, `x86_64-linux --no-opt`, `aarch64-linux --release` (QEMU),
       and `wasm32 --release` (Node WASI).
  7. Binary size & ELF invariants:
     - `examples/hello --release --strip` == 840 B (x86-64) / 792 B (AArch64), 0 PT_INTERP, 0 RWX.
  8. `--bench` before/after benchmark table comparing `--baseline` vs `--compiler`.
"""

import argparse
import hashlib
import hmac as py_hmac
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
from elf_checks import assert_zero_libc_pie
from test_backends import NODE, QEMU, run_wasm_wasi

OPENSSL = shutil.which("openssl")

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


def make_seq(n: int, seed_byte: int = 0x17) -> bytes:
    """Deterministic byte generator matching `make_seq` inside the Sweat parity program."""
    return bytes(((i * 131 + seed_byte * 17 + 29) & 0xFF) for i in range(n))


def py_hkdf(hash_fn, salt: bytes, ikm: bytes, info: bytes, out_len: int) -> bytes:
    hlen = hash_fn().digest_size
    s = salt if salt else (b"\x00" * hlen)
    prk = py_hmac.new(s, ikm, hash_fn).digest()
    okm = bytearray()
    prev = b""
    ctr = 1
    while len(okm) < out_len:
        prev = py_hmac.new(prk, prev + info + bytes([ctr]), hash_fn).digest()
        okm.extend(prev)
        ctr += 1
    return bytes(okm[:out_len])


def build_parity_source() -> str:
    """Build a single `@forbid(unsafe)` Sweat program exercising all PQC/crypto primitives
    deterministically, emitting structured `KEY=VALUE` lines for exact cross-compiler and
    cross-target parity checks plus `HEAP_DELTA=0` leak verification."""
    return r'''@forbid(unsafe)
module wave13_crypto_pqc_parity

use std.io (println)
use std.rt (heap_live_count, to_int, to_u8, to_usize, wrapping_add, wrapping_mul)
use std.pqc (
  bytes_to_hex, ct_eq,
  sha256_bytes, Sha256Hasher, hmac_sha256, hkdf_sha256_extract, hkdf_sha256_expand,
  sha384_bytes, hmac_sha384, hkdf_sha384_extract, hkdf_sha384_expand,
  sha3_256_bytes, sha3_512_bytes, shake128, shake256,
  ed25519_keypair_from_seed, ed25519_public_key, ed25519_sign, ed25519_verify, ed25519_x25519_agree,
  mldsa65_keygen_derand, mldsa65_sign_det, mldsa65_sign_internal, mldsa65_verify, mldsa65_verify_ctx,
  mldsa65_signing_keygen_derand,
  mldsa87_keygen_derand, mldsa87_sign_det, mldsa87_sign_internal, mldsa87_verify, mldsa87_verify_ctx,
  mlkem1024_keygen_derand, mlkem1024_encaps_derand, mlkem1024_decaps,
  mlkem1024_validate_ek, mlkem1024_encaps_derand_checked,
  chacha20_xor, hchacha20, poly1305_mac,
  chacha20poly1305_encrypt, chacha20poly1305_decrypt,
  xchacha20poly1305_encrypt, xchacha20poly1305_decrypt,
  blake2b, blake2b_keyed, blake3_256, blake3_keyed, blake3_derive_key, blake3_xof,
  argon2id_hash, argon2id_hash_encoded, argon2id_verify_encoded
)

fn hex_nib(b: U8) -> U8 {
  if b >= 48u8 && b <= 57u8 { b - 48u8 }
  else if b >= 97u8 && b <= 102u8 { b - 87u8 }
  else { b - 55u8 }
}

fn unhex(s: String) -> Bytes {
  let raw = s.as_bytes()
  let n = raw.len() / 2usize
  var out = Bytes.with_capacity(n)
  var i: USize = 0usize
  while i < n {
    let hi = hex_nib(raw[i * 2usize])
    let lo = hex_nib(raw[i * 2usize + 1usize])
    out.push((hi << 4u8) | lo)
    i += 1usize
  }
  out
}

fn make_seq(n: USize, seed_byte: USize) -> Bytes {
  var out = Bytes.with_capacity(n)
  var i: USize = 0usize
  while i < n {
    let v = wrapping_add(wrapping_add(wrapping_mul(i, 131usize), wrapping_mul(seed_byte, 17usize)), 29usize) & 255usize
    out.push(to_u8(v))
    i += 1usize
  }
  out
}

fn clone_bytes(ref b: Bytes) -> Bytes {
  var out = Bytes.with_capacity(b.len())
  var i: USize = 0usize
  while i < b.len() {
    out.push(b[i])
    i += 1usize
  }
  out
}

fn digest_hex(ref b: Bytes) -> String {
  let d = sha256_bytes(b)
  bytes_to_hex(d)
}

fn test_mldsa65() io -> Unit {
  let msg0 = Bytes.empty()
  let msg1 = make_seq(32usize, 1usize)
  let msg2 = make_seq(512usize, 2usize)
  let ctx0 = Bytes.empty()
  let ctx1 = "wave13-mldsa65-ctx".as_bytes()
  let ctx255 = make_seq(255usize, 7usize)
  let rnd = make_seq(32usize, 99usize)

  var si: USize = 0usize
  while si < 4usize {
    let seed = make_seq(32usize, 10usize + si)
    let kp = mldsa65_keygen_derand(seed)
    assert kp.pk.len() == 1952usize
    assert kp.sk.len() == 4032usize
    let tag = "mldsa65_s" + String.from_int(to_int(si))
    println(tag + "_pk=" + digest_hex(kp.pk))
    println(tag + "_sk=" + digest_hex(kp.sk))

    let sig0 = mldsa65_sign_det(kp.sk, msg0)
    assert sig0.len() == 3309usize
    assert mldsa65_verify(kp.pk, msg0, sig0)
    println(tag + "_sig0=" + digest_hex(sig0))

    let sig1 = mldsa65_sign_det(kp.sk, msg1)
    assert mldsa65_verify(kp.pk, msg1, sig1)
    println(tag + "_sig1=" + digest_hex(sig1))

    if si == 0usize {
      let sig2 = mldsa65_sign_det(kp.sk, msg2)
      assert mldsa65_verify(kp.pk, msg2, sig2)
      println("mldsa65_sig512=" + digest_hex(sig2))

      let sigc = mldsa65_sign_internal(kp.sk, msg1, ctx1, rnd)
      assert mldsa65_verify_ctx(kp.pk, msg1, ctx1, sigc)
      assert !mldsa65_verify_ctx(kp.pk, msg1, ctx0, sigc)
      println("mldsa65_sigctx=" + digest_hex(sigc))

      let sig255 = mldsa65_sign_internal(kp.sk, msg1, ctx255, rnd)
      assert mldsa65_verify_ctx(kp.pk, msg1, ctx255, sig255)
      println("mldsa65_sigctx255=" + digest_hex(sig255))

      // MlDsa65SigningKey owner parity
      var owner = mldsa65_signing_keygen_derand(seed)
      assert ct_eq(owner.public_key(), kp.pk)
      let osig = owner.sign_det(msg1)
      assert ct_eq(osig, sig1)
      (inout owner).clear()
      assert owner.sign_det(msg1).len() == 0usize

      // Negative & tamper checks
      var bad_ct = clone_bytes(sig1)
      bad_ct[0usize] = bad_ct[0usize] ^ 1u8
      assert !mldsa65_verify(kp.pk, msg1, bad_ct)

      var bad_z = clone_bytes(sig1)
      bad_z[48usize] = bad_z[48usize] ^ 0x80u8
      assert !mldsa65_verify(kp.pk, msg1, bad_z)

      // Bad hint padding (non-zero byte in unused hint slot)
      var bad_h = clone_bytes(sig1)
      let hoff = 48usize + 5usize * 640usize
      let used = to_usize(bad_h[hoff + 55usize + 5usize])
      if used < 55usize {
        bad_h[hoff + used] = 1u8
        assert !mldsa65_verify(kp.pk, msg1, bad_h)
      }
      // Wrong message / truncated sig / bad ctx len (>255)
      assert !mldsa65_verify(kp.pk, msg0, sig1)
      assert !mldsa65_verify(kp.pk, msg1, Bytes.empty())
      let bad_ctx = make_seq(256usize, 8usize)
      assert mldsa65_sign_internal(kp.sk, msg1, bad_ctx, rnd).len() == 0usize
      assert !mldsa65_verify_ctx(kp.pk, msg1, bad_ctx, sig1)

      // Malformed secret-key eta (> 2*eta = 8) must fail closed
      var bad_sk = clone_bytes(kp.sk)
      bad_sk[128usize] = 0xffu8
      assert mldsa65_sign_det(bad_sk, msg1).len() == 0usize
      println("mldsa65_neg_ok=1")
    }
    si += 1usize
  }
}

fn test_mldsa87() io -> Unit {
  let msg0 = Bytes.empty()
  let msg1 = make_seq(32usize, 3usize)
  let msg2 = make_seq(512usize, 4usize)
  let ctx0 = Bytes.empty()
  let ctx1 = "wave13-mldsa87-ctx".as_bytes()
  let ctx255 = make_seq(255usize, 9usize)
  let rnd = make_seq(32usize, 88usize)

  var si: USize = 0usize
  while si < 4usize {
    let seed = make_seq(32usize, 20usize + si)
    let kp = mldsa87_keygen_derand(seed)
    assert kp.pk.len() == 2592usize
    assert kp.sk.len() == 4896usize
    let tag = "mldsa87_s" + String.from_int(to_int(si))
    println(tag + "_pk=" + digest_hex(kp.pk))
    println(tag + "_sk=" + digest_hex(kp.sk))

    let sig0 = mldsa87_sign_det(kp.sk, msg0)
    assert sig0.len() == 4627usize
    assert mldsa87_verify(kp.pk, msg0, sig0)
    println(tag + "_sig0=" + digest_hex(sig0))

    let sig1 = mldsa87_sign_det(kp.sk, msg1)
    assert mldsa87_verify(kp.pk, msg1, sig1)
    println(tag + "_sig1=" + digest_hex(sig1))

    if si == 0usize {
      let sig2 = mldsa87_sign_det(kp.sk, msg2)
      assert mldsa87_verify(kp.pk, msg2, sig2)
      println("mldsa87_sig512=" + digest_hex(sig2))

      let sigc = mldsa87_sign_internal(kp.sk, msg1, ctx1, rnd)
      assert mldsa87_verify_ctx(kp.pk, msg1, ctx1, sigc)
      assert !mldsa87_verify_ctx(kp.pk, msg1, ctx0, sigc)
      println("mldsa87_sigctx=" + digest_hex(sigc))

      let sig255 = mldsa87_sign_internal(kp.sk, msg1, ctx255, rnd)
      assert mldsa87_verify_ctx(kp.pk, msg1, ctx255, sig255)
      println("mldsa87_sigctx255=" + digest_hex(sig255))

      var bad_ct = clone_bytes(sig1)
      bad_ct[0usize] = bad_ct[0usize] ^ 1u8
      assert !mldsa87_verify(kp.pk, msg1, bad_ct)
      var bad_z = clone_bytes(sig1)
      bad_z[64usize] = bad_z[64usize] ^ 0x80u8
      assert !mldsa87_verify(kp.pk, msg1, bad_z)
      assert !mldsa87_verify(kp.pk, msg0, sig1)

      var bad_sk = clone_bytes(kp.sk)
      bad_sk[128usize] = 0xffu8
      assert mldsa87_sign_det(bad_sk, msg1).len() == 0usize
      println("mldsa87_neg_ok=1")
    }
    si += 1usize
  }
}

fn test_mlkem1024() io -> Unit {
  var si: USize = 0usize
  while si < 2usize {
    let d = make_seq(32usize, 40usize + si)
    let z = make_seq(32usize, 50usize + si)
    let m = make_seq(32usize, 60usize + si)
    let kp = mlkem1024_keygen_derand(d, z)
    assert mlkem1024_validate_ek(kp.ek)
    let enc = mlkem1024_encaps_derand(kp.ek, m)
    let ss_dec = mlkem1024_decaps(kp.dk, enc.ct)
    assert ct_eq(enc.ss, ss_dec)

    var bad_ct = clone_bytes(enc.ct)
    bad_ct[0usize] = bad_ct[0usize] ^ 1u8
    let ss_rej = mlkem1024_decaps(kp.dk, bad_ct)
    assert !ct_eq(ss_rej, enc.ss)

    let tag = "mlkem1024_s" + String.from_int(to_int(si))
    println(tag + "_ek=" + digest_hex(kp.ek))
    println(tag + "_ct=" + digest_hex(enc.ct))
    println(tag + "_ss=" + bytes_to_hex(enc.ss))
    println(tag + "_rej=" + bytes_to_hex(ss_rej))

    if si == 0usize {
      // Non-canonical ek coefficient >= 3329 (0xfff = 4095) must be rejected
      var bad_ek = clone_bytes(kp.ek)
      bad_ek[0usize] = 0xffu8
      bad_ek[1usize] = bad_ek[1usize] | 0x0fu8
      assert !mlkem1024_validate_ek(bad_ek)
      match mlkem1024_encaps_derand_checked(bad_ek, m) {
        .some(_) { assert false }
        .none {}
      }
      println("mlkem1024_neg_ok=1")
    }
    si += 1usize
  }
}

fn test_ed25519() io -> Unit {
  // RFC 8032 TV1
  let sk1 = unhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
  let pk1 = ed25519_public_key(sk1)
  let sig1 = ed25519_sign(sk1, Bytes.empty())
  assert bytes_to_hex(pk1) == "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
  assert bytes_to_hex(sig1) == "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
  assert ed25519_verify(pk1, Bytes.empty(), sig1)

  // RFC 8032 TV2
  let sk2 = unhex("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb")
  let pk2 = ed25519_public_key(sk2)
  let m2 = unhex("72")
  let sig2 = ed25519_sign(sk2, m2)
  assert bytes_to_hex(pk2) == "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"
  assert bytes_to_hex(sig2) == "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"
  assert ed25519_verify(pk2, m2, sig2)

  // RFC 8032 TV3
  let sk3 = unhex("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7")
  let pk3 = ed25519_public_key(sk3)
  let m3 = unhex("af82")
  let sig3 = ed25519_sign(sk3, m3)
  assert bytes_to_hex(pk3) == "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025"
  assert bytes_to_hex(sig3) == "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"
  assert ed25519_verify(pk3, m3, sig3)
  println("ed25519_rfc8032_ok=1")

  // Extra seeds & multi-block messages + Ed25519->X25519 key agreement
  let msg_big = make_seq(1024usize, 33usize)
  let kp_a = ed25519_keypair_from_seed(make_seq(32usize, 71usize))
  let kp_b = ed25519_keypair_from_seed(make_seq(32usize, 72usize))
  let sig_a = ed25519_sign(kp_a.sk, msg_big)
  assert ed25519_verify(kp_a.pk, msg_big, sig_a)
  println("ed25519_a_pk=" + bytes_to_hex(kp_a.pk))
  println("ed25519_a_sig=" + bytes_to_hex(sig_a))

  match ed25519_x25519_agree(kp_a.sk, kp_b.pk) {
    .some(ab) {
      match ed25519_x25519_agree(kp_b.sk, kp_a.pk) {
        .some(ba) {
          assert ct_eq(ab, ba)
          println("ed25519_agree=" + bytes_to_hex(ab))
        }
        .none { assert false }
      }
    }
    .none { assert false }
  }

  // Negative security checks: tamper, malleable S >= L, non-canonical y >= p, small-order point
  var bad_sig = clone_bytes(sig1)
  bad_sig[0usize] = bad_sig[0usize] ^ 1u8
  assert !ed25519_verify(pk1, Bytes.empty(), bad_sig)
  assert !ed25519_verify(pk1, m2, sig1)

  // S >= L (set top byte of S to 0x10 + L -> 0x20)
  var mal_sig = clone_bytes(sig1)
  mal_sig[63usize] = 0x20u8
  assert !ed25519_verify(pk1, Bytes.empty(), mal_sig)

  // Non-canonical y = 2^255 - 19 (ed ff..ff 7f)
  let noncanon_pk = unhex("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f")
  assert !ed25519_verify(noncanon_pk, Bytes.empty(), sig1)

  // Identity point with sign bit = 1 (x==0 && sign==1)
  let id_neg = unhex("0100000000000000000000000000000000000000000000000000000000000080")
  assert !ed25519_verify(id_neg, Bytes.empty(), sig1)

  // Small-order identity point (01 00..00)
  let id_pt = unhex("0100000000000000000000000000000000000000000000000000000000000000")
  assert !ed25519_verify(id_pt, Bytes.empty(), sig1)
  match ed25519_x25519_agree(kp_a.sk, id_pt) {
    .some(_) { assert false }
    .none {}
  }
  println("ed25519_neg_ok=1")
}

fn test_hashes_kdf() io -> Unit {
  let key32 = make_seq(32usize, 5usize)
  let key140 = make_seq(140usize, 6usize)
  let salt = make_seq(24usize, 7usize)
  let info = "wave13-hkdf-info".as_bytes()

  // SHA-256 & SHA-384 boundaries: 0, 55, 56, 64, 111, 112, 128, 256, 4096
  let lens: [USize; 9] = [0usize, 55usize, 56usize, 64usize, 111usize, 112usize, 128usize, 256usize, 4096usize]
  var i: USize = 0usize
  while i < 9usize {
    let n = lens[i]
    let d = make_seq(n, 17usize)
    let h256 = sha256_bytes(d)
    let h384 = sha384_bytes(d)
    // Verify streaming Sha256Hasher matches one-shot across odd chunk splits
    var sh = Sha256Hasher.new()
    if n > 19usize {
      (inout sh).update_slice(d, 0usize, 19usize)
      (inout sh).update_slice(d, 19usize, n - 19usize)
    } else {
      (inout sh).update(d)
    }
    assert ct_eq(sh.finalize(), h256)
    let tag = String.from_int(to_int(n))
    println("sha256_" + tag + "=" + bytes_to_hex(h256))
    println("sha384_" + tag + "=" + bytes_to_hex(h384))
    i += 1usize
  }

  let msg300 = make_seq(300usize, 17usize)
  println("hmac256_short=" + bytes_to_hex(hmac_sha256(key32, msg300)))
  println("hmac256_long=" + bytes_to_hex(hmac_sha256(key140, msg300)))
  println("hmac384_short=" + bytes_to_hex(hmac_sha384(key32, msg300)))
  println("hmac384_long=" + bytes_to_hex(hmac_sha384(key140, msg300)))
  let prk256 = hkdf_sha256_extract(salt, msg300)
  println("hkdf256=" + bytes_to_hex(hkdf_sha256_expand(prk256, info, 72usize)))
  let prk384 = hkdf_sha384_extract(salt, msg300)
  println("hkdf384=" + bytes_to_hex(hkdf_sha384_expand(prk384, info, 72usize)))

  // SHA-3 / SHAKE rate boundaries: 0, 71, 72, 135, 136, 167, 168, 512
  let klens: [USize; 8] = [0usize, 71usize, 72usize, 135usize, 136usize, 167usize, 168usize, 512usize]
  i = 0usize
  while i < 8usize {
    let n = klens[i]
    let d = make_seq(n, 23usize)
    let tag = String.from_int(to_int(n))
    println("sha3_256_" + tag + "=" + bytes_to_hex(sha3_256_bytes(d)))
    println("sha3_512_" + tag + "=" + bytes_to_hex(sha3_512_bytes(d)))
    println("shake128_" + tag + "=" + bytes_to_hex(shake128(d, 64usize)))
    println("shake256_" + tag + "=" + bytes_to_hex(shake256(d, 64usize)))
    i += 1usize
  }
  let xof_in = make_seq(200usize, 23usize)
  println("shake128_xof512=" + digest_hex(shake128(xof_in, 512usize)))
  println("shake256_xof512=" + digest_hex(shake256(xof_in, 512usize)))
}

fn test_symmetric_blake_argon() io -> Unit {
  // RFC 8439 §2.4.2, §2.5.2, §2.8.2 & XChaCha20-Poly1305 draft A.3.1
  let k242 = unhex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
  let n242 = unhex("000000000000004a00000000")
  let pt242 = "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.".as_bytes()
  let ct242 = chacha20_xor(k242, n242, 1u32, pt242)
  assert bytes_to_hex(ct242) == "6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0bf91b65c5524733ab8f593dabcd62b3571639d624e65152ab8f530c359f0861d807ca0dbf500d6a6156a38e088a22b65e52bc514d16ccf806818ce91ab77937365af90bbf74a35be6b40b8eedf2785e42874d"

  let pk = unhex("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b")
  let pm = "Cryptographic Forum Research Group".as_bytes()
  assert bytes_to_hex(poly1305_mac(pk, pm)) == "a8061dc1305136c6c22b8baf0c0127a9"

  let k282 = unhex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
  let n282 = unhex("070000004041424344454647")
  let a282 = unhex("50515253c0c1c2c3c4c5c6c7")
  let c282 = chacha20poly1305_encrypt(k282, n282, a282, pt242)
  assert bytes_to_hex(c282) == "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d63dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b3692ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc3ff4def08e4b7a9de576d26586cec64b61161ae10b594f09e26a7e902ecbd0600691"
  match chacha20poly1305_decrypt(k282, n282, a282, c282) {
    .some(p) { assert ct_eq(p, pt242) }
    .none { assert false }
  }

  let xn = unhex("404142434445464748494a4b4c4d4e4f5051525354555657")
  let xc = xchacha20poly1305_encrypt(k282, xn, a282, pt242)
  assert bytes_to_hex(xc) == "bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b4522f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff921f9664c97637da9768812f615c68b13b52ec0875924c1c7987947deafd8780acf49"
  match xchacha20poly1305_decrypt(k282, xn, a282, xc) {
    .some(p) { assert ct_eq(p, pt242) }
    .none { assert false }
  }
  println("rfc8439_xchacha_ok=1")

  // Edge lengths across Poly1305 & ChaCha20-Poly1305 (AVX2 512B + scalar 64B + 16B tail + 0B)
  let plens: [USize; 12] = [0usize, 1usize, 15usize, 16usize, 17usize, 63usize, 64usize, 65usize, 511usize, 512usize, 513usize, 4096usize]
  let empty_aad = Bytes.empty()
  var i: USize = 0usize
  while i < 12usize {
    let n = plens[i]
    let d = make_seq(n, 31usize)
    let mac = poly1305_mac(pk, d)
    let aad = if (i & 1usize) == 0usize { empty_aad } else { a282 }
    let ct = chacha20poly1305_encrypt(k282, n282, aad, d)
    match chacha20poly1305_decrypt(k282, n282, aad, ct) {
      .some(pt) { assert ct_eq(pt, d) }
      .none { assert false }
    }
    // Tamper tag -> must fail
    var bad_ct = clone_bytes(ct)
    bad_ct[ct.len() - 1usize] = bad_ct[ct.len() - 1usize] ^ 1u8
    match chacha20poly1305_decrypt(k282, n282, aad, bad_ct) {
      .some(_) { assert false }
      .none {}
    }
    if n > 0usize {
      var bad_ct2 = clone_bytes(ct)
      bad_ct2[0usize] = bad_ct2[0usize] ^ 1u8
      match chacha20poly1305_decrypt(k282, n282, aad, bad_ct2) {
        .some(_) { assert false }
        .none {}
      }
    }
    let tag = String.from_int(to_int(n))
    println("poly1305_" + tag + "=" + bytes_to_hex(mac))
    println("aead_" + tag + "=" + digest_hex(ct))
    i += 1usize
  }
  println("hchacha20=" + bytes_to_hex(hchacha20(k282, make_seq(16usize, 32usize))))

  // BLAKE2b boundaries (0, 1, 127, 128, 129, 255, 256, 257, 4096) unkeyed & keyed
  let blens: [USize; 9] = [0usize, 1usize, 127usize, 128usize, 129usize, 255usize, 256usize, 257usize, 4096usize]
  let bkey = make_seq(32usize, 41usize)
  i = 0usize
  while i < 9usize {
    let n = blens[i]
    let d = make_seq(n, 43usize)
    let tag = String.from_int(to_int(n))
    println("blake2b_64_" + tag + "=" + bytes_to_hex(blake2b(d, 64usize)))
    println("blake2b_k32_" + tag + "=" + bytes_to_hex(blake2b_keyed(bkey, d, 32usize)))
    i += 1usize
  }
  println("blake2b_1=" + bytes_to_hex(blake2b(make_seq(130usize, 43usize), 1usize)))
  println("blake2b_16=" + bytes_to_hex(blake2b(make_seq(130usize, 43usize), 16usize)))

  // BLAKE3 + Argon2id regression (Argon2id relies on b2b_*)
  let b3_in = make_seq(4096usize, 47usize)
  println("blake3_256=" + bytes_to_hex(blake3_256(b3_in)))
  println("blake3_keyed=" + bytes_to_hex(blake3_keyed(bkey, b3_in)))
  println("blake3_kdf=" + bytes_to_hex(blake3_derive_key("wave13-kdf", b3_in, 48usize)))
  println("blake3_xof=" + digest_hex(blake3_xof(b3_in, 128usize)))

  let pw = "wave13-password".as_bytes()
  let slt = "wave13-salt-16by".as_bytes()
  let a2 = argon2id_hash(pw, slt, 1u32, 32u32, 1u32, 32usize)
  let phc = argon2id_hash_encoded(pw, slt, 1u32, 32u32, 1u32, 32usize)
  assert argon2id_verify_encoded(phc, pw)
  assert !argon2id_verify_encoded(phc, "wrong".as_bytes())
  println("argon2id=" + bytes_to_hex(a2))
}

fn run_all() io -> Unit {
  test_mldsa65()
  test_mldsa87()
  test_mlkem1024()
  test_ed25519()
  test_hashes_kdf()
  test_symmetric_blake_argon()
}

fn main() io -> Unit {
  // Warm up lazy one-time static tables before recording live heap baseline
  let w0 = sha384_bytes(Bytes.empty())
  assert w0.len() == 48usize
  let live0 = heap_live_count()
  run_all()
  let live1 = heap_live_count()
  println("HEAP_DELTA=" + String.from_int(to_int(live1 - live0)))
  assert live1 == live0
  println("WAVE13_ALL_OK")
}
'''


def verify_python_references(kv: dict[str, str]):
    """Cross-check Sweat's hash/MAC/KDF/SHA-3/SHAKE/BLAKE2b outputs directly against Python stdlib."""
    mismatches = []

    for n in (0, 55, 56, 64, 111, 112, 128, 256, 4096):
        d = make_seq(n, 17)
        exp256 = hashlib.sha256(d).hexdigest()
        exp384 = hashlib.sha384(d).hexdigest()
        if kv.get(f"sha256_{n}") != exp256:
            mismatches.append(f"sha256_{n}: got {kv.get(f'sha256_{n}')} != {exp256}")
        if kv.get(f"sha384_{n}") != exp384:
            mismatches.append(f"sha384_{n}: got {kv.get(f'sha384_{n}')} != {exp384}")

    key32 = make_seq(32, 5)
    key140 = make_seq(140, 6)
    salt = make_seq(24, 7)
    info = b"wave13-hkdf-info"
    msg300 = make_seq(300, 17)
    checks_hmac = [
        ("hmac256_short", py_hmac.new(key32, msg300, hashlib.sha256).hexdigest()),
        ("hmac256_long", py_hmac.new(key140, msg300, hashlib.sha256).hexdigest()),
        ("hmac384_short", py_hmac.new(key32, msg300, hashlib.sha384).hexdigest()),
        ("hmac384_long", py_hmac.new(key140, msg300, hashlib.sha384).hexdigest()),
        ("hkdf256", py_hkdf(hashlib.sha256, salt, msg300, info, 72).hex()),
        ("hkdf384", py_hkdf(hashlib.sha384, salt, msg300, info, 72).hex()),
    ]
    for k, exp in checks_hmac:
        if kv.get(k) != exp:
            mismatches.append(f"{k}: got {kv.get(k)} != {exp}")

    for n in (0, 71, 72, 135, 136, 167, 168, 512):
        d = make_seq(n, 23)
        for name, exp in [
            (f"sha3_256_{n}", hashlib.sha3_256(d).hexdigest()),
            (f"sha3_512_{n}", hashlib.sha3_512(d).hexdigest()),
            (f"shake128_{n}", hashlib.shake_128(d).hexdigest(64)),
            (f"shake256_{n}", hashlib.shake_256(d).hexdigest(64)),
        ]:
            if kv.get(name) != exp:
                mismatches.append(f"{name}: got {kv.get(name)} != {exp}")

    xof_in = make_seq(200, 23)
    if kv.get("shake128_xof512") != hashlib.sha256(hashlib.shake_128(xof_in).digest(512)).hexdigest():
        mismatches.append("shake128_xof512 mismatch")
    if kv.get("shake256_xof512") != hashlib.sha256(hashlib.shake_256(xof_in).digest(512)).hexdigest():
        mismatches.append("shake256_xof512 mismatch")

    bkey = make_seq(32, 41)
    for n in (0, 1, 127, 128, 129, 255, 256, 257, 4096):
        d = make_seq(n, 43)
        exp64 = hashlib.blake2b(d, digest_size=64).hexdigest()
        expk = hashlib.blake2b(d, digest_size=32, key=bkey).hexdigest()
        if kv.get(f"blake2b_64_{n}") != exp64:
            mismatches.append(f"blake2b_64_{n}: got {kv.get(f'blake2b_64_{n}')} != {exp64}")
        if kv.get(f"blake2b_k32_{n}") != expk:
            mismatches.append(f"blake2b_k32_{n}: got {kv.get(f'blake2b_k32_{n}')} != {expk}")
    d130 = make_seq(130, 43)
    if kv.get("blake2b_1") != hashlib.blake2b(d130, digest_size=1).hexdigest():
        mismatches.append("blake2b_1 mismatch")
    if kv.get("blake2b_16") != hashlib.blake2b(d130, digest_size=16).hexdigest():
        mismatches.append("blake2b_16 mismatch")

    check(
        len(mismatches) == 0,
        "Python hashlib/hmac/HKDF reference KATs match (SHA-256/384, HMAC, HKDF, SHA3/SHAKE, BLAKE2b)",
        "; ".join(mismatches[:5]),
    )


def verify_openssl_cross(compiler: Path, td: Path):
    """Cross-verify Sweat ML-DSA-65, ML-DSA-87, and Ed25519 against installed OpenSSL (if supported)."""
    if not OPENSSL:
        return
    probe = subprocess.run([OPENSSL, "list", "-public-key-algorithms"], capture_output=True, text=True)
    if "ML-DSA-65" not in probe.stdout or "ML-DSA-87" not in probe.stdout:
        print("  [SKIP] OpenSSL does not advertise ML-DSA-65/87")
        return

    src = r'''@forbid(unsafe)
module wave13_openssl_xcheck
use std.io (println)
use std.rt (to_u8)
use std.pqc (
  bytes_to_hex,
  mldsa65_keygen_derand, mldsa65_sign_det, mldsa65_verify,
  mldsa87_keygen_derand, mldsa87_sign_det, mldsa87_verify,
  ed25519_keypair_from_seed, ed25519_sign, ed25519_verify
)

fn make_seq(n: USize, s: USize) -> Bytes {
  var out = Bytes.with_capacity(n)
  var i: USize = 0usize
  while i < n { out.push(to_u8((i * 73usize + s * 19usize + 11usize) & 255usize)); i += 1usize }
  out
}

fn main() io -> Unit {
  let msg = "Wave 13 OpenSSL bidirectional cross-verification message".as_bytes()
  let s65 = make_seq(32usize, 1usize)
  let kp65 = mldsa65_keygen_derand(s65)
  let sig65 = mldsa65_sign_det(kp65.sk, msg)
  assert mldsa65_verify(kp65.pk, msg, sig65)
  println("s65=" + bytes_to_hex(s65))
  println("pk65=" + bytes_to_hex(kp65.pk))
  println("sig65=" + bytes_to_hex(sig65))

  let s87 = make_seq(32usize, 2usize)
  let kp87 = mldsa87_keygen_derand(s87)
  let sig87 = mldsa87_sign_det(kp87.sk, msg)
  assert mldsa87_verify(kp87.pk, msg, sig87)
  println("s87=" + bytes_to_hex(s87))
  println("pk87=" + bytes_to_hex(kp87.pk))
  println("sig87=" + bytes_to_hex(sig87))

  let sed = make_seq(32usize, 3usize)
  let kped = ed25519_keypair_from_seed(sed)
  let siged = ed25519_sign(kped.sk, msg)
  assert ed25519_verify(kped.pk, msg, siged)
  println("sed=" + bytes_to_hex(sed))
  println("pked=" + bytes_to_hex(kped.pk))
  println("siged=" + bytes_to_hex(siged))
}
'''
    sp = td / "w13_ossl.swt"
    exe = td / "w13_ossl"
    sp.write_text(src)
    subprocess.run([str(compiler), "build", "--no-cache", "--release", "-o", str(exe), str(sp)], check=True)
    out = subprocess.run([str(exe)], capture_output=True, text=True, check=True).stdout
    kv = dict(ln.split("=", 1) for ln in out.strip().splitlines() if "=" in ln)
    msg_p = td / "ossl_msg.bin"
    msg_p.write_bytes(b"Wave 13 OpenSSL bidirectional cross-verification message")

    def der_mldsa_seed_priv(alg_oid: bytes, seed: bytes) -> bytes:
        # RFC 9881 / OpenSSL PKCS#8 seed-only private key:
        # SEQUENCE { INTEGER 0, SEQUENCE { OID }, OCTET STRING { [0] (32-byte seed) } }
        def tlv(tag: int, val: bytes) -> bytes:
            n = len(val)
            if n < 0x80:
                lb = bytes([n])
            elif n < 0x100:
                lb = bytes([0x81, n])
            else:
                lb = bytes([0x82, n >> 8, n & 0xFF])
            return bytes([tag]) + lb + val

        inner = tlv(0x80, seed)
        return tlv(0x30, b"\x02\x01\x00" + tlv(0x30, alg_oid) + tlv(0x04, inner))

    # OIDs: ML-DSA-65 = 2.16.840.1.101.3.4.3.18, ML-DSA-87 = 2.16.840.1.101.3.4.3.19
    oid65 = bytes.fromhex("0609608648016503040312")
    oid87 = bytes.fromhex("0609608648016503040313")
    oid_ed = bytes.fromhex("06032b6570")

    for alg, oid, sk_k, pk_k, sig_k in [
        ("ML-DSA-65", oid65, "s65", "pk65", "sig65"),
        ("ML-DSA-87", oid87, "s87", "pk87", "sig87"),
    ]:
        seed = bytes.fromhex(kv[sk_k])
        der_p = td / f"{alg}.priv.der"
        pub_p = td / f"{alg}.pub.pem"
        osig_p = td / f"{alg}.ossl.sig"
        ssig_p = td / f"{alg}.sweat.sig"
        der_p.write_bytes(der_mldsa_seed_priv(oid, seed))
        ssig_p.write_bytes(bytes.fromhex(kv[sig_k]))
        subprocess.run([OPENSSL, "pkey", "-inform", "DER", "-in", str(der_p), "-pubout", "-out", str(pub_p)], check=True, capture_output=True)
        # OpenSSL verifies Sweat's deterministic signature
        rv = subprocess.run([OPENSSL, "pkeyutl", "-verify", "-pubin", "-inkey", str(pub_p), "-in", str(msg_p), "-sigfile", str(ssig_p), "-rawin"], capture_output=True, text=True)
        # OpenSSL deterministic sign matches Sweat's deterministic signature byte-for-byte!
        rs = subprocess.run([OPENSSL, "pkeyutl", "-sign", "-keyform", "DER", "-inkey", str(der_p), "-in", str(msg_p), "-out", str(osig_p), "-rawin", "-pkeyopt", "deterministic:1"], capture_output=True, text=True)
        exact = rs.returncode == 0 and osig_p.read_bytes() == bytes.fromhex(kv[sig_k])
        check(
            rv.returncode == 0 and exact,
            f"OpenSSL cross-check {alg}: OpenSSL verifies Sweat sig AND det-sign is byte-identical",
            f"verify_rc={rv.returncode} sign_rc={rs.returncode} exact={exact} err={rv.stderr + rs.stderr}",
        )

    # Ed25519 PKCS#8 DER
    ed_seed = bytes.fromhex(kv["sed"])
    ed_der = b"\x30\x2e\x02\x01\x00\x30\x05" + oid_ed + b"\x04\x22\x04\x20" + ed_seed
    ed_p = td / "ed.priv.der"
    ed_pub = td / "ed.pub.pem"
    ed_osig = td / "ed.ossl.sig"
    ed_ssig = td / "ed.sweat.sig"
    ed_p.write_bytes(ed_der)
    ed_ssig.write_bytes(bytes.fromhex(kv["siged"]))
    subprocess.run([OPENSSL, "pkey", "-inform", "DER", "-in", str(ed_p), "-pubout", "-out", str(ed_pub)], check=True, capture_output=True)
    rv = subprocess.run([OPENSSL, "pkeyutl", "-verify", "-pubin", "-inkey", str(ed_pub), "-in", str(msg_p), "-sigfile", str(ed_ssig), "-rawin"], capture_output=True, text=True)
    rs = subprocess.run([OPENSSL, "pkeyutl", "-sign", "-keyform", "DER", "-inkey", str(ed_p), "-in", str(msg_p), "-out", str(ed_osig), "-rawin"], capture_output=True, text=True)
    exact_ed = rs.returncode == 0 and ed_osig.read_bytes() == bytes.fromhex(kv["siged"])
    check(
        rv.returncode == 0 and exact_ed,
        "OpenSSL cross-check Ed25519: OpenSSL verifies Sweat sig AND sign is byte-identical",
        f"verify_rc={rv.returncode} sign_rc={rs.returncode} exact={exact_ed}",
    )


def run_benchmarks(compiler: Path, baseline: Path | None, td: Path):
    """Run before/after x86-64 --release benchmark table across all PQC & crypto primitives."""
    print("\n=== Wave 13 Crypto & PQC Benchmarks (x86-64 --release) ===")
    bench_src = r'''module wave13_bench
use std.io (println)
use std.time (monotonic_ns)
use std.rt (to_u8, to_int)
use std.pqc (
  mldsa65_keygen_derand, mldsa65_sign_det, mldsa65_verify,
  mldsa87_keygen_derand, mldsa87_sign_det, mldsa87_verify,
  mlkem1024_keygen_derand, mlkem1024_encaps_derand, mlkem1024_decaps,
  ed25519_keypair_from_seed, ed25519_sign, ed25519_verify,
  sha3_256_bytes, shake128, shake256,
  sha384_bytes, sha256_bytes,
  poly1305_mac, chacha20poly1305_encrypt, chacha20poly1305_decrypt,
  blake2b, blake3_256
)

fn make_buf(n: USize, seed: USize) -> Bytes {
  var b = Bytes.with_capacity(n)
  var i: USize = 0usize
  while i < n { b.push(to_u8((i * 37usize + seed * 13usize + 7usize) & 255usize)); i += 1usize }
  b
}

fn emit(name: String, total_ns: U64, iters: Int) io -> Unit {
  let ns_per = to_int(total_ns) / iters
  println(name + "=" + String.from_int(ns_per))
}

fn main() io -> Unit {
  let seed = make_buf(32usize, 1usize)
  let seed2 = make_buf(32usize, 2usize)
  let msg = make_buf(64usize, 3usize)
  let buf64k = make_buf(65536usize, 4usize)
  let key32 = make_buf(32usize, 5usize)
  let nonce12 = make_buf(12usize, 6usize)
  let aad = make_buf(32usize, 7usize)

  // Warmup
  let kp65 = mldsa65_keygen_derand(seed)
  let sig65 = mldsa65_sign_det(kp65.sk, msg)
  assert mldsa65_verify(kp65.pk, msg, sig65)

  let kp87 = mldsa87_keygen_derand(seed)
  let sig87 = mldsa87_sign_det(kp87.sk, msg)
  assert mldsa87_verify(kp87.pk, msg, sig87)

  let m32 = make_buf(32usize, 8usize)
  let kpkem = mlkem1024_keygen_derand(seed, seed2)
  let enckem = mlkem1024_encaps_derand(kpkem.ek, m32)
  let _ = mlkem1024_decaps(kpkem.dk, enckem.ct)

  let kped = ed25519_keypair_from_seed(seed)
  let siged = ed25519_sign(kped.sk, msg)
  assert ed25519_verify(kped.pk, msg, siged)

  let ct64k = chacha20poly1305_encrypt(key32, nonce12, aad, buf64k)
  let _ = sha384_bytes(buf64k)
  let _ = blake2b(buf64k, 64usize)

  // ML-DSA-65
  var t0 = monotonic_ns()
  var i = 0
  while i < 60 { let _ = mldsa65_keygen_derand(seed); i += 1 }
  emit("mldsa65_keygen", monotonic_ns() - t0, 60)

  t0 = monotonic_ns(); i = 0
  while i < 30 { let _ = mldsa65_sign_det(kp65.sk, msg); i += 1 }
  emit("mldsa65_sign_det", monotonic_ns() - t0, 30)

  t0 = monotonic_ns(); i = 0
  while i < 60 { assert mldsa65_verify(kp65.pk, msg, sig65); i += 1 }
  emit("mldsa65_verify", monotonic_ns() - t0, 60)

  // ML-DSA-87
  t0 = monotonic_ns(); i = 0
  while i < 40 { let _ = mldsa87_keygen_derand(seed); i += 1 }
  emit("mldsa87_keygen", monotonic_ns() - t0, 40)

  t0 = monotonic_ns(); i = 0
  while i < 30 { let _ = mldsa87_sign_det(kp87.sk, msg); i += 1 }
  emit("mldsa87_sign_det", monotonic_ns() - t0, 30)

  t0 = monotonic_ns(); i = 0
  while i < 40 { assert mldsa87_verify(kp87.pk, msg, sig87); i += 1 }
  emit("mldsa87_verify", monotonic_ns() - t0, 40)

  // ML-KEM-1024
  t0 = monotonic_ns(); i = 0
  while i < 40 { let _ = mlkem1024_keygen_derand(seed, seed2); i += 1 }
  emit("mlkem1024_keygen", monotonic_ns() - t0, 40)

  t0 = monotonic_ns(); i = 0
  while i < 40 { let _ = mlkem1024_encaps_derand(kpkem.ek, m32); i += 1 }
  emit("mlkem1024_encaps", monotonic_ns() - t0, 40)

  t0 = monotonic_ns(); i = 0
  while i < 40 { let _ = mlkem1024_decaps(kpkem.dk, enckem.ct); i += 1 }
  emit("mlkem1024_decaps", monotonic_ns() - t0, 40)

  // Ed25519
  t0 = monotonic_ns(); i = 0
  while i < 100 { let _ = ed25519_keypair_from_seed(seed); i += 1 }
  emit("ed25519_keygen", monotonic_ns() - t0, 100)

  t0 = monotonic_ns(); i = 0
  while i < 100 { let _ = ed25519_sign(kped.sk, msg); i += 1 }
  emit("ed25519_sign", monotonic_ns() - t0, 100)

  t0 = monotonic_ns(); i = 0
  while i < 100 { assert ed25519_verify(kped.pk, msg, siged); i += 1 }
  emit("ed25519_verify", monotonic_ns() - t0, 100)

  // SHA3 / SHAKE (64 KiB)
  t0 = monotonic_ns(); i = 0
  while i < 20 { let _ = sha3_256_bytes(buf64k); i += 1 }
  emit("sha3_256_64k", monotonic_ns() - t0, 20)

  t0 = monotonic_ns(); i = 0
  while i < 20 { let _ = shake128(buf64k, 64usize); i += 1 }
  emit("shake128_64k", monotonic_ns() - t0, 20)

  t0 = monotonic_ns(); i = 0
  while i < 20 { let _ = shake256(buf64k, 64usize); i += 1 }
  emit("shake256_64k", monotonic_ns() - t0, 20)

  // SHA-384 / SHA-256 / Poly1305 / ChaCha20-Poly1305 / BLAKE2b / BLAKE3 (64 KiB)
  t0 = monotonic_ns(); i = 0
  while i < 100 { let _ = sha384_bytes(buf64k); i += 1 }
  emit("sha384_64k", monotonic_ns() - t0, 100)

  t0 = monotonic_ns(); i = 0
  while i < 200 { let _ = sha256_bytes(buf64k); i += 1 }
  emit("sha256_64k", monotonic_ns() - t0, 200)

  t0 = monotonic_ns(); i = 0
  while i < 200 { let _ = poly1305_mac(key32, buf64k); i += 1 }
  emit("poly1305_64k", monotonic_ns() - t0, 200)

  t0 = monotonic_ns(); i = 0
  while i < 150 { let _ = chacha20poly1305_encrypt(key32, nonce12, aad, buf64k); i += 1 }
  emit("chacha20poly1305_enc_64k", monotonic_ns() - t0, 150)

  t0 = monotonic_ns(); i = 0
  while i < 150 { let _ = chacha20poly1305_decrypt(key32, nonce12, aad, ct64k); i += 1 }
  emit("chacha20poly1305_dec_64k", monotonic_ns() - t0, 150)

  t0 = monotonic_ns(); i = 0
  while i < 150 { let _ = blake2b(buf64k, 64usize); i += 1 }
  emit("blake2b_64k", monotonic_ns() - t0, 150)

  t0 = monotonic_ns(); i = 0
  while i < 200 { let _ = blake3_256(buf64k); i += 1 }
  emit("blake3_64k", monotonic_ns() - t0, 200)
}
'''
    bsrc = td / "wave13_bench.swt"
    bsrc.write_text(bench_src)

    def run_one(comp: Path, tag: str) -> dict[str, int]:
        exe = td / f"bench_{tag}"
        subprocess.run([str(comp), "build", "--no-cache", "--release", "-o", str(exe), str(bsrc)], check=True)
        r = subprocess.run([str(exe)], capture_output=True, text=True, check=True)
        return {k: int(v) for k, v in (ln.split("=", 1) for ln in r.stdout.strip().splitlines() if "=" in ln)}

    after = run_one(compiler, "after")
    bulk_ops = {
        "sha3_256_64k", "shake128_64k", "shake256_64k",
        "sha384_64k", "sha256_64k", "poly1305_64k",
        "chacha20poly1305_enc_64k", "chacha20poly1305_dec_64k",
        "blake2b_64k", "blake3_64k",
    }

    if baseline and baseline.exists():
        before = run_one(baseline, "before")
        print(f"  | {'Operation':<26} | {'Before (us)':>11} | {'After (us)':>10} | {'Speedup':>8} | {'After MB/s':>10} |")
        print(f"  |{'-'*28}|{'-'*13}|{'-'*12}|{'-'*10}|{'-'*12}|")
        for k, a_ns in after.items():
            b_ns = before.get(k, 0)
            b_us = b_ns / 1000.0
            a_us = a_ns / 1000.0
            sp = f"{b_ns / a_ns:.2f}x" if a_ns > 0 and b_ns > 0 else "-"
            mbs = f"{(65536.0 * 1e9) / (a_ns * 1e6):.1f}" if k in bulk_ops and a_ns > 0 else "-"
            print(f"  | {k:<26} | {b_us:>11.1f} | {a_us:>10.1f} | {sp:>8} | {mbs:>10} |")
    else:
        print(f"  | {'Operation':<26} | {'Latency (us)':>12} | {'MB/s':>10} |")
        print(f"  |{'-'*28}|{'-'*14}|{'-'*12}|")
        for k, a_ns in after.items():
            mbs = f"{(65536.0 * 1e9) / (a_ns * 1e6):.1f}" if k in bulk_ops and a_ns > 0 else "-"
            print(f"  | {k:<26} | {a_ns / 1000.0:>12.1f} | {mbs:>10} |")


def main():
    ap = argparse.ArgumentParser(description="Wave 13 PQC & Crypto KAT, Differential Parity, Security & Benchmark Suite")
    ap.add_argument("--compiler", default=str(ROOT / "build" / "sweat-stage2"), help="Path to Sweat compiler under test")
    ap.add_argument("--baseline", default="", help="Optional baseline compiler for bit-exact differential parity & benchmark table")
    ap.add_argument("--bench", action="store_true", help="Run before/after x86-64 --release benchmark suite")
    args = ap.parse_args()

    compiler = Path(args.compiler)
    assert compiler.exists(), f"compiler not found: {compiler}"
    baseline = Path(args.baseline) if args.baseline else None
    if baseline is not None:
        assert baseline.exists(), f"baseline compiler not found: {baseline}"

    print("=== Wave 13 Crypto & PQC KAT, Differential Parity, Security & Cross-Target Suite ===")

    with tempfile.TemporaryDirectory(prefix="sweat_wave13_") as td_str:
        td = Path(td_str)
        src_path = td / "wave13_parity.swt"
        src_path.write_text(build_parity_source())

        # Static checks on @forbid(unsafe) parity source
        rc_chk = subprocess.run([str(compiler), "check", "--human", str(src_path)], capture_output=True, text=True)
        check(rc_chk.returncode == 0, "compiler check on @forbid(unsafe) parity suite", rc_chk.stdout + rc_chk.stderr)
        rc_lnt = subprocess.run([str(compiler), "lint", "--strict-security", "--human", str(src_path)], capture_output=True, text=True)
        check(rc_lnt.returncode == 0, "lint --strict-security on @forbid(unsafe) parity suite", rc_lnt.stdout + rc_lnt.stderr)

        # Cross-target build & execution
        targets = [
            ("x86_64-linux", ["--release"]),
            ("x86_64-linux", ["--no-opt"]),
        ]
        if QEMU and Path(QEMU).exists():
            targets.append(("aarch64-linux", ["--release"]))
        if NODE and Path(NODE).exists():
            targets.append(("wasm32", ["--release"]))

        ref_stdout: str | None = None
        ref_kv: dict[str, str] = {}

        for target, extra in targets:
            tag = "_".join(f.strip("-") for f in extra)
            out = td / f"w13_{target}_{tag}"
            if target == "wasm32":
                out = out.with_suffix(".wasm")
            cmd = [str(compiler), "build", "--no-cache", *extra, "--target", target, "-o", str(out), "--human", str(src_path)]
            rb = subprocess.run(cmd, capture_output=True, text=True)
            if rb.returncode != 0:
                check(False, f"{target} {' '.join(extra)} build", rb.stdout + rb.stderr)
                continue
            if target == "x86_64-linux":
                ok_pie, pie_err = assert_zero_libc_pie(str(out))
                check(ok_pie, f"{target} {' '.join(extra)} zero-libc static PIE / NX ELF", pie_err)

            if target == "wasm32":
                rr = run_wasm_wasi(str(out))
            elif target == "aarch64-linux":
                rr = subprocess.run([QEMU, str(out)], capture_output=True, text=True, timeout=180)
            else:
                rr = subprocess.run([str(out)], capture_output=True, text=True, timeout=180)

            ok = (
                rr.returncode == 0
                and "HEAP_DELTA=0" in rr.stdout
                and "WAVE13_ALL_OK" in rr.stdout
                and "mldsa65_neg_ok=1" in rr.stdout
                and "mldsa87_neg_ok=1" in rr.stdout
                and "mlkem1024_neg_ok=1" in rr.stdout
                and "ed25519_rfc8032_ok=1" in rr.stdout
                and "ed25519_neg_ok=1" in rr.stdout
                and "rfc8439_xchacha_ok=1" in rr.stdout
            )
            check(
                ok,
                f"{target} {' '.join(extra)} @forbid(unsafe) KATs + negative security checks + 0 leaks",
                f"rc={rr.returncode} tail={rr.stdout[-300:]!r} err={rr.stderr!r}",
            )
            if ok:
                norm_out = rr.stdout.replace("\r\n", "\n")
                if ref_stdout is None:
                    ref_stdout = norm_out
                    ref_kv = dict(ln.split("=", 1) for ln in norm_out.strip().splitlines() if "=" in ln)
                else:
                    check(
                        norm_out == ref_stdout,
                        f"{target} {' '.join(extra)} byte-for-byte parity with x86_64 --release",
                        "stdout digest mismatch between targets",
                    )

        # Independent Python stdlib reference checks
        if ref_kv:
            verify_python_references(ref_kv)

        # Differential byte-for-byte parity vs --baseline compiler
        if baseline is not None and ref_stdout is not None:
            base_exe = td / "w13_baseline_x64"
            rb = subprocess.run(
                [str(baseline), "build", "--no-cache", "--release", "--target", "x86_64-linux", "-o", str(base_exe), "--human", str(src_path)],
                capture_output=True, text=True,
            )
            if rb.returncode != 0:
                check(False, "baseline compiler build", rb.stdout + rb.stderr)
            else:
                rr = subprocess.run([str(base_exe)], capture_output=True, text=True, timeout=180)
                base_out = rr.stdout.replace("\r\n", "\n")
                diff_detail = ""
                if base_out != ref_stdout:
                    b_lines = base_out.splitlines()
                    c_lines = ref_stdout.splitlines()
                    for idx, (bl, cl) in enumerate(zip(b_lines, c_lines)):
                        if bl != cl:
                            diff_detail = f"first diff line {idx}: baseline={bl!r} vs compiler={cl!r}"
                            break
                    if not diff_detail:
                        diff_detail = f"line count baseline={len(b_lines)} vs compiler={len(c_lines)}"
                check(
                    rr.returncode == 0 and base_out == ref_stdout,
                    "Bit-exact differential parity: optimized compiler matches unmodified baseline across all PQC/crypto vectors",
                    diff_detail,
                )

        # OpenSSL bidirectional cross-verification
        verify_openssl_cross(compiler, td)

        # Binary size & ELF invariants on examples/hello
        hello = ROOT / "examples" / "hello"
        if hello.exists():
            hx = td / "hello_x64"
            ha = td / "hello_a64"
            subprocess.run([str(compiler), "build", "--no-cache", "--release", "--strip", "--target", "x86_64-linux", "-o", str(hx), str(hello)], check=True)
            subprocess.run([str(compiler), "build", "--no-cache", "--release", "--strip", "--target", "aarch64-linux", "-o", str(ha), str(hello)], check=True)
            sz_x = hx.stat().st_size
            sz_a = ha.stat().st_size
            ok_pie, pie_err = assert_zero_libc_pie(str(hx))
            check(sz_x == 840 and ok_pie, f"examples/hello --release --strip x86-64 == 840 B, zero-libc PIE (got {sz_x})", pie_err)
            check(sz_a == 792, f"examples/hello --release --strip AArch64 == 792 B (got {sz_a})")

        if args.bench:
            run_benchmarks(compiler, baseline, td)

    print("\n========================================")
    print(f"test_wave13_crypto_pqc: {PASS} passed, {FAIL} failed")
    print("========================================")
    if FAIL > 0:
        sys.exit(1)


if __name__ == "__main__":
    main()
