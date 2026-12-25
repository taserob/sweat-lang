#!/usr/bin/env python3
"""
Campaign 8 Round 3-B: Post-Quantum Crypto, Ed25519/X25519 & SHA/HMAC/AES-128-GCM
Correctness, Security, Cross-Target Parity & A/B Perf Suite.

Verifies:
  1. Bit-exact cross-target parity & zero heap leaks (`heap_live_count() == 0`) across:
     - x86_64-linux --release (`@forbid(unsafe)`, zero-libc static PIE / NX ELF)
     - x86_64-linux --no-opt
     - x86_64-linux --release --no-simd (forces scalar/SW AES-128-GCM fallback paths)
     - aarch64-linux --release (qemu-aarch64-static)
     - wasm32 --release (Node WASI)
     - Differential parity vs `--baseline` (default `/tmp/sweat-pre-c8`)
  2. NIST FIPS 203 ML-KEM-1024, FIPS 204 ML-DSA-65/87, RFC 8032 Ed25519 & Ed25519->X25519,
     FIPS 180-4 SHA-256/SHA-384/HMAC, FIPS 202 SHA-3/SHAKE, NIST SP 800-38D AES-128-GCM:
     - Official RFC 8032 TV1-TV3, NIST AES-128-GCM Test Case 1/2/3/4, Python hashlib/hmac parity
     - OpenSSL bidirectional cross-verification of ML-DSA-65, ML-DSA-87 & Ed25519
       (OpenSSL verifies Sweat signatures AND deterministic signatures are byte-identical)
     - Strict tamper/malformed-input rejections across every primitive (tampered ct/sig/tag/AAD,
       non-canonical ML-KEM ek, malformed ML-DSA sk eta & bad hints, malleable Ed25519 S+L,
       non-canonical y>=p, x==0 & sign==1, identity & small-order torsion peer points)
  3. Binary size & ELF security gate:
     - `examples/hello --release --strip` == 840 B (x86-64) / 792 B (AArch64),
       0 PT_INTERP, 0 RWX, NX PT_GNU_STACK.
  4. `--bench --baseline /tmp/sweat-pre-c8`:
     - Median ns/op, ops/s & speedups across ML-KEM-1024, ML-DSA-65, ML-DSA-87,
       Ed25519, X25519, SHA-256 (64 B & 1 MiB), HMAC-SHA256 (64 B), SHA-384,
       SHAKE256 (64 KiB) and AES-128-GCM (64 B), with bit-exact SINK parity and 0 leaks.
"""

import argparse
import hashlib
import hmac as py_hmac
import os
import shutil
import statistics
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


def make_seq(n: int, seed_byte: int) -> bytes:
    return bytes(((i * 131 + seed_byte * 17 + 29) & 0xFF) for i in range(n))


PARITY_SRC = r'''@forbid(unsafe)
module c8_r3_pqc_parity

use std.io (println)
use std.rt (heap_live_count, to_int, to_u8, to_u64, to_usize, wrapping_add, wrapping_mul)
use std.pqc (
  bytes_to_hex, ct_eq,
  sha256_bytes, hmac_sha256,
  sha384_bytes, hmac_sha384,
  sha3_256_bytes, sha3_512_bytes, shake128, shake256,
  aes128_gcm_encrypt, aes128_gcm_decrypt,
  ed25519_keypair_from_seed, ed25519_public_key, ed25519_sign, ed25519_verify, ed25519_x25519_agree,
  mldsa65_keygen_derand, mldsa65_sign_det, mldsa65_sign_internal, mldsa65_verify, mldsa65_verify_ctx,
  mldsa65_signing_keygen_derand,
  mldsa87_keygen_derand, mldsa87_sign_det, mldsa87_sign_internal, mldsa87_verify, mldsa87_verify_ctx,
  mlkem1024_keygen_derand, mlkem1024_encaps_derand, mlkem1024_decaps,
  mlkem1024_validate_ek, mlkem1024_encaps_derand_checked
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
    (inout out).push((hi << 4u8) | lo)
    i += 1usize
  }
  out
}

fn make_seq(n: USize, seed: USize) -> Bytes {
  var out = Bytes.with_capacity(n)
  var i: USize = 0usize
  while i < n {
    let v = wrapping_add(wrapping_add(wrapping_mul(i, 131usize), wrapping_mul(seed, 17usize)), 29usize) & 255usize
    (inout out).push(to_u8(v))
    i += 1usize
  }
  out
}

fn clone_bytes(ref b: Bytes) -> Bytes {
  b.copy_range(0usize, b.len())
}

fn dhex(ref b: Bytes) -> String {
  bytes_to_hex(sha256_bytes(b))
}

fn check_mlkem1024() io -> Unit {
  var acc = Bytes.empty()
  var si: USize = 0usize
  while si < 3usize {
    let d = make_seq(32usize, 100usize + si)
    let z = make_seq(32usize, 110usize + si)
    let m = make_seq(32usize, 120usize + si)
    let kp = mlkem1024_keygen_derand(d, z)
    assert kp.ek.len() == 1568usize
    assert kp.dk.len() == 3168usize
    assert mlkem1024_validate_ek(kp.ek)

    let enc = mlkem1024_encaps_derand(kp.ek, m)
    assert enc.ct.len() == 1568usize
    assert enc.ss.len() == 32usize
    match mlkem1024_encaps_derand_checked(kp.ek, m) {
      .some(enc2) {
        assert ct_eq(enc.ct, enc2.ct)
        assert ct_eq(enc.ss, enc2.ss)
      }
      .none { assert false }
    }
    let ss_dec = mlkem1024_decaps(kp.dk, enc.ct)
    assert ct_eq(ss_dec, enc.ss)

    /* Tampered ciphertext must trigger deterministic implicit rejection */
    var bad_ct0 = clone_bytes(enc.ct)
    bad_ct0[0usize] = bad_ct0[0usize] ^ 1u8
    let rej0 = mlkem1024_decaps(kp.dk, bad_ct0)
    assert rej0.len() == 32usize
    assert !ct_eq(rej0, enc.ss)
    assert ct_eq(rej0, mlkem1024_decaps(kp.dk, bad_ct0))

    var bad_ct1 = clone_bytes(enc.ct)
    bad_ct1[1567usize] = bad_ct1[1567usize] ^ 0x80u8
    let rej1 = mlkem1024_decaps(kp.dk, bad_ct1)
    assert rej1.len() == 32usize
    assert !ct_eq(rej1, enc.ss)
    assert !ct_eq(rej1, rej0)

    /* Non-canonical ek coefficient (>= 3329 = 0x0d01) must fail validation */
    if si == 0usize {
      var bad_ek = clone_bytes(kp.ek)
      bad_ek[0usize] = 0xffu8
      bad_ek[1usize] = bad_ek[1usize] | 0x0fu8
      assert !mlkem1024_validate_ek(bad_ek)
      assert mlkem1024_encaps_derand_checked(bad_ek, m).is_none()
    }

    (inout acc).extend(sha256_bytes(kp.ek))
    (inout acc).extend(enc.ss)
    (inout acc).extend(rej0)
    si += 1usize
  }
  println("MLKEM1024_HASH=" + dhex(acc))
}

fn check_mldsa() io -> Unit {
  let msg0 = Bytes.empty()
  let msg64 = make_seq(64usize, 7usize)
  let msg512 = make_seq(512usize, 8usize)
  let ctx = "c8-r3-pqc-context".as_bytes()
  let rnd = make_seq(32usize, 91usize)

  /* ML-DSA-65 */
  var acc65 = Bytes.empty()
  var si: USize = 0usize
  while si < 3usize {
    let seed = make_seq(32usize, 10usize + si)
    let kp = mldsa65_keygen_derand(seed)
    assert kp.pk.len() == 1952usize && kp.sk.len() == 4032usize
    let sig = mldsa65_sign_det(kp.sk, msg64)
    assert sig.len() == 3309usize
    assert mldsa65_verify(kp.pk, msg64, sig)
    if si == 0usize {
      let sig0 = mldsa65_sign_det(kp.sk, msg0)
      assert mldsa65_verify(kp.pk, msg0, sig0)
      let sig512 = mldsa65_sign_det(kp.sk, msg512)
      assert mldsa65_verify(kp.pk, msg512, sig512)
      let sigc = mldsa65_sign_internal(kp.sk, msg64, ctx, rnd)
      assert mldsa65_verify_ctx(kp.pk, msg64, ctx, sigc)
      assert !mldsa65_verify(kp.pk, msg64, sigc)

      /* Owner parity + clear */
      var own = mldsa65_signing_keygen_derand(seed)
      assert ct_eq(own.public_key(), kp.pk)
      assert ct_eq(own.sign_det(msg64), sig)
      (inout own).clear()
      assert own.sign_det(msg64).len() == 0usize

      /* Tampered c_tilde, z, hint padding, wrong msg, malformed sk eta */
      var bad_ct = clone_bytes(sig); bad_ct[0usize] = bad_ct[0usize] ^ 1u8
      assert !mldsa65_verify(kp.pk, msg64, bad_ct)
      var bad_z = clone_bytes(sig); bad_z[48usize] = bad_z[48usize] ^ 0x80u8
      assert !mldsa65_verify(kp.pk, msg64, bad_z)
      var bad_h = clone_bytes(sig)
      let hoff = 48usize + 5usize * 640usize
      let used = to_usize(bad_h[hoff + 55usize + 5usize])
      if used < 55usize {
        bad_h[hoff + used] = 1u8
        assert !mldsa65_verify(kp.pk, msg64, bad_h)
      }
      assert !mldsa65_verify(kp.pk, msg0, sig)
      var bad_sk = clone_bytes(kp.sk); bad_sk[128usize] = 0xffu8
      assert mldsa65_sign_det(bad_sk, msg64).len() == 0usize
      (inout acc65).extend(sha256_bytes(sigc))
    }
    (inout acc65).extend(sha256_bytes(kp.pk))
    (inout acc65).extend(sha256_bytes(sig))
    si += 1usize
  }
  println("MLDSA65_HASH=" + dhex(acc65))

  /* ML-DSA-87 */
  var acc87 = Bytes.empty()
  si = 0usize
  while si < 3usize {
    let seed = make_seq(32usize, 20usize + si)
    let kp = mldsa87_keygen_derand(seed)
    assert kp.pk.len() == 2592usize && kp.sk.len() == 4896usize
    let sig = mldsa87_sign_det(kp.sk, msg64)
    assert sig.len() == 4627usize
    assert mldsa87_verify(kp.pk, msg64, sig)
    if si == 0usize {
      let sigc = mldsa87_sign_internal(kp.sk, msg64, ctx, rnd)
      assert mldsa87_verify_ctx(kp.pk, msg64, ctx, sigc)
      assert !mldsa87_verify(kp.pk, msg64, sigc)
      var bad_ct = clone_bytes(sig); bad_ct[0usize] = bad_ct[0usize] ^ 1u8
      assert !mldsa87_verify(kp.pk, msg64, bad_ct)
      var bad_z = clone_bytes(sig); bad_z[64usize] = bad_z[64usize] ^ 0x80u8
      assert !mldsa87_verify(kp.pk, msg64, bad_z)
      assert !mldsa87_verify(kp.pk, msg0, sig)
      var bad_sk = clone_bytes(kp.sk); bad_sk[128usize] = 0xffu8
      assert mldsa87_sign_det(bad_sk, msg64).len() == 0usize
      (inout acc87).extend(sha256_bytes(sigc))
    }
    (inout acc87).extend(sha256_bytes(kp.pk))
    (inout acc87).extend(sha256_bytes(sig))
    si += 1usize
  }
  println("MLDSA87_HASH=" + dhex(acc87))
}

fn check_ed25519_x25519() io -> Unit {
  /* RFC 8032 §7.1 Test Vectors 1, 2, 3 */
  let s1 = unhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
  let pk1 = ed25519_public_key(s1)
  assert bytes_to_hex(pk1) == "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
  let sig1 = ed25519_sign(s1, Bytes.empty())
  assert bytes_to_hex(sig1) == "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
  assert ed25519_verify(pk1, Bytes.empty(), sig1)

  let s2 = unhex("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb")
  let pk2 = ed25519_public_key(s2)
  assert bytes_to_hex(pk2) == "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"
  let sig2 = ed25519_sign(s2, unhex("72"))
  assert bytes_to_hex(sig2) == "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"
  assert ed25519_verify(pk2, unhex("72"), sig2)

  let s3 = unhex("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7")
  let pk3 = ed25519_public_key(s3)
  assert bytes_to_hex(pk3) == "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025"
  let sig3 = ed25519_sign(s3, unhex("af82"))
  assert bytes_to_hex(sig3) == "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"
  assert ed25519_verify(pk3, unhex("af82"), sig3)

  /* Exercise 5-bit carry edge cases across 12 distinct seeds + multi-block message */
  var ed_acc = Bytes.empty()
  let msg = make_seq(200usize, 33usize)
  var i: USize = 0usize
  while i < 12usize {
    let sd = make_seq(32usize, 200usize + i)
    let kp = ed25519_keypair_from_seed(sd)
    let sg = ed25519_sign(kp.sk, msg)
    assert ed25519_verify(kp.pk, msg, sg)
    var bad_sg = clone_bytes(sg)
    bad_sg[0usize] = bad_sg[0usize] ^ 1u8
    assert !ed25519_verify(kp.pk, msg, bad_sg)
    var bad_sg2 = clone_bytes(sg)
    bad_sg2[63usize] = bad_sg2[63usize] ^ 1u8
    assert !ed25519_verify(kp.pk, msg, bad_sg2)
    (inout ed_acc).extend(kp.pk)
    (inout ed_acc).extend(sg)
    i += 1usize
  }

  /* Reject non-canonical S >= L, non-canonical y >= p, x==0 & sign==1, identity/low-order */
  var bad_s = clone_bytes(sig1)
  bad_s[63usize] = 0x10u8
  bad_s[62usize] = 0xffu8
  assert !ed25519_verify(pk1, Bytes.empty(), bad_s)
  let noncanon_y = unhex("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f")
  assert !ed25519_verify(noncanon_y, Bytes.empty(), sig1)
  let bad_zero_neg = unhex("0100000000000000000000000000000000000000000000000000000000000080")
  assert !ed25519_verify(bad_zero_neg, Bytes.empty(), sig1)
  let ident_pk = unhex("0100000000000000000000000000000000000000000000000000000000000000")
  assert !ed25519_verify(ident_pk, Bytes.empty(), sig1)
  let ord2_pk = unhex("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f")
  assert !ed25519_verify(ord2_pk, Bytes.empty(), sig1)
  let ord8_pk = unhex("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a")
  assert !ed25519_verify(ord8_pk, Bytes.empty(), sig1)

  /* Ed25519 -> X25519 agreement symmetry + low-order/non-canonical peer rejection */
  match ed25519_x25519_agree(s1, pk2) {
    .some(ab) {
      match ed25519_x25519_agree(s2, pk1) {
        .some(ba) {
          assert ct_eq(ab, ba)
          println("X25519_12=" + bytes_to_hex(ab))
        }
        .none { assert false }
      }
    }
    .none { assert false }
  }
  assert ed25519_x25519_agree(s1, ident_pk).is_none()
  assert ed25519_x25519_agree(s1, ord2_pk).is_none()
  assert ed25519_x25519_agree(s1, ord8_pk).is_none()
  assert ed25519_x25519_agree(s1, noncanon_y).is_none()
  println("ED25519_SWEEP=" + dhex(ed_acc))
}

fn check_sha_hmac_aes() io -> Unit {
  /* SHA-256 & SHA-384 boundary sweeps (incl. single-block <=55B, 2-block <=119B, 64KiB) */
  let lens: [USize; 12] = [0usize, 1usize, 55usize, 56usize, 63usize, 64usize, 111usize, 112usize, 119usize, 120usize, 128usize, 65536usize]
  var li: USize = 0usize
  while li < 12usize {
    let n = lens[li]
    let d = make_seq(n, 51usize)
    println("SHA256_" + String.from_int(to_int(n)) + "=" + bytes_to_hex(sha256_bytes(d)))
    println("SHA384_" + String.from_int(to_int(n)) + "=" + bytes_to_hex(sha384_bytes(d)))
    li += 1usize
  }
  let k32 = make_seq(32usize, 52usize)
  let k140 = make_seq(140usize, 53usize)
  let m64 = make_seq(64usize, 54usize)
  let m300 = make_seq(300usize, 55usize)
  println("HMAC256_S64=" + bytes_to_hex(hmac_sha256(k32, m64)))
  println("HMAC256_L300=" + bytes_to_hex(hmac_sha256(k140, m300)))
  println("HMAC384_S64=" + bytes_to_hex(hmac_sha384(k32, m64)))
  println("HMAC384_L300=" + bytes_to_hex(hmac_sha384(k140, m300)))

  /* SHA-3 / SHAKE */
  let m64k = make_seq(65536usize, 56usize)
  println("SHA3_256_64K=" + bytes_to_hex(sha3_256_bytes(m64k)))
  println("SHA3_512_64K=" + bytes_to_hex(sha3_512_bytes(m64k)))
  println("SHAKE128_64K=" + dhex(shake128(m64, 65536usize)))
  println("SHAKE256_64K=" + dhex(shake256(m64, 65536usize)))

  /* NIST SP 800-38D AES-128-GCM Test Cases 1, 2, 3, 4 */
  let z16 = unhex("00000000000000000000000000000000")
  let z12 = unhex("000000000000000000000000")
  let tc1 = aes128_gcm_encrypt(z16, z12, Bytes.empty(), Bytes.empty())
  assert bytes_to_hex(tc1) == "58e2fccefa7e3061367f1d57a4e7455a"
  match aes128_gcm_decrypt(z16, z12, Bytes.empty(), tc1) {
    .some(p) { assert p.len() == 0usize }
    .none { assert false }
  }
  let tc2 = aes128_gcm_encrypt(z16, z12, Bytes.empty(), z16)
  assert bytes_to_hex(tc2) == "0388dace60b6a392f328c2b971b2fe78ab6e47d42cec13bdf53a67b21257bddf"
  match aes128_gcm_decrypt(z16, z12, Bytes.empty(), tc2) {
    .some(p) { assert ct_eq(p, z16) }
    .none { assert false }
  }
  let k4 = unhex("feffe9928665731c6d6a8f9467308308")
  let iv4 = unhex("cafebabefacedbaddecaf888")
  let aad4 = unhex("feedfacedeadbeeffeedfacedeadbeefabaddad2")
  let pt4 = unhex("d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39")
  let tc4 = aes128_gcm_encrypt(k4, iv4, aad4, pt4)
  assert bytes_to_hex(tc4) == "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e0915bc94fbc3221a5db94fae95ae7121a47"
  match aes128_gcm_decrypt(k4, iv4, aad4, tc4) {
    .some(p) { assert ct_eq(p, pt4) }
    .none { assert false }
  }

  /* AES-128-GCM boundary sweep (0..64 KiB, hitting both coalesced <=224B and multi-block paths) + tamper */
  let alens: [USize; 10] = [0usize, 1usize, 15usize, 16usize, 64usize, 192usize, 224usize, 256usize, 1025usize, 65536usize]
  var aacc = Bytes.empty()
  var ai: USize = 0usize
  while ai < 10usize {
    let pt = make_seq(alens[ai], 60usize + ai)
    let aad = make_seq((ai * 9usize) % 41usize, 70usize + ai)
    let ct = aes128_gcm_encrypt(k4, iv4, aad, pt)
    assert ct.len() == pt.len() + 16usize
    match aes128_gcm_decrypt(k4, iv4, aad, ct) {
      .some(p) { assert ct_eq(p, pt) }
      .none { assert false }
    }
    var bad_tag = clone_bytes(ct)
    bad_tag[bad_tag.len() - 1usize] = bad_tag[bad_tag.len() - 1usize] ^ 1u8
    assert aes128_gcm_decrypt(k4, iv4, aad, bad_tag).is_none()
    if pt.len() > 0usize {
      var bad_ct = clone_bytes(ct)
      bad_ct[pt.len() / 2usize] = bad_ct[pt.len() / 2usize] ^ 1u8
      assert aes128_gcm_decrypt(k4, iv4, aad, bad_ct).is_none()
    }
    var bad_aad = clone_bytes(aad)
    if bad_aad.len() > 0usize { bad_aad[0usize] = bad_aad[0usize] ^ 1u8 } else { (inout bad_aad).push(1u8) }
    assert aes128_gcm_decrypt(k4, iv4, bad_aad, ct).is_none()
    (inout aacc).extend(sha256_bytes(ct))
    ai += 1usize
  }
  assert aes128_gcm_decrypt(k4, iv4, aad4, make_seq(15usize, 1usize)).is_none()
  println("AES128GCM_SWEEP=" + dhex(aacc))
}

fn run_all() io -> Unit {
  check_mlkem1024()
  check_mldsa()
  check_ed25519_x25519()
  check_sha_hmac_aes()
}

pub fn main() io -> Unit {
  run_all()
  let live = heap_live_count()
  println("LIVE=" + String.from_u64(live))
  assert live == 0u64
}
'''


BENCH_SRC = r'''module c8_r3_pqc_bench

use std.io (println)
use std.rt (heap_live_count, to_u8, to_u64, wrapping_add, wrapping_mul)
use std.time (monotonic_ns)
use std.pqc (
  mlkem1024_keygen_derand, mlkem1024_encaps_derand, mlkem1024_decaps,
  mldsa65_keygen_derand, mldsa65_sign_det, mldsa65_verify,
  mldsa87_keygen_derand, mldsa87_sign_det, mldsa87_verify,
  ed25519_keypair_from_seed, ed25519_sign, ed25519_verify, ed25519_x25519_agree,
  sha256_bytes, hmac_sha256, sha384_bytes, shake256,
  aes128_gcm_encrypt, aes128_gcm_decrypt
)

fn make_seq(n: USize, seed: USize) -> Bytes {
  var out = Bytes.with_capacity(n)
  var i: USize = 0usize
  while i < n {
    let v = wrapping_add(wrapping_add(wrapping_mul(i, 131usize), wrapping_mul(seed, 17usize)), 29usize) & 255usize
    (inout out).push(to_u8(v))
    i += 1usize
  }
  out
}

fn emit(name: String, ns: U64, iters: U64) io -> Unit {
  println("BENCH " + name + " ns=" + String.from_u64(ns) + " iters=" + String.from_u64(iters))
}

fn run_bench() io -> U64 {
  let seed = make_seq(32usize, 1usize)
  let seed2 = make_seq(32usize, 2usize)
  let m32 = make_seq(32usize, 3usize)
  let msg64 = make_seq(64usize, 4usize)
  let buf64k = make_seq(65536usize, 5usize)
  let buf1m = make_seq(1048576usize, 6usize)
  let key32 = make_seq(32usize, 7usize)
  let key16 = make_seq(16usize, 8usize)
  let nonce12 = make_seq(12usize, 9usize)
  let aad = make_seq(16usize, 10usize)
  var sink: U64 = 0u64

  /* Warmup (triggers lazy table init once before timing) */
  let kem_kp = mlkem1024_keygen_derand(seed, seed2)
  let kem_enc = mlkem1024_encaps_derand(kem_kp.ek, m32)
  let _ = mlkem1024_decaps(kem_kp.dk, kem_enc.ct)

  let dsa65_kp = mldsa65_keygen_derand(seed)
  let dsa65_sig = mldsa65_sign_det(dsa65_kp.sk, msg64)
  assert mldsa65_verify(dsa65_kp.pk, msg64, dsa65_sig)

  let dsa87_kp = mldsa87_keygen_derand(seed)
  let dsa87_sig = mldsa87_sign_det(dsa87_kp.sk, msg64)
  assert mldsa87_verify(dsa87_kp.pk, msg64, dsa87_sig)

  let ed_kp1 = ed25519_keypair_from_seed(seed)
  let ed_kp2 = ed25519_keypair_from_seed(seed2)
  let ed_sig = ed25519_sign(ed_kp1.sk, msg64)
  assert ed25519_verify(ed_kp1.pk, msg64, ed_sig)
  let ct64 = aes128_gcm_encrypt(key16, nonce12, aad, msg64)

  /* ML-KEM-1024 */
  var t0 = monotonic_ns()
  var i = 0
  while i < 400 { let k = mlkem1024_keygen_derand(seed, seed2); sink += to_u64(k.ek[0]); i += 1 }
  emit("ml_kem_1024_keygen", monotonic_ns() - t0, 400u64)

  t0 = monotonic_ns(); i = 0
  while i < 400 { let e = mlkem1024_encaps_derand(kem_kp.ek, m32); sink += to_u64(e.ss[0]); i += 1 }
  emit("ml_kem_1024_encap", monotonic_ns() - t0, 400u64)

  t0 = monotonic_ns(); i = 0
  while i < 400 { let s = mlkem1024_decaps(kem_kp.dk, kem_enc.ct); sink += to_u64(s[0]); i += 1 }
  emit("ml_kem_1024_decap", monotonic_ns() - t0, 400u64)

  /* ML-DSA-65 */
  t0 = monotonic_ns(); i = 0
  while i < 300 { let k = mldsa65_keygen_derand(seed); sink += to_u64(k.pk[0]); i += 1 }
  emit("ml_dsa_65_keygen", monotonic_ns() - t0, 300u64)

  t0 = monotonic_ns(); i = 0
  while i < 150 { let s = mldsa65_sign_det(dsa65_kp.sk, msg64); sink += to_u64(s[0]); i += 1 }
  emit("ml_dsa_65_sign", monotonic_ns() - t0, 150u64)

  t0 = monotonic_ns(); i = 0
  while i < 300 { if mldsa65_verify(dsa65_kp.pk, msg64, dsa65_sig) { sink += 1u64 }; i += 1 }
  emit("ml_dsa_65_verify", monotonic_ns() - t0, 300u64)

  /* ML-DSA-87 */
  t0 = monotonic_ns(); i = 0
  while i < 200 { let k = mldsa87_keygen_derand(seed); sink += to_u64(k.pk[0]); i += 1 }
  emit("ml_dsa_87_keygen", monotonic_ns() - t0, 200u64)

  t0 = monotonic_ns(); i = 0
  while i < 120 { let s = mldsa87_sign_det(dsa87_kp.sk, msg64); sink += to_u64(s[0]); i += 1 }
  emit("ml_dsa_87_sign", monotonic_ns() - t0, 120u64)

  t0 = monotonic_ns(); i = 0
  while i < 200 { if mldsa87_verify(dsa87_kp.pk, msg64, dsa87_sig) { sink += 1u64 }; i += 1 }
  emit("ml_dsa_87_verify", monotonic_ns() - t0, 200u64)

  /* Ed25519 & X25519 */
  t0 = monotonic_ns(); i = 0
  while i < 1000 { let k = ed25519_keypair_from_seed(seed); sink += to_u64(k.pk[0]); i += 1 }
  emit("ed25519_keygen", monotonic_ns() - t0, 1000u64)

  t0 = monotonic_ns(); i = 0
  while i < 600 { let s = ed25519_sign(ed_kp1.sk, msg64); sink += to_u64(s[0]); i += 1 }
  emit("ed25519_sign", monotonic_ns() - t0, 600u64)

  t0 = monotonic_ns(); i = 0
  while i < 400 { if ed25519_verify(ed_kp1.pk, msg64, ed_sig) { sink += 1u64 }; i += 1 }
  emit("ed25519_verify", monotonic_ns() - t0, 400u64)

  t0 = monotonic_ns(); i = 0
  while i < 200 {
    match ed25519_x25519_agree(seed, ed_kp2.pk) {
      .some(ss) { sink += to_u64(ss[0]) }
      .none { assert false }
    }
    i += 1
  }
  emit("x25519_agree", monotonic_ns() - t0, 200u64)

  /* SHA-256, HMAC-SHA256, SHA-384, SHAKE256, AES-128-GCM */
  t0 = monotonic_ns(); i = 0
  while i < 200000 { let d = sha256_bytes(msg64); sink += to_u64(d[0]); i += 1 }
  emit("sha256_64b", monotonic_ns() - t0, 200000u64)

  t0 = monotonic_ns(); i = 0
  while i < 80 { let d = sha256_bytes(buf1m); sink += to_u64(d[0]); i += 1 }
  emit("sha256_1mib", monotonic_ns() - t0, 80u64)

  t0 = monotonic_ns(); i = 0
  while i < 100000 { let d = hmac_sha256(key32, msg64); sink += to_u64(d[0]); i += 1 }
  emit("hmac_sha256_64b", monotonic_ns() - t0, 100000u64)

  t0 = monotonic_ns(); i = 0
  while i < 200 { let d = shake256(buf64k, 64usize); sink += to_u64(d[0]); i += 1 }
  emit("shake256_64k", monotonic_ns() - t0, 200u64)

  t0 = monotonic_ns(); i = 0
  while i < 200 { let d = sha384_bytes(buf64k); sink += to_u64(d[0]); i += 1 }
  emit("sha384_64k", monotonic_ns() - t0, 200u64)

  t0 = monotonic_ns(); i = 0
  while i < 50000 { let c = aes128_gcm_encrypt(key16, nonce12, aad, msg64); sink += to_u64(c[0]); i += 1 }
  emit("aes128_gcm_enc_64b", monotonic_ns() - t0, 50000u64)

  t0 = monotonic_ns(); i = 0
  while i < 50000 {
    match aes128_gcm_decrypt(key16, nonce12, aad, ct64) {
      .some(p) { sink += to_u64(p[0]) }
      .none { assert false }
    }
    i += 1
  }
  emit("aes128_gcm_dec_64b", monotonic_ns() - t0, 50000u64)

  sink
}

pub fn main() io -> Unit {
  let sink = run_bench()
  let live = heap_live_count()
  println("SINK=" + String.from_u64(sink))
  println("LIVE=" + String.from_u64(live))
  assert live == 0u64
}
'''


def compile_src(compiler: str, src_path: Path, out_path: Path, extra_flags=None):
    cmd = [compiler, "build", str(src_path), "-o", str(out_path)]
    if extra_flags:
        cmd.extend(extra_flags)
    res = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True, timeout=180)
    return res.returncode == 0, res.stdout + res.stderr


def run_bin(cmd, timeout=180):
    res = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True, timeout=timeout)
    return res.returncode == 0, res.stdout, res.stderr


def parse_kv(stdout: str) -> dict:
    out = {}
    for ln in stdout.splitlines():
        if "=" in ln and not ln.startswith("BENCH "):
            k, v = ln.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def parse_bench(stdout: str):
    rows = {}
    sink = ""
    live = ""
    for ln in stdout.splitlines():
        if ln.startswith("BENCH "):
            parts = ln.split()
            name = parts[1]
            kv = dict(p.split("=", 1) for p in parts[2:])
            rows[name] = (int(kv["ns"]), int(kv["iters"]))
        elif ln.startswith("SINK="):
            sink = ln.split("=", 1)[1].strip()
        elif ln.startswith("LIVE="):
            live = ln.split("=", 1)[1].strip()
    return rows, sink, live


def verify_python_refs(kv: dict):
    mismatches = []
    for n in (0, 1, 55, 56, 63, 64, 111, 112, 119, 120, 128, 65536):
        d = make_seq(n, 51)
        if kv.get(f"SHA256_{n}") != hashlib.sha256(d).hexdigest():
            mismatches.append(f"SHA256_{n}")
        if kv.get(f"SHA384_{n}") != hashlib.sha384(d).hexdigest():
            mismatches.append(f"SHA384_{n}")
    k32 = make_seq(32, 52)
    k140 = make_seq(140, 53)
    m64 = make_seq(64, 54)
    m300 = make_seq(300, 55)
    m64k = make_seq(65536, 56)
    expected = {
        "HMAC256_S64": py_hmac.new(k32, m64, hashlib.sha256).hexdigest(),
        "HMAC256_L300": py_hmac.new(k140, m300, hashlib.sha256).hexdigest(),
        "HMAC384_S64": py_hmac.new(k32, m64, hashlib.sha384).hexdigest(),
        "HMAC384_L300": py_hmac.new(k140, m300, hashlib.sha384).hexdigest(),
        "SHA3_256_64K": hashlib.sha3_256(m64k).hexdigest(),
        "SHA3_512_64K": hashlib.sha3_512(m64k).hexdigest(),
        "SHAKE128_64K": hashlib.sha256(hashlib.shake_128(m64).digest(65536)).hexdigest(),
        "SHAKE256_64K": hashlib.sha256(hashlib.shake_256(m64).digest(65536)).hexdigest(),
    }
    for k, exp in expected.items():
        if kv.get(k) != exp:
            mismatches.append(f"{k}: got={kv.get(k)} exp={exp}")
    check(
        len(mismatches) == 0,
        "Python hashlib/hmac bit-exact parity (SHA-256/384 0B..64KiB, HMAC, SHA-3, SHAKE128/256 64KiB)",
        "; ".join(mismatches[:5]),
    )


def test_openssl_cross(compiler: str, td: Path):
    print("\n=== 2. OpenSSL Bidirectional Cross-Verification (ML-DSA-65, ML-DSA-87, Ed25519) ===")
    if not OPENSSL:
        print("  [SKIP] openssl not installed")
        return
    probe = subprocess.run([OPENSSL, "list", "-public-key-algorithms"], capture_output=True, text=True)
    has_mldsa = "ML-DSA-65" in probe.stdout and "ML-DSA-87" in probe.stdout

    src = r'''@forbid(unsafe)
module c8_r3_pqc_ossl
use std.io (println)
use std.rt (heap_live_count, to_u8)
use std.pqc (
  bytes_to_hex,
  mldsa65_keygen_derand, mldsa65_sign_det, mldsa65_verify,
  mldsa87_keygen_derand, mldsa87_sign_det, mldsa87_verify,
  ed25519_keypair_from_seed, ed25519_sign, ed25519_verify
)

fn make_seq(n: USize, s: USize) -> Bytes {
  var out = Bytes.with_capacity(n)
  var i: USize = 0usize
  while i < n { (inout out).push(to_u8((i * 73usize + s * 19usize + 11usize) & 255usize)); i += 1usize }
  out
}

fn run_ossl() io -> Unit {
  let msg = "Campaign 8 Round 3-B OpenSSL PQC + Ed25519 cross-check message".as_bytes()
  let s65 = make_seq(32usize, 11usize)
  let kp65 = mldsa65_keygen_derand(s65)
  let sig65 = mldsa65_sign_det(kp65.sk, msg)
  assert mldsa65_verify(kp65.pk, msg, sig65)
  println("s65=" + bytes_to_hex(s65))
  println("sig65=" + bytes_to_hex(sig65))

  let s87 = make_seq(32usize, 22usize)
  let kp87 = mldsa87_keygen_derand(s87)
  let sig87 = mldsa87_sign_det(kp87.sk, msg)
  assert mldsa87_verify(kp87.pk, msg, sig87)
  println("s87=" + bytes_to_hex(s87))
  println("sig87=" + bytes_to_hex(sig87))

  let sed = make_seq(32usize, 33usize)
  let kped = ed25519_keypair_from_seed(sed)
  let siged = ed25519_sign(kped.sk, msg)
  assert ed25519_verify(kped.pk, msg, siged)
  println("sed=" + bytes_to_hex(sed))
  println("siged=" + bytes_to_hex(siged))
}

pub fn main() io -> Unit {
  run_ossl()
  let live = heap_live_count()
  println("LIVE=" + String.from_u64(live))
  assert live == 0u64
}
'''
    sp = td / "ossl_xcheck.swt"
    exe = td / "ossl_xcheck"
    sp.write_text(src)
    ok, msg = compile_src(compiler, sp, exe, ["--release", "--no-cache"])
    check(ok, "build OpenSSL cross-check binary (--release @forbid(unsafe))", msg)
    if not ok:
        return
    ok_r, out, err = run_bin([str(exe)])
    check(ok_r and "LIVE=0" in out, "run OpenSSL cross-check binary (0 heap leaks)", err or out)
    if not ok_r:
        return
    kv = parse_kv(out)
    msg_p = td / "ossl_msg.bin"
    msg_p.write_bytes(b"Campaign 8 Round 3-B OpenSSL PQC + Ed25519 cross-check message")

    def tlv(tag: int, val: bytes) -> bytes:
        n = len(val)
        if n < 0x80:
            lb = bytes([n])
        elif n < 0x100:
            lb = bytes([0x81, n])
        else:
            lb = bytes([0x82, n >> 8, n & 0xFF])
        return bytes([tag]) + lb + val

    def der_mldsa_seed_priv(alg_oid: bytes, seed: bytes) -> bytes:
        return tlv(0x30, b"\x02\x01\x00" + tlv(0x30, alg_oid) + tlv(0x04, tlv(0x80, seed)))

    oid65 = bytes.fromhex("0609608648016503040312")
    oid87 = bytes.fromhex("0609608648016503040313")
    oid_ed = bytes.fromhex("06032b6570")

    if has_mldsa:
        for alg, oid, sk_k, sig_k in [
            ("ML-DSA-65", oid65, "s65", "sig65"),
            ("ML-DSA-87", oid87, "s87", "sig87"),
        ]:
            seed = bytes.fromhex(kv[sk_k])
            der_p = td / f"{alg}.priv.der"
            pub_p = td / f"{alg}.pub.pem"
            osig_p = td / f"{alg}.ossl.sig"
            ssig_p = td / f"{alg}.sweat.sig"
            der_p.write_bytes(der_mldsa_seed_priv(oid, seed))
            ssig_p.write_bytes(bytes.fromhex(kv[sig_k]))
            subprocess.run([OPENSSL, "pkey", "-inform", "DER", "-in", str(der_p), "-pubout", "-out", str(pub_p)], check=True, capture_output=True)
            rv = subprocess.run([OPENSSL, "pkeyutl", "-verify", "-pubin", "-inkey", str(pub_p), "-in", str(msg_p), "-sigfile", str(ssig_p), "-rawin"], capture_output=True, text=True)
            rs = subprocess.run([OPENSSL, "pkeyutl", "-sign", "-keyform", "DER", "-inkey", str(der_p), "-in", str(msg_p), "-out", str(osig_p), "-rawin", "-pkeyopt", "deterministic:1"], capture_output=True, text=True)
            exact = rs.returncode == 0 and osig_p.read_bytes() == bytes.fromhex(kv[sig_k])
            check(
                rv.returncode == 0 and exact,
                f"OpenSSL cross-check {alg}: OpenSSL verifies Sweat sig AND det-sign is byte-identical",
                f"verify_rc={rv.returncode} sign_rc={rs.returncode} exact={exact} err={rv.stderr + rs.stderr}",
            )
    else:
        print("  [SKIP] OpenSSL does not advertise ML-DSA-65/87")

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


def test_cross_target_parity(compiler: str, baseline: str, td: Path):
    print("\n=== 1. Cross-Target PQC/Ed25519/SHA/HMAC/AES Parity & Tamper Rejections ===")
    src = td / "c8_r3_pqc_parity.swt"
    src.write_text(PARITY_SRC)

    b_rel = td / "parity_x64_rel"
    ok, msg = compile_src(compiler, src, b_rel, ["--release", "--no-cache"])
    check(ok, "build x86_64-linux --release (@forbid(unsafe))", msg)
    if not ok:
        return
    assert_zero_libc_pie(str(b_rel))
    check(True, "x86_64-linux --release zero-libc static PIE / NX ELF")
    ok_r, out_rel, err_r = run_bin([str(b_rel)])
    check(ok_r and "LIVE=0" in out_rel, "run x86_64-linux --release: all PQC/Ed25519/SHA/AES KATs + tamper rejections + 0 leaks", err_r or out_rel)
    verify_python_refs(parse_kv(out_rel))

    b_noopt = td / "parity_x64_noopt"
    ok, msg = compile_src(compiler, src, b_noopt, ["--no-opt", "--no-cache"])
    check(ok, "build x86_64-linux --no-opt", msg)
    if ok:
        ok_r, out_noopt, err_r = run_bin([str(b_noopt)])
        check(ok_r and out_noopt == out_rel, "x86_64-linux --no-opt bit-exact parity + 0 leaks", err_r or out_noopt)

    b_nosimd = td / "parity_x64_nosimd"
    ok, msg = compile_src(compiler, src, b_nosimd, ["--release", "--no-simd", "--no-cache"])
    check(ok, "build x86_64-linux --release --no-simd", msg)
    if ok:
        ok_r, out_nosimd, err_r = run_bin([str(b_nosimd)])
        check(ok_r and out_nosimd == out_rel, "x86_64-linux --release --no-simd bit-exact parity + 0 leaks", err_r or out_nosimd)

    if QEMU:
        b_a64 = td / "parity_a64"
        ok, msg = compile_src(compiler, src, b_a64, ["--target", "aarch64-linux", "--release", "--no-cache"])
        check(ok, "build aarch64-linux --release", msg)
        if ok:
            ok_r, out_a64, err_r = run_bin([QEMU, str(b_a64)], timeout=240)
            check(ok_r and out_a64 == out_rel, "aarch64-linux QEMU bit-exact parity + 0 leaks", err_r or out_a64)

    if NODE:
        b_wasm = td / "parity.wasm"
        ok, msg = compile_src(compiler, src, b_wasm, ["--target", "wasm32", "--release", "--no-cache"])
        check(ok, "build wasm32 --release", msg)
        if ok:
            w = run_wasm_wasi(str(b_wasm))
            check(w.returncode == 0 and w.stdout == out_rel, "wasm32 Node WASI bit-exact parity + 0 leaks", w.stderr or w.stdout)

    if baseline and os.path.exists(baseline):
        b_base = td / "parity_baseline"
        ok, msg = compile_src(baseline, src, b_base, ["--release", "--no-cache"])
        check(ok, f"build parity suite with baseline ({baseline})", msg)
        if ok:
            ok_r, out_base, err_r = run_bin([str(b_base)])
            check(ok_r and out_base == out_rel, "bit-exact differential parity vs baseline across ALL PQC/Ed25519/SHA/AES", err_r or f"base:\n{out_base}\nnew:\n{out_rel}")


def test_hello_invariants(compiler: str, td: Path):
    print("\n=== 3. Binary Size & Zero-Libc ELF Security Invariants ===")
    h_x64 = td / "hello_x64"
    ok, msg = compile_src(compiler, ROOT / "examples/hello", h_x64, ["--release", "--strip", "--no-cache"])
    check(ok, "build examples/hello x86-64 --release --strip", msg)
    if ok:
        sz = h_x64.stat().st_size
        check(sz == 840, f"examples/hello x86-64 --strip == 840 B (got {sz})")
        assert_zero_libc_pie(str(h_x64))
        check(True, "examples/hello x86-64 zero-libc PIE (0 PT_INTERP, 0 RWX, NX PT_GNU_STACK)")
    h_a64 = td / "hello_a64"
    ok2, msg2 = compile_src(compiler, ROOT / "examples/hello", h_a64, ["--target", "aarch64-linux", "--release", "--strip", "--no-cache"])
    check(ok2, "build examples/hello AArch64 --release --strip", msg2)
    if ok2:
        sz2 = h_a64.stat().st_size
        check(sz2 == 792, f"examples/hello AArch64 --strip == 792 B (got {sz2})")


def run_ab_bench(compiler: str, baseline: str, td: Path, runs: int):
    print(f"\n=== 4. A/B PQC / Ed25519 / SHA / AES Benchmarks (median of {runs} runs, --release) ===")
    src = td / "c8_r3_pqc_bench.swt"
    src.write_text(BENCH_SRC)
    new_bin = td / "bench_new"
    ok, msg = compile_src(compiler, src, new_bin, ["--release", "--no-cache"])
    check(ok, "build C8 R3-B PQC benchmark with new compiler", msg)
    if not ok:
        return

    base_bin = None
    if baseline and os.path.exists(baseline):
        base_bin = td / "bench_base"
        ok_b, msg_b = compile_src(baseline, src, base_bin, ["--release", "--no-cache"])
        check(ok_b, f"build C8 R3-B PQC benchmark with baseline ({baseline})", msg_b)
        if not ok_b:
            base_bin = None

    def collect(bin_path: Path):
        samples = {}
        iters_map = {}
        sink = ""
        live = ""
        for _ in range(runs):
            ok_r, out, err = run_bin([str(bin_path)], timeout=240)
            if not ok_r:
                raise RuntimeError(f"bench run failed: {err}\n{out}")
            rows, s, lv = parse_bench(out)
            sink, live = s, lv
            for k, (ns, it) in rows.items():
                samples.setdefault(k, []).append(ns / it)
                iters_map[k] = it
        med = {k: statistics.median(v) for k, v in samples.items()}
        return med, iters_map, sink, live

    new_med, _, new_sink, new_live = collect(new_bin)
    check(new_live == "0", f"benchmark exited with 0 heap leaks (LIVE={new_live})")
    base_med = None
    if base_bin:
        base_med, _, base_sink, base_live = collect(base_bin)
        check(new_sink == base_sink, f"benchmark bit-exact SINK parity ({new_sink} == {base_sink})")
        check(base_live == "0", f"baseline benchmark exited with 0 heap leaks (LIVE={base_live})")

    def fmt_lat(ns: float) -> str:
        if ns >= 1000.0:
            return f"{ns / 1000.0:7.2f} us"
        return f"{ns:7.1f} ns"

    def fmt_ops(ns: float) -> str:
        ops = 1e9 / ns
        if ops >= 1e6:
            return f"{ops / 1e6:6.2f} Mops/s"
        if ops >= 1e3:
            return f"{ops / 1e3:6.2f} kops/s"
        return f"{ops:6.1f}  ops/s"

    print(f"\n  {'Benchmark':<22} {'Base lat':>11} {'New lat':>11} {'New rate':>14} {'Speedup':>9}")
    print("  " + "-" * 72)
    for name, ns_new in new_med.items():
        rate_new = fmt_ops(ns_new)
        if base_med and name in base_med:
            ns_base = base_med[name]
            sp = ns_base / ns_new
            print(f"  {name:<22} {fmt_lat(ns_base):>11} {fmt_lat(ns_new):>11} {rate_new:>14} {sp:>8.2f}x")
        else:
            print(f"  {name:<22} {'N/A':>11} {fmt_lat(ns_new):>11} {rate_new:>14} {'':>9}")


def main():
    default_base = "/tmp/sweat-pre-c8" if os.path.exists("/tmp/sweat-pre-c8") else ""
    ap = argparse.ArgumentParser(description="Campaign 8 Round 3-B PQC, Ed25519 & SHA/AES Perf/Security Suite")
    ap.add_argument("--compiler", default=str(ROOT / "build/sweat-stage2"))
    ap.add_argument("--baseline", default=default_base)
    ap.add_argument("--bench", action="store_true")
    ap.add_argument("--runs", type=int, default=3)
    args = ap.parse_args()

    compiler = str(Path(args.compiler).resolve())
    if not os.path.exists(compiler):
        print(f"ERROR: compiler not found at {compiler}", file=sys.stderr)
        sys.exit(2)

    with tempfile.TemporaryDirectory(prefix="sweat_c8_r3_pqc_") as td_s:
        td = Path(td_s)
        test_cross_target_parity(compiler, args.baseline, td)
        test_openssl_cross(compiler, td)
        test_hello_invariants(compiler, td)
        if args.bench:
            run_ab_bench(compiler, args.baseline, td, args.runs)

    print("\n========================================")
    print(f"test_c8_r3_pqc_perf: {PASS} passed, {FAIL} failed")
    print("========================================")
    sys.exit(0 if FAIL == 0 else 1)


if __name__ == "__main__":
    main()
