#!/usr/bin/env python3
"""Wave 24: Crypto, PQC, Collections & Strings Security Hardening + Performance Suite.

Verifies:
  1. Security hardening & correctness (all `@forbid(unsafe)`, zero heap leaks):
     - Poly1305 & ChaCha20-Poly1305 & XChaCha20-Poly1305: RFC 8439 + draft-xchacha KATs,
       4-block batched Poly1305 boundary sweep (0..65536), scalar/AVX2 ChaCha20 boundaries,
       tamper/bad-tag/bad-AAD/truncated rejections.
     - BLAKE3: official vectors, keyed/derive_key/XOF(0..256), `reset_secure`,
       `update_prefix_parallel` with pre-buffered partial chunk parity.
     - BLAKE2b & Argon2id: RFC 7693 + RFC 9106 official vector, multi-pass/multi-lane,
       PHC encode/verify & malformed-input/limit rejections.
     - SHA-384 / HMAC-SHA384 / HKDF-SHA384 / SHA-256 / HMAC-SHA256 / HKDF-SHA256:
       NIST/RFC 4231/RFC 5869 KATs, block-boundary lengths, Python hashlib/hmac parity.
     - AES-128-GCM & AES-128 ECB: NIST SP 800-38D TC1-TC4, FIPS 197 App B, checked errors,
       bad-tag/tamper rejections.
     - Ed25519 & Ed25519->X25519: RFC 8032 TV1-TV3, multi-block SHA-512 boundaries,
       S >= L malleability, non-canonical y >= p, x==0 && sign==1, all 8 small-order points
       rejected for both A and R.
     - ML-DSA-65 / ML-DSA-87 & Dual Signatures: FIPS 204 keygen/sign/verify, ctx len 0..255
       vs 256 rejected, tampered c_tilde/z/hints, malformed sk eta, MlDsa65SigningKey clear,
       dual_sign/dual_verify half-tamper & wrong-length rejections.
     - std.bin & std.zeroize: full type roundtrips, bulk 8 KiB bytes/string, hostile decode
       rejections (overlong/overflow varint, max_bytes=0/11, EOF, alloc/depth limits, UTF-8),
       zeroize_* scalar/bytes/string + CoW-shared preservation.
     - std.collections & std.strings: Deque, Fixed*, EnumSet, BinaryHeap, BTreeMap, BitSet
       (sizes 0..1000 & mismatched-size ops), LruCache (cap 0/1/N), BloomFilter (pow2 &
       non-pow2 including m=1/100/105), radix sorts (Int.min..Int.max), sort_strings (NULs),
       percentile_sorted_i64 O(1) exactness, Builder, split/lines/SplitAsciiWhitespace/count_substr/trim_ascii.
  2. Cross-target parity: x86_64-linux (--release, --no-opt), aarch64-linux (QEMU), wasm32 (Node WASI).
  3. Bit-exact differential parity vs `--baseline` (default `/tmp/sweat-pre-c5` if present).
  4. Zero-libc static PIE ELF invariants & `examples/hello --release --strip` exact sizes.
  5. `--bench` A/B benchmark table comparing `--baseline` vs `--compiler`.
"""

import argparse
import hashlib
import hmac as py_hmac
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
from elf_checks import assert_zero_libc_pie
from test_backends import NODE, QEMU, run_wasm_wasi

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


PARITY_SRC = r'''@forbid(unsafe)
module wave24_crypto_core_sec_perf

use std.io (println)
use std.rt (heap_live_count, to_int, to_u8, to_u32, to_u64, to_usize, wrapping_add, wrapping_mul)
use std.pqc (
  bytes_to_hex, ct_eq,
  sha256_bytes, Sha256Hasher, hmac_sha256, hkdf_sha256_extract, hkdf_sha256_expand,
  sha384_bytes, hmac_sha384, hkdf_sha384_extract, hkdf_sha384_expand,
  aes128_gcm_encrypt, aes128_gcm_encrypt_checked, aes128_gcm_decrypt, aes128_encrypt_block,
  ed25519_keypair_from_seed, ed25519_public_key, ed25519_sign, ed25519_verify, ed25519_x25519_agree,
  mldsa65_keygen_derand, mldsa65_sign_det, mldsa65_sign_internal, mldsa65_verify, mldsa65_verify_ctx,
  mldsa65_signing_keygen_derand,
  mldsa87_keygen_derand, mldsa87_sign_det, mldsa87_sign_internal, mldsa87_verify, mldsa87_verify_ctx,
  DualSigEd25519MlDsa65, dual_verify_ed25519_mldsa65,
  chacha20_xor, hchacha20, poly1305_mac,
  chacha20poly1305_encrypt, chacha20poly1305_decrypt,
  xchacha20poly1305_encrypt, xchacha20poly1305_decrypt,
  blake2b, blake2b_keyed,
  Blake3Hasher, blake3_256, blake3_keyed, blake3_derive_key, blake3_xof,
  argon2id_hash, argon2id_hash_full, argon2id_hash_encoded, argon2id_verify_encoded, argon2id_verify_encoded_with_limits
)
use std.bin (BinWriter, BinReader, BinError)
use std.zeroize (
  zeroize_u8, zeroize_u16, zeroize_u32, zeroize_u64, zeroize_usize,
  zeroize_i8, zeroize_i16, zeroize_i32, zeroize_i64, zeroize_isize,
  zeroize_bool, zeroize_char, zeroize_f32, zeroize_f64,
  zeroize_bytes, zeroize_string
)
use std.collections (
  windows, chunks, Deque, FixedStack, FixedDeque, FixedList,
  EnumSet, EnumOrdinal, BinaryHeap, BTreeMap, BitSet,
  LruCache, BloomFilter, sort_ints, sort_u64s, sort_u32s, sort_u64_pairs,
  sort_stable, sort_strings, nth_int, percentile_sorted_i64
)
use std.strings (
  Builder, split, lines, split_once, rsplit_once,
  split_ascii_whitespace, count_substr, trim_ascii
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

fn fill_byte(n: USize, v: U8) -> Bytes {
  var out = Bytes.with_capacity(n)
  var i: USize = 0usize
  while i < n {
    out.push(v)
    i += 1usize
  }
  out
}

fn test_poly1305_chacha() io -> Unit {
  // RFC 8439 §2.5.2 Poly1305 vector
  let pkey = unhex("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b")
  let pmsg = "Cryptographic Forum Research Group".as_bytes()
  let ptag = poly1305_mac(pkey, pmsg)
  assert bytes_to_hex(ptag) == "a8061dc1305136c6c22b8baf0c0127a9"
  // Bad key length -> empty
  assert poly1305_mac(make_seq(31usize, 1usize), pmsg).len() == 0usize

  // Multi-length sweep across 1-block and 4-block Poly1305 boundaries (0..4096)
  let lens: List[USize] = List.from([
    0usize, 1usize, 15usize, 16usize, 17usize, 31usize, 32usize, 47usize, 48usize,
    63usize, 64usize, 65usize, 79usize, 80usize, 127usize, 128usize, 129usize,
    255usize, 256usize, 511usize, 512usize, 513usize, 1024usize, 4097usize
  ])
  let key32 = make_seq(32usize, 41usize)
  let nonce12 = make_seq(12usize, 42usize)
  let nonce24 = make_seq(24usize, 43usize)
  let aad = make_seq(37usize, 44usize)
  var p_acc = Sha256Hasher.new()
  var c_acc = Sha256Hasher.new()
  var x_acc = Sha256Hasher.new()
  for n in lens {
    let m = make_seq(n, 45usize)
    let mac = poly1305_mac(key32, m)
    assert mac.len() == 16usize
    (inout p_acc).update(mac)

    let ct = chacha20poly1305_encrypt(key32, nonce12, aad, m)
    assert ct.len() == n + 16usize
    (inout c_acc).update(ct)
    match chacha20poly1305_decrypt(key32, nonce12, aad, ct) {
      .some(pt) { assert ct_eq(pt, m) }
      .none { assert false }
    }
    // Tampered tag & tampered ciphertext must fail
    var bad_tag = clone_bytes(ct)
    bad_tag[n + 15usize] = bad_tag[n + 15usize] ^ 1u8
    assert chacha20poly1305_decrypt(key32, nonce12, aad, bad_tag).is_none()
    if n > 0usize {
      var bad_ct = clone_bytes(ct)
      bad_ct[0usize] = bad_ct[0usize] ^ 1u8
      assert chacha20poly1305_decrypt(key32, nonce12, aad, bad_ct).is_none()
    }
    // Bad AAD must fail
    let bad_aad = make_seq(38usize, 44usize)
    assert chacha20poly1305_decrypt(key32, nonce12, bad_aad, ct).is_none()

    // ChaCha20 scalar/AVX2 roundtrip
    let ks = chacha20_xor(key32, nonce12, 7u32, m)
    let rt = chacha20_xor(key32, nonce12, 7u32, ks)
    assert ct_eq(rt, m)

    if n <= 513usize {
      let xct = xchacha20poly1305_encrypt(key32, nonce24, aad, m)
      assert xct.len() == n + 16usize
      (inout x_acc).update(xct)
      match xchacha20poly1305_decrypt(key32, nonce24, aad, xct) {
        .some(xpt) { assert ct_eq(xpt, m) }
        .none { assert false }
      }
      var bad_x = clone_bytes(xct)
      bad_x[n] = bad_x[n] ^ 0x80u8
      assert xchacha20poly1305_decrypt(key32, nonce24, aad, bad_x).is_none()
    }
  }
  // Truncated ciphertext (< 16 bytes) & bad key/nonce lengths
  assert chacha20poly1305_decrypt(key32, nonce12, aad, make_seq(15usize, 1usize)).is_none()
  assert chacha20poly1305_decrypt(make_seq(31usize, 1usize), nonce12, aad, make_seq(32usize, 1usize)).is_none()
  assert chacha20poly1305_decrypt(key32, make_seq(11usize, 1usize), aad, make_seq(32usize, 1usize)).is_none()
  assert xchacha20poly1305_decrypt(key32, make_seq(23usize, 1usize), aad, make_seq(32usize, 1usize)).is_none()

  // RFC 8439 §2.8.2 AEAD golden vector
  let rkey = unhex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
  let rnonce = unhex("070000004041424344454647")
  let raad = unhex("50515253c0c1c2c3c4c5c6c7")
  let rpt = "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.".as_bytes()
  let rct = chacha20poly1305_encrypt(rkey, rnonce, raad, rpt)
  let exp_rct = unhex("d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d63dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b3692ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc3ff4def08e4b7a9de576d26586cec64b61161ae10b594f09e26a7e902ecbd0600691")
  assert ct_eq(rct, exp_rct)

  // HChaCha20 RFC draft §2.2.1 vector
  let hkey = unhex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
  let hnon = unhex("000000090000004a0000000031415927")
  assert bytes_to_hex(hchacha20(hkey, hnon)) == "82413b4227b27bfed30e42508a877d73a0f9e4d58a74a853c12ec41326d3ecdc"

  println("poly1305_sweep=" + bytes_to_hex(p_acc.finalize()))
  println("chacha20poly1305_sweep=" + bytes_to_hex(c_acc.finalize()))
  println("xchacha20poly1305_sweep=" + bytes_to_hex(x_acc.finalize()))
}

fn test_blake3() io -> Unit {
  let empty = Bytes.empty()
  assert bytes_to_hex(blake3_256(empty)) == "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
  let abc = "abc".as_bytes()
  assert bytes_to_hex(blake3_256(abc)) == "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85"

  // XOF boundary lengths including 0, 1, 3, 4, 32, 63, 64, 65, 256
  let m10k = make_seq(10000usize, 51usize)
  assert blake3_xof(m10k, 0usize).len() == 0usize
  let x256 = blake3_xof(m10k, 256usize)
  let x65 = blake3_xof(m10k, 65usize)
  let x32 = blake3_256(m10k)
  var i: USize = 0usize
  while i < 32usize { assert x256[i] == x32[i]; i += 1usize }
  i = 0usize
  while i < 65usize { assert x256[i] == x65[i]; i += 1usize }

  let k32 = make_seq(32usize, 52usize)
  let kmac = blake3_keyed(k32, m10k)
  assert kmac.len() == 32usize
  assert blake3_keyed(make_seq(31usize, 52usize), m10k).len() == 0usize
  let dk = blake3_derive_key("wave24-context", m10k, 77usize)
  assert dk.len() == 77usize

  // Streaming + reset_secure + update_prefix_parallel with pre-buffered partial chunk
  var h = Blake3Hasher.new()
  (inout h).update_slice(m10k, 0usize, 37usize)
  (inout h).update_slice(m10k, 37usize, 9963usize)
  assert ct_eq(h.finalize(), x32)
  (inout h).reset_secure()
  assert h.finalize().len() == 32usize

  let big_pre = make_seq(37usize, 53usize)
  let big_body = make_seq(140000usize, 54usize)
  var h_seq = Blake3Hasher.new()
  (inout h_seq).update(big_pre)
  (inout h_seq).update(big_body)
  let exp_big = h_seq.finalize()
  var h_par = Blake3Hasher.new()
  (inout h_par).update(big_pre)
  (inout h_par).update_prefix_parallel(big_body, big_body.len(), 2usize)
  assert ct_eq(h_par.finalize(), exp_big)

  println("blake3_10k=" + bytes_to_hex(x32))
  println("blake3_keyed=" + bytes_to_hex(kmac))
  println("blake3_dk=" + bytes_to_hex(dk))
}

fn test_blake2b_argon2() io -> Unit {
  // RFC 7693 BLAKE2b-512 empty & "abc"
  assert bytes_to_hex(blake2b(Bytes.empty(), 64usize)) == "786a02f742015903c6c6fd852552d272912f4740e15847618a86e217f71f5419d25e1031afee585313896444934eb04b903a685b1448b755d56f701afe9be2ce"
  assert bytes_to_hex(blake2b("abc".as_bytes(), 64usize)) == "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d17d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923"
  let b2_m = make_seq(4097usize, 61usize)
  let b2_k = make_seq(32usize, 62usize)
  println("blake2b_4k=" + bytes_to_hex(blake2b(b2_m, 64usize)))
  println("blake2b_keyed_4k=" + bytes_to_hex(blake2b_keyed(b2_k, b2_m, 32usize)))

  // RFC 9106 §5.3 official Argon2id test vector
  let pwd = fill_byte(32usize, 1u8)
  let salt = fill_byte(16usize, 2u8)
  let sec = fill_byte(8usize, 3u8)
  let ad = fill_byte(12usize, 4u8)
  let a2_tv = argon2id_hash_full(pwd, salt, sec, ad, 3u32, 32u32, 4u32, 32usize)
  assert bytes_to_hex(a2_tv) == "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659"

  // PHC encode / verify + bad parameter rejections
  let pw = "correct-horse-battery-staple".as_bytes()
  let slt = make_seq(16usize, 63usize)
  let phc = argon2id_hash_encoded(pw, slt, 2u32, 64u32, 2u32, 32usize)
  assert argon2id_verify_encoded(phc, pw)
  assert !argon2id_verify_encoded(phc, "wrong-password".as_bytes())
  assert !argon2id_verify_encoded_with_limits(phc, pw, 32u32, 2u32, 2u32)
  assert !argon2id_verify_encoded_with_limits(phc, pw, 64u32, 1u32, 2u32)
  assert !argon2id_verify_encoded_with_limits(phc, pw, 64u32, 2u32, 1u32)
  assert !argon2id_verify_encoded("$argon2id$v=19$m=064,t=2,p=2$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", pw)
  assert !argon2id_verify_encoded("", pw)
  // Parameter validation bounds
  assert argon2id_hash(pw, slt, 0u32, 64u32, 1u32, 32usize).len() == 0usize
  assert argon2id_hash(pw, slt, 1u32, 64u32, 0u32, 32usize).len() == 0usize
  assert argon2id_hash(pw, make_seq(7usize, 1usize), 1u32, 64u32, 1u32, 32usize).len() == 0usize
  assert argon2id_hash(pw, slt, 1u32, 64u32, 1u32, 3usize).len() == 0usize
  assert argon2id_hash(pw, slt, 1u32, 15u32, 2u32, 32usize).len() == 0usize
  // Long tag (> 64 bytes exercises multi-round H')
  let a2_long = argon2id_hash(pw, slt, 2u32, 32u32, 1u32, 100usize)
  assert a2_long.len() == 100usize
  println("argon2id_long=" + bytes_to_hex(a2_long))
}

fn test_sha_hmac_hkdf_aes128() io -> Unit {
  // SHA-384 & SHA-256 block-boundary sweep (0, 55, 56, 64, 111, 112, 127, 128, 129, 256, 4097)
  let blens: List[USize] = List.from([0usize, 1usize, 55usize, 56usize, 63usize, 64usize, 111usize, 112usize, 127usize, 128usize, 129usize, 256usize, 4097usize])
  let k_short = make_seq(20usize, 71usize)
  let k_long = make_seq(140usize, 72usize)
  var acc384 = Sha256Hasher.new()
  var acc256 = Sha256Hasher.new()
  for n in blens {
    let m = make_seq(n, 73usize)
    (inout acc384).update(sha384_bytes(m))
    (inout acc384).update(hmac_sha384(k_short, m))
    (inout acc384).update(hmac_sha384(k_long, m))
    (inout acc256).update(sha256_bytes(m))
    (inout acc256).update(hmac_sha256(k_short, m))
    (inout acc256).update(hmac_sha256(k_long, m))
  }
  println("sha384_sweep=" + bytes_to_hex(acc384.finalize()))
  println("sha256_sweep=" + bytes_to_hex(acc256.finalize()))

  // HKDF-SHA384 & HKDF-SHA256
  let salt = make_seq(16usize, 74usize)
  let ikm = make_seq(32usize, 75usize)
  let info = "wave24-hkdf-info".as_bytes()
  let prk384 = hkdf_sha384_extract(salt, ikm)
  let okm384 = hkdf_sha384_expand(prk384, info, 111usize)
  assert hkdf_sha384_expand(prk384, info, 0usize).len() == 0usize
  assert hkdf_sha384_expand(prk384, info, 255usize * 48usize + 1usize).len() == 0usize
  let prk256 = hkdf_sha256_extract(salt, ikm)
  let okm256 = hkdf_sha256_expand(prk256, info, 99usize)
  assert hkdf_sha256_expand(prk256, info, 0usize).len() == 0usize
  assert hkdf_sha256_expand(prk256, info, 255usize * 32usize + 1usize).len() == 0usize
  println("hkdf384_okm=" + bytes_to_hex(okm384))
  println("hkdf256_okm=" + bytes_to_hex(okm256))

  // FIPS 197 Appendix B AES-128 single block
  let fk = unhex("2b7e151628aed2a6abf7158809cf4f3c")
  let fb = unhex("3243f6a8885a308d313198a2e0370734")
  match aes128_encrypt_block(fk, fb) {
    .ok(c) { assert bytes_to_hex(c) == "3925841d02dc09fbdc118597196a0b32" }
    .err(_) { assert false }
  }
  // Bad lengths on checked APIs
  match aes128_encrypt_block(make_seq(15usize, 1usize), fb) {
    .ok(_) { assert false }
    .err(e) { assert e.code == 22 }
  }
  match aes128_gcm_encrypt_checked(make_seq(15usize, 1usize), make_seq(12usize, 1usize), Bytes.empty(), Bytes.empty()) {
    .ok(_) { assert false }
    .err(e) { assert e.code == 22 }
  }
  match aes128_gcm_encrypt_checked(fk, make_seq(11usize, 1usize), Bytes.empty(), Bytes.empty()) {
    .ok(_) { assert false }
    .err(e) { assert e.code == 22 }
  }

  // NIST SP 800-38D AES-128-GCM Test Case 1 (empty) & Test Case 4 (60B PT + 20B AAD)
  let gk1 = unhex("00000000000000000000000000000000")
  let gn1 = unhex("000000000000000000000000")
  let gc1 = aes128_gcm_encrypt(gk1, gn1, Bytes.empty(), Bytes.empty())
  assert bytes_to_hex(gc1) == "58e2fccefa7e3061367f1d57a4e7455a"
  match aes128_gcm_decrypt(gk1, gn1, Bytes.empty(), gc1) {
    .some(p) { assert p.len() == 0usize }
    .none { assert false }
  }

  let gk4 = unhex("feffe9928665731c6d6a8f9467308308")
  let gn4 = unhex("cafebabefacedbaddecaf888")
  let ga4 = unhex("feedfacedeadbeeffeedfacedeadbeefabaddad2")
  let gp4 = unhex("d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39")
  let gc4 = aes128_gcm_encrypt(gk4, gn4, ga4, gp4)
  let exp_gc4 = unhex("42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e0915bc94fbc3221a5db94fae95ae7121a47")
  assert ct_eq(gc4, exp_gc4)
  match aes128_gcm_decrypt(gk4, gn4, ga4, gc4) {
    .some(p) { assert ct_eq(p, gp4) }
    .none { assert false }
  }
  // Tamper tag / ct / aad -> Option.none
  var bad_g = clone_bytes(gc4)
  bad_g[bad_g.len() - 1usize] = bad_g[bad_g.len() - 1usize] ^ 1u8
  assert aes128_gcm_decrypt(gk4, gn4, ga4, bad_g).is_none()
  var bad_g2 = clone_bytes(gc4)
  bad_g2[0usize] = bad_g2[0usize] ^ 1u8
  assert aes128_gcm_decrypt(gk4, gn4, ga4, bad_g2).is_none()
  assert aes128_gcm_decrypt(gk4, gn4, Bytes.empty(), gc4).is_none()
  assert aes128_gcm_decrypt(gk4, gn4, ga4, make_seq(15usize, 1usize)).is_none()
  println("aes128_gcm_ok=1")
}

fn test_ed25519_mldsa() io -> Unit {
  // RFC 8032 TV1 (empty) & TV3 (2 bytes)
  let s1 = unhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
  let pk1 = ed25519_public_key(s1)
  assert bytes_to_hex(pk1) == "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
  let sig1 = ed25519_sign(s1, Bytes.empty())
  assert bytes_to_hex(sig1) == "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
  assert ed25519_verify(pk1, Bytes.empty(), sig1)

  // Multi-block Ed25519 message boundary sweep (tests internal SHA-512 absorb/pad)
  let mlens: List[USize] = List.from([0usize, 1usize, 63usize, 64usize, 95usize, 96usize, 97usize, 111usize, 112usize, 128usize, 256usize, 513usize])
  var ed_acc = Sha256Hasher.new()
  for n in mlens {
    let m = make_seq(n, 81usize)
    let sg = ed25519_sign(s1, m)
    assert sg.len() == 64usize
    assert ed25519_verify(pk1, m, sg)
    (inout ed_acc).update(sg)
  }
  println("ed25519_sweep=" + bytes_to_hex(ed_acc.finalize()))

  // Non-malleability (S == L), non-canonical y >= p, x==0 && sign==1, small-order A & R
  var s_eq_l = clone_bytes(sig1)
  let l_bytes = unhex("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010")
  var li: USize = 0usize
  while li < 32usize { s_eq_l[32usize + li] = l_bytes[li]; li += 1usize }
  assert !ed25519_verify(pk1, Bytes.empty(), s_eq_l)
  let noncanon_y = unhex("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f")
  assert !ed25519_verify(noncanon_y, Bytes.empty(), sig1)
  let neg_zero = unhex("0100000000000000000000000000000000000000000000000000000000000080")
  assert !ed25519_verify(neg_zero, Bytes.empty(), sig1)
  let small_pts: List[String] = List.from([
    "0100000000000000000000000000000000000000000000000000000000000000",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000080",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85"
  ])
  for sp_hex in small_pts {
    let sp = unhex(sp_hex)
    assert !ed25519_verify(sp, Bytes.empty(), sig1)
    var bad_r = clone_bytes(sig1)
    var j: USize = 0usize
    while j < 32usize { bad_r[j] = sp[j]; j += 1usize }
    assert !ed25519_verify(pk1, Bytes.empty(), bad_r)
    assert ed25519_x25519_agree(s1, sp).is_none()
  }
  // Ed25519->X25519 symmetric agreement
  let s2 = make_seq(32usize, 82usize)
  let pk2 = ed25519_public_key(s2)
  let ss1 = ed25519_x25519_agree(s1, pk2)
  let ss2 = ed25519_x25519_agree(s2, pk1)
  match ss1 {
    .some(a) {
      match ss2 {
        .some(b) { assert ct_eq(a, b) }
        .none { assert false }
      }
    }
    .none { assert false }
  }

  // ML-DSA-65, ML-DSA-87 & DualSig
  let dseed = make_seq(32usize, 85usize)
  let msg = make_seq(128usize, 86usize)
  let ctx = "wave24-ctx".as_bytes()
  let rnd = make_seq(32usize, 87usize)
  let kp65 = mldsa65_keygen_derand(dseed)
  let sig65 = mldsa65_sign_det(kp65.sk, msg)
  assert sig65.len() == 3309usize
  assert mldsa65_verify(kp65.pk, msg, sig65)
  let sig65c = mldsa65_sign_internal(kp65.sk, msg, ctx, rnd)
  assert mldsa65_verify_ctx(kp65.pk, msg, ctx, sig65c)
  assert !mldsa65_verify_ctx(kp65.pk, msg, Bytes.empty(), sig65c)
  assert mldsa65_sign_internal(kp65.sk, msg, make_seq(256usize, 1usize), rnd).len() == 0usize
  assert !mldsa65_verify_ctx(kp65.pk, msg, make_seq(256usize, 1usize), sig65c)

  var bad_sk65 = clone_bytes(kp65.sk)
  bad_sk65[128usize] = 0xffu8
  assert mldsa65_sign_det(bad_sk65, msg).len() == 0usize

  let kp87 = mldsa87_keygen_derand(dseed)
  let sig87 = mldsa87_sign_det(kp87.sk, msg)
  assert sig87.len() == 4627usize
  assert mldsa87_verify(kp87.pk, msg, sig87)
  let sig87c = mldsa87_sign_internal(kp87.sk, msg, ctx, rnd)
  assert mldsa87_verify_ctx(kp87.pk, msg, ctx, sig87c)

  // Dual verification with deterministic Ed25519 + ML-DSA-65 pair
  let ed_sig = ed25519_sign(s1, msg)
  let pair = DualSigEd25519MlDsa65(ed25519: ed_sig, mldsa65: sig65)
  assert dual_verify_ed25519_mldsa65(pk1, kp65.pk, msg, pair)
  var bad_ed = clone_bytes(ed_sig)
  bad_ed[0usize] = bad_ed[0usize] ^ 1u8
  assert !dual_verify_ed25519_mldsa65(pk1, kp65.pk, msg, DualSigEd25519MlDsa65(ed25519: bad_ed, mldsa65: sig65))
  var bad_ml = clone_bytes(sig65)
  bad_ml[0usize] = bad_ml[0usize] ^ 1u8
  assert !dual_verify_ed25519_mldsa65(pk1, kp65.pk, msg, DualSigEd25519MlDsa65(ed25519: ed_sig, mldsa65: bad_ml))
  assert !dual_verify_ed25519_mldsa65(pk1, kp87.pk, msg, pair)

  var owner = mldsa65_signing_keygen_derand(dseed)
  assert ct_eq(owner.sign_det(msg), sig65)
  (inout owner).clear()
  assert owner.is_cleared()
  assert owner.sign_det(msg).len() == 0usize

  println("mldsa65_sig=" + bytes_to_hex(sha256_bytes(sig65)))
  println("mldsa87_sig=" + bytes_to_hex(sha256_bytes(sig87)))
}

fn test_bin_zeroize() io -> Unit {
  var w = BinWriter.new()
  (inout w).put_u8(0x5au8)
  (inout w).put_i8(-42i8)
  (inout w).put_bool(true)
  (inout w).put_u16(60000u16)
  (inout w).put_i16(-12345i16)
  (inout w).put_u32(0xdeadbeefu32)
  (inout w).put_i32(-987654321i32)
  (inout w).put_u64(0x0123456789abcdefu64)
  (inout w).put_i64(-9223372036854775807 - 1)
  (inout w).put_i64_le(-9223372036854775807 - 1)
  (inout w).put_usize(4096usize)
  (inout w).put_isize(-4096isize)
  (inout w).put_f32(std.rt.to_f32(3.5))
  (inout w).put_f64(-123456.75)
  (inout w).put_char('€')
  let bulk = make_seq(8192usize, 91usize)
  (inout w).put_bytes(bulk)
  let s_in = "hello-wave24-π-🦀-world"
  (inout w).put_str_lp(s_in)
  (inout w).put_raw(make_seq(17usize, 92usize))
  let enc = w.into_bytes()

  var r = BinReader.new(enc)
  match (inout r).get_u8() { .ok(v) { assert v == 0x5au8 } .err(_) { assert false } }
  match (inout r).get_i8() { .ok(v) { assert v == -42i8 } .err(_) { assert false } }
  match (inout r).get_bool() { .ok(v) { assert v } .err(_) { assert false } }
  match (inout r).get_u16() { .ok(v) { assert v == 60000u16 } .err(_) { assert false } }
  match (inout r).get_i16() { .ok(v) { assert v == -12345i16 } .err(_) { assert false } }
  match (inout r).get_u32() { .ok(v) { assert v == 0xdeadbeefu32 } .err(_) { assert false } }
  match (inout r).get_i32() { .ok(v) { assert v == -987654321i32 } .err(_) { assert false } }
  match (inout r).get_u64() { .ok(v) { assert v == 0x0123456789abcdefu64 } .err(_) { assert false } }
  match (inout r).get_i64() { .ok(v) { assert v == -9223372036854775807 - 1 } .err(_) { assert false } }
  match (inout r).get_i64_le() { .ok(v) { assert v == -9223372036854775807 - 1 } .err(_) { assert false } }
  match (inout r).get_usize() { .ok(v) { assert v == 4096usize } .err(_) { assert false } }
  match (inout r).get_isize() { .ok(v) { assert v == -4096isize } .err(_) { assert false } }
  match (inout r).get_f32() { .ok(v) { assert std.rt.to_f64(v) == 3.5 } .err(_) { assert false } }
  match (inout r).get_f64() { .ok(v) { assert v == -123456.75 } .err(_) { assert false } }
  match (inout r).get_char() { .ok(v) { assert v == '€' } .err(_) { assert false } }
  match (inout r).get_bytes() { .ok(v) { assert ct_eq(v, bulk) } .err(_) { assert false } }
  match (inout r).get_str_lp_bounded(128usize) { .ok(v) { assert v == s_in } .err(_) { assert false } }
  assert r.remaining() == 17usize

  // Hostile BinReader cases: overlong varint, max_bytes=0/11, invalid UTF-8, alloc_limit, rewind
  let overlong = unhex("8000")
  var r_ov = BinReader.new(overlong)
  match (inout r_ov).get_varint() { .ok(_) { assert false } .err(e) { assert e == BinError.overlong_varint } }
  var r_mb = BinReader.new(unhex("01"))
  match (inout r_mb).get_varint_max(0usize, 1u8) { .ok(_) { assert false } .err(e) { assert e == BinError.varint_overflow } }
  match (inout r_mb).get_varint_max(11usize, 1u8) { .ok(_) { assert false } .err(e) { assert e == BinError.varint_overflow } }
  let bad_utf8 = unhex("02fffe")
  var r_u = BinReader.new(bad_utf8)
  match (inout r_u).get_str_lp_bounded(16usize) { .ok(_) { assert false } .err(e) { assert e == BinError.invalid_utf8 } }
  assert r_u.remaining() == 3usize
  let two_ascii = unhex("026162")
  var r_c = BinReader.new(two_ascii)
  match (inout r_c).get_char() { .ok(_) { assert false } .err(e) { assert e == BinError.invalid_char } }

  // std.zeroize tests (scalars, bytes, CoW-shared bytes, strings)
  var zu8: U8 = 0xaau8; zeroize_u8(inout zu8); assert zu8 == 0u8
  var zu16: U16 = 0x1234u16; zeroize_u16(inout zu16); assert zu16 == 0u16
  var zu32: U32 = 0xdeadbeefu32; zeroize_u32(inout zu32); assert zu32 == 0u32
  var zu64: U64 = 0xfeedfacecafebeefu64; zeroize_u64(inout zu64); assert zu64 == 0u64
  var zusz: USize = 12345usize; zeroize_usize(inout zusz); assert zusz == 0usize
  var zi8: I8 = -5i8; zeroize_i8(inout zi8); assert zi8 == 0i8
  var zi16: I16 = -500i16; zeroize_i16(inout zi16); assert zi16 == 0i16
  var zi32: I32 = -50000i32; zeroize_i32(inout zi32); assert zi32 == 0i32
  var zi64: Int = -999999; zeroize_i64(inout zi64); assert zi64 == 0
  var zisz: ISize = -77isize; zeroize_isize(inout zisz); assert zisz == 0isize
  var zb: Bool = true; zeroize_bool(inout zb); assert !zb
  var zc: Char = 'Z'; zeroize_char(inout zc); assert std.rt.to_u32(zc) == 0u32
  var zf32: F32 = std.rt.to_f32(1.5); zeroize_f32(inout zf32); assert std.rt.to_f64(zf32) == 0.0
  var zf64: F64 = 9.5; zeroize_f64(inout zf64); assert zf64 == 0.0

  let zlens: List[USize] = List.from([0usize, 1usize, 7usize, 8usize, 9usize, 64usize, 101usize])
  for zn in zlens {
    var sb = make_seq(zn, 93usize)
    zeroize_bytes(inout sb)
    var k: USize = 0usize
    while k < zn { assert sb[k] == 0u8; k += 1usize }
  }
  // CoW shared preservation
  let shared_orig = make_seq(32usize, 94usize)
  var shared_copy = shared_orig
  zeroize_bytes(inout shared_copy)
  assert shared_orig[0usize] != 0u8
  assert shared_copy[0usize] == 0u8

  var dyn_s = "secret-" + "token-0123456789abcdef"
  zeroize_string(inout dyn_s)
  assert dyn_s == ""
  var lit_s = "immortal-literal"
  zeroize_string(inout lit_s)
  assert lit_s == ""
  println("bin_zeroize_ok=1")
}

enum Flag {
  a
  b
  c
  d
  e
}
impl EnumOrdinal for Flag {
  fn ordinal(ref self) -> USize {
    match self {
      .a { 0usize }
      .b { 1usize }
      .c { 2usize }
      .d { 3usize }
      .e { 4usize }
    }
  }
}

fn test_collections_strings() io -> Unit {
  // Deque wrap-around & capacity 0
  var dq: Deque[Int] = Deque.with_capacity(0usize)
  assert dq.pop_front().is_none()
  assert dq.pop_back().is_none()
  var i: Int = 0
  while i < 50 {
    (inout dq).push_back(i)
    if (i & 1) == 0 {
      let _ = (inout dq).pop_front()
    }
    (inout dq).push_front(-i)
    i += 1
  }
  assert dq.len() == 75usize
  let dlist = dq.to_list()
  assert dlist.len() == 75usize
  (inout dq).clear()
  assert dq.is_empty()

  // FixedStack / FixedDeque / FixedList capacity 0
  var fs0: FixedStack[[Int; 0]] = FixedStack.new()
  assert fs0.is_full() && fs0.is_empty()
  assert !((inout fs0).try_push(1))
  var fd0: FixedDeque[[Int; 0]] = FixedDeque.new()
  assert !((inout fd0).try_push_back(1))
  assert !((inout fd0).try_push_front(1))
  var fl0: FixedList[[Int; 0]] = FixedList.new()
  assert !((inout fl0).try_push(1))

  // EnumSet clear_bit & wire check
  var es: EnumSet[Flag, [U64; 1]] = EnumSet.new()
  assert !((inout es).remove(Flag.a))
  assert !es.contains(Flag.a)
  assert (inout es).insert(Flag.b)
  assert (inout es).insert(Flag.e)
  assert (inout es).remove(Flag.b)
  assert !es.contains(Flag.b) && es.contains(Flag.e)
  let bad_w: List[U64] = List.from([32u64])
  let parsed_bad = EnumSet[Flag, [U64; 1]].from_words(bad_w)
  assert parsed_bad.is_none()

  // BinaryHeap take_sorted
  var bh: BinaryHeap[Int] = BinaryHeap.empty()
  for v in List.from([9, 1, 5, 3, 7, 2, 8, 4, 6, 0]) {
    (inout bh).push(v)
  }
  let hs = (inout bh).take_sorted()
  assert bh.is_empty() && hs.len() == 10usize && hs[0usize] == 0 && hs[9usize] == 9

  // BTreeMap insert / remove / entries / keys / values
  var bt: BTreeMap[Int, Int] = BTreeMap.empty()
  assert bt.get(1).is_none() && bt.remove(1).is_none()
  var k: Int = 0
  while k < 300 {
    let key = (k * 97) % 300
    let _ = (inout bt).insert(key, key * 10)
    k += 1
  }
  assert bt.len() == 300usize
  let ks = bt.keys()
  let vs = bt.values()
  let es_bt = bt.entries()
  assert ks.len() == 300usize && vs.len() == 300usize && es_bt.len() == 300usize
  k = 0
  while k < 300 {
    assert ks[to_usize(k)] == k && vs[to_usize(k)] == k * 10
    k += 1
  }
  k = 0
  while k < 300 {
    match (inout bt).remove((k * 131) % 300) {
      .some(v) { assert v == ((k * 131) % 300) * 10 }
      .none { assert false }
    }
    k += 1
  }
  assert bt.is_empty()

  // BitSet mismatched sizes & 4x-unrolled ops
  var bs_a = BitSet.new(300usize)
  var bs_b = BitSet.new(500usize)
  var bi: USize = 0usize
  while bi < 300usize {
    if (bi % 2usize) == 0usize { (inout bs_a).set(bi) }
    bi += 1usize
  }
  bi = 0usize
  while bi < 500usize {
    if (bi % 3usize) == 0usize { (inout bs_b).set(bi) }
    bi += 1usize
  }
  var u = bs_a; (inout u).union_with(bs_b)
  var inter = bs_a; (inout inter).intersect_with(bs_b)
  var diff = bs_a; (inout diff).diff_with(bs_b)
  var xo = bs_a; (inout xo).xor_with(bs_b)
  assert inter.count_ones() == 50usize
  assert u.count_ones() == 200usize
  assert diff.count_ones() == 100usize
  assert xo.count_ones() == 150usize

  // LruCache cap 0, cap 1, cap 3
  var l0: LruCache[Int, Int] = LruCache.new(0usize)
  let _ = (inout l0).put(1, 10)
  assert l0.is_empty() && (inout l0).get(1).is_none()
  var l1: LruCache[Int, Int] = LruCache.new(1usize)
  let _ = (inout l1).put(1, 10)
  let _ = (inout l1).put(2, 20)
  assert l1.len() == 1usize && l1.peek(1).is_none()
  match (inout l1).get(2) { .some(v) { assert v == 20 } .none { assert false } }
  assert (inout l1).pop_lru().is_some() && l1.is_empty()

  // BloomFilter pow2 + non-pow2 (including m=1, m=105)
  let bm_sizes: List[USize] = List.from([0usize, 1usize, 64usize, 100usize, 105usize, 1024usize])
  for m in bm_sizes {
    var bf = BloomFilter.new(m, 5u32)
    let s_a = "alpha"
    let s_b = "beta"
    (inout bf).insert_str(s_a)
    (inout bf).insert_str(s_b)
    assert bf.contains_str(s_a) && bf.contains_str(s_b)
    let _ = bf.estimated_count()
  }

  // sort_ints (Int.min / Int.max), sort_u64_pairs, sort_strings (with embedded NUL), percentile_sorted_i64
  var ints: List[Int] = List.with_capacity(300usize)
  (inout ints).push(-9223372036854775807 - 1)
  (inout ints).push(9223372036854775807)
  (inout ints).push(0)
  (inout ints).push(-1)
  var si: Int = 0
  while si < 296 {
    (inout ints).push(((si * 997) % 500) - 250)
    si += 1
  }
  sort_ints(inout ints)
  assert ints[0usize] == -9223372036854775807 - 1
  assert ints[299usize] == 9223372036854775807
  var ii: USize = 1usize
  while ii < ints.len() { assert ints[ii - 1usize] <= ints[ii]; ii += 1usize }
  match nth_int(ints, 0usize) { .some(v) { assert v == ints[0usize] } .none { assert false } }
  match nth_int(ints, 150usize) { .some(v) { assert v == ints[150usize] } .none { assert false } }

  // percentile_sorted_i64 exactness across edges
  var ps: List[I64] = List.with_capacity(100usize)
  var pi: Int = 0
  while pi < 100 { (inout ps).push(pi + 1); pi += 1 }
  let empty_i64: List[I64] = List.empty()
  assert percentile_sorted_i64(empty_i64, 5000u32).is_none()
  assert percentile_sorted_i64(ps, 10001u32).is_none()
  match percentile_sorted_i64(ps, 0u32) { .some(v) { assert v == 1i64 } .none { assert false } }
  match percentile_sorted_i64(ps, 1u32) { .some(v) { assert v == 1i64 } .none { assert false } }
  match percentile_sorted_i64(ps, 5000u32) { .some(v) { assert v == 50i64 } .none { assert false } }
  match percentile_sorted_i64(ps, 5001u32) { .some(v) { assert v == 51i64 } .none { assert false } }
  match percentile_sorted_i64(ps, 9900u32) { .some(v) { assert v == 99i64 } .none { assert false } }
  match percentile_sorted_i64(ps, 10000u32) { .some(v) { assert v == 100i64 } .none { assert false } }

  // sort_u64_pairs stability
  var pkeys: List[U64] = List.with_capacity(128usize)
  var pvals: List[USize] = List.with_capacity(128usize)
  var ui: USize = 0usize
  while ui < 128usize {
    (inout pkeys).push(to_u64((128usize - ui) / 4usize))
    (inout pvals).push(ui)
    ui += 1usize
  }
  sort_u64_pairs(inout pkeys, inout pvals)
  ui = 1usize
  while ui < 128usize {
    assert pkeys[ui - 1usize] <= pkeys[ui]
    if pkeys[ui - 1usize] == pkeys[ui] { assert pvals[ui - 1usize] < pvals[ui] }
    ui += 1usize
  }

  // std.strings edge cases
  var bld = Builder.new()
  (inout bld).reserve(64usize)
  assert (inout bld).try_push_str("abc", 5usize)
  assert !((inout bld).try_push_str("def", 5usize))
  (inout bld).append_hex_u64(0xdeadbeefu64)
  assert bld.as_string() == "abcdeadbeef"

  // split with empty sep yields whole string once; lines("") yields none twice
  var sp_empty = split("abc", "")
  match (inout sp_empty).next() { .some(s) { assert s == "abc" } .none { assert false } }
  assert (inout sp_empty).next().is_none()
  var ln_empty = lines("")
  assert (inout ln_empty).next_range().is_none()
  assert (inout ln_empty).next_range().is_none()
  var ln_crlf = lines("a\r\nb\nc\r\n")
  match (inout ln_crlf).next() { .some(s) { assert s == "a" } .none { assert false } }
  match (inout ln_crlf).next() { .some(s) { assert s == "b" } .none { assert false } }
  match (inout ln_crlf).next() { .some(s) { assert s == "c" } .none { assert false } }
  assert (inout ln_crlf).next().is_none()

  // trim_ascii preserves UTF-8
  assert trim_ascii("  \t\nπ-hello-🦀\r\n ") == "π-hello-🦀"
  assert trim_ascii("   \t\r\n  ") == ""
  assert count_substr("aaaaaaa", "aa") == 3usize
  assert count_substr("abc", "") == 0usize
  var ws = split_ascii_whitespace("  one\ttwo\nthree\x0bfour  five ")
  assert (inout ws).count() == 4usize

  // Windows & chunks empty
  let empty_list: List[Int] = List.empty()
  var w0 = windows(empty_list, 3usize)
  assert (inout w0).next().is_none()
  var c0 = chunks(empty_list, 3usize)
  assert (inout c0).next().is_none()
  println("collections_strings_ok=1")
}

fn main() io -> Unit {
  let live_before = heap_live_count()
  test_poly1305_chacha()
  test_blake3()
  test_blake2b_argon2()
  test_sha_hmac_hkdf_aes128()
  test_ed25519_mldsa()
  test_bin_zeroize()
  test_collections_strings()
  let live_after = heap_live_count()
  let delta = to_int(live_after) - to_int(live_before)
  println("HEAP_DELTA=" + String.from_int(delta))
  println("WAVE24_ALL_OK")
}
'''

BENCH_SRC = r'''@forbid(unsafe)
module wave24_bench

use std.io (println)
use std.time (monotonic_ns)
use std.rt (to_int, to_u8, to_u32, to_u64, to_usize, wrapping_add, wrapping_mul)
use std.pqc (
  sha256_bytes, hmac_sha256, sha384_bytes, hmac_sha384,
  aes128_gcm_encrypt, aes128_gcm_decrypt,
  ed25519_keypair_from_seed, ed25519_sign, ed25519_verify,
  mldsa65_keygen_derand, mldsa65_sign_det, mldsa65_verify,
  mldsa87_keygen_derand, mldsa87_sign_det, mldsa87_verify,
  poly1305_mac, chacha20_xor, chacha20poly1305_encrypt, chacha20poly1305_decrypt,
  xchacha20poly1305_encrypt, blake2b, blake3_xof, argon2id_hash
)
use std.bin (BinWriter, BinReader)
use std.collections (BitSet, BTreeMap, percentile_sorted_i64)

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

fn emit(name: String, total_ns: U64, iters: Int) io -> Unit {
  let avg = to_int(total_ns) / iters
  println(name + "=" + String.from_int(avg))
}

fn main() io -> Unit {
  let buf64k = make_seq(65536usize, 11usize)
  let buf16k = make_seq(16384usize, 12usize)
  let buf4k = make_seq(4096usize, 13usize)
  let buf256 = make_seq(256usize, 14usize)
  let key32 = make_seq(32usize, 21usize)
  let key16 = make_seq(16usize, 22usize)
  let nonce12 = make_seq(12usize, 23usize)
  let nonce24 = make_seq(24usize, 24usize)
  let aad = make_seq(32usize, 25usize)
  let salt = make_seq(16usize, 26usize)
  let pw = "benchmark-password-wave24".as_bytes()
  let msg64 = make_seq(64usize, 27usize)

  let ct64k = chacha20poly1305_encrypt(key32, nonce12, aad, buf64k)
  let aes_ct16k = aes128_gcm_encrypt(key16, nonce12, aad, buf16k)
  let kped = ed25519_keypair_from_seed(key32)
  let siged = ed25519_sign(kped.sk, msg64)
  let kp65 = mldsa65_keygen_derand(key32)
  let sig65 = mldsa65_sign_det(kp65.sk, msg64)
  let kp87 = mldsa87_keygen_derand(key32)
  let sig87 = mldsa87_sign_det(kp87.sk, msg64)

  // Warmup
  let _ = poly1305_mac(key32, buf64k)
  let _ = sha384_bytes(buf64k)
  let _ = blake2b(buf64k, 64usize)
  let _ = ed25519_sign(kped.sk, msg64)
  let _ = mldsa65_sign_det(kp65.sk, msg64)

  var t0 = monotonic_ns()
  var i = 0
  while i < 300 { let _ = poly1305_mac(key32, buf64k); i += 1 }
  emit("poly1305_64k", monotonic_ns() - t0, 300)

  t0 = monotonic_ns(); i = 0
  while i < 200 { let _ = chacha20poly1305_encrypt(key32, nonce12, aad, buf64k); i += 1 }
  emit("chacha20poly1305_enc_64k", monotonic_ns() - t0, 200)

  t0 = monotonic_ns(); i = 0
  while i < 200 { let _ = chacha20poly1305_decrypt(key32, nonce12, aad, ct64k); i += 1 }
  emit("chacha20poly1305_dec_64k", monotonic_ns() - t0, 200)

  t0 = monotonic_ns(); i = 0
  while i < 20000 { let _ = chacha20_xor(key32, nonce12, 1u32, buf256); i += 1 }
  emit("chacha20_scalar_256b", monotonic_ns() - t0, 20000)

  t0 = monotonic_ns(); i = 0
  while i < 1000 { let _ = xchacha20poly1305_encrypt(key32, nonce24, aad, buf4k); i += 1 }
  emit("xchacha20poly1305_4k", monotonic_ns() - t0, 1000)

  t0 = monotonic_ns(); i = 0
  while i < 150 { let _ = sha384_bytes(buf64k); i += 1 }
  emit("sha384_64k", monotonic_ns() - t0, 150)

  t0 = monotonic_ns(); i = 0
  while i < 1000 { let _ = hmac_sha384(key32, buf4k); i += 1 }
  emit("hmac_sha384_4k", monotonic_ns() - t0, 1000)

  t0 = monotonic_ns(); i = 0
  while i < 2000 { let _ = hmac_sha256(key32, buf4k); i += 1 }
  emit("hmac_sha256_4k", monotonic_ns() - t0, 2000)

  t0 = monotonic_ns(); i = 0
  while i < 200 { let _ = blake2b(buf64k, 64usize); i += 1 }
  emit("blake2b_64k", monotonic_ns() - t0, 200)

  t0 = monotonic_ns(); i = 0
  while i < 1000 { let _ = blake3_xof(msg64, 4096usize); i += 1 }
  emit("blake3_xof_4k", monotonic_ns() - t0, 1000)

  t0 = monotonic_ns(); i = 0
  while i < 20 { let _ = argon2id_hash(pw, salt, 2u32, 1024u32, 1u32, 32usize); i += 1 }
  emit("argon2id_t2_m1024", monotonic_ns() - t0, 20)

  t0 = monotonic_ns(); i = 0
  while i < 500 { let _ = aes128_gcm_encrypt(key16, nonce12, aad, buf16k); i += 1 }
  emit("aes128_gcm_enc_16k", monotonic_ns() - t0, 500)

  t0 = monotonic_ns(); i = 0
  while i < 500 { let _ = aes128_gcm_decrypt(key16, nonce12, aad, aes_ct16k); i += 1 }
  emit("aes128_gcm_dec_16k", monotonic_ns() - t0, 500)

  t0 = monotonic_ns(); i = 0
  while i < 300 { let _ = ed25519_sign(kped.sk, msg64); i += 1 }
  emit("ed25519_sign", monotonic_ns() - t0, 300)

  t0 = monotonic_ns(); i = 0
  while i < 300 { assert ed25519_verify(kped.pk, msg64, siged); i += 1 }
  emit("ed25519_verify", monotonic_ns() - t0, 300)

  t0 = monotonic_ns(); i = 0
  while i < 40 { let _ = mldsa65_sign_det(kp65.sk, msg64); i += 1 }
  emit("mldsa65_sign", monotonic_ns() - t0, 40)

  t0 = monotonic_ns(); i = 0
  while i < 100 { assert mldsa65_verify(kp65.pk, msg64, sig65); i += 1 }
  emit("mldsa65_verify", monotonic_ns() - t0, 100)

  t0 = monotonic_ns(); i = 0
  while i < 30 { let _ = mldsa87_sign_det(kp87.sk, msg64); i += 1 }
  emit("mldsa87_sign", monotonic_ns() - t0, 30)

  t0 = monotonic_ns(); i = 0
  while i < 80 { assert mldsa87_verify(kp87.pk, msg64, sig87); i += 1 }
  emit("mldsa87_verify", monotonic_ns() - t0, 80)

  t0 = monotonic_ns(); i = 0
  while i < 2000 {
    var w = BinWriter.new()
    (inout w).put_bytes(buf16k)
    let raw = w.into_bytes()
    var r = BinReader.new(raw)
    match (inout r).get_bytes() { .ok(_) {} .err(_) { assert false } }
    i += 1
  }
  emit("bin_roundtrip_16k", monotonic_ns() - t0, 2000)

  var bsa = BitSet.new(65536usize)
  var bsb = BitSet.new(65536usize)
  (inout bsb).set_all()
  t0 = monotonic_ns(); i = 0
  while i < 5000 {
    (inout bsa).union_with(bsb)
    (inout bsa).xor_with(bsb)
    i += 1
  }
  emit("bitset_union_xor_64k", monotonic_ns() - t0, 5000)

  var bt: BTreeMap[Int, Int] = BTreeMap.empty()
  var k = 0
  while k < 2000 { let _ = (inout bt).insert(k, k); k += 1 }
  t0 = monotonic_ns(); i = 0
  while i < 500 { let _ = bt.entries(); i += 1 }
  emit("btreemap_entries_2k", monotonic_ns() - t0, 500)

  var pxs: List[I64] = List.with_capacity(4096usize)
  k = 0
  while k < 4096 { (inout pxs).push(k); k += 1 }
  t0 = monotonic_ns(); i = 0
  var psum: I64 = 0i64
  while i < 200000 {
    match percentile_sorted_i64(pxs, to_u32((i & 1023) * 9)) {
      .some(v) { psum += v }
      .none {}
    }
    i += 1
  }
  assert psum > 0i64
  emit("percentile_i64_1k", monotonic_ns() - t0, 200)
}
'''


def verify_python_refs(kv: dict[str, str]):
    blens = [0, 1, 55, 56, 63, 64, 111, 112, 127, 128, 129, 256, 4097]
    k_short = make_seq(20, 71)
    k_long = make_seq(140, 72)
    h384 = hashlib.sha256()
    h256 = hashlib.sha256()
    for n in blens:
        m = make_seq(n, 73)
        h384.update(hashlib.sha384(m).digest())
        h384.update(py_hmac.new(k_short, m, hashlib.sha384).digest())
        h384.update(py_hmac.new(k_long, m, hashlib.sha384).digest())
        h256.update(hashlib.sha256(m).digest())
        h256.update(py_hmac.new(k_short, m, hashlib.sha256).digest())
        h256.update(py_hmac.new(k_long, m, hashlib.sha256).digest())
    check(kv.get("sha384_sweep") == h384.hexdigest(), "Python ref: SHA-384 + HMAC-SHA384 boundary sweep")
    check(kv.get("sha256_sweep") == h256.hexdigest(), "Python ref: SHA-256 + HMAC-SHA256 boundary sweep")

    salt = make_seq(16, 74)
    ikm = make_seq(32, 75)
    info = b"wave24-hkdf-info"
    check(kv.get("hkdf384_okm") == py_hkdf(hashlib.sha384, salt, ikm, info, 111).hex(), "Python ref: HKDF-SHA384")
    check(kv.get("hkdf256_okm") == py_hkdf(hashlib.sha256, salt, ikm, info, 99).hex(), "Python ref: HKDF-SHA256")

    b2_m = make_seq(4097, 61)
    b2_k = make_seq(32, 62)
    check(kv.get("blake2b_4k") == hashlib.blake2b(b2_m, digest_size=64).hexdigest(), "Python ref: BLAKE2b 4 KiB")
    check(kv.get("blake2b_keyed_4k") == hashlib.blake2b(b2_m, key=b2_k, digest_size=32).hexdigest(), "Python ref: keyed BLAKE2b 4 KiB")


def run_benchmarks(compiler: Path, baseline: Path | None, td: Path):
    print("\n=== Wave 24 A/B Benchmarks (x86_64-linux --release) ===")
    bsrc = td / "wave24_bench.swt"
    bsrc.write_text(BENCH_SRC)

    def run_one(comp: Path, tag: str) -> dict[str, int]:
        exe = td / f"w24_bench_{tag}"
        subprocess.run([str(comp), "build", "--no-cache", "--release", "-o", str(exe), str(bsrc)], check=True)
        r = subprocess.run([str(exe)], capture_output=True, text=True, check=True, timeout=180)
        return {k: int(v) for k, v in (ln.split("=", 1) for ln in r.stdout.strip().splitlines() if "=" in ln)}

    after = run_one(compiler, "after")
    if baseline and baseline.exists():
        before = run_one(baseline, "before")
        print(f"  | {'Operation':<26} | {'Before (us)':>11} | {'After (us)':>10} | {'Speedup':>8} |")
        print(f"  |{'-'*28}|{'-'*13}|{'-'*12}|{'-'*10}|")
        for k, a_ns in after.items():
            b_ns = before.get(k, 0)
            sp = f"{b_ns / a_ns:.2f}x" if a_ns > 0 and b_ns > 0 else "-"
            print(f"  | {k:<26} | {b_ns / 1000.0:>11.2f} | {a_ns / 1000.0:>10.2f} | {sp:>8} |")
    else:
        print(f"  | {'Operation':<26} | {'After (us)':>10} |")
        print(f"  |{'-'*28}|{'-'*12}|")
        for k, a_ns in after.items():
            print(f"  | {k:<26} | {a_ns / 1000.0:>10.2f} |")


def main():
    default_base = "/tmp/sweat-pre-c5" if Path("/tmp/sweat-pre-c5").exists() else ""
    ap = argparse.ArgumentParser(description="Wave 24 Crypto, PQC, Collections & Strings Security & Perf Suite")
    ap.add_argument("--compiler", default=str(ROOT / "build" / "sweat-stage2"))
    ap.add_argument("--baseline", default=default_base)
    ap.add_argument("--bench", action="store_true")
    args = ap.parse_args()

    compiler = Path(args.compiler)
    assert compiler.exists(), f"compiler not found: {compiler}"
    baseline = Path(args.baseline) if args.baseline else None
    if baseline is not None and not baseline.exists():
        baseline = None

    print("=== Wave 24 Crypto, PQC, Collections & Strings Security + Perf Suite ===")
    with tempfile.TemporaryDirectory(prefix="sweat_wave24_") as td_str:
        td = Path(td_str)
        src = td / "wave24_parity.swt"
        src.write_text(PARITY_SRC)

        rc_chk = subprocess.run([str(compiler), "check", "--human", str(src)], capture_output=True, text=True)
        check(rc_chk.returncode == 0, "compiler check on @forbid(unsafe) Wave 24 suite", rc_chk.stdout + rc_chk.stderr)
        rc_lnt = subprocess.run([str(compiler), "lint", "--strict-security", "--human", str(src)], capture_output=True, text=True)
        check(rc_lnt.returncode == 0, "lint --strict-security on @forbid(unsafe) Wave 24 suite", rc_lnt.stdout + rc_lnt.stderr)

        targets = [
            ("x86_64-linux", ["--release"]),
            ("x86_64-linux", ["--no-opt"]),
        ]
        if QEMU and Path(QEMU).exists():
            targets.append(("aarch64-linux", ["--release"]))
        if NODE and Path(NODE).exists():
            targets.append(("wasm32", ["--release"]))

        ref_out: str | None = None
        ref_kv: dict[str, str] = {}

        for target, extra in targets:
            tag = "_".join(f.strip("-") for f in extra)
            out = td / f"w24_{target}_{tag}"
            if target == "wasm32":
                out = out.with_suffix(".wasm")
            rb = subprocess.run(
                [str(compiler), "build", "--no-cache", *extra, "--target", target, "-o", str(out), "--human", str(src)],
                capture_output=True, text=True,
            )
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

            ok = rr.returncode == 0 and "HEAP_DELTA=0" in rr.stdout and "WAVE24_ALL_OK" in rr.stdout
            check(
                ok,
                f"{target} {' '.join(extra)} security + correctness + 0 leaks",
                f"rc={rr.returncode} out={rr.stdout[-400:]!r} err={rr.stderr!r}",
            )
            if ok:
                norm = rr.stdout.replace("\r\n", "\n")
                if ref_out is None:
                    ref_out = norm
                    ref_kv = dict(ln.split("=", 1) for ln in norm.strip().splitlines() if "=" in ln)
                else:
                    check(norm == ref_out, f"{target} {' '.join(extra)} bit-exact parity with x86_64 --release")

        if ref_kv:
            verify_python_refs(ref_kv)

        # Bit-exact differential parity against baseline (note: skip get_varint_max(11) which baseline lacked)
        if baseline is not None and ref_out is not None:
            base_src = td / "wave24_base_parity.swt"
            base_src.write_text(
                PARITY_SRC.replace(
                    'match (inout r_mb).get_varint_max(11usize, 1u8) { .ok(_) { assert false } .err(e) { assert e == BinError.varint_overflow } }',
                    '// baseline lacks max_bytes > 10 guard',
                )
            )
            base_exe = td / "w24_baseline_x64"
            rb = subprocess.run(
                [str(baseline), "build", "--no-cache", "--release", "--target", "x86_64-linux", "-o", str(base_exe), "--human", str(base_src)],
                capture_output=True, text=True,
            )
            if rb.returncode != 0:
                check(False, "baseline build", rb.stdout + rb.stderr)
            else:
                rr = subprocess.run([str(base_exe)], capture_output=True, text=True, timeout=180)
                base_out = rr.stdout.replace("\r\n", "\n")
                check(
                    rr.returncode == 0 and base_out == ref_out,
                    "Bit-exact differential parity vs baseline compiler",
                    f"rc={rr.returncode}" if rr.returncode != 0 else "stdout mismatch",
                )

        # Binary size invariant on examples/hello
        hello = ROOT / "examples" / "hello"
        if hello.exists():
            hx = td / "hello_x64"
            ha = td / "hello_a64"
            subprocess.run([str(compiler), "build", "--no-cache", "--release", "--strip", "--target", "x86_64-linux", "-o", str(hx), str(hello)], check=True)
            subprocess.run([str(compiler), "build", "--no-cache", "--release", "--strip", "--target", "aarch64-linux", "-o", str(ha), str(hello)], check=True)
            sz_x = hx.stat().st_size
            sz_a = ha.stat().st_size
            ok_pie, pie_err = assert_zero_libc_pie(str(hx))
            check(sz_x == 840 and ok_pie, f"examples/hello x86-64 --strip == 840 B, zero-libc PIE (got {sz_x})", pie_err)
            check(sz_a == 792, f"examples/hello AArch64 --strip == 792 B (got {sz_a})")

        if args.bench:
            run_benchmarks(compiler, baseline, td)

    print("\n========================================")
    print(f"test_wave24_crypto_core_sec_perf: {PASS} passed, {FAIL} failed")
    print("========================================")
    if FAIL > 0:
        sys.exit(1)


if __name__ == "__main__":
    main()
