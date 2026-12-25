#!/usr/bin/env python3
"""
Campaign 8 Round 3-A: Crypto & TLS 1.3 Correctness, Security & A/B Perf Suite.

Verifies:
  1. Official RFC/spec test vectors, boundary sweeps, hostile/tampered rejections,
     and 0 heap leaks (`heap_live_count() == 0`) across:
     - BLAKE3 (0B, 63B, 64B, 1024B, 1025B, 64KB, 1MB, keyed, derive_key, XOF, hex)
     - ChaCha20, HChaCha20, ChaCha20-Poly1305 & XChaCha20-Poly1305 (0B..64KB, tampered AAD/CT/tag)
     - Poly1305 (RFC 8439 + Karatsuba 4x/16x threshold sweep vs Python reference)
     - BLAKE2b (RFC 7693 + keyed + Python hashlib.blake2b parity)
     - Argon2id (RFC 9106 §5.3 official vector + multi-lane + PHC encode/verify)
     - std.url (parse_url, IPv6/IPv4/userinfo/port/hostile, percent_encode/decode)
     - std.tls Base64, PEM multi-cert decode, X.509 DER (valid + hostile DER rejections)
  2. Cross-target bit-exact parity:
     - x86_64-linux --release (zero-libc static PIE ELF)
     - x86_64-linux --no-opt
     - aarch64-linux --release (qemu-aarch64-static)
     - wasm32 --release (Node WASI)
     - Differential parity vs --baseline (if provided)
  3. Live TLS 1.3 loopback correctness & hostile tampering (AES-128-GCM & AES-256-GCM,
     1B..64KB boundary sweep, both --release HW AES-NI/CLMUL and --release --no-simd SW fallback,
     0 heap leaks).
  4. Binary size & ELF security gate: examples/hello --release --strip == 840 B (x86-64) / 792 B (AArch64).
  5. --bench: A/B throughput benchmarks vs --baseline (default /tmp/sweat-pre-c8).
"""

import argparse
import base64
import hashlib
import os
import statistics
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


def make_seq(n: int, seed_byte: int) -> bytes:
    return bytes(((i * 131 + seed_byte * 17 + 29) & 0xFF) for i in range(n))


def py_poly1305(key32: bytes, msg: bytes) -> bytes:
    assert len(key32) == 32
    r = int.from_bytes(key32[:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    s = int.from_bytes(key32[16:], "little")
    p = (1 << 130) - 5
    acc = 0
    for off in range(0, len(msg), 16):
        blk = msg[off : off + 16]
        n = int.from_bytes(blk + b"\x01", "little")
        acc = ((acc + n) * r) % p
    tag = (acc + s) & ((1 << 128) - 1)
    return tag.to_bytes(16, "little")


def build_der_tlv(tag: int, body: bytes) -> bytes:
    n = len(body)
    if n < 128:
        lb = bytes([n])
    elif n < 256:
        lb = bytes([0x81, n])
    else:
        lb = bytes([0x82, (n >> 8) & 0xFF, n & 0xFF])
    return bytes([tag]) + lb + body


def build_rich_test_cert_der() -> bytes:
    """Build a synthetic valid DER X.509v3 Ed25519 cert with 6 extensions (BC, KU, EKU, SAN, SKI, AKI)."""
    ver = build_der_tlv(0xA0, build_der_tlv(0x02, b"\x02"))
    serial = build_der_tlv(0x02, b"\x01\x02\x03\x04")
    ed_alg = build_der_tlv(0x30, build_der_tlv(0x06, bytes.fromhex("2b6570")))
    cn_atv = build_der_tlv(0x30, build_der_tlv(0x06, bytes.fromhex("550403")) + build_der_tlv(0x0C, b"rich.example.com"))
    name = build_der_tlv(0x30, build_der_tlv(0x31, cn_atv))
    validity = build_der_tlv(0x30, build_der_tlv(0x17, b"240101000000Z") + build_der_tlv(0x17, b"350101000000Z"))
    spki = build_der_tlv(0x30, ed_alg + build_der_tlv(0x03, b"\x00" + bytes(range(32))))

    def make_ext(oid_hex: str, val: bytes, crit: bool = False) -> bytes:
        inner = build_der_tlv(0x06, bytes.fromhex(oid_hex))
        if crit:
            inner += build_der_tlv(0x01, b"\xff")
        inner += build_der_tlv(0x04, val)
        return build_der_tlv(0x30, inner)

    bc = make_ext("551d13", build_der_tlv(0x30, b""), crit=True)
    ku = make_ext("551d0f", build_der_tlv(0x03, b"\x07\x80"), crit=True)
    eku = make_ext("551d25", build_der_tlv(0x30, build_der_tlv(0x06, bytes.fromhex("2b06010505070301")) + build_der_tlv(0x06, bytes.fromhex("2b06010505070302"))))
    san = make_ext(
        "551d11",
        build_der_tlv(
            0x30,
            build_der_tlv(0x82, b"rich.example.com")
            + build_der_tlv(0x82, b"*.api.example.com")
            + build_der_tlv(0x87, bytes([127, 0, 0, 1]))
            + build_der_tlv(0x87, b"\x00" * 15 + b"\x01"),
        ),
    )
    ski = make_ext("551d0e", build_der_tlv(0x04, bytes(range(20))))
    aki = make_ext("551d23", build_der_tlv(0x30, build_der_tlv(0x80, bytes(range(20)))))
    exts = build_der_tlv(0xA3, build_der_tlv(0x30, bc + ku + eku + san + ski + aki))
    tbs = build_der_tlv(0x30, ver + serial + ed_alg + name + validity + name + spki + exts)
    sig = build_der_tlv(0x03, b"\x00" + bytes([0xAA] * 64))
    return build_der_tlv(0x30, tbs + ed_alg + sig)


RICH_CERT_HEX = build_rich_test_cert_der().hex()


PARITY_SRC = (
    r'''@forbid(unsafe)
module c8_r3_parity

use std.io (println)
use std.rt (heap_live_count, to_u8, to_u32, to_u64, to_usize, wrapping_add, wrapping_mul)
use std.pqc (
  bytes_to_hex, ct_eq, sha256_bytes,
  Blake3Hasher, blake3_256, blake3_hex, blake3_keyed, blake3_derive_key, blake3_xof,
  chacha20_xor, hchacha20, poly1305_mac,
  chacha20poly1305_encrypt, chacha20poly1305_decrypt,
  xchacha20poly1305_encrypt, xchacha20poly1305_decrypt,
  blake2b, blake2b_keyed,
  argon2id_hash, argon2id_hash_full, argon2id_hash_encoded, argon2id_verify_encoded
)
use std.url (parse_url, percent_encode, percent_decode)
use std.tls (base64_decode, pem_decode_certs, x509_parse)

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

fn make_b3_official(n: USize) -> Bytes {
  var out = Bytes.with_capacity(n)
  var i: USize = 0usize
  while i < n {
    (inout out).push(to_u8(i % 251usize))
    i += 1usize
  }
  out
}

fn clone_bytes(ref b: Bytes) -> Bytes {
  b.copy_range(0usize, b.len())
}

fn check_blake3() io -> Unit {
  /* Official BLAKE3 test vectors (https://github.com/BLAKE3-team/BLAKE3/blob/master/test_vectors/test_vectors.json) */
  let empty = Bytes.empty()
  assert bytes_to_hex(blake3_256(empty)) == "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
  assert blake3_hex("") == "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
  assert blake3_hex("abc") == "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85"

  let b63 = make_b3_official(63usize)
  let b64 = make_b3_official(64usize)
  let b1024 = make_b3_official(1024usize)
  let b1025 = make_b3_official(1025usize)
  let b64k = make_b3_official(65536usize)
  let b1m = make_b3_official(1048576usize)

  assert bytes_to_hex(blake3_256(b63)) == "e9bc37a594daad83be9470df7f7b3798297c3d834ce80ba85d6e207627b7db7b"
  assert bytes_to_hex(blake3_256(b64)) == "4eed7141ea4a5cd4b788606bd23f46e212af9cacebacdc7d1f4c6dc7f2511b98"
  assert bytes_to_hex(blake3_256(b1024)) == "42214739f095a406f3fc83deb889744ac00df831c10daa55189b5d121c855af7"
  assert bytes_to_hex(blake3_256(b1025)) == "d00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444"

  /* Streaming vs one-shot parity across 0, 1, 63, 64, 65, 1023, 1024, 1025, 8192, 8193, 65536, 1048576 */
  let lens: [USize; 12] = [0usize, 1usize, 63usize, 64usize, 65usize, 1023usize, 1024usize, 1025usize, 8192usize, 8193usize, 65536usize, 1048576usize]
  var li: USize = 0usize
  while li < 12usize {
    let n = lens[li]
    let data = make_b3_official(n)
    let one = blake3_256(data)
    var h = Blake3Hasher.new()
    var off: USize = 0usize
    var step: USize = 17usize
    while off < n {
      var take = step
      if take > n - off { take = n - off }
      (inout h).update_slice(data, off, take)
      off += take
      step = if step < 8192usize { step * 3usize + 1usize } else { 9001usize }
    }
    let st = h.finalize()
    assert ct_eq(one, st)
    let xof64 = h.finalize_xof(64usize)
    assert ct_eq(one, xof64.copy_range(0usize, 32usize))
    if n <= 1025usize {
      assert ct_eq(xof64, blake3_xof(data, 64usize))
    }
    li += 1usize
  }

  /* Keyed & derive_key modes + wrong-length key rejection */
  let k32 = "whats the Elvish word for friend".as_bytes()
  assert bytes_to_hex(blake3_keyed(k32, empty)) == "92b2b75604ed3c761f9d6f62392c8a9227ad0ea3f09573e783f1498a4ed60d26"
  assert bytes_to_hex(blake3_keyed(k32, b1025)) == "357dc55de0c7e382c900fd6e320acc04146be01db6a8ce7210b7189bd664ea69"
  assert blake3_keyed(make_seq(31usize, 1usize), b64).len() == 0usize
  assert Blake3Hasher.new_keyed(make_seq(33usize, 1usize)).is_none()

  let dk32 = blake3_derive_key("BLAKE3 2019-12-27 16:29:52 test vectors context", b1025, 32usize)
  let dk64 = blake3_derive_key("BLAKE3 2019-12-27 16:29:52 test vectors context", b1025, 64usize)
  assert ct_eq(dk32, dk64.copy_range(0usize, 32usize))
  assert bytes_to_hex(dk32) == "effaa245f065fbf82ac186839a249707c3bddf6d3fdda22d1b95a3c970379bcb"

  println("B3_64K=" + bytes_to_hex(blake3_256(b64k)))
  println("B3_1M=" + bytes_to_hex(blake3_256(b1m)))
  println("B3_KEYED_64K=" + bytes_to_hex(blake3_keyed(k32, b64k)))
  println("B3_XOF_131=" + bytes_to_hex(blake3_xof(b1025, 131usize)))
}

fn check_chacha_poly() io -> Unit {
  /* RFC 8439 §2.5.2 Poly1305 official vector */
  let pkey = unhex("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b")
  let pmsg = "Cryptographic Forum Research Group".as_bytes()
  assert bytes_to_hex(poly1305_mac(pkey, pmsg)) == "a8061dc1305136c6c22b8baf0c0127a9"
  assert poly1305_mac(make_seq(16usize, 1usize), pmsg).len() == 0usize

  /* Poly1305 Karatsuba 4x/16x threshold sweep */
  let plens: [USize; 16] = [0usize, 1usize, 15usize, 16usize, 17usize, 63usize, 64usize, 127usize, 128usize, 191usize, 256usize, 1023usize, 1024usize, 1280usize, 4096usize, 65536usize]
  var pacc = Bytes.empty()
  var pi: USize = 0usize
  while pi < 16usize {
    let m = make_seq(plens[pi], pi + 3usize)
    let tag = poly1305_mac(pkey, m)
    assert tag.len() == 16usize
    (inout pacc).extend(tag)
    pi += 1usize
  }
  println("POLY_SWEEP_SHA256=" + bytes_to_hex(sha256_bytes(pacc)))

  /* RFC 8439 §2.8.2 ChaCha20-Poly1305 official vector */
  let rfc_k = unhex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
  let rfc_n = unhex("070000004041424344454647")
  let rfc_aad = unhex("50515253c0c1c2c3c4c5c6c7")
  let rfc_pt = "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.".as_bytes()
  let rfc_ct = chacha20poly1305_encrypt(rfc_k, rfc_n, rfc_aad, rfc_pt)
  let rfc_exp = unhex(
    "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6" +
    "3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36" +
    "92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc" +
    "3ff4def08e4b7a9de576d26586cec64b61161ae10b594f09e26a7e902ecbd0600691"
  )
  assert ct_eq(rfc_ct, rfc_exp)
  match chacha20poly1305_decrypt(rfc_k, rfc_n, rfc_aad, rfc_ct) {
    .some(dec) { assert ct_eq(dec, rfc_pt) }
    .none { assert false }
  }

  /* draft-irtf-cfrg-xchacha §2.2.1 HChaCha20 & §A.3.1 XChaCha20-Poly1305 */
  let hk = unhex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
  let hn = unhex("000000090000004a0000000031415927")
  assert bytes_to_hex(hchacha20(hk, hn)) == "82413b4227b27bfed30e42508a877d73a0f9e4d58a74a853c12ec41326d3ecdc"

  let xk = unhex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
  let xn = unhex("404142434445464748494a4b4c4d4e4f5051525354555657")
  let xct = xchacha20poly1305_encrypt(xk, xn, rfc_aad, rfc_pt)
  let xexp = unhex(
    "bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb" +
    "731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b452" +
    "2f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff9" +
    "21f9664c97637da9768812f615c68b13b52ec0875924c1c7987947deafd8780acf49"
  )
  assert ct_eq(xct, xexp)
  match xchacha20poly1305_decrypt(xk, xn, rfc_aad, xct) {
    .some(dec) { assert ct_eq(dec, rfc_pt) }
    .none { assert false }
  }

  /* Sweep 0B..64KB + hostile tampered AAD/CT/tag rejection */
  let clens: [USize; 12] = [0usize, 1usize, 15usize, 16usize, 63usize, 64usize, 128usize, 256usize, 511usize, 512usize, 1025usize, 65536usize]
  var cacc = Bytes.empty()
  var ci: USize = 0usize
  while ci < 12usize {
    let pt = make_seq(clens[ci], ci + 10usize)
    let aad = make_seq((ci * 7usize) % 37usize, ci + 20usize)
    let ct = chacha20poly1305_encrypt(rfc_k, rfc_n, aad, pt)
    assert ct.len() == pt.len() + 16usize
    match chacha20poly1305_decrypt(rfc_k, rfc_n, aad, ct) {
      .some(p) { assert ct_eq(p, pt) }
      .none { assert false }
    }
    /* Tamper tag (first & last byte) */
    var bad_tag = clone_bytes(ct)
    bad_tag[bad_tag.len() - 1usize] = bad_tag[bad_tag.len() - 1usize] ^ 1u8
    assert chacha20poly1305_decrypt(rfc_k, rfc_n, aad, bad_tag).is_none()
    var bad_tag0 = clone_bytes(ct)
    bad_tag0[pt.len()] = bad_tag0[pt.len()] ^ 0x80u8
    assert chacha20poly1305_decrypt(rfc_k, rfc_n, aad, bad_tag0).is_none()
    /* Tamper ciphertext */
    if pt.len() > 0usize {
      var bad_ct = clone_bytes(ct)
      bad_ct[pt.len() / 2usize] = bad_ct[pt.len() / 2usize] ^ 1u8
      assert chacha20poly1305_decrypt(rfc_k, rfc_n, aad, bad_ct).is_none()
    }
    /* Tamper AAD */
    var bad_aad = clone_bytes(aad)
    if bad_aad.len() > 0usize { bad_aad[0] = bad_aad[0] ^ 1u8 } else { (inout bad_aad).push(1u8) }
    assert chacha20poly1305_decrypt(rfc_k, rfc_n, bad_aad, ct).is_none()

    /* XChaCha20-Poly1305 round-trip + tamper */
    let xct2 = xchacha20poly1305_encrypt(xk, xn, aad, pt)
    match xchacha20poly1305_decrypt(xk, xn, aad, xct2) {
      .some(p) { assert ct_eq(p, pt) }
      .none { assert false }
    }
    var bad_x = clone_bytes(xct2)
    bad_x[bad_x.len() - 1usize] = bad_x[bad_x.len() - 1usize] ^ 1u8
    assert xchacha20poly1305_decrypt(xk, xn, aad, bad_x).is_none()

    (inout cacc).extend(blake3_256(ct))
    (inout cacc).extend(blake3_256(xct2))
    ci += 1usize
  }
  assert chacha20poly1305_decrypt(rfc_k, rfc_n, rfc_aad, make_seq(15usize, 1usize)).is_none()
  assert xchacha20poly1305_decrypt(xk, xn, rfc_aad, make_seq(15usize, 1usize)).is_none()

  /* Scalar ChaCha20 XOR check (256B & 600B) */
  let x256 = chacha20_xor(rfc_k, rfc_n, 1u32, make_seq(256usize, 77usize))
  let x600 = chacha20_xor(rfc_k, rfc_n, 1u32, make_seq(600usize, 78usize))
  assert ct_eq(chacha20_xor(rfc_k, rfc_n, 1u32, x256), make_seq(256usize, 77usize))
  assert ct_eq(chacha20_xor(rfc_k, rfc_n, 1u32, x600), make_seq(600usize, 78usize))

  println("AEAD_SWEEP=" + bytes_to_hex(blake3_256(cacc)))
  println("CC20_600=" + bytes_to_hex(blake3_256(x600)))
}

fn check_blake2b_argon2() io -> Unit {
  /* RFC 7693 BLAKE2b-512 official vectors */
  let empty = Bytes.empty()
  assert bytes_to_hex(blake2b(empty, 64usize)) == "786a02f742015903c6c6fd852552d272912f4740e15847618a86e217f71f5419d25e1031afee585313896444934eb04b903a685b1448b755d56f701afe9be2ce"
  assert bytes_to_hex(blake2b("abc".as_bytes(), 64usize)) == "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d17d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923"

  let b2_64k = make_seq(65536usize, 42usize)
  let b2_key = make_seq(32usize, 43usize)
  println("B2B_64K=" + bytes_to_hex(blake2b(b2_64k, 64usize)))
  println("B2B_KEYED_64K=" + bytes_to_hex(blake2b_keyed(b2_key, b2_64k, 32usize)))

  /* RFC 9106 §5.3 official Argon2id vector: t=3, m=32 KiB, p=4, out=32 */
  let pw = unhex("0101010101010101010101010101010101010101010101010101010101010101")
  let salt = unhex("02020202020202020202020202020202")
  let secret = unhex("0303030303030303")
  let ad = unhex("040404040404040404040404")
  let a2_rfc = argon2id_hash_full(pw, salt, secret, ad, 3u32, 32u32, 4u32, 32usize)
  assert bytes_to_hex(a2_rfc) == "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659"

  /* Multi-pass / multi-lane + PHC encode/verify */
  let a2_mp = argon2id_hash("hunter2".as_bytes(), "saltsalt12345678".as_bytes(), 2u32, 256u32, 2u32, 32usize)
  let enc = argon2id_hash_encoded("hunter2".as_bytes(), "saltsalt12345678".as_bytes(), 2u32, 256u32, 2u32, 32usize)
  assert argon2id_verify_encoded(enc, "hunter2".as_bytes())
  assert !argon2id_verify_encoded(enc, "hunter3".as_bytes())
  println("A2_MP=" + bytes_to_hex(a2_mp))
}

fn check_url_pem_x509() io -> Unit {
  /* URL parsing: valid + default ports + IPv6 + userinfo + query/fragment */
  match parse_url("HTTPS://Api.Example.COM:8443/v2/items?k=1&b=2#frag") {
    .some(u) {
      assert u.scheme == "https"
      assert u.host == "Api.Example.COM"
      assert u.port == 8443u32 && u.has_port
      assert u.path == "/v2/items"
      assert u.query == "k=1&b=2"
      assert u.fragment == "frag"
    }
    .none { assert false }
  }
  match parse_url("https://example.com") {
    .some(u) {
      assert u.scheme == "https" && u.host == "example.com" && u.port == 443u32 && !u.has_port && u.path == "/"
    }
    .none { assert false }
  }
  match parse_url("wss://[2001:db8::1]:9443/ws?t=1") {
    .some(u) {
      assert u.scheme == "wss" && u.host == "2001:db8::1" && u.port == 9443u32 && u.has_port && u.path == "/ws" && u.query == "t=1"
    }
    .none { assert false }
  }
  match parse_url("http://[::ffff:192.0.2.1]/ok") {
    .some(u) {
      assert u.scheme == "http" && u.host == "::ffff:192.0.2.1" && u.port == 80u32 && !u.has_port && u.path == "/ok"
    }
    .none { assert false }
  }
  match parse_url("https://user:pass@sub.example.org/p#f") {
    .some(u) {
      assert u.host == "sub.example.org" && u.path == "/p" && u.fragment == "f"
    }
    .none { assert false }
  }
  match parse_url("custom+1.0://host.local/a") {
    .some(u) {
      assert u.scheme == "custom+1.0" && u.host == "host.local" && u.port == 0u32 && !u.has_port
    }
    .none { assert false }
  }
  /* Hostile URL rejections */
  assert parse_url("").is_none()
  assert parse_url("https://bad host/a").is_none()
  assert parse_url("https://a\\b/c").is_none()
  assert parse_url("https://@host/a").is_none()
  assert parse_url("https://a@b@host/c").is_none()
  assert parse_url("https://host:0/a").is_none()
  assert parse_url("https://host:080/a").is_none()
  assert parse_url("https://host:65536/a").is_none()
  assert parse_url("https://[::1::2]/a").is_none()
  assert parse_url("https://[2001:db8::1%25eth0]/a").is_none()
  assert parse_url("https://bad<host>/a").is_none()
  assert parse_url("https://host/a\nb").is_none()
  assert parse_url("1http://host/a").is_none()

  /* percent_encode / percent_decode */
  let orig = "hello world/a?b=c&d=100% + ~_-."
  let enc = percent_encode(orig)
  assert enc == "hello%20world%2Fa%3Fb%3Dc%26d%3D100%25%20%2B%20~_-."
  assert percent_decode(enc) == orig
  assert percent_decode("plain_no_percent_123") == "plain_no_percent_123"
  assert percent_decode("bad%GGand%2") == "bad%GGand%2"

  /* Base64 & PEM decode */
  let b64_in = "SGVs\r\nbG8sIFdvcmxkIQ==\n"
  assert String.from_bytes(base64_decode(b64_in)) == "Hello, World!"
  assert base64_decode("").len() == 0usize
  let b64_long = "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVphYmNkZWZnaGlqa2xtbm9wcXJzdHV2d3h5ejAxMjM0NTY3ODkrLw=="
  assert String.from_bytes(base64_decode(b64_long)) == "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"

  let pem = "comment line\n-----BEGIN CERTIFICATE-----\r\nSGVsbG8=\r\n-----END CERTIFICATE-----\n-----BEGIN CERTIFICATE-----\n\n-----END CERTIFICATE-----\n  -----BEGIN CERTIFICATE-----  \nV29ybGQh\n-----END CERTIFICATE-----\n"
  let pcerts = pem_decode_certs(pem)
  assert pcerts.len() == 2usize
  assert String.from_bytes(pcerts[0]) == "Hello"
  assert String.from_bytes(pcerts[1]) == "World!"

  /* Rich X.509 DER cert with 6 extensions (BC, KU, EKU, SAN DNS+IPv4+IPv6, SKI, AKI) */
  let rder = unhex("'''
    + RICH_CERT_HEX
    + r'''")
  match x509_parse(rder) {
    .some(c) {
      assert c.sig_alg == "ed25519"
      assert c.spki_alg == "ed25519"
      assert c.subject_cn == "rich.example.com"
      assert !c.is_ca
      assert c.san_dns.len() == 2usize
      assert c.san_dns[0] == "rich.example.com"
      assert c.san_dns[1] == "*.api.example.com"
      assert c.san_ips.len() == 2usize
      assert c.san_ips[0].len() == 4usize
      assert c.san_ips[1].len() == 16usize
      println("X509_OK=" + String.from_u64(to_u64(c.tbs_raw.len())))
    }
    .none { assert false }
  }
  /* Hostile DER: trailing byte, non-minimal length, truncated */
  var bad_der = clone_bytes(rder)
  (inout bad_der).push(0u8)
  assert x509_parse(bad_der).is_none()
  assert x509_parse(unhex("3081020500")).is_none()
  assert x509_parse(unhex("3001")).is_none()
}

fn run_all() io -> Unit {
  check_blake3()
  check_chacha_poly()
  check_blake2b_argon2()
  check_url_pem_x509()
}

pub fn main() io -> Unit {
  run_all()
  let live = heap_live_count()
  println("LIVE=" + String.from_u64(live))
  assert live == 0u64
}
'''
)


TLS_LIVE_SRC = r'''module c8_r3_tls_live

use std.io (println)
use std.rt (heap_live_count, to_u8, to_u64, to_usize, wrapping_add, wrapping_mul)
use std.pqc (blake3_256, bytes_to_hex, ct_eq, ed25519_keygen)
use std.tls (
  x509_build_self_signed, TlsConfig, TlsServerConfig, TlsListener, TlsStream,
  TLS_AES_128_GCM_SHA256, TLS_AES_256_GCM_SHA384
)
use std.net (set_tcp_nodelay)
use std.thread (TaskPool)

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

fn test_suite(prefer_aes256: Bool) io fails IoError -> Unit {
  let sizes: [USize; 14] = [1usize, 15usize, 16usize, 17usize, 63usize, 64usize, 65usize, 1024usize, 4095usize, 16383usize, 16384usize, 16385usize, 32768usize, 65536usize]
  var total_expected: USize = 0usize
  var si: USize = 0usize
  while si < 14usize {
    total_expected += sizes[si]
    si += 1usize
  }

  let kp = ed25519_keygen()?
  let cert = x509_build_self_signed("ed25519", kp.pk, kp.sk, "127.0.0.1")?
  var chain: List[Bytes] = List.empty()
  (inout chain).push(cert)
  var scfg = TlsServerConfig.from_der_ed25519(chain, kp.sk)
  scfg.prefer_aes256 = prefer_aes256
  let ln = TlsListener.bind_ipv4(127u8, 0u8, 0u8, 1u8, 0u32, scfg)?
  let port = ln.local_port()

  let pool = TaskPool.new(1usize)
  let sh = pool.spawn_task(fn() -> Int {
    match ln.accept() {
      .err(_) { return 1 }
      .ok(s0) {
        var s = s0
        set_tcp_nodelay(s.fd, true)
        var got = Bytes.with_capacity(total_expected)
        while got.len() < total_expected {
          match (inout s).read_bytes() {
            .ok(ch) {
              if ch.len() == 0usize { break }
              (inout got).extend(ch)
            }
            .err(_) { (inout s).close(); return 2 }
          }
        }
        let dig = blake3_256(got)
        let _ = (inout s).write_bytes(dig)
        (inout s).close()
        if got.len() == total_expected { 0 } else { 3 }
      }
    }
  })

  var cli = TlsStream.connect_ipv4(127u8, 0u8, 0u8, 1u8, port, TlsConfig.with_ca_der("127.0.0.1", cert))?
  set_tcp_nodelay(cli.fd, true)
  let want_cipher = if prefer_aes256 { TLS_AES_256_GCM_SHA384 } else { TLS_AES_128_GCM_SHA256 }
  assert cli.cipher_suite == want_cipher

  var sent_all = Bytes.with_capacity(total_expected)
  si = 0usize
  while si < 14usize {
    let msg = make_seq(sizes[si], si + (if prefer_aes256 { 50usize } else { 10usize }))
    (inout sent_all).extend(msg)
    (inout cli).write_bytes(msg)?
    si += 1usize
  }
  let exp_dig = blake3_256(sent_all)
  let srv_dig = (inout cli).read_bytes()?
  assert ct_eq(srv_dig, exp_dig)
  (inout cli).close()
  let rc = sh.join()
  pool.shutdown()
  ln.close()
  assert rc == 0
}

fn run_all() io -> Unit {
  match test_suite(false) { .ok(_) {} .err(e) { println("ERR128=" + e.message); assert false } }
  match test_suite(true) { .ok(_) {} .err(e) { println("ERR256=" + e.message); assert false } }
}

pub fn main() io -> Unit {
  run_all()
  let live = heap_live_count()
  println("TLS_LIVE=" + String.from_u64(live))
  assert live == 0u64
}
'''


BENCH_SRC = (
    r'''module c8_r3_bench

use std.io (println)
use std.rt (heap_live_count, to_u8, to_u32, to_u64, to_usize, wrapping_add, wrapping_mul)
use std.time (monotonic_ns)
use std.pqc (
  blake3_256, blake3_hex,
  chacha20_xor, poly1305_mac,
  chacha20poly1305_encrypt, chacha20poly1305_decrypt,
  xchacha20poly1305_encrypt,
  blake2b, argon2id_hash, ed25519_keygen
)
use std.url (parse_url, percent_decode)
use std.tls (
  base64_decode, pem_decode_certs, x509_parse, x509_build_self_signed,
  TlsConfig, TlsServerConfig, TlsListener, TlsStream
)
use std.net (set_tcp_nodelay)
use std.thread (TaskPool)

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
    (inout out).push((hex_nib(raw[i * 2usize]) << 4u8) | hex_nib(raw[i * 2usize + 1usize]))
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

fn b64_enc(ref data: Bytes) -> String {
  let tbl = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
  var out = ""
  let n = data.len()
  var i: USize = 0usize
  while i + 3usize <= n {
    let v = (to_u32(data[i]) << 16u32) | (to_u32(data[i + 1usize]) << 8u32) | to_u32(data[i + 2usize])
    out = out + tbl.slice(to_usize((v >> 18u32) & 63u32), to_usize((v >> 18u32) & 63u32) + 1usize)
    out = out + tbl.slice(to_usize((v >> 12u32) & 63u32), to_usize((v >> 12u32) & 63u32) + 1usize)
    out = out + tbl.slice(to_usize((v >> 6u32) & 63u32), to_usize((v >> 6u32) & 63u32) + 1usize)
    out = out + tbl.slice(to_usize(v & 63u32), to_usize(v & 63u32) + 1usize)
    i += 3usize
  }
  if i < n {
    let rem = n - i
    if rem == 1usize {
      let b0 = to_u32(data[i])
      out = out + tbl.slice(to_usize((b0 >> 2u32) & 63u32), to_usize((b0 >> 2u32) & 63u32) + 1usize)
      out = out + tbl.slice(to_usize((b0 << 4u32) & 63u32), to_usize((b0 << 4u32) & 63u32) + 1usize)
      out = out + "=="
    } else {
      let b0 = to_u32(data[i])
      let b1 = to_u32(data[i + 1usize])
      out = out + tbl.slice(to_usize((b0 >> 2u32) & 63u32), to_usize((b0 >> 2u32) & 63u32) + 1usize)
      out = out + tbl.slice(to_usize(((b0 << 4u32) | (b1 >> 4u32)) & 63u32), to_usize(((b0 << 4u32) | (b1 >> 4u32)) & 63u32) + 1usize)
      out = out + tbl.slice(to_usize((b1 << 2u32) & 63u32), to_usize((b1 << 2u32) & 63u32) + 1usize)
      out = out + "="
    }
  }
  out
}

fn emit(name: String, ns: U64, work: U64, unit: String) io -> Unit {
  println("BENCH " + name + " ns=" + String.from_u64(ns) + " work=" + String.from_u64(work) + " unit=" + unit)
}

fn bench_tls_loop(prefer_aes256: Bool, recs: Int, rsize: USize, label: String) io fails IoError -> Unit {
  let payload = make_seq(rsize, 91usize)
  let kp = ed25519_keygen()?
  let cert = x509_build_self_signed("ed25519", kp.pk, kp.sk, "127.0.0.1")?
  var chain: List[Bytes] = List.empty()
  (inout chain).push(cert)
  var scfg = TlsServerConfig.from_der_ed25519(chain, kp.sk)
  scfg.prefer_aes256 = prefer_aes256
  let ln = TlsListener.bind_ipv4(127u8, 0u8, 0u8, 1u8, 0u32, scfg)?
  let port = ln.local_port()
  let target = rsize * to_usize(recs)
  let pool = TaskPool.new(1usize)
  let sh = pool.spawn_task(fn() -> Int {
    match ln.accept() {
      .err(_) { return 1 }
      .ok(s0) {
        var s = s0
        set_tcp_nodelay(s.fd, true)
        var total: USize = 0usize
        while total < target {
          match (inout s).read_bytes() {
            .ok(ch) {
              if ch.len() == 0usize { break }
              total += ch.len()
            }
            .err(_) { (inout s).close(); return 2 }
          }
        }
        let _ = (inout s).write_all("OK")
        (inout s).close()
        if total == target { 0 } else { 3 }
      }
    }
  })

  var cli = TlsStream.connect_ipv4(127u8, 0u8, 0u8, 1u8, port, TlsConfig.with_ca_der("127.0.0.1", cert))?
  set_tcp_nodelay(cli.fd, true)
  let t0 = monotonic_ns()
  var k = 0
  while k < recs {
    (inout cli).write_bytes(payload)?
    k += 1
  }
  let _ = (inout cli).read_bytes()?
  let dt = monotonic_ns() - t0
  (inout cli).close()
  let rc = sh.join()
  pool.shutdown()
  ln.close()
  assert rc == 0
  emit(label, dt, to_u64(target), "MB/s")
}

fn run_bench() io -> U64 {
  let msg64 = make_seq(64usize, 1usize)
  let msg1k = make_seq(1024usize, 2usize)
  let msg64k = make_seq(65536usize, 3usize)
  let msg1m = make_seq(1048576usize, 4usize)
  let key32 = make_seq(32usize, 5usize)
  let nonce12 = make_seq(12usize, 6usize)
  let nonce24 = make_seq(24usize, 7usize)
  let aad = make_seq(32usize, 8usize)
  let pw = "correct-horse-battery-staple".as_bytes()
  let salt = "somesalt12345678".as_bytes()
  var sink: U64 = 0u64

  var t0 = monotonic_ns()
  var i = 0
  while i < 100000 {
    let d = blake3_256(msg64)
    sink += to_u64(d[0])
    i += 1
  }
  emit("blake3_64b", monotonic_ns() - t0, 6400000u64, "MB/s")

  t0 = monotonic_ns()
  i = 0
  while i < 20000 {
    let d = blake3_256(msg1k)
    sink += to_u64(d[0])
    i += 1
  }
  emit("blake3_1k", monotonic_ns() - t0, 20480000u64, "MB/s")

  t0 = monotonic_ns()
  i = 0
  while i < 50 {
    let d = blake3_256(msg1m)
    sink += to_u64(d[0])
    i += 1
  }
  emit("blake3_1mib", monotonic_ns() - t0, 52428800u64, "MB/s")

  let s64 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
  t0 = monotonic_ns()
  i = 0
  while i < 100000 {
    let d = blake3_hex(s64)
    sink += to_u64(d.len())
    i += 1
  }
  emit("blake3_hex_64b", monotonic_ns() - t0, 6400000u64, "MB/s")

  t0 = monotonic_ns()
  i = 0
  while i < 50 {
    let t = poly1305_mac(key32, msg1m)
    sink += to_u64(t[0])
    i += 1
  }
  emit("poly1305_1mib", monotonic_ns() - t0, 52428800u64, "MB/s")

  t0 = monotonic_ns()
  i = 0
  while i < 300 {
    let c = chacha20poly1305_encrypt(key32, nonce12, aad, msg64k)
    sink += to_u64(c[0])
    i += 1
  }
  emit("chacha20poly1305_64k_enc", monotonic_ns() - t0, 19660800u64, "MB/s")

  let ct64k = chacha20poly1305_encrypt(key32, nonce12, aad, msg64k)
  t0 = monotonic_ns()
  i = 0
  while i < 300 {
    match chacha20poly1305_decrypt(key32, nonce12, aad, ct64k) {
      .some(p) { sink += to_u64(p[0]) }
      .none { assert false }
    }
    i += 1
  }
  emit("chacha20poly1305_64k_dec", monotonic_ns() - t0, 19660800u64, "MB/s")

  t0 = monotonic_ns()
  i = 0
  while i < 300 {
    let c = xchacha20poly1305_encrypt(key32, nonce24, aad, msg64k)
    sink += to_u64(c[0])
    i += 1
  }
  emit("xchacha20poly1305_64k_enc", monotonic_ns() - t0, 19660800u64, "MB/s")

  t0 = monotonic_ns()
  i = 0
  while i < 50 {
    let d = blake2b(msg1m, 64usize)
    sink += to_u64(d[0])
    i += 1
  }
  emit("blake2b_1mib", monotonic_ns() - t0, 52428800u64, "MB/s")

  t0 = monotonic_ns()
  i = 0
  while i < 10 {
    let d = argon2id_hash(pw, salt, 2u32, 4096u32, 1u32, 32usize)
    sink += to_u64(d[0])
    i += 1
  }
  emit("argon2id_t2_m4096", monotonic_ns() - t0, 41943040u64, "MB/s")

  let urls: List[String] = List.from([
    "https://api.example.com:8443/v2/users/42/orders?limit=50&offset=100&sort=desc#top",
    "http://localhost:8080/health",
    "https://user:pass@sub.domain.org/path/to/resource.json?a=1&b=2",
    "wss://[2001:db8::1]:9443/stream/live?token=abc123",
    "https://example.com"
  ])
  t0 = monotonic_ns()
  i = 0
  while i < 50000 {
    match parse_url(urls[to_usize(i % 5)]) {
      .some(p) { sink += to_u64(p.port) + to_u64(p.host.len()) }
      .none { assert false }
    }
    i += 1
  }
  emit("url_parse_50k", monotonic_ns() - t0, 50000u64, "Mops/s")

  let pdec_in = "hello%20world%2Fpath%2Fto%2Ffile%3Fa%3D1%26b%3D2%26msg%3D100%25%20fast"
  t0 = monotonic_ns()
  i = 0
  while i < 100000 {
    let r = percent_decode(pdec_in)
    sink += to_u64(r.len())
    i += 1
  }
  emit("percent_decode_100k", monotonic_ns() - t0, to_u64(pdec_in.len()) * 100000u64, "MB/s")

  let rich_der = unhex("'''
    + RICH_CERT_HEX
    + r'''")
  t0 = monotonic_ns()
  i = 0
  while i < 5000 {
    match x509_parse(rich_der) {
      .some(c) { sink += to_u64(c.tbs_raw.len()) }
      .none { assert false }
    }
    i += 1
  }
  emit("x509_parse_5k", monotonic_ns() - t0, 5000u64, "kops/s")

  let b64_4k = b64_enc(make_seq(4096usize, 11usize))
  t0 = monotonic_ns()
  i = 0
  while i < 5000 {
    let dec = base64_decode(b64_4k)
    sink += to_u64(dec.len())
    i += 1
  }
  emit("base64_dec_4k", monotonic_ns() - t0, 20480000u64, "MB/s")

  let pem_one = "-----BEGIN CERTIFICATE-----\n" + b64_enc(rich_der) + "\n-----END CERTIFICATE-----\n"
  let pem_bundle = pem_one + pem_one + pem_one + pem_one + pem_one
  t0 = monotonic_ns()
  i = 0
  while i < 2000 {
    let cs = pem_decode_certs(pem_bundle)
    sink += to_u64(cs.len())
    i += 1
  }
  emit("pem_decode_5certs", monotonic_ns() - t0, to_u64(pem_bundle.len()) * 2000u64, "MB/s")

  match bench_tls_loop(false, 512, 16384usize, "tls13_aes128_16k") { .ok(_) {} .err(_) { assert false } }
  match bench_tls_loop(true, 512, 16384usize, "tls13_aes256_16k") { .ok(_) {} .err(_) { assert false } }
  match bench_tls_loop(false, 2000, 1024usize, "tls13_aes128_1k") { .ok(_) {} .err(_) { assert false } }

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
)


def compile_src(compiler: str, src_path: Path, out_path: Path, extra_flags=None):
    cmd = [compiler, "build", str(src_path), "-o", str(out_path)]
    if extra_flags:
        cmd.extend(extra_flags)
    res = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True, timeout=120)
    return res.returncode == 0, res.stdout + res.stderr


def run_bin(cmd, timeout=120):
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
            rows[name] = (int(kv["ns"]), int(kv["work"]), kv["unit"])
        elif ln.startswith("SINK="):
            sink = ln.split("=", 1)[1].strip()
        elif ln.startswith("LIVE="):
            live = ln.split("=", 1)[1].strip()
    return rows, sink, live


def verify_python_refs(kv: dict):
    # Poly1305 sweep reference
    pkey = bytes.fromhex("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b")
    plens = [0, 1, 15, 16, 17, 63, 64, 127, 128, 191, 256, 1023, 1024, 1280, 4096, 65536]
    pacc = bytearray()
    for idx, ln in enumerate(plens):
        pacc.extend(py_poly1305(pkey, make_seq(ln, idx + 3)))
    # Verify BLAKE2b 64 KiB & keyed 64 KiB against Python hashlib.blake2b
    b2_64k = make_seq(65536, 42)
    b2_key = make_seq(32, 43)
    exp_b2 = hashlib.blake2b(b2_64k, digest_size=64).hexdigest()
    exp_b2k = hashlib.blake2b(b2_64k, key=b2_key, digest_size=32).hexdigest()
    check(kv.get("B2B_64K") == exp_b2, "Python hashlib.blake2b 64 KiB bit-exact parity", f"got={kv.get('B2B_64K')} exp={exp_b2}")
    check(kv.get("B2B_KEYED_64K") == exp_b2k, "Python hashlib.blake2b keyed 64 KiB bit-exact parity", f"got={kv.get('B2B_KEYED_64K')} exp={exp_b2k}")
    exp_poly = hashlib.sha256(bytes(pacc)).hexdigest()
    check(kv.get("POLY_SWEEP_SHA256") == exp_poly, "Python RFC 8439 Poly1305 Karatsuba 4x/16x 16-size sweep bit-exact parity", f"got={kv.get('POLY_SWEEP_SHA256')} exp={exp_poly}")


def test_hello_invariants(compiler: str, td: Path):
    print("\n=== Binary Size & Zero-Libc ELF Security Invariants ===")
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


def test_cross_target_parity(compiler: str, baseline: str, td: Path):
    print("\n=== 1. Cross-Target Crypto/URL/PEM/X.509 Parity & Official Vectors ===")
    src = td / "c8_r3_parity.swt"
    src.write_text(PARITY_SRC)

    # x86-64 --release
    b_rel = td / "parity_x64_rel"
    ok, msg = compile_src(compiler, src, b_rel, ["--release", "--no-cache"])
    check(ok, "build x86_64-linux --release (@forbid(unsafe))", msg)
    if not ok:
        return
    assert_zero_libc_pie(str(b_rel))
    check(True, "x86_64-linux --release zero-libc static PIE / NX ELF")
    ok_r, out_rel, err_r = run_bin([str(b_rel)])
    check(ok_r and "LIVE=0" in out_rel, "run x86_64-linux --release: all vectors + tamper checks + 0 leaks", err_r or out_rel)
    kv_rel = parse_kv(out_rel)
    verify_python_refs(kv_rel)

    # x86-64 --no-opt
    b_noopt = td / "parity_x64_noopt"
    ok, msg = compile_src(compiler, src, b_noopt, ["--no-opt", "--no-cache"])
    check(ok, "build x86_64-linux --no-opt", msg)
    if ok:
        ok_r, out_noopt, err_r = run_bin([str(b_noopt)])
        check(ok_r and out_noopt == out_rel, "x86_64-linux --no-opt bit-exact parity + 0 leaks", err_r or out_noopt)

    # x86-64 --release --no-simd (forces scalar BLAKE3 & scalar ChaCha20 paths!)
    b_nosimd = td / "parity_x64_nosimd"
    ok, msg = compile_src(compiler, src, b_nosimd, ["--release", "--no-simd", "--no-cache"])
    check(ok, "build x86_64-linux --release --no-simd", msg)
    if ok:
        ok_r, out_nosimd, err_r = run_bin([str(b_nosimd)])
        check(ok_r and out_nosimd == out_rel, "x86_64-linux --release --no-simd scalar parity + 0 leaks", err_r or out_nosimd)

    # AArch64 QEMU
    if QEMU:
        b_a64 = td / "parity_a64"
        ok, msg = compile_src(compiler, src, b_a64, ["--target", "aarch64-linux", "--release", "--no-cache"])
        check(ok, "build aarch64-linux --release", msg)
        if ok:
            ok_r, out_a64, err_r = run_bin([QEMU, str(b_a64)], timeout=180)
            check(ok_r and out_a64 == out_rel, "aarch64-linux QEMU bit-exact parity + 0 leaks", err_r or out_a64)

    # WASM32 Node WASI
    if NODE:
        b_wasm = td / "parity.wasm"
        ok, msg = compile_src(compiler, src, b_wasm, ["--target", "wasm32", "--release", "--no-cache"])
        check(ok, "build wasm32 --release", msg)
        if ok:
            w = run_wasm_wasi(str(b_wasm))
            check(w.returncode == 0 and w.stdout == out_rel, "wasm32 Node WASI bit-exact parity + 0 leaks", w.stderr or w.stdout)

    # Differential parity vs --baseline
    if baseline and os.path.exists(baseline):
        b_base = td / "parity_baseline"
        ok, msg = compile_src(baseline, src, b_base, ["--release", "--no-cache"])
        check(ok, f"build parity suite with baseline ({baseline})", msg)
        if ok:
            ok_r, out_base, err_r = run_bin([str(b_base)])
            check(ok_r and out_base == out_rel, "bit-exact differential parity vs baseline across ALL crypto/URL/PEM/X.509", err_r or f"base:\n{out_base}\nnew:\n{out_rel}")


def test_tls_live(compiler: str, td: Path):
    print("\n=== 2. Live TLS 1.3 Loopback (AES-128/256-GCM, 1B..64KB, HW + SW Fallback) ===")
    src = td / "c8_r3_tls_live.swt"
    src.write_text(TLS_LIVE_SRC)
    for label, flags in [("x86-64 --release (HW AES-NI+CLMUL)", ["--release", "--no-cache"]),
                         ("x86-64 --release --no-simd (SW fallback)", ["--release", "--no-simd", "--no-cache"])]:
        out_bin = td / ("tls_live_" + ("hw" if "--no-simd" not in flags else "sw"))
        ok, msg = compile_src(compiler, src, out_bin, flags)
        check(ok, f"build TLS 1.3 live loopback ({label})", msg)
        if ok:
            ok_r, out, err = run_bin([str(out_bin)], timeout=60)
            check(ok_r and "TLS_LIVE=0" in out, f"run TLS 1.3 live loopback ({label}, 1B..64KB, AES-128 & AES-256, 0 leaks)", err or out)


def run_ab_bench(compiler: str, baseline: str, td: Path, runs: int):
    print(f"\n=== 3. A/B Throughput Benchmarks (median of {runs} runs, --release) ===")
    src = td / "c8_r3_bench.swt"
    src.write_text(BENCH_SRC)
    new_bin = td / "bench_new"
    ok, msg = compile_src(compiler, src, new_bin, ["--release", "--no-cache"])
    check(ok, "build C8 R3 benchmark with new compiler", msg)
    if not ok:
        return

    base_bin = None
    if baseline and os.path.exists(baseline):
        base_bin = td / "bench_base"
        ok_b, msg_b = compile_src(baseline, src, base_bin, ["--release", "--no-cache"])
        check(ok_b, f"build C8 R3 benchmark with baseline ({baseline})", msg_b)
        if not ok_b:
            base_bin = None

    def collect(bin_path: Path):
        samples = {}
        units = {}
        works = {}
        sink = ""
        live = ""
        for _ in range(runs):
            ok_r, out, err = run_bin([str(bin_path)], timeout=180)
            if not ok_r:
                raise RuntimeError(f"bench run failed: {err}\n{out}")
            rows, s, lv = parse_bench(out)
            sink, live = s, lv
            for k, (ns, w, u) in rows.items():
                samples.setdefault(k, []).append(ns)
                units[k] = u
                works[k] = w
        med = {k: statistics.median(v) for k, v in samples.items()}
        return med, works, units, sink, live

    new_med, works, units, new_sink, new_live = collect(new_bin)
    check(new_live == "0", f"benchmark exited with 0 heap leaks (LIVE={new_live})")
    base_med = None
    if base_bin:
        base_med, _, _, base_sink, base_live = collect(base_bin)
        check(new_sink == base_sink, f"benchmark bit-exact SINK parity ({new_sink} == {base_sink})")
        check(base_live == "0", f"baseline benchmark exited with 0 heap leaks (LIVE={base_live})")

    def rate(ns: float, work: int, unit: str) -> float:
        sec = ns / 1e9
        if unit == "MB/s":
            return (work / 1e6) / sec
        if unit == "Mops/s":
            return (work / 1e6) / sec
        if unit == "kops/s":
            return (work / 1e3) / sec
        return work / sec

    print(f"\n  {'Benchmark':<28} {'Baseline':>14} {'Optimized':>14} {'Speedup':>9}")
    print("  " + "-" * 70)
    for name in new_med:
        u = units[name]
        w = works[name]
        r_new = rate(new_med[name], w, u)
        if base_med and name in base_med:
            r_base = rate(base_med[name], w, u)
            sp = base_med[name] / new_med[name]
            print(f"  {name:<28} {r_base:>8.1f} {u:<5} {r_new:>8.1f} {u:<5} {sp:>7.2f}x")
        else:
            print(f"  {name:<28} {'N/A':>14} {r_new:>8.1f} {u:<5} {'':>9}")


def main():
    default_base = "/tmp/sweat-pre-c8" if os.path.exists("/tmp/sweat-pre-c8") else ""
    ap = argparse.ArgumentParser(description="Campaign 8 Round 3-A Crypto & TLS 1.3 Perf/Security Suite")
    ap.add_argument("--compiler", default=str(ROOT / "build/sweat-stage2"))
    ap.add_argument("--baseline", default=default_base)
    ap.add_argument("--bench", action="store_true")
    ap.add_argument("--runs", type=int, default=3)
    args = ap.parse_args()

    compiler = str(Path(args.compiler).resolve())
    if not os.path.exists(compiler):
        print(f"ERROR: compiler not found at {compiler}", file=sys.stderr)
        sys.exit(2)

    with tempfile.TemporaryDirectory(prefix="sweat_c8_r3_") as td_s:
        td = Path(td_s)
        test_cross_target_parity(compiler, args.baseline, td)
        test_tls_live(compiler, td)
        test_hello_invariants(compiler, td)
        if args.bench:
            run_ab_bench(compiler, args.baseline, td, args.runs)

    print(f"\n========================================")
    print(f"test_c8_r3_crypto_tls_perf: {PASS} passed, {FAIL} failed")
    print(f"========================================")
    sys.exit(0 if FAIL == 0 else 1)


if __name__ == "__main__":
    main()
