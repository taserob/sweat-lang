#!/usr/bin/env python3
"""FIPS 204 ML-DSA-65 (and ML-DSA-87 regression) tests for std.pqc.

Sections:
  1. Fixed known-answer digests from a public disposable deterministic
     vector (seed 00..1f, synthetic -- not a real key). Runs anywhere, no
     OpenSSL required. The digests were produced by an implementation
     byte-validated against stock OpenSSL ML-DSA-65/87 (keygen incl. full
     secret key, deterministic signing) and cross-checked with an
     independent Python prototype for the 65 public key.
  2. Strict validation: exact lengths, ||z||_inf bound incl. the exact
     gamma1-beta boundary, canonical hint encoding, malformed secret-key
     eta coefficients failing closed (both parameter sets).
  3. OpenSSL cross-verification (skipped when OpenSSL lacks ML-DSA):
     Sweat keygen/deterministic signing byte-equal to OpenSSL, Sweat
     verifies OpenSSL hedged/context signatures, and OpenSSL verifies a
     fresh Sweat hedged signature.
  4. AArch64 build of the KAT app executed under qemu-aarch64-static
     (skipped when QEMU is unavailable); digests must match x86-64.

Usage: python3 tests/test_mldsa65.py [--compiler build/sweat-stage2]
"""

import argparse
import hashlib
import os
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from elf_checks import assert_zero_libc_pie  # noqa: E402

PASS = 0
FAIL = 0
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
QEMU = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")


def check(cond, name, detail=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  [PASS] {name}")
    else:
        FAIL += 1
        print(f"  [FAIL] {name}")
        if detail:
            print(f"         {str(detail)[:3000]}")


def run_cmd(cmd, timeout=180, **kwargs):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, **kwargs)


def build_app(sweat_bin, td, name, source, extra=()):
    src_path = os.path.join(td, f"{name}.swt")
    bin_path = os.path.join(td, f"{name}.bin")
    with open(src_path, "w") as f:
        f.write(source)
    b = run_cmd([sweat_bin, "build", src_path, "-o", bin_path, "--human", *extra])
    if b.returncode != 0:
        return None, None, src_path, f"build failed: {b.stdout}\n{b.stderr}"
    return src_path, bin_path, src_path, ""


# ----------------------------------------------------------------------
# Fixed disposable deterministic vector.
# seed = 00 01 02 ... 1f, msg = "ML-DSA fixed KAT disposable vector",
# ctx = "gap05-kat", ctx-signature rnd = 32 zero bytes.
# ----------------------------------------------------------------------
KAT_SEED_HEX = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
KAT_DIGESTS = {
    # OpenSSL 4.1.1 pkeyutl -sign -rawin -pkeyopt deterministic:1, same
    # seed, empty message. Some pkeyutl versions reject zero-byte files
    # before calling the provider. Exercise these vectors on every host.
    "EMPTY65": "77b1e979eb90529a25a10996259c26d6dc2ea900f8751f20395a523b1347c51a",
    "EMPTY87": "8f5ae0a451cd6875159d4d39667b53e9e1a162ce69d3078aad356dc704ccdbf8",
    "PK65": "d666806e11cee19a7c989f7445f90dd419cf4d2d51db8c0fdb4c0f0a542238c9",
    "SK65": "9f1e24f47795fe50040384e3d6183988047170fa2d866406b70fe0a3f8216063",
    "SIG65DET": "c81fb69224e0100ae864d97272c96648a4f412441144ab14c5097ae22e37b821",
    "SIG65CTX": "9b89bc3b3ca3d5bc14e9cad9be1bcb6d88e8af99028ee4c81c84a4fe465afbd1",
    "PK87": "91dc389cfaa01470b7f66eee45a4ae9026d154817c754dfe22298b3fa241ffcd",
    "SK87": "764d3e223ed90c07bc91a0ab6ecd170e5c66ffe39f7039298596039a36005435",
    "SIG87DET": "e7314dc2240dbbfdae4324e60ca956666af5c62a2ea1f0e09f9884df74c6a1e2",
    "SIG87CTX": "9a4727aa8ee0ba5dde25003c1c64c6e97812cfbda28ef32c15447b8f2f91b9ba",
}

KAT_SRC = f'''
module test_mldsa65_kat
use std.io (println)
use std.rt (heap_live_count)
use std.pqc (
  bytes_from_hex, constant_time_eq, sha256_bytes,
  mldsa65_keygen_derand, mldsa65_sign_det, mldsa65_sign_internal,
  mldsa65_verify, mldsa65_verify_ctx,
  mldsa87_keygen_derand, mldsa87_sign_det, mldsa87_sign_internal,
  mldsa87_verify, mldsa87_verify_ctx
)

fn zero32() -> Bytes {{
  var b: Bytes = Bytes.empty()
  var i: USize = 0usize
  while i < 32usize {{ (inout b).push(0u8); i += 1usize }}
  b
}}

fn run_tests() -> Unit {{
  let seed = bytes_from_hex("{KAT_SEED_HEX}")
  let msg = "ML-DSA fixed KAT disposable vector".as_bytes()
  let ctx = "gap05-kat".as_bytes()
  let kp65 = mldsa65_keygen_derand(seed)
  let empty: Bytes = Bytes.empty()
  let empty65 = mldsa65_sign_det(kp65.sk, empty)
  assert constant_time_eq(sha256_bytes(empty65), bytes_from_hex("{KAT_DIGESTS['EMPTY65']}"))
  assert mldsa65_verify(kp65.pk, empty, empty65)
  assert kp65.pk.len() == 1952usize && kp65.sk.len() == 4032usize
  assert constant_time_eq(sha256_bytes(kp65.pk), bytes_from_hex("{KAT_DIGESTS['PK65']}"))
  assert constant_time_eq(sha256_bytes(kp65.sk), bytes_from_hex("{KAT_DIGESTS['SK65']}"))
  let sig65 = mldsa65_sign_det(kp65.sk, msg)
  assert sig65.len() == 3309usize
  assert constant_time_eq(sha256_bytes(sig65), bytes_from_hex("{KAT_DIGESTS['SIG65DET']}"))
  let sig65ctx = mldsa65_sign_internal(kp65.sk, msg, ctx, zero32())
  assert constant_time_eq(sha256_bytes(sig65ctx), bytes_from_hex("{KAT_DIGESTS['SIG65CTX']}"))
  assert mldsa65_verify(kp65.pk, msg, sig65)
  assert mldsa65_verify_ctx(kp65.pk, msg, ctx, sig65ctx)
  assert !mldsa65_verify(kp65.pk, msg, sig65ctx)
  let kp87 = mldsa87_keygen_derand(seed)
  let empty87 = mldsa87_sign_det(kp87.sk, empty)
  assert constant_time_eq(sha256_bytes(empty87), bytes_from_hex("{KAT_DIGESTS['EMPTY87']}"))
  assert mldsa87_verify(kp87.pk, empty, empty87)
  assert kp87.pk.len() == 2592usize && kp87.sk.len() == 4896usize
  assert constant_time_eq(sha256_bytes(kp87.pk), bytes_from_hex("{KAT_DIGESTS['PK87']}"))
  assert constant_time_eq(sha256_bytes(kp87.sk), bytes_from_hex("{KAT_DIGESTS['SK87']}"))
  let sig87 = mldsa87_sign_det(kp87.sk, msg)
  assert sig87.len() == 4627usize
  assert constant_time_eq(sha256_bytes(sig87), bytes_from_hex("{KAT_DIGESTS['SIG87DET']}"))
  let sig87ctx = mldsa87_sign_internal(kp87.sk, msg, ctx, zero32())
  assert constant_time_eq(sha256_bytes(sig87ctx), bytes_from_hex("{KAT_DIGESTS['SIG87CTX']}"))
  assert mldsa87_verify(kp87.pk, msg, sig87)
  assert mldsa87_verify_ctx(kp87.pk, msg, ctx, sig87ctx)
}}

/// ML-DSA-65/87 fixed known-answer test entry point.
pub fn main() io -> Unit {{
  run_tests()
  assert heap_live_count() == 0u64
  println("MLDSA65_KAT_OK")
}}
'''


def test_kat(sweat_bin, td):
    print("\n=== 1. Fixed KAT digests (no OpenSSL required) ===")
    src_path, bin_path, _, err = build_app(sweat_bin, td, "kat65", KAT_SRC)
    check(src_path is not None, "build KAT app", err)
    if src_path is None:
        return
    ok_pie, pie_err = assert_zero_libc_pie(bin_path)
    check(ok_pie, "KAT binary is zero-libc static PIE (no PT_INTERP)", pie_err)
    c = run_cmd([sweat_bin, "check", src_path, "--json"])
    check(c.returncode == 0, "compiler check on KAT app", c.stdout + c.stderr)
    lint = run_cmd([sweat_bin, "lint", src_path, "--strict-security"])
    check(lint.returncode == 0, "lint --strict-security on KAT app", lint.stdout + lint.stderr)
    r = run_cmd([bin_path])
    check(r.returncode == 0 and "MLDSA65_KAT_OK" in r.stdout,
          "ML-DSA-65/87 fixed vector digests match (pk/sk/det-sig/ctx-sig SHA-256)",
          r.stdout + r.stderr)
    return src_path


STRICT_SRC = r'''
module main
use std.io (println)
use std.rt (heap_live_count, to_u8, to_u64, to_usize)
use std.pqc (
  mldsa65_keygen_derand, mldsa65_sign_det, mldsa65_sign_internal,
  mldsa65_verify, mldsa65_verify_ctx,
  mldsa87_keygen_derand, mldsa87_sign_det, mldsa87_verify
)

fn make_32(seed: U8) -> Bytes {
  var b: Bytes = Bytes.empty()
  var i: USize = 0usize
  while i < 32usize { (inout b).push(to_u8((to_usize(seed) + i * 13usize) & 255usize)); i += 1usize }
  b
}
fn slice_b(ref src: Bytes, start: USize, n: USize) -> Bytes {
  var out: Bytes = Bytes.empty()
  var i: USize = 0usize
  while i < n && start + i < src.len() { (inout out).push(src[start + i]); i += 1usize }
  out
}
fn run_tests() -> Int {
  let seed = make_32(77u8)
  let kp = mldsa65_keygen_derand(seed)
  let kp87 = mldsa87_keygen_derand(seed)
  if kp.pk.len() != 1952usize || kp.sk.len() != 4032usize { return 1 }
  if kp87.pk.len() != 2592usize || kp87.sk.len() != 4896usize { return 30 }
  let badkp = mldsa65_keygen_derand(slice_b(seed, 0usize, 31usize))
  if badkp.pk.len() != 0usize || badkp.sk.len() != 0usize { return 31 }
  let msg = "fips-204-ml-dsa-65-strict".as_bytes()
  let sig = mldsa65_sign_det(kp.sk, msg)
  if sig.len() != 3309usize { return 2 }
  if !mldsa65_verify(kp.pk, msg, sig) { return 3 }
  if mldsa65_sign_det(slice_b(kp.sk, 0usize, 4031usize), msg).len() != 0usize { return 32 }
  /* exact lengths */
  if mldsa65_verify(slice_b(kp.pk, 0usize, 1951usize), msg, sig) { return 4 }
  var pk_long = kp.pk; (inout pk_long).push(0u8)
  if mldsa65_verify(pk_long, msg, sig) { return 5 }
  if mldsa65_verify(kp.pk, msg, slice_b(sig, 0usize, 3308usize)) { return 6 }
  var sig_long = sig; (inout sig_long).push(0u8)
  if mldsa65_verify(kp.pk, msg, sig_long) { return 7 }
  var ctx256: Bytes = Bytes.empty()
  var ci: USize = 0usize
  while ci < 256usize { (inout ctx256).push(1u8); ci += 1usize }
  if mldsa65_verify_ctx(kp.pk, msg, ctx256, sig) { return 8 }
  /* ||z||_inf >= gamma1-beta = 524092 at z[0] (offset 48) */
  var sig_z_max = sig
  sig_z_max[48] = 0u8; sig_z_max[49] = 0u8; sig_z_max[50] = sig_z_max[50] & 0xf0u8
  if mldsa65_verify(kp.pk, msg, sig_z_max) { return 9 }
  var sig_z_bound = sig
  sig_z_bound[48] = 196u8; sig_z_bound[49] = 0u8; sig_z_bound[50] = sig_z_bound[50] & 0xf0u8
  if mldsa65_verify(kp.pk, msg, sig_z_bound) { return 10 }
  var sig_z_last = sig
  sig_z_last[48usize + 4usize * 640usize] = 0u8
  sig_z_last[48usize + 4usize * 640usize + 1usize] = 0u8
  sig_z_last[48usize + 4usize * 640usize + 2usize] = sig_z_last[48usize + 4usize * 640usize + 2usize] & 0xf0u8
  if mldsa65_verify(kp.pk, msg, sig_z_last) { return 11 }
  /* hints: hint_off=3248, omega=55, k=6 */
  var sig_h_omega = sig
  sig_h_omega[3248usize + 55usize + 5usize] = 56u8
  if mldsa65_verify(kp.pk, msg, sig_h_omega) { return 12 }
  var sig_h_nonmono = sig
  sig_h_nonmono[3248usize] = 1u8; sig_h_nonmono[3248usize + 1usize] = 2u8; sig_h_nonmono[3248usize + 2usize] = 3u8
  sig_h_nonmono[3248usize + 55usize] = 3u8; sig_h_nonmono[3248usize + 55usize + 1usize] = 2u8
  if mldsa65_verify(kp.pk, msg, sig_h_nonmono) { return 13 }
  var sig_h_dup = sig
  var hi: USize = 0usize
  while hi < 61usize { sig_h_dup[3248usize + hi] = 0u8; hi += 1usize }
  sig_h_dup[3248usize] = 5u8; sig_h_dup[3248usize + 1usize] = 5u8
  var ri: USize = 0usize
  while ri < 6usize { sig_h_dup[3248usize + 55usize + ri] = 2u8; ri += 1usize }
  if mldsa65_verify(kp.pk, msg, sig_h_dup) { return 14 }
  var sig_h_rev = sig_h_dup
  sig_h_rev[3248usize] = 10u8; sig_h_rev[3248usize + 1usize] = 5u8
  if mldsa65_verify(kp.pk, msg, sig_h_rev) { return 15 }
  var sig_h_pad = sig
  let total_h = to_usize(sig[3248usize + 55usize + 5usize])
  if total_h < 55usize {
    sig_h_pad[3248usize + 54usize] = 1u8
    if mldsa65_verify(kp.pk, msg, sig_h_pad) { return 16 }
  } else {
    hi = 0usize
    while hi < 61usize { sig_h_pad[3248usize + hi] = 0u8; hi += 1usize }
    sig_h_pad[3248usize + 54usize] = 1u8
    if mldsa65_verify(kp.pk, msg, sig_h_pad) { return 17 }
  }
  var sig_ct0 = sig; sig_ct0[0] = sig_ct0[0] ^ 1u8
  if mldsa65_verify(kp.pk, msg, sig_ct0) { return 18 }
  var sig_ct47 = sig; sig_ct47[47] = sig_ct47[47] ^ 1u8
  if mldsa65_verify(kp.pk, msg, sig_ct47) { return 19 }
  /* malformed secret keys: encoded eta coefficients outside [-eta, eta]
     must fail closed (empty signature), boundary values must still sign */
  var bad65 = kp.sk; bad65[128] = 255u8
  if mldsa65_sign_det(bad65, msg).len() != 0usize { return 20 }
  if bad65[128] != 255u8 { return 21 }
  var bad65s2 = kp.sk; bad65s2[768] = 9u8
  if mldsa65_sign_det(bad65s2, msg).len() != 0usize { return 22 }
  var edge65 = kp.sk
  var ei: USize = 0usize
  while ei < 640usize { edge65[128usize + ei] = 136u8; ei += 1usize }
  if mldsa65_sign_det(edge65, msg).len() != 3309usize { return 23 }
  var bad87 = kp87.sk; bad87[128] = 255u8
  if mldsa87_sign_det(bad87, msg).len() != 0usize { return 24 }
  var bad87s2 = kp87.sk; bad87s2[800] = 255u8
  if mldsa87_sign_det(bad87s2, msg).len() != 0usize { return 25 }
  var edge87 = kp87.sk
  ei = 0usize
  while ei < 672usize { edge87[128usize + ei] = 0u8; ei += 1usize }
  if mldsa87_sign_det(edge87, msg).len() != 4627usize { return 26 }
  /* 87 still verifies its own signatures */
  let sig87 = mldsa87_sign_det(kp87.sk, msg)
  if sig87.len() != 4627usize || !mldsa87_verify(kp87.pk, msg, sig87) { return 27 }
  0
}

/// ML-DSA-65 strict validation test entry point.
pub fn main() io -> Unit {
  let rc = run_tests()
  let live = heap_live_count()
  println("RC=" + String.from_int(rc) + " LIVE=" + String.from_u64(to_u64(live)))
}
'''


def openssl_supported():
    if shutil.which("openssl") is None:
        return False
    r = run_cmd(["openssl", "list", "-public-key-algorithms"], timeout=30)
    return r.returncode == 0 and "ML-DSA-65" in r.stdout and "ML-DSA-87" in r.stdout


def parse_openssl_block(text, name):
    hexs = ""
    on = False
    for line in text.splitlines():
        if line.strip() == name + ":":
            on = True
            continue
        if on:
            if line.startswith("    "):
                hexs += line.strip().replace(":", "")
            else:
                break
    return bytes.fromhex(hexs)


def openssl_fixtures(td, alg, tag, pklen, sklen, siglen):
    d = os.path.join(td, tag)
    os.makedirs(d, exist_ok=True)
    priv = os.path.join(d, "priv.pem")
    pubder = os.path.join(d, "pub.der")
    msg = b"FIPS 204 ML-DSA cross verification message from disposable fixture!"
    long_msg = b"ML-DSA multi-block SHAKE256 message! " * 12
    files = {}
    for name, data in [("msg", msg), ("one", b"x"), ("long", long_msg)]:
        p = os.path.join(d, f"{name}.bin")
        open(p, "wb").write(data)
        files[name] = p
    for cmd in (["openssl", "genpkey", "-algorithm", alg, "-out", priv],
                ["openssl", "pkey", "-in", priv, "-pubout", "-outform", "DER", "-out", pubder]):
        r = run_cmd(cmd)
        assert r.returncode == 0, r.stderr
    der = open(pubder, "rb").read()
    pk, prefix = der[-pklen:], der[:-pklen]
    txt = run_cmd(["openssl", "pkey", "-in", priv, "-text", "-noout"]).stdout
    seed = parse_openssl_block(txt, "seed")
    sk = parse_openssl_block(txt, "priv")
    assert len(pk) == pklen and len(sk) == sklen and len(seed) == 32
    sigs = {}
    specs = {
        "hedged": ["pkeyutl", "-sign", "-inkey", priv, "-rawin", "-in", files["msg"]],
        "det": ["pkeyutl", "-sign", "-inkey", priv, "-rawin", "-pkeyopt", "deterministic:1", "-in", files["msg"]],
        "one": ["pkeyutl", "-sign", "-inkey", priv, "-rawin", "-in", files["one"]],
        "long": ["pkeyutl", "-sign", "-inkey", priv, "-rawin", "-in", files["long"]],
        "ctx": ["pkeyutl", "-sign", "-inkey", priv, "-rawin", "-pkeyopt", "context-string:sweat-gap05", "-in", files["msg"]],
    }
    for name, cmd in specs.items():
        out = os.path.join(d, f"{name}.sig")
        r = run_cmd(["openssl", *cmd, "-out", out])
        assert r.returncode == 0, r.stderr
        sigs[name] = open(out, "rb").read()
        assert len(sigs[name]) == siglen
    return {"msg": msg, "long": long_msg, "msg_f": files["msg"], "pk": pk, "prefix": prefix,
            "seed": seed, "sk": sk, "sigs": sigs}


def test_openssl(sweat_bin, td):
    print("\n=== 3. OpenSSL bidirectional cross-verification (ML-DSA-65 + 87 regression) ===")
    if not openssl_supported():
        print("  [SKIP] OpenSSL without ML-DSA-65/87 support; fixed KAT above still ran")
        return
    f65 = openssl_fixtures(td, "ML-DSA-65", "m65", 1952, 4032, 3309)
    f87 = openssl_fixtures(td, "ML-DSA-87", "m87", 2592, 4896, 4627)
    hx = lambda b: b.hex()  # noqa: E731
    src = f'''
module test_mldsa65_xcheck
use std.io (println)
use std.rt (heap_live_count)
use std.pqc (
  bytes_from_hex, bytes_to_hex, constant_time_eq,
  mldsa65_keygen_derand, mldsa65_keygen, mldsa65_sign_det, mldsa65_sign,
  mldsa65_verify, mldsa65_verify_ctx,
  mldsa87_keygen_derand, mldsa87_sign_det, mldsa87_verify, mldsa87_verify_ctx
)
fn run_tests() io fails IoError -> Unit {{
  let msg = "{f65['msg'].decode()}".as_bytes()
  let lmsg = "{f65['long'].decode()}".as_bytes()
  let ctx = "sweat-gap05".as_bytes()
  let kp65 = mldsa65_keygen_derand(bytes_from_hex("{hx(f65['seed'])}"))
  assert kp65.pk.len() == 1952usize && kp65.sk.len() == 4032usize
  assert constant_time_eq(kp65.pk, bytes_from_hex("{hx(f65['pk'])}"))
  assert constant_time_eq(kp65.sk, bytes_from_hex("{hx(f65['sk'])}"))
  assert constant_time_eq(mldsa65_sign_det(kp65.sk, msg), bytes_from_hex("{hx(f65['sigs']['det'])}"))
  assert mldsa65_verify(kp65.pk, msg, bytes_from_hex("{hx(f65['sigs']['hedged'])}"))
  assert mldsa65_verify(kp65.pk, "x".as_bytes(), bytes_from_hex("{hx(f65['sigs']['one'])}"))
  assert mldsa65_verify(kp65.pk, lmsg, bytes_from_hex("{hx(f65['sigs']['long'])}"))
  assert mldsa65_verify_ctx(kp65.pk, msg, ctx, bytes_from_hex("{hx(f65['sigs']['ctx'])}"))
  assert !mldsa65_verify(kp65.pk, msg, bytes_from_hex("{hx(f65['sigs']['ctx'])}"))
  let kp2 = mldsa65_keygen()?
  let sig2 = mldsa65_sign(kp2.sk, msg)?
  assert sig2.len() == 3309usize && mldsa65_verify(kp2.pk, msg, sig2)
  println("PK65:" + bytes_to_hex(kp2.pk))
  println("SIG65:" + bytes_to_hex(sig2))
  let kp87 = mldsa87_keygen_derand(bytes_from_hex("{hx(f87['seed'])}"))
  assert kp87.pk.len() == 2592usize && kp87.sk.len() == 4896usize
  assert constant_time_eq(kp87.pk, bytes_from_hex("{hx(f87['pk'])}"))
  assert constant_time_eq(kp87.sk, bytes_from_hex("{hx(f87['sk'])}"))
  assert constant_time_eq(mldsa87_sign_det(kp87.sk, msg), bytes_from_hex("{hx(f87['sigs']['det'])}"))
  assert mldsa87_verify(kp87.pk, msg, bytes_from_hex("{hx(f87['sigs']['hedged'])}"))
  assert mldsa87_verify_ctx(kp87.pk, msg, ctx, bytes_from_hex("{hx(f87['sigs']['ctx'])}"))
  assert !mldsa87_verify(kp87.pk, msg, bytes_from_hex("{hx(f65['sigs']['ctx'])}"))
}}

/// OpenSSL cross-verification entry point.
pub fn main() io -> Unit {{
  let r = run_tests()
  assert r.is_ok()
  assert heap_live_count() == 0u64
  println("MLDSA65_XCHECK_OK")
}}
'''
    src_path, bin_path, _, err = build_app(sweat_bin, td, "xcheck65", src)
    check(src_path is not None, "build OpenSSL cross-check app", err)
    if src_path is None:
        return
    r = run_cmd([bin_path])
    check(r.returncode == 0 and "MLDSA65_XCHECK_OK" in r.stdout,
          "Sweat ML-DSA-65/87 keygen+det-sign byte-equal OpenSSL; hedged/ctx verify", r.stdout + r.stderr)
    vals = dict(line.split(":", 1) for line in r.stdout.splitlines()
                if ":" in line and line.split(":", 1)[0] in ("PK65", "SIG65"))
    if "PK65" not in vals or "SIG65" not in vals:
        check(False, "fresh Sweat signature printed for OpenSSL verify", r.stdout)
        return
    spki_f = os.path.join(td, "sweat65.der")
    sig_f = os.path.join(td, "sweat65.sig")
    open(spki_f, "wb").write(f65["prefix"] + bytes.fromhex(vals["PK65"]))
    open(sig_f, "wb").write(bytes.fromhex(vals["SIG65"]))
    v = run_cmd(["openssl", "pkeyutl", "-verify", "-pubin", "-keyform", "DER",
                 "-inkey", spki_f, "-rawin", "-in", f65["msg_f"], "-sigfile", sig_f])
    check(v.returncode == 0, "OpenSSL verifies fresh Sweat ML-DSA-65 hedged signature", v.stdout + v.stderr)


def test_strict(sweat_bin, td):
    print("\n=== 2. Strict validation (65) + malformed-eta fail-closed (65/87) ===")
    src_path, bin_path, _, err = build_app(sweat_bin, td, "strict65", STRICT_SRC)
    check(src_path is not None, "build strict app", err)
    if src_path is None:
        return
    audit = run_cmd([sweat_bin, "safety-audit", src_path, "--strict"])
    check(audit.returncode == 0, "safety-audit --strict on strict app", audit.stdout + audit.stderr)
    r = run_cmd([bin_path])
    check(r.returncode == 0 and "RC=0 LIVE=0" in r.stdout,
          "rejects bad lengths, ||z||>=gamma1-beta (incl. boundary), bad hints/padding, "
          "tampered c_tilde, malformed eta keys (65+87); accepts boundary eta keys",
          r.stdout + r.stderr)


def test_aarch64(sweat_bin, td):
    print("\n=== 4. AArch64/QEMU ===")
    if not QEMU:
        print("  [SKIP] qemu-aarch64-static not found")
        return
    src_path = os.path.join(td, "kat64.swt")
    bin_path = os.path.join(td, "kat64.bin")
    with open(src_path, "w") as f:
        f.write(KAT_SRC)
    b = run_cmd([sweat_bin, "build", src_path, "--target", "aarch64-linux",
                 "-o", bin_path, "--human"])
    check(b.returncode == 0, "build KAT app for aarch64-linux", b.stdout + b.stderr)
    if b.returncode != 0:
        return
    r = run_cmd([QEMU, bin_path])
    check(r.returncode == 0 and "MLDSA65_KAT_OK" in r.stdout,
          "AArch64/QEMU KAT digests match x86-64", r.stdout + r.stderr)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", default=os.path.join(ROOT, "build", "sweat-stage2"))
    args = ap.parse_args()
    sweat_bin = os.path.abspath(args.compiler)
    if not os.path.exists(sweat_bin):
        print(f"ERROR: compiler not found: {sweat_bin}", file=sys.stderr)
        return 1
    with tempfile.TemporaryDirectory() as td:
        test_kat(sweat_bin, td)
        test_strict(sweat_bin, td)
        test_openssl(sweat_bin, td)
        test_aarch64(sweat_bin, td)
    print(f"\n{PASS} passed, {FAIL} failed")
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
