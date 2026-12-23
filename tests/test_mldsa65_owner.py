#!/usr/bin/env python3
"""ML-DSA-65 signing-key owner (MlDsa65SigningKey) tests for std.pqc.

The owner is a move-only holder with a private secret-key field, built
only by mldsa65_signing_keygen[_derand] on top of the unchanged
mldsa65_keygen[_derand] / mldsa65_sign[_det|_internal] operations. The
copyable MlDsaKeyPair and its public behavior are unchanged (covered by
tests/test_mldsa65.py).

Sections:
  1. Native: deterministic owner matches the standalone pair and the
     fixed KAT digests; det/internal/hedged signing verifies through
     public_key(); returned public-key copies detach on mutation/wipe;
     clear() is idempotent and afterwards signing is refused
     (empty det/internal signatures, IoError from hedged sign) and
     public_key() is empty; random keygen owner verifies; wrong-length
     seed yields a cleared owner; owners survive by-value pass-through
     moves; heap_live_count() == 0 once every owner has dropped.
  2. Negative probes: a second by-value use is E1044 (move-only), and
     accessing .sk/.pk or constructing the struct literal from user
     code is E0401 (private fields).
  3. AArch64 build of the same app executed under qemu-aarch64-static
     (skipped when QEMU is unavailable).

Usage: python3 tests/test_mldsa65_owner.py [--compiler build/sweat-stage2]
"""

import argparse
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

# Same disposable deterministic vector as tests/test_mldsa65.py:
# seed 00..1f, msg "ML-DSA fixed KAT disposable vector", ctx "gap05-kat".
KAT_SEED_HEX = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
KAT_PK65 = "d666806e11cee19a7c989f7445f90dd419cf4d2d51db8c0fdb4c0f0a542238c9"
KAT_SIG65DET = "c81fb69224e0100ae864d97272c96648a4f412441144ab14c5097ae22e37b821"

OWNER_SRC = r'''
module test_mldsa65_owner
use std.io (println)
use std.rt (heap_live_count)
use std.pqc (
  bytes_from_hex, constant_time_eq, sha256_bytes, secure_zero,
  MlDsa65SigningKey, mldsa65_signing_keygen, mldsa65_signing_keygen_derand,
  mldsa65_keygen_derand, mldsa65_sign_det, mldsa65_verify, mldsa65_verify_ctx
)

fn zero32() -> Bytes {
  var b: Bytes = Bytes.empty()
  var i: USize = 0usize
  while i < 32usize { (inout b).push(0u8); i += 1usize }
  b
}

fn pass_owner(o: MlDsa65SigningKey) -> MlDsa65SigningKey { o }

fn run_tests() io fails IoError -> Unit {
  let seed = bytes_from_hex("__SEED__")
  let msg = "ML-DSA fixed KAT disposable vector".as_bytes()
  let ctx = "gap05-kat".as_bytes()
  var owner = mldsa65_signing_keygen_derand(seed)
  let pair = mldsa65_keygen_derand(seed)
  assert !owner.is_cleared()
  assert owner.public_key().len() == 1952usize
  assert constant_time_eq(owner.public_key(), pair.pk)
  assert constant_time_eq(sha256_bytes(owner.public_key()), bytes_from_hex("__PK65__"))
  let sig = owner.sign_det(msg)
  assert sig.len() == 3309usize
  assert constant_time_eq(sig, mldsa65_sign_det(pair.sk, msg))
  assert constant_time_eq(sha256_bytes(sig), bytes_from_hex("__SIG65DET__"))
  assert mldsa65_verify(owner.public_key(), msg, sig)
  let sigctx = owner.sign_internal(msg, ctx, zero32())
  assert mldsa65_verify_ctx(owner.public_key(), msg, ctx, sigctx)
  assert !mldsa65_verify(owner.public_key(), msg, sigctx)
  let sigh = owner.sign(msg)?
  assert sigh.len() == 3309usize && mldsa65_verify(owner.public_key(), msg, sigh)
  /* Returned public-key copies are safe: mutating or wiping one
     detaches it and never affects the owner's key. */
  var pk_copy = owner.public_key()
  let pk_before = owner.public_key()
  pk_copy[0] = pk_copy[0] ^ 255u8
  assert constant_time_eq(owner.public_key(), pk_before)
  secure_zero(inout pk_copy)
  assert constant_time_eq(owner.public_key(), pk_before)
  /* Explicit clear: signing refused, public key withheld, idempotent. */
  owner.clear()
  assert owner.is_cleared()
  assert owner.public_key().len() == 0usize
  assert owner.sign_det(msg).len() == 0usize
  assert owner.sign_internal(msg, ctx, zero32()).len() == 0usize
  match owner.sign(msg) {
    .err(e) { assert e.code == 22 }
    .ok(_) { panic("cleared owner hedged-signed") }
  }
  owner.clear()
  assert owner.is_cleared()
  /* Random keygen owner signs and verifies through its public key. */
  var rnd_owner = mldsa65_signing_keygen()?
  assert rnd_owner.public_key().len() == 1952usize
  let rsig = rnd_owner.sign_det(msg)
  assert rsig.len() == 3309usize && mldsa65_verify(rnd_owner.public_key(), msg, rsig)
  /* Wrong-length seed fails closed to a cleared owner. */
  let bad = mldsa65_signing_keygen_derand(Bytes.empty())
  assert bad.is_cleared()
  assert bad.sign_det(msg).len() == 0usize
  /* By-value pass-through moves keep the key usable exactly once. */
  let moved = pass_owner(pass_owner(mldsa65_signing_keygen_derand(seed)))
  assert constant_time_eq(moved.sign_det(msg), sig)
}

fn make_and_drop() io fails IoError -> Bool {
  let msg = "ML-DSA fixed KAT disposable vector".as_bytes()
  let scoped = mldsa65_signing_keygen()?
  mldsa65_verify(scoped.public_key(), msg, scoped.sign_det(msg))
}

/// ML-DSA-65 signing-key owner entry point.
pub fn main() io -> Unit {
  let r = run_tests()
  assert r.is_ok()
  match make_and_drop() {
    .ok(ok) { assert ok }
    .err(_) { panic("make_and_drop failed") }
  }
  assert heap_live_count() == 0u64
  println("MLDSA65_OWNER_OK")
}
'''.replace("__SEED__", KAT_SEED_HEX).replace("__PK65__", KAT_PK65).replace("__SIG65DET__", KAT_SIG65DET)

MOVE_PROBE_SRC = r'''
module main
use std.io (println)
use std.pqc (MlDsa65SigningKey, mldsa65_signing_keygen_derand)

fn take_owner(o: MlDsa65SigningKey) -> MlDsa65SigningKey { o }
fn zero32() -> Bytes {
  var b: Bytes = Bytes.empty()
  var i: USize = 0usize
  while i < 32usize { (inout b).push(0u8); i += 1usize }
  b
}
fn main() io -> Unit {
  var owner = mldsa65_signing_keygen_derand(zero32())
  let a = take_owner(owner)
  let b = take_owner(owner)
  println("should-not-compile")
}
'''

PRIVATE_FIELD_SRC = r'''
module main
use std.io (println)
use std.pqc (mldsa65_signing_keygen_derand)

fn zero32() -> Bytes {
  var b: Bytes = Bytes.empty()
  var i: USize = 0usize
  while i < 32usize { (inout b).push(0u8); i += 1usize }
  b
}
fn main() io -> Unit {
  var owner = mldsa65_signing_keygen_derand(zero32())
  println("sklen={owner.sk.len()} pklen={owner.pk.len()}")
}
'''

PRIVATE_CTOR_SRC = r'''
module main
use std.io (println)
use std.pqc (MlDsa65SigningKey)

fn main() io -> Unit {
  var owner = MlDsa65SigningKey(pk: Bytes.empty(), sk: Bytes.empty())
  println("should-not-compile cleared={owner.is_cleared()}")
}
'''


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


def expect_build_failure(sweat_bin, td, name, source, needle, label):
    src_path = os.path.join(td, f"{name}.swt")
    with open(src_path, "w") as f:
        f.write(source)
    b = run_cmd([sweat_bin, "build", src_path, "-o", os.path.join(td, f"{name}.bin"), "--human"])
    out = b.stdout + b.stderr
    check(b.returncode != 0 and needle in out, label, f"rc={b.returncode}\n{out}")


def test_native(sweat_bin, td):
    print("\n=== 1. Native ML-DSA-65 signing-key owner ===")
    src_path, bin_path, _, err = build_app(sweat_bin, td, "owner65", OWNER_SRC)
    check(src_path is not None, "build owner app", err)
    if src_path is None:
        return
    ok_pie, pie_err = assert_zero_libc_pie(bin_path)
    check(ok_pie, "owner binary is zero-libc static PIE (no PT_INTERP)", pie_err)
    c = run_cmd([sweat_bin, "check", src_path, "--json"])
    check(c.returncode == 0, "compiler check on owner app", c.stdout + c.stderr)
    lint = run_cmd([sweat_bin, "lint", src_path, "--strict-security"])
    check(lint.returncode == 0, "lint --strict-security on owner app", lint.stdout + lint.stderr)
    r = run_cmd([bin_path])
    check(r.returncode == 0 and "MLDSA65_OWNER_OK" in r.stdout,
          "derand owner == standalone pair/KAT; det/internal/hedged sign+verify; "
          "pk copy detach-safe; clear() refuses signing (empty/IoError), withholds pk, "
          "idempotent; random + bad-seed owners; pass-through moves; heap_live_count==0 after drops",
          r.stdout + r.stderr)


def test_negative_probes(sweat_bin, td):
    print("\n=== 2. Move-only and private-field probes ===")
    expect_build_failure(sweat_bin, td, "owner_move", MOVE_PROBE_SRC, "E1044",
                         "MlDsa65SigningKey is move-only (second by-value use is E1044)")
    expect_build_failure(sweat_bin, td, "owner_priv_field", PRIVATE_FIELD_SRC, "struct field is private",
                         "sk/pk fields are private to user code")
    expect_build_failure(sweat_bin, td, "owner_priv_ctor", PRIVATE_CTOR_SRC, "struct field is private",
                         "owner cannot be constructed from user-held key material")


def test_aarch64(sweat_bin, td):
    print("\n=== 3. AArch64/QEMU ===")
    if not QEMU:
        print("  [SKIP] qemu-aarch64-static not found")
        return
    src_path = os.path.join(td, "owner64.swt")
    bin_path = os.path.join(td, "owner64.bin")
    with open(src_path, "w") as f:
        f.write(OWNER_SRC)
    b = run_cmd([sweat_bin, "build", src_path, "--target", "aarch64-linux",
                 "-o", bin_path, "--human"])
    check(b.returncode == 0, "build owner app for aarch64-linux", b.stdout + b.stderr)
    if b.returncode != 0:
        return
    r = run_cmd([QEMU, bin_path])
    check(r.returncode == 0 and "MLDSA65_OWNER_OK" in r.stdout,
          "AArch64/QEMU owner sign/clear/drop behavior matches x86-64",
          r.stdout + r.stderr)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", default=os.path.join(ROOT, "build", "sweat-stage2"))
    args = ap.parse_args()
    sweat_bin = os.path.abspath(args.compiler)
    if not os.path.exists(sweat_bin):
        print(f"ERROR: compiler not found: {sweat_bin}", file=sys.stderr)
        return 1
    with tempfile.TemporaryDirectory() as td:
        test_native(sweat_bin, td)
        test_negative_probes(sweat_bin, td)
        test_aarch64(sweat_bin, td)
    print(f"\n{PASS} passed, {FAIL} failed")
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
