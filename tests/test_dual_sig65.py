#!/usr/bin/env python3
"""GAP-05 dual-sign helper tests for std.pqc (Ed25519 + ML-DSA-65).

Covers dual_sign_ed25519_mldsa65 / dual_verify_ed25519_mldsa65 /
DualSigEd25519MlDsa65:
  1. Native: both halves verify with the standalone ed25519_verify and
     mldsa65_verify APIs over the same exact bytes; the Ed25519 half is
     byte-equal to standalone ed25519_sign (no framing/hashing added);
     dual_verify accepts the intact pair.
  2. Refusal: missing halves (either or both empty), mismatched halves
     across messages, tampered halves, wrong-length keys/public keys,
     malformed ML-DSA-65 secret key, ML-DSA-87 secret key, and wrong
     identity public keys are all rejected; signing failures return none
     (never a half pair).
  3. AArch64 build of the same app executed under qemu-aarch64-static
     (skipped when QEMU is unavailable); results must match native.

This is functional correctness only -- no cryptanalysis.

Usage: python3 tests/test_dual_sig65.py [--compiler build/sweat-stage2]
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


def run_cmd(cmd, timeout=300, **kwargs):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, **kwargs)


APP_SRC = r'''
module test_dual_sig65
use std.io (println)
use std.rt (heap_live_count, to_u64)
use std.pqc (
  bytes_from_hex, constant_time_eq,
  ed25519_keypair_from_seed, ed25519_sign, ed25519_verify,
  mldsa65_keygen_derand, mldsa65_verify,
  mldsa87_keygen_derand,
  DualSigEd25519MlDsa65,
  dual_sign_ed25519_mldsa65, dual_verify_ed25519_mldsa65
)

fn slice_b(ref src: Bytes, start: USize, n: USize) -> Bytes {
  var out: Bytes = Bytes.empty()
  var i: USize = 0usize
  while i < n && start + i < src.len() { (inout out).push(src[start + i]); i += 1usize }
  out
}

fn run_tests() io fails IoError -> Int {
  /* Disposable deterministic test keys (not real keys). */
  let ed_seed = bytes_from_hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
  let ed_kp = ed25519_keypair_from_seed(ed_seed)
  let mldsa_kp = mldsa65_keygen_derand(ed_seed)
  if ed_kp.pk.len() != 32usize || mldsa_kp.pk.len() != 1952usize || mldsa_kp.sk.len() != 4032usize { return 1 }
  let msg = "gap05-dual-sign exact supplied bytes".as_bytes()
  let other_msg = "gap05-dual-sign other message".as_bytes()

  /* Happy path: hedged ML-DSA-65 + Ed25519 over the same exact bytes. */
  let pair_opt = dual_sign_ed25519_mldsa65(ed_kp.sk, mldsa_kp.sk, msg)?
  let pair: DualSigEd25519MlDsa65 = match pair_opt {
    .none { return 2 }
    .some(p) { p }
  }
  if pair.ed25519.len() != 64usize || pair.mldsa65.len() != 3309usize { return 3 }
  /* Each half verifies with the standalone established APIs. */
  if !ed25519_verify(ed_kp.pk, msg, pair.ed25519) { return 4 }
  if !mldsa65_verify(mldsa_kp.pk, msg, pair.mldsa65) { return 5 }
  /* No framing/hashing added: Ed25519 half equals standalone signing. */
  if !constant_time_eq(pair.ed25519, ed25519_sign(ed_kp.sk, msg)) { return 6 }
  if !dual_verify_ed25519_mldsa65(ed_kp.pk, mldsa_kp.pk, msg, pair) { return 7 }
  /* Wrong message refuses. */
  if dual_verify_ed25519_mldsa65(ed_kp.pk, mldsa_kp.pk, other_msg, pair) { return 8 }

  /* Missing halves refuse (either or both). */
  let no_ed = DualSigEd25519MlDsa65(ed25519: Bytes.empty(), mldsa65: pair.mldsa65)
  if dual_verify_ed25519_mldsa65(ed_kp.pk, mldsa_kp.pk, msg, no_ed) { return 9 }
  let no_mldsa = DualSigEd25519MlDsa65(ed25519: pair.ed25519, mldsa65: Bytes.empty())
  if dual_verify_ed25519_mldsa65(ed_kp.pk, mldsa_kp.pk, msg, no_mldsa) { return 10 }
  let neither = DualSigEd25519MlDsa65(ed25519: Bytes.empty(), mldsa65: Bytes.empty())
  if dual_verify_ed25519_mldsa65(ed_kp.pk, mldsa_kp.pk, msg, neither) { return 11 }

  /* Mismatched halves across messages refuse. */
  let pair2_opt = dual_sign_ed25519_mldsa65(ed_kp.sk, mldsa_kp.sk, other_msg)?
  let pair2: DualSigEd25519MlDsa65 = match pair2_opt {
    .none { return 12 }
    .some(p) { p }
  }
  let cross1 = DualSigEd25519MlDsa65(ed25519: pair.ed25519, mldsa65: pair2.mldsa65)
  if dual_verify_ed25519_mldsa65(ed_kp.pk, mldsa_kp.pk, msg, cross1) { return 13 }
  let cross2 = DualSigEd25519MlDsa65(ed25519: pair2.ed25519, mldsa65: pair.mldsa65)
  if dual_verify_ed25519_mldsa65(ed_kp.pk, mldsa_kp.pk, msg, cross2) { return 14 }

  /* Tampered halves refuse. */
  var bad_ed = pair.ed25519
  bad_ed[0usize] = bad_ed[0usize] ^ 1u8
  let tampered_ed = DualSigEd25519MlDsa65(ed25519: bad_ed, mldsa65: pair.mldsa65)
  if dual_verify_ed25519_mldsa65(ed_kp.pk, mldsa_kp.pk, msg, tampered_ed) { return 15 }
  var bad_mldsa = pair.mldsa65
  bad_mldsa[0usize] = bad_mldsa[0usize] ^ 1u8
  let tampered_mldsa = DualSigEd25519MlDsa65(ed25519: pair.ed25519, mldsa65: bad_mldsa)
  if dual_verify_ed25519_mldsa65(ed_kp.pk, mldsa_kp.pk, msg, tampered_mldsa) { return 16 }

  /* Wrong-length keys and public keys refuse; sign never returns a pair. */
  if dual_sign_ed25519_mldsa65(slice_b(ed_kp.sk, 0usize, 31usize), mldsa_kp.sk, msg)?.is_some() { return 17 }
  if dual_sign_ed25519_mldsa65(ed_kp.sk, slice_b(mldsa_kp.sk, 0usize, 4031usize), msg)?.is_some() { return 18 }
  if dual_verify_ed25519_mldsa65(slice_b(ed_kp.pk, 0usize, 31usize), mldsa_kp.pk, msg, pair) { return 19 }
  if dual_verify_ed25519_mldsa65(ed_kp.pk, slice_b(mldsa_kp.pk, 0usize, 1951usize), msg, pair) { return 20 }

  /* Malformed ML-DSA-65 secret key (eta coefficient out of range) refuses
     signing entirely instead of returning the Ed25519 half alone. */
  var bad_sk = mldsa_kp.sk
  bad_sk[128usize] = 255u8
  if dual_sign_ed25519_mldsa65(ed_kp.sk, bad_sk, msg)?.is_some() { return 21 }

  /* ML-DSA-87 secret key (4896 bytes) is rejected by length. */
  let kp87 = mldsa87_keygen_derand(ed_seed)
  if dual_sign_ed25519_mldsa65(ed_kp.sk, kp87.sk, msg)?.is_some() { return 22 }

  /* Wrong-identity public keys refuse. */
  let other_ed = ed25519_keypair_from_seed(bytes_from_hex("1f1e1d1c1b1a191817161514131211100f0e0d0c0b0a09080706050403020100"))
  if dual_verify_ed25519_mldsa65(other_ed.pk, mldsa_kp.pk, msg, pair) { return 23 }
  let other_mldsa = mldsa65_keygen_derand(bytes_from_hex("1f1e1d1c1b1a191817161514131211100f0e0d0c0b0a09080706050403020100"))
  if dual_verify_ed25519_mldsa65(ed_kp.pk, other_mldsa.pk, msg, pair) { return 24 }

  /* Empty message is a valid exact byte string for both halves. */
  let empty: Bytes = Bytes.empty()
  let empty_opt = dual_sign_ed25519_mldsa65(ed_kp.sk, mldsa_kp.sk, empty)?
  let empty_pair: DualSigEd25519MlDsa65 = match empty_opt {
    .none { return 25 }
    .some(p) { p }
  }
  if !ed25519_verify(ed_kp.pk, empty, empty_pair.ed25519) { return 26 }
  if !mldsa65_verify(mldsa_kp.pk, empty, empty_pair.mldsa65) { return 27 }
  if !dual_verify_ed25519_mldsa65(ed_kp.pk, mldsa_kp.pk, empty, empty_pair) { return 28 }
  if dual_verify_ed25519_mldsa65(ed_kp.pk, mldsa_kp.pk, msg, empty_pair) { return 29 }
  0
}

/// Dual-sign helper test entry point.
pub fn main() io fails IoError -> Unit {
  let rc = run_tests()?
  let live = heap_live_count()
  println("RC=" + String.from_int(rc) + " LIVE=" + String.from_u64(to_u64(live)))
}
'''


def build_app(sweat_bin, td, name, target=None):
    src_path = os.path.join(td, f"{name}.swt")
    bin_path = os.path.join(td, f"{name}.bin")
    with open(src_path, "w") as f:
        f.write(APP_SRC)
    cmd = [sweat_bin, "build", src_path, "-o", bin_path, "--human"]
    if target:
        cmd[2:2] = ["--target", target]
    b = run_cmd(cmd)
    return src_path, bin_path, b


def test_native(sweat_bin, td):
    print("\n=== 1. Native dual-sign functional + refusal ===")
    src_path, bin_path, b = build_app(sweat_bin, td, "dual65")
    check(b.returncode == 0, "build dual-sign app", b.stdout + b.stderr)
    if b.returncode != 0:
        return
    ok_pie, pie_err = assert_zero_libc_pie(bin_path)
    check(ok_pie, "dual-sign binary is zero-libc static PIE (no PT_INTERP)", pie_err)
    c = run_cmd([sweat_bin, "check", src_path, "--json"])
    check(c.returncode == 0, "compiler check on dual-sign app", c.stdout + c.stderr)
    r = run_cmd([bin_path])
    check(r.returncode == 0 and "RC=0 LIVE=0" in r.stdout,
          "both halves verify standalone+dual; missing/mismatched/tampered/wrong-key refused; malformed+87 keys sign none",
          r.stdout + r.stderr)


def test_aarch64(sweat_bin, td):
    print("\n=== 2. AArch64/QEMU ===")
    if not QEMU:
        print("  [SKIP] qemu-aarch64-static not found")
        return
    _, bin_path, b = build_app(sweat_bin, td, "dual65_64", target="aarch64-linux")
    check(b.returncode == 0, "build dual-sign app for aarch64-linux", b.stdout + b.stderr)
    if b.returncode != 0:
        return
    r = run_cmd([QEMU, bin_path])
    check(r.returncode == 0 and "RC=0 LIVE=0" in r.stdout,
          "AArch64/QEMU dual-sign results match native", r.stdout + r.stderr)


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
        test_aarch64(sweat_bin, td)
    print(f"\n{PASS} passed, {FAIL} failed")
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
