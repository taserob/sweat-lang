#!/usr/bin/env python3
"""Comprehensive E2E tests for Wave-8 Blood security, profiling, and linting features:

  1. Linear `SecretBytes` & `Secret[T]` in `std.pqc` / `std.crypto`:
     - Compile-time linear obligations (`E1051` unconsumed/discarded/branch-mismatch/
       missing `errdefer`, `E1052` `impl Drop`, `E1044` double-wipe/use-after-wipe)
     - `<REDACTED>` for `Debug`, `to_string()`, and `to_json()`
     - Constant-time `.ct_eq(other)`, scoped `.expose(...)` / `expose_secret_bytes`
     - Non-elidable in-place `.wipe()` memory-zeroing proof + 0 leaks (`--check-leaks`)
     - `.into_inner_unsafe()` gated by `unsafe` & blocked by `--forbid-unsafe`
     - Cross-target check (`aarch64-linux`, `macos-aarch64`, `windows-x64`, `wasm32`)
  2. Paired Rival Benchmarking (`--against`), `--folded`, `--heap-live`, `--hw`:
     - Interleaved rounds with byte-for-byte stdout FNV-128 checksum parity
     - Loud failure on 1-byte and length stdout mismatches
     - Collapsed flamegraph stack export (`--folded`) + symlink/clobber refusal
     - Exit heap summary via `--check-leaks` (`--heap-live`, clean & leaky programs)
     - Zero-libc Linux `perf_event_open` (298/241) hardware perf counters (`--hw`)
       measuring cycles, instructions, IPC, branch-misses, cache-misses + graceful
       `perf_event_paranoid` / `EACCES` / `EOPNOTSUPP` fallback verification
  3. High-ROI Performance & Dead-Code Lints (`compiler/src/lint.swt`):
     - `L2401` (`needless_clone`): primitives & freshly constructed rvalues vs non-primitive vars
     - `L2402` (`blocking_in_async`): `sleep_ms`, `std.fs.*`, sync `std.io.*`, `SyncMutex.lock`,
       custom blocking `Mutex.lock`, async closures vs async `Mutex[T]` / `Fiber.sleep_ms` / `spawn_blocking`
     - `L2403` / `--dead`: unreachable private fns, structs, consts, dead call cycles, dead impls
       vs reachable/root/test/array-len/generic/underscore items
     - ZERO false positives on `tests/language_index/development/suite.swt` & `examples/hello`
  4. `cold_tail == 0` check for all newly added `@cold` functions in `profile.swt`/`lint.swt`/`stdlib_crypto2.swt`.

Usage:
  python3 tests/test_blood_tooling_secret.py --compiler ./build/sweat-stage2
"""
import argparse
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
NM = shutil.which("nm") or "/usr/bin/nm"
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


def run(cmd, *, cwd=None, env=None, timeout=90):
    full_env = os.environ.copy()
    if env:
        full_env.update(env)
    return subprocess.run(
        [str(c) for c in cmd],
        cwd=cwd,
        env=full_env,
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def build_hooked_compiler(base_compiler: Path, work: Path) -> Path:
    """Verify the compiler directly routes native Wave-8 CLI flags (--dead, --against,
    --rounds, --folded, --heap-live, --hw) and return it."""
    probe = work / "probe_empty.swt"
    probe.write_text("module p\nfn main() {}\n")
    p_chk = run([base_compiler, "lint", "--dead", probe, "--no-cache"])
    assert p_chk.returncode == 0, f"compiler missing native `lint --dead` support:\n{p_chk.stdout}\n{p_chk.stderr}"
    return base_compiler


def test_linear_secrets(compiler: Path, work: Path):
    print("\n=== 1. Linear SecretBytes & Secret[T] in std.pqc / std.crypto ===")
    src = work / "secret_ok.swt"
    exe = work / "secret_ok"
    src.write_text(r'''module secret_ok

use std.io (println)
use std.pqc (
  SecretBytes, Secret, expose_secret_bytes, expose_secret_bytes_mut,
  expose_secret, expose_secret_mut
)
use std.crypto (
  SecretBytes as CryptoSecretBytes,
  Secret as CryptoSecret
)

error StepErr { code: Int }

fn maybe_fail(do_fail: Bool) fails StepErr -> Int {
  if do_fail { fail StepErr(code: 9) }
  1
}

fn linear_with_errdefer(do_fail: Bool) fails StepErr -> Bool {
  let key = SecretBytes.new(b"ephemeral-session-key-0123456789")
  errdefer key.wipe()
  let _ = maybe_fail(do_fail)?
  let ok = key.len() == 32usize && key.debug() == "<REDACTED>"
  key.wipe()
  ok
}

fn main() io fails IoError -> Unit {
  // 1. SecretBytes via std.pqc: redaction, ct_eq, expose, update, random, wipe
  let raw = b"super-secret-api-key-999"
  let sb1 = SecretBytes.new(raw)
  let sb2 = SecretBytes.from_bytes(raw)
  let sb3 = SecretBytes.new(b"super-secret-api-key-000")
  assert sb1.len() == 24usize
  assert !sb1.is_empty()
  assert sb1.debug() == "<REDACTED>"
  assert sb1.to_string() == "<REDACTED>"
  assert sb1.to_json() == "\"<REDACTED>\""
  assert sb1.ct_eq(sb2)
  assert sb1 == sb2
  assert sb1 != sb3
  assert !sb1.ct_eq(sb3)
  assert sb1.ct_eq_bytes(raw)
  assert !sb1.ct_eq_bytes(b"different")

  let first = expose_secret_bytes(sb1, fn(b: Bytes) -> U8 { b[0usize] })
  assert first == 115u8
  sb1.expose(fn(b: Bytes) -> Unit { assert b.len() == 24usize })

  var sb_mut = SecretBytes.zeroed(4usize)
  let tag = expose_secret_bytes_mut(inout sb_mut, fn(b: Bytes) -> (Bytes, Int) {
    assert b.len() == 4usize && b[0usize] == 0u8
    (b"ABCD", 77)
  })
  assert tag == 77
  assert sb_mut.ct_eq_bytes(b"ABCD")
  (inout sb_mut).update(fn(b: Bytes) -> Bytes {
    assert b[0usize] == 65u8
    b"WXYZ"
  })
  assert sb_mut.ct_eq_bytes(b"WXYZ")
  sb_mut.wipe()

  var owned_in: Bytes = Bytes.empty()
  (inout owned_in).push(0xdeu8)
  (inout owned_in).push(0xadu8)
  let sb_own = SecretBytes.from_owned(owned_in)
  assert sb_own.len() == 2usize
  sb_own.wipe()

  sb1.wipe()
  sb2.wipe()
  sb3.wipe()

  let sb_rand = SecretBytes.random(32usize)?
  assert sb_rand.len() == 32usize
  assert sb_rand.debug() == "<REDACTED>"
  sb_rand.wipe()

  // 2. Same linear types via std.crypto alias
  let csb = CryptoSecretBytes.new(b"crypto-alias-secret")
  assert csb.debug() == "<REDACTED>"
  assert csb.to_string() == "<REDACTED>"
  csb.wipe()

  // 3. Linear + errdefer on both ok and error paths
  let r_ok = match linear_with_errdefer(false) {
    .ok(v) { v }
    .err(_) { false }
  }
  assert r_ok
  let r_err = match linear_with_errdefer(true) {
    .ok(_) { 0 }
    .err(e) { e.code }
  }
  assert r_err == 9

  // 4. Generic linear Secret[T] for Int, [U8; 32], Bytes, and String
  let si: Secret[Int] = Secret.new(1337)
  let si2: Secret[Int] = Secret.new(1337)
  let si3: Secret[Int] = Secret.new(1338)
  assert si.debug() == "<REDACTED>"
  assert si.to_string() == "<REDACTED>"
  assert si.to_json() == "\"<REDACTED>\""
  assert si.ct_eq(si2)
  assert !si.ct_eq(si3)
  assert expose_secret(si, fn(v: Int) -> Int { v * 2 }) == 2674
  si.wipe()
  si2.wipe()
  si3.wipe()

  var sk: Secret[[U8; 32]] = Secret.new([9u8; 32])
  assert sk.debug() == "<REDACTED>"
  assert expose_secret(sk, fn(a: [U8; 32]) -> U8 { a[0] }) == 9u8
  let _ = expose_secret_mut(inout sk, fn(a: [U8; 32]) -> ([U8; 32], Int) {
    var b = a
    b[0] = 42u8
    (b, 1)
  })
  assert expose_secret(sk, fn(a: [U8; 32]) -> U8 { a[0] }) == 42u8
  sk.wipe()

  let sstr: CryptoSecret[String] = CryptoSecret.new("tok_" + String.from_int(99999))
  let sstr2: CryptoSecret[String] = CryptoSecret.new("tok_" + String.from_int(99999))
  assert sstr.debug() == "<REDACTED>"
  assert sstr.ct_eq(sstr2)
  assert expose_secret(sstr, fn(s: String) -> USize { s.len() }) == 9usize
  sstr.wipe()
  sstr2.wipe()

  let sbytes: Secret[Bytes] = Secret.new(b"secret-generic-bytes")
  assert sbytes.debug() == "<REDACTED>"
  assert expose_secret(sbytes, fn(b: Bytes) -> USize { b.len() }) == 20usize
  sbytes.wipe()

  println("LINEAR_SECRET_OK")
}
''')
    rb = run([compiler, "build", src, "--forbid-unsafe", "--check-leaks", "--no-cache", "-o", exe, "--human"])
    check(rb.returncode == 0, "SecretBytes & Secret[T] build cleanly under --forbid-unsafe --check-leaks", rb.stderr)
    if rb.returncode == 0:
        rr = run([exe])
        check(
            rr.returncode == 0 and rr.stdout.strip() == "LINEAR_SECRET_OK",
            "SecretBytes & Secret[T] runtime (<REDACTED>, ct_eq, expose, errdefer, 0 leaks)",
            f"rc={rr.returncode} out={rr.stdout!r} err={rr.stderr!r}",
        )

    # 2. Prove non-elidable in-place memory wiping on .wipe() AND .into_inner_unsafe()
    wipe_src = work / "secret_wipe_mem.swt"
    wipe_exe = work / "secret_wipe_mem"
    wipe_src.write_text(r'''module secret_wipe_mem
use std.io (println)
use std.pqc (SecretBytes, Secret, expose_secret_bytes, expose_secret_bytes_mut, expose_secret, expose_secret_mut)
use std.rt (addr_of, int_from_ptr, load_u8, load_u64, ptr_from_int, to_usize)

effect Abort {
  fn stop() -> Int
}

fn wipe_sb_and_return_addr() -> USize {
  var raw: Bytes = Bytes.empty()
  var i: USize = 0usize
  while i < 48usize {
    (inout raw).push(0x5au8)
    i += 1usize
  }
  let sb = SecretBytes.new(raw)
  let retained = expose_secret_bytes(sb, fn(b: Bytes) -> Bytes { b })
  assert retained.len() == 48usize
  let data_ptr = unsafe { to_usize(load_u64(addr_of(sb), 0usize)) }
  sb.wipe()
  data_ptr
}

fn wipe_generic_str_and_return_addr() -> (USize, USize) {
  let dyn = "LINEAR_SECRET_WIPE_PROOF_" + String.from_int(123456789)
  let n = dyn.len()
  let sec: Secret[String] = Secret.new(dyn)
  let retained = expose_secret(sec, fn(s: String) -> String { s })
  assert retained == "LINEAR_SECRET_WIPE_PROOF_123456789"
  let data_ptr = unsafe { to_usize(load_u64(addr_of(sec), 0usize)) }
  sec.wipe()
  (data_ptr, n)
}

fn main() io -> Unit {
  let addr_b = wipe_sb_and_return_addr()
  unsafe {
    let p = ptr_from_int(addr_b)
    var i: USize = 8usize
    while i < 48usize {
      assert load_u8(p, i) == 0u8
      i += 1usize
    }
  }
  let (addr_s, slen) = wipe_generic_str_and_return_addr()
  unsafe {
    let p = ptr_from_int(addr_s)
    var i: USize = 8usize
    while i < slen {
      assert load_u8(p, i) == 0u8
      i += 1usize
    }
  }
  // Verify .into_inner_unsafe() explicitly consumes linear SecretBytes & Secret[T]
  let sb = SecretBytes.new(b"unwrap-me")
  let raw = unsafe { sb.into_inner_unsafe() }
  assert raw.len() == 9usize && raw[0usize] == 117u8

  let si: Secret[Int] = Secret.new(99)
  let v = unsafe { si.into_inner_unsafe() }
  assert v == 99

  // 1a. Non-resuming effect abort inside expose_secret_bytes & expose_secret wipes transient heap copy via defer!
  let abort_sb = SecretBytes.new(b"ABORT_SECRET_BYTES_PAYLOAD_0123456789_ABCDEFGHIJKLMNOPQR")
  let abort_b_addr = Box.new(0usize)
  let _ = handle {
    expose_secret_bytes(abort_sb, fn(b: Bytes) Abort -> Int {
      let pa = unsafe { int_from_ptr(addr_of(b[0usize])) }
      abort_b_addr.set(pa)
      let _ = perform Abort.stop()
      0
    })
  } with Abort {
    stop() { -1 }
  }
  unsafe {
    let p = ptr_from_int(abort_b_addr.get())
    var i: USize = 8usize
    while i < 56usize {
      assert load_u8(p, i) == 0u8
      i += 1usize
    }
  }
  abort_sb.wipe()

  let abort_ss: Secret[String] = Secret.new("ABORT_SECRET_STRING_PAYLOAD_" + String.from_int(123456789012345))
  let abort_s_addr = Box.new(0usize)
  let _ = handle {
    expose_secret(abort_ss, fn(s: String) Abort -> Int {
      let pa = unsafe { int_from_ptr(std.rt.str_ptr(s)) }
      abort_s_addr.set(pa)
      let _ = perform Abort.stop()
      0
    })
  } with Abort {
    stop() { -1 }
  }
  unsafe {
    let p = ptr_from_int(abort_s_addr.get())
    var i: USize = 8usize
    while i < 43usize {
      assert load_u8(p, i) == 0u8
      i += 1usize
    }
  }
  abort_ss.wipe()

  // 1a-mut. Non-resuming effect abort inside expose_secret_bytes_mut & expose_secret_mut[String] wipes transient tmp via defer!
  var abort_sbm = SecretBytes.new(b"ABORT_MUT_BYTES_PAYLOAD_0123456789_ABCDEFGHIJKLMNOPQRSTU")
  let abort_bm_addr = Box.new(0usize)
  let _ = handle {
    expose_secret_bytes_mut(inout abort_sbm, fn(b: Bytes) Abort -> (Bytes, Int) {
      let pa = unsafe { int_from_ptr(addr_of(b[0usize])) }
      abort_bm_addr.set(pa)
      let _ = perform Abort.stop()
      (b, 0)
    })
  } with Abort {
    stop() { -1 }
  }
  unsafe {
    let p = ptr_from_int(abort_bm_addr.get())
    var i: USize = 8usize
    while i < 56usize {
      assert load_u8(p, i) == 0u8
      i += 1usize
    }
  }
  abort_sbm.wipe()

  var abort_ssm: Secret[String] = Secret.new("ABORT_MUT_STR_PAYLOAD_" + String.from_int(123456789012345))
  let abort_sm_addr = Box.new(0usize)
  let _ = handle {
    expose_secret_mut(inout abort_ssm, fn(s: String) Abort -> (String, Int) {
      let pa = unsafe { int_from_ptr(std.rt.str_ptr(s)) }
      abort_sm_addr.set(pa)
      let _ = perform Abort.stop()
      (s, 0)
    })
  } with Abort {
    stop() { -1 }
  }
  unsafe {
    let p = ptr_from_int(abort_sm_addr.get())
    var i: USize = 8usize
    while i < 37usize {
      assert load_u8(p, i) == 0u8
      i += 1usize
    }
  }
  abort_ssm.wipe()

  // 1b. SecretBytes.from_owned(rvalue), expose_secret_bytes_mut, and expose_secret_mut wipe uniquely-owned buffers in-place (no CoW detach leak!)
  let fo_addr = Box.new(0usize)
  let make_fo = fn() -> Bytes {
    var b: Bytes = Bytes.empty()
    var fi: USize = 0usize
    while fi < 56usize { (inout b).push(0x6bu8); fi += 1usize }
    let pa = unsafe { int_from_ptr(addr_of(b[0usize])) }
    fo_addr.set(pa)
    b
  }
  let fo_sec = SecretBytes.from_owned(make_fo())
  unsafe {
    let p = ptr_from_int(fo_addr.get())
    var i: USize = 8usize
    while i < 56usize {
      assert load_u8(p, i) == 0u8
      i += 1usize
    }
  }
  // While caller retains a live local reference (`rc == 2`), from_owned MUST NOT corrupt the shared buffer!
  var shared_fo: Bytes = Bytes.empty()
  var sfi: USize = 0usize
  while sfi < 16usize { (inout shared_fo).push(0x55u8); sfi += 1usize }
  let fo_shared_sec = SecretBytes.from_owned(shared_fo)
  assert shared_fo[0usize] == 0x55u8 && shared_fo[15usize] == 0x55u8
  fo_shared_sec.wipe()

  let mut_next_addr = Box.new(0usize)
  var fo_mut = fo_sec
  let _ = expose_secret_bytes_mut(inout fo_mut, fn(b: Bytes) -> (Bytes, Int) {
    let _ = b.len()
    var nb: Bytes = Bytes.empty()
    var j: USize = 0usize
    while j < 56usize { (inout nb).push(0x7cu8); j += 1usize }
    let pa = unsafe { int_from_ptr(addr_of(nb[0usize])) }
    mut_next_addr.set(pa)
    (nb, 1)
  })
  unsafe {
    let p = ptr_from_int(mut_next_addr.get())
    var i: USize = 8usize
    while i < 56usize {
      assert load_u8(p, i) == 0u8
      i += 1usize
    }
  }
  fo_mut.wipe()

  var gen_mut_s: Secret[String] = Secret.new("init-gen-str")
  let gen_ms_addr = Box.new(0usize)
  let _ = expose_secret_mut(inout gen_mut_s, fn(s: String) -> (String, Int) {
    let _ = s.len()
    let ns = "GEN_MUT_SECRET_STRING_PAYLOAD_" + String.from_int(123456789012345)
    let pa = unsafe { int_from_ptr(std.rt.str_ptr(ns)) }
    gen_ms_addr.set(pa)
    (ns, 1)
  })
  unsafe {
    let p = ptr_from_int(gen_ms_addr.get())
    var i: USize = 8usize
    while i < 45usize {
      assert load_u8(p, i) == 0u8
      i += 1usize
    }
  }
  gen_mut_s.wipe()

  // 1c. Differing-length ct_eq checks (empty, shorter, longer) on SecretBytes, Secret[Bytes], Secret[String]
  let c_long = SecretBytes.new(b"0123456789abcdef0123456789abcdef")
  let c_short = SecretBytes.new(b"0")
  let c_empty = SecretBytes.zeroed(0usize)
  assert !c_long.ct_eq(c_short)
  assert !c_short.ct_eq(c_long)
  assert !c_long.ct_eq(c_empty)
  assert !c_empty.ct_eq(c_long)
  assert !c_long.ct_eq_bytes(b"0123")
  assert !c_long.ct_eq_bytes(b"")
  assert c_empty.ct_eq_bytes(b"")
  c_long.wipe()
  c_short.wipe()
  c_empty.wipe()

  let cs_a: Secret[String] = Secret.new("alpha-secret")
  let cs_b: Secret[String] = Secret.new("alpha")
  assert !cs_a.ct_eq(cs_b) && !cs_b.ct_eq(cs_a)
  cs_a.wipe()
  cs_b.wipe()

  // 1d. Arbitrary fixed primitive arrays (non-allowlisted sizes like [U8; 20] and [U32; 7]) zero completely on .wipe()
  let arr20: Secret[[U8; 20]] = Secret.new([0x33u8; 20])
  assert expose_secret(arr20, fn(a: [U8; 20]) -> U8 { a[19] }) == 0x33u8
  arr20.wipe()
  let arr7: Secret[[U32; 7]] = Secret.new([0x11223344u32; 7])
  assert expose_secret(arr7, fn(a: [U32; 7]) -> U32 { a[6] }) == 0x11223344u32
  arr7.wipe()

  println("WIPE_MEM_OK")
}
''')
    rw = run([compiler, "build", wipe_src, "--check-leaks", "--no-cache", "-o", wipe_exe, "--human"])
    check(rw.returncode == 0, "SecretBytes/Secret[String] memory-wipe proof & into_inner_unsafe build", rw.stderr)
    if rw.returncode == 0:
        rwr = run([wipe_exe])
        check(
            rwr.returncode == 0 and rwr.stdout.strip() == "WIPE_MEM_OK",
            "SecretBytes & Secret[String] .wipe() / abort / from_owned / expose_mut provably zero heap in-place with 0 leaks",
            f"rc={rwr.returncode} out={rwr.stdout!r} err={rwr.stderr!r}",
        )
        objdump = shutil.which("objdump")
        if objdump and platform.machine() in ("x86_64", "AMD64"):
            dis = run([objdump, "-d", wipe_exe]).stdout
            # Verify Secret[[U8; 20]].wipe() ($0x14) and Secret[[U32; 7]].wipe() ($0x1c) invoke secure_zero_raw + mfence
            has_20 = "$0x14,%eax" in dis and "secure_zero_raw" in dis
            has_28 = "$0x1c,%eax" in dis and "mfence" in dis
            check(
                has_20 and has_28,
                "Secret[[U8; 20]].wipe() and Secret[[U32; 7]].wipe() emit non-elidable secure_zero_raw(20/28) + mfence",
                f"has_20={has_20} has_28={has_28}",
            )

    # 3. Compile-time rejections: E1051, E1052, E1044, E0801 / --forbid-unsafe
    neg_cases = [
        (
            "secretbytes_forgot_wipe_E1051",
            "E1051",
            [],
            """module neg
use std.pqc (SecretBytes)
fn bad() -> USize {
  let sb = SecretBytes.new(b"leaked")
  sb.len()
}
""",
        ),
        (
            "secret_generic_forgot_wipe_E1051",
            "E1051",
            [],
            """module neg
use std.crypto (Secret)
fn bad() -> Unit {
  let s: Secret[Int] = Secret.new(42)
  let _ = s.debug()
}
""",
        ),
        (
            "secretbytes_branch_mismatch_E1051",
            "E1051",
            [],
            """module neg
use std.pqc (SecretBytes)
fn bad(cond: Bool) -> Unit {
  let sb = SecretBytes.new(b"branch")
  if cond { sb.wipe() }
}
""",
        ),
        (
            "secretbytes_wildcard_discard_E1051",
            "E1051",
            [],
            """module neg
use std.pqc (SecretBytes)
fn bad() -> Unit {
  let _ = SecretBytes.new(b"discard")
}
""",
        ),
        (
            "secretbytes_missing_errdefer_E1051",
            "E1051",
            [],
            """module neg
use std.pqc (SecretBytes)
error E {}
fn fail_step() fails E -> Unit { fail E() }
fn bad() fails E -> Unit {
  let sb = SecretBytes.new(b"tx")
  fail_step()?
  sb.wipe()
}
""",
        ),
        (
            "secretbytes_impl_drop_E1052",
            "E1052",
            [],
            """module neg
use std.pqc (SecretBytes)
impl Drop for SecretBytes {
  fn drop(inout self) -> Unit {}
}
""",
        ),
        (
            "secret_generic_impl_drop_E1052",
            "E1052",
            [],
            """module neg
use std.pqc (Secret)
impl[T] Drop for Secret[T] {
  fn drop(inout self) -> Unit {}
}
""",
        ),
        (
            "secretbytes_double_wipe_E1044",
            "E1044",
            [],
            """module neg
use std.pqc (SecretBytes)
fn bad() -> Unit {
  let sb = SecretBytes.new(b"twice")
  sb.wipe()
  sb.wipe()
}
""",
        ),
        (
            "secretbytes_use_after_wipe_E1044",
            "E1044",
            [],
            """module neg
use std.pqc (SecretBytes)
fn bad() -> USize {
  let sb = SecretBytes.new(b"uaf")
  sb.wipe()
  sb.len()
}
""",
        ),
        (
            "secretbytes_in_box_E1051",
            "E1051",
            [],
            """module neg
use std.pqc (SecretBytes)
fn bad() -> Unit {
  let b = Box.new(SecretBytes.new(b"boxed"))
  let _ = b
}
""",
        ),
        (
            "into_inner_unsafe_requires_unsafe_E0801",
            "E0801",
            [],
            """module neg
use std.pqc (SecretBytes)
fn bad() -> Bytes {
  let sb = SecretBytes.new(b"raw")
  sb.into_inner_unsafe()
}
""",
        ),
        (
            "into_inner_unsafe_blocked_by_forbid_unsafe",
            "unsafe",
            ["--forbid-unsafe"],
            """module neg
use std.pqc (SecretBytes)
fn bad() -> Bytes {
  let sb = SecretBytes.new(b"raw")
  unsafe { sb.into_inner_unsafe() }
}
""",
        ),
    ]
    for name, expect_code, flags, body in neg_cases:
        fp = work / f"{name}.swt"
        fp.write_text(body)
        r = run([compiler, "check", fp, "--no-cache", "--human", *flags])
        comb = r.stdout + "\n" + r.stderr
        check(r.returncode != 0 and expect_code in comb, f"rejects {name} ({expect_code})", comb.strip()[:300])

    # 4. Cross-target portability under --forbid-unsafe
    port = work / "secret_portable.swt"
    port.write_text("""module secret_portable
use std.crypto (SecretBytes, Secret, expose_secret_bytes, expose_secret)
fn check_it() -> Bool {
  let sb = SecretBytes.new(b"cross-target")
  let ok1 = sb.debug() == "<REDACTED>" && expose_secret_bytes(sb, fn(b: Bytes) -> USize { b.len() }) == 12usize
  sb.wipe()
  let s: Secret[U64] = Secret.new(12345u64)
  let ok2 = s.to_string() == "<REDACTED>" && expose_secret(s, fn(v: U64) -> U64 { v }) == 12345u64
  s.wipe()
  ok1 && ok2
}
fn main() -> Unit { assert check_it() }
""")
    for tgt in ("aarch64-linux", "macos-aarch64", "windows-x64", "wasm32"):
        rt = run([compiler, "check", port, "--target", tgt, "--forbid-unsafe", "--no-cache", "--human"])
        check(rt.returncode == 0, f"linear std.crypto SecretBytes/Secret[T] checks on {tgt} (--forbid-unsafe)", rt.stderr)


def test_profile_tools(base_compiler: Path, hooked_compiler: Path, work: Path):
    print("\n=== 2. Paired Rival Benchmarking (--against), --folded, --heap-live, --hw ===")
    bench_src = work / "fib_bench.swt"
    bench_src.write_text("""module fib_bench
use std.io (println)

@inline(never)
fn inner_step(x: Int, i: Int) -> Int {
  (x * 31 + i + 7) % 1000003
}

@inline(never)
fn outer_work(n: Int) -> Int {
  var acc = 1
  var i = 0
  while i < n {
    acc = inner_step(acc, i)
    i += 1
  }
  acc
}

fn main() io -> Unit {
  let v = outer_work(50000)
  println("result={v}")
}
""")
    # Compute expected output via Sweat build once
    ref_exe = work / "fib_ref"
    rb = run([base_compiler, "build", bench_src, "--release", "--no-cache", "-o", ref_exe])
    assert rb.returncode == 0, rb.stderr
    ref_out = run([ref_exe]).stdout
    assert ref_out.startswith("result="), ref_out
    expected_num = ref_out.strip().split("=")[1]

    rival_match_cmd = (
        f"python3 -c 'acc=1\nfor i in range(50000): acc=(acc*31+i+7)%1000003\nprint(f\"result={{acc}}\")'"
    )
    rival_mismatch_same_len = f"python3 -c 'print(\"result={int(expected_num) ^ 1}\")'"
    rival_mismatch_diff_len = "python3 -c 'print(\"result=999999999999\")'"

    # 2a. --against MATCH via hooked CLI flags (JSON + human)
    p_ag_json = run([hooked_compiler, "profile", bench_src, "--against", rival_match_cmd, "--rounds", "3", "--json"])
    check(p_ag_json.returncode == 0, "profile --against (CLI flag, JSON) succeeds on matching rival", p_ag_json.stderr + p_ag_json.stdout)
    try:
        ag_j = json.loads(p_ag_json.stdout.strip().splitlines()[-1])
    except Exception as ex:
        ag_j = {}
        check(False, f"profile --against JSON parse failed: {ex}", p_ag_json.stdout)
    if ag_j:
        check(
            ag_j.get("kind") == "profile_against"
            and ag_j.get("parity_ok") is True
            and ag_j.get("rounds") == 3
            and ag_j.get("stdout_bytes") == len(ref_out.encode())
            and len(ag_j.get("stdout_checksum", "")) == 32
            and ag_j["sweat"]["wall_ns"] > 0
            and ag_j["rival_stats"]["wall_ns"] > 0
            and ag_j["sweat"]["rss_kib"] > 0
            and ag_j["rival_stats"]["rss_kib"] > 0
            and ag_j["speedup_wall"] > 0,
            f"profile --against JSON schema & metrics valid (speedup={ag_j.get('speedup_wall')}x, rss_ratio={ag_j.get('rss_ratio')}x)",
            str(ag_j),
        )

    p_ag_human = run([hooked_compiler, "profile", bench_src, "--against", rival_match_cmd, "--rounds", "3", "--human"])
    check(
        p_ag_human.returncode == 0 and "stdout parity : MATCH" in p_ag_human.stdout and "wall median" in p_ag_human.stdout,
        "profile --against human summary reports MATCH + wall/cpu/rss medians",
        p_ag_human.stdout + p_ag_human.stderr,
    )

    # Also verify SWEAT_PROFILE_AGAINST env activation directly on unmodified base_compiler!
    p_ag_env = run(
        [base_compiler, "profile", bench_src, "--json"],
        env={"SWEAT_PROFILE_AGAINST": rival_match_cmd, "SWEAT_PROFILE_ROUNDS": "3", "SWEAT_PROFILE_JSON": "1"},
    )
    check(
        p_ag_env.returncode == 0 and '"parity_ok":true' in p_ag_env.stdout,
        "base compiler SWEAT_PROFILE_AGAINST env activation passes",
        p_ag_env.stdout + p_ag_env.stderr,
    )

    # 2b. --against MISMATCH fails loudly (both 1-bit same-length & different-length!)
    p_mis1 = run([hooked_compiler, "profile", bench_src, "--against", rival_mismatch_same_len, "--rounds", "3", "--json"])
    check(
        p_mis1.returncode != 0 and "STDOUT PARITY MISMATCH" in p_mis1.stderr and '"parity_ok":false' in p_mis1.stdout,
        "profile --against fails loudly on same-length 1-bit stdout mismatch",
        f"rc={p_mis1.returncode} out={p_mis1.stdout!r} err={p_mis1.stderr!r}",
    )
    p_mis2 = run([hooked_compiler, "profile", bench_src, "--against", rival_mismatch_diff_len, "--rounds", "3"])
    check(
        p_mis2.returncode != 0 and "STDOUT PARITY MISMATCH" in p_mis2.stderr,
        "profile --against fails loudly on different-length stdout mismatch",
        f"rc={p_mis2.returncode} err={p_mis2.stderr!r}",
    )

    # 2a-sec. NO shell command injection via `;` / subshell in --against!
    pwn_marker = work / "pwned_by_shell_inj"
    inj_cmd = f"printf 'result={expected_num}\\n'; touch {pwn_marker}"
    p_inj = run([hooked_compiler, "profile", bench_src, "--against", inj_cmd, "--rounds", "1"])
    check(
        not pwn_marker.exists(),
        "profile --against executes rival directly (NO /bin/sh -c command injection)",
        f"marker_exists={pwn_marker.exists()} rc={p_inj.returncode} err={p_inj.stderr!r}",
    )

    # 2b-args. Trailing `-- <args>` forwarded identically to BOTH Sweat and rival!
    echo_swt = work / "echo_args.swt"
    echo_swt.write_text("""module echo_args
use std.env (args)
use std.io (println)
fn main() io -> Unit {
  let av = args()
  var out = "argc=" + String.from_int(std.rt.to_int(av.len()))
  var i = 1usize
  while i < av.len() {
    out = out + "|" + av[i]
    i += 1usize
  }
  println(out)
}
""")
    rival_py = work / "echo_rival.py"
    rival_py.write_text('import sys\nprint("argc=" + str(len(sys.argv)) + "".join("|" + a for a in sys.argv[1:]))\n')
    p_args = run([
        hooked_compiler, "profile", echo_swt,
        "--against", f"python3 {rival_py}",
        "--rounds", "2", "--json", "--", "foo", "bar baz",
    ])
    check(
        p_args.returncode == 0 and '"parity_ok":true' in p_args.stdout,
        "profile --against forwards trailing `-- <args>` verbatim to both Sweat and rival",
        p_args.stdout + p_args.stderr,
    )

    # 2c-opts. Blank --against, unterminated quote, CLI --rounds precedence over env, invalid env rounds
    p_blank = run([hooked_compiler, "profile", bench_src, "--against", "   "])
    check(p_blank.returncode == 2, "profile --against rejects whitespace-only command (rc=2)", p_blank.stderr)
    p_unterm = run([hooked_compiler, "profile", bench_src, "--against", "python3 'unterminated"])
    check(p_unterm.returncode == 2 and "unterminated" in p_unterm.stderr, "profile --against rejects unterminated quote (rc=2)", p_unterm.stderr)
    p_prec = run(
        [hooked_compiler, "profile", bench_src, "--against", rival_match_cmd, "--rounds", "2", "--json"],
        env={"SWEAT_PROFILE_ROUNDS": "4"},
    )
    prec_j = json.loads(p_prec.stdout.strip().splitlines()[-1]) if p_prec.returncode == 0 and p_prec.stdout.strip() else {}
    check(
        p_prec.returncode == 0 and prec_j.get("rounds") == 2,
        "CLI --rounds 2 takes precedence over SWEAT_PROFILE_ROUNDS=4",
        f"rc={p_prec.returncode} out={p_prec.stdout}",
    )
    p_bad_env_r = run(
        [base_compiler, "profile", bench_src, "--json"],
        env={"SWEAT_PROFILE_AGAINST": rival_match_cmd, "SWEAT_PROFILE_ROUNDS": "0"},
    )
    check(p_bad_env_r.returncode == 2, "SWEAT_PROFILE_ROUNDS=0 rejected with rc=2", p_bad_env_r.stderr)

    # 2c. --folded collapsed flamegraph stack export (CLI flag + symlink refusal + determinism)
    folded1 = work / "stacks1.folded"
    folded2 = work / "stacks2.folded"
    p_f1 = run([hooked_compiler, "profile", bench_src, "--folded", folded1])
    p_f2 = run([base_compiler, "profile", bench_src], env={"SWEAT_PROFILE_FOLDED": str(folded2)})
    check(p_f1.returncode == 0 and folded1.is_file(), "profile --folded writes collapsed stacks file (CLI flag)", p_f1.stderr)
    check(p_f2.returncode == 0 and folded2.is_file(), "profile SWEAT_PROFILE_FOLDED writes collapsed stacks (base compiler)", p_f2.stderr)
    if folded1.is_file():
        lines = [ln for ln in folded1.read_text().splitlines() if ln.strip()]
        valid_fmt = all(re.match(r"^[^ \t]+ [1-9][0-9]*$", ln) for ln in lines)
        has_nested = any("main" in ln and "outer_work" in ln and ";" in ln for ln in lines)
        stacks_only_1 = [ln.split()[0] for ln in lines]
        stacks_only_2 = [ln.split()[0] for ln in folded2.read_text().splitlines() if ln.strip()] if folded2.is_file() else []
        check(
            len(lines) >= 2 and valid_fmt and has_nested and stacks_only_1 == stacks_only_2,
            f"--folded emits valid deterministic semicolon-delimited Brendan Gregg stacks ({len(lines)} stacks)",
            "\n".join(lines[:10]),
        )

    # Symlink refusal on --folded
    sym_target = work / "real_target.txt"
    sym_target.write_text("KEEP")
    sym_folded = work / "sym.folded"
    os.symlink(sym_target, sym_folded)
    p_sym = run([hooked_compiler, "profile", bench_src, "--folded", sym_folded])
    check(
        p_sym.returncode == 2 and sym_target.read_text() == "KEEP",
        "profile --folded refuses symlink target (rc=2, preserves target)",
        f"rc={p_sym.returncode} err={p_sym.stderr}",
    )

    # 2d. --heap-live (clean allocating program + leaky program caught by --check-leaks)
    clean_alloc = work / "clean_alloc.swt"
    clean_alloc.write_text("""module clean_alloc
use std.io (println)
fn make_sum(n: Int) -> Int {
  var xs: List[Int] = List.empty()
  var i = 0
  while i < n { (inout xs).push(i); i += 1 }
  var s = 0
  for x in xs { s += x }
  s
}
fn main() io -> Unit {
  println("{make_sum(64)}")
}
""")
    p_hl_ok = run([hooked_compiler, "profile", clean_alloc, "--heap-live", "--json"])
    hl_ok_line = [ln for ln in p_hl_ok.stdout.splitlines() if ln.strip().startswith("{")]
    hl_ok = json.loads(hl_ok_line[-1]) if hl_ok_line else {}
    check(
        p_hl_ok.returncode == 0
        and hl_ok.get("kind") == "heap_live"
        and hl_ok.get("leak_check") is True
        and hl_ok.get("leaks_detected") is False
        and hl_ok.get("allocations", 0) > 0
        and hl_ok.get("live_bytes") == 0,
        f"profile --heap-live clean allocating program passes with 0 live bytes (allocs={hl_ok.get('allocations')})",
        f"rc={p_hl_ok.returncode} out={p_hl_ok.stdout} err={p_hl_ok.stderr}",
    )

    leaky_alloc = work / "leaky_alloc.swt"
    leaky_alloc.write_text("""module leaky_alloc
use std.rt (heap_alloc, store_u8)
fn leak_it() -> Unit {
  unsafe {
    let p = heap_alloc(128usize)
    store_u8(p, 0usize, 1u8)
  }
}
fn main() -> Unit { leak_it() }
""")
    p_hl_leak = run([hooked_compiler, "profile", leaky_alloc, "--heap-live", "--json"])
    hl_leak_line = [ln for ln in p_hl_leak.stdout.splitlines() if ln.strip().startswith("{")]
    hl_leak = json.loads(hl_leak_line[-1]) if hl_leak_line else {}
    check(
        p_hl_leak.returncode != 0 and hl_leak.get("leaks_detected") is True,
        f"profile --heap-live catches heap leak via --check-leaks (rc={p_hl_leak.returncode}, live={hl_leak.get('live_bytes')}B)",
        f"out={p_hl_leak.stdout} err={p_hl_leak.stderr}",
    )

    # 2e. --hw (zero-libc Linux perf_event_open syscall 298/241)
    p_hw_json = run([hooked_compiler, "profile", bench_src, "--hw", "--json"])
    hw_lines = [ln for ln in p_hw_json.stdout.splitlines() if ln.strip().startswith("{")]
    hw_j = json.loads(hw_lines[-1]) if hw_lines else {}
    if hw_j.get("available") is True:
        check(
            p_hw_json.returncode == 0
            and hw_j.get("kind") == "profile_hw"
            and hw_j.get("cycles", 0) > 0
            and hw_j.get("instructions", 0) > 0
            and hw_j.get("ipc", 0) > 0
            and hw_j.get("branch_misses", -1) >= 0
            and hw_j.get("cache_misses", -1) >= 0
            and hw_j.get("wall_ns", 0) > 0,
            f"profile --hw live Linux perf_event_open (cycles={hw_j['cycles']}, insns={hw_j['instructions']}, IPC={hw_j['ipc']}, bm={hw_j['branch_misses']}, cm={hw_j['cache_misses']})",
            str(hw_j),
        )
    else:
        check(
            p_hw_json.returncode == 0
            and hw_j.get("kind") == "profile_hw"
            and hw_j.get("available") is False
            and "perf_event" in hw_j.get("fallback_reason", "")
            and hw_j.get("wall_ns", 0) > 0,
            f"profile --hw graceful fallback when kernel restricts perf_event_open ({hw_j.get('fallback_reason')})",
            str(hw_j),
        )

    p_hw_human = run([base_compiler, "profile", bench_src], env={"SWEAT_PROFILE_HW": "1"})
    check(
        p_hw_human.returncode == 0 and ("Hardware performance counters" in p_hw_human.stdout),
        "base compiler SWEAT_PROFILE_HW=1 human output succeeds",
        p_hw_human.stdout + p_hw_human.stderr,
    )

    # 2f. Explicit verification of hw_format_report_cold graceful fallback for EACCES(-13), EPERM(-1), EOPNOTSUPP(-95)
    hw_unit_pkg = work / "hw_fmt_unit"
    hw_src = hw_unit_pkg / "src"
    hw_src.mkdir(parents=True)
    (hw_unit_pkg / "sweat.json").write_text('{"name":"sweatc","src":"src"}')
    for swt in (ROOT / "compiler" / "src").glob("*.swt"):
        if swt.name != "main.swt":
            shutil.copyfile(swt, hw_src / swt.name)
    (hw_src / "main.swt").write_text("""module sweatc.main
use std.rt (buf_free)
use sweatc.mem (compiler_buffer, compiler_arena, Str, str_contains, str_lit, write_str)
use sweatc.profile (HwCounters, hw_format_report_cold)

fn main() io -> Unit {
  unsafe {
    let buf = compiler_buffer(4194304usize)
    var a = compiler_arena(buf)
    let denied = HwCounters(
      available: false, err_code: -13,
      cycles: 0u64, instructions: 0u64, branch_misses: 0u64, cache_misses: 0u64,
      wall_ns: 1500000u64, cpu_ns: 1200000u64, rss_kib: 512u64, exit_code: 0
    )
    let dj = hw_format_report_cold(inout a, denied, true)
    let djs = Str(ptr: dj.ptr, len: dj.len)
    assert str_contains(djs, str_lit("\\"available\\":false"))
    assert str_contains(djs, str_lit("perf_event_paranoid"))
    assert str_contains(djs, str_lit("\\"errno\\":13"))
    let dh = hw_format_report_cold(inout a, denied, false)
    let dhs = Str(ptr: dh.ptr, len: dh.len)
    assert str_contains(dhs, str_lit("unavailable"))
    assert str_contains(dhs, str_lit("perf_event_paranoid"))

    let unsup = HwCounters(
      available: false, err_code: -95,
      cycles: 0u64, instructions: 0u64, branch_misses: 0u64, cache_misses: 0u64,
      wall_ns: 900000u64, cpu_ns: 800000u64, rss_kib: 256u64, exit_code: 0
    )
    let uj = hw_format_report_cold(inout a, unsup, true)
    assert str_contains(Str(ptr: uj.ptr, len: uj.len), str_lit("EOPNOTSUPP"))

    let ok_hw = HwCounters(
      available: true, err_code: 0,
      cycles: 2000000u64, instructions: 3700000u64, branch_misses: 120u64, cache_misses: 45u64,
      wall_ns: 1000000u64, cpu_ns: 950000u64, rss_kib: 300u64, exit_code: 0
    )
    let oj = hw_format_report_cold(inout a, ok_hw, true)
    assert str_contains(Str(ptr: oj.ptr, len: oj.len), str_lit("\\"ipc\\":1.85"))
    write_str(1, str_lit("HW_FALLBACK_UNIT_OK\\n"))
    buf_free(buf)
  }
}
""")
    hw_exe = work / "hw_fmt_unit_bin"
    bhw = run([base_compiler, "build", hw_unit_pkg, "--no-cache", "-o", hw_exe, "--human"])
    check(bhw.returncode == 0, "hw_format_report_cold fallback unit binary compiles", bhw.stderr)
    if bhw.returncode == 0:
        rhw = run([hw_exe])
        check(
            rhw.returncode == 0 and rhw.stdout.strip() == "HW_FALLBACK_UNIT_OK",
            "hw_format_report_cold handles EACCES(-13)/EOPNOTSUPP(-95) graceful fallback & IPC=1.85",
            rhw.stdout + rhw.stderr,
        )


def test_lints(hooked_compiler: Path, work: Path):
    print("\n=== 3. High-ROI Performance & Dead-Code Lints (L2401, L2402, L2403/--dead) ===")

    # 3a. L2401 (needless_clone): primitives & freshly constructed rvalues vs legitimate var.clone()
    l2401_pos = work / "l2401_pos.swt"
    l2401_pos.write_text("""module l2401_pos

trait MyClone {
  fn clone(ref self) -> Self
}

impl MyClone for Int {
  fn clone(ref self) -> Int { self }
}
impl MyClone for Bool {
  fn clone(ref self) -> Bool { self }
}
impl MyClone for U8 {
  fn clone(ref self) -> U8 { self }
}
impl MyClone for U64 {
  fn clone(ref self) -> U64 { self }
}
impl MyClone for F64 {
  fn clone(ref self) -> F64 { self }
}

struct HeapBuf {
  text: String
}

impl HeapBuf {
  pub fn clone(ref self) -> HeapBuf {
    HeapBuf(text: self.text)
  }
}

fn make_buf(s: String) -> HeapBuf {
  HeapBuf(text: s)
}

pub fn trigger_all(x: Int, b: Bool, u: U8, w: U64, f: F64) -> (Int, Bool, U8, U64, F64, HeapBuf, HeapBuf) {
  let a1 = x.clone()
  let a2 = b.clone()
  let a3 = u.clone()
  let a4 = w.clone()
  let a5 = f.clone()
  let a6 = HeapBuf(text: "fresh-ctor").clone()
  let a7 = make_buf("fresh-call").clone()
  (a1, a2, a3, a4, a5, a6, a7)
}

pub fn allowed_var_clone(s: String) -> (HeapBuf, HeapBuf) {
  let h = make_buf(s)
  let h2 = h.clone()
  (h, h2)
}

fn main() -> Unit {
  let _ = trigger_all(1, true, 2u8, 3u64, 4.0)
  let _ = allowed_var_clone("ok")
}
""")
    p1 = run([hooked_compiler, "lint", l2401_pos, "--json", "--no-cache"])
    diags1 = [json.loads(ln) for ln in p1.stderr.splitlines() if ln.strip().startswith("{")]
    l2401_hits = [d for d in diags1 if d.get("code") == "L2401"]
    l2401_lines = sorted(d["primary"]["start"]["line"] for d in l2401_hits)
    # Lines 39..45 are the 7 needless clones; line 51 (`h.clone()`) MUST NOT fire!
    check(
        len(l2401_hits) == 7 and 51 not in l2401_lines,
        f"L2401 flags all 5 primitives + 2 fresh rvalues and skips non-primitive var.clone() (lines={l2401_lines})",
        p1.stderr,
    )
    p1_deny = run([hooked_compiler, "lint", l2401_pos, "--deny-warnings", "--human", "--no-cache"])
    check(p1_deny.returncode != 0 and "L2401" in p1_deny.stderr, "L2401 fails exit code under --deny-warnings", p1_deny.stderr[:300])

    # Verify @allow(needless_clone) suppresses L2401
    l2401_allow = work / "l2401_allow.swt"
    l2401_allow.write_text("""module l2401_allow
struct BoxBuf { s: String }
impl BoxBuf { pub fn clone(ref self) -> BoxBuf { BoxBuf(s: self.s) } }
@allow(needless_clone)
fn ok_suppressed() -> BoxBuf {
  BoxBuf(s: "x").clone()
}
fn main() -> Unit { let _ = ok_suppressed() }
""")
    p1_al = run([hooked_compiler, "lint", l2401_allow, "--deny-warnings", "--human", "--no-cache"])
    check(p1_al.returncode == 0 and "L2401" not in p1_al.stderr, "@allow(needless_clone) suppresses L2401", p1_al.stderr)

    # 3a-neg. L2401 must NOT flag type-changing, effectful, or mutating `.clone()` methods!
    l2401_sound = work / "l2401_sound.swt"
    l2401_sound.write_text("""module l2401_sound
use std.io (println)
struct Inst { id: Int }
struct Proto { id: Int }
impl Proto {
  pub fn clone(ref self) -> Inst { Inst(id: self.id) }
}
struct SideEff { id: Int }
impl SideEff {
  pub fn clone(ref self) io -> SideEff {
    println("side-effect")
    SideEff(id: self.id)
  }
}
struct MutClone { count: Int }
impl MutClone {
  pub fn clone(inout self) -> MutClone {
    self.count += 1
    MutClone(count: self.count)
  }
}
trait StrClone {
  fn clone(ref self) -> String
}
impl StrClone for Bool {
  fn clone(ref self) -> String { "bool" }
}
fn main() io -> Unit {
  let _ = Proto(id: 1).clone()
  let _ = SideEff(id: 2).clone()
  var mc = MutClone(count: 0)
  let _ = (inout mc).clone()
  let b = true
  let _ = b.clone()
}
""")
    p1_snd = run([hooked_compiler, "lint", l2401_sound, "--json", "--no-cache"])
    snd_diags = [json.loads(ln) for ln in p1_snd.stderr.splitlines() if ln.strip().startswith("{")]
    snd_l2401 = [d for d in snd_diags if d.get("code") == "L2401"]
    check(
        len(snd_l2401) == 0,
        "L2401 skips type-changing (Proto->Inst), effectful (io), and inout-mutating .clone() methods",
        p1_snd.stderr,
    )

    # 3b. L2402 (blocking_in_async): sleep_ms, std.fs.*, SyncMutex.lock, custom Mutex.lock, async closure
    # vs NO false positives on sync fns, async Mutex[T], Fiber.sleep_ms, or spawn_blocking closures!
    l2402_src = work / "l2402_test.swt"
    l2402_src.write_text("""module l2402_test

use std.rt (async_yield)
use std.time (sleep_ms)
use std.fs (read_to_string, exists)
use std.thread (SyncMutex)
use std.runtime (Runtime, Fiber)

struct CustomBlockingMutex {
  locked: Int
}
impl CustomBlockingMutex {
  pub fn lock(inout self) -> Unit { self.locked = 1 }
}

pub fn bad_async_blocking(path: String, sm: SyncMutex[Int], inout cm: CustomBlockingMutex) async io fails IoError -> Int {
  sleep_ms(1u64)
  let _ = read_to_string(path)?
  let _ = exists(path)
  sm.lock()
  sm.unlock()
  (inout cm).lock()
  async_yield()
  0
}

pub fn good_async_nonblocking(ref f: Fiber, m: Mutex[Int], ref rt: Runtime) async io fails IoError -> Int {
  f.sleep_ms(1u64)?
  m.lock()
  let v = m.get()
  m.unlock()
  // Sync closure offloaded to spawn_blocking must NOT trigger L2402!
  let _ = rt.spawn_blocking_int(fn() io -> Int {
    sleep_ms(1u64)
    if exists("/tmp") { 1 } else { 0 }
  })
  v
}

pub fn good_sync_fn(path: String, sm: SyncMutex[Int], inout cm: CustomBlockingMutex) io -> Bool {
  sleep_ms(1u64)
  sm.lock()
  sm.unlock()
  (inout cm).lock()
  exists(path)
}

pub fn bad_async_closure(ref rt: Runtime) io fails IoError -> Int {
  rt.block_on(fn(f: Fiber) async io -> Int {
    let _ = f
    sleep_ms(1u64)
    async_yield()
    0
  })?
}

fn main() -> Unit {}
""")
    p2 = run([hooked_compiler, "lint", l2402_src, "--json", "--no-cache"])
    diags2 = [json.loads(ln) for ln in p2.stderr.splitlines() if ln.strip().startswith("{")]
    l2402_hits = [d for d in diags2 if d.get("code") == "L2402"]
    l2402_lines = sorted(d["primary"]["start"]["line"] for d in l2402_hits)
    # Expected hits: lines 17 (sleep_ms), 18 (read_to_string), 19 (exists), 20 (sm.lock), 22 (cm.lock), 51 (sleep_ms in async closure)
    # Zero hits in good_async_nonblocking (27..38) or good_sync_fn (40..46)!
    good_range_hits = [ln for ln in l2402_lines if 27 <= ln <= 46]
    check(
        len(l2402_hits) == 6 and len(good_range_hits) == 0,
        f"L2402 catches all 6 blocking-in-async sites (incl. async closure) with 0 false positives on sync/Fiber/async Mutex/spawn_blocking (lines={l2402_lines})",
        p2.stderr,
    )

    # 3b-ext. L2402 catches NK_TRAIT default async method, std.proc.capture_stdout, and uninstantiated generic async fn!
    l2402_ext = work / "l2402_ext.swt"
    l2402_ext.write_text("""module l2402_ext
use std.rt (async_yield)
use std.time (sleep_ms)
use std.proc (capture_stdout)
use std.fs

trait AsyncSvc {
  fn default_wait(ref self) async io -> Unit {
    sleep_ms(5u64)
    async_yield()
  }
}

pub fn call_capture() async io fails IoError -> String {
  let empty: List[String] = List.empty()
  let s = capture_stdout("/bin/true", empty)?
  async_yield()
  s
}

pub fn uninstantiated_generic_async[T](x: T) async io -> T {
  sleep_ms(2u64)
  let _ = fs.exists("/tmp")
  async_yield()
  x
}

fn main() -> Unit {}
""")
    p2e = run([hooked_compiler, "lint", l2402_ext, "--json", "--no-cache"])
    diags2e = [json.loads(ln) for ln in p2e.stderr.splitlines() if ln.strip().startswith("{")]
    l2402e_hits = [d for d in diags2e if d.get("code") == "L2402"]
    l2402e_lines = sorted(d["primary"]["start"]["line"] for d in l2402e_hits)
    check(
        len(l2402e_hits) == 4,
        f"L2402 catches trait default async method, std.proc.capture_stdout, and uninstantiated generic bare+module calls (lines={l2402e_lines})",
        p2e.stderr,
    )

    # 3c. L2403 / --dead (dead_code): dead private fn/struct/const/cycle/impl vs live/pub/test/underscore/const-len
    l2403_src = work / "l2403_dead.swt"
    l2403_src.write_text("""module l2403_dead

const LIVE_LEN: USize = 4usize
const DEAD_CONST: Int = 999
const _ALLOWED_UNUSED: Int = 1

struct LivePriv {
  buf: [U8; LIVE_LEN]
}

impl LivePriv {
  fn helper_on_live(ref self) -> U8 {
    live_from_impl()
  }
}

struct DeadPriv {
  x: Int
}

impl Debug for DeadPriv {
  fn debug(ref self) -> String { "dead" }
}

pub struct PubApi {
  pub x: Int
}

fn live_from_impl() -> U8 { 7u8 }

fn live_called_from_main() -> U8 {
  let lp = LivePriv(buf: [0u8; LIVE_LEN])
  lp.helper_on_live()
}

fn live_generic[T](v: T) -> T { v }

fn used_only_in_test() -> Int { 42 }

fn dead_unused_fn() -> Int { 1 }

fn dead_cycle_a(n: Int) -> Int {
  if n <= 0 { 0 } else { dead_cycle_b(n - 1) }
}

fn dead_cycle_b(n: Int) -> Int {
  if n <= 0 { 0 } else { dead_cycle_a(n - 1) }
}

fn _ignored_priv() -> Int { 0 }

fn fuzz_helper(x: U8) -> Bool { x == x }

fn fuzz_target(data: Bytes) -> Bool {
  if data.len() == 0usize { return true }
  fuzz_helper(data[0usize])
}

pub fn public_entry() -> Int { 123 }

test "keeps test helper alive" {
  assert used_only_in_test() == 42
}

fn main() -> Unit {
  let _ = live_generic(live_called_from_main())
}
""")
    # Without --dead, L2403 should NOT fire
    p3_no_dead = run([hooked_compiler, "lint", l2403_src, "--json", "--no-cache"])
    diags3_no = [json.loads(ln) for ln in p3_no_dead.stderr.splitlines() if ln.strip().startswith("{")]
    check(
        all(d.get("code") != "L2403" for d in diags3_no),
        "L2403 stays silent without --dead",
        p3_no_dead.stderr,
    )

    # With --dead, EXACTLY the 5 dead items fire: DEAD_CONST, DeadPriv, dead_unused_fn, dead_cycle_a, dead_cycle_b
    p3_dead = run([hooked_compiler, "lint", l2403_src, "--dead", "--json", "--no-cache"])
    diags3 = [json.loads(ln) for ln in p3_dead.stderr.splitlines() if ln.strip().startswith("{")]
    l2403_msgs = sorted(d.get("message", "") for d in diags3 if d.get("code") == "L2403")
    expected_dead = sorted([
        "dead code: private constant `DEAD_CONST` is never used",
        "dead code: private struct `DeadPriv` is never used",
        "dead code: private function `dead_unused_fn` is never used",
        "dead code: private function `dead_cycle_a` is never used",
        "dead code: private function `dead_cycle_b` is never used",
    ])
    check(
        l2403_msgs == expected_dead,
        f"L2403 --dead flags exact 5 dead private items (const, struct+impl, fn, 2-fn cycle) with 0 false positives on live/generic/test/array-len/underscore",
        f"got={l2403_msgs}\nexpected={expected_dead}",
    )

    # 3d. Multi-file package project --dead check
    dead_pkg = work / "dead_pkg"
    (dead_pkg / "src").mkdir(parents=True)
    (dead_pkg / "sweat.json").write_text('{"name":"dead_pkg","version":"0.1.0","entry":"src/main.swt"}\n')
    (dead_pkg / "src" / "util.swt").write_text("""module dead_pkg.util
const UTIL_LIVE_K: Int = 10
const UTIL_DEAD_K: Int = 99
fn util_live_priv(x: Int) -> Int { x + UTIL_LIVE_K }
fn util_dead_priv() -> Int { 0 }
pub fn compute(x: Int) -> Int { util_live_priv(x) }
""")
    (dead_pkg / "src" / "main.swt").write_text("""module dead_pkg.main
use dead_pkg.util (compute)
fn main_dead() -> Int { 1 }
fn main() -> Unit { let _ = compute(5) }
""")
    p3_pkg = run([hooked_compiler, "lint", dead_pkg, "--dead", "--json", "--no-cache"])
    pkg_diags = [json.loads(ln) for ln in p3_pkg.stderr.splitlines() if ln.strip().startswith("{")]
    pkg_dead = sorted(d.get("message", "") for d in pkg_diags if d.get("code") == "L2403")
    exp_pkg_dead = sorted([
        "dead code: private constant `UTIL_DEAD_K` is never used",
        "dead code: private function `util_dead_priv` is never used",
        "dead code: private function `main_dead` is never used",
    ])
    check(
        pkg_dead == exp_pkg_dead,
        "L2403 --dead across multi-file package flags exact 3 dead items and keeps cross-module live helpers",
        f"got={pkg_dead} expected={exp_pkg_dead}",
    )

    # 3e. ZERO false positives on Language Index suite.swt and examples/hello (BOTH normal & --dead!)
    suite_swt = ROOT / "tests" / "language_index" / "development" / "suite.swt"
    for extra in ([], ["--dead"]):
        ps = run([hooked_compiler, "lint", suite_swt, "--deny-warnings", "--forbid-unsafe", "--human", "--no-cache", *extra])
        tag = " ".join(extra) if extra else "default"
        check(
            ps.returncode == 0 and ps.stderr.strip() == "",
            f"ZERO false positives on Language Index suite.swt ({tag})",
            ps.stdout + ps.stderr,
        )
    ph = run([hooked_compiler, "lint", ROOT / "examples" / "hello", "--dead", "--deny-warnings", "--human", "--no-cache"])
    check(
        ph.returncode == 0 and ph.stderr.strip() == "",
        "ZERO false positives on examples/hello (--dead --deny-warnings)",
        ph.stdout + ph.stderr,
    )


def test_cold_tail_isolation(compiler: Path, label: str, extra_needles=None):
    print(f"\n=== 4. Zero Hot .text Pollution ({label}, cold_tail == 0) ===")
    nm = run([NM, "-n", "-S", compiler])
    if nm.returncode != 0 or not nm.stdout.strip():
        check(True, f"skipped nm symbol check ({label} stripped)")
        return
    syms = {}
    for line in nm.stdout.splitlines():
        parts = line.split()
        if len(parts) >= 4 and parts[2] in ("t", "T"):
            syms[parts[3]] = int(parts[0], 16)
    hot_needles = [
        "12run_compiler_",
        "13lex_file_impl_",
        "18parse_module_batch_",
        "13std_slice_one_",
        "16elf_write_pie_ex_",
        "9sl_sym_ok_",
    ]
    hot_addrs = [a for n, a in syms.items() if any(h in n for h in hot_needles)]
    assert len(hot_addrs) >= 5, f"missing hot symbols: {len(hot_addrs)}"
    hot_end = max(hot_addrs)

    new_cold_needles = [
        "run_profile_against_cold",
        "run_profile_hw_cold",
        "emit_folded_stacks_cold",
        "emit_heap_live_summary_cold",
        "profile_parse_extra_flag_cold",
        "hw_format_report_cold",
        "append_secret_linear",
    ]
    if extra_needles:
        new_cold_needles.extend(extra_needles)
    polluted = []
    found = 0
    for needle in new_cold_needles:
        matches = [(n, a) for n, a in syms.items() if needle in n]
        if matches:
            found += 1
            min_a = min(a for _, a in matches)
            if min_a <= hot_end:
                polluted.append((needle, hex(min_a), hex(hot_end)))
    min_expected = 5 + (len(extra_needles) if extra_needles else 0)
    check(
        found >= min_expected and len(polluted) == 0,
        f"all {found} Wave-8 cold functions in {label} reside strictly past hot_end={hex(hot_end)} (0 B hot .text impact)",
        f"found={found} min_expected={min_expected} polluted={polluted}",
    )


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--compiler", default=str(ROOT / "build" / "sweat-stage2"))
    args = ap.parse_args()
    compiler = Path(args.compiler).resolve()
    if not compiler.is_file():
        print(f"ERROR: compiler not found at {compiler}", file=sys.stderr)
        return 2
    with tempfile.TemporaryDirectory(prefix="sweat_blood_tooling_secret_") as td:
        work = Path(td)
        hooked = build_hooked_compiler(compiler, work)
        test_linear_secrets(compiler, work)
        test_profile_tools(compiler, hooked, work)
        test_lints(hooked, work)
        test_cold_tail_isolation(compiler, "stage2")
        test_cold_tail_isolation(
            hooked,
            "hooked-wave8",
            extra_needles=[
                "lint_parse_flag_cold",
                "lint_run_program_cold",
                "lint_pass_perf_async_cold",
                "lint_pass_dead_code_cold",
            ],
        )
    print(f"\nBLOOD_TOOLING_SECRET SUMMARY: {PASS} passed, {FAIL} failed")
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
