#!/usr/bin/env python3
"""Comprehensive end-to-end, security, and live libcrypto FFI test suite for
Entrypoint Crypto Provider Dependency Injection (`effect Crypto` + scoped
thread-safe provider dispatch + OpenSSL / AWS-LC EVP backend in `std.pqc`,
`std.tls`, and `packages/net-async`).

Covers:
  1. Compiler, zero-libc & binary invariants:
     - `examples/hello --release --strip` exact 840 B (x86-64) / 792 B (AArch64),
       0 PT_INTERP, 0 RWX, NX PT_GNU_STACK.
     - `cold_tail == 0` on compiler binary (all crypto DI stdlib emitters strictly
       in cold tail > hot_end, or split RX PT_LOAD on stripped binary).
     - Default zero-libc binary using `std.pqc` + `effect Crypto` + `with_native_crypto`
       has 0 PT_INTERP, 0 RWX, NX stack, and 0 libcrypto / EVP symbol references.
     - Cross-target `@forbid(unsafe)` parity: x86_64-linux, aarch64-linux (QEMU),
       and wasm32 (Node WASI).
  2. Static `E0801` effect soundness & custom `@forbid(unsafe)` audit `handle` provider:
     - Unhandled `Crypto` effect rejected statically with `E0801`.
     - Pure `fn(...) Crypto -> ...` runs under custom `handle { ... } with Crypto { ... }`
       without `io`, intercepting all primitives and composing with `std.caps` + `std.alloc`.
  3. Strict fail-closed invariants (zero silent fallback):
     - Default build rejects `awslc` & `openssl` (both `try_*` returning `Err(CryptoError)`
       and `with_*` / `set_default_crypto_provider` panicking loudly).
     - Cross-feature isolation: `--features openssl-crypto` still rejects `awslc`
       fail-closed; `--features awslc` still rejects `openssl` fail-closed.
  4. Full RFC vector parity: native Sweat == live `libcrypto` EVP under BOTH
     `--features openssl-crypto --link-c -lcrypto` AND `--features awslc --link-c -lcrypto`
     across BOTH `effect Crypto` AND transparent `std.pqc.*` callers:
     - SHA-256, SHA-384, SHA-512 (empty, short, multi-block)
     - HMAC-SHA256, HMAC-SHA384, HMAC-SHA512 (RFC 4231 + empty + >block-size key)
     - HKDF-SHA256, HKDF-SHA384, HKDF-SHA512 (RFC 5869 TC1 & TC3)
     - AES-128-GCM & AES-256-GCM (NIST vectors, empty PT/AAD combos, 8 KiB payload,
       cross-decrypt native <-> EVP)
     - ChaCha20-Poly1305 (RFC 8439 §2.8.2 vector, empty PT, 4 KiB payload, cross-decrypt)
     - X25519 (RFC 7748 Alice/Bob + low-order point rejection -> `.none`)
     - Ed25519 (RFC 8032 TV1-TV3, cross-verify native <-> EVP, malleable S+L rejection)
     - CSPRNG `random_bytes` (0-len empty, distinct non-zero samples)
     - `CryptoProviderStats` proof: `evp_backend_calls > 0`, `native_backend_calls == 0`.
  5. AEAD tamper rejection, tag-first / zeroized failure, & 0 heap/CTX leaks:
     - Bit-flip tag/CT/AAD/nonce, wrong key, and truncated `< 16 B` inputs rejected across
       AES-128-GCM, AES-256-GCM, and ChaCha20-Poly1305 under live `libcrypto`.
     - Stress loop verifying `heap_live_count() == 0` AND `sweat test --check-leaks`.
  6. Nested scoping, error/early-return restoration, entrypoint default, & multi-threaded
     isolation:
     - `with_openssl_crypto` -> nested `with_native_crypto` (normal & `Result.err` early
       return) -> outer `with_openssl_crypto` restored (proven by provider + stats deltas).
     - Concurrent `std.thread.Thread.start` isolation (`with_openssl_crypto` vs
       `with_native_crypto`) and `with_default_crypto_provider` inheritance by worker threads.
  7. Live TLS 1.3 handshake + encrypted record traffic proof (`std.tls` + `packages/net-async`):
     - Live `openssl s_server -tls1_3` (Ed25519 cert, both `TLS_AES_256_GCM_SHA384` and
       `TLS_AES_128_GCM_SHA256`, >16 KiB multi-record transfer) inside
       `with_openssl_crypto_stats` AND `with_awslc_crypto_stats`, proving via
       `CryptoProviderStats` that handshake & application record crypto executed inside
       `libcrypto` (`evp_backend_calls > 15`, `native_backend_calls == 0`).
     - Live `packages/net-async` `FiberTlsListener` + `FiberTlsStream` loopback handshake
       & encrypted echo on `fibers.Runtime` inside `with_default_crypto_provider(.openssl)`
       proving transparent `net-async` routing through `libcrypto` with zero API changes.
"""

import argparse
import ctypes
import hashlib
import hmac as py_hmac
import json
import os
from pathlib import Path
import platform
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
from elf_checks import assert_zero_libc_pie

NM = shutil.which("nm") or "/usr/bin/nm"
READELF = shutil.which("readelf") or "/usr/bin/readelf"
QEMU_A64 = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")
NODE = shutil.which("node")
OPENSSL = shutil.which("openssl")

PASS = 0
FAIL = 0


def check(cond: bool, name: str, detail: str = "") -> None:
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  [PASS] {name}")
    else:
        FAIL += 1
        print(f"  [FAIL] {name}")
        if detail:
            print(f"         {detail}")


def run_cmd(cmd, timeout=90, cwd=None):
    return subprocess.run(
        [str(c) for c in cmd],
        capture_output=True,
        text=True,
        timeout=timeout,
        cwd=str(cwd) if cwd else None,
    )


def has_libcrypto() -> bool:
    for name in ("libcrypto.so", "libcrypto.so.3", "libcrypto.so.4", "/usr/lib/libcrypto.so"):
        try:
            lib = ctypes.CDLL(name)
            if hasattr(lib, "EVP_Digest") and hasattr(lib, "EVP_aes_256_gcm"):
                return True
        except OSError:
            continue
    return False


def build_and_run(sweat: str, td: str, name: str, src: str, flags=None, expect_rc=0, timeout=60):
    fpath = os.path.join(td, f"{name}.swt")
    bpath = os.path.join(td, f"{name}.bin")
    with open(fpath, "w") as f:
        f.write(src)
    b = run_cmd([sweat, "build", fpath, "--no-cache", "-o", bpath, "--human"] + list(flags or []), timeout=90)
    if b.returncode != 0:
        return False, bpath, "", f"build failed (rc={b.returncode}): {b.stdout}\n{b.stderr}"
    r = run_cmd([bpath], timeout=timeout)
    if expect_rc is not None and r.returncode != expect_rc:
        return False, bpath, r.stdout, f"expected rc={expect_rc}, got rc={r.returncode}; out={r.stdout!r}; err={r.stderr!r}"
    return True, bpath, r.stdout + "\n" + r.stderr, ""


def expect_diag(sweat: str, td: str, name: str, src: str, code: str, needle: str = None) -> None:
    fpath = os.path.join(td, f"{name}.swt")
    with open(fpath, "w") as f:
        f.write(src)
    r = run_cmd([sweat, "check", fpath, "--no-cache", "--json"])
    out = r.stdout + "\n" + r.stderr
    codes = []
    for line in out.splitlines():
        s = line.strip()
        if s.startswith("{"):
            try:
                codes.append(json.loads(s).get("code", ""))
            except json.JSONDecodeError:
                pass
    matched = r.returncode != 0 and code in codes and (needle is None or needle in out)
    check(matched, f"static diag {name} -> {code}", f"rc={r.returncode}, codes={codes}, out={out[:400]!r}")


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


def free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def wait_port(port: int, timeout: float = 4.0) -> bool:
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


def make_ed25519_ca_and_leaf(td: str, prefix: str):
    ca_key = os.path.join(td, f"{prefix}_ca.key")
    ca_cert = os.path.join(td, f"{prefix}_ca.pem")
    srv_key = os.path.join(td, f"{prefix}_srv.key")
    srv_csr = os.path.join(td, f"{prefix}_srv.csr")
    srv_cert = os.path.join(td, f"{prefix}_srv.pem")
    ext_f = os.path.join(td, f"{prefix}_ext.cnf")
    with open(ext_f, "w") as f:
        f.write("subjectAltName=DNS:localhost,IP:127.0.0.1\nbasicConstraints=CA:FALSE\n")
    subprocess.run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", ca_key], check=True, capture_output=True)
    subprocess.run(
        ["openssl", "req", "-new", "-x509", "-key", ca_key, "-out", ca_cert, "-days", "1", "-subj", f"/CN={prefix}-CA"],
        check=True, capture_output=True,
    )
    subprocess.run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", srv_key], check=True, capture_output=True)
    subprocess.run(
        ["openssl", "req", "-new", "-key", srv_key, "-out", srv_csr, "-subj", "/CN=localhost"],
        check=True, capture_output=True,
    )
    subprocess.run(
        ["openssl", "x509", "-req", "-in", srv_csr, "-CA", ca_cert, "-CAkey", ca_key, "-CAcreateserial",
         "-out", srv_cert, "-days", "1", "-extfile", ext_f],
        check=True, capture_output=True,
    )
    return ca_cert, srv_key, srv_cert


# =============================================================================
# Section 1: Compiler, Zero-Libc, Binary Size, cold_tail == 0, & Cross-Target
# =============================================================================

def test_section1_invariants(sweat: str, td: str) -> None:
    print("\n=== Section 1: Zero-Libc, Hello Sizes (840 B / 792 B), cold_tail == 0 & Cross-Target ===")
    hello_dir = str(ROOT / "examples/hello")
    hx64 = os.path.join(td, "hello_x64")
    ha64 = os.path.join(td, "hello_a64")

    b1 = run_cmd([sweat, "build", hello_dir, "--release", "--strip", "--no-cache", "-o", hx64, "--human"])
    b2 = run_cmd([sweat, "build", hello_dir, "--release", "--strip", "--no-cache", "--target", "aarch64-linux", "-o", ha64, "--human"])
    check(b1.returncode == 0 and os.path.getsize(hx64) == 840,
          f"examples/hello x86-64 --release --strip exact 840 B (got {os.path.getsize(hx64) if os.path.exists(hx64) else -1})",
          b1.stderr)
    check(b2.returncode == 0 and os.path.getsize(ha64) == 792,
          f"examples/hello AArch64 --release --strip exact 792 B (got {os.path.getsize(ha64) if os.path.exists(ha64) else -1})",
          b2.stderr)
    ok_x64, err_x64 = assert_zero_libc_pie(hx64)
    ok_a64, err_a64 = assert_zero_libc_pie(ha64)
    check(ok_x64 and ok_a64, "examples/hello x86-64 & AArch64: 0 PT_INTERP, 0 RWX, NX PT_GNU_STACK", f"{err_x64} {err_a64}")

    # cold_tail == 0 on compiler binary
    nm = run_cmd([NM, "-n", "-S", sweat])
    if nm.returncode == 0 and nm.stdout.strip():
        syms = {}
        for line in nm.stdout.splitlines():
            parts = line.split()
            if len(parts) >= 4 and parts[2] in ("t", "T"):
                syms[parts[3]] = int(parts[0], 16)
        hot_needles = ["12run_compiler_", "13lex_file_impl_", "18parse_module_batch_", "13std_slice_one_", "16elf_write_pie_ex_"]
        hot_addrs = [a for n, a in syms.items() if any(h in n for h in hot_needles)]
        hot_end = max(hot_addrs) if hot_addrs else 0
        leaks = []
        found = 0
        for needle in ("append_crypto_di_0", "append_crypto_di_1", "append_crypto_di_2", "stdlib_pqc_crypto2_append", "stdlib_pqc_src", "stdlib_tls_src"):
            matches = [(n, a) for n, a in syms.items() if needle in n]
            found += len(matches)
            for n, a in matches:
                if a <= hot_end:
                    leaks.append(f"{n}@{hex(a)} <= {hex(hot_end)}")
        check(hot_end > 0 and found >= 6 and len(leaks) == 0,
              f"cold_tail == 0 on {os.path.basename(sweat)} ({found} crypto/tls emitters strictly > hot_end {hex(hot_end)})",
              str(leaks))
    else:
        re_ph = run_cmd([READELF, "-lW", sweat])
        rx_loads = [l for l in re_ph.stdout.splitlines() if l.strip().startswith("LOAD") and "R E" in l]
        check(len(rx_loads) >= 2, f"stripped compiler has split hot/cold RX PT_LOAD ({len(rx_loads)} RX segments)")

    # Default zero-libc build using std.pqc + effect Crypto + with_native_crypto has 0 PT_INTERP and 0 libcrypto refs
    default_src = r'''@forbid(unsafe)
module default_zero_libc_crypto_di
use std.io (println)
use std.pqc (
  Crypto, CryptoProviderKind, active_crypto_provider,
  with_native_crypto, with_native_crypto_stats,
  try_with_openssl_crypto, try_with_awslc_crypto,
  sha256_bytes, bytes_to_hex
)
fn work(m: Bytes) Crypto -> Bytes { perform Crypto.sha256(m) }
fn main() io -> Unit {
  let pair = with_native_crypto_stats(fn() { work("abc".as_bytes()) })
  assert bytes_to_hex(pair.0) == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
  assert pair.1.sha256_calls == 1u64
  assert pair.1.native_backend_calls == 1u64
  assert pair.1.evp_backend_calls == 0u64
  assert pair.1.effect_crypto_calls == 1u64
  assert active_crypto_provider() == CryptoProviderKind.native
  assert try_with_openssl_crypto(fn() { 1 }).is_err()
  assert try_with_awslc_crypto(fn() { 1 }).is_err()
  println("ZERO_LIBC_CRYPTO_DI_OK")
}
'''
    ok_d, bpath_d, out_d, err_d = build_and_run(sweat, td, "default_zero_libc", default_src, flags=["--release"])
    check(ok_d and "ZERO_LIBC_CRYPTO_DI_OK" in out_d, "default zero-libc @forbid(unsafe) crypto DI executes cleanly", err_d or out_d)
    if ok_d:
        ok_pie, pie_err = assert_zero_libc_pie(bpath_d)
        check(ok_pie, "default crypto DI binary: 0 PT_INTERP, 0 RWX, NX PT_GNU_STACK", pie_err)
        raw_bin = Path(bpath_d).read_bytes()
        forbidden_syms = [s for s in (b"libcrypto.so", b"EVP_Digest", b"EVP_aes_256_gcm", b"EVP_CIPHER_CTX_new", b"RAND_bytes") if s in raw_bin]
        check(len(forbidden_syms) == 0, "default crypto DI binary contains 0 libcrypto/EVP symbol references", str(forbidden_syms))

    # Cross-target parity: AArch64 (QEMU) and Wasm32 (Node WASI)
    src_path = os.path.join(td, "default_zero_libc.swt")
    a64_bin = os.path.join(td, "xtarget_a64")
    ba = run_cmd([sweat, "build", src_path, "--release", "--no-cache", "--target", "aarch64-linux", "-o", a64_bin, "--human"])
    if ba.returncode == 0 and QEMU_A64:
        ra = run_cmd([QEMU_A64, a64_bin])
        check(ra.returncode == 0 and "ZERO_LIBC_CRYPTO_DI_OK" in ra.stdout, "AArch64 cross-target crypto DI (QEMU)", ra.stderr or ra.stdout)
    else:
        check(ba.returncode == 0, "AArch64 cross-target crypto DI compiles cleanly", ba.stderr)

    wasm_bin = os.path.join(td, "xtarget.wasm")
    bw = run_cmd([sweat, "build", src_path, "--release", "--no-cache", "--target", "wasm32", "-o", wasm_bin, "--human"])
    if bw.returncode == 0 and NODE:
        js = (
            f"const fs=require('fs');const {{WASI}}=require('wasi');"
            f"const b=fs.readFileSync({wasm_bin!r});"
            f"if(!WebAssembly.validate(b))process.exit(2);"
            f"const w=new WASI({{version:'preview1'}});"
            f"const i=new WebAssembly.Instance(new WebAssembly.Module(b),w.getImportObject());"
            f"process.exit(w.start(i)||0);"
        )
        rw = run_cmd([NODE, "--no-warnings", "-e", js])
        check(rw.returncode == 0 and "ZERO_LIBC_CRYPTO_DI_OK" in rw.stdout, "Wasm32 cross-target crypto DI (Node WASI)", rw.stderr or rw.stdout)
    else:
        check(bw.returncode == 0, "Wasm32 cross-target crypto DI compiles cleanly", bw.stderr)


# =============================================================================
# Section 2: Static E0801 Effect Soundness & Custom @forbid(unsafe) Audit Handler
# =============================================================================

def test_section2_effect_soundness_and_custom_handler(sweat: str, td: str) -> None:
    print("\n=== Section 2: Static E0801 Effect Soundness & Custom @forbid(unsafe) Handle Provider ===")
    expect_diag(
        sweat, td, "e0801_undeclared_perform",
        r'''module e0801_test1
use std.pqc (Crypto)
fn bad_pure(msg: Bytes) -> Bytes {
  perform Crypto.sha256(msg)
}
fn main() -> Unit { let _ = bad_pure("x".as_bytes()) }
''',
        "E0801",
    )
    expect_diag(
        sweat, td, "e0801_unhandled_in_main",
        r'''module e0801_test2
use std.pqc (Crypto, crypto_sha256)
fn needs_crypto(msg: Bytes) Crypto -> Bytes {
  crypto_sha256(msg)
}
fn main() io -> Unit {
  let _ = needs_crypto("x".as_bytes())
}
''',
        "E0801",
    )

    custom_src = r'''@forbid(unsafe)
module custom_audit_handler_test
use std.io (println)
use std.rt (heap_live_count, to_int)
use std.thread (AtomicInt)
use std.caps (Clock, Logger, FakeClock, LogCapture, log_info, with_fixed_clock, with_capture_logger)
use std.alloc (Alloc, with_tracked_system_alloc)
use std.pqc (
  Crypto,
  crypto_sha256, crypto_sha384, crypto_sha512,
  crypto_hmac_sha256, crypto_hmac_sha384, crypto_hmac_sha512,
  crypto_hkdf_sha256,
  crypto_aes128_gcm_seal, crypto_aes128_gcm_open,
  crypto_aes256_gcm_seal, crypto_aes256_gcm_open,
  crypto_chacha20_poly1305_seal, crypto_chacha20_poly1305_open,
  crypto_x25519_public_from_private, crypto_x25519_diffie_hellman,
  crypto_ed25519_public_from_seed, crypto_ed25519_sign, crypto_ed25519_verify,
  crypto_random_bytes,
  sha256_bytes, sha384_bytes, sha512_bytes,
  hmac_sha256, hmac_sha384, hmac_sha512, hkdf_sha256,
  aes128_gcm_encrypt, aes128_gcm_decrypt,
  aes256_gcm_encrypt, aes256_gcm_decrypt,
  chacha20_poly1305_encrypt, chacha20_poly1305_decrypt,
  x25519_public_key, x25519_shared_secret_checked,
  ed25519_public_key, ed25519_sign, ed25519_verify,
  bytes_to_hex
)

fn fill(n: USize, v: U8) -> Bytes {
  var b = Bytes.with_capacity(n)
  var i = 0usize
  while i < n { (inout b).push(v); i += 1usize }
  b
}

/* Pure effect-polymorphic domain logic: NO `io` effect! 100% deterministic & testable. */
fn pure_crypto_workflow() Crypto -> Bool {
  let msg = "audit-payload".as_bytes()
  let h256 = crypto_sha256(msg)
  let h384 = crypto_sha384(msg)
  let h512 = crypto_sha512(msg)
  let k16 = fill(16usize, 0x11u8)
  let k32 = fill(32usize, 0x22u8)
  let n12 = fill(12usize, 0x33u8)
  let aad = "hdr".as_bytes()
  let m256 = crypto_hmac_sha256(k32, msg)
  let m384 = crypto_hmac_sha384(k32, msg)
  let m512 = crypto_hmac_sha512(k32, msg)
  let okm = crypto_hkdf_sha256(k16, k32, aad, 32usize)
  let c128 = crypto_aes128_gcm_seal(k16, n12, aad, msg)
  let p128 = crypto_aes128_gcm_open(k16, n12, aad, c128)
  let c256 = crypto_aes256_gcm_seal(k32, n12, aad, msg)
  let p256 = crypto_aes256_gcm_open(k32, n12, aad, c256)
  let ccc = crypto_chacha20_poly1305_seal(k32, n12, aad, msg)
  let pcc = crypto_chacha20_poly1305_open(k32, n12, aad, ccc)
  let xpk = crypto_x25519_public_from_private(k32)
  let xss = crypto_x25519_diffie_hellman(k32, xpk)
  let epk = crypto_ed25519_public_from_seed(k32)
  let sig = crypto_ed25519_sign(k32, msg)
  let ver = crypto_ed25519_verify(epk, msg, sig)
  let rnd = crypto_random_bytes(16usize)
  h256.len() == 32usize && h384.len() == 48usize && h512.len() == 64usize
    && m256.len() == 32usize && m384.len() == 48usize && m512.len() == 64usize
    && okm.len() == 32usize
    && p128.is_some() && p256.is_some() && pcc.is_some()
    && xpk.len() == 32usize && xss.is_some()
    && epk.len() == 32usize && sig.len() == 64usize && ver
    && rnd.is_ok()
}

/* Composed service using Clock + Logger + Alloc + Crypto together! */
fn composed_service(msg: Bytes) Clock, Logger, Alloc, Crypto -> String {
  let ts = perform Clock.now_ns()
  let dig = bytes_to_hex(perform Crypto.sha256(msg))
  log_info("hashed @" + to_int(ts).to_string() + ":" + dig)
  dig
}

fn run_custom_handle() io -> Unit {
  var intercepted: Int = 0
  let ok = handle {
    pure_crypto_workflow()
  } with Crypto {
    fn sha256(d, resume) { intercepted += 1; resume(sha256_bytes(d)) }
    fn sha384(d, resume) { intercepted += 1; resume(sha384_bytes(d)) }
    fn sha512(d, resume) { intercepted += 1; resume(sha512_bytes(d)) }
    fn hmac_sha256(k, d, resume) { intercepted += 1; resume(hmac_sha256(k, d)) }
    fn hmac_sha384(k, d, resume) { intercepted += 1; resume(hmac_sha384(k, d)) }
    fn hmac_sha512(k, d, resume) { intercepted += 1; resume(hmac_sha512(k, d)) }
    fn hkdf_sha256(s, ikm, info, n, resume) { intercepted += 1; resume(hkdf_sha256(s, ikm, info, n)) }
    fn aes128_gcm_seal(k, n, a, p, resume) { intercepted += 1; resume(aes128_gcm_encrypt(k, n, a, p)) }
    fn aes128_gcm_open(k, n, a, c, resume) { intercepted += 1; resume(aes128_gcm_decrypt(k, n, a, c)) }
    fn aes256_gcm_seal(k, n, a, p, resume) { intercepted += 1; resume(aes256_gcm_encrypt(k, n, a, p)) }
    fn aes256_gcm_open(k, n, a, c, resume) { intercepted += 1; resume(aes256_gcm_decrypt(k, n, a, c)) }
    fn chacha20_poly1305_seal(k, n, a, p, resume) { intercepted += 1; resume(chacha20_poly1305_encrypt(k, n, a, p)) }
    fn chacha20_poly1305_open(k, n, a, c, resume) { intercepted += 1; resume(chacha20_poly1305_decrypt(k, n, a, c)) }
    fn x25519_public_from_private(sk, resume) { intercepted += 1; resume(x25519_public_key(sk)) }
    fn x25519_diffie_hellman(sk, pk, resume) { intercepted += 1; resume(x25519_shared_secret_checked(sk, pk)) }
    fn ed25519_public_from_seed(s, resume) { intercepted += 1; resume(ed25519_public_key(s)) }
    fn ed25519_sign(s, m, resume) { intercepted += 1; resume(ed25519_sign(s, m)) }
    fn ed25519_verify(pk, m, sg, resume) { intercepted += 1; resume(ed25519_verify(pk, m, sg)) }
    fn random_bytes(len, resume) {
      intercepted += 1
      /* Deterministic fake CSPRNG for 100% pure reproducible tests! */
      resume(Result.ok(fill(len, 0xabu8)))
    }
  }
  assert ok
  assert intercepted == 19

  /* Compose Clock + Logger + Alloc + Crypto in a single nested handler stack! */
  let sha_calls = AtomicInt.new(0)
  let clk = FakeClock.new(1700000000000u64, 42u64)
  let cap = LogCapture.new()
  let dig = with_fixed_clock(clk, fn() {
    with_capture_logger(cap, fn() {
      let alloc_res = with_tracked_system_alloc(fn() {
        handle {
          composed_service("abc".as_bytes())
        } with Crypto {
          fn sha256(d, resume) { let _ = sha_calls.fetch_add(1); resume(sha256_bytes(d)) }
          fn sha384(d, resume) { resume(sha384_bytes(d)) }
          fn sha512(d, resume) { resume(sha512_bytes(d)) }
          fn hmac_sha256(k, d, resume) { resume(hmac_sha256(k, d)) }
          fn hmac_sha384(k, d, resume) { resume(hmac_sha384(k, d)) }
          fn hmac_sha512(k, d, resume) { resume(hmac_sha512(k, d)) }
          fn hkdf_sha256(s, ikm, info, n, resume) { resume(hkdf_sha256(s, ikm, info, n)) }
          fn aes128_gcm_seal(k, n, a, p, resume) { resume(aes128_gcm_encrypt(k, n, a, p)) }
          fn aes128_gcm_open(k, n, a, c, resume) { resume(aes128_gcm_decrypt(k, n, a, c)) }
          fn aes256_gcm_seal(k, n, a, p, resume) { resume(aes256_gcm_encrypt(k, n, a, p)) }
          fn aes256_gcm_open(k, n, a, c, resume) { resume(aes256_gcm_decrypt(k, n, a, c)) }
          fn chacha20_poly1305_seal(k, n, a, p, resume) { resume(chacha20_poly1305_encrypt(k, n, a, p)) }
          fn chacha20_poly1305_open(k, n, a, c, resume) { resume(chacha20_poly1305_decrypt(k, n, a, c)) }
          fn x25519_public_from_private(sk, resume) { resume(x25519_public_key(sk)) }
          fn x25519_diffie_hellman(sk, pk, resume) { resume(x25519_shared_secret_checked(sk, pk)) }
          fn ed25519_public_from_seed(s, resume) { resume(ed25519_public_key(s)) }
          fn ed25519_sign(s, m, resume) { resume(ed25519_sign(s, m)) }
          fn ed25519_verify(pk, m, sg, resume) { resume(ed25519_verify(pk, m, sg)) }
          fn random_bytes(len, resume) { resume(Result.ok(fill(len, 0x55u8))) }
        }
      })
      alloc_res.0
    })
  })
  assert sha_calls.load() == 1
  assert dig == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
  assert cap.len() == 1usize
}

fn main() io -> Unit {
  run_custom_handle()
  assert heap_live_count() == 0u64
  println("CUSTOM_HANDLE_AND_COMPOSITION_OK")
}
'''
    ok, _, out, err = build_and_run(sweat, td, "custom_handle", custom_src)
    check(ok and "CUSTOM_HANDLE_AND_COMPOSITION_OK" in out,
          "custom @forbid(unsafe) `handle` intercepts all 19 Crypto ops + composes with std.caps & std.alloc (0 leaks)",
          err or out)


# =============================================================================
# Section 3: Strict Fail-Closed Invariants
# =============================================================================

def test_section3_fail_closed(sweat: str, td: str, libcrypto_ok: bool) -> None:
    print("\n=== Section 3: Strict Fail-Closed Invariants (Zero Silent Fallback) ===")

    # 3a. Default build: try_* returns Err, panic variants exit non-zero loudly
    try_src = r'''@forbid(unsafe)
module fail_closed_try
use std.io (println)
use std.pqc (
  CryptoProviderKind,
  crypto_awslc_available, crypto_openssl_available, crypto_provider_available,
  try_with_awslc_crypto, try_with_openssl_crypto, try_with_crypto_provider,
  try_set_default_crypto_provider
)
fn main() io -> Unit {
  assert crypto_provider_available(CryptoProviderKind.native)
  assert !crypto_awslc_available()
  assert !crypto_openssl_available()
  assert !crypto_provider_available(CryptoProviderKind.awslc)
  assert !crypto_provider_available(CryptoProviderKind.openssl)
  match try_with_awslc_crypto(fn() { 1 }) {
    .ok(_) { assert false }
    .err(e) { assert e.code == 38 }
  }
  match try_with_openssl_crypto(fn() { 1 }) {
    .ok(_) { assert false }
    .err(e) { assert e.code == 38 }
  }
  match try_with_crypto_provider(CryptoProviderKind.awslc, fn() { 1 }) {
    .ok(_) { assert false }
    .err(e) { assert e.code == 38 }
  }
  match try_set_default_crypto_provider(CryptoProviderKind.openssl) {
    .ok(_) { assert false }
    .err(e) { assert e.code == 38 }
  }
  match try_set_default_crypto_provider(CryptoProviderKind.awslc) {
    .ok(_) { assert false }
    .err(e) { assert e.code == 38 }
  }
  println("FAIL_CLOSED_TRY_OK")
}
'''
    ok, _, out, err = build_and_run(sweat, td, "fc_try", try_src)
    check(ok and "FAIL_CLOSED_TRY_OK" in out, "default build: all try_* fail closed with CryptoError(code=38)", err or out)

    for label, call_expr in [
        ("with_awslc_crypto", 'let _ = with_awslc_crypto(fn() { 1 })'),
        ("with_openssl_crypto", 'let _ = with_openssl_crypto(fn() { 1 })'),
        ("with_awslc_crypto_stats", 'let _ = with_awslc_crypto_stats(fn() { 1 })'),
        ("with_openssl_crypto_stats", 'let _ = with_openssl_crypto_stats(fn() { 1 })'),
        ("set_default_awslc", 'let _ = set_default_crypto_provider(CryptoProviderKind.awslc)'),
        ("set_default_openssl", 'let _ = set_default_crypto_provider(CryptoProviderKind.openssl)'),
    ]:
        panic_src = f'''@forbid(unsafe)
module fc_panic_{label}
use std.pqc (
  CryptoProviderKind,
  with_awslc_crypto, with_openssl_crypto,
  with_awslc_crypto_stats, with_openssl_crypto_stats,
  set_default_crypto_provider
)
fn main() io -> Unit {{
  {call_expr}
}}
'''
        ok_p, _, out_p, err_p = build_and_run(sweat, td, f"fc_panic_{label}", panic_src, expect_rc=None)
        # Check non-zero exit + explicit fail-closed message
        bpath = os.path.join(td, f"fc_panic_{label}.bin")
        r = run_cmd([bpath])
        combined = r.stdout + "\n" + r.stderr
        check(ok_p and r.returncode != 0 and "fail-closed" in combined,
              f"default build: `{label}` panics loudly (fail-closed, never falls back)",
              f"rc={r.returncode}, out={combined[:300]!r}")

    if not libcrypto_ok:
        print("  [SKIP] cross-feature libcrypto fail-closed checks (libcrypto unavailable)")
        return

    # 3b. Cross-feature isolation: openssl-crypto rejects awslc, and awslc rejects openssl!
    for feat, ok_kind, bad_call in [
        ("openssl-crypto", "openssl", "let _ = with_awslc_crypto(fn() { 1 })"),
        ("awslc", "awslc", "let _ = with_openssl_crypto(fn() { 1 })"),
    ]:
        iso_src = f'''@forbid(unsafe)
module fc_iso_{ok_kind}
use std.pqc (
  crypto_awslc_available, crypto_openssl_available,
  with_awslc_crypto, with_openssl_crypto
)
fn main() io -> Unit {{
  if "{ok_kind}" == "openssl" {{
    assert crypto_openssl_available() && !crypto_awslc_available()
  }} else {{
    assert crypto_awslc_available() && !crypto_openssl_available()
  }}
  {bad_call}
}}
'''
        flags = ["--features", feat, "--link-c", "-lcrypto"]
        ok_i, bpath_i, _, err_i = build_and_run(sweat, td, f"fc_iso_{ok_kind}", iso_src, flags=flags, expect_rc=None)
        if not ok_i:
            check(False, f"cross-feature build ({feat}) failed", err_i)
            continue
        r = run_cmd([bpath_i])
        combined = r.stdout + "\n" + r.stderr
        check(r.returncode != 0 and "fail-closed" in combined,
              f"cross-feature isolation: `--features {feat}` strictly rejects opposite provider (fail-closed)",
              f"rc={r.returncode}, out={combined[:300]!r}")


# =============================================================================
# Section 4 & 5: Live libcrypto RFC Vector Parity + AEAD Tamper + 0 Leaks
# =============================================================================

def make_parity_and_tamper_src(provider: str) -> str:
    # Precompute expected Python hashlib/hmac/HKDF golden hex strings for extra independent verification!
    msg_long = b"Sweat-Crypto-DI-Multi-Block-Payload-" * 64  # 2304 B
    sha256_long = hashlib.sha256(msg_long).hexdigest()
    sha384_long = hashlib.sha384(msg_long).hexdigest()
    sha512_long = hashlib.sha512(msg_long).hexdigest()
    hmac_key_big = bytes([0xAA]) * 131
    hmac256_big = py_hmac.new(hmac_key_big, b"Test Using Larger Than Block-Size Key - Hash Key First", hashlib.sha256).hexdigest()
    hmac384_big = py_hmac.new(hmac_key_big, b"Test Using Larger Than Block-Size Key - Hash Key First", hashlib.sha384).hexdigest()
    hmac512_big = py_hmac.new(hmac_key_big, b"Test Using Larger Than Block-Size Key - Hash Key First", hashlib.sha512).hexdigest()
    hkdf384_exp = py_hkdf(hashlib.sha384, b"\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c",
                          b"\x0b" * 22, b"\xf0\xf1\xf2\xf3\xf4\xf5\xf6\xf7\xf8\xf9", 42).hex()

    with_stats_fn = "with_openssl_crypto_stats" if provider == "openssl" else "with_awslc_crypto_stats"
    kind_variant = "CryptoProviderKind.openssl" if provider == "openssl" else "CryptoProviderKind.awslc"

    return f'''@forbid(unsafe)
module crypto_di_parity_{provider}
use std.io (println)
use std.rt (heap_live_count, to_u8, to_usize)
use std.pqc (
  Crypto, CryptoProviderKind, CryptoProviderStats,
  active_crypto_provider, crypto_provider_name,
  {with_stats_fn}, with_native_crypto,
  sha256_bytes, sha384_bytes, sha512_bytes,
  hmac_sha256, hmac_sha384, hmac_sha512,
  hkdf_sha256, hkdf_sha384, hkdf_sha512_extract, hkdf_sha512_expand,
  aes128_gcm_encrypt, aes128_gcm_decrypt,
  aes256_gcm_encrypt, aes256_gcm_decrypt,
  chacha20_poly1305_encrypt, chacha20_poly1305_decrypt,
  x25519_public_key, x25519_shared_secret_checked,
  ed25519_public_key, ed25519_sign, ed25519_verify,
  random_bytes, bytes_to_hex, bytes_from_hex, ct_eq,
  crypto_sha256, crypto_sha512, crypto_hmac_sha256, crypto_hkdf_sha256,
  crypto_aes256_gcm_seal, crypto_aes256_gcm_open,
  crypto_chacha20_poly1305_seal, crypto_chacha20_poly1305_open,
  crypto_x25519_public_from_private, crypto_x25519_diffie_hellman,
  crypto_ed25519_sign, crypto_ed25519_verify, crypto_random_bytes
)

fn must_hex(s: String) -> Bytes {{
  bytes_from_hex(s)
}}

fn fill(n: USize, v: U8) -> Bytes {{
  var b = Bytes.with_capacity(n)
  var i = 0usize
  while i < n {{ (inout b).push(v); i += 1usize }}
  b
}}

fn repeat_bytes(ref chunk: Bytes, count: USize) -> Bytes {{
  var out = Bytes.with_capacity(chunk.len() * count)
  var i = 0usize
  while i < count {{
    (inout out).extend(chunk)
    i += 1usize
  }}
  out
}}

fn flip_byte(ref src: Bytes, idx: USize) -> Bytes {{
  var out = src.copy_range(0usize, src.len())
  out[idx] = out[idx] ^ 0x01u8
  out
}}

fn run_parity() io -> Unit {{
  let empty = Bytes.empty()
  let abc = "abc".as_bytes()
  let msg_long = repeat_bytes("Sweat-Crypto-DI-Multi-Block-Payload-".as_bytes(), 64usize)

  /* Precompute native references outside provider scope */
  let nat_sha256_empty = sha256_bytes(empty)
  let nat_sha256_abc = sha256_bytes(abc)
  let nat_sha256_long = sha256_bytes(msg_long)
  let nat_sha384_empty = sha384_bytes(empty)
  let nat_sha384_long = sha384_bytes(msg_long)
  let nat_sha512_empty = sha512_bytes(empty)
  let nat_sha512_long = sha512_bytes(msg_long)

  let hmac_k1 = fill(20usize, 0x0bu8)
  let hmac_d1 = "Hi There".as_bytes()
  let hmac_kbig = fill(131usize, 0xaau8)
  let hmac_dbig = "Test Using Larger Than Block-Size Key - Hash Key First".as_bytes()
  let nat_hmac256_1 = hmac_sha256(hmac_k1, hmac_d1)
  let nat_hmac256_e = hmac_sha256(empty, empty)
  let nat_hmac256_big = hmac_sha256(hmac_kbig, hmac_dbig)
  let nat_hmac384_big = hmac_sha384(hmac_kbig, hmac_dbig)
  let nat_hmac512_big = hmac_sha512(hmac_kbig, hmac_dbig)

  /* RFC 5869 HKDF TC1 & TC3 */
  let hkdf_ikm = fill(22usize, 0x0bu8)
  let hkdf_salt = must_hex("000102030405060708090a0b0c")
  let hkdf_info = must_hex("f0f1f2f3f4f5f6f7f8f9")
  let nat_hkdf256_tc1 = hkdf_sha256(hkdf_salt, hkdf_ikm, hkdf_info, 42usize)
  let nat_hkdf256_tc3 = hkdf_sha256(empty, hkdf_ikm, empty, 42usize)
  let nat_hkdf384 = hkdf_sha384(hkdf_salt, hkdf_ikm, hkdf_info, 42usize)
  let nat_hkdf512_prk = hkdf_sha512_extract(hkdf_salt, hkdf_ikm)
  let nat_hkdf512_okm = hkdf_sha512_expand(nat_hkdf512_prk, hkdf_info, 64usize)

  /* AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305 vectors */
  let aes128_k = must_hex("feffe9928665731c6d6a8f9467308308")
  let aes256_k = must_hex("feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308")
  let gcm_iv = must_hex("cafebabefacedbaddecaf888")
  let gcm_aad = must_hex("feedfacedeadbeeffeedfacedeadbeefabaddad2")
  let gcm_pt = must_hex("d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39")
  let nat_a128_ct = aes128_gcm_encrypt(aes128_k, gcm_iv, gcm_aad, gcm_pt)
  let nat_a128_empty = aes128_gcm_encrypt(aes128_k, gcm_iv, gcm_aad, empty)
  let nat_a256_ct = aes256_gcm_encrypt(aes256_k, gcm_iv, gcm_aad, gcm_pt)
  let nat_a256_big = aes256_gcm_encrypt(aes256_k, gcm_iv, empty, msg_long)

  /* RFC 8439 §2.8.2 ChaCha20-Poly1305 exact vector */
  let cc_key = must_hex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
  let cc_nonce = must_hex("070000004041424344454647")
  let cc_aad = must_hex("50515253c0c1c2c3c4c5c6c7")
  let cc_pt = "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.".as_bytes()
  let cc_expected = "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d63dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b3692ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc3ff4def08e4b7a9de576d26586cec64b61161ae10b594f09e26a7e902ecbd0600691"
  let nat_cc_ct = chacha20_poly1305_encrypt(cc_key, cc_nonce, cc_aad, cc_pt)
  assert bytes_to_hex(nat_cc_ct) == cc_expected

  /* RFC 7748 §6.1 X25519 */
  let x_alice_sk = must_hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
  let x_alice_pk_exp = "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
  let x_bob_sk = must_hex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
  let x_bob_pk_exp = "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"
  let x_ss_exp = "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"
  let x_low_zero = fill(32usize, 0u8)
  let x_low_one = must_hex("0100000000000000000000000000000000000000000000000000000000000000")

  /* RFC 8032 Ed25519 TV1 (empty msg), TV2 (0x72), TV3 (0xaf82) */
  let ed_sk1 = must_hex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
  let ed_pk1_exp = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
  let ed_sig1_exp = "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
  let ed_sk2 = must_hex("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb")
  let ed_msg2 = must_hex("72")
  let ed_sig2_exp = "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"
  let ed_sk3 = must_hex("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7")
  let ed_msg3 = must_hex("af82")
  let nat_ed_pk3 = ed25519_public_key(ed_sk3)
  let nat_ed_sig3 = ed25519_sign(ed_sk3, ed_msg3)

  /* Execute EVERY primitive under the live libcrypto EVP provider! */
  let pair = {with_stats_fn}(fn() {{
    assert active_crypto_provider() == {kind_variant}

    /* 1. SHA-256 / SHA-384 / SHA-512 (both effect Crypto & transparent std.pqc) */
    assert ct_eq(crypto_sha256(empty), nat_sha256_empty)
    assert ct_eq(sha256_bytes(abc), nat_sha256_abc)
    assert bytes_to_hex(sha256_bytes(msg_long)) == "{sha256_long}"
    assert ct_eq(sha256_bytes(msg_long), nat_sha256_long)
    assert ct_eq(sha384_bytes(empty), nat_sha384_empty)
    assert bytes_to_hex(sha384_bytes(msg_long)) == "{sha384_long}"
    assert ct_eq(sha384_bytes(msg_long), nat_sha384_long)
    assert ct_eq(crypto_sha512(empty), nat_sha512_empty)
    assert bytes_to_hex(sha512_bytes(msg_long)) == "{sha512_long}"
    assert ct_eq(sha512_bytes(msg_long), nat_sha512_long)

    /* 2. HMAC-SHA256 / 384 / 512 */
    assert bytes_to_hex(crypto_hmac_sha256(hmac_k1, hmac_d1)) == "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
    assert ct_eq(hmac_sha256(hmac_k1, hmac_d1), nat_hmac256_1)
    assert ct_eq(hmac_sha256(empty, empty), nat_hmac256_e)
    assert bytes_to_hex(hmac_sha256(hmac_kbig, hmac_dbig)) == "{hmac256_big}"
    assert ct_eq(hmac_sha256(hmac_kbig, hmac_dbig), nat_hmac256_big)
    assert bytes_to_hex(hmac_sha384(hmac_kbig, hmac_dbig)) == "{hmac384_big}"
    assert ct_eq(hmac_sha384(hmac_kbig, hmac_dbig), nat_hmac384_big)
    assert bytes_to_hex(hmac_sha512(hmac_kbig, hmac_dbig)) == "{hmac512_big}"
    assert ct_eq(hmac_sha512(hmac_kbig, hmac_dbig), nat_hmac512_big)

    /* 3. HKDF-SHA256 / 384 / 512 */
    let evp_hkdf256_1 = crypto_hkdf_sha256(hkdf_salt, hkdf_ikm, hkdf_info, 42usize)
    assert bytes_to_hex(evp_hkdf256_1) == "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
    assert ct_eq(evp_hkdf256_1, nat_hkdf256_tc1)
    assert ct_eq(hkdf_sha256(empty, hkdf_ikm, empty, 42usize), nat_hkdf256_tc3)
    let evp_hkdf384 = hkdf_sha384(hkdf_salt, hkdf_ikm, hkdf_info, 42usize)
    assert bytes_to_hex(evp_hkdf384) == "{hkdf384_exp}"
    assert ct_eq(evp_hkdf384, nat_hkdf384)
    let evp_prk512 = hkdf_sha512_extract(hkdf_salt, hkdf_ikm)
    assert ct_eq(hkdf_sha512_expand(evp_prk512, hkdf_info, 64usize), nat_hkdf512_okm)

    /* 4. AES-128-GCM & AES-256-GCM parity + cross-decrypt + tamper rejection */
    let evp_a128 = aes128_gcm_encrypt(aes128_k, gcm_iv, gcm_aad, gcm_pt)
    assert ct_eq(evp_a128, nat_a128_ct)
    let evp_a128_e = aes128_gcm_encrypt(aes128_k, gcm_iv, gcm_aad, empty)
    assert ct_eq(evp_a128_e, nat_a128_empty)
    match aes128_gcm_decrypt(aes128_k, gcm_iv, gcm_aad, nat_a128_ct) {{
      .some(p) {{ assert ct_eq(p, gcm_pt) }}
      .none {{ assert false }}
    }}
    match aes128_gcm_decrypt(aes128_k, gcm_iv, gcm_aad, nat_a128_empty) {{
      .some(p) {{ assert p.len() == 0usize }}
      .none {{ assert false }}
    }}
    let evp_a256 = crypto_aes256_gcm_seal(aes256_k, gcm_iv, gcm_aad, gcm_pt)
    assert ct_eq(evp_a256, nat_a256_ct)
    let evp_a256_big = aes256_gcm_encrypt(aes256_k, gcm_iv, empty, msg_long)
    assert ct_eq(evp_a256_big, nat_a256_big)
    match crypto_aes256_gcm_open(aes256_k, gcm_iv, gcm_aad, nat_a256_ct) {{
      .some(p) {{ assert ct_eq(p, gcm_pt) }}
      .none {{ assert false }}
    }}
    match aes256_gcm_decrypt(aes256_k, gcm_iv, empty, evp_a256_big) {{
      .some(p) {{ assert ct_eq(p, msg_long) }}
      .none {{ assert false }}
    }}
    /* Tamper rejections: tag bit, CT bit, AAD bit, nonce bit, wrong key, short <16B */
    assert aes128_gcm_decrypt(aes128_k, gcm_iv, gcm_aad, flip_byte(evp_a128, evp_a128.len() - 1usize)).is_none()
    assert aes128_gcm_decrypt(aes128_k, gcm_iv, gcm_aad, flip_byte(evp_a128, 0usize)).is_none()
    assert aes128_gcm_decrypt(aes128_k, gcm_iv, flip_byte(gcm_aad, 0usize), evp_a128).is_none()
    assert aes128_gcm_decrypt(aes128_k, flip_byte(gcm_iv, 0usize), gcm_aad, evp_a128).is_none()
    assert aes128_gcm_decrypt(flip_byte(aes128_k, 0usize), gcm_iv, gcm_aad, evp_a128).is_none()
    assert aes128_gcm_decrypt(aes128_k, gcm_iv, gcm_aad, fill(15usize, 0u8)).is_none()

    assert aes256_gcm_decrypt(aes256_k, gcm_iv, gcm_aad, flip_byte(evp_a256, evp_a256.len() - 1usize)).is_none()
    assert aes256_gcm_decrypt(aes256_k, gcm_iv, gcm_aad, flip_byte(evp_a256, 3usize)).is_none()
    assert aes256_gcm_decrypt(aes256_k, gcm_iv, flip_byte(gcm_aad, 2usize), evp_a256).is_none()
    assert aes256_gcm_decrypt(aes256_k, flip_byte(gcm_iv, 5usize), gcm_aad, evp_a256).is_none()
    assert aes256_gcm_decrypt(flip_byte(aes256_k, 7usize), gcm_iv, gcm_aad, evp_a256).is_none()
    assert aes256_gcm_decrypt(aes256_k, gcm_iv, gcm_aad, fill(12usize, 0u8)).is_none()

    /* 5. ChaCha20-Poly1305 parity + empty PT + tamper rejection */
    let evp_cc = crypto_chacha20_poly1305_seal(cc_key, cc_nonce, cc_aad, cc_pt)
    assert bytes_to_hex(evp_cc) == cc_expected
    assert ct_eq(evp_cc, nat_cc_ct)
    match crypto_chacha20_poly1305_open(cc_key, cc_nonce, cc_aad, nat_cc_ct) {{
      .some(p) {{ assert ct_eq(p, cc_pt) }}
      .none {{ assert false }}
    }}
    let evp_cc_e = chacha20_poly1305_encrypt(cc_key, cc_nonce, cc_aad, empty)
    assert evp_cc_e.len() == 16usize
    match chacha20_poly1305_decrypt(cc_key, cc_nonce, cc_aad, evp_cc_e) {{
      .some(p) {{ assert p.len() == 0usize }}
      .none {{ assert false }}
    }}
    assert chacha20_poly1305_decrypt(cc_key, cc_nonce, cc_aad, flip_byte(evp_cc, evp_cc.len() - 1usize)).is_none()
    assert chacha20_poly1305_decrypt(cc_key, cc_nonce, cc_aad, flip_byte(evp_cc, 0usize)).is_none()
    assert chacha20_poly1305_decrypt(cc_key, cc_nonce, flip_byte(cc_aad, 0usize), evp_cc).is_none()
    assert chacha20_poly1305_decrypt(cc_key, flip_byte(cc_nonce, 0usize), cc_aad, evp_cc).is_none()
    assert chacha20_poly1305_decrypt(cc_key, cc_nonce, cc_aad, fill(8usize, 0u8)).is_none()

    /* 6. X25519 RFC 7748 + low-order rejection */
    let evp_a_pk = crypto_x25519_public_from_private(x_alice_sk)
    let evp_b_pk = x25519_public_key(x_bob_sk)
    assert bytes_to_hex(evp_a_pk) == x_alice_pk_exp
    assert bytes_to_hex(evp_b_pk) == x_bob_pk_exp
    match crypto_x25519_diffie_hellman(x_alice_sk, evp_b_pk) {{
      .some(ss) {{ assert bytes_to_hex(ss) == x_ss_exp }}
      .none {{ assert false }}
    }}
    match x25519_shared_secret_checked(x_bob_sk, evp_a_pk) {{
      .some(ss) {{ assert bytes_to_hex(ss) == x_ss_exp }}
      .none {{ assert false }}
    }}
    assert x25519_shared_secret_checked(x_alice_sk, x_low_zero).is_none()
    assert x25519_shared_secret_checked(x_alice_sk, x_low_one).is_none()

    /* 7. Ed25519 RFC 8032 TV1-TV3 + cross-verify + malleable S+L rejection */
    let evp_epk1 = ed25519_public_key(ed_sk1)
    assert bytes_to_hex(evp_epk1) == ed_pk1_exp
    let evp_esig1 = crypto_ed25519_sign(ed_sk1, empty)
    assert bytes_to_hex(evp_esig1) == ed_sig1_exp
    assert crypto_ed25519_verify(evp_epk1, empty, evp_esig1)
    assert !ed25519_verify(evp_epk1, abc, evp_esig1)
    assert !ed25519_verify(evp_epk1, empty, flip_byte(evp_esig1, 0usize))
    assert !ed25519_verify(evp_epk1, empty, flip_byte(evp_esig1, 63usize))
    /* Malleable S + L must be rejected */
    let l_bytes = must_hex("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010")
    var mal_sig = evp_esig1.copy_range(0usize, 64usize)
    var carry: U32 = 0u32
    var mi = 0usize
    while mi < 32usize {{
      let sum = to_usize(mal_sig[32usize + mi]) + to_usize(l_bytes[mi]) + to_usize(carry)
      mal_sig[32usize + mi] = to_u8(sum & 255usize)
      carry = if sum >= 256usize {{ 1u32 }} else {{ 0u32 }}
      mi += 1usize
    }}
    assert !ed25519_verify(evp_epk1, empty, mal_sig)
    let evp_esig2 = ed25519_sign(ed_sk2, ed_msg2)
    assert bytes_to_hex(evp_esig2) == ed_sig2_exp
    assert ed25519_verify(nat_ed_pk3, ed_msg3, nat_ed_sig3)
    let evp_esig3 = ed25519_sign(ed_sk3, ed_msg3)

    /* 8. CSPRNG RAND_bytes */
    match crypto_random_bytes(0usize) {{
      .ok(z) {{ assert z.len() == 0usize }}
      .err(_) {{ assert false }}
    }}
    let r1 = match random_bytes(32usize) {{ .ok(b) {{ b }} .err(_) {{ panic("rand1") }} }}
    let r2 = match random_bytes(32usize) {{ .ok(b) {{ b }} .err(_) {{ panic("rand2") }} }}
    assert r1.len() == 32usize && r2.len() == 32usize
    assert !ct_eq(r1, r2)
    assert !ct_eq(r1, fill(32usize, 0u8))

    /* 9. Repeated stress loop (verify 0 CTX/heap leaks) */
    var iter = 0
    while iter < 40 {{
      let _ = sha256_bytes(abc)
      let _ = hmac_sha256(hmac_k1, hmac_d1)
      let c = aes256_gcm_encrypt(aes256_k, gcm_iv, gcm_aad, abc)
      let _ = aes256_gcm_decrypt(aes256_k, gcm_iv, gcm_aad, c)
      let _ = aes256_gcm_decrypt(aes256_k, gcm_iv, gcm_aad, flip_byte(c, 0usize))
      let _ = ed25519_verify(evp_epk1, empty, evp_esig1)
      let _ = ed25519_verify(evp_epk1, empty, flip_byte(evp_esig1, 10usize))
      iter += 1
    }}

    (evp_a256, evp_cc, evp_esig3)
  }})

  /* Cross-verify EVP outputs using pure Sweat native outside provider scope! */
  assert active_crypto_provider() == CryptoProviderKind.native
  match aes256_gcm_decrypt(aes256_k, gcm_iv, gcm_aad, pair.0.0) {{
    .some(p) {{ assert ct_eq(p, gcm_pt) }}
    .none {{ assert false }}
  }}
  match chacha20_poly1305_decrypt(cc_key, cc_nonce, cc_aad, pair.0.1) {{
    .some(p) {{ assert ct_eq(p, cc_pt) }}
    .none {{ assert false }}
  }}
  assert ed25519_verify(nat_ed_pk3, ed_msg3, pair.0.2)

  /* Prove 100% of calls inside scope ran through libcrypto EVP (native_backend_calls == 0)! */
  let st = pair.1
  assert st.sha256_calls >= 40u64
  assert st.sha384_calls >= 3u64
  assert st.sha512_calls >= 3u64
  assert st.hmac_sha256_calls >= 45u64
  assert st.hmac_sha384_calls == 4u64
  assert st.hmac_sha512_calls == 4u64
  assert st.hkdf_sha256_calls >= 2u64
  assert st.hkdf_sha384_calls >= 2u64
  assert st.hkdf_sha512_calls >= 2u64
  assert st.aes128_gcm_seal_calls == 2u64
  assert st.aes128_gcm_open_calls == 8u64
  assert st.aes256_gcm_seal_calls == 42u64
  assert st.aes256_gcm_open_calls == 88u64
  assert st.chacha20_poly1305_seal_calls == 2u64
  assert st.chacha20_poly1305_open_calls == 6u64
  assert st.x25519_public_calls >= 2u64
  assert st.x25519_dh_calls >= 4u64
  assert st.ed25519_public_calls >= 1u64
  assert st.ed25519_sign_calls >= 3u64
  assert st.ed25519_verify_calls >= 85u64
  assert st.random_bytes_calls >= 3u64
  assert st.effect_crypto_calls >= 11u64
  assert st.evp_backend_calls > 300u64
  assert st.native_backend_calls == 0u64
}}

pub fn main() io -> Unit {{
  run_parity()
  assert heap_live_count() == 0u64
  println("PARITY_AND_TAMPER_{provider.upper()}_OK")
}}
'''


def test_section4_5_parity_tamper_leaks(sweat: str, td: str, libcrypto_ok: bool) -> None:
    print("\n=== Sections 4 & 5: Live libcrypto RFC Parity, AEAD Tamper Rejection & 0 Leaks ===")
    if not libcrypto_ok:
        print("  [SKIP] libcrypto unavailable on host")
        return

    for provider, feat in [("openssl", "openssl-crypto"), ("awslc", "awslc")]:
        src = make_parity_and_tamper_src(provider)
        flags = ["--features", feat, "--link-c", "-lcrypto"]
        ok, _, out, err = build_and_run(sweat, td, f"parity_{provider}", src, flags=flags, timeout=60)
        check(ok and f"PARITY_AND_TAMPER_{provider.upper()}_OK" in out,
              f"live `--features {feat} --link-c -lcrypto` RFC vector parity + tamper rejection + 0 leaks",
              err or out)

    # Also verify `--check-leaks` on BOTH live EVP (`sweat build --check-leaks`) AND `sweat test --check-leaks` (native DI)
    leak_evp_src = r'''@forbid(unsafe)
module crypto_di_leak_evp
use std.io (println)
use std.pqc (
  with_openssl_crypto_stats,
  sha256_bytes, hmac_sha256, hkdf_sha256,
  aes256_gcm_encrypt, aes256_gcm_decrypt,
  chacha20_poly1305_encrypt, chacha20_poly1305_decrypt,
  x25519_public_key, x25519_shared_secret_checked,
  ed25519_public_key, ed25519_sign, ed25519_verify,
  random_bytes
)

fn fill(n: USize, v: U8) -> Bytes {
  var b = Bytes.with_capacity(n)
  var i = 0usize
  while i < n { (inout b).push(v); i += 1usize }
  b
}

fn main() io -> Unit {
  let pair = with_openssl_crypto_stats(fn() {
    let k = fill(32usize, 0x3cu8)
    let n = fill(12usize, 0x7au8)
    let msg = "leak-check-payload".as_bytes()
    let aad = "hdr".as_bytes()
    let _ = sha256_bytes(msg)
    let _ = hmac_sha256(k, msg)
    let _ = hkdf_sha256(n, k, aad, 32usize)
    let c1 = aes256_gcm_encrypt(k, n, aad, msg)
    assert aes256_gcm_decrypt(k, n, aad, c1).is_some()
    let c2 = chacha20_poly1305_encrypt(k, n, aad, msg)
    assert chacha20_poly1305_decrypt(k, n, aad, c2).is_some()
    let xp = x25519_public_key(k)
    assert x25519_shared_secret_checked(k, xp).is_some()
    let ep = ed25519_public_key(k)
    let sg = ed25519_sign(k, msg)
    assert ed25519_verify(ep, msg, sg)
    assert random_bytes(32usize).is_ok()
    0
  })
  assert pair.1.evp_backend_calls >= 12u64
  assert pair.1.native_backend_calls == 0u64
  println("EVP_CHECK_LEAKS_OK")
}
'''
    ok_le, _, out_le, err_le = build_and_run(
        sweat, td, "leak_evp", leak_evp_src,
        flags=["--check-leaks", "--features", "openssl-crypto", "--link-c", "-lcrypto"],
    )
    check(ok_le and "EVP_CHECK_LEAKS_OK" in out_le,
          "`sweat build --check-leaks --features openssl-crypto --link-c -lcrypto` (0 leaks)",
          err_le or out_le)

    leak_test_src = r'''@forbid(unsafe)
module crypto_di_leak_unit
use std.pqc (
  Crypto, with_native_crypto_stats,
  crypto_sha256, crypto_hmac_sha256, crypto_aes256_gcm_seal, crypto_aes256_gcm_open
)
fn fill(n: USize, v: U8) -> Bytes {
  var b = Bytes.with_capacity(n)
  var i = 0usize
  while i < n { (inout b).push(v); i += 1usize }
  b
}
test "native_crypto_di_zero_leaks" {
  let pair = with_native_crypto_stats(fn() {
    let k = fill(32usize, 0x3cu8)
    let n = fill(12usize, 0x7au8)
    let msg = "leak-check-payload".as_bytes()
    let _ = crypto_sha256(msg)
    let _ = crypto_hmac_sha256(k, msg)
    let c = crypto_aes256_gcm_seal(k, n, "aad".as_bytes(), msg)
    assert crypto_aes256_gcm_open(k, n, "aad".as_bytes(), c).is_some()
    0
  })
  assert pair.1.native_backend_calls == 4u64
  assert pair.1.effect_crypto_calls == 4u64
}
'''
    lt_path = os.path.join(td, "leak_unit.swt")
    with open(lt_path, "w") as f:
        f.write(leak_test_src)
    rt = run_cmd([sweat, "test", lt_path, "--check-leaks"], timeout=60)
    check(rt.returncode == 0, "`sweat test --check-leaks` on zero-libc `effect Crypto` unit test (0 leaks)", rt.stdout + rt.stderr)


# =============================================================================
# Section 6: Nested Scoping, Early-Return Restore & Multi-Threaded Isolation
# =============================================================================

def test_section6_nesting_and_multithreading(sweat: str, td: str, libcrypto_ok: bool) -> None:
    print("\n=== Section 6: Nested Scoping, Early-Return Restore & Multi-Threaded Isolation ===")
    if not libcrypto_ok:
        print("  [SKIP] libcrypto unavailable on host")
        return

    nest_src = r'''@forbid(unsafe)
module crypto_di_nesting
use std.io (println)
use std.rt (heap_live_count)
use std.pqc (
  CryptoProviderKind, active_crypto_provider, crypto_provider_stats,
  with_openssl_crypto, with_native_crypto, with_native_crypto_stats,
  set_default_crypto_provider, with_default_crypto_provider,
  sha256_bytes, bytes_to_hex
)

fn inner_early_err() io -> Result[Int, String] {
  with_native_crypto(fn() {
    assert active_crypto_provider() == CryptoProviderKind.native
    let b0 = crypto_provider_stats()
    let _ = sha256_bytes("inner-err".as_bytes())
    let d0 = crypto_provider_stats().delta_since(b0)
    /* Inner native scope did NOT execute EVP */
    assert d0.evp_backend_calls == 0u64
    let r: Result[Int, String] = Result.err("boom")
    r
  })
}

fn main() io -> Unit {
  assert active_crypto_provider() == CryptoProviderKind.native
  let expected = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"

  with_openssl_crypto(fn() {
    assert active_crypto_provider() == CryptoProviderKind.openssl
    let s0 = crypto_provider_stats()
    assert bytes_to_hex(sha256_bytes("abc".as_bytes())) == expected
    assert crypto_provider_stats().delta_since(s0).evp_backend_calls == 1u64

    /* Nested native override (normal return) */
    let nat_pair = with_native_crypto_stats(fn() {
      assert active_crypto_provider() == CryptoProviderKind.native
      assert bytes_to_hex(sha256_bytes("abc".as_bytes())) == expected
      77
    })
    assert nat_pair.0 == 77
    assert nat_pair.1.evp_backend_calls == 0u64
    assert nat_pair.1.native_backend_calls == 1u64
    /* Outer OpenSSL provider MUST be restored! */
    assert active_crypto_provider() == CryptoProviderKind.openssl

    /* Nested native override returning Result.err */
    let er = inner_early_err()
    assert er.is_err()
    assert active_crypto_provider() == CryptoProviderKind.openssl

    let s1 = crypto_provider_stats()
    assert bytes_to_hex(sha256_bytes("abc".as_bytes())) == expected
    assert crypto_provider_stats().delta_since(s1).evp_backend_calls == 1u64
  })

  /* Restored to native on exit */
  assert active_crypto_provider() == CryptoProviderKind.native
  let s2 = crypto_provider_stats()
  assert bytes_to_hex(sha256_bytes("abc".as_bytes())) == expected
  assert crypto_provider_stats().delta_since(s2).evp_backend_calls == 0u64

  /* set_default_crypto_provider + restore */
  let prev = set_default_crypto_provider(CryptoProviderKind.openssl)
  assert prev == CryptoProviderKind.native
  assert active_crypto_provider() == CryptoProviderKind.openssl
  let s3 = crypto_provider_stats()
  let _ = sha256_bytes("abc".as_bytes())
  assert crypto_provider_stats().delta_since(s3).evp_backend_calls == 1u64
  let prev2 = set_default_crypto_provider(CryptoProviderKind.native)
  assert prev2 == CryptoProviderKind.openssl
  assert active_crypto_provider() == CryptoProviderKind.native

  assert heap_live_count() == 0u64
  println("NESTING_AND_RESTORE_OK")
}
'''
    ok, _, out, err = build_and_run(
        sweat, td, "nesting_restore", nest_src,
        flags=["--features", "openssl-crypto", "--link-c", "-lcrypto"],
    )
    check(ok and "NESTING_AND_RESTORE_OK" in out,
          "nested shadowing (`with_native_crypto` inside `with_openssl_crypto`, normal & error return) + `set_default_crypto_provider` (0 leaks)",
          err or out)

    # Multi-threaded isolation across Sweat Thread.start
    mt_src = r'''module crypto_di_multithread
use std.io (println)
use std.rt (syscall)
use std.thread (Thread)
use std.pqc (
  CryptoProviderKind, active_crypto_provider, crypto_provider_stats,
  with_openssl_crypto, with_native_crypto, with_default_crypto_provider,
  sha256_bytes, aes256_gcm_encrypt, aes256_gcm_decrypt,
  ed25519_public_key, ed25519_sign, ed25519_verify, bytes_to_hex
)

fn fill(n: USize, v: U8) -> Bytes {
  var b = Bytes.with_capacity(n)
  var i = 0usize
  while i < n { (inout b).push(v); i += 1usize }
  b
}

fn main() io -> Unit {
  let msg = "multithread-isolation-payload".as_bytes()
  let expected = bytes_to_hex(sha256_bytes(msg))
  /* Capture glibc TLS at entrypoint before spawning Sweat threads */
  let _ = with_openssl_crypto(fn() { sha256_bytes(msg) })
  let b0 = crypto_provider_stats()

  let t_evp1 = Thread.start(fn() io -> Int {
    with_openssl_crypto(fn() {
      var i = 0
      while i < 25 {
        if active_crypto_provider() != CryptoProviderKind.openssl { return 1 }
        if bytes_to_hex(sha256_bytes(msg)) != expected { return 2 }
        let k = fill(32usize, 0x21u8)
        let n = fill(12usize, 0x12u8)
        let ct = aes256_gcm_encrypt(k, n, "aad".as_bytes(), msg)
        match aes256_gcm_decrypt(k, n, "aad".as_bytes(), ct) {
          .some(pt) { if pt.len() != msg.len() { return 3 } }
          .none { return 4 }
        }
        i += 1
      }
      0
    })
  })
  let t_evp2 = Thread.start(fn() io -> Int {
    with_openssl_crypto(fn() {
      let k = fill(32usize, 0x55u8)
      let pk = ed25519_public_key(k)
      var i = 0
      while i < 15 {
        let sg = ed25519_sign(k, msg)
        if !ed25519_verify(pk, msg, sg) { return 11 }
        i += 1
      }
      0
    })
  })
  let t_nat = Thread.start(fn() io -> Int {
    with_native_crypto(fn() {
      var i = 0
      while i < 30 {
        if active_crypto_provider() != CryptoProviderKind.native { return 21 }
        if bytes_to_hex(sha256_bytes(msg)) != expected { return 22 }
        i += 1
      }
      0
    })
  })
  assert t_evp1.join() == 0
  assert t_evp2.join() == 0
  assert t_nat.join() == 0
  let d0 = crypto_provider_stats().delta_since(b0)
  /* t_evp1: 25*3=75, t_evp2: 1+15*2=31 -> exact 106 EVP calls, 0 native_backend_calls */
  assert d0.evp_backend_calls == 106u64
  assert d0.native_backend_calls == 0u64

  /* Inherited process default across spawned thread */
  let b1 = crypto_provider_stats()
  let r3 = with_default_crypto_provider(CryptoProviderKind.openssl, fn() {
    let t_inh = Thread.start(fn() io -> Int {
      if active_crypto_provider() != CryptoProviderKind.openssl { return 31 }
      if bytes_to_hex(sha256_bytes(msg)) != expected { return 32 }
      0
    })
    t_inh.join()
  })
  assert r3 == 0
  assert active_crypto_provider() == CryptoProviderKind.native
  assert crypto_provider_stats().delta_since(b1).evp_backend_calls == 1u64
  println("MULTITHREAD_ISOLATION_OK")
  /* Sweat --link-c + Thread.start runtime swaps main %fs on first spawn; exit directly */
  unsafe { let _ = syscall(231, 0) }
}
'''
    ok, _, out, err = build_and_run(
        sweat, td, "mt_isolation", mt_src,
        flags=["--features", "openssl-crypto", "--link-c", "-lcrypto"],
    )
    check(ok and "MULTITHREAD_ISOLATION_OK" in out,
          "multi-threaded per-thread provider isolation (2 EVP threads + 1 native thread) + inherited default",
          err or out)

    # Default zero-libc multi-threaded isolation (verifies direct kernel SYS_gettid without libc)
    mt_def_src = r'''@forbid(unsafe)
module crypto_di_mt_default
use std.io (println)
use std.thread (Thread)
use std.pqc (with_native_crypto, with_native_crypto_stats, sha256_bytes, bytes_to_hex)

fn main() io -> Unit {
  let msg = "zero-libc-mt-slot-isolation".as_bytes()
  let exp = bytes_to_hex(sha256_bytes(msg))
  let t1 = Thread.start(fn() io -> Int {
    let pair = with_native_crypto_stats(fn() {
      var i = 0
      while i < 60 {
        if bytes_to_hex(sha256_bytes(msg)) != exp { return 1 }
        i += 1
      }
      0
    })
    if pair.0 != 0 || pair.1.sha256_calls != 60u64 || pair.1.native_backend_calls != 60u64 { return 2 }
    0
  })
  let t2 = Thread.start(fn() io -> Int {
    with_native_crypto(fn() {
      var i = 0
      while i < 60 {
        if bytes_to_hex(sha256_bytes(msg)) != exp { return 11 }
        i += 1
      }
      0
    })
  })
  assert t1.join() == 0 && t2.join() == 0
  println("MT_DEFAULT_ZERO_LIBC_OK")
}
'''
    ok_md, bpath_md, out_md, err_md = build_and_run(sweat, td, "mt_default_zero_libc", mt_def_src)
    ok_md_pie, err_md_pie = assert_zero_libc_pie(bpath_md) if ok_md else (False, err_md)
    check(ok_md and ok_md_pie and "MT_DEFAULT_ZERO_LIBC_OK" in out_md,
          "default zero-libc Linux MT isolation (`with_native_crypto_stats` vs `with_native_crypto`, 0 PT_INTERP)",
          err_md or err_md_pie or out_md)

    # Depth-16 nesting overflow fails closed loudly
    depth_src = r'''@forbid(unsafe)
module crypto_di_depth17
use std.pqc (with_native_crypto)
fn nest(n: Int) io -> Int {
  if n == 0 { return 0 }
  with_native_crypto(fn() { nest(n - 1) })
}
fn main() io -> Unit {
  let _ = nest(17)
}
'''
    ok_dp, bpath_dp, _, err_dp = build_and_run(sweat, td, "depth17", depth_src, expect_rc=None)
    if ok_dp:
        rdp = run_cmd([bpath_dp])
        comb_dp = rdp.stdout + "\n" + rdp.stderr
        check(rdp.returncode != 0 and "max depth (16)" in comb_dp,
              "nesting depth > 16 fails closed loudly with max-depth diagnostic",
              f"rc={rdp.returncode} out={comb_dp[:300]!r}")
    else:
        check(False, "depth17 build failed", err_dp)

    # Fiber migration (workers=4) & single-worker 24 concurrent scoped fibers + no extern gettid/arch_prctl
    fib_pkg = Path(td) / "fiber_di_iso_pkg"
    (fib_pkg / "src").mkdir(parents=True, exist_ok=True)
    (fib_pkg / "sweat.json").write_text(json.dumps({
        "name": "fiber_di_iso_pkg",
        "version": "0.1.0",
        "edition": "2026",
        "dependencies": {"fibers": {"path": str(ROOT / "packages/fibers")}},
    }, indent=2))
    (fib_pkg / "src/main.swt").write_text(r'''module fiber_di_iso_pkg.main
use fibers (Fiber, JoinHandle, Runtime)
use std.io (println)
use std.rt (syscall)
use std.thread (AtomicInt)
use std.pqc (
  CryptoProviderKind, active_crypto_provider,
  with_openssl_crypto, sha256_bytes, bytes_to_hex
)

fn main() io -> Unit {
  let msg = "fiber-work-stealing-crypto-di".as_bytes()
  let exp = bytes_to_hex(sha256_bytes(msg))
  let _ = with_openssl_crypto(fn() { sha256_bytes(msg) })

  /* workers=4: 8 openssl fibers + 8 native fibers yielding concurrently */
  let rt4 = Runtime.with_workers(4usize) else panic("rt4")
  let leaked = AtomicInt.new(0)
  let lost = AtomicInt.new(0)
  let ok4 = rt4.block_on(fn(f: Fiber) async io -> Int {
    var hs: List[JoinHandle[Int]] = List.with_capacity(16usize)
    var i = 0
    while i < 8 {
      let j1 = f.spawn_int(fn(cf: Fiber) async io -> Int {
        with_openssl_crypto(fn() {
          var k = 0
          while k < 20 {
            let _ = cf.sleep_ms(1u64)
            if active_crypto_provider() != CryptoProviderKind.openssl { let _ = lost.fetch_add(1) }
            if bytes_to_hex(sha256_bytes(msg)) != exp { return 1 }
            k += 1
          }
          0
        })
      }) else panic("spawn evp")
      (inout hs).push(j1)
      let j2 = f.spawn_int(fn(cf: Fiber) async io -> Int {
        var k = 0
        while k < 20 {
          let _ = cf.sleep_ms(1u64)
          if active_crypto_provider() != CryptoProviderKind.native { let _ = leaked.fetch_add(1) }
          if bytes_to_hex(sha256_bytes(msg)) != exp { return 2 }
          k += 1
        }
        0
      }) else panic("spawn nat")
      (inout hs).push(j2)
      i += 1
    }
    var j = 0usize
    while j < hs.len() {
      let r = hs[j].join(ref f) else panic("join4")
      if r != 0 { return r }
      j += 1usize
    }
    0
  }) else panic("block_on4")
  assert ok4 == 0 && leaked.load() == 0 && lost.load() == 0

  /* workers=1: 24 concurrent fibers each holding depth-1 with_openssl_crypto */
  let rt1 = Runtime.with_workers(1usize) else panic("rt1")
  let ok1 = rt1.block_on(fn(f: Fiber) async io -> Int {
    var hs: List[JoinHandle[Int]] = List.with_capacity(24usize)
    var i = 0
    while i < 24 {
      let jh = f.spawn_int(fn(cf: Fiber) async io -> Int {
        with_openssl_crypto(fn() {
          let _ = cf.sleep_ms(4u64)
          if active_crypto_provider() != CryptoProviderKind.openssl { return 1 }
          if bytes_to_hex(sha256_bytes(msg)) != exp { return 2 }
          0
        })
      }) else panic("spawn24")
      (inout hs).push(jh)
      i += 1
    }
    var j = 0usize
    while j < hs.len() {
      let r = hs[j].join(ref f) else panic("join24")
      if r != 0 { return r }
      j += 1usize
    }
    0
  }) else panic("block_on1")
  assert ok1 == 0
  println("FIBER_MIGRATION_AND_CONCURRENCY_OK")
  unsafe { let _ = syscall(231, 0) }
}
''')
    fib_bin = os.path.join(td, "fiber_di_iso.bin")
    bf = run_cmd([sweat, "build", str(fib_pkg), "--no-cache", "--features", "openssl-crypto", "--link-c", "-lcrypto", "-o", fib_bin, "--human"], timeout=120)
    if bf.returncode != 0:
        check(False, "fiber work-stealing & concurrency isolation build", bf.stdout + "\n" + bf.stderr)
    else:
        nm_u = run_cmd([NM, "-u", fib_bin]).stdout
        bad_libc = [s for s in ("gettid", "arch_prctl") if s in nm_u]
        check(len(bad_libc) == 0,
              "EVP binary uses direct kernel syscalls (0 undefined libc `gettid`/`arch_prctl` imports)",
              str(bad_libc))
        rf = run_cmd([fib_bin], timeout=30)
        check(rf.returncode == 0 and "FIBER_MIGRATION_AND_CONCURRENCY_OK" in rf.stdout,
              "async fiber isolation: 4-worker migration (leaked=0, lost=0) + 1-worker 24 concurrent scoped fibers",
              f"rc={rf.returncode} out={rf.stdout!r} err={rf.stderr!r}")

    # sha256_file_mapped EVP routing + HKDF out_len==0 / >255*HashLen zero-stats guards
    mapped_f = os.path.join(td, "mapped_sample.bin")
    with open(mapped_f, "wb") as f:
        f.write(b"sweat-crypto-di-mmap-sha256!" * 400)
    mapped_src = f'''@forbid(unsafe)
module crypto_di_mapped_hkdf_bounds
use std.io (println)
use std.pqc (
  with_openssl_crypto_stats, sha256_file_mapped,
  hkdf_sha256, hkdf_sha384, hkdf_sha512, bytes_to_hex
)
fn main() io -> Unit {{
  let nat = match sha256_file_mapped("{mapped_f}") {{
    .ok(opt) {{ match opt {{ .some(h) {{ h }} .none {{ panic("none") }} }} }}
    .err(_) {{ panic("err") }}
  }}
  let pair = with_openssl_crypto_stats(fn() {{
    let evp = match sha256_file_mapped("{mapped_f}") {{
      .ok(opt) {{ match opt {{ .some(h) {{ h }} .none {{ panic("none2") }} }} }}
      .err(_) {{ panic("err2") }}
    }}
    assert bytes_to_hex(evp) == bytes_to_hex(nat)
    let e = Bytes.empty()
    let ikm = "ikm".as_bytes()
    assert hkdf_sha256(e, ikm, e, 0usize).len() == 0usize
    assert hkdf_sha256(e, ikm, e, 255usize * 32usize + 1usize).len() == 0usize
    assert hkdf_sha384(e, ikm, e, 0usize).len() == 0usize
    assert hkdf_sha384(e, ikm, e, 255usize * 48usize + 1usize).len() == 0usize
    assert hkdf_sha512(e, ikm, e, 0usize).len() == 0usize
    assert hkdf_sha512(e, ikm, e, 255usize * 64usize + 1usize).len() == 0usize
    0
  }})
  assert pair.1.sha256_calls == 1u64
  assert pair.1.evp_backend_calls == 1u64
  assert pair.1.hkdf_sha256_calls == 0u64
  assert pair.1.hkdf_sha384_calls == 0u64
  assert pair.1.hkdf_sha512_calls == 0u64
  assert pair.1.native_backend_calls == 0u64
  println("MAPPED_AND_HKDF_BOUNDS_OK")
}}
'''
    ok_mp, _, out_mp, err_mp = build_and_run(
        sweat, td, "mapped_hkdf_bounds", mapped_src,
        flags=["--features", "openssl-crypto", "--link-c", "-lcrypto"],
    )
    check(ok_mp and "MAPPED_AND_HKDF_BOUNDS_OK" in out_mp,
          "`sha256_file_mapped` routes through active EVP provider + HKDF out_len==0/>max guards",
          err_mp or out_mp)


# =============================================================================
# Section 7: Live TLS 1.3 Handshake + Encrypted Record Proof & net-async Proof
# =============================================================================

def test_section7_live_tls13_and_net_async(sweat: str, td: str, libcrypto_ok: bool) -> None:
    print("\n=== Section 7: Live TLS 1.3 Handshake/Records + packages/net-async EVP Routing Proof ===")
    if not libcrypto_ok or not OPENSSL:
        print("  [SKIP] libcrypto or openssl CLI unavailable on host")
        return

    ca_cert, srv_key, srv_cert = make_ed25519_ca_and_leaf(td, "di_tls")

    # Test BOTH --features openssl-crypto AND --features awslc against live TLS 1.3 servers
    # covering BOTH TLS_AES_256_GCM_SHA384 and TLS_AES_128_GCM_SHA256 + >24 KiB multi-record payload!
    for provider, feat in [("openssl", "openssl-crypto"), ("awslc", "awslc")]:
        p256 = free_port()
        p128 = free_port()
        payload_big = ("SWEAT-TLS13-CRYPTO-DI-RECORD-" * 900).encode("ascii")  # 26,100 bytes (> 16 KiB -> multi-record!)

        srv256 = subprocess.Popen(
            ["openssl", "s_server", "-accept", f"127.0.0.1:{p256}", "-cert", srv_cert, "-key", srv_key,
             "-tls1_3", "-groups", "x25519", "-ciphersuites", "TLS_AES_256_GCM_SHA384", "-naccept", "2", "-www"],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        )
        srv128 = subprocess.Popen(
            ["openssl", "s_server", "-accept", f"127.0.0.1:{p128}", "-cert", srv_cert, "-key", srv_key,
             "-tls1_3", "-groups", "x25519", "-ciphersuites", "TLS_AES_128_GCM_SHA256", "-naccept", "2", "-www"],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        )

        # Also start a Python TLS 1.3 server returning a >24 KiB encrypted application-data response
        p_big = free_port()
        big_ready = threading.Event()
        def run_big_srv():
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_3
            ctx.load_cert_chain(srv_cert, srv_key)
            ls = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            ls.bind(("127.0.0.1", p_big))
            ls.listen(2)
            ls.settimeout(12.0)
            big_ready.set()
            try:
                conn, _ = ls.accept()
                with ctx.wrap_socket(conn, server_side=True) as tls:
                    _ = tls.recv(4096)
                    resp = (
                        f"HTTP/1.0 200 OK\r\nContent-Length: {len(payload_big)}\r\n\r\n".encode("ascii")
                        + payload_big
                    )
                    tls.sendall(resp)
                    try:
                        tls.unwrap()
                    except Exception:
                        pass
            except Exception:
                pass
            finally:
                ls.close()

        thr_big = threading.Thread(target=run_big_srv, daemon=True)
        thr_big.start()

        try:
            ready = wait_port(p256) and wait_port(p128) and big_ready.wait(timeout=4.0)
            if not ready:
                check(False, f"TLS 1.3 test servers failed to start ({provider})")
                continue

            with_stats_fn = "with_openssl_crypto_stats" if provider == "openssl" else "with_awslc_crypto_stats"
            tls_src = f'''@forbid(unsafe)
module live_tls13_di_{provider}
use std.fs (read_to_string)
use std.io (println)
use std.rt (heap_live_count, to_int)
use std.tls (TlsConfig, TlsStream)
use std.pqc ({with_stats_fn})

fn read_all_tls(inout tls: TlsStream) io fails IoError -> String {{
  var out = ""
  loop {{
    let chunk = (inout tls).read_chunk()?
    if chunk.len() == 0usize {{ break }}
    out = out + chunk
  }}
  out
}}

fn do_request(port: U32, ca_pem: String) io fails IoError -> String {{
  let cfg = TlsConfig.with_ca_pem("localhost", ca_pem)
  var tls = TlsStream.connect_ipv4(127u8, 0u8, 0u8, 1u8, port, cfg)?
  (inout tls).write_all("GET / HTTP/1.0\\r\\nHost: localhost\\r\\n\\r\\n")?
  let body = read_all_tls(inout tls)?
  (inout tls).close()
  body
}}

fn run_tls_di() io -> Unit {{
  let ca_pem = match read_to_string("{ca_cert}") {{
    .ok(s) {{ s }}
    .err(_) {{ panic("read ca") }}
  }}
  let pair = {with_stats_fn}(fn() {{
    let r256 = match do_request({p256}u32, ca_pem) {{ .ok(s) {{ s }} .err(e) {{ panic("tls256: " + e.message) }} }}
    let r128 = match do_request({p128}u32, ca_pem) {{ .ok(s) {{ s }} .err(e) {{ panic("tls128: " + e.message) }} }}
    let rbig = match do_request({p_big}u32, ca_pem) {{ .ok(s) {{ s }} .err(e) {{ panic("tlsbig: " + e.message) }} }}
    assert r256.len() > 100usize
    assert r128.len() > 100usize
    assert rbig.len() > 26000usize
    0
  }})
  let st = pair.1
  /* Verify EVERY TLS 1.3 handshake + record crypto primitive routed through libcrypto EVP! */
  assert st.sha256_calls > 0u64
  assert st.sha384_calls > 0u64
  assert st.hmac_sha256_calls > 0u64
  assert st.hmac_sha384_calls > 0u64
  assert st.hkdf_sha256_calls > 0u64
  assert st.hkdf_sha384_calls > 0u64
  assert st.x25519_public_calls >= 3u64
  assert st.x25519_dh_calls >= 3u64
  assert st.ed25519_verify_calls >= 6u64
  assert st.aes128_gcm_seal_calls >= 2u64
  assert st.aes128_gcm_open_calls >= 3u64
  assert st.aes256_gcm_seal_calls >= 4u64
  assert st.aes256_gcm_open_calls >= 8u64
  assert st.random_bytes_calls >= 3u64
  assert st.evp_backend_calls >= 60u64
  assert st.native_backend_calls == 0u64
  println("LIVE_TLS13_{provider.upper()}_OK evp=" + to_int(st.evp_backend_calls).to_string()
    + " aes256_seal=" + to_int(st.aes256_gcm_seal_calls).to_string()
    + " aes256_open=" + to_int(st.aes256_gcm_open_calls).to_string()
    + " aes128_seal=" + to_int(st.aes128_gcm_seal_calls).to_string()
    + " aes128_open=" + to_int(st.aes128_gcm_open_calls).to_string()
    + " x25519_dh=" + to_int(st.x25519_dh_calls).to_string()
    + " ed25519_ver=" + to_int(st.ed25519_verify_calls).to_string())
}}

fn main() io -> Unit {{
  run_tls_di()
  assert heap_live_count() == 0u64
}}
'''
            ok_t, _, out_t, err_t = build_and_run(
                sweat, td, f"live_tls13_{provider}", tls_src,
                flags=["--features", feat, "--link-c", "-lcrypto"],
                timeout=30,
            )
            marker = f"LIVE_TLS13_{provider.upper()}_OK"
            summary_line = next((l.strip() for l in out_t.splitlines() if marker in l), "")
            check(ok_t and marker in out_t,
                  f"live TLS 1.3 handshake + >24 KiB multi-record transfer under `{provider}` ({summary_line})",
                  err_t or out_t)
        finally:
            for p in (srv256, srv128):
                try:
                    p.terminate()
                    p.wait(timeout=3)
                except Exception:
                    p.kill()
            thr_big.join(timeout=3)

    # Live packages/net-async FiberTlsListener + FiberTlsStream inside with_default_crypto_provider(.openssl)!
    pkg_dir = Path(td) / "net_async_di_pkg"
    (pkg_dir / "src").mkdir(parents=True, exist_ok=True)
    fibers_path = str(ROOT / "packages/fibers")
    net_async_path = str(ROOT / "packages/net-async")
    (pkg_dir / "sweat.json").write_text(json.dumps({
        "name": "net_async_di_pkg",
        "version": "0.1.0",
        "edition": "2026",
        "dependencies": {
            "fibers": {"path": fibers_path},
            "net_async": {"path": net_async_path},
        },
    }, indent=2))
    (pkg_dir / "src/main.swt").write_text(r'''module net_async_di_pkg.main

use fibers (Fiber, Runtime)
use net_async (FiberTlsListener, FiberTlsStream)
use std.io (println)
use std.pqc (
  CryptoProviderKind, crypto_provider_stats,
  with_default_crypto_provider, ct_eq
)
use std.rt (syscall, to_int, to_u32)
use std.thread (AtomicInt, SyncChannel)
use std.tls (TlsConfig, TlsServerConfig)

fn main() io -> Unit {
  let b0 = crypto_provider_stats()
  with_default_crypto_provider(CryptoProviderKind.openssl, fn() {
    let rt = Runtime.with_workers(2usize) else panic("runtime")
    let srv_cfg = TlsServerConfig.self_signed_ed25519("localhost") else panic("self-signed")
    let ok = rt.block_on(fn(f: Fiber) async io -> Int {
      let port_atom = AtomicInt.new(0)
      let scfg = srv_cfg
      let srv_jh = f.spawn_unit(fn(sf: Fiber) async io -> Unit {
        let listener = FiberTlsListener.bind_ipv4(127u8, 0u8, 0u8, 1u8, 0u32, scfg) else panic("bind")
        port_atom.store(to_int(listener.local_port()))
        match listener.accept(ref sf) {
          .ok(tls_in) {
            var tls = tls_in
            match (inout tls).read_chunk(ref sf, 4096usize) {
              .ok(chunk) {
                let _ = (inout tls).write_bytes(ref sf, ref chunk)
              }
              .err(_) {}
            }
            (inout tls).close(ref sf)
          }
          .err(_) {}
        }
      }) else panic("spawn srv")

      while port_atom.load() == 0 {
        let _ = f.sleep_ms(1u64)
      }
      let port = to_u32(port_atom.load())
      let ccfg = TlsConfig.insecure("localhost")
      var cli = FiberTlsStream.connect_ipv4(ref f, 127u8, 0u8, 0u8, 1u8, port, ccfg) else panic("connect")
      let msg = "net-async-evp-tls13-roundtrip".as_bytes()
      let _ = (inout cli).write_bytes(ref f, ref msg) else panic("write")
      let got = (inout cli).read_chunk(ref f, 4096usize) else panic("read")
      (inout cli).close(ref f)
      let _ = srv_jh.join(ref f)
      if ct_eq(got, msg) { 1 } else { 0 }
    }) else panic("block_on")
    assert ok == 1
  })
  let st = crypto_provider_stats().delta_since(b0)
  assert st.x25519_dh_calls >= 2u64
  assert st.ed25519_sign_calls >= 2u64
  assert st.aes256_gcm_seal_calls >= 4u64
  assert st.aes256_gcm_open_calls >= 4u64
  assert st.evp_backend_calls >= 30u64
  assert st.native_backend_calls == 0u64
  println("NET_ASYNC_TLS13_EVP_OK evp=" + to_int(st.evp_backend_calls).to_string()
    + " x25519_dh=" + to_int(st.x25519_dh_calls).to_string()
    + " ed_sign=" + to_int(st.ed25519_sign_calls).to_string()
    + " aes256_seal=" + to_int(st.aes256_gcm_seal_calls).to_string())
  unsafe { let _ = syscall(231, 0) }
}
''')
    na_bin = os.path.join(td, "net_async_di.bin")
    bn = run_cmd([sweat, "build", str(pkg_dir), "--no-cache", "--features", "openssl-crypto", "--link-c", "-lcrypto", "-o", na_bin, "--human"], timeout=120)
    if bn.returncode != 0:
        check(False, "packages/net-async FiberTlsListener+FiberTlsStream EVP build", bn.stdout + "\n" + bn.stderr)
    else:
        rn = run_cmd([na_bin], timeout=30)
        summary = next((l.strip() for l in rn.stdout.splitlines() if "NET_ASYNC_TLS13_EVP_OK" in l), "")
        check(rn.returncode == 0 and "NET_ASYNC_TLS13_EVP_OK" in rn.stdout,
              f"packages/net-async multi-worker FiberTlsStream TLS 1.3 routed 100% through libcrypto EVP ({summary})",
              f"rc={rn.returncode} out={rn.stdout!r} err={rn.stderr!r}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Sweat Entrypoint Crypto Provider DI test suite")
    parser.add_argument("--compiler", default=str(ROOT / "build/sweat-stage2"), help="Path to Sweat compiler binary")
    args = parser.parse_args()
    sweat = os.path.abspath(args.compiler)
    libcrypto_ok = has_libcrypto() and platform.system() == "Linux" and platform.machine() in ("x86_64", "AMD64", "aarch64", "arm64")
    print(f"Using compiler: {sweat} (libcrypto_ok={libcrypto_ok}, openssl_cli={bool(OPENSSL)})")

    with tempfile.TemporaryDirectory(prefix="sweat_crypto_di_") as td:
        test_section1_invariants(sweat, td)
        test_section2_effect_soundness_and_custom_handler(sweat, td)
        test_section3_fail_closed(sweat, td, libcrypto_ok)
        test_section4_5_parity_tamper_leaks(sweat, td, libcrypto_ok)
        test_section6_nesting_and_multithreading(sweat, td, libcrypto_ok)
        test_section7_live_tls13_and_net_async(sweat, td, libcrypto_ok)

    print(f"\nCRYPTO_DI SUMMARY: {PASS} passed, {FAIL} failed")
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
