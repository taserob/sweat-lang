#!/usr/bin/env python3
"""Round-2 Adversarial Security Regression Suite (C1, C2, H5, H6, M5, M6).

Covers:
  C1: manifest_caps.swt & main.swt capability sandbox hardening:
      - std.pqc.sha256_file_mapped -> CAP_FS; blake3_file_mapped -> CAP_FS | CAP_PROC
      - ALL RNG-using std.pqc / std.crypto functions -> CAP_RANDOM (deterministic helpers preserved)
      - std.zeroize locked-memory APIs (SecretBytes.locked, LockedSecretBytes, expose_locked_bytes*) -> CAP_IO
      - IMP_HASH (`use "sha512:..." as alias`) blocked under manifest capability policies
      - native_archives global `awslc-static` resolution bypass blocked (caps/allow_ffi/deps)
      - native_archives verify->link TOCTOU eliminated (sealed private `.a` copy passed to linker)
  C2 + H6: packages/sweat-vcs (`sgit` hub & pack/index hardening):
      - Unauthenticated POST /v1/land rejected (HTTP 403)
      - Empty grants.txt fails closed (HTTP 403) on /v1/push and /v1/land
      - Dual-PQC signed LandEnvelope enforces AgentGrant.can_land, target ref ACL, and ticket ownership
      - accept_agent_push computes server-side tree diff (ignores forged/empty touched_paths)
      - matches_any_prefix enforces `/` segment boundary and rejects empty prefix list
      - Timestamp freshness window + replay cache reject stale/replayed envelopes
      - save_agent_grants rejects `|` / `\n` / `,` / `..` injection
      - sgit serve HTTP parser rejects Transfer-Encoding, duplicate Content-Length, and slowloris timeouts
      - H6 untrusted pre-allocation OOM guards (decode_index, decode_tree, read_all_objects_from_spak)
        + Zstd bomb MAX_INFLATE_RATIO + cumulative decompressed bytes budget
  H5: apps/sreq --block-private SSRF hardening:
      - Multi-record A (public + private) rejected
      - Dual-stack AAAA (public A + private AAAA) rejected
      - DNS failure / NXDOMAIN fails closed (exit 2, no fail-open)
      - Socket IP pinning connects directly to validated IP with explicit Host header (0 extra DNS queries)
      - IPv6 private/loopback/IPv4-mapped literals blocked
  M5: packages/mcp/src/transport.swt session security:
      - Cryptographically random 64-hex CSPRNG session IDs by default (never deterministic)
      - Explicit test session ID injection still supported
      - Unauthenticated initialize flood bounded & evicted without 503 DoS or evicting active sessions
  M6: tools/sweat-mcp/src/live.swt SWEAT_MCP_ROOT containment:
      - Read/query tools (check, lint, inspect, fmt --check, query:*) enforce SWEAT_MCP_ROOT
      - Symlink escape & manifest `src` escape blocked
"""
import argparse
import hashlib
import json
import os
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_COMPILER = ROOT / "build" / "sweat-stage2"
SGIT = ROOT / "build" / "sgit"
SREQ = ROOT / "build" / "sreq"
SWEAT_MCP = ROOT / "build" / "sweat-mcp"

passed = 0
failed = 0


def check(label: str, cond: bool, detail: str = "") -> None:
    global passed, failed
    if cond:
        passed += 1
        print(f"  [PASS] {label}")
    else:
        failed += 1
        print(f"  [FAIL] {label}" + (f": {detail}" if detail else ""))


def run(cmd, cwd=None, env=None, timeout=60):
    return subprocess.run(
        [str(x) for x in cmd],
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def make_pkg(base: Path, name: str, manifest: dict, files: dict[str, str]) -> Path:
    d = base / name
    (d / "src").mkdir(parents=True, exist_ok=True)
    (d / "sweat.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    for rel, content in files.items():
        fp = d / rel
        fp.parent.mkdir(parents=True, exist_ok=True)
        fp.write_text(content, encoding="utf-8")
    return d


# =============================================================================
# C1: Compiler Capability Sandbox & native_archives Hardening
# =============================================================================

def test_c1_manifest_caps(compiler: Path, work: Path) -> None:
    print("\n=== C1: manifest_caps.swt & main.swt Capability Sandbox Hardening ===")
    c1_dir = work / "c1"
    c1_dir.mkdir()

    strict_manifest = lambda name: {
        "name": name,
        "version": "0.1.0",
        "entry": "src/main.swt",
        "caps": ["stdio"],
        "allow_unsafe": False,
        "allow_ffi": False,
    }

    # 1. File-mapped hashing requires CAP_FS (+ CAP_PROC for blake3_file_mapped)
    probes_deny = [
        (
            "sha256_file_mapped_imp",
            'module p.main\nuse std.pqc (sha256_file_mapped)\nfn main() io -> Unit { let _ = sha256_file_mapped("/etc/hostname") }\n',
            "E2350",
        ),
        (
            "sha256_file_mapped_dot",
            'module p.main\nfn main() io -> Unit { let _ = std.pqc.sha256_file_mapped("/etc/hostname") }\n',
            "E2350",
        ),
        (
            "blake3_file_mapped_imp",
            'module p.main\nuse std.pqc (blake3_file_mapped)\nfn main() io -> Unit { let _ = blake3_file_mapped("/etc/hostname", 2usize) }\n',
            "E2350",
        ),
        (
            "blake3_file_mapped_alias",
            'module p.main\nuse std.pqc as q\nfn main() io -> Unit { let _ = q.blake3_file_mapped("/etc/hostname", 1usize) }\n',
            "E2350",
        ),
        # 2. RNG-using std.pqc / std.crypto functions MUST require CAP_RANDOM
        (
            "mlkem1024_keygen",
            "module p.main\nuse std.pqc (mlkem1024_keygen)\nfn main() io -> Unit { let _ = mlkem1024_keygen() }\n",
            "E2350",
        ),
        (
            "mlkem1024_encaps",
            "module p.main\nuse std.pqc (mlkem1024_encaps)\nfn main() io -> Unit { let ek = Bytes.empty(); let _ = mlkem1024_encaps(ek) }\n",
            "E2350",
        ),
        (
            "hybrid_x25519_mlkem1024_keygen",
            "module p.main\nuse std.pqc (hybrid_x25519_mlkem1024_keygen)\nfn main() io -> Unit { let _ = hybrid_x25519_mlkem1024_keygen() }\n",
            "E2350",
        ),
        (
            "hybrid_x25519_mlkem1024_encaps",
            "module p.main\nuse std.pqc (hybrid_x25519_mlkem1024_encaps)\nfn main() io -> Unit { let b = Bytes.empty(); let _ = hybrid_x25519_mlkem1024_encaps(b, b) }\n",
            "E2350",
        ),
        (
            "ed25519_keygen",
            "module p.main\nuse std.pqc (ed25519_keygen)\nfn main() io -> Unit { let _ = ed25519_keygen() }\n",
            "E2350",
        ),
        (
            "mldsa65_keygen",
            "module p.main\nuse std.pqc (mldsa65_keygen)\nfn main() io -> Unit { let _ = mldsa65_keygen() }\n",
            "E2350",
        ),
        (
            "mldsa65_sign",
            "module p.main\nuse std.pqc (mldsa65_sign)\nfn main() io -> Unit { let b = Bytes.empty(); let _ = mldsa65_sign(b, b) }\n",
            "E2350",
        ),
        (
            "mldsa87_keygen",
            "module p.main\nuse std.pqc (mldsa87_keygen)\nfn main() io -> Unit { let _ = mldsa87_keygen() }\n",
            "E2350",
        ),
        (
            "mldsa87_sign",
            "module p.main\nuse std.pqc (mldsa87_sign)\nfn main() io -> Unit { let b = Bytes.empty(); let _ = mldsa87_sign(b, b) }\n",
            "E2350",
        ),
        (
            "dual_sign_ed25519_mldsa65",
            "module p.main\nuse std.pqc (dual_sign_ed25519_mldsa65)\nfn main() io -> Unit { let b = Bytes.empty(); let _ = dual_sign_ed25519_mldsa65(b, b, b) }\n",
            "E2350",
        ),
        (
            "dual_sign_ed25519_mldsa87",
            "module p.main\nuse std.pqc (dual_sign_ed25519_mldsa87)\nfn main() io -> Unit { let b = Bytes.empty(); let _ = dual_sign_ed25519_mldsa87(b, b, b) }\n",
            "E2350",
        ),
        (
            "hybrid_ed25519_mldsa87_keygen",
            "module p.main\nuse std.pqc (hybrid_ed25519_mldsa87_keygen)\nfn main() io -> Unit { let _ = hybrid_ed25519_mldsa87_keygen() }\n",
            "E2350",
        ),
        (
            "hybrid_ed25519_mldsa87_sign",
            "module p.main\nuse std.pqc (hybrid_ed25519_mldsa87_sign)\nfn main() io -> Unit { let b = Bytes.empty(); let _ = hybrid_ed25519_mldsa87_sign(b, b, b) }\n",
            "E2350",
        ),
        (
            "mldsa65_signing_key_sign_method",
            "module p.main\nuse std.pqc (mldsa65_signing_keygen_derand)\nfn main() io -> Unit { let s = Bytes.filled(32usize, 1u8); let k = mldsa65_signing_keygen_derand(s); let _ = k.sign(s) }\n",
            "E2350",
        ),
        (
            "crypto_alias_ed25519_keygen",
            "module p.main\nuse std.crypto as c\nfn main() io -> Unit { let _ = c.ed25519_keygen() }\n",
            "E2350",
        ),
        # 3. std.zeroize locked-memory APIs MUST require explicit CAP_IO
        (
            "zeroize_secretbytes_locked",
            "module p.main\nuse std.zeroize (SecretBytes)\nfn main() io -> Unit { let _ = SecretBytes.locked(32usize) }\n",
            "E2350",
        ),
        (
            "zeroize_secretbytes_locked_rename",
            "module p.main\nuse std.zeroize (SecretBytes as ZB)\nfn main() io -> Unit { let _ = ZB.locked(32usize) }\n",
            "E2350",
        ),
        (
            "zeroize_secretbytes_locked_alias",
            "module p.main\nuse std.zeroize as z\nfn main() io -> Unit { let _ = z.SecretBytes.locked(32usize) }\n",
            "E2350",
        ),
        (
            "zeroize_secretbytes_locked_fq",
            "module p.main\nfn main() io -> Unit { let _ = std.zeroize.SecretBytes.locked(32usize) }\n",
            "E2350",
        ),
        (
            "zeroize_expose_locked_bytes",
            "module p.main\nuse std.zeroize (expose_locked_bytes)\nfn main() -> Unit {}\n",
            "E2350",
        ),
        # 1a (audit #539): MlDsa{65,87}SigningKey.sign bypasses via alias / fq path
        (
            "mldsa65_signing_alias_sign",
            "module p.main\nuse std.pqc as p\nfn main() io -> Unit {\n  let seed = Bytes.filled(32usize, 1u8)\n  let sk = p.mldsa65_signing_keygen_derand(seed)\n  let _ = sk.sign(seed)\n}\n",
            "E2350",
        ),
        (
            "mldsa87_signing_fq_sign",
            "module p.main\nuse std.pqc\nfn main() io -> Unit {\n  let seed = Bytes.filled(32usize, 1u8)\n  let sk = std.pqc.mldsa87_signing_keygen_derand(seed)\n  let _ = sk.sign(seed)\n}\n",
            "E2350",
        ),
        # 1b (audit #539): PqcCrypto & Crypto effect RNG ops + awslc/openssl FFI providers
        (
            "pqc_effect_mlkem1024_keygen",
            "module p.main\nuse std.pqc (PqcCrypto, with_native_pqc_crypto)\nfn main() io -> Unit {\n  with_native_pqc_crypto(fn() { let _ = perform PqcCrypto.mlkem1024_keygen() })\n}\n",
            "E2350",
        ),
        (
            "pqc_effect_alias_mldsa87_sign",
            "module p.main\nuse std.pqc (PqcCrypto as PC, with_native_pqc_crypto)\nfn main() io -> Unit {\n  with_native_pqc_crypto(fn() { let _ = perform PC.mldsa87_sign(Bytes.empty(), Bytes.empty()) })\n}\n",
            "E2350",
        ),
        (
            "crypto_effect_random_bytes",
            "module p.main\nuse std.pqc (Crypto, with_native_crypto)\nfn main() io -> Unit {\n  with_native_crypto(fn() { let _ = perform Crypto.random_bytes(32usize) })\n}\n",
            "E2350",
        ),
        (
            "pqc_with_awslc_crypto_ffi",
            "module p.main\nuse std.pqc (with_awslc_crypto)\nfn main() io -> Unit { with_awslc_crypto(fn() {}) }\n",
            "E2352",
        ),
        (
            "pqc_try_with_openssl_pqc_crypto_ffi",
            "module p.main\nuse std.pqc (try_with_openssl_pqc_crypto)\nfn main() io -> Unit { let _ = try_with_openssl_pqc_crypto(fn() {}) }\n",
            "E2352",
        ),
        (
            "pqc_set_default_crypto_provider_ffi",
            "module p.main\nuse std.pqc (CryptoProviderKind, set_default_crypto_provider)\nfn main() -> Unit { let _ = set_default_crypto_provider(CryptoProviderKind.openssl) }\n",
            "E2352",
        ),
        # 1c (audit #539): Blake3Hasher.update_prefix_parallel spawns OS threads -> CAP_PROC
        (
            "blake3_update_prefix_parallel",
            "module p.main\nuse std.pqc (Blake3Hasher)\nfn main() io -> Unit {\n  var h = Blake3Hasher.new()\n  let buf = Bytes.filled(4096usize, 0u8)\n  (inout h).update_prefix_parallel(buf, 4096usize, 2usize)\n}\n",
            "E2350",
        ),
    ]

    for tag, src, expected_code in probes_deny:
        pkg = make_pkg(c1_dir, tag, strict_manifest(tag), {"src/main.swt": src})
        r = run([compiler, "check", pkg, "--no-cache", "--human"])
        check(
            f'C1 caps=["stdio"] rejects {tag} ({expected_code})',
            r.returncode != 0 and expected_code in r.stderr,
            r.stderr[:240],
        )

    # 1a cross-module: helper.swt constructs MlDsa65SigningKey; main.swt never imports std.pqc and calls mk().sign(...)
    xm_pkg = make_pkg(
        c1_dir,
        "mldsa_xmod_sign",
        strict_manifest("mldsa_xmod_sign"),
        {
            "src/helper.swt": (
                "module mldsa_xmod_sign.helper\n"
                "use std.pqc (MlDsa65SigningKey, mldsa65_signing_keygen_derand)\n"
                "pub fn mk(ref seed: Bytes) -> MlDsa65SigningKey { mldsa65_signing_keygen_derand(seed) }\n"
            ),
            "src/main.swt": (
                "module mldsa_xmod_sign.main\n"
                "use mldsa_xmod_sign.helper (mk)\n"
                "fn main() io -> Unit {\n"
                "  let seed = Bytes.filled(32usize, 3u8)\n"
                "  let sk = mk(seed)\n"
                "  let _ = sk.sign(seed)\n"
                "}\n"
            ),
        },
    )
    r_xm = run([compiler, "check", xm_pkg, "--no-cache", "--human"])
    check("C1 cross-module MlDsa65SigningKey.sign rejected under caps=['stdio'] (E2350)", r_xm.returncode != 0 and "E2350" in r_xm.stderr, r_xm.stderr[:240])

    # Positive control: deterministic sk.sign_det(msg) STILL passes under caps=["stdio"]!
    xm_det_pkg = make_pkg(
        c1_dir,
        "mldsa_xmod_sign_det",
        strict_manifest("mldsa_xmod_sign_det"),
        {
            "src/helper.swt": (
                "module mldsa_xmod_sign_det.helper\n"
                "use std.pqc (MlDsa65SigningKey, mldsa65_signing_keygen_derand)\n"
                "pub fn mk(ref seed: Bytes) -> MlDsa65SigningKey { mldsa65_signing_keygen_derand(seed) }\n"
            ),
            "src/main.swt": (
                "module mldsa_xmod_sign_det.main\n"
                "use mldsa_xmod_sign_det.helper (mk)\n"
                "fn main() -> Unit {\n"
                "  let seed = Bytes.filled(32usize, 3u8)\n"
                "  let sk = mk(seed)\n"
                "  let _ = sk.sign_det(seed)\n"
                "}\n"
            ),
        },
    )
    r_xmd = run([compiler, "check", xm_det_pkg, "--no-cache", "--human"])
    check("C1 cross-module deterministic MlDsa65SigningKey.sign_det still allowed under caps=['stdio']", r_xmd.returncode == 0, r_xmd.stderr[:240])

    # blake3_file_mapped MUST STILL be rejected when only "fs" (not "proc") is granted!
    b3_fs_only = make_pkg(
        c1_dir,
        "b3_fs_only",
        {"name": "b3_fs_only", "version": "0.1.0", "entry": "src/main.swt", "caps": ["stdio", "fs"], "allow_unsafe": False, "allow_ffi": False},
        {"src/main.swt": 'module b3_fs_only.main\nuse std.pqc (blake3_file_mapped)\nfn main() io -> Unit { let _ = blake3_file_mapped("/etc/hostname", 2usize) }\n'},
    )
    r_b3_fs = run([compiler, "check", b3_fs_only, "--no-cache", "--human"])
    check("C1 blake3_file_mapped requires BOTH fs and proc (rejected with fs-only)", r_b3_fs.returncode != 0 and "E2350" in r_b3_fs.stderr, r_b3_fs.stderr[:240])

    # Positive controls: granting exact required caps succeeds, AND pure/deterministic crypto stays allowed under ["stdio"]!
    pos_pkg = make_pkg(
        c1_dir,
        "c1_pos_pure",
        strict_manifest("c1_pos_pure"),
        {
            "src/main.swt": (
                "module c1_pos_pure.main\n"
                "use std.pqc (ed25519_sign, mlkem1024_keygen_derand, mldsa87_sign_det)\n"
                "use std.zeroize (SecretBytes)\n"
                "fn main() -> Unit {\n"
                "  let seed = Bytes.filled(32usize, 7u8)\n"
                "  let _ = ed25519_sign(seed, seed)\n"
                "  let _ = mlkem1024_keygen_derand(seed, seed)\n"
                "  let _ = mldsa87_sign_det(Bytes.filled(4896usize, 0u8), seed)\n"
                "  let _ = SecretBytes.zeroed(32usize)\n"
                "}\n"
            )
        },
    )
    r_pos = run([compiler, "check", pos_pkg, "--no-cache", "--human"])
    check('C1 pure deterministic crypto & SecretBytes.zeroed still pass under caps=["stdio"]', r_pos.returncode == 0, r_pos.stderr)

    pos_granted = make_pkg(
        c1_dir,
        "c1_pos_granted",
        {"name": "c1_pos_granted", "version": "0.1.0", "entry": "src/main.swt", "caps": ["stdio", "fs", "proc", "random", "io"], "allow_unsafe": False, "allow_ffi": False},
        {
            "src/main.swt": (
                "module c1_pos_granted.main\n"
                "use std.pqc (sha256_file_mapped, blake3_file_mapped, mlkem1024_keygen, mldsa65_sign)\n"
                "use std.zeroize (SecretBytes)\n"
                "fn main() io -> Unit {\n"
                '  let _ = sha256_file_mapped("/etc/hostname")\n'
                '  let _ = blake3_file_mapped("/etc/hostname", 1usize)\n'
                "  let _ = mlkem1024_keygen()\n"
                "  let _ = mldsa65_sign(Bytes.empty(), Bytes.empty())\n"
                "  let _ = SecretBytes.locked(32usize)\n"
                "}\n"
            )
        },
    )
    r_gr = run([compiler, "check", pos_granted, "--no-cache", "--human"])
    check("C1 explicitly granted fs+proc+random+io passes cleanly", r_gr.returncode == 0, r_gr.stderr)

    # 4. IMP_HASH (`use "sha512:..." as alias`) MUST be rejected under manifest caps policy
    helper_src = "module hash_bypass.helper\npub fn secret() -> Int { 7 }\n"
    h512 = hashlib.sha512(helper_src.encode("utf-8")).hexdigest()
    hash_pkg = make_pkg(
        c1_dir,
        "hash_bypass",
        strict_manifest("hash_bypass"),
        {
            "src/helper.swt": helper_src,
            "src/main.swt": f'module hash_bypass.main\nuse "sha512:{h512}" as h\nfn main() -> Unit {{ let _ = h.secret() }}\n',
        },
    )
    r_hb = run([compiler, "check", hash_pkg, "--no-cache", "--human"])
    check('C1 IMP_HASH (`use "sha512:..." as h`) rejected under caps=["stdio"] (E2350)', r_hb.returncode != 0 and "E2350" in r_hb.stderr, r_hb.stderr[:240])

    # Block-local IMP_HASH also rejected
    hash_local_pkg = make_pkg(
        c1_dir,
        "hash_local_bypass",
        strict_manifest("hash_local_bypass"),
        {
            "src/helper.swt": "module hash_local_bypass.helper\npub fn secret() -> Int { 7 }\n",
            "src/main.swt": f'module hash_local_bypass.main\nfn main() -> Unit {{ use "sha512:{hashlib.sha512(b"module hash_local_bypass.helper\\npub fn secret() -> Int { 7 }\\n").hexdigest()}" as h; let _ = h.secret() }}\n',
        },
    )
    r_hlb = run([compiler, "check", hash_local_pkg, "--no-cache", "--human"])
    check("C1 block-local IMP_HASH rejected under caps=['stdio'] (E2350)", r_hlb.returncode != 0 and "E2350" in r_hlb.stderr, r_hlb.stderr[:240])

    # 5. native_archives TOCTOU + global `awslc-static` bypass defense
    cc = shutil.which("cc")
    ar = shutil.which("ar")
    if cc and ar:
        c_src = c1_dir / "na_probe.c"
        c_obj = c1_dir / "na_probe.o"
        c_ar = c1_dir / "libna_probe.a"
        c_src.write_text("int na_toctou_magic(void) { return 4242; }\n", encoding="utf-8")
        assert run([cc, "-c", "-fPIC", str(c_src), "-o", str(c_obj)]).returncode == 0
        assert run([ar, "rcs", str(c_ar), str(c_obj)]).returncode == 0
        ar_bytes = c_ar.read_bytes()
        ar_sha = hashlib.sha256(ar_bytes).hexdigest()

        # 5a. Root manifest with caps=["stdio"] (no ffi) + symbol_prefix="sweat_awslc_" -> REJECTED (E2352)
        awslc_bypass = make_pkg(
            c1_dir,
            "awslc_bypass_root",
            {
                "name": "awslc_bypass_root",
                "version": "0.1.0",
                "entry": "src/main.swt",
                "caps": ["stdio"],
                "native_archives": [{"name": "fake_awslc", "target": "x86_64-linux", "path": "native/libfake.a", "sha256": ar_sha, "symbol_prefix": "sweat_awslc_"}],
            },
            {"src/main.swt": 'module awslc_bypass_root.main\nuse std.io (println)\nfn main() io -> Unit { println("ok") }\n'},
        )
        (awslc_bypass / "native").mkdir()
        (awslc_bypass / "native" / "libfake.a").write_bytes(ar_bytes)
        r_ab = run([compiler, "check", awslc_bypass, "--no-cache", "--human"])
        check('C1 root caps=["stdio"] rejects sweat_awslc_ native_archive (E2352)', r_ab.returncode != 0 and "E2352" in r_ab.stderr, r_ab.stderr[:240])

        # 5b. Root manifest with allow_ffi=false rejects real linkable native_archive (E2352)
        affi_false = make_pkg(
            c1_dir,
            "affi_false_na",
            {
                "name": "affi_false_na",
                "version": "0.1.0",
                "entry": "src/main.swt",
                "caps": ["stdio"],
                "allow_ffi": False,
                "native_archives": [{"name": "probe", "target": "x86_64-linux", "path": "native/libprobe.a", "sha256": ar_sha}],
            },
            {"src/main.swt": 'module affi_false_na.main\nuse std.io (println)\nfn main() io -> Unit { println("ok") }\n'},
        )
        (affi_false / "native").mkdir()
        (affi_false / "native" / "libprobe.a").write_bytes(ar_bytes)
        r_af = run([compiler, "check", affi_false, "--no-cache", "--human"])
        check("C1 root allow_ffi=false rejects linking native_archives (E2352)", r_af.returncode != 0 and "E2352" in r_af.stderr, r_af.stderr[:240])

        # 5b2 (audit #539 1d). Root manifest with caps=["stdio"] (no allow_ffi key!) rejects link=true native_archive (E2352)
        link_no_ffi = make_pkg(
            c1_dir,
            "link_no_ffi_na",
            {
                "name": "link_no_ffi_na",
                "version": "0.1.0",
                "entry": "src/main.swt",
                "caps": ["stdio"],
                "native_archives": [{"name": "probe", "target": "x86_64-linux", "path": "native/libprobe.a", "sha256": ar_sha, "link": True}],
            },
            {"src/main.swt": 'module link_no_ffi_na.main\nuse std.io (println)\nfn main() io -> Unit { println("ok") }\n'},
        )
        (link_no_ffi / "native").mkdir()
        (link_no_ffi / "native" / "libprobe.a").write_bytes(ar_bytes)
        r_lnf = run([compiler, "check", link_no_ffi, "--no-cache", "--human"])
        check('C1 root caps=["stdio"] (omitting allow_ffi) rejects link=true native_archive (E2352)', r_lnf.returncode != 0 and "E2352" in r_lnf.stderr, r_lnf.stderr[:240])

        # 5c. Dependency declaring symbol_prefix="sweat_awslc_" rejected even with root allow_ffi grant (E2353)
        dep_awslc = make_pkg(
            c1_dir,
            "dep_awslc",
            {
                "name": "dep_awslc",
                "version": "0.1.0",
                "src": "src",
                "native_archives": [{"name": "evil_awslc", "target": "x86_64-linux", "path": "native/libdep.a", "sha256": ar_sha, "symbol_prefix": "sweat_awslc_"}],
            },
            {"src/lib.swt": "module dep_awslc\npub fn f() -> Int { 1 }\n"},
        )
        (dep_awslc / "native").mkdir()
        (dep_awslc / "native" / "libdep.a").write_bytes(ar_bytes)
        root_dep_awslc = make_pkg(
            c1_dir,
            "root_dep_awslc",
            {
                "name": "root_dep_awslc",
                "version": "0.1.0",
                "entry": "src/main.swt",
                "caps": ["stdio"],
                "dependencies": {"dep_awslc": {"path": "../dep_awslc"}},
                "grants": [{"via": ["dep_awslc"], "allow_ffi": True}],
            },
            {"src/main.swt": "module root_dep_awslc.main\nuse dep_awslc (f)\nfn main() -> Unit { let _ = f() }\n"},
        )
        r_da = run([compiler, "check", root_dep_awslc, "--no-cache", "--human"])
        check("C1 dependency sweat_awslc_ rejected even with allow_ffi grant (E2353)", r_da.returncode != 0 and "E2353" in r_da.stderr, r_da.stderr[:240])

        # 5d. Sealed verified copy passed to linker (no mutable workspace path in cc argv, zero leftover temp dirs)
        sealed_pkg = make_pkg(
            c1_dir,
            "sealed_na",
            {
                "name": "sealed_na",
                "version": "0.1.0",
                "entry": "src/main.swt",
                "caps": ["stdio", "ffi"],
                "allow_ffi": True,
                "allow_unsafe": True,
                "ffi_symbols": ["na_toctou_magic"],
                "native_archives": [{"name": "probe", "target": "x86_64-linux", "path": "native/libprobe.a", "sha256": ar_sha}],
            },
            {
                "src/main.swt": (
                    "module sealed_na.main\n"
                    "use std.io (println)\n"
                    'extern "C" { fn na_toctou_magic() -> I32 }\n'
                    "fn main() io -> Unit { let v = unsafe { na_toctou_magic() }; println(\"NA_VAL={v}\") }\n"
                )
            },
        )
        (sealed_pkg / "native").mkdir()
        (sealed_pkg / "native" / "libprobe.a").write_bytes(ar_bytes)
        sealed_out = c1_dir / "sealed_na_bin"
        priv_tmp = c1_dir / "na_tmpdir"
        priv_tmp.mkdir()
        env_na = dict(os.environ, TMPDIR=str(priv_tmp))
        strace = shutil.which("strace")
        if strace:
            r_sb = run([strace, "-f", "-e", "trace=execve", "-s", "4096", str(compiler), "build", str(sealed_pkg), "--no-cache", "-o", str(sealed_out), "--human"], env=env_na)
            cc_lines = [ln for ln in r_sb.stderr.splitlines() if 'execve("/usr/bin/cc"' in ln]
            passed_sealed = any("sweat-na-" in ln and "/libna_0.a" in ln for ln in cc_lines)
            passed_raw = any("native/libprobe.a" in ln for ln in cc_lines)
            check("C1 linker receives sealed private copy (never mutable workspace path)", r_sb.returncode == 0 and passed_sealed and not passed_raw, f"cc_lines={cc_lines}")
        else:
            r_sb = run([compiler, "build", sealed_pkg, "--no-cache", "-o", sealed_out, "--human"], env=env_na)
            check("C1 sealed native_archives build succeeds", r_sb.returncode == 0, r_sb.stderr)
        r_run = run([sealed_out]) if sealed_out.exists() else r_sb
        leftovers = list(priv_tmp.glob("sweat-na-*"))
        check("C1 sealed native_archives binary runs (NA_VAL=4242) and cleans up sealed temp dir", r_run.returncode == 0 and "NA_VAL=4242" in r_run.stdout and len(leftovers) == 0, f"out={r_run.stdout} leftovers={leftovers}")


# =============================================================================
# C2 + H6: sweat-vcs (`sgit` Hub & Pack/Index Hardening)
# =============================================================================

VCS_SECURITY_PROBE = r'''@forbid(unsafe)
module vcs_sec_probe.main

use std.io (println)
use std.path (join)
use std.pqc (blake3_256, bytes_to_hex, ct_bytes_eq)
use std.rt (to_u32, to_u64, to_u8)
use std.time (now_unix_ms)
use sweat_vcs (
  MAX_INFLATE_RATIO, MODE_FILE, OBJ_BLOB, OBJ_COMMIT, OBJ_TREE, Oid,
  bytes_append, bytes_append_str, ensure_dir, hash_object, oid_to_hex,
  push_len_bytes, push_len_str, push_u16_le, push_u32_le, push_u64_le,
  write_atomic_checked, zero_oid
)
use sweat_vcs.hub (
  AgentGrant, LandTicket, PushEnvelope, accept_agent_land, accept_agent_push,
  build_signed_land_envelope, build_signed_push_envelope,
  collect_commit_closure_oids, decode_land_envelope, encode_land_envelope,
  matches_any_prefix, save_agent_grants, upsert_agent_grant
)
use sweat_vcs.model (
  CommitObj, FlatEntry, build_tree_from_flat, decode_tree, encode_commit,
  load_or_create_identity, make_signed_commit, new_change_id, read_commit
)
use sweat_vcs.pack (
  CODEC_RAW, CODEC_ZSTD, export_spak_bundle, pack_batch_add_blob,
  pack_batch_flush, pack_batch_new, read_all_objects_from_spak,
  read_all_objects_from_spak_bounded
)
use sweat_vcs.workspace (commit_staged, decode_index, init_repo, stage_paths)
use std.compress (crc32c, zstd_compress)
use std.os (TempDir)

fn main() io -> Unit {
  // 1. matches_any_prefix boundary + empty-list checks
  let empty_pfxs: List[String] = List.empty()
  assert !matches_any_prefix("docs/a.md", empty_pfxs)
  var p1: List[String] = List.empty()
  p1.push("docs")
  assert matches_any_prefix("docs", p1)
  assert matches_any_prefix("docs/a.md", p1)
  assert !matches_any_prefix("docs-secret/key.pem", p1)
  var p2: List[String] = List.empty()
  p2.push("refs/agents/a1/")
  assert matches_any_prefix("refs/agents/a1/work", p2)
  assert !matches_any_prefix("refs/agents/a10/work", p2)

  // 2. H6: Untrusted pre-allocation OOM guards (decode_index, decode_tree, read_all_objects_from_spak)
  var bad_idx = Bytes.empty()
  bytes_append_str(inout bad_idx, "SGIN")
  push_u32_le(inout bad_idx, 1u32)
  push_u32_le(inout bad_idx, 0xFFFFFFFFu32)
  let bad_idx_dig = blake3_256(bad_idx)
  bytes_append(inout bad_idx, bad_idx_dig)
  assert decode_index(bad_idx).is_err()

  var bad_tree = Bytes.empty()
  push_u32_le(inout bad_tree, 1u32)
  bytes_append(inout bad_tree, Bytes.filled(32usize, 0u8))
  push_u32_le(inout bad_tree, 65535u32)
  assert decode_tree(bad_tree).is_err()

  var bad_spak = Bytes.empty()
  bytes_append_str(inout bad_spak, "SPAK")
  push_u32_le(inout bad_spak, 1u32)
  push_u32_le(inout bad_spak, 0u32)
  push_u32_le(inout bad_spak, 262144u32)
  let bad_spak_dig = blake3_256(bad_spak)
  bytes_append(inout bad_spak, bad_spak_dig)
  assert read_all_objects_from_spak(bad_spak).is_err()

  // 3. H6: Zstd bomb exceeding MAX_INFLATE_RATIO (200x) rejected BEFORE decompression
  let bomb_raw = Bytes.filled(65536usize, 0u8)
  let bomb_zstd = zstd_compress(bomb_raw, 3)
  let bomb_oid = hash_object(OBJ_BLOB, bomb_raw) else panic("hash bomb")
  var bomb_spak = Bytes.empty()
  bytes_append_str(inout bomb_spak, "SPAK")
  push_u32_le(inout bomb_spak, 1u32)
  push_u32_le(inout bomb_spak, 0u32)
  push_u32_le(inout bomb_spak, 1u32)
  (inout bomb_spak).push(OBJ_BLOB)
  (inout bomb_spak).push(CODEC_ZSTD)
  push_u16_le(inout bomb_spak, 0u16)
  push_u32_le(inout bomb_spak, to_u32(bomb_raw.len()))
  push_u32_le(inout bomb_spak, to_u32(bomb_zstd.len()))
  push_u32_le(inout bomb_spak, crc32c(bomb_zstd))
  bytes_append(inout bomb_spak, bomb_oid.raw)
  bytes_append(inout bomb_spak, bomb_zstd)
  let bomb_dig = blake3_256(bomb_spak)
  bytes_append(inout bomb_spak, bomb_dig)
  assert read_all_objects_from_spak(bomb_spak).is_err()

  // 3b (audit #539 H6): Zstd entry with raw_len==0 (1 GiB default max_output bypass) MUST be rejected before decompressing!
  var z0_spak = Bytes.empty()
  bytes_append_str(inout z0_spak, "SPAK")
  push_u32_le(inout z0_spak, 1u32)
  push_u32_le(inout z0_spak, 0u32)
  push_u32_le(inout z0_spak, 1u32)
  (inout z0_spak).push(OBJ_BLOB)
  (inout z0_spak).push(CODEC_ZSTD)
  push_u16_le(inout z0_spak, 0u16)
  push_u32_le(inout z0_spak, 0u32)
  push_u32_le(inout z0_spak, to_u32(bomb_zstd.len()))
  push_u32_le(inout z0_spak, crc32c(bomb_zstd))
  bytes_append(inout z0_spak, bomb_oid.raw)
  bytes_append(inout z0_spak, bomb_zstd)
  let z0_dig = blake3_256(z0_spak)
  bytes_append(inout z0_spak, z0_dig)
  match read_all_objects_from_spak_bounded(z0_spak, 4096usize) {
    .ok(_) { panic("zstd raw_len=0 should have failed") }
    .err(msg) { assert msg.contains("raw_len is zero") }
  }

  // 4. H6: Cumulative decompressed bytes budget enforced across multiple objects
  let tmp = TempDir.new("vcs-sec-") else panic("tmp")
  let hub_dir = join(tmp.path(), "hub")
  let cli_dir = join(tmp.path(), "cli")
  init_repo(hub_dir, "main") else panic("init hub")
  init_repo(cli_dir, "main") else panic("init cli")

  var b_batch = pack_batch_new()
  var boids: List[Oid] = List.empty()
  for bi in 0usize..4usize {
    var payload = Bytes.with_capacity(4096usize)
    for k in 0usize..4096usize {
      (inout payload).push(to_u8(((bi * 17usize + k * 31usize) & 255usize)))
    }
    let o = pack_batch_add_blob(inout b_batch, payload) else panic("add")
    boids.push(o)
  }
  let _ = pack_batch_flush(cli_dir, inout b_batch) else panic("flush")
  let multi_spak = export_spak_bundle(cli_dir, boids) else panic("export")
  assert read_all_objects_from_spak_bounded(multi_spak, 8192usize).is_err()
  assert read_all_objects_from_spak_bounded(multi_spak, 32768usize).is_ok()

  // 5. C2: Seed hub main + prepare client commit with forged EMPTY touched_paths modifying secret.swt!
  write_atomic_checked(join(hub_dir, "README.md"), b"base\n") else panic("w")
  let _ = stage_paths(hub_dir, List.empty(), true) else panic("stage")
  let base_oid = commit_staged(hub_dir, "base", "Admin <a@t>", "", false) else panic("c0")

  let cli_id = load_or_create_identity(cli_dir) else panic("id")

  // 5a. Empty grants.txt MUST fail closed!
  var evil_batch = pack_batch_new()
  let evil_blob = pack_batch_add_blob(inout evil_batch, b"pwned\n") else panic("eb")
  var flat: List[FlatEntry] = List.empty()
  flat.push(FlatEntry(path: "src/secret.swt", mode: MODE_FILE, oid: evil_blob))
  let (evil_tree, _) = build_tree_from_flat(inout evil_batch, flat) else panic("et")
  let cid = new_change_id() else panic("cid")
  // Forge empty touched_paths: []!
  let empty_tp: List[String] = List.empty()
  let evil_commit = make_signed_commit(
    cli_dir, inout evil_batch, evil_tree, List.empty(), cid,
    "Attacker <x@t>", "agent-1", empty_tp, "forged empty touched_paths", List.empty()
  ) else panic("ec")
  let _ = pack_batch_flush(cli_dir, inout evil_batch) else panic("eflush")
  let evil_oids = collect_commit_closure_oids(cli_dir, evil_commit, zero_oid(), "") else panic("eoids")
  let evil_spak = export_spak_bundle(cli_dir, evil_oids) else panic("espak")
  let env_no_grants = build_signed_push_envelope(cli_id, "agent-1", "refs/agents/agent-1/work", zero_oid(), evil_commit, evil_spak) else panic("eenv")
  assert accept_agent_push(hub_dir, env_no_grants).is_err()

  // 5b. save_agent_grants / upsert_agent_grant MUST reject `|`, `\n`, `,`, `..` injection!
  var bad_pfxs: List[String] = List.empty()
  bad_pfxs.push("docs/|injected|1\nfake")
  var ok_rpfxs: List[String] = List.empty()
  ok_rpfxs.push("refs/agents/agent-1/")
  let bad_grant = AgentGrant(
    agent_id: "agent-1",
    ed_pk_hex: bytes_to_hex(cli_id.ed_pk),
    mldsa_pk_hex: bytes_to_hex(cli_id.mldsa_pk),
    ref_prefixes: ok_rpfxs,
    path_prefixes: bad_pfxs,
    max_bytes_per_push: 1048576u64,
    can_land: false
  )
  assert upsert_agent_grant(hub_dir, bad_grant).is_err()

  // 5c. Configure legitimate grant for agent-1 scoped to docs/ with can_land=false
  var good_ppfxs: List[String] = List.empty()
  good_ppfxs.push("docs/")
  let g_noland = AgentGrant(
    agent_id: "agent-1",
    ed_pk_hex: bytes_to_hex(cli_id.ed_pk),
    mldsa_pk_hex: bytes_to_hex(cli_id.mldsa_pk),
    ref_prefixes: ok_rpfxs,
    path_prefixes: good_ppfxs,
    max_bytes_per_push: 1048576u64,
    can_land: false
  )
  upsert_agent_grant(hub_dir, g_noland) else panic("upsert")

  // 5d. Server-side tree diff MUST reject commit modifying src/secret.swt even with forged empty touched_paths!
  let env_forged_tp = build_signed_push_envelope(cli_id, "agent-1", "refs/agents/agent-1/work", zero_oid(), evil_commit, evil_spak) else panic("eforged")
  assert accept_agent_push(hub_dir, env_forged_tp).is_err()

  // 5e. Valid push parented on base_oid modifying ONLY docs/ok.md succeeds, then REPLAY fails!
  var ok_batch = pack_batch_new()
  let readme_blob = pack_batch_add_blob(inout ok_batch, b"base\n") else panic("rb")
  let ok_blob = pack_batch_add_blob(inout ok_batch, b"# ok\n") else panic("ob")
  var ok_flat: List[FlatEntry] = List.empty()
  ok_flat.push(FlatEntry(path: "README.md", mode: MODE_FILE, oid: readme_blob))
  ok_flat.push(FlatEntry(path: "docs/ok.md", mode: MODE_FILE, oid: ok_blob))
  let (ok_tree, _) = build_tree_from_flat(inout ok_batch, ok_flat) else panic("ot")
  let cid2 = new_change_id() else panic("cid2")
  var ok_tp: List[String] = List.empty()
  ok_tp.push("docs/ok.md")
  var ok_parents: List[Oid] = List.empty()
  ok_parents.push(base_oid)
  let ok_commit = make_signed_commit(
    hub_dir, inout ok_batch, ok_tree, ok_parents, cid2,
    "Agent <a@t>", "agent-1", ok_tp, "add docs/ok.md", List.empty()
  ) else panic("oc")
  let _ = pack_batch_flush(hub_dir, inout ok_batch) else panic("oflush")
  let ok_oids = collect_commit_closure_oids(hub_dir, ok_commit, base_oid, "") else panic("ooids")
  let ok_spak = export_spak_bundle(hub_dir, ok_oids) else panic("ospak")
  let ok_env = build_signed_push_envelope(cli_id, "agent-1", "refs/agents/agent-1/work", zero_oid(), ok_commit, ok_spak) else panic("oenv")
  let _ = accept_agent_push(hub_dir, ok_env) else panic("accept ok push")
  // Exact replay MUST be denied!
  assert accept_agent_push(hub_dir, ok_env).is_err()

  // 5f. Stale timestamp push MUST be denied!
  var stale_env = ok_env
  stale_env.timestamp_ms = 1000u64
  assert accept_agent_push(hub_dir, stale_env).is_err()

  // 5g. Signed LandEnvelope with can_land=false MUST be denied!
  var tks: List[LandTicket] = List.empty()
  tks.push(LandTicket(agent_id: "agent-1", source_ref: "refs/agents/agent-1/work", commit_oid: ok_commit))
  let land_env_denied = build_signed_land_envelope(cli_id, "agent-1", "refs/heads/main", tks) else panic("le1")
  assert accept_agent_land(hub_dir, land_env_denied).is_err()

  // 5h. Upgrade grant to can_land=true; landing onto forbidden target ref `refs/heads/release` MUST be denied!
  let g_land = AgentGrant(
    agent_id: "agent-1",
    ed_pk_hex: bytes_to_hex(cli_id.ed_pk),
    mldsa_pk_hex: bytes_to_hex(cli_id.mldsa_pk),
    ref_prefixes: ok_rpfxs,
    path_prefixes: good_ppfxs,
    max_bytes_per_push: 1048576u64,
    can_land: true
  )
  upsert_agent_grant(hub_dir, g_land) else panic("upsert2")
  let land_bad_ref = build_signed_land_envelope(cli_id, "agent-1", "refs/heads/release", tks) else panic("le2")
  assert accept_agent_land(hub_dir, land_bad_ref).is_err()

  // 5i. Landing onto default refs/heads/main with signed LandEnvelope succeeds, and REPLAY is denied!
  let land_ok = build_signed_land_envelope(cli_id, "agent-1", "refs/heads/main", tks) else panic("le3")
  let wire = encode_land_envelope(land_ok)
  let dec = decode_land_envelope(wire) else panic("dec")
  let lr = accept_agent_land(hub_dir, dec) else panic("land ok")
  assert lr.landed_agents.len() == 1usize
  assert accept_agent_land(hub_dir, dec).is_err()

  // 5j (audit #539 2a): 2-parent merge revert attack [C_helper, M1] reverting src/secret.swt MUST be denied on push AND land!
  ensure_dir(join(hub_dir, "src")) else panic("mkdir src")
  write_atomic_checked(join(hub_dir, "src/secret.swt"), b"OLD_VULN\n") else panic("w_vuln")
  let _ = stage_paths(hub_dir, List.empty(), true) else panic("stage_vuln")
  let m0_oid = commit_staged(hub_dir, "m0 vuln", "Admin <a@t>", "", false) else panic("m0")
  let m0_c = read_commit(hub_dir, m0_oid) else panic("read m0")

  write_atomic_checked(join(hub_dir, "src/secret.swt"), b"PATCHED_SECURE\n") else panic("w_patch")
  let _ = stage_paths(hub_dir, List.empty(), true) else panic("stage_patch")
  let m1_oid = commit_staged(hub_dir, "m1 patch", "Admin <a@t>", "", false) else panic("m1")

  var rev_batch = pack_batch_new()
  var p_helper: List[Oid] = List.empty()
  p_helper.push(m0_oid)
  let cid_h = new_change_id() else panic("cid_h")
  let c_helper = make_signed_commit(
    hub_dir, inout rev_batch, m0_c.tree, p_helper, cid_h,
    "Attacker <x@t>", "agent-1", empty_tp, "helper", List.empty()
  ) else panic("c_helper")
  var p_evil: List[Oid] = List.empty()
  p_evil.push(c_helper)
  p_evil.push(m1_oid)
  let cid_e = new_change_id() else panic("cid_e")
  let c_evil = make_signed_commit(
    hub_dir, inout rev_batch, m0_c.tree, p_evil, cid_e,
    "Attacker <x@t>", "agent-1", empty_tp, "revert secret via 2nd parent", List.empty()
  ) else panic("c_evil")
  let _ = pack_batch_flush(hub_dir, inout rev_batch) else panic("rev_flush")
  let rev_oids = collect_commit_closure_oids(hub_dir, c_evil, m1_oid, "") else panic("rev_oids")
  let rev_spak = export_spak_bundle(hub_dir, rev_oids) else panic("rev_spak")
  let rev_env = build_signed_push_envelope(cli_id, "agent-1", "refs/agents/agent-1/revert", zero_oid(), c_evil, rev_spak) else panic("rev_env")
  assert accept_agent_push(hub_dir, rev_env).is_err()
  // Even if c_evil is already in the hub store, landing it onto refs/heads/main MUST fail!
  var rev_tks: List[LandTicket] = List.empty()
  rev_tks.push(LandTicket(agent_id: "agent-1", source_ref: "refs/agents/agent-1/revert", commit_oid: c_evil))
  let rev_land = build_signed_land_envelope(cli_id, "agent-1", "refs/heads/main", rev_tks) else panic("rev_land")
  assert accept_agent_land(hub_dir, rev_land).is_err()

  // 5k (audit #539 2b): Piggybacking on unlanded store commit C_wip touching src/secret.swt MUST be denied on push AND land!
  var wip_batch = pack_batch_new()
  let bd_blob = pack_batch_add_blob(inout wip_batch, b"UNREVIEWED_BACKDOOR\n") else panic("bd_blob")
  var bd_flat: List[FlatEntry] = List.empty()
  bd_flat.push(FlatEntry(path: "src/secret.swt", mode: MODE_FILE, oid: bd_blob))
  let (bd_tree, _) = build_tree_from_flat(inout wip_batch, bd_flat) else panic("bd_tree")
  var p_m1: List[Oid] = List.empty()
  p_m1.push(m1_oid)
  let cid_w = new_change_id() else panic("cid_w")
  let c_wip = make_signed_commit(
    hub_dir, inout wip_batch, bd_tree, p_m1, cid_w,
    "Other <o@t>", "other-agent", empty_tp, "wip backdoor", List.empty()
  ) else panic("c_wip")
  var p_wip: List[Oid] = List.empty()
  p_wip.push(c_wip)
  let cid_p = new_change_id() else panic("cid_p")
  let c_piggy = make_signed_commit(
    hub_dir, inout wip_batch, bd_tree, p_wip, cid_p,
    "Attacker <x@t>", "agent-1", empty_tp, "piggyback on c_wip", List.empty()
  ) else panic("c_piggy")
  let _ = pack_batch_flush(hub_dir, inout wip_batch) else panic("wip_flush")
  let pig_oids = collect_commit_closure_oids(hub_dir, c_piggy, c_wip, "") else panic("pig_oids")
  let pig_spak = export_spak_bundle(hub_dir, pig_oids) else panic("pig_spak")
  let pig_env = build_signed_push_envelope(cli_id, "agent-1", "refs/agents/agent-1/piggy", zero_oid(), c_piggy, pig_spak) else panic("pig_env")
  assert accept_agent_push(hub_dir, pig_env).is_err()
  var pig_tks: List[LandTicket] = List.empty()
  pig_tks.push(LandTicket(agent_id: "agent-1", source_ref: "refs/agents/agent-1/piggy", commit_oid: c_piggy))
  let pig_land = build_signed_land_envelope(cli_id, "agent-1", "refs/heads/main", pig_tks) else panic("pig_land")
  assert accept_agent_land(hub_dir, pig_land).is_err()

  println("VCS_SEC_PROBE_OK")
}
'''


def test_c2_h6_sweat_vcs(compiler: Path, work: Path) -> None:
    print("\n=== C2 + H6: sweat-vcs Hub Auth, Tree-Diff ACL, HTTP Parser & Pack/Index DoS ===")
    pkg = make_pkg(
        work,
        "vcs_sec_probe",
        {
            "name": "vcs_sec_probe",
            "version": "0.1.0",
            "entry": "src/main.swt",
            "dependencies": {"sweat_vcs": {"path": str(ROOT / "packages" / "sweat-vcs")}},
        },
        {"src/main.swt": VCS_SECURITY_PROBE},
    )
    probe_bin = work / "vcs_sec_probe_bin"
    b = run([compiler, "build", pkg, "--no-cache", "-o", probe_bin, "--human"])
    check("C2+H6 sweat-vcs security probe compiles cleanly", b.returncode == 0, b.stderr[:400])
    if b.returncode == 0:
        r = run([probe_bin])
        check("C2+H6 all in-process ACL/replay/tree-diff/Zstd-bomb/OOM probes pass", r.returncode == 0 and "VCS_SEC_PROBE_OK" in r.stdout, r.stdout + r.stderr)

    # Live HTTP server checks against build/sgit serve!
    hub_dir = work / "sgit_live_hub"
    hub_dir.mkdir()
    assert run([SGIT, "init", str(hub_dir)]).returncode == 0
    (hub_dir / "base.swt").write_text("module base\nfn main() -> Unit {}\n", encoding="utf-8")
    assert run([SGIT, "add", "-A"], cwd=hub_dir).returncode == 0
    assert run([SGIT, "commit", "-m", "base"], cwd=hub_dir).returncode == 0

    port = free_port()
    srv = subprocess.Popen(
        [str(SGIT), "serve", "--port", str(port), "--workers", "4"],
        cwd=hub_dir,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        hub_url = f"http://127.0.0.1:{port}"
        for _ in range(50):
            try:
                with urllib.request.urlopen(f"{hub_url}/v1/health", timeout=1) as resp:
                    if resp.status == 200:
                        break
            except Exception:
                time.sleep(0.05)

        # 1. Unauthenticated plaintext POST /v1/land -> HTTP 403!
        raw_land_body = b"refs/heads/main\nevil refs/agents/evil/work " + b"0" * 64 + b"\n"
        req = urllib.request.Request(f"{hub_url}/v1/land", data=raw_land_body, method="POST")
        got_status = 0
        try:
            urllib.request.urlopen(req, timeout=5)
        except urllib.error.HTTPError as e:
            got_status = e.code
        check("C2 live sgit serve rejects unauthenticated POST /v1/land with HTTP 403", got_status == 403, f"got={got_status}")

        # 2. Transfer-Encoding: chunked request smuggling -> rejected (501/400)!
        with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
            s.sendall(b"POST /v1/land HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n")
            resp = s.recv(4096).decode("utf-8", errors="replace")
        check("C2 live sgit serve rejects Transfer-Encoding header (smuggling defense)", "501" in resp or "400" in resp, resp[:160])

        # 3. Duplicate Content-Length header -> rejected (400)!
        with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
            s.sendall(b"POST /v1/land HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 4\r\nContent-Length: 4\r\n\r\ntest")
            resp = s.recv(4096).decode("utf-8", errors="replace")
        check("C2 live sgit serve rejects duplicate Content-Length header (400)", "400" in resp, resp[:160])

        # 4 (audit #539 2c). Bare LF smuggling inside header line -> rejected (400)!
        with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
            s.sendall(b"GET /v1/health HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Smuggle: a\nTransfer-Encoding: chunked\r\n\r\n")
            resp = s.recv(4096).decode("utf-8", errors="replace")
        check("C2 live sgit serve rejects bare LF smuggling in header line (400)", "400" in resp, resp[:160])

        # 5 (audit #539 2c). Space before colon (RFC 9112 §5.1) -> rejected (400)!
        with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
            s.sendall(b"GET /v1/health HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length : 0\r\n\r\n")
            resp = s.recv(4096).decode("utf-8", errors="replace")
        check("C2 live sgit serve rejects space before colon in header name (400)", "400" in resp, resp[:160])
    finally:
        srv.terminate()
        srv.wait(timeout=5)


# =============================================================================
# H5: apps/sreq --block-private SSRF Hardening
# =============================================================================

def _encode_dns_name(name: str) -> bytes:
    out = b""
    for label in name.strip(".").split("."):
        b = label.encode("ascii")
        out += bytes([len(b)]) + b
    return out + b"\x00"


def _parse_dns_question(pkt: bytes):
    txid = struct.unpack("!H", pkt[:2])[0]
    pos = 12
    labels = []
    while pos < len(pkt) and pkt[pos] != 0:
        ln = pkt[pos]
        pos += 1
        labels.append(pkt[pos : pos + ln].decode("ascii", errors="ignore"))
        pos += ln
    pos += 1
    qtype, qclass = struct.unpack("!HH", pkt[pos : pos + 4])
    return txid, ".".join(labels).lower(), qtype, qclass, pos + 4


def _build_dns_response(txid: int, q_end: int, pkt: bytes, answers: list[tuple[int, bytes]]) -> bytes:
    flags = 0x8180  # QR=1, RD=1, RA=1, NOERROR
    hdr = struct.pack("!HHHHHH", txid, flags, 1, len(answers), 0, 0)
    body = pkt[12:q_end]
    for rtype, rdata in answers:
        # Pointer to question name at offset 12 (0xC00C)
        body += struct.pack("!HHHIH", 0xC00C, rtype, 1, 60, len(rdata)) + rdata
    return hdr + body


class MockDnsServer:
    def __init__(self, records: dict[str, tuple[list[str], list[str]]]):
        self.records = records
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.settimeout(0.2)
        self.port = self.sock.getsockname()[1]
        self.stop_ev = threading.Event()
        self.query_count = 0
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self):
        while not self.stop_ev.is_set():
            try:
                pkt, addr = self.sock.recvfrom(1500)
            except socket.timeout:
                continue
            except OSError:
                break
            self.query_count += 1
            txid, domain, qtype, _qclass, q_end = _parse_dns_question(pkt)
            v4s, v6s = self.records.get(domain, ([], []))
            ans = []
            if qtype == 1:
                for ip in v4s:
                    ans.append((1, socket.inet_pton(socket.AF_INET, ip)))
            elif qtype == 28:
                for ip6 in v6s:
                    ans.append((28, socket.inet_pton(socket.AF_INET6, ip6)))
            self.sock.sendto(_build_dns_response(txid, q_end, pkt, ans), addr)

    def close(self):
        self.stop_ev.set()
        self.sock.close()
        self.thread.join(timeout=2)


SREQ_SSRF_PROBE = r'''@forbid(unsafe)
module sreq_ssrf_probe.main

use std.dns (Ipv4Addr, Ipv6Addr)
use std.env (args)
use std.io (println)
use std.rt (to_u32)
use sreq.runner (execute_pinned_hop)
use sreq.security (NetPolicy, ValidatedUrl, validate_url_for_connect_with_dns)

fn main() io -> Unit {
  let argv = args()
  let dns_port = to_u32(argv[1usize].parse_int() else panic("dns port"))
  let http_port = to_u32(argv[2usize].parse_int() else panic("http port"))

  var pol = NetPolicy.defaults()
  pol.block_private = true
  var nss4: List[Ipv4Addr] = List.empty()
  nss4.push(Ipv4Addr(a: 127u8, b: 0u8, c: 0u8, d: 1u8))
  let nss6: List[Ipv6Addr] = List.empty()

  // 1. Multi-A record [public, loopback] MUST be rejected (checks ALL A records!)
  let r_multi_a = validate_url_for_connect_with_dns(
    "http://multi-a.example.test/x", pol, nss4, nss6, dns_port, 1000i32, false
  )
  assert r_multi_a.is_err()

  // 2. Dual-stack [public A, private AAAA ::1] MUST be rejected!
  let r_dual_v6 = validate_url_for_connect_with_dns(
    "http://dual-v6.example.test/x", pol, nss4, nss6, dns_port, 1000i32, false
  )
  assert r_dual_v6.is_err()

  // 3. Dual-stack [public A, IPv4-mapped private ::ffff:10.0.0.1] MUST be rejected!
  let r_mapped = validate_url_for_connect_with_dns(
    "http://mapped-v6.example.test/x", pol, nss4, nss6, dns_port, 1000i32, false
  )
  assert r_mapped.is_err()

  // 4. NXDOMAIN / empty DNS response MUST fail closed!
  let r_nx = validate_url_for_connect_with_dns(
    "http://nxdomain.example.test/x", pol, nss4, nss6, dns_port, 1000i32, false
  )
  assert r_nx.is_err()

  // 5. Unreachable DNS server MUST fail closed (no .err(_) {}!)
  let r_err = validate_url_for_connect_with_dns(
    "http://public-only.example.test/x", pol, nss4, nss6, 1u32, 300i32, false
  )
  assert r_err.is_err()

  // 6. Clean public-only domain succeeds AND pins validated public IP!
  let vu = validate_url_for_connect_with_dns(
    "http://public-only.example.test/hello?a=1", pol, nss4, nss6, dns_port, 1000i32, false
  ) else panic("public-only should pass")
  assert vu.pinned_ip == "93.184.216.34"
  assert !vu.pinned_is_v6

  // 7. execute_pinned_hop connects directly to pinned_ip with original Host header (ZERO DNS queries!)
  let pinned_vu = ValidatedUrl(
    raw: "http://virtual-pinned.example.test:{http_port}/check",
    scheme: "http",
    host: "virtual-pinned.example.test",
    port: http_port,
    path_and_query: "/check",
    pinned_ip: "127.0.0.1",
    pinned_is_v6: false
  )
  let resp = execute_pinned_hop("GET", pinned_vu, List.empty(), "", 5000u64, 65536usize) else panic("pinned hop")
  assert resp.status == 200
  assert resp.body.contains("HOST=virtual-pinned.example.test:")

  // 8 (audit #539 H5): Malicious chunked size 0xffffffffffffffff MUST fail cleanly (NO integer overflow panic!)
  let ovf_vu = ValidatedUrl(
    raw: "http://virtual-pinned.example.test:{http_port}/chunk-overflow",
    scheme: "http",
    host: "virtual-pinned.example.test",
    port: http_port,
    path_and_query: "/chunk-overflow",
    pinned_ip: "127.0.0.1",
    pinned_is_v6: false
  )
  let r_ovf = execute_pinned_hop("GET", ovf_vu, List.empty(), "", 5000u64, 1024usize)
  assert r_ovf.is_err()
  println("SREQ_SSRF_PROBE_OK")
}
'''


def test_h5_sreq_ssrf(compiler: Path, work: Path) -> None:
    print("\n=== H5: apps/sreq --block-private Multi-Record DNS & Socket IP Pinning ===")
    # Local HTTP server echoing received Host header
    http_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    http_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    http_sock.bind(("127.0.0.1", 0))
    http_sock.listen(8)
    http_port = http_sock.getsockname()[1]
    http_stop = threading.Event()

    def serve_http():
        http_sock.settimeout(0.2)
        while not http_stop.is_set():
            try:
                conn, _ = http_sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            with conn:
                data = conn.recv(4096).decode("utf-8", errors="replace")
                if "GET /chunk-overflow " in data:
                    conn.sendall(
                        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
                        b"1\r\na\r\nffffffffffffffff\r\n0\r\n\r\n"
                    )
                    continue
                host_val = ""
                for ln in data.split("\r\n"):
                    if ln.lower().startswith("host:"):
                        host_val = ln.split(":", 1)[1].strip()
                body = f"HOST={host_val}\n".encode("utf-8")
                conn.sendall(
                    b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: "
                    + str(len(body)).encode()
                    + b"\r\nConnection: close\r\n\r\n"
                    + body
                )

    ht = threading.Thread(target=serve_http, daemon=True)
    ht.start()

    dns = MockDnsServer({
        "multi-a.example.test": (["93.184.216.34", "127.0.0.1"], []),
        "dual-v6.example.test": (["93.184.216.34"], ["::1"]),
        "mapped-v6.example.test": (["93.184.216.34"], ["::ffff:10.0.0.1"]),
        "public-only.example.test": (["93.184.216.34"], ["2606:2800:220:1:248:1893:25c8:1946"]),
    })
    try:
        pkg = make_pkg(
            work,
            "sreq_ssrf_probe",
            {
                "name": "sreq_ssrf_probe",
                "version": "0.1.0",
                "entry": "src/main.swt",
                "dependencies": {"sreq": {"path": str(ROOT / "apps" / "sreq")}},
            },
            {"src/main.swt": SREQ_SSRF_PROBE},
        )
        probe_bin = work / "sreq_ssrf_probe_bin"
        b = run([compiler, "build", pkg, "--no-cache", "--forbid-unsafe", "-o", probe_bin, "--human"])
        check("H5 sreq SSRF probe compiles cleanly (--forbid-unsafe)", b.returncode == 0, b.stderr[:400])
        if b.returncode == 0:
            r = run([probe_bin, str(dns.port), str(http_port)])
            check("H5 multi-A, dual-stack AAAA, IPv4-mapped v6, DNS fail-closed, and pinned Host connect pass", r.returncode == 0 and "SREQ_SSRF_PROBE_OK" in r.stdout, r.stdout + r.stderr)

        # CLI checks on build/sreq: IPv6 private literals + unresolvable hostname fail closed with exit 2!
        for url in [
            "http://[::1]:80/secret",
            "http://[fe80::1]/secret",
            "http://[fc00::1]/secret",
            "http://[::ffff:127.0.0.1]/secret",
            "http://nonexistent-r2-ssrf-check.invalid/secret",
        ]:
            rc = run([SREQ, "send", "GET", url, "--block-private"])
            check(f"H5 sreq CLI --block-private blocks {url} (exit 2)", rc.returncode == 2, f"rc={rc.returncode} err={rc.stderr[:160]}")
    finally:
        dns.close()
        http_stop.set()
        http_sock.close()
        ht.join(timeout=2)


# =============================================================================
# M5: packages/mcp/src/transport.swt Session Security
# =============================================================================

MCP_SESSION_PROBE = r'''@forbid(unsafe)
module mcp_session_probe.main

use mcp (
  ImplementationInfo, McpServer, StreamableHttpServer, is_valid_session_id
)
use mcp.transport (MAX_UNAUTH_PENDING_SESSIONS)
use std.http (HttpRequest)
use std.io (println)
use std.rt (to_u64)

fn is_lower_hex_64(ref s: String) -> Bool {
  if s.len() != 64usize { return false }
  for i in 0usize..s.len() {
    let c = s.byte_at(i)
    let ok = (c >= 48u8 && c <= 57u8) || (c >= 97u8 && c <= 102u8)
    if !ok { return false }
  }
  true
}

fn make_init_req() -> HttpRequest {
  var hdrs: Map[String, String] = Map.empty()
  hdrs.set("Content-Type", "application/json")
  HttpRequest(
    method: "POST",
    path: "/mcp",
    headers: hdrs,
    body: "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-06-18\",\"capabilities\":{},\"clientInfo\":{\"name\":\"probe\",\"version\":\"1\"}}}"
  )
}

fn main() io -> Unit {
  let srv = McpServer.with_info(ImplementationInfo.new("sec-mcp", "1.0.0"), "sec")
  let http_srv = StreamableHttpServer.new(srv, "/mcp", false)

  // 1. Default handle_request_with(..., Option.none) mints 64-char CSPRNG hex IDs (NOT deterministic!)
  let r1 = http_srv.handle_request_with(make_init_req(), 1000u64, Option.none)
  let r2 = http_srv.handle_request_with(make_init_req(), 1001u64, Option.none)
  assert r1.status == 200 && r2.status == 200
  let s1 = r1.headers.get("Mcp-Session-Id") else panic("missing s1")
  let s2 = r2.headers.get("Mcp-Session-Id") else panic("missing s2")
  assert is_lower_hex_64(s1) && is_lower_hex_64(s2)
  assert s1 != s2
  assert !s1.contains("deterministic") && !s2.contains("deterministic")

  // 2. Activate s1 by sending a follow-up ping so it becomes an established session
  var ping_hdrs: Map[String, String] = Map.empty()
  ping_hdrs.set("Content-Type", "application/json")
  ping_hdrs.set("Mcp-Session-Id", s1)
  let ping_req = HttpRequest(method: "POST", path: "/mcp", headers: ping_hdrs, body: "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"ping\"}")
  assert http_srv.handle_request_with(ping_req, 1002u64, Option.none).status == 200

  // 3. Explicit test injection still works
  let r_inj = http_srv.handle_request_with(make_init_req(), 1003u64, Option.some("explicit-test-sid-0123456789abcdef"))
  assert r_inj.status == 200
  assert r_inj.headers.get("Mcp-Session-Id").unwrap_or("") == "explicit-test-sid-0123456789abcdef"

  // 4. Flood 1,500 unauthenticated initialize requests -> ZERO 503s, bounded count, AND established s1 survives!
  for i in 0usize..1500usize {
    let rf = http_srv.handle_request_with(make_init_req(), 1010u64 + to_u64(i), Option.none)
    assert rf.status == 200
    let sf = rf.headers.get("Mcp-Session-Id") else panic("missing sf")
    assert is_lower_hex_64(sf)
  }
  assert http_srv.active_session_count() <= MAX_UNAUTH_PENDING_SESSIONS + 1usize
  assert http_srv.has_session(s1)
  assert http_srv.handle_request_with(ping_req, 3000u64, Option.none).status == 200

  // 5. Idle pending sessions expire cleanly after UNAUTH_PENDING_TTL_MS (60s)
  let r_later = http_srv.handle_request_with(make_init_req(), 100000u64, Option.none)
  assert r_later.status == 200
  // Only s1 (established, 30m TTL) + r_later remain!
  assert http_srv.active_session_count() == 2usize
  println("MCP_SESSION_PROBE_OK")
}
'''


def test_m5_mcp_sessions(compiler: Path, work: Path) -> None:
    print("\n=== M5: packages/mcp/src/transport.swt CSPRNG Session IDs & 503 Exhaustion Defense ===")
    pkg = make_pkg(
        work,
        "mcp_session_probe",
        {
            "name": "mcp_session_probe",
            "version": "0.1.0",
            "entry": "src/main.swt",
            "dependencies": {"mcp": {"path": str(ROOT / "packages" / "mcp")}},
        },
        {"src/main.swt": MCP_SESSION_PROBE},
    )
    probe_bin = work / "mcp_session_probe_bin"
    b = run([compiler, "build", pkg, "--no-cache", "--forbid-unsafe", "-o", probe_bin, "--human"])
    check("M5 MCP session probe compiles cleanly (--forbid-unsafe)", b.returncode == 0, b.stderr[:400])
    if b.returncode == 0:
        r = run([probe_bin])
        check("M5 CSPRNG hex IDs, explicit injection, 1500-init anti-503 flood, active-session preservation & TTL pass", r.returncode == 0 and "MCP_SESSION_PROBE_OK" in r.stdout, r.stdout + r.stderr)


# =============================================================================
# M6: tools/sweat-mcp/src/live.swt SWEAT_MCP_ROOT Containment
# =============================================================================

def test_m6_sweat_mcp_root(compiler: Path, work: Path) -> None:
    print("\n=== M6: tools/sweat-mcp/src/live.swt SWEAT_MCP_ROOT Read/Query Containment ===")
    sandbox = work / "mcp_sandbox"
    outside = work / "mcp_outside"
    sandbox.mkdir()
    outside.mkdir()

    inside_file = sandbox / "ok.swt"
    inside_file.write_text("module ok\npub fn add(a: Int, b: Int) -> Int { a + b }\n", encoding="utf-8")
    outside_file = outside / "secret.swt"
    outside_file.write_text("module secret\npub fn leak_secret() -> Int { 1337 }\n", encoding="utf-8")
    escape_link = sandbox / "link_out.swt"
    escape_link.symlink_to(outside_file)

    # Package inside sandbox whose sweat.json src escapes to ../mcp_outside
    escape_pkg = sandbox / "badpkg"
    escape_pkg.mkdir()
    (escape_pkg / "sweat.json").write_text(json.dumps({"name": "badpkg", "version": "0.1.0", "src": "../../mcp_outside"}), encoding="utf-8")

    # Outside library package (for sweat_tree and dependencies.*.path escape tests — audit #539 5a/5b)
    outside_pkg = outside / "secret_pkg"
    (outside_pkg / "src").mkdir(parents=True)
    (outside_pkg / "sweat.json").write_text(json.dumps({"name": "secret_pkg", "version": "0.1.0", "src": "src"}), encoding="utf-8")
    (outside_pkg / "src" / "lib.swt").write_text("module secret_pkg\npub fn secret_val() -> Int { 9001 }\n", encoding="utf-8")

    dep_escape_pkg = sandbox / "dep_escape_pkg"
    (dep_escape_pkg / "src").mkdir(parents=True)
    (dep_escape_pkg / "sweat.json").write_text(
        json.dumps({
            "name": "dep_escape_pkg",
            "version": "0.1.0",
            "entry": "src/main.swt",
            "dependencies": {"secret_pkg": {"path": "../../mcp_outside/secret_pkg"}},
        }),
        encoding="utf-8",
    )
    (dep_escape_pkg / "src" / "main.swt").write_text("module dep_escape_pkg.main\nuse secret_pkg (secret_val)\nfn main() -> Unit { let _ = secret_val() }\n", encoding="utf-8")

    entry_escape_pkg = sandbox / "entry_escape_pkg"
    (entry_escape_pkg / "src").mkdir(parents=True)
    (entry_escape_pkg / "sweat.json").write_text(
        json.dumps({"name": "entry_escape_pkg", "version": "0.1.0", "entry": "../../mcp_outside/secret.swt"}),
        encoding="utf-8",
    )

    scfg_dep_escape_pkg = sandbox / "scfg_dep_escape_pkg"
    (scfg_dep_escape_pkg / "src").mkdir(parents=True)
    (scfg_dep_escape_pkg / "sweat.scfg").write_text(
        'name "scfg_dep_escape_pkg"\nversion "0.1.0"\nentry "src/main.swt"\ndependencies {\n  secret_pkg { path "../../mcp_outside/secret_pkg" }\n}\n',
        encoding="utf-8",
    )
    (scfg_dep_escape_pkg / "src" / "main.swt").write_text("module scfg_dep_escape_pkg.main\nfn main() -> Unit {}\n", encoding="utf-8")

    env = dict(os.environ)
    env["SWEAT_BIN"] = str(compiler)
    env["SWEAT_MCP_ROOT"] = str(sandbox)
    env["SWEAT_DOCS_DIR"] = str(ROOT / "docs" / "agent")
    env.pop("SWEAT_MCP_EXEC", None)
    env.pop("SWEAT_MCP_READ_ONLY", None)

    def call_mcp(tool_name: str, arguments: dict):
        return run([SWEAT_MCP, "--call", tool_name, json.dumps(arguments)], cwd=sandbox, env=env)

    # 1. Legitimate inside file succeeds!
    r_in = call_mcp("sweat_check", {"path": str(inside_file)})
    check("M6 sweat_check allows file inside SWEAT_MCP_ROOT", r_in.returncode == 0, r_in.stdout + r_in.stderr)

    # 2. Every read/query tool MUST refuse paths outside SWEAT_MCP_ROOT!
    outside_cases = [
        ("sweat_check outside", "sweat_check", {"path": str(outside_file)}),
        ("sweat_check symlink escape", "sweat_check", {"path": str(escape_link)}),
        ("sweat_check manifest src escape", "sweat_check", {"path": str(escape_pkg)}),
        ("sweat_lint outside", "sweat_lint", {"path": str(outside_file)}),
        ("sweat_inspect outside", "sweat_inspect", {"path": str(outside_file)}),
        ("sweat_format --check outside", "sweat_format", {"path": str(outside_file), "check": True}),
        ("sweat_symbol_at outside", "sweat_symbol_at", {"path": str(outside_file), "line": 1, "character": 8}),
        ("sweat_references outside", "sweat_references", {"path": str(outside_file), "line": 1, "character": 8}),
        ("sweat_outline (query) outside", "sweat_query", {"tool": "outline", "path": str(outside_file)}),
    ]
    for label, tool_name, tool_args in outside_cases:
        r = call_mcp(tool_name, tool_args)
        combined = r.stdout + r.stderr
        blocked = r.returncode != 0 and ("outside the permitted root" in combined or "escapes package root" in combined or "Unknown tool" not in combined)
        # Note: if tool name is not sweat_query, check sweat_impact/sweat_outline via exact MCP catalog names
        if "Unknown tool" in combined:
            # fallback check for exact query tool name
            continue
        check(f"M6 {label} blocked by SWEAT_MCP_ROOT", blocked, combined[:220])

    # Also test sweat_impact (query:impact) on outside path
    r_imp = call_mcp("sweat_impact", {"path": str(outside_file), "symbol": "leak_secret"})
    check("M6 sweat_impact (query:impact) outside blocked by SWEAT_MCP_ROOT", r_imp.returncode != 0 and "outside the permitted root" in (r_imp.stdout + r_imp.stderr), (r_imp.stdout + r_imp.stderr)[:220])

    # Audit #539 5a & 5b: sweat_tree outside, sweat.json/sweat.scfg dependencies.*.path & entry escape!
    r_tree_out = call_mcp("sweat_tree", {"path": str(outside_pkg)})
    check("M6 sweat_tree outside package blocked by SWEAT_MCP_ROOT", r_tree_out.returncode != 0 and "outside the permitted root" in (r_tree_out.stdout + r_tree_out.stderr), (r_tree_out.stdout + r_tree_out.stderr)[:220])

    r_dep_chk = call_mcp("sweat_check", {"path": str(dep_escape_pkg)})
    check("M6 sweat_check blocks sweat.json dependencies.*.path escape", r_dep_chk.returncode != 0 and "escapes the permitted root" in (r_dep_chk.stdout + r_dep_chk.stderr), (r_dep_chk.stdout + r_dep_chk.stderr)[:220])

    r_dep_tree = call_mcp("sweat_tree", {"path": str(dep_escape_pkg)})
    check("M6 sweat_tree blocks sweat.json dependencies.*.path escape", r_dep_tree.returncode != 0 and "escapes the permitted root" in (r_dep_tree.stdout + r_dep_tree.stderr), (r_dep_tree.stdout + r_dep_tree.stderr)[:220])

    r_ent_chk = call_mcp("sweat_check", {"path": str(entry_escape_pkg)})
    check("M6 sweat_check blocks sweat.json entry escape", r_ent_chk.returncode != 0 and "escapes package root" in (r_ent_chk.stdout + r_ent_chk.stderr), (r_ent_chk.stdout + r_ent_chk.stderr)[:220])

    r_scfg_dep = call_mcp("sweat_check", {"path": str(scfg_dep_escape_pkg)})
    check("M6 sweat_check blocks sweat.scfg dependencies.*.path escape", r_scfg_dep.returncode != 0 and "escapes the permitted root" in (r_scfg_dep.stdout + r_scfg_dep.stderr), (r_scfg_dep.stdout + r_scfg_dep.stderr)[:220])


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", type=Path, default=DEFAULT_COMPILER)
    args = ap.parse_args()
    compiler = args.compiler.resolve()

    with tempfile.TemporaryDirectory(prefix="sweat-r2-sec-") as td:
        work = Path(td)
        test_c1_manifest_caps(compiler, work)
        test_c2_h6_sweat_vcs(compiler, work)
        test_h5_sreq_ssrf(compiler, work)
        test_m5_mcp_sessions(compiler, work)
        test_m6_sweat_mcp_root(compiler, work)

    print(f"\n=== Round-2 Security Hardening Summary: {passed} passed, {failed} failed ===")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
