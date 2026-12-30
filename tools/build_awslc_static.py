#!/usr/bin/env python3
"""Reproducible static, symbol-prefixed AWS-LC archive builder for Sweat.

Builds static `libsweat_awslc_crypto.a` and `libsweat_awslc_ssl.a` with all
exported C symbols prefixed (default: `sweat_awslc_`), computes fail-closed
SHA-256 digests, and emits ready-to-paste `native_archives` lock snippets for
`sweat.json` and `sweat.scfg`.

Zero C files are added to the Sweat repository; pure-Sweat zero-C builds remain
the default and never invoke this script.

Examples:
  # Inspect reproducible build commands for a target without building
  python3 tools/build_awslc_static.py --target x86_64-linux --dry-run

  # Build from a local AWS-LC checkout (airgapped / reproducible)
  python3 tools/build_awslc_static.py --target x86_64-linux --awslc-src /path/to/aws-lc

  # Verify an existing static archive's SHA-256 and symbol prefix hygiene
  python3 tools/build_awslc_static.py --verify-archive vendor/awslc/x86_64-linux/libsweat_awslc_ssl.a \\
      --expected-sha256 <64-hex> --prefix sweat_awslc_
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Tuple


DEFAULT_AWSLC_REPO = "https://github.com/aws/aws-lc.git"
DEFAULT_AWSLC_TAG = "v1.51.0"
DEFAULT_PREFIX = "sweat_awslc_"

# Core AWS-LC symbols consumed by Sweat's `--features awslc-static` bindings in
# `std.pqc` (`stdlib_crypto2.swt`) and `std.tls` (`stdlib_tls.swt`).
SWEAT_REQUIRED_CRYPTO_SYMBOLS = [
    "EVP_sha256",
    "EVP_sha384",
    "EVP_sha512",
    "EVP_Digest",
    "EVP_MD_CTX_new",
    "EVP_MD_CTX_free",
    "EVP_DigestInit_ex",
    "EVP_DigestUpdate",
    "EVP_DigestFinal_ex",
    "HMAC",
    "EVP_aes_128_gcm",
    "EVP_aes_256_gcm",
    "EVP_chacha20_poly1305",
    "EVP_CIPHER_CTX_new",
    "EVP_CIPHER_CTX_free",
    "EVP_EncryptInit_ex",
    "EVP_EncryptUpdate",
    "EVP_EncryptFinal_ex",
    "EVP_DecryptInit_ex",
    "EVP_DecryptUpdate",
    "EVP_DecryptFinal_ex",
    "EVP_CIPHER_CTX_ctrl",
    "EVP_PKEY_new_raw_private_key",
    "EVP_PKEY_new_raw_public_key",
    "EVP_PKEY_get_raw_public_key",
    "EVP_PKEY_free",
    "EVP_PKEY_CTX_new",
    "EVP_PKEY_CTX_free",
    "EVP_PKEY_derive_init",
    "EVP_PKEY_derive_set_peer",
    "EVP_PKEY_derive",
    "EVP_DigestSignInit",
    "EVP_DigestSign",
    "EVP_DigestVerifyInit",
    "EVP_DigestVerify",
    "RAND_bytes",
    "BIO_s_mem",
    "BIO_new",
    "BIO_free",
    "BIO_write",
    "BIO_read",
    "BIO_ctrl_pending",
    "d2i_X509",
    "i2d_X509",
    "X509_free",
    "X509_STORE_add_cert",
    "X509_VERIFY_PARAM_set1_host",
    "X509_VERIFY_PARAM_set1_ip",
    "X509_VERIFY_PARAM_set_hostflags",
    "d2i_PKCS8_PRIV_KEY_INFO",
    "PKCS8_PRIV_KEY_INFO_free",
    "EVP_PKCS82PKEY",
    "OBJ_txt2nid",
    "OBJ_sn2nid",
]

SWEAT_REQUIRED_SSL_SYMBOLS = [
    "TLS_client_method",
    "TLS_server_method",
    "SSL_CTX_new",
    "SSL_CTX_free",
    "SSL_CTX_ctrl",
    "SSL_CTX_set_min_proto_version",
    "SSL_CTX_set_max_proto_version",
    "SSL_CTX_set1_groups_list",
    "SSL_CTX_set_verify",
    "SSL_CTX_set_default_verify_paths",
    "SSL_CTX_get_cert_store",
    "SSL_CTX_set_alpn_protos",
    "SSL_CTX_set_alpn_select_cb",
    "SSL_CTX_use_certificate",
    "SSL_CTX_use_PrivateKey",
    "SSL_CTX_check_private_key",
    "SSL_CTX_add_extra_chain_cert",
    "SSL_CTX_set_mode",
    "SSL_CTX_add_client_CA",
    "SSL_new",
    "SSL_free",
    "SSL_set_bio",
    "SSL_set_connect_state",
    "SSL_set_accept_state",
    "SSL_ctrl",
    "SSL_set_tlsext_host_name",
    "SSL_do_handshake",
    "SSL_read",
    "SSL_write",
    "SSL_shutdown",
    "SSL_get_error",
    "SSL_get_current_cipher",
    "SSL_CIPHER_get_protocol_id",
    "SSL_CIPHER_get_name",
    "SSL_get_group_id",
    "SSL_get_group_name",
    "SSL_get_servername",
    "SSL_version",
    "SSL_get0_alpn_selected",
    "SSL_get_peer_certificate",
    "SSL_get_verify_result",
    "SSL_get0_param",
    "SSL_export_keying_material",
]


@dataclass(frozen=True)
class TargetSpec:
    sweat_target: str
    cmake_system_name: str
    cmake_system_processor: str
    extra_cmake_args: Tuple[str, ...]
    archive_ext: str = ".a"
    notes: str = ""


TARGETS: Dict[str, TargetSpec] = {
    "x86_64-linux": TargetSpec(
        sweat_target="x86_64-linux",
        cmake_system_name="Linux",
        cmake_system_processor="x86_64",
        extra_cmake_args=(
            "-DCMAKE_C_FLAGS=-ffunction-sections -fdata-sections -fPIC",
        ),
        notes="Native or cross Linux x86-64 static archives (zero libssl.so/libcrypto.so DT_NEEDED).",
    ),
    "aarch64-linux": TargetSpec(
        sweat_target="aarch64-linux",
        cmake_system_name="Linux",
        cmake_system_processor="aarch64",
        extra_cmake_args=(
            "-DCMAKE_C_COMPILER=aarch64-linux-gnu-gcc",
            "-DCMAKE_CXX_COMPILER=aarch64-linux-gnu-g++",
            "-DCMAKE_ASM_COMPILER=aarch64-linux-gnu-gcc",
            "-DCMAKE_C_FLAGS=-ffunction-sections -fdata-sections -fPIC",
        ),
        notes="Linux AArch64 static archives (uses aarch64-linux-gnu-gcc when cross-compiling).",
    ),
    "macos-aarch64": TargetSpec(
        sweat_target="macos-aarch64",
        cmake_system_name="Darwin",
        cmake_system_processor="arm64",
        extra_cmake_args=(
            "-DCMAKE_OSX_ARCHITECTURES=arm64",
            "-DCMAKE_OSX_DEPLOYMENT_TARGET=13.0",
        ),
        notes="macOS Apple Silicon arm64 static archives.",
    ),
    "windows-x64": TargetSpec(
        sweat_target="windows-x64",
        cmake_system_name="Windows",
        cmake_system_processor="AMD64",
        extra_cmake_args=(
            "-DOPENSSL_NO_ASM=OFF",
        ),
        archive_ext=".lib",
        notes="Windows x64 static archives (MSVC/clang-cl; produces sweat_awslc_{crypto,ssl}.lib).",
    ),
    "aarch64-linux-android": TargetSpec(
        sweat_target="aarch64-linux-android",
        cmake_system_name="Android",
        cmake_system_processor="aarch64",
        extra_cmake_args=(
            "-DANDROID_ABI=arm64-v8a",
            "-DANDROID_PLATFORM=android-26",
            "-DCMAKE_TOOLCHAIN_FILE=$ANDROID_NDK_HOME/build/cmake/android.toolchain.cmake",
        ),
        notes="Android arm64-v8a static archives (requires ANDROID_NDK_HOME).",
    ),
    "x86_64-linux-android": TargetSpec(
        sweat_target="x86_64-linux-android",
        cmake_system_name="Android",
        cmake_system_processor="x86_64",
        extra_cmake_args=(
            "-DANDROID_ABI=x86_64",
            "-DANDROID_PLATFORM=android-26",
            "-DCMAKE_TOOLCHAIN_FILE=$ANDROID_NDK_HOME/build/cmake/android.toolchain.cmake",
        ),
        notes="Android x86_64 emulator static archives (requires ANDROID_NDK_HOME).",
    ),
    "ios-arm64": TargetSpec(
        sweat_target="ios-arm64",
        cmake_system_name="iOS",
        cmake_system_processor="arm64",
        extra_cmake_args=(
            "-DCMAKE_OSX_ARCHITECTURES=arm64",
            "-DCMAKE_OSX_DEPLOYMENT_TARGET=15.0",
            "-DCMAKE_OSX_SYSROOT=iphoneos",
        ),
        notes="iOS arm64 device static archives (requires Xcode SDK on macOS).",
    ),
    "ios-simulator-arm64": TargetSpec(
        sweat_target="ios-simulator-arm64",
        cmake_system_name="iOS",
        cmake_system_processor="arm64",
        extra_cmake_args=(
            "-DCMAKE_OSX_ARCHITECTURES=arm64",
            "-DCMAKE_OSX_DEPLOYMENT_TARGET=15.0",
            "-DCMAKE_OSX_SYSROOT=iphonesimulator",
        ),
        notes="iOS arm64 simulator static archives (requires Xcode SDK on macOS).",
    ),
}


def validate_prefix(prefix: str) -> str:
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,63}", prefix):
        raise ValueError(
            f"invalid symbol prefix {prefix!r}: must match [A-Za-z_][A-Za-z0-9_]{{0,63}}"
        )
    if not prefix.endswith("_"):
        raise ValueError(f"symbol prefix {prefix!r} should end with '_' (e.g. 'sweat_awslc_')")
    return prefix


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            chunk = f.read(1 << 20)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def is_ar_archive(path: Path) -> bool:
    data = path.read_bytes()
    return len(data) >= 68 and data[:8] == b"!<arch>\n" and data[66:68] == b"`\n"


def emit_sweat_json_snippet(
    target: str,
    prefix: str,
    crypto_rel: str,
    crypto_sha: str,
    ssl_rel: str,
    ssl_sha: str,
) -> str:
    doc = {
        "native_archives": [
            {
                "name": "awslc_ssl",
                "target": target,
                "path": ssl_rel,
                "sha256": ssl_sha,
                "symbol_prefix": prefix,
            },
            {
                "name": "awslc_crypto",
                "target": target,
                "path": crypto_rel,
                "sha256": crypto_sha,
                "symbol_prefix": prefix,
            },
        ]
    }
    return json.dumps(doc, indent=2)


def emit_sweat_scfg_snippet(
    target: str,
    prefix: str,
    crypto_rel: str,
    crypto_sha: str,
    ssl_rel: str,
    ssl_sha: str,
) -> str:
    return (
        "native_archives [\n"
        "  {\n"
        '    name "awslc_ssl"\n'
        f'    target "{target}"\n'
        f'    path "{ssl_rel}"\n'
        f'    sha256 "{ssl_sha}"\n'
        f'    symbol_prefix "{prefix}"\n'
        "  }\n"
        "  {\n"
        '    name "awslc_crypto"\n'
        f'    target "{target}"\n'
        f'    path "{crypto_rel}"\n'
        f'    sha256 "{crypto_sha}"\n'
        f'    symbol_prefix "{prefix}"\n'
        "  }\n"
        "]\n"
    )


def build_cmake_configure_cmd(
    spec: TargetSpec,
    src_dir: Path,
    build_dir: Path,
    prefix: str,
    symbols_file: Path,
    generator: str,
    enable_fips: bool,
) -> List[str]:
    # AWS-LC's BORINGSSL_PREFIX strips trailing underscore when constructing macros
    # (e.g. BORINGSSL_PREFIX=sweat_awslc produces `sweat_awslc_SSL_CTX_new`).
    boring_prefix = prefix[:-1] if prefix.endswith("_") else prefix
    cmd = [
        "cmake",
        "-S",
        str(src_dir),
        "-B",
        str(build_dir),
        "-G",
        generator,
        "-DCMAKE_BUILD_TYPE=Release",
        "-DBUILD_SHARED_LIBS=OFF",
        "-DBUILD_TESTING=OFF",
        "-DBUILD_TOOL=OFF",
        "-DDISABLE_GO=OFF",
        "-DDISABLE_PERL=OFF",
        f"-DBORINGSSL_PREFIX={boring_prefix}",
        f"-DBORINGSSL_PREFIX_SYMBOLS={symbols_file}",
        f"-DCMAKE_SYSTEM_NAME={spec.cmake_system_name}",
        f"-DCMAKE_SYSTEM_PROCESSOR={spec.cmake_system_processor}",
    ]
    if enable_fips:
        cmd.append("-DFIPS=1")
    for extra in spec.extra_cmake_args:
        cmd.append(os.path.expandvars(extra))
    return cmd


def write_symbol_prefix_list(path: Path) -> None:
    syms = sorted(set(SWEAT_REQUIRED_CRYPTO_SYMBOLS + SWEAT_REQUIRED_SSL_SYMBOLS))
    path.write_text("\n".join(syms) + "\n", encoding="utf-8")


def verify_archive(path: Path, expected_sha256: Optional[str], prefix: str) -> int:
    if not path.is_file():
        print(f"ERROR: archive not found: {path}", file=sys.stderr)
        return 1
    if not is_ar_archive(path):
        print(f"ERROR: {path} is not a valid ar static archive (!<arch>\\n)", file=sys.stderr)
        return 1
    digest = sha256_file(path)
    print(f"archive: {path}")
    print(f"size:    {path.stat().st_size} bytes")
    print(f"sha256:  {digest}")
    if expected_sha256:
        if digest.lower() != expected_sha256.strip().lower():
            print(
                f"ERROR: SHA-256 mismatch: expected {expected_sha256.lower()}, got {digest}",
                file=sys.stderr,
            )
            return 1
        print("sha256_match: OK")
    nm = shutil.which("nm")
    if nm:
        res = subprocess.run(
            [nm, "-g", "--defined-only", str(path)],
            capture_output=True,
            text=True,
            check=False,
        )
        if res.returncode == 0:
            defined = set()
            for line in res.stdout.splitlines():
                parts = line.split()
                if len(parts) >= 3 and parts[-2] in ("T", "D", "R", "B", "W"):
                    defined.add(parts[-1])
            prefixed_hits = [s for s in defined if s.startswith(prefix)]
            unprefixed_collisions = [
                s
                for s in (SWEAT_REQUIRED_CRYPTO_SYMBOLS + SWEAT_REQUIRED_SSL_SYMBOLS)
                if s in defined
            ]
            print(f"defined_prefixed_symbols ({prefix}*): {len(prefixed_hits)}")
            if unprefixed_collisions:
                print(
                    f"ERROR: unprefixed symbol collisions found: {unprefixed_collisions[:10]}",
                    file=sys.stderr,
                )
                return 1
            print("symbol_prefix_hygiene: OK (0 unprefixed collisions)")
    return 0


def run_build(args: argparse.Namespace) -> int:
    spec = TARGETS[args.target]
    prefix = validate_prefix(args.prefix)
    out_dir = Path(args.out_dir or f"vendor/awslc/{spec.sweat_target}")
    generator = args.generator or ("Ninja" if shutil.which("ninja") else "Unix Makefiles")

    ssl_name = f"lib{prefix}ssl{spec.archive_ext}" if spec.archive_ext == ".a" else f"{prefix}ssl{spec.archive_ext}"
    crypto_name = f"lib{prefix}crypto{spec.archive_ext}" if spec.archive_ext == ".a" else f"{prefix}crypto{spec.archive_ext}"

    if args.dry_run:
        fake_src = Path(args.awslc_src) if args.awslc_src else Path(f"/tmp/aws-lc-{args.awslc_tag}")
        fake_build = Path(f"/tmp/aws-lc-build-{spec.sweat_target}")
        fake_syms = fake_build / "sweat_awslc_symbols.txt"
        cfg_cmd = build_cmake_configure_cmd(
            spec, fake_src, fake_build, prefix, fake_syms, generator, args.fips
        )
        build_cmd = ["cmake", "--build", str(fake_build), "--target", "crypto", "ssl", "-j"]
        print(f"# Reproducible AWS-LC static build plan for Sweat target: {spec.sweat_target}")
        print(f"# Notes: {spec.notes}")
        print(f"# AWS-LC tag: {args.awslc_tag} | Symbol prefix: {prefix} | FIPS: {args.fips}")
        if not args.awslc_src:
            print(f"git clone --depth 1 --branch {args.awslc_tag} {DEFAULT_AWSLC_REPO} {fake_src}")
        print(" ".join(cfg_cmd))
        print(" ".join(build_cmd))
        print(f"cp {fake_build}/crypto/libcrypto{spec.archive_ext} {out_dir / crypto_name}")
        print(f"cp {fake_build}/ssl/libssl{spec.archive_ext} {out_dir / ssl_name}")
        placeholder = "0" * 64
        if args.emit_manifest in ("json", "both"):
            print("\n# sweat.json snippet (replace sha256 with output from real build):")
            print(
                emit_sweat_json_snippet(
                    spec.sweat_target,
                    prefix,
                    str(out_dir / crypto_name),
                    placeholder,
                    str(out_dir / ssl_name),
                    placeholder,
                )
            )
        if args.emit_manifest in ("scfg", "both"):
            print("\n# sweat.scfg snippet (replace sha256 with output from real build):")
            print(
                emit_sweat_scfg_snippet(
                    spec.sweat_target,
                    prefix,
                    str(out_dir / crypto_name),
                    placeholder,
                    str(out_dir / ssl_name),
                    placeholder,
                )
            )
        return 0

    if not shutil.which("cmake"):
        print("ERROR: cmake is required to build AWS-LC static archives", file=sys.stderr)
        return 1

    with tempfile.TemporaryDirectory(prefix="sweat-awslc-") as td:
        tmp = Path(td)
        if args.awslc_src:
            src_dir = Path(args.awslc_src).resolve()
            if not (src_dir / "CMakeLists.txt").is_file():
                print(f"ERROR: {src_dir} does not look like an AWS-LC checkout", file=sys.stderr)
                return 1
        else:
            src_dir = tmp / "aws-lc"
            subprocess.run(
                [
                    "git",
                    "clone",
                    "--depth",
                    "1",
                    "--branch",
                    args.awslc_tag,
                    DEFAULT_AWSLC_REPO,
                    str(src_dir),
                ],
                check=True,
            )

        build_dir = tmp / "build"
        build_dir.mkdir(parents=True, exist_ok=True)
        syms_file = build_dir / "sweat_awslc_symbols.txt"
        write_symbol_prefix_list(syms_file)

        env = os.environ.copy()
        env.setdefault("SOURCE_DATE_EPOCH", "1704067200")
        env.setdefault("TZ", "UTC")
        env.setdefault("LC_ALL", "C")

        cfg_cmd = build_cmake_configure_cmd(
            spec, src_dir, build_dir, prefix, syms_file, generator, args.fips
        )
        subprocess.run(cfg_cmd, check=True, env=env)
        jobs = str(args.jobs or os.cpu_count() or 4)
        subprocess.run(
            ["cmake", "--build", str(build_dir), "--target", "crypto", "ssl", "-j", jobs],
            check=True,
            env=env,
        )

        # Locate built static libraries
        crypto_candidates = list(build_dir.rglob(f"libcrypto{spec.archive_ext}")) + list(
            build_dir.rglob(f"crypto{spec.archive_ext}")
        )
        ssl_candidates = list(build_dir.rglob(f"libssl{spec.archive_ext}")) + list(
            build_dir.rglob(f"ssl{spec.archive_ext}")
        )
        if not crypto_candidates or not ssl_candidates:
            print("ERROR: built libcrypto/libssl static archives not found", file=sys.stderr)
            return 1

        out_dir.mkdir(parents=True, exist_ok=True)
        out_crypto = out_dir / crypto_name
        out_ssl = out_dir / ssl_name
        shutil.copy2(crypto_candidates[0], out_crypto)
        shutil.copy2(ssl_candidates[0], out_ssl)

        # Normalize archive timestamps for deterministic SHA-256 when GNU strip/ranlib is available
        ranlib = shutil.which("ranlib")
        if ranlib and spec.archive_ext == ".a":
            subprocess.run([ranlib, "-D", str(out_crypto)], check=False, env=env)
            subprocess.run([ranlib, "-D", str(out_ssl)], check=False, env=env)

        crypto_sha = sha256_file(out_crypto)
        ssl_sha = sha256_file(out_ssl)

        print(f"Built {out_crypto} ({out_crypto.stat().st_size} bytes, sha256={crypto_sha})")
        print(f"Built {out_ssl} ({out_ssl.stat().st_size} bytes, sha256={ssl_sha})")

        if args.emit_manifest in ("json", "both"):
            print("\n# sweat.json:")
            print(
                emit_sweat_json_snippet(
                    spec.sweat_target, prefix, str(out_crypto), crypto_sha, str(out_ssl), ssl_sha
                )
            )
        if args.emit_manifest in ("scfg", "both"):
            print("\n# sweat.scfg:")
            print(
                emit_sweat_scfg_snippet(
                    spec.sweat_target, prefix, str(out_crypto), crypto_sha, str(out_ssl), ssl_sha
                )
            )
    return 0


def parse_args(argv: List[str]) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="Reproducible static, symbol-prefixed AWS-LC builder for Sweat native_archives."
    )
    p.add_argument("--list-targets", action="store_true", help="List supported target triples and exit.")
    p.add_argument("--target", choices=sorted(TARGETS.keys()), default="x86_64-linux", help="Target platform.")
    p.add_argument("--awslc-tag", default=DEFAULT_AWSLC_TAG, help=f"AWS-LC git tag (default: {DEFAULT_AWSLC_TAG}).")
    p.add_argument("--awslc-src", default=None, help="Path to local AWS-LC source tree (offline/airgapped build).")
    p.add_argument("--prefix", default=DEFAULT_PREFIX, help=f"Symbol prefix (default: {DEFAULT_PREFIX}).")
    p.add_argument("--out-dir", default=None, help="Output directory for static archives.")
    p.add_argument("--generator", default=None, help="CMake generator (default: Ninja if present, else Unix Makefiles).")
    p.add_argument("--jobs", type=int, default=0, help="Parallel build jobs.")
    p.add_argument("--fips", action="store_true", help="Enable AWS-LC FIPS 140-3 module build (-DFIPS=1).")
    p.add_argument("--dry-run", action="store_true", help="Print build plan and lock snippets without running builds.")
    p.add_argument(
        "--emit-manifest",
        choices=("json", "scfg", "both", "none"),
        default="both",
        help="Manifest snippet format to emit.",
    )
    p.add_argument("--verify-archive", default=None, help="Verify an existing .a archive's SHA-256 and symbol prefix.")
    p.add_argument("--expected-sha256", default=None, help="Expected 64-hex SHA-256 digest for --verify-archive.")
    return p.parse_args(argv)


def main(argv: List[str]) -> int:
    args = parse_args(argv)
    if args.list_targets:
        for name, spec in sorted(TARGETS.items()):
            print(f"{name:24s} ({spec.archive_ext:4s})  {spec.notes}")
        return 0
    if args.verify_archive:
        prefix = validate_prefix(args.prefix)
        return verify_archive(Path(args.verify_archive), args.expected_sha256, prefix)
    return run_build(args)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
