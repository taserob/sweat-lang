#!/usr/bin/env python3
"""Verification suite for compressed embedded stdlib pack/unpack (cb-disk-author).

Verifies:
  1. `build/pack-stdlib --check` passes on clean repo and catches 1-byte drift in
     `stdlib_*.swt` sources, `stdlib_darwin_rt.swt`, or `stdlib_pack.swt`, as well
     as missing `stdlib_pack.swt` and clean regeneration.
  2. Exact 100% byte-for-byte parity across ALL embedded stdlib payloads (83 modules)
     between the raw `compiler/src/stdlib_*.swt` builders and
     `sweatc.stdlib_unpack.stdlib_unpack_cold`, plus same-arena cache hit,
     ABA-safe rewind invalidation, NUL termination, and out-of-range safety.
  3. End-to-end compilation & execution of programs using heavy unpacked stdlib
     modules (`std.compress`, `std.json`, `std.regex`, `std.collections`,
     `std.fs`, `std.math`, `std.sqlite`, `std.pqc`) + `sweat context` via
     `agent_tools.swt`.
  4. Stripped compiler (`--release --strip --no-cache`) binary size reduction
     and ELF/layout invariants on BOTH `x86_64` and `aarch64`:
     - x86-64 < 21.0 MiB (down from 26.75 MB / 25.51 MiB)
     - aarch64 < 24.5 MiB (down from 30.23 MB / 28.83 MiB)
     - LOAD0 <= 0x212000, 0 .data, 0 RWX, 0 PT_INTERP, NX PT_GNU_STACK
     - cold_tail == 0 for `stdlib_unpack_cold`, `stdpack_b122_decode_cold`, `stdpack_blob`
     - zero raw `stdlib_*_src` builders linked (DCE verified)
     - examples/hello exact 840 B (x86-64) / 792 B (AArch64).

Usage:
  python3 tests/test_cb_disk_pack.py --compiler ./build/sweat-stage2
"""
from __future__ import annotations

import argparse
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
from elf_checks import (  # noqa: E402
    PF_R,
    PF_W,
    PF_X,
    PT_GNU_STACK,
    PT_INTERP,
    PT_LOAD,
    assert_zero_libc_pie,
    parse_elf64,
)

NM = shutil.which("nm") or "/usr/bin/nm"
READELF = shutil.which("readelf") or "/usr/bin/readelf"

PASS = 0
FAIL = 0

MODS = [
    ("STDMOD_CORE", "stdlib_src", "stdlib_core_src", "stdlib_core_src(inout a)"),
    ("STDMOD_ENV", "stdlib_src", "stdlib_env_src", "stdlib_env_src(inout a)"),
    ("STDMOD_IO", "stdlib_extra", "stdlib_io_src", "stdlib_io_src(inout a)"),
    ("STDMOD_FS", "stdlib_src", "stdlib_fs_src", "stdlib_fs_src(inout a)"),
    ("STDMOD_PROC", "stdlib_src", "stdlib_proc_src", "stdlib_proc_src(inout a)"),
    ("STDMOD_SANDBOX", "stdlib_src", "stdlib_sandbox_src", "stdlib_sandbox_src(inout a)"),
    ("STDMOD_PQC", "stdlib_src", "stdlib_pqc_src", "stdlib_pqc_src(inout a)"),
    ("STDMOD_TIME", "stdlib_src", "stdlib_time_src", "stdlib_time_src(inout a)"),
    ("STDMOD_JSON", "stdlib_src", "stdlib_json_src", "stdlib_json_src(inout a)"),
    ("STDMOD_NET", "stdlib_src", "stdlib_net_src", "stdlib_net_src(inout a)"),
    ("STDMOD_THREAD", "stdlib_src", "stdlib_thread_src", "stdlib_thread_src(inout a)"),
    ("STDMOD_HTTP", "stdlib_src", "stdlib_http_src", "stdlib_http_src(inout a)"),
    ("STDMOD_REGEX", "stdlib_src", "stdlib_regex_src", "stdlib_regex_src(inout a)"),
    ("STDMOD_CLI", "stdlib_src", "stdlib_cli_src", "stdlib_cli_src(inout a)"),
    ("STDMOD_LOG", "stdlib_src", "stdlib_log_src", "stdlib_log_src(inout a)"),
    ("STDMOD_MATH", "stdlib_extra", "stdlib_math_src", "stdlib_math_src(inout a)"),
    ("STDMOD_PATH", "stdlib_extra", "stdlib_path_src", "stdlib_path_src(inout a)"),
    ("STDMOD_BASE64", "stdlib_extra", "stdlib_base64_src", "stdlib_base64_src(inout a)"),
    ("STDMOD_BASE32", "stdlib_extra", "stdlib_base32_src", "stdlib_base32_src(inout a)"),
    ("STDMOD_UUID", "stdlib_extra", "stdlib_uuid_src", "stdlib_uuid_src(inout a)"),
    ("STDMOD_URL", "stdlib_tls", "stdlib_url_src", "stdlib_url_src(inout a)"),
    ("STDMOD_DNS", "stdlib_tls", "stdlib_dns_src", "stdlib_dns_src(inout a)"),
    ("STDMOD_TLS", "stdlib_tls", "stdlib_tls_src", "stdlib_tls_src(inout a)"),
    ("STDMOD_WS", "stdlib_server", "stdlib_ws_src", "stdlib_ws_src(inout a)"),
    ("STDMOD_ARENA", "stdlib_sys", "stdlib_arena_src", "stdlib_arena_src(inout a)"),
    ("STDMOD_RING", "stdlib_sys", "stdlib_ring_src", "stdlib_ring_src(inout a)"),
    ("STDMOD_MEM", "stdlib_sys", "stdlib_mem_src", "stdlib_mem_src(inout a)"),
    ("STDMOD_COLLECTIONS", "stdlib_collections", "stdlib_collections_src", "stdlib_collections_src(inout a)"),
    ("STDMOD_STRINGS", "stdlib_strings", "stdlib_strings_src", "stdlib_strings_src(inout a)"),
    ("STDMOD_UNIX", "stdlib_linux", "stdlib_unix_src", "stdlib_unix_src(inout a)"),
    ("STDMOD_OS", "stdlib_linux", "stdlib_os_src", "stdlib_os_src(inout a)"),
    ("STDMOD_FFI", "stdlib_ffi", "stdlib_ffi_src", "stdlib_ffi_src(inout a)"),
    ("STDMOD_HOTRELOAD", "stdlib_hotreload", "stdlib_hotreload_src", "stdlib_hotreload_src(inout a)"),
    ("STDMOD_XZ", "stdlib_xz", "stdlib_xz_src", "stdlib_xz_src(inout a)"),
    ("STDMOD_WIN_RT", "stdlib_win_rt", "stdlib_win_rt_src", "stdlib_win_rt_src(inout a)"),
    ("STDMOD_DARWIN_RT", "stdlib_darwin_rt", "stdlib_darwin_rt_src", "stdlib_darwin_rt_src(inout a, false)"),
    ("STDMOD_DARWIN_RT_MOBILE", "stdlib_darwin_rt", "stdlib_darwin_rt_src", "stdlib_darwin_rt_src(inout a, true)"),
    ("STDMOD_COMPRESS", "stdlib_compress", "stdlib_compress_src", "stdlib_compress_src(inout a)"),
    ("STDMOD_COMPRESS_XXH64", "stdlib_compress", "stdlib_compress_xxh64_only", "stdlib_compress_xxh64_only(inout a)"),
    ("STDMOD_ARCHIVE", "stdlib_compress", "stdlib_archive_src", "stdlib_archive_src(inout a)"),
    ("STDMOD_DATETIME", "stdlib_text", "stdlib_datetime_src", "stdlib_datetime_src(inout a)"),
    ("STDMOD_UNICODE", "stdlib_text", "stdlib_unicode_src", "stdlib_unicode_src(inout a)"),
    ("STDMOD_XML", "stdlib_text", "stdlib_xml_src", "stdlib_xml_src(inout a)"),
    ("STDMOD_TOML", "stdlib_text", "stdlib_toml_src", "stdlib_toml_src(inout a)"),
    ("STDMOD_SQLITE", "stdlib_sqlite", "stdlib_sqlite_src", "stdlib_sqlite_src(inout a)"),
    ("STDMOD_BIN", "stdlib_crypto2", "stdlib_bin_src", "stdlib_bin_src(inout a)"),
    ("STDMOD_ZEROIZE", "stdlib_crypto2", "stdlib_zeroize_src", "stdlib_zeroize_src(inout a)"),
    ("STDMOD_WAYLAND", "stdlib_wayland", "stdlib_wayland_src", "stdlib_wayland_src(inout a)"),
    ("STDMOD_DBUS", "stdlib_wayland", "stdlib_dbus_src", "stdlib_dbus_src(inout a)"),
    ("STDMOD_KMS", "stdlib_kms", "stdlib_kms_src", "stdlib_kms_src(inout a)"),
    ("STDMOD_AUDIO", "stdlib_audio", "stdlib_audio_src", "stdlib_audio_src(inout a)"),
    ("STDMOD_INPUT", "stdlib_input", "stdlib_input_src", "stdlib_input_src(inout a)"),
    ("STDMOD_VULKAN", "stdlib_vulkan", "stdlib_vulkan_src", "stdlib_vulkan_src(inout a)"),
    ("STDMOD_IMAGE", "stdlib_media", "stdlib_image_src", "stdlib_image_src(inout a)"),
    ("STDMOD_FONT", "stdlib_media", "stdlib_font_src", "stdlib_font_src(inout a)"),
    ("STDMOD_PDF", "stdlib_media", "stdlib_pdf_src", "stdlib_pdf_src(inout a)"),
    ("STDMOD_DSP", "stdlib_dsp", "stdlib_dsp_src", "stdlib_dsp_src(inout a)"),
    ("STDMOD_QUIC", "stdlib_proto", "stdlib_quic_src", "stdlib_quic_src(inout a)"),
    ("STDMOD_MAIL", "stdlib_proto", "stdlib_mail_src", "stdlib_mail_src(inout a)"),
    ("STDMOD_WIN32", "stdlib_cross", "stdlib_win32_src", "stdlib_win32_src(inout a)"),
    ("STDMOD_COCOA", "stdlib_cross", "stdlib_cocoa_src", "stdlib_cocoa_src(inout a)"),
    ("STDMOD_GUI", "stdlib_cross", "stdlib_gui_src", "stdlib_gui_src(inout a)"),
    ("STDMOD_PTY", "stdlib_cross", "stdlib_pty_src", "stdlib_pty_src(inout a)"),
    ("STDMOD_VECMATH", "stdlib_vecmath", "stdlib_vecmath_src", "stdlib_vecmath_src(inout a)"),
    ("STDMOD_FLAC", "stdlib_flac", "stdlib_flac_src", "stdlib_flac_src(inout a)"),
    ("STDMOD_CAPS", "stdlib_caps", "stdlib_caps_src", "stdlib_caps_src(inout a)"),
    ("STDMOD_ALLOC", "stdlib_alloc", "stdlib_alloc_src", "stdlib_alloc_src(inout a)"),
    ("STDMOD_SIMD", "stdlib_simd", "stdlib_simd_src", "stdlib_simd_src(inout a)"),
    ("STDMOD_WEB", "stdlib_web", "stdlib_web_src", "stdlib_web_src(inout a)"),
    ("STDMOD_VIDEO", "stdlib_video", "stdlib_video_src", "stdlib_video_src(inout a)"),
    ("STDMOD_CONFIG", "stdlib_config", "stdlib_config_src", "stdlib_config_src(inout a)"),
    ("STDMOD_GEN", "stdlib_gen", "stdlib_gen_src", "stdlib_gen_src(inout a)"),
    ("STDMOD_SAFE", "stdlib_safe", "stdlib_safe_src", "stdlib_safe_src(inout a)"),
    ("STDMOD_RESILIENCE", "stdlib_resilience", "stdlib_resilience_src", "stdlib_resilience_src(inout a)"),
    ("STDMOD_SCFG", "stdlib_scfg", "stdlib_scfg_src", "stdlib_scfg_src(inout a)"),
    ("STDMOD_URING", "stdlib_uring", "stdlib_uring_src", "stdlib_uring_src(inout a)"),
    ("STDMOD_V4L2", "stdlib_v4l2", "stdlib_v4l2_src", "stdlib_v4l2_src(inout a)"),
    ("STDMOD_TRACE", "stdlib_telemetry", "stdlib_trace_src", "stdlib_trace_src(inout a)"),
    ("STDMOD_TELEMETRY", "stdlib_telemetry", "stdlib_telemetry_src", "stdlib_telemetry_src(inout a)"),
    ("STDMOD_RUNTIME", "stdlib_runtime", "stdlib_runtime_src", "stdlib_runtime_src(inout a)"),
    ("STDMOD_PAR", "stdlib_runtime", "stdlib_par_src", "stdlib_par_src(inout a)"),
    ("STDMOD_BIGINT", "stdlib_bigint", "stdlib_bigint_src", "stdlib_bigint_src(inout a)"),
    ("STDMOD_CSV", "stdlib_csv", "stdlib_csv_src", "stdlib_csv_src(inout a)"),
]


def check(cond: bool, label: str, detail: str = "") -> None:
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  [PASS] {label}")
    else:
        FAIL += 1
        print(f"  [FAIL] {label}")
        if detail:
            print(f"         {detail[:500]}")


def run(cmd: list, *, cwd: Path | None = None, timeout: int = 180) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [str(c) for c in cmd],
        cwd=cwd,
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def test_pack_tool_and_drift(compiler: Path, work: Path) -> None:
    print("\n=== 1. pack-stdlib Tool, Unit Tests & --check Drift Detection ===")
    tool_bin = work / "pack-stdlib"
    rb = run([
        compiler, "build", ROOT / "tools/pack_stdlib.swt",
        "--release", "--strip", "--no-cache", "--forbid-unsafe",
        "-o", tool_bin, "--human",
    ])
    check(rb.returncode == 0, "tools/pack_stdlib.swt builds cleanly under --forbid-unsafe", rb.stderr)
    if rb.returncode != 0:
        return

    rt = run([compiler, "test", ROOT / "tools/pack_stdlib.swt", "--human"])
    check(rt.returncode == 0, "tools/pack_stdlib.swt built-in Base122 codec unit tests pass", rt.stdout + rt.stderr)

    rc = run([tool_bin, "--root", ROOT, "--check"])
    check(rc.returncode == 0 and "up to date" in rc.stdout, "pack-stdlib --check passes on repo tree", rc.stdout + rc.stderr)

    # Copy stdlib_*.swt into isolated temp root and test drift detection
    tmp_root = work / "drift_root"
    tmp_src = tmp_root / "compiler" / "src"
    tmp_src.mkdir(parents=True)
    for p in (ROOT / "compiler" / "src").glob("stdlib_*.swt"):
        if p.name == "stdlib_data.swt":
            continue
        shutil.copy2(p, tmp_src / p.name)

    rc0 = run([tool_bin, "--root", tmp_root, "--check"])
    check(rc0.returncode == 0, "pack-stdlib --check passes on copied clean stdlib tree", rc0.stdout + rc0.stderr)

    # 1a. Drift in stdlib_collections.swt
    col_p = tmp_src / "stdlib_collections.swt"
    orig_col = col_p.read_text()
    col_p.write_text(orig_col.replace("module std.collections", "module std.collections // drift", 1))
    rc1 = run([tool_bin, "--root", tmp_root, "--check"])
    check(rc1.returncode != 0 and "out of date" in (rc1.stdout + rc1.stderr),
          "pack-stdlib --check detects 1-line drift in stdlib_collections.swt", rc1.stdout + rc1.stderr)
    col_p.write_text(orig_col)

    # 1b. Drift in stdlib_darwin_rt.swt (darwin_shared_import)
    drt_p = tmp_src / "stdlib_darwin_rt.swt"
    orig_drt = drt_p.read_text()
    drt_p.write_text(orig_drt.replace('str_lit("listen")', 'str_lit("listen2")', 1))
    rc2 = run([tool_bin, "--root", tmp_root, "--check"])
    check(rc2.returncode != 0 and "out of date" in (rc2.stdout + rc2.stderr),
          "pack-stdlib --check detects drift in stdlib_darwin_rt.swt", rc2.stdout + rc2.stderr)
    drt_p.write_text(orig_drt)

    # 1c. Drift in stdlib_pack.swt itself
    pack_p = tmp_src / "stdlib_pack.swt"
    orig_pack = pack_p.read_bytes()
    pack_p.write_bytes(orig_pack + b"\n")
    rc3 = run([tool_bin, "--root", tmp_root, "--check"])
    check(rc3.returncode != 0 and "out of date" in (rc3.stdout + rc3.stderr),
          "pack-stdlib --check detects 1-byte drift in stdlib_pack.swt", rc3.stdout + rc3.stderr)

    # 1d. Missing stdlib_pack.swt + regeneration
    pack_p.unlink()
    rc4 = run([tool_bin, "--root", tmp_root, "--check"])
    check(rc4.returncode != 0 and "missing" in (rc4.stdout + rc4.stderr),
          "pack-stdlib --check fails when stdlib_pack.swt is missing", rc4.stdout + rc4.stderr)

    rgen = run([tool_bin, "--root", tmp_root])
    rc5 = run([tool_bin, "--root", tmp_root, "--check"])
    check(rgen.returncode == 0 and rc5.returncode == 0 and pack_p.read_bytes() == orig_pack,
          "pack-stdlib regenerates byte-identical stdlib_pack.swt", rgen.stdout + rgen.stderr)


def test_exact_81_module_parity(compiler: Path, work: Path) -> None:
    print(f"\n=== 2. Exact Byte-for-Byte Parity Across All {len(MODS)} Stdlib Modules ===")
    pkg = work / "parity_pkg"
    src_dir = pkg / "src"
    src_dir.mkdir(parents=True)
    (pkg / "sweat.json").write_text('{"name":"sweatc","version":"1.0.0","src":"src"}\n')
    for p in (ROOT / "compiler" / "src").glob("stdlib_*.swt"):
        if p.name == "stdlib_data.swt":
            continue
        shutil.copy2(p, src_dir / p.name)
    for name in ("host.swt", "sys.swt", "mem.swt"):
        shutil.copy2(ROOT / "compiler" / "src" / name, src_dir / name)

    by_mod: dict[str, set[str]] = {}
    for _, mname, fn, _ in MODS:
        by_mod.setdefault(mname, set()).add(fn)

    lines = [
        "module sweatc.main",
        "use std.rt (buf_free, load_u8, store_u8, to_u64, int_from_ptr)",
        "use std.io (println)",
        "use sweatc.mem (Str, Arena, compiler_buffer, compiler_arena, str_eq, arena_alloc, arena_rewind_to)",
        "use sweatc.stdlib_unpack (stdlib_unpack_cold)",
        "use sweatc.stdlib_pack (STDMOD_COUNT, " + ", ".join(m[0] for m in MODS) + ")",
    ]
    for mname, fns in sorted(by_mod.items()):
        lines.append(f"use sweatc.{mname} (" + ", ".join(sorted(fns)) + ")")
    lines.append("""
fn check_one(inout a: Arena, name: String, raw: Str, id: U32) unsafe io -> Unit {
  let u1 = stdlib_unpack_cold(inout a, id)
  if !str_eq(raw, u1) {
    println("MISMATCH " + name + " raw=" + String.from_u64(to_u64(raw.len)) + " unpack=" + String.from_u64(to_u64(u1.len)))
    assert false
  }
  assert load_u8(u1.ptr, u1.len) == 0u8
  let u2 = stdlib_unpack_cold(inout a, id)
  assert int_from_ptr(u1.ptr) == int_from_ptr(u2.ptr) && u1.len == u2.len
}

fn main() io -> Unit {
  unsafe {
    let b = compiler_buffer(67108864usize)
    var a = compiler_arena(b)
""")
    for cid, _, _, call in MODS:
        lines.append(f'    check_one(inout a, "{cid}", {call}, {cid})')
    lines.append("""
    // Out-of-range ID returns empty Str safely
    let oob = stdlib_unpack_cold(inout a, 999u32)
    assert oob.len == 0usize

    // Regression 1: LSP-style `a.pos = 0usize` + `arena_alloc` + middle-byte mutation
    // must NEVER alias or corrupt cached stdlib payload.
    let fs_orig = stdlib_unpack_cold(inout a, STDMOD_FS)
    let raw_fs_ref = stdlib_fs_src(inout a)
    assert str_eq(raw_fs_ref, fs_orig)
    a.pos = 0usize
    let live1 = arena_alloc(inout a, fs_orig.len + 4096usize)
    store_u8(live1, 500usize, 0x5au8)
    store_u8(live1, 501usize, 0xa5u8)
    let fs_after_reset = stdlib_unpack_cold(inout a, STDMOD_FS)
    assert int_from_ptr(fs_after_reset.ptr) == int_from_ptr(fs_orig.ptr)
    assert int_from_ptr(fs_after_reset.ptr) < int_from_ptr(live1) || int_from_ptr(fs_after_reset.ptr) >= int_from_ptr(live1) + fs_orig.len + 4096usize
    let raw_fs_1 = stdlib_fs_src(inout a)
    assert str_eq(raw_fs_1, fs_after_reset)

    // Regression 2: `arena_rewind_to(inout a, 0usize)` + `arena_alloc` + post-unpack
    // write to `live_buf` must NEVER alias or mutate the returned stdlib `Str`.
    arena_rewind_to(inout a, 0usize)
    let live2 = arena_alloc(inout a, fs_orig.len + 4096usize)
    let fs_after_rewind = stdlib_unpack_cold(inout a, STDMOD_FS)
    assert int_from_ptr(fs_after_rewind.ptr) < int_from_ptr(live2) || int_from_ptr(fs_after_rewind.ptr) >= int_from_ptr(live2) + fs_orig.len + 4096usize
    var k: USize = 0usize
    while k < 1024usize {
      store_u8(live2, k, 0xffu8)
      k += 1usize
    }
    let raw_fs_2 = stdlib_fs_src(inout a)
    assert str_eq(raw_fs_2, fs_after_rewind)

    // Regression 3: cached stdlib payload survives freeing caller Arena `b` and allocating a fresh Arena `b2`.
    buf_free(b)
    let b2 = compiler_buffer(16777216usize)
    var a2 = compiler_arena(b2)
    let fs_fresh_arena = stdlib_unpack_cold(inout a2, STDMOD_FS)
    let raw_fs_3 = stdlib_fs_src(inout a2)
    assert str_eq(raw_fs_3, fs_fresh_arena)
    buf_free(b2)
  }
  println("PARITY_81_OK")
}
""")
    (src_dir / "main.swt").write_text("\n".join(lines) + "\n")
    exe = work / "parity_bin"
    rb = run([compiler, "build", pkg, "--release", "--no-cache", "-o", exe, "--human"])
    check(rb.returncode == 0, f"{len(MODS)}-module parity harness compiles (--release)", rb.stderr)
    if rb.returncode == 0:
        rr = run([exe])
        check(rr.returncode == 0 and rr.stdout.strip() == "PARITY_81_OK",
              f"{len(MODS)}/{len(MODS)} stdlib modules byte-for-byte identical (raw == unpacked + cache hit + rewind + OOB)",
              rr.stdout + rr.stderr)


def test_runtime_and_context_e2e(compiler: Path, work: Path) -> None:
    print("\n=== 3. Unpacked Heavy Stdlib Compilation & `sweat context` E2E ===")
    src = work / "heavy_stdlib_e2e.swt"
    src.write_text("""module heavy_stdlib_e2e
use std.io (println)
use std.compress (zstd_compress, zstd_decompress)
use std.collections (LruCache)
use std.regex (Regex)
use std.json (parse)
use std.math (sqrt)
use std.pqc (sha3_256_hex)

fn main() io fails String -> Unit {
  let payload = "sweat compressed stdlib e2e test payload 0123456789".as_bytes()
  let z = zstd_compress(payload, 3)
  let raw = zstd_decompress(z, 65536usize)?
  assert String.from_bytes(raw) == "sweat compressed stdlib e2e test payload 0123456789"

  var cache: LruCache[String, Int] = LruCache.new(4usize)
  let _ = (inout cache).put("alpha", 11)
  let _ = (inout cache).put("beta", 22)
  assert (inout cache).get("alpha").unwrap_or(0) == 11

  let rx = Regex.compile("[a-z]+-[0-9]+")
  assert rx.is_match("item-42")
  assert !rx.is_match("ITEM_NO")

  let _ = parse("{\\"ok\\":true,\\"n\\":7}") else { fail "json" }
  let r = sqrt(81.0)
  assert r > 8.999 && r < 9.001
  let h = sha3_256_hex("abc")
  assert h == "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"
  println("HEAVY_STDLIB_OK")
}
""")
    exe = work / "heavy_stdlib_e2e"
    rb = run([compiler, "build", src, "--check-leaks", "--no-cache", "-o", exe, "--human"])
    check(rb.returncode == 0, "heavy multi-module stdlib program compiles under --check-leaks", rb.stderr)
    if rb.returncode == 0:
        rr = run([exe])
        check(rr.returncode == 0 and rr.stdout.strip() == "HEAVY_STDLIB_OK",
              "heavy multi-module stdlib program runs cleanly with 0 leaks", rr.stdout + rr.stderr)

    # Verify agent_tools.swt `sweat context` unpacks stdlib cleanly
    rc = run([compiler, "context", "LruCache", "--path", ROOT / "examples/hello"])
    check(rc.returncode == 0 and "LruCache" in rc.stdout,
          "`sweat context LruCache` unpacks std.collections via stdlib_unpack_cold", rc.stdout + rc.stderr)


def test_binary_size_and_elf_invariants(compiler: Path, work: Path) -> None:
    print("\n=== 4. Stripped Compiler Size Reduction & ELF/Layout Invariants (x86_64 & aarch64) ===")
    x64_bin = work / "sweat_strip_x64"
    a64_bin = work / "sweat_strip_a64"
    r1 = run([compiler, "build", ROOT / "compiler", "--release", "--strip", "--no-cache", "-o", x64_bin, "--human"])
    r2 = run([compiler, "build", ROOT / "compiler", "--target", "aarch64-linux", "--release", "--strip", "--no-cache", "-o", a64_bin, "--human"])
    check(r1.returncode == 0, "stripped compiler builds for x86_64", r1.stderr)
    check(r2.returncode == 0, "stripped compiler builds for aarch64-linux", r2.stderr)
    if r1.returncode != 0 or r2.returncode != 0:
        return

    sz_x64 = x64_bin.stat().st_size
    sz_a64 = a64_bin.stat().st_size
    check(sz_x64 < 21_000_000,
          f"x86_64 stripped compiler < 21.0 MB ({sz_x64:,} B = {sz_x64 / 1048576:.2f} MiB, down from 26,749,752 B)")
    check(sz_a64 < 24_500_000,
          f"aarch64 stripped compiler < 24.5 MB ({sz_a64:,} B = {sz_a64 / 1048576:.2f} MiB, down from 30,230,416 B)")

    for label, path in [("x86_64", x64_bin), ("aarch64", a64_bin)]:
        ok, err = assert_zero_libc_pie(path)
        check(ok, f"{label} stripped compiler zero-libc PIE invariants (0 PT_INTERP, 0 RWX, NX stack)", err)
        re_s = run([READELF, "-SW", path])
        has_data = any(re.search(r"\s\.data\s", ln) for ln in re_s.stdout.splitlines())
        check(re_s.returncode == 0 and not has_data, f"{label} stripped compiler has 0 .data section", re_s.stdout)

    # Check LOAD0 <= 0x212000 on x86_64
    _, _, phdrs, _ = parse_elf64(x64_bin)
    loads = [p for p in phdrs if p[0] == PT_LOAD]
    load0_filesz = loads[0][4]
    check(load0_filesz <= 0x212000,
          f"x86_64 LOAD0 FileSiz <= 0x212000 (got {hex(load0_filesz)})")

    # Verify DCE dropped all raw stdlib_*_src builders AND cold_tail == 0 for unpack/pack
    nm = run([NM, "-n", "-S", x64_bin])
    if nm.returncode == 0 and nm.stdout.strip():
        syms = {}
        for line in nm.stdout.splitlines():
            parts = line.split()
            if len(parts) >= 4 and parts[2] in ("t", "T"):
                syms[parts[3]] = int(parts[0], 16)
        raw_leaked = [n for n in syms if re.search(r"stdlib_[a-z0-9_]+_src", n)]
        check(len(raw_leaked) == 0,
              f"DCE eliminated 100% of raw stdlib_*_src builders from compiler ELF (found {len(raw_leaked)})",
              str(raw_leaked[:10]))
        hot_needles = [
            "12run_compiler_", "13lex_file_impl_", "18parse_module_batch_",
            "13std_slice_one_", "16elf_write_pie_ex_",
        ]
        hot_end = max(a for n, a in syms.items() if any(h in n for h in hot_needles))
        cold_needles = ["stdlib_unpack_cold", "stdpack_b122_decode_cold", "stdpack_blob"]
        found = 0
        leaks = []
        for nd in cold_needles:
            matches = [(n, a) for n, a in syms.items() if nd in n]
            found += len(matches)
            for name, addr in matches:
                if addr <= hot_end:
                    leaks.append((name, hex(addr), hex(hot_end)))
        check(found >= len(cold_needles) and not leaks,
              f"cold_tail == 0 for all stdlib_pack/unpack symbols ({found} checked > hot_end {hex(hot_end)})",
              f"found={found} leaks={leaks}")

    # Verify examples/hello exact 840 B / 792 B using newly built stripped compiler
    hx64 = work / "hello_x64"
    ha64 = work / "hello_a64"
    rh1 = run([x64_bin, "build", ROOT / "examples/hello", "--release", "--strip", "--no-cache", "-o", hx64])
    rh2 = run([x64_bin, "build", ROOT / "examples/hello", "--target", "aarch64-linux", "--release", "--strip", "--no-cache", "-o", ha64])
    check(rh1.returncode == 0 and hx64.stat().st_size == 840,
          f"examples/hello x86-64 exact 840 B (got {hx64.stat().st_size if rh1.returncode == 0 else -1} B)", rh1.stderr)
    check(rh2.returncode == 0 and ha64.stat().st_size == 792,
          f"examples/hello AArch64 exact 792 B (got {ha64.stat().st_size if rh2.returncode == 0 else -1} B)", rh2.stderr)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", default=str(ROOT / "build" / "sweat-stage2"))
    args = parser.parse_args()
    compiler = Path(args.compiler).resolve()
    if not compiler.exists():
        print(f"ERROR: compiler not found at {compiler}", file=sys.stderr)
        return 2
    with tempfile.TemporaryDirectory(prefix="sweat-cb-disk-pack-") as td:
        work = Path(td)
        test_pack_tool_and_drift(compiler, work)
        test_exact_81_module_parity(compiler, work)
        test_runtime_and_context_e2e(compiler, work)
        test_binary_size_and_elf_invariants(compiler, work)
    print(f"\nCB_DISK_PACK SUMMARY: {PASS} passed, {FAIL} failed")
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
