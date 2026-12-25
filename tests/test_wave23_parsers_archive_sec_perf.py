#!/usr/bin/env python3
"""Wave 23: Parsers, Archives, Base64/Base32, XML, TOML, Regex, JSON & HTTP-Client
Security Hardening + A/B Performance Benchmark Suite.

Usage:
  python3 tests/test_wave23_parsers_archive_sec_perf.py
  python3 tests/test_wave23_parsers_archive_sec_perf.py --bench
  python3 tests/test_wave23_parsers_archive_sec_perf.py --compiler ./build/sweat-stage2 --baseline /tmp/sweat-pre-c5 --bench
"""

import argparse
import base64
import os
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import xml.etree.ElementTree as ET
import zipfile
import zlib

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PASSED = 0
FAILED = 0


def check(cond, name, detail=""):
    global PASSED, FAILED
    if cond:
        PASSED += 1
        print(f"  [PASS] {name}")
    else:
        FAILED += 1
        print(f"  [FAIL] {name}" + (f": {detail}" if detail else ""))


def compile_sweat(compiler, td, name, src, extra=None):
    swt = os.path.join(td, f"{name}.swt")
    out = os.path.join(td, name)
    with open(swt, "w", encoding="utf-8") as f:
        f.write(src)
    cmd = [compiler, "build", swt, "--no-cache", "-o", out]
    if extra:
        cmd.extend(extra)
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=90)
    if r.returncode != 0:
        return None, (r.stdout + "\n" + r.stderr).strip()
    return out, ""


def compile_and_run(compiler, td, name, src, extra=None, timeout=60):
    exe, err = compile_sweat(compiler, td, name, src, extra=extra)
    if exe is None:
        return False, "", f"compile failed: {err}"
    r = subprocess.run([exe], capture_output=True, text=True, timeout=timeout)
    return r.returncode == 0, r.stdout, r.stderr


def run_wasm_wasi(wasm_path):
    node_script = (
        "const fs=require('fs'),{WASI}=require('wasi');"
        "const w=new WASI({version:'preview1'});"
        "const b=fs.readFileSync(process.argv[1]);"
        "(async()=>{"
        "if(!WebAssembly.validate(b)){console.error('invalid wasm');process.exit(2);}"
        "const m=await WebAssembly.compile(b);"
        "const i=await WebAssembly.instantiate(m,w.getImportObject());"
        "w.start(i);"
        "})().catch(e=>{console.error(e);process.exit(1);});"
    )
    return subprocess.run(["node", "-e", node_script, wasm_path], capture_output=True, text=True, timeout=30)


def crockford_b32_encode(data: bytes) -> str:
    alph = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
    out = []
    i = 0
    n = len(data)
    while i + 5 <= n:
        v = int.from_bytes(data[i:i + 5], "big")
        for s in range(35, -1, -5):
            out.append(alph[(v >> s) & 31])
        i += 5
    rem = n - i
    if rem:
        v = int.from_bytes(data[i:], "big")
        bits = rem * 8
        nsyms = (bits + 4) // 5
        for s in range(nsyms):
            drop = 5 * (s + 1)
            if drop <= bits:
                idx = (v >> (bits - drop)) & 31
            else:
                idx = (v << (drop - bits)) & 31
            out.append(alph[idx])
    return "".join(out)


def sw_str(s: str) -> str:
    out = ['"']
    for b in s.encode("utf-8"):
        if b == 34:
            out.append('\\"')
        elif b == 92:
            out.append("\\\\")
        elif b == 10:
            out.append("\\n")
        elif b == 13:
            out.append("\\r")
        elif b == 9:
            out.append("\\t")
        elif 32 <= b <= 126:
            out.append(chr(b))
        else:
            out.append(f"\\x{b:02x}")
    out.append('"')
    return "".join(out)


# =========================================================================
# 1. std.base64 & std.base32 Exhaustive Correctness, Strictness & 3-Target
# =========================================================================

def test_base64_base32(compiler, td):
    print("\n=== 1. std.base64 & std.base32 Strictness, Exhaustive Lengths & 3-Target Parity ===")
    vectors = []
    for ln in list(range(0, 40)) + [63, 64, 65, 99, 100, 256]:
        raw = bytes([(i * 37 + ln * 13) & 0xFF for i in range(ln)])
        b64_std = base64.b64encode(raw).decode("ascii")
        b64_url = base64.urlsafe_b64encode(raw).decode("ascii")
        b64_url_np = b64_url.rstrip("=")
        b32 = crockford_b32_encode(raw)
        vectors.append((ln, b64_std, b64_url, b64_url_np, b32))

    vec_checks = []
    for ln, s_std, s_url, s_np, s_b32 in vectors:
        vec_checks.append(
            f"  let rc_{ln} = check_vec({ln}usize, {sw_str(s_std)}, {sw_str(s_url)}, {sw_str(s_np)}, {sw_str(s_b32)})\n"
            f"  if rc_{ln} != 0 {{ return rc_{ln} }}"
        )

    src = """module main
use std.io (println)
use std.rt (heap_live_count, to_u8, to_u64, to_usize)
use std.base64 (
  encode as b64_enc, encode_str as b64_enc_str,
  decode as b64_dec, decode_str as b64_dec_str,
  encode_url as b64_enc_url, encode_url_nopad as b64_enc_url_np,
  decode_url as b64_dec_url, decode_url_nopad as b64_dec_url_np
)
use std.base32 (
  encode as b32_enc, encode_str as b32_enc_str,
  decode as b32_dec, decode_str as b32_dec_str
)

fn mk_pat(ln: USize) -> Bytes {
  var b: Bytes = Bytes.empty()
  var i: USize = 0usize
  while i < ln {
    (inout b).push(to_u8((i * 37usize + ln * 13usize) & 255usize))
    i += 1usize
  }
  b
}

fn bytes_eq(ref a: Bytes, ref b: Bytes) -> Bool {
  if a.len() != b.len() { return false }
  var i: USize = 0usize
  while i < a.len() {
    if a[i] != b[i] { return false }
    i += 1usize
  }
  true
}

fn check_vec(ln: USize, s_std: String, s_url: String, s_np: String, s_b32: String) -> Int {
  let raw = mk_pat(ln)
  let e1 = b64_enc(raw)
  if e1 != s_std { return 1000 + std.rt.to_int(ln) }
  let e2 = b64_enc_url(raw)
  if e2 != s_url { return 2000 + std.rt.to_int(ln) }
  let e3 = b64_enc_url_np(raw)
  if e3 != s_np { return 3000 + std.rt.to_int(ln) }
  let e4 = b32_enc(raw)
  if e4 != s_b32 { return 4000 + std.rt.to_int(ln) }
  match b64_dec(e1) {
    .ok(d1) { if !bytes_eq(d1, raw) { return 5000 + std.rt.to_int(ln) } }
    .err(_) { return 5500 + std.rt.to_int(ln) }
  }
  match b64_dec_url(e2) {
    .ok(d2) { if !bytes_eq(d2, raw) { return 6000 + std.rt.to_int(ln) } }
    .err(_) { return 6500 + std.rt.to_int(ln) }
  }
  match b64_dec_url(e3) {
    .ok(d3) { if !bytes_eq(d3, raw) { return 7000 + std.rt.to_int(ln) } }
    .err(_) { return 7500 + std.rt.to_int(ln) }
  }
  match b64_dec_url_np(e3) {
    .ok(d4) { if !bytes_eq(d4, raw) { return 8000 + std.rt.to_int(ln) } }
    .err(_) { return 8500 + std.rt.to_int(ln) }
  }
  match b32_dec(e4) {
    .ok(d5) { if !bytes_eq(d5, raw) { return 9000 + std.rt.to_int(ln) } }
    .err(_) { return 9500 + std.rt.to_int(ln) }
  }
  0
}

fn run_vectors() -> Int {
""" + "\n".join(vec_checks) + """
  /* encode_str / decode_str direct fast path */
  if b64_enc_str("Hello, Sweat Wave 23!") != "SGVsbG8sIFN3ZWF0IFdhdmUgMjMh" { return 101 }
  match b64_dec_str("SGVsbG8sIFN3ZWF0IFdhdmUgMjMh") {
    .ok(s) { if s != "Hello, Sweat Wave 23!" { return 102 } }
    .err(_) { return 103 }
  }
  if b32_enc_str("Hello, Sweat!") != """ + sw_str(crockford_b32_encode(b"Hello, Sweat!")) + """ { return 104 }
  match b32_dec_str(""" + sw_str(crockford_b32_encode(b"Hello, Sweat!")) + """) {
    .ok(s) { if s != "Hello, Sweat!" { return 105 } }
    .err(_) { return 106 }
  }

  /* Strict Base64 rejections (including 32+ byte invalid inputs hitting unrolled loops) */
  let bad_b64: List[String] = [
    "A", "AAAAA", "AA", "AAA", "====", "A===", "AA=A", "A=AA",
    "AB==", "ABB=", "AAAAAB==", "AAAAABB=",
    "AAAA----", "AAAA____", "AAAA!AAA", "AAAA AAAA", "AAAA\\nAAA",
    "AAAAAAAAé", "éAAAAAAA", "AAAAéA==",
    "!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!",
    "AAAAAAAAAAAAAAAA!AAAAAAAAAAAAAAA",
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA!",
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAé"
  ]
  for s in bad_b64 {
    match b64_dec(s) {
      .ok(_) { return 201 }
      .err(_) {}
    }
  }
  /* Cross-alphabet & nopad rejections */
  let bad_url: List[String] = [
    "A", "AAAA+AAA", "AAAA/AAA", "AB", "ABB", "AA=", "A=A", "AAAAé", "éA"
  ]
  for s in bad_url {
    match b64_dec_url(s) {
      .ok(_) { return 202 }
      .err(_) {}
    }
  }
  let bad_url_np: List[String] = ["Zg==", "Zm8=", "A=AA", "AAAAAAAA=="]
  for s in bad_url_np {
    match b64_dec_url_np(s) {
      .ok(_) { return 203 }
      .err(_) {}
    }
  }
  /* NUL and high-bit (0x80/0xFF) bytes inside 32-byte base64 & base32 */
  var nul_b64 = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".as_bytes()
  nul_b64[3usize] = 0u8
  match b64_dec(String.from_bytes(nul_b64)) {
    .ok(_) { return 204 }
    .err(_) {}
  }
  var hi_b64 = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".as_bytes()
  hi_b64[19usize] = 255u8
  match b64_dec(String.from_bytes(hi_b64)) {
    .ok(_) { return 205 }
    .err(_) {}
  }
  var hi_b32 = "00000000000000000000000000000000".as_bytes()
  hi_b32[17usize] = 128u8
  match b32_dec(String.from_bytes(hi_b32)) {
    .ok(_) { return 206 }
    .err(_) {}
  }

  /* Strict Crockford Base32 rejections (including 32+ byte invalid inputs) */
  let bad_b32: List[String] = [
    "0", "000", "000000", "000000000",
    "0000000I", "0000000L", "0000000O", "0000000U",
    "I0000000", "L0000000", "O0000000", "U0000000",
    "0I", "0L", "0O", "0U",
    "0000000a", "0000000z", "a0", "0000000=", "0000000-",
    "0000000é", "é0",
    "!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!",
    "0000000000000000I000000000000000",
    "0000000000000000000000000000000a",
    /* Non-zero trailing padding bits for rem = 2, 4, 5, 7 */
    "01", "0001", "00001", "0000001",
    "0000000001", "000000000001", "0000000000001", "000000000000001"
  ]
  for s in bad_b32 {
    match b32_dec(s) {
      .ok(_) { return 301 }
      .err(_) {}
    }
  }
  /* Valid zero-padded trailing bits for rem = 2, 4, 5, 7 */
  let ok_b32: List[String] = ["00", "0000", "00000", "0000000", "04", "000G", "00002", "0000008"]
  for s in ok_b32 {
    match b32_dec(s) {
      .ok(_) {}
      .err(_) { return 302 }
    }
  }
  0
}

pub fn main() io -> Unit {
  let rc = run_vectors()
  let live = unsafe { heap_live_count() }
  println("RC=" + String.from_int(rc) + " LIVE=" + String.from_u64(to_u64(live)))
}
"""
    ok, out, err = compile_and_run(compiler, td, "w23_b64_b32_x64", src, extra=["--release"])
    check(ok and "RC=0 LIVE=0" in out, "x86-64 --release base64 & base32 46 lengths + strict rejections (0 leaks)", f"out={out!r} err={err}")

    qemu_a64 = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")
    if qemu_a64:
        exe_a64, err_a64 = compile_sweat(compiler, td, "w23_b64_b32_a64", src, extra=["--release", "--target", "aarch64"])
        if exe_a64:
            r = subprocess.run([qemu_a64, exe_a64], capture_output=True, text=True, timeout=60)
            check(r.returncode == 0 and "RC=0 LIVE=0" in r.stdout, "AArch64 QEMU base64 & base32 parity (0 leaks)", f"out={r.stdout!r} err={r.stderr}")
        else:
            check(False, "AArch64 build base64 & base32", err_a64)

    if shutil.which("node"):
        exe_w, err_w = compile_sweat(compiler, td, "w23_b64_b32_wasm", src, extra=["--release", "--target", "wasm32"])
        if exe_w:
            r = run_wasm_wasi(exe_w)
            check(r.returncode == 0 and "RC=0 LIVE=0" in r.stdout, "Wasm32 Node WASI base64 & base32 parity (0 leaks)", f"out={r.stdout!r} err={r.stderr}")
        else:
            check(False, "Wasm32 build base64 & base32", err_w)


# =========================================================================
# 2. std.archive Security Hardening (ZIP LFH-vs-CD, Overlaps, Atomic Pass-1)
# =========================================================================

def _make_polyglot_zip(cd_name: bytes, lfh_name: bytes, payload: bytes, method: int = 0, use_dd: bool = False) -> bytes:
    crc = zlib.crc32(payload) & 0xFFFFFFFF
    if method == 8:
        co = zlib.compressobj(6, zlib.DEFLATED, -15)
        comp = co.compress(payload) + co.flush()
    else:
        comp = payload
    flags = 0x0800 | (0x0008 if use_dd else 0)
    lfh_crc = 0 if use_dd else crc
    lfh_comp = 0 if use_dd else len(comp)
    lfh_uncomp = 0 if use_dd else len(payload)
    lfh = struct.pack(
        "<IHHHHHIIIHH",
        0x04034B50, 20, flags, method, 0, 33,
        lfh_crc, lfh_comp, lfh_uncomp, len(lfh_name), 0
    ) + lfh_name + comp
    if use_dd:
        lfh += struct.pack("<IIII", 0x08074B50, crc, len(comp), len(payload))
    cd = struct.pack(
        "<IHHHHHHIIIHHHHHII",
        0x02014B50, (3 << 8) | 20, 20, flags, method, 0, 33,
        crc, len(comp), len(payload), len(cd_name), 0, 0, 0, 0, 0o100644 << 16, 0
    ) + cd_name
    eocd = struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, 1, 1, len(cd), len(lfh), 0)
    return lfh + cd + eocd


def _make_overlap_small_zip() -> bytes:
    """Two small entries (total 200 B, well under default 256 MiB cap) sharing offset 0."""
    pay = b"A" * 100
    crc = zlib.crc32(pay) & 0xFFFFFFFF
    lfh = struct.pack("<IHHHHHIIIHH", 0x04034B50, 20, 0x0800, 0, 0, 33, crc, len(pay), len(pay), 5, 0) + b"a.txt" + pay
    cd = bytearray()
    for nm in (b"a.txt", b"b.txt"):
        cd += struct.pack(
            "<IHHHHHHIIIHHHHHII",
            0x02014B50, (3 << 8) | 20, 20, 0x0800, 0, 0, 33,
            crc, len(pay), len(pay), len(nm), 0, 0, 0, 0, 0o100644 << 16, 0
        ) + nm
    eocd = struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, 2, 2, len(cd), len(lfh), 0)
    return lfh + bytes(cd) + eocd


def _make_partial_overlap_zip() -> bytes:
    """Entry 2 starts inside entry 1's payload."""
    pay2 = b"B" * 20
    crc2 = zlib.crc32(pay2) & 0xFFFFFFFF
    lfh2 = struct.pack("<IHHHHHIIIHH", 0x04034B50, 20, 0x0800, 0, 0, 33, crc2, len(pay2), len(pay2), 5, 0) + b"b.txt" + pay2
    pay1 = b"A" * 10 + lfh2
    crc1 = zlib.crc32(pay1) & 0xFFFFFFFF
    lfh1 = struct.pack("<IHHHHHIIIHH", 0x04034B50, 20, 0x0800, 0, 0, 33, crc1, len(pay1), len(pay1), 5, 0) + b"a.txt" + pay1
    off2 = 30 + 5 + 10
    cd = (
        struct.pack("<IHHHHHHIIIHHHHHII", 0x02014B50, (3 << 8) | 20, 20, 0x0800, 0, 0, 33,
                    crc1, len(pay1), len(pay1), 5, 0, 0, 0, 0, 0o100644 << 16, 0) + b"a.txt"
        + struct.pack("<IHHHHHHIIIHHHHHII", 0x02014B50, (3 << 8) | 20, 20, 0x0800, 0, 0, 33,
                      crc2, len(pay2), len(pay2), 5, 0, 0, 0, 0, 0o100644 << 16, off2) + b"b.txt"
    )
    eocd = struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, 2, 2, len(cd), len(lfh1), 0)
    return lfh1 + cd + eocd


def _make_cd_overlap_zip() -> bytes:
    """Entry payload claims to extend into the Central Directory."""
    pay = b"X" * 10
    crc = zlib.crc32(pay) & 0xFFFFFFFF
    lfh = struct.pack("<IHHHHHIIIHH", 0x04034B50, 20, 0x0800, 0, 0, 33, crc, 50, 50, 5, 0) + b"a.txt" + pay
    cd = struct.pack("<IHHHHHHIIIHHHHHII", 0x02014B50, (3 << 8) | 20, 20, 0x0800, 0, 0, 33,
                     crc, 50, 50, 5, 0, 0, 0, 0, 0o100644 << 16, 0) + b"a.txt"
    eocd = struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, 1, 1, len(cd), len(lfh), 0)
    return lfh + cd + eocd


def _make_bad_z64_lfh_zip() -> bytes:
    """LFH sets 0xFFFFFFFF sentinel without local ZIP64 extra field."""
    pay = b"hello"
    crc = zlib.crc32(pay) & 0xFFFFFFFF
    lfh = struct.pack("<IHHHHHIIIHH", 0x04034B50, 45, 0x0800, 0, 0, 33, crc, 0xFFFFFFFF, 0xFFFFFFFF, 5, 0) + b"a.txt" + pay
    cd = struct.pack("<IHHHHHHIIIHHHHHII", 0x02014B50, (3 << 8) | 45, 45, 0x0800, 0, 0, 33,
                     crc, len(pay), len(pay), 5, 0, 0, 0, 0, 0o100644 << 16, 0) + b"a.txt"
    eocd = struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, 1, 1, len(cd), len(lfh), 0)
    return lfh + cd + eocd


def _make_atomic_dup_zip() -> bytes:
    """good.txt followed by dup.txt and ./dup.txt: must fail BEFORE writing good.txt."""
    out = bytearray()
    cd = bytearray()
    for nm, pay in ((b"good.txt", b"GOOD"), (b"dup.txt", b"ONE"), (b"./dup.txt", b"TWO")):
        off = len(out)
        crc = zlib.crc32(pay) & 0xFFFFFFFF
        out += struct.pack("<IHHHHHIIIHH", 0x04034B50, 20, 0x0800, 0, 0, 33, crc, len(pay), len(pay), len(nm), 0) + nm + pay
        cd += struct.pack("<IHHHHHHIIIHHHHHII", 0x02014B50, (3 << 8) | 20, 20, 0x0800, 0, 0, 33,
                          crc, len(pay), len(pay), len(nm), 0, 0, 0, 0, 0o100644 << 16, off) + nm
    eocd = struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, 3, 3, len(cd), len(out), 0)
    return bytes(out) + bytes(cd) + eocd


def _make_drive_sym_zip() -> bytes:
    """Symlink targeting Windows drive path C:../evil."""
    t = b"C:../evil"
    crc = zlib.crc32(t) & 0xFFFFFFFF
    lfh = struct.pack("<IHHHHHIIIHH", 0x04034B50, 20, 0x0800, 0, 0, 33, crc, len(t), len(t), 4, 0) + b"lnk1" + t
    cd = struct.pack("<IHHHHHHIIIHHHHHII", 0x02014B50, (3 << 8) | 20, 20, 0x0800, 0, 0, 33,
                     crc, len(t), len(t), 4, 0, 0, 0, 0, 0o120777 << 16, 0) + b"lnk1"
    eocd = struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, 1, 1, len(cd), len(lfh), 0)
    return lfh + cd + eocd


def _make_tar_hdr(name: bytes, size: int, tf: bytes, link: bytes = b"") -> bytes:
    h = bytearray(512)
    h[0:len(name)] = name
    h[100:108] = b"0000644\x00"
    h[108:116] = b"0000000\x00"
    h[116:124] = b"0000000\x00"
    h[124:136] = f"{size:011o}\x00".encode("ascii")
    h[136:148] = b"00000000000\x00"
    h[148:156] = b"        "
    h[156:157] = tf
    h[157:157 + len(link)] = link
    h[257:263] = b"ustar\x00"
    h[263:265] = b"00"
    cs = sum(h)
    h[148:156] = f"{cs:06o}\x00 ".encode("ascii")
    return bytes(h)


def _pad512(b: bytes) -> bytes:
    rem = len(b) & 511
    return b if rem == 0 else b + b"\x00" * (512 - rem)


def test_archive_security(compiler, td):
    print("\n=== 2. std.archive Security Hardening (ZIP LFH-vs-CD, Overlaps, Atomic Pass-1, ArBuf ZipWriter) ===")
    cases = {
        "poly_stored": _make_polyglot_zip(b"readme.txt", b"../../pwn1", b"hello", 0, False),
        "poly_same_len": _make_polyglot_zip(b"readme.txt", b"evilme.txt", b"hello", 0, False),
        "poly_deflate": _make_polyglot_zip(b"readme.txt", b"other.txt", b"hello world " * 20, 8, False),
        "poly_dd": _make_polyglot_zip(b"readme.txt", b"evil.txt", b"hello world", 0, True),
        "overlap_small": _make_overlap_small_zip(),
        "overlap_partial": _make_partial_overlap_zip(),
        "overlap_cd": _make_cd_overlap_zip(),
        "bad_z64_lfh": _make_bad_z64_lfh_zip(),
        "atomic_dup": _make_atomic_dup_zip(),
        "drive_sym_zip": _make_drive_sym_zip(),
    }
    for k, raw in cases.items():
        with open(os.path.join(td, f"{k}.zip"), "wb") as f:
            f.write(raw)

    # Atomic duplicate TAR (good.txt then dup.txt then ./dup.txt) and drive-prefixed symlink TAR
    tar_atomic_dup = (
        _make_tar_hdr(b"good.txt", 4, b"0") + _pad512(b"GOOD")
        + _make_tar_hdr(b"dup.txt", 3, b"0") + _pad512(b"ONE")
        + _make_tar_hdr(b"./dup.txt", 3, b"0") + _pad512(b"TWO")
        + b"\x00" * 1024
    )
    tar_file_dir_conflict = (
        _make_tar_hdr(b"good.txt", 4, b"0") + _pad512(b"GOOD")
        + _make_tar_hdr(b"sub", 1, b"0") + _pad512(b"x")
        + _make_tar_hdr(b"sub/child.txt", 1, b"0") + _pad512(b"y")
        + b"\x00" * 1024
    )
    tar_drive_sym = _make_tar_hdr(b"lnk", 0, b"2", b"C:../etc/passwd") + b"\x00" * 1024
    for k, raw in (
        ("tar_atomic_dup", tar_atomic_dup),
        ("tar_file_dir_conflict", tar_file_dir_conflict),
        ("tar_drive_sym", tar_drive_sym),
    ):
        with open(os.path.join(td, f"{k}.tar"), "wb") as f:
            f.write(raw)

    out_zip_path = os.path.join(td, "sweat_written.zip")
    dest_atomic_zip = os.path.join(td, "dest_atomic_zip")
    dest_atomic_tar = os.path.join(td, "dest_atomic_tar")
    dest_conflict_tar = os.path.join(td, "dest_conflict_tar")

    src = f"""module main
use std.io (println)
use std.fs (read_to_string, atomic_write_bytes)
use std.rt (heap_live_count, to_u64, to_u8)
use std.archive (ExtractOptions, ZipReader, ZipWriter, zip_extract, tar_extract)

fn load_b(path: String) io -> Bytes {{
  match read_to_string(path) {{
    .ok(s) {{ s.as_bytes() }}
    .err(_) {{ Bytes.empty() }}
  }}
}}

fn run_tests() io -> Int {{
  let def_opts = ExtractOptions.defaults()
  let sym_opts = ExtractOptions(
    max_total_bytes: 0u64, max_entry_bytes: 0u64, max_entries: 0usize,
    max_ratio: 0u64, allow_symlinks: true, allow_devices: false
  )

  /* 1. ZIP LFH-vs-CD filename mismatch rejected in BOTH ZipReader.read_entry and zip_extract */
  let poly_paths: List[String] = [
    {sw_str(os.path.join(td, "poly_stored.zip"))},
    {sw_str(os.path.join(td, "poly_same_len.zip"))},
    {sw_str(os.path.join(td, "poly_deflate.zip"))},
    {sw_str(os.path.join(td, "poly_dd.zip"))}
  ]
  for p in poly_paths {{
    let raw = load_b(p)
    match ZipReader.new(raw) {{
      .ok(zr) {{
        match zr.read_entry(0usize) {{
          .ok(_) {{ return 1 }}
          .err(e) {{ if !e.contains("filename mismatch") {{ return 2 }} }}
        }}
      }}
      .err(_) {{ return 3 }}
    }}
    match zip_extract(raw, {sw_str(os.path.join(td, "dest_poly"))}, def_opts) {{
      .ok(_) {{ return 4 }}
      .err(e) {{ if !e.contains("filename mismatch") {{ return 5 }} }}
    }}
  }}

  /* 2. Small overlapping ZIP entries rejected even under default 256 MiB cap */
  let ov1 = load_b({sw_str(os.path.join(td, "overlap_small.zip"))})
  match zip_extract(ov1, {sw_str(os.path.join(td, "dest_ov1"))}, def_opts) {{
    .ok(_) {{ return 10 }}
    .err(e) {{ if !e.contains("overlapping") {{ return 11 }} }}
  }}
  let ov2 = load_b({sw_str(os.path.join(td, "overlap_partial.zip"))})
  match zip_extract(ov2, {sw_str(os.path.join(td, "dest_ov2"))}, def_opts) {{
    .ok(_) {{ return 12 }}
    .err(e) {{ if !e.contains("overlapping") {{ return 13 }} }}
  }}
  let ov3 = load_b({sw_str(os.path.join(td, "overlap_cd.zip"))})
  match zip_extract(ov3, {sw_str(os.path.join(td, "dest_ov3"))}, def_opts) {{
    .ok(_) {{ return 14 }}
    .err(_) {{}}
  }}

  /* 3. Missing local ZIP64 extra field rejected */
  let z64bad = load_b({sw_str(os.path.join(td, "bad_z64_lfh.zip"))})
  match ZipReader.new(z64bad) {{
    .ok(zr) {{
      match zr.read_entry(0usize) {{
        .ok(_) {{ return 15 }}
        .err(_) {{}}
      }}
    }}
    .err(_) {{}}
  }}

  /* 4. Atomic Pass-1 duplicate & conflict checks (zero files written!) */
  match zip_extract(load_b({sw_str(os.path.join(td, "atomic_dup.zip"))}), {sw_str(dest_atomic_zip)}, def_opts) {{
    .ok(_) {{ return 20 }}
    .err(_) {{}}
  }}
  match tar_extract(load_b({sw_str(os.path.join(td, "tar_atomic_dup.tar"))}), {sw_str(dest_atomic_tar)}, def_opts) {{
    .ok(_) {{ return 21 }}
    .err(_) {{}}
  }}
  match tar_extract(load_b({sw_str(os.path.join(td, "tar_file_dir_conflict.tar"))}), {sw_str(dest_conflict_tar)}, def_opts) {{
    .ok(_) {{ return 22 }}
    .err(_) {{}}
  }}

  /* 5. Drive-prefixed symlink target rejected even when allow_symlinks=true */
  match zip_extract(load_b({sw_str(os.path.join(td, "drive_sym_zip.zip"))}), {sw_str(os.path.join(td, "dest_dsym_z"))}, sym_opts) {{
    .ok(_) {{ return 23 }}
    .err(_) {{}}
  }}
  match tar_extract(load_b({sw_str(os.path.join(td, "tar_drive_sym.tar"))}), {sw_str(os.path.join(td, "dest_dsym_t"))}, sym_opts) {{
    .ok(_) {{ return 24 }}
    .err(_) {{}}
  }}

  /* 6. ArBuf-backed ZipWriter round-trip (stored + deflated + UTF-8) */
  var zw = ZipWriter.new()
  var big: Bytes = Bytes.empty()
  var i: USize = 0usize
  while i < 65536usize {{
    (inout big).push(to_u8((i * 17usize) & 255usize))
    i += 1usize
  }}
  (inout zw).add_dir("sub")
  (inout zw).add_file("sub/stored.bin", big, 0)
  (inout zw).add_file("sub/deflated.txt", ("hello sweat archive " + "0123456789").as_bytes(), 6)
  (inout zw).add_file("café.txt", "UTF-8 payload".as_bytes(), 6)
  let zbytes = (inout zw).finish()
  let _ = atomic_write_bytes({sw_str(out_zip_path)}, zbytes)
  match ZipReader.new(zbytes) {{
    .ok(zr) {{
      if zr.len() != 4usize {{ return 30 }}
      match zr.read_by_name("sub/stored.bin") {{
        .ok(d) {{ if d.len() != 65536usize {{ return 31 }} }}
        .err(_) {{ return 32 }}
      }}
      match zr.read_by_name("café.txt") {{
        .ok(d) {{ if String.from_bytes(d) != "UTF-8 payload" {{ return 33 }} }}
        .err(_) {{ return 34 }}
      }}
    }}
    .err(_) {{ return 35 }}
  }}
  0
}}

pub fn main() io -> Unit {{
  let rc = run_tests()
  let live = unsafe {{ heap_live_count() }}
  println("RC=" + String.from_int(rc) + " LIVE=" + String.from_u64(to_u64(live)))
}}
"""
    ok, out, err = compile_and_run(compiler, td, "w23_archive_sec", src, extra=["--release"])
    check(ok and "RC=0 LIVE=0" in out, "ZIP LFH-vs-CD mismatch, overlap bombs, drive symlinks, atomic Pass-1, ArBuf ZipWriter (0 leaks)", f"out={out!r} err={err}")

    # Verify atomic Pass-1 wrote ZERO files for duplicate/conflict archives
    for d in (dest_atomic_zip, dest_atomic_tar, dest_conflict_tar):
        check(not os.path.exists(d), f"atomic Pass-1 did not even create dest dir ({os.path.basename(d)})")

    # Cross-verify ZipWriter output with Python zipfile
    if os.path.exists(out_zip_path):
        with zipfile.ZipFile(out_zip_path, "r") as zf:
            bad = zf.testzip()
            c_utf8 = zf.read("café.txt").decode("utf-8")
            c_bin = zf.read("sub/stored.bin")
            check(bad is None and c_utf8 == "UTF-8 payload" and len(c_bin) == 65536,
                  "Python zipfile cross-verifies ArBuf ZipWriter output (CRC + UTF-8 + 64 KiB stored)")


# =========================================================================
# 3. std.http Client Security Hardening (CRLF, Host, Response Smuggling, O(N) Chunked)
# =========================================================================

def test_http_client_security(compiler, td):
    print("\n=== 3. std.http Client Security Hardening (Host/CRLF, Response Framing, Smuggling, O(N) Chunked) ===")
    spy_hits = []
    spy_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    spy_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    spy_sock.bind(("127.0.0.1", 0))
    spy_port = spy_sock.getsockname()[1]
    spy_sock.listen(8)
    spy_sock.settimeout(0.2)
    stop_ev = threading.Event()

    def spy_loop():
        while not stop_ev.is_set():
            try:
                c, _ = spy_sock.accept()
                spy_hits.append(c.recv(4096))
                c.close()
            except socket.timeout:
                pass
            except OSError:
                break

    # Mock HTTP server serving canned responses keyed by request path
    many_hdrs = "".join(f"X-H{i}: v\r\n" for i in range(135))
    big_chunked = (b"1\r\na\r\n" * 2000) + b"0\r\n\r\n"
    responses = {
        "/many_hdrs": f"HTTP/1.1 200 OK\r\n{many_hdrs}Transfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n".encode(),
        "/sp_before_colon": b"HTTP/1.1 200 OK\r\nContent-Length : 5\r\n\r\nhello",
        "/bad_status_plus": b"HTTP/1.1 +200 OK\r\nContent-Length: 2\r\n\r\nok",
        "/bad_status_ver": b"HTTP/X.Y 200 OK\r\nContent-Length: 2\r\n\r\nok",
        "/huge_cl": b"HTTP/1.1 200 OK\r\nContent-Length: 9999999999999999\r\n\r\nhi",
        "/dup_cl_conflict": b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 10\r\n\r\nhello",
        "/cl_and_te": b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
        "/chunk_smuggle": b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\nHTTP/1.1 200 OK\r\n\r\nSMUG",
        "/chunk_bad_trailer": b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\nBad Trailer No Colon\r\n\r\n",
        "/chunk_bare_lf": b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\nhello\r\n0\r\n\r\n",
        "/chunk_hex_ovf": b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nFFFFFFFFFFFF\r\nhello\r\n0\r\n\r\n",
        "/chunk_ok_trailer": b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\nX-Check: ok\r\n\r\n",
        "/chunk_2000": b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n" + big_chunked,
        "/ok": b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\npong",
    }
    mock_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    mock_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    mock_sock.bind(("127.0.0.1", 0))
    mock_port = mock_sock.getsockname()[1]
    mock_sock.listen(32)
    mock_sock.settimeout(0.2)

    def mock_loop():
        while not stop_ev.is_set():
            try:
                c, _ = mock_sock.accept()
                req = c.recv(4096)
                line0 = req.split(b"\r\n", 1)[0].decode("latin1")
                parts = line0.split(" ")
                path = parts[1] if len(parts) >= 2 else "/"
                payload = responses.get(path, b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
                c.sendall(payload)
                c.close()
            except socket.timeout:
                pass
            except OSError:
                break

    t_spy = threading.Thread(target=spy_loop, daemon=True)
    t_mock = threading.Thread(target=mock_loop, daemon=True)
    t_spy.start()
    t_mock.start()

    src = f"""module main
use std.io (println)
use std.rt (heap_live_count, to_u64)
use std.http (http_get_ipv4, http_request_ipv4)

fn run_tests() io -> Int {{
  /* 1. Host / Method / Path injection rejected BEFORE touching network */
  let bad_hosts: List[String] = [
    "", "evil.com\\r\\nX-Inj: 1", "evil.com\\nX: 1", "evil.com ",
    "evil.com:abc", "evil.com:99999", "evil.com:0", "evil.com:",
    "user@evil.com", "evil.com/path", "evil.com,other", "evil.com;x=1",
    "[::1]junk", "[::1]:0", "[::1]:70000", "[::1", "::1]"
  ]
  for h in bad_hosts {{
    match http_get_ipv4(127u8, 0u8, 0u8, 1u8, {spy_port}u32, h, "/ok") {{
      .ok(_) {{ return 1 }}
      .err(_) {{}}
    }}
  }}
  let bad_methods: List[String] = ["", "GET ", "GET\\r\\n", "G:ET", "GET/1"]
  for m in bad_methods {{
    match http_request_ipv4(127u8, 0u8, 0u8, 1u8, {spy_port}u32, m, "localhost", "/ok", "") {{
      .ok(_) {{ return 2 }}
      .err(_) {{}}
    }}
  }}
  let bad_paths: List[String] = ["", "no_slash", "/a b", "/a\\r\\nX: 1", "/a\\nX: 1"]
  for p in bad_paths {{
    match http_get_ipv4(127u8, 0u8, 0u8, 1u8, {spy_port}u32, "localhost", p) {{
      .ok(_) {{ return 3 }}
      .err(_) {{}}
    }}
  }}

  /* 2. Malicious response framing rejected */
  let bad_resp_paths: List[String] = [
    "/many_hdrs", "/sp_before_colon", "/bad_status_plus", "/bad_status_ver",
    "/huge_cl", "/dup_cl_conflict", "/cl_and_te", "/chunk_smuggle",
    "/chunk_bad_trailer", "/chunk_bare_lf", "/chunk_hex_ovf"
  ]
  var bi: USize = 0usize
  while bi < bad_resp_paths.len() {{
    match http_get_ipv4(127u8, 0u8, 0u8, 1u8, {mock_port}u32, "127.0.0.1:{mock_port}", bad_resp_paths[bi]) {{
      .ok(_) {{ return 20 + std.rt.to_int(bi) }}
      .err(_) {{}}
    }}
    bi += 1usize
  }}

  /* 3. Valid hosts (IPv4+port, bracketed IPv6+port) & valid chunked+trailer + 2000-chunk O(N) test */
  match http_get_ipv4(127u8, 0u8, 0u8, 1u8, {mock_port}u32, "[::1]:{mock_port}", "/ok") {{
    .ok(r) {{ if r.status != 200 || r.body != "pong" {{ return 40 }} }}
    .err(_) {{ return 41 }}
  }}
  match http_get_ipv4(127u8, 0u8, 0u8, 1u8, {mock_port}u32, "127.0.0.1:{mock_port}", "/chunk_ok_trailer") {{
    .ok(r) {{ if r.status != 200 || r.body != "hello" {{ return 42 }} }}
    .err(_) {{ return 43 }}
  }}
  match http_get_ipv4(127u8, 0u8, 0u8, 1u8, {mock_port}u32, "127.0.0.1:{mock_port}", "/chunk_2000") {{
    .ok(r) {{ if r.status != 200 || r.body.len() != 2000usize {{ return 44 }} }}
    .err(_) {{ return 45 }}
  }}
  0
}}

pub fn main() io -> Unit {{
  let rc = run_tests()
  let live = unsafe {{ heap_live_count() }}
  println("RC=" + String.from_int(rc) + " LIVE=" + String.from_u64(to_u64(live)))
}}
"""
    ok, out, err = compile_and_run(compiler, td, "w23_http_sec", src, extra=["--release"])
    stop_ev.set()
    t_spy.join(timeout=2)
    t_mock.join(timeout=2)
    spy_sock.close()
    mock_sock.close()
    check(ok and "RC=0 LIVE=0" in out and len(spy_hits) == 0,
          f"HTTP client rejects 27 request-injection & 11 response-smuggling attacks (0 spy hits, 2000-chunk O(N) ok, 0 leaks)",
          f"out={out!r} err={err} spy_hits={len(spy_hits)}")


# =========================================================================
# 4. std.xml, std.toml, std.regex & std.json Security Hardening
# =========================================================================

def test_xml_toml_regex_json_security(compiler, td):
    print("\n=== 4. std.xml, std.toml, std.regex & std.json Security Hardening ===")
    src = r'''module main
use std.io (println)
use std.rt (heap_live_count, to_u64)
use std.time (monotonic_ms)
use std.xml (parse_document, XmlWriter, escape_attr, escape_text)
use std.toml (parse as toml_parse, parse_with_limits as toml_parse_lim)
use std.regex (Regex)
use std.json (parse_rfc8259_strict, JsonLimits)

fn run_tests() io -> Int {
  /* 1. XML Writer breakout sanitization (comment, PI, xml_decl, escape_attr single-quote) */
  if escape_attr("a'b\"c<d>&") != "a&apos;b&quot;c&lt;d&gt;&amp;" { return 1 }
  if escape_text("a]]>b") != "a]]&gt;b" { return 2 }

  var w = XmlWriter.new()
  (inout w).xml_decl("1.0", "UTF-8")
  (inout w).start_element("root")
  (inout w).comment("safe -- breakout --><pwn/><!-- end-")
  (inout w).pi("proc", "data ?> <pwn/> <?proc more")
  (inout w).cdata("a]]>b]]>c")
  (inout w).end_element()
  let xdoc_s = (inout w).finish()
  match parse_document(xdoc_s) {
    .ok(doc) {
      /* No <pwn> element may have been injected */
      if doc.find_child(doc.root_id(), "pwn").is_some() { return 3 }
      if doc.text_content(doc.root_id()) != "a]]>b]]>c" { return 4 }
    }
    .err(_) { return 5 }
  }
  /* xml_decl escaping prevents raw unescaped quotes */
  var wd = XmlWriter.new()
  (inout wd).xml_decl("1.0", "UTF-8\"?><pwn/>")
  let decl_out = (inout wd).finish()
  if decl_out.contains("<pwn/>") { return 6 }

  /* 2. XML parser rejects DOCTYPE whitespace flood (>1 MiB), entity/PE case/ws bypasses, numeric overflows, ]]> after entity */
  var big_dt: Bytes = Bytes.empty()
  (inout big_dt).extend("<!DOCTYPE r ")
  var di: USize = 0usize
  while di < 1100000usize {
    (inout big_dt).push(32u8)
    di += 1usize
  }
  (inout big_dt).extend("><r/>")
  match parse_document(String.from_bytes(big_dt)) {
    .ok(_) { return 7 }
    .err(_) {}
  }
  let bad_xmls: List[String] = [
    "<!DOCTYPE r [<!ENTITY a \"b\">]><r/>",
    "<!DOCTYPE r [<!entity a \"b\">]><r/>",
    "<!DOCTYPE r [<!Entity\ta \"b\">]><r/>",
    "<!DOCTYPE r [ %pe; ]><r/>",
    "<r>&#x110000;</r>",
    "<r>&#99999999999999;</r>",
    "<r>&#xD800;</r>",
    "<r>&#0;</r>",
    "<r>hello &amp; world ]]></r>",
    "<r>]]\x3e</r>"
  ]
  for bx in bad_xmls {
    match parse_document(bx) {
      .ok(_) { return 8 }
      .err(_) {}
    }
  }

  /* 3. TOML cumulative nesting depth bypasses (header + dotted key + array + inline table) */
  var deep_hdr: Bytes = Bytes.empty()
  (inout deep_hdr).push(91u8)
  var k: Int = 0
  while k < 100 {
    if k > 0 { (inout deep_hdr).push(46u8) }
    (inout deep_hdr).push(97u8)
    k += 1
  }
  (inout deep_hdr).extend("]\n")
  k = 0
  while k < 50 {
    if k > 0 { (inout deep_hdr).push(46u8) }
    (inout deep_hdr).push(98u8)
    k += 1
  }
  (inout deep_hdr).extend(" = 1\n")
  match toml_parse(String.from_bytes(deep_hdr)) {
    .ok(_) { return 20 }
    .err(_) {}
  }
  /* Header depth 100 + 30 nested arrays = 130 > 128 */
  var deep_arr: Bytes = Bytes.empty()
  (inout deep_arr).push(91u8)
  k = 0
  while k < 100 {
    if k > 0 { (inout deep_arr).push(46u8) }
    (inout deep_arr).push(97u8)
    k += 1
  }
  (inout deep_arr).extend("]\nx = ")
  k = 0
  while k < 30 { (inout deep_arr).push(91u8); k += 1 }
  (inout deep_arr).push(49u8)
  k = 0
  while k < 30 { (inout deep_arr).push(93u8); k += 1 }
  match toml_parse(String.from_bytes(deep_arr)) {
    .ok(_) { return 21 }
    .err(_) {}
  }
  /* Inline table dotted key depth stacking */
  var deep_inl: Bytes = Bytes.empty()
  (inout deep_inl).extend("x = { ")
  k = 0
  while k < 80 {
    if k > 0 { (inout deep_inl).push(46u8) }
    (inout deep_inl).push(97u8)
    k += 1
  }
  (inout deep_inl).extend(" = { ")
  k = 0
  while k < 80 {
    if k > 0 { (inout deep_inl).push(46u8) }
    (inout deep_inl).push(98u8)
    k += 1
  }
  (inout deep_inl).extend(" = 1 } }\n")
  match toml_parse(String.from_bytes(deep_inl)) {
    .ok(_) { return 22 }
    .err(_) {}
  }
  /* Exact boundary with parse_with_limits(..., max_depth=2) */
  match toml_parse_lim("[a.b]\nc = 1\n", 2, 1024usize) {
    .ok(_) {}
    .err(_) { return 23 }
  }
  match toml_parse_lim("[a.b]\nc = [1]\n", 2, 1024usize) {
    .ok(_) { return 24 }
    .err(_) {}
  }
  /* Surrogates, int overflows, key redefinitions */
  let bad_tomls: List[String] = [
    "s = \"\\uD800\"",
    "s = \"\\U00110000\"",
    "n = 9223372036854775808",
    "n = -9223372036854775809",
    "n = 0x8000000000000000",
    "a = { b = 1 }\n[a.c]\nd = 2\n",
    "a.b = 1\n[a]\nc = 2\n"
  ]
  for bt in bad_tomls {
    match toml_parse(bt) {
      .ok(_) { return 25 }
      .err(_) {}
    }
  }

  /* 4. Regex ReDoS immunity & compiler bounds */
  var evil_s: Bytes = Bytes.empty()
  var ri: USize = 0usize
  while ri < 2000usize { (inout evil_s).push(97u8); ri += 1usize }
  (inout evil_s).push(33u8)
  let evil_txt = String.from_bytes(evil_s)
  let t0 = monotonic_ms()
  let re1 = Regex.compile("^(a+)+$")
  let re2 = Regex.compile("^(a|aa)+$")
  let re3 = Regex.compile("^([a-zA-Z]+)*$")
  if !re1.is_valid() || !re2.is_valid() || !re3.is_valid() { return 30 }
  if re1.is_match(evil_txt) || re2.is_match(evil_txt) || re3.is_match(evil_txt) { return 31 }
  let elapsed = monotonic_ms() - t0
  if elapsed > 2000u64 { return 32 }
  /* Exceeding quantifier / group / depth caps rejected cleanly */
  if Regex.compile("a{300}").is_valid() { return 33 }
  var deep_rx: Bytes = Bytes.empty()
  var gi: Int = 0
  while gi < 70 { (inout deep_rx).push(40u8); gi += 1 }
  (inout deep_rx).push(97u8)
  gi = 0
  while gi < 70 { (inout deep_rx).push(41u8); gi += 1 }
  if Regex.compile(String.from_bytes(deep_rx)).is_valid() { return 34 }

  /* 5. JSON strict security checks (duplicate escaped keys in arrays, depth 129, lone surrogates) */
  let lim = JsonLimits(max_bytes: 65536usize, max_nodes: 4096usize)
  let bad_jsons: List[String] = [
    "{\"a\":1,\"\\u0061\":2}",
    "[{\"a\":1},{\"a\":1,\"\\u0061\":2}]",
    "\"\\uD800\"",
    "\"\\uDC00\"",
    "{\"a\":1} trailing"
  ]
  for bj in bad_jsons {
    match parse_rfc8259_strict(bj, lim) {
      .ok(_) { return 40 }
      .err(_) {}
    }
  }
  var deep_j: Bytes = Bytes.empty()
  var ji: Int = 0
  while ji < 129 { (inout deep_j).push(91u8); ji += 1 }
  ji = 0
  while ji < 129 { (inout deep_j).push(93u8); ji += 1 }
  match parse_rfc8259_strict(String.from_bytes(deep_j), lim) {
    .ok(_) { return 41 }
    .err(e) { if e.code != 5 { return 42 } }
  }
  0
}

pub fn main() io -> Unit {
  let rc = run_tests()
  let live = unsafe { heap_live_count() }
  println("RC=" + String.from_int(rc) + " LIVE=" + String.from_u64(to_u64(live)))
}
'''
    ok, out, err = compile_and_run(compiler, td, "w23_xml_toml_rx_json", src, extra=["--release"])
    check(ok and "RC=0 LIVE=0" in out,
          "XML writer/DOCTYPE/entity, TOML cumulative depth/surrogate/i64, Regex ReDoS/caps, JSON strict checks (0 leaks)",
          f"out={out!r} err={err}")


# =========================================================================
# 5. A/B Throughput Benchmarks (--bench)
# =========================================================================

BENCH_SRC = r'''module main
use std.io (println)
use std.rt (to_u8, to_u64, to_usize, str_len, heap_live_count)
use std.time (monotonic_ns)
use std.base64 (encode as b64_enc, decode as b64_dec)
use std.base32 (encode as b32_enc, decode as b32_dec)
use std.xml (XmlReader, XmlEvent, XmlWriter, parse_document)
use std.toml (parse as toml_parse, to_toml_string)
use std.archive (ZipWriter, ZipReader, TarWriter, TarReader)

fn make_raw(n: USize) -> Bytes {
  var b: Bytes = Bytes.empty()
  var i: USize = 0usize
  while i < n {
    (inout b).push(to_u8((i * 131usize + 17usize) & 255usize))
    i += 1usize
  }
  b
}

fn make_xml_doc() -> String {
  var w = XmlWriter.new()
  (inout w).xml_decl("1.0", "UTF-8")
  (inout w).start_element("catalog")
  (inout w).attr("xmlns", "http://example.com/ns")
  (inout w).attr("xmlns:m", "http://example.com/meta")
  var i = 0
  while i < 5500 {
    (inout w).start_element("item")
    (inout w).attr("id", String.from_int(i))
    (inout w).attr("m:cat", "books")
    (inout w).start_element("title")
    (inout w).text("The Quick Brown Fox & Lazy Dog #" + String.from_int(i))
    (inout w).end_element()
    (inout w).start_element("desc")
    (inout w).text("A reasonably long description with <tags> & entities for throughput testing.")
    (inout w).end_element()
    (inout w).end_element()
    i += 1
  }
  (inout w).end_element()
  (inout w).finish()
}

fn make_toml_doc() -> String {
  var b: Bytes = Bytes.empty()
  var i = 0
  while i < 400 {
    (inout b).extend("[[services]]\nname = \"svc-")
    (inout b).extend(String.from_int(i))
    (inout b).extend("\"\nhost = \"10.0.")
    (inout b).extend(String.from_int(i / 256))
    (inout b).extend(".")
    (inout b).extend(String.from_int(i % 256))
    (inout b).extend("\"\nport = ")
    (inout b).extend(String.from_int(8000 + i))
    (inout b).extend("\nenabled = true\nweight = 1.25\ncreated = 2024-06-15T12:30:45Z\ntags = [\"prod\", \"web\", \"tier-1\", \"v2\"]\nmeta = { owner = \"team-a\", retries = 3, timeout = 2.5 }\n\n")
    i += 1
  }
  String.from_bytes(b)
}

fn run_benches() io -> Unit {
  /* 1. Base64 encode & decode: 1 MiB x 32 (with warmup) */
  let raw1m = make_raw(1048576usize)
  let b64_s = b64_enc(raw1m)
  let _ = b64_dec(b64_s)
  var sink: USize = 0usize
  let t0 = monotonic_ns()
  var it = 0
  while it < 32 {
    let s = b64_enc(raw1m)
    sink += str_len(s)
    it += 1
  }
  let t1 = monotonic_ns()
  it = 0
  while it < 32 {
    match b64_dec(b64_s) {
      .ok(d) { sink += d.len() }
      .err(_) {}
    }
    it += 1
  }
  let t2 = monotonic_ns()
  println("B64_ENC bytes=" + String.from_u64(1048576u64 * 32u64) + " ns=" + String.from_u64(t1 - t0))
  println("B64_DEC bytes=" + String.from_u64(to_u64(str_len(b64_s)) * 32u64) + " ns=" + String.from_u64(t2 - t1))

  /* 2. Base32 encode & decode: 1 MiB x 32 (with warmup) */
  let b32_s = b32_enc(raw1m)
  let _ = b32_dec(b32_s)
  let t3 = monotonic_ns()
  it = 0
  while it < 32 {
    let s = b32_enc(raw1m)
    sink += str_len(s)
    it += 1
  }
  let t4 = monotonic_ns()
  it = 0
  while it < 32 {
    match b32_dec(b32_s) {
      .ok(d) { sink += d.len() }
      .err(_) {}
    }
    it += 1
  }
  let t5 = monotonic_ns()
  println("B32_ENC bytes=" + String.from_u64(1048576u64 * 32u64) + " ns=" + String.from_u64(t4 - t3))
  println("B32_DEC bytes=" + String.from_u64(to_u64(str_len(b32_s)) * 32u64) + " ns=" + String.from_u64(t5 - t4))

  /* 3. XML ~1 MiB stream & DOM parse x 8 */
  let xdoc = make_xml_doc()
  let xlen = to_u64(str_len(xdoc))
  let t6 = monotonic_ns()
  it = 0
  while it < 8 {
    var r = XmlReader.new(xdoc)
    loop {
      match (inout r).next() {
        .ok(ev) {
          sink += 1usize
          match ev { .Eof { break } _ {} }
        }
        .err(_) { break }
      }
    }
    it += 1
  }
  let t7 = monotonic_ns()
  it = 0
  while it < 8 {
    match parse_document(xdoc) {
      .ok(d) { sink += d.node_count() }
      .err(_) {}
    }
    it += 1
  }
  let t8 = monotonic_ns()
  println("XML_STREAM bytes=" + String.from_u64(xlen * 8u64) + " ns=" + String.from_u64(t7 - t6))
  println("XML_DOM bytes=" + String.from_u64(xlen * 8u64) + " ns=" + String.from_u64(t8 - t7))

  /* 4. TOML parse x 40 & serialize x 20 */
  let tdoc = make_toml_doc()
  let tlen = to_u64(str_len(tdoc))
  let t9 = monotonic_ns()
  it = 0
  while it < 40 {
    match toml_parse(tdoc) {
      .ok(v) { sink += v.len() }
      .err(_) {}
    }
    it += 1
  }
  let t10 = monotonic_ns()
  var ser_len: U64 = 0u64
  match toml_parse(tdoc) {
    .ok(v) {
      it = 0
      while it < 20 {
        let s = to_toml_string(v)
        ser_len = to_u64(str_len(s))
        sink += str_len(s)
        it += 1
      }
    }
    .err(_) {}
  }
  let t11 = monotonic_ns()
  println("TOML_PARSE bytes=" + String.from_u64(tlen * 40u64) + " ns=" + String.from_u64(t10 - t9))
  println("TOML_SER bytes=" + String.from_u64(ser_len * 20u64) + " ns=" + String.from_u64(t11 - t10))

  /* 5. ZIP & TAR stored write + read: 4 MiB (4 x 1 MiB) x 8 = 32 MiB (with warmup) */
  var zw_w = ZipWriter.new()
  (inout zw_w).add_file("w.bin", raw1m, 0)
  let _ = (inout zw_w).finish()
  var tw_w = TarWriter.new()
  (inout tw_w).add_file("w.bin", raw1m, 420u32)
  let _ = (inout tw_w).finish()
  let t12 = monotonic_ns()
  var zsample = Bytes.empty()
  it = 0
  while it < 8 {
    var zw = ZipWriter.new()
    (inout zw).add_file("f0.bin", raw1m, 0)
    (inout zw).add_file("f1.bin", raw1m, 0)
    (inout zw).add_file("f2.bin", raw1m, 0)
    (inout zw).add_file("f3.bin", raw1m, 0)
    let zb = (inout zw).finish()
    sink += zb.len()
    if it == 0 { zsample = zb }
    it += 1
  }
  let t13 = monotonic_ns()
  it = 0
  while it < 8 {
    match ZipReader.new(zsample) {
      .ok(zr) {
        var ei: USize = 0usize
        while ei < zr.len() {
          match zr.read_entry(ei) {
            .ok(d) { sink += d.len() }
            .err(_) {}
          }
          ei += 1usize
        }
      }
      .err(_) {}
    }
    it += 1
  }
  let t14 = monotonic_ns()
  var tsample = Bytes.empty()
  it = 0
  while it < 8 {
    var tw = TarWriter.new()
    (inout tw).add_file("f0.bin", raw1m, 420u32)
    (inout tw).add_file("f1.bin", raw1m, 420u32)
    (inout tw).add_file("f2.bin", raw1m, 420u32)
    (inout tw).add_file("f3.bin", raw1m, 420u32)
    let tb = (inout tw).finish()
    sink += tb.len()
    if it == 0 { tsample = tb }
    it += 1
  }
  let t15 = monotonic_ns()
  println("ZIP_WRITE bytes=" + String.from_u64(1048576u64 * 32u64) + " ns=" + String.from_u64(t13 - t12))
  println("ZIP_READ bytes=" + String.from_u64(1048576u64 * 32u64) + " ns=" + String.from_u64(t14 - t13))
  println("TAR_WRITE bytes=" + String.from_u64(1048576u64 * 32u64) + " ns=" + String.from_u64(t15 - t14))
  println("SINK=" + String.from_u64(to_u64(sink)))
}

pub fn main() io -> Unit {
  run_benches()
  let live = unsafe { heap_live_count() }
  println("LIVE=" + String.from_u64(to_u64(live)))
}
'''


def parse_bench_out(stdout: str):
    res = {}
    for ln in stdout.splitlines():
        parts = ln.split()
        if len(parts) == 3 and parts[1].startswith("bytes=") and parts[2].startswith("ns="):
            b = int(parts[1].split("=")[1])
            ns = max(1, int(parts[2].split("=")[1]))
            res[parts[0]] = (b / (1024.0 * 1024.0)) / (ns / 1e9)
    return res


def run_ab_benchmarks(compiler, baseline, td):
    print("\n=== 5. Wave 23 A/B Throughput Benchmarks (--release) ===")
    ok_new, out_new, err_new = compile_and_run(compiler, td, "w23_bench_new", BENCH_SRC, extra=["--release"], timeout=120)
    check(ok_new and "LIVE=0" in out_new, "Wave 23 benchmark runs cleanly (0 leaks)", err_new)
    if not ok_new:
        return
    m_new = parse_bench_out(out_new)

    m_base = None
    if baseline and os.path.isfile(baseline) and os.access(baseline, os.X_OK):
        ok_b, out_b, err_b = compile_and_run(baseline, td, "w23_bench_base", BENCH_SRC, extra=["--release"], timeout=120)
        if ok_b:
            m_base = parse_bench_out(out_b)
        else:
            print(f"  [WARN] baseline compiler failed: {err_b}")

    order = [
        ("B64_ENC", "std.base64 encode"),
        ("B64_DEC", "std.base64 decode"),
        ("B32_ENC", "std.base32 encode"),
        ("B32_DEC", "std.base32 decode"),
        ("XML_STREAM", "std.xml stream"),
        ("XML_DOM", "std.xml DOM"),
        ("TOML_PARSE", "std.toml parse"),
        ("TOML_SER", "std.toml serialize"),
        ("ZIP_WRITE", "std.archive ZipWriter"),
        ("ZIP_READ", "std.archive ZipReader"),
        ("TAR_WRITE", "std.archive TarWriter"),
    ]
    if m_base:
        print(f"  {'Benchmark':<24} {'Baseline (MB/s)':>16} {'Wave 23 (MB/s)':>16} {'Speedup':>10}")
        print(f"  {'-'*24} {'-'*16} {'-'*16} {'-'*10}")
        for k, label in order:
            v_b = m_base.get(k, 0.0)
            v_n = m_new.get(k, 0.0)
            sp = (v_n / v_b) if v_b > 0 else 0.0
            print(f"  {label:<24} {v_b:>16.1f} {v_n:>16.1f} {sp:>9.2f}x")
    else:
        print(f"  {'Benchmark':<24} {'Wave 23 (MB/s)':>16}")
        for k, label in order:
            print(f"  {label:<24} {m_new.get(k, 0.0):>16.1f}")


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--compiler", default=os.path.join(ROOT, "build", "sweat-stage2"))
    ap.add_argument("--baseline", default="/tmp/sweat-pre-c5")
    ap.add_argument("--bench", action="store_true")
    args = ap.parse_args()

    print(f"Wave 23 suite using compiler={args.compiler}")
    with tempfile.TemporaryDirectory(prefix="sweat_w23_") as td:
        test_base64_base32(args.compiler, td)
        test_archive_security(args.compiler, td)
        test_http_client_security(args.compiler, td)
        test_xml_toml_regex_json_security(args.compiler, td)
        if args.bench:
            run_ab_benchmarks(args.compiler, args.baseline, td)

    print(f"\n========================================")
    print(f"test_wave23_parsers_archive_sec_perf: {PASSED} passed, {FAILED} failed")
    print(f"========================================")
    sys.exit(1 if FAILED else 0)


if __name__ == "__main__":
    main()
