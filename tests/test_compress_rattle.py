#!/usr/bin/env python3
"""Rattle-inspired verification suite for:
1. High-speed pure-Sweat std.compress hot paths (SWAR chunked Adler-32,
   8-byte wide LZ77 back-reference copies in fl_inflate_core & Inflater,
   and 8-byte wide match-length comparison in fl_find_match/fl_deflate_into).
2. Cross-target portability (x86-64, AArch64 via QEMU, Wasm32 + Node WASI).
3. Agent skill anti-cheating guardrails, Oracle->Optimize->Plant-Bug workflow,
   and Error-Substring -> One-Line Fix quick-reference table in tools/agent-dict.
4. Stripped examples/hello binary size invariants (840 B x86-64 / 792 B AArch64).
"""

import argparse
import gzip
import os
import random
import shutil
import struct
import subprocess
import sys
import tempfile
import zlib
from pathlib import Path

from elf_checks import assert_zero_libc_pie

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


def run_cmd(cmd, **kwargs):
    return subprocess.run(cmd, capture_output=True, text=True, **kwargs)


def run_wasm_wasi(wasm_path):
    node = shutil.which("node")
    if not node:
        return None
    script = f"""
const fs = require('fs');
const {{ WASI }} = require('wasi');
const buf = fs.readFileSync({str(wasm_path)!r});
if (!WebAssembly.validate(buf)) {{
  console.error('WebAssembly.validate failed');
  process.exit(2);
}}
const wasi = new WASI({{ version: 'preview1' }});
const mod = new WebAssembly.Module(buf);
const inst = new WebAssembly.Instance(mod, wasi.getImportObject());
const rc = wasi.start(inst);
if (rc) process.exit(rc);
"""
    return run_cmd([node, "-e", script], timeout=60)


def raw_deflate_py(data, level=6):
    co = zlib.compressobj(level, zlib.DEFLATED, -15)
    return co.compress(data) + co.flush()


def raw_inflate_py(data):
    return zlib.decompress(data, -15)


# =========================================================================
# 1. Adler-32 boundary, overflow (0xFF * 5552 * 3), and incremental updates
# =========================================================================

def test_adler32(compiler, td):
    print("\n=== 1. Adler-32 Chunked Unrolled & Incremental Oracle Tests ===")
    rng = random.Random(0x5EED1234)
    cases = [
        ("empty", b""),
        ("len_1_zero", b"\x00"),
        ("len_1_one", b"\x01"),
        ("len_1_ff", b"\xff"),
        ("len_15", rng.randbytes(15)),
        ("len_16", rng.randbytes(16)),
        ("len_17", rng.randbytes(17)),
        ("len_31", rng.randbytes(31)),
        ("len_32", rng.randbytes(32)),
        ("len_5551", rng.randbytes(5551)),
        ("len_5552", rng.randbytes(5552)),
        ("len_5553", rng.randbytes(5553)),
        ("len_11104", rng.randbytes(11104)),
        ("len_65536_rand", rng.randbytes(65536)),
        ("ff_15", b"\xff" * 15),
        ("ff_16", b"\xff" * 16),
        ("ff_5551", b"\xff" * 5551),
        ("ff_5552", b"\xff" * 5552),
        ("ff_5553", b"\xff" * 5553),
        ("ff_11104", b"\xff" * 11104),
        ("ff_5552x3", b"\xff" * (5552 * 3)),
        ("ff_65536", b"\xff" * 65536),
    ]

    in_dir = Path(td) / "adler_cases"
    in_dir.mkdir(parents=True, exist_ok=True)
    manifest_lines = []
    expected = {}
    for name, payload in cases:
        p = in_dir / f"{name}.bin"
        p.write_bytes(payload)
        manifest_lines.append(f"{name}|{p}")
        expected[name] = zlib.adler32(payload) & 0xFFFFFFFF

    manifest_path = Path(td) / "adler_manifest.txt"
    manifest_path.write_text("\n".join(manifest_lines))

    sweat_src = r"""@forbid(unsafe)
module main

use std.compress (adler32, adler32_update)
use std.env (args)
use std.fs (read_bounded)
use std.io (println)
use std.rt (to_u64)

fn slice_bytes(ref data: Bytes, start: USize, end: USize) -> Bytes {
  var out: Bytes = Bytes.empty()
  var i = start
  while i < end {
    (inout out).push(data[i])
    i += 1usize
  }
  out
}

fn adler32_chunked(ref data: Bytes) -> U32 {
  let n = data.len()
  var acc = 1u32
  var pos: USize = 0usize
  let steps: [USize; 7] = [1usize, 15usize, 16usize, 17usize, 5551usize, 5552usize, 5553usize]
  var si: USize = 0usize
  while pos < n {
    var step = steps[si % 7usize]
    if step > n - pos {
      step = n - pos
    }
    let part = slice_bytes(data, pos, pos + step)
    acc = adler32_update(acc, part)
    pos += step
    si += 1usize
  }
  let empty: Bytes = Bytes.empty()
  adler32_update(acc, empty)
}

fn main() io -> Unit {
  let argv = args()
  if argv.len() < 2usize {
    println("ERR missing manifest")
    return
  }
  let raw = read_bounded(argv[1usize], 1048576usize) else ""
  let lines = raw.split("\n")
  for line in lines {
    if line.is_empty() { continue }
    let parts = line.split("|")
    let name = parts[0usize]
    let path = parts[1usize]
    let content = read_bounded(path, 1048576usize) else ""
    let data = content.as_bytes()
    let a_full = adler32(data)
    let a_inc = adler32_chunked(data)
    println("{name} {to_u64(a_full)} {to_u64(a_inc)}")
  }
}
"""
    src_path = Path(td) / "adler_probe.swt"
    bin_path = Path(td) / "adler_probe"
    src_path.write_text(sweat_src)
    b = run_cmd([compiler, "build", str(src_path), "--release", "--forbid-unsafe", "-o", str(bin_path), "--human"])
    check(b.returncode == 0, "Build @forbid(unsafe) Adler-32 probe", b.stdout + b.stderr)
    if b.returncode != 0:
        return

    ok_pie, pie_err = assert_zero_libc_pie(str(bin_path))
    check(ok_pie, "Adler-32 probe is zero-libc static PIE", pie_err)

    r = run_cmd([str(bin_path), str(manifest_path)], timeout=30)
    check(r.returncode == 0, "Run Adler-32 probe", r.stdout + r.stderr)
    if r.returncode != 0:
        return

    got = {}
    for line in r.stdout.strip().splitlines():
        name, full_s, inc_s = line.split()
        got[name] = (int(full_s), int(inc_s))

    for name, want in expected.items():
        pair = got.get(name)
        ok = pair == (want, want)
        check(
            ok,
            f"adler32 & adler32_update exact match: {name}",
            f"want={want:#010x} got={pair}" if not ok else "",
        )


# =========================================================================
# 2. DEFLATE / zlib / gzip Round-Trip & Python Interop + Malformed Inputs
# =========================================================================

def test_deflate_zlib_gzip_interop(compiler, td):
    print("\n=== 2. DEFLATE / zlib / gzip Interop, Distance Patterns & Malformed Inputs ===")
    rng = random.Random(0xCAFEBABE)
    block_1k = rng.randbytes(1024)
    block_13 = rng.randbytes(13)

    corpora = {
        "empty": b"",
        "rle_d1_64k": b"A" * 65536,
        "rle_d1_short": b"Z" * 24,
        "period_d2": b"ab" * 10000,
        "period_d3": b"abc" * 10000,
        "period_d4": b"abcd" * 8000,
        "period_d5": b"12345" * 7000,
        "period_d6": b"123456" * 6000,
        "period_d7": b"1234567" * 5000,
        "short_d2": b"ab" * 10,
        "short_d3": b"abc" * 8,
        "short_d4": b"abcd" * 5,
        "short_d5": b"12345" * 4,
        "short_d6": b"123456" * 4,
        "short_d7": b"1234567" * 3,
        "long_d_1024": block_1k * 64,
        "long_d_13": block_13 * 4000,
        "random_64k": rng.randbytes(65536),
    }

    work_dir = Path(td) / "interop"
    work_dir.mkdir(parents=True, exist_ok=True)
    manifest_rows = []
    for name, data in corpora.items():
        raw_p = work_dir / f"{name}.raw"
        py_z1_p = work_dir / f"{name}.py.z1"
        py_z6_p = work_dir / f"{name}.py.z6"
        py_z9_p = work_dir / f"{name}.py.z9"
        py_gz_p = work_dir / f"{name}.py.gz"
        py_df_p = work_dir / f"{name}.py.df"
        sw_z1_p = work_dir / f"{name}.sw.z1"
        sw_z6_p = work_dir / f"{name}.sw.z6"
        sw_z9_p = work_dir / f"{name}.sw.z9"
        sw_gz_p = work_dir / f"{name}.sw.gz"
        sw_df_p = work_dir / f"{name}.sw.df"

        raw_p.write_bytes(data)
        py_z1_p.write_bytes(zlib.compress(data, 1))
        py_z6_p.write_bytes(zlib.compress(data, 6))
        py_z9_p.write_bytes(zlib.compress(data, 9))
        py_gz_p.write_bytes(gzip.compress(data, compresslevel=6))
        py_df_p.write_bytes(raw_deflate_py(data, 6))
        manifest_rows.append(
            "|".join(
                str(x)
                for x in (
                    name,
                    raw_p,
                    py_z1_p,
                    py_z6_p,
                    py_z9_p,
                    py_gz_p,
                    py_df_p,
                    sw_z1_p,
                    sw_z6_p,
                    sw_z9_p,
                    sw_gz_p,
                    sw_df_p,
                )
            )
        )

    manifest_path = work_dir / "manifest.txt"
    manifest_path.write_text("\n".join(manifest_rows))

    # Malformed / truncated fixtures
    good_z = zlib.compress(b"abc" * 4000, 6)
    good_g = gzip.compress(b"1234567" * 2000, 6)
    good_r = raw_deflate_py(b"A" * 8000, 6)
    bad_z_hdr = bytearray(good_z)
    bad_z_hdr[1] ^= 0x01
    bad_z_adler = bytearray(good_z)
    bad_z_adler[-1] ^= 0xFF
    bad_g_magic = bytearray(good_g)
    bad_g_magic[0] = 0x00
    bad_g_crc = bytearray(good_g)
    bad_g_crc[-6] ^= 0x55
    bad_g_isize = bytearray(good_g)
    bad_g_isize[-1] ^= 0x01

    malformed = [
        ("zlib_empty", "zlib", b""),
        ("zlib_1b", "zlib", b"\x78"),
        ("zlib_trunc_hdr", "zlib", good_z[:4]),
        ("zlib_trunc_mid", "zlib", good_z[: len(good_z) // 2]),
        ("zlib_trunc_trailer", "zlib", good_z[:-2]),
        ("zlib_bad_hdr_cksum", "zlib", bytes(bad_z_hdr)),
        ("zlib_bad_adler", "zlib", bytes(bad_z_adler)),
        ("gzip_empty", "gzip", b""),
        ("gzip_trunc_hdr", "gzip", good_g[:8]),
        ("gzip_trunc_mid", "gzip", good_g[: len(good_g) // 2]),
        ("gzip_bad_magic", "gzip", bytes(bad_g_magic)),
        ("gzip_bad_crc", "gzip", bytes(bad_g_crc)),
        ("gzip_bad_isize", "gzip", bytes(bad_g_isize)),
        ("raw_empty", "raw", b""),
        ("raw_btype3", "raw", b"\x07\x00\x00"),
        ("raw_trunc", "raw", good_r[: max(1, len(good_r) // 2)]),
        ("raw_bad_stored_len", "raw", b"\x01\x05\x00\x00\x00hello"),
    ]
    bad_rows = []
    for mname, kind, payload in malformed:
        mp = work_dir / f"mal_{mname}.bin"
        mp.write_bytes(payload)
        bad_rows.append(f"{mname}|{kind}|{mp}")
    bad_manifest = work_dir / "malformed.txt"
    bad_manifest.write_text("\n".join(bad_rows))

    sweat_src = r"""@forbid(unsafe)
module main

use std.compress (
  Inflater,
  deflate_raw,
  gzip_compress,
  gzip_decompress,
  inflate_raw,
  zlib_compress,
  zlib_decompress
)
use std.env (args)
use std.fs (atomic_write_bytes, read_bounded)
use std.io (println)

fn bytes_eq(ref a: Bytes, ref b: Bytes) -> Bool {
  if a.len() != b.len() { return false }
  var i: USize = 0usize
  while i < a.len() {
    if a[i] != b[i] { return false }
    i += 1usize
  }
  true
}

fn slice_bytes(ref data: Bytes, start: USize, end: USize) -> Bytes {
  var out: Bytes = Bytes.empty()
  var i = start
  while i < end {
    (inout out).push(data[i])
    i += 1usize
  }
  out
}

fn append_bytes(inout dst: Bytes, ref src: Bytes) -> Unit {
  var i: USize = 0usize
  while i < src.len() {
    (inout dst).push(src[i])
    i += 1usize
  }
}

fn stream_inflate_zlib(ref data: Bytes, chunk_sz: USize) fails String -> Bytes {
  var inf = Inflater.new_zlib(0usize)
  var out: Bytes = Bytes.empty()
  var pos: USize = 0usize
  while pos < data.len() {
    var end = pos + chunk_sz
    if end > data.len() { end = data.len() }
    let chunk = slice_bytes(data, pos, end)
    let got = (inout inf).write(chunk)?
    append_bytes(inout out, got)
    pos = end
  }
  let tail = (inout inf).finish()?
  append_bytes(inout out, tail)
  out
}

fn check_corpus(line: String) io -> Bool {
  let p = line.split("|")
  let name = p[0usize]
  let raw_s = read_bounded(p[1usize], 2097152usize) else {
    println("FAIL {name} read_raw")
    return false
  }
  let raw = raw_s.as_bytes()

  // Sweat compress -> Sweat decompress + write out for Python verification
  let sw_z1 = zlib_compress(raw, 1)
  let sw_z6 = zlib_compress(raw, 6)
  let sw_z9 = zlib_compress(raw, 9)
  let sw_gz = gzip_compress(raw, 6)
  let sw_df = deflate_raw(raw, 6)

  atomic_write_bytes(p[7usize], sw_z1) else { println("FAIL {name} write_z1"); return false }
  atomic_write_bytes(p[8usize], sw_z6) else { println("FAIL {name} write_z6"); return false }
  atomic_write_bytes(p[9usize], sw_z9) else { println("FAIL {name} write_z9"); return false }
  atomic_write_bytes(p[10usize], sw_gz) else { println("FAIL {name} write_gz"); return false }
  atomic_write_bytes(p[11usize], sw_df) else { println("FAIL {name} write_df"); return false }

  let d_z1 = zlib_decompress(sw_z1, 0usize) else { println("FAIL {name} rt_z1"); return false }
  let d_z6 = zlib_decompress(sw_z6, 0usize) else { println("FAIL {name} rt_z6"); return false }
  let d_z9 = zlib_decompress(sw_z9, 0usize) else { println("FAIL {name} rt_z9"); return false }
  let d_gz = gzip_decompress(sw_gz, 0usize) else { println("FAIL {name} rt_gz"); return false }
  let d_df = inflate_raw(sw_df, 0usize) else { println("FAIL {name} rt_df"); return false }
  let d_st = stream_inflate_zlib(sw_z6, 7usize) else { println("FAIL {name} rt_stream"); return false }

  if !bytes_eq(d_z1, raw) { println("FAIL {name} eq_z1"); return false }
  if !bytes_eq(d_z6, raw) { println("FAIL {name} eq_z6"); return false }
  if !bytes_eq(d_z9, raw) { println("FAIL {name} eq_z9"); return false }
  if !bytes_eq(d_gz, raw) { println("FAIL {name} eq_gz"); return false }
  if !bytes_eq(d_df, raw) { println("FAIL {name} eq_df"); return false }
  if !bytes_eq(d_st, raw) { println("FAIL {name} eq_stream"); return false }

  // Python compressed -> Sweat decompress (one-shot + streaming)
  let py_z1 = (read_bounded(p[2usize], 2097152usize) else "").as_bytes()
  let py_z6 = (read_bounded(p[3usize], 2097152usize) else "").as_bytes()
  let py_z9 = (read_bounded(p[4usize], 2097152usize) else "").as_bytes()
  let py_gz = (read_bounded(p[5usize], 2097152usize) else "").as_bytes()
  let py_df = (read_bounded(p[6usize], 2097152usize) else "").as_bytes()

  let pd_z1 = zlib_decompress(py_z1, 0usize) else { println("FAIL {name} py_z1"); return false }
  let pd_z6 = zlib_decompress(py_z6, 0usize) else { println("FAIL {name} py_z6"); return false }
  let pd_z9 = zlib_decompress(py_z9, 0usize) else { println("FAIL {name} py_z9"); return false }
  let pd_gz = gzip_decompress(py_gz, 0usize) else { println("FAIL {name} py_gz"); return false }
  let pd_df = inflate_raw(py_df, 0usize) else { println("FAIL {name} py_df"); return false }
  let pd_st = stream_inflate_zlib(py_z6, 5usize) else { println("FAIL {name} py_stream"); return false }

  if !bytes_eq(pd_z1, raw) { println("FAIL {name} py_eq_z1"); return false }
  if !bytes_eq(pd_z6, raw) { println("FAIL {name} py_eq_z6"); return false }
  if !bytes_eq(pd_z9, raw) { println("FAIL {name} py_eq_z9"); return false }
  if !bytes_eq(pd_gz, raw) { println("FAIL {name} py_eq_gz"); return false }
  if !bytes_eq(pd_df, raw) { println("FAIL {name} py_eq_df"); return false }
  if !bytes_eq(pd_st, raw) { println("FAIL {name} py_eq_stream"); return false }

  println("OK {name}")
  true
}

fn check_malformed(line: String) io -> Bool {
  let p = line.split("|")
  let name = p[0usize]
  let kind = p[1usize]
  let raw_s = read_bounded(p[2usize], 2097152usize) else ""
  let data = raw_s.as_bytes()
  var rejected = false
  if kind == "zlib" {
    match zlib_decompress(data, 0usize) {
      .ok(_) { rejected = false }
      .err(_) { rejected = true }
    }
    if rejected {
      match stream_inflate_zlib(data, 3usize) {
        .ok(_) { rejected = false }
        .err(_) { rejected = true }
      }
    }
  } else if kind == "gzip" {
    match gzip_decompress(data, 0usize) {
      .ok(_) { rejected = false }
      .err(_) { rejected = true }
    }
  } else {
    match inflate_raw(data, 0usize) {
      .ok(_) { rejected = false }
      .err(_) { rejected = true }
    }
  }
  if rejected {
    println("MAL_OK {name}")
  } else {
    println("MAL_FAIL {name}")
  }
  rejected
}

fn main() io -> Unit {
  let argv = args()
  let m1 = read_bounded(argv[1usize], 1048576usize) else ""
  for line in m1.split("\n") {
    if line.is_empty() { continue }
    let _ = check_corpus(line)
  }
  let m2 = read_bounded(argv[2usize], 1048576usize) else ""
  for line in m2.split("\n") {
    if line.is_empty() { continue }
    let _ = check_malformed(line)
  }
}
"""
    src_path = Path(td) / "interop_probe.swt"
    bin_path = Path(td) / "interop_probe"
    src_path.write_text(sweat_src)
    b = run_cmd([compiler, "build", str(src_path), "--release", "--forbid-unsafe", "-o", str(bin_path), "--human"])
    check(b.returncode == 0, "Build @forbid(unsafe) interop probe", b.stdout + b.stderr)
    if b.returncode != 0:
        return

    r = run_cmd([str(bin_path), str(manifest_path), str(bad_manifest)], timeout=60)
    check(r.returncode == 0, "Run interop + malformed probe", r.stdout + r.stderr)
    if r.returncode != 0:
        return

    lines = set(r.stdout.strip().splitlines())
    for name, orig in corpora.items():
        sweat_ok = f"OK {name}" in lines
        check(sweat_ok, f"Sweat round-trip & Python->Sweat decode: {name}", r.stdout if not sweat_ok else "")
        try:
            py_ok = (
                zlib.decompress((work_dir / f"{name}.sw.z1").read_bytes()) == orig
                and zlib.decompress((work_dir / f"{name}.sw.z6").read_bytes()) == orig
                and zlib.decompress((work_dir / f"{name}.sw.z9").read_bytes()) == orig
                and gzip.decompress((work_dir / f"{name}.sw.gz").read_bytes()) == orig
                and raw_inflate_py((work_dir / f"{name}.sw.df").read_bytes()) == orig
            )
            err = ""
        except Exception as exc:
            py_ok = False
            err = str(exc)
        check(py_ok, f"Sweat->Python decode (zlib L1/L6/L9, gzip, deflate_raw): {name}", err)

    for mname, _, _ in malformed:
        ok = f"MAL_OK {mname}" in lines
        check(ok, f"Malformed/truncated rejected cleanly: {mname}")


# =========================================================================
# 3. Leak-checked inline unit tests (`sweat test --check-leaks`)
# =========================================================================

def test_leak_check(compiler, td):
    print("\n=== 3. Zero-Leak Verification (`sweat test --check-leaks`) ===")
    test_src = r"""@forbid(unsafe)
module compress_leaks

use std.compress (
  Inflater, adler32, adler32_update, deflate_raw, gzip_compress, gzip_decompress,
  inflate_raw, zlib_compress, zlib_decompress
)
use std.rt (to_u8)

fn make_rep(pat: Bytes, count: USize) -> Bytes {
  var out: Bytes = Bytes.empty()
  var i: USize = 0usize
  while i < count {
    var j: USize = 0usize
    while j < pat.len() {
      (inout out).push(pat[j])
      j += 1usize
    }
    i += 1usize
  }
  out
}

test "adler32 overflow boundary and deflate round-trip leak-free" {
  var ff: Bytes = Bytes.empty()
  var i: USize = 0usize
  while i < 16656usize {
    (inout ff).push(0xffu8)
    i += 1usize
  }
  let a1 = adler32(ff)
  var bff: Bytes = Bytes.empty()
  (inout bff).push(0xffu8)
  let p1 = make_rep(bff, 5552usize)
  let a2 = adler32_update(adler32_update(adler32_update(1u32, p1), p1), p1)
  assert a1 == a2

  let rle = make_rep(b"A", 8192usize)
  let zr = zlib_compress(rle, 6)
  let dr = zlib_decompress(zr, 0usize) else Bytes.empty()
  assert dr.len() == rle.len()

  let p7 = make_rep(b"1234567", 500usize)
  let g7 = gzip_compress(p7, 6)
  let dg = gzip_decompress(g7, 0usize) else Bytes.empty()
  assert dg.len() == p7.len()

  let raw = deflate_raw(p7, 9)
  let ir = inflate_raw(raw, 0usize) else Bytes.empty()
  assert ir.len() == p7.len()

  var inf = Inflater.new_zlib(0usize)
  let s1 = (inout inf).write(zr) else Bytes.empty()
  let s2 = (inout inf).finish() else Bytes.empty()
  assert s1.len() + s2.len() == rle.len()

  var bad_z: Bytes = Bytes.empty()
  (inout bad_z).push(0x78u8)
  (inout bad_z).push(0x9cu8)
  (inout bad_z).push(0xffu8)
  (inout bad_z).push(0xffu8)
  var bad_ok = false
  match zlib_decompress(bad_z, 0usize) {
    .ok(_) { bad_ok = false }
    .err(_) { bad_ok = true }
  }
  assert bad_ok
}
"""
    p = Path(td) / "compress_leaks.swt"
    p.write_text(test_src)
    r = run_cmd([compiler, "test", str(p), "--check-leaks", "--human"], timeout=60)
    check(r.returncode == 0, "sweat test --check-leaks passes with 0 leaks", r.stdout + r.stderr)


# =========================================================================
# 4. Cross-Target Portability (x86-64, AArch64 QEMU, Wasm32)
# =========================================================================

def test_cross_target(compiler, td):
    print("\n=== 4. Cross-Target Portability (x86-64, AArch64 QEMU, Wasm32) ===")
    parity_src = r"""@forbid(unsafe)
module main

use std.compress (
  Inflater, adler32, adler32_update, deflate_raw, gzip_compress, gzip_decompress,
  inflate_raw, zlib_compress, zlib_decompress
)
use std.io (println)
use std.rt (to_u8, to_u64, wrapping_add, wrapping_mul)

fn make_rep(ref pat: Bytes, count: USize) -> Bytes {
  var out: Bytes = Bytes.empty()
  var i: USize = 0usize
  while i < count {
    var j: USize = 0usize
    while j < pat.len() {
      (inout out).push(pat[j])
      j += 1usize
    }
    i += 1usize
  }
  out
}

fn make_lcg(n: USize) -> Bytes {
  var out: Bytes = Bytes.empty()
  var state: U64 = 0x123456789abcdef0u64
  var i: USize = 0usize
  while i < n {
    state = wrapping_add(wrapping_mul(state, 6364136223846793005u64), 1442695040888963407u64)
    (inout out).push(to_u8((state >> 32u64) & 255u64))
    i += 1usize
  }
  out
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

fn slice_bytes(ref data: Bytes, start: USize, end: USize) -> Bytes {
  var out: Bytes = Bytes.empty()
  var i = start
  while i < end {
    (inout out).push(data[i])
    i += 1usize
  }
  out
}

fn verify_roundtrip(ref orig: Bytes) -> Bool {
  let z = zlib_compress(orig, 6)
  let dz = zlib_decompress(z, 0usize) else { return false }
  if !bytes_eq(dz, orig) { return false }

  let g = gzip_compress(orig, 6)
  let dg = gzip_decompress(g, 0usize) else { return false }
  if !bytes_eq(dg, orig) { return false }

  let r = deflate_raw(orig, 6)
  let dr = inflate_raw(r, 0usize) else { return false }
  if !bytes_eq(dr, orig) { return false }

  // Streaming Inflater with tiny 5-byte chunks exercises fl_copy_match directly
  var inf = Inflater.new_zlib(0usize)
  var acc: Bytes = Bytes.empty()
  var pos: USize = 0usize
  while pos < z.len() {
    var end = pos + 5usize
    if end > z.len() { end = z.len() }
    let chunk = slice_bytes(z, pos, end)
    let piece = (inout inf).write(chunk) else { return false }
    var j: USize = 0usize
    while j < piece.len() {
      (inout acc).push(piece[j])
      j += 1usize
    }
    pos = end
  }
  let fin = (inout inf).finish() else { return false }
  var k: USize = 0usize
  while k < fin.len() {
    (inout acc).push(fin[k])
    k += 1usize
  }
  bytes_eq(acc, orig)
}

fn main() io -> Unit {
  var bff: Bytes = Bytes.empty()
  (inout bff).push(0xffu8)
  let ff_3 = make_rep(bff, 16656usize)
  let ff_1 = make_rep(bff, 5552usize)
  let a_ff = adler32(ff_3)
  let a_ff_inc = adler32_update(adler32_update(adler32_update(1u32, ff_1), ff_1), ff_1)

  let b1 = b"A"
  let b2 = b"ab"
  let b3 = b"abc"
  let b4 = b"abcd"
  let b5 = b"12345"
  let b6 = b"123456"
  let b7 = b"1234567"
  let blk = make_lcg(256usize)

  let d1 = make_rep(b1, 8192usize)
  let d2 = make_rep(b2, 1000usize)
  let d3 = make_rep(b3, 1000usize)
  let d4 = make_rep(b4, 800usize)
  let d5 = make_rep(b5, 700usize)
  let d6 = make_rep(b6, 600usize)
  let d7 = make_rep(b7, 500usize)
  let d_short = make_rep(b3, 7usize)
  let d_long = make_rep(blk, 32usize)
  let d_rand = make_lcg(8192usize)

  let ok = (a_ff == a_ff_inc
    && verify_roundtrip(d1)
    && verify_roundtrip(d2)
    && verify_roundtrip(d3)
    && verify_roundtrip(d4)
    && verify_roundtrip(d5)
    && verify_roundtrip(d6)
    && verify_roundtrip(d7)
    && verify_roundtrip(d_short)
    && verify_roundtrip(d_long)
    && verify_roundtrip(d_rand))

  let a_rand = adler32(d_rand)
  if ok {
    println("CROSS_OK {to_u64(a_ff)} {to_u64(a_rand)}")
  } else {
    println("CROSS_FAIL")
  }
}
"""
    src = Path(td) / "cross_parity.swt"
    src.write_text(parity_src)

    want_ff = zlib.adler32(b"\xff" * 16656) & 0xFFFFFFFF

    # x86-64
    x64_bin = Path(td) / "cross_x64"
    bx = run_cmd([compiler, "build", str(src), "--release", "--forbid-unsafe", "-o", str(x64_bin), "--human"])
    check(bx.returncode == 0, "Build x86-64 cross-parity binary", bx.stdout + bx.stderr)
    x64_out = ""
    if bx.returncode == 0:
        rx = run_cmd([str(x64_bin)], timeout=60)
        x64_out = rx.stdout.strip()
        check(
            rx.returncode == 0 and x64_out.startswith(f"CROSS_OK {want_ff} "),
            f"x86-64 cross-parity run ({x64_out})",
            rx.stderr,
        )

    # AArch64 (--target aarch64-linux + qemu-aarch64)
    a64_bin = Path(td) / "cross_a64"
    ba = run_cmd(
        [compiler, "build", str(src), "--release", "--forbid-unsafe", "--target", "aarch64-linux", "-o", str(a64_bin), "--human"]
    )
    check(ba.returncode == 0, "Cross-compile AArch64 (--target aarch64-linux)", ba.stdout + ba.stderr)
    qemu = shutil.which("qemu-aarch64") or shutil.which("qemu-aarch64-static")
    if ba.returncode == 0 and qemu:
        ra = run_cmd([qemu, str(a64_bin)], timeout=60)
        check(
            ra.returncode == 0 and ra.stdout.strip() == x64_out,
            f"AArch64 QEMU output matches x86-64 ({ra.stdout.strip()})",
            ra.stderr,
        )
    elif ba.returncode == 0:
        check(False, "qemu-aarch64 / qemu-aarch64-static not found on PATH")

    # Wasm32 (--target wasm32 + Node WASI validation/run if node installed)
    wasm_out = Path(td) / "cross_wasm32.wasm"
    bw = run_cmd(
        [compiler, "build", str(src), "--release", "--forbid-unsafe", "--target", "wasm32", "-o", str(wasm_out), "--human"]
    )
    check(
        bw.returncode == 0 and wasm_out.is_file() and wasm_out.read_bytes()[:4] == b"\x00asm",
        "Cross-compile Wasm32 (--target wasm32)",
        bw.stdout + bw.stderr,
    )
    if bw.returncode == 0 and wasm_out.is_file():
        rw = run_wasm_wasi(wasm_out)
        if rw is not None:
            check(
                rw.returncode == 0 and rw.stdout.strip() == x64_out,
                f"Wasm32 Node WASI output matches x86-64 ({rw.stdout.strip()})",
                rw.stderr,
            )


# =========================================================================
# 5. tools/agent-dict build + Guardrails & Error-to-Fix table verification
# =========================================================================

def test_agent_dict_skills(compiler, td, repo_root):
    print("\n=== 5. tools/agent-dict Build, Integrity Rules & Error-to-Fix Table ===")
    gen_bin = Path(td) / "gen-agent-dict-dev"
    b = run_cmd(
        [
            compiler,
            "build",
            str(repo_root / "tools/agent-dict"),
            "--release",
            "--strip",
            "--no-cache",
            "--forbid-unsafe",
            "-o",
            str(gen_bin),
            "--human",
        ]
    )
    check(b.returncode == 0, "Build tools/agent-dict (--release --strip --no-cache --forbid-unsafe)", b.stdout + b.stderr)
    if b.returncode != 0:
        return

    ok_pie, pie_err = assert_zero_libc_pie(str(gen_bin))
    check(ok_pie, "gen-agent-dict-dev is zero-libc static PIE", pie_err)

    # Run gen-agent-dict-dev against an isolated copy so repo generated files remain untouched
    tmp_repo = Path(td) / "repo_copy"
    (tmp_repo / "docs").mkdir(parents=True)
    (tmp_repo / "tools/agent-dict").mkdir(parents=True)
    (tmp_repo / "compiler/src").mkdir(parents=True)
    shutil.copy2(repo_root / "docs/grammar.lark", tmp_repo / "docs/grammar.lark")
    shutil.copy2(repo_root / "tools/agent-dict/guide.json", tmp_repo / "tools/agent-dict/guide.json")
    shutil.copy2(repo_root / "tools/agent-dict/mcp.json", tmp_repo / "tools/agent-dict/mcp.json")
    for p in (repo_root / "compiler/src").glob("*.swt"):
        if p.name != "agent_data.swt":
            shutil.copy2(p, tmp_repo / "compiler/src" / p.name)

    rg = run_cmd([str(gen_bin), "--root", str(tmp_repo)], timeout=60)
    check(rg.returncode == 0, "gen-agent-dict-dev generates outputs cleanly", rg.stdout + rg.stderr)
    if rg.returncode != 0:
        return

    rc = run_cmd([str(gen_bin), "--root", str(tmp_repo), "--check"], timeout=60)
    check(rc.returncode == 0, "gen-agent-dict-dev --check passes on generated tree", rc.stdout + rc.stderr)

    llms = (tmp_repo / "docs/agent/llms.txt").read_text()
    llms_full = (tmp_repo / "docs/agent/llms-full.txt").read_text()
    agent_data = (tmp_repo / "compiler/src/agent_data.swt").read_text()

    required_errors = [
        "Error-Substring -> One-Line Fix",
        "E0220",
        "E0401",
        "E0630",
        "E0650",
        "E0801",
        "E0804",
        "E1044",
        "E1049",
        "L2220",
        "L2221",
        "L2222",
        "leak-check: memory leak detected",
    ]
    missing_llms = [tok for tok in required_errors if tok not in llms]
    missing_full = [tok for tok in required_errors if tok not in llms_full]
    check(not missing_llms, "llms.txt contains Error-Substring -> One-Line Fix top-10 table", f"missing: {missing_llms}")
    check(not missing_full, "llms-full.txt contains Error-Substring -> One-Line Fix top-10 table", f"missing: {missing_full}")

    required_skill_tokens = [
        "Anti-Shortcut / Integrity Rules",
        '"unsafe": "forbid"',
        "@allow(security)",
        "requires",
        "ensures",
        "--check-leaks",
        "max_bytes",
        "Oracle -> Optimize -> Plant-Bug",
        "--plant-bug",
    ]
    missing_skill = [tok for tok in required_skill_tokens if tok not in agent_data]
    check(not missing_skill, "sweat-verify skill contains Anti-Shortcut & Oracle->Optimize->Plant-Bug guardrails", f"missing: {missing_skill}")

    # Generated agent_data.swt must type-check cleanly
    chk = run_cmd([compiler, "check", str(tmp_repo / "compiler/src/agent_data.swt"), "--human"])
    check(chk.returncode == 0, "Generated compiler/src/agent_data.swt checks cleanly", chk.stdout + chk.stderr)

    # Confirm std.compress public API signatures stayed 100% unchanged
    orig_dict = (repo_root / "docs/agent/dictionary.json").read_text()
    new_dict = (tmp_repo / "docs/agent/dictionary.json").read_text()
    check(orig_dict == new_dict, "docs/agent/dictionary.json API surface unchanged (std.compress ABI intact)")


# =========================================================================
# 6. Binary Size Invariants (examples/hello 840 B x86-64 / 792 B AArch64)
# =========================================================================

def test_hello_sizes(compiler, td, repo_root):
    print("\n=== 6. examples/hello Binary Size & Security Invariants ===")
    hello_dir = str(repo_root / "examples/hello")
    hx = Path(td) / "hello_x64"
    ha = Path(td) / "hello_a64"
    rx = run_cmd([compiler, "build", hello_dir, "--release", "--strip", "--no-cache", "-o", str(hx), "--human"])
    ra = run_cmd(
        [compiler, "build", hello_dir, "--release", "--strip", "--no-cache", "--target", "aarch64-linux", "-o", str(ha), "--human"]
    )
    sz_x = hx.stat().st_size if hx.is_file() else -1
    sz_a = ha.stat().st_size if ha.is_file() else -1
    check(rx.returncode == 0 and sz_x == 840, f"examples/hello --release --strip x86-64 == 840 B (got {sz_x})", rx.stderr)
    check(ra.returncode == 0 and sz_a == 792, f"examples/hello --release --strip AArch64 == 792 B (got {sz_a})", ra.stderr)
    if hx.is_file():
        ok_px, ex = assert_zero_libc_pie(str(hx))
        check(ok_px, "examples/hello x86-64: 0 PT_INTERP / 0 RWX / NX stack", ex)
    if ha.is_file():
        ok_pa, ea = assert_zero_libc_pie(str(ha))
        check(ok_pa, "examples/hello AArch64: 0 PT_INTERP / 0 RWX / NX stack", ea)


def main():
    repo_root = Path(__file__).resolve().parents[1]
    ap = argparse.ArgumentParser(description="Rattle-inspired std.compress + agent skills verification suite")
    ap.add_argument("--compiler", default=str(repo_root / "build/sweat-dev"), help="Path to sweat compiler binary")
    args = ap.parse_args()
    compiler = str(Path(args.compiler).resolve())
    if not os.path.isfile(compiler):
        print(f"ERROR: compiler not found: {compiler}", file=sys.stderr)
        return 2

    with tempfile.TemporaryDirectory(prefix="sweat_compress_rattle_") as td:
        test_adler32(compiler, td)
        test_deflate_zlib_gzip_interop(compiler, td)
        test_leak_check(compiler, td)
        test_cross_target(compiler, td)
        test_agent_dict_skills(compiler, td, repo_root)
        test_hello_sizes(compiler, td, repo_root)

    print(f"\n========================================")
    print(f"test_compress_rattle: {PASS} passed, {FAIL} failed")
    print(f"========================================")
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
