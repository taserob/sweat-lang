#!/usr/bin/env python3
"""Comprehensive test, adversarial fuzz, cross-target parity, and throughput suite for
Tier 2 Pure Zero-Libc Compression & Archives (`std.compress`, `std.archive`).

Sections:
  1. std.compress checksums (CRC32 IEEE slicing-by-8, Adler-32, CRC32C)
  2. std.compress DEFLATE (RFC 1951 L0-L9), zlib (RFC 1950), gzip (RFC 1952 incl. FEXTRA/FNAME/FCOMMENT/FHCRC & multi-member),
     streaming Deflater/Inflater, compression ratio vs Python zlib, decompression bombs & 600x2 hostile fuzz
  3. std.compress XXH64 + Zstandard (RFC 8878) vs host /usr/bin/zstd (-1,-3,-9,-19,--long=27, multi-frame, skippable, compress, fuzz)
  4. std.archive TAR (USTAR/GNU/PAX) + ZIP (ZIP64/deflate/data descriptors) vs Python tarfile/zipfile, safe extraction (34 attacks), 1200 fuzz
  5. Cross-target parity (x86-64, AArch64 QEMU, Wasm32 Node WASI) + binary invariants (840/792 B hello, 0 PT_INTERP, DCE, 0 leaks)
  6. Throughput table (MB/s): CRC32, Adler-32, Inflate, Deflate L1/L6 vs Python zlib, Zstd decompress vs host zstd
"""

import argparse
import gzip
import json
import io
import os
import random
import shutil
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
import time
import zipfile
import zlib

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


def compile_sweat(sweat_bin, td, name, source, extra_args=None, check_elf=True):
    src_path = os.path.join(td, f"{name}.swt")
    bin_path = os.path.join(td, f"{name}.bin")
    with open(src_path, "w") as f:
        f.write(source)
    cmd = [sweat_bin, "build", src_path, "-o", bin_path, "--human"] + (extra_args or [])
    b = run_cmd(cmd)
    if b.returncode != 0:
        return None, f"build failed:\n{b.stdout}\n{b.stderr}"
    if check_elf:
        ok_pie, pie_err = assert_zero_libc_pie(bin_path)
        if not ok_pie:
            return None, pie_err
    return bin_path, ""


def compile_and_run(sweat_bin, td, name, source, extra_args=None, timeout=60):
    bin_path, err = compile_sweat(sweat_bin, td, name, source, extra_args=extra_args)
    if err:
        return False, "", err
    r = run_cmd([bin_path], timeout=timeout)
    if r.returncode != 0:
        return False, r.stdout, f"run rc={r.returncode}: stdout={r.stdout!r} stderr={r.stderr!r}"
    return True, r.stdout, ""


def run_wasm_wasi(wasm_path):
    node = shutil.which("node")
    if not node:
        return None
    script = f"""
const fs = require('fs');
const {{ WASI }} = require('wasi');
const buf = fs.readFileSync({wasm_path!r});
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
    return run_cmd([node, "-e", script])


def make_fancy_gz(payload, fname=b"hello.txt", fcomment=b"a comment", fextra=b"EX\x02\x00OK"):
    flg = 0x02 | 0x04 | 0x08 | 0x10
    hdr = bytearray(b"\x1f\x8b\x08" + bytes([flg]) + b"\x00\x00\x00\x00\x00\xff")
    hdr += struct.pack("<H", len(fextra)) + fextra
    hdr += fname + b"\x00"
    hdr += fcomment + b"\x00"
    hcrc = zlib.crc32(hdr) & 0xffff
    hdr += struct.pack("<H", hcrc)
    co = zlib.compressobj(6, zlib.DEFLATED, -15)
    body = co.compress(payload) + co.flush()
    trl = struct.pack("<II", zlib.crc32(payload) & 0xffffffff, len(payload) & 0xffffffff)
    return bytes(hdr) + body + trl


# =========================================================================
# Section 1 & 2: Checksums, DEFLATE, zlib, gzip, Streaming, Fuzz & Ratio
# =========================================================================

def test_checksums_and_flate(sweat_bin, td, repo_root):
    print("\n=== 1. std.compress — Checksums, DEFLATE L0-L9, zlib, gzip, Streaming & Fuzz ===")
    corpus_path = os.path.join(repo_root, "compiler", "src", "codegen.swt")
    raw_corpus = open(corpus_path, "rb").read()
    rand_bytes = random.Random(42).randbytes(131077)
    rand_path = os.path.join(td, "rand.dat")
    open(rand_path, "wb").write(rand_bytes)
    want_rand_crc = zlib.crc32(rand_bytes) & 0xffffffff
    want_rand_adl = zlib.adler32(rand_bytes) & 0xffffffff

    fancy_p1 = b"First fancy gzip member with repetition! " * 80
    fancy_p2 = b"Second fancy gzip member! 0123456789 " * 90
    fancy_gz = make_fancy_gz(fancy_p1) + make_fancy_gz(fancy_p2, fname=b"two.bin", fcomment=b"second", fextra=b"ABCD")
    fancy_gz_path = os.path.join(td, "fancy.gz")
    fancy_raw_path = os.path.join(td, "fancy.raw")
    open(fancy_gz_path, "wb").write(fancy_gz)
    open(fancy_raw_path, "wb").write(fancy_p1 + fancy_p2)

    # 20 MiB zero bomb (~20 KB compressed)
    bomb_z = zlib.compress(b"\x00" * (20 * 1024 * 1024), 9)
    bomb_path = os.path.join(td, "bomb.z")
    open(bomb_path, "wb").write(bomb_z)

    # Python zlib compressed corpus at L1, L6, L9
    py_z1 = zlib.compress(raw_corpus, 1)
    py_z6 = zlib.compress(raw_corpus, 6)
    py_z9 = zlib.compress(raw_corpus, 9)
    py_z6_path = os.path.join(td, "py_z6.z")
    open(py_z6_path, "wb").write(py_z6)

    out_z0 = os.path.join(td, "sw_z0.raw")
    out_z1 = os.path.join(td, "sw_z1.z")
    out_z6 = os.path.join(td, "sw_z6.z")
    out_z9 = os.path.join(td, "sw_z9.z")
    out_gz = os.path.join(td, "sw_gz.gz")
    out_st = os.path.join(td, "sw_st.gz")

    src = f"""module main
use std.io (println)
use std.rt (syscall, heap_alloc, heap_free, heap_live_count, str_ptr, str_len, load_u8, store_u8, addr_of, ptr_from_int, int_from_ptr, to_int, to_u8, to_u32, to_u64, to_usize, wrapping_mul)
use std.compress (
  crc32, crc32_update, crc32c, crc32c_update, adler32, adler32_update,
  deflate_raw, inflate_raw, inflate_raw_with_limits,
  zlib_compress, zlib_decompress, zlib_decompress_with_limits,
  gzip_compress, gzip_decompress, gzip_decompress_with_limits,
  Deflater, Inflater
)
@cfg(all(target_arch = "aarch64", not(target_os = "macos")))
const SYS_OPENAT: Int = 56
@cfg(not(all(target_arch = "aarch64", not(target_os = "macos"))))
const SYS_OPENAT: Int = 257
@cfg(all(target_arch = "aarch64", not(target_os = "macos")))
const SYS_READ: Int = 63
@cfg(not(all(target_arch = "aarch64", not(target_os = "macos"))))
const SYS_READ: Int = 0
@cfg(all(target_arch = "aarch64", not(target_os = "macos")))
const SYS_WRITE: Int = 64
@cfg(not(all(target_arch = "aarch64", not(target_os = "macos"))))
const SYS_WRITE: Int = 1
@cfg(all(target_arch = "aarch64", not(target_os = "macos")))
const SYS_CLOSE: Int = 57
@cfg(not(all(target_arch = "aarch64", not(target_os = "macos"))))
const SYS_CLOSE: Int = 3

fn cstr(s: String) unsafe -> RawPtr {{
  let n = str_len(s)
  let p = heap_alloc(n + 1usize)
  let sp = str_ptr(s)
  var i: USize = 0usize
  while i < n {{
    store_u8(p, i, load_u8(sp, i))
    i += 1usize
  }}
  store_u8(p, n, 0u8)
  p
}}

fn read_bin(path: String) io -> Bytes {{
  var out: Bytes = Bytes.empty()
  let cp = unsafe {{ cstr(path) }}
  let fd = unsafe {{ syscall(SYS_OPENAT, -100, cp, 0, 0) }}
  unsafe {{ heap_free(cp) }}
  if fd < 0 {{ return out }}
  let buf = unsafe {{ heap_alloc(65536usize) }}
  loop {{
    let n = unsafe {{ syscall(SYS_READ, fd, buf, 65536) }}
    if n <= 0 {{ break }}
    var i: USize = 0usize
    let nu = to_usize(n)
    while i < nu {{
      let b = unsafe {{ load_u8(buf, i) }}
      (inout out).push(b)
      i += 1usize
    }}
  }}
  unsafe {{
    heap_free(buf)
    let _ = syscall(SYS_CLOSE, fd, 0, 0)
  }}
  out
}}

fn write_bin(path: String, ref data: Bytes) io -> Bool {{
  let cp = unsafe {{ cstr(path) }}
  let fd = unsafe {{ syscall(SYS_OPENAT, -100, cp, 577, 420) }}
  unsafe {{ heap_free(cp) }}
  if fd < 0 {{ return false }}
  let n = data.len()
  var off: USize = 0usize
  var ok = true
  if n > 0usize {{
    let p = unsafe {{ addr_of(data[0usize]) }}
    while off < n {{
      let w = unsafe {{ syscall(SYS_WRITE, fd, ptr_from_int(int_from_ptr(p) + off), n - off) }}
      if w <= 0 {{ ok = false; break }}
      off += to_usize(w)
    }}
  }}
  let _ = unsafe {{ syscall(SYS_CLOSE, fd, 0, 0) }}
  ok
}}

fn append_bytes(inout dst: Bytes, ref src: Bytes) -> Unit {{
  var i: USize = 0usize
  let n = src.len()
  while i < n {{
    (inout dst).push(src[i])
    i += 1usize
  }}
}}

fn slice_bytes(ref src: Bytes, s: USize, e: USize) -> Bytes {{
  var out: Bytes = Bytes.empty()
  var i = s
  while i < e {{
    (inout out).push(src[i])
    i += 1usize
  }}
  out
}}

fn run_all() io -> Bool {{
  /* 1. Checksums */
  let s19 = "123456789".as_bytes()
  if crc32(s19) != 0xcbf43926u32 {{ println("FAIL crc32 vec"); return false }}
  if crc32c(s19) != 0xe3069283u32 {{ println("FAIL crc32c vec"); return false }}
  if adler32(s19) != 0x091e01deu32 {{ println("FAIL adler32 vec"); return false }}
  let p1 = "1234".as_bytes()
  let p2 = "56789".as_bytes()
  if crc32_update(crc32_update(0u32, p1), p2) != 0xcbf43926u32 {{ println("FAIL crc32 inc"); return false }}
  if crc32c_update(crc32c_update(0u32, p1), p2) != 0xe3069283u32 {{ println("FAIL crc32c inc"); return false }}
  if adler32_update(adler32_update(1u32, p1), p2) != 0x091e01deu32 {{ println("FAIL adler32 inc"); return false }}
  let emp = Bytes.empty()
  if crc32(emp) != 0u32 || crc32c(emp) != 0u32 || adler32(emp) != 1u32 {{ println("FAIL empty ck"); return false }}
  let rnd = read_bin({json.dumps(rand_path)})
  if crc32(rnd) != {want_rand_crc}u32 || adler32(rnd) != {want_rand_adl}u32 {{ println("FAIL rand ck"); return false }}
  println("OK_CHECKSUMS")

  /* 2. Empty & all levels 0..9 round-trip */
  var lv = 0
  while lv <= 9 {{
    let ce = zlib_compress(emp, lv)
    match zlib_decompress(ce, 0usize) {{
      .ok(u) {{ if u.len() != 0usize {{ println("FAIL empty lv"); return false }} }}
      .err(_) {{ println("FAIL empty lv err"); return false }}
    }}
    let cr = deflate_raw(s19, lv)
    match inflate_raw(cr, 0usize) {{
      .ok(u) {{ if crc32(u) != 0xcbf43926u32 {{ println("FAIL s19 lv"); return false }} }}
      .err(_) {{ println("FAIL s19 lv err"); return false }}
    }}
    lv += 1
  }}
  /* Incompressible random data fallback to stored */
  let crnd = zlib_compress(rnd, 6)
  match zlib_decompress(crnd, 0usize) {{
    .ok(u) {{ if u.len() != rnd.len() || crc32(u) != {want_rand_crc}u32 {{ println("FAIL rand rt"); return false }} }}
    .err(_) {{ println("FAIL rand rt err"); return false }}
  }}
  println("OK_LEVELS_0_9")

  /* 3. Corpus compress (L0, L1, L6, L9, gzip) + decompress Python zlib */
  let corp = read_bin({json.dumps(corpus_path)})
  let corp_crc = crc32(corp)
  let c0 = deflate_raw(corp, 0)
  let c1 = zlib_compress(corp, 1)
  let c6 = zlib_compress(corp, 6)
  let c9 = zlib_compress(corp, 9)
  let gz = gzip_compress(corp, 6)
  let _ = write_bin({json.dumps(out_z0)}, c0)
  let _ = write_bin({json.dumps(out_z1)}, c1)
  let _ = write_bin({json.dumps(out_z6)}, c6)
  let _ = write_bin({json.dumps(out_z9)}, c9)
  let _ = write_bin({json.dumps(out_gz)}, gz)

  let pyz6 = read_bin({json.dumps(py_z6_path)})
  match zlib_decompress(pyz6, 0usize) {{
    .ok(u) {{ if u.len() != corp.len() || crc32(u) != corp_crc {{ println("FAIL pyz6"); return false }} }}
    .err(e) {{ println("FAIL pyz6 err=" + e); return false }}
  }}
  println("OK_CORPUS")

  /* 4. Fancy multi-member gzip (FEXTRA + FNAME + FCOMMENT + FHCRC) one-shot & 1B streaming */
  let fgz = read_bin({json.dumps(fancy_gz_path)})
  let fraw = read_bin({json.dumps(fancy_raw_path)})
  match gzip_decompress(fgz, 0usize) {{
    .ok(u) {{ if u.len() != fraw.len() || crc32(u) != crc32(fraw) {{ println("FAIL fancy"); return false }} }}
    .err(e) {{ println("FAIL fancy err=" + e); return false }}
  }}
  var inf_f = Inflater.new_gzip(0usize)
  var fout: Bytes = Bytes.empty()
  var i: USize = 0usize
  while i < fgz.len() {{
    var one: Bytes = Bytes.empty()
    (inout one).push(fgz[i])
    match (inout inf_f).write(one) {{
      .ok(o) {{ append_bytes(inout fout, o) }}
      .err(e) {{ println("FAIL fancy stream " + e); return false }}
    }}
    i += 1usize
  }}
  match (inout inf_f).finish() {{
    .ok(o) {{ append_bytes(inout fout, o) }}
    .err(e) {{ println("FAIL fancy fin " + e); return false }}
  }}
  if fout.len() != fraw.len() || crc32(fout) != crc32(fraw) {{ println("FAIL fancy stream cmp"); return false }}
  println("OK_FANCY_GZIP")

  /* 5. Streaming Deflater -> Python gzip + Streaming Inflater (17B chunks) */
  var def = Deflater.new_gzip(6)
  var scomp: Bytes = Bytes.empty()
  var off: USize = 0usize
  let sub = slice_bytes(corp, 0usize, 150000usize)
  while off < sub.len() {{
    var e = off + 4099usize
    if e > sub.len() {{ e = sub.len() }}
    let ch = slice_bytes(sub, off, e)
    let o = (inout def).write(ch)
    append_bytes(inout scomp, o)
    off = e
  }}
  let sf = (inout def).finish()
  append_bytes(inout scomp, sf)
  let _ = write_bin({json.dumps(out_st)}, scomp)

  var sinf = Inflater.new_gzip(0usize)
  var sdec: Bytes = Bytes.empty()
  var soff: USize = 0usize
  while soff < scomp.len() {{
    var e = soff + 17usize
    if e > scomp.len() {{ e = scomp.len() }}
    let ch = slice_bytes(scomp, soff, e)
    match (inout sinf).write(ch) {{
      .ok(o) {{ append_bytes(inout sdec, o) }}
      .err(er) {{ println("FAIL sinf " + er); return false }}
    }}
    soff = e
  }}
  match (inout sinf).finish() {{
    .ok(o) {{ append_bytes(inout sdec, o) }}
    .err(er) {{ println("FAIL sinf fin " + er); return false }}
  }}
  if sdec.len() != sub.len() || crc32(sdec) != crc32(sub) {{ println("FAIL stream rt"); return false }}
  println("OK_STREAMING")

  /* 6. Decompression bomb + crafted hostile trees */
  let bomb = read_bin({json.dumps(bomb_path)})
  match zlib_decompress(bomb, 1048576usize) {{
    .ok(_) {{ println("FAIL bomb_max"); return false }}
    .err(_) {{}}
  }}
  match zlib_decompress_with_limits(bomb, 0usize, 100usize) {{
    .ok(_) {{ println("FAIL bomb_ratio"); return false }}
    .err(_) {{}}
  }}
  /* Distance too far */
  var dtf: Bytes = Bytes.empty()
  (inout dtf).push(0x03u8); (inout dtf).push(0x02u8); (inout dtf).push(0x00u8); (inout dtf).push(0x00u8)
  match inflate_raw(dtf, 1024usize) {{ .ok(_) {{ println("FAIL dtf"); return false }} .err(_) {{}} }}
  /* Oversubscribed codelen Huffman tree: 4 codes all length 1 -> 0x04920005 LE */
  var ovs: Bytes = Bytes.empty()
  (inout ovs).push(0x05u8); (inout ovs).push(0x00u8); (inout ovs).push(0x92u8); (inout ovs).push(0x04u8); (inout ovs).push(0x00u8)
  match inflate_raw(ovs, 1024usize) {{ .ok(_) {{ println("FAIL ovs"); return false }} .err(_) {{}} }}
  /* Incomplete codelen Huffman tree */
  var inc: Bytes = Bytes.empty()
  (inout inc).push(0x05u8); (inout inc).push(0x00u8); (inout inc).push(0x48u8); (inout inc).push(0x92u8); (inout inc).push(0x24u8)
  match inflate_raw(inc, 1024usize) {{ .ok(_) {{ println("FAIL inc"); return false }} .err(_) {{}} }}
  /* Reserved block type 3 */
  var bt3: Bytes = Bytes.empty()
  (inout bt3).push(0x07u8); (inout bt3).push(0x00u8)
  match inflate_raw(bt3, 1024usize) {{ .ok(_) {{ println("FAIL bt3"); return false }} .err(_) {{}} }}
  /* Zlib FDICT rejected */
  var fdict: Bytes = Bytes.empty()
  (inout fdict).push(0x78u8); (inout fdict).push(0xbbu8); (inout fdict).push(0x00u8); (inout fdict).push(0x00u8); (inout fdict).push(0x00u8); (inout fdict).push(0x00u8)
  match zlib_decompress(fdict, 1024usize) {{ .ok(_) {{ println("FAIL fdict"); return false }} .err(_) {{}} }}
  println("OK_HOSTILE_CRAFTED")

  /* 6b. Regression: exact-cap multi-member gzip & max_output < 64 literals & sticky Inflater.failed */
  var b100: Bytes = Bytes.empty()
  var k100: USize = 0usize
  while k100 < 100usize {{ (inout b100).push(65u8); k100 += 1usize }}
  var b10k: Bytes = Bytes.empty()
  var k10k: USize = 0usize
  while k10k < 10000usize {{ (inout b10k).push(66u8); k10k += 1usize }}
  let b10 = "0123456789".as_bytes()
  let b1 = "X".as_bytes()
  let g100 = gzip_compress(b100, 6)
  let g10k = gzip_compress(b10k, 6)
  let g10 = gzip_compress(b10, 6)
  let g1 = gzip_compress(b1, 6)
  let g0 = gzip_compress(emp, 6)

  /* 2-member: exact 100 + 10000 with max_output=100 must FAIL */
  var mm2 = g100
  append_bytes(inout mm2, g10k)
  match gzip_decompress(mm2, 100usize) {{ .ok(_) {{ println("FAIL mm2_cap"); return false }} .err(_) {{}} }}
  /* 3-member: exact 100 + 10000 + 10 with max_output=100 must FAIL cleanly (no panic) */
  var mm3 = mm2
  append_bytes(inout mm3, g10)
  match gzip_decompress(mm3, 100usize) {{ .ok(_) {{ println("FAIL mm3_cap"); return false }} .err(_) {{}} }}
  /* 2-member: exact 100 + 1B with max_output=100 must FAIL */
  var mm1 = g100
  append_bytes(inout mm1, g1)
  match gzip_decompress(mm1, 100usize) {{ .ok(_) {{ println("FAIL mm1_cap"); return false }} .err(_) {{}} }}
  /* 2-member: exact 100 + empty trailing member with max_output=100 must SUCCEED */
  var mm0 = g100
  append_bytes(inout mm0, g0)
  match gzip_decompress(mm0, 100usize) {{
    .ok(u) {{ if u.len() != 100usize {{ println("FAIL mm0_len"); return false }} }}
    .err(e) {{ println("FAIL mm0_err=" + e); return false }}
  }}

  /* 50 distinct literal bytes with max_output < 64 (10, 49 fail; 50 ok) */
  var dist50: Bytes = Bytes.empty()
  var k50: USize = 0usize
  while k50 < 50usize {{ (inout dist50).push(to_u8(33usize + k50)); k50 += 1usize }}
  let d50_raw = deflate_raw(dist50, 6)
  let d50_zl = zlib_compress(dist50, 6)
  let d50_gz = gzip_compress(dist50, 6)
  match inflate_raw(d50_raw, 10usize) {{ .ok(_) {{ println("FAIL raw_cap10"); return false }} .err(_) {{}} }}
  match inflate_raw(d50_raw, 49usize) {{ .ok(_) {{ println("FAIL raw_cap49"); return false }} .err(_) {{}} }}
  match inflate_raw(d50_raw, 50usize) {{ .ok(u) {{ if u.len() != 50usize {{ println("FAIL raw_cap50"); return false }} }} .err(_) {{ println("FAIL raw_cap50e"); return false }} }}
  match zlib_decompress(d50_zl, 10usize) {{ .ok(_) {{ println("FAIL zl_cap10"); return false }} .err(_) {{}} }}
  match zlib_decompress(d50_zl, 49usize) {{ .ok(_) {{ println("FAIL zl_cap49"); return false }} .err(_) {{}} }}
  match zlib_decompress(d50_zl, 50usize) {{ .ok(u) {{ if u.len() != 50usize {{ println("FAIL zl_cap50"); return false }} }} .err(_) {{ println("FAIL zl_cap50e"); return false }} }}
  match gzip_decompress(d50_gz, 10usize) {{ .ok(_) {{ println("FAIL gz_cap10"); return false }} .err(_) {{}} }}
  match gzip_decompress(d50_gz, 49usize) {{ .ok(_) {{ println("FAIL gz_cap49"); return false }} .err(_) {{}} }}
  match gzip_decompress(d50_gz, 50usize) {{ .ok(u) {{ if u.len() != 50usize {{ println("FAIL gz_cap50"); return false }} }} .err(_) {{ println("FAIL gz_cap50e"); return false }} }}
  /* Multi-member gzip(50 distinct) + gzip("X") with cap 10 must fail cleanly */
  var mm50 = d50_gz
  append_bytes(inout mm50, g1)
  match gzip_decompress(mm50, 10usize) {{ .ok(_) {{ println("FAIL mm50_cap10"); return false }} .err(_) {{}} }}

  /* Sticky Inflater.failed after fl_build_huff_table error */
  var sinf_bad = Inflater.new_raw(1024usize)
  match (inout sinf_bad).write(ovs) {{
    .ok(_) {{ println("FAIL sinf_ovs_ok"); return false }}
    .err(_) {{}}
  }}
  match (inout sinf_bad).write(emp) {{
    .ok(_) {{ println("FAIL sinf_sticky_ok"); return false }}
    .err(e) {{ if e != "inflater: stream already failed" {{ println("FAIL sinf_sticky_msg=" + e); return false }} }}
  }}
  println("OK_CAP_REGRESSIONS")

  /* 7. 600 random mutated/truncated inputs (1200 calls incl. streaming Inflater) */
  let seed_d = slice_bytes(corp, 0usize, 2048usize)
  let v_def = deflate_raw(seed_d, 6)
  let v_zl = zlib_compress(seed_d, 6)
  let v_gz = gzip_compress(seed_d, 6)
  var rng: U64 = 0x9e3779b97f4a7c15u64
  var fi = 0
  while fi < 600 {{
    rng = rng ^ (rng >> 12u64)
    rng = rng ^ (rng << 25u64)
    rng = rng ^ (rng >> 27u64)
    let rv = wrapping_mul(rng, 0x2545f4914f6cdd1du64)
    let which = fi % 3
    let src = if which == 0 {{ v_def }} else if which == 1 {{ v_zl }} else {{ v_gz }}
    let sn = src.len()
    let cut = if (fi % 4) == 0 {{ to_usize(rv % to_u64(sn)) }} else {{ sn }}
    var mut = slice_bytes(src, 0usize, cut)
    let nflips = to_int((rv >> 8u64) & 3u64) + 1
    var k = 0
    while k < nflips && cut > 0usize {{
      rng = rng ^ (rng >> 12u64)
      rng = rng ^ (rng << 25u64)
      rng = rng ^ (rng >> 27u64)
      let pos = to_usize(rng % to_u64(cut))
      mut[pos] = mut[pos] ^ to_u8(((rng >> 16u64) & 255u64) | 1u64)
      k += 1
    }}
    if which == 0 {{
      let _ = inflate_raw(mut, 65536usize)
      var si = Inflater.new_raw(65536usize)
      match (inout si).write(mut) {{ .ok(_) {{ let _ = (inout si).finish() }} .err(_) {{}} }}
    }} else if which == 1 {{
      let _ = zlib_decompress(mut, 65536usize)
      var si = Inflater.new_zlib(65536usize)
      match (inout si).write(mut) {{ .ok(_) {{ let _ = (inout si).finish() }} .err(_) {{}} }}
    }} else {{
      let _ = gzip_decompress(mut, 65536usize)
      var si = Inflater.new_gzip(65536usize)
      match (inout si).write(mut) {{ .ok(_) {{ let _ = (inout si).finish() }} .err(_) {{}} }}
    }}
    fi += 1
  }}
  println("OK_FUZZ_600")
  true
}}

fn main() io -> Unit {{
  let b0 = heap_live_count()
  let ok = run_all()
  let b1 = heap_live_count()
  println("HEAP_DELTA=" + String.from_int(to_int(b1) - to_int(b0)))
  if ok && b1 == b0 {{
    println("ALL_FLATE_OK")
  }}
}}
"""
    ok, out, err = compile_and_run(sweat_bin, td, "t_flate", src, extra_args=["--release"])
    check(ok, "DEFLATE/zlib/gzip/checksums/streaming/fuzz build+run", err)
    if ok:
        check("OK_CHECKSUMS" in out, "CRC32/Adler32/CRC32C vectors + 128KB random match Python")
        check("OK_LEVELS_0_9" in out, "DEFLATE/zlib levels 0..9 + incompressible random round-trip")
        check("OK_CORPUS" in out, "Sweat decompresses Python zlib L6 corpus byte-exact")
        check("OK_FANCY_GZIP" in out, "Multi-member gzip with FEXTRA+FNAME+FCOMMENT+FHCRC (one-shot + 1B stream)")
        check("OK_STREAMING" in out, "Streaming Deflater & Inflater (17B chunks) round-trip")
        check("OK_HOSTILE_CRAFTED" in out, "Bomb caps (max_output + max_ratio) & crafted hostile Huffman/zlib rejected")
        check("OK_CAP_REGRESSIONS" in out, "Exact-cap multi-member gzip, max_output<64 literals, & sticky Inflater.failed regressions")
        check("OK_FUZZ_600" in out, "600 random mutated/truncated deflate/zlib/gzip fuzz inputs (1200 calls, 0 signals)")
        check("HEAP_DELTA=0" in out and "ALL_FLATE_OK" in out, "0 heap leaks across all deflate/zlib/gzip/fuzz paths", out)

        # Cross-verify Sweat-compressed outputs with Python zlib & gzip + ratio check
        sw0 = open(out_z0, "rb").read()
        sw1 = open(out_z1, "rb").read()
        sw6 = open(out_z6, "rb").read()
        sw9 = open(out_z9, "rb").read()
        swgz = open(out_gz, "rb").read()
        swst = open(out_st, "rb").read()

        check(zlib.decompress(sw0, -15) == raw_corpus, "Python decodes Sweat deflate_raw L0")
        check(zlib.decompress(sw1) == raw_corpus, "Python decodes Sweat zlib L1")
        check(zlib.decompress(sw6) == raw_corpus, "Python decodes Sweat zlib L6")
        check(zlib.decompress(sw9) == raw_corpus, "Python decodes Sweat zlib L9")
        check(gzip.decompress(swgz) == raw_corpus, "Python decodes Sweat gzip L6")
        check(gzip.decompress(swst) == raw_corpus[:150000], "Python decodes Sweat streaming Deflater gzip")

        d1 = (len(sw1) - len(py_z1)) * 100.0 / len(py_z1)
        d6 = (len(sw6) - len(py_z6)) * 100.0 / len(py_z6)
        d9 = (len(sw9) - len(py_z9)) * 100.0 / len(py_z9)
        check(d1 <= 10.0, f"Compression ratio L1 within 10% of Python zlib ({d1:+.2f}%: {len(sw1)} vs {len(py_z1)})")
        check(d6 <= 10.0, f"Compression ratio L6 within 10% of Python zlib ({d6:+.2f}%: {len(sw6)} vs {len(py_z6)})")
        check(d9 <= 10.0, f"Compression ratio L9 within 10% of Python zlib ({d9:+.2f}%: {len(sw9)} vs {len(py_z9)})")


# =========================================================================
# Section 3: Zstandard + XXH64 (embedded self-contained test_zstd)
# =========================================================================

_FILE_IO_HELPERS = """
@cfg(all(target_arch = "aarch64", not(target_os = "macos")))
const SYS_OPENAT: Int = 56
@cfg(not(all(target_arch = "aarch64", not(target_os = "macos"))))
const SYS_OPENAT: Int = 257
@cfg(all(target_arch = "aarch64", not(target_os = "macos")))
const SYS_READ: Int = 63
@cfg(not(all(target_arch = "aarch64", not(target_os = "macos"))))
const SYS_READ: Int = 0
@cfg(all(target_arch = "aarch64", not(target_os = "macos")))
const SYS_WRITE: Int = 64
@cfg(not(all(target_arch = "aarch64", not(target_os = "macos"))))
const SYS_WRITE: Int = 1
@cfg(all(target_arch = "aarch64", not(target_os = "macos")))
const SYS_CLOSE: Int = 57
@cfg(not(all(target_arch = "aarch64", not(target_os = "macos"))))
const SYS_CLOSE: Int = 3
fn zt_cstr(s: String) unsafe -> RawPtr {
  let n = str_len(s)
  let p = heap_alloc(n + 1usize)
  var i: USize = 0usize
  let sp = str_ptr(s)
  while i < n {
    store_u8(p, i, load_u8(sp, i))
    i += 1usize
  }
  store_u8(p, n, 0u8)
  p
}

fn zt_read_file(path: String) io -> Bytes {
  var out: Bytes = Bytes.empty()
  let cp = unsafe { zt_cstr(path) }
  let fd = unsafe { syscall(SYS_OPENAT, -100, cp, 0, 0) }
  unsafe { heap_free(cp) }
  if fd < 0 {
    return out
  }
  let buf = unsafe { heap_alloc(65536usize) }
  loop {
    let n = unsafe { syscall(SYS_READ, fd, buf, 65536) }
    if n <= 0 {
      break
    }
    var i: USize = 0usize
    let nu = to_usize(n)
    while i < nu {
      let b = unsafe { load_u8(buf, i) }
      (inout out).push(b)
      i += 1usize
    }
  }
  unsafe {
    heap_free(buf)
    let _ = syscall(SYS_CLOSE, fd, 0, 0)
  }
  out
}

fn zt_write_file(path: String, ref data: Bytes) io -> Bool {
  let cp = unsafe { zt_cstr(path) }
  let fd = unsafe { syscall(SYS_OPENAT, -100, cp, 577, 420) }
  unsafe { heap_free(cp) }
  if fd < 0 {
    return false
  }
  let n = data.len()
  var off: USize = 0usize
  var ok = true
  if n > 0usize {
    let p = unsafe { addr_of(data[0usize]) }
    while off < n {
      let w = unsafe { syscall(SYS_WRITE, fd, ptr_from_int(int_from_ptr(p) + off), n - off) }
      if w <= 0 {
        ok = false
        break
      }
      off += to_usize(w)
    }
  }
  let _ = unsafe { syscall(SYS_CLOSE, fd, 0, 0) }
  ok
}
"""

_USE_HEADER = (
    "use std.io (println)\n"
    "use std.time (monotonic_ns)\n"
    "use std.rt (syscall, heap_alloc, heap_free, heap_live_count, str_ptr, str_len, load_u8, load_u32, store_u8, addr_of, ptr_from_int, int_from_ptr, to_int, to_u8, to_u32, to_u64, to_usize, wrapping_mul)\n"
)


def _zstd_c(data, args):
    p = subprocess.run(["zstd", "-q"] + args, input=data, capture_output=True)
    if p.returncode != 0:
        raise RuntimeError(f"zstd {args} failed: {p.stderr.decode(errors='replace')}")
    return p.stdout


def _zstd_file(td, tag, data, args):
    rp = os.path.join(td, f"{tag}.raw")
    zp = os.path.join(td, f"{tag}.zst")
    with open(rp, "wb") as f:
        f.write(data)
    p = subprocess.run(["zstd", "-q", "-f"] + args + [rp, "-o", zp], capture_output=True)
    if p.returncode != 0:
        raise RuntimeError(f"zstd {args} failed: {p.stderr.decode(errors='replace')}")
    return rp, zp


def _make_structured_text(target_bytes):
    rng = random.Random(101)
    words = [
        b"function", b"return", b"struct", b"while", b"match", b"unsafe",
        b"buffer", b"offset", b"window", b"checksum", b"sequence", b"literal",
        b"huffman", b"stream", b"frame", b"block", b"header", b"length",
        b"table", b"decode", b"encode", b"compressed", b"payload", b"verify",
    ]
    chunks = []
    total = 0
    line_no = 0
    while total < target_bytes:
        w1 = words[rng.randrange(len(words))]
        w2 = words[rng.randrange(len(words))]
        w3 = words[rng.randrange(len(words))]
        line = (
            b"fn " + w1 + b"_" + str(line_no % 97).encode() +
            b"(ref " + w2 + b": Bytes, n: USize) -> U64 { // " +
            w3 + b" #" + str(line_no).encode() + b"\n"
        )
        chunks.append(line)
        total += len(line)
        line_no += 1
    return b"".join(chunks)[:target_bytes]


def test_zstd(build_and_run, td):
    zdir = os.path.join(td, "zstd_sec")
    os.makedirs(zdir, exist_ok=True)
    passed = 0
    failed = 0

    def record(label, ok, detail=""):
        nonlocal passed, failed
        if ok:
            passed += 1
            print(f"[zstd] PASS {label}" + (f" ({detail})" if detail else ""))
        else:
            failed += 1
            print(f"[zstd] FAIL {label}" + (f": {detail}" if detail else ""))

    # ---- 1. XXH64 official test vectors + xxh64_raw ----
    src_xxh = _USE_HEADER + """
fn sanity_buf(n: USize) -> Bytes {
  var b: Bytes = Bytes.empty()
  var bg: U64 = 0x9E3779B1u64
  var i: USize = 0usize
  while i < n {
    (inout b).push(to_u8((bg >> 56u64) & 255u64))
    bg = wrapping_mul(bg, bg)
    i += 1usize
  }
  b
}

fn run_xxh() io -> Bool {
  let empty: Bytes = Bytes.empty()
  if xxh64(empty, 0u64) != 0xef46db3751d8e999u64 { return false }
  if xxh64(empty, 0x9E3779B1u64) != 0xac75fda2929b17efu64 { return false }
  let b1 = sanity_buf(1usize)
  if xxh64(b1, 0u64) != 0xe934a84adb052768u64 { return false }
  if xxh64(b1, 0x9E3779B1u64) != 0x5014607643a9b4c3u64 { return false }
  let b14 = sanity_buf(14usize)
  if xxh64(b14, 0u64) != 0xda3e9b54227b3cb8u64 { return false }
  if xxh64(b14, 0x9E3779B1u64) != 0x585946d43cdd64ebu64 { return false }
  let b222 = sanity_buf(222usize)
  if xxh64(b222, 0u64) != 0x3fca4b3b2083ea58u64 { return false }
  if xxh64(b222, 0x9E3779B1u64) != 0x5cb9bd4de956d19bu64 { return false }
  let p = unsafe { addr_of(b222[0usize]) }
  let hr = unsafe { xxh64_raw(p, 222usize, 0u64) }
  if hr != 0x3fca4b3b2083ea58u64 { return false }
  println("XXH64_OK")
  true
}

fn main() io -> Unit {
  let ok = run_xxh()
  let live = unsafe { heap_live_count() }
  println("LIVE=" + String.from_u64(to_u64(live)))
  if !ok || to_int(live) != 0 {
    println("XXH64_FAIL")
  }
}
"""
    ok, out, err = build_and_run("zstd_xxh64", src_xxh)
    record("xxh64_vectors", ok and "XXH64_OK" in out and "LIVE=0" in out, err or out.strip())

    # ---- 2. Decompression corpus vs /usr/bin/zstd ----
    rng = random.Random(2026)
    text_250k = _make_structured_text(250000)
    big_text = _make_structured_text(8_500_000)
    big_bin = bytearray()
    for i in range(256):
        big_bin.extend(struct.pack("<QQII", i, i * 0x9E3779B1, i ^ 0x55AA55AA, 32768))
        if i % 4 == 0:
            big_bin.extend(bytes([(j * 37 + i) & 255 for j in range(32768)]))
        elif i % 4 == 1:
            big_bin.extend(b"\x00\x01\x02\x03" * 8192)
        elif i % 4 == 2:
            big_bin.extend(rng.randbytes(32768))
        else:
            big_bin.extend(text_250k[(i * 700) % 200000 : (i * 700) % 200000 + 32768])
    big_bin = bytes(big_bin)

    # --long=27 with a >16 MiB distance match
    long_blk = text_250k
    long_mid = rng.randbytes(16 * 1024 * 1024)
    long_data = long_blk + long_mid + long_blk

    dec_cases = [
        ("empty_ck", b"", _zstd_c(b"", ["--check"])),
        ("empty_nock", b"", _zstd_c(b"", ["--no-check"])),
        ("tiny_1", b"X", _zstd_c(b"X", ["-3", "--check"])),
        ("tiny_17", rng.randbytes(17), _zstd_c(b"", ["-3"])),  # replaced below
        ("rle_300k", b"Z" * 300000, _zstd_c(b"Z" * 300000, ["-3", "--check"])),
        ("raw_rand_200k", rng.randbytes(200000), b""),  # replaced below
        ("skew_1stream", (b"aaaaabbbbcccdde" * 20 + b"0123456789") * 5, b""),
    ]
    # Fill exact zstd payloads for cases that generated fresh random bytes
    fixed_cases = []
    for name, raw, zst in dec_cases:
        if not zst or name == "tiny_17":
            args = ["-19", "--check"] if name == "skew_1stream" else ["-3", "--check"]
            zst = _zstd_c(raw, args)
        fixed_cases.append((name, raw, zst))

    for lvl in ["-1", "-3", "-9", "-19"]:
        _, zp = _zstd_file(zdir, f"text_{lvl[1:]}", text_250k, [lvl, "--check"])
        fixed_cases.append((f"text_file_{lvl[1:]}", text_250k, open(zp, "rb").read()))
        fixed_cases.append((f"text_stream_{lvl[1:]}_nock", text_250k, _zstd_c(text_250k, [lvl, "--no-check"])))

    f1 = _zstd_c(b"First frame payload " * 100, ["-3", "--check"])
    f2 = _zstd_c(text_250k[:40000], ["-9", "--no-check"])
    skip1 = struct.pack("<II", 0x184D2A50, 7) + b"SKIPME!"
    skip2 = struct.pack("<II", 0x184D2A5F, 0)
    fixed_cases.append(("multiframe", b"First frame payload " * 100 + text_250k[:40000], f1 + f2))
    fixed_cases.append(("skippable_multi", b"First frame payload " * 100 + text_250k[:40000], skip1 + f1 + skip2 + f2 + skip1))
    fixed_cases.append(("skippable_only", b"", skip1 + skip2))

    _, zp_bt = _zstd_file(zdir, "big_text", big_text, ["-3", "--check"])
    fixed_cases.append(("big_text_8mb", big_text, open(zp_bt, "rb").read()))
    _, zp_bb = _zstd_file(zdir, "big_bin", big_bin, ["-3", "--check"])
    fixed_cases.append(("big_bin_8mb", big_bin, open(zp_bb, "rb").read()))
    _, zp_l27 = _zstd_file(zdir, "long27", long_data, ["-3", "--long=27", "--check"])
    fixed_cases.append(("long27_17mb", long_data, open(zp_l27, "rb").read()))

    dec_lines = [
        _USE_HEADER,
        _FILE_IO_HELPERS,
        "fn check_dec(name: String, zpath: String, rpath: String) io -> Bool {",
        "  let z = zt_read_file(zpath)",
        "  let orig = zt_read_file(rpath)",
        "  let t0 = to_int(monotonic_ns())",
        "  let res = zstd_decompress(z, 0usize)",
        "  let t1 = to_int(monotonic_ns())",
        "  match res {",
        "    .ok(dec) {",
        "      if dec.len() != orig.len() {",
        "        println(\"FAIL \" + name + \" len\")",
        "        return false",
        "      }",
        "      if xxh64(dec, 0u64) != xxh64(orig, 0u64) {",
        "        println(\"FAIL \" + name + \" hash\")",
        "        return false",
        "      }",
        "      var i: USize = 0usize",
        "      let n = orig.len()",
        "      while i < n {",
        "        if dec[i] != orig[i] {",
        "          println(\"FAIL \" + name + \" byte\")",
        "          return false",
        "        }",
        "        i += 1usize",
        "      }",
        "      let dt = if t1 > t0 { t1 - t0 } else { 1 }",
        "      let mbps = to_int(n) * 1000 / dt",
        "      println(\"PASS \" + name + \" out=\" + String.from_u64(to_u64(n)) + \" MB/s=\" + String.from_int(mbps))",
        "      true",
        "    }",
        "    .err(e) {",
        "      println(\"FAIL \" + name + \" err=\" + e)",
        "      false",
        "    }",
        "  }",
        "}",
        "fn run_dec() io -> Bool {",
        "  var ok = true",
    ]
    for name, raw, zst in fixed_cases:
        rp = os.path.join(zdir, f"dc_{name}.raw")
        zp = os.path.join(zdir, f"dc_{name}.zst")
        with open(rp, "wb") as f:
            f.write(raw)
        with open(zp, "wb") as f:
            f.write(zst)
        dec_lines.append(f'  if !check_dec("{name}", "{zp}", "{rp}") {{ ok = false }}')
    dec_lines += [
        "  ok",
        "}",
        "fn main() io -> Unit {",
        "  let ok = run_dec()",
        "  let live = unsafe { heap_live_count() }",
        "  println(\"DEC_LIVE=\" + String.from_u64(to_u64(live)))",
        "  if ok && to_int(live) == 0 { println(\"DEC_ALL_OK\") }",
        "}",
    ]
    ok, out, err = build_and_run("zstd_decompress_corpus", "\n".join(dec_lines))
    dec_ok = ok and "DEC_ALL_OK" in out and "DEC_LIVE=0" in out
    detail = ""
    for line in out.splitlines():
        if "big_text_8mb" in line or "big_bin_8mb" in line or "long27_17mb" in line:
            detail += line.strip() + "; "
    record("decompress_corpus", dec_ok, detail.rstrip("; ") if dec_ok else (err or out))

    # ---- 3. Compressor round-trip (self + host zstd -d) ----
    comp_inputs = [
        ("empty", b""),
        ("one", b"A"),
        ("rle_200k", b"Q" * 200000),
        ("rand_150k", rng.randbytes(150000)),
        ("text_250k", text_250k),
        ("mixed", b"A" * 131072 + text_250k[:60000] + rng.randbytes(40000)),
        ("b255", b"x" * 255),
        ("b256", b"ab" * 128),
        ("b65792", (b"hello zstd! " * 6000)[:65792]),
    ]
    comp_lines = [
        _USE_HEADER,
        _FILE_IO_HELPERS,
        "fn comp_one(name: String, ip: String, o0: String, o3: String) io -> Bool {",
        "  let data = zt_read_file(ip)",
        "  let c0 = zstd_compress(data, 0)",
        "  let c3 = zstd_compress(data, 3)",
        "  let _ = zt_write_file(o0, c0)",
        "  let _ = zt_write_file(o3, c3)",
        "  let r0 = zstd_decompress(c0, 0usize)",
        "  match r0 {",
        "    .ok(d0) {",
        "      if d0.len() != data.len() || xxh64(d0, 0u64) != xxh64(data, 0u64) { return false }",
        "    }",
        "    .err(_) { return false }",
        "  }",
        "  let r3 = zstd_decompress(c3, 0usize)",
        "  match r3 {",
        "    .ok(d3) {",
        "      if d3.len() != data.len() || xxh64(d3, 0u64) != xxh64(data, 0u64) { return false }",
        "    }",
        "    .err(_) { return false }",
        "  }",
        "  true",
        "}",
        "fn run_comp() io -> Bool {",
        "  var ok = true",
    ]
    for name, raw in comp_inputs:
        ip = os.path.join(zdir, f"ci_{name}.raw")
        o0 = os.path.join(zdir, f"ci_{name}.l0.zst")
        o3 = os.path.join(zdir, f"ci_{name}.l3.zst")
        with open(ip, "wb") as f:
            f.write(raw)
        comp_lines.append(f'  if !comp_one("{name}", "{ip}", "{o0}", "{o3}") {{ ok = false }}')
    comp_lines += [
        "  ok",
        "}",
        "fn main() io -> Unit {",
        "  let ok = run_comp()",
        "  let live = unsafe { heap_live_count() }",
        "  println(\"COMP_LIVE=\" + String.from_u64(to_u64(live)))",
        "  if ok && to_int(live) == 0 { println(\"COMP_ALL_OK\") }",
        "}",
    ]
    ok, out, err = build_and_run("zstd_compress_roundtrip", "\n".join(comp_lines))
    comp_ok = ok and "COMP_ALL_OK" in out and "COMP_LIVE=0" in out
    if comp_ok:
        for name, raw in comp_inputs:
            for lvl in ("l0", "l3"):
                zp = os.path.join(zdir, f"ci_{name}.{lvl}.zst")
                p = subprocess.run(["zstd", "-d", "-q", "-c", zp], capture_output=True)
                if p.returncode != 0 or p.stdout != raw:
                    comp_ok = False
                    err = f"host zstd -d failed on {name}.{lvl}"
                    break
            if not comp_ok:
                break
    record("compress_and_host_zstd_d", comp_ok, f"{len(comp_inputs)*2} streams" if comp_ok else (err or out))

    # ---- 4. Hostile inputs + byte-by-byte truncations + 600 random mutations ----
    hostile = [
        (1, 0, b""),
        (1, 0, b"\x00\x00\x00\x00bad"),
        (1, 0, struct.pack("<I", 0xFD2FB528) + bytes([0x28, 0, 1, 0, 0])),
        (1, 0, struct.pack("<I", 0xFD2FB528) + bytes([0x21, 0x07, 0, 1, 0, 0])),
        (1, 0, struct.pack("<I", 0xFD2FB528) + bytes([0x23, 1, 0, 0, 0, 0, 1, 0, 0])),
        (1, 0, struct.pack("<I", 0xFD2FB528) + bytes([0x00, 0xFF, 1, 0, 0])),
        (1, 0, struct.pack("<IBQ", 0xFD2FB528, 0xE0, 0xFFFFFFFFFFFFFFFF) + bytes([1, 0, 0])),
        (1, 0, struct.pack("<II", 0x184D2A50, 0xFFFFFFFF) + b"abcd"),
        (1, 0, struct.pack("<IBB", 0xFD2FB528, 0x20, 0) + bytes([0x07, 0, 0])),
        (1, 0, struct.pack("<IBB", 0xFD2FB528, 0x00, 0x80) + struct.pack("<I", 1 | (1 << 1) | (131073 << 3))[:3] + b"A"),
        (1, 500, _zstd_c(b"abcdef" * 300, ["-3", "--no-check"])),
        (1, 500, _zstd_c(b"abcdef" * 300, ["-3", "--check"])),
    ]
    bad_ck = bytearray(_zstd_c(b"checksum test " * 50, ["-3", "--check"]))
    bad_ck[-1] ^= 0x01
    hostile.append((1, 0, bytes(bad_ck)))
    # Treeless first, repeat FSE first, bad RLE sym, bad FSE log, bad Huf weights, offset 0/oob
    t_blk = bytes([0x03 | (10 << 4), (10 >> 4) | (2 << 6), 0, 1, 1, 0])
    hostile.append((1, 0, struct.pack("<IBB", 0xFD2FB528, 0, 0x20) + struct.pack("<I", 1 | (2 << 1) | (len(t_blk) << 3))[:3] + t_blk))
    r_blk = bytes([0x20]) + b"abcd" + bytes([1, 0xFC, 1])
    hostile.append((1, 0, struct.pack("<IBB", 0xFD2FB528, 0, 0x20) + struct.pack("<I", 1 | (2 << 1) | (len(r_blk) << 3))[:3] + r_blk))
    h_blk = bytes([0x02 | (4 << 4), (4 >> 4) | (3 << 6), 0, 129, 0xC1, 1, 0])
    hostile.append((1, 0, struct.pack("<IBB", 0xFD2FB528, 0, 0x20) + struct.pack("<I", 1 | (2 << 1) | (len(h_blk) << 3))[:3] + h_blk))
    o_blk = bytes([0, 1, (1 << 6) | (1 << 4) | (1 << 2), 0, 1, 0, 3])
    hostile.append((1, 0, struct.pack("<IBB", 0xFD2FB528, 0, 0x20) + struct.pack("<I", 1 | (2 << 1) | (len(o_blk) << 3))[:3] + o_blk))

    seeds = [
        _zstd_c(b"Hello zstd fuzz! " * 25 + b"0123456789abcdef" * 8, ["-19", "--check"]),
        _zstd_c(text_250k[:6000], ["-3", "--check"]),
        _zstd_c(text_250k[:6000], ["-19", "--no-check"]),
        struct.pack("<II", 0x184D2A52, 4) + b"SKIP" + _zstd_c(text_250k[:1500], ["-3"]),
    ]
    fuzz_cases = list(hostile)
    for cut in range(len(seeds[0])):
        fuzz_cases.append((1, 0, seeds[0][:cut]))
    frng = random.Random(777777)
    for _ in range(600):
        b = bytearray(frng.choice(seeds))
        op = frng.randint(0, 5)
        if op == 0 and len(b) > 0:
            for _ in range(frng.randint(1, 4)):
                b[frng.randrange(len(b))] ^= 1 << frng.randrange(8)
        elif op == 1 and len(b) > 0:
            for _ in range(frng.randint(1, 6)):
                b[frng.randrange(len(b))] = frng.randrange(256)
        elif op == 2 and len(b) > 1:
            b = b[:frng.randrange(len(b))]
        elif op == 3 and len(b) > 4:
            a = frng.randrange(len(b))
            del b[a : min(len(b), a + frng.randint(1, 24))]
        elif op == 4:
            a = frng.randrange(len(b) + 1)
            b[a:a] = frng.randbytes(frng.randint(1, 12))
        else:
            b = bytearray(struct.pack("<I", 0xFD2FB528) + frng.randbytes(frng.randint(0, 96)))
        fuzz_cases.append((0, 1048576, bytes(b)))

    blob_p = os.path.join(zdir, "fuzz_blob.bin")
    with open(blob_p, "wb") as f:
        f.write(struct.pack("<I", len(fuzz_cases)))
        for flags, mo, payload in fuzz_cases:
            f.write(struct.pack("<III", flags, mo, len(payload)))
            f.write(payload)

    fuzz_src = _USE_HEADER + _FILE_IO_HELPERS + f"""
fn run_fuzz() io -> Bool {{
  let blob = zt_read_file("{blob_p}")
  if blob.len() < 4usize {{ return false }}
  let p = unsafe {{ addr_of(blob[0usize]) }}
  let cnt32 = unsafe {{ load_u32(p, 0usize) }}
  let cnt = to_usize(cnt32)
  var off: USize = 4usize
  var i: USize = 0usize
  var bad: USize = 0usize
  while i < cnt {{
    let flags = unsafe {{ load_u32(p, off) }}
    let mo32 = unsafe {{ load_u32(p, off + 4usize) }}
    let clen32 = unsafe {{ load_u32(p, off + 8usize) }}
    let mo = to_usize(mo32)
    let clen = to_usize(clen32)
    off += 12usize
    var inp: Bytes = Bytes.empty()
    var j: USize = 0usize
    while j < clen {{
      let bv = unsafe {{ load_u8(p, off + j) }}
      (inout inp).push(bv)
      j += 1usize
    }}
    off += clen
    let r = zstd_decompress(inp, mo)
    match r {{
      .ok(_) {{
        if (flags & 1u32) != 0u32 {{
          println("BAD_OK #" + String.from_u64(to_u64(i)))
          bad += 1usize
        }}
      }}
      .err(_) {{}}
    }}
    i += 1usize
  }}
  println("FUZZ_N=" + String.from_u64(to_u64(cnt)) + " BAD=" + String.from_u64(to_u64(bad)))
  bad == 0usize
}}

fn main() io -> Unit {{
  let ok = run_fuzz()
  let live = unsafe {{ heap_live_count() }}
  println("FUZZ_LIVE=" + String.from_u64(to_u64(live)))
  if ok && to_int(live) == 0 {{ println("FUZZ_ALL_OK") }}
}}
"""
    ok, out, err = build_and_run("zstd_hostile_fuzz", fuzz_src)
    fuzz_ok = ok and "FUZZ_ALL_OK" in out and "FUZZ_LIVE=0" in out
    record("hostile_trunc_fuzz", fuzz_ok, f"{len(fuzz_cases)} cases, 0 crashes, 0 leaks" if fuzz_ok else (err or out))

    # ---- 7. Reusable decoder APIs: multi-file reuse + error-then-valid ----
    reuse_src = _USE_HEADER + """
fn bytes_eq(ref x: Bytes, ref y: Bytes) -> Bool {
  if x.len() != y.len() { return false }
  var i = 0usize
  while i < x.len() {
    if x[i] != y[i] { return false }
    i += 1usize
  }
  true
}

fn run_reuse() io -> Bool {
  let a: Bytes = b"hello reusable zstd world hello hello hello ---- long payload for capacity0123456789"
  let b: Bytes = b"second file"
  let ca = zstd_compress(a, 3)
  let cb = zstd_compress(b, 3)
  var dec = ZstdDecoder.new()
  var out: Bytes = Bytes.empty()
  match dec.decompress_into(ca, 1048576usize, inout out) {
    .ok(_) {}
    .err(_) { return false }
  }
  if !bytes_eq(out, a) { return false }
  let cap1 = out.capacity()
  let bad: Bytes = b"not a zstd frame at all........"
  match dec.decompress_into(bad, 1048576usize, inout out) {
    .ok(_) { return false }
    .err(_) {}
  }
  if !bytes_eq(out, a) { return false }
  match dec.decompress_into(cb, 1048576usize, inout out) {
    .ok(_) {}
    .err(_) { return false }
  }
  if !bytes_eq(out, b) { return false }
  if out.capacity() != cap1 { return false }
  match dec.decompress_into(ca, 1048576usize, inout out) {
    .ok(_) {}
    .err(_) { return false }
  }
  if !bytes_eq(out, a) { return false }
  let gz = gzip_compress(a, 6)
  match gzip_decompress_into(gz, 1048576usize, inout out) {
    .ok(_) {}
    .err(_) { return false }
  }
  if !bytes_eq(out, a) { return false }
  if out.capacity() != cap1 { return false }
  true
}

fn main() io -> Unit {
  let ok = run_reuse()
  let live = unsafe { heap_live_count() }
  println("REUSE_LIVE=" + String.from_u64(to_u64(live)))
  if ok && to_int(live) == 0 { println("REUSE_OK") }
}
"""
    ok, out, err = build_and_run("zstd_decoder_reuse", reuse_src)
    record("zstd_decoder_reuse", ok and "REUSE_OK" in out and "REUSE_LIVE=0" in out, err or out.strip())

    return passed, failed




# =========================================================================
# Section 4: std.archive TAR + ZIP + Safe Extraction (embedded test_archive)
# =========================================================================

SWEAT_IO_HELPERS = """use std.io (println)
use std.rt (syscall, heap_alloc, heap_free, heap_live_count, str_ptr, str_len, str_from_parts, load_u8, store_u8, addr_of, ptr_from_int, int_from_ptr, to_u8, to_u16, to_u32, to_u64, to_usize, to_int)
@cfg(all(target_arch = "aarch64", not(target_os = "macos")))
const SYS_OPENAT: Int = 56
@cfg(not(all(target_arch = "aarch64", not(target_os = "macos"))))
const SYS_OPENAT: Int = 257
@cfg(all(target_arch = "aarch64", not(target_os = "macos")))
const SYS_READ: Int = 63
@cfg(not(all(target_arch = "aarch64", not(target_os = "macos"))))
const SYS_READ: Int = 0
@cfg(all(target_arch = "aarch64", not(target_os = "macos")))
const SYS_WRITE: Int = 64
@cfg(not(all(target_arch = "aarch64", not(target_os = "macos"))))
const SYS_WRITE: Int = 1
@cfg(all(target_arch = "aarch64", not(target_os = "macos")))
const SYS_CLOSE: Int = 57
@cfg(not(all(target_arch = "aarch64", not(target_os = "macos"))))
const SYS_CLOSE: Int = 3
@cfg(all(target_arch = "aarch64", not(target_os = "macos")))
const SYS_FCNTL: Int = 25
@cfg(not(all(target_arch = "aarch64", not(target_os = "macos"))))
const SYS_FCNTL: Int = 72

fn t_cstr(s: String) unsafe -> RawPtr {
  let n = str_len(s)
  let p = heap_alloc(n + 1usize)
  let sp = str_ptr(s)
  var i: USize = 0usize
  while i < n {
    store_u8(p, i, load_u8(sp, i))
    i += 1usize
  }
  store_u8(p, n, 0u8)
  p
}

fn t_read_file(path: String) io -> Bytes {
  var out: Bytes = Bytes.empty()
  let cp = unsafe { t_cstr(path) }
  let fd = unsafe { syscall(SYS_OPENAT, -100, cp, 524288, 0) }
  unsafe { heap_free(cp) }
  if fd < 0 {
    return out
  }
  let buf = unsafe { heap_alloc(65536usize) }
  loop {
    let n = unsafe { syscall(SYS_READ, fd, buf, 65536) }
    if n <= 0 {
      break
    }
    let nu = to_usize(n)
    var i: USize = 0usize
    while i < nu {
      let b = unsafe { load_u8(buf, i) }
      (inout out).push(b)
      i += 1usize
    }
  }
  unsafe {
    heap_free(buf)
    let _ = syscall(SYS_CLOSE, fd, 0, 0)
  }
  out
}

fn t_write_file(path: String, ref data: Bytes) io -> Bool {
  let cp = unsafe { t_cstr(path) }
  let fd = unsafe { syscall(SYS_OPENAT, -100, cp, 1 | 64 | 512 | 524288, 420) }
  unsafe { heap_free(cp) }
  if fd < 0 {
    return false
  }
  let n = data.len()
  var off: USize = 0usize
  var ok = true
  if n > 0usize {
    let p = unsafe { addr_of(data[0usize]) }
    while off < n {
      let w = unsafe { syscall(SYS_WRITE, fd, ptr_from_int(int_from_ptr(p) + off), n - off) }
      if w <= 0 {
        ok = false
        break
      }
      off += to_usize(w)
    }
  }
  let _ = unsafe { syscall(SYS_CLOSE, fd, 0, 0) }
  ok
}

fn t_hex32(v: U32) -> String {
  let hx = "0123456789abcdef"
  var s = ""
  var i: U32 = 0u32
  while i < 8u32 {
    let nib = (v >> (28u32 - i * 4u32)) & 15u32
    s = s + hx.slice(to_usize(nib), to_usize(nib) + 1usize)
    i += 1u32
  }
  s
}

fn t_kind_str(k: TarKind) -> String {
  match k {
    .file { "file" }
    .dir { "dir" }
    .symlink { "symlink" }
    .hardlink { "hardlink" }
    .other { "other" }
  }
}
"""


def _sw_str(s: str) -> str:
    """Escape a Python str into a Sweat string literal."""
    out = ['"']
    for ch in s:
        if ch == "\\":
            out.append("\\\\")
        elif ch == '"':
            out.append('\\"')
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def _make_raw_tar_header(
    name: bytes,
    size: int = 0,
    mode: int = 0o644,
    mtime: int = 1700000000,
    typeflag: bytes = b"0",
    linkname: bytes = b"",
    magic: bytes = b"ustar\x00",
    version: bytes = b"00",
    prefix: bytes = b"",
    base256_size: bool = False,
    base256_mtime: bool = False,
    signed_checksum: bool = False,
) -> bytes:
    hdr = bytearray(512)
    hdr[0 : min(len(name), 100)] = name[:100]
    hdr[100:108] = f"{mode:07o}\x00".encode("ascii")
    hdr[108:116] = b"0000000\x00"
    hdr[116:124] = b"0000000\x00"
    if base256_size:
        b = size.to_bytes(11, "big")
        hdr[124:136] = bytes([0x80]) + b
    else:
        hdr[124:136] = f"{size:011o}\x00".encode("ascii")
    if base256_mtime:
        if mtime < 0:
            b = (mtime & ((1 << 88) - 1)).to_bytes(11, "big")
            hdr[136:148] = bytes([0xFF]) + b
        else:
            b = mtime.to_bytes(11, "big")
            hdr[136:148] = bytes([0x80]) + b
    else:
        hdr[136:148] = f"{mtime:011o}\x00".encode("ascii")
    hdr[148:156] = b"        "
    hdr[156:157] = typeflag
    hdr[157 : 157 + min(len(linkname), 100)] = linkname[:100]
    hdr[257 : 257 + len(magic)] = magic
    hdr[263 : 263 + len(version)] = version
    hdr[345 : 345 + min(len(prefix), 155)] = prefix[:155]
    csum = sum(memoryview(hdr).cast("b")) if signed_checksum else sum(hdr)
    hdr[148:156] = f"{csum:06o}\x00 ".encode("ascii")
    return bytes(hdr)


def _pad512(data: bytes) -> bytes:
    rem = len(data) % 512
    return data if rem == 0 else data + b"\x00" * (512 - rem)


def _tar_entry_raw(hdr: bytes, payload: bytes = b"") -> bytes:
    return hdr + _pad512(payload)


def _build_malicious_tar(entries_spec) -> bytes:
    """entries_spec: list of (name_bytes, typeflag_bytes, linkname_bytes, payload_bytes, mode, use_pax)"""
    buf = bytearray()
    for name, tf, link, payload, mode, use_pax in entries_spec:
        if use_pax:
            pax = bytearray()
            for k, v in [(b"path", name), (b"linkpath", link)]:
                if v:
                    body = b" " + k + b"=" + v + b"\n"
                    est = len(str(len(body))) + len(body)
                    while len(str(est)) + len(body) != est:
                        est = len(str(est)) + len(body)
                    pax.extend(str(est).encode() + body)
            buf.extend(_tar_entry_raw(_make_raw_tar_header(b"PaxHeader", size=len(pax), typeflag=b"x"), bytes(pax)))
            buf.extend(_tar_entry_raw(_make_raw_tar_header(b"entry", size=len(payload), mode=mode, typeflag=tf), payload))
        else:
            buf.extend(_tar_entry_raw(_make_raw_tar_header(name, size=len(payload), mode=mode, typeflag=tf, linkname=link), payload))
    buf.extend(b"\x00" * 1024)
    return bytes(buf)


def _build_raw_zip(entries) -> bytes:
    """entries: list of (name_bytes, method, payload_bytes, uncomp_size_override, crc_override, ext_attr, flags)"""
    out = bytearray()
    cd = bytearray()
    for name, method, comp_payload, uncomp_ov, crc_ov, ext_attr, flags in entries:
        loff = len(out)
        comp_sz = len(comp_payload)
        uncomp_sz = comp_sz if uncomp_ov is None else uncomp_ov
        crc = (zlib.crc32(comp_payload) & 0xFFFFFFFF) if crc_ov is None else crc_ov
        out.extend(struct.pack("<IHHHHHIIIHH", 0x04034B50, 20, flags, method, 0, 33, crc, comp_sz, uncomp_sz, len(name), 0))
        out.extend(name)
        out.extend(comp_payload)
        cd.extend(
            struct.pack(
                "<IHHHHHHIIIHHHHHII",
                0x02014B50,
                (3 << 8) | 20,
                20,
                flags,
                method,
                0,
                33,
                crc,
                comp_sz,
                uncomp_sz,
                len(name),
                0,
                0,
                0,
                0,
                ext_attr,
                loff,
            )
        )
        cd.extend(name)
    cd_off = len(out)
    out.extend(cd)
    cd_sz = len(cd)
    out.extend(struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, len(entries), len(entries), cd_sz, cd_off, 0))
    return bytes(out)


def test_archive(build_and_run, td):
    td = str(td)
    ar_td = os.path.join(td, "archive_suite")
    if os.path.exists(ar_td):
        shutil.rmtree(ar_td)
    os.makedirs(ar_td, exist_ok=True)

    passed = 0
    failed = 0

    def check(cond, msg):
        nonlocal passed, failed
        if cond:
            passed += 1
            print(f"  [PASS] {msg}")
        else:
            failed += 1
            print(f"  [FAIL] {msg}")

    # =========================================================================
    # 1. TAR interop (Python -> Sweat and Sweat -> Python)
    # =========================================================================
    print("== 1. TAR interop (USTAR / GNU / PAX / base-256 / bidirectional) ==")

    long_dir = "deep_" + ("segment_" * 15)  # > 120 bytes
    long_file = long_dir + "/file_" + ("x" * 90) + ".txt"
    long_link_target = "target_" + ("y" * 130) + ".bin"
    utf8_name = "dir_utf8/café_日本語_🚀.txt"
    bin_payload = bytes(range(256)) * 5 + b"tail-bytes"

    # 1a. Python USTAR tar
    ustar_path = os.path.join(ar_td, "py_ustar.tar")
    with tarfile.open(ustar_path, "w", format=tarfile.USTAR_FORMAT) as tf:
        d = tarfile.TarInfo("sub")
        d.type = tarfile.DIRTYPE
        d.mode = 0o755
        d.mtime = 1700000123
        tf.addfile(d)

        f = tarfile.TarInfo("sub/hello.bin")
        f.size = len(bin_payload)
        f.mode = 0o644
        f.mtime = 1700000456
        tf.addfile(f, io.BytesIO(bin_payload))

        # USTAR prefix split (> 100 chars total, prefix <= 155, name <= 100)
        ustar_long = ("p" * 60) + "/" + ("q" * 60)
        f2 = tarfile.TarInfo(ustar_long)
        f2.size = 5
        f2.mode = 0o600
        tf.addfile(f2, io.BytesIO(b"ustar"))

        sl = tarfile.TarInfo("sub/lnk")
        sl.type = tarfile.SYMTYPE
        sl.linkname = "hello.bin"
        tf.addfile(sl)

        hl = tarfile.TarInfo("sub/hlnk")
        hl.type = tarfile.LNKTYPE
        hl.linkname = "sub/hello.bin"
        tf.addfile(hl)

    # 1b. Python GNU tar (long name 'L', long link 'K', negative base-256 mtime)
    gnu_path = os.path.join(ar_td, "py_gnu.tar")
    with tarfile.open(gnu_path, "w", format=tarfile.GNU_FORMAT) as tf:
        f = tarfile.TarInfo(long_file)
        f.size = 11
        f.mode = 0o640
        f.mtime = -86400  # forces GNU base-256 negative mtime
        tf.addfile(f, io.BytesIO(b"gnu-payload"))

        sl = tarfile.TarInfo("gnu_long_symlink")
        sl.type = tarfile.SYMTYPE
        sl.linkname = long_link_target
        tf.addfile(sl)

    # 1c. Python PAX tar (long path, long linkpath, UTF-8, global 'g' + per-file 'x', base-256 size)
    pax_path = os.path.join(ar_td, "py_pax.tar")
    with tarfile.open(pax_path, "w", format=tarfile.PAX_FORMAT, pax_headers={"comment": "global-test"}) as tf:
        f = tarfile.TarInfo(long_file)
        f.size = len(bin_payload)
        f.mode = 0o644
        f.mtime = 1712345678
        tf.addfile(f, io.BytesIO(bin_payload))

        f2 = tarfile.TarInfo(utf8_name)
        f2.size = 7
        f2.mode = 0o644
        tf.addfile(f2, io.BytesIO(b"utf8-ok"))

        sl = tarfile.TarInfo("pax_lnk")
        sl.type = tarfile.SYMTYPE
        sl.linkname = long_link_target
        tf.addfile(sl)

    # 1d. Raw tar with base-256 positive size + negative base-256 mtime + global PAX 'g' path/size + bad checksum
    b256_path = os.path.join(ar_td, "py_b256.tar")
    b256_data = b"base256-data-ok!"
    raw_b256 = (
        _tar_entry_raw(
            _make_raw_tar_header(b"b256.bin", size=len(b256_data), mtime=-123456, base256_size=True, base256_mtime=True),
            b256_data,
        )
        + b"\x00" * 1024
    )
    open(b256_path, "wb").write(raw_b256)

    # Global PAX 'g' setting path/size + per-file 'x' overriding path
    gpax_path = os.path.join(ar_td, "py_gpax.tar")
    g_rec = b"16 path=g_name\n"  # wait compute exact len
    def _pax_rec(k: bytes, v: bytes) -> bytes:
        body = b" " + k + b"=" + v + b"\n"
        est = len(str(len(body))) + len(body)
        while len(str(est)) + len(body) != est:
            est = len(str(est)) + len(body)
        return str(est).encode() + body

    g_blob = _pax_rec(b"path", b"from_global.txt") + _pax_rec(b"size", b"5")
    x_blob = _pax_rec(b"path", b"from_x_override.txt") + _pax_rec(b"size", b"4")
    gpax_raw = (
        _tar_entry_raw(_make_raw_tar_header(b"GlobalPax", size=len(g_blob), mtime=0, typeflag=b"g"), g_blob)
        + _tar_entry_raw(_make_raw_tar_header(b"ignored1", size=0, mtime=0, typeflag=b"0"), b"12345")
        + _tar_entry_raw(_make_raw_tar_header(b"PerFilePax", size=len(x_blob), mtime=0, typeflag=b"x"), x_blob)
        + _tar_entry_raw(_make_raw_tar_header(b"ignored2", size=0, mtime=0, typeflag=b"0"), b"abcd")
        + _tar_entry_raw(_make_raw_tar_header(b"ignored3", size=0, mtime=0, typeflag=b"0"), b"67890")
        + b"\x00" * 1024
    )
    open(gpax_path, "wb").write(gpax_raw)

    # Some legacy writers sum signed bytes. Exercise both sides of the checksum field.
    signed_path = os.path.join(ar_td, "signed.tar")
    signed_hdr = _make_raw_tar_header("café".encode(), typeflag=b"2",
                                      linkname="été".encode(), signed_checksum=True)
    with open(signed_path, "wb") as output:
        output.write(signed_hdr + b"\x00" * 1024)

    # Bad checksum tar
    bad_csum_path = os.path.join(ar_td, "bad_csum.tar")
    bad_hdr = bytearray(_make_raw_tar_header(b"bad.txt", size=3))
    bad_hdr[0] ^= 0x01
    open(bad_csum_path, "wb").write(bytes(bad_hdr) + _pad512(b"abc") + b"\x00" * 1024)

    # Sweat output tar path
    sw_tar_out = os.path.join(ar_td, "sw_created.tar")
    sw_empty_tar = os.path.join(ar_td, "sw_empty.tar")

    tar_src = SWEAT_IO_HELPERS + f"""
fn dump_tar(tag: String, path: String) io -> Unit {{
  let raw = t_read_file(path)
  let tr = TarReader.new(raw)
  match tr.entries() {{
    .ok(es) {{
      println(tag + ":OK:" + String.from_int(to_int(es.len())))
      var i: USize = 0usize
      while i < es.len() {{
        let e = es[i]
        let hc = t_hex32(crc32(e.data))
        println(tag + ":E:" + e.name + "|" + t_kind_str(e.kind) + "|" + String.from_u64(e.size) + "|" + String.from_int(e.mtime) + "|" + e.link_name + "|" + hc)
        i += 1usize
      }}
    }}
    .err(err) {{
      println(tag + ":ERR:" + err)
    }}
  }}
}}

fn write_sw_tars() io -> Unit {{
  var tw = TarWriter.new()
  (inout tw).add_dir("mydir", 493u32)
  let d1 = "hello from sweat tar".as_bytes()
  (inout tw).add_file("mydir/short.txt", d1, 420u32)
  var bin: Bytes = Bytes.empty()
  var i: USize = 0usize
  while i < 1024usize {{
    (inout bin).push(to_u8((i * 37usize + 13usize) & 255usize))
    i += 1usize
  }}
  (inout tw).add_file({_sw_str(long_file)}, bin, 420u32)
  (inout tw).add_file({_sw_str(utf8_name)}, "sweat-utf8".as_bytes(), 420u32)
  (inout tw).add_file("mydir/empty.txt", Bytes.empty(), 420u32)
  (inout tw).add_symlink("mydir/slink", {_sw_str(long_link_target)})
  (inout tw).add_hardlink("mydir/hlink", "mydir/short.txt")
  let tbytes = (inout tw).finish()
  let _ = t_write_file({_sw_str(sw_tar_out)}, tbytes)

  var tw2 = TarWriter.new()
  let ebytes = (inout tw2).finish()
  let _ = t_write_file({_sw_str(sw_empty_tar)}, ebytes)
}}

fn run_all() io -> Unit {{
  dump_tar("USTAR", {_sw_str(ustar_path)})
  dump_tar("GNU", {_sw_str(gnu_path)})
  dump_tar("PAX", {_sw_str(pax_path)})
  dump_tar("B256", {_sw_str(b256_path)})
  dump_tar("GPAX", {_sw_str(gpax_path)})
  dump_tar("SIGNED", {_sw_str(signed_path)})
  dump_tar("BADCSUM", {_sw_str(bad_csum_path)})
  write_sw_tars()
}}

fn main() io -> Unit {{
  run_all()
  println("LIVE:" + String.from_int(to_int(heap_live_count())))
}}
"""
    ok, out, err = build_and_run("ar_tar_interop", tar_src)
    check(ok, f"tar interop build+run ok (err={err})")
    if ok:
        lines = [ln for ln in out.strip().splitlines() if ln]
        bin_crc = f"{zlib.crc32(bin_payload) & 0xFFFFFFFF:08x}"
        check("USTAR:OK:5" in lines, "Python USTAR entry count == 5")
        check(f"USTAR:E:sub/hello.bin|file|{len(bin_payload)}|1700000456||{bin_crc}" in lines, "Python USTAR binary file + CRC + mtime")
        check(f"USTAR:E:{('p'*60)+'/'+('q'*60)}|file|5|0||{zlib.crc32(b'ustar')&0xffffffff:08x}" in lines, "Python USTAR prefix join >100B")
        check("USTAR:E:sub/lnk|symlink|0|0|hello.bin|00000000" in lines, "Python USTAR symlink")
        check("USTAR:E:sub/hlnk|hardlink|0|0|sub/hello.bin|00000000" in lines, "Python USTAR hardlink")

        check("GNU:OK:2" in lines, "Python GNU entry count == 2")
        check(f"GNU:E:{long_file}|file|11|-86400||{zlib.crc32(b'gnu-payload')&0xffffffff:08x}" in lines, "Python GNU 'L' long name + negative base-256 mtime")
        check(f"GNU:E:gnu_long_symlink|symlink|0|0|{long_link_target}|00000000" in lines, "Python GNU 'K' long linkname")

        check("PAX:OK:3" in lines, "Python PAX entry count == 3")
        check(f"PAX:E:{long_file}|file|{len(bin_payload)}|1712345678||{bin_crc}" in lines, "Python PAX long path + payload")
        check(f"PAX:E:{utf8_name}|file|7|0||{zlib.crc32(b'utf8-ok')&0xffffffff:08x}" in lines, "Python PAX UTF-8 path")
        check(f"PAX:E:pax_lnk|symlink|0|0|{long_link_target}|00000000" in lines, "Python PAX long linkpath")

        check(f"B256:E:b256.bin|file|{len(b256_data)}|-123456||{zlib.crc32(b256_data)&0xffffffff:08x}" in lines, "TAR base-256 positive size + negative mtime")
        check("GPAX:OK:3" in lines, "TAR global PAX 'g' + per-file 'x' count == 3")
        check(f"GPAX:E:from_global.txt|file|5|0||{zlib.crc32(b'12345')&0xffffffff:08x}" in lines, "TAR global PAX 'g' applies to entry 1")
        check(f"GPAX:E:from_x_override.txt|file|4|0||{zlib.crc32(b'abcd')&0xffffffff:08x}" in lines, "TAR per-file PAX 'x' overrides 'g'")
        check(f"GPAX:E:from_global.txt|file|5|0||{zlib.crc32(b'67890')&0xffffffff:08x}" in lines, "TAR global PAX 'g' persists after 'x'")
        check("SIGNED:E:café|symlink|0|1700000000|été|00000000" in lines, "TAR legacy signed checksum")
        check(any(ln.startswith("BADCSUM:ERR:") for ln in lines), "TAR bad checksum rejected")
        check("LIVE:0" in lines, "TAR interop heap_live_count() == 0")

        # Verify Sweat-created TARs in Python tarfile
        with tarfile.open(sw_tar_out, "r:") as tf:
            ms = tf.getmembers()
            by_name = {m.name: m for m in ms}
            check(len(ms) == 7, f"Sweat->Python TAR member count == 7 (got {len(ms)})")
            check("mydir" in by_name and by_name["mydir"].isdir(), "Sweat->Python TAR dir")
            check(tf.extractfile("mydir/short.txt").read() == b"hello from sweat tar", "Sweat->Python TAR short file")
            exp_bin = bytes(((i * 37 + 13) & 255) for i in range(1024))
            check(long_file in by_name and tf.extractfile(long_file).read() == exp_bin, "Sweat->Python TAR PAX long name + binary")
            check(utf8_name in by_name and tf.extractfile(utf8_name).read() == b"sweat-utf8", "Sweat->Python TAR PAX UTF-8 name")
            check("mydir/empty.txt" in by_name and tf.extractfile("mydir/empty.txt").read() == b"", "Sweat->Python TAR empty file")
            check("mydir/slink" in by_name and by_name["mydir/slink"].issym() and by_name["mydir/slink"].linkname == long_link_target, "Sweat->Python TAR PAX long symlink")
            check("mydir/hlink" in by_name and by_name["mydir/hlink"].islnk() and by_name["mydir/hlink"].linkname == "mydir/short.txt", "Sweat->Python TAR hardlink")
        with tarfile.open(sw_empty_tar, "r:") as tf:
            check(len(tf.getmembers()) == 0, "Sweat->Python empty TAR")

    # =========================================================================
    # 2. ZIP interop (Python -> Sweat and Sweat -> Python)
    # =========================================================================
    print("== 2. ZIP interop (Stored / Deflate / ZIP64 / Data Descriptors / UTF-8) ==")

    rep_text = (b"The quick brown fox jumps over the lazy dog. 0123456789\n" * 200)
    incomp = bytes((i * 197 + 41) & 255 for i in range(512))  # pseudo-random

    # 2a. Standard Python ZIP (stored + deflate + UTF-8 + dir + empty + comment)
    py_zip_std = os.path.join(ar_td, "py_std.zip")
    with zipfile.ZipFile(py_zip_std, "w") as zf:
        zf.comment = b"archive-comment-12345"
        zf.writestr("sub/", b"", compress_type=zipfile.ZIP_STORED)
        zf.writestr("sub/stored.bin", bin_payload, compress_type=zipfile.ZIP_STORED)
        zf.writestr("sub/deflated.txt", rep_text, compress_type=zipfile.ZIP_DEFLATED)
        zf.writestr(utf8_name, b"zip-utf8-body", compress_type=zipfile.ZIP_DEFLATED)
        zf.writestr("empty.txt", b"", compress_type=zipfile.ZIP_DEFLATED)

    # 2b. Python ZIP64 with force_zip64=True AND real ZIP64 EOCD/Locator via ZIP64_LIMIT
    py_zip64 = os.path.join(ar_td, "py_zip64.zip")
    old_lim = zipfile.ZIP64_LIMIT
    try:
        zipfile.ZIP64_LIMIT = 64
        with zipfile.ZipFile(py_zip64, "w") as zf:
            with zf.open("z64_stored.bin", "w", force_zip64=True) as f:
                f.write(bin_payload)
            zi_def = zipfile.ZipInfo("z64_deflate.txt")
            zi_def.compress_type = zipfile.ZIP_DEFLATED
            with zf.open(zi_def, "w", force_zip64=True) as f:
                f.write(rep_text)
            zf.writestr("z64_small.txt", b"small-after-z64", compress_type=zipfile.ZIP_STORED)
    finally:
        zipfile.ZIP64_LIMIT = old_lim

    # 2c. Python ZIP written to a NON-SEEKABLE stream (forces bit 3 Data Descriptors!)
    class _NonSeekable(io.RawIOBase):
        def __init__(self):
            self.buf = bytearray()
        def writable(self):
            return True
        def seekable(self):
            return False
        def write(self, b):
            self.buf.extend(b)
            return len(b)

    py_zip_dd = os.path.join(ar_td, "py_dd.zip")
    ns = _NonSeekable()
    with zipfile.ZipFile(ns, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("dd_deflate.txt", rep_text)
        zf.writestr("dd_stored.bin", bin_payload, compress_type=zipfile.ZIP_STORED)
        with zf.open("dd_z64.txt", "w", force_zip64=True) as f:
            f.write(b"streamed-zip64-dd-" * 100)
    open(py_zip_dd, "wb").write(bytes(ns.buf))

    # 2d. Bad CRC ZIP
    py_zip_badcrc = os.path.join(ar_td, "py_badcrc.zip")
    open(py_zip_badcrc, "wb").write(
        _build_raw_zip([(b"bad.txt", 0, b"hello", None, 0x12345678, (0o100644 << 16), 0x0800)])
    )

    sw_zip_out = os.path.join(ar_td, "sw_created.zip")
    sw_zip64_out = os.path.join(ar_td, "sw_zip64.zip")
    sw_zip_empty = os.path.join(ar_td, "sw_empty.zip")

    zip_src = SWEAT_IO_HELPERS + f"""
fn dump_zip(tag: String, path: String) io -> Unit {{
  let raw = t_read_file(path)
  match ZipReader.new(raw) {{
    .ok(zr) {{
      let es = zr.entries()
      println(tag + ":OK:" + String.from_int(to_int(es.len())))
      var i: USize = 0usize
      while i < es.len() {{
        let e = es[i]
        match zr.read_entry(i) {{
          .ok(d) {{
            let hc = t_hex32(crc32(d))
            println(tag + ":E:" + e.name + "|m=" + String.from_int(to_int(e.method)) + "|u=" + String.from_u64(e.uncompressed_size) + "|d=" + String.from_bool(e.is_dir) + "|" + hc)
          }}
          .err(err) {{
            println(tag + ":RERR:" + e.name + ":" + err)
          }}
        }}
        i += 1usize
      }}
    }}
    .err(err) {{
      println(tag + ":ERR:" + err)
    }}
  }}
}}

fn write_sw_zips() io -> Unit {{
  var zw = ZipWriter.new()
  (inout zw).add_dir("folder")
  var rep: Bytes = Bytes.empty()
  var i: USize = 0usize
  while i < 4000usize {{
    (inout rep).push(to_u8(65usize + (i % 13usize)))
    i += 1usize
  }}
  (inout zw).add_file("folder/compressible.txt", rep, 6)
  /* Tiny / incompressible -> ZipWriter must choose stored (method 0) */
  (inout zw).add_file("folder/tiny.txt", "abc".as_bytes(), 6)
  (inout zw).add_file("folder/empty.txt", Bytes.empty(), 6)
  (inout zw).add_file({_sw_str(utf8_name)}, "zip-utf8-from-sweat".as_bytes(), 6)
  (inout zw).add_file("folder/stored_lvl0.txt", rep, 0)
  let zb = (inout zw).finish()
  let _ = t_write_file({_sw_str(sw_zip_out)}, zb)

  var zw64 = ZipWriter.new()
  (inout zw64).set_force_zip64(true)
  (inout zw64).add_file("z64_rep.txt", rep, 6)
  (inout zw64).add_file("z64_raw.txt", "hello-z64".as_bytes(), 0)
  let zb64 = (inout zw64).finish()
  let _ = t_write_file({_sw_str(sw_zip64_out)}, zb64)

  var zwe = ZipWriter.new()
  let zbe = (inout zwe).finish()
  let _ = t_write_file({_sw_str(sw_zip_empty)}, zbe)
}}

fn run_all() io -> Unit {{
  dump_zip("STD", {_sw_str(py_zip_std)})
  dump_zip("Z64", {_sw_str(py_zip64)})
  dump_zip("DD", {_sw_str(py_zip_dd)})
  dump_zip("BADCRC", {_sw_str(py_zip_badcrc)})
  write_sw_zips()
}}

fn main() io -> Unit {{
  run_all()
  println("LIVE:" + String.from_int(to_int(heap_live_count())))
}}
"""
    ok, out, err = build_and_run("ar_zip_interop", zip_src)
    check(ok, f"zip interop build+run ok (err={err})")
    if ok:
        lines = [ln for ln in out.strip().splitlines() if ln]
        bin_crc = f"{zlib.crc32(bin_payload) & 0xFFFFFFFF:08x}"
        rep_crc = f"{zlib.crc32(rep_text) & 0xFFFFFFFF:08x}"
        dd64_crc = f"{zlib.crc32(b'streamed-zip64-dd-' * 100) & 0xFFFFFFFF:08x}"

        check("STD:OK:5" in lines, "Python std ZIP entry count == 5 (with comment)")
        check(f"STD:E:sub/stored.bin|m=0|u={len(bin_payload)}|d=false|{bin_crc}" in lines, "Python std ZIP stored entry")
        check(f"STD:E:sub/deflated.txt|m=8|u={len(rep_text)}|d=false|{rep_crc}" in lines, "Python std ZIP deflated entry")
        check(f"STD:E:{utf8_name}|m=8|u=13|d=false|{zlib.crc32(b'zip-utf8-body')&0xffffffff:08x}" in lines, "Python std ZIP UTF-8 filename")
        check("STD:E:empty.txt|m=8|u=0|d=false|00000000" in lines, "Python std ZIP empty deflated entry")

        check("Z64:OK:3" in lines, "Python ZIP64 (EOCD+Locator+Extra) entry count == 3")
        check(f"Z64:E:z64_stored.bin|m=0|u={len(bin_payload)}|d=false|{bin_crc}" in lines, "Python ZIP64 stored entry")
        check(f"Z64:E:z64_deflate.txt|m=8|u={len(rep_text)}|d=false|{rep_crc}" in lines, "Python ZIP64 deflated entry")
        check(f"Z64:E:z64_small.txt|m=0|u=15|d=false|{zlib.crc32(b'small-after-z64')&0xffffffff:08x}" in lines, "Python ZIP64 small entry with 64-bit offset")

        check("DD:OK:3" in lines, "Python non-seekable Data Descriptor ZIP entry count == 3")
        check(f"DD:E:dd_deflate.txt|m=8|u={len(rep_text)}|d=false|{rep_crc}" in lines, "Python Data Descriptor deflated entry")
        check(f"DD:E:dd_stored.bin|m=0|u={len(bin_payload)}|d=false|{bin_crc}" in lines, "Python Data Descriptor stored entry")
        check(f"DD:E:dd_z64.txt|m=8|u=1800|d=false|{dd64_crc}" in lines, "Python Data Descriptor + ZIP64 entry")

        check(any(ln.startswith("BADCRC:RERR:bad.txt:") for ln in lines), "ZIP bad CRC-32 rejected")
        check("LIVE:0" in lines, "ZIP interop heap_live_count() == 0")

        # Verify Sweat-created ZIPs in Python zipfile
        exp_rep = bytes(65 + (i % 13) for i in range(4000))
        with zipfile.ZipFile(sw_zip_out, "r") as zf:
            check(zf.testzip() is None, "Sweat->Python ZIP testzip() CRC pass")
            infos = {zi.filename: zi for zi in zf.infolist()}
            check(infos["folder/compressible.txt"].compress_type == zipfile.ZIP_DEFLATED, "Sweat ZipWriter compresses compressible file")
            check(zf.read("folder/compressible.txt") == exp_rep, "Sweat->Python ZIP deflated content exact")
            check(infos["folder/tiny.txt"].compress_type == zipfile.ZIP_STORED, "Sweat ZipWriter chooses stored when deflate doesn't shrink")
            check(zf.read("folder/tiny.txt") == b"abc", "Sweat->Python ZIP tiny stored content")
            check(zf.read("folder/empty.txt") == b"", "Sweat->Python ZIP empty file")
            check((infos[utf8_name].flag_bits & 0x0800) != 0, "Sweat->Python ZIP sets UTF-8 flag (bit 11)")
            check(zf.read(utf8_name) == b"zip-utf8-from-sweat", "Sweat->Python ZIP UTF-8 filename + content")
            check(infos["folder/stored_lvl0.txt"].compress_type == zipfile.ZIP_STORED, "Sweat ZipWriter level=0 chooses stored")
            check(zf.read("folder/stored_lvl0.txt") == exp_rep, "Sweat->Python ZIP level=0 content")

        with zipfile.ZipFile(sw_zip64_out, "r") as zf:
            check(zf.testzip() is None, "Sweat->Python ZIP64 testzip() CRC pass")
            check(zf.read("z64_rep.txt") == exp_rep, "Sweat->Python ZIP64 deflated content exact")
            check(zf.read("z64_raw.txt") == b"hello-z64", "Sweat->Python ZIP64 stored content exact")
        z64_raw_bytes = open(sw_zip64_out, "rb").read()
        check(b"PK\x06\x06" in z64_raw_bytes and b"PK\x06\x07" in z64_raw_bytes, "Sweat ZIP64 contains real ZIP64 EOCD + Locator")

        with zipfile.ZipFile(sw_zip_empty, "r") as zf:
            check(zf.testzip() is None and len(zf.infolist()) == 0, "Sweat->Python empty ZIP valid")

    # =========================================================================
    # 3. Safe extraction + hostile/malicious archive rejection
    # =========================================================================
    print("== 3. Safe extraction & malicious archive rejection ==")

    sandbox = os.path.join(ar_td, "sandbox")
    os.makedirs(sandbox, exist_ok=True)
    outside_marker = os.path.join(sandbox, "outside_secret.txt")
    open(outside_marker, "wb").write(b"TOP-SECRET")

    # 3a. Valid TAR with ./ root dir, setuid file mode 0o4755, dir, nested file, safe internal hardlink
    valid_tar_path = os.path.join(ar_td, "valid_ext.tar")
    open(valid_tar_path, "wb").write(
        _build_malicious_tar([
            (b"./", b"5", b"", b"", 0o755, False),
            (b"./sub/", b"5", b"", b"", 0o4777, False),
            (b"./sub/a.txt", b"0", b"", b"hello-safe", 0o4755, False),
            (b"./sub/hlink.txt", b"1", b"./sub/a.txt", b"", 0o644, False),
        ])
    )
    # Valid TAR with safe internal symlink (for allow_symlinks=true test)
    valid_sym_tar = os.path.join(ar_td, "valid_sym.tar")
    open(valid_sym_tar, "wb").write(
        _build_malicious_tar([
            (b"a/target.txt", b"0", b"", b"inside", 0o644, False),
            (b"a/b/rel.lnk", b"2", b"../target.txt", b"", 0o777, False),
        ])
    )
    # Valid ZIP
    valid_zip_path = os.path.join(ar_td, "valid_ext.zip")
    with zipfile.ZipFile(valid_zip_path, "w") as zf:
        zi = zipfile.ZipInfo("dir1/f1.txt")
        zi.create_system = 3
        zi.external_attr = 0o104755 << 16  # setuid bit must be stripped!
        zf.writestr(zi, b"zip-safe-payload", compress_type=zipfile.ZIP_DEFLATED)

    # Malicious TARs
    mal_tars = {}
    mal_tars["tar_slip"] = _build_malicious_tar([(b"../pwn_tar_slip.txt", b"0", b"", b"PWN", 0o644, False)])
    mal_tars["tar_slip_nested"] = _build_malicious_tar([(b"a/b/../../../pwn_tar_nest.txt", b"0", b"", b"PWN", 0o644, False)])
    mal_tars["tar_abs"] = _build_malicious_tar([(os.path.join(sandbox, "pwn_tar_abs.txt").encode(), b"0", b"", b"PWN", 0o644, False)])
    mal_tars["tar_nul"] = _build_malicious_tar([(b"good\x00evil.txt", b"0", b"", b"PWN", 0o644, True)])
    mal_tars["tar_sym_default"] = _build_malicious_tar([(b"ok.lnk", b"2", b"target", b"", 0o777, False)])
    mal_tars["tar_sym_escape"] = _build_malicious_tar([
        (b"esc", b"2", b"..", b"", 0o777, False),
        (b"esc/pwn_sym.txt", b"0", b"", b"PWN", 0o644, False),
    ])
    mal_tars["tar_sym_writethrough"] = _build_malicious_tar([
        (b"realdir/", b"5", b"", b"", 0o755, False),
        (b"alias", b"2", b"realdir", b"", 0o777, False),
        (b"alias/wt.txt", b"0", b"", b"PWN", 0o644, False),
    ])
    mal_tars["tar_sym_chain"] = _build_malicious_tar([
        (b"a/up", b"2", b"..", b"", 0o777, False),
        (b"sneaky", b"2", b"a/up/../outside_secret.txt", b"", 0o777, False),
    ])
    mal_tars["tar_hlink_escape"] = _build_malicious_tar([(b"hl", b"1", b"../outside_secret.txt", b"", 0o644, False)])
    mal_tars["tar_hlink_abs"] = _build_malicious_tar([(b"hl", b"1", outside_marker.encode(), b"", 0o644, False)])
    mal_tars["tar_hlink_sym"] = _build_malicious_tar([
        (b"a.txt", b"0", b"", b"ok", 0o644, False),
        (b"s.lnk", b"2", b"a.txt", b"", 0o777, False),
        (b"hl", b"1", b"s.lnk", b"", 0o644, False),
    ])
    mal_tars["tar_dup_overwrite"] = _build_malicious_tar([
        (b"same.txt", b"0", b"", b"first", 0o644, False),
        (b"same.txt", b"0", b"", b"second", 0o644, False),
    ])
    mal_tars["tar_char_dev"] = _build_malicious_tar([(b"devnull", b"3", b"", b"", 0o666, False)])
    mal_tars["tar_blk_dev"] = _build_malicious_tar([(b"devblk", b"4", b"", b"", 0o660, False)])
    mal_tars["tar_fifo"] = _build_malicious_tar([(b"myfifo", b"6", b"", b"", 0o644, False)])
    mal_tars["tar_bomb_entry"] = _build_malicious_tar([(b"big.bin", b"0", b"", b"A" * 8192, 0o644, False)])
    mal_tars["tar_bomb_total"] = _build_malicious_tar([
        (b"f1.bin", b"0", b"", b"A" * 3000, 0o644, False),
        (b"f2.bin", b"0", b"", b"B" * 3000, 0o644, False),
    ])
    mal_tars["tar_bomb_count"] = _build_malicious_tar([
        (f"f{k}.txt".encode(), b"0", b"", b"x", 0o644, False) for k in range(10)
    ])
    # Pre-existing symlink write-through tar
    pre_sym_tar = _build_malicious_tar([(b"prelnk/pwn_pre.txt", b"0", b"", b"PWN", 0o644, False)])
    mal_tars["tar_pre_sym"] = pre_sym_tar

    for k, raw in mal_tars.items():
        open(os.path.join(ar_td, f"{k}.tar"), "wb").write(raw)

    # Malicious ZIPs
    mal_zips = {}
    mal_zips["zip_slip"] = _build_raw_zip([(b"../pwn_zip_slip.txt", 0, b"PWN", None, None, 0o100644 << 16, 0x0800)])
    mal_zips["zip_abs"] = _build_raw_zip([(os.path.join(sandbox, "pwn_zip_abs.txt").encode(), 0, b"PWN", None, None, 0o100644 << 16, 0x0800)])
    mal_zips["zip_nul"] = _build_raw_zip([(b"ok\x00bad.txt", 0, b"PWN", None, None, 0o100644 << 16, 0x0800)])
    mal_zips["zip_bslash"] = _build_raw_zip([(b"..\\pwn_bs.txt", 0, b"PWN", None, None, 0o100644 << 16, 0x0800)])
    mal_zips["zip_sym_escape"] = _build_raw_zip([
        (b"esc", 0, b"..", None, None, 0o120777 << 16, 0x0800),
        (b"esc/pwn_zsym.txt", 0, b"PWN", None, None, 0o100644 << 16, 0x0800),
    ])
    mal_zips["zip_sym_wt"] = _build_raw_zip([
        (b"sub/", 0, b"", None, 0, (0o040755 << 16) | 0x10, 0x0800),
        (b"alias", 0, b"sub", None, None, 0o120777 << 16, 0x0800),
        (b"alias/wt.txt", 0, b"PWN", None, None, 0o100644 << 16, 0x0800),
    ])
    mal_zips["zip_dev"] = _build_raw_zip([(b"cdev", 0, b"", None, 0, 0o020666 << 16, 0x0800)])
    mal_zips["zip_fifo"] = _build_raw_zip([(b"pipe", 0, b"", None, 0, 0o010644 << 16, 0x0800)])

    # ZIP ratio bomb: 1 MiB of zeros deflated (~1032 bytes, ratio ~1015 > 100)
    bomb_raw = b"\x00" * (1024 * 1024)
    co = zlib.compressobj(9, zlib.DEFLATED, -15)
    bomb_comp = co.compress(bomb_raw) + co.flush()
    bomb_crc = zlib.crc32(bomb_raw) & 0xFFFFFFFF
    mal_zips["zip_ratio_bomb"] = _build_raw_zip([(b"bomb.bin", 8, bomb_comp, len(bomb_raw), bomb_crc, 0o100644 << 16, 0x0800)])
    # Lying-header ZIP bomb: claims uncompressed=64 bytes, actual deflate expands to 1 MiB!
    mal_zips["zip_lying_bomb"] = _build_raw_zip([(b"lie.bin", 8, bomb_comp, 64, bomb_crc, 0o100644 << 16, 0x0800)])
    # Entry cap & count cap bombs
    mal_zips["zip_entry_cap"] = _build_raw_zip([(b"big.bin", 0, b"X" * 8192, None, None, 0o100644 << 16, 0x0800)])
    mal_zips["zip_count_cap"] = _build_raw_zip([
        (f"e{k}.txt".encode(), 0, b"a", None, None, 0o100644 << 16, 0x0800) for k in range(10)
    ])
    mal_zips["zip_dup_overwrite"] = _build_raw_zip([
        (b"dup.txt", 0, b"one", None, None, 0o100644 << 16, 0x0800),
        (b"dup.txt", 0, b"two", None, None, 0o100644 << 16, 0x0800),
    ])
    # Overlapping-offset ZIP bomb: 20 CD entries all pointing to offset 0 (same 2000B payload -> 40KB > 8KB total cap)
    ov_pay = b"Z" * 2000
    ov_crc = zlib.crc32(ov_pay) & 0xFFFFFFFF
    ov_lfh = struct.pack("<IHHHHHIIIHH", 0x04034B50, 20, 0x0800, 0, 0, 33, ov_crc, len(ov_pay), len(ov_pay), 4, 0) + b"a.tx" + ov_pay
    ov_cd = bytearray()
    for k in range(20):
        nm = f"ov{k:02d}".encode()
        ov_cd.extend(struct.pack("<IHHHHHHIIIHHHHHII", 0x02014B50, (3 << 8) | 20, 20, 0x0800, 0, 0, 33, ov_crc, len(ov_pay), len(ov_pay), len(nm), 0, 0, 0, 0, 0o100644 << 16, 0) + nm)
    ov_eocd = struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, 20, 20, len(ov_cd), len(ov_lfh), 0)
    mal_zips["zip_overlap_bomb"] = ov_lfh + bytes(ov_cd) + ov_eocd
    mal_zips["zip_pre_sym"] = _build_raw_zip([(b"prelnk/pwn_zpre.txt", 0, b"PWN", None, None, 0o100644 << 16, 0x0800)])

    for k, raw in mal_zips.items():
        open(os.path.join(ar_td, f"{k}.zip"), "wb").write(raw)

    # Prepare destination dirs inside sandbox (so `../` lands in `sandbox/`)
    dest_valid_tar = os.path.join(sandbox, "d_valid_tar")
    dest_valid_sym = os.path.join(sandbox, "d_valid_sym")
    dest_valid_zip = os.path.join(sandbox, "d_valid_zip")
    dest_pre_tar = os.path.join(sandbox, "d_pre_tar")
    dest_pre_zip = os.path.join(sandbox, "d_pre_zip")
    os.makedirs(dest_pre_tar, exist_ok=True)
    os.makedirs(dest_pre_zip, exist_ok=True)
    os.symlink(sandbox, os.path.join(dest_pre_tar, "prelnk"))
    os.symlink(sandbox, os.path.join(dest_pre_zip, "prelnk"))

    ext_calls = []
    # Valid extractions
    ext_calls.append(("OK_TAR", "tar", valid_tar_path, dest_valid_tar, "ExtractOptions.defaults()"))
    ext_calls.append(("OK_TAR_SYM", "tar", valid_sym_tar, dest_valid_sym, "ExtractOptions(max_total_bytes: 0u64, max_entry_bytes: 0u64, max_entries: 0usize, max_ratio: 0u64, allow_symlinks: true, allow_devices: false)"))
    ext_calls.append(("OK_ZIP", "zip", valid_zip_path, dest_valid_zip, "ExtractOptions.defaults()"))

    # Malicious TAR extractions
    for k in sorted(mal_tars.keys()):
        dpath = dest_pre_tar if k == "tar_pre_sym" else os.path.join(sandbox, "m_" + k)
        if k in ("tar_sym_escape", "tar_sym_writethrough", "tar_sym_chain", "tar_hlink_sym"):
            # Test with allow_symlinks=true to prove escape & write-through are STILL blocked!
            opt = "ExtractOptions(max_total_bytes: 0u64, max_entry_bytes: 0u64, max_entries: 0usize, max_ratio: 0u64, allow_symlinks: true, allow_devices: false)"
        elif k == "tar_bomb_entry":
            opt = "ExtractOptions(max_total_bytes: 100000u64, max_entry_bytes: 4096u64, max_entries: 100usize, max_ratio: 100u64, allow_symlinks: false, allow_devices: false)"
        elif k == "tar_bomb_total":
            opt = "ExtractOptions(max_total_bytes: 4096u64, max_entry_bytes: 4096u64, max_entries: 100usize, max_ratio: 100u64, allow_symlinks: false, allow_devices: false)"
        elif k == "tar_bomb_count":
            opt = "ExtractOptions(max_total_bytes: 100000u64, max_entry_bytes: 4096u64, max_entries: 5usize, max_ratio: 100u64, allow_symlinks: false, allow_devices: false)"
        else:
            opt = "ExtractOptions.defaults()"
        ext_calls.append(("MAL_" + k, "tar", os.path.join(ar_td, f"{k}.tar"), dpath, opt))

    # Malicious ZIP extractions
    for k in sorted(mal_zips.keys()):
        dpath = dest_pre_zip if k == "zip_pre_sym" else os.path.join(sandbox, "m_" + k)
        if k in ("zip_sym_escape", "zip_sym_wt"):
            opt = "ExtractOptions(max_total_bytes: 0u64, max_entry_bytes: 0u64, max_entries: 0usize, max_ratio: 0u64, allow_symlinks: true, allow_devices: false)"
        elif k == "zip_entry_cap":
            opt = "ExtractOptions(max_total_bytes: 100000u64, max_entry_bytes: 4096u64, max_entries: 100usize, max_ratio: 100u64, allow_symlinks: false, allow_devices: false)"
        elif k == "zip_count_cap":
            opt = "ExtractOptions(max_total_bytes: 100000u64, max_entry_bytes: 4096u64, max_entries: 5usize, max_ratio: 100u64, allow_symlinks: false, allow_devices: false)"
        elif k == "zip_overlap_bomb":
            opt = "ExtractOptions(max_total_bytes: 8192u64, max_entry_bytes: 4096u64, max_entries: 100usize, max_ratio: 100u64, allow_symlinks: false, allow_devices: false)"
        else:
            opt = "ExtractOptions.defaults()"
        ext_calls.append(("MAL_" + k, "zip", os.path.join(ar_td, f"{k}.zip"), dpath, opt))

    body_lines = []
    for tag, kind, apath, dpath, opt_expr in ext_calls:
        helper = "do_tar_ext" if kind == "tar" else "do_zip_ext"
        body_lines.append(f"  {helper}({_sw_str(tag)}, {_sw_str(apath)}, {_sw_str(dpath)}, {opt_expr})")

    ext_src = SWEAT_IO_HELPERS + """
fn do_tar_ext(tag: String, apath: String, dpath: String, opts: ExtractOptions) io -> Unit {
  let raw = t_read_file(apath)
  match tar_extract(raw, dpath, opts) {
    .ok(_) { println(tag + ":OK") }
    .err(e) { println(tag + ":ERR:" + e) }
  }
}

fn do_zip_ext(tag: String, apath: String, dpath: String, opts: ExtractOptions) io -> Unit {
  let raw = t_read_file(apath)
  match zip_extract(raw, dpath, opts) {
    .ok(_) { println(tag + ":OK") }
    .err(e) { println(tag + ":ERR:" + e) }
  }
}

fn count_open_fds() io -> Int {
  /* Count open fds by probing fcntl(fd, F_GETFD=1) on 0..256 */
  var cnt: Int = 0
  var fd: Int = 0
  while fd < 256 {
    let r = unsafe { syscall(SYS_FCNTL, fd, 1, 0) }
    if r >= 0 {
      cnt += 1
    }
    fd += 1
  }
  cnt
}

fn run_ext() io -> Unit {
""" + "\n".join(body_lines) + """
}

fn main() io -> Unit {
  let fd0 = count_open_fds()
  run_ext()
  let fd1 = count_open_fds()
  println("FDS:" + String.from_int(fd0) + "->" + String.from_int(fd1))
  println("LIVE:" + String.from_int(to_int(heap_live_count())))
}
"""
    ok, out, err = build_and_run("ar_extract_safe", ext_src)
    check(ok, f"safe extraction build+run ok (err={err})")
    if ok:
        lines = [ln for ln in out.strip().splitlines() if ln]
        check("OK_TAR:OK" in lines, "Valid TAR extracted cleanly")
        check("OK_TAR_SYM:OK" in lines, "Valid TAR with safe internal symlink extracted when allow_symlinks=true")
        check("OK_ZIP:OK" in lines, "Valid ZIP extracted cleanly")

        # Verify extracted files, hardlink inode equality, masked permissions (no setuid!)
        f_a = os.path.join(dest_valid_tar, "sub", "a.txt")
        f_h = os.path.join(dest_valid_tar, "sub", "hlink.txt")
        check(os.path.isfile(f_a) and open(f_a, "rb").read() == b"hello-safe", "TAR extracted file content exact")
        st_a = os.lstat(f_a)
        st_h = os.lstat(f_h)
        st_d = os.lstat(os.path.join(dest_valid_tar, "sub"))
        check((st_a.st_mode & 0o7777) == 0o644, f"TAR setuid 04755 masked to 0644 (got {oct(st_a.st_mode & 0o7777)})")
        check((st_d.st_mode & 0o7000) == 0, f"TAR dir setuid/setgid/sticky stripped (got {oct(st_d.st_mode & 0o7777)})")
        check(st_a.st_ino == st_h.st_ino, "TAR safe internal hardlink shares inode")

        f_sym = os.path.join(dest_valid_sym, "a", "b", "rel.lnk")
        check(os.path.islink(f_sym) and os.readlink(f_sym) == "../target.txt", "TAR safe relative symlink created")

        f_z = os.path.join(dest_valid_zip, "dir1", "f1.txt")
        check(os.path.isfile(f_z) and open(f_z, "rb").read() == b"zip-safe-payload", "ZIP extracted file content exact")
        st_z = os.lstat(f_z)
        check((st_z.st_mode & 0o7777) == 0o644, f"ZIP setuid 04755 masked to 0644 (got {oct(st_z.st_mode & 0o7777)})")

        # Every malicious archive MUST fail
        for tag, _, _, _, _ in ext_calls:
            if tag.startswith("MAL_"):
                got_err = any(ln.startswith(tag + ":ERR:") for ln in lines)
                check(got_err, f"Malicious archive rejected: {tag}")

        # Verify NOTHING was written outside dest dirs in sandbox!
        sandbox_entries = set(os.listdir(sandbox))
        pwn_files = [x for x in sandbox_entries if "pwn" in x or x.endswith(".txt") and x != "outside_secret.txt"]
        check(len(pwn_files) == 0, f"Nothing written outside dest_dir (found: {pwn_files})")
        check(open(outside_marker, "rb").read() == b"TOP-SECRET", "Outside sentinel file untouched")

        # Zero fd leaks & zero heap leaks
        fd_line = [ln for ln in lines if ln.startswith("FDS:")]
        check(bool(fd_line) and fd_line[0].split(":")[1].split("->")[0] == fd_line[0].split(":")[1].split("->")[1], f"0 fd leaks ({fd_line})")
        check("LIVE:0" in lines, "Safe extraction heap_live_count() == 0")

    # =========================================================================
    # 4. Hostile fuzzing (>= 600 tar + >= 600 zip = 1200+ mutated/truncated inputs)
    # =========================================================================
    print("== 4. Fuzzing >= 1200 mutated/truncated TAR & ZIP inputs ==")

    rng = random.Random(20261209)
    fuzz_dir = os.path.join(ar_td, "fuzz")
    os.makedirs(fuzz_dir, exist_ok=True)

    tar_seeds = [
        open(ustar_path, "rb").read(),
        open(gnu_path, "rb").read(),
        open(pax_path, "rb").read(),
        open(b256_path, "rb").read(),
        open(gpax_path, "rb").read(),
    ]
    zip_seeds = [
        open(py_zip_std, "rb").read(),
        open(py_zip64, "rb").read(),
        open(py_zip_dd, "rb").read(),
        open(sw_zip_out, "rb").read(),
        open(sw_zip64_out, "rb").read(),
    ]

    def _mutate(seed: bytes, idx: int) -> bytes:
        mode = idx % 7
        if mode == 0:
            # Truncate to random length
            return seed[: rng.randint(0, max(0, len(seed) - 1))]
        if mode == 1:
            # Random byte flips (1..8 bytes)
            b = bytearray(seed)
            if b:
                for _ in range(rng.randint(1, 8)):
                    pos = rng.randrange(len(b))
                    b[pos] ^= rng.randint(1, 255)
            return bytes(b)
        if mode == 2:
            # Extreme values (0xff / 0x80 / 0x00 runs) in headers
            b = bytearray(seed)
            if len(b) >= 16:
                pos = rng.randrange(len(b) - 8)
                fill = rng.choice([0xFF, 0x80, 0x7F, 0x00, 0x37, 0x39])
                for k in range(rng.randint(1, 12)):
                    if pos + k < len(b):
                        b[pos + k] = fill
            return bytes(b)
        if mode == 3:
            # Truncate + append random junk
            cut = rng.randint(0, len(seed))
            return seed[:cut] + rng.randbytes(rng.randint(1, 64))
        if mode == 4:
            # Pure random bytes
            return rng.randbytes(rng.randint(0, 1200))
        if mode == 5:
            # Mutate + fix tar checksum occasionally so parser reaches deep fields!
            b = bytearray(seed)
            if len(b) >= 512:
                pos = rng.randrange(0, 512)
                b[pos] = rng.randrange(256)
                b[148:156] = b"        "
                csum = sum(b[:512])
                b[148:156] = f"{csum:06o}\x00 ".encode("ascii")
            return bytes(b)
        # mode == 6: duplicate or chop middle
        if len(seed) > 32:
            a = rng.randrange(len(seed) // 2)
            c = rng.randrange(a, len(seed))
            return seed[:a] + seed[c:]
        return seed

    N_TAR = 600
    N_ZIP = 600
    tar_blob = bytearray()
    for i in range(N_TAR):
        m = _mutate(tar_seeds[i % len(tar_seeds)], i)
        tar_blob.extend(struct.pack("<I", len(m)))
        tar_blob.extend(m)
    tar_fuzz_pack = os.path.join(fuzz_dir, "tar_fuzz.pack")
    open(tar_fuzz_pack, "wb").write(tar_blob)

    zip_blob = bytearray()
    for i in range(N_ZIP):
        m = _mutate(zip_seeds[i % len(zip_seeds)], i)
        zip_blob.extend(struct.pack("<I", len(m)))
        zip_blob.extend(m)
    zip_fuzz_pack = os.path.join(fuzz_dir, "zip_fuzz.pack")
    open(zip_fuzz_pack, "wb").write(zip_blob)

    fuzz_src = SWEAT_IO_HELPERS + f"""
fn read_u32_le(ref b: Bytes, off: USize) -> USize {{
  let v0 = to_usize(b[off])
  let v1 = to_usize(b[off + 1usize]) << 8usize
  let v2 = to_usize(b[off + 2usize]) << 16usize
  let v3 = to_usize(b[off + 3usize]) << 24usize
  v0 | v1 | v2 | v3
}}

fn slice_bytes(ref src: Bytes, start: USize, len: USize) -> Bytes {{
  var out: Bytes = Bytes.empty()
  if len == 0usize {{
    return out
  }}
  let p = unsafe {{ addr_of(src[0usize]) }}
  var i: USize = 0usize
  while i < len {{
    let bv = unsafe {{ load_u8(p, start + i) }}
    (inout out).push(bv)
    i += 1usize
  }}
  out
}}

fn fuzz_tar(path: String) io -> Unit {{
  let pack = t_read_file(path)
  var pos: USize = 0usize
  var n_ok: Int = 0
  var n_err: Int = 0
  while pos + 4usize <= pack.len() {{
    let clen = read_u32_le(pack, pos)
    pos += 4usize
    let item = slice_bytes(pack, pos, clen)
    pos += clen
    let tr = TarReader.new(item)
    match tr.entries() {{
      .ok(_es) {{ n_ok += 1 }}
      .err(_e) {{ n_err += 1 }}
    }}
  }}
  println("FUZZ_TAR:ok=" + String.from_int(n_ok) + ",err=" + String.from_int(n_err) + ",tot=" + String.from_int(n_ok + n_err))
}}

fn fuzz_zip(path: String) io -> Unit {{
  let pack = t_read_file(path)
  var pos: USize = 0usize
  var n_ok: Int = 0
  var n_err: Int = 0
  while pos + 4usize <= pack.len() {{
    let clen = read_u32_le(pack, pos)
    pos += 4usize
    let item = slice_bytes(pack, pos, clen)
    pos += clen
    match ZipReader.new(item) {{
      .ok(zr) {{
        var all_ok = true
        var j: USize = 0usize
        while j < zr.len() {{
          match zr.read_entry_bounded(j, 262144usize) {{
            .ok(_b) {{}}
            .err(_e) {{ all_ok = false }}
          }}
          j += 1usize
        }}
        if all_ok {{
          n_ok += 1
        }} else {{
          n_err += 1
        }}
      }}
      .err(_e) {{ n_err += 1 }}
    }}
  }}
  println("FUZZ_ZIP:ok=" + String.from_int(n_ok) + ",err=" + String.from_int(n_err) + ",tot=" + String.from_int(n_ok + n_err))
}}

fn main() io -> Unit {{
  fuzz_tar({_sw_str(tar_fuzz_pack)})
  fuzz_zip({_sw_str(zip_fuzz_pack)})
  println("LIVE:" + String.from_int(to_int(heap_live_count())))
}}
"""
    ok, out, err = build_and_run("ar_fuzz", fuzz_src)
    check(ok, f"fuzz 1200 inputs build+run ok without crash/signal (err={err})")
    if ok:
        lines = [ln for ln in out.strip().splitlines() if ln]
        check(any(f",tot={N_TAR}" in ln and ln.startswith("FUZZ_TAR:") for ln in lines), f"Fuzzed all {N_TAR} TAR inputs cleanly ({[l for l in lines if l.startswith('FUZZ_TAR:')]})")
        check(any(f",tot={N_ZIP}" in ln and ln.startswith("FUZZ_ZIP:") for ln in lines), f"Fuzzed all {N_ZIP} ZIP inputs cleanly ({[l for l in lines if l.startswith('FUZZ_ZIP:')]})")
        check("LIVE:0" in lines, "Fuzz 1200 inputs heap_live_count() == 0")

    print(f"Archive suite summary: {passed} passed, {failed} failed")
    if failed > 0:
        raise AssertionError(f"archive tests failed: {failed}/{passed + failed}")
    return (passed, failed)




# =========================================================================
# Section 5: Cross-Target Parity (x86-64, AArch64 QEMU, Wasm32) & Invariants
# =========================================================================

def test_parity_and_invariants(sweat_bin, td, repo_root):
    print("\n=== 5. Cross-Target Parity (AArch64 QEMU + Wasm32) & Binary Invariants ===")
    parity_src = """module main
use std.io (println)
use std.rt (to_int, to_u64)
use std.compress (
  crc32, crc32c, adler32,
  deflate_raw, inflate_raw, zlib_compress, zlib_decompress,
  gzip_compress, gzip_decompress, Deflater, Inflater
)

fn main() io -> Unit {
  var s = "Cross-target Sweat std.compress parity payload! 0123456789 "
  var i = 0
  while i < 5 {
    s = s + s
    i += 1
  }
  let raw = s.as_bytes()
  let c = crc32(raw)
  let cc = crc32c(raw)
  let a = adler32(raw)
  let d0 = deflate_raw(raw, 0)
  let d1 = deflate_raw(raw, 1)
  let d6 = deflate_raw(raw, 6)
  let z6 = zlib_compress(raw, 6)
  let g6 = gzip_compress(raw, 6)
  var def = Deflater.new_gzip(6)
  let p1 = (inout def).write(raw)
  let p2 = (inout def).finish()
  var st_gz = p1
  var pi: USize = 0usize
  while pi < p2.len() {
    (inout st_gz).push(p2[pi])
    pi += 1usize
  }
  var ok = true
  match inflate_raw(d0, 0usize) { .ok(u) { if crc32(u) != c { ok = false } } .err(_) { ok = false } }
  match inflate_raw(d1, 0usize) { .ok(u) { if crc32(u) != c { ok = false } } .err(_) { ok = false } }
  match inflate_raw(d6, 0usize) { .ok(u) { if crc32(u) != c { ok = false } } .err(_) { ok = false } }
  match zlib_decompress(z6, 0usize) { .ok(u) { if crc32(u) != c { ok = false } } .err(_) { ok = false } }
  match gzip_decompress(g6, 0usize) { .ok(u) { if crc32(u) != c { ok = false } } .err(_) { ok = false } }
  var inf = Inflater.new_gzip(0usize)
  match (inout inf).write(st_gz) {
    .ok(o1) {
      match (inout inf).finish() {
        .ok(o2) {
          var tot = o1
          var qi: USize = 0usize
          while qi < o2.len() { (inout tot).push(o2[qi]); qi += 1usize }
          if crc32(tot) != c { ok = false }
        }
        .err(_) { ok = false }
      }
    }
    .err(_) { ok = false }
  }
  if ok {
    println("PARITY_OK " + String.from_u64(to_u64(c)) + " " + String.from_u64(to_u64(cc)) + " " + String.from_u64(to_u64(a)) + " " + String.from_int(to_int(g6.len())))
  } else {
    println("PARITY_FAIL")
  }
}
"""
    ok_x64, out_x64, err_x64 = compile_and_run(sweat_bin, td, "par_x64", parity_src)
    check(ok_x64 and "PARITY_OK" in out_x64, f"x86-64 parity: {out_x64.strip()}", err_x64)

    # AArch64 QEMU
    a64_bin, err_a64 = compile_sweat(sweat_bin, td, "par_a64", parity_src, extra_args=["--target", "aarch64"])
    check(a64_bin is not None, "AArch64 compile parity", err_a64)
    qemu = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")
    if a64_bin and qemu:
        ra = run_cmd([qemu, a64_bin], timeout=30)
        check(ra.returncode == 0 and ra.stdout == out_x64, f"AArch64 QEMU output matches x86-64 ({ra.stdout.strip()})", ra.stderr)

    # Wasm32 Node WASI
    wasm_src_path = os.path.join(td, "par_wasm.swt")
    wasm_out_path = os.path.join(td, "par_wasm.wasm")
    open(wasm_src_path, "w").write(parity_src)
    bw = run_cmd([sweat_bin, "build", wasm_src_path, "-o", wasm_out_path, "--target", "wasm32", "--human"])
    check(bw.returncode == 0, "Wasm32 compile parity", bw.stdout + bw.stderr)
    if bw.returncode == 0:
        rw = run_wasm_wasi(wasm_out_path)
        if rw is not None:
            check(rw.returncode == 0 and rw.stdout == out_x64, f"Wasm32 Node WASI output matches x86-64 ({rw.stdout.strip()})", rw.stderr)

    # examples/hello --strip exact 840 B (x64) / 792 B (AArch64)
    hello_dir = os.path.join(repo_root, "examples", "hello")
    hx = os.path.join(td, "hello_x64")
    ha = os.path.join(td, "hello_a64")
    rx = run_cmd([sweat_bin, "build", hello_dir, "--strip", "-o", hx, "--human"])
    ra = run_cmd([sweat_bin, "build", hello_dir, "--strip", "--target", "aarch64", "-o", ha, "--human"])
    check(rx.returncode == 0 and os.path.getsize(hx) == 840, f"examples/hello --strip x86-64 == 840 B (got {os.path.getsize(hx) if os.path.exists(hx) else -1})")
    check(ra.returncode == 0 and os.path.getsize(ha) == 792, f"examples/hello --strip AArch64 == 792 B (got {os.path.getsize(ha) if os.path.exists(ha) else -1})")
    if os.path.exists(hx):
        ok_p, pe = assert_zero_libc_pie(hx)
        check(ok_p, "examples/hello 0 PT_INTERP / 0 RWX / NX stack", pe)

    # DCE check: importing std.compress and only calling crc32 should DCE deflate/zstd
    crc_only_src = """module main
use std.io (println)
use std.rt (to_u64)
use std.compress (crc32)
fn main() io -> Unit {
  let b = "123456789".as_bytes()
  println(String.from_u64(to_u64(crc32(b))))
}
"""
    full_src = """module main
use std.io (println)
use std.rt (to_u64)
use std.compress (crc32, deflate_raw, inflate_raw, zstd_compress, zstd_decompress)
fn main() io -> Unit {
  let b = "123456789".as_bytes()
  let d = deflate_raw(b, 6)
  let _ = inflate_raw(d, 0usize)
  let z = zstd_compress(b, 3)
  let _ = zstd_decompress(z, 0usize)
  println(String.from_u64(to_u64(crc32(b))))
}
"""
    b_crc, e1 = compile_sweat(sweat_bin, td, "dce_crc", crc_only_src, extra_args=["--strip"])
    b_full, e2 = compile_sweat(sweat_bin, td, "dce_full", full_src, extra_args=["--strip"])
    if b_crc and b_full:
        sz_crc = os.path.getsize(b_crc)
        sz_full = os.path.getsize(b_full)
        check(sz_crc < sz_full - 20000, f"DCE strips unused deflate/zstd ({sz_crc} B crc-only vs {sz_full} B full)")
    else:
        check(False, "DCE build failed", e1 + e2)


# =========================================================================
# Section 6: Throughput Benchmark Table (MB/s)
# =========================================================================

def run_benchmarks(sweat_bin, td, repo_root):
    print("\n=== 6. Throughput Benchmarks (MB/s, --release) ===")
    corpus = open(os.path.join(repo_root, "compiler", "src", "codegen.swt"), "rb").read()
    big = corpus * 8  # ~4.88 MB
    big_path = os.path.join(td, "bench_big.raw")
    open(big_path, "wb").write(big)

    # Python zlib timings
    t0 = time.perf_counter()
    py_c1 = zlib.compress(big, 1)
    t1 = time.perf_counter()
    py_c6 = zlib.compress(big, 6)
    t2 = time.perf_counter()
    for _ in range(5):
        _ = zlib.decompress(py_c6)
    t3 = time.perf_counter()
    py_l1_mbs = len(big) / (t1 - t0) / 1e6
    py_l6_mbs = len(big) / (t2 - t1) / 1e6
    py_inf_mbs = len(big) * 5 / (t3 - t2) / 1e6
    py_z6_path = os.path.join(td, "bench_big.z6")
    open(py_z6_path, "wb").write(py_c6)

    # Host zstd timings
    zst_path = os.path.join(td, "bench_big.zst")
    subprocess.run(["zstd", "-q", "-f", "-3", big_path, "-o", zst_path], check=True)
    best_hz = 1e9
    for _ in range(5):
        tz0 = time.perf_counter()
        subprocess.run(["zstd", "-q", "-d", "-c", zst_path], stdout=subprocess.DEVNULL, check=True)
        tz1 = time.perf_counter()
        if tz1 - tz0 < best_hz:
            best_hz = tz1 - tz0
    host_zstd_mbs = len(big) / best_hz / 1e6

    bench_src = f"""module main
use std.io (println)
use std.time (monotonic_ns)
use std.rt (syscall, heap_alloc, heap_free, str_ptr, str_len, load_u8, store_u8, to_int, to_u64, to_usize)
use std.compress (crc32, adler32, zlib_compress, zlib_decompress, zstd_decompress)
@cfg(all(target_arch = "aarch64", not(target_os = "macos")))
const SYS_OPENAT: Int = 56
@cfg(not(all(target_arch = "aarch64", not(target_os = "macos"))))
const SYS_OPENAT: Int = 257
@cfg(all(target_arch = "aarch64", not(target_os = "macos")))
const SYS_READ: Int = 63
@cfg(not(all(target_arch = "aarch64", not(target_os = "macos"))))
const SYS_READ: Int = 0
@cfg(all(target_arch = "aarch64", not(target_os = "macos")))
const SYS_CLOSE: Int = 57
@cfg(not(all(target_arch = "aarch64", not(target_os = "macos"))))
const SYS_CLOSE: Int = 3

fn cstr(s: String) unsafe -> RawPtr {{
  let n = str_len(s)
  let p = heap_alloc(n + 1usize)
  let sp = str_ptr(s)
  var i: USize = 0usize
  while i < n {{ store_u8(p, i, load_u8(sp, i)); i += 1usize }}
  store_u8(p, n, 0u8)
  p
}}

fn read_bin(path: String) io -> Bytes {{
  var out: Bytes = Bytes.empty()
  let cp = unsafe {{ cstr(path) }}
  let fd = unsafe {{ syscall(SYS_OPENAT, -100, cp, 0, 0) }}
  unsafe {{ heap_free(cp) }}
  if fd < 0 {{ return out }}
  let buf = unsafe {{ heap_alloc(65536usize) }}
  loop {{
    let n = unsafe {{ syscall(SYS_READ, fd, buf, 65536) }}
    if n <= 0 {{ break }}
    var i: USize = 0usize
    let nu = to_usize(n)
    while i < nu {{ let b = unsafe {{ load_u8(buf, i) }}; (inout out).push(b); i += 1usize }}
  }}
  unsafe {{ heap_free(buf); let _ = syscall(SYS_CLOSE, fd, 0, 0) }}
  out
}}

fn main() io -> Unit {{
  let big = read_bin({json.dumps(big_path)})
  let z6 = read_bin({json.dumps(py_z6_path)})
  let zst = read_bin({json.dumps(zst_path)})
  let n = to_int(big.len())

  let tc0 = monotonic_ns()
  var ck: U32 = 0u32
  var i = 0
  while i < 10 {{ ck = ck ^ crc32(big); i += 1 }}
  let tc1 = monotonic_ns()
  i = 0
  while i < 10 {{ ck = ck ^ adler32(big); i += 1 }}
  let tc2 = monotonic_ns()

  let tl1_0 = monotonic_ns()
  let c1 = zlib_compress(big, 1)
  let tl1_1 = monotonic_ns()
  let c6 = zlib_compress(big, 6)
  let tl6_1 = monotonic_ns()

  let ti0 = monotonic_ns()
  i = 0
  while i < 5 {{
    match zlib_decompress(z6, 0usize) {{ .ok(_) {{}} .err(_) {{}} }}
    i += 1
  }}
  let ti1 = monotonic_ns()

  let tz0 = monotonic_ns()
  i = 0
  while i < 5 {{
    match zstd_decompress(zst, 0usize) {{ .ok(_) {{}} .err(_) {{}} }}
    i += 1
  }}
  let tz1 = monotonic_ns()

  let _ = c1.len() + c6.len() + to_usize(ck)
  println("CRC32_MBS=" + String.from_int(n * 10 * 1000 / to_int(tc1 - tc0)))
  println("ADLER_MBS=" + String.from_int(n * 10 * 1000 / to_int(tc2 - tc1)))
  println("DEF_L1_MBS=" + String.from_int(n * 1000 / to_int(tl1_1 - tl1_0)))
  println("DEF_L6_MBS=" + String.from_int(n * 1000 / to_int(tl6_1 - tl1_1)))
  println("INF_MBS=" + String.from_int(n * 5 * 1000 / to_int(ti1 - ti0)))
  println("ZSTD_DEC_MBS=" + String.from_int(n * 5 * 1000 / to_int(tz1 - tz0)))
}}
"""
    ok, out, err = compile_and_run(sweat_bin, td, "t_bench", bench_src, extra_args=["--release"])
    check(ok, "Throughput benchmark run", err)
    if ok:
        kv = dict(ln.split("=", 1) for ln in out.strip().splitlines() if "=" in ln)
        print(f"  Corpus: {len(big)/1e6:.2f} MB (Sweat compiler source x8)")
        print(f"  | Operation        | Sweat (MB/s) | Reference (MB/s) |")
        print(f"  |------------------|-------------:|-----------------:|")
        print(f"  | CRC32 (slice-8)  | {kv.get('CRC32_MBS','?'):>12} |                - |")
        print(f"  | Adler-32         | {kv.get('ADLER_MBS','?'):>12} |                - |")
        print(f"  | DEFLATE Inflate  | {kv.get('INF_MBS','?'):>12} | {py_inf_mbs:>11.1f} (py) |")
        print(f"  | DEFLATE L1       | {kv.get('DEF_L1_MBS','?'):>12} | {py_l1_mbs:>11.1f} (py) |")
        print(f"  | DEFLATE L6       | {kv.get('DEF_L6_MBS','?'):>12} | {py_l6_mbs:>11.1f} (py) |")
        print(f"  | Zstd Decompress  | {kv.get('ZSTD_DEC_MBS','?'):>12} | {host_zstd_mbs:>9.1f} (zstd) |")


def main():
    global PASS, FAIL
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", default="./build/sweat-stage2")
    args = ap.parse_args()
    repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
    sweat_bin = os.path.abspath(args.compiler)
    if not os.path.exists(sweat_bin):
        sweat_bin = os.path.join(repo_root, "build", "sweat-stage2")

    with tempfile.TemporaryDirectory(prefix="sweat_t2_compress_") as td:
        test_checksums_and_flate(sweat_bin, td, repo_root)

        print("\n=== 3. std.compress — XXH64 & Zstandard (RFC 8878) ===")
        zstd_td = os.path.join(td, "zstd")
        os.makedirs(zstd_td, exist_ok=True)
        def zstd_build_and_run(name, src):
            wrapped = (
                "module main\n"
                "use std.compress (DEFAULT_MAX_OUTPUT, xxh64, xxh64_raw, zstd_decompress, zstd_compress, ZstdDecoder, gzip_decompress_into, gzip_compress)\n"
                + src
            )
            return compile_and_run(sweat_bin, zstd_td, name, wrapped, extra_args=["--release"])
        zp, zf = test_zstd(zstd_build_and_run, zstd_td)
        PASS += zp
        FAIL += zf

        print("\n=== 4. std.archive — TAR (USTAR/GNU/PAX), ZIP (ZIP64/DEFLATE), Safe Extract & Fuzz ===")
        ar_td = os.path.join(td, "archive")
        os.makedirs(ar_td, exist_ok=True)
        def archive_build_and_run(name, src):
            wrapped = (
                "module main\n"
                "use std.compress (DEFAULT_MAX_OUTPUT, crc32, crc32_update, crc32_raw, deflate_raw, inflate_raw)\n"
                "use std.archive (ExtractOptions, TarKind, TarEntry, TarReader, TarWriter, tar_extract, ZipEntry, ZipReader, ZipWriter, zip_extract)\n"
                + src
            )
            return compile_and_run(sweat_bin, ar_td, name, wrapped, extra_args=["--release"])
        ap_cnt, af_cnt = test_archive(archive_build_and_run, ar_td)

        print("\n=== 5. std.compress --- GzipDecoder buffer reuse ===")
        gd_td = os.path.join(td, "gzipdecoder")
        os.makedirs(gd_td, exist_ok=True)
        def gd_build_and_run(name, src):
            wrapped = (
                "module main\n"
                "use std.compress (gzip_compress, GzipDecoder)\n"
                + src
            )
            return compile_and_run(sweat_bin, gd_td, name, wrapped, extra_args=["--release"])
        gd_src = """
use std.io (println)

fn main() io {
  var dec = GzipDecoder.new()
  var out = Bytes.empty()
  let a = gzip_compress(Bytes.from_string("hello hello hello"), 6)
  match dec.decompress_into(a, 0usize, inout out) {
    .ok(_) { println(out.as_string()) }
    .err(e) { println("ERR1 " + e) }
  }
  let b = gzip_compress(Bytes.from_string("x"), 6)
  match dec.decompress_into(b, 0usize, inout out) {
    .ok(_) { println(out.as_string()) }
    .err(e) { println("ERR2 " + e) }
  }
  var bad = a
  bad[12usize] = bad[12usize] ^ 255u8
  match dec.decompress_into(bad, 0usize, inout out) {
    .ok(_) { println("BAD-OK") }
    .err(_) { println("BAD-ERR") }
  }
  println(out.as_string())
  match dec.decompress_into(a, 0usize, inout out) {
    .ok(_) { println(out.as_string()) }
    .err(e) { println("ERR3 " + e) }
  }
  var mm = a
  (inout mm).extend(a)
  match dec.decompress_into(mm, 0usize, inout out) {
    .ok(_) { println(out.as_string()) }
    .err(e) { println("ERR4 " + e) }
  }
  match dec.decompress_into(a, 4usize, inout out) {
    .ok(_) { println("CAP-OK") }
    .err(_) { println("CAP-ERR") }
  }
  match dec.decompress_into(a, 0usize, inout out) {
    .ok(_) { println(out.as_string()) }
    .err(e) { println("ERR5 " + e) }
  }
}
"""
        gd_ok, gd_out, gd_err = gd_build_and_run("gzip_decoder_reuse", gd_src)
        gd_want = ["hello hello hello", "x", "BAD-ERR", "x",
                   "hello hello hello", "hello hello hellohello hello hello",
                   "CAP-ERR", "hello hello hello"]
        check(gd_ok and gd_out.splitlines() == gd_want, "GzipDecoder reuse/error/reset semantics",
              f"out={gd_out.splitlines()!r} err={gd_err[-500:]!r}")

        PASS += ap_cnt
        FAIL += af_cnt

        test_parity_and_invariants(sweat_bin, td, repo_root)
        run_benchmarks(sweat_bin, td, repo_root)

    print(f"\n========================================")
    print(f"test_t2_compress: {PASS} passed, {FAIL} failed")
    print(f"========================================")
    if FAIL > 0:
        sys.exit(1)


if __name__ == "__main__":
    main()
