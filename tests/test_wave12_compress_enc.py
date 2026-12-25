#!/usr/bin/env python3
"""Wave 12 Compression Encoders, Checksums & XZ/LZMA2 Verification & Benchmark Suite.

Verifies all Wave 12 optimizations in `std.compress` and `std.xz`:
  1. Zstandard compressor (`zstd_compress`, RFC 8878):
     - Meaningful level tiers: fast (`1`), balanced (`2..5`, default `3`), high-ratio (`6..19`)
     - Cross-block sliding window with RFC 8878 `Single_Segment=0` + `Window_Descriptor`
       when payload exceeds window cap (4 MiB for L1..5, 8 MiB for L6..19)
     - FSE-compressed Huffman weights supporting ALL 256 byte symbols (including > 128)
     - Treeless Huffman literal reuse (`ltype == 3`) & literal-only compressed blocks
     - Adaptive sequence FSE tables (Predefined / RLE / Custom FSE / Repeat)
     - 100% bidirectional interop with `/usr/bin/zstd -t` / `-d` and Sweat `zstd_decompress`
  2. DEFLATE / zlib / gzip compressor (`deflate_raw`, `zlib_compress`, `gzip_compress`, `Deflater`):
     - Zero input copy, 64-bit XOR+ctz match extension, dedicated fast L1 path,
       4B hash chain + 1-slot 3B hash + cascading lazy matching for L2..L9
     - Full interop with Python `zlib` / `gzip` across levels 0..9 + ratio checks
  3. LZ4 block & frame compressor (`lz4_compress_block`, `lz4_compress_frame`):
     - 13-bit hash table, 64-bit XOR+ctz match extension, direct-into-Bytes output,
       zero intermediate block copy in `lz4_compress_frame`
     - Full interop with `/usr/bin/lz4 -d` across tiny, multi-block (>4 MiB), and random inputs
  4. Adler-32 (`adler32`, `adler32_update`):
     - 128-byte SWAR chunk kernel with deferred 65,536-byte modulo reduction
     - Exhaustive oracle parity vs Python `zlib.adler32` for every length 0..6000 + 70,000 all-0xFF
  5. XZ / LZMA2 decompressor (`std.xz.xz_decompress`):
     - Call-free 6-arg range-decoder fast loop, Bytes-backed RAII U16 probs & zero-copy output,
       slicing-by-8 CRC-64-XZ, hardware-accelerated CRC-32, raw-pointer BCJ/Delta filters
     - Full parity with Python `lzma` / `/usr/bin/xz` + strict `max_output` cap & corrupt rejection
  6. Security, `@forbid(unsafe)`, cross-target parity & binary invariants:
     - `x86_64-linux --release`, `x86_64-linux --no-opt`, `aarch64-linux --release` (QEMU),
       `wasm32 --release` (Node WASI)
     - `heap_live_count() == 0` across every test path
     - `examples/hello --release --strip` == 840 B (x86-64) / 792 B (AArch64),
       0 PT_INTERP, 0 RWX, NX `PT_GNU_STACK`.
"""

import argparse
import gzip
import lzma
import os
import random
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
from elf_checks import assert_zero_libc_pie
from test_backends import NODE, QEMU, run_wasm_wasi

ZSTD_CLI = shutil.which("zstd")
LZ4_CLI = shutil.which("lz4")
XZ_CLI = shutil.which("xz")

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


def hex_lit(data: bytes) -> str:
    return '"' + data.hex() + '"'


def inspect_zstd_stream(zst: bytes) -> dict:
    """Parse RFC 8878 frame, block, literal, and sequence mode headers."""
    pos = 0
    info = {
        "frames": 0,
        "single_segment_0": 0,
        "single_segment_1": 0,
        "window_sizes": [],
        "raw_blk": 0,
        "rle_blk": 0,
        "comp_blk": 0,
        "lit_raw": 0,
        "lit_rle": 0,
        "lit_huf_direct": 0,
        "lit_huf_fse": 0,
        "lit_treeless": 0,
        "seq_zero": 0,
        "seq_modes": {0: 0, 1: 0, 2: 0, 3: 0},
    }
    while pos < len(zst):
        magic = struct.unpack_from("<I", zst, pos)[0]
        if 0x184D2A50 <= magic <= 0x184D2A5F:
            slen = struct.unpack_from("<I", zst, pos + 4)[0]
            pos += 8 + slen
            continue
        assert magic == 0xFD2FB528, f"bad Zstd magic {magic:#x} at {pos}"
        info["frames"] += 1
        pos += 4
        fhd = zst[pos]
        pos += 1
        fcs_flag = (fhd >> 6) & 3
        ss = (fhd >> 5) & 1
        has_ck = (fhd >> 2) & 1
        did_flag = fhd & 3
        if ss:
            info["single_segment_1"] += 1
        else:
            info["single_segment_0"] += 1
            wd = zst[pos]
            pos += 1
            exp = wd >> 3
            mant = wd & 7
            wbase = 1 << (10 + exp)
            wsize = wbase + (wbase >> 3) * mant
            info["window_sizes"].append(wsize)
        pos += [0, 1, 2, 4][did_flag]
        fcs_sz = (1 if ss else 0) if fcs_flag == 0 else [0, 2, 4, 8][fcs_flag]
        pos += fcs_sz
        while True:
            bh = zst[pos] | (zst[pos + 1] << 8) | (zst[pos + 2] << 16)
            pos += 3
            last = bh & 1
            btype = (bh >> 1) & 3
            bsz = bh >> 3
            if btype == 0:
                info["raw_blk"] += 1
            elif btype == 1:
                info["rle_blk"] += 1
            elif btype == 2:
                info["comp_blk"] += 1
                b = zst[pos : pos + bsz]
                lt = b[0] & 3
                sf = (b[0] >> 2) & 3
                if lt == 0:
                    info["lit_raw"] += 1
                    if sf == 0 or sf == 2:
                        lit_hdr, lit_len = 1, b[0] >> 3
                    elif sf == 1:
                        lit_hdr, lit_len = 2, (b[0] >> 4) | (b[1] << 4)
                    else:
                        lit_hdr, lit_len = 3, (b[0] >> 4) | (b[1] << 4) | (b[2] << 12)
                    seq_off = lit_hdr + lit_len
                elif lt == 1:
                    info["lit_rle"] += 1
                    if sf == 0 or sf == 2:
                        lit_hdr = 1
                    elif sf == 1:
                        lit_hdr = 2
                    else:
                        lit_hdr = 3
                    seq_off = lit_hdr + 1
                else:
                    if sf == 0 or sf == 1:
                        lit_hdr = 3
                        v = b[0] | (b[1] << 8) | (b[2] << 16)
                        csize = (v >> 14) & 0x3FF
                    elif sf == 2:
                        lit_hdr = 4
                        v = b[0] | (b[1] << 8) | (b[2] << 16) | (b[3] << 24)
                        csize = (v >> 18) & 0x3FFF
                    else:
                        lit_hdr = 5
                        v = b[0] | (b[1] << 8) | (b[2] << 16) | (b[3] << 24) | (b[4] << 32)
                        csize = (v >> 22) & 0x3FFFF
                    if lt == 2:
                        hbyte = b[lit_hdr]
                        if hbyte < 128:
                            info["lit_huf_fse"] += 1
                        else:
                            info["lit_huf_direct"] += 1
                    else:
                        info["lit_treeless"] += 1
                    seq_off = lit_hdr + csize
                if seq_off < len(b):
                    nb0 = b[seq_off]
                    if nb0 == 0:
                        info["seq_zero"] += 1
                    else:
                        if nb0 < 128:
                            moff = seq_off + 1
                        elif nb0 < 255:
                            moff = seq_off + 2
                        else:
                            moff = seq_off + 3
                        if moff < len(b):
                            modes = b[moff]
                            ll_m = (modes >> 6) & 3
                            of_m = (modes >> 4) & 3
                            ml_m = (modes >> 2) & 3
                            info["seq_modes"][ll_m] += 1
                            info["seq_modes"][of_m] += 1
                            info["seq_modes"][ml_m] += 1
            pos += 1 if btype == 1 else bsz
            if last:
                break
        if has_ck:
            pos += 4
    return info


def zstd_verify_cli(zst: bytes, expected: bytes, label: str) -> tuple[bool, str]:
    assert ZSTD_CLI, "zstd CLI required"
    rt = subprocess.run([ZSTD_CLI, "-t", "-q"], input=zst, capture_output=True)
    if rt.returncode != 0:
        return False, f"{label}: zstd -t failed: {rt.stderr.decode(errors='replace')}"
    rd = subprocess.run([ZSTD_CLI, "-d", "-q", "-c"], input=zst, capture_output=True)
    if rd.returncode != 0:
        return False, f"{label}: zstd -d failed: {rd.stderr.decode(errors='replace')}"
    if rd.stdout != expected:
        return False, f"{label}: zstd -d output mismatch (got {len(rd.stdout)} B, want {len(expected)} B)"
    return True, ""


def lz4_verify_cli(lz4_bytes: bytes, expected: bytes, label: str) -> tuple[bool, str]:
    assert LZ4_CLI, "lz4 CLI required"
    rd = subprocess.run([LZ4_CLI, "-d", "-q", "-c"], input=lz4_bytes, capture_output=True)
    if rd.returncode != 0:
        return False, f"{label}: lz4 -d failed: {rd.stderr.decode(errors='replace')}"
    if rd.stdout != expected:
        return False, f"{label}: lz4 -d mismatch (got {len(rd.stdout)} B, want {len(expected)} B)"
    return True, ""


def make_utf8_skewed(seed: int, n: int) -> bytes:
    """Multi-byte UTF-8 corpus with bytes > 128 and realistic skewed frequency distribution."""
    rng = random.Random(seed)
    phrases = [
        "café résumé naïve über façade ".encode("utf-8"),
        "日本語のテキスト圧縮テスト ".encode("utf-8"),
        "Ελληνικά κείμενα και σύμβολα ".encode("utf-8"),
        "Кириллица проверка кодека ".encode("utf-8"),
        "struct Alpha { x: U64, y: Bytes } // ★✓ ".encode("utf-8"),
        "fn compress(level: Int) -> Bytes — §8878\n".encode("utf-8"),
    ]
    weights = [35, 22, 16, 12, 9, 6]
    out = bytearray()
    idx = 0
    while len(out) < n:
        p = rng.choices(phrases, weights=weights, k=1)[0]
        out.extend(p)
        if idx % 7 == 0:
            out.extend(f"[{idx:05d}:{rng.randrange(1000):03d}]".encode("utf-8"))
        idx += 1
    return bytes(out[:n])


def make_binary_skewed(seed: int, n: int) -> bytes:
    """All 256 byte values present, heavily skewed toward structured binary distributions."""
    rng = random.Random(seed)
    weights = [1.0 / ((i + 1) ** 1.35) for i in range(256)]
    syms = list(range(256))
    rng.shuffle(syms)
    return bytes(rng.choices(syms, weights=weights, k=n))


def make_high_bytes_only(seed: int, n: int) -> bytes:
    """Only byte values 128..255 with skewed frequencies (forces FSE Huffman weights)."""
    rng = random.Random(seed)
    syms = list(range(128, 256))
    weights = [1.0 / ((i + 1) ** 1.4) for i in range(128)]
    return bytes(rng.choices(syms, weights=weights, k=n))


def py_adler_boundary_sigs() -> tuple[int, int, int]:
    """Compute exact Python zlib.adler32 digests matching the Sweat exhaustive boundary check."""
    # Pattern 1: 6000 pseudorandom bytes (LCG matching Sweat)
    buf = bytearray(6000)
    s = 0x13579BDF
    for i in range(6000):
        s = (s * 1664525 + 1013904223) & 0xFFFFFFFF
        buf[i] = (s >> 24) & 0xFF
    b_rand = bytes(buf)

    acc_rand = 0
    acc_split = 0
    for length in range(0, 6001):
        a = zlib.adler32(b_rand[:length]) & 0xFFFFFFFF
        acc_rand = ((acc_rand * 131) ^ a) & 0xFFFFFFFF
        mid = length // 3
        a1 = zlib.adler32(b_rand[:mid], 1) & 0xFFFFFFFF
        a2 = zlib.adler32(b_rand[mid:length], a1) & 0xFFFFFFFF
        assert a == a2
        acc_split = ((acc_split * 131) ^ a2) & 0xFFFFFFFF

    # Pattern 2: 70,000 all-0xFF bytes (crosses 65,536-byte SWAR deferred-modulo boundary)
    a_ff = zlib.adler32(b"\xff" * 70000) & 0xFFFFFFFF
    return acc_rand, acc_split, a_ff


def build_cross_target_source() -> tuple[str, dict[str, int]]:
    """Build a `@forbid(unsafe)` Sweat program verifying ALL 5 Wave 12 components
    across x86_64 (--release, --no-opt), aarch64 (QEMU), and wasm32 (Node WASI)."""
    # Embed small real XZ vectors covering CRC64, CRC32, SHA256, None, Delta+x86 BCJ, multi-stream
    xz_text = (b"wave12 xz lzma2 cross-target test payload 0123456789\n" * 80)
    xz_crc64 = lzma.compress(xz_text, check=lzma.CHECK_CRC64)
    xz_crc32 = lzma.compress(xz_text, check=lzma.CHECK_CRC32)
    xz_sha256 = lzma.compress(xz_text, check=lzma.CHECK_SHA256)
    xz_none = lzma.compress(xz_text, check=lzma.CHECK_NONE)
    bcj_raw = bytes.fromhex("e801000000e90200000090909090") * 200
    xz_bcj = lzma.compress(
        bcj_raw,
        filters=[
            {"id": lzma.FILTER_X86, "start_offset": 0x1000},
            {"id": lzma.FILTER_DELTA, "dist": 4},
            {"id": lzma.FILTER_LZMA2},
        ],
        check=lzma.CHECK_CRC64,
    )
    xz_multi = xz_crc32 + b"\x00\x00\x00\x00" + xz_crc64
    xz_bad_crc = bytearray(xz_crc64)
    xz_bad_crc[-14] ^= 0x55
    xz_trunc = xz_crc64[:-7]

    # Expected Adler-32 values for boundary lengths on all-0xFF + LCG
    adler_lens = [0, 1, 15, 16, 17, 127, 128, 129, 255, 256, 5551, 5552, 5553, 6000]
    buf = bytearray(6000)
    s = 0x13579BDF
    for i in range(6000):
        s = (s * 1664525 + 1013904223) & 0xFFFFFFFF
        buf[i] = (s >> 24) & 0xFF
    b_rand = bytes(buf)
    adler_digest = 0
    for ln in adler_lens:
        a = zlib.adler32(b_rand[:ln]) & 0xFFFFFFFF
        adler_digest = ((adler_digest * 131) ^ a) & 0xFFFFFFFF
    adler_ff70k = zlib.adler32(b"\xff" * 70000) & 0xFFFFFFFF

    expected = {
        "adler_digest": adler_digest,
        "adler_ff70k": adler_ff70k,
        "xz_text_crc": zlib.crc32(xz_text) & 0xFFFFFFFF,
        "xz_bcj_crc": zlib.crc32(bcj_raw) & 0xFFFFFFFF,
    }

    src = f"""@forbid(unsafe)
module wave12_parity

use std.compress (
  adler32, adler32_update, crc32,
  deflate_raw, inflate_raw,
  zlib_compress, zlib_decompress,
  gzip_compress, gzip_decompress,
  Deflater,
  lz4_compress_block, lz4_decompress_block,
  lz4_compress_frame, lz4_decompress_frame,
  zstd_compress, zstd_decompress
)
use std.xz (xz_decompress)
use std.io (println)
use std.rt (heap_live_count, to_u8, to_usize, to_u32, to_int, wrapping_add, wrapping_mul)

fn hex_nib(c: U8) -> U8 {{
  if c >= 48u8 && c <= 57u8 {{ return c - 48u8 }}
  if c >= 97u8 && c <= 102u8 {{ return c - 87u8 }}
  if c >= 65u8 && c <= 70u8 {{ return c - 55u8 }}
  0u8
}}

fn unhex(s: String) -> Bytes {{
  let sb = s.as_bytes()
  let n = sb.len() / 2usize
  var out = Bytes.with_capacity(n)
  var i: USize = 0usize
  while i < n {{
    let hi = hex_nib(sb[i * 2usize])
    let lo = hex_nib(sb[i * 2usize + 1usize])
    (inout out).push((hi << 4u8) | lo)
    i += 1usize
  }}
  out
}}

fn mix_u32(acc: U32, v: U32) -> U32 {{
  wrapping_mul(acc, 131u32) ^ v
}}

fn make_lcg(n: USize, seed0: U32) -> Bytes {{
  var out = Bytes.with_capacity(n)
  var s = seed0
  var i: USize = 0usize
  while i < n {{
    s = wrapping_add(wrapping_mul(s, 1664525u32), 1013904223u32)
    (inout out).push(to_u8((s >> 24u32) & 255u32))
    i += 1usize
  }}
  out
}}

fn make_utf8_text(n: USize) -> Bytes {{
  var out = Bytes.with_capacity(n)
  // Mix ASCII + UTF-8 multi-byte sequences (bytes 0x80..0xef)
  let pat = unhex("636166c3a92072c3a973756dc3a920e697a5e69cace8aa9e20666e20636f6d7072657373282920e28094200a")
  var seed: U32 = 0x2468ace1u32
  var k: USize = 0usize
  while out.len() < n {{
    seed = wrapping_add(wrapping_mul(seed, 1664525u32), 1013904223u32)
    let pick = to_usize((seed >> 24u32) & 7u32)
    if pick < 5usize {{
      var j: USize = 0usize
      while j < pat.len() && out.len() < n {{
        (inout out).push(pat[j])
        j += 1usize
      }}
    }} else {{
      // High-byte skewed variation
      (inout out).push(to_u8(128usize + (k % 96usize)))
      if out.len() < n {{ (inout out).push(to_u8(32usize + ((k * 7usize) % 90usize))) }}
    }}
    k += 1usize
  }}
  out
}}

fn make_skewed_bin(n: USize) -> Bytes {{
  var out = Bytes.with_capacity(n)
  var seed: U32 = 0x99887766u32
  var i: USize = 0usize
  while i < n {{
    seed = wrapping_add(wrapping_mul(seed, 1664525u32), 1013904223u32)
    let r = to_usize((seed >> 16u32) & 65535u32)
    // Concentrate weight in low/high buckets while covering all 256 byte values
    let b = if r < 24000usize {{ i % 16usize }}
            else if r < 46000usize {{ 128usize + (i % 32usize) }}
            else {{ r & 255usize }}
    (inout out).push(to_u8(b))
    i += 1usize
  }}
  out
}}

fn check_zstd_all() io -> U32 {{
  var sig: U32 = 0x1111u32
  let utf8_16k = make_utf8_text(16384usize)
  let utf8_multi = make_utf8_text(142000usize)
  let bin_16k = make_skewed_bin(16384usize)
  let rle_8k = Bytes.filled(8192usize, 90u8)
  let rand_4k = make_lcg(4096usize, 0xabcdef01u32)
  let tiny1 = b"x"
  let tiny13 = b"hello, sweat!"
  let empty = Bytes.empty()

  let levels: [Int; 6] = [0, 1, 2, 3, 6, 9]
  var li: USize = 0usize
  while li < 6usize {{
    let lv = levels[li]
    // Test empty, tiny1, tiny13, utf8_16k, bin_16k, rle_8k, rand_4k
    var samples: List[Bytes] = List.empty()
    samples.push(empty)
    samples.push(tiny1)
    samples.push(tiny13)
    samples.push(utf8_16k)
    samples.push(bin_16k)
    samples.push(rle_8k)
    samples.push(rand_4k)
    var si: USize = 0usize
    while si < samples.len() {{
      let raw = samples[si]
      let z = zstd_compress(raw, lv)
      sig = mix_u32(sig, to_u32(z.len()))
      sig = mix_u32(sig, crc32(z))
      match zstd_decompress(z, 0usize) {{
        .ok(dec) {{
          if dec.len() != raw.len() || crc32(dec) != crc32(raw) {{
            println("FAIL_ZSTD lv=" + String.from_int(lv) + " si=" + String.from_int(to_int(si)))
            return 0u32
          }}
        }}
        .err(e) {{
          println("FAIL_ZSTD_ERR " + e)
          return 0u32
        }}
      }}
      si += 1usize
    }}
    li += 1usize
  }}

  // Multi-block UTF-8 (> 128 KiB -> exercises treeless Huffman & cross-block window)
  let mlvs: [Int; 3] = [1, 3, 6]
  var mi: USize = 0usize
  while mi < 3usize {{
    let z = zstd_compress(utf8_multi, mlvs[mi])
    sig = mix_u32(sig, to_u32(z.len()))
    sig = mix_u32(sig, crc32(z))
    match zstd_decompress(z, 0usize) {{
      .ok(dec) {{
        if dec.len() != utf8_multi.len() || crc32(dec) != crc32(utf8_multi) {{
          println("FAIL_ZSTD_MULTI")
          return 0u32
        }}
      }}
      .err(e) {{
        println("FAIL_ZSTD_MULTI_ERR " + e)
        return 0u32
      }}
    }}
    mi += 1usize
  }}
  sig
}}

fn check_deflate_all() io -> U32 {{
  var sig: U32 = 0x2222u32
  let txt = make_utf8_text(24576usize)
  let rle = Bytes.filled(8192usize, 65u8)
  let rnd = make_lcg(4096usize, 0x55aa3311u32)
  let empty = Bytes.empty()
  let levels: [Int; 4] = [0, 1, 6, 9]
  var li: USize = 0usize
  while li < 4usize {{
    let lv = levels[li]
    // zlib
    let z1 = zlib_compress(txt, lv)
    sig = mix_u32(sig, to_u32(z1.len()))
    sig = mix_u32(sig, crc32(z1))
    match zlib_decompress(z1, 0usize) {{
      .ok(u) {{ if u.len() != txt.len() || crc32(u) != crc32(txt) {{ println("FAIL_ZLIB"); return 0u32 }} }}
      .err(e) {{ println("FAIL_ZLIB_ERR " + e); return 0u32 }}
    }}
    // deflate_raw
    let d1 = deflate_raw(rle, lv)
    sig = mix_u32(sig, crc32(d1))
    match inflate_raw(d1, 0usize) {{
      .ok(u) {{ if u.len() != rle.len() || crc32(u) != crc32(rle) {{ println("FAIL_RAW"); return 0u32 }} }}
      .err(e) {{ println("FAIL_RAW_ERR " + e); return 0u32 }}
    }}
    // gzip
    let g1 = gzip_compress(rnd, lv)
    sig = mix_u32(sig, crc32(g1))
    match gzip_decompress(g1, 0usize) {{
      .ok(u) {{ if u.len() != rnd.len() || crc32(u) != crc32(rnd) {{ println("FAIL_GZIP"); return 0u32 }} }}
      .err(e) {{ println("FAIL_GZIP_ERR " + e); return 0u32 }}
    }}
    // empty
    let ze = zlib_compress(empty, lv)
    match zlib_decompress(ze, 0usize) {{
      .ok(u) {{ if u.len() != 0usize {{ println("FAIL_ZEMPTY"); return 0u32 }} }}
      .err(_) {{ println("FAIL_ZEMPTY_ERR"); return 0u32 }}
    }}
    li += 1usize
  }}

  // Streaming Deflater in 1024B chunks
  var def = Deflater.new_zlib(6)
  var sout = Bytes.empty()
  var off: USize = 0usize
  while off < txt.len() {{
    var end = off + 1024usize
    if end > txt.len() {{ end = txt.len() }}
    var ch = Bytes.with_capacity(end - off)
    var k = off
    while k < end {{ (inout ch).push(txt[k]); k += 1usize }}
    sout.extend((inout def).write(ch))
    off = end
  }}
  sout.extend((inout def).finish())
  sig = mix_u32(sig, crc32(sout))
  match zlib_decompress(sout, 0usize) {{
    .ok(u) {{ if u.len() != txt.len() || crc32(u) != crc32(txt) {{ println("FAIL_STREAM_DEF"); return 0u32 }} }}
    .err(e) {{ println("FAIL_STREAM_DEF_ERR " + e); return 0u32 }}
  }}
  sig
}}

fn check_lz4_all() io -> U32 {{
  var sig: U32 = 0x3333u32
  let txt = make_utf8_text(32768usize)
  let rle = Bytes.filled(16384usize, 77u8)
  let rnd = make_lcg(8192usize, 0x31415926u32)
  let empty = Bytes.empty()
  let tiny = b"ab"

  var samples: List[Bytes] = List.empty()
  samples.push(empty)
  samples.push(tiny)
  samples.push(rle)
  samples.push(txt)
  samples.push(rnd)

  var i: USize = 0usize
  while i < samples.len() {{
    let raw = samples[i]
    let blk = lz4_compress_block(raw)
    sig = mix_u32(sig, to_u32(blk.len()))
    sig = mix_u32(sig, crc32(blk))
    match lz4_decompress_block(blk, raw.len() + 64usize) {{
      .ok(u) {{ if u.len() != raw.len() || crc32(u) != crc32(raw) {{ println("FAIL_LZ4_BLK"); return 0u32 }} }}
      .err(e) {{ println("FAIL_LZ4_BLK_ERR " + e); return 0u32 }}
    }}
    let frm = lz4_compress_frame(raw)
    sig = mix_u32(sig, to_u32(frm.len()))
    sig = mix_u32(sig, crc32(frm))
    match lz4_decompress_frame(frm, raw.len() + 64usize) {{
      .ok(u) {{ if u.len() != raw.len() || crc32(u) != crc32(raw) {{ println("FAIL_LZ4_FRM"); return 0u32 }} }}
      .err(e) {{ println("FAIL_LZ4_FRM_ERR " + e); return 0u32 }}
    }}
    i += 1usize
  }}
  sig
}}

fn check_adler_all() io -> U32 {{
  let full = make_lcg(6000usize, 0x13579bdfu32)
  let lens: [USize; 14] = [0usize, 1usize, 15usize, 16usize, 17usize, 127usize, 128usize, 129usize, 255usize, 256usize, 5551usize, 5552usize, 5553usize, 6000usize]
  var acc: U32 = 0u32
  var i: USize = 0usize
  while i < 14usize {{
    let ln = lens[i]
    var sub = Bytes.with_capacity(ln)
    var j: USize = 0usize
    while j < ln {{ (inout sub).push(full[j]); j += 1usize }}
    let a = adler32(sub)
    let mid = ln / 3usize
    var p1 = Bytes.with_capacity(mid)
    var p2 = Bytes.with_capacity(ln - mid)
    j = 0usize
    while j < mid {{ (inout p1).push(full[j]); j += 1usize }}
    while j < ln {{ (inout p2).push(full[j]); j += 1usize }}
    let a_inc = adler32_update(adler32_update(1u32, p1), p2)
    if a != a_inc {{ println("FAIL_ADLER_INC"); return 0u32 }}
    acc = mix_u32(acc, a)
    i += 1usize
  }}
  if acc != {expected["adler_digest"]}u32 {{
    println("FAIL_ADLER_DIGEST")
    return 0u32
  }}
  let ff70k = Bytes.filled(70000usize, 255u8)
  let aff = adler32(ff70k)
  if aff != {expected["adler_ff70k"]}u32 {{
    println("FAIL_ADLER_FF70K")
    return 0u32
  }}
  mix_u32(acc, aff)
}}

fn check_xz_all() io -> U32 {{
  var sig: U32 = 0x5555u32
  let want_len: USize = {len(xz_text)}usize
  let want_crc: U32 = {expected["xz_text_crc"]}u32

  let x64 = unhex({hex_lit(xz_crc64)})
  let x32 = unhex({hex_lit(xz_crc32)})
  let xsh = unhex({hex_lit(xz_sha256)})
  let xno = unhex({hex_lit(xz_none)})
  let xbcj = unhex({hex_lit(xz_bcj)})
  let xmul = unhex({hex_lit(xz_multi)})
  let xbad = unhex({hex_lit(bytes(xz_bad_crc))})
  let xtr = unhex({hex_lit(xz_trunc)})

  var streams: List[Bytes] = List.empty()
  streams.push(x64)
  streams.push(x32)
  streams.push(xsh)
  streams.push(xno)
  var i: USize = 0usize
  while i < streams.len() {{
    match xz_decompress(streams[i], want_len) {{
      .ok(u) {{
        if u.len() != want_len || crc32(u) != want_crc {{ println("FAIL_XZ_DEC"); return 0u32 }}
        sig = mix_u32(sig, crc32(u))
      }}
      .err(e) {{ println("FAIL_XZ_ERR " + e); return 0u32 }}
    }}
    // Strict cap rejection
    match xz_decompress(streams[i], want_len - 1usize) {{
      .ok(_) {{ println("FAIL_XZ_CAP"); return 0u32 }}
      .err(_) {{}}
    }}
    i += 1usize
  }}

  match xz_decompress(xbcj, {len(bcj_raw)}usize) {{
    .ok(u) {{
      if u.len() != {len(bcj_raw)}usize || crc32(u) != {expected["xz_bcj_crc"]}u32 {{ println("FAIL_XZ_BCJ"); return 0u32 }}
      sig = mix_u32(sig, crc32(u))
    }}
    .err(e) {{ println("FAIL_XZ_BCJ_ERR " + e); return 0u32 }}
  }}

  match xz_decompress(xmul, want_len * 2usize) {{
    .ok(u) {{
      if u.len() != want_len * 2usize {{ println("FAIL_XZ_MUL"); return 0u32 }}
      sig = mix_u32(sig, crc32(u))
    }}
    .err(e) {{ println("FAIL_XZ_MUL_ERR " + e); return 0u32 }}
  }}
  match xz_decompress(xmul, want_len * 2usize - 1usize) {{
    .ok(_) {{ println("FAIL_XZ_MUL_CAP"); return 0u32 }}
    .err(_) {{}}
  }}
  match xz_decompress(xbad, want_len) {{
    .ok(_) {{ println("FAIL_XZ_BADCRC"); return 0u32 }}
    .err(_) {{}}
  }}
  match xz_decompress(xtr, want_len) {{
    .ok(_) {{ println("FAIL_XZ_TRUNC"); return 0u32 }}
    .err(_) {{}}
  }}
  sig
}}

fn run_suite() io -> U32 {{
  let s1 = check_zstd_all()
  if s1 == 0u32 {{ return 0u32 }}
  let s2 = check_deflate_all()
  if s2 == 0u32 {{ return 0u32 }}
  let s3 = check_lz4_all()
  if s3 == 0u32 {{ return 0u32 }}
  let s4 = check_adler_all()
  if s4 == 0u32 {{ return 0u32 }}
  let s5 = check_xz_all()
  if s5 == 0u32 {{ return 0u32 }}
  mix_u32(mix_u32(mix_u32(mix_u32(s1, s2), s3), s4), s5)
}}

fn main() io -> Unit {{
  // Warm up lazy CRC/FSE tables before leak baseline
  let _ = run_suite()
  let live0 = heap_live_count()
  let sig = run_suite()
  let live1 = heap_live_count()
  let delta = live1 - live0
  println("WAVE12_PARITY_SIG=" + sig.to_string())
  println("HEAP_DELTA=" + delta.to_string())
  if sig != 0u32 && delta == 0 {{
    println("WAVE12_ALL_OK")
  }}
}}
"""
    return src, expected


DRIVER_SWT = """@forbid(unsafe)
module wave12_driver

use std.compress (
  adler32, adler32_update, crc32,
  deflate_raw, inflate_raw,
  zlib_compress, zlib_decompress,
  gzip_compress, gzip_decompress,
  Deflater,
  lz4_compress_block, lz4_decompress_block,
  lz4_compress_frame, lz4_decompress_frame,
  zstd_compress, zstd_decompress
)
use std.xz (xz_decompress)
use std.fs (read_bounded, atomic_write_bytes)
use std.env (args)
use std.io (println)
use std.rt (heap_live_count, to_u8, to_usize, to_u32, to_int, wrapping_add, wrapping_mul)

fn read_in(path: String) io -> Bytes {
  match read_bounded(path, 134217728usize) {
    .ok(v) { v.as_bytes() }
    .err(e) { panic("read failed: " + e.message) }
  }
}

fn write_out(path: String, ref b: Bytes) io -> Unit {
  match atomic_write_bytes(path, b) {
    .ok(_) {}
    .err(e) { panic("write failed: " + e.message) }
  }
}

fn run_adler_exhaustive() io -> Unit {
  // Build 6000-byte LCG buffer matching Python
  var buf = Bytes.with_capacity(6000usize)
  var s: U32 = 0x13579bdfu32
  var i: USize = 0usize
  while i < 6000usize {
    s = wrapping_add(wrapping_mul(s, 1664525u32), 1013904223u32)
    (inout buf).push(to_u8((s >> 24u32) & 255u32))
    i += 1usize
  }
  var acc_rand: U32 = 0u32
  var acc_split: U32 = 0u32
  var ln: USize = 0usize
  while ln <= 6000usize {
    var sub = Bytes.with_capacity(ln)
    var k: USize = 0usize
    while k < ln { (inout sub).push(buf[k]); k += 1usize }
    let a = adler32(sub)
    acc_rand = wrapping_mul(acc_rand, 131u32) ^ a
    let mid = ln / 3usize
    var p1 = Bytes.with_capacity(mid)
    var p2 = Bytes.with_capacity(ln - mid)
    k = 0usize
    while k < mid { (inout p1).push(buf[k]); k += 1usize }
    while k < ln { (inout p2).push(buf[k]); k += 1usize }
    let a2 = adler32_update(adler32_update(1u32, p1), p2)
    acc_split = wrapping_mul(acc_split, 131u32) ^ a2
    ln += 1usize
  }
  let ff70k = Bytes.filled(70000usize, 255u8)
  let aff = adler32(ff70k)
  println("ADLER_OK " + acc_rand.to_string() + " " + acc_split.to_string() + " " + aff.to_string())
}

fn do_cmd(ref a: List[String]) io -> Unit {
  let cmd = a[1usize]
  if cmd == "adler_all" {
    run_adler_exhaustive()
    return
  }
  if cmd == "zstd" {
    let lv = to_int(a[2usize].parse_u64().unwrap_or(3u64))
    let raw = read_in(a[3usize])
    let z = zstd_compress(raw, lv)
    match zstd_decompress(z, 0usize) {
      .ok(u) { if u.len() != raw.len() || crc32(u) != crc32(raw) { panic("zstd round-trip mismatch") } }
      .err(e) { panic("zstd round-trip err: " + e) }
    }
    write_out(a[4usize], z)
    println("OK " + z.len().to_string())
    return
  }
  if cmd == "zlib" {
    let lv = to_int(a[2usize].parse_u64().unwrap_or(6u64))
    let raw = read_in(a[3usize])
    let z = zlib_compress(raw, lv)
    match zlib_decompress(z, 0usize) {
      .ok(u) { if u.len() != raw.len() || crc32(u) != crc32(raw) { panic("zlib round-trip mismatch") } }
      .err(e) { panic("zlib round-trip err: " + e) }
    }
    write_out(a[4usize], z)
    println("OK " + z.len().to_string())
    return
  }
  if cmd == "gzip" {
    let lv = to_int(a[2usize].parse_u64().unwrap_or(6u64))
    let raw = read_in(a[3usize])
    let z = gzip_compress(raw, lv)
    match gzip_decompress(z, 0usize) {
      .ok(u) { if u.len() != raw.len() || crc32(u) != crc32(raw) { panic("gzip round-trip mismatch") } }
      .err(e) { panic("gzip round-trip err: " + e) }
    }
    write_out(a[4usize], z)
    println("OK " + z.len().to_string())
    return
  }
  if cmd == "deflate" {
    let lv = to_int(a[2usize].parse_u64().unwrap_or(6u64))
    let raw = read_in(a[3usize])
    let z = deflate_raw(raw, lv)
    match inflate_raw(z, 0usize) {
      .ok(u) { if u.len() != raw.len() || crc32(u) != crc32(raw) { panic("deflate round-trip mismatch") } }
      .err(e) { panic("deflate round-trip err: " + e) }
    }
    write_out(a[4usize], z)
    println("OK " + z.len().to_string())
    return
  }
  if cmd == "deflater" {
    let lv = to_int(a[2usize].parse_u64().unwrap_or(6u64))
    let raw = read_in(a[3usize])
    var def = Deflater.new_zlib(lv)
    var out = Bytes.empty()
    var off: USize = 0usize
    while off < raw.len() {
      var end = off + 4096usize
      if end > raw.len() { end = raw.len() }
      var ch = Bytes.with_capacity(end - off)
      var k = off
      while k < end { (inout ch).push(raw[k]); k += 1usize }
      out.extend((inout def).write(ch))
      off = end
    }
    out.extend((inout def).finish())
    match zlib_decompress(out, 0usize) {
      .ok(u) { if u.len() != raw.len() || crc32(u) != crc32(raw) { panic("deflater round-trip mismatch") } }
      .err(e) { panic("deflater round-trip err: " + e) }
    }
    write_out(a[4usize], out)
    println("OK " + out.len().to_string())
    return
  }
  if cmd == "lz4_blk" {
    let raw = read_in(a[2usize])
    let z = lz4_compress_block(raw)
    match lz4_decompress_block(z, raw.len() + 64usize) {
      .ok(u) { if u.len() != raw.len() || crc32(u) != crc32(raw) { panic("lz4_blk round-trip mismatch") } }
      .err(e) { panic("lz4_blk round-trip err: " + e) }
    }
    write_out(a[3usize], z)
    println("OK " + z.len().to_string())
    return
  }
  if cmd == "lz4_frm" {
    let raw = read_in(a[2usize])
    let z = lz4_compress_frame(raw)
    match lz4_decompress_frame(z, raw.len() + 64usize) {
      .ok(u) { if u.len() != raw.len() || crc32(u) != crc32(raw) { panic("lz4_frm round-trip mismatch") } }
      .err(e) { panic("lz4_frm round-trip err: " + e) }
    }
    write_out(a[3usize], z)
    println("OK " + z.len().to_string())
    return
  }
  if cmd == "xz" {
    let raw = read_in(a[2usize])
    let cap = to_usize(a[3usize].parse_u64().unwrap_or(0u64))
    match xz_decompress(raw, cap) {
      .ok(u) {
        if a.len() > 4usize && a[4usize] != "-" {
          write_out(a[4usize], u)
        }
        println("OK " + u.len().to_string() + " " + crc32(u).to_string())
      }
      .err(e) {
        println("ERR " + e)
      }
    }
    return
  }
  panic("unknown cmd: " + cmd)
}

fn main() io -> Unit {
  let a = args()
  // Warm up lazy CRC/FSE global tables on a tiny input before measuring leaks
  let _ = zstd_compress(b"warmup", 1)
  let _ = gzip_compress(b"warmup", 1)
  let _ = lz4_compress_frame(b"warmup")
  let _ = xz_decompress(b"short", 16usize)
  let live0 = heap_live_count()
  do_cmd(a)
  let live1 = heap_live_count()
  println("HEAP_DELTA=" + (live1 - live0).to_string())
}
"""


def run_driver(exe: Path, argv: list[str], timeout: int = 120) -> tuple[str, int]:
    r = subprocess.run([str(exe), *argv], capture_output=True, text=True, timeout=timeout)
    if r.returncode != 0:
        raise RuntimeError(f"driver {argv} failed rc={r.returncode}: out={r.stdout!r} err={r.stderr!r}")
    lines = [ln.strip() for ln in r.stdout.strip().splitlines() if ln.strip()]
    delta = -1
    first = ""
    for ln in lines:
        if ln.startswith("HEAP_DELTA="):
            delta = int(ln.split("=", 1)[1])
        elif not first:
            first = ln
    return first, delta


def run_host_interop(compiler: Path, td: Path) -> None:
    print("\n=== 2. Differential Interop vs Host /usr/bin/zstd, zlib/gzip, /usr/bin/lz4 & xz ===")
    drv_src = td / "wave12_driver.swt"
    drv_src.write_text(DRIVER_SWT)
    drv_bin = td / "wave12_driver"
    rb = subprocess.run(
        [str(compiler), "build", "--no-cache", "--release", "-o", str(drv_bin), "--human", str(drv_src)],
        capture_output=True,
        text=True,
    )
    check(rb.returncode == 0, "Build @forbid(unsafe) host interop driver", rb.stdout + rb.stderr)
    if rb.returncode != 0:
        return
    ok_pie, pie_err = assert_zero_libc_pie(str(drv_bin))
    check(ok_pie, "Host interop driver is zero-libc PIE / NX ELF", pie_err)

    code1 = (ROOT / "compiler/src/codegen.swt").read_bytes()
    code4 = code1 * 4
    code6 = code1 * 6  # > 8 MiB
    utf8_320k = make_utf8_skewed(42, 320000)
    bin_300k = make_binary_skewed(77, 300000)
    hi_200k = make_high_bytes_only(99, 200000)
    rng = random.Random(2026)
    rand_4k = rng.randbytes(4096)
    rand_200k = rng.randbytes(200000)

    def write_tmp(name: str, data: bytes) -> Path:
        p = td / name
        p.write_bytes(data)
        return p

    # ---- 2a. Zstandard encoder interop & RFC 8878 feature audit ----
    tiny_ok = True
    tiny_err = ""
    for sz in [0, 1, 2, 7, 13, 16, 31, 32, 63, 64]:
        raw = bytes((i * 37 + 13) & 255 for i in range(sz))
        pi = write_tmp(f"tiny_{sz}.in", raw)
        for lv in (1, 3, 6):
            po = td / f"tiny_{sz}_L{lv}.zst"
            res, delta = run_driver(drv_bin, ["zstd", str(lv), str(pi), str(po)])
            if delta != 0 or not res.startswith("OK "):
                tiny_ok, tiny_err = False, f"sz={sz} L{lv}: res={res} delta={delta}"
                break
            ok_c, err_c = zstd_verify_cli(po.read_bytes(), raw, f"tiny_{sz}_L{lv}")
            if not ok_c:
                tiny_ok, tiny_err = False, err_c
                break
        if not tiny_ok:
            break
    check(tiny_ok, "Zstd L1/L3/L6 tiny payloads (0..64 B) interop with /usr/bin/zstd -t/-d + 0 leaks", tiny_err)

    p_c1 = write_tmp("code1.in", code1)
    p_c4 = write_tmp("code4.in", code4)
    p_c6 = write_tmp("code6.in", code6)
    p_utf8 = write_tmp("utf8_320k.in", utf8_320k)
    p_bin = write_tmp("bin_300k.in", bin_300k)
    p_hi = write_tmp("hi_200k.in", hi_200k)
    p_r4 = write_tmp("rand_4k.in", rand_4k)
    p_r200 = write_tmp("rand_200k.in", rand_200k)

    c4_sizes: dict[int, int] = {}
    c4_feats: dict[int, dict] = {}
    zstd_all_ok = True
    zstd_err = ""
    for name, pin, raw, levels in [
        ("code1", p_c1, code1, [0, 1, 2, 3, 6, 9]),
        ("code4", p_c4, code4, [1, 2, 3, 6, 9]),
        ("code6_8m", p_c6, code6, [3, 6]),
        ("utf8_320k", p_utf8, utf8_320k, [1, 3, 6]),
        ("bin_300k", p_bin, bin_300k, [1, 3, 6]),
        ("hi_200k", p_hi, hi_200k, [1, 3, 6]),
        ("rand_4k", p_r4, rand_4k, [1, 3, 6]),
        ("rand_200k", p_r200, rand_200k, [1, 3, 6]),
    ]:
        for lv in levels:
            po = td / f"{name}_L{lv}.zst"
            res, delta = run_driver(drv_bin, ["zstd", str(lv), str(pin), str(po)])
            zbytes = po.read_bytes()
            if delta != 0 or not res.startswith("OK "):
                zstd_all_ok, zstd_err = False, f"{name} L{lv}: {res} delta={delta}"
                break
            ok_c, err_c = zstd_verify_cli(zbytes, raw, f"{name} L{lv}")
            if not ok_c:
                zstd_all_ok, zstd_err = False, err_c
                break
            feats = inspect_zstd_stream(zbytes)
            if name == "code4":
                c4_sizes[lv] = len(zbytes)
                c4_feats[lv] = feats
            elif name == "code6_8m" and lv == 6:
                check(
                    feats["single_segment_0"] == 1 and len(feats["window_sizes"]) == 1 and feats["window_sizes"][0] == 8 * 1024 * 1024,
                    f"Zstd L6 >8 MiB emits Single_Segment=0 + 8 MiB Window_Descriptor ({feats['window_sizes']})",
                )
            elif name == "utf8_320k" and lv == 3:
                check(
                    feats["lit_huf_fse"] > 0 and feats["lit_treeless"] > 0,
                    f"Zstd L3 UTF-8 (>128 B) emits FSE Huffman weights & treeless reuse (fse={feats['lit_huf_fse']}, treeless={feats['lit_treeless']})",
                )
            elif name == "hi_200k" and lv == 3:
                check(
                    feats["lit_huf_fse"] > 0,
                    f"Zstd L3 high-bytes-only (128..255) uses FSE Huffman weights (fse={feats['lit_huf_fse']}, raw={feats['lit_raw']})",
                )
        if not zstd_all_ok:
            break
    check(zstd_all_ok, "Zstd L0/L1/L2/L3/L6/L9 across code/UTF-8/binary/high-bytes/random/>8MiB verified by /usr/bin/zstd -t/-d + 0 leaks", zstd_err)

    check(
        c4_feats[3]["single_segment_0"] == 1 and c4_feats[3]["window_sizes"] == [4 * 1024 * 1024],
        f"Zstd L3 code4 (5.96 MB > 4 MiB) emits Single_Segment=0 + 4 MiB Window_Descriptor ({c4_feats[3]['window_sizes']})",
    )
    seq_m3 = c4_feats[3]["seq_modes"]
    check(
        seq_m3[2] > 0 and (seq_m3[3] > 0 or seq_m3[1] > 0),
        f"Zstd L3 emits adaptive Custom/Repeat/RLE FSE sequence tables ({seq_m3})",
    )
    check(
        c4_sizes[1] > c4_sizes[2] >= c4_sizes[3] > c4_sizes[6] >= c4_sizes[9],
        f"Zstd level progression on codegen x4: L1={c4_sizes[1]} > L2={c4_sizes[2]} >= L3={c4_sizes[3]} > L6={c4_sizes[6]} >= L9={c4_sizes[9]}",
    )
    sys_z3 = subprocess.run([ZSTD_CLI, "-3", "-q", "-c"], input=code4, capture_output=True, check=True).stdout
    sys_z6 = subprocess.run([ZSTD_CLI, "-6", "-q", "-c"], input=code4, capture_output=True, check=True).stdout
    check(
        c4_sizes[3] <= int(len(sys_z3) * 1.02),
        f"Zstd L3 ratio competitive with /usr/bin/zstd -3 on codegen x4 ({c4_sizes[3]} B vs sys {len(sys_z3)} B)",
    )
    check(
        c4_sizes[6] <= int(len(sys_z6) * 1.02),
        f"Zstd L6 ratio competitive with /usr/bin/zstd -6 on codegen x4 ({c4_sizes[6]} B vs sys {len(sys_z6)} B)",
    )

    # ---- 2b. DEFLATE / zlib / gzip interop across L0..L9 ----
    fl_ok = True
    fl_err = ""
    for lv in range(0, 10):
        po = td / f"c1_zlib_L{lv}.z"
        res, delta = run_driver(drv_bin, ["zlib", str(lv), str(p_c1), str(po)])
        if delta != 0 or not res.startswith("OK "):
            fl_ok, fl_err = False, f"zlib L{lv}: {res} delta={delta}"
            break
        dec = zlib.decompress(po.read_bytes())
        if dec != code1:
            fl_ok, fl_err = False, f"zlib L{lv} Python decode mismatch"
            break
    check(fl_ok, "zlib_compress levels 0..9 on codegen x1 decoded byte-exact by Python zlib + 0 leaks", fl_err)

    fl_modes_ok = True
    fl_modes_err = ""
    fl_c4: dict[int, int] = {}
    for cmd, lv, pin, raw, py_dec in [
        ("zlib", 1, p_c4, code4, lambda b: zlib.decompress(b)),
        ("zlib", 6, p_c4, code4, lambda b: zlib.decompress(b)),
        ("zlib", 9, p_c4, code4, lambda b: zlib.decompress(b)),
        ("gzip", 1, p_c4, code4, lambda b: gzip.decompress(b)),
        ("gzip", 6, p_utf8, utf8_320k, lambda b: gzip.decompress(b)),
        ("deflate", 1, p_bin, bin_300k, lambda b: zlib.decompress(b, -15)),
        ("deflate", 6, p_r200, rand_200k, lambda b: zlib.decompress(b, -15)),
        ("deflater", 1, p_c1, code1, lambda b: zlib.decompress(b)),
        ("deflater", 6, p_utf8, utf8_320k, lambda b: zlib.decompress(b)),
    ]:
        po = td / f"{cmd}_{lv}_{pin.name}.out"
        res, delta = run_driver(drv_bin, [cmd, str(lv), str(pin), str(po)])
        zb = po.read_bytes()
        if delta != 0 or not res.startswith("OK "):
            fl_modes_ok, fl_modes_err = False, f"{cmd} L{lv}: {res} delta={delta}"
            break
        if py_dec(zb) != raw:
            fl_modes_ok, fl_modes_err = False, f"{cmd} L{lv} {pin.name}: Python decode mismatch"
            break
        if cmd == "zlib" and pin == p_c4:
            fl_c4[lv] = len(zb)
    check(fl_modes_ok, "DEFLATE / zlib / gzip / streaming Deflater interop across code4, UTF-8, binary, random + 0 leaks", fl_modes_err)

    py_z1 = len(zlib.compress(code4, 1))
    py_z6 = len(zlib.compress(code4, 6))
    py_z9 = len(zlib.compress(code4, 9))
    check(
        fl_c4[1] <= int(py_z1 * 1.02) and fl_c4[6] <= int(py_z6 * 1.05) and fl_c4[9] <= int(py_z9 * 1.03),
        f"zlib codegen x4 ratio vs Python zlib: L1={fl_c4[1]} vs {py_z1}, L6={fl_c4[6]} vs {py_z6}, L9={fl_c4[9]} vs {py_z9}",
    )

    # ---- 2c. LZ4 block & frame interop vs /usr/bin/lz4 -d ----
    lz4_ok = True
    lz4_err = ""
    for name, pin, raw in [
        ("empty", write_tmp("lz4_empty.in", b""), b""),
        ("tiny1", write_tmp("lz4_t1.in", b"A"), b"A"),
        ("tiny17", write_tmp("lz4_t17.in", b"0123456789abcdef!"), b"0123456789abcdef!"),
        ("rle64k", write_tmp("lz4_rle.in", b"Q" * 65536), b"Q" * 65536),
        ("code1", p_c1, code1),
        ("code4_multiblk", p_c4, code4),
        ("rand200k", p_r200, rand_200k),
    ]:
        pb = td / f"lz4_{name}.blk"
        pf = td / f"lz4_{name}.lz4"
        res_b, db = run_driver(drv_bin, ["lz4_blk", str(pin), str(pb)])
        res_f, df = run_driver(drv_bin, ["lz4_frm", str(pin), str(pf)])
        if db != 0 or df != 0 or not res_b.startswith("OK ") or not res_f.startswith("OK "):
            lz4_ok, lz4_err = False, f"{name}: blk={res_b}({db}) frm={res_f}({df})"
            break
        ok_c, err_c = lz4_verify_cli(pf.read_bytes(), raw, f"lz4_{name}")
        if not ok_c:
            lz4_ok, lz4_err = False, err_c
            break
    check(lz4_ok, "LZ4 block & frame (empty, tiny, RLE, code1, >4 MiB multi-block code4, random) interop with /usr/bin/lz4 -d + 0 leaks", lz4_err)

    # ---- 2d. Exhaustive Adler-32 boundary oracle (every length 0..6000 + 70,000 all-0xFF) ----
    want_r, want_s, want_ff = py_adler_boundary_sigs()
    res_a, da = run_driver(drv_bin, ["adler_all"])
    want_line = f"ADLER_OK {want_r} {want_s} {want_ff}"
    check(
        res_a == want_line and da == 0,
        f"Adler-32 & adler32_update exhaustive oracle across all 6,001 lengths (0..6000) + 70,000 all-0xFF ({res_a})",
        f"got={res_a!r} want={want_line!r} delta={da}",
    )

    # ---- 2e. XZ / LZMA2 interop + bomb cap + corrupt/truncation security ----
    seed_xz = ROOT / "bootstrap/sweat-linux-x86_64.xz"
    seed_raw = lzma.decompress(seed_xz.read_bytes())
    seed_crc = zlib.crc32(seed_raw) & 0xFFFFFFFF
    res_x, dx = run_driver(drv_bin, ["xz", str(seed_xz), str(len(seed_raw)), "-"])
    check(
        res_x == f"OK {len(seed_raw)} {seed_crc}" and dx == 0,
        f"xz_decompress bootstrap/sweat-linux-x86_64.xz ({len(seed_raw)} B, crc={seed_crc}) + 0 leaks",
        f"got={res_x!r} delta={dx}",
    )
    res_cap, dcap = run_driver(drv_bin, ["xz", str(seed_xz), str(len(seed_raw) - 1), "-"])
    check(
        res_cap.startswith("ERR ") and dcap == 0,
        f"xz_decompress rejects max_output = len - 1 cleanly ({res_cap}) + 0 leaks",
        f"got={res_cap!r} delta={dcap}",
    )

    if XZ_CLI:
        xz_cli_ok = True
        xz_cli_err = ""
        sample_bin = bytes.fromhex("ef00000097000000938000000000009400000090e800000000000000") * 2048 + rand_4k
        sample_crc = zlib.crc32(sample_bin) & 0xFFFFFFFF
        for extra_args in [
            ["-c", "--check=crc64"],
            ["-c", "--check=crc32"],
            ["-c", "--check=sha256"],
            ["-c", "--check=none"],
            ["-c", "--x86", "--delta=dist=3", "--lzma2"],
        ]:
            packed = subprocess.check_output([XZ_CLI, *extra_args], input=sample_bin)
            px = write_tmp("cli_test.xz", packed)
            res_c, dc = run_driver(drv_bin, ["xz", str(px), str(len(sample_bin)), "-"])
            if res_c != f"OK {len(sample_bin)} {sample_crc}" or dc != 0:
                xz_cli_ok, xz_cli_err = False, f"{extra_args}: {res_c} delta={dc}"
                break
        check(xz_cli_ok, "xz_decompress decodes /usr/bin/xz streams (crc64/crc32/sha256/none/x86+delta+lzma2) + 0 leaks", xz_cli_err)


def run_benchmarks(compiler: Path, baseline: Path | None, td: Path) -> None:
    print("\n=== 4. Wave 12 Before/After Speed & Compression Ratio Benchmarks (x86-64 --release) ===")
    code1 = (ROOT / "compiler/src/codegen.swt").read_bytes()
    code4 = code1 * 4
    utf8_450k = make_utf8_skewed(42, 450000)
    bin_450k = make_binary_skewed(77, 450000)
    rand_1m = random.Random(12345).randbytes(1024 * 1024)
    seed_xz = (ROOT / "bootstrap/sweat-linux-x86_64.xz").read_bytes()
    seed_raw_len = len(lzma.decompress(seed_xz))

    p_c1 = td / "b_code1.bin"
    p_c4 = td / "b_code4.bin"
    p_u = td / "b_utf8.bin"
    p_b = td / "b_bin.bin"
    p_r = td / "b_rand1m.bin"
    p_xz = td / "b_seed.xz"
    p_c1.write_bytes(code1)
    p_c4.write_bytes(code4)
    p_u.write_bytes(utf8_450k)
    p_b.write_bytes(bin_450k)
    p_r.write_bytes(rand_1m)
    p_xz.write_bytes(seed_xz)

    bench_swt = f"""module wave12_bench

use std.compress (
  adler32,
  zlib_compress,
  lz4_compress_block, lz4_compress_frame,
  zstd_compress
)
use std.xz (xz_decompress)
use std.fs (read_bounded)
use std.time (monotonic_ns)
use std.io (println)
use std.rt (heap_live_count, to_u64)

fn rd(path: String) io -> Bytes {{
  match read_bounded(path, 134217728usize) {{
    .ok(v) {{ v.as_bytes() }}
    .err(e) {{ panic(e.message) }}
  }}
}}

fn report(name: String, in_len: USize, out_len: USize, best_ns: U64) io -> Unit {{
  println(name + "|" + in_len.to_string() + "|" + out_len.to_string() + "|" + best_ns.to_string())
}}

fn bench_zstd(name: String, ref data: Bytes, lv: Int, iters: USize) io -> Unit {{
  var best: U64 = 999999999999u64
  var olen: USize = 0usize
  var i: USize = 0usize
  while i < iters {{
    let t0 = monotonic_ns()
    let z = zstd_compress(data, lv)
    let dt = monotonic_ns() - t0
    olen = z.len()
    if dt < best {{ best = dt }}
    i += 1usize
  }}
  report(name, data.len(), olen, best)
}}

fn bench_zlib(name: String, ref data: Bytes, lv: Int, iters: USize) io -> Unit {{
  var best: U64 = 999999999999u64
  var olen: USize = 0usize
  var i: USize = 0usize
  while i < iters {{
    let t0 = monotonic_ns()
    let z = zlib_compress(data, lv)
    let dt = monotonic_ns() - t0
    olen = z.len()
    if dt < best {{ best = dt }}
    i += 1usize
  }}
  report(name, data.len(), olen, best)
}}

fn bench_lz4_blk(name: String, ref data: Bytes, iters: USize) io -> Unit {{
  var best: U64 = 999999999999u64
  var olen: USize = 0usize
  var i: USize = 0usize
  while i < iters {{
    let t0 = monotonic_ns()
    let z = lz4_compress_block(data)
    let dt = monotonic_ns() - t0
    olen = z.len()
    if dt < best {{ best = dt }}
    i += 1usize
  }}
  report(name, data.len(), olen, best)
}}

fn bench_lz4_frm(name: String, ref data: Bytes, iters: USize) io -> Unit {{
  var best: U64 = 999999999999u64
  var olen: USize = 0usize
  var i: USize = 0usize
  while i < iters {{
    let t0 = monotonic_ns()
    let z = lz4_compress_frame(data)
    let dt = monotonic_ns() - t0
    olen = z.len()
    if dt < best {{ best = dt }}
    i += 1usize
  }}
  report(name, data.len(), olen, best)
}}

fn bench_adler(name: String, ref data: Bytes, iters: USize) io -> Unit {{
  var best: U64 = 999999999999u64
  var sink: U32 = 0u32
  var i: USize = 0usize
  while i < iters {{
    let t0 = monotonic_ns()
    sink = sink ^ adler32(data)
    let dt = monotonic_ns() - t0
    if dt < best {{ best = dt }}
    i += 1usize
  }}
  let _ = sink
  report(name, data.len(), 4usize, best)
}}

fn bench_xz(name: String, ref data: Bytes, iters: USize) io -> Unit {{
  var best: U64 = 999999999999u64
  var olen: USize = 0usize
  var i: USize = 0usize
  while i < iters {{
    let t0 = monotonic_ns()
    let u = match xz_decompress(data, 64usize * 1024usize * 1024usize) {{
      .ok(b) {{ b }}
      .err(e) {{ panic(e) }}
    }}
    let dt = monotonic_ns() - t0
    olen = u.len()
    if dt < best {{ best = dt }}
    i += 1usize
  }}
  report(name, olen, olen, best)
}}

fn main() io -> Unit {{
  let c1 = rd("{p_c1}")
  let c4 = rd("{p_c4}")
  let u450 = rd("{p_u}")
  let b450 = rd("{p_b}")
  let r1m = rd("{p_r}")
  let xz = rd("{p_xz}")

  // Warmup
  let _ = zstd_compress(c1, 1)
  let _ = zlib_compress(c1, 1)
  let _ = lz4_compress_frame(c1)
  let _ = adler32(c1)
  let _ = xz_decompress(xz, 64usize * 1024usize * 1024usize)

  let live0 = heap_live_count()

  // codegen.swt x4 (5.96 MB)
  bench_zstd("c4:zstd_L1", c4, 1, 7usize)
  bench_zstd("c4:zstd_L2", c4, 2, 5usize)
  bench_zstd("c4:zstd_L3", c4, 3, 5usize)
  bench_zstd("c4:zstd_L6", c4, 6, 3usize)
  bench_zstd("c4:zstd_L9", c4, 9, 3usize)
  bench_zlib("c4:zlib_L1", c4, 1, 5usize)
  bench_zlib("c4:zlib_L6", c4, 6, 3usize)
  bench_zlib("c4:zlib_L9", c4, 9, 3usize)
  bench_lz4_blk("c4:lz4_blk", c4, 9usize)
  bench_lz4_frm("c4:lz4_frm", c4, 9usize)
  bench_adler("c4:adler32", c4, 25usize)

  // codegen.swt x1 (1.49 MB)
  bench_zstd("c1:zstd_L1", c1, 1, 9usize)
  bench_zstd("c1:zstd_L3", c1, 3, 7usize)
  bench_zstd("c1:zstd_L6", c1, 6, 5usize)
  bench_zlib("c1:zlib_L1", c1, 1, 7usize)
  bench_zlib("c1:zlib_L6", c1, 6, 5usize)
  bench_lz4_blk("c1:lz4_blk", c1, 11usize)
  bench_lz4_frm("c1:lz4_frm", c1, 11usize)

  // Skewed UTF-8 (450 KB) & 256-byte binary (450 KB)
  bench_zstd("utf8:zstd_L1", u450, 1, 9usize)
  bench_zstd("utf8:zstd_L3", u450, 3, 7usize)
  bench_zstd("utf8:zstd_L6", u450, 6, 5usize)
  bench_zstd("bin:zstd_L1", b450, 1, 9usize)
  bench_zstd("bin:zstd_L3", b450, 3, 7usize)
  bench_zstd("bin:zstd_L6", b450, 6, 5usize)

  // Incompressible random (1 MB)
  bench_zstd("rand1m:zstd_L1", r1m, 1, 9usize)
  bench_zstd("rand1m:zstd_L3", r1m, 3, 7usize)
  bench_zlib("rand1m:zlib_L1", r1m, 1, 7usize)
  bench_lz4_blk("rand1m:lz4_blk", r1m, 11usize)

  // XZ / LZMA2 (20.0 MB bootstrap binary)
  bench_xz("xz:sweat_20m", xz, 5usize)

  let live1 = heap_live_count()
  println("BENCH_LIVE_DELTA=" + (live1 - live0).to_string())
}}
"""
    bsrc = td / "wave12_bench.swt"
    bsrc.write_text(bench_swt)

    def run_one(comp: Path, tag: str) -> dict[str, tuple[int, int, float]]:
        exe = td / f"w12_bench_{tag}"
        subprocess.run([str(comp), "build", "--no-cache", "--release", "-o", str(exe), str(bsrc)], check=True)
        r = subprocess.run([str(exe)], capture_output=True, text=True, check=True)
        res = {}
        for ln in r.stdout.strip().splitlines():
            if ln.startswith("BENCH_LIVE_DELTA="):
                delta = int(ln.split("=", 1)[1])
                check(delta == 0, f"Benchmark ({tag}) heap_live_count delta == 0 (got {delta})")
            elif "|" in ln:
                k, il, ol, ns = ln.split("|")
                in_b, out_b, best_ns = int(il), int(ol), int(ns)
                mbs = (in_b / 1e6) / (best_ns / 1e9)
                res[k] = (in_b, out_b, mbs)
        return res

    # Measure system C references for context
    sys_ref: dict[str, tuple[int, float]] = {}

    def bench_py(fn, data: bytes, iters: int = 5) -> tuple[int, float]:
        best = 1e9
        olen = 0
        for _ in range(iters):
            t0 = time.perf_counter()
            out = fn(data)
            dt = time.perf_counter() - t0
            olen = len(out) if isinstance(out, (bytes, bytearray)) else 4
            if dt < best:
                best = dt
        return olen, (len(data) / 1e6) / best

    def bench_cli(cmd: list[str], data: bytes, iters: int = 3) -> tuple[int, float]:
        p_in = td / "cli_ref.in"
        p_out = td / "cli_ref.out"
        p_in.write_bytes(data)
        best = 1e9
        olen = 0
        for _ in range(iters):
            t0 = time.perf_counter()
            subprocess.run([*cmd, str(p_in), "-o", str(p_out)] if cmd[0] == ZSTD_CLI else [*cmd, str(p_in), str(p_out)],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True)
            dt = time.perf_counter() - t0
            olen = p_out.stat().st_size
            if dt < best:
                best = dt
        return olen, (len(data) / 1e6) / best

    if ZSTD_CLI:
        for lv in (1, 3, 6, 9):
            sys_ref[f"c4:zstd_L{lv}"] = bench_cli([ZSTD_CLI, f"-{lv}", "-f", "-q"], code4)
        for lv in (1, 3, 6):
            sys_ref[f"c1:zstd_L{lv}"] = bench_cli([ZSTD_CLI, f"-{lv}", "-f", "-q"], code1)
            sys_ref[f"utf8:zstd_L{lv}"] = bench_cli([ZSTD_CLI, f"-{lv}", "-f", "-q"], utf8_450k)
            sys_ref[f"bin:zstd_L{lv}"] = bench_cli([ZSTD_CLI, f"-{lv}", "-f", "-q"], bin_450k)
        sys_ref["rand1m:zstd_L1"] = bench_cli([ZSTD_CLI, "-1", "-f", "-q"], rand_1m)
        sys_ref["rand1m:zstd_L3"] = bench_cli([ZSTD_CLI, "-3", "-f", "-q"], rand_1m)
    for lv in (1, 6, 9):
        sys_ref[f"c4:zlib_L{lv}"] = bench_py(lambda d, l=lv: zlib.compress(d, l), code4, 5 if lv == 1 else 3)
    for lv in (1, 6):
        sys_ref[f"c1:zlib_L{lv}"] = bench_py(lambda d, l=lv: zlib.compress(d, l), code1, 5)
    sys_ref["rand1m:zlib_L1"] = bench_py(lambda d: zlib.compress(d, 1), rand_1m, 5)
    sys_ref["c4:adler32"] = bench_py(lambda d: zlib.adler32(d), code4, 20)
    if LZ4_CLI:
        sys_ref["c4:lz4_frm"] = bench_cli([LZ4_CLI, "-1", "-f", "-q"], code4)
        sys_ref["c1:lz4_frm"] = bench_cli([LZ4_CLI, "-1", "-f", "-q"], code1)
    best_xz = 1e9
    for _ in range(5):
        t0 = time.perf_counter()
        out_xz = lzma.decompress(seed_xz)
        dt = time.perf_counter() - t0
        if dt < best_xz:
            best_xz = dt
    sys_ref["xz:sweat_20m"] = (len(out_xz), (seed_raw_len / 1e6) / best_xz)

    after = run_one(compiler, "wave12")
    before = run_one(baseline, "baseline") if (baseline and baseline.exists()) else None

    if before:
        print(f"  | {'Benchmark':<16} | {'Base MB/s':>9} | {'W12 MB/s':>9} | {'Speedup':>7} | {'Base Size':>10} | {'W12 Size':>10} | {'Sys Ref':>22} |")
        print(f"  |{'-'*18}|{'-'*11}|{'-'*11}|{'-'*9}|{'-'*12}|{'-'*12}|{'-'*24}|")
        for k, (_in_b, a_sz, a_mbs) in after.items():
            _, b_sz, b_mbs = before[k]
            sp = f"{a_mbs / b_mbs:.2f}x" if b_mbs > 0 else "-"
            if k in sys_ref:
                rsz, rmbs = sys_ref[k]
                rstr = f"{rmbs:6.1f} MB/s ({rsz:,}B)" if rsz > 4 else f"{rmbs:6.1f} MB/s"
            else:
                rstr = "-"
            print(f"  | {k:<16} | {b_mbs:>9.1f} | {a_mbs:>9.1f} | {sp:>7} | {b_sz:>10,} | {a_sz:>10,} | {rstr:>22} |")
    else:
        print(f"  | {'Benchmark':<16} | {'MB/s':>9} | {'Out Size':>10} | {'Sys Ref':>22} |")
        print(f"  |{'-'*18}|{'-'*11}|{'-'*12}|{'-'*24}|")
        for k, (_in_b, a_sz, a_mbs) in after.items():
            if k in sys_ref:
                rsz, rmbs = sys_ref[k]
                rstr = f"{rmbs:6.1f} MB/s ({rsz:,}B)" if rsz > 4 else f"{rmbs:6.1f} MB/s"
            else:
                rstr = "-"
            print(f"  | {k:<16} | {a_mbs:>9.1f} | {a_sz:>10,} | {rstr:>22} |")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", default=str(ROOT / "build" / "sweat-stage2"))
    ap.add_argument("--baseline", default="", help="Optional baseline compiler for before/after table")
    ap.add_argument("--bench", action="store_true", help="Run before/after speed & ratio benchmark table")
    args = ap.parse_args()

    compiler = Path(args.compiler)
    assert compiler.exists(), f"compiler not found: {compiler}"
    assert ZSTD_CLI, "zstd CLI not found"
    assert LZ4_CLI, "lz4 CLI not found"

    print("=== 1. Wave 12 @forbid(unsafe) Cross-Target Parity & Zero-Leak Suite ===")
    src_text, _ = build_cross_target_source()

    with tempfile.TemporaryDirectory(prefix="sweat_wave12_") as td_str:
        td = Path(td_str)
        src_path = td / "wave12_parity.swt"
        src_path.write_text(src_text)

        targets = [
            ("x86_64-linux", ["--release"]),
            ("x86_64-linux", ["--no-opt"]),
        ]
        if QEMU and Path(QEMU).exists():
            targets.append(("aarch64-linux", ["--release"]))
        if NODE and Path(NODE).exists():
            targets.append(("wasm32", ["--release"]))

        ref_sig = None
        for target, extra in targets:
            tag = "_".join(f.strip("-") for f in extra)
            out = td / f"w12_{target}_{tag}"
            if target == "wasm32":
                out = out.with_suffix(".wasm")
            cmd = [str(compiler), "build", "--no-cache", *extra, "--target", target, "-o", str(out), "--human", str(src_path)]
            rb = subprocess.run(cmd, capture_output=True, text=True)
            if rb.returncode != 0:
                check(False, f"{target} {' '.join(extra)} build", rb.stdout + rb.stderr)
                continue
            if target == "x86_64-linux":
                ok_pie, pie_err = assert_zero_libc_pie(str(out))
                check(ok_pie, f"{target} {' '.join(extra)} zero-libc PIE / NX ELF", pie_err)
            if target == "wasm32":
                rr = run_wasm_wasi(str(out))
            elif target == "aarch64-linux":
                rr = subprocess.run([QEMU, str(out)], capture_output=True, text=True, timeout=180)
            else:
                rr = subprocess.run([str(out)], capture_output=True, text=True, timeout=180)
            sig = None
            for ln in rr.stdout.splitlines():
                if ln.startswith("WAVE12_PARITY_SIG="):
                    sig = ln.split("=", 1)[1].strip()
            if ref_sig is None and sig:
                ref_sig = sig
            sig_match = sig is not None and sig == ref_sig
            ok = (
                rr.returncode == 0
                and sig_match
                and "HEAP_DELTA=0" in rr.stdout
                and "WAVE12_ALL_OK" in rr.stdout
            )
            check(
                ok,
                f"{target} {' '.join(extra)} @forbid(unsafe) cross-target parity + 0 leaks (sig={sig})",
                f"rc={rr.returncode} ref_sig={ref_sig} out={rr.stdout!r} err={rr.stderr!r}",
            )

        run_host_interop(compiler, td)

        print("\n=== 3. Binary Size & ELF Security Invariants ===")
        hello = ROOT / "examples" / "hello"
        if hello.exists():
            hx = td / "hello_x64"
            ha = td / "hello_a64"
            subprocess.run([str(compiler), "build", "--no-cache", "--release", "--strip", "--target", "x86_64-linux", "-o", str(hx), str(hello)], check=True)
            subprocess.run([str(compiler), "build", "--no-cache", "--release", "--strip", "--target", "aarch64-linux", "-o", str(ha), str(hello)], check=True)
            sz_x = hx.stat().st_size
            sz_a = ha.stat().st_size
            ok_pie, pie_err = assert_zero_libc_pie(str(hx))
            check(sz_x == 840 and ok_pie, f"examples/hello --release --strip x86-64 == 840 B (got {sz_x})", pie_err)
            check(sz_a == 792, f"examples/hello --release --strip AArch64 == 792 B (got {sz_a})")

        if args.bench:
            base = Path(args.baseline) if args.baseline else None
            run_benchmarks(compiler, base, td)

    print("\n========================================")
    print(f"test_wave12_compress_enc: {PASS} passed, {FAIL} failed")
    print("========================================")
    if FAIL > 0:
        sys.exit(1)


if __name__ == "__main__":
    main()
