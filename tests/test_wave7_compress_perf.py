#!/usr/bin/env python3
"""Wave 7 Compression Codec Performance & Differential Parity Test Suite.

Verifies all Wave 7 optimizations in `std.compress`:
  1. Zstd decompression:
     - 4-stream interleaved Huffman literal decoder (including U16 table & mod-4 tails)
     - Tight non-`fails` fast sequence execution loop (packed U64 FSE tables,
       branchless/conditional refill, inline 16-byte wild-copy & RLE/small-offset copy)
     - Direct-into-Bytes zero-copy decode (both FCS and no-FCS frames)
     - Differential parity vs `/usr/bin/zstd` across levels 1, 3, 9, 15, 19, RLE,
       raw, 1-stream & 4-stream Huffman, treeless Huffman, multi-frame + skippable,
       small/repeat offsets, `ZstdDecoder` reuse, and corrupt/truncated/hostile max_output.
  2. LZ4 block & frame decompression:
     - Tight non-`fails` `lz4_decompress_fast` loop (short & extended literals/matches,
       offset >= 8 16B wild-copy, offset == 1 RLE, offsets 2..7 period copy)
     - Direct-into-Bytes zero-copy decode for declared content size & bounded blocks
     - Differential parity vs `/usr/bin/lz4` (default, -B4, -B4 -BD dependent,
       -B5 -BX block checksum, --no-frame-crc, stdin no-csize, multi-frame/skippable,
       hostile/corrupt/truncated/max_output).
  3. DEFLATE / zlib / gzip inflate:
     - 10-bit primary lit/len LUT (plus subtables > 10 bits), 2-literal-per-load fast
       path, unrolled 16B match copy, and zero-copy `fl_inflate_core`.
     - Verified across `inflate_raw`, `zlib_decompress`, `gzip_decompress`,
       `GzipDecoder`, and streaming `Inflater`.
  4. Cross-target `@forbid(unsafe)` parity & leak freedom (`heap_live_count() == 0`):
     - `x86_64-linux --release`
     - `x86_64-linux --no-opt`
     - `aarch64-linux --release` (via `qemu-aarch64-static`)
     - `wasm32 --release` (via Node WASI)
  5. Binary size & ELF invariants:
     - `examples/hello --release --strip` == 840 B (x86-64) / 792 B (AArch64),
       0 PT_INTERP, 0 RWX, NX `PT_GNU_STACK`.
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
import time
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
from elf_checks import assert_zero_libc_pie
from test_backends import NODE, QEMU, run_wasm_wasi

ZSTD_CLI = shutil.which("zstd")
LZ4_CLI = shutil.which("lz4")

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


def zstd_compress_cli(data: bytes, args: list[str], use_file: bool = True) -> bytes:
    assert ZSTD_CLI, "zstd CLI required"
    if use_file:
        with tempfile.NamedTemporaryFile(delete=False) as fi:
            fi.write(data)
            in_path = fi.name
        out_path = in_path + ".zst"
        try:
            r = subprocess.run([ZSTD_CLI, "-q", "-f", *args, in_path, "-o", out_path], capture_output=True)
            if r.returncode != 0:
                raise RuntimeError(f"zstd {args} failed: {r.stderr.decode(errors='replace')}")
            return Path(out_path).read_bytes()
        finally:
            for p in (in_path, out_path):
                if os.path.exists(p):
                    os.unlink(p)
    else:
        r = subprocess.run([ZSTD_CLI, "-q", *args], input=data, capture_output=True)
        if r.returncode != 0:
            raise RuntimeError(f"zstd stdin {args} failed: {r.stderr.decode(errors='replace')}")
        return r.stdout


def lz4_compress_cli(data: bytes, args: list[str], use_file: bool = True) -> bytes:
    assert LZ4_CLI, "lz4 CLI required"
    if use_file:
        with tempfile.NamedTemporaryFile(delete=False) as fi:
            fi.write(data)
            in_path = fi.name
        out_path = in_path + ".lz4"
        try:
            r = subprocess.run([LZ4_CLI, "-q", "-f", *args, in_path, out_path], capture_output=True)
            if r.returncode != 0:
                raise RuntimeError(f"lz4 {args} failed: {r.stderr.decode(errors='replace')}")
            return Path(out_path).read_bytes()
        finally:
            for p in (in_path, out_path):
                if os.path.exists(p):
                    os.unlink(p)
    else:
        r = subprocess.run([LZ4_CLI, "-q", *args], input=data, capture_output=True)
        if r.returncode != 0:
            raise RuntimeError(f"lz4 stdin {args} failed: {r.stderr.decode(errors='replace')}")
        return r.stdout


def inspect_zstd_features(zst: bytes) -> dict:
    """Parse Zstd frame/block headers to confirm test vectors truly cover every block/literal mode."""
    pos = 0
    feats = {
        "frames": 0, "skippable": 0, "raw_blk": 0, "rle_blk": 0, "comp_blk": 0,
        "lit_raw": 0, "lit_rle": 0, "lit_huf1": 0, "lit_huf4": 0, "lit_treeless": 0,
        "has_fcs": False, "no_fcs": False,
    }
    while pos < len(zst):
        magic = struct.unpack_from("<I", zst, pos)[0]
        if 0x184D2A50 <= magic <= 0x184D2A5F:
            slen = struct.unpack_from("<I", zst, pos + 4)[0]
            pos += 8 + slen
            feats["skippable"] += 1
            continue
        assert magic == 0xFD2FB528, f"bad magic {magic:#x}"
        feats["frames"] += 1
        pos += 4
        fhd = zst[pos]
        pos += 1
        fcs_flag = (fhd >> 6) & 3
        ss = (fhd >> 5) & 1
        has_ck = (fhd >> 2) & 1
        did_flag = fhd & 3
        if not ss:
            pos += 1
        pos += [0, 1, 2, 4][did_flag]
        fcs_sz = (1 if ss else 0) if fcs_flag == 0 else [0, 2, 4, 8][fcs_flag]
        if fcs_sz > 0:
            feats["has_fcs"] = True
        else:
            feats["no_fcs"] = True
        pos += fcs_sz
        while True:
            bh = zst[pos] | (zst[pos + 1] << 8) | (zst[pos + 2] << 16)
            pos += 3
            last = bh & 1
            btype = (bh >> 1) & 3
            bsz = bh >> 3
            if btype == 0:
                feats["raw_blk"] += 1
            elif btype == 1:
                feats["rle_blk"] += 1
            elif btype == 2:
                feats["comp_blk"] += 1
                b = zst[pos : pos + bsz]
                lt = b[0] & 3
                sf = (b[0] >> 2) & 3
                if lt == 0:
                    feats["lit_raw"] += 1
                elif lt == 1:
                    feats["lit_rle"] += 1
                elif lt == 2:
                    if sf == 0:
                        feats["lit_huf1"] += 1
                    else:
                        feats["lit_huf4"] += 1
                elif lt == 3:
                    feats["lit_treeless"] += 1
            pos += 1 if btype == 1 else bsz
            if last:
                break
        if has_ck:
            pos += 4
    return feats


def make_weighted_ascii(rng: random.Random, n: int) -> bytes:
    """High-entropy skewed ASCII: triggers strong Huffman compression with minimal LZ77 matches."""
    alpha = b"etaoinshrdlcumwfgypbvkjxqz0123456789 _-.,:;/"
    weights = [1.0 / ((i + 2) ** 1.25) for i in range(len(alpha))]
    return bytes(rng.choices(alpha, weights=weights, k=n))


def make_structured_text(n: int) -> bytes:
    rng = random.Random(2027)
    words = [b"alpha", b"beta", b"gamma", b"delta", b"epsilon", b"zstd", b"lz4", b"deflate", b"stream", b"offset"]
    out = bytearray()
    line = 0
    while len(out) < n:
        w0, w1 = words[rng.randrange(len(words))], words[rng.randrange(len(words))]
        out.extend(f"row={line:05d} k0={w0.decode()} k1={w1.decode()} pad=abababab xyzxyzxyz\n".encode())
        line += 1
    return bytes(out[:n])


def make_deep_huffman_payload() -> bytes:
    """Skewed byte frequencies (Fibonacci-like) producing >10-bit DEFLATE Huffman codes (subtables)."""
    out = bytearray()
    # 16 distinct symbols with exponentially decaying counts forces code lengths 1..15
    counts = [4096, 2048, 1024, 512, 256, 128, 64, 32, 16, 8, 4, 2, 1, 1, 1, 1]
    rng = random.Random(99)
    pool = []
    for sym, cnt in enumerate(counts):
        pool.extend([sym + 65] * cnt)
    rng.shuffle(pool)
    return bytes(pool)


def build_cross_target_test_source() -> tuple[str, dict]:
    """Generate a single `@forbid(unsafe)` Sweat program testing Zstd, LZ4, and DEFLATE
    with real `/usr/bin/zstd`, `/usr/bin/lz4`, and Python `zlib`/`gzip` vectors."""
    rng = random.Random(777)

    # ---- Zstd vectors ----
    structured_24k = make_structured_text(24000)
    # 1-stream Huffman: < 256 bytes of skewed ASCII (zstd uses size_fmt=0 -> 1 stream)
    huf1_raw = make_weighted_ascii(random.Random(11), 220)
    huf1_zst = zstd_compress_cli(huf1_raw, ["-19", "--check"], use_file=True)

    # 4-stream Huffman covering all lit_len % 4 remainders (0, 1, 2, 3)
    huf4_cases = []
    for rem in range(4):
        raw = make_weighted_ascii(random.Random(100 + rem), 6000 + rem)
        zst = zstd_compress_cli(raw, ["-3", "--check"], use_file=True)
        huf4_cases.append((f"huf4_mod{rem}", raw, zst))

    # Treeless Huffman: two 128 KiB+ blocks with identical skewed ASCII distribution -> block 2 is treeless!
    treeless_raw = make_weighted_ascii(random.Random(303), 145000)
    treeless_zst = zstd_compress_cli(treeless_raw, ["-3", "--check"], use_file=True)

    # RLE multi-block (160 KiB > 128 KiB block max)
    rle_raw = b"Q" * 160000
    rle_zst = zstd_compress_cli(rle_raw, ["-3", "--check"], use_file=True)

    # Raw incompressible block
    raw_blk = rng.randbytes(4096)
    raw_zst = zstd_compress_cli(raw_blk, ["-3", "--check"], use_file=True)

    # Levels 1, 3, 9, 15, 19 (mix of FCS & no-FCS, check & no-check)
    lvl_cases = []
    for lvl, use_f, ck in [
        (1, True, "--check"),
        (3, False, "--check"),
        (9, True, "--no-check"),
        (15, False, "--no-check"),
        (19, True, "--check"),
    ]:
        zst = zstd_compress_cli(structured_24k, [f"-{lvl}", ck], use_file=use_f)
        lvl_cases.append((f"zstd_L{lvl}_{'fcs' if use_f else 'nofcs'}", structured_24k, zst))

    # Small overlapping offsets 1..7 + repeat offsets
    small_off_raw = (
        b"A" * 100 + b"AB" * 80 + b"ABC" * 70 + b"ABCD" * 60 +
        b"ABCDE" * 50 + b"ABCDEF" * 45 + b"ABCDEFG" * 40 + b"ABCDEFGH" * 35
    ) * 4
    small_off_zst = zstd_compress_cli(small_off_raw, ["-9", "--check"], use_file=True)

    # Multi-frame + skippable frames
    mf_a = b"Frame one payload! " * 120
    mf_b = make_weighted_ascii(random.Random(55), 3500)
    mf_c = b"Z" * 5000
    skip0 = struct.pack("<II", 0x184D2A50, 0)
    skip1 = struct.pack("<II", 0x184D2A57, 6) + b"WAVE7!"
    mf_raw = mf_a + mf_b + mf_c
    mf_zst = (
        skip1
        + zstd_compress_cli(mf_a, ["-1", "--check"], use_file=True)
        + skip0
        + zstd_compress_cli(mf_b, ["-19", "--no-check"], use_file=False)
        + zstd_compress_cli(mf_c, ["-3", "--check"], use_file=True)
        + skip1
    )

    zstd_valid = [
        ("zstd_empty", b"", zstd_compress_cli(b"", ["-3", "--check"], use_file=True)),
        ("zstd_huf1", huf1_raw, huf1_zst),
        *huf4_cases,
        ("zstd_treeless", treeless_raw, treeless_zst),
        ("zstd_rle_160k", rle_raw, rle_zst),
        ("zstd_raw_4k", raw_blk, raw_zst),
        ("zstd_small_off", small_off_raw, small_off_zst),
        ("zstd_multiframe_skip", mf_raw, mf_zst),
        *lvl_cases,
    ]

    # Verify via feature parser that our corpus actually exercises every required Zstd path!
    agg_feats = {k: 0 for k in ("raw_blk", "rle_blk", "comp_blk", "lit_huf1", "lit_huf4", "lit_treeless", "skippable")}
    has_fcs_seen = False
    no_fcs_seen = False
    for _, _, z in zstd_valid:
        f = inspect_zstd_features(z)
        for k in agg_feats:
            agg_feats[k] += f[k]
        has_fcs_seen = has_fcs_seen or f["has_fcs"]
        no_fcs_seen = no_fcs_seen or f["no_fcs"]
    assert agg_feats["raw_blk"] > 0, f"missing raw block coverage: {agg_feats}"
    assert agg_feats["rle_blk"] > 0, f"missing RLE block coverage: {agg_feats}"
    assert agg_feats["lit_huf1"] > 0, f"missing 1-stream Huffman coverage: {agg_feats}"
    assert agg_feats["lit_huf4"] > 0, f"missing 4-stream Huffman coverage: {agg_feats}"
    assert agg_feats["lit_treeless"] > 0, f"missing treeless Huffman coverage: {agg_feats}"
    assert agg_feats["skippable"] > 0 and has_fcs_seen and no_fcs_seen

    # Corrupt / hostile Zstd vectors (must ALL return .err and 0 leaks)
    huf4_sample = bytearray(huf4_cases[0][2])
    huf4_bad_ck = bytearray(huf4_sample)
    huf4_bad_ck[-1] ^= 0xFF
    huf4_trunc_mid = bytes(huf4_sample[: len(huf4_sample) // 2])
    huf4_trunc_near_end = bytes(huf4_sample[:-5])
    # Corrupt jump table inside 4-stream Huffman
    huf4_corrupt_mid = bytearray(huf4_sample)
    huf4_corrupt_mid[len(huf4_corrupt_mid) // 3] ^= 0x55
    lying_fcs = struct.pack("<IBQ", 0xFD2FB528, 0xE0, 0xFFFFFFFFFFFFFFFF) + bytes([1, 0, 0])
    # Corrupt sequence stream in structured_24k
    seq_bad = bytearray(lvl_cases[0][2])
    seq_bad[len(seq_bad) - 10] ^= 0x80
    zstd_bad = [
        ("zbad_empty", b"", 0),
        ("zbad_magic", b"\x00\x01\x02\x03\x04\x05", 0),
        ("zbad_huf4_ck", bytes(huf4_bad_ck), 0),
        ("zbad_huf4_trunc_mid", huf4_trunc_mid, 0),
        ("zbad_huf4_trunc_end", huf4_trunc_near_end, 0),
        ("zbad_huf4_corrupt", bytes(huf4_corrupt_mid), 0),
        ("zbad_seq_corrupt", bytes(seq_bad), 0),
        ("zbad_lying_fcs_cap0", lying_fcs, 0),
        ("zbad_lying_fcs_cap64", lying_fcs, 64),
        ("zbad_max_out_minus1_fcs", lvl_cases[0][2], len(structured_24k) - 1),
        ("zbad_max_out_minus1_nofcs", lvl_cases[1][2], len(structured_24k) - 1),
        ("zbad_max_out_16_huf4", huf4_cases[0][2], 16),
        ("zbad_max_out_1_rle", rle_zst, 1),
    ]

    # ---- LZ4 vectors via /usr/bin/lz4 ----
    lz4_dep_raw = make_structured_text(80000)  # > 64 KiB so -B4 -BD crosses dependent block boundary!
    lz4_skip = struct.pack("<II", 0x184D2A53, 4) + b"SKIP"
    lz4_valid = [
        ("lz4_empty", b"", lz4_compress_cli(b"", [], use_file=True)),
        ("lz4_default_csize", structured_24k, lz4_compress_cli(structured_24k, ["--content-size"], use_file=True)),
        ("lz4_stdin_nocsize", structured_24k, lz4_compress_cli(structured_24k, [], use_file=False)),
        ("lz4_B4_indep", lz4_dep_raw, lz4_compress_cli(lz4_dep_raw, ["-B4", "--content-size"], use_file=True)),
        ("lz4_B4_BD_dep", lz4_dep_raw, lz4_compress_cli(lz4_dep_raw, ["-B4", "-BD", "--content-size"], use_file=True)),
        ("lz4_B5_BX_blkck", lz4_dep_raw, lz4_compress_cli(lz4_dep_raw, ["-B5", "-BX", "--content-size"], use_file=True)),
        ("lz4_no_frame_crc", structured_24k, lz4_compress_cli(structured_24k, ["--no-frame-crc", "--content-size"], use_file=True)),
        ("lz4_small_off", small_off_raw, lz4_compress_cli(small_off_raw, ["--content-size"], use_file=True)),
        ("lz4_raw_rand", raw_blk, lz4_compress_cli(raw_blk, ["--content-size"], use_file=True)),
        (
            "lz4_multi_skip",
            structured_24k[:4000] + small_off_raw,
            lz4_skip
            + lz4_compress_cli(structured_24k[:4000], ["--content-size"], use_file=True)
            + lz4_compress_cli(small_off_raw, ["--no-frame-crc"], use_file=False)
            + lz4_skip,
        ),
    ]

    lz4_bad_cck = bytearray(lz4_valid[1][2])
    lz4_bad_cck[-1] ^= 0x01
    lz4_bad_hc = bytearray(lz4_valid[1][2])
    lz4_bad_hc[14] ^= 0x01
    lz4_trunc = lz4_valid[1][2][: len(lz4_valid[1][2]) // 2]
    # Lying content size (1 GiB) with valid header checksum? Even before checksum, cap check fails!
    lz4_lying_csize = bytearray(lz4_valid[1][2])
    struct.pack_into("<Q", lz4_lying_csize, 6, 0x40000000)
    lz4_frame_bad = [
        ("lbad_empty", b"", 1024),
        ("lbad_magic", b"\x00\x00\x00\x00bad", 1024),
        ("lbad_cck", bytes(lz4_bad_cck), len(structured_24k) + 64),
        ("lbad_hc", bytes(lz4_bad_hc), len(structured_24k) + 64),
        ("lbad_trunc", lz4_trunc, len(structured_24k) + 64),
        ("lbad_lying_csize", bytes(lz4_lying_csize), len(structured_24k)),
        ("lbad_max_out_minus1", lz4_valid[1][2], len(structured_24k) - 1),
        ("lbad_max_out_minus1_nocsize", lz4_valid[2][2], len(structured_24k) - 1),
    ]

    # ---- DEFLATE / zlib / gzip vectors ----
    deep_huf = make_deep_huffman_payload()
    fl_zlib_deep = zlib.compress(deep_huf, 9)
    fl_gz_text = gzip.compress(structured_24k, 6)
    fl_gz_mm = gzip.compress(small_off_raw, 9) + gzip.compress(deep_huf, 6)
    fl_bomb_z = zlib.compress(b"\x00" * (4 * 1024 * 1024), 9)

    def hex_lit(b: bytes) -> str:
        return '"' + b.hex() + '"'

    lines = [
        "@forbid(unsafe)",
        "module wave7_compress_parity",
        "use std.io (println)",
        "use std.rt (heap_live_count, to_int, to_u8, to_u32, to_u64, to_usize, wrapping_add, wrapping_mul)",
        "use std.compress (",
        "  crc32, xxh64,",
        "  zstd_decompress, zstd_compress, ZstdDecoder,",
        "  lz4_compress_block, lz4_decompress_block, lz4_compress_frame, lz4_decompress_frame,",
        "  zlib_decompress, zlib_decompress_with_limits, gzip_decompress, GzipDecoder, Inflater",
        ")",
        "",
        "fn hex_nibble(b: U8) -> U8 {",
        "  if b >= 48u8 && b <= 57u8 { b - 48u8 }",
        "  else if b >= 97u8 && b <= 102u8 { b - 87u8 }",
        "  else { b - 55u8 }",
        "}",
        "",
        "fn unhex(s: String) -> Bytes {",
        "  let raw = s.as_bytes()",
        "  let n = raw.len() / 2usize",
        "  var out = Bytes.with_capacity(n)",
        "  var i: USize = 0usize",
        "  while i < n {",
        "    let hi = hex_nibble(raw[i * 2usize])",
        "    let lo = hex_nibble(raw[i * 2usize + 1usize])",
        "    out.push((hi << 4u8) | lo)",
        "    i += 1usize",
        "  }",
        "  out",
        "}",
        "",
        "fn check_zstd_ok(name: String, zhex: String, want_len: USize, want_crc: U32, want_max: USize) io -> Bool {",
        "  let z = unhex(zhex)",
        "  match zstd_decompress(z, want_max) {",
        "    .ok(dec) {",
        "      if dec.len() != want_len || crc32(dec) != want_crc {",
        '        println("FAIL " + name + " mismatch")',
        "        return false",
        "      }",
        "    }",
        "    .err(e) {",
        '      println("FAIL " + name + " err=" + e)',
        "      return false",
        "    }",
        "  }",
        "  var dec_st = ZstdDecoder.new()",
        "  var out = Bytes.empty()",
        "  match dec_st.decompress_into(z, want_max, inout out) {",
        "    .ok(_) {",
        "      if out.len() != want_len || crc32(out) != want_crc {",
        '        println("FAIL " + name + " ZstdDecoder mismatch")',
        "        return false",
        "      }",
        "    }",
        "    .err(e) {",
        '      println("FAIL " + name + " ZstdDecoder err=" + e)',
        "      return false",
        "    }",
        "  }",
        "  true",
        "}",
        "",
        "fn check_zstd_err(name: String, zhex: String, cap: USize) io -> Bool {",
        "  let z = unhex(zhex)",
        "  match zstd_decompress(z, cap) {",
        "    .ok(_) {",
        '      println("FAIL " + name + " unexpectedly succeeded")',
        "      false",
        "    }",
        "    .err(_) { true }",
        "  }",
        "}",
        "",
        "fn check_lz4_frame_ok(name: String, lhex: String, want_len: USize, want_crc: U32, want_max: USize) io -> Bool {",
        "  let l = unhex(lhex)",
        "  match lz4_decompress_frame(l, want_max) {",
        "    .ok(dec) {",
        "      if dec.len() != want_len || crc32(dec) != want_crc {",
        '        println("FAIL " + name + " mismatch")',
        "        return false",
        "      }",
        "      true",
        "    }",
        "    .err(e) {",
        '      println("FAIL " + name + " err=" + e)',
        "      false",
        "    }",
        "  }",
        "}",
        "",
        "fn check_lz4_frame_err(name: String, lhex: String, cap: USize) io -> Bool {",
        "  let l = unhex(lhex)",
        "  match lz4_decompress_frame(l, cap) {",
        "    .ok(_) {",
        '      println("FAIL " + name + " unexpectedly succeeded")',
        "      false",
        "    }",
        "    .err(_) { true }",
        "  }",
        "}",
        "",
        "fn test_lz4_blocks() io -> Bool {",
        "  // Cover short & extended literals (>=15, >=270), short & extended matches (>=19, >=300),",
        "  // RLE offset=1, overlapping offsets 2..7, offset >= 8, and exact max_output boundaries.",
        "  var patterns: List[Bytes] = List.empty()",
        "  patterns.push(Bytes.empty())",
        '  patterns.push(b"a")',
        '  patterns.push(b"0123456789abcdef")',
        "  // Offset 1 RLE (> 300 B)",
        "  patterns.push(Bytes.filled(4000usize, 88u8))",
        "  // Overlapping offsets 2..7 + >300 B runs",
        "  var ov = Bytes.with_capacity(8192usize)",
        "  var d: USize = 2usize",
        "  while d <= 9usize {",
        "    var k: USize = 0usize",
        "    while k < 400usize {",
        "      ov.push(to_u8(65usize + (k % d)))",
        "      k += 1usize",
        "    }",
        "    // Separator of 20 distinct bytes (exercises lit_len >= 15)",
        "    var s: USize = 0usize",
        "    while s < 20usize {",
        "      ov.push(to_u8(97usize + ((s + d * 3usize) % 26usize)))",
        "      s += 1usize",
        "    }",
        "    d += 1usize",
        "  }",
        "  patterns.push(ov)",
        "  // Long literals (>= 300 incompressible bytes) followed by long matches",
        "  var mix = Bytes.with_capacity(12000usize)",
        "  var seed: U32 = 0x12345678u32",
        "  var i: USize = 0usize",
        "  while i < 600usize {",
        "    seed = wrapping_add(wrapping_mul(seed, 1664525u32), 1013904223u32)",
        "    mix.push(to_u8((seed >> 24u32) & 255u32))",
        "    i += 1usize",
        "  }",
        "  // Repeat those 600 bytes 8 times (offset=600, match_len=4200 -> multi-255 ext bytes)",
        "  var rep: USize = 0usize",
        "  while rep < 8usize {",
        "    var j: USize = 0usize",
        "    while j < 600usize {",
        "      mix.push(mix[j])",
        "      j += 1usize",
        "    }",
        "    rep += 1usize",
        "  }",
        "  patterns.push(mix)",
        "",
        "  var pi: USize = 0usize",
        "  while pi < patterns.len() {",
        "    let raw = patterns[pi]",
        "    let blk = lz4_compress_block(raw)",
        "    let n = raw.len()",
        "    let want_c = crc32(raw)",
        "    // Exact cap",
        "    match lz4_decompress_block(blk, n) {",
        "      .ok(u) { if u.len() != n || crc32(u) != want_c { println(\"FAIL lz4_blk exact\"); return false } }",
        "      .err(e) { println(\"FAIL lz4_blk exact err=\" + e); return false }",
        "    }",
        "    // Generous cap",
        "    match lz4_decompress_block(blk, n + 65536usize) {",
        "      .ok(u) { if u.len() != n || crc32(u) != want_c { println(\"FAIL lz4_blk gen\"); return false } }",
        "      .err(e) { println(\"FAIL lz4_blk gen err=\" + e); return false }",
        "    }",
        "    // Tight n - 1 cap must fail for non-empty",
        "    if n > 0usize {",
        "      match lz4_decompress_block(blk, n - 1usize) {",
        '        .ok(_) { println("FAIL lz4_blk cap-1"); return false }',
        "        .err(_) {}",
        "      }",
        "    }",
        "    pi += 1usize",
        "  }",
        "  // Hostile raw blocks: offset 0, offset too far, ends after match, truncated ext",
        "  let h1 = unhex(\"10410000\")",
        "  match lz4_decompress_block(h1, 64usize) { .ok(_) { return false } .err(_) {} }",
        "  let h2 = unhex(\"10410500\")",
        "  match lz4_decompress_block(h2, 64usize) { .ok(_) { return false } .err(_) {} }",
        "  let h3 = unhex(\"10410100\")",
        "  match lz4_decompress_block(h3, 64usize) { .ok(_) { return false } .err(_) {} }",
        "  let h4 = unhex(\"f0ff\")",
        "  match lz4_decompress_block(h4, 64usize) { .ok(_) { return false } .err(_) {} }",
        "  true",
        "}",
        "",
        "fn test_deflate() io -> Bool {",
        f"  let z_deep = unhex({hex_lit(fl_zlib_deep)})",
        f"  let deep_len: USize = {len(deep_huf)}usize",
        f"  let deep_crc: U32 = {zlib.crc32(deep_huf) & 0xffffffff}u32",
        "  match zlib_decompress(z_deep, 0usize) {",
        "    .ok(u) { if u.len() != deep_len || crc32(u) != deep_crc { println(\"FAIL z_deep\"); return false } }",
        "    .err(e) { println(\"FAIL z_deep err=\" + e); return false }",
        "  }",
        "  match zlib_decompress(z_deep, deep_len - 1usize) {",
        '    .ok(_) { println("FAIL z_deep cap-1"); return false }',
        "    .err(_) {}",
        "  }",
        "  // Streaming Inflater with 13-byte chunks exercises 10-bit lit_tab + subtables in Inflater too",
        "  var inf = Inflater.new_zlib(0usize)",
        "  var sout = Bytes.empty()",
        "  var off: USize = 0usize",
        "  while off < z_deep.len() {",
        "    var end = off + 13usize",
        "    if end > z_deep.len() { end = z_deep.len() }",
        "    var ch = Bytes.with_capacity(end - off)",
        "    var k = off",
        "    while k < end { ch.push(z_deep[k]); k += 1usize }",
        "    match (inout inf).write(ch) {",
        "      .ok(o) { sout.extend(o) }",
        "      .err(e) { println(\"FAIL inf_deep \" + e); return false }",
        "    }",
        "    off = end",
        "  }",
        "  match (inout inf).finish() {",
        "    .ok(o) { sout.extend(o) }",
        "    .err(e) { println(\"FAIL inf_deep fin \" + e); return false }",
        "  }",
        "  if sout.len() != deep_len || crc32(sout) != deep_crc { println(\"FAIL inf_deep cmp\"); return false }",
        "",
        f"  let gz_t = unhex({hex_lit(fl_gz_text)})",
        f"  let gz_t_len: USize = {len(structured_24k)}usize",
        f"  let gz_t_crc: U32 = {zlib.crc32(structured_24k) & 0xffffffff}u32",
        "  match gzip_decompress(gz_t, 0usize) {",
        "    .ok(u) { if u.len() != gz_t_len || crc32(u) != gz_t_crc { println(\"FAIL gz_t\"); return false } }",
        "    .err(e) { println(\"FAIL gz_t err=\" + e); return false }",
        "  }",
        "  var gdec = GzipDecoder.new()",
        "  var gout = Bytes.empty()",
        "  match gdec.decompress_into(gz_t, 0usize, inout gout) {",
        "    .ok(_) { if gout.len() != gz_t_len || crc32(gout) != gz_t_crc { println(\"FAIL gdec\"); return false } }",
        "    .err(e) { println(\"FAIL gdec err=\" + e); return false }",
        "  }",
        f"  let gz_mm = unhex({hex_lit(fl_gz_mm)})",
        f"  let gz_mm_len: USize = {len(small_off_raw) + len(deep_huf)}usize",
        f"  let gz_mm_crc: U32 = {zlib.crc32(small_off_raw + deep_huf) & 0xffffffff}u32",
        "  match gzip_decompress(gz_mm, 0usize) {",
        "    .ok(u) { if u.len() != gz_mm_len || crc32(u) != gz_mm_crc { println(\"FAIL gz_mm\"); return false } }",
        "    .err(e) { println(\"FAIL gz_mm err=\" + e); return false }",
        "  }",
        f"  let bomb = unhex({hex_lit(fl_bomb_z)})",
        "  match zlib_decompress(bomb, 131072usize) { .ok(_) { return false } .err(_) {} }",
        "  match zlib_decompress_with_limits(bomb, 0usize, 100usize) { .ok(_) { return false } .err(_) {} }",
        "  true",
        "}",
        "",
        "fn run_all() io -> Bool {",
    ]

    for name, raw, zst in zstd_valid:
        want_crc = zlib.crc32(raw) & 0xFFFFFFFF
        want_len = len(raw)
        # Test exact cap (when non-empty) and unbounded cap (0usize)
        lines.append(
            f'  if !check_zstd_ok("{name}", {hex_lit(zst)}, {want_len}usize, {want_crc}u32, 0usize) {{ return false }}'
        )
        if want_len > 0:
            lines.append(
                f'  if !check_zstd_ok("{name}_exact", {hex_lit(zst)}, {want_len}usize, {want_crc}u32, {want_len}usize) {{ return false }}'
            )

    for name, bad_bytes, cap in zstd_bad:
        lines.append(f'  if !check_zstd_err("{name}", {hex_lit(bad_bytes)}, {cap}usize) {{ return false }}')

    for name, raw, lfrm in lz4_valid:
        want_crc = zlib.crc32(raw) & 0xFFFFFFFF
        want_len = len(raw)
        cap = max(want_len, 16)
        lines.append(
            f'  if !check_lz4_frame_ok("{name}", {hex_lit(lfrm)}, {want_len}usize, {want_crc}u32, {cap}usize) {{ return false }}'
        )

    for name, bad_bytes, cap in lz4_frame_bad:
        lines.append(f'  if !check_lz4_frame_err("{name}", {hex_lit(bad_bytes)}, {cap}usize) {{ return false }}')

    lines += [
        "  if !test_lz4_blocks() { return false }",
        "  if !test_deflate() { return false }",
        '  println("WAVE7_PARITY_OK")',
        "  true",
        "}",
        "",
        "fn main() io -> Unit {",
        "  let live0 = heap_live_count()",
        "  let ok = run_all()",
        "  let live1 = heap_live_count()",
        '  println("HEAP_DELTA=" + String.from_int(to_int(live1) - to_int(live0)))',
        "  assert ok",
        "  assert live1 == live0",
        '  println("WAVE7_ALL_OK")',
        "}",
    ]
    return "\n".join(lines) + "\n", agg_feats


def run_bench_compare(compiler: Path, baseline: Path | None, td: Path):
    print("\n=== Wave 7 Throughput Benchmarks (x86-64 --release) ===")
    code1 = (ROOT / "compiler" / "src" / "codegen.swt").read_bytes()
    code8 = code1 * 8
    lit_heavy = make_weighted_ascii(random.Random(42), 4_000_000)

    # 4 MiB LZ4 structured text matching wave3_bench
    tmpl = b"2026-12-24T00:00:00Z INFO sweat.runtime request_id=00001234 path=/api/v1/metrics status=200 latency_us=42 bytes=1024\n"
    tlen = len(tmpl)
    lz4_4m = bytearray(4 * 1024 * 1024)
    for i in range(len(lz4_4m)):
        b = tmpl[i % tlen]
        if (i % tlen) == 54:
            b = 48 + ((i // tlen) % 10)
        lz4_4m[i] = b
    lz4_4m = bytes(lz4_4m)

    p_code8_zst = td / "code8.zst"
    p_code8_z6 = td / "code8.z6"
    p_code1_zst = td / "code1.zst"
    p_code1_nf = td / "code1_nofcs.zst"
    p_code1_gz = td / "code1.gz"
    p_lit_zst = td / "lit4m.zst"
    p_lz4_4m_raw = td / "lz4_4m.raw"
    p_code1_raw = td / "code1.raw"

    p_code8_zst.write_bytes(zstd_compress_cli(code8, ["-3", "--check"], use_file=True))
    p_code8_z6.write_bytes(zlib.compress(code8, 6))
    p_code1_zst.write_bytes(zstd_compress_cli(code1, ["-3", "--check"], use_file=True))
    p_code1_nf.write_bytes(zstd_compress_cli(code1, ["-3", "--check"], use_file=False))
    p_code1_gz.write_bytes(gzip.compress(code1, 6))
    p_lit_zst.write_bytes(zstd_compress_cli(lit_heavy, ["-3", "--check"], use_file=True))
    p_lz4_4m_raw.write_bytes(lz4_4m)
    p_code1_raw.write_bytes(code1)

    bench_src = f'''module wave7_bench
use std.io (println)
use std.time (monotonic_ns)
use std.rt (syscall, heap_alloc, heap_free, str_ptr, str_len, load_u8, store_u8, to_int, to_u64, to_usize)
use std.compress (
  zstd_decompress, ZstdDecoder,
  zlib_decompress, gzip_decompress,
  lz4_compress_block, lz4_decompress_block, lz4_compress_frame, lz4_decompress_frame
)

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
  let fd = unsafe {{ syscall(257, -100, cp, 0, 0) }}
  unsafe {{ heap_free(cp) }}
  let buf = unsafe {{ heap_alloc(65536usize) }}
  loop {{
    let n = unsafe {{ syscall(0, fd, buf, 65536) }}
    if n <= 0 {{ break }}
    var i: USize = 0usize
    let nu = to_usize(n)
    while i < nu {{ let b = unsafe {{ load_u8(buf, i) }}; (inout out).push(b); i += 1usize }}
  }}
  unsafe {{ heap_free(buf); let _ = syscall(3, fd, 0, 0) }}
  out
}}

fn main() io -> Unit {{
  let c8_zst = read_bin("{p_code8_zst}")
  let c8_z6 = read_bin("{p_code8_z6}")
  let c1_zst = read_bin("{p_code1_zst}")
  let c1_nf = read_bin("{p_code1_nf}")
  let c1_gz = read_bin("{p_code1_gz}")
  let lit_zst = read_bin("{p_lit_zst}")
  let lz4_raw = read_bin("{p_lz4_4m_raw}")
  let c1_raw = read_bin("{p_code1_raw}")
  let lz4_4m_blk = lz4_compress_block(lz4_raw)
  let lz4_4m_frm = lz4_compress_frame(lz4_raw)
  let c1_lz4_blk = lz4_compress_block(c1_raw)
  let c1_lz4_frm = lz4_compress_frame(c1_raw)

  // Warmup
  let _ = zstd_decompress(c8_zst, 0usize)
  let _ = zstd_decompress(lit_zst, 0usize)
  let _ = lz4_decompress_block(lz4_4m_blk, lz4_raw.len())

  let t0 = monotonic_ns()
  var i = 0
  while i < 6 {{ let _ = zstd_decompress(c8_zst, 0usize); i += 1 }}
  let t1 = monotonic_ns()
  i = 0
  while i < 8 {{ let _ = zstd_decompress(lit_zst, 0usize); i += 1 }}
  let t2 = monotonic_ns()
  i = 0
  while i < 12 {{ let _ = zstd_decompress(c1_zst, 0usize); i += 1 }}
  let t3 = monotonic_ns()
  i = 0
  while i < 12 {{ let _ = zstd_decompress(c1_nf, 0usize); i += 1 }}
  let t4 = monotonic_ns()
  var zdec = ZstdDecoder.new()
  var zout = Bytes.empty()
  let _ = zdec.decompress_into(c1_zst, 0usize, inout zout)
  let t5 = monotonic_ns()
  i = 0
  while i < 12 {{ let _ = zdec.decompress_into(c1_zst, 0usize, inout zout); i += 1 }}
  let t6 = monotonic_ns()
  i = 0
  while i < 10 {{ let _ = lz4_decompress_block(lz4_4m_blk, lz4_raw.len()); i += 1 }}
  let t7 = monotonic_ns()
  i = 0
  while i < 10 {{ let _ = lz4_decompress_frame(lz4_4m_frm, lz4_raw.len()); i += 1 }}
  let t8 = monotonic_ns()
  i = 0
  while i < 20 {{ let _ = lz4_decompress_block(c1_lz4_blk, c1_raw.len()); i += 1 }}
  let t9 = monotonic_ns()
  i = 0
  while i < 20 {{ let _ = lz4_decompress_frame(c1_lz4_frm, c1_raw.len()); i += 1 }}
  let t10 = monotonic_ns()
  i = 0
  while i < 5 {{ let _ = zlib_decompress(c8_z6, 0usize); i += 1 }}
  let t11 = monotonic_ns()
  i = 0
  while i < 12 {{ let _ = gzip_decompress(c1_gz, 0usize); i += 1 }}
  let t12 = monotonic_ns()

  println("zstd_11.9MB_code8=" + String.from_int({len(code8)} * 6 * 1000 / to_int(t1 - t0)))
  println("zstd_4MB_4stream_huf=" + String.from_int({len(lit_heavy)} * 8 * 1000 / to_int(t2 - t1)))
  println("zstd_1.5MB_code1_fcs=" + String.from_int({len(code1)} * 12 * 1000 / to_int(t3 - t2)))
  println("zstd_1.5MB_code1_nofcs=" + String.from_int({len(code1)} * 12 * 1000 / to_int(t4 - t3)))
  println("zstd_1.5MB_ZstdDecoder=" + String.from_int({len(code1)} * 12 * 1000 / to_int(t6 - t5)))
  println("lz4_blk_4MB_text=" + String.from_int({len(lz4_4m)} * 10 * 1000 / to_int(t7 - t6)))
  println("lz4_frm_4MB_text=" + String.from_int({len(lz4_4m)} * 10 * 1000 / to_int(t8 - t7)))
  println("lz4_blk_1.5MB_code1=" + String.from_int({len(code1)} * 20 * 1000 / to_int(t9 - t8)))
  println("lz4_frm_1.5MB_code1=" + String.from_int({len(code1)} * 20 * 1000 / to_int(t10 - t9)))
  println("deflate_11.9MB_zlib=" + String.from_int({len(code8)} * 5 * 1000 / to_int(t11 - t10)))
  println("deflate_1.5MB_gzip=" + String.from_int({len(code1)} * 12 * 1000 / to_int(t12 - t11)))
}}
'''
    bsrc = td / "wave7_bench.swt"
    bsrc.write_text(bench_src)

    def run_one(comp: Path, tag: str) -> dict[str, int]:
        exe = td / f"bench_{tag}"
        subprocess.run([str(comp), "build", "--no-cache", "--release", "-o", str(exe), str(bsrc)], check=True)
        r = subprocess.run([str(exe)], capture_output=True, text=True, check=True)
        return {k: int(v) for k, v in (ln.split("=", 1) for ln in r.stdout.strip().splitlines() if "=" in ln)}

    after = run_one(compiler, "after")
    if baseline and baseline.exists():
        before = run_one(baseline, "before")
        print(f"  | {'Benchmark':<24} | {'Before (MB/s)':>13} | {'After (MB/s)':>12} | {'Speedup':>8} |")
        print(f"  |{'-'*26}|{'-'*15}|{'-'*14}|{'-'*10}|")
        for k in after:
            b = before.get(k, 0)
            a = after[k]
            sp = f"{a / b:.2f}x" if b > 0 else "-"
            print(f"  | {k:<24} | {b:>13} | {a:>12} | {sp:>8} |")
    else:
        for k, v in after.items():
            print(f"  {k}: {v} MB/s")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", default=str(ROOT / "build" / "sweat-stage2"))
    ap.add_argument("--baseline", default="", help="Optional baseline compiler for before/after table")
    ap.add_argument("--bench", action="store_true", help="Run throughput comparison table")
    args = ap.parse_args()

    compiler = Path(args.compiler)
    assert compiler.exists(), f"compiler not found: {compiler}"
    assert ZSTD_CLI, "zstd CLI not found"
    assert LZ4_CLI, "lz4 CLI not found"

    print("=== Wave 7 Compression Differential Parity, Security & Cross-Target Suite ===")
    src_text, feats = build_cross_target_test_source()
    check(
        feats["lit_huf1"] > 0 and feats["lit_huf4"] > 0 and feats["lit_treeless"] > 0 and feats["rle_blk"] > 0 and feats["raw_blk"] > 0,
        f"Zstd differential corpus covers all block & literal types ({feats})",
    )

    with tempfile.TemporaryDirectory(prefix="sweat_wave7_") as td_str:
        td = Path(td_str)
        src_path = td / "wave7_parity.swt"
        src_path.write_text(src_text)

        targets = [
            ("x86_64-linux", ["--release"]),
            ("x86_64-linux", ["--no-opt"]),
        ]
        if QEMU and Path(QEMU).exists():
            targets.append(("aarch64-linux", ["--release"]))
        if NODE and Path(NODE).exists():
            targets.append(("wasm32", ["--release"]))

        for target, extra in targets:
            tag = "_".join(f.strip("-") for f in extra)
            out = td / f"w7_{target}_{tag}"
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
                rr = subprocess.run([QEMU, str(out)], capture_output=True, text=True, timeout=120)
            else:
                rr = subprocess.run([str(out)], capture_output=True, text=True, timeout=120)
            ok = rr.returncode == 0 and "WAVE7_PARITY_OK" in rr.stdout and "HEAP_DELTA=0" in rr.stdout and "WAVE7_ALL_OK" in rr.stdout
            check(ok, f"{target} {' '.join(extra)} @forbid(unsafe) differential parity + 0 leaks", f"rc={rr.returncode} out={rr.stdout!r} err={rr.stderr!r}")

        # Verify examples/hello --release --strip binary size & ELF invariants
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
            run_bench_compare(compiler, base, td)

    print(f"\n========================================")
    print(f"test_wave7_compress_perf: {PASS} passed, {FAIL} failed")
    print(f"========================================")
    if FAIL > 0:
        sys.exit(1)


if __name__ == "__main__":
    main()
