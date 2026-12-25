#!/usr/bin/env python3
"""Round 2-B Compression Engine Correctness, Interop, Security & A/B Benchmark Suite.

Covers:
  1. Round-trip + cross-tool interop (`gzip -d`, `zstd -d`, `lz4 -d`, Python `zlib`/`gzip`)
     across levels 1, 3, 6, 9 and sizes 0, 1, 7, 15, 64, 4096, 65536, 437000 bytes
     (empty, RLE, incompressible random, structured JSON, text, binary).
  2. Decompression bomb limit rejection (`max_output` and `max_ratio`) for
     `inflate_raw_with_limits`, `zlib_decompress_with_limits`, `gzip_decompress_with_limits`,
     `zstd_decompress`, and `lz4_decompress_frame`.
  3. Zero heap leaks (`heap_live_count()` delta == 0) across all encode, decode,
     and bomb-rejection paths.
  4. Optional `--bench` and `--baseline /path/to/baseline-compiler` A/B benchmark
     comparing `gzip_compress` (L1, L6), `gzip_decompress`, `zstd_compress` (L1, L3),
     `zstd_decompress`, and `lz4_compress_frame`/`lz4_decompress_frame` latency (us),
     throughput (MB/s), speedup, and compressed ratio.
"""

import argparse
import gzip
import hashlib
import os
import random
import shutil
import struct
import subprocess
import sys
import tempfile
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
from elf_checks import assert_zero_libc_pie

GZIP_CLI = shutil.which("gzip")
ZSTD_CLI = shutil.which("zstd")
LZ4_CLI = shutil.which("lz4")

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


def make_structured_json(target_bytes: int) -> bytes:
    """Deterministic ~target_bytes structured JSON payload (API telemetry/event log)."""
    services = ["auth-gw", "billing-api", "search-idx", "ingest-edge", "cache-proxy", "metrics-sink"]
    regions = ["us-east-1", "us-west-2", "eu-central-1", "ap-northeast-1"]
    statuses = ["ok", "ok", "ok", "ok", "cached", "retry"]
    paths = [
        "/v2/accounts/profile",
        "/v2/orders/checkout",
        "/v2/search/query?limit=50",
        "/v2/events/batch",
        "/v2/health/ready",
        "/v2/sessions/refresh",
    ]
    out = bytearray(b'{"schema":"telemetry.v2","cluster":"prod-alpha","events":[\n')
    i = 0
    while len(out) < target_bytes - 4:
        svc = services[i % len(services)]
        reg = regions[(i // 3) % len(regions)]
        st = statuses[i % len(statuses)]
        pth = paths[(i * 5 + (i // 11)) % len(paths)]
        lat = 12 + ((i * 37) % 180)
        sz = 256 + ((i * 131) % 8192)
        uid = 100000 + (i % 64)
        comma = "," if i > 0 else " "
        rec = (
            f'{comma}{{"id":{i},"ts":{1735000000 + i},"svc":"{svc}","region":"{reg}",'
            f'"status":"{st}","path":"{pth}","user":"usr_{uid}","latency_ms":{lat},'
            f'"bytes":{sz},"tags":["prod","v2","{reg}"]}}\n'
        )
        out.extend(rec.encode("utf-8"))
        i += 1
    out.extend(b"]}\n")
    return bytes(out[:target_bytes]) if target_bytes < len(out) else bytes(out)


def make_text_corpus(n: int) -> bytes:
    rng = random.Random(202602)
    words = [
        "the", "compiler", "emits", "native", "code", "without", "libc", "dependencies",
        "while", "preserving", "memory", "safety", "deterministic", "output", "compression",
        "throughput", "latency", "window", "symbol", "entropy", "block", "stream", "header",
        "checksum", "verification", "buffer", "cache", "table", "match", "literal", "offset",
    ]
    out = bytearray()
    line = 0
    while len(out) < n:
        sentence = " ".join(words[rng.randrange(len(words))] for _ in range(14))
        out.extend(f"[{line:05d}] {sentence}.\n".encode("utf-8"))
        line += 1
    return bytes(out[:n])


def make_binary_corpus(n: int) -> bytes:
    """Structured little-endian binary records with repeated headers and counters."""
    out = bytearray()
    i = 0
    while len(out) < n:
        hdr = 0x42494E00 | (i & 7)
        ts = 1735000000 + (i // 4)
        flags = (i & 3) * 0x0101
        val = (i * 2654435761) & 0xFFFFFFFF
        out.extend(struct.pack("<IIHI", hdr, ts, flags, val))
        if (i & 3) == 0:
            out.extend(b"\x00\x01\x02\x03\x00\x01\x02\x03\xff\xfe\xfd\xfc")
        i += 1
    return bytes(out[:n])


def make_random_corpus(n: int) -> bytes:
    rng = random.Random(998877)
    return rng.randbytes(n)


def build_driver_source() -> str:
    return r'''module main
use std.io (println)
use std.fs (read_bounded, atomic_write_bytes)
use std.env (args)
use std.rt (heap_live_count, to_int)
use std.time (monotonic_ns)
use std.compress (
  deflate_raw, inflate_raw, inflate_raw_with_limits,
  zlib_compress, zlib_decompress, zlib_decompress_with_limits,
  gzip_compress, gzip_decompress, gzip_decompress_with_limits,
  zstd_compress, zstd_decompress,
  lz4_compress_block, lz4_decompress_block,
  lz4_compress_frame, lz4_decompress_frame,
  crc32, adler32, xxh64
)

fn rd(path: String) io -> Bytes {
  match read_bounded(path, 33554432usize) {
    .ok(v) { v.as_bytes() }
    .err(e) { panic("read failed: " + e.message) }
  }
}

fn wr(path: String, ref b: Bytes) io -> Unit {
  match atomic_write_bytes(path, b) {
    .ok(_) { () }
    .err(e) { panic("write failed: " + e.message) }
  }
}

fn parse_i(s: String) -> Int {
  var neg = false
  var i: USize = 0usize
  let bs = s.as_bytes()
  if bs.len() > 0usize && bs[0usize] == 45u8 {
    neg = true
    i = 1usize
  }
  var acc: Int = 0
  while i < bs.len() {
    let c = bs[i]
    if c >= 48u8 && c <= 57u8 {
      acc = acc * 10 + to_int(c - 48u8)
    }
    i += 1usize
  }
  if neg { -acc } else { acc }
}

fn eq_bytes(ref a: Bytes, ref b: Bytes) -> Bool {
  if a.len() != b.len() { return false }
  if a.len() == 0usize { return true }
  crc32(a) == crc32(b) && adler32(a) == adler32(b) && xxh64(a, 0u64) == xxh64(b, 0u64)
}

fn run_roundtrip(codec: String, lvl: Int, in_path: String, out_path: String) io -> Unit {
  let raw = rd(in_path)
  let cap = raw.len() + 64usize
  let live0 = heap_live_count()
  var comp_len: USize = 0usize
  var ok = true
  var err_msg = ""
  if codec == "deflate" {
    let c = deflate_raw(raw, lvl)
    comp_len = c.len()
    if out_path.len() > 0usize { wr(out_path, c) }
    match inflate_raw(c, cap) {
      .ok(d) { if !eq_bytes(raw, d) { ok = false; err_msg = "deflate mismatch" } }
      .err(e) { ok = false; err_msg = e }
    }
  } else if codec == "zlib" {
    let c = zlib_compress(raw, lvl)
    comp_len = c.len()
    if out_path.len() > 0usize { wr(out_path, c) }
    match zlib_decompress(c, cap) {
      .ok(d) { if !eq_bytes(raw, d) { ok = false; err_msg = "zlib mismatch" } }
      .err(e) { ok = false; err_msg = e }
    }
  } else if codec == "gzip" {
    let c = gzip_compress(raw, lvl)
    comp_len = c.len()
    if out_path.len() > 0usize { wr(out_path, c) }
    match gzip_decompress(c, cap) {
      .ok(d) { if !eq_bytes(raw, d) { ok = false; err_msg = "gzip mismatch" } }
      .err(e) { ok = false; err_msg = e }
    }
  } else if codec == "zstd" {
    let c = zstd_compress(raw, lvl)
    comp_len = c.len()
    if out_path.len() > 0usize { wr(out_path, c) }
    match zstd_decompress(c, cap) {
      .ok(d) { if !eq_bytes(raw, d) { ok = false; err_msg = "zstd mismatch" } }
      .err(e) { ok = false; err_msg = e }
    }
  } else if codec == "lz4blk" {
    let c = lz4_compress_block(raw)
    comp_len = c.len()
    if out_path.len() > 0usize { wr(out_path, c) }
    match lz4_decompress_block(c, raw.len()) {
      .ok(d) { if !eq_bytes(raw, d) { ok = false; err_msg = "lz4blk mismatch" } }
      .err(e) { ok = false; err_msg = e }
    }
  } else if codec == "lz4frm" {
    let c = lz4_compress_frame(raw)
    comp_len = c.len()
    if out_path.len() > 0usize { wr(out_path, c) }
    match lz4_decompress_frame(c, cap) {
      .ok(d) { if !eq_bytes(raw, d) { ok = false; err_msg = "lz4frm mismatch" } }
      .err(e) { ok = false; err_msg = e }
    }
  } else {
    panic("unknown codec: " + codec)
  }
  let delta = heap_live_count() - live0
  if ok {
    println("OK " + comp_len.to_string() + " " + delta.to_string())
  } else {
    println("FAIL " + err_msg + " " + delta.to_string())
  }
}

fn run_decode_file(codec: String, comp_path: String, expect_path: String) io -> Unit {
  let comp = rd(comp_path)
  let raw = rd(expect_path)
  let cap = raw.len() + 64usize
  let live0 = heap_live_count()
  var ok = true
  var err_msg = ""
  if codec == "gzip" {
    match gzip_decompress(comp, cap) {
      .ok(d) { if !eq_bytes(raw, d) { ok = false; err_msg = "gzip mismatch" } }
      .err(e) { ok = false; err_msg = e }
    }
  } else if codec == "zstd" {
    match zstd_decompress(comp, cap) {
      .ok(d) { if !eq_bytes(raw, d) { ok = false; err_msg = "zstd mismatch" } }
      .err(e) { ok = false; err_msg = e }
    }
  } else if codec == "lz4frm" {
    match lz4_decompress_frame(comp, cap) {
      .ok(d) { if !eq_bytes(raw, d) { ok = false; err_msg = "lz4frm mismatch" } }
      .err(e) { ok = false; err_msg = e }
    }
  }
  let delta = heap_live_count() - live0
  if ok {
    println("OK " + raw.len().to_string() + " " + delta.to_string())
  } else {
    println("FAIL " + err_msg + " " + delta.to_string())
  }
}

fn run_bombs(in_path: String) io -> Unit {
  let big_rle = rd(in_path)
  let live0 = heap_live_count()
  var passed: Int = 0
  var failed: Int = 0

  let df = deflate_raw(big_rle, 6)
  match inflate_raw_with_limits(df, 4096usize, 0usize) {
    .ok(_) { failed += 1; println("BOMB_FAIL deflate max_output") }
    .err(_) { passed += 1 }
  }
  match inflate_raw_with_limits(df, 1048576usize, 10usize) {
    .ok(_) { failed += 1; println("BOMB_FAIL deflate max_ratio") }
    .err(_) { passed += 1 }
  }

  let zl = zlib_compress(big_rle, 6)
  match zlib_decompress_with_limits(zl, 4096usize, 0usize) {
    .ok(_) { failed += 1; println("BOMB_FAIL zlib max_output") }
    .err(_) { passed += 1 }
  }
  match zlib_decompress_with_limits(zl, 1048576usize, 10usize) {
    .ok(_) { failed += 1; println("BOMB_FAIL zlib max_ratio") }
    .err(_) { passed += 1 }
  }

  let gz = gzip_compress(big_rle, 6)
  match gzip_decompress_with_limits(gz, 4096usize, 0usize) {
    .ok(_) { failed += 1; println("BOMB_FAIL gzip max_output") }
    .err(_) { passed += 1 }
  }
  match gzip_decompress_with_limits(gz, 1048576usize, 10usize) {
    .ok(_) { failed += 1; println("BOMB_FAIL gzip max_ratio") }
    .err(_) { passed += 1 }
  }

  let zs = zstd_compress(big_rle, 3)
  match zstd_decompress(zs, 4096usize) {
    .ok(_) { failed += 1; println("BOMB_FAIL zstd max_output") }
    .err(_) { passed += 1 }
  }

  let l4 = lz4_compress_frame(big_rle)
  match lz4_decompress_frame(l4, 4096usize) {
    .ok(_) { failed += 1; println("BOMB_FAIL lz4 max_output") }
    .err(_) { passed += 1 }
  }

  /* Release local buffers before checking heap delta via nested helper scope?
     Note: df/zl/gz/zs/l4 are still live until function exit, so check in main! */
  let _ = live0
  println("BOMBS " + passed.to_string() + " " + failed.to_string())
}

fn bench_gz_c(tag: String, ref data: Bytes, lvl: Int, iters: USize) io -> Unit {
  let warm = gzip_compress(data, lvl)
  var best: U64 = 18446744073709551615u64
  var i: USize = 0usize
  while i < iters {
    let t0 = monotonic_ns()
    let c = gzip_compress(data, lvl)
    let dt = monotonic_ns() - t0
    if c.len() > 0usize && dt < best { best = dt }
    i += 1usize
  }
  println("BENCH " + tag + " " + data.len().to_string() + " " + warm.len().to_string() + " " + best.to_string())
}

fn bench_gz_d(tag: String, ref comp: Bytes, orig_len: USize, iters: USize) io -> Unit {
  let _ = gzip_decompress(comp, orig_len + 64usize)
  var best: U64 = 18446744073709551615u64
  var i: USize = 0usize
  while i < iters {
    let t0 = monotonic_ns()
    match gzip_decompress(comp, orig_len + 64usize) {
      .ok(d) {
        let dt = monotonic_ns() - t0
        if d.len() != orig_len { panic("gz dec len mismatch") }
        if dt < best { best = dt }
      }
      .err(e) { panic("gz dec err: " + e) }
    }
    i += 1usize
  }
  println("BENCH " + tag + " " + orig_len.to_string() + " " + comp.len().to_string() + " " + best.to_string())
}

fn bench_zs_c(tag: String, ref data: Bytes, lvl: Int, iters: USize) io -> Unit {
  let warm = zstd_compress(data, lvl)
  var best: U64 = 18446744073709551615u64
  var i: USize = 0usize
  while i < iters {
    let t0 = monotonic_ns()
    let c = zstd_compress(data, lvl)
    let dt = monotonic_ns() - t0
    if c.len() > 0usize && dt < best { best = dt }
    i += 1usize
  }
  println("BENCH " + tag + " " + data.len().to_string() + " " + warm.len().to_string() + " " + best.to_string())
}

fn bench_zs_d(tag: String, ref comp: Bytes, orig_len: USize, iters: USize) io -> Unit {
  let _ = zstd_decompress(comp, orig_len + 64usize)
  var best: U64 = 18446744073709551615u64
  var i: USize = 0usize
  while i < iters {
    let t0 = monotonic_ns()
    match zstd_decompress(comp, orig_len + 64usize) {
      .ok(d) {
        let dt = monotonic_ns() - t0
        if d.len() != orig_len { panic("zs dec len mismatch") }
        if dt < best { best = dt }
      }
      .err(e) { panic("zs dec err: " + e) }
    }
    i += 1usize
  }
  println("BENCH " + tag + " " + orig_len.to_string() + " " + comp.len().to_string() + " " + best.to_string())
}

fn bench_lz4(tag_c: String, tag_d: String, ref data: Bytes, iters: USize) io -> Unit {
  let warm = lz4_compress_frame(data)
  var best_c: U64 = 18446744073709551615u64
  var i: USize = 0usize
  while i < iters {
    let t0 = monotonic_ns()
    let c = lz4_compress_frame(data)
    let dt = monotonic_ns() - t0
    if c.len() > 0usize && dt < best_c { best_c = dt }
    i += 1usize
  }
  var best_d: U64 = 18446744073709551615u64
  i = 0usize
  while i < iters {
    let t0 = monotonic_ns()
    match lz4_decompress_frame(warm, data.len() + 64usize) {
      .ok(d) {
        let dt = monotonic_ns() - t0
        if d.len() != data.len() { panic("lz4 dec len mismatch") }
        if dt < best_d { best_d = dt }
      }
      .err(e) { panic("lz4 dec err: " + e) }
    }
    i += 1usize
  }
  println("BENCH " + tag_c + " " + data.len().to_string() + " " + warm.len().to_string() + " " + best_c.to_string())
  println("BENCH " + tag_d + " " + data.len().to_string() + " " + warm.len().to_string() + " " + best_d.to_string())
}

fn run_bench(json_path: String, json_gz_path: String, json_zst_path: String, dict_path: String, small_path: String) io -> Unit {
  let j = rd(json_path)
  let jgz = rd(json_gz_path)
  let jzst = rd(json_zst_path)
  let d = rd(dict_path)
  let sm = rd(small_path)
  let live0 = heap_live_count()
  bench_gz_c("json437k_gzip_L1", j, 1, 20usize)
  bench_gz_c("json437k_gzip_L6", j, 6, 15usize)
  bench_gz_d("json437k_gzip_dec", jgz, j.len(), 25usize)
  bench_zs_c("json437k_zstd_L1", j, 1, 20usize)
  bench_zs_c("json437k_zstd_L3", j, 3, 15usize)
  bench_zs_d("json437k_zstd_dec", jzst, j.len(), 25usize)
  bench_lz4("json437k_lz4_comp", "json437k_lz4_dec", j, 25usize)
  bench_gz_c("dict_gzip_L1", d, 1, 12usize)
  bench_gz_c("dict_gzip_L6", d, 6, 8usize)
  bench_zs_c("dict_zstd_L1", d, 1, 12usize)
  bench_zs_c("dict_zstd_L3", d, 3, 10usize)
  bench_gz_c("json16k_gzip_L1", sm, 1, 80usize)
  bench_gz_c("json16k_gzip_L6", sm, 6, 50usize)
  bench_zs_c("json16k_zstd_L1", sm, 1, 80usize)
  bench_zs_c("json16k_zstd_L3", sm, 3, 50usize)
  let delta = heap_live_count() - live0
  println("BENCH_LIVE " + delta.to_string())
}

fn main() io -> Unit {
  let av = args()
  if av.len() < 2usize { panic("usage: driver <rt|dec|bombs|bench> ...") }
  let mode = av[1usize]
  if mode == "rt" {
    let out_p = if av.len() >= 6usize { av[5usize] } else { "" }
    run_roundtrip(av[2usize], parse_i(av[3usize]), av[4usize], out_p)
  } else if mode == "dec" {
    run_decode_file(av[2usize], av[3usize], av[4usize])
  } else if mode == "bombs" {
    let live0 = heap_live_count()
    run_bombs(av[2usize])
    let delta = heap_live_count() - live0
    println("BOMBS_LIVE " + delta.to_string())
  } else if mode == "bench" {
    run_bench(av[2usize], av[3usize], av[4usize], av[5usize], av[6usize])
  } else {
    panic("unknown mode: " + mode)
  }
}
'''


def verify_cli(cmd: list[str], comp_bytes: bytes, expected: bytes, label: str) -> tuple[bool, str]:
    r = subprocess.run(cmd, input=comp_bytes, capture_output=True)
    if r.returncode != 0:
        return False, f"{label}: cli exit {r.returncode}: {r.stderr.decode(errors='replace')[:200]}"
    if r.stdout != expected:
        return False, f"{label}: mismatch got {len(r.stdout)} B vs expected {len(expected)} B"
    return True, ""


def run_correctness_and_interop(compiler: Path, td: Path) -> None:
    print("\n=== 1. Round 2-B Compression Correctness, Wire Interop, Bomb Limits & Zero-Leak Suite ===")
    drv_src = td / "driver.swt"
    drv_bin = td / "driver"
    drv_src.write_text(build_driver_source())
    b = subprocess.run(
        [str(compiler), "build", "--no-cache", "--release", "--forbid-unsafe", "-o", str(drv_bin), "--human", str(drv_src)],
        capture_output=True, text=True,
    )
    check(b.returncode == 0, "Build @forbid(unsafe) Round 2-B driver", b.stdout + b.stderr)
    if b.returncode != 0:
        return
    ok_pie, pie_err = assert_zero_libc_pie(str(drv_bin))
    check(ok_pie, "Round 2-B driver is zero-libc PIE / NX ELF", pie_err)

    # Corpus matrix: sizes 0, 1, 7, 15, 64, 4096, 65536, 437000 across empty, RLE, random, JSON, text, binary
    payloads: list[tuple[str, bytes]] = [
        ("empty_0", b""),
        ("tiny_1", b"X"),
        ("tiny_7", b"abcdefg"),
        ("tiny_15", b"0123456789abcde"),
        ("small_64_json", make_structured_json(64)),
        ("rle_4096", b"Z" * 4096),
        ("rand_4096", make_random_corpus(4096)),
        ("text_4096", make_text_corpus(4096)),
        ("bin_4096", make_binary_corpus(4096)),
        ("rle_65536", b"\x5a" * 65536),
        ("rand_65536", make_random_corpus(65536)),
        ("json_65536", make_structured_json(65536)),
        ("text_65536", make_text_corpus(65536)),
        ("bin_65536", make_binary_corpus(65536)),
        ("json_437k", make_structured_json(437000)),
        ("text_437k", make_text_corpus(437000)),
        ("bin_437k", make_binary_corpus(437000)),
        ("rand_437k", make_random_corpus(437000)),
    ]

    pfiles: dict[str, Path] = {}
    for name, raw in payloads:
        p = td / f"in_{name}.bin"
        p.write_bytes(raw)
        pfiles[name] = p

    # 1a. DEFLATE / zlib / gzip across levels 1, 3, 6, 9 + host gzip -d & Python zlib interop
    fl_ok = True
    fl_err = ""
    fl_cases = 0
    for name, raw in payloads:
        pin = pfiles[name]
        for lvl in (1, 3, 6, 9):
            for codec in ("deflate", "zlib", "gzip"):
                po = td / f"{name}_{codec}_L{lvl}.bin"
                r = subprocess.run([str(drv_bin), "rt", codec, str(lvl), str(pin), str(po)], capture_output=True, text=True)
                line = r.stdout.strip().splitlines()[-1] if r.stdout.strip() else ""
                if r.returncode != 0 or not line.startswith("OK ") or line.split()[-1] != "0":
                    fl_ok, fl_err = False, f"{name} {codec} L{lvl}: rc={r.returncode} out={line!r} err={r.stderr}"
                    break
                cb = po.read_bytes()
                if codec == "deflate":
                    dec = zlib.decompress(cb, -15)
                    if dec != raw:
                        fl_ok, fl_err = False, f"{name} deflate L{lvl}: Python raw inflate mismatch"
                        break
                elif codec == "zlib":
                    dec = zlib.decompress(cb)
                    if dec != raw:
                        fl_ok, fl_err = False, f"{name} zlib L{lvl}: Python zlib mismatch"
                        break
                elif codec == "gzip":
                    if gzip.decompress(cb) != raw:
                        fl_ok, fl_err = False, f"{name} gzip L{lvl}: Python gzip mismatch"
                        break
                    if GZIP_CLI:
                        ok_c, err_c = verify_cli([GZIP_CLI, "-dc"], cb, raw, f"{name} gzip L{lvl}")
                        if not ok_c:
                            fl_ok, fl_err = False, err_c
                            break
                fl_cases += 1
            if not fl_ok:
                break
        if not fl_ok:
            break
    check(fl_ok, f"DEFLATE/zlib/gzip L1/L3/L6/L9 round-trip + host gzip -d interop + 0 leaks ({fl_cases} cases)", fl_err)

    # 1b. Zstandard across levels 1, 3, 6, 9 + host zstd -d interop
    zs_ok = True
    zs_err = ""
    zs_cases = 0
    for name, raw in payloads:
        pin = pfiles[name]
        for lvl in (1, 3, 6, 9):
            po = td / f"{name}_zstd_L{lvl}.zst"
            r = subprocess.run([str(drv_bin), "rt", "zstd", str(lvl), str(pin), str(po)], capture_output=True, text=True)
            line = r.stdout.strip().splitlines()[-1] if r.stdout.strip() else ""
            if r.returncode != 0 or not line.startswith("OK ") or line.split()[-1] != "0":
                zs_ok, zs_err = False, f"{name} zstd L{lvl}: rc={r.returncode} out={line!r} err={r.stderr}"
                break
            if ZSTD_CLI:
                ok_c, err_c = verify_cli([ZSTD_CLI, "-qdc"], po.read_bytes(), raw, f"{name} zstd L{lvl}")
                if not ok_c:
                    zs_ok, zs_err = False, err_c
                    break
            zs_cases += 1
        if not zs_ok:
            break
    check(zs_ok, f"Zstd L1/L3/L6/L9 round-trip + host zstd -d interop + 0 leaks ({zs_cases} cases)", zs_err)

    # 1c. LZ4 block + frame across all payloads + host lz4 -d interop
    l4_ok = True
    l4_err = ""
    l4_cases = 0
    for name, raw in payloads:
        pin = pfiles[name]
        for codec in ("lz4blk", "lz4frm"):
            po = td / f"{name}_{codec}.bin"
            r = subprocess.run([str(drv_bin), "rt", codec, "1", str(pin), str(po)], capture_output=True, text=True)
            line = r.stdout.strip().splitlines()[-1] if r.stdout.strip() else ""
            if r.returncode != 0 or not line.startswith("OK ") or line.split()[-1] != "0":
                l4_ok, l4_err = False, f"{name} {codec}: rc={r.returncode} out={line!r} err={r.stderr}"
                break
            if codec == "lz4frm" and LZ4_CLI:
                ok_c, err_c = verify_cli([LZ4_CLI, "-qdc"], po.read_bytes(), raw, f"{name} lz4frm")
                if not ok_c:
                    l4_ok, l4_err = False, err_c
                    break
            l4_cases += 1
        if not l4_ok:
            break
    check(l4_ok, f"LZ4 block & frame round-trip + host lz4 -d interop + 0 leaks ({l4_cases} cases)", l4_err)

    # 1d. Reverse interop: Sweat decodes host gzip -6 / zstd -3 / lz4 outputs
    rev_ok = True
    rev_err = ""
    for name in ("empty_0", "small_64_json", "rle_65536", "json_437k", "bin_437k", "rand_437k"):
        pin = pfiles[name]
        raw = pin.read_bytes()
        if GZIP_CLI:
            pg = td / f"host_{name}.gz"
            pg.write_bytes(subprocess.check_output([GZIP_CLI, "-6", "-c"], input=raw))
            r = subprocess.run([str(drv_bin), "dec", "gzip", str(pg), str(pin)], capture_output=True, text=True)
            line = r.stdout.strip()
            if r.returncode != 0 or not line.startswith("OK ") or line.split()[-1] != "0":
                rev_ok, rev_err = False, f"host gzip {name}: {line} {r.stderr}"
                break
        if ZSTD_CLI:
            pz = td / f"host_{name}.zst"
            pz.write_bytes(subprocess.check_output([ZSTD_CLI, "-3", "-q", "-c"], input=raw))
            r = subprocess.run([str(drv_bin), "dec", "zstd", str(pz), str(pin)], capture_output=True, text=True)
            line = r.stdout.strip()
            if r.returncode != 0 or not line.startswith("OK ") or line.split()[-1] != "0":
                rev_ok, rev_err = False, f"host zstd {name}: {line} {r.stderr}"
                break
        if LZ4_CLI:
            pl = td / f"host_{name}.lz4"
            pl.write_bytes(subprocess.check_output([LZ4_CLI, "-q", "-c"], input=raw))
            r = subprocess.run([str(drv_bin), "dec", "lz4frm", str(pl), str(pin)], capture_output=True, text=True)
            line = r.stdout.strip()
            if r.returncode != 0 or not line.startswith("OK ") or line.split()[-1] != "0":
                rev_ok, rev_err = False, f"host lz4 {name}: {line} {r.stderr}"
                break
    check(rev_ok, "Reverse interop: Sweat decodes host gzip/zstd/lz4 streams + 0 leaks", rev_err)

    # 1e. Decompression bomb limit rejection + 0 leaks
    pbomb = td / "bomb_256k.bin"
    pbomb.write_bytes(b"B" * 262144)
    rb = subprocess.run([str(drv_bin), "bombs", str(pbomb)], capture_output=True, text=True)
    blines = rb.stdout.strip().splitlines()
    bomb_ok = rb.returncode == 0 and any(l == "BOMBS 8 0" for l in blines) and any(l == "BOMBS_LIVE 0" for l in blines)
    check(bomb_ok, "Decompression bomb limits (max_output + max_ratio across deflate/zlib/gzip/zstd/lz4) + 0 leaks", rb.stdout + rb.stderr)


def run_benchmark(compiler: Path, baseline: Path | None, td: Path) -> None:
    print("\n=== 2. Round 2-B A/B Throughput & Compression Ratio Benchmark (--release) ===")
    drv_src = td / "bench_driver.swt"
    drv_src.write_text(build_driver_source())

    json_437k = make_structured_json(437000)
    json_16k = make_structured_json(16384)
    dict_json = (ROOT / "docs/agent/dictionary.json").read_bytes()

    pj = td / "json437k.json"
    pj.write_bytes(json_437k)
    pjgz = td / "json437k.gz"
    pjgz.write_bytes(gzip.compress(json_437k, compresslevel=6))
    pjzst = td / "json437k.zst"
    if ZSTD_CLI:
        pjzst.write_bytes(subprocess.check_output([ZSTD_CLI, "-3", "-q", "-c"], input=json_437k))
    else:
        pjzst.write_bytes(b"")
    pd = td / "dict.json"
    pd.write_bytes(dict_json)
    ps = td / "json16k.json"
    ps.write_bytes(json_16k)

    def build_and_run(cc: Path, tag: str) -> tuple[dict[str, tuple[int, int, float]], int]:
        out_bin = td / f"bench_{tag}"
        subprocess.run(
            [str(cc), "build", "--no-cache", "--release", "-o", str(out_bin), "--human", str(drv_src)],
            check=True,
        )
        # If zstd CLI was absent, generate pjzst using the compiler itself on first run
        if pjzst.stat().st_size == 0:
            subprocess.run([str(out_bin), "rt", "zstd", "3", str(pj), str(pjzst)], check=True)
        out = subprocess.check_output(
            [str(out_bin), "bench", str(pj), str(pjgz), str(pjzst), str(pd), str(ps)],
            text=True,
        )
        res: dict[str, tuple[int, int, float]] = {}
        live = -1
        for line in out.splitlines():
            if line.startswith("BENCH "):
                p = line.split()
                res[p[1]] = (int(p[2]), int(p[3]), int(p[4]) / 1000.0)
            elif line.startswith("BENCH_LIVE "):
                live = int(line.split()[1])
        return res, live

    after, after_live = build_and_run(compiler, "after")
    check(after_live == 0, f"Benchmark binary zero heap leaks (delta={after_live})")

    if baseline and baseline.is_file():
        before, before_live = build_and_run(baseline, "before")
        print(f"  Payload sizes: json437k={len(json_437k):,} B | dict={len(dict_json):,} B | json16k={len(json_16k):,} B")
        print(f"  Baseline: {baseline} (live_delta={before_live})  vs  New: {compiler} (live_delta={after_live})\n")
        print(
            f"  {'Benchmark':<20} {'Base(us)':>9} {'New(us)':>9} {'Speedup':>8} "
            f"{'Base MB/s':>10} {'New MB/s':>10} | {'Base Sz':>8} {'New Sz':>8} {'RatioΔ':>8}"
        )
        print("  " + "-" * 102)
        for k, (n, sn, tn) in after.items():
            _, sb, tb = before[k]
            sp = tb / tn if tn > 0 else 0.0
            mb_b = n / tb
            mb_n = n / tn
            rdiff = (sn - sb) / sb * 100.0 if sb > 0 else 0.0
            print(
                f"  {k:<20} {tb:9.1f} {tn:9.1f} {sp:7.2f}x "
                f"{mb_b:10.1f} {mb_n:10.1f} | {sb:8d} {sn:8d} {rdiff:+7.2f}%"
            )
    else:
        print(f"  {'Benchmark':<20} {'Time(us)':>9} {'MB/s':>10} {'Out Sz':>8} {'Ratio':>8}")
        print("  " + "-" * 62)
        for k, (n, sn, tn) in after.items():
            print(f"  {k:<20} {tn:9.1f} {n/tn:10.1f} {sn:8d} {n/sn if sn else 0:7.2f}x")


def main() -> int:
    ap = argparse.ArgumentParser(description="Round 2-B Compression Correctness & A/B Benchmark Suite")
    ap.add_argument("--compiler", default=str(ROOT / "build/sweat-stage2"), help="Sweat compiler to test")
    ap.add_argument("--bench", action="store_true", help="Run throughput & ratio benchmark")
    ap.add_argument("--baseline", default="", help="Optional baseline compiler for A/B comparison")
    args = ap.parse_args()

    compiler = Path(args.compiler).resolve()
    if not compiler.is_file():
        print(f"ERROR: compiler not found: {compiler}", file=sys.stderr)
        return 2
    baseline = Path(args.baseline).resolve() if args.baseline else None

    with tempfile.TemporaryDirectory(prefix="sweat_r2_compress_") as td_s:
        td = Path(td_s)
        run_correctness_and_interop(compiler, td)
        if args.bench:
            run_benchmark(compiler, baseline, td)

    print("\n========================================")
    print(f"test_r2_compress_perf: {PASS} passed, {FAIL} failed")
    print("========================================")
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
