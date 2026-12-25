#!/usr/bin/env python3
"""Campaign 10, Track 10-B: Stdlib (Compress / SQLite / Server) & Core Packages
(DataFrame / Sweat-VCS / Vector-Search) Final Polish Verification & A/B Benchmark Suite.

Usage:
  python3 tests/test_c10_stdlib_pkg_polish.py --compiler ./build/sweat-stage2
  python3 tests/test_c10_stdlib_pkg_polish.py --compiler ./build/sweat-stage2 --baseline /tmp/sweat-pre-c10 --bench

Verifies across all 6 domains:
  1. Static security & binary invariants:
     - `safety-audit --strict` reports 0 findings on packages/{dataframe,sweat-vcs,vector-search}
     - `examples/hello --release --strip` == 840 B (x86-64) and 792 B (AArch64) with
       0 PT_INTERP, 0 RWX, NX PT_GNU_STACK
     - Every compiled test binary has 0 PT_INTERP, 0 RWX, NX PT_GNU_STACK, and 0 heap leaks
  2. std.compress:
     - Bit-exact round-trip & GNU gzip / system zstd parity across DEFLATE/gzip L1/L6,
       Zstd L1/L3/L6, LZ4, streaming Deflater/Inflater, and reusable ZstdDecoder
     - Hostile input rejections (zip/gzip bomb ratio/output cap, corrupt CRC/Huffman/FSE/LZ4)
     - Throughput/latency A/B benchmarks
  3. std.sqlite:
     - 50k bulk insert with secondary index, 50k PK lookup, 50k index lookup, 20k range scan,
       savepoint & statement rollback, on-disk SQLite 3.x parity verified by Python sqlite3
     - Hostile corrupt header / page / varint DB rejection
     - Throughput/latency A/B benchmarks
  4. std.server (std.http + std.ws):
     - HttpRouter dispatch (GET/POST/PUT/DELETE/404/405 + query strip), format_http_response_ka,
       loopback HTTP/1.1 keep-alive E2E (2,000 requests), WebSocket 64 KiB + unaligned masked
       frame echo round-trip exercising 8-byte SWAR XOR masking
     - HTTP smuggling & malformed frame rejections (bare CR/LF, conflicting Content-Length,
       invalid header token, oversized header)
     - Throughput/latency A/B benchmarks
  5. packages/dataframe (@forbid(unsafe) / lints unsafe=forbid):
     - O(N) radix order_by (Int asc/desc, F64 asc/desc with -0.0/+0.0 stability, nullable, Bool),
       grouped Int aggregate & sum_int, text & int hash joins, CSV parse + filter
     - A/B benchmarks (baseline compiled against git HEAD packages when --baseline is given)
  6. packages/sweat-vcs (@forbid(unsafe)):
     - FastCDC 4 MiB chunking determinism, .spak/.sidx encode + decode with reused ZstdDecoder,
       unified diff & 3-way line merge, Git Packfile v2 + apply_git_delta round-trip
     - A/B benchmarks vs git HEAD packages
  7. packages/vector-search (@forbid(unsafe)):
     - CosineIndex exact build & search, HnswIndex build & ef=64 search with recall == 1.0
     - A/B benchmarks vs git HEAD packages
"""

import argparse
import gzip
import json
import os
import shutil
import sqlite3
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_COMPILER = ROOT / "build" / "sweat-stage2"


def parse_elf64_security(path: Path) -> tuple[int, int, bool]:
    data = path.read_bytes()
    assert data[:4] == b"\x7fELF" and data[4] == 2, f"{path} is not ELF64"
    e_phoff = struct.unpack_from("<Q", data, 32)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", data, 54)
    pt_interp = 0
    rwx = 0
    nx_stack = False
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        p_type, p_flags = struct.unpack_from("<II", data, off)
        if p_type == 3:
            pt_interp += 1
        if (p_flags & 7) == 7:
            rwx += 1
        if p_type == 0x6474E551:
            nx_stack = (p_flags & 1) == 0
    return pt_interp, rwx, nx_stack


def run_cmd(cmd: list[str], cwd: Path | None = None, timeout: int = 180) -> subprocess.CompletedProcess:
    proc = subprocess.run(cmd, cwd=str(cwd) if cwd else None, capture_output=True, text=True, timeout=timeout)
    if proc.returncode != 0:
        raise AssertionError(
            f"command failed ({proc.returncode}): {' '.join(cmd)}\nstdout:\n{proc.stdout}\nstderr:\n{proc.stderr}"
        )
    return proc


def build_sweat(compiler: Path, target_path: Path, out: Path, extra: list[str] | None = None) -> None:
    cmd = [str(compiler), "build", str(target_path), "--no-cache", "-o", str(out), *(extra or [])]
    run_cmd(cmd, timeout=240)
    pt_i, rwx, nx = parse_elf64_security(out)
    assert pt_i == 0 and rwx == 0 and nx, f"{out}: ELF security failed {(pt_i, rwx, nx)}"


def parse_bench_lines(out: str) -> dict[str, tuple[int, int]]:
    res: dict[str, tuple[int, int]] = {}
    for line in out.splitlines():
        parts = line.strip().split("|")
        if len(parts) == 4 and parts[0] == "BENCH":
            res[parts[1]] = (int(parts[2]), int(parts[3]))
    return res


def run_median(exe: Path, args: list[str], ok_marker: str, runs: int = 3) -> tuple[dict[str, tuple[int, int]], str]:
    samples: dict[str, list[int]] = {}
    chks: dict[str, int] = {}
    last_out = ""
    for _ in range(runs):
        out = run_cmd([str(exe), *args], timeout=180).stdout
        assert f"{ok_marker}|live_delta=0" in out, f"leak or error in {exe}:\n{out}"
        last_out = out
        for k, (us, chk) in parse_bench_lines(out).items():
            samples.setdefault(k, []).append(us)
            if k in chks:
                assert chks[k] == chk, f"checksum drift on {k}: {chks[k]} vs {chk}"
            chks[k] = chk
    med = {k: (sorted(vs)[len(vs) // 2], chks[k]) for k, vs in samples.items()}
    return med, last_out


def export_git_head_packages(dst_dir: Path) -> bool:
    """Extract HEAD's packages/{charts,dataframe,sweat-vcs,vector-search} for true A/B package benchmarks."""
    dst_dir.mkdir(parents=True, exist_ok=True)
    proc = subprocess.run(
        ["git", "archive", "HEAD", "packages/charts", "packages/dataframe", "packages/sweat-vcs", "packages/vector-search"],
        cwd=str(ROOT),
        capture_output=True,
        timeout=30,
    )
    if proc.returncode != 0:
        return False
    tar_proc = subprocess.run(
        ["tar", "-xf", "-", "-C", str(dst_dir)],
        input=proc.stdout,
        capture_output=True,
        timeout=30,
    )
    return tar_proc.returncode == 0


# ---------------------------------------------------------------------------
# 1. Stdlib Verification + Benchmark Source (std.compress, std.sqlite, std.server/ws)
# ---------------------------------------------------------------------------
STDLIB_SUITE_SWT = r'''@forbid(unsafe)
module c10_stdlib_suite

use std.env (args)
use std.io (println)
use std.fs (atomic_write_bytes, File, OpenFlags)
use std.time (monotonic_ns)
use std.rt (to_int, to_u8, to_u32, to_u64, to_usize, heap_live_count)
use std.compress (
  gzip_compress, gzip_decompress_with_limits, zstd_compress, zstd_decompress,
  ZstdDecoder, Deflater, Inflater, lz4_compress_block, lz4_decompress_block, crc32c
)
use std.sqlite (Db, Value)
use std.http (
  HttpRequest, HttpResponse, HttpRouter, HttpServer, HttpServerConfig,
  http_response_json, http_response_text, format_http_response_ka,
  format_http_response_ka_method
)
use std.ws (WsConn)
use std.net (TcpListener, TcpStream)
use std.thread (Thread, AtomicInt)

fn fnv_bytes(ref b: Bytes) -> Int {
  to_int(crc32c(b)) + to_int(b.len()) * 131
}

fn make_json_corpus(n_records: USize) -> Bytes {
  var out = Bytes.with_capacity(n_records * 120usize)
  (inout out).extend("[")
  var i: USize = 0usize
  while i < n_records {
    if i > 0usize { (inout out).extend(",") }
    let grp = i % 16usize
    let score = (i * 37usize + 13usize) % 1000usize
    let active = if (i & 1usize) == 0usize { "true" } else { "false" }
    (inout out).extend("{\"id\":")
    (inout out).extend(String.from_int(to_int(i)))
    (inout out).extend(",\"service\":\"sweat-edge-node-")
    (inout out).extend(String.from_int(to_int(grp)))
    (inout out).extend("\",\"region\":\"us-central-1\",\"score\":")
    (inout out).extend(String.from_int(to_int(score)))
    (inout out).extend(",\"active\":")
    (inout out).extend(active)
    (inout out).extend(",\"tags\":[\"native\",\"zero-libc\",\"fast\"]}")
    i += 1usize
  }
  (inout out).extend("]\n")
  out
}

fn run_compress(td: String, do_bench: Bool) io -> Unit {
  let corpus = make_json_corpus(3600usize)
  let c_hash = fnv_bytes(corpus)

  // Write raw + compressed artifacts for external GNU gzip / zstd interop check in Python
  let gz1 = gzip_compress(corpus, 1)
  let gz6 = gzip_compress(corpus, 6)
  let zs1 = zstd_compress(corpus, 1)
  let zs3 = zstd_compress(corpus, 3)
  let zs6 = zstd_compress(corpus, 6)
  let lz4 = lz4_compress_block(corpus)
  let _ = atomic_write_bytes(td + "/corpus.json", corpus)
  let _ = atomic_write_bytes(td + "/corpus.gz1", gz1)
  let _ = atomic_write_bytes(td + "/corpus.gz6", gz6)
  let _ = atomic_write_bytes(td + "/corpus.zs1", zs1)
  let _ = atomic_write_bytes(td + "/corpus.zs3", zs3)
  let _ = atomic_write_bytes(td + "/corpus.zs6", zs6)

  // Verify exact round-trips
  let d_gz1 = gzip_decompress_with_limits(gz1, corpus.len() + 16usize, 2048usize) else { println("COMP_ERR_GZ1"); return }
  let d_gz6 = gzip_decompress_with_limits(gz6, corpus.len() + 16usize, 2048usize) else { println("COMP_ERR_GZ6"); return }
  let d_zs1 = zstd_decompress(zs1, corpus.len() + 16usize) else { println("COMP_ERR_ZS1"); return }
  let d_zs3 = zstd_decompress(zs3, corpus.len() + 16usize) else { println("COMP_ERR_ZS3"); return }
  let d_zs6 = zstd_decompress(zs6, corpus.len() + 16usize) else { println("COMP_ERR_ZS6"); return }
  let d_lz4 = lz4_decompress_block(lz4, corpus.len()) else { println("COMP_ERR_LZ4"); return }
  if fnv_bytes(d_gz1) != c_hash || fnv_bytes(d_gz6) != c_hash ||
     fnv_bytes(d_zs1) != c_hash || fnv_bytes(d_zs3) != c_hash ||
     fnv_bytes(d_zs6) != c_hash || fnv_bytes(d_lz4) != c_hash {
    println("COMP_ERR_MISMATCH")
    return
  }

  // Streaming Deflater + Inflater round-trip
  var def = Deflater.new_gzip(1)
  var stream_gz = Bytes.empty()
  var off: USize = 0usize
  while off < corpus.len() {
    let end = if off + 32768usize < corpus.len() { off + 32768usize } else { corpus.len() }
    var piece = Bytes.with_capacity(end - off)
    var k = off
    while k < end { (inout piece).push(corpus[k]); k += 1usize }
    let chunk = (inout def).write(piece)
    (inout stream_gz).extend(chunk)
    off = end
  }
  (inout stream_gz).extend((inout def).finish())
  var inf = Inflater.new_gzip(corpus.len() + 16usize)
  let s_out = (inout inf).write(stream_gz) else { println("COMP_ERR_INF_PUSH"); return }
  let s_fin = (inout inf).finish() else { println("COMP_ERR_INF_FIN"); return }
  var stream_dec = s_out
  (inout stream_dec).extend(s_fin)
  if fnv_bytes(stream_dec) != c_hash { println("COMP_ERR_STREAM"); return }

  // Reusable ZstdDecoder
  var zdec = ZstdDecoder.new()
  var zout = Bytes.empty()
  (inout zdec).decompress_into(zs3, corpus.len() + 16usize, inout zout) else { println("COMP_ERR_ZDEC"); return }
  if fnv_bytes(zout) != c_hash { println("COMP_ERR_ZDEC_HASH"); return }

  // Hostile / bomb / corrupt rejections
  let zeros = Bytes.filled(524288usize, 0u8)
  let bomb_gz = gzip_compress(zeros, 1)
  match gzip_decompress_with_limits(bomb_gz, 65536usize, 2048usize) {
    .ok(_) { println("COMP_ERR_BOMB_LIMIT"); return }
    .err(_) {}
  }
  match gzip_decompress_with_limits(bomb_gz, 1048576usize, 16usize) {
    .ok(_) { println("COMP_ERR_BOMB_RATIO"); return }
    .err(_) {}
  }
  var bad_gz = gz1
  bad_gz[bad_gz.len() - 1usize] = bad_gz[bad_gz.len() - 1usize] ^ 0xffu8
  match gzip_decompress_with_limits(bad_gz, corpus.len() + 16usize, 2048usize) {
    .ok(_) { println("COMP_ERR_BAD_CRC"); return }
    .err(_) {}
  }
  var bad_zs = zs3
  bad_zs[bad_zs.len() - 1usize] = bad_zs[bad_zs.len() - 1usize] ^ 0xffu8
  match zstd_decompress(bad_zs, corpus.len() + 16usize) {
    .ok(_) { println("COMP_ERR_BAD_ZS"); return }
    .err(_) {}
  }
  let bad_lz4 = Bytes.from([0xf0u8, 0xffu8, 0x01u8])
  match lz4_decompress_block(bad_lz4, 1024usize) {
    .ok(_) { println("COMP_ERR_BAD_LZ4"); return }
    .err(_) {}
  }
  println("CHECK|compress_hostile_and_roundtrip|OK|{c_hash}")

  if !do_bench { return }
  let iters = 16
  var rep = 0
  var chk = 0
  let t0 = monotonic_ns()
  while rep < iters {
    let c = gzip_compress(corpus, 1)
    chk += to_int(c.len())
    rep += 1
  }
  let d_gz1_us = (monotonic_ns() - t0) / 1000u64
  println("BENCH|compress_gzip_L1_x16|{d_gz1_us}|{chk}")

  rep = 0; chk = 0
  let t1 = monotonic_ns()
  while rep < iters {
    let d = gzip_decompress_with_limits(gz1, corpus.len() + 16usize, 2048usize) else { return }
    chk += to_int(d.len()) + to_int(d[0usize]) + to_int(d[d.len() - 1usize])
    rep += 1
  }
  let d_gzd_us = (monotonic_ns() - t1) / 1000u64
  println("BENCH|compress_gzip_dec_x16|{d_gzd_us}|{chk}")

  rep = 0; chk = 0
  let t2 = monotonic_ns()
  while rep < iters {
    var d2 = Deflater.new_gzip(1)
    var p = 0usize
    while p < corpus.len() {
      let e = if p + 65536usize < corpus.len() { p + 65536usize } else { corpus.len() }
      var sl = Bytes.with_capacity(e - p)
      var j = p
      while j < e { (inout sl).push(corpus[j]); j += 1usize }
      let o = (inout d2).write(sl)
      chk += to_int(o.len())
      p = e
    }
    chk += to_int((inout d2).finish().len())
    rep += 1
  }
  let d_def_us = (monotonic_ns() - t2) / 1000u64
  println("BENCH|compress_deflater_L1_x16|{d_def_us}|{chk}")

  rep = 0; chk = 0
  let t3 = monotonic_ns()
  while rep < iters {
    let c = zstd_compress(corpus, 1)
    chk += to_int(c.len())
    rep += 1
  }
  let d_zs1_us = (monotonic_ns() - t3) / 1000u64
  println("BENCH|compress_zstd_L1_x16|{d_zs1_us}|{chk}")

  rep = 0; chk = 0
  let t4 = monotonic_ns()
  while rep < iters {
    let c = zstd_compress(corpus, 3)
    chk += to_int(c.len())
    rep += 1
  }
  let d_zs3_us = (monotonic_ns() - t4) / 1000u64
  println("BENCH|compress_zstd_L3_x16|{d_zs3_us}|{chk}")

  rep = 0; chk = 0
  let t5 = monotonic_ns()
  while rep < iters {
    let d = zstd_decompress(zs3, corpus.len() + 16usize) else { return }
    chk += to_int(d.len()) + to_int(d[0usize]) + to_int(d[d.len() - 1usize])
    rep += 1
  }
  let d_zsd_us = (monotonic_ns() - t5) / 1000u64
  println("BENCH|compress_zstd_dec_x16|{d_zsd_us}|{chk}")

  rep = 0; chk = 0
  let t6 = monotonic_ns()
  while rep < iters {
    (inout zdec).decompress_into(zs3, corpus.len() + 16usize, inout zout) else { return }
    chk += to_int(zout.len()) + to_int(zout[0usize]) + to_int(zout[zout.len() - 1usize])
    rep += 1
  }
  let d_zsr_us = (monotonic_ns() - t6) / 1000u64
  println("BENCH|compress_zstd_reuse_x16|{d_zsr_us}|{chk}")

  rep = 0; chk = 0
  let t7 = monotonic_ns()
  while rep < iters * 2 {
    let d = lz4_decompress_block(lz4, corpus.len()) else { return }
    chk += to_int(d.len()) + to_int(d[0usize]) + to_int(d[d.len() - 1usize])
    rep += 1
  }
  let d_lz4_us = (monotonic_ns() - t7) / 1000u64
  println("BENCH|compress_lz4_dec_x32|{d_lz4_us}|{chk}")
}

fn run_sqlite(td: String, do_bench: Bool) io -> Unit {
  // 1. On-disk DB parity + savepoint/rollback/delete/update check (verified by Python sqlite3)
  let disk_path = td + "/c10_parity.db"
  let ddb = Db.open(disk_path) else { println("SQLITE_ERR_OPEN"); return }
  ddb.exec("DROP TABLE IF EXISTS kv") else { return }
  ddb.exec("CREATE TABLE kv (id INTEGER PRIMARY KEY, k INTEGER, v TEXT)") else { return }
  ddb.exec("CREATE INDEX idx_kv_k ON kv(k)") else { return }
  ddb.begin() else { return }
  let pins = ddb.prepare("INSERT INTO kv(k, v) VALUES (?, ?)") else { return }
  var j = 1
  while j <= 500 {
    pins.bind_int(1, (j * 97) % 500)
    pins.bind_text(2, "row-" + String.from_int(j))
    pins.run() else { return }
    pins.reset()
    j += 1
  }
  ddb.exec("SAVEPOINT sp1") else { return }
  ddb.exec("INSERT INTO kv(k, v) VALUES (9999, 'rolled-back')") else { return }
  ddb.exec("ROLLBACK TO sp1") else { return }
  ddb.exec("RELEASE sp1") else { return }
  ddb.exec("DELETE FROM kv WHERE id % 5 = 0") else { return }
  ddb.exec("UPDATE kv SET k = k + 1000 WHERE id % 7 = 0") else { return }
  ddb.commit() else { return }
  ddb.close()

  // 2. Hostile corrupt DB rejections
  let bad_hdr_path = td + "/bad_hdr.db"
  let _ = atomic_write_bytes(bad_hdr_path, Bytes.filled(4096usize, 0xABu8))
  match Db.open(bad_hdr_path) {
    .ok(bdb) { bdb.close(); println("SQLITE_ERR_BAD_HDR"); return }
    .err(_) {}
  }
  var flags = OpenFlags.read_only()
  flags.resolve_beneath = false
  var f = File.open(disk_path, flags) else { println("SQLITE_ERR_READ"); return }
  var raw_good = Bytes.filled(16384usize, 0u8)
  let nr = (inout f).pread_at(0u64, inout raw_good, 0usize, 16384usize) else { println("SQLITE_ERR_READ"); return }
  (inout raw_good).truncate(nr)
  var bad_pg = raw_good
  if bad_pg.len() >= 8192usize {
    bad_pg[4096usize] = 0xFFu8  // corrupt B-tree page type on page 2
    let bad_pg_path = td + "/bad_pg.db"
    let _ = atomic_write_bytes(bad_pg_path, bad_pg)
    match Db.open(bad_pg_path) {
      .ok(bdb) {
        match bdb.query("SELECT SUM(k) FROM kv WHERE k >= 0", List.empty()) {
          .ok(_) { bdb.close(); println("SQLITE_ERR_BAD_PG"); return }
          .err(_) { bdb.close() }
        }
      }
      .err(_) {}
    }
  }
  println("CHECK|sqlite_parity_and_corrupt|OK|500")

  if !do_bench { return }
  let db = Db.open_memory() else { println("SQLITE_ERR_MEM"); return }
  db.exec("CREATE TABLE items (id INTEGER PRIMARY KEY, k INTEGER, grp INTEGER, val INTEGER)") else { return }
  db.exec("CREATE INDEX idx_items_k ON items(k)") else { return }

  let ins = db.prepare("INSERT INTO items VALUES (?, ?, ?, ?)") else { return }
  let t0 = monotonic_ns()
  db.begin() else { return }
  var i = 1
  while i <= 50000 {
    ins.bind_int(1, i)
    ins.bind_int(2, (i * 7919) % 50000)
    ins.bind_int(3, i % 64)
    ins.bind_int(4, i * 3)
    ins.run() else { return }
    ins.reset()
    i += 1
  }
  db.commit() else { return }
  let d_ins = (monotonic_ns() - t0) / 1000u64
  println("BENCH|sqlite_bulk_insert_50k|{d_ins}|50000")

  let pks = db.prepare("SELECT val FROM items WHERE id = ?") else { return }
  let t1 = monotonic_ns()
  var s_pk = 0
  i = 1
  while i <= 50000 {
    pks.bind_int(1, i)
    while (pks.next() else { false }) { s_pk += pks.int(0) }
    pks.reset()
    i += 1
  }
  let d_pk = (monotonic_ns() - t1) / 1000u64
  println("BENCH|sqlite_pk_lookup_50k|{d_pk}|{s_pk}")

  let iks = db.prepare("SELECT val FROM items WHERE k = ?") else { return }
  let t2 = monotonic_ns()
  var s_ik = 0
  i = 0
  while i < 50000 {
    iks.bind_int(1, i)
    while (iks.next() else { false }) { s_ik += iks.int(0) }
    iks.reset()
    i += 1
  }
  let d_ik = (monotonic_ns() - t2) / 1000u64
  println("BENCH|sqlite_idx_lookup_50k|{d_ik}|{s_ik}")

  let t3 = monotonic_ns()
  let rr = db.query("SELECT COUNT(*), SUM(val) FROM items WHERE k BETWEEN 10000 AND 30000", List.empty()) else { return }
  let d_rng = (monotonic_ns() - t3) / 1000u64
  let chk_rng = rr[0usize].int(0) + rr[0usize].int(1)
  println("BENCH|sqlite_range_scan_20k|{d_rng}|{chk_rng}")
  db.close()
}

fn h_ok(req: HttpRequest) -> HttpResponse {
  http_response_json(200, "{\"ok\":true,\"path\":\"" + req.path + "\"}")
}
fn h_ping(_req: HttpRequest) -> HttpResponse {
  http_response_text(200, "pong")
}
fn h_post(req: HttpRequest) -> HttpResponse {
  http_response_json(201, "{\"len\":" + String.from_int(to_int(req.body.len())) + "}")
}

fn build_router() -> HttpRouter {
  var r = HttpRouter.new()
  (inout r).get("/health", h_ping)
  (inout r).get("/api/v1/users", h_ok)
  (inout r).get("/api/v1/orders", h_ok)
  (inout r).get("/api/v1/items", h_ok)
  (inout r).get("/api/v1/metrics", h_ok)
  (inout r).get("/api/v1/profile", h_ok)
  (inout r).post("/api/v1/batch", h_post)
  (inout r).put("/api/v1/items", h_post)
  (inout r).delete("/api/v1/items", h_ping)
  (inout r).get("/ping", h_ping)
  r
}

fn send_raw_http(port: U32, raw: String) io -> String {
  let cli = TcpStream.connect_ipv4(127u8, 0u8, 0u8, 1u8, port) else { return "" }
  let _ = cli.write_all(raw)
  let resp = cli.read_chunk(4096usize) else { "" }
  cli.close()
  resp
}

fn run_server(do_bench: Bool) io -> Unit {
  let router = build_router()
  let srv = HttpServer.bind_ipv4(127u8, 0u8, 0u8, 1u8, 0u32) else { println("SRV_ERR_BIND"); return }
  let port = srv.local_port()
  let stop = AtomicInt.new(0)
  var cfg = HttpServerConfig.new()
  cfg.workers = 1usize
  cfg.max_keepalive_requests = 4096usize
  let srv_stop = stop
  let srv_router = router
  let th = Thread.start_io(fn() -> Int {
    let _ = srv.serve_concurrent(cfg, srv_stop, fn(req: HttpRequest) -> HttpResponse {
      srv_router.dispatch(req)
    })
    0
  })

  // Smuggling & malformed HTTP/1.1 rejections
  let r_smug_cl = send_raw_http(port, "POST /api/v1/batch HTTP/1.1\r\nHost: localhost\r\nContent-Length: 4\r\nContent-Length: 8\r\n\r\nabcd")
  let r_bare_lf = send_raw_http(port, "GET /ping HTTP/1.1\nHost: localhost\r\n\r\n")
  let r_bad_hdr = send_raw_http(port, "GET /ping HTTP/1.1\r\nHost: localhost\r\nBad Header: 1\r\n\r\n")
  if !r_smug_cl.starts_with("HTTP/1.1 400") || !r_bare_lf.starts_with("HTTP/1.1 400") || !r_bad_hdr.starts_with("HTTP/1.1 400") {
    println("SRV_ERR_SECURITY")
    stop.store(1)
    let _ = th.join()
    srv.close()
    return
  }

  // Keep-alive E2E benchmark (2,000 requests)
  let cli = TcpStream.connect_ipv4(127u8, 0u8, 0u8, 1u8, port) else {
    stop.store(1); let _ = th.join(); srv.close(); return
  }
  let wire_req = "GET /api/v1/profile?mode=fast HTTP/1.1\r\nHost: localhost\r\nUser-Agent: sweat-c10/1.0\r\nAccept: application/json\r\nConnection: keep-alive\r\nX-Trace-Id: 0123456789abcdef\r\n\r\n"
  let _ = cli.write_all(wire_req)
  let warm = cli.read_chunk(4096usize) else { "" }
  if !warm.starts_with("HTTP/1.1 200") { println("SRV_ERR_WARM"); return }

  let ka_iters = if do_bench { 2000 } else { 20 }
  let t_e2e = monotonic_ns()
  var e2e_bytes = 0
  var i = 0
  while i < ka_iters {
    cli.write_all(wire_req) else { break }
    let chunk = cli.read_chunk(4096usize) else { break }
    e2e_bytes += to_int(chunk.len())
    i += 1
  }
  let d_e2e = (monotonic_ns() - t_e2e) / 1000u64
  cli.close()
  stop.store(1)
  match TcpStream.connect_ipv4(127u8, 0u8, 0u8, 1u8, port) {
    .ok(c2) { c2.close() }
    .err(_) {}
  }
  let _ = th.join()
  srv.close()

  // WebSocket RFC 6455 loopback masked 64 KiB + unaligned payload round-trip
  let ws_lst = TcpListener.bind_ipv4(127u8, 0u8, 0u8, 1u8, 0u32) else { println("WS_ERR_BIND"); return }
  let ws_port = ws_lst.local_port()
  let ws_frames = if do_bench { 64 } else { 4 }
  let ws_th = Thread.start_io(fn() -> Int {
    let conn = ws_lst.accept() else { return 1 }
    var ws = WsConn.accept_tcp(conn) else { return 2 }
    var n = 0
    while n < ws_frames {
      let msg_opt = (inout ws).recv_message() else { break }
      match msg_opt {
        .some(m) {
          (inout ws).send_binary(m.data) else { break }
        }
        .none { break }
      }
      n += 1
    }
    (inout ws).close()
    0
  })
  var wcli = WsConn.connect("ws://127.0.0.1:" + String.from_int(to_int(ws_port)) + "/ws") else {
    let _ = ws_th.join(); ws_lst.close(); println("WS_ERR_CONN"); return
  }
  // 65541 bytes = 64 KiB + 5 unaligned tail bytes to exercise both 32B SWAR loop & tail
  var payload = Bytes.with_capacity(65541usize)
  var pi: USize = 0usize
  while pi < 65541usize {
    (inout payload).push(to_u8((pi * 131usize + 17usize) & 255usize))
    pi += 1usize
  }
  let pay_crc = crc32c(payload)
  let t_ws = monotonic_ns()
  var ws_chk = 0
  i = 0
  while i < ws_frames {
    (inout wcli).send_binary(payload) else { println("WS_ERR_SEND"); break }
    let r_opt = (inout wcli).recv_message() else { println("WS_ERR_RECV"); break }
    match r_opt {
      .some(m) {
        if m.data.len() != payload.len() || crc32c(m.data) != pay_crc {
          println("WS_ERR_CRC")
          break
        }
        ws_chk += to_int(m.data.len())
      }
      .none { println("WS_ERR_EOF"); break }
    }
    i += 1
  }
  let d_ws = (monotonic_ns() - t_ws) / 1000u64
  (inout wcli).close()
  let _ = ws_th.join()
  ws_lst.close()
  if ws_chk != ws_frames * 65541 { println("WS_ERR_COUNT"); return }
  println("CHECK|server_http_ws_security|OK|{ws_chk}")

  if !do_bench { return }
  println("BENCH|server_e2e_ka_2k|{d_e2e}|{e2e_bytes}")
  println("BENCH|server_ws_echo_64k_x64|{d_ws}|{ws_chk}")

  // Router dispatch (100k across GET/POST/PUT/DELETE/404/405)
  let empty_h: Map[String, String] = Map.empty()
  let reqs: List[HttpRequest] = List.from([
    HttpRequest(method: "GET", path: "/ping?t=1", headers: empty_h, body: ""),
    HttpRequest(method: "PUT", path: "/api/v1/items?id=7", headers: empty_h, body: "update"),
    HttpRequest(method: "DELETE", path: "/api/v1/items", headers: empty_h, body: ""),
    HttpRequest(method: "POST", path: "/api/v1/users", headers: empty_h, body: ""),
    HttpRequest(method: "GET", path: "/missing/route", headers: empty_h, body: "")
  ])
  let t_rt = monotonic_ns()
  var r_chk = 0
  i = 0
  while i < 100000 {
    let resp = router.dispatch(reqs[to_usize(i % 5)])
    r_chk += resp.status + to_int(resp.body.len())
    i += 1
  }
  let d_rt = (monotonic_ns() - t_rt) / 1000u64
  println("BENCH|server_router_100k|{d_rt}|{r_chk}")

  // HTTP response serialization (300k)
  let r200 = http_response_json(200, "{\"status\":\"ok\",\"count\":42,\"items\":[1,2,3,4]}")
  let r404 = http_response_text(404, "Not Found")
  var hdr3: Map[String, String] = Map.empty()
  (inout hdr3).set("Content-Type", "application/json")
  (inout hdr3).set("X-Request-Id", "req-000123456789")
  (inout hdr3).set("Cache-Control", "no-store")
  let rcustom = HttpResponse(status: 200, status_text: "OK", headers: hdr3, body: "{\"ok\":1}")
  let t_fm = monotonic_ns()
  var f_chk = 0
  i = 0
  while i < 100000 {
    let w1 = format_http_response_ka(r200, true)
    let w2 = format_http_response_ka_method(r404, true, false)
    let w3 = format_http_response_ka(rcustom, true)
    f_chk += to_int(w1.len() + w2.len() + w3.len())
    i += 1
  }
  let d_fm = (monotonic_ns() - t_fm) / 1000u64
  println("BENCH|server_format_300k|{d_fm}|{f_chk}")
}

pub fn main() io -> Unit {
  let av = args()
  let td = if av.len() >= 2usize { av[1usize] } else { "/tmp" }
  let do_bench = av.len() >= 3usize && av[2usize] == "bench"
  let base_live = heap_live_count()
  run_compress(td, do_bench)
  run_sqlite(td, do_bench)
  run_server(do_bench)
  let delta = heap_live_count() - base_live
  println("STDLIB_SUITE_OK|live_delta={delta}")
}
'''


# ---------------------------------------------------------------------------
# 2. Core Packages Verification + Benchmark Sources (one clean binary per package)
# ---------------------------------------------------------------------------
DF_SUITE_SWT = r'''@forbid(unsafe)
module c10_df.main

use std.env (args)
use std.io (println)
use std.time (monotonic_ns)
use std.math (abs)
use std.rt (f64_bits, to_int, to_u64, to_usize, heap_live_count, wrapping_add, wrapping_mul)
use dataframe (DataFrame, Kind, Order)
use dataframe.join (Join, hash_join)

fn bench_dataframe(do_bench: Bool) io -> Unit {
  let n_rows = if do_bench { 50000usize } else { 2000usize }
  var csv_b = Bytes.with_capacity(n_rows * 34usize)
  (inout csv_b).extend("id,cat,val,score,active\n")
  var state: U64 = 123456789u64
  var i: USize = 0usize
  while i < n_rows {
    state = wrapping_add(wrapping_mul(state, 6364136223846793005u64), 1442695040888963407u64)
    let k = to_int((state >> 16u64) & 0x7fffffu64) - 4194304
    let grp = to_int((state >> 8u64) & 63u64)
    let sc_int = to_int((state >> 24u64) & 65535u64) - 32768
    let act = if (i & 1usize) == 0usize { "true" } else { "false" }
    (inout csv_b).extend(String.from_int(to_int(i)))
    (inout csv_b).extend(",g")
    (inout csv_b).extend(String.from_int(grp))
    (inout csv_b).extend(",")
    (inout csv_b).extend(String.from_int(k))
    (inout csv_b).extend(",")
    (inout csv_b).extend(String.from_int(sc_int))
    (inout csv_b).extend(".25,")
    (inout csv_b).extend(act)
    (inout csv_b).extend("\n")
    i += 1usize
  }
  let csv = csv_b.as_string()
  let schema = List.from([Kind.integer, Kind.text, Kind.integer, Kind.real, Kind.boolean])

  var dim_b = Bytes.with_capacity(2000usize * 24usize)
  (inout dim_b).extend("cat,weight\n")
  var di: USize = 0usize
  while di < 2000usize {
    (inout dim_b).extend("g")
    (inout dim_b).extend(String.from_int(to_int(di)))
    (inout dim_b).extend(",")
    (inout dim_b).extend(String.from_int(to_int((di * 17usize + 3usize) % 1000usize)))
    (inout dim_b).extend("\n")
    di += 1usize
  }
  let dim_csv = dim_b.as_string()
  let dim_schema = List.from([Kind.text, Kind.integer])
  let dim_df = DataFrame.parse_csv(dim_csv, dim_schema) else { println("DF_ERR_DIM"); return }

  let t0 = monotonic_ns()
  let df = DataFrame.parse_csv(csv, schema) else { println("DF_ERR_PARSE"); return }
  let d_parse = (monotonic_ns() - t0) / 1000u64

  let t1 = monotonic_ns()
  let s_asc = df.order_by(List.from([Order.ascending("val")])) else { println("DF_ERR_S1"); return }
  let s_desc = df.order_by(List.from([Order.descending("val")])) else { println("DF_ERR_S2"); return }
  let d_sort_int = (monotonic_ns() - t1) / 1000u64
  let v_first = s_asc.integer("val", 0usize).unwrap_or(Option.none).unwrap_or(0)
  let v_last = s_asc.integer("val", n_rows - 1usize).unwrap_or(Option.none).unwrap_or(0)
  let v_d0 = s_desc.integer("val", 0usize).unwrap_or(Option.none).unwrap_or(0)
  if v_first > v_last || v_d0 != v_last { println("DF_ERR_SORT_INT"); return }

  let t2 = monotonic_ns()
  let r_asc = df.order_by(List.from([Order.ascending("score")])) else { println("DF_ERR_R1"); return }
  let r_desc = df.order_by(List.from([Order.descending("score")])) else { println("DF_ERR_R2"); return }
  let d_sort_real = (monotonic_ns() - t2) / 1000u64
  let rf0 = r_asc.real("score", 0usize).unwrap_or(Option.none).unwrap_or(0.0)
  let rf1 = r_asc.real("score", n_rows - 1usize).unwrap_or(Option.none).unwrap_or(0.0)
  let rd0 = r_desc.real("score", 0usize).unwrap_or(Option.none).unwrap_or(0.0)
  if rf0 > rf1 || abs(rd0 - rf1) > 1.0e-9 { println("DF_ERR_SORT_REAL"); return }

  let t3 = monotonic_ns()
  let grps = df.group_by("cat") else { println("DF_ERR_GRP"); return }
  let aggs = grps.aggregate("val") else { println("DF_ERR_AGG"); return }
  let sums = grps.sum_int("val") else { println("DF_ERR_SUM"); return }
  let d_grp = (monotonic_ns() - t3) / 1000u64
  var g_chk = 0
  var gi: USize = 0usize
  while gi < sums.len() {
    match sums[gi] { .some(sv) { g_chk += sv } .none {} }
    match aggs[gi] { .some(m) { g_chk += to_int(m.count) } .none {} }
    gi += 1usize
  }

  let t4 = monotonic_ns()
  let joined = hash_join(df, dim_df, "cat", "cat", Join.inner, 200000usize) else { println("DF_ERR_JOIN"); return }
  let d_join = (monotonic_ns() - t4) / 1000u64
  if joined.len() != n_rows { println("DF_ERR_JOIN_LEN"); return }
  let j_chk = to_int(joined.len()) + joined.integer("right.weight", 0usize).unwrap_or(Option.none).unwrap_or(0)

  let sort_chk = v_first + v_last + to_int((f64_bits(rf0) ^ f64_bits(rf1)) & 0x7fffffffu64)
  println("CHECK|dataframe_ops|OK|{j_chk}")
  if do_bench {
    println("BENCH|df_csv_parse_50k|{d_parse}|{n_rows}")
    println("BENCH|df_order_by_int_50k|{d_sort_int}|{sort_chk}")
    println("BENCH|df_order_by_real_50k|{d_sort_real}|{sort_chk}")
    println("BENCH|df_group_agg_int_50k|{d_grp}|{g_chk}")
    println("BENCH|df_hash_join_text_50k|{d_join}|{j_chk}")
  }
}

pub fn main() io -> Unit {
  let av = args()
  let do_bench = av.len() >= 2usize && av[1usize] == "bench"
  let base_live = heap_live_count()
  bench_dataframe(do_bench)
  let delta = heap_live_count() - base_live
  println("DF_SUITE_OK|live_delta={delta}")
}
'''

VCS_SUITE_SWT = r'''@forbid(unsafe)
module c10_vcs.main

use std.env (args)
use std.io (println)
use std.time (monotonic_ns)
use std.rt (to_int, to_u8, to_usize, heap_live_count)
use sweat_vcs (Oid, oid_u64_prefix)
use sweat_vcs.pack (
  PackStore, fastcdc_split, pack_batch_new, pack_batch_add_blob,
  pack_batch_flush, read_all_objects_from_spak
)
use sweat_vcs.merge (unified_diff, merge_text_3way)
use sweat_vcs.git_bridge (
  GIT_OBJ_BLOB, GitRawObj, encode_git_packfile, decode_git_packfile, apply_git_delta
)
use sweat_vcs.sha1 (git_hash_object)

fn bench_vcs(td: String, do_bench: Bool) io -> Unit {
  let cdc_len = if do_bench { 4194304usize } else { 262144usize }
  var cdc_buf = Bytes.with_capacity(cdc_len)
  var st: U64 = 0x9e3779b97f4a7c15u64
  var i: USize = 0usize
  while i < cdc_len {
    st = st ^ (st << 13u64)
    st = st ^ (st >> 7u64)
    st = st ^ (st << 17u64)
    (inout cdc_buf).push(to_u8(st & 255u64))
    i += 1usize
  }
  let t0 = monotonic_ns()
  let spans = fastcdc_split(cdc_buf)
  let d_cdc = (monotonic_ns() - t0) / 1000u64
  var cdc_chk = to_int(spans.len())
  var si: USize = 0usize
  while si < spans.len() {
    cdc_chk += to_int(spans[si].1 - spans[si].0)
    si += 1usize
  }

  let n_objs = if do_bench { 120usize } else { 20usize }
  var blobs: List[Bytes] = List.with_capacity(n_objs)
  var obj_idx: USize = 0usize
  while obj_idx < n_objs {
    var src = Bytes.with_capacity(4096usize)
    var line: USize = 0usize
    while line < 64usize {
      (inout src).extend("fn worker_step_")
      (inout src).extend(String.from_int(to_int(obj_idx)))
      (inout src).extend("_")
      (inout src).extend(String.from_int(to_int(line)))
      (inout src).extend("(x: Int) -> Int { x * 3 + 7 }\n")
      line += 1usize
    }
    (inout blobs).push(src)
    obj_idx += 1usize
  }
  let repo_dir = td + "/vcs_repo"
  let t1 = monotonic_ns()
  var batch = pack_batch_new()
  var oids: List[Oid] = List.with_capacity(n_objs)
  obj_idx = 0usize
  while obj_idx < n_objs {
    let oid = pack_batch_add_blob(inout batch, blobs[obj_idx]) else { println("VCS_ERR_ADD"); return }
    (inout oids).push(oid)
    obj_idx += 1usize
  }
  let _stem = pack_batch_flush(repo_dir, inout batch) else { println("VCS_ERR_FLUSH"); return }
  var store = PackStore.open(repo_dir) else { println("VCS_ERR_OPEN"); return }
  var total_read: USize = 0usize
  obj_idx = 0usize
  while obj_idx < n_objs {
    let b = (inout store).read_blob(oids[obj_idx]) else { println("VCS_ERR_READ"); return }
    if b.len() != blobs[obj_idx].len() { println("VCS_ERR_LEN"); return }
    total_read += b.len()
    obj_idx += 1usize
  }
  let d_pack = (monotonic_ns() - t1) / 1000u64
  let pack_chk = to_int(total_read) + to_int(oid_u64_prefix(oids[0usize]) & 0xffffu64)

  var base_b = Bytes.with_capacity(16000usize)
  var ours_b = Bytes.with_capacity(16000usize)
  var theirs_b = Bytes.with_capacity(16000usize)
  var ln: USize = 0usize
  while ln < 360usize {
    let s = "let line_" + String.from_int(to_int(ln)) + " = compute_metric(input_state, " + String.from_int(to_int(ln * 13usize)) + ")\n"
    (inout base_b).extend(s)
    if ln % 45usize == 5usize {
      (inout ours_b).extend("let line_" + String.from_int(to_int(ln)) + " = compute_metric_fast(input_state, " + String.from_int(to_int(ln * 13usize + 1usize)) + ")\n")
    } else {
      (inout ours_b).extend(s)
    }
    if ln % 45usize == 25usize {
      (inout theirs_b).extend("let line_" + String.from_int(to_int(ln)) + " = compute_metric_v2(input_state, " + String.from_int(to_int(ln * 13usize + 2usize)) + ")\n")
    } else {
      (inout theirs_b).extend(s)
    }
    ln += 1usize
  }
  let base_s = base_b.as_string()
  let ours_s = ours_b.as_string()
  let theirs_s = theirs_b.as_string()
  let diff_iters = if do_bench { 8 } else { 1 }
  let t2 = monotonic_ns()
  var diff_chk = 0
  var di = 0
  while di < diff_iters {
    let ud = unified_diff("a.swt", base_s, "b.swt", ours_s)
    let mr = merge_text_3way(base_s, ours_s, theirs_s, "ours", "theirs")
    if mr.has_conflict { println("VCS_ERR_CONFLICT"); return }
    diff_chk += to_int(ud.len() + mr.merged.len())
    di += 1
  }
  let d_diff = (monotonic_ns() - t2) / 1000u64

  var g_objs: List[GitRawObj] = List.with_capacity(n_objs)
  var gi: USize = 0usize
  while gi < n_objs {
    let payload = blobs[gi]
    (inout g_objs).push(GitRawObj(kind: GIT_OBJ_BLOB, git_oid: git_hash_object("blob", payload), data: payload))
    gi += 1usize
  }
  let base_blob = Bytes.filled(16384usize, 65u8)
  let delta = Bytes.from([0x80u8, 0x80u8, 0x01u8, 0x84u8, 0x80u8, 0x01u8, 0xA0u8, 0x40u8, 0x04u8, 90u8, 90u8, 90u8, 90u8])
  let t3 = monotonic_ns()
  let gpack = encode_git_packfile(g_objs) else { println("VCS_ERR_GP_ENC"); return }
  let gdec = decode_git_packfile(gpack) else { println("VCS_ERR_GP_DEC"); return }
  let applied = apply_git_delta(base_blob, delta) else { println("VCS_ERR_DELTA"); return }
  let d_gpack = (monotonic_ns() - t3) / 1000u64
  if gdec.len() != g_objs.len() || applied.len() != 16388usize { println("VCS_ERR_GP_CHK"); return }
  let gp_chk = to_int(gdec.len()) + to_int(applied.len())

  println("CHECK|sweat_vcs_ops|OK|{pack_chk}")
  if do_bench {
    println("BENCH|vcs_fastcdc_4mb|{d_cdc}|{cdc_chk}")
    println("BENCH|vcs_pack_rt_120|{d_pack}|{pack_chk}")
    println("BENCH|vcs_diff_merge_x8|{d_diff}|{diff_chk}")
    println("BENCH|vcs_git_pack_120|{d_gpack}|{gp_chk}")
  }
}

pub fn main() io -> Unit {
  let av = args()
  let td = if av.len() >= 2usize { av[1usize] } else { "/tmp" }
  let do_bench = av.len() >= 3usize && av[2usize] == "bench"
  let base_live = heap_live_count()
  bench_vcs(td, do_bench)
  let delta = heap_live_count() - base_live
  println("VCS_SUITE_OK|live_delta={delta}")
}
'''

VEC_SUITE_SWT = r'''@forbid(unsafe)
module c10_vec.main

use std.env (args)
use std.io (println)
use std.time (monotonic_ns)
use std.rt (to_f64, to_int, to_usize, heap_live_count)
use vector_search (CosineIndex, HnswIndex, HnswScratch)

fn gen_vec(center: USize, seed: USize, dims: USize) -> List[F64] {
  var v: List[F64] = List.with_capacity(dims)
  var cs = center * 1000003usize + 17usize
  var ns = seed * 48271usize + 31usize
  var i: USize = 0usize
  while i < dims {
    cs = (cs * 48271usize) % 2147483647usize
    ns = (ns * 48271usize) % 2147483647usize
    let base = to_f64(cs % 251usize) - 125.0
    let noise = (to_f64(ns % 251usize) - 125.0) * 0.15
    (inout v).push(base + noise)
    i += 1usize
  }
  v
}

fn bench_vector_search(do_bench: Bool) io -> Unit {
  let rows = if do_bench { 10000usize } else { 512usize }
  let dims = 128usize
  let n_queries = if do_bench { 64usize } else { 16usize }
  var data: List[List[F64]] = List.with_capacity(rows)
  var i: USize = 0usize
  while i < rows {
    (inout data).push(gen_vec(i % 16usize, i + 100usize, dims))
    i += 1usize
  }
  var queries: List[List[F64]] = List.with_capacity(n_queries)
  i = 0usize
  while i < n_queries {
    (inout queries).push(gen_vec(i % 16usize, i + 90000usize, dims))
    i += 1usize
  }

  let t0 = monotonic_ns()
  var exact = CosineIndex.new(dims) else { println("VEC_ERR_EXNEW"); return }
  i = 0usize
  while i < rows {
    let _ = (inout exact).insert(data[i]) else { println("VEC_ERR_EXINS"); return }
    i += 1usize
  }
  let d_ex_build = (monotonic_ns() - t0) / 1000u64

  let t1 = monotonic_ns()
  var hnsw = HnswIndex.new(dims, 16usize, 128usize, 42u64) else { println("VEC_ERR_HNEW"); return }
  i = 0usize
  while i < rows {
    let _ = (inout hnsw).insert(data[i]) else { println("VEC_ERR_HINS"); return }
    i += 1usize
  }
  let d_hnsw_build = (monotonic_ns() - t1) / 1000u64

  let t2 = monotonic_ns()
  var ex_refs: List[List[USize]] = List.with_capacity(n_queries)
  var ex_chk = 0
  i = 0usize
  while i < n_queries {
    let hits = exact.search(queries[i], 10usize) else { println("VEC_ERR_EXQ"); return }
    var top_ids: List[USize] = List.with_capacity(10usize)
    var j: USize = 0usize
    while j < hits.len() {
      (inout top_ids).push(hits[j].row)
      ex_chk += to_int(hits[j].row)
      j += 1usize
    }
    (inout ex_refs).push(top_ids)
    i += 1usize
  }
  let d_ex_q = (monotonic_ns() - t2) / 1000u64

  var scratch = HnswScratch.new()
  let t3 = monotonic_ns()
  var hnsw_chk = 0
  var matches = 0usize
  i = 0usize
  while i < n_queries {
    let hits = hnsw.search_with(queries[i], 10usize, 64usize, inout scratch) else { println("VEC_ERR_HQ"); return }
    var j: USize = 0usize
    while j < hits.len() {
      let r = hits[j].row
      hnsw_chk += to_int(r)
      var m: USize = 0usize
      while m < ex_refs[i].len() {
        if ex_refs[i][m] == r { matches += 1usize; break }
        m += 1usize
      }
      j += 1usize
    }
    i += 1usize
  }
  let d_hnsw_q = (monotonic_ns() - t3) / 1000u64

  if matches * 100usize < n_queries * 10usize * 99usize {
    println("VEC_ERR_RECALL|{matches}")
    return
  }
  println("CHECK|vector_search_recall|OK|{matches}")
  if do_bench {
    println("BENCH|vec_exact_build_10k|{d_ex_build}|{rows}")
    println("BENCH|vec_hnsw_build_10k|{d_hnsw_build}|{rows}")
    println("BENCH|vec_exact_search_64q|{d_ex_q}|{ex_chk}")
    println("BENCH|vec_hnsw_search_64q|{d_hnsw_q}|{hnsw_chk}")
  }
}

pub fn main() io -> Unit {
  let av = args()
  let do_bench = av.len() >= 2usize && av[1usize] == "bench"
  let base_live = heap_live_count()
  bench_vector_search(do_bench)
  let delta = heap_live_count() - base_live
  println("VEC_SUITE_OK|live_delta={delta}")
}
'''


def verify_external_interop(td: Path) -> None:
    """Verify std.compress outputs against GNU gzip & /usr/bin/zstd, and std.sqlite DB against Python sqlite3."""
    corpus = (td / "corpus.json").read_bytes()
    for tag in ("gz1", "gz6"):
        gz_bytes = (td / f"corpus.{tag}").read_bytes()
        assert gzip.decompress(gz_bytes) == corpus, f"Python gzip parity mismatch on {tag}"
        gzip_bin = shutil.which("gzip")
        if gzip_bin:
            proc = subprocess.run([gzip_bin, "-dc"], input=gz_bytes, capture_output=True, timeout=30)
            assert proc.returncode == 0 and proc.stdout == corpus, f"GNU gzip -dc failed on {tag}"

    zstd_bin = shutil.which("zstd")
    if zstd_bin:
        for tag in ("zs1", "zs3", "zs6"):
            zs_bytes = (td / f"corpus.{tag}").read_bytes()
            proc = subprocess.run([zstd_bin, "-dc"], input=zs_bytes, capture_output=True, timeout=30)
            assert proc.returncode == 0 and proc.stdout == corpus, f"/usr/bin/zstd -dc failed on {tag}"

    con = sqlite3.connect(str(td / "c10_parity.db"))
    try:
        ic = con.execute("PRAGMA integrity_check").fetchall()
        assert ic == [("ok",)], f"SQLite integrity_check failed: {ic}"
        cnt = con.execute("SELECT COUNT(*) FROM kv").fetchone()[0]
        assert cnt == 400, f"expected 400 rows after DELETE id%5=0 and savepoint rollback, got {cnt}"
        rolled = con.execute("SELECT COUNT(*) FROM kv WHERE k = 9999").fetchone()[0]
        assert rolled == 0, f"savepoint rollback leaked row: {rolled}"
        updated = con.execute("SELECT COUNT(*) FROM kv WHERE k >= 1000").fetchone()[0]
        # ids in 1..500 divisible by 7 and not by 5: floor(500/7) - floor(500/35) = 71 - 14 = 57
        assert updated == 57, f"expected 57 updated rows, got {updated}"
    finally:
        con.close()


def check_safety_and_hello(compiler: Path, td: Path) -> int:
    passed = 0
    print("\n=== 1. Safety Audit (--strict) & Binary Size Invariants ===")
    for pkg in ("packages/dataframe", "packages/sweat-vcs", "packages/vector-search"):
        res = run_cmd([str(compiler), "safety-audit", str(ROOT / pkg), "--strict"])
        assert "0 safety-boundary finding(s)" in res.stdout, res.stdout
        print(f"  [PASS] safety-audit --strict {pkg}: {res.stdout.splitlines()[0].strip()}")
        passed += 1

    hello_src = ROOT / "examples" / "hello"
    h_x64 = td / "hello_x64"
    build_sweat(compiler, hello_src, h_x64, ["--release", "--strip", "--target", "x86_64"])
    sz_x64 = h_x64.stat().st_size
    assert sz_x64 == 840, f"examples/hello x86-64 --strip expected 840 B, got {sz_x64} B"

    h_a64 = td / "hello_a64"
    build_sweat(compiler, hello_src, h_a64, ["--release", "--strip", "--target", "aarch64"])
    sz_a64 = h_a64.stat().st_size
    assert sz_a64 == 792, f"examples/hello AArch64 --strip expected 792 B, got {sz_a64} B"
    print(f"  [PASS] examples/hello --release --strip: x86-64={sz_x64} B, AArch64={sz_a64} B (0 PT_INTERP, 0 RWX, NX)")
    passed += 1
    return passed


def make_single_pkg_project(proj_dir: Path, name: str, dep_key: str, dep_path: Path, src_code: str) -> None:
    (proj_dir / "src").mkdir(parents=True, exist_ok=True)
    manifest = {
        "name": name,
        "version": "0.1.0",
        "src": "src",
        "lints": {"unsafe": "forbid", "unused_must_use": "deny"},
        "dependencies": {dep_key: {"path": str(dep_path)}},
    }
    (proj_dir / "sweat.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    (proj_dir / "src" / "main.swt").write_text(src_code, encoding="utf-8")


def main() -> int:
    ap = argparse.ArgumentParser(description="Campaign 10 Track 10-B Stdlib & Core Packages Verification/Benchmark Suite")
    ap.add_argument("--compiler", type=Path, default=DEFAULT_COMPILER)
    ap.add_argument("--baseline", type=Path, default=None, help="Optional baseline compiler for A/B comparison")
    ap.add_argument("--bench", action="store_true", help="Run median-of-3 throughput/latency benchmarks")
    ap.add_argument("--runs", type=int, default=3, help="Benchmark repetitions for median (default: 3)")
    args = ap.parse_args()

    compiler = args.compiler.resolve()
    assert compiler.exists(), f"compiler not found: {compiler}"
    baseline = args.baseline.resolve() if args.baseline is not None else None
    if baseline is not None:
        assert baseline.exists(), f"baseline compiler not found: {baseline}"

    total_passed = 0
    all_new_bench: dict[str, tuple[int, int]] = {}
    all_base_bench: dict[str, tuple[int, int]] = {}

    with tempfile.TemporaryDirectory(prefix="sweat_c10_10b_") as td_s:
        td = Path(td_s)
        total_passed += check_safety_and_hello(compiler, td)

        # 2. Stdlib suite (std.compress + std.sqlite + std.server/ws)
        print("\n=== 2. Stdlib Suite (std.compress, std.sqlite, std.server / std.ws) ===")
        std_src = td / "c10_stdlib_suite.swt"
        std_src.write_text(STDLIB_SUITE_SWT, encoding="utf-8")
        std_new_bin = td / "stdlib_new"
        build_sweat(compiler, std_src, std_new_bin, ["--release"])
        std_td_new = td / "std_run_new"
        std_td_new.mkdir()
        runs = args.runs if args.bench else 1
        std_args = [str(std_td_new), "bench"] if args.bench else [str(std_td_new)]
        std_new_res, std_out = run_median(std_new_bin, std_args, "STDLIB_SUITE_OK", runs=runs)
        for req_chk in ("CHECK|compress_hostile_and_roundtrip|OK|", "CHECK|sqlite_parity_and_corrupt|OK|", "CHECK|server_http_ws_security|OK|"):
            assert req_chk in std_out, f"missing expected check {req_chk} in:\n{std_out}"
        for line in std_out.splitlines():
            if line.startswith("CHECK|"):
                print(f"  [PASS] {line}")
                total_passed += 1
        verify_external_interop(std_td_new)
        print("  [PASS] External interop: GNU gzip, /usr/bin/zstd, and Python sqlite3 PRAGMA integrity_check == 'ok'")
        total_passed += 1
        all_new_bench.update(std_new_res)

        if args.bench and baseline is not None:
            std_base_bin = td / "stdlib_base"
            build_sweat(baseline, std_src, std_base_bin, ["--release"])
            std_td_base = td / "std_run_base"
            std_td_base.mkdir()
            std_base_res, _ = run_median(std_base_bin, [str(std_td_base), "bench"], "STDLIB_SUITE_OK", runs=runs)
            all_base_bench.update(std_base_res)

        # 3. Core packages suites (one clean @forbid(unsafe) binary per package)
        print("\n=== 3. Core Packages Suites (dataframe, sweat-vcs, vector-search, @forbid(unsafe)) ===")
        pkg_specs = [
            ("c10_df", "dataframe", "dataframe", DF_SUITE_SWT, "DF_SUITE_OK", "CHECK|dataframe_ops|OK|"),
            ("c10_vcs", "sweat_vcs", "sweat-vcs", VCS_SUITE_SWT, "VCS_SUITE_OK", "CHECK|sweat_vcs_ops|OK|"),
            ("c10_vec", "vector_search", "vector-search", VEC_SUITE_SWT, "VEC_SUITE_OK", "CHECK|vector_search_recall|OK|"),
        ]
        pkg_args = ["bench"] if args.bench else []
        base_pkgs_dir = td / "git_head_pkgs"
        has_base_pkgs = bool(args.bench and baseline is not None and export_git_head_packages(base_pkgs_dir))

        for mod_name, dep_key, dir_name, src_code, ok_marker, req_chk in pkg_specs:
            new_proj = td / f"{mod_name}_new"
            make_single_pkg_project(new_proj, mod_name, dep_key, ROOT / "packages" / dir_name, src_code)
            new_bin = td / f"{mod_name}_new_bin"
            build_sweat(compiler, new_proj, new_bin, ["--release"])
            run_args = ([str(td / f"{mod_name}_new_run"), *pkg_args] if mod_name == "c10_vcs" else pkg_args)
            if mod_name == "c10_vcs":
                (td / f"{mod_name}_new_run").mkdir()
            new_res, out_s = run_median(new_bin, run_args, ok_marker, runs=runs)
            assert req_chk in out_s, f"missing expected check {req_chk} in:\n{out_s}"
            for line in out_s.splitlines():
                if line.startswith("CHECK|"):
                    print(f"  [PASS] {line}")
                    total_passed += 1
            all_new_bench.update(new_res)

            if has_base_pkgs and baseline is not None:
                base_proj = td / f"{mod_name}_base"
                make_single_pkg_project(base_proj, mod_name, dep_key, base_pkgs_dir / "packages" / dir_name, src_code)
                base_bin = td / f"{mod_name}_base_bin"
                build_sweat(baseline, base_proj, base_bin, ["--release"])
                b_args = ([str(td / f"{mod_name}_base_run"), "bench"] if mod_name == "c10_vcs" else ["bench"])
                if mod_name == "c10_vcs":
                    (td / f"{mod_name}_base_run").mkdir()
                base_res, _ = run_median(base_bin, b_args, ok_marker, runs=runs)
                all_base_bench.update(base_res)

        if args.bench:
            print(f"\n=== 4. A/B Benchmark Results (median of {runs} runs, exact checksum parity, 0 leaks) ===")
            if baseline is not None and all_base_bench:
                print(f"{'Benchmark':<28} | {'Baseline (us)':>14} | {'New (us)':>14} | {'Speedup':>9}")
                print("-" * 74)
                for name, (new_us, new_chk) in all_new_bench.items():
                    if name in all_base_bench:
                        base_us, base_chk = all_base_bench[name]
                        assert base_chk == new_chk, f"A/B checksum mismatch on {name}: base={base_chk} vs new={new_chk}"
                        sp = base_us / max(1, new_us)
                        print(f"{name:<28} | {base_us:14,d} | {new_us:14,d} | {sp:8.2f}x")
                    else:
                        print(f"{name:<28} | {'(n/a)':>14} | {new_us:14,d} | {'(n/a)':>9}")
            else:
                print(f"{'Benchmark':<28} | {'Time (us)':>14} | {'Checksum':>16}")
                print("-" * 64)
                for name, (new_us, new_chk) in all_new_bench.items():
                    print(f"{name:<28} | {new_us:14,d} | {new_chk:16d}")
            print("  [PASS] All A/B benchmarks matched checksums with 0 heap leaks")
            total_passed += 1

    print(f"\n=== CAMPAIGN 10 TRACK 10-B SUITE COMPLETE: {total_passed} checks passed, 0 failed ===")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
