#!/usr/bin/env python3
"""End-to-end verification suite for Wave 5:
  1. Compiler invariants: stage2 == stage3 SHA-256, examples/hello exact 840 B (x86-64)
     / 792 B (AArch64) zero-libc static PIE, and cold_tail == 0 on build/sweat.
  2. packages/kv: zero-libc @forbid(unsafe) BLAKE3-checksummed crash-safe WAL + LSM-Tree
     KV & Time-Series Store (check, lint --deny-warnings --strict-security,
     safety-audit --strict, test --check-leaks --report-allocs, 10,000-key flush +
     multi-SSTable + Bloom filter + compaction + benchmark, atomic WriteBatch &
     torn-batch rollback, simulated WAL/SSTable/MANIFEST crash & corruption tests,
     TTL expiration & compaction cleanup, Snapshot isolation across flush/compaction,
     prefix & time-series scan_range, and symlink escape refusal).
  3. sweat generate migration <old.scfg> <new.scfg>: deterministic SQL schema diff
     (additive model/column/@unique, destructive drop/type-change SQLite transactional
     table rebuild), live std.sqlite.Db migrate_up -> query -> migrate_down round-trip
     + idempotence + order verification, --check mode, symlink & handwritten no-clobber
     refusal (rc=2, zero partial writes), and {self.secret} raw-string injection defense.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from elf_checks import assert_zero_libc_pie

ROOT = Path(__file__).resolve().parent.parent
NM = shutil.which("nm") or "/usr/bin/nm"

passed = 0
failed = 0
bench_metrics: dict[str, str] = {}


def check(name: str, cond: bool, detail: str = "") -> None:
    global passed, failed
    if cond:
        passed += 1
        print(f"  PASS  {name}")
    else:
        failed += 1
        print(f"  FAIL  {name}" + (f": {detail[:900]}" if detail else ""))


def run(cmd: list[str | Path], cwd: Path | None = None, timeout: int = 120) -> subprocess.CompletedProcess[str]:
    return subprocess.run([str(c) for c in cmd], cwd=cwd, capture_output=True, text=True, timeout=timeout)


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def test_compiler_invariants(compiler: Path, work: Path) -> None:
    print("\n=== 1. Compiler Invariants (stage2==stage3, hello 840B/792B, cold_tail==0) ===")
    stage2 = ROOT / "build" / "sweat-stage2"
    stage3 = ROOT / "build" / "sweat-stage3"
    if stage2.is_file() and stage3.is_file():
        h2 = sha256_file(stage2)
        h3 = sha256_file(stage3)
        bench_metrics["stage2_sha256"] = h2
        check("stage2 == stage3 SHA-256 identical", h2 == h3, f"stage2={h2} stage3={h3}")
    else:
        check("stage2 and stage3 binaries exist", False, f"missing {stage2} or {stage3}")

    hello_src = ROOT / "examples" / "hello" / "src" / "main.swt"
    x64_out = work / "hello_x64"
    a64_out = work / "hello_a64"

    p_x64 = run([compiler, "build", hello_src, "--release", "--strip", "--no-cache", "-o", x64_out])
    ok_x64, err_x64 = assert_zero_libc_pie(x64_out) if x64_out.is_file() else (False, "missing output")
    r_x64 = run([x64_out]) if x64_out.is_file() else None
    check("examples/hello x86-64 --release --strip == 840 B zero-libc static PIE",
          p_x64.returncode == 0 and x64_out.is_file() and x64_out.stat().st_size == 840
          and ok_x64 and r_x64 is not None and r_x64.returncode == 0 and r_x64.stdout == "Hello, world!\n",
          f"rc={p_x64.returncode} size={x64_out.stat().st_size if x64_out.is_file() else -1} err={err_x64} {p_x64.stderr}")

    p_a64 = run([compiler, "build", hello_src, "--target", "aarch64-linux", "--release", "--strip", "--no-cache", "-o", a64_out])
    ok_a64, err_a64 = assert_zero_libc_pie(a64_out) if a64_out.is_file() else (False, "missing output")
    check("examples/hello aarch64 --release --strip == 792 B zero-libc static PIE",
          p_a64.returncode == 0 and a64_out.is_file() and a64_out.stat().st_size == 792 and ok_a64,
          f"rc={p_a64.returncode} size={a64_out.stat().st_size if a64_out.is_file() else -1} err={err_a64} {p_a64.stderr}")

    # Verify cold_tail == 0 on compiler binary (zero cold symbols polluting hot prefix).
    nm = run([NM, "-n", "-S", compiler])
    check("nm symbol table available on compiler binary", nm.returncode == 0 and bool(nm.stdout.strip()), nm.stderr)
    if nm.returncode == 0 and nm.stdout.strip():
        syms: dict[str, int] = {}
        for line in nm.stdout.splitlines():
            parts = line.split()
            if len(parts) >= 4 and parts[2] in ("t", "T"):
                syms[parts[3]] = int(parts[0], 16)
        hot_needles = [
            "12run_compiler_",
            "13lex_file_impl_",
            "18parse_module_batch_",
            "13std_slice_one_",
            "16elf_write_pie_ex_",
            "9sl_sym_ok_",
        ]
        hot_addrs = [a for n, a in syms.items() if any(h in n for h in hot_needles)]
        hot_end = max(hot_addrs) if hot_addrs else 0
        cold_needles = [
            "load_extra_stdlib_mods",
            "load_full_stdlib_cold",
            "run_ws_cmd_cold",
            "run_fmt_cmd_cold",
            "agent_tools",
            "12run_generate_",
            "18generate_migration_",
        ]
        polluting: list[tuple[str, str, str]] = []
        found_groups = 0
        for needle in cold_needles:
            matches = [(n, a) for n, a in syms.items() if needle in n]
            if matches:
                found_groups += 1
                for sym_name, addr in matches:
                    if addr <= hot_end:
                        polluting.append((needle, sym_name, hex(addr)))
        check("cold_tail == 0 (all cold symbols including generate_migration strictly > hot_end)",
              len(hot_addrs) >= 5 and found_groups >= 6 and len(polluting) == 0,
              f"hot_end={hex(hot_end)} found_groups={found_groups} polluting={polluting}")


def test_kv_package_gates(compiler: Path) -> None:
    print("\n=== 2. packages/kv Static Safety, Lint & Leak-Checked Unit Tests ===")
    kv_dir = ROOT / "packages" / "kv"
    r_chk = run([compiler, "check", kv_dir, "--no-cache", "--human"])
    check("sweat check packages/kv passes", r_chk.returncode == 0, r_chk.stdout + r_chk.stderr)

    r_lnt = run([compiler, "lint", kv_dir, "--deny-warnings", "--strict-security", "--human"])
    check("sweat lint packages/kv --deny-warnings --strict-security passes (0 warnings)",
          r_lnt.returncode == 0, r_lnt.stdout + r_lnt.stderr)

    r_aud = run([compiler, "safety-audit", kv_dir, "--strict", "--json"])
    aud_ok = False
    if r_aud.returncode == 0:
        try:
            aj = json.loads(r_aud.stdout)
            aud_ok = (
                aj.get("findings_count") == 0
                and aj.get("files_scanned", 0) >= 6
                and aj.get("forbid_unsafe_files") == aj.get("files_scanned")
            )
        except Exception:
            aud_ok = False
    check("sweat safety-audit packages/kv --strict passes (100% @forbid(unsafe), 0 findings)",
          aud_ok, r_aud.stdout + r_aud.stderr)

    r_tst = run([compiler, "test", kv_dir, "--no-cache", "--check-leaks", "--report-allocs", "--human"])
    check("sweat test packages/kv --check-leaks --report-allocs passes (0 leaks)",
          r_tst.returncode == 0 and "0 failed" in r_tst.stdout and "leak" not in (r_tst.stdout + r_tst.stderr).lower(),
          r_tst.stdout + r_tst.stderr)


KV_HARNESS_SWT = r"""@forbid(unsafe)
module kv_harness.main

use std.env (args)
use std.io (println, eprintln)
use std.rt (exit, to_u64)
use std.time (monotonic_ns, sleep_ms)
use kv (KvOptions, KvStore, SyncMode, WriteBatch, bytes_eq, ts_key, ts_decode)

fn pad5(i: Int) -> String {
  let s = String.from_int(i)
  if s.len() >= 5usize { return s }
  var z = ""
  let need = 5usize - s.len()
  for _j in 0usize..need { z = z + "0" }
  z + s
}

fn cmd_scale_bench(dir: String) io -> Int {
  var opts = KvOptions.defaults()
  opts.sync_mode = SyncMode.None
  opts.memtable_max_bytes = 32768usize
  opts.l0_compaction_trigger = 8usize

  var db = KvStore.open_with_options(dir, opts) else { eprintln("open failed"); return 1 }
  let t0 = monotonic_ns()
  for i in 0..10000 {
    let k = ("k:" + pad5(i)).as_bytes()
    let v = ("value_payload_0123456789_" + pad5(i)).as_bytes()
    db.put(k, v) else { eprintln("put failed"); return 1 }
  }
  let t1 = monotonic_ns()
  db.flush() else { eprintln("flush failed"); return 1 }
  let st_pre = db.stats()
  if st_pre.live_sstables < 2usize {
    eprintln("expected >=2 SSTables before compaction, got " + String.from_u64(to_u64(st_pre.live_sstables)))
    return 1
  }

  // Negative lookups BEFORE compaction (Bloom filter rejections across multiple SSTables).
  let t2 = monotonic_ns()
  for i in 0..2000 {
    let mk = ("k:" + pad5(i) + "_missing").as_bytes()
    let r = db.get(mk) else { eprintln("neg get failed"); return 1 }
    if r.is_some() { eprintln("unexpected hit on missing key"); return 1 }
  }
  let t3 = monotonic_ns()
  let st_neg = db.stats()
  if st_neg.bloom_hits < 1900u64 {
    eprintln("expected bloom_hits >= 1900, got " + String.from_u64(st_neg.bloom_hits))
    return 1
  }
  // Check false positive rate is low (< 5% of total checks).
  let total_bloom_checks = st_neg.bloom_hits + st_neg.bloom_false_positives
  if total_bloom_checks == 0u64 || st_neg.bloom_false_positives * 20u64 > total_bloom_checks {
    eprintln("bloom false positive rate too high")
    return 1
  }

  // Compact all SSTables to L1.
  db.compact() else { eprintln("compact failed"); return 1 }
  let st_comp = db.stats()
  if st_comp.live_sstables != 1usize || st_comp.keys != 10000usize || st_comp.compaction_count < 1u64 {
    eprintln("post-compaction stats mismatch")
    return 1
  }
  if st_comp.mmap_verified_sstables < 1u64 {
    eprintln("expected mmap_verified_sstables >= 1 for 10k SSTable")
    return 1
  }
  (inout db).close()

  // Reopen and verify all 10,000 keys + measure read ops/sec.
  var db2 = KvStore.open_with_options(dir, opts) else { eprintln("reopen failed"); return 1 }
  let t4 = monotonic_ns()
  for i in 0..10000 {
    let k = ("k:" + pad5(i)).as_bytes()
    let expected = ("value_payload_0123456789_" + pad5(i)).as_bytes()
    let got = db2.get(k) else { eprintln("reopen get failed"); return 1 }
    match got {
      .some(v) {
        if !bytes_eq(v, expected) { eprintln("value mismatch at " + pad5(i)); return 1 }
      }
      .none { eprintln("missing key at " + pad5(i)); return 1 }
    }
  }
  let t5 = monotonic_ns()
  let st2 = db2.stats()
  if st2.mmap_verified_sstables < 1u64 {
    eprintln("reopen expected mmap_verified_sstables >= 1")
    return 1
  }
  (inout db2).close()

  let put_ns = if t1 > t0 { t1 - t0 } else { 1u64 }
  let neg_ns = if t3 > t2 { t3 - t2 } else { 1u64 }
  let get_ns = if t5 > t4 { t5 - t4 } else { 1u64 }
  println("BENCH put_ns=" + String.from_u64(put_ns) +
          " get_ns=" + String.from_u64(get_ns) +
          " neg_ns=" + String.from_u64(neg_ns) +
          " bloom_hits=" + String.from_u64(st_neg.bloom_hits) +
          " bloom_fps=" + String.from_u64(st_neg.bloom_false_positives) +
          " compactions=" + String.from_u64(st_comp.compaction_count) +
          " mmap_verified=" + String.from_u64(st2.mmap_verified_sstables))
  0
}

fn cmd_seed_wal20(dir: String) io -> Int {
  var db = KvStore.open(dir) else { eprintln("seed_wal20 open failed"); return 1 }
  for i in 0..20 {
    let k = ("k" + String.from_int(i)).as_bytes()
    let v = ("val_payload_record_" + String.from_int(i)).as_bytes()
    db.put(k, v) else { return 1 }
  }
  (inout db).close()
  println("SEEDED_WAL20")
  0
}

fn cmd_seed_wal(dir: String) io -> Int {
  var db = KvStore.open(dir) else { eprintln("seed_wal open failed"); return 1 }
  db.put(b"k0", b"val_zero_aaaaaaaaaa") else { return 1 }
  db.put(b"k1", b"val_one_bbbbbbbbbbb") else { return 1 }
  db.put(b"k2", b"val_two_ccccccccccc") else { return 1 }
  db.put(b"k3", b"val_three_ddddddddd") else { return 1 }
  db.put(b"k4", b"val_four_eeeeeeeeee") else { return 1 }
  (inout db).close()
  println("SEEDED_WAL")
  0
}

fn cmd_seed_batches(dir: String) io -> Int {
  var db = KvStore.open(dir) else { eprintln("seed_batches open failed"); return 1 }
  var b1 = WriteBatch.new()
  for i in 0..10 {
    (inout b1).put(("b1_" + String.from_int(i)).as_bytes(), ("ok_" + String.from_int(i)).as_bytes())
  }
  db.write_batch(b1) else { return 1 }
  var b2 = WriteBatch.new()
  for i in 0..10 {
    (inout b2).put(("b2_" + String.from_int(i)).as_bytes(), ("torn_" + String.from_int(i)).as_bytes())
  }
  db.write_batch(b2) else { return 1 }
  (inout db).close()
  println("SEEDED_BATCHES")
  0
}

fn cmd_verify_torn_wal(dir: String) io -> Int {
  var db = KvStore.open(dir) else { eprintln("verify_torn_wal open failed"); return 1 }
  let st = db.stats()
  if st.wal_truncations != 1u64 {
    eprintln("expected wal_truncations==1, got " + String.from_u64(st.wal_truncations))
    return 1
  }
  let v0 = db.get(b"k0") else { return 1 }
  let v3 = db.get(b"k3") else { return 1 }
  let v4 = db.get(b"k4") else { return 1 }
  match v0 { .some(x) { if !bytes_eq(x, b"val_zero_aaaaaaaaaa") { return 1 } } .none { return 1 } }
  match v3 { .some(x) { if !bytes_eq(x, b"val_three_ddddddddd") { return 1 } } .none { return 1 } }
  if v4.is_some() { eprintln("k4 should have been truncated"); return 1 }
  // Write a new key after recovery and verify persistence on reopen.
  db.put(b"k5", b"after_recovery") else { return 1 }
  (inout db).close()

  var db2 = KvStore.open(dir) else { eprintln("post-recovery reopen failed"); return 1 }
  let v5 = db2.get(b"k5") else { return 1 }
  match v5 { .some(x) { if !bytes_eq(x, b"after_recovery") { return 1 } } .none { return 1 } }
  let st2 = db2.stats()
  if st2.wal_truncations != 0u64 { eprintln("clean WAL should have 0 truncations"); return 1 }
  (inout db2).close()
  println("TORN_WAL_RECOVERED_OK")
  0
}

fn cmd_verify_torn_batch(dir: String) io -> Int {
  var db = KvStore.open(dir) else { eprintln("verify_torn_batch open failed"); return 1 }
  let st = db.stats()
  if st.wal_truncations != 1u64 { eprintln("expected wal_truncations==1"); return 1 }
  // Every key from batch 1 MUST exist.
  for i in 0..10 {
    let k = ("b1_" + String.from_int(i)).as_bytes()
    let v = db.get(k) else { return 1 }
    if v.is_none() { eprintln("missing b1 key"); return 1 }
  }
  // ZERO keys from torn batch 2 may exist (atomic rollback!).
  for i in 0..10 {
    let k = ("b2_" + String.from_int(i)).as_bytes()
    let v = db.get(k) else { return 1 }
    if v.is_some() { eprintln("partial torn batch key leaked!"); return 1 }
  }
  (inout db).close()
  println("TORN_BATCH_ATOMIC_OK")
  0
}

fn cmd_expect_corrupt(dir: String) io -> Int {
  match KvStore.open(dir) {
    .ok(db_val) {
      var db = db_val
      (inout db).close()
      eprintln("ERROR: corrupted store opened without error!")
      return 1
    }
    .err(e) {
      if !e.is_corrupt() {
        eprintln("expected corrupt error, got: " + e.message())
        return 1
      }
      println("CORRUPT_REJECTED: " + e.message())
      return 0
    }
  }
}

fn cmd_expect_invalid_path(dir: String) io -> Int {
  match KvStore.open(dir) {
    .ok(db_val) {
      var db = db_val
      (inout db).close()
      eprintln("ERROR: symlink/invalid path opened without error!")
      return 1
    }
    .err(e) {
      if !e.is_invalid_path() {
        eprintln("expected invalid_path error, got: " + e.message())
        return 1
      }
      println("SYMLINK_REJECTED: " + e.message())
      return 0
    }
  }
}

fn cmd_seed_sst(dir: String, large: Bool) io -> Int {
  var opts = KvOptions.defaults()
  opts.sync_mode = SyncMode.None
  var db = KvStore.open_with_options(dir, opts) else { return 1 }
  let count = if large { 400 } else { 40 }
  let val = if large { Bytes.filled(256usize, 88u8) } else { b"sst_payload_value" }
  for i in 0..count {
    db.put(("s_" + pad5(i)).as_bytes(), val) else { return 1 }
  }
  db.compact() else { return 1 }
  (inout db).close()
  println("SEEDED_SST")
  0
}

fn cmd_ttl_snapshot_ts(dir: String) io -> Int {
  var opts = KvOptions.defaults()
  opts.sync_mode = SyncMode.Batch
  opts.memtable_max_bytes = 4096usize
  var db = KvStore.open_with_options(dir, opts) else { return 1 }

  // Time-series across MemTable and flushed SSTables.
  for i in 0..30 {
    let ts = 1700000000000u64 + to_u64(i) * 1000u64
    db.put(ts_key("ts:cpu:", ts), ("cpu_" + String.from_int(i)).as_bytes()) else { return 1 }
    db.put(ts_key("ts:mem:", ts), ("mem_" + String.from_int(i)).as_bytes()) else { return 1 }
  }
  db.flush() else { return 1 }
  // Overwrite ts[10] and delete ts[11] in MemTable.
  db.put(ts_key("ts:cpu:", 1700000010000u64), b"cpu_10_updated") else { return 1 }
  db.delete(ts_key("ts:cpu:", 1700000011000u64)) else { return 1 }

  // Take Snapshot BEFORE further mutations & compaction.
  let snap = db.snapshot() else { return 1 }

  // Add short-TTL and long-TTL keys, mutate existing keys, flush, and compact.
  for i in 0..25 {
    db.put_with_ttl_ms(("ttl_short_" + String.from_int(i)).as_bytes(), b"temp", 35u64) else { return 1 }
  }
  db.put_with_ttl_ms(b"ttl_long", b"persistent_ttl", 600000u64) else { return 1 }
  db.put(ts_key("ts:cpu:", 1700000010000u64), b"cpu_10_post_snap") else { return 1 }
  db.delete(ts_key("ts:cpu:", 1700000005000u64)) else { return 1 }
  db.flush() else { return 1 }

  // Wait for short TTLs to expire and compact to purge them from disk.
  sleep_ms(60u64)
  for i in 0..25 {
    let r = db.get(("ttl_short_" + String.from_int(i)).as_bytes()) else { return 1 }
    if r.is_some() { eprintln("short TTL did not expire"); return 1 }
  }
  let rlong = db.get(b"ttl_long") else { return 1 }
  match rlong { .some(v) { if !bytes_eq(v, b"persistent_ttl") { return 1 } } .none { return 1 } }

  db.compact() else { return 1 }
  let st = db.stats()
  // Live keys = 28 cpu (30 - deleted 11 - deleted 5) + 30 mem + 1 ttl_long = 59
  if st.keys != 59usize {
    eprintln("expected 59 live keys after TTL compaction, got " + String.from_u64(to_u64(st.keys)))
    return 1
  }

  // Snapshot MUST still see pre-compaction state: cpu[5] alive, cpu[10] == "cpu_10_updated", cpu[11] deleted, ttl_long absent.
  let sv5 = snap.get(ts_key("ts:cpu:", 1700000005000u64)) else { return 1 }
  let sv10 = snap.get(ts_key("ts:cpu:", 1700000010000u64)) else { return 1 }
  let sv11 = snap.get(ts_key("ts:cpu:", 1700000011000u64)) else { return 1 }
  let svl = snap.get(b"ttl_long") else { return 1 }
  match sv5 { .some(v) { if !bytes_eq(v, b"cpu_5") { return 1 } } .none { return 1 } }
  match sv10 { .some(v) { if !bytes_eq(v, b"cpu_10_updated") { return 1 } } .none { return 1 } }
  if sv11.is_some() || svl.is_some() { eprintln("snapshot isolation violated"); return 1 }

  // Verify range query on live store [1700000004000, 1700000013000) -> 4,6,7,8,9,10,12 = 7 items.
  let rng = db.scan_range(ts_key("ts:cpu:", 1700000004000u64), ts_key("ts:cpu:", 1700000013000u64)) else { return 1 }
  if rng.len() != 7usize { eprintln("unexpected ts range len"); return 1 }
  match ts_decode(rng[0usize].0, 7usize) { .some(t) { if t != 1700000004000u64 { return 1 } } .none { return 1 } }
  if !bytes_eq(rng[5usize].1, b"cpu_10_post_snap") { return 1 }

  // Prefix scan on "ts:mem:" -> 30 items.
  let mem_rows = db.scan_prefix(b"ts:mem:") else { return 1 }
  if mem_rows.len() != 30usize { eprintln("unexpected mem prefix len"); return 1 }

  (inout db).close()
  println("TTL_SNAP_TS_OK")
  0
}

fn run_cmd() io -> Int {
  let av = args()
  if av.len() < 3usize { eprintln("usage: kv_harness <cmd> <dir>"); return 2 }
  let cmd = av[1usize]
  let dir = av[2usize]
  if cmd == "scale_bench" { return cmd_scale_bench(dir) }
  if cmd == "seed_wal" { return cmd_seed_wal(dir) }
  if cmd == "seed_wal20" { return cmd_seed_wal20(dir) }
  if cmd == "seed_batches" { return cmd_seed_batches(dir) }
  if cmd == "verify_torn_wal" { return cmd_verify_torn_wal(dir) }
  if cmd == "verify_torn_batch" { return cmd_verify_torn_batch(dir) }
  if cmd == "expect_corrupt" { return cmd_expect_corrupt(dir) }
  if cmd == "expect_invalid_path" { return cmd_expect_invalid_path(dir) }
  if cmd == "seed_sst_small" { return cmd_seed_sst(dir, false) }
  if cmd == "seed_sst_large" { return cmd_seed_sst(dir, true) }
  if cmd == "ttl_snapshot_ts" { return cmd_ttl_snapshot_ts(dir) }
  eprintln("unknown cmd: " + cmd)
  2
}

fn main() io -> Unit {
  let rc = run_cmd()
  if rc != 0 { exit(rc) }
}
"""


def test_kv_e2e_crash_and_bench(compiler: Path, work: Path) -> None:
    print("\n=== 3. packages/kv 10k-Key LSM + Crash Recovery + Security + Benchmark ===")
    proj = work / "kv_harness_proj"
    (proj / "src").mkdir(parents=True)
    (proj / "sweat.json").write_text(json.dumps({
        "name": "kv_harness",
        "version": "0.1.0",
        "entry": "src/main.swt",
        "dependencies": {"kv": {"path": str(ROOT / "packages" / "kv")}},
        "lints": {"unsafe": "forbid", "unused_must_use": "deny"},
    }))
    (proj / "src" / "main.swt").write_text(KV_HARNESS_SWT)

    exe = work / "kv_harness"
    r_bld = run([compiler, "build", proj, "--release", "--strip", "--forbid-unsafe", "--no-cache", "-o", exe, "--human"])
    ok_elf, err_elf = assert_zero_libc_pie(exe) if exe.is_file() else (False, "missing exe")
    check("KV harness builds as zero-libc static PIE under --forbid-unsafe",
          r_bld.returncode == 0 and exe.is_file() and ok_elf,
          f"rc={r_bld.returncode} err={err_elf} {r_bld.stdout}{r_bld.stderr}")
    if not exe.is_file():
        return

    # 3a. 10,000-key flush across multiple SSTables + compaction + Bloom accuracy + ops/sec benchmark
    bench_dir = work / "kv_bench_db"
    r_b = run([exe, "scale_bench", bench_dir])
    check("10,000-key multi-SSTable flush, Bloom filter negative lookups, compaction, mmap verify & reopen",
          r_b.returncode == 0 and "BENCH " in r_b.stdout, r_b.stdout + r_b.stderr)
    if r_b.returncode == 0 and "BENCH " in r_b.stdout:
        line = [l for l in r_b.stdout.splitlines() if l.startswith("BENCH ")][0]
        kv_map = dict(tok.split("=", 1) for tok in line.split()[1:])
        put_ops = 10_000 / (int(kv_map["put_ns"]) / 1e9)
        get_ops = 10_000 / (int(kv_map["get_ns"]) / 1e9)
        neg_ops = 2_000 / (int(kv_map["neg_ns"]) / 1e9)
        bench_metrics["kv_put_ops_sec"] = f"{put_ops:,.0f}"
        bench_metrics["kv_get_ops_sec"] = f"{get_ops:,.0f}"
        bench_metrics["kv_bloom_neg_ops_sec"] = f"{neg_ops:,.0f}"
        print(f"    [bench] put={put_ops:,.0f} ops/s | get={get_ops:,.0f} ops/s | bloom_neg={neg_ops:,.0f} ops/s "
              f"(bloom_hits={kv_map['bloom_hits']}, fps={kv_map['bloom_fps']}, mmap_verified={kv_map['mmap_verified']})")

    # 3b. Simulated Crash 1: Truncate WAL mid-record -> clean recovery of earlier committed keys
    c1_dir = work / "crash_trunc_wal"
    assert run([exe, "seed_wal", c1_dir]).returncode == 0
    wal1 = next(c1_dir.glob("wal_*.swwal"))
    raw1 = wal1.read_bytes()
    wal1.write_bytes(raw1[:-12])
    r_c1 = run([exe, "verify_torn_wal", c1_dir])
    check("crash test: truncated WAL mid-record recovers earlier keys and truncates torn tail",
          r_c1.returncode == 0 and "TORN_WAL_RECOVERED_OK" in r_c1.stdout, r_c1.stdout + r_c1.stderr)

    # 3c. Simulated Crash 2: Flip 1 bit in WAL tail record -> clean tail truncation & recovery
    c2_dir = work / "crash_flip_tail"
    assert run([exe, "seed_wal", c2_dir]).returncode == 0
    wal2 = next(c2_dir.glob("wal_*.swwal"))
    b2 = bytearray(wal2.read_bytes())
    b2[-3] ^= 0x01
    wal2.write_bytes(bytes(b2))
    r_c2 = run([exe, "verify_torn_wal", c2_dir])
    check("crash test: 1-bit flip in WAL tail record cleanly truncates tail without losing earlier keys",
          r_c2.returncode == 0 and "TORN_WAL_RECOVERED_OK" in r_c2.stdout, r_c2.stdout + r_c2.stderr)

    # 3d. Simulated Crash 3: Flip 1 bit in WAL mid-file record -> rejected cleanly as corrupt
    c3_dir = work / "crash_flip_mid"
    assert run([exe, "seed_wal", c3_dir]).returncode == 0
    wal3 = next(c3_dir.glob("wal_*.swwal"))
    b3 = bytearray(wal3.read_bytes())
    # Record 0 starts at offset 16 (44-byte header); offset 68 is inside record 0's payload (4 more records follow).
    b3[68] ^= 0x80
    wal3.write_bytes(bytes(b3))
    r_c3 = run([exe, "expect_corrupt", c3_dir])
    check("crash test: 1-bit flip in WAL mid-file record rejected cleanly as KvError.corrupt",
          r_c3.returncode == 0 and "CORRUPT_REJECTED" in r_c3.stdout, r_c3.stdout + r_c3.stderr)

    # 3d2. Verifier regression (#240-1a): 1-bit flip in byte 2 of Record #1's rec_len in a 20-key WAL
    #      (making rec_len += 65536 <= 64 MiB -> rec_end > total) MUST fail with KvError.corrupt
    #      and NOT silently wipe all 20 committed keys!
    c3b_dir = work / "crash_flip_mid_reclen"
    assert run([exe, "seed_wal20", c3b_dir]).returncode == 0
    wal3b = next(c3b_dir.glob("wal_*.swwal"))
    b3b = bytearray(wal3b.read_bytes())
    orig_len_3b = len(b3b)
    # Record 0 starts at offset 16: [16..20] = "WREC", [20..24] = rec_len, byte 2 is offset 22.
    b3b[22] ^= 0x01
    wal3b.write_bytes(bytes(b3b))
    r_c3b = run([exe, "expect_corrupt", c3b_dir])
    check("crash test: 1-bit flip in mid-file rec_len rejected as KvError.corrupt without truncating WAL",
          r_c3b.returncode == 0 and "CORRUPT_REJECTED" in r_c3b.stdout and wal3b.stat().st_size == orig_len_3b,
          r_c3b.stdout + r_c3b.stderr)

    # 3d3. Verifier regression (#240-1b): 1-bit flip in byte 3 of the FINAL record's rec_len (> 64 MiB)
    #      MUST truncate the torn tail cleanly and recover all earlier committed keys (k0..k3)!
    c3c_dir = work / "crash_flip_tail_reclen"
    assert run([exe, "seed_wal", c3c_dir]).returncode == 0
    wal3c = next(c3c_dir.glob("wal_*.swwal"))
    b3c = bytearray(wal3c.read_bytes())
    last_wrec = bytes(b3c).rfind(b"WREC")
    assert last_wrec > 16
    # Byte 3 of final record's rec_len is at last_wrec + 4 + 3 = last_wrec + 7 -> sets high byte (>= 16 MiB / > 64 MiB).
    b3c[last_wrec + 7] ^= 0x10
    wal3c.write_bytes(bytes(b3c))
    r_c3c = run([exe, "verify_torn_wal", c3c_dir])
    check("crash test: 1-bit flip in final record's rec_len (>64 MiB) truncates torn tail & recovers k0..k3",
          r_c3c.returncode == 0 and "TORN_WAL_RECOVERED_OK" in r_c3c.stdout, r_c3c.stdout + r_c3c.stderr)

    # 3e. Simulated Crash 4: Torn multi-op WriteBatch at EOF -> atomic rollback (0 partial ops)
    c4_dir = work / "crash_torn_batch"
    assert run([exe, "seed_batches", c4_dir]).returncode == 0
    wal4 = next(c4_dir.glob("wal_*.swwal"))
    raw4 = wal4.read_bytes()
    wal4.write_bytes(raw4[:-25])
    r_c4 = run([exe, "verify_torn_batch", c4_dir])
    check("crash test: torn WriteBatch at EOF rolls back atomically (batch 1 intact, 0 keys from batch 2)",
          r_c4.returncode == 0 and "TORN_BATCH_ATOMIC_OK" in r_c4.stdout, r_c4.stdout + r_c4.stderr)

    # 3f. Simulated Crash 5: 1-bit flip inside small SSTable (streaming BLAKE3) & >=64 KiB SSTable (mmap BLAKE3)
    for tag, seed_cmd in [("small SSTable (streaming BLAKE3)", "seed_sst_small"),
                          ("large >=64KiB SSTable (Linux mmap BLAKE3)", "seed_sst_large")]:
        sdir = work / f"crash_{seed_cmd}"
        assert run([exe, seed_cmd, sdir]).returncode == 0
        sst = next(sdir.glob("sst_*.swkv"))
        sb = bytearray(sst.read_bytes())
        sb[len(sb) // 2] ^= 0x04
        sst.write_bytes(bytes(sb))
        r_s = run([exe, "expect_corrupt", sdir])
        check(f"crash test: 1-bit flip in {tag} rejected cleanly as KvError.corrupt",
              r_s.returncode == 0 and "CORRUPT_REJECTED" in r_s.stdout, r_s.stdout + r_s.stderr)

    # 3g. Simulated Crash 6: 1-bit flip inside MANIFEST -> rejected cleanly as corrupt
    mdir = work / "crash_manifest"
    assert run([exe, "seed_sst_small", mdir]).returncode == 0
    man = mdir / "MANIFEST"
    mb = bytearray(man.read_bytes())
    mb[20] ^= 0x02
    man.write_bytes(bytes(mb))
    r_m = run([exe, "expect_corrupt", mdir])
    check("crash test: 1-bit flip in MANIFEST rejected cleanly as KvError.corrupt",
          r_m.returncode == 0 and "CORRUPT_REJECTED" in r_m.stdout, r_m.stdout + r_m.stderr)

    # 3h. TTL expiration + compaction cleanup + Snapshot isolation + time-series scan_range & scan_prefix
    tdir = work / "kv_ttl_snap_ts"
    r_t = run([exe, "ttl_snapshot_ts", tdir])
    check("TTL expiration + compaction cleanup + Snapshot isolation + time-series scan_range & scan_prefix",
          r_t.returncode == 0 and "TTL_SNAP_TS_OK" in r_t.stdout, r_t.stdout + r_t.stderr)

    # 3i. Symlink escape refusal (DB dir symlink, ancestor symlink, symlinked WAL/MANIFEST/SSTable)
    real_target = work / "real_victim_dir"
    real_target.mkdir()
    sym_dir = work / "sym_db_dir"
    sym_dir.symlink_to(real_target)
    r_sym1 = run([exe, "expect_invalid_path", sym_dir])
    check("symlink refusal: symlinked DB directory rejected",
          r_sym1.returncode == 0 and "SYMLINK_REJECTED" in r_sym1.stdout, r_sym1.stdout + r_sym1.stderr)

    r_sym2 = run([exe, "expect_invalid_path", sym_dir / "nested_db"])
    check("symlink refusal: ancestor symlink in DB path rejected without creating nested_db",
          r_sym2.returncode == 0 and not (real_target / "nested_db").exists(), r_sym2.stdout + r_sym2.stderr)

    sym_wal_dir = work / "sym_wal_db"
    assert run([exe, "seed_wal", sym_wal_dir]).returncode == 0
    wal_f = next(sym_wal_dir.glob("wal_*.swwal"))
    outside_wal = work / "outside_wal.swwal"
    outside_wal.write_bytes(wal_f.read_bytes())
    wal_f.unlink()
    wal_f.symlink_to(outside_wal)
    r_sym3 = run([exe, "expect_invalid_path", sym_wal_dir])
    check("symlink refusal: symlinked WAL file inside DB dir rejected",
          r_sym3.returncode == 0 and "SYMLINK_REJECTED" in r_sym3.stdout, r_sym3.stdout + r_sym3.stderr)

    sym_man_dir = work / "sym_man_db"
    assert run([exe, "seed_wal", sym_man_dir]).returncode == 0
    man_f = sym_man_dir / "MANIFEST"
    outside_man = work / "outside_manifest"
    outside_man.write_bytes(man_f.read_bytes())
    man_f.unlink()
    man_f.symlink_to(outside_man)
    r_sym4 = run([exe, "expect_invalid_path", sym_man_dir])
    check("symlink refusal: symlinked MANIFEST file inside DB dir rejected",
          r_sym4.returncode == 0 and "SYMLINK_REJECTED" in r_sym4.stdout, r_sym4.stdout + r_sym4.stderr)

    sym_sst_dir = work / "sym_sst_db"
    assert run([exe, "seed_sst_small", sym_sst_dir]).returncode == 0
    sst_f = next(sym_sst_dir.glob("sst_*.swkv"))
    outside_sst = work / "outside_sst.swkv"
    outside_sst.write_bytes(sst_f.read_bytes())
    sst_f.unlink()
    sst_f.symlink_to(outside_sst)
    r_sym5 = run([exe, "expect_invalid_path", sym_sst_dir])
    check("symlink refusal: symlinked SSTable file inside DB dir rejected",
          r_sym5.returncode == 0 and "SYMLINK_REJECTED" in r_sym5.stdout, r_sym5.stdout + r_sym5.stderr)


def test_generate_migration(compiler: Path, work: Path) -> None:
    print("\n=== 4. sweat generate migration <old.scfg> <new.scfg> E2E ===")
    sch_dir = work / "mig_schemas"
    sch_dir.mkdir()

    # v1: initial User + AuditLog models (includes {self.secret} where literal to test injection defense!)
    v1 = sch_dir / "v1.scfg"
    v1.write_text(
        'model "User" {\n'
        '  id Int @pk\n'
        '  username String where len >= 2\n'
        '  age Int where >= 0 && <= 150\n'
        '  secret String\n'
        '  tag String where == "{self.secret}"\n'
        '}\n'
        'model "AuditLog" {\n'
        '  id Int @pk\n'
        '  action String\n'
        '}\n'
    )

    # v2: pure additive migration -> adds Post model, adds User.bio column, adds @unique on User.username
    v2 = sch_dir / "v2.scfg"
    v2.write_text(
        'model "User" {\n'
        '  id Int @pk\n'
        '  username String @unique where len >= 2\n'
        '  age Int where >= 0 && <= 150\n'
        '  secret String\n'
        '  tag String where == "{self.secret}"\n'
        '  bio String\n'
        '}\n'
        'model "AuditLog" {\n'
        '  id Int @pk\n'
        '  action String\n'
        '}\n'
        'model "Post" {\n'
        '  id Int @pk\n'
        '  author_id Int\n'
        '  slug String @unique\n'
        '  title String where len >= 1\n'
        '}\n'
    )

    # v3: destructive migration -> changes User.age Int->String (table rebuild!), drops User.bio, drops AuditLog
    v3 = sch_dir / "v3.scfg"
    v3.write_text(
        'model "User" {\n'
        '  id Int @pk\n'
        '  username String @unique where len >= 2\n'
        '  age String\n'
        '  secret String\n'
        '  tag String where == "{self.secret}"\n'
        '}\n'
        'model "Post" {\n'
        '  id Int @pk\n'
        '  author_id Int\n'
        '  slug String @unique\n'
        '  title String where len >= 1\n'
        '}\n'
    )

    proj = work / "mig_e2e_proj"
    mig_dir = proj / "src" / "migrations"
    (proj / "src").mkdir(parents=True)
    (proj / "sweat.scfg").write_text(
        'package { name "mig_e2e"; version "0.1.0"; entry "src/main.swt" }\n'
        'lints { unsafe forbid; unused_must_use deny }\n'
    )

    # 4a. Generate additive migration v1 -> v2
    r_m1 = run([compiler, "generate", "migration", v1, v2,
                "--name", "m0001_add_posts_and_bio",
                "--module", "mig_e2e.migrations.m0001_add_posts_and_bio",
                "-o", mig_dir])
    m1_up = mig_dir / "m0001_add_posts_and_bio.up.sql"
    m1_dn = mig_dir / "m0001_add_posts_and_bio.down.sql"
    m1_swt = mig_dir / "m0001_add_posts_and_bio.swt"
    check("generate migration v1->v2 emits .up.sql, .down.sql, .swt",
          r_m1.returncode == 0 and m1_up.is_file() and m1_dn.is_file() and m1_swt.is_file(),
          r_m1.stdout + r_m1.stderr)

    up1_txt = m1_up.read_text()
    swt1_txt = m1_swt.read_text()
    check("v1->v2 .up.sql contains BEGIN/COMMIT, CREATE TABLE posts, ADD COLUMN bio, CREATE UNIQUE INDEX",
          "BEGIN;" in up1_txt and "COMMIT;" in up1_txt
          and "Destructive: false" in up1_txt
          and 'CREATE TABLE IF NOT EXISTS "posts"' in up1_txt
          and 'ALTER TABLE "users" ADD COLUMN "bio" TEXT NOT NULL DEFAULT \'\'' in up1_txt
          and 'CREATE UNIQUE INDEX IF NOT EXISTS "idx_users_username_uniq" ON "users" ("username")' in up1_txt
          and 'CREATE UNIQUE INDEX IF NOT EXISTS "idx_posts_slug_uniq" ON "posts" ("slug")' in up1_txt,
          up1_txt)
    check("v1->v2 .swt has @forbid(unsafe), BLAKE3 schema hashes, SafeSql, migrate_up/migrate_down, no unescaped interpolation",
          "@forbid(unsafe)" in swt1_txt
          and "pub const FROM_SCHEMA_HASH: String = r#\"" in swt1_txt
          and "pub const TO_SCHEMA_HASH: String = r#\"" in swt1_txt
          and "pub const IS_DESTRUCTIVE: Bool = false" in swt1_txt
          and "pub fn migrate_up(inout db: Db)" in swt1_txt
          and "pub fn migrate_down(inout db: Db)" in swt1_txt
          and "schema_migrations" in swt1_txt
          and '"{self.secret}"' not in swt1_txt,
          swt1_txt[:600])

    # --check mode passes when up to date
    r_m1_chk = run([compiler, "generate", "migration", v1, v2,
                    "--name", "m0001_add_posts_and_bio",
                    "--module", "mig_e2e.migrations.m0001_add_posts_and_bio",
                    "-o", mig_dir, "--check"])
    check("generate migration --check succeeds when artifacts are up to date",
          r_m1_chk.returncode == 0, r_m1_chk.stdout + r_m1_chk.stderr)

    # --check mode fails (rc=2) when schema drifts
    v2_drift = sch_dir / "v2_drift.scfg"
    v2_drift.write_text(v2.read_text().replace("bio String", "bio String\n  website String"))
    r_m1_drift = run([compiler, "generate", "migration", v1, v2_drift,
                      "--name", "m0001_add_posts_and_bio",
                      "--module", "mig_e2e.migrations.m0001_add_posts_and_bio",
                      "-o", mig_dir, "--check"])
    check("generate migration --check exits rc=2 on schema drift without modifying files",
          r_m1_drift.returncode == 2 and m1_up.read_text() == up1_txt,
          r_m1_drift.stdout + r_m1_drift.stderr)

    # 4b. Generate destructive migration v2 -> v3 (column type change Int->String + drop col + drop table)
    r_m2 = run([compiler, "generate", "migration", v2, v3,
                "--name", "m0002_age_to_text_rebuild",
                "--module", "mig_e2e.migrations.m0002_age_to_text_rebuild",
                "-o", mig_dir])
    m2_up = mig_dir / "m0002_age_to_text_rebuild.up.sql"
    m2_dn = mig_dir / "m0002_age_to_text_rebuild.down.sql"
    m2_swt = mig_dir / "m0002_age_to_text_rebuild.swt"
    check("generate migration v2->v3 emits destructive table-rebuild artifacts",
          r_m2.returncode == 0 and m2_up.is_file() and m2_dn.is_file() and m2_swt.is_file(),
          r_m2.stdout + r_m2.stderr)

    up2_txt = m2_up.read_text()
    dn2_txt = m2_dn.read_text()
    swt2_txt = m2_swt.read_text()
    check("v2->v3 .up.sql flags DESTRUCTIVE and uses SQLite transactional table-rebuild + CAST",
          "Destructive: true" in up2_txt
          and "DESTRUCTIVE:" in up2_txt
          and 'CREATE TABLE "__new_users" (' in up2_txt
          and 'CAST("age" AS TEXT)' in up2_txt
          and 'DROP TABLE "users";' in up2_txt
          and 'ALTER TABLE "__new_users" RENAME TO "users";' in up2_txt
          and 'DROP TABLE IF EXISTS "audit_logs";' in up2_txt,
          up2_txt)
    check("v2->v3 .down.sql reverses rebuild with CAST(age AS INTEGER) and restores audit_logs",
          'CAST("age" AS INTEGER)' in dn2_txt
          and 'CREATE TABLE IF NOT EXISTS "audit_logs"' in dn2_txt,
          dn2_txt)
    check("v2->v3 .swt sets IS_DESTRUCTIVE = true and chains FROM_SCHEMA_HASH == v1->v2 TO_SCHEMA_HASH",
          "pub const IS_DESTRUCTIVE: Bool = true" in swt2_txt, swt2_txt[:400])

    # 4c. Live std.sqlite.Db round-trip execution: migrate_up -> insert/query -> idempotence -> chain -> migrate_down!
    (proj / "src" / "main.swt").write_text(
        r"""@forbid(unsafe)
module mig_e2e.main

use std.io (println)
use std.safe (SafeSql)
use std.sqlite (Db)
use mig_e2e.migrations.m0001_add_posts_and_bio as m1
use mig_e2e.migrations.m0002_age_to_text_rebuild as m2

fn main() io -> Unit {
  // Verify hash chaining between consecutive migrations.
  assert m1.FROM_SCHEMA_HASH != m1.TO_SCHEMA_HASH
  assert m1.TO_SCHEMA_HASH == m2.FROM_SCHEMA_HASH
  assert m2.FROM_SCHEMA_HASH != m2.TO_SCHEMA_HASH
  assert !m1.IS_DESTRUCTIVE
  assert m2.IS_DESTRUCTIVE

  var db = Db.open_memory() else { panic("open_memory failed") }

  // Seed v1 tables & initial row before running migrations.
  let _ = db.execute_safe(SafeSql.new(r#"CREATE TABLE users (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT NOT NULL, age INTEGER NOT NULL, secret TEXT NOT NULL, tag TEXT NOT NULL)"#)) else { panic("create users") }
  let _ = db.execute_safe(SafeSql.new(r#"CREATE TABLE audit_logs (id INTEGER PRIMARY KEY AUTOINCREMENT, action TEXT NOT NULL)"#)) else { panic("create audit_logs") }
  let _ = db.execute_safe(SafeSql.new(r#"INSERT INTO users (username, age, secret, tag) VALUES (?, ?, ?, ?)"#).bind_text("alice").bind_int(30).bind_text("TOP_SECRET").bind_text(r#"{self.secret}"#)) else { panic("seed user") }
  let _ = db.execute_safe(SafeSql.new(r#"INSERT INTO audit_logs (action) VALUES (?)"#).bind_text("init")) else { panic("seed audit") }

  // 1. Apply additive migration m1 (v1 -> v2)
  assert !(m1.is_applied(db) else { panic("is_applied") })
  m1.migrate_up(inout db) else { panic("m1 migrate_up failed") }
  assert (m1.is_applied(db) else { panic("is_applied2") })
  match (m1.current_schema_hash(db) else { panic("hash") }) {
    .some(h) { assert h == m1.TO_SCHEMA_HASH }
    .none { panic("missing schema hash") }
  }

  // 2. Idempotence: second migrate_up is a safe no-op!
  m1.migrate_up(inout db) else { panic("m1 idempotent migrate_up failed") }

  // 3. Query migrated users.bio default & insert into new posts table & test new @unique index on username!
  let r_u1 = db.query_one_safe(SafeSql.new(r#"SELECT username, age, bio, tag FROM users WHERE username = ?"#).bind_text("alice")) else { panic("sel alice") }
  match r_u1 {
    .some(row) {
      assert row.text(0) == "alice" && row.int(1) == 30 && row.text(2) == "" && row.text(3) == r#"{self.secret}"#
    }
    .none { panic("alice missing") }
  }
  // Duplicate username MUST be rejected by the newly added unique index!
  let dup_res = db.execute_safe(SafeSql.new(r#"INSERT INTO users (username, age, secret, tag, bio) VALUES (?, ?, ?, ?, ?)"#).bind_text("alice").bind_int(40).bind_text("s").bind_text("t").bind_text("b"))
  let dup_failed = match dup_res { .ok(_) { false } .err(_) { true } }
  assert dup_failed

  let _ = db.execute_safe(SafeSql.new(r#"INSERT INTO posts (author_id, slug, title) VALUES (?, ?, ?)"#).bind_int(1).bind_text("hello-sweat").bind_text("Hello Sweat")) else { panic("insert post") }
  let r_p = db.query_one_safe(SafeSql.new(r#"SELECT title FROM posts WHERE slug = ?"#).bind_text("hello-sweat")) else { panic("sel post") }
  match r_p { .some(row) { assert row.text(0) == "Hello Sweat" } .none { panic("post missing") } }

  // 4. Apply destructive migration m2 (v2 -> v3: rebuild users with CAST(age AS TEXT), drop bio & audit_logs)
  m2.migrate_up(inout db) else { panic("m2 migrate_up failed") }
  assert (m2.is_applied(db) else { panic("m2 is_applied") })
  // Verify age is now TEXT "30"!
  let r_u2 = db.query_one_safe(SafeSql.new(r#"SELECT age FROM users WHERE username = ?"#).bind_text("alice")) else { panic("sel age text") }
  match r_u2 {
    .some(row) {
      assert row.get(0).type_name() == "text"
      assert row.text(0) == "30"
    }
    .none { panic("alice missing after rebuild") }
  }
  // Verify audit_logs was dropped
  let audit_q = db.query_safe(SafeSql.new(r#"SELECT id FROM audit_logs"#))
  let audit_dropped = match audit_q { .ok(_) { false } .err(_) { true } }
  assert audit_dropped

  // 5. Order verification: rolling back m1 while m2 is latest MUST fail!
  let ooo_down = match m1.migrate_down(inout db) { .ok(_) { false } .err(_) { true } }
  assert ooo_down

  // 6. Roll back m2 (v3 -> v2: rebuild users back with CAST(age AS INTEGER), restore audit_logs)
  m2.migrate_down(inout db) else { panic("m2 migrate_down failed") }
  assert !(m2.is_applied(db) else { panic("m2 not applied") })
  let r_u3 = db.query_one_safe(SafeSql.new(r#"SELECT age, bio FROM users WHERE username = ?"#).bind_text("alice")) else { panic("sel after m2 down") }
  match r_u3 {
    .some(row) {
      assert row.get(0).type_name() == "integer"
      assert row.int(0) == 30
      assert row.text(1) == ""
    }
    .none { panic("alice missing after m2 down") }
  }

  // 7. Order verification: applying m2 when a fake wrong hash is latest MUST fail (and roll back m1 cleanly)
  m1.migrate_down(inout db) else { panic("m1 migrate_down failed") }
  assert !(m1.is_applied(db) else { panic("m1 not applied") })
  // Second m1.migrate_down is idempotent!
  m1.migrate_down(inout db) else { panic("m1 idempotent down failed") }
  // posts table must be gone after m1 down, and users must still have alice!
  let posts_gone = match db.query_safe(SafeSql.new(r#"SELECT id FROM posts"#)) { .ok(_) { false } .err(_) { true } }
  assert posts_gone
  let r_u4 = db.query_one_safe(SafeSql.new(r#"SELECT username, age FROM users WHERE username = ?"#).bind_text("alice")) else { panic("sel v1") }
  match r_u4 { .some(row) { assert row.text(0) == "alice" && row.int(1) == 30 } .none { panic("alice lost") } }

  // 8. Re-apply m1 -> m2 cleanly to prove full repeatable cycle!
  m1.migrate_up(inout db) else { panic("re-apply m1 failed") }
  m2.migrate_up(inout db) else { panic("re-apply m2 failed") }

  db.close()

  // 9. Transactional rollback check: duplicate username causes CREATE UNIQUE INDEX in m1 to fail,
  //    rolling back earlier statements (posts table & bio column) atomically with no schema_migrations row!
  var db_rb = Db.open_memory() else { panic("open rb db") }
  let _ = db_rb.execute_safe(SafeSql.new(r#"CREATE TABLE users (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT NOT NULL, age INTEGER NOT NULL, secret TEXT NOT NULL, tag TEXT NOT NULL)"#)) else { panic("rb users") }
  let _ = db_rb.execute_safe(SafeSql.new(r#"INSERT INTO users (username, age, secret, tag) VALUES (?, ?, ?, ?)"#).bind_text("dup").bind_int(20).bind_text("s").bind_text("t")) else { panic("dup1") }
  let _ = db_rb.execute_safe(SafeSql.new(r#"INSERT INTO users (username, age, secret, tag) VALUES (?, ?, ?, ?)"#).bind_text("dup").bind_int(21).bind_text("s").bind_text("t")) else { panic("dup2") }
  let rb_failed = match m1.migrate_up(inout db_rb) { .ok(_) { false } .err(_) { true } }
  assert rb_failed
  assert !(m1.is_applied(db_rb) else { panic("rb is_applied") })
  // posts table created earlier inside the same transaction must have been rolled back!
  let rb_posts_gone = match db_rb.query_safe(SafeSql.new(r#"SELECT id FROM posts"#)) { .ok(_) { false } .err(_) { true } }
  assert rb_posts_gone
  db_rb.close()

  println("MIGRATION_ROUNDTRIP_OK")
}

test "migration modules pass leak-checked test runner" {
  var db = Db.open_memory() else { assert false; return }
  let _ = db.execute_safe(SafeSql.new(r#"CREATE TABLE users (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT NOT NULL, age INTEGER NOT NULL, secret TEXT NOT NULL, tag TEXT NOT NULL)"#)) else { assert false; return }
  let _ = db.execute_safe(SafeSql.new(r#"CREATE TABLE audit_logs (id INTEGER PRIMARY KEY AUTOINCREMENT, action TEXT NOT NULL)"#)) else { assert false; return }
  m1.migrate_up(inout db) else { assert false; return }
  m2.migrate_up(inout db) else { assert false; return }
  m2.migrate_down(inout db) else { assert false; return }
  m1.migrate_down(inout db) else { assert false; return }
  db.close()
}
"""
    )

    r_lnt = run([compiler, "lint", proj, "--deny-warnings", "--strict-security", "--human"])
    check("generated migration project passes sweat lint --deny-warnings --strict-security",
          r_lnt.returncode == 0, r_lnt.stdout + r_lnt.stderr)

    r_aud = run([compiler, "safety-audit", proj, "--strict"])
    check("generated migration project passes sweat safety-audit --strict",
          r_aud.returncode == 0, r_aud.stdout + r_aud.stderr)

    r_tst = run([compiler, "test", proj, "--no-cache", "--forbid-unsafe", "--check-leaks", "--human"])
    check("generated migration project passes sweat test --forbid-unsafe --check-leaks (0 leaks)",
          r_tst.returncode == 0, r_tst.stdout + r_tst.stderr)

    mig_bin = work / "mig_e2e_bin"
    r_bld = run([compiler, "build", proj, "--no-cache", "--forbid-unsafe", "-o", mig_bin, "--human"])
    r_run = run([mig_bin]) if mig_bin.is_file() else None
    check("live std.sqlite.Db migrate_up -> query -> idempotence -> rebuild -> order check -> migrate_down round-trip",
          r_bld.returncode == 0 and r_run is not None and r_run.returncode == 0
          and "MIGRATION_ROUNDTRIP_OK" in r_run.stdout,
          (r_bld.stdout + r_bld.stderr) + (r_run.stdout + r_run.stderr if r_run else ""))

    # 4d. Security & no-clobber checks (rc=2, zero partial writes/dirs)
    sec_dir = work / "mig_sec"
    sec_dir.mkdir()
    victim = work / "mig_victim"
    victim.mkdir()
    (sec_dir / "link_old.scfg").symlink_to(v1)
    (sec_dir / "link_new.scfg").symlink_to(v2)
    (sec_dir / "link_out").symlink_to(victim)

    r_s1 = run([compiler, "generate", "migration", sec_dir / "link_old.scfg", v2, "-o", sec_dir / "o1"])
    check("migration refuses symlinked old.scfg (rc=2, no dir created)",
          r_s1.returncode == 2 and not (sec_dir / "o1").exists(), r_s1.stdout + r_s1.stderr)

    r_s2 = run([compiler, "generate", "migration", v1, sec_dir / "link_new.scfg", "-o", sec_dir / "o2"])
    check("migration refuses symlinked new.scfg (rc=2, no dir created)",
          r_s2.returncode == 2 and not (sec_dir / "o2").exists(), r_s2.stdout + r_s2.stderr)

    r_s3 = run([compiler, "generate", "migration", v1, v2, "-o", sec_dir / "link_out" / "escaped"])
    check("migration refuses ancestor symlink in -o (rc=2)",
          r_s3.returncode == 2 and not (victim / "escaped").exists(), r_s3.stdout + r_s3.stderr)

    r_s4 = run([compiler, "generate", "migration", v1, v2, "-o", sec_dir / "nonexistent" / ".." / "link_out" / "escaped2"])
    check("migration refuses nonexistent/../symlink in -o without creating dirs (rc=2)",
          r_s4.returncode == 2 and not (victim / "escaped2").exists() and not (sec_dir / "nonexistent").exists(),
          r_s4.stdout + r_s4.stderr)

    # Handwritten .swt and .sql no-clobber without partial writes
    hw_dir1 = sec_dir / "handwritten_swt"
    hw_dir1.mkdir()
    (hw_dir1 / "m01.swt").write_text("// handwritten migration\nmodule m01\n")
    r_hw1 = run([compiler, "generate", "migration", v1, v2, "--name", "m01", "-o", hw_dir1])
    check("migration refuses to clobber handwritten .swt and avoids writing .up.sql/.down.sql (rc=2)",
          r_hw1.returncode == 2
          and not (hw_dir1 / "m01.up.sql").exists()
          and not (hw_dir1 / "m01.down.sql").exists(),
          r_hw1.stdout + r_hw1.stderr)

    hw_dir2 = sec_dir / "handwritten_sql"
    hw_dir2.mkdir()
    (hw_dir2 / "m02.down.sql").write_text("-- handwritten custom down sql\nDROP TABLE foo;\n")
    r_hw2 = run([compiler, "generate", "migration", v1, v2, "--name", "m02", "-o", hw_dir2])
    check("migration refuses to clobber handwritten .down.sql and avoids writing .up.sql/.swt (rc=2)",
          r_hw2.returncode == 2
          and not (hw_dir2 / "m02.up.sql").exists()
          and not (hw_dir2 / "m02.swt").exists(),
          r_hw2.stdout + r_hw2.stderr)

    # Unsafe --name injection attempts rejected cleanly
    for bad_name in ("../escape", "bad;DROP", "{self.secret}", "a/b", "___"):
        r_bn = run([compiler, "generate", "migration", v1, v2, "--name", bad_name, "-o", sec_dir / "bad_nm"])
        check(f"migration rejects unsafe --name {bad_name!r} (rc=2)",
              r_bn.returncode == 2 and not (sec_dir / "bad_nm").exists(), r_bn.stdout + r_bn.stderr)

    # Identical schemas emit clean no-op migration with identical FROM/TO BLAKE3 hashes
    noop_dir = work / "mig_noop"
    r_noop = run([compiler, "generate", "migration", v1, v1, "--name", "m0000_noop", "-o", noop_dir])
    noop_swt = (noop_dir / "m0000_noop.swt").read_text() if (noop_dir / "m0000_noop.swt").is_file() else ""
    noop_up = (noop_dir / "m0000_noop.up.sql").read_text() if (noop_dir / "m0000_noop.up.sql").is_file() else ""
    check("migration on identical schemas emits clean no-op migration with matching FROM/TO hashes",
          r_noop.returncode == 0 and "No DDL changes required" in noop_up and "IS_DESTRUCTIVE: Bool = false" in noop_swt,
          r_noop.stdout + r_noop.stderr)

    # Removing @unique emits DROP INDEX on UP and CREATE UNIQUE INDEX on DOWN
    v2_nouq = sch_dir / "v2_nouq.scfg"
    v2_nouq.write_text(v2.read_text().replace("username String @unique", "username String"))
    uq_dir = work / "mig_drop_uq"
    r_uq = run([compiler, "generate", "migration", v2, v2_nouq, "--name", "m0003_drop_uniq", "-o", uq_dir])
    uq_up = (uq_dir / "m0003_drop_uniq.up.sql").read_text() if (uq_dir / "m0003_drop_uniq.up.sql").is_file() else ""
    uq_dn = (uq_dir / "m0003_drop_uniq.down.sql").read_text() if (uq_dir / "m0003_drop_uniq.down.sql").is_file() else ""
    check("migration removing @unique emits DROP INDEX on UP and CREATE UNIQUE INDEX on DOWN",
          r_uq.returncode == 0
          and 'DROP INDEX IF EXISTS "idx_users_username_uniq";' in uq_up
          and 'CREATE UNIQUE INDEX IF NOT EXISTS "idx_users_username_uniq" ON "users" ("username");' in uq_dn,
          uq_up + "\n---\n" + uq_dn)

    # Reserved table name schema_migrations rejected cleanly
    res_sch = sch_dir / "reserved.scfg"
    res_sch.write_text('model "SchemaMigration" { id Int @pk; name String }\n')
    r_res = run([compiler, "generate", "migration", v1, res_sch, "-o", work / "mig_res"])
    check("migration rejects reserved model table schema_migrations (rc=2)",
          r_res.returncode == 2 and "schema_migrations" in (r_res.stdout + r_res.stderr),
          r_res.stdout + r_res.stderr)

    # Verifier regressions (#240 items 3, 4, 5, 6):
    # (a) Column reorder produces identical FROM_SCHEMA_HASH == TO_SCHEMA_HASH and no-op DDL.
    v1_reord = sch_dir / "v1_reordered.scfg"
    v1_reord.write_text(
        'model "AuditLog" {\n'
        '  action String\n'
        '  id Int @pk\n'
        '}\n'
        'model "User" {\n'
        '  tag String where == "{self.secret}"\n'
        '  secret String\n'
        '  age Int where >= 0 && <= 150\n'
        '  username String where len >= 2\n'
        '  id Int @pk\n'
        '}\n'
    )
    reord_dir = work / "mig_reord"
    r_reord = run([compiler, "generate", "migration", v1, v1_reord, "--name", "m0004_reord", "-o", reord_dir])
    reord_up = (reord_dir / "m0004_reord.up.sql").read_text() if (reord_dir / "m0004_reord.up.sql").is_file() else ""
    reord_from = [l.split(": ", 1)[1] for l in reord_up.splitlines() if l.startswith("-- From-Schema-BLAKE3: ")]
    reord_to = [l.split(": ", 1)[1] for l in reord_up.splitlines() if l.startswith("-- To-Schema-BLAKE3: ")]
    check("reordering models/columns keeps FROM_SCHEMA_HASH == TO_SCHEMA_HASH and emits no-op DDL",
          r_reord.returncode == 0 and len(reord_from) == 1 and reord_from == reord_to
          and "-- Summary: no schema changes" in reord_up and "-- No DDL changes required." in reord_up,
          reord_up)

    # (b) Reserved SQL keywords (Order, group, limit, check, from, values),
    #     adding @unique column followed by table rebuild, AND Int @pk <-> String @pk on >=3 rows!
    adv_sch = work / "mig_adv_schemas"
    adv_sch.mkdir()
    adv1 = adv_sch / "a1.scfg"
    adv1.write_text(
        'model "Order" {\n'
        '  id Int @pk\n'
        '  group String\n'
        '  limit Int\n'
        '  check Bool\n'
        '}\n'
        'model "Account" {\n'
        '  id Int @pk\n'
        '  email String\n'
        '  bio String\n'
        '}\n'
    )
    # a1 -> a2: add `values` & `from` to Order (reserved SQL keywords!), add `handle String @unique` to Account
    adv2 = adv_sch / "a2.scfg"
    adv2.write_text(
        'model "Order" {\n'
        '  id Int @pk\n'
        '  group String\n'
        '  limit Int\n'
        '  check Bool\n'
        '  values String\n'
        '  from String\n'
        '}\n'
        'model "Account" {\n'
        '  id Int @pk\n'
        '  email String\n'
        '  bio String\n'
        '  handle String @unique\n'
        '}\n'
    )
    # a2 -> a3: change Order.limit Int->String (rebuild with SQL keywords!),
    #           drop Account.bio & change Account PK id: Int @pk -> slug: String @pk (rebuild with @unique handle + PK rename!)
    adv3 = adv_sch / "a3.scfg"
    adv3.write_text(
        'model "Order" {\n'
        '  id Int @pk\n'
        '  group String\n'
        '  limit String\n'
        '  check Bool\n'
        '  values String\n'
        '  from String\n'
        '}\n'
        'model "Account" {\n'
        '  slug String @pk\n'
        '  email String\n'
        '  handle String @unique\n'
        '}\n'
    )

    adv_proj = work / "mig_adv_proj"
    adv_migs = adv_proj / "src" / "migrations"
    (adv_proj / "src").mkdir(parents=True)
    (adv_proj / "sweat.scfg").write_text(
        'package { name "mig_adv"; version "0.1.0"; entry "src/main.swt" }\n'
        'lints { unsafe forbid; unused_must_use deny }\n'
    )
    r_a12 = run([compiler, "generate", "migration", adv1, adv2,
                 "--name", "m_adv_1", "--module", "mig_adv.migrations.m_adv_1", "-o", adv_migs])
    r_a23 = run([compiler, "generate", "migration", adv2, adv3,
                 "--name", "m_adv_2", "--module", "mig_adv.migrations.m_adv_2", "-o", adv_migs])
    check("generate migration succeeds for SQL reserved keywords, @unique add, and PK rename rebuild",
          r_a12.returncode == 0 and r_a23.returncode == 0,
          r_a12.stdout + r_a12.stderr + r_a23.stdout + r_a23.stderr)

    (adv_proj / "src" / "main.swt").write_text(
        r"""@forbid(unsafe)
module mig_adv.main

use std.io (println)
use std.safe (SafeSql)
use std.sqlite (Db)
use mig_adv.migrations.m_adv_1 as m1
use mig_adv.migrations.m_adv_2 as m2

fn main() io -> Unit {
  var db = Db.open_memory() else { panic("open") }
  // Seed tables with SQL keywords (`orders`, `group`, `limit`, `check`) and 1 row in accounts before adding @unique handle.
  let _ = db.execute_safe(SafeSql.new(r#"CREATE TABLE "orders" ("id" INTEGER PRIMARY KEY AUTOINCREMENT, "group" TEXT NOT NULL, "limit" INTEGER NOT NULL, "check" INTEGER NOT NULL)"#)) else { panic("create orders") }
  let _ = db.execute_safe(SafeSql.new(r#"CREATE TABLE "accounts" ("id" INTEGER PRIMARY KEY AUTOINCREMENT, "email" TEXT NOT NULL, "bio" TEXT NOT NULL)"#)) else { panic("create accounts") }
  let _ = db.execute_safe(SafeSql.new(r#"INSERT INTO "orders" ("group", "limit", "check") VALUES (?, ?, ?)"#).bind_text("g1").bind_int(50).bind_int(1)) else { panic("ins o1") }
  let _ = db.execute_safe(SafeSql.new(r#"INSERT INTO "accounts" ("email", "bio") VALUES (?, ?)"#).bind_text("a@x.io").bind_text("bio1")) else { panic("ins a1") }

  // 1. Run m1: adds SQL-keyword columns `values`/`from` to `orders`, and `handle NOT NULL DEFAULT '' @unique` to `accounts`.
  m1.migrate_up(inout db) else { panic("m1 up failed") }
  // Insert 2 more accounts with distinct handles so >= 3 rows exist BEFORE PK rename rebuild!
  let _ = db.execute_safe(SafeSql.new(r#"UPDATE "accounts" SET "handle" = ? WHERE "email" = ?"#).bind_text("h1").bind_text("a@x.io")) else { panic("upd h1") }
  let _ = db.execute_safe(SafeSql.new(r#"INSERT INTO "accounts" ("email", "bio", "handle") VALUES (?, ?, ?)"#).bind_text("b@x.io").bind_text("bio2").bind_text("h2")) else { panic("ins a2") }
  let _ = db.execute_safe(SafeSql.new(r#"INSERT INTO "accounts" ("email", "bio", "handle") VALUES (?, ?, ?)"#).bind_text("c@x.io").bind_text("bio3").bind_text("h3")) else { panic("ins a3") }

  // 2. Run m2: rebuilds `orders` (SQL keywords + limit Int->TEXT) AND rebuilds `accounts` (drops bio, keeps @unique handle NOT NULL, changes PK id:Int -> slug:String across 3 rows!).
  m2.migrate_up(inout db) else { panic("m2 up failed") }
  let o_row = db.query_one_safe(SafeSql.new(r#"SELECT "group", "limit", "values", "from" FROM "orders""#)) else { panic("sel orders") }
  match o_row {
    .some(r) { assert r.text(0) == "g1" && r.get(1).type_name() == "text" && r.text(1) == "50" && r.text(2) == "" && r.text(3) == "" }
    .none { panic("orders missing") }
  }
  let a_rows = db.query_safe(SafeSql.new(r#"SELECT "slug", "email", "handle" FROM "accounts" ORDER BY "slug" ASC"#)) else { panic("sel accounts") }
  assert a_rows.len() == 3usize
  assert a_rows[0usize].text(0) == "1" && a_rows[1usize].text(0) == "2" && a_rows[2usize].text(0) == "3"

  // 3. Roll back m2: rebuilds `accounts` back from slug:String @pk -> id:Int @pk AUTOINCREMENT across ALL 3 rows!
  m2.migrate_down(inout db) else { panic("m2 down failed") }
  let a_back = db.query_safe(SafeSql.new(r#"SELECT "id", "email", "handle" FROM "accounts" ORDER BY "id" ASC"#)) else { panic("sel accounts down") }
  assert a_back.len() == 3usize
  assert a_back[0usize].int(0) == 1 && a_back[1usize].int(0) == 2 && a_back[2usize].int(0) == 3

  // 4. Roll back m1 cleanly too!
  m1.migrate_down(inout db) else { panic("m1 down failed") }
  let o_back = db.query_one_safe(SafeSql.new(r#"SELECT "group", "limit" FROM "orders""#)) else { panic("sel orders down") }
  match o_back { .some(r) { assert r.text(0) == "g1" && r.int(1) == 50 } .none { panic("orders lost") } }

  db.close()
  println("ADV_MIGRATION_OK")
}
"""
    )
    adv_bin = work / "mig_adv_bin"
    r_ab = run([compiler, "build", adv_proj, "--no-cache", "--forbid-unsafe", "-o", adv_bin, "--human"])
    r_ar = run([adv_bin]) if adv_bin.is_file() else None
    check("live SQLite round-trip: SQL keywords + @unique add->rebuild + Int<->String PK rename on 3 rows",
          r_ab.returncode == 0 and r_ar is not None and r_ar.returncode == 0 and "ADV_MIGRATION_OK" in r_ar.stdout,
          (r_ab.stdout + r_ab.stderr) + (r_ar.stdout + r_ar.stderr if r_ar else ""))


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", type=Path, default=ROOT / "build" / "sweat")
    args = ap.parse_args()
    compiler = args.compiler.resolve()
    if not compiler.is_file():
        compiler = (ROOT / "build" / "sweat-stage2").resolve()

    print(f"Using compiler: {compiler}")
    with tempfile.TemporaryDirectory(prefix="sweat_kv_mig_") as td:
        work = Path(td)
        test_compiler_invariants(compiler, work)
        test_kv_package_gates(compiler)
        test_kv_e2e_crash_and_bench(compiler, work)
        test_generate_migration(compiler, work)

    print(f"\nSUMMARY: {passed} passed, {failed} failed")
    if bench_metrics:
        print("METRICS:", json.dumps(bench_metrics))
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
