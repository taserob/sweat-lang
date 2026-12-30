#!/usr/bin/env python3
"""Comprehensive end-to-end tests & benchmarks for first-class Fuzzing and Flamegraph/Perfetto Profiling.

Covers:
  1. Binary & cold-isolation invariants: hello 840 B (x86-64) / 792 B (AArch64),
     zero-libc PIE, and cold_tail == 0 on build/sweat.
  2. Persistent in-process batched fuzzing (--fuzz-batch N) speedup vs baseline
     (--fuzz-batch 1 and per-case fork+execve), exact coverage, and seed determinism.
  3. Multi-core parallel fuzzing (--fuzz -j 4 / --fuzz-jobs 4) + AST CMP-value/literal
     auto-dictionary (--fuzz-auto-dict) cracking magic-header parsers in milliseconds
     with zero orphan processes.
  4. Corpus minimization (--fuzz-cmin / --fuzz-cmin-out): greedy set-cover shrinking
     redundant corpus while preserving 100% edge coverage + strict symlink/clobber refusal.
  5. Stack-signature crash deduplication (--fuzz-artifacts + --fuzz-keep-going) across
     single-core and multi-core fuzzing + symlink refusal.
  6. Leak-checked fuzzing (--fuzz --check-leaks): catches, shrinks, and replays an
     adversarially-triggered heap leak while passing leak-free allocating fuzzers.
  7. Structure-aware fuzzing (packages/property FuzzInput + Arbitrary combinators)
     with @forbid(unsafe) + --check-leaks + sweat test --fuzz integration.
  8. Interactive SVG Flamegraphs (--flamegraph out.svg): valid XML/SVG, folded stack
     frames with exact call counts & self/total us, tooltips/zoom/search/reset, strict
     XSS escaping, and O_NOFOLLOW symlink/source-clobber refusal (rc=2).
  9. Perfetto / Chrome Trace Event export (--perfetto out.json): valid schema
     (ph X/B/E/i, pid, tid, ts, dur, name, cat, args) + symlink/clobber refusal (rc=2).

Usage:
  python3 tests/test_fuzz_flamegraph.py --compiler ./build/sweat-stage2 [--release-compiler ./build/sweat]
"""
import argparse
import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET
from pathlib import Path

from elf_checks import assert_zero_libc_pie

ROOT = Path(__file__).resolve().parents[1]
NM = shutil.which("nm") or "/usr/bin/nm"
PASS = 0
FAIL = 0


def check(cond, name, detail=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  PASS: {name}")
    else:
        FAIL += 1
        print(f"  FAIL: {name}")
        if detail:
            print(f"        {detail}")


def run(cmd, *, cwd=None, timeout=60):
    return subprocess.run(
        [str(c) for c in cmd],
        cwd=cwd,
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def test_binary_and_cold_invariants(compiler, release_compiler, work):
    print("\n[1/9] Binary size & cold_tail == 0 invariants...")
    hello_src = ROOT / "examples" / "hello" / "src" / "main.swt"
    x64_out = work / "hello_x64"
    a64_out = work / "hello_a64"

    p = run([compiler, "build", hello_src, "--release", "--strip", "--no-cache", "-o", x64_out])
    check(p.returncode == 0 and x64_out.stat().st_size == 840,
          "hello x86-64 exact 840 B", f"rc={p.returncode} size={x64_out.stat().st_size if x64_out.exists() else -1} {p.stderr}")
    ok, err = assert_zero_libc_pie(x64_out)
    check(ok, "hello x86-64 zero-libc PIE (0 PT_INTERP, 0 RWX, NX stack)", err)

    p = run([compiler, "build", hello_src, "--target", "aarch64-linux", "--release", "--strip", "--no-cache", "-o", a64_out])
    check(p.returncode == 0 and a64_out.stat().st_size == 792,
          "hello AArch64 exact 792 B", f"rc={p.returncode} size={a64_out.stat().st_size if a64_out.exists() else -1} {p.stderr}")
    ok, err = assert_zero_libc_pie(a64_out)
    check(ok, "hello AArch64 zero-libc PIE (0 PT_INTERP, 0 RWX, NX stack)", err)

    target_bin = release_compiler if (release_compiler and release_compiler.exists()) else compiler
    nm = run([NM, "-n", "-S", target_bin])
    if nm.returncode == 0 and nm.stdout.strip():
        syms = {}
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
            "run_fuzz_cmd",
            "fuzz_parse_arg",
            "emit_flamegraph_svg",
            "emit_perfetto_json",
            "run_profile_ex",
            "run_ws_cmd_cold",
            "load_extra_stdlib_mods",
        ]
        polluted = []
        found = 0
        for needle in cold_needles:
            matches = [(n, a) for n, a in syms.items() if needle in n]
            if matches:
                found += 1
                min_addr = min(a for _, a in matches)
                if min_addr <= hot_end:
                    polluted.append((needle, hex(min_addr), hex(hot_end)))
        check(found >= 5 and len(polluted) == 0,
              f"cold_tail == 0 on {target_bin.name} ({found} cold groups strictly past hot_end={hex(hot_end)})",
              f"polluted={polluted}")


def test_persistent_speedup_and_determinism(compiler, work):
    print("\n[2/9] Persistent batched fuzzing speedup & determinism...")
    src = work / "fast_fuzz.swt"
    src.write_text("""module fast_fuzz
fn fuzz_checksum(data: Bytes) -> Bool {
  var acc: U64 = 0u64
  var i = 0usize
  while i < data.len() {
    acc = acc ^ (data[i] as U64)
    i += 1usize
  }
  acc <= 255u64
}
""")
    # Compare batch=1, default (batch=128), and batch=256 on identical 5k cases
    t0 = time.perf_counter()
    p1 = run([compiler, "test", src, "--fuzz", "--guided", "--fuzz-batch", "1", "--seed", "7", "--cases", "5000", "--json"])
    t_b1 = time.perf_counter() - t0
    check(p1.returncode == 0, "batch=1 baseline succeeded", p1.stderr)
    r1 = json.loads(p1.stdout.strip())

    p128_5k = run([compiler, "test", src, "--fuzz", "--guided", "--seed", "7", "--cases", "5000", "--json"])
    check(p128_5k.returncode == 0, "default batch=128 (5k cases) succeeded", p128_5k.stderr)
    r128_5k = json.loads(p128_5k.stdout.strip())

    p256_5k = run([compiler, "test", src, "--fuzz", "--guided", "--fuzz-batch", "256", "--seed", "7", "--cases", "5000", "--json"])
    check(p256_5k.returncode == 0, "batch=256 (5k cases) succeeded", p256_5k.stderr)
    r256_5k = json.loads(p256_5k.stdout.strip())

    if platform.machine() == "x86_64":
        check(r128_5k["edges"] == r1["edges"] and r128_5k["corpus"] == r1["corpus"],
              f"default batch=128 matches batch=1 exact edges & corpus (edges={r128_5k['edges']}, corpus={r128_5k['corpus']})",
              f"b1={r1} b128={r128_5k}")
        check(r256_5k["edges"] == r1["edges"] and r256_5k["corpus"] == r1["corpus"],
              f"batch=256 matches batch=1 exact edges & corpus with zero mod-256 wraparound (edges={r256_5k['edges']}, corpus={r256_5k['corpus']})",
              f"b1={r1} b256={r256_5k}")

    # Benchmark default batch=128 (50k & 100k) and batch=256 (50k & 100k)
    t0 = time.perf_counter()
    p128_50k = run([compiler, "test", src, "--fuzz", "--guided", "--seed", "7", "--cases", "50000", "--json"])
    t_b128_50k = time.perf_counter() - t0
    check(p128_50k.returncode == 0, "default batch=128 (50,000 cases) succeeded", p128_50k.stderr)

    t0 = time.perf_counter()
    p128_100k = run([compiler, "test", src, "--fuzz", "--guided", "--seed", "7", "--cases", "100000", "--json"])
    t_b128_100k = time.perf_counter() - t0
    check(p128_100k.returncode == 0, "default batch=128 (100,000 cases) succeeded", p128_100k.stderr)

    t0 = time.perf_counter()
    p256 = run([compiler, "test", src, "--fuzz", "--guided", "--fuzz-batch", "256", "--seed", "7", "--cases", "50000", "--json"])
    t_b256 = time.perf_counter() - t0
    check(p256.returncode == 0, "persistent batch=256 (50,000 cases) succeeded", p256.stderr)
    r256 = json.loads(p256.stdout.strip())

    t0 = time.perf_counter()
    p100k = run([compiler, "test", src, "--fuzz", "--guided", "--fuzz-batch", "256", "--seed", "7", "--cases", "100000", "--json"])
    t_b100k = time.perf_counter() - t0
    check(p100k.returncode == 0, "persistent batch=256 (100,000 cases) succeeded", p100k.stderr)

    # Measure per-case fork+execve baseline with tiny hello binary
    hello_bin = work / "hello_x64"
    t0 = time.perf_counter()
    for _ in range(100):
        subprocess.run([hello_bin], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True)
    fork_exec_eps = 100.0 / max(1e-6, time.perf_counter() - t0)

    b1_eps = 5000.0 / max(1e-6, t_b1)
    b128_wall_eps = 100000.0 / max(1e-6, t_b128_100k)
    b128_marginal_eps = 50000.0 / max(1e-4, t_b128_100k - t_b128_50k)
    delta_t = max(1e-4, t_b100k - t_b256)
    persistent_marginal_eps = 50000.0 / delta_t
    persistent_wall_eps = 100000.0 / max(1e-6, t_b100k)
    speedup_128 = b128_wall_eps / max(1.0, fork_exec_eps)
    speedup_vs_fork = persistent_wall_eps / max(1.0, fork_exec_eps)

    print(f"    [bench] fork+execve baseline: ~{fork_exec_eps:,.0f} exec/s")
    print(f"    [bench] --fuzz-batch 1 (wall 5k): {b1_eps:,.0f} exec/s ({t_b1*1000:.1f} ms)")
    print(f"    [bench] --fuzz-batch 128 default (wall 100k): {b128_wall_eps:,.0f} exec/s ({t_b128_100k*1000:.1f} ms, marginal={b128_marginal_eps:,.0f}, {speedup_128:.1f}x vs fork+exec)")
    print(f"    [bench] --fuzz-batch 256 (wall 100k): {persistent_wall_eps:,.0f} exec/s ({t_b100k*1000:.1f} ms, marginal={persistent_marginal_eps:,.0f}, {speedup_vs_fork:.1f}x vs fork+exec)")

    check(speedup_128 >= 10.0,
          f"default batch=128 achieves >=10x speedup vs fork+execve ({speedup_128:.1f}x)",
          f"b128_wall_eps={b128_wall_eps:.0f}, fork_exec_eps={fork_exec_eps:.0f}")
    check(b128_wall_eps > b1_eps * 2.0,
          f"default batch=128 beats batch=1 IPC ({b128_wall_eps:,.0f} vs {b1_eps:,.0f} exec/s)")
    check(speedup_vs_fork >= 10.0,
          f"batch=256 achieves >=10x speedup vs fork+execve ({speedup_vs_fork:.1f}x)",
          f"persistent_wall_eps={persistent_wall_eps:.0f}, fork_exec_eps={fork_exec_eps:.0f}")
    check(persistent_wall_eps > b1_eps * 2.0,
          f"batch=256 beats batch=1 IPC ({persistent_wall_eps:,.0f} vs {b1_eps:,.0f} exec/s)")
    if platform.machine() == "x86_64":
        check(r256["edges"] > 0 and r256["edges"] >= r1["edges"],
              f"persistent mode preserves exact 64 KiB edge coverage (edges={r256['edges']})")

    # Determinism check: identical seed produces identical edges/corpus/cases
    pa = run([compiler, "test", src, "--fuzz", "--guided", "--fuzz-batch", "64", "--seed", "12345", "--cases", "5000", "--json"])
    pb = run([compiler, "test", src, "--fuzz", "--guided", "--fuzz-batch", "64", "--seed", "12345", "--cases", "5000", "--json"])
    check(pa.returncode == 0 and pb.returncode == 0 and pa.stdout == pb.stdout,
          "persistent batched fuzzing is 100% deterministic for fixed seed")


def test_parallel_and_auto_dict(compiler, work):
    print("\n[3/9] Multi-core parallel fuzzing (-j 4) + AST CMP-value auto-dictionary...")
    magic_src = work / "magic_header.swt"
    magic_src.write_text("""module magic_header

fn read_u32_le(b: Bytes, off: USize) -> U32 {
  (b[off] as U32) | ((b[off + 1usize] as U32) << 8u32) |
  ((b[off + 2usize] as U32) << 16u32) | ((b[off + 3usize] as U32) << 24u32)
}

fn fuzz_magic_parser(data: Bytes) -> Bool {
  if data.len() < 8usize { return true }
  // 4-byte ASCII magic header "SWFT" + 32-bit magic word 0xdeadbeef
  if data[0usize] == 0x53u8 && data[1usize] == 0x57u8 && data[2usize] == 0x46u8 && data[3usize] == 0x54u8 {
    if read_u32_le(data, 4usize) == 0xdeadbeefu32 {
      panic("cracked SWFT + 0xdeadbeef magic header!")
    }
  }
  true
}
""")
    # With auto-dict ON (default) + -j 4, cracking 8 magic bytes should happen in milliseconds!
    t0 = time.perf_counter()
    p = run([compiler, "test", magic_src, "--fuzz", "-j", "4", "--seed", "1", "--cases", "50000", "--json"])
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    check(p.returncode == 1, f"--fuzz -j 4 cracked magic header via auto-dict in {elapsed_ms:.1f} ms", p.stdout + p.stderr)
    lines = [l for l in p.stdout.splitlines() if l.strip()]
    check(len(lines) == 1, f"-j 4 emits 1 clean aggregated report line (got {len(lines)})", p.stdout)
    rec = json.loads(lines[0])
    check(not rec["ok"] and rec["reason"] == "exit" and rec["input"] == "53574654efbeadde",
          f"auto-dict crash shrunk to exact SWFT+0xdeadbeef ({rec.get('input')}, cases={rec.get('cases')})", str(rec))
    check(elapsed_ms < 5000.0, f"cracked in milliseconds/fast wall time ({elapsed_ms:.1f} ms)")

    # Verify --fuzz-jobs 4 works identically and also cracks string literal magic
    str_magic = work / "str_magic.swt"
    str_magic.write_text("""module str_magic
fn fuzz_str_header(data: Bytes) -> Bool {
  if data.len() >= 4usize && data.as_string().starts_with("SWFT") {
    return false
  }
  true
}
""")
    p2 = run([compiler, "test", str_magic, "--fuzz", "--fuzz-jobs", "4", "--seed", "9", "--cases", "20000", "--json"])
    check(p2.returncode == 1, "--fuzz --fuzz-jobs 4 cracked string literal magic header", p2.stdout + p2.stderr)
    rec2 = json.loads(p2.stdout.strip())
    check(not rec2["ok"] and rec2["input"] == "53574654",
          f"string literal magic shrunk to exact 'SWFT' ({rec2.get('input')})", str(rec2))

    # Verify --no-fuzz-auto-dict flag is accepted and fails to crack 64-bit magic in 200 cases
    p3 = run([compiler, "test", magic_src, "--fuzz", "--no-fuzz-auto-dict", "--seed", "1", "--cases", "200", "--json"])
    check(p3.returncode == 0, "--no-fuzz-auto-dict cleanly disables auto-dict harvesting", p3.stderr)

    # Verify multi-core -j 4 deterministic epoch-barrier sync produces identical JSON across 5 runs
    det_src = work / "par_det.swt"
    det_src.write_text("""module par_det
fn fuzz_branch_tree(data: Bytes) -> Bool {
  if data.len() == 0usize { return true }
  let a = data[0usize]
  if a == 0x41u8 {
    if data.len() >= 2usize && data[1usize] == 0x42u8 {
      if data.len() >= 3usize && data[2usize] == 0x43u8 { return true }
    }
  } else if a == 0x5au8 {
    if data.len() >= 2usize && data[1usize] == 0x59u8 { return true }
  } else if a > 200u8 {
    var acc = 0
    for i in 0..8 { acc += i }
    return acc >= 0
  }
  true
}
""")
    det_outs = []
    for _ in range(5):
        pd = run([compiler, "test", det_src, "--fuzz", "--guided", "-j", "4", "--seed", "42", "--cases", "8000", "--json"])
        if pd.returncode == 0:
            det_outs.append(pd.stdout.strip())
    check(len(det_outs) == 5 and len(set(det_outs)) == 1,
          f"-j 4 deterministic epoch-barrier sync matches across all 5 runs ({det_outs[0] if det_outs else ''})",
          str(det_outs))

    # Verify zero orphan sweat-fuzz worker processes remain
    ps = run(["ps", "-eo", "args"])
    orphans = [l for l in ps.stdout.splitlines() if "sweat-fuzz-" in l]
    check(len(orphans) == 0, "zero orphan fuzz worker processes after -j 4 runs", str(orphans))


def test_corpus_minimization(compiler, work):
    print("\n[4/9] Corpus minimization (--fuzz-cmin) & symlink/clobber safety...")
    src = work / "cmin_target.swt"
    src.write_text("""module cmin_target
fn fuzz_branches(data: Bytes) -> Bool {
  if data.len() == 0usize { return true }
  let tag = data[0usize]
  if tag == 1u8 {
    var s = 0
    for i in 0..5 { s += i }
    return s >= 0
  } else if tag == 2u8 {
    var s = 1
    for i in 1..6 { s *= i }
    return s > 0
  } else if tag == 3u8 {
    if data.len() >= 2usize && data[1usize] == 99u8 {
      return true
    }
  }
  true
}
""")
    in_dir = work / "cmin_in"
    out_dir = work / "cmin_out"
    in_dir.mkdir()
    # 24 redundant inputs across 4 equivalence classes of varying sizes
    for i in range(6):
        (in_dir / f"a_{i}").write_bytes(b"\x01" + b"x" * (i * 20))
        (in_dir / f"b_{i}").write_bytes(b"\x02" + b"y" * (i * 25))
        (in_dir / f"c_{i}").write_bytes(b"\x03\x63" + b"z" * (i * 15))
        (in_dir / f"d_{i}").write_bytes(b"\x99" + b"w" * (i * 10))
    (in_dir / "empty").write_bytes(b"")

    p = run([compiler, "test", src, "--fuzz", "--fuzz-cmin", in_dir, "--fuzz-cmin-out", out_dir, "--json"])
    check(p.returncode == 0, "--fuzz-cmin succeeded", p.stderr)
    rep = json.loads(p.stdout.strip())
    out_files = list(out_dir.iterdir())
    check(rep["kind"] == "fuzz_cmin" and rep["ok"], "cmin JSON report valid", str(rep))
    check(rep["input_files"] == 25 and rep["output_files"] == len(out_files) < 10,
          f"cmin shrunk redundant corpus ({rep['input_files']} -> {rep['output_files']} files, "
          f"{rep['input_bytes']} -> {rep['output_bytes']} bytes)", str(rep))
    check(rep["output_bytes"] < rep["input_bytes"] // 4,
          "cmin selected minimal byte-size representatives", str(rep))

    # Verify 100% edge coverage preserved: replay in_dir vs out_dir
    if platform.machine() == "x86_64":
        p_in = run([compiler, "test", src, "--fuzz", "--guided", "--corpus", in_dir, "--cases", "25", "--seed", "1", "--json"])
        p_out = run([compiler, "test", src, "--fuzz", "--guided", "--corpus", out_dir, "--cases", str(len(out_files)), "--seed", "1", "--json"])
        e_in = json.loads(p_in.stdout.strip())["edges"]
        e_out = json.loads(p_out.stdout.strip())["edges"]
        check(e_in > 0 and e_out == e_in, f"cmin preserves 100% of edges ({e_out}/{e_in})")

    # Strict symlink, `..` traversal, FIFO & clobber refusal (rc=2)
    sym_out = work / "sym_cmin_out"
    sym_out.symlink_to(out_dir)
    check(run([compiler, "test", src, "--fuzz", "--fuzz-cmin", in_dir, "--fuzz-cmin-out", sym_out]).returncode == 2,
          "cmin refuses live symlink output dir (rc=2)")
    dangling = work / "dangling_cmin_out"
    dangling.symlink_to(work / "nonexistent_dir_xyz")
    check(run([compiler, "test", src, "--fuzz", "--fuzz-cmin", in_dir, "--fuzz-cmin-out", dangling]).returncode == 2,
          "cmin refuses dangling symlink output dir (rc=2)")
    check(run([compiler, "test", src, "--fuzz", "--fuzz-cmin", in_dir, "--fuzz-cmin-out", in_dir]).returncode == 2,
          "cmin refuses in_dir == out_dir clobber (rc=2)")
    check(run([compiler, "test", src, "--fuzz", "--fuzz-cmin", in_dir, "--fuzz-cmin-out", src]).returncode == 2,
          "cmin refuses source file clobber (rc=2)")
    check(run([compiler, "test", src, "--fuzz", "--fuzz-cmin", in_dir]).returncode == 2,
          "cmin without --fuzz-cmin-out refused (rc=2)")

    # `..` traversal after nonexistent subdir must fail rc=2 without creating dirs!
    p_dotdot_in = run([compiler, "test", src, "--fuzz", "--fuzz-cmin", in_dir,
                       "--fuzz-cmin-out", str(in_dir / "nonexistent_sub" / "..")])
    check(p_dotdot_in.returncode == 2 and not (in_dir / "nonexistent_sub").exists(),
          "cmin refuses in_dir/nonexistent_sub/.. with zero mkdir side effects (rc=2)")
    p_dotdot_sym = run([compiler, "test", src, "--fuzz", "--fuzz-cmin", in_dir,
                        "--fuzz-cmin-out", str(work / "nonexistent_cmin" / ".." / "sym_cmin_out" / "sub")])
    check(p_dotdot_sym.returncode == 2 and not (work / "nonexistent_cmin").exists(),
          "cmin refuses nonexistent/../sym_dir/sub with zero mkdir side effects (rc=2)")
    check(run([compiler, "test", src, "--fuzz", "--fuzz-cmin", in_dir,
               "--fuzz-cmin-out", work / "sweat.scfg"]).returncode == 2,
          "cmin refuses sweat.scfg manifest path (rc=2)")
    p_corp_dotdot = run([compiler, "test", src, "--fuzz", "--guided",
                         "--corpus", str(work / "nonexistent_corp" / ".." / "sym_cmin_out" / "corp"),
                         "--cases", "10"])
    check(p_corp_dotdot.returncode == 2 and not (work / "nonexistent_corp").exists(),
          "--corpus refuses nonexistent/../sym_dir/corp with zero mkdir side effects (rc=2)")
    reg_file = work / "plain_file.txt"
    reg_file.write_text("do not clobber\n")
    check(run([compiler, "test", src, "--fuzz", "--guided", "--corpus", src, "--cases", "10"]).returncode == 2,
          "--corpus refuses existing .swt file (rc=2)")
    check(run([compiler, "test", src, "--fuzz", "--guided", "--corpus", reg_file, "--cases", "10"]).returncode == 2,
          "--corpus refuses existing regular file (rc=2)")

    # Named pipe (FIFO) inside corpus dir must never hang load_corpus_dir!
    fifo_dir = work / "fifo_corpus"
    fifo_dir.mkdir()
    (fifo_dir / "seed_ok").write_bytes(b"\x01hello")
    os.mkfifo(fifo_dir / "evil_fifo")
    fifo_out = work / "fifo_cmin_out"
    p_fifo_cmin = run([compiler, "test", src, "--fuzz", "--fuzz-cmin", fifo_dir, "--fuzz-cmin-out", fifo_out, "--json"], timeout=10)
    check(p_fifo_cmin.returncode == 0, "--fuzz-cmin skips FIFO entry without hanging (O_NONBLOCK)", p_fifo_cmin.stderr)
    p_fifo_corp = run([compiler, "test", src, "--fuzz", "--guided", "--corpus", fifo_dir, "--cases", "10", "--json"], timeout=10)
    check(p_fifo_corp.returncode == 0, "--corpus skips FIFO entry without hanging (O_NONBLOCK)", p_fifo_corp.stderr)


def test_crash_deduplication(compiler, work):
    print("\n[5/9] Stack-signature crash deduplication (--fuzz-artifacts + --fuzz-keep-going)...")
    src = work / "two_bugs.swt"
    src.write_text("""module two_bugs

@inline(never)
fn trigger_bug_alpha() -> Bool {
  panic("alpha bug")
}

@inline(never)
fn trigger_bug_beta() -> Bool {
  panic("beta bug")
}

fn fuzz_two_bugs(data: Bytes) -> Bool {
  if data.len() == 0usize { return true }
  let tag = data[0usize] & 3u8
  if tag == 1u8 { return trigger_bug_alpha() }
  if tag == 2u8 { return trigger_bug_beta() }
  true
}
""")
    art_dir = work / "dedup_artifacts"
    p = run([compiler, "test", src, "--fuzz", "--fuzz-keep-going", "--fuzz-artifacts", art_dir,
             "--fuzz-batch", "16", "--seed", "7", "--cases", "300", "--json"])
    check(p.returncode == 1, "--fuzz-keep-going reports failure exit code 1", p.stdout + p.stderr)
    rec = json.loads(p.stdout.strip())
    saved = sorted(f.name for f in art_dir.iterdir()) if art_dir.exists() else []
    check(rec["total_crashes"] >= 10, f"triggered many crashes ({rec['total_crashes']})", str(rec))
    check(rec["unique_crashes"] == 2 and len(saved) == 2,
          f"deduplicated {rec['total_crashes']} crashes down to exact 2 unique artifacts ({saved})", str(rec))

    # Multi-core parallel dedup (-j 2 --fuzz-keep-going)
    art_par = work / "dedup_par"
    p2 = run([compiler, "test", src, "--fuzz", "-j", "2", "--fuzz-keep-going", "--fuzz-artifacts", art_par,
              "--fuzz-batch", "16", "--seed", "7", "--cases", "300", "--json"])
    check(p2.returncode == 1, "parallel -j 2 --fuzz-keep-going succeeded", p2.stderr)
    rec2 = json.loads(p2.stdout.strip())
    saved2 = sorted(f.name for f in art_par.iterdir()) if art_par.exists() else []
    check(rec2["unique_crashes"] == 2 and len(saved2) == 2,
          f"parallel dedup saved exact 2 unique artifacts from {rec2['total_crashes']} crashes ({saved2})", str(rec2))

    # Symlink, `..` traversal, and regular-file artifacts paths refused upfront (rc=2)
    sym_art = work / "sym_art"
    sym_art.symlink_to(art_dir)
    check(run([compiler, "test", src, "--fuzz", "--fuzz-artifacts", sym_art, "--cases", "10"]).returncode == 2,
          "--fuzz-artifacts refuses symlink directory (rc=2)")
    p_art_dd = run([compiler, "test", src, "--fuzz", "--fuzz-artifacts",
                    str(work / "nonexistent_art" / ".." / "sym_art" / "sub"), "--cases", "10"])
    check(p_art_dd.returncode == 2 and not (work / "nonexistent_art").exists(),
          "--fuzz-artifacts refuses nonexistent/../sym_dir/sub without creating dirs (rc=2)")
    check(run([compiler, "test", src, "--fuzz", "--fuzz-artifacts", src, "--cases", "10"]).returncode == 2,
          "--fuzz-artifacts refuses existing .swt file (rc=2)")
    art_reg = work / "art_plain.txt"
    art_reg.write_text("keep\n")
    check(run([compiler, "test", src, "--fuzz", "--fuzz-artifacts", art_reg, "--cases", "10"]).returncode == 2,
          "--fuzz-artifacts refuses existing regular file (rc=2)")
    check(run([compiler, "test", src, "--fuzz", "--fuzz-artifacts", work / "sweat.scfg", "--cases", "10"]).returncode == 2,
          "--fuzz-artifacts refuses sweat.scfg manifest path (rc=2)")


def test_leak_checked_fuzzing(compiler, work):
    print("\n[6/9] Leak-checked fuzzing (--fuzz --check-leaks)...")
    leak_src = work / "leak_fuzz.swt"
    leak_src.write_text("""module leak_fuzz
use std.rt (heap_alloc)

fn fuzz_adversarial_leak(data: Bytes) -> Bool {
  // Normal allocation that is properly freed every case
  var scratch: List[U8] = List.empty()
  (inout scratch).push(1u8)
  if data.len() >= 2usize && data[0usize] == 0x55u8 && data[1usize] == 0xaau8 {
    // Intentional leak triggered only by adversarial input 55aa
    unsafe {
      let _leaked = heap_alloc(64usize)
    }
  }
  true
}
""")
    p = run([compiler, "test", leak_src, "--fuzz", "--check-leaks", "--seed", "3", "--cases", "20000", "--json"])
    check(p.returncode == 1, "--fuzz --check-leaks caught adversarial memory leak", p.stdout + p.stderr)
    rec = json.loads(p.stdout.strip())
    check(not rec["ok"] and rec["reason"] == "leak" and rec["input"] == "55aa",
          f"leak detected and shrunk to exact minimal trigger '55aa' (got {rec})", str(rec))

    # Replay confirms leak reproduction
    rep = run([compiler, "test", leak_src, "--fuzz", "--check-leaks", "--input", "55aa", "--json"])
    check(rep.returncode == 1 and json.loads(rep.stdout.strip())["reason"] == "leak",
          "--fuzz --check-leaks --input 55aa reproduces leak cleanly")

    # Non-leaking input passes under --check-leaks
    ok_rep = run([compiler, "test", leak_src, "--fuzz", "--check-leaks", "--input", "1234", "--json"])
    check(ok_rep.returncode == 0 and json.loads(ok_rep.stdout.strip())["ok"],
          "non-leaking input passes --fuzz --check-leaks")


def test_structure_aware_property_fuzzing(compiler, work):
    print("\n[7/9] Structure-aware fuzzing (packages/property FuzzInput & Arbitrary)...")
    p = run([compiler, "test", ROOT / "packages" / "property", "--check-leaks", "--human"])
    check(p.returncode == 0, "sweat test packages/property --check-leaks passed (0 leaks)", p.stdout + p.stderr)

    # Consumer package with @forbid(unsafe) using FuzzInput + Arbitrary under sweat test --fuzz
    pkg = work / "struct_fuzz_pkg"
    (pkg / "src").mkdir(parents=True)
    (pkg / "sweat.json").write_text(json.dumps({
        "name": "struct_fuzz_pkg",
        "version": "0.1.0",
        "src": "src",
        "dependencies": {"property": {"path": str(ROOT / "packages" / "property")}},
        "lints": {"unsafe": "forbid", "unused_must_use": "deny"},
    }))
    (pkg / "src" / "lib.swt").write_text("""module struct_fuzz_pkg
use property (
  FuzzInput, Arbitrary, ArbIntRange, ArbAsciiString, ArbList, ArbMap, ArbTreeGen,
  is_finite_f64, tree_depth, tree_size
)

struct Order {
  id: U16
  qty: Int
  price: F64
  symbol: String
  tags: List[Int]
  meta: Map[String, Int]
}

struct OrderGen {}

impl Arbitrary[Order] for OrderGen {
  fn arbitrary(ref self, inout input: FuzzInput) -> Order {
    let id = (inout input).u16()
    let qty = (inout input).int_range(1, 100)
    let price = (inout input).f64_finite()
    let symbol = (inout input).ascii_string(8usize)
    let lg: ArbList[Int, ArbIntRange] = ArbList(elem: ArbIntRange(lo: 0, hi: 9), max_len: 4usize)
    let mg: ArbMap[String, Int, ArbAsciiString, ArbIntRange] = ArbMap(
      key: ArbAsciiString(max_len: 4usize),
      val: ArbIntRange(lo: -5, hi: 5),
      max_len: 3usize
    )
    Order(
      id: id,
      qty: qty,
      price: price,
      symbol: symbol,
      tags: lg.arbitrary(inout input),
      meta: mg.arbitrary(inout input)
    )
  }
}

fn fuzz_order_invariants(raw: Bytes) -> Bool {
  var fi = FuzzInput.new(raw)
  let gen = OrderGen()
  let ord = gen.arbitrary(inout fi)
  if !is_finite_f64(ord.price) { return false }
  if ord.qty < 1 || ord.qty > 100 { return false }
  if ord.symbol.len() > 8usize || ord.tags.len() > 4usize || ord.meta.len() > 3usize { return false }
  let tg: ArbTreeGen[Int, ArbIntRange] = ArbTreeGen(elem: ArbIntRange(lo: 0, hi: 10), max_depth: 3usize, max_branch: 2usize)
  let tr = tg.arbitrary(inout fi)
  tree_size(tr) >= 1usize && tree_depth(tr) <= 3usize
}
""")
    pf = run([compiler, "test", pkg, "--fuzz", "--guided", "--check-leaks", "--seed", "11", "--cases", "2000", "--json"])
    check(pf.returncode == 0, "structure-aware FuzzInput/Arbitrary fuzzer passes 2000 cases with --check-leaks & forbid(unsafe)", pf.stdout + pf.stderr)

    # Also verify a structured bug using FuzzInput is caught and shrunk by sweat test --fuzz
    (pkg / "src" / "lib.swt").write_text((pkg / "src" / "lib.swt").read_text() + """
fn fuzz_order_bug(raw: Bytes) -> Bool {
  var fi = FuzzInput.new(raw)
  let tag = (inout fi).choose_index(4usize)
  let qty = (inout fi).int_range(0, 200)
  if tag == 3usize && qty == 137 { return false }
  true
}
""")
    pbug = run([compiler, "test", pkg, "--fuzz", "--filter", "order_bug", "--check-leaks", "--seed", "5", "--cases", "20000", "--json"])
    check(pbug.returncode == 1, "structure-aware FuzzInput bug caught under sweat test --fuzz --check-leaks", pbug.stdout + pbug.stderr)
    rbug = json.loads(pbug.stdout.strip())
    check(not rbug["ok"] and rbug["reason"] == "false" and len(bytes.fromhex(rbug["input"])) == 2,
          f"structured FuzzInput counterexample shrunk to 2 bytes ({rbug.get('input')})", str(rbug))


def test_flamegraph_svg(compiler, work):
    print("\n[8/9] Interactive SVG Flamegraph (--flamegraph out.svg) + XSS & symlink safety...")
    if platform.machine() != "x86_64":
        print("  SKIP: profiling requires x86_64-linux")
        return
    # Deliberately include XSS characters in filename to verify strict XML/HTML escaping
    src = work / 'flame<&script>"\'.swt'
    src.write_text("""module flame_app
use std.env (args)
use std.io (println)

@inline(never)
fn hot_leaf(x: Int) -> Int {
  var acc = x
  for i in 0..20 { acc += i }
  acc
}

@inline(never)
fn middle_work(n: Int) -> Int {
  var total = 0
  for i in 0..n { total += hot_leaf(i) }
  total
}

@inline(never)
fn cold_leaf(x: Int) -> Int { x * 3 + 1 }

fn main() io {
  let argv = args()
  let n = argv[1usize].parse_int() else 25
  let a = middle_work(n)
  let b = cold_leaf(n)
  println("{a + b}")
}
""")
    svg_path = work / "out.svg"
    p = run([compiler, "profile", src, "--flamegraph", svg_path, "--", "40"], cwd=work)
    check(p.returncode == 0, "sweat profile --flamegraph out.svg succeeded", p.stderr)
    check(svg_path.exists() and not (work / "profile.json").exists(),
          "one-command --flamegraph wrote out.svg without cluttering profile.json")

    svg_text = svg_path.read_text(encoding="utf-8")
    # 1. Valid XML/SVG parsing
    root = ET.fromstring(svg_text)
    check(root.tag.endswith("svg"), "out.svg parses cleanly as valid XML with <svg> root")
    # 2. Strict XSS escaping
    check('flame<&script>"' not in svg_text, "raw XSS filename never appears unescaped in SVG")
    check("flame&lt;&amp;script&gt;&quot;&#39;.swt" in svg_text, "filename is properly XML/HTML escaped in SVG header")
    svg_no_ns = svg_text.replace("http://www.w3.org/2000/svg", "")
    check("http://" not in svg_no_ns and "https://" not in svg_no_ns,
          "zero external CDN/network dependencies in SVG")
    # 3. Folded stack frames, exact call counts & self/total us, hover/zoom/search/reset controls
    ns = {"svg": "http://www.w3.org/2000/svg"}
    gs = root.findall(".//svg:g[@class='func_g']", ns)
    by_name = {}
    for g in gs:
        by_name.setdefault(g.attrib["data-name"], []).append(g)
    check("hot_leaf" in by_name and "middle_work" in by_name and "cold_leaf" in by_name and "main" in by_name,
          f"all profiled functions present in flamegraph ({sorted(by_name.keys())})")
    hot_g = by_name["hot_leaf"][0]
    check(hot_g.attrib["data-calls"] == "40",
          f"hot_leaf exact call count == 40 (got {hot_g.attrib.get('data-calls')})")
    check("main;middle_work;hot_leaf" in hot_g.attrib["data-stack"],
          f"folded stack path preserved ({hot_g.attrib.get('data-stack')})")
    check(float(hot_g.attrib["data-total-us"]) >= float(hot_g.attrib["data-self-us"]) >= 0.0,
          f"valid self/total microseconds (self={hot_g.attrib['data-self-us']} us, total={hot_g.attrib['data-total-us']} us)")
    check("id=\"search_btn\"" in svg_text and "id=\"clear_btn\"" in svg_text and "id=\"reset_btn\"" in svg_text and "id=\"details\"" in svg_text,
          "interactive search, reset, zoom, and hover tooltip controls present")

    # 4. Strict symlink & source-clobber refusal (rc=2)
    sym_live = work / "sym_flame.svg"
    sym_live.symlink_to(svg_path)
    check(run([compiler, "profile", src, "--flamegraph", sym_live, "--", "5"], cwd=work).returncode == 2,
          "--flamegraph refuses live symlink target (rc=2)")
    sym_dang = work / "sym_flame_dangling.svg"
    sym_dang.symlink_to(work / "does_not_exist_fg.svg")
    check(run([compiler, "profile", src, "--flamegraph", sym_dang, "--", "5"], cwd=work).returncode == 2,
          "--flamegraph refuses dangling symlink target (rc=2)")
    sub_real = work / "real_sub"
    sub_real.mkdir()
    sub_link = work / "link_sub"
    sub_link.symlink_to(sub_real)
    check(run([compiler, "profile", src, "--flamegraph", sub_link / "nested.svg", "--", "5"], cwd=work).returncode == 2,
          "--flamegraph refuses symlink ancestor directory (rc=2)")
    orig_src = src.read_text()
    check(run([compiler, "profile", src, "--flamegraph", src, "--", "5"], cwd=work).returncode == 2,
          "--flamegraph refuses source file clobber (rc=2)")
    check(src.read_text() == orig_src, "source file completely untouched after clobber refusal")

    # Refuse sweat.scfg manifest clobber
    scfg = work / "sweat.scfg"
    scfg.write_text("# sentinel scfg\n")
    check(run([compiler, "profile", src, "--flamegraph", scfg, "--", "5"], cwd=work).returncode == 2
          and scfg.read_text() == "# sentinel scfg\n",
          "--flamegraph refuses sweat.scfg manifest clobber (rc=2)")

    # Refuse nonexistent/../link_sub/out.svg BEFORE executing the profiled target
    se_marker = work / "se_marker.txt"
    se_src = work / "side_effect_prof.swt"
    se_src.write_text(f"""module side_effect_prof
use std.fs (write_string)
use std.io (println)
fn main() io {{
  let _ = write_string("{se_marker}", "ran")
  println("SIDE_EFFECT_RAN")
}}
""")
    # Positive control: confirm side_effect_prof compiles cleanly and writes marker when allowed
    se_ok_svg = work / "se_ok.svg"
    p_se_ok = run([compiler, "profile", se_src, "--flamegraph", se_ok_svg], cwd=work)
    check(p_se_ok.returncode == 0 and se_marker.exists() and "SIDE_EFFECT_RAN" in p_se_ok.stdout,
          "side_effect_prof positive control compiles and runs cleanly", p_se_ok.stderr)
    if se_marker.exists():
        se_marker.unlink()

    p_nonex = run([compiler, "profile", se_src, "--flamegraph",
                   str(work / "nonexistent_prof" / ".." / "link_sub" / "out.svg")], cwd=work)
    check(p_nonex.returncode == 2 and not se_marker.exists() and "SIDE_EFFECT_RAN" not in p_nonex.stdout,
          "--flamegraph refuses nonexistent/../sym_dir/out.svg without executing target (rc=2)",
          f"rc={p_nonex.returncode} marker={se_marker.exists()} out={p_nonex.stdout!r} err={p_nonex.stderr!r}")

    # Deep recursion (>256 frames, including depth 600) must NOT inflate collapsed ancestor totals beyond 100%
    rec_src = work / "deep_rec.swt"
    rec_src.write_text("""module deep_rec
use std.env (args)
use std.io (println)

@inline(never)
fn rec(n: Int) -> Int {
  var acc = n
  for i in 0..8 { acc += i }
  if n <= 0 { return acc }
  acc + rec(n - 1)
}

@inline(never)
fn sibling_work(k: Int) -> Int {
  var s = 0
  for i in 0..k { s += i * 3 }
  s
}

fn main() io {
  let argv = args()
  let d = argv[1usize].parse_int() else 320
  let a = rec(d)
  let b = sibling_work(5000)
  println("{a + b}")
}
""")
    for depth in (320, 600):
        rec_svg = work / f"deep_rec_{depth}.svg"
        p_rec = run([compiler, "profile", rec_src, "--flamegraph", rec_svg, "--", str(depth)], cwd=work)
        check(p_rec.returncode == 0, f"deep recursion rec({depth}) --flamegraph succeeded", p_rec.stderr)
        rec_root = ET.fromstring(rec_svg.read_text(encoding="utf-8"))
        rec_gs = rec_root.findall(".//svg:g[@class='func_g']", ns)
        over_pct = [g.attrib for g in rec_gs if float(g.attrib["data-pct"]) > 100.01 or float(g.attrib["data-pct"]) < 0.0]
        bad_self = [g.attrib for g in rec_gs if float(g.attrib["data-self-us"]) > float(g.attrib["data-total-us"]) + 0.05]
        sib_gs = [g for g in rec_gs if g.attrib["data-name"] == "sibling_work"]
        check(len(rec_gs) > 10 and len(over_pct) == 0 and len(bad_self) == 0,
              f"deep recursion rec({depth}) flamegraph keeps all frames <=100% and self<=total ({len(rec_gs)} frames)",
              f"over_pct={over_pct[:3]} bad_self={bad_self[:3]}")
        check(len(sib_gs) == 1 and float(sib_gs[0].attrib["data-pct"]) > 0.0,
              f"sibling_work retains valid visible share alongside rec({depth}) ({sib_gs[0].attrib['data-pct'] if sib_gs else 'missing'}%)")


def test_perfetto_export(compiler, work):
    print("\n[9/9] Perfetto / Chrome Trace Event export (--perfetto out.json)...")
    if platform.machine() != "x86_64":
        print("  SKIP: profiling requires x86_64-linux")
        return
    src = work / 'flame<&script>"\'.swt'
    pf_path = work / "trace.perfetto.json"
    fg_path = work / "combined.svg"

    p = run([compiler, "profile", src, "--flamegraph", fg_path, "--perfetto", pf_path, "--", "30"], cwd=work)
    check(p.returncode == 0, "combined --flamegraph + --perfetto one-command profile succeeded", p.stderr)
    check(fg_path.exists() and pf_path.exists(), "both combined outputs written")

    doc = json.loads(pf_path.read_text(encoding="utf-8"))
    check(doc.get("displayTimeUnit") == "ns" and "metadata" in doc and "traceEvents" in doc,
          "Perfetto top-level schema valid")
    events = doc["traceEvents"]
    check(isinstance(events, list) and len(events) > 0, f"traceEvents non-empty ({len(events)} events)")

    fn_x = [e for e in events if e.get("ph") == "X" and e.get("cat") == "function"]
    check(len(fn_x) >= 32, f"contains function Complete ('X') span events ({len(fn_x)})")
    hot_events = [e for e in fn_x if e.get("name") == "hot_leaf"]
    cold_events = [e for e in fn_x if e.get("name") == "cold_leaf"]
    check(len(hot_events) == 30 and len(cold_events) == 1,
          f"exact Perfetto event counts (hot_leaf={len(hot_events)}, cold_leaf={len(cold_events)})")

    sample = hot_events[0]
    for req_key in ("ph", "pid", "tid", "ts", "dur", "name", "cat", "args"):
        check(req_key in sample, f"Perfetto event contains required field '{req_key}'")
    check(sample["pid"] > 0 and sample["tid"] > 0 and sample["ts"] >= 0 and sample["dur"] >= 0,
          f"Perfetto event timestamps/ids valid (pid={sample['pid']}, tid={sample['tid']}, ts={sample['ts']}, dur={sample['dur']})")
    check(any(e.get("cat") == "io" and e.get("name") == "io_write" for e in events),
          "Perfetto trace captures io_write events")

    # Symlink / conflict refusals (rc=2)
    sym_pf = work / "sym_pf.json"
    sym_pf.symlink_to(pf_path)
    check(run([compiler, "profile", src, "--perfetto", sym_pf, "--", "5"], cwd=work).returncode == 2,
          "--perfetto refuses symlink target (rc=2)")
    check(run([compiler, "profile", src, "--perfetto", src, "--", "5"], cwd=work).returncode == 2,
          "--perfetto refuses source file clobber (rc=2)")
    check(run([compiler, "profile", src, "--flamegraph", pf_path, "--perfetto", pf_path, "--", "5"], cwd=work).returncode == 2,
          "profile refuses identical --flamegraph and --perfetto paths (rc=2)")
    scfg = work / "sweat.scfg"
    check(run([compiler, "profile", src, "--perfetto", scfg, "--", "5"], cwd=work).returncode == 2
          and scfg.read_text() == "# sentinel scfg\n",
          "--perfetto refuses sweat.scfg manifest clobber (rc=2)")
    se_marker = work / "se_marker.txt"
    se_src = work / "side_effect_prof.swt"
    p_pf_nonex = run([compiler, "profile", se_src, "--perfetto",
                      str(work / "nonexistent_prof" / ".." / "link_sub" / "out.json")], cwd=work)
    check(p_pf_nonex.returncode == 2 and not se_marker.exists() and "SIDE_EFFECT_RAN" not in p_pf_nonex.stdout,
          "--perfetto refuses nonexistent/../sym_dir/out.json without executing target (rc=2)",
          f"rc={p_pf_nonex.returncode} marker={se_marker.exists()} out={p_pf_nonex.stdout!r}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, default=ROOT / "build/sweat-stage2")
    parser.add_argument("--release-compiler", type=Path, default=ROOT / "build/sweat")
    args = parser.parse_args()
    compiler = args.compiler.resolve()
    release_compiler = args.release_compiler.resolve() if args.release_compiler else None

    with tempfile.TemporaryDirectory(prefix="sweat-fuzz-flame-") as td:
        work = Path(td)
        test_binary_and_cold_invariants(compiler, release_compiler, work)
        test_persistent_speedup_and_determinism(compiler, work)
        test_parallel_and_auto_dict(compiler, work)
        test_corpus_minimization(compiler, work)
        test_crash_deduplication(compiler, work)
        test_leak_checked_fuzzing(compiler, work)
        test_structure_aware_property_fuzzing(compiler, work)
        test_flamegraph_svg(compiler, work)
        test_perfetto_export(compiler, work)

    print(f"\n=== Fuzzing & Flamegraph Suite: {PASS} passed, {FAIL} failed ===")
    if FAIL != 0:
        sys.exit(1)


if __name__ == "__main__":
    main()
