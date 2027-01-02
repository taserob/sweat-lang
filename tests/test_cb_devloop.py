#!/usr/bin/env python3
"""Regression & soundness tests for CompilerBench incremental dev-loop optimization.

Verifies:
  1. Multi-module incremental `build --no-opt --incremental` + `test --no-opt --incremental`
     fast path (cold -> warm single-file edits -> still Tier-1 hit) produces exact runtime
     answers and achieves clear warm speedup.
  2. Stale-cache invalidation on direct constant mutations, mutated test assertions,
     and transitive dependency edits (`kit.swt` imported by all modules).
  3. Immediate detection of type errors, parse errors, and runtime OOB panics without
     poisoning the cache.
  4. Safe relinker edge cases & fallbacks: multi-function edits, function body growth
     (`code_len > old_sz`), interface/signature changes, closure edits (guarding against
     `_SW_clos_*` collisions), warning preservation (`L2211` never cached clean),
     and corrupt/truncated `dev/*.bin` snapshots.
  5. Test output format parity (`--json`, `--format junit`, `--format tap`) across cold,
     warm, and still incremental test runs.
   6. AArch64 cross-target incremental build (`--target aarch64-linux --no-opt --incremental`)
      produces valid zero-libc PIE ELF binaries across edits.
   7. Sparse relinks share a single verified base across edits and cache eviction.

Usage:
  python3 tests/test_cb_devloop.py --compiler ./build/sweat-stage2
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
from elf_checks import assert_zero_libc_pie  # noqa: E402
from test_cas_vcs import ref_blake3_hex  # noqa: E402

PASS = 0
FAIL = 0


def check(cond: bool, name: str, detail: str = "") -> None:
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  [PASS] {name}")
    else:
        FAIL += 1
        msg = f"  [FAIL] {name}"
        if detail:
            msg += f"\n         {detail}"
        print(msg)


def run_cmd(cmd: list[str], cwd: Path | None = None, timeout: int = 120) -> tuple[subprocess.CompletedProcess[str], float]:
    t0 = time.perf_counter()
    p = subprocess.run(
        [str(c) for c in cmd],
        cwd=str(cwd) if cwd else None,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=timeout,
    )
    dt_ms = (time.perf_counter() - t0) * 1000.0
    return p, dt_ms


def expected_job(idx: int, seed: int, steps: int, magic: int, mask: int = 0x7FFFFFFF) -> int:
    x = (seed + idx * 17) & mask
    for i in range(steps):
        x = ((x ^ (x >> 13)) * 1597334677) & mask
        x = ((x ^ (x >> 15)) + (i ^ magic)) & mask
    return x


def write_job_module(pkg: Path, idx: int, magic: int) -> None:
    src = (
        f"module benchpkg.jobs.j{idx:02d}\n"
        f"use benchpkg.kit (MASK, mix_step)\n\n"
        f"pub fn helper(v: Int) -> Int {{\n"
        f"  (v ^ {idx * 13 + 7}) & MASK\n"
        f"}}\n\n"
        f"pub fn run(seed: Int, steps: Int) -> Int {{\n"
        f"  var x = (seed + {idx * 17}) & MASK\n"
        f"  for i in steps {{\n"
        f"    x = mix_step(x, i ^ {magic})\n"
        f"  }}\n"
        f"  x\n"
        f"}}\n"
    )
    (pkg / "src" / "jobs" / f"j{idx:02d}.swt").write_text(src)


def write_job_test(pkg: Path, idx: int, magic: int, mask: int = 0x7FFFFFFF) -> None:
    want = expected_job(idx, 12345, 32, magic, mask)
    src = (
        f"module benchpkg.jobs.j{idx:02d}_test\n"
        f"use benchpkg.jobs.j{idx:02d} (run)\n\n"
        f'test "j{idx:02d} answer" {{\n'
        f"  assert(run(12345, 32) == {want})\n"
        f"}}\n"
    )
    (pkg / "src" / "jobs" / f"j{idx:02d}_test.swt").write_text(src)


def make_devloop_package(root: Path, n_jobs: int = 12, magics: list[int] | None = None) -> tuple[Path, list[int]]:
    if magics is None:
        magics = [2654435761 + i * 101 for i in range(n_jobs)]
    pkg = root / "benchpkg"
    (pkg / "src" / "jobs").mkdir(parents=True, exist_ok=True)
    (pkg / "sweat.json").write_text(
        json.dumps(
            {
                "name": "benchpkg",
                "version": "0.1.0",
                "entry": "src/main.swt",
            },
            indent=2,
        )
        + "\n"
    )
    (pkg / "src" / "kit.swt").write_text(
        "module benchpkg.kit\n\n"
        "pub const MASK: Int = 2147483647\n\n"
        "pub fn mix_step(x: Int, salt: Int) -> Int {\n"
        "  let a = ((x ^ (x >> 13)) * 1597334677) & MASK\n"
        "  ((a ^ (a >> 15)) + salt) & MASK\n"
        "}\n"
    )
    for i in range(n_jobs):
        write_job_module(pkg, i, magics[i])
        write_job_test(pkg, i, magics[i])

    imports = [f"use benchpkg.jobs.j{i:02d} (run as run_{i:02d}, helper as help_{i:02d})" for i in range(n_jobs)]
    calls = [f"  total = (total + run_{i:02d}(12345, 32) + help_{i:02d}({i})) & MASK" for i in range(n_jobs)]
    main_src = (
        "module benchpkg.main\n"
        "use std.io (println)\n"
        "use benchpkg.kit (MASK)\n"
        + "\n".join(imports)
        + "\n\n"
        + "fn main() io {\n"
        + "  var total = 0\n"
        + "\n".join(calls)
        + "\n"
        + '  println("{total}")\n'
        + "}\n"
    )
    (pkg / "src" / "main.swt").write_text(main_src)
    return pkg, magics


def expected_total(magics: list[int], mask: int = 0x7FFFFFFF) -> int:
    total = 0
    for i, m in enumerate(magics):
        h = (i ^ (i * 13 + 7)) & mask
        total = (total + expected_job(i, 12345, 32, m, mask) + h) & mask
    return total


def check_relink_records(compiler: str, pkg: Path) -> None:
    """Retain and replay ordinary edits, then verify recovery from damaged cache files."""
    src = pkg / "src"
    src.mkdir(parents=True)
    (pkg / "sweat.json").write_text('{"name":"sample","version":"0.0.1"}\n')
    (src / "main.swt").write_text(
        "module sample.main\nuse sample.a (add)\nuse sample.b (value)\nuse std.io (println)\n"
        'fn main() io { let v = add(value()); println("{v}") }\n'
    )
    cache, out = pkg / "cache", pkg / "sample"
    cmd = [compiler, "build", ".", "--no-opt", "--incremental", "--cache-dir", str(cache), "-o", str(out)]

    def build(x: int, y: int, label: str, hit: bool = False) -> bytes:
        (src / "a.swt").write_text(f"module sample.a\npub fn add(n: Int) -> Int {{ n + {x} }}\n")
        (src / "b.swt").write_text(f"module sample.b\npub fn value() -> Int {{ {y} }}\n")
        out.unlink(missing_ok=True)
        r = subprocess.run(cmd, cwd=pkg, env={**os.environ, "SWEAT_CACHE_TRACE": "1"},
                           capture_output=True, text=True, timeout=120)
        if r.returncode or not out.is_file():
            check(False, label, r.stderr)
            return b""
        result, _ = run_cmd([out], cwd=pkg)
        raw_hit = "cache hit " in r.stderr and "cache hit ast " not in r.stderr
        check(raw_hit == hit and result.returncode == 0 and result.stdout.strip() == str(x + y),
              label, r.stderr + result.stdout + result.stderr)
        return out.read_bytes()

    base_bytes = build(123, 332, "cold relink fixture")
    objects = cache / "obj"
    base, = objects.glob("*.bin")
    first = build(124, 332, "edit in first module")
    old, = set(objects.glob("*.bin")) - {base}
    second = build(124, 333, "edit in second module retains the first edit")
    latest, = set(objects.glob("*.bin")) - {base, old}
    header = b"SWDELTA1" + base.stem.encode() + base.with_suffix(".b3").read_bytes()
    delta = latest.read_bytes()
    check(all(p.stat().st_size < len(base_bytes) // 2 and p.read_bytes().startswith(header)
              for p in (old, latest)), "two compact deltas reference the original complete ELF")
    check(build(124, 332, "historical edit raw hit", True) == first, "historical ELF restored byte for byte")
    old.unlink()
    old.with_suffix(".b3").unlink()
    check(build(124, 333, "raw hit after earlier edit eviction", True) == second,
          "single-hop reconstruction is byte exact")

    # Recompute the ordinary record checksum for malformed records too: these
    # must fail in the decoder, independently of the outer integrity check.
    def replace(path: Path, data: bytes) -> None:
        path.write_bytes(data)
        path.with_suffix(".b3").write_text(ref_blake3_hex((path.stem + ref_blake3_hex(data)).encode()))

    saved = pkg / "saved"
    shutil.copytree(cache, saved)
    for label, damage in [
        ("missing base", lambda: base.unlink()),
        ("corrupt base", lambda: base.write_bytes(base_bytes[:-1])),
        ("replaced base with valid checksum", lambda: replace(base, first)),
        ("base replaced with another delta", lambda: replace(base, delta)),
        ("corrupt delta", lambda: latest.write_bytes(delta[:-1])),
        ("short header", lambda: replace(latest, header[:-1])),
        ("partial offset", lambda: replace(latest, header + b"\0")),
        ("partial block", lambda: replace(latest, delta[:-1])),
        ("unaligned offset", lambda: replace(latest, header + b"\1\0\0\0" + bytes(512))),
        ("out-of-range offset", lambda: replace(latest, header + b"\0\xfe\xff\xff" + bytes(512))),
        ("duplicate block", lambda: replace(latest, delta + delta[len(header):])),
        ("invalid base key", lambda: replace(latest, delta[:8] + b"/" + delta[9:])),
    ]:
        shutil.rmtree(cache)
        shutil.copytree(saved, cache)
        damage()
        build(124, 333, f"{label} triggers a correct rebuild")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", default=str(ROOT / "build" / "sweat-stage2"))
    args = ap.parse_args()
    compiler = str(Path(args.compiler).resolve())
    assert Path(compiler).exists(), f"compiler not found: {compiler}"

    with tempfile.TemporaryDirectory(prefix="sweat_cb_devloop_") as td:
        tmp = Path(td)
        check_relink_records(compiler, tmp / "relink")
        n_jobs = 12
        pkg, magics = make_devloop_package(tmp, n_jobs=n_jobs)
        cache_dir = pkg / "build" / "cache"
        out_bin = pkg / "build" / "dev" / "benchpkg"
        out_bin.parent.mkdir(parents=True, exist_ok=True)

        bcmd = [compiler, "build", ".", "--no-opt", "--incremental", "--cache-dir", str(cache_dir), "-o", str(out_bin)]
        tcmd = [compiler, "test", ".", "--no-opt", "--incremental", "--cache-dir", str(cache_dir)]

        print("=== 1. Cold -> Warm Single-File Edits -> Still Tier-1 Hit ===")
        p_cb, cb_ms = run_cmd(bcmd, cwd=pkg)
        check(p_cb.returncode == 0, f"cold build succeeds ({cb_ms:.1f} ms)", p_cb.stderr)
        ok_elf, elf_err = assert_zero_libc_pie(out_bin)
        check(ok_elf, "cold build produces valid zero-libc PIE", elf_err)
        p_run, _ = run_cmd([str(out_bin)], cwd=pkg)
        check(
            p_run.returncode == 0 and p_run.stdout.strip() == str(expected_total(magics)),
            "cold binary outputs exact expected sum",
            f"got={p_run.stdout!r} want={expected_total(magics)}",
        )
        p_ct, ct_ms = run_cmd(tcmd, cwd=pkg)
        check(
            p_ct.returncode == 0 and f"{n_jobs} passed; 0 failed" in p_ct.stdout,
            f"cold test succeeds ({ct_ms:.1f} ms, {n_jobs}/{n_jobs})",
            p_ct.stdout + "\n" + p_ct.stderr,
        )
        dev_snaps = list((cache_dir / "dev").glob("*.bin")) if (cache_dir / "dev").exists() else []
        check(len(dev_snaps) >= 2, f"dev snapshots written ({len(dev_snaps)} files)")

        warm_b_ms: list[float] = []
        warm_t_ms: list[float] = []
        for step in range(1, 6):
            magics[3] = 2654435761 + 3 * 101 + step * 8
            write_job_module(pkg, 3, magics[3])
            write_job_test(pkg, 3, magics[3])
            pb, bms = run_cmd(bcmd, cwd=pkg)
            warm_b_ms.append(bms)
            check(pb.returncode == 0, f"warm edit #{step} build succeeds ({bms:.1f} ms)", pb.stderr)
            check("cache hit" not in pb.stderr.lower(), f"warm edit #{step} does not falsely log cache hit", pb.stderr)
            pr, _ = run_cmd([str(out_bin)], cwd=pkg)
            check(
                pr.returncode == 0 and pr.stdout.strip() == str(expected_total(magics)),
                f"warm edit #{step} binary matches oracle",
                f"got={pr.stdout!r} want={expected_total(magics)}",
            )
            pt, tms = run_cmd(tcmd, cwd=pkg)
            warm_t_ms.append(tms)
            check(
                pt.returncode == 0 and f"{n_jobs} passed; 0 failed" in pt.stdout,
                f"warm edit #{step} test passes all {n_jobs} ({tms:.1f} ms)",
                pt.stdout + "\n" + pt.stderr,
            )

        med_wb = sorted(warm_b_ms)[len(warm_b_ms) // 2]
        med_wt = sorted(warm_t_ms)[len(warm_t_ms) // 2]
        check(
            med_wb < cb_ms * 0.65,
            f"warm build speedup verified (cold={cb_ms:.1f} ms -> warm_med={med_wb:.1f} ms)",
        )
        check(
            med_wt < ct_ms * 0.65,
            f"warm test speedup verified (cold={ct_ms:.1f} ms -> warm_med={med_wt:.1f} ms)",
        )

        # Still (no edit) -> Tier-1 raw hit
        p_sb, sb_ms = run_cmd(bcmd, cwd=pkg)
        p_st, st_ms = run_cmd(tcmd, cwd=pkg)
        check(p_sb.returncode == 0 and p_st.returncode == 0, f"still build ({sb_ms:.1f} ms) + test ({st_ms:.1f} ms) succeed")
        check(f"{n_jobs} passed; 0 failed" in p_st.stdout, "still test replays all tests", p_st.stdout)

        print("\n=== 2. Stale-Cache Invalidation (Direct, Mutated Test, Transitive) ===")
        # 2a. Mutate j03 constant WITHOUT updating j03_test -> test MUST fail, build MUST reflect new sum
        saved_m3 = magics[3]
        magics[3] = saved_m3 + 77
        write_job_module(pkg, 3, magics[3])
        p_mt, _ = run_cmd(tcmd, cwd=pkg)
        check(p_mt.returncode != 0, "mutated j03 without test update fails `test --incremental`")
        p_mb, _ = run_cmd(bcmd, cwd=pkg)
        p_mr, _ = run_cmd([str(out_bin)], cwd=pkg)
        check(
            p_mb.returncode == 0 and p_mr.returncode == 0 and p_mr.stdout.strip() == str(expected_total(magics)),
            "mutated j03 build produces new oracle value",
            f"got={p_mr.stdout!r} want={expected_total(magics)}",
        )
        # Restore j03
        magics[3] = saved_m3
        write_job_module(pkg, 3, magics[3])
        p_ok, _ = run_cmd(tcmd, cwd=pkg)
        check(p_ok.returncode == 0, "restored j03 passes tests again")

        # 2b. Mutate an untouched test file (j07_test.swt) -> MUST fail
        j07_test_path = pkg / "src" / "jobs" / "j07_test.swt"
        j07_test_orig = j07_test_path.read_text()
        j07_test_path.write_text(
            'module benchpkg.jobs.j07_test\n'
            'use benchpkg.jobs.j07 (run)\n\n'
            'test "j07 answer" {\n'
            '  assert(run(12345, 32) == -1)\n'
            '}\n'
        )
        p_badt, _ = run_cmd(tcmd, cwd=pkg)
        check(p_badt.returncode != 0, "mutated assertion in j07_test.swt fails `test --incremental`")
        j07_test_path.write_text(j07_test_orig)
        p_goodt, _ = run_cmd(tcmd, cwd=pkg)
        check(p_goodt.returncode == 0, "restored j07_test.swt passes again")

        # 2c. Transitive dependency edit: edit kit.swt MASK -> invalidates ALL jobs & tests!
        kit_path = pkg / "src" / "kit.swt"
        kit_orig = kit_path.read_text()
        new_mask = 0x3FFFFFFF
        kit_path.write_text(kit_orig.replace("2147483647", str(new_mask)))
        p_kt, _ = run_cmd(tcmd, cwd=pkg)
        check(p_kt.returncode != 0, "transitive edit to kit.swt invalidates and fails dependent tests")
        p_kb, _ = run_cmd(bcmd, cwd=pkg)
        p_kr, _ = run_cmd([str(out_bin)], cwd=pkg)
        check(
            p_kb.returncode == 0 and p_kr.returncode == 0 and p_kr.stdout.strip() == str(expected_total(magics, new_mask)),
            "transitive edit to kit.swt rebuilds exact new sum across all 12 jobs",
            f"got={p_kr.stdout!r} want={expected_total(magics, new_mask)}",
        )
        kit_path.write_text(kit_orig)
        p_kb2, _ = run_cmd(bcmd, cwd=pkg)
        p_kt2, _ = run_cmd(tcmd, cwd=pkg)
        check(p_kb2.returncode == 0 and p_kt2.returncode == 0, "restored kit.swt recovers cleanly")

        print("\n=== 3. Type Errors, Parse Errors & Runtime OOB Panic Detection ===")
        j05_path = pkg / "src" / "jobs" / "j05.swt"
        j05_orig = j05_path.read_text()
        # Type error (`broken/types`-style)
        j05_path.write_text(
            'module benchpkg.jobs.j05\n'
            'use benchpkg.kit (MASK, mix_step)\n'
            'pub fn helper(v: Int) -> Int { v }\n'
            'pub fn run(seed: Int, steps: Int) -> Int { "not_an_int" }\n'
        )
        p_teb, _ = run_cmd(bcmd, cwd=pkg)
        p_tet, _ = run_cmd(tcmd, cwd=pkg)
        check(p_teb.returncode != 0, "type error in j05.swt rejected by `build --incremental`")
        check(p_tet.returncode != 0, "type error in j05.swt rejected by `test --incremental`")

        # Parse error
        j05_path.write_text("module benchpkg.jobs.j05\npub fn run( -> {\n")
        p_peb, _ = run_cmd(bcmd, cwd=pkg)
        p_pet, _ = run_cmd(tcmd, cwd=pkg)
        check(p_peb.returncode != 0 and p_pet.returncode != 0, "syntax error rejected by both build and test")

        # Restore j05
        j05_path.write_text(j05_orig)
        p_rec_b, _ = run_cmd(bcmd, cwd=pkg)
        p_rec_t, _ = run_cmd(tcmd, cwd=pkg)
        check(p_rec_b.returncode == 0 and p_rec_t.returncode == 0, "clean recovery after type/syntax errors")

        # Runtime OOB panic (`broken/memory`-style)
        j04_path = pkg / "src" / "jobs" / "j04.swt"
        j04_orig = j04_path.read_text()
        j04_path.write_text(
            "module benchpkg.jobs.j04\n"
            "use benchpkg.kit (MASK, mix_step)\n"
            "pub fn helper(v: Int) -> Int { (v ^ 59) & MASK }\n"
            "pub fn run(seed: Int, steps: Int) -> Int {\n"
            "  var arr: [Int; 4] = [1, 2, 3, 4]\n"
            "  let idx = if steps > 0 { 10usize } else { 0usize }\n"
            "  arr[idx] + seed\n"
            "}\n"
        )
        p_oobt, _ = run_cmd(tcmd, cwd=pkg)
        check(p_oobt.returncode != 0, "runtime OOB panic in j04.swt caught by `test --incremental`")
        p_oobb, _ = run_cmd(bcmd, cwd=pkg)
        p_oobr, _ = run_cmd([str(out_bin)], cwd=pkg)
        check(p_oobb.returncode == 0 and p_oobr.returncode != 0, "runtime OOB panic traps in built binary")
        j04_path.write_text(j04_orig)
        check(run_cmd(bcmd, cwd=pkg)[0].returncode == 0 and run_cmd(tcmd, cwd=pkg)[0].returncode == 0, "OOB recovery clean")

        print("\n=== 4. Relinker Edge Cases & Sound Fallbacks ===")
        # 4a. Multi-function edit in one file (edit BOTH helper and run in j02.swt, with run calling helper!)
        j02_path = pkg / "src" / "jobs" / "j02.swt"
        j02_orig = j02_path.read_text()
        j02_path.write_text(
            "module benchpkg.jobs.j02\n"
            "use benchpkg.kit (MASK, mix_step)\n\n"
            "pub fn helper(v: Int) -> Int {\n"
            "  (v + 99) & MASK\n"
            "}\n\n"
            "pub fn run(seed: Int, steps: Int) -> Int {\n"
            "  var x = helper(seed)\n"
            "  for i in steps {\n"
            "    x = mix_step(x, i ^ 1234567)\n"
            "  }\n"
            "  x\n"
            "}\n"
        )
        p_mf, _ = run_cmd(bcmd, cwd=pkg)
        p_mfr, _ = run_cmd([str(out_bin)], cwd=pkg)
        # Compute expected sum for modified j02
        x2 = (12345 + 99) & 0x7FFFFFFF
        for i in range(32):
            x2 = ((x2 ^ (x2 >> 13)) * 1597334677) & 0x7FFFFFFF
            x2 = ((x2 ^ (x2 >> 15)) + (i ^ 1234567)) & 0x7FFFFFFF
        want_mf = 0
        for i, m in enumerate(magics):
            if i == 2:
                want_mf = (want_mf + x2 + ((2 + 99) & 0x7FFFFFFF)) & 0x7FFFFFFF
            else:
                want_mf = (want_mf + expected_job(i, 12345, 32, m) + ((i ^ (i * 13 + 7)) & 0x7FFFFFFF)) & 0x7FFFFFFF
        check(
            p_mf.returncode == 0 and p_mfr.returncode == 0 and p_mfr.stdout.strip() == str(want_mf),
            "multi-function simultaneous edit (run calling edited helper) relinks accurately",
            f"got={p_mfr.stdout!r} want={want_mf}",
        )
        j02_path.write_text(j02_orig)
        check(run_cmd(bcmd, cwd=pkg)[0].returncode == 0, "multi-fn restore succeeds")

        # 4b. Function body growth (`code_len > old_sz`) -> clean fallback
        j03_path = pkg / "src" / "jobs" / "j03.swt"
        j03_orig = j03_path.read_text()
        extra_ops = "\n".join(f"  x = (x + {k * 3 + 1}) & MASK" for k in range(40))
        j03_path.write_text(
            "module benchpkg.jobs.j03\n"
            "use benchpkg.kit (MASK, mix_step)\n"
            "pub fn helper(v: Int) -> Int { (v ^ 46) & MASK }\n"
            "pub fn run(seed: Int, steps: Int) -> Int {\n"
            "  var x = (seed + 51) & MASK\n"
            + extra_ops
            + "\n  x + steps\n"
            "}\n"
        )
        p_gr, _ = run_cmd(bcmd, cwd=pkg)
        p_grr, _ = run_cmd([str(out_bin)], cwd=pkg)
        x3 = (12345 + 51) & 0x7FFFFFFF
        for k in range(40):
            x3 = (x3 + k * 3 + 1) & 0x7FFFFFFF
        x3 += 32
        want_gr = 0
        for i, m in enumerate(magics):
            h = (i ^ (i * 13 + 7)) & 0x7FFFFFFF
            want_gr = (want_gr + (x3 if i == 3 else expected_job(i, 12345, 32, m)) + h) & 0x7FFFFFFF
        check(
            p_gr.returncode == 0 and p_grr.returncode == 0 and p_grr.stdout.strip() == str(want_gr),
            "function growth past old_sz falls back cleanly and produces exact sum",
            f"got={p_grr.stdout!r} want={want_gr}",
        )

        # 4c. Closure inside edited function (with another closure in j00 so _SW_clos_0 exists in base_elf!)
        j00_path = pkg / "src" / "jobs" / "j00.swt"
        j00_orig = j00_path.read_text()
        j00_path.write_text(
            "module benchpkg.jobs.j00\n"
            "use benchpkg.kit (MASK, mix_step)\n"
            "pub fn helper(v: Int) -> Int {\n"
            "  let g = fn(z: Int) -> Int { (z ^ 7) & MASK }\n"
            "  g(v)\n"
            "}\n"
            "pub fn run(seed: Int, steps: Int) -> Int {\n"
            "  var x = seed & MASK\n"
            "  for i in steps { x = mix_step(x, i ^ " + str(magics[0]) + ") }\n"
            "  x\n"
            "}\n"
        )
        check(run_cmd(bcmd, cwd=pkg)[0].returncode == 0, "base build with _SW_clos_0 in j00 succeeds")
        j03_path.write_text(
            "module benchpkg.jobs.j03\n"
            "use benchpkg.kit (MASK, mix_step)\n"
            "pub fn helper(v: Int) -> Int { (v ^ 46) & MASK }\n"
            "pub fn run(seed: Int, steps: Int) -> Int {\n"
            "  let f = fn(a: Int) -> Int { (a * 3 + 11) & MASK }\n"
            "  f(seed + steps)\n"
            "}\n"
        )
        p_cl1, _ = run_cmd(bcmd, cwd=pkg)
        p_clr1, _ = run_cmd([str(out_bin)], cwd=pkg)
        x_cl1 = ((12345 + 32) * 3 + 11) & 0x7FFFFFFF
        want_cl1 = (expected_total(magics) - expected_job(3, 12345, 32, magics[3]) + x_cl1) & 0x7FFFFFFF
        check(
            p_cl1.returncode == 0 and p_clr1.returncode == 0 and p_clr1.stdout.strip() == str(want_cl1),
            "closure edit #1 does not collide with j00 _SW_clos_0 and produces exact value",
            f"rc={p_cl1.returncode} err={p_cl1.stderr!r} got={p_clr1.stdout!r} want={want_cl1}",
        )
        j03_path.write_text(
            "module benchpkg.jobs.j03\n"
            "use benchpkg.kit (MASK, mix_step)\n"
            "pub fn helper(v: Int) -> Int { (v ^ 46) & MASK }\n"
            "pub fn run(seed: Int, steps: Int) -> Int {\n"
            "  let f = fn(a: Int) -> Int { (a * 5 + 29) & MASK }\n"
            "  f(seed + steps)\n"
            "}\n"
        )
        p_cl2, _ = run_cmd(bcmd, cwd=pkg)
        p_clr2, _ = run_cmd([str(out_bin)], cwd=pkg)
        x_cl2 = ((12345 + 32) * 5 + 29) & 0x7FFFFFFF
        want_cl2 = (expected_total(magics) - expected_job(3, 12345, 32, magics[3]) + x_cl2) & 0x7FFFFFFF
        check(
            p_cl2.returncode == 0 and p_clr2.returncode == 0 and p_clr2.stdout.strip() == str(want_cl2),
            "closure body edit #2 falls back safely and produces exact value",
            f"rc={p_cl2.returncode} err={p_cl2.stderr!r} got={p_clr2.stdout!r} want={want_cl2}",
        )
        j00_path.write_text(j00_orig)

        # 4d. Signature change -> cross-module caller error caught!
        j03_path.write_text(
            "module benchpkg.jobs.j03\n"
            "use benchpkg.kit (MASK, mix_step)\n"
            "pub fn helper(v: Int) -> Int { (v ^ 46) & MASK }\n"
            "pub fn run(seed: Int, steps: Int, extra: Int) -> Int { seed + steps + extra }\n"
        )
        p_sig, _ = run_cmd(bcmd, cwd=pkg)
        check(p_sig.returncode != 0, "signature change triggers full check and catches caller arity mismatch")
        j03_path.write_text(j03_orig)
        check(run_cmd(bcmd, cwd=pkg)[0].returncode == 0 and run_cmd(tcmd, cwd=pkg)[0].returncode == 0, "restore after signature change clean")

        # 4e. Warning-producing edit (`L2211` unused binding) must NOT be cached clean
        j06_path = pkg / "src" / "jobs" / "j06.swt"
        j06_orig = j06_path.read_text()
        j06_path.write_text(j06_orig.replace("var x =", "let unused_var = 42\n  var x ="))
        p_w1, _ = run_cmd(tcmd, cwd=pkg)
        p_w2, _ = run_cmd(tcmd, cwd=pkg)
        check(
            p_w1.returncode == 0 and p_w2.returncode == 0 and "L2211" in p_w1.stderr and "L2211" in p_w2.stderr,
            "warning-producing edit emits L2211 on repeated test runs (never cached clean)",
            f"run1={p_w1.stderr!r}\nrun2={p_w2.stderr!r}",
        )
        j06_path.write_text(j06_orig)
        check(run_cmd(tcmd, cwd=pkg)[0].returncode == 0, "warning cleanup restores clean tests")

        # 4f. Corrupt / truncated `dev/*.bin` snapshots safely fall back
        for sf in (cache_dir / "dev").glob("*.bin"):
            sf.write_bytes(b"SWDV\x01\x00\x00\x00CORRUPT")
        p_cb_cor, _ = run_cmd(bcmd, cwd=pkg)
        p_ct_cor, _ = run_cmd(tcmd, cwd=pkg)
        p_cr_cor, _ = run_cmd([str(out_bin)], cwd=pkg)
        check(
            p_cb_cor.returncode == 0 and p_ct_cor.returncode == 0 and p_cr_cor.stdout.strip() == str(expected_total(magics)),
            "corrupt dev/*.bin snapshots cleanly ignored with full fallback",
        )

        # 4g. Module-private inherent impl on non-local concrete type (e.g. `impl Bytes`)
        #     must allow dev snapshots + incremental relink, while `pub` or colliding
        #     methods on non-local types must fall back cleanly.
        nl_cache = pkg / "build" / "nl-cache"
        nl_bcmd = [
            compiler, "build", ".", "--no-opt", "--incremental",
            "--cache-dir", str(nl_cache), "-o", str(out_bin),
        ]
        nl_tcmd = [
            compiler, "test", ".", "--no-opt", "--incremental",
            "--cache-dir", str(nl_cache),
        ]
        j03_nl_base = (
            "module benchpkg.jobs.j03\n"
            "use std.rt (to_int)\n"
            "use benchpkg.kit (MASK)\n"
            "impl Bytes {\n"
            "  fn bump_val(self, k: Int) -> Int {\n"
            "    (to_int(self.len()) + k + 17) & MASK\n"
            "  }\n"
            "}\n"
            "pub fn helper(v: Int) -> Int { (v ^ 46) & MASK }\n"
            "pub fn run(seed: Int, steps: Int) -> Int {\n"
            "  let b: Bytes = [1u8, 2u8, 3u8]\n"
            "  b.bump_val(seed + steps)\n"
            "}\n"
        )
        j03_path.write_text(j03_nl_base)
        p_nl1, _ = run_cmd(nl_bcmd, cwd=pkg)
        p_nlr1, _ = run_cmd([str(out_bin)], cwd=pkg)
        x_nl1 = (3 + 12345 + 32 + 17) & 0x7FFFFFFF
        want_nl1 = (expected_total(magics) - expected_job(3, 12345, 32, magics[3]) + x_nl1) & 0x7FFFFFFF
        nl_snaps = list((nl_cache / "dev").glob("b-*.bin")) if (nl_cache / "dev").is_dir() else []
        check(
            p_nl1.returncode == 0 and p_nlr1.returncode == 0 and p_nlr1.stdout.strip() == str(want_nl1) and len(nl_snaps) >= 1,
            "private non-local `impl Bytes` saves dev build snapshot and runs cleanly",
            f"rc={p_nl1.returncode} err={p_nl1.stderr!r} got={p_nlr1.stdout!r} want={want_nl1} snaps={len(nl_snaps)}",
        )
        # Editing a regular fn in the same file (while private non-local `impl Bytes` is present)
        # must hit incremental SWDELTA1 relink!
        j03_path.write_text(j03_nl_base.replace("v ^ 46", "v ^ 47"))
        p_nl_fn, _ = run_cmd(nl_bcmd, cwd=pkg)
        p_nl_fnr, _ = run_cmd([str(out_bin)], cwd=pkg)
        want_nl_fn = (want_nl1 - (3 ^ 46) + (3 ^ 47)) & 0x7FFFFFFF
        deltas = [p for p in (nl_cache / "obj").glob("*.bin") if p.read_bytes().startswith(b"SWDELTA1")]
        check(
            p_nl_fn.returncode == 0 and p_nl_fnr.returncode == 0 and p_nl_fnr.stdout.strip() == str(want_nl_fn) and len(deltas) >= 1,
            "editing fn alongside private non-local `impl Bytes` hits incremental SWDELTA1 relink",
            f"rc={p_nl_fn.returncode} err={p_nl_fn.stderr!r} got={p_nl_fnr.stdout!r} want={want_nl_fn} deltas={len(deltas)}",
        )
        # Body edit to the private non-local impl method itself must invalidate and produce exact updated output
        j03_path.write_text(j03_nl_base.replace("+ 17)", "+ 29)"))
        p_nl2, _ = run_cmd(nl_bcmd, cwd=pkg)
        p_nlr2, _ = run_cmd([str(out_bin)], cwd=pkg)
        x_nl2 = (3 + 12345 + 32 + 29) & 0x7FFFFFFF
        want_nl2 = (expected_total(magics) - expected_job(3, 12345, 32, magics[3]) + x_nl2) & 0x7FFFFFFF
        check(
            p_nl2.returncode == 0 and p_nlr2.returncode == 0 and p_nlr2.stdout.strip() == str(want_nl2),
            "editing private non-local `impl Bytes` method body invalidates cleanly and produces exact output",
            f"rc={p_nl2.returncode} err={p_nl2.stderr!r} got={p_nlr2.stdout!r} want={want_nl2}",
        )
        # Promoting the non-local impl method to `pub` must decline snapshot & fall back cleanly
        nl_pub_cache = pkg / "build" / "nl-pub-cache"
        nl_pub_bcmd = [
            compiler, "build", ".", "--no-opt", "--incremental",
            "--cache-dir", str(nl_pub_cache), "-o", str(out_bin),
        ]
        j03_path.write_text(j03_nl_base.replace("  fn bump_val(", "  pub fn bump_val(").replace("+ 17)", "+ 41)"))
        p_nlp, _ = run_cmd(nl_pub_bcmd, cwd=pkg)
        p_nlpr, _ = run_cmd([str(out_bin)], cwd=pkg)
        x_nlp = (3 + 12345 + 32 + 41) & 0x7FFFFFFF
        want_nlp = (expected_total(magics) - expected_job(3, 12345, 32, magics[3]) + x_nlp) & 0x7FFFFFFF
        pub_snaps = list((nl_pub_cache / "dev").glob("b-*.bin")) if (nl_pub_cache / "dev").is_dir() else []
        check(
            p_nlp.returncode == 0 and p_nlpr.returncode == 0 and p_nlpr.stdout.strip() == str(want_nlp) and len(pub_snaps) == 0,
            "`pub` non-local `impl Bytes` declines dev snapshot and falls back cleanly",
            f"rc={p_nlp.returncode} err={p_nlp.stderr!r} got={p_nlpr.stdout!r} want={want_nlp} snaps={len(pub_snaps)}",
        )
        # Reserved/colliding method name (`len`) on non-local `impl Bytes` must decline snapshot cleanly
        nl_col_cache = pkg / "build" / "nl-col-cache"
        nl_col_bcmd = [
            compiler, "build", ".", "--no-opt", "--incremental",
            "--cache-dir", str(nl_col_cache), "-o", str(out_bin),
        ]
        j03_path.write_text(j03_nl_base.replace("bump_val", "to_string").replace("self.len()", "1usize"))
        p_nlc, _ = run_cmd(nl_col_bcmd, cwd=pkg)
        col_snaps = list((nl_col_cache / "dev").glob("b-*.bin")) if (nl_col_cache / "dev").is_dir() else []
        check(
            len(col_snaps) == 0,
            "reserved/colliding non-local `impl Bytes` method never saves a dev snapshot",
            f"rc={p_nlc.returncode} snaps={len(col_snaps)}",
        )
        j03_path.write_text(j03_orig)
        check(run_cmd(bcmd, cwd=pkg)[0].returncode == 0 and run_cmd(tcmd, cwd=pkg)[0].returncode == 0, "restore after 4g non-local impl checks clean")

        print("\n=== 5. Test Output Format Parity (JSON, JUnit, TAP) ===")
        for fmt_label, extra_flags in [
            ("json", ["--json"]),
            ("junit", ["--format", "junit"]),
            ("tap", ["--format", "tap"]),
        ]:
            # Cold -> Still -> Warm edit
            p1, _ = run_cmd(tcmd + extra_flags, cwd=pkg)
            p2, _ = run_cmd(tcmd + extra_flags, cwd=pkg)
            magics[3] += 2
            write_job_module(pkg, 3, magics[3])
            write_job_test(pkg, 3, magics[3])
            p3, _ = run_cmd(tcmd + extra_flags, cwd=pkg)
            if fmt_label == "json":
                j1 = json.loads(p1.stdout)
                j2 = json.loads(p2.stdout)
                j3 = json.loads(p3.stdout)
                ok_fmt = (
                    p1.returncode == 0 and p2.returncode == 0 and p3.returncode == 0
                    and j1["passed"] == n_jobs and j2["passed"] == n_jobs and j3["passed"] == n_jobs
                    and len(j1["tests"]) == n_jobs and len(j2["tests"]) == n_jobs and len(j3["tests"]) == n_jobs
                )
            elif fmt_label == "junit":
                ok_fmt = (
                    p1.returncode == 0 and p2.returncode == 0 and p3.returncode == 0
                    and f'tests="{n_jobs}"' in p1.stdout and f'tests="{n_jobs}"' in p2.stdout and f'tests="{n_jobs}"' in p3.stdout
                )
            else:
                ok_fmt = (
                    p1.returncode == 0 and p2.returncode == 0 and p3.returncode == 0
                    and f"1..{n_jobs}" in p1.stdout and f"1..{n_jobs}" in p2.stdout and f"1..{n_jobs}" in p3.stdout
                )
            check(ok_fmt, f"format={fmt_label} parity across cold/still/warm ({n_jobs} tests)")

        print("\n=== 6. AArch64 Cross-Target Incremental Relink ===")
        out_a64 = pkg / "build" / "dev" / "benchpkg_a64"
        a64_cmd = [
            compiler, "build", ".", "--target", "aarch64-linux",
            "--no-opt", "--incremental", "--cache-dir", str(cache_dir), "-o", str(out_a64),
        ]
        p_a1, a1_ms = run_cmd(a64_cmd, cwd=pkg)
        check(p_a1.returncode == 0, f"AArch64 cold incremental build succeeds ({a1_ms:.1f} ms)", p_a1.stderr)
        ok_a1, err_a1 = assert_zero_libc_pie(out_a64)
        check(ok_a1, "AArch64 cold output is valid zero-libc PIE", err_a1)
        b_a1 = out_a64.read_bytes()

        magics[3] += 14
        write_job_module(pkg, 3, magics[3])
        write_job_test(pkg, 3, magics[3])
        p_a2, a2_ms = run_cmd(a64_cmd, cwd=pkg)
        check(p_a2.returncode == 0, f"AArch64 warm single-file edit build succeeds ({a2_ms:.1f} ms)", p_a2.stderr)
        ok_a2, err_a2 = assert_zero_libc_pie(out_a64)
        check(ok_a2, "AArch64 warm relinked output is valid zero-libc PIE", err_a2)
        b_a2 = out_a64.read_bytes()
        check(b_a1 != b_a2, "AArch64 warm relink updated machine code bytes")
        check(len(b_a1) == len(b_a2), f"AArch64 warm relink patched in-place (len={len(b_a2)} B)")

        qemu = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")
        if qemu:
            p_q, _ = run_cmd([qemu, str(out_a64)], cwd=pkg)
            check(
                p_q.returncode == 0 and p_q.stdout.strip() == str(expected_total(magics)),
                "AArch64 warm relinked binary executes exact oracle under qemu-aarch64",
                f"got={p_q.stdout!r} want={expected_total(magics)}",
            )

        print("\n=== 7. Adversarial Soundness Regressions (SWLN, DWARF, Flags, Ambient I/O) ===")
        # 7a. SWLN panic backtrace line numbers stay exact when lines shift (x86-64 + AArch64, with --strip!)
        j04_path = pkg / "src" / "jobs" / "j04.swt"
        j04_orig = j04_path.read_text()
        swln_base = (
            "module benchpkg.jobs.j04\n"
            "use benchpkg.kit (MASK, mix_step)\n"
            "pub fn helper(v: Int) -> Int { (v ^ 59) & MASK }\n"
            "pub fn run(seed: Int, steps: Int) -> Int {\n"
            "  var arr: [Int; 3] = [10, 20, 30]\n"
            "  let idx = if steps > 0 { 9usize } else { 0usize }\n"
            "  arr[idx] + seed\n"
            "}\n"
        )
        swln_shifted = (
            "module benchpkg.jobs.j04\n"
            "use benchpkg.kit (MASK, mix_step)\n"
            "pub fn helper(v: Int) -> Int { (v ^ 59) & MASK }\n"
            "pub fn run(seed: Int, steps: Int) -> Int {\n"
            + ("\n" * 15)
            + "  var arr: [Int; 3] = [11, 22, 33]\n"
            "  let idx = if steps > 0 { 9usize } else { 0usize }\n"
            "  arr[idx] + seed\n"
            "}\n"
        )
        j04_path.write_text(swln_base)
        strip_x64 = pkg / "build" / "dev" / "benchpkg_strip_x64"
        scmd_x64 = [compiler, "build", ".", "--no-opt", "--strip", "--incremental", "--cache-dir", str(cache_dir), "-o", str(strip_x64)]
        check(run_cmd(scmd_x64, cwd=pkg)[0].returncode == 0, "SWLN x64 base stripped build succeeds")
        j04_path.write_text(swln_shifted)
        check(run_cmd(scmd_x64, cwd=pkg)[0].returncode == 0, "SWLN x64 shifted warm build succeeds")
        pr_swln, _ = run_cmd([str(strip_x64)], cwd=pkg)
        check(
            pr_swln.returncode != 0 and "j04.swt:22" in pr_swln.stderr,
            "SWLN x64 panic reports exact shifted line j04.swt:22 (not stale :7)",
            pr_swln.stderr,
        )
        if qemu:
            j04_path.write_text(swln_base)
            strip_a64 = pkg / "build" / "dev" / "benchpkg_strip_a64"
            scmd_a64 = [compiler, "build", ".", "--target", "aarch64-linux", "--no-opt", "--strip", "--incremental", "--cache-dir", str(cache_dir), "-o", str(strip_a64)]
            check(run_cmd(scmd_a64, cwd=pkg)[0].returncode == 0, "SWLN a64 base stripped build succeeds")
            j04_path.write_text(swln_shifted)
            check(run_cmd(scmd_a64, cwd=pkg)[0].returncode == 0, "SWLN a64 shifted warm build succeeds")
            pr_swln_a, _ = run_cmd([qemu, str(strip_a64)], cwd=pkg)
            check(
                pr_swln_a.returncode != 0 and "j04.swt:22" in pr_swln_a.stderr,
                "SWLN a64 panic reports exact shifted line j04.swt:22 under qemu-aarch64",
                pr_swln_a.stderr,
            )
        j04_path.write_text(j04_orig)

        # 7b. DWARF .debug_line stays exact when lines shift (both default --no-opt AND -g)
        readelf = shutil.which("readelf")
        if readelf:
            j03_path = pkg / "src" / "jobs" / "j03.swt"
            j03_cur = j03_path.read_text()
            for dbg_label, dbg_extra in [("default-no-opt", []), ("explicit-g", ["-g"])]:
                j03_path.write_text(j03_cur)
                dbg_out = pkg / "build" / "dev" / f"benchpkg_{dbg_label}"
                dcmd = [compiler, "build", ".", "--no-opt", "--incremental", "--cache-dir", str(cache_dir), "-o", str(dbg_out)] + dbg_extra
                check(run_cmd(dcmd, cwd=pkg)[0].returncode == 0, f"DWARF {dbg_label} cold build succeeds")
                shifted_j03 = (
                    "module benchpkg.jobs.j03\n"
                    "use benchpkg.kit (MASK, mix_step)\n"
                    "pub fn helper(v: Int) -> Int { (v ^ 46) & MASK }\n"
                    "pub fn run(seed: Int, steps: Int) -> Int {\n"
                    + ("\n" * 20)
                    + f"  var x = (seed + 51) & MASK\n"
                    f"  for i in steps {{ x = mix_step(x, i ^ {magics[3] + 16}) }}\n"
                    "  x\n"
                    "}\n"
                )
                j03_path.write_text(shifted_j03)
                check(run_cmd(dcmd, cwd=pkg)[0].returncode == 0, f"DWARF {dbg_label} shifted warm build succeeds")
                p_re, _ = run_cmd([readelf, "--debug-dump=decodedline", str(dbg_out)], cwd=pkg)
                j03_lines = [ln for ln in p_re.stdout.splitlines() if "j03.swt" in ln]
                has_shifted = any("25" in ln or "26" in ln for ln in j03_lines)
                check(has_shifted, f"DWARF {dbg_label} .debug_line reflects shifted lines 25/26", "\n".join(j03_lines[:10]))
            j03_path.write_text(j03_cur)

        # 7c. --deny-warnings & no duplicate warning output in test --incremental
        j06_path = pkg / "src" / "jobs" / "j06.swt"
        j06_orig = j06_path.read_text()
        check(run_cmd(tcmd + ["--deny-warnings"], cwd=pkg)[0].returncode == 0, "cold test --deny-warnings succeeds")
        j06_path.write_text(j06_orig.replace("var x =", "let unused_var = 42\n  var x ="))
        p_dw, _ = run_cmd(tcmd + ["--deny-warnings"], cwd=pkg)
        check(p_dw.returncode != 0 and "L2211" in p_dw.stderr, "warm test --deny-warnings rejects L2211 with rc!=0", p_dw.stderr)
        p_wonce, _ = run_cmd(tcmd, cwd=pkg)
        check(
            p_wonce.returncode == 0 and p_wonce.stderr.count("L2211") == 1,
            "warm test without --deny-warnings prints L2211 exactly once (no duplicate flush)",
            f"count={p_wonce.stderr.count('L2211')} stderr={p_wonce.stderr!r}",
        )
        j06_path.write_text(j06_orig)
        check(run_cmd(tcmd, cwd=pkg)[0].returncode == 0, "restore j06 clean")

        # 7d. --verify-traps catches E1911 on BOTH build (Tier-1 & Tier-2) and test (Tier-1 & Tier-2)
        j04_path.write_text(
            "module benchpkg.jobs.j04\n"
            "use benchpkg.kit (MASK, mix_step)\n"
            "pub fn helper(v: Int) -> Int { (v ^ 59) & MASK }\n"
            "pub fn run(seed: Int, steps: Int) -> Int {\n"
            "  if seed == 99999 { return 1 / 0 }\n"
            "  var x = (seed + 68) & MASK\n"
            f"  for i in steps {{ x = mix_step(x, i ^ {magics[4]}) }}\n"
            "  x\n"
            "}\n"
        )
        check(run_cmd(bcmd, cwd=pkg)[0].returncode == 0, "plain build with guarded 1/0 caches normally")
        check(run_cmd(tcmd, cwd=pkg)[0].returncode == 0, "plain test with guarded 1/0 caches normally")
        p_vtb, _ = run_cmd(bcmd + ["--verify-traps"], cwd=pkg)
        p_vtt, _ = run_cmd(tcmd + ["--verify-traps"], cwd=pkg)
        check(p_vtb.returncode != 0, "build --incremental --verify-traps rejects guarded 1/0 (no Tier-1/Tier-2 false pass)", p_vtb.stderr)
        check(p_vtt.returncode != 0, "test --incremental --verify-traps rejects guarded 1/0 (no Tier-1/Tier-2 false pass)", p_vtt.stderr)
        j04_path.write_text(j04_orig)
        check(run_cmd(bcmd, cwd=pkg)[0].returncode == 0 and run_cmd(tcmd, cwd=pkg)[0].returncode == 0, "restore j04 after verify-traps")

        # 7e. SWEAT_EMIT_HEADER is honored on warm incremental builds
        hdr_path = tmp / "emitted_cabi.h"
        env_hdr = dict(os.environ, SWEAT_EMIT_HEADER=str(hdr_path))
        p_hdr = subprocess.run([str(c) for c in bcmd], cwd=str(pkg), env=env_hdr, capture_output=True, text=True)
        check(p_hdr.returncode == 0 and hdr_path.exists() and hdr_path.stat().st_size > 0, "SWEAT_EMIT_HEADER creates header on warm incremental build", p_hdr.stderr)

        # 7f. Ambient-I/O test (`std.fs.read_to_string`) + --strict-security --deny-warnings
        amb_pkg = tmp / "ambpkg"
        (amb_pkg / "src").mkdir(parents=True, exist_ok=True)
        (amb_pkg / "sweat.json").write_text('{"name":"ambpkg","version":"0.1.0","entry":"src/main.swt"}\n')
        (amb_pkg / "data.txt").write_text("good_token")
        (amb_pkg / "src" / "pure.swt").write_text(
            "module ambpkg.pure\n"
            "pub fn add(a: Int, b: Int) -> Int { a + b }\n"
            'test "pure add" { assert(add(2, 3) == 5) }\n'
        )
        (amb_pkg / "src" / "io_mod.swt").write_text(
            "module ambpkg.io_mod\n"
            "use std.fs (read_to_string)\n"
            'pub fn read_tok() io -> String { read_to_string("data.txt") else "" }\n'
            'test "ambient file" { assert(read_tok() == "good_token") }\n'
        )
        (amb_pkg / "src" / "main.swt").write_text(
            "module ambpkg.main\n"
            "use ambpkg.pure (add)\n"
            "fn main() { let _ = add(1, 2) }\n"
        )
        amb_cache = amb_pkg / "build" / "cache"
        amb_tcmd = [compiler, "test", ".", "--no-opt", "--incremental", "--cache-dir", str(amb_cache)]
        check(run_cmd(amb_tcmd, cwd=amb_pkg)[0].returncode == 0, "ambient-IO pkg cold test passes")
        # Corrupt external data.txt WITHOUT editing any .swt file -> MUST fail!
        (amb_pkg / "data.txt").write_text("corrupted_token")
        p_amb_fail, _ = run_cmd(amb_tcmd, cwd=amb_pkg)
        check(p_amb_fail.returncode != 0, "ambient-IO test detects external data.txt corruption on no-edit run (no Tier-1 false pass)")
        (amb_pkg / "data.txt").write_text("good_token")
        check(run_cmd(amb_tcmd, cwd=amb_pkg)[0].returncode == 0, "ambient-IO test recovers when data.txt restored")
        # Now run with --strict-security --deny-warnings -> MUST catch L2220!
        p_sec, _ = run_cmd(amb_tcmd + ["--strict-security", "--deny-warnings"], cwd=amb_pkg)
        check(p_sec.returncode != 0 and "L2220" in p_sec.stderr, "test --incremental --strict-security --deny-warnings catches L2220 (no Tier-1 false pass)", p_sec.stderr)

        # 7g. Wrapper stdlib ambient I/O (`std.config.ConfigBuilder.env_var`) never gets stale Tier-1 pass
        cfg_pkg = tmp / "cfgpkg"
        (cfg_pkg / "src").mkdir(parents=True, exist_ok=True)
        (cfg_pkg / "sweat.json").write_text('{"name":"cfgpkg","version":"0.1.0","entry":"src/main.swt"}\n')
        (cfg_pkg / "src" / "pure.swt").write_text(
            "module cfgpkg.pure\n"
            "pub fn f(x: Int) -> Int { x + 1 }\n"
            'test "pure" { assert(f(1) == 2) }\n'
        )
        (cfg_pkg / "src" / "cfg_mod.swt").write_text(
            "module cfgpkg.cfg_mod\n"
            "use std.config (ConfigBuilder)\n"
            'test "reads_env_via_config" {\n'
            "  var b = ConfigBuilder.new()\n"
            '  (inout b).env_var("ok", "AUD_DEVLOOP_OK")\n'
            "  let c = b.build() else { assert(false); return }\n"
            '  let ok_v = c.bool_or("ok", false) else false\n'
            "  assert(ok_v)\n"
            "}\n"
        )
        (cfg_pkg / "src" / "main.swt").write_text("module cfgpkg.main\nuse cfgpkg.pure (f)\nfn main() { let _ = f(1) }\n")
        cfg_cache = cfg_pkg / "build" / "cache"
        cfg_tcmd = [compiler, "test", ".", "--no-opt", "--incremental", "--cache-dir", str(cfg_cache)]
        env_ok = dict(os.environ, AUD_DEVLOOP_OK="true")
        env_bad = dict(os.environ, AUD_DEVLOOP_OK="false")
        p_c1 = subprocess.run([str(c) for c in cfg_tcmd], cwd=str(cfg_pkg), env=env_ok, capture_output=True, text=True)
        p_c2 = subprocess.run([str(c) for c in cfg_tcmd], cwd=str(cfg_pkg), env=env_bad, capture_output=True, text=True)
        check(p_c1.returncode == 0, "std.config env_var test passes when AUD_DEVLOOP_OK=true", p_c1.stdout + p_c1.stderr)
        check(p_c2.returncode != 0, "std.config env_var test fails when AUD_DEVLOOP_OK=false (pure-stdlib allowlist blocks Tier-1 stale hit)", p_c2.stdout + p_c2.stderr)

        # 7h. DWARF .debug_line exact PC parity on NK_PAT_INT swap & NK_EX_FLOAT 0.0/3.14159 swap
        if readelf:
            dw_pkg = tmp / "dwpkg"
            (dw_pkg / "src").mkdir(parents=True, exist_ok=True)
            (dw_pkg / "sweat.json").write_text('{"name":"dwpkg","version":"0.1.0","entry":"src/main.swt"}\n')
            (dw_pkg / "src" / "other.swt").write_text("module dwpkg.other\npub fn g(x: Int) -> Int { x * 3 + 1 }\n")
            mod_p = dw_pkg / "src" / "calc.swt"
            (dw_pkg / "src" / "main.swt").write_text(
                "module dwpkg.main\nuse dwpkg.calc (mtest, ftest)\nuse dwpkg.other (g)\n"
                "fn main() { let _ = mtest(1) + g(2); let _ = ftest(1.0) }\n"
            )
            dw_cache = dw_pkg / "build" / "cache"
            dw_inc = dw_pkg / "build" / "inc"
            dw_cln = dw_pkg / "build" / "cln"
            dw_inc.parent.mkdir(parents=True, exist_ok=True)
            dw_v1 = (
                "module dwpkg.calc\n"
                "pub fn mtest(v: Int) -> Int {\n"
                "  match v {\n"
                "    1 { let a = v + 10; a }\n"
                "    100000 { let b = v + 20; b }\n"
                "    _ { 0 }\n"
                "  }\n"
                "}\n"
                "pub fn ftest(x: F64) -> F64 {\n"
                "  let a = x + 0.0\n"
                "  let b = a + 3.14159\n"
                "  b\n"
                "}\n"
            )
            dw_v2 = (
                "module dwpkg.calc\n"
                "pub fn mtest(v: Int) -> Int {\n"
                "  match v {\n"
                "    100000 { let a = v + 10; a }\n"
                "    1 { let b = v + 20; b }\n"
                "    _ { 0 }\n"
                "  }\n"
                "}\n"
                "pub fn ftest(x: F64) -> F64 {\n"
                "  let a = x + 3.14159\n"
                "  let b = a + 0.0\n"
                "  b\n"
                "}\n"
            )
            mod_p.write_text(dw_v1)
            check(run_cmd([compiler, "build", ".", "--no-opt", "--incremental", "--cache-dir", str(dw_cache), "-o", str(dw_inc)], cwd=dw_pkg)[0].returncode == 0, "DWARF pat/float swap cold build succeeds")
            mod_p.write_text(dw_v2)
            check(run_cmd([compiler, "build", ".", "--no-opt", "--incremental", "--cache-dir", str(dw_cache), "-o", str(dw_inc)], cwd=dw_pkg)[0].returncode == 0, "DWARF pat/float swap warm build succeeds")
            check(run_cmd([compiler, "build", ".", "--no-opt", "--no-cache", "-o", str(dw_cln)], cwd=dw_pkg)[0].returncode == 0, "DWARF pat/float swap clean build succeeds")
            re_inc = [ln for ln in run_cmd([readelf, "--debug-dump=decodedline", str(dw_inc)], cwd=dw_pkg)[0].stdout.splitlines() if "calc.swt" in ln]
            re_cln = [ln for ln in run_cmd([readelf, "--debug-dump=decodedline", str(dw_cln)], cwd=dw_pkg)[0].stdout.splitlines() if "calc.swt" in ln]
            check(re_inc == re_cln and len(re_inc) > 0, "DWARF .debug_line PCs exact-match clean build after NK_PAT_INT & NK_EX_FLOAT swap", f"inc={re_inc}\ncln={re_cln}")

        # 7i. Qualified `std.env.var_opt` WITHOUT any `use` never gets stale Tier-1 pass
        qstd_pkg = tmp / "qstdpkg"
        (qstd_pkg / "src").mkdir(parents=True, exist_ok=True)
        (qstd_pkg / "sweat.json").write_text('{"name":"qstdpkg","version":"0.1.0","entry":"src/main.swt"}\n')
        (qstd_pkg / "src" / "main.swt").write_text(
            "module qstdpkg.main\n"
            "fn main() {}\n"
            'test "qualified_std_env" {\n'
            '  match std.env.var_opt("AUD_QSTD_OK") { .some(s) { assert(s == "yes") } .none { assert(false) } }\n'
            "}\n"
        )
        qstd_tcmd = [compiler, "test", ".", "--no-opt", "--incremental", "--cache-dir", str(qstd_pkg / "build" / "cache")]
        p_q1 = subprocess.run([str(c) for c in qstd_tcmd], cwd=str(qstd_pkg), env=dict(os.environ, AUD_QSTD_OK="yes"), capture_output=True, text=True)
        p_q2 = subprocess.run([str(c) for c in qstd_tcmd], cwd=str(qstd_pkg), env=dict(os.environ, AUD_QSTD_OK="no"), capture_output=True, text=True)
        check(p_q1.returncode == 0, "qualified std.env.var_opt test passes when env=yes", p_q1.stdout + p_q1.stderr)
        check(p_q2.returncode != 0, "qualified std.env.var_opt test fails when env=no (no Tier-1 stale pass)", p_q2.stdout + p_q2.stderr)

        # 7j. Block-local `use std.env` never gets stale Tier-1 pass
        blk_pkg = tmp / "blkpkg"
        (blk_pkg / "src").mkdir(parents=True, exist_ok=True)
        (blk_pkg / "sweat.json").write_text('{"name":"blkpkg","version":"0.1.0","entry":"src/main.swt"}\n')
        (blk_pkg / "src" / "main.swt").write_text(
            "module blkpkg.main\n"
            "fn main() {}\n"
            'test "block_use_env" {\n'
            "  use std.env (var_opt)\n"
            '  match var_opt("AUD_BLK_OK") { .some(s) { assert(s == "yes") } .none { assert(false) } }\n'
            "}\n"
        )
        blk_tcmd = [compiler, "test", ".", "--no-opt", "--incremental", "--cache-dir", str(blk_pkg / "build" / "cache")]
        p_b1 = subprocess.run([str(c) for c in blk_tcmd], cwd=str(blk_pkg), env=dict(os.environ, AUD_BLK_OK="yes"), capture_output=True, text=True)
        p_b2 = subprocess.run([str(c) for c in blk_tcmd], cwd=str(blk_pkg), env=dict(os.environ, AUD_BLK_OK="no"), capture_output=True, text=True)
        check(p_b1.returncode == 0, "block-local use std.env test passes when env=yes", p_b1.stdout + p_b1.stderr)
        check(p_b2.returncode != 0, "block-local use std.env test fails when env=no (unsafe pkg never hits Tier-1)", p_b2.stdout + p_b2.stderr)

        # 7k. Qualified local module call (`qmodpkg.helper.val()`) WITHOUT `use` still invalidates dependent test!
        qmod_pkg = tmp / "qmodpkg"
        (qmod_pkg / "src").mkdir(parents=True, exist_ok=True)
        (qmod_pkg / "sweat.json").write_text('{"name":"qmodpkg","version":"0.1.0","entry":"src/main.swt"}\n')
        (qmod_pkg / "src" / "helper.swt").write_text("module qmodpkg.helper\npub fn val() -> Int { 42 }\n")
        (qmod_pkg / "src" / "main.swt").write_text(
            "module qmodpkg.main\n"
            "fn main() { let _ = qmodpkg.helper.val() }\n"
            'test "qualified_local_call" { assert(qmodpkg.helper.val() == 42) }\n'
        )
        qmod_tcmd = [compiler, "test", ".", "--no-opt", "--incremental", "--cache-dir", str(qmod_pkg / "build" / "cache")]
        check(run_cmd(qmod_tcmd, cwd=qmod_pkg)[0].returncode == 0, "qualified local-module call cold test passes")
        (qmod_pkg / "src" / "helper.swt").write_text("module qmodpkg.helper\npub fn val() -> Int { 99 }\n")
        p_qm_fail, _ = run_cmd(qmod_tcmd, cwd=qmod_pkg)
        check(p_qm_fail.returncode != 0, "qualified local-module call without `use` detects edit to helper.swt (no missed reverse-BFS edge)", p_qm_fail.stdout + p_qm_fail.stderr)

        # 7l. Pure-stdlib allowlist: std.bigint, std.csv, and std.pqc sha256_*_into / sha256_32_in_place hit Tier-1 cache
        pure_pkg = tmp / "purestdpkg"
        (pure_pkg / "src").mkdir(parents=True, exist_ok=True)
        (pure_pkg / "sweat.json").write_text('{"name":"purestdpkg","version":"0.1.0","entry":"src/main.swt"}\n')
        (pure_pkg / "src" / "pure_ops.swt").write_text(
            "module purestdpkg.pure_ops\n"
            "use std.bigint (BigInt)\n"
            "use std.csv (parse_csv)\n"
            "use std.pqc (sha256_into, sha256_slice_into, sha256_32_into, sha256_32_in_place)\n\n"
            "pub fn check_all() -> Int {\n"
            "  let f = BigInt.factorial(10u32)\n"
            "  let rows = parse_csv(\"a,b\\n1,2\\n\")\n"
            "  var d1 = [0u8; 32]\n"
            "  var d2 = [0u8; 32]\n"
            "  let msg = \"sweat-pure\".as_bytes()\n"
            "  sha256_into(msg, inout d1)\n"
            "  sha256_slice_into(msg, 0usize, msg.len(), inout d2)\n"
            "  var d3 = [0u8; 32]\n"
            "  sha256_32_into(d1, inout d3)\n"
            "  sha256_32_in_place(inout d2)\n"
            "  if f.to_string() == \"3628800\" && rows.len() == 2usize && d2[0usize] == d3[0usize] { 1 } else { 0 }\n"
            "}\n"
            'test "pure_std_ops" { assert(check_all() == 1) }\n'
        )
        (pure_pkg / "src" / "main.swt").write_text(
            "module purestdpkg.main\n"
            "use purestdpkg.pure_ops (check_all)\n"
            "fn main() { let _ = check_all() }\n"
        )
        pure_tcmd = [compiler, "test", ".", "--no-opt", "--incremental", "--cache-dir", str(pure_pkg / "build" / "cache")]
        p_ps1, _ = run_cmd(pure_tcmd, cwd=pure_pkg)
        check(p_ps1.returncode == 0, "pure std.bigint/std.csv/std.pqc sha256_*_into cold test passes", p_ps1.stdout + p_ps1.stderr)
        p_ps2 = subprocess.run(
            [str(c) for c in pure_tcmd],
            cwd=str(pure_pkg),
            env=dict(os.environ, SWEAT_CACHE_TRACE="1"),
            capture_output=True,
            text=True,
        )
        check(
            p_ps2.returncode == 0 and "cache hit test" in p_ps2.stderr,
            "std.bigint/std.csv/std.pqc sha256_*_into/in_place are pure and hit Tier-1 test cache",
            f"rc={p_ps2.returncode} stderr={p_ps2.stderr!r}",
        )
        # Mutating pure_ops.swt must still invalidate and fail test
        po_path = pure_pkg / "src" / "pure_ops.swt"
        po_orig = po_path.read_text()
        po_path.write_text(po_orig.replace("{ 1 } else { 0 }", "{ 2 } else { 0 }"))
        p_ps3, _ = run_cmd(pure_tcmd, cwd=pure_pkg)
        check(p_ps3.returncode != 0, "mutated pure_ops.swt invalidates Tier-1 cache and fails test")
        po_path.write_text(po_orig)

        # 7m. Ambient-test truncation regression: >= 16 ambient tests after `build --incremental`
        # must all run and appear in the summary (never truncated by pretest snapshot commit).
        amb_pkg = tmp / "ambmanypkg"
        (amb_pkg / "src").mkdir(parents=True, exist_ok=True)
        (amb_pkg / "sweat.json").write_text('{"name":"ambmanypkg","version":"0.1.0","entry":"src/main.swt"}\n')
        (amb_pkg / "src" / "main.swt").write_text(
            "module ambmanypkg.main\n"
            "use std.env (var_opt)\n"
            "fn main() io { let _ = var_opt(\"AMB_MANY_FLAG\") }\n"
            "pub fn check_env() io -> Bool {\n"
            "  match var_opt(\"AMB_MANY_FLAG\") { .some(v) { v == \"ok\" } .none { false } }\n"
            "}\n"
        )
        amb_tests = ["module ambmanypkg.amb_test\nuse ambmanypkg.main (check_env)\n"]
        for ti in range(18):
            amb_tests.append(f'test "amb_{ti:02d}" {{ assert(check_env()) }}\n')
        amb_tests.append('test "pure_00" { assert(1 + 1 == 2) }\n')
        amb_tests.append('test "pure_01" { assert(2 + 2 == 4) }\n')
        (amb_pkg / "src" / "amb_test.swt").write_text("".join(amb_tests))
        amb_out = amb_pkg / "build" / "dev" / "app"
        amb_out.parent.mkdir(parents=True, exist_ok=True)
        amb_bcmd = [compiler, "build", ".", "--no-opt", "--incremental", "--cache-dir", str(amb_pkg / "build" / "cache"), "-o", str(amb_out)]
        amb_tcmd = [compiler, "test", ".", "--no-opt", "--incremental", "--cache-dir", str(amb_pkg / "build" / "cache")]
        p_ab = subprocess.run([str(c) for c in amb_bcmd], cwd=str(amb_pkg), env=dict(os.environ, AMB_MANY_FLAG="ok"), capture_output=True, text=True)
        check(p_ab.returncode == 0, "20-test package (18 ambient + 2 pure) cold incremental build passes", p_ab.stdout + p_ab.stderr)
        p_at1 = subprocess.run([str(c) for c in amb_tcmd], cwd=str(amb_pkg), env=dict(os.environ, AMB_MANY_FLAG="ok"), capture_output=True, text=True)
        check(
            p_at1.returncode == 0 and "20 passed; 0 failed" in p_at1.stdout,
            "all 20 tests (18 ambient + 2 pure) execute after build --incremental (no ambient truncation)",
            f"rc={p_at1.returncode} stdout={p_at1.stdout!r} stderr={p_at1.stderr!r}",
        )
        p_at2 = subprocess.run([str(c) for c in amb_tcmd], cwd=str(amb_pkg), env=dict(os.environ, AMB_MANY_FLAG="fail"), capture_output=True, text=True)
        check(
            p_at2.returncode != 0 and "2 passed; 18 failed" in p_at2.stdout,
            "all 18 ambient tests re-execute and fail when env changes (2 pure cached pass)",
            f"rc={p_at2.returncode} stdout={p_at2.stdout!r} stderr={p_at2.stderr!r}",
        )

        # 7n. Auto mkdir -p on `sweat-native build -o <missing/nested/dir/app>` (cold, raw hit, release)
        if "native" in Path(compiler).name:
            mk_pkg = tmp / "automkdirpkg"
            (mk_pkg / "src").mkdir(parents=True, exist_ok=True)
            (mk_pkg / "sweat.json").write_text('{"name":"automkdirpkg","version":"0.1.0","entry":"src/main.swt"}\n')
            (mk_pkg / "src" / "main.swt").write_text(
                "module automkdirpkg.main\n"
                "use std.io (println)\n"
                "fn main() io { println(\"mkdir-ok\") }\n"
            )
            mk_out = mk_pkg / "build" / "dev" / "deep" / "nested" / "app"
            mk_bcmd = [compiler, "build", ".", "--no-opt", "--incremental", "--cache-dir", str(mk_pkg / "build" / "cache"), "-o", str(mk_out)]
            p_mk1, _ = run_cmd(mk_bcmd, cwd=mk_pkg)
            check(p_mk1.returncode == 0 and mk_out.exists(), "sweat-native build -o auto-creates missing parent dirs on cold build", p_mk1.stdout + p_mk1.stderr)
            p_mk1_run, _ = run_cmd([str(mk_out)], cwd=mk_pkg)
            check(p_mk1_run.returncode == 0 and "mkdir-ok" in p_mk1_run.stdout, "auto-mkdir cold binary executes cleanly")
            shutil.rmtree(mk_pkg / "build" / "dev")
            p_mk2, _ = run_cmd(mk_bcmd, cwd=mk_pkg)
            check(p_mk2.returncode == 0 and mk_out.exists(), "sweat-native build -o auto-creates missing parent dirs on Tier-1 raw cache hit", p_mk2.stdout + p_mk2.stderr)
            p_mk2_run, _ = run_cmd([str(mk_out)], cwd=mk_pkg)
            check(p_mk2_run.returncode == 0 and "mkdir-ok" in p_mk2_run.stdout, "auto-mkdir raw-hit binary executes cleanly")
            mk_rel = mk_pkg / "build" / "rel" / "deep" / "app"
            p_mkr, _ = run_cmd([compiler, "build", ".", "--release", "--strip", "-o", str(mk_rel)], cwd=mk_pkg)
            check(p_mkr.returncode == 0 and mk_rel.exists(), "sweat-native build --release -o auto-creates missing parent dirs", p_mkr.stdout + p_mkr.stderr)

        # 7o. Pure std.strings allowlist vs ambient count_file_mapped
        pstr_pkg = tmp / "purestrpkg"
        (pstr_pkg / "src").mkdir(parents=True, exist_ok=True)
        (pstr_pkg / "sweat.json").write_text('{"name":"purestrpkg","version":"0.1.0","entry":"src/main.swt"}\n')
        (pstr_pkg / "src" / "ops.swt").write_text(
            "module purestrpkg.ops\n"
            "use std.strings (Builder, lines, trim_ascii, split_ascii_whitespace, count_ascii_words)\n\n"
            "pub fn check_str() -> Int {\n"
            "  var b = Builder.new()\n"
            "  b.push_str(\"  hello world  \")\n"
            "  let t = trim_ascii(b.as_string())\n"
            "  var ws = split_ascii_whitespace(t)\n"
            "  let w = ws.count()\n"
            "  var ls = lines(\"a\\nb\\nc\")\n"
            "  var lc: USize = 0usize\n"
            "  loop {\n"
            "    match ls.next_range() { .some(_) { lc += 1usize } .none { break } }\n"
            "  }\n"
            "  let cw = count_ascii_words(t.as_bytes(), t.len(), false).unwrap_or(0usize)\n"
            "  if w == 2usize && lc == 3usize && cw == 2usize { 1 } else { 0 }\n"
            "}\n"
            'test "pure_std_strings" { assert(check_str() == 1) }\n'
        )
        (pstr_pkg / "src" / "main.swt").write_text(
            "module purestrpkg.main\n"
            "use purestrpkg.ops (check_str)\n"
            "fn main() { let _ = check_str() }\n"
        )
        pstr_tcmd = [compiler, "test", ".", "--no-opt", "--incremental", "--cache-dir", str(pstr_pkg / "build" / "cache")]
        p_st1, _ = run_cmd(pstr_tcmd, cwd=pstr_pkg)
        check(p_st1.returncode == 0, "pure std.strings allowlist cold test passes", p_st1.stdout + p_st1.stderr)
        p_st2 = subprocess.run(
            [str(c) for c in pstr_tcmd],
            cwd=str(pstr_pkg),
            env=dict(os.environ, SWEAT_CACHE_TRACE="1"),
            capture_output=True,
            text=True,
        )
        check(
            p_st2.returncode == 0 and "cache hit test" in p_st2.stderr,
            "pure std.strings items hit Tier-1 test cache",
            f"rc={p_st2.returncode} stderr={p_st2.stderr!r}",
        )
        st_path = pstr_pkg / "src" / "ops.swt"
        st_orig = st_path.read_text()
        st_path.write_text(st_orig.replace("{ 1 } else { 0 }", "{ 2 } else { 0 }"))
        p_st3, _ = run_cmd(pstr_tcmd, cwd=pstr_pkg)
        check(p_st3.returncode != 0, "mutated std.strings caller invalidates Tier-1 test cache")
        st_path.write_text(st_orig)

        # Ambient std.strings item (count_file_mapped) must NOT hit Tier-1 test cache
        astr_pkg = tmp / "ambstrpkg"
        (astr_pkg / "src").mkdir(parents=True, exist_ok=True)
        (astr_pkg / "sweat.json").write_text('{"name":"ambstrpkg","version":"0.1.0","entry":"src/main.swt"}\n')
        data_file = astr_pkg / "data.txt"
        data_file.write_text("one two\n")
        (astr_pkg / "src" / "main.swt").write_text(
            "module ambstrpkg.main\n"
            "use std.strings (count_file_mapped)\n"
            "fn main() io { let _ = count_file_mapped(\"data.txt\", true, true) }\n"
            'test "amb_count_file_mapped" {\n'
            '  match count_file_mapped("data.txt", true, true) {\n'
            '    .some((lines, words, _)) { assert(lines == 1usize && words == 2usize) }\n'
            '    .none { assert(false) }\n'
            '  }\n'
            '}\n'
        )
        astr_tcmd = [compiler, "test", ".", "--no-opt", "--incremental", "--cache-dir", str(astr_pkg / "build" / "cache")]
        p_as1, _ = run_cmd(astr_tcmd, cwd=astr_pkg)
        check(p_as1.returncode == 0, "ambient std.strings count_file_mapped test passes on matching file", p_as1.stdout + p_as1.stderr)
        data_file.write_text("one two three\nfour\n")
        p_as2, _ = run_cmd(astr_tcmd, cwd=astr_pkg)
        check(p_as2.returncode != 0, "ambient std.strings count_file_mapped re-executes and catches changed disk file", p_as2.stdout + p_as2.stderr)

    print(f"\nSummary: {PASS} passed, {FAIL} failed")
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
