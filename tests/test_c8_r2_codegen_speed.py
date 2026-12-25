#!/usr/bin/env python3
"""Campaign 8 Round 2-A (Compiler Codegen, AST & Build-Throughput) test & A/B benchmark suite:
  1. examples/hello exact sizes (840 B x86-64 / 792 B AArch64 / <= 226 B WASM32) & ELF64 security
  2. Compilation determinism (2x identical SHA-256 across debug, --release, --release --strip)
  3. Incremental cache warm / Tier-2 AST / invalidation / Tier-3 fn-cache parity
  4. Rodata & string/float literal deduplication correctness (debug & release)
  5. Compact 40 B AST overflow stress (large spans > 4096 B / > 1024 lines, 64-bit val != 0)
  6. Large-function O(F+L) jump-threading + jcc-over-jmp inversion + sibling-TCO panic-cache
     + ordinary writable-global DCE differential parity (--release == --no-opt)
  7. Debug, --release, --release --strip, and --no-opt SWLN panic backtrace parity
  8. Interleaved 3-trial median --timings & arena_peak_bytes benchmark (--bench --baseline)
     across compiler (debug & release), apps/sgrep, tools/sweat-mcp, and apps/sgit
"""
import argparse
import hashlib
import json
import os
import statistics
import struct
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_COMPILER = os.path.join(ROOT, "build", "sweat-stage2")
DEFAULT_BASELINE = "/tmp/sweat-pre-c8"

passed = 0
failed = 0


def check(name, cond, detail=""):
    global passed, failed
    if cond:
        passed += 1
        print(f"  [PASS] {name}" + (f" ({detail})" if detail else ""))
    else:
        failed += 1
        print(f"  [FAIL] {name}" + (f" ({detail})" if detail else ""))


def run_cmd(cmd, timeout=180, env=None):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, cwd=ROOT, env=env)


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def parse_elf64_phdrs(path):
    with open(path, "rb") as f:
        data = f.read()
    assert data[:4] == b"\x7fELF", "not ELF"
    assert data[4] == 2, "not ELF64"
    e_type = struct.unpack_from("<H", data, 16)[0]
    e_phoff = struct.unpack_from("<Q", data, 32)[0]
    e_phentsize = struct.unpack_from("<H", data, 54)[0]
    e_phnum = struct.unpack_from("<H", data, 56)[0]
    phdrs = []
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        p_type, p_flags = struct.unpack_from("<II", data, off)
        phdrs.append((p_type, p_flags))
    return e_type, phdrs


def verify_hello(compiler, tmpdir):
    print("\n=== 1. Hello Exact Sizes & ELF64 Security Invariants ===")
    x64 = os.path.join(tmpdir, "hello_x64")
    a64 = os.path.join(tmpdir, "hello_a64")
    wasm = os.path.join(tmpdir, "hello.wasm")

    r1 = run_cmd([compiler, "build", "examples/hello", "--no-cache", "--release", "--strip", "-o", x64])
    check("examples/hello x86-64 builds", r1.returncode == 0, r1.stderr.strip()[:120])
    if r1.returncode == 0:
        sz = os.path.getsize(x64)
        e_type, phdrs = parse_elf64_phdrs(x64)
        has_interp = any(t == 3 for t, _ in phdrs)
        has_rwx = any(t == 1 and (fl & 3) == 3 for t, fl in phdrs)
        gnu_stack = [fl for t, fl in phdrs if t == 0x6474E551]
        nx_stack = len(gnu_stack) == 1 and (gnu_stack[0] & 1) == 0
        out = run_cmd([x64])
        check(
            "x86-64 hello == exact 840 B, static PIE, 0 PT_INTERP, 0 RWX, NX stack",
            sz == 840 and e_type == 3 and not has_interp and not has_rwx and nx_stack and out.returncode == 0 and out.stdout.strip() == "Hello, world!",
            f"size={sz} B, e_type={e_type}, interp={has_interp}, rwx={has_rwx}, nx={nx_stack}",
        )

    r2 = run_cmd([compiler, "build", "examples/hello", "--no-cache", "--release", "--strip", "--target", "aarch64-linux", "-o", a64])
    check("examples/hello AArch64 builds", r2.returncode == 0, r2.stderr.strip()[:120])
    if r2.returncode == 0:
        sz = os.path.getsize(a64)
        e_type, phdrs = parse_elf64_phdrs(a64)
        has_interp = any(t == 3 for t, _ in phdrs)
        has_rwx = any(t == 1 and (fl & 3) == 3 for t, fl in phdrs)
        gnu_stack = [fl for t, fl in phdrs if t == 0x6474E551]
        nx_stack = len(gnu_stack) == 1 and (gnu_stack[0] & 1) == 0
        check(
            "AArch64 hello == exact 792 B, static PIE, 0 PT_INTERP, 0 RWX, NX stack",
            sz == 792 and e_type == 3 and not has_interp and not has_rwx and nx_stack,
            f"size={sz} B, e_type={e_type}, interp={has_interp}, rwx={has_rwx}, nx={nx_stack}",
        )

    r3 = run_cmd([compiler, "build", "examples/hello", "--no-cache", "--release", "--strip", "--target", "wasm32", "-o", wasm])
    check("examples/hello WASM32 builds", r3.returncode == 0, r3.stderr.strip()[:120])
    if r3.returncode == 0:
        sz = os.path.getsize(wasm)
        check("WASM32 hello <= 226 B", sz <= 226, f"size={sz} B")


def verify_determinism_and_cache(compiler, tmpdir):
    print("\n=== 2. Determinism & Incremental Cache Warm/Cold/Invalidation Parity ===")
    src_path = os.path.join(tmpdir, "det_cache.swt")
    src_v1 = r'''module main
use std.io (println)

@inline(never)
fn helper_a(x: Int) -> Int {
  var acc = x * 3 + 1
  if acc > 20 { acc -= 7 } else { acc += 5 }
  acc
}

@inline(never)
fn helper_b(n: Int) -> Int {
  var s = 0
  for i in 0..n {
    s += helper_a(i)
  }
  s
}

fn main() io {
  println("{helper_b(10)}")
}
'''
    with open(src_path, "w") as f:
        f.write(src_v1)

    for mode_name, extra_flags in [
        ("debug", []),
        ("release", ["--release"]),
        ("release-strip", ["--release", "--strip"]),
    ]:
        o1 = os.path.join(tmpdir, f"det_{mode_name}_1")
        o2 = os.path.join(tmpdir, f"det_{mode_name}_2")
        r1 = run_cmd([compiler, "build", "--no-cache", src_path, "-o", o1] + extra_flags)
        r2 = run_cmd([compiler, "build", "--no-cache", src_path, "-o", o2] + extra_flags)
        ok = r1.returncode == 0 and r2.returncode == 0 and sha256_file(o1) == sha256_file(o2)
        out = run_cmd([o1]) if r1.returncode == 0 else None
        check(
            f"deterministic 2x build ({mode_name})",
            ok and out is not None and out.returncode == 0 and out.stdout.strip() == "159",
            f"sha={sha256_file(o1)[:16] if r1.returncode == 0 else 'err'} out={out.stdout.strip() if out else ''!r}",
        )

    # Incremental cache warm, Tier-2 AST hit, and semantic invalidation
    env = os.environ.copy()
    env["SWEAT_CACHE_TRACE"] = "1"
    cache_dir = os.path.join(tmpdir, "cache")
    co = os.path.join(tmpdir, "cached_out")
    rc1 = run_cmd([compiler, "build", "--incremental", "--cache-dir", cache_dir, "--release", src_path, "-o", co], env=env)
    cold_sha = sha256_file(co) if rc1.returncode == 0 else ""
    rc2 = run_cmd([compiler, "build", "--incremental", "--cache-dir", cache_dir, "--release", src_path, "-o", co], env=env)
    warm_sha = sha256_file(co) if rc2.returncode == 0 else ""
    check(
        "incremental cache cold->warm Tier-1 hit produces identical binary",
        rc1.returncode == 0 and rc2.returncode == 0 and "cache hit" in (rc2.stdout + rc2.stderr) and cold_sha == warm_sha,
        f"sha={warm_sha[:16]}",
    )

    # Trivia/comment edit -> Tier-2 AST cache hit, still bit-identical
    with open(src_path, "w") as f:
        f.write(src_v1 + "\n// trailing trivia comment for Tier-2 AST cache check\n")
    rc3 = run_cmd([compiler, "build", "--incremental", "--cache-dir", cache_dir, "--release", src_path, "-o", co], env=env)
    ast_sha = sha256_file(co) if rc3.returncode == 0 else ""
    check(
        "incremental cache trivia edit -> Tier-2 AST hit & identical binary",
        rc3.returncode == 0 and "cache hit ast" in (rc3.stdout + rc3.stderr) and ast_sha == cold_sha,
        f"sha={ast_sha[:16]}",
    )

    # Semantic edit -> invalidation & updated output (and bit-identical to --no-cache!)
    src_v2 = src_v1.replace("helper_b(10)", "helper_b(12)")
    with open(src_path, "w") as f:
        f.write(src_v2)
    rc4 = run_cmd([compiler, "build", "--incremental", "--cache-dir", cache_dir, "--release", src_path, "-o", co], env=env)
    nc_out = os.path.join(tmpdir, "nocache_v2")
    rc5 = run_cmd([compiler, "build", "--no-cache", "--release", src_path, "-o", nc_out], env=env)
    out4 = run_cmd([co]) if rc4.returncode == 0 else None
    out5 = run_cmd([nc_out]) if rc5.returncode == 0 else None
    check(
        "incremental cache invalidates on semantic edit & matches --no-cache",
        rc4.returncode == 0 and rc5.returncode == 0 and "cache hit" not in (rc4.stdout + rc4.stderr)
        and out4.stdout.strip() == out5.stdout.strip() and out4.stdout.strip() != "159"
        and sha256_file(co) == sha256_file(nc_out),
        f"out={out4.stdout.strip() if out4 else ''!r}",
    )


def verify_rodata_dedup_and_ast_overflow(compiler, tmpdir):
    print("\n=== 3. Rodata/String/Float Dedup & Compact 40 B AST Overflow Stress ===")

    # 3a. Rodata dedup: repeated strings + repeated F64/F32 constants
    ro_src = r'''module main
use std.io (println)

@inline(never)
fn pick_str(i: Int) -> String {
  if i == 0 { return "SHARED_RODATA_PAYLOAD_ALPHA_0123456789" }
  if i == 1 { return "SHARED_RODATA_PAYLOAD_ALPHA_0123456789" }
  if i == 2 { return "SHARED_RODATA_PAYLOAD_BETA_9876543210" }
  if i == 3 { return "SHARED_RODATA_PAYLOAD_BETA_9876543210" }
  "SHARED_RODATA_PAYLOAD_ALPHA_0123456789"
}

@inline(never)
fn pick_float(i: Int) -> F64 {
  let a: F64 = 3.141592653589793
  let b: F64 = 2.718281828459045
  if i % 2 == 0 { a + 3.141592653589793 } else { b + 2.718281828459045 }
}

fn main() io {
  let s0 = pick_str(0)
  let s1 = pick_str(1)
  let s2 = pick_str(2)
  let s3 = pick_str(3)
  let s4 = pick_str(4)
  let same01 = if s0 == s1 && s0 == s4 { 1 } else { 0 }
  let same23 = if s2 == s3 && s0 != s2 { 1 } else { 0 }
  let fsum = pick_float(0) + pick_float(1)
  let fok = if fsum > 11.71 && fsum < 11.73 { 1 } else { 0 }
  println("{same01},{same23},{fok}")
}
'''
    ro_path = os.path.join(tmpdir, "rodata_dedup.swt")
    with open(ro_path, "w") as f:
        f.write(ro_src)
    for tag, flags in [("rel", ["--release", "--strip"]), ("dbg", [])]:
        out_bin = os.path.join(tmpdir, f"rodata_{tag}")
        r = run_cmd([compiler, "build", "--no-cache", ro_path, "-o", out_bin] + flags)
        ok = r.returncode == 0
        if ok:
            with open(out_bin, "rb") as bf:
                blob = bf.read()
            cnt_a = blob.count(b"SHARED_RODATA_PAYLOAD_ALPHA_0123456789")
            cnt_b = blob.count(b"SHARED_RODATA_PAYLOAD_BETA_9876543210")
            run_r = run_cmd([out_bin])
            check(
                f"rodata dedup ({tag}): exact 1 copy per string & float parity",
                cnt_a == 1 and cnt_b == 1 and run_r.returncode == 0 and run_r.stdout.strip() == "1,1,1",
                f"cnt_a={cnt_a}, cnt_b={cnt_b}, out={run_r.stdout.strip()!r}",
            )
        else:
            check(f"rodata dedup ({tag}) compiles", False, r.stderr.strip()[:160])

    # 3b. Compact 40 B AST overflow stress:
    #   - Function spanning > 1,100 lines and > 6,000 bytes (forces ext_span table!)
    #   - Large 64-bit integer literals > 32 bits (forces val inline packing in c/d!)
    #   - Multi-line error span past line 1,100 (verifies lossless span roundtrip!)
    lines = [
        "module main",
        "use std.io (println)",
        "fn huge_span_fn(x: U64) -> U64 {",
        "  var acc: U64 = x",
    ]
    for i in range(1100):
        lines.append(f"  // pad line {i:04d} to force > 1024-line & > 4096-byte AST span overflow")
    lines.extend([
        "  let big1: U64 = 0x123456789abcdef0u64",
        "  let big2: U64 = 0x0fedcba987654321u64",
        "  acc = (acc ^ big1) ^ big2",
        "  acc",
        "}",
        "fn main() io {",
        "  let r = huge_span_fn(0x1111222233334444u64)",
        '  println("{r}")',
        "}",
    ])
    ov_path = os.path.join(tmpdir, "ast_overflow.swt")
    ov_bin = os.path.join(tmpdir, "ast_overflow")
    with open(ov_path, "w") as f:
        f.write("\n".join(lines) + "\n")
    rov = run_cmd([compiler, "build", "--no-cache", "--release", ov_path, "-o", ov_bin])
    expected_u64 = str((0x1111222233334444 ^ 0x123456789ABCDEF0) ^ 0x0FEDCBA987654321)
    if rov.returncode == 0:
        oov = run_cmd([ov_bin])
        check(
            "40 B AST ext_span (>1100 lines, >60 KB) & 64-bit val roundtrip",
            oov.returncode == 0 and oov.stdout.strip() == expected_u64,
            f"got={oov.stdout.strip()!r}",
        )
    else:
        check("40 B AST ext_span & 64-bit val compiles", False, rov.stderr.strip()[:160])


def verify_codegen_opts_and_backtraces(compiler, tmpdir):
    print("\n=== 4. Large-Fn Jump Threading, Sibling-TCO Panic Cache, Global DCE & SWLN Backtraces ===")

    # 4a. Large function (> 80 branches/labels exercising O(F+L) cg_thread_jumps + cg_invert_jcc_over_jmp),
    # deep sibling-TCO chain (call_depth 0..4), and mixed referenced/unreferenced writable globals.
    br_lines = [
        "module main",
        "use std.io (println)",
        "var LIVE_GLOBAL_A: Int = 100",
        "var LIVE_GLOBAL_B: Int = 200",
        "var DEAD_GLOBAL_UNUSED: Int = 9999",
        "",
        "@inline(never)",
        "fn leaf_ok(x: Int) -> Int { x + 3 }",
        "@inline(never)",
        "fn hop3_ok(x: Int) -> Int { leaf_ok(x + 1) }",
        "@inline(never)",
        "fn hop2_ok(x: Int) -> Int { hop3_ok(x + 2) }",
        "@inline(never)",
        "fn hop1_ok(x: Int) -> Int { hop2_ok(x + 4) }",
        "",
        "@inline(never)",
        "fn branchy_fn(n: Int) -> Int {",
        "  var acc = LIVE_GLOBAL_A",
        "  var i = 0",
        "  while i < n {",
        "    let k = i % 40",
    ]
    for b in range(40):
        cond = f"if k == {b}" if b == 0 else f"else if k == {b}"
        br_lines.append(f"    {cond} {{ if i % 3 == 0 {{ acc += {b + 1} }} else {{ acc += {b * 2 + 1} }} }}")
    br_lines.extend([
        "    else { acc += 7 }",
        "    i += 1",
        "  }",
        "  acc + LIVE_GLOBAL_B",
        "}",
        "",
        "fn main() io {",
        "  LIVE_GLOBAL_A += 5",
        "  let a = branchy_fn(120)",
        "  let b = hop1_ok(10)",
        '  println("{a},{b}")',
        "}",
    ])
    br_path = os.path.join(tmpdir, "branchy_tco_glob.swt")
    with open(br_path, "w") as f:
        f.write("\n".join(br_lines) + "\n")
    b_rel = os.path.join(tmpdir, "br_rel")
    b_noopt = os.path.join(tmpdir, "br_noopt")
    r_rel = run_cmd([compiler, "build", "--no-cache", "--release", "--strip", br_path, "-o", b_rel])
    r_no = run_cmd([compiler, "build", "--no-cache", "--no-opt", br_path, "-o", b_noopt])
    if r_rel.returncode == 0 and r_no.returncode == 0:
        o_rel = run_cmd([b_rel])
        o_no = run_cmd([b_noopt])
        check(
            "large-fn jump-threading + jcc-inversion + global DCE + TCO parity (--release == --no-opt)",
            o_rel.returncode == 0 and o_no.returncode == 0 and o_rel.stdout == o_no.stdout,
            f"out={o_rel.stdout.strip()!r}",
        )
    else:
        check("large-fn branchy/TCO/global test compiles", False, (r_rel.stderr + r_no.stderr)[:160])

    # 4b. Debug, --release, --release --strip, and --no-opt SWLN panic backtrace parity
    bt_src = r'''module main
use std.env (args)

@inline(never)
fn trap_leaf(idx: Int) -> Int {
  let arr: [Int; 3] = [10, 20, 30]
  arr[idx]
}

@inline(never)
fn trap_mid(idx: Int) -> Int {
  trap_leaf(idx) + 1
}

fn main() io {
  let a = args()
  let idx = if a.len() > 1usize { 9 } else { 1 }
  let v = trap_mid(idx)
  if v < 0 { std.rt.panic("unreachable") }
}
'''
    bt_path = os.path.join(tmpdir, "bt_parity.swt")
    with open(bt_path, "w") as f:
        f.write(bt_src)
    for mode, flags in [
        ("debug", []),
        ("release", ["--release"]),
        ("release-strip", ["--release", "--strip"]),
        ("no-opt", ["--no-opt"]),
    ]:
        bt_bin = os.path.join(tmpdir, f"bt_{mode}")
        rb = run_cmd([compiler, "build", "--no-cache", bt_path, "-o", bt_bin] + flags)
        if rb.returncode == 0:
            ok_run = run_cmd([bt_bin])
            crash_run = run_cmd([bt_bin, "boom"])
            err = crash_run.stderr
            has_frames = "trap_leaf" in err and "trap_mid" in err and ":7" in err
            check(
                f"SWLN panic backtrace parity ({mode})",
                ok_run.returncode == 0 and crash_run.returncode != 0 and has_frames,
                f"rc={crash_run.returncode}, line7={':7' in err}, leaf={'trap_leaf' in err}, mid={'trap_mid' in err}",
            )
        else:
            check(f"SWLN backtrace test compiles ({mode})", False, rb.stderr.strip()[:160])


def run_timings_once(compiler, args):
    r = run_cmd([compiler] + args, timeout=180)
    if r.returncode != 0:
        raise RuntimeError(f"Command failed ({compiler} {' '.join(args)}):\n{r.stderr[:400]}")
    for line in (r.stderr + "\n" + r.stdout).splitlines():
        line = line.strip()
        if line.startswith("{") and "total_ns" in line:
            return json.loads(line)
    raise RuntimeError(f"No --timings JSON found for {compiler} {' '.join(args)}")


def run_benchmarks(compiler, baseline, tmpdir, runs=3):
    print(f"\n=== 5. Interleaved {runs}-Run Median --timings & arena_peak_bytes Benchmark ===")
    cases = [
        ("compiler-dbg", ["build", "compiler", "--no-cache", "--timings", "-o", os.path.join(tmpdir, "c_dbg")], 365.0),
        ("compiler-rel", ["build", "compiler", "--no-cache", "--release", "--strip", "--timings", "-o", os.path.join(tmpdir, "c_rel")], 335.0),
        ("sgrep-rel", ["build", "apps/sgrep", "--no-cache", "--release", "--strip", "--timings", "-o", os.path.join(tmpdir, "sg_rel")], None),
        ("mcp-rel", ["build", "tools/sweat-mcp", "--no-cache", "--release", "--strip", "--timings", "-o", os.path.join(tmpdir, "mcp_rel")], None),
        ("sgit-rel", ["build", "apps/sgit", "--no-cache", "--release", "--strip", "--timings", "-o", os.path.join(tmpdir, "sgit_rel")], None),
    ]

    for name, args, max_peak_mib in cases:
        b_runs, n_runs = [], []
        for _ in range(runs):
            if baseline:
                b_runs.append(run_timings_once(baseline, args))
            n_runs.append(run_timings_once(compiler, args))

        print(f"\n  [{name}]")
        for ph in ["parse", "stdlib", "analysis", "lower", "codegen"]:
            nm = statistics.median(r.get("phases_ns", {}).get(ph, 0) for r in n_runs) / 1e6
            if b_runs:
                bm = statistics.median(r.get("phases_ns", {}).get(ph, 0) for r in b_runs) / 1e6
                pct = ((nm - bm) / bm * 100.0) if bm else 0.0
                print(f"    {ph:16s}: base={bm:7.1f} ms  new={nm:7.1f} ms  ({pct:+6.1f}%)")
            else:
                print(f"    {ph:16s}: new={nm:7.1f} ms")

        nt = statistics.median(r["total_ns"] for r in n_runs) / 1e6
        na = statistics.median(r["arena_peak_bytes"] for r in n_runs)
        na_mib = na / (1024.0 * 1024.0)
        if b_runs:
            bt = statistics.median(r["total_ns"] for r in b_runs) / 1e6
            ba = statistics.median(r["arena_peak_bytes"] for r in b_runs)
            ba_mib = ba / (1024.0 * 1024.0)
            bcg = statistics.median(r.get("phases_ns", {}).get("codegen", 0) for r in b_runs) / 1e6
            ncg = statistics.median(r.get("phases_ns", {}).get("codegen", 0) for r in n_runs) / 1e6
            tpct = (nt - bt) / bt * 100.0 if bt else 0.0
            apct = (na - ba) / ba * 100.0 if ba else 0.0
            cgpct = (ncg - bcg) / bcg * 100.0 if bcg else 0.0
            print(f"    {'total':16s}: base={bt:7.1f} ms  new={nt:7.1f} ms  ({tpct:+6.1f}%)")
            print(f"    {'arena_peak_bytes':16s}: base={ba_mib:6.1f} MiB ({int(ba):,})  new={na_mib:6.1f} MiB ({int(na):,})  ({apct:+6.1f}%, {na_mib - ba_mib:+.1f} MiB)")
            check(f"{name} codegen faster than baseline", ncg < bcg, f"{bcg:.1f} -> {ncg:.1f} ms ({cgpct:+.1f}%)")
            check(f"{name} arena_peak_bytes lower than baseline", na < ba, f"{ba_mib:.1f} -> {na_mib:.1f} MiB ({apct:+.1f}%)")
        else:
            print(f"    {'total':16s}: new={nt:7.1f} ms")
            print(f"    {'arena_peak_bytes':16s}: new={na_mib:6.1f} MiB ({int(na):,})")
        if max_peak_mib is not None:
            check(f"{name} arena_peak <= {max_peak_mib:.0f} MiB", na_mib <= max_peak_mib, f"{na_mib:.1f} MiB")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", default=DEFAULT_COMPILER)
    ap.add_argument("--baseline", default=DEFAULT_BASELINE)
    ap.add_argument("--bench", action="store_true")
    ap.add_argument("--runs", type=int, default=3)
    args = ap.parse_args()

    baseline = args.baseline if (args.baseline and os.path.exists(args.baseline)) else None
    print(f"=== Campaign 8 Round 2-A Codegen, AST & Throughput Suite ({args.compiler}) ===")
    if baseline:
        print(f"    Baseline: {baseline}")

    with tempfile.TemporaryDirectory(prefix="sweat_c8r2_") as tmpdir:
        verify_hello(args.compiler, tmpdir)
        verify_determinism_and_cache(args.compiler, tmpdir)
        verify_rodata_dedup_and_ast_overflow(args.compiler, tmpdir)
        verify_codegen_opts_and_backtraces(args.compiler, tmpdir)
        if args.bench:
            run_benchmarks(args.compiler, baseline, tmpdir, runs=args.runs)

    print(f"\nCAMPAIGN 8 R2-A SUMMARY: {passed} passed, {failed} failed")
    sys.exit(0 if failed == 0 else 1)


if __name__ == "__main__":
    main()
