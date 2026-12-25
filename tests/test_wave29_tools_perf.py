#!/usr/bin/env python3
"""Wave 29 (Campaign 6): CLI & Developer Tools Performance & Parity Suite.

Verifies byte-exact output parity, adversarial edge-case rejection,
and `@forbid(unsafe)` safety-audit compliance across Sweat's flagship CLI
and developer tools:
  sjq, sloc, syq, sfzf, scsv, ssort, sdiff, sgrep -z, sweat-mcp, sgit.

Usage:
  python3 tests/test_wave29_tools_perf.py
  python3 tests/test_wave29_tools_perf.py --bench
  python3 tests/test_wave29_tools_perf.py --bench --base-dir /tmp --base-prefix w29_base_
"""

from __future__ import annotations

import argparse
import gzip
import json
import os
import random
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BUILD = ROOT / "build"
COMPILER = BUILD / "sweat-stage2"
DOCS = ROOT / "docs"

PASSED = 0
FAILED = 0
BENCH_ROWS: list[tuple[str, float | None, float]] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    global PASSED, FAILED
    if ok:
        PASSED += 1
        print(f"  PASS  {name}")
    else:
        FAILED += 1
        print(f"  FAIL  {name}" + (f": {detail}" if detail else ""))


def tool_path(name: str) -> Path:
    return BUILD / name


def base_path(args: argparse.Namespace, name: str) -> Path | None:
    if not args.base_dir:
        return None
    p = Path(args.base_dir) / f"{args.base_prefix}{name}"
    return p if p.is_file() else None


def run_cmd(
    cmd: list[str],
    *,
    inp: bytes | None = None,
    env: dict[str, str] | None = None,
    cwd: str | Path | None = None,
) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(cmd, input=inp, capture_output=True, env=env, cwd=cwd, timeout=60)


def bench_ab(
    label: str,
    opt_cmd: list[str],
    base_cmd: list[str] | None,
    *,
    inp: bytes | None = None,
    env: dict[str, str] | None = None,
    iters: int = 7,
    check_exact: bool = True,
    sort_lines: bool = False,
) -> None:
    ro = run_cmd(opt_cmd, inp=inp, env=env)
    if ro.returncode not in (0, 1):
        check(f"{label} (opt exit)", False, f"rc={ro.returncode} err={ro.stderr[:200]!r}")
        return
    if base_cmd is not None:
        rb = run_cmd(base_cmd, inp=inp, env=env)
        if check_exact:
            a_out, b_out = rb.stdout, ro.stdout
            if sort_lines:
                a_out = b"\n".join(sorted(a_out.splitlines()))
                b_out = b"\n".join(sorted(b_out.splitlines()))
            if rb.returncode != ro.returncode or a_out != b_out:
                check(
                    f"{label} (A/B parity)",
                    False,
                    f"rc {rb.returncode} vs {ro.returncode}, len {len(rb.stdout)} vs {len(ro.stdout)}",
                )
                return
    to: list[float] = []
    tb: list[float] = []
    for _ in range(iters):
        if base_cmd is not None:
            t0 = time.perf_counter()
            subprocess.run(base_cmd, input=inp, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=env, timeout=60)
            tb.append((time.perf_counter() - t0) * 1000.0)
        t0 = time.perf_counter()
        subprocess.run(opt_cmd, input=inp, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=env, timeout=60)
        to.append((time.perf_counter() - t0) * 1000.0)
    mo = min(to)
    mb = min(tb) if tb else None
    BENCH_ROWS.append((label, mb, mo))


def check_safety_audits() -> None:
    print("[1] Safety Audits (--strict)")
    targets = [
        "apps/sjq",
        "apps/sloc",
        "apps/syq",
        "apps/sfzf",
        "apps/scsv",
        "apps/ssort",
        "apps/sdiff",
        "apps/sgit",
        "packages/sweat-vcs",
        "tools/sweat-mcp",
    ]
    for target in targets:
        r = run_cmd([str(COMPILER), "safety-audit", target, "--strict"], cwd=ROOT)
        out = (r.stdout + r.stderr).decode("utf-8", "replace")
        check(f"safety-audit --strict {target}", r.returncode == 0 and "0 safety-boundary finding(s)" in out, out.strip())


def test_sjq(tmp: Path, args: argparse.Namespace) -> None:
    print("[2] sjq correctness, adversarial JSON & benchmarks")
    exe = str(tool_path("sjq"))
    bp = base_path(args, "sjq")
    rows = [{"id": i, "name": f"user_{i:05d}", "score": (i * 37) % 1000, "active": (i % 2 == 0)} for i in range(50_000)]
    f_spaced = tmp / "sjq_spaced.json"
    f_compact = tmp / "sjq_compact.json"
    f_obj = tmp / "sjq_obj.json"
    f_spaced.write_text(json.dumps(rows))
    f_compact.write_text(json.dumps(rows, separators=(",", ":")))
    f_obj.write_text(json.dumps({"meta": "ok", "rows": rows}))

    r1 = run_cmd([exe, "length", str(f_spaced)])
    check("sjq length (50k spaced)", r1.returncode == 0 and r1.stdout.strip() == b"50000", r1.stdout[:80].decode("utf-8", "replace"))
    r2 = run_cmd([exe, ".rows | length", str(f_obj)])
    check("sjq '.rows | length' (50k)", r2.returncode == 0 and r2.stdout.strip() == b"50000")
    r3 = run_cmd([exe, "-r", ".[].name", str(f_spaced)])
    lines3 = r3.stdout.decode().splitlines()
    check("sjq -r '.[].name' (50k spaced)", r3.returncode == 0 and len(lines3) == 50_000 and lines3[0] == "user_00000" and lines3[-1] == "user_49999")
    r4 = run_cmd([exe, "-r", ".[] | select(.score >= 500) | .name", str(f_spaced)])
    exp4 = [x["name"] for x in rows if x["score"] >= 500]
    check("sjq -r select(.score >= 500)", r4.returncode == 0 and r4.stdout.decode().splitlines() == exp4)

    bad_cases = [
        ("trailing garbage", b"[1, 2, 3] trailing"),
        ("trailing comma", b"[1, 2,]"),
        ("leading zero", b"[01]"),
        ("raw control char", b'["a\x01b"]'),
        ("unclosed array", b"[1, 2"),
        ("bad escape", b'["\\x"]'),
        ("bad literal", b"[tru]"),
        ("missing colon", b'[{"a" 1}]'),
    ]
    for label, payload in bad_cases:
        rb = run_cmd([exe, "length"], inp=payload)
        check(f"sjq rejects invalid JSON ({label})", rb.returncode == 2 and rb.stdout == b"", f"rc={rb.returncode} out={rb.stdout!r}")

    if args.bench:
        b = str(bp) if bp else None
        bench_ab("sjq length (50k spaced, 3.4MB)", [exe, "length", str(f_spaced)], [b, "length", str(f_spaced)] if b else None)
        bench_ab("sjq length (50k compact)", [exe, "length", str(f_compact)], [b, "length", str(f_compact)] if b else None)
        bench_ab("sjq '.rows | length' (50k)", [exe, ".rows | length", str(f_obj)], [b, ".rows | length", str(f_obj)] if b else None)
        bench_ab("sjq -r '.[].name' (50k spaced)", [exe, "-r", ".[].name", str(f_spaced)], [b, "-r", ".[].name", str(f_spaced)] if b else None)
        bench_ab(
            "sjq -r select(>=500) (50k spaced)",
            [exe, "-r", ".[] | select(.score >= 500) | .name", str(f_spaced)],
            [b, "-r", ".[] | select(.score >= 500) | .name", str(f_spaced)] if b else None,
        )


def test_sloc(tmp: Path, args: argparse.Namespace) -> None:
    print("[3] sloc correctness, determinism & benchmarks")
    exe = str(tool_path("sloc"))
    bp = base_path(args, "sloc")
    r_par = run_cmd([exe, "--json", "--files", str(ROOT / "compiler/src")])
    r_one = run_cmd([exe, "-j1", "--json", "--files", str(ROOT / "compiler/src")])
    check("sloc --json -j1 == parallel on compiler/src", r_par.returncode == 0 and r_par.stdout == r_one.stdout)
    if bp:
        rb = run_cmd([str(bp), "--json", "--files", str(ROOT / "compiler/src")])
        check("sloc byte-identical to baseline on compiler/src", rb.returncode == 0 and rb.stdout == r_par.stdout)

    # Edge cases: NUL binary file skipped, nested comments, string literals with //
    edir = tmp / "sloc_edge"
    edir.mkdir()
    (edir / "a.swt").write_text('fn main() {\n  let s = "// not comment /* neither */"\n  // real comment\n  /* block\n     comment */\n}\n')
    (edir / "bin.swt").write_bytes(b"fn x() {}\x00binary\n")
    re = run_cmd([exe, "--json", str(edir)])
    data = json.loads(re.stdout)
    check("sloc edge counts + binary skip", re.returncode == 0 and data["total"]["files"] == 1 and data["total"]["code"] == 3 and data["total"]["comments"] == 3, str(data))

    if args.bench:
        b = str(bp) if bp else None
        bench_ab("sloc compiler/src (parallel)", [exe, str(ROOT / "compiler/src")], [b, str(ROOT / "compiler/src")] if b else None)
        bench_ab("sloc -j1 compiler/src", [exe, "-j1", str(ROOT / "compiler/src")], [b, "-j1", str(ROOT / "compiler/src")] if b else None)


def test_syq(tmp: Path, args: argparse.Namespace) -> None:
    print("[4] syq correctness, adversarial YAML & benchmarks")
    exe = str(tool_path("syq"))
    bp = base_path(args, "syq")
    f_map = tmp / "syq_data.yaml"
    with open(f_map, "w") as f:
        f.write("rows:\n")
        for i in range(10_000):
            f.write(f"  - id: {i}\n    name: item_{i:05d}\n    active: {'true' if i % 2 == 0 else 'false'}\n")
    f_list = tmp / "syq_list.yaml"
    with open(f_list, "w") as f:
        f.write("rows:\n")
        for i in range(10_000):
            f.write(f"  - val_{i:05d}\n")

    r1 = run_cmd([exe, ".rows | length", str(f_map)])
    check("syq '.rows | length' (10k mappings)", r1.returncode == 0 and r1.stdout.strip() == b"10000")
    r2 = run_cmd([exe, ".rows | length", str(f_list)])
    check("syq '.rows | length' (10k scalars)", r2.returncode == 0 and r2.stdout.strip() == b"10000")
    r3 = run_cmd([exe, "-r", ".rows[] | select(.active == true) | .name", str(f_map)])
    lines3 = r3.stdout.decode().splitlines()
    check("syq general DOM filter (10k mappings)", r3.returncode == 0 and len(lines3) == 5000 and lines3[0] == "item_00000" and lines3[-1] == "item_09998")

    # Anchors, aliases & merge keys
    f_merge = tmp / "merge.yaml"
    f_merge.write_text("base: &b\n  k: 1\n  v: ok\nchild:\n  <<: *b\n  k: 2\n")
    rm = run_cmd([exe, "-r", ".child.v", str(f_merge)])
    check("syq anchor/alias/merge key", rm.returncode == 0 and rm.stdout.strip() == b"ok")

    # Adversarial invalid YAML
    bad_yaml = [
        ("duplicate key", b"rows:\n  - a: 1\n    a: 2\n"),
        ("tab indentation", b"rows:\n\t- a: 1\n"),
        ("unterminated quote", b'rows:\n  - "unclosed\n'),
        ("excessive nesting", b"a:\n" + b"".join(b" " * (2 * i) + f"k{i}:\n".encode() for i in range(1, 70)) + b" " * 140 + b"v: 1\n"),
    ]
    for label, payload in bad_yaml:
        rb = run_cmd([exe, ".rows | length"], inp=payload)
        check(f"syq rejects invalid YAML ({label})", rb.returncode == 1 and rb.stdout == b"", f"rc={rb.returncode} out={rb.stdout!r}")

    if args.bench:
        b = str(bp) if bp else None
        bench_ab("syq '.rows | length' (10k maps)", [exe, ".rows | length", str(f_map)], [b, ".rows | length", str(f_map)] if b else None)
        bench_ab("syq '.rows | length' (10k list)", [exe, ".rows | length", str(f_list)], [b, ".rows | length", str(f_list)] if b else None)
        bench_ab(
            "syq DOM select (10k maps)",
            [exe, "-r", ".rows[] | select(.active == true) | .name", str(f_map)],
            [b, "-r", ".rows[] | select(.active == true) | .name", str(f_map)] if b else None,
        )


def test_sfzf(tmp: Path, args: argparse.Namespace) -> None:
    print("[5] sfzf correctness & benchmarks")
    exe = str(tool_path("sfzf"))
    bp = base_path(args, "sfzf")
    f_paths = tmp / "sfzf_paths.txt"
    with open(f_paths, "w") as f:
        for i in range(100_000):
            f.write(f"src/pkg_{i % 100:02d}/mod_{i % 200:03d}/handler_{i:06d}.swt\n")
    raw = f_paths.read_bytes()

    for label, qargs in [
        ("fuzzy mod42han (file)", ["--filter", "mod42han", "--input", str(f_paths)]),
        ("fuzzy mod42han --score (stdin)", ["--filter", "mod42han", "--score"]),
        ("fuzzy multi-term", ["--filter", "pkg_07 handler_099", "--score", "--input", str(f_paths)]),
        ("exact match", ["--exact", "--filter", "mod_042/handler_000442", "--input", str(f_paths)]),
        ("no-sort", ["--no-sort", "--filter", "mod42han", "--input", str(f_paths)]),
    ]:
        use_stdin = "--input" not in qargs
        ro = run_cmd([exe] + qargs, inp=raw if use_stdin else None)
        ok = ro.returncode == 0 and len(ro.stdout) > 0
        if bp:
            rb = run_cmd([str(bp)] + qargs, inp=raw if use_stdin else None)
            ok = ok and rb.returncode == ro.returncode and rb.stdout == ro.stdout
        check(f"sfzf {label}", ok)

    if args.bench:
        b = str(bp) if bp else None
        bench_ab("sfzf --filter mod42han (100k file)", [exe, "--filter", "mod42han", "--input", str(f_paths)], [b, "--filter", "mod42han", "--input", str(f_paths)] if b else None)
        bench_ab("sfzf --filter mod42han (100k stdin)", [exe, "--filter", "mod42han"], [b, "--filter", "mod42han"] if b else None, inp=raw)
        bench_ab("sfzf --filter handler_099999 (100k)", [exe, "--filter", "handler_099999", "--input", str(f_paths)], [b, "--filter", "handler_099999", "--input", str(f_paths)] if b else None)


def test_scsv(tmp: Path, args: argparse.Namespace) -> None:
    print("[6] scsv correctness, RFC 4180 & benchmarks")
    exe = str(tool_path("scsv"))
    bp = base_path(args, "scsv")
    f_plain = tmp / "scsv_500k.csv"
    with open(f_plain, "w") as f:
        f.write("one,two,three,four\n")
        for i in range(500_000):
            f.write(f"k{i:06d},mid_{i % 97},v{i * 3},tail\n")
    f_quoted = tmp / "scsv_quoted_200k.csv"
    with open(f_quoted, "w") as f:
        f.write("id,name,region,note\n")
        for i in range(200_000):
            reg = "us-east" if i % 4 == 0 else "eu-west"
            f.write(f'{i},"item, ""{i}""",{reg},"note {i % 10}"\n')

    r_bad = run_cmd([exe, "-c", "a"], inp=b'a,b\n"x"y,2\n')
    check("scsv rejects malformed mid-field quote", r_bad.returncode == 1)

    r_q = run_cmd([exe, "-c", "id,name", "--where", "region=us-east", str(f_quoted)])
    check("scsv quoted --where (200k)", r_q.returncode == 0 and len(r_q.stdout.splitlines()) == 50_001)

    if args.bench:
        b = str(bp) if bp else None
        bench_ab("scsv -c one,three (500k)", [exe, "-c", "one,three", str(f_plain)], [b, "-c", "one,three", str(f_plain)] if b else None)
        bench_ab(
            "scsv quoted --where (200k)",
            [exe, "-c", "id,name", "--where", "region=us-east", str(f_quoted)],
            [b, "-c", "id,name", "--where", "region=us-east", str(f_quoted)] if b else None,
        )


def test_ssort(tmp: Path, args: argparse.Namespace) -> None:
    print("[7] ssort correctness & benchmarks")
    exe = str(tool_path("ssort"))
    bp = base_path(args, "ssort")
    rng = random.Random(42)
    f_keys = tmp / "ssort_keys.txt"
    with open(f_keys, "w") as f:
        for _ in range(250_000):
            f.write(f"{rng.randrange(1_000_000):06d}\n")
    f_long = tmp / "ssort_long.txt"
    with open(f_long, "w") as f:
        for _ in range(250_000):
            f.write(f"2026-12-{rng.randint(1,28):02d}T{rng.randint(0,23):02d}:{rng.randint(0,59):02d}:{rng.randint(0,59):02d}Z srv-{rng.randint(1,999):03d} req={rng.randrange(10**9):09d}\n")
    f_num = tmp / "ssort_num.txt"
    with open(f_num, "w") as f:
        for i in range(250_000):
            f.write(f"{rng.randint(-1_000_000, 1_000_000)} item_{i}\n")
    f_col = tmp / "ssort_col.txt"
    with open(f_col, "w") as f:
        for _ in range(250_000):
            f.write(f"grp{rng.randint(0,99):02d},user_{rng.randrange(100_000):05d},{rng.randint(0,999_999)}\n")

    # Reference check on small tricky inputs (embedded NULs, long keys > 5, -k2,2r, -u, -s, -f)
    tricky = b"a,abcde,10\nb,abcde\x00,2\nc,abcdeX,3\nd,abcd,4\ne,ABCDE,5\nf,abcdeY,1\n"
    for label, sargs in [
        ("tricky -t, -k2,2", ["-t,", "-k2,2"]),
        ("tricky -t, -k2,2r", ["-t,", "-k2,2r"]),
        ("tricky -t, -k2,2f", ["-t,", "-k2,2f"]),
        ("tricky -t, -k2,2 -u", ["-t,", "-k2,2", "-u"]),
        ("tricky -t, -k3,3n", ["-t,", "-k3,3n"]),
    ]:
        ro = run_cmd([exe] + sargs, inp=tricky)
        ok = ro.returncode == 0
        if bp:
            rb = run_cmd([str(bp)] + sargs, inp=tricky)
            ok = ok and rb.stdout == ro.stdout
        check(f"ssort {label}", ok)

    if args.bench:
        b = str(bp) if bp else None
        raw_keys = f_keys.read_bytes()
        bench_ab("ssort 250k keys", [exe, str(f_keys)], [b, str(f_keys)] if b else None)
        bench_ab("ssort 250k keys (stdin)", [exe], [b] if b else None, inp=raw_keys)
        bench_ab("ssort 250k long lines", [exe, str(f_long)], [b, str(f_long)] if b else None)
        bench_ab("ssort 250k -n", [exe, "-n", str(f_num)], [b, "-n", str(f_num)] if b else None)
        bench_ab("ssort 250k -t, -k2,2", [exe, "-t,", "-k2,2", str(f_col)], [b, "-t,", "-k2,2", str(f_col)] if b else None)
        bench_ab("ssort 250k -t, -k2,2r", [exe, "-t,", "-k2,2r", str(f_col)], [b, "-t,", "-k2,2r", str(f_col)] if b else None)
        bench_ab("ssort 250k -t, -k3,3n", [exe, "-t,", "-k3,3n", str(f_col)], [b, "-t,", "-k3,3n", str(f_col)] if b else None)


def test_sdiff(tmp: Path, args: argparse.Namespace) -> None:
    print("[8] sdiff correctness & benchmarks")
    exe = str(tool_path("sdiff"))
    bp = base_path(args, "sdiff")
    lines = [f"row_{i:06d},val={i * 7 % 997},payload=abcdef0123456789\n" for i in range(200_000)]
    fa = tmp / "diff_a.txt"
    fb_blk = tmp / "diff_b_block.txt"
    fb_sz = tmp / "diff_b_sz.txt"
    fa.write_text("".join(lines))
    blk = list(lines)
    for k in range(100, 112):
        blk[k] = f"row_{k:06d},val=BLOCK_EDITED_{k},payload=zzzzzzzz\n"
    fb_blk.write_text("".join(blk))
    fb_sz.write_text("".join(lines) + "extra\n")

    ru = run_cmd([exe, "-u", str(fa), str(fb_blk)])
    check("sdiff -u 12-line block edit", ru.returncode == 1 and b"@@ -98,18 +98,18 @@" in ru.stdout)
    rq = run_cmd([exe, "-q", str(fa), str(fb_sz)])
    check("sdiff -q diff size", rq.returncode == 1 and b"differ" in rq.stdout)
    ri = run_cmd([exe, "-q", str(fa), str(fa)])
    check("sdiff -q same file", ri.returncode == 0 and ri.stdout == b"")

    if args.bench:
        b = str(bp) if bp else None
        bench_ab("sdiff -u 200k (12-line block)", [exe, "-u", str(fa), str(fb_blk)], [b, "-u", str(fa), str(fb_blk)] if b else None)
        bench_ab("sdiff -q 200k (diff size)", [exe, "-q", str(fa), str(fb_sz)], [b, "-q", str(fa), str(fb_sz)] if b else None)
        bench_ab("sdiff -q 200k (same file)", [exe, "-q", str(fa), str(fa)], [b, "-q", str(fa), str(fa)] if b else None)


def test_sgrep_zip(tmp: Path, args: argparse.Namespace) -> None:
    print("[9] sgrep -z correctness & benchmarks")
    exe = str(tool_path("sgrep"))
    bp = base_path(args, "sgrep")
    zstd_bin = shutil.which("zstd")
    zdir = tmp / "sgrep_mix32"
    zdir.mkdir()
    payload = "".join(
        f"2026-12-25 line_{i:06d} module=alpha status=ok {'NEEDLE_HIT' if i % 5000 == 0 else 'normal_text'}\n"
        for i in range(40_000)
    ).encode()
    gz_bytes = gzip.compress(payload, compresslevel=1)
    zst_bytes = None
    if zstd_bin:
        rawp = tmp / "sgrep_raw.log"
        zstp = tmp / "sgrep_raw.zst"
        rawp.write_bytes(payload)
        subprocess.run([zstd_bin, "-q", "-1", str(rawp), "-o", str(zstp)], check=True)
        zst_bytes = zstp.read_bytes()
    for i in range(32):
        if i % 2 == 0 or zst_bytes is None:
            (zdir / f"f_{i:02d}.gz").write_bytes(gz_bytes)
        else:
            (zdir / f"f_{i:02d}.zst").write_bytes(zst_bytes)

    ro = run_cmd([exe, "-z", "-c", "NEEDLE_HIT", str(zdir)])
    lines = ro.stdout.decode().splitlines()
    check("sgrep -z -c 32 mixed archives", ro.returncode == 0 and len(lines) == 32 and all(l.endswith(":8") for l in lines))

    bad_gz = tmp / "corrupt.gz"
    bad_gz.write_bytes(b"\x1f\x8b\x08\x00broken_gzip_data")
    re = run_cmd([exe, "-z", "NEEDLE", str(bad_gz)])
    check("sgrep -z reports corrupt gzip (exit 2)", re.returncode == 2 and b"gzip:" in re.stderr)

    if args.bench:
        b = str(bp) if bp else None
        bench_ab("sgrep -z -c 32x2.3MB mixed", [exe, "-z", "-c", "NEEDLE_HIT", str(zdir)], [b, "-z", "-c", "NEEDLE_HIT", str(zdir)] if b else None)
        bench_ab("sgrep -z    32x2.3MB mixed", [exe, "-z", "NEEDLE_HIT", str(zdir)], [b, "-z", "NEEDLE_HIT", str(zdir)] if b else None)


def test_sweat_mcp(tmp: Path, args: argparse.Namespace) -> None:
    print("[10] sweat-mcp correctness & benchmarks")
    exe = str(tool_path("sweat-mcp"))
    bp = base_path(args, "sweat-mcp")
    env = dict(os.environ, SWEAT_DOCS_DIR=str(DOCS), SWEAT_BIN=str(COMPILER))

    r_ob = run_cmd([exe, "--call", "sweat_onboarding"], env=env, cwd=ROOT)
    ob = json.loads(r_ob.stdout)
    check("sweat-mcp onboarding JSON ok + 66 tools", r_ob.returncode == 0 and ob["ok"] is True and ob["server"]["visibleTools"] == 66)

    r_hlp = run_cmd([exe, "--call", "sweat_tool_help", '{"name":"sweat_edit"}'], env=env, cwd=ROOT)
    hlp = json.loads(r_hlp.stdout)
    check("sweat-mcp tool_help schema", r_hlp.returncode == 0 and hlp["name"] == "sweat_edit" and "revision" in hlp["inputSchema"]["properties"])

    r_srch = run_cmd([exe, "--call", "sweat_search", '{"query":"parse integer"}'], env=env, cwd=ROOT)
    check("sweat-mcp search returns matches", r_srch.returncode == 0 and b"Matches for `parse integer`" in r_srch.stdout)

    # Missing dictionary fails closed when no generator sits beside the binary
    iso_dir = tmp / "iso_mcp" / "bin"
    iso_dir.mkdir(parents=True)
    iso_bin = iso_dir / "sweat-mcp"
    shutil.copy2(exe, iso_bin)
    empty_docs = tmp / "empty_docs"
    empty_docs.mkdir()
    r_miss = run_cmd([str(iso_bin), "--call", "sweat_onboarding"], env=dict(env, SWEAT_DOCS_DIR=str(empty_docs)), cwd=tmp)
    check("sweat-mcp fails closed on missing dictionary", r_miss.returncode == 1 and b"dictionary" in r_miss.stderr.lower(), r_miss.stderr.decode("utf-8", "replace"))

    init_list = b'{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}\n{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}\n'
    if args.bench:
        b = str(bp) if bp else None
        bench_ab("sweat-mcp --call sweat_onboarding", [exe, "--call", "sweat_onboarding"], [b, "--call", "sweat_onboarding"] if b else None, env=env, check_exact=False)
        bench_ab(
            "sweat-mcp --call sweat_tool_help",
            [exe, "--call", "sweat_tool_help", '{"name":"sweat_edit"}'],
            [b, "--call", "sweat_tool_help", '{"name":"sweat_edit"}'] if b else None,
            env=env,
        )
        bench_ab(
            "sweat-mcp --call sweat_read",
            [exe, "--call", "sweat_read", '{"path":"apps/sloc/src/main.swt"}'],
            [b, "--call", "sweat_read", '{"path":"apps/sloc/src/main.swt"}'] if b else None,
            env=env,
        )
        bench_ab("sweat-mcp stdio init+tools/list", [exe], [b] if b else None, inp=init_list, env=env)


def test_sgit(tmp: Path, args: argparse.Namespace) -> None:
    print("[11] sgit / sweat-vcs roundtrip & benchmarks")
    exe = str(tool_path("sgit"))
    bp = base_path(args, "sgit")
    repo = tmp / "sgit_repo"
    repo.mkdir()
    r1 = run_cmd([exe, "init"], cwd=repo)
    check("sgit init", r1.returncode == 0)
    (repo / "hello.swt").write_text("module main\nfn main() -> Unit {}\n")
    r2 = run_cmd([exe, "commit", "-m", "initial"], cwd=repo)
    check("sgit commit", r2.returncode == 0, r2.stderr.decode("utf-8", "replace"))
    r3 = run_cmd([exe, "status"], cwd=repo)
    check("sgit status clean", r3.returncode == 0)

    if args.bench:
        # Benchmark sweat-vcs pack_verify_read_2000 & 50-agent AST merge train via pack/hub unit harness if requested
        r_unit = run_cmd([str(COMPILER), "test", "packages/sweat-vcs", "--check-leaks", "--human"], cwd=ROOT)
        check("sweat-vcs unit tests --check-leaks", r_unit.returncode == 0, r_unit.stdout.decode("utf-8", "replace")[-200:])
        # CLI log/status micro-bench on repo with 40 commits
        for i in range(40):
            (repo / f"f_{i:02d}.swt").write_text(f"module m{i}\nfn f{i}() -> Int {{ {i} }}\n")
            run_cmd([exe, "commit", "-m", f"c{i}"], cwd=repo)
        b = str(bp) if bp else None
        bench_ab("sgit log (40 commits)", [exe, "log", "-C", str(repo)], [b, "log", "-C", str(repo)] if b else None, check_exact=False)


def main() -> int:
    ap = argparse.ArgumentParser(description="Wave 29 CLI & developer tools parity + performance suite")
    ap.add_argument("--bench", action="store_true", help="Run timing benchmarks (and A/B comparison if --base-dir given)")
    ap.add_argument("--base-dir", default="", help="Directory holding pre-Wave-29 baseline binaries")
    ap.add_argument("--base-prefix", default="w29_base_", help="Filename prefix for baseline binaries")
    args = ap.parse_args()

    print("=== Wave 29 (Campaign 6): CLI & Developer Tools Verification Suite ===")
    check_safety_audits()
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        test_sjq(tmp, args)
        test_sloc(tmp, args)
        test_syq(tmp, args)
        test_sfzf(tmp, args)
        test_scsv(tmp, args)
        test_ssort(tmp, args)
        test_sdiff(tmp, args)
        test_sgrep_zip(tmp, args)
        test_sweat_mcp(tmp, args)
        test_sgit(tmp, args)

    if args.bench and BENCH_ROWS:
        print("\n=== Wave 29 Benchmark Summary ===")
        print(f"{'Benchmark':40s} {'Base (ms)':>10s} {'Opt (ms)':>10s} {'Speedup':>9s}")
        print("-" * 73)
        for label, mb, mo in BENCH_ROWS:
            if mb is not None:
                print(f"{label:40s} {mb:10.2f} {mo:10.2f} {mb / mo:8.2f}x")
            else:
                print(f"{label:40s} {'—':>10s} {mo:10.2f} {'—':>9s}")

    print(f"\nResult: {PASSED}/{PASSED + FAILED} passed, {FAILED} failed")
    return 0 if FAILED == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
