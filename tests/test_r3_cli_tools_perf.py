#!/usr/bin/env python3
"""Round 3-A verification, safety-audit, parity, and A/B benchmark suite
for the 7 optimized ecosystem CLI tools:
  sbase, shex, stoml, suniq, scut, ssed, sawk

Python 3 standard library only. Self-contained: builds optimized binaries
from the current working tree and baseline binaries from `--baseline-ref`
(default: HEAD via `git archive`) in a temporary directory, then verifies:
  1. `sweat check` passes with 0 errors and 0 warnings on all 7 tools.
  2. `sweat safety-audit --strict` passes with 0 findings on all 7 tools
     and `"unsafe": "forbid"` is preserved in each tool's sweat.json.
  3. 100% SHA-256 byte-exact stdout/stderr/exit-code parity across realistic
     large-file and edge-case workloads.
  4. Optional (`--bench`) median wall-clock latency, speedup, and stripped
     binary size comparison (before vs after).

Usage:
  python3 tests/test_r3_cli_tools_perf.py
  python3 tests/test_r3_cli_tools_perf.py --bench
  python3 tests/test_r3_cli_tools_perf.py --compiler build/sweat-stage2 \
      --baseline-compiler /tmp/sweat-pre-c7 --baseline-ref HEAD --bench
"""

import argparse
import base64
import hashlib
import json
import os
import random
import statistics
import subprocess
import sys
import tarfile
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOLS = ["sbase", "shex", "stoml", "suniq", "scut", "ssed", "sawk"]
ENV = {**os.environ, "LC_ALL": "C"}


def run_cmd(cmd, *, cwd=ROOT, stdin=None, devnull=False, timeout=120):
    stdout = subprocess.DEVNULL if devnull else subprocess.PIPE
    return subprocess.run(
        [str(x) for x in cmd],
        cwd=str(cwd),
        input=stdin,
        stdout=stdout,
        stderr=subprocess.PIPE,
        env=ENV,
        timeout=timeout,
    )


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def check_and_audit_tools(compiler: Path):
    print(f"=== Check & Safety-Audit ({compiler}) ===")
    for tool in TOOLS:
        app_dir = ROOT / "apps" / tool
        manifest = json.loads((app_dir / "sweat.json").read_text())
        assert manifest.get("lints", {}).get("unsafe") == "forbid", (
            f"{tool}/sweat.json must preserve lints.unsafe == 'forbid'"
        )
        r_chk = run_cmd([compiler, "check", f"apps/{tool}"])
        assert r_chk.returncode == 0, (
            f"check failed for {tool}: {r_chk.stdout.decode()} {r_chk.stderr.decode()}"
        )
        combined_chk = (r_chk.stdout + r_chk.stderr).decode(errors="replace")
        assert "warning" not in combined_chk.lower(), (
            f"check emitted warning for {tool}: {combined_chk}"
        )
        r_aud = run_cmd([compiler, "safety-audit", f"apps/{tool}", "--strict"])
        assert r_aud.returncode == 0, (
            f"safety-audit failed for {tool}: {r_aud.stdout.decode()} {r_aud.stderr.decode()}"
        )
        aud_out = (r_aud.stdout + r_aud.stderr).decode(errors="replace")
        assert "0 safety-boundary finding(s)" in aud_out, (
            f"unexpected safety-audit output for {tool}: {aud_out}"
        )
        print(f"  [OK] {tool:6s} check=0-warn  safety-audit=0-findings  unsafe=forbid")


def build_tool(compiler: Path, src_root: Path, tool: str, out_path: Path) -> int:
    r = run_cmd(
        [
            compiler,
            "build",
            f"apps/{tool}",
            "--release",
            "--strip",
            "--no-cache",
            "-o",
            str(out_path),
        ],
        cwd=src_root,
        timeout=180,
    )
    assert r.returncode == 0, (
        f"build failed for {tool} in {src_root} with {compiler}:\n"
        f"{r.stdout.decode(errors='replace')}\n{r.stderr.decode(errors='replace')}"
    )
    return out_path.stat().st_size


def export_baseline_tree(ref: str, dest: Path):
    paths = [f"apps/{t}" for t in TOOLS] + ["packages/records", "packages/lineio"]
    tar_path = dest / "baseline.tar"
    r = run_cmd(["git", "archive", "--format=tar", "-o", str(tar_path), ref, *paths])
    assert r.returncode == 0, f"git archive {ref} failed: {r.stderr.decode()}"
    with tarfile.open(tar_path, "r") as tf:
        tf.extractall(dest)
    tar_path.unlink()


def generate_fixtures(d: Path) -> dict[str, Path]:
    rng = random.Random(202607)
    files: dict[str, Path] = {}

    # 1. 4 MiB binary + base64 + plain hex + canonical dump
    bin_4m = rng.randbytes(4 * 1024 * 1024)
    p_bin = d / "data_4mb.bin"
    p_bin.write_bytes(bin_4m)
    files["bin_4mb"] = p_bin

    b64_raw = base64.b64encode(bin_4m)
    b64_wrapped = b"\n".join(b64_raw[i : i + 76] for i in range(0, len(b64_raw), 76)) + b"\n"
    p_b64 = d / "data_4mb.b64"
    p_b64.write_bytes(b64_wrapped)
    files["b64_4mb"] = p_b64

    p_hex = d / "data_4mb.hex"
    p_hex.write_bytes(bin_4m.hex().encode("ascii") + b"\n")
    files["hex_4mb"] = p_hex

    # 2. 5,000-entry TOML files (multi-section, flat root, single table, AoT)
    sec_lines = []
    for s in range(50):
        sec_lines.append(f"[section_{s}]")
        for k in range(100):
            sec_lines.append(f'key_{k} = "value_{s}_{k}_text"')
            if k % 5 == 0:
                sec_lines.append(f"num_{k} = {s * 100 + k}")
    p_toml_sec = d / "toml_5k_multi.toml"
    p_toml_sec.write_text("\n".join(sec_lines) + "\n")
    files["toml_multi"] = p_toml_sec

    flat_lines = [f'k_{i} = "val_{i}_payload"' if i % 2 == 0 else f"k_{i} = {i * 7}" for i in range(5000)]
    p_toml_flat = d / "toml_5k_flat.toml"
    p_toml_flat.write_text("\n".join(flat_lines) + "\n")
    files["toml_flat"] = p_toml_flat

    tbl_lines = ["[items]"] + [f'item_{i} = "payload_{i}"' for i in range(5000)]
    p_toml_tbl = d / "toml_5k_table.toml"
    p_toml_tbl.write_text("\n".join(tbl_lines) + "\n")
    files["toml_table"] = p_toml_tbl

    aot_lines = []
    for i in range(5000):
        aot_lines.append("[[items]]")
        aot_lines.append(f'id = {i}')
        aot_lines.append(f'name = "entry_{i}"')
    p_toml_aot = d / "toml_5k_aot.toml"
    p_toml_aot.write_text("\n".join(aot_lines) + "\n")
    files["toml_aot"] = p_toml_aot

    edge_toml = (
        '# Comment header\n'
        'title = "escaped \\"quote\\"\\nline2\\t\\\\"\n'
        'raw = \'literal \\n text\'\n'
        'multi = """\nhello\nworld"""\n'
        'ints = [1, 0x2a, 0o10, 0b101, -42, +7]\n'
        'floats = [3.14, 1e6, -0.5]\n'
        'inline = { a = 1, b = "two", c = [true, false] }\n'
        '[a."b.c".d]\n'
        'flag = true\n'
    )
    p_toml_edge = d / "toml_edge.toml"
    p_toml_edge.write_text(edge_toml)
    files["toml_edge"] = p_toml_edge

    # 3. 200k-line uniq files (mixed runs + run-of-2) + edge file
    uniq_mixed = []
    i = 0
    while len(uniq_mixed) < 200000:
        run_len = (i % 7) + 1
        line = f"record_group_{i:06d}_payload_data"
        uniq_mixed.extend([line] * min(run_len, 200000 - len(uniq_mixed)))
        i += 1
    p_uniq = d / "uniq_200k.txt"
    p_uniq.write_text("\n".join(uniq_mixed) + "\n")
    files["uniq_200k"] = p_uniq

    uniq_r2 = []
    for j in range(100000):
        s = f"key_{j:06d}_val"
        uniq_r2.append(s)
        uniq_r2.append(s)
    p_uniq_r2 = d / "uniq_200k_r2.txt"
    p_uniq_r2.write_text("\n".join(uniq_r2) + "\n")
    files["uniq_200k_r2"] = p_uniq_r2

    uniq_edge = (
        ["a"] * 1 + ["b"] * 9 + ["c"] * 10 + ["d"] * 99 + ["e"] * 100
        + ["f" * 1024] * 3 + [""] * 2 + ["tail_no_nl"]
    )
    p_uniq_edge = d / "uniq_edge.txt"
    p_uniq_edge.write_text("\n".join(uniq_edge))
    files["uniq_edge"] = p_uniq_edge

    # 4. 200k-line non-periodic TSV and whitespace files (for scut, ssed, sawk)
    tsv_rows = []
    ws_rows = []
    for j in range(200000):
        v3 = (j * 17) % 10000
        v4 = (j * 31) % 500
        cat = f"cat_{j % 16}"
        tsv_rows.append(f"user_{j:06d}\tfoo_item_{j % 100}\t{v3}\t{v4}\t{cat}\tfoo_end")
        ws_rows.append(f"user_{j:06d} foo_item_{j % 100} {v3} {v4} {cat} foo_end")
    p_tsv = d / "rows_200k.tsv"
    p_tsv.write_text("\n".join(tsv_rows) + "\n")
    files["rows_tsv"] = p_tsv

    p_ws = d / "rows_200k.ws"
    p_ws.write_text("\n".join(ws_rows) + "\n")
    files["rows_ws"] = p_ws

    # Edge-case CSV/TSV (SWAR adjacent borrow ',-', missing fields, long fields, unterminated)
    edge_csv = "\n".join([
        "",
        "nodelim",
        ",-1,-2,-3",
        "a,-0.5,-10,4e2",
        "x" * 60 + "," + "y" * 60 + "," + "z" * 60,
        "end,100,2.5",
    ])
    p_edge_csv = d / "edge.csv"
    p_edge_csv.write_text(edge_csv)
    files["edge_csv"] = p_edge_csv

    return files


def bench_cmd(cmd, *, runs: int, timeout=60):
    p0 = run_cmd(cmd, timeout=timeout)
    out_hash = sha256_hex(p0.stdout)
    err_hash = sha256_hex(p0.stderr)
    rc = p0.returncode
    if runs <= 1:
        return None, rc, out_hash, err_hash, len(p0.stdout)
    times = []
    for _ in range(runs):
        t0 = time.perf_counter()
        p = run_cmd(cmd, devnull=True, timeout=timeout)
        dt = (time.perf_counter() - t0) * 1000.0
        assert p.returncode == rc, (cmd, p.returncode, rc)
        times.append(dt)
    return statistics.median(times), rc, out_hash, err_hash, len(p0.stdout)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--compiler", default=str(ROOT / "build" / "sweat-stage2"))
    ap.add_argument("--baseline-compiler", default="/tmp/sweat-pre-c7")
    ap.add_argument("--baseline-ref", default="HEAD")
    ap.add_argument("--bench", action="store_true", help="Measure median wall-clock latencies")
    ap.add_argument("--runs", type=int, default=7, help="Timed runs per workload with --bench")
    args = ap.parse_args()

    compiler = Path(args.compiler).resolve()
    assert compiler.is_file(), f"compiler not found: {compiler}"
    base_compiler = Path(args.baseline_compiler)
    if not base_compiler.is_file():
        base_compiler = compiler
    else:
        base_compiler = base_compiler.resolve()

    check_and_audit_tools(compiler)

    with tempfile.TemporaryDirectory(prefix="sweat-r3-cli-") as td:
        tmp = Path(td)
        new_bin_dir = tmp / "new_bin"
        base_bin_dir = tmp / "base_bin"
        base_src_dir = tmp / "base_src"
        fix_dir = tmp / "fixtures"
        for p in (new_bin_dir, base_bin_dir, base_src_dir, fix_dir):
            p.mkdir()

        print(f"\n=== Building Optimized & Baseline ({args.baseline_ref} @ {base_compiler.name}) ===")
        export_baseline_tree(args.baseline_ref, base_src_dir)
        new_bins: dict[str, Path] = {}
        base_bins: dict[str, Path] = {}
        sizes: dict[str, tuple[int, int]] = {}
        for tool in TOOLS:
            nb = new_bin_dir / tool
            bb = base_bin_dir / tool
            sz_new = build_tool(compiler, ROOT, tool, nb)
            sz_base = build_tool(base_compiler, base_src_dir, tool, bb)
            new_bins[tool] = nb
            base_bins[tool] = bb
            sizes[tool] = (sz_base, sz_new)
            print(f"  {tool:6s}  base={sz_base:8d} B  new={sz_new:8d} B  delta={sz_new - sz_base:+d} B")

        print("\n=== Generating Fixtures ===")
        f = generate_fixtures(fix_dir)
        # Generate canonical hex fixture using baseline shex so both tools test identical input
        r_can = run_cmd([base_bins["shex"], str(f["bin_4mb"])])
        assert r_can.returncode == 0
        p_canon = fix_dir / "data_4mb.canon"
        p_canon.write_bytes(r_can.stdout)
        f["canon_4mb"] = p_canon

        # (label, tool, argv, primary_bench)
        workloads = [
            # sbase
            ("sbase encode 4MB (w=76)", "sbase", [str(f["bin_4mb"])], True),
            ("sbase encode 4MB (-w 0)", "sbase", ["-w", "0", str(f["bin_4mb"])], True),
            ("sbase decode 4MB b64", "sbase", ["-d", str(f["b64_4mb"])], True),
            ("sbase base32 encode", "sbase", ["-f", "base32", str(f["edge_csv"])], False),
            ("sbase hex encode", "sbase", ["-f", "hex", "-w", "0", str(f["edge_csv"])], False),
            # shex
            ("shex -p 4MB plain", "shex", ["-p", str(f["bin_4mb"])], True),
            ("shex canonical 4MB", "shex", [str(f["bin_4mb"])], True),
            ("shex -r -p 4MB reverse", "shex", ["-r", "-p", str(f["hex_4mb"])], True),
            ("shex -r canon 4MB", "shex", ["-r", str(f["canon_4mb"])], True),
            ("shex -i edge", "shex", ["-i", str(f["edge_csv"])], False),
            # stoml
            ("stoml to-json 5k multi", "stoml", ["to-json", str(f["toml_multi"])], True),
            ("stoml to-json 5k flat", "stoml", ["to-json", str(f["toml_flat"])], True),
            ("stoml to-json 5k table", "stoml", ["to-json", str(f["toml_table"])], True),
            ("stoml to-json 5k AoT", "stoml", ["to-json", str(f["toml_aot"])], True),
            ("stoml edge to-json", "stoml", ["to-json", str(f["toml_edge"])], False),
            ("stoml edge fmt", "stoml", ["fmt", str(f["toml_edge"])], False),
            ("stoml edge get", "stoml", ["get", str(f["toml_edge"]), "a.b.c.d.flag"], False),
            # suniq
            ("suniq -c 200k mixed", "suniq", ["-c", str(f["uniq_200k"])], True),
            ("suniq -c 200k pairs", "suniq", ["-c", str(f["uniq_200k_r2"])], True),
            ("suniq -d edge", "suniq", ["-d", str(f["uniq_edge"])], False),
            ("suniq -u edge", "suniq", ["-u", str(f["uniq_edge"])], False),
            ("suniq -c edge", "suniq", ["-c", str(f["uniq_edge"])], False),
            # scut
            ("scut -f1,3 200k TSV", "scut", ["-f1,3", str(f["rows_tsv"])], True),
            ("scut -f1,3,4 200k TSV", "scut", ["-f1,3,4", str(f["rows_tsv"])], True),
            ("scut -f2 200k TSV", "scut", ["-f2", str(f["rows_tsv"])], True),
            ("scut edge -d, -f1,3", "scut", ["-d,", "-f1,3", str(f["edge_csv"])], False),
            ("scut edge -d, -f1,3,4 -s", "scut", ["-d,", "-f1,3,4", "-s", str(f["edge_csv"])], False),
            # ssed
            ("ssed s/foo/bar/g 200k", "ssed", ["s/foo/bar/g", str(f["rows_tsv"])], True),
            ("ssed s/foo/bar_baz/g 200k", "ssed", ["s/foo/bar_baz/g", str(f["rows_tsv"])], True),
            ("ssed s/foo/bar/ 200k", "ssed", ["s/foo/bar/", str(f["rows_tsv"])], True),
            ("ssed -E s/foo/bar/g 200k", "ssed", ["-E", "s/foo/bar/g", str(f["rows_tsv"])], True),
            ("ssed -E regex 200k", "ssed", ["-E", "s/foo_[a-z]+/BAR/g", str(f["rows_tsv"])], True),
            ("ssed edge multi-cmd", "ssed", ["-e", "s/-/_/g", "-e", "/nodelim/d", str(f["edge_csv"])], False),
            # sawk
            ("sawk ws sum $3 200k", "sawk", ["{ s += $3 } END { print s }", str(f["rows_ws"])], True),
            ("sawk tsv sum $3 200k", "sawk", ["-F", "\t", "{ s += $3 } END { print s }", str(f["rows_tsv"])], True),
            ("sawk ws print $1,$3 200k", "sawk", ["{ print $1, $3 }", str(f["rows_ws"])], True),
            ("sawk tsv print $1,$3 200k", "sawk", ["-F", "\t", "{ print $1, $3 }", str(f["rows_tsv"])], True),
            ("sawk tsv sum $3+$4 (gen)", "sawk", ["-F", "\t", "{ s += $3 + $4 } END { print s }", str(f["rows_tsv"])], True),
            ("sawk tsv cond+sum+print", "sawk", ["-F", "\t", "$3 > 5000 { s += $3; print $1, $3 } END { print s }", str(f["rows_tsv"])], True),
            ("sawk gsub literal 200k", "sawk", ['{ gsub(/foo/, "bar_baz"); print }', str(f["rows_tsv"])], True),
            ("sawk edge csv sum", "sawk", ["-F,", "{ s += $3 } END { print s, NR, NF, $1 }", str(f["edge_csv"])], False),
        ]

        print("\n=== SHA-256 Parity & Benchmark ===")
        if args.bench:
            print(f"{'Workload':28s} {'Base(ms)':>9s} {'New(ms)':>9s} {'Speedup':>8s} {'Parity':>8s} {'SHA256[:12]':>13s}")
            print("-" * 80)
        passed = 0
        for label, tool, argv, is_bench in workloads:
            runs = args.runs if (args.bench and is_bench) else 1
            t_base, rc_base, h_base, e_base, n_base = bench_cmd([base_bins[tool], *argv], runs=runs)
            t_new, rc_new, h_new, e_new, n_new = bench_cmd([new_bins[tool], *argv], runs=runs)
            assert rc_base == rc_new, f"exit code mismatch on {label}: base={rc_base} new={rc_new}"
            assert h_base == h_new, f"stdout SHA-256 mismatch on {label}: base={h_base} ({n_base}B) new={h_new} ({n_new}B)"
            assert e_base == e_new, f"stderr SHA-256 mismatch on {label}: base={e_base} new={e_new}"
            passed += 1
            if args.bench and is_bench:
                sp = t_base / t_new if t_new > 0 else 0.0
                print(f"{label:28s} {t_base:9.2f} {t_new:9.2f} {sp:7.2f}x {'EXACT':>8s} {h_new[:12]:>13s}")
            elif not args.bench:
                print(f"  [PASS] {label:28s} rc={rc_new} bytes={n_new} sha256={h_new[:12]}")

        print(f"\nR3_CLI_TOOLS_PERF_OK ({passed}/{len(workloads)} parity workloads exact, 7/7 safety-audit clean)")


if __name__ == "__main__":
    main()
