#!/usr/bin/env python3
"""Campaign 8, Round 5-B: Dev Tools & Agent Infrastructure Optimization
Parity, safety-audit, binary-size, Peak RSS, and performance regression suite.

Covers:
  - tools/sweat-mcp (oneshot --call, raw section slicing, stdio SIMD SearchIndex,
    framed transport, onboarding, read/edit, bit_audit, read-only/exec/root policies)
  - apps/sgrep (literal, -n, -i, -c, top-level regex alternations, -i regex,
    two-literal split2 with -n, --json, -r replacement, recursive, binary skip, -z)
  - apps/sgit (status, log, branch, op-log, cortex log, worktree add/list/status/commit/remove)
  - apps/seval (init templates, list, validate single-pass DAG, run --save-run reuse, compare)
  - apps/sgpu (doctor, reflect, check, bundle, render mock, diff)
"""

import gzip
import json
import os
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BUILD = ROOT / "build"
BASELINE = BUILD / "baseline"
COMPILER = Path(os.environ.get("SWEAT_BIN", str(BUILD / "sweat-stage2")))

TOOLS = {
    "sweat-mcp": BUILD / "sweat-mcp",
    "sgrep": BUILD / "sgrep",
    "sgit": BUILD / "sgit",
    "seval": BUILD / "seval",
    "sgpu": BUILD / "sgpu",
}

PASSED = 0
FAILED = 0


def check(cond, name, detail=""):
    global PASSED, FAILED
    if cond:
        PASSED += 1
        print(f"  PASS  {name}")
    else:
        FAILED += 1
        msg = f"  FAIL  {name}"
        if detail:
            msg += f": {detail}"
        print(msg)


def run_cmd(cmd, *, cwd=None, env=None, input_bytes=None, check_rc=True):
    res = subprocess.run(
        cmd,
        cwd=cwd,
        env=env,
        input=input_bytes,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    if check_rc and res.returncode != 0:
        raise RuntimeError(
            f"command failed (rc={res.returncode}): {cmd}\n"
            f"stdout={res.stdout[:400]!r}\nstderr={res.stderr[:400]!r}"
        )
    return res


def bench_median_ms(cmd, *, cwd=None, env=None, input_bytes=None, warmup=2, iters=9):
    for _ in range(warmup):
        subprocess.run(
            cmd, cwd=cwd, env=env, input=input_bytes,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True,
        )
    samples = []
    for _ in range(iters):
        t0 = time.perf_counter()
        subprocess.run(
            cmd, cwd=cwd, env=env, input=input_bytes,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True,
        )
        samples.append((time.perf_counter() - t0) * 1000.0)
    return statistics.median(samples)


def frame_rpc(obj):
    raw = json.dumps(obj).encode("utf-8")
    return f"Content-Length: {len(raw)}\r\n\r\n".encode("ascii") + raw


def read_vmhwm_kib(pid):
    try:
        with open(f"/proc/{pid}/status", "r", encoding="utf-8") as f:
            for line in f:
                if line.startswith("VmHWM:"):
                    return int(line.split()[1])
    except OSError:
        return -1
    return -1


def measure_mcp_stdio_vmhwm(exe, reqs, env):
    p = subprocess.Popen(
        [str(exe)],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
    )
    try:
        p.stdin.write(b"".join(frame_rpc(r) for r in reqs))
        p.stdin.flush()
        for _ in reqs:
            hdr = b""
            while not hdr.endswith(b"\r\n\r\n"):
                ch = p.stdout.read(1)
                if not ch:
                    raise RuntimeError("unexpected EOF from sweat-mcp stdout")
                hdr += ch
            cl = int(hdr.decode("ascii").split(":")[1].strip())
            body = p.stdout.read(cl)
            if len(body) != cl:
                raise RuntimeError("truncated JSON-RPC frame")
        hwm = read_vmhwm_kib(p.pid)
    finally:
        if p.stdin:
            p.stdin.close()
        p.wait(timeout=15)
    return hwm


def test_safety_audit_and_lints():
    print("\n=== 1. Safety Audit & Strict Security Lints ===")
    for pkg in ["tools/sweat-mcp", "apps/sgit", "apps/seval", "apps/sgpu"]:
        res = run_cmd([str(COMPILER), "safety-audit", str(ROOT / pkg), "--strict", "--json"])
        doc = json.loads(res.stdout.decode("utf-8"))
        check(
            doc["findings_count"] == 0,
            f"safety-audit --strict {pkg} == 0 findings",
            f"got {doc['findings_count']}: {doc.get('findings', [])[:3]}",
        )
        # Ensure manifest keeps unsafe = forbid
        manifest = json.loads((ROOT / pkg / "sweat.json").read_text(encoding="utf-8"))
        check(
            manifest.get("lints", {}).get("unsafe") == "forbid",
            f"{pkg}/sweat.json preserves unsafe=forbid",
        )

    # sgrep isolates unsafe exclusively in sys.swt; all other 4 files have @forbid(unsafe)
    res_main = run_cmd([str(COMPILER), "safety-audit", str(ROOT / "apps/sgrep/src/main.swt"), "--strict", "--json"])
    sg_main = json.loads(res_main.stdout.decode("utf-8"))
    check(sg_main["findings_count"] == 0, "safety-audit --strict apps/sgrep/src/main.swt == 0 findings")

    res = run_cmd([str(COMPILER), "safety-audit", str(ROOT / "apps/sgrep"), "--strict", "--json"], check_rc=False)
    sg = json.loads(res.stdout.decode("utf-8"))
    non_sys = [f for f in sg["findings"] if not f["file"].endswith("sys.swt")]
    check(
        sg["forbid_unsafe_files"] >= 4 and len(non_sys) == 0 and sg["findings_count"] <= 163,
        f"safety-audit --strict apps/sgrep: 0 non-sys findings ({sg['findings_count']} <= 163 in sys.swt)",
        f"non-sys={non_sys[:3]} count={sg['findings_count']}",
    )

    # Strict security lint on sweat-mcp
    lres = run_cmd([str(COMPILER), "lint", str(ROOT / "tools/sweat-mcp"), "--strict-security", "--json"])
    check(
        lres.stdout.strip() == b"" and lres.stderr.strip() == b"",
        "lint tools/sweat-mcp --strict-security == 0 warnings",
        lres.stdout.decode("utf-8", "replace")[:200],
    )


def test_sweat_mcp(bench_rows):
    print("\n=== 2. tools/sweat-mcp Parity, Policy, RSS & Performance ===")
    opt = TOOLS["sweat-mcp"]
    base = BASELINE / "sweat-mcp"
    has_base = base.is_file()

    env = os.environ.copy()
    env["SWEAT_DOCS_DIR"] = str(ROOT / "docs")
    env["SWEAT_BIN"] = str(COMPILER)

    # Stdio framed parity covering initialize, tools/list, resources/list, search index, modules, guides, explain, recipe
    stdio_reqs = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        {"jsonrpc": "2.0", "id": 3, "method": "resources/list", "params": {}},
        {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "sweat_search", "arguments": {"query": "parse integer"}}},
        {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "sweat_search", "arguments": {"query": "Map.get"}}},
        {"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "sweat_search", "arguments": {"query": "E1801"}}},
        {"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "sweat_search", "arguments": {"query": "std.io stdin"}}},
        {"jsonrpc": "2.0", "id": 8, "method": "tools/call", "params": {"name": "sweat_search", "arguments": {"query": "encode", "module": "std.base64"}}},
        {"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": {"name": "sweat_module", "arguments": {"name": "std.sqlite"}}},
        {"jsonrpc": "2.0", "id": 10, "method": "tools/call", "params": {"name": "sweat_module", "arguments": {"name": "std.pqc", "compact": True}}},
        {"jsonrpc": "2.0", "id": 11, "method": "tools/call", "params": {"name": "sweat_list_modules", "arguments": {}}},
        {"jsonrpc": "2.0", "id": 12, "method": "tools/call", "params": {"name": "sweat_explain", "arguments": {"code": "E0801"}}},
        {"jsonrpc": "2.0", "id": 13, "method": "tools/call", "params": {"name": "sweat_recipe", "arguments": {"name": "parse_view"}}},
        {"jsonrpc": "2.0", "id": 14, "method": "tools/call", "params": {"name": "sweat_guide", "arguments": {"topic": "syntax"}}},
        {"jsonrpc": "2.0", "id": 15, "method": "tools/call", "params": {"name": "sweat_guide", "arguments": {"topic": "testing"}}},
        {"jsonrpc": "2.0", "id": 16, "method": "tools/call", "params": {"name": "sweat_guide", "arguments": {"topic": "pitfalls"}}},
        {"jsonrpc": "2.0", "id": 17, "method": "tools/call", "params": {"name": "sweat_guide", "arguments": {"topic": "workspaces"}}},
    ]
    payload = b"".join(frame_rpc(r) for r in stdio_reqs)
    o_stdio = run_cmd([str(opt)], cwd=ROOT, env=env, input_bytes=payload).stdout
    check(len(o_stdio) > 50000, "sweat-mcp stdio 17-req framed response non-empty")
    if has_base:
        b_stdio = run_cmd([str(base)], cwd=ROOT, env=env, input_bytes=payload).stdout
        check(o_stdio == b_stdio, "sweat-mcp stdio 17-req byte-exact parity with baseline")

    # Oneshot raw-slice parity across every dictionary/guide/module/search/read/edit/bit_audit path
    oneshot_cases = [
        ("mcp oneshot onboarding", ["--call", "sweat_onboarding"], False),
        ("mcp oneshot tools", ["--call", "sweat_tools"], False),
        ("mcp oneshot tool_help", ["--call", "sweat_tool_help", '{"name":"sweat_edit"}'], True),
        ("mcp oneshot read", ["--call", "sweat_read", '{"path":"tools/sweat-mcp/src/main.swt"}'], True),
        ("mcp oneshot explain", ["--call", "sweat_explain", '{"code":"E0801"}'], True),
        ("mcp oneshot recipe", ["--call", "sweat_recipe", '{"name":"parse_view"}'], True),
        ("mcp oneshot guide syntax", ["--call", "sweat_guide", '{"topic":"syntax"}'], True),
        ("mcp oneshot guide testing", ["--call", "sweat_guide", '{"topic":"testing"}'], True),
        ("mcp oneshot module compact", ["--call", "sweat_module", '{"name":"std.pqc","compact":true}'], True),
        ("mcp oneshot module full", ["--call", "sweat_module", '{"name":"std.sqlite"}'], True),
        ("mcp oneshot list_modules", ["--call", "sweat_list_modules", "{}"], True),
        ("mcp oneshot search mod", ["--call", "sweat_search", '{"query":"encode","module":"std.base64"}'], True),
        ("mcp oneshot search kind", ["--call", "sweat_search", '{"query":"E0801","kind":"error"}'], True),
        ("mcp oneshot search multi", ["--call", "sweat_search", '{"query":"parse integer"}'], True),
    ]
    for label, argv, exact_parity in oneshot_cases:
        oo = run_cmd([str(opt)] + argv, cwd=ROOT, env=env).stdout
        check(len(oo) > 0, f"{label} succeeded")
        if has_base and exact_parity:
            bo = run_cmd([str(base)] + argv, cwd=ROOT, env=env).stdout
            check(oo == bo, f"{label} byte-exact parity")

    # Read-only policy + sweat_bit_audit (tests header-only ELF64 audit)
    ro_env = env.copy()
    ro_env["SWEAT_MCP_READ_ONLY"] = "1"
    ro_env["SWEAT_MCP_ROOT"] = str(ROOT)
    edit_ro = run_cmd([str(opt), "--call", "sweat_edit", "{}"], cwd=ROOT, env=ro_env, check_rc=False)
    check(edit_ro.returncode == 2, "SWEAT_MCP_READ_ONLY=1 rejects sweat_edit with exit 2")
    ba_out = run_cmd(
        [str(opt), "--call", "sweat_bit_audit", '{"path":"examples/hello"}'],
        cwd=ROOT, env=ro_env,
    ).stdout
    ba = json.loads(ba_out.decode("utf-8"))
    check(
        ba["ok"] is True
        and ba["elf"]["pie"] is True
        and ba["elf"]["zero_interp"] is True
        and ba["elf"]["zero_rwx"] is True
        and ba["elf"]["nx_stack"] is True
        and ba["safety"]["findings_count"] == 0,
        "sweat_bit_audit passes in read-only mode with header-only ELF64 audit",
        f"ok={ba.get('ok')} elf={ba.get('elf')}",
    )

    # Peak RSS (VmHWM) check
    onb_reqs = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "sweat_onboarding", "arguments": {}}},
    ]
    opt_hwm = measure_mcp_stdio_vmhwm(opt, onb_reqs, env)
    check(opt_hwm > 0 and opt_hwm < 4096, f"sweat-mcp onboarding VmHWM={opt_hwm} KiB (< 4 MiB)")
    if has_base:
        base_hwm = measure_mcp_stdio_vmhwm(base, onb_reqs, env)
        check(
            opt_hwm <= base_hwm + 256,
            f"sweat-mcp onboarding VmHWM non-regression ({base_hwm} -> {opt_hwm} KiB)",
        )

    # Benchmarks
    for label, argv in [
        ("sweat-mcp oneshot onboarding", ["--call", "sweat_onboarding"]),
        ("sweat-mcp oneshot explain", ["--call", "sweat_explain", '{"code":"E0801"}']),
        ("sweat-mcp oneshot guide syntax", ["--call", "sweat_guide", '{"topic":"syntax"}']),
        ("sweat-mcp oneshot module compact", ["--call", "sweat_module", '{"name":"std.pqc","compact":true}']),
        ("sweat-mcp oneshot search mod", ["--call", "sweat_search", '{"query":"encode","module":"std.base64"}']),
    ]:
        ot = bench_median_ms([str(opt)] + argv, cwd=ROOT, env=env)
        bt = bench_median_ms([str(base)] + argv, cwd=ROOT, env=env) if has_base else None
        bench_rows.append((label, bt, ot, ""))
        check(ot < 25.0, f"{label} latency floor ({ot:.2f} ms < 25 ms)")

    queries = [
        "png_decode", "Map.get", "E1801", "parse integer", "std.io stdin",
        "sha256", "atomic_write", "TcpStream", "BufReader", "json_quote",
    ] * 5
    qreqs = [
        {"jsonrpc": "2.0", "id": i + 1, "method": "tools/call", "params": {"name": "sweat_search", "arguments": {"query": q}}}
        for i, q in enumerate(queries)
    ]
    qpayload = b"".join(frame_rpc(r) for r in qreqs)
    o_q = run_cmd([str(opt)], cwd=ROOT, env=env, input_bytes=qpayload).stdout
    if has_base:
        b_q = run_cmd([str(base)], cwd=ROOT, env=env, input_bytes=qpayload).stdout
        check(o_q == b_q, "sweat-mcp stdio 50x search byte-exact parity")
    ot = bench_median_ms([str(opt)], cwd=ROOT, env=env, input_bytes=qpayload, iters=7)
    bt = bench_median_ms([str(base)], cwd=ROOT, env=env, input_bytes=qpayload, iters=7) if has_base else None
    bench_rows.append(("sweat-mcp stdio 50x search", bt, ot, ""))
    check(ot < 150.0, f"sweat-mcp stdio 50x search latency floor ({ot:.2f} ms < 150 ms)")

    wf_src = (ROOT / "tools/sweat-mcp/src/workflow.swt").read_text(encoding="utf-8")
    ereqs = [
        {"jsonrpc": "2.0", "id": i + 1, "method": "tools/call", "params": {"name": "sweat_edit", "arguments": {
            "path": "tools/sweat-mcp/src/workflow.swt",
            "expected": wf_src,
            "replacement": wf_src,
            "apply": False,
            "compact": True,
        }}}
        for i in range(10)
    ]
    epayload = b"".join(frame_rpc(r) for r in ereqs)
    o_e = run_cmd([str(opt)], cwd=ROOT, env=env, input_bytes=epayload).stdout
    if has_base:
        b_e = run_cmd([str(base)], cwd=ROOT, env=env, input_bytes=epayload).stdout
        check(o_e == b_e, "sweat-mcp stdio 10x160K framed edit byte-exact parity")
    ot = bench_median_ms([str(opt)], cwd=ROOT, env=env, input_bytes=epayload, iters=7)
    bt = bench_median_ms([str(base)], cwd=ROOT, env=env, input_bytes=epayload, iters=7) if has_base else None
    bench_rows.append(("sweat-mcp stdio 10x160K framed", bt, ot, ""))


def test_sgrep(bench_rows):
    print("\n=== 3. apps/sgrep Parity & Performance ===")
    opt = TOOLS["sgrep"]
    base = BASELINE / "sgrep"
    has_base = base.is_file()

    with tempfile.TemporaryDirectory() as td:
        td_path = Path(td)
        big = td_path / "big.log"
        lines = []
        for i in range(250000):
            if i % 100 == 0:
                lines.append(
                    f"2026-04-01T12:00:{i%60:02d}Z ERROR svc-{i%16:02d} request_id=req-{i:07d} "
                    f"status=503 ms={800+(i%200)} retry_backoff Timeout\n".encode()
                )
            elif i % 37 == 0:
                lines.append(
                    f"2026-04-01T12:00:{i%60:02d}Z WARN  svc-{i%16:02d} request_id=req-{i:07d} "
                    f"status=429 ms={200+(i%100)} rate_limit slow\n".encode()
                )
            else:
                lines.append(
                    f"2026-04-01T12:00:{i%60:02d}Z INFO  svc-{i%16:02d} request_id=req-{i:07d} "
                    f"status=200 ms={10+(i%90)} ok processed\n".encode()
                )
        big.write_bytes(b"".join(lines))
        big_mb = big.stat().st_size / (1024 * 1024)

        # Binary file skipping (deferred NUL check must still skip binary files with matching prefix!)
        bin_dir = td_path / "bindata"
        bin_dir.mkdir()
        (bin_dir / "text.txt").write_text("alpha retry_backoff omega\n", encoding="utf-8")
        (bin_dir / "binary.dat").write_bytes(b"alpha retry_backoff omega\n" + b"\x00" + b"tail\n")
        (bin_dir / "nomatch.txt").write_text("clean line only\n", encoding="utf-8")
        br = run_cmd([str(opt), "-F", "retry_backoff", str(bin_dir)])
        check(
            b"text.txt" in br.stdout and b"binary.dat" not in br.stdout,
            "sgrep deferred NUL check skips binary files that contain the pattern",
        )

        # Gzip archive directory
        gz_dir = td_path / "gz"
        gz_dir.mkdir()
        sample = b"".join(lines[:15000])
        for k in range(12):
            with gzip.open(gz_dir / f"log_{k:02d}.txt.gz", "wb", compresslevel=1) as gf:
                gf.write(sample)

        cases = [
            ("sgrep -F literal (21 MiB)", ["-F", "retry_backoff", str(big)], 2500),
            ("sgrep -Fn literal+ln", ["-Fn", "retry_backoff", str(big)], 2500),
            ("sgrep -Fi case-ins", ["-Fi", "RETRY_BACKOFF", str(big)], 2500),
            ("sgrep -Fin case+ln", ["-Fin", "RETRY_BACKOFF", str(big)], 2500),
            ("sgrep -Fc literal+cnt", ["-Fc", "retry_backoff", str(big)], None),
            ("sgrep -Fic case+cnt", ["-Fic", "RETRY_BACKOFF", str(big)], None),
            ("sgrep regex alt", ["ERROR.*Timeout|WARN.*rate_limit", str(big)], None),
            ("sgrep -i regex alt", ["-i", "ERROR.*timeout|WARN.*rate_limit", str(big)], None),
            ("sgrep -in regex alt", ["-in", "ERROR.*timeout|WARN.*rate_limit", str(big)], None),
            ("sgrep -ic regex alt", ["-ic", "ERROR.*timeout|WARN.*rate_limit", str(big)], None),
            ("sgrep -i regex dfa", ["-i", "50[34].*ms=[89][0-9]{2}", str(big)], 2500),
            ("sgrep regex split2 -n", ["-n", "svc-0[0-7].*ms=[89][0-9][0-9]", str(big)], None),
            ("sgrep -F --json", ["-F", "--json", "retry_backoff", str(big)], None),
            ("sgrep -Fi --json", ["-Fi", "--json", "RETRY_BACKOFF", str(big)], None),
            ("sgrep -F -r replace", ["-F", "-r", "BACKOFF", "retry_backoff", str(big)], 2500),
            ("sgrep -z gz dir", ["-z", "-F", "retry_backoff", str(gz_dir)], 12 * 150),
            ("sgrep repo -Fn recursive", ["-Fn", "parse_unique_bounded", str(ROOT / "tools"), str(ROOT / "apps")], None),
        ]

        for label, argv, expected_lines in cases:
            oo = run_cmd([str(opt)] + argv)
            if expected_lines is not None:
                got_lines = oo.stdout.count(b"\n")
                check(got_lines == expected_lines, f"{label} line count == {expected_lines}", f"got {got_lines}")
            if has_base:
                bo = run_cmd([str(base)] + argv)
                check(
                    oo.returncode == bo.returncode and oo.stdout == bo.stdout and oo.stderr == bo.stderr,
                    f"{label} byte-exact parity with baseline",
                )
            ot = bench_median_ms([str(opt)] + argv, iters=9)
            bt = bench_median_ms([str(base)] + argv, iters=9) if has_base else None
            note = f"{big_mb / (ot / 1000.0):.0f} MB/s" if str(big) in argv else ""
            bench_rows.append((label, bt, ot, note))
            check(ot < 200.0, f"{label} latency floor ({ot:.2f} ms < 200 ms)")


def test_sgit(bench_rows):
    print("\n=== 4. apps/sgit Parity & Performance ===")
    opt = TOOLS["sgit"]
    base = BASELINE / "sgit"
    has_base = base.is_file()

    with tempfile.TemporaryDirectory() as td:
        repo = Path(td) / "repo"
        repo.mkdir()
        run_cmd([str(opt), "init", str(repo)])
        for k in range(25):
            (repo / f"f_{k:02d}.txt").write_text(f"data {k}\n" * 10, encoding="utf-8")
        run_cmd([str(opt), "add", "-A"], cwd=repo)
        run_cmd([str(opt), "commit", "-m", "initial"], cwd=repo)
        for k in range(10):
            (repo / f"f_{k:02d}.txt").write_text(f"updated {k}\n" * 10, encoding="utf-8")
            run_cmd([str(opt), "add", f"f_{k:02d}.txt"], cwd=repo)
            run_cmd([str(opt), "commit", "-m", f"rev {k}"], cwd=repo)
        for k in range(30):
            (repo / f"u_{k:02d}.txt").write_text("untracked\n", encoding="utf-8")
        for k in range(6):
            run_cmd([str(opt), "worktree", "add", f"wt-{k}"], cwd=repo)

        cases = [
            ("sgit status (text)", ["status"]),
            ("sgit status --json", ["status", "--json"]),
            ("sgit log -n 15", ["log", "-n", "15"]),
            ("sgit branch", ["branch"]),
            ("sgit worktree list", ["worktree", "list"]),
            ("sgit worktree list --json", ["worktree", "list", "--json"]),
            ("sgit worktree status --json", ["worktree", "status", "wt-0", "--json"]),
            ("sgit op-log -n 30", ["op-log", "-n", "30"]),
            ("sgit cortex log", ["cortex", "log"]),
        ]
        for label, argv in cases:
            oo = run_cmd([str(opt)] + argv, cwd=repo).stdout
            check(len(oo) > 0, f"{label} non-empty")
            if "--json" in argv:
                json.loads(oo.decode("utf-8"))
            if has_base:
                bo = run_cmd([str(base)] + argv, cwd=repo).stdout
                check(oo == bo, f"{label} byte-exact parity")
            ot = bench_median_ms([str(opt)] + argv, cwd=repo)
            bt = bench_median_ms([str(base)] + argv, cwd=repo) if has_base else None
            bench_rows.append((label, bt, ot, ""))


def test_seval(bench_rows):
    print("\n=== 5. apps/seval Parity & Performance ===")
    opt = TOOLS["seval"]
    base = BASELINE / "seval"
    has_base = base.is_file()

    with tempfile.TemporaryDirectory() as td:
        td_path = Path(td)
        # Verify all 3 init templates match baseline byte-for-byte and parse as valid JSON
        for tpl in ["basic", "sweat-pkg", "agent-worktree"]:
            p_opt = td_path / f"opt_{tpl}.json"
            run_cmd([str(opt), "init", str(p_opt), "--template", tpl])
            json.loads(p_opt.read_text(encoding="utf-8"))
            if has_base:
                p_base = td_path / f"base_{tpl}.json"
                run_cmd([str(base), "init", str(p_base), "--template", tpl])
                check(
                    p_opt.read_bytes() == p_base.read_bytes(),
                    f"seval init --template {tpl} byte-exact parity",
                )

        # Verify early format validation
        bad_fmt = run_cmd(
            [str(opt), "run", str(td_path / "opt_basic.json"), "--format", "bogus"],
            check_rc=False,
        )
        check(bad_fmt.returncode != 0, "seval run rejects unknown --format before running")

        # Verify --save-run + --format json produces byte-identical output and saved report
        saved_p = td_path / "saved_run.json"
        run_res = run_cmd(
            [str(opt), "run", str(td_path / "opt_basic.json"), "--format", "json", "--save-run", str(saved_p)],
            cwd=td_path,
        )
        check(
            run_res.stdout.decode("utf-8").strip() == saved_p.read_text(encoding="utf-8").strip(),
            "seval run --save-run + --format json reuses identical JSON report",
        )

        # 200-case DAG suite for list & validate
        suite200 = {
            "name": "perf-suite-200",
            "description": "200 case benchmark suite",
            "profile": "local-dev",
            "timeout_ms": 15000,
            "cases": [
                {
                    "id": f"case-{i:03d}",
                    "title": f"Evaluation case {i}",
                    "tags": ["smoke", f"g-{i%5}"],
                    "depends_on": [f"case-{i-1:03d}"] if i > 0 and i % 10 != 0 else [],
                    "checks": [
                        {"kind": "cmd_ok", "cmd": ["echo", f"ok-{i}"]},
                        {"kind": "stdout_contains", "expected": f"ok-{i}"},
                        {"kind": "stderr_empty"},
                    ],
                }
                for i in range(200)
            ],
        }
        sp = td_path / "suite200.json"
        sp.write_text(json.dumps(suite200), encoding="utf-8")

        for label, argv in [
            ("seval list (200 cases)", ["list", str(sp)]),
            ("seval list --json (200)", ["list", str(sp), "--json"]),
            ("seval validate (200 cases)", ["validate", str(sp)]),
            ("seval validate --json (200)", ["validate", str(sp), "--json"]),
            ("seval compare --format json", ["compare", str(saved_p), str(saved_p), "--format", "json"]),
        ]:
            oo = run_cmd([str(opt)] + argv).stdout
            check(len(oo) > 0, f"{label} non-empty")
            if "--json" in argv or "json" in argv:
                json.loads(oo.decode("utf-8"))
            if has_base:
                bo = run_cmd([str(base)] + argv).stdout
                check(oo == bo, f"{label} byte-exact parity")
            ot = bench_median_ms([str(opt)] + argv)
            bt = bench_median_ms([str(base)] + argv) if has_base else None
            bench_rows.append((label, bt, ot, ""))


def test_sgpu(bench_rows):
    print("\n=== 6. apps/sgpu Parity & Performance ===")
    opt = TOOLS["sgpu"]
    base = BASELINE / "sgpu"
    has_base = base.is_file()

    with tempfile.TemporaryDirectory() as td:
        td_path = Path(td)
        # Minimal valid fragment SPIR-V (or compile via glslc when available)
        frag_glsl = td_path / "tri.frag"
        frag_glsl.write_text(
            "#version 450\nlayout(location=0) out vec4 col;\nvoid main(){ col = vec4(0.2, 0.5, 0.8, 1.0); }\n",
            encoding="utf-8",
        )
        spv = td_path / "tri.spv"
        has_spv = False
        if shutil.which("glslc"):
            run_cmd(["glslc", "-fshader-stage=fragment", str(frag_glsl), "-o", str(spv)])
            has_spv = True

        cases = [
            ("sgpu --help", ["--help"], True),
            ("sgpu doctor --json", ["doctor", "--json"], True),
            ("sgpu doctor (text)", ["doctor"], True),
            ("sgpu bundle --json", ["bundle", str(frag_glsl), "--json"], True),
            ("sgpu check .frag --json", ["check", str(frag_glsl), "--json"], True),
        ]
        if has_spv:
            png_a = td_path / "a.png"
            png_b = td_path / "b.png"
            run_cmd([str(opt), "render", str(spv), "--width", "32", "--height", "32", "--backend", "mock", "--push-f32", "0.5,1.0,2.0,3.0", "--out", str(png_a), "--json"])
            run_cmd([str(opt), "render", str(spv), "--width", "32", "--height", "32", "--backend", "mock", "--push-f32", "0.5,1.0,2.0,3.0", "--out", str(png_b), "--json"])
            cases.extend([
                ("sgpu reflect (text)", ["reflect", str(spv)], True),
                ("sgpu reflect --json", ["reflect", str(spv), "--json"], True),
                ("sgpu check .spv --json", ["check", str(spv), "--json"], True),
                ("sgpu render mock --json", ["render", str(spv), "--width", "64", "--height", "64", "--backend", "mock", "--json"], False),
                ("sgpu diff --json", ["diff", str(png_a), str(png_b), "--json"], True),
            ])

        for label, argv, exact in cases:
            oo = run_cmd([str(opt)] + argv).stdout
            check(len(oo) > 0, f"{label} non-empty")
            if "--json" in argv:
                oj = json.loads(oo.decode("utf-8"))
            if has_base:
                bo = run_cmd([str(base)] + argv).stdout
                if exact:
                    check(oo == bo, f"{label} byte-exact parity")
                else:
                    bj = json.loads(bo.decode("utf-8"))
                    check(
                        oj["frame_blake3"] == bj["frame_blake3"] and oj["backend"] == bj["backend"],
                        f"{label} deterministic frame_blake3 parity",
                    )
            ot = bench_median_ms([str(opt)] + argv)
            bt = bench_median_ms([str(base)] + argv) if has_base else None
            bench_rows.append((label, bt, ot, ""))


def test_binary_sizes():
    print("\n=== 7. Stripped Binary Sizes ===")
    for name, path in TOOLS.items():
        sz = path.stat().st_size
        base = BASELINE / name
        if base.is_file():
            bsz = base.stat().st_size
            delta = sz - bsz
            print(f"  {name:12s}  base={bsz:9,d} B   opt={sz:9,d} B   delta={delta:+8,d} B")
            if name == "sweat-mcp":
                check(sz <= bsz, f"sweat-mcp stripped binary size <= baseline ({sz:,d} <= {bsz:,d} B)")
        else:
            print(f"  {name:12s}  opt={sz:9,d} B")
            check(sz > 0, f"{name} binary built")


def main():
    for name, path in TOOLS.items():
        if not path.is_file():
            print(f"Missing binary {path}; run `make {name}` first.", file=sys.stderr)
            return 2

    bench_rows = []
    test_safety_audit_and_lints()
    test_sweat_mcp(bench_rows)
    test_sgrep(bench_rows)
    test_sgit(bench_rows)
    test_seval(bench_rows)
    test_sgpu(bench_rows)
    test_binary_sizes()

    print("\n=== Performance Summary ===")
    print(f"{'Benchmark':36s} {'Base ms':>9s} {'Opt ms':>9s} {'Speedup':>9s} {'Notes':>12s}")
    print("-" * 79)
    for label, bt, ot, note in bench_rows:
        if bt is not None:
            print(f"{label:36s} {bt:9.2f} {ot:9.2f} {bt / ot:8.2f}x {note:>12s}")
        else:
            print(f"{label:36s} {'n/a':>9s} {ot:9.2f} {'n/a':>9s} {note:>12s}")

    print(f"\nResult: {PASSED} passed, {FAILED} failed")
    return 0 if FAILED == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
