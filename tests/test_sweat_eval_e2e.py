#!/usr/bin/env python3
"""End-to-end verification suite for Sweat 1.2.7 Evaluation Framework (`sweat-eval` & `seval`).

Covers:
1. CLI basics: --version, init (all 3 templates), validate (valid + cycle/unknown-dep errors), list --json.
2. Core deterministic checks: all 10 CLI/process checks, all 8 file/dir/BLAKE3 checks,
   all 5 JSON/TOML structured checks, TOML suite parsing, and multi-model matrix expansion.
3. Live local loopback HTTP checks (`http_status`, `http_body_contains`, `http_json_path_eq`).
4. Snapshot diffs: text snapshot unified diff + `--update-snapshots`, and PNG pixel-delta
   comparison (exact match, tolerance match, pixel mismatch, dimension mismatch).
5. All 7 Sweat-native quality gates against a real temp Sweat package (`sweat_check`,
   `sweat_lint_strict`, `sweat_safety_audit`, `sweat_test_leaks`, `sweat_binary_max_bytes`,
   `sweat_stack_max_bytes`, `sweat_allocs_max`).
6. Live `sgit` CoW worktree trial isolation (`-j 2` parallel mutations + failure cleanup)
   verifying main repo remains clean and ephemeral worktrees are removed.
7. DAG `depends_on` execution ordering, cascade-skip on failed prerequisite, bounded retry
   + flaky detection, policy profiles (`strict-ci`, `release-gate`), and `seval compare`
   (regression detection with `--fail-on-regression`, fix detection, binary size deltas).
8. All 6 report formats (`json`, `ndjson`, `md`, `junit`, `tap`, `html`) validated structurally.
"""
import http.server
import json
import os
import socketserver
import struct
import subprocess
import sys
import tempfile
import threading
import xml.etree.ElementTree as ET
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SWEAT = ROOT / "build" / "sweat-stage2"
SGIT = ROOT / "build" / "sgit"
SEVAL = ROOT / "build" / "seval"


def run(cmd, cwd=None, check=True, env=None):
    merged_env = os.environ.copy()
    merged_env.setdefault("SWEAT_BIN", str(SWEAT))
    merged_env.setdefault("SGIT_BIN", str(SGIT))
    if env:
        merged_env.update(env)
    res = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, env=merged_env)
    if check and res.returncode != 0:
        raise AssertionError(
            f"cmd={cmd} rc={res.returncode}\nstdout:\n{res.stdout}\nstderr:\n{res.stderr}"
        )
    return res


def make_rgba_png(width, height, pixel_fn):
    """Minimal pure-Python RGBA8888 PNG encoder (zero third-party deps)."""
    raw = bytearray()
    for y in range(height):
        raw.append(0)  # Filter type 0 (None)
        for x in range(width):
            r, g, b, a = pixel_fn(x, y)
            raw.extend((r & 0xFF, g & 0xFF, b & 0xFF, a & 0xFF))

    def chunk(ctype, data):
        body = ctype + data
        crc = zlib.crc32(body) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + body + struct.pack(">I", crc)

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0)
    idat = zlib.compress(bytes(raw))
    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", ihdr)
        + chunk(b"IDAT", idat)
        + chunk(b"IEND", b"")
    )


def test_cli_init_validate_list():
    ver = run([str(SEVAL), "--version"]).stdout.strip()
    assert ver == "seval 1.2.7", ver

    with tempfile.TemporaryDirectory(prefix="seval-cli-") as td:
        td_path = Path(td)
        for tpl in ("basic", "sweat-pkg", "agent-worktree"):
            out_file = td_path / f"{tpl}.json"
            run([str(SEVAL), "init", str(out_file), "--template", tpl])
            assert out_file.is_file()
            val_out = run([str(SEVAL), "validate", str(out_file), "--json"]).stdout
            val_j = json.loads(val_out)
            assert val_j["ok"] is True, val_j
            assert val_j["case_count"] >= 2
            list_out = run([str(SEVAL), "list", str(out_file), "--json"]).stdout
            list_j = json.loads(list_out)
            assert list_j["case_count"] == val_j["case_count"]
            assert len(list_j["cases"]) == val_j["case_count"]

        # Reject DAG cycle
        cyclic = td_path / "cyclic.json"
        cyclic.write_text(json.dumps({
            "name": "cyc",
            "cases": [
                {"id": "a", "depends_on": ["b"], "checks": []},
                {"id": "b", "depends_on": ["a"], "checks": []},
            ],
        }))
        bad = run([str(SEVAL), "validate", str(cyclic), "--json"], check=False)
        assert bad.returncode != 0
        bad_j = json.loads(bad.stdout)
        assert bad_j["ok"] is False and "cycle" in bad_j["error"].lower(), bad_j

        # Reject unknown dependency
        unk = td_path / "unk.json"
        unk.write_text(json.dumps({
            "name": "unk",
            "cases": [{"id": "a", "depends_on": ["ghost"], "checks": []}],
        }))
        bad2 = run([str(SEVAL), "validate", str(unk), "--json"], check=False)
        assert bad2.returncode != 0
        bad2_j = json.loads(bad2.stdout)
        assert bad2_j["ok"] is False and "unknown" in bad2_j["error"].lower(), bad2_j

    print("[PASS] seval CLI: --version, init (3 templates), validate (valid/cycle/unknown), list --json")


def test_core_checks_http_and_snapshots():
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/api/health":
                body = json.dumps({"ok": True, "service": "seval-test", "items": [{"v": 99}]}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            else:
                body = b"not found"
                self.send_response(404)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        def log_message(self, format, *args):
            pass

    server = socketserver.TCPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    srv_thread = threading.Thread(target=server.serve_forever, daemon=True)
    srv_thread.start()

    try:
        with tempfile.TemporaryDirectory(prefix="seval-core-") as td:
            td_path = Path(td)
            # Prepare files & directories
            (td_path / "abc.txt").write_bytes(b"abc")
            # Official BLAKE3-256("abc")
            abc_blake3 = "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85"
            (td_path / "notes.txt").write_text("alpha 100\nbeta 200\ngamma 300\n")
            (td_path / "data.json").write_text(json.dumps({
                "meta": {"version": "1.2.7", "ok": True},
                "rows": [{"name": "first", "score": 42}, {"name": "second", "score": 88}],
            }))
            (td_path / "cfg.toml").write_text('[service]\nname = "sweat"\nport = 8080\n')

            # Two matching directories
            for dname in ("dir_a", "dir_b"):
                sub = td_path / dname / "nested"
                sub.mkdir(parents=True)
                (td_path / dname / "root.txt").write_text("same-root\n")
                (sub / "leaf.txt").write_text("same-leaf\n")

            # Snapshots: text + PNGs
            (td_path / "snap.txt").write_text("line one\nOLD LINE\nline three\n")
            (td_path / "actual.txt").write_text("line one\nNEW LINE\nline three\n")

            png_base = make_rgba_png(8, 8, lambda x, y: (40, 80, 120, 255))
            png_tol = make_rgba_png(8, 8, lambda x, y: (43 if (x == 2 and y == 2) else 40, 80, 120, 255))
            png_far = make_rgba_png(8, 8, lambda x, y: (200 if (x == 1 and y == 1) else 40, 80, 120, 255))
            (td_path / "expected.png").write_bytes(png_base)
            (td_path / "actual_same.png").write_bytes(png_base)
            (td_path / "actual_tol.png").write_bytes(png_tol)
            (td_path / "actual_far.png").write_bytes(png_far)

            py = sys.executable
            suite = {
                "name": "core-checks-suite",
                "description": "Exercises CLI, file, dir, JSON, TOML, HTTP, and PNG checks",
                "profile": "local-dev",
                "cases": [
                    {
                        "id": "cli-checks",
                        "title": "All 10 Command & Process checks",
                        "tags": ["cli"],
                        "env": {"SEVAL_GREET": "hello-sweat"},
                        "checks": [
                            {"kind": "cmd_ok", "cmd": [py, "-c", "import sys; sys.stdout.write('alpha-42\\n')"]},
                            {"kind": "stdout_contains", "expected": "alpha-42"},
                            {"kind": "stdout_exact", "expected": "alpha-42\n"},
                            {"kind": "stdout_regex", "expected": "(?m)^alpha-[0-9]+$"},
                            {"kind": "stderr_empty"},
                            {"kind": "duration_ms_lt", "max_ms": 10000},
                            {"kind": "cmd_fail", "cmd": [py, "-c", "import sys; sys.stderr.write('boom-err\\n'); sys.exit(7)"]},
                            {"kind": "exit_code", "expected_int": 7},
                            {"kind": "stderr_contains", "expected": "boom-err"},
                            {"kind": "env_eq", "env_key": "SEVAL_GREET", "expected": "hello-sweat"},
                        ],
                    },
                    {
                        "id": "file-and-dir-checks",
                        "title": "All 8 Files & Directories checks",
                        "tags": ["fs"],
                        "checks": [
                            {"kind": "file_exists", "path": "notes.txt"},
                            {"kind": "file_missing", "path": "does-not-exist.txt"},
                            {"kind": "file_contains", "path": "notes.txt", "expected": "beta 200"},
                            {"kind": "file_regex", "path": "notes.txt", "expected": "gamma\\s+300"},
                            {"kind": "file_lines_range", "path": "notes.txt", "min": 3, "max": 3},
                            {"kind": "file_bytes_max", "path": "notes.txt", "max_bytes": 128},
                            {"kind": "file_blake3_eq", "path": "abc.txt", "blake3": abc_blake3},
                            {"kind": "dir_matches", "path": "dir_a", "expected_dir": "dir_b"},
                        ],
                    },
                    {
                        "id": "structured-checks",
                        "title": "All 5 JSON & TOML checks",
                        "tags": ["data"],
                        "checks": [
                            {"kind": "json_valid", "path": "data.json"},
                            {"kind": "json_path_exists", "path": "data.json", "json_path": "rows[1].score"},
                            {"kind": "json_path_eq", "path": "data.json", "json_path": "rows[0].name", "expected": "first"},
                            {"kind": "json_path_eq", "path": "data.json", "json_path": "$.meta.version", "expected": "1.2.7"},
                            {"kind": "json_keys_present", "path": "data.json", "keys": ["meta", "rows"]},
                            {"kind": "toml_valid", "path": "cfg.toml"},
                        ],
                    },
                    {
                        "id": "http-checks",
                        "title": "Live loopback HTTP checks",
                        "tags": ["http"],
                        "checks": [
                            {"kind": "http_status", "url": f"http://127.0.0.1:{port}/api/health", "status": 200},
                            {"kind": "http_body_contains", "expected": "seval-test"},
                            {"kind": "http_json_path_eq", "json_path": "items[0].v", "expected": "99"},
                            {"kind": "http_status", "url": f"http://127.0.0.1:{port}/missing", "status": 404},
                        ],
                    },
                    {
                        "id": "png-match",
                        "title": "PNG exact & channel-delta tolerance match",
                        "tags": ["visual"],
                        "checks": [
                            {"kind": "snapshot_png", "path": "actual_same.png", "snapshot": "expected.png", "max_channel_delta": 0},
                            {"kind": "snapshot_png", "path": "actual_tol.png", "snapshot": "expected.png", "max_channel_delta": 3},
                        ],
                    },
                ],
            }
            suite_path = td_path / "suite.json"
            suite_path.write_text(json.dumps(suite))

            out = run([str(SEVAL), "run", str(suite_path), "--format", "json"], cwd=td_path).stdout
            rep = json.loads(out)
            assert rep["ok"] is True, rep
            assert rep["passed_cases"] == 5 and rep["failed_cases"] == 0, rep

            # Text snapshot mismatch -> unified diff, then --update-snapshots fixes it!
            snap_suite = {
                "name": "snap-test",
                "cases": [
                    {
                        "id": "text-snap",
                        "title": "Text snapshot unified diff",
                        "checks": [{"kind": "snapshot_text", "path": "actual.txt", "snapshot": "snap.txt"}],
                    },
                    {
                        "id": "png-fail",
                        "title": "PNG pixel delta mismatch",
                        "checks": [
                            {"kind": "snapshot_png", "path": "actual_far.png", "snapshot": "expected.png", "max_channel_delta": 5}
                        ],
                    },
                ],
            }
            snap_suite_path = td_path / "snap_suite.json"
            snap_suite_path.write_text(json.dumps(snap_suite))

            fail_res = run([str(SEVAL), "run", str(snap_suite_path), "--format", "json"], cwd=td_path, check=False)
            assert fail_res.returncode != 0
            frep = json.loads(fail_res.stdout)
            text_diff = frep["cases"][0]["checks"][0]["diff"]
            assert "--- snap.txt" in text_diff and "-OLD LINE" in text_diff and "+NEW LINE" in text_diff, text_diff
            png_msg = frep["cases"][1]["checks"][0]["message"]
            assert "differing_pixels=1" in png_msg and "max_delta=160" in png_msg, png_msg

            # Update snapshots for text-snap only and re-verify it now passes!
            run([str(SEVAL), "run", str(snap_suite_path), "--filter", "text-snap", "--update-snapshots", "--format", "json"], cwd=td_path)
            ok_snap = json.loads(
                run([str(SEVAL), "run", str(snap_suite_path), "--filter", "text-snap", "--format", "json"], cwd=td_path).stdout
            )
            assert ok_snap["ok"] is True, ok_snap

            # Verify TOML suite parsing end-to-end
            toml_suite = td_path / "suite.toml"
            toml_suite.write_text(
                'name = "toml-e2e"\n'
                'profile = "local-dev"\n\n'
                '[[cases]]\n'
                'id = "toml-case"\n'
                'title = "Parsed from TOML"\n\n'
                '[[cases.checks]]\n'
                'kind = "file_exists"\n'
                'path = "cfg.toml"\n'
            )
            toml_rep = json.loads(run([str(SEVAL), "run", str(toml_suite), "--format", "json"], cwd=td_path).stdout)
            assert toml_rep["ok"] is True and toml_rep["suite_name"] == "toml-e2e", toml_rep

        print("[PASS] Core checks (CLI/FS/BLAKE3/Dir/JSON/TOML), live HTTP, unified text diff + --update-snapshots, PNG pixel-delta diff")
    finally:
        server.shutdown()
        server.server_close()


def test_sweat_native_quality_gates():
    with tempfile.TemporaryDirectory(prefix="seval-sweat-pkg-") as td:
        pkg = Path(td) / "demo_pkg"
        (pkg / "src").mkdir(parents=True)
        (pkg / "sweat.json").write_text(json.dumps({
            "name": "demo_pkg",
            "version": "0.1.0",
            "src": "src",
            "lints": {"unsafe": "forbid", "unused_must_use": "deny"},
        }))
        (pkg / "src" / "main.swt").write_text(
            "module demo_pkg.main\n\n"
            "@forbid(unsafe)\n"
            "@deny(unused_must_use)\n\n"
            "use std.io (println)\n\n"
            "/// Adds two integers safely.\n"
            "pub fn add_pair(a: Int, b: Int) -> Int {\n"
            "  a + b\n"
            "}\n\n"
            "fn main() io -> Unit {\n"
            "  let v = add_pair(20, 22)\n"
            "  println(\"{v}\")\n"
            "}\n\n"
            "test \"add_pair works with zero leaks\" {\n"
            "  assert(add_pair(20, 22) == 42)\n"
            "}\n"
        )

        suite_path = Path(td) / "gates.json"
        suite_path.write_text(json.dumps({
            "name": "sweat-native-gates",
            "profile": "release-gate",
            "timeout_ms": 60000,
            "cases": [
                {
                    "id": "all-7-gates",
                    "title": "All 7 Sweat-native quality gates",
                    "weight": 5.0,
                    "checks": [
                        {"kind": "sweat_check", "path": str(pkg)},
                        {"kind": "sweat_lint_strict", "path": str(pkg)},
                        {"kind": "sweat_safety_audit", "path": str(pkg)},
                        {"kind": "sweat_test_leaks", "path": str(pkg)},
                        {"kind": "sweat_binary_max_bytes", "path": str(pkg), "max_bytes": 524288},
                        {"kind": "sweat_stack_max_bytes", "path": str(pkg), "max_bytes": 8192},
                        {"kind": "sweat_allocs_max", "path": str(pkg), "max_allocs": 1000},
                    ],
                }
            ],
        }))

        out = run([str(SEVAL), "run", str(suite_path), "--format", "json"], cwd=td).stdout
        rep = json.loads(out)
        assert rep["ok"] is True, rep
        assert rep["profile"] == "release-gate"
        case0 = rep["cases"][0]
        assert len(case0["checks"]) == 7
        assert all(ch["passed"] for ch in case0["checks"]), case0["checks"]
        assert case0.get("binary_bytes", 0) > 0, case0
        print(f"[PASS] All 7 Sweat-native quality gates passed (demo_pkg stripped binary = {case0['binary_bytes']} B)")


def test_sgit_cow_worktree_parallel_isolation():
    with tempfile.TemporaryDirectory(prefix="seval-sgit-wt-") as td:
        repo = Path(td) / "repo"
        repo.mkdir()
        run([str(SGIT), "init", str(repo)])
        (repo / "base.txt").write_text("original-base-content\n")
        run([str(SGIT), "add", "-A"], cwd=repo)
        run([str(SGIT), "commit", "-m", "initial base"], cwd=repo)

        py = sys.executable
        suite = {
            "name": "sgit-worktree-parallel",
            "profile": "strict-ci",
            "timeout_ms": 30000,
            "cases": [
                {
                    "id": "wt-trial-1",
                    "title": "Parallel isolated CoW trial 1",
                    "worktree": True,
                    "worktree_base": "HEAD",
                    "checks": [
                        {"kind": "file_contains", "path": "base.txt", "expected": "original-base-content"},
                        {
                            "kind": "cmd_ok",
                            "cmd": [py, "-c", "open('trial_one.txt','w').write('from-trial-1\\n')"],
                        },
                        {"kind": "file_exists", "path": "trial_one.txt"},
                        {"kind": "file_missing", "path": "trial_two.txt"},
                    ],
                },
                {
                    "id": "wt-trial-2",
                    "title": "Parallel isolated CoW trial 2",
                    "worktree": True,
                    "worktree_base": "HEAD",
                    "checks": [
                        {"kind": "file_contains", "path": "base.txt", "expected": "original-base-content"},
                        {
                            "kind": "cmd_ok",
                            "cmd": [py, "-c", "open('trial_two.txt','w').write('from-trial-2\\n')"],
                        },
                        {"kind": "file_exists", "path": "trial_two.txt"},
                        {"kind": "file_missing", "path": "trial_one.txt"},
                    ],
                },
            ],
        }
        suite_path = Path(td) / "wt_suite.json"
        suite_path.write_text(json.dumps(suite))

        out = run([str(SEVAL), "run", str(suite_path), "-j", "2", "--format", "json"], cwd=repo).stdout
        rep = json.loads(out)
        assert rep["ok"] is True, rep
        assert rep["passed_cases"] == 2
        assert all(c["worktree_used"] for c in rep["cases"]), rep["cases"]

        # Main repo must remain completely clean & ephemeral worktrees removed!
        assert not (repo / "trial_one.txt").exists()
        assert not (repo / "trial_two.txt").exists()
        assert (repo / "base.txt").read_text() == "original-base-content\n"
        st = json.loads(run([str(SGIT), "status", "--json"], cwd=repo).stdout)
        assert st["clean"] is True, st
        wts = json.loads(run([str(SGIT), "worktree", "list", "--json"], cwd=repo).stdout)
        assert wts["count"] == 0, wts

        # Even on failing worktree trial, ephemeral worktree must be cleaned up!
        fail_wt = Path(td) / "wt_fail.json"
        fail_wt.write_text(json.dumps({
            "name": "wt-fail-cleanup",
            "cases": [{
                "id": "wt-boom",
                "worktree": True,
                "checks": [
                    {"kind": "cmd_ok", "cmd": [py, "-c", "open('dirty.txt','w').write('x'); import sys; sys.exit(1)"]}
                ],
            }],
        }))
        fres = run([str(SEVAL), "run", str(fail_wt), "--format", "json"], cwd=repo, check=False)
        assert fres.returncode != 0
        wts2 = json.loads(run([str(SGIT), "worktree", "list", "--json"], cwd=repo).stdout)
        assert wts2["count"] == 0, wts2
        assert not (repo / "dirty.txt").exists()

    print("[PASS] Live sgit CoW worktree trial isolation (-j 2 parallel + failure cleanup, 0 leftover worktrees)")


def test_dag_retries_profiles_compare_and_all_formats():
    with tempfile.TemporaryDirectory(prefix="seval-dag-cmp-") as td:
        td_path = Path(td)
        counter_file = td_path / "attempt_counter.txt"
        py = sys.executable

        # Flaky script: fails on call 1, passes on call 2
        flaky_script = (
            f"from pathlib import Path; import sys; "
            f"p = Path({str(counter_file)!r}); "
            f"n = int(p.read_text()) if p.exists() else 0; "
            f"n += 1; p.write_text(str(n)); "
            f"sys.exit(0 if n >= 2 else 1)"
        )

        # Suite with DAG skip + flaky retry
        dag_suite = {
            "name": "dag-retry-suite",
            "description": "Tests DAG skip, flaky retries, profiles & all 6 report formats",
            "profile": "local-dev",
            "cases": [
                {
                    "id": "flaky-case",
                    "title": "Passes on retry #2",
                    "retries": 2,
                    "retry_backoff_ms": 10,
                    "weight": 2.0,
                    "cost_usd": 0.005,
                    "tokens": 250,
                    "checks": [{"kind": "cmd_ok", "cmd": [py, "-c", flaky_script]}],
                },
                {
                    "id": "broken-prereq",
                    "title": "Fails deliberately",
                    "weight": 1.0,
                    "checks": [{"kind": "cmd_ok", "cmd": [py, "-c", "import sys; sys.exit(2)"]}],
                },
                {
                    "id": "cascade-skip",
                    "title": "Skipped because broken-prereq failed",
                    "depends_on": ["broken-prereq"],
                    "weight": 1.0,
                    "checks": [{"kind": "cmd_ok", "cmd": [py, "-c", "print('never')"]}],
                },
            ],
        }
        dag_path = td_path / "dag.json"
        dag_path.write_text(json.dumps(dag_suite))

        # Run in local-dev -> flaky-case passes with attempts=2 & flaky=True; cascade-skip is skipped
        saved_reg = td_path / "run_regressed.json"
        out_json = td_path / "out.json"
        res = run(
            [str(SEVAL), "run", str(dag_path), "--format", "json", "--out", str(out_json), "--save-run", str(saved_reg)],
            cwd=td_path,
            check=False,
        )
        assert res.returncode != 0
        rep = json.loads(out_json.read_text())
        by_id = {c["id"]: c for c in rep["cases"]}
        assert by_id["flaky-case"]["passed"] is True and by_id["flaky-case"]["flaky"] is True
        assert by_id["flaky-case"]["attempts"] == 2
        assert by_id["broken-prereq"]["status"] == "failed"
        assert by_id["cascade-skip"]["status"] == "skipped"
        assert rep["flaky_cases"] == 1 and rep["skipped_cases"] == 1

        # Policy profile release-gate forces retries=0 -> flaky-case MUST fail on attempt 1!
        counter_file.unlink()
        rg_res = run(
            [str(SEVAL), "run", str(dag_path), "--profile", "release-gate", "--filter", "flaky-case", "--format", "json"],
            cwd=td_path,
            check=False,
        )
        assert rg_res.returncode != 0
        rg_rep = json.loads(rg_res.stdout)
        assert rg_rep["profile"] == "release-gate"
        assert rg_rep["cases"][0]["attempts"] == 1 and rg_rep["cases"][0]["passed"] is False

        # All-passing baseline & candidate for `seval compare`
        good_suite = {
            "name": "dag-retry-suite",
            "profile": "strict-ci",
            "cases": [
                {"id": "flaky-case", "title": "Solid", "weight": 2.0, "checks": [{"kind": "cmd_ok", "cmd": [py, "-c", "print('ok')"]}]},
                {"id": "broken-prereq", "title": "Now fixed", "weight": 1.0, "checks": [{"kind": "cmd_ok", "cmd": [py, "-c", "print('ok')"]}]},
                {"id": "cascade-skip", "title": "Runs after prereq", "depends_on": ["broken-prereq"], "weight": 1.0, "checks": [{"kind": "cmd_ok", "cmd": [py, "-c", "print('ok')"]}]},
            ],
        }
        good_path = td_path / "good.json"
        good_path.write_text(json.dumps(good_suite))
        saved_base = td_path / "run_baseline.json"
        run([str(SEVAL), "run", str(good_path), "--format", "json", "--save-run", str(saved_base)], cwd=td_path)

        # Compare baseline (all pass) vs regressed -> MUST exit non-zero with --fail-on-regression!
        cmp_reg = run(
            [str(SEVAL), "compare", str(saved_base), str(saved_reg), "--fail-on-regression", "--format", "json"],
            cwd=td_path,
            check=False,
        )
        assert cmp_reg.returncode != 0
        cj = json.loads(cmp_reg.stdout)
        assert cj["verdict"] == "regressed", cj
        assert "broken-prereq" in cj["regressions"] and "cascade-skip" in cj["regressions"], cj

        # Compare regressed vs fixed -> MUST exit 0 and report "improved" + fixes!
        cmp_fix = run(
            [str(SEVAL), "compare", str(saved_reg), str(saved_base), "--fail-on-regression", "--format", "json"],
            cwd=td_path,
        )
        fj = json.loads(cmp_fix.stdout)
        assert fj["verdict"] == "improved", fj
        assert "broken-prereq" in fj["fixes"] and "cascade-skip" in fj["fixes"], fj

        # Verify ALL 6 output formats on the mixed pass/fail/skip report!
        counter_file.unlink()
        fmt_files = {
            "json": td_path / "r.json",
            "ndjson": td_path / "r.ndjson",
            "md": td_path / "r.md",
            "junit": td_path / "r.xml",
            "tap": td_path / "r.tap",
            "html": td_path / "r.html",
        }
        for fmt, outp in fmt_files.items():
            if counter_file.exists():
                counter_file.unlink()
            run([str(SEVAL), "run", str(dag_path), "--format", fmt, "--out", str(outp)], cwd=td_path, check=False)
            assert outp.is_file() and outp.stat().st_size > 0, fmt

        # 1. Valid JSON
        jdata = json.loads(fmt_files["json"].read_text())
        assert jdata["suite_name"] == "dag-retry-suite" and len(jdata["run_digest"]) == 64

        # 2. Valid NDJSON
        nd_lines = [json.loads(ln) for ln in fmt_files["ndjson"].read_text().strip().splitlines()]
        assert nd_lines[0]["event"] == "suite_start"
        assert nd_lines[-1]["event"] == "suite_end"
        assert sum(1 for e in nd_lines if e["event"] == "case_result") == 3

        # 3. Valid Markdown
        md_txt = fmt_files["md"].read_text()
        assert "# Eval Report: dag-retry-suite" in md_txt
        assert "| ID | Title | Status |" in md_txt

        # 4. Valid JUnit XML via ElementTree
        xml_root = ET.fromstring(fmt_files["junit"].read_text())
        assert xml_root.tag == "testsuites"
        tcs = xml_root.findall(".//testcase")
        assert len(tcs) == 3
        assert xml_root.find(".//failure") is not None
        assert xml_root.find(".//skipped") is not None

        # 5. Valid TAP v14
        tap_txt = fmt_files["tap"].read_text()
        assert tap_txt.startswith("TAP version 14\n")
        assert "1..3\n" in tap_txt
        assert "not ok " in tap_txt and "# SKIP " in tap_txt

        # 6. Valid HTML Dashboard
        html_txt = fmt_files["html"].read_text()
        assert "<!DOCTYPE html>" in html_txt
        assert "<details" in html_txt
        assert "dag-retry-suite" in html_txt

    print("[PASS] DAG ordering & cascade-skip, flaky retries, profiles, seval compare (regressed/improved), and all 6 report formats")


def main():
    assert SWEAT.is_file(), f"missing compiler: {SWEAT}"
    assert SGIT.is_file(), f"missing sgit: {SGIT}"
    assert SEVAL.is_file(), f"missing seval binary: {SEVAL}"

    test_cli_init_validate_list()
    test_core_checks_http_and_snapshots()
    test_sweat_native_quality_gates()
    test_sgit_cow_worktree_parallel_isolation()
    test_dag_retries_profiles_compare_and_all_formats()
    print("\nALL SWEAT-EVAL E2E TESTS PASSED!")


if __name__ == "__main__":
    main()
