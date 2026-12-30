#!/usr/bin/env python3
"""End-to-end verification suite for apps/sreq (Sweat zero-libc API Workbench).

Uses Python standard library only.
"""

import argparse
import http.client
import http.server
import json
import os
from pathlib import Path
import re
import socketserver
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]
APP_DIR = ROOT / "apps/sreq"
DESIGN_SCFG = ROOT / "packages/sweat-web/templates/design.scfg"

PASS = 0
FAIL = 0


def check(cond, name, detail=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  [PASS] {name}")
    else:
        FAIL += 1
        print(f"  [FAIL] {name}")
        if detail:
            print(f"         {detail}")


def run(cmd, cwd=ROOT, env=None, timeout=180):
    return subprocess.run(
        [str(x) for x in cmd],
        cwd=str(cwd),
        env=env,
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def assert_zero_libc_elf(binary: Path):
    elf = binary.read_bytes()
    assert elf[:4] == b"\x7fELF", "expected ELF binary"
    e_type = struct.unpack_from("<H", elf, 16)[0]
    assert e_type == 3, f"expected PIE (ET_DYN=3), got {e_type}"
    phoff = struct.unpack_from("<Q", elf, 32)[0]
    phentsize, phnum = struct.unpack_from("<HH", elf, 54)
    has_interp = False
    has_rwx = False
    nx_stack = False
    for i in range(phnum):
        off = phoff + i * phentsize
        p_type, p_flags = struct.unpack_from("<II", elf, off)
        if p_type == 3:  # PT_INTERP
            has_interp = True
        if p_type == 1 and (p_flags & 7) == 7:  # PT_LOAD RWX
            has_rwx = True
        if p_type == 0x6474E551 and (p_flags & 1) == 0:  # PT_GNU_STACK NX
            nx_stack = True
    assert not has_interp, "expected zero-libc binary with 0 PT_INTERP"
    assert not has_rwx, "unexpected RWX PT_LOAD segment"
    assert nx_stack, "expected non-executable PT_GNU_STACK"


class MockApiState:
    def __init__(self):
        self.profile_version = 1
        self.hits = []
        self.cross_origin_port = 0
        self.cross_origin_headers = {}


def make_mock_handler(state: MockApiState, is_secondary=False):
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            pass

        def _send_json(self, status, obj, extra_headers=None):
            raw = json.dumps(obj).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, v)
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self):
            parsed = urllib.parse.urlparse(self.path)
            qs = urllib.parse.parse_qs(parsed.query)
            state.hits.append((self.command, parsed.path))

            if is_secondary:
                state.cross_origin_headers = {k.lower(): v for k, v in self.headers.items()}
                self._send_json(200, {"origin": "secondary", "has_auth": "authorization" in state.cross_origin_headers})
                return

            if parsed.path == "/health":
                self._send_json(200, {"status": "ok", "service": "mock-api"}, {"X-Service": "sreq-test"})
            elif parsed.path == "/api/profile":
                auth = self.headers.get("Authorization", "")
                sid = self.headers.get("X-Session", "")
                if auth != "Bearer tok_chain_secret_98765" or sid != "sess_abc_42":
                    self._send_json(401, {"error": "unauthorized"})
                    return
                role = qs.get("role", ["guest"])[0]
                self._send_json(
                    200,
                    {
                        "version": state.profile_version,
                        "user": {"name": "ada", "role": role},
                        "roles": ["admin", role],
                    },
                    {
                        "Set-Cookie": "sid=cookie_secret_value_111; HttpOnly",
                        "X-Api-Version": "2",
                    },
                )
            elif parsed.path == "/api/xss":
                payload = "<script>alert(1)</script><img src=x onerror=alert(2)>"
                self._send_json(
                    200,
                    {"ok": True, "html": payload, "note": "hostile"},
                    {"Set-Cookie": "session=secret_ui_cookie_777"},
                )
            elif parsed.path == "/api/slow":
                time.sleep(0.15)
                self._send_json(200, {"slow": True})
            elif parsed.path == "/api/big":
                data = ("A" * 4096).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
            elif parsed.path == "/redirect-same":
                self.send_response(302)
                self.send_header("Location", "/health")
                self.send_header("Content-Length", "0")
                self.end_headers()
            elif parsed.path == "/redirect-cross":
                self.send_response(302)
                self.send_header("Location", f"http://127.0.0.1:{state.cross_origin_port}/cross")
                self.send_header("Content-Length", "0")
                self.end_headers()
            elif parsed.path == "/api/echo":
                self._send_json(
                    200,
                    {
                        "auth_seen": self.headers.get("Authorization", ""),
                        "custom": self.headers.get("X-Test-Header", ""),
                    },
                )
            else:
                self._send_json(404, {"error": "not_found"})

        def do_POST(self):
            parsed = urllib.parse.urlparse(self.path)
            length = int(self.headers.get("Content-Length", "0"))
            raw_body = self.rfile.read(length).decode("utf-8", errors="replace") if length > 0 else ""
            state.hits.append((self.command, parsed.path))

            if parsed.path == "/auth/login":
                try:
                    data = json.loads(raw_body)
                except Exception:
                    self._send_json(400, {"error": "bad_json"})
                    return
                if data.get("username") == "ada" and data.get("password") == "pw_super_secret_42":
                    self._send_json(
                        200,
                        {"ok": True, "user": "ada", "token": "tok_chain_secret_98765"},
                        {"X-Session-Id": "sess_abc_42"},
                    )
                else:
                    self._send_json(403, {"error": "bad_credentials"})
            elif parsed.path == "/api/auth-modes":
                auth = self.headers.get("Authorization", "")
                api_key = self.headers.get("X-Api-Key", "")
                self._send_json(
                    200,
                    {"auth": auth, "api_key": api_key, "echo_body": raw_body},
                )
            elif parsed.path == "/api/echo":
                self._send_json(
                    200,
                    {
                        "method": "POST",
                        "content_type": self.headers.get("Content-Type", ""),
                        "auth_present": bool(self.headers.get("Authorization", "")),
                        "body": raw_body,
                    },
                )
            else:
                self._send_json(404, {"error": "not_found"})

    return Handler


class ReusableThreadingHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    allow_reuse_address = True
    daemon_threads = True


def start_mock_server(state: MockApiState, is_secondary=False):
    srv = ReusableThreadingHTTPServer(("127.0.0.1", 0), make_mock_handler(state, is_secondary=is_secondary))
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, port


def wait_for_ui_url(proc, timeout=10.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            out = proc.stdout.read() if proc.stdout else ""
            err = proc.stderr.read() if proc.stderr else ""
            raise AssertionError(f"sreq ui exited early rc={proc.returncode}\nSTDOUT:{out}\nSTDERR:{err}")
        line = proc.stdout.readline()
        if line:
            m = re.search(r"sreq ui listening on (http://[^\s]+)", line.strip())
            if m:
                return m.group(1)
        time.sleep(0.02)
    raise AssertionError("timed out waiting for sreq ui listening banner")


def http_req(base_url, method, path, body=None, headers=None):
    parsed = urllib.parse.urlparse(base_url)
    conn = http.client.HTTPConnection(parsed.hostname, parsed.port, timeout=10)
    try:
        hdrs = dict(headers or {})
        conn.request(method, path, body=body, headers=hdrs)
        resp = conn.getresponse()
        raw = resp.read().decode("utf-8", errors="replace")
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        set_cookies = resp.headers.get_all("Set-Cookie") or []
        return resp.status, resp_headers, set_cookies, raw
    finally:
        conn.close()


def read_vm_hwm_kib(pid: int):
    p = Path(f"/proc/{pid}/status")
    if not p.exists():
        return None
    for line in p.read_text().splitlines():
        if line.startswith("VmHWM:"):
            parts = line.split()
            if len(parts) >= 2 and parts[1].isdigit():
                return int(parts[1])
    return None


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--compiler", default=str(ROOT / "build/sweat-stage2"))
    args = parser.parse_args()
    compiler = Path(args.compiler).resolve()

    # =========================================================================
    # 1. Build, Check, Lint, Safety Audit, Leak-Checked Unit Tests & ELF Checks
    # =========================================================================
    print("\n=== 1. Compiler Check, Lint, Safety Audit, Leak Tests, and Zero-Libc Build ===")
    r_chk = run([compiler, "check", APP_DIR, "--no-cache"])
    check(r_chk.returncode == 0, "sweat check apps/sreq", r_chk.stdout + r_chk.stderr)

    r_lint = run([compiler, "lint", APP_DIR, "--no-cache"])
    check(
        r_lint.returncode == 0 and r_lint.stdout.strip() == "" and r_lint.stderr.strip() == "",
        "sweat lint apps/sreq produces 0 warnings",
        r_lint.stdout + r_lint.stderr,
    )

    r_sa = run([compiler, "safety-audit", APP_DIR, "--strict"])
    check(
        r_sa.returncode == 0
        and "0 safety-boundary finding(s)" in r_sa.stdout
        and "0 trusted assumption(s)" in r_sa.stdout,
        "sweat safety-audit apps/sreq --strict (0 findings, 0 assumptions)",
        r_sa.stdout + r_sa.stderr,
    )

    r_ut = run([compiler, "test", APP_DIR, "--no-cache", "--check-leaks", "--report-allocs"])
    check(
        r_ut.returncode == 0
        and "0 failed" in r_ut.stdout
        and "allocations:" in r_ut.stdout
        and "memory leak" not in (r_ut.stdout + r_ut.stderr).lower(),
        "sweat test apps/sreq --check-leaks --report-allocs (0 leaks)",
        r_ut.stdout + r_ut.stderr,
    )

    sreq_bin = ROOT / "build/sreq"
    sreq_bin.parent.mkdir(parents=True, exist_ok=True)
    r_bld = run([
        compiler, "build", APP_DIR, "--no-cache",
        "--release", "--strip", "--forbid-unsafe", "-o", sreq_bin,
    ])
    check(r_bld.returncode == 0, "build apps/sreq --release --strip --forbid-unsafe", r_bld.stdout + r_bld.stderr)
    if r_bld.returncode != 0:
        sys.exit(1)

    try:
        assert_zero_libc_elf(sreq_bin)
        elf_ok, elf_err = True, ""
    except AssertionError as e:
        elf_ok, elf_err = False, str(e)
    bin_size = sreq_bin.stat().st_size
    check(elf_ok and bin_size < 4 * 1024 * 1024, f"ELF hardening (0 PT_INTERP, 0 RWX, NX stack; size={bin_size} B)", elf_err)

    # Start local Python loopback HTTP servers (primary + secondary for cross-origin redirect testing)
    state = MockApiState()
    srv2, port2 = start_mock_server(state, is_secondary=True)
    state.cross_origin_port = port2
    srv1, port1 = start_mock_server(state, is_secondary=False)
    base_url = f"http://127.0.0.1:{port1}"

    try:
        with tempfile.TemporaryDirectory(prefix="sreq_e2e_") as td_str:
            td = Path(td_str)

            # =========================================================================
            # 2. sreq init (scaffolding, no-clobber, symlink rejection)
            # =========================================================================
            print("\n=== 2. sreq init (Scaffold, No-Clobber, Symlink Rejection) ===")
            init_dir = td / "starter"
            r_init = run([sreq_bin, "init", init_dir])
            check(
                r_init.returncode == 0
                and (init_dir / "api.scfg").is_file()
                and (init_dir / "env/local.scfg").is_file(),
                "sreq init creates api.scfg and env/local.scfg",
                r_init.stdout + r_init.stderr,
            )

            # Starter collection parses cleanly with sreq list
            r_init_list = run([sreq_bin, "list", init_dir / "api.scfg", "--json"])
            check(
                r_init_list.returncode == 0 and len(json.loads(r_init_list.stdout)["requests"]) == 2,
                "sreq list parses freshly initialized @extends starter collection",
                r_init_list.stdout + r_init_list.stderr,
            )

            # Refuse overwrite on second init
            orig_api = (init_dir / "api.scfg").read_text()
            r_init2 = run([sreq_bin, "init", init_dir])
            check(
                r_init2.returncode == 2 and (init_dir / "api.scfg").read_text() == orig_api,
                "sreq init refuses to clobber existing files (exit 2)",
                r_init2.stdout + r_init2.stderr,
            )

            # Refuse symlinked target directory
            real_outside = td / "outside_dir"
            real_outside.mkdir()
            sym_dir = td / "sym_init_dir"
            sym_dir.symlink_to(real_outside)
            r_init_sym = run([sreq_bin, "init", sym_dir])
            check(
                r_init_sym.returncode == 2 and not (real_outside / "api.scfg").exists(),
                "sreq init rejects symlinked target directory (exit 2)",
                r_init_sym.stdout + r_init_sym.stderr,
            )

            # Refuse symlinked ancestor directory
            r_init_anc = run([sreq_bin, "init", sym_dir / "nested"])
            check(
                r_init_anc.returncode == 2 and not (real_outside / "nested").exists(),
                "sreq init rejects symlinked ancestor directory (exit 2)",
                r_init_anc.stdout + r_init_anc.stderr,
            )

            # =========================================================================
            # 3. sreq list (examples/demo.scfg + JSON + redaction)
            # =========================================================================
            print("\n=== 3. sreq list (examples/demo.scfg + --tag + --json) ===")
            r_list = run([sreq_bin, "list", APP_DIR / "examples/demo.scfg", "--json"])
            list_ok = r_list.returncode == 0
            list_data = json.loads(r_list.stdout) if list_ok else {}
            check(
                list_ok
                and list_data.get("collection") == "demo-api"
                and len(list_data.get("requests", [])) == 3
                and "demo-local-password" not in r_list.stdout,
                "sreq list examples/demo.scfg --json returns 3 requests with secrets redacted",
                r_list.stdout + r_list.stderr,
            )

            r_list_tag = run([sreq_bin, "list", APP_DIR / "examples/demo.scfg", "--tag", "smoke", "--json"])
            check(
                r_list_tag.returncode == 0 and len(json.loads(r_list_tag.stdout)["requests"]) == 2,
                "sreq list --tag smoke filters correctly",
                r_list_tag.stdout + r_list_tag.stderr,
            )

            # =========================================================================
            # 4. sreq send (single-shot, bearer redaction, max-bytes, redirects, allow-host)
            # =========================================================================
            print("\n=== 4. sreq send (Single-Shot, Redaction, Redirects, Limits) ===")
            r_send = run([
                sreq_bin, "send", "POST", f"{base_url}/api/echo",
                "-H", "X-Test-Header: hello",
                "--json-body", '{"ping":true}',
                "--bearer", "send_secret_tok_555",
                "--json",
            ])
            send_ok = r_send.returncode == 0
            send_j = json.loads(r_send.stdout) if send_ok else {}
            check(
                send_ok
                and send_j.get("status") == 200
                and '"auth_present": true' in send_j.get("body", "")
                and "send_secret_tok_555" not in r_send.stdout,
                "sreq send POST --json-body --bearer succeeds and redacts bearer token",
                r_send.stdout + r_send.stderr,
            )

            # Oversized body rejected by --max-bytes
            r_big = run([sreq_bin, "send", "GET", f"{base_url}/api/big", "--max-bytes", "1024"])
            check(r_big.returncode == 1, "sreq send --max-bytes rejects oversized body (exit 1)", r_big.stdout + r_big.stderr)

            # --allow-host blocks non-listed host (exit 2)
            r_ah = run([sreq_bin, "send", "GET", f"{base_url}/health", "--allow-host", "example.com"])
            check(r_ah.returncode == 2, "sreq send --allow-host rejects unlisted host (exit 2)", r_ah.stdout + r_ah.stderr)

            # Same-origin redirect works when --follow-redirects is passed
            r_redir = run([sreq_bin, "send", "GET", f"{base_url}/redirect-same", "--follow-redirects", "--json"])
            check(
                r_redir.returncode == 0 and json.loads(r_redir.stdout)["status"] == 200,
                "sreq send --follow-redirects follows same-origin 302",
                r_redir.stdout + r_redir.stderr,
            )

            # Cross-origin redirect strips Authorization and Cookie
            state.cross_origin_headers = {}
            r_xorig = run([
                sreq_bin, "send", "GET", f"{base_url}/redirect-cross",
                "--follow-redirects",
                "--bearer", "cross_origin_secret_888",
                "-H", "Cookie: sid=cross_cookie_999",
                "--json",
            ])
            xorig_body = json.loads(r_xorig.stdout)["body"] if r_xorig.returncode == 0 else ""
            check(
                r_xorig.returncode == 0
                and '"has_auth": false' in xorig_body
                and "cookie" not in state.cross_origin_headers
                and "authorization" not in state.cross_origin_headers
                and "cross_origin_secret_888" not in r_xorig.stdout,
                "cross-origin redirect strips Authorization and Cookie headers",
                f"rc={r_xorig.returncode} hdrs={state.cross_origin_headers} out={r_xorig.stdout}",
            )

            # =========================================================================
            # 5. sreq run E2E (@extends, --env, --env-file, chained extract, expect, snapshot, JUnit)
            # =========================================================================
            print("\n=== 5. sreq run E2E (@extends, Chained Extract, Expect, Snapshot, JUnit) ===")
            col_dir = td / "col"
            col_dir.mkdir()
            (col_dir / "base_env.scfg").write_text(
                f'''env {{
  base_url "{base_url}"
  timeout_ms 5s
  headers {{ Accept "application/json" }}
  vars {{
    username "ada"
    role "$TEST_ROLE"
  }}
  secrets {{
    login_pw "pw_super_secret_42"
  }}
}}
'''
            )
            (col_dir / "override_env.scfg").write_text(
                '''env {
  headers { "X-Env-Override" "active" }
}
'''
            )
            (col_dir / "suite.scfg").write_text(
                '''@extends "base_env.scfg"

collection {
  name "e2e-suite"
}

request "health" {
  method GET
  url "/health"
  tags ["smoke"]
  timeout_ms @env.timeout_ms
  expect {
    status 200
    max_ms 2000
    header {
      "Content-Type" "application/json"
      "X-Service" "sreq-test"
    }
    json {
      "$.status" "ok"
      "$.service" "mock-api"
    }
  }
}

request "login" {
  method POST
  url "/auth/login"
  tags ["auth"]
  timeout_ms @env.timeout_ms
  json {
    username "{{username}}"
    password "{{login_pw}}"
  }
  extract {
    token "$.token"
    sid "header:X-Session-Id"
  }
  expect {
    status 200
    json {
      "$.ok" true
      "$.user" "{{username}}"
    }
  }
}

request "profile" {
  method GET
  url "/api/profile"
  tags ["auth", "smoke"]
  auth {
    bearer "{{token}}"
  }
  headers {
    "X-Session" "{{sid}}"
  }
  query {
    role "{{role}}"
  }
  expect {
    status_in [200, 201]
    header { "X-Api-Version" "2" }
    body_contains "ada"
    json {
      "$.user.name" "ada"
      "$.user.role" "staff"
      "$.roles[0]" "admin"
      "$.roles.length" 2
      "$.version" 1
    }
  }
}

request "xss_endpoint" {
  method GET
  url "/api/xss"
  tags ["ui"]
  expect {
    status 200
    json { "$.ok" true }
  }
}
'''
            )
            dotenv_file = td / "test.env"
            dotenv_file.write_text("# comment\nexport TEST_ROLE=\"staff\"\n")
            snap_file = td / "baseline.snap.json"
            junit_file = td / "results.junit.xml"

            r_run = run([
                sreq_bin, "run", col_dir / "suite.scfg",
                "--env", col_dir / "override_env.scfg",
                "--env-file", dotenv_file,
                "--save-snapshot", snap_file,
                "--junit", junit_file,
                "--json",
            ])
            run_j = json.loads(r_run.stdout) if r_run.returncode == 0 else {}
            check(
                r_run.returncode == 0
                and run_j.get("ok") is True
                and run_j.get("total") == 4
                and run_j.get("passed") == 4
                and run_j.get("failed") == 0,
                "sreq run executes chained @extends + extract + expect suite (4/4 pass)",
                r_run.stdout + r_run.stderr,
            )

            # Verify secret redaction across --json output, snapshot, and JUnit!
            snap_txt = snap_file.read_text()
            junit_txt = junit_file.read_text()
            leaked_secrets = [
                "pw_super_secret_42",
                "tok_chain_secret_98765",
                "cookie_secret_value_111",
                "secret_ui_cookie_777",
            ]
            all_outputs = r_run.stdout + "\n" + snap_txt + "\n" + junit_txt
            no_leak = all(s not in all_outputs for s in leaked_secrets)
            check(
                no_leak and "[REDACTED]" in r_run.stdout and "[REDACTED]" in snap_txt,
                "Secret redaction masks password, extracted bearer token, and Set-Cookie across JSON/snapshot/JUnit",
                f"leaked={[s for s in leaked_secrets if s in all_outputs]}",
            )

            # Parse JUnit XML structurally
            xml_root = ET.fromstring(junit_txt)
            tcs = xml_root.findall(".//testcase")
            check(
                xml_root.tag == "testsuites" and len(tcs) == 4 and xml_root.attrib.get("failures") == "0",
                "JUnit XML parses cleanly with 4 passing testcases",
                junit_txt,
            )

            # Snapshot diff PASS when response unchanged
            r_diff_ok = run([
                sreq_bin, "run", col_dir / "suite.scfg",
                "--env-file", dotenv_file,
                "--diff-snapshot", snap_file,
                "--json",
            ])
            diff_ok_j = json.loads(r_diff_ok.stdout) if r_diff_ok.returncode == 0 else {}
            check(
                r_diff_ok.returncode == 0 and diff_ok_j.get("snapshot_diff", {}).get("matched") is True,
                "--diff-snapshot passes when responses match baseline",
                r_diff_ok.stdout + r_diff_ok.stderr,
            )

            # Snapshot diff FAIL when response mutates
            state.profile_version = 2
            r_diff_fail = run([
                sreq_bin, "run", col_dir / "suite.scfg",
                "--env-file", dotenv_file,
                "--diff-snapshot", snap_file,
                "--json",
            ])
            diff_fail_j = json.loads(r_diff_fail.stdout) if r_diff_fail.stdout.strip().startswith("{") else {}
            check(
                r_diff_fail.returncode == 1
                and diff_fail_j.get("snapshot_diff", {}).get("matched") is False
                and len(diff_fail_j.get("snapshot_diff", {}).get("diffs", [])) >= 1,
                "--diff-snapshot detects body drift and exits 1",
                r_diff_fail.stdout + r_diff_fail.stderr,
            )
            state.profile_version = 1

            # Human CLI output (without --json) also redacts secrets
            r_run_cli = run([
                sreq_bin, "run", col_dir / "suite.scfg",
                "--env-file", dotenv_file,
            ])
            check(
                r_run_cli.returncode == 0
                and "4/4 passed" in r_run_cli.stdout
                and all(s not in r_run_cli.stdout for s in leaked_secrets),
                "Human CLI output of sreq run passes and leaks zero secrets",
                r_run_cli.stdout + r_run_cli.stderr,
            )

            # Basic auth, API key auth, and form/raw body + secret redaction even when echoed
            (col_dir / "auth_form.scfg").write_text(
                f'''env {{ base_url "{base_url}" }}
request "basic_form" {{
  method POST
  url "/api/auth-modes"
  auth {{ basic {{ user "alice" pass "basic_pw_secret_33" }} }}
  form {{ greeting "hello world" flag "yes" }}
  expect {{
    status 200
    body_contains "greeting=hello%20world"
  }}
}}
request "apikey_req" {{
  method POST
  url "/api/auth-modes"
  auth {{ api_key {{ header "X-Api-Key" value "ak_secret_value_44" }} }}
  body "raw-payload"
  expect {{
    status 200
    body_contains "raw-payload"
  }}
}}
'''
            )
            r_af = run([sreq_bin, "run", col_dir / "auth_form.scfg", "--json"])
            check(
                r_af.returncode == 0
                and "basic_pw_secret_33" not in r_af.stdout
                and "YWxpY2U6YmFzaWNfcHdfc2VjcmV0XzMz" not in r_af.stdout
                and "ak_secret_value_44" not in r_af.stdout
                and "[REDACTED]" in r_af.stdout,
                "auth.basic + auth.api_key + form/raw body work and redact passwords, base64 creds, and API keys",
                r_af.stdout + r_af.stderr,
            )

            # Failing assertions (status, json, latency max_ms) exit 1
            (col_dir / "fail_suite.scfg").write_text(
                f'''env {{ base_url "{base_url}" }}
request "bad_expect" {{
  method GET
  url "/api/slow"
  expect {{
    status 201
    max_ms 10
    json {{ "$.slow" false }}
  }}
}}
'''
            )
            r_fail = run([sreq_bin, "run", col_dir / "fail_suite.scfg", "--json"])
            fail_j = json.loads(r_fail.stdout) if r_fail.stdout.strip().startswith("{") else {}
            check(
                r_fail.returncode == 1
                and fail_j.get("failed") == 1
                and len(fail_j.get("results", [{}])[0].get("assertions", [])) == 3
                and all(not a["passed"] for a in fail_j["results"][0]["assertions"]),
                "Failing status/max_ms/json assertions exit 1 with full diagnostics",
                r_fail.stdout + r_fail.stderr,
            )

            # =========================================================================
            # 6. Security Hardening: --block-private SSRF, CRLF Injection, Symlink Escape
            # =========================================================================
            print("\n=== 6. Security Hardening (SSRF, CRLF Header Injection, Symlink Escape) ===")
            hits_before = len(state.hits)
            r_ssrf1 = run([sreq_bin, "run", col_dir / "suite.scfg", "health", "--env-file", dotenv_file, "--block-private"])
            r_ssrf2 = run([sreq_bin, "send", "GET", "http://169.254.169.254/latest/meta-data", "--block-private"])
            r_ssrf3 = run([sreq_bin, "send", "GET", "http://10.0.0.1/admin", "--block-private"])
            r_ssrf4 = run([sreq_bin, "send", "GET", f"http://localhost:{port1}/health", "--block-private"])
            check(
                r_ssrf1.returncode == 2
                and r_ssrf2.returncode == 2
                and r_ssrf3.returncode == 2
                and r_ssrf4.returncode == 2
                and len(state.hits) == hits_before,
                "--block-private blocks loopback, localhost, RFC1918, and IMDS 169.254.169.254 (exit 2, 0 hits)",
                f"rcs={(r_ssrf1.returncode, r_ssrf2.returncode, r_ssrf3.returncode, r_ssrf4.returncode)} hits_delta={len(state.hits)-hits_before}",
            )

            # CR/LF header injection rejection in send and run
            r_crlf1 = run([sreq_bin, "send", "GET", f"{base_url}/health", "-H", "X-Evil: ok\r\nX-Injected: pwn"])
            r_crlf2 = run([
                sreq_bin, "run", col_dir / "suite.scfg", "health",
                "--env-file", dotenv_file,
                "--var", "username=bad\r\nInjected: 1",
            ])
            (col_dir / "crlf_col.scfg").write_text(
                f'''env {{ base_url "{base_url}" }}
request "inj" {{
  method GET
  url "/health"
  headers {{ "X-Custom" "{{{{hdr}}}}" }}
}}
'''
            )
            r_crlf3 = run([sreq_bin, "run", col_dir / "crlf_col.scfg", "--var", "hdr=good\r\nX-Bad: 1"])
            check(
                r_crlf1.returncode == 2 and r_crlf3.returncode == 2,
                "CR/LF header injection rejected in both send and run (exit 2)",
                f"rc1={r_crlf1.returncode} rc3={r_crlf3.returncode}",
            )
            _ = r_crlf2

            # Symlink escape rejections on --env-file, --junit, --save-snapshot, --export-out
            victim = td / "victim.txt"
            victim.write_text("UNTOUCHED")
            sym_env = td / "sym.env"
            sym_env.symlink_to(dotenv_file)
            sym_junit = td / "sym.junit.xml"
            sym_junit.symlink_to(victim)
            sym_snap = td / "sym.snap.json"
            sym_snap.symlink_to(victim)
            sym_exp = td / "sym.export.txt"
            sym_exp.symlink_to(victim)
            sym_parent = td / "sym_parent"
            sym_parent.symlink_to(real_outside)

            r_se1 = run([sreq_bin, "run", col_dir / "suite.scfg", "health", "--env-file", sym_env])
            r_se2 = run([sreq_bin, "run", col_dir / "suite.scfg", "health", "--env-file", dotenv_file, "--junit", sym_junit])
            r_se3 = run([sreq_bin, "run", col_dir / "suite.scfg", "health", "--env-file", dotenv_file, "--save-snapshot", sym_snap])
            r_se4 = run([sreq_bin, "export", col_dir / "suite.scfg", "health", "--format", "curl", "--export-out", sym_exp])
            r_se5 = run([sreq_bin, "export", col_dir / "suite.scfg", "health", "--format", "curl", "--export-out", sym_parent / "escaped.sh"])
            check(
                all(r.returncode == 2 for r in (r_se1, r_se2, r_se3, r_se4, r_se5))
                and victim.read_text() == "UNTOUCHED"
                and not (real_outside / "escaped.sh").exists(),
                "Symlink escape rejected for --env-file, --junit, --save-snapshot, --export-out, and ancestor symlinks (exit 2)",
                f"rcs={[r.returncode for r in (r_se1, r_se2, r_se3, r_se4, r_se5)]}",
            )

            # =========================================================================
            # 7. sreq export (--format curl & --format sweat-test compiled and run!)
            # =========================================================================
            print("\n=== 7. sreq export (--format curl & --format sweat-test Compile + Run) ===")
            r_curl = run([sreq_bin, "export", col_dir / "suite.scfg", "--env-file", dotenv_file, "--format", "curl"])
            check(
                r_curl.returncode == 0
                and "curl -sS -X 'POST'" in r_curl.stdout
                and "Authorization: [REDACTED]" in r_curl.stdout
                and "pw_super_secret_42" not in r_curl.stdout,
                "sreq export --format curl emits POSIX-quoted, secret-redacted commands",
                r_curl.stdout + r_curl.stderr,
            )

            exported_swt = td / "exported_contract_test.swt"
            r_exp_swt = run([
                sreq_bin, "export", col_dir / "suite.scfg",
                "--env-file", dotenv_file,
                "--format", "sweat-test",
                "--export-out", exported_swt,
            ])
            swt_src = exported_swt.read_text() if exported_swt.exists() else ""
            check(
                r_exp_swt.returncode == 0
                and "app.test_get(" in swt_src
                and "app.test_post_json(" in swt_src
                and "pw_super_secret_42" not in swt_src,
                "sreq export --format sweat-test emits std.web.App test_get/test_post_json with secrets redacted",
                r_exp_swt.stdout + r_exp_swt.stderr + "\n" + swt_src[:400],
            )

            # Actually compile and execute the generated Sweat contract test with --check-leaks!
            r_gen_test = run([compiler, "test", exported_swt, "--check-leaks"])
            check(
                r_gen_test.returncode == 0
                and "4 passed; 0 failed" in r_gen_test.stdout
                and "memory leak" not in (r_gen_test.stdout + r_gen_test.stderr).lower(),
                "Generated --format sweat-test compiles and passes (4 passed, 0 leaks)",
                r_gen_test.stdout + r_gen_test.stderr,
            )

            # Also verify shipped examples/demo.scfg exports cleanly to a passing Sweat test
            demo_swt = td / "demo_exported.swt"
            r_demo_exp = run([sreq_bin, "export", APP_DIR / "examples/demo.scfg", "--format", "sweat-test", "--export-out", demo_swt])
            r_demo_test = run([compiler, "test", demo_swt, "--check-leaks"]) if r_demo_exp.returncode == 0 else r_demo_exp
            check(
                r_demo_exp.returncode == 0
                and r_demo_test.returncode == 0
                and "3 passed; 0 failed" in r_demo_test.stdout
                and "demo-local-password" not in demo_swt.read_text(),
                "examples/demo.scfg exports to a passing, leak-free, secret-redacted Sweat test (3 passed)",
                r_demo_test.stdout + r_demo_test.stderr,
            )

            # =========================================================================
            # 8. Live sreq ui E2E (Non-Loopback Refusal, Security Headers, Design Tokens, CSRF, XSS Escape)
            # =========================================================================
            print("\n=== 8. Live sreq ui E2E (Security Headers, Design Tokens, CSRF, XSS Escaping) ===")
            r_rem = run([sreq_bin, "ui", col_dir / "suite.scfg", "--host", "0.0.0.0", "--port", "0"])
            check(
                r_rem.returncode == 2 and "non-loopback" in r_rem.stderr.lower(),
                "sreq ui refuses non-loopback --host 0.0.0.0 without --allow-remote (exit 2)",
                r_rem.stdout + r_rem.stderr,
            )

            ui_proc = subprocess.Popen(
                [
                    str(sreq_bin), "ui", str(col_dir / "suite.scfg"),
                    "--env-file", str(dotenv_file),
                    "--design", str(DESIGN_SCFG),
                    "--host", "127.0.0.1",
                    "--port", "0",
                ],
                cwd=str(ROOT),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                bufsize=1,
            )
            try:
                ui_url = wait_for_ui_url(ui_proc)
                check(ui_url.startswith("http://127.0.0.1:"), f"sreq ui started on ephemeral port ({ui_url})")

                # GET / security headers, CSRF cookie, design tokens, secret redaction
                st, hdrs, cookies, home_html = http_req(ui_url, "GET", "/")
                csp = hdrs.get("content-security-policy", "")
                csrf_cookie = ""
                for ck in cookies:
                    m = re.search(r"csrf_token=([^;]+)", ck)
                    if m:
                        csrf_cookie = m.group(1)
                check(
                    st == 200
                    and "default-src 'none'" in csp
                    and "frame-ancestors 'none'" in csp
                    and hdrs.get("x-content-type-options") == "nosniff"
                    and hdrs.get("x-frame-options") == "DENY"
                    and hdrs.get("referrer-policy") == "no-referrer"
                    and hdrs.get("cross-origin-opener-policy") == "same-origin"
                    and bool(csrf_cookie)
                    and "my-local-design" in home_html
                    and "pw_super_secret_42" not in home_html
                    and "[REDACTED]" in home_html,
                    "GET / serves strict security headers, CSRF cookie, design.scfg tokens, and redacted secrets",
                    f"st={st} csp={csp} cookies={cookies}",
                )

                # Design CSS inherits design.scfg accent (#7ce8ff) and supports live theme switching
                st_css, _, _, css_body = http_req(ui_url, "GET", "/assets/design.css")
                st_ed, _, _, ed_css = http_req(ui_url, "GET", "/assets/design.css?theme=editorial")
                check(
                    st_css == 200
                    and "#7ce8ff" in css_body
                    and st_ed == 200
                    and ed_css != css_body,
                    "GET /assets/design.css inherits --design design.scfg tokens and switches themes",
                    f"st_css={st_css} st_ed={st_ed}",
                )

                # GET /api/export redacts secrets
                st_ex, _, _, ex_body = http_req(ui_url, "GET", "/api/export?request=login&format=curl")
                check(
                    st_ex == 200 and "pw_super_secret_42" not in ex_body and "[REDACTED]" in ex_body,
                    "GET /api/export returns secret-redacted curl output",
                    f"st={st_ex} body={ex_body[:200]}",
                )

                # CSRF enforcement: missing token, cookie-only, forged token, cross-site
                st_c1, _, _, _ = http_req(ui_url, "POST", "/api/run", body='{"request":"xss_endpoint"}', headers={"Content-Type": "application/json"})
                st_c2, _, _, _ = http_req(ui_url, "POST", "/api/run", body='{"request":"xss_endpoint"}', headers={"Content-Type": "application/json", "Cookie": f"csrf_token={csrf_cookie}"})
                st_c3, _, _, _ = http_req(ui_url, "POST", "/api/run", body='{"request":"xss_endpoint"}', headers={"Content-Type": "application/json", "Cookie": f"csrf_token={csrf_cookie}", "X-CSRF-Token": "forged.0000"})
                st_c4, _, _, _ = http_req(ui_url, "POST", "/api/run", body='{"request":"xss_endpoint"}', headers={"Content-Type": "application/json", "Cookie": f"csrf_token={csrf_cookie}", "X-CSRF-Token": csrf_cookie, "Sec-Fetch-Site": "cross-site"})
                st_c5, _, _, _ = http_req(ui_url, "POST", "/api/run-all", body="{}", headers={"Content-Type": "application/json"})
                check(
                    all(s == 403 for s in (st_c1, st_c2, st_c3, st_c4, st_c5)),
                    "CSRF guard rejects missing, partial, forged, and cross-site POST /api/run & /api/run-all (403)",
                    f"statuses={(st_c1, st_c2, st_c3, st_c4, st_c5)}",
                )

                # Authenticated POST /api/run against hostile XSS response
                auth_hdrs = {
                    "Content-Type": "application/json",
                    "Cookie": f"csrf_token={csrf_cookie}",
                    "X-CSRF-Token": csrf_cookie,
                }
                st_run1, _, _, run1_raw = http_req(ui_url, "POST", "/api/run", body='{"request":"xss_endpoint"}', headers=auth_hdrs)
                run1_j = json.loads(run1_raw) if st_run1 == 200 else {}
                check(
                    st_run1 == 200
                    and run1_j.get("ok") is True
                    and "<script>" not in run1_raw
                    and "&lt;script&gt;alert(1)&lt;/script&gt;" in run1_j.get("rendered_html", "")
                    and "secret_ui_cookie_777" not in run1_raw
                    and run1_j.get("result", {}).get("headers", {}).get("set-cookie") == "[REDACTED]",
                    "CSRF-authenticated POST /api/run escapes hostile <script> payload and redacts Set-Cookie",
                    f"st={st_run1} raw={run1_raw[:350]}",
                )

                # Authenticated POST /api/run?format=html returns escaped HTML directly
                st_html, _, _, run_html = http_req(ui_url, "POST", "/api/run?format=html", body='{"request":"xss_endpoint"}', headers=auth_hdrs)
                check(
                    st_html == 200
                    and "<script>" not in run_html
                    and "&lt;script&gt;alert(1)&lt;/script&gt;" in run_html
                    and "secret_ui_cookie_777" not in run_html,
                    "POST /api/run?format=html escapes hostile <script> via sweat_web.html.HtmlBuf",
                    f"st={st_html} html={run_html[:300]}",
                )

                # Authenticated POST /api/run-all executes full chain with XSS escaping and secret redaction
                st_all, _, _, all_raw = http_req(ui_url, "POST", "/api/run-all", body="{}", headers=auth_hdrs)
                all_j = json.loads(all_raw) if st_all == 200 else {}
                check(
                    st_all == 200
                    and all_j.get("ok") is True
                    and all_j.get("passed") == 4
                    and "<script>" not in all_raw
                    and "&lt;script&gt;alert(1)&lt;/script&gt;" in all_j.get("rendered_html", "")
                    and all(s not in all_raw for s in leaked_secrets),
                    "CSRF-authenticated POST /api/run-all runs full 4-request chain with XSS escaped & secrets redacted",
                    f"st={st_all} ok={all_j.get('ok')} passed={all_j.get('passed')}",
                )

                rss_kib = read_vm_hwm_kib(ui_proc.pid)
                if rss_kib is not None:
                    check(rss_kib < 65536, f"sreq ui peak RSS is lean ({rss_kib} KiB)")
            finally:
                ui_proc.terminate()
                try:
                    ui_proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    ui_proc.kill()
                    ui_proc.wait(timeout=5)
            # =========================================================================
            # 9. Security Regression Suite (#164 Audit Findings 1-6)
            # =========================================================================
            print("\n=== 9. Audit Security Regressions (Shell/Sweat Injection, Encoded Redaction, Cross-Origin Custom Auth, JSONPath Overflow, UI Query Encoding) ===")

            # (1) export --format curl: comment newline injection & curl flag (--output=) injection blocked
            (col_dir / "curl_inj.scfg").write_text(
                f'''env {{ base_url "{base_url}" }}
request "req1\\ntouch {td}/CURL_PWNED\\n#" {{
  method GET
  url "/health"
}}
request "req2" {{
  method GET
  url "/health"
}}
'''
            )
            r_ci = run([sreq_bin, "export", col_dir / "curl_inj.scfg", "--format", "curl"])
            curl_lines = r_ci.stdout.splitlines() if r_ci.returncode == 0 else []
            non_comment_touch = any(not ln.startswith("#") and "touch " in ln for ln in curl_lines)
            check(
                r_ci.returncode == 0
                and not non_comment_touch
                and " -- 'http://" in r_ci.stdout,
                "export --format curl sanitizes comment newlines and inserts `--` before URL",
                r_ci.stdout + r_ci.stderr,
            )

            (col_dir / "curl_flag_inj.scfg").write_text(
                '''request "bad_flag" {
  method GET
  url "--output=/tmp/evil_curl_out"
}
'''
            )
            r_cfi = run([sreq_bin, "export", col_dir / "curl_flag_inj.scfg", "--format", "curl"])
            check(
                r_cfi.returncode == 2,
                "export --format curl rejects flag-like non-http URL `--output=...` (exit 2)",
                r_cfi.stdout + r_cfi.stderr,
            )

            # (2) export --format sweat-test: `{hdrs.len()}` and `r#"#` payloads do NOT interpolate or execute
            (col_dir / "swt_inj.scfg").write_text(
                f'''env {{ base_url "{base_url}" }}
request "live_interp \\n {{hdrs.len()}} \\"#" {{
  method POST
  url "/api/echo"
  headers {{ "X-Injected" "{{hdrs.len()}}" }}
  body "{{hdrs.len()}} \\"#\\nline2"
  expect {{
    status 200
    body_contains "{{hdrs.len()}}"
  }}
}}
'''
            )
            inj_swt = td / "inj_exported.swt"
            r_si = run([sreq_bin, "export", col_dir / "swt_inj.scfg", "--format", "sweat-test", "--export-out", inj_swt])
            inj_src = inj_swt.read_text() if inj_swt.exists() else ""
            # Also assert at runtime inside the compiled exported file that `{hdrs.len()}` stays literal (not `"0"`)
            if inj_swt.exists():
                inj_swt.write_text(
                    inj_src
                    + '\ntest "verify literal brace payload not interpolated" {\n'
                    + '  let app = build_contract_app()\n'
                    + '  let resp = app.test_request("POST", "/api/echo", Map.empty(), "")\n'
                    + '  assert resp.body_text() == r#"{hdrs.len()}"#\n'
                    + '  assert resp.body_text() != "0"\n'
                    + '}\n'
                )
            r_si_test = run([compiler, "test", inj_swt, "--check-leaks"]) if r_si.returncode == 0 else r_si
            check(
                r_si.returncode == 0
                and r_si_test.returncode == 0
                and "2 passed; 0 failed" in r_si_test.stdout,
                "export --format sweat-test uses raw literals so `{hdrs.len()}` is never interpolated/executed",
                r_si_test.stdout + r_si_test.stderr + "\n" + inj_src[:400],
            )

            # (3a) Percent-encoded & JSON-escaped secret redaction across run/export/UI
            (col_dir / "enc_sec.scfg").write_text(
                f'''env {{
  base_url "{base_url}"
  secrets {{ qkey "sk+live/secret=999" }}
}}
request "query_secret" {{
  method GET
  url "/health"
  auth {{
    api_key {{
      name "api_key"
      value "{{{{qkey}}}}"
      in "query"
    }}
  }}
  expect {{ status 200 }}
}}
'''
            )
            r_es_run = run([sreq_bin, "run", col_dir / "enc_sec.scfg", "--json"])
            r_es_curl = run([sreq_bin, "export", col_dir / "enc_sec.scfg", "--format", "curl"])
            check(
                r_es_run.returncode == 0
                and r_es_curl.returncode == 0
                and "sk+live/secret=999" not in (r_es_run.stdout + r_es_curl.stdout)
                and "sk%2Blive%2Fsecret%3D999" not in (r_es_run.stdout + r_es_curl.stdout)
                and "[REDACTED]" in r_es_run.stdout
                and "[REDACTED]" in r_es_curl.stdout,
                "Percent-encoded secrets (`sk%2Blive%2Fsecret%3D999`) are redacted across run and export",
                r_es_run.stdout + "\n" + r_es_curl.stdout,
            )

            # (3b) Cross-origin redirect strips custom `auth { api_key { header "X-Custom-Token" } }`
            state.cross_origin_headers = {}
            (col_dir / "xorig_custom.scfg").write_text(
                f'''env {{ base_url "{base_url}" }}
request "redir_custom_auth" {{
  method GET
  url "/redirect-cross"
  follow_redirects true
  auth {{
    api_key {{
      header "X-Custom-Token"
      value "CUSTOM_SECRET_777"
    }}
  }}
  expect {{ status 200 }}
}}
'''
            )
            r_xc = run([sreq_bin, "run", col_dir / "xorig_custom.scfg", "--json"])
            check(
                r_xc.returncode == 0
                and "x-custom-token" not in state.cross_origin_headers
                and "CUSTOM_SECRET_777" not in r_xc.stdout
                and '"X-Custom-Token":"[REDACTED]"' in r_xc.stdout,
                "Cross-origin redirect strips custom auth api_key header (`X-Custom-Token`) and redacts it",
                f"rc={r_xc.returncode} hdrs={state.cross_origin_headers} out={r_xc.stdout}",
            )

            # (3c) Exit-2 error messages redact secrets (CLI & UI)
            (col_dir / "err_sec.scfg").write_text(
                '''env {
  secrets { tok "ULTRA_SECRET_ERR_42" }
}
request "bad_url" {
  method GET
  url "http://[::bad/api?t={{tok}}"
}
'''
            )
            r_es_err = run([sreq_bin, "run", col_dir / "err_sec.scfg"])
            check(
                r_es_err.returncode == 2
                and "ULTRA_SECRET_ERR_42" not in (r_es_err.stdout + r_es_err.stderr)
                and "[REDACTED]" in r_es_err.stderr,
                "Exit-2 error messages redact secrets in CLI output",
                r_es_err.stdout + r_es_err.stderr,
            )

            # (3d) Bare token redaction for `-H "Authorization: Bearer ECHO_TOK_123"`
            r_bare = run([
                sreq_bin, "send", "GET", f"{base_url}/api/echo",
                "-H", "Authorization: Bearer ECHO_TOK_123",
                "--json",
            ])
            check(
                r_bare.returncode == 0
                and "ECHO_TOK_123" not in r_bare.stdout
                and "[REDACTED]" in r_bare.stdout,
                "Bare token inside `-H 'Authorization: Bearer ...'` is redacted even when echoed in body",
                r_bare.stdout + r_bare.stderr,
            )

            # (5) Huge JSONPath array index does not panic (no rc=101)
            (col_dir / "big_idx.scfg").write_text(
                f'''env {{ base_url "{base_url}" }}
request "huge_idx" {{
  method GET
  url "/health"
  expect {{
    status 200
    json {{ "$[9999999999999999999999999]" "nope" }}
  }}
}}
'''
            )
            r_bi = run([sreq_bin, "run", col_dir / "big_idx.scfg", "--json"])
            check(
                r_bi.returncode == 1 and "panic" not in (r_bi.stdout + r_bi.stderr).lower(),
                "Huge JSONPath index `$[9999999999999999999999999]` fails cleanly (exit 1, no rc=101 panic)",
                f"rc={r_bi.returncode} out={r_bi.stdout} err={r_bi.stderr}",
            )

            # (6 + 3c UI) Live UI: percent-encoded sidebar links & redacted HTTP 400 error JSON
            (col_dir / "ui_edge.scfg").write_text(
                '''env {
  secrets { uisec "UI_SECRET_TOKEN_999" }
}
request "get users & items #1" {
  method GET
  url "http://[::bad/api?t={{uisec}}"
}
'''
            )
            ui_edge_proc = subprocess.Popen(
                [str(sreq_bin), "ui", str(col_dir / "ui_edge.scfg"), "--host", "127.0.0.1", "--port", "0"],
                cwd=str(ROOT),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                bufsize=1,
            )
            try:
                ue_url = wait_for_ui_url(ui_edge_proc)
                st_u, _, u_cookies, u_html = http_req(ue_url, "GET", "/")
                u_csrf = ""
                for ck in u_cookies:
                    m = re.search(r"csrf_token=([^;]+)", ck)
                    if m:
                        u_csrf = m.group(1)
                st_e, _, _, err_json = http_req(
                    ue_url,
                    "POST",
                    "/api/run",
                    body='{"request":"get users & items #1"}',
                    headers={
                        "Content-Type": "application/json",
                        "Cookie": f"csrf_token={u_csrf}",
                        "X-CSRF-Token": u_csrf,
                    },
                )
                check(
                    st_u == 200
                    and "href=\"/?req=get%20users%20%26%20items%20%231\"" in u_html
                    and "UI_SECRET_TOKEN_999" not in u_html
                    and st_e == 400
                    and "UI_SECRET_TOKEN_999" not in err_json
                    and "[REDACTED]" in err_json,
                    "sreq ui percent-encodes sidebar query hrefs and redacts secrets in HTTP 400 error JSON",
                    f"st_u={st_u} st_e={st_e} err_json={err_json}",
                )
            finally:
                ui_edge_proc.terminate()
                try:
                    ui_edge_proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    ui_edge_proc.kill()
                    ui_edge_proc.wait(timeout=5)
    finally:
        srv1.shutdown()
        srv2.shutdown()
        srv1.server_close()
        srv2.server_close()

    print(f"\n=== sreq E2E Summary: {PASS} passed, {FAIL} failed ===")
    if FAIL != 0:
        sys.exit(1)


if __name__ == "__main__":
    main()
