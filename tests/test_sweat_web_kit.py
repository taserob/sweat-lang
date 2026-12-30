#!/usr/bin/env python3
"""End-to-end verification suite for packages/sweat-web (Design Language + Local App Kit).

Uses Python standard library only.
"""

import argparse
import http.client
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import time
import urllib.parse

ROOT = Path(__file__).resolve().parents[1]
KIT_DIR = ROOT / "packages/sweat-web"


def run(command, cwd=ROOT, timeout=180, expected=0):
    res = subprocess.run(
        [str(x) for x in command],
        cwd=str(cwd),
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    if expected is not None:
        assert res.returncode == expected, (
            f"command failed (rc={res.returncode}, expected={expected}): {command}\n"
            f"STDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
        )
    return res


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


def wait_for_server_url(proc, timeout=10.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            out = proc.stdout.read() if proc.stdout else ""
            err = proc.stderr.read() if proc.stderr else ""
            raise AssertionError(f"server exited early rc={proc.returncode}\n{out}\n{err}")
        line = proc.stdout.readline()
        if line and line.strip().startswith("http://127.0.0.1:"):
            return line.strip()
        time.sleep(0.02)
    raise AssertionError("timed out waiting for server listening URL")


def http_req(base_url, method, path, body=None, headers=None):
    parsed = urllib.parse.urlparse(base_url)
    conn = http.client.HTTPConnection(parsed.hostname, parsed.port, timeout=10)
    try:
        hdrs = dict(headers or {})
        if body is not None and "Content-Type" not in hdrs:
            hdrs["Content-Type"] = "application/x-www-form-urlencoded"
        conn.request(method, path, body=body, headers=hdrs)
        resp = conn.getresponse()
        data = resp.read().decode("utf-8", errors="replace")
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, resp_headers, data
    finally:
        conn.close()


def read_vm_hwm_kib(pid: int):
    status_path = Path(f"/proc/{pid}/status")
    if not status_path.exists():
        return None
    for line in status_path.read_text().splitlines():
        if line.startswith("VmHWM:"):
            parts = line.split()
            if len(parts) >= 2 and parts[1].isdigit():
                return int(parts[1])
    return None


def assert_strict_security_headers(headers: dict):
    csp = headers.get("content-security-policy", "")
    assert "default-src 'none'" in csp, f"weak CSP: {csp}"
    assert "frame-ancestors 'none'" in csp, f"missing frame-ancestors in CSP: {csp}"
    assert "base-uri 'none'" in csp, f"missing base-uri in CSP: {csp}"
    assert headers.get("x-content-type-options") == "nosniff", headers
    assert headers.get("x-frame-options") == "DENY", headers
    assert headers.get("referrer-policy") == "no-referrer", headers
    assert headers.get("cross-origin-opener-policy") == "same-origin", headers


def test_package_build_and_invariants(compiler: Path, work: Path) -> Path:
    print("[1/6] Checking, linting, safety-auditing, leak-testing, and building packages/sweat-web...")
    run([compiler, "check", KIT_DIR, "--no-cache"])
    lint_res = run([compiler, "lint", KIT_DIR, "--no-cache"])
    assert lint_res.stdout.strip() == "" and lint_res.stderr.strip() == "", (
        f"expected zero lint warnings:\n{lint_res.stdout}\n{lint_res.stderr}"
    )
    sa = run([compiler, "safety-audit", KIT_DIR, "--strict"])
    assert "0 safety-boundary finding(s)" in sa.stdout, sa.stdout
    assert "0 trusted assumption(s)" in sa.stdout, sa.stdout

    test_res = run([compiler, "test", KIT_DIR, "--no-cache", "--check-leaks"])
    assert "0 failed" in test_res.stdout, test_res.stdout
    assert "memory leak" not in (test_res.stdout + test_res.stderr).lower()

    cli_bin = work / "sweat-web"
    run([
        compiler, "build", KIT_DIR, "--no-cache",
        "--release", "--strip", "--forbid-unsafe", "-o", cli_bin,
    ])
    assert_zero_libc_elf(cli_bin)
    size_bytes = cli_bin.stat().st_size
    assert size_bytes < 4 * 1024 * 1024, f"binary unexpectedly large: {size_bytes} bytes"
    print(f"    PASS: zero-libc PIE built ({size_bytes // 1024} KiB), 0 lint warnings, 0 leaks")
    return cli_bin


def test_design_tokens_validation_and_emission(cli_bin: Path, work: Path):
    print("[2/6] Testing design.toml parsing, WCAG validation, CSS/JSON/SweatUI emission...")
    presets_out = run([cli_bin, "presets"]).stdout
    for p in ("studio-dark", "editorial", "high-contrast"):
        assert p in presets_out and "wcag=PASS" in presets_out, presets_out

    for theme_file in [
        KIT_DIR / "themes/studio-dark.toml",
        KIT_DIR / "themes/editorial.toml",
        KIT_DIR / "themes/high-contrast.toml",
        KIT_DIR / "templates/design.toml",
        KIT_DIR / "themes/studio-dark.scfg",
        KIT_DIR / "themes/editorial.scfg",
        KIT_DIR / "themes/high-contrast.scfg",
        KIT_DIR / "templates/design.scfg",
    ]:
        val_json = json.loads(run([cli_bin, "validate", "--design", theme_file, "--json"]).stdout)
        assert val_json["ok"] is True, f"{theme_file} failed validation: {val_json}"
        assert len(val_json["checks"]) >= 15

    # Verify .scfg and .toml theme presets yield identical CSS fingerprints!
    for preset in ("studio-dark", "editorial", "high-contrast"):
        v_toml = json.loads(run([cli_bin, "validate", "--design", KIT_DIR / f"themes/{preset}.toml", "--json"]).stdout)
        v_scfg = json.loads(run([cli_bin, "validate", "--design", KIT_DIR / f"themes/{preset}.scfg", "--json"]).stdout)
        assert v_toml["hash"] == v_scfg["hash"], f"preset {preset} .scfg/.toml hash mismatch: {v_toml} vs {v_scfg}"

    # CSS & JSON/SweatUI emission from the same design.toml
    custom_toml = work / "custom.toml"
    custom_toml.write_text(
        'extends = "studio-dark"\n'
        '[meta]\nname = "cobalt-test"\nversion = "2.1.0"\n'
        '[colors]\naccent = "#6ee7ff"\naccent_hover = "#4ad8f5"\n'
        'accent_text = "#0a0c10"\nborder_focus = "#6ee7ff"\n'
        '[radii]\nsm = 5\nmd = 11\nlg = 16\n'
    )
    css = run([cli_bin, "tokens", "--design", custom_toml, "--format", "css"]).stdout
    assert "--sw-accent: #6ee7ff;" in css
    assert "--sw-radius-md: 11px;" in css
    assert "prefers-reduced-motion: reduce" in css
    assert ".sw-shell" in css and ".sw-table" in css and ".sw-live" in css

    tok_json = json.loads(run([cli_bin, "tokens", "--design", custom_toml, "--format", "json"]).stdout)
    assert tok_json["name"] == "cobalt-test"
    assert tok_json["colors"]["accent"] == "#6ee7ff"
    assert len(tok_json["fingerprint"]) == 16
    ui = tok_json["sweat_ui_theme"]
    assert ui["accent"] == 0x6EE7FF
    assert ui["radius_sm"] == 5.0 and ui["radius_md"] == 11.0 and ui["radius_lg"] == 16.0

    # Contrast failure rejection
    bad_contrast = work / "bad-contrast.toml"
    bad_contrast.write_text(
        'extends = "studio-dark"\n'
        '[colors]\ntext_primary = "#171b24"\n'
    )
    bad_res = run([cli_bin, "validate", "--design", bad_contrast, "--json"], expected=1)
    bad_payload = json.loads(bad_res.stdout)
    assert bad_payload["ok"] is False
    assert any(not c["passes"] for c in bad_payload["checks"])

    # CSS injection & parser-breakout rejection
    evil_cases = [
        'extends = "studio-dark"\n[typography]\nfont_sans = "Inter; } body { background: url(https://evil.example)"\n',
        'extends = "studio-dark"\n[typography]\nfont_sans = "Inter /* unclosed comment"\n',
        'extends = "studio-dark"\n[typography]\nfont_sans = "\'Unbalanced Quote"\n',
        'extends = "studio-dark"\n[elevation]\nshadow_sm = "rgba(0, 0, 0, 0.2"\n',
        'extends = "studio-dark"\n[elevation]\nshadow_sm = "image-set(\'https://evil.example/x.png\' 1x)"\n',
        'extends = "studio-dark"\n[elevation]\nshadow_sm = "src(\'data:image/svg+xml,evil\')"\n',
    ]
    for idx, payload in enumerate(evil_cases):
        evil_toml = work / f"evil-{idx}.toml"
        evil_toml.write_text(payload)
        run([cli_bin, "validate", "--design", evil_toml, "--json"], expected=1)
    print("    PASS: presets, overrides, CSS/JSON/SweatUI tokens, contrast gate, CSS-injection guard")


def test_preview_live_hot_reload_and_headers(cli_bin: Path, work: Path):
    print("[3/6] Testing live preview showcase, strict headers, 304 ETag, SSE, and design.toml hot-reload...")
    live_toml = work / "live-design.toml"
    live_toml.write_text(
        'extends = "studio-dark"\n'
        '[meta]\nname = "live-v1"\n'
        '[colors]\naccent = "#c8ff2e"\naccent_hover = "#b5ee18"\n'
        'accent_text = "#0a0c10"\nborder_focus = "#c8ff2e"\n'
    )
    proc = subprocess.Popen(
        [str(cli_bin), "preview", "--design", str(live_toml), "--port", "0"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        base_url = wait_for_server_url(proc)
        status, headers, html = http_req(base_url, "GET", "/")
        assert status == 200
        assert_strict_security_headers(headers)
        assert "live-v1" in html and "WCAG Contrast Verified" in html

        status_css, hdr_css, css1 = http_req(base_url, "GET", "/assets/design.css")
        assert status_css == 200 and "--sw-accent: #c8ff2e;" in css1
        etag1 = hdr_css.get("etag", "")
        assert etag1
        status_304, _, body_304 = http_req(
            base_url, "GET", "/assets/design.css", headers={"If-None-Match": etag1}
        )
        assert status_304 == 304 and body_304 == ""

        status_sse, hdr_sse, sse_body = http_req(base_url, "GET", "/events")
        assert status_sse == 200
        assert "text/event-stream" in hdr_sse.get("content-type", "")
        assert "event: design" in sse_body and "active=live-v1" in sse_body

        # Mutate design.toml while server is running -> must hot-reload immediately!
        live_toml.write_text(
            'extends = "editorial"\n'
            '[meta]\nname = "live-v2"\n'
            '[colors]\naccent = "#124e78"\naccent_hover = "#0d3b5c"\n'
            'accent_text = "#ffffff"\nborder_focus = "#124e78"\n'
        )
        status_css2, hdr_css2, css2 = http_req(base_url, "GET", "/assets/design.css")
        assert status_css2 == 200 and "--sw-accent: #124e78;" in css2
        assert hdr_css2.get("etag") != etag1
        status_h, _, health = http_req(base_url, "GET", "/health")
        assert status_h == 200 and json.loads(health)["design"] == "live-v2"

        hwm_kib = read_vm_hwm_kib(proc.pid)
        if hwm_kib is not None:
            assert hwm_kib < 32768, f"unexpectedly high RSS: {hwm_kib} KiB"
            print(f"    PASS: live hot-reload + ETag/304 + SSE + CSP verified (peak RSS {hwm_kib} KiB)")
        else:
            print("    PASS: live hot-reload + ETag/304 + SSE + CSP verified")
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()


def test_scaffold_compile_run_xss_and_sync_design(compiler: Path, cli_bin: Path, work: Path):
    print("[4/6] Testing end-to-end `sweat-web new` -> build -> run -> XSS check -> `sync-design`...")
    shared_design = work / "shared-design.toml"
    shared_design.write_text(
        'extends = "editorial"\n'
        '[meta]\nname = "aurora-v1"\nversion = "1.0.0"\n'
        '[colors]\naccent = "#124e78"\naccent_hover = "#0d3b5c"\n'
        'accent_text = "#ffffff"\nborder_focus = "#124e78"\n'
    )

    app_dir = work / "aurora-notes"
    new_json = json.loads(run([
        cli_bin, "new", app_dir,
        "--design", shared_design,
        "--kit-path", KIT_DIR,
        "--json",
    ]).stdout)
    assert new_json["ok"] is True
    assert new_json["package"] == "aurora_notes"
    assert new_json["design"] == "aurora-v1"
    hash_v1 = new_json["hash"]
    assert len(hash_v1) == 16

    # Check generated AI & design contract artifacts
    agents_md = (app_dir / "AGENTS.md").read_text()
    contract_md = (app_dir / "DESIGN_CONTRACT.md").read_text()
    assert "aurora-v1" in agents_md and hash_v1 in agents_md
    assert "aurora-v1" in contract_md and "#124e78" in contract_md

    # Audit clean scaffolded app -> 0 errors, 0 warnings
    audit_clean = json.loads(run([cli_bin, "audit", app_dir, "--json"]).stdout)
    assert audit_clean["ok"] is True and audit_clean["errors"] == 0 and audit_clean["warnings"] == 0, audit_clean

    # Check, lint, leak-test, and build the brand-new scaffolded app!
    run([compiler, "check", app_dir, "--no-cache"])
    app_lint = run([compiler, "lint", app_dir, "--no-cache"])
    assert app_lint.stdout.strip() == "" and app_lint.stderr.strip() == "", (
        f"scaffolded app produced lint warnings:\n{app_lint.stdout}\n{app_lint.stderr}"
    )
    app_test = run([compiler, "test", app_dir, "--no-cache", "--check-leaks"])
    assert "0 failed" in app_test.stdout, app_test.stdout

    # Add custom user marker in src/main.swt to verify sync-design preserves handwritten code
    main_swt = app_dir / "src/main.swt"
    marker = "// CUSTOM_BUSINESS_LOGIC_MARKER_KEEP_ME\n"
    main_swt.write_text(main_swt.read_text() + "\n" + marker)

    app_bin_v1 = work / "aurora-notes-v1"
    run([
        compiler, "build", app_dir, "--no-cache",
        "--release", "--strip", "--forbid-unsafe", "-o", app_bin_v1,
    ])
    assert_zero_libc_elf(app_bin_v1)

    # Run scaffolded app and test live HTTP rendering + XSS escaping
    proc = subprocess.Popen(
        [str(app_bin_v1), "0", "--design", str(app_dir / "design.toml")],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        base_url = wait_for_server_url(proc)
        st, hdrs, home = http_req(base_url, "GET", "/")
        assert st == 200
        assert_strict_security_headers(hdrs)
        assert "aurora-v1" in home and hash_v1 in home

        st_c, _, css = http_req(base_url, "GET", "/assets/design.css")
        assert st_c == 200 and "--sw-accent: #124e78;" in css

        # XSS payload submitted via POST form must be fully escaped!
        xss_payload = "<script>alert('xss')</script>\"><img src=x onerror=alert(2)>"
        st_p, hdrs_p, post_html = http_req(
            base_url,
            "POST",
            "/notes",
            body="note=" + urllib.parse.quote_plus(xss_payload),
        )
        assert st_p == 200
        assert_strict_security_headers(hdrs_p)
        assert "<script>alert('xss')</script>" not in post_html
        assert "<img src=x onerror=" not in post_html
        assert "&lt;script&gt;alert(&#39;xss&#39;)&lt;/script&gt;" in post_html
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()

    # Now update shared-design.toml and run `sweat-web sync-design`!
    shared_design.write_text(
        'extends = "studio-dark"\n'
        '[meta]\nname = "aurora-v2"\nversion = "2.0.0"\n'
        '[colors]\naccent = "#55f2c4"\naccent_hover = "#3adba9"\n'
        'accent_text = "#0a0c10"\nborder_focus = "#55f2c4"\n'
    )
    sync_json = json.loads(run([
        cli_bin, "sync-design", app_dir, "--design", shared_design, "--json",
    ]).stdout)
    assert sync_json["ok"] is True
    assert sync_json["old_hash"] == hash_v1
    hash_v2 = sync_json["new_hash"]
    assert hash_v2 != hash_v1 and len(hash_v2) == 16

    # Handwritten business logic MUST remain completely untouched!
    assert marker in main_swt.read_text(), "sync-design clobbered src/main.swt!"
    assert "aurora-v2" in (app_dir / "AGENTS.md").read_text()
    assert "#55f2c4" in (app_dir / "DESIGN_CONTRACT.md").read_text()

    # Rebuild and verify the updated design flows automatically into the app!
    app_bin_v2 = work / "aurora-notes-v2"
    run([
        compiler, "build", app_dir, "--no-cache",
        "--release", "--strip", "--forbid-unsafe", "-o", app_bin_v2,
    ])
    rendered_v2 = run([app_bin_v2, "--render-home", "--design", app_dir / "design.toml"]).stdout
    assert "aurora-v2" in rendered_v2
    assert hash_v2 in rendered_v2
    assert "--sw-accent: #55f2c4;" in rendered_v2

    run([compiler, "test", app_dir, "--no-cache", "--check-leaks"])
    audit_v2 = json.loads(run([cli_bin, "audit", app_dir, "--json"]).stdout)
    assert audit_v2["ok"] is True and audit_v2["errors"] == 0 and audit_v2["warnings"] == 0, audit_v2
    print(f"    PASS: scaffold -> build -> run -> XSS check -> sync-design ({hash_v1} -> {hash_v2}) verified")


def test_audit_catches_design_flow_and_security_violations(cli_bin: Path, work: Path):
    print("[5/6] Testing `sweat-web audit` catching hardcoded colors, raw HTML, unsafe, missing shell, drift & contrast bugs...")
    bad_app = work / "bad-app"
    run([cli_bin, "new", bad_app, "--preset", "studio-dark", "--kit-path", KIT_DIR, "--json"])

    # Inject multiple design-flow & security violations
    (bad_app / "src/bad_screen.swt").write_text(
        'module bad_app.bad_screen\n\n'
        'pub fn bad_widget(name: String) -> String {\n'
        '  let hardcoded = "#ff00aa"\n'
        '  let inline = "style=\'color:red\'"\n'
        '  let xss = "<div class=box>" + name + "</div>"\n'
        '  hardcoded + inline + xss\n'
        '}\n'
    )
    # Break contrast in design.toml (which also triggers SW007 drift vs design_tokens.swt)
    (bad_app / "design.toml").write_text(
        'extends = "studio-dark"\n'
        '[colors]\ntext_primary = "#12151d"\n'
    )

    res = run([cli_bin, "audit", bad_app, "--json"], expected=1)
    rep = json.loads(res.stdout)
    assert rep["ok"] is False and rep["errors"] >= 3
    codes = {f["code"] for f in rep["findings"]}
    for expected_code in ("SW001", "SW002", "SW003", "SW006", "SW007"):
        assert expected_code in codes, f"missing {expected_code} in audit findings: {rep}"
    for f in rep["findings"]:
        assert f["fix"], f"finding missing fix suggestion: {f}"

    # Separate app missing AppShell & missing forbid(unsafe)
    bare_app = work / "bare-app"
    (bare_app / "src").mkdir(parents=True)
    (bare_app / "sweat.json").write_text('{"name":"bare_app","version":"0.1.0","src":"src"}\n')
    (bare_app / "design.toml").write_text('extends = "studio-dark"\n')
    (bare_app / "src/main.swt").write_text(
        'module bare_app.main\n'
        'fn main() io -> Unit {\n'
        '  let _ = unsafe { 1 }\n'
        '}\n'
    )
    bare_res = run([cli_bin, "audit", bare_app, "--json"], expected=1)
    bare_rep = json.loads(bare_res.stdout)
    bare_codes = {f["code"] for f in bare_rep["findings"]}
    assert "SW004" in bare_codes, bare_rep
    assert "SW005" in bare_codes, bare_rep
    assert "SW008" in bare_codes, bare_rep
    print("    PASS: audit caught SW001..SW008 with machine-readable JSON & actionable fixes")


def test_symlink_traversal_and_existing_file_protection(cli_bin: Path, work: Path):
    print("[6/6] Testing symlink traversal rejection & existing-project non-clobber guards...")
    design_src = KIT_DIR / "themes/studio-dark.toml"

    # 1. Symlinked app_dir (with and without trailing slash) must be rejected by `new`
    victim_dir = work / "victim-dir"
    victim_dir.mkdir()
    sym_app = work / "sym-app"
    os.symlink(victim_dir, sym_app)
    run([cli_bin, "new", sym_app, "--design", design_src, "--kit-path", KIT_DIR, "--json"], expected=1)
    run([cli_bin, "new", str(sym_app) + "/", "--design", design_src, "--kit-path", KIT_DIR, "--json"], expected=1)
    run([cli_bin, "new", sym_app / "nested-app", "--design", design_src, "--kit-path", KIT_DIR, "--json"], expected=1)
    assert list(victim_dir.iterdir()) == [], "new wrote files through symlinked app_dir!"

    # 2. Symlinked <app_dir>/src must be rejected by BOTH `new` and `sync-design`
    victim_src = work / "victim-src"
    victim_src.mkdir()
    host_app = work / "host-app"
    host_app.mkdir()
    os.symlink(victim_src, host_app / "src")
    run([cli_bin, "new", host_app, "--design", design_src, "--kit-path", KIT_DIR, "--json"], expected=1)
    assert list(victim_src.iterdir()) == [], "new wrote through symlinked src/"
    run([cli_bin, "sync-design", host_app, "--design", design_src, "--json"], expected=1)
    assert list(victim_src.iterdir()) == [], "sync-design wrote through symlinked src/"

    # 3. Symlinked src/design_tokens.swt must be rejected by `sync-design` before reading/writing
    victim_file = work / "victim-tokens.swt"
    victim_file.write_text("// Generated by sweat-web. Do not edit by hand; run `sweat-web sync-design`.\nKEEP_VICTIM\n")
    sym_tok_app = work / "sym-tok-app"
    (sym_tok_app / "src").mkdir(parents=True)
    os.symlink(victim_file, sym_tok_app / "src/design_tokens.swt")
    run([cli_bin, "sync-design", sym_tok_app, "--design", design_src, "--json"], expected=1)
    assert "KEEP_VICTIM" in victim_file.read_text(), "sync-design overwrote symlinked design_tokens.swt!"

    # 4. `sweat-web new` must refuse to clobber existing library project lacking src/main.swt
    existing_lib = work / "existing-lib"
    (existing_lib / "src").mkdir(parents=True)
    orig_manifest = '{"name":"existing_lib","version":"0.1.0","src":"src"}\n'
    orig_readme = "# Existing Library — DO NOT CLOBBER\n"
    (existing_lib / "sweat.json").write_text(orig_manifest)
    (existing_lib / "src/lib.swt").write_text("module existing_lib\n")
    (existing_lib / "README.md").write_text(orig_readme)
    run([cli_bin, "new", existing_lib, "--design", design_src, "--kit-path", KIT_DIR, "--json"], expected=1)
    assert (existing_lib / "sweat.json").read_text() == orig_manifest
    assert (existing_lib / "README.md").read_text() == orig_readme
    assert not (existing_lib / "src/main.swt").exists()
    print("    PASS: symlink traversal (app_dir, app_dir/, src/, leaf) and existing-project clobber all blocked")


def test_scfg_design_propagation_e2e(compiler: Path, cli_bin: Path, work: Path):
    print("[7/7] Testing native design.scfg (@palette.* refs, @extends, new -> build -> preview -> sync-design -> audit)...")
    scfg_v1 = work / "team-design.scfg"
    scfg_v1.write_text(
        'extends "studio-dark"\n'
        'meta { name "nebula-scfg-v1", version "1.0.0", min_contrast 4.5 where >= 4.5 }\n'
        'palette { accent #7ce8ff, accent_hover #5ad8f5, ink #0a0c10 }\n'
        'colors {\n'
        '  accent @palette.accent\n'
        '  accent_hover @palette.accent_hover\n'
        '  accent_text @palette.ink\n'
        '  border_focus @palette.accent\n'
        '}\n'
        'radii { sm 5, md 12, lg 16 }\n'
        'motion { fast_ms 95ms, normal_ms 170ms, slow_ms 260ms }\n'
        'layout { shell_mode topbar, table_density compact }\n'
    )

    # Validate + emit scfg/css tokens
    v1 = json.loads(run([cli_bin, "validate", "--design", scfg_v1, "--json"]).stdout)
    assert v1["ok"] is True and v1["name"] == "nebula-scfg-v1"
    emitted_scfg = run([cli_bin, "tokens", "--design", scfg_v1, "--format", "scfg"]).stdout
    assert "@palette.accent" in emitted_scfg and "#7ce8ff" in emitted_scfg

    # Scaffold app directly from design.scfg
    app_dir = work / "nebula-app"
    new_rep = json.loads(run([
        cli_bin, "new", app_dir,
        "--design", scfg_v1,
        "--kit-path", KIT_DIR,
        "--json",
    ]).stdout)
    assert new_rep["ok"] is True and new_rep["design"] == "nebula-scfg-v1"
    assert (app_dir / "design.scfg").exists() and not (app_dir / "design.toml").exists()
    h1 = new_rep["hash"]

    audit1 = json.loads(run([cli_bin, "audit", app_dir, "--json"]).stdout)
    assert audit1["ok"] is True and audit1["errors"] == 0 and audit1["warnings"] == 0, audit1

    # Preview --once-html with design.scfg
    prev_html = run([cli_bin, "preview", "--design", scfg_v1, "--once-html"]).stdout
    assert "nebula-scfg-v1" in prev_html and "--sw-accent: #7ce8ff;" in prev_html

    # Build & test scaffolded .scfg app
    run([compiler, "test", app_dir, "--no-cache", "--check-leaks"])
    main_swt = app_dir / "src/main.swt"
    marker = "// SCFG_HANDWRITTEN_LOGIC_PRESERVED\n"
    main_swt.write_text(main_swt.read_text() + "\n" + marker)

    # Update team-design.scfg using @extends to a sibling palette layer & sync-design!
    (work / "brand-palette.scfg").write_text(
        'palette { accent #55f2c4, accent_hover #3adba9, ink #0a0c10 }\n'
    )
    scfg_v2 = work / "team-design-v2.scfg"
    scfg_v2.write_text(
        '@extends "brand-palette.scfg"\n'
        'extends "studio-dark"\n'
        'meta { name "nebula-scfg-v2", version "2.0.0", min_contrast 4.5 where >= 4.5 }\n'
        'colors {\n'
        '  accent @palette.accent\n'
        '  accent_hover @palette.accent_hover\n'
        '  accent_text @palette.ink\n'
        '  border_focus @palette.accent\n'
        '}\n'
    )
    sync_rep = json.loads(run([
        cli_bin, "sync-design", app_dir, "--design", scfg_v2, "--json",
    ]).stdout)
    assert sync_rep["ok"] is True and sync_rep["old_hash"] == h1
    h2 = sync_rep["new_hash"]
    assert h2 != h1 and marker in main_swt.read_text()

    app_bin = work / "nebula-app-bin"
    run([compiler, "build", app_dir, "--no-cache", "--release", "--strip", "--forbid-unsafe", "-o", app_bin])
    rendered = run([app_bin, "--render-home"], cwd=app_dir).stdout
    assert "nebula-scfg-v2" in rendered and h2 in rendered and "--sw-accent: #55f2c4;" in rendered

    audit2 = json.loads(run([cli_bin, "audit", app_dir, "--json"]).stdout)
    assert audit2["ok"] is True and audit2["errors"] == 0 and audit2["warnings"] == 0, audit2
    print(f"    PASS: native design.scfg E2E propagation ({h1} -> {h2}) + @extends/@palette refs verified")


def main():
    parser = argparse.ArgumentParser()
    default_compiler = os.environ.get("SWEAT", str(ROOT / "build/sweat-stage2"))
    parser.add_argument("--compiler", default=default_compiler)
    args = parser.parse_args()
    compiler = Path(args.compiler).resolve()
    if not compiler.exists():
        raise SystemExit(f"compiler not found: {compiler} (pass --compiler or run make bootstrap)")

    (ROOT / "build").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="sweat-web-kit-test-", dir=ROOT / "build") as tmp:
        work = Path(tmp)
        cli_bin = test_package_build_and_invariants(compiler, work)
        test_design_tokens_validation_and_emission(cli_bin, work)
        test_preview_live_hot_reload_and_headers(cli_bin, work)
        test_scaffold_compile_run_xss_and_sync_design(compiler, cli_bin, work)
        test_audit_catches_design_flow_and_security_violations(cli_bin, work)
        test_symlink_traversal_and_existing_file_protection(cli_bin, work)
        test_scfg_design_propagation_e2e(compiler, cli_bin, work)

    print("ALL_SWEAT_WEB_KIT_TESTS_PASSED")


if __name__ == "__main__":
    main()
