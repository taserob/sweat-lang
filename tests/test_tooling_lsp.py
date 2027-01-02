#!/usr/bin/env python3
"""Comprehensive end-to-end tests for Sweat Package Manager, Doc Generator,
Test Filter, Benchmark Runner, LSP Polish, and VS Code Extension."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_SWEAT = os.path.join(ROOT, "build", "sweat-stage2")
SWEAT = DEFAULT_SWEAT

passed = 0
failed = 0


def check(cond, name, detail=""):
    global passed, failed
    if cond:
        passed += 1
        print(f"  [PASS] {name}")
    else:
        failed += 1
        print(f"  [FAIL] {name}")
        if detail:
            print(f"         {detail}")


def run_cmd(args, cwd=None, env=None, stdin_bytes=None):
    if stdin_bytes is not None:
        return subprocess.run(args, cwd=cwd, env=env, input=stdin_bytes, capture_output=True)
    return subprocess.run(args, cwd=cwd, env=env, capture_output=True, text=True)


def lsp_frame(obj):
    raw = json.dumps(obj).encode("utf-8")
    return f"Content-Length: {len(raw)}\r\n\r\n".encode("utf-8") + raw


def lsp_run(messages):
    payload = b"".join(lsp_frame(m) for m in messages)
    res = subprocess.run([SWEAT, "lsp"], input=payload, capture_output=True)
    parsed = []
    buf = res.stdout
    pos = 0
    while pos < len(buf):
        hdr_end = buf.find(b"\r\n\r\n", pos)
        if hdr_end < 0:
            break
        hdr = buf[pos:hdr_end].decode("ascii", errors="ignore")
        clen = 0
        for line in hdr.splitlines():
            if line.lower().startswith("content-length:"):
                clen = int(line.split(":", 1)[1].strip())
        body_start = hdr_end + 4
        body = buf[body_start : body_start + clen]
        parsed.append(json.loads(body.decode("utf-8")))
        pos = body_start + clen
    return res, parsed


def apply_text_edits(text, edits):
    """Apply LSP TextEdit list to a string (reverse order by start position)."""
    lines = text.splitlines(keepends=True)

    def pos_to_offset(line0, char0):
        off = sum(len(lines[i]) for i in range(min(line0, len(lines))))
        if line0 < len(lines):
            off += char0
        return off

    spans = []
    for ed in edits:
        st = ed["range"]["start"]
        en = ed["range"]["end"]
        spans.append((pos_to_offset(st["line"], st["character"]), pos_to_offset(en["line"], en["character"]), ed["newText"]))
    spans.sort(key=lambda x: (x[0], x[1]), reverse=True)
    out = text
    for s, e, rep in spans:
        out = out[:s] + rep + out[e:]
    return out


def apply_workspace_edit_to_disk(ws_edit):
    changes = ws_edit.get("changes", {})
    for uri, edits in changes.items():
        path = uri[len("file://") :] if uri.startswith("file://") else uri
        with open(path, "r", encoding="utf-8") as f:
            orig = f.read()
        updated = apply_text_edits(orig, edits)
        with open(path, "w", encoding="utf-8") as f:
            f.write(updated)


def compute_expected_dep_sha512(dep_dir, src_rel="src"):
    src_root = os.path.join(dep_dir, src_rel)
    if not os.path.isdir(src_root):
        src_root = dep_dir
    files = []
    for r, _, fns in os.walk(src_root):
        for fn in fns:
            if fn.endswith(".swt"):
                full = os.path.join(r, fn)
                rel = os.path.relpath(full, src_root).replace(os.sep, "/")
                files.append((rel, full))
    files.sort(key=lambda x: x[0])
    acc = ""
    for rel, full in files:
        with open(full, "rb") as f:
            fh = hashlib.sha512(f.read()).hexdigest()
        acc += f"{rel}:{fh}\n"
    return hashlib.sha512(acc.encode("utf-8")).hexdigest()


def test_package_manager(td):
    print("\n=== 1. Package Manager: sweat init, sweat add, Multi-Pkg Deps & sweat.lock Tamper Detection ===")

    # 1a. sweat init <name>
    proj_dir = os.path.join(td, "hello_app")
    r_init = run_cmd([SWEAT, "init", proj_dir])
    has_files = (
        os.path.isfile(os.path.join(proj_dir, "sweat.json"))
        and os.path.isfile(os.path.join(proj_dir, "src", "main.swt"))
        and os.path.isfile(os.path.join(proj_dir, ".gitignore"))
    )
    check(r_init.returncode == 0 and has_files, "sweat init <dir> scaffolds sweat.json, src/main.swt, .gitignore", r_init.stderr)

    r_fmt = run_cmd([SWEAT, "fmt", proj_dir, "--check"])
    check(r_fmt.returncode == 0, "sweat init scaffold passes sweat fmt --check", r_fmt.stderr)

    r_run = run_cmd([SWEAT, "run", proj_dir])
    check(
        r_run.returncode == 0 and "Hello from hello_app!" in r_run.stdout,
        "sweat init project builds and runs cleanly",
        f"rc={r_run.returncode}, out={r_run.stdout!r}, err={r_run.stderr!r}",
    )

    # Duplicate init fails cleanly
    r_dup = run_cmd([SWEAT, "init", proj_dir])
    check(r_dup.returncode != 0 and "already exists" in r_dup.stderr, "sweat init refuses to overwrite existing sweat.json", r_dup.stderr)

    # 1b. sweat init with no args (uses sanitized cwd basename)
    cwd_proj = os.path.join(td, "my-cli-tool")
    os.makedirs(cwd_proj)
    r_init_cwd = run_cmd([SWEAT, "init"], cwd=cwd_proj)
    r_run_cwd = run_cmd([SWEAT, "run"], cwd=cwd_proj)
    m_cwd = json.load(open(os.path.join(cwd_proj, "sweat.json")))
    check(
        r_init_cwd.returncode == 0
        and m_cwd.get("name") == "my_cli_tool"
        and r_run_cwd.returncode == 0
        and "Hello from my_cli_tool!" in r_run_cwd.stdout,
        "sweat init (no arg) sanitizes cwd name and runs cleanly",
        f"init={r_init_cwd.stderr}, run={r_run_cwd.stdout}{r_run_cwd.stderr}",
    )

    # 1c. Create two local library packages: mathlib and strutil
    mathlib_dir = os.path.join(td, "mathlib")
    os.makedirs(os.path.join(mathlib_dir, "src"), exist_ok=True)
    with open(os.path.join(mathlib_dir, "sweat.json"), "w") as f:
        json.dump({"name": "mathlib", "version": "0.1.0", "src": "src"}, f)
    with open(os.path.join(mathlib_dir, "src", "lib.swt"), "w") as f:
        f.write("module mathlib\n\npub fn add(a: Int, b: Int) -> Int {\n  a + b\n}\n")
    with open(os.path.join(mathlib_dir, "src", "ops.swt"), "w") as f:
        f.write("module mathlib.ops\n\npub fn mul(a: Int, b: Int) -> Int {\n  a * b\n}\n")

    strutil_dir = os.path.join(td, "strutil")
    os.makedirs(os.path.join(strutil_dir, "src"), exist_ok=True)
    with open(os.path.join(strutil_dir, "sweat.json"), "w") as f:
        json.dump({"name": "strutil", "version": "0.1.0", "src": "src"}, f)
    with open(os.path.join(strutil_dir, "src", "lib.swt"), "w") as f:
        f.write("module strutil\n\npub fn tag(s: String) -> String {\n  \"[pkg:\" + s + \"]\"\n}\n")

    # 1d. sweat add <name> --path <dir> and sweat add <dir>
    r_add1 = run_cmd([SWEAT, "add", "mathlib", "--path", "../mathlib"], cwd=proj_dir)
    r_add2 = run_cmd([SWEAT, "add", "../strutil"], cwd=proj_dir)
    man = json.load(open(os.path.join(proj_dir, "sweat.json")))
    lock = json.load(open(os.path.join(proj_dir, "sweat.lock")))
    exp_math_sha = compute_expected_dep_sha512(mathlib_dir)
    exp_str_sha = compute_expected_dep_sha512(strutil_dir)
    check(
        r_add1.returncode == 0
        and r_add2.returncode == 0
        and man.get("dependencies", {}).get("mathlib", {}).get("path") == "../mathlib"
        and man.get("dependencies", {}).get("strutil", {}).get("path") == "../strutil"
        and lock.get("dependencies", {}).get("mathlib", {}).get("sha512") == exp_math_sha
        and lock.get("dependencies", {}).get("strutil", {}).get("sha512") == exp_str_sha
        and len(exp_math_sha) == 128,
        "sweat add (<name> --path <dir> & <dir>) updates sweat.json and deterministic SHA-512 sweat.lock",
        f"add1={r_add1.stderr}, add2={r_add2.stderr}, lock={lock}",
    )

    # 1e. Multi-package imports in build/check/run/test
    with open(os.path.join(proj_dir, "src", "main.swt"), "w") as f:
        f.write(
            "module hello_app.main\n\n"
            "use std.io (println)\n"
            "use mathlib (add)\n"
            "use mathlib.ops (mul)\n"
            "use strutil (tag)\n\n"
            "fn main() io -> Unit {\n"
            "  let v = mul(add(2, 5), 6)\n"
            "  println(tag(String.from_int(v)))\n"
            "}\n\n"
            "test \"dep math\" {\n"
            "  assert mul(add(3, 4), 2) == 14\n"
            "}\n"
        )
    # Refresh lockfile after editing main.swt
    r_relock = run_cmd([SWEAT, "lock", proj_dir])
    r_lchk = run_cmd([SWEAT, "lock", proj_dir, "--check"])
    check(r_relock.returncode == 0 and r_lchk.returncode == 0, "sweat lock & --check succeed with dependencies", r_relock.stderr + r_lchk.stderr)

    r_chk = run_cmd([SWEAT, "check", proj_dir])
    r_bld = run_cmd([SWEAT, "build", proj_dir, "-o", os.path.join(td, "hello_app_bin")])
    r_exe = run_cmd([os.path.join(td, "hello_app_bin")]) if r_bld.returncode == 0 else r_bld
    r_tst = run_cmd([SWEAT, "test", proj_dir])
    check(
        r_chk.returncode == 0
        and r_bld.returncode == 0
        and r_exe.returncode == 0
        and r_exe.stdout.strip() == "[pkg:42]"
        and r_tst.returncode == 0
        and "[PASS] dep math" in r_tst.stdout,
        "Multi-package sweat.json dependency resolution works in check/build/run/test",
        f"chk={r_chk.stderr}, bld={r_bld.stderr}, exe={r_exe.stdout!r}, tst={r_tst.stdout!r}{r_tst.stderr!r}",
    )

    # 1f. Tamper with dependency file -> build/check/test MUST fail with SHA-512 mismatch!
    with open(os.path.join(mathlib_dir, "src", "lib.swt"), "w") as f:
        f.write("module mathlib\n\npub fn add(a: Int, b: Int) -> Int {\n  a + b + 999\n}\n")
    r_tamper_b = run_cmd([SWEAT, "build", proj_dir, "-o", os.path.join(td, "hello_tamper")])
    r_tamper_c = run_cmd([SWEAT, "check", proj_dir])
    r_tamper_t = run_cmd([SWEAT, "test", proj_dir])
    check(
        r_tamper_b.returncode != 0
        and "E1502" in r_tamper_b.stderr
        and "mismatch" in r_tamper_b.stderr.lower()
        and r_tamper_c.returncode != 0
        and "E1502" in r_tamper_c.stderr
        and r_tamper_t.returncode != 0
        and "E1502" in r_tamper_t.stderr,
        "sweat.lock SHA-512 tamper detection blocks build, check, and test on modified dependency",
        f"b={r_tamper_b.stderr}, c={r_tamper_c.stderr}, t={r_tamper_t.stderr}",
    )

    # Re-lock accepts legitimate update
    r_upd = run_cmd([SWEAT, "lock", proj_dir])
    r_run2 = run_cmd([SWEAT, "run", proj_dir])
    check(
        r_upd.returncode == 0 and r_run2.returncode == 0 and r_run2.stdout.strip() == "[pkg:6036]",
        "sweat lock updates pin and rebuilt binary reflects updated dependency",
        f"upd={r_upd.stderr}, run2={r_run2.stdout!r}{r_run2.stderr!r}",
    )

    # Adding an unpinned extra .swt file inside dependency also triggers E1502 tamper detection
    extra_f = os.path.join(mathlib_dir, "src", "sneaky.swt")
    with open(extra_f, "w") as f:
        f.write("module mathlib.sneaky\npub fn nope() -> Int { 0 }\n")
    r_extra = run_cmd([SWEAT, "check", proj_dir])
    os.remove(extra_f)
    check(
        r_extra.returncode != 0 and "E1502" in r_extra.stderr,
        "sweat.lock detects injected extra .swt file inside dependency package",
        r_extra.stderr,
    )

    # 1g. Transitive dependency Merkle tamper detection (tapp -> tdep_a -> tdep_b)
    tdep_b = os.path.join(td, "tdep_b")
    tdep_a = os.path.join(td, "tdep_a")
    tapp = os.path.join(td, "tapp")
    for d, nm, code, deps in [
        (tdep_b, "tdep_b", "module tdep_b\npub fn val() -> Int {\n  7\n}\n", {}),
        (tdep_a, "tdep_a", "module tdep_a\nuse tdep_b (val)\npub fn get() -> Int {\n  val()\n}\n", {"tdep_b": "../tdep_b"}),
        (tapp, "tapp", "use tdep_a (get)\nfn main() {\n  assert get() == 7\n}\n", {"tdep_a": "../tdep_a"}),
    ]:
        os.makedirs(os.path.join(d, "src"), exist_ok=True)
        with open(os.path.join(d, "sweat.json"), "w") as f:
            json.dump({"name": nm, "version": "0.1.0", "dependencies": deps}, f)
        with open(os.path.join(d, "src", "main.swt" if nm == "tapp" else "lib.swt"), "w") as f:
            f.write(code)
    assert run_cmd([SWEAT, "lock", tapp]).returncode == 0
    assert run_cmd([SWEAT, "check", tapp]).returncode == 0
    with open(os.path.join(tdep_b, "src", "lib.swt"), "w") as f:
        f.write("module tdep_b\npub fn val() -> Int {\n  999\n}\n")
    r_trans = run_cmd([SWEAT, "check", tapp])
    check(
        r_trans.returncode != 0 and "E1502" in r_trans.stderr,
        "sweat.lock Merkle hash detects tampering in transitive dependencies",
        r_trans.stderr,
    )


def test_doc_generator(td):
    print("\n=== 2. Documentation Generator: sweat doc (Markdown & HTML) ===")
    doc_pkg = os.path.join(td, "docpkg")
    os.makedirs(os.path.join(doc_pkg, "src"), exist_ok=True)
    with open(os.path.join(doc_pkg, "sweat.json"), "w") as f:
        json.dump({"name": "docpkg", "version": "1.0.0", "src": "src"}, f)
    with open(os.path.join(doc_pkg, "src", "lib.swt"), "w") as f:
        f.write(
            "module docpkg\n\n"
            "/// Maximum capacity for buffers & queues <1024>.\n"
            "pub const MAX_CAP: Int = 1024\n\n"
            "/// A 2D geometric point.\n"
            "/// Supports equality and debug formatting.\n"
            "@derive(Eq, Debug)\n"
            "pub struct Point {\n"
            "  /// Horizontal coordinate.\n"
            "  pub x: Int\n"
            "  /// Vertical coordinate.\n"
            "  pub y: Int\n"
            "  /// Manhattan norm.\n"
            "  pub fn norm(ref self) -> Int {\n"
            "    self.x + self.y\n"
            "  }\n"
            "}\n\n"
            "/// Primary RGB color variants.\n"
            "pub enum Color {\n"
            "  /// Pure red.\n"
            "  Red\n"
            "  /// Custom RGB triple.\n"
            "  Rgb(Int, Int, Int)\n"
            "}\n\n"
            "/// Types that can describe themselves.\n"
            "pub trait Describable {\n"
            "  /// Return a short label.\n"
            "  fn describe(ref self) -> String\n"
            "}\n\n"
            "/// Compute the scaled sum of two integers.\n"
            "pub fn scaled_sum(a: Int, b: Int) -> Int {\n"
            "  (a + b) * 2\n"
            "}\n"
        )

    md_out = os.path.join(td, "docs_md")
    r_md = run_cmd([SWEAT, "doc", doc_pkg, "--format", "md", "--out", md_out])
    md_idx = os.path.join(md_out, "index.md")
    md_mod = os.path.join(md_out, "docpkg.md")
    md_txt = open(md_idx).read() if os.path.isfile(md_idx) else ""
    check(
        r_md.returncode == 0
        and os.path.isfile(md_idx)
        and os.path.isfile(md_mod)
        and "A 2D geometric point." in md_txt
        and "Supports equality and debug formatting." in md_txt
        and "Horizontal coordinate." in md_txt
        and "pub struct Point" in md_txt
        and "pub enum Color" in md_txt
        and "Rgb(Int, Int, Int)" in md_txt
        and "pub trait Describable" in md_txt
        and "fn describe(ref self) -> String" in md_txt
        and "pub fn scaled_sum(a: Int, b: Int) -> Int" in md_txt
        and "Compute the scaled sum of two integers." in md_txt
        and "MAX_CAP" in md_txt,
        "sweat doc --format md extracts /// docs, structs, enums, traits, functions, consts & signatures",
        f"rc={r_md.returncode}, err={r_md.stderr}, md={md_txt[:400]!r}",
    )

    html_out = os.path.join(td, "docs_html")
    r_html = run_cmd([SWEAT, "doc", doc_pkg, "--format", "html", "--out", html_out])
    html_idx = os.path.join(html_out, "index.html")
    html_txt = open(html_idx).read() if os.path.isfile(html_idx) else ""
    check(
        r_html.returncode == 0
        and os.path.isfile(html_idx)
        and "<!DOCTYPE html>" in html_txt
        and "</html>" in html_txt
        and "buffers &amp; queues &lt;1024&gt;" in html_txt
        and "pub struct Point" in html_txt
        and "pub enum Color" in html_txt
        and "pub trait Describable" in html_txt
        and "pub fn scaled_sum(a: Int, b: Int) -&gt; Int" in html_txt,
        "sweat doc --format html emits valid HTML5 with proper escaping and full API docs",
        f"rc={r_html.returncode}, err={r_html.stderr}, html={html_txt[:400]!r}",
    )

    # stdout mode (no --out)
    r_stdout = run_cmd([SWEAT, "doc", os.path.join(doc_pkg, "src", "lib.swt")])
    check(
        r_stdout.returncode == 0 and "pub fn scaled_sum" in r_stdout.stdout,
        "sweat doc <file> (no --out) prints Markdown directly to stdout",
        r_stdout.stderr,
    )

    # Multi-module package doc generation (index + per-module files)
    with open(os.path.join(doc_pkg, "src", "extra.swt"), "w") as f:
        f.write("module docpkg.extra\n\n/// Helper in submodule.\npub fn sub_helper(n: Int) -> Int {\n  n + 1\n}\n")
    mm_md = os.path.join(td, "docs_mm_md")
    r_mm = run_cmd([SWEAT, "doc", doc_pkg, "--format", "md", "--out", mm_md])
    check(
        r_mm.returncode == 0
        and os.path.isfile(os.path.join(mm_md, "index.md"))
        and os.path.isfile(os.path.join(mm_md, "docpkg.md"))
        and os.path.isfile(os.path.join(mm_md, "docpkg.extra.md"))
        and "sub_helper" in open(os.path.join(mm_md, "docpkg.extra.md")).read(),
        "sweat doc on multi-module package emits index.md and per-module docs",
        r_mm.stderr,
    )

    mm_html = os.path.join(td, "docs_mm_html")
    r_mm_html = run_cmd([SWEAT, "doc", doc_pkg, "--format", "html", "--out", mm_html])
    with open(os.path.join(mm_html, "docpkg.extra.html")) as f:
        extra = f.read()
    with open(os.path.join(mm_html, "index.html")) as f:
        index = f.read()
    check(
        r_mm_html.returncode == 0
        and '<a href="index.html">' in extra
        and "sub_helper" in extra and "scaled_sum" not in extra
        and "sub_helper" in index and "scaled_sum" in index,
        "HTML module pages have their own body and a link to the complete index",
        r_mm_html.stderr,
    )

    # Top-level spans include the first comment. Field spans start below it.
    source = os.path.join(td, "doc_edges.swt")
    with open(source, "wb") as f:
        f.write((
            "/// File overview\r\nmodule doc_edges\r\n\r\n"
            "/// First π\r\n///\r\n/// Last\r\n@derive(Eq)\r\npub struct Sample {\r\n"
            "  /// Field one\r\n  /// Field two\r\n  pub x: Int\r\n  pub y: Int\r\n}\r\n"
            "///\r\npub fn empty() {}\r\npub fn missing() {}\r\n"
        ).encode())
    inspection = run_cmd([SWEAT, "inspect", source, "--json"])
    module = json.loads(inspection.stdout)["modules"][0]
    item = module["structs"][0]
    lint = run_cmd([SWEAT, "lint", source, "--human"])
    rendered = run_cmd([SWEAT, "doc", source])
    check(
        inspection.returncode == lint.returncode == rendered.returncode == 0
        and module["doc"] == "File overview"
        and item["doc"] == "First π\n\nLast" and item["doc"] in rendered.stdout
        and [field["doc"] for field in item["fields"]] == ["Field one\nField two", None]
        and "Field one\nField two" in rendered.stdout
        and [fn["doc"] for fn in module["functions"]] == [None, None]
        and lint.stderr.count("L2204") == 1 and "pub fn missing()" in lint.stderr,
        "Doc and inspect agree on CRLF, attributes and fields, and an empty /// satisfies missing_docs",
        inspection.stderr + lint.stderr + rendered.stderr,
    )


def test_doc_anchors(td):
    pkg = os.path.join(td, "index")
    os.makedirs(os.path.join(pkg, "src"))
    with open(os.path.join(pkg, "sweat.json"), "w") as f:
        json.dump({"name": "index", "version": "1.0.0", "src": "src"}, f)
    for filename, module in (("lib", "index"), ("left", "index.left"), ("right", "index.right")):
        with open(os.path.join(pkg, "src", filename + ".swt"), "w") as f:
            f.write(f"module {module}\n\npub fn offset(x: Int) -> Int {{ x }}\n")

    md = run_cmd([SWEAT, "doc", pkg])
    targets = re.findall(r"\]\(#([^)]+)\)", md.stdout)
    anchors = re.findall(r'<a name="([^"]+)"></a>', md.stdout)
    check(
        md.returncode == 0 and len(targets) == len(set(targets)) == 3
        and sorted(targets) == sorted(anchors),
        "Every Markdown module link has a unique explicit anchor, including dotted names",
        md.stderr + md.stdout[:500],
    )
    html = run_cmd([SWEAT, "doc", pkg, "--format", "html"])
    ids = re.findall(r' id="([^"]+)"', html.stdout)
    check(
        html.returncode == 0 and len(ids) == len(set(ids)) and "item-offset" in ids
        and html.stdout.count('data-name="offset"') == 3
        and all(f'href="#{target}"' in html.stdout and target in ids for target in targets),
        "Combined HTML shares module anchors and disambiguates repeated declaration names",
        html.stderr,
    )
    out = os.path.join(td, "doc_pages")
    pages = run_cmd([SWEAT, "doc", pkg, "--format", "html", "--out", out])
    with open(os.path.join(out, "index.html")) as f:
        links = re.findall(r'<li><a href="([^"]+)">', f.read())
    check(
        pages.returncode == 0 and len(links) == len(set(links)) == 3 and "index.html" not in links
        and all('id="item-offset"' in open(os.path.join(out, link)).read() for link in links),
        "A module named index gets its own page and standalone item anchors stay local",
        pages.stderr,
    )


def test_filter_and_bench(td):
    print("\n=== 3. Test Filter (sweat test --filter) & Benchmark Runner (sweat bench) ===")

    tf = os.path.join(td, "filter_tests.swt")
    with open(tf, "w") as f:
        f.write(
            "module filter_tests\n\n"
            "test \"math addition\" {\n"
            "  assert 2 + 3 == 5\n"
            "}\n\n"
            "test \"math multiplication\" {\n"
            "  assert 4 * 5 == 20\n"
            "}\n\n"
            "test \"string concat\" {\n"
            "  assert \"hi\" + \"!\" == \"hi!\"\n"
            "}\n\n"
            "test \"unrelated failing test\" {\n"
            "  assert false\n"
            "}\n"
        )

    r_f1 = run_cmd([SWEAT, "test", tf, "--filter", "math"])
    check(
        r_f1.returncode == 0
        and "[PASS] math addition" in r_f1.stdout
        and "[PASS] math multiplication" in r_f1.stdout
        and "string concat" not in r_f1.stdout
        and "unrelated failing" not in r_f1.stderr
        and "2 matched, 2 skipped (4 total)" in r_f1.stdout,
        "sweat test --filter math runs only matching tests and reports matched/skipped counts",
        f"rc={r_f1.returncode}, out={r_f1.stdout!r}, err={r_f1.stderr!r}",
    )

    r_f2 = run_cmd([SWEAT, "test", tf, "--filter=string"])
    check(
        r_f2.returncode == 0
        and "[PASS] string concat" in r_f2.stdout
        and "1 matched, 3 skipped (4 total)" in r_f2.stdout,
        "sweat test --filter=<pat> equals syntax works",
        f"rc={r_f2.returncode}, out={r_f2.stdout!r}",
    )

    r_f0 = run_cmd([SWEAT, "test", tf, "--filter", "no_such_pattern"])
    check(
        r_f0.returncode == 0 and "0 matched, 4 skipped (4 total)" in r_f0.stdout,
        "sweat test --filter with 0 matches reports 0 matched, 4 skipped cleanly",
        f"rc={r_f0.returncode}, out={r_f0.stdout!r}",
    )

    # Benchmark runner
    bf = os.path.join(td, "micro_bench.swt")
    with open(bf, "w") as f:
        f.write(
            "module micro_bench\n\n"
            "fn helper_sum(n: Int) -> Int {\n"
            "  var s = 0\n"
            "  var i = 0\n"
            "  while i < n {\n"
            "    s += i\n"
            "    i += 1\n"
            "  }\n"
            "  s\n"
            "}\n\n"
            "fn bench() -> Int {\n"
            "  helper_sum(200)\n"
            "}\n\n"
            "pub fn bench_sum_1k() -> Int {\n"
            "  helper_sum(1000)\n"
            "}\n\n"
            "fn bench_unit() -> Unit {\n"
            "  let _ = helper_sum(50)\n"
            "}\n"
        )

    r_b = run_cmd([SWEAT, "bench", bf])
    b_lines = [ln for ln in r_b.stdout.splitlines() if ln.startswith("bench ")]
    check(
        r_b.returncode == 0
        and len(b_lines) == 3
        and any("bench bench " in ln and "ns/op" in ln and "ops/sec" in ln for ln in b_lines)
        and any("bench bench_sum_1k " in ln and "ns/op" in ln and "ops/sec" in ln for ln in b_lines)
        and any("bench bench_unit " in ln and "ns/op" in ln and "ops/sec" in ln for ln in b_lines),
        "sweat bench discovers bench/bench_* functions and prints structured ns/op & ops/sec",
        f"rc={r_b.returncode}, out={r_b.stdout!r}, err={r_b.stderr!r}",
    )

    r_bj = run_cmd([SWEAT, "bench", bf, "--json"])
    bj_objs = []
    if r_bj.returncode == 0:
        for ln in r_bj.stdout.splitlines():
            if ln.strip():
                bj_objs.append(json.loads(ln))
    check(
        r_bj.returncode == 0
        and len(bj_objs) == 3
        and all(o["iters"] >= 10 and o["ns_per_op"] >= 0 and o["ops_per_sec"] > 0 for o in bj_objs),
        "sweat bench --json emits valid structured benchmark JSON via clock_gettime",
        f"rc={r_bj.returncode}, out={r_bj.stdout!r}, err={r_bj.stderr!r}",
    )

    # Package-directory sweat bench (with existing fn main())
    bpkg = os.path.join(td, "benchpkg")
    os.makedirs(os.path.join(bpkg, "src"), exist_ok=True)
    with open(os.path.join(bpkg, "sweat.json"), "w") as f:
        json.dump({"name": "benchpkg", "version": "0.1.0", "src": "src"}, f)
    with open(os.path.join(bpkg, "src", "main.swt"), "w") as f:
        f.write(
            "module benchpkg.main\n\n"
            "fn bench_pkg_loop() -> Int {\n"
            "  var s = 0\n"
            "  var i = 0\n"
            "  while i < 300 {\n"
            "    s += i\n"
            "    i += 1\n"
            "  }\n"
            "  s\n"
            "}\n\n"
            "fn main() -> Unit {}\n"
        )
    r_bp = run_cmd([SWEAT, "bench", bpkg])
    check(
        r_bp.returncode == 0 and "bench bench_pkg_loop " in r_bp.stdout and "ns/op" in r_bp.stdout and "ops/sec" in r_bp.stdout,
        "sweat bench on package directory works even alongside fn main()",
        f"rc={r_bp.returncode}, out={r_bp.stdout!r}, err={r_bp.stderr!r}",
    )

    # Formatter edge cases: multi-line strings, raw strings, [7u8;\n4], ;; idempotence, unsafe src
    fmt_f = os.path.join(td, "fmt_edge.swt")
    with open(fmt_f, "w") as f:
        f.write(
            'fn demo() -> Int {\n'
            '  let ml = "line1\n    indented\n\n\nline5;\n  end"\n'
            '  let raw = r#"{\n    "x": 1;\n  }"#\n'
            '  let arr = [7u8;\n    4];;\n'
            '  if arr[0] == 0u8 { return 0 }\n'
            '    -1\n'
            '}\n'
        )
    r_fm = run_cmd([SWEAT, "fmt", fmt_f])
    fmt_out = open(fmt_f).read()
    r_fmc = run_cmd([SWEAT, "fmt", "--check", fmt_f])
    bad_src_pkg = os.path.join(td, "bad_src_pkg")
    os.makedirs(bad_src_pkg, exist_ok=True)
    with open(os.path.join(bad_src_pkg, "sweat.json"), "w") as f:
        json.dump({"name": "bad_src", "version": "0.1.0", "src": ".."}, f)
    r_bad_fmt = run_cmd([SWEAT, "fmt", bad_src_pkg])
    check(
        r_fm.returncode == 0
        and r_fmc.returncode == 0
        and '"line1\n    indented\n\n\nline5;\n  end"' in fmt_out
        and 'r#"{\n    "x": 1;\n  }"#' in fmt_out
        and "[7u8;\n    4]\n" in fmt_out
        and "\n  -1\n}" in fmt_out
        and r_bad_fmt.returncode != 0,
        "sweat fmt preserves multi-line/raw strings and bracket semicolons, strips ;; idempotently, and rejects unsafe src",
        f"fmt_out={fmt_out!r}, bad_fmt={r_bad_fmt.stderr!r}",
    )

    # sweat test --json structured output & RFC 8259 control-char escaping
    tj_f = os.path.join(td, "test_json.swt")
    with open(tj_f, "w") as f:
        f.write('test "ok case" {\n  assert 2 + 2 == 4\n}\ntest "bad case" {\n  assert 1 == 2\n}\n')
    r_tj = run_cmd([SWEAT, "test", tj_f, "--json"])
    tj_obj = json.loads(r_tj.stdout.strip()) if r_tj.stdout.strip() else {}
    ctrl_f = os.path.join(td, "ctrl\x01diag.swt")
    with open(ctrl_f, "w") as f:
        f.write("fn x() -> Int { missing_ident }\n")
    r_cd = run_cmd([SWEAT, "check", ctrl_f, "--json"])
    cd_obj = json.loads(r_cd.stderr.strip().splitlines()[0]) if r_cd.stderr.strip() else {}
    check(
        r_tj.returncode != 0
        and tj_obj.get("kind") == "test_summary"
        and tj_obj.get("passed") == 1
        and tj_obj.get("failed") == 1
        and cd_obj.get("primary", {}).get("file") == ctrl_f,
        "sweat test --json emits structured summary and diagnostics escape control chars per RFC 8259",
        f"tj={r_tj.stdout!r}, cd={r_cd.stderr!r}",
    )

    # Native sweat mcp escapes, Content-Length bounds, and workspace root confinement
    mcp_sub = os.path.join(td, "native_mcp_root")
    os.makedirs(mcp_sub, exist_ok=True)
    mcp_out_f = os.path.join(td, "outside_mcp.swt")
    with open(mcp_out_f, "w") as f:
        f.write("pub fn secret() -> Int { 1 }\n")
    esc_req = '{"source": "fn f() -> String { \\"x\\\\\\"y\\u0021\\" }", "jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "sweat/format"}}'
    out_req = json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "sweat/outline", "arguments": {"path": mcp_out_f}}})
    r_nmcp = run_cmd([SWEAT, "mcp"], stdin_bytes=(esc_req + "\n" + out_req + "\n").encode("utf-8"), cwd=mcp_sub)
    r_huge = run_cmd([SWEAT, "mcp"], stdin_bytes=b"Content-Length: 99999999999999999999\r\n\r\n", cwd=mcp_sub)
    nmcp_out = r_nmcp.stdout.decode("utf-8", errors="replace") if isinstance(r_nmcp.stdout, bytes) else r_nmcp.stdout
    huge_out = r_huge.stdout.decode("utf-8", errors="replace") if isinstance(r_huge.stdout, bytes) else r_huge.stdout
    nmcp_lines = [json.loads(x) for x in nmcp_out.strip().splitlines() if x.strip()]
    check(
        len(nmcp_lines) == 2
        and nmcp_lines[0]["id"] == 1
        and '"x\\"y!"' in nmcp_lines[0]["result"]["content"][0]["text"]
        and nmcp_lines[1]["result"]["isError"] is True
        and "-32700" in huge_out,
        "native sweat mcp decodes escaped strings, bounds Content-Length, and confines paths to root",
        f"nmcp={nmcp_out!r}, huge={huge_out!r}",
    )


def test_source_hashes(td):
    root = Path(td).resolve()
    path = root / "probe.swt"
    source = '''module probe
macro plus(name, v) { fn $name(x: Int) -> Int { x + $v } }
macro show(v) { { let x = $v
  "{x + 1}" } }
plus!(inc, 4)
fn pretty(x__m1: Int) -> String { show!(x__m1) }
@align(32)
struct Cell { x: Int
  fn value() -> Int { self.x + 1 }
}
struct Other { x: Int }
impl Other { fn value(ref self) -> Int { self.x + 1 } }
@inline(never)
fn add(x: Int) -> Int {
  requires x >= 0
  ensures result > 0
  example add(1) == 2
  x + 1
}
dispatch pick(k, n) {
  stream i = n
  0 (y:=n+4)+y
  _ n
}
fn main() {
  assert add(0) == 1 && pick(0, 3) == 14
  assert inc(1) == 5 && pretty(3) == "4"
  assert Cell(x: 0).value() == Other(x: 0).value()
}
'''

    def query(tool, *args):
        return json.loads(subprocess.check_output([SWEAT, "query", tool, path, *args]))

    def pair(item):
        return item["interface_hash"], item["body_hash"]

    def outline(text):
        path.write_text(text)
        result = query("outline")
        items = result["modules"][0]["items"]
        return result, {(i["kind"], i["name"]): pair(i) for i in items}

    original, base = outline(source)
    hashes = query("hash")
    assert {name for kind, name in base if kind == "impl"} == {"Cell", "Other"}
    assert base["impl", "Cell"] != base["impl", "Other"]
    assert "$case" not in json.dumps([original, hashes, query("similar")])
    for entry in hashes["hashes"]:
        item, = [v for (k, name), v in base.items() if k != "impl" and name == entry["symbol"]]
        assert pair(entry) == item and all(re.fullmatch("[0-9a-f]{128}", h) for h in item)
    calls = [json.dumps({"jsonrpc": "2.0", "id": i, "method": "tools/call",
                         "params": {"name": "sweat/" + tool, "arguments": {"path": path.name}}})
             for i, tool in enumerate(("hash", "outline"))]
    reply = run_cmd([SWEAT, "mcp"], cwd=root, stdin_bytes=("\n".join(calls) + "\n").encode())
    results = [json.loads(line)["result"] for line in reply.stdout.splitlines()]
    assert all(not r["isError"] for r in results), reply
    assert [json.loads(r["content"][0]["text"]) for r in results] == [hashes, original]
    for target in ("x86_64", "aarch64"):
        exe = root / ("symbols-" + target)
        subprocess.run([SWEAT, "build", path, "--no-cache", "--no-opt", "--target", target, "-o", exe], check=True)
        image = exe.read_bytes()
        for (kind, name), (_, body) in base.items():
            if kind == "fn":
                assert f"_SW5probe{len(name)}{name}_{body[:8]}".encode() in image, (target, name)

    trivia = source.replace("@inline", "/// Addition.\n@inline").replace("x + $v", "x /* value */ +   $v")
    trivia = trivia.replace("  x + 1\n", "  x /* value */ +   1\n")
    assert outline(trivia)[1] == base
    earlier = "plus!(other, 10)\nfn spare() -> String { show!(5) }\n"
    expanded = outline(source.replace("plus!(inc", earlier + "plus!(inc"))[1]
    assert base.items() <= expanded.items()
    for kind, name, old, new, interface_changes in (
        ("fn", "add", "requires x >= 0", "requires x > 0", True),
        ("fn", "add", "ensures result > 0", "ensures result >= 0", True),
        ("fn", "add", "example add(1) == 2", "example add(0) == 1", False),
        ("fn", "add", "\n  x + 1\n", "\n  x + 2\n", False),
        ("struct", "Cell", "@align(32)", "@align(64)", True),
        ("impl", "Cell", "self.x + 1", "self.x + 2", False),
        ("macro", "plus", "x + $v", "x - $v", False),
        ("fn", "inc", "x + $v", "x - $v", False),
        ("fn", "pretty", "x__m1", "x__m2", True),
        ("fn", "pick", "(y:=n+4)", "(y:=n+5)", False),
    ):
        before = base[kind, name]
        after = outline(source.replace(old, new))[1][kind, name]
        assert (after[0] != before[0]) == interface_changes and after[1] != before[1], (name, old)

    # A later file can introduce the printable spelling of an earlier
    # generated binding, including after the interner grows.
    pkg = root / "collision"
    src = pkg / "src"
    src.mkdir(parents=True)
    (pkg / "sweat.json").write_text('{"name":"collision","src":"src","version":"0.0.0"}')
    (src / "z.swt").write_text("module collision.z\npub fn f(x__m1: Int) -> Int { x__m1 + 1 }\n")
    first = "module collision.a\nmacro make(name) { fn $name(x: Int) -> Int { x } }\n"
    (src / "a.swt").write_text(first)
    args = [SWEAT, "query", "hash", pkg, "collision.z.f"]
    result = subprocess.check_output(args)
    assert len(json.loads(result)["hashes"]) == 1
    growth = "".join(f"const n{i}: Int = {i}\n" for i in range(1100))
    (src / "a.swt").write_text(first + "make!(other)\n" + growth)
    assert subprocess.check_output(args) == result
    check(True, "source hashes agree across queries, MCP and linkage and isolate contracts, macros and dispatch arms")


def test_lsp_polish(td):
    print("\n=== 4. LSP Polish: codeAction, Cross-File/Pkg definition, references, rename ===")

    # 4a. Capabilities & textDocument/codeAction for E1049, E0804, L2212
    ca_inout_path = os.path.join(td, "ca_inout.swt")
    ca_inout_uri = f"file://{ca_inout_path}"
    ca_inout_src = (
        "module ca_inout\n\n"
        "fn inc(inout v: Int) -> Unit {\n"
        "  v += 1\n"
        "}\n\n"
        "fn main() -> Unit {\n"
        "  var x = 10\n"
        "  inc(x)\n"
        "}\n"
    )
    with open(ca_inout_path, "w") as f:
        f.write(ca_inout_src)

    ca_eff_path = os.path.join(td, "ca_eff.swt")
    ca_eff_uri = f"file://{ca_eff_path}"
    ca_eff_src = (
        "module ca_eff\n\n"
        "fn bad_eff() io unsafe -> Unit {\n"
        "}\n\n"
        "fn main() -> Unit {}\n"
    )
    with open(ca_eff_path, "w") as f:
        f.write(ca_eff_src)

    ca_var_path = os.path.join(td, "ca_var.swt")
    ca_var_uri = f"file://{ca_var_path}"
    ca_var_src = (
        "module ca_var\n\n"
        "enum State {\n"
        "  Idle\n"
        "  Busy\n"
        "}\n\n"
        "fn f(s: State) -> Int {\n"
        "  match s {\n"
        "    Idle { 0 }\n"
        "    _ { 1 }\n"
        "  }\n"
        "}\n\n"
        "fn main() -> Unit {}\n"
    )
    with open(ca_var_path, "w") as f:
        f.write(ca_var_src)

    res_ca, msgs_ca = lsp_run(
        [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
            {"jsonrpc": "2.0", "method": "initialized", "params": {}},
            {"jsonrpc": "2.0", "method": "textDocument/didOpen", "params": {"textDocument": {"uri": ca_inout_uri, "languageId": "sweat", "version": 1, "text": ca_inout_src}}},
            {"jsonrpc": "2.0", "id": 2, "method": "textDocument/codeAction", "params": {"textDocument": {"uri": ca_inout_uri}, "range": {"start": {"line": 8, "character": 0}, "end": {"line": 8, "character": 10}}, "context": {"diagnostics": []}}},
            {"jsonrpc": "2.0", "method": "textDocument/didOpen", "params": {"textDocument": {"uri": ca_eff_uri, "languageId": "sweat", "version": 1, "text": ca_eff_src}}},
            {"jsonrpc": "2.0", "id": 3, "method": "textDocument/codeAction", "params": {"textDocument": {"uri": ca_eff_uri}, "range": {"start": {"line": 2, "character": 0}, "end": {"line": 2, "character": 30}}, "context": {"diagnostics": []}}},
            {"jsonrpc": "2.0", "method": "textDocument/didOpen", "params": {"textDocument": {"uri": ca_var_uri, "languageId": "sweat", "version": 1, "text": ca_var_src}}},
            {"jsonrpc": "2.0", "id": 4, "method": "textDocument/codeAction", "params": {"textDocument": {"uri": ca_var_uri}, "range": {"start": {"line": 9, "character": 0}, "end": {"line": 9, "character": 15}}, "context": {"diagnostics": []}}},
            {"jsonrpc": "2.0", "id": 99, "method": "shutdown", "params": None},
            {"jsonrpc": "2.0", "method": "exit"},
        ]
    )

    init_caps = next((m["result"]["capabilities"] for m in msgs_ca if m.get("id") == 1), {})
    check(
        res_ca.returncode == 0
        and init_caps.get("codeActionProvider") is True
        and init_caps.get("referencesProvider") is True
        and init_caps.get("renameProvider") is True
        and init_caps.get("definitionProvider") is True,
        "LSP initialize advertises codeAction, references, rename, and definition capabilities",
        repr(init_caps),
    )

    # Verify & apply each codeAction WorkspaceEdit and recompile!
    for req_id, path, uri, orig_src, expect_code, label in [
        (2, ca_inout_path, ca_inout_uri, ca_inout_src, "E1049", "E1049 insert inout"),
        (3, ca_eff_path, ca_eff_uri, ca_eff_src, "E0804", "E0804 canonical effect order"),
        (4, ca_var_path, ca_var_uri, ca_var_src, "L2212", "L2212 leading dot on variant"),
    ]:
        acts = next((m.get("result", []) for m in msgs_ca if m.get("id") == req_id), [])
        ok_act = len(acts) >= 1 and acts[0].get("kind") == "quickfix" and acts[0].get("isPreferred") is True
        fixed_compiles = False
        fixed_src = ""
        if ok_act:
            edits = acts[0].get("edit", {}).get("changes", {}).get(uri, [])
            fixed_src = apply_text_edits(orig_src, edits)
            with open(path, "w") as f:
                f.write(fixed_src)
            rc_chk = run_cmd([SWEAT, "check", path, "--json"])
            fixed_compiles = rc_chk.returncode == 0 and rc_chk.stderr.strip() == ""
        check(
            ok_act and fixed_compiles and any(d.get("code") == expect_code for d in acts[0].get("diagnostics", [])),
            f"textDocument/codeAction quick-fix ({label}) produces valid WorkspaceEdit that compiles cleanly",
            f"acts={acts!r}, fixed_src={fixed_src!r}",
        )

    # 4b. Multi-file + cross-package workspace for definition, references, and rename
    dep_dir = os.path.join(td, "lsp_dep")
    os.makedirs(os.path.join(dep_dir, "src"), exist_ok=True)
    with open(os.path.join(dep_dir, "sweat.json"), "w") as f:
        json.dump({"name": "lsp_dep", "version": "0.1.0", "src": "src"}, f)
    dep_lib_path = os.path.join(dep_dir, "src", "lib.swt")
    with open(dep_lib_path, "w") as f:
        f.write("module lsp_dep\n\npub fn triple(n: Int) -> Int {\n  n * 3\n}\n")

    ws_dir = os.path.join(td, "lsp_ws")
    os.makedirs(os.path.join(ws_dir, "src"), exist_ok=True)
    with open(os.path.join(ws_dir, "sweat.json"), "w") as f:
        json.dump({"name": "lsp_ws", "version": "0.1.0", "src": "src", "dependencies": {"lsp_dep": {"path": "../lsp_dep"}}}, f)

    math_path = os.path.join(ws_dir, "src", "math.swt")
    other_path = os.path.join(ws_dir, "src", "other.swt")
    main_path = os.path.join(ws_dir, "src", "main.swt")

    math_src = (
        "module lsp_ws.math\n\n"
        "pub struct Vec2 {\n"
        "  pub x: Int\n"
        "  pub y: Int\n"
        "}\n\n"
        "pub fn compute(v: Vec2) -> Int {\n"
        "  v.x + v.y\n"
        "}\n\n"
        "pub fn existing_name() -> Int {\n"
        "  0\n"
        "}\n"
    )
    other_src = (
        "module lsp_ws.other\n\n"
        "use lsp_ws.math (Vec2, compute)\n\n"
        "pub fn twice(v: Vec2) -> Int {\n"
        "  compute(v) + compute(v)\n"
        "}\n"
    )
    main_src = (
        "module lsp_ws.main\n\n"
        "use std.io (println)\n"
        "use lsp_ws.math (Vec2, compute)\n"
        "use lsp_ws.other (twice)\n"
        "use lsp_dep (triple)\n\n"
        "fn local_a() -> Int {\n"
        "  let val = 10\n"
        "  val + val\n"
        "}\n\n"
        "fn local_b() -> Int {\n"
        "  let val = 99\n"
        "  val\n"
        "}\n\n"
        "fn main() io -> Unit {\n"
        "  let p = Vec2(x: 3, y: 4)\n"
        "  let r = compute(p) + twice(p) + triple(2) + local_a() + local_b()\n"
        "  println(String.from_int(r))\n"
        "}\n"
    )
    for p, s in [(math_path, math_src), (other_path, other_src), (main_path, main_src)]:
        with open(p, "w") as f:
            f.write(s)

    # Sanity-check workspace compiles & runs -> compute(7) + twice(14) + triple(6) + local_a(20) + local_b(99) = 146
    r_pre = run_cmd([SWEAT, "run", ws_dir])
    check(r_pre.returncode == 0 and r_pre.stdout.strip() == "146", "LSP multi-file + cross-package workspace compiles & runs (146)", r_pre.stderr + r_pre.stdout)

    main_uri = f"file://{main_path}"
    math_uri = f"file://{math_path}"
    other_uri = f"file://{other_path}"
    dep_uri = f"file://{dep_lib_path}"

    # Line indices in main.swt (0-based):
    # line 18: "  let p = Vec2(x: 3, y: 4)"  -> Vec2 at char 10
    # line 19: "  let r = compute(p) + twice(p) + triple(2) + local_a() + local_b()"
    #   compute at char 12, triple at char 36
    # line 8:  "  let val = 10" -> val at char 6
    res_nav, msgs_nav = lsp_run(
        [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"rootUri": f"file://{ws_dir}"}},
            {"jsonrpc": "2.0", "method": "initialized", "params": {}},
            {"jsonrpc": "2.0", "method": "textDocument/didOpen", "params": {"textDocument": {"uri": main_uri, "languageId": "sweat", "version": 1, "text": main_src}}},
            # Cross-file definition: compute -> math.swt line 7
            {"jsonrpc": "2.0", "id": 10, "method": "textDocument/definition", "params": {"textDocument": {"uri": main_uri}, "position": {"line": 19, "character": 12}}},
            # Cross-package definition: triple -> lsp_dep/src/lib.swt line 2
            {"jsonrpc": "2.0", "id": 11, "method": "textDocument/definition", "params": {"textDocument": {"uri": main_uri}, "position": {"line": 19, "character": 36}}},
            # Cross-file definition on struct ctor Vec2 -> math.swt line 2
            {"jsonrpc": "2.0", "id": 12, "method": "textDocument/definition", "params": {"textDocument": {"uri": main_uri}, "position": {"line": 18, "character": 11}}},
            # Project-wide references for compute (includeDeclaration=true)
            {"jsonrpc": "2.0", "id": 20, "method": "textDocument/references", "params": {"textDocument": {"uri": main_uri}, "position": {"line": 19, "character": 12}, "context": {"includeDeclaration": True}}},
            # Project-wide references for compute (includeDeclaration=false)
            {"jsonrpc": "2.0", "id": 21, "method": "textDocument/references", "params": {"textDocument": {"uri": main_uri}, "position": {"line": 19, "character": 12}, "context": {"includeDeclaration": False}}},
            # Scoped local references for `val` in local_a() (must NOT match `val` in local_b()!)
            {"jsonrpc": "2.0", "id": 22, "method": "textDocument/references", "params": {"textDocument": {"uri": main_uri}, "position": {"line": 8, "character": 7}, "context": {"includeDeclaration": True}}},
            # Rename safety checks: keyword, invalid ident, colliding module symbol
            {"jsonrpc": "2.0", "id": 30, "method": "textDocument/rename", "params": {"textDocument": {"uri": main_uri}, "position": {"line": 19, "character": 12}, "newName": "spawn"}},
            {"jsonrpc": "2.0", "id": 31, "method": "textDocument/rename", "params": {"textDocument": {"uri": main_uri}, "position": {"line": 19, "character": 12}, "newName": "9bad"}},
            {"jsonrpc": "2.0", "id": 32, "method": "textDocument/rename", "params": {"textDocument": {"uri": main_uri}, "position": {"line": 19, "character": 12}, "newName": "existing_name"}},
            # Real project-wide rename: compute -> calc_score
            {"jsonrpc": "2.0", "id": 33, "method": "textDocument/rename", "params": {"textDocument": {"uri": main_uri}, "position": {"line": 19, "character": 12}, "newName": "calc_score"}},
            {"jsonrpc": "2.0", "id": 99, "method": "shutdown", "params": None},
            {"jsonrpc": "2.0", "method": "exit"},
        ]
    )

    by_id = {m["id"]: m for m in msgs_nav if "id" in m}

    def10 = by_id.get(10, {}).get("result")
    check(
        def10 is not None and def10.get("uri") == math_uri and def10["range"]["start"]["line"] == 7,
        "Cross-file textDocument/definition jumps from main.swt to math.swt",
        repr(def10),
    )

    def11 = by_id.get(11, {}).get("result")
    check(
        def11 is not None and def11.get("uri") == dep_uri and def11["range"]["start"]["line"] == 2,
        "Cross-package textDocument/definition jumps into dependency package lsp_dep/src/lib.swt",
        repr(def11),
    )

    def12 = by_id.get(12, {}).get("result")
    check(
        def12 is not None and def12.get("uri") == math_uri and def12["range"]["start"]["line"] == 2,
        "Cross-file textDocument/definition on struct constructor Vec2 jumps to math.swt",
        repr(def12),
    )

    refs20 = by_id.get(20, {}).get("result", [])
    ref_uris = {r["uri"] for r in refs20}
    # Expected 6 occurrences: math.swt def (1) + other.swt import & 2 calls (3) + main.swt import & 1 call (2) = 6
    check(
        len(refs20) == 6 and ref_uris == {math_uri, other_uri, main_uri},
        "Project-wide textDocument/references finds all 6 occurrences across math.swt, other.swt, main.swt",
        repr(refs20),
    )

    refs21 = by_id.get(21, {}).get("result", [])
    check(
        len(refs21) == 5 and all(r["uri"] != math_uri for r in refs21),
        "textDocument/references with includeDeclaration=false excludes declaration",
        repr(refs21),
    )

    refs22 = by_id.get(22, {}).get("result", [])
    # `val` in local_a(): line 8 (decl), line 9 (val + val -> 2 uses) => 3 occurrences, none on lines 13-14 (local_b)
    check(
        len(refs22) == 3 and all(r["range"]["start"]["line"] in (8, 9) for r in refs22),
        "Scoped local textDocument/references isolates `val` in local_a() from `val` in local_b()",
        repr(refs22),
    )

    check(
        "error" in by_id.get(30, {}) and "error" in by_id.get(31, {}) and "error" in by_id.get(32, {}),
        "textDocument/rename rejects reserved keyword, invalid ident, and colliding module symbol",
        f"30={by_id.get(30)}, 31={by_id.get(31)}, 32={by_id.get(32)}",
    )

    ren33 = by_id.get(33, {}).get("result")
    ren_ok = ren33 is not None and set(ren33.get("changes", {}).keys()) == {math_uri, other_uri, main_uri}
    if ren_ok:
        apply_workspace_edit_to_disk(ren33)
        r_after_fn = run_cmd([SWEAT, "run", ws_dir])
        ren_ok = (
            r_after_fn.returncode == 0
            and r_after_fn.stdout.strip() == "146"
            and "fn calc_score(" in open(math_path).read()
            and "compute" not in open(main_path).read()
            and "compute" not in open(other_path).read()
        )
    check(
        ren_ok,
        "textDocument/rename (`compute` -> `calc_score`) produces safe cross-file WorkspaceEdit that compiles & runs (146)",
        repr(ren33),
    )

    # Also test cross-file struct type rename: Vec2 -> Point2D!
    main_src2 = open(main_path).read()
    _, msgs_ren_ty = lsp_run(
        [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"rootUri": f"file://{ws_dir}"}},
            {"jsonrpc": "2.0", "id": 40, "method": "textDocument/rename", "params": {"textDocument": {"uri": main_uri}, "position": {"line": 18, "character": 11}, "newName": "Point2D"}},
            {"jsonrpc": "2.0", "id": 99, "method": "shutdown", "params": None},
            {"jsonrpc": "2.0", "method": "exit"},
        ]
    )
    ren40 = next((m.get("result") for m in msgs_ren_ty if m.get("id") == 40), None)
    ty_ren_ok = ren40 is not None and set(ren40.get("changes", {}).keys()) == {math_uri, other_uri, main_uri}
    if ty_ren_ok:
        apply_workspace_edit_to_disk(ren40)
        r_after_ty = run_cmd([SWEAT, "run", ws_dir])
        ty_ren_ok = (
            r_after_ty.returncode == 0
            and r_after_ty.stdout.strip() == "146"
            and "pub struct Point2D" in open(math_path).read()
            and "Vec2" not in open(math_path).read()
            and "Vec2" not in open(other_path).read()
            and "Vec2" not in open(main_path).read()
        )
    check(
        ty_ren_ok,
        "textDocument/rename (`Vec2` -> `Point2D`) renames struct def, imports, type annotations & ctor across 3 files",
        repr(ren40),
    )

    # Module-qualified call (`use lsp_ws.math` + `math.calc_score(v)`) definition, references & rename
    qual_path = os.path.join(ws_dir, "src", "qual.swt")
    qual_uri = f"file://{qual_path}"
    with open(qual_path, "w") as f:
        f.write(
            "module lsp_ws.qual\n\n"
            "use lsp_ws.math\n\n"
            "pub fn use_qual(p: math.Point2D) -> Int {\n"
            "  math.calc_score(p)\n"
            "}\n"
        )
    _, msgs_q = lsp_run(
        [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"rootUri": f"file://{ws_dir}"}},
            {"jsonrpc": "2.0", "id": 50, "method": "textDocument/definition", "params": {"textDocument": {"uri": qual_uri}, "position": {"line": 5, "character": 10}}},
            {"jsonrpc": "2.0", "id": 51, "method": "textDocument/references", "params": {"textDocument": {"uri": qual_uri}, "position": {"line": 5, "character": 10}, "context": {"includeDeclaration": True}}},
            {"jsonrpc": "2.0", "id": 52, "method": "textDocument/rename", "params": {"textDocument": {"uri": qual_uri}, "position": {"line": 5, "character": 10}, "newName": "final_score"}},
            {"jsonrpc": "2.0", "id": 99, "method": "shutdown", "params": None},
            {"jsonrpc": "2.0", "method": "exit"},
        ]
    )
    q_by = {m["id"]: m for m in msgs_q if "id" in m}
    q_def = q_by.get(50, {}).get("result")
    q_refs = q_by.get(51, {}).get("result", [])
    q_ren = q_by.get(52, {}).get("result")
    q_ok = (
        q_def is not None
        and q_def.get("uri") == math_uri
        and any(r["uri"] == qual_uri for r in q_refs)
        and q_ren is not None
        and qual_uri in q_ren.get("changes", {})
    )
    if q_ok:
        apply_workspace_edit_to_disk(q_ren)
        r_after_q = run_cmd([SWEAT, "run", ws_dir])
        q_ok = (
            r_after_q.returncode == 0
            and r_after_q.stdout.strip() == "146"
            and "math.final_score(p)" in open(qual_path).read()
        )
    check(
        q_ok,
        "Module-qualified `math.calc_score(p)` supports cross-file definition, references & rename",
        f"def={q_def}, refs={q_refs}, ren={q_ren}",
    )


def test_vscode_extension():
    print("\n=== 5. VS Code Extension (editors/vscode/) Manifest, Config & TextMate Grammar Validation ===")
    vdir = os.path.join(ROOT, "editors", "vscode")
    req_files = [
        "package.json",
        "language-configuration.json",
        "syntaxes/sweat.tmLanguage.json",
        "src/extension.ts",
        "tsconfig.json",
        "README.md",
    ]
    missing = [f for f in req_files if not os.path.isfile(os.path.join(vdir, f))]
    check(len(missing) == 0, "All required editors/vscode/ files exist", f"missing={missing}")
    if missing:
        return

    pkg = json.load(open(os.path.join(vdir, "package.json")))
    langs = pkg.get("contributes", {}).get("languages", [])
    grams = pkg.get("contributes", {}).get("grammars", [])
    props = pkg.get("contributes", {}).get("configuration", {}).get("properties", {})
    check(
        any(l.get("id") == "sweat" and ".swt" in l.get("extensions", []) for l in langs)
        and any(g.get("language") == "sweat" and g.get("scopeName") == "source.sweat" for g in grams)
        and "sweat.serverPath" in props
        and "vscode-languageclient" in pkg.get("dependencies", {}),
        "editors/vscode/package.json defines sweat language, .swt extension, grammar, serverPath, and LSP client dep",
        repr(pkg),
    )

    lcfg = json.load(open(os.path.join(vdir, "language-configuration.json")))
    wp_ok = False
    try:
        re.compile(lcfg["wordPattern"])
        wp_ok = True
    except Exception:
        pass
    check(
        lcfg.get("comments", {}).get("lineComment") == "//"
        and lcfg.get("comments", {}).get("blockComment") == ["/*", "*/"]
        and ["{", "}"] in lcfg.get("brackets", [])
        and wp_ok
        and any(r.get("action", {}).get("appendText") == "/// " for r in lcfg.get("onEnterRules", [])),
        "editors/vscode/language-configuration.json has valid comments, brackets, wordPattern, and /// onEnterRule",
        repr(lcfg),
    )

    tm = json.load(open(os.path.join(vdir, "syntaxes", "sweat.tmLanguage.json")))
    repo = tm.get("repository", {})
    bad_regexes = []
    bad_includes = []

    def walk_tm(node):
        if isinstance(node, dict):
            for k in ("match", "begin", "end"):
                if k in node:
                    try:
                        re.compile(node[k])
                    except re.error as e:
                        bad_regexes.append((node[k], str(e)))
            inc = node.get("include", "")
            if inc.startswith("#") and inc[1:] not in repo:
                bad_includes.append(inc)
            for v in node.values():
                walk_tm(v)
        elif isinstance(node, list):
            for x in node:
                walk_tm(x)

    walk_tm(tm)

    # Verify key Sweat tokens match grammar patterns
    def matches_repo(key, sample):
        pat_list = repo[key].get("patterns", [repo[key]])
        for p in pat_list:
            rx = p.get("match") or p.get("begin")
            if rx and re.search(rx, sample):
                return True
        return False

    tokens_ok = (
        matches_repo("comments", "/// doc comment")
        and matches_repo("attributes", "@derive(Eq, Hash, Json, Debug)")
        and matches_repo("effects", "unsafe")
        and matches_repo("effects", "async")
        and matches_repo("effects", "io")
        and matches_repo("effects", "fails")
        and matches_repo("keywords", "spawn")
        and matches_repo("keywords", "scope")
        and matches_repo("types", "Option")
        and matches_repo("types", "USize")
        and matches_repo("numbers", "0xff_u64")
        and matches_repo("operators", "->")
        and re.search(repo["strings"]["patterns"][1]["patterns"][2]["begin"], '"{x + 1}"') is not None
    )
    check(
        tm.get("scopeName") == "source.sweat"
        and len(bad_regexes) == 0
        and len(bad_includes) == 0
        and tokens_ok,
        "editors/vscode/syntaxes/sweat.tmLanguage.json has valid regexes, repository refs, and Sweat scopes",
        f"bad_regexes={bad_regexes}, bad_includes={bad_includes}, tokens_ok={tokens_ok}",
    )

    ext_ts = open(os.path.join(vdir, "src", "extension.ts")).read()
    tsc = json.load(open(os.path.join(vdir, "tsconfig.json")))
    check(
        "LanguageClient" in ext_ts
        and "'lsp'" in ext_ts
        and "getConfiguration('sweat')" in ext_ts
        and "'serverPath'" in ext_ts
        and "export async function activate" in ext_ts
        and "export async function deactivate" in ext_ts
        and tsc.get("compilerOptions", {}).get("outDir") == "out",
        "editors/vscode/src/extension.ts & tsconfig.json implement clean Sweat LSP client",
    )


def main():
    global SWEAT
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", default=DEFAULT_SWEAT)
    args = ap.parse_args()
    SWEAT = os.path.abspath(args.compiler)
    if not os.path.isfile(SWEAT):
        print(f"ERROR: compiler not found at {SWEAT}", file=sys.stderr)
        sys.exit(2)

    with tempfile.TemporaryDirectory(prefix="sweat_tooling_lsp_") as td:
        test_package_manager(td)
        test_doc_generator(td)
        test_doc_anchors(td)
        test_filter_and_bench(td)
        test_source_hashes(td)
        test_lsp_polish(td)
    test_vscode_extension()

    print(f"\nTOTAL: {passed} passed, {failed} failed")
    sys.exit(1 if failed > 0 else 0)


if __name__ == "__main__":
    main()
