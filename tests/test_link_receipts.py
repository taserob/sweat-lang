#!/usr/bin/env python3
"""Final link-input receipts and permission explanations (SWT-063).

`sweat build --link-receipt FILE` records the exact cc inputs of the final
link; `sweat audit --link-receipt FILE` (also exposed as the MCP
`sweat_audit` tool) compares them with the declared `native_objects` and
grants. A newly linked (undeclared) object, a hash mismatch, an unreadable
input, a missing required receipt or an unresolved dynamic load prevents a
complete approval. Findings explain each transitive capability with its
call site, required effects and declared effects; the evidence is never
authentication.
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
PURE = "pub fn value() -> Int { 42 }\n"
# extern on line 1, an unresolved dynamic load inside `load` (line 6), and a
# callback inside `register` (line 9).
LIB_SRC = (
    'extern "C" {\n'
    "  fn c_answer() -> Int\n"
    "}\n"
    "pub fn value() -> Int { c_answer() }\n"
    "pub fn load(p: String) io -> String {\n"
    "  DynLib.open(p).path\n"
    "}\n"
    "pub fn register() -> Int {\n"
    "  fn_addr(value) as Int\n"
    "}\n"
)
LITERAL_SRC = (
    'extern "C" {\n'
    "  fn c_answer() -> Int\n"
    "}\n"
    'pub fn load() io -> String { DynLib.open("libnamed.so").path }\n'
)


def sha512(data: bytes) -> str:
    return hashlib.sha512(data).hexdigest()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--compiler", type=Path, default=ROOT / "build/sweat-stage2")
    parser.add_argument("--mcp", type=Path, default=ROOT / "build/sweat-mcp")
    args = parser.parse_args()
    compiler = args.compiler.resolve()
    mcp_bin = args.mcp.resolve()
    runs = 0

    with TemporaryDirectory() as td:
        root = Path(td)
        feed = root / "advisories"
        feed.write_text("sweat-advisories-v1 1\nTEST high nosuchpkg * *\n")

        def run(argv, status, env=None, cwd=None):
            nonlocal runs
            child_env = dict(os.environ)
            child_env.pop("SWEAT_ALLOW_OUTSIDE_WORKSPACE", None)
            child_env.pop("SWEAT_NATIVE_GRANTS", None)
            if env:
                child_env.update(env)
            r = subprocess.run([str(compiler), *argv], capture_output=True, text=True,
                               cwd=cwd or root, timeout=60, env=child_env)
            assert r.returncode == status, (argv, status, r.returncode, r.stdout, r.stderr)
            if status == 2:
                assert not r.stdout, (argv, r.stdout)
            runs += 1
            return r

        def audit(status, *argv, env=None):
            return run(["audit", *argv, "--advisories", feed], status, env=env)

        def manifest(path, source=PURE, **data):
            (path / "src").mkdir(parents=True, exist_ok=True)
            (path / "sweat.json").write_text(json.dumps(data))
            if source is not None:
                (path / "src" / "lib.swt").write_text(source)

        def native(out):
            data = json.loads(out)
            assert data["native"]["authentication"] == "none", data
            return data["native"]

        def receipt_file(name, rows):
            """rows: list of (kind, value, hash-or-'-')."""
            p = root / name
            lines = [f"sweat-link-receipt-v1 {len(rows)}"]
            lines += [f"{k} {v} {h}" for k, v, h in rows]
            p.write_text("\n".join(lines) + "\n")
            return p

        # app -> mid -> lib: transitive capabilities with call sites.
        app, mid, lib = root / "app", root / "app/mid", root / "app/lib"
        manifest(app, name="app", version="1.0.0", dependencies={"mid": "mid"})
        manifest(mid, name="mid", version="1.0.0", dependencies={"lib": "../lib"})
        (lib / "native").mkdir(parents=True, exist_ok=True)
        declared_obj = b"declared-object-bytes"
        (lib / "native" / "declared.a").write_bytes(declared_obj)
        manifest(lib, source=LIB_SRC, name="lib", version="2.0.0",
                 native_objects=["native/declared.a"])

        out = audit(1, app, "--native-review", "--json").stdout
        by_cap = {f["capability"]: f for f in native(out)["findings"]}
        assert set(by_cap) == {"extern", "dynlib", "callback", "native-object"}, by_cap
        dyn = by_cap["dynlib"]
        assert dyn["call_site"] == "src/lib.swt:6" and dyn["line"] == 6, dyn
        assert dyn["function"] == "load" and dyn["declared_effects"] == ["io"], dyn
        assert dyn["required_effects"] == ["io", "unsafe"], dyn
        assert dyn["resolution"] == "unresolved" and dyn["chain"] == "app@1.0.0 > mid@1.0.0 > lib@2.0.0", dyn
        cb = by_cap["callback"]
        assert cb["function"] == "register" and cb["call_site"] == "src/lib.swt:9", cb
        assert native(out)["unresolved_dynamic"] == 1

        grants_all = root / "grants"
        grants_all.write_text(
            "sweat-native-grants-v1 4\n"
            "lib@2.0.0 extern\nlib@2.0.0 dynlib\nlib@2.0.0 callback\nlib@2.0.0 native-object\n")
        # Fully granted, but the dynamic load is unresolved and no receipt
        # was supplied for the declared object: both block completeness.
        out = audit(1, app, "--native-grants", grants_all, "--json").stdout
        assert native(out)["ungranted"] == 0 and native(out)["complete"] is False
        assert native(out)["link_receipt"]["status"] == "missing"

        # A literal dynamic load resolves; granted extern+dynlib completes
        # when the package declares and links no native objects.
        manifest(lib, source=LITERAL_SRC, name="lib", version="2.0.0")
        (lib / "native" / "declared.a").unlink()
        grants2 = root / "grants2"
        grants2.write_text("sweat-native-grants-v1 2\nlib@2.0.0 extern\nlib@2.0.0 dynlib\n")
        out = audit(0, app, "--native-grants", grants2, "--json").stdout
        dyn = next(f for f in native(out)["findings"] if f["capability"] == "dynlib")
        assert dyn["resolution"] == "literal" and dyn["dynamic_target"] == "libnamed.so"
        assert native(out)["complete"] is True

        # Every dynamic use in the file must be literal: one variable load,
        # an alias of DynLib.open, or a computed symbol name keeps the
        # finding unresolved (and the review incomplete) even when another
        # use in the same file is literal and every grant is present.
        dyn_grant = root / "grantsdyn"
        dyn_grant.write_text("sweat-native-grants-v1 1\nlib@2.0.0 dynlib\n")
        for source, status, resolution in [
            ('pub fn a() io -> String { DynLib.open("x.so").path }\n'
             'pub fn b(p: String) io -> String { DynLib.open(p).path }\n', 1, "unresolved"),
            ('pub fn b(p: String) io -> String { let f = DynLib.open\n f(p).path }\n', 1, "unresolved"),
            ('pub fn a(n: String) io -> String { let h = DynLib.open("x.so")\n h.sym(n).path }\n', 1, "unresolved"),
            ('pub fn a() io -> String { let h = DynLib.open("x.so")\n h.sym("f").path }\n', 0, "literal"),
            ('pub fn a() io -> String { DynLib.open("x.so").path }\n'
             'pub fn b() io -> String { DynLib.open("y.so").path }\n', 0, "literal"),
        ]:
            manifest(lib, source=source, name="lib", version="2.0.0")
            out = audit(status, app, "--native-grants", dyn_grant, "--json").stdout
            dyn = next(f for f in native(out)["findings"] if f["capability"] == "dynlib")
            assert dyn["resolution"] == resolution, (source, dyn)
            assert native(out)["complete"] is (status == 0)

        # Restore the object-bearing lib for receipt checks. The receipt
        # path is relative to the audited root (app/), as a build invoked
        # from app/ would record it.
        manifest(lib, source=LIB_SRC, name="lib", version="2.0.0",
                 native_objects=["native/declared.a"])
        (lib / "native" / "declared.a").write_bytes(declared_obj)
        good = receipt_file("good.receipt", [
            ("file", "lib/native/declared.a", sha512(declared_obj)),
            ("flag", "--link-c", "-"),
        ])
        # Granted + declared + hash matches + literal-free dynlib is still
        # unresolved in LIB_SRC, so swap in a resolvable source first.
        manifest(lib, source=LITERAL_SRC.replace("libnamed.so", "libnamed.so"), name="lib",
                 version="2.0.0", native_objects=["native/declared.a"])
        grants3 = root / "grants3"
        grants3.write_text(
            "sweat-native-grants-v1 3\n"
            "lib@2.0.0 extern\nlib@2.0.0 dynlib\nlib@2.0.0 native-object\n")
        out = audit(0, app, "--native-grants", grants3, "--link-receipt", good, "--json").stdout
        receipt = native(out)["link_receipt"]
        assert native(out)["complete"] is True and receipt["status"] == "ok", receipt
        assert receipt["inputs"][0] == {
            "kind": "file", "path": "lib/native/declared.a",
            "sha512": sha512(declared_obj), "declared_by": "lib@2.0.0", "granted": True}
        assert receipt["inputs"][1]["kind"] == "flag" and receipt["inputs"][1]["sha512"] is None
        assert receipt["inputs"][1]["checked"] is True  # --link-c names the C runtime
        assert receipt["declared_not_linked"] == []

        # -l/-L/-Wl, flags can resolve arbitrary libraries or inject linker
        # options: their resolution is unchecked, so they block completeness
        # even when every file input is declared and hashed correctly.
        for token in ("-lm", "-Wl,-z,now", "-L/usr/lib"):
            flagged = receipt_file("flagged.receipt", [
                ("file", "lib/native/declared.a", sha512(declared_obj)),
                ("flag", token, "-"),
            ])
            out = audit(1, app, "--native-grants", grants3, "--link-receipt", flagged, "--json").stdout
            receipt = native(out)["link_receipt"]
            assert receipt["status"] == "incomplete", receipt
            assert f"unchecked-flag:{token}" in receipt["problems"], receipt
            assert receipt["inputs"][1]["checked"] is False

        # A newly linked, undeclared object prevents a complete approval
        # even though its hash is honestly recorded.
        evil = b"evil-object"
        (root / "evil.o").write_bytes(evil)
        evil_receipt = receipt_file("evil.receipt", [
            ("file", "lib/native/declared.a", sha512(declared_obj)),
            ("file", "../evil.o", sha512(evil)),
        ])
        out = audit(1, app, "--native-grants", grants3, "--link-receipt", evil_receipt, "--json").stdout
        receipt = native(out)["link_receipt"]
        assert native(out)["complete"] is False and receipt["status"] == "incomplete"
        assert receipt["undeclared"] == ["../evil.o"], receipt
        assert "undeclared:../evil.o" in receipt["problems"]
        # The path also escapes the audited root: it is never opened, so no
        # hash verdict is reported for it either way.
        assert "escapes-root:../evil.o" in receipt["problems"]
        assert not any(p.endswith(":../evil.o") and p.startswith("hash-mismatch") for p in receipt["problems"])

        # Hash mismatch and unreadable inputs also block.
        bad_hash = receipt_file("badhash.receipt", [
            ("file", "lib/native/declared.a", sha512(b"different-bytes"))])
        out = audit(1, app, "--native-grants", grants3, "--link-receipt", bad_hash, "--json").stdout
        assert "hash-mismatch:lib/native/declared.a" in native(out)["link_receipt"]["problems"]
        gone = receipt_file("gone.receipt", [
            ("file", "lib/native/missing.a", sha512(b"x"))])
        out = audit(1, app, "--native-grants", grants3, "--link-receipt", gone, "--json").stdout
        assert "undeclared:lib/native/missing.a" in native(out)["link_receipt"]["problems"]
        declared_gone = receipt_file("dgone.receipt", [
            ("file", "lib/native/declared.a", sha512(declared_obj))])
        (lib / "native" / "declared.a").rename(lib / "native" / "declared.a.bak")
        out = audit(1, app, "--native-grants", grants3, "--link-receipt", declared_gone, "--json").stdout
        assert "unreadable:lib/native/declared.a" in native(out)["link_receipt"]["problems"]
        (lib / "native" / "declared.a.bak").rename(lib / "native" / "declared.a")

        # Non-regular and symlinked inputs are never followed or blocked on.
        # (Inside a scanned dependency tree the walk itself already rejects
        # such entries; place them in the unscanned root tree, declared by
        # the root, so the receipt reader is the gate.) A FIFO and a symlink
        # both report unreadable instead of being opened as evidence.
        (app / "native").mkdir(exist_ok=True)
        fifo = app / "native" / "fifo.o"
        os.mkfifo(fifo)
        manifest(app, name="app", version="1.0.0", dependencies={"mid": "mid"},
                 native_objects=["native/fifo.o"])
        fifo_receipt = receipt_file("fifo.receipt", [
            ("file", "native/fifo.o", sha512(b"x"))])
        out = audit(1, app, "--native-grants", grants3, "--link-receipt", fifo_receipt, "--json").stdout
        assert "unreadable:native/fifo.o" in native(out)["link_receipt"]["problems"]
        fifo.unlink()
        (app / "native" / "real.a").write_bytes(declared_obj)
        (app / "native" / "link.a").symlink_to(app / "native" / "real.a")
        manifest(app, name="app", version="1.0.0", dependencies={"mid": "mid"},
                 native_objects=["native/link.a"])
        link_receipt = receipt_file("link.receipt", [
            ("file", "native/link.a", sha512(declared_obj))])
        out = audit(1, app, "--native-grants", grants3, "--link-receipt", link_receipt, "--json").stdout
        assert "unreadable:native/link.a" in native(out)["link_receipt"]["problems"]
        (app / "native" / "link.a").unlink()
        (app / "native" / "real.a").unlink()
        manifest(app, name="app", version="1.0.0", dependencies={"mid": "mid"})

        # A matched input whose package lacks the native-object grant blocks.
        no_obj_grant = root / "grants4"
        no_obj_grant.write_text(
            "sweat-native-grants-v1 2\nlib@2.0.0 extern\nlib@2.0.0 dynlib\n")
        out = audit(1, app, "--native-grants", no_obj_grant, "--link-receipt", good, "--json").stdout
        assert "ungranted:lib@2.0.0" in native(out)["link_receipt"]["problems"]

        # Declared-but-not-linked is reported, not hidden, and does not by
        # itself block an otherwise complete approval.
        flag_only = receipt_file("flagonly.receipt", [("flag", "--link-c", "-")])
        out = audit(0, app, "--native-grants", grants3, "--link-receipt", flag_only, "--json").stdout
        receipt = native(out)["link_receipt"]
        assert receipt["status"] == "ok" and receipt["declared_not_linked"] == ["lib@2.0.0:native/declared.a"], receipt

        # Malformed receipts fail closed with exit 2 and no report.
        malformed = [
            "sweat-link-receipt-v2 0\n",
            "sweat-link-receipt-v1 1\n",
            "sweat-link-receipt-v1 0\nfile x.o " + "a" * 128 + "\n",
            "sweat-link-receipt-v1 1\nfile x.o short\n",
            "sweat-link-receipt-v1 1\nfile x.o -\n",
            "sweat-link-receipt-v1 1\nfile notes.txt " + "a" * 128 + "\n",
            "sweat-link-receipt-v1 1\nflag -lm " + "a" * 128 + "\n",
            "sweat-link-receipt-v1 1\nobject x.o " + "a" * 128 + "\n",
            "sweat-link-receipt-v1 2\nflag -lm -\nflag -lm -\n",
            "sweat-link-receipt-v1 01\n",
            "",
        ]
        for i, body in enumerate(malformed):
            p = root / f"malformed{i}.receipt"
            p.write_text(body)
            audit(2, app, "--native-grants", grants3, "--link-receipt", p, "--json")
        audit(2, app, "--native-grants", grants3, "--link-receipt", root / "no-such", "--json")
        run(["audit", app, "--advisories", feed, "--native-review", "--link-receipt"], 2)
        run(["audit", app, "--advisories", feed, "--native-review",
             "--link-receipt", good, "--link-receipt", good], 2)
        run(["audit", app, "--advisories", feed, "--native-review",
             "--require-link-receipt", "--require-link-receipt"], 2)

        # ---- Build-side receipt recording (needs a C compiler) ----
        cc = shutil.which("cc")
        if cc:
            bdir = root / "buildapp"
            bdir.mkdir()
            (bdir / "helper.c").write_text("int answer(void){return 42;}\n")
            r = subprocess.run([cc, "-c", str(bdir / "helper.c"), "-o", str(bdir / "helper.o")],
                               capture_output=True, text=True, timeout=60)
            assert r.returncode == 0, r.stderr
            (bdir / "main.swt").write_text(
                'extern "C" { fn answer() -> Int }\nfn main() unsafe -> Unit { let _v = answer() }\n')
            (bdir / "sweat.json").write_text(json.dumps(
                {"name": "buildapp", "version": "1.0.0", "native_objects": ["helper.o"]}))
            receipt_path = bdir / "app.receipt"
            run(["build", str(bdir / "main.swt"), "-o", str(bdir / "app"),
                 str(bdir / "helper.o"), "--link-c",
                 "--link-receipt", str(receipt_path), "--human"], 0)
            rows = receipt_path.read_text().splitlines()
            assert rows[0] == "sweat-link-receipt-v1 2", rows
            assert rows[1] == f"file {bdir / 'helper.o'} {sha512((bdir / 'helper.o').read_bytes())}", rows
            assert rows[2] == "flag --link-c -", rows
            out = audit(0, bdir, "--native-review", "--link-receipt", receipt_path, "--json").stdout
            assert native(out)["complete"] is True, native(out)
            assert native(out)["link_receipt"]["inputs"][0]["declared_by"] == "buildapp@1.0.0"

            # Tampering with the linked object after the build is detected.
            with open(bdir / "helper.o", "ab") as fh:
                fh.write(b"x")
            out = audit(1, bdir, "--native-review", "--link-receipt", receipt_path, "--json").stdout
            assert any(p.startswith("hash-mismatch:") for p in native(out)["link_receipt"]["problems"])

            # Receipt misuse fails closed at build time.
            run(["build", str(bdir / "main.swt"), "-o", str(bdir / "app2"),
                 "--link-receipt", str(bdir / "x.receipt"), "--human"], 2)
            run(["build", str(bdir / "main.swt"), "-o", str(bdir / "app3"),
                 str(bdir / "helper.o"), "--link-receipt", str(bdir / "app3"), "--human"], 2)
            run(["build", str(bdir / "main.swt"), "-o", str(bdir / "app4"),
                 str(bdir / "helper.o"), "--target", "aarch64-linux",
                 "--link-receipt", str(bdir / "y.receipt"), "--human"], 2)
            run(["check", str(bdir / "main.swt"), "--link-receipt", str(bdir / "z.receipt")], 2)

            # The receipt path must not clobber the output, a source or an
            # input by alias: `./` spellings, symlinks, hardlinks, a
            # symlinked parent directory, the implicit default output, or
            # a different-cwd spelling all fail closed before publishing,
            # leaving the aliased file byte-identical.
            def build_cli(argv, status, cwd=None):
                return run(["build", *argv], status, cwd=cwd)

            def file_hash(p):
                return sha512(Path(p).read_bytes())

            # The tamper check above appended a byte to helper.o; rebuild a
            # pristine object before the link-order checks below.
            r = subprocess.run([cc, "-c", str(bdir / "helper.c"), "-o", str(bdir / "helper.o")],
                               capture_output=True, text=True, timeout=60)
            assert r.returncode == 0, r.stderr
            helper_hash = file_hash(bdir / "helper.o")
            source_hash = file_hash(bdir / "main.swt")
            build_cli(["main.swt", "-o", "appalias", "helper.o", "--link-c",
                       "--link-receipt", "./appalias", "--human"], 2, cwd=bdir)
            assert not (bdir / "appalias").exists()
            os.symlink(bdir / "helper.o", bdir / "linkr.receipt")
            build_cli(["main.swt", "-o", "appsym", "helper.o", "--link-c",
                       "--link-receipt", "linkr.receipt", "--human"], 2, cwd=bdir)
            assert not (bdir / "appsym").exists()
            os.link(bdir / "helper.o", bdir / "hardr.receipt")
            build_cli(["main.swt", "-o", "apphard", "helper.o", "--link-c",
                       "--link-receipt", "hardr.receipt", "--human"], 2, cwd=bdir)
            build_cli(["main.swt", "-o", "appsrc", "helper.o", "--link-c",
                       "--link-receipt", "./main.swt", "--human"], 2, cwd=bdir)
            build_cli(["main.swt", "-o", "appsrc2", "helper.o", "--link-c",
                       "--link-receipt", "sub/../main.swt", "--human"], 2, cwd=bdir)
            os.symlink(bdir, bdir / "dirlink")
            build_cli(["main.swt", "-o", "appdir", "helper.o", "--link-c",
                       "--link-receipt", "dirlink/helper.o", "--human"], 2, cwd=bdir)
            build_cli([str(bdir / "main.swt"), "-o", str(bdir / "appdc"),
                       str(bdir / "helper.o"), "--link-c",
                       "--link-receipt", "buildapp/../buildapp/helper.o", "--human"], 2, cwd=root)
            assert file_hash(bdir / "helper.o") == helper_hash
            assert file_hash(bdir / "main.swt") == source_hash
            assert not (bdir / "appdc").exists()

            # Implicit default output (.sweat/<pkg>) is protected too.
            idir = root / "implicitapp"
            (idir / "src").mkdir(parents=True)
            (idir / "src" / "main.swt").write_text(
                'module ipkg.main\nextern "C" { fn answer() -> Int }\n'
                "fn main() unsafe -> Unit { let _v = answer() }\n")
            (idir / "sweat.json").write_text(json.dumps({"name": "ipkg", "version": "1.0.0"}))
            shutil.copy(bdir / "helper.o", idir / "helper.o")
            build_cli([".", "helper.o", "--link-c", "--human"], 0, cwd=idir)
            implicit_out = idir / ".sweat" / "ipkg"
            assert implicit_out.is_file()
            implicit_hash = file_hash(implicit_out)
            build_cli([".", "helper.o", "--link-c",
                       "--link-receipt", "./.sweat/ipkg", "--human"], 2, cwd=idir)
            assert file_hash(implicit_out) == implicit_hash

            # External arguments keep their order in the receipt.
            build_cli(["main.swt", "-o", "appord", "-Wl,-z,now", "helper.o", "--link-c",
                       "--link-receipt", "order.receipt", "--human"], 0, cwd=bdir)
            rows = (bdir / "order.receipt").read_text().splitlines()
            assert rows == ["sweat-link-receipt-v1 3", "flag -Wl,-z,now -",
                            f"file helper.o {helper_hash}", "flag --link-c -"], rows
            runs += 1

        # Shell completions carry both new flags, including audit's cases.
        for sh in ("bash", "zsh", "fish"):
            out = run(["completions", sh], 0).stdout
            assert "link-receipt" in out and "native-grants" in out, sh
            assert "require-link-receipt" in out, sh
            runs += 1

        # ---- MCP sweat_audit ----
        if mcp_bin.is_file():
            def mcp_session(extra_env):
                env = dict(os.environ)
                env.update(extra_env)
                env["SWEAT_BIN"] = str(compiler)
                env["SWEAT_MCP_ROOT"] = str(root)
                return subprocess.Popen([str(mcp_bin)], stdin=subprocess.PIPE,
                                        stdout=subprocess.PIPE, text=True, env=env, cwd=root)

            def call(proc, obj):
                proc.stdin.write(json.dumps(obj) + "\n")
                proc.stdin.flush()
                return json.loads(proc.stdout.readline())

            proc = mcp_session({})
            try:
                call(proc, {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
                tools = call(proc, {"jsonrpc": "2.0", "id": 2, "method": "tools/list",
                                    "params": {}})["result"]["tools"]
                assert "sweat_audit" in [t["name"] for t in tools]
                runs += 1
                ok = call(proc, {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {
                    "name": "sweat_audit", "arguments": {
                        "path": "app", "advisories": "advisories",
                        "native_grants": "grants3", "link_receipt": "good.receipt"}}})
                assert not ok["result"].get("isError"), ok
                body = json.loads(ok["result"]["content"][0]["text"])
                assert body["native"]["complete"] is True, body
                runs += 1
                # The evil input also escapes the audited root. Make it
                # unreadable first: a confined audit must refuse it by path
                # (escapes-root) without ever trying to open it.
                os.chmod(root / "evil.o", 0o000)
                try:
                    bad = call(proc, {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {
                        "name": "sweat_audit", "arguments": {
                            "path": "app", "advisories": "advisories",
                            "native_grants": "grants3", "link_receipt": "evil.receipt"}}})
                finally:
                    os.chmod(root / "evil.o", 0o644)
                assert bad["result"].get("isError") is True, bad
                body = json.loads(bad["result"]["content"][0]["text"])
                assert body["native"]["complete"] is False
                assert "undeclared:../evil.o" in body["native"]["link_receipt"]["problems"]
                assert "escapes-root:../evil.o" in body["native"]["link_receipt"]["problems"]
                assert not any(p.startswith("unreadable:") for p in body["native"]["link_receipt"]["problems"])
                runs += 1
                missing = call(proc, {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {
                    "name": "sweat_audit", "arguments": {
                        "path": "app", "advisories": "no-such-feed"}}})
                assert missing["result"].get("isError") is True
                assert "must be a regular file" in missing["result"]["content"][0]["text"]
                runs += 1
                bogus = call(proc, {"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {
                    "name": "sweat_audit", "arguments": {
                        "path": "app", "advisories": "advisories", "bogus": 1}}})
                assert bogus["error"]["code"] == -32602, bogus
                runs += 1
            finally:
                proc.stdin.close()
                proc.wait(timeout=10)

            proc = mcp_session({"SWEAT_MCP_READ_ONLY": "1"})
            try:
                call(proc, {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
                tools = call(proc, {"jsonrpc": "2.0", "id": 2, "method": "tools/list",
                                    "params": {}})["result"]["tools"]
                assert "sweat_audit" in [t["name"] for t in tools]
                runs += 1
            finally:
                proc.stdin.close()
                proc.wait(timeout=10)
        else:
            print("link receipts: sweat-mcp binary absent, MCP checks skipped")

        print(f"link receipts passed {runs} checks")


if __name__ == "__main__":
    main()
