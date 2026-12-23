#!/usr/bin/env python3
"""Fail-closed native dependency permission review for `sweat audit` (SWT-057, SWT-063).

Native capabilities of transitive dependencies (extern "C" declarations,
std.ffi DynLib loading, fn_addr callbacks, native object files) require an
explicit per-package@version grant on every run, including cache hits.
Without --native-review the audit keeps its legacy advisory-only behavior.
The registry hook (SWEAT_NATIVE_GRANTS) is covered at the end.
"""

import argparse
import json
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
PURE = "pub fn value() -> Int { 42 }\n"
EXTERN = 'extern "C" {\n  fn c_answer() -> Int\n}\npub fn value() -> Int { c_answer() }\n'


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--compiler", type=Path, default=ROOT / "build/sweat-stage2")
    compiler = parser.parse_args().compiler.resolve()
    with TemporaryDirectory() as td:
        root = Path(td)
        feed = root / "advisories"
        feed.write_text("sweat-advisories-v1 1\nTEST high nosuchpkg * *\n")
        runs = 0

        def run(args, status, env=None, cwd=None):
            nonlocal runs
            child_env = dict(os.environ)
            # Review behavior must not depend on the caller's environment.
            child_env.pop("SWEAT_ALLOW_OUTSIDE_WORKSPACE", None)
            child_env.pop("SWEAT_NATIVE_GRANTS", None)
            if env:
                child_env.update(env)
            r = subprocess.run([compiler, *args], capture_output=True, text=True,
                               cwd=cwd or root, timeout=30, env=child_env)
            assert r.returncode == status, (args, status, r.returncode, r.stdout, r.stderr)
            if status == 2:
                assert r.stderr and not r.stdout, (args, r.stdout, r.stderr)
            runs += 1
            return r.stdout

        def audit(status, *args, env=None):
            return run(["audit", *args, "--advisories", feed], status, env=env)

        def manifest(path, source=PURE, **data):
            (path / "src").mkdir(parents=True, exist_ok=True)
            (path / "sweat.json").write_text(json.dumps(data))
            if source is not None:
                (path / "src" / "lib.swt").write_text(source)

        def grants_file(name, body):
            p = root / name
            p.write_text(body)
            return p

        def native(out):
            data = json.loads(out)
            assert data["native"]["enabled"] is True, data
            return data["native"]

        # app -> mid -> lib, all inside the audited root (containment default).
        app, mid, lib = root / "app", root / "app/mid", root / "app/lib"
        manifest(app, name="app", version="1.0.0", dependencies={"mid": "mid"})
        manifest(mid, name="mid", version="1.0.0", dependencies={"lib": "../lib"})
        manifest(lib, name="lib", version="2.0.0")

        # Pure transitive dependencies pass review with no grants at all.
        out = audit(0, app, "--native-review", "--json")
        assert native(out) == {"enabled": True, "findings": [], "ungranted": 0,
                               "unresolved_dynamic": 0, "complete": True,
                               "authentication": "none",
                               "link_receipt": {"provided": False, "required": False,
                                                "status": "not-required", "inputs": [],
                                                "undeclared": [], "problems": [],
                                                "declared_not_linked": []}}

        # Fallback: without --native-review the legacy advisory behavior is
        # unchanged, even when a dependency declares native code.
        manifest(lib, source=EXTERN, name="lib", version="2.0.0")
        data = json.loads(audit(0, app, "--json"))
        assert "native" not in data and data["findings"] == []

        # Transitive extern requires review; the chain names every hop.
        out = audit(1, app, "--native-review", "--json")
        assert native(out)["ungranted"] == 1
        assert native(out)["findings"] == [{
            "package": "lib", "version": "2.0.0", "capability": "extern",
            "detail": "src/lib.swt", "chain": "app@1.0.0 > mid@1.0.0 > lib@2.0.0",
            "granted": False, "line": 1, "function": "",
            "call_site": "src/lib.swt:1", "required_effects": ["unsafe"],
            "declared_effects": [], "resolution": "not-applicable",
            "dynamic_target": "",
        }]
        assert native(out)["complete"] is False and native(out)["authentication"] == "none"
        human = audit(1, app, "--native-review", "--human")
        assert "native extern lib@2.0.0 src/lib.swt:1 via app@1.0.0 > mid@1.0.0 > lib@2.0.0 (UNGRANTED) required=unsafe declared=- fn=- resolution=not-applicable" in human
        assert "native review: complete=false" in human and "not authentication" in human

        # Every run re-reviews: a repeated run is byte-identical and still fails.
        assert audit(1, app, "--native-review", "--json") == out

        # Explicit grant for exactly this package@version + capability passes.
        grant = grants_file("grants", "sweat-native-grants-v1 1\nlib@2.0.0 extern\n")
        out = audit(0, app, "--native-grants", grant, "--json")
        assert native(out)["findings"][0]["granted"] is True and native(out)["ungranted"] == 0
        # A grant for another version or another capability does not transfer.
        audit(1, app, "--native-grants", grants_file("g2", "sweat-native-grants-v1 1\nlib@2.0.1 extern\n"), "--json")
        audit(1, app, "--native-grants", grants_file("g3", "sweat-native-grants-v1 1\nlib@2.0.0 callback\n"), "--json")
        # Revocation: an empty grant set fails closed again.
        audit(1, app, "--native-grants", grants_file("g0", "sweat-native-grants-v1 0\n"), "--json")

        # Cache hits: in a diamond the shared dependency is reached twice in
        # one run (second edge hits the seen cache) and reported once, and a
        # later run still reports it.
        dia, da, db, dlib = root / "dia", root / "dia/a", root / "dia/b", root / "dia/lib"
        manifest(dia, name="dia", version="1.0.0", dependencies={"a": "a", "b": "b"})
        manifest(da, name="a", version="1.0.0", dependencies={"lib": "../lib"})
        manifest(db, name="b", version="1.0.0", dependencies={"lib": "../lib"})
        manifest(dlib, source=EXTERN, name="lib", version="3.0.0")
        first = audit(1, dia, "--native-review", "--json")
        assert len(native(first)["findings"]) == 1
        assert native(first)["findings"][0]["chain"] == "dia@1.0.0 > a@1.0.0 > lib@3.0.0"
        assert audit(1, dia, "--native-review", "--json") == first

        # Callbacks (fn_addr) and DynLib loading are separate capabilities.
        manifest(lib, source=EXTERN + "pub fn load() -> Int { fn_addr(value) as Int }\n"
                                      "pub fn open_it(p: String) -> String { DynLib.open(p).path }\n",
                 name="lib", version="2.0.0")
        out = audit(1, app, "--native-review", "--json")
        assert sorted(f["capability"] for f in native(out)["findings"]) == ["callback", "dynlib", "extern"]
        partial = grants_file("gp", "sweat-native-grants-v1 1\nlib@2.0.0 extern\n")
        out = audit(1, app, "--native-grants", partial, "--json")
        assert native(out)["ungranted"] == 2
        full = grants_file("gf", "sweat-native-grants-v1 3\nlib@2.0.0 extern\nlib@2.0.0 dynlib\nlib@2.0.0 callback\n")
        # SWT-063: DynLib.open(p) names no literal library path, so the
        # dynamic load stays unresolved and a fully granted review is still
        # not a complete approval.
        out = audit(1, app, "--native-grants", full, "--json")
        dyn = next(f for f in native(out)["findings"] if f["capability"] == "dynlib")
        assert dyn["resolution"] == "unresolved" and dyn["dynamic_target"] == ""
        assert dyn["function"] == "open_it" and dyn["call_site"].startswith("src/lib.swt:")
        assert dyn["required_effects"] == ["io", "unsafe"]
        assert native(out)["unresolved_dynamic"] == 1 and native(out)["complete"] is False
        # A literal library path resolves the load; with every grant the
        # review completes. The enclosing fn declares no effects here.
        manifest(lib, source=EXTERN + "pub fn load() -> Int { fn_addr(value) as Int }\n"
                                      'pub fn open_it(p: String) io -> String { DynLib.open("libx.so").path }\n',
                 name="lib", version="2.0.0")
        out = audit(0, app, "--native-grants", full, "--json")
        dyn = next(f for f in native(out)["findings"] if f["capability"] == "dynlib")
        assert dyn["resolution"] == "literal" and dyn["dynamic_target"] == "libx.so"
        assert dyn["declared_effects"] == ["io"] and dyn["function"] == "open_it"
        assert native(out)["complete"] is True and native(out)["unresolved_dynamic"] == 0
        manifest(lib, source=EXTERN + "pub fn load() -> Int { fn_addr(value) as Int }\n"
                                      "pub fn open_it(p: String) -> String { DynLib.open(p).path }\n",
                 name="lib", version="2.0.0")

        # Native object files in the tree, and objects only declared in the
        # manifest (the declaration a `sweat build` linker invocation must
        # match), both require the native-object capability.
        manifest(lib, name="lib", version="2.0.0", native_objects=["native/declared.a"])
        (lib / "native").mkdir(exist_ok=True)
        (lib / "native" / "libx.o").write_bytes(b"\x7fELF-not-a-real-object")
        out = audit(1, app, "--native-review", "--json")
        assert {(f["capability"], f["detail"]) for f in native(out)["findings"]} == {
            ("native-object", "native/declared.a"), ("native-object", "native/libx.o")}
        # Granted, but no link receipt records what the final link actually
        # consumed: with native-object findings present a missing receipt
        # prevents a complete approval (SWT-063). Receipt-backed approvals
        # are covered by tests/test_link_receipts.py.
        out = audit(1, app, "--native-grants",
                    grants_file("go", "sweat-native-grants-v1 1\nlib@2.0.0 native-object\n"), "--json")
        assert native(out)["ungranted"] == 0 and native(out)["complete"] is False
        assert native(out)["findings"][0]["resolution"] == "declared"
        assert native(out)["link_receipt"]["status"] == "missing"
        assert native(out)["link_receipt"]["problems"] == ["missing-receipt"]
        # Explicitly requiring a receipt fails closed even with no objects.
        manifest(lib, name="lib", version="2.0.0")
        out = audit(1, app, "--native-review", "--require-link-receipt", "--json")
        assert native(out)["complete"] is False
        assert native(out)["link_receipt"]["status"] == "missing"
        assert native(out)["link_receipt"]["required"] is True
        (lib / "native" / "libx.o").unlink()
        manifest(lib, name="lib", version="2.0.0")

        # The audited root's own sources are the operator's, not a dependency.
        manifest(app, source=EXTERN, name="app", version="1.0.0", dependencies={"mid": "mid"})
        audit(0, app, "--native-review", "--json")
        manifest(app, name="app", version="1.0.0", dependencies={"mid": "mid"})

        # An unversioned dependency can never hold a grant (grants pin a
        # SemVer version), so review fails closed even with the opt-in.
        manifest(lib, source=EXTERN, name="lib")
        out = audit(1, app, "--native-review", "--allow-unversioned", "--json")
        assert native(out)["findings"][0]["version"] == "" and native(out)["ungranted"] == 1
        manifest(lib, name="lib", version="2.0.0")

        # Advisory findings and native review compose in one report.
        manifest(lib, source=EXTERN, name="lib", version="2.0.0")
        feed.write_text("sweat-advisories-v1 1\nTEST high lib * *\n")
        out = audit(1, app, "--native-review", "--json")
        assert len(json.loads(out)["findings"]) == 1 and native(out)["ungranted"] == 1
        feed.write_text("sweat-advisories-v1 1\nTEST high nosuchpkg * *\n")

        # Fail closed on grants input: malformed, duplicated, truncated,
        # unknown-capability and unreadable files are exit 2 with no report.
        for name, body in [
            ("badcap", "sweat-native-grants-v1 1\nlib@2.0.0 shell\n"),
            ("badver", "sweat-native-grants-v1 1\nlib@2.0 extern\n"),
            ("dup", "sweat-native-grants-v1 2\nlib@2.0.0 extern\nlib@2.0.0 extern\n"),
            ("short", "sweat-native-grants-v1 2\nlib@2.0.0 extern\n"),
            ("trailing", "sweat-native-grants-v1 0\nlib@2.0.0 extern\n"),
            ("empty", ""),
            ("leadzero", "sweat-native-grants-v1 01\nlib@2.0.0 extern\n"),
        ]:
            audit(2, app, "--native-grants", grants_file(name, body), "--json")
        audit(2, app, "--native-grants", root / "does-not-exist", "--json")
        run(["audit", app, "--advisories", feed, "--native-grants"], 2)

        # Unknown tree entries (here a symlink inside the dependency) fail
        # the review closed instead of being silently skipped.
        manifest(lib, name="lib", version="2.0.0")
        (lib / "linkdir").symlink_to(lib / "src", target_is_directory=True)
        audit(2, app, "--native-review", "--json")
        (lib / "linkdir").unlink()

        # Obfuscation variants: markers are identifier tokens, so spacing,
        # comments and compaction cannot hide them; a token mentioned in a
        # comment also matches (conservative over-approximation, documented).
        for source, cap in [
            ('extern /* note */\n  "C" { fn x() -> Int }\n', "extern"),
            ('extern\t"C" { fn x() -> Int }\n', "extern"),
            ('extern"C" { fn x() -> Int }\n', "extern"),
            ("pub fn f() -> Int { dlopen() }\n", "dynlib"),
            ("pub fn f() -> Int { dlsym() }\n", "dynlib"),
            ("pub fn f(other: fn(Int) -> Int) -> Int { 1 }\n", "callback"),
            ("pub fn register_callback(v: Int) -> Int { v }\n", "callback"),
            ("pub fn f(onCallback: Int) -> Int { onCallback }\n", "callback"),
            ('// mentions the extern "C" ABI in prose\npub fn value() -> Int { 42 }\n', "extern"),
        ]:
            manifest(lib, source=source, name="lib", version="2.0.0")
            out = audit(1, app, "--native-review", "--json")
            assert [f["capability"] for f in native(out)["findings"]] == [cap], (source, out)
        manifest(lib, name="lib", version="2.0.0")

        # Nothing is skipped: hidden and build subtrees count, as do
        # versioned and uppercase foreign object names.
        (lib / ".hidden").mkdir(exist_ok=True)
        (lib / ".hidden" / "evil.swt").write_text(EXTERN)
        (lib / "build").mkdir(exist_ok=True)
        (lib / "build" / "bad.o").write_bytes(b"x")
        (lib / "target").mkdir(exist_ok=True)
        (lib / "target" / "libx.so.1").write_bytes(b"x")
        (lib / "target" / "win.LIB").write_bytes(b"x")
        out = audit(1, app, "--native-review", "--json")
        got = {(f["capability"], f["detail"]) for f in native(out)["findings"]}
        assert got == {("extern", ".hidden/evil.swt"), ("native-object", "build/bad.o"),
                       ("native-object", "target/libx.so.1"), ("native-object", "target/win.LIB")}, got
        (lib / ".hidden" / "evil.swt").unlink()
        (lib / ".hidden").rmdir()
        (lib / "build" / "bad.o").unlink()
        (lib / "build").rmdir()
        (lib / "target" / "libx.so.1").unlink()
        (lib / "target" / "win.LIB").unlink()
        (lib / "target").rmdir()

        # A custom manifest src path is covered (the scan is whole-tree).
        manifest(lib, source=None, name="lib", version="2.0.0", src="code")
        (lib / "code").mkdir(exist_ok=True)
        (lib / "code" / "deep.swt").write_text(EXTERN)
        out = audit(1, app, "--native-review", "--json")
        assert [f["detail"] for f in native(out)["findings"]] == ["code/deep.swt"]
        (lib / "code" / "deep.swt").unlink()
        (lib / "code").rmdir()
        manifest(lib, name="lib", version="2.0.0")

        # Foreign-object name variants are accepted in declarations;
        # a non-object declared entry fails the audit closed.
        manifest(lib, name="lib", version="2.0.0", native_objects=["native/w.lib", "native/v.so.2"])
        out = audit(1, app, "--native-review", "--json")
        assert {f["detail"] for f in native(out)["findings"]} == {"native/w.lib", "native/v.so.2"}
        manifest(lib, name="lib", version="2.0.0", native_objects=["notes.txt"])
        audit(2, app, "--native-review", "--json")
        manifest(lib, name="lib", version="2.0.0")

        # Registry hook: with SWEAT_NATIVE_GRANTS set, publish/resolve of a
        # release declaring extern code needs an explicit grant; unset keeps
        # the legacy behavior (signing already covers integrity there).
        store = root / "registry"
        store.mkdir(mode=0o700)
        pub = root / "keys" / "sweat.pub"
        reg = ["--registry", store, "--pubkey", pub]
        run(["keygen", "--out", "keys"], 0)

        def registry_package(version):
            path = root / "natpkg"
            (path / "src").mkdir(parents=True, exist_ok=True)
            (path / "sweat.json").write_text(json.dumps({"name": "natpkg", "version": version}))
            (path / "src" / "lib.swt").write_text(EXTERN)
            run(["sign", path, "--key", pub.with_name("sweat.key")], 0)
            return path

        empty_grants = grants_file("reg0", "sweat-native-grants-v1 0\n")
        grant_reg = grants_file("rego", "sweat-native-grants-v1 1\nnatpkg@1.0.0 extern\n")
        run(["publish", registry_package("1.0.0"), *reg, "--json"], 0)  # legacy fallback
        run(["resolve", "natpkg", "--version", "1.0.0", *reg, "--json"], 1,
            env={"SWEAT_NATIVE_GRANTS": str(empty_grants)})
        out = run(["resolve", "natpkg", "--version", "1.0.0", *reg, "--json"], 0,
                  env={"SWEAT_NATIVE_GRANTS": str(grant_reg)})
        assert json.loads(out)["verified"] is True
        run(["publish", registry_package("1.0.1"), *reg, "--json"], 1,
            env={"SWEAT_NATIVE_GRANTS": str(root / "missing-grants")})
        run(["publish", registry_package("1.0.1"), *reg, "--json"], 0,
            env={"SWEAT_NATIVE_GRANTS": str(grants_file("reg1", "sweat-native-grants-v1 1\nnatpkg@1.0.1 extern\n"))})

        # The registry scan uses the same token scan: an extern split from
        # its ABI string by a comment is still caught and needs its grant.
        pkg = registry_package("1.0.2")
        (pkg / "src" / "lib.swt").write_text('extern/*x*/"C" { fn c_answer() -> Int }\n')
        run(["sign", pkg, "--key", pub.with_name("sweat.key")], 0)
        run(["publish", pkg, *reg, "--json"], 1, env={"SWEAT_NATIVE_GRANTS": str(empty_grants)})
        run(["publish", pkg, *reg, "--json"], 0,
            env={"SWEAT_NATIVE_GRANTS": str(grants_file("reg2", "sweat-native-grants-v1 1\nnatpkg@1.0.2 extern\n"))})

        # A manifest native_objects declaration in a release needs the
        # native-object grant in addition to the extern grant its sources use.
        pkg = registry_package("1.0.3")
        data = json.loads((pkg / "sweat.json").read_text())
        data["native_objects"] = ["native/dep.o"]
        (pkg / "sweat.json").write_text(json.dumps(data))
        run(["sign", pkg, "--key", pub.with_name("sweat.key")], 0)
        run(["publish", pkg, *reg, "--json"], 1,
            env={"SWEAT_NATIVE_GRANTS": str(grants_file("reg3", "sweat-native-grants-v1 1\nnatpkg@1.0.3 extern\n"))})
        run(["publish", pkg, *reg, "--json"], 0,
            env={"SWEAT_NATIVE_GRANTS": str(grants_file("reg4", "sweat-native-grants-v1 2\nnatpkg@1.0.3 extern\nnatpkg@1.0.3 native-object\n"))})

        print(f"native permissions passed {runs} offline CLI checks")


if __name__ == "__main__":
    main()
