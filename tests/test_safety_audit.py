"""Exercise the read-only Sweat audit as a CLI, including policy exit codes."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


REPO = Path(__file__).resolve().parents[1]
FORBID = {"unsafe": "forbid"}
UNSAFE = "fn read() unsafe -> Int { 1 }\n"


class AuditTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if tool := os.getenv("SWEAT_AUDIT"):
            cls.tool = Path(tool).resolve()
            return
        build = tempfile.TemporaryDirectory()
        cls.addClassCleanup(build.cleanup)
        cls.tool = Path(build.name) / "sweat-audit"
        subprocess.run([REPO / "build/sweat-stage2", "build", "tools/sweat_audit",
                        "--no-cache", "--release", "--strip", "--forbid-unsafe",
                        "-o", cls.tool], cwd=REPO, check=True, timeout=90)

    def setUp(self):
        tree = tempfile.TemporaryDirectory()
        self.addCleanup(tree.cleanup)
        self.root = Path(tree.name)

    def command(self, *args, status=0, cwd=None):
        p = subprocess.run([self.tool, *args], cwd=cwd or self.root,
                           text=True, capture_output=True, timeout=10)
        self.assertEqual(p.returncode, status, (args, p.stdout, p.stderr))
        return p.stdout

    def report(self, *args, **opts):
        report = json.loads(self.command(*args, "--json", **opts))
        self.assertEqual(report["schema"], "sweat-audit-v1")
        self.assertEqual("error" in report, opts.get("status") == 2, report)
        return report

    def manifest(self, name, spec):
        root = self.root / name
        root.mkdir(parents=True, exist_ok=True)
        (root / "sweat.json").write_text(json.dumps(spec))

    def package(self, name, code="fn noop() {}\n", **manifest):
        self.manifest(name, {"name": Path(name).name, **manifest})
        path = self.root / name / manifest.get("src", "src") / "lib.swt"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(code)
        return path

    def test_transitive_graph(self):
        self.package("app", dependencies={"a": "../a", "low": "../low"}, lints=FORBID)
        self.package("a", deps={"low": {"path": "../low", "optional": True}})
        self.package("low", UNSAFE, src="custom/src")
        graph = self.report("app", "--deny", "unsafe", status=1)
        self.assertEqual([p["name"] for p in graph["packages"]], ["app", "a", "low"])
        self.assertTrue(graph["packages"][1]["dependencies"][0]["optional"])
        self.assertEqual(graph["counts"], {"unsafe": 1})
        self.assertEqual(graph["findings"][0]["file"], "low/custom/src/lib.swt")
        self.assertEqual(self.report("app", "--require-forbid", status=1)["denied"], 2)
        self.assertIn("low/custom/src/lib.swt:1:11", self.command("app/sweat.json"))

    def test_workspace_and_member(self):
        self.manifest(".", {"workspace": {
            "members": ["pkgs/*"], "exclude": ["pkgs/unused"],
            "dependencies": {"io": "support/io"}, "lints": FORBID,
        }})
        self.package("pkgs/app", dependencies={"lib": "workspace", "io": {"workspace": True}})
        self.package("pkgs/lib", deps={"io": True}, lints={"unsafe": "allow"})
        self.package("pkgs/unused", UNSAFE)
        (self.root / "pkgs/unused/sweat.json").write_text("ignored by exclude")
        self.package("pkgs/other")
        self.package("support/io", "@realtime_assume\nfn trusted() {}")
        ws = self.report("--require-forbid")
        self.assertEqual({p["name"] for p in ws["packages"]}, {"app", "lib", "other", "io"})
        self.assertTrue(all(p["forbid_unsafe"] for p in ws["packages"]))
        member = self.report("pkgs/app", "--deny", "realtime", status=1)
        self.assertEqual(len(member["packages"]), 3)
        self.assertEqual(member["counts"], {"realtime": 1})
        self.assertEqual(self.report("pkgs/lib", "--deny", "unsafe")["counts"], {"realtime": 1})

    def test_unmanifested_local_dependency(self):
        self.package("client", dependencies={"support": "../support"})
        support = self.root / "support"
        support.mkdir()
        (support / "lib.swt").write_text(UNSAFE)
        out = self.report("--root", self.root, "client", "--strict", status=1)
        self.assertEqual(out["findings"][0]["file"], "support/lib.swt")
        self.assertFalse(out["packages"][1]["forbid_unsafe"])

    def test_single_file_positions_and_policy(self):
        path = self.package("client", lints=FORBID)
        path.write_bytes('fn a() {\r\n  let x = "π" + unsafe { "ok" }\r\n}\r\n'.encode())
        out = self.report(path, "--require-forbid", status=1)
        self.assertIsNone(out["packages"][0]["forbid_unsafe"])
        self.assertEqual((out["findings"][0]["line"], out["findings"][0]["column"]), (2, 17))
        self.assertEqual(self.report("client", "--require-forbid")["denied"], 0)

    def test_lexical_cases(self):
        src = self.root / "source.swt"
        src.write_text(r'''
@forbid(unsafe)  // unsafe
/* @realtime_assume /* unsafe */ extern */
let a = "unsafe \\"     // a backslash
let b = b"asm! extern"
let c = r##"unsafe " hi"# asm!"##
let d = #"{unsafe { 1 }}"#
let e = r"extern \"
let f = """
  unsafe "extern"
  {{unsafe}}
  """
let g = '\''
let h = b#"@realtime_assume"#
@cfg(feature = "never")
fn work() unsafe io {
  unsafe /* nested */ { asm!("nop") }
}
unsafe trait Trusted {}
unsafe impl Trusted for T {}
extern "C" { fn legacy() -> Int }
export fn example() {}
use std.ffi (DynLib)
@ /* comment */ realtime_assume
fn read() -> Int { c_call_i32(fn_addr(run)) }
''')
        out = self.report(src, "--strict", status=1)
        self.assertEqual(out["counts"], {"unsafe": 4, "ffi": 5, "asm": 1, "realtime": 1})
        self.assertEqual(out["denied"], 11)
        first = out["findings"][0]
        self.assertEqual((first["kind"], first["line"], first["column"]), ("effect", 16, 11))
        self.assertEqual(self.report(src, "--deny", "asm", "--deny", "ffi", status=1)["denied"], 6)

    def test_interpolation(self):
        source = self.root / "interp.swt"
        source.write_text(r'''let a = "{unsafe { 7 }}"
let b = "\u{7b}unsafe { 1 }}"
let c = "{format(\"unsafe\")}"
let d = "{{unsafe}}"
let e = "{lit {fn_addr(run)}"
''')
        data = self.report(source)
        self.assertEqual(data["counts"], {"unsafe": 2, "ffi": 1})
        self.assertEqual([f["line"] for f in data["findings"]], [1, 2, 5])

    def test_prefixes_and_mixed_line_endings(self):
        path = self.root / "markers.swt"
        path.write_bytes(
            b"@allow(unsafe)\r@deny /* note */ (unsafe)\r\n@forbid(unsafe)\n"
            b"fn fn_addr() {}\rfn c_call1() {} // unsafe\r\n"
            b"use std.ffi (DynLib)\r"
            b"c_call08 /* two */ (fn_addr(f))\n"
            b"c_call_() c_call9x() asm + ! std . io . ffi\n"
            b"unsafe /* x */ impl X for Y {}\r\n"
            b"unsafe"
        )
        report = self.report(path, "--strict", status=1)
        markers = [(f["kind"], f["line"], f["column"]) for f in report["findings"]]
        self.assertEqual(markers, [
            ("std.ffi", 6, 9), ("c_call08", 7, 1), ("fn_addr", 7, 21),
            ("impl", 9, 1), ("effect", 10, 1),
        ])

    def test_manifest_node_budget_and_large_baseline(self):
        self.package("client", UNSAFE, metadata=[0] * 65534)
        self.assertIn("node limit", self.report("client", status=2)["error"])
        self.package("client", UNSAFE)
        baseline = self.report("client")
        baseline["metadata"] = [0] * 65536
        (self.root / "review.json").write_text(json.dumps(baseline))
        checked = self.report("client", "--baseline", "review.json")
        self.assertTrue(checked["findings"][0]["reviewed"])

    def test_baseline(self):
        path = self.package("root", UNSAFE)
        baseline = self.root / "review.json"
        baseline.write_text(self.command("root", "--json"))
        approved = self.report("root", "--baseline", baseline)
        self.assertTrue(approved["findings"][0]["reviewed"])
        self.report("root", "--baseline", baseline, "--require-forbid", status=1)
        path.write_text(UNSAFE.replace("1", "2"))
        self.report("root", "--baseline", baseline, status=1)
        self.report("root", "--baseline", baseline, "--deny", "ffi")
        baseline.write_text('{"schema":"invalid"}')
        self.report("root", "--baseline", baseline, status=2)

    def test_baseline_identity_and_duplicate_keys(self):
        self.package("client", UNSAFE)
        report = self.report("client")
        baseline = self.root / "review.json"
        report["findings"][0]["file"] = "other/src/lib.swt"
        baseline.write_text(json.dumps(report))
        self.report("client", "--baseline=review.json", status=1)
        baseline.write_text('{"schema":"sweat-audit-v1","findings":[],"findings":[]}')
        self.report("client", "--baseline", baseline, status=2)
        (self.root / "client/sweat.json").write_text(
            '{"name":"client","lints":{"unsafe":"allow","unsafe":"forbid"}}')
        self.assertIn("duplicate", self.report("client", status=2)["error"])

    def test_unicode_report_roundtrip(self):
        directory = self.root / "🌲"
        directory.mkdir()
        (directory / "sweat.json").write_text('{"name":"λ 🚗"}')
        (directory / "src").mkdir()
        (directory / "src/é.swt").write_text(UNSAFE)
        report = self.command(directory, "--json")
        self.assertTrue(report.isascii())
        self.assertEqual(json.loads(report)["findings"][0]["file"], "🌲/src/é.swt")
        (self.root / "review.json").write_text(report)
        checked = self.report(directory, "--baseline", "review.json")
        self.assertTrue(checked["findings"][0]["reviewed"])

    def test_invalid_input_never_produces_a_partial_report(self):
        path = self.package("a", UNSAFE)
        extra = path.parent / "z.swt"
        extra.write_bytes(b"// invalid UTF-8 \xff")
        self.assertNotIn("findings", self.report("a", status=2))
        with extra.open("wb") as stream:
            stream.truncate(32 * 1024 * 1024 + 1)
        self.assertIn("32 MiB", self.report("a", status=2)["error"])
        extra.write_text('"' + "{x " * 34 + '}"')
        self.assertIn("unmatched", self.report("a", status=2)["error"])

    def test_anchored_manifest_and_baseline(self):
        self.package("app", UNSAFE)
        review = self.root / "review.json"
        review.write_text(self.command("app", "--json"))
        (self.root / "alias").symlink_to(self.root, target_is_directory=True)
        self.report("app", "--baseline", "alias/review.json", status=2)
        manifest = self.root / "app/sweat.json"
        manifest.rename(self.root / "real.json")
        manifest.symlink_to("../real.json")
        self.report("app", status=2)

    def test_invalid_graph(self):
        self.package("root", dependencies={"missing": {"url": "https://example.invalid/pkg"}})
        self.report("root", "--strict", status=2)
        self.package("a", deps={"b": "../b"})
        self.package("b", deps={"a": "../a"})
        self.assertIn("cycle", self.report("a", status=2)["error"])
        self.package("bad", dependencies={"unknown": {"path": "../not-here", "optional": True}})
        self.report("bad", status=2)
        (self.root / "bad/sweat.json").write_text('{"name": "one", "name": "two"}')
        self.assertIn("duplicate", self.report("bad", status=2)["error"])
        self.manifest("workspace", {"workspace": {"members": ["../a"]}})
        self.report("workspace", status=2)

    def test_limits(self):
        path = self.package("project/app", deps={"dep": "../../dep"})
        self.package("dep", UNSAFE)
        self.report("project/app", "--root", "project", status=2)
        self.assertEqual(self.report("project/app")["counts"], {"unsafe": 1})
        (path.parent / "link.swt").symlink_to(self.root / "dep/src/lib.swt")
        self.report("project/app", status=2)
        self.report("project/app/src/link.swt", status=2)
        (self.root / "link").symlink_to(self.root / "project", target_is_directory=True)
        self.report("link/app", status=2)
        pipe = self.root / "empty.swt"
        os.mkfifo(pipe)
        self.report(pipe, status=2)
        self.report("dep", "--baseline", pipe, status=2)

    def test_incomplete_literals_are_errors(self):
        f = self.root / "bad.swt"
        for text in ('"unterminated', '/* unfinished', '#"no hash"', 'r"""missing', "'a"):
            with self.subTest(text=text):
                f.write_text(text)
                self.report(f, status=2)

    def test_invalid_workspace_inputs(self):
        self.manifest(".", {"workspace": {"members": ["members/*"]}})
        self.package("members/x")
        self.package("members/y")
        self.manifest("members/y", {"name": "x"})
        self.assertIn("duplicate workspace", self.report(status=2)["error"])
        self.manifest(".", {"workspace": {"members": ["members/*/*"]}})
        self.report(status=2)
        self.manifest(".", {"workspace": {"members": ["members/x"]}})
        self.manifest("members/x", {"src": "../y/src"})
        self.report(status=2)
        (self.root / "members/x/sweat.json").write_text(r'{"src": "s\u0072c"}')
        self.assertIn("literal UTF-8", self.report(status=2)["error"])

    def test_repository_examples(self):
        self.report("examples/capabilities", "--strict", "--require-forbid", cwd=REPO)
        report = self.report("examples/taseos-sweat", "--strict", "--require-forbid", cwd=REPO)
        self.assertEqual(len(report["packages"]), 5)
        app = self.report("apps/sjq", "--deny", "unsafe", status=1, cwd=REPO)
        self.assertIn("packages/records", {item["package"] for item in app["findings"]})


if __name__ == "__main__":
    unittest.main(verbosity=2)
