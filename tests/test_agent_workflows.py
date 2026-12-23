"""Project skills and standalone MCP round trips using a disposable project."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
BIN = Path(os.environ.get("SWEAT_BIN", ROOT / "build/sweat-stage2")).resolve()
SERVER = ROOT / "build/sweat-mcp"
SOURCE = """module probe
fn twice(n: Int) -> Int { n + n }
fn use_it() -> Int { twice(7) }
fn main() { assert use_it() == 14 }
test "calculation" { assert use_it() == 14 }
"""


class AgentWorkflows(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.env = dict(os.environ, HOME=str(self.root / "home"), SWEAT_BIN=str(BIN),
                        SWEAT_MCP_ROOT=str(self.root), SWEAT_MCP_READ_ONLY="0")
        self.src = self.root / "probe.swt"
        self.src.write_text(SOURCE)

    def skills(self, *args, fail=False):
        r = subprocess.run([BIN, "skills", *args], text=True, cwd=self.root, env=self.env,
                           capture_output=True, timeout=10)
        self.assertEqual(r.returncode, 2 if fail else 0, r.stdout + r.stderr)
        return r.stdout.strip()

    def test_skills(self):
        listing = json.loads(self.skills("list", "--json"))
        self.assertEqual(set(listing["skills"]), {"sweat", "sweat-mcp", "sweat-motion", "spack", "sweat-verify"})
        self.skills("install", "--global")
        self.assertFalse((self.root / ".agents").exists())
        for name in listing["skills"]:
            file = Path(self.skills("path", name, "--global"))
            self.assertIn("name: " + name + "\n", file.read_text())
        self.skills("add", "sweat")
        path = self.root / self.skills("path", "sweat")
        self.skills("update")
        self.assertIn("std.fs", path.read_text())
        path.write_text("local changes")
        for action in ("update", "add", "remove"):
            self.skills(action, "sweat", fail=True)
            self.assertEqual(path.read_text(), "local changes")
        self.skills("remove", "spack", "--global")
        self.assertFalse(Path(self.skills("path", "spack", "--global")).exists())
        (path.parent.parent / "spack").symlink_to(self.root)
        self.skills("add", "spack", fail=True)
        self.assertFalse((self.root / "SKILL.md").exists())

    def request(self, method, **params):
        message = dict(method=method, jsonrpc="2.0", id=1, params=params)
        result = subprocess.run([SERVER], text=True, cwd=self.root, env=self.env,
                                input=json.dumps(message) + "\n", capture_output=True, timeout=20, check=True)
        return json.loads(result.stdout)

    def call(self, name, fail=False, **arguments):
        r = self.request("tools/call", name="sweat_" + name, arguments=arguments)["result"]
        self.assertEqual(r.get("isError", False), fail, r)
        text = r["content"][0]["text"]
        return text if fail else json.loads(text)

    def test_queries(self):
        pos = dict(path="probe.swt", line=2, character=23)
        self.assertIn("fn twice", self.call("symbol_at", **pos)["hover"]["contents"]["value"])
        self.assertEqual(len(self.call("references", **pos)), 2)
        edits = self.call("rename", new_name="doubled", **pos)["changes"]
        self.assertEqual(len(next(iter(edits.values()))), 2)
        self.assertEqual(self.src.read_text(), SOURCE)
        self.call("rename", new_name="fn", fail=True, **pos)
        self.call("references", path="probe.swt", line=-1, character=0, fail=True)
        nodes = self.call("ast", path="probe.swt")["nodes"]
        self.assertTrue(any(n["kind"] == "FN" and n.get("name") == "twice" for n in nodes))
        whole = self.call("impact", path="probe.swt", symbol="twice")
        impact = whole["affected"]
        self.assertEqual([whole["matched"], whole["truncated"], whole["complete"]],
                         [True, False, True])
        qualified = self.call("impact", path="probe.swt", symbol="probe.twice")
        self.assertEqual(qualified["affected"], impact)
        self.assertEqual([qualified["matched"], qualified["complete"]], [True, True])
        self.assertIn("main", [x.get("function") for x in impact])
        self.assertIn("calculation", [x.get("test") for x in impact])
        nearest = self.call("impact", path="probe.swt", symbol="twice", limit=2)
        self.assertTrue(nearest["truncated"])
        self.assertEqual([nearest["matched"], nearest["complete"]], [True, False])
        self.assertEqual([(r["function"], r["distance"]) for r in nearest["affected"]],
                         [("twice", 0), ("use_it", 1)])
        first = self.call("impact", path="probe.swt", symbol="twice", limit=1)
        self.assertEqual([first["matched"], first["truncated"], first["complete"]],
                         [True, True, False])
        self.assertEqual([(r["function"], r["distance"]) for r in first["affected"]],
                         [("twice", 0)])
        exact = self.call("impact", path="probe.swt", symbol="twice", limit=len(impact))
        self.assertEqual([exact["matched"], exact["truncated"], exact["complete"]],
                         [True, False, True])
        self.assertEqual(len(exact["affected"]), len(impact))
        missing = self.call("impact", path="probe.swt", symbol="probe.missing")
        self.assertEqual(missing, {"affected": [], "matched": False,
                                   "truncated": False, "complete": False})
        builtin = self.call("impact", path="probe.swt", symbol="panic")
        self.assertEqual(builtin["affected"], [])
        self.assertEqual([builtin["matched"], builtin["complete"]], [False, False])
        for value in (0, False, "2", 2**32):
            error = self.call("impact", path="probe.swt", symbol="twice", limit=value, fail=True)
            self.assertIn("limit", error)
        self.assertEqual(self.call("skills"), json.loads(self.skills("list", "--json")))

    def test_read_only_check(self):
        self.env["SWEAT_MCP_READ_ONLY"] = "1"
        self.assertTrue(self.call("check", path="probe.swt")["ok"])
        verification = self.call("check", path="probe.swt", verify_contracts=True)
        self.assertEqual(verification["contracts"], {"proved": 0, "refuted": 0, "residual": 0, "clauses": []})
        self.assertFalse((self.root / ".sweat").exists())
        self.env["SWEAT_MCP_READ_ONLY"] = "0"
        self.assertTrue(self.call("check", path="probe.swt")["ok"])
        self.assertTrue((self.root / ".sweat/cache/checks").is_dir())

    def test_gate_budgets(self):
        path = self.src.name
        for key, maximum in (("max_bytes", 1073741824), ("max_stack_bytes", 67108864)):
            for value in (False, 0, maximum + 1):
                self.assertIn(key, self.call("gate", path=path, fail=True, **{key: value}))
        self.assertFalse((self.root / ".sweat").exists())
        gate = self.call("gate", path=path, max_bytes=1073741824, max_stack_bytes=67108864,
                         targets=["wasm32"])
        self.assertTrue(gate["ok"])
        self.assertEqual(gate["maxBytes"], 1073741824)
        self.assertEqual(gate["stages"]["stackDepth"]["limit"], 67108864)
        self.assertEqual(gate["stages"]["verify"], self.call("verify", path=path, targets=["wasm32"]))

    def test_assertion_values(self):
        self.env["SWEAT_MCP_EXEC"] = "1"
        self.src.write_text(SOURCE + 'test "wrong" { assert twice(7) == 15 }\n')
        failed = json.loads(self.call("test", path=self.src.name, filter="wrong", fail=True))
        case = failed["tests"][0]
        self.assertEqual(case["assert_values"], {"left": "14", "op": "==", "right": "15"})
        self.assertIn("panic: assertion failed at ", case["output"])

    def test_allocation_limit(self):
        self.env["SWEAT_MCP_EXEC"] = "1"
        path = self.src.name
        self.assertIn("list=true", self.call("test", path=path, list=True, max_allocs=0, fail=True))
        self.assertIn("list=true", self.call("test", path=path, list=True, report_allocs=True, fail=True))
        self.assertIn("report_allocs", self.call("test", path=path, report_allocs="yes", fail=True))
        for tool in ("test", "gate"):
            for value in (-1, "0", False, 2**63):
                self.assertIn("max_allocs", self.call(tool, path=path, max_allocs=value, fail=True))
        self.assertIn("max_allocs", self.call("gate", path=path, max_allocs=0, race=True, fail=True))
        self.assertFalse((self.root / ".sweat").exists())

        self.src.write_text(SOURCE + """test "list" {
  var xs: List[Int] = List.empty()
  (inout xs).push(42)
  assert xs.len() == 1usize
}
""")
        if sys.platform.startswith("linux"):
            measured = self.call("test", path=path, report_allocs=True, check_leaks=True, max_allocs=1)
            self.assertEqual({t["name"]: t["allocations"] for t in measured["tests"]},
                             {"calculation": 0, "list": 1})
        plain = self.call("test", path=path, filter="calculation", max_allocs=0)
        self.assertEqual(plain["passed"], 1)
        self.assertNotIn("allocations", plain["tests"][0])
        self.assertEqual(self.call("test", path=path, max_allocs=2**63 - 1)["passed"], 2)
        failed = json.loads(self.call("test", path=path, filter="list", max_allocs=0, fail=True))
        case = failed["tests"][0]
        self.assertEqual((case["reason"], case["max_allocs"], case["allocation_attempt"]),
                         ("allocation_limit", 0, 1))

        # Repeat against the same source to catch accidentally cached test results.
        plain = self.call("gate", path=path)
        self.assertTrue(plain["ok"])
        self.assertNotIn("maxAllocs", plain["stages"]["test"])
        limited = self.call("gate", path=path, max_allocs=0)
        stage = limited["stages"]["test"]
        self.assertFalse(limited["ok"])
        self.assertTrue(stage["checkLeaks"])
        self.assertEqual((stage["maxAllocs"], stage["passed"], stage["failed"]), (0, 1, 1))
        self.assertIn("allocation_limit", stage["diagnostics"])
        relaxed = self.call("gate", path=path, max_allocs=1, check_leaks=False)
        self.assertTrue(relaxed["ok"])
        self.assertFalse(relaxed["stages"]["test"]["checkLeaks"])
        self.assertEqual(relaxed["stages"]["test"]["maxAllocs"], 1)

    def test_edit(self):
        args = dict(path="probe.swt", expected=SOURCE, replacement=SOURCE + "// edit\n")
        self.assertFalse(self.call("edit", **args)["applied"])
        self.assertEqual(self.src.read_text(), SOURCE)
        self.assertTrue(self.call("edit", apply=True, **args)["applied"])
        self.assertIn("changed", self.call("edit", apply=True, fail=True, **args))
        self.assertEqual(self.src.read_text(), args["replacement"])
        self.env["SWEAT_MCP_READ_ONLY"] = "1"
        names = {t["name"] for t in self.request("tools/list")["result"]["tools"]}
        self.assertTrue({"sweat_references", "sweat_rename", "sweat_check"} <= names)
        self.assertFalse({"sweat_edit", "sweat_format", "sweat_fix", "sweat_run", "sweat_simulate", "sweat_gate", "sweat_build"} & names)
        self.assertIn("error", self.request("tools/call", name="sweat_edit", arguments=args))

    def test_compact_edit(self):
        new = SOURCE + "// π🍌\n"
        args = dict(path="probe.swt", expected=SOURCE, replacement=new)
        self.assertEqual(self.call("edit", **args)["replacement"], new)
        self.call("edit", compact="true", apply=True, fail=True, **args)
        expected = dict(applied=False, changed=True, bytes=len(new.encode()), path=str(self.src.resolve()))
        self.assertEqual(self.call("edit", compact=True, **args), expected)
        self.assertEqual(self.src.read_text(), SOURCE)
        self.assertEqual(self.call("edit", apply=True, compact=True, **args), dict(expected, applied=True))
        self.assertEqual(self.src.read_text(), new)
        self.assertIn("changed", self.call("edit", apply=True, compact=True, fail=True, **args))
        self.assertEqual(self.call("edit", path="probe.swt", expected=new, replacement=new, compact=True),
                         dict(expected, changed=False))

    def test_style_repairs(self):
        src = "module probe\nfn main() { var f = false; assert f == false }\n"
        self.src.write_text(src)
        opts = dict(path=self.src.name)
        self.assertEqual(self.call("fix", **opts)["applied"], [])
        self.call("fix", lint="yes", apply=True, fail=True, **opts)
        report = self.call("lint", structured=True, **opts)
        self.assertTrue(report["ok"])
        self.assertEqual({d["code"] for d in report["diagnostics"]}, {"L2214", "L2216"})
        preview = self.call("fix", lint=True, **opts)
        self.assertTrue(preview["dry_run"])
        self.assertEqual(self.src.read_text(), src)
        applied = self.call("fix", lint=True, apply=True, **opts)
        self.assertEqual(applied["applied"], preview["applied"])
        self.assertEqual([e["new_text"] for e in applied["applied"]], ["let", "!f"])
        self.assertEqual(self.src.read_text(), "module probe\nfn main() { let f = false; assert !f }\n")
        self.assertEqual(self.call("lint", structured=True, **opts), {"ok": True, "diagnostics": []})
        self.assertEqual(self.call("fix", lint=True, apply=True, **opts)["applied"], [])


if __name__ == "__main__":
    unittest.main()
