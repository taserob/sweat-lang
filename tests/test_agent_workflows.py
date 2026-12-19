"""Project skills and standalone MCP round trips using a disposable project."""
import json
import os
from pathlib import Path
import subprocess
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
        impact = self.call("impact", path="probe.swt", symbol="twice")["affected"]
        self.assertIn("main", [x.get("function") for x in impact])
        self.assertIn("calculation", [x.get("test") for x in impact])
        self.assertEqual(self.call("skills"), json.loads(self.skills("list", "--json")))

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


if __name__ == "__main__":
    unittest.main()
