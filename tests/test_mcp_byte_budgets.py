#!/usr/bin/env python3
"""Per-test byte budgets through the standalone Sweat MCP server.

Covers ``max_alloc_bytes`` / ``max_peak_bytes`` / ``max_copy_bytes`` on
``sweat_test`` and ``sweat_gate`` (schema/help, onboarding and guide text,
argv forwarding, and the list/race/exec/sanitize rejections).

Use a capturing compiler for exact argv assertions. A Linux integration
case checks all three limits against measurements from the real compiler.

Scratch binaries can be selected with SWEAT_MCP_BIN and SWEAT_BIN
(absolute paths), as in tests/test_agent_mcp.py. Defaults are
``build/sweat-mcp`` and ``build/sweat-stage2`` in this checkout.
"""

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SERVER = Path(os.environ.get("SWEAT_MCP_BIN") or ROOT / "build" / "sweat-mcp").resolve()
DOCS = Path(os.environ.get("SWEAT_DOCS_DIR") or ROOT / "docs").resolve()

SOURCE = """module probe
fn twice(n: Int) -> Int { n + n }
fn main() { assert twice(7) == 14 }
test "calculation" { assert twice(7) == 14 }
test "list" {
  var xs: List[Int] = List.empty()
  for i in 0..10 { xs.push(i) }
  assert xs[9] == 9
}
"""

SUMMARY = {
    "kind": "test_summary",
    "ok": True,
    "passed": 1,
    "failed": 0,
    "ignored": 0,
    "tests": [{
        "name": "calculation",
        "status": "pass",
        "duration_ms": 1,
        "allocations": 1,
        "alloc_bytes": 64,
        "peak_bytes": 80,
        "copy_bytes": 48,
    }],
}

BUDGETS = ("max_allocs", "max_alloc_bytes", "max_peak_bytes", "max_copy_bytes")
FLAGS = {
    "max_allocs": "--max-allocs",
    "max_alloc_bytes": "--max-alloc-bytes",
    "max_peak_bytes": "--max-peak-bytes",
    "max_copy_bytes": "--max-copy-bytes",
}


def real_compiler() -> Path | None:
    if os.environ.get("SWEAT_BIN"):
        return Path(os.environ["SWEAT_BIN"]).expanduser().resolve()
    return ROOT / "build/sweat-stage2"


@unittest.skipUnless(os.name == "posix", "capture harness needs an executable script")
class ByteBudgets(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        (self.root / "probe.swt").write_text(SOURCE)
        self.log = self.root / "capture.jsonl"
        self.fake = self.root / "fake-compiler"
        self.fake.write_text(
            "#!/usr/bin/env python3\n"
            "import json, sys\n"
            f"LOG = {str(self.log)!r}\n"
            f"SUMMARY = {json.dumps(SUMMARY)!r}\n"
            "with open(LOG, 'a', encoding='utf-8') as fh:\n"
            "    fh.write(json.dumps(sys.argv[1:]) + '\\n')\n"
            "args = sys.argv[1:]\n"
            "cmd = args[0] if args else ''\n"
            "if cmd == 'test':\n"
            "    if '--list' in args:\n"
            "        print('calculation')\n"
            "    else:\n"
            "        print(SUMMARY)\n"
            "elif cmd == 'safety-audit':\n"
            "    print('{\"findings_count\": 0}')\n"
            "elif cmd == 'build' and '-o' in args:\n"
            "    out = args[args.index('-o') + 1]\n"
            "    with open(out, 'wb') as fh:\n"
            "        fh.write(b'x' * 100)\n"
        )
        self.fake.chmod(self.fake.stat().st_mode | stat.S_IEXEC)

    def call(self, tool, *, exec_on=False, fake=True, **arguments):
        env = dict(os.environ)
        for key in ("SWEAT_MCP_EXEC", "SWEAT_MCP_READ_ONLY"):
            env.pop(key, None)
        env.update(HOME=str(self.root / "home"), SWEAT_MCP_ROOT=str(self.root),
                   SWEAT_DOCS_DIR=str(DOCS))
        if exec_on:
            env["SWEAT_MCP_EXEC"] = "1"
        if fake:
            env["SWEAT_BIN"] = str(self.fake)
        else:
            compiler = real_compiler()
            self.assertIsNotNone(compiler, "no real compiler available")
            env["SWEAT_BIN"] = str(compiler)
        result = subprocess_run(tool, arguments, cwd=self.root, env=env)
        return result

    def call_json(self, tool, **kwargs):
        result = self.call(tool, **kwargs)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        return json.loads(result.stdout)

    def captured(self):
        if not self.log.exists():
            return []
        return [json.loads(line) for line in self.log.read_text().splitlines() if line]

    def clear_capture(self):
        self.log.unlink(missing_ok=True)

    def test_schema_help_onboarding_and_guide(self):
        for tool in ("sweat_test", "sweat_gate"):
            help_text = self.call_json("tool_help", name=tool)
            props = help_text["inputSchema"]["properties"]
            for key in BUDGETS[1:]:
                field = props[key]
                self.assertEqual((field["type"], field["minimum"], field["maximum"]),
                                 ("integer", 0, 2**63 - 1), (tool, key, field))
            self.assertIn("cumulative requested", props["max_alloc_bytes"]["description"])
            self.assertIn("peak live", props["max_peak_bytes"]["description"])
            self.assertIn("after rounding", props["max_peak_bytes"]["description"])
            self.assertIn("list push/extend", props["max_copy_bytes"]["description"])
            self.assertIn("relayout", props["max_copy_bytes"]["description"])
            for key in ("max_peak_bytes", "max_copy_bytes"):
                self.assertIn("native Linux", props[key]["description"])

        onboard = self.call_json("onboarding")
        note = onboard["workflows"]["execution"]["note"]
        self.assertIn("max_alloc_bytes", note)
        self.assertIn("max_peak_bytes", note)
        self.assertIn("max_copy_bytes", note)

        testing = self.call("guide", topic="testing")
        self.assertEqual(testing.returncode, 0, testing.stdout + testing.stderr)
        for needle in ("max_alloc_bytes", "max_peak_bytes", "max_copy_bytes",
                       "alloc_bytes", "peak_bytes", "copy_bytes"):
            self.assertIn(needle, testing.stdout)

    def test_sweat_test_forwards_budgets_and_retains_metrics(self):
        result = self.call_json(
            "test", exec_on=True, path="probe.swt", check_leaks=True,
            report_allocs=True, max_allocs=3, max_alloc_bytes=4096,
            max_peak_bytes=2048, max_copy_bytes=1024)
        case = result["tests"][0]
        self.assertEqual((case["allocations"], case["alloc_bytes"],
                          case["peak_bytes"], case["copy_bytes"]),
                         (1, 64, 80, 48))
        calls = [argv for argv in self.captured() if argv[:1] == ["test"]]
        self.assertEqual(len(calls), 1)
        argv = calls[0]
        self.assertIn("--check-leaks", argv)
        self.assertIn("--report-allocs", argv)
        for key, value in (("max_allocs", "3"), ("max_alloc_bytes", "4096"),
                           ("max_peak_bytes", "2048"), ("max_copy_bytes", "1024")):
            flag = FLAGS[key]
            self.assertEqual(argv[argv.index(flag) + 1], value)

    def test_sweat_test_rejects_budgets_with_list_and_exec_off(self):
        for key in BUDGETS:
            self.clear_capture()
            result = self.call("test", exec_on=True, path="probe.swt",
                               list=True, **{key: 0})
            self.assertEqual(result.returncode, 1, result.stdout)
            self.assertIn(f"{key} cannot be used with list=true", result.stdout)
            self.assertEqual(self.captured(), [])

            self.clear_capture()
            result = self.call("test", path="probe.swt", **{key: 0})
            self.assertEqual(result.returncode, 1, result.stdout)
            self.assertIn("SWEAT_MCP_EXEC", result.stdout)
            self.assertEqual(self.captured(), [])

    def test_site_reporting_requires_execution(self):
        for tool in ("test", "gate"):
            for enabled, flags in [(False, {}), *((True, {f: True}) for f in (
                    ("list",) if tool == "test" else ("race", "sanitize")))]:
                result = self.call(tool, exec_on=enabled, path="probe.swt",
                                   report_alloc_sites=True, **flags)
                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertIn("report_alloc_sites" if enabled else "SWEAT_MCP_EXEC", result.stdout)
                self.assertEqual(self.captured(), [])
            self.call_json(tool, exec_on=True, path="probe.swt", report_alloc_sites=True)
            calls = [args for args in self.captured() if args[:1] == ["test"]]
            self.assertEqual(len(calls), 1)
            self.assertIn("--report-alloc-sites", calls[0])
            self.assertNotIn("--list", calls[0])
            self.clear_capture()

    def test_sweat_test_rejects_invalid_budget_values(self):
        for key in BUDGETS[1:]:
            for value in (-1, "0", False, 2**63):
                self.clear_capture()
                result = self.call("test", exec_on=True, path="probe.swt",
                                   **{key: value})
                self.assertEqual(result.returncode, 1, (key, value, result.stdout))
                self.assertIn(key, result.stdout)
                self.assertEqual(self.captured(), [])
        accepted = self.call_json("test", exec_on=True, path="probe.swt",
                                  max_peak_bytes=2**63 - 1)
        self.assertTrue(accepted["ok"])
        argv = self.captured()[-1]
        self.assertEqual(argv[argv.index("--max-peak-bytes") + 1], str(2**63 - 1))

    def test_gate_honours_budgets_and_retains_metrics(self):
        gate = self.call_json(
            "gate", exec_on=True, path="probe.swt", max_allocs=3,
            max_alloc_bytes=4096, max_peak_bytes=2048, max_copy_bytes=1024)
        self.assertTrue(gate["ok"], gate)
        stage = gate["stages"]["test"]
        self.assertEqual((stage["maxAllocs"], stage["maxAllocBytes"],
                          stage["maxPeakBytes"], stage["maxCopyBytes"]),
                         (3, 4096, 2048, 1024))
        self.assertEqual(stage["metrics"], [{
            "name": "calculation", "allocations": 1, "alloc_bytes": 64,
            "peak_bytes": 80, "copy_bytes": 48,
        }])
        test_calls = [argv for argv in self.captured() if argv[:1] == ["test"]]
        self.assertEqual(len(test_calls), 1)
        for flag, value in (("--max-allocs", "3"), ("--max-alloc-bytes", "4096"),
                            ("--max-peak-bytes", "2048"), ("--max-copy-bytes", "1024")):
            self.assertEqual(test_calls[0][test_calls[0].index(flag) + 1], value)

    def test_gate_rejections_happen_before_any_compiler_call(self):
        cases = []
        for key in BUDGETS:
            cases.append((f"{key} cannot be combined with race",
                          dict(race=True, **{key: 0})))
        for key in ("max_peak_bytes", "max_copy_bytes"):
            cases.append((f"{key} cannot be combined with sanitize",
                          dict(sanitize=True, **{key: 0})))
        for key in BUDGETS:
            result = self.call("gate", path="probe.swt", **{key: 0})
            self.assertEqual(result.returncode, 1, result.stdout)
            self.assertIn("SWEAT_MCP_EXEC", result.stdout)
            self.assertEqual(self.captured(), [])
        for message, extra in cases:
            self.clear_capture()
            result = self.call("gate", exec_on=True, path="probe.swt", **extra)
            self.assertEqual(result.returncode, 1, result.stdout)
            self.assertIn(message, result.stdout)
            self.assertEqual(self.captured(), [])
        for key in BUDGETS[1:]:
            self.clear_capture()
            result = self.call("gate", exec_on=True, path="probe.swt", **{key: -1})
            self.assertEqual(result.returncode, 1, result.stdout)
            self.assertIn(key, result.stdout)
            self.assertEqual(self.captured(), [])

    def test_gate_sanitize_stage_keeps_alloc_budgets_and_metrics(self):
        gate = self.call_json(
            "gate", exec_on=True, path="probe.swt", sanitize=True,
            max_allocs=5, max_alloc_bytes=4096)
        self.assertTrue(gate["ok"], gate)
        sanitize = gate["stages"]["sanitize"]
        self.assertTrue(sanitize["ok"])
        self.assertEqual(sanitize["metrics"][0]["alloc_bytes"], 64)
        self.assertEqual(sanitize["metrics"][0]["peak_bytes"], 80)
        self.assertEqual(sanitize["metrics"][0]["copy_bytes"], 48)
        self.assertEqual(gate["stages"]["test"]["metrics"], sanitize["metrics"])
        san_calls = [argv for argv in self.captured()
                     if argv[:1] == ["test"] and "--sanitize" in argv]
        self.assertEqual(len(san_calls), 1)
        argv = san_calls[0]
        self.assertEqual(argv[argv.index("--max-allocs") + 1], "5")
        self.assertEqual(argv[argv.index("--max-alloc-bytes") + 1], "4096")
        self.assertNotIn("--max-peak-bytes", argv)
        self.assertNotIn("--max-copy-bytes", argv)

    @unittest.skipUnless(sys.platform.startswith("linux"), "report pipe is Linux-only")
    def test_real_compiler_budgets(self):
        sites = self.call_json("test", exec_on=True, fake=False, filter="list",
                               path="probe.swt", report_alloc_sites=True)["tests"][0]
        self.assertTrue(sites["alloc_sites"])
        self.assertEqual(sum(s["alloc_bytes"] for s in sites["alloc_sites"]), sites["alloc_bytes"])
        measured = self.call_json("test", exec_on=True, fake=False,
                                  path="probe.swt", report_allocs=True)
        by_name = {t["name"]: t for t in measured["tests"]}
        for field, reason in (("alloc_bytes", "allocation_bytes_limit"),
                              ("peak_bytes", "allocation_peak_limit"),
                              ("copy_bytes", "allocation_copy_limit")):
            budget = by_name["list"][field]
            self.assertGreater(budget, 0)
            flag = "max_" + field
            exact = self.call_json("test", exec_on=True, fake=False, path="probe.swt",
                                   filter="list", **{flag: budget})
            self.assertEqual(exact["passed"], 1)
            result = self.call("test", exec_on=True, fake=False, path="probe.swt",
                               filter="list", **{flag: budget - 1})
            self.assertEqual(result.returncode, 1, result.stdout)
            case = json.loads(result.stdout)["tests"][0]
            self.assertEqual((case["reason"], case[flag]), (reason, budget - 1))


def subprocess_run(tool, arguments, *, cwd, env):
    return subprocess.run(
        [str(SERVER), "--call", "sweat_" + tool, json.dumps(arguments)],
        cwd=cwd, env=env, capture_output=True, text=True, timeout=120)


if __name__ == "__main__":
    unittest.main()
