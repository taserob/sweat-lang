"""Regression tests for the CLI benchmark verifier, independent of app binaries."""
from collections import Counter
from contextlib import redirect_stdout
from io import StringIO
import json
from pathlib import Path
import unittest
from unittest.mock import patch

import test_cli_tools as cli


class BenchmarkChecks(unittest.TestCase):
    def test_only_file_order_is_ignored(self):
        root = "/tmp/a:b"
        first = b"/tmp/a:b/x:fn a: u32\n"
        second = b"/tmp/a:b/x:fn b\n"
        other = b"/tmp/a:b/y:fn c\n"
        ref = cli.unordered_lines(first + second + other, root)
        self.assertEqual(ref, cli.unordered_lines(other + first + second, root))
        self.assertNotEqual(ref, cli.unordered_lines(second + first + other, root))
        self.assertNotEqual(ref, cli.unordered_lines(first + second + other * 2, root))
        self.assertNotEqual(cli.unordered_lines(b"x\n"), cli.unordered_lines(b"x\r\n"))
        with self.assertRaisesRegex(AssertionError, "final newline"):
            cli.unordered_lines(b"x")

    def test_last_sample_is_checked_for_every_program(self):
        for target, last in [("sgrep", 7), ("bgrep", 7), ("rg", 8)]:
            counts = Counter()

            def run(cwd, command):
                name = Path(command[0]).name
                counts[name] += 1
                if name == target and counts[name] == last:
                    return b"second\nfirst\n"
                return b"first\nsecond\n"

            with self.subTest(target=target), patch.object(cli, "run", run):
                with self.assertRaisesRegex(AssertionError, "output differs"):
                    cli.time_cases(None, Path("blood"), [("sgrep", ["pattern", "file"])],
                                   None, ordered=True)

    def test_disk_mismatch_reports_both_byte_counts(self):
        case = [("sdu", ["--json", "bench"])]
        summary = dict(root="bench", total_bytes=266240, disk_bytes=266240)
        outputs = [b"262144\tbench\n", json.dumps(summary).encode()]
        with patch.object(cli, "run", side_effect=outputs):
            with self.assertRaisesRegex(AssertionError, "expected bytes.*262144.*got.*266240"):
                cli.time_cases(None, None, case, None, ordered=False)

    def test_disk_metadata_must_agree_even_if_total_matches(self):
        case = [("sdu", ["--json", "bench"])]
        for bad in [dict(file_count=2), dict(error_count=1), dict(total_bytes=4096.0)]:
            summary = dict(root="bench", total_bytes=4096, disk_bytes=4096, file_count=1)
            summary.update(bad)
            outputs = [b"4096\tbench\n", json.dumps(summary).encode()]
            with self.subTest(bad=bad), patch.object(cli, "run", side_effect=outputs):
                with self.assertRaises(AssertionError):
                    cli.time_cases(None, None, case, None, ordered=False, du_metadata={"file_count": 1})

    def test_report_exports_only_timed_samples_without_paths(self):
        path = "/private/tree"
        output = unittest.mock.Mock()
        case = [("sgrep", ["pattern", path])]
        with patch.object(cli, "run", return_value=b"/private/tree/name:pattern\n"), \
             patch.object(cli.time, "perf_counter", side_effect=range(18)), redirect_stdout(StringIO()):
            cli.time_cases(None, Path("blood"), case, None, ordered=False, runs=1, output=output)
        raw = output.write_text.call_args.args[0]
        self.assertNotIn(path, raw)
        doc = json.loads(raw)
        self.assertEqual(doc["divisor"], 1_000_000)
        self.assertEqual([g["series"] for g in doc["groups"]], ["Sweat", "Reference", "Blood"])
        for group in doc["groups"]:
            self.assertEqual(group["values"], [1_000_000_000])

    def test_rotation_warmups_median_and_margin(self):
        calls = []
        ticks = []

        def run(cwd, command):
            name = Path(command[0]).name
            calls.append(name)
            if len(calls) > 1:  # First query computes the reference outside the timer.
                index = (len(calls) - 2) // 3
                duration = [1, 2, 95, 98, 94, 96, 90][index] if name == "sjq" else 100
                ticks.append(duration)
            return b"1\n"

        def clock():
            return ticks.pop() if ticks else 0

        output = StringIO()
        with patch.object(cli, "run", run), patch.object(cli.time, "perf_counter", clock):
            with redirect_stdout(output):
                cli.time_cases(None, Path("blood"), [("sjq", ["."])], None, ordered=False)
        self.assertEqual(Counter(calls), {"sjq": 7, "jq": 8, "bjq": 7})
        self.assertEqual(calls[1:7], ["sjq", "jq", "bjq", "jq", "bjq", "sjq"])
        self.assertIn("sjq 95000.00 ms", output.getvalue())
        self.assertIn("Total  0 faster  1 within 5%  0 slower", output.getvalue())


if __name__ == "__main__":
    unittest.main()
