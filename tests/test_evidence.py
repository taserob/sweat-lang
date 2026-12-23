#!/usr/bin/env python3
"""SWT-049: evidence tied to the exact executable, independently checked.

Builds the real sweat-evidence tool plus a sample program for x86-64 and
AArch64, records typed evidence (static / measured / unknown / refuted),
then proves the independent checker refuses stale evidence after a target
swap, a changed linked input, a changed source, a changed compiler, a
swapped binary, an overclaim, and truncated reports (raw and valid-JSON).
"""

import argparse
import hashlib
import json
import shutil
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
EVIDENCE_SRC = ROOT / "tools" / "evidence"


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical_payload(report) -> str:
    """Mirror of the Sweat payload() in tools/evidence/src/main.swt."""
    lines = [
        "sweat-evidence-v1",
        "complete=true",
        f"target={report['target']}",
    ]

    def binding(kind, item):
        return f"{kind}={item['path']}|{item['sha256']}|{item['size']}"

    lines.append(binding("compiler", report["compiler"]))
    lines.append(binding("binary", report["binary"]))
    lines += [binding("source", s) for s in report["sources"]]
    lines += [binding("input", s) for s in report["inputs"]]
    run = report["run"]
    lines.append("run=none" if run is None else f"run={run['id']}|{run['observed_allocations']}")
    lines += [
        f"property={p['id']}|{p['basis']}|{p['status']}|{p['run']}"
        for p in report["properties"]
    ]
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--compiler", type=Path, default=ROOT / "build/sweat-stage2")
    compiler = parser.parse_args().compiler.resolve()
    assert compiler.is_file(), compiler
    runs = 0

    def run(cmd, cwd, code=0, timeout=300):
        nonlocal runs
        r = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=timeout)
        runs += 1
        assert r.returncode == code, (cmd, r.returncode, r.stdout, r.stderr)
        return r

    with TemporaryDirectory() as td:
        root = Path(td)
        work = root / "work"
        (work / "app/src").mkdir(parents=True)

        # The checker itself is built from Sweat source, safe-only.
        evidence = root / "sweat-evidence"
        run([str(compiler), "build", str(EVIDENCE_SRC), "--release", "--strip",
             "-o", str(evidence)], cwd=root)
        assert evidence.is_file()

        # Leak-checked inline tests for the checker's own typed rules.
        r = run([str(compiler), "test", str(EVIDENCE_SRC), "--check-leaks"], cwd=ROOT)
        assert "2 passed" in r.stdout, r.stdout

        def ev(*args, code=0, json_mode=False):
            return run([str(evidence), *args], cwd=work, code=code)

        # Real sample program, built for two targets from the same source.
        (work / "app/sweat.json").write_text(json.dumps(
            {"name": "sample", "version": "0.1.0", "src": "src",
             "lints": {"unsafe": "forbid"}}))
        source_text = ('@forbid(unsafe)\nmodule sample.main\n'
                       'use std.io (println)\nfn main() io { println("sample-ok") }\n')
        (work / "app/src/main.swt").write_text(source_text)
        linked = work / "linked.txt"
        linked.write_text("linked-data-v1\n")
        for target, out in (("x86_64-linux", "app-x64"), ("aarch64-linux", "app-a64")):
            run([str(compiler), "build", str(work / "app"), "--release", "--strip",
                 "--target", target, "-o", str(work / out)], cwd=root)
        x64_bytes = (work / "app-x64").read_bytes()
        a64_bytes = (work / "app-a64").read_bytes()
        assert x64_bytes != a64_bytes
        assert run([str(work / "app-x64")], cwd=work).stdout.strip() == "sample-ok"

        # A copy of the real compiler, so the compiler-change case can tamper
        # with the bound file without touching the toolchain under test.
        compiler_copy = root / "compiler-copy"
        shutil.copyfile(compiler, compiler_copy)
        compiler_bytes = compiler_copy.read_bytes()

        def record(report_name, *extra, code=0):
            return ev("record", "--out", report_name,
                      "--compiler", str(compiler_copy), "--binary", "app-x64",
                      "--target", "x86_64-linux",
                      "--source", "app/src/main.swt", "--source", "app/sweat.json",
                      "--input", "linked.txt",
                      "--static-proved", "no-unsafe",
                      "--measured", "test-zero-alloc",
                      "--unknown", "cross-target-aarch64",
                      "--run", "run-2026-001", "--observed-allocations", "0",
                      *extra, code=code)

        r = record("report.json", "--json")
        recorded = json.loads(r.stdout)
        report = json.loads((work / "report.json").read_text())
        assert recorded["report_sha256"] == report["report_sha256"]
        assert report["schema"] == "sweat-evidence-v1" and report["complete"] is True
        assert report["target"] == "x86_64-linux"
        assert report["binary"] == {"path": "app-x64", "sha256": sha256_hex(x64_bytes),
                                     "size": len(x64_bytes)}
        assert report["compiler"]["sha256"] == sha256_hex(compiler_bytes)
        assert report["compiler"]["size"] == len(compiler_bytes)
        expected_sources = {
            "app/src/main.swt": source_text.encode(),
            "app/sweat.json": (work / "app/sweat.json").read_bytes(),
        }
        assert {s["path"] for s in report["sources"]} == set(expected_sources)
        for s in report["sources"]:
            assert s["sha256"] == sha256_hex(expected_sources[s["path"]]), s
        assert report["inputs"] == [{"path": "linked.txt",
                                      "sha256": sha256_hex(b"linked-data-v1\n"), "size": 15}]
        assert report["run"] == {"id": "run-2026-001", "observed_allocations": 0}
        assert report["properties"] == [
            {"id": "no-unsafe", "basis": "static", "status": "static_proved", "run": ""},
            {"id": "test-zero-alloc", "basis": "measured", "status": "measured",
             "run": "run-2026-001"},
            {"id": "cross-target-aarch64", "basis": "static", "status": "unknown", "run": ""},
        ]
        # The digest binds the parsed fields exactly as the checker rebuilds them.
        assert report["report_sha256"] == sha256_hex(canonical_payload(report).encode())

        # Happy path, human and JSON.
        r = ev("check", "--report", "report.json")
        assert "evidence ok" in r.stdout and "measured=1" in r.stdout, r.stdout
        assert "measured on that run only" in r.stdout
        verdict = json.loads(ev("check", "--report", "report.json", "--json").stdout)
        assert verdict["verdict"] == "ok" and verdict["static_proved"] == 1
        assert verdict["measured"] == 1 and verdict["unknown"] == 1 and verdict["refuted"] == 0

        def stale(*args, needle):
            r = ev("check", *args, code=1)
            assert needle in (r.stdout + r.stderr), (args, r.stdout, r.stderr)
            v = json.loads(ev("check", *args, "--json", code=1).stdout)
            assert v["verdict"] == "stale" and needle.split(":")[0] in v["reason"], v

        def restore_binary():
            (work / "app-x64").write_bytes(x64_bytes)

        # Different target requested / different binary path bound.
        stale("--report", "report.json", "--target", "aarch64-linux", needle="target mismatch")
        stale("--report", "report.json", "--binary", "app-a64", needle="binary mismatch")

        # Same source rebuilt for aarch64 and swapped over the bound output.
        (work / "app-x64").write_bytes(a64_bytes)
        stale("--report", "report.json", needle="binary changed")
        restore_binary()

        # Binary removed entirely.
        (work / "app-x64").rename(work / "app-x64.gone")
        stale("--report", "report.json", needle="binary unavailable")
        (work / "app-x64.gone").rename(work / "app-x64")

        # Changed linked input, then changed source.
        linked.write_text("linked-data-v2\n")
        stale("--report", "report.json", needle="linked input changed")
        linked.write_text("linked-data-v1\n")
        (work / "app/src/main.swt").write_text(source_text + "// changed\n")
        stale("--report", "report.json", needle="source changed")
        (work / "app/src/main.swt").write_text(source_text)

        # Changed compiler binary.
        compiler_copy.write_bytes(compiler_bytes + b"x")
        stale("--report", "report.json", needle="compiler changed")
        compiler_copy.write_bytes(compiler_bytes)

        # Fixtures restored: evidence is valid again (no sticky failure).
        assert ev("check", "--report", "report.json").returncode == 0

        # Truncated report: raw cut fails to parse (invalid, exit 2).
        raw = (work / "report.json").read_bytes()
        (work / "trunc.json").write_bytes(raw[:120])
        r = ev("check", "--report", "trunc.json", code=2)
        assert "invalid" in (r.stdout + r.stderr)

        def mutated(name, mutate):
            data = json.loads(raw)
            mutate(data)
            (work / name).write_text(json.dumps(data))
            return name

        # Valid JSON but a property was dropped: digest no longer matches.
        ev("check", "--report", mutated("dropped.json", lambda d: d["properties"].pop()),
           code=1)
        # Marked incomplete.
        r = ev("check", "--report",
               mutated("incomplete.json", lambda d: d.__setitem__("complete", False)), code=2)
        assert "not complete" in (r.stdout + r.stderr)
        # Overclaim: a measured run promoted to a static proof is refused
        # structurally, before any digest comparison.
        def overclaim(d):
            for p in d["properties"]:
                if p["id"] == "test-zero-alloc":
                    p["status"] = "static_proved"
        r = ev("check", "--report", mutated("overclaim.json", overclaim), code=2)
        assert "overclaims" in (r.stdout + r.stderr)

        # A refuted property fails the check even though every hash matches.
        ev("record", "--out", "refuted-only.json", "--compiler", str(compiler_copy),
           "--binary", "app-x64", "--target", "x86_64-linux",
           "--source", "app/src/main.swt", "--refuted", "known-broken")
        stale("--report", "refuted-only.json", needle="property refuted")

        # Recorder-side anti-overclaim and validation.
        r = ev("record", "--out", "x.json", "--compiler", str(compiler_copy),
               "--binary", "app-x64", "--target", "x86_64-linux",
               "--source", "app/src/main.swt", "--measured", "alloc", code=2)
        assert "no --run" in (r.stdout + r.stderr)
        r = ev("record", "--out", "x.json", "--compiler", str(compiler_copy),
               "--binary", "app-x64", "--target", "x86_64-linux",
               "--source", "app/src/main.swt", "--static-proved", "dup",
               "--unknown", "dup", code=2)
        assert "duplicate" in (r.stdout + r.stderr)
        r = ev("record", "--out", "x.json", "--compiler", str(compiler_copy),
               "--binary", "app-x64", "--target", "x86_64-linux",
               "--source", "app/src/main.swt", "--static-proved", "ok",
               "--observed-allocations", "0", code=2)
        assert "--run" in (r.stdout + r.stderr)
        ev("check", "--report", "report.json", "--nonsense", code=2)

        print(f"evidence passed {runs} CLI checks (x86_64/aarch64 swap, compiler/source/input "
              f"change, truncation, overclaim, refuted, leak-checked inline tests)")


if __name__ == "__main__":
    main()
