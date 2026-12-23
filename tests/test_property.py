#!/usr/bin/env python3
"""SWT-045 property package: CLI tests plus sweat_test through sweat-mcp."""
import argparse
import json
import os
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[1]
PACKAGE = "packages/property"
EXPECTED = {
    "seeded sources are deterministic and respect bounds",
    "int_in reaches both endpoints and seq_len respects its bound",
    "invalid bounds stick a bad_width error",
    "correct pagination passes generated cases",
    "planted pagination bug shrinks to one row and replays",
    "replay strictness covers every rejection kind",
    "shrink preserves the failing property identity",
    "shrinking a hand-built pagination record is deterministic",
    "sequence property passes and bad ids are bad setup",
    "replay and shrink observe the recorded seed",
    "generated failing sequence replays and shrinks",
    "replay_source binds identity before drawing",
    "run_or_replay_with replays records and rejects stale generators",
    "announcement lines and error names are stable",
}


def run_json(command, env=None):
    completed = subprocess.run(command, cwd=ROOT, timeout=300, text=True,
                               capture_output=True, env=env)
    assert completed.returncode == 0, (command, completed.returncode,
                                       completed.stdout, completed.stderr)
    return json.loads(completed.stdout)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--compiler", type=Path, default=ROOT / "build/sweat-stage2")
    args = parser.parse_args()
    compiler = args.compiler
    if not compiler.is_absolute():
        compiler = ROOT / compiler

    summary = run_json([str(compiler), "test", PACKAGE, "--check-leaks", "--format", "json"])
    assert summary["ok"] and summary["failed"] == 0, summary
    names = {test["name"] for test in summary["tests"]}
    assert EXPECTED <= names, (EXPECTED - names, names)
    assert all(test["status"] == "pass" for test in summary["tests"]), summary

    mcp = ROOT / "build/sweat-mcp"
    if mcp.exists():
        listing = subprocess.run(
            [str(mcp), "--call", "sweat_test",
             json.dumps({"path": PACKAGE, "list": True})],
            cwd=ROOT, timeout=300, text=True, capture_output=True,
            env=dict(os.environ, SWEAT_BIN=str(compiler)))
        assert listing.returncode == 0, (listing.returncode, listing.stdout, listing.stderr)
        listed = {line.strip() for line in listing.stdout.splitlines() if line.strip()}
        assert EXPECTED <= listed, (EXPECTED - listed, listed)

        env = dict(os.environ, SWEAT_MCP_EXEC="1", SWEAT_BIN=str(compiler))
        via_mcp = run_json(
            [str(mcp), "--call", "sweat_test", json.dumps({"path": PACKAGE})], env=env)
        assert via_mcp["ok"] and via_mcp["failed"] == 0, via_mcp
        assert {test["name"] for test in via_mcp["tests"]} == names, via_mcp

    print(f"property package: {summary['passed']} tests passed via CLI"
          + (" and sweat_test via sweat-mcp" if mcp.exists() else ""))


if __name__ == "__main__":
    main()
