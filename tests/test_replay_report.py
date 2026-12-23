#!/usr/bin/env python3
"""SWT-060: replayable test failure reports from the CLI and standalone MCP.

A failing property test announces its shrunk record; `sweat test` lifts it
into a bounded swtr1 replay token binding test identity, generator, seed,
choices and the selected-test schedule. Replaying in a clean process runs
only the recorded test; changed generators and reordered schedules reject,
and discovery (list) never executes anything. A minted token larger than
the MCP server's generic 4096-byte option cap replays over real stdio MCP.
"""
import argparse
import json
import os
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FAILING = "replayable planted failure"
MARKER_TEST = "schedule marker task"
LARGE_FAILING = "large sum gate failure"

SWEAT_JSON = """{
  "name": "replay_fixture",
  "version": "0.1.0",
  "src": "src",
  "dependencies": {"property": {"path": "../../packages/property"}},
  "lints": {"unsafe": "forbid", "unused_must_use": "deny"}
}
"""

LIB = '''
module replay_fixture

use property (Property, Source, int_id, run_or_replay_with, replay_token_from_env, announce_record, error_name)
use std.env (var_opt)
use std.fs (write_string)
use std.io (println)

struct Threshold {
  limit: Int
}

impl Property for Threshold {
  fn check(inout self, inout src: Source) -> String {
    let value = (inout src).int_in(0, 10)
    if value >= self.limit { return "high" }
    ""
  }
}

fn marker(what: String) io {
  let path = var_opt("SWEAT_FIXTURE_MARKER") else "replay-fixture-marker.txt"
  match write_string(path, what + "\\n") {
    .ok(_) {}
    .err(_) { panic("marker write failed") }
  }
}

test "replayable planted failure" {
  marker("failing")
  var prop = Threshold(limit: 5)
  let gen = int_id("value", 0, 10)
  let token = replay_token_from_env()
  let outcome = run_or_replay_with(inout prop, token, "threshold", gen, 4u64, 50usize, 1000usize)
  match outcome {
    .failed(info: info) {
      println(announce_record(info.record))
      panic("planted threshold failure")
    }
    .passed(cases: _) { panic("expected the planted failure") }
    .replay_rejected(error: e) {
      println("replay-rejected " + error_name(e))
      panic("replay rejected")
    }
    .bad_setup(error: e) {
      println("bad-setup " + error_name(e))
      panic("bad setup")
    }
  }
}

test "schedule marker task" {
  marker("marker")
}
'''

# A property drawing many picks mints a token larger than the MCP server's
# generic 4096-byte option cap. The dedicated replay bound (132096 bytes)
# must still forward it; the generic cap is preserved for other options.
LIB_LARGE = r'''
module replay_large_fixture

use property (Property, Source, int_id, run_or_replay_with, replay_token_from_env, announce_record, error_name)
use std.env (var_opt)
use std.fs (write_string)
use std.io (println)

struct SumGate {
  threshold: Int
}

impl Property for SumGate {
  fn check(inout self, inout src: Source) -> String {
    var total = 0
    var i = 0
    while i < 600 {
      total += (inout src).int_in(0, 100000)
      i += 1
    }
    if total >= self.threshold { return "sum-high" }
    ""
  }
}

fn marker(what: String) io {
  let path = var_opt("SWEAT_FIXTURE_MARKER") else "replay-fixture-marker.txt"
  match write_string(path, what + "\n") {
    .ok(_) {}
    .err(_) { panic("marker write failed") }
  }
}

test "large sum gate failure" {
  marker("large-gate")
  var prop = SumGate(threshold: 30000000)
  let gen = int_id("draw", 0, 100000)
  let token = replay_token_from_env()
  let outcome = run_or_replay_with(inout prop, token, "sumgate", gen, 9u64, 40usize, 1000usize)
  match outcome {
    .failed(info: info) {
      println(announce_record(info.record))
      panic("planted sum failure")
    }
    .passed(cases: _) { panic("expected the planted failure") }
    .replay_rejected(error: e) {
      println("replay-rejected " + error_name(e))
      panic("replay rejected")
    }
    .bad_setup(error: e) {
      println("bad-setup " + error_name(e))
      panic("bad setup")
    }
  }
}
'''

SWEAT_JSON_LARGE = """{
  "name": "replay_large_fixture",
  "version": "0.1.0",
  "src": "src",
  "dependencies": {"property": {"path": "../../../packages/property"}},
  "lints": {"unsafe": "forbid", "unused_must_use": "deny"}
}
"""


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--compiler", type=Path, default=ROOT / "build/sweat-stage2")
    args = parser.parse_args()
    sweat = args.compiler.resolve()

    with tempfile.TemporaryDirectory(prefix="replay-", dir=ROOT / "build") as tmp:
        demo = Path(tmp)
        (demo / "src").mkdir()
        (demo / "sweat.json").write_text(SWEAT_JSON)
        lib = demo / "src" / "lib.swt"
        lib.write_text(LIB)
        marker = demo / "marker.txt"
        env = dict(os.environ, SWEAT_FIXTURE_MARKER=str(marker))

        def run(*argv, extra_env=None):
            return subprocess.run([str(sweat), *argv], cwd=ROOT, timeout=600,
                                  text=True, capture_output=True,
                                  env=extra_env or env)

        def reset_marker():
            marker.unlink(missing_ok=True)

        def read_marker():
            return marker.read_text().strip() if marker.exists() else None

        target = str(demo)

        # 1. A failing property test mints a replay token in JSON reports.
        failed = run("test", target, "--json")
        assert failed.returncode == 1, (failed.returncode, failed.stdout, failed.stderr)
        summary = json.loads(failed.stdout)
        assert summary["failed"] == 1 and summary["passed"] == 1, summary
        by_name = {t["name"]: t for t in summary["tests"]}
        replay = by_name[FAILING].get("replay")
        assert replay, by_name[FAILING]
        token, record = replay["token"], replay["record"]
        parts = token.split(":")
        assert parts[0] == "swtr1" and len(parts) == 11, token
        assert bytes.fromhex(parts[3]).decode() == FAILING, token
        assert parts[4:] == record.split(":"), token
        assert record.startswith("swpr1:"), record
        rec_fields = record.split(":")
        assert rec_fields[2] == "threshold" and rec_fields[4] == "high", record
        assert replay["test"] == FAILING and replay["schedule"] == parts[2], replay
        assert replay["generator"] == rec_fields[3], replay
        assert replay["seed"] == int(rec_fields[5]) > 0, replay
        assert rec_fields[6] == "5x10", record  # shrunk to the smallest failing value
        assert read_marker() == "marker", read_marker()
        print("failure report mints a bounded replay token:", token[:56] + "...")

        # Human, TAP and JUnit reports carry the same token.
        for fmt in ("human", "tap", "junit"):
            shown = run("test", target, "--format", fmt)
            assert shown.returncode == 1, (fmt, shown.stdout, shown.stderr)
            assert f"replay: {token}" in shown.stdout + shown.stderr, (fmt, shown.stdout[-500:])
        print("human/tap/junit reports carry the replay token")

        # 2. Replay in a clean process runs only the recorded test and
        #    reproduces the identical shrunk record.
        reset_marker()
        again = run("test", target, "--json", "--replay", token)
        assert again.returncode == 1, (again.stdout, again.stderr)
        replayed = json.loads(again.stdout)
        assert [t["name"] for t in replayed["tests"]] == [FAILING], replayed
        assert replayed["tests"][0]["status"] == "fail", replayed
        assert replayed["tests"][0]["replay"]["record"] == record, replayed
        assert replayed["tests"][0]["replay"]["token"] == token, replayed
        assert read_marker() == "failing", read_marker()
        # An inherited SWEAT_TEST_REPLAY cannot shadow the validated record.
        shadowed = run("test", target, "--json", "--replay", token,
                       extra_env=dict(env, SWEAT_TEST_REPLAY="swpr1:bogus"))
        assert shadowed.returncode == 1, (shadowed.stdout, shadowed.stderr)
        shadow_doc = json.loads(shadowed.stdout)
        assert shadow_doc["tests"][0]["replay"]["record"] == record, shadow_doc
        print("clean-process replay reproduces the shrunk record")

        # 3. Discovery stays execution-free, and replay never combines with it.
        reset_marker()
        listed = run("test", target, "--list")
        assert listed.returncode == 0 and FAILING in listed.stdout, listed.stdout
        assert not marker.exists(), "list executed a test"
        refused = run("test", target, "--list", "--replay", token)
        assert refused.returncode == 2 and "--replay" in refused.stderr, refused.stderr
        assert not marker.exists(), "list+replay executed a test"
        print("discovery is execution-free and rejects --replay")

        # 4. A reordered task list rejects before execution, even though the
        #    choice count in the record is unchanged.
        base = run("test", target, "--list", "--shuffle", "--shuffle-seed", "1").stdout
        reordering_seed = None
        for seed in range(2, 80):
            out = run("test", target, "--list", "--shuffle", "--shuffle-seed", str(seed)).stdout
            if out != base:
                reordering_seed = seed
                break
        assert reordering_seed is not None
        reset_marker()
        stale = run("test", target, "--json", "--shuffle",
                    "--shuffle-seed", str(reordering_seed), "--replay", token)
        assert stale.returncode == 2, (stale.stdout, stale.stderr)
        assert "schedule_mismatch" in stale.stderr, stale.stderr
        assert not marker.exists(), "stale schedule executed a test"
        print(f"reordered schedule (seed {reordering_seed}) rejects execution-free")

        # 5. A changed generator rejects inside the clean replay process.
        lib.write_text(LIB.replace("int_in(0, 10)", "int_in(0, 11)")
                          .replace('int_id("value", 0, 10)', 'int_id("value", 0, 11)'))
        reset_marker()
        stale = run("test", target, "--json", "--replay", token)
        assert stale.returncode == 1, (stale.stdout, stale.stderr)
        stale_doc = json.loads(stale.stdout)
        output = stale_doc["tests"][0].get("output", "")
        assert "replay-rejected generator_mismatch" in output, output
        assert read_marker() == "failing", read_marker()
        lib.write_text(LIB)
        print("changed generator rejects as generator_mismatch")

        # 6. Tampered, wrong-version and oversized tokens reject pre-execution.
        tampered = token[:-1] + ("0" if token[-1] != "0" else "1")
        for bad in (tampered, "swtr9:" + "a" * 32, "swtr1:" + "a" * 131000):
            reset_marker()
            rejected = run("test", target, "--json", "--replay", bad)
            assert rejected.returncode == 2, (bad[:24], rejected.stdout, rejected.stderr)
            assert "--replay" in rejected.stderr, rejected.stderr
            assert not marker.exists(), "bad token executed a test"
        print("tampered/foreign/oversized tokens reject before execution")

        # 7. Standalone MCP: same token, same execution policy.
        mcp = ROOT / "build" / "sweat-mcp"
        if not mcp.exists():
            print("sweat-mcp not built; skipped MCP replay checks")
            return
        mcp_env = dict(env, SWEAT_BIN=str(sweat))

        def call(call_args, extra_env=None):
            return subprocess.run([str(mcp), "--call", "sweat_test",
                                   json.dumps(call_args)], cwd=ROOT, timeout=600,
                                  text=True, capture_output=True,
                                  env=extra_env or mcp_env)

        reset_marker()
        listed = call({"path": target, "list": True})
        assert listed.returncode == 0 and FAILING in listed.stdout, listed.stdout + listed.stderr
        assert not marker.exists(), "MCP list executed a test"
        refused = call({"path": target, "list": True, "replay": token})
        assert refused.returncode != 0 and "list" in (refused.stdout + refused.stderr), \
            refused.stdout + refused.stderr
        assert not marker.exists(), "MCP list+replay executed a test"
        refused = call({"path": target, "replay": token})
        assert refused.returncode != 0 and "SWEAT_MCP_EXEC" in (refused.stdout + refused.stderr), \
            refused.stdout + refused.stderr
        assert not marker.exists(), "MCP replay without SWEAT_MCP_EXEC=1 executed a test"

        reset_marker()
        replayed = call({"path": target, "replay": token},
                        dict(mcp_env, SWEAT_MCP_EXEC="1"))
        assert replayed.returncode == 1, (replayed.stdout, replayed.stderr)
        doc = json.loads(replayed.stdout)
        assert [t["name"] for t in doc["tests"]] == [FAILING], doc
        assert doc["tests"][0]["replay"]["token"] == token, doc
        assert read_marker() == "failing", read_marker()
        print("standalone MCP replays the token under SWEAT_MCP_EXEC=1")

        # 8. A minted token larger than the generic 4096-byte MCP option cap
        #    replays over real stdio MCP (the --call argv form has a separate
        #    65536-byte request cap). The dedicated replay bound
        #    forwards it; oversized tokens stay bounded and execution-free.
        large = demo / "large"
        (large / "src").mkdir(parents=True)
        (large / "sweat.json").write_text(SWEAT_JSON_LARGE)
        (large / "src" / "lib.swt").write_text(LIB_LARGE)

        def stdio_call(call_args, extra_env):
            msgs = [
                {"jsonrpc": "2.0", "id": 1, "method": "initialize",
                 "params": {"protocolVersion": "2024-11-05", "capabilities": {},
                            "clientInfo": {"name": "replay-test", "version": "0"}}},
                {"jsonrpc": "2.0", "method": "notifications/initialized"},
                {"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                 "params": {"name": "sweat_test", "arguments": call_args}},
            ]
            payload = "\n".join(json.dumps(m) for m in msgs) + "\n"
            proc = subprocess.run([str(mcp)], cwd=ROOT, input=payload, timeout=600,
                                  text=True, capture_output=True, env=extra_env)
            replies = [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]
            by_id = {r.get("id"): r for r in replies}
            return proc, by_id[2]["result"]["content"][0]["text"]

        reset_marker()
        large_failed = run("test", str(large), "--json")
        assert large_failed.returncode == 1, (large_failed.stdout, large_failed.stderr)
        large_doc = json.loads(large_failed.stdout)
        large_replay = large_doc["tests"][0].get("replay") or {}
        large_token = large_replay.get("token", "")
        assert large_doc["tests"][0]["name"] == LARGE_FAILING, large_doc
        assert len(large_token) > 4096, len(large_token)
        assert large_token.startswith("swtr1:"), large_token[:40]
        reset_marker()
        large_cli = run("test", str(large), "--json", "--replay", large_token)
        assert large_cli.returncode == 1, (large_cli.stdout, large_cli.stderr)
        large_cli_doc = json.loads(large_cli.stdout)
        assert large_cli_doc["tests"][0]["replay"]["token"] == large_token, large_cli_doc
        assert read_marker() == "large-gate", read_marker()

        reset_marker()
        _, text = stdio_call({"path": str(large), "replay": large_token},
                             dict(mcp_env, SWEAT_MCP_EXEC="1"))
        assert "invalid replay" not in text, text[:400]
        assert large_token in text and LARGE_FAILING in text, text[:400]
        assert read_marker() == "large-gate", read_marker()

        reset_marker()
        _, text = stdio_call({"path": str(large), "replay": "swtr1:" + "a" * 132100},
                             dict(mcp_env, SWEAT_MCP_EXEC="1"))
        assert "bounded swtr1 token" in text, text[:400]
        assert not marker.exists(), "oversized stdio replay executed a test"
        print(f"large {len(large_token)}-byte token replays via CLI and real stdio MCP")

    print("replayable test failure reports passed (CLI + MCP)")


if __name__ == "__main__":
    main()
