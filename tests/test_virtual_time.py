"""SWT-054 checks for simulation.virtual_time: seeded races, replay, cleanup."""
import argparse
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def invoke(*cmd, timeout=600):
    p = subprocess.run(cmd, cwd=ROOT,
                       capture_output=True, text=True, timeout=timeout)
    assert p.returncode == 0, (cmd, p.returncode, p.stderr[-2000:], p.stdout[-2000:])
    return p.stdout


DEMO_MAIN = '''
module vt_demo.main

use simulation.virtual_time (Scope, TimerTask, BlockingTask, encode_choices)
use std.io (println)

fn main() io {
  var scope: Scope[TimerTask] = Scope.new()
  let fast = (inout scope).add("fast", TimerTask.new("fast", 10u64))
  let slow = (inout scope).add("slow", TimerTask.new("slow", 40u64))
  let rep = (inout scope).race_seeded(42u64, 1000usize) else { println("race failed"); return }
  let fast_clean = (inout scope).cleanups_of(fast)
  let slow_clean = (inout scope).cleanups_of(slow)
  println("winner={rep.winner} fast={fast} now={rep.now_ms} steps={rep.steps}")
  println("cleanups fast={fast_clean} slow={slow_clean}")
  let token = encode_choices(42u64, rep)
  println("token={token}")

  var again: Scope[TimerTask] = Scope.new()
  let _ = (inout again).add("fast", TimerTask.new("fast", 10u64))
  let _ = (inout again).add("slow", TimerTask.new("slow", 40u64))
  let rep2 = (inout again).race_token(token, 1000usize) else { println("replay failed"); return }
  println("replay winner={rep2.winner} now={rep2.now_ms} steps={rep2.steps}")

  var blocked: Scope[BlockingTask] = Scope.new()
  let io_id = (inout blocked).add("io", BlockingTask.new("io", "read from stdin"))
  let result = (inout blocked).run_seeded(1u64, 100usize)
  let io_clean = (inout blocked).cleanups_of(io_id)
  match result {
    .ok(_) { println("blocked=missing") }
    .err(e) { println("blocked flagged: {e} cleanups={io_clean}") }
  }
}
'''


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--compiler", type=Path, default=ROOT / "build/sweat-stage2")
    sweat = parser.parse_args().compiler.resolve()

    # 1. Inline package tests: 300-schedule race, exactly-once cleanup,
    #    strict replay, flagged blocking I/O, custom task + step limit.
    out = invoke(sweat, "test", "packages/simulation", "--filter", "virtual", "--human")
    for name in ("virtual race", "virtual cancellation", "virtual replay",
                 "virtual blocking io", "virtual custom task"):
        assert name in out, out[-2000:]
    assert "5 passed; 0 failed" in out, out[-2000:]
    print("inline virtual-time tests passed (5/5)")

    # 2. Independent consumer package in scratch space: build and run.
    with tempfile.TemporaryDirectory(prefix="virtual-", dir=ROOT / "build") as tmp:
        demo_dir = Path(tmp)
        (demo_dir / "src").mkdir()
        (demo_dir / "sweat.json").write_text(
            '{\n  "name": "vt_demo",\n  "version": "0.1.0",\n  "src": "src",\n'
            '  "dependencies": {"simulation": {"path": "../../packages/simulation"}},\n'
            '  "lints": {"unsafe": "forbid", "unused_must_use": "deny"}\n}\n')
        (demo_dir / "src/main.swt").write_text(DEMO_MAIN)
        binary = demo_dir / "vt-demo"
        invoke(sweat, "build", str(demo_dir), "--no-cache", "-o", str(binary))
        ran = invoke(str(binary))
    assert "winner=0 fast=0 now=10" in ran, ran
    assert "cleanups fast=1 slow=1" in ran, ran
    token_lines = [l for l in ran.splitlines() if l.startswith("token=tpbt1_")]
    assert len(token_lines) == 1, ran
    assert "replay winner=0 now=10" in ran, ran
    assert "blocked flagged: unsupported blocking io in task io: read from stdin cleanups=1" in ran, ran
    assert "failed" not in ran and "missing" not in ran, ran
    print("consumer race/replay/blocking-io demo passed:", token_lines[0][:40] + "...")
    print("virtual-time checks passed")


if __name__ == "__main__":
    main()
