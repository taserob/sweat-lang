"""SWT-055 integration checks: bounded fair-cycle (progress) and queue
linearizability (history) checks in packages/simulation.

Builds a small external program that uses only the
public `simulation.progress` / `simulation.history` APIs, runs the planted
starvation and impossible-history scenarios, and asserts that the four
coverage classes (exhaustive / bound_reached / sampling / unreachable)
stay distinct. Also runs the package inline tests, which `make
check-simulation` already executes via `sweat test packages/simulation`.
"""
import argparse
import json
import tempfile
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def run(cmd, timeout=600):
    p = subprocess.run(cmd, cwd=ROOT,
                       capture_output=True, text=True, timeout=timeout)
    assert p.returncode == 0, (cmd, p.returncode, p.stdout[-2000:], p.stderr[-2000:])
    return p.stdout


MAIN = r'''
module progress_history.main

use simulation (StateModel)
use simulation.history (HistOp, HistoryConfig, check_queue_history, check_queue_history_sampled,
  dequeue_op, enqueue_op, format_history_json)
use simulation.progress (ProgressConfig, check_progress, check_progress_sampled, format_progress_json)
use simulation.trace (StateObj)
use std.io (println)

struct StarveState {
  phase: Int
  planted: Bool
}

struct StarveModel {}

impl StateModel[StarveState] for StarveModel {
  fn init(ref self, planted: Bool) -> StarveState {
    StarveState(phase: 0, planted: planted)
  }

  fn actions(ref self, ref state: StarveState) -> List[String] {
    var ops: List[String] = List.empty()
    if state.planted {
      (inout ops).push("waiter:try")
      (inout ops).push("hog:step")
    } else if state.phase == 0 {
      (inout ops).push("hog:step")
    } else if state.phase == 1 {
      (inout ops).push("waiter:try")
    } else if state.phase == 2 {
      (inout ops).push("hog:finish")
    }
    ops
  }

  fn step(ref self, ref state: StarveState, action: String) -> StarveState {
    if action == "hog:step" {
      if state.planted { return StarveState(phase: 1 - state.phase, planted: true) }
      return StarveState(phase: 1, planted: false)
    }
    if action == "waiter:try" {
      if state.planted { return state }
      return StarveState(phase: 2, planted: false)
    }
    if action == "hog:finish" { return StarveState(phase: 3, planted: false) }
    state
  }

  fn check(ref self, ref state: StarveState) -> String { "" }

  fn encode(ref self, ref state: StarveState) -> String {
    var obj = StateObj.new()
    (inout obj).int("phase", state.phase)
    (inout obj).bool("planted", state.planted)
    obj.to_json()
  }

  fn is_terminal(ref self, ref state: StarveState) -> Bool { state.phase == 3 }
}

fn main() io {
  let m = StarveModel()
  var planted = ProgressConfig.defaults()
  planted.planted = true
  let bad = check_progress.[StarveState, StarveModel](m, planted) else panic("planted progress check failed")
  println(format_progress_json(bad, "planted"))

  var fixed = ProgressConfig.defaults()
  let good = check_progress.[StarveState, StarveModel](m, fixed) else panic("fixed progress check failed")
  println(format_progress_json(good, "fixed"))

  var tiny = ProgressConfig.defaults()
  tiny.max_states = 1usize
  let bound = check_progress.[StarveState, StarveModel](m, tiny) else panic("bounded progress check failed")
  println(format_progress_json(bound, "bound"))

  var ghost = ProgressConfig.defaults()
  ghost.watch_actor = "ghost"
  let gone = check_progress.[StarveState, StarveModel](m, ghost) else panic("ghost progress check failed")
  println(format_progress_json(gone, "ghost"))

  var sample_cfg = ProgressConfig.defaults()
  sample_cfg.samples = 4usize
  let sampled = check_progress_sampled.[StarveState, StarveModel](m, sample_cfg)
  println(format_progress_json(sampled, "sampled-fixed"))

  var hcfg = HistoryConfig.defaults()
  var impossible: List[HistOp] = List.empty()
  (inout impossible).push(enqueue_op(1, 7, 0, 1))
  (inout impossible).push(enqueue_op(2, 8, 2, 3))
  (inout impossible).push(dequeue_op(3, true, 8, 4, 5))
  let rej = check_queue_history(impossible, hcfg) else panic("impossible history check failed")
  println(format_history_json(rej, "impossible"))

  var valid: List[HistOp] = List.empty()
  (inout valid).push(enqueue_op(1, 7, 0, 1))
  (inout valid).push(enqueue_op(2, 8, 2, 3))
  (inout valid).push(dequeue_op(3, true, 7, 4, 5))
  let acc = check_queue_history(valid, hcfg) else panic("valid history check failed")
  println(format_history_json(acc, "valid"))

  let sampled_rej = check_queue_history_sampled(impossible, hcfg) else panic("sampled history check failed")
  println(format_history_json(sampled_rej, "impossible-sampled"))

  var pend_only: List[HistOp] = List.empty()
  (inout pend_only).push(enqueue_op(1, 7, 0, -1))
  let unreach = check_queue_history(pend_only, hcfg) else panic("pending history check failed")
  println(format_history_json(unreach, "pending-only"))
}
'''


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--compiler", type=Path, default=ROOT / "build/sweat-stage2")
    sweat = parser.parse_args().compiler.resolve()
    with tempfile.TemporaryDirectory(prefix="progress-", dir=ROOT / "build") as tmp:
        check(sweat, Path(tmp))


def check(sweat, scratch):
    src = scratch / "src"
    src.mkdir(parents=True, exist_ok=True)
    (scratch / "sweat.json").write_text(json.dumps({
        "name": "progress_history",
        "version": "0.1.0",
        "src": "src",
        "dependencies": {"simulation": {"path": "../../packages/simulation"}},
        "lints": {"unsafe": "forbid", "unused_must_use": "deny"},
    }, indent=2) + "\n")
    (src / "main.swt").write_text(MAIN)

    # Inline package tests (same entry point as `make check-simulation`).
    human = run([sweat, "test", "packages/simulation", "--human"])
    for name in (
        "progress finds the planted starvation cycle",
        "progress distinguishes bounds, sampling and unreachable conditions",
        "queue history accepts sequential and overlapping FIFO executions",
        "queue history rejects the planted impossible dequeue",
        "queue history malformed inputs are errors, not verdicts",
    ):
        assert f"[PASS] {name}" in human, name
    assert "0 failed" in human, human[-2000:]

    binary = scratch / "progress_history"
    run([sweat, "build", scratch, "-o", binary])
    out = run([binary])
    reports = {}
    for line in out.splitlines():
        line = line.strip()
        if line.startswith("{"):
            doc = json.loads(line)
            reports[doc["testId"]] = doc
    assert set(reports) == {
        "planted", "fixed", "bound", "ghost", "sampled-fixed",
        "impossible", "valid", "impossible-sampled", "pending-only",
    }, sorted(reports)

    planted = reports["planted"]
    assert planted["operation"] == "progress" and planted["status"] == "fail"
    assert planted["coverage"] == "exhaustive" and planted["searchMode"] == "exhaustive"
    assert planted["starvedActor"] == "waiter"
    assert planted["cycleActions"] == ["hog:step", "hog:step"]
    assert len(planted["cycleStates"]) == 2

    fixed = reports["fixed"]
    assert (fixed["status"], fixed["coverage"]) == ("pass", "exhaustive")

    bound = reports["bound"]
    assert (bound["status"], bound["coverage"], bound["truncatedBy"]) == (
        "incomplete", "bound_reached", "max_states")

    ghost = reports["ghost"]
    assert (ghost["status"], ghost["coverage"]) == ("unreachable", "unreachable")

    sampled = reports["sampled-fixed"]
    assert (sampled["status"], sampled["coverage"], sampled["searchMode"]) == (
        "incomplete", "sampling", "sampling")

    impossible = reports["impossible"]
    assert impossible["operation"] == "linearizability"
    assert (impossible["status"], impossible["coverage"]) == ("fail", "exhaustive")
    assert impossible["linearizable"] is False

    valid = reports["valid"]
    assert (valid["status"], valid["coverage"]) == ("pass", "exhaustive")
    assert valid["linearizable"] is True and valid["linearization"] == [1, 2, 3]

    sampled_rej = reports["impossible-sampled"]
    assert (sampled_rej["status"], sampled_rej["coverage"]) == ("incomplete", "sampling")

    pending = reports["pending-only"]
    assert (pending["status"], pending["coverage"]) == ("unreachable", "unreachable")
    print("PASS: SWT-055 progress/history statuses distinguish exhaustive, "
          "bound_reached, sampling and unreachable; planted starvation cycle "
          "and impossible queue history are rejected")


if __name__ == "__main__":
    sys.exit(main())
