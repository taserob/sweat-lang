"""Offline simulation checks and opt-in interoperability with Anomaly's Tear CLI."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
SWEAT = ROOT / "build/sweat"
TOKEN = "tpbt1_VFBCVAEBAAAAAAAAACoDAAECAAAAAAACBAAAAAAABAUAAAAAUPXWgA"


def invoke(*cmd, codes=(0,), stdin=None):
    env = os.environ.copy()
    env.pop("TEAR_CHANNEL_FDS", None)
    p = subprocess.run(cmd, cwd=ROOT, env=env, capture_output=True, text=True, input=stdin, timeout=30)
    assert p.returncode in codes, (cmd, p.returncode, p.stderr[:500], p.stdout[:500])
    return p.stdout


def report(*args, code=0):
    return json.loads(invoke(*args, "--json", codes=(code,)))


def offline(pool, counter, tmp):
    path = "examples/sim-counter"
    total = report(SWEAT, "test", "--simulate", path, "--exhaustive")
    assert (total["status"], total["runs"], total["totalSteps"]) == ("pass", 6, 24)
    assert total == report(SWEAT, "test", path, "--simulate", "--exhaustive", "--runs", "6")
    assert report(counter, "--exhaustive", "--runs", "5", code=2)["status"] == "incomplete"
    assert report(counter, "--exhaustive", "--max-steps", "1")["runs"] == 2
    invoke(SWEAT, "test", "--simulate", "examples/hello", codes=(2,))
    invoke(SWEAT, "test", "--simulate", path, "--runs", "0", codes=(3,))

    record, html = tmp / "trace data.json", tmp / "trace data.html"
    fault = report(SWEAT, "test", "--simulate", path, "--plant-bug", "--exhaustive",
                   "--record", record, "--html", html, code=1)
    assert json.loads(record.read_text()) == fault
    assert fault["runs"] == 2 and fault["failure"]["kind"]["name"] == "lost increment"
    assert fault["steps"][-1]["state"] == "observed=1 expected=2"
    page = html.read_text()
    assert page.count("<details") == 4 and "<script" not in page
    assert fault["lastReplayToken"] in page and "lost increment" in page
    assert report(counter, "--replay", fault["lastReplayToken"])["steps"][-1]["state"] == "observed=2 expected=2"

    assert report(pool, "--runs", "100", "--seed", "42")["totalSteps"] == 3200
    case = ["--runs", "1", "--seed", "42", "--plant-bug"]
    unshrunk = report(pool, *case, "--no-shrink", code=1)
    assert len(unshrunk["steps"]) == 4
    minimized = report(pool, "--plant-bug", "--shrink", unshrunk["lastReplayToken"], code=1)
    assert minimized["lastReplayToken"] == TOKEN
    assert minimized["unshrunkSteps"] == 4 and minimized["shrunkSteps"] == 3
    assert [s["step"]["op"] for s in minimized["steps"]] == ["insert", "recycle", "write-stale"]
    assert report(pool, *case, code=1)["failure"] == minimized["failure"]
    assert report(pool, *case, "--max-trials", "1", code=1)["failure"]["shrinkTrials"] == 1
    assert report(pool, "--plant-bug", "--replay", TOKEN, code=1)["steps"] == minimized["steps"]
    assert report(pool, "--fixed", "--replay", TOKEN)["status"] == "pass"
    drift = tmp / "unstable"
    invoke(SWEAT, "build", "tests/simulation", "--no-cache", "-o", drift)
    tape = report(drift, "--runs", "1")["lastReplayToken"]
    assert report(drift, "--replay", tape)["steps"][-1]["state"] == "done"
    invoke(drift, "--replay", tape, "--twice", codes=(3,))
    invoke(drift, "--twice", codes=(3,))
    longest = report(pool, "--runs", "1", "--max-steps", "4096")
    assert len(longest["steps"]) == 4096
    assert report(pool, "--replay", longest["lastReplayToken"], "--twice")["steps"] == longest["steps"]
    large = str(2**64 - 1)
    assert report(pool, "--seed", large, "--runs", "1")["seed"] == int(large)
    for args in (["--runs", "0"], ["--max-steps", "4097"], ["--runs", "1", "--runs", "2"],
                 ["--seed", str(2**64)], ["--max-trials", "0"], ["--schedule", "unknown"],
                 ["--plant-bug", "--fixed"], ["--replay", TOKEN, "--exhaustive"],
                 ["--record", record, "--html", record], ["--replay", TOKEN[:-1] + "Q"],
                 ["--replay", TOKEN + "="], ["--replay", "tpbt1_"], ["--shrink"]):
        invoke(pool, *args, codes=(3,))
    invoke(counter, "--replay", TOKEN, codes=(3,))  # Different choice widths.
    invoke(pool, "--record", tmp / "missing" / "result", codes=(3,))

    requests = [dict(op="describe"), dict(op="open", test="pool", seed="42"),
                dict(op="choices"), dict(op="act", action={"op": "insert"}),
                dict(op="check"), dict(op="settle"), dict(op="close")]
    lines = [json.dumps(dict(v=4, id=i, **req)) + "\n" for i, req in enumerate(requests, 1)]
    replies = [json.loads(s) for s in invoke(pool, "--serve", stdin="".join(lines)).splitlines()]
    assert len(replies) == len(lines)
    assert all(r["ok"] and r["id"] == i for i, r in enumerate(replies, 1))
    assert replies[0]["result"]["tests"][0]["id"] == "pool"
    assert len(replies[2]["result"]["choices"]) == 2 and "live=1" in replies[5]["result"]
    for bad in ['{"v":3,"op":"describe","id":1}', '{"v":4,"op":"describe","id":1,"id":2}',
                lines[2], lines[1] + lines[1], lines[1] + lines[3].replace("insert", "unknown"),
                " " * 1048577]:
        invoke(pool, "--serve", stdin=bad + "\n", codes=(3,))
    print("Native model, CLI, bounded exploration, host protocol, reports and replay checks passed")


def external_tools(model):
    import shutil
    qemu = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")
    assert qemu and shutil.which("valgrind"), "need qemu-aarch64 and valgrind"
    arm, instrumented = model.with_suffix(".arm"), model.with_suffix(".vg")
    build = [SWEAT, "build", f"examples/sim-{model.name}", "--release", "--no-cache"]
    invoke(*build, "--target", "aarch64", "-o", arm)
    invoke(*build, "--valgrind", "--hardened", "-o", instrumented)
    for code, variant in enumerate(("--fixed", "--plant-bug")):
        args = ["--runs", "10", "--seed", "42", variant]
        reference = report(model, *args, code=code)
        assert report(qemu, arm, *args, code=code) == reference
        log = model.with_suffix(".memcheck")
        checked = report("valgrind", "--leak-check=full", "--error-exitcode=97", f"--log-file={log}",
                         instrumented, *args, "--html", model.with_suffix(".html"), code=code)
        assert checked == reference
        assert "in use at exit: 0 bytes in 0 blocks" in log.read_text()
        assert "ERROR SUMMARY: 0 errors" in log.read_text()
    if model.name == "counter":
        invoke("valgrind", "--tool=helgrind", "--error-exitcode=97", instrumented, "--exhaustive")
    print(f"{model.name} passed cross-architecture and instrumented runtime checks")


def signature(data):
    failure = data.get("failure")
    if failure is None:
        return None
    return (failure["kind"]["name"], failure["seed"],
            [(s["step"]["op"], s["state"]) for s in failure["steps"]])


def differential(tear, model):
    host = [tear, "test", "--host", model]

    def compare(args):
        native = json.loads(invoke(model, *args, "--json", codes=(0, 1)))
        upstream = report(*host, *args, code=int(native["failure"] is not None))
        for key in ("testId", "runs", "passed", "totalSteps"):
            assert upstream[key] == native[key], (model, args, key, upstream[key], native[key])
        assert signature(native) == signature(upstream), (model, args, signature(native), signature(upstream))
        failure = upstream["failure"]
        token = failure["replayToken"] if failure else upstream["lastReplayToken"]
        assert token == native["lastReplayToken"], (model, args, token, native["lastReplayToken"])

    cases = [["--runs", "1", "--seed", str(i), "--plant-bug"] for i in range(100)]
    cases += [["--runs", "10", "--seed", str(i), "--fixed"] for i in range(10)]
    cases += [[], ["--runs", "1"], ["--max-steps", "2", "--seed", "17"],
              ["--seed", str(2**64 - 1), "--runs", "1", "--plant-bug"]]
    with ThreadPoolExecutor(max_workers=4) as workers:
        list(workers.map(compare, cases))

    args = ["--plant-bug", "--runs", "10", "--seed", "42"]
    ours = report(model, *args, code=1)
    theirs = report(*host, *args, code=1)
    replay = report(*host, "--plant-bug", "--twice", "--replay", ours["lastReplayToken"], code=1)
    assert replay["identical"] and replay["replays"] == 2
    assert replay["reproducedFailure"] and not replay["staleToken"]
    assert signature(replay) == signature(ours)
    replay = report(model, "--plant-bug", "--twice", "--replay", theirs["failure"]["replayToken"], code=1)
    assert replay["identical"] and replay["replays"] == 2 and replay["reproducedFailure"]
    assert signature(replay) == signature(theirs)
    print(f"{model.name} matched Tear for {len(cases)} cases and replayed failures in both directions")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--tear", help="path to the optional Tear 0.3.1 executable")
    parser.add_argument("--native-tools", action="store_true", help="check with Valgrind and QEMU")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="sweat-simulation-") as directory:
        tmp = Path(directory)
        models = [tmp / "pool", tmp / "counter"]
        for model in models:
            invoke(SWEAT, "build", f"examples/sim-{model.name}", "--no-cache", "--release", "-o", model)
        if args.tear:
            assert invoke(args.tear, "--version").strip() == "tear 0.3.1"
            for model in models:
                differential(args.tear, model)
        else:
            offline(*models, tmp)
        if args.native_tools:
            for model in models:
                external_tools(model)
