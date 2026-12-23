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


def invoke(*cmd, codes=(0,), stdin=None, error=None):
    env = os.environ.copy()
    env.pop("TEAR_CHANNEL_FDS", None)
    p = subprocess.run(cmd, cwd=ROOT, env=env, capture_output=True, text=True, input=stdin, timeout=30)
    assert p.returncode in codes, (cmd, p.returncode, p.stderr[:500], p.stdout[:500])
    if error is not None:
        assert not p.stdout and p.stderr.strip() == error, (p.stdout[:500], p.stderr[:500])
    return p.stdout


def report(*args, code=0):
    return json.loads(invoke(*args, "--json", codes=(code,)))


def record_replay(pool, counter, tmp, minimized):
    saved = tmp / "saved run.json"
    invoke(pool, "--replay-record", saved, codes=(3,))
    saved.write_text(json.dumps(minimized, sort_keys=True))
    replayed = report(pool, "--replay-record", saved, code=1)
    assert replayed == report(pool, "--plant-bug", "--replay", TOKEN, code=1)
    assert replayed["steps"] == minimized["steps"]
    invoke(counter, "--replay-record", saved, codes=(3,), error="record belongs to another model")
    for opts in (["--replay", TOKEN], ["--shrink", TOKEN], ["--plant-bug"], ["--fixed"],
                 ["--seed", "1"], ["--max-trials", "1"], ["--no-shrink"], ["--record", saved],
                 ["--html", saved], ["--replay-record", saved]):
        invoke(pool, "--replay-record", saved, *opts, codes=(3,))
    assert json.loads(saved.read_text()) == minimized

    def reject(obj, error=None):
        saved.write_text(json.dumps(obj))
        invoke(pool, "--replay-record", saved, "--json", codes=(3,), error=error)

    failure = minimized["failure"]
    reject(dict(minimized, failure=dict(failure, kind={"kind": "assert", "name": "different"})),
           "recorded failure changed after 3 steps")
    reject(dict(minimized, failure=dict(failure, replayToken="stale")))
    reject(dict(minimized, failure=dict(failure, seed=0)))
    nested = list(failure["steps"])
    nested[1] = dict(nested[1], state="different")
    reject(dict(minimized, failure=dict(failure, steps=nested)), "conflicting failure data at step 1")
    reject(dict(replayed, token="stale"))
    reject(dict(replayed, status="pass"))

    # A token cannot detect an equal-width reordering or changed snapshots.
    fixed = report(pool, "--fixed", "--replay", TOKEN, "--record", saved)
    assert report(pool, "--replay-record", saved) == fixed
    first, second, last = fixed["steps"]
    for edit, message in ((dict(step={"op": "changed"}), "recorded action changed at step 1"),
                          (dict(state="changed"), "recorded state changed at step 1"),
                          (dict(index=0), "invalid recorded step 1")):
        reject(dict(fixed, steps=[first, dict(second, **edit), last]), message)
    for edit in (dict(steps=None), dict(steps=[first]), dict(steps=[first] * 4097),
                 dict(steps=[dict(first, state=None), second, last]), dict(seed=41),
                 dict(planted=0), dict(operation="bfs"), dict(status="fail")):
        reject(dict(fixed, **edit))
    for raw in ("{", "[]", '{"seed":42,' + json.dumps(fixed)[1:]):
        saved.write_text(raw)
        invoke(pool, "--replay-record", saved, codes=(3,))


def offline(pool, counter, tmp):
    path = "examples/sim-counter"
    total = report(SWEAT, "test", "--simulate", path, "--exhaustive")
    assert (total["status"], total["runs"], total["totalSteps"]) == ("pass", 6, 24)
    assert total == report(SWEAT, "test", path, "--simulate", "--exhaustive", "--runs", "6")
    partial = tmp / "partial.json"
    incomplete = report(counter, "--exhaustive", "--runs", "5", "--record", partial, code=2)
    assert incomplete["status"] == "incomplete"
    assert report(counter, "--replay-record", partial)["steps"] == incomplete["steps"]
    assert report(counter, "--exhaustive", "--max-steps", "1")["runs"] == 2
    invoke(SWEAT, "test", "--simulate", "examples/hello", codes=(2,))
    invoke(SWEAT, "test", "--simulate", path, "--runs", "0", codes=(3,))

    record, html = tmp / "trace data.json", tmp / "trace data.html"
    fault = report(SWEAT, "test", "--simulate", path, "--plant-bug", "--exhaustive",
                   "--record", record, "--html", html, code=1)
    assert json.loads(record.read_text()) == fault
    assert report(SWEAT, "test", "--simulate", path, "--replay-record", record, "--twice", code=1) == report(
        counter, "--plant-bug", "--replay", fault["lastReplayToken"], "--twice", code=1)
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
    record_replay(pool, counter, tmp, minimized)
    assert report(pool, "--fixed", "--replay", TOKEN)["status"] == "pass"
    drift = tmp / "unstable"
    invoke(SWEAT, "build", "tests/simulation", "--no-cache", "-o", drift)
    tape = report(drift, "--runs", "1", "--record", record)["lastReplayToken"]
    invoke(drift, "--replay-record", record, codes=(3,), error="recorded state changed at step 0")
    assert report(drift, "--replay", tape)["steps"][-1]["state"] == "done"
    invoke(drift, "--replay", tape, "--twice", codes=(3,), error="recorded state changed at step 0")
    invoke(drift, "--twice", codes=(3,))
    longest = report(pool, "--runs", "1", "--max-steps", "4096", "--record", record)
    assert len(longest["steps"]) == 4096
    twice = report(pool, "--replay", longest["lastReplayToken"], "--twice")
    assert twice["steps"] == longest["steps"]
    assert twice == report(pool, "--replay-record", record, "--twice")
    large = str(2**64 - 1)
    assert report(pool, "--seed", large, "--runs", "1", "--record", record)["seed"] == int(large)
    assert report(pool, "--replay-record", record)["seed"] == int(large)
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


def trace_boundaries(model, tmp):
    trace = tmp / "bounds.jsonl"
    record = tmp / "bounds.json"
    html = tmp / "bounds.html"
    args = [model, "--trace", trace]
    begin, rollback = b'{"action":"begin"}', b'{"action":"rollback"}'
    init = b'{"init":true}'
    raw = init + b'\r\n \r\n' + begin + b'\n' + rollback
    trace.write_bytes(raw)
    summary = "sqlite-tx trace pass (2 steps validated, 3 records)\n"
    assert invoke(*args) == summary
    detailed = report(*args)
    assert [s["line"] for s in detailed["steps"]] == [3, 4]
    assert invoke(*args, "--record", record) == summary
    assert json.loads(record.read_text()) == detailed
    assert invoke(*args, "--html", html) == summary
    assert html.read_text().count("<details") == 2
    for flag in ("--record", "--html"):
        invoke(*args, flag, trace, codes=(3,), error="choose separate trace and report paths")
        assert trace.read_bytes() == raw

    # Alias collisions are checked by file identity and lexical path fallback.
    alias_dir = tmp / "aliases"
    out_dir = alias_dir / "out"
    out_dir.mkdir(parents=True)
    real_trace = alias_dir / "trace.jsonl"
    real_trace.write_bytes(raw)
    aliases = [str(alias_dir) + "/./trace.jsonl", str(out_dir) + "/../trace.jsonl"]
    rel_trace = os.path.relpath(real_trace, ROOT)
    if rel_trace != str(real_trace):
        aliases.append(rel_trace)
    for alias in aliases:
        for flag in ("--record", "--html"):
            invoke(model, "--trace", real_trace, flag, alias, codes=(3,),
                   error="choose separate trace and report paths")
            assert real_trace.read_bytes() == raw
    hard = alias_dir / "trace-hard.jsonl"
    try:
        os.link(real_trace, hard)
    except OSError:
        hard = None
    if hard is not None:
        for flag in ("--record", "--html"):
            invoke(model, "--trace", real_trace, flag, hard, codes=(3,),
                   error="choose separate trace and report paths")
            assert real_trace.read_bytes() == raw and hard.read_bytes() == raw
    sym = alias_dir / "trace-link.jsonl"
    try:
        os.symlink(real_trace.name, sym)
    except OSError:
        sym = None
    if sym is not None:
        for flag in ("--record", "--html"):
            invoke(model, "--trace", real_trace, flag, sym, codes=(3,),
                   error="choose separate trace and report paths")
            assert real_trace.read_bytes() == raw
    out_a = out_dir / "result.json"
    lexical_out = str(out_dir) + "/./result.json"
    invoke(model, "--trace", real_trace, "--record", out_a, "--html", lexical_out,
           codes=(3,), error="choose separate report paths")
    assert not out_a.exists()
    link_dir = alias_dir / "out-link"
    try:
        os.symlink(out_dir.name, link_dir, target_is_directory=True)
    except OSError:
        link_dir = None
    if link_dir is not None:
        invoke(model, "--trace", real_trace, "--record", out_a,
               "--html", link_dir / "result.json", codes=(3,),
               error="choose separate report paths")
        assert not out_a.exists()
    existing = out_dir / "existing.json"
    existing.write_bytes(b"keep")
    other = out_dir / "other.html"
    linked = False
    try:
        os.link(existing, other)
        linked = True
    except OSError:
        try:
            os.symlink(existing.name, other)
            linked = True
        except OSError:
            pass
    if linked:
        invoke(model, "--trace", real_trace, "--record", existing, "--html", other,
               codes=(3,), error="choose separate report paths")
        assert existing.read_bytes() == b"keep"
    invoke(model, "--bfs", "--record", out_a, "--html", lexical_out,
           codes=(3,), error="choose separate report paths")
    invoke(model, "--bfs", "--record", out_a, "--save-trace", lexical_out,
           codes=(3,), error="choose separate report paths")
    assert not out_a.exists()
    if link_dir is not None:
        invoke(model, "--bfs", "--html", out_a, "--save-trace", link_dir / "result.json",
               codes=(3,), error="choose separate report paths")
        assert not out_a.exists()

    for data, error in (
        (b"", "trace file contains no records"),
        (b"\t \r\n\n\r", "trace file contains no records"),
        (b"\r\n\n {", "line 3: invalid JSONL record: expected JSON string"),
        (b'{"action":"begin","action":"commit"}', "line 1: invalid JSONL record: duplicate JSON object key"),
        (b"[]", "line 1: expected a JSON object"),
        (b'{"init":0}', "line 1: `init` must be a boolean"),
        (b'{"init":true,"action":"begin"}', "line 1: `init` record must not also contain `action`"),
        (begin + b"\n" + init, "line 2: `init` record must appear once before action steps"),
        (init + b"\n\n" + init, "line 3: `init` record must appear once before action steps"),
        (b'{"state":{}}', "line 1: missing required string field `action`"),
        (b'{"action":0}', "line 1: `action` must be a string"),
        (b'{"action":""}', "line 1: `action` must not be empty"),
        (b'{"action":"begin","state":null}', "line 1: `state` must be a JSON object"),
        (b'{"init":true,"state":1}', "line 1: `state` must be a JSON object"),
    ):
        trace.write_bytes(data)
        for opts in ([], ["--json"]):
            invoke(*args, *opts, codes=(3,), error=error)

    for data, line, steps, records, reason in (
        (begin + b"\r\n\r\n" + begin, 3, 1, 2, "action `begin` is not enabled in current state"),
        (b'\n{"action":"begin","state":{"in_tx":false}}\r\n', 2, 0, 1,
         "state field `in_tx` diverged after `begin` (expected true, got false)"),
        (b'{"init":true,"state":{"closed":true}}', 1, 0, 1,
         "initial state field `closed` diverged (expected false, got true)"),
    ):
        trace.write_bytes(data)
        message = f"line {line}: {reason}"
        assert invoke(*args, codes=(1,)) == (
            f"sqlite-tx trace fail ({steps} steps validated, {records} records)\n{message}\n")
        result = report(*args, code=1)
        assert result["failure"]["message"] == message
        assert (result["failure"]["line"], result["failure"]["stepIndex"]) == (line, steps)

    # The limit counts physical lines, even after an early divergence.
    for ending in (b"", b"\n"):
        trace.write_bytes(b"\n" * 999_999 + init + ending)
        assert invoke(*args) == "sqlite-tx trace pass (0 steps validated, 1 records)\n"
    for data in (b"\n" * 1_000_000 + init, rollback + b"\n" * 1_000_001):
        trace.write_bytes(data)
        invoke(*args, codes=(3,), error="trace exceeds 1,000,000 lines")
    padded = init.ljust(1 << 20)
    for ending in (b"\n", b"\r\n", b"\r", b""):
        trace.write_bytes(padded + ending)
        invoke(*args)
        trace.write_bytes(b"\n" + padded + b" " + ending)
        invoke(*args, codes=(3,), error="line 2: exceeds 1 MiB limit")
    # Root object, init flag, data array and 16,381 array elements.
    prefix = b'{"init":true,"data":[' + b"0," * 16_380
    trace.write_bytes(prefix + b"0]}")
    invoke(*args)
    trace.write_bytes(prefix + b"0,0]}")
    invoke(*args, codes=(3,), error="line 1: invalid JSONL record: JSON node limit exceeded")
    with trace.open("wb") as f:
        f.truncate((64 << 20) + 1)
    invoke(*args, codes=(3,), error=f"cannot read trace {trace}: file exceeds max_bytes limit")

    # A summary has no timeline and must not hit the detailed report limit.
    trace.write_bytes((begin + b"\n" + rollback + b"\n") * 50_000)
    assert invoke(*args) == "sqlite-tx trace pass (100000 steps validated, 100000 records)\n"
    invoke(*args, "--json", codes=(3,), error="trace report exceeds 16 MiB")
    large_html = tmp / "large.html"
    invoke(*args, "--html", large_html, codes=(3,), error="HTML report exceeds 16 MiB")
    assert not large_html.exists()


def offline_state_models(sqlite_tx, quic_conn, tmp):
    # 1. SQLite transaction & rollback-journal StateModel
    sql1 = report(sqlite_tx, "--bfs", "--check-deadlock", "--jobs", "1")
    sql4 = report(sqlite_tx, "--bfs", "--check-deadlock", "--jobs", "4")
    assert sql1["operation"] == "bfs" and sql1["status"] == "pass"
    assert sql1["statesVisited"] == 45 and sql1["transitionsExplored"] == 169
    assert sql1["terminalStates"] == 6 and sql1["maxDepthReached"] == 7
    assert sql4["statesVisited"] == sql1["statesVisited"]
    assert sql4["transitionsExplored"] == sql1["transitionsExplored"]
    assert sql4["terminalStates"] == sql1["terminalStates"]
    via_cli = report(SWEAT, "test", "--simulate", "examples/sim-sqlite-tx", "--bfs", "--check-deadlock")
    assert via_cli == sql1

    sql_rec, sql_html, sql_saved = tmp / "sqlite-bug.json", tmp / "sqlite-bug.html", tmp / "sqlite-bug.jsonl"
    sql_bug = report(sqlite_tx, "--bfs", "--plant-bug", "--jobs", "4",
                     "--record", sql_rec, "--html", sql_html, "--save-trace", sql_saved, code=1)
    assert json.loads(sql_rec.read_text()) == sql_bug
    assert sql_bug["status"] == "fail" and sql_bug["failure"]["kind"] == "invariant"
    assert sql_bug["failure"]["shortestSteps"] == 3
    assert [s["step"]["op"] for s in sql_bug["steps"]] == ["begin", "put_a_10", "rollback"]
    page = sql_html.read_text()
    assert page.count("<details") == 3 and "<script" not in page and "uncommitted write" in page
    # Replaying the saved BFS counterexample against --fixed catches the exact faulty field,
    # while replaying against --plant-bug reproduces the invariant violation.
    replay_fixed = report(sqlite_tx, "--fixed", "--trace", sql_saved, "--strict-state", code=1)
    assert replay_fixed["failure"]["kind"] == "state_mismatch" and replay_fixed["failure"]["line"] == 4
    assert (replay_fixed["failure"]["field"], replay_fixed["failure"]["expected"],
            replay_fixed["failure"]["actual"]) == ("visible_a", "0", "10")
    replay_bug = report(sqlite_tx, "--plant-bug", "--trace", sql_saved, "--strict-state", code=1)
    assert replay_bug["failure"]["kind"] == "invariant_violation" and replay_bug["failure"]["line"] == 4

    lim_s = report(sqlite_tx, "--bfs", "--max-states", "10", code=2)
    assert lim_s["status"] == "incomplete" and lim_s["truncatedBy"] == "max_states" and lim_s["statesVisited"] == 10
    lim_d = report(sqlite_tx, "--bfs", "--max-depth", "2", code=2)
    assert lim_d["status"] == "incomplete" and lim_d["truncatedBy"] == "max_depth"

    # Live std.sqlite trace emission + strict validation
    sql_trace = tmp / "sqlite-live.jsonl"
    invoke(sqlite_tx, "--emit-trace", sql_trace)
    tr_html = tmp / "sqlite-trace.html"
    tr_ok = report(SWEAT, "test", "--simulate", "examples/sim-sqlite-tx",
                   "--trace", sql_trace, "--strict-state", "--html", tr_html)
    assert tr_ok["operation"] == "trace" and tr_ok["status"] == "pass"
    assert tr_ok["stepsValidated"] == 17 and tr_ok["initChecked"] is True
    assert "<script" not in tr_html.read_text() and "Trace Validation" in tr_html.read_text()

    # Trace divergence: state field mismatch
    lines = sql_trace.read_text().splitlines()
    mutated = list(lines)
    mutated[2] = mutated[2].replace('"visible_a":10', '"visible_a":999')
    drift_path = tmp / "sqlite-drift.jsonl"
    drift_path.write_text("\n".join(mutated) + "\n")
    tr_drift = report(sqlite_tx, "--trace", drift_path, code=1)
    assert tr_drift["status"] == "fail" and tr_drift["failure"]["kind"] == "state_mismatch"
    assert (tr_drift["failure"]["line"], tr_drift["failure"]["field"],
            tr_drift["failure"]["expected"], tr_drift["failure"]["actual"]) == (3, "visible_a", "10", "999")

    # Trace divergence: disabled action
    dis_path = tmp / "sqlite-disabled.jsonl"
    dis_path.write_text('{"action":"commit"}\n')
    tr_dis = report(sqlite_tx, "--trace", dis_path, code=1)
    assert tr_dis["failure"]["kind"] == "disabled_action" and tr_dis["failure"]["line"] == 1
    assert "begin" in tr_dis["failure"]["allowedActions"]

    # Strict mode rejects subset state
    sub_path = tmp / "sqlite-subset.jsonl"
    sub_path.write_text('{"action":"begin","state":{"in_tx":true}}\n')
    assert report(sqlite_tx, "--trace", sub_path)["status"] == "pass"
    tr_strict = report(sqlite_tx, "--trace", sub_path, "--strict-state", code=1)
    assert tr_strict["failure"]["kind"] == "state_mismatch" and tr_strict["failure"]["actual"] == "<missing>"

    trace_boundaries(sqlite_tx, tmp)
    for bad_args in (["--trace", sql_trace, "--bfs"], ["--strict-state"], ["--jobs", "0"], ["--jobs", "65"],
                     ["--max-states", "0"], ["--plant-bug", "--fixed"], ["--record", sql_rec, "--html", sql_rec]):
        invoke(sqlite_tx, *bad_args, codes=(3,))

    # 2. QUIC connection & 1-RTT key-update StateModel
    q1 = report(quic_conn, "--bfs", "--check-deadlock", "--jobs", "1")
    q4 = report(quic_conn, "--bfs", "--check-deadlock", "--jobs", "4")
    assert q1["status"] == "pass" and q1["statesVisited"] == 151 and q1["transitionsExplored"] == 292
    assert q1["terminalStates"] == 36
    assert q4["statesVisited"] == q1["statesVisited"] and q4["transitionsExplored"] == q1["transitionsExplored"]

    q_bug = report(quic_conn, "--bfs", "--plant-bug", "--jobs", "4", code=1)
    assert q_bug["failure"]["kind"] == "invariant" and q_bug["failure"]["shortestSteps"] == 3
    assert [s["step"]["op"] for s in q_bug["steps"]] == ["complete_handshake", "confirm_handshake", "initiate_key_update"]

    q_trace = tmp / "quic-live.jsonl"
    invoke(quic_conn, "--emit-trace", q_trace)
    q_ok = report(quic_conn, "--trace", q_trace, "--strict-state")
    assert q_ok["status"] == "pass" and q_ok["stepsValidated"] == 10 and q_ok["initChecked"] is True

    qlines = q_trace.read_text().splitlines()
    qmut = list(qlines)
    qmut[6] = qmut[6].replace('"key_phase":true', '"key_phase":false')
    qdrift = tmp / "quic-drift.jsonl"
    qdrift.write_text("\n".join(qmut) + "\n")
    q_fail = report(quic_conn, "--trace", qdrift, code=1)
    assert q_fail["failure"]["kind"] == "state_mismatch" and q_fail["failure"]["line"] == 7
    assert (q_fail["failure"]["field"], q_fail["failure"]["expected"], q_fail["failure"]["actual"]) == ("key_phase", "true", "false")
    print("StateModel BFS, parallel worker parity, deadlock detection, and live SQLite/QUIC trace validation passed")


def auto_discovery(sqlite_bin, tmp):
    """Plain `sweat test` runs bounded auto-discovered simulation models."""
    import shutil

    def copy_model(example, dest, mutate=None):
        shutil.copytree(ROOT / "examples" / example, dest,
                        ignore=shutil.ignore_patterns(".sweat"))
        manifest = dest / "sweat.json"
        data = json.loads(manifest.read_text())
        if "simulation" in data.get("dependencies", {}):
            data["dependencies"]["simulation"]["path"] = str(ROOT / "packages/simulation")
            manifest.write_text(json.dumps(data))
        if mutate is not None:
            program = dest / "src/main.swt"
            source = program.read_text()
            mutated = mutate(source)
            assert mutated != source
            program.write_text(mutated)
        return dest

    def simulations(summary):
        return summary.get("simulations", [])

    # (a) Directory runs auto-discover both entry styles and pass.
    counter = report(SWEAT, "test", "examples/sim-counter")
    assert len(simulations(counter)) == 1, counter
    entry = simulations(counter)[0]
    assert (entry["name"], entry["package"], entry["entry"], entry["status"]) == \
        ("sim_counter::simulation", "sim_counter", "runner", "pass"), entry
    assert (entry["runs"], entry["passed"], entry["totalSteps"]) == (6, 6, 24), entry
    human = invoke(SWEAT, "test", "examples/sim-counter")
    assert "simulation sim_counter pass" in human, human

    sqlite = report(SWEAT, "test", "examples/sim-sqlite-tx")
    assert len(simulations(sqlite)) == 1, sqlite
    entry = simulations(sqlite)[0]
    assert (entry["entry"], entry["status"], entry["statesVisited"]) == ("bfs", "pass", 45), entry
    assert entry["maxStates"] == 10000 and entry["truncatedBy"] is None, entry

    # (a) Workspace runs discover model members; --affected skips unchanged ones.
    ws = tmp / "ws"
    copy_model("sim-counter", ws / "counter")
    shutil.copytree(ROOT / "examples/hello", ws / "hello",
                    ignore=shutil.ignore_patterns(".sweat"))
    (ws / "sweat.json").write_text(json.dumps({"workspace": {"members": ["counter", "hello"]}}))
    workspace = report(SWEAT, "test", ws, "--workspace")
    assert [e["package"] for e in simulations(workspace)] == ["sim_counter"], workspace
    assert simulations(workspace)[0]["status"] == "pass", workspace
    affected = report(SWEAT, "test", ws, "--workspace", "--affected")
    assert simulations(affected) and simulations(affected)[0].get("affected") is True, affected
    affected = report(SWEAT, "test", ws, "--workspace", "--affected")
    assert simulations(affected) == [] and affected["ok"] is True, affected

    # (b) A model whose invariant fails unplanted fails the plain run with a trace.
    def break_rollback(source):
        assert source.count("if !s.planted {") == 1
        return source.replace("if !s.planted {", "if false {")

    buggy = copy_model("sim-sqlite-tx", tmp / "buggy-sqlite", break_rollback)
    failed = report(SWEAT, "test", buggy, code=1)
    assert failed["ok"] is False and len(simulations(failed)) == 1, failed
    entry = simulations(failed)[0]
    assert entry["status"] == "fail" and entry["entry"] == "bfs", entry
    assert entry["failure"]["name"] == "uncommitted write escaped outside transaction", entry
    assert [s["step"]["op"] for s in entry["failure"]["steps"]] == \
        ["begin", "put_a_10", "rollback"], entry
    human = invoke(SWEAT, "test", buggy, codes=(1,))
    assert "simulation sim_sqlite_tx FAIL" in human, human
    assert "uncommitted write escaped outside transaction" in human, human
    assert "begin -> put_a_10 -> rollback" in human, human
    # --no-simulate is the opt-out: the same broken package then passes plain tests.
    opted_out = report(SWEAT, "test", buggy, "--no-simulate")
    assert opted_out["ok"] is True and simulations(opted_out) == [], opted_out

    # (c) A tiny budget reports distinct non-failing `bounded` status.
    tiny = report(SWEAT, "test", "examples/sim-sqlite-tx", "--sim-max-states", "5")
    assert tiny["ok"] is True and len(simulations(tiny)) == 1, tiny
    entry = simulations(tiny)[0]
    assert (entry["status"], entry["statesVisited"], entry["maxStates"]) == ("bounded", 5, 5), entry
    assert entry["truncatedBy"] == "max_states", entry
    human = invoke(SWEAT, "test", "examples/sim-sqlite-tx", "--sim-max-states", "5")
    assert "simulation sim_sqlite_tx bounded" in human and "5" in human, human

    # (d) Packages without a simulation dependency are unaffected.
    plain = report(SWEAT, "test", "examples/hello")
    assert "simulations" not in plain, plain

    # Single-file runs without package context behave exactly as before.
    single = tmp / "single.swt"
    single.write_text('test "single" { assert 1 + 1 == 2 }\n')
    summary = report(SWEAT, "test", single)
    assert summary["passed"] == 1 and "simulations" not in summary, summary

    # (e) Explicit --simulate keeps its previous report shape exactly.
    explicit = report(SWEAT, "test", "--simulate", "examples/sim-sqlite-tx", "--bfs")
    assert explicit == report(sqlite_bin, "--bfs")
    assert explicit["maxStates"] == 100000 and explicit["statesVisited"] == 45, explicit
    print("Auto-discovered bounded simulation in plain test runs passed")


def external_tools_state_model(model, tmp):
    import shutil
    qemu = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")
    assert qemu and shutil.which("valgrind"), "need qemu-aarch64 and valgrind"
    arm, instrumented = model.with_suffix(".arm"), model.with_suffix(".vg")
    build = [SWEAT, "build", f"examples/sim-{model.name}", "--release", "--no-cache"]
    invoke(*build, "--target", "aarch64", "-o", arm)
    invoke(*build, "--valgrind", "--hardened", "-o", instrumented)

    ref_pass = report(model, "--bfs", "--check-deadlock", "--jobs", "4")
    assert report(qemu, arm, "--bfs", "--check-deadlock", "--jobs", "4") == ref_pass
    ref_bug = report(model, "--bfs", "--plant-bug", code=1)
    assert report(qemu, arm, "--bfs", "--plant-bug", code=1) == ref_bug

    trace_path = tmp / f"{model.name}-native.jsonl"
    invoke(model, "--emit-trace", trace_path)
    ref_trace = report(model, "--trace", trace_path, "--strict-state")
    assert report(qemu, arm, "--trace", trace_path, "--strict-state") == ref_trace

    for suffix, args, code in (("bfs", ["--bfs", "--check-deadlock", "--jobs", "4"], 0),
                               ("bug", ["--bfs", "--plant-bug", "--html", tmp / f"{model.name}-vg.html"], 1),
                               ("trace", ["--trace", trace_path, "--strict-state"], 0)):
        log = tmp / f"{model.name}-{suffix}.memcheck"
        checked = report("valgrind", "--leak-check=full", "--error-exitcode=97", f"--log-file={log}",
                         instrumented, *args, code=code)
        assert checked["status"] in ("pass", "fail")
        assert "in use at exit: 0 bytes in 0 blocks" in log.read_text(), log.read_text()
        assert "ERROR SUMMARY: 0 errors" in log.read_text(), log.read_text()

    invoke("valgrind", "--tool=helgrind", "--error-exitcode=97", instrumented, "--bfs", "--check-deadlock", "--jobs", "4")
    print(f"{model.name} passed cross-architecture, Valgrind memcheck and Helgrind BFS checks")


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
        state_models = [tmp / "sqlite-tx", tmp / "quic-conn"]
        for model in models + state_models:
            invoke(SWEAT, "build", f"examples/sim-{model.name}", "--no-cache", "--release", "-o", model)
        if args.tear:
            assert invoke(args.tear, "--version").strip() == "tear 0.3.1"
            for model in models:
                differential(args.tear, model)
        else:
            offline(*models, tmp)
            offline_state_models(*state_models, tmp)
        auto_discovery(state_models[0], tmp)
        if args.native_tools:
            for model in models:
                external_tools(model)
            for model in state_models:
                external_tools_state_model(model, tmp)
