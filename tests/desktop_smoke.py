"""Exercise the same SDK workloads on each native Linux, macOS and Windows host."""
import hashlib
import zlib
import platform
import os
import sqlite3
from http.server import BaseHTTPRequestHandler, HTTPServer
from threading import Thread
import json
from contextlib import chdir
import shutil
from pathlib import Path
import subprocess
import sys
import tempfile

from test_static_reflection import PROGRAM as REFLECTION
from test_generated_inputs import ASSET, CARD, DDL, QUERY, MAIN
from test_agent_workflows import SOURCE as QUERY_SOURCE
from test_dot_f32 import SOURCE as DOT_SOURCE, expected_lines
from test_frame_lifetime import DEFER_CASES
from test_operator_chains import sum_program
from test_relay_transport import exercise as exercise_ws


PDF = """module pdf_sample
use std.pdf (PdfWriter, PdfPage)
use std.fs (write_string)
fn main() io fails String {
  var p = PdfPage.letter()
  var points: List[(F64, F64)] = List.empty()
  points.push((10.0, 10.0))
  points.push((40.0, 20.0))
  p.set_stroke_alpha(0.5)?
  p.draw_polyline(points)?
  p.link(10.0, 10.0, 30.0, 10.0, "https://sweat.sh/a(b)")?
  var w = PdfWriter.new()
  w.add_page(p)
  let data = w.finish()?
  write_string("sample.pdf", data.as_string()) else { fail "write failed" }
}
"""


def invoke(*argv, stdin=b"", status=0, binary=False, env=None, return_stderr=False):
    run_env = None if env is None else {**os.environ, **env}
    result = subprocess.run(argv, input=stdin, capture_output=True, timeout=75, env=run_env)
    out = result.stdout.decode("utf-8", "replace").strip()
    err = result.stderr.decode("utf-8", "replace").strip()
    print(Path(argv[0]).name, *argv[1:], result.returncode, "" if binary else out[:95], err[:140])
    if result.returncode != status:
        raise RuntimeError((argv, result.returncode, out[:500], err[:500]))
    if return_stderr:
        return (result.stdout if binary else out, err)
    return result.stdout if binary else out


def check(root):
    windows = sys.platform == "win32"
    linux = sys.platform == "linux"
    ext = ".exe" if windows else ""
    tools = root / "bin"
    exercised = set()

    def run(executable, *args, **kwargs):
        path = Path(executable)
        if path.parent == tools and args not in (("--version",), ("--help",)):
            exercised.add(path.stem)
        return invoke(executable, *args, **kwargs)

    compiler = tools / ("sweat" + ext)
    version = json.loads((root / "compiler/sweat.json").read_text())["version"]
    assert run(compiler, "--version").split()[1] == version
    manifest = json.loads((root / "docs/agent/mcp.json").read_text())
    for binary in sorted(tools.iterdir()):
        if sys.platform == "darwin":
            run("codesign", "--verify", binary)
        if binary.stem.startswith("s") and not binary.stem.startswith(("sweat", "swt_", "spirv-")):
            assert binary.stem in run(binary, "--version")
    host = "windows-x64" if windows else "macos-aarch64"
    if linux:
        host = platform.machine() + "-linux"
    assert json.loads(run(compiler, "doctor", "--json"))["host"] == host
    for tool in ("gen-agent-dict", "gen-unicode", "gen-tables", "swt_to_stdlib"):
        run(tools / (tool + ext), "--help")

    def mcp(*cmd, name, arguments, env=None):
        requests = [
            ("initialize", {}),
            ("tools/list", {}),
            ("tools/call", {"name": name, "arguments": arguments}),
        ]
        stdin = "".join(
            json.dumps(dict(jsonrpc="2.0", id=i, method=method, params=params)) + "\n"
            for i, (method, params) in enumerate(requests, 1)
        ).encode()
        init, tools_list, reply = [json.loads(line)["result"] for line in run(*cmd, stdin=stdin, env=env).splitlines()]
        assert init["serverInfo"]["version"] == version
        names = {entry["name"] for entry in tools_list["tools"]}
        assert len(names) == len(tools_list["tools"])
        assert names == set(manifest["compiler_tools" if len(cmd) == 2 else "tools"])
        assert name in names and not reply.get("isError"), reply
        return reply["content"][0]["text"]

    server = tools / ("sweat-mcp" + ext)
    onboarding = json.loads(mcp(server, name="sweat_onboarding", arguments={}))
    assert onboarding["ok"] and onboarding["compiler"]["available"], onboarding
    assert onboarding["server"]["visibleTools"] == len(manifest["tools"])
    assert onboarding["server"]["resourceCount"] == len(manifest["resources"])
    assert set(onboarding["sdk"]["available"]) == {item.stem for item in tools.iterdir()}
    smoke = next(call for call in onboarding["nextCalls"] if call["tool"] == "sweat_check")
    assert json.loads(mcp(server, name=smoke["tool"], arguments=smoke["arguments"]))["ok"]

    # Run the documented first project in a fresh workspace using the
    # extracted SDK. The default gate must discover both tests without
    # executing any code from the project.
    def call(tool, **arguments):
        if windows and arguments:
            return run(server, "--call", tool, "-", stdin=json.dumps(arguments).encode() + b"\r\n",
                       env={"SWEAT_MCP_EXEC": "0"})
        return run(server, "--call", tool, json.dumps(arguments), env={"SWEAT_MCP_EXEC": "0"})

    assert json.loads(call("sweat_onboarding"))["compiler"]["available"]
    call("sweat_init", path="agent_demo", template="cli")
    assert Path("agent_demo/sweat.json").is_file()
    assert json.loads(call("sweat_check", path="agent_demo"))["ok"]
    preview = json.loads(call("sweat_build", path="agent_demo"))
    assert preview["ok"] and preview["bytes"] > 0 and preview["output"] is None
    gate = json.loads(call("sweat_gate", path="agent_demo"))
    discovery = gate["stages"]["test"]
    assert gate["ok"] and discovery["executed"] is False and discovery["discovered"] == 2, gate
    Path(".sweat-version").write_text(version + "\n")
    assert run(compiler, "--version").split()[1] == version
    Path(".sweat-version").unlink()
    assert len(json.loads(run(compiler, "skills", "list", "--json"))["skills"]) == 5
    run(compiler, "skills", "add", "sweat")
    run(compiler, "skills", "update")
    assert Path(".agents/skills/sweat/SKILL.md").is_file()
    run(compiler, "skills", "remove", "sweat")
    Path("probe.swt").write_bytes(QUERY_SOURCE.encode())
    position = dict(path="probe.swt", line=2, character=23)
    for tool in ("sweat_symbol_at", "sweat_references", "sweat_rename"):
        options = dict(position, new_name="doubled") if tool == "sweat_rename" else position
        assert json.loads(mcp(server, name=tool, arguments=options))
    assert json.loads(mcp(server, name="sweat_ast", arguments={"path": "probe.swt"}))["nodes"]
    affected = json.loads(mcp(server, name="sweat_impact", arguments=dict(path="probe.swt", symbol="twice")))
    assert affected["matched"] and affected["complete"] and not affected["truncated"]
    assert any(row.get("test") == "calculation" for row in affected["affected"])
    assert "sweat-motion" in mcp(server, name="sweat_skills", arguments={})
    source = json.loads(mcp(server, name="sweat_read", arguments={"path": "probe.swt"}))
    assert source["text"] == QUERY_SOURCE and source["revision"] == hashlib.sha256(QUERY_SOURCE.encode()).hexdigest()
    fragment = dict(path=source["path"], revision=source["revision"], expected="n + n", replacement="n * 2")
    preview = json.loads(mcp(server, name="sweat_edit", arguments=fragment))
    assert not preview["applied"] and Path("probe.swt").read_bytes() == QUERY_SOURCE.encode()
    applied = json.loads(mcp(server, name="sweat_edit", arguments=dict(fragment, apply=True)))
    updated = QUERY_SOURCE.replace("n + n", "n * 2")
    assert applied["applied"] and applied["path"] == "probe.swt"
    assert preview["revision"] == applied["revision"] == hashlib.sha256(updated.encode()).hexdigest()
    assert Path("probe.swt").read_bytes() == updated.encode()
    edited = dict(path="probe.swt", expected=updated, replacement=REFLECTION, apply=True)
    assert json.loads(mcp(server, name="sweat_edit", arguments=edited))["applied"]
    run(compiler, "run", "probe.swt", "--human")
    shutil.copyfile(root / "tests/fixtures/fixed_stack.swt", "fixed_stack.swt")
    run(compiler, "run", "fixed_stack.swt", "--release", "--human")
    Path("chains.swt").write_text(sum_program(128))
    run(compiler, "run", "chains.swt", "--human")
    for name, source, expected in DEFER_CASES:
        path = Path(name + ".swt")
        path.write_bytes(source.encode())
        for mode in ("--release", "--no-opt"):
            out = run(compiler, "run", path, mode, "--no-cache", "--verify-codegen", "--human", binary=True)
            assert out == expected.encode(), (name, mode, out)
    assert run(compiler, "run", root / "tests/concurrency/pqc_startup.swt", "--release", "--human") == "stress ok"
    relay = Path("relay-transport" + ext).resolve()
    run(compiler, "build", root / "tests/fixtures/relay_transport.swt", "--release", "--human", "-o", relay)
    exercise_ws(Path.cwd(), [relay])
    assert run(compiler, "run", root / "tests/fixtures/sqlite_worker.swt", "--release", "--human") == "SQLITE_WORKER_OK"
    snapshots = Path("sqlite-snapshots" + ext).resolve()
    run(compiler, "build", root / "tests/fixtures/sqlite_snapshots.swt", "--release", "--human", "-o", snapshots)
    assert run(snapshots) == "SQLITE_SNAPSHOTS_OK"
    db = sqlite3.connect("snapshots.sqlite", isolation_level=None, timeout=0)
    try:
        assert db.execute("SELECT n FROM items").fetchall() == [(5,)]
        for mode in ("delete", "wal"):
            assert db.execute("PRAGMA journal_mode=" + mode).fetchone() == (mode,)
            db.executescript("BEGIN IMMEDIATE; UPDATE items SET n=0")
            assert run(snapshots, "locked") == "SQLITE_SNAPSHOTS_OK"
            db.rollback()
        db.executescript("UPDATE items SET n=6; BEGIN")
        assert db.execute("SELECT n FROM items").fetchall() == [(6,)]
        assert run(snapshots, "wal") == "SQLITE_SNAPSHOTS_OK"
        assert db.execute("SELECT n FROM items").fetchall() == [(6,)]
        db.commit()
        assert db.execute("SELECT n FROM items").fetchall() == [(7,)]
        assert db.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone() == (0, 0, 0)
        assert db.execute("PRAGMA integrity_check").fetchone() == ("ok",)
    finally:
        db.close()
    # Last-close WAL checkpoints can change just the second page. Compare
    # independent read-only processes even when the filesystem times match.
    def cold_revision(n):
        assert not Path("snapshots.sqlite-wal").exists()
        os.utime("snapshots.sqlite", (946684800, 946684800))
        row, token, ok = run(snapshots, "revision").split()
        assert row == str(n) and token.isdigit() and ok == "SQLITE_SNAPSHOTS_OK"
        return token

    before = cold_revision(7)
    db = sqlite3.connect("snapshots.sqlite", isolation_level=None)
    try:
        db.execute("UPDATE items SET n=8")
    finally:
        db.close()
    assert before != cold_revision(8) == cold_revision(8)

    # Restore a disconnected image with committed frames but no usable
    # index. The first read-only opener must recover privately, even on
    # hosts where byte-range lock queries require a probe.
    main = Path("snapshots.sqlite")
    wal = Path("snapshots.sqlite-wal")
    shm = Path("snapshots.sqlite-shm")
    original = main.read_bytes()
    db = sqlite3.connect(main, isolation_level=None)
    try:
        db.execute("PRAGMA wal_autocheckpoint=0")
        db.execute("UPDATE items SET n=9")
        log = wal.read_bytes()
        expected = run(snapshots, "revision")
        assert expected.split()[0] == "9"
        # Force stock SQLite to restart the WAL and spill uncommitted
        # pages. Independent processes must still report the last commit.
        busy, frames, copied = db.execute("PRAGMA wal_checkpoint(PASSIVE)").fetchone()
        assert busy == 0 and frames == copied > 0
        db.executescript("PRAGMA cache_size=4; PRAGMA cache_spill=ON; BEGIN IMMEDIATE;"
                         "UPDATE items SET n=10; INSERT INTO items VALUES(2,zeroblob(1000000))")
        spilled = wal.read_bytes()
        assert len(spilled) > len(log) and spilled[16:24] != log[16:24]
        assert run(snapshots, "revision") == expected
        db.rollback()
        assert run(snapshots, "revision") == expected
    finally:
        db.close()
    main.write_bytes(original)
    wal.write_bytes(log)
    shm.write_bytes(bytes(32768))
    assert run(snapshots, "revision") == expected
    assert shm.read_bytes() == bytes(32768) and wal.read_bytes() == log
    if sys.platform == "darwin":
        run(compiler, "run", root / "tests/fixtures/desktop_heap.swt", "--human")
    Path("pdf_sample.swt").write_bytes(PDF.encode())
    run(compiler, "run", "pdf_sample.swt", "--human")
    pdf = Path("sample.pdf").read_bytes()
    assert b"/Subtype /Link" in pdf and b"https://sweat.sh/a(b)".hex().upper().encode() in pdf
    ops = zlib.decompress(pdf.split(b"\nstream\n", 1)[1])
    assert b"/SA50 gs" in ops and b"10 10 m 40 20 l S Q" in ops
    Path("embed.swt").write_bytes(ASSET.encode())
    Path("words").write_bytes(b"embedded")
    Path("asset.bin").write_bytes(b"\xff\0embedded_payload!" * 128)
    Path("unused").write_bytes(b"unused_asset_sentinel")
    assert run(compiler, "run", "embed.swt", "--human").splitlines() == ["embedded"] * 2
    generated = Path("generated")
    generated.mkdir()
    (generated / "sweat.json").write_text('{"name":"demo","src":"src","version":"0.0.0"}')
    (generated / "src").mkdir()
    (generated / "src/schema.sql").write_text(DDL)
    (generated / "src/main.swt").write_bytes(MAIN.encode())
    Path("card.html").write_text(CARD)
    Path("find.sql").write_text(QUERY)
    run(compiler, "generate", "html", "card.html", "--module", "demo.card", "-o", "generated/src/card.swt")
    run(compiler, "generate", "sql", "find.sql", "--schema", "generated/src/schema.sql",
        "--module", "demo.user", "-o", "generated/src/user.swt")
    assert run(compiler, "run", generated, "--human") == "<h1>&lt;&amp;&gt;</h1> 1"

    guide = mcp(tools / ("sweat-mcp" + ext), name="sweat_guide", arguments={})
    assert "Sweat" in guide
    outline = mcp(compiler, "mcp", name="sweat/outline", arguments={"path": "examples/hello"})
    assert any(mod["module"] == "hello.main" for mod in json.loads(outline)["modules"])
    sdk = mcp(tools / ("sweat-mcp" + ext), name="sweat_tools", arguments={"available_only": True})
    catalog = mcp(tools / ("sweat-mcp" + ext), name="sweat_tools", arguments={})
    for listing in (catalog, sdk):
        assert sorted(item["name"] for item in json.loads(listing)["tools"]) == sorted(item.stem for item in tools.iterdir())
    if windows:
        run(compiler, "build", "examples/hello", "--link-c", "--no-cache", "-o", "linked.exe")
        assert run(Path("linked.exe").resolve()) == "Hello, world!"
        run(compiler, "build", "examples/hello", "-lfoo", status=2)
        job = Path("owned job.exe").resolve()
        run(compiler, "build", root / "tests/fixtures/windows_owned_job.swt", "--release", "--human", "-o", job)
        assert run(job) == "OWNED_JOB_OK"
        console = Path("console.exe").resolve()
        run(compiler, "build", root / "tests/fixtures/windows_console.swt", "--release", "--human", "-o", console)
        assert run(console) == "CONSOLE_OK"
        io = Path("windows-io.exe").resolve()
        run(compiler, "build", root / "tests/fixtures/windows_io.swt", "--release", "--human", "-o", io)
        assert run(io) == "WINDOWS_IO_OK"

    for name in ("sweat_check", "sweat_build"):
        reply = mcp(tools / ("sweat-mcp" + ext), name=name, arguments={"path": "examples/hello"})
        assert json.loads(reply)["ok"], reply

    targets = ["x86_64-linux", "aarch64-linux", "macos-aarch64", "windows-x64", "wasm32"]
    verified = json.loads(mcp(tools / ("sweat-mcp" + ext), name="sweat_verify",
                              arguments={"path": "examples/hello", "targets": targets}))
    assert verified["ok"] and verified["passed"] == len(targets), verified
    assert [item["target"] for item in verified["results"]] == targets

    saved = Path("saved build" + ext)
    reply = mcp(tools / ("sweat-mcp" + ext), name="sweat_build",
                arguments={"path": "examples/hello", "output": str(saved)})
    assert json.loads(reply)["ok"] and run(saved.resolve()) == "Hello, world!"

    # Incremental build cache works on all four native hosts (including desktop).
    cached_exe = Path("cached_hello" + ext)
    _, miss_err = run(compiler, "build", "examples/hello", "--incremental", "--cache-dir", "inc-cache",
                      "-o", cached_exe, env={"SWEAT_CACHE_TRACE": "1"}, return_stderr=True)
    assert "cache hit" not in miss_err and run(cached_exe.resolve()) == "Hello, world!"
    _, hit_err = run(compiler, "build", "examples/hello", "--incremental", "--cache-dir", "inc-cache",
                     "-o", cached_exe, env={"SWEAT_CACHE_TRACE": "1"}, return_stderr=True)
    assert "cache hit" in hit_err and run(cached_exe.resolve()) == "Hello, world!"

    # Explicit-state BFS, saved counterexamples, live trace validation and sweat_simulate MCP.
    bfs_res = json.loads(mcp(server, name="sweat_simulate",
                             arguments={"path": "examples/sim-sqlite-tx", "mode": "bfs",
                                        "check_deadlock": True, "jobs": 2},
                             env={"SWEAT_MCP_EXEC": "1"}))
    assert bfs_res["status"] == "pass" and bfs_res["statesVisited"] == 45
    ce_path = Path("sqlite-ce.jsonl")
    bfs_bug = json.loads(mcp(server, name="sweat_simulate",
                             arguments={"path": "examples/sim-sqlite-tx", "mode": "bfs",
                                        "plant_bug": True, "save_trace": str(ce_path)},
                             env={"SWEAT_MCP_EXEC": "1"}))
    assert bfs_bug["status"] == "fail" and bfs_bug["failure"]["shortestSteps"] == 3 and ce_path.is_file()
    ce_replay = json.loads(mcp(server, name="sweat_simulate",
                               arguments={"path": "examples/sim-sqlite-tx", "mode": "trace",
                                          "trace_file": str(ce_path), "strict_state": True},
                               env={"SWEAT_MCP_EXEC": "1"}))
    assert ce_replay["status"] == "fail" and ce_replay["failure"]["kind"] == "state_mismatch"
    run(compiler, "test", "--simulate", "examples/sim-quic-conn", "--emit-trace", "quic-live.jsonl")
    quic_tr = json.loads(mcp(server, name="sweat_simulate",
                             arguments={"path": "examples/sim-quic-conn", "mode": "trace",
                                        "trace_file": "quic-live.jsonl", "strict_state": True},
                             env={"SWEAT_MCP_EXEC": "1"}))
    assert quic_tr["status"] == "pass" and quic_tr["stepsValidated"] == 10

    # Composite sweat_gate MCP scorecard, --check-leaks, and OSC 7501/7577 round-trip.
    gate_res = json.loads(mcp(server, name="sweat_gate",
                              arguments={"path": "examples/hello", "strict_security": True, "max_bytes": 131072},
                              env={"SWEAT_MCP_EXEC": "1"}))
    assert gate_res["ok"] and gate_res["budgetOk"] and gate_res["stages"]["test"]["checkLeaks"]
    Path("osc_smoke.swt").write_text("""@forbid(unsafe)
module osc_smoke
use std.cli (ProgramStatus, encode_osc7501, parse_osc7501, encode_osc7577, verify_osc7577)
fn main() io {
  let w = encode_osc7501(ProgramStatus.working("smoke", "Run", 50)) else panic("enc")
  let d = parse_osc7501(w) else panic("dec")
  assert d.state == "working" && d.progress == 50 && d.title == "Run"
  var av: List[String] = List.empty()
  (inout av).push("smoke")
  let r = encode_osc7577(42, 1700000000u64, av, "/tmp", b"k") else panic("enc7577")
  let v = verify_osc7577(r, b"k", 1700000005u64, 60u64) else panic("ver7577")
  assert v.pid == 42 && v.argv.len() == 1usize
}
""")
    osc_exe = Path("osc_smoke" + ext)
    run(compiler, "build", "osc_smoke.swt", "--forbid-unsafe", "-o", osc_exe)
    run(osc_exe.resolve())

    def command(name, *args, **kwargs):
        return run(tools / (name + ext), *args, **kwargs)

    # Exercise separate writable globals and the software CRC table.
    Path("globals.swt").write_text("""module globals
use std.io (println)
use std.compress (crc32)
var first: [U32; 4096]
var value: U32 = 42u32
var second: [U32; 4096]
var other: U32 = 7u32
fn main() io {
  assert first[0usize] == 0u32
  assert value == 42u32
  first[0usize] = 12u32
  first[4095usize] = 5u32
  second[0usize] = 99u32
  value += 1u32
  assert first[0usize] == 12u32 && second[0usize] == 99u32
  assert first[4095usize] == 5u32 && value == 43u32 && other == 7u32
  let data = "123456789123456789123456789123456789123456789123456789123456789123456789123456789123456789123456789123456789".as_bytes()
  println("{crc32(data)}")
}
""")
    globals_exe = Path("globals" + ext)
    run(compiler, "build", "globals.swt", "--release", "--no-cache", "-o", globals_exe)
    assert run(globals_exe.resolve()) == "501066584"

    fixture = Path("sample data")
    fixture.mkdir()
    sample = fixture / "hello.txt"
    sample.write_bytes(b"one\ntwo\n")
    # A missing UCD must fail before either generator writes partial tables.
    command("gen-tables", "--ucd", fixture, "--check", status=1)
    command("gen-unicode", "--ucd", fixture, "--out", "partial.swt", status=1)
    assert not Path("partial.swt").exists()
    assert command("gen-agent-dict", "--source", "std.io").startswith("module std.io")
    command("swt_to_stdlib", "examples/hello/src/main.swt", "hello", "--out", "embedded.swt")
    assert "sweatc.stdlib_hello" in Path("embedded.swt").read_text()
    assert command("sawk", "{print $2}", stdin=b"one two\n") == "two"
    assert command("scut", "-f", "2", stdin=b"one\ttwo\n") == "two"
    assert command("spaste", "-s", "-d,", sample) == "one,two"
    assert command("suniq", stdin=b"a\na\nb\n") == "a\nb"
    assert command("shead", "-n", "1", sample) == "one"
    assert command("ssed", "s/one/three/", sample) == "three\ntwo"
    assert command("stranslate", "a-z", "A-Z", stdin=b"abc") == "ABC"
    assert command("stranslate", "-d", "a-e", stdin=b"abcdefg\n" * 64) == ("fg\n" * 64).strip()
    assert command("syq", ".answer", stdin=b"answer: 42\n") == "42"
    assert command("scsv", "-c", "value", stdin=b"name,value\na,42\n").splitlines() == ["value", "42"]
    assert command("sbat", "-p", "--color=never", sample) == "one\ntwo"
    assert command("sfzf", "tw", stdin=b"one\ntwo\nthree\n") == "two"
    assert json.loads(command("sloc", "--json", "examples/hello"))["total"]["code"] > 0
    assert command("ssd", "-F", "one", "uno", stdin=b"one two\n") == "uno two"
    assert "<h1>Hi</h1>" in command("smd", "--html", stdin=b"# Hi\n")
    proto_file = fixture / "ping.proto"
    proto_file.write_text('syntax = "proto3"; message Ping { int32 id = 1; }\n')
    env_file = fixture / "sample.env"
    env_file.write_text("FOO=bar\n")
    assert "struct Ping" in command("sproto", proto_file)
    assert command("stoml", "get", "-r", "pkg.name", stdin=b'[pkg]\nname = "sweat"\n') == "sweat"
    assert command("ssqlite", ":memory:", "SELECT 6 * 7;") == "42"
    assert "hello" in command("sterm", "--headless", "--dump-text", stdin=b"\x1b[32mhello\x1b[0m\n")
    assert "sweat" in command("sweat-tools", "list", "--bin-dir", tools, "--json")
    assert command("senv", "get", "-f", env_file, "FOO") == "bar"
    assert command("shex", "-p", stdin=b"Hi") == "4869"
    assert command("sbase", "--base64", stdin=b"hello") == "aGVsbG8="
    jwt_tok = command("sjwt", "sign", "--alg", "HS256", "--secret", "k", "--payload", '{"sub":"u1"}')
    assert json.loads(command("sjwt", "verify", "--alg", "HS256", "--secret", "k", jwt_tok))["sub"] == "u1"
    assert command("sb3sum", stdin=b"abc").split()[0] == "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85"
    assert command("spv", "-q", sample, binary=True) == sample.read_bytes()
    assert command("stee", "copy.txt", stdin=sample.read_bytes(), binary=True) == sample.read_bytes()
    command("scmp", sample, "copy.txt")
    command("sdiff", sample, "copy.txt")
    assert command("scomm", "-12", sample, "copy.txt") == "one\ntwo"
    for codec in ("sgzip", "szstd"):
        data = bytes(range(256)) * 8
        compressed = command(codec, "-c", stdin=data, binary=True)
        assert command(codec, "-dc", stdin=compressed, binary=True) == data
    assert command("scat", sample) == "one\ntwo"
    assert command("stail", "-n", "1", sample) == "two"
    assert command("sstat", "-c", "%s", sample) == "8"
    for name in ("sls", "stree"):
        assert "hello.txt" in command(name, fixture)
    assert "hello.txt" in command("sfd", "hello", fixture)
    assert command("sdu", "-sb", sample).split()[0] == "8"
    # Compare the optimized CLI paths on real files on every SDK host.
    with tempfile.TemporaryDirectory(dir=".") as directory:
        folders = Path(directory)
        for i in range(8):
            group = folders / f"part{i}"
            group.mkdir()
            (group / "MiXeD.log").write_bytes(b"abcd")
        hits = command("sfd", "-H", "-I", "-t", "f", "-F", "ixed", folders).splitlines()
        assert len(hits) == 8 and all(hit.endswith("MiXeD.log") for hit in hits)
        assert command("sdu", "-sb", folders).split()[0] == "32"
        if sys.platform == "darwin":
            # Short directory names can produce compact Darwin records.
            # A stat walk gives the same total, so check the reduction itself.
            probe = Path("walk-probe")
            (probe / "src").mkdir(parents=True)
            shutil.copytree(root / "packages/walk", probe / "walk")
            (probe / "sweat.json").write_text(json.dumps({
                "name": "walk_probe", "src": "src", "version": "0.0.0",
                "dependencies": {"walk": {"path": "walk"}},
            }))
            (probe / "src/main.swt").write_text("""module walk_probe.main
use std.env (args)
use walk (Walker)
fn main() io fails String {
  let paths = args()
  var walker = Walker.new()
  let listing = (inout walker).logical_tree(paths[1], true)?
  assert listing.items.is_empty() && listing.dirs == 8u64
  assert listing.files == 8u64 && listing.apparent == 32u64
}
""")
            exe = probe.resolve() / "walk-check"
            run(compiler, "build", probe, "--release", "--no-cache", "--human", "-o", exe)
            run(exe, folders.resolve())
            # Give workers uneven amounts of work and different subtotals.
            # Losing a job or claiming one twice should change the total.
            for i in range(8):
                for j in range(1 << i):
                    (folders / f"part{i}" / f"file{j}").write_bytes(b"x" * (i + 1))
            expected = str(32 + sum((i + 1) * (1 << i) for i in range(8)))
            for _ in range(3):
                assert command("sdu", "-sb", folders).split()[0] == expected
            # Force individual metadata lookup for a multiply-linked file.
            (folders / "part1" / "alias").hardlink_to(folders / "part0" / "MiXeD.log")
            assert command("sdu", "-sb", folders).split()[0] == expected
    if sys.platform == "darwin":
        # Exercise the worker pool on an uneven tree, then force a
        # hard-link retry and verify no partial totals survive.
        with tempfile.TemporaryDirectory(dir=".") as directory:
            root_dir = Path(directory)
            total = 0
            for i in range(53):
                folder = root_dir / f"d{i}"
                folder.mkdir()
                for j in range(260 + i):
                    (folder / f"item{j}").touch()
                total += (folder / "data").write_bytes(b"b" * (i + 1))
            assert command("sdu", "-sb", root_dir).split()[0] == str(total)
            # Mix sparse and dense siblings with a file in the parent.
            total += (root_dir / "top").write_bytes(b"root file")
            for i in range(53, 100):
                folder = root_dir / f"d{i}"
                folder.mkdir()
                total += (folder / "data").write_bytes(b"b" * (i + 1))
            assert command("sdu", "-sb", root_dir).split()[0] == str(total)
            (root_dir / "d49" / "alias").hardlink_to(root_dir / "d3" / "data")
            assert command("sdu", "-sb", root_dir).split()[0] == str(total)
            # Verify logical_summary falls back cleanly on a file or symlink root.
            assert command("sdu", "-sb", root_dir / "top").split()[0] == "9"
            link_root = root_dir / "symroot"
            link_root.symlink_to("d0")
            assert command("sdu", "-sb", link_root).split()[0] == "2"
        # Exercise Darwin fast_paths and its transactional fallback against -j 1.
        with tempfile.TemporaryDirectory(dir=".") as directory:
            search_root = Path(directory)
            (search_root / "top.bin").write_bytes(b"a")
            (search_root / ".hidden.bin").write_bytes(b"b")
            hidden_dir = search_root / ".secret"
            hidden_dir.mkdir()
            (hidden_dir / "in.bin").write_bytes(b"c")
            for i in range(10):
                sub = search_root / f"s{i}"
                sub.mkdir()
                (sub / f"Item{i}.BIN").write_bytes(b"x")
                (sub / f"skip{i}.txt").write_bytes(b"y")
                (sub / ".dot.bin").write_bytes(b"z")
            for flags in [
                ["-H", "-I", "-t", "f", "-F", ".bin"],
                ["-I", "-t", "f", "-F", ".bin"],
                ["-H", "-I", "-t", "f", "-e", "bin", ""],
                ["-H", "-I", "-t", "f", "--max-depth", "1", "-F", ".bin"],
                ["-H", "-I", "-t", "f", "--min-depth", "2", "-F", ".bin"],
            ]:
                fast = sorted(command("sfd", *flags, search_root).splitlines())
                ref = sorted(command("sfd", "-j", "1", *flags, search_root).splitlines())
                assert fast == ref and fast, (flags, fast, ref)
            fast0 = sorted(command("sfd", "-H", "-I", "-t", "f", "-0", "-F", ".bin", search_root, binary=True).split(b"\0"))
            ref0 = sorted(command("sfd", "-j", "1", "-H", "-I", "-t", "f", "-0", "-F", ".bin", search_root, binary=True).split(b"\0"))
            assert fast0 == ref0
            # Depth-3 directories and min/max depth bounds must match -j 1 exactly.
            deep = search_root / "s3" / "nested"
            deep.mkdir()
            (deep / "deep.bin").write_bytes(b"d")
            for flags in [
                ["-H", "-I", "-t", "f", "-F", ".bin"],
                ["-H", "-I", "-t", "f", "--min-depth", "3", "-F", ".bin"],
                ["-H", "-I", "-t", "f", "--max-depth", "2", "-F", ".bin"],
            ]:
                fast_deep = sorted(command("sfd", *flags, search_root).splitlines())
                ref_deep = sorted(command("sfd", "-j", "1", *flags, search_root).splitlines())
                assert fast_deep == ref_deep and fast_deep, (flags, fast_deep, ref_deep)
            assert any(p.endswith("deep.bin") for p in sorted(command("sfd", "-H", "-I", "-t", "f", "--min-depth", "3", "-F", ".bin", search_root).splitlines()))
            # Exercise Darwin GCD range counting (>= 2 MiB periodic, unterminated tail, non-periodic fallback, and binary NUL skip).
            periodic = search_root / "periodic.txt"
            periodic.write_bytes((b"fn compute(x)\n" + b"let variable = 42\n" * 3) * 40000 + b"fn tail_match")
            assert command("sgrep", "-F", "-c", "fn ", periodic) == "40001"
            assert command("sgrep", "-j", "1", "-F", "-c", "fn ", periodic) == "40001"
            varied = search_root / "varied.txt"
            varied.write_bytes(b"".join(f"line-{i:06d} {'fn ' if i % 7 == 0 else 'ok '}\n".encode() for i in range(130000)))
            assert command("sgrep", "-F", "-c", "fn ", varied) == command("sgrep", "-j", "1", "-F", "-c", "fn ", varied)
            binary_big = search_root / "binary.dat"
            binary_big.write_bytes((b"fn compute(x)\n" + b"let\x00variable = 42\n") * 80000)
            assert command("sgrep", "-F", "-c", "fn ", binary_big, status=1) == ""
    rows = b"north,7\nsouth,3\n" * 20000 + b"last,9"
    assert command("sawk", "-F", ",", "{s+=$2} END {print s,NR,$1}", stdin=rows) == "200009 40001 last"
    assert command("sgrep", "-Fc", "south", stdin=rows) == "20000"
    items = b'{"rows":[' + b'{"key":"value"},' * 20000 + b'{"key":"last"}]}'
    assert command("sjq", "-r", ".rows[].key", stdin=items, binary=True) == b"value\n" * 20000 + b"last\n"
    assert json.loads(command("sapi", "snapshot", "examples/hello", "--compiler", compiler))["kind"] == "package"
    command("smotion", "generate", "--title", "SDK", "--out", "motion.json")
    scene = json.loads(Path("motion.json").read_text())
    assert scene["scene"] == "canvas" and "SDK" in json.dumps(scene)
    media = shutil.which("ffmpeg") and shutil.which("ffprobe")
    if os.environ.get("GITHUB_ACTIONS"):
        assert media, "FFmpeg and ffprobe required for CI"
    if media:
        command("smotion", "render", "--backend", "cpu", "--scene", "tase", "--width", "160",
                "--height", "96", "--fps", "10", "--duration", "0.2", "--no-audio", "--out", "clip.mp4")
        video = json.loads(command("smotion", "probe", "clip.mp4"))
        assert (video["width"], video["height"], video["fps"]) == (160, 96, 10)
    context = Path("image")
    context.mkdir()
    (context / "Dockerfile").write_text("FROM scratch\nCOPY hello.txt /hello.txt\nCMD [\"/hello.txt\"]\n")
    (context / "hello.txt").write_bytes(sample.read_bytes())
    command("spack", "build", "image", "-o", "layout")
    config = json.loads(command("spack", "inspect", "layout"))
    assert config["Cmd"] == ["/hello.txt"], config
    if not linux:
        command("spack", "build", "image", "--runner", "bwrap", "-o", "denied", status=2)
        assert not Path("denied").exists()
    command("spack", "pack", "--copy", "image/hello.txt:/data", "-o", "oci.tar")
    assert Path("oci.tar").stat().st_size > 1024
    report = json.loads(command("sweat-audit", "examples/hello", "--json"))
    assert report["schema"] == "sweat-audit-v1" and report["packages"]
    restored = Path("restored")
    restored.mkdir()
    command("star", "-cf", "example.tar", fixture)
    assert "hello.txt" in command("star", "-tf", "example.tar")
    command("star", "-xf", "example.tar", "-C", restored)
    assert (restored / sample).read_bytes() == sample.read_bytes()
    command("star", "-xf", "example.tar", "-C", restored, status=2)
    Path("linked").symlink_to(fixture, target_is_directory=True)
    command("star", "-cf", "refused.tar", "linked/hello.txt", status=2)
    Path("redirect.swt").symlink_to("examples/hello/src/main.swt")
    command("sweat-audit", "redirect.swt", status=2)
    prefix = Path("local install").resolve()
    installed = prefix / "bin" / compiler.name
    command("sweat-install", "install", "--prefix", prefix, "--version", "dev")
    assert installed.samefile(compiler)
    assert "dev" in command("sweat-install", "list", "--prefix", prefix)
    command("sweat-install", "use", "dev", "--prefix", prefix)
    for action in ("update", "status", "remove"):
        command("sweat-install", action, "--prefix", prefix)
    assert not installed.exists() and not installed.is_symlink()
    installed.write_text("unrelated")
    command("sweat-install", "install", "--prefix", prefix, status=1)
    assert installed.read_text() == "unrelated"
    assert version in command("stime", compiler, "--version")
    words = ["", "space end\\", 'a\\"b', "two words"]
    assert json.loads(command("stime", sys.executable, "-c",
                              "import json,sys; print(json.dumps(sys.argv[1:]))", *words)) == words
    assert version in command("stimeout", "5", compiler, "--version")
    command("stimeout", "0.1", sys.executable, "-c", "import time; time.sleep(5)", status=124)
    assert command("swatch", "-n", "0.01", "-c", "2", compiler, "--version").count(version) == 2
    assert version in command("sxargs", compiler, stdin=b"--version\n")
    assert version in command("sprof", "--", compiler, "--version")
    memory = command("sfree", "-k").splitlines()[1].split()
    total, used, available = map(int, [memory[1], memory[2], memory[-1]])
    assert total > 0 and 0 <= used <= total and 0 <= available <= total
    if not linux:
        assert used + available == total
    pid = str(os.getpid())
    for name, extra in (("sps", []), ("stopmon", ["--interval-ms", "10", "-n", "2"])):
        rows = command(name, "-p", pid, *extra).splitlines()
        hits = [line.split() for line in rows if line.startswith(pid + "\t")]
        assert len(hits) == (1 if name == "sps" else 2), rows
        assert int(hits[0][4]) > 0 and "python" in hits[0][5].lower(), hits
    shader = root / "tests/fixtures/shaders/sweat-ui/quad.spv"
    command("spirv-to-sweat", "fixture", "generated.swt", "quad=" + shader.as_posix())
    assert "quad" in Path("generated.swt").read_text()

    # Native Sweat GPU CLI (sgpu): doctor, SPIR-V reflection, codegen, deterministic mock render.
    gpu_doc = json.loads(command("sgpu", "doctor", "--json"))
    assert gpu_doc["mock_ready"] is True and version in gpu_doc["version"], gpu_doc
    gpu_ref = json.loads(command("sgpu", "reflect", shader, "--json"))
    assert gpu_ref["stage"] == "compute" and gpu_ref["entry_point"] == "main", gpu_ref
    command("sgpu", "codegen", shader, "--module", "gpu.quad", "-o", "quad_bindings.swt")
    assert "module gpu.quad" in Path("quad_bindings.swt").read_text()
    gpu_ren = json.loads(command("sgpu", "render", shader, "--width", "16", "--height", "16",
                                 "--backend", "mock", "--out", "gpu_mock.png", "--json"))
    assert gpu_ren["backend"] == "mock" and gpu_ren["output_bytes"] == 1024, gpu_ren

    # Native Sweat VCS (sgit): init, add, PQC-signed commit, AST merge, undo, overlay worktree, verify.
    sgit_repo = Path("sgit-smoke")
    sgit_repo.mkdir()
    with chdir(sgit_repo):
        command("sgit", "init")
        Path("service.swt").write_text("module svc\nfn a() -> Int { 1 }\nfn b() -> Int { 2 }\n")
        command("sgit", "add", "-A")
        assert "A service.swt" in command("sgit", "status")
        command("sgit", "commit", "-m", "initial")
        log_out = command("sgit", "log", "-n", "5")
        assert "[PQC:OK]" in log_out and "initial" in log_out, log_out
        command("sgit", "checkout", "-b", "feat")
        Path("service.swt").write_text("module svc\nfn a() -> Int { 42 }\nfn b() -> Int { 2 }\n")
        command("sgit", "add", "-A")
        command("sgit", "commit", "-m", "feat a=42")
        command("sgit", "checkout", "main")
        Path("service.swt").write_text("module svc\nfn a() -> Int { 1 }\nfn b() -> Int { 99 }\n")
        command("sgit", "add", "-A")
        command("sgit", "commit", "-m", "main b=99")
        assert "Merged cleanly" in command("sgit", "merge", "feat")
        merged = Path("service.swt").read_text()
        assert "42" in merged and "99" in merged, merged
        assert "Undid merge" in command("sgit", "undo")
        command("sgit", "merge", "feat")
        wt_add = json.loads(command("sgit", "worktree", "add", "agent1", "--json"))
        assert wt_add["name"] == "agent1", wt_add
        wt_list = json.loads(command("sgit", "worktree", "list", "--json"))
        assert wt_list["count"] == 1 and wt_list["worktrees"][0]["name"] == "agent1", wt_list
        command("sgit", "worktree", "remove", "agent1", "--json")
        verify_out = command("sgit", "verify", "--compact")
        assert "Packs OK:" in verify_out and "Cortex chain OK:" in verify_out, verify_out

    # Native Sweat evaluation framework (seval): init, validate, list, run DAG suite, compare.
    command("seval", "init", "starter_eval.json", "--template", "basic")
    assert json.loads(command("seval", "validate", "starter_eval.json", "--json"))["ok"] is True
    assert json.loads(command("seval", "list", "starter_eval.json", "--json"))["case_count"] >= 2
    eval_suite = Path("sdk_eval.json")
    eval_suite.write_text(json.dumps({
        "name": "sdk-smoke",
        "cases": [
            {
                "id": "compiler-version",
                "tags": ["smoke"],
                "checks": [
                    {"kind": "cmd_ok", "cmd": [str(compiler), "--version"]},
                    {"kind": "stdout_contains", "expected": version},
                ],
            },
            {
                "id": "sample-file",
                "depends_on": ["compiler-version"],
                "tags": ["smoke"],
                "checks": [
                    {"kind": "file_exists", "path": sample.as_posix()},
                    {"kind": "file_contains", "path": sample.as_posix(), "expected": "one"},
                ],
            },
        ],
    }))
    assert json.loads(command("seval", "validate", eval_suite, "--json"))["ok"] is True
    run_a = json.loads(command("seval", "run", eval_suite, "--format", "json", "--save-run", "eval_a.json"))
    assert run_a["ok"] is True and run_a["passed_cases"] == 2 and run_a["failed_cases"] == 0, run_a
    run_b = json.loads(command("seval", "run", eval_suite, "--format", "json", "--save-run", "eval_b.json"))
    assert run_b["ok"] is True and run_b["passed_cases"] == 2 and run_b["failed_cases"] == 0, run_b
    cmp_res = json.loads(command("seval", "compare", "eval_a.json", "eval_b.json",
                                 "--format", "json", "--fail-on-regression"))
    assert cmp_res["verdict"] != "regressed", cmp_res

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Length", "5")
            self.end_headers()
            self.wfile.write(b"hello")

    with HTTPServer(("127.0.0.1", 0), Handler) as server:
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            url = f"http://127.0.0.1:{server.server_port}/message"
            assert command("scurl", url) == "hello"
            command("sget", url)
            assert Path("message").read_bytes() == b"hello"
            command("sreq", "init", "sreq-smoke")
            assert Path("sreq-smoke/api.scfg").is_file()
            sreq_list = json.loads(command("sreq", "list", "sreq-smoke/api.scfg", "--json"))
            assert sreq_list["requests"], sreq_list
            sreq_send = json.loads(command("sreq", "send", "GET", url, "--json"))
            assert sreq_send["status"] == 200 and sreq_send["body"] == "hello", sreq_send
        finally:
            server.shutdown()
            thread.join()

    digest = run(tools / ("ssha256sum" + ext), stdin=b"abc").split()[0]
    assert digest == hashlib.sha256(b"abc").hexdigest()
    assert run(tools / ("swc" + ext), "-l", stdin=b"two\nlines\n").split()[0] == "2"
    assert run(tools / ("ssort" + ext), stdin=b"z\na\n").splitlines() == ["a", "z"]
    assert run(tools / ("sjq" + ext), ".a", stdin=b'{"a":42}\n') == "42"
    assert run(tools / ("sgrep" + ext), "alpha", stdin=b"alpha\nbeta\n") == "alpha"
    run(compiler, "check", "examples/hello", "--human")
    run(compiler, "check", "compiler", "--human")
    executable = Path("hello" + ext)
    run(compiler, "build", "examples/hello", "--release", "--strip", "--human", "-o", executable)
    if sys.platform == "darwin":
        run("codesign", "--verify", executable)
    assert run(executable.resolve()) == "Hello, world!"
    assert run(compiler, "run", "examples/hello", "--human").endswith("Hello, world!")
    Path("docs.swt").write_text("""module docs
/// ```sweat
/// assert 2 + 3 == 5
/// ```
pub fn add(a: Int, b: Int) -> Int { a + b }
fn bench_sum() -> Int { 7 }
""")
    doc = json.loads(run(compiler, "test", "docs.swt", "--doc", "--json"))
    assert doc["passed"] == 1 and doc["failed"] == 0
    for flags in ((), ("--save-baseline", "timing.json")):
        timing = json.loads(run(compiler, "bench", "docs.swt", "--json", "--samples", "3", *flags))
        assert timing["name"] == "bench_sum" and timing["iters"] > 0 and timing["elapsed_ns"] > 0
    assert Path("timing.json").stat().st_size > 0
    Path("dot.swt").write_text(DOT_SOURCE)
    dot = Path("dot" + ext)
    run(compiler, "build", "dot.swt", "--release", "--no-cache", "--human", "-o", dot)
    assert run(dot.resolve()).splitlines() == expected_lines()
    from test_index_codegen import HEADER, VALID

    Path("indices.swt").write_text(HEADER + VALID + "\n}\n")
    indices = Path("indices" + ext)
    run(compiler, "build", "indices.swt", "--no-cache", "--release", "-o", indices)
    run(indices.resolve())
    run(compiler, "init", "reports", "--template", "cli")
    run(compiler, "check", "reports")
    run(compiler, "test", "reports", "--human")
    summary = json.loads(run(compiler, "test", "reports", "--json"))
    assert summary["passed"] == 2 and summary["failed"] == 0
    cli = Path("reports-cli" + ext)
    run(compiler, "build", "reports", "--release", "--strip", "-o", cli)
    assert run(cli.resolve(), "3") == "14"
    assert run(cli.resolve()) == "333383335000"
    Path("output.swt").write_text("""module output
use std.io
test "hello" { io.println("ok") }
test "bye" {
  io.println("expected-capture")
  assert 1 == 2
}
""")
    summary = json.loads(run(compiler, "test", "output.swt", "--json", "-j", "2", status=1))
    assert summary["passed"] == summary["failed"] == 1
    assert any("expected-capture" in case.get("output", "") for case in summary["tests"])
    Path("timeout.swt").write_text('module tick\ntest "stuck" { loop {} }\n')
    timeout = run(compiler, "test", "timeout.swt", "--json", "--test-timeout-ms", "500", status=1)
    assert json.loads(timeout)["tests"][0]["reason"] == "timeout"
    run(compiler, "init", "ws", "--workspace")
    run(compiler, "build", "ws", "--workspace", "--release", "--strip")
    workspace = Path("ws/crates/ws/.sweat") / ("ws" + ext)
    assert run(workspace.resolve()) == "Hello from ws!"
    rebuilt = Path("self" + ext)
    run(compiler, "build", "compiler", "--release", "--strip", "--no-cache", "--human", "-o", rebuilt)
    assert run(rebuilt.resolve(), "--version").split()[1] == version
    assert run(rebuilt.resolve(), "run", "examples/hello", "--human").endswith("Hello, world!")
    with chdir(root):
        run(tools / ("gen-studio" + ext), "--check")
    untested = {item.stem for item in tools.iterdir()} - exercised
    assert not untested, f"add native workloads for {sorted(untested)}"
    print("SDK passed", host, version, len(exercised), "commands", hashlib.sha256(compiler.read_bytes()).hexdigest())


if __name__ == "__main__":
    location = Path(sys.argv[1] if len(sys.argv) > 1 else ".").resolve()
    with tempfile.TemporaryDirectory(prefix="Sweat test ") as tmp, chdir(tmp):
        for directory in ("compiler", "examples/hello", "examples/sim-sqlite-tx", "examples/sim-quic-conn", "packages/simulation"):
            shutil.copytree(location / directory, directory)
        check(location)
