#!/usr/bin/env python3
"""
Tests for Sweat AI Agent Dictionary (`docs/agent/*`), `tools/agent-dict`,
and the native Sweat MCP server (`build/sweat-mcp`).

Verifies:
  1. Dictionary freshness (`build/gen-agent-dict --check`) & 0 empty stdlib modules.
  2. Every single recipe in `docs/agent/dictionary.json` compiles & runs cleanly
     with the bootstrapped compiler (including `--forbid-unsafe`) and matches expected stdout.
  3. Full MCP JSON-RPC 2.0 stdio lifecycle (newline-delimited & Content-Length),
     resources, compiler workflows, SDK discovery and execution controls.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MCP = ROOT / "build" / "sweat-mcp"
VERIFY_TARGETS = ["x86_64-linux", "aarch64-linux", "wasm32", "uefi-x64",
                  "macos-aarch64", "windows-x64", "ios-arm64", "ios-simulator-arm64"]
CATALOG = ROOT / "tools/agent-dict/src/catalog.swt"
MODULE_DESCRIPTIONS = set(re.findall(r'if name == "(std\.\w+)"', CATALOG.read_text()))

SWEAT = ROOT / "build" / "sweat-stage2"
if not SWEAT.exists():
    SWEAT = ROOT / "build" / "sweat-stage3"

passed = 0
failed = 0


def check(name: str, cond: bool, detail: str = "") -> None:
    global passed, failed
    if cond:
        passed += 1
        print(f"  PASS  {name}")
    else:
        failed += 1
        print(f"  FAIL  {name}" + (f": {detail}" if detail else ""))


def mcp_exchange(proc: subprocess.Popen, req: dict, framed: bool = False) -> dict:
    raw = json.dumps(req).encode("utf-8")
    assert proc.stdin is not None and proc.stdout is not None
    if framed:
        proc.stdin.write(f"Content-Length: {len(raw)}\r\n\r\n".encode("ascii") + raw)
    else:
        proc.stdin.write(raw + b"\n")
    proc.stdin.flush()
    return mcp_response(proc, framed)


def mcp_response(proc: subprocess.Popen, framed: bool = False) -> dict:
    assert proc.stdout is not None
    if framed:
        hdr = b""
        while not hdr.endswith(b"\r\n\r\n"):
            ch = proc.stdout.read(1)
            if not ch:
                raise RuntimeError("EOF reading framed header")
            hdr += ch
        clen = 0
        for line in hdr.decode("ascii").splitlines():
            if line.lower().startswith("content-length:"):
                clen = int(line.split(":", 1)[1].strip())
        body = proc.stdout.read(clen)
        return json.loads(body.decode("utf-8"))
    line = proc.stdout.readline()
    if not line:
        raise RuntimeError("EOF reading MCP response")
    return json.loads(line.decode("utf-8"))


def mcp_tool(proc: subprocess.Popen, tool: str, **arguments) -> dict:
    response = mcp_exchange(proc, {"jsonrpc": "2.0", "id": "tool", "method": "tools/call",
                                  "params": {"name": tool, "arguments": arguments}})
    assert response["id"] == "tool"
    return response["result"]


def tool_text(proc: subprocess.Popen, tool: str, **arguments) -> str:
    result = mcp_tool(proc, tool, **arguments)
    assert not result["isError"], (tool, arguments, result)
    assert result["content"][0]["type"] == "text"
    return result["content"][0]["text"]


def tool_json(proc: subprocess.Popen, tool: str, **arguments):
    return json.loads(tool_text(proc, tool, **arguments))


def check_search_ranking(proc: subprocess.Popen) -> None:
    def hits(query, **kwargs):
        return tool_text(proc, "sweat_search", query=query, **kwargs).splitlines()[1:]

    top = hits("ZIP", kind="fn", limit=1)
    check("mcp exact generic function before type mentions",
          len(top) == 1 and "`std.collections`: `fn zip[" in top[0])
    split = hits("split_once", kind="fn", module="core")
    check("mcp exact builtin and struct methods before longer names",
          len(split) >= 3 and all("fn split_once(" in row for row in split[:2])
          and any("fn rsplit_once(" in row for row in split[2:]))
    date = hits("date", kind="fn", module="std.datetime", limit=1)
    check("mcp exact method before type prefixes", bool(date) and "fn date(" in date[0])
    reader = hits("zip reader", kind="fn", module="archive")
    check("mcp multiple terms match the method owner",
          bool(reader) and all("std.archive.ZipReader" in row for row in reader))
    structs = hits("zip", kind="struct", module="archive")
    check("mcp kind filter keeps structure results",
          bool(structs) and all("[struct] `std.archive.Zip" in row for row in structs))


def check_fatal_frame(label: str, packet: bytes) -> None:
    # A malformed or ambiguous Content-Length leaves the body boundary
    # unknown, so safety requires a framed -32700 followed by closing
    # the session. The trailing ping appended here stands in for body
    # bytes: it must never be executed as a new command, which the EOF
    # immediately after the framed error proves.
    env = dict(os.environ, SWEAT_BIN=str(SWEAT), SWEAT_MCP_ROOT=str(ROOT))
    proc = subprocess.Popen([MCP], cwd=ROOT, stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=env)
    try:
        assert proc.stdin is not None and proc.stdout is not None
        try:
            proc.stdin.write(packet + b'{"jsonrpc":"2.0","id":"after","method":"ping"}\n')
            proc.stdin.flush()
        except BrokenPipeError:
            pass
        error = mcp_response(proc, True)
        eof = proc.stdout.read(1) == b""
        rc = proc.wait(timeout=10)
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=10)
        for stream in (proc.stdin, proc.stdout):
            try:
                if stream is not None:
                    stream.close()
            except (BrokenPipeError, OSError, ValueError):
                pass
    check(f"mcp {label} is framed-fatal and its body is not executed",
          error.get("error", {}).get("code") == -32700 and error.get("id") is None and eof and rc == 0)


def check_fatal_frames() -> None:
    limit = 8 * 1024 * 1024
    for label, packet in [
        ("oversized Content-Length", f"Content-Length: {limit + 1}\r\n\r\n".encode()),
        ("overflowing Content-Length", b"Content-Length: 18446744073709551616\n\n"),
        ("negative Content-Length after Content-Type",
         b"Content-Type: application/json\r\nContent-Length: -1\r\n\r\n"),
        ("missing Content-Length after Content-Type", b"Content-Type: application/json\r\n\r\n"),
        ("invalid UTF-8 Content-Length", b"Content-Length: \xff\r\n\r\n"),
        ("oversized Content-Length line", b"Content-Length: " + b"9" * (limit + 10) + b"\r\n\r\n"),
        ("Content-Length line at the frame limit",
         b"Content-Length: " + b"9" * (limit + 1 - len(b"Content-Length: ")) + b"\n\n"),
    ]:
        check_fatal_frame(label, packet)
    env = dict(os.environ, SWEAT_BIN=str(SWEAT), SWEAT_MCP_ROOT=str(ROOT))
    with subprocess.Popen([MCP], cwd=ROOT, stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=env) as fresh:
        check("mcp fresh process ping after fatal frames",
              mcp_exchange(fresh, {"jsonrpc": "2.0", "id": "fresh", "method": "ping"}).get("result") == {})


def check_frames(proc: subprocess.Popen) -> None:
    assert proc.stdin is not None
    limit = 8 * 1024 * 1024
    # Well-framed failures (a valid Content-Length drains the body) and
    # newline-delimited failures (drained to their newline) resync on
    # this session. Unknown/invalid lengths are fatal and are pinned
    # separately in check_fatal_frames, in disposable processes.
    for label, packet, framed in [
        ("oversized line", b"x" * (limit + 3) + b"\n", False),
        ("invalid UTF-8", b'{"method":"\xff"}\n', False),
        ("deeply nested JSON", b"[" * 140 + b"]" * 140 + b"\n", False),
        ("too many JSON nodes", b'{"id":1,"method":"ping","params":{"v":[' + b'0,' * 65531 + b'0]}}\n', False),
        ("duplicate argument", b'{"id":1,"method":"tools/call","params":{"name":"sweat_fix",'
         b'"arguments":{"apply":false,"appl\\u0079":true}}}\n', False),
        ("duplicate Content-Length", b"Content-Length: 2\nContent-Length: 2\n\n{}", True),
        ("padded duplicate length", b"Content-Length: 2\ncontent-length : 2\n\n{}", True),
        ("invalid header encoding", b"Content-Length: 2\r\nX: \xff\r\n\r\n{}", True),
        ("malformed header", b"Content-Length: 2\nBad\n\n{}", True),
        ("oversized individual header", b"Content-Length: 2\nX: " + b"a" * 8192 + b"\n\n{}", True),
        ("oversized header block", b"Content-Length: 2\n" + (b"X: " + b"a" * 4096 + b"\n") * 2 + b"\n{}", True),
        ("invalid framed object", b"Content-Length: 2\r\n\r\n[]", True),
        ("invalid framed JSON", b"Content-Length: 1\r\n\r\n{", True),
    ]:
        proc.stdin.write(packet + b'{"jsonrpc":"2.0","id":"after","method":"ping"}\n')
        proc.stdin.flush()
        error = mcp_response(proc, framed)
        following = mcp_response(proc)
        check(f"mcp rejects {label} and resynchronizes", error.get("error", {}).get("code") == -32700
              and error["id"] is None and following["id"] == "after" and following["result"] == {})
    # Five nodes for the envelope and exactly one per empty array.
    full = mcp_exchange(proc, {"id": 1, "method": "ping", "params": {"v": [[]] * 65531}}, framed=True)
    check("mcp accepts exactly 65536 nodes independent of separator count", full.get("result") == {})
    # Framing lengths are byte counts. Split a non-ASCII string across
    # reads, then mix both protocols without adding a frame terminator.
    body = '{"jsonrpc":"2.0","id":"⚡","method":"ping"}'.encode()
    split = body.index(b"\xe2") + 1
    proc.stdin.write(f"cOnTeNt-LeNgTh: {len(body)}\r\nContent-Type: application/json\r\n\r\n".encode()
                     + body[:split])
    proc.stdin.flush()
    proc.stdin.write(body[split:] + b'{"jsonrpc":"2.0","id":null,"method":"ping"}\n')
    proc.stdin.flush()
    framed = mcp_response(proc, True)
    plain = mcp_response(proc)
    check("mcp mixed frames and UTF-8 identifiers", framed["id"] == "⚡" and plain["id"] is None and
          framed["result"] == plain["result"] == {})
    proc.stdin.write(f"Content-Type: application/json\r\nContent-Length: {len(body)}\r\n\r\n".encode() + body)
    proc.stdin.flush()
    check("mcp accepts Content-Length after Content-Type", mcp_response(proc, True) == framed)
    check_fatal_frames()


def check_subprocesses(env: dict[str, str]) -> None:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        # A caller can launch the server from a different directory. The
        # generator must read the server's own repository and never modify it.
        (root / "build").mkdir()
        (root / "docs").mkdir()
        for rel in ("build/sweat-mcp", "build/gen-agent-dict", "docs/grammar.lark"):
            shutil.copy2(ROOT / rel, root / rel)
        for rel in ("compiler", "tools"):
            (root / rel).symlink_to(ROOT / rel)
        caller = root / "caller"
        caller.mkdir()
        result = subprocess.run(
            [root / "build/sweat-mcp"], cwd=caller, env=env, timeout=30, check=True,
            input=(b'{"id":1,"method":"resources/read","params":{"uri":"sweat://dictionary/json"}}\n'
                   b'{"id":2,"method":"resources/read","params":{"uri":"sweat://guide/llms"}}\n'),
            capture_output=True,
        )
        first, missing = map(json.loads, result.stdout.splitlines())
        body = first["result"]["contents"][0]["text"]
        check("mcp reconstructs a missing dictionary in memory",
              body == (ROOT / "docs/agent/dictionary.json").read_text()
              and not (root / "docs/agent/dictionary.json").exists())
        check("mcp reports a missing primer resource", missing.get("error", {}).get("code") == -32603)

        # The child writes more than a pipe buffer on each descriptor. A
        # sequential drain deadlocks. The output cap splits a UTF-8 character.
        source = root / "noise.swt"
        source.write_text('''module main
use std.io (BufWriter)
fn main() io -> Unit {
  var out = BufWriter.new(1)
  var err = BufWriter.new(2)
  for _ in 0..5000 {
    err.write("diagnostic from compiler ") else { return }
    out.write("⚡⚡⚡⚡⚡⚡⚡⚡⚡⚡") else { return }
  }
  out.flush() else { return }
  err.flush() else { return }
}
''')
        compiler = root / "compiler with spaces"
        subprocess.run([SWEAT, "build", source, "--no-cache", "-o", compiler], check=True, timeout=30)
        result = subprocess.run(
            [MCP], cwd=caller, env=dict(env, SWEAT_BIN=str(compiler)), timeout=10, check=True,
            input=(b'{"id":1,"method":"tools/call","params":{"name":"sweat_check",'
                   b'"arguments":{"source":"module main"}}}\n{"id":2,"method":"ping"}\n'),
            capture_output=True,
        )
        first, following = map(json.loads, result.stdout.splitlines())
        text = first["result"]["content"][0]["text"]
        check("mcp bounds and drains both compiler pipes", text.startswith("⚡") and
              "diagnostic from compiler" in text and text.count("[truncated]") == 2 and
              len(text.encode()) <= 2 * (65536 + 32) and following["result"] == {})


def check_sdk(proc: subprocess.Popen, root: Path) -> set[str]:
    catalog = tool_json(proc, "sweat_tools")
    tools = {t["name"]: t for t in catalog["tools"]}
    check("mcp SDK inventory", len(tools) == catalog["count"] == len(catalog["tools"])
          and {"sweat", "spack", "smotion", "swc"} <= tools.keys()
          and all(t["group"] and t["purpose"] and isinstance(t["available"], bool)
                  for t in tools.values()))
    available = tool_json(proc, "sweat_tools", available_only=True)
    check("mcp SDK availability filter", {t["name"] for t in available["tools"]} ==
          {name for name, t in tools.items() if t["available"]} and available["count"] > 0)
    matches = tool_json(proc, "sweat_tools", query="spack")
    check("mcp SDK search", tools["spack"] in matches["tools"] and 0 < matches["count"] < len(tools))
    check("mcp SDK compiler help", "sweat init" in tool_text(proc, "sweat_tool_help", name="sweat"))
    check("mcp SDK help requires a catalog name",
          mcp_tool(proc, "sweat_tool_help", name="./app")["isError"])
    for name in ("swc", "spack", "smotion"):
        binary = MCP.with_name(name)
        check(f"mcp detects sibling {name}", tools[name]["available"] ==
              (binary.is_file() and not binary.is_symlink() and os.access(binary, os.X_OK)))
    if tools["swc"]["available"]:
        check("mcp SDK executable help", "swc" in tool_text(proc, "sweat_tool_help", name="swc"))
    else:
        check("mcp reports missing SDK executable", mcp_tool(proc, "sweat_tool_help", name="swc")["isError"])
    if tools["spack"]["available"]:
        packed = tool_json(proc, "sweat_spack_pack", path="app", output="image.oci", tag="report:local")
        image = tool_json(proc, "sweat_spack_inspect", path="image.oci")
        check("mcp packs and inspects an OCI image", packed["ok"] and Path(packed["output"]) == root / "image.oci"
              and image["Entrypoint"] == ["/app"])
        check("mcp refuses existing OCI output",
              mcp_tool(proc, "sweat_spack_pack", path="app", output="image.oci")["isError"])
        check("mcp confines OCI output",
              mcp_tool(proc, "sweat_spack_pack", path="app", output="alias/image.oci")["isError"]
              and not (root.parent / "image.oci").exists())
    if tools["smotion"]["available"] and shutil.which("ffmpeg") and shutil.which("ffprobe"):
        subprocess.run(["ffmpeg", "-v", "error", "-f", "lavfi", "-i", "color=c=blue:s=64x36:d=1",
                        "-f", "lavfi", "-i", "anullsrc=d=1", "-c:v", "mpeg4", "-c:a", "aac", "clip.mp4"],
                       cwd=root, check=True, timeout=15)
        probe = tool_json(proc, "sweat_motion_probe", path="clip.mp4")
        check("mcp probes video", (probe["width"], probe["height"]) == (64, 36))
        check("mcp inspects video", tool_json(proc, "sweat_motion_inspect", path="clip.mp4")["samples"] > 0)
        check("mcp detects no beats in silence", tool_json(proc, "sweat_motion_beats", path="clip.mp4") == [])
    return {t["name"] for t in available["tools"]}


def check_verify(proc: subprocess.Popen, root: Path) -> None:
    before = set(root.iterdir())
    summary = tool_json(proc, "sweat_verify", path="main.swt")
    check("mcp verifies the default Linux and WebAssembly targets",
          summary["ok"] and summary["passed"] == 3 and summary["failed"] == 0 and
          {r["target"] for r in summary["results"]} == {"x86_64-linux", "aarch64-linux", "wasm32"} and
          all(r["ok"] and r["bytes"] > 0 for r in summary["results"]))
    cross = tool_json(proc, "sweat_verify", path="main.swt", targets=VERIFY_TARGETS, forbid_unsafe=True)
    check("mcp builds all eight targets in request order", cross["ok"] and
          [r["target"] for r in cross["results"]] == VERIFY_TARGETS and cross["passed"] == len(VERIFY_TARGETS))
    check("mcp verification leaves no build outputs", before == set(root.iterdir()))
    (root / "narrow.swt").write_text('module narrow\n@cfg(target_arch = "x86_64")\nfn main() -> Unit {}\n')
    mixed = tool_json(proc, "sweat_verify", path="narrow.swt", targets=["aarch64-linux", "x86_64-linux"])
    rejected, built = mixed["results"]
    check("mcp reports diagnostics and continues after a target fails",
          not mixed["ok"] and mixed["failed"] == mixed["passed"] == 1 and not rejected["ok"] and
          rejected["bytes"] is None and "E0401" in rejected["diagnostics"] and built["ok"] and built["bytes"] > 0)
    gate = tool_json(proc, "sweat_gate", path="narrow.swt", targets=["aarch64-linux", "x86_64-linux"])
    check("mcp gate embeds the standalone report and propagates failed targets",
          not gate["ok"] and gate["stages"]["verify"] == mixed and "multi-target verify failed" in gate["failures"])
    for invalid in ([], ["wasm32", "wasm32"], ["unknown"], [1], "wasm32"):
        standalone = mcp_tool(proc, "sweat_verify", path="main.swt", targets=invalid)
        gated = mcp_tool(proc, "sweat_gate", path="main.swt", targets=invalid)
        check(f"mcp rejects invalid verification targets {invalid!r}", standalone["isError"] and gated == standalone)


def check_contracts(proc: subprocess.Popen, root: Path) -> None:
    source = """module bound
fn positive(x: Int) -> Int {
  requires x > 0
  ensures result > 0
  x
}
fn main() { let _ = positive(1) }
"""
    inline = tool_json(proc, "sweat_check", source=source, verify_contracts=True)
    report = inline["contracts"]
    check("mcp inline verification distinguishes proofs from residual checks", inline["ok"]
          and inline["diagnostics"] == [] and report["proved"] >= 1 and report["residual"] == 1
          and report["refuted"] == 0 and any(c["status"] == "residual" for c in report["clauses"]))

    path = root / "bound.swt"
    path.write_text(source)
    gate = tool_json(proc, "sweat_gate", path=path.name, verify_contracts=True)
    check("mcp gate summarizes contracts without executing code", gate["ok"] and not gate["execEnabled"]
          and gate["stages"]["check"]["contracts"] == {k: report[k] for k in ("proved", "refuted", "residual")})

    path.write_text(source.replace("positive(1)", "positive(-1)"))
    ordinary = tool_json(proc, "sweat_check", path=path.name)
    check("mcp contract verification is opt-in", ordinary == {"ok": True, "diagnostics": []})

    def check_blame(label, **args):
        reply = mcp_tool(proc, "sweat_check", verify_contracts=True, **args)
        body = json.loads(reply["content"][0]["text"])
        check(label, reply["isError"] and not body["ok"] and body.get("contracts", {}).get("refuted") == 1
              and any(c.get("counterexample") == "x=-1" for c in body["contracts"]["clauses"])
              and any(d.get("code") == "E1910" and "blame=caller" in d["message"] for d in body["diagnostics"]),
              str(body))

    check_blame("mcp verification bypasses cached checks and preserves caller blame", path=path.name)
    workspace = root / "contracts"
    member = workspace / "bound"
    (member / "src").mkdir(parents=True)
    (workspace / "sweat.json").write_text('{"workspace":{"members":["bound"]}}')
    (member / "sweat.json").write_text('{"name":"bound"}')
    entry = member / "src/main.swt"
    program = source.replace("module bound", "module bound.main")
    entry.write_text(program.replace("positive(1)", "positive(-1)"))
    check_blame("mcp preserves workspace contract failures and counterexamples", path=workspace.name, workspace=True)
    entry.write_text(program)
    fixed = tool_json(proc, "sweat_check", path=workspace.name, workspace=True, verify_contracts=True)
    check("mcp refreshes workspace proofs after an edit", fixed["ok"] and not fixed["diagnostics"]
          and all(fixed["contracts"][k] == report[k] for k in ("proved", "residual", "refuted")))
    gate = tool_json(proc, "sweat_gate", path=path.name, verify_contracts=True)
    stage = gate["stages"]["check"]
    check("mcp gate stops on a refuted clause", not gate["ok"] and not stage["ok"]
          and stage["contracts"]["refuted"] == 1 and "E1910" in stage["diagnostics"]
          and set(gate["stages"]) == {"check"})
    broken = mcp_tool(proc, "sweat_check", path="bad.swt", verify_contracts=True)
    error = json.loads(broken["content"][0]["text"])
    check("mcp keeps type-check errors when verification could not run",
          broken["isError"] and "contracts" not in error and error["diagnostics"][0]["code"] == "E0801")
    for tool in ("sweat_check", "sweat_gate"):
        check(f"mcp {tool} rejects mistyped verify_contracts",
              mcp_tool(proc, tool, path=path.name, verify_contracts="false")["isError"])


def check_edit_scope(proc: subprocess.Popen, root: Path) -> None:
    # Keep both sides of the permitted root within the disposable fixture,
    # even if TMPDIR is on the same filesystem as the working tree.
    outside = root.parent / "sweat_mcp_outside.swt"
    original = "fn   main()->Unit{}\n"
    outside.write_text(original, encoding="utf-8")
    for tool in ("sweat_format", "sweat_fix"):
        for location, path in (("external file", outside), ("symlinked parents", root / "alias" / outside.name)):
            blocked = mcp_tool(proc, tool, path=str(path))
            text = blocked["content"][0]["text"]
            check(f"mcp {tool} rejects {location}", blocked["isError"] and "outside the permitted root" in text, text[:160])
        check(f"mcp {tool} rejects NUL paths", mcp_tool(proc, tool, path=str(root) + "\0unused")["isError"])

    package = root / "invalid"
    package.mkdir()
    manifest = package / "sweat.json"
    manifest.write_text('{"name":"bad","version":"0.1.0","src":".."}\n', encoding="utf-8")
    result = mcp_tool(proc, "sweat_format", path=str(package))
    check("mcp sweat_format rejects sweat.json src escaping package root", result["isError"], str(result)[:160])
    manifest.write_text('{"src":"src","src":"other"}')
    blocked = mcp_tool(proc, "sweat_format", path=str(package))
    check("mcp rejects duplicate package settings before formatting",
          blocked["isError"] and "invalid sweat.json" in blocked["content"][0]["text"])
    manifest.unlink()
    manifest.symlink_to(outside)
    check("mcp refuses symlink manifests", mcp_tool(proc, "sweat_format", path=str(package))["isError"])
    check("mcp denied writes leave file unchanged", outside.read_text(encoding="utf-8") == original)


def check_workflows(env: dict[str, str]) -> None:
    with tempfile.TemporaryDirectory(prefix="sweat agent ") as tmp:
        root = Path(tmp) / "workspace"
        root.mkdir()
        (root / "alias").symlink_to(root.parent)
        (root / "main.swt").write_text("module main\nfn main() -> Unit {}\n")
        (root / "bad.swt").write_text('module main\nfn main() -> Unit { print("oops") }\n')
        (root / "micro.swt").write_text("module micro\nfn bench_loop() -> Int { 7 }\n")
        env = dict(env, SWEAT_MCP_ROOT=str(root))
        env.pop("SWEAT_MCP_EXEC", None)
        with subprocess.Popen([MCP], cwd=root, stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=env) as proc:
            (root / "layout.swt").write_text("module layout\nstruct Header { tag: U8, size: U32 }\n")
            layout = tool_json(proc, "sweat_inspect", path="layout.swt")["modules"][0]["structs"][0]
            check("mcp exposes field offsets and padding",
                  layout["size"] == 8 and layout["fields"][1]["offset"] == 4
                  and layout["fields"][1]["padding_before"] == 3)
            check("mcp doctor reports the compiler", bool(tool_json(proc, "sweat_doctor")["version"]))
            diagnostics = tool_json(proc, "sweat_diagnostics", path="bad.swt")
            check("mcp structured diagnostics", diagnostics["error_count"] == 1 and
                  diagnostics["diagnostics"][0]["code"] == "E0801")
            check("mcp reports unsuccessful builds",
                  mcp_tool(proc, "sweat_build", path="bad.swt", output="broken")["isError"]
                  and not (root / "broken").exists())
            tool_text(proc, "sweat_init", path="report", template="cli")
            check("mcp creates package once", (root / "report/src/main.swt").is_file() and
                  mcp_tool(proc, "sweat_init", path="report")["isError"])
            check("mcp lint clean package", tool_json(proc, "sweat_lint", path="report", forbid_unsafe=True)["ok"])
            check("mcp dependency tree", tool_json(proc, "sweat_tree", path="report")["name"] == "report")
            check("mcp API check", tool_json(proc, "sweat_api_check", path="report")["items"] == [])
            audit = tool_json(proc, "sweat_safety_audit", path="report")
            check("mcp safety audit", audit["files_scanned"] > 0 and audit["findings_count"] == 0)
            check("mcp expanded source", "fn main" in tool_text(proc, "sweat_expand", path="report"))
            check("mcp Markdown docs", "report.main" in tool_text(proc, "sweat_doc", path="report"))
            check("mcp binary sizes", tool_json(proc, "sweat_bloat", path="report", strip=True)["file_bytes"] > 0)
            if shutil.which("objdump"):
                asm = tool_json(proc, "sweat_asm", path="report", symbol="sum_squares")
                check("mcp assembly by symbol", any("sum_squares" in fn["name"] and fn["asm"] for fn in asm))
            target = "aarch64-linux"
            stripped = tool_json(proc, "sweat_asm", path="report", symbol="sum_squares", target=target, strip=True)
            expected = json.loads(subprocess.check_output(
                [SWEAT, "asm", "report", "--fn", "sum_squares", "--target", target, "--strip", "--json"],
                cwd=root, timeout=30))
            # External disassemblers include a different temporary file name on each run.
            check("mcp assembly matches asm --strip", len(stripped) == len(expected) == 1
                  and all(stripped[0][k] == expected[0][k] for k in ("name", "symbol", "addr", "size"))
                  and bool(stripped[0]["asm"]))
            check("mcp rejects a mistyped assembly flag",
                  mcp_tool(proc, "sweat_asm", path="report", strip="yes")["isError"])
            build = tool_json(proc, "sweat_build", path="report", output="app", release=True, strip=True)
            check("mcp builds executable", build["ok"] and build["output"] and os.access(root / "app", os.X_OK))
            temporary = tool_json(proc, "sweat_build", path="report", incremental=False)
            check("mcp temporary build", temporary["ok"] and temporary["output"] is None
                  and not any(root.glob(".sweat_mcp_*")))
            for target in ("ios-arm64", "ios-simulator-arm64", "macos-aarch64", "windows-x64"):
                ios = target.startswith("ios-")
                cross = tool_json(proc, "sweat_build", path="main.swt", target=target, output=target,
                                  emit_obj=ios, desktop_runtime=not ios)
                artifact = (root / target).read_bytes()
                # Mach-O filetype distinguishes relocatable objects from executables.
                matches = (artifact.startswith(b"MZ") if target == "windows-x64" else
                           artifact.startswith(b"\xcf\xfa\xed\xfe") and
                           int.from_bytes(artifact[12:16], "little") == (1 if ios else 2))
                check(f"mcp cross-compiles for {target}", cross["ok"] and matches)
            for output in ("app", "../outside", "alias/outside"):
                check(f"mcp refuses build output {output}",
                      mcp_tool(proc, "sweat_build", path="report", output=output)["isError"])
            check("mcp confines package creation", mcp_tool(proc, "sweat_init", path="alias/outside")["isError"]
                  and not (root.parent / "outside").exists())
            check_edit_scope(proc, root)
            check("mcp rejects mistyped options", mcp_tool(proc, "sweat_build", path="report", strip="yes")["isError"])
            check("mcp refuses invalid targets",
                  mcp_tool(proc, "sweat_build", path="report", target="unknown")["isError"])
            (root / "sweat.json").write_text('{"workspace":{"members":["report"]}}')
            check("mcp lists tests in individual packages only",
                  mcp_tool(proc, "sweat_test", path=".", list=True)["isError"])
            workspace = tool_json(proc, "sweat_check", path=".", workspace=True, verify_contracts=True)
            check("mcp reports zero counts for a workspace without contracts",
                  workspace["ok"] and workspace["diagnostics"] == [] and workspace["contracts"]
                  == {"proved": 0, "refuted": 0, "residual": 0, "clauses": []})
            (root / "sweat.json").unlink()
            listing = tool_text(proc, "sweat_test", path="report", list=True)
            check("mcp lists tests without execution", "parallel reduction" in listing)
            for tool, args in (("sweat_test", {}), ("sweat_gate", {"max_allocs": 0}),
                               ("sweat_simulate", {"mode": "bfs"}),
                               ("sweat_run", {}), ("sweat_bench", {}),
                               ("sweat_spack_build", {"output": "app.oci"}),
                               ("sweat_motion_preview", {"output": "preview.mp4"})):
                denied = mcp_tool(proc, tool, path="report", **args)
                check(f"mcp {tool} requires explicit opt-in", denied["isError"] and
                      "SWEAT_MCP_EXEC" in denied["content"][0]["text"])
            check_contracts(proc, root)
            check_verify(proc, root)
            installed = check_sdk(proc, root)

        env["SWEAT_MCP_EXEC"] = "1"
        env["SWEAT_MOTION_DIR"] = str(ROOT / "packages/sweat-motion")
        with subprocess.Popen([MCP], cwd=root, stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=env) as proc:
            tests = tool_json(proc, "sweat_test", path="report", filter="empty")
            check("mcp runs filtered tests", tests["ok"] and tests["passed"] == 1)
            check("mcp runs CLI", tool_text(proc, "sweat_run", path="report") == "333383335000")
            bench = tool_json(proc, "sweat_bench", path="micro.swt", filter="loop")
            check("mcp runs benchmark", bench["name"] == "bench_loop" and bench["iters"] > 0)
            if "spack" in installed:
                (root / "report/Dockerfile").write_text('FROM scratch\nCMD ["echo", "test"]\n')
                built = tool_json(proc, "sweat_spack_build", path="report", output="report.oci")
                image = tool_json(proc, "sweat_spack_inspect", path="report.oci")
                check("mcp builds offline Dockerfile", built["ok"] and image["Cmd"] == ["echo", "test"])
            if "smotion" in installed and shutil.which("ffmpeg") and shutil.which("ffprobe"):
                (root / "scene.json").write_text('{"scene":"monolith","duration":0.2,"output":"other.mp4"}')
                preview = tool_json(proc, "sweat_motion_preview", path="scene.json", output="preview.mp4", backend="cpu")
                probe = tool_json(proc, "sweat_motion_probe", path="preview.mp4")
                check("mcp renders CPU preview", preview["ok"] and Path(preview["output"]) == root / "preview.mp4"
                      and (probe["width"], probe["height"], probe["fps"]) == (960, 540, 30))
                check("mcp preview overrides scene output and suppresses implicit contact sheet",
                      not (root / "other.mp4").exists() and not (root / "sweat_motion_contact.png").exists())


def main() -> int:
    print("=== Sweat Agent Dictionary & MCP Test Suite ===")

    # 1. Freshness & integrity
    res = subprocess.run(
        [str(ROOT / "build/gen-agent-dict"), "--check"], cwd=ROOT,
        capture_output=True,
        text=True,
    )
    check("dictionary freshness (--check)", res.returncode == 0, res.stderr.strip())

    d = json.loads((ROOT / "docs" / "agent" / "dictionary.json").read_text(encoding="utf-8"))
    lang = d["language"]
    names = {module["name"] for module in d["modules"]}
    missing = MODULE_DESCRIPTIONS - names
    check("all catalogued stdlib modules extracted", bool(MODULE_DESCRIPTIONS) and not missing and len(names) == lang["module_count"],
          f"missing={sorted(missing)}, extracted={len(names)}, reported={lang['module_count']}")
    zeros = [m["name"] for m in d["modules"] if m["symbol_count"] == 0]
    check("zero empty stdlib modules", len(zeros) == 0, f"empty={zeros}")
    check("symbol count > 1800", lang["symbol_count"] > 1800, f"got {lang['symbol_count']}")
    check("diagnostics count >= 40", lang["diagnostic_count"] >= 40, f"got {lang['diagnostic_count']}")
    check("AGENTS.md exists", (ROOT / "AGENTS.md").is_file())
    check("docs/agent/llms.txt exists", (ROOT / "docs" / "agent" / "llms.txt").is_file())
    check("docs/agent/llms-full.txt exists", (ROOT / "docs" / "agent" / "llms-full.txt").is_file())
    manifest = json.loads((ROOT / "docs" / "agent" / "mcp.json").read_text())
    check("docs/agent/mcp.json valid JSON", manifest["name"] == "sweat")
    config = manifest["mcpServers"]["sweat"]
    check("manifest selects native dictionary server", config["command"] == "build/sweat-mcp"
          and config["args"] == [] and MCP.is_file() and os.access(MCP, os.X_OK))

    # 2. Compile & run every recipe in the dictionary!
    with tempfile.TemporaryDirectory(prefix="sweat_recipe_test_") as td:
        for r in d["recipes"]:
            src_path = Path(td) / f"{r['name']}.swt"
            bin_path = Path(td) / r["name"]
            src_path.write_text(r["code"], encoding="utf-8")
            cmd = [str(SWEAT), "build", str(src_path), "-o", str(bin_path)]
            if r.get("forbid_unsafe"):
                cmd.append("--forbid-unsafe")
            b = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
            if b.returncode != 0:
                check(f"recipe:{r['name']} compile+run", False, f"build rc={b.returncode}\n{b.stderr}")
                continue
            run = subprocess.run([str(bin_path)], capture_output=True, text=True, timeout=30)
            got = run.stdout.strip()
            exp = r["expected_stdout"]
            check(
                f"recipe:{r['name']} compile+run",
                run.returncode == 0 and got == exp,
                f"rc={run.returncode} got={got!r} exp={exp!r} err={run.stderr!r}",
            )

    # 3. MCP server stdio JSON-RPC (newline-delimited)
    env = os.environ.copy()
    env["SWEAT_BIN"] = str(SWEAT)
    env["SWEAT_MCP_ROOT"] = str(ROOT)
    proc = subprocess.Popen(
        [MCP],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
    )
    try:
        r_init = mcp_exchange(proc, {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        check("mcp initialize", r_init.get("result", {}).get("serverInfo", {}).get("name") == "sweat-mcp")

        # Notification (no response expected)
        assert proc.stdin is not None
        proc.stdin.write(b'{"jsonrpc":"2.0","method":"notifications/initialized"}\n')
        proc.stdin.flush()

        r_ping = mcp_exchange(proc, {"jsonrpc": "2.0", "id": 2, "method": "ping"})
        check("mcp ping", r_ping.get("result") == {})

        r_res = mcp_exchange(proc, {"jsonrpc": "2.0", "id": 3, "method": "resources/list"})
        uris = [x["uri"] for x in r_res["result"]["resources"]]
        check("mcp resources/list", "sweat://guide/llms" in uris and "sweat://dictionary/json" in uris)
        check("all manifest resources advertised", sorted(uris) == sorted(manifest["resources"]))

        r_read = mcp_exchange(
            proc, {"jsonrpc": "2.0", "id": 4, "method": "resources/read", "params": {"uri": "sweat://guide/llms"}}
        )
        check("mcp resources/read llms", "# Sweat — AI Agent Primer" in r_read["result"]["contents"][0]["text"])
        for uri, path, mime in [
            ("sweat://architecture/bits", "agent/architecture.md", "text/markdown"),
            ("sweat://guide/full", "agent/llms-full.txt", "text/markdown"),
            ("sweat://dictionary/json", "agent/dictionary.json", "application/json"),
            ("sweat://spec/grammar", "grammar.lark", "text/plain"),
        ]:
            r = mcp_exchange(proc, {"jsonrpc": "2.0", "id": uri, "method": "resources/read",
                                    "params": {"uri": uri}}, framed=True)
            check(f"mcp exact resource {uri}", r["id"] == uri and r["result"]["contents"] ==
                  [{"uri": uri, "mimeType": mime, "text": (ROOT / "docs" / path).read_text()}])

        r_tools = mcp_exchange(proc, {"jsonrpc": "2.0", "id": 5, "method": "tools/list"})
        tnames = {t["name"] for t in r_tools["result"]["tools"]}
        tools = r_tools["result"]["tools"]
        check("mcp advertises 52 distinct tools", len(tnames) == len(tools) == 52)
        check("all manifest tools advertised exactly once", tnames == set(manifest["tools"]) and
              len(manifest["tools"]) == len(tnames))
        check("mcp tool schemas declare every required argument",
              all(t["description"] and t["inputSchema"]["type"] == "object" and
                  set(t["inputSchema"].get("required", [])) <= t["inputSchema"]["properties"].keys()
                  for t in tools))
        properties = {t["name"]: t["inputSchema"]["properties"] for t in r_tools["result"]["tools"]}
        check("mcp advertises stripped assembly", properties["sweat_asm"]["strip"]["type"] == "boolean")
        check("mcp exposes contract verification on check and gate",
              all(properties[tool]["verify_contracts"]["type"] == "boolean" for tool in ("sweat_check", "sweat_gate")))
        check("mcp exposes the native per-test allocation range on test and gate",
              all((field["type"], field["minimum"], field["maximum"]) == ("integer", 0, 2**63 - 1)
                  for field in (properties["sweat_test"]["max_allocs"], properties["sweat_gate"]["max_allocs"])))
        check("mcp exposes bit audit budgets",
              {"path", "features", "no_default_features", "forbid_unsafe"} <= properties["sweat_bit_audit"].keys()
              and (properties["sweat_bit_audit"]["max_bytes"]["maximum"],
                   properties["sweat_bit_audit"]["max_stack_bytes"]["maximum"]) == (1073741824, 67108864))
        check("mcp exposes bounded gate budgets",
              all((field["type"], field["minimum"], field["maximum"]) == ("integer", 1, maximum)
                  for field, maximum in ((properties["sweat_gate"]["max_bytes"], 1073741824),
                                         (properties["sweat_gate"]["max_stack_bytes"], 67108864))))
        limit_schema = properties["sweat_impact"]["limit"]
        check("mcp exposes the bounded impact limit",
              (limit_schema["type"], limit_schema["minimum"], limit_schema["maximum"])
              == ("integer", 1, 4294967295))
        check("mcp exposes build, test, simulate, gate and SDK workflow options",
              {"incremental", "target", "output", "emit_obj", "desktop_runtime"} <= properties["sweat_build"].keys()
              and "backend" in properties["sweat_motion_preview"]
              and {"list", "filter", "check_leaks"} <= properties["sweat_test"].keys()
              and "strict_security" in properties["sweat_lint"]
              and {"mode", "trace_file", "strict_state", "max_states", "max_depth", "jobs", "check_deadlock", "plant_bug", "html"} <= properties["sweat_simulate"].keys()
              and {"forbid_unsafe", "strict_security", "check_leaks", "simulate_mode", "max_bytes", "targets"} <= properties["sweat_gate"].keys()
              and {"query", "available_only"} <= properties["sweat_tools"].keys()
              and {"path", "output", "platform", "tag"} <= properties["sweat_spack_pack"].keys())
        targets = properties["sweat_verify"]["targets"]
        check("mcp exposes the supported verification targets",
              targets["type"] == "array" and targets["uniqueItems"] and
              sorted(targets["items"]["enum"]) == sorted(VERIFY_TARGETS))
        check("mcp advertises matching compiler feature selection",
              all({"features", "no_default_features"} <= properties[name].keys()
                  for name in ("sweat_fix", "sweat_check", "sweat_inspect"))
              and "deny_unused_must_use" in properties["sweat_fix"])

        r_guide = mcp_exchange(
            proc,
            {"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "sweat_guide", "arguments": {"topic": "pitfalls"}}},
        )
        check("mcp tool sweat_guide(pitfalls)", not r_guide["result"]["isError"] and "Option.none" in r_guide["result"]["content"][0]["text"])
        r_arch = mcp_exchange(
            proc,
            {"jsonrpc": "2.0", "id": 61, "method": "tools/call", "params": {"name": "sweat_guide", "arguments": {"topic": "architecture"}}},
        )
        check("mcp tool sweat_guide(architecture)",
              not r_arch["result"]["isError"] and "# Sweat Bit-Complete Systems Architecture" in r_arch["result"]["content"][0]["text"])
        bit_audit = tool_json(proc, "sweat_bit_audit", path=str(ROOT / "examples" / "hello"))
        check("mcp sweat_bit_audit audits hello to the bit",
              bit_audit["ok"] and bit_audit["binary"]["bytes"] == 840
              and bit_audit["elf"] == {"pie": True, "zero_interp": True, "zero_rwx": True, "nx_stack": True,
                                       "sections": bit_audit["elf"]["sections"]}
              and bit_audit["pages"]["text_bytes"] == 76 and bit_audit["pages"]["rodata_bytes"] == 14
              and bit_audit["pages"]["total_mapped_4k"] == 1
              and bit_audit["stack_depth"]["max_stack_bytes"] > 0
              and bit_audit["safety"]["findings_count"] == 0, str(bit_audit)[:400])
        check("mcp sweat_bit_audit rejects paths outside the root",
              mcp_tool(proc, "sweat_bit_audit", path="/etc/hosts")["isError"])

        r_mods = mcp_exchange(
            proc,
            {"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "sweat_list_modules", "arguments": {}}},
        )
        check("mcp tool sweat_list_modules", "std.sqlite" in r_mods["result"]["content"][0]["text"] and "std.wayland" in r_mods["result"]["content"][0]["text"])

        r_mod = mcp_exchange(
            proc,
            {"jsonrpc": "2.0", "id": 8, "method": "tools/call", "params": {"name": "sweat_module", "arguments": {"name": "sqlite"}}},
        )
        check("mcp tool sweat_module(sqlite)", not r_mod["result"]["isError"] and "open_memory" in r_mod["result"]["content"][0]["text"])

        r_srch = mcp_exchange(
            proc,
            {"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": {"name": "sweat_search", "arguments": {"query": "chacha20poly1305"}}},
        )
        check("mcp tool sweat_search", "std.pqc" in r_srch["result"]["content"][0]["text"])
        check_search_ranking(proc)

        r_exp = mcp_exchange(
            proc,
            {"jsonrpc": "2.0", "id": 10, "method": "tools/call", "params": {"name": "sweat_explain", "arguments": {"code": "E1801"}}},
        )
        check("mcp tool sweat_explain(E1801)", "forbid(unsafe)" in r_exp["result"]["content"][0]["text"])

        r_rec = mcp_exchange(
            proc,
            {"jsonrpc": "2.0", "id": 11, "method": "tools/call", "params": {"name": "sweat_recipe", "arguments": {"name": "sqlite_transactional"}}},
        )
        check("mcp tool sweat_recipe", "Db.open_memory" in r_rec["result"]["content"][0]["text"])

        r_chk_ok = mcp_exchange(
            proc,
            {
                "jsonrpc": "2.0",
                "id": 12,
                "method": "tools/call",
                "params": {
                    "name": "sweat_check",
                    "arguments": {"source": "module main\nfn main() io -> Unit {\n  print(\"ok\")\n}\n", "forbid_unsafe": True},
                },
            },
        )
        check("mcp tool sweat_check (valid)", not r_chk_ok["result"]["isError"], r_chk_ok["result"]["content"][0]["text"])

        r_chk_bad = mcp_exchange(
            proc,
            {
                "jsonrpc": "2.0",
                "id": 13,
                "method": "tools/call",
                "params": {
                    "name": "sweat_check",
                    "arguments": {"source": "module main\nfn main() -> Unit {\n  print(\"missing io\")\n}\n"},
                },
            },
        )
        check("mcp tool sweat_check (catches E0801)", r_chk_bad["result"]["isError"] and "E0801" in r_chk_bad["result"]["content"][0]["text"])

        r_insp = mcp_exchange(
            proc,
            {
                "jsonrpc": "2.0",
                "id": 14,
                "method": "tools/call",
                "params": {"name": "sweat_inspect", "arguments": {"path": str(ROOT / "examples" / "taseos-sweat"), "workspace": True}},
            },
        )
        check("mcp tool sweat_inspect (workspace)", not r_insp["result"]["isError"] and "tase" in r_insp["result"]["content"][0]["text"])

        r_fmt = mcp_exchange(
            proc,
            {
                "jsonrpc": "2.0",
                "id": 15,
                "method": "tools/call",
                "params": {"name": "sweat_format", "arguments": {"source": "module main\nfn main() -> Unit {\nlet x = 1\nlet _ = x\n}\n"}},
            },
        )
        check("mcp tool sweat_format", not r_fmt["result"]["isError"] and "  let x = 1" in r_fmt["result"]["content"][0]["text"])
        clean = r_fmt["result"]["content"][0]["text"]
        dirty = clean.replace("  let x", "let x")
        checked = mcp_tool(proc, "sweat_format", source=dirty, check=True)
        check("mcp checks inline formatting without applying the edits",
              checked["isError"] and "E0700" in checked["content"][0]["text"]
              and not mcp_tool(proc, "sweat_format", source=clean, check=True)["isError"])
        check("mcp validates inline check flag", mcp_tool(proc, "sweat_format", source=dirty, check="false")["isError"])
        with tempfile.TemporaryDirectory(dir=ROOT / "build") as tmp:
            target = Path(tmp) / "dirty.swt"
            target.write_text(dirty)
            for blank in ("", "  \n"):
                mcp_tool(proc, "sweat_format", source=blank, path=str(target))
                check(f"mcp keeps {blank!r} inline without writing to path", target.read_text() == dirty)

        r_unk = mcp_exchange(proc, {"jsonrpc": "2.0", "id": 16, "method": "nonexistent/method"})
        check("mcp unknown method -> -32601", r_unk.get("error", {}).get("code") == -32601)

        # Hardening: hostile arguments/framing must yield JSON-RPC errors, never a dead server
        r_lim = mcp_exchange(
            proc,
            {
                "jsonrpc": "2.0",
                "id": 18,
                "method": "tools/call",
                "params": {"name": "sweat_search", "arguments": {"query": "sha", "limit": "abc"}},
            },
        )
        check("mcp malformed `limit` is tolerated", "result" in r_lim and not r_lim["result"]["isError"])

        r_par = mcp_exchange(proc, {"jsonrpc": "2.0", "id": 19, "method": "tools/call", "params": []})
        check("mcp non-object params -> -32602", r_par.get("error", {}).get("code") == -32602)

        assert proc.stdin is not None and proc.stdout is not None
        proc.stdin.write(b"[1,2,3]\n")
        proc.stdin.flush()
        r_arr = json.loads(proc.stdout.readline().decode("utf-8"))
        check("mcp non-object message -> -32700", r_arr.get("error", {}).get("code") == -32700)

        # Negative Content-Length is fatal (its body boundary is
        # unknown), so it is pinned on this process after
        # check_frames below, followed by a ping in a fresh process.

        with tempfile.TemporaryDirectory(dir=ROOT / "build") as tmp:
            pkg = Path(tmp)
            (pkg / "sweat.json").write_text(json.dumps({
                "name": "feature", "features": {"default": ["basic"], "basic": [], "extra": []},
            }))
            (pkg / "src").mkdir()
            source = pkg / "src/main.swt"
            text = '''module feature.main
@cfg(feature = "basic")
fn regular() -> Unit { print("basic") }
@cfg(feature = "extra")
fn extra() -> Unit { print("extra") }
fn main() -> Unit {}
'''
            source.write_text(text)
            options = dict(path=tmp, no_default_features=True)
            check("mcp check can omit default features", mcp_tool(proc, "sweat_check", path=tmp)["isError"]
                  and not mcp_tool(proc, "sweat_check", **options)["isError"])
            fixed = mcp_tool(proc, "sweat_fix", **options, features="extra", apply=True)
            check("mcp fixes only the enabled feature configuration", not fixed["isError"] and
                  source.read_text() == text.replace("extra() ->", "extra() io ->"))
            check("mcp refuses invalid fix lint flags",
                  mcp_tool(proc, "sweat_fix", path=tmp, deny_unused_must_use="false")["isError"])

        with tempfile.TemporaryDirectory(dir=ROOT / "build") as tmp:
            source = Path(tmp) / "fix.swt"
            bad = 'module main\nfn main() -> Unit {\n  print("hello")\n}\n'
            source.write_text(bad)
            preview = mcp_tool(proc, "sweat_fix", path=str(source))
            check("mcp sweat_fix defaults to dry-run", not preview["isError"] and
                  json.loads(preview["content"][0]["text"])["dry_run"] and source.read_text() == bad)
            applied = mcp_tool(proc, "sweat_fix", path=str(source), apply=True)
            check("mcp sweat_fix applies explicit edits", not applied["isError"] and
                  not json.loads(applied["content"][0]["text"])["dry_run"] and
                  source.read_text() == bad.replace("main() ->", "main() io ->"))

        r_args = mcp_exchange(proc, {"jsonrpc": "2.0", "id": 22, "method": "tools/call",
                                     "params": {"name": "sweat_guide", "arguments": []}})
        check("mcp rejects empty array tool arguments", r_args.get("error", {}).get("code") == -32602)

        proc.stdin.write(b'{"jsonrpc":"2.0","method":"notifications/initialized","params":[]}\n')
        r_ping = mcp_exchange(proc, {"jsonrpc": "2.0", "id": 23, "method": "ping"})
        check("mcp sends no response to notifications", r_ping.get("id") == 23)

        r_fix = mcp_exchange(proc, {"jsonrpc": "2.0", "id": 24, "method": "tools/call",
                                    "params": {"name": "sweat_fix",
                                               "arguments": {"path": str(ROOT), "apply": "false"}}})
        check("mcp requires a boolean to apply fixes", r_fix["result"]["isError"])

        # Framed (Content-Length) mode
        r_framed = mcp_exchange(proc, {"jsonrpc": "2.0", "id": 17, "method": "ping"}, framed=True)
        check("mcp Content-Length framing", r_framed.get("result") == {})
        check_frames(proc)

        # Fatal framing on the main process: a framed -32700, then the
        # session closes without executing the trailing ping as a new
        # command (EOF right after the error). Ping works again in a
        # fresh process.
        assert proc.stdin is not None and proc.stdout is not None
        proc.stdin.write(b"Content-Length: -1\r\n\r\n"
                         + b'{"jsonrpc":"2.0","id":20,"method":"ping"}\n')
        proc.stdin.flush()
        r_neg = mcp_response(proc, True)
        neg_eof = proc.stdout.read(1) == b""
        neg_rc = proc.wait(timeout=10)
        check("mcp negative Content-Length rejected as framed -32700",
              r_neg.get("error", {}).get("code") == -32700 and r_neg.get("id") is None)
        check("mcp negative Content-Length closes without executing its body", neg_eof and neg_rc == 0)
        with subprocess.Popen([MCP], cwd=ROOT, stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=env) as fresh:
            r_fresh = mcp_exchange(fresh, {"jsonrpc": "2.0", "id": 20, "method": "ping"})
            check("mcp survives malformed frames in a fresh process", r_fresh.get("result") == {})
    finally:
        if proc.stdin:
            proc.stdin.close()
        proc.wait(timeout=10)
    check_subprocesses(env)
    check_workflows(env)
    check_simulate(env)

    print(f"\nResult: {passed}/{passed + failed} passed, {failed} failed")
    return 0 if failed == 0 else 1


def check_simulate(base_env: dict[str, str]) -> None:
    env = dict(base_env)
    env["SWEAT_MCP_EXEC"] = "1"
    env["SWEAT_MCP_ROOT"] = str(ROOT)
    with tempfile.TemporaryDirectory(dir=ROOT / "build", prefix="sweat_mcp_sim_") as td:
        tmp = Path(td)
        trace_ok = tmp / "sqlite.jsonl"
        emitted = subprocess.run(
            [str(SWEAT), "test", "--simulate", "examples/sim-sqlite-tx", "--emit-trace", str(trace_ok)],
            cwd=ROOT, capture_output=True, text=True, timeout=60,
        )
        check("mcp sim fixture emits live sqlite trace", emitted.returncode == 0 and trace_ok.is_file(), emitted.stderr)
        trace_drift = tmp / "sqlite-drift.jsonl"
        trace_drift.write_text(trace_ok.read_text().replace('"visible_a":10', '"visible_a":999', 1))
        html_out = tmp / "bfs.html"
        saved_ce = tmp / "counterexample.jsonl"

        with subprocess.Popen([MCP], cwd=ROOT, stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=env) as proc:
            sim_counter = tool_json(proc, "sweat_simulate", path="examples/sim-counter", mode="simulate", exhaustive=True)
            check("mcp sweat_simulate runs Model exhaustive check",
                  sim_counter["operation"] == "test" and sim_counter["status"] == "pass" and sim_counter["runs"] == 6)
            replay = tool_json(proc, "sweat_simulate", path="examples/sim-counter", replay=sim_counter["lastReplayToken"])
            check("mcp sweat_simulate accepts a Model replay report",
                  replay["operation"] == "replay" and replay["status"] == "pass")

            plain = mcp_tool(proc, "sweat_simulate", path="examples/hello")
            check("mcp sweat_simulate rejects ordinary program output",
                  plain["isError"] and "Hello, world!" in plain["content"][0]["text"])
            wrong_html = tmp / "wrong-operation.html"
            wrong = mcp_tool(proc, "sweat_simulate", path="examples/sim-sqlite-tx", mode="simulate", html=str(wrong_html))
            check("mcp sweat_simulate refuses to publish a different operation's report",
                  wrong["isError"] and "bfs" in wrong["content"][0]["text"] and not wrong_html.exists())

            bfs_ok = tool_json(proc, "sweat_simulate", path="examples/sim-sqlite-tx", mode="bfs",
                               check_deadlock=True, jobs=2, max_states=1000, max_depth=32)
            check("mcp sweat_simulate runs StateModel BFS pass",
                  bfs_ok["operation"] == "bfs" and bfs_ok["status"] == "pass" and bfs_ok["statesVisited"] == 45)

            bfs_bug = tool_json(proc, "sweat_simulate", path="examples/sim-sqlite-tx", mode="bfs",
                                plant_bug=True, html=str(html_out), save_trace=str(saved_ce))
            check("mcp sweat_simulate returns structured BFS counterexample, HTML report and saved JSONL trace",
                  bfs_bug["status"] == "fail" and bfs_bug["failure"]["shortestSteps"] == 3
                  and html_out.is_file() and "<script" not in html_out.read_text()
                  and saved_ce.is_file())

            replay_ce = tool_json(proc, "sweat_simulate", path="examples/sim-sqlite-tx", mode="trace",
                                  trace_file=str(saved_ce), strict_state=True)
            check("mcp sweat_simulate replays saved BFS counterexample against fixed model",
                  replay_ce["status"] == "fail" and replay_ce["failure"]["kind"] == "state_mismatch"
                  and replay_ce["failure"]["line"] == 4 and replay_ce["failure"]["field"] == "visible_a")

            tr_pass = tool_json(proc, "sweat_simulate", path="examples/sim-sqlite-tx", mode="trace",
                                trace_file=str(trace_ok), strict_state=True)
            check("mcp sweat_simulate validates live JSONL trace",
                  tr_pass["operation"] == "trace" and tr_pass["status"] == "pass" and tr_pass["stepsValidated"] == 17)

            tr_fail = tool_json(proc, "sweat_simulate", path="examples/sim-sqlite-tx", mode="trace",
                                trace_file=str(trace_drift), strict_state=True)
            check("mcp sweat_simulate pinpoints trace field divergence",
                  tr_fail["status"] == "fail" and tr_fail["failure"]["kind"] == "state_mismatch"
                  and tr_fail["failure"]["line"] == 3 and tr_fail["failure"]["field"] == "visible_a")

            check("mcp sweat_simulate rejects mixed BFS and trace options",
                  mcp_tool(proc, "sweat_simulate", path="examples/sim-sqlite-tx", mode="bfs", trace_file=str(trace_ok))["isError"])
            check("mcp sweat_simulate confines trace_file to SWEAT_MCP_ROOT",
                  mcp_tool(proc, "sweat_simulate", path="examples/sim-sqlite-tx", mode="trace", trace_file="/etc/hosts")["isError"])
            check("mcp sweat_simulate refuses overwriting existing HTML output",
                  mcp_tool(proc, "sweat_simulate", path="examples/sim-sqlite-tx", mode="bfs", html=str(html_out))["isError"])

            gate_ok = tool_json(proc, "sweat_gate", path="examples/hello", max_bytes=1024, max_stack_bytes=4096,
                                verify_codegen=True, strict_security=True)
            check("mcp sweat_gate passes clean project within max_bytes and max_stack_bytes budgets",
                  gate_ok["ok"] and gate_ok["budgetOk"] and gate_ok["bytes"] <= 1024
                  and gate_ok["stages"]["check"]["ok"] and gate_ok["stages"]["lint"]["ok"]
                  and gate_ok["stages"]["safetyAudit"]["ok"] and gate_ok["stages"]["test"]["ok"]
                  and gate_ok["stages"]["stackDepth"]["ok"]
                  and 0 < gate_ok["stages"]["stackDepth"]["maxStackBytes"] <= 4096)

            gate_stack_over = tool_json(proc, "sweat_gate", path="examples/hello", max_stack_bytes=1)
            check("mcp sweat_gate catches max_stack_bytes ceiling violation",
                  not gate_stack_over["ok"] and not gate_stack_over["stages"]["stackDepth"]["ok"]
                  and any("stack depth" in f for f in gate_stack_over["failures"]))

            gate_over = tool_json(proc, "sweat_gate", path="examples/hello", max_bytes=500)
            check("mcp sweat_gate catches max_bytes ceiling violation",
                  not gate_over["ok"] and not gate_over["budgetOk"]
                  and any("exceeds max_bytes" in f for f in gate_over["failures"]))

            gate_bfs = tool_json(proc, "sweat_gate", path="examples/sim-sqlite-tx",
                                 simulate_mode="bfs", check_deadlock=True, max_states=1000)
            check("mcp sweat_gate runs combined check+lint+audit+test+bfs+build",
                  gate_bfs["ok"] and gate_bfs["stages"]["simulate"]["ok"]
                  and gate_bfs["stages"]["simulate"]["report"]["statesVisited"] == 45)

            incomplete = tool_json(proc, "sweat_gate", path="examples/sim-counter", simulate_mode="simulate",
                                   exhaustive=True, runs=1)
            check("mcp sweat_gate preserves incomplete simulation reports",
                  not incomplete["ok"] and not incomplete["stages"]["simulate"]["ok"]
                  and incomplete["stages"]["simulate"]["report"]["status"] == "incomplete")
            non_model = tool_json(proc, "sweat_gate", path="examples/hello", simulate_mode="bfs")
            sim_stage = non_model["stages"]["simulate"]
            check("mcp sweat_gate keeps its JSON scorecard valid on non-model output",
                  not non_model["ok"] and not sim_stage["ok"] and "report" not in sim_stage
                  and "Hello, world!" in sim_stage["diagnostics"] and non_model["stages"]["build"]["ok"])

            check("mcp sweat_gate confines path to SWEAT_MCP_ROOT",
                  mcp_tool(proc, "sweat_gate", path="/etc/hosts")["isError"])


if __name__ == "__main__":
    raise SystemExit(main())
