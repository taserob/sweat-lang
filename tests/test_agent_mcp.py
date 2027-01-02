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

import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
# Scratch builds (for example under build/.gap-mcp-tests/) can be exercised
# without touching the in-tree binaries by pointing SWEAT_MCP_BIN /
# SWEAT_BIN (and SWEAT_DOCS_DIR, preserved through the environment) at them.
# Defaults are exactly the historical in-tree locations.
MCP = Path(os.environ.get("SWEAT_MCP_BIN") or ROOT / "build" / "sweat-mcp").resolve()
DICT_GEN = MCP.with_name("gen-agent-dict")
if not DICT_GEN.is_file():
    DICT_GEN = ROOT / "build" / "gen-agent-dict"
DOCS_ROOT = Path(os.environ.get("SWEAT_DOCS_DIR") or ROOT / "docs").resolve()
# The read-only catalog, in tools/list order. Everything else (25 tools) is
# hidden by Catalog.add when SWEAT_MCP_READ_ONLY=1: sweat_edit is the newest
# of the hidden writes, sweat_read stays visible for inspection sessions.
READ_ONLY_TOOLS = [
    "sweat_onboarding", "sweat_guide", "sweat_list_modules", "sweat_module",
    "sweat_search", "sweat_explain", "sweat_recipe", "sweat_check",
    "sweat_inspect", "sweat_outline", "sweat_hash", "sweat_effect_set",
    "sweat_failure_points", "sweat_callers", "sweat_callees", "sweat_impls",
    "sweat_diagnostics", "sweat_lint", "sweat_bit_audit", "sweat_doctor",
    "sweat_audit",
    "sweat_symbol_at", "sweat_references", "sweat_rename", "sweat_ast",
    "sweat_impact", "sweat_skills", "sweat_read", "sweat_tools",
    "sweat_tool_help", "sweat_sgit_worktree_list", "sweat_sgit_worktree_status",
    "sweat_gpu_doctor", "sweat_gpu_reflect", "sweat_eval_list", "sweat_eval_compare",
]
HIDDEN_READ_ONLY_TOOLS = [
    "sweat_fix", "sweat_format", "sweat_init", "sweat_build", "sweat_verify",
    "sweat_test", "sweat_simulate", "sweat_gate", "sweat_run", "sweat_bench",
    "sweat_tree", "sweat_expand", "sweat_bloat", "sweat_asm",
    "sweat_api_check", "sweat_safety_audit", "sweat_doc", "sweat_edit",
    "sweat_generate_schema", "sweat_sim", "sweat_optimize",
    "sweat_spack_inspect", "sweat_spack_pack", "sweat_spack_build",
    "sweat_motion_probe", "sweat_motion_inspect", "sweat_motion_beats",
    "sweat_motion_preview",
    "sweat_sgit_worktree_create", "sweat_sgit_worktree_commit",
    "sweat_sgit_worktree_remove", "sweat_gpu_render", "sweat_eval_run",
]
VERIFY_TARGETS = ["x86_64-linux", "aarch64-linux", "wasm32", "uefi-x64",
                  "macos-aarch64", "windows-x64", "ios-arm64", "ios-simulator-arm64"]
ANDROID_TARGETS = ["x86_64-linux-android", "aarch64-linux-android"]
CATALOG = ROOT / "tools/agent-dict/src/catalog.swt"
MODULE_DESCRIPTIONS = set(re.findall(r'if name == "(std\.\w+)"', CATALOG.read_text()))

if os.environ.get("SWEAT_BIN"):
    SWEAT = Path(os.environ["SWEAT_BIN"]).expanduser().resolve()
else:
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


def check_intrinsics(runtime: dict) -> None:
    # Use the advertised types and effects as caller signatures. These
    # functions are checked only: none of the low-level calls may execute.
    functions = runtime["functions"]
    prelude = ["module runtime_calls", "use std.rt (Buf)", "fn callback() -> Int { 0 }"]
    by_target = {"x86_64-linux": [], "wasm32": []}
    names = []
    for sig in functions:
        call = sig.split(" /*", 1)[0]
        parsed = re.fullmatch(r"fn (\w+)(?:\[[^]]+\])?\((.*)\)([^()]*) -> (\S+)", call)
        assert parsed, sig
        name, params, effects, result = parsed.groups()
        names.append(name)
        params = re.sub(r"\b[ST]\b", "Int", params)
        result = re.sub(r"\bT\b", "Int", result)
        args = ", ".join(arg.split(":")[0] for arg in params.split(", ") if arg)
        if name == "fn_addr":
            params, args = "", "callback"
        target = "wasm32" if name.startswith("wasi_") else "x86_64-linux"
        by_target[target].append(f"fn check_{name}({params}){effects} -> {result} {{ std.rt.{name}({args}) }}")
    registered = []
    for raw_line in (ROOT / "compiler/src/types.swt").read_text().splitlines():
        m_lit = re.search(r'add_intr\([^\n]*p\.mod_std_rt, "(\w+)"', raw_line)
        if m_lit:
            registered.append(m_lit.group(1))
            continue
        m_tbl = re.search(r'let tbl = str_lit\("([^"]+)"\)', raw_line)
        if m_tbl:
            for entry in m_tbl.group(1).split(";"):
                if not entry:
                    continue
                fl = ord(entry[0]) - 48 if ord(entry[0]) <= 57 else ord(entry[0]) - 55
                if (fl >> 2) == 0:
                    registered.append(entry[3:])
    check("dictionary runtime matches public compiler registrations",
          names == [item for item in registered if item != "envp_base"]
          and len(set(names)) == len(names) and runtime["symbol_count"] == len(names) + 1
          and runtime["structs"] == [{"name": "Buf", "methods": [],
                                      "fields": ["pub ptr: RawPtr", "pub len: USize", "pub cap: USize"]}])
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "runtime_calls.swt"
        for target, calls in by_target.items():
            path.write_text("\n".join(prelude + calls + ["fn main() {}"]) + "\n")
            p = subprocess.run([SWEAT, "check", path, "--human", "--target", target],
                               capture_output=True, text=True, timeout=30)
            check(f"compiler accepts {len(calls)} {target} runtime call shapes",
                  bool(calls) and p.returncode == 0, p.stderr[:2000])


def check_search_ranking(proc: subprocess.Popen) -> None:
    def hits(query, **kwargs):
        return tool_text(proc, "sweat_search", query=query, **kwargs).splitlines()[1:]

    top = hits("ZIP", kind="fn", limit=1)
    check("mcp exact generic function before type mentions",
          len(top) == 1 and "`std.collections`: `fn zip[" in top[0])
    io = tool_text(proc, "sweat_module", name="std.io")
    for name in ("println", "print", "eprintln", "eprint"):
        sig = f"fn {name}(s: String) io -> Unit"
        match = hits(name, kind="fn", module="io", limit=1)
        check(f"mcp std.io {name} intrinsic in module and search",
              sig in io and len(match) == 1 and sig in match[0])
    rt = tool_text(proc, "sweat_module", name="rt")
    check("mcp runtime module documents visibility, resource and effects",
          "envp_base" not in rt and "Buf is a resource" in rt and "fn async_yield() async -> Unit" in rt
          and "fn syscall(number: Int) unsafe io -> Int" in rt and "wasi_" in rt)
    index = tool_text(proc, "sweat_module", name="std.rt", compact=True)
    core = tool_text(proc, "sweat_module", name="core", compact=True)
    check("mcp compact module indexes include only names and lookup guidance",
          len(index) < len(rt) // 2 and "`to_usize`" in index and "fn to_usize" not in index
          and "envp_base" not in index and "sweat_search" in index
          and "`Map[K, V]`" in core and "`String`" in core and "fn split_once" not in core)
    check("mcp rejects non-boolean compact option", mcp_tool(proc, "sweat_module", name="io", compact=1)["isError"])
    for name, sig in (("to_int", "[T](x: T) -> Int"), ("to_usize", "[T](x: T) -> USize"),
                      ("checked_add", "[T](a: T, b: T) -> Option[T]"), ("heap_alloc_count", "() -> U64"),
                      ("alloc_scope_begin", "(max_alloc_bytes: U64, max_copy_bytes: U64) -> U64")):
        expected = f"fn {name}{sig}"
        check(f"mcp finds std.rt.{name}", expected in rt and
              expected in "".join(hits(name, kind="fn", module="rt", limit=1)) and
              expected in "".join(hits(f"std.rt.{name}", limit=1)))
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
    for query, expected in (
        ("exit process code", "`std.proc`: `fn exit("),
        ("std.proc.exit", "`std.proc`: `fn exit("),
        ("Map.get", "Map[K, V]`: `fn get("),
        ("std.core.Map.get", "Map[K, V]`: `fn get("),
        ("get map", "Map[K, V]`: `fn get("),
        ("parse integer", "fn parse_int("),
        ("integer\u2003parse", "fn parse_int("),
        ("parse int from string", "fn parse_int("),
        ("pars int", "fn parse_int("),
        ("sleep milliseconds", "fn sleep_ms("),
        ("sort integers", "fn sort_ints("),
        ("eprint stderr", "`std.io`: `fn eprint("),
        ("standard output print", "`std.io`: `fn print("),
        ("std.io stdin", "`std.io`: `fn stdin_lines("),
        ("std.rt args argv", "`std.rt`: `fn argv("),
        ("std.env command line arguments count", "`std.env`: `fn arg_count("),
    ):
        rows = hits(query, limit=1)
        check(f"mcp search ranks {query!r}", len(rows) == 1 and expected in rows[0], str(rows))
    check("mcp matches environment variable abbreviations",
          "fn var_opt(" in "".join(hits("environment variable", kind="fn", limit=3)))
    check("mcp search avoids mid-word matches and requires all meaningful terms",
          "from_f64_shortest" not in "".join(hits("test fn"))
          and not hits("exit unknownzz") and not hits("map keyzzy"))
    broad = hits("string", limit=100)
    check("mcp deterministic bounded ranking", len(broad) == 100 and broad == hits("string", limit=100))
    for query in (" ".join(["a"] * 65), ".".join(["a"] * 65), "界" * 1366):
        r = mcp_tool(proc, "sweat_search", query=query)
        check("mcp bounds search terms and bytes", r["isError"] and "at most" in r["content"][0]["text"])
    check("mcp accepts search boundaries",
          not hits("x" * 4096) and not hits(" ".join(["unknownzz"] * 64)))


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
        for rel, source in (("build/sweat-mcp", MCP), ("build/gen-agent-dict", DICT_GEN),
                            ("docs/grammar.lark", DOCS_ROOT / "grammar.lark")):
            shutil.copy2(source, root / rel)
        for rel in ("compiler", "tools"):
            (root / rel).symlink_to(ROOT / rel)
        caller = root / "caller"
        caller.mkdir()
        # This scenario pins beside-the-binary docs resolution, so a
        # caller-supplied SWEAT_DOCS_DIR must not leak into the child.
        beside_env = dict(env)
        beside_env.pop("SWEAT_DOCS_DIR", None)
        result = subprocess.run(
            [root / "build/sweat-mcp"], cwd=caller, env=beside_env, timeout=30, check=True,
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
        (root / "docs/grammar.lark").unlink()
        for scenario in ("missing sources", "missing generator"):
            if scenario == "missing generator":
                (root / "build/gen-agent-dict").unlink()
            result = subprocess.run(
                [root / "build/sweat-mcp"], cwd=caller, timeout=30,
                env=dict(env, SWEAT_DOCS_DIR=str(root / "docs")),
                input=b"", capture_output=True,
            )
            check(f"mcp explains how to install a missing dictionary ({scenario})",
                  result.returncode != 0 and b"SWEAT_DOCS_DIR" in result.stderr
                  and b"docs/" in result.stderr and not result.stdout)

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
    android = tool_json(proc, "sweat_verify", path="main.swt", targets=ANDROID_TARGETS, forbid_unsafe=True)
    check("mcp verifies both Android architectures", android["ok"] and
          [r["target"] for r in android["results"]] == ANDROID_TARGETS and android["passed"] == 2)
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
        check(f"mcp {tool} rejects mistyped verify_traps",
              mcp_tool(proc, tool, path=path.name, verify_traps="false")["isError"])

    traps_ok_src = """module trap_ok
fn safe_div(x: Int, d: Int) -> Int {
  requires d > 0
  x / d
}
fn open_add(x: Int) -> Int { x + 1 }
fn main() {
  let _ = safe_div(10, 2)
  let _ = open_add(1)
}
"""
    traps_inline = tool_json(proc, "sweat_check", source=traps_ok_src, verify_traps=True)
    traps_obj = traps_inline.get("traps", {})
    check("mcp sweat_check verify_traps returns per-function open-traps scorecard",
          traps_inline["ok"] and traps_inline["diagnostics"] == []
          and traps_obj.get("proved") == 1 and traps_obj.get("refuted") == 0
          and traps_obj.get("residual") == 1 and traps_obj.get("total") == 2
          and any(f["name"] == "safe_div" and f["proved"] == 1 for f in traps_obj.get("functions", []))
          and any(o["fn"] == "open_add" and o["kind"] == "overflow" and o["status"] == "residual"
                  for o in traps_obj.get("open", [])),
          str(traps_inline))

    trap_path = root / "trap_gate.swt"
    trap_path.write_text(traps_ok_src)
    trap_gate = tool_json(proc, "sweat_gate", path=trap_path.name, verify_traps=True)
    check("mcp sweat_gate summarizes traps scorecard without executing code",
          trap_gate["ok"] and not trap_gate["execEnabled"]
          and trap_gate["stages"]["check"].get("traps") == {"proved": 1, "refuted": 0, "residual": 1, "total": 2},
          str(trap_gate))

    trap_path.write_text("module trap_bad\nfn boom(x: Int) -> Int { x / 0 }\nfn main() {}\n")
    bad_chk = mcp_tool(proc, "sweat_check", path=trap_path.name, verify_traps=True)
    bad_body = json.loads(bad_chk["content"][0]["text"])
    check("mcp sweat_check verify_traps fails on E1911 refuted trap",
          bad_chk["isError"] and not bad_body["ok"]
          and bad_body.get("traps", {}).get("refuted") == 1
          and any(d.get("code") == "E1911" for d in bad_body.get("diagnostics", [])),
          str(bad_body))
    bad_gate = tool_json(proc, "sweat_gate", path=trap_path.name, verify_traps=True)
    bad_stage = bad_gate["stages"]["check"]
    check("mcp sweat_gate stops on refuted E1911 trap",
          not bad_gate["ok"] and not bad_stage["ok"]
          and bad_stage.get("traps", {}).get("refuted") == 1
          and "E1911" in bad_stage.get("diagnostics", "")
          and set(bad_gate["stages"]) == {"check"},
          str(bad_gate))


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


def check_read_edit(proc: subprocess.Popen, root: Path) -> None:
    """sweat_read revisions drive guarded fragment edits; paths stay inside
    the working directory / write root and regular .swt files only."""
    guarded = root / "guarded"
    (guarded / "sub").mkdir(parents=True)
    target = guarded / "main.swt"
    original = "module guarded\n// café ⚡\nfn main() -> Unit { let x = 1 }\n"
    target.write_text(original, encoding="utf-8")
    (guarded / "sub" / "inner.swt").write_text("module inner\n", encoding="utf-8")
    (guarded / "note.txt").write_text("hello\n", encoding="utf-8")
    outside = root.parent / "guarded_outside.swt"
    outside.write_text("module outside\n", encoding="utf-8")

    def read_ok(path):
        return tool_json(proc, "sweat_read", path=path)

    body = read_ok("guarded/main.swt")
    revision = hashlib.sha256(original.encode("utf-8")).hexdigest()
    check("mcp sweat_read returns normalized path, byte count, text and revision",
          body == {"path": "guarded/main.swt", "bytes": len(original.encode("utf-8")),
                   "revision": revision, "text": original}, str(body)[:200])
    check("mcp sweat_read normalizes a ./ prefix",
          read_ok("./guarded/main.swt") == body)
    check("mcp sweat_read reads a nested file",
          read_ok("guarded/sub/inner.swt")["text"] == "module inner\n")

    (guarded / "link.swt").symlink_to(target)
    (guarded / "dirlink").symlink_to(guarded / "sub", target_is_directory=True)
    os.link(target, guarded / "hard.swt")
    (guarded / "dir.swt").mkdir()
    (guarded / "badutf.swt").write_bytes(b"module badutf\n\xff\n")
    (guarded / "big.swt").write_text("module big\n" + "a" * 4194304, encoding="utf-8")
    rejected = [
        ("absolute inside the root", str(target)),
        ("absolute outside the root", str(outside)),
        ("parent escape", "../guarded_outside.swt"),
        ("embedded parent component", "guarded/../guarded/main.swt"),
        ("empty component", "guarded//main.swt"),
        ("backslash separator", "guarded\\main.swt"),
        ("home-relative path", "~/main.swt"),
        ("trailing-space path", "guarded/main.swt "),
        ("non-.swt extension", "guarded/note.txt"),
        ("uppercase extension", "guarded/main.SWT"),
        ("no extension", "guarded/sub"),
        ("bare extension", ".swt"),
        ("missing file", "guarded/missing.swt"),
        ("directory named .swt", "guarded/dir.swt"),
        ("symlinked file", "guarded/link.swt"),
        ("hardlinked file", "guarded/hard.swt"),
        ("invalid UTF-8", "guarded/badutf.swt"),
        ("oversized source", "guarded/big.swt"),
    ]
    for label, path in rejected:
        refused = mcp_tool(proc, "sweat_read", path=path)
        check(f"mcp sweat_read rejects {label}", refused["isError"], refused["content"][0]["text"][:160])
    refused = mcp_tool(proc, "sweat_read", path="guarded/dirlink/inner.swt")
    check("mcp sweat_read rejects a symlinked directory component",
          refused["isError"] and "cannot open source directory" in refused["content"][0]["text"],
          refused["content"][0]["text"][:160])
    refused = mcp_tool(proc, "sweat_read", path=123)
    check("mcp sweat_read rejects a non-string path",
          refused["isError"] and "path" in refused["content"][0]["text"])
    refused = mcp_tool(proc, "sweat_read", path="guarded/main.swt ")
    check("mcp sweat_read explains its relative-path rule",
          refused["isError"] and "relative .swt path" in refused["content"][0]["text"])
    check("mcp sweat_read rejections leave every fixture unchanged",
          target.read_text(encoding="utf-8") == original and outside.read_text(encoding="utf-8") == "module outside\n")

    # Whole-file edits: expected must be the complete current text.
    updated = original.replace("let x = 1", "let x = 2")
    preview = tool_json(proc, "sweat_edit", path="guarded/main.swt",
                          expected=original, replacement=updated)
    check("mcp sweat_edit whole-file preview echoes the replacement and writes nothing",
          preview == {"applied": False, "path": str(target.resolve()), "replacement": updated}
          and target.read_text(encoding="utf-8") == original, str(preview)[:200])
    absolute_preview = tool_json(proc, "sweat_edit", path=str(target),
                                   expected=original, replacement=updated)
    check("mcp sweat_edit whole-file preview accepts an absolute in-root path",
          absolute_preview == preview)
    stale = mcp_tool(proc, "sweat_edit", path="guarded/main.swt",
                       expected="stale\n", replacement=updated)
    check("mcp sweat_edit whole-file stale expected is rejected",
          stale["isError"] and "source changed or expected is not the entire file" in stale["content"][0]["text"])
    applied = tool_json(proc, "sweat_edit", path="guarded/main.swt",
                          expected=original, replacement=updated, apply=True)
    check("mcp sweat_edit whole-file apply writes the replacement",
          applied["applied"] is True and target.read_text(encoding="utf-8") == updated)

    # Fragment edits are guarded by the sweat_read revision (SHA-256).
    current = updated
    revision = read_ok("guarded/main.swt")["revision"]
    frag_preview = tool_json(proc, "sweat_edit", path="guarded/main.swt",
                               expected="let x = 2", replacement="let x = 3", revision=revision)
    frag_updated = current.replace("let x = 2", "let x = 3")
    frag_revision = hashlib.sha256(frag_updated.encode("utf-8")).hexdigest()
    check("mcp sweat_edit fragment preview returns full text and the new revision",
          frag_preview["applied"] is False and frag_preview["replacement"] == frag_updated
          and frag_preview["revision"] == frag_revision
          and target.read_text(encoding="utf-8") == current, str(frag_preview)[:200])
    compact = tool_json(proc, "sweat_edit", path="guarded/main.swt",
                          expected="let x = 2", replacement="let x = 3",
                          revision=revision, compact=True)
    check("mcp sweat_edit compact fragment preview reports bytes instead of echoing source",
          compact == {"applied": False, "path": "guarded/main.swt", "revision": frag_revision,
                      "bytes": len(frag_updated.encode("utf-8")), "changed": True}
          and target.read_text(encoding="utf-8") == current, str(compact)[:200])
    unchanged = tool_json(proc, "sweat_edit", path="guarded/main.swt",
                            expected="let x = 2", replacement="let x = 2",
                            revision=revision, compact=True)
    check("mcp sweat_edit compact no-op fragment reports changed=false",
          unchanged["changed"] is False and unchanged["bytes"] == len(current.encode("utf-8"))
          and unchanged["revision"] == revision)
    frag_applied = tool_json(proc, "sweat_edit", path=compact["path"],
                               expected="let x = 2", replacement="let x = 3",
                               revision=revision, apply=True)
    check("mcp sweat_edit fragment apply writes only that fragment",
          frag_applied["applied"] is True and frag_applied["revision"] == frag_revision
          and frag_applied["path"] == "guarded/main.swt"
          and read_ok(frag_applied["path"])["revision"] == frag_revision
          and target.read_text(encoding="utf-8") == frag_updated)

    # Stale or bogus revisions, ambiguous/missing fragments and absolute
    # fragment paths are all rejected without touching the file.
    for label, changes, needle in [
        ("stale revision", dict(expected="let x = 3", replacement="let x = 4", revision=revision),
         "source revision changed"),
        ("bogus revision", dict(expected="let x = 3", replacement="let x = 4", revision="0" * 64),
         "source revision changed"),
        ("absolute fragment path", dict(path=str(target), expected="let x = 3",
                                         replacement="let x = 4", revision=frag_revision),
         "relative .swt path"),
        ("missing fragment", dict(expected="let y = 9", replacement="let y = 0", revision=frag_revision),
         "expected fragment not found"),
        ("empty fragment", dict(expected="", replacement="x", revision=frag_revision),
         "nonempty fragment"),
    ]:
        args = {"path": "guarded/main.swt"}
        args.update(changes)
        refused = mcp_tool(proc, "sweat_edit", **args)
        check(f"mcp sweat_edit rejects {label}",
              refused["isError"] and needle in refused["content"][0]["text"],
              refused["content"][0]["text"][:160])
    check("mcp sweat_edit fragment rejections leave the file unchanged",
          target.read_text(encoding="utf-8") == frag_updated)
    target.write_text("module guarded\nfn a() -> Int { 11 }\nfn b() -> Int { 111 }\n", encoding="utf-8")
    revision = read_ok("guarded/main.swt")["revision"]
    refused = mcp_tool(proc, "sweat_edit", path="guarded/main.swt", expected="11",
                         replacement="2", revision=revision)
    check("mcp sweat_edit rejects an ambiguous fragment",
          refused["isError"] and "more than once" in refused["content"][0]["text"],
          refused["content"][0]["text"][:160])
    target.write_text("module guarded\nfn a() -> Int { 111 }\n", encoding="utf-8")
    revision = read_ok("guarded/main.swt")["revision"]
    refused = mcp_tool(proc, "sweat_edit", path="guarded/main.swt", expected="11",
                         replacement="2", revision=revision)
    check("mcp sweat_edit rejects an overlapping fragment",
          refused["isError"] and "more than once" in refused["content"][0]["text"],
          refused["content"][0]["text"][:160])

    # Guarded edit paths and argument validation (whole-file mode).
    whole = target.read_text(encoding="utf-8")
    for label, path in [
        ("absolute outside the root", str(outside)),
        ("parent escape", "../guarded_outside.swt"),
        ("existing non-.swt file", "guarded/note.txt"),
        ("directory named .swt", "guarded/dir.swt"),
        ("missing file", "guarded/missing.swt"),
        ("symlinked file", "guarded/link.swt"),
    ]:
        refused = mcp_tool(proc, "sweat_edit", path=path, expected=whole, replacement="x", apply=True)
        check(f"mcp sweat_edit rejects {label}", refused["isError"], refused["content"][0]["text"][:160])
    check("mcp sweat_edit path rejections leave every fixture unchanged",
          target.read_text(encoding="utf-8") == whole
          and outside.read_text(encoding="utf-8") == "module outside\n"
          and (guarded / "note.txt").read_text(encoding="utf-8") == "hello\n")
    for label, args, needle in [
        ("missing expected", dict(path="guarded/main.swt", replacement="x"), "expected and replacement are required"),
        ("missing replacement", dict(path="guarded/main.swt", expected=whole), "expected and replacement are required"),
        ("non-boolean apply", dict(path="guarded/main.swt", expected=whole, replacement="x", apply="true"), "apply must be a boolean"),
        ("non-boolean compact", dict(path="guarded/main.swt", expected=whole, replacement="x", compact=1), "compact must be a boolean"),
        ("non-string expected", dict(path="guarded/main.swt", expected=1, replacement="x"), "expected"),
        ("non-string replacement", dict(path="guarded/main.swt", expected=whole, replacement=2), "replacement"),
    ]:
        refused = mcp_tool(proc, "sweat_edit", **args)
        check(f"mcp sweat_edit rejects {label}",
              refused["isError"] and needle in refused["content"][0]["text"],
              refused["content"][0]["text"][:160])

    # A working directory outside SWEAT_MCP_ROOT may not use sweat_read,
    # even for a file that exists relative to that directory.
    elsewhere = root.parent / "elsewhere"
    elsewhere.mkdir()
    (elsewhere / "main.swt").write_text("module elsewhere\n", encoding="utf-8")
    env = dict(os.environ, SWEAT_BIN=str(SWEAT), SWEAT_MCP_ROOT=str(root),
               SWEAT_DOCS_DIR=str(DOCS_ROOT))
    env.pop("SWEAT_MCP_READ_ONLY", None)
    env.pop("SWEAT_MCP_EXEC", None)
    with subprocess.Popen([MCP], cwd=elsewhere, stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE, env=env) as outside_proc:
        refused = mcp_tool(outside_proc, "sweat_read", path="main.swt")
        check("mcp sweat_read rejects a working directory outside the root",
              refused["isError"] and "working directory is outside SWEAT_MCP_ROOT" in refused["content"][0]["text"],
              refused["content"][0]["text"][:160])
        refused = mcp_tool(outside_proc, "sweat_edit", path="main.swt",
                             expected="module elsewhere\n", replacement="module hacked\n", apply=True)
        check("mcp sweat_edit rejects a working directory outside the root", refused["isError"])
        check("mcp outside-root edit leaves the file unchanged",
              (elsewhere / "main.swt").read_text(encoding="utf-8") == "module elsewhere\n")


def check_oneshot(base_env: dict[str, str]) -> None:
    """`sweat-mcp --call TOOL [JSON|-]`: exit 0 success (a gate scorecard is
    data, even with ok:false), 1 tool failure on stdout, 2 usage/parse
    failures on stderr with no stdout. Byte and JSON-node limits enforced."""
    with tempfile.TemporaryDirectory() as tmp:
        ws = Path(tmp) / "workspace"
        ws.mkdir()
        (ws / "main.swt").write_text("module main\nfn main() -> Unit {}\n", encoding="utf-8")
        (ws / "bad.swt").write_text('module main\nfn main() -> Unit { print("x") }\n', encoding="utf-8")
        style = "module style\nfn main() { var f = true; assert f == true }\n"
        (ws / "style.swt").write_text(style, encoding="utf-8")
        fixtures = {p.name: p.read_bytes() for p in ws.iterdir()}

        def fresh(**changes):
            env = dict(base_env)
            for key in ("SWEAT_MCP_EXEC", "SWEAT_MCP_READ_ONLY", "SWEAT_MCP_ROOT"):
                env.pop(key, None)
            env["SWEAT_BIN"] = str(SWEAT)
            env["SWEAT_MCP_ROOT"] = str(ws)
            if not env.get("SWEAT_DOCS_DIR"):
                env["SWEAT_DOCS_DIR"] = str(DOCS_ROOT)
            for key, value in changes.items():
                if value is None:
                    env.pop(key, None)
                else:
                    env[key] = value
            return env

        def call(args, inp=None, **changes):
            result = subprocess.run([str(MCP), *args], cwd=ws,
                                    input=inp if inp is not None else b"",
                                    capture_output=True, timeout=60, env=fresh(**changes))
            return (result.returncode, result.stdout.decode("utf-8", "replace"),
                    result.stderr.decode("utf-8", "replace"))

        def expect(label, args, code, stdout_needles=(), stderr_needles=(), inp=None, **changes):
            rc, out, err = call(args, inp, **changes)
            ok = rc == code and all(n in out for n in stdout_needles) and all(n in err for n in stderr_needles)
            if code == 2:
                ok = ok and out == ""
            if code == 0 and stderr_needles == ():
                ok = ok and err == ""
            check(f"oneshot {label}", ok, f"rc={rc} out={out[:200]!r} err={err[:200]!r}")
            return rc, out, err

        _, help_out, _ = expect("help documents the call form and limits",
                                ["--help"], 0, ("Usage: sweat-mcp [--help | --call TOOL [JSON|-]]",
                                                "65536 bytes on the command line, 8 MiB on stdin, 65536 JSON nodes",
                                                "Exit 0 for success, exit 1 for tool or I/O failure"))
        check("oneshot -h matches --help", call(["-h"]) == (0, help_out, ""))
        expect("help with an extra argument is a usage error", ["--help", "x"], 2,
               stderr_needles=("unknown argument: --help", "Usage:"))
        expect("unknown flag is a usage error", ["--bogus"], 2, stderr_needles=("unknown argument: --bogus",))
        expect("over-long unknown flag is not echoed", ["x" * 200], 2,
               stderr_needles=("(over 128 bytes)",))
        expect("missing tool name", ["--call"], 2, stderr_needles=("missing tool name",))
        expect("empty --call= tool name", ["--call="], 2, stderr_needles=("missing tool name",))
        expect("too many arguments", ["--call", "sweat_onboarding", "{}", "extra"], 2,
               stderr_needles=("too many arguments",))

        rc, onboard_out, _ = call(["--call", "sweat_onboarding"])
        onboard = json.loads(onboard_out)
        check("oneshot onboarding defaults to {} and exits 0 without stderr",
              rc == 0 and onboard["ok"] is True and onboard["server"]["visibleTools"] == 69)
        check("oneshot --call=TOOL form and explicit {} match the default",
              call(["--call=sweat_onboarding"])[1] == onboard_out
              and call(["--call", "sweat_onboarding", "{}"])[1] == onboard_out)
        _, help_read, _ = call(["--call", "sweat_tool_help", '{"name":"sweat_read"}'])
        read_schema = json.loads(help_read)
        check("oneshot tool help returns the sweat_read schema verbatim",
              read_schema["name"] == "sweat_read"
              and read_schema["inputSchema"]["required"] == ["path"]
              and "Relative .swt path" in read_schema["inputSchema"]["properties"]["path"]["description"])
        _, help_edit, _ = call(["--call", "sweat_tool_help", '{"name":"sweat_edit"}'])
        edit_schema = json.loads(help_edit)
        check("oneshot tool help returns the sweat_edit schema with its revision option",
              edit_schema["name"] == "sweat_edit"
              and edit_schema["inputSchema"]["required"] == ["path", "expected", "replacement"]
              and edit_schema["inputSchema"]["properties"]["revision"]["type"] == "string"
              and edit_schema["inputSchema"]["properties"]["compact"]["type"] == "boolean")

        expect("inline JSON search", ["--call", "sweat_search", '{"query":"parse integer","limit":1}'], 0,
               ("Matches for `parse integer` (1 of ", "fn parse_int("))
        expect("stdin JSON search via -", ["--call", "sweat_search", "-"], 0,
               ("Matches for `parse integer` (1 of ", "fn parse_int("), inp=b'{"query":"parse integer","limit":1}\n')
        _, read_out, _ = call(["--call", "sweat_read", '{"path":"main.swt"}'])
        revision = json.loads(read_out)["revision"]
        edit_payload = json.dumps({"path": "main.swt", "expected": "fn main() -> Unit {}",
                                     "replacement": "fn main() {} ", "revision": revision}).encode()
        rc, edit_out, _ = call(["--call", "sweat_edit", "-"], edit_payload)
        edit_body = json.loads(edit_out)
        check("oneshot stdin fragment edit previews with the read revision",
              rc == 0 and edit_body["applied"] is False and "fn main() {} " in edit_body["replacement"]
              and (ws / "main.swt").read_text(encoding="utf-8") == "module main\nfn main() -> Unit {}\n",
              edit_out[:200])

        expect("unknown tool exits 2 on stderr", ["--call", "sweat_nope", "{}"], 2,
               stderr_needles=("Unknown tool: sweat_nope",))
        expect("unknown argument exits 2 before running",
               ["--call", "sweat_search", '{"query":"x","bogus":1}'], 2,
               stderr_needles=('Unknown argument "bogus" for sweat_search',))
        expect("onboarding takes no arguments oneshot", ["--call", "sweat_onboarding", '{"x":1}'], 2,
               stderr_needles=("sweat_onboarding takes no arguments.",))
        expect("missing required argument is a tool failure (exit 1, stdout)",
               ["--call", "sweat_search", "{}"], 1, ("Missing required argument `query`.",))
        expect("compiler failure is a tool failure (exit 1, stdout)",
               ["--call", "sweat_check", '{"source":"module main\\nfn main() -> Unit { print(\\"x\\") }\\n"}'], 1,
               ('"code":"E0801"',))
        expect("missing read file is a tool failure", ["--call", "sweat_read", '{"path":"missing.swt"}'], 1,
               ("cannot open regular source file",))
        expect("unknown diagnostic is a tool failure", ["--call", "sweat_explain", '{"code":"E9999"}'], 1,
               ("unknown error code `E9999`",))
        expect("exec-gated tool reports its policy as a tool failure",
               ["--call", "sweat_run", '{"path":"main.swt"}'], 1, ("SWEAT_MCP_EXEC=1",))
        _, lint_out, _ = call(["--call", "sweat_lint", '{"path":"style.swt","structured":true}'])
        lint_body = json.loads(lint_out)
        check("oneshot structured lint succeeds with warnings as data",
              lint_body["ok"] is True and {d["code"] for d in lint_body["diagnostics"]} == {"L2214", "L2216"})
        rc, lint_out, _ = call(["--call", "sweat_lint",
                                  '{"path":"style.swt","structured":true,"deny_warnings":true}'])
        lint_body = json.loads(lint_out)
        check("oneshot denied lint exits 1 with the structured report on stdout",
              rc == 1 and lint_body["ok"] is False
              and all(d["severity"] == "error" for d in lint_body["diagnostics"]))
        rc, gate_out, _ = call(["--call", "sweat_gate",
                                  '{"path":"style.swt","structured":true,"deny_warnings":true}'])
        gate_body = json.loads(gate_out)
        check("oneshot gate scorecard is data: ok:false still exits 0",
              rc == 0 and gate_body["ok"] is False and "lint failed" in gate_body["failures"])
        rc, gate_out, _ = call(["--call", "sweat_gate", '{"path":"main.swt"}'])
        check("oneshot clean gate exits 0 with ok:true",
              rc == 0 and json.loads(gate_out)["ok"] is True)

        for label, payload, needle in [
            ("empty inline JSON", "", "Parse error: unexpected EOF in JSON"),
            ("truncated object", "{", "Parse error:"),
            ("trailing comma", '{"query":"x",}', "Parse error:"),
            ("duplicate keys", '{"query":"x","query":"y"}', "Parse error: duplicate JSON object key"),
            ("two JSON values", "{} {}", "Parse error: trailing data after JSON value"),
            ("array arguments", "[]", "Tool arguments must be a JSON object"),
            ("string arguments", '"x"', "Tool arguments must be a JSON object"),
            ("null arguments", "null", "Tool arguments must be a JSON object"),
        ]:
            expect(f"parse error: {label}", ["--call", "sweat_search", payload], 2,
                   stderr_needles=(needle,))
        expect("parse error: empty stdin", ["--call", "sweat_search", "-"], 2,
               stderr_needles=("Parse error: unexpected EOF in JSON",), inp=b"")
        expect("parse error: whitespace-only stdin", ["--call", "sweat_search", "-"], 2,
               stderr_needles=("Parse error: unexpected EOF in JSON",), inp=b"  \n")
        expect("parse error: invalid UTF-8 stdin", ["--call", "sweat_search", "-"], 2,
               stderr_needles=("invalid UTF-8",), inp=b'{"query":"\xff"}\n')
        expect("parse error: array stdin", ["--call", "sweat_search", "-"], 2,
               stderr_needles=("Tool arguments must be a JSON object",), inp=b"[]")

        inline_base = '{"query":"parse integer","limit":1}'
        expect("inline JSON at exactly 65536 bytes is accepted",
               ["--call", "sweat_search", inline_base + " " * (65536 - len(inline_base))], 0,
               ("fn parse_int(",))
        expect("inline JSON at 65537 bytes suggests stdin",
               ["--call", "sweat_search", inline_base + " " * (65537 - len(inline_base))], 2,
               stderr_needles=("tool arguments exceed 65536 bytes; pass - and read from stdin",))
        stdin_base = b'{"query":"parse integer","limit":1}'
        stdin_exact = stdin_base + b" " * (8 * 1024 * 1024 - len(stdin_base))
        expect("stdin JSON at exactly 8 MiB is accepted", ["--call", "sweat_search", "-"], 0,
               ("fn parse_int(",), inp=stdin_exact)
        expect("stdin JSON over 8 MiB is rejected", ["--call", "sweat_search", "-"], 2,
               stderr_needles=("tool arguments exceed 8 MiB",), inp=stdin_exact + b" ")
        expect("deeply nested stdin JSON hits the nesting limit",
               ["--call", "sweat_search", "-"], 2,
               stderr_needles=("Parse error: JSON nesting depth exceeded",),
               inp=('{"query":' + "[" * 140 + "]" * 140 + "}").encode())
        # {"pad":[...]} costs two nodes (object + array): 65534 items parse
        # (then fail unknown-argument validation), 65535 exceeds 65536 nodes.
        expect("JSON at the 65536-node boundary parses (then fails key validation)",
               ["--call", "sweat_search", "-"], 2,
               stderr_needles=('Unknown argument "pad" for sweat_search',),
               inp=json.dumps({"pad": [0] * 65534}).encode())
        expect("JSON over the 65536-node boundary is a parse error",
               ["--call", "sweat_search", "-"], 2,
               stderr_needles=("Parse error: JSON node limit exceeded",),
               inp=json.dumps({"pad": [0] * 65535}).encode())

        expect("read-only oneshot hides sweat_edit as an unknown tool",
               ["--call", "sweat_edit", '{"path":"main.swt","expected":"x","replacement":"y"}'], 2,
               stderr_needles=("Unknown tool: sweat_edit",), SWEAT_MCP_READ_ONLY="1")
        rc, read_out, _ = call(["--call", "sweat_read", '{"path":"main.swt"}'], SWEAT_MCP_READ_ONLY="1")
        check("read-only oneshot still serves sweat_read with a revision",
              rc == 0 and json.loads(read_out)["revision"] == revision)
        check("oneshot usage/parse/limit failures never modify fixtures",
              {p.name: p.read_bytes() for p in ws.iterdir() if p.is_file() and p.name in fixtures} == fixtures)


def check_onboarding(base_env: dict[str, str]) -> None:
    def fresh_env(**changes):
        env = dict(base_env)
        for key in ("SWEAT_MCP_EXEC", "SWEAT_MCP_READ_ONLY", "SWEAT_MCP_OUTPUT_LIMIT", "SWEAT_MCP_ROOT"):
            env.pop(key, None)
        # An explicit docs dir keeps isolated test binaries (copied out of
        # build/) pointed at this checkout's dictionary. A caller-supplied
        # SWEAT_DOCS_DIR (scratch docs copy) takes precedence.
        if not env.get("SWEAT_DOCS_DIR"):
            env["SWEAT_DOCS_DIR"] = str(DOCS_ROOT)
        for key, value in changes.items():
            if value is None:
                env.pop(key, None)
            else:
                env[key] = value
        return env

    def launch(env, cwd, binary=None):
        return subprocess.Popen([binary or MCP], cwd=cwd, stdin=subprocess.PIPE,
                                stdout=subprocess.PIPE, env=env)

    def onboard(proc, framed=False):
        if framed:
            reply = mcp_exchange(proc, {"jsonrpc": "2.0", "id": "onb", "method": "tools/call",
                                        "params": {"name": "sweat_onboarding", "arguments": {}}}, framed=True)
            assert reply["id"] == "onb"
            result = reply["result"]
        else:
            result = mcp_tool(proc, "sweat_onboarding")
        assert not result["isError"], result
        text = result["content"][0]["text"]
        return text, json.loads(text)

    def visible_tools(proc):
        reply = mcp_exchange(proc, {"jsonrpc": "2.0", "id": "list", "method": "tools/list"})
        return {t["name"]: t for t in reply["result"]["tools"]}

    def leak_free(name, text, needles):
        bad = [n for n in needles if n and n in text]
        check(name, not bad, f"leaked {bad[:1]}")

    def replay(proc, calls, label):
        failures = []
        for call in calls:
            result = mcp_tool(proc, call["tool"], **call["arguments"])
            if result["isError"]:
                failures.append((call["tool"], result["content"][0]["text"][:160]))
        check(label, not failures, str(failures))

    def snapshot(root):
        return {str(p.relative_to(root)) for p in root.rglob("*") if p.is_file()}

    needles_base = [str(ROOT), str(MCP), str(SWEAT)]
    home = os.environ.get("HOME", "")
    if len(home) > 3:
        needles_base.append(home)

    with tempfile.TemporaryDirectory() as tmp:
        ws = Path(tmp) / "workspace"
        ws.mkdir()
        needles = needles_base + [str(ws), str(ws.parent)]

        # Fresh empty workspace, default policy: inline smoke only, no
        # package calls, init guidance kept separate from nextCalls.
        env = fresh_env(SWEAT_BIN=str(SWEAT), SWEAT_MCP_ROOT=str(ws))
        with launch(env, ws) as proc:
            init = mcp_exchange(proc, {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
            version = init["result"]["serverInfo"]["version"]
            protocol = init["result"]["protocolVersion"]
            tools = visible_tools(proc)
            check("mcp onboarding advertised first with no arguments",
                  next(iter(tools)) == "sweat_onboarding"
                  and tools["sweat_onboarding"]["inputSchema"]["properties"] == {}
                  and "required" not in tools["sweat_onboarding"]["inputSchema"])
            text, data = onboard(proc)
            _, framed_data = onboard(proc, framed=True)
            check("mcp onboarding identical over framed transport", framed_data == data)
            check("mcp onboarding server block", data["ok"] is True and data["server"] == {
                "name": "sweat-mcp", "version": version, "protocolVersion": protocol,
                "visibleTools": len(tools), "resourceCount": 5})
            pol = data["policies"]
            check("mcp onboarding default policies", pol["readOnly"] is False and pol["execEnabled"] is False
                  and pol["writeRootConfigured"] is True and pol["writeRootValid"] is True
                  and pol["writeRootSource"] == "SWEAT_MCP_ROOT" and pol["writesConfinedToRoot"] is True
                  and pol["compilerBinConfigured"] is True and pol["outputLimitConfigured"] is False)
            compiler_label = SWEAT.name.removesuffix(".exe") if os.name == "nt" else SWEAT.name
            if compiler_label not in {"sweat", "sweat-stage1", "sweat-stage2", "sweat-stage3"}:
                compiler_label = "custom"
            check("mcp onboarding compiler classification",
                  data["compiler"] == {"available": True, "source": "SWEAT_BIN",
                                        "name": compiler_label})
            resources = mcp_exchange(proc, {"jsonrpc": "2.0", "id": 9, "method": "resources/list"})
            check("mcp onboarding docs block", data["docs"]["dictionary"] is True
                  and all(data["docs"][k] for k in ("primer", "architecture", "fullReference", "grammar"))
                  and [r["uri"] for r in data["docs"]["resources"]] ==
                  [r["uri"] for r in resources["result"]["resources"]])
            catalog = tool_json(proc, "sweat_tools")
            by_name = {t["name"]: t for t in catalog["tools"]}
            listed = {t["name"] for t in catalog["tools"] if t["available"]}
            check("mcp onboarding SDK summary matches sweat_tools",
                  data["sdk"]["catalogCount"] == catalog["count"]
                  and data["sdk"]["availableCount"] == len(listed) == len(data["sdk"]["available"])
                  and set(data["sdk"]["available"]) == listed
                  and data["sdk"]["companions"] == {"spack": by_name["spack"]["available"],
                                                     "smotion": by_name["smotion"]["available"],
                                                     "sgit": by_name["sgit"]["available"],
                                                     "sgpu": by_name["sgpu"]["available"],
                                                     "seval": by_name["seval"]["available"]})
            wf = data["workflows"]
            flat = [name for cat in wf.values() for name in cat["tools"]]
            check("mcp onboarding workflows partition the catalog",
                  set(wf) == {"discovery", "source", "compiler", "build", "writes", "execution", "sdk"}
                  and set(flat) == set(tools) and len(flat) == len(tools))
            check("mcp onboarding source workflow is sweat_read alone",
                  wf["source"]["tools"] == ["sweat_read"] and wf["source"]["state"] == "available"
                  and "No compiler or execution permission is needed" in wf["source"]["note"])
            check("mcp onboarding workflow categories derive from routing",
                  set(wf["discovery"]["tools"]) == {"sweat_onboarding", "sweat_guide", "sweat_list_modules",
                                                    "sweat_module", "sweat_search", "sweat_explain", "sweat_recipe"}
                  and {"sweat_check", "sweat_doctor", "sweat_inspect", "sweat_outline", "sweat_skills"}
                  <= set(wf["compiler"]["tools"])
                  and set(wf["build"]["tools"]) == {"sweat_build", "sweat_verify", "sweat_bit_audit"}
                  and set(wf["writes"]["tools"]) == {"sweat_init", "sweat_fix", "sweat_format", "sweat_edit",
                                                     "sweat_generate_schema"}
                  and set(wf["execution"]["tools"]) ==
                  {"sweat_run", "sweat_bench", "sweat_test", "sweat_simulate", "sweat_gate",
                   "sweat_sim", "sweat_optimize"}
                  and set(wf["sdk"]["tools"]) == {"sweat_tools", "sweat_tool_help", "sweat_spack_inspect",
                                                  "sweat_spack_pack", "sweat_spack_build", "sweat_motion_probe",
                                                  "sweat_motion_inspect", "sweat_motion_beats", "sweat_motion_preview",
                                                  "sweat_sgit_worktree_list", "sweat_sgit_worktree_status",
                                                  "sweat_sgit_worktree_create", "sweat_sgit_worktree_commit",
                                                  "sweat_sgit_worktree_remove", "sweat_gpu_doctor",
                                                  "sweat_gpu_reflect", "sweat_gpu_render",
                                                  "sweat_eval_list", "sweat_eval_compare", "sweat_eval_run"})
            check("mcp onboarding exec-gated state without SWEAT_MCP_EXEC",
                  wf["execution"]["state"] == "requires_exec"
                  and "list=true" in wf["execution"]["note"] and "sweat_gate without race" in wf["execution"]["note"]
                  and wf["writes"]["state"] == "available" and wf["compiler"]["state"] == "available"
                  and wf["sdk"]["state"] == ("partial" if listed & {"spack", "smotion", "sgit", "sgpu", "seval"} else "discovery_only"))
            check("mcp onboarding empty-workspace project and guidance",
                  data["project"] == {"detected": False, "kind": "none", "target": None,
                                       "workingDirectoryInRoot": True, "eligible": False}
                  and data["packageCalls"] == []
                  and [g["code"] for g in data["guidance"]] == ["empty_workspace"]
                  and "sweat_init" in data["guidance"][0]["action"]
                  and 'pass path "app"' in data["guidance"][0]["action"]
                  and "creates nothing" in data["guidance"][0]["action"])
            calls = data["nextCalls"]
            by_tool = {c["tool"]: c for c in calls}
            check("mcp onboarding empty-workspace next calls are runnable",
                  [c["tool"] for c in calls] == ["sweat_guide", "sweat_tools", "sweat_doctor", "sweat_check"]
                  and all(c["tool"] in tools for c in calls)
                  and by_tool["sweat_check"]["arguments"]["source"].startswith("module main")
                  and "<package-or-file>" not in text and "<" not in json.dumps(calls))
            replay(proc, calls, "mcp onboarding replays empty-workspace nextCalls verbatim")
            check("mcp onboarding replay leaves empty workspace empty", snapshot(ws) == set())
            for tool in ("sweat_run", "sweat_test", "sweat_bench", "sweat_simulate"):
                denied = mcp_tool(proc, tool, path="missing")
                check(f"mcp reports {tool} execution policy before resolving project",
                      denied["isError"] and "SWEAT_MCP_EXEC=1" in denied["content"][0]["text"])
            codes = {i["code"]: i for i in data["remediation"]}
            check("mcp onboarding default remediation",
                  "exec_disabled" in codes and codes["exec_disabled"]["severity"] == "info"
                  and "SWEAT_MCP_EXEC=1" in codes["exec_disabled"]["action"]
                  and not ({"compiler_missing", "root_invalid", "root_mismatch", "docs_incomplete", "read_only"} & codes.keys())
                  and all(i["severity"] in ("blocking", "warning", "info") and i["message"] and i["action"]
                          for i in data["remediation"]))
            leak_free("mcp onboarding leaks no paths (default)", text, needles)

        # Exec policy on: execution workflows become available.
        with launch(fresh_env(SWEAT_BIN=str(SWEAT), SWEAT_MCP_ROOT=str(ws), SWEAT_MCP_EXEC="1"), ws) as proc:
            text, data = onboard(proc)
            check("mcp onboarding exec-enabled policies",
                  data["policies"]["execEnabled"] is True
                  and data["workflows"]["execution"]["state"] == "available"
                  and "SWEAT_MCP_EXEC=1 is enabled" in data["workflows"]["execution"]["note"]
                  and "exec_disabled" not in {i["code"] for i in data["remediation"]})
            leak_free("mcp onboarding leaks no paths (exec)", text, needles)

        # Minimal package via sweat_init: packageCalls target "." and
        # replay verbatim with no cache or artifact left behind.
        with launch(fresh_env(SWEAT_BIN=str(SWEAT), SWEAT_MCP_ROOT=str(ws)), ws) as proc:
            tool_text(proc, "sweat_init", path="app")
        pkg = ws / "app"
        pkg_needles = needles + [str(pkg)]
        for root_value, label in ((str(pkg), "package root"), (str(ws), "parent root")):
            with launch(fresh_env(SWEAT_BIN=str(SWEAT), SWEAT_MCP_ROOT=root_value), pkg) as proc:
                text, data = onboard(proc)
                by_tool = {c["tool"]: c for c in data["packageCalls"]}
                check(f"mcp onboarding package candidate ({label})",
                      data["project"] == {"detected": True, "kind": "package_candidate", "target": ".",
                                           "workingDirectoryInRoot": True, "eligible": True}
                      and [g["code"] for g in data["guidance"]] == ["confirm_package"]
                      and [c["tool"] for c in data["nextCalls"]] == [
                          "sweat_guide", "sweat_tools", "sweat_doctor", "sweat_check"]
                      and list(by_tool) == ["sweat_read", "sweat_build", "sweat_test"]
                      and by_tool["sweat_read"]["arguments"] == {"path": "src/main.swt"}
                      and by_tool["sweat_build"]["arguments"] == {"path": ".", "incremental": False}
                      and by_tool["sweat_test"]["arguments"] == {"path": ".", "list": True}
                      and "<" not in json.dumps(data["packageCalls"]))
                before = snapshot(pkg)
                replay(proc, data["nextCalls"], f"mcp onboarding replays package nextCalls verbatim ({label})")
                replay(proc, data["packageCalls"], f"mcp onboarding replays confirmed package calls ({label})")
                check(f"mcp onboarding package replay leaves no artifacts ({label})", snapshot(pkg) == before)
                leak_free(f"mcp onboarding leaks no paths (package {label})", text, pkg_needles)

        # Working directory outside the configured root: package detected but
        # confined recommendations suppressed.
        other = Path(tmp) / "other-root"
        other.mkdir()
        with launch(fresh_env(SWEAT_BIN=str(SWEAT), SWEAT_MCP_ROOT=str(other)), pkg) as proc:
            text, data = onboard(proc)
            codes = {i["code"]: i for i in data["remediation"]}
            check("mcp onboarding root mismatch suppresses package calls",
                  data["project"]["detected"] is True and data["project"]["target"] is None
                  and data["project"]["workingDirectoryInRoot"] is False
                  and data["project"]["eligible"] is False
                  and data["workflows"]["source"] == {
                      "state": "root_mismatch", "tools": ["sweat_read"],
                      "note": "Read .swt files relative to a working directory inside the write root. "
                              "No compiler or execution permission is needed."}
                  and not ({"sweat_build", "sweat_test", "sweat_read"} & {c["tool"] for c in data["nextCalls"]})
                  and data["packageCalls"] == [] and codes["root_mismatch"]["severity"] == "warning")
            replay(proc, data["nextCalls"], "mcp onboarding replays mismatch nextCalls verbatim")
            leak_free("mcp onboarding leaks no paths (mismatch)", text, pkg_needles + [str(other)])

        # Manifest without a standard entrypoint: unsupported, no package calls.
        unsupported_ws = Path(tmp) / "unsupported"
        unsupported_ws.mkdir()
        (unsupported_ws / "sweat.json").write_text('{"workspace":{"members":[]}}')
        with launch(fresh_env(SWEAT_BIN=str(SWEAT), SWEAT_MCP_ROOT=str(unsupported_ws)), unsupported_ws) as proc:
            text, data = onboard(proc)
            check("mcp onboarding unsupported layout",
                  data["project"]["kind"] == "unsupported" and data["project"]["detected"] is False
                  and data["packageCalls"] == []
                  and data["project"]["eligible"] is False
                  and [g["code"] for g in data["guidance"]] == ["unsupported_project"]
                  and not ({"sweat_build", "sweat_test", "sweat_read"} & {c["tool"] for c in data["nextCalls"]}))
            before = snapshot(unsupported_ws)
            replay(proc, data["nextCalls"], "mcp onboarding replays unsupported nextCalls verbatim")
            check("mcp onboarding unsupported replay leaves files unchanged", snapshot(unsupported_ws) == before)

        # A workspace can also have a stray src/main.swt. Metadata alone
        # cannot establish that "." is the right package to build.
        (unsupported_ws / "src").mkdir()
        (unsupported_ws / "src/main.swt").write_text("fn main() {}\n")
        with launch(fresh_env(SWEAT_BIN=str(SWEAT)), unsupported_ws) as proc:
            _, data = onboard(proc)
            check("mcp onboarding keeps unconfirmed package calls separate",
                  data["project"]["kind"] == "package_candidate"
                  and [item["code"] for item in data["guidance"]] == ["confirm_package"]
                  and not any("path" in call["arguments"] for call in data["nextCalls"]))
            replay(proc, data["nextCalls"], "mcp workspace recommendations are safe to replay")

        with launch(fresh_env(SWEAT_BIN=str(SWEAT), SWEAT_MCP_READ_ONLY="1"), pkg) as proc:
            _, data = onboard(proc)
            check("mcp read-only package suggestions contain only source inspection",
                  not data["project"]["eligible"] and
                  [call["tool"] for call in data["packageCalls"]] == ["sweat_read"])

        # The tools reject linked manifests. Metadata alone is enough to
        # withhold package suggestions before the client attempts a build.
        linked = Path(tmp) / "linked"
        linked.mkdir()
        (linked / "sweat.json").symlink_to(pkg / "sweat.json")
        (linked / "src").mkdir()
        (linked / "src/main.swt").write_text("module main\nfn main() {}\n")
        with launch(fresh_env(SWEAT_BIN=str(SWEAT)), linked) as proc:
            _, data = onboard(proc)
            check("mcp onboarding withholds calls for a linked manifest",
                  data["project"]["kind"] == "unsupported" and not data["project"]["eligible"]
                  and data["packageCalls"] == []
                  and not ({"sweat_test", "sweat_build", "sweat_read"} & {c["tool"] for c in data["nextCalls"]}))

        # Read-only with exec enabled: execution stays hidden, SDK companion
        # operations hidden, no init guidance.
        with launch(fresh_env(SWEAT_BIN=str(SWEAT), SWEAT_MCP_ROOT=str(ws),
                              SWEAT_MCP_READ_ONLY="1", SWEAT_MCP_EXEC="1"), ws) as proc:
            tools = visible_tools(proc)
            text, data = onboard(proc)
            flat = [name for cat in data["workflows"].values() for name in cat["tools"]]
            execution = data["workflows"]["execution"]
            check("mcp onboarding read-only catalog",
                  data["policies"]["readOnly"] is True and data["policies"]["execEnabled"] is True
                  and "sweat_onboarding" in tools
                  and not ({"sweat_build", "sweat_run", "sweat_edit", "sweat_init", "sweat_test", "sweat_gate"} & tools.keys())
                  and data["server"]["visibleTools"] == len(tools) and set(flat) == set(tools))
            check("mcp read-only catalog is exactly the 36 inspection tools in order",
                  list(tools) == READ_ONLY_TOOLS and len(tools) == 36
                  and data["server"]["visibleTools"] == 36
                  and len(HIDDEN_READ_ONLY_TOOLS) == 33
                  and len(READ_ONLY_TOOLS) + len(HIDDEN_READ_ONLY_TOOLS) == 69
                  and not (set(READ_ONLY_TOOLS) & set(HIDDEN_READ_ONLY_TOOLS))
                  and data["workflows"]["source"]["tools"] == ["sweat_read"])
            hidden_failures = []
            for hidden in HIDDEN_READ_ONLY_TOOLS:
                reply = mcp_exchange(proc, {"jsonrpc": "2.0", "id": hidden, "method": "tools/call",
                                              "params": {"name": hidden, "arguments": {"path": "main.swt"}}})
                if reply.get("error", {}).get("code") != -32601 or hidden not in reply["error"]["message"]:
                    hidden_failures.append((hidden, reply))
            check("mcp read-only mode rejects every hidden tool as unknown (-32601)",
                  not hidden_failures, str(hidden_failures)[:200])
            ro_read = tool_json(proc, "sweat_read", path="app/src/main.swt")
            ro_lint = tool_json(proc, "sweat_lint", path="app/src/main.swt", structured=True)
            check("mcp read-only mode still serves sweat_read and structured lint",
                  ro_read["path"] == "app/src/main.swt" and ro_read["text"]
                  and ro_lint == {"ok": True, "diagnostics": []})
            expected_ro_sdk_state = ("partial" if (data["sdk"]["companions"]["sgit"]
                                                   or data["sdk"]["companions"]["sgpu"]
                                                   or data["sdk"]["companions"]["seval"]) else "discovery_only")
            check("mcp onboarding read-only+exec workflows",
                  execution["state"] == "hidden_read_only" and execution["tools"] == []
                  and "SWEAT_MCP_READ_ONLY=1" in execution["note"] and "SWEAT_MCP_EXEC=1" in execution["note"]
                  and data["workflows"]["build"]["tools"] == ["sweat_bit_audit"]
                  and data["workflows"]["build"]["state"] == "read_only_restricted"
                  and data["workflows"]["sdk"]["tools"] == ["sweat_tools", "sweat_tool_help",
                                                             "sweat_sgit_worktree_list", "sweat_sgit_worktree_status",
                                                             "sweat_gpu_doctor", "sweat_gpu_reflect",
                                                             "sweat_eval_list", "sweat_eval_compare"]
                  and data["workflows"]["sdk"]["state"] == expected_ro_sdk_state
                  and data["workflows"]["writes"] == {"state": "hidden_read_only", "tools": [],
                                                      "note": "Write-capable tools are hidden while SWEAT_MCP_READ_ONLY=1."}
                  and data["guidance"] == []
                  and "read_only" in {i["code"] for i in data["remediation"]}
                  and not ({"sweat_build", "sweat_test", "sweat_read"} & {c["tool"] for c in data["nextCalls"]}))
            leak_free("mcp onboarding leaks no paths (read-only)", text, needles)
            replay(proc, data["nextCalls"], "mcp onboarding replays read-only nextCalls verbatim")

        # Invalid root over a detected package: every confined category gated.
        with launch(fresh_env(SWEAT_BIN=str(SWEAT), SWEAT_MCP_ROOT=str(pkg / "missing")), pkg) as proc:
            text, data = onboard(proc)
            codes = {i["code"]: i for i in data["remediation"]}
            check("mcp onboarding invalid root is actionable",
                  data["ok"] is False and data["policies"]["writeRootValid"] is False
                  and data["project"]["detected"] is True and data["project"]["target"] is None
                  and data["project"]["eligible"] is False
                  and data["workflows"]["source"]["state"] == "root_invalid"
                  and data["workflows"]["source"]["tools"] == ["sweat_read"]
                  and data["workflows"]["writes"]["state"] == "root_invalid"
                  and data["workflows"]["build"]["state"] == "root_invalid"
                  and data["workflows"]["execution"]["state"] == "root_invalid"
                  and data["workflows"]["sdk"]["state"] == "root_invalid"
                  and codes["root_invalid"]["severity"] == "blocking" and data["packageCalls"] == []
                  and data["compiler"]["available"] is True
                  and not ({"sweat_build", "sweat_test", "sweat_read"} & {c["tool"] for c in data["nextCalls"]}))
            leak_free("mcp onboarding leaks no paths (bad root)", text, pkg_needles + [str(pkg / "missing")])

        # Working directory as root when SWEAT_MCP_ROOT is unset.
        with launch(fresh_env(SWEAT_BIN=str(SWEAT)), ws) as proc:
            _, data = onboard(proc)
            check("mcp onboarding working-directory root",
                  data["policies"]["writeRootConfigured"] is False
                  and data["policies"]["writeRootSource"] == "working_directory"
                  and data["policies"]["writeRootValid"] is True and data["ok"] is True)

        for setting, configured in (("", False), ("  ", True)):
            with launch(fresh_env(SWEAT_BIN=str(SWEAT), SWEAT_MCP_ROOT=setting), pkg) as proc:
                _, data = onboard(proc)
                read = mcp_tool(proc, "sweat_read", path="src/main.swt")
                check(f"mcp root policy matches source access for {setting!r}",
                      data["policies"]["writeRootConfigured"] is configured
                      and data["policies"]["writeRootValid"] is not configured
                      and read["isError"] is configured and data["ok"] is not configured)

        # No compiler beside an isolated server and none configured, exec on:
        # execution unavailable despite policy, edit-only writes partial.
        isolated = Path(tmp) / "isolated"
        isolated.mkdir()
        shutil.copy2(MCP, isolated / "sweat-mcp")
        env = fresh_env(SWEAT_BIN=None, SWEAT_MCP_ROOT=str(ws), PATH="", SWEAT_MCP_EXEC="1")
        with launch(env, ws, binary=isolated / "sweat-mcp") as proc:
            text, data = onboard(proc)
            codes = {i["code"]: i for i in data["remediation"]}
            check("mcp onboarding missing compiler with exec enabled",
                  data["ok"] is False and data["compiler"] == {"available": False, "name": None, "source": "none"}
                  and data["workflows"]["compiler"]["state"] == "unavailable"
                  and data["workflows"]["build"]["state"] == "unavailable"
                  and data["workflows"]["execution"]["state"] == "unavailable"
                  and data["workflows"]["writes"]["state"] == "partial"
                  and "sweat_edit" in data["workflows"]["writes"]["note"]
                  and data["workflows"]["sdk"]["state"] == "discovery_only"
                  and data["workflows"]["source"]["state"] == "available"
                  and data["workflows"]["source"]["tools"] == ["sweat_read"]
                  and codes["compiler_missing"]["severity"] == "blocking"
                  and "exec_disabled" not in codes
                  and [c["tool"] for c in data["nextCalls"]] == ["sweat_guide", "sweat_tools"]
                  and data["docs"]["dictionary"] is True and data["sdk"]["companions"]["spack"] is False)
            leak_free("mcp onboarding leaks no paths (no compiler)", text, needles)
            replay(proc, data["nextCalls"], "mcp onboarding without a compiler offers working discovery calls")

        # A misspelled or non-executable pin must not silently select another
        # compiler for either live workflows or SDK discovery/help.
        fallback = isolated / "sweat"
        fallback.write_text('#!/bin/sh\nprintf ran > "$0.invoked"\nexit 1\n')
        fallback.chmod(0o755)
        disabled = isolated / "disabled"
        disabled.touch(mode=0o644)
        link = isolated / "linked"
        link.symlink_to(disabled)
        for pin in (isolated / "absent", disabled, link):
            env = fresh_env(SWEAT_BIN=str(pin), PATH=str(isolated))
            with launch(env, ws, binary=isolated / "sweat-mcp") as proc:
                text, data = onboard(proc)
                codes = {i["code"]: i for i in data["remediation"]}
                check(f"mcp rejects invalid compiler pin ({pin.name})",
                      not data["ok"] and data["policies"]["compilerBinConfigured"]
                      and not data["compiler"]["available"] and "sweat" not in data["sdk"]["available"]
                      and codes["compiler_bin_invalid"]["severity"] == "blocking"
                      and mcp_tool(proc, "sweat_check", source="fn main() {}")["isError"]
                      and mcp_tool(proc, "sweat_tool_help", name="sweat")["isError"]
                      and not fallback.with_suffix(".invoked").exists())
                leak_free("mcp onboarding hides invalid compiler pin", text, needles + [str(pin)])
        with launch(fresh_env(SWEAT_BIN=None, PATH=""), ws, binary=isolated / "sweat-mcp") as proc:
            _, data = onboard(proc)
            check("mcp discovers bundled compiler again after removing pin",
                  data["ok"] and data["compiler"]["source"] == "bundled"
                  and "sweat" in data["sdk"]["available"])
        fallback.unlink()

        # The request must not run even a purported compiler. Startup has
        # an independent dictionary fallback; supply that file explicitly.
        docs = isolated / "docs"
        (docs / "agent").mkdir(parents=True)
        shutil.copy2(ROOT / "docs/agent/dictionary.json", docs / "agent")
        custom = isolated / "private-toolchain"
        custom.write_text("#!/bin/sh\nprintf ran > \"$0.invoked\"\nexit 1\n")
        custom.chmod(0o755)
        with launch(fresh_env(SWEAT_BIN=str(custom), SWEAT_DOCS_DIR=str(docs)), ws) as proc:
            text, data = onboard(proc)
            check("mcp onboarding inspects a custom compiler without invoking it",
                  data["compiler"] == {"available": True, "name": "custom", "source": "SWEAT_BIN"}
                  and custom.name not in text and not custom.with_suffix(".invoked").exists())
            guide = next(c for c in data["nextCalls"] if c["tool"] == "sweat_guide")
            check("mcp onboarding falls back to dictionary syntax for a missing primer",
                  guide["arguments"] == {"topic": "syntax"}
                  and "docs_incomplete" in {i["code"] for i in data["remediation"]}
                  and not mcp_tool(proc, guide["tool"], **guide["arguments"])["isError"])

        # Optional companions gate only their own SDK operations.
        for name in ("spack", "smotion", "sgit", "sgpu", "seval"):
            dummy = isolated / name
            dummy.write_text("#!/bin/sh\nexit 0\n")
            dummy.chmod(0o755)
            env = fresh_env(SWEAT_BIN=str(SWEAT), SWEAT_MCP_ROOT=str(ws), SWEAT_MCP_EXEC="1")
            with launch(env, ws, binary=isolated / "sweat-mcp") as proc:
                _, data = onboard(proc)
                if name == "spack":
                    check("mcp onboarding spack-only companions",
                          data["sdk"]["companions"] == {"spack": True, "smotion": False, "sgit": False,
                                                         "sgpu": False, "seval": False}
                          and data["workflows"]["sdk"]["state"] == "partial"
                          and "smotion" in data["workflows"]["sdk"]["note"]
                          and "seval" in data["workflows"]["sdk"]["note"])
                elif name == "seval":
                    check("mcp onboarding all five companions with exec",
                          data["sdk"]["companions"] == {"spack": True, "smotion": True, "sgit": True,
                                                         "sgpu": True, "seval": True}
                          and data["workflows"]["sdk"]["state"] == "available")
        with launch(fresh_env(SWEAT_BIN=str(SWEAT), SWEAT_MCP_ROOT=str(ws)), ws,
                    binary=isolated / "sweat-mcp") as proc:
            _, data = onboard(proc)
            check("mcp onboarding all companions without exec",
                  data["workflows"]["sdk"]["state"] == "partial"
                  and "SWEAT_MCP_EXEC=1" in data["workflows"]["sdk"]["note"])


def check_tool_keys(proc: subprocess.Popen, root: Path) -> None:
    source = root / "untouched.swt"
    original = b'module untouched\nfn main() io{print("hello")}\n'
    source.write_bytes(original)
    cases = [
        ("sweat_init", {"path": "untouched", "help": True}, "template"),
        ("sweat_format", {"path": source.name, "checkk": True}, "check"),
        ("sweat_test", {"path": source.name, "check_leak": True}, "check_leaks"),
        ("sweat_onboarding", {"x": 1}, "takes no arguments"),
        ("sweat_build", {"path": source.name, 'unknown "key"': 1, "output": "unwanted"}, "output"),
        ("sweat_read", {"path": source.name, "revision": "abc"}, "path"),
        ("sweat_edit", {"path": source.name, "expected": "", "replacement": "x", "appl": True}, "apply"),
        ("sweat_fix", {"path": source.name, "lintt": True}, "lint"),
        ("sweat_lint", {"path": source.name, "strict_securityy": True}, "strict_security"),
        ("sweat_gate", {"path": source.name, "deny_warning": True}, "deny_warnings"),
    ]
    for idx, (tool, arguments, hint) in enumerate(cases):
        response = mcp_exchange(proc, {"jsonrpc": "2.0", "id": idx, "method": "tools/call",
                                      "params": {"name": tool, "arguments": arguments}}, framed=bool(idx % 2))
        err = response.get("error", {})
        check(f"mcp rejects undeclared {tool} arguments",
              err.get("code") == -32602 and hint in err["message"] and tool in err["message"])
    check("mcp rejected tool calls leave the project unchanged",
          source.read_bytes() == original and not (root / "untouched").exists()
          and not (root / "unwanted").exists() and not any(root.glob(".sweat_mcp_*")))


def check_program_args(proc: subprocess.Popen, root: Path) -> None:
    (root / "argv.swt").write_text("""module argv
use std.env (args)
use std.io (println)
fn main() io {
  let words = args()
  println("{words.len()}")
  for i in 1usize..words.len() { println(words[i].json_quote()) }
}
""")
    tools = mcp_exchange(proc, {"jsonrpc": "2.0", "id": 16, "method": "tools/list"})["result"]["tools"]
    schema = next(t for t in tools if t["name"] == "sweat_run")["inputSchema"]["properties"]["args"]
    check("mcp describes program arguments",
          schema["type"] == "array" and schema["maxItems"] == 128
          and schema["items"] == {"type": "string", "maxLength": 4096})
    run = next(t for t in tools if t["name"] == "sweat_run")["inputSchema"]["properties"]
    check("mcp describes structured program output", run["structured"]["type"] == "boolean")
    for case, args in [
        ("empty", []),
        ("literal", ["--", "-o", "extra-output", "--release", "--features", "--no-cache", "--json",
                     "--target", "wasm32", "--help", "", "  ", "a b", 'a"b', "a\\", "a\tb", "a\nb",
                     "café", "東京", "$HOME", "*", ";"]),
        ("max count", [""] * 128),
        ("max bytes", ["x" * 4096] * 8),
    ]:
        result = tool_text(proc, "sweat_run", path="argv.swt", release=True, args=args).splitlines()
        check(f"mcp delivers {case} program args", int(result[0]) == len(args) + 1
              and [json.loads(line) for line in result[1:]] == args
              and not (root / "extra-output").exists() and not any(root.glob(".sweat_mcp_*")))
    for args, reason in [("one", "array"), (None, "array"), ([None], "string"), ([1], "string"),
                         (["x\0y"], "NUL"), ([""] * 129, "128"), (["é" * 2049], "4096"),
                         (["x" * 4096] * 8 + ["y"], "32768")]:
        # A compile error would mask the validation message if the compiler ran first.
        result = mcp_tool(proc, "sweat_run", path="bad.swt", args=args)
        check(f"mcp rejects invalid program args ({reason}) before compilation",
              result["isError"] and reason in result["content"][0]["text"]
              and not any(root.glob(".sweat_mcp_*")))


def check_run_streams(proc: subprocess.Popen, root: Path) -> None:
    (root / "streams.swt").write_text(r'''module streams
use std.env (args)
use std.io (println, eprintln)
use std.proc (exit)
fn main() io {
  let words = args()
  println("  echo: {words[1usize]}")
  eprintln("err\tline")
  if words[1usize] == "panic" { panic("test panic") }
  if words[1usize] == "exit" { exit(2) }
}
''')
    def structured(arg):
        return tool_json(proc, "sweat_run", path="streams.swt", args=[arg], structured=True)

    value = 'a,b"c\\d\n日本  '
    check("mcp structured run preserves streams and whitespace",
          structured(value) == {"ok": True, "exit_code": 0,
                                "stdout": f"  echo: {value}\n", "stderr": "err\tline\n"})
    check("mcp structured run preserves nonzero status and streams",
          structured("exit") == {"ok": False, "exit_code": 2,
                                 "stdout": "  echo: exit\n", "stderr": "err\tline\n"})
    panic = structured("panic")
    check("mcp structured run reports panic and backtrace",
          not panic["ok"] and panic["exit_code"] == 101 and panic["stdout"] == "  echo: panic\n"
          and "test panic" in panic["stderr"] and "streams.swt" in panic["stderr"])
    diag = tool_json(proc, "sweat_run", path="bad.swt", structured=True)
    check("mcp structured run preserves compiler diagnostics",
          not diag["ok"] and diag["exit_code"] == 1 and diag["stdout"] == ""
          and json.loads(diag["stderr"].splitlines()[0])["code"] == "E0801")
    check("mcp default run still returns merged text and fails on exit 2",
          all(tool_text(proc, "sweat_run", path="streams.swt", args=["abc"], **opts)
              == "echo: abc\n\nerr\tline" for opts in ({}, {"structured": False}))
          and mcp_tool(proc, "sweat_run", path="streams.swt", args=["exit"])["isError"])
    invalid = mcp_tool(proc, "sweat_run", path="bad.swt", structured="yes")
    check("mcp validates structured before compilation", invalid["isError"]
          and "structured" in invalid["content"][0]["text"] and not any(root.glob(".sweat_mcp_*")))


def check_optimizer_reports(env: dict[str, str], root: Path) -> None:
    # The compiler emits JSON lines on stderr. This sample exceeds the
    # short-command capture limit, including when TMPDIR is very short.
    src = root / 'résumé "bounds".swt'
    access = "  /* é */ result += xs[j]; j += step\n"
    src.write_text(
        "@inline(never) fn at(ref xs: [Int; 2], i: USize, step: USize) -> Int {\n  var result = 0; var j = i\n"
        + access * 430 + "  result\n}\n"
        "fn main() { let xs = [7, 9]; assert at(xs, 1usize, 0usize) == 3870 }\n", encoding="utf-8")

    def audit(**extra):
        settings = {**env, **extra}
        with subprocess.Popen([MCP], cwd=root, env=settings, stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE) as proc:
            return tool_json(proc, "sweat_bit_audit", path=src.name)

    env = dict(env)
    env.pop("SWEAT_MCP_OUTPUT_LIMIT", None)
    report = audit()
    proofs = report["optimizer_proofs"]
    bounds = proofs["bounds_checks"]
    check("mcp captures long optimizer reports and separates emitted checks from decisions",
          report["ok"] and proofs["complete"] and not proofs["truncated"]
          and proofs["total"] == proofs["applied"] + proofs["declined"]
          and "bounds-check" not in proofs["by_pass"]
          and all(n["pass"] != "bounds-check" for n in proofs["declined_notes"])
          and bounds["count"] == 430 and len(bounds["sites"]) == 10
          and all(site["fn"] == "at" and Path(site["file"]) == src
                  and (site["line"], site["column"]) == (line, access.index("xs[") + 1)
                  for line, site in enumerate(bounds["sites"], 3)), str(proofs)[:500])

    report = audit(SWEAT_MCP_OUTPUT_LIMIT="65536")
    proofs = report["optimizer_proofs"]
    check("mcp marks truncated optimizer evidence incomplete even on a successful build",
          not report["ok"] and report["binary"]["ok"] and proofs["truncated"]
          and not proofs["complete"] and 0 < proofs["bounds_checks"]["count"] < 430
          and any("optimizer report truncated" in f for f in report["failures"]))

    # Corrupt just the last note, after the ten reported locations.
    wrapper = root / "emit-bad-note"
    wrapper.write_text("""#!/usr/bin/env python3
import os, subprocess, sys
rc = subprocess.call([os.environ["REAL_COMPILER"], *sys.argv[1:]])
if "--opt-notes" in sys.argv:
    print('{"kind":"opt_note","pass":"bounds-check","status":"emitted","reason":"subscript","evidence":{}}',
          file=sys.stderr)
sys.exit(rc)
""")
    wrapper.chmod(0o700)
    report = audit(SWEAT_BIN=str(wrapper), REAL_COMPILER=str(SWEAT))
    proofs = report["optimizer_proofs"]
    check("mcp validates bounds records past the site sample",
          not report["ok"] and report["binary"]["ok"] and not proofs["truncated"]
          and not proofs["complete"] and proofs["bounds_checks"]["count"] == 430
          and any("optimizer report contains invalid data" in f for f in report["failures"]))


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
        check_optimizer_reports(env, root)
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
            created = tool_text(proc, "sweat_init", path="report", template="cli")
            check("mcp creates package once", (root / "report/src/main.swt").is_file() and
                  "src/main.swt: module report.main" in created and
                  mcp_tool(proc, "sweat_init", path="report")["isError"])
            check("mcp lint clean package", tool_json(proc, "sweat_lint", path="report", forbid_unsafe=True)["ok"])
            style = root / "style.swt"
            style.write_text("module style\nfn main() { var f = true; assert f == true }\n")
            lint = tool_json(proc, "sweat_lint", path=style.name, structured=True)
            check("mcp structured lint collects multiple warnings and their edits",
                  lint["ok"] and {d["code"] for d in lint["diagnostics"]} == {"L2214", "L2216"}
                  and all(d["severity"] == "warning" and d["fixes"] for d in lint["diagnostics"]))
            denied = mcp_tool(proc, "sweat_lint", path=style.name, structured=True, deny_warnings=True)
            denied_body = json.loads(denied["content"][0]["text"])
            check("mcp structured lint retains enforcement", denied["isError"] and not denied_body["ok"]
                  and len(denied_body["diagnostics"]) == 2
                  and all(d["severity"] == "error" for d in denied_body["diagnostics"]))
            legacy = tool_text(proc, "sweat_lint", path=style.name, structured=False)
            check("mcp default lint preserves JSON lines",
                  [json.loads(line) for line in legacy.splitlines()] == lint["diagnostics"])

            # Structured fix reports: lint fixes repair L2214/L2216 while the
            # unfixable L2211 unused-local warning remains and is reported.
            fixme = root / "fixme.swt"
            fixme_text = "module fixme\nfn main() { var f = true; assert f == true; let unused = 3 }\n"
            fixme.write_text(fixme_text)
            fixme_lint = tool_json(proc, "sweat_lint", path=fixme.name, structured=True)
            check("mcp structured lint reports the unfixable warning alongside fixable ones",
                  fixme_lint["ok"] and {d["code"] for d in fixme_lint["diagnostics"]} == {"L2211", "L2214", "L2216"}
                  and all(d["severity"] == "warning" for d in fixme_lint["diagnostics"]))
            plain_fix = tool_json(proc, "sweat_fix", path=fixme.name)
            check("mcp sweat_fix without lint leaves style warnings alone and reports the rest",
                  plain_fix["dry_run"] is True and plain_fix["fixes_applied"] == 0
                  and plain_fix["remaining_errors"] == 0 and plain_fix["remaining_warnings"] == 1
                  and plain_fix["unfixed_count"] == 1
                  and [d["code"] for d in plain_fix["unfixed_diagnostics"]] == ["L2211"]
                  and fixme.read_text() == fixme_text, str(plain_fix)[:300])
            lint_fix = tool_json(proc, "sweat_fix", path=fixme.name, lint=True)
            check("mcp sweat_fix lint preview reports remaining warnings and unfixed diagnostics",
                  lint_fix["dry_run"] is True and lint_fix["files_modified"] == 1
                  and lint_fix["fixes_applied"] == 2 and lint_fix["fixes_skipped"] == 1
                  and {a["code"] for a in lint_fix["applied"]} == {"L2214", "L2216"}
                  and lint_fix["remaining_errors"] == 0 and lint_fix["remaining_warnings"] == 1
                  and lint_fix["unfixed_count"] == 1
                  and [d["code"] for d in lint_fix["unfixed_diagnostics"]] == ["L2211"]
                  and lint_fix["unfixed_diagnostics"][0]["severity"] == "warning"
                  and fixme.read_text() == fixme_text, str(lint_fix)[:300])
            applied_fix = tool_json(proc, "sweat_fix", path=fixme.name, lint=True, apply=True)
            fixed_text = "module fixme\nfn main() { let f = true; assert f; let unused = 3 }\n"
            check("mcp sweat_fix lint apply writes the style fixes and keeps the warning",
                  applied_fix["dry_run"] is False and applied_fix["fixes_applied"] == 2
                  and applied_fix["remaining_warnings"] == 1
                  and fixme.read_text() == fixed_text, str(applied_fix)[:300])
            after_fix = tool_json(proc, "sweat_lint", path=fixme.name, structured=True)
            check("mcp structured lint after a lint fix reports only the remaining warning",
                  after_fix["ok"] and [d["code"] for d in after_fix["diagnostics"]] == ["L2211"])
            for field in ("lint", "apply"):
                rejected = mcp_tool(proc, "sweat_fix", path=fixme.name, **{field: "true"})
                check(f"mcp sweat_fix rejects a non-boolean {field}",
                      rejected["isError"] and f"{field} must be a boolean" in rejected["content"][0]["text"])
            badtype = root / "badtype.swt"
            badtype_text = "module badtype\nfn take(x: I32) {}\nfn main() { let n = 1; take(n) }\n"
            badtype.write_text(badtype_text)
            error_fix = tool_json(proc, "sweat_fix", path=badtype.name, lint=True)
            check("mcp sweat_fix reports unfixable errors in unfixed_diagnostics without a tool error",
                  error_fix["fixes_applied"] == 0 and error_fix["remaining_errors"] == 1
                  and error_fix["remaining_warnings"] == 0 and error_fix["unfixed_count"] == 1
                  and error_fix["unfixed_diagnostics"][0]["code"] == "E0601"
                  and error_fix["unfixed_diagnostics"][0]["severity"] == "error"
                  and error_fix["unfixed_diagnostics"][0]["fixes"] == []
                  and badtype.read_text() == badtype_text, str(error_fix)[:300])

            # Strict-security lints (L2220-L2222) are opt-in for sweat_lint,
            # always counted by sweat_gate, and fail the gate only when the
            # strict gate asks to deny warnings.
            sec = root / "sec.swt"
            sec.write_text(
                "module sec\n"
                "use std.fs (read_to_string, write_string)\n"
                "use std.json (parse)\n"
                "fn work(p: String) io -> Unit {\n"
                "  let s = read_to_string(p) else \"\"\n"
                "  let _ = parse(s)\n"
                "  let _ = write_string(p, s)\n"
                "}\n"
                'fn main() io -> Unit { work("/nonexistent") }\n')
            sec_off = tool_json(proc, "sweat_lint", path=sec.name, structured=True, deny_warnings=True)
            check("mcp structured lint without strict_security ignores L2220-L2222",
                  sec_off == {"ok": True, "diagnostics": []})
            sec_on = tool_json(proc, "sweat_lint", path=sec.name, structured=True, strict_security=True)
            check("mcp structured strict-security lint warns L2220-L2222 (with L2222 atomic_write fix)",
                  sec_on["ok"] and {d["code"] for d in sec_on["diagnostics"]} == {"L2220", "L2221", "L2222"}
                  and all(d["severity"] == "warning" for d in sec_on["diagnostics"])
                  and all((d["fixes"] == [] if d["code"] in ("L2220", "L2221") else len(d["fixes"]) >= 1)
                          for d in sec_on["diagnostics"]))
            sec_denied = mcp_tool(proc, "sweat_lint", path=sec.name, structured=True,
                                    strict_security=True, deny_warnings=True)
            sec_body = json.loads(sec_denied["content"][0]["text"])
            check("mcp structured strict-security lint denied promotes warnings to errors",
                  sec_denied["isError"] and not sec_body["ok"]
                  and {d["code"] for d in sec_body["diagnostics"]} == {"L2220", "L2221", "L2222"}
                  and all(d["severity"] == "error" for d in sec_body["diagnostics"]))
            gate_sec = tool_json(proc, "sweat_gate", path=sec.name, structured=True)
            check("mcp gate counts strict-security warnings but passes without strict_security",
                  gate_sec["ok"] and gate_sec["failures"] == []
                  and gate_sec["stages"]["lint"]["ok"] is True
                  and gate_sec["stages"]["lint"]["warnings"] == 3
                  and gate_sec["stages"]["lint"]["errors"] == 0
                  and {d["code"] for d in gate_sec["stages"]["lint"]["diagnostics"]} == {"L2220", "L2221", "L2222"})
            gate_strict = tool_json(proc, "sweat_gate", path=sec.name, structured=True, strict_security=True)
            check("mcp strict gate fails on L2220-L2222 as structured lint errors",
                  not gate_strict["ok"] and gate_strict["failures"] == ["lint failed"]
                  and gate_strict["stages"]["lint"]["ok"] is False
                  and gate_strict["stages"]["lint"]["warnings"] == 0
                  and gate_strict["stages"]["lint"]["errors"] == 3
                  and {d["code"] for d in gate_strict["stages"]["lint"]["diagnostics"]} == {"L2220", "L2221", "L2222"}
                  and all(d["severity"] == "error" for d in gate_strict["stages"]["lint"]["diagnostics"]))
            gate_style = tool_json(proc, "sweat_gate", path=style.name, structured=True)
            check("mcp gate passes style warnings by default and counts them",
                  gate_style["ok"] and gate_style["stages"]["lint"]["warnings"] == 2
                  and gate_style["stages"]["lint"]["errors"] == 0)
            gate_style_denied = tool_json(proc, "sweat_gate", path=style.name, structured=True, deny_warnings=True)
            check("mcp gate deny_warnings fails style warnings as lint errors",
                  not gate_style_denied["ok"] and "lint failed" in gate_style_denied["failures"]
                  and gate_style_denied["stages"]["lint"]["errors"] == 2
                  and {d["code"] for d in gate_style_denied["stages"]["lint"]["diagnostics"]} == {"L2214", "L2216"})
            for name in ("sweat_lint", "sweat_check"):
                rejected = mcp_tool(proc, name, path="bad.swt", structured="yes")
                check(name + " validates structured before compilation",
                      rejected["isError"] and "structured" in rejected["content"][0]["text"])
                result = mcp_tool(proc, name, path="bad.swt", structured=True)
                body = json.loads(result["content"][0]["text"])
                check(name + " reports compiler errors in the diagnostics array",
                      result["isError"] and not body["ok"] and body["diagnostics"][0]["code"] == "E0801")
            bad_types = mcp_tool(proc, "sweat_check", structured=True, source=(
                "fn take(x: I32) {}\nfn main() { let n = 1; take(n) }\n"))
            error = json.loads(bad_types["content"][0]["text"])["diagnostics"][0]
            check("mcp inline check shows expected and actual types", bad_types["isError"] and
                  error["code"] == "E0601" and "expected `I32`, got `Int`" in error["message"])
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
            check("mcp builds executable", build["ok"] and build["output"] and os.access(root / "app", os.X_OK)
                  and build["bytes"] == (root / "app").stat().st_size
                  and build["target"] in ("x86_64-linux", "aarch64-linux"))
            temporary = tool_json(proc, "sweat_build", path="report", incremental=False)
            check("mcp temporary build", temporary["ok"] and temporary["output"] is None
                  and temporary["bytes"] > 0 and temporary["target"] == build["target"]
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
                check(f"mcp cross-compiles for {target}", cross["ok"] and matches
                      and cross["bytes"] == len(artifact) and cross["target"] == target)
            for output in ("app", "../outside", "alias/outside"):
                check(f"mcp refuses build output {output}",
                      mcp_tool(proc, "sweat_build", path="report", output=output)["isError"])
            check("mcp confines package creation", mcp_tool(proc, "sweat_init", path="alias/outside")["isError"]
                  and not (root.parent / "outside").exists())
            check_edit_scope(proc, root)
            check_read_edit(proc, root)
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
            for tool, args in (("sweat_test", {}), ("sweat_test", {"report_allocs": True}),
                               ("sweat_test", {"report_alloc_sites": True}),
                               ("sweat_gate", {"report_alloc_sites": True}),
                               ("sweat_gate", {"max_allocs": 0}),
                               ("sweat_simulate", {"mode": "bfs"}),
                               ("sweat_run", {"args": [None]}), ("sweat_bench", {}),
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
            check_program_args(proc, root)
            check_run_streams(proc, root)
            check_tool_keys(proc, root)
            guide = tool_text(proc, "sweat_guide", topic="testing")
            cli = tool_text(proc, "sweat_guide", topic="cli")
            check("mcp CLI and testing guides explain arguments, streams and native targets",
                  'name:"cli_tests"' in cli and "index zero" in cli and "args" in cli
                  and all("structured:true" in page and "exit_code" in page
                          and "arg_view" in page and "aarch64-linux" in page for page in (cli, guide)))
            sample = guide.split("```sweat\n", 1)[1].split("```", 1)[0]
            check("mcp testing guide tracks the CLI recipe",
                  sample in tool_text(proc, "sweat_recipe", name="cli_tests"))
            (root / "pair.swt").write_text(sample)
            check("mcp testing guide example passes leak checks",
                  tool_json(proc, "sweat_test", path="pair.swt", check_leaks=True)["passed"] == 2)
            check("mcp CLI example handles arguments and named errors",
                  tool_text(proc, "sweat_run", path="pair.swt", args=["count=2"]) == "count: 2"
                  and tool_json(proc, "sweat_run", path="pair.swt", args=["=2"], structured=True)
                  == {"ok": False, "exit_code": 2, "stdout": "", "stderr": "missing key\n"})
            bit = tool_json(proc, "sweat_bit_audit", path="pair.swt")
            check("mcp labels bloat's two build sizes",
                  bit["bloat"]["profile"] == "unstripped" and
                  bit["bloat"]["file_bytes"] >= bit["bloat"]["stripped_bytes"] == bit["binary"]["bytes"])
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
        [str(DICT_GEN), "--check"], cwd=ROOT,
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
    check_intrinsics(next(m for m in d["modules"] if m["name"] == "std.rt"))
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
        check("mcp advertises 69 distinct tools", len(tnames) == len(tools) == 69
              and "sweat_read" in tnames and "sweat_edit" in tnames
              and "sweat_generate_schema" in tnames and "sweat_sim" in tnames and "sweat_optimize" in tnames
              and "sweat_sgit_worktree_create" in tnames and "sweat_gpu_reflect" in tnames
              and "sweat_eval_run" in tnames)
        check("all manifest tools advertised exactly once", tnames == set(manifest["tools"]) and
              len(manifest["tools"]) == len(tnames))
        properties = {t["name"]: t["inputSchema"]["properties"] for t in tools}
        check("mcp tool schemas declare every required argument",
              all(t["description"] and t["inputSchema"]["type"] == "object" and
                  set(t["inputSchema"].get("required", [])) <= t["inputSchema"]["properties"].keys()
                  for t in tools))
        check("mcp tool schemas are closed objects with known property types",
              all(t["inputSchema"].get("additionalProperties") is False
                  and all(p.get("type") in ("string", "boolean", "integer", "array")
                          for p in t["inputSchema"]["properties"].values())
                  for t in tools))
        read_schema = next(t for t in tools if t["name"] == "sweat_read")["inputSchema"]
        edit_schema = next(t for t in tools if t["name"] == "sweat_edit")["inputSchema"]
        check("mcp exposes the guarded read/edit schema contract",
              read_schema["required"] == ["path"] and set(read_schema["properties"]) == {"path"}
              and read_schema["properties"]["path"]["type"] == "string"
              and "4 MiB" in next(t for t in tools if t["name"] == "sweat_read")["description"]
              and "No .., links or absolute paths" in read_schema["properties"]["path"]["description"]
              and edit_schema["required"] == ["path", "expected", "replacement"]
              and edit_schema["properties"]["revision"]["type"] == "string"
              and "fragment" in edit_schema["properties"]["revision"]["description"]
              and "relative path" in edit_schema["properties"]["revision"]["description"]
              and edit_schema["properties"]["apply"]["type"] == "boolean"
              and edit_schema["properties"]["compact"]["type"] == "boolean")
        check("mcp exposes structured lint, fix and strict-gate options in the schema",
              properties["sweat_lint"]["structured"]["type"] == "boolean"
              and properties["sweat_lint"]["deny_warnings"]["type"] == "boolean"
              and "L2220-L2222" in properties["sweat_lint"]["strict_security"]["description"]
              and properties["sweat_fix"]["lint"]["type"] == "boolean"
              and "remaining_warnings" in properties["sweat_fix"]["lint"]["description"]
              and "unfixed_diagnostics" in properties["sweat_fix"]["lint"]["description"]
              and properties["sweat_gate"]["strict_security"]["type"] == "boolean"
              and properties["sweat_gate"]["deny_warnings"]["type"] == "boolean"
              and properties["sweat_gate"]["structured"]["type"] == "boolean")
        properties = {t["name"]: t["inputSchema"]["properties"] for t in r_tools["result"]["tools"]}
        check("mcp advertises stripped assembly", properties["sweat_asm"]["strip"]["type"] == "boolean")
        check("mcp exposes contract and trap verification on check and gate",
              all(properties[tool]["verify_contracts"]["type"] == "boolean"
                  and properties[tool]["verify_traps"]["type"] == "boolean"
                  for tool in ("sweat_check", "sweat_gate")))
        check("mcp exposes the native per-test allocation range on test and gate",
              all((field["type"], field["minimum"], field["maximum"]) == ("integer", 0, 2**63 - 1)
                  for field in (properties["sweat_test"]["max_allocs"], properties["sweat_gate"]["max_allocs"])))
        check("mcp exposes per-test allocation reporting",
              properties["sweat_test"]["report_allocs"]["type"] == "boolean")
        check("mcp exposes allocation sites on test and gate",
              all(properties[tool]["report_alloc_sites"]["type"] == "boolean"
                  for tool in ("sweat_test", "sweat_gate")))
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
              sorted(targets["items"]["enum"]) == sorted(VERIFY_TARGETS + ANDROID_TARGETS) and
              "arg_view" in targets["description"] and "wasm32" in targets["description"])
        check("mcp advertises matching compiler feature selection",
              all({"features", "no_default_features"} <= properties[name].keys()
                  for name in ("sweat_fix", "sweat_check", "sweat_inspect"))
              and "deny_unused_must_use" in properties["sweat_fix"])

        r_guide = mcp_exchange(
            proc,
            {"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "sweat_guide", "arguments": {"topic": "pitfalls"}}},
        )
        check("mcp tool sweat_guide(pitfalls)", not r_guide["result"]["isError"] and "Option.none" in r_guide["result"]["content"][0]["text"])
        pitfalls = r_guide["result"]["content"][0]["text"]
        check("mcp shows named enum payloads, tuple projection and destructuring",
              ".invalid(msg: m)" in pitfalls and ".invalid(msg)" in pitfalls
              and "pair.0" in pitfalls and "let (key, _value) = pair" in pitfalls)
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
        library = tool_json(proc, "sweat_bit_audit", path=str(ROOT / "packages/vector-search"))
        proofs = library["optimizer_proofs"]
        check("mcp distinguishes a skipped library build from zero emitted checks",
              library["ok"] and proofs["skipped"] and not proofs["complete"]
              and not proofs["truncated"] and proofs["bounds_checks"] is None)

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
    check_onboarding(env)
    check_oneshot(env)
    check_workflows(env)
    check_simulate(env)
    check_sgit_worktrees(env)
    check_sgpu_and_seval_mcp(env)

    print(f"\nResult: {passed}/{passed + failed} passed, {failed} failed")
    return 0 if failed == 0 else 1


def check_sgpu_and_seval_mcp(base_env: dict[str, str]) -> None:
    sgpu_bin = MCP.with_name("sgpu")
    seval_bin = MCP.with_name("seval")
    if not sgpu_bin.is_file():
        sgpu_bin = ROOT / "build" / "sgpu"
    if not seval_bin.is_file():
        seval_bin = ROOT / "build" / "seval"
    if not sgpu_bin.is_file() or not seval_bin.is_file():
        print("  SKIP  mcp sgpu/seval live tests (build/sgpu or build/seval not built)")
        return
    with tempfile.TemporaryDirectory(dir=ROOT / "build", prefix="sweat_mcp_gpu_eval_") as td:
        tmp = Path(td)
        spv_src = ROOT / "tests" / "fixtures" / "shaders" / "vk-triangle" / "triangle.frag.spv"
        spv = tmp / "tri.frag.spv"
        shutil.copy2(spv_src, spv)
        suite = tmp / "suite.json"
        suite.write_text(json.dumps({
            "name": "mcp-eval-smoke",
            "profile": "local-dev",
            "cases": [{
                "id": "echo-ok",
                "title": "hello stdout",
                "checks": [
                    {"kind": "cmd_ok", "cmd": ["echo", "sweat-eval-mcp"]},
                    {"kind": "stdout_contains", "expected": "sweat-eval-mcp"},
                ],
            }],
        }))

        # Without SWEAT_MCP_EXEC: read-only doctor/reflect/list work; render/run fail closed
        no_exec_env = dict(base_env)
        no_exec_env.pop("SWEAT_MCP_EXEC", None)
        no_exec_env["SWEAT_MCP_ROOT"] = str(tmp)
        with subprocess.Popen([MCP], cwd=tmp, stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=no_exec_env) as proc:
            doc = tool_json(proc, "sweat_gpu_doctor")
            ref = tool_json(proc, "sweat_gpu_reflect", path="tri.frag.spv")
            lst = tool_json(proc, "sweat_eval_list", path="suite.json")
            check("mcp sweat_gpu_doctor and sweat_gpu_reflect work without SWEAT_MCP_EXEC",
                  doc["mock_ready"] is True and ref["word_count"] > 0
                  and ref["stage"] == "fragment", str((doc, ref)))
            check("mcp sweat_eval_list discovers suite cases without execution",
                  lst["suite"] == "mcp-eval-smoke" and lst["case_count"] == 1, str(lst))
            check("mcp sweat_gpu_render and sweat_eval_run require SWEAT_MCP_EXEC=1",
                  mcp_tool(proc, "sweat_gpu_render", path="tri.frag.spv", output="out.png", backend="mock")["isError"]
                  and mcp_tool(proc, "sweat_eval_run", path="suite.json")["isError"])

        # With SWEAT_MCP_EXEC=1: render PNG, run eval suite, save runs, compare
        exec_env = dict(base_env)
        exec_env["SWEAT_MCP_EXEC"] = "1"
        exec_env["SWEAT_MCP_ROOT"] = str(tmp)
        with subprocess.Popen([MCP], cwd=tmp, stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=exec_env) as proc:
            ren = tool_json(proc, "sweat_gpu_render", path="tri.frag.spv", output="mock.png",
                            width=32, height=32, backend="mock")
            check("mcp sweat_gpu_render renders PNG atomically",
                  ren["backend"] == "mock" and (tmp / "mock.png").is_file()
                  and (tmp / "mock.png").read_bytes()[:8] == b"\x89PNG\r\n\x1a\n", str(ren))
            check("mcp sweat_gpu_render refuses overwriting existing PNG",
                  mcp_tool(proc, "sweat_gpu_render", path="tri.frag.spv", output="mock.png", backend="mock")["isError"])

            run1 = tool_json(proc, "sweat_eval_run", path="suite.json", save_run="run1.json")
            run2 = tool_json(proc, "sweat_eval_run", path="suite.json", save_run="run2.json")
            cmp_r = tool_json(proc, "sweat_eval_compare", baseline="run1.json", candidate="run2.json")
            check("mcp sweat_eval_run and sweat_eval_compare complete end-to-end",
                  run1["passed_cases"] == 1 and run1["failed_cases"] == 0 and run2["passed_cases"] == 1
                  and (tmp / "run1.json").is_file() and (tmp / "run2.json").is_file()
                  and cmp_r["verdict"] == "unchanged", str((run1, cmp_r)))

        # Read-only session keeps doctor/reflect/list/compare accessible
        ro_env = dict(exec_env)
        ro_env["SWEAT_MCP_READ_ONLY"] = "1"
        with subprocess.Popen([MCP], cwd=tmp, stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=ro_env) as ro_proc:
            ro_doc = tool_json(ro_proc, "sweat_gpu_doctor")
            ro_cmp = tool_json(ro_proc, "sweat_eval_compare", baseline="run1.json", candidate="run2.json")
            check("mcp read-only mode serves sgpu doctor and seval compare",
                  ro_doc["mock_ready"] is True and ro_cmp["verdict"] == "unchanged")


def check_sgit_worktrees(base_env: dict[str, str]) -> None:
    sgit_bin = MCP.with_name("sgit")
    if not sgit_bin.is_file():
        sgit_bin = ROOT / "build" / "sgit"
    if not sgit_bin.is_file():
        print("  SKIP  mcp sgit worktree live tests (build/sgit not built)")
        return
    with tempfile.TemporaryDirectory(dir=ROOT / "build", prefix="sweat_mcp_sgit_") as td:
        tmp = Path(td)
        repo = tmp / "pkg"
        (repo / "src").mkdir(parents=True)
        (repo / "sweat.json").write_text('{"name":"wtmcp","version":"0.1.0","src":"src"}\n')
        (repo / "src" / "main.swt").write_text(
            'module wtmcp.main\n@forbid(unsafe)\npub fn val() -> Int { 10 }\n'
            'fn main() io { std.io.println("{val()}") }\n'
            'test "val check" { assert(val() == 10) }\n'
        )
        subprocess.run([str(sgit_bin), "init", "."], cwd=repo, check=True, capture_output=True)
        subprocess.run([str(sgit_bin), "add", "-A"], cwd=repo, check=True, capture_output=True)
        subprocess.run([str(sgit_bin), "commit", "-m", "initial"], cwd=repo, check=True, capture_output=True)

        env = dict(base_env)
        env["SWEAT_MCP_EXEC"] = "1"
        env["SWEAT_MCP_ROOT"] = str(tmp)
        with subprocess.Popen([MCP], cwd=tmp, stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=env) as proc:
            created = tool_json(proc, "sweat_sgit_worktree_create", name="agent1", path="pkg")
            wt_dir = Path(created["checkout_path"])
            check("mcp sweat_sgit_worktree_create creates CoW checkout",
                  created["name"] == "agent1" and created["mode"] in ("reflink", "hardlink", "overlayfs", "copy")
                  and wt_dir.is_dir() and (wt_dir / "src" / "main.swt").is_file(), str(created))

            listed = tool_json(proc, "sweat_sgit_worktree_list", path="pkg")
            check("mcp sweat_sgit_worktree_list sees created worktree",
                  listed["count"] == 1 and listed["worktrees"][0]["name"] == "agent1", str(listed))

            # Edit worktree copy without touching main repo
            (wt_dir / "src" / "main.swt").write_text(
                'module wtmcp.main\n@forbid(unsafe)\npub fn val() -> Int { 42 }\n'
                'fn main() io { std.io.println("{val()}") }\n'
                'test "val check" { assert(val() == 42) }\n'
            )
            st = tool_json(proc, "sweat_sgit_worktree_status", name="agent1", path="pkg")
            check("mcp sweat_sgit_worktree_status detects modified file",
                  st["modified"] == ["src/main.swt"] and not st["clean"], str(st))

            chk = tool_json(proc, "sweat_check", path="pkg", worktree="agent1", structured=True)
            lnt = tool_json(proc, "sweat_lint", path="pkg", worktree="agent1", structured=True)
            tst = tool_json(proc, "sweat_test", path="pkg", worktree="agent1")
            gat = tool_json(proc, "sweat_gate", path="pkg", worktree="agent1")
            check("mcp check/lint/test/gate execute directly against worktree",
                  chk["ok"] and lnt["ok"] and tst["passed"] == 1 and tst["failed"] == 0
                  and gat["ok"] and gat["stages"]["test"]["executed"], str((chk, lnt, tst, gat)))

            # Main repo remains untouched (still 10)
            check("mcp worktree edits leave main repo untouched",
                  "val() == 10" in (repo / "src" / "main.swt").read_text())

            # Traversal worktree names must be rejected
            check("mcp rejects traversal worktree name",
                  mcp_tool(proc, "sweat_check", path="pkg", worktree="../escape")["isError"]
                  and mcp_tool(proc, "sweat_sgit_worktree_create", name="../bad", path="pkg")["isError"])

            # Read-only session allows list/status while hiding create/commit/remove
            ro_env = dict(env)
            ro_env["SWEAT_MCP_READ_ONLY"] = "1"
            with subprocess.Popen([MCP], cwd=tmp, stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=ro_env) as ro_proc:
                ro_list = tool_json(ro_proc, "sweat_sgit_worktree_list", path="pkg")
                ro_st = tool_json(ro_proc, "sweat_sgit_worktree_status", name="agent1", path="pkg")
                check("mcp read-only mode serves sgit worktree list and status",
                      ro_list["count"] == 1 and ro_st["modified"] == ["src/main.swt"])

            committed = tool_json(proc, "sweat_sgit_worktree_commit", name="agent1", path="pkg", message="agent1 update")
            check("mcp sweat_sgit_worktree_commit produces PQC commit and change_id",
                  committed["name"] == "agent1" and len(committed["commit_oid"]) == 64
                  and len(committed["change_id"]) == 32, str(committed))

            removed = tool_json(proc, "sweat_sgit_worktree_remove", name="agent1", path="pkg")
            check("mcp sweat_sgit_worktree_remove cleans up worktree",
                  removed["ok"] and removed["removed"] == "agent1" and not wt_dir.exists(), str(removed))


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
