"""Check an extracted desktop SDK on a native macOS or Windows host."""
import hashlib
import json
from contextlib import chdir
import shutil
from pathlib import Path
import subprocess
import sys
import tempfile

from test_dot_f32 import SOURCE as DOT_SOURCE, expected_lines


def run(*argv, stdin=b"", status=0):
    result = subprocess.run(argv, input=stdin, capture_output=True, timeout=75)
    out = result.stdout.decode("utf-8", "replace").strip()
    err = result.stderr.decode("utf-8", "replace").strip()
    print(Path(argv[0]).name, *argv[1:], result.returncode, out[:95], err[:140])
    if result.returncode != status:
        raise RuntimeError((argv, result.returncode, out[:500], err[:500]))
    return out


def check(root):
    windows = sys.platform == "win32"
    ext = ".exe" if windows else ""
    tools = root / "bin"
    compiler = tools / ("sweat" + ext)
    version = json.loads((root / "compiler/sweat.json").read_text())["version"]
    assert run(compiler, "--version").split()[1] == version
    for binary in sorted(tools.iterdir()):
        if not windows:
            run("codesign", "--verify", binary)
        if binary.stem.startswith("s") and not binary.stem.startswith(("sweat", "swt_")):
            assert binary.stem in run(binary, "--version")
    host = "windows-x64" if windows else "macos-aarch64"
    assert json.loads(run(compiler, "doctor", "--json"))["host"] == host
    for tool in ("gen-agent-dict", "gen-unicode", "gen-tables", "swt_to_stdlib"):
        run(tools / (tool + ext), "--help")

    def mcp(*cmd, name, arguments):
        requests = [
            ("initialize", {}),
            ("tools/list", {}),
            ("tools/call", {"name": name, "arguments": arguments}),
        ]
        stdin = "".join(
            json.dumps(dict(jsonrpc="2.0", id=i, method=method, params=params)) + "\n"
            for i, (method, params) in enumerate(requests, 1)
        ).encode()
        init, tools_list, reply = [json.loads(line)["result"] for line in run(*cmd, stdin=stdin).splitlines()]
        assert init["serverInfo"]["version"]
        names = {entry["name"] for entry in tools_list["tools"]}
        assert len(names) == (10 if len(cmd) == 2 else 8)
        assert name in names and not reply.get("isError"), reply
        return reply["content"][0]["text"]

    guide = mcp(tools / ("sweat-mcp" + ext), name="sweat_guide", arguments={})
    assert "Sweat" in guide
    outline = mcp(compiler, "mcp", name="sweat/outline", arguments={"path": "examples/hello"})
    assert any(mod["module"] == "hello.main" for mod in json.loads(outline)["modules"])
    sdk = mcp(tools / ("sweat-mcp" + ext), name="sweat_tools", arguments={"available_only": True})
    assert {item["name"] for item in json.loads(sdk)["tools"]} == {item.stem for item in tools.iterdir()}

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
    if not windows:
        run("codesign", "--verify", executable)
    assert run(executable.resolve()) == "Hello, world!"
    assert run(compiler, "run", "examples/hello", "--human").endswith("Hello, world!")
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
    print("Desktop SDK passed", sys.platform, version, hashlib.sha256(compiler.read_bytes()).hexdigest())


if __name__ == "__main__":
    location = Path(sys.argv[1] if len(sys.argv) > 1 else ".").resolve()
    with tempfile.TemporaryDirectory(prefix="Sweat test ") as tmp, chdir(tmp):
        for directory in ("compiler", "examples/hello"):
            shutil.copytree(location / directory, directory)
        check(location)
