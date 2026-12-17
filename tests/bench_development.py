"""Checked Linux development benchmarks. Run with make bench-development."""
import argparse
from datetime import datetime, timezone
import gzip
import json
import math
import os
from pathlib import Path
import platform
import re
import select
import shutil
import statistics
import subprocess as sp
import tempfile
from time import perf_counter_ns

from test_agent_workflows import SOURCE

ROOT = Path(__file__).resolve().parents[1]
COMPILER = ROOT / "build/sweat-stage2"
SERVER = ROOT / "build/sweat-mcp"
RELEASE = ["--release", "--strip"]
MODULE = """module slot
@repr(C)
struct State { count: Int }
export "C" fn sweat_hot_layout() -> U64 { @layout_hash(State) }
export "C" fn step(inout state: State) { state.count += 1 }
"""


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def timing(samples):
    return dict(median_ns=statistics.median(samples),
                p95_ns=sorted(samples)[math.ceil(len(samples) * .95) - 1],
                samples_ns=samples)


def run(cmd, cwd=ROOT, **kwargs):
    start = perf_counter_ns()
    result = sp.run(cmd, cwd=cwd, capture_output=True, **kwargs)
    elapsed = perf_counter_ns() - start
    require(result.returncode == 0, f"{cmd} failed: {result.stderr.decode(errors='replace')}")
    return elapsed, result


def incremental(work, args):
    project = work / "spack"
    shutil.copytree(ROOT / "apps/spack/src", project / "src")
    shutil.copy(ROOT / "apps/spack/sweat.json", project)
    main = project / "src/main.swt"
    original = main.read_text()
    binary = work / "spack-bin"
    env = dict(os.environ, SWEAT_CACHE_TRACE="1")
    data = {}
    for command in ("check", "build"):
        base = [COMPILER, command, project, "--human"]
        if command == "build":
            base.extend([*RELEASE, "-o", binary])
        cached = [*base, "--cache-dir", work / ("cache-" + command)]
        if command == "check":
            cached.append("--incremental")
        main.write_text(original)
        run(cached, env=env)
        samples = {case: [] for case in ("uncached", "unchanged", "edited")}
        for i in range(args.warmup + args.runs):
            for case in samples:
                if case == "edited":
                    version = f"spack bench-{i}"
                    source, count = re.subn(r'println\("spack [0-9][^"]*"\)', f'println("{version}")', original)
                    require(count == 1, "Expected a single spack version string")
                    main.write_text(source)
                cmd = [*base, "--no-cache"] if case == "uncached" else cached
                elapsed, result = run(cmd, env=env)
                hit = b"sweat: cache hit " in result.stderr
                require(hit == (case == "unchanged"), f"Unexpected {command} {case} trace: {result.stderr}")
                if command == "build" and case == "edited":
                    require(run([binary, "--version"])[1].stdout.strip() == version.encode(), "Stale executable")
                if i >= args.warmup:
                    samples[case].append(elapsed)
        data[command] = {case: timing(values) for case, values in samples.items()}
    return data


def agents(work, args):
    probe = work / "probe.swt"
    probe.write_text(SOURCE)
    env = dict(os.environ, SWEAT_BIN=str(COMPILER), SWEAT_MCP_ROOT=str(work),
               SWEAT_MCP_READ_ONLY="0", SWEAT_MCP_EXEC="0", HOME=str(work / "home"))
    sessions = args.runs + args.warmup
    skills, listing, workflow = [], [], []
    request = b'{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}\n'
    for i in range(sessions):
        cli, result = run([COMPILER, "skills", "list", "--json"], work, env=env)
        names = json.loads(result.stdout)["skills"]
        require("sweat" in names, "Missing compiler skill")
        cold, result = run([SERVER], work, input=request, env=env)
        tools = json.loads(result.stdout)["result"]["tools"]
        require(any(t["name"] == "sweat_rename" for t in tools), "Missing rename tool")
        if i >= args.warmup:
            skills.append(cli)
            listing.append(cold)

    pos = dict(path="probe.swt", line=2, character=23)
    calls = [("symbol_at", pos), ("references", pos), ("rename", dict(pos, new_name="doubled"))]
    with sp.Popen([SERVER], cwd=work, env=env, stdin=sp.PIPE, stdout=sp.PIPE) as server:
        try:
            for i in range(sessions):
                responses = []
                start = perf_counter_ns()
                for j, (name, arguments) in enumerate(calls):
                    params = dict(name="sweat_" + name, arguments=arguments)
                    msg = dict(method="tools/call", jsonrpc="2.0", id=i * 3 + j, params=params)
                    server.stdin.write(json.dumps(msg).encode() + b"\n")
                    server.stdin.flush()
                    require(select.select([server.stdout], [], [], 15)[0], "MCP response timed out")
                    reply = json.loads(server.stdout.readline())
                    require(reply["id"] == msg["id"] and not reply["result"].get("isError"), reply)
                    responses.append(json.loads(reply["result"]["content"][0]["text"]))
                elapsed = perf_counter_ns() - start
                symbol, refs, edits = responses
                changes = next(iter(edits["changes"].values()))
                require("fn twice" in symbol["hover"]["contents"]["value"] and len(refs) == len(changes) == 2
                        and all(edit["newText"] == "doubled" for edit in changes), "Unexpected refactoring")
                if i >= args.warmup:
                    workflow.append(elapsed)
        finally:
            server.stdin.close()
            server.wait(timeout=10)
    require(server.returncode == 0 and probe.read_text() == SOURCE, "Failed or destructive MCP preview")
    return dict(skills=timing(skills), skill_count=len(names), tools=timing(listing), tool_count=len(tools),
                refactor=timing(workflow))


def compile_fixture(work, source, output, *flags):
    run([COMPILER, "build", source, *RELEASE, "--no-cache", "--human", *flags, "-o", work / output], work)


def assets(work):
    css = "".join(f".item-{i:04d} {{ color: #{i * 7231:06x}; padding: 8px; display: block; }}\n"
                  for i in range(1024)).encode()
    (work / "style.css").write_bytes(css)
    source = work / "styles.swt"
    data = {}
    for target in ("x86_64-linux", "wasm32"):
        sizes = {}
        for mode, option in (("raw", ""), ("gzip", ', "gzip"')):
            line = f'  print(@embed_bytes("style.css"{option}).as_string())\n'
            source.write_text("module styles\nuse std.io (print)\nfn main() io {\n" + line * 4 + "}\n")
            binary = work / target
            compile_fixture(work, source, target, "--target", target)
            cmd = [binary] if target == "x86_64-linux" else ["node", "--no-warnings", "-e", """
                const wasi = new (require('node:wasi').WASI)({version:'preview1'});
                WebAssembly.instantiate(require('node:fs').readFileSync(process.argv[1]),
                    {wasi_snapshot_preview1:wasi.wasiImport}).then(r => wasi.start(r.instance));
            """, binary]
            out = run(cmd, work)[1].stdout
            payload = out[:len(out) // 4]
            decoded = gzip.decompress(payload) if mode == "gzip" else payload
            require(decoded == css and out == payload * 4, f"{target} asset round trip failed")
            image = binary.read_bytes()
            copies = image.count(payload)
            require(copies == 1, f"{target} {mode} stored {copies} copies")
            sizes[mode] = dict(payload_bytes=len(payload), binary_bytes=len(image), copies=copies)
        data[target] = sizes
    return dict(references=4, rules=1024, targets=data)


def reloads(work, args):
    source = work / "slot.swt"
    for inc, name in [(1, "one.so"), (7, "seven.so")]:
        source.write_text(MODULE.replace("+= 1", f"+= {inc}"))
        compile_fixture(work, source, name, "--dylib")
    compile_fixture(work, ROOT / "tests/fixtures/bench_reload.swt", "host")
    total = args.runs + args.warmup
    lines = run([work / "host", str(total)], work)[1].stdout.splitlines()
    require(len(lines) == total, "Missing hot reload samples")
    expected, values = 0, []
    for i, line in enumerate(lines):
        ns, state, generation = map(int, line.split())
        expected += 1 if i % 2 else 7
        require(state == expected and generation == i + 2, "Incorrect hot reload state or generation")
        if i >= args.warmup:
            values.append(ns)
    return dict(swap=timing(values), verified_swaps=len(values), final_count=expected, generation=generation)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runs", type=int, default=41)
    parser.add_argument("--warmup", type=int, default=3)
    parser.add_argument("--out", type=Path, default=ROOT / "build/development-bench.json")
    args = parser.parse_args()
    require(args.runs > 0 and args.warmup >= 1, "Use at least one measured sample and one warmup")
    require(platform.system() == "Linux" and platform.machine() == "x86_64" and shutil.which("node"),
            "Requires Linux x86-64 and Node.js with WASI")
    core = min(os.sched_getaffinity(0))
    os.sched_setaffinity(0, {core})
    cpu = next(line.split(":", 1)[1].strip() for line in Path("/proc/cpuinfo").read_text().splitlines()
               if line.startswith("model name"))
    revision = sp.run(["git", "rev-parse", "--short=12", "HEAD"], cwd=ROOT,
                      capture_output=True, text=True).stdout.strip() if shutil.which("git") else ""
    report = dict(revision=revision or None, date=datetime.now(timezone.utc).date().isoformat(),
                  cpu=cpu, core=core, os=platform.system(), arch=platform.machine(),
                  runs=args.runs, warmup=args.warmup)
    with tempfile.TemporaryDirectory(dir=ROOT / "build") as tmp:
        work = Path(tmp)
        report["assets"] = assets(work)
        report["reload"] = reloads(work, args)
        report["agents"] = agents(work, args)
        report["incremental"] = incremental(work, args)
    args.out.write_text(json.dumps(report, indent=2) + "\n")
    print(f"Verified four development workloads. Results in {args.out}")


if __name__ == "__main__":
    main()
