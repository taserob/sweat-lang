#!/usr/bin/env python3
"""Measure the compiler, apps and developer tools on local, deterministic inputs."""
import argparse
import datetime
import functools
import http.server
import json
import math
import os
from pathlib import Path
import platform
import random
import shlex
import statistics
import subprocess
import tempfile
import threading
import time

ROOT = Path(__file__).resolve().parents[1]
BUILD = ROOT / "build"


class LocalHTTP(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *args):
        pass


def fixtures(tmp):
    (tmp / "web").mkdir()
    (tmp / "web/file").write_bytes(bytes(range(256)) * 16384)
    (tmp / "files").mkdir()
    for i in range(1000):
        (tmp / f"files/f{i:04d}.txt").write_bytes(b"sweat\n")
    text = b"alpha\tvalue\t42\tbeta\n" * 100000
    (tmp / "rows").write_bytes(text)
    (tmp / "changed").write_bytes(text[:-5] + b"edit\n")
    (tmp / "csv").write_bytes(b"one,two,three,four\n" + text.replace(b"\t", b","))
    (tmp / "data.json").write_text(json.dumps([{"x": i} for i in range(10000)]))
    (tmp / "data.yaml").write_text("rows:\n" + "  - value\n" * 1000)
    rng = random.Random(2026)
    (tmp / "keys").write_text("".join(f"{rng.randrange(10000):04d}\n" for _ in range(100000)))
    (tmp / "duplicate").write_bytes((tmp / "web/file").read_bytes())
    (tmp / "args").write_bytes(b"word\n" * 1000)
    (tmp / "request").write_text('{"jsonrpc":"2.0","id":1,"method":"tools/list"}\n')
    (tmp / "OCI").mkdir()
    (tmp / "OCI/Dockerfile").write_text("FROM scratch\nCOPY hello /hello\nENTRYPOINT [\"/hello\"]\n")
    subprocess.run([BUILD / "sweat-stage2", "build", "examples/hello", "--release", "--strip",
                    "-o", tmp / "OCI/hello"], check=True)


def cases(port):
    url = f"http://127.0.0.1:{port}/file"
    jobs = []

    def add(name, label, command="", stdin=None, status=0):
        jobs.append((group, name, label, command, stdin, status))

    group = "Build & render"
    add("sweat", "Compile and strip hello without cache", "build examples/hello --release --strip --no-cache -o $T/hello")
    add("spack", "Package a scratch image as an OCI tar", "build -o $T/hello.tar $T/OCI")
    add("smotion", "Render 12 TASE frames at 1920 × 1080", "bench --scene tase --width 1920 --height 1080 --frames 12")
    group = "Text & streams"
    add("scat", "Stream 4 MiB", "$T/web/file")
    add("swc", "Count words and lines in 100k rows", "-lw $T/rows")
    add("sgrep", "Count literal matches in 100k rows", "-Fc value $T/rows")
    add("sawk", "Sum column 3 across 100k rows", "'{n += $3} END {print n}' $T/rows")
    add("ssed", "Replace a word in 100k rows", "s/value/large/g $T/rows")
    add("stranslate", "Uppercase ASCII in 100k rows", "a-z A-Z", "rows")
    add("scut", "Select two fields from 100k rows", "-f1,3 $T/rows")
    add("spaste", "Join two 100k-row streams", "$T/rows $T/rows")
    add("shead", "Read the first 10k of 100k rows", "-n 10000 $T/rows")
    add("stail", "Read the last 10k of 100k rows", "-n 10000 $T/rows")
    add("ssort", "Sort 100k seeded four-digit keys", "$T/keys")
    add("suniq", "Count 100k adjacent duplicate rows", "-c $T/rows")
    add("stee", "Split 4 MiB to a file and stdout", "$T/tee", "web/file")
    add("spv", "Copy 4 MiB with a transfer report", "$T/web/file")
    group = "Files & search"
    add("sfd", "Find 1,000 text files", "-j 1 -e txt . $T/files")
    add("sdu", "Total disk use for 1,000 files", "-s $T/files")
    add("sls", "Sort and list 1,000 names", "-1 $T/files")
    add("stree", "Walk a directory of 1,000 files", "$T/files")
    add("sstat", "Read name and size for 100 files", "-c '%n %s' " + " ".join(f"$T/files/f{i:04d}.txt" for i in range(100)))
    add("scmp", "Compare two identical 4 MiB files", "$T/web/file $T/duplicate")
    add("sdiff", "Find a final-line edit in 100k rows", "-u $T/rows $T/changed", status=1)
    add("scomm", "Merge two sorted 100k-row streams", "$T/rows $T/rows")
    group = "Structured data"
    add("sjq", "Count a JSON array of 10k objects", "length $T/data.json")
    add("syq", "Count a YAML list of 1,000 items", "'.rows | length' $T/data.yaml")
    add("scsv", "Select two columns from 100k CSV rows", "-c one,three $T/csv")
    group = "Archives & hashes"
    add("sgzip", "Gzip 100k repeated TSV rows", "-c $T/rows")
    add("szstd", "Zstd-compress 100k repeated TSV rows", "-c $T/rows")
    add("star", "Archive 1,000 files into a tar", "-c -f - -C $T files")
    add("ssha256sum", "Hash 4 MiB with SHA-256", "$T/web/file")
    add("sb3sum", "Hash 4 MiB with BLAKE3", "$T/web/file")
    group = "HTTP transfers"
    add("scurl", "Fetch 4 MiB over loopback", url)
    add("sget", "Download 4 MiB to a local file", "-O $T/download " + url)
    group = "Processes & system"
    add("sps", "List visible processes", "-e")
    add("stopmon", "Sample one process with a 10 ms wait", "-b -p 1 -n 1 --interval-ms 10")
    add("sfree", "Read memory and swap totals", "-m")
    add("swatch", "Launch true once", "-c 1 /usr/bin/true")
    add("stime", "Time one true process", "/usr/bin/true")
    add("stimeout", "Watch true with a one-second limit", "1 /usr/bin/true")
    add("sxargs", "Dispatch 1,000 arguments in ten batches", "-n 100 /usr/bin/true", "args")
    group = "Development"
    add("sapi", "Snapshot the spack package API", "snapshot apps/spack --compiler build/sweat-stage2")
    add("sprof", "Profile three invocations of true", "-n 3 -- /usr/bin/true")
    add("sweat-mcp", "Start the server and list tools", stdin="request")
    add("sweat-audit", "Audit the spack package", "apps/spack --strict")
    add("sweat-install", "List toolchains in an empty prefix", "list --prefix $T")
    group = "Code generation"
    add("gen-studio", "Verify the embedded Studio report", "--check")
    add("gen-agent-dict", "Extract the API dictionary", "--stdout")
    add("swt_to_stdlib", "List embedded modules in stdlib_src", "--list compiler/src/stdlib_src.swt")
    add("spirv-to-sweat", "Verify the triangle shader modules", "--triangle examples/vk-triangle --from-spv --check")
    add("gen-tables", "Verify search tables from Unicode 16", "--ucd $UCD --check")
    add("gen-unicode", "Generate standard library Unicode 16 tables", "--ucd $UCD --out $T/ucd.swt")
    return jobs


def measure(job, tmp, port, args):
    group, name, label, command, stdin, status = job
    binary = BUILD / ("sweat-stage2" if name == "sweat" else name)
    argv = [str(binary)] + [s.replace("$T", str(tmp)).replace("$UCD", str(args.ucd)) for s in shlex.split(command)]
    samples = []
    extra = {}
    for i in range(args.runs + 2):
        with (tmp / stdin if stdin else Path(os.devnull)).open("rb") as source:
            start = time.perf_counter_ns()
            proc = subprocess.run(argv, stdin=source, stdout=subprocess.PIPE if not i else subprocess.DEVNULL,
                                  stderr=subprocess.PIPE, timeout=120)
            elapsed = (time.perf_counter_ns() - start) / 1e6
        if proc.returncode != status:
            raise RuntimeError(f"{name}: {proc.returncode} {proc.stderr.decode()[-300:]}")
        if i == 0:
            if name == "sget":
                assert (tmp / "download").read_bytes() == (tmp / "web/file").read_bytes()
            if name in ("scat", "spv", "scurl", "stee"):
                assert proc.stdout == (tmp / "web/file").read_bytes()
            if name == "sweat-mcp":
                expected = json.loads((ROOT / "docs/agent/mcp.json").read_text())["tools"]
                tools = json.loads(proc.stdout)["result"]["tools"]
                assert sorted(t["name"] for t in tools) == sorted(expected)
            if name == "smotion":
                extra["gpu"] = proc.stdout.decode().split("device:")[1].splitlines()[0].strip()
            if name == "sfd":
                assert len(proc.stdout.splitlines()) == 1000
            if name in ("sjq", "syq", "sgrep"):
                assert int(proc.stdout.strip()) == {"sjq": 10000, "syq": 1000, "sgrep": 100000}[name]
        if i >= 2:
            samples.append(round(elapsed, 6))
    print(name, round(statistics.median(samples), 3), flush=True)
    return dict(group=group, name=name, workload=label, binary_bytes=binary.stat().st_size,
                command=f"build/{binary.name}" + (" " + command.replace(str(port), "$PORT") if command else "") +
                (f" < $T/{stdin}" if stdin else ""), samples_ms=samples, median_ms=statistics.median(samples),
                p95_ms=sorted(samples)[math.ceil(0.95 * args.runs) - 1], **extra)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ucd", type=Path, required=True, help="extracted Unicode 16 UCD directory")
    parser.add_argument("--runs", type=int, default=21)
    parser.add_argument("--output", type=Path, default=BUILD / "tools-bench.json")
    args = parser.parse_args()
    if not __debug__:
        parser.error("enable assertions for output verification")
    if args.runs < 1:
        parser.error("expected positive run count")
    os.chdir(ROOT)
    os.environ["LC_ALL"] = "C"
    results = []
    with tempfile.TemporaryDirectory(dir=BUILD) as directory:
        tmp = Path(directory)
        fixtures(tmp)
        handler = functools.partial(LocalHTTP, directory=tmp / "web")
        with http.server.HTTPServer(("127.0.0.1", 0), handler) as server:
            threading.Thread(target=server.serve_forever, daemon=True).start()
            jobs = cases(server.server_port)
            missing = {p.parent.name for p in (ROOT / "apps").glob("*/sweat.json")} - {j[1] for j in jobs}
            assert not missing, missing
            for job in jobs:
                results.append(measure(job, tmp, server.server_port, args))
            server.shutdown()
    report = dict(date=datetime.datetime.now(datetime.timezone.utc).isoformat(),
                  revision=subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip(),
                  kernel=platform.release(), platform=platform.machine(), runs=args.runs, warmups=2,
                  cpu=Path("/proc/cpuinfo").read_text().split("model name")[1].splitlines()[0].split(":")[1].strip(),
                  tools=results)
    args.output.write_text(json.dumps(report, indent=2) + "\n")


if __name__ == "__main__":
    main()
