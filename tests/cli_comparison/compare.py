"""Compare production CLI builds on cli-suite-corpus-v3 with exact output checks."""

from pathlib import Path
import argparse
import hashlib
import json
import os
import platform
import statistics
import subprocess as sp
import sys
import time
import corpus

if not __debug__:
    sys.exit("Run with assertions enabled")
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument(
    "--check", action="store_true", help="verify outputs without timing"
)
parser.add_argument("--output", type=Path, help="create a fresh JSON report")
parser.add_argument(
    "--cpu",
    type=int,
    default=min(os.sched_getaffinity(0)),
    help="logical CPU for both tools",
)
parser.add_argument(
    "--runs", type=int, default=20, help="even number of measured pairs"
)
opts = parser.parse_args()
if opts.runs < 2 or opts.runs % 2:
    parser.error("--runs must be even and at least two")
out = opts.output or Path("check.json" if opts.check else "results.json")
if out.exists():
    parser.error(f"{out} already exists; use --output")
data = Path("corpus")
corpus.verify(data)
fixture = json.loads(Path("receipt.json").read_text())
log = "log50m.txt"
nd = "events.ndjson"
nums = "nums500k.txt"
pat = "svc-(0[0-9]|1[0-5]).*ms=[89][0-9]{2}"
cases = {
    "corpus_log_regex_1t_pipe": ("grep", ["-j", "1", pat, log]),
    "corpus_log_regex_1t_count": ("grep", ["-j", "1", "-c", pat, log]),
    "corpus_log_regex_error_ms_1t": (
        "grep",
        ["-j", "1", "-c", "ERROR.*ms=[89][0-9]{2}", log],
    ),
    "log_count": ("grep", ["-c", "ERROR", log]),
    "ndjson_select": ("jq", ["-c", "select(.status >= 400) | {id, level, ms}", nd]),
    "ndjson_levels": ("jq", ["-r", ".level", nd]),
    "json_array_select": (
        "jq",
        ["-r", ".[] | select(.status >= 500) | .id", "array15m.json"],
    ),
    "tsv_sum": (
        "awk",
        ["-F", r"\t", r'{s+=$3} END{printf "%.0f\n", s}', "rows500k.tsv"],
    ),
    "csv_errors": (
        "awk",
        ["-F,", "NR>1 && $5==500 {n++} END{print n}", "rows500k.csv"],
    ),
    "numeric_1t": ("sort", ["--parallel=1", "-n", nums]),
    "reverse_1t": ("sort", ["--parallel=1", "-r", nums]),
    "unique_1t": ("sort", ["--parallel=1", "-u", nums]),
    "lex_1t": ("sort", ["--parallel=1", log]),
    "log_lines": ("wc", ["-l", log]),
    "log_chars": ("wc", ["-m", log]),
    "tsv_words": ("wc", ["-w", "rows500k.tsv"]),
    "log_filter": ("sed", ["-n", "/ERROR/p", log]),
    "log_sub": ("sed", ["s/ERROR/FATAL/g", log]),
    "log_delete": ("sed", ["/DEBUG/d", log]),
    "log_ere_multi": (
        "sed",
        [
            "-E",
            "-e",
            r"s/svc-([0-9]+)/S\1/",
            "-e",
            "1,250000s/INFO/OK/",
            "-e",
            "/DEBUG/d",
            log,
        ],
    ),
}
assert set(cases) == set(fixture["outputs"]) | set(fixture["regex"])
cpu = opts.cpu
os.environ["LC_ALL"] = "C"
os.environ.pop("RIPGREP_CONFIG_PATH", None)
runs = 0 if opts.check else opts.runs
report = dict(
    runs=runs,
    cpu=cpu,
    platform=platform.platform(),
    python=platform.python_version(),
    order="ABBA",
    warmups=3,
    tools={},
    results={},
    inputs=fixture["inputs"],
    source=fixture["source"],
)


def sha(b):
    return hashlib.sha256(b).hexdigest()


def command(tool, args):
    return ["taskset", "-c", str(cpu), "../bin/" + tool, *args]


def execute(tool, args):
    cmd = command(tool, args)
    start = time.perf_counter_ns()
    proc = sp.run(cmd, cwd=data, stdout=sp.PIPE, stderr=sp.PIPE, timeout=45)
    elapsed = time.perf_counter_ns() - start
    if proc.returncode != 0 or proc.stderr:
        raise ValueError((cmd, proc.returncode, proc.stderr[:210]))
    return elapsed, proc.stdout


def run(name, tool, args):
    pair = ["s" + tool, "bawk2" if tool == "awk" else "b" + tool]
    for app in pair:
        exe = Path("bin") / app
        digest = sha(exe.read_bytes())
        assert report["tools"].setdefault(app, digest) == digest, app
    ref = "rg" if tool == "grep" else tool
    expected = sp.check_output([ref, *args], cwd=data, timeout=45)
    digest = sha(expected)
    if name in fixture["regex"]:
        b3 = sp.check_output(["bin/sb3sum"], input=expected).decode().split()[0]
        assert b3 == fixture["regex"][name], (b3, fixture["regex"][name])
    elif tool != "wc":
        assert digest == fixture["outputs"][name], (digest, fixture["outputs"][name])
    # wc prints the local path in its output, so compare all three local
    # commands exactly instead of importing the publisher's absolute path.
    result = dict(
        tools=pair,
        args=args,
        stdout_sha256=digest,
        stdout_bytes=len(expected),
        lines=expected.count(b"\n"),
        reference=ref,
    )
    samples = {app: [] for app in pair}
    for i in range(-3, runs):
        for app in pair if i % 2 == 0 else pair[::-1]:
            elapsed, out = execute(app, args)
            assert out == expected, (app, len(out), sha(out), digest)
            if i >= 0:
                samples[app].append(elapsed)
            del out
    if runs:
        result["ns"] = samples
        result["median_ms"] = [statistics.median(samples[app]) / 1e6 for app in pair]
        s, b = result["median_ms"]
        result["blood_over_sweat"] = b / s
        result["sweat_wins"] = sum(x < y for x, y in zip(*samples.values()))
        print(
            f"{name:30} {s:8.3f} ms {b:8.3f} ms {b / s:.3f}x {result['sweat_wins']}/{runs}",
            flush=True,
        )
    else:
        print(name, len(expected), result["lines"], "matched", flush=True)
    return result


for name, (tool, args) in cases.items():
    try:
        report["results"][name] = run(name, tool, args)
    except (ValueError, AssertionError, sp.SubprocessError, FileNotFoundError) as e:
        print("FAILED", name, str(e)[:240], flush=True)
        report["results"][name] = {"error": str(e)[:240], "args": args}
corpus.verify(data)
for tool, digest in report["tools"].items():
    assert sha((Path("bin") / tool).read_bytes()) == digest, tool
with out.open("x") as f:
    json.dump(report, f, indent=2)
    f.write("\n")
if any("error" in row for row in report["results"].values()):
    sys.exit("At least one command failed; see report. No overall result.")
