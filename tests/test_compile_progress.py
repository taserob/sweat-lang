"""Live compile progress, structured diagnostics, cache tiers and workspace jobs."""

import argparse
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile


ANALYSIS = ["resolve", "read", "parse", "stdlib", "analysis"]
BUILD = ANALYSIS + ["contracts", "lower", "codegen"]
COUNTED = {"member", "completed", "read", "parse", "codegen"}


def events(result):
    rows = [json.loads(line) for line in result.stderr.splitlines()]
    progress = [row for row in rows if row.get("kind") == "progress"]
    for row in progress:
        assert re.fullmatch("[a-z_]+", row["phase"]), row
        if "current" in row:
            # Only COUNTED phases may carry counts; codegen does so only
            # on large native builds and stays uncounted on small ones.
            assert row["phase"] in COUNTED, row
            assert set(row) == {"kind", "phase", "current", "total"}, row
            assert 0 < row["current"] <= row["total"], row
        else:
            assert set(row) == {"kind", "phase"}, row
    assert progress and progress[0]["phase"] == "resolve", result
    finished = [row for row in progress if row["phase"] == "finished"]
    assert len(finished) == int(result.returncode == 0), result
    if finished:
        assert rows[-1] == finished[0], result
    return progress


def phases(result):
    return [row["phase"] for row in events(result)]


def counts(rows, phase):
    return [(row["current"], row["total"]) for row in rows
            if row["phase"] == phase and "current" in row]


def timings(result):
    report = json.loads(result.stdout)
    assert report["arena_peak_bytes"] > 0, result
    assert sum(report["phases_ns"].values()) == report["total_ns"] > 0, result
    return report


def check(compiler, root):
    clean = {k: v for k, v in os.environ.items() if k not in ("SWEAT_DIAG", "SWEAT_CACHE_TRACE")}

    def run(*args, code=0, env=None, stdout=subprocess.PIPE):
        result = subprocess.run([compiler, *args], cwd=root, env={**clean, **(env or {})},
                                stdout=stdout, stderr=subprocess.PIPE, text=True, timeout=15)
        assert result.returncode == code, result
        return result

    # Successful progress events only contain fixed labels and counters.
    # In particular, an untrusted path never appears in the terminal stream.
    path = root / ("name\x1b]0;title\x07" if os.name == "posix" else "name")
    path.mkdir()
    source = path / "demo.swt"
    src = 'fn main() io { print("demo") }\n'
    source.write_text(src)
    out = root / "binary"
    for command in ("check", "lint", "build"):
        for flag in ("-h", "--help"):
            help_out = run(command, flag)
            assert f"sweat {command} " in help_out.stdout and not help_out.stderr
            assert "--progress" in help_out.stdout and "--timings" in help_out.stdout
        args = [command, source, "--no-cache"]
        if command == "build":
            args.extend(("-o", out))
        baseline = run(*args)
        assert not baseline.stdout and not baseline.stderr, baseline
        image = out.read_bytes() if command == "build" else None
        want = (BUILD if image else ANALYSIS) + ["finished"]
        human = run(*args, "--progress")
        assert not human.stdout
        assert human.stderr == "".join(
            f"sweat: {p}" + (" 1/1" if p in COUNTED and p != "codegen" else "") + "\n"
            for p in want), human
        assert run(*args, "--human", "--progress", env={"SWEAT_DIAG": "json"}).stderr == human.stderr
        report = run(*args, "--progress", "--json", "--timings")
        assert phases(report) == want
        assert phases(run(*args, "--progress", env={"SWEAT_DIAG": "json"})) == want
        assert list(timings(report)["phases_ns"]) == (
            ["resolve", "input", "parse", "stdlib", "analysis"] + (["lower", "codegen"] if image else []))
        if image:
            assert out.read_bytes() == image
        for flags in (("--progress", "--sarif"), ("--sarif", "--progress", "--json")):
            rejected = run(*args, *flags, code=2)
            assert not rejected.stdout and "--sarif" in rejected.stderr and "--progress" in rejected.stderr

    for cmd in ("test", "run", "fmt"):
        assert "--progress" in run(cmd, source, "--progress", code=2).stderr
    for shell in ("bash", "zsh", "fish"):
        script = run("completions", shell).stdout
        assert script.count("-l progress" if shell == "fish" else "--progress") == 2, shell
        if shutil.which(shell):
            subprocess.run([shell, "-n"], input=script, text=True, check=True, timeout=5)

    p = run("check", source, "--progress", "--json", "--verify-contracts")
    assert phases(p) == ANALYSIS + ["contracts", "finished"] and "clauses" in json.loads(p.stdout)
    # A failed timing report cannot announce success.
    if Path("/dev/full").exists():
        with open("/dev/full", "wb") as full:
            phases(run("check", source, "--progress", "--json", "--timings", stdout=full, code=2))

    # Warm hits before and after parsing, including opt-in trace output.
    for cmd, raw, parsed in (("build", "raw_cache_hit", "ast_cache_hit"),
                             ("check", "check_cache_hit", "trivia_cache_hit")):
        source.write_text(src)
        args = [cmd, source, "--incremental", "--cache-dir", root / f"{cmd}-cache"]
        if cmd == "build":
            args.extend(("-o", out))
        run(*args)
        args.extend(("--progress", "--timings", "--json"))
        for change, phase in ((False, raw), (True, parsed), (False, raw)):
            if change:
                source.write_text(src.replace("io {", "io {   "))
            result = run(*args, env={"SWEAT_CACHE_TRACE": "1"})
            assert phases(result) == ANALYSIS[:3 if change else 2] + [phase, "finished"], result
            assert list(timings(result)["phases_ns"])[-1] == phase

    # Failed diagnostics must keep their original JSON, order, exit status
    # and source lines, without emitting a success event or timings.
    for bad in ("fn main( {\n", "fn main() { assert missing }\n"):
        source.write_text(bad)
        args = ["build", source, "--no-cache", "--json", "--timings", "-o", out]
        failed = run(*args, "--progress", code=1)
        ordinary = run(*args, code=1)
        assert not failed.stdout and not ordinary.stdout
        assert "codegen" not in phases(failed)
        diagnostics = [line for line in failed.stderr.splitlines()
                       if json.loads(line).get("kind") != "progress"]
        assert diagnostics and diagnostics == ordinary.stderr.splitlines(), failed

    # Large native builds report throttled counted codegen progress from
    # inside emission; small builds (above) keep the single phase line.
    many_dir = root / "many"
    many_dir.mkdir()
    many = many_dir / "many.swt"
    n_fns = 320
    lines = []
    for i in range(n_fns):
        nxt = f"f{i + 1}()" if i + 1 < n_fns else "0"
        lines.append(f"fn f{i}() -> Int {{\n  var x: Int = {i}\n  while x < 100 {{\n"
                     f"    x += 1\n  }}\n  x + {nxt}\n}}")
    lines.append('fn main() io { print("{f0()}") }')
    many.write_text("\n".join(lines) + "\n")
    many_out = many_dir / "binary"

    def counted_codegen(result):
        seen = counts(events(result), "codegen")
        assert 2 <= len(seen) <= 16, seen
        assert seen == sorted(set(seen)), seen
        assert len({total for _, total in seen}) == 1 and seen[0][1] >= n_fns, seen
        assert seen[-1] == (seen[0][1], seen[0][1]), seen
        return seen

    # --no-opt keeps every chained function reachable and emitted, so the
    # estimate taken before emission is exact on both native targets.
    silent = run("build", many, "--no-cache", "--no-opt", "-o", many_out)
    assert not silent.stdout and not silent.stderr, silent
    image = many_out.read_bytes()
    report = run("build", many, "--no-cache", "--no-opt", "-o", many_out,
                 "--progress", "--json")
    want = counted_codegen(report)
    assert many_out.read_bytes() == image
    human = run("build", many, "--no-cache", "--no-opt", "-o", many_out, "--progress")
    assert [(int(c), int(t)) for c, t in
            re.findall(r"sweat: codegen (\d+)/(\d+)", human.stderr)] == want, human
    assert subprocess.run([many_out], stdout=subprocess.PIPE, text=True,
                          timeout=5).stdout.strip() == \
        str(sum(max(i, 100) for i in range(n_fns)))
    if os.name == "posix":
        a64 = run("build", many, "--no-cache", "--no-opt", "--target", "aarch64-linux",
                  "-o", many_out, "--progress", "--json")
        assert counted_codegen(a64)
        assert phases(a64)[-1] == "finished"
        # Cross ADR's range halfway through the function list. Re-emission
        # must reach the last function without starting progress over.
        wide = many_dir / "wide.swt"
        call = f"x + f{n_fns // 2 + 1}()"
        padding = "x" * (1 << 20)
        wide.write_text(many.read_text().replace(call, f'if x < 0 {{ panic("{padding}") }}\n  {call}'))
        retry = run("build", wide, "--no-cache", "--no-opt", "--target", "aarch64-linux",
                    "-o", many_out, "--progress", "--json")
        assert many_out.stat().st_size > 1 << 20
        assert counted_codegen(retry) == counted_codegen(a64)
    wasm = run("build", many, "--no-cache", "--no-opt", "--target", "wasm32",
               "-o", many_out, "--progress", "--json")
    # Other targets keep the pre-existing single uncounted phase line.
    assert counts(events(wasm), "codegen") == [] and phases(wasm) == BUILD + ["finished"], wasm

    ws = root / "ws"
    names = ["first", "middle", "last"]
    for name in names:
        pkg = ws / name
        (pkg / "src").mkdir(parents=True)
        (pkg / "sweat.json").write_text(json.dumps({"name": name}))
        (pkg / "src/main.swt").write_text(f"module {name}.main\n" + src)
    (ws / "sweat.json").write_text(json.dumps({"workspace": {"members": names}}))
    args = [ws, "--progress", "--json", "--timings", "--no-cache"]
    for cmd in ("check", "lint", "build"):
        filtered = run(cmd, *args, "-p", "middle", "-j", "2")
        assert counts(events(filtered), "member") == [(1, 1)]
        assert list(timings(filtered)["phases_ns"]) == ["workspace"]
        sequential = run(cmd, *args, "--workspace")
        expected = [(1, 3), (2, 3), (3, 3)]
        assert counts(events(sequential), "member") == expected
        assert phases(sequential).count("analysis") == 3
        if cmd == "lint":
            # Lint can release member scratch storage, just like check.
            assert timings(sequential)["arena_peak_bytes"] < 2 * timings(filtered)["arena_peak_bytes"]
        if os.name == "posix":
            parallel = run(cmd, *args, "--jobs", "2")
            rows = events(parallel)
            assert len(rows) == 8 and counts(rows, "member") == counts(rows, "completed") == expected
            assert list(timings(parallel)["phases_ns"]) == ["workspace"]

    (ws / "last/src/main.swt").write_text("module last.main\nfn main() { assert missing }\n")
    failure = run("check", *args, "-j", "2", code=1)
    assert "finished" not in phases(failure) and not failure.stdout, failure
    errors = [json.loads(line) for line in failure.stderr.splitlines() if '"severity":"error"' in line]
    assert len(errors) == 1 and errors[0]["code"] == "E0401", failure
    assert Path(errors[0]["primary"]["file"]) == ws / "last/src/main.swt", failure
    # Source counts are bounded even on large packages. Last file must be visible.
    src_dir = ws / "first/src"
    for i in range(129):
        (src_dir / f"m{i}.swt").write_text(f"module first.m{i}\n")
    rows = events(run("check", *args, "-p", "first"))
    for phase in ("read", "parse"):
        seen = counts(rows, phase)
        assert 2 <= len(seen) <= 17 and seen == sorted(set(seen)), seen
        assert seen[0] == (1, 130) and seen[-1] == (130, 130)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--compiler", type=Path, default=Path("build/sweat-stage2"))
    with tempfile.TemporaryDirectory() as tmp:
        check(parser.parse_args().compiler.resolve(), Path(tmp))
    print("Compiler progress, timing reports, caching, diagnostics, help and workspace jobs passed")
