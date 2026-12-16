"""Compare directory tools with coreutils, Python and optionally tree."""
import argparse
import os
from pathlib import Path
import shutil
import statistics
import subprocess
import tempfile
import time

BIN = Path(__file__).resolve().parents[1] / "build"
LS, TREE, STAT = (BIN / tool for tool in ("sls", "stree", "sstat"))
ENV = dict(os.environ, LC_ALL="C", QUOTING_STYLE="literal")
FORMAT = "%n %s %h %i %b %Y %% end"


def run(cmd, status=0, out=subprocess.PIPE):
    p = subprocess.run(cmd, stdout=out, stderr=subprocess.PIPE, env=ENV, timeout=20)
    assert p.returncode == status, (cmd[:6], p.returncode, p.stderr[:150])
    assert bool(p.stderr) == bool(status), (cmd[:6], p.stderr[:150])
    return p.stdout


def compare(a, b, status=0):
    x, y = run(a, status), run(b, status)
    assert x == y, (a[:6], x[:200], y[:200])


def reference_tree(root, flags):
    limit = int(flags[-1]) if "-L" in flags else 1000

    def visit(path, depth):
        if "-f" in flags:
            yield str(path)
        else:
            yield "  " * depth + (path.name if depth else str(path))
        if depth < limit and not path.is_symlink() and path.is_dir():
            for p in sorted(path.iterdir(), key=os.fsencode):
                if "-a" not in flags and p.name.startswith("."):
                    continue
                if "-d" in flags and (p.is_symlink() or not p.is_dir()):
                    continue
                yield from visit(p, depth + 1)

    return os.fsencode("".join(line + "\n" for line in visit(root, 0)))


def checks():
    for tool in (LS, TREE, STAT):
        assert run([tool, "--help"])
        assert run([tool, "--version"])
        run([tool, "--bad"], 2)
    root = Path("dir")
    for name in ("b", "a/sub", ".hidden", "a/.dot"):
        (root / name).mkdir(parents=True)
    (root / "a/sub/file").write_bytes(b"x" * 8193)
    if shutil.which("tree"):
        compare([TREE, "-a", "-f", root], ["tree", "-afi", "--noreport", root])
    for name in ("A", "é", "two words", "a!", "-flag", "line\nbreak", "x" * 255):
        (root / name).touch()
    os.link(root / "a/sub/file", root / "hard")
    (root / "link").symlink_to("a")
    (root / "missing-link").symlink_to("missing")
    for flags in ([], ["-a"], ["-Ap"], ["-1r"], ["-U"], ["-pU"], ["--zero", "-A"]):
        compare([LS, *flags, root], ["ls", "-1", "--show-control-chars", *flags, root])
    for flags in (["-dp"], ["-r"], ["--zero"]):
        paths = [root / "b", root / "hard", root / "A", root / "a"]
        compare([LS, *flags, *paths], ["ls", "-1", "--show-control-chars", *flags, *paths])
    for flags in ([], ["-a", "-d"], ["-L", "0"], ["-f", "-L", "2"], ["-a", "-f"]):
        assert run([TREE, *flags, root]) == reference_tree(root, flags), flags
    for flags in (["-L"], ["-L", "-1"], ["-L", "bad"], ["a", "b"], ["missing"]):
        run([TREE, *flags], 2)
    paths = [root, root / "hard", root / "link", root / "a/sub/file"]
    for flags in ([], ["-L"]):
        args = [*flags, "-c", FORMAT, *paths]
        compare([STAT, *args], ["stat", *args])
    for flags in ([], ["-c"], ["-c", "%", root], ["-c", "%x", root]):
        run([STAT, *flags], 2)
    compare([STAT, "-L", "-c", FORMAT, root / "missing-link", root],
            ["stat", "-L", "-c", FORMAT, root / "missing-link", root], 1)
    compare([LS, "missing", root], ["ls", "-1", "--show-control-chars", "missing", root], 2)
    with open("/dev/full", "wb") as full:
        for tool in (LS, TREE, STAT):
            run([tool, root], 1, full)
    print("PASS directory ordering, traversal, links, metadata and errors")


def large(bench):
    root = Path("wide")
    root.mkdir()
    paths = [root / f"item{i:06}" for i in range(10000 if bench else 2200)]
    for p in paths:
        p.touch()
    cases = [([LS, root], ["ls", "-1", "--show-control-chars", root]),
             ([LS, "-U", root], ["ls", "-1U", root]),
             ([STAT, "-c", FORMAT, *paths], ["stat", "-c", FORMAT, *paths])]
    assert run([TREE, "-f", root]) == reference_tree(root, ["-f"])
    tree_ref = ["tree", "-fi", "--noreport", root] if shutil.which("tree") else None
    cases.append(([TREE, "-f", root], tree_ref))
    for native, ref in cases:
        if ref:
            compare(native, ref)
        if not bench:
            continue
        samples = [[], []]
        for i in range(11):
            for index in (i % 2, 1 - i % 2):
                cmd = (native, ref)[index]
                if cmd:
                    start = time.perf_counter_ns()
                    run(cmd, out=subprocess.DEVNULL)
                    samples[index].append((time.perf_counter_ns() - start) / 1e6)
        print(native[:2], "10000 entries, median ms, native / reference",
              *(round(statistics.median(s), 3) if s else "unavailable" for s in samples))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--bench", action="store_true")
    args = parser.parse_args()
    if not __debug__:
        parser.error("requires Python assertions")
    with tempfile.TemporaryDirectory() as tmp:
        os.chdir(tmp)
        checks()
        large(args.bench)
