"""Check the legacy all-pairs CLI against a bytewise edit-distance oracle."""

import argparse
from itertools import combinations
from pathlib import Path
import random
import shutil
from statistics import median
from string import ascii_lowercase
import subprocess
import tempfile
from time import perf_counter_ns

ROOT = Path(__file__).resolve().parents[1]
EXAMPLE = ROOT / "examples/levenshtein"


def distance(a, b):
    a, b = a.encode(), b.encode()
    previous = list(range(len(a) + 1))
    for j, y in enumerate(b, 1):
        row = [j]
        for i, x in enumerate(a, 1):
            row.append(min(previous[i] + 1, row[-1] + 1, previous[i - 1] + (x != y)))
        previous = row
    return previous[-1]


def cases():
    yield ()
    yield ("alone",)
    yield ("", "")
    yield ("", "abc")
    yield ("kitten", "sitting", "kitchen", "bitten")
    yield ("é", "e")
    yield ("a", "x" * 900)
    rng = random.Random(592180)
    for n in (1, 2, 31, 62, 63, 64, 65, 125, 126, 127, 189, 255, 755, 756, 757, 818, 819, 820, 900):
        yield tuple("".join(rng.choices("abcd", k=k)) for k in (n, n + 13))
    yield ("z" * 800, "z" * 800)
    yield ("a" * 757, "b" * 757)
    yield ("x" * 780, "x" * 790)
    yield ("a" * 400 + "abc" + "b" * 400, "a" * 400 + "axby" + "b" * 400)
    yield ("東" * 253, "京" * 253)
    yield ("é" * 400, "ê" * 400)  # A shared prefix can split a UTF-8 sequence.
    # Trimming shared ends may leave a partial first or last word.
    for n in (62, 63, 64, 126, 127):
        middle = "".join(rng.choices("abcd", k=n - 2))
        yield ("p" * 700 + "x" + middle + "z" + "tail",
               "p" * 700 + "y" + middle[1:] + "ww" + "tail")

    # Cross 64-bit word and 1,024-row tile boundaries in both directions.
    for n in (128, 129, 1023, 1024, 1025, 2049):
        yield tuple("".join(rng.choices("abc", k=k)) for k in (n, n + 9))
    yield ("a" * 1025, "b" * 17)
    yield ("東" * 345, "京" * 345)
    yield ("a" * 1030 + "xyz", "a" * 1030 + "xyzz")
    yield ("abc", "xyz", "abc")
    yield ("short", "x" * 129, "y" * 1025, "fixed", "z" * 64)


def expected_output(words):
    best = min((distance(a, b) for a, b in combinations(words, 2)), default=-1)
    times = len(words) * (len(words) - 1)
    return f"times: {times}\nmin_distance: {best}\n"


def benchmark(exe):
    rng = random.Random(592180)
    words = ["".join(rng.choices(ascii_lowercase, k=5)) for _ in range(550)]
    want = expected_output(words)
    elapsed = []
    for _ in range(7):
        start = perf_counter_ns()
        actual = subprocess.check_output([exe, *words], text=True, timeout=10)
        elapsed.append(perf_counter_ns() - start)
        assert actual == want
    print(f"550 five-byte words, median of six CLI runs {median(elapsed[1:]) / 1e6:.2f} ms")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, default=ROOT / "build/sweat-stage2")
    parser.add_argument("--aarch64", action="store_true")
    parser.add_argument("--bench", action="store_true")
    opts = parser.parse_args()
    builds = [([], ["--no-opt", "--features", "leak-check"]), ([], ["--release", "--strip"])]
    if opts.aarch64:
        qemu = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")
        if not qemu:
            parser.error("QEMU required with --aarch64")
        builds.append(([qemu], ["--release", "--target", "aarch64-linux"]))

    expected = [(words, expected_output(words)) for words in cases()]
    with tempfile.TemporaryDirectory(prefix="sweat-levenshtein-") as tmp:
        exe = Path(tmp) / "levenshtein"
        for runner, flags in builds:
            subprocess.run([opts.compiler.resolve(), "build", EXAMPLE, "--no-cache",
                            "--human", *flags, "-o", exe], check=True, timeout=60)
            for words, want in expected:
                actual = subprocess.check_output([*runner, exe, *words], text=True, timeout=10)
                assert actual == want, (flags, words, want, actual)
            if opts.bench and not runner and "--release" in flags:
                benchmark(exe)
    print(f"Levenshtein passed {len(expected)} cases across {len(builds)} builds")


if __name__ == "__main__":
    main()
