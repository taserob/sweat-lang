"""Regression checks for external merge boundaries and adjacent runs."""
import argparse
import random
import resource
import subprocess
import tempfile
from pathlib import Path

from test_pipeline_tools import BIN, ENV, check


def limit_memory():
    # Smaller than the input, including every shared library mapping.
    cap = 16 * 1024 * 1024
    resource.setrlimit(resource.RLIMIT_AS, (cap, cap))


def constrained_pipeline(tmp):
    keys = tmp / "keys"
    rng = random.Random(23)
    block = b"".join(b"key%d\n" % rng.randrange(10000) for _ in range(150000))
    with keys.open("wb") as dst:
        for _ in range(24):
            dst.write(block)
    assert keys.stat().st_size > 16 * 1024 * 1024
    env = dict(ENV, TMPDIR=str(tmp))
    with subprocess.Popen([BIN / "ssort", "-S1M", keys], env=env,
                          preexec_fn=limit_memory, stdout=subprocess.PIPE) as sorter:
        output = subprocess.check_output([BIN / "suniq", "-c"], stdin=sorter.stdout,
                                         env=env, preexec_fn=limit_memory, timeout=90)
        assert sorter.wait(timeout=10) == 0
    assert list(tmp.iterdir()) == [keys]
    ordered = subprocess.check_output(["sort", keys], env=env)
    assert output == subprocess.check_output(["uniq", "-c"], input=ordered, env=env)


def test_boundaries():
    # A one-byte target forces one spill per row, including repeated keys.
    for n in (1, 2, 3, 7, 8, 9, 31, 32, 33):
        data = b"\n".join([b"a", b"b", b"", b"\xff", b"a"] * 7) + b"\n"
        data = b"".join(data.splitlines(keepends=True)[:n])
        for opts in ([], ["-ru"]):
            check("ssort", ["-S1", *opts], data, "sort")
    for sep, opts in [(b"\n", []), (b"\0", ["-z"])]:
        data = (b"repeat" + sep) * 100000
        for width in range(33):
            data += sep.join([b"x" * width, b"x" * width, b"x" * width + b"y", b""])
        data += (b"L" * 310000 + sep) * 2 + b"last"
        for flag in ("-c", "-cd", "-cu", "-du"):
            check("suniq", [flag, *opts], data)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--large", action="store_true")
    args = parser.parse_args()
    if not __debug__:
        parser.error("requires assertions")
    test_boundaries()
    if args.large:
        with tempfile.TemporaryDirectory() as td:
            constrained_pipeline(Path(td))
    print("PASS external merge and adjacent runs")
