#!/usr/bin/env python3
"""Byte-exact checks for sgrep's ordered literal output and parallel file ranges."""

import argparse
import errno
import os
from pathlib import Path
import resource
import subprocess
import tempfile
import time


ROOT = Path(__file__).resolve().parents[1]


def check(binary, args, expected):
    result = subprocess.run(
        [binary, *args], capture_output=True, timeout=30,
        env={"LC_ALL": "C"},
    )
    assert result.returncode == (0 if expected else 1), (args, result.returncode, result.stderr)
    assert not result.stderr, (args, result.stderr)
    assert result.stdout == expected, (args, len(result.stdout), len(expected))


def ranges(binary, root):
    path = root / "events"
    window = 256 * 1024
    # The first long match straddles a read boundary. The partition
    # boundary probe must advance through the entire overlapping match.
    skipped = b"normal value\n" * 1000
    selected = b"abc\r\n" * 48000
    selected += b"." * (window - len(skipped) - len(selected) - 1) + b"abcd WARN\n"
    tail = b"last WARN without newline"
    data = (skipped + selected) * 32 + tail
    path.write_bytes(data)
    expected = selected * 32 + tail + b"\n"
    pattern = "abc|bcd|WARN"
    for threads in ("-j1", "-j2", "-j4"):
        check(binary, [threads, pattern, path], expected)
    check(binary, ["-j4", "-m2", pattern, path], b"abc\r\n" * 2)
    path.write_bytes(data + b"\x00")
    for flags in ([], ["-m1"]):
        check(binary, ["-j4", *flags, pattern, path], b"")
    check(binary, ["-j4", "-a", pattern, path], expected[:-1] + b"\x00\n")

    # No nearby line break at the nominal midpoint. Retrying must read
    # from byte zero rather than from the last boundary probe.
    line = b"xy" + b"q" * (5 * 1024 * 1024)
    path.write_bytes(b"xy first\n" + line)
    check(binary, ["-j2", "xy", path], b"xy first\n" + line + b"\n")


def bounded_counts(binary, root):
    # One unterminated line larger than the entire address-space allowance.
    # The sparse hole contains NULs, so -a is required for the positive case.
    path = root / "long-line"
    with path.open("wb") as stream:
        stream.seek(256 * 1024 - 2)
        stream.write(b"abab")
        stream.seek(64 * 1024 * 1024)
        stream.write(b"ababab")

    def limit_memory():
        size = 32 * 1024 * 1024
        resource.setrlimit(resource.RLIMIT_AS, (size, size))

    args = ["-Fa", "--count-matches", "-e", "abab", "-e", "ab", path]
    p = subprocess.run([binary, *args], capture_output=True, timeout=30, preexec_fn=limit_memory)
    assert (p.returncode, p.stdout, p.stderr) == (0, b"3\n", b""), p
    # Even a preflight regex miss must observe the binary policy before
    # publishing an explicit zero.
    check(binary, ["--include-zero", "--count-matches", "[0-9]{7}", path], b"")


def tree(binary, root):
    tree = root / "tree"
    tree.mkdir()
    expected = bytearray()
    for i in range(272):
        folder = tree / f"{i:03}"
        folder.mkdir()
        path = folder / "f"
        line = f"{i}: abc bcd abc\n".encode()
        count = 1024 if i % 3 == 0 else 1
        path.write_bytes(b"abx\n" + line * count + b"xxbc\nWARN")
        prefix = bytes(path) + b"\x00"
        expected += (prefix + line) * count + prefix + b"WARN\n"
    check(binary, ["-j4", "-0", "abc|bcd|WARN", tree], expected)


def wide_tree(binary, root):
    tree = root / "wide"
    tree.mkdir()
    names = [f"src{i}" for i in range(128)] + ["src", "src-", "src+", "é", "λ", "例"]
    for name in reversed(names):
        (tree / name).mkdir()
        (tree / name / "f").write_bytes(b"match\n")
    expected = b"".join(bytes(tree / name / "f") + b":match\n" for name in sorted(names))
    others = b"".join(bytes(tree / name / "f") + b":match\n" for name in sorted(names)
                      if not name.startswith("src"))
    for workers in ("-j1", "-j4"):
        check(binary, [workers, "match", tree], expected)
        check(binary, [workers, "-g", "!src*/", "match", tree], others)
    # Directory-only globs and ignore rules leave similarly named files alone.
    leaf = tree / "srcfile"
    leaf.write_bytes(b"match\n")
    wanted = bytes(leaf) + b":match\n" + others
    check(binary, ["-j4", "-g", "!src*/", "match", tree], wanted)
    (tree / ".ignore").write_text("src*/\n")
    check(binary, ["-j4", "match", tree], wanted)


def discovery(binary, root):
    directory = root / "discovery"
    directory.mkdir()
    (directory / "-").write_bytes(b"test file\n")
    (root / "rules").write_bytes(b"-\n")
    (directory / ".ignore").symlink_to(root / "rules")
    os.mkfifo(directory / ".rgignore")
    # A dash encountered in a directory is an ordinary filename. Neither a
    # symlink nor a FIFO should be read as an ignore file during traversal.
    for flags in (["-j1"], ["-j4"], ["-j4", "-z"], ["-j4", "-o"]):
        p = subprocess.run([binary, *flags, "test", "."], cwd=directory,
                           input=b"test stdin\n", capture_output=True, timeout=10)
        expected = b"-:test\n" if "-o" in flags else b"-:test file\n"
        assert (p.returncode, p.stdout, p.stderr) == (0, expected, b""), p
    p = subprocess.run([binary, "-j1", "test", ".", "-"], cwd=directory,
                       input=b"test stdin\n", capture_output=True, timeout=10)
    assert p.stdout == b"-:test file\n<stdin>:test stdin\n" and not p.stderr, p


def replaced_entry(binary, root, kind):
    # A single worker discovers the second argument before it reads the
    # first one. Hold that explicit FIFO open while changing a walked leaf.
    tree = root / kind
    tree.mkdir()
    leaf = tree / "input"
    leaf.write_bytes(b"old\n")
    gate = root / (kind + "-gate")
    os.mkfifo(gate)
    target = root / (kind + "-target")
    target.write_bytes(b"private\n")
    with subprocess.Popen([binary, "-j1", "private", gate, tree],
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE) as p:
        try:
            deadline = time.monotonic() + 10
            while True:
                try:
                    fd = os.open(gate, os.O_WRONLY | os.O_NONBLOCK)
                    break
                except OSError as e:
                    if e.errno != errno.ENXIO or time.monotonic() >= deadline or p.poll() is not None:
                        raise
                    time.sleep(.005)
            with os.fdopen(fd, "wb"):
                leaf.unlink()
                if kind == "link":
                    leaf.symlink_to(target)
                else:
                    os.mkfifo(leaf)
            out, err = p.communicate(timeout=10)
            assert p.returncode == 2 and not out and bytes(leaf) in err, (p.returncode, out, err)
        finally:
            if p.poll() is None:
                p.kill()
    if kind == "link":
        check(binary, ["private", leaf], b"private\n")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--compiler", type=Path, default=ROOT / "build/sweat-stage2")
    parser.add_argument("--binary", type=Path, help="test an existing binary")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="sgrep-output-") as tmp:
        root = Path(tmp)
        if args.binary:
            binary = args.binary.resolve()
        else:
            binary = root / "sgrep"
            subprocess.run(
                [args.compiler.resolve(), "build", "apps/sgrep", "--release", "--no-cache",
                 "--features", "leak-check", "-o", binary], cwd=ROOT, check=True, timeout=120,
            )
        ranges(binary, root)
        bounded_counts(binary, root)
        tree(binary, root)
        wide_tree(binary, root)
        discovery(binary, root)
        replaced_entry(binary, root, "link")
        replaced_entry(binary, root, "fifo")
    print("sgrep ordered output, file ranges and directory entry replacement checks passed")


if __name__ == "__main__":
    main()
