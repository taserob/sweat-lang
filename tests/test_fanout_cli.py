"""Exercise stee and spv against Linux tools. Pass --bench to time verified copies."""
import argparse
import os
from pathlib import Path
import re
import shutil
import statistics
import subprocess
import tempfile
import time

STEE = "build/stee"
SPV = "build/spv"
PV = shutil.which("pv")
DATA = bytes(range(256)) * 4096 + b"no newline"


def run(cmd, data=DATA, **kwargs):
    kwargs.setdefault("stdout", subprocess.PIPE)
    return subprocess.run(cmd, input=data, stderr=subprocess.PIPE, timeout=15, **kwargs)


def slow(cmd, data):
    # A regular input keeps the writer busy until the downstream pipe fills.
    with tempfile.TemporaryFile() as source:
        source.write(data)
        source.seek(0)
        with subprocess.Popen(cmd, stdin=source, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE) as proc:
            try:
                time.sleep(.02)
                assert proc.poll() is None
                # Even with input ready, the blocked downstream limits read-ahead.
                assert os.lseek(source.fileno(), 0, os.SEEK_CUR) < len(data)
                out, err = proc.communicate(timeout=15)
                assert proc.returncode == 0 and out == data, err
            finally:
                if proc.poll() is None:
                    proc.kill()


def check(root):
    a, b = root / "a", root / "b"
    for prog in STEE, SPV:
        for flag in "--help", "--version":
            result = run([prog, flag], b"")
            assert result.returncode == 0 and prog[6:].encode() in result.stdout
        assert run([prog, "--bogus"], b"").returncode == 2
        with open("/dev/full", "wb") as full:
            result = run([prog], stdout=full)
            assert result.returncode == 1 and result.stderr
        read, write = os.pipe()
        os.close(read)
        with os.fdopen(write, "wb") as broken:
            cmd = [prog, a] if prog == STEE else [prog]
            result = run(cmd, stdout=broken)
            assert result.returncode == 1 and result.stderr
            if prog == STEE:
                assert a.read_bytes() == DATA

    for data in DATA, b"", b"X", b"z" * 2**20:
        for files in [], [a, b], [root, a], ["/dev/full", b]:
            for prog in "tee", STEE:
                for path in (a, b):
                    path.write_bytes(b"existing")
                res = run([prog, "--", *files], data)
                state = (res.returncode, res.stdout, bool(res.stderr),
                         a.read_bytes(), b.read_bytes())
                if prog == "tee":
                    expected = state
                else:
                    assert state == expected, (files, len(data))
        for cmd in ([SPV, "-q"], [PV, "-q"] if PV else ["cat"]):
            res = run(cmd, data)
            assert (res.returncode, res.stdout, res.stderr) == (0, data, b"")
        res = run([SPV], data)
        assert res.returncode == 0 and res.stdout == data
        assert re.fullmatch(rb"%d bytes in \d+ ms \(done\)\n" % len(data), res.stderr)

    a.write_bytes(DATA)
    assert run([SPV, "--quiet", a], b"").stdout == DATA
    assert run([SPV, root / "missing"], b"").returncode == 1
    assert run([SPV, a, b], b"").returncode == 2
    slow([STEE, b], DATA)
    assert b.read_bytes() == DATA
    slow([SPV], DATA)
    with subprocess.Popen([SPV], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE) as proc:
        proc.stdin.write(b"x")
        proc.stdin.flush()
        time.sleep(1.1)
        out, err = proc.communicate(b"y", timeout=10)
        assert out == b"xy" and proc.returncode == 0
        assert re.search(rb"^\d+ bytes in \d+ ms\n2 bytes in \d+ ms \(done\)\n$", err)


def benchmark(root):
    data = bytes(range(256)) * 65536
    copies = [root / "first", root / "second"]
    commands = [["tee", *copies], [STEE, *copies], ["cat"], [SPV, "-q"], [SPV]]
    if PV:
        commands.append([PV, "-q"])
    for blob in b"", data:
        times = [[] for _ in commands]
        for trial in range(5):
            for i in range(len(commands)):
                j = (i + trial) % len(commands)
                cmd = commands[j]
                start = time.perf_counter()
                result = run(cmd, blob)
                times[j].append((time.perf_counter() - start) * 1000)
                assert result.returncode == 0 and result.stdout == blob
                if cmd[0] in ("tee", STEE):
                    assert all(path.read_bytes() == blob for path in copies)
        for cmd, samples in zip(commands, times):
            print(len(blob), cmd[0], "-q" if "-q" in cmd else "",
                  f"{statistics.median(samples):.2f} ms")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bench", action="store_true")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        check(Path(tmp))
        print("fanout checks passed", "(pv unavailable)" if not PV else "")
        if args.bench:
            benchmark(Path(tmp))
