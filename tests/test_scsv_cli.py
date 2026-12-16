"""Run from the repository root after building build/scsv."""
import argparse
import csv
import io
import random
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

BIN = "build/scsv"


def encode(rows):
    dest = io.StringIO(newline="")
    csv.writer(dest).writerows(rows)
    return dest.getvalue().encode()


def check(data, *args, fields=None, condition=None, header=True, path=None):
    rows = csv.reader(io.StringIO(data.decode(), newline=""), strict=True)
    expected = []
    for row in rows:
        if not row:
            continue
        if header or condition is None or row[condition[0]] == condition[1]:
            expected.append(row if fields is None else [row[i] for i in fields])
        header = False
    if path:
        path.write_bytes(data)
    result = subprocess.run([BIN, *args, path or "-"], input=b"" if path else data,
                            capture_output=True, timeout=15)
    assert result.returncode == 0 and not result.stderr, result.stderr
    assert result.stdout == encode(expected), (args, result.stdout[:100])


def tests(tmp):
    csv.field_size_limit(2000000)
    for flag in ("--help", "--version"):
        assert b"scsv" in subprocess.check_output([BIN, flag])
    check(b"")
    check(b'\r\nname,id\n"alice",1\r\n\rfoo,2\r"bar",3')
    check(b'a,b\n1,\n2,""', "-c", "2", fields=[1])
    check(b'"a""b",ok\n"x",no', "--no-header", "-c", "1,1", "--where", "2=ok",
          header=False, fields=[0, 0], condition=(1, "ok"))
    rng = random.Random(13)
    values = ["", " ", "λ", "a,b", 'a"b', "a\nb", "\r", "\r\n", "=x", "東京"]
    data = encode([["name", "id", "key"]] + [rng.choices(values, k=3) for _ in range(4000)])
    for value in values:
        check(data, "--columns", "id,name", "--where", "key=" + value,
              fields=[1, 0], condition=(2, value), path=tmp / "table")
    for n in (65534, 65535, 65536, 1000000):
        data = encode([["x" * n + '"\r\n', "a"], ["b", "c"]])
        check(data, "--no-header", header=False)
    for data in (b'"x', b'"x"y'):
        try:
            list(csv.reader(io.StringIO(data.decode()), strict=True))
        except csv.Error:
            pass
        else:
            raise AssertionError(data)
        reject(data, 1)
    for data in (b'x"y', b"a,b\nx", b"," * 65536, b'"' + b'x' * 16777216 + b'"'):
        reject(data, 1)
    reject(b"a,b\n", 1, "-c", "missing")
    reject(b"a,b\n", 1, "-c", "0")
    reject(b"", 1, tmp / "absent")
    reject(b"", 2, "--where", "a")
    reject(b"", 2, "-c", "1,")
    reject(b"", 2, "--bogus")


def reject(data, status, *args):
    result = subprocess.run([BIN, *args], input=data, capture_output=True, timeout=15)
    assert result.returncode == status and b"scsv:" in result.stderr, (args, result)


REFERENCE = """
import csv, sys
with open(sys.argv[1], newline='') as f:
    rows = csv.reader(f, strict=True)
    out = csv.writer(sys.stdout)
    for i, row in enumerate(rows):
        if i == 0 or row[2] == 'ok':
            out.writerow((row[1], row[0]))
"""


def bench(tmp):
    path = tmp / "bench.csv"
    path.write_bytes(b"name,id,key\r\n" + b'"a,\nb",1,ok\r\n"c""d",2,no\r\n' * 100000)
    commands = [[BIN, "-c", "id,name", "--where", "key=ok", path],
                [sys.executable, "-c", REFERENCE, path]]
    assert subprocess.check_output(commands[0]) == subprocess.check_output(commands[1])
    print(path.stat().st_size, "bytes, median of five including startup")
    for command in commands:
        timings = []
        for _ in range(5):
            start = time.perf_counter()
            subprocess.run(command, stdout=subprocess.DEVNULL, check=True)
            timings.append(time.perf_counter() - start)
        print(command[0], round(1000 * statistics.median(timings), 2), "ms")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--bench", action="store_true")
    options = parser.parse_args()
    with tempfile.TemporaryDirectory() as directory:
        tests(Path(directory))
        print("scsv tests passed")
        if options.bench:
            bench(Path(directory))
