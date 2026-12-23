"""Fast-path scsv tests. Run from the repository root after building build/scsv.

Covers RFC 4180 quoting (embedded commas/newlines, escaped quotes, CRLF),
empty fields, out-of-order/duplicate column selection, custom delimiters,
headerless mode, malformed input, stdin/file input, and an exact-output
match on the 500k-row corpus when it is present.
"""
import csv
import io
import random
import statistics
import subprocess
import tempfile
import time
from pathlib import Path

BIN = "build/scsv"
CORPUS = Path("build/.swarm60/film91/lab/cli/corpus/rows500k.csv")


def encode(rows):
    dest = io.StringIO(newline="")
    csv.writer(dest).writerows(rows)
    return dest.getvalue().encode()


def run(data, *args, path=None):
    return subprocess.run([BIN, *args, path or "-"], input=b"" if path else data,
                          capture_output=True, timeout=60)


def check(data, *args, fields=None, condition=None, header=True, delimiter=",", path=None):
    rows = csv.reader(io.StringIO(data.decode(), newline=""), delimiter=delimiter, strict=True)
    expected = []
    first = header
    for row in rows:
        if not row:
            continue
        if first or condition is None or row[condition[0]] == condition[1]:
            expected.append(row if fields is None else [row[i] for i in fields])
        first = False
    if path:
        path.write_bytes(data)
    result = run(data, *args, path=path)
    assert result.returncode == 0 and not result.stderr, (args, result.returncode, result.stderr)
    assert result.stdout == encode(expected), (args, result.stdout[:200], encode(expected)[:200])


def reject(data, status, *args):
    result = run(data, *args)
    assert result.returncode == status and b"scsv:" in result.stderr, (args, result.returncode, result.stderr)


def tests(tmp):
    csv.field_size_limit(4000000)
    for flag in ("--help", "--version"):
        assert b"scsv" in subprocess.check_output([BIN, flag])
    assert b"-d" in subprocess.check_output([BIN, "--help"])

    check(b"")
    check(b"\n\r\n\r")
    check(b"id,name,bytes\n1,alice,10\n2,bob,20\n", "-c", "bytes,id,id", fields=[2, 0, 0])
    check(b"a,b,c\n1,2,3\n4,5,6\n", "-c", "b,c", fields=[1, 2])
    check(b"a,b,c\n1,2,3\n4,5,6\n", "-c", "c,b", fields=[2, 1])
    check(b"a,b\n1,2", "-c", "2,1", fields=[1, 0])
    check(b"a,b\r\n1,2\r\n3,4\r\n")
    check(b"a,b\r1,2\r3,4\r")
    check(b'\r\nname,id\n"alice",1\r\n\rfoo,2\r"bar",3')
    check(b"a,b,c\n1,,3\n,,\n4,5,\n", "-c", "2,1", fields=[1, 0])
    check(b'a\n""\n\nb\n', "-c", "1", fields=[0])
    check(b"a,a,b\n1,2,3\n", "-c", "a", fields=[0])

    quoted = encode([["k", "v", "n"],
                     ["a,b", "x\ny", "1"],
                     ['a"b', "\r\n", "2"],
                     ["", " ", "3"],
                     ["λ", "東京", "4"]])
    check(quoted)
    check(quoted, "-c", "n,k,v", fields=[2, 0, 1])
    check(quoted, "-c", "v", "--where", "k=a,b", fields=[1], condition=(0, "a,b"))
    nl = encode([["k", "v"], ["a\nb", "1"], ["z", "2"]])
    check(nl, "-c", "v", "--where", "k=a\nb", fields=[1], condition=(0, "a\nb"))
    check(quoted, "-c", "v,k", fields=[1, 0], path=tmp / "quoted.csv")

    check(b'1,"a""b",ok\n2,x,no\n', "--no-header", "-c", "2,2,1", "--where", "3=zz",
          header=False, fields=[1, 1, 0], condition=(2, "zz"))
    check(b'1,"a""b",ok\n2,x,no\n', "--no-header", "-c", "2,2,1", "--where", "3=ok",
          header=False, fields=[1, 1, 0], condition=(2, "ok"))

    # Custom delimiters: input delimiter differs, output stays comma CSV.
    semi = b"id;name;note\n1;alice;hi, there\n2;bob;plain\n"
    check(semi, "-d", ";", "-c", "note,id", fields=[2, 0], delimiter=";")
    check(semi, "-d;", "-c", "note,id", fields=[2, 0], delimiter=";")
    check(semi, "--delimiter=;", "-c", "note,id", fields=[2, 0], delimiter=";")
    check(semi, "--delimiter", ";", "-c", "note,id", fields=[2, 0], delimiter=";")
    check(b'k;v\n"a;b";1\n"c,d";2\n', "-d", ";", "-c", "v,k", fields=[1, 0], delimiter=";")
    check(b"a\tb\n1\t2\n", "-d", "\t", delimiter="\t")
    check(b"a\tb\n1\t2\n", "-d", r"\t", delimiter="\t")

    # Large records spanning several reader blocks.
    big = ("a,b\n" * 70000) + "tail"
    check(encode([["h1", "h2"], [big, "y"], ["z", "w"]]), "-c", "h2,h1", fields=[1, 0])
    check(b"h1,h2\n" + b"x" * 400000 + b",y\n", "-c", "h2", fields=[1])

    # Page-multiple (4096 B) and mmap-eligible file sizes exercise the
    # Reader.open_readonly fallback/mmap paths with exact output.
    page = tmp / "page4096.csv"
    page_data = b"id,val\n1," + b"x" * 4086 + b"\n"
    assert len(page_data) == 4096
    check(page_data, "-c", "id", fields=[0], path=page)
    check(page_data, "-c", "val", fields=[1], path=page)
    big = tmp / "big.csv"
    big_data = ("id,val\n" + "".join(f"{i:06d},{i:06d}\n" for i in range(20000))).encode()
    assert len(big_data) > 262144 and 0 < len(big_data) % 4096 <= 4088
    check(big_data, "-c", "id,val", fields=[0, 1], path=big)
    edge = tmp / "edge4088.csv"
    edge_data = b"id,val\n" + b"1,22\n" * 53245
    assert len(edge_data) % 4096 == 4088
    check(edge_data, "-c", "val", fields=[1], path=edge)

    # Deterministic fuzz over tricky values, filters and projections.
    rng = random.Random(92)
    values = ["", " ", "λ", "a,b", 'a"b', "a\nb", "\r", "\r\n", "=x", "東京", "a;b"]
    data = encode([["name", "id", "key"]] + [rng.choices(values, k=3) for _ in range(600)])
    for value in (",", "a,b", 'a"b', "a\nb", "=x"):
        check(data, "-c", "id,name", "--where", "key=" + value,
              fields=[1, 0], condition=(2, value), path=tmp / "fuzz")

    # Malformed input and invalid options.
    for data in (b'"x', b'"x"y\n', b'x"y\n', b'"a\nb', b'a,b\n"x"y,2\n'):
        reject(data, 1)
    reject(b"a,b,c\n1,2\n", 1)
    reject(b"a,b\n1,2,3\n", 1)
    reject(b"a,b,c\n1,2\n", 1, "-c", "a,c")
    reject(b"a,b,c\n1,2,3,4\n", 1, "-c", "a,c")
    reject(b"a,b,c\n1,2\n", 1, "-c", "c,a")
    reject(b"a,b\n", 1, "-c", "missing")
    reject(b"a,b\n", 1, "-c", "3")
    reject(b"a,b\n", 1, "-c", "0")
    reject(b"a;b\n", 2, "-d", ";;")
    reject(b"a,b\n", 2, "-d", '"')
    reject(b"a,b\n", 2, "-d", "\n")
    reject(b"a;b\n", 2, "-d", ";", "-d", "|")


def corpus_check():
    if not CORPUS.exists():
        print("rows500k corpus absent; skipping exact-match corpus check")
        return
    with open(CORPUS, newline="") as handle:
        expected = encode([[row[0], row[2]] for row in csv.reader(handle, strict=True)])
    cmd = [BIN, "-c", "id,bytes", str(CORPUS)]
    assert subprocess.check_output(cmd) == expected
    subprocess.run(cmd, stdout=subprocess.DEVNULL, check=True)
    timings = []
    for _ in range(7):
        start = time.perf_counter()
        subprocess.run(cmd, stdout=subprocess.DEVNULL, check=True)
        timings.append((time.perf_counter() - start) * 1000)
    median = statistics.median(timings)
    print(f"rows500k -c id,bytes median {median:.2f} ms (aim < 13 ms)")
    assert median < 25.0, median


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        tests(Path(directory))
        print("scsv fast92 tests passed")
    corpus_check()
