"""sfzf tests. Run from the repository root after building build/sfzf."""
import subprocess
import tempfile
import time
from pathlib import Path

BIN = "build/sfzf"


def run(data=b"", *args):
    return subprocess.run([BIN, *args], input=data, capture_output=True, timeout=30)


def check(data, args, expected, rc=0):
    result = run(data, *args)
    assert result.returncode == rc, (args, result.returncode, result.stderr)
    assert result.stdout == expected, (args, result.stdout, expected)
    if rc == 0:
        assert not result.stderr, (args, result.stderr)


def reject(data, args, rc=2):
    result = run(data, *args)
    assert result.returncode == rc, (args, result.returncode, result.stdout, result.stderr)
    assert result.stderr.startswith(b"sfzf:"), (args, result.stderr)


def tests(tmp):
    for flag in ("--help", "--version"):
        assert b"sfzf" in subprocess.check_output([BIN, flag])
    assert subprocess.check_output([BIN, "--version"]).strip() == b"sfzf 0.1.0"

    # Basic subsequence matching and ranking (score tie -> shorter -> input order).
    check(b"foo\nbar\nfoobar\nfob\nxyz\n", ["fo"], b"foo\nfob\nfoobar\n")
    check(b"foo\nbar\nfoobar\n", ["-f", "fo"], b"foo\nfoobar\n")
    check(b"foo\nbar\nfoobar\n", ["--filter=fo"], b"foo\nfoobar\n")

    # Smart case (default), -i, -s / +i.
    cases = b"FOO\nFoo\nfoo\nFOOBAR\n"
    check(cases, ["foo"], b"FOO\nFoo\nfoo\nFOOBAR\n")
    check(cases, ["Foo"], b"Foo\n")
    check(cases, ["-i", "Foo"], b"FOO\nFoo\nfoo\nFOOBAR\n")
    check(cases, ["-s", "foo"], b"foo\n")
    check(cases, ["+i", "foo"], b"foo\n")

    # Exact mode.
    check(b"foo\nfao\nf_o\noo\n", ["-e", "oo"], b"oo\nfoo\n")
    check(b"foo\nfao\n", ["--exact", "fo"], b"foo\n")

    # Extended terms: AND, negation, anchors, exact-term prefix.
    check(b"foobar\nbarfoo\nbar\nbazfoo\n", ["foo bar"], b"foobar\nbarfoo\n")
    check(b"foobar\nfoo\nbaz\n", ["foo !bar"], b"foo\n")
    check(b"foobar\nfoo\nbaz\nbar\n", ["!bar"], b"foo\nbaz\n")
    check(b"foobar\nxfoo\nfoo\n", ["^foo"], b"foo\nfoobar\n")
    check(b"foobar\nbarfoo\nbar\n", ["bar$"], b"bar\nfoobar\n")
    check(b"foo\nfoobar\nxfoo\n", ["^foo$"], b"foo\n")
    check(b"foo\nf_o\nbar\n", ["'oo"], b"foo\n")

    # Ranking quality: exact > boundary > consecutive > scattered; camelCase.
    ranked = b"xaxbxc\nxabc\n-abc\nabc\n"
    check(ranked, ["abc"], b"abc\n-abc\nxabc\nxaxbxc\n")
    check(ranked, ["--score", "abc"], b"72\tabc\n72\t-abc\n56\txabc\n42\txaxbxc\n")
    check(b"fxxb\nfooBar\n", ["fb"], b"fooBar\nfxxb\n")

    # --limit and --no-sort.
    check(ranked, ["--limit", "2", "abc"], b"abc\n-abc\n")
    check(ranked, ["-n2", "abc"], b"abc\n-abc\n")
    check(ranked, ["--no-sort", "--limit", "2", "abc"], b"xaxbxc\nxabc\n")
    check(b"xfo\nfoo\n", ["--no-sort", "fo"], b"xfo\nfoo\n")
    check(b"xfo\nfoo\n", ["fo"], b"foo\nxfo\n")
    check(b"foo\nbar\n", ["--limit", "0", "fo"], b"", rc=1)

    # NUL-separated I/O.
    check(b"foo\0bar\0foobar\0", ["--read0", "--print0", "fo"], b"foo\0foobar\0")
    check(b"foo\0bar\0foobar\0", ["--read0", "fo"], b"foo\nfoobar\n")
    check(b"foo\nbar\nfoobar\n", ["--print0", "fo"], b"foo\0foobar\0")

    # Empty query matches everything (score 0, then shorter lines first).
    check(b"ccc\nb\na\n", [], b"b\na\nccc\n")
    check(b"ccc\nb\na\n", ["--no-sort"], b"ccc\nb\na\n")
    check(b"x\ny\n", [""], b"x\ny\n")
    check(b"foo\n\nbar\n", ["!foo", "--no-sort"], b"\nbar\n")

    # Field-restricted matching.
    check(b"foo,1\nbar,2x\n", ["--nth", "2", "-d", ",", "2x"], b"bar,2x\n")
    check(b"foo,1\nbar,2x\n", ["--nth", "2", "-d", ",", "foo"], b"", rc=1)
    check(b"a foo\nboo c\n", ["--nth", "2", "foo"], b"a foo\n")

    # Line handling: CRLF stripping, unterminated final line, unicode bytes.
    check(b"foo\r\nbar\r\n", ["foo"], b"foo\n")
    check(b"foo\nbar", ["bar"], b"bar\n")
    check("λfoo\nbar\n".encode(), ["λf"], "λfoo\n".encode())

    # No match: exit 1, no output.
    result = run(b"foo\nbar\n", "zzz")
    assert result.returncode == 1 and result.stdout == b"", result

    # Usage errors: exit 2.
    reject(b"foo\n", ["--bogus"])
    reject(b"foo\n", ["-z"])
    reject(b"foo\n", ["-f"])
    reject(b"foo\n", ["--limit", "abc", "fo"])
    reject(b"foo\n", ["--limit", "-1", "fo"])
    reject(b"foo\n", ["--nth", "0", "fo"])
    reject(b"foo\n", ["a", "b"])
    reject(b"foo\n", ["-f", "x", "y"])
    reject(b"foo\n", ["--input", "/nonexistent/sfzf-missing", "x"])

    # --input FILE (positional query and -f forms).
    path = tmp / "words.txt"
    path.write_bytes(b"foo\nfoobar\nbar\n")
    result = run(b"", "--input", str(path), "fo")
    assert result.returncode == 0 and result.stdout == b"foo\nfoobar\n", result
    result = run(b"", "-f", "bar", "--input", str(path))
    assert result.returncode == 0 and result.stdout == b"bar\nfoobar\n", result


def perf(tmp):
    path = tmp / "big.txt"
    path.write_bytes(b"".join(f"line{i} commonword{i % 97} another{i % 13}\n".encode()
                               for i in range(50000)))
    start = time.perf_counter()
    result = subprocess.run([BIN, "--input", str(path), "line49999"],
                            capture_output=True, timeout=30)
    elapsed = time.perf_counter() - start
    assert result.returncode == 0, result.stderr
    assert b"line49999 commonword" in result.stdout, result.stdout[:200]
    print(f"50k lines filtered in {elapsed * 1000:.1f} ms")
    assert elapsed < 2.0, elapsed


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        tests(Path(directory))
        print("sfzf tests passed")
        perf(Path(directory))
