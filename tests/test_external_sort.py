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
    # Keyed sorts must also honor -S instead of accumulating the whole file.
    unique = subprocess.check_output([BIN / "ssort", "-S1M", "-k1,1", "-u", keys],
                                     env=env, preexec_fn=limit_memory, timeout=90)
    assert unique == subprocess.check_output(["uniq"], input=ordered, env=env)
    assert list(tmp.iterdir()) == [keys]


def test_keys():
    # Cross the quicksort cutoff, two levels of 16-way merges, and a
    # run-reader refill. Many distinct records share the same sort key.
    rows = [b"%d,%s,row%d" % (i % 7 - 3, [b"a", b"B", b"A", b"b"][i % 4], i)
            for i in range(273)]
    rows[35] += b"\0" + b"x" * 40000
    data = b"\n".join(rows)
    for budget in ("-S1", "-S1M"):
        for opts in (["-u", "-t", ",", "-k1,1"], ["-run"], ["-t,", "-k2,2f", "-u"],
                     ["-rsn", "-t,", "-k1,1"], ["--stable", "-t,", "-k2,2f"],
                     ["-sru", "-t,", "-k2,2f"], ["-sf"], ["-sn"],
                     ["--field-separator=,", "--key=1,1.0nr"], ["-rf"]):
            check("ssort", [budget, *opts], data, "sort")
        # Local flags replace global ordering options. A character offset
        # includes blanks unless that particular endpoint carries 'b', and
        # may extend across a field separator.
        fields = b"2 abc\n11 def\na x\nA z\n z, A\na,  B\nz,x\na, y\n  a,x\n"
        for opts in (["-r", "-k1,1n"], ["-n", "-k1,1r"], ["-f", "-k1,1r"],
                     ["-u", "-k1.1,1.2"], ["-u", "-k1.1b,1.2"], ["-u", "-k1.1,1.2b"],
                     ["-u", "-t,", "-k2.1,2.1b"], ["-t,", "-k2,1.3"], ["-t,", "-k1,1.5"]):
            check("ssort", [budget, *opts], fields, "sort")
    for key in ("", "0", "1.0", "1,", "18446744073709551616", "1,2." + "9" * 24):
        p = subprocess.run([BIN / "ssort", "-k", key], input=data, capture_output=True, timeout=5)
        assert p.returncode == 2 and b"invalid key spec" in p.stderr and not p.stdout, (key, p)


def test_stable_files():
    # Both files lack their final LF. Compare equal numeric keys with
    # different spellings and check the exact order independently of sort.
    with tempfile.TemporaryDirectory() as td:
        a, b = Path(td) / "first", Path(td) / "second"
        a.write_bytes(b"02,z\n2,b\n1,c")
        b.write_bytes(b"2.0,a\n1,a\n1,d")
        for budget in ("-S1", "-S1M"):
            args = [budget, "-t,", "-k1,1", a, b]
            assert check("ssort", ["-rsn", *args]) == b"02,z\n2,b\n2.0,a\n1,c\n1,a\n1,d\n"
            assert check("ssort", ["--stable", "-nu", *args]) == b"1,c\n02,z\n"
        assert set(Path(td).iterdir()) == {a, b}


def test_cached_keys():
    # Adjacent keys can use different representations. Cross the offset,
    # length, cached text and decimal limits in both merge and memory sorts.
    values = [b"", b"\0", b"\0" * 5, b"\0" * 6, b"abc", b"abc\0", b"ABC\0\0",
              b"abc\0\0\0", b"\xff" * 5, b"\xff" * 6, b"z" * 255, b"z" * 256,
              b"-0", b".000", b"  00.005", b"-.00000000001", b".00000000001",
              b"0.00000000002", b"-.00000000002", b"1234567890", b"1234567890.0",
              b"1234567890.001", b"1234567890.0001", b"12345678901", b"-12345678901",
              b"-12345678902", b"1" + b"0" * 254, b"9" * 255, b"1" + b"0" * 255]
    rows = [b"x" * n + b"," + v + b"," + str(i).encode()
            for i, v in enumerate(values) for n in (0, 1, 254, 255, 400)]
    random.Random(398).shuffle(rows)
    data = b"\n".join(rows * 4)
    for budget in ("-S2K", "-S1M"):
        for order in ("-s", "-rsf", "-uf", "-sn", "-n", "-rns", "-nu"):
            check("ssort", [budget, "-t,", "-k2,2", order], data)


def test_literal_key_ties():
    # Rows with the same folded key exercise the full-line comparison on
    # either side of an eight-byte prefix. Vary the field offset, omit
    # separators and cross the short-field scan limit and merge boundaries.
    rows = [b"", b"\0", b"a", b"a,\0,", b",,", b"a,,A", b"z,z,A", b"\xff,\xff,a"]
    for width in (0, 1, 5, 7, 8, 9, 15, 16, 17, 56, 57, 58, 63, 64, 65, 254, 255):
        prefix = b"x" * width + b",,"
        for key in (b"A", b"a", b"a\0", b"a\0\0", b"abcdef", b"  Ab"):
            rows.extend(prefix + key + b"," + suffix for suffix in (b"", b"\0", b"\xff", b"\0\0"))
    random.Random(106).shuffle(rows)
    data = b"\n".join(rows)
    for budget in ("-S1K", "-S1M"):
        for flags in (["-k3,3f"], ["-r", "-k3,3f"], ["-s", "-k3,3fr"],
                      ["-u", "-k3.1b,3.1"], ["-k3,2.4"], ["-k3"]):
            check("ssort", [budget, "-t,", *flags], data)


def test_folded_bytes():
    # Sweep all non-LF bytes through each lane of the five-byte rank.
    # High bytes must stay unchanged and adjacent lanes must not interact.
    rows = [b"\xffaZ\0"[:i] + bytes([byte]) + b"z\xffA\0"[:4-i]
            for i in range(5) for byte in range(256) if byte != 10]
    rows.extend([b"", b"\0", b"a", b"A\0", b"z\xff", b"\xffA", b"abcde\0"])
    random.Random(617).shuffle(rows)
    for flags in (["-f"], ["-rsf"], ["-uf"]):
        check("ssort", ["-S2K", *flags], b"\n".join(rows))


def test_parallel_keys():
    # Many distinct rows share a key. Workers may split a group of ties,
    # but both the stable order and the first occurrence must survive.
    rng = random.Random(157)
    rows = [b"%d,%s,%x" % (rng.randrange(-20, 31), rng.choice([b"A", b"a", b"z"]), i)
            for i in range(70003)]
    data = b"\n".join(rows)
    for parallel in ("--parallel=1", "--parallel=3", "--parallel=8"):
        for flags in (["-rsn", "-k1,1"], ["-u", "-k2,2f"], ["-f", "-k2,2"]):
            check("ssort", [parallel, "-t,", *flags], data)
    check("ssort", ["--parallel=7", "-S1M", "-s", "-t,", "-k2,2fr"], data)


def test_adaptive_sort():
    # Exercise the common-prefix and bucket cutoffs, with suffixes that
    # collide after zero padding. A short outlier sorts before the prefix.
    rng = random.Random(513)
    prefix = b"shared\0\xff" * 9
    suffixes = [b"", b"\0", b"\0\0", b"\xff", b"tail", b"tail\0"]
    rows = [prefix + (rng.choice(suffixes) if i % 5 == 0 else b"%04d" % rng.randrange(7000))
            for i in range(65543)]
    for n in (31, 32, 4095, 4096, 4097, len(rows)):
        data = b"\n".join(rows[:n])
        for args in (["--parallel=1"], ["--parallel=8", "-ru"]):
            check("ssort", args, data)
    check("ssort", ["-S64K", "-ru"], data)
    check("ssort", ["--parallel=4"], data + b"\n" + prefix[:6])

    # Give the prefix sample only identical rows. Its proposed prefix is
    # longer than almost every other row. Both outside ranges have repeats.
    for i in range(16):
        rows[i * len(rows) // 16] = prefix + b"3500" + b"x" * 33
    for args in (["--parallel=3"], ["--parallel=7", "-ru"]):
        check("ssort", args, b"\n".join(rows))

    # Two big buckets require independent suffix sorts. Include a short
    # prefix, a sub-bucket outlier, and records larger than the output buffer.
    rows = [rng.choice([b"aaa", b"AAA"]) + b"%025d" % rng.randrange(7000)
            for _ in range(65543)]
    rows.extend([b"aaa", b"AAA", b"aaa000000000x", b"A" * 131072, b"a" * 131073])
    data = b"\n".join(rows)
    for args in (["--parallel=8"], ["--parallel=8", "-ru"], ["-S1M", "-u"]):
        check("ssort", args, data)

    # A difference in the low ten bits must suffice to distribute the
    # records. Keep embedded NULs and avoid LF in the generated field.
    words = [(i % 1024).to_bytes(8, "big").replace(b"\n", b"\xfe") for i in range(8201)]
    rng.shuffle(words)
    for records in (words, sorted(words), sorted(words, reverse=True)):
        for args in ([], ["-ru"]):
            check("ssort", args, b"\n".join(records))

    # Leave every sample row unchanged. Truncate at each byte and change
    # each byte in turn to check the complete prefix, including the overlap
    # between the cached key, the bulk comparison and the final word.
    for width in (8, 9, 15, 16, 17, 23, 31, 32, 33, 47, 48, 49, 63, 64, 65):
        shared = (b"\0" * 8 + b"abcdef\0\xff" * 8)[:width]
        rows = [shared] * 4097
        for i in range(width):
            rows[1 + i] = shared[:i] + bytes([shared[i] ^ 128]) + shared[i + 1:]
            rows[100 + i] = shared[:i]
        rows[200:204] = [shared + b"\0", shared + b"\0\0", shared + b"\xff", b"\xff"]
        for args in (["--parallel=1"], ["--parallel=8", "-ru"]):
            check("ssort", args, b"\n".join(rows))

    # Each leading byte selects one bucket. Vary its size across the
    # second radix pass cutoff and leave equal keys for the final sort.
    rows = [lead + b"abc%04d" % (i % 1973) for lead, size in
            ((b"a", 4095), (b"Z", 4096), (b"\xff", 4097)) for i in range(size)]
    rng.shuffle(rows)
    for args in (["--parallel=1"], ["--parallel=8", "-ru"]):
        check("ssort", args, b"\n".join(rows))


def test_parallel_merges():
    # Exercise both sides of each worker threshold and uneven partitions.
    # Short outliers make the common prefix of the entire input empty.
    rng = random.Random(237)
    prefix = b"prefix\0-abcdefgh"
    edges = [b"", b"\xff", *[prefix[:n] for n in (7, 8, 9, 15, 16)], prefix + b"\0"]
    rows = [prefix + b"%04d" % rng.randrange(2000) if i % 13 else rng.choice(edges)
            for i in range(65543)]
    for workers in (2, 4, 8):
        cutoff = workers * 8192
        for n in (cutoff - 1, cutoff, cutoff + workers - 1):
            data = b"\n".join(rows[:n]) + b"\n"
            for opts in ([], ["-ru"]):
                check("ssort", [f"--parallel={workers}", *opts], data, "sort")
        with open("/dev/full", "wb") as full:
            p = subprocess.run([BIN / "ssort", f"-j{workers}"], input=data, stdout=full,
                               stderr=subprocess.PIPE, timeout=10)
            assert p.returncode == 1 and b"write failed" in p.stderr, (workers, p)


def test_boundaries():
    # Partial final words overlap bytes already compared. Include strict
    # prefixes, zero padding and differences on either side of the bulk scan.
    rows = []
    for width in [*range(7, 74), 127, 128, 129, 1024]:
        prefix = b"p" * width
        rows.extend(prefix + suffix for suffix in (b"", b"\0", b"\0\0", b"\xff", b"\x80", b""))
    random.Random(2509).shuffle(rows)
    data = b"\n".join(rows)
    for options in ([], ["-r"], ["-u"], ["-S1K", "-ru"]):
        check("ssort", options, data, "sort")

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
        # Preserve binary payloads and nonadjacent duplicates around a
        # skipped group, including an unterminated copy of the final row.
        embedded = b"\0" if sep == b"\n" else b"\n"
        row = b"a" + embedded
        data += sep.join([row, b"b", b"b", b"b", row, b"c", b""])
        data += (b"L" * 310000 + sep) * 2 + b"last" + sep + b"last"
        for flags in ([], ["-c"], ["-d"], ["-u"], ["-cd"], ["-cu"], ["-du"]):
            check("suniq", [*flags, *opts], data)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--large", action="store_true")
    args = parser.parse_args()
    if not __debug__:
        parser.error("requires assertions")
    test_boundaries()
    test_keys()
    test_stable_files()
    test_cached_keys()
    test_literal_key_ties()
    test_folded_bytes()
    test_parallel_keys()
    test_adaptive_sort()
    test_parallel_merges()
    if args.large:
        with tempfile.TemporaryDirectory() as td:
            constrained_pipeline(Path(td))
    print("PASS external merge and adjacent runs")
