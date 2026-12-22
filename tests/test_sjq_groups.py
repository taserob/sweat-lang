"""Check sjq slurped scalar group counts against jq, including scanner fallback."""

import argparse
from decimal import Decimal
import json
from pathlib import Path
import subprocess
import tempfile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, default=Path(__file__).resolve().parents[1] / "build/sjq")
    binary = parser.parse_args().binary
    if not __debug__:
        parser.error("requires assertions")
    cases = 0

    def compare(data, path=".key", flags="-sc", files=()):
        nonlocal cases
        args = [flags, f"group_by({path}) | map(length)", *files]
        expected = subprocess.check_output(["jq", *args], input=data, timeout=10)
        got = subprocess.run([binary, *args], input=data, capture_output=True, timeout=10)
        assert (got.returncode, got.stdout, got.stderr) == (0, expected, b""), (args, got, expected)
        cases += 1

    compare(b"")
    # Exercise packed keys just below, at and above a word, and longer
    # strings with the same first and last eight bytes but different middles.
    tokens = [b'""', b'"12345"', b'"123456"', b'"1234567"', b'12345678', b'123456789',
              b'"abcdefghAijklmnop"', b'"abcdefghBijklmnop"', b'0', b'1', b'"1"']
    rows = b"".join(b'{"obj":{"key":' + token + b'}}\n' for n, token in enumerate(tokens, 1)
                    for _ in range(n))
    # Cross reader refills and fall back after a matching prefix. Whitespace,
    # missing fields and numeric equivalents share the same final counts.
    fallback = (b'{"obj":{"key":1.0}}\n{"obj":{}}\n{"obj":{"key":true}}\n'
                b'{"obj":{"key":-1}}\n{"obj":{"key":"\\u0031"}}\n'
                b'{\n"obj":{"key":null}}\n{"obj":{"key":2,"key":0}}\n')
    data = rows * 180 + fallback + rows.rstrip()
    for flags in ("-s", "-sc", "-sj", "-sce"):
        compare(data, ".obj.key", flags)
    with tempfile.TemporaryDirectory() as tmp:
        first, last = Path(tmp) / "a", Path(tmp) / "b"
        first.write_bytes(rows.rstrip())
        last.write_bytes(fallback + rows)
        compare(b"", ".obj.key", files=(first, last))

    many = b"".join(b'{"key":%d}\n' % (i % 937) for i in range(10007))
    compare(many)
    compare(many, ".key % 5")
    # Group decimal spellings by value. Exponents use the full parser, so
    # the first and last runs also check transitions in and out of replay.
    numbers = [b"-2", b"-2.0", b"0", b"-0.00", b"1.25", b"1.250", b"-0.375", b"1"]
    decimal_rows = b"".join(b'{"key":' + n + b'}\n' for n in numbers) * 2000
    compare(decimal_rows + b'{"key":125e-2}\n{"key":-2E+0}\n' + decimal_rows.rstrip())
    for tail in (b'{"key":01}', b'{"key":[1]}', b'{"key":2}junk', b'{"key":"unfinished}',
                 b'{"key":-}', b'{"key":-01}', b'{"key":1.}', b'{"key":-.3}', b'{"key":2.3.4}'):
        p = subprocess.run([binary, "-sc", "group_by(.key) | map(length)"],
                           input=many + tail, capture_output=True, timeout=10)
        assert p.returncode == 2 and not p.stdout and p.stderr, (tail, p)
        cases += 1
    # Keep the first row of each run for unique_by, and every row in
    # input order for ties. Include values that would tie in binary64.
    keys = [b'null', b'false', b'true', b'"z"', b'-1', b'-1.0', b'1.25', b'125e-2',
            b'"1"', b'0', b'-0.0', b'1.250', b'9007199254740993', b'9007199254740992',
            b'9007199254740993.0', b'-1E+0', b'"a"', b'true', b'1.2', b'1.200000000000000001']
    items = [b'{"key":%s,"row":%d}' % (key, i) for i, key in enumerate(keys)]
    array = b'[' + b','.join(items) + b']'
    groups = [[0], [1], [2, 17], [4, 5, 15], [9, 10], [18], [19], [6, 7, 11],
              [13], [12, 14], [8], [16], [3]]
    for flags, query, payload, expected in [
        ("-c", "group_by(.key) | map(map(.row))", array, groups),
        ("-c", "unique_by(.key) | map(.row)", array, [g[0] for g in groups]),
        ("-c", "sort_by(.key) | map(.row)", array, [i for g in groups for i in g]),
        ("-sc", "group_by(.key) | map(length)", b'\n'.join(items), list(map(len, groups))),
    ]:
        output = subprocess.check_output([binary, flags, query], input=payload, timeout=10)
        assert json.loads(output) == expected, (query, output, expected)
        cases += 1
    # Compare signed integer limits to fractions that round to the same
    # binary float. Decimal preserves the expected ordering and equality.
    numbers = ["-9223372036854775808", "-9223372036854775808.00", "-9223372036854775808.01",
               "9223372036854775807", "9223372036854775807.0", "9223372036854775807.01",
               "-1e10000", "1e10000", "-1e-10000", "1e-10000", "0", "-0.00", "100", "1e2"]
    rows = ['{"key":%s,"row":%d}' % (key, i) for i, key in enumerate(numbers)]
    query = "sort_by(.key) | map(.row)"
    output = subprocess.check_output([binary, "-c", query], input=("[" + ",".join(rows) + "]").encode(),
                                     timeout=10)
    assert json.loads(output) == sorted(range(len(numbers)), key=lambda i: Decimal(numbers[i]))
    cases += 1
    # Large exponents keep their sign and full magnitude instead of being
    # clamped or parsed as an Int. Distinct counts reveal key order.
    ordered = [
        "-1e999999999999999999999", "-1e1000000001", "-1e1000000000",
        "-1e-1000000000", "-1e-999999999999999999999", "0",
        "1e-999999999999999999999", "1e-1000000001", "1e-1000000000",
        "1e+0000000000000000000019", "1e1000000000", "1e1000000001",
        "1e999999999999999999999",
    ]
    lines = []
    for i, key in enumerate(ordered, 1):
        lines.extend([f'{{"key":{key}}}'] * i)
    output = subprocess.check_output([binary, "-sc", "group_by(.key) | map(length)"],
                                     input=("\n".join(lines) + "\n").encode(), timeout=10)
    assert json.loads(output) == list(range(1, len(ordered) + 1)), output
    cases += 1
    # Exact signed exponents also order huge keys and keep stable ties.
    huge_keys = [b"1e1000000001", b"-1e999999999999999999999",
                 b"1e1000000000", b"1.0e1000000001",
                 b"-1e-999999999999999999999",
                 b"-1.0e999999999999999999999", b"0"]
    huge_rows = [b'{"key":%s,"row":%d}' % (key, i)
                 for i, key in enumerate(huge_keys)]
    output = subprocess.check_output(
        [binary, "-c", "sort_by(.key) | map(.row)"],
        input=b"[" + b",".join(huge_rows) + b"]", timeout=10)
    assert json.loads(output) == [1, 5, 4, 6, 2, 0, 3], output
    output = subprocess.check_output(
        [binary, "-c", "unique_by(.key) | map(.row)"],
        input=b"[" + b",".join(huge_rows) + b"]", timeout=10)
    assert json.loads(output) == [1, 4, 6, 2, 0], output
    cases += 2
    # Numeric equivalence ignores exponent spelling and leading zeros.
    same = [b'{"key":1e+0000000000000000000019}', b'{"key":10000000000000000000}',
            b'{"key":1e19}', b'{"key":1e-0000000000000000000001}', b'{"key":0.1}',
            b'{"key":1e-1}']
    output = subprocess.check_output([binary, "-sc", "group_by(.key) | map(length)"],
                                     input=b"\n".join(same) + b"\n", timeout=10)
    assert json.loads(output) == [3, 3], output
    cases += 1
    for op in ("group_by", "unique_by", "sort_by"):
        for key in (b'[]', b'{}'):
            p = subprocess.run([binary, "-c", f"{op}(.)"], input=b'[1,0,' + key + b']',
                               capture_output=True, timeout=10)
            assert (p.returncode, p.stdout, p.stderr) == (
                2, b"", b"sjq: expected scalar sort key\n"), (op, key, p)
            cases += 1

    print(f"PASS {cases} sjq grouping checks")


if __name__ == "__main__":
    main()
