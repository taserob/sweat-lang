"""Check sjq's learned field projections and fallback against jq."""

import argparse
import json
from pathlib import Path
import subprocess


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, default=Path(__file__).resolve().parents[1] / "build/sjq")
    binary = parser.parse_args().binary
    if not __debug__:
        parser.error("requires assertions")
    cases = 0

    def compare(data, query=".user.name", flags="-r", invalid=False):
        nonlocal cases
        args = [flags, query]
        expected, got = (subprocess.run([exe, *args], input=data, capture_output=True, timeout=10)
                         for exe in ("jq", binary))
        if invalid:
            # jq flushes earlier records on a parse error. sjq discards its
            # pending output and must never emit the invalid record.
            assert expected.returncode > 0 and expected.stderr, args
            assert got.returncode == 2 and got.stderr and not got.stdout, (args, got)
        else:
            assert (expected.returncode, expected.stderr) == (0, b""), expected
            assert (got.returncode, got.stdout, got.stderr) == (0, expected.stdout, b""), (args, got)
        cases += 1

    # Learn a run spanning a constant string, the end of an object and
    # the next key. Vary its length around word and shape capacity limits.
    # The other two runs need five words, leaving 472 bytes of space.
    before, after = b',"region":"', b'"},"ms":'
    for width in (23, 24, 25, 31, 32, 33, 63, 64, 65, 471, 472, 473):
        filler = b'x' * (width - len(before) - len(after))
        row = b'{"user":{"name":"first"' + before + filler + after + b'12,"host":"example.test"}'
        changed = row.replace(b'first', b'new').replace(b'"name"', b'"nAme"')
        data = b'\n'.join([row] * 8 + [changed, row, row.replace(b'12', b'12345')])
        compare(data)
        for i in (0, len(filler) // 2, len(filler) - 1):
            bad = filler[:i] + b'\x01' + filler[i + 1:]
            compare((row + b'\n') * 8 + row.replace(filler, bad), invalid=True)

    # A changed key, escape or type must fall back without reusing a
    # captured field from a partial match. Cross the reader's block size.
    row = b'{"user":{"name":"service","id":42},"status":200}'
    stream = (row + b'\n') * 6000
    tail = [row.replace(b'service', b'a\\nb'), row.replace(b'"service"', b'null'),
            row.replace(b'"id"', b'"more_data"'), b'{"user":{}}', row]
    for flags, query in [("-r", ".user.name"), ("-j", ".user.name"), ("-c", "."),
                         ("-s", "length"), ("-c", "{n:.user.name, s:.status}")]:
        compare(stream + b'\n'.join(tail), query, flags)

    # Put a terminator, escape, non-ASCII byte or decimal point in each
    # position of a word. An unexpected control or digit suffix must fail
    # even if the preceding records established a reusable shape.
    rows = []
    warm = b'{"v":"warm"}\n' * 3
    for lane in range(8):
        prefix = "x" * (8 + lane)
        for suffix in ('', '"z', '\\z', '\x7f', 'é', '🙂'):
            rows.append(json.dumps({"v": prefix + suffix}, ensure_ascii=False, separators=(',', ':')).encode())
        rows.append(b'{"v":1' + b'9' * lane + b'.25}')
        compare(warm + b'{"v":"' + prefix.encode() + b'\x1fz"}', ".v", "-c", invalid=True)
        compare(warm + b'{"v":1' + b'9' * lane + b'x}', ".v", "-c", invalid=True)
    compare(b'\n'.join(rows), ".v", "-c")

    # Reuse one cursor across arrays with both the short projection and
    # a longer key that needs the general replay loop.
    rows = [b'{"name":"a"}', b'{"name":"b","id":42}', b'{"name":"c","long_key":0}']
    arrays = b'\n'.join(b'[' + (r + b',') * 64 + r + b']' for r in rows)
    compare(arrays, ".[].name")
    compare(arrays.replace(b'"name"', b'"username"'), ".[].username")
    compare(arrays.replace(b'"long_key":0}', b'"long_key":}', 1), ".[].name", invalid=True)

    # Short and long keys share one insertion order even when an intervening
    # object changes field order. Rescans must discard stale captures.
    entries = (b'[]\n[{"key":"abcdefgh","value":1},{"key":"abcdefghA","value":2},'
               b'{"value":"new","key":"abcdefgh"}, {"key": "", "value": 0},'
               b'{"key":"abcdefghB","value":4},{"key":"abcdefghA","value":"last"}]\n'
               b'[{"key":"","value":1},{"key":"a","value":2},{"key":"","value":3}]\n'
               b'[{"key":"a","value":1},{"key":"b"},{"Name":"c","Value":[1,2]}]\n'
               b'[{"key":"a","value":42},{"key":"\\u0061","value":{"x":false}}]\n'
               b'[{"value":1,"key":"x"},{"value":2,"name":"y"},{"key":"z","key":"x","value":3}]')
    for flags in ("-c", "-cj", "-cS"):
        compare(entries, "from_entries", flags)
    compare(entries, "from_entries | .", "-c")
    for tail in (b'{"value":2}', b'{"key":3,"value":2}', b'{"key":"x","value":}'):
        compare(b'[{"key":"ok","value":1},' + tail + b']', "from_entries", "-c", invalid=True)

    # Cross both I/O buffers. A late error must fail before any output.
    prefix = b'[' + b''.join(b'{"key":"k%d","value":%d},' % (i, i) for i in range(24000))
    compare(prefix + b'{"key":"k0","value":9}]', "from_entries", "-c")
    compare(prefix + b']', "from_entries", "-c", invalid=True)

    objects = b'{"a":{"first":0,"same":{"x":1,"y":2}},"b":{"same":{"x":3,"z":4},"last":5}}'
    for query in (".a + .b", ".a * .b", "[.a, .b] | add"):
        compare(objects, query, "-c")

    # Check both operand orders and update forms. jq truncates positive
    # fractions and tests for a negative sign before converting the count.
    data = b'\n'.join(json.dumps({"s": text, "n": n}).encode()
                      for text in ("", "x", "é\x00🙂")
                      for n in (-3, -0.5, 0, 0.75, 1, 1.5, 2.75, 17))
    for query in (".s * .n", ".n * .s", ".s *= .n", ".n *= .s", ".s |= . * 3"):
        compare(data, query, "-c")
    compare(b'{"a":["ab","z"],"b":[2,3]}', "[.a[] * .b[]]", "-c")
    compare(b'{"a":1,"b":"ok"}', ".b *= false", "-c", invalid=True)
    compare(b'[null,1,2,null,3]\n[1,0.5,null,2]\n["x",null,"y"]\n[[1],null,[2]]\n[null,null]', "add", "-c")

    # Full-width comparisons must avoid subtraction overflow. Exercise
    # the same operands twice when copying and extending array values.
    boundaries = b'[-9223372036854775808,9223372036854775807]\n[0,0]\n[9223372036854775807,-9223372036854775808]'
    compare(boundaries, "[.[0] < .[1], .[0] == .[1], .[0] > .[1]]", "-c")
    # Exact signed decimal exponents keep ordering and equality outside
    # binary64, which jq rounds to infinity.
    huge = (b'[1e1000000000,1e1000000001,1e999999999999999999999,'
            b'-1e999999999999999999999,-1e1000000001,-1e1000000000,0]\n')
    got = subprocess.run(
        [binary, "-c",
         "[.[0] < .[1], .[1] < .[2], .[3] < .[4], .[4] < .[5], "
         ".[5] < .[6], .[0] == 1e1000000000, -1e999999999999999999999 == .[3]]"],
        input=huge, capture_output=True, timeout=10)
    assert (got.returncode, got.stdout, got.stderr) == (
        0, b"[true,true,true,true,true,true,true]\n", b""), got
    cases += 1
    compare(b'{"a":[1,2,3]}', "[.a, .a + .a, .a - .a, .a]", "-c")
    compare(b'{"a":"aa:bb:cc","sep":":"}', "[.a / .sep, .a, .a + .a]", "-c")

    # Both split spellings share the empty-input and scalar rules.
    # The assignment must preserve the original string and separator.
    strings = ["", ":", ":a::b:", "🙂éaé", "e\u0301", "a\0b"]
    stream = b'\n'.join(json.dumps(s, ensure_ascii=False).encode() for s in strings)
    separators = ("", ":", "::", "é", "\0")
    for sep in separators:
        compare(stream, f"split({json.dumps(sep, ensure_ascii=False)})", "-c")
    data = b'\n'.join(json.dumps({"s": s, "sep": sep}, ensure_ascii=False).encode()
                      for s in strings for sep in separators)
    compare(data, "[.s / .sep, (.s /= .sep), .s]", "-c")
    compare(b'a\xffz\n', 'split("")', "-Rc")

    # Check the integer boundaries for binary, compound and reduced
    # arithmetic. The compact projection path must round the same way.
    lo, hi = -(2**63), 2**63 - 1
    pairs = [(hi, 1), (lo, 1), (lo, -1), (hi, hi), (lo, hi), (2**53 + 1, 3)]
    wide = b'\n'.join(json.dumps(pair).encode() for pair in pairs)
    for op in ("+", "-", "*", "+=", "-=", "*="):
        compare(wide, f".[0] {op} .[1]", "-c")
    # jq 1.8+ uses exact 64-bit integer remainder for (-2**63) % (2**63 - 1) == -1,
    # whereas older jq 1.7 builds on Ubuntu round 2**63 - 1 to double first.
    for query, want in (
        (".[0] % .[1]", b"0\n0\n0\n0\n-1\n2\n"),
        (".[0] %= .[1]", b"[0,1]\n[0,1]\n[0,-1]\n[0,9223372036854775807]\n[-1,9223372036854775807]\n[2,3]\n"),
    ):
        got = subprocess.run([binary, "-c", query], input=wide, capture_output=True, timeout=10)
        assert (got.returncode, got.stdout, got.stderr) == (0, want, b""), (query, got)
        cases += 1
    compare(wide, "add", "-c")
    compare(b'[null,9223372036854775807,null]\n[9223372036854775807,1,-9223372036854775808]', "add", "-c")
    compare(b'[2e-7,2e-7,2e-7,2e-7,2e-7]', "add", "-c")
    changes = b'{"x":0}\n{"x":1}\n{"x":9007199254740992}\n{"x":9223372036854775807}'
    for query in (".x += 1", ".x |= . + 1"):
        compare(changes, query, "-c")
    # Negative results and operands outside the exact integer range must
    # use the evaluator's binary64 rounding too.
    updates = (b'{"x":0}\n{"x":1}\n{"x":123}\n{"x":9007199254740991}\n'
               b'{"x":9007199254740992}\n{"x":9007199254740993}')
    for delta in ("-1", "-9007199254740992", "-9007199254740993", "-99999999999999999"):
        for query in (f".x += {delta}", f".x |= . + {delta}"):
            compare(updates, query, "-c")
    # jq with decimal literals rounds to 17 digits before conversion.
    sample = b'5670560454959088144\n-281240673000288082'
    got = subprocess.run([binary, "-c", ". % 37"], input=sample, capture_output=True, timeout=10)
    assert (got.returncode, got.stdout, got.stderr) == (0, b"21\n-29\n", b""), got
    cases += 1

    # Computed JSON numbers use jq's shortest notation. Check the
    # scientific cutoff, the smallest subnormal, round trips, signed
    # zero and nonfinite values reused by subsequent operations.
    finite = b'0.125\n1.0\n2.0\n1e-4\n1e-5\n5e-324\n1e16\n1.25e16\n-9.223372036854776e18'
    compare(finite, "[. * 1, . / 16, . / 3, (. + 0.2) * 0.1]", "-c")
    compare(b'0\n-0.0\n0.0', "[. / (-1), . * (-1), . + ., ([.,.] | add)]", "-c")
    compare(b'1e308\n-1e308', "[. * 2, . * 2 / 2, . * 2 * 0, (. * 2) - (. * 2)]", "-c")
    compare(b'-1', "[sqrt, (sqrt | type), sqrt * 2, sqrt % 1, 1 % sqrt, sqrt == sqrt, sqrt < 0]", "-c")
    compare(b'0\n1\n2', "[sqrt, log]", "-c")

    # Negation and length preserve decimal literals, even across the
    # signed boundary. Compare the literal bytes, including trailing zeros.
    signed = b'-9223372036854775808\n9223372036854775807\n9223372036854775808\n-1.2300\n0.0\n-0.0'
    compare(signed, "[(-.), length, (-(-.))]", "-c")
    compare(b'-1\n0\n1', "[((. * 0.5) | length), (sqrt | length)]", "-c")

    counts = b'\n'.join(b'{"s":"ab","n":' + n + b'}' for n in
                        (b'1.99e0', b'2.5e+0', b'3e-1', b'-3e-1', b'1.9999999999999999', b'1e-320'))
    compare(counts, "[.s * .n, .n * .s]", "-c")
    numbers = b'[1.25e+1,5e-1]\n[-1.25,-0.125]\n[0.5,0.25]'
    for query in ("add", ".[0] + .[1]"):
        compare(numbers, query, "-c")
        # sjq does not support a decimal outside binary64. A reduction
        # must report the same error as + instead of adding zero.
        bad = subprocess.run([binary, "-c", query], input=b'[1e400, 2]', capture_output=True, timeout=10)
        assert (bad.returncode, bad.stdout, bad.stderr) == (2, b"", b"sjq: invalid number\n"), bad
        cases += 1
    print(f"PASS {cases} sjq projection checks")


if __name__ == "__main__":
    main()
