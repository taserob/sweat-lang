"""Check streaming chart imports against an independent NDJSON summary."""

import argparse
import html
import json
from pathlib import Path
import random
import re
from statistics import median
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / 'examples/analytics'


def invoke(exe, data, path='-', *flags):
    return subprocess.run([exe, '--ndjson', *flags, path], input=data, capture_output=True, timeout=30)


def success(result):
    assert result.returncode == 0 and not result.stderr, result.stderr
    return result.stdout.decode()


def rows(page):
    payload = re.search(r'<div id="dataset" hidden>(.*?)</div>', page, re.S).group(1)
    return json.loads(html.unescape(payload))[3]


def fixture():
    # Mix the compact form with alternate key order, whitespace, UTF-8,
    # escaped keys and labels, duplicates across records and colliding suffixes.
    rng = random.Random(405)
    labels = ['Mon', '月', '😀', 'x100', 'x200', 'x300', 'a"b\\c', '</div><script>bad()</script>']
    groups = {}
    lines = []
    for i in range(4000):
        category = rng.choice(labels)
        series = rng.choice(['A', 'B', '€', 'a\nb'])
        value = rng.randint(-4000, 4000) / 8
        if i % 2:
            value = int(value)
        groups.setdefault((category, series), []).append(value)
        record = dict(category=category, series=series, value=value)
        if i % 5 == 0:
            line = ' \t' + json.dumps(dict(reversed(list(record.items())))) + ' '
        else:
            line = json.dumps(record, ensure_ascii=False, separators=(',', ':'))
        if i % 7 == 0:
            line = line.replace('"category":', r'"\u0063ategory":')
        lines.append(line)
    expected = []
    for (category, series), samples in groups.items():
        n = len(samples)
        expected.append([category, series, n, sum(samples), sum(samples) / n, median(samples),
                         sorted(samples)[-1 - n // 20], min(samples), max(samples)])
    return '\r\n'.join(lines).encode(), expected


def valid(exe, work):
    data, expected = fixture()
    source = work / 'records.ndjson'
    source.write_bytes(data)
    page = success(invoke(exe, data))
    assert page == success(invoke(exe, b'', source))
    assert '<script>bad()' not in page
    actual = rows(page)
    assert len(actual) == len(expected)
    for row, ref in zip(actual, expected):
        assert row[:4] == ref[:4] and row[5:] == ref[5:], (row, ref)
        assert abs(row[4] - ref[4]) < 5.01e-7, (row, ref)
    static = success(invoke(exe, data, '-', '--static'))
    assert '<script' not in static and '&lt;script&gt;bad()' in static
    # A multibyte scalar spanning blocks, optional empty records, and an
    # unterminated final record. The escaped pair and raw label must coalesce.
    first = b'{"category":"A","series":"B","value":-3}'
    second = '{"category":"😀","series":"B","value":2.5e+1}'.encode()
    third = br'{"category":"\ud83d\ude00","series":"B","value":-15E-1}'
    padding = b' ' * (65538 - 2 - len(first) - 2 - second.index(b'\xf0'))
    data = first + padding + b'\r\n' + second + b'\n\n' + third
    assert rows(success(invoke(exe, data))) == [
        ['A', 'B', 1, -3, -3, -3, -3, -3, -3],
        ['😀', 'B', 2, 23.5, 11.75, 11.75, 25, -1.5, 25]]
    limit = first.ljust(65536)
    assert rows(success(invoke(exe, limit + b'\r\n' + first)))[0][2] == 2
    incomplete = invoke(exe, limit + b'\r\n' + first[:-1])
    assert incomplete.returncode == 1 and not incomplete.stdout and incomplete.stderr
    assert rows(success(invoke(exe, limit + b'\r\n')))[0][2] == 1
    # Use the same labels via the general decoder and compact records.
    # A prefix hit must still handle whitespace, fractions and exponents.
    tests = [br'{"category":"\u0041","series":"B","value":1}',
             first, first.replace(b'-3', b'2.5'), first.replace(b'-3', b' 15e-1 ')]
    assert rows(success(invoke(exe, b'\n'.join(tests)))) == [
        ['A', 'B', 4, 2, 0.5, 1.25, 2.5, -3, 2.5]]
    zero = first.replace(b'-3', b'-0.0')
    assert success(invoke(exe, zero)) == success(invoke(exe, first.replace(b'-3', b'0')))


def invalid(exe):
    prefix = b'{"category":"A","series":"B","value":'
    good = prefix + b'1}\n'
    bad = [
        b'{}', b'[]', b'null', b'{', good.rstrip() * 2, good.rstrip() + b'x',
        b'{"category":"A","series":"B"}', prefix + b'1,"other":0}',
        prefix + b'1,"value":2}', prefix + br'1,"\u0076alue":2}',
        prefix + b'1,"category":"C"}', prefix + b'1,}',
        good.replace(b'"A"', b'null'), good.replace(b'"B"', b'""'),
        good.replace(b'A', b'\xff'), good.replace(b'A', b'\xc0\x80'),
        good.replace(b'A', b'\t'), good.replace(b'A', b'\x00'),
        good.replace(b'A', br'\u0000'), good.replace(b'A', br'\ud800'),
        good.replace(b'A', br'\udc00'), good.replace(b'A', br'\q'),
        good.replace(b'category', b'categ0ry'), good.replace(b'series', b'ser1es'),
        good.replace(b'value', b'v4lue'), good.replace(b'","', b'";"'),
        good.replace(b'1}', b'2]'), good.replace(b'1}', b'2}x}'),
        good.replace(b'A', b'X' * 16385), b' ' * 65537 + b'\n',
        prefix + b'[' * 130 + b'1' + b']' * 130 + b'}',
    ]
    for token in [b'', b'true', b'false', b'null', b'"1"', b'[]', b'{}', b'NaN',
                  b'Infinity', b'-Infinity', b'1e9999', b'1' * 257, b'+1', b'01', b'-01',
                  b'-', b'.1', b'-.1', b'1.', b'1.e2', b'1E', b'1e+', b'1e-2x', b'1.2.3']:
        bad.append(prefix + token + b'}')
    for data in [b'', b'\r\n\n', *(good + row for row in bad)]:
        result = invoke(exe, data)
        assert result.returncode == 1 and result.stderr and not result.stdout, (
            data[:100], result.returncode, result.stderr)
    result = invoke(exe, good + b'\n{"secret":"do-not-echo"}')
    assert b'line 3' in result.stderr and b'do-not-echo' not in result.stderr


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler', type=Path, default=ROOT / 'build/sweat-stage2')
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix='sweat-ndjson-') as tmp:
        work = Path(tmp)
        exe = work / 'analytics'
        for flags in [('--no-opt', '--features', 'leak-check'), ('--release',)]:
            subprocess.run([args.compiler.resolve(), 'build', APP, '--no-cache', '--human',
                            *flags, '-o', exe], check=True, timeout=120)
            valid(exe, work)
            invalid(exe)
    print('NDJSON analytics checks passed')


if __name__ == '__main__':
    main()
