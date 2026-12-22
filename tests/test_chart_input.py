"""Check bounded streamed CSV/TSV chart imports and JSON stdin support."""

import argparse
import csv
import html
import io
import json
from pathlib import Path
import re
from statistics import median
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
EXAMPLE = ROOT / 'examples/analytics'


def run(exe, *args, data=b'', invalid=False):
    p = subprocess.run([exe, *args], input=data, capture_output=True, timeout=20)
    if invalid:
        assert p.returncode == 1 and not p.stdout and 0 < len(p.stderr) < 300, (args, p.stderr[:300])
    else:
        assert p.returncode == 0 and not p.stderr, (args, p.stderr[:300])
    return p.stdout.decode('utf-8')


def dataset(page):
    raw = re.search(r'<div id="dataset" hidden>(.*?)</div>', page, re.S).group(1)
    return json.loads(html.unescape(raw))[3]


def encode(rows, sep=',', header=False, quoted=False):
    out = io.StringIO(newline='')
    writer = csv.writer(out, delimiter=sep, quoting=csv.QUOTE_ALL if quoted else csv.QUOTE_MINIMAL)
    if header:
        writer.writerow(['category', 'series', 'value'])
    writer.writerows(rows)
    return out.getvalue().encode('utf-8')


def check(rows, page):
    samples = {}
    for category, series, value in rows:
        samples.setdefault((category, series), []).append(float(value))
    groups = dataset(page)
    assert len(groups) == len(samples)
    for row, ((category, series), values) in zip(groups, samples.items()):
        n = len(values)
        ordered = sorted(values)
        assert row[:3] == [category, series, n], row[:3]
        expected = [sum(values), sum(values) / n, median(values), ordered[n-1-n//20],
                    ordered[0], ordered[-1]]
        assert all(abs(a-b) <= 5.01e-7 for a, b in zip(row[3:], expected)), (row, expected)


def formats(exe, work):
    for option, sep in [('--csv', ','), ('--tsv', '\t')]:
        # Some pairs collide in the small cache or when naively concatenated.
        rows = [('Jan', 'cost', '-12.5'), ('a', 'bc', '+2'), ('ab', 'c', '.75'),
                ('a11xy', 'aa', '2.3e2'), ('a22xy', 'aa', '40.'), ('a11xy', 'aa', '4.25'),
                ('東京', '€', '1.25'), ('Jan', 'cost', '-.5'), ('"Q",', 'a\tb', '5.125'),
                ('two\nlines', 'one\r\ntwo', 1), ('x,\ty', 'a""b', 2),
                ('A</div><script>', 'R&D', 4), ('Jan', 'cost', '0006.5')]
        source = work / ('rows.' + option[2:])
        source.write_bytes(b'\xef\xbb\xbf' + encode(rows, sep, header=True))
        file_page = run(exe, option, source)
        check(rows, file_page)
        assert '<script>' not in file_page.split('<div id="dataset" hidden>')[1].split('</div>')[0]
        for data in (encode(rows, sep)[:-2], b'\n' + encode(rows, sep, header=True, quoted=True)):
            assert run(exe, option, '-', data=data) == file_page
        plain = run(exe, option, '--static', source)
        assert '<script' not in plain and 'A&lt;/div&gt;&lt;script&gt;' in plain
        assert plain == run(exe, '--static', option, '-', data=source.read_bytes())
        # Repeated prefixes may switch between a quoted measurement, an
        # ordinary number and a multiline label. Label widths can change too.
        same = [('ABC', 'D', 1), ('ABC', 'D', 2.5), ('A', 'BCD', 3),
                ('A', 'BCD', 4), ('ABC', 'D', 5), ('ABC', 'D\nE', 6)]
        data = encode(same, sep).replace(b'2.5', b'"2.5"')
        check(same, run(exe, option, '-', data=data))
        zero = encode([('A', 'B', '-0.00')], sep)
        assert run(exe, option, '-', data=zero) == run(exe, option, '-', data=zero.replace(b'-0.00', b'0'))
        run(exe, option, source, work)
        assert dataset((work / 'index.html').read_text()) == dataset(file_page)
        assert (work / 'chart.js').is_file() and (work / 'chart.css').is_file()

    # Cross several input buffers, including an unterminated final record.
    rows = [(f'City {i%17}', f'Day {i%5}', (i%81-40)/8) for i in range(20000)]
    check(rows, run(exe, '--csv', '-', data=encode(rows)[:-2]))
    # Both tags and lengths agree. Only a byte in the middle of each
    # label distinguishes the cache entries, across multiple machine words.
    labels = ['é' + 'a' * 63 + c + 'x' * 65 for c in ('東', '京')]
    rows = [(labels[a], labels[b], i + 1)
            for i, (a, b) in enumerate([(0, 0), (0, 1), (1, 1), (0, 0), (0, 0)])]
    check(rows, run(exe, '--csv', '-', data=encode(rows)))
    check(rows, run(exe, '--tsv', '-', data=encode(rows, '\t', quoted=True)))
    # The first fill is exactly 64 KiB plus room for CRLF. An incomplete
    # second record must never acquire a digit or newline from stale storage.
    block = b'A,B,1\n' + b'\n' * (65538 - 6)
    check([('A', 'B', 1)], run(exe, '--csv', '-', data=block))
    check([('A', 'B', 1), ('B', 'C', 2)], run(exe, '--csv', '-', data=block + b'B,C,2'))
    run(exe, '--csv', '-', data=block + b'B,C,', invalid=True)
    # Put every byte of the multibyte label, doubled quote and CRLF on a boundary.
    split = [('東京"\r\nA', 'B,é', '-4.25')]
    for i in range(1, len(encode(split)) + 1):
        data = b'\n' * (65538 - i) + encode(split)
        check(split, run(exe, '--csv', '-', data=data))
    sample = EXAMPLE / 'orders.json'
    assert run(exe, '-', data=sample.read_bytes()) == run(exe, sample)


def rejects(exe, work):
    # A slot hit must compare all bytes before skipping label validation.
    for bad in (b'\x00', b'\xc0\x80', b'\xed\xa0\x80', b'\xf4\x90\x80\x80'):
        label = b'x' * 64 + b'A' * len(bad) + b'xy'
        invalid_label = b'x' * 64 + bad + b'xy'
        for row in ((invalid_label, label), (label, invalid_label)):
            data = b','.join((label, label, b'1\n')) + b','.join((*row, b'2'))
            run(exe, '--csv', '-', data=data, invalid=True)
    for args in [('--csv',), ('--csv', '--tsv', '-'), ('--csv', '--static', '-', work),
                 ('--csv', '--csv', '-'), ('--tsv', '--ndjson', '-'), ('--csv', work / 'missing')]:
        run(exe, *args, invalid=True)
    for data in (b'', b'\n', b'category,series,value\n', b'wrong,header,values\n',
                 b',B,4', b'A,,5', b'A,B,', b'A,B', b'A,B,1,2', b'A,B,1,',
                 b'A,"B,1', b'"A"x,B,1', b'A"B,C,1', b'A,B,"1"x', b'A\r,B,1',
                 b'X\x00Y,B,1', b'\xff,B,1', b'A,"\xc0\x80",1', b'X,Y,NaN',
                 b'X,Y,1e99999', b'X,Y,1.5a', b'X,Y,.', b'X,Y,1e', b'X,Y,1.2.3',
                 b'A,B,1\nA,B,2\nA,B,NaN', b'A,B,1e308\nA,B,1e308',
                 b'a'*16385 + b',B,1', b'A,B,' + b'1'*257,
                 b'A,B,1\n' + b'x'*65537 + b'\n', b'"' + b'x\n'*33000 + b'",B,1',
                 b''.join(f'row{i},A,1\n'.encode() for i in range(65537))):
        run(exe, '--csv', '-', data=data, invalid=True)
    run(exe, '--tsv', '-', data=b'A,B,1', invalid=True)
    run(exe, '--csv', '-', data=b'A\tB\t1', invalid=True)
    for tail in (b'A,B', b'A,B,', b'A,B,"1"2', b'A,B,2,3', b'A;B,4',
                 b'A,B,2e-', b'A,B,' + b'0' * 257, b'A\rB,3'):
        run(exe, '--csv', '-', data=b'A,B,1\n' + tail, invalid=True)
    run(exe, '--csv', '-', work, data=b'A,B,1\nA,B,!', invalid=True)
    assert not (work / 'index.html').exists()


def grouped(exe):
    row = dict(category='A', series='B', values=[3])
    report = dict(title='T', groups=[row])
    limit = 'é' * 8192
    boundary = dict(report, groups=[dict(row, category=limit)])
    page = run(exe, '-', data=json.dumps(boundary).encode())
    assert dataset(page)[0][:4] == [limit, 'B', 1, 3]
    raw = json.dumps(report).encode()
    run(exe, '-', data=b'{"title":"other",' + raw[1:], invalid=True)
    run(exe, '-', data=raw.replace(b'"values":', br'"\u0076alues":[5],"values":'), invalid=True)
    for bad in [
        dict(report, title='T\0bad'), dict(report, subtitle=False), dict(report, unit=4),
        dict(report, unit=limit + 'x'), dict(report, groups=[dict(row, series='B\0')]),
        dict(report, groups=[dict(row, category=limit + 'x')]),
        dict(results=[dict(case='bad\0case', workers=1, samples_ns=[1])]),
        dict(results=[dict(case=limit, workers=1, samples_ns=[1])]),
        dict(report, groups=[dict(row, category=str(i)) for i in range(65537)]),
    ]:
        run(exe, '-', data=json.dumps(bad).encode(), invalid=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler', type=Path, default=ROOT / 'build/sweat-stage2')
    opts = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix='sweat-chart-input-') as tmp:
        work = Path(tmp)
        exe = work / 'analytics'
        for flags in [('--no-opt', '--features', 'leak-check'), ('--release', '--strip')]:
            subprocess.run([opts.compiler.resolve(), 'build', EXAMPLE, '--no-cache', '--human',
                            *flags, '-o', exe], check=True, timeout=90)
            out = work / flags[0]
            out.mkdir()
            rejects(exe, out)
            formats(exe, out)
            grouped(exe)
    print('CSV, TSV and stdin chart imports passed')


if __name__ == '__main__':
    main()
