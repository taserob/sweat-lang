"""Check native chart summaries, report encoding and offline exports."""

import argparse
import base64
import hashlib
import html
import json
from pathlib import Path
import re
import shutil
from statistics import median
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
EXAMPLE = ROOT / 'examples/analytics'
PROGRAM = r'''module check_charts.main
use charts (Dashboard, summarize, summarize_in_place)
use std.io (println)
use std.rt (heap_alloc_count, heap_live_count, to_f64, f64_from_bits)

fn check_in_place() {
  var data: List[F64] = List.with_capacity(257usize)
  for i in 0..257 { data.push(to_f64(i * 23 % 257)) }
  let expected = summarize(data) else panic("summary")
  let before = heap_alloc_count()
  let actual = summarize_in_place(inout data) else panic("in-place summary")
  assert heap_alloc_count() == before
  assert actual.count == 257usize && actual.sum == expected.sum && actual.mean == expected.mean
  assert actual.median == 128.0 && actual.p95 == 244.0 && actual.min == 0.0 && actual.max == 256.0

  // A shared list detaches on mutation. Duplicate and invalid groups
  // leave the supplied samples in their original order.
  var labels = List.from([4.0, -2.0, 3.0, 0.0])
  let original = labels
  var board = Dashboard.new("Test", "", "")
  assert board.add_samples_in_place("a", "b,c", inout labels)
  assert original[0usize] == 4.0 && original[1usize] == -2.0
  var other = original
  assert !board.add_samples_in_place("a", "b,c", inout other)
  assert other[0usize] == 4.0 && other[1usize] == -2.0
  assert board.add_samples_in_place("a,b", "c", inout other)
  var bad = List.from([4.0, -2.0, 3.0, f64_from_bits(0x7ff0000000000000u64)])
  assert !board.add_samples_in_place("bad", "s", inout bad)
  assert bad[0usize] == 4.0 && bad[1usize] == -2.0
  assert board.add("bad", "s", 5.0)
}

fn checks() io {
  check_in_place()
  var values: List[F64] = List.empty()
  assert summarize(values).is_none()
  var board = Dashboard.new("Data & cost", "Local", "USD")
  assert !board.add_samples("empty", "A", values)
  for i in 0..20 { (inout values).push(to_f64(10 - i)) }
  let s = summarize(values) else panic("summary")
  assert s.min == -9.0 && s.max == 10.0 && s.p95 == 9.0
  assert s.mean == 0.5 && s.median == 0.5 && s.sum == 10.0
  assert values[0usize] == 10.0
  assert board.add_samples("Sales", "A", values)
  assert !board.add("Sales", "A", 1.0)
  assert board.add("Sales", "B", -3.0)
  assert !board.add("", "B", 3.0)
  assert !board.add("Invalid", "A", f64_from_bits(0x7ff8000000000000u64))
  assert !board.add("Invalid", "A", f64_from_bits(0x7ff0000000000000u64))
  assert board.static_html().contains("<td>-3</td>")
  println(board.html())
}
fn main() io {
  checks()
  assert heap_live_count() == 0
}
'''


def run(*args):
    return subprocess.check_output(args, text=True, timeout=30)


def dataset(page):
    text = re.search(r'<div id="dataset" hidden>(.*?)</div>', page, re.S).group(1)
    return json.loads(html.unescape(text))


def check_static(page, expected):
    title, subtitle, unit, rows = expected
    assert "default-src 'none'" in page
    assert not re.search(r'<(?:script|button|noscript|input|select|link|iframe|img)\b', page, re.I)
    assert 'id="dataset"' not in page and '<style>' in page
    for tag, label in [('title', title), ('h1', title), ('p', subtitle)]:
        assert html.unescape(re.search(fr'<{tag}>([^<]*)</{tag}>', page).group(1)) == label
    caption = re.search(r'<caption[^>]*>(.*?)</caption>', page).group(1)
    if unit:
        assert html.unescape(re.search(r'<span[^>]*>([^<]*)</span>', caption).group(1)) == unit
    assert re.findall(r'<th scope="col">([^<]*)</th>', page) == [
        'Category', 'Series', 'Count', 'Sum', 'Mean', 'Median', 'P95', 'Minimum', 'Maximum']
    body = re.search(r'<tbody>(.*?)</tbody>', page, re.S).group(1)
    rendered = re.findall(r'<tr><th scope="row">([^<]*)</th>(.*?)</tr>', body, re.S)
    assert len(rendered) == len(rows)
    for (category, cells), row in zip(rendered, rows):
        series, *values = re.findall(r'<td>([^<]*)</td>', cells)
        assert [html.unescape(category), html.unescape(series)] == row[:2]
        assert list(map(float, values)) == row[2:]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler', type=Path, default=ROOT / 'build/sweat-stage2')
    opts = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix='sweat-charts-') as tmp:
        work = Path(tmp)
        app = work / 'check'
        (app / 'src').mkdir(parents=True)
        (app / 'src/main.swt').write_text(PROGRAM)
        (app / 'sweat.json').write_text(json.dumps({
            'name': 'check_charts', 'dependencies': {'charts': {'path': str(ROOT / 'packages/charts')}},
            'lints': {'unsafe': 'forbid', 'unused_must_use': 'deny'}}))
        exe = work / 'test'
        build = (opts.compiler.resolve(), 'build', '--no-cache', '--human', '-o', exe)
        for flags in [('--no-opt', '--features', 'leak-check'), ('--release',)]:
            run(*build, app, *flags)
            assert dataset(run(exe)) == ['Data & cost', 'Local', 'USD', [
                ['Sales', 'A', 20, 10, .5, .5, 9, -9, 10], ['Sales', 'B', 1, -3, -3, -3, -3, -3, -3]]]
        run(*build, EXAMPLE, '--release', '--strip')
        sample = EXAMPLE / 'sample.json'
        offline = run(exe, sample)
        assert '<script src=' not in offline and 'https://' not in offline
        script = re.search(r'<script>(.*?)</script>', offline, re.S).group(1)
        digest = base64.b64encode(hashlib.sha256(script.encode()).digest()).decode()
        assert "script-src 'sha256-" + digest + "'" in offline
        check_static(run(exe, '--static', sample), dataset(offline))
        for args in [[], [sample, work]]:
            bad = subprocess.run([exe, '--static', *args], capture_output=True, timeout=5)
            assert bad.returncode == 1 and not bad.stdout and b'usage:' in bad.stderr
        rows = dataset(offline)[3]
        source = json.loads(sample.read_text())['results']
        assert len(rows) == 2 * len(source)
        for i, item in enumerate(source):
            for series, field in enumerate(['baseline_samples_ns', 'samples_ns']):
                vals = sorted(item[field])
                row = rows[2*i + series]
                assert row[2] == len(vals) and row[5] == median(vals) / 1e6
                assert row[6] == vals[-1 - len(vals)//20] / 1e6
        run(exe, sample, work)
        page = (work / 'index.html').read_text()
        assert dataset(page) == dataset(offline)
        assert '<script src="chart.js">' in page and '<style>' not in page
        for asset in ('chart.css', 'chart.js'):
            assert (work / asset).read_text() in offline
        if shutil.which('node'):
            run('node', '--check', work / 'chart.js')
        report = work / 'input.json'
        orders = dataset(run(exe, EXAMPLE / 'orders.json'))
        assert orders[2] == 'USD' and orders[3][0][5] == 54
        check_static(run(exe, '--static', EXAMPLE / 'orders.json'), orders)
        custom = {'title': 'Net', 'groups': [{'category': 'A', 'series': 'X', 'values': [-30, 0, 60]}]}
        report.write_text(json.dumps(custom))
        assert dataset(run(exe, report))[3][0][2:] == [3, 30, 10, 0, 60, -30, 60]
        check_static(run(exe, '--static', report), dataset(run(exe, report)))
        for invalid in [dict(custom, divisor=0), dict(custom, groups=custom['groups'] * 2)]:
            report.write_text(json.dumps(invalid))
            assert subprocess.run([exe, report], capture_output=True, timeout=5).returncode == 1
            bad = subprocess.run([exe, '--static', report], capture_output=True, timeout=5)
            assert bad.returncode == 1 and not bad.stdout
        attack = '</div><script>alert("x")</script> & 東京'
        labels = {'title': '</title>' + attack, 'subtitle': '</p>' + attack, 'unit': '</span>' + attack,
                  'groups': [{'category': '</th>' + attack, 'series': '</td>' + attack, 'values': [1, 2, 4]}]}
        report.write_text(json.dumps(labels, ensure_ascii=False))
        check_static(run(exe, '--static', report), dataset(run(exe, report)))
        row = {'case': attack, 'workers': 1, 'samples_ns': [1000]}
        report.write_text(json.dumps({'results': [row]}, ensure_ascii=False))
        safe = run(exe, report)
        assert attack not in safe and safe.count('<script>') == 1
        assert dataset(safe)[3][0][0] == attack + ' · 1'
        for bad in [[], [row, row], [dict(row, samples_ns=[])], [dict(row, samples_ns=[-1])], [None]]:
            report.write_text(json.dumps({'results': bad}))
            result = subprocess.run([exe, report], capture_output=True, timeout=5)
            assert result.returncode == 1 and not result.stdout and b'expected unique' in result.stderr
    print('Chart summaries, input validation, escaped labels and all three export formats passed')


if __name__ == '__main__':
    main()
