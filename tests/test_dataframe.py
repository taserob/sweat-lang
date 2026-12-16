"""Differential checks for native Sweat CSV parsing, views, groups and chart reports."""

import argparse
import csv
import html
import json
from pathlib import Path
import random
import re
import statistics
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
PROGRAM = r'''module check_dataframe.main

use dataframe (DataFrame, Kind, Predicate, Query)
use std.env (args)
use std.io (println, eprintln)
use std.proc (exit)
use std.rt (heap_alloc_count, heap_live_count)
use std.time (monotonic_ns)

fn check_scalars() fails String -> Unit {
  var kinds: List[Kind] = List.empty()
  kinds.push(Kind.integer)
  kinds.push(Kind.real)
  kinds.push(Kind.boolean)
  var rows = "123,-2.5,true\n"
  for _ in 0..13 { rows = rows + rows }
  let data = "i,r,b\n" + rows
  let before = heap_alloc_count()
  let frame = DataFrame.parse_csv(data, kinds)?
  // Column buffers grow geometrically. No temporary string per scalar.
  assert heap_alloc_count() - before < 512 && frame.len() == 8192usize
  let totals = frame.group_all().sum_int("i")?
  assert totals[0usize].unwrap_or(0) == 1007616
  assert DataFrame.parse_csv("i,r,b\n+,1,true", kinds).is_err()
  assert DataFrame.parse_csv("i,r,b\n\"\",1,true", kinds).is_err()
  assert DataFrame.parse_csv("i,r,b\n1,\"1\"\"2\",false", kinds).is_err()
  assert DataFrame.parse_csv("i,r,b\n1,1,\"true\"\"\"", kinds).is_err()
  assert DataFrame.parse_csv("i,r,b\n1,1,truee", kinds).is_err()
  assert DataFrame.parse_csv("i,r,b\n-9223372036854775809,1,false", kinds).is_err()
  let quoted = DataFrame.parse_csv("i,r,b\n\"+000123\",\"1.5e-2\",\"false\"", kinds)?
  let i = quoted.integer("i", 0usize)?
  let r = quoted.real("r", 0usize)?
  let b = quoted.boolean("b", 0usize)?
  assert i.unwrap_or(0) == 123 && r.unwrap_or(0.0) == 0.015 && !b.unwrap_or(true)
}

fn check_exponents() fails String -> Unit {
  var kinds: List[Kind] = List.empty()
  kinds.push(Kind.real)
  var buf = Bytes.empty()
  for _ in 0..100000 { buf.push(48u8) }
  let zeros = String.from_bytes(buf)
  // Exponents used to be cut off at the first six significant digits,
  // causing overflow and underflow to both decode as exactly one.
  assert DataFrame.parse_csv("x\n0." + zeros + "1e1000010", kinds).is_err()
  let tiny = DataFrame.parse_csv("x\n1" + zeros + "e-1000000", kinds)?
  let x = tiny.real("x", 0usize)?
  assert x.unwrap_or(1.0) == 0.0
  let normal = DataFrame.parse_csv("x\n0." + zeros + "1e100001", kinds)?
  let y = normal.real("x", 0usize)?
  assert y.unwrap_or(0.0) == 1.0
  assert DataFrame.parse_csv("x\n1e-999999999999999999999999x", kinds).is_err()
}

fn checks() fails String -> Unit {
  check_scalars()?
  check_exponents()?
  var schema: List[Kind] = List.empty()
  (inout schema).push(Kind.text)
  (inout schema).push(Kind.integer)
  (inout schema).push(Kind.real)
  (inout schema).push(Kind.boolean)
  let tsv = DataFrame.parse_tsv("name\tyear\tnet\tpaid\r\n\"a\tb\"\"東\nx\"\t2026\t-1.5\ttrue\r\nx,y\t\t\t", schema)?
  let label = tsv.text("name", 0usize)?
  let other = tsv.text("name", 1usize)?
  let absent = tsv.boolean("paid", 1usize)?
  assert label.unwrap_or("") == "a\tb\"東\nx" && other.unwrap_or("") == "x,y" && absent.is_none()
  assert DataFrame.parse_tsv("a,b,c,d\nx,1,2,true", schema).is_err()
  let data = "name,year,net,paid\r\n\"a,b\",2026,2.5,true\r\n\"x\"\"東\ny\",2025,-3e-1,false\r\n\"a,b\",2026,3.5,true\r\n,2026,,\r\n\"\",2024,+2,false\r\nZ,,,"
  let frame = DataFrame.parse_csv(data, schema)?
  assert frame.len() == 6usize
  assert frame.names()[2usize] == "net"
  let kind = frame.kind("paid")?
  assert kind == Kind.boolean
  let first = frame.text("name", 0usize)?
  assert first.unwrap_or("") == "a,b"
  let second = frame.text("name", 1usize)?
  assert second.unwrap_or("") == "x\"東\ny"
  let empty = frame.text("name", 4usize)?
  assert empty.unwrap_or("missing") == ""
  let missing = frame.text("name", 3usize)?
  assert missing.is_none()
  let year = frame.integer("year", 1usize)?
  assert year.unwrap_or(0) == 2025
  let price = frame.real("net", 1usize)?
  assert price.unwrap_or(0.0) == -0.3
  let paid = frame.boolean("paid", 0usize)?
  assert paid.unwrap_or(false)
  assert frame.integer("name", 0usize).is_err()
  assert frame.real("net", 6usize).is_err()
  assert frame.filter_int("year", 10, 0).is_err()
  assert frame.filter_real("no", 0.0, 1.0).is_err()
  assert frame.group_by("net").is_err()
  let selected = frame.filter_bool("paid", true)?
  let by_year = selected.filter_int("year", 2026, 2026)?
  let by_net = by_year.filter_real("net", 3.0, 4.0)?
  let by_label = by_net.filter_text("name", "a,b")?
  assert by_label.len() == 1usize && selected.len() == 2usize && frame.len() == 6usize
  let selected_price = by_label.real("net", 0usize)?
  assert selected_price.unwrap_or(0.0) == 3.5
  let nulls = frame.filter_null("net", true)?
  assert nulls.len() == 2usize
  var plan = Query.new(frame)
  assert plan.take(0usize).len() == 0usize && plan.collect().len() == 6usize
  assert plan.filter("name", Predicate.boolean(true)).is_err()
  assert plan.filter("year", Predicate.integer(5, 3)).is_err()
  (inout plan).filter("paid", Predicate.boolean(true))?
  (inout plan).filter("year", Predicate.integer(2025, 2026))?
  (inout plan).filter("name", Predicate.text("a,b"))?
  (inout plan).filter("net", Predicate.missing(false))?
  assert plan.collect().len() == 2usize
  let early = plan.take(1usize)
  let early_value = early.real("net", 0usize)?
  assert early.len() == 1usize && early_value.unwrap_or(0.0) == 2.5
  (inout plan).filter("net", Predicate.real(3.0, 4.0))?
  assert plan.collect().len() == 1usize
  var missing_plan = Query.new(frame)
  (inout missing_plan).filter("net", Predicate.missing(true))?
  assert missing_plan.collect().len() == 2usize
  let groups = frame.group_by("name")?
  assert groups.keys().join("|") == "a,b|x\"東\ny||Z"
  assert groups.counts()[0usize] == 2usize
  let stats = groups.aggregate("net")?
  assert stats.len() == 4usize && stats[3usize].is_none()
  let first_stats = stats[0usize] else panic("no stats")
  assert first_stats.count == 2usize && first_stats.sum == 6.0 && first_stats.mean == 3.0
  assert first_stats.min == 2.5 && first_stats.max == 3.5
  let windows = groups.rolling("net", 2usize)?
  let w0 = windows[0usize][0usize] else panic("no window")
  let w1 = windows[0usize][1usize] else panic("no window")
  assert w0.count == 1usize && w0.sum == 2.5
  assert w1.count == 2usize && w1.mean == 3.0 && windows[3usize][0usize].is_none()
  let trailing = frame.group_all().rolling("year", 2usize)?
  let w2 = trailing[0usize][3usize] else panic("no window")
  let w3 = trailing[0usize][5usize] else panic("no window")
  assert w2.count == 2usize && w2.sum == 4052.0
  assert w3.count == 1usize && w3.mean == 2024.0
  assert groups.rolling("name", 2usize).is_err()
  assert groups.rolling("year", 0usize).is_err()
  let years = frame.group_by("year")?
  assert years.keys().join(",") == "2026,2025,2024" && years.counts()[0usize] == 3usize
  let flags = frame.group_by("paid")?
  assert flags.keys().join(",") == "true,false"
  let sums = flags.sum_int("year")?
  assert sums[0usize].unwrap_or(0) == 4052
  assert flags.sum_int("net").is_err()
  assert groups.aggregate("paid").is_err()
  assert DataFrame.parse_csv("a,b,c,d\nx,1,2,t", schema).is_err()
  assert DataFrame.parse_csv("a,b,c,d\nx,1,1e400,true", schema).is_err()
  assert DataFrame.parse_csv("a,b,c,d\nx,1,NaN,true", schema).is_err()
  assert DataFrame.parse_csv("a,a,c,d", schema).is_err()
  assert DataFrame.parse_csv("a,b,,d", schema).is_err()
  assert DataFrame.parse_csv("a,b,c", schema).is_err()
  assert DataFrame.parse_csv("a,b,c,d\nx,2,3", schema).is_err()
  assert DataFrame.parse_csv("a,b,c,d\nx,2,3,false,", schema).is_err()
  assert DataFrame.parse_csv("a,b,c,d\nx\"y,2,3,false", schema).is_err()
  assert DataFrame.parse_csv("a,b,c,d\n\"x\"y,2,3,false", schema).is_err()
  assert DataFrame.parse_csv("a,b,c,d\n\"x,2,3,false", schema).is_err()
  assert DataFrame.parse_csv("a,b,c,d\rx,2,3,true", schema).is_err()
  assert DataFrame.parse_csv("a,b,c,d\nx\0y,2,3,true", schema).is_err()
  var ints: List[Kind] = List.empty()
  (inout ints).push(Kind.integer)
  assert DataFrame.parse_csv("x\n9223372036854775808", ints).is_err()
  let big = DataFrame.parse_csv("x\n9223372036854775807\n1", ints)?
  assert big.group_all().sum_int("x").is_err()
  assert big.group_all().aggregate("x").is_err()
  let small = DataFrame.parse_csv("x\n-9223372036854775808\n-1", ints)?
  assert small.group_all().sum_int("x").is_err()
  let none = DataFrame.parse_csv("x\n", ints)?
  assert none.len() == 0usize
  assert none.group_all().dashboard("x", "Empty", "").is_err()
  var reals: List[Kind] = List.empty()
  (inout reals).push(Kind.real)
  let mixed = DataFrame.parse_csv("x\n1e16\n1\n-1e16", reals)?
  let metrics = mixed.group_all().aggregate("x")?
  let metric = metrics[0usize] else panic("no metric")
  assert metric.sum == 1.0
  let huge = DataFrame.parse_csv("x\n1e308\n1e308", reals)?
  assert huge.group_all().aggregate("x").is_err()
}

fn benchmark(path: String) io fails String -> Unit {
  var schema: List[Kind] = List.empty()
  schema.push(Kind.text)
  schema.push(Kind.integer)
  schema.push(Kind.real)
  schema.push(Kind.boolean)
  let start = monotonic_ns()
  let frame = DataFrame.read_csv(path, schema)?
  let elapsed = monotonic_ns() - start
  let total = frame.group_all().sum_int("n")?
  let num = frame.group_all().aggregate("x")?
  let stats = num[0usize] else panic("missing")
  let paid = frame.filter_bool("paid", true)?
  let first = frame.text("region", 0usize)?
  assert frame.len() == 500000usize && first.unwrap_or("") == "North"
  assert total[0usize].unwrap_or(0) == 14183875000 && stats.sum == -2062500.0 && paid.len() == 375000usize
  println("{elapsed}")
}

fn run() io fails String -> Unit {
  let argv = args()
  if argv.len() == 1usize { checks()?; return }
  if argv.len() == 3usize { benchmark(argv[2usize])?; return }
  var schema: List[Kind] = List.empty()
  (inout schema).push(Kind.text)
  (inout schema).push(Kind.integer)
  (inout schema).push(Kind.boolean)
  let frame = if argv[1usize].ends_with(".tsv") {
    DataFrame.read_tsv(argv[1usize], schema)?
  } else {
    DataFrame.read_csv(argv[1usize], schema)?
  }
  let orders = frame.filter_bool("paid", true)?
  let groups = orders.group_by("region")?
  let report = groups.dashboard("net", "Sales", "USD")?
  println(report.html())
}

fn main() io {
  var failed = false
  match run() {
    .ok(_) {}
    .err(message) { eprintln(message); failed = true }
  }
  assert heap_live_count() == 0
  if failed { exit(1) }
}
'''


def check(exe, work):
    subprocess.run([exe], check=True, timeout=10)
    valid = work / 'orders.csv'
    rng = random.Random(7285)
    labels = ['Tokyo 東京', 'R\nN', 'A,B', 'R\tT', 'sales "2026"', '</div><script>oops()</script>']
    samples = {}
    with valid.open('w', encoding='utf-8-sig', newline='') as f:
        writer = csv.writer(f)
        writer.writerow(['region', 'net', 'paid'])
        for _ in range(10000):
            label = rng.choice(labels)
            net = rng.randrange(-10000, 10000)
            paid = rng.choice([True, False])
            writer.writerow([label, net, str(paid).lower()])
            if paid:
                samples.setdefault(label, []).append(net)
    page = subprocess.check_output([exe, valid], text=True, timeout=10)
    tsv = work / 'orders.tsv'
    with valid.open(encoding='utf-8-sig', newline='') as src, tsv.open(
            'w', encoding='utf-8-sig', newline='') as dst:
        csv.writer(dst, delimiter='\t', quoting=csv.QUOTE_ALL).writerows(csv.reader(src))
    assert subprocess.check_output([exe, tsv], text=True, timeout=10) == page
    assert labels[-1] not in page
    text = re.search(r'<div id="dataset" hidden>(.*?)</div>', page, re.S).group(1)
    rows = json.loads(html.unescape(text))[3]
    assert len(rows) == len(samples)
    for row, (label, values) in zip(rows, samples.items()):
        n = len(values)
        assert row[:4] == [label, 'net', n, sum(values)]
        assert abs(row[4] - statistics.mean(values)) <= 5.01e-7  # Chart HTML formats F64 to six places.
        assert row[5:] == [statistics.median(values), sorted(values)[n-1-n//20], min(values), max(values)]
    link = work / 'link'
    link.symlink_to(valid)
    bad = work / 'invalid.csv'
    bad.write_bytes(b'region,net,paid\n\xff,1,true')
    large = work / 'large.csv'
    large.write_bytes(b'region,net,paid\n' + b'a' * (2**20 + 1) + b',1,true')
    for path in (link, bad, large, work):
        result = subprocess.run([exe, path], capture_output=True, timeout=5)
        assert result.returncode == 1 and not result.stdout and result.stderr, result
    with large.open('wb') as sparse:
        sparse.truncate(64 * 1024 * 1024 + 1)
    result = subprocess.run([exe, large], capture_output=True, timeout=10)
    assert result.returncode == 1 and not result.stdout, result
    assert result.stderr.strip() == b'delimited input too large', result
    link.unlink()


def benchmark(exe, work):
    sample = work / 'mixed.csv'
    sample.write_text('region,n,x,paid\n' +
                      'North,123456,7.25,true\nSouth,-10000,-2.5e1,true\n'
                      'North,10,-0.25,false\nSouth,5,1.5,true\n' * 125000)
    timings = [int(subprocess.check_output([exe, 'bench', sample], timeout=30)) for _ in range(12)]
    elapsed = statistics.median(timings[2:]) / 1e9
    print(f'500,000 mixed CSV rows, median read and parse {elapsed * 1e3:.2f} ms, '
          f'{500000 / elapsed:,.0f} rows/s')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler', type=Path, default=ROOT / 'build/sweat-stage2')
    parser.add_argument('--bench', action='store_true')
    opts = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix='sweat-dataframe-') as tmp:
        work = Path(tmp)
        app = work / 'check'
        (app / 'src').mkdir(parents=True)
        (app / 'src/main.swt').write_text(PROGRAM)
        (app / 'sweat.json').write_text(json.dumps({
            'name': 'check_dataframe',
            'dependencies': {'dataframe': {'path': str(ROOT / 'packages/dataframe')}},
            'lints': {'unsafe': 'forbid', 'unused_must_use': 'deny'}}))
        exe = work / 'test'
        for flags in [('--no-opt', '--features', 'leak-check'), ('--release',)]:
            subprocess.run([opts.compiler.resolve(), 'build', app, '--no-cache', '--human',
                            '-o', exe, *flags], check=True, timeout=60)
            check(exe, work)
        if opts.bench:
            benchmark(exe, work)
    print('DataFrame CSV/TSV, nullable typed views, grouping, aggregates and dashboards passed')


if __name__ == '__main__':
    main()
