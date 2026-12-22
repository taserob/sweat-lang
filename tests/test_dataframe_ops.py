"""Reproducible differential tests for native joins and keyed stream state."""

import argparse
from collections import defaultdict, deque
import csv
import json
import math
from pathlib import Path
import random
import shutil
from statistics import median
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]

PROGRAM = r'''module dataframe_ops.main

use dataframe (DataFrame, Kind, Metric)
use dataframe.join (Join, hash_join)
use dataframe.stream (TimeWindows, ClosedWindow, Rolling, window_frame)
use std.env (args)
use std.io (println, eprintln)
use std.proc (exit)
use std.rt (heap_alloc_count, heap_live_count, to_int)
use std.time (monotonic_ns)
use std.strings (Builder)

fn types() -> List[Kind] {
  var schema: List[Kind] = List.empty()
  schema.push(Kind.text)
  schema.push(Kind.integer)
  schema.push(Kind.integer)
  schema.push(Kind.real)
  schema.push(Kind.boolean)
  schema
}

// A backward join build sees eight keys, then a ninth, then an old key.
// Both representations must preserve every duplicate in input order.
fn check_text_index() fails String -> Unit {
  let left = DataFrame.parse_csv("k\nx\n\"\"\nΩ\n\nz", List.from([Kind.text]))?
  let csv = "k,id\nx,0\nΩ,1\nx,2\na,3\nb,4\nc,5\nd,6\ne,7\nf,8\nx,9\n\"\",10\n,11\nx,12"
  let right = DataFrame.parse_csv(csv, List.from([Kind.text, Kind.integer]))?
  for start in [2usize, 0usize] {
    let input = right.slice(start, right.len())
    let groups = input.group_by("k")?
    let labels = if start == 0usize { "x|Ω|a|b|c|d|e|f|" } else { "x|a|b|c|d|e|f|" }
    assert groups.keys().join("|") == labels
    let expected = if start == 0usize { List.from([0, 2, 9, 12, 10, 1]) } else { List.from([2, 9, 12, 10]) }
    let counts = groups.counts()
    let copies = if start == 0usize { 4usize } else { 3usize }
    assert counts[0usize] == copies && counts[counts.len() - 1usize] == 1usize
    let joined = hash_join(left, input, "k", "k", Join.inner, expected.len())?
    assert joined.len() == expected.len()
    for i in 0usize..expected.len() {
      let id = joined.integer("right.id", i)?
      assert id.unwrap_or(-1) == expected[i]
    }
  }
}

// One row per key, a null and two late duplicates. Grouping a unique
// key should not allocate a list per row.
fn check_group_rows() fails String -> Unit {
  var csv = Builder.new()
  csv.push_str("k,id\n")
  for i in 0..5000 { csv.push_str("k{i},{i}\n") }
  csv.push_str(",5000\nk8,5001\nk8,5002\n")
  let data = DataFrame.parse_csv(csv.as_string(), List.from([Kind.text, Kind.integer]))?
  let before = heap_alloc_count()
  let groups = data.group_by("k")?
  assert heap_alloc_count() - before < 256
  let keys = groups.keys()
  let counts = groups.counts()
  let sums = groups.sum_int("id")?
  assert keys.len() == 5000usize && keys[8usize] == "k8" && keys[4999usize] == "k4999"
  assert counts[8usize] == 3usize && counts[4999usize] == 1usize
  assert sums[8usize].unwrap_or(-1) == 10011 && sums[4999usize].unwrap_or(-1) == 4999

  let reordered = DataFrame.parse_csv("k,id\nk0,1\nk2,2\nk1,3", List.from([Kind.text, Kind.integer]))?
  let view = DataFrame.parse_csv("k,id\nk0,10\nk1,11\nk2,12", List.from([Kind.text, Kind.integer]))?
  let joined = hash_join(view, reordered, "k", "k", Join.inner, 3usize)?
  let shared = joined.integer("id", 1usize)?
  assert shared.unwrap_or(-1) == 11
  let a = joined.integer("right.id", 1usize)?
  let b = joined.integer("right.id", 2usize)?
  assert a.unwrap_or(-1) == 3 && b.unwrap_or(-1) == 2
  let same = hash_join(reordered, reordered, "id", "id", Join.inner, 3usize)?
  let retained = same.text("right.k", 1usize)?
  assert retained.unwrap_or("") == "k2"
  let part = data.slice(8usize, 4994usize)
  let by_id = part.group_by("id")?
  let numbers = by_id.sum_int("id")?
  assert numbers[0usize].unwrap_or(-1) == 8 && numbers[4993usize].unwrap_or(-1) == 5001
}

fn joins() fails String -> Unit {
  let schema = types()
  let a = DataFrame.parse_csv("k,id,t,v,ok\n,1,2,2.5,false\n\"\",2,4,,true\nx,3,4,-2.0,true", schema)?
  let b = DataFrame.parse_csv("key,id,t,v,ok\n\"\",-9223372036854775808,1,8.25,true\n,9223372036854775807,2,,false", schema)?
  let full = hash_join(a, b, "k", "key", Join.full, 4usize)?
  assert full.len() == 4usize
  assert full.names()[5usize] == "right.key"
  let null_id = full.integer("right.id", 0usize)?
  assert null_id.is_none()
  let empty = full.text("right.key", 1usize)?
  assert empty.unwrap_or("x") == ""
  let first = full.integer("right.id", 1usize)?
  let last = full.integer("right.id", 3usize)?
  assert first.unwrap_or(0) == Int.min && last.unwrap_or(0) == Int.max
  let flag = full.boolean("right.ok", 1usize)?
  let real = full.real("right.v", 1usize)?
  assert flag.unwrap_or(false) && real.unwrap_or(0.0) == 8.25
  let missing = full.boolean("ok", 3usize)?
  assert missing.is_none()
  let on_bool = hash_join(a, b, "ok", "ok", Join.inner, 3usize)?
  let on_int = hash_join(a, b, "t", "t", Join.inner, 1usize)?
  assert on_bool.len() == 3usize && on_int.len() == 1usize
  let large = hash_join(b, b, "id", "id", Join.inner, 2usize)?
  assert large.len() == 2usize
  let left = a.slice(1usize, 2usize)
  let right = a.slice(2usize, 1usize)
  let paired = hash_join(left, right, "k", "k", Join.full, 2usize)?
  let matched = paired.integer("right.id", 1usize)?
  let unmatched = paired.integer("right.id", 0usize)?
  assert paired.len() == 2usize && matched.unwrap_or(0) == 3 && unmatched.is_none()
  let semi = hash_join(left, right, "k", "k", Join.semi, 1usize)?
  let anti = hash_join(left, right, "k", "k", Join.anti, 1usize)?
  let included = semi.integer("id", 0usize)?
  let excluded = anti.integer("id", 0usize)?
  assert included.unwrap_or(0) == 3 && excluded.unwrap_or(0) == 2
  assert hash_join(a, b, "v", "v", Join.inner, 1usize).is_err()
  assert hash_join(a, b, "k", "ok", Join.inner, 1usize).is_err()
  assert hash_join(a, b, "bad", "key", Join.inner, 1usize).is_err()
  assert hash_join(a, b, "k", "key", Join.full, 3usize).is_err()
  assert hash_join(a, b, "k", "key", Join.inner, 0usize).is_err()
  assert hash_join(full, b, "k", "key", Join.inner, 100usize).is_err()
  let none = DataFrame.parse_csv("k,id,t,v,ok", schema)?
  let no_left = hash_join(none, b, "k", "key", Join.full, 10usize)?
  let no_right = hash_join(a, none, "k", "k", Join.left, 10usize)?
  let neither = hash_join(none, none, "k", "k", Join.full, 0usize)?
  assert no_left.len() == 2usize && no_right.len() == 3usize && neither.len() == 0usize
}

fn check_window_frame() fails String -> Unit {
  var rows: List[ClosedWindow] = List.empty()
  let empty = window_frame(rows)?
  assert empty.len() == 0usize && empty.names().len() == 8usize
  let stats = Metric(count: 2usize, sum: 6.0, mean: 3.0, min: 2.0, max: 4.0)
  for i in 0..513 {
    let current: Option[Metric] = if i % 2 == 0 { Option.some(stats) } else { Option.none }
    rows.push(ClosedWindow(key: "東京", start: i, end: i + 1, stats: current))
  }
  let before = heap_alloc_count()
  let frame = window_frame(rows)?
  assert heap_alloc_count() - before <= 16
  assert frame.names().join(",") == "key,start,end,count,sum,mean,min,max"
  let missing = frame.filter_null("min", true)?
  let present = frame.filter_null("max", false)?
  assert missing.len() == 256usize && present.len() == 257usize
  let end = present.slice(255usize, 2usize).integer("start", 1usize)?
  assert end.unwrap_or(-1) == 512
  let start = missing.integer("start", 255usize)?
  let count = missing.integer("count", 255usize)?
  let key = missing.text("key", 255usize)?
  assert start.unwrap_or(-1) == 511 && count.unwrap_or(-1) == 0 && key.unwrap_or("") == "東京"
  let values = [6.0, 3.0, 2.0, 4.0]
  for j in 0usize..4usize {
    let name = frame.names()[j + 4usize]
    let absent = missing.real(name, 255usize)?
    let last = present.real(name, 256usize)?
    assert absent.is_none() && last.unwrap_or(-1.0) == values[j]
  }
}

fn windows() fails String -> Unit {
  check_window_frame()?
  assert TimeWindows.new(0, 0, 1usize).is_err()
  assert TimeWindows.new(1, -1, 1usize).is_err()
  assert TimeWindows.new(1, 0, 0usize).is_err()
  var s = TimeWindows.new(10, 5, 2usize)?
  assert s.push("a", 19, Option.some(7.0))?
  assert s.push("b", 0, Option.none)?
  assert s.push("a", 10, Option.some(1.0))?
  assert s.push("c", 0, Option.some(1.0)).is_err()
  assert s.push("c", -1, Option.none).is_err()
  assert s.push("c", Int.max, Option.none).is_err()
  let before = s.advance(14)?
  assert before.len() == 0usize
  let batch = s.advance(15)?
  assert s.open_groups() == 1usize && batch.len() == 1usize
  assert batch[0usize].stats.is_none()
  let f = window_frame(batch)?
  let sum = f.real("sum", 0usize)?
  let count = f.integer("count", 0usize)?
  assert sum.is_none() && count.unwrap_or(-1) == 0
  assert s.advance(14).is_err()
  let delayed = s.push("b", 9, Option.some(3.0))?
  assert !delayed
  let input = DataFrame.parse_csv("k,id,t,v,ok\na,1,12,1,true\nc,2,15,3,true\na,3,1,1,true", types())?
  let bad = DataFrame.parse_csv("k,id,t,v,ok\na,1,11,400,true\nb,2,13,1,true\nc,3,14,2,true", types())?
  let precision = DataFrame.parse_csv("k,id,t,v,ok\na,9007199254740992,11,1,true", types())?
  let null_key = DataFrame.parse_csv("k,id,t,v,ok\n,1,11,1,true", types())?
  let null_time = DataFrame.parse_csv("k,id,t,v,ok\na,1,,1,true", types())?
  assert s.ingest(precision, "k", "t", "id").is_err()
  assert s.ingest(null_key, "k", "t", "v").is_err()
  assert s.ingest(null_time, "k", "t", "v").is_err()
  assert s.ingest(bad, "k", "t", "v").is_err()
  assert s.open_groups() == 1usize
  assert s.ingest(input, "v", "t", "v").is_err()
  let late = s.ingest(input, "k", "t", "v")?
  assert late == 1usize
  let closed = s.finish()
  assert closed.len() == 2usize && s.open_groups() == 0usize
  let total = closed[0usize].stats else panic("missing total")
  assert total.sum == 9.0 && total.count == 3usize
  assert s.push("x", 20, Option.none).is_err()
  let again = s.finish()
  assert again.len() == 0usize
  let huge_frame = DataFrame.parse_csv("k,id,t,v,ok\na,1,10,1e308,true", types())?
  let huge_value = huge_frame.real("v", 0usize)?
  let big = huge_value else panic("big number")
  var huge = TimeWindows.new(10, 0, 1usize)?
  assert huge.push("x", 0, Option.some(big))?
  assert huge.push("x", 0, Option.some(big)).is_err()
  assert huge.push("x", 0, Option.some(-big))?
  let one = huge.finish()
  let zero = one[0usize].stats else panic("overflow")
  assert zero.sum == 0.0 && zero.count == 2usize
  var churn = TimeWindows.new(1, 0, 1usize)?
  for i in 0..3000 {
    assert churn.push("x", i, Option.some(1.0))?
    let rows = churn.advance(i + 1)?
    assert rows.len() == 1usize && rows[0usize].start == i
  }

  assert Rolling.new(0usize, 1usize).is_err()
  assert Rolling.new(1048577usize, 1usize).is_err()
  var r = Rolling.new(3usize, 1usize)?
  let _ = r.push("x", Option.some(10000000000000000.0))?
  let _ = r.push("x", Option.some(1.0))?
  let mixed = r.push("x", Option.some(-10000000000000000.0))?
  let m = mixed else panic("missing rolling")
  assert m.sum == 1.0
  assert r.push("y", Option.none).is_err()
  r.clear()
  assert r.keys() == 0usize
  let _ = r.push("y", Option.some(big))?
  assert r.push("y", Option.some(big)).is_err()
  let _ = r.push("y", Option.none)?
  let kept = r.push("y", Option.none)?
  let metric = kept else panic("corrupted state")
  assert metric.count == 1usize && metric.sum == big
  let expired = r.push("y", Option.none)?
  assert expired.is_none()
  var single = Rolling.new(1usize, 1usize)?
  let _ = single.push("", Option.some(7.0))?
  let absent = single.push("", Option.none)?
  assert absent.is_none()
  // Reusing the path across keys and tree depths must preserve the original
  // ring if a later update overflows after some of the batch has succeeded.
  var transaction = Rolling.new(5usize, 2usize)?
  let _ = transaction.push("a", Option.some(3.0))?
  let keep = transaction
  let mixed_schema = List.from([Kind.text, Kind.real])
  let overflow = DataFrame.parse_csv("k,v\na,1\nb,1e308\nb,1e308", mixed_schema)?
  assert transaction.ingest(overflow, "k", "v").is_err()
  assert transaction.keys() == 1usize
  let valid = DataFrame.parse_csv("k,v\na,2\nb,8\na,\na,1\nb,\na,4\na,5", mixed_schema)?
  let batch = transaction.ingest(valid, "k", "v")?
  let final_a = batch[6usize] else panic("missing first key")
  let final_b = batch[4usize] else panic("missing second key")
  assert final_a.count == 4usize && final_a.sum == 12.0
  assert final_b.count == 1usize && final_b.sum == 8.0
  assert keep.keys() == 1usize
  var batch_rolling = Rolling.new(3usize, 2usize)?
  assert batch_rolling.ingest(precision, "k", "id").is_err()
  assert batch_rolling.ingest(null_key, "k", "id").is_err()
  let results = batch_rolling.ingest(input, "k", "t")?
  assert results.len() == 3usize && batch_rolling.keys() == 2usize
  let last = results[2usize] else panic("last result")
  assert last.count == 2usize && last.sum == 13.0
  assert batch_rolling.ingest(bad, "k", "t").is_err()
  let next = batch_rolling.push("a", Option.some(6.0))?
  let rolled = next else panic("rollback")
  assert rolled.sum == 19.0
  assert batch_rolling.forget("a")
  assert !batch_rolling.forget("a")
  let remaining = batch_rolling.push("c", Option.some(7.0))?
  let moved = remaining else panic("lost key")
  assert moved.sum == 22.0
  let _ = batch_rolling.push("d", Option.none)?
  assert batch_rolling.keys() == 2usize
}

fn pairs(ref a: DataFrame, ref b: DataFrame, mode: Join, left_only: Bool) io fails String -> Unit {
  let f = hash_join(a, b, "k", "k", mode, 100000usize)?
  println("join {f.len()}")
  for i in 0usize..f.len() {
    let id = f.integer("id", i)?
    var other = -1
    if !left_only {
      let o = f.integer("right.id", i)?
      other = o.unwrap_or(-1)
    }
    let current = id.unwrap_or(-1)
    println("{current} {other}")
  }
}

fn stats(ref value: Option[Metric]) io {
  match value {
    .none { println("none") }
    .some(m) { println("{m.count} {m.sum} {m.mean} {m.min} {m.max}") }
  }
}

fn emit(ref rows: List[ClosedWindow]) io {
  for w in rows {
    println("window {w.key} {w.start} {w.end}")
    stats(w.stats)
  }
}

fn differential(ref a: DataFrame, ref b: DataFrame) io fails String -> Unit {
  pairs(a, b, Join.inner, false)?
  pairs(a, b, Join.left, false)?
  pairs(a, b, Join.right, false)?
  pairs(a, b, Join.full, false)?
  pairs(a, b, Join.semi, true)?
  pairs(a, b, Join.anti, true)?
  var stream = TimeWindows.new(31, 37, 3000usize)?
  var rolling = Rolling.new(7usize, 200usize)?
  var late = 0usize
  for i in 0usize..a.len() {
    let key = a.text("k", i)?
    let name = key.unwrap_or("unknown")
    let stamp = a.integer("t", i)?
    let value = a.real("v", i)?
    let accepted = stream.push(name, stamp.unwrap_or(-1), value)?
    if !accepted { late += 1usize }
    let sample = rolling.push(name, value)?
    stats(sample)
    if i % 43usize == 0usize {
      let rows = stream.advance(to_int(i))?
      emit(rows)
    }
  }
  let trailing = stream.finish()
  emit(trailing)
  println("late {late}")
}

fn bench(ref a: DataFrame, ref b: DataFrame) io fails String -> Unit {
  var s = TimeWindows.new(100, 10, 64usize)?
  var r = Rolling.new(256usize, 2usize)?
  let _ = s.push("a", 0, Option.some(1.0))?
  let _ = r.push("a", Option.some(1.0))?
  let before = heap_alloc_count()
  let start = monotonic_ns()
  for _ in 0..100000 {
    let _ = s.push("a", 0, Option.some(1.0))?
    let _ = r.push("a", Option.some(1.0))?
  }
  let elapsed = monotonic_ns() - start
  assert heap_alloc_count() == before
  let final = r.push("a", Option.some(1.0))?
  let m = final else panic("rolling")
  assert m.count == 256usize && m.sum == 256.0
  let rows = s.finish()
  let total = rows[0usize].stats else panic("window")
  assert total.count == 100001usize
  let t = monotonic_ns()
  let joined = hash_join(a, b, "k", "k", Join.inner, 100000usize)?
  let j = monotonic_ns() - t
  println("{elapsed} {j} {joined.len()}")
}

fn run() io fails String -> Unit {
  let argv = args()
  let aa = DataFrame.read_csv(argv[1usize], types())?
  let bb = DataFrame.read_csv(argv[2usize], types())?
  let a = aa.filter_bool("ok", true)?
  let b = bb.filter_bool("ok", true)?
  if argv.len() > 3usize { bench(a, b)?; return }
  joins()?
  check_text_index()?
  check_group_rows()?
  windows()?
  differential(a, b)?
}

fn main() io {
  match run() {
    .ok(_) {}
    .err(msg) { eprintln(msg); exit(1) }
  }
  assert heap_live_count() == 0
}
'''


def rowset(path, n, seed):
    rng = random.Random(seed)
    rows = []
    with path.open("w", newline="") as fd:
        writer = csv.writer(fd)
        writer.writerow(["k", "id", "t", "v", "ok"])
        for i in range(n):
            key = None if rng.randrange(14) == 0 else f"k{rng.randrange(83)}"
            t = max(0, len(rows) + rng.randrange(-135, 135))
            value = None if rng.randrange(8) == 0 else rng.randrange(-500, 500) / 4
            keep = bool(rng.randrange(4))
            writer.writerow([key, i, t, value, str(keep).lower()])
            if keep:
                rows.append((key, i, t, value))
    return rows


def pairs(a, b, mode):
    index = defaultdict(list)
    for key, row, *_ in b:
        if key is not None:
            index[key].append(row)
    used = set()
    for key, i, *_ in a:
        ids = index[key]
        if mode in ("semi", "anti"):
            if bool(ids) == (mode == "semi"):
                yield i, -1
        elif ids:
            for j in ids:
                used.add(j)
                yield i, j
        elif mode in ("left", "full"):
            yield i, -1
    if mode in ("right", "full"):
        for _, j, *_ in b:
            if j not in used:
                yield -1, j


def statistics(lines, values):
    row = next(lines)
    valid = [x for x in values if x is not None]
    if not valid:
        assert row == "none", row
        return
    total = math.fsum(valid)
    expected = [len(valid), total, total / len(valid), min(valid), max(valid)]
    actual = list(map(float, row.split()))
    assert len(actual) == 5
    assert all(math.isclose(x, y, abs_tol=1e-6) for x, y in zip(actual, expected)), (row, expected)


def check(lines, a, b):
    for mode in ("inner", "left", "right", "full", "semi", "anti"):
        expected = list(pairs(a, b, mode))
        assert next(lines) == f"join {len(expected)}", mode
        for i, j in expected:
            assert next(lines) == f"{i} {j}", (mode, i, j)
    buckets = defaultdict(lambda: defaultdict(list))
    rolling = defaultdict(lambda: deque(maxlen=7))

    def advance(cutoff):
        for start in sorted(list(buckets)):
            if start + 31 <= cutoff:
                for key, values in buckets.pop(start).items():
                    assert next(lines) == f"window {key} {start} {start + 31}"
                    statistics(lines, values)

    late, progress = 0, 0
    for i, (key, _, stamp, value) in enumerate(a):
        key = key or "unknown"
        start = stamp - stamp % 31
        if start + 31 <= progress - 37:
            late += 1
        else:
            buckets[start][key].append(value)
        rolling[key].append(value)
        statistics(lines, rolling[key])
        if i % 43 == 0:
            progress = i
            advance(progress - 37)
    advance(math.inf)
    assert next(lines) == f"late {late}"
    assert late > 0
    assert next(lines, None) is None


def run(cmd):
    proc = subprocess.run(cmd, text=True, capture_output=True, timeout=90)
    assert proc.returncode == 0, (cmd, proc.returncode, proc.stderr, proc.stdout[-500:])
    return proc.stdout


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, default=ROOT / "build/sweat-stage2")
    parser.add_argument("--aarch64", action="store_true")
    parser.add_argument("--bench", action="store_true")
    opts = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="sweat-ops-") as tmp:
        app = Path(tmp)
        (app / "src").mkdir()
        (app / "sweat.json").write_text(json.dumps({
            "name": "dataframe_ops",
            "lints": {"unsafe": "forbid", "unused_must_use": "deny"},
            "dependencies": {"dataframe": {"path": str(ROOT / "packages/dataframe")}},
        }))
        (app / "src/main.swt").write_text(PROGRAM)
        files = [app / "a.csv", app / "b.csv"]
        a = rowset(files[0], 4000, 5481)
        b = rowset(files[1], 600, 3219)
        exe = app / "test"
        builds = [([], ["--features", "leak-check"]), ([], ["--release", "--strip"])]
        if opts.aarch64:
            qemu = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")
            if not qemu:
                parser.error("QEMU required with --aarch64")
            builds.append(([qemu], ["--release", "--target", "aarch64-linux"]))
        for runner, flags in builds:
            run([opts.compiler.resolve(), "build", app, "--no-cache", "--human", "-o", exe, *flags])
            command = [*runner, exe, *files]
            check(iter(run(command).splitlines()), a, b)
            result = run([*command, "bench"])
            n = len(list(pairs(a, b, "inner")))
            assert int(result.split()[2]) == n
            if opts.bench and "--strip" in flags:
                times = [list(map(int, run([*command, "bench"]).split())) for _ in range(7)]
                assert all(x[2] == n for x in times)
                print(f"Median of 7, keyed push + 256-row rolling {median(x[0] for x in times)/1e5:.0f} ns/event, "
                      f"inner join ({len(a)} × {len(b)} → {n} rows) {median(x[1] for x in times)/1e6:.3f} ms")
            assert len(result.split()) == 3
    print("Bounded streaming, late data, rolling metrics and six hash join modes passed")


if __name__ == "__main__":
    main()
