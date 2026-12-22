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

use dataframe (DataFrame, Kind, Order, Predicate, Query)
use std.env (args)
use std.io (println, eprintln)
use std.proc (exit)
use std.rt (heap_alloc_count, heap_live_count, to_int)
use std.strings (Builder)
use std.time (monotonic_ns)

fn expect_column_error[T](result: Result[T, String], expected: String) {
  match result {
    .err(message) { assert message == expected }
    .ok(_) { panic("expected column error") }
  }
}

fn check_named_reads() fails String -> Unit {
  let schema = List.from([Kind.text, Kind.integer, Kind.real, Kind.boolean, Kind.boolean])
  let csv = "key,量,rate,paid,keep\nfirst,0,0,true,true\n,,,,true\nskip,1,1,true,false\n"
  let rows = "B,4,-2,false,true\nA,3,1.25,true,true\nB,6,-1.5,true,true\nA,,0.75,,true"
  let source = DataFrame.parse_csv(csv + rows, schema)?
  let kept = source.filter_bool("keep", true)?
  let view = kept.slice(1usize, 5usize).select_columns(List.from(["rate", "paid", "key", "量"]))?
  let names = view.names()
  let before = heap_alloc_count()
  let text = view.text(names[2usize], 0usize)?
  let n = view.integer(names[3usize], 0usize)?
  let rate = view.real(names[0usize], 0usize)?
  let paid = view.boolean(names[1usize], 0usize)?
  assert text.is_none() && n.is_none() && rate.is_none() && paid.is_none()
  let label = view.text("key", 1usize)?
  let number = view.integer("量", 1usize)?
  let price = view.real("rate", 1usize)?
  let flag = view.boolean("paid", 1usize)?
  assert label.unwrap_or("") == "B" && number.unwrap_or(0) == 4
  assert price.unwrap_or(0.0) == -2.0 && !flag.unwrap_or(true)
  assert heap_alloc_count() == before

  let grouped = view.group_by("key")?
  assert grouped.keys().join(",") == "B,A"
  let sums = grouped.sum_int("量")?
  let stats = grouped.aggregate("rate")?
  assert sums[0usize].unwrap_or(0) == 10 && sums[1usize].unwrap_or(0) == 3
  let b = stats[0usize] else panic("empty B")
  let a = stats[1usize] else panic("empty A")
  assert b.sum == -3.5 && a.sum == 2.0
  expect_column_error(view.real("Rate", 5usize), "unknown column")
  expect_column_error(view.text("paid", 5usize), "wrong column type")
  expect_column_error(view.integer("量", 5usize), "row out of bounds")
  expect_column_error(view.filter_int("rate", 5, 1), "wrong column type")
  expect_column_error(grouped.sum_int("missing"), "unknown column")
  expect_column_error(grouped.sum_int("key"), "wrong column type")
  expect_column_error(grouped.aggregate("paid"), "expected numeric column")
  expect_column_error(grouped.rolling("missing", 0usize), "window must have at least one row")
}

fn check_columns() fails String -> Unit {
  let schema = List.from([Kind.text, Kind.integer, Kind.boolean])
  let csv = "name,n,paid\nfirst,1,true\nskip,2,false\n,3,true\nskip,4,false\nlast,5,true"
  let table = DataFrame.parse_csv(csv, schema)?
  let paid = table.filter_bool("paid", true)?
  var names = List.from(["n", "name"])
  let view = paid.slice(1usize, 2usize).select_columns(names)?
  names[0usize] = "paid"
  assert view.names().join(",") == "n,name" && view.len() == 2usize
  assert view.kind("paid").is_err() && table.names().join(",") == "name,n,paid"
  let gap = view.text("name", 0usize)?
  let last = view.text("name", 1usize)?
  let sums = view.group_all().sum_int("n")?
  assert gap.is_none() && last.unwrap_or("") == "last" && sums[0usize].unwrap_or(0) == 8
  // A complete range preserves the projected, noncontiguous row index.
  // Narrowing the query later must leave snapshots and prior results intact.
  var query = Query.new(view)
  let original = query
  let before = heap_alloc_count()
  let all = query.collect()
  let exact = query.take(view.len())
  let full = query.take(0xffffffffffffffffusize).slice(0usize, view.len())
  assert heap_alloc_count() == before
  var keys = exact.names()
  keys[0usize] = "changed"
  query.filter("n", Predicate.integer(5, 5))?
  let narrowed = query.take(view.len())
  assert narrowed.len() == 1usize && original.count() == 2usize
  let id = narrowed.integer("n", 0usize)?
  assert id.unwrap_or(0) == 5 && keys[0usize] == "changed"
  for copy in List.from([all, exact, full, original.collect()]) {
    assert copy.len() == 2usize && copy.names().join(",") == "n,name"
    let first = copy.integer("n", 0usize)?
    let last_id = copy.integer("n", 1usize)?
    assert first.unwrap_or(0) == 3 && last_id.unwrap_or(0) == 5
  }
  let empty = table.slice(9usize, 1usize).select_columns(names)?
  assert empty.len() == 0usize && empty.names().join(",") == "paid,name"
  let no_rows = Query.new(empty)
  assert no_rows.collect().len() == 0usize && no_rows.take(1usize).names().join(",") == "paid,name"
  let none: List[String] = List.empty()
  assert table.select_columns(none).is_err()
  assert table.select_columns(List.from(["paid", "paid"])).is_err()
  assert table.select_columns(List.from(["Paid"])).is_err()
}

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
  let before_group = heap_alloc_count()
  let grouped = frame.group_by("i")?
  // Integer labels are formatted once per group, even with repeated keys.
  assert heap_alloc_count() - before_group < 128
  assert grouped.keys().join("|") == "123" && grouped.counts()[0usize] == 8192usize
  let all = frame.group_all()
  let before_windows = heap_alloc_count()
  let windows = all.rolling("r", 32usize)?
  assert heap_alloc_count() - before_windows <= 4 && windows[0usize].len() == frame.len()
  let totals = all.sum_int("i")?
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

fn check_repeated_values() fails String -> Unit {
  let schema = List.from([Kind.text, Kind.text])
  var rows = "alpha,omega\nomega,alpha\n"
  for _ in 0..11 { rows = rows + rows }
  let data = "a,b\n" + rows
  let before = heap_alloc_count()
  let frame = DataFrame.parse_csv(data, schema)?
  assert frame.len() == 4096usize && heap_alloc_count() - before < 256
  // The columns share a lookup table, but each hit must use its own bytes.
  for i in 0usize..frame.len() {
    let a = frame.text("a", i)?
    let b = frame.text("b", i)?
    let even = i % 2usize == 0usize
    assert (a.unwrap_or("") == "alpha") == even
    assert (b.unwrap_or("") == "omega") == even
  }
  // Equal encoded bytes can share a decoded value. Equal lengths and
  // matching end bytes are insufficient, even across columns.
  var quoted = "\"a\"\"xyz\"\t\"é\"\"漢\"\r\n"
  for _ in 0..10 { quoted = quoted + quoted }
  let tsv = "α\tβ\r\n" + quoted + "\"a\"\"uyz\"\t\"a\"\"xyz\"\r\n\"\"\t\r\n"
  let prior = heap_alloc_count()
  let labels = DataFrame.parse_tsv(tsv, schema)?
  assert labels.len() == 1026usize && heap_alloc_count() - prior < 128
  let repeated = labels.text("β", 1023usize)?
  let left = labels.text("α", 1024usize)?
  let right = labels.text("β", 1024usize)?
  let blank = labels.text("α", 1025usize)?
  let absent = labels.text("β", 1025usize)?
  assert repeated.unwrap_or("") == "é\"漢"
  assert left.unwrap_or("") == "a\"uyz" && right.unwrap_or("") == "a\"xyz"
  assert blank.unwrap_or("missing") == "" && absent.is_none()
  assert DataFrame.parse_tsv(tsv + "\"a\"\"xyz\"\t\"unclosed", schema).is_err()
  var unique = Builder.new()
  unique.push_str("a,b\n")
  for i in 0..128 { unique.push_str("x{i}yz,x{i+1}yz\n") }
  unique.push_str("x0yz,\"x\"\"yz\"\n,\"\"\n")
  let mixed = DataFrame.parse_csv(unique.as_string(), schema)?
  for i in 0usize..128usize {
    let value = mixed.text("a", i)?
    assert value.unwrap_or("") == "x{i}yz"
  }
  let escaped = mixed.text("b", 128usize)?
  let missing = mixed.text("a", 129usize)?
  let empty = mixed.text("b", 129usize)?
  assert escaped.unwrap_or("") == "x\"yz" && missing.is_none() && empty.unwrap_or("missing") == ""

  // Both key types promote on the ninth distinct value, preserving
  // encounter order and all earlier counts.
  for kind in [Kind.integer, Kind.text] {
    let input = DataFrame.parse_csv("k\n8\n-7\n0\n3\n1\n6\n5\n4\n8\n\n9\n4\n-7\n9\n10", List.from([kind]))?
    let groups = input.group_by("k")?
    assert groups.keys().join(",") == "8,-7,0,3,1,6,5,4,9,10"
    let counts = groups.counts()
    for i in 0usize..counts.len() {
      let expected = if i < 2usize || i == 7usize || i == 8usize { 2usize } else { 1usize }
      assert counts[i] == expected
    }
  }
}

// Compare bounded scans to independently filtered views, including the
// transition from a short prefix to a block and a partial final block.
fn check_limits(ref query: Query, ref expected: DataFrame) fails String -> Unit {
  for limit in List.from([0usize, 1usize, 2usize, 3usize, 8usize, 63usize, 64usize, 65usize,
                         255usize, 256usize, 257usize, 513usize, 0xffffffffffffffffusize]) {
    let n = if limit < expected.len() { limit } else { expected.len() }
    let before = heap_alloc_count()
    assert query.count_up_to(limit) == n
    assert heap_alloc_count() == before
    let part = query.take(limit)
    let allocations = heap_alloc_count() - before
    assert part.len() == n
    if n == 0usize || limit == 1usize { assert allocations == 0 }
    if limit <= 256usize { assert allocations <= 1 }
    for i in 0usize..n {
      let id = part.integer("id", i)?
      let want = expected.integer("id", i)?
      assert id.unwrap_or(-1) == want.unwrap_or(-2)
    }
  }
}

fn check_slices(ref frame: DataFrame) fails String -> Unit {
  let max = 0xffffffffffffffffusize
  let unfiltered = Query.new(frame)
  let before = heap_alloc_count()
  let prefix = unfiltered.take(701usize)
  let middle = prefix.slice(5usize, max).slice(2usize, 601usize)
  let empty = middle.slice(max, max)
  assert heap_alloc_count() == before
  assert middle.len() == 601usize && empty.len() == 0usize
  assert empty.names().len() == 4usize && empty.integer("id", 0usize).is_err()
  assert middle.integer("id", 601usize).is_err()
  assert middle.slice(601usize, 1usize).len() == 0usize
  assert middle.slice(2usize, 0usize).len() == 0usize
  let initial = middle.integer("id", 0usize)?
  let final = middle.integer("id", 600usize)?
  assert initial.unwrap_or(-1) == 7 && final.unwrap_or(-1) == 607
  // A window cannot evict rows from before the slice or overflow at max width.
  let wide = middle.group_all().rolling("id", max)?
  let last = wide[0usize][600usize] else panic("no full window")
  assert last.count == 601usize && last.sum == 184507.0
  let short = middle.group_all().rolling("id", 2usize)?
  let tail = short[0usize][600usize] else panic("no trailing window")
  assert tail.count == 2usize && tail.sum == 1213.0
  // The first rule keeps exactly one block. Later rules read only its survivors.
  var block = Query.new(middle)
  block.filter("id", Predicate.integer(7, 262))?
  block.filter("tag", Predicate.missing(true))?
  let first = middle.slice(0usize, 256usize).filter_null("tag", true)?
  assert block.count() == 37usize && !block.all() && block.any()
  check_limits(block, first)?
  let missing = middle.filter_null("tag", true)?
  let allocated = heap_alloc_count()
  let sparse = missing.slice(1usize, max).slice(1usize, 43usize)
  assert heap_alloc_count() == allocated
  assert sparse.len() == 43usize && sparse.integer("id", 43usize).is_err()
  // A single run shares the input's row index, including an offset sparse view.
  let unfiltered_sparse = Query.new(sparse)
  let baseline = heap_alloc_count()
  let dense_run = middle.filter_int("id", 35, 77)?
  let sparse_run = sparse.filter_int("id", 35, 77)?
  let head = unfiltered_sparse.take(3usize)
  let whole = unfiltered_sparse.take(max)
  assert unfiltered_sparse.take(0usize).len() == 0usize
  assert heap_alloc_count() == baseline
  assert dense_run.len() == 43usize && sparse_run.len() == 7usize
  assert head.len() == 3usize && whole.len() == 43usize
  let first_dense = dense_run.integer("id", 0usize)?
  let last_sparse = sparse_run.integer("id", 6usize)?
  let last_head = head.integer("id", 2usize)?
  let last_whole = whole.integer("id", 42usize)?
  assert first_dense.unwrap_or(-1) == 35 && last_sparse.unwrap_or(-1) == 77
  assert last_head.unwrap_or(-1) == 35 && last_whole.unwrap_or(-1) == 315
  // A later match after a gap must retain all earlier matches in order.
  let paid = sparse.filter_bool("paid", true)?
  var pos = 0usize
  for key in 21..316 {
    if key % 7 == 0 && key % 11 != 0 && key % 13 != 0 {
      let value = paid.integer("id", pos)?
      assert value.unwrap_or(-1) == key
      pos += 1usize
    }
  }
  assert paid.len() == pos
  let sums = sparse.group_all().sum_int("id")?
  assert sums[0usize].unwrap_or(-1) == 43 * (21 + 315) / 2
  let windows = sparse.group_all().rolling("id", 2usize)?
  let w = windows[0usize][1usize] else panic("no window")
  let end = windows[0usize][42usize] else panic("no last window")
  assert w.sum == 49.0 && end.count == 2usize && end.sum == 623.0
  let groups = sparse.group_by("id")?
  assert groups.keys()[0usize] == "21" && groups.keys()[42usize] == "315"
  var query = Query.new(sparse)
  query.filter("id", Predicate.integer(50, 200))?
  let expected = sparse.filter_int("id", 50, 200)?
  assert expected.len() == 21usize && query.position().unwrap_or(0usize) == 5usize
  check_limits(query, expected)?
  let result = query.collect()
  for i in 0usize..result.len() {
    let id = result.integer("id", i)?
    assert id.unwrap_or(-1) == 56 + to_int(i) * 7
  }
  let original = frame.integer("id", 0usize)?
  assert original.unwrap_or(-1) == 0 && frame.len() == 777usize
}

// The original frame and text builder are gone before the query is used.
fn stored_filter() fails String -> Query {
  let csv = "id,k,keep\n0,tag,true\n1,tag,false\n2,,true\n3,tag,true\n4,x,false\n5,tag,true"
  let src = DataFrame.parse_csv(csv, List.from([Kind.integer, Kind.text, Kind.boolean]))?
  let keep = src.filter_bool("keep", true)?
  let view = keep.slice(1usize, 3usize).select_columns(List.from(["k", "id"]))?
  var key = Builder.new()
  key.push_str("tag")
  var q = Query.new(view)
  q.filter("k", Predicate.text(key.as_string()))?
  q
}

fn check_stored_filters() fails String -> Unit {
  var q = stored_filter()?
  let original = q
  assert q.filter("keep", Predicate.missing(false)).is_err()
  assert q.filter("k", Predicate.integer(-1, 2)).is_err()
  assert q.filter("id", Predicate.text("5")).is_err()
  assert q.filter("id", Predicate.integer(2, 1)).is_err()
  q.filter("id", Predicate.integer(5, 5))?
  let before = heap_alloc_count()
  assert original.count() == 2usize && original.any() && !original.all()
  assert original.position().unwrap_or(0usize) == 1usize
  assert q.count() == 1usize && q.position().unwrap_or(0usize) == 2usize
  assert q.any() && !q.all()
  let first = original.take(1usize)
  let last = q.take(1usize)
  assert heap_alloc_count() == before
  let a = first.integer("id", 0usize)?
  let b = last.integer("id", 0usize)?
  assert a.unwrap_or(-1) == 3 && b.unwrap_or(-1) == 5

  // Nulls never match, including when an interval spans all signed values.
  let limits = DataFrame.parse_csv("id,n\n1,-9223372036854775808\n2,-1\n3,\n4,0\n5,1\n6,9223372036854775807",
    List.from([Kind.integer, Kind.integer]))?
  let bounds = [-9223372036854775807 - 1, -1, 0, 1, 9223372036854775807]
  for low in bounds {
    for high in bounds {
      if low > high { continue }
      var range = Query.new(limits)
      range.filter("n", Predicate.integer(low, high))?
      let expected = limits.filter_int("n", low, high)?
      check_limits(range, expected)?
      var count = 0usize
      for value in bounds {
        if value >= low && value <= high { count += 1usize }
      }
      assert range.count() == count && range.any() && !range.all()
    }
  }
}

// A dense slice starts after a null and ends just before another.
// A 65-row prefix lies before the only null in the view.
fn check_valid_prefix() fails String -> Unit {
  var csv = Builder.new()
  csv.push_str("id,k\n")
  for i in 0..132 {
    let k = if i == 0 || i == 67 || i == 131 { "" } else { "v" }
    csv.push_str("{i},{k}\n")
  }
  let source = DataFrame.parse_csv(csv.as_string(), List.from([Kind.integer, Kind.text]))?
  let view = source.slice(1usize, 130usize)
  var values = Query.new(view)
  values.filter("k", Predicate.missing(false))?
  var gaps = Query.new(view)
  gaps.filter("k", Predicate.missing(true))?
  let before = heap_alloc_count()
  assert values.count() == 129usize && gaps.count() == 1usize
  assert values.count_up_to(65usize) == 65usize && gaps.count_up_to(65usize) == 1usize
  let first = values.take(65usize)
  assert first.len() == 65usize && heap_alloc_count() == before
  let last = first.integer("id", 64usize)?
  let crossed = values.take(67usize).integer("id", 66usize)?
  let gap = gaps.take(65usize).integer("id", 0usize)?
  assert last.unwrap_or(-1) == 65 && crossed.unwrap_or(-1) == 68 && gap.unwrap_or(-1) == 67
}

fn check_query_blocks() fails String -> Unit {
  var csv = Builder.new()
  csv.push_str("id,tag,x,paid\n")
  for i in 0..777 {
    let tag = if i % 7 == 0 { "" } else if i % 2 == 0 { "ok" } else { "skip" }
    let x = if i % 5 == 0 { "" } else if i % 3 == 0 { "1.0" } else { "-1.0" }
    let paid = if i % 11 == 0 { "" } else if i % 13 == 0 { "false" } else { "true" }
    csv.push_str("{i},{tag},{x},{paid}\n")
  }
  let schema: List[Kind] = List.from([Kind.integer, Kind.text, Kind.real, Kind.boolean])
  let frame = DataFrame.parse_csv(csv.as_string(), schema)?
  check_slices(frame)?
  let before_direct = heap_alloc_count()
  let all = frame.filter_int("id", 0, 776)?
  let none = frame.filter_null("id", true)?
  assert heap_alloc_count() == before_direct && all.len() == frame.len() && none.len() == 0usize
  var empty = Query.new(none)
  empty.filter("paid", Predicate.boolean(true))?
  assert empty.count() == 0usize && !empty.any() && empty.all()
  assert empty.position().is_none()
  check_limits(empty, none)?
  empty.filter("id", Predicate.missing(false))?
  assert !empty.any() && empty.all()
  // Searching for a present value must stop at the end of the slice.
  let gaps = DataFrame.parse_csv("id,k\n0,x\n1,\n2,\n3,\n4,\n5,\n6,\n7,\n8,\n9,x", List.from([Kind.integer, Kind.text]))?
  for n in [8usize, 9usize] {
    var absent_only = Query.new(gaps.slice(1usize, n))
    absent_only.filter("k", Predicate.missing(true))?
    let checked = heap_alloc_count()
    assert absent_only.all() == (n == 8usize)
    assert heap_alloc_count() == checked
  }
  var boolean = Query.new(frame)
  boolean.filter("paid", Predicate.boolean(true))?
  let paid = frame.filter_bool("paid", true)?
  check_limits(boolean, paid)?
  assert boolean.position().unwrap_or(0usize) == 1usize
  var text = Query.new(paid)
  text.filter("tag", Predicate.text("ok"))?
  let tags = paid.filter_text("tag", "ok")?
  check_limits(text, tags)?
  assert text.position().unwrap_or(0usize) == 1usize
  var real = Query.new(paid)
  real.filter("x", Predicate.real(0.0, 1.0))?
  let positive = paid.filter_real("x", 0.0, 1.0)?
  check_limits(real, positive)?
  assert real.position().unwrap_or(0usize) == 2usize
  var nulls = Query.new(frame)
  nulls.filter("tag", Predicate.missing(true))?
  let absent = frame.filter_null("tag", true)?
  check_limits(nulls, absent)?
  assert nulls.position().unwrap_or(1usize) == 0usize
  var prefix = Query.new(frame)
  check_limits(prefix, frame)?
  assert prefix.position().unwrap_or(1usize) == 0usize
  assert prefix.count() == frame.len() && prefix.any() && prefix.all()
  prefix.filter("id", Predicate.missing(false))?
  let before = heap_alloc_count()
  let same = prefix.collect()
  assert prefix.count() == frame.len() && prefix.any() && prefix.all()
  assert heap_alloc_count() == before && same.len() == frame.len()
  // First rejection after two complete batches. The remaining batch is empty.
  prefix.filter("id", Predicate.integer(0, 513))?
  let first = prefix.collect()
  let direct = frame.filter_int("id", 0, 513)?
  assert first.len() == 514usize && direct.len() == first.len()
  assert prefix.count() == first.len() && prefix.any() && !prefix.all()
  for limit in List.from([0usize, 1usize, 2usize, 3usize, 255usize, 256usize, 257usize, 512usize, 513usize, 514usize, 515usize, 900usize]) {
    let part = prefix.take(limit)
    let expected = if limit < first.len() { limit } else { first.len() }
    assert part.len() == expected
    if expected != 0usize {
      let last = part.integer("id", expected - 1usize)?
      assert last.unwrap_or(-1) == to_int(expected) - 1
    }
  }
  // A contiguous view need not start at row zero. Only the last row matches.
  let tail = frame.filter_int("id", 259, 776)?
  var late = Query.new(tail)
  late.filter("id", Predicate.integer(776, 776))?
  let before_find = heap_alloc_count()
  assert late.position().unwrap_or(0usize) == 517usize
  assert heap_alloc_count() == before_find
  let last = late.take(1usize).integer("id", 0usize)?
  assert last.unwrap_or(-1) == 776 && late.count() == 1usize && late.any() && !late.all()
  assert late.take(2usize).len() == 1usize
  let final_row = tail.filter_int("id", 776, 776)?
  check_limits(late, final_row)?
  // The final requested row comes after a complete matching block and a gap.
  var ids = Builder.new()
  ids.push_str("id,ok\n")
  for i in 0..520 {
    let ok = i < 256 || i >= 518
    ids.push_str("{i},{ok}\n")
  }
  let source = DataFrame.parse_csv(ids.as_string(), List.from([Kind.integer, Kind.boolean]))?
  var bounded = Query.new(source)
  bounded.filter("ok", Predicate.boolean(true))?
  let keep = source.filter_bool("ok", true)?
  check_limits(bounded, keep)?
  let before_limit = heap_alloc_count()
  let limited = bounded.take(257usize)
  assert heap_alloc_count() - before_limit == 1
  let final_id = limited.integer("id", 256usize)?
  assert limited.len() == 257usize && final_id.unwrap_or(-1) == 518
  assert bounded.count() == 258usize && bounded.take(259usize).len() == 258usize
  for i in 0usize..first.len() {
    let id = first.integer("id", i)?
    let direct_id = direct.integer("id", i)?
    assert id.unwrap_or(-1) == to_int(i) && direct_id.unwrap_or(-1) == to_int(i)
  }
  // A filtered view has gaps in its underlying row numbers.
  let view = frame.filter_null("tag", false)?
  // The last row decides each reduction. Cross the first short block and
  // the following full blocks in a sparse view with a nonzero offset.
  for n in [4usize, 5usize, 68usize, 69usize, 260usize, 261usize, 324usize, 325usize] {
    let part = view.slice(3usize, n)
    let last_id = part.integer("id", n - 1usize)?
    let key = last_id.unwrap_or(-1)
    var hit = Query.new(part)
    hit.filter("tag", Predicate.missing(false))?
    hit.filter("id", Predicate.integer(key, key))?
    var through = Query.new(part)
    through.filter("tag", Predicate.missing(false))?
    through.filter("id", Predicate.integer(0, key))?
    let initial = heap_alloc_count()
    assert hit.any() && !hit.all() && hit.position().unwrap_or(n) == n - 1usize
    assert through.any() && through.all()
    assert heap_alloc_count() == initial
    through.filter("id", Predicate.integer(0, key - 1))?
    let before_reject = heap_alloc_count()
    assert !through.all() && through.count() == n - 1usize
    assert heap_alloc_count() == before_reject
  }
  var plan = Query.new(view)
  plan.filter("paid", Predicate.missing(false))?
  plan.filter("paid", Predicate.boolean(true))?
  plan.filter("tag", Predicate.text("ok"))?
  plan.filter("id", Predicate.integer(20, 776))?
  plan.filter("x", Predicate.real(0.0, 1.0))?
  let selected = plan.collect()
  check_limits(plan, selected)?
  let early = plan.take(8usize)
  assert early.len() == 8usize
  var n = 0usize
  for i in 20..777 {
    if i % 7 == 0 || i % 2 != 0 || i % 11 == 0 || i % 13 == 0 || i % 5 == 0 || i % 3 != 0 { continue }
    let id = selected.integer("id", n)?
    assert id.unwrap_or(-1) == i
    if n < early.len() {
      let copy = early.integer("id", n)?
      assert copy.unwrap_or(-1) == i
    }
    n += 1usize
  }
  assert selected.len() == n
  let reductions = heap_alloc_count()
  assert plan.count() == n && plan.any() && !plan.all()
  // id 24 is the first hit. The input view excluded ids 0, 7, 14 and 21.
  assert plan.position().unwrap_or(0usize) == 20usize
  assert heap_alloc_count() == reductions
  plan.filter("x", Predicate.missing(true))?
  assert plan.collect().len() == 0usize && plan.take(1usize).len() == 0usize
  assert plan.count() == 0usize && !plan.any() && !plan.all()
  assert plan.position().is_none()
  check_limits(plan, none)?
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

fn check_field_limits() fails String -> Unit {
  let schema = List.from([Kind.text])
  let full = String.from_bytes(Bytes.filled(1048576usize, 97u8))
  let csv = DataFrame.parse_csv("column\n" + full + "\r\n", schema)?
  let value = csv.text("column", 0usize)?
  assert value.unwrap_or("") == full
  let quoted = DataFrame.parse_tsv("column\n\"" + full + "\"", schema)?
  let label = quoted.text("column", 0usize)?
  assert label.unwrap_or("") == full
  assert DataFrame.parse_csv("column\n" + full + "a", schema).is_err()
  assert DataFrame.parse_tsv("column\n\"" + full + "a\"", schema).is_err()
  // The final multibyte character crosses the byte limit at end of input.
  assert DataFrame.parse_csv("column\n" + full.slice(1usize, full.len()) + "é", schema).is_err()
}

fn check_dashboard_rows() fails String -> Unit {
  let schema = List.from([Kind.text, Kind.real])
  let full = DataFrame.parse_csv("k,x\nB,4\nA,-1\nB,3\nA,1\nB,2", schema)?
  let all = full.group_all()
  let first = all.dashboard("x", "All", "")?
  let second = all.dashboard("x", "All", "")?
  assert first.page() == second.page()
  let x = full.real("x", 0usize)?
  let y = full.real("x", 1usize)?
  assert x.unwrap_or(0.0) == 4.0 && y.unwrap_or(0.0) == -1.0
  let groups = full.group_by("k")?
  let expected = groups.dashboard("x", "Groups", "")?
  let sparse = DataFrame.parse_csv("k,x\nA,9\nB,4\nA,-1\nB,3\nA,\nA,1\nB,2\nB,9", schema)?
  let middle = sparse.slice(1usize, 6usize).group_by("k")?
  let actual = middle.dashboard("x", "Groups", "")?
  assert actual.page() == expected.page()
}

fn check_ordering() fails String -> Unit {
  let schema = List.from([Kind.integer, Kind.text, Kind.integer, Kind.real, Kind.boolean])
  let frame = DataFrame.parse_csv("id,k,n,x,b\n0,b,2,-0.0,true\n1,a,1,0.0,\n2,a,1,0.0,false\n3,\"\",2,1.5,true\n4,\"\",1,-1.5,\n5,,,,true\n6,a,2,1.5,false\n7,b,1,0.5,true\n8,a,1,0.0,false", schema)?
  let keys = List.from([Order.ascending("k"), Order.descending("n"), Order.ascending("x"), Order.descending("b")])
  let ordered = frame.order_by(keys)?
  let expected = List.from([3, 4, 6, 2, 8, 1, 0, 7, 5])
  assert ordered.len() == expected.len() && ordered.names().join(",") == "id,k,n,x,b"
  for i in 0usize..expected.len() {
    assert ordered.integer("id", i)?.unwrap_or(-1) == expected[i]
  }
  let desc = frame.order_by(List.from([Order.descending("k")]))?
  let desc_expected = List.from([0, 7, 1, 2, 6, 8, 3, 4, 5])
  for i in 0usize..desc_expected.len() {
    assert desc.integer("id", i)?.unwrap_or(-1) == desc_expected[i]
  }
  let by_real = frame.order_by(List.from([Order.ascending("x")]))?
  let real_expected = List.from([4, 0, 1, 2, 8, 7, 3, 6, 5])
  for i in 0usize..real_expected.len() {
    assert by_real.integer("id", i)?.unwrap_or(-1) == real_expected[i]
  }
  let by_bool = frame.order_by(List.from([Order.descending("b")]))?
  let bool_expected = List.from([0, 3, 5, 7, 2, 6, 8, 1, 4])
  for i in 0usize..bool_expected.len() {
    assert by_bool.integer("id", i)?.unwrap_or(-1) == bool_expected[i]
  }
  // Gapped view keeps duplicates and input order among equal keys.
  let view = frame.filter_null("b", false)?
  let view_ordered = view.order_by(List.from([Order.ascending("k"), Order.descending("n")]))?
  let view_expected = List.from([3, 6, 2, 8, 0, 7, 5])
  for i in 0usize..view_expected.len() {
    assert view_ordered.integer("id", i)?.unwrap_or(-1) == view_expected[i]
  }
  // Projection before ordering keeps names and row order.
  let projected = frame.select_columns(List.from(["id", "k", "n"]))?.order_by(List.from([Order.ascending("k"), Order.descending("n")]))?
  assert projected.names().join(",") == "id,k,n"
  let projected_expected = List.from([3, 4, 6, 1, 2, 8, 0, 7, 5])
  for i in 0usize..projected_expected.len() {
    assert projected.integer("id", i)?.unwrap_or(-1) == projected_expected[i]
  }
  // Errors, empty keys and empty frames.
  assert frame.order_by(List.from([Order.ascending("missing")])).is_err()
  assert frame.order_by(List.from([Order.ascending("k"), Order.descending("missing")])).is_err()
  let empty_keys: List[Order] = List.empty()
  let before_empty = heap_alloc_count()
  let same = frame.order_by(empty_keys)?
  assert heap_alloc_count() == before_empty && same.len() == frame.len()
  let empty = frame.slice(9usize, 1usize)
  assert empty.order_by(List.from([Order.ascending("missing")])).is_err()
  let empty_ordered = empty.order_by(List.from([Order.ascending("k")]))?
  assert empty_ordered.len() == 0usize
  // Constant index allocation budget proves no per-comparison heap work.
  let alloc_keys = List.from([Order.ascending("k"), Order.descending("n")])
  var budget = 0u64
  for count in [2usize, 1000usize] {
    var csv = Builder.new()
    csv.push_str("id,k,n\n")
    for i in 0usize..count {
      let k = if i % 3usize == 0usize { "b" } else if i % 3usize == 1usize { "a" } else { "\"\"" }
      csv.push_str("{i},{k},{i % 17usize}\n")
    }
    let table = DataFrame.parse_csv(csv.as_string(), List.from([Kind.integer, Kind.text, Kind.integer]))?
    let before = heap_alloc_count()
    let sorted = table.order_by(alloc_keys)?
    let allocations = heap_alloc_count() - before
    assert sorted.len() == count && allocations <= 6
    if count == 2usize { budget = allocations } else { assert allocations == budget }
  }
}

fn checks() fails String -> Unit {
  check_dashboard_rows()?
  check_ordering()?
  check_columns()?
  check_named_reads()?
  check_scalars()?
  check_repeated_values()?
  check_stored_filters()?
  check_valid_prefix()?
  check_query_blocks()?
  check_exponents()?
  check_field_limits()?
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
  // Column lookup and type checks precede row bounds checks.
  match frame.boolean("absent", 6usize) {
    .err(msg) { assert msg == "unknown column" }
    .ok(_) { panic("unknown column accepted") }
  }
  match frame.integer("name", 6usize) {
    .err(msg) { assert msg == "wrong column type" }
    .ok(_) { panic("wrong column type accepted") }
  }
  match frame.real("net", 6usize) {
    .err(msg) { assert msg == "row out of bounds" }
    .ok(_) { panic("row past end accepted") }
  }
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
  assert big.group_all().rolling("x", 1usize).is_err()
  let small = DataFrame.parse_csv("x\n-9223372036854775808\n-1", ints)?
  assert small.group_all().sum_int("x").is_err()
  let extremes = DataFrame.parse_csv("x\n-9223372036854775808\n\n+000\n9223372036854775807\n-0\n-9223372036854775808", ints)?
  let by_number = extremes.group_by("x")?
  assert by_number.keys().join("|") == "-9223372036854775808|0|9223372036854775807"
  let counts = by_number.counts()
  assert counts[0usize] == 2usize && counts[1usize] == 2usize && counts[2usize] == 1usize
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
  assert huge.group_all().rolling("x", 2usize).is_err()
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
  let read_start = monotonic_ns()
  var sum = 0
  for i in 0usize..frame.len() {
    let value = frame.integer("n", i)?
    sum += value.unwrap_or(0)
  }
  let read_ns = monotonic_ns() - read_start
  assert sum == 14183875000
  let before_group = heap_alloc_count()
  let group_start = monotonic_ns()
  let grouped = frame.group_by("n")?
  let group_elapsed = monotonic_ns() - group_start
  let allocations = heap_alloc_count() - before_group
  assert grouped.keys().join("|") == "123456|-10000|10|5"
  for n in grouped.counts() { assert n == 125000usize }
  var plan = Query.new(frame)
  plan.filter("paid", Predicate.boolean(true))?
  plan.filter("n", Predicate.integer(0, 200000))?
  plan.filter("region", Predicate.text("North"))?
  let before_query = heap_alloc_count()
  let query_start = monotonic_ns()
  let selected = plan.collect()
  let query_ns = monotonic_ns() - query_start
  let query_allocs = heap_alloc_count() - before_query
  let selected_total = selected.group_all().sum_int("n")?
  assert selected.len() == 125000usize && selected_total[0usize].unwrap_or(0) == 15432000000
  let all = frame.group_all()
  let before_roll = heap_alloc_count()
  let roll_start = monotonic_ns()
  let windows = all.rolling("x", 32usize)?
  let roll_ns = monotonic_ns() - roll_start
  let roll_allocs = heap_alloc_count() - before_roll
  let last = windows[0usize][499999usize] else panic("missing window")
  assert windows[0usize].len() == 500000usize && last.count == 32usize && last.sum == -132.0
  let total = frame.group_all().sum_int("n")?
  let num = frame.group_all().aggregate("x")?
  let stats = num[0usize] else panic("missing")
  let paid = frame.filter_bool("paid", true)?
  let first = frame.text("region", 0usize)?
  assert frame.len() == 500000usize && first.unwrap_or("") == "North"
  assert total[0usize].unwrap_or(0) == 14183875000 && stats.sum == -2062500.0 && paid.len() == 375000usize
  println("{elapsed} {group_elapsed} {allocations} {query_ns} {query_allocs} {roll_ns} {roll_allocs} {read_ns}")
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
    timings = [list(map(int, subprocess.check_output([exe, 'bench', sample], timeout=30).split()))
               for _ in range(12)]
    parse_ns, group_ns, allocations, query_ns, query_allocs, roll_ns, roll_allocs, read_ns = (
        map(statistics.median, zip(*timings[2:])))
    elapsed = parse_ns / 1e9
    print(f'500,000 mixed CSV rows, median read and parse {elapsed * 1e3:.2f} ms, '
          f'{500000 / elapsed:,.0f} rows/s')
    print(f'500,000 integer reads by column name, median {read_ns / 1e6:.2f} ms')
    print(f'Grouping 500,000 rows by four integer keys, median {group_ns / 1e6:.2f} ms, '
          f'{allocations:,.0f} allocations')
    print(f'Three filters selecting 125,000 rows, median {query_ns / 1e6:.2f} ms, '
          f'{query_allocs:,.0f} allocations')
    print(f'500,000 rolling windows of width 32, median {roll_ns / 1e6:.2f} ms, '
          f'{roll_allocs:,.0f} allocations')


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
