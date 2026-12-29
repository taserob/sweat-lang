#!/usr/bin/env python3
"""Correctness and optional local throughput comparisons for std.io on Linux."""
import argparse
import fcntl
import json
import os
from pathlib import Path
import random
import re
import select
import shutil
from statistics import median
import subprocess
import tempfile
from time import perf_counter

ROOT = Path(__file__).resolve().parents[1]

CHECK = r'''
@forbid(unsafe)
module io_throughput

use std.io (BufReader, BufWriter, StackBufWriter, STACK_WRITER_CAP, read_vectored, write_vectored)
use std.rt (heap_alloc_count, heap_live_count, zeroed_bytes)

fn numbers() io fails IoError {
  for cap in [0usize, 1usize, 2usize, 7usize, 19usize, 20usize, 21usize, 4096usize] {
    var w = BufWriter.with_capacity(1, cap)
    let before = heap_alloc_count()
    for n in [Int.min, -100, -9, 0, 9, 10, 100, Int.max] {
      w.write_int(n)?
      w.write("=")?
      w.write_int_line(n)?
    }
    for n in [0u64, 99u64, 4294967296u64, 9223372036854775808u64, U64.max] {
      w.write_u64(n)?
      w.write("=")?
      w.write_u64_line(n)?
    }
    // Exercise every two-digit suffix, including embedded zeroes.
    for n in 100..200 { w.write_int_line(n)? }
    w.flush()?
    assert heap_alloc_count() == before
  }
  var w = BufWriter.with_capacity(1, 20usize)
  w.write_int(Int.min)?
  assert w.buffered() == 20usize
  w.flush()?
  w.write("|")?
  var other = w
  other.write_int(-42)?
  w.write_u64(17u64)?
  other.flush()?
  w.close()?
  assert w.write_int(0).is_err() && w.write_u64_line(0u64).is_err()
  // Filling a fixed buffer, copying it, appending and flushing need no heap.
  let before = heap_alloc_count()
  var local = StackBufWriter.new(1)
  for _ in 0usize..(STACK_WRITER_CAP - 21usize) { local.write("a")? }
  local.write_int_line(Int.min)?
  assert local.buffered() == STACK_WRITER_CAP
  local.write_int(1)?
  assert local.buffered() == 1usize
  var copy = local
  copy.write_u64_line(U64.max)?
  copy.flush()?
  local.write_u64(42u64)?
  local.write_line("!")?
  local.close()?
  assert local.write_int(1).is_err()
  assert heap_alloc_count() == before
  let over = "b".repeat(STACK_WRITER_CAP + 1usize)
  copy.write(over)?
  assert copy.buffered() == 0usize
  copy.write_prefix("xyz".as_bytes(), 2usize)?
  copy.close()?
  // Reserve both sides of every decimal width change. A number that
  // fits exactly stays pending, while one extra byte must flush first.
  var edge = StackBufWriter.new(1)
  var scale = 1
  for i in 0..19 {
    for n in [scale - 1, scale, -scale, -scale + 1] {
      let need = String.from_int(n).len() + 1usize
      for extra in 0usize..2usize {
        edge.write(".".repeat(STACK_WRITER_CAP - need + extra))?
        edge.write_int_line(n)?
        if extra == 0usize { assert edge.buffered() == STACK_WRITER_CAP }
        else { assert edge.buffered() == need }
        edge.flush()?
      }
    }
    if i != 18 { scale *= 10 }
  }
  for n in [0u64, 9u64, 10u64, 99u64, 100u64, 99999999u64, 100000000u64,
            9999999999999999999u64, 10000000000000000000u64, U64.max] {
    let plain = String.from_u64(n).len()
    for extra in 0usize..2usize {
      edge.write(".".repeat(STACK_WRITER_CAP - plain - 1usize + extra))?
      edge.write_u64_line(n)?
      if extra == 0usize { assert edge.buffered() == STACK_WRITER_CAP }
      else { assert edge.buffered() == plain + 1usize }
      edge.flush()?
    }
    for extra in 0usize..2usize {
      edge.write(".".repeat(STACK_WRITER_CAP - plain + extra))?
      edge.write_u64(n)?
      if extra == 0usize { assert edge.buffered() == STACK_WRITER_CAP }
      else { assert edge.buffered() == plain }
      edge.flush()?
    }
  }
  for fd in [Int.min, -1, 2147483648, Int.max] {
    var bad = StackBufWriter.new(fd)
    assert bad.write_int(0).is_err() && bad.buffered() == 0usize
    assert bad.write_int_line(0).is_err() && bad.buffered() == 0usize
    assert bad.write_u64(0u64).is_err() && bad.buffered() == 0usize
    assert bad.write_u64_line(0u64).is_err() && bad.buffered() == 0usize
    assert bad.write("x").is_err()
  }
}

fn run() io fails IoError -> Unit {
  // The outer list and its repeated elements both require detachment.
  var parts: List[Bytes] = List.empty()
  let shared = "???".as_bytes()
  parts.push(Bytes.empty())
  parts.push(shared)
  parts.push(Bytes.empty())
  parts.push(shared)
  let snapshot = parts
  assert read_vectored(0, inout parts, 1usize)? == 5usize
  assert parts[1].as_string() == "?ab" && parts[3].as_string() == "cde"
  assert snapshot[1].as_string() == "???" && snapshot[3].as_string() == "???"
  assert shared.as_string() == "???"
  assert write_vectored(1, parts, 2usize)? == 4usize
  assert read_vectored(0, inout parts, 6usize)? == 0usize
  assert write_vectored(1, parts, 6usize)? == 0usize
  match read_vectored(0, inout parts, 7usize) {
    .err(e) { assert e.code == 22 }
    .ok(_) { assert false }
  }
  match write_vectored(-1, parts, 0usize) {
    .err(e) { assert e.code == 9 }
    .ok(_) { assert false }
  }
  // Two full batches, one partial batch and many empty vectors.
  var batch: List[Bytes] = List.empty()
  for _ in 0..131 {
    batch.push(Bytes.empty())
    batch.push(zeroed_bytes(2usize))
  }
  var pos = 0usize
  while pos < 262usize {
    let n = read_vectored(0, inout batch, pos)?
    assert n > 0usize && n <= 128usize
    assert write_vectored(1, batch, pos)? == n
    pos += n
  }

  // Buffered bytes must be served before reading from the descriptor.
  var r = BufReader.with_capacity(0, 5usize)
  var w = BufWriter.with_capacity(1, 12usize)
  assert (inout r).read_bytes(1usize)?.as_string() == "1"
  var old = r
  var dst = "xxxxxxxx".as_bytes()
  let saved = dst
  var empty: Bytes = Bytes.empty()
  assert (inout r).read_into(inout empty)? == 0usize
  let got = (inout r).read_into(inout dst)?
  assert got == 4usize && dst.as_string() == "2345xxxx"
  assert saved.as_string() == "xxxxxxxx"
  (inout w).write_prefix(dst, got)?
  match (inout w).write_prefix(dst, 9usize) {
    .err(e) { assert e.code == 22 }
    .ok(_) { assert false }
  }
  var other = w
  (inout other).write("Y")?
  (inout w).write("X")?
  (inout other).flush()?
  (inout w).flush()?
  assert (inout r).read_line()?.unwrap_or("no") == "abc"
  assert (inout old).read_into(inout dst)? == 4usize
  assert dst.as_string() == "2345xxxx"
  assert (inout r).read_line()?.unwrap_or("no") == ""
  let line = (inout r).read_line()?.unwrap_or("no")
  assert line.len() == 65535usize && line.starts_with("left") && line.ends_with("right")
  let long = (inout r).read_bytes(65537usize)?
  assert long.len() == 65537usize
  (inout w).write_bytes(long)?
  assert (inout r).read_bytes(0xffffffffffffffffusize)?.as_string() == "last"
  assert (inout r).read_into(inout dst)? == 0usize
  assert (inout r).read_all()? == ""
  assert (inout r).read_line()?.is_none()
  assert read_vectored(0, inout parts, 0usize)? == 0usize
  var bad = BufReader.new(-1)
  match (inout bad).read_into(inout dst) {
    .err(e) { assert e.code == 9 }
    .ok(_) { assert false }
  }
  numbers()?
}
fn main() io -> Unit {
  match run() { .ok(_) {} .err(e) { panic(e.message) } }
  assert heap_live_count() == 0
}
'''

# The parent sets stdout to a nonblocking pipe holding exactly half the payload.
# Wait for its acknowledgement between writes to force the short write path.
PARTIAL = r'''
@forbid(unsafe)
module io_partial
use std.io (BufReader, BufWriter, StackBufWriter, STACK_WRITER_CAP, write_vectored, read_vectored, eprintln)
use std.rt (heap_live_count, zeroed_bytes)

fn run() io fails IoError -> Unit {
  var r = BufReader.new(0)
  var w = BufWriter.with_capacity(1, 8192usize)
  var bytes = zeroed_bytes(8192usize)
  bytes[0usize] = 65u8
  bytes[4096usize] = 66u8
  (inout w).write_bytes(bytes)?
  match (inout w).flush() {
    .err(e) { assert e.code == 11 }
    .ok(_) { assert false }
  }
  assert w.buffered() == 4096usize
  match w.write_int_line(Int.min) {
    .err(e) { assert e.code == 11 && w.buffered() == 4096usize }
    .ok(_) { assert false }
  }
  var local = StackBufWriter.new(1)
  local.write(".".repeat(STACK_WRITER_CAP - 5usize))?
  local.write_int_line(-999)?
  match local.write_int_line(Int.min) {
    .err(e) { assert e.code == 11 && local.buffered() == STACK_WRITER_CAP }
    .ok(_) { assert false }
  }
  eprintln("ready")
  var ack = zeroed_bytes(4usize)
  assert (inout r).read_into(inout ack)? == 1usize
  assert ack[0usize] == 43u8 && ack[1usize] == 0u8
  (inout w).flush()?
  assert w.buffered() == 0usize
  eprintln("ready")
  assert (inout r).read_bytes(1usize)?.len() == 1usize
  var parts: List[Bytes] = List.empty()
  parts.push(bytes)
  let first = write_vectored(1, parts, 0usize)?
  assert first == 4096usize
  match write_vectored(1, parts, first) {
    .err(e) { assert e.code == 11 }
    .ok(_) { assert false }
  }
  eprintln("ready")
  var incoming: List[Bytes] = List.empty()
  incoming.push(ack)
  assert read_vectored(0, inout incoming, 1usize)? == 1usize
  assert incoming[0][1usize] == 43u8 && incoming[0][2usize] == 0u8
  assert ack[1usize] == 0u8
  assert write_vectored(1, parts, first)? == 4096usize
  eprintln("ready")
  assert r.read_bytes(1usize)?.len() == 1usize
  local.write_int_line(Int.min)?
  assert local.buffered() == 21usize
  local.flush()?
  assert local.buffered() == 0usize
}
fn main() io -> Unit {
  match run() { .ok(_) {} .err(e) { panic(e.message) } }
  assert heap_live_count() == 0
}
'''


STREAM = r'''
@forbid(unsafe)
module io_stream
use std.io (BufReader, BufWriter)
use std.rt (heap_live_count, zeroed_bytes)
fn run() io fails IoError -> Unit {
  var r = BufReader.new(0)
  var w = BufWriter.new(1)
  let first = (inout r).read_bytes(4096usize)?
  (inout w).write_bytes(first)?
  var next = zeroed_bytes(4096usize)
  let n = (inout r).read_into(inout next)?
  (inout w).write_prefix(next, n)?
  let rest = (inout r).read_all()?
  (inout w).write(rest)?
  (inout w).flush()?
}
fn main() io -> Unit {
  match run() { .ok(_) {} .err(e) { panic(e.message) } }
  assert heap_live_count() == 0
}
'''


LINE_LIMITS = r'''
@forbid(unsafe)
module line_limits
use std.io (BufReader, println)
use std.rt (heap_live_count)
fn run() io fails IoError -> Unit {
  var cfg = BufReader.with_capacity(0, 1usize)
  let dims = (inout cfg).read_bytes(2usize)?
  let limit = std.rt.to_usize(dims[0usize])
  var r = BufReader.with_capacity(0, std.rt.to_usize(dims[1usize]))
  loop {
    match (inout r).read_line_bounded(limit) {
      .ok(line) {
        let s = line else { break }
        println("+" + s)
      }
      .err(e) {
        assert e.code == 27
        println("-")
        (inout r).skip_line()?
      }
    }
  }
}
fn main() io {
  match run() { .ok(_) {} .err(e) { panic(e.message) } }
  assert heap_live_count() == 0
}
'''


BOUNDS = r'''
@forbid(unsafe)
module io_limits
use std.fs (read_bounded, read_to_string, read_dir, write_string, atomic_write, atomic_write_bytes,
            remove_file, mkdir_all, exists, file_size, walk_dir)
use std.io (BufReader, BufWriter)
use std.rt (heap_alloc_count, heap_live_count)

fn check_files() io fails IoError -> Unit {
  let bad = "input.bin" + String.from_byte(0u8) + ".invalid"
  let original = read_to_string("input.bin")?
  match read_bounded("input.bin", 0usize) {
    .ok(_) { panic("zero limit accepted input") }
    .err(e) { assert e.code == 27 }
  }
  write_string("empty", "")?
  assert read_bounded("empty", 0usize)? == ""
  for n in [1usize, 4095usize, 4096usize, 4097usize, 8192usize, 65537usize] {
    let payload = original.slice(0usize, n)
    write_string("sample", payload)?
    assert read_bounded("sample", n)? == payload
    assert read_bounded("sample", n + 1usize)? == payload
    assert read_bounded("sample", n - 1usize).is_err()
    assert read_to_string("sample")? == payload
  }
  // Check both sides of the short-block compaction boundary. A mostly
  // full direct read can return the original allocation, including at EOF.
  for n in [0usize, 1usize, 2048usize, 2049usize, 4095usize, 4096usize] {
    let payload = original.slice(0usize, n)
    write_string("sample", payload)?
    var r = BufReader.open("sample")?
    let before = heap_alloc_count()
    let block = r.read_bytes(4096usize)?
    if n > 2048usize { assert heap_alloc_count() == before + 1u64 }
    assert block.len() == n && block.as_string() == payload
    assert r.read_bytes(4096usize)?.is_empty()
    r.close()
    var changed = block
    changed.push(90u8)
    assert changed[n] == 90u8 && block.as_string() == payload
  }
  match read_to_string(bad) {
    .ok(_) { panic("accepted NUL") }
    .err(e) { assert e.code == 22 }
  }
  assert read_bounded(bad, original.len()).is_err()
  assert write_string(bad, "").is_err()
  assert atomic_write(bad, "bad").is_err()
  assert atomic_write_bytes(bad, "bad".as_bytes()).is_err()
  assert file_size(bad).is_err()
  assert remove_file(bad).is_err()
  assert BufReader.open(bad).is_err()
  assert BufWriter.create(bad).is_err()
  assert read_to_string("input.bin")? == original
  assert mkdir_all("absent/child" + String.from_byte(0u8)).is_err()
  assert !exists("absent")
  assert walk_dir("." + String.from_byte(0u8)).is_err()
}

fn check_close() io fails IoError -> Unit {
  let initial = read_dir("/proc/self/fd")?.len()
  for _ in 0..8 {
    var reader = BufReader.open("input.bin")?
    let _ = (inout reader).read_bytes(1usize)?
    (inout reader).close()
    var writer = BufWriter.create("sample")?
    (inout reader).close()
    assert (inout reader).read_line().is_err()
    (inout writer).write("ok")?
    (inout writer).close()?
    (inout writer).close()?
    assert (inout writer).write("closed").is_err()
    assert read_to_string("sample")? == "ok"
    // The digits fit exactly. A failed flush for LF must retain them.
    var exact = BufWriter.create_with_capacity("/dev/full", 20usize)?
    match exact.write_u64_line(U64.max) {
      .ok(_) { panic("missing write error") }
      .err(e) { assert e.code == 28 && exact.buffered() == 20usize }
    }
    assert exact.close().is_err()
    var full = BufWriter.create("/dev/full")?
    (inout full).write("buffered")?
    assert (inout full).flush().is_err() && full.buffered() == 8usize
    match (inout full).close() {
      .ok(_) { panic("missing close error") }
      .err(e) { assert e.code == 28 }
    }
    assert full.buffered() == 0usize
    (inout full).close()?
    assert read_dir("/proc/self/fd")?.len() == initial
  }
}

fn check_byte_blocks() io fails IoError -> Unit {
  // A direct-only default reader need not allocate a staging buffer.
  let before = heap_alloc_count()
  var unused = BufReader.new(0)
  assert unused.read_bytes(0usize)?.is_empty()
  assert heap_alloc_count() == before
  unused.close()
  var primed = BufReader.with_capacity(0, 0usize)
  assert heap_alloc_count() == before + 1u64
  primed.close()

  // Stage a header, consume a second small field, then cross a refill.
  let payload = "abcdefgh".repeat(512usize)
  write_string("sample", "abCD" + payload + "tail\n")?
  var reader = BufReader.open("sample")?
  let first = reader.read_bytes(2usize)?
  let mark = heap_alloc_count()
  let second = reader.read_bytes(2usize)?
  assert heap_alloc_count() == mark + 1u64
  let block = reader.read_bytes(4096usize)?
  assert reader.read_line()?.unwrap_or("") == "tail"
  assert reader.read_bytes(1usize)?.is_empty()
  reader.close()
  assert first.as_string() == "ab" && second.as_string() == "CD"
  assert block.as_string() == payload
}

fn check_positions() io fails IoError -> Unit {
  write_string("position", "abc\ndefgh")?
  // A bounded fill consumes buffered bytes first. Bad ranges and empty
  // destinations must neither detach the destination nor advance the file.
  var ranges = BufReader.open_regular("position")?
  assert ranges.read_bytes(1usize)?.as_string() == "a"
  var window = "------".as_bytes()
  let original = window
  let start = heap_alloc_count()
  assert ranges.read_fill_range(inout window, 6usize, 0usize)? == 0usize
  assert ranges.read_fill_range(inout window, 7usize, 0usize).is_err()
  assert ranges.read_fill_range(inout window, 1usize, USize.max).is_err()
  assert ranges.read_fill_range(inout window, USize.max, 1usize).is_err()
  assert heap_alloc_count() == start
  assert ranges.read_fill_range(inout window, 1usize, 3usize)? == 3usize
  assert window.as_string() == "-bc\n--" && original.as_string() == "------"
  assert ranges.read_fill_range(inout window, 0usize, 6usize)? == 5usize
  assert window.as_string() == "defgh-"
  assert ranges.read_fill_range(inout window, 1usize, 1usize)? == 0usize
  assert ranges.read_fill_range(inout window, 3usize, 4usize).is_err()
  ranges.close()
  assert ranges.read_fill_range(inout window, 0usize, 0usize).is_err()

  var reader = BufReader.open_regular("position")?
  assert (inout reader).read_line()?.unwrap_or("") == "abc"
  var dst = "???".as_bytes()
  let shared = dst
  reader.read_exact_at(6u64, inout dst)?
  assert dst.as_string() == "fgh" && shared.as_string() == "???"
  assert (inout reader).read_line()?.unwrap_or("") == "defgh"
  reader.read_exact_at(0u64, inout dst)?
  assert dst.as_string() == "abc" && (inout reader).read_line()?.is_none()
  match reader.read_exact_at(8u64, inout dst) {
    .err(e) { assert e.code == 5 && dst.as_string() == "hbc" }
    .ok(_) { panic("short positional read") }
  }
  var empty = Bytes.empty()
  reader.read_exact_at(9223372036854775807u64, inout empty)?
  match reader.read_exact_at(9223372036854775806u64, inout dst) {
    .err(e) { assert e.code == 75 && dst.as_string() == "hbc" }
    .ok(_) { panic("positional offset overflow") }
  }
  assert reader.read_exact_at(18446744073709551615u64, inout dst).is_err()
  (inout reader).close()
  assert reader.read_exact_at(0u64, inout empty).is_err()
  var big = BufReader.open_regular("sparse.bin")?
  big.read_exact_at(4294967299u64, inout dst)?
  assert dst.as_string() == "xyz"
  (inout big).close()
}

fn check_stream() io fails IoError -> Unit {
  check_positions()?
  check_byte_blocks()?

  var r = BufReader.with_capacity(0, 3usize)
  var pipe_dst = "??".as_bytes()
  match r.read_exact_at(0u64, inout pipe_dst) {
    .ok(_) { panic("positional read on pipe") }
    .err(e) { assert e.code == 29 }
  }
  assert (inout r).read_line_bounded(2usize)?.unwrap_or("missing") == "ab"
  assert (inout r).read_line_bounded(0usize)?.unwrap_or("missing") == ""
  assert (inout r).read_line_bounded(0usize)?.unwrap_or("missing") == ""
  match (inout r).read_line_bounded(5usize) {
    .ok(_) { panic("line overflow") }
    .err(e) { assert e.code == 27 }
  }
  (inout r).skip_line()?
  assert (inout r).read_line_bounded(3usize)?.unwrap_or("") == "end"
  var dst = "?????".as_bytes()
  let snapshot = dst
  (inout r).read_exact_into(inout dst)?
  assert dst.as_string() == "abcde" && snapshot.as_string() == "?????"
  match (inout r).read_exact_into(inout dst) {
    .ok(_) { panic("expected early EOF") }
    .err(e) { assert e.code == 5 }
  }
  assert dst.as_string() == "fgcde"
  assert (inout r).read_all_bounded(0usize)? == ""
  assert (inout r).read_line_bounded(0usize)?.is_none()
  write_string("sample", "last\r")?
  var last = BufReader.open("sample")?
  assert (inout last).read_line_bounded(5usize)?.unwrap_or("") == "last\r"
  (inout last).close()
  var cr = BufReader.open("sample")?
  assert (inout cr).read_line_bounded(4usize).is_err()
  (inout cr).close()
  var big = BufReader.open("input.bin")?
  assert (inout big).read_all_bounded(8192usize).is_err()
  (inout big).close()
  var exact = BufReader.open("input.bin")?
  let original = read_to_string("input.bin")?
  assert (inout exact).read_all_bounded(original.len())? == original
  (inout exact).close()
}

fn main() io -> Unit {
  match check_files() { .ok(_) {} .err(e) { panic(e.message) } }
  match check_close() { .ok(_) {} .err(e) { panic(e.message) } }
  match check_stream() { .ok(_) {} .err(e) { panic(e.message) } }
  assert heap_live_count() == 0
}
'''

# Keep the import list independent of std.io to exercise std.proc's dependencies.
PROCESS = r'''
@forbid(unsafe)
module process_limits
use std.proc (Command, exec_replace, capture_stdout)
use std.rt (heap_live_count)

fn run() io fails IoError -> Unit {
  var args: List[String] = List.empty()
  args.push("hello")
  var env: List[String] = List.empty()
  env.push("A=1")
  for _ in 0..32 {
    match exec_replace("./missing", args, env) {
      .ok(_) { panic("unexpected exec") }
      .err(e) { assert e.code == 2 }
    }
  }
  assert capture_stdout("/bin/echo", args)? == "hello\n"
  assert capture_stdout("./missing", args).is_err()
  for limit in [0usize, 5usize, 6usize] {
    var cmd = Command.new("/bin/echo")
    (inout cmd).args(args)
    (inout cmd).stdout_pipe()
    (inout cmd).stderr_pipe()
    var child = cmd.spawn_child()?
    match (inout child).read_stdout_bounded(limit) {
      .ok(s) { assert limit == 6usize && s == "hello\n" }
      .err(e) { assert limit < 6usize && e.code == 27 }
    }
    assert (inout child).read_stdout_string().is_err()
    assert (inout child).read_stderr_bounded(0usize)? == ""
    assert (inout child).wait()?.success()
  }
  let bad = "abc" + String.from_byte(0u8) + "def"
  env.push(bad)
  match exec_replace("./missing", args, env) {
    .ok(_) { panic("unexpected exec") }
    .err(e) { assert e.code == 22 }
  }
  args.push(bad)
  match capture_stdout("/bin/echo", args) {
    .ok(_) { panic("NUL argument") }
    .err(e) { assert e.code == 22 }
  }
}

fn main() io -> Unit {
  match run() { .ok(_) {} .err(e) { panic(e.message) } }
  assert heap_live_count() == 0
}
'''


def build(compiler, directory, name, src, target="x86_64-linux", opt="--release", *, strip=False):
    path = directory / (name + ".swt")
    path.write_text(src)
    exe = directory / name
    subprocess.run([compiler, "build", path, "--target", target, opt, "--no-cache",
                    *(["--strip", "--verify-codegen"] if strip else []),
                    "--human", "-o", exe], check=True, timeout=60)
    return exe


def check_decimal_wide(compiler, directory):
    # Exercise the native leaf in a stripped build, including exact fits
    # and failed reservations. A failed flush must retain the old prefix.
    exe = build(compiler, directory, "decimal_wide", r'''
module decimal_wide
use std.io (StackBufWriter, STACK_WRITER_CAP)
use std.env (arg_view, arg_count)

@inline(never)
fn fmt_decimal_wide(dst: RawPtr, room: USize, n: U64, negative: Bool, newline: Bool) unsafe -> USize {
  room
}

struct OtherWriter { last: U64 }
impl OtherWriter {
  @inline(never)
  fn try_decimal(inout self, magnitude: U64, negative: Bool, newline: Bool) -> Bool {
    self.last = magnitude
    negative && !newline
  }
}

fn main() io fails IoError {
  let sentinel = unsafe { fmt_decimal_wide(std.rt.ptr_from_int(0usize), 42usize, 0u64, false, false) }
  assert sentinel == 42usize
  var other = OtherWriter(last: 0u64)
  assert other.try_decimal(42u64, true, false) && other.last == 42u64
  assert !other.try_decimal(123u64, false, true) && other.last == 123u64
  var w = StackBufWriter.new(1)
  for i in 1usize..arg_count() {
    let arg = arg_view(i) else { panic("missing argument") }
    let n = arg.parse_u64().unwrap_or(0u64)
    w.write_u64(n)?
    w.write_u64_line(n)?
    let signed = std.rt.to_int(n)
    w.write_int(signed)?
    w.write_int_line(signed)?
  }
  w.flush()?
  for room in 0usize..23usize {
    w.write(".".repeat(STACK_WRITER_CAP - room))?
    w.write_int_line(Int.min)?
    if room < 21usize { assert w.buffered() == 21usize }
    else { assert w.buffered() == STACK_WRITER_CAP - room + 21usize }
    w.flush()?
  }
  var bad = StackBufWriter.new(2147483647)
  bad.write("x".repeat(STACK_WRITER_CAP - 20usize))?
  assert bad.write_u64_line(U64.max).is_err()
  assert bad.buffered() == STACK_WRITER_CAP - 20usize
  bad.write_u64(U64.max)?
  assert bad.buffered() == STACK_WRITER_CAP
  assert bad.write_int(0).is_err() && bad.buffered() == STACK_WRITER_CAP
  for fd in [-1, 2147483648] {
    var invalid = StackBufWriter.new(fd)
    assert invalid.write_int_line(-42).is_err()
    assert invalid.write_u64(U64.max).is_err()
    assert invalid.buffered() == 0usize
  }
}
''', strip=True)
    rng = random.Random(197)
    values = [2**63, 2**64 - 1, *(10**i + j for i in range(20) for j in (-1, 0, 1))]
    # Cover every pair in each packed lane, both signs, and all widths.
    for scale in (1, 100, 10000, 1000000):
        for pair in range(100):
            n = pair * scale + scale - 1
            values.extend((n, (-n) % 2**64))
    values.extend(rng.getrandbits(64) for _ in range(1024))
    expected = bytearray()
    for n in values:
        signed = n if n < 2**63 else n - 2**64
        expected.extend(f"{n}{n}\n{signed}{signed}\n".encode())
    for room in range(23):
        expected.extend(b"." * (1024 - room) + b"-9223372036854775808\n")
    assert subprocess.check_output([exe, *map(str, values)], timeout=10) == expected
    if objdump := shutil.which("objdump"):
        asm = subprocess.check_output([objdump, "-d", "--no-show-raw-insn", exe], text=True)
        leaf = re.search(r"^[0-9a-f]+ <_SW3std2io11try_decimal_\w+>:\n(.*?)(?:\n\n|\Z)",
                         asm, re.M | re.S)
        assert leaf and not re.search(r"\bcallq?\b", leaf[1]), leaf
        assert "0x3030303030303030" in leaf[1] and "movsb" in leaf[1], leaf[1]
        assert "_SW3std4core16fmt_decimal_wide_" not in asm

    # The heap writer must still detach shared storage, even in an image
    # that also contains the fixed writer's native decimal leaf.
    mixed = build(compiler, directory, "mixed_decimal", r'''
@forbid(unsafe)
module mixed_decimal
use std.io (BufWriter, StackBufWriter)
fn main() io fails IoError {
  var local = StackBufWriter.new(1)
  var heap = BufWriter.with_capacity(1, 64usize)
  heap.write("|")?
  var copy = heap
  copy.write_int(-12345678)?
  heap.write_u64_line(99999999u64)?
  local.write_int(12345678)?
  local.write_int_line(-1)?
  copy.flush()?
  local.flush()?
  heap.flush()?
}
''', strip=True)
    assert subprocess.check_output([mixed], timeout=5) == b"|-1234567812345678-1\n|99999999\n"
    if objdump:
        asm = subprocess.check_output([objdump, "-d", "--no-show-raw-insn", mixed], text=True)
        assert asm.count("0x3030303030303030") == 1, "expected one shared decimal body"


def check_write_errors(compiler, directory):
    exe = build(compiler, directory, "write_errors", r'''
module write_errors
use std.io (StackBufWriter)
use std.env (arg_view)

// A user function with the same signature has no special calling convention.
@inline(never)
fn io_write_all_fd(fd: Int, ptr: RawPtr, len: USize, inout off: USize) unsafe io -> Int {
  off = len
  fd + 1
}

fn main() io fails IoError {
  var off = 0usize
  let v = unsafe { io_write_all_fd(42, std.rt.ptr_from_int(0usize), 3usize, inout off) }
  assert v == 43 && off == 3usize
  let arg = arg_view(1usize) else { return }
  let expected = arg.parse_int().unwrap_or(-1)
  var w = StackBufWriter.new(1)
  w.write("abcd")?
  match w.flush() {
    .ok(_) { assert expected == 0 }
    .err(e) {
      assert e.code == expected && w.buffered() == 4usize
      w.flush()?
    }
  }
  assert w.buffered() == 0usize
  var invalid = StackBufWriter.new(2147483647)
  invalid.write("lost")?
  match invalid.flush() {
    .ok(_) { assert false }
    .err(e) { assert e.code == 9 && invalid.buffered() == 4usize }
  }
}
''', strip=True)
    assert subprocess.check_output([exe, "0"], timeout=5) == b"abcd"
    traced = subprocess.run([compiler, "trace", exe.with_suffix(".swt"), "--", "0"],
                            cwd=directory, check=True, capture_output=True, timeout=30)
    report = json.loads((directory / "trace.json").read_bytes())
    assert traced.stdout == b"abcd" and report["writeBytes"] == 4 and not report["invalid"]
    assert any(f["name"] == "io_write_all_fd" and f["writeBytes"] == 4 for f in report["functions"])
    if not shutil.which("strace"):
        print("SKIP injected write errors (no strace)")
        return
    for fault, code, output in (("error=EINTR", 0, b"abcd"), ("retval=0", 5, b"abcd"),
                                ("error=ENOSPC", 28, b"abcd"), ("retval=2", 0, b"cd")):
        # A simulated two-byte write transfers no real bytes. The second
        # syscall must receive exactly the unreported suffix.
        r = subprocess.run(["strace", "-qq", "-e", "trace=write", "-e",
                            f"inject=write:{fault}:when=1", exe, str(code)],
                           capture_output=True, timeout=10)
        if r.returncode and b"ptrace" in r.stderr and b"Operation not permitted" in r.stderr:
            print("SKIP injected write errors (child tracing unavailable)")
            return
        assert r.returncode == 0 and b"INJECTED" in r.stderr and r.stdout == output, (fault, r)
    print("PASS stripped writer: EINTR, zero progress, ENOSPC, short transfer and retry")


def check_line_limits(compiler, directory):
    # Compare 48,000 results with a byte-level oracle. Vary the block size
    # independently of the limit to split CRLF and oversized lines at refills.
    exe = build(compiler, directory, "line_limits", LINE_LIMITS)
    rng = random.Random(2026)
    for limit in (0, 1, 2, 3, 8, 16, 31, 63):
        for capacity in (1, 2, 3, 4, 5, 7, 8, 16, 32, 63, 128, 255):
            raw = b"".join(bytes(rng.choices(b"ab\r\0x", k=rng.randint(0, 99)))
                           + rng.choice((b"\n", b"\r\n")) for _ in range(499)) + b"end\r"
            data = bytes((limit, capacity)) + raw
            got = subprocess.check_output([exe], input=data, timeout=5)
            lines = raw.split(b"\n")
            payloads = [line.removesuffix(b"\r") for line in lines[:-1]] + [lines[-1]]
            want = b"".join((b"+" + v if len(v) <= limit else b"-") + b"\n" for v in payloads)
            assert got == want, (limit, capacity)
    print("PASS 48,000 bounded lines with split terminators and overflow recovery")


def check(compiler, directory):
    check_decimal_wide(compiler, directory)
    check_write_errors(compiler, directory)
    check_line_limits(compiler, directory)
    values = [-2**63, -100, -9, 0, 9, 10, 100, 2**63-1, 0, 99, 2**32, 2**63, 2**64-1]
    pairs = b"".join(f"{n}={n}\n".encode() for n in values)
    suffixes = b"".join(f"{n}\n".encode() for n in range(100, 200))
    numbers = (pairs + suffixes) * 8 + b"-9223372036854775808|-42|17"
    numbers += b"a" * (1024 - 21) + b"-9223372036854775808\n118446744073709551615\n142!\n"
    numbers += b"b" * 1025 + b"xy"
    for i in range(19):
        scale = 10**i
        for n in (scale - 1, scale, -scale, 1 - scale):
            line = f"{n}\n".encode()
            numbers += line.rjust(1024, b".") + line.rjust(1025, b".")
    for n in (0, 9, 10, 99, 100, 99999999, 100000000, 9999999999999999999, 10000000000000000000, 2**64 - 1):
        for suffix in (b"\n", b""):
            value = str(n).encode() + suffix
            numbers += value.rjust(1024, b".") + value.rjust(1025, b".")
    pattern = bytes(i % 256 for i in range(262))
    data = b"abcde" + pattern + b"12345abc\r\n\nleft" + b"z" * (65535 - 9) + b"right\r\n"
    data += b"x" * 65537 + b"last"
    source = directory / "input.bin"
    source.write_bytes(data)
    with (directory / "sparse.bin").open("wb") as sparse:
        sparse.seek(2**32 + 3)
        sparse.write(b"xyz")
    targets = [("x86_64-linux", [])]
    qemu = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")
    if qemu:
        targets.append(("aarch64-linux", [qemu]))
    for target, runner in targets:
        for opt in ["--release", "--no-opt"]:
            exe = build(compiler, directory, "check", CHECK, target, opt)
            with source.open("rb") as stream:
                p = subprocess.run([*runner, exe], stdin=stream, capture_output=True, timeout=20)
            expected = b"bcde" + pattern + b"2345Y2345X" + b"x" * 65537 + numbers
            assert p.returncode == 0 and p.stdout == expected, (target, opt, p.stderr, p.stdout[-500:])
            data = b"ab\r\n\r\n\n12345\r-too-long\nend\nabcdefg"
            exe = build(compiler, directory, "bounds", BOUNDS, target, opt)
            subprocess.run([*runner, exe], input=data, cwd=directory, check=True, timeout=15)
            # Free a standard descriptor without disturbing stdin for the stream tests.
            subprocess.run([*runner, exe], cwd=directory, input=data, preexec_fn=lambda: os.close(1),
                           check=True, timeout=15)
            exe = build(compiler, directory, "process", PROCESS, target, opt)
            subprocess.run([*runner, exe], cwd=directory, check=True, timeout=20)
        print(f"PASS {target} input limits, path validation, descriptor and process cleanup")
        exe = build(compiler, directory, "stream", STREAM, target)
        for n in (0, 1, 4095, 4096, 4100, 8192, 65537):
            sample = (pattern * 256)[:n]
            got = subprocess.run([*runner, exe], input=sample, capture_output=True, timeout=10)
            assert got.returncode == 0 and got.stdout == sample, (n, got.stderr)
        print(f"PASS {target} buffered and vectored I/O, allocation-free integers, shared buffers, EOF and errors")
        exe = build(compiler, directory, "partial", PARTIAL, target, strip=True)
        with subprocess.Popen([*runner, exe], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, bufsize=0, preexec_fn=pipe_setup) as proc:
            try:
                for tag in b"ABAB":
                    assert select.select([proc.stderr], [], [], 10)[0], "timeout waiting for writer"
                    marker = proc.stderr.readline()
                    assert marker == b"ready\n", marker
                    assert proc.stdout.read(4096) == bytes([tag]) + bytes(4095)
                    proc.stdin.write(b"+")
                assert proc.wait(timeout=10) == 0, proc.stderr.read()
                assert proc.stdout.read() == b"." * (1024 - 5) + b"-999\n-9223372036854775808\n"
            finally:
                if proc.poll() is None:
                    proc.kill()
        print(f"PASS {target} resumable short writes and EAGAIN")


def pipe_setup():
    assert fcntl.fcntl(1, fcntl.F_SETPIPE_SZ, 4096) == 4096
    os.set_blocking(1, False)


def benchmark_numbers(compiler, directory, baseline):
    """Compare decimal writes with string interpolation on the same signed and unsigned pairs."""
    template = r'''module decimal_bench
use std.io (BufWriter, eprintln)
use std.rt (heap_alloc_count, to_u64)

fn run() io fails IoError {
  var w = BufWriter.new(1)
  let before = heap_alloc_count()
  for i in 0..250000 {
    let n = i - 125000
    let u = U64.max - to_u64(i)
    OUTPUT
  }
  w.flush()?
  let allocations = heap_alloc_count() - before
  eprintln("{allocations}")
}
fn main() io { match run() { .ok(_) {} .err(e) { panic(e.message) } } }
'''
    variants = {
        "interpolated": (baseline or compiler, 'w.write("{n}")?\n    w.write(",")?\n    w.write_line("{u}")?'),
        "decimal": (compiler, 'w.write_int(n)?\n    w.write(",")?\n    w.write_u64_line(u)?'),
    }
    expected = b"".join(f"{i - 125000},{2**64 - 1 - i}\n".encode() for i in range(250000))
    binaries = {}
    counts = {}
    samples = {name: [] for name in variants}
    for name, (tool, output) in variants.items():
        src = directory / "numbers.swt"
        src.write_text(template.replace("OUTPUT", output))
        exe = directory / name
        subprocess.run([tool, "build", src, "--release", "--strip", "--no-cache", "-o", exe],
                       check=True, timeout=60)
        result = subprocess.run([exe], capture_output=True, check=True, timeout=30)
        assert result.stdout == expected, name
        counts[name] = int(result.stderr)
        binaries[name] = exe
    assert counts["decimal"] == 0
    for trial in range(8):
        for name in (reversed(binaries) if trial % 2 else binaries):
            start = perf_counter()
            subprocess.run([binaries[name]], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                           check=True, timeout=30)
            if trial:
                samples[name].append(perf_counter() - start)
    for name, exe in binaries.items():
        print(f"{name} 500k integers {1000 * median(samples[name]):.2f} ms "
              f"{counts[name]} allocations {exe.stat().st_size} stripped bytes")


def benchmark(compiler, directory, baseline):
    """Measure a regular-file transfer, including program startup and checked output."""
    benchmark_numbers(compiler, directory, baseline)
    programs = {
        "bounded file": """let data = std.fs.read_bounded("benchmark.bin", 16777216usize)?
    (inout w).write(data)?""",
        "bounded stdin": """let data = (inout r).read_all_bounded(16777216usize)?
    (inout w).write(data)?""",
        "4 KiB": """loop {
      let data = (inout r).read_bytes(4096usize)?
      if data.is_empty() { break }
      (inout w).write_bytes(data)?
    }""",
        "64 KiB": """loop {
      let data = (inout r).read_bytes(65536usize)?
      if data.is_empty() { break }
      (inout w).write_bytes(data)?
    }""",
        "lines": """loop {
      let line = (inout r).read_line()? else { break }
      (inout w).write_line(line)?
    }""",
        "readv/writev": """var parts: List[Bytes] = List.empty()
    for _ in 0..64 { parts.push(zeroed_bytes(1024usize)) }
    for _ in 0..256 {
      var read = 0usize
      while read < 65536usize {
        let n = std.io.read_vectored(0, inout parts, read)?
        assert n > 0usize
        read += n
      }
      var sent = 0usize
      while sent < read { sent += std.io.write_vectored(1, parts, sent)? }
    }
    assert (inout r).read_all()?.len() == 0usize""",
        "reuse": """var data = zeroed_bytes(65536usize)
    loop {
      let n = (inout r).read_into(inout data)?
      if n == 0usize { break }
      (inout w).write_prefix(data, n)?
    }""",
    }
    template = """use std.io (BufReader, BufWriter)
use std.fs
use std.rt (zeroed_bytes)
fn run() io fails IoError -> Unit {
  var r = BufReader.new(0)
  var w = BufWriter.new(1)
  WORK
  (inout w).flush()?
}
fn main() io { match run() { .ok(_) {} .err(e) { panic(e.message) } } }
"""
    raw = (bytes(range(32, 95)) + b"\n") * (16 * 1024)
    source = directory / "benchmark.bin"
    target = directory / "out.bin"
    source.write_bytes(raw * 16)
    for label, body in programs.items():
        variants = {"current": compiler}
        if baseline and label not in ("reuse", "readv/writev", "bounded stdin"):
            variants["baseline"] = baseline
        program = template.replace("WORK", body)
        if label == "bounded file":
            program = program.replace("  var r = BufReader.new(0)\n", "")
        binaries = {k: build(exe, directory, k, program)
                    for k, exe in variants.items()}
        samples = {k: [] for k in variants}
        for trial in range(6):
            order = list(binaries)
            if trial % 2:
                order.reverse()
            for k in order:
                with source.open("rb") as src, target.open("wb") as dst:
                    start = perf_counter()
                    # Pipe stderr so timeout handling wakes on child exit,
                    # avoiding wait(timeout)'s exponential polling delay.
                    subprocess.run([binaries[k]], cwd=directory, stdin=src, stdout=dst, stderr=subprocess.PIPE,
                                   timeout=30, check=True)
                    elapsed = perf_counter() - start
                with target.open("rb") as checkfile:
                    assert all(checkfile.read(len(raw)) == raw for _ in range(16))
                    assert not checkfile.read(1)
                if trial:
                    samples[k].append(elapsed)
        print(label, *(f"{k} {16 / median(v):.1f} MiB/s" for k, v in samples.items()))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, default=ROOT / "build/sweat-stage2")
    parser.add_argument("--benchmark", action="store_true")
    parser.add_argument("--baseline-compiler", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as td:
        check(args.compiler.resolve(), Path(td))
        if args.benchmark:
            benchmark(args.compiler.resolve(), Path(td), args.baseline_compiler)
