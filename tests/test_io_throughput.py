#!/usr/bin/env python3
"""Correctness and optional local throughput comparisons for std.io on Linux."""
import argparse
import fcntl
import os
from pathlib import Path
import random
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

use std.io (BufReader, BufWriter, read_vectored, write_vectored)
use std.rt (heap_live_count, zeroed_bytes)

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
use std.io (BufReader, BufWriter, write_vectored, read_vectored, eprintln)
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
use std.rt (heap_live_count)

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

fn check_positions() io fails IoError -> Unit {
  write_string("position", "abc\ndefgh")?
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


def build(compiler, directory, name, src, target="x86_64-linux", opt="--release"):
    path = directory / (name + ".swt")
    path.write_text(src)
    exe = directory / name
    subprocess.run([compiler, "build", path, "--target", target, opt, "--no-cache",
                    "--human", "-o", exe], check=True, timeout=60)
    return exe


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
    check_line_limits(compiler, directory)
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
            assert p.returncode == 0 and p.stdout == b"bcde" + pattern + b"2345Y2345X" + b"x" * 65537, p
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
        print(f"PASS {target} buffered and vectored I/O, shared buffers, EOF and errors")
        exe = build(compiler, directory, "partial", PARTIAL, target)
        with subprocess.Popen([*runner, exe], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, bufsize=0, preexec_fn=pipe_setup) as proc:
            try:
                for tag in b"ABA":
                    assert select.select([proc.stderr], [], [], 10)[0], "timeout waiting for writer"
                    marker = proc.stderr.readline()
                    assert marker == b"ready\n", marker
                    assert proc.stdout.read(4096) == bytes([tag]) + bytes(4095)
                    proc.stdin.write(b"+")
                assert proc.wait(timeout=10) == 0, proc.stderr.read()
                assert proc.stdout.read() == b"B" + bytes(4095)
            finally:
                if proc.poll() is None:
                    proc.kill()
        print(f"PASS {target} resumable short writes and EAGAIN")


def pipe_setup():
    assert fcntl.fcntl(1, fcntl.F_SETPIPE_SZ, 4096) == 4096
    os.set_blocking(1, False)


def benchmark(compiler, directory, baseline):
    """Measure a regular-file transfer, including program startup and checked output."""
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
