"""Linux registered-buffer io_uring, positional fallback and checked batch timing."""

import argparse
import json
import os
from pathlib import Path
import resource
import shutil
from statistics import median
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[1]
SOURCE = r'''module uring_test.main

use uring (BatchFile, Mode)
use std.env (args)
use std.io (println)
use std.rt (heap_live_count, heap_alloc_count, to_u8, to_u64, to_int)
use std.time (monotonic_ns)

fn reject[T](value: Result[T, IoError], code: Int) io {
  match value {
    .ok(_) { panic("accepted invalid operation") }
    .err(e) { assert e.code == code }
  }
}

fn paths(dir: String, mode: Mode) io {
  let path = dir + "/input"
  reject(BatchFile.open(path, 0usize, 1usize, mode), 22)
  reject(BatchFile.open(path, 1usize, 0usize, mode), 22)
  reject(BatchFile.open(path, 129usize, 1usize, mode), 22)
  reject(BatchFile.open(path, 128usize, 65536usize, mode), 22)
  reject(BatchFile.open(path, 1usize, 1048577usize, mode), 22)
  reject(BatchFile.open(path + "\0bad", 1usize, 1024usize, mode), 22)
  reject(BatchFile.create(path, 1usize, 64usize, mode), 17)
  reject(BatchFile.open(dir, 1usize, 64usize, mode), 22)
  reject(BatchFile.open(dir + "/fifo", 1usize, 64usize, mode), 22)
  reject(BatchFile.open(dir + "/link", 1usize, 64usize, mode), 40)
  reject(BatchFile.create(dir + "/parent/out", 1usize, 64usize, mode), 40)
  // More failed opens than the test's file descriptor limit.
  for _ in 0..48 { reject(BatchFile.open(dir + "/missing", 1usize, 64usize, mode), 2) }
}

fn writer(path: String, mode: Mode) io fails IoError {
  var output = BatchFile.create(path, 7usize, 5usize, mode)?
  println("backend {output.uses_ring()} {output.fallback_errno()}")
  if mode == Mode.required { assert output.uses_ring() }
  if mode == Mode.blocking { assert !output.uses_ring() && output.fallback_errno() == 0 }
  assert output.capacity() == 35usize
  var src = b"012345678901234567890123456789!"
  reject(output.submit_read(0u64, 1usize), 9)
  reject(output.submit_write(9223372036854775790u64, src), 22)
  reject(output.submit_write(0u64, b"012345678901234567890123456789012345"), 22)
  reject(output.wait_write(), 22)
  output.submit_write(0u64, Bytes.empty())?
  assert output.wait_write()? == 0usize
  for i in 0u64..128u64 {
    output.submit_write(i * 31u64, src)?
    src[0] = 65u8
    reject(output.submit_write(0u64, src), 16)
    reject(output.sync(), 16)
    let _ = output.poll()?
    assert output.wait_write()? == 31usize
    src[0] = 48u8
  }
  output.sync()?
}

fn reader(path: String, mode: Mode) io fails IoError {
  var input = BatchFile.open(path, 7usize, 5usize, mode)?
  if mode == Mode.required { assert input.uses_ring() }
  var dst = b"..................................."
  let original = dst
  var small = b"tiny"
  reject(input.submit_read(0u64, 36usize), 22)
  reject(input.submit_read(18446744073709551615u64, 1usize), 22)
  reject(input.submit_write(0u64, dst), 9)
  reject(input.poll(), 22)
  input.submit_read(0u64, 0usize)?
  assert input.wait_read(inout dst)? == 0usize
  for i in 0u64..128u64 {
    input.submit_read(i * 31u64, 31usize)?
    reject(input.wait_read(inout small), 22)
    assert input.wait_read(inout dst)? == 31usize
    assert String.from_bytes(dst) == "012345678901234567890123456789!...."
  }
  assert String.from_bytes(original) == "..................................."
  input.submit_read(3966u64, 35usize)?
  assert input.wait_read(inout dst)? == 2usize
  assert dst[0] == 57u8 && dst[1] == 33u8 && dst[2] == 50u8
  input.submit_read(3968u64, 35usize)?
  assert input.wait_read(inout dst)? == 0usize
  // Unfinished read drains on scope exit.
  input.submit_read(101u64, 32usize)?
}

fn scatter(path: String, mode: Mode) io fails IoError {
  var output = BatchFile.create(path, 3usize, 3usize, mode)?
  var offsets: List[U64] = List.empty()
  (inout offsets).push(0u64)
  (inout offsets).push(2u64)
  (inout offsets).push(10u64)
  reject(output.submit_writes(offsets, b"xxxYYYzzz"), 22)
  offsets[1] = 5u64
  reject(output.submit_writes(offsets, b"short"), 22)
  output.submit_writes(offsets, b"abCdeFghI")?
  offsets[2] = 1u64
  // Drop joins the write before the next open.
}

fn gather(path: String, mode: Mode) io fails IoError {
  var input = BatchFile.open(path, 3usize, 3usize, mode)?
  var offsets: List[U64] = List.empty()
  var data = b"........."
  (inout offsets).push(10u64)
  (inout offsets).push(0u64)
  (inout offsets).push(5u64)
  input.submit_reads(offsets)?
  offsets[0] = 11u64
  assert input.wait_read(inout data)? == 9usize
  assert String.from_bytes(data) == "ghIabCdeF"
  input.submit_reads(offsets)?
  reject(input.wait_read(inout data), 61)
  assert String.from_bytes(data) == "ghIabCdeF"
  offsets[0] = 0u64
  input.submit_reads(offsets)?
  assert input.wait_read(inout data)? == 9usize
  assert String.from_bytes(data) == "abCabCdeF"
  offsets[0] = 18446744073709551615u64
  reject(input.submit_reads(offsets), 22)
  (inout offsets).push(0u64)
  reject(input.submit_reads(offsets), 22)
}

fn timed(path: String, mode: Mode, write: Bool) io fails IoError {
  var blocks: List[U64] = List.empty()
  var data: Bytes = Bytes.empty()
  for i in 0usize..32usize {
    var block = i * 2usize
    if !write { block = (i * 37usize + 7usize) % 128usize }
    (inout blocks).push(to_u64(block) * 4096u64)
    for _ in 0..4096 { (inout data).push(to_u8(i + 1usize)) }
  }
  if write {
    var output = BatchFile.create(path, 32usize, 4096usize, mode)?
    let alloc = heap_alloc_count()
    let start = monotonic_ns()
    for _ in 0..512 {
      output.submit_writes(blocks, data)?
      assert output.wait_write()? == data.len()
    }
    let elapsed = monotonic_ns() - start
    assert heap_alloc_count() == alloc
    output.sync()?
    println("{elapsed}")
  } else {
    var input = BatchFile.open(path, 32usize, 4096usize, mode)?
    let alloc = heap_alloc_count()
    let start = monotonic_ns()
    var check = 0
    for _ in 0..512 {
      input.submit_reads(blocks)?
      assert input.wait_read(inout data)? == data.len()
      for i in 0usize..32usize { check += to_int(data[i * 4096usize]) }
    }
    let elapsed = monotonic_ns() - start
    assert heap_alloc_count() == alloc
    var expected = 0
    for i in 0..32 { expected += (i * 37 + 7) % 128 }
    assert check == expected * 512
    println("{elapsed}")
  }
}

fn exceed_file_limit(dir: String, mode: Mode) io fails IoError {
  var output = BatchFile.create(dir + "/limited", 1usize, 64usize, mode)?
  match output.submit_write(8192u64, b"over limit") {
    .ok(_) { reject(output.wait_write(), 27) }
    .err(e) { assert e.code == 27 }
  }
  // The descriptor cannot replay a partial or failed batch.
  reject(output.submit_write(0u64, b"more"), 5)
}

fn run() io fails IoError {
  let argv = args()
  let dir = argv[1]
  var mode = Mode.automatic
  if argv[2] == "blocking" { mode = Mode.blocking }
  if argv[2] == "ring" { mode = Mode.required }
  if argv[3] == "limited" {
    exceed_file_limit(dir, mode)?
    return
  }
  if argv[3] == "bench" {
    timed(dir + "/input", mode, false)?
    timed(dir + "/bench", mode, true)?
    return
  }
  if argv[3] == "denied" {
    match BatchFile.create(dir + "/forbidden", 1usize, 4096usize, Mode.required) {
      .ok(_) { panic("unexpected ring") }
      .err(e) { assert e.code != 0 }
    }
    return
  }
  paths(dir, mode)
  writer(dir + "/out", mode)?
  reader(dir + "/out", mode)?
  scatter(dir + "/scatter", mode)?
  gather(dir + "/scatter", mode)?
}

fn main() io {
  match run() {
    .ok(_) {}
    .err(e) { println("{e.message} errno={e.code}"); panic("batch error") }
  }
  assert heap_live_count() == 0
}
'''


def limit_files():
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    resource.setrlimit(resource.RLIMIT_NOFILE, (min(32, soft), hard))


def limit_size():
    import signal
    signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
    resource.setrlimit(resource.RLIMIT_FSIZE, (4096, 4096))


def run(cmd, *, limits=None):
    proc = subprocess.run(cmd, text=True, capture_output=True, timeout=45, preexec_fn=limits)
    assert proc.returncode == 0, (cmd, proc.returncode, proc.stdout, proc.stderr)
    return proc.stdout.strip()


def verify(exe, root, mode):
    with tempfile.TemporaryDirectory(dir=root) as tmp:
        path = Path(tmp)
        (path / "input").write_bytes(b"unchanged")
        (path / "link").symlink_to(path / "input")
        (path / "parent").symlink_to(path)
        os.mkfifo(path / "fifo")
        line = run([*exe, path, mode, "check"], limits=limit_files)
        label, backend, code = line.split()
        assert label == "backend" and backend in {"true", "false"}
        ring = backend == "true"
        assert (int(code) != 0) == (not ring and mode == "auto")
        assert (path / "out").stat().st_mode & 0o077 == 0
        assert (path / "out").read_bytes() == b"012345678901234567890123456789!" * 128
        assert (path / "scatter").read_bytes() == b"abC\0\0deF\0\0ghI"
        assert (path / "input").read_bytes() == b"unchanged"
        run([*exe, path, mode, "limited"], limits=limit_size)
        assert (path / "limited").stat().st_size == 0
        if mode == "auto" and not ring:
            run([*exe, path, mode, "denied"])
            assert not (path / "forbidden").exists()
        print(f"{mode} {line}")
        return ring


def benchmark(exe, root, ring):
    (root / "input").write_bytes(b"".join(bytes([i]) * 4096 for i in range(128)))
    modes = ["blocking", "ring"] if ring else ["blocking"]
    samples = {mode: [] for mode in modes}
    expected = bytes(4096).join(bytes([i + 1]) * 4096 for i in range(32))
    for i in range(8):
        for mode in modes if i % 2 == 0 else reversed(modes):
            output = run([exe, root, mode, "bench"])
            assert (root / "bench").read_bytes() == expected
            (root / "bench").unlink()
            if i:
                samples[mode].append(tuple(map(int, output.splitlines())))
    print("64 MiB per direction, 512 batches of 32 x 4 KiB, warm page cache")
    for mode in modes:
        read, write = map(median, zip(*samples[mode]))
        print(f"{mode} read {64e9 / read:.1f} MiB/s, write {64e9 / write:.1f} MiB/s")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, default=ROOT / "build/sweat-stage2")
    parser.add_argument("--require-ring", action="store_true")
    parser.add_argument("--aarch64", action="store_true")
    parser.add_argument("--benchmark", action="store_true")
    opts = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="sweat-uring-") as tmp:
        project = Path(tmp)
        (project / "src").mkdir()
        (project / "sweat.json").write_text(json.dumps({
            "name": "uring_test",
            "dependencies": {"uring": {"path": str(ROOT / "packages/uring")}},
            "lints": {"unsafe": "forbid", "unused_must_use": "deny"},
        }))
        (project / "src/main.swt").write_text(SOURCE)
        exe = project / "check"
        build = [opts.compiler.resolve(), "build", project, "--no-cache", "--human", "-o", exe]
        for flags in (["--features", "leak-check"], ["--release", "--strip"]):
            run([*build, *flags])
            verify([exe], project, "blocking")
            ring = verify([exe], project, "auto")
            if opts.require_ring:
                verify([exe], project, "ring")
                assert ring, "automatic fallback selected with --require-ring"
        if opts.benchmark:
            benchmark(exe, project, ring)
        if opts.aarch64:
            qemu = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")
            if not qemu:
                parser.error("--aarch64 requires qemu-aarch64-static or qemu-aarch64")
            run([*build, "--release", "--target", "aarch64-linux"])
            verify([qemu, exe], project, "auto")
        print("Batch bounds, file safety, queue wrap, completion order, EOF and cleanup passed")


if __name__ == "__main__":
    main()
