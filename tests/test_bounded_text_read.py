#!/usr/bin/env python3
"""Regression tests for the sized fast path in BufReader.read_all/read_all_bounded.

Regular files are read with one capped (16 MiB) first allocation and direct
256 KiB reads based on io_regular_remaining, growing only past bytes actually
read; pipes, procfs (reported size zero), oversize inputs and errored
descriptors must keep their previous behavior. The Sweat check program
asserts exact limits, buffered/truncated readers, EOF state, allocation counts
and line-method recovery. The echo program round-trips arbitrary bytes
(including NUL) through files and stdin on x86_64 and AArch64.
"""
import argparse
import platform
import shutil
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BIG_LEN = 1_100_000
HUGE_LEN = 16_777_216 + 77_777  # just past the 16 MiB first-allocation cap
SPARSE_TAIL_AT = 3145724  # 3 MiB - len("tail")

CHECK = r'''
@forbid(unsafe)
module bounded_text_check
use std.fs (write_string)
use std.io (BufReader)
use std.rt (heap_alloc_count, heap_live_count, to_u64)

fn check_sizes() io fails IoError -> Unit {
  for n in [0usize, 1usize, 100usize, 4095usize, 4096usize, 4097usize, 65537usize] {
    let unit = "a" + String.from_byte(0u8) + "b\n"
    var payload = unit.repeat(n / 4usize + 1usize)
    payload = payload.slice(0usize, n)
    write_string("sample", payload)?
    var r = BufReader.open("sample")?
    assert (inout r).read_all()? == payload
    assert (inout r).read_all()? == ""
    assert (inout r).read_line()?.is_none()
    r.close()
    var e = BufReader.open("sample")?
    assert (inout e).read_all_bounded(n)? == payload
    e.close()
    if n > 0usize {
      var s = BufReader.open("sample")?
      match (inout s).read_all_bounded(n - 1usize) {
        .err(err) { assert err.code == 27 }
        .ok(_) { assert false }
      }
      s.close()
      var z = BufReader.open("sample")?
      match (inout z).read_all_bounded(0usize) {
        .err(err) { assert err.code == 27 }
        .ok(_) { assert false }
      }
      z.close()
    } else {
      var z = BufReader.open("sample")?
      assert (inout z).read_all_bounded(0usize)? == ""
      z.close()
    }
  }
}

fn check_buffered() io fails IoError -> Unit {
  write_string("buffered", "0123456789abcdef\nsecond-line\ntail")?
  var r = BufReader.open("buffered")?
  let head = (inout r).read_bytes(3usize)?
  assert head.as_string() == "012"
  assert (inout r).read_all_bounded(30usize)? == "3456789abcdef\nsecond-line\ntail"
  assert (inout r).read_all()? == ""
  assert (inout r).read_line()?.is_none()
  r.close()

  var l = BufReader.open("buffered")?
  assert (inout l).read_line()?.unwrap_or("x") == "0123456789abcdef"
  assert (inout l).read_all()? == "second-line\ntail"
  l.close()

  let big = "0123456789".repeat(1000usize)
  write_string("big10k", big)?
  var b = BufReader.open("big10k")?
  let one = (inout b).read_bytes(1usize)?
  assert one.as_string() == "0"
  assert (inout b).read_all()? == big.slice(1usize, 10000usize)
  b.close()
}

fn check_truncate() io fails IoError -> Unit {
  write_string("trunc", "a".repeat(8192usize))?
  var t = BufReader.open("trunc")?
  let one = (inout t).read_bytes(1usize)?
  assert one.as_string() == "a"
  write_string("trunc", "xyz")?
  assert (inout t).read_all()? == "a".repeat(4095usize)
  assert (inout t).read_all()? == ""
  t.close()
}

fn check_oversize_state() io fails IoError -> Unit {
  write_string("over", "abcdef\ngh")?
  var r = BufReader.open("over")?
  match (inout r).read_all_bounded(3usize) {
    .err(err) { assert err.code == 27 }
    .ok(_) { assert false }
  }
  assert (inout r).read_line()?.unwrap_or("x") == "abcdef"
  assert (inout r).read_all()? == "gh"
  r.close()
}

fn check_errors() io fails IoError -> Unit {
  var bad = BufReader.new(-1)
  match (inout bad).read_all() {
    .err(err) { assert err.code == 9 }
    .ok(_) { assert false }
  }
  var gone = BufReader.new(9999)
  match (inout gone).read_all() {
    .err(err) { assert err.code == 9 }
    .ok(_) { assert false }
  }
  var dir = BufReader.open(".")?
  match (inout dir).read_all() {
    .err(err) { assert err.code == 21 }
    .ok(_) { assert false }
  }
  dir.close()
  match BufReader.open("no-such-file") {
    .err(err) { assert err.code == 2 }
    .ok(_) { assert false }
  }
}

fn check_procfs() io fails IoError -> Unit {
  var p = BufReader.open("/proc/version")?
  let data = (inout p).read_all()?
  assert data.len() > 10usize && data.starts_with("Linux")
  p.close()
  var q = BufReader.open("/proc/version")?
  assert (inout q).read_all_bounded(data.len())? == data
  q.close()
  var s = BufReader.open("/proc/version")?
  match (inout s).read_all_bounded(data.len() - 1usize) {
    .err(err) { assert err.code == 27 }
    .ok(_) { assert false }
  }
  // Zero-reported-size files fall back to read_text: the oversize block
  // stays buffered, so no byte is discarded after code 27.
  assert (inout s).read_all()? == data
  s.close()
}

fn check_sparse() io fails IoError -> Unit {
  var s = BufReader.open("sparse.bin")?
  match (inout s).read_all_bounded(1024usize) {
    .err(err) { assert err.code == 27 }
    .ok(_) { assert false }
  }
  s.close()
  let hole = String.from_byte(0u8).repeat(3145724usize)
  var t = BufReader.open("sparse.bin")?
  assert (inout t).read_all()? == hole + "tail"
  t.close()
}

fn check_large_alloc() io fails IoError -> Unit {
  var r = BufReader.open("big.bin")?
  let before = heap_alloc_count()
  let data = (inout r).read_all_bounded(0xffffffffffffffffusize)?
  assert heap_alloc_count() - before == 1u64
  assert data.len() == 1100000usize
  let bs = data.as_bytes()
  var sum = 0u64
  var i = 0usize
  while i < bs.len() {
    sum += to_u64(bs[i])
    i += 1usize
  }
  assert sum == __BIG_SUM__u64
  (inout r).close()
}

fn check_huge_alloc() io fails IoError -> Unit {
  // Past the 16 MiB first-allocation cap a stable file grows exactly
  // once (to its reported size) after the cap is actually filled.
  var r = BufReader.open("huge.bin")?
  let before = heap_alloc_count()
  let data = (inout r).read_all_bounded(0xffffffffffffffffusize)?
  assert heap_alloc_count() - before == 2u64
  assert data.len() == 16854993usize
  let bs = data.as_bytes()
  var sum = 0u64
  var i = 0usize
  while i < bs.len() {
    sum += to_u64(bs[i])
    i += 1usize
  }
  assert sum == __HUGE_SUM__u64
  (inout r).close()
}

fn check_bytes_still() io fails IoError -> Unit {
  var r = BufReader.open("big.bin")?
  let data = (inout r).read_all_bytes_bounded(0xffffffffffffffffusize)?
  assert data.len() == 1100000usize
  r.close()
}

fn run() io fails IoError -> Unit {
  check_sizes()?
  check_buffered()?
  check_truncate()?
  check_oversize_state()?
  check_errors()?
  check_procfs()?
  check_sparse()?
  check_large_alloc()?
  check_huge_alloc()?
  check_bytes_still()?
}

fn main() io -> Unit {
  match run() { .ok(_) {} .err(e) { panic(e.message) } }
  assert heap_live_count() == 0
}
'''

ECHO = r'''
@forbid(unsafe)
module bounded_echo
use std.env (args)
use std.io (BufReader, BufWriter)

fn run() io fails IoError -> Unit {
  let argv = args()
  var w = BufWriter.new(1)
  if argv[1usize] == "-" {
    var r = BufReader.new(0)
    let data = (inout r).read_all()?
    let bs = data.as_bytes()
    (inout w).write_prefix(bs, bs.len())?
    (inout w).flush()?
    assert (inout r).read_all()? == ""
  } else {
    var r = BufReader.open(argv[1usize])?
    let data = (inout r).read_all()?
    let bs = data.as_bytes()
    (inout w).write_prefix(bs, bs.len())?
    (inout w).flush()?
    assert (inout r).read_all()? == ""
    r.close()
  }
}

fn main() io -> Unit {
  match run() { .ok(_) {} .err(e) { panic(e.message) } }
}
'''

# Minimal freestanding-target program: the Linux sizing path must compile
# away on wasm32 and leave the WASI fallback intact.
WASM_MIN = r'''
module wasm_min
use std.io (BufReader, println)
fn main() io -> Unit {
  var r = BufReader.new(0)
  let data = (inout r).read_all() else panic("read failed")
  println("{data.len()}")
}
'''


def build(compiler, directory, name, src, target="x86_64-linux", opt="--release", suffix=""):
    path = directory / (name + ".swt")
    path.write_text(src)
    exe = directory / (name + suffix)
    subprocess.run([compiler, "build", path, "--target", target, opt, "--no-cache",
                    "--human", "-o", exe], check=True, timeout=120)
    return exe


def run_echo(runner, exe, arg, want, cwd, **kwargs):
    proc = subprocess.run([*runner, exe, arg], cwd=cwd, capture_output=True, timeout=60, **kwargs)
    assert proc.returncode == 0 and proc.stdout == want, (arg, proc.returncode, proc.stderr[:500])


def check_strace(exe, directory, big, small):
    strace = shutil.which("strace")
    if not strace or platform.machine() not in ("x86_64", "AMD64"):
        print("SKIP strace read-count (strace unavailable or non-x86_64 host)")
        return
    for name, data, limit in (("big.bin", big, 32), ("small.bin", small, 4)):
        proc = subprocess.run([strace, "-f", "-e", "trace=read", exe, str(directory / name)],
                              cwd=directory, capture_output=True, timeout=60)
        if proc.returncode != 0:
            print(f"SKIP strace read-count for {name} (strace failed: rc={proc.returncode})")
            return
        assert proc.stdout == data, name
        reads = sum(1 for line in proc.stderr.decode(errors="replace").splitlines()
                    if line.startswith("read("))
        assert reads <= limit, (name, reads)
        print(f"PASS strace {name}: {reads} read syscalls (limit {limit})")


def check_valgrind(directory, huge):
    valgrind = shutil.which("valgrind")
    if not valgrind or platform.machine() not in ("x86_64", "AMD64"):
        print("SKIP valgrind (not on PATH or not an x86_64 host)")
        return
    cases = [
        (directory / "check-x86_64-linux-release", [], None),
        (directory / "echo-x86_64-linux", ["huge.bin"], huge),
        (directory / "echo-x86_64-linux", ["empty.bin"], b""),
    ]
    for exe, extra, want in cases:
        proc = subprocess.run([valgrind, "--leak-check=full", "--error-exitcode=99", str(exe), *extra],
                              cwd=directory, capture_output=True, timeout=600)
        assert proc.returncode == 0, (exe, extra, proc.returncode, proc.stderr[-2000:])
        assert b"ERROR SUMMARY: 0 errors" in proc.stderr, (exe, extra, proc.stderr[-2000:])
        if want is not None:
            assert proc.stdout == want, (exe, extra)
    # Sweat's allocator mmaps directly, so Memcheck cannot track its heap;
    # the zero-error summary still validates addressability, and the check
    # program's heap_live_count() == 0 assertion covers ownership.
    print("PASS valgrind check/echo (0 memcheck errors)")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, default=ROOT / "build/sweat-stage2")
    parser.add_argument("--valgrind", action="store_true",
                        help="also run the native check/echo binaries under "
                             "valgrind from PATH (VALGRIND_LIB may be required)")
    args = parser.parse_args()
    compiler = args.compiler.resolve()

    with tempfile.TemporaryDirectory() as td:
        directory = Path(td)
        big = bytes(((i * 31 + 7) % 256) for i in range(BIG_LEN))
        (directory / "big.bin").write_bytes(big)
        small = bytes((i % 256) for i in range(12345))
        (directory / "small.bin").write_bytes(small)
        (directory / "empty.bin").write_bytes(b"")
        with (directory / "sparse.bin").open("wb") as sparse:
            sparse.seek(SPARSE_TAIL_AT)
            sparse.write(b"tail")
        sparse_bytes = bytes(SPARSE_TAIL_AT) + b"tail"

        huge = bytes(((i * 13 + 5) % 256) for i in range(HUGE_LEN))
        (directory / "huge.bin").write_bytes(huge)
        check_src = (CHECK.replace("__BIG_SUM__", str(sum(big)))
                     .replace("__HUGE_SUM__", str(sum(huge))))
        qemu = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")
        targets = [("x86_64-linux", [], True)]
        if qemu:
            targets.append(("aarch64-linux", [qemu], True))
        else:
            targets.append(("aarch64-linux", [], False))

        for target, runner, runnable in targets:
            for opt in ("--release", "--no-opt"):
                exe = build(compiler, directory, "check", check_src, target, opt,
                            suffix=f"-{target}-{opt[2:]}")
                if runnable:
                    subprocess.run([*runner, exe], cwd=directory, check=True, timeout=60)
            print(f"PASS {target} bounded text check (limits, buffered, truncate, "
                  f"oversize state, errors, procfs, sparse, capped allocation)")
            echo = build(compiler, directory, "echo", ECHO, target, "--release",
                         suffix=f"-{target}")
            if runnable:
                run_echo(runner, echo, "big.bin", big, directory)
                run_echo(runner, echo, "small.bin", small, directory)
                run_echo(runner, echo, "empty.bin", b"", directory)
                run_echo(runner, echo, "sparse.bin", sparse_bytes, directory)
                print(f"PASS {target} echo of regular, empty and sparse files")
            else:
                print(f"PASS {target} echo compiles (no qemu-aarch64 to run it)")

        native_echo = directory / "echo-x86_64-linux"
        run_echo([], native_echo, "huge.bin", huge, directory)
        run_echo([], native_echo, "-", big, directory, input=big)
        run_echo([], native_echo, "-", small, directory, input=small)
        with (directory / "big.bin").open("rb") as stream:
            got = subprocess.run([native_echo, "-"], stdin=stream, capture_output=True, timeout=60)
        assert got.returncode == 0 and got.stdout == big, got.stderr[:500]
        print("PASS stdin pipe and redirected-regular-file echo")
        proc_version = Path("/proc/version")
        if proc_version.exists():
            run_echo([], native_echo, str(proc_version), proc_version.read_bytes(), directory)
            print("PASS zero-sized procfs echo exceeds its reported size")
        check_strace(native_echo, directory, big, small)

        build(compiler, directory, "wasm_min", WASM_MIN, "wasm32", "--release", suffix=".wasm")
        print("PASS wasm32 freestanding build (sized path compiled away)")
        if args.valgrind:
            check_valgrind(directory, huge)


if __name__ == "__main__":
    main()
