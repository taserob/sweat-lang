"""CPU dispatch correctness, reduced-ISA execution and optional timing."""

import argparse
import json
from pathlib import Path
import shutil
from statistics import median
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[1]
SOURCE = r'''module dispatch_test.main

use dispatch (Dispatch)
use std.compress (crc32c_update)
use std.env (args)
use std.io (println)
use std.rt (heap_alloc_count, heap_live_count, to_int, to_u8)
use std.thread (Thread)
use std.time (monotonic_ns)

fn check(kernel: Dispatch) io {
  let base = Dispatch.baseline()
  let flags = kernel.capabilities()
  let empty = Bytes.empty()
  assert kernel.crc32c(empty) == 0u32
  assert kernel.update_crc32c_prefix(42u32, empty, 1usize).is_none()
  assert kernel.update_crc32c_prefix(42u32, b"abc", 0xffffffffffffffffusize).is_none()
  assert (kernel.update_crc32c_prefix(42u32, empty, 0usize) else panic("empty")) == 42u32
  assert kernel.update_crc32c(0x12345678u32, empty) == 0x12345678u32
  assert kernel.crc32c(b"123456789") == 0xe3069283u32
  assert kernel.update_crc32c(kernel.crc32c(b"123"), b"456789") == 0xe3069283u32
  assert kernel.hamming(b"a", b"bc").is_none()
  var left: Bytes = Bytes.empty()
  var right: Bytes = Bytes.empty()
  var bits = 0usize
  for n in 0..4101 {
    if n < 260 || n > 4088 || n % 257 == 0 {
      let expected = crc32c_update(0xdeadbeefu32, left)
      assert base.update_crc32c(0xdeadbeefu32, left) == expected
      var reused = left
      (inout reused).push(123u8)
      (inout reused).push(234u8)
      assert (base.update_crc32c_prefix(0xdeadbeefu32, reused, left.len()) else panic("length")) == expected
      let before = heap_alloc_count()
      let actual = kernel.update_crc32c(0xdeadbeefu32, left)
      assert (kernel.update_crc32c_prefix(0xdeadbeefu32, reused, left.len()) else panic("length")) == expected
      if flags.sse42 || flags.arm_crc32 { assert heap_alloc_count() == before }
      assert actual == expected
      let x = kernel.hamming(left, right) else panic("length")
      let y = base.hamming(left, right) else panic("length")
      assert x == bits && y == bits
    }
    let x = to_u8((n * 97 + 13) & 255)
    let y = to_u8((n * 67 + 221) & 255)
    (inout left).push(x)
    (inout right).push(y)
    var mask = x ^ y
    while mask != 0u8 {
      if (mask & 1u8) != 0u8 { bits += 1usize }
      mask = mask >> 1u8
    }
  }
  let saved = left
  let crc = kernel.crc32c(left)
  let start = heap_alloc_count()
  let equal = kernel.hamming(left, saved) else panic("length")
  assert equal == 0usize && heap_alloc_count() == start
  left[0usize] = left[0usize] ^ 255u8
  let changed = kernel.hamming(left, saved) else panic("length")
  assert changed == 8usize && kernel.crc32c(saved) == crc

  let worker = Thread.start_io(fn() -> Int {
    var out = 0
    for _ in 0..20 {
      assert kernel.crc32c(saved) == crc
      out += to_int(kernel.hamming(saved, right) else panic("length"))
    }
    out
  })
  for _ in 0..20 { assert kernel.crc32c(saved) == crc }
  assert worker.join() == to_int(bits) * 20
}

fn time_kernel(ref kernel: Dispatch, mode: String) io {
  var a: Bytes = Bytes.empty()
  var b: Bytes = Bytes.empty()
  for n in 0..1048576 {
    (inout a).push(to_u8((n * 37 + 1) & 255))
    (inout b).push(to_u8((n * 67 + 2) & 255))
  }
  var check = 0
  let start = monotonic_ns()
  if mode == "crc" {
    for _ in 0..32 { check += to_int(kernel.crc32c(a)) }
  } else {
    for _ in 0..32 {
      let bits = kernel.hamming(a, b) else panic("length")
      check += to_int(bits)
    }
  }
  let elapsed = monotonic_ns() - start
  println("{check} {elapsed}")
}

fn run() io {
  let argv = args()
  let detected = Dispatch.detect()
  if argv.len() == 3usize {
    if argv[2usize] == "base" { time_kernel(Dispatch.baseline(), argv[1usize]) }
    else { time_kernel(detected, argv[1usize]) }
    return
  }
  let caps = detected.capabilities()
  println("{caps.popcnt} {caps.sse42} {caps.avx2} {caps.avx512f} {caps.fma} {caps.neon} {caps.arm_crc32}")
  check(detected)
  println("dispatch ok")
}

fn main() io {
  run()
  assert heap_live_count() == 0
}
'''


def run(command, ok=True):
    proc = subprocess.run(command, text=True, capture_output=True, timeout=40)
    assert (proc.returncode == 0) == ok, (command, proc.returncode, proc.stdout, proc.stderr)
    return proc.stdout if ok else proc.stderr


def emulator(name):
    path = shutil.which(f"qemu-{name}-static") or shutil.which(f"qemu-{name}")
    if not path:
        raise SystemExit(f"missing qemu-{name}")
    return path


def verify(command, features=None):
    flags, message = run(command).splitlines()
    assert message == "dispatch ok"
    if features:
        assert flags == features, (command, flags, features)
    print(f"{command[1:-1] or 'default'} CPU flags   {flags}")
    return flags


def benchmark(exe):
    for kind in ("crc", "hamming"):
        checks = set()
        samples = {"base": [], "native": []}
        for i in range(8):
            modes = list(samples)
            if i % 2:
                modes.reverse()
            for mode in modes:
                checksum, ns = map(int, run([exe, kind, mode]).split())
                checks.add(checksum)
                if i:
                    samples[mode].append(ns)
        assert len(checks) == 1 and 0 not in checks
        for mode, times in samples.items():
            ns = median(times)
            print(f"{kind:8} {mode:6}  {ns / 1e6:.2f} ms  {32e9 / ns:.1f} MiB/s")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, default=ROOT / "build/sweat-stage2")
    parser.add_argument("--qemu", action="store_true")
    parser.add_argument("--benchmark", action="store_true")
    opts = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="sweat-dispatch-") as tmp:
        project = Path(tmp)
        (project / "src").mkdir()
        (project / "sweat.json").write_text(json.dumps({
            "name": "dispatch_test",
            "dependencies": {"dispatch": {"path": str(ROOT / "packages/dispatch")}},
            "lints": {"unsafe": "forbid", "unused_must_use": "deny"},
        }))
        source = project / "src/main.swt"
        source.write_text(SOURCE.replace(
            "let caps = detected.capabilities()",
            "let forged = Dispatch(features: detected.capabilities())\n  let caps = forged.capabilities()"))
        compiler = opts.compiler.resolve()
        assert "struct field is private" in run([compiler, "check", project, "--human"], False)
        source.write_text(SOURCE)
        exe = project / "check"
        build = [compiler, "build", project, "--human", "--no-cache", "-o", exe]
        run([*build, "--no-opt", "--features", "leak-check"])
        flags = verify([exe])
        run([*build, "--release"])
        verify([exe], flags)
        if opts.benchmark:
            benchmark(exe)
        if opts.qemu:
            run([*build, "--release", "--target", "x86_64-linux"])
            x86 = emulator("x86_64")
            verify([x86, "-cpu", "qemu64,-popcnt,-sse4.2", exe],
                   "false false false false false false false")
            verify([x86, "-cpu", "qemu64,+popcnt,-sse4.2", exe],
                   "true false false false false false false")
            verify([x86, "-cpu", "qemu64,-popcnt,+sse4.2", exe],
                   "false true false false false false false")
            verify([x86, "-cpu", "Nehalem", exe], "true true false false false false false")
            verify([x86, "-cpu", "max,-xsave", exe], "true true false false false false false")
            run([*build, "--release", "--target", "aarch64-linux"])
            verify([emulator("aarch64"), "-cpu", "max", exe],
                   "false false false false false true true")
        print("Runtime dispatch, fallback, CRC32C, Hamming and concurrent reads passed")


if __name__ == "__main__":
    main()
