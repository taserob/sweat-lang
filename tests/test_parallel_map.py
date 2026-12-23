"""Exactness, rejection and measured-win checks for std.thread.parallel_map.

Default runs are deterministic: one and four workers must reproduce the
scalar result on every tail size, effectful and captured-write bodies must
not compile, trap-free kernels in optimized builds must be recognized
and retargeted to the private worker variant (`--opt-notes` pass
`parallel-map`), every other body must keep the always-serial public
entry point so the first failing index and trap are exactly the scalar
ones in every build mode, and the private variant must be uncallable.
Checked on x86-64 and (when QEMU is available) AArch64. `--bench`
additionally requires a repeatable end-to-end win for four workers.
"""

import argparse
import json
import shutil
import statistics
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCES = Path(__file__).resolve().parent / "concurrency"


def run_checked(cmd, timeout=180):
    proc = subprocess.run(cmd, text=True, capture_output=True, timeout=timeout)
    if proc.returncode:
        raise RuntimeError(f"{cmd}\n{proc.stdout}\n{proc.stderr}")
    return proc.stdout


def build(compiler, source, exe, *flags):
    run_checked([str(compiler), "build", str(source), "--no-cache", "--human",
                 *flags, "-o", str(exe)])


def parse_times(out):
    times = {}
    for line in out.splitlines():
        key, ns, value = line.split()
        assert key not in times and int(ns) > 0, line
        times[key] = (int(ns) / 1e6, value)
    return times


def exactness(compiler, path):
    exe = path / "parmap"
    build(compiler, SOURCES / "parmap.swt", exe, "--release", "--strip")
    samples = []
    for extra in ([], ["--swap"]):
        times = parse_times(run_checked([str(exe), *extra]))
        assert set(times) == {"scalar", "par1", "par4"}, times
        values = {value for _, value in times.values()}
        assert len(values) == 1, times  # identical checksum in every mode
        samples.append(times)
    for key in ("scalar", "par1", "par4"):
        print(f"{key:7} {samples[0][key][0]:8.3f} ms / {samples[1][key][0]:8.3f} ms")
    # Differential: --no-opt keeps the public serial entry point and must
    # reproduce the same checksum with no optimizer pass running.
    slow = path / "parmap-noopt"
    build(compiler, SOURCES / "parmap.swt", slow, "--no-opt", "--strip")
    noopt = parse_times(run_checked([str(slow)]))
    assert {v for _, v in noopt.values()} == {samples[0]["scalar"][1]}, noopt
    print("no-opt checksum matches optimized builds")
    return exe, samples


def reject(compiler, path, name, source, code):
    suite = path / f"{name}.swt"
    suite.write_text(source)
    proc = subprocess.run([str(compiler), "check", str(suite), "--human"],
                          capture_output=True, text=True, timeout=60)
    text = proc.stdout + proc.stderr
    assert proc.returncode != 0 and code in text, (name, proc.returncode, text)
    print(f"rejected {name}: {code}")


def negatives(compiler, path):
    reject(compiler, path, "io_body", """module io_body
use std.io (println)
use std.rt (to_int)
use std.thread (parallel_map)
fn main() io {
  let values = parallel_map(4usize, 4usize, fn(i: USize) -> Int {
    println("side effect")
    to_int(i)
  })
  println("{values[0]}")
}
""", "E0601")
    reject(compiler, path, "private_variant", """module private_variant
use std.io (println)
use std.rt (to_int)
use std.thread (parallel_map_workers)
fn main() io {
  let values = parallel_map_workers(4usize, 4usize, fn(i: USize) -> Int { to_int(i) })
  println("{values[0]}")
}
""", "E0401")
    reject(compiler, path, "captured_write", """module captured_write
use std.io (println)
use std.rt (to_int)
use std.thread (parallel_map)
fn main() io {
  var out: List[Int] = List.with_capacity(4usize)
  out.push(0)
  let values = parallel_map(4usize, 4usize, fn(i: USize) -> Int {
    out[i] = to_int(i)
    to_int(i)
  })
  println("{values[0]}")
}
""", "E0660")


def notes(compiler, path):
    """Recognized kernels must apply; everything else must decline."""
    cases = [
        ("inline_kernel", """module inline_kernel
use std.io (println)
use std.rt (to_u64, wrapping_add, wrapping_mul)
use std.thread (parallel_map)
fn main() io {
  let values = parallel_map(4usize, 100usize, fn(i: USize) -> U64 {
    var v = wrapping_add(to_u64(i), 7u64)
    for _ in 0..48 {
      v = wrapping_mul(v, 131u64)
      v = v ^ (v >> 13u64)
    }
    v
  })
  println("{values[0]}")
}
""", "applied"),
        ("helper_kernel", """module helper_kernel
use std.io (println)
use std.rt (to_u64, wrapping_add, wrapping_mul)
use std.thread (parallel_map)
fn term(i: USize) -> U64 {
  var v = wrapping_add(to_u64(i), 7u64)
  for _ in 0..48 {
    v = wrapping_mul(v, 131u64)
    v = v ^ (v >> 13u64)
  }
  v
}
fn main() io {
  let values = parallel_map(4usize, 100usize, fn(i: USize) -> U64 { term(i) })
  println("{values[0]}")
}
""", "declined"),
        ("fnref_kernel", """module fnref_kernel
use std.io (println)
use std.rt (to_u64, wrapping_add, wrapping_mul)
use std.thread (parallel_map)
fn term(i: USize) -> U64 {
  var v = wrapping_add(to_u64(i), 7u64)
  for _ in 0..48 {
    v = wrapping_mul(v, 131u64)
    v = v ^ (v >> 13u64)
  }
  v
}
fn main() io {
  let values = parallel_map(4usize, 100usize, term)
  println("{values[0]}")
}
""", "declined"),
        ("checked_add", """module checked_add
use std.io (println)
use std.rt (to_int)
use std.thread (parallel_map)
fn main() io {
  let values = parallel_map(4usize, 100usize, fn(i: USize) -> Int { to_int(i) + 1 })
  println("{values[0]}")
}
""", "declined"),
        ("indexing", """module indexing
use std.io (println)
use std.rt (to_int)
use std.thread (parallel_map)
fn main() io {
  var src: List[Int] = List.with_capacity(100usize)
  for i in 0usize..100usize { src.push(to_int(i) * 2) }
  let values = parallel_map(4usize, 100usize, fn(i: USize) -> Int { src[i] })
  println("{values[99]}")
}
""", "declined"),
        ("contracts_helper", """module contracts_helper
use std.io (println)
use std.rt (to_u64, wrapping_add)
use std.thread (parallel_map)
fn h(i: USize) -> U64 {
  requires i != 999usize
  wrapping_add(to_u64(i), 7u64)
}
fn main() io {
  let values = parallel_map(4usize, 100usize, fn(i: USize) -> U64 { h(i) })
  println("{values[0]}")
}
""", "declined"),
        ("while_loop", """module while_loop
use std.io (println)
use std.rt (to_u64, wrapping_add, wrapping_mul)
use std.thread (parallel_map)
fn main() io {
  let values = parallel_map(4usize, 100usize, fn(i: USize) -> U64 {
    var v = to_u64(i)
    var k = 0u64
    while k < 48u64 {
      v = wrapping_mul(v, 131u64)
      k = wrapping_add(k, 1u64)
    }
    v
  })
  println("{values[0]}")
}
""", "declined"),
    ]
    for name, source, expected in cases:
        suite = path / f"{name}.swt"
        suite.write_text(source)
        exe = path / name
        proc = subprocess.run([str(compiler), "build", str(suite), "--release", "--strip",
                               "--no-cache", "--opt-notes", "--json", "-o", str(exe)],
                              capture_output=True, text=True, timeout=180)
        assert proc.returncode == 0, (name, proc.stdout, proc.stderr)
        statuses = [json.loads(line)["status"] for line in proc.stderr.splitlines()
                    if '"parallel-map"' in line]
        assert statuses == [expected], (name, statuses, proc.stderr)
        run_checked([str(exe)])
        print(f"note {name}: {expected}")
    # A user-defined parallel_map must never be matched or rewritten:
    # no parallel-map note, exact results, exact first trap.
    suite = path / "user_defined.swt"
    suite.write_text("""module user_defined
use std.io (println)
use std.rt (argc, to_int)
fn parallel_map(workers: USize, count: USize, body: fn(USize) -> Int) -> List[Int] {
  let _ = workers
  var out: List[Int] = List.with_capacity(count)
  for i in 0usize..count { out.push(body(i)) }
  out
}
fn main() io {
  if argc() > 1usize {
    let values = parallel_map(4usize, 16usize, fn(i: USize) -> Int {
      if i == 2usize { panic("trap-two") }
      if i == 9usize { panic("trap-nine") }
      to_int(i)
    })
    println("{values[0]}")
  } else {
    let values = parallel_map(4usize, 16usize, fn(i: USize) -> Int { to_int(i) * 2 })
    println("{values[15]}")
  }
}
""")
    exe = path / "user_defined"
    proc = subprocess.run([str(compiler), "build", str(suite), "--release", "--strip",
                           "--no-cache", "--opt-notes", "--json", "-o", str(exe)],
                          capture_output=True, text=True, timeout=180)
    assert proc.returncode == 0, (proc.stdout, proc.stderr)
    assert "parallel-map" not in proc.stderr, proc.stderr
    assert run_checked([str(exe)]) == "30\n"
    trapped = subprocess.run([str(exe), "--trap"], capture_output=True, text=True, timeout=30)
    assert trapped.returncode == 101 and "trap-two" in trapped.stderr and "trap-nine" not in trapped.stderr, trapped
    print("user-defined parallel_map: untouched, exact trap")
    # Indirect forwarding: body arrives as a parameter, never a closure
    # literal at the call, so the call must decline and stay serial.
    suite = path / "indirect.swt"
    suite.write_text("""module indirect_case
use std.io (println)
use std.rt (argc, to_int)
use std.thread (parallel_map)
fn apply(workers: USize, count: USize, body: fn(USize) -> Int) io -> List[Int] {
  parallel_map(workers, count, body)
}
fn main() io {
  if argc() > 1usize {
    let values = apply(4usize, 16usize, fn(i: USize) -> Int {
      if i == 2usize { panic("trap-two") }
      if i == 9usize { panic("trap-nine") }
      to_int(i)
    })
    println("{values[0]}")
  } else {
    let values = apply(4usize, 16usize, fn(i: USize) -> Int { to_int(i) * 3 })
    println("{values[15]}")
  }
}
""")
    exe = path / "indirect"
    proc = subprocess.run([str(compiler), "build", str(suite), "--release", "--strip",
                           "--no-cache", "--opt-notes", "--json", "-o", str(exe)],
                          capture_output=True, text=True, timeout=180)
    assert proc.returncode == 0, (proc.stdout, proc.stderr)
    statuses = [json.loads(line)["status"] for line in proc.stderr.splitlines() if '"parallel-map"' in line]
    assert statuses == ["declined"], (statuses, proc.stderr)
    assert run_checked([str(exe)]) == "45\n"
    trapped = subprocess.run([str(exe), "--trap"], capture_output=True, text=True, timeout=30)
    assert trapped.returncode == 101 and "trap-two" in trapped.stderr and "trap-nine" not in trapped.stderr, trapped
    print("indirect call: declined, exact trap")


TRAP_PROGRAMS = {
    "panic": ("""module trap_panic
use std.io (println)
use std.rt (argc, to_int)
use std.thread (parallel_map)
fn main() io {
  let workers = if argc() > 1usize { 4usize } else { 1usize }
  let values = parallel_map(workers, 16usize, fn(i: USize) -> Int {
    if i == 2usize { panic("trap-two") }
    if i == 9usize { panic("trap-nine") }
    to_int(i)
  })
  println("{values[0]}")
}
""", ("trap-two",)),
    "division": ("""module trap_division
use std.io (println)
use std.rt (to_int)
use std.thread (parallel_map)
fn main() io {
  let values = parallel_map(4usize, 16usize, fn(i: USize) -> Int {
    if i == 9usize { panic("trap-nine") }
    100 / (to_int(i) - 2)
  })
  println("{values[0]}")
}
""", ("division by zero",)),
    "overflow": ("""module trap_overflow
use std.io (println)
use std.rt (to_int)
use std.thread (parallel_map)
fn main() io {
  let values = parallel_map(4usize, 16usize, fn(i: USize) -> Int {
    if i == 9usize { panic("trap-nine") }
    if i == 4usize { return 9223372036854775807 + 1 }
    to_int(i)
  })
  println("{values[0]}")
}
""", ("integer overflow",)),
}


def build_trap(compiler, path, name, target=None):
    source_text, _ = TRAP_PROGRAMS[name]
    source = path / f"trap_{name}.swt"
    source.write_text(source_text)
    exe = path / f"trap_{name}"
    flags = ["--release", "--strip"]
    if target:
        flags += ["--target", target]
    build(compiler, source, exe, *flags)
    return exe


def check_traps(exe, name, prefix=()):
    _, expected = TRAP_PROGRAMS[name]
    for extra in ([], ["--parallel"]):
        proc = subprocess.run([*prefix, str(exe), *extra], capture_output=True, text=True, timeout=60)
        assert proc.returncode == 101, (name, extra, proc.returncode, proc.stdout, proc.stderr)
        for text in expected:
            assert text in proc.stderr, (name, extra, proc.stderr)
        assert "trap-nine" not in proc.stderr, (name, extra, proc.stderr)
    print(f"trap {name}: first failing index in order, never trap-nine")


def traps(compiler, path):
    for name in TRAP_PROGRAMS:
        check_traps(build_trap(compiler, path, name), name)
    # Differential: without the optimizer the public entry point is
    # serial by construction, so traps must be identical.
    source = path / "trap_panic_noopt.swt"
    source.write_text(TRAP_PROGRAMS["panic"][0])
    exe = path / "trap_panic_noopt"
    build(compiler, source, exe, "--no-opt", "--strip")
    check_traps(exe, "panic")


def targets(compiler, path):
    qemu = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")
    if not qemu:
        print("aarch64: QEMU unavailable, skipping cross-target checks")
        return
    exe = path / "parmap-aarch64"
    build(compiler, SOURCES / "parmap.swt", exe, "--release", "--strip", "--target", "aarch64-linux")
    out = run_checked([qemu, str(exe)])
    times = parse_times(out)
    assert len({value for _, value in times.values()}) == 1, times
    print("aarch64 workload checksum matches scalar under QEMU")
    for name in TRAP_PROGRAMS:
        check_traps(build_trap(compiler, path, name, "aarch64-linux"), name, prefix=(qemu,))


def race(compiler, path):
    suite = path / "parmap_small_test.swt"
    suite.write_text("""module parmap_small
use std.rt (heap_live_count, to_u64, wrapping_add, wrapping_mul)
use std.thread (parallel_map)
fn term(i: USize) -> U64 {
  var v = wrapping_add(to_u64(i), 9223372036854775797u64)
  for _ in 0..48 {
    v = wrapping_mul(v, 131u64)
    v = v ^ (v >> 13u64)
  }
  v
}
fn exercise() io {
  for n in [0usize, 1usize, 17usize, 4097usize] {
    var expected: List[U64] = List.with_capacity(n)
    for i in 0usize..n { expected.push(term(i)) }
    for workers in [1usize, 4usize] {
      let got = parallel_map(workers, n, fn(i: USize) -> U64 {
        var v = wrapping_add(to_u64(i), 9223372036854775797u64)
        for _ in 0..48 {
          v = wrapping_mul(v, 131u64)
          v = v ^ (v >> 13u64)
        }
        v
      })
      assert got.len() == expected.len()
      for i in 0usize..n { assert got[i] == expected[i] }
    }
  }
  assert heap_live_count() == 0u64
}
test "parmap small" { exercise() }
""")
    for flag in ("--race", "--sanitize"):
        proc = subprocess.run([str(compiler), "test", str(suite), flag, "--human"],
                              capture_output=True, text=True, timeout=300)
        out = proc.stdout + proc.stderr
        assert proc.returncode == 0 and "[PASS] parmap small" in out, out
    print("race and sanitize checks passed on disjoint chunk outputs")


def bench(exe, runs):
    samples = {"scalar": [], "par1": [], "par4": []}
    for run in range(runs):
        extra = ["--swap"] if run % 2 else []
        times = parse_times(run_checked([str(exe), *extra]))
        for key in samples:
            samples[key].append(times[key][0])
    medians = {k: statistics.median(v) for k, v in samples.items()}
    print(f"Milliseconds over {runs} runs (median): "
          + "  ".join(f"{k} {v:.3f}" for k, v in medians.items()))
    assert medians["par4"] < 0.75 * medians["scalar"], medians
    assert medians["par4"] < medians["par1"], medians
    print(f"four workers are repeatable faster: {medians['scalar'] / medians['par4']:.2f}x over scalar")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, default=ROOT / "build/sweat-stage2")
    parser.add_argument("--bench", action="store_true",
                        help="also require a repeatable four-worker win")
    parser.add_argument("--runs", type=int, default=7)
    parser.add_argument("--skip-race", action="store_true")
    args = parser.parse_args()
    if args.runs < 1:
        parser.error("--runs must be positive")
    compiler = args.compiler.resolve()
    with tempfile.TemporaryDirectory(prefix="sweat-parmap-") as tmp:
        path = Path(tmp)
        exe, _ = exactness(compiler, path)
        negatives(compiler, path)
        notes(compiler, path)
        traps(compiler, path)
        targets(compiler, path)
        if not args.skip_race and sys.platform.startswith("linux"):
            race(compiler, path)
        if args.bench:
            bench(exe, args.runs)
    print("parallel_map exactness, rejection, recognition and exact traps passed")


if __name__ == "__main__":
    main()
