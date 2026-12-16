"""Opt-in Linux x86-64 soak with per-child address limits and OOM controls."""
import argparse
from pathlib import Path
import re
import subprocess
import tempfile
import time

from test_concurrency import SOURCES, build, stress

ROOT = SOURCES.parents[1]


def limited(exe, mib):
    # prlimit applies only to the child, including all of its Sweat threads.
    limit = mib * 1024 * 1024
    return ["prlimit", f"--as={limit}:{limit}", "--", exe]


def pressure(compiler, tmp):
    exe = tmp / "pressure"
    build(compiler, "pressure.swt", exe, "--hardened", "--release")
    for mib in (128, 32, 128):
        result = subprocess.run(limited(exe, mib), text=True, capture_output=True, timeout=10)
        if mib == 32:
            assert result.returncode == 101 and "panic" in result.stderr, result
        else:
            assert result.returncode == 0, result
    print("64 MiB allocation succeeded, failed under 32 MiB and succeeded in a fresh process", flush=True)


def soak(compiler, tmp, seconds):
    # Keep ONE allocator alive for the whole run, checking counters between
    # rounds. Separate processes exercise worker cancellation and fd cleanup.
    source = (SOURCES / "mappings.swt").read_text().split("fn main() io {")[0]
    source += """fn main() io {
  let start = monotonic_ns()
  var rounds = 0
  var next = 60000000000u64
  loop {
    assert run() == 3456
    assert heap_live_count() == 0u64
    assert heap_alloc_count() == heap_free_count()
    rounds += 1
    let elapsed = monotonic_ns() - start
    if elapsed >= next {
      let minutes = elapsed / 60000000000u64
      let allocations = rounds * 3456
      println("minutes {minutes} allocations {allocations} live 0")
      next = (minutes + 1u64) * 60000000000u64
    }
    if elapsed >= DURATIONu64 { break }
  }
  println("rounds {rounds}")
}
""".replace("DURATION", str(seconds * 1_000_000_000))
    src = tmp / "soak.swt"
    src.write_text(source)
    exe = tmp / "soak"
    build(compiler, src, exe, "--release", "--hardened")
    for case in ("reactor", "stress"):
        build(compiler, case + ".swt", tmp / case, "--release", "--hardened")
    start = time.monotonic()
    cycles = 0
    # A failed worker check must stop the allocator immediately, even on a
    # multi-hour run. Stream checkpoints to disk so the child's pipe
    # cannot fill while the parent is testing worker progress.
    progress = (tmp / "progress").open("w+")
    task = subprocess.Popen(limited(exe, 256), text=True, stdout=progress)
    offset = 0
    last_progress = start
    try:
        while True:
            stress(tmp / "reactor")
            stress(tmp / "stress")
            cycles += 1
            if cycles % 10 == 0:
                with (tmp / "progress").open() as reader:
                    reader.seek(offset)
                    for line in reader:
                        if line.startswith("minutes "):
                            print(line.strip(), flush=True)
                            last_progress = time.monotonic()
                    offset = reader.tell()
                if time.monotonic() - last_progress > 150:
                    raise TimeoutError("allocator stopped reporting progress")
            if task.poll() is not None:
                break
            if time.monotonic() - start > seconds + 30:
                raise TimeoutError("allocator failed to finish")
            if cycles % 100 == 0:
                print(f"{cycles} thread and reactor cycles", flush=True)
            time.sleep(0.2)
    finally:
        if task.poll() is None:
            task.kill()
        task.wait()
        progress.close()
        output = (tmp / "progress").read_text().splitlines()
    elapsed = time.monotonic() - start
    assert task.returncode == 0 and elapsed >= seconds, (task.returncode, output)
    for line in (tmp / "progress").read_text()[offset:].splitlines():
        print(line, flush=True)
    match = re.fullmatch(r"rounds ([1-9]\d*)", output[-1])
    assert match, output
    print(f"{elapsed:.1f}s, {int(match[1]) * 3456:,} allocations, {cycles} thread and reactor cycles")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--compiler", type=Path, default=ROOT / "build/sweat-stage2")
    parser.add_argument("--seconds", type=int, default=60, help="use 7200 for a two-hour run")
    args = parser.parse_args()
    if not 1 <= args.seconds <= 86400:
        parser.error("--seconds must be in 1..86400")
    with tempfile.TemporaryDirectory(prefix="sweat-soak-") as directory:
        pressure(args.compiler, Path(directory))
        soak(args.compiler, Path(directory), args.seconds)
