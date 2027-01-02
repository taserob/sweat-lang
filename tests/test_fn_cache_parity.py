#!/usr/bin/env python3
"""Per-function machine-code cache replay parity across ELF, Mach-O, and PE targets.

Verifies for every supported native target mode:
  1. Linux x86-64 ELF
  2. Linux AArch64 ELF
  3. macOS ARM64 Mach-O (minimal)
  4. macOS ARM64 Mach-O (--desktop-runtime)
  5. Windows x86-64 PE (minimal)
  6. Windows x86-64 PE (--desktop-runtime)

For each target:
  - Cold build populates per-function cache entries (`fn-cache: ... misses=...`).
  - A 1-line edit to a single function hits the per-function cache for unchanged
    functions with high hit rate.
  - The cached rebuild binary is byte-identical to a `--no-cache` clean build.
  - Executed stdout matches on runnable hosts (x86-64 native, AArch64 via QEMU).
"""

import argparse
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

FN_CACHE_RE = re.compile(r"fn-cache: hits=(\d+) misses=(\d+) skipped=(\d+)")


def make_core_source(beta_val: int) -> str:
    return f"""@inline(never)
fn alpha(x: Int) -> Int {{
  var acc = x
  var i = 0
  while i < 12 {{
    if (i % 2) == 0 {{
      acc = acc + i * 3 + 1
    }} else {{
      acc = acc + i + 2
    }}
    i += 1
  }}
  acc
}}

@inline(never)
fn beta(x: Int) -> Int {{
  var acc = x + {beta_val}
  var i = 0
  while i < 8 {{
    acc = acc + i * 2 + 1
    i += 1
  }}
  acc
}}

@inline(never)
fn gamma(x: Int) -> Int {{
  var acc = x * 3
  var i = 0
  while i < 10 {{
    acc = acc + (i ^ 5) + 7
    i += 1
  }}
  acc
}}

@inline(never)
fn delta(x: Int) -> Int {{
  var acc = x + 19
  var i = 0
  while i < 9 {{
    acc = acc + i * 4 - 3
    i += 1
  }}
  acc
}}

@inline(never)
fn epsilon(x: Int) -> Int {{
  var acc = alpha(x) + gamma(x)
  var i = 0
  while i < 6 {{
    acc = acc + delta(i)
    i += 1
  }}
  acc
}}

@inline(never)
fn zeta(x: Int) -> Int {{
  var acc = x * 7
  var i = 0
  while i < 11 {{
    acc = acc + i * i + 3
    i += 1
  }}
  acc
}}

@inline(never)
fn eta(x: Int) -> Int {{
  var acc = zeta(x) + alpha(x + 1)
  var i = 0
  while i < 5 {{
    acc = acc + gamma(i)
    i += 1
  }}
  acc
}}

@inline(never)
fn theta(x: Int) -> Int {{
  var acc = x + 31
  var i = 0
  while i < 7 {{
    acc = acc + (i * 5)
    i += 1
  }}
  acc
}}

fn main() io -> Unit {{
  let v = eta(5) + epsilon(4) + theta(3) + beta(5)
  if v > 0 {{
    print("ok\\n")
  }}
}}
"""


def make_runtime_source(beta_val: int) -> str:
    return f"""use std.io (println)

@inline(never)
fn alpha(x: Int) -> Int {{
  var acc = x
  var i = 0
  while i < 12 {{
    acc = acc + i * 3 + 1
    i += 1
  }}
  acc
}}

@inline(never)
fn beta(x: Int) -> Int {{
  var acc = x + {beta_val}
  var i = 0
  while i < 8 {{
    acc = acc + i * 2 + 1
    i += 1
  }}
  acc
}}

@inline(never)
fn list_sum(x: Int) -> Int {{
  var items: List[Int] = []
  var i = 0
  while i < 6 {{
    items.push(x + i)
    i += 1
  }}
  var sum = 0
  var j: USize = 0usize
  while j < items.len() {{
    sum = sum + items[j]
    j += 1usize
  }}
  sum
}}

@inline(never)
fn gamma(x: Int) -> Int {{
  alpha(x) + list_sum(x)
}}

fn main() io -> Unit {{
  let v = gamma(5) + beta(5)
  println(String.from_int(v))
}}
"""


def make_replay_source(value: int) -> str:
    # The same edit changes an implicit Zeroize helper on ELF and a Drop
    # target on Mach-O and PE. An unresolved first call used to leave the
    # shared name index pointing into reclaimed arena storage.
    raw_type = "Int" if value == 10 else "I64"
    return f"""@derive(Zeroize)
enum Packet {{ raw({raw_type})
  pair(Int)
}}
struct Sink {{ x: Int }}
impl Drop for Sink {{
  fn drop(inout self) {{ self.x = self.x + {value} }}
}}
@inline(never)
fn wipe() -> Int {{
  var s = Sink(x: 1)
  var p = Packet.raw(7)
  p.zeroize()
  valid_a(1) + valid_b(2) + valid_c(3) + s.x
}}
@inline(never) fn helper_a(x: Int) -> Int {{ x * 2 + 1 }}
@inline(never) fn helper_b(x: Int) -> Int {{ x * 3 + 1 }}
@inline(never) fn helper_c(x: Int) -> Int {{ x * 5 + 1 }}
@inline(never) fn valid_a(x: Int) -> Int {{ helper_a(x) + 4 }}
@inline(never) fn valid_b(x: Int) -> Int {{ helper_b(x) + 5 }}
@inline(never) fn valid_c(x: Int) -> Int {{ helper_c(x) + 6 }}
fn main() io {{
  var s = Sink(x: 3)
  if wipe() + s.x > 0 {{ print("ok\\n") }}
}}
"""


def make_writer_source(value: int, heap_first: bool) -> str:
    calls = [f"local.write_int_line({value})?", "heap.write_int_line(42)?"]
    if heap_first:
        calls.reverse()
    return f"""use std.io (BufWriter, StackBufWriter)
fn main() io fails IoError {{
  var local = StackBufWriter.new(1)
  var heap = BufWriter.with_capacity(1, 128usize)
  {calls[0]}
  {calls[1]}
  local.flush()?
  heap.flush()?
}}
"""


TARGETS = [
    ("x86_64-elf", []),
    ("aarch64-elf", ["--target", "aarch64"]),
    ("macos-aarch64-min", ["--target", "macos-aarch64"]),
    ("macos-aarch64-rt", ["--target", "macos-aarch64", "--desktop-runtime"]),
    ("windows-x64-min", ["--target", "windows-x64"]),
    ("windows-x64-rt", ["--target", "windows-x64", "--desktop-runtime"]),
]

RUNTIME_TARGETS = [
    ("x86_64-elf", []),
    ("aarch64-elf", ["--target", "aarch64"]),
    ("macos-aarch64-rt", ["--target", "macos-aarch64", "--desktop-runtime"]),
    ("windows-x64-rt", ["--target", "windows-x64", "--desktop-runtime"]),
]


def parse_fn_cache(stderr: str):
    m = FN_CACHE_RE.search(stderr)
    if not m:
        return None
    return int(m.group(1)), int(m.group(2)), int(m.group(3))


def check_target(
    compiler: Path,
    root: Path,
    label: str,
    flags: list[str],
    make_src,
    min_hits: int,
    min_rate: float,
    qemu_a64: str | None,
):
    pkg = root / label
    (pkg / "src").mkdir(parents=True)
    (pkg / "sweat.json").write_text(json.dumps({"name": label.replace("-", "_")}))
    src = pkg / "src/main.swt"
    cache = root / f"cache-{label}"
    cached = root / f"out-{label}-cached"
    fresh = root / f"out-{label}-fresh"
    env = {**os.environ, "SWEAT_CACHE_TRACE": "1"}

    def build(dest: Path, extra: list[str]):
        cmd = [str(compiler), "build", str(pkg), "--release", "--strip", "--human", *flags, *extra, "-o", str(dest)]
        return subprocess.run(cmd, env=env, cwd=root, capture_output=True, text=True, check=True, timeout=60)

    # 1. Cold build populates per-function cache.
    src.write_text(make_src(10))
    cold = build(cached, ["--incremental", "--cache-dir", str(cache)])
    cold_stats = parse_fn_cache(cold.stderr)
    assert cold_stats is not None, (label, "missing fn-cache trace on cold build", cold.stderr)
    c_hits, c_misses, c_skipped = cold_stats
    assert c_misses >= min_hits, (label, "expected cold misses >=", min_hits, cold_stats, cold.stderr)

    # 2. An edit must preserve cache hits for unchanged functions.
    src.write_text(make_src(99))
    warm = build(cached, ["--incremental", "--cache-dir", str(cache)])
    warm_stats = parse_fn_cache(warm.stderr)
    assert warm_stats is not None, (label, "missing fn-cache trace on 1-line edit", warm.stderr)
    w_hits, w_misses, w_skipped = warm_stats
    total = w_hits + w_misses + w_skipped
    rate = (w_hits / total) if total else 0.0
    hit_of_cacheable = (w_hits / (w_hits + w_misses)) if (w_hits + w_misses) else 0.0
    assert w_hits >= min_hits and rate >= min_rate and hit_of_cacheable >= 0.65, (
        label, "low fn-cache hit rate", warm_stats, rate, hit_of_cacheable, warm.stderr
    )

    # 3. Byte-identity against --no-cache clean build.
    build(fresh, ["--no-cache"])
    cached_bytes = cached.read_bytes()
    fresh_bytes = fresh.read_bytes()
    assert cached_bytes == fresh_bytes, (
        label,
        f"cached binary differs from --no-cache ({len(cached_bytes)} vs {len(fresh_bytes)} bytes)",
    )

    # 4. Execute when runnable on this host.
    if label.startswith("x86_64-elf"):
        out_c = subprocess.check_output([str(cached)], text=True, timeout=10).strip()
        out_f = subprocess.check_output([str(fresh)], text=True, timeout=10).strip()
        assert out_c == out_f and out_c != "", (label, out_c, out_f)
    elif label.startswith("aarch64-elf") and qemu_a64:
        out_c = subprocess.check_output([qemu_a64, str(cached)], text=True, timeout=15).strip()
        out_f = subprocess.check_output([qemu_a64, str(fresh)], text=True, timeout=15).strip()
        assert out_c == out_f and out_c != "", (label, out_c, out_f)

    if label.endswith("-first"):
        # The writer methods haven't changed, but their fast path depends
        # on all the calls in this image using a valid file descriptor.
        src.write_text(make_src(99).replace("StackBufWriter.new(1)", "StackBufWriter.new(-1)"))
        build(cached, ["--incremental", "--cache-dir", str(cache)])
        build(fresh, ["--no-cache"])
        assert cached.read_bytes() == fresh.read_bytes(), (label, "stale writer descriptor proof")
        result = subprocess.run([cached], capture_output=True, timeout=10)
        assert result.returncode != 0 and not result.stdout, (label, result)

    print(
        f"  [PASS] {label:24s} cold=({c_hits}/{c_misses}/{c_skipped}) "
        f"warm=({w_hits}/{w_misses}/{w_skipped}) hit_rate={rate * 100:.1f}% "
        f"bytes={len(cached_bytes)} byte_identical=True"
    )


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--compiler", type=Path, default=Path("build/sweat-stage2"))
    args = parser.parse_args()
    compiler = args.compiler.resolve()
    qemu_a64 = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        print("Core parity (all 6 target modes):")
        for name, flags in TARGETS:
            # Desktop-runtime targets include embedded darwin_rt / win_rt helpers
            # that touch global/BSS state and are intentionally skipped.
            min_rate = 0.20 if name in ("macos-aarch64-rt", "windows-x64-rt") else 0.70
            check_target(compiler, root, name, flags, make_core_source, 6, min_rate, qemu_a64)
        print("Runtime-helper parity (4 full-runtime targets):")
        for name, flags in RUNTIME_TARGETS:
            check_target(compiler, root, f"{name}-rtlib", flags, make_runtime_source, 1, 0.05, qemu_a64)
        # The two entry points share a conversion body. Replaying the first
        # without its image-local label would emit a second copy on a hit.
        for first in ("heap", "stack"):
            check_target(compiler, root, f"x86_64-elf-{first}-first", [],
                         lambda v: make_writer_source(v, first == "heap"), 1, 0.05, qemu_a64)
        for name, flags in TARGETS:
            if name == "aarch64-elf" or name.endswith("-min"):
                check_target(compiler, root, f"{name}-replay", flags, make_replay_source, 7, 0.50, qemu_a64)
    print("Per-function cache parity passed across all targets")


if __name__ == "__main__":
    main()
