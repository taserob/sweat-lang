"""Compare the Sweat planner against pairwise hazards and run the Vulkan example."""

import argparse
import json
import os
from pathlib import Path
import random
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
PKG = ROOT / "packages/render-graph"
PROBE = r'''module graph_probe.main

use render_graph (Graph, Resource, Usage)
use std.rt (to_usize, heap_live_count, heap_alloc_count)
use std.env (args)
use std.io (println)

fn one(spec: String) io fails String {
  var g = Graph.new()
  let n = spec.len() / 9usize
  for r in 0usize..8usize {
    let _ = g.add_resource(Resource(name: "tmp", image: r % 2usize == 1usize, bytes: 64u64,
      pool: 1usize + r % 2usize, initial: Usage.undefined))?
  }
  for _ in 0usize..n { let _ = g.add_pass("step") }
  for i in 0usize..n {
    let predecessor = spec.byte_at(i * 9usize)
    if predecessor != 45u8 { g.after(i, to_usize(predecessor - 65u8))? }
    for r in 0usize..8usize {
      let c = spec.byte_at(i * 9usize + r + 1usize)
      if c == 45u8 { continue }
      let kind = match c {
        87u8 { Usage.compute_write }
        82u8 { Usage.compute_read }
        85u8 { Usage.compute_update }
        84u8 { Usage.transfer_src }
        _ { Usage.transfer_dst }
      }
      g.access(i, r, kind)?
    }
  }
  let plan = g.compile() else {
    println("cycle")
    return
  }
  let order = plan.order()
  var result = "{plan.reserved_bytes()}"
  for w in plan.waves() {
    result = result + " |"
    for j in w.start..w.end { result = result + " {order[j]}" }
  }
  result = result + " #"
  for r in 0usize..8usize {
    match plan.lifetime(r) {
      .some(t) { result = result + " {t.first_wave},{t.last_wave},{t.slot}" }
      .none { result = result + " -" }
    }
  }
  println(result)
}

fn stress() {
  var g = Graph.new()
  let r = g.add_resource(Resource(name: "image", image: true, bytes: 16u64, pool: 0usize, initial: Usage.color_target)) else panic("resource")
  // Two large groups with different image layouts must have one join between them.
  for i in 0usize..8192usize {
    let id = g.add_pass("read")
    let usage = if i < 4096usize { Usage.sampled } else { Usage.transfer_src }
    assert g.access(id, r, usage).is_ok()
  }
  let plan = g.compile() else panic("groups")
  let waves = plan.waves()
  assert waves.len() == 2usize && waves[0usize].end == 4096usize
  assert plan.barriers().len() == 2usize
  var chain = Graph.new()
  for i in 0usize..8192usize {
    let id = chain.add_pass("chain")
    if i > 0usize { assert chain.after(id - 1usize, id).is_ok() }
  }
  let deep = chain.compile() else panic("chain")
  let n = heap_alloc_count()
  var total = 0usize
  for wave in deep.waves() { total += wave.end - wave.start }
  assert deep.waves().len() == 8192usize && deep.order()[0usize] == 8191usize
  assert total == 8192usize && heap_alloc_count() == n
}

fn run() io {
  let argv = args()
  for i in 1usize..argv.len() { assert one(argv[i]).is_ok() }
  stress()
}

fn main() io {
  run()
  assert heap_live_count() == 0
}
'''


def oracle(rows, dependencies):
    # Independent, deliberately quadratic reference. Equal-layout reads can overlap.
    pred = [{j} if j is not None else set() for j in dependencies]
    for i, row in enumerate(rows):
        for j in range(i):
            for r, (a, b) in enumerate(zip(rows[j], row)):
                if "-" in (a, b):
                    continue
                if a in "WUD" or b in "WUD" or (r % 2 and a != b):
                    pred[i].add(j)
    done, waves = set(), []
    while len(done) != len(rows):
        ready = [i for i, needs in enumerate(pred) if i not in done and needs <= done]
        if not ready:
            return None
        done.update(ready)
        waves.append(ready)
    return waves


def cases():
    rng = random.Random(98761)
    for i in range(144):
        n = rng.randrange(1, 25)
        deps = []
        rows = []
        seen = set()
        for p in range(n):
            limit = n if i % 3 == 0 else p
            deps.append(rng.randrange(limit) if limit and rng.random() < 0.35 else None)
            row = []
            for r in range(8):
                kind = rng.choice("WDRRTU" if r in seen else "WD") if rng.random() < 0.16 else "-"
                if kind != "-":
                    seen.add(r)
                row.append(kind)
            rows.append("".join(row))
        spec = "".join(("-" if d is None else chr(65 + d)) + row for d, row in zip(deps, rows))
        yield spec, rows, oracle(rows, deps)


def verify(output, suite):
    results = output.splitlines()
    assert len(results) == len(suite)
    for result, (spec, rows, waves) in zip(results, suite):
        if waves is None:
            assert result == "cycle", (spec, result)
            continue
        order, lifetimes = result.split(" #")
        cost, *actual = order.split(" |")
        assert [list(map(int, w.split())) for w in actual] == waves, (spec, result, waves)
        intervals = {}
        kinds = {}
        assert len(lifetimes.split()) == 8
        for r, item in enumerate(lifetimes.split()):
            uses = [i for i, w in enumerate(waves) if any(rows[p][r] != "-" for p in w)]
            if not uses:
                assert item == "-"
                continue
            start, end, slot = map(int, item.split(","))
            assert (start, end) == (min(uses), max(uses))
            assert kinds.setdefault(slot, r % 2) == r % 2
            for lo, hi in intervals.setdefault(slot, []):
                assert end < lo or start > hi, (spec, result)
            intervals[slot].append((start, end))
        peak = sum(max(sum(lo <= w <= hi for s in intervals if kinds[s] == k for lo, hi in intervals[s])
                       for w in range(len(waves))) for k in range(2))
        assert len(intervals) == peak and int(cost) == 64 * peak


def run(*argv, env=None):
    proc = subprocess.run(argv, capture_output=True, text=True, timeout=60, env=env)
    assert proc.returncode == 0, (argv[:4], proc.stdout[-600:], proc.stderr[-1200:])
    return proc.stdout


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, default=ROOT / "build/sweat-stage2")
    parser.add_argument("--qemu", action="store_true")
    opts = parser.parse_args()
    cc = opts.compiler.resolve()
    suite = list(cases())
    specs = [item[0] for item in suite]
    with tempfile.TemporaryDirectory(prefix="sweat-graph-") as name:
        root = Path(name)
        (root / "src").mkdir()
        (root / "src/main.swt").write_text(PROBE)
        (root / "sweat.json").write_text(json.dumps({
            "name": "graph_probe", "src": "src", "dependencies": {"render_graph": {"path": str(PKG)}}
        }))
        exe = root / "probe"
        print(run(cc, "test", PKG, "--human").strip())
        for flags in (["--no-opt"], ["--release"]):
            run(cc, "build", root, "--forbid-unsafe", "--no-cache", "--human", *flags, "-o", exe)
            verify(run(exe, *specs), suite)
            print(f"{flags[0]} passed {len(suite)} graphs and deep/wide stress")
        if opts.qemu:
            emulator = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")
            assert emulator, "missing AArch64 emulator"
            run(cc, "build", root, "--target", "aarch64-linux", "--release", "--no-cache", "-o", exe)
            verify(run(emulator, exe, *specs), suite)
            print("AArch64 passed")
        if os.uname().machine == "x86_64":
            run(cc, "build", PKG / "example", "--forbid-unsafe", "--release", "--link-c", "--no-cache", "--human", "-o", exe)
            trial = subprocess.run([exe], capture_output=True, text=True, timeout=30,
                                   env=dict(os.environ, SWEAT_VK_VALIDATE="1"))
            if trial.returncode == 2 and not os.getenv("SWEAT_REQUIRE_VULKAN"):
                print("Vulkan unavailable", trial.stderr.strip())
                return
            assert trial.returncode == 0, (trial.returncode, trial.stderr)
            assert "pixels=8192 slots=3 waves=5 barriers=6 draw_allocations=0" in trial.stdout
            print(trial.stdout.strip())


if __name__ == "__main__":
    main()
