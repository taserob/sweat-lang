#!/usr/bin/env python3
"""Repeatable tests for LayoutCache fresh-frame sync (compute_fresh).

Covers, with a compiler built from the integrated sources (sweat 1.1.7):

1. Inline Sweat tests in packages/sweat-ui: fresh-frame parity vs
   LayoutTree.compute[_scaled] on actually rebuilt trees (identical,
   style/intrinsic tweaks, resize, scale, topology/reorder/reparent,
   count and root changes, malformed-topology rejection, cleared-tree
   rebuilds, unknown-direction fallback, seeded sweeps).
2. A probe consumer that, per scenario, builds a brand-new LayoutTree
   every frame and times only the compute: full compute vs
   compute_fresh on unchanged, leaf-change, and style-change frames.
   It reports per-scenario totals/percentiles, cache work counters
   (visits, fallbacks, changed nodes), final-state parity diffs vs a
   full-compute twin, and retained heap growth after warmup.

Python standard library only.
"""

import argparse
import json
import statistics
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

PROBE = r'''module layout_cache_probe.main

use std.io (println)
use std.rt (to_i32, to_int, to_usize, f64_to_int, heap_live_count)
use std.time (monotonic_ns)
use sweat_ui.cache (LayoutCache)
use sweat_ui.layout (Rect, Edges, LayoutStyle, LayoutTree, JUSTIFY_BETWEEN, ALIGN_CENTER)

const FRAMES: Int = 1000
const VIEW_W: F64 = 800.0
const VIEW_H: F64 = 600.0

fn rect_eq(a: Rect, b: Rect) -> Bool {
  a.x == b.x && a.y == b.y && a.w == b.w && a.h == b.h
}

fn trees_diff(a: LayoutTree, b: LayoutTree) -> Int {
  if a.nodes.len() != b.nodes.len() { return 1000000 }
  var d = 0
  if a.scale != b.scale { d += 1 }
  var i = 0usize
  while i < a.nodes.len() {
    let x = a.nodes[i]
    let y = b.nodes[i]
    if !rect_eq(x.rect, y.rect) { d += 1 }
    if !rect_eq(x.clip, y.clip) { d += 1 }
    if !rect_eq(x.visible, y.visible) { d += 1 }
    i += 1usize
  }
  d
}

/* Deterministic 207-node frame built from scratch (the bench shape).
   leaf_w drives the last auto-width content child; tweak==1 restyles
   content child 77; extra appends inert root children (count change). */
fn build_probe_frame(leaf_w: F64, tweak: USize, extra: USize) -> (LayoutTree, I32) {
  var tree = LayoutTree.new()
  var root_s = LayoutStyle.col(8.0)
  root_s.padding = Edges.all(16.0)
  let root = tree.add_node(-1i32, root_s, 0.0, 0.0)
  var header_s = LayoutStyle.row(10.0)
  header_s.height = 48.0
  header_s.justify = JUSTIFY_BETWEEN
  header_s.align = ALIGN_CENTER
  let header = tree.add_node(root, header_s, 0.0, 0.0)
  let _hl = tree.add_node(header, LayoutStyle.fixed(200.0, 32.0), 0.0, 0.0)
  let _hr = tree.add_node(header, LayoutStyle.fixed(120.0, 32.0), 0.0, 0.0)
  var body_s = LayoutStyle.row(16.0)
  body_s.flex_grow = 1.0
  let body = tree.add_node(root, body_s, 0.0, 0.0)
  var side_s = LayoutStyle.col(4.0)
  side_s.width = 180.0
  let sidebar = tree.add_node(body, side_s, 0.0, 0.0)
  var main_s = LayoutStyle.col(2.0)
  main_s.flex_grow = 1.0
  let content = tree.add_node(body, main_s, 0.0, 0.0)
  var i = 0usize
  while i < 40usize {
    let _row = tree.add_node(sidebar, LayoutStyle.fixed(160.0, 24.0), 0.0, 0.0)
    i += 1usize
  }
  var j = 0usize
  while j < 160usize {
    if tweak == 1usize && j == 77usize {
      let _t = tree.add_node(content, LayoutStyle.fixed(300.0, 20.0), 0.0, 0.0)
    } else if j % 3usize == 0usize {
      var pct_s = LayoutStyle.base()
      pct_s.width_pct = 80.0
      pct_s.height = 20.0
      let _p = tree.add_node(content, pct_s, 0.0, 0.0)
    } else if j % 3usize == 1usize {
      let _f = tree.add_node(content, LayoutStyle.fixed(240.0, 20.0), 0.0, 0.0)
    } else {
      var auto_s = LayoutStyle.base()
      auto_s.height = 20.0
      var iw = 90.0
      if j == 158usize { iw = leaf_w }
      let _a = tree.add_node(content, auto_s, iw, 20.0)
    }
    j += 1usize
  }
  var e = 0usize
  while e < extra {
    let _x = tree.add_node(root, LayoutStyle.fixed(10.0, 10.0), 0.0, 0.0)
    e += 1usize
  }
  (tree, root)
}

fn check_case(inout cache: LayoutCache, name: String, leaf_w: F64, tweak: USize, extra: USize, vw: F64, vh: F64, scale: F64) -> Int {
  var built = build_probe_frame(leaf_w, tweak, extra)
  var frame = built.0
  let root = built.1
  var built2 = build_probe_frame(leaf_w, tweak, extra)
  var plain = built2.0
  var ok = false
  if scale == 1.0 {
    ok = cache.compute_fresh(inout frame, root, vw, vh)
    plain.compute(root, vw, vh)
  } else {
    ok = cache.compute_fresh_scaled(inout frame, root, vw, vh, scale)
    plain.compute_scaled(root, vw, vh, scale)
  }
  if !ok { return -1 }
  let ct = cache.tree
  trees_diff(plain, frame) + trees_diff(plain, ct)
}

fn sort_u64(xs: List[U64]) -> List[U64] {
  var r = xs
  var i = 1usize
  while i < r.len() {
    let v = r[i]
    var j = i
    while j > 0usize && r[j - 1usize] > v {
      r[j] = r[j - 1usize]
      j -= 1usize
    }
    r[j] = v
    i += 1usize
  }
  r
}

fn percentile(sorted: List[U64], p: USize) -> U64 {
  let n = sorted.len()
  if n == 0usize { return 0u64 }
  var rank = (p * n + 99usize) / 100usize
  if rank < 1usize { rank = 1usize }
  if rank > n { rank = n }
  sorted[rank - 1usize]
}

fn live_delta(later: U64, earlier: U64) -> Int {
  to_int(later) - to_int(earlier)
}

fn report(name: String, times: List[U64], diffs: Int, visits: USize, fallbacks: USize, changed: USize, retained: Int) io -> Unit {
  let sorted = sort_u64(times)
  var total_ns = 0u64
  var ti = 0usize
  while ti < times.len() {
    total_ns += times[ti]
    ti += 1usize
  }
  println("{\"scenario\":\"{name}\",\"frames\":{FRAMES},\"ns\":{total_ns},\"p50_ns\":{percentile(sorted, 50usize)},\"p95_ns\":{percentile(sorted, 95usize)},\"final_diffs\":{diffs},\"visits\":{visits},\"fallbacks\":{fallbacks},\"changed_nodes\":{changed},\"retained_delta\":{retained}}")
}

fn main() io -> Unit {
  /* correctness on actually rebuilt trees */
  var cache = LayoutCache.new()
  println("{\"scenario\":\"base\",\"diffs\":{check_case(inout cache, \"base\", 90.0, 0usize, 0usize, 800.0, 600.0, 1.0)}}")
  println("{\"scenario\":\"identical\",\"diffs\":{check_case(inout cache, \"identical\", 90.0, 0usize, 0usize, 800.0, 600.0, 1.0)}}")
  println("{\"scenario\":\"leaf_change\",\"diffs\":{check_case(inout cache, \"leaf\", 131.0, 0usize, 0usize, 800.0, 600.0, 1.0)}}")
  println("{\"scenario\":\"leaf_back\",\"diffs\":{check_case(inout cache, \"leafback\", 90.0, 0usize, 0usize, 800.0, 600.0, 1.0)}}")
  println("{\"scenario\":\"style_change\",\"diffs\":{check_case(inout cache, \"style\", 90.0, 1usize, 0usize, 800.0, 600.0, 1.0)}}")
  println("{\"scenario\":\"resize\",\"diffs\":{check_case(inout cache, \"resize\", 90.0, 1usize, 0usize, 640.0, 480.0, 1.0)}}")
  println("{\"scenario\":\"scale\",\"diffs\":{check_case(inout cache, \"scale\", 90.0, 1usize, 0usize, 640.0, 480.0, 2.0)}}")
  println("{\"scenario\":\"count_change\",\"diffs\":{check_case(inout cache, \"count\", 90.0, 1usize, 3usize, 800.0, 600.0, 1.0)}}")
  println("{\"scenario\":\"count_back\",\"diffs\":{check_case(inout cache, \"countback\", 90.0, 1usize, 0usize, 800.0, 600.0, 1.0)}}")

  /* malformed fresh frame: rejected, snapshot intact */
  var bad_built = build_probe_frame(90.0, 1usize, 0usize)
  var bad = bad_built.0
  let bad_root = bad_built.1
  var bn = bad.nodes[1usize]
  bn.next_sibling = 1i32
  bad.nodes[1usize] = bn
  let rejected_before = cache.stats.fresh_rejected
  let ok_bad = cache.compute_fresh(inout bad, bad_root, 800.0, 600.0)
  println("{\"scenario\":\"malformed\",\"ok\":{ok_bad},\"rejected_delta\":{cache.stats.fresh_rejected - rejected_before}}")
  println("{\"scenario\":\"after_malformed\",\"diffs\":{check_case(inout cache, \"after\", 90.0, 1usize, 0usize, 800.0, 600.0, 1.0)}}")

  /* timing: a fresh tree is built untimed every frame; only the compute
     (full, or sync+incremental) is timed. Final frames are diffed
     against a full-compute twin. */
  var times: List[U64] = List.empty()
  var f = 0
  while f < FRAMES {
    var built = build_probe_frame(90.0, 0usize, 0usize)
    var tree = built.0
    let root = built.1
    let t0 = monotonic_ns()
    tree.compute(root, VIEW_W, VIEW_H)
    times.push(monotonic_ns() - t0)
    f += 1
  }
  var twin_built = build_probe_frame(90.0, 0usize, 0usize)
  var twin = twin_built.0
  twin.compute(twin_built.1, VIEW_W, VIEW_H)
  var last_built = build_probe_frame(90.0, 0usize, 0usize)
  var last = last_built.0
  last.compute(last_built.1, VIEW_W, VIEW_H)
  report("full_rebuilt", times, trees_diff(twin, last), 0usize, 0usize, 0usize, 0)

  /* warm the fresh cache, then measure unchanged rebuilt frames */
  var warm_built = build_probe_frame(131.0, 0usize, 0usize)
  var warm = warm_built.0
  assert cache.compute_fresh(inout warm, warm_built.1, VIEW_W, VIEW_H)
  let live_warm = heap_live_count()
  cache.reset_stats()
  times = List.empty()
  f = 0
  while f < FRAMES {
    var built = build_probe_frame(131.0, 0usize, 0usize)
    var tree = built.0
    let t0 = monotonic_ns()
    assert cache.compute_fresh(inout tree, built.1, VIEW_W, VIEW_H)
    times.push(monotonic_ns() - t0)
    f += 1
  }
  var twin2_built = build_probe_frame(131.0, 0usize, 0usize)
  var twin2 = twin2_built.0
  twin2.compute(twin2_built.1, VIEW_W, VIEW_H)
  var last2_built = build_probe_frame(131.0, 0usize, 0usize)
  var last2 = last2_built.0
  assert cache.compute_fresh(inout last2, last2_built.1, VIEW_W, VIEW_H)
  report("fresh_unchanged", times, trees_diff(twin2, last2), cache.stats.visits, cache.stats.fresh_fallbacks, cache.stats.fresh_changed_nodes, live_delta(heap_live_count(), live_warm))

  /* leaf intrinsic alternates every frame (131 is the warm value) */
  cache.reset_stats()
  times = List.empty()
  f = 0
  while f < FRAMES {
    var lw = 131.0
    if f % 2 == 0 { lw = 90.0 }
    var built = build_probe_frame(lw, 0usize, 0usize)
    var tree = built.0
    let t0 = monotonic_ns()
    assert cache.compute_fresh(inout tree, built.1, VIEW_W, VIEW_H)
    times.push(monotonic_ns() - t0)
    f += 1
  }
  var twin3_built = build_probe_frame(131.0, 0usize, 0usize)
  var twin3 = twin3_built.0
  twin3.compute(twin3_built.1, VIEW_W, VIEW_H)
  var last3_built = build_probe_frame(131.0, 0usize, 0usize)
  var last3 = last3_built.0
  assert cache.compute_fresh(inout last3, last3_built.1, VIEW_W, VIEW_H)
  report("fresh_leaf_change", times, trees_diff(twin3, last3), cache.stats.visits, cache.stats.fresh_fallbacks, cache.stats.fresh_changed_nodes, live_delta(heap_live_count(), live_warm))

  /* one content row's style alternates every frame */
  cache.reset_stats()
  times = List.empty()
  f = 0
  while f < FRAMES {
    var tw = 0usize
    if f % 2 == 1 { tw = 1usize }
    var built = build_probe_frame(131.0, tw, 0usize)
    var tree = built.0
    let t0 = monotonic_ns()
    assert cache.compute_fresh(inout tree, built.1, VIEW_W, VIEW_H)
    times.push(monotonic_ns() - t0)
    f += 1
  }
  var twin4_built = build_probe_frame(131.0, 1usize, 0usize)
  var twin4 = twin4_built.0
  twin4.compute(twin4_built.1, VIEW_W, VIEW_H)
  var last4_built = build_probe_frame(131.0, 1usize, 0usize)
  var last4 = last4_built.0
  assert cache.compute_fresh(inout last4, last4_built.1, VIEW_W, VIEW_H)
  report("fresh_style_change", times, trees_diff(twin4, last4), cache.stats.visits, cache.stats.fresh_fallbacks, cache.stats.fresh_changed_nodes, live_delta(heap_live_count(), live_warm))
  println("LAYOUT_CACHE_PROBE_OK")
}
'''


def run(command, cwd=ROOT, timeout=300):
    result = subprocess.run(
        [str(x) for x in command], cwd=cwd, capture_output=True,
        text=True, timeout=timeout,
    )
    assert result.returncode == 0, (
        f"command {command} exited {result.returncode}\n{result.stdout}\n{result.stderr}")
    return result.stdout + result.stderr


def inline_tests(compiler):
    out = run([compiler, "test", "packages/sweat-ui"])
    passed = out.count("[PASS]")
    failed = out.count("[FAIL]")
    assert failed == 0, out
    for name in ("fresh frame falls back first then reuses unchanged frames",
                 "fresh frame style intrinsic resize and scale changes stay incremental",
                 "fresh frame topology reorder reparent and count changes fall back",
                 "fresh frame malformed topology is rejected without touching the cache",
                 "fresh frame after explicit-only use falls back once then reuses",
                 "seeded fresh frames keep parity across tweaks",
                 "fresh frame rebuilt in a cleared tree variable reuses",
                 "fresh frame unknown direction falls back to full compute"):
        assert name in out, (name, out)
    print(f"inline sweat-ui tests passed: {passed}")
    return out


def probe(compiler, scratch, runs):
    package = scratch / "layout-cache-probe"
    (package / "src").mkdir(parents=True, exist_ok=True)
    (package / "sweat.json").write_text(json.dumps({
        "name": "layout_cache_probe", "src": "src",
        "dependencies": {"sweat_ui": {"path": str(ROOT / "packages" / "sweat-ui")}},
        "lints": {"unsafe": "forbid", "unused_must_use": "deny"},
    }))
    (package / "src" / "main.swt").write_text(PROBE)
    binary = scratch / "layout-cache-probe-bin"
    run([compiler, "build", package, "--no-cache", "-o", binary])

    def exercise():
        out = run([str(binary)])
        assert "LAYOUT_CACHE_PROBE_OK" in out, out
        recs = {}
        for line in out.splitlines():
            line = line.strip()
            if line.startswith('{"scenario"'):
                rec = json.loads(line)
                recs[rec["scenario"]] = rec
        return out, recs

    by_scenario = {}
    for _ in range(runs):
        _, recs = exercise()
        for name, rec in recs.items():
            by_scenario.setdefault(name, []).append(rec)

    for name in ("base", "identical", "leaf_change", "leaf_back", "style_change",
                 "resize", "scale", "count_change", "count_back", "after_malformed"):
        assert name in by_scenario, (name, by_scenario.keys())
        for rec in by_scenario[name]:
            assert rec["diffs"] == 0, (name, rec)
    for rec in by_scenario["malformed"]:
        assert rec["ok"] is False, rec
        assert rec["rejected_delta"] == 1, rec
    for name in ("full_rebuilt", "fresh_unchanged", "fresh_leaf_change", "fresh_style_change"):
        assert name in by_scenario, (name, by_scenario.keys())
        for rec in by_scenario[name]:
            assert rec["final_diffs"] == 0, (name, rec)
            assert rec["ns"] > 0
            assert rec["p50_ns"] <= rec["p95_ns"], (name, rec)

    # deterministic work counters on the timed fresh scenarios
    for rec in by_scenario["fresh_unchanged"]:
        assert rec["fallbacks"] == 0, rec
        assert rec["changed_nodes"] == 0, rec
        assert rec["visits"] == 0, rec
    for rec in by_scenario["fresh_leaf_change"]:
        assert rec["fallbacks"] == 0, rec
        assert rec["changed_nodes"] == 1000, rec
    for rec in by_scenario["fresh_style_change"]:
        assert rec["fallbacks"] == 0, rec
        assert rec["changed_nodes"] >= 999, rec
    # bounded retained state: live heap must stay flat after warmup
    for name in ("fresh_unchanged", "fresh_leaf_change", "fresh_style_change"):
        worst = max(abs(r["retained_delta"]) for r in by_scenario[name])
        assert worst <= 32, (name, worst, by_scenario[name])

    def median_ns(name):
        return statistics.median(r["ns"] for r in by_scenario[name])

    full = median_ns("full_rebuilt")
    print(f"probe passed over {runs} run(s); medians (ns/1000 rebuilt frames):")
    for name in ("full_rebuilt", "fresh_unchanged", "fresh_leaf_change", "fresh_style_change"):
        rec = by_scenario[name][0]
        print(f"  {name}: total={median_ns(name):.0f} p50={rec['p50_ns']} "
              f"p95={rec['p95_ns']} visits={rec['visits']} fallbacks={rec['fallbacks']} "
              f"changed={rec['changed_nodes']} retained_delta={rec['retained_delta']}")
    # repeatable benefit: sync+incremental on rebuilt trees beats full
    assert median_ns("fresh_unchanged") < full, "unchanged fresh frames not faster than full"
    assert median_ns("fresh_leaf_change") < full, "leaf-change fresh frames not faster than full"
    assert median_ns("fresh_style_change") < full, "style-change fresh frames not faster than full"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--compiler", default=str(ROOT / "build" / "sweat-stage2"))
    parser.add_argument("--runs", type=int, default=3, help="probe repetitions (median taken)")
    args = parser.parse_args()
    compiler = Path(args.compiler).resolve()
    assert compiler.is_file(), f"compiler not found: {compiler}"
    assert args.runs >= 1
    inline_tests(compiler)
    with tempfile.TemporaryDirectory(prefix="sweat-ui-layout-cache-") as tmp:
        probe(compiler, Path(tmp), args.runs)
    print("SWEAT_UI_LAYOUT_CACHE_TESTS_OK")


if __name__ == "__main__":
    main()
