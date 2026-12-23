#!/usr/bin/env python3
"""Measure real settings frame costs: frame-cache on vs off (SWT-093).

Generates an isolated Sweat *test* consumer (a copy of
``examples/ui-settings/src`` plus one added module) so the production
view/model/runner are measured exactly as shipped, in a headless
``Runner.present_frame``.  Nothing in the repo is modified and no
offscreen/PNG/file output is produced: the consumer only prints
counter records.

Two independent instruments are used, and kept separate:

* ``sweat test --report-allocs`` (SWT-048/064/065) whole-test totals
  (``allocations``/``alloc_bytes``/``peak_bytes``/``copy_bytes``),
  which include setup and teardown outside any frame, and
* ``std.rt.alloc_scope_*`` scopes around single ``present_frame``
  calls, which isolate one frame including the ``view()`` tree build,
  paint, CPU raster, snapshot and headless present inside it.

``copy_bytes``/scope copies count only runtime ``List`` growth/detach
copies.  Raw framebuffer copies are *not* in that counter; they are
accounted analytically from the public ``frames_rendered`` /
``frames_reused`` / ``frames_partial`` deltas and the frame size
(688x532x4), following ``GpuRenderer.render_cpu``/``to_image`` and the
headless ``GuiWindow.present_rgba`` byte loop:

* cached reused frame: 1x frame bytes restored from the snapshot,
* cached partial frame: 1x restore + 1x new snapshot copy,
* cached rendered frame (cold/full damage): 1x snapshot copy,
* every headless frame (both modes): 1x present copy.

The retained snapshot itself is one frame of pixels owned by the
cache (``GpuRenderer.snapshot``); the live render buffer
(``gpu.rgba_cap``) and the headless window framebuffer are the same
size again.  Retained growth is checked with ``heap_live_count()``
over repeated frames and with the ``peak_bytes`` report.

Allocation counts are deterministic for a given compiler; wall-clock
durations are printed by the harness but never asserted (no
machine-dependent speed thresholds).  Requires Linux, because
``--report-allocs``/``alloc_scope_*`` metering is Linux-only; on
other hosts this prints a skip notice.

Usage: ``python3 tests/test_ui_frame_cost.py --compiler <sweat>``
"""

import argparse
import json
import platform
import shutil
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "examples/ui-settings"

CONSUMER = r'''module settings.framecost

use std.io (println)
use std.rt (alloc_scope_begin, alloc_scope_end, alloc_scope_copies, alloc_scope_allocs, heap_alloc_count, heap_live_count, to_u64, to_usize, wrapping_mul)
use sweat_ui.color (Theme)
use sweat_ui.runner (Runner, RunnerConfig, dispatch, present_frame)
use settings.model (Settings, Msg, update, action, FILTER, SORT, WINDOW)
use settings.view (view)

/* Per-frame cost of the real settings Runner, cache on vs off.
   alloc_scope_* is available only under test metering
   (--report-allocs); begin returning 1 is asserted so an unmetered
   run fails loudly instead of reporting invented zeros. Scopes use
   effectively-unbounded limits: these tests measure, they do not
   budget. Copies/allocs are read before alloc_scope_end, per the
   std.rt contract. Setup (runner creation, warm-up frames and
   dispatches that change focus/labels) stays outside the scope. */

const BIG: U64 = 9223372036854775807u64

fn make_runner(cached: Bool) io -> Runner[Settings, Msg] {
  var r: Runner[Settings, Msg] = Runner.headless("Workspace settings", 688i32, 532i32, Theme.dark(), Settings.new(), RunnerConfig.standard())
  r.app.set_frame_cache(cached)
  r
}

fn frame(inout r: Runner[Settings, Msg]) io -> Unit {
  assert present_frame(inout r, view, update, action)
}

fn measure(label: String, inout r: Runner[Settings, Msg]) io -> Unit {
  let rendered0 = r.app.gpu.frames_rendered
  let reused0 = r.app.gpu.frames_reused
  let partial0 = r.app.gpu.frames_partial
  let quads0 = r.app.gpu.quads_drawn
  let texts0 = r.app.gpu.texts_drawn
  let live0 = heap_live_count()
  let count0 = heap_alloc_count()
  let active = alloc_scope_begin(BIG, BIG)
  assert active == 1u64
  assert present_frame(inout r, view, update, action)
  let copies = alloc_scope_copies()
  let allocs = alloc_scope_allocs()
  let bytes = alloc_scope_end()
  assert r.tree.nodes[0usize].key == WINDOW && r.tree.nodes[0usize].role == "window"
  println("FRAMECOST {\"scenario\":\"{label}\",\"bytes\":{bytes},\"copies\":{copies},\"allocs\":{allocs},\"rendered\":{r.app.gpu.frames_rendered - rendered0},\"reused\":{r.app.gpu.frames_reused - reused0},\"partial\":{r.app.gpu.frames_partial - partial0},\"quads\":{r.app.gpu.quads_drawn - quads0},\"texts\":{r.app.gpu.texts_drawn - texts0},\"live_before\":{live0},\"live_after\":{heap_live_count()},\"count_before\":{count0},\"count_after\":{heap_alloc_count()},\"nodes\":{r.tree.nodes.len()},\"width\":{r.app.width},\"height\":{r.app.height},\"rgba_cap\":{r.app.gpu.rgba_cap}}")
}

fn retained(label: String, inout r: Runner[Settings, Msg]) io -> Unit {
  println("RETAINED {\"scenario\":\"{label}\",\"live\":{heap_live_count()},\"count\":{heap_alloc_count()},\"nodes\":{r.tree.nodes.len()},\"rgba_cap\":{r.app.gpu.rgba_cap},\"width\":{r.app.width},\"height\":{r.app.height},\"frames\":{r.frames}}")
}

fn fnv(pixels: Bytes) -> U64 {
  var h = 1469598103934665603u64
  var i = 0usize
  while i < pixels.len() {
    h = wrapping_mul(h ^ to_u64(pixels.get(i).unwrap_or(0u8)), 1099511628211u64)
    i += 1usize
  }
  h
}

fn hash_frame(inout r: Runner[Settings, Msg]) io -> U64 {
  let pixels = r.app.gpu.to_image().pixels
  assert pixels.len() == to_usize(r.app.width) * to_usize(r.app.height) * 4usize
  fnv(pixels)
}

test "framecost cached cold" {
  var r = make_runner(true)
  measure("cached_cold", inout r)
  retained("cached_cold", inout r)
  r.close()
}

test "framecost full cold" {
  var r = make_runner(false)
  measure("full_cold", inout r)
  retained("full_cold", inout r)
  r.close()
}

test "framecost cached warm" {
  var r = make_runner(true)
  frame(inout r)
  measure("cached_warm1", inout r)
  measure("cached_warm2", inout r)
  retained("cached_warm", inout r)
  r.close()
}

test "framecost full warm" {
  var r = make_runner(false)
  frame(inout r)
  measure("full_warm1", inout r)
  measure("full_warm2", inout r)
  retained("full_warm", inout r)
  r.close()
}

test "framecost cached focus" {
  var r = make_runner(true)
  frame(inout r)
  frame(inout r)
  assert dispatch(inout r, Msg.focus(key: SORT), update)
  measure("cached_focus", inout r)
  measure("cached_focus_next", inout r)
  r.close()
}

test "framecost full focus" {
  var r = make_runner(false)
  frame(inout r)
  frame(inout r)
  assert dispatch(inout r, Msg.focus(key: SORT), update)
  measure("full_focus", inout r)
  measure("full_focus_next", inout r)
  r.close()
}

test "framecost cached label" {
  var r = make_runner(true)
  frame(inout r)
  frame(inout r)
  assert dispatch(inout r, Msg.activate(key: SORT), update)
  measure("cached_label_sort", inout r)
  measure("cached_label_next", inout r)
  r.close()
}

test "framecost full label" {
  var r = make_runner(false)
  frame(inout r)
  frame(inout r)
  assert dispatch(inout r, Msg.activate(key: SORT), update)
  measure("full_label_sort", inout r)
  measure("full_label_next", inout r)
  r.close()
}

test "framecost cached retained" {
  var r = make_runner(true)
  frame(inout r)
  frame(inout r)
  retained("cached_retained_warm", inout r)
  var i = 0usize
  while i < 60usize {
    frame(inout r)
    i += 1usize
  }
  retained("cached_retained_after60", inout r)
  measure("cached_retained_after60_frame", inout r)
  r.close()
}

test "framecost full retained" {
  var r = make_runner(false)
  frame(inout r)
  frame(inout r)
  retained("full_retained_warm", inout r)
  var i = 0usize
  while i < 60usize {
    frame(inout r)
    i += 1usize
  }
  retained("full_retained_after60", inout r)
  measure("full_retained_after60_frame", inout r)
  r.close()
}

test "framecost parity" {
  var cached = make_runner(true)
  var full = make_runner(false)
  frame(inout cached)
  frame(inout full)
  let hc0 = hash_frame(inout cached)
  assert hc0 == hash_frame(inout full)
  frame(inout cached)
  frame(inout full)
  let hc1 = hash_frame(inout cached)
  assert hc1 == hc0 && hc1 == hash_frame(inout full)
  assert dispatch(inout cached, Msg.focus(key: SORT), update)
  assert dispatch(inout full, Msg.focus(key: SORT), update)
  frame(inout cached)
  frame(inout full)
  let hc2 = hash_frame(inout cached)
  assert hc2 != hc1 && hc2 == hash_frame(inout full)
  assert dispatch(inout cached, Msg.activate(key: SORT), update)
  assert dispatch(inout full, Msg.activate(key: SORT), update)
  frame(inout cached)
  frame(inout full)
  let hc3 = hash_frame(inout cached)
  assert hc3 != hc2 && hc3 == hash_frame(inout full)
  assert dispatch(inout cached, Msg.focus(key: FILTER), update)
  assert dispatch(inout full, Msg.focus(key: FILTER), update)
  frame(inout cached)
  frame(inout full)
  let hc4 = hash_frame(inout cached)
  assert hc4 != hc3 && hc4 == hash_frame(inout full)
  println("PARITY {\"cold\":{hc0},\"warm\":{hc1},\"focus\":{hc2},\"label\":{hc3},\"focus2\":{hc4}}")
  cached.close()
  full.close()
}
'''

SCENARIOS = [
    "cached_cold", "full_cold",
    "cached_warm1", "cached_warm2", "full_warm1", "full_warm2",
    "cached_focus", "cached_focus_next", "full_focus", "full_focus_next",
    "cached_label_sort", "cached_label_next", "full_label_sort", "full_label_next",
    "cached_retained_after60_frame", "full_retained_after60_frame",
]

TEST_NAMES = [
    "framecost cached cold", "framecost full cold",
    "framecost cached warm", "framecost full warm",
    "framecost cached focus", "framecost full focus",
    "framecost cached label", "framecost full label",
    "framecost cached retained", "framecost full retained",
    "framecost parity",
]


def run(compiler, *args):
    p = subprocess.run([str(compiler), *args], cwd=ROOT, capture_output=True,
                       text=True, timeout=600)
    assert p.returncode == 0, (args, p.returncode, p.stdout, p.stderr)
    return p.stdout + p.stderr


def records(out, prefix):
    found = []
    for line in out.splitlines():
        line = line.strip()
        if line.startswith(prefix + " {"):
            found.append(json.loads(line[len(prefix) + 1:]))
    return found


def explicit_cache_copy(rec):
    """Raw framebuffer bytes copied by the cache snapshot path only.

    Derived from public renderer counters (see module docstring);
    deliberately separate from the runtime list-copy counter.
    Returns (bytes, frame_bytes)."""
    frame_bytes = rec["width"] * rec["height"] * 4
    if not rec["scenario"].startswith("cached_"):
        return 0, frame_bytes
    rendered = rec["rendered"]
    restored = rec["reused"] + rec["partial"]          # snapshot -> live buffer
    snapshotted = rendered                             # live buffer -> snapshot
    return frame_bytes * (restored + snapshotted), frame_bytes


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, default=ROOT / "build/sweat-stage2")
    args = parser.parse_args()
    compiler = args.compiler.resolve()
    assert compiler.is_file(), f"compiler not found: {compiler}"
    if platform.system() != "Linux":
        print("ui frame cost: skipped (--report-allocs/alloc_scope are Linux-only)")
        return

    with tempfile.TemporaryDirectory(prefix="sweat-ui-frame-cost-") as tmp:
        pkg = Path(tmp) / "settings"
        shutil.copytree(APP / "src", pkg / "src")
        manifest = json.loads((APP / "sweat.json").read_text())
        manifest["dependencies"]["sweat_ui"]["path"] = str(ROOT / "packages/sweat-ui")
        (pkg / "sweat.json").write_text(json.dumps(manifest))
        (pkg / "src" / "framecost.swt").write_text(CONSUMER)

        base = ["test", pkg, "--no-cache", "--filter", "framecost", "--report-allocs"]
        human = run(compiler, *base)
        human2 = run(compiler, *base)
        js = json.loads(run(compiler, *base, "--format", "json"))

    frames = records(human, "FRAMECOST")
    retained = {r["scenario"]: r for r in records(human, "RETAINED")}
    parity = records(human, "PARITY")
    # Allocation counts (unlike durations) are deterministic: the two
    # human runs must agree record for record.
    assert records(human2, "FRAMECOST") == frames, "scoped records differ between runs"
    assert records(human2, "RETAINED") == records(human, "RETAINED")
    assert records(human2, "PARITY") == parity

    by_name = {t["name"]: t for t in js["tests"]}
    assert sorted(by_name) == sorted(TEST_NAMES), by_name.keys()
    for name in TEST_NAMES:
        t = by_name[name]
        assert t["status"] == "pass", t
        for field in ("allocations", "alloc_bytes", "peak_bytes", "copy_bytes"):
            assert field in t and t[field] is not None, (name, field, t)

    rec = {r["scenario"]: r for r in frames}
    assert sorted(rec) == sorted(SCENARIOS), rec.keys()
    for r in frames:
        assert (r["width"], r["height"], r["rgba_cap"]) == (688, 532, 688 * 532 * 4), r
        # Persistent accessibility window, six fixed controls/labels and
        # six settings with a button, value and chevron each.
        assert r["nodes"] == 1 + 6 + 6 * 3, r
    frame_bytes = 688 * 532 * 4

    # Cold: the cached path must pay for the retained snapshot
    # allocation (one frame of pixels) inside the frame scope.
    assert rec["cached_cold"]["bytes"] > rec["full_cold"]["bytes"] + frame_bytes // 2, rec["cached_cold"]
    assert rec["cached_cold"]["rendered"] == rec["full_cold"]["rendered"] == 1
    assert rec["cached_cold"]["reused"] == rec["full_cold"]["reused"] == 0

    # Steady warm: full-frame reuse, no raster work counted, and the
    # scoped frame is cheaper than full on every allocation axis.
    for warm in ("cached_warm1", "cached_warm2"):
        assert (rec[warm]["reused"], rec[warm]["rendered"], rec[warm]["quads"]) == (1, 0, 0), rec[warm]
    for warm in ("full_warm1", "full_warm2"):
        assert (rec[warm]["reused"], rec[warm]["rendered"]) == (0, 1), rec[warm]
    assert rec["cached_warm1"]["allocs"] < rec["full_warm1"]["allocs"]
    assert rec["cached_warm1"]["bytes"] < rec["full_warm1"]["bytes"]
    assert rec["cached_warm1"]["copies"] < rec["full_warm1"]["copies"]

    # Changing focus: exactly a partial redraw, then reuse resumes.
    assert (rec["cached_focus"]["partial"], rec["cached_focus"]["reused"]) == (1, 0)
    assert rec["cached_focus_next"]["reused"] == 1
    assert (rec["full_focus"]["partial"], rec["full_focus"]["reused"]) == (0, 0)

    # Changing a label (Sort caption + reversed rows): partial, not
    # reused, and not a full-surface redraw (partial==1, not rendered
    # as a surface-size fill; the next frame reuses again).
    assert (rec["cached_label_sort"]["partial"], rec["cached_label_sort"]["reused"]) == (1, 0)
    assert rec["cached_label_next"]["reused"] == 1
    assert (rec["full_label_sort"]["partial"], rec["full_label_sort"]["reused"]) == (0, 0)

    # Explicit raw copies are accounted separately from list copies:
    # a reused warm frame restores exactly one frame from the
    # snapshot, a partial frame restores and re-snapshots (2x), a
    # full frame copies none for the cache. All exceed / differ from
    # the runtime list-copy counter, which never sees these bytes.
    assert explicit_cache_copy(rec["cached_warm1"])[0] == frame_bytes
    assert explicit_cache_copy(rec["cached_focus"])[0] == 2 * frame_bytes
    assert explicit_cache_copy(rec["full_warm1"])[0] == 0
    assert explicit_cache_copy(rec["cached_warm1"])[0] > rec["cached_warm1"]["copies"]

    # Retained growth over 60 further frames: live block count is
    # flat in both modes (small slack for one-off list growth on
    # other compiler versions; a per-frame leak would add hundreds).
    for mode in ("cached", "full"):
        warm = retained[f"{mode}_retained_warm"]
        after = retained[f"{mode}_retained_after60"]
        assert after["frames"] - warm["frames"] == 60
        assert abs(after["live"] - warm["live"]) <= 4, (mode, warm, after)
    # The cached runner retains more live blocks (snapshot + paint
    # entries) than the full runner.
    assert retained["cached_retained_warm"]["live"] > retained["full_retained_warm"]["live"]
    assert rec["cached_retained_after60_frame"]["reused"] == 1
    assert rec["full_retained_after60_frame"]["rendered"] == 1

    # peak_bytes (whole test, from --report-allocs) includes the
    # snapshot coexisting with the live buffers. Focus and label changes
    # must reuse its allocation instead of allocating another frame.
    peak = {name: by_name[name]["peak_bytes"] for name in TEST_NAMES}
    assert 0 < peak["framecost cached cold"] - peak["framecost full cold"] < 2 * frame_bytes
    assert 0 < peak["framecost cached warm"] - peak["framecost full warm"] < 2 * frame_bytes
    assert rec["cached_focus"]["bytes"] < frame_bytes
    assert rec["cached_label_sort"]["bytes"] < frame_bytes
    assert peak["framecost cached focus"] < peak["framecost cached warm"] + frame_bytes // 2

    # Parity (asserted in Sweat too): warm == cold pixels, and every
    # focus/label step visibly changes them.
    assert len(parity) == 1, parity
    hashes = parity[0]
    assert hashes["cold"] == hashes["warm"]
    assert len({hashes[k] for k in ("warm", "focus", "label", "focus2")}) == 4

    print(f"settings frame cost: {rec['cached_cold']['width']}x{rec['cached_cold']['height']}, "
          f"{rec['cached_cold']['nodes']} elements, headless Runner.present_frame, "
          f"frame_bytes={frame_bytes}")
    print("scenario                bytes  allocs list_copies rendered reused partial "
          "explicit_cache_copy headless_present_copy")
    for r in frames:
        cache_copy, _ = explicit_cache_copy(r)
        print(f"{r['scenario']:<24} {r['bytes']:>9} {r['allocs']:>7} {r['copies']:>11} "
              f"{r['rendered']:>8} {r['reused']:>6} {r['partial']:>7} {cache_copy:>19} {frame_bytes:>21}")
    print("whole-test --report-allocs (setup/teardown included, not per-frame):")
    for name in TEST_NAMES:
        t = by_name[name]
        print(f"  {name:<28} allocations={t['allocations']} alloc_bytes={t['alloc_bytes']} "
              f"peak_bytes={t['peak_bytes']} copy_bytes={t['copy_bytes']}")
    print(f"retained live blocks: cached {retained['cached_retained_warm']['live']} -> "
          f"{retained['cached_retained_after60']['live']} over 60 frames; "
          f"full {retained['full_retained_warm']['live']} -> {retained['full_retained_after60']['live']}")
    print(f"retained buffers (bytes): live render buffer rgba_cap={frame_bytes}, "
          f"cache-owned RGBA snapshot={frame_bytes} (cached only), "
          f"headless window frame={frame_bytes} (both modes)")
    print(f"peak delta cached-full (cold test): "
          f"{peak['framecost cached cold'] - peak['framecost full cold']} bytes; "
          f"(warm test): {peak['framecost cached warm'] - peak['framecost full warm']} bytes; "
          f"cached focus peak: {peak['framecost cached focus']} bytes")
    print(f"parity hashes: cold={hashes['cold']} warm={hashes['warm']} focus={hashes['focus']} "
          f"label={hashes['label']} focus2={hashes['focus2']}")
    print("numbers are evidence for this compiler/run only; no timing thresholds asserted")
    print("UI_FRAME_COST_OK")


if __name__ == "__main__":
    main()
