#!/usr/bin/env python3
"""Repeatable tests for incremental UI layout, element paint and CPU frame reuse.

Covers, with a compiler built from the integrated (SWT-075/076) sources —
e.g. sweat 1.1.7 at or after the router merge; an older build/sweat-stage2
will fail on std.gui/router symbols:

1. Inline Sweat tests in packages/sweat-ui (rect parity, FIFO duplicate and
   reverse-order click parity vs the integrated ElementTree.draw, submit
   fallback, focus/clip/label invalidation), with allocation reports.
2. The cache benchmark (packages/sweat-ui/bench): checksum parity between
   full and cached paths, per-frame p50/p95/p99/max ordering, retained
   heap growth after warmup, and median-total speed sanity across runs.
3. A pixel probe consumer: renders real GpuRenderer output (cold/full vs
   incremental) across resize, reorder, theme, focus, scene/element clip
   (including explicitly empty and partial clips), scale geometry, a
   layout-bound grid with overflow clipping, and font-change scenarios.
   Requires byte-identical frames, hash changes where a mutation must
   change pixels, scaled-vs-visible geometry relations, and deterministic
   repeat runs.

Python standard library only.
"""

import argparse
import json
import statistics
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

PROBE = r'''module cache_pixel_probe.main

use std.io (println)
use std.env (args)
use std.fs (read_to_string)
use std.font (Font)
use std.rt (to_u64, to_u32, to_usize, to_f64, wrapping_mul)
use sweat_ui.app (UiApp)
use sweat_ui.cache (LayoutCache)
use sweat_ui.cache_paint (ElementPaintCache)
use sweat_ui.color (Color, Theme)
use sweat_ui.element (Element, ElementStyle, ElementTree)
use sweat_ui.geometry (bind_in_order)
use sweat_ui.layout (Rect, Edges, LayoutStyle, LayoutTree, POS_ABSOLUTE)
use sweat_ui.text (TextEngine)
use sweat_ui.widgets (UiContext, BTN_PRIMARY)
use sweat_ui.input (PTR_BUTTON_LEFT)

/* Pixel parity: full ElementTree.draw vs ElementPaintCache.draw rendered
   through the real CPU GpuRenderer. Every scenario must be byte-identical;
   mutations must also change the hash (otherwise the scenario is vacuous). */

fn fnv(pixels: Bytes) -> U64 {
  var h = 1469598103934665603u64
  var i = 0usize
  while i < pixels.len() {
    h = wrapping_mul(h ^ to_u64(pixels.get(i).unwrap_or(0u8)), 1099511628211u64)
    i += 1usize
  }
  h
}

fn diff_bytes(a: Bytes, b: Bytes) -> USize {
  if a.len() != b.len() { return a.len() }
  var n = 0usize
  var i = 0usize
  while i < a.len() {
    if a.get(i).unwrap_or(0u8) != b.get(i).unwrap_or(0u8) { n += 1usize }
    i += 1usize
  }
  n
}

fn render_pixels(inout app: UiApp, ref ctx: UiContext, cached: Bool) io -> Bytes {
  let scene = ctx.scene
  let bg = ctx.theme.bg_canvas
  if cached {
    // Deliberately overwrite the mutable surface between frames.
    app.gpu.clear(Color.from_hex(0xff0088u32))
    app.gpu.render_cached(scene, bg)
    return app.gpu.to_image().pixels
  }
  var baseline = UiApp.headless("reference", app.width, app.height, ctx.theme)
  baseline.gpu.font = app.gpu.font
  baseline.gpu.render_scene(scene, bg)
  let pixels = baseline.gpu.to_image().pixels
  baseline.close()
  pixels
}

fn check(name: String, inout app: UiApp, inout tree: ElementTree, inout cache: ElementPaintCache, inout ctx_full: UiContext, inout ctx_cached: UiContext, text: TextEngine, clipit: Bool) io -> Unit {
  ctx_full.begin_frame(640.0, 400.0)
  if clipit { ctx_full.scene.push_clip(Rect.new(0.0, 0.0, 320.0, 400.0)) }
  tree.draw(inout ctx_full, text)
  let pf = render_pixels(inout app, ctx_full, false)
  ctx_cached.begin_frame(640.0, 400.0)
  if clipit { ctx_cached.scene.push_clip(Rect.new(0.0, 0.0, 320.0, 400.0)) }
  cache.draw(inout tree, inout ctx_cached, text)
  let pc = render_pixels(inout app, ctx_cached, true)
  let hf = fnv(pf)
  let hc = fnv(pc)
  /* key 2 geometry: logical visible vs scaled (device) sizes */
  var vis_w = 0.0
  var vis_h = 0.0
  var dev_w = 0.0
  var dev_h = 0.0
  var gi = 0usize
  while gi < tree.nodes.len() {
    if tree.nodes[gi].key == 2u32 {
      let vis = tree.nodes[gi].visible_bounds()
      let dev = tree.nodes[gi].scaled_visible()
      vis_w = vis.w
      vis_h = vis.h
      dev_w = dev.w
      dev_h = dev.h
    }
    gi += 1usize
  }
  println("{\"scenario\":\"{name}\",\"diff_bytes\":{diff_bytes(pf, pc)},\"hash_full\":{hf},\"hash_cached\":{hc},\"vis_w\":{vis_w},\"vis_h\":{vis_h},\"dev_w\":{dev_w},\"dev_h\":{dev_h}}")
}

fn set_clip_by_key(inout tree: ElementTree, key: U32, clip: Rect) -> Unit {
  var i = 0usize
  while i < tree.nodes.len() {
    if tree.nodes[i].key == key {
      tree.nodes[i] = tree.nodes[i].with_clip(clip)
    }
    i += 1usize
  }
}

fn set_half_clip_by_key(inout tree: ElementTree, key: U32) -> Unit {
  var i = 0usize
  while i < tree.nodes.len() {
    if tree.nodes[i].key == key {
      let b = tree.nodes[i].bounds
      tree.nodes[i] = tree.nodes[i].with_clip(Rect.new(b.x, b.y, b.w * 0.5, b.h))
    }
    i += 1usize
  }
}

fn set_scale_by_key(inout tree: ElementTree, key: U32, scale: F64) -> Unit {
  var i = 0usize
  while i < tree.nodes.len() {
    if tree.nodes[i].key == key {
      tree.nodes[i] = tree.nodes[i].with_scale(scale)
    }
    i += 1usize
  }
}

fn probe_tree() -> ElementTree {
  var tree = ElementTree.new()
  let cols = [
    Color.rgb(47u8, 129u8, 247u8),
    Color.rgb(63u8, 185u8, 80u8),
    Color.rgb(248u8, 81u8, 73u8),
    Color.rgb(210u8, 153u8, 34u8),
    Color.rgb(139u8, 148u8, 158u8)
  ]
  let labels = [
    "RUN BUILD",
    "A very long label that must ellipsize",
    "INSPECT",
    "ABORT ABORT ABORT overflowing the box",
    "WORLD"
  ]
  var i = 0usize
  while i < 5usize {
    let style = ElementStyle.new(cols[i], Color.rgb(255u8, 255u8, 255u8))
    let x = 40.0 + to_f64(i) * 45.0
    let y = 40.0 + to_f64(i) * 30.0
    var el = Element.new(to_u32(i) + 1u32, "button", Rect.new(x, y, 220.0, 70.0), style).text(labels[i]).on_click(100u32 + to_u32(i))
    if i == 3usize { el.disabled = true }
    let pushed = tree.push(el)
    assert pushed
    i += 1usize
  }
  tree
}

fn reversed(nodes: List[Element]) -> List[Element] {
  var out: List[Element] = List.empty()
  var i = nodes.len()
  while i > 0usize {
    i -= 1usize
    out.push(nodes[i])
  }
  out
}

/* Grid + overflow geometry bound into element trees (geometry.bind_in_order,
   index-parallel): full layout/draw vs LayoutCache/ElementPaintCache pixels.
   The overflowing grid rows are clipped by the shared clip pass. */
fn grid_elements() -> ElementTree {
  var tree = ElementTree.new()
  let cols = [
    Color.rgb(47u8, 129u8, 247u8),
    Color.rgb(63u8, 185u8, 80u8),
    Color.rgb(248u8, 81u8, 73u8),
    Color.rgb(210u8, 153u8, 34u8),
    Color.rgb(139u8, 148u8, 158u8)
  ]
  var i = 0usize
  while i < 13usize {
    let style = ElementStyle.new(cols[i % 5usize], Color.rgb(255u8, 255u8, 255u8))
    let label = if i % 4usize == 0usize { "CELL-WITH-A-LONG-LABEL" } else { "CELL" }
    var el = Element.new(to_u32(i) + 1u32, "cell", Rect.zero(), style).text(label).on_click(200u32 + to_u32(i))
    if i == 0usize { el.focusable = false }
    let pushed = tree.push(el)
    assert pushed
    i += 1usize
  }
  tree
}

fn check_grid(name: String, inout app: UiApp, inout plain: LayoutTree, proot: I32, last_p: I32, inout cache: LayoutCache, croot: I32, last_c: I32, mutate: Bool) io -> Unit {
  if mutate {
    var node = plain.nodes[to_usize(last_p)]
    node.style = LayoutStyle.fixed(150.0, 60.0)
    plain.nodes[to_usize(last_p)] = node
    cache.set_style(last_c, LayoutStyle.fixed(150.0, 60.0))
  }
  plain.compute(proot, 640.0, 400.0)
  cache.compute(croot, 640.0, 400.0)
  var tree_full = grid_elements()
  var tree_cached = grid_elements()
  let _bf = bind_in_order(plain, inout tree_full)
  let lt = cache.tree
  let _bc = bind_in_order(lt, inout tree_cached)
  let text = TextEngine.new()
  var paint_cache = ElementPaintCache.new()
  var ctx_full = UiContext.new(640.0, 400.0, Theme.dark())
  tree_full.draw(inout ctx_full, text)
  let pf = render_pixels(inout app, ctx_full, false)
  var ctx_cached = UiContext.new(640.0, 400.0, Theme.dark())
  paint_cache.draw(inout tree_cached, inout ctx_cached, text)
  let pc = render_pixels(inout app, ctx_cached, true)
  println("{\"scenario\":\"{name}\",\"diff_bytes\":{diff_bytes(pf, pc)},\"hash_full\":{fnv(pf)},\"hash_cached\":{fnv(pc)}}")
}

fn grid_scenario(inout app: UiApp) io -> Unit {
  var root_s = LayoutStyle.col(0.0)
  root_s.padding = Edges.all(10.0)
  var grid_s = LayoutStyle.grid(3u32, 8.0)
  grid_s.height = 150.0
  grid_s.overflow_hidden = true
  grid_s.padding = Edges.all(6.0)
  var plain = LayoutTree.new()
  var cache = LayoutCache.new()
  let proot = plain.add_node(-1i32, root_s, 0.0, 0.0)
  let croot = cache.add_node(-1i32, root_s, 0.0, 0.0)
  let _ph = plain.add_node(proot, LayoutStyle.fixed(200.0, 40.0), 0.0, 0.0)
  let _ch = cache.add_node(croot, LayoutStyle.fixed(200.0, 40.0), 0.0, 0.0)
  var pgrid = plain.add_node(proot, grid_s, 0.0, 0.0)
  var cgrid = cache.add_node(croot, grid_s, 0.0, 0.0)
  var last_p = pgrid
  var last_c = cgrid
  var i = 0usize
  while i < 9usize {
    last_p = plain.add_node(pgrid, LayoutStyle.fixed(120.0, 60.0), 0.0, 0.0)
    last_c = cache.add_node(cgrid, LayoutStyle.fixed(120.0, 60.0), 0.0, 0.0)
    i += 1usize
  }
  var abs_s = LayoutStyle.fixed(30.0, 20.0)
  abs_s.position = POS_ABSOLUTE
  abs_s.pos_x = 4.0
  abs_s.pos_y = 4.0
  let _pa = plain.add_node(pgrid, abs_s, 0.0, 0.0)
  let _ca = cache.add_node(cgrid, abs_s, 0.0, 0.0)
  check_grid("grid", inout app, inout plain, proot, last_p, inout cache, croot, last_c, false)
  check_grid("grid_mutated", inout app, inout plain, proot, last_p, inout cache, croot, last_c, true)
}

fn widget_frames() io {
  var full = UiApp.headless("full", 160i32, 100i32, Theme.dark())
  var cached = UiApp.headless("cached", 160i32, 100i32, Theme.dark())
  cached.set_frame_cache(true)
  var previous = Bytes.empty()
  for step in 0usize..12usize {
    if step == 9usize {
      assert full.resize(175i32, 108i32)
      assert cached.resize(175i32, 108i32)
    }
    if step == 10usize { cached.set_frame_cache(false) }
    if step == 11usize { cached.set_frame_cache(true) }
    full.begin_frame()
    cached.begin_frame()
    full.ctx.input.hovered_id = if step >= 2usize { 19u32 } else { 0u32 }
    full.ctx.input.active_id = if step == 3usize { 19u32 } else { 0u32 }
    full.ctx.input.capture_button = PTR_BUTTON_LEFT
    full.ctx.input.focused_id = if step >= 4usize { 19u32 } else { 0u32 }
    cached.ctx.input = full.ctx.input
    let x = if step == 5usize { 23.0 } else if step == 6usize { 21.25 } else { 10.0 }
    let bounds = Rect.new(x, 10.0, 100.0, 44.0)
    let panel = Rect.new(9.0, 6.0, 115.0, 71.0)
    full.ctx.draw_card(panel, "")
    cached.ctx.draw_card(panel, "")
    let clicked = full.ctx.draw_button(19u32, bounds, "Edit", BTN_PRIMARY)
    assert cached.ctx.draw_button(19u32, bounds, "Edit", BTN_PRIMARY) == clicked
    if step == 8usize {
      full.ctx.draw_badge(panel, "New", full.ctx.theme.accent)
      cached.ctx.draw_badge(panel, "New", cached.ctx.theme.accent)
    }
    assert full.end_frame() && cached.end_frame()
    let pixels = cached.gpu.to_image().pixels
    assert diff_bytes(full.gpu.to_image().pixels, pixels) == 0usize
    if step >= 2usize && step <= 5usize { assert diff_bytes(previous, pixels) > 0usize }
    previous = pixels
    assert cached.ctx.input.hit_test(40.0, 20.0) == 19u32
  }
  assert cached.gpu.frames_reused == 1u64 && cached.gpu.frames_partial >= 3u64
  assert cached.gpu.frames_rendered + cached.gpu.frames_reused == 12u64
  cached.close()
  full.close()
}

fn main() io -> Unit {
  widget_frames()
  let argv = args()
  var font_path = ""
  if argv.len() > 1usize { font_path = argv[1usize] }
  var app = UiApp.headless("cache-pixel-probe", 640i32, 400i32, Theme.dark())
  assert app.window.is_open()
  var tree = probe_tree()
  var cache = ElementPaintCache.new()
  var ctx_full = UiContext.new(640.0, 400.0, Theme.dark())
  var ctx_cached = UiContext.new(640.0, 400.0, Theme.dark())
  var text = TextEngine.new()

  check("cold", inout app, inout tree, inout cache, inout ctx_full, inout ctx_cached, text, false)
  check("warm", inout app, inout tree, inout cache, inout ctx_full, inout ctx_cached, text, false)
  assert app.gpu.frames_reused == 1u64

  var resized = tree.nodes[1usize]
  resized.bounds = Rect.new(300.0, 220.0, 260.0, 90.0)
  tree.nodes[1usize] = resized
  check("resize", inout app, inout tree, inout cache, inout ctx_full, inout ctx_cached, text, false)

  tree.nodes = reversed(tree.nodes)
  check("reorder", inout app, inout tree, inout cache, inout ctx_full, inout ctx_cached, text, false)

  ctx_full.theme = Theme.light()
  ctx_cached.theme = Theme.light()
  check("theme", inout app, inout tree, inout cache, inout ctx_full, inout ctx_cached, text, false)

  ctx_full.input.focused_id = 2u32
  ctx_cached.input.focused_id = 2u32
  check("focus", inout app, inout tree, inout cache, inout ctx_full, inout ctx_cached, text, false)

  check("clip", inout app, inout tree, inout cache, inout ctx_full, inout ctx_cached, text, true)

  /* explicitly empty element clip hides key 1 entirely */
  set_clip_by_key(inout tree, 1u32, Rect.zero())
  check("empty_clip", inout app, inout tree, inout cache, inout ctx_full, inout ctx_cached, text, false)

  /* partial element clip: left half of key 1 visible again */
  set_half_clip_by_key(inout tree, 1u32)
  check("partial_clip", inout app, inout tree, inout cache, inout ctx_full, inout ctx_cached, text, false)

  /* scale is device metadata: pixels unchanged, scaled geometry differs */
  set_scale_by_key(inout tree, 2u32, 2.5)
  check("scale", inout app, inout tree, inout cache, inout ctx_full, inout ctx_cached, text, false)

  grid_scenario(inout app)

  if !font_path.is_empty() {
    let raw = read_to_string(font_path) else {
      println("FONT_ERROR")
      return
    }
    let font = Font.from_bytes(Bytes.from_string(raw)) else {
      println("FONT_ERROR")
      return
    }
    text = TextEngine.with_font(font)
    app.gpu.set_font(font)
    let epoch = cache.epoch
    println("FONT_LOADED")
    check("font", inout app, inout tree, inout cache, inout ctx_full, inout ctx_cached, text, true)
    assert cache.epoch > epoch
  }
  app.close()
  println("PIXEL_PROBE_OK")
}
'''

FONT_CANDIDATES = [
    "/usr/share/fonts/noto/NotoSans-Regular.ttf",
    "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
    "/usr/share/fonts/TTF/DejaVuSans.ttf",
]


def run(command, cwd=ROOT, timeout=300):
    result = subprocess.run(
        [str(x) for x in command], cwd=cwd, capture_output=True,
        text=True, timeout=timeout,
    )
    assert result.returncode == 0, (
        f"command {command} exited {result.returncode}\n{result.stdout}\n{result.stderr}")
    return result.stdout + result.stderr


def inline_tests(compiler):
    out = run([compiler, "test", "packages/sweat-ui", "--report-allocs"])
    passed = out.count("[PASS]")
    failed = out.count("[FAIL]")
    assert failed == 0, out
    assert passed >= 13, out
    for name in ("FIFO duplicate and reverse clicks",
                 "submit fallback fires once",
                 "seeded random mutations keep rect parity",
                 "grid layout parity across mutations",
                 "overflow clip propagates when ancestor rect changes",
                 "scaled compute parity including device rects",
                 "explicitly empty clip drops queued clicks",
                 "partial element clip shrinks hits to the effective clip",
                 "scale and generation changes keep paint cache hits"):
        assert name in out, (name, out)
    print(f"inline sweat-ui tests passed: {passed} (allocation report above in --verbose runs)")
    return out


def bench(compiler, scratch, runs):
    binary = scratch / "sweat-ui-bench"
    run([compiler, "build", "packages/sweat-ui/bench", "--no-cache", "-o", binary])
    by_scenario = {}
    for _ in range(runs):
        out = run([binary])
        for line in out.splitlines():
            line = line.strip()
            if not line.startswith("{"):
                continue
            rec = json.loads(line)
            by_scenario.setdefault(rec["scenario"], []).append(rec)
    names = ["layout_full", "layout_cached_unchanged", "layout_cached_leaf_change",
             "layout_cached_resize", "paint_full", "paint_cached_unchanged"]
    for name in names:
        assert name in by_scenario, f"missing bench scenario {name}: {by_scenario.keys()}"
    # checksum parity: cached output must equal full-recompute output
    assert by_scenario["layout_cached_unchanged"][0]["checksum"] == by_scenario["layout_full"][0]["checksum"]
    assert by_scenario["paint_cached_unchanged"][0]["checksum"] == by_scenario["paint_full"][0]["checksum"]
    # true per-frame percentiles are ordered on every run
    for name, recs in by_scenario.items():
        for rec in recs:
            assert rec["p50_ns"] <= rec["p95_ns"] <= rec["p99_ns"] <= rec["max_ns"], (name, rec)
            assert rec["ns"] > 0
        # retained heap must not grow after warmup (allow tiny slack for
        # one-off list growth; observed 0..1 live allocations)
        if "cached" in name:
            worst = max(abs(r["retained_delta"]) for r in recs)
            assert worst <= 4, (name, worst, recs)
    def median_ns(name):
        return statistics.median(r["ns"] for r in by_scenario[name])
    assert median_ns("layout_cached_leaf_change") < median_ns("layout_full")
    assert median_ns("layout_cached_resize") < median_ns("layout_full")
    assert median_ns("paint_cached_unchanged") < median_ns("paint_full")
    paint_full_allocs = statistics.median(r["allocs"] for r in by_scenario["paint_full"])
    paint_cached_allocs = statistics.median(r["allocs"] for r in by_scenario["paint_cached_unchanged"])
    assert paint_cached_allocs * 4 < paint_full_allocs, (paint_cached_allocs, paint_full_allocs)
    print(f"bench passed over {runs} run(s); medians (ns/1000 frames):")
    for name in names:
        rec = by_scenario[name][0]
        print(f"  {name}: total={median_ns(name):.0f} p50={rec['p50_ns']} "
              f"p95={rec['p95_ns']} p99={rec['p99_ns']} max={rec['max_ns']} "
              f"allocs={rec['allocs']} retained_build={rec['retained_build']} "
              f"retained_delta={rec['retained_delta']}")


def pixel_probe(compiler, scratch):
    package = scratch / "cache-pixel-probe"
    (package / "src").mkdir(parents=True, exist_ok=True)
    (package / "sweat.json").write_text(json.dumps({
        "name": "cache_pixel_probe", "src": "src",
        "dependencies": {"sweat_ui": {"path": str(ROOT / "packages" / "sweat-ui")}},
        "lints": {"unsafe": "forbid", "unused_must_use": "deny"},
    }))
    (package / "src" / "main.swt").write_text(PROBE)
    binary = scratch / "cache-pixel-probe-bin"
    run([compiler, "build", package, "--no-cache", "-o", binary])
    font = next((p for p in FONT_CANDIDATES if Path(p).is_file()), None)
    args = [str(binary)] + ([font] if font else [])

    def exercise():
        out = run(args)
        assert "PIXEL_PROBE_OK" in out, out
        assert "FONT_ERROR" not in out, out
        recs = {}
        for line in out.splitlines():
            line = line.strip()
            if line.startswith('{"scenario"'):
                rec = json.loads(line)
                recs[rec["scenario"]] = rec
        return out, recs

    out, recs = exercise()
    again, _ = exercise()
    assert again == out, "pixel probe is not deterministic"
    for name in ("cold", "warm", "resize", "reorder", "theme", "focus", "clip",
                 "empty_clip", "partial_clip", "scale", "grid", "grid_mutated"):
        assert name in recs, (name, out)
    for name, rec in recs.items():
        assert rec["diff_bytes"] == 0, (name, rec, out)
        assert rec["hash_full"] == rec["hash_cached"], (name, rec)
        # key-2 geometry: device size must be visible * scale (2.5 only in
        # the scale scenario; scale is metadata and must not change pixels)
        if "vis_w" in rec:
            expected = 2.5 if name in ("scale", "font") else 1.0
            assert abs(rec["dev_w"] - rec["vis_w"] * expected) < 1e-6, (name, rec)
            assert abs(rec["dev_h"] - rec["vis_h"] * expected) < 1e-6, (name, rec)
    # mutations must change real pixels, and a warm frame must not
    h = {name: rec["hash_full"] for name, rec in recs.items()}
    assert h["cold"] == h["warm"]
    assert h["resize"] != h["warm"], "resize scenario vacuous"
    assert h["reorder"] != h["resize"], "reorder scenario vacuous"
    assert h["theme"] != h["reorder"], "theme scenario vacuous"
    assert h["focus"] != h["theme"], "focus scenario vacuous"
    assert h["clip"] != h["focus"], "clip scenario vacuous"
    assert h["empty_clip"] != h["clip"], "empty_clip scenario vacuous"
    assert h["partial_clip"] != h["empty_clip"], "partial_clip scenario vacuous"
    assert h["scale"] == h["partial_clip"], "scale must not change logical pixels"
    assert h["grid"] != h["scale"], "grid scenario vacuous"
    assert h["grid_mutated"] != h["grid"], "grid_mutated scenario vacuous"
    if font:
        assert "FONT_LOADED" in out and "font" in recs, out
        assert h["font"] != h["scale"], "font scenario vacuous"
        print(f"pixel probe passed (font: {font})")
    else:
        print("pixel probe passed (no system font found; font scenario skipped)")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--compiler", default=str(ROOT / "build" / "sweat-stage2"))
    parser.add_argument("--runs", type=int, default=3, help="bench repetitions (median taken)")
    args = parser.parse_args()
    compiler = Path(args.compiler).resolve()
    assert compiler.is_file(), f"compiler not found: {compiler}"
    assert args.runs >= 1
    inline_tests(compiler)
    with tempfile.TemporaryDirectory(prefix="sweat-ui-cache-") as tmp:
        scratch = Path(tmp)
        bench(compiler, scratch, args.runs)
        pixel_probe(compiler, scratch)
    print("SWEAT_UI_CACHE_TESTS_OK")


if __name__ == "__main__":
    main()
