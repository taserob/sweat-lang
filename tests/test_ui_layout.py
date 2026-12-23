#!/usr/bin/env python3
"""Sweat UI layout/reconciliation tests (SWT-087, SWT-090).

Builds a consumer package against packages/sweat-ui, runs it natively and
under QEMU/AArch64 when available. Python standard library only.
"""

import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]

CONSUMER = r'''
module layout_probe.main

use sweat_ui.color (Color, Theme)
use sweat_ui.element (Element, ElementStyle, ElementTree, ScrollState)
use sweat_ui.geometry (bind_with_indices, hit_key)
use sweat_ui.input (InputState)
use sweat_ui.keyed (StateStore, reconcile_tree)
use sweat_ui.layout (Rect, Edges, LayoutStyle, LayoutTree, DIR_GRID, JUSTIFY_EVENLY)
use sweat_ui.semantics (snapshot_tree)
use sweat_ui.text (TextEngine)
use sweat_ui.virtual (VirtualRows, ScrollAnchor, nested_scroll_y, nested_scroll_x)
use sweat_ui.widgets (UiContext)

fn sty() -> ElementStyle {
  ElementStyle.new(Color.rgb(30u8, 30u8, 36u8), Color.rgb(255u8, 255u8, 255u8))
}

fn row(key: U32, label: String, y: F64) -> Element {
  Element.new(key, "textbox", Rect.new(0.0, y, 200.0, 28.0), sty()).text(label).on_click(7u32)
}

fn keys_of(ref tree: ElementTree) -> List[U32] { tree.keys() }

fn main() io {
  /* --- SWT-087: filter + reorder while editing --- */
  var tree = ElementTree.new()
  assert tree.push(row(10u32, "alpha", 0.0))
  assert tree.push(row(11u32, "beta", 28.0))
  assert tree.push(row(12u32, "gamma", 56.0))
  assert tree.push(row(13u32, "delta", 84.0))
  var states = StateStore.new()
  states.set_text(11u32, "beta (edited", 12usize)
  states.set_scroll(11u32, 40.0, 0.0)
  states.set_text(10u32, "alpha draft", 5usize)
  tree.actions.push(7u32)

  var next = ElementTree.new()
  assert next.push(row(12u32, "gamma", 0.0))
  assert next.push(row(11u32, "beta", 28.0))
  let report = reconcile_tree(inout tree, ref next, inout states, 11u32)
  assert report.ok && report.focused == 11u32
  assert report.added.is_empty() && report.moved.len() == 1usize && report.moved[0usize] == 12u32
  assert report.removed.len() == 2usize && report.removed[0usize] == 10u32 && report.removed[1usize] == 13u32
  assert report.expired_handlers().len() == 2usize
  assert keys_of(ref tree)[0usize] == 12u32 && keys_of(ref tree)[1usize] == 11u32
  /* Edit + scroll state followed the key, removed state expired. */
  assert states.text_of(11u32) == "beta (edited" && states.cursor_of(11u32) == 12usize
  assert states.scroll_of(11u32) == 40.0
  assert !states.has(10u32) && states.text_of(10u32) == ""
  /* Pending actions from the old publication expired. */
  assert tree.actions.is_empty()

  /* Duplicate keys fail before publication; live tree + state unchanged. */
  var bad = ElementTree.new()
  bad.nodes.push(row(11u32, "x", 0.0))
  bad.nodes.push(row(11u32, "y", 28.0))
  let rejected = reconcile_tree(inout tree, ref bad, inout states, 11u32)
  assert !rejected.ok && rejected.invalid_key == 11u32 && rejected.focused == 11u32
  assert tree.len() == 2usize && tree.nodes[0usize].key == 12u32
  assert states.text_of(11u32) == "beta (edited"

  /* Zero key also fails before publication. */
  var zero = ElementTree.new()
  zero.nodes.push(row(0u32, "zero", 0.0))
  let zero_report = reconcile_tree(inout tree, ref zero, inout states, 11u32)
  assert !zero_report.ok && tree.len() == 2usize

  /* Focus falls to the next surviving focusable when focused row removed. */
  var fnext = ElementTree.new()
  assert fnext.push(row(12u32, "gamma", 0.0))
  let freport = reconcile_tree(inout tree, ref fnext, inout states, 11u32)
  assert freport.ok && freport.focused == 12u32
  assert !states.has(11u32)

  /* --- SWT-087: clipped control cannot receive a pointer action --- */
  var ctx = UiContext.new(400.0, 300.0, Theme.dark())
  var clipped_tree = ElementTree.new()
  var cell = row(21u32, "cell", 0.0)
  cell.bounds = Rect.new(0.0, 0.0, 100.0, 100.0)
  cell.clip = Rect.new(0.0, 0.0, 100.0, 40.0)
  assert clipped_tree.push(cell)
  let text = TextEngine.new()
  ctx.begin_frame(400.0, 300.0)
  clipped_tree.draw(inout ctx, text)
  assert ctx.input.on_mouse_down(50.0, 20.0) == 21u32
  assert ctx.input.on_mouse_up(50.0, 80.0) == 0u32
  assert ctx.input.on_mouse_down(50.0, 80.0) == 0u32
  assert ctx.input.on_mouse_up(50.0, 80.0) == 0u32
  assert ctx.input.hit_test(50.0, 80.0) == 0u32
  /* A removed key gets nothing even at its old location: fresh frame
     with the key gone has no region for it. */
  var emptied = ElementTree.new()
  assert emptied.push(row(22u32, "other", 0.0))
  let ereport = reconcile_tree(inout clipped_tree, ref emptied, inout states, 0u32)
  assert ereport.ok && ereport.removed.len() == 1usize && ereport.removed[0usize] == 21u32
  var ctx2 = UiContext.new(400.0, 300.0, Theme.dark())
  ctx2.begin_frame(400.0, 300.0)
  clipped_tree.draw(inout ctx2, text)
  assert ctx2.input.hit_test(50.0, 20.0) == 22u32
  assert ctx2.input.on_mouse_down(50.0, 20.0) == 22u32
  /* A repeated press cannot take capture from the new row. */
  assert ctx2.input.on_mouse_down(50.0, 20.0) == 0u32
  assert ctx2.input.is_captured(22u32)
  assert ctx2.input.on_mouse_up(50.0, 20.0) == 22u32

  /* --- SWT-090: grid intrinsic sizing + placement --- */
  var lt = LayoutTree.new()
  var gs = LayoutStyle.grid(2u32, 10.0)
  gs.padding = Edges.all(5.0)
  let groot = lt.add_node(-1i32, gs, 0.0, 0.0)
  let ga = lt.add_node(groot, LayoutStyle.fixed(100.0, 20.0), 0.0, 0.0)
  let gb = lt.add_node(groot, LayoutStyle.fixed(50.0, 30.0), 0.0, 0.0)
  let gc = lt.add_node(groot, LayoutStyle.fixed(80.0, 10.0), 0.0, 0.0)
  let intrinsic = lt.intrinsic_size(groot, 1000.0, 1000.0)
  assert intrinsic.w == 170.0 && intrinsic.h == 60.0
  lt.compute(groot, 170.0, 60.0)
  assert lt.rect_of(ga).x == 5.0 && lt.rect_of(ga).y == 5.0
  assert lt.rect_of(gb).x == 115.0 && lt.rect_of(gb).y == 5.0
  assert lt.rect_of(gc).x == 5.0 && lt.rect_of(gc).y == 45.0

  /* Intrinsic flex row: sum + gap, clamped by child min width. */
  var fl = LayoutTree.new()
  var rs = LayoutStyle.row(10.0)
  let froot = fl.add_node(-1i32, rs, 0.0, 0.0)
  var c1s = LayoutStyle.fixed(30.0, 10.0)
  c1s.min_w = 80.0
  let fc1 = fl.add_node(froot, c1s, 0.0, 0.0)
  let fc2 = fl.add_node(froot, LayoutStyle.fixed(20.0, 10.0), 0.0, 0.0)
  let fi = fl.intrinsic_size(froot, 1000.0, 1000.0)
  assert fi.w == 110.0 && fi.h == 10.0
  assert fc1 >= 0i32 && fc2 >= 0i32

  /* Justify evenly. */
  var ev = LayoutTree.new()
  var es = LayoutStyle.row(0.0)
  es.justify = JUSTIFY_EVENLY
  es.height = 10.0
  let eroot = ev.add_node(-1i32, es, 0.0, 0.0)
  let e1 = ev.add_node(eroot, LayoutStyle.fixed(50.0, 10.0), 0.0, 0.0)
  let e2 = ev.add_node(eroot, LayoutStyle.fixed(50.0, 10.0), 0.0, 0.0)
  let e3 = ev.add_node(eroot, LayoutStyle.fixed(50.0, 10.0), 0.0, 0.0)
  ev.compute(eroot, 300.0, 10.0)
  assert ev.rect_of(e1).x == 37.5 && ev.rect_of(e2).x == 125.0 && ev.rect_of(e3).x == 212.5

  /* --- SWT-087: shared clip/scale across layout, elements, semantics --- */
  var sl = LayoutTree.new()
  var sroot_s = LayoutStyle.col(0.0)
  let sroot = sl.add_node(-1i32, sroot_s, 0.0, 0.0)
  var clip_s = LayoutStyle.fixed(100.0, 40.0)
  clip_s.overflow_hidden = true
  let clip_node = sl.add_node(sroot, clip_s, 0.0, 0.0)
  let inner = sl.add_node(clip_node, LayoutStyle.fixed(100.0, 100.0), 0.0, 0.0)
  sl.compute_scaled(sroot, 400.0, 300.0, 2.0)
  let vis = sl.visible_rect_of(inner)
  assert vis.x == 0.0 && vis.y == 0.0 && vis.w == 100.0 && vis.h == 40.0
  assert sl.device_visible_of(inner).w == 200.0 && sl.device_visible_of(inner).h == 80.0
  assert sl.contains_point(inner, 50.0, 20.0) && !sl.contains_point(inner, 50.0, 80.0)
  assert sl.hit_test(50.0, 80.0) != inner && sl.hit_test(50.0, 20.0) == inner
  var bound_tree = ElementTree.new()
  assert bound_tree.push(Element.new(31u32, "button", Rect.zero(), sty()).text("inner").on_click(1u32))
  let bound = bind_with_indices(ref sl, inout bound_tree, ref List.from([inner]))
  assert bound == 1u32
  assert bound_tree.nodes[0usize].visible_bounds().h == 40.0
  assert bound_tree.nodes[0usize].scale == 2.0
  assert hit_key(ref bound_tree, 50.0, 20.0) == 31u32
  assert hit_key(ref bound_tree, 50.0, 80.0) == 0u32
  let snap = snapshot_tree(ref bound_tree, 31u32)
  match snap.find(31u32) {
    .some(node) { assert node.bounds.w == 100.0 && node.bounds.h == 40.0 }
    .none { assert false }
  }

  assert bound_tree.set_geometry(31u32, Rect.new(0.0, 0.0, 100.0, 100.0), Rect.zero())
  assert bound_tree.nodes[0usize].visible_bounds().is_empty()
  assert hit_key(ref bound_tree, 50.0, 20.0) == 0u32

  /* --- SWT-090: 100,000 variable-height rows --- */
  var rows = VirtualRows.with_count(100000usize, 1u32, 20.0)
  var i = 0usize
  while i < 100000usize {
    assert rows.set_height(i, 20.0 + std.rt.to_f64(std.rt.to_u32(i % 3usize)) * 10.0)
    i += 1usize
  }
  assert rows.total_height() == 2999990.0
  assert rows.offset_of(3usize) == 90.0
  let at = rows.index_at_offset(rows.offset_of(77777usize) + 1.0)
  assert at == 77777usize
  var scroll_y = rows.offset_of(50000usize) + 5.0
  let range = rows.visible_range(scroll_y, 200.0, 40.0)
  assert range.first <= 50000usize && range.last > 50000usize
  assert range.count() < 25usize
  let mounted = rows.mounted_keys(range)
  assert mounted.len() == range.count()
  let row50k_top = rows.offset_of(50000usize)

  /* Prepend above viewport: anchored row keeps its screen position. */
  let anchor = ScrollAnchor.capture(inout rows, scroll_y)
  assert anchor.key == 50001u32 && anchor.offset_in_row == 5.0
  rows.prepend(List.from([900001u32, 900002u32, 900003u32]), List.from([10.0, 20.0, 30.0]))
  assert anchor.restore(inout rows, inout scroll_y, 200.0)
  assert rows.offset_of_key(50001u32) - scroll_y == -5.0
  assert scroll_y == row50k_top + 65.0

  /* Resize a row above the viewport: anchor stays stable. */
  let anchor2 = ScrollAnchor.capture(inout rows, scroll_y)
  let before = scroll_y
  assert rows.set_height_for_key(1u32, 120.0)
  assert anchor2.restore(inout rows, inout scroll_y, 200.0)
  assert scroll_y == before + 100.0

  /* Removing the anchored row anchors to its successor. */
  let anchor3 = ScrollAnchor.capture(inout rows, scroll_y)
  assert anchor3.key == 50001u32
  assert rows.remove_key(50001u32)
  assert anchor3.restore(inout rows, inout scroll_y, 200.0)
  assert rows.offset_of_key(50002u32) - scroll_y == -5.0

  /* Keyboard access to offscreen rows. */
  var kscroll = 0.0
  assert rows.ensure_key_visible(90001u32, inout kscroll, 200.0)
  assert kscroll > 0.0
  assert rows.offset_of_key(90001u32) >= kscroll
  assert rows.offset_of_key(90001u32) + 20.0 <= kscroll + 200.0 + 0.001
  assert rows.move_key_focus(50002u32, 1i32) == 50003u32
  assert rows.move_key_focus(50002u32, -1i32) == 50000u32
  assert rows.move_key_focus(424242u32, 1i32) == 0u32
  var top_scroll = 0.0
  assert rows.scroll_to_key(900003u32, inout top_scroll, 200.0)
  assert top_scroll == 30.0

  /* Nested scrolling (both axes). */
  var inner_s = ScrollState.new(500.0)
  var outer_s = ScrollState.new(2000.0)
  let vp = Rect.new(0.0, 0.0, 100.0, 100.0)
  inner_s.scroll(400.0, vp)
  let left_y = nested_scroll_y(inout inner_s, inout outer_s, 100.0, 100.0, 100.0)
  assert left_y == 0.0 && inner_s.offset == 400.0 && outer_s.offset == 100.0
  var inner_x = ScrollState.with_size(300.0, 500.0)
  var outer_x = ScrollState.with_size(1000.0, 2000.0)
  let left_x = nested_scroll_x(inout inner_x, inout outer_x, 250.0, 100.0, 100.0)
  assert left_x == 0.0 && inner_x.offset_x == 200.0 && outer_x.offset_x == 50.0

  print("{\"mounted\":{mounted.len()},\"total_rows\":{rows.len()},\"grid_w\":{intrinsic.w},\"focused\":{freport.focused}}")
}
'''

def run(command, cwd=ROOT, timeout=600, expected=0):
    result = subprocess.run(command, cwd=cwd, capture_output=True,
                            text=True, timeout=timeout)
    assert result.returncode == expected, result.stdout + result.stderr
    return result.stdout


def check_report(out):
    report = json.loads(out)
    assert report["total_rows"] == 100002, report  # 100k + 3 prepended - 1 removed
    assert report["mounted"] < 25, report
    assert report["grid_w"] == 170, report
    assert report["focused"] == 12, report
    return report


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--compiler", default=ROOT / "build/sweat-stage2")
    parser.add_argument("--skip-aarch64", action="store_true")
    args = parser.parse_args()
    compiler = Path(args.compiler).resolve()
    assert compiler.is_file(), compiler

    with tempfile.TemporaryDirectory(prefix="sweat-ui-layout-") as tmp:
        check(compiler, Path(tmp), args.skip_aarch64)


def check(compiler, scratch, skip_aarch64):
    package = scratch / "layout-probe"
    (package / "src").mkdir(parents=True)
    (package / "sweat.json").write_text(json.dumps({
        "name": "layout_probe", "src": "src",
        "dependencies": {"sweat_ui": {"path": str(ROOT / "packages/sweat-ui")}}
    }))
    (package / "src/main.swt").write_text(CONSUMER)
    exe = scratch / "layout-probe-bin"

    run([compiler, "build", package, "--no-cache", "-o", exe])
    check_report(run([exe], cwd=scratch))
    print("native consumer passed")

    run([compiler, "build", package, "--no-cache", "--release", "-o", exe])
    check_report(run([exe], cwd=scratch))
    print("release consumer passed")

    if not skip_aarch64 and os.uname().machine == "x86_64":
        qemu = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")
        if qemu:
            run([compiler, "build", package, "--no-cache", "--release",
                 "--target", "aarch64-linux", "-o", exe])
            check_report(run([qemu, exe], cwd=scratch))
            print("AArch64 consumer passed under QEMU")
        else:
            print("SKIP AArch64 consumer: no qemu-aarch64")
    print("UI_LAYOUT_TESTS_OK")


if __name__ == "__main__":
    main()
