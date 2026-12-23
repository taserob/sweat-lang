#!/usr/bin/env python3
"""SWT-086/091 controls and accessible theme tests.

Builds a consumer package against packages/sweat-ui. The Sweat probe
checks WCAG contrast pairs against their real backgrounds, 200% dialog
geometry, reduced-motion final state, per-control keyboard scripts
(including disabled cases), and one composed app exercising click,
arrow navigation, activation, dismiss and focus restoration with
semantic snapshot audits. Python standard library only.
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
module controls_probe.main

use std.rt (to_f64)
use sweat_ui.anim (Tween, EASE_LINEAR)
use sweat_ui.color (Color, Theme)
use sweat_ui.controls (CheckboxState, RadioGroupState, SegmentedState, SliderState, SelectState, TabsState, MenuState, TooltipState, DialogState, dialog_layout,
  KEY_LEFT, KEY_RIGHT, KEY_UP, KEY_DOWN, KEY_HOME, KEY_END, KEY_PAGE_UP, KEY_SPACE, KEY_ENTER, KEY_ESCAPE)
use sweat_ui.element (ElementTree)
use sweat_ui.layout (Rect)
use sweat_ui.semantics (snapshot_tree, audit_snapshot)
use sweat_ui.theme (ScopedTheme, high_contrast_theme, audit_contrast, theme_passes_aa, find_contrast)
use sweat_ui.components (Gallery)
use sweat_ui.text (TextEngine)
use sweat_ui.widgets (UiContext, BTN_SECONDARY)

fn ratio_of(checks: List[sweat_ui.theme.ContrastCheck], name: String) -> F64 {
  var out = 0.0
  match find_contrast(checks, name) {
    .some(c) { out = c.ratio }
    .none {}
  }
  out
}

fn slider_frame(inout ctx: UiContext, inout tree: ElementTree, inout slider: SliderState, scoped: ScopedTheme, rect: Rect) -> Unit {
  ctx.begin_frame(640.0, 200.0)
  tree.clear()
  let _ = slider.draw(inout ctx, inout tree, scoped, 320u32, rect)
  ctx.input.end_frame()
}

fn click_at(inout ctx: UiContext, x: F64, y: F64) -> Unit {
  let _ = ctx.input.on_mouse_move(x, y)
  let _ = ctx.input.on_mouse_down(x, y)
  let _ = ctx.input.on_mouse_up(x, y)
}

fn draw_page(inout ctx: UiContext, inout tree: ElementTree, scoped: ScopedTheme,
    inout checkbox: CheckboxState, inout radio: RadioGroupState, inout segmented: SegmentedState,
    inout slider: SliderState, inout sel: SelectState, inout tabs: TabsState,
    inout menu: MenuState, inout tooltip: TooltipState) -> Unit {
  let ls = scoped.layout_scale()
  let w = ctx.scene.viewport.w
  let col_w = (w - 40.0) * 0.48
  let right_x = 20.0 + col_w + 16.0 * ls
  let _ = checkbox.draw(inout ctx, inout tree, scoped, 301u32, Rect.new(20.0, 20.0, col_w, scoped.control_height(26.0)), "Notify")
  let radio_y = 20.0 + scoped.control_height(26.0) + 10.0
  let _ = radio.draw(inout ctx, inout tree, scoped, 310u32, Rect.new(20.0, radio_y, col_w, scoped.control_height(22.0) * 3.0), "Detail")
  let _ = slider.draw(inout ctx, inout tree, scoped, 320u32, Rect.new(20.0, radio_y + scoped.control_height(22.0) * 3.0 + 10.0, col_w, scoped.control_height(28.0)))
  let _ = segmented.draw(inout ctx, inout tree, scoped, 330u32, Rect.new(right_x, 20.0, w - right_x - 20.0, scoped.control_height(28.0)), "Range")
  let tabs_y = 20.0 + scoped.control_height(28.0) + 10.0
  let tabs_h = scoped.control_height(24.0)
  let _ = tabs.draw(inout ctx, inout tree, scoped, 340u32, Rect.new(right_x, tabs_y, w - right_x - 20.0, tabs_h))
  let panel = tabs.panel_rect(Rect.new(right_x, tabs_y, w - right_x - 20.0, tabs_h))
  let _ = sel.draw(inout ctx, inout tree, scoped, 350u32, Rect.new(right_x, panel.y + panel.h + 10.0, w - right_x - 20.0, scoped.control_height(28.0)))
  let menu_y = panel.y + panel.h + 10.0 + scoped.control_height(28.0) + 10.0
  let menu_h = scoped.control_height(26.0)
  let menu_w = (w - right_x - 20.0) * 0.48
  let _ = menu.draw(inout ctx, inout tree, scoped, 360u32, Rect.new(right_x, menu_y, menu_w, menu_h))
  let tip_rect = Rect.new(right_x + menu_w + 8.0 * ls, menu_y, w - right_x - 20.0 - menu_w - 8.0 * ls, menu_h)
  let _ = ctx.draw_button(361u32, tip_rect, "TIP", BTN_SECONDARY)
  let _ = tooltip.draw(inout ctx, inout tree, scoped, 361u32, tip_rect)
}

fn main() io {
  /* --- Contrast (SWT-086): pairs checked against actual backgrounds. --- */
  let bw = Color.black().contrast_ratio(Color.white())
  assert bw > 20.9 && bw < 21.1
  assert Color.white().contrast_ratio(Color.white()) == 1.0
  let dark_hc = high_contrast_theme(Theme.dark())
  let light_hc = high_contrast_theme(Theme.light())
  let dark_hc_passes = theme_passes_aa(dark_hc)
  let light_hc_passes = theme_passes_aa(light_hc)
  assert dark_hc_passes && light_hc_passes
  let normal_checks = audit_contrast(Theme.dark())
  var normal_text_passes = false
  match find_contrast(normal_checks, "text_primary/bg_surface") {
    .some(c) { normal_text_passes = c.passes }
    .none {}
  }
  assert normal_text_passes
  let dark_aa = theme_passes_aa(Theme.dark())
  let light_aa = theme_passes_aa(Theme.light())
  assert dark_aa && light_aa
  let hc_muted = ratio_of(audit_contrast(dark_hc), "text_muted/bg_surface")
  let normal_muted = ratio_of(normal_checks, "text_muted/bg_surface")
  assert hc_muted > normal_muted

  /* --- Scoped theme: scaling, focus width, reduced motion. --- */
  var s1 = ScopedTheme.new(Theme.dark(), 1.0, false, false)
  var s2 = ScopedTheme.new(Theme.dark(), 2.0, true, true)
  assert s2.font_size(14.0) == 28.0 && s2.layout_scale() == 1.5 && s2.control_height(40.0) == 60.0
  assert s2.focus_width() == 3.0 && s1.focus_width() == 2.0
  assert s2.motion_duration(0.3) == 0.0 && s1.motion_duration(0.3) == 0.3
  assert ScopedTheme.new(Theme.dark(), 0.0, false, false).text_scale == 1.0
  assert ScopedTheme.new(Theme.dark(), 99.0, false, false).text_scale == 3.0
  var tw_reduced = Tween.new(0.0, 100.0, 1.0, EASE_LINEAR)
  let reduced_final = s2.advance_tween(inout tw_reduced, 0.001)
  assert reduced_final == 100.0 && !tw_reduced.active
  var tw_normal = Tween.new(0.0, 100.0, 1.0, EASE_LINEAR)
  assert s1.advance_tween(inout tw_normal, 0.25) == 25.0 && tw_normal.active
  assert s2.motion_progress(0.0, 0.3) == 1.0 && s1.motion_progress(0.15, 0.3) == 0.5

  /* --- Dialog geometry at 100%, 200% and in a small viewport. --- */
  let vp640 = Rect.new(0.0, 0.0, 640.0, 400.0)
  let lay1 = dialog_layout(vp640, s1)
  assert lay1.dialog.x == 140.0 && lay1.dialog.y == 100.0 && lay1.dialog.w == 360.0 && lay1.dialog.h == 180.0
  assert lay1.close_button.x == 172.0 && lay1.close_button.y == 184.0 && lay1.close_button.w == 180.0 && lay1.close_button.h == 40.0
  let lay2 = dialog_layout(vp640, s2)
  assert lay2.dialog.x >= 16.0 && lay2.dialog.y >= 16.0
  assert lay2.dialog.x + lay2.dialog.w <= 624.0 && lay2.dialog.y + lay2.dialog.h <= 384.0
  assert lay2.close_button.x >= lay2.dialog.x && lay2.close_button.y >= lay2.dialog.y
  assert lay2.close_button.x + lay2.close_button.w <= lay2.dialog.x + lay2.dialog.w
  assert lay2.close_button.y + lay2.close_button.h <= lay2.dialog.y + lay2.dialog.h - 4.0
  let lay_tiny = dialog_layout(Rect.new(0.0, 0.0, 320.0, 240.0), s2)
  assert lay_tiny.dialog.x >= 8.0 && lay_tiny.dialog.y >= 8.0
  assert lay_tiny.dialog.x + lay_tiny.dialog.w <= 312.0 && lay_tiny.dialog.y + lay_tiny.dialog.h <= 232.0
  assert lay_tiny.close_button.y + lay_tiny.close_button.h <= lay_tiny.dialog.y + lay_tiny.dialog.h

  /* --- Per-control keyboard scripts, including disabled cases. --- */
  var cb = CheckboxState.new(false, false)
  assert cb.handle_key(KEY_SPACE) && cb.checked
  assert cb.handle_key(KEY_ENTER) && !cb.checked
  var cb_dis = CheckboxState.new(true, true)
  assert !cb_dis.handle_key(KEY_SPACE) && cb_dis.checked

  var radio = RadioGroupState.new(List.from(["A", "B", "C"]), 0usize, List.from([false, true, false]))
  assert radio.handle_key(KEY_RIGHT) && radio.selected == 2usize
  assert radio.handle_key(KEY_RIGHT) && radio.selected == 0usize
  assert radio.handle_key(KEY_LEFT) && radio.selected == 2usize
  assert radio.handle_key(KEY_HOME) && radio.selected == 0usize
  assert radio.handle_key(KEY_END) && radio.selected == 2usize
  var radio_dis = RadioGroupState.new(List.from(["A", "B"]), 0usize, List.from([true, true]))
  assert !radio_dis.handle_key(KEY_RIGHT) && radio_dis.selected == 0usize

  var seg = SegmentedState.new(List.from(["X", "Y", "Z"]), 0usize, List.from([false, false, true]))
  assert seg.handle_key(KEY_RIGHT) && seg.selected == 1usize
  assert seg.handle_key(KEY_RIGHT) && seg.selected == 0usize
  assert seg.handle_key(KEY_END) && seg.selected == 1usize

  var slider = SliderState.new("V", 0.5, 0.0, 1.0, 0.25, false)
  assert slider.handle_key(KEY_RIGHT) && slider.value == 0.75
  assert slider.handle_key(KEY_LEFT) && slider.value == 0.5
  assert slider.handle_key(KEY_PAGE_UP) && slider.value == 1.0
  assert slider.handle_key(KEY_HOME) && slider.value == 0.0
  assert slider.handle_key(KEY_END) && slider.value == 1.0
  assert slider.handle_key(KEY_DOWN) && slider.value == 0.75
  var slider_dis = SliderState.new("V", 0.5, 0.0, 1.0, 0.25, true)
  assert !slider_dis.handle_key(KEY_RIGHT) && slider_dis.value == 0.5

  var sel = SelectState.new(List.from(["Dark", "Light", "System"]), 0usize, List.from([false, true, false]))
  assert sel.handle_key(KEY_DOWN) && sel.open && sel.highlighted == 0usize
  assert sel.handle_key(KEY_DOWN) && sel.highlighted == 2usize
  assert sel.handle_key(KEY_ENTER) && !sel.open && sel.selected == 2usize
  assert sel.handle_key(KEY_DOWN) && sel.open
  assert sel.handle_key(KEY_ESCAPE) && !sel.open && sel.selected == 2usize
  assert sel.handle_key(KEY_UP) && sel.open && sel.highlighted == 2usize
  assert sel.handle_key(KEY_UP) && sel.highlighted == 0usize
  assert sel.handle_key(KEY_SPACE) && !sel.open && sel.selected == 0usize
  var sel_dis = SelectState.new(List.from(["Dark"]), 0usize, List.from([true]))
  assert !sel_dis.handle_key(KEY_DOWN) && !sel_dis.open

  var tabs = TabsState.new(List.from(["Info", "Specs", "Help"]), 0usize, List.from([false, true, false]))
  assert tabs.handle_key(KEY_RIGHT) && tabs.selected == 2usize
  assert tabs.handle_key(KEY_LEFT) && tabs.selected == 0usize

  var menu = MenuState.new("Menu", List.from(["Open", "Save", "Export"]), List.from([false, false, true]))
  assert menu.handle_key(KEY_DOWN) && menu.open && menu.highlighted == 0usize
  assert menu.handle_key(KEY_DOWN) && menu.highlighted == 1usize
  assert menu.handle_key(KEY_DOWN) && menu.highlighted == 0usize
  assert menu.handle_key(KEY_ENTER) && !menu.open && menu.last_activated == 0i32
  var menu2 = MenuState.new("Menu", List.from(["Open", "Save"]), List.from([false, false]))
  assert menu2.handle_key(KEY_ENTER) && menu2.open
  assert menu2.handle_key(KEY_ESCAPE) && !menu2.open && menu2.last_activated == -1i32

  var tip = TooltipState.new("hint text")
  assert tip.handle_key(KEY_ESCAPE) && tip.dismissed

  var dlg = DialogState.new("Confirm")
  dlg.open_with(350u32)
  assert dlg.handle_key(KEY_ESCAPE) && !dlg.open && dlg.pending_restore_id == 350u32
  var probe_input = sweat_ui.input.InputState.new()
  probe_input.focus_order = List.from([350u32])
  assert dlg.apply_pending_restore(inout probe_input) && probe_input.focused_id == 350u32

  /* --- Slider drag with pointer capture (router InputState). --- */
  var dctx = UiContext.new(640.0, 200.0, Theme.dark())
  var dtree = ElementTree.new()
  var dslider = SliderState.new("Volume", 0.25, 0.0, 1.0, 0.05, false)
  let drect = Rect.new(20.0, 80.0, 600.0, 40.0)
  slider_frame(inout dctx, inout dtree, inout dslider, s1, drect)
  let down_hit = dctx.input.on_mouse_down(170.0, 100.0)
  assert down_hit == 320u32 && dctx.input.capture_id == 320u32
  let _ = dctx.input.on_mouse_move(470.0, 100.0)
  assert dslider.is_dragging(inout dctx, 320u32)
  slider_frame(inout dctx, inout dtree, inout dslider, s1, drect)
  assert dslider.value > 0.74 && dslider.value < 0.76
  let _ = dctx.input.on_mouse_move(900.0, 100.0)
  slider_frame(inout dctx, inout dtree, inout dslider, s1, drect)
  assert dslider.value == 1.0 && dctx.input.capture_id == 320u32
  let _ = dctx.input.on_key(KEY_ESCAPE, 0u32)
  assert dctx.input.capture_id == 0u32
  let _ = dctx.input.on_mouse_move(170.0, 100.0)
  slider_frame(inout dctx, inout dtree, inout dslider, s1, drect)
  assert dslider.value == 1.0
  let _ = dctx.input.on_mouse_up(170.0, 100.0)
  slider_frame(inout dctx, inout dtree, inout dslider, s1, drect)
  assert dslider.value == 1.0
  dslider.disabled = true
  slider_frame(inout dctx, inout dtree, inout dslider, s1, drect)
  let dis_hit = dctx.input.on_mouse_down(170.0, 100.0)
  assert dis_hit == 0u32 && dctx.input.capture_id == 0u32
  let _ = dctx.input.on_mouse_move(470.0, 100.0)
  slider_frame(inout dctx, inout dtree, inout dslider, s1, drect)
  assert dslider.value == 1.0 && !dslider.is_dragging(inout dctx, 320u32)

  /* --- One composed app: clicks, arrows, activation, dismiss, restore. --- */
  let scoped = ScopedTheme.new(Theme.dark(), 1.5, true, true)
  var ctx = UiContext.new(1000.0, 640.0, scoped.effective)
  var tree = ElementTree.new()
  var p_cb = CheckboxState.new(false, false)
  var p_radio = RadioGroupState.new(List.from(["Low", "Medium", "High"]), 1usize, List.from([false, false, true]))
  var p_seg = SegmentedState.new(List.from(["Day", "Week", "Month"]), 0usize, List.from([false, false, false]))
  var p_slider = SliderState.new("Volume", 0.5, 0.0, 1.0, 0.05, false)
  var p_sel = SelectState.new(List.from(["Dark", "Light", "System"]), 0usize, List.from([false, false, false]))
  var p_tabs = TabsState.new(List.from(["Info", "Specs", "Help"]), 0usize, List.from([false, false, false]))
  var p_menu = MenuState.new("Menu", List.from(["Open", "Save", "Export"]), List.from([false, false, true]))
  var p_tip = TooltipState.new("Scoped theme hint")
  var p_dlg = DialogState.new("MODAL OVERLAY")

  ctx.begin_frame(1000.0, 640.0)
  tree.clear()
  draw_page(inout ctx, inout tree, scoped, inout p_cb, inout p_radio, inout p_seg, inout p_slider, inout p_sel, inout p_tabs, inout p_menu, inout p_tip)
  var snap = snapshot_tree(ref tree, ctx.input.focused_id)
  let rep0 = audit_snapshot(ref snap)
  assert rep0.valid()
  var dis_radio_ok = false
  var slider_role_ok = false
  var combo_role_ok = false
  match snap.find(313u32) {
    .some(n) { dis_radio_ok = n.disabled && !n.focusable && n.role_name() == "radio" }
    .none {}
  }
  match snap.find(320u32) {
    .some(n) { slider_role_ok = n.role_name() == "slider" && n.focusable }
    .none {}
  }
  match snap.find(350u32) {
    .some(n) { combo_role_ok = n.role_name() == "combobox" }
    .none {}
  }
  assert dis_radio_ok && slider_role_ok && combo_role_ok
  let node_count = snap.len()
  ctx.input.end_frame()

  /* Pointer: checkbox toggles, disabled radio ignores, slider jumps. */
  click_at(inout ctx, 240.0, 41.0)
  ctx.begin_frame(1000.0, 640.0)
  tree.clear()
  draw_page(inout ctx, inout tree, scoped, inout p_cb, inout p_radio, inout p_seg, inout p_slider, inout p_sel, inout p_tabs, inout p_menu, inout p_tip)
  ctx.input.end_frame()
  assert p_cb.checked

  click_at(inout ctx, 240.0, 177.0)
  ctx.begin_frame(1000.0, 640.0)
  tree.clear()
  draw_page(inout ctx, inout tree, scoped, inout p_cb, inout p_radio, inout p_seg, inout p_slider, inout p_sel, inout p_tabs, inout p_menu, inout p_tip)
  ctx.input.end_frame()
  assert p_radio.selected == 1usize

  click_at(inout ctx, 366.0, 229.0)
  ctx.begin_frame(1000.0, 640.0)
  tree.clear()
  draw_page(inout ctx, inout tree, scoped, inout p_cb, inout p_radio, inout p_seg, inout p_slider, inout p_sel, inout p_tabs, inout p_menu, inout p_tip)
  ctx.input.end_frame()
  assert p_slider.value > 0.74 && p_slider.value < 0.76

  /* Keyboard routing in the same app (app forwards raw keys by focus). */
  ctx.input.focused_id = 320u32
  assert p_slider.handle_key(KEY_RIGHT) && p_slider.value > 0.79 && p_slider.value < 0.81
  assert p_sel.handle_key(KEY_DOWN) && p_sel.open
  assert p_sel.handle_key(KEY_DOWN) && p_sel.highlighted == 1usize
  assert p_sel.handle_key(KEY_ENTER) && !p_sel.open && p_sel.selected == 1usize
  assert p_menu.handle_key(KEY_DOWN) && p_menu.open
  assert p_menu.handle_key(KEY_DOWN) && p_menu.highlighted == 1usize
  assert p_menu.handle_key(KEY_ENTER) && !p_menu.open && p_menu.last_activated == 1i32
  assert p_tabs.handle_key(KEY_RIGHT) && p_tabs.selected == 1usize
  assert p_seg.handle_key(KEY_RIGHT) && p_seg.selected == 1usize

  /* Tooltip: hover shows it, Escape dismisses it while hovered. */
  let _ = ctx.input.on_mouse_move(861.0, 243.0)
  ctx.begin_frame(1000.0, 640.0)
  tree.clear()
  draw_page(inout ctx, inout tree, scoped, inout p_cb, inout p_radio, inout p_seg, inout p_slider, inout p_sel, inout p_tabs, inout p_menu, inout p_tip)
  ctx.input.end_frame()
  let _ = ctx.input.on_mouse_move(861.0, 243.0)
  ctx.begin_frame(1000.0, 640.0)
  tree.clear()
  draw_page(inout ctx, inout tree, scoped, inout p_cb, inout p_radio, inout p_seg, inout p_slider, inout p_sel, inout p_tabs, inout p_menu, inout p_tip)
  var tip_snap = snapshot_tree(ref tree, ctx.input.focused_id)
  var tip_shown = false
  match tip_snap.find(5361u32) {
    .some(n) { tip_shown = n.role_name() == "tooltip" }
    .none {}
  }
  ctx.input.end_frame()
  assert tip_shown
  assert p_tip.handle_key(KEY_ESCAPE)
  let _ = ctx.input.on_mouse_move(861.0, 243.0)
  ctx.begin_frame(1000.0, 640.0)
  tree.clear()
  draw_page(inout ctx, inout tree, scoped, inout p_cb, inout p_radio, inout p_seg, inout p_slider, inout p_sel, inout p_tabs, inout p_menu, inout p_tip)
  var tip_snap2 = snapshot_tree(ref tree, ctx.input.focused_id)
  var tip_hidden = true
  match tip_snap2.find(5361u32) {
    .some(_n) { tip_hidden = false }
    .none {}
  }
  ctx.input.end_frame()
  assert tip_hidden

  /* Dialog: trap focus, close by click, restore focus to the trigger. */
  p_dlg.open_with(350u32)
  ctx.begin_frame(1000.0, 640.0)
  tree.clear()
  let _ = p_dlg.draw(inout ctx, inout tree, scoped, Rect.new(0.0, 0.0, 1000.0, 640.0), 900u32, 901u32, "Dialog body text.")
  let trapped = ctx.input.focus_next()
  assert trapped == 901u32
  var dlg_snap = snapshot_tree(ref tree, ctx.input.focused_id)
  let dlg_rep = audit_snapshot(ref dlg_snap)
  assert dlg_rep.valid() && dlg_rep.focus_valid
  var dlg_role_ok = false
  match dlg_snap.find(900u32) {
    .some(n) { dlg_role_ok = n.role_name() == "dialog" }
    .none {}
  }
  assert dlg_role_ok
  ctx.input.end_frame()
  let lay = dialog_layout(Rect.new(0.0, 0.0, 1000.0, 640.0), scoped)
  click_at(inout ctx, lay.close_button.x + lay.close_button.w * 0.5, lay.close_button.y + lay.close_button.h * 0.5)
  ctx.begin_frame(1000.0, 640.0)
  tree.clear()
  let closed_now = p_dlg.draw(inout ctx, inout tree, scoped, Rect.new(0.0, 0.0, 1000.0, 640.0), 900u32, 901u32, "Dialog body text.")
  ctx.input.end_frame()
  assert closed_now && !p_dlg.open
  ctx.begin_frame(1000.0, 640.0)
  tree.clear()
  draw_page(inout ctx, inout tree, scoped, inout p_cb, inout p_radio, inout p_seg, inout p_slider, inout p_sel, inout p_tabs, inout p_menu, inout p_tip)
  let restored = p_dlg.apply_pending_restore(inout ctx.input)
  ctx.input.end_frame()
  assert restored && ctx.input.focused_id == 350u32

  /* Resize + 200% scale: every dialog semantic node stays on screen. */
  var ctx2 = UiContext.new(640.0, 400.0, s2.effective)
  var tree2 = ElementTree.new()
  var dlg2 = DialogState.new("MODAL OVERLAY")
  dlg2.open_with(102u32)
  ctx2.begin_frame(640.0, 400.0)
  let _ = dlg2.draw(inout ctx2, inout tree2, s2, Rect.new(0.0, 0.0, 640.0, 400.0), 900u32, 901u32, "At twice the text size every control stays reachable.")
  var snap2 = snapshot_tree(ref tree2, ctx2.input.focused_id)
  var all_inside = snap2.len() == 2usize
  var j = 0usize
  while j < snap2.nodes.len() {
    let b = snap2.nodes[j].bounds
    if b.x < 0.0 || b.y < 0.0 || b.x + b.w > 640.0 || b.y + b.h > 400.0 || b.w <= 0.0 || b.h <= 0.0 { all_inside = false }
    j += 1usize
  }
  assert all_inside
  let rep2 = audit_snapshot(ref snap2)
  assert rep2.valid()

  /* --- 200% keyboard reachability in the real gallery at 640x400:
     Tab alone (with follow-focus scrolling) reaches every control
     section and the focused node is inside the viewport each frame. --- */
  var g = Gallery.new()
  g.scoped = ScopedTheme.new(Theme.dark(), 2.0, true, true)
  var gctx = UiContext.new(640.0, 400.0, g.scoped.effective)
  let gtext = TextEngine.new()
  var seen_cb = false
  var seen_radio = false
  var seen_slider = false
  var seen_select = false
  var seen_menu = false
  var gsteps = 0
  while gsteps < 24 {
    gctx.begin_frame(640.0, 400.0)
    g.draw(inout gctx, gtext)
    let gf = gctx.input.focused_id
    if gf == 301u32 { seen_cb = true }
    if gf >= 311u32 && gf <= 312u32 { seen_radio = true }
    if gf == 320u32 { seen_slider = true }
    if gf == 350u32 { seen_select = true }
    if gf == 360u32 || gf == 361u32 { seen_menu = true }
    if gf != 0u32 {
      var gsnap = snapshot_tree(ref g.tree, gf)
      match gsnap.find(gf) {
        .some(n) { assert n.bounds.y >= 0.0 && n.bounds.y + n.bounds.h <= 400.0 && n.bounds.x >= 0.0 && n.bounds.x + n.bounds.w <= 640.0 }
        .none { assert false }
      }
      let grep = audit_snapshot(ref gsnap)
      assert grep.valid() && grep.focus_valid
    }
    gctx.input.end_frame()
    let _ = gctx.input.focus_next()
    gsteps += 1
  }
  assert seen_cb && seen_radio && seen_slider && seen_select && seen_menu

  /* --- Dialog keyboard proof at small sizes and 200% scale. --- */
  let widths = List.from([480.0, 320.0])
  let heights = List.from([320.0, 240.0])
  var vi = 0usize
  while vi < widths.len() {
    let vw = widths[vi]
    let vh = heights[vi]
    var vctx = UiContext.new(vw, vh, s2.effective)
    var vtree = ElementTree.new()
    var vdlg = DialogState.new("MODAL OVERLAY")
    vdlg.open_with(102u32)
    vctx.begin_frame(vw, vh)
    let _ = vdlg.draw(inout vctx, inout vtree, s2, Rect.new(0.0, 0.0, vw, vh), 900u32, 901u32, "Small dialog body.")
    assert vctx.input.focus_next() == 901u32
    assert vctx.input.focus_next() == 901u32
    var vsnap = snapshot_tree(ref vtree, vctx.input.focused_id)
    var vinside = vsnap.len() == 2usize
    var vk = 0usize
    while vk < vsnap.nodes.len() {
      let b = vsnap.nodes[vk].bounds
      if b.x < 0.0 || b.y < 0.0 || b.x + b.w > vw || b.y + b.h > vh || b.w <= 0.0 || b.h <= 0.0 { vinside = false }
      vk += 1usize
    }
    assert vinside
    let vrep = audit_snapshot(ref vsnap)
    assert vrep.valid() && vrep.focus_valid
    assert vdlg.handle_key(KEY_ESCAPE) && !vdlg.open
    var vinput = sweat_ui.input.InputState.new()
    vinput.focus_order = List.from([102u32])
    assert vdlg.apply_pending_restore(inout vinput) && vinput.focused_id == 102u32
    vi += 1usize
  }

  print("{\"ok\":true,\"hc_dark\":{dark_hc_passes},\"hc_light\":{light_hc_passes},\"dark_aa\":{dark_aa},\"light_aa\":{light_aa},\"normal_text\":{normal_text_passes},\"hc_muted\":{hc_muted},\"normal_muted\":{normal_muted},\"nodes\":{node_count},\"checkbox\":{p_cb.checked},\"radio\":{p_radio.selected},\"slider_pct\":{p_slider.percent()},\"select\":{p_sel.selected},\"menu_activated\":{p_menu.last_activated},\"tab\":{p_tabs.selected},\"segment\":{p_seg.selected},\"restored_focus\":{ctx.input.focused_id},\"dialog2_nodes\":{snap2.len()},\"drag_pct\":{dslider.percent()},\"seen_cb\":{seen_cb},\"seen_radio\":{seen_radio},\"seen_slider\":{seen_slider},\"seen_select\":{seen_select},\"seen_menu\":{seen_menu}}")
}
'''


def run(command, cwd=ROOT, timeout=600, expected=0):
    result = subprocess.run(command, cwd=cwd, capture_output=True, text=True, timeout=timeout)
    assert result.returncode == expected, result.stdout + result.stderr
    return result.stdout


def check_report(out):
    report = json.loads(out)
    assert report["ok"] is True, report
    assert report["hc_dark"] is True and report["hc_light"] is True, report
    assert report["dark_aa"] is True and report["light_aa"] is True, report
    assert report["drag_pct"] == 100, report
    assert report["seen_cb"] and report["seen_radio"] and report["seen_slider"], report
    assert report["seen_select"] and report["seen_menu"], report
    assert report["normal_text"] is True, report
    assert report["hc_muted"] > 7.0, report
    assert report["hc_muted"] > report["normal_muted"], report
    assert report["nodes"] >= 15, report
    assert report["checkbox"] is True, report
    assert report["radio"] == 1, report
    assert 79 <= report["slider_pct"] <= 81, report
    assert report["select"] == 1 and report["menu_activated"] == 1, report
    assert report["tab"] == 1 and report["segment"] == 1, report
    assert report["restored_focus"] == 350, report
    assert report["dialog2_nodes"] == 2, report
    return report


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--compiler", default=str(ROOT / "build/sweat-stage2"))
    parser.add_argument("--skip-aarch64", action="store_true")
    args = parser.parse_args()
    compiler = Path(args.compiler).resolve()
    assert compiler.is_file(), compiler

    with tempfile.TemporaryDirectory(prefix="sweat-ui-controls-", dir=ROOT / "build") as directory:
        work = Path(directory)
        package = work / "controls-probe"
        (package / "src").mkdir(parents=True)
        (package / "sweat.json").write_text(json.dumps({
            "name": "controls_probe", "src": "src",
            "dependencies": {"sweat_ui": {"path": str(ROOT / "packages/sweat-ui")}}
        }))
        (package / "src/main.swt").write_text(CONSUMER)
        exe = work / "controls-probe-bin"

        run([compiler, "build", package, "--no-cache", "-o", exe])
        check_report(run([exe], cwd=work))
        print("native consumer passed")

        run([compiler, "build", package, "--no-cache", "--release", "-o", exe])
        check_report(run([exe], cwd=work))
        print("release consumer passed")

        if not args.skip_aarch64 and os.uname().machine == "x86_64":
            qemu = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")
            if qemu:
                run([compiler, "build", package, "--no-cache", "--release",
                     "--target", "aarch64-linux", "-o", exe])
                check_report(run([qemu, exe], cwd=work))
                print("AArch64 consumer passed under QEMU")
            else:
                print("SKIP AArch64 consumer: no qemu-aarch64")
    print("UI_CONTROLS_TESTS_OK")


if __name__ == "__main__":
    main()
