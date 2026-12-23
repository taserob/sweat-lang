#!/usr/bin/env python3
"""Shortcut recorder + raised keycap tests (sweat_ui.shortcuts).

Builds a consumer package against packages/sweat-ui and checks, end to
end: chord labels/display/spoken forms, reserved and duplicate
validation, the recorder state machine (modifier preview, auto-repeat
guard, Escape/blur cancellation with committed-chord restore,
rejection-stays-listening, require-modifier, disabled guards,
click/Enter activation rules), semantic snapshot shape (button +
text-role caps parented under it) under audit, ScopedTheme scaling
and reduced-motion press snapping, and real rendered pixels through
the CPU GpuRenderer (pressed vs idle keycap faces differ, caps paint
over the canvas, PNG snapshot written). The same probe runs native
and under QEMU AArch64. Python standard library only.
"""

import argparse
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]

CONSUMER = r'''
module shortcuts_probe.main

use std.io (println)
use std.rt (to_u32, to_u64, to_usize, f64_to_int, wrapping_mul)
use sweat_ui.accessibility (AccessMeta)
use sweat_ui.app (UiApp)
use sweat_ui.color (Theme)
use sweat_ui.element (ElementTree)
use sweat_ui.input (KEY_ENTER, KEY_ESCAPE, KEY_TAB, MOD_CTRL, MOD_SHIFT, MOD_ALT, MOD_SUPER)
use sweat_ui.layout (Rect)
use sweat_ui.semantics (snapshot_tree, audit_snapshot)
use sweat_ui.shortcuts (
  ShortcutChord, ShortcutRecorder, KeycapPress, chord_cap_labels, chord_display,
  chord_spoken, chord_is_reserved, chord_taken_by, chord_rejection_text,
  chord_width, validate_chord, draw_chord, key_label, is_modifier_key,
  KEY_F1, KEY_F4, KEY_CONTROL, KEY_SHIFT,
  CHORD_OK, CHORD_INCOMPLETE, CHORD_RESERVED, CHORD_DUPLICATE,
  REC_STATUS_IDLE, REC_STATUS_RECORDING, REC_STATUS_RECORDED, REC_STATUS_CANCELLED,
  REC_STATUS_REJECTED_RESERVED, REC_STATUS_REJECTED_DUPLICATE, REC_STATUS_REPEAT_IGNORED
)
use sweat_ui.theme (ScopedTheme)
use sweat_ui.widgets (UiContext)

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

fn pixel_at(pixels: Bytes, w: U32, xf: F64, yf: F64) -> U64 {
  let x = to_usize(f64_to_int(xf))
  let y = to_usize(f64_to_int(yf))
  let off = (y * to_usize(w) + x) * 4usize
  to_u64(pixels.get(off).unwrap_or(0u8)) * 16777216u64
    + to_u64(pixels.get(off + 1usize).unwrap_or(0u8)) * 65536u64
    + to_u64(pixels.get(off + 2usize).unwrap_or(0u8)) * 256u64
    + to_u64(pixels.get(off + 3usize).unwrap_or(0u8))
}

fn render_pixels(ref ctx: UiContext) io -> Bytes {
  var baseline = UiApp.headless("shortcuts-reference", 640i32, 300i32, ctx.theme)
  baseline.gpu.render_scene(ctx.scene, ctx.theme.bg_canvas)
  let pixels = baseline.gpu.to_image().pixels
  baseline.close()
  pixels
}

fn click_at(inout ctx: UiContext, x: F64, y: F64) -> Unit {
  let _ = ctx.input.on_mouse_move(x, y)
  let _ = ctx.input.on_mouse_down(x, y)
  let _ = ctx.input.on_mouse_up(x, y)
}

fn node_bounds(ref tree: ElementTree, key: U32) -> Rect {
  let idx = tree.find_index(key)
  if idx < 0i32 { return Rect.zero() }
  tree.nodes[to_usize(idx)].bounds
}

fn main() io fails IoError -> Unit {
  /* --- Pure chord model: labels, display, spoken. --- */
  let cps = ShortcutChord.new(80u32, MOD_CTRL | MOD_SHIFT)
  assert chord_display(cps) == "Ctrl + Shift + P"
  assert chord_spoken(cps) == "Control plus Shift plus P"
  let caps = chord_cap_labels(cps)
  assert caps.len() == 3usize && caps[0usize] == "Ctrl" && caps[1usize] == "Shift" && caps[2usize] == "P"
  assert chord_display(ShortcutChord.new(65u32, 0u32)) == "A"
  assert chord_display(ShortcutChord.new(KEY_F1 + 4u32, MOD_ALT)) == "Alt + F5"
  assert chord_display(ShortcutChord.new(37u32, MOD_SUPER)) == "Super + Left"
  assert chord_display(ShortcutChord.empty()) == ""
  assert key_label(32u32) == "Space" && key_label(13u32) == "Enter"
  assert key_label(186u32) == ";" && key_label(220u32) == "\\"
  assert key_label(49u32) == "1" && key_label(98u32) == "B" && key_label(122u32) == "Z"
  assert key_label(127u32) == "Delete" && key_label(KEY_F1 + 15u32) == "F16"
  assert ShortcutChord.new(112u32, MOD_CTRL).equals(ShortcutChord.new(80u32, MOD_CTRL))
  assert is_modifier_key(KEY_CONTROL) && is_modifier_key(KEY_SHIFT)
  assert !is_modifier_key(65u32)
  /* Unknown modifier bits are masked out at construction. */
  assert ShortcutChord.new(65u32, 255u32).mods == 15u32
  assert ShortcutChord.new(65u32, MOD_CTRL).equals(ShortcutChord.new(65u32, MOD_CTRL | 128u32))

  /* --- Validation: reserved, duplicate, incomplete. --- */
  var taken: List[ShortcutChord] = List.empty()
  taken.push(cps)
  assert validate_chord(cps, taken, false) == CHORD_DUPLICATE
  assert chord_taken_by(taken, cps) && !chord_taken_by(taken, ShortcutChord.new(66u32, 0u32))
  assert validate_chord(ShortcutChord.new(67u32, MOD_CTRL), taken, false) == CHORD_OK
  assert validate_chord(ShortcutChord.new(127u32, MOD_CTRL | MOD_ALT), taken, false) == CHORD_RESERVED
  assert validate_chord(ShortcutChord.new(KEY_F4, MOD_ALT), taken, false) == CHORD_RESERVED
  assert validate_chord(ShortcutChord.new(KEY_TAB, MOD_ALT), taken, false) == CHORD_RESERVED
  assert validate_chord(ShortcutChord.new(KEY_ESCAPE, MOD_CTRL), taken, false) == CHORD_RESERVED
  assert validate_chord(ShortcutChord.new(127u32, MOD_CTRL | MOD_ALT), taken, true) == CHORD_OK
  assert validate_chord(ShortcutChord.new(KEY_CONTROL, MOD_CTRL), taken, false) == CHORD_INCOMPLETE
  assert validate_chord(ShortcutChord.new(KEY_ESCAPE, 0u32), taken, false) == CHORD_INCOMPLETE
  assert validate_chord(ShortcutChord.empty(), taken, false) == CHORD_INCOMPLETE
  assert chord_is_reserved(ShortcutChord.new(127u32, MOD_CTRL | MOD_ALT))
  assert !chord_is_reserved(ShortcutChord.new(127u32, MOD_CTRL))
  assert chord_rejection_text(CHORD_RESERVED, cps) == "Reserved by the system"
  assert chord_rejection_text(CHORD_DUPLICATE, cps) == "Already in use (Ctrl + Shift + P)"

  /* --- Recorder: modifier preview, repeat guard, Escape/blur cancel. --- */
  var rec = ShortcutRecorder.new(taken, false)
  assert rec.status == REC_STATUS_IDLE && !rec.is_recording()
  assert rec.handle_key(80u32, MOD_CTRL, false) == REC_STATUS_IDLE
  assert rec.begin()
  assert rec.is_recording() && rec.status == REC_STATUS_RECORDING
  /* Modifier-only key-down: preview mods, still waiting for a key. */
  assert rec.handle_key(KEY_CONTROL, MOD_CTRL, false) == REC_STATUS_RECORDING
  assert rec.live_mods == MOD_CTRL && rec.preview.is_empty()
  /* Auto-repeat never commits and never leaves capture. */
  assert rec.handle_key(80u32, MOD_CTRL, true) == REC_STATUS_REPEAT_IGNORED
  assert rec.is_recording() && rec.chord.is_empty()
  /* Duplicate of a taken chord: rejected, still listening, chord kept. */
  assert rec.handle_key(80u32, MOD_CTRL | MOD_SHIFT, false) == REC_STATUS_REJECTED_DUPLICATE
  assert rec.is_recording() && rec.chord.is_empty()
  assert rec.error_text == "Already in use (Ctrl + Shift + P)"
  /* Reserved chord: rejected the same way. */
  assert rec.handle_key(127u32, MOD_CTRL | MOD_ALT, false) == REC_STATUS_REJECTED_RESERVED
  assert rec.is_recording() && rec.error_text == "Reserved by the system"
  /* Escape cancels; the (empty) committed chord is preserved. */
  assert rec.handle_key(KEY_ESCAPE, 0u32, false) == REC_STATUS_CANCELLED
  assert !rec.is_recording() && rec.chord.is_empty() && rec.cancel_reason == 1u32

  /* Successful record, then re-record cancel restores it (Escape + blur). */
  assert rec.begin()
  assert rec.handle_key(75u32, MOD_CTRL, false) == REC_STATUS_RECORDED
  assert !rec.is_recording() && chord_display(rec.chord) == "Ctrl + K"
  assert rec.press.amount == 0.0
  assert rec.begin()
  assert rec.handle_key(66u32, MOD_CTRL, false) == REC_STATUS_RECORDED
  assert chord_display(rec.chord) == "Ctrl + B"
  assert rec.begin()
  let _ = rec.handle_key(KEY_CONTROL, MOD_CTRL, false)
  assert rec.live_mods == MOD_CTRL && rec.is_recording()
  assert rec.on_blur()
  assert chord_display(rec.chord) == "Ctrl + B" && rec.cancel_reason == 2u32
  /* Re-recording the committed chord itself is allowed. */
  assert rec.begin()
  assert rec.handle_key(66u32, MOD_CTRL, false) == REC_STATUS_RECORDED

  /* require_modifier and disabled guards. */
  var strict = ShortcutRecorder.new(taken, false)
  strict.require_modifier = true
  assert strict.begin()
  assert strict.handle_key(65u32, 0u32, false) == 6u32
  assert strict.is_recording() && strict.error_text == "Add a modifier key"
  assert strict.handle_key(65u32, MOD_ALT, false) == REC_STATUS_RECORDED
  var off = ShortcutRecorder.new(taken, false)
  off.disabled = true
  assert !off.begin() && !off.is_recording()
  assert off.handle_key(65u32, MOD_CTRL, false) == REC_STATUS_IDLE
  off.clear_chord()
  assert off.chord.is_empty()

  /* take registration helper. */
  var reg = ShortcutRecorder.new(List.empty(), false)
  assert reg.register_taken(cps) && !reg.register_taken(cps)

  /* --- Press animation: reduced motion snaps, full motion tweens. --- */
  var s1 = ScopedTheme.new(Theme.dark(), 1.0, false, false)
  var s2 = ScopedTheme.new(Theme.dark(), 2.0, false, true)
  var press = KeycapPress.new()
  press.set_pressed(true)
  let partial = press.advance(ref s1, 0.001)
  assert partial > 0.0 && partial < 0.5
  var press_rm = KeycapPress.new()
  press_rm.set_pressed(true)
  assert press_rm.advance(ref s2, 0.001) == 1.0 && press_rm.is_pressed()
  assert chord_width(cps, ref s2) > chord_width(cps, ref s1)
  assert rec.recorder_height(ref s2) > rec.recorder_height(ref s1)

  /* --- Draw + semantics + activation (scene-only context). --- */
  var ctx = UiContext.new(640.0, 400.0, Theme.dark())
  var tree = ElementTree.new()
  var srec = ShortcutRecorder.with_chord(taken, false, ShortcutChord.new(75u32, MOD_CTRL))
  let rh = srec.recorder_height(ref s1)
  ctx.begin_frame(640.0, 400.0)
  let _ds = srec.draw(inout ctx, inout tree, ref s1, 500u32, Rect.new(20.0, 20.0, 560.0, rh), "Shortcut")
  ctx.input.end_frame()
  var snap = snapshot_tree(ref tree, ctx.input.focused_id)
  let audit = audit_snapshot(ref snap)
  assert audit.valid()
  var btn_label = ""
  var cap_labels_ok = true
  var cap_count = 0usize
  var ci = 0usize
  while ci < snap.nodes.len() {
    let n = snap.nodes[ci]
    if n.key == 500u32 { btn_label = n.label }
    if n.parent == 500u32 {
      cap_count += 1usize
      if n.role_name() != "text" { cap_labels_ok = false }
    }
    ci += 1usize
  }
  assert btn_label == "Shortcut: Ctrl + K"
  assert cap_count == 2usize && cap_labels_ok
  let metas = srec.metas(500u32, "Shortcut")
  assert metas.len() == 1usize && metas[0usize].name == "Shortcut: Control plus K"
  assert metas[0usize].value_text == "Ctrl + K"
  assert metas[0usize].description == "Activate to record a shortcut"

  /* Keyboard activation: Enter queues a NONE-button click, which the
     recorder deliberately ignores in draw; activate() is the app's
     Enter/Space route while idle. Focus reaches the button via Tab. */
  assert ctx.input.focus_next() == 500u32
  let _act = ctx.input.on_key(KEY_ENTER, 0u32)
  assert ctx.input.was_clicked(500u32)
  ctx.begin_frame(640.0, 400.0)
  tree.clear()
  let _ds2 = srec.draw(inout ctx, inout tree, ref s1, 500u32, Rect.new(20.0, 20.0, 560.0, rh), "Shortcut")
  ctx.input.end_frame()
  assert !srec.is_recording()
  assert srec.activate() && srec.is_recording()
  /* While recording, Enter is a chord candidate, not an activation. */
  assert srec.handle_key(KEY_ENTER, MOD_CTRL, false) == REC_STATUS_RECORDED
  assert chord_display(srec.chord) == "Ctrl + Enter"
  assert srec.activate() && srec.is_recording()
  assert srec.activate() && !srec.is_recording()

  /* Pointer activation toggles capture through draw. */
  ctx.begin_frame(640.0, 400.0)
  tree.clear()
  let _ds3 = srec.draw(inout ctx, inout tree, ref s1, 500u32, Rect.new(20.0, 20.0, 560.0, rh), "Shortcut")
  ctx.input.end_frame()
  click_at(inout ctx, 40.0, 30.0)
  ctx.begin_frame(640.0, 400.0)
  tree.clear()
  let _ds4 = srec.draw(inout ctx, inout tree, ref s1, 500u32, Rect.new(20.0, 20.0, 560.0, rh), "Shortcut")
  ctx.input.end_frame()
  assert srec.is_recording()
  click_at(inout ctx, 40.0, 30.0)
  ctx.begin_frame(640.0, 400.0)
  tree.clear()
  let _ds5 = srec.draw(inout ctx, inout tree, ref s1, 500u32, Rect.new(20.0, 20.0, 560.0, rh), "Shortcut")
  ctx.input.end_frame()
  assert !srec.is_recording() && srec.status == REC_STATUS_CANCELLED

  /* 200% scale: every node stays inside the viewport. */
  ctx.begin_frame(640.0, 400.0)
  tree.clear()
  var big = ShortcutRecorder.with_chord(taken, false, ShortcutChord.new(80u32, MOD_CTRL | MOD_SHIFT | MOD_ALT))
  let bh = big.recorder_height(ref s2)
  let _ds6 = big.draw(inout ctx, inout tree, ref s2, 600u32, Rect.new(20.0, 20.0, 560.0, bh), "Shortcut")
  ctx.input.end_frame()
  var bsnap = snapshot_tree(ref tree, 0u32)
  var inside = true
  var bi = 0usize
  while bi < bsnap.nodes.len() {
    let b = bsnap.nodes[bi].bounds
    if b.x < 0.0 || b.y < 0.0 || b.x + b.w > 640.0 || b.y + b.h > 400.0 || b.w <= 0.0 || b.h <= 0.0 { inside = false }
    bi += 1usize
  }
  assert inside
  assert audit_snapshot(ref bsnap).valid()

  /* --- Rendered pixels: idle vs pressed keycap faces differ. --- */
  var pctx = UiContext.new(640.0, 300.0, Theme.dark())
  var ptree = ElementTree.new()
  var prec = ShortcutRecorder.with_chord(taken, false, cps)
  pctx.begin_frame(640.0, 300.0)
  let _pd1 = prec.draw(inout pctx, inout ptree, ref s1, 500u32, Rect.new(20.0, 20.0, 560.0, rh), "Shortcut")
  pctx.input.end_frame()
  let idle_px = render_pixels(ref pctx)
  let cap_rect = node_bounds(ref ptree, 503u32)
  assert cap_rect.w > 0.0 && cap_rect.h > 0.0
  let idle_face = pixel_at(idle_px, 640u32, cap_rect.x + 4.0, cap_rect.y + 4.0)
  let canvas_px = pixel_at(idle_px, 640u32, 2.0, 2.0)
  assert idle_face != canvas_px

  var pressed_px: Bytes = Bytes.empty()
  var pressed_face = 0u64
  var pressed_app = UiApp.headless("shortcuts-png", 640i32, 300i32, Theme.dark())
  assert prec.press.amount == 0.0
  prec.press.set_pressed(true)
  let _adv = prec.advance(ref s2, 0.001)
  assert prec.press.amount == 1.0
  var pctx2 = UiContext.new(640.0, 300.0, Theme.dark())
  var ptree2 = ElementTree.new()
  pctx2.begin_frame(640.0, 300.0)
  let _pd2 = prec.draw(inout pctx2, inout ptree2, ref s1, 500u32, Rect.new(20.0, 20.0, 560.0, rh), "Shortcut")
  let help_w = draw_chord(inout pctx2, inout ptree2, ref s1, 700u32, 0u32, 20.0, 120.0, ShortcutChord.new(127u32, MOD_CTRL | MOD_ALT), 0.0)
  assert help_w > 100.0
  pctx2.input.end_frame()
  pressed_app.gpu.render_scene(pctx2.scene, pctx2.theme.bg_canvas)
  pressed_px = pressed_app.gpu.to_image().pixels
  pressed_face = pixel_at(pressed_px, 640u32, cap_rect.x + 4.0, cap_rect.y + 5.0)
  let png_len = pressed_app.save_png_snapshot("shortcuts.png")?
  pressed_app.close()
  assert png_len > 1000usize
  assert pressed_face != idle_face
  assert diff_bytes(idle_px, pressed_px) > 100usize
  let help_cap = node_bounds(ref ptree2, 703u32)
  assert help_cap.w > 0.0
  let help_face = pixel_at(pressed_px, 640u32, help_cap.x + 4.0, help_cap.y + 4.0)
  assert help_face != canvas_px

  let idle_hash = fnv(idle_px)
  let pressed_hash = fnv(pressed_px)
  println("{\"ok\":true,\"display\":\"{chord_display(cps)}\",\"spoken\":\"{chord_spoken(cps)}\",\"idle_hash\":{idle_hash},\"pressed_hash\":{pressed_hash},\"diff\":{diff_bytes(idle_px, pressed_px)},\"png_len\":{png_len}}")
}
'''


def run(command, cwd=ROOT, timeout=600):
    result = subprocess.run(command, cwd=cwd, capture_output=True,
                            text=True, timeout=timeout)
    assert result.returncode == 0, result.stdout + result.stderr
    return result.stdout


def check_report(out, png_path):
    report = json.loads(out.strip().splitlines()[-1])
    assert report["ok"] is True, report
    assert report["display"] == "Ctrl + Shift + P", report
    assert report["spoken"] == "Control plus Shift plus P", report
    assert report["idle_hash"] != report["pressed_hash"], report
    assert report["diff"] > 100, report
    assert report["png_len"] > 1000, report
    data = png_path.read_bytes()
    assert data[:8] == b"\x89PNG\r\n\x1a\n", data[:8]
    width, height = struct.unpack(">II", data[16:24])
    assert (width, height) == (640, 300), (width, height)
    return report


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--compiler", default=str(ROOT / "build/sweat-stage2"))
    parser.add_argument("--skip-aarch64", action="store_true")
    args = parser.parse_args()
    compiler = Path(args.compiler).resolve()
    assert compiler.is_file(), compiler
    (ROOT / "build").mkdir(exist_ok=True)

    with tempfile.TemporaryDirectory(prefix="sweat-ui-shortcuts-",
                                     dir=ROOT / "build") as directory:
        work = Path(directory)
        package = work / "shortcuts-probe"
        (package / "src").mkdir(parents=True)
        (package / "sweat.json").write_text(json.dumps({
            "name": "shortcuts_probe", "src": "src",
            "dependencies": {"sweat_ui": {"path": str(ROOT / "packages/sweat-ui")}}
        }))
        (package / "src/main.swt").write_text(CONSUMER)
        exe = work / "shortcuts-probe-bin"

        run([compiler, "build", package, "--no-cache", "-o", exe])
        report = check_report(run([exe], cwd=work), work / "shortcuts.png")
        print("native consumer + rendered pixels passed")

        run([compiler, "build", package, "--no-cache", "--release", "-o", exe])
        check_report(run([exe], cwd=work), work / "shortcuts.png")
        print("release consumer passed")

        if not args.skip_aarch64 and os.uname().machine == "x86_64":
            qemu = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")
            if qemu:
                run([compiler, "build", package, "--no-cache", "--release",
                     "--target", "aarch64-linux", "-o", exe])
                arm = check_report(run([qemu, exe], cwd=work),
                                   work / "shortcuts.png")
                assert (arm["idle_hash"], arm["pressed_hash"]) == \
                    (report["idle_hash"], report["pressed_hash"]), \
                    (report, arm)
                print("AArch64 consumer passed under QEMU (pixels identical)")
            else:
                print("SKIP AArch64 consumer: no qemu-aarch64")
    print("UI_SHORTCUTS_TESTS_OK")


if __name__ == "__main__":
    main()
