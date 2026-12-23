#!/usr/bin/env python3
"""SWT-085 Sweat UI platform accessibility adapter tests.

Builds a consumer package against packages/sweat-ui and exercises the
Windows UI Automation and macOS NSAccessibility adapters
(platform_common/platform_uia/platform_ax) over a validated
sweat_ui.semantics snapshot: publication lifecycle, generation-stale
routing, scale/origin conversion, focus fallback and cleanup.

Runs natively and under QEMU/AArch64 when available. The
windows-x64 and macos-aarch64 targets are cross-build (compile-only)
checks on a Linux host: the binaries are not run, and no Narrator or
VoiceOver session is claimed. register_native() is asserted to return
ERR_NATIVE_UNAVAILABLE (8) on this build, honestly.
Python standard library only.
"""

import argparse
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]

CONSUMER = r'''
module a11y_probe.main

use sweat_ui.color (Color)
use sweat_ui.element (Element, ElementStyle, ElementTree)
use sweat_ui.layout (Rect)
use sweat_ui.semantics (snapshot_tree)
use sweat_ui.platform_common (ERR_OK, ERR_NATIVE_UNAVAILABLE, sane_scale, uia_bounds, host_kind)
use sweat_ui.platform_uia (UiaAdapter)
use sweat_ui.platform_ax (AxAdapter)

fn sty() -> ElementStyle {
  ElementStyle.new(Color.transparent(), Color.rgb(255u8, 255u8, 255u8))
}

fn el(key: U32, role: String, x: F64, y: F64, w: F64, h: F64, label: String) -> Element {
  Element.new(key, role, Rect.new(x, y, w, h), sty()).text(label)
}

fn settings_tree() -> ElementTree {
  var tree = ElementTree.new()
  assert tree.push(el(10u32, "group", 0.0, 0.0, 400.0, 600.0, "Settings"))
  assert tree.push(el(11u32, "switch", 10.0, 10.0, 120.0, 30.0, "Wi-Fi").on_click(7u32).child_of(10u32))
  var editor = el(12u32, "textbox", 10.0, 50.0, 200.0, 30.0, "Amina").child_of(10u32)
  editor.focusable = true
  assert tree.push(editor)
  assert tree.push(el(13u32, "slider", 10.0, 90.0, 200.0, 30.0, "Volume").on_click(9u32).child_of(10u32))
  assert tree.push(el(14u32, "button", 10.0, 130.0, 120.0, 30.0, "Save").on_click(1u32).child_of(10u32))
  var off = el(15u32, "button", 10.0, 170.0, 120.0, 30.0, "Off").on_click(3u32).child_of(10u32)
  off.disabled = true
  assert tree.push(off)
  assert tree.push(el(16u32, "text", 10.0, 210.0, 100.0, 20.0, "hint").child_of(10u32))
  assert tree.push(el(17u32, "progress", 10.0, 250.0, 200.0, 20.0, "Done").child_of(10u32))
  assert tree.push(el(18u32, "widget", 10.0, 290.0, 100.0, 20.0, "Mystery").child_of(10u32))
  tree
}

fn main() io {
  let tree = settings_tree()
  let snap = snapshot_tree(ref tree, 11u32)

  /* Scale guards: bad scales degrade to 1.0, never NaN/negative. */
  assert sane_scale(0.0) == 1.0 && sane_scale(-2.5) == 1.0 && sane_scale(2.0) == 2.0
  let fb = uia_bounds(Rect.new(10.0, 10.0, 100.0, 30.0), 0.0, 0.0, 0.0)
  assert fb.left == 10i32 && fb.top == 10i32 && fb.width == 100i32 && fb.height == 30i32

  /* UIA lifecycle: publish at origin (100,50) scale 1.5 -> generation 1. */
  var uia = UiaAdapter.new()
  assert uia.publish(ref snap, 100.0, 50.0, 1.5) == ERR_OK
  assert uia.generation() == 1u32 && uia.len() == 9usize
  assert !uia.native_bridge_available() && uia.register_native() == ERR_NATIVE_UNAVAILABLE

  let inv_save = uia.invoke(ref snap, 14u32, 1u32)
  assert inv_save.err == 0u32 && inv_save.kind == 1u32 && inv_save.action == 1u32
  let stale = uia.invoke(ref snap, 14u32, 0u32)
  assert stale.err == 2u32
  let never = uia.invoke(ref snap, 999u32, 1u32)
  assert never.err == 2u32
  let inv_text = uia.invoke(ref snap, 16u32, 1u32)
  assert inv_text.err == 9u32
  let inv_disabled = uia.invoke(ref snap, 15u32, 1u32)
  assert inv_disabled.err == 4u32
  let tog_switch = uia.toggle(ref snap, 11u32, 1u32)
  assert tog_switch.err == 0u32 && tog_switch.kind == 3u32 && tog_switch.action == 7u32
  let tog_button = uia.toggle(ref snap, 14u32, 1u32)
  assert tog_button.err == 7u32
  let val_text = uia.set_value(ref snap, 12u32, 1u32, "Zoe")
  assert val_text.err == 0u32 && val_text.kind == 4u32 && val_text.value == "Zoe"
  let val_slider = uia.set_value(ref snap, 13u32, 1u32, "80")
  assert val_slider.err == 0u32 && val_slider.value == "80"
  let val_progress = uia.set_value(ref snap, 17u32, 1u32, "50")
  assert val_progress.err == 7u32
  let val_button = uia.set_value(ref snap, 14u32, 1u32, "x")
  assert val_button.err == 7u32
  let foc_textbox = uia.set_focus(ref snap, 12u32, 1u32)
  assert foc_textbox.err == 0u32 && foc_textbox.kind == 2u32
  let foc_text = uia.set_focus(ref snap, 16u32, 1u32)
  assert foc_text.err == 6u32
  let foc_disabled = uia.set_focus(ref snap, 15u32, 1u32)
  assert foc_disabled.err == 4u32

  /* Retiring one host object makes only that key stale. */
  assert uia.retire(13u32)
  let val_retired = uia.set_value(ref snap, 13u32, 1u32, "10")
  assert val_retired.err == 2u32

  /* Invalid snapshot: audit errors block publication atomically. */
  var bad = ElementTree.new()
  bad.nodes.push(el(30u32, "button", 0.0, 0.0, 100.0, 30.0, "  ").on_click(1u32))
  let bad_snap = snapshot_tree(ref bad, 0u32)
  assert uia.publish(ref bad_snap, 0.0, 0.0, 1.0) == 1u32
  assert uia.generation() == 1u32 && uia.len() == 9usize

  /* Republish bumps generation; old handles go stale. */
  assert uia.publish(ref snap, 100.0, 50.0, 1.5) == ERR_OK
  assert uia.generation() == 2u32
  let inv_old_gen = uia.invoke(ref snap, 14u32, 1u32)
  assert inv_old_gen.err == 2u32
  let inv_new_gen = uia.invoke(ref snap, 14u32, 2u32)
  assert inv_new_gen.err == 0u32

  /* Published key missing from the supplied snapshot: ERR_NOT_FOUND. */
  var fewer = ElementTree.new()
  assert fewer.push(el(10u32, "group", 0.0, 0.0, 400.0, 600.0, "Settings"))
  assert fewer.push(el(11u32, "switch", 10.0, 10.0, 120.0, 30.0, "Wi-Fi").on_click(7u32).child_of(10u32))
  let fewer_snap = snapshot_tree(ref fewer, 11u32)
  let inv_missing = uia.invoke(ref fewer_snap, 14u32, 2u32)
  assert inv_missing.err == 5u32

  /* Focus restoration rules. */
  let fb_keep = uia.restored_focus(ref snap, 11u32)
  assert fb_keep == 11u32
  var no_switch = ElementTree.new()
  assert no_switch.push(el(10u32, "group", 0.0, 0.0, 400.0, 600.0, "Settings"))
  var ed2 = el(12u32, "textbox", 10.0, 50.0, 200.0, 30.0, "Amina").child_of(10u32)
  ed2.focusable = true
  assert no_switch.push(ed2)
  assert no_switch.push(el(13u32, "slider", 10.0, 90.0, 200.0, 30.0, "Volume").on_click(9u32).child_of(10u32))
  let no_switch_snap = snapshot_tree(ref no_switch, 11u32)
  let fb_removed = uia.restored_focus(ref no_switch_snap, 11u32)
  assert fb_removed == 12u32
  let fb_wrap = uia.restored_focus(ref snap, 16u32)
  assert fb_wrap == 11u32

  /* Cleanup: dispose removes live objects once, routing fails
     ERR_DISPOSED, a second dispose is a no-op, republish reopens. */
  let disposed_count = uia.dispose()
  assert disposed_count == 9u32 && uia.len() == 0usize
  let inv_disposed = uia.invoke(ref snap, 14u32, 2u32)
  assert inv_disposed.err == 3u32
  assert uia.dispose() == 0u32
  assert uia.publish(ref snap, 100.0, 50.0, 1.5) == ERR_OK
  assert uia.generation() == 3u32
  let inv_reopened = uia.invoke(ref snap, 14u32, 3u32)
  assert inv_reopened.err == 0u32
  let uia_json = uia.to_json()

  /* AX lifecycle: publish at window height 600 -> generation 1. */
  var ax = AxAdapter.new()
  assert ax.publish(ref snap, 600.0) == ERR_OK
  assert ax.generation() == 1u32 && ax.len() == 9usize
  assert !ax.native_bridge_available() && ax.register_native() == ERR_NATIVE_UNAVAILABLE
  var backing_y = -1.0
  match ax.backing_frame(14u32, 2.0) {
    .some(frame) { backing_y = frame.y }
    .none {}
  }
  assert backing_y == 880.0
  let press_save = ax.press(ref snap, 14u32, 1u32)
  assert press_save.err == 0u32 && press_save.kind == 1u32 && press_save.action == 1u32
  let ax_tog = ax.toggle(ref snap, 11u32, 1u32)
  assert ax_tog.err == 0u32 && ax_tog.kind == 3u32
  let ax_inc = ax.increment(ref snap, 13u32, 1u32, "90")
  assert ax_inc.err == 0u32 && ax_inc.kind == 5u32 && ax_inc.value == "90"
  let ax_inc_button = ax.increment(ref snap, 14u32, 1u32, "90")
  assert ax_inc_button.err == 7u32
  let ax_val = ax.set_value(ref snap, 12u32, 1u32, "Zoe")
  assert ax_val.err == 0u32 && ax_val.value == "Zoe"
  let ax_val_progress = ax.set_value(ref snap, 17u32, 1u32, "50")
  assert ax_val_progress.err == 7u32
  let ax_foc = ax.set_focus(ref snap, 12u32, 1u32)
  assert ax_foc.err == 0u32 && ax_foc.kind == 2u32
  let ax_foc_text = ax.set_focus(ref snap, 16u32, 1u32)
  assert ax_foc_text.err == 6u32
  let ax_press_disabled = ax.press(ref snap, 15u32, 1u32)
  assert ax_press_disabled.err == 4u32
  let ax_json = ax.to_json()
  let ax_disposed_count = ax.dispose()
  assert ax_disposed_count == 9u32 && ax.len() == 0usize
  let ax_press_disposed = ax.press(ref snap, 14u32, 1u32)
  assert ax_press_disposed.err == 3u32

  print("{\"uia\":{uia_json},\"ax\":{ax_json},\"host\":{host_kind()},\"fb_width\":{fb.width},\"inv_save_err\":{inv_save.err},\"inv_save_kind\":{inv_save.kind},\"inv_save_action\":{inv_save.action},\"stale_err\":{stale.err},\"disposed_count\":{disposed_count},\"disposed_err\":{inv_disposed.err},\"fb_keep\":{fb_keep},\"fb_removed\":{fb_removed},\"fb_wrap\":{fb_wrap},\"ax_backing_y\":{backing_y},\"ax_disposed_count\":{ax_disposed_count},\"ax_disposed_err\":{ax_press_disposed.err}}")
}
'''


def run(command, cwd=ROOT, timeout=600, expected=0):
    result = subprocess.run(command, cwd=cwd, capture_output=True,
                            text=True, timeout=timeout)
    assert result.returncode == expected, result.stdout + result.stderr
    return result.stdout


def check_report(out):
    report = json.loads(out)
    expected_host = {"Linux": 0, "Windows": 1, "Darwin": 2}.get(platform.system(), 0)
    assert report["host"] == expected_host, report
    assert report["fb_width"] == 100, report
    assert report["inv_save_err"] == 0 and report["inv_save_kind"] == 1, report
    assert report["inv_save_action"] == 1, report
    assert report["stale_err"] == 2, report
    assert report["disposed_count"] == 9 and report["disposed_err"] == 3, report
    assert report["fb_keep"] == 11 and report["fb_removed"] == 12, report
    assert report["fb_wrap"] == 11, report
    assert report["ax_backing_y"] == 880, report
    assert report["ax_disposed_count"] == 9 and report["ax_disposed_err"] == 3, report

    uia = report["uia"]
    assert uia["native"] == "uia" and uia["generation"] == 3, uia
    assert uia["disposed"] is False, uia
    providers = {p["key"]: p for p in uia["providers"]}
    assert [p["key"] for p in uia["providers"]] == [10, 11, 12, 13, 14, 15, 16, 17, 18], uia
    # Save: origin (100,50) + logical (10,130) at 1.5x -> (165,270) 180x45.
    save = providers[14]
    assert save["control_type"] == "Button" and save["name"] == "Save", save
    assert (save["left"], save["top"], save["width"], save["height"]) == (165, 270, 180, 45), save
    assert save["patterns"] == 1 + 16 and save["enabled"] is True, save
    assert providers[11]["control_type"] == "Button", providers[11]  # switch: Button+Toggle
    assert providers[11]["patterns"] == 2 + 16, providers[11]
    assert providers[11]["focused"] is True, providers[11]
    assert providers[12]["control_type"] == "Edit", providers[12]
    assert providers[12]["patterns"] == 4 + 16, providers[12]
    assert providers[13]["control_type"] == "Slider", providers[13]
    assert providers[13]["patterns"] == 4 + 8 + 16, providers[13]
    assert providers[17]["control_type"] == "ProgressBar", providers[17]
    assert providers[17]["patterns"] == 8, providers[17]  # read-only range
    assert providers[15]["enabled"] is False, providers[15]
    assert providers[18]["control_type"] == "Custom", providers[18]
    assert providers[18]["raw_role"] == "widget", providers[18]

    ax = report["ax"]
    assert ax["native"] == "ax" and ax["generation"] == 1, ax
    assert ax["disposed"] is False and ax["window_height"] == 600, ax
    elements = {e["key"]: e for e in ax["elements"]}
    assert [e["key"] for e in ax["elements"]] == [10, 11, 12, 13, 14, 15, 16, 17, 18], ax
    # Save frame flipped in a 600pt window: y = 600 - (130 + 30) = 440.
    save = elements[14]
    assert save["role"] == "AXButtonRole" and save["title"] == "Save", save
    assert (save["x"], save["y"], save["width"], save["height"]) == (10, 440, 120, 30), save
    assert save["actions"] == 1 + 2, save  # press + focus
    assert elements[11]["role"] == "AXCheckBoxRole", elements[11]  # switch
    assert elements[11]["actions"] == 1 + 16 + 2, elements[11]
    assert elements[12]["role"] == "AXTextFieldRole", elements[12]
    assert elements[12]["actions"] == 4 + 2, elements[12]
    assert elements[13]["role"] == "AXSliderRole", elements[13]
    assert elements[13]["actions"] == 4 + 8 + 2, elements[13]
    assert elements[17]["role"] == "AXProgressIndicatorRole", elements[17]
    assert elements[17]["actions"] == 0, elements[17]  # read-only
    assert elements[18]["role"] == "AXGroupRole", elements[18]
    assert elements[18]["raw_role"] == "widget", elements[18]
    return report


def check(compiler, scratch, skip_aarch64, skip_host_cross):
    package = scratch / "a11y-probe"
    (package / "src").mkdir(parents=True)
    (package / "sweat.json").write_text(json.dumps({
        "name": "a11y_probe", "src": "src",
        "dependencies": {"sweat_ui": {"path": str(ROOT / "packages/sweat-ui")}}
    }))
    (package / "src/main.swt").write_text(CONSUMER)
    exe = scratch / "a11y-probe-bin"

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

    if not skip_host_cross:
        for target in ("windows-x64", "macos-aarch64"):
            out = scratch / f"a11y-probe-{target}"
            run([compiler, "build", package, "--no-cache", "--release",
                 "--target", target, "-o", out])
            assert out.is_file() and out.stat().st_size > 0, out
            print(f"{target} cross-build passed (compile-only, not run)")

    print("UI_PLATFORM_A11Y_TESTS_OK")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--compiler", default=ROOT / "build/sweat-stage2")
    parser.add_argument("--skip-aarch64", action="store_true")
    parser.add_argument("--skip-host-cross", action="store_true")
    args = parser.parse_args()
    compiler = Path(args.compiler).resolve()
    assert compiler.is_file(), compiler

    with tempfile.TemporaryDirectory(prefix="sweat-ui-platform-a11y-") as tmp:
        check(compiler, Path(tmp), args.skip_aarch64, args.skip_host_cross)


if __name__ == "__main__":
    main()
