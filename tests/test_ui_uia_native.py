#!/usr/bin/env python3
"""SWT-085 Windows UI Automation bridge tests (pure + gating parts).

Exercises the sweat_ui.uia_native / platform_uia AccessSnapshot path
that can run on this host: validated publish_access over an
AccessSnapshot (checked/selected/expanded/value/range/live fields),
route_access delegation to accessibility.resolve_request, the
uia_visible_nodes pure transform (hidden filtering, reparenting,
single root), and the honest native gating: on Linux (with or
without --features uia-native) register_native_hwnd returns
ERR_NATIVE_UNAVAILABLE (8); the windows-x64 builds with and without
the feature are compile-only checks here. The live COM behaviour is
covered by tests/test_ui_uia_windows_smoke.py on a Windows host.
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
module uia_probe.main

use std.io (println)
use sweat_ui.color (Color)
use sweat_ui.element (Element, ElementStyle, ElementTree)
use sweat_ui.layout (Rect)
use sweat_ui.semantics (snapshot_tree)
use sweat_ui.accessibility (AccessMeta, AccessRequest, snapshot_access,
  CHK_TRUE, CHK_FALSE, LIVE_ASSERTIVE, LIVE_POLITE)
use sweat_ui.platform_common (ERR_OK, ERR_INVALID_SNAPSHOT, ERR_NATIVE_UNAVAILABLE, host_kind)
use sweat_ui.platform_uia (UiaAdapter, PAT_INVOKE, PAT_TOGGLE, PAT_VALUE, PAT_RANGE,
  PAT_FOCUS, PAT_SCROLL, PAT_SELECTIONITEM, PAT_EXPAND, PAT_SCROLLITEM, PAT_SELECTION,
  ERR_INVALID_HWND, uia_control_type_id)
use sweat_ui.uia_native (UiaNativeNode, uia_visible_nodes)

fn sty() -> ElementStyle {
  ElementStyle.new(Color.transparent(), Color.rgb(255u8, 255u8, 255u8))
}

fn el(key: U32, role: String, x: F64, y: F64, w: F64, h: F64, label: String) -> Element {
  Element.new(key, role, Rect.new(x, y, w, h), sty()).text(label)
}

fn settings_tree() -> ElementTree {
  var tree = ElementTree.new()
  assert tree.push(el(10u32, "group", 0.0, 0.0, 400.0, 600.0, "Settings"))
  var sw = el(11u32, "switch", 10.0, 10.0, 120.0, 30.0, "Wi-Fi")
  sw.focusable = true
  assert tree.push(sw.on_click(7u32).child_of(10u32))
  var tb = el(12u32, "textbox", 10.0, 50.0, 200.0, 30.0, "Name")
  tb.focusable = true
  assert tree.push(tb.child_of(10u32))
  var sl = el(13u32, "slider", 10.0, 90.0, 200.0, 30.0, "Volume")
  sl.focusable = true
  assert tree.push(sl.on_click(9u32).child_of(10u32))
  assert tree.push(el(14u32, "button", 10.0, 130.0, 120.0, 30.0, "Save").on_click(1u32).child_of(10u32))
  var tab = el(15u32, "tab", 10.0, 170.0, 120.0, 30.0, "General")
  tab.focusable = true
  assert tree.push(tab.on_click(5u32).child_of(10u32))
  assert tree.push(el(16u32, "alert", 10.0, 210.0, 200.0, 20.0, "Saved").child_of(10u32))
  assert tree.push(el(17u32, "status", 10.0, 235.0, 200.0, 20.0, "Ready").child_of(10u32))
  assert tree.push(el(18u32, "progress", 10.0, 260.0, 200.0, 20.0, "Done").child_of(10u32))
  assert tree.push(el(19u32, "scroll", 10.0, 290.0, 200.0, 100.0, "Pane").child_of(10u32))
  assert tree.push(el(23u32, "button", 15.0, 295.0, 100.0, 25.0, "Row").on_click(4u32).child_of(19u32))
  assert tree.push(el(20u32, "group", 10.0, 400.0, 200.0, 80.0, "Hidden").child_of(10u32))
  assert tree.push(el(21u32, "button", 15.0, 405.0, 100.0, 25.0, "HiddenBtn").on_click(3u32).child_of(20u32))
  assert tree.push(el(22u32, "dialog", 10.0, 490.0, 200.0, 100.0, "About").child_of(10u32))
  tree
}

fn settings_metas() -> List[AccessMeta] {
  var metas: List[AccessMeta] = List.empty()
  metas.push(AccessMeta.new(11u32).with_checked(true))
  metas.push(AccessMeta.new(12u32).with_text_value("Amina"))
  metas.push(AccessMeta.new(13u32).with_range(0.0, 100.0, 1.0).with_number_value(80.0))
  var tab_meta = AccessMeta.new(15u32)
  tab_meta.selected = true
  metas.push(tab_meta)
  metas.push(AccessMeta.new(16u32).with_live(LIVE_ASSERTIVE))
  metas.push(AccessMeta.new(17u32).with_live(LIVE_POLITE))
  metas.push(AccessMeta.new(18u32).with_number_value(40.0))
  metas.push(AccessMeta.new(20u32).as_hidden())
  var dlg_meta = AccessMeta.new(22u32)
  dlg_meta.expanded = true
  metas.push(dlg_meta)
  metas
}

fn nn(key: U32, parent: U32, hidden: Bool, name: String) -> UiaNativeNode {
  UiaNativeNode(key: key, parent: parent, control_type_id: 50020u32, patterns: 0u32,
    name: name, description: "", value_text: "", value_num: 0.0,
    has_value_num: false, has_value_text: false, checked_state: 0u32,
    selected: false, expanded: false, has_range: false, min_value: 0.0,
    max_value: 0.0, step: 0.0, enabled: true, focused: false, focusable: false,
    required: false, secret: false, hidden: hidden, live: 0u32, action: 0u32,
    left: 0i32, top: 0i32, width: 10i32, height: 10i32, is_root: false, localized: "")
}

fn main() io {
  let tree = settings_tree()
  let metas = settings_metas()
  let snap = snapshot_access(ref tree, metas, 11u32, 1u32, 1u64, 0u32)

  var adapter = UiaAdapter.new()
  assert adapter.publish_access(ref snap, 0.0, 0.0, 1.0) == ERR_OK
  assert adapter.generation() == 1u32 && adapter.len() == 14usize
  assert adapter.window == 1u32 && adapter.last_access_generation == 1u64

  /* Provider mapping from AccessSnapshot fields. */
  var switch_checked = 0u32
  var switch_patterns = 0u32
  var slider_patterns = 0u32
  var slider_min = -1.0
  var slider_max = -1.0
  var slider_value = -1.0
  var tab_patterns = 0u32
  var tab_selected = false
  var alert_ct = ""
  var alert_id = 0u32
  var alert_live = 99u32
  var status_ct = ""
  var status_live = 99u32
  var dialog_patterns = 0u32
  var dialog_expanded = false
  var row_patterns = 0u32
  var progress_patterns = 0u32
  var textbox_value = ""
  var i = 0usize
  while i < adapter.providers.len() {
    let p = adapter.providers[i]
    if p.key == 11u32 {
      switch_checked = p.checked_state
      switch_patterns = p.patterns
    }
    if p.key == 12u32 { textbox_value = p.value_text }
    if p.key == 13u32 {
      slider_patterns = p.patterns
      slider_min = p.min_value
      slider_max = p.max_value
      slider_value = p.value_num
    }
    if p.key == 14u32 {}
    if p.key == 15u32 {
      tab_patterns = p.patterns
      tab_selected = p.selected
    }
    if p.key == 16u32 {
      alert_ct = p.control_type
      alert_id = p.control_type_id
      alert_live = p.live
    }
    if p.key == 17u32 {
      status_ct = p.control_type
      status_live = p.live
    }
    if p.key == 18u32 { progress_patterns = p.patterns }
    if p.key == 22u32 {
      dialog_patterns = p.patterns
      dialog_expanded = p.expanded
    }
    if p.key == 23u32 { row_patterns = p.patterns }
    i += 1usize
  }
  assert switch_checked == CHK_TRUE
  assert switch_patterns == PAT_TOGGLE + PAT_FOCUS
  assert textbox_value == "Amina"
  assert slider_patterns == PAT_VALUE + PAT_RANGE + PAT_FOCUS
  assert slider_min == 0.0 && slider_max == 100.0 && slider_value == 80.0
  assert tab_patterns == PAT_INVOKE + PAT_SELECTIONITEM + PAT_SELECTION + PAT_FOCUS
  assert tab_selected
  assert alert_ct == "Text" && alert_id == 50020u32 && alert_live == LIVE_ASSERTIVE
  assert status_ct == "Text" && status_live == LIVE_POLITE
  assert dialog_patterns == PAT_EXPAND && dialog_expanded
  assert row_patterns == PAT_INVOKE + PAT_SCROLLITEM + PAT_FOCUS
  assert progress_patterns == PAT_RANGE
  assert uia_control_type_id(snap.nodes[0usize].role) == 50026u32

  /* route_access delegates to resolve_request with window guard. */
  let req_inv = AccessRequest.invoke(1u32, 1u64, 14u32)
  let res_inv = adapter.route_access(ref snap, ref req_inv)
  assert res_inv.ok && res_inv.action == 1u32
  let req_stale = AccessRequest.invoke(1u32, 0u64, 14u32)
  let res_stale = adapter.route_access(ref snap, ref req_stale)
  assert !res_stale.ok && res_stale.code == 2u32
  let req_window = AccessRequest.invoke(9u32, 1u64, 14u32)
  let res_window = adapter.route_access(ref snap, ref req_window)
  assert !res_window.ok && res_window.code == 1u32 && res_window.reject_name() == "wrong_window"
  let req_tog = AccessRequest.toggle(1u32, 1u64, 11u32)
  let res_tog = adapter.route_access(ref snap, ref req_tog)
  assert res_tog.ok && res_tog.checked_state == CHK_FALSE
  let req_num = AccessRequest.set_number(1u32, 1u64, 13u32, 150.0)
  let res_num = adapter.route_access(ref snap, ref req_num)
  assert res_num.ok && res_num.clamped && res_num.value_num == 100.0
  let req_text = AccessRequest.set_text(1u32, 1u64, 12u32, "Zoe")
  let res_text = adapter.route_access(ref snap, ref req_text)
  assert res_text.ok && res_text.value_text == "Zoe"
  let req_hidden = AccessRequest.invoke(1u32, 1u64, 21u32)
  let res_hidden = adapter.route_access(ref snap, ref req_hidden)
  assert !res_hidden.ok && res_hidden.code == 6u32
  let req_focus = AccessRequest.focus(1u32, 1u64, 12u32)
  let res_focus = adapter.route_access(ref snap, ref req_focus)
  assert res_focus.ok && res_focus.focus_key == 12u32

  /* Invalid AccessSnapshot (switch without checked state) is
  rejected atomically: providers and generation untouched. */
  var bad_tree = ElementTree.new()
  assert bad_tree.push(el(30u32, "switch", 0.0, 0.0, 100.0, 30.0, "X").on_click(1u32))
  var bad_metas: List[AccessMeta] = List.empty()
  bad_metas.push(AccessMeta.new(30u32))
  let bad_snap = snapshot_access(ref bad_tree, bad_metas, 0u32, 1u32, 2u64, 0u32)
  assert adapter.publish_access(ref bad_snap, 0.0, 0.0, 1.0) == ERR_INVALID_SNAPSHOT
  assert adapter.generation() == 1u32 && adapter.len() == 14usize

  /* Wrong-window publish is rejected atomically too. */
  var other_metas: List[AccessMeta] = List.empty()
  other_metas.push(AccessMeta.new(11u32).with_checked(true))
  let other_snap = snapshot_access(ref tree, other_metas, 11u32, 7u32, 1u64, 0u32)
  assert adapter.publish_access(ref other_snap, 0.0, 0.0, 1.0) == 13u32
  assert adapter.generation() == 1u32

  /* Legacy semantic publish still works and gains .alert/.status. */
  var legacy = UiaAdapter.new()
  let sem_snap = snapshot_tree(ref tree, 11u32)
  assert legacy.publish(ref sem_snap, 0.0, 0.0, 1.0) == ERR_OK
  var legacy_alert_ct = ""
  var li = 0usize
  while li < legacy.providers.len() {
    if legacy.providers[li].key == 16u32 { legacy_alert_ct = legacy.providers[li].control_type }
    li += 1usize
  }
  assert legacy_alert_ct == "Text"

  /* Pure visible-tree transform: hidden subtree dropped, children
  reparented to nearest visible ancestor, one root. */
  var raw: List[UiaNativeNode] = List.empty()
  raw.push(nn(1u32, 0u32, false, "root"))
  raw.push(nn(2u32, 1u32, true, "hidden"))
  raw.push(nn(3u32, 2u32, false, "child"))
  raw.push(nn(4u32, 3u32, false, "grand"))
  raw.push(nn(5u32, 0u32, false, "second-root"))
  raw.push(nn(6u32, 5u32, false, "leaf"))
  let vis = uia_visible_nodes(raw)
  assert vis.len() == 3usize
  assert vis[0usize].key == 1u32 && vis[0usize].is_root
  assert vis[1usize].key == 5u32 && vis[1usize].parent == 1u32 && !vis[1usize].is_root
  assert vis[2usize].key == 6u32 && vis[2usize].parent == 5u32

  /* Native gating on this host (Linux): never available, honestly. */
  assert !adapter.native_bridge_available()
  assert adapter.register_native_hwnd(0u64) == ERR_INVALID_HWND
  let reg_err = adapter.register_native_hwnd(1234u64)
  assert reg_err == ERR_NATIVE_UNAVAILABLE
  assert adapter.register_native() == ERR_NATIVE_UNAVAILABLE
  assert adapter.update_native() == ERR_NATIVE_UNAVAILABLE
  let drained = adapter.drain_native()
  assert drained.len() == 0usize
  assert adapter.dispose_native() == 0u32
  let root_ptr0 = unsafe { adapter.native_root_ptr() }
  assert root_ptr0 == 0u64
  let rel0 = unsafe { adapter.release_native_ptr(0u64) }
  assert rel0 == 0u32
  assert adapter.native_block() == 0u64
  let go = adapter.handle_getobject(0x003du32, 0u64, -25i64)
  assert !go.handled
  let nodes = adapter.native_nodes()
  assert nodes.len() == 14usize && nodes[0usize].key == 10u32

  println("{\"host\":{host_kind()},\"gen\":{adapter.generation()},\"len\":{adapter.len()},\"switch_patterns\":{switch_patterns},\"slider_patterns\":{slider_patterns},\"tab_patterns\":{tab_patterns},\"row_patterns\":{row_patterns},\"dialog_patterns\":{dialog_patterns},\"progress_patterns\":{progress_patterns},\"alert_id\":{alert_id},\"alert_live\":{alert_live},\"status_live\":{status_live},\"tog_checked\":{res_tog.checked_state},\"clamped_value\":{res_num.value_num},\"reg_err\":{reg_err},\"vis_len\":{vis.len()},\"vis_parent\":{vis[1usize].parent},\"native_nodes\":{nodes.len()}}")
}
'''


def run(command, cwd=ROOT, timeout=600):
    result = subprocess.run(command, cwd=cwd, capture_output=True,
                            text=True, timeout=timeout)
    assert result.returncode == 0, result.stdout + result.stderr
    return result.stdout


def check_report(out):
    report = json.loads(out)
    expected_host = {"Linux": 0, "Windows": 1, "Darwin": 2}.get(platform.system(), 0)
    assert report["host"] == expected_host, report
    assert report["gen"] == 1 and report["len"] == 14, report
    assert report["switch_patterns"] == 2 + 16, report
    assert report["slider_patterns"] == 4 + 8 + 16, report
    assert report["tab_patterns"] == 1 + 64 + 512 + 16, report
    assert report["row_patterns"] == 1 + 256 + 16, report
    assert report["dialog_patterns"] == 128, report
    assert report["progress_patterns"] == 8, report
    assert report["alert_id"] == 50020, report
    assert report["alert_live"] == 2 and report["status_live"] == 1, report
    assert report["tog_checked"] == 1, report  # CHK_FALSE after toggle
    assert report["clamped_value"] == 100, report
    assert report["reg_err"] == 8, report
    assert report["vis_len"] == 3 and report["vis_parent"] == 1, report
    assert report["native_nodes"] == 14, report
    return report


REJECTION_TEMPLATE = """
module rej.main

use std.io (println)
use sweat_ui.platform_uia (UiaAdapter)
use sweat_ui.uia_native (UiaNativeHost, uia_native_host_from_block)

fn main() io {
@@BODY@@
}
"""

# Each body must be REJECTED at compile time on Linux (the gates are
# effect/privacy level, target-independent): unsafe-effect APIs used
# from safe code (E0801) and every attempt to forge host storage
# (E0401 "struct field is private"), including struct-update syntax.
REJECTION_CASES = {
    "release_in_safe_code": (
        "  var a = UiaAdapter.new()\n"
        "  let r = a.release_native_ptr(0u64)\n"
        "  println(\"{r}\")",
        "E0801"),
    "root_ptr_in_safe_code": (
        "  var a = UiaAdapter.new()\n"
        "  let p = a.native_root_ptr()\n"
        "  println(\"{p}\")",
        "E0801"),
    "from_block_in_safe_code": (
        "  let h = uia_native_host_from_block(4660u64)\n"
        "  println(\"{h.allocated()}\")",
        "E0801"),
    "forge_host_ctor": (
        "  let h = UiaNativeHost(block: 4660u64)\n"
        "  println(\"{h.allocated()}\")",
        "E0401"),
    "forge_host_struct_update": (
        "  var h = UiaNativeHost.new()\n"
        "  let h2 = UiaNativeHost(..h, block: 4660u64)\n"
        "  println(\"{h2.allocated()}\")",
        "E0401"),
    "forge_host_field_write": (
        "  var h = UiaNativeHost.new()\n"
        "  h.block = 4660u64\n"
        "  println(\"{h.allocated()}\")",
        "E0401"),
    "forge_adapter_field_assign": (
        "  var a = UiaAdapter.new()\n"
        "  a.native = UiaNativeHost.new()\n"
        "  println(\"x\")",
        "E0401"),
    "forge_adapter_field_read": (
        "  var a = UiaAdapter.new()\n"
        "  println(\"{a.native.allocated()}\")",
        "E0401"),
    "forge_adapter_struct_update": (
        "  var a = UiaAdapter.new()\n"
        "  let a2 = UiaAdapter(..a, native: UiaNativeHost.new())\n"
        "  println(\"{a2.generation()}\")",
        "E0401"),
}


def check_compile_rejections(compiler, scratch):
    base = scratch / "uia-reject"
    (base / "src").mkdir(parents=True)
    (base / "sweat.json").write_text(json.dumps({
        "name": "rej", "src": "src",
        "dependencies": {"sweat_ui": {"path": str(ROOT / "packages/sweat-ui")}}
    }))
    for name, (body, code) in REJECTION_CASES.items():
        (base / "src/main.swt").write_text(
            REJECTION_TEMPLATE.replace("@@BODY@@", body))
        result = subprocess.run(
            [compiler, "build", base, "--no-cache", "--json",
             "-o", base / "rej-bin"],
            cwd=base, capture_output=True, text=True, timeout=300)
        out = result.stdout + result.stderr
        assert result.returncode != 0, (name, out)
        assert f'"{code}"' in out or code in out, (name, code, out)
        print(f"compile rejection {name} passed ({code})")


def check(compiler, scratch, skip_aarch64, skip_host_cross):
    package = scratch / "uia-probe"
    (package / "src").mkdir(parents=True)
    (package / "sweat.json").write_text(json.dumps({
        "name": "uia_probe", "src": "src",
        "dependencies": {"sweat_ui": {"path": str(ROOT / "packages/sweat-ui")}}
    }))
    (package / "src/main.swt").write_text(CONSUMER)
    exe = scratch / "uia-probe-bin"

    run([compiler, "build", package, "--no-cache", "-o", exe])
    check_report(run([exe], cwd=scratch))
    print("native consumer passed")

    check_compile_rejections(compiler, scratch)

    run([compiler, "build", package, "--no-cache", "--release", "-o", exe])
    check_report(run([exe], cwd=scratch))
    print("release consumer passed")

    # The feature alone must not enable native code off Windows.
    run([compiler, "build", package, "--no-cache", "--features", "uia-native",
         "-o", exe])
    check_report(run([exe], cwd=scratch))
    print("linux --features uia-native still unavailable (no windows target)")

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
        for target, features in (("windows-x64", ()),
                                 ("windows-x64", ("--features", "uia-native")),
                                 ("macos-aarch64", ())):
            out = scratch / f"uia-probe-{target}-{'feat' if features else 'plain'}"
            run([compiler, "build", package, "--no-cache", "--release",
                 "--target", target, *features, "-o", out])
            assert out.is_file() and out.stat().st_size > 0, out
            label = f"{target}+uia-native" if features else target
            print(f"{label} cross-build passed (compile-only, not run)")

    print("UI_Uia_NATIVE_TESTS_OK")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--compiler", default=ROOT / "build/sweat-stage2")
    parser.add_argument("--skip-aarch64", action="store_true")
    parser.add_argument("--skip-host-cross", action="store_true")
    args = parser.parse_args()
    compiler = Path(args.compiler).resolve()
    assert compiler.is_file(), compiler

    with tempfile.TemporaryDirectory(prefix="sweat-ui-uia-") as tmp:
        check(compiler, Path(tmp), args.skip_aarch64, args.skip_host_cross)


if __name__ == "__main__":
    main()
