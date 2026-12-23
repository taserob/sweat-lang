#!/usr/bin/env python3
"""SWT-085 macOS NSAccessibility native bridge tests (ax_native.swt).

Two consumers are built against packages/sweat-ui:

1. FULL (platform_ax AccessSnapshot paths + ax_native graceful behaviour
   off macOS): pure publication under audit_access, hidden/modal
   filtering, secret redaction, AccessRequest routing accept/reject
   table, focus restoration, retire/dispose/reopen, and the legacy
   SemanticSnapshot path. Linux x86-64 and AArch64 exercise the full
   non-macOS refusal path without linking libc.
2. NATIVE SMOKE (imports std.cocoa + ax_native against a real NSWindow):
   attach, publish, read role/title back through ObjC accessors,
   perform press/increment/decrement/focus through the real ObjC
   selectors (exercising the dynamic-class IMPs and queue), drain typed
   RoutedMessages, republish (title update), invalid-snapshot atomicity,
   detach idempotence. This RUNS only on macOS (Darwin); elsewhere the
   same consumer is cross-built for macos-aarch64 compile-only and the
   host run is reported as SKIP, never as passed.

Python standard library only.
"""

import argparse
import json
from pathlib import Path
import platform
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]

FULL_CONSUMER = r'''
module ax_full.main

use std.io (println)
use std.rt (ptr_from_int, int_from_ptr)
use sweat_ui.color (Color)
use sweat_ui.element (Element, ElementStyle, ElementTree)
use sweat_ui.layout (Rect)
use sweat_ui.semantics (SemRole, snapshot_tree)
use sweat_ui.accessibility (AccessMeta, AccessRequest, snapshot_access, LIVE_ASSERTIVE)
use sweat_ui.platform_ax (AxAdapter, ax_role, AXERR_WRONG_WINDOW, AXERR_HIDDEN,
  AXERR_MODAL_BLOCKED, AXERR_INVALID_VALUE, AXERR_UNKNOWN_STATE)
use sweat_ui.ax_native (AxNativeTree, AXERR_NOT_ATTACHED)

fn sty() -> ElementStyle {
  ElementStyle.new(Color.transparent(), Color.rgb(255u8, 255u8, 255u8))
}

fn el(key: U32, role: String, label: String, y: F64) -> Element {
  Element.new(key, role, Rect.new(10.0, y, 200.0, 30.0), sty()).text(label)
}

fn settings_tree() -> ElementTree {
  var tree = ElementTree.new()
  assert tree.push(el(10u32, "group", "Settings", 0.0))
  var sw = el(11u32, "switch", "Wi-Fi", 10.0).on_click(7u32).child_of(10u32)
  sw.focusable = true
  assert tree.push(sw)
  var tb = el(12u32, "textbox", "Name", 50.0).child_of(10u32)
  tb.focusable = true
  assert tree.push(tb)
  var pw = el(13u32, "textbox", "Password", 90.0).child_of(10u32)
  pw.focusable = true
  assert tree.push(pw)
  var sl = el(14u32, "slider", "Volume", 130.0).child_of(10u32)
  sl.focusable = true
  assert tree.push(sl)
  assert tree.push(el(15u32, "button", "Save", 170.0).on_click(1u32).child_of(10u32))
  var alert_el = el(16u32, "alert", "Oops", 210.0).child_of(10u32)
  alert_el.focusable = false
  assert tree.push(alert_el)
  var status_el = el(17u32, "status", "Ready", 250.0).child_of(10u32)
  status_el.focusable = false
  assert tree.push(status_el)
  var hid = el(18u32, "button", "Hidden", 290.0).on_click(8u32).child_of(10u32)
  hid.focusable = false
  assert tree.push(hid)
  var radio = el(19u32, "radio", "Choice A", 330.0).on_click(5u32).child_of(10u32)
  radio.focusable = true
  assert tree.push(radio)
  assert tree.push(el(20u32, "progress", "Done", 370.0).child_of(10u32))
  tree
}

fn settings_metas(switch_on: Bool, slider_value: F64) -> List[AccessMeta] {
  var metas: List[AccessMeta] = List.empty()
  metas.push(AccessMeta.new(11u32).with_checked(switch_on))
  metas.push(AccessMeta.new(12u32).with_text_value("Amina").with_description("Profile name"))
  metas.push(AccessMeta.new(13u32).named("Password").with_text_value("hunter2").as_secret())
  metas.push(AccessMeta.new(14u32).with_range(0.0, 100.0, 5.0).with_number_value(slider_value))
  metas.push(AccessMeta.new(16u32).with_live(LIVE_ASSERTIVE))
  metas.push(AccessMeta.new(18u32).as_hidden())
  metas.push(AccessMeta.new(19u32).with_checked(false))
  metas.push(AccessMeta.new(20u32).with_number_value(50.0))
  metas
}

fn modal_tree() -> ElementTree {
  var tree = ElementTree.new()
  assert tree.push(el(10u32, "group", "Settings", 0.0))
  assert tree.push(el(15u32, "button", "Save", 40.0).on_click(1u32).child_of(10u32))
  assert tree.push(el(40u32, "dialog", "Confirm save", 80.0).child_of(10u32))
  assert tree.push(el(41u32, "button", "Confirm", 120.0).on_click(2u32).child_of(40u32))
  tree
}

fn main() io {
  let tree = settings_tree()
  let metas = settings_metas(true, 40.0)
  let snap = snapshot_access(ref tree, metas, 11u32, 3u32, 9u64, 0u32)

  assert ax_role(SemRole.alert) == "AXStaticTextRole"
  assert ax_role(SemRole.status) == "AXStaticTextRole"

  var ax = AxAdapter.new()
  assert ax.publish_access(ref snap, 600.0) == 0u32
  assert ax.len() == 10usize && ax.excluded_count == 1u32
  assert ax.access_generation == 9u64 && ax.generation() == 1u32
  assert !ax.native_bridge_available() && ax.register_native() == 8u32

  var secret_val = "unset"
  var alert_role = ""
  var status_role = ""
  var slider_actions = 0u32
  match ax.find_element(13u32) { .some(e) { secret_val = e.value_text } .none {} }
  match ax.find_element(16u32) { .some(e) { alert_role = e.role } .none {} }
  match ax.find_element(17u32) { .some(e) { status_role = e.role } .none {} }
  match ax.find_element(14u32) { .some(e) { slider_actions = e.actions } .none {} }
  assert secret_val == "" && alert_role == "AXStaticTextRole" && status_role == "AXStaticTextRole"
  assert slider_actions == 4u32 + 8u32 + 2u32

  let press = ax.press_access(ref snap, 15u32, 9u64)
  assert press.err == 0u32 && press.kind == 1u32 && press.action == 1u32
  let tog = ax.toggle_access(ref snap, 11u32, 9u64)
  assert tog.err == 0u32 && tog.kind == 3u32 && tog.action == 7u32
  let radio_press = ax.press_access(ref snap, 19u32, 9u64)
  assert radio_press.err == 0u32 && radio_press.action == 5u32
  let radio_tog = ax.toggle_access(ref snap, 19u32, 9u64)
  assert radio_tog.err == 7u32
  let set_chk_off = ax.set_checked_access(ref snap, 11u32, 9u64, false)
  assert set_chk_off.err == 0u32 && set_chk_off.kind == 3u32
  /* Radio's derived mask is invoke-only, so set_checked is unsupported. */
  let radio_uncheck = ax.set_checked_access(ref snap, 19u32, 9u64, false)
  assert radio_uncheck.err == 7u32
  let nan_zero = 0.0
  let nan_val = nan_zero / nan_zero
  let nan_res = ax.set_value_number_access(ref snap, 14u32, 9u64, nan_val)
  assert nan_res.err == AXERR_INVALID_VALUE
  let inc = ax.increment_access(ref snap, 14u32, 9u64, 1.0)
  assert inc.err == 0u32 && inc.kind == 4u32 && inc.value == "45.000000"
  let dec = ax.increment_access(ref snap, 14u32, 9u64, -1.0)
  assert dec.err == 0u32 && dec.value == "35.000000"
  let clamp = ax.set_value_number_access(ref snap, 14u32, 9u64, 140.0)
  assert clamp.err == 0u32 && clamp.value == "100.000000"
  let prog = ax.set_value_number_access(ref snap, 20u32, 9u64, 60.0)
  assert prog.err == 7u32
  let txt = ax.set_value_text_access(ref snap, 12u32, 9u64, "Zoe")
  assert txt.err == 0u32 && txt.value == "Zoe"
  let hid = ax.press_access(ref snap, 18u32, 9u64)
  assert hid.err == AXERR_HIDDEN
  let stale = ax.press_access(ref snap, 15u32, 8u64)
  assert stale.err == 2u32
  let wrong_req = AccessRequest.invoke(999u32, 9u64, 15u32)
  let wrong = ax.route_access(ref snap, ref wrong_req)
  assert wrong.err == AXERR_WRONG_WINDOW
  let foc = ax.set_focus_access(ref snap, 12u32, 9u64)
  assert foc.err == 0u32 && foc.kind == 2u32
  let foc_bad = ax.set_focus_access(ref snap, 16u32, 9u64)
  assert foc_bad.err == 7u32
  let fb_keep = ax.restored_focus_access(ref snap, 11u32)
  assert fb_keep == 11u32
  let fb_skip_hidden = ax.restored_focus_access(ref snap, 18u32)
  assert fb_skip_hidden == 19u32

  /* Retire makes only that key stale. */
  assert ax.retire(11u32)
  let tog_retired = ax.toggle_access(ref snap, 11u32, 9u64)
  assert tog_retired.err == 2u32

  /* Invalid snapshot (slider without range) is rejected atomically. */
  var bad_metas: List[AccessMeta] = List.empty()
  bad_metas.push(AccessMeta.new(11u32).with_checked(true))
  bad_metas.push(AccessMeta.new(12u32).with_text_value("Amina"))
  bad_metas.push(AccessMeta.new(13u32).named("Password").with_text_value("hunter2").as_secret())
  bad_metas.push(AccessMeta.new(14u32).with_number_value(40.0))
  bad_metas.push(AccessMeta.new(19u32).with_checked(false))
  bad_metas.push(AccessMeta.new(20u32).with_number_value(50.0))
  let bad_snap = snapshot_access(ref tree, bad_metas, 11u32, 3u32, 10u64, 0u32)
  assert ax.publish_access(ref bad_snap, 600.0) == 1u32
  assert ax.len() == 10usize && ax.access_generation == 9u64 && ax.generation() == 1u32

  /* Modal scope: only the dialog subtree is exposed. */
  let mtree = modal_tree()
  var mmetas: List[AccessMeta] = List.empty()
  var dlg = AccessMeta.new(40u32).named("Confirm save")
  dlg.is_modal = true
  mmetas.push(dlg)
  let msnap = snapshot_access(ref mtree, mmetas, 41u32, 3u32, 11u64, 40u32)
  assert ax.publish_access(ref msnap, 600.0) == 0u32
  assert ax.len() == 2usize && ax.excluded_count == 2u32
  let modal_blocked = ax.press_access(ref msnap, 15u32, 11u64)
  assert modal_blocked.err == AXERR_MODAL_BLOCKED
  let modal_ok = ax.press_access(ref msnap, 41u32, 11u64)
  assert modal_ok.err == 0u32 && modal_ok.action == 2u32

  /* Dispose / reopen on the access path. */
  let removed = ax.dispose()
  assert removed == 2u32 && ax.len() == 0usize
  let after_dispose = ax.press_access(ref msnap, 41u32, 11u64)
  assert after_dispose.err == 3u32
  assert ax.dispose() == 0u32
  assert ax.publish_access(ref snap, 600.0) == 0u32
  assert ax.generation() == 3u32 && ax.access_generation == 9u64
  let reopened = ax.press_access(ref snap, 15u32, 9u64)
  assert reopened.err == 0u32
  let ax_json = ax.to_json()

  /* Legacy SemanticSnapshot path still works on the same adapter. */
  let lsnap = snapshot_tree(ref tree, 11u32)
  var legacy = AxAdapter.new()
  assert legacy.publish(ref lsnap, 600.0) == 0u32
  let legacy_press = legacy.press(ref lsnap, 15u32, 1u32)
  assert legacy_press.err == 0u32 && legacy_press.action == 1u32

  /* ax_native graceful behaviour when nothing is attached. On macOS an
     attach attempt with a null host is AXERR_BAD_HOST (22); elsewhere
     it is ERR_NATIVE_UNAVAILABLE (8). Both must refuse. */
  var native = AxNativeTree.new()
  let z = unsafe { ptr_from_int(0usize) }
  let attach_err = unsafe { native.attach(z, 800.0, 600.0, 0.0, 0.0) }
  assert attach_err == 8u32 || attach_err == 22u32
  assert !native.native_bridge_available()
  assert native.publish_access_native(ref snap, 800.0, 600.0) == AXERR_NOT_ATTACHED
  assert native.pending_count() == 0u32 && native.dropped_count() == 0u32
  let drained = native.drain_actions()
  assert drained.len() == 0usize
  assert native.detach() == 0u32 && native.detach() == 0u32
  /* Safe APIs refuse gracefully: bogus selector never reaches a blind
     ObjC send, and no stale handle survives detach. */
  assert native.element_string_attr(15u32, "bogusSelector999:") == ""
  assert !native.debug_perform_press(15u32)
  let stale_h = unsafe { native.element_handle(15u32) }
  assert int_from_ptr(stale_h) == 0usize

  println("{\"ax\":{ax_json},\"attach_err\":{attach_err},\"removed\":{removed},\"modal_blocked\":{modal_blocked.err},\"hidden\":{hid.err},\"wrong_window\":{wrong.err},\"inc\":{inc.value},\"tog_action\":{tog.action}}")
}
'''

PURE_QEMU_CONSUMER = r'''
module ax_qemu.main

use std.io (println)
use sweat_ui.color (Color)
use sweat_ui.element (Element, ElementStyle, ElementTree)
use sweat_ui.layout (Rect)
use sweat_ui.accessibility (AccessMeta, snapshot_access)
use sweat_ui.platform_ax (AxAdapter)

fn sty() -> ElementStyle {
  ElementStyle.new(Color.transparent(), Color.rgb(255u8, 255u8, 255u8))
}

fn el(key: U32, role: String, label: String, y: F64) -> Element {
  Element.new(key, role, Rect.new(10.0, y, 200.0, 30.0), sty()).text(label)
}

fn main() io {
  var tree = ElementTree.new()
  assert tree.push(el(10u32, "group", "Settings", 0.0))
  var sw = el(11u32, "switch", "Wi-Fi", 10.0).on_click(7u32).child_of(10u32)
  sw.focusable = true
  assert tree.push(sw)
  var sl = el(14u32, "slider", "Volume", 50.0).child_of(10u32)
  sl.focusable = true
  assert tree.push(sl)
  assert tree.push(el(16u32, "alert", "Oops", 90.0).child_of(10u32))
  var metas: List[AccessMeta] = List.empty()
  metas.push(AccessMeta.new(11u32).with_checked(true))
  metas.push(AccessMeta.new(14u32).with_range(0.0, 100.0, 5.0).with_number_value(40.0))
  let snap = snapshot_access(ref tree, metas, 11u32, 3u32, 4u64, 0u32)
  var ax = AxAdapter.new()
  assert ax.publish_access(ref snap, 600.0) == 0u32 && ax.len() == 4usize
  let tog = ax.toggle_access(ref snap, 11u32, 4u64)
  assert tog.err == 0u32 && tog.action == 7u32
  let inc = ax.increment_access(ref snap, 14u32, 4u64, 2.0)
  assert inc.err == 0u32 && inc.value == "50.000000"
  var alert_role = ""
  match ax.find_element(16u32) { .some(e) { alert_role = e.role } .none {} }
  assert alert_role == "AXStaticTextRole"
  println("{\"ok\":true,\"inc\":\"{inc.value}\"}")
}
'''

SMOKE_CONSUMER = r'''
module ax_smoke.main

use std.io (println)
use std.rt (int_from_ptr, c_call_ptr, c_call_i32, c_call_void)
use std.cocoa (CocoaWindow, CocoaApi, objc_sel, objc_nsstring)
use sweat_ui.color (Color)
use sweat_ui.element (Element, ElementStyle, ElementTree)
use sweat_ui.layout (Rect)
use sweat_ui.accessibility (AccessMeta, snapshot_access, LIVE_ASSERTIVE)
use sweat_ui.ax_native (AxNativeTree)

fn sty() -> ElementStyle {
  ElementStyle.new(Color.transparent(), Color.rgb(255u8, 255u8, 255u8))
}

fn el(key: U32, role: String, label: String, y: F64) -> Element {
  Element.new(key, role, Rect.new(10.0, y, 200.0, 30.0), sty()).text(label)
}

fn smoke_tree(save_label: String) -> ElementTree {
  var tree = ElementTree.new()
  assert tree.push(el(10u32, "group", "Settings", 0.0))
  var sw = el(11u32, "switch", "Wi-Fi", 10.0).on_click(7u32).child_of(10u32)
  sw.focusable = true
  assert tree.push(sw)
  var tb = el(12u32, "textbox", "Name", 50.0).child_of(10u32)
  tb.focusable = true
  assert tree.push(tb)
  var sl = el(13u32, "slider", "Volume", 90.0).child_of(10u32)
  sl.focusable = true
  assert tree.push(sl)
  assert tree.push(el(15u32, "button", save_label, 130.0).on_click(1u32).child_of(10u32))
  assert tree.push(el(16u32, "alert", "Saved", 170.0).child_of(10u32))
  tree
}

fn smoke_metas(switch_on: Bool, volume: F64) -> List[AccessMeta] {
  var metas: List[AccessMeta] = List.empty()
  metas.push(AccessMeta.new(11u32).with_checked(switch_on))
  metas.push(AccessMeta.new(12u32).with_text_value("Amina"))
  metas.push(AccessMeta.new(13u32).with_range(0.0, 100.0, 5.0).with_number_value(volume))
  metas.push(AccessMeta.new(16u32).with_live(LIVE_ASSERTIVE))
  metas
}

fn main() io {
  var win = CocoaWindow.open("Sweat AX Smoke", 800i32, 600i32)
  let host = win.native_nsview()
  var ax = AxNativeTree.new()
  let attach_err = unsafe { ax.attach(host, 800.0, 600.0, 0.0, 0.0) }
  assert attach_err == 0u32
  assert ax.native_bridge_available()
  let again_err = unsafe { ax.attach(host, 800.0, 600.0, 0.0, 0.0) }
  assert again_err == 23u32

  let tree1 = smoke_tree("Save")
  let metas1 = smoke_metas(true, 40.0)
  let snap1 = snapshot_access(ref tree1, metas1, 11u32, 7u32, 1u64, 0u32)
  assert ax.publish_access_native(ref snap1, 800.0, 600.0) == 0u32
  assert ax.len() == 6usize
  /* A caller-supplied bogus selector must fail closed ("") rather
     than raise doesNotRecognizeSelector on a blind send. */
  assert ax.element_string_attr(15u32, "bogusSelector999:") == ""
  assert ax.element_string_attr(15u32, "release") == ""
  assert ax.element_string_attr(12u32, "accessibilityValue") == "Amina"
  assert ax.pending_count() == 0u32
  let live_h = unsafe { ax.element_handle(15u32) }
  assert int_from_ptr(live_h) != 0usize
  let missing_h = unsafe { ax.element_handle(999u32) }
  assert int_from_ptr(missing_h) == 0usize

  let role_save = ax.element_string_attr(15u32, "accessibilityRole")
  let title_save = ax.element_string_attr(15u32, "accessibilityTitle")
  let role_switch = ax.element_string_attr(11u32, "accessibilityRole")
  let role_slider = ax.element_string_attr(13u32, "accessibilityRole")

  assert ax.debug_perform_press(15u32)
  assert ax.pending_count() == 1u32
  let d1 = ax.drain_actions()
  assert d1.len() == 1usize && d1[0usize].kind == 1u32 && d1[0usize].action == 1u32 && d1[0usize].key == 15u32

  assert ax.debug_perform_press(11u32)
  let d2 = ax.drain_actions()
  assert d2.len() == 1usize && d2[0usize].kind == 3u32 && d2[0usize].action == 7u32

  assert ax.debug_perform_increment(13u32)
  let d3 = ax.drain_actions()
  assert d3.len() == 1usize && d3[0usize].kind == 4u32 && d3[0usize].value == "45.000000"

  assert ax.debug_perform_decrement(13u32)
  let d4 = ax.drain_actions()
  assert d4.len() == 1usize && d4[0usize].kind == 4u32 && d4[0usize].value == "35.000000"

  assert ax.debug_set_focused_element(12u32)
  let d5 = ax.drain_actions()
  assert d5.len() == 1usize && d5[0usize].kind == 2u32 && d5[0usize].key == 12u32

  let api = CocoaApi.load()
  let retain = objc_sel(api, "retain")
  let release = objc_sel(api, "release")
  let press = objc_sel(api, "accessibilityPerformPress")
  let set_value = objc_sel(api, "setAccessibilityValue:")
  let tb = unsafe { ax.element_handle(12u32) }
  unsafe { c_call_void(api.objc_msg_send, tb, set_value, objc_nsstring(api, "Rosa")) }
  let edit = ax.drain_actions()
  assert edit.len() == 1usize && edit[0usize].key == 12u32 && edit[0usize].value == "Rosa"
  assert ax.element_string_attr(12u32, "accessibilityValue") == "Amina"
  let retained = unsafe { c_call_ptr(api.objc_msg_send, live_h, retain) }

  /* Republish: title/value update, old native objects released. */
  let tree2 = smoke_tree("Save changes")
  let metas2 = smoke_metas(false, 55.0)
  let snap2 = snapshot_access(ref tree2, metas2, 11u32, 7u32, 2u64, 0u32)
  assert ax.publish_access_native(ref snap2, 800.0, 600.0) == 0u32
  let stale_press = unsafe { c_call_i32(api.objc_msg_send, retained, press) }
  assert stale_press == 0i32
  unsafe { c_call_void(api.objc_msg_send, retained, release) }
  assert ax.pending_count() == 0u32
  let title2 = ax.element_string_attr(15u32, "accessibilityTitle")
  assert title2 == "Save changes" && ax.len() == 6usize

  /* Republish with no focused node: succeeds and exercises the
     pre-release clearing of the container's focused association. */
  let snap3 = snapshot_access(ref tree2, metas2, 0u32, 7u32, 3u64, 0u32)
  assert ax.publish_access_native(ref snap3, 800.0, 600.0) == 0u32
  assert ax.element_string_attr(15u32, "accessibilityTitle") == "Save changes"

  /* Invalid snapshot (slider without range) leaves the live tree alone. */
  var bad_metas: List[AccessMeta] = List.empty()
  bad_metas.push(AccessMeta.new(11u32).with_checked(false))
  bad_metas.push(AccessMeta.new(12u32).with_text_value("Amina"))
  bad_metas.push(AccessMeta.new(13u32).with_number_value(55.0))
  let bad_snap = snapshot_access(ref tree2, bad_metas, 11u32, 7u32, 4u64, 0u32)
  assert ax.publish_access_native(ref bad_snap, 800.0, 600.0) == 1u32
  assert ax.element_string_attr(15u32, "accessibilityTitle") == "Save changes"

  let diag = ax.diagnostics_json()
  let present_after = ax.element_string_attr(15u32, "accessibilityRole")
  let last = unsafe { c_call_ptr(api.objc_msg_send, ax.element_handle(15u32), retain) }
  let detached = ax.detach()
  let detached_press = unsafe { c_call_i32(api.objc_msg_send, last, press) }
  assert detached_press == 0i32
  unsafe { c_call_void(api.objc_msg_send, last, release) }
  assert detached == 6u32
  assert ax.detach() == 0u32
  assert ax.len() == 0usize
  assert ax.element_string_attr(15u32, "accessibilityRole") == ""
  assert !ax.native_bridge_available()
  assert !ax.debug_perform_press(15u32)
  let gone_h = unsafe { ax.element_handle(15u32) }
  assert int_from_ptr(gone_h) == 0usize

  println("{\"role_save\":\"{role_save}\",\"title_save\":\"{title_save}\",\"role_switch\":\"{role_switch}\",\"role_slider\":\"{role_slider}\",\"title2\":\"{title2}\",\"present_after\":\"{present_after}\",\"detached\":{detached},\"diag\":{diag}}")
  win.close()
}
'''


def run(command, cwd=ROOT, timeout=600, expected=0):
    result = subprocess.run(command, cwd=cwd, capture_output=True,
                            text=True, timeout=timeout)
    assert result.returncode == expected, result.stdout + result.stderr
    return result.stdout


def write_package(scratch, name, module, source):
    package = scratch / name
    (package / "src").mkdir(parents=True)
    (package / "sweat.json").write_text(json.dumps({
        "name": name.replace("-", "_"), "src": "src",
        "dependencies": {"sweat_ui": {"path": str(ROOT / "packages/sweat-ui")}}
    }))
    (package / "src/main.swt").write_text(source)
    return package


def check_full_report(out):
    report = json.loads(out)
    assert report["attach_err"] in (8, 22), report
    assert report["removed"] == 2, report
    assert report["modal_blocked"] == 13, report   # AXERR_MODAL_BLOCKED
    assert report["hidden"] == 12, report          # AXERR_HIDDEN
    assert report["wrong_window"] == 10, report    # AXERR_WRONG_WINDOW
    assert report["inc"] == 45.0, report
    assert report["tog_action"] == 7, report
    ax = report["ax"]
    assert ax["native"] == "ax" and ax["generation"] == 3, ax
    assert ax["access_generation"] == 9 and ax["has_access"] is True, ax
    assert ax["excluded"] == 1 and ax["disposed"] is False, ax
    elements = {e["key"]: e for e in ax["elements"]}
    assert sorted(elements) == [10, 11, 12, 13, 14, 15, 16, 17, 19, 20], elements
    assert elements[13]["value_text"] == "" and elements[13]["secret"] is True, elements[13]
    assert elements[16]["role"] == "AXStaticTextRole" and elements[16]["raw_role"] == "alert", elements[16]
    assert elements[17]["role"] == "AXStaticTextRole" and elements[17]["raw_role"] == "status", elements[17]
    assert elements[11]["checked_state"] == 2 and elements[11]["actions"] == 1 + 2 + 16, elements[11]
    assert elements[14]["has_range"] is True and elements[14]["min_value"] == 0 and elements[14]["max_value"] == 100, elements[14]
    assert elements[12]["description"] == "Profile name", elements[12]
    return report


def check_smoke_report(out):
    report = json.loads(out)
    assert report["role_save"] == "AXButtonRole", report
    assert report["title_save"] == "Save", report
    assert report["role_switch"] == "AXCheckBoxRole", report
    assert report["role_slider"] == "AXSliderRole", report
    assert report["title2"] == "Save changes", report
    assert report["present_after"] == "AXButtonRole", report
    assert report["detached"] == 6, report
    diag = report["diag"]
    assert diag["attached"] is True and diag["entries"] == 6, diag
    assert diag["released"] >= 6, diag          # first tree released at republish swap
    assert diag["pending"] == 0 and diag["dropped"] == 0, diag
    assert diag["access_generation"] == 3, diag
    # AXDIAG bits: pool=1 role=2 title=4 frame=8 children=16 value=32 enabled=64
    bits = diag["diagnostics"]
    for bit, name in ((2, "role"), (4, "title"), (16, "children"), (32, "value"), (64, "enabled")):
        assert bits & bit, (name, diag)
    return report


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--compiler", default=ROOT / "build/sweat-stage2")
    parser.add_argument("--skip-aarch64", action="store_true")
    parser.add_argument("--skip-host-cross", action="store_true")
    parser.add_argument("--skip-smoke-cross", action="store_true")
    args = parser.parse_args()
    compiler = Path(args.compiler).resolve()
    assert compiler.is_file(), compiler
    is_darwin = platform.system() == "Darwin"

    with tempfile.TemporaryDirectory(prefix="sweat-ui-ax-native-") as tmp:
        scratch = Path(tmp)
        exe = scratch / "ax-full-bin"

        full_pkg = write_package(scratch, "ax-full", "axfull.main", FULL_CONSUMER)
        run([compiler, "build", full_pkg, "--no-cache", "-o", exe])
        check_full_report(run([exe], cwd=scratch))
        print("native full consumer passed")

        run([compiler, "build", full_pkg, "--no-cache", "--release", "-o", exe])
        check_full_report(run([exe], cwd=scratch))
        print("release full consumer passed")

        qemu_pkg = write_package(scratch, "ax-qemu", "axqemu.main", PURE_QEMU_CONSUMER)
        qemu_exe = scratch / "ax-qemu-bin"
        if not args.skip_aarch64 and platform.system() == "Linux" and platform.machine() == "x86_64":
            qemu = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")
            if qemu:
                run([compiler, "build", qemu_pkg, "--no-cache", "--release",
                     "--target", "aarch64-linux", "-o", qemu_exe])
                out = json.loads(run([qemu, qemu_exe], cwd=scratch))
                assert out == {"ok": True, "inc": "50.000000"}, out
                print("AArch64 pure consumer passed under QEMU")
                run([compiler, "build", full_pkg, "--no-cache", "--release",
                     "--target", "aarch64-linux", "-o", qemu_exe])
                check_full_report(run([qemu, qemu_exe], cwd=scratch))
                print("AArch64 full consumer passed under QEMU")
            else:
                print("SKIP AArch64 consumers: no qemu-aarch64")
        else:
            print("SKIP AArch64 emulation (host/target or disabled)")

        if not args.skip_host_cross:
            for target in ("macos-aarch64", "windows-x64"):
                out_bin = scratch / f"ax-full-{target}"
                run([compiler, "build", full_pkg, "--no-cache", "--release",
                     "--target", target, "-o", out_bin])
                assert out_bin.is_file() and out_bin.stat().st_size > 0, out_bin
                print(f"{target} full consumer cross-build passed (compile-only, not run)")

        smoke_pkg = write_package(scratch, "ax-smoke", "axsmoke.main", SMOKE_CONSUMER)
        smoke_exe = scratch / "ax-smoke-bin"
        if is_darwin:
            run([compiler, "build", smoke_pkg, "--no-cache", "-o", smoke_exe])
            check_smoke_report(run([smoke_exe], cwd=scratch))
            print("macOS host smoke passed (native attach/publish/actions/detach)")
        elif not args.skip_smoke_cross:
            out_bin = scratch / "ax-smoke-macos-aarch64"
            run([compiler, "build", smoke_pkg, "--no-cache", "--release",
                 "--target", "macos-aarch64", "-o", out_bin])
            assert out_bin.is_file() and out_bin.stat().st_size > 0, out_bin
            print("macos-aarch64 smoke cross-build passed (compile-only)")
            print("SKIP macOS host smoke: not running on Darwin (host run not claimed)")

    print("UI_AX_NATIVE_TESTS_OK")


if __name__ == "__main__":
    main()
