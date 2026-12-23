#!/usr/bin/env python3
"""Sweat UI accessibility tests: extended semantic nodes, publisher
generations/announcements, validated assistive-action routing, and
hostile-input hardening (exhaustion, malformed relations, finite JSON,
secret numerics/labels, oversized/malformed request text).

Builds a settings consumer package against packages/sweat-ui, runs it
natively and under QEMU/AArch64 when available.
Python standard library only.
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
module acc_probe.main

use sweat_ui.color (Color)
use sweat_ui.element (Element, ElementStyle, ElementTree)
use sweat_ui.input (InputState)
use sweat_ui.layout (Rect)
use sweat_ui.runner (Cmds, Update)
use sweat_ui.accessibility (AccessMeta, AccessPublisher, AccessRequest, AccessRoute, AccessSnapshot,
  snapshot_access, audit_access, diff_access, route_request, resolve_request, apply_focus,
  LIVE_ASSERTIVE, CHK_TRUE, ACC_CHG_CHECKED, ACC_CHG_VISIBILITY, ACC_CHG_NAME,
  ACC_REJ_STALE, ACC_REJ_WRONG_WINDOW, ACC_REJ_DISABLED, ACC_REJ_HIDDEN, ACC_REJ_MODAL_BLOCKED,
  ACC_REJ_NO_ACTION_TOKEN, ACC_REJ_INVALID_VALUE, ACC_REJ_UNKNOWN_STATE, ACC_REJ_AMBIGUOUS, ACC_REJ_UNSUPPORTED,
  ACC_REJ_GENERATION_EXHAUSTED, ACC_REJ_INVALID_RELATION, ACC_REJ_INVALID_SNAPSHOT, ACC_REJ_INVALID_TEXT,
  ACC_ISSUE_MISSING_CHECKED, ACC_ISSUE_MISSING_VALUE, ACC_ISSUE_MISSING_RANGE, ACC_ISSUE_INVALID_RANGE,
  ACC_ISSUE_INVALID_LABELLED_BY, ACC_ISSUE_INVALID_DESCRIBED_BY, ACC_ISSUE_INVALID_CONTROLS,
  ACC_ISSUE_CHECKED_WRONG_ROLE, ACC_ISSUE_ERROR_WITHOUT_MESSAGE, ACC_ISSUE_RELATION_CYCLE,
  ACC_ISSUE_DUPLICATE_META, ACC_ISSUE_ORPHAN_META, ACC_ISSUE_MODAL_INVALID, ACC_ISSUE_HIDDEN_FOCUSABLE)

pub struct Model {
  pub dark: Bool
  pub volume: F64
  pub name: String
  pub password: String
  pub saves: Int
  pub focused: U32
  pub error: String
}

pub enum Msg {
  toggle_dark
  set_dark(checked: Bool)
  set_volume(value: F64)
  set_name(text: String)
  set_password(text: String)
  save
  focus_field(key: U32)
}

fn sty() -> ElementStyle {
  ElementStyle.new(Color.transparent(), Color.rgb(255u8, 255u8, 255u8))
}

fn el(key: U32, role: String, label: String, y: F64) -> Element {
  Element.new(key, role, Rect.new(10.0, y, 220.0, 30.0), sty()).text(label)
}

fn update(model: Model, msg: Msg, cmds: Cmds[Msg]) -> Update[Model, Msg] {
  var m = model
  var c = cmds
  match msg {
    .toggle_dark { m.dark = !m.dark }
    .set_dark(checked: v) { m.dark = v }
    .set_volume(value: v) { m.volume = v }
    .set_name(text: t) { m.name = t }
    .set_password(text: t) { m.password = t }
    .save {
      m.saves += 1
      if m.name == "" { m.error = "Name is required" } else { m.error = "" }
    }
    .focus_field(key: k) { m.focused = k }
  }
  Update(model: m, cmds: c)
}

fn on_action(action: U32) -> Option[Msg] {
  if action == 1u32 { return Option.some(Msg.save) }
  if action == 2u32 { return Option.some(Msg.save) }
  Option.none
}

fn on_toggle(key: U32) -> Option[Msg] {
  if key == 12u32 { return Option.some(Msg.toggle_dark) }
  Option.none
}

fn on_set_checked(key: U32, checked: Bool) -> Option[Msg] {
  if key == 12u32 { return Option.some(Msg.set_dark(checked: checked)) }
  Option.none
}

fn on_set_number(key: U32, value: F64) -> Option[Msg] {
  if key == 13u32 { return Option.some(Msg.set_volume(value: value)) }
  Option.none
}

fn on_set_text(key: U32, text: String) -> Option[Msg] {
  if key == 11u32 { return Option.some(Msg.set_name(text: text)) }
  if key == 21u32 { return Option.some(Msg.set_password(text: text)) }
  Option.none
}

fn on_focus(key: U32) -> Option[Msg] { Option.some(Msg.focus_field(key: key)) }

fn route_it(snap: AccessSnapshot, req: AccessRequest) -> AccessRoute[Msg] {
  route_request(ref snap, ref req, on_action, on_toggle, on_set_checked, on_set_number, on_set_text, on_focus)
}

fn dispatch_model(model: Model, route: AccessRoute[Msg]) -> Model {
  match route.msg {
    .some(m) { update(model, m, Cmds.new()).model }
    .none { model }
  }
}

fn contains_text(s: String, sub: String) -> Bool {
  match s.index_of(sub) {
    .some(_) { true }
    .none { false }
  }
}

fn settings_tree(model: Model, modal_open: Bool) -> ElementTree {
  var tree = ElementTree.new()
  assert tree.push(el(10u32, "group", "Settings", 0.0))
  assert tree.push(el(20u32, "text", "Full name", 40.0).child_of(10u32))
  var name_el = el(11u32, "textbox", model.name, 80.0).child_of(10u32)
  name_el.focusable = true
  assert tree.push(name_el)
  assert tree.push(el(22u32, "text", "At least 12 characters", 120.0).child_of(10u32))
  var pw_el = el(21u32, "textbox", "Password", 160.0).child_of(10u32)
  pw_el.focusable = true
  assert tree.push(pw_el)
  var sw = el(12u32, "switch", "Dark mode", 200.0).child_of(10u32)
  sw.focusable = true
  assert tree.push(sw)
  var slider_el = el(13u32, "slider", "Volume", 240.0).child_of(10u32)
  slider_el.focusable = true
  assert tree.push(slider_el)
  assert tree.push(el(14u32, "button", "Save", 280.0).on_click(1u32).child_of(10u32))
  assert tree.push(el(16u32, "progress", "Storage used", 320.0).child_of(10u32))
  var delete_el = el(17u32, "button", "Delete account", 360.0).on_click(9u32).child_of(10u32)
  delete_el.disabled = true
  assert tree.push(delete_el)
  var hidden_el = el(18u32, "button", "Hidden action", 400.0).on_click(8u32).child_of(10u32)
  hidden_el.focusable = false
  assert tree.push(hidden_el)
  assert tree.push(el(23u32, "button", "Noop", 440.0).child_of(10u32))
  assert tree.push(el(30u32, "alert", model.error, 480.0).child_of(10u32))
  if modal_open {
    assert tree.push(el(40u32, "dialog", "Confirm save", 520.0).child_of(10u32))
    assert tree.push(el(41u32, "button", "Confirm", 560.0).on_click(2u32).child_of(40u32))
  }
  tree
}

fn settings_metas(model: Model, modal_open: Bool) -> List[AccessMeta] {
  var metas: List[AccessMeta] = List.empty()
  var name_meta = AccessMeta.new(11u32).named("Name").with_description("Shown on your profile").with_text_value(model.name)
  name_meta.labelled_by = 20u32
  name_meta.required = true
  if model.error != "" {
    name_meta.invalid = true
    name_meta.error_message = 30u32
  }
  metas.push(name_meta)
  var pw_meta = AccessMeta.new(21u32).named("Password").with_text_value(model.password).as_secret()
  pw_meta.described_by = 22u32
  pw_meta.required = true
  metas.push(pw_meta)
  metas.push(AccessMeta.new(12u32).named("Dark mode").with_checked(model.dark))
  metas.push(AccessMeta.new(13u32).named("Volume").with_range(0.0, 100.0, 1.0).with_number_value(model.volume))
  metas.push(AccessMeta.new(16u32).named("Storage used").with_number_value(75.0))
  var err_meta = AccessMeta.new(30u32).with_live(LIVE_ASSERTIVE)
  err_meta.error_for = 11u32
  if model.error == "" { err_meta.hidden = true }
  metas.push(err_meta)
  metas.push(AccessMeta.new(18u32).named("Hidden action").as_hidden())
  if modal_open {
    var dlg = AccessMeta.new(40u32).named("Confirm save")
    dlg.is_modal = true
    metas.push(dlg)
    metas.push(AccessMeta.new(41u32).named("Confirm"))
  }
  metas
}

fn main() io {
  var model = Model(dark: false, volume: 40.0, name: "", password: "hunter2-secret", saves: 0, focused: 0u32, error: "")
  var publisher = AccessPublisher.new(7u32)
  var tree = settings_tree(model, false)
  var metas = settings_metas(model, false)
  let pub1 = publisher.publish(ref tree, metas, 0u32, 7u32, 0u32)
  assert pub1.ok && pub1.changed && pub1.generation == 1u64
  var snap = publisher.snapshot()
  assert snap.window == 7u32 && snap.generation == 1u64 && snap.len() == 13usize
  var pw_secret = false
  var pw_exposed = "unset"
  var name_name = ""
  var name_desc = ""
  var switch_checked: U32 = 99u32
  var slider_min = -1.0
  var slider_max = -1.0
  var slider_value = -1.0
  var progress_min = -1.0
  var progress_max = -1.0
  var progress_value = -1.0
  match snap.find(21u32) {
    .some(n) {
      pw_secret = n.secret
      pw_exposed = n.exposed_value_text()
    }
    .none {}
  }
  match snap.find(11u32) {
    .some(n) {
      name_name = n.name
      name_desc = n.description
    }
    .none {}
  }
  match snap.find(12u32) {
    .some(n) { switch_checked = n.checked_state }
    .none {}
  }
  match snap.find(13u32) {
    .some(n) {
      slider_min = n.min_value
      slider_max = n.max_value
      slider_value = n.value_num
    }
    .none {}
  }
  match snap.find(16u32) {
    .some(n) {
      progress_min = n.min_value
      progress_max = n.max_value
      progress_value = n.value_num
    }
    .none {}
  }
  assert pw_secret && pw_exposed == "" && name_name == "Name" && name_desc == "Shown on your profile"
  assert switch_checked == 1u32 && slider_min == 0.0 && slider_max == 100.0 && slider_value == 40.0
  assert progress_min == 0.0 && progress_max == 100.0 && progress_value == 75.0
  let snap_json1 = snap.to_json()
  assert !contains_text(snap_json1, "hunter2")
  let audit1 = audit_access(ref snap)
  assert audit1.valid() && audit1.errors == 0u32

  let pub_same = publisher.publish(ref tree, metas, 0u32, 7u32, 0u32)
  assert pub_same.ok && !pub_same.changed && pub_same.generation == 1u64 && pub_same.announcements.len() == 0usize

  let stale = route_it(snap, AccessRequest.invoke(7u32, 99u64, 14u32))
  assert !stale.ok && stale.code == ACC_REJ_STALE
  let wrong_win = route_it(snap, AccessRequest.invoke(8u32, 1u64, 14u32))
  assert !wrong_win.ok && wrong_win.code == ACC_REJ_WRONG_WINDOW
  let disabled_r = route_it(snap, AccessRequest.invoke(7u32, 1u64, 17u32))
  assert !disabled_r.ok && disabled_r.code == ACC_REJ_DISABLED
  let hidden_r = route_it(snap, AccessRequest.invoke(7u32, 1u64, 18u32))
  assert !hidden_r.ok && hidden_r.code == ACC_REJ_HIDDEN
  let unsupported_r = route_it(snap, AccessRequest.toggle(7u32, 1u64, 14u32))
  assert !unsupported_r.ok && unsupported_r.code == ACC_REJ_UNSUPPORTED
  let no_token_r = route_it(snap, AccessRequest.invoke(7u32, 1u64, 23u32))
  assert !no_token_r.ok && no_token_r.code == ACC_REJ_NO_ACTION_TOKEN
  let hidden_alert_r = route_it(snap, AccessRequest.focus(7u32, 1u64, 30u32))
  assert !hidden_alert_r.ok && hidden_alert_r.code == ACC_REJ_HIDDEN

  let tog = route_it(snap, AccessRequest.toggle(7u32, 1u64, 12u32))
  assert tog.ok && tog.checked_state == CHK_TRUE && tog.action == 0u32
  model = dispatch_model(model, tog)
  assert model.dark
  let vol = route_it(snap, AccessRequest.set_number(7u32, 1u64, 13u32, 250.0))
  assert vol.ok && vol.clamped && vol.value_num == 100.0
  model = dispatch_model(model, vol)
  assert model.volume == 100.0
  let pwset = route_it(snap, AccessRequest.set_text(7u32, 1u64, 21u32, "new-secret-9"))
  assert pwset.ok && !pwset.noop
  model = dispatch_model(model, pwset)
  assert model.password == "new-secret-9"
  let inf = 1.0e308 * 10.0
  let nan = inf - inf
  let badnum = route_it(snap, AccessRequest.set_number(7u32, 1u64, 13u32, nan))
  assert !badnum.ok && badnum.code == ACC_REJ_INVALID_VALUE

  match on_action(1u32) {
    .some(m) { model = update(model, m, Cmds.new()).model }
    .none {}
  }
  assert model.saves == 1 && model.error == "Name is required"
  let assist = route_it(snap, AccessRequest.invoke(7u32, 1u64, 14u32))
  assert assist.ok && assist.action == 1u32
  model = dispatch_model(model, assist)
  assert model.saves == 2

  var input = InputState.new()
  input.focus_order = List.from([11u32, 21u32, 12u32, 13u32, 14u32])
  input.focused_id = 11u32
  assert apply_focus(ref snap, inout input, 13u32) && input.focused_id == 13u32
  let foc = route_it(snap, AccessRequest.focus(7u32, 1u64, 11u32))
  assert foc.ok && foc.focus_key == 11u32
  model = dispatch_model(model, foc)
  assert model.focused == 11u32
  assert apply_focus(ref snap, inout input, 11u32)
  assert !apply_focus(ref snap, inout input, 17u32)
  assert !apply_focus(ref snap, inout input, 20u32)

  var tree2 = settings_tree(model, false)
  var metas2 = settings_metas(model, false)
  let pub2 = publisher.publish(ref tree2, metas2, 11u32, 7u32, 0u32)
  assert pub2.ok && pub2.changed && pub2.generation == 2u64
  assert pub2.announcements.len() == 1usize && pub2.announcements[0usize].key == 30u32 && pub2.announcements[0usize].text == "Name is required" && pub2.announcements[0usize].live == LIVE_ASSERTIVE
  var saw_switch_checked = false
  var saw_error_visibility = false
  var saw_error_name = false
  var secret_changed = false
  var ci = 0usize
  while ci < pub2.diff.changed.len() {
    let change = pub2.diff.changed[ci]
    if change.key == 12u32 && (change.fields & ACC_CHG_CHECKED) != 0u32 { saw_switch_checked = true }
    if change.key == 30u32 && (change.fields & ACC_CHG_VISIBILITY) != 0u32 { saw_error_visibility = true }
    if change.key == 30u32 && (change.fields & ACC_CHG_NAME) != 0u32 { saw_error_name = true }
    if change.key == 21u32 { secret_changed = true }
    ci += 1usize
  }
  assert saw_switch_checked && saw_error_visibility && saw_error_name && !secret_changed
  snap = publisher.snapshot()
  let snap_json2 = snap.to_json()
  assert !contains_text(snap_json2, "new-secret") && !contains_text(snap_json2, "hunter2")
  let audit2 = audit_access(ref snap)
  assert audit2.valid() && audit2.errors == 0u32

  let noop_vol = route_it(snap, AccessRequest.set_number(7u32, 2u64, 13u32, 100.0))
  assert noop_vol.ok && noop_vol.noop
  let noop_checked = route_it(snap, AccessRequest.set_checked(7u32, 2u64, 12u32, true))
  assert noop_checked.ok && noop_checked.noop && noop_checked.checked_state == CHK_TRUE
  model = dispatch_model(model, noop_checked)
  assert model.dark

  model = update(model, Msg.set_name(text: "Ada"), Cmds.new()).model
  match on_action(1u32) {
    .some(m) { model = update(model, m, Cmds.new()).model }
    .none {}
  }
  assert model.error == "" && model.saves == 3
  var tree3 = settings_tree(model, false)
  var metas3 = settings_metas(model, false)
  let pub3 = publisher.publish(ref tree3, metas3, 11u32, 7u32, 0u32)
  assert pub3.ok && pub3.changed && pub3.generation == 3u64
  assert pub3.announcements.len() == 1usize && pub3.announcements[0usize].key == 30u32 && pub3.announcements[0usize].text == ""
  snap = publisher.snapshot()

  var mtree = settings_tree(model, true)
  var mmetas = settings_metas(model, true)
  let pubm = publisher.publish(ref mtree, mmetas, 41u32, 7u32, 40u32)
  assert pubm.ok && pubm.changed && pubm.generation == 4u64
  snap = publisher.snapshot()
  let blocked = route_it(snap, AccessRequest.invoke(7u32, 4u64, 14u32))
  assert !blocked.ok && blocked.code == ACC_REJ_MODAL_BLOCKED
  let blocked_focus = route_it(snap, AccessRequest.focus(7u32, 4u64, 11u32))
  assert !blocked_focus.ok && blocked_focus.code == ACC_REJ_MODAL_BLOCKED
  assert !apply_focus(ref snap, inout input, 11u32)
  let confirm = route_it(snap, AccessRequest.invoke(7u32, 4u64, 41u32))
  assert confirm.ok && confirm.action == 2u32
  model = dispatch_model(model, confirm)
  assert model.saves == 4
  let auditm = audit_access(ref snap)
  assert auditm.valid() && auditm.errors == 0u32

  var bad = ElementTree.new()
  var bad_sw = el(1u32, "switch", "Bad switch", 0.0)
  bad_sw.focusable = true
  assert bad.push(bad_sw)
  assert bad.push(el(2u32, "slider", "Bad slider", 40.0))
  var bad_tb = el(3u32, "textbox", "Bad field", 80.0)
  bad_tb.focusable = true
  assert bad.push(bad_tb)
  assert bad.push(el(5u32, "text", "A", 120.0))
  assert bad.push(el(6u32, "text", "B", 160.0))
  assert bad.push(el(7u32, "button", "Bad checked", 200.0).on_click(3u32))
  var bad_tb2 = el(8u32, "textbox", "Other field", 240.0)
  bad_tb2.focusable = true
  assert bad.push(bad_tb2)
  assert bad.push(el(9u32, "progress", "Prog", 280.0))
  assert bad.push(el(11u32, "button", "Hidden focus", 320.0).on_click(4u32))
  var bad_metas: List[AccessMeta] = List.empty()
  bad_metas.push(AccessMeta.new(1u32).named("Bad switch"))
  bad_metas.push(AccessMeta.new(1u32).named("Duplicate switch"))
  bad_metas.push(AccessMeta.new(2u32).named("Bad slider"))
  var bad_tb_meta = AccessMeta.new(3u32).named("Bad field")
  bad_tb_meta.labelled_by = 999u32
  bad_tb_meta.described_by = 888u32
  bad_tb_meta.controls = List.from([999u32, 3u32])
  bad_metas.push(bad_tb_meta)
  var meta5 = AccessMeta.new(5u32)
  meta5.labelled_by = 6u32
  bad_metas.push(meta5)
  var meta6 = AccessMeta.new(6u32)
  meta6.labelled_by = 5u32
  bad_metas.push(meta6)
  bad_metas.push(AccessMeta.new(7u32).named("Bad checked").with_checked(true))
  var meta8 = AccessMeta.new(8u32).named("Other field").with_text_value("")
  meta8.invalid = true
  bad_metas.push(meta8)
  bad_metas.push(AccessMeta.new(9u32).named("Prog").with_range(0.0, 100.0, 0.0).with_number_value(150.0))
  bad_metas.push(AccessMeta.new(11u32).named("Hidden focus").as_hidden())
  bad_metas.push(AccessMeta.new(777u32).named("Ghost"))
  var bad_snap = snapshot_access(ref bad, bad_metas, 0u32, 7u32, 1u64, 999u32)
  let bad_audit = audit_access(ref bad_snap)
  assert bad_audit.count_code(ACC_ISSUE_MISSING_CHECKED) == 1u32
  assert bad_audit.count_code(ACC_ISSUE_MISSING_RANGE) == 1u32
  assert bad_audit.count_code(ACC_ISSUE_MISSING_VALUE) == 2u32
  assert bad_audit.count_code(ACC_ISSUE_INVALID_LABELLED_BY) == 1u32
  assert bad_audit.count_code(ACC_ISSUE_INVALID_DESCRIBED_BY) == 1u32
  assert bad_audit.count_code(ACC_ISSUE_INVALID_CONTROLS) == 1u32
  assert bad_audit.count_code(ACC_ISSUE_RELATION_CYCLE) == 2u32
  assert bad_audit.count_code(ACC_ISSUE_CHECKED_WRONG_ROLE) == 1u32
  assert bad_audit.count_code(ACC_ISSUE_ERROR_WITHOUT_MESSAGE) == 1u32
  assert bad_audit.count_code(ACC_ISSUE_INVALID_RANGE) == 1u32
  assert bad_audit.count_code(ACC_ISSUE_DUPLICATE_META) == 1u32
  assert bad_audit.count_code(ACC_ISSUE_ORPHAN_META) == 1u32
  assert bad_audit.count_code(ACC_ISSUE_MODAL_INVALID) == 1u32
  assert bad_audit.count_code(ACC_ISSUE_HIDDEN_FOCUSABLE) == 1u32

  var bad_snap2 = snapshot_access(ref bad, bad_metas, 0u32, 7u32, 1u64, 0u32)
  var unk_req = AccessRequest.toggle(7u32, 1u64, 1u32)
  let unk = resolve_request(ref bad_snap2, ref unk_req)
  /* Node 1 has duplicate meta, so its relations are ambiguous and no
     action is authorized even before its unknown checked state. */
  assert !unk.ok && unk.code == ACC_REJ_INVALID_RELATION

  var amb = ElementTree.new()
  amb.nodes.push(el(50u32, "button", "One", 0.0).on_click(1u32))
  amb.nodes.push(el(50u32, "button", "Two", 40.0).on_click(1u32))
  amb.nodes.push(el(13u32, "button", "Thirteen", 80.0).on_click(1u32))
  var amb_metas: List[AccessMeta] = List.empty()
  var amb_meta13 = AccessMeta.new(13u32).named("Thirteen")
  amb_meta13.labelled_by = 50u32
  amb_metas.push(amb_meta13)
  var amb_snap = snapshot_access(ref amb, amb_metas, 0u32, 7u32, 1u64, 0u32)
  var amb_req = AccessRequest.invoke(7u32, 1u64, 50u32)
  let amb_res = resolve_request(ref amb_snap, ref amb_req)
  assert !amb_res.ok && amb_res.code == ACC_REJ_AMBIGUOUS
  var amb_rel_req = AccessRequest.invoke(7u32, 1u64, 13u32)
  let amb_rel = resolve_request(ref amb_snap, ref amb_rel_req)
  assert !amb_rel.ok && amb_rel.code == ACC_REJ_INVALID_RELATION

  /* Hostile hardening: malformed relations, bad checked/range state and
     malformed snapshots must not authorize any action. */
  var hostile = ElementTree.new()
  assert hostile.push(el(1u32, "button", "Prompt save", 0.0).on_click(31u32))
  assert hostile.push(el(2u32, "button", "Cyclic label", 40.0).on_click(32u32))
  assert hostile.push(el(3u32, "text", "Loop label", 80.0))
  assert hostile.push(el(4u32, "button", "Bad controls", 120.0).on_click(34u32))
  var h_field = el(5u32, "textbox", "Field", 160.0)
  h_field.focusable = true
  assert hostile.push(h_field)
  assert hostile.push(el(6u32, "button", "Orphan", 200.0).on_click(36u32).child_of(999u32))
  var h_sw = el(7u32, "switch", "Mystery", 240.0)
  h_sw.focusable = true
  assert hostile.push(h_sw)
  var h_sw2 = el(8u32, "switch", "Bad state", 280.0)
  h_sw2.focusable = true
  assert hostile.push(h_sw2)
  var h_slider = el(9u32, "slider", "Bad range", 320.0)
  h_slider.focusable = true
  assert hostile.push(h_slider)
  assert hostile.push(el(11u32, "button", "Dup meta", 360.0).on_click(41u32))
  var hostile_metas: List[AccessMeta] = List.empty()
  var hm1 = AccessMeta.new(1u32).named("Prompt save")
  hm1.labelled_by = 999u32
  hostile_metas.push(hm1)
  var hm2 = AccessMeta.new(2u32).named("Cyclic label")
  hm2.labelled_by = 3u32
  hostile_metas.push(hm2)
  var hm3 = AccessMeta.new(3u32)
  hm3.labelled_by = 2u32
  hostile_metas.push(hm3)
  var hm4 = AccessMeta.new(4u32).named("Bad controls")
  hm4.controls = List.from([999u32])
  hostile_metas.push(hm4)
  var hm5 = AccessMeta.new(5u32).named("Field").with_text_value("x")
  hm5.error_message = 999u32
  hostile_metas.push(hm5)
  hostile_metas.push(AccessMeta.new(6u32).named("Orphan"))
  hostile_metas.push(AccessMeta.new(7u32).named("Mystery"))
  var hm8 = AccessMeta.new(8u32).named("Bad state")
  hm8.checked_state = 99u32
  hostile_metas.push(hm8)
  hostile_metas.push(AccessMeta.new(9u32).named("Bad range").with_range(100.0, 0.0, 1.0).with_number_value(50.0))
  hostile_metas.push(AccessMeta.new(11u32).named("Dup meta"))
  hostile_metas.push(AccessMeta.new(11u32).named("Dup meta again"))
  var hostile_snap = snapshot_access(ref hostile, hostile_metas, 0u32, 7u32, 1u64, 0u32)
  var rel_missing_req = AccessRequest.invoke(7u32, 1u64, 1u32)
  let rel_missing = resolve_request(ref hostile_snap, ref rel_missing_req)
  assert !rel_missing.ok && rel_missing.code == ACC_REJ_INVALID_RELATION
  var rel_cycle_req = AccessRequest.invoke(7u32, 1u64, 2u32)
  let rel_cycle = resolve_request(ref hostile_snap, ref rel_cycle_req)
  assert !rel_cycle.ok && rel_cycle.code == ACC_REJ_INVALID_RELATION
  var rel_controls_req = AccessRequest.invoke(7u32, 1u64, 4u32)
  let rel_controls = resolve_request(ref hostile_snap, ref rel_controls_req)
  assert !rel_controls.ok && rel_controls.code == ACC_REJ_INVALID_RELATION
  var rel_error_req = AccessRequest.set_text(7u32, 1u64, 5u32, "y")
  let rel_error = resolve_request(ref hostile_snap, ref rel_error_req)
  assert !rel_error.ok && rel_error.code == ACC_REJ_INVALID_RELATION
  var rel_parent_req = AccessRequest.invoke(7u32, 1u64, 6u32)
  let rel_parent = resolve_request(ref hostile_snap, ref rel_parent_req)
  assert !rel_parent.ok && rel_parent.code == ACC_REJ_INVALID_RELATION
  var rel_dupmeta_req = AccessRequest.invoke(7u32, 1u64, 11u32)
  let rel_dupmeta = resolve_request(ref hostile_snap, ref rel_dupmeta_req)
  assert !rel_dupmeta.ok && rel_dupmeta.code == ACC_REJ_INVALID_RELATION
  var unk2_req = AccessRequest.toggle(7u32, 1u64, 7u32)
  let unk2 = resolve_request(ref hostile_snap, ref unk2_req)
  assert !unk2.ok && unk2.code == ACC_REJ_UNKNOWN_STATE
  var badstate_req = AccessRequest.toggle(7u32, 1u64, 8u32)
  let badstate = resolve_request(ref hostile_snap, ref badstate_req)
  assert !badstate.ok && badstate.code == ACC_REJ_INVALID_SNAPSHOT
  var badrange_req = AccessRequest.set_number(7u32, 1u64, 9u32, 50.0)
  let badrange = resolve_request(ref hostile_snap, ref badrange_req)
  assert !badrange.ok && badrange.code == ACC_REJ_INVALID_SNAPSHOT
  var modalbad_req = AccessRequest.invoke(7u32, 1u64, 7u32)
  let modalbad = resolve_request(ref bad_snap, ref modalbad_req)
  assert !modalbad.ok && modalbad.code == ACC_REJ_INVALID_RELATION
  let rel_route = route_it(hostile_snap, AccessRequest.invoke(7u32, 1u64, 1u32))
  assert !rel_route.ok
  model = dispatch_model(model, rel_route)
  assert model.saves == 4
  var hostile_input = InputState.new()
  hostile_input.focus_order = List.from([3u32, 5u32])
  assert !apply_focus(ref bad_snap2, inout hostile_input, 3u32)
  assert !apply_focus(ref hostile_snap, inout hostile_input, 5u32)

  /* Finite numbers only: infinite request values reject, a snapshot
     carrying non-finite numbers still serializes as valid JSON (null). */
  var clean_model = Model(dark: false, volume: 25.0, name: "Bo", password: "pw", saves: 0, focused: 0u32, error: "")
  var clean_tree = settings_tree(clean_model, false)
  var clean_metas = settings_metas(clean_model, false)
  var clean_snap = snapshot_access(ref clean_tree, clean_metas, 0u32, 7u32, 1u64, 0u32)
  var neg_inf = 0.0 - inf
  var inf_req = AccessRequest.set_number(7u32, 1u64, 13u32, inf)
  let inf_res = resolve_request(ref clean_snap, ref inf_req)
  assert !inf_res.ok && inf_res.code == ACC_REJ_INVALID_VALUE
  var neginf_req = AccessRequest.set_number(7u32, 1u64, 13u32, neg_inf)
  let neginf_res = resolve_request(ref clean_snap, ref neginf_req)
  assert !neginf_res.ok && neginf_res.code == ACC_REJ_INVALID_VALUE
  var hot_tree = ElementTree.new()
  assert hot_tree.push(Element.new(1u32, "slider", Rect.new(0.0, 0.0, inf, 10.0), sty()).text("Hot"))
  var hot_metas: List[AccessMeta] = List.empty()
  hot_metas.push(AccessMeta.new(1u32).named("Hot").with_range(0.0, inf, 0.0).with_number_value(inf))
  var hot_snap = snapshot_access(ref hot_tree, hot_metas, 0u32, 7u32, 1u64, 0u32)
  var hot_req = AccessRequest.set_number(7u32, 1u64, 1u32, 5.0)
  let hot_res = resolve_request(ref hot_snap, ref hot_req)
  assert !hot_res.ok && hot_res.code == ACC_REJ_INVALID_SNAPSHOT
  let hot_json = hot_snap.to_json()

  /* Secret numeric values and secret source labels never reach the
     snapshot, its JSON, or its diffs. */
  var secret_tree = ElementTree.new()
  var pin_el = el(1u32, "slider", "PIN pad", 0.0)
  pin_el.focusable = true
  assert secret_tree.push(pin_el)
  var secret_field_el = el(2u32, "textbox", "source-secret-label", 40.0)
  secret_field_el.focusable = true
  assert secret_tree.push(secret_field_el)
  var smetas1: List[AccessMeta] = List.empty()
  smetas1.push(AccessMeta.new(1u32).named("PIN pad").with_range(0.0, 999999.0, 1.0).with_number_value(424242.0).as_secret())
  smetas1.push(AccessMeta.new(2u32).named("Secret field").with_text_value("source-secret-label").as_secret())
  var secret_snap1 = snapshot_access(ref secret_tree, smetas1, 0u32, 7u32, 1u64, 0u32)
  var secret_num_has = true
  var secret_num_value = -1.0
  match secret_snap1.find(1u32) {
    .some(n) {
      secret_num_has = n.has_value_num
      secret_num_value = n.value_num
    }
    .none {}
  }
  assert !secret_num_has && secret_num_value == 0.0
  let secret_json1 = secret_snap1.to_json()
  assert !contains_text(secret_json1, "424242") && !contains_text(secret_json1, "source-secret-label")
  // A caller can edit public snapshot fields. Reject unredacted values
  // at the audit boundary and keep the public exports safe independently.
  assert audit_access(ref secret_snap1).valid()
  var modified = secret_snap1
  var unredacted = modified.nodes[0usize]
  unredacted.label = "source-secret-label"
  unredacted.value_text = "private text"
  unredacted.value_num = 424242.0
  unredacted.has_value_num = true
  modified.nodes[0usize] = unredacted
  assert !audit_access(ref modified).valid()
  assert modified.to_json() == secret_json1
  assert modified.to_semantic_snapshot().nodes[0usize].label == "PIN pad"
  var secret_tree2 = ElementTree.new()
  var pin_el2 = el(1u32, "slider", "PIN pad", 0.0)
  pin_el2.focusable = true
  assert secret_tree2.push(pin_el2)
  var secret_field_el2 = el(2u32, "textbox", "source-secret-label-2", 40.0)
  secret_field_el2.focusable = true
  assert secret_tree2.push(secret_field_el2)
  var smetas2: List[AccessMeta] = List.empty()
  smetas2.push(AccessMeta.new(1u32).named("PIN pad").with_range(0.0, 999999.0, 1.0).with_number_value(111111.0).as_secret())
  smetas2.push(AccessMeta.new(2u32).named("Secret field").with_text_value("source-secret-label-2").as_secret())
  var secret_snap2 = snapshot_access(ref secret_tree2, smetas2, 0u32, 7u32, 2u64, 0u32)
  let secret_diff = diff_access(ref secret_snap1, ref secret_snap2)
  var secret_diff_leak = false
  var sdi = 0usize
  while sdi < secret_diff.changed.len() {
    if secret_diff.changed[sdi].key == 1u32 || secret_diff.changed[sdi].key == 2u32 { secret_diff_leak = true }
    sdi += 1usize
  }
  assert !secret_diff_leak

  /* Assistive text payloads: oversized, control-bearing and malformed
     UTF-8 reject; exactly-at-limit, tabbed and multibyte text pass. */
  var big_text = ""
  var big_i = 0
  while big_i < 4097 {
    big_text = big_text + "a"
    big_i += 1
  }
  var over_req = AccessRequest.set_text(7u32, 1u64, 11u32, big_text)
  let over_res = resolve_request(ref clean_snap, ref over_req)
  assert !over_res.ok && over_res.code == ACC_REJ_INVALID_TEXT
  var exact_text = ""
  var exact_i = 0
  while exact_i < 4096 {
    exact_text = exact_text + "a"
    exact_i += 1
  }
  var exact_req = AccessRequest.set_text(7u32, 1u64, 11u32, exact_text)
  let exact_res = resolve_request(ref clean_snap, ref exact_req)
  assert exact_res.ok && !exact_res.noop
  var esc_req = AccessRequest.set_text(7u32, 1u64, 11u32, "bad\u{001b}text")
  let esc_res = resolve_request(ref clean_snap, ref esc_req)
  assert !esc_res.ok && esc_res.code == ACC_REJ_INVALID_TEXT
  var raw_bs: Bytes = Bytes.empty()
  raw_bs.push(255u8)
  raw_bs.push(97u8)
  var badutf_req = AccessRequest.set_text(7u32, 1u64, 11u32, String.from_bytes(raw_bs))
  let badutf_res = resolve_request(ref clean_snap, ref badutf_req)
  assert !badutf_res.ok && badutf_res.code == ACC_REJ_INVALID_TEXT
  var uni_req = AccessRequest.set_text(7u32, 1u64, 11u32, "東京")
  let uni_res = resolve_request(ref clean_snap, ref uni_req)
  assert uni_res.ok
  var tab_req = AccessRequest.set_text(7u32, 1u64, 11u32, "a\tb")
  let tab_res = resolve_request(ref clean_snap, ref tab_req)
  assert tab_res.ok

  /* Generation exhaustion fails closed: the sentinel generation can be
     republished identically but never changed, and no request resolves
     against a snapshot carrying it. */
  var exhausted_pub = AccessPublisher.new(7u32)
  exhausted_pub.generation = 18446744073709551615u64
  exhausted_pub.current = snapshot_access(ref clean_tree, clean_metas, 0u32, 7u32, 18446744073709551615u64, 0u32)
  exhausted_pub.has_current = true
  let exh_same = exhausted_pub.publish(ref clean_tree, clean_metas, 0u32, 7u32, 0u32)
  assert exh_same.ok && !exh_same.changed && exh_same.generation == 18446744073709551615u64
  var alt_model = clean_model
  alt_model.dark = true
  var alt_tree = settings_tree(alt_model, false)
  var alt_metas = settings_metas(alt_model, false)
  let exh_changed = exhausted_pub.publish(ref alt_tree, alt_metas, 0u32, 7u32, 0u32)
  assert !exh_changed.ok && exh_changed.code == ACC_REJ_GENERATION_EXHAUSTED && !exh_changed.changed && exh_changed.generation == 18446744073709551615u64
  var exh_snap = exhausted_pub.snapshot()
  assert exh_snap.generation == 18446744073709551615u64
  var exh_req = AccessRequest.invoke(7u32, 18446744073709551615u64, 14u32)
  let exh_res = resolve_request(ref exh_snap, ref exh_req)
  assert !exh_res.ok && exh_res.code == ACC_REJ_GENERATION_EXHAUSTED

  /* Duplicate/orphan meta changes are real snapshot changes: they bump
     the generation, replace the publisher snapshot (so the audit sees
     them), stale pre-change requests, and fail closed on the ambiguous
     node until the metas are clean again. */
  var meta_pub = AccessPublisher.new(7u32)
  let mp1 = meta_pub.publish(ref clean_tree, clean_metas, 0u32, 7u32, 0u32)
  assert mp1.ok && mp1.changed && mp1.generation == 1u64
  var meta_snap1 = meta_pub.snapshot()
  var meta_req1 = AccessRequest.invoke(7u32, 1u64, 14u32)
  let meta_res1 = resolve_request(ref meta_snap1, ref meta_req1)
  assert meta_res1.ok
  var dup_clean_metas: List[AccessMeta] = List.empty()
  for m in clean_metas { dup_clean_metas.push(m) }
  dup_clean_metas.push(AccessMeta.new(14u32).named("Save"))
  dup_clean_metas.push(AccessMeta.new(14u32).named("Save again"))
  let mp2 = meta_pub.publish(ref clean_tree, dup_clean_metas, 0u32, 7u32, 0u32)
  assert mp2.ok && mp2.changed && mp2.generation == 2u64
  var meta_snap2 = meta_pub.snapshot()
  assert meta_snap2.duplicate_meta_keys.len() == 1usize
  let meta_audit2 = audit_access(ref meta_snap2)
  assert meta_audit2.count_code(ACC_ISSUE_DUPLICATE_META) == 1u32
  var meta_req_old = AccessRequest.invoke(7u32, 1u64, 14u32)
  let meta_old = resolve_request(ref meta_snap2, ref meta_req_old)
  assert !meta_old.ok && meta_old.code == ACC_REJ_STALE
  var meta_req2 = AccessRequest.invoke(7u32, 2u64, 14u32)
  let meta_res2 = resolve_request(ref meta_snap2, ref meta_req2)
  assert !meta_res2.ok && meta_res2.code == ACC_REJ_INVALID_RELATION
  var direct_dup_snap = snapshot_access(ref clean_tree, dup_clean_metas, 0u32, 7u32, 2u64, 0u32)
  let meta_diff = diff_access(ref clean_snap, ref direct_dup_snap)
  assert !meta_diff.is_empty()
  var orphan_clean_metas: List[AccessMeta] = List.empty()
  for m in clean_metas { orphan_clean_metas.push(m) }
  orphan_clean_metas.push(AccessMeta.new(777u32).named("Ghost"))
  let mp3 = meta_pub.publish(ref clean_tree, orphan_clean_metas, 0u32, 7u32, 0u32)
  assert mp3.ok && mp3.changed && mp3.generation == 3u64
  var meta_snap3 = meta_pub.snapshot()
  assert meta_snap3.orphan_meta_keys.len() == 1usize && meta_snap3.duplicate_meta_keys.len() == 0usize
  let meta_audit3 = audit_access(ref meta_snap3)
  assert meta_audit3.count_code(ACC_ISSUE_ORPHAN_META) == 1u32
  let mp4 = meta_pub.publish(ref clean_tree, clean_metas, 0u32, 7u32, 0u32)
  assert mp4.ok && mp4.changed && mp4.generation == 4u64
  var meta_snap4 = meta_pub.snapshot()
  var meta_req4 = AccessRequest.invoke(7u32, 4u64, 14u32)
  let meta_res4 = resolve_request(ref meta_snap4, ref meta_req4)
  assert meta_res4.ok

  let final_json = snap.to_json()
  let leak_new = contains_text(final_json, "new-secret")
  let leak_old = contains_text(final_json, "hunter2")
  print("{{\"generation\":{publisher.generation},\"dark\":{model.dark},\"volume\":{model.volume},\"name\":{model.name.json_quote()},\"saves\":{model.saves},\"focused\":{model.focused},\"error\":{model.error.json_quote()},\"pw_secret\":{pw_secret},\"pw_exposed\":{pw_exposed.json_quote()},\"name_name\":{name_name.json_quote()},\"slider_min\":{slider_min},\"slider_max\":{slider_max},\"slider_value\":{slider_value},\"progress_min\":{progress_min},\"progress_max\":{progress_max},\"progress_value\":{progress_value},\"audit1_valid\":{audit1.valid()},\"audit2_valid\":{audit2.valid()},\"auditm_valid\":{auditm.valid()},\"stale\":{stale.code},\"wrong_window\":{wrong_win.code},\"disabled\":{disabled_r.code},\"hidden\":{hidden_r.code},\"unsupported\":{unsupported_r.code},\"no_token\":{no_token_r.code},\"hidden_alert\":{hidden_alert_r.code},\"invalid_value\":{badnum.code},\"clamped\":{vol.clamped},\"noop_vol\":{noop_vol.noop},\"noop_checked\":{noop_checked.noop},\"toggle_checked\":{tog.checked_state},\"modal_blocked\":{blocked.code},\"modal_focus\":{blocked_focus.code},\"confirm_action\":{confirm.action},\"unknown_state\":{unk.code},\"ambiguous\":{amb_res.code},\"leak_new\":{leak_new},\"leak_old\":{leak_old},\"pub2_announcements\":{pub2.announcements.len()},\"pub2_ann_text\":{pub2.announcements[0usize].text.json_quote()},\"pub3_announcements\":{pub3.announcements.len()},\"bad_missing_checked\":{bad_audit.count_code(ACC_ISSUE_MISSING_CHECKED)},\"bad_missing_range\":{bad_audit.count_code(ACC_ISSUE_MISSING_RANGE)},\"bad_missing_value\":{bad_audit.count_code(ACC_ISSUE_MISSING_VALUE)},\"bad_labelled\":{bad_audit.count_code(ACC_ISSUE_INVALID_LABELLED_BY)},\"bad_described\":{bad_audit.count_code(ACC_ISSUE_INVALID_DESCRIBED_BY)},\"bad_controls\":{bad_audit.count_code(ACC_ISSUE_INVALID_CONTROLS)},\"bad_cycle\":{bad_audit.count_code(ACC_ISSUE_RELATION_CYCLE)},\"bad_checked_role\":{bad_audit.count_code(ACC_ISSUE_CHECKED_WRONG_ROLE)},\"bad_error_no_msg\":{bad_audit.count_code(ACC_ISSUE_ERROR_WITHOUT_MESSAGE)},\"bad_range\":{bad_audit.count_code(ACC_ISSUE_INVALID_RANGE)},\"bad_dup_meta\":{bad_audit.count_code(ACC_ISSUE_DUPLICATE_META)},\"bad_orphan_meta\":{bad_audit.count_code(ACC_ISSUE_ORPHAN_META)},\"bad_modal\":{bad_audit.count_code(ACC_ISSUE_MODAL_INVALID)},\"bad_hidden_focus\":{bad_audit.count_code(ACC_ISSUE_HIDDEN_FOCUSABLE)},\"rel_missing\":{rel_missing.code},\"rel_cycle\":{rel_cycle.code},\"rel_controls\":{rel_controls.code},\"rel_error\":{rel_error.code},\"rel_parent\":{rel_parent.code},\"rel_dupmeta\":{rel_dupmeta.code},\"rel_ambtarget\":{amb_rel.code},\"modal_bad\":{modalbad.code},\"unknown_state2\":{unk2.code},\"bad_state\":{badstate.code},\"bad_range_code\":{badrange.code},\"inf_value\":{inf_res.code},\"neginf_value\":{neginf_res.code},\"hot_range\":{hot_res.code},\"hot\":{hot_json},\"text_over\":{over_res.code},\"text_exact_ok\":{exact_res.ok},\"text_esc\":{esc_res.code},\"text_badutf8\":{badutf_res.code},\"text_unicode_ok\":{uni_res.ok},\"text_tab_ok\":{tab_res.ok},\"secret_num_has\":{secret_num_has},\"secret_num_value\":{secret_num_value},\"secret_diff_leak\":{secret_diff_leak},\"exh_code\":{exh_changed.code},\"exh_res\":{exh_res.code},\"exh_same_ok\":{exh_same.ok},\"exh_same_changed\":{exh_same.changed},\"meta_first_ok\":{meta_res1.ok},\"meta_dup_changed\":{mp2.changed},\"meta_dup_gen\":{mp2.generation},\"meta_dup_audit\":{meta_audit2.count_code(ACC_ISSUE_DUPLICATE_META)},\"meta_old_code\":{meta_old.code},\"meta_new_code\":{meta_res2.code},\"meta_diff_empty\":{meta_diff.is_empty()},\"meta_orphan_changed\":{mp3.changed},\"meta_orp_audit\":{meta_audit3.count_code(ACC_ISSUE_ORPHAN_META)},\"meta_recover_gen\":{mp4.generation},\"meta_recover_ok\":{meta_res4.ok}}}")
}
'''

def run(command, cwd=ROOT, timeout=600, expected=0):
    result = subprocess.run(command, cwd=cwd, capture_output=True,
                            text=True, timeout=timeout)
    assert result.returncode == expected, result.stdout + result.stderr
    return result.stdout


def check_report(out):
    report = json.loads(out)
    assert report["generation"] == 4, report
    assert report["dark"] is True and report["volume"] == 100, report
    assert report["name"] == "Ada" and report["saves"] == 4, report
    assert report["focused"] == 11 and report["error"] == "", report
    assert report["pw_secret"] is True and report["pw_exposed"] == "", report
    assert report["name_name"] == "Name", report
    assert report["slider_min"] == 0 and report["slider_max"] == 100, report
    assert report["slider_value"] == 40, report
    assert (report["progress_min"], report["progress_max"], report["progress_value"]) == (0, 100, 75), report
    assert report["audit1_valid"] and report["audit2_valid"] and report["auditm_valid"], report
    # ACC_REJ_*: stale=2 wrong_window=1 disabled=5 hidden=6 unsupported=9
    # no_token=10 invalid_value=11 modal_blocked=7 unknown_state=12 ambiguous=4
    assert report["stale"] == 2 and report["wrong_window"] == 1, report
    assert report["disabled"] == 5 and report["hidden"] == 6, report
    assert report["unsupported"] == 9 and report["no_token"] == 10, report
    assert report["hidden_alert"] == 6 and report["invalid_value"] == 11, report
    assert report["clamped"] is True, report
    assert report["noop_vol"] is True and report["noop_checked"] is True, report
    assert report["toggle_checked"] == 2, report
    assert report["modal_blocked"] == 7 and report["modal_focus"] == 7, report
    assert report["confirm_action"] == 2, report
    # Node 1 of the bad tree now rejects as invalid_relation (dup meta);
    # a clean unknown-state switch rejects as unknown_state (12).
    assert report["unknown_state"] == 14 and report["ambiguous"] == 4, report
    assert report["unknown_state2"] == 12, report
    # invalid_relation=14 across missing/cyclic/controls/error/orphan/
    # duplicate-meta/ambiguous-target/malformed-modal hostile cases.
    for field in ("rel_missing", "rel_cycle", "rel_controls", "rel_error",
                  "rel_parent", "rel_dupmeta", "rel_ambtarget", "modal_bad"):
        assert report[field] == 14, (field, report)
    # invalid_snapshot=15: checked_state out of enum, inverted range,
    # non-finite range in the stored snapshot.
    assert report["bad_state"] == 15 and report["bad_range_code"] == 15, report
    assert report["hot_range"] == 15, report
    hot_node = report["hot"]["nodes"][0]
    assert hot_node["value_num"] is None and hot_node["max_value"] is None, report["hot"]
    assert hot_node["width"] is None and hot_node["min_value"] == 0, report["hot"]
    # invalid_value=11 for infinite request numbers, either sign.
    assert report["inf_value"] == 11 and report["neginf_value"] == 11, report
    # invalid_text=16: oversized, ESC-bearing, malformed UTF-8.
    assert report["text_over"] == 16 and report["text_esc"] == 16, report
    assert report["text_badutf8"] == 16, report
    assert report["text_exact_ok"] is True, report
    assert report["text_unicode_ok"] is True and report["text_tab_ok"] is True, report
    # Secret numeric value redacted at snapshot build; no diff entries.
    assert report["secret_num_has"] is False and report["secret_num_value"] == 0, report
    assert report["secret_diff_leak"] is False, report
    # Generation exhaustion: changed publish and resolve both fail
    # closed with 13; identical republish is an ok no-op.
    assert report["exh_code"] == 13 and report["exh_res"] == 13, report
    assert report["exh_same_ok"] is True and report["exh_same_changed"] is False, report
    # Duplicate/orphan meta republishes are real changes: generation
    # bumps, old requests stale (2), the ambiguous node fails closed
    # (invalid_relation=14), and clean metas recover authorization.
    assert report["meta_first_ok"] is True, report
    assert report["meta_dup_changed"] is True and report["meta_dup_gen"] == 2, report
    assert report["meta_dup_audit"] == 1, report
    assert report["meta_old_code"] == 2 and report["meta_new_code"] == 14, report
    assert report["meta_diff_empty"] is False, report
    assert report["meta_orphan_changed"] is True and report["meta_orp_audit"] == 1, report
    assert report["meta_recover_gen"] == 4 and report["meta_recover_ok"] is True, report
    assert report["leak_new"] is False and report["leak_old"] is False, report
    assert report["pub2_announcements"] == 1 and report["pub2_ann_text"] == "Name is required", report
    assert report["pub3_announcements"] == 1, report
    assert report["bad_missing_checked"] == 1 and report["bad_missing_range"] == 1, report
    assert report["bad_missing_value"] == 2, report
    assert report["bad_labelled"] == 1 and report["bad_described"] == 1, report
    assert report["bad_controls"] == 1 and report["bad_cycle"] == 2, report
    assert report["bad_checked_role"] == 1 and report["bad_error_no_msg"] == 1, report
    assert report["bad_range"] == 1, report
    assert report["bad_dup_meta"] == 1 and report["bad_orphan_meta"] == 1, report
    assert report["bad_modal"] == 1 and report["bad_hidden_focus"] == 1, report
    return report


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--compiler", default=ROOT / "build/sweat-stage2")
    parser.add_argument("--skip-aarch64", action="store_true")
    args = parser.parse_args()
    compiler = Path(args.compiler).resolve()
    assert compiler.is_file(), compiler

    with tempfile.TemporaryDirectory(prefix="sweat-ui-accessibility-") as tmp:
        check(compiler, Path(tmp), args.skip_aarch64)


def check(compiler, scratch, skip_aarch64):
    package = scratch / "acc-probe"
    (package / "src").mkdir(parents=True)
    (package / "sweat.json").write_text(json.dumps({
        "name": "acc_probe", "src": "src",
        "dependencies": {"sweat_ui": {"path": str(ROOT / "packages/sweat-ui")}}
    }))
    (package / "src/main.swt").write_text(CONSUMER)
    exe = scratch / "acc-probe-bin"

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
    print("UI_ACCESSIBILITY_TESTS_OK")


if __name__ == "__main__":
    main()
