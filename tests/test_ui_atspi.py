#!/usr/bin/env python3
"""Sweat UI AT-SPI2 tests (SWT-084): typed semantics -> real Linux AT-SPI2.

Builds three throwaway consumer packages against packages/sweat-ui:
  * a pure mapping probe (role codes, D-Bus address parsing, UTF-8
    character offsets) with no bus involved,
  * a provider binary (sweat_ui.atspi) serving a Settings window on the
    accessibility bus,
  * an independent client binary (sweat_ui.atspi_client, std.dbus only)
    in a separate process that discovers the app, reads its tree,
    toggles the switch, grabs focus, edits text, sets a slider value
    and hears the save announcement.

The live phase runs everything inside an isolated session: a private
XDG_RUNTIME_DIR (so at-spi-bus-launcher creates its bus socket there,
never under the user's real runtime dir) plus dbus-run-session for a
private session bus. The user's desktop session bus and a11y bus are
never contacted. The provider process is terminated afterwards and the
client must then report the app stale (connect failure or app gone).

A soft libatspi phase (skipped when PyGObject/Atspi is unavailable)
only asserts that the real registry reports one desktop child; it does
not assert name/role through libatspi's cache - see ATSPI.md for the
measured limitation there. Python standard library only (plus the
optional gi bindings for that phase).
"""

import argparse
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
from elf_checks import assert_zero_libc_pie  # noqa: E402

PURE_SRC = r'''module pure_probe.main
use std.io (println)
use sweat_ui.semantics (SemRole, role_from_name)
use sweat_ui.atspi_types (role_code, sem_role_atspi_name, parse_dbus_address, char_slice, char_count, object_path_for_key, key_from_object_path, bounded_range)
use sweat_ui.atspi (AtspiProvider)
use sweat_ui.atspi_client (AtspiClient, AtspiRef)
fn main() io {
  println("code={role_code(SemRole.button)} name={sem_role_atspi_name(SemRole.switch)} unk={sem_role_atspi_name(role_from_name(\"weird\"))}")
  let a = parse_dbus_address("unix:path=/run/user/1000/at-spi/bus,guid=abc")
  println("addr ok={a.ok} abs={a.abstract} val={a.value}")
  let b = parse_dbus_address("unix:abstract=/tmp/dbus-Xy,guid=abc")
  println("addr2 ok={b.ok} abs={b.abstract} val={b.value}")
  println("chars={char_count(\"héllo\")} slice={char_slice(\"héllo\", 1i32, 3i32)} path={object_path_for_key(42u32)} key={key_from_object_path(\"/org/a11y/atspi/accessible/42\")}")
  let r = bounded_range("hello world", 7i32, 1u32)
  println("word={r.0}..{r.1} {char_slice(\"hello world\", r.0, r.1)}")
  println("alert={role_code(SemRole.alert)} {sem_role_atspi_name(SemRole.alert)} status={role_code(SemRole.status)} {sem_role_atspi_name(SemRole.status)}")
  println("ATSPI_TYPES_OK")
  let _c = AtspiClient.registry_name()
  let _r = AtspiRef(bus: "x", path: "/y")
}
'''

PROVIDER_SRC = r'''module atspi_provider.main

use std.io (println)
use std.rt (exit)
use sweat_ui.color (Color)
use sweat_ui.element (Element, ElementStyle, ElementTree)
use sweat_ui.layout (Rect)
use sweat_ui.accessibility (
  AccessMeta, AccessPublisher, AK_FOCUS, AK_INVOKE, AK_SET_CHECKED, AK_SET_VALUE,
  AK_TOGGLE, LIVE_POLITE, resolve_request
)
use sweat_ui.atspi (AtspiProvider)

fn sty() -> ElementStyle {
  ElementStyle.new(Color.transparent(), Color.rgb(255u8, 255u8, 255u8))
}

fn el(key: U32, role: String, x: F64, y: F64, w: F64, h: F64, label: String) -> Element {
  Element.new(key, role, Rect.new(x, y, w, h), sty()).text(label)
}

fn make_tree(status: String) -> ElementTree {
  var tree = ElementTree.new()
  assert tree.push(el(10u32, "group", 0.0, 0.0, 480.0, 340.0, "Root"))
  assert tree.push(el(11u32, "dialog", 10.0, 10.0, 460.0, 320.0, "Sound Settings").child_of(10u32))
  assert tree.push(el(12u32, "switch", 20.0, 40.0, 120.0, 30.0, "Notifications").on_click(101u32).child_of(11u32))
  assert tree.push(el(13u32, "button", 20.0, 90.0, 120.0, 30.0, "Save").on_click(102u32).child_of(11u32))
  var editor = el(14u32, "textbox", 20.0, 140.0, 220.0, 30.0, "Device name").child_of(11u32)
  editor.focusable = true
  assert tree.push(editor)
  var slider = el(15u32, "slider", 20.0, 190.0, 200.0, 24.0, "Volume").child_of(11u32)
  slider.focusable = true
  assert tree.push(slider)
  assert tree.push(el(16u32, "status", 20.0, 230.0, 220.0, 20.0, status).child_of(11u32))
  var secret = el(17u32, "textbox", 20.0, 260.0, 220.0, 30.0, "Password").child_of(11u32)
  secret.focusable = true
  assert tree.push(secret)
  var disabled_btn = el(18u32, "button", 260.0, 90.0, 140.0, 30.0, "Disabled action").on_click(103u32).child_of(11u32)
  disabled_btn.disabled = true
  assert tree.push(disabled_btn)
  assert tree.push(el(19u32, "button", 20.0, 300.0, 160.0, 30.0, "Outside dialog").on_click(104u32).child_of(10u32))
  assert tree.push(el(20u32, "alert", 260.0, 40.0, 180.0, 24.0, "Update available").child_of(11u32))
  assert tree.push(el(21u32, "group", 0.0, 0.0, 50.0, 40.0, "Private").child_of(11u32))
  assert tree.push(el(22u32, "status", 0.0, 0.0, 40.0, 20.0, "Hidden " + status).child_of(21u32))
  assert tree.push(el(23u32, "button", 260.0, 190.0, 140.0, 30.0, "Make secret").on_click(105u32).child_of(11u32))
  tree
}

fn make_metas(checked: Bool, text: String, value: F64, slider_secret: Bool) -> List[AccessMeta] {
  var metas: List[AccessMeta] = List.empty()
  metas.push(AccessMeta.new(12u32).named("Notifications").with_description("Toggle notifications").with_checked(checked))
  metas.push(AccessMeta.new(14u32).with_text_value(text))
  var slider_meta = AccessMeta.new(15u32).named("Volume").with_number_value(value).with_range(0.0, 100.0, 1.0)
  if slider_secret { slider_meta = slider_meta.as_secret() }
  metas.push(slider_meta)
  metas.push(AccessMeta.new(16u32).with_live(LIVE_POLITE))
  metas.push(AccessMeta.new(17u32).named("Password").as_secret().with_text_value("hunter2-secret"))
  metas.push(AccessMeta.new(21u32).as_hidden())
  metas.push(AccessMeta.new(22u32).with_live(LIVE_POLITE))
  metas
}

fn main() io {
  var checked = false
  var text = "Device name"
  var value = 0.0
  var slider_secret = false
  var status = "idle"
  var focused = 0u32
  var publisher = AccessPublisher.new(77u32)
  var tree0 = make_tree(status)
  let metas0 = make_metas(checked, text, value, slider_secret)
  let pub0 = (inout publisher).publish(ref tree0, metas0, focused, 77u32, 11u32)
  assert pub0.ok
  for ann in pub0.announcements { if ann.key == 22u32 { assert ann.text == "" } }
  var snap0 = (inout publisher).snapshot()
  var invalid = snap0
  invalid.generation = 0u64
  match AtspiProvider.connect_access("Invalid", ref invalid) {
    .ok(_) { panic("reserved generation accepted") }
    .err(e) { assert e.code == 22 }
  }
  match AtspiProvider.connect_access("SweatSettings", ref snap0) {
    .ok(prov0) {
      var prov = prov0
      match prov.update_access(ref snap0) {
        .ok(_) {}
        .err(_) { panic("identical snapshot rejected") }
      }
      var changed0 = snap0
      changed0.nodes[0usize].name = "different"
      match prov.update_access(ref changed0) {
        .ok(_) { panic("changed snapshot reused generation") }
        .err(e) { assert e.code == 22 }
      }
      changed0.generation = 2u64
      changed0.nodes[0usize].key = 11u32
      match prov.update_access(ref changed0) {
        .ok(_) { panic("duplicate key accepted") }
        .err(e) { assert e.code == 22 }
      }
      let sem = snap0.to_semantic_snapshot()
      match prov.update_snapshot(ref sem) {
        .ok(_) { panic("legacy update discarded access metadata") }
        .err(e) { assert e.code == 22 }
      }
      assert prov.access_snap.generation == 1u64
      println("ATSPI_READY unique={prov.unique_name} addr={prov.bus_address} registered={prov.registered} gen={snap0.generation}")
      loop {
        match (inout prov).poll_once(200i32) {
          .ok(_) {}
          .err(e) {
            println("PROVIDER_ERR {e.message}")
            break
          }
        }
        let reqs = (inout prov).drain_requests()
        var changed = false
        var i = 0usize
        while i < reqs.len() {
          var req = reqs[i]
          println("REQ kind={req.kind} key={req.key} gen={req.generation}")
          var cur = (inout publisher).snapshot()
          let res = resolve_request(ref cur, ref req)
          if !res.ok {
            println("REQ_REJECTED {res.reject_name()}")
          } else if res.noop {
            println("REQ_NOOP")
          } else {
            changed = true
            if res.kind == AK_INVOKE {
              println("ACTION {res.action}")
              if res.action == 102u32 {
                if status == "saved" {
                  // Coalesce an intermediate publication. Even though the
                  // final tree is identical, old paths must be retired.
                  let interim = make_tree("saving")
                  let meta = make_metas(checked, text, value, slider_secret)
                  assert publisher.publish(ref interim, meta, focused, 77u32, 11u32).changed
                }
                status = "saved"
              }
              if res.action == 105u32 {
                slider_secret = true
              }
            }
            if res.kind == AK_TOGGLE {
              checked = res.checked_state == 2u32
            }
            if res.kind == AK_SET_CHECKED {
              checked = req.checked
            }
            if res.kind == AK_SET_VALUE && req.has_value_text && req.key == 14u32 {
              text = req.value_text
            }
            if res.kind == AK_SET_VALUE && req.has_value_num {
              value = req.value_num
            }
            if res.kind == AK_FOCUS {
              focused = req.key
            }
          }
          i += 1usize
        }
        if changed {
          var tree1 = make_tree(status)
          let metas1 = make_metas(checked, text, value, slider_secret)
          let pub1 = (inout publisher).publish(ref tree1, metas1, focused, 77u32, 11u32)
          if pub1.ok {
            var snap1 = (inout publisher).snapshot()
            match (inout prov).update_access(ref snap1) {
              .ok(_) {
                match prov.update_access(ref snap0) {
                  .ok(_) { panic("stale snapshot accepted") }
                  .err(e) { assert e.code == 22 }
                }
                println("PUBLISHED gen={snap1.generation}")
              }
              .err(e2) {
                println("UPDATE_ERR {e2.message}")
              }
            }
          } else {
            println("PUBLISH_REJECTED {pub1.code}")
          }
        }
        if prov.closed {
          break
        }
      }
      println("PROVIDER_DONE")
    }
    .err(e) {
      println("ATSPI_NO_BUS {e.message}")
      exit(2i32)
    }
  }
}
'''

CLIENT_SRC = r'''module atspi_client.main
use std.env (args)
use std.io (println)
use std.rt (exit, to_i32, to_usize)
use sweat_ui.atspi_client (AtspiClient, AtspiRef)
use sweat_ui.atspi_types (object_path_for_key)

fn find_child(inout cli: AtspiClient, bus: String, parent_path: String, wanted: String) io -> String {
  var found = ""
  match cli.get_children(bus, parent_path) {
    .ok(kids) {
      var i = 0usize
      while i < kids.len() {
        match cli.get_name(bus, kids[i].path) {
          .ok(nm) {
            if nm == wanted { found = kids[i].path }
          }
          .err(_) {}
        }
        i += 1usize
      }
    }
    .err(_) {}
  }
  found
}

fn main() io {
  let av = args()
  if av.len() < 3usize {
    println("CLIENT_USAGE addr mode")
    exit(64i32)
  }
  let addr = av[1usize]
  let mode = av[2usize]
  match AtspiClient.connect_address(addr) {
    .ok(cli0) {
      var cli = cli0
      if mode == "stale" {
        match cli.find_application("SweatSettings") {
          .ok(app) {
            match app {
              .some(r) {
                println("STALE_FAIL app_alive={r.bus}")
                exit(5i32)
              }
              .none { println("STALE_OK reason=app_gone") }
            }
          }
          .err(e) { println("STALE_OK reason=find_failed {e.message}") }
        }
        (inout cli).close()
        return
      }
      match (inout cli).add_event_matches() {
        .ok(_) {}
        .err(e) {
          println("CLIENT_MATCH_FAIL {e.message}")
          exit(6i32)
        }
      }
      match cli.find_application("SweatSettings") {
        .ok(app) {
          match app {
            .some(r) {
              println("APP bus={r.bus} path={r.path}")
              run_checks(inout cli, r)
            }
            .none {
              println("CLIENT_NO_APP")
              exit(4i32)
            }
          }
        }
        .err(e) {
          println("CLIENT_FIND_FAIL {e.message}")
          exit(4i32)
        }
      }
      (inout cli).close()
      println("CLIENT_DONE")
    }
    .err(e) {
      if mode == "stale" {
        println("STALE_OK reason=connect_failed {e.message}")
        return
      }
      println("CLIENT_CONNECT_FAIL {e.message}")
      exit(3i32)
    }
  }
}

fn run_checks(inout cli: AtspiClient, app: AtspiRef) io -> Unit {
  let bus = app.bus
  let root = app.path
  let role = cli.get_role(bus, root) else { println("FAIL_ROLE"); exit(10i32) }
  println("ROOT_ROLE {role}")
  let root_name = cli.get_name(bus, root) else { println("FAIL_NAME"); exit(10i32) }
  println("ROOT_NAME {root_name}")
  let root_kids = cli.get_children(bus, root) else { println("FAIL_KIDS"); exit(10i32) }
  println("ROOT_KIDS {root_kids.len()}")
  let dialog_path = find_child(inout cli, bus, root, "Root")
  println("GROUP_PATH {dialog_path}")
  let win_path = find_child(inout cli, bus, dialog_path, "Sound Settings")
  println("WINDOW_PATH {win_path}")
  let sw = find_child(inout cli, bus, win_path, "Notifications")
  let save = find_child(inout cli, bus, win_path, "Save")
  let editor = find_child(inout cli, bus, win_path, "Device name")
  let slider = find_child(inout cli, bus, win_path, "Volume")
  let status = find_child(inout cli, bus, win_path, "idle")
  let secret_path = find_child(inout cli, bus, win_path, "Password")
  let disabled_path = find_child(inout cli, bus, win_path, "Disabled action")
  let outside_path = find_child(inout cli, bus, "/org/a11y/atspi/accessible/10", "Outside dialog")
  let alert_path = find_child(inout cli, bus, win_path, "Update available")
  let secret_btn = find_child(inout cli, bus, win_path, "Make secret")
  println("SECRET_BTN_PATH {secret_btn}")
  println("SWITCH_PATH {sw}")
  println("SAVE_PATH {save}")
  println("EDITOR_PATH {editor}")
  println("SLIDER_PATH {slider}")
  println("STATUS_PATH {status}")
  println("SECRET_PATH {secret_path}")
  println("DISABLED_PATH {disabled_path}")
  println("OUTSIDE_PATH {outside_path}")
  println("ALERT_PATH {alert_path}")
  let status_role_name = cli.get_role_name(bus, status) else { println("FAIL_STATUSROLE"); exit(10i32) }
  println("STATUS_ROLE_NAME {status_role_name}")
  let alert_role = cli.get_role(bus, alert_path) else { println("FAIL_ALERTROLE"); exit(10i32) }
  println("ALERT_ROLE {alert_role}")
  let alert_role_name = cli.get_role_name(bus, alert_path) else { println("FAIL_ALERTNAME"); exit(10i32) }
  println("ALERT_ROLE_NAME {alert_role_name}")
  let sw_desc = cli.get_description(bus, sw) else { println("FAIL_SWDESC"); exit(10i32) }
  println("SWITCH_DESC {sw_desc}")
  let sw_role = cli.get_role(bus, sw) else { println("FAIL_SWROLE"); exit(10i32) }
  println("SWITCH_ROLE {sw_role}")
  let sw_name = cli.get_action_name(bus, sw, 0i32) else { println("FAIL_ACTNAME"); exit(10i32) }
  println("SWITCH_ACTION {sw_name}")
  let states0 = cli.get_state(bus, sw) else { println("FAIL_STATE0"); exit(10i32) }
  println("SWITCH_CHECKED0 {AtspiClient.state_has(states0, 4u32)}")
  let ext = cli.get_extents(bus, sw, 2u32) else { println("FAIL_EXT"); exit(10i32) }
  println("SWITCH_EXTENTS {ext.x} {ext.y} {ext.w} {ext.h}")
  let did = cli.do_action(bus, sw, 0i32) else { println("FAIL_DO"); exit(10i32) }
  println("SWITCH_DO {did}")
  let saw_state = cli.wait_event("StateChanged", 3000u64) else { false }
  println("SAW_STATE {saw_state} count={cli.count_events(\"StateChanged\")}")
  var checked1 = false
  var tries1 = 0i32
  while tries1 < 200i32 {
    match cli.get_state(bus, sw) {
      .ok(st1) {
        checked1 = AtspiClient.state_has(st1, 4u32)
        if checked1 {
          break
        }
      }
      .err(_) {}
    }
    tries1 += 1i32
  }
  println("SWITCH_CHECKED1 {checked1}")
  let grabbed = cli.grab_focus(bus, save) else { println("FAIL_GRAB"); exit(10i32) }
  println("SAVE_GRAB {grabbed}")
  let saw_focus = cli.wait_event("Focus", 3000u64) else { false }
  println("SAW_FOCUS {saw_focus}")
  var focused1 = false
  var tries2 = 0i32
  while tries2 < 200i32 {
    match cli.get_state(bus, save) {
      .ok(st2) {
        focused1 = AtspiClient.state_has(st2, 12u32)
        if focused1 {
          break
        }
      }
      .err(_) {}
    }
    tries2 += 1i32
  }
  println("SAVE_FOCUSED {focused1}")
  let text0 = cli.get_text(bus, editor, 0i32, -1i32) else { println("FAIL_TEXT0"); exit(10i32) }
  println("TEXT0 {text0}")
  let set_ok = cli.set_text_contents(bus, editor, "speakers") else { println("FAIL_SETTEXT"); exit(10i32) }
  println("SET_TEXT {set_ok}")
  var text1 = ""
  var tries3 = 0i32
  while tries3 < 200i32 {
    match cli.get_text(bus, editor, 0i32, -1i32) {
      .ok(t1) {
        text1 = t1
        if t1 == "speakers" {
          break
        }
      }
      .err(_) {}
    }
    tries3 += 1i32
  }
  println("TEXT1 {text1}")
  let cc = cli.get_character_count(bus, editor) else { println("FAIL_CC"); exit(10i32) }
  println("CHAR_COUNT {cc}")
  let ch = cli.get_character_at_offset(bus, editor, 0i32) else { println("FAIL_CH"); exit(10i32) }
  println("CHAR_AT0 {ch}")
  let word = cli.get_string_at_offset(bus, editor, 1i32, 1u32) else { println("FAIL_WORD"); exit(10i32) }
  println("WORD {word.0} {word.1} {word.2}")
  let ins_ok = cli.insert_text(bus, editor, 8i32, "!") else { println("FAIL_INS"); exit(10i32) }
  println("INSERT {ins_ok}")
  var text2 = ""
  var tries4 = 0i32
  while tries4 < 200i32 {
    match cli.get_text(bus, editor, 0i32, -1i32) {
      .ok(t2) {
        text2 = t2
        if t2 == "speakers!" {
          break
        }
      }
      .err(_) {}
    }
    tries4 += 1i32
  }
  println("TEXT2 {text2}")
  let caret_ok = cli.set_caret_offset(bus, editor, 3i32) else { println("FAIL_CARET"); exit(10i32) }
  println("CARET_SET {caret_ok}")
  let caret = cli.get_caret_offset(bus, editor) else { println("FAIL_CARET2"); exit(10i32) }
  println("CARET {caret}")
  let _sv = cli.set_current_value(bus, slider, 42.5) else { println("FAIL_SETVAL"); exit(10i32) }
  println("SET_VALUE done")
  var val = 0.0
  var tries5 = 0i32
  while tries5 < 200i32 {
    match cli.get_current_value(bus, slider) {
      .ok(v1) {
        val = v1
        if v1 == 42.5 {
          break
        }
      }
      .err(_) {}
    }
    tries5 += 1i32
  }
  println("VALUE {val}")
  let secret_btn_do = cli.do_action(bus, secret_btn, 0i32) else { false }
  println("SECRET_BTN_DO {secret_btn_do}")
  var secret_val = -1.0
  var tries6 = 0i32
  while tries6 < 200i32 {
    match cli.get_current_value(bus, slider) {
      .ok(v2) {
        secret_val = v2
        if v2 == 0.0 {
          break
        }
      }
      .err(_) {}
    }
    tries6 += 1i32
  }
  println("SECRET_VALUE {secret_val}")
  let secret_text = cli.get_text(bus, secret_path, 0i32, -1i32) else { println("FAIL_SECRET"); exit(10i32) }
  println("SECRET_TEXT [{secret_text}]")
  let secret_cc = cli.get_character_count(bus, secret_path) else { println("FAIL_SECRETCC"); exit(10i32) }
  println("SECRET_COUNT {secret_cc}")
  let secret_name = cli.get_name(bus, secret_path) else { println("FAIL_SECRETNAME"); exit(10i32) }
  println("SECRET_NAME {secret_name}")
  let disabled_do = cli.do_action(bus, disabled_path, 0i32) else { println("FAIL_DISABLED"); exit(10i32) }
  println("DISABLED_DO {disabled_do}")
  let disabled_grab = cli.grab_focus(bus, disabled_path) else { println("FAIL_DISGRAB"); exit(10i32) }
  println("DISABLED_GRAB {disabled_grab}")
  let outside_name = cli.get_name(bus, outside_path) else { println("FAIL_OUTSIDENAME"); exit(10i32) }
  println("OUTSIDE_NAME {outside_name}")
  let outside_do = cli.do_action(bus, outside_path, 0i32) else { println("FAIL_OUTSIDE"); exit(10i32) }
  println("OUTSIDE_DO {outside_do}")
  let save_do = cli.do_action(bus, save, 0i32) else { println("FAIL_SAVEDO"); exit(10i32) }
  println("SAVE_DO {save_do}")
  let saw_ann = cli.wait_event("Announcement", 5000u64) else { false }
  println("SAW_ANNOUNCE {saw_ann}")
  let status_name = cli.get_name(bus, status) else { println("FAIL_STATUS"); exit(10i32) }
  println("STATUS_NAME {status_name}")
  match cli.cache_items(bus) {
    .ok(items) {
      println("CACHE_COUNT {items.len()}")
      var i = 0usize
      while i < items.len() {
        println("CACHE_ITEM {items[i].name} role={items[i].role} idx={items[i].index_in_parent} kids={items[i].child_count}")
        if items[i].name == "Notifications" {
          println("CACHE_DESC {items[i].description}")
        }
        i += 1usize
      }
    }
    .err(e) { println("CACHE_FAIL {e.message}") }
  }
  match cli.get_role(bus, "/org/a11y/atspi/accessible/999999") {
    .ok(code) { println("STALE_UNKNOWN_FAIL code={code}") }
    .err(_) { println("STALE_UNKNOWN_OK") }
  }
  let again = cli.do_action(bus, save, 0i32) else panic("cannot repeat save")
  assert again
  let group2 = find_child(inout cli, bus, root, "Root")
  let win2 = find_child(inout cli, bus, group2, "Sound Settings")
  let fresh = find_child(inout cli, bus, win2, "Save")
  assert fresh != save && !fresh.is_empty()
  match cli.do_action(bus, save, 0i32) {
    .ok(_) { panic("accepted old path across generation gap") }
    .err(_) {}
  }
  let name = cli.get_name(bus, fresh) else panic("missing new save")
  assert name == "Save"
  println("GENERATION_GAP_OK")
  println("CLIENT_OK")
}
'''

def write_package(base, name, source):
    pkg = base / name
    (pkg / "src").mkdir(parents=True)
    (pkg / "sweat.json").write_text(json.dumps({
        "name": name.replace("-", "_"), "src": "src",
        "dependencies": {"sweat_ui": {"path": str(ROOT / "packages/sweat-ui")}},
        "lints": {"unused_must_use": "deny"},
    }))
    (pkg / "src/main.swt").write_text(source)
    return pkg


def run(command, cwd=None, timeout=120, env=None, expected=None):
    result = subprocess.run(command, cwd=cwd, capture_output=True,
                            text=True, timeout=timeout, env=env)
    if expected is not None:
        assert result.returncode == expected, result.stdout + result.stderr
    return result


def check_pure(compiler, scratch, skip_aarch64):
    pkg = write_package(scratch, "pure-probe", PURE_SRC)
    exe = scratch / "pure-probe-bin"
    run([str(compiler), "build", str(pkg), "--no-cache", "-o", str(exe)], expected=0)
    ok_pie, pie_err = assert_zero_libc_pie(str(exe))
    assert ok_pie, pie_err
    out = run([str(exe)], cwd=scratch, expected=0).stdout
    assert "code=43" in out and "name=toggle button" in out and "unk=weird" in out, out
    assert "addr ok=true abs=false val=/run/user/1000/at-spi/bus" in out, out
    assert "addr2 ok=true abs=true val=/tmp/dbus-Xy" in out, out
    assert "chars=5" in out and "key=42" in out, out
    assert "word=6..11 world" in out, out
    assert "alert=2 alert status=54 status bar" in out, out
    assert "ATSPI_TYPES_OK" in out, out
    print("pure mapping consumer passed")
    if not skip_aarch64 and os.uname().machine == "x86_64":
        qemu = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")
        if qemu:
            run([str(compiler), "build", str(pkg), "--no-cache", "--release",
                 "--target", "aarch64-linux", "-o", str(exe)], expected=0)
            out = run([qemu, str(exe)], cwd=scratch, expected=0).stdout
            assert "ATSPI_TYPES_OK" in out, out
            print("pure mapping AArch64 consumer passed under QEMU")
        else:
            print("SKIP pure AArch64 consumer: no qemu-aarch64")


def check_no_bus(prov_bin, scratch):
    env = dict(os.environ)
    env.pop("DBUS_SESSION_BUS_ADDRESS", None)
    env.pop("SWEAT_ATSPI_DEBUG", None)
    r = run([str(prov_bin)], cwd=scratch, timeout=20, env=env)
    assert r.returncode == 2 and "ATSPI_NO_BUS" in r.stdout and "not set" in r.stdout, (r.returncode, r.stdout, r.stderr)
    env2 = dict(env)
    env2["DBUS_SESSION_BUS_ADDRESS"] = "unix:path=" + str(scratch / "no-such-bus.sock")
    r2 = run([str(prov_bin)], cwd=scratch, timeout=20, env=env2)
    assert r2.returncode == 2 and "ATSPI_NO_BUS" in r2.stdout, (r2.returncode, r2.stdout, r2.stderr)
    print("missing-bus provider failures passed (app-level error, exit 2)")


def check_live(compiler, scratch):
    if not shutil.which("dbus-run-session"):
        print("SKIP live AT-SPI2: dbus-run-session not available")
        return
    launcher = Path("/usr/lib/at-spi-bus-launcher")
    service = Path("/usr/share/dbus-1/services/org.a11y.Bus.service")
    if not launcher.exists() and not service.exists():
        print("SKIP live AT-SPI2: at-spi-bus-launcher (org.a11y.Bus) not installed")
        return
    prov_pkg = write_package(scratch, "atspi-provider", PROVIDER_SRC)
    cli_pkg = write_package(scratch, "atspi-client", CLIENT_SRC)
    prov_bin = scratch / "atspi-provider-bin"
    cli_bin = scratch / "atspi-client-bin"
    run([str(compiler), "build", str(prov_pkg), "--no-cache", "-o", str(prov_bin)], expected=0)
    run([str(compiler), "build", str(cli_pkg), "--no-cache", "-o", str(cli_bin)], expected=0)
    for exe in (prov_bin, cli_bin):
        ok_pie, pie_err = assert_zero_libc_pie(str(exe))
        assert ok_pie, pie_err
    print("provider and independent client built (zero-libc PIE)")

    check_no_bus(prov_bin, scratch)

    rt = scratch / "rt"
    rt.mkdir()
    os.chmod(rt, 0o700)
    sess_file = scratch / "session.addr"
    log_path = scratch / "provider.log"
    env = dict(os.environ)
    env["XDG_RUNTIME_DIR"] = str(rt)
    env.pop("DBUS_SESSION_BUS_ADDRESS", None)
    env.pop("SWEAT_ATSPI_DEBUG", None)
    proc = None
    try:
        with open(log_path, "wb") as log:
            proc = subprocess.Popen(
                ["dbus-run-session", "--", "sh", "-c",
                 'printf %s "$DBUS_SESSION_BUS_ADDRESS" > "$1"; exec "$2"',
                 "sh", str(sess_file), str(prov_bin)],
                stdout=log, stderr=subprocess.STDOUT, env=env,
                start_new_session=True)
            addr = None
            unique = None
            registered = None
            deadline = time.time() + 30
            while time.time() < deadline:
                if proc.poll() is not None:
                    break
                try:
                    txt = log_path.read_text(errors="replace")
                except OSError:
                    txt = ""
                m = re.search(r"ATSPI_READY unique=(\S+) addr=(\S+) registered=(\S+)", txt)
                if m:
                    unique, addr, registered = m.group(1), m.group(2), m.group(3)
                    break
                time.sleep(0.1)
            assert addr, log_path.read_text(errors="replace") if log_path.exists() else "no provider log"
            # The a11y bus socket must live under our private runtime dir,
            # proving the user's a11y bus was never involved.
            assert str(rt) in addr, addr
            print(f"provider ready unique={unique} registered={registered} addr={addr}")
            assert registered == "true", "provider did not Embed-register with the registry"

            client = run([str(cli_bin), addr, "live"], timeout=60, env=env)
            out = client.stdout + client.stderr
            if client.returncode != 0:
                raise AssertionError("independent client failed:\n" + out + "\nprovider log:\n" + log_path.read_text(errors="replace"))
            for needle in [
                f"APP bus={unique} path=/org/a11y/atspi/accessible/root",
                "ROOT_ROLE 75",
                "ROOT_NAME SweatSettings",
                "ROOT_KIDS 1",
                "SWITCH_ROLE 62",
                "SWITCH_ACTION click",
                "SWITCH_CHECKED0 false",
                "SWITCH_EXTENTS 20 40 120 30",
                "SWITCH_DO true",
                "SAW_STATE true",
                "SWITCH_CHECKED1 true",
                "SAVE_GRAB true",
                "SAW_FOCUS true",
                "SAVE_FOCUSED true",
                "TEXT0 Device name",
                "SET_TEXT true",
                "TEXT1 speakers",
                "CHAR_COUNT 8",
                "CHAR_AT0 115",
                "WORD speakers 0 8",
                "INSERT true",
                "TEXT2 speakers!",
                "CARET_SET true",
                "CARET 3",
                "VALUE 42.500000",
                "SECRET_BTN_DO true",
                "SECRET_VALUE 0.000000",
                "SAVE_DO true",
                "SAW_ANNOUNCE true",
                "STATUS_NAME saved",
                "CACHE_COUNT 13",
                "CACHE_DESC Toggle notifications",
                "SECRET_TEXT []",
                "SECRET_COUNT 0",
                "SECRET_NAME Password",
                "DISABLED_DO false",
                "DISABLED_GRAB false",
                "OUTSIDE_NAME Outside dialog",
                "OUTSIDE_DO false",
                "ALERT_ROLE 2",
                "ALERT_ROLE_NAME alert",
                "STATUS_ROLE_NAME status bar",
                "SWITCH_DESC Toggle notifications",
                "CACHE_ITEM SweatSettings role=75",
                "CACHE_ITEM Notifications role=62",
                "CACHE_ITEM Volume role=51",
                "STALE_UNKNOWN_OK",
                "GENERATION_GAP_OK",
                "CLIENT_OK",
            ]:
                assert needle in out, f"missing {needle!r} in client output:\n{out}"
            print("independent D-Bus client live checks passed")

            check_libatspi(scratch, sess_file, rt)

            time.sleep(0.5)
            prov_log = log_path.read_text(errors="replace")
            assert "REQ kind=4 key=12 gen=1" in prov_log, prov_log
            assert "REQ kind=2 key=13 gen=2" in prov_log, prov_log
            assert "REQ kind=8 key=14 gen=3" in prov_log, prov_log
            assert "ACTION 102" in prov_log, prov_log
            assert "ACTION 105" in prov_log, prov_log
            assert "PUBLISHED gen=8" in prov_log, prov_log
            assert "PUBLISHED gen=10" in prov_log, prov_log
            assert prov_log.count("ACTION 102\n") == 2, prov_log
            print("generation-checked requests routed through gen 8; old paths rejected across gap to gen 10")
    finally:
        if proc is not None and proc.poll() is None:
            try:
                os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
            except (ProcessLookupError, PermissionError):
                pass
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
                except (ProcessLookupError, PermissionError):
                    pass
                proc.wait(timeout=5)
        elif proc is not None:
            proc.wait()

    time.sleep(1)
    stale = run([str(cli_bin), addr, "stale"], timeout=30)
    assert "STALE_OK" in stale.stdout + stale.stderr, stale.stdout + stale.stderr
    assert "STALE_FAIL" not in stale.stdout, stale.stdout
    print("stale-object check passed after provider removal:", stale.stdout.strip())


LIBATSPI_SRC = r'''
import gi, time
gi.require_version("Atspi", "2.0")
gi.require_version("Gio", "2.0")
from gi.repository import Atspi, GLib
print("init", Atspi.init(), flush=True)
desktop = Atspi.get_desktop(0)
ctx = GLib.MainContext.default()
end = time.time() + 3
while time.time() < end:
    while ctx.pending():
        ctx.iteration(False)
    time.sleep(0.02)
print("DESKTOP_CHILDREN", desktop.get_child_count(), flush=True)
'''


def check_libatspi(scratch, sess_file, rt):
    """Soft phase: real libatspi must see the registered desktop child.
    Name/role through libatspi's cache are deliberately not asserted:
    in this environment registryd's aggregated cache returns empty and
    libatspi's direct GetItems fetch is dropped pre-Hello by the bus
    daemon (see ATSPI.md). The Sweat and Gio clients cover the tree."""
    script = scratch / "libatspi_probe.py"
    script.write_text(LIBATSPI_SRC)
    sess = sess_file.read_text().strip() if sess_file.exists() else ""
    if not sess:
        print("SKIP libatspi phase: no session bus address captured")
        return
    env = dict(os.environ)
    env["XDG_RUNTIME_DIR"] = str(rt)
    env["DBUS_SESSION_BUS_ADDRESS"] = sess
    try:
        r = subprocess.run(["python3", str(script)], capture_output=True,
                           text=True, timeout=30, env=env)
    except (OSError, subprocess.TimeoutExpired) as e:
        print(f"SKIP libatspi phase: {e}")
        return
    out = r.stdout + r.stderr
    if "DESKTOP_CHILDREN" not in out:
        print("SKIP libatspi phase: Atspi unavailable or init failed")
        print(out[:1000])
        return
    assert "DESKTOP_CHILDREN 1" in out, out
    print("libatspi registry phase passed (desktop reports the registered app)")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--compiler", default=ROOT / "build/sweat-stage2")
    parser.add_argument("--skip-aarch64", action="store_true")
    args = parser.parse_args()
    compiler = Path(args.compiler).resolve()
    assert compiler.is_file(), compiler
    with tempfile.TemporaryDirectory(prefix="sweat-ui-atspi-") as tmp:
        scratch = Path(tmp)
        check_pure(compiler, scratch, args.skip_aarch64)
        check_live(compiler, scratch)
    print("UI_ATSPI_TESTS_OK")


if __name__ == "__main__":
    main()
