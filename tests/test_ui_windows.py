#!/usr/bin/env python3
"""Executed tests for multiple independent windows (sweat_ui.windows, SWT-089).

Builds a separate consumer package that depends on packages/sweat-ui from
a temporary directory, runs it natively and, when QEMU is available,
cross-compiled for AArch64. Python standard library only.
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
module windows_consumer.main

use std.env (args)
use std.io (println)
use sweat_ui.color (Color, Theme)
use sweat_ui.element (Element, ElementStyle, ElementTree)
use sweat_ui.layout (Rect)
use sweat_ui.runner (Cmds, RunnerConfig, Update)
use sweat_ui.windows (CloseOutcome, ClosePolicy, FullscreenResponse, WindowHandle, WindowSpec, Windows,
  advance_window, deliver_service, pump_all, pump_window)

pub struct Model {
  pub count: Int
  pub checked: Bool
  pub label: String
}

pub enum Msg {
  inc
  toggle
  begin
  alarm
  search
  save
  quit_now
}

fn cfg() -> RunnerConfig { RunnerConfig.new(256usize, 1024usize, 1024usize, 0usize, 0u64) }

fn view(model: Model) -> ElementTree {
  var tree = ElementTree.new()
  let primary = ElementStyle.new(Color.rgb(20u8, 100u8, 220u8), Color.rgb(255u8, 255u8, 255u8))
  let plain = ElementStyle.new(Color.transparent(), Color.rgb(220u8, 220u8, 220u8))
  assert tree.push(Element.new(7u32, "button", Rect.new(36.0, 68.0, 170.0, 40.0), primary).text("INC {model.count}").on_click(1u32))
  assert tree.push(Element.new(8u32, "button", Rect.new(224.0, 68.0, 170.0, 40.0), plain).text(model.label).on_click(2u32))
  tree
}

fn update(model: Model, msg: Msg, cmds: Cmds[Msg]) -> Update[Model, Msg] {
  var m = model
  var c = cmds
  match msg {
    .inc { m.count += 1 }
    .toggle { m.checked = !m.checked }
    .begin { c.after(1usize, 50u64, Msg.alarm) }
    .alarm { m.count += 10 }
    .search { c.start(0usize, Msg.search) }
    .save { m.checked = true }
    .quit_now { c.request_quit() }
  }
  Update(model: m, cmds: c)
}

fn on_action(action: U32) -> Option[Msg] {
  if action == 1u32 { return Option.some(Msg.inc) }
  if action == 2u32 { return Option.some(Msg.toggle) }
  Option.none
}

fn host_grant(want: Bool) -> FullscreenResponse { FullscreenResponse.granted }
fn host_deny(want: Bool) -> FullscreenResponse { FullscreenResponse.denied }
fn host_defer(want: Bool) -> FullscreenResponse { FullscreenResponse.deferred }

fn count_of(inout wins: Windows[Model, Msg], ref h: WindowHandle) -> Int {
  let m = wins.model_of(h) else { return -999 }
  m.count
}

fn checked_of(inout wins: Windows[Model, Msg], ref h: WindowHandle) -> Bool {
  let m = wins.model_of(h) else { return false }
  m.checked
}

fn outcome_code(o: CloseOutcome) -> Int {
  var code = 0
  match o {
    .closed { code = 1 }
    .vetoed { code = 2 }
    .ignored { code = 3 }
    .stale { code = 4 }
  }
  code
}

fn main() io {
  let argv = args()
  var mode = "main"
  if argv.len() > 1usize { mode = argv[1usize] }
  if mode == "capacity" {
    var wins: Windows[Model, Msg] = Windows.new(1usize, 1usize, 2usize)
    let a = wins.open_window(WindowSpec.new("cap-a", 200i32, 100i32, Theme.dark()), Model(count: 0, checked: false, label: "a"), cfg()) else panic("open a")
    assert wins.open_window(WindowSpec.new("cap-b", 200i32, 100i32, Theme.dark()), Model(count: 0, checked: false, label: "b"), cfg()).is_none()
    assert wins.live_count() == 1usize
    assert wins.force_close(a)
    assert !wins.is_live(a)
    let b = wins.open_window(WindowSpec.new("cap-b", 200i32, 100i32, Theme.dark()), Model(count: 5, checked: false, label: "b"), cfg()) else panic("reopen b")
    assert wins.is_live(b) && !wins.is_live(a)
    assert count_of(inout wins, b) == 5
    var other: Windows[Model, Msg] = Windows.new(1usize, 1usize, 2usize)
    let o = other.open_window(WindowSpec.new("cap-o", 200i32, 100i32, Theme.dark()), Model(count: 0, checked: false, label: "o"), cfg()) else panic("open other")
    assert !wins.is_live(o) && !other.is_live(b)
    assert !wins.send(o, Msg.inc) && !other.send(b, Msg.inc)
    assert other.close_all() == 1usize
    assert wins.close_all() == 1usize
    assert wins.live_count() == 0usize && wins.is_shutdown()
    assert wins.close_all() == 0usize
    assert wins.open_window(WindowSpec.new("late", 200i32, 100i32, Theme.dark()), Model(count: 0, checked: false, label: "x"), cfg()).is_none()
    println("capacity=1")
    println("closed=all")
  } else if mode == "open-fail" {
    var wins: Windows[Model, Msg] = Windows.new(2usize, 2usize, 2usize)
    assert wins.open_window(WindowSpec.new("huge", 9000i32, 100i32, Theme.dark()), Model(count: 0, checked: false, label: "h"), cfg()).is_none()
    assert wins.open_window(WindowSpec.scaled("bigphys", 3000i32, 100i32, Theme.dark(), 400u32, ClosePolicy.immediate), Model(count: 0, checked: false, label: "h"), cfg()).is_none()
    assert wins.open_window(WindowSpec.scaled("badscale", 200i32, 100i32, Theme.dark(), 10u32, ClosePolicy.immediate), Model(count: 0, checked: false, label: "h"), cfg()).is_none()
    assert wins.live_count() == 0usize
    let a = wins.open_window(WindowSpec.new("ok", 200i32, 100i32, Theme.dark()), Model(count: 3, checked: false, label: "ok"), cfg()) else panic("open ok")
    assert wins.live_count() == 1usize && count_of(inout wins, a) == 3
    assert wins.close_all() == 1usize
    println("openfail=clean")
  } else if mode == "quit" {
    var wins: Windows[Model, Msg] = Windows.new(2usize, 4usize, 4usize)
    let a = wins.open_window(WindowSpec.new("qa", 200i32, 100i32, Theme.dark()), Model(count: 0, checked: false, label: "a"), cfg()) else panic("open a")
    let b = wins.open_window(WindowSpec.new("qb", 200i32, 100i32, Theme.dark()), Model(count: 0, checked: false, label: "b"), cfg()) else panic("open b")
    assert wins.send(a, Msg.quit_now)
    assert wins.send(b, Msg.inc)
    let presented = pump_all(inout wins, 0u64, 0usize, view, update, on_action)
    assert presented == 1usize
    assert !wins.is_live(a) && wins.is_live(b)
    assert wins.live_count() == 1usize
    assert count_of(inout wins, b) == 1
    assert wins.close_all() == 1usize
    println("quit-isolated=true")
    println("presented={presented}")
  } else {
    var wins: Windows[Model, Msg] = Windows.new(4usize, 2usize, 4usize)
    let a = wins.open_window(WindowSpec.scaled("A", 200i32, 100i32, Theme.dark(), 150u32, ClosePolicy.immediate), Model(count: 0, checked: false, label: "a"), cfg()) else panic("open a")
    let b = wins.open_window(WindowSpec.new("B", 200i32, 100i32, Theme.dark()), Model(count: 0, checked: false, label: "b"), cfg()) else panic("open b")
    assert wins.live_count() == 2usize && wins.capacity() == 4usize
    assert wins.is_active(b) && !wins.is_active(a)

    /* Independent scale + logical/physical size. */
    let a_scale = wins.scale_pct(a) else panic("a scale")
    let a_phys = wins.physical_size(a) else panic("a phys")
    let b_phys = wins.physical_size(b) else panic("b phys")
    assert a_scale == 150u32 && a_phys.width == 300i32 && a_phys.height == 150i32
    assert b_phys.width == 200i32 && b_phys.height == 100i32
    assert !wins.set_scale(a, 49u32)
    let a_scale2 = wins.scale_pct(a) else panic("a scale2")
    assert a_scale2 == 150u32
    assert wins.set_scale(b, 200u32)
    let b_phys2 = wins.physical_size(b) else panic("b phys2")
    let a_phys2 = wins.physical_size(a) else panic("a phys2")
    assert b_phys2.width == 400i32 && a_phys2.width == 300i32
    assert wins.resize(a, 100i32, 50i32)
    let a_log = wins.logical_size(a) else panic("a logical")
    let a_phys3 = wins.physical_size(a) else panic("a phys3")
    let b_log = wins.logical_size(b) else panic("b logical")
    assert a_log.width == 100i32 && a_log.height == 50i32 && a_phys3.width == 150i32 && a_phys3.height == 75i32
    assert b_log.width == 200i32 && b_log.height == 100i32
    assert !wins.resize(a, 9000i32, 10i32)
    let a_log2 = wins.logical_size(a) else panic("a logical2")
    assert a_log2.width == 100i32 && a_log2.height == 50i32

    /* Bounded independent queues. */
    assert wins.send(a, Msg.inc)
    assert wins.send(a, Msg.inc)
    assert !wins.send(a, Msg.inc)
    let a_dropped = wins.dropped_sends(a) else panic("a dropped")
    assert a_dropped == 1usize
    assert wins.send(b, Msg.inc)
    assert pump_window(inout wins, a, 0u64, 1usize, view, update, on_action)
    assert count_of(inout wins, a) == 1
    let a_queued = wins.queued(a) else panic("a queued")
    let b_queued = wins.queued(b) else panic("b queued")
    assert a_queued == 1usize && b_queued == 1usize
    assert pump_all(inout wins, 0u64, 0usize, view, update, on_action) == 2usize
    assert count_of(inout wins, a) == 2 && count_of(inout wins, b) == 1

    /* Identical local key 7, independent key focus. */
    assert wins.set_focus_key(a, 7u32) && wins.set_focus_key(b, 7u32)
    assert pump_window(inout wins, a, 0u64, 0usize, view, update, on_action)
    assert pump_window(inout wins, b, 0u64, 0usize, view, update, on_action)
    let a_focus = wins.focused_key(a) else panic("a focus")
    let b_focus = wins.focused_key(b) else panic("b focus")
    assert a_focus == 7u32 && b_focus == 7u32
    assert wins.focus_window(a) && wins.is_active(a)
    let b_focus2 = wins.focused_key(b) else panic("b focus2")
    assert b_focus2 == 7u32
    assert wins.set_focus_key(b, 0u32)
    assert pump_window(inout wins, b, 0u64, 0usize, view, update, on_action)
    let a_focus2 = wins.focused_key(a) else panic("a focus2")
    let b_focus3 = wins.focused_key(b) else panic("b focus3")
    assert a_focus2 == 7u32 && b_focus3 == 0u32

    /* Independent clocks: each window's 50ms alarm fires on its own clock. */
    assert wins.send(a, Msg.begin) && wins.send(b, Msg.begin)
    assert pump_window(inout wins, a, 0u64, 0usize, view, update, on_action)
    assert pump_window(inout wins, b, 0u64, 0usize, view, update, on_action)
    assert advance_window(inout wins, a, 50u64, update)
    assert count_of(inout wins, a) == 12 && count_of(inout wins, b) == 1
    assert pump_window(inout wins, b, 49u64, 0usize, view, update, on_action)
    assert count_of(inout wins, b) == 1
    assert pump_window(inout wins, b, 50u64, 0usize, view, update, on_action)
    assert count_of(inout wins, b) == 11

    /* Services complete/dispatch only on the owning window. */
    assert wins.send(a, Msg.search)
    assert pump_window(inout wins, a, 50u64, 0usize, view, update, on_action)
    let call_a = wins.claim_service(a, 0usize) else panic("claim a")
    assert wins.claim_service(a, 0usize).is_none()
    assert wins.service_active(a, call_a)
    assert !deliver_service(inout wins, b, call_a, Msg.toggle, update)
    assert !checked_of(inout wins, b)
    let done_a = wins.complete_service(a, call_a, Msg.toggle) else panic("complete a")
    assert wins.complete_service(a, call_a, Msg.toggle).is_none()
    assert !checked_of(inout wins, a)
    assert wins.send(a, done_a)
    assert pump_window(inout wins, a, 50u64, 0usize, view, update, on_action)
    assert checked_of(inout wins, a)
    assert wins.send(a, Msg.search)
    assert pump_window(inout wins, a, 50u64, 0usize, view, update, on_action)
    let call_cancel = wins.claim_service(a, 0usize) else panic("claim cancel")
    assert wins.cancel_work(a, 0usize)
    assert !wins.service_active(a, call_cancel)
    assert wins.complete_service(a, call_cancel, Msg.toggle).is_none()
    assert wins.send(b, Msg.search)
    assert pump_window(inout wins, b, 50u64, 0usize, view, update, on_action)
    let call_b = wins.claim_service(b, 0usize) else panic("claim b")
    assert wins.service_active(b, call_b)
    assert deliver_service(inout wins, b, call_b, Msg.inc, update)
    assert !deliver_service(inout wins, b, call_b, Msg.inc, update)
    assert count_of(inout wins, b) == 12 && count_of(inout wins, a) == 12

    /* Fullscreen: request is not actual; only the host response is. */
    assert wins.request_fullscreen(a, true)
    let fs_a_req = wins.fullscreen_state(a) else panic("fs a req")
    assert fs_a_req.requested && !fs_a_req.actual && fs_a_req.pending
    let req = wins.next_host_request() else panic("host request")
    assert req.want_fullscreen
    assert wins.apply_fullscreen_response(req.handle, FullscreenResponse.granted)
    let fs_a_up = wins.fullscreen_state(a) else panic("fs a up")
    assert fs_a_up.actual && !fs_a_up.pending && fs_a_up.is_fullscreen()
    assert !wins.apply_fullscreen_response(a, FullscreenResponse.granted)
    assert wins.request_fullscreen(a, false)
    let fs_a_exit_req = wins.fullscreen_state(a) else panic("fs a exit req")
    assert !fs_a_exit_req.requested && fs_a_exit_req.actual && fs_a_exit_req.pending
    assert wins.apply_fullscreen_response(a, FullscreenResponse.denied)
    let fs_a_still = wins.fullscreen_state(a) else panic("fs a still")
    assert fs_a_still.actual && !fs_a_still.pending
    assert wins.request_fullscreen_via(b, true, host_grant)
    let fs_b_grant = wins.fullscreen_state(b) else panic("fs b grant")
    assert fs_b_grant.requested && fs_b_grant.actual && !fs_b_grant.pending
    assert wins.request_fullscreen_via(b, false, host_deny)
    let fs_b_deny = wins.fullscreen_state(b) else panic("fs b deny")
    assert !fs_b_deny.requested && fs_b_deny.actual && !fs_b_deny.pending
    assert wins.request_fullscreen_via(b, false, host_defer)
    let fs_b_defer = wins.fullscreen_state(b) else panic("fs b defer")
    assert !fs_b_defer.requested && fs_b_defer.actual && fs_b_defer.pending
    assert wins.apply_fullscreen_response(b, FullscreenResponse.granted)
    let fs_b_done = wins.fullscreen_state(b) else panic("fs b done")
    assert !fs_b_done.actual && !fs_b_done.pending

    /* Close policies: confirm vetoes, ignore ignores, force overrides. */
    let c = wins.open_window(WindowSpec.scaled("C", 200i32, 100i32, Theme.dark(), 100u32, ClosePolicy.confirm), Model(count: 0, checked: false, label: "c"), cfg()) else panic("open c")
    let c_out1 = wins.request_close(c)
    assert outcome_code(c_out1) == 2 && wins.is_live(c)
    let c_pending = wins.close_pending(c) else panic("c pending")
    assert c_pending
    assert wins.send(c, Msg.save)
    assert pump_window(inout wins, c, 0u64, 0usize, view, update, on_action)
    assert checked_of(inout wins, c)
    assert wins.cancel_close(c)
    let c_pending2 = wins.close_pending(c) else panic("c pending2")
    assert !c_pending2
    let c_out2 = wins.request_close(c)
    assert outcome_code(c_out2) == 2
    assert wins.confirm_close(c)
    assert !wins.is_live(c) && !wins.send(c, Msg.inc)
    let c_out3 = wins.request_close(c)
    assert outcome_code(c_out3) == 4
    let d = wins.open_window(WindowSpec.scaled("D", 200i32, 100i32, Theme.dark(), 100u32, ClosePolicy.ignore), Model(count: 0, checked: false, label: "d"), cfg()) else panic("open d")
    let d_out1 = wins.request_close(d)
    assert outcome_code(d_out1) == 3 && wins.is_live(d)
    let d_out2 = wins.request_close(d)
    assert outcome_code(d_out2) == 3
    let d_ignored = wins.ignored_close_count(d) else panic("d ignored")
    assert d_ignored == 2usize
    assert wins.set_close_policy(d, ClosePolicy.immediate)
    let d_out3 = wins.request_close(d)
    assert outcome_code(d_out3) == 1 && !wins.is_live(d)

    /* Close A with pending timer + claimed service, reopen it, and prove
       every old handle/ticket/response is rejected while B continues. */
    assert wins.send(a, Msg.begin)
    assert pump_window(inout wins, a, 50u64, 0usize, view, update, on_action)
    assert wins.send(a, Msg.search)
    assert pump_window(inout wins, a, 50u64, 0usize, view, update, on_action)
    let pending_a = wins.work_pending(a) else panic("pending a")
    assert pending_a == 2usize
    let call_old = wins.claim_service(a, 0usize) else panic("claim old")
    assert wins.focus_window(a)
    assert wins.force_close(a)
    assert !wins.is_live(a) && wins.is_live(b)
    assert wins.active_handle().is_none()
    assert !wins.send(a, Msg.inc)
    assert wins.queued(a).is_none()
    assert !advance_window(inout wins, a, 200u64, update)
    assert !pump_window(inout wins, a, 200u64, 0usize, view, update, on_action)
    assert wins.complete_service(b, call_old, Msg.toggle).is_none()
    assert !wins.apply_fullscreen_response(a, FullscreenResponse.granted)
    assert wins.send(b, Msg.inc)
    assert pump_window(inout wins, b, 50u64, 0usize, view, update, on_action)
    assert count_of(inout wins, b) == 13

    let a2 = wins.open_window(WindowSpec.scaled("A2", 200i32, 100i32, Theme.dark(), 150u32, ClosePolicy.immediate), Model(count: 0, checked: false, label: "a2"), cfg()) else panic("reopen a")
    assert !wins.is_live(a) && wins.is_live(a2)
    let a2_queued = wins.queued(a2) else panic("a2 queued")
    assert a2_queued == 0usize
    assert wins.complete_service(a2, call_old, Msg.toggle).is_none()
    assert !deliver_service(inout wins, a2, call_old, Msg.inc, update)
    assert count_of(inout wins, a2) == 0 && !checked_of(inout wins, a2)
    assert !wins.apply_fullscreen_response(a, FullscreenResponse.granted)
    let fs_a2 = wins.fullscreen_state(a2) else panic("fs a2")
    assert !fs_a2.actual && !fs_a2.pending
    assert !wins.send(a, Msg.inc)
    let a2_queued2 = wins.queued(a2) else panic("a2 queued2")
    assert a2_queued2 == 0usize
    assert wins.send(a2, Msg.inc)
    assert pump_window(inout wins, a2, 0u64, 0usize, view, update, on_action)
    assert count_of(inout wins, a2) == 1
    assert wins.send(b, Msg.inc)
    assert pump_window(inout wins, b, 50u64, 0usize, view, update, on_action)
    assert count_of(inout wins, b) == 14
    assert pump_all(inout wins, 100u64, 0usize, view, update, on_action) == 2usize

    let a2_count = count_of(inout wins, a2)
    let b_count = count_of(inout wins, b)
    let a2_checked = checked_of(inout wins, a2)
    let live = wins.live_count()
    println("a2count={a2_count}")
    println("acount={a2_count}")
    println("bcount={b_count}")
    println("achecked={a2_checked}")
    println("live={live}")
    println("closed={wins.close_all()}")
    println("liveafter={wins.live_count()}")
    println("closedagain={wins.close_all()}")
  }
}

test "windows close_all releases owned windows" {
  var wins: Windows[Model, Msg] = Windows.new(2usize, 2usize, 2usize)
  let a = wins.open_window(WindowSpec.new("t-a", 200i32, 100i32, Theme.dark()), Model(count: 0, checked: false, label: "a"), cfg()) else panic("open a")
  let b = wins.open_window(WindowSpec.new("t-b", 200i32, 100i32, Theme.dark()), Model(count: 0, checked: false, label: "b"), cfg()) else panic("open b")
  assert wins.send(a, Msg.inc) && wins.is_live(b)
  assert pump_window(inout wins, a, 0u64, 0usize, view, update, on_action)
  assert count_of(inout wins, a) == 1
  assert wins.close_all() == 2usize
  assert wins.live_count() == 0usize
  assert wins.close_all() == 0usize
}
'''

# The reducer performs Announce, but main neither handles it nor declares
# it: the effect-polymorphic pump must reject this program with E0801.
NEGATIVE = r'''
module windows_negative.main

use std.io (println)
use sweat_ui.color (Theme)
use sweat_ui.element (ElementTree)
use sweat_ui.runner (Cmds, RunnerConfig, Update)
use sweat_ui.windows (WindowSpec, Windows, pump_window)

pub effect Announce {
  fn say(msg: String) -> Unit
}

pub struct Model {
  pub count: Int
}

pub enum Msg {
  inc
}

fn view(model: Model) -> ElementTree { ElementTree.new() }

fn update(model: Model, msg: Msg, cmds: Cmds[Msg]) Announce -> Update[Model, Msg] {
  var m = model
  m.count += 1
  perform Announce.say("inc")
  Update(model: m, cmds: cmds)
}

fn on_action(action: U32) -> Option[Msg] { Option.none }

fn main() io {
  var wins: Windows[Model, Msg] = Windows.new(1usize, 2usize, 2usize)
  let a = wins.open_window(WindowSpec.new("neg", 200i32, 100i32, Theme.dark()), Model(count: 0), RunnerConfig.for_tests(4usize, 16usize)) else panic("open")
  let _ = pump_window(inout wins, a, 0u64, 0usize, view, update, on_action)
  println("{wins.live_count()}")
}
'''


def run(command, cwd=ROOT, timeout=120, expected=0):
    result = subprocess.run(
        [str(x) for x in command], cwd=cwd, capture_output=True,
        text=True, timeout=timeout,
    )
    assert result.returncode == expected, (
        f"command {command} exited {result.returncode}\n{result.stdout}\n{result.stderr}")
    return result.stdout + result.stderr


def parse_report(output):
    fields = {}
    for line in output.splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            fields[key] = value
    return fields


def write_package(scratch, name, source):
    package = scratch / name
    (package / "src").mkdir(parents=True, exist_ok=True)
    (package / "sweat.json").write_text(json.dumps({
        "name": name.replace("-", "_"), "src": "src",
        "dependencies": {"sweat_ui": {"path": str(ROOT / "packages/sweat-ui")}},
    }))
    (package / "src/main.swt").write_text(source)
    return package


def exercise(binary, prefix=()):
    main = parse_report(run([*prefix, binary, "main"]))
    assert main["a2count"] == "1" and main["acount"] == "1", main
    assert main["bcount"] == "14", main
    assert main["achecked"] == "false", main
    assert main["live"] == "2" and main["closed"] == "2", main
    assert main["liveafter"] == "0" and main["closedagain"] == "0", main
    # Deterministic: replaying the same scenario yields identical output.
    assert parse_report(run([*prefix, binary, "main"])) == main

    cap = parse_report(run([*prefix, binary, "capacity"]))
    assert cap["capacity"] == "1" and cap["closed"] == "all", cap

    bad = parse_report(run([*prefix, binary, "open-fail"]))
    assert bad["openfail"] == "clean", bad

    quit = parse_report(run([*prefix, binary, "quit"]))
    assert quit["quit-isolated"] == "true" and quit["presented"] == "1", quit


def check(compiler, scratch):
    consumer = write_package(scratch, "windows-consumer", CONSUMER)
    binary = scratch / "consumer"
    run([compiler, "build", consumer, "--no-cache", "-o", binary])
    exercise(binary)
    print("native UI windows consumer passed")

    leaks = run([compiler, "test", consumer, "--no-cache", "--check-leaks"])
    assert "passed" in leaks.lower() or "ok" in leaks.lower(), leaks
    print("windows inline leak-check passed")

    negative = write_package(scratch, "windows-negative", NEGATIVE)
    result = subprocess.run(
        [str(compiler), "build", str(negative), "--no-cache", "-o", str(scratch / "negative")],
        cwd=ROOT, capture_output=True, text=True, timeout=120,
    )
    assert result.returncode != 0, "unhandled Announce effect was accepted"
    combined = result.stdout + result.stderr
    assert "E0801" in combined, combined
    print("unhandled-effect rejection passed (E0801)")

    if os.uname().machine == "x86_64":
        qemu = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")
        if qemu:
            cross = scratch / "consumer-aarch64"
            run([compiler, "build", consumer, "--no-cache", "--release",
                 "--target", "aarch64-linux", "-o", cross])
            exercise(cross, prefix=(qemu,))
            print("AArch64 UI windows consumer passed under QEMU")
        else:
            print("SKIP AArch64 UI windows: no qemu-aarch64")
    print("SWEAT_UI_WINDOWS_TESTS_OK")


def main():
    parser = argparse.ArgumentParser()
    default_compiler = ROOT / "build/sweat-stage2"
    parser.add_argument("--compiler", default=str(default_compiler))
    args = parser.parse_args()
    compiler = Path(args.compiler).resolve()
    assert compiler.is_file(), f"compiler not found: {compiler}"

    with tempfile.TemporaryDirectory(prefix="sweat-ui-windows-") as tmp:
        check(compiler, Path(tmp))


if __name__ == "__main__":
    main()
