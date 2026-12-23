#!/usr/bin/env python3
"""Executed tests for native + scripted UI event routing (SWT-075/076).

Builds a separate Sweat consumer package depending on packages/sweat-ui and
exercises sweat_ui.router end to end: ordered bounded queue delivery (two
clicks and two text commits before a frame), key-down/text-commit dedup,
Shift-Tab vs Tab, repeat, explicit overflow, pointer capture and its
cancellation on removal/disable/Escape/OS cancel, modal focus scopes with
opener/fallback restoration, shortcut precedence and background blocking,
native GuiEvent translation, and UiApp/Runner integration. Python standard
library only.
"""

import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]

CONSUMER = r'''module router_consumer.main

use std.io (println)
use std.gui (GuiEvent, GUI_EVT_KEY_DOWN, GUI_EVT_CHAR)
use sweat_ui.app (UiApp)
use sweat_ui.color (Color, Theme)
use sweat_ui.element (Element, ElementStyle, ElementTree)
use std.cocoa (cocoa_clean_text, cocoa_normalize_key)
use std.win32 (win32_utf8_from_cp)
use sweat_ui.input (ACT_FOCUS_NEXT, ACT_FOCUS_PREV, ACT_SUBMIT, CANCEL_REASON_DISABLED, CANCEL_REASON_OS, CANCEL_REASON_REMOVED, InputState, KEY_DOWN, KEY_ENTER, KEY_ESCAPE, KEY_TAB, MOD_CTRL, MOD_SHIFT)
use sweat_ui.layout (Rect)
use sweat_ui.router (EVK_CANCEL, EVK_KEY_DOWN, EVK_POINTER_UP, EVK_TEXT, EventRouter, RouteResult, UiEvent, drain_events, ev_cancel, ev_key_down, ev_key_down_repeat, ev_pointer_down, ev_pointer_up, ev_text, ev_text_for_key, ev_wheel, event_kind, gui_events_from, reconcile_frame, route_all, route_event)
use sweat_ui.runner (Cmds, Runner, RunnerConfig, Update, present_frame)

fn id_list2(a: U32, b: U32) -> List[U32] {
  var xs: List[U32] = List.empty()
  xs.push(a)
  xs.push(b)
  xs
}

fn reg_except(inout input: InputState, skip: U32) -> Unit {
  input.begin_frame()
  let clip = Rect.new(0.0, 0.0, 640.0, 400.0)
  if skip != 10u32 { input.register_hit(10u32, Rect.new(10.0, 10.0, 100.0, 40.0), clip, true, 1i32) }
  if skip != 11u32 { input.register_hit(11u32, Rect.new(120.0, 10.0, 100.0, 40.0), clip, true, 1i32) }
  if skip != 20u32 { input.register_hit(20u32, Rect.new(10.0, 60.0, 200.0, 40.0), clip, true, 1i32) }
  if skip != 30u32 { input.register_hit(30u32, Rect.new(300.0, 10.0, 100.0, 40.0), clip, true, 1i32) }
  if skip != 31u32 { input.register_hit(31u32, Rect.new(410.0, 10.0, 100.0, 40.0), clip, true, 1i32) }
  input.register_hit_ex(40u32, Rect.new(520.0, 10.0, 80.0, 40.0), clip, true, 1i32, false, 0u32)
}

fn count_kind(events: List[UiEvent], kind: U32) -> USize {
  var n = 0usize
  var i = 0usize
  while i < events.len() {
    if event_kind(events[i]) == kind { n += 1usize }
    i += 1usize
  }
  n
}

fn text_of(events: List[UiEvent]) -> String {
  var s = ""
  var i = 0usize
  while i < events.len() {
    match events[i] {
      .text_commit(text: t, key: _k, mods: _m) { s = s + t }
      .none {}
      .key_down(key: _k, mods: _m, repeat_key: _r) {}
      .key_up(key: _k, mods: _m) {}
      .pointer_move(x: _x, y: _y, button: _b, mods: _m) {}
      .pointer_down(x: _x, y: _y, button: _b, mods: _m) {}
      .pointer_up(x: _x, y: _y, button: _b, mods: _m) {}
      .wheel(x: _x, y: _y, delta: _d, mods: _m) {}
      .cancel(target: _t, reason: _r) {}
      .resize(width: _w, height: _h) {}
      .close {}
    }
    i += 1usize
  }
  s
}

fn count_repeats(events: List[UiEvent]) -> USize {
  var n = 0usize
  var i = 0usize
  while i < events.len() {
    match events[i] {
      .key_down(key: _k, mods: _m, repeat_key: r) { if r { n += 1usize } }
      .none {}
      .key_up(key: _k, mods: _m) {}
      .text_commit(text: _t, key: _k, mods: _m) {}
      .pointer_move(x: _x, y: _y, button: _b, mods: _m) {}
      .pointer_down(x: _x, y: _y, button: _b, mods: _m) {}
      .pointer_up(x: _x, y: _y, button: _b, mods: _m) {}
      .wheel(x: _x, y: _y, delta: _d, mods: _m) {}
      .cancel(target: _t, reason: _r) {}
      .resize(width: _w, height: _h) {}
      .close {}
    }
    i += 1usize
  }
  n
}

fn has_cancel(events: List[UiEvent], target: U32, reason: U32) -> Bool {
  var i = 0usize
  while i < events.len() {
    match events[i] {
      .cancel(target: t, reason: r) { if t == target && r == reason { return true } }
      .none {}
      .key_down(key: _k, mods: _m, repeat_key: _r) {}
      .key_up(key: _k, mods: _m) {}
      .text_commit(text: _t, key: _k, mods: _m) {}
      .pointer_move(x: _x, y: _y, button: _b, mods: _m) {}
      .pointer_down(x: _x, y: _y, button: _b, mods: _m) {}
      .pointer_up(x: _x, y: _y, button: _b, mods: _m) {}
      .wheel(x: _x, y: _y, delta: _d, mods: _m) {}
      .resize(width: _w, height: _h) {}
      .close {}
    }
    i += 1usize
  }
  false
}

fn scenario_queue() io -> Unit {
  var router = EventRouter.new()
  var input = InputState.new()
  reg_except(inout input, 0u32)
  assert input.focus_to(20u32)
  assert router.enqueue_click(60.0, 30.0, 1u32, 0u32)
  assert router.enqueue_click(170.0, 30.0, 1u32, 0u32)
  assert router.enqueue_typed_text(97u32, "a", 0u32)
  assert router.enqueue_typed_text(98u32, "b", 0u32)
  let events = drain_events(inout router, inout input)
  assert events.len() == 8usize
  assert count_kind(events, EVK_POINTER_UP) == 2usize
  assert count_kind(events, EVK_TEXT) == 2usize
  assert text_of(events) == "ab"
  assert router.matched_text_commits == 2usize
  assert input.pending_click_count(10u32) == 0usize
  assert input.pending_texts.len() == 0usize

  var r2 = EventRouter.new()
  var in2 = InputState.new()
  reg_except(inout in2, 0u32)
  assert r2.enqueue_click(60.0, 30.0, 1u32, 0u32)
  assert r2.enqueue_click(170.0, 30.0, 1u32, 0u32)
  let routed = route_all(inout r2, inout in2)
  assert routed.len() == 4usize
  assert in2.was_clicked(10u32) && in2.was_clicked(11u32)
  assert in2.pending_click_count(10u32) == 1usize && in2.pending_click_count(11u32) == 1usize
  in2.end_frame()
  assert !in2.was_clicked(10u32) && !in2.was_clicked(11u32)
  assert in2.pending_click_count(10u32) == 0usize

  var r3 = EventRouter.new()
  var in3 = InputState.new()
  reg_except(inout in3, 0u32)
  assert r3.enqueue_click(60.0, 30.0, 1u32, 0u32)
  assert r3.enqueue_click(60.0, 30.0, 1u32, 0u32)
  let twice = drain_events(inout r3, inout in3)
  assert count_kind(twice, EVK_POINTER_UP) == 2usize

  var r4 = EventRouter.new()
  var in4 = InputState.new()
  reg_except(inout in4, 0u32)
  assert in4.focus_to(20u32)
  let _ = route_event(inout r4, inout in4, ev_key_down(97u32, 0u32))
  assert in4.pending_texts.len() == 0usize
  let _ = route_event(inout r4, inout in4, ev_text_for_key(97u32, "a", 0u32))
  assert in4.pending_texts.len() == 1usize
  let texts = in4.take_pending_texts()
  assert texts.len() == 1usize && texts[0usize].text == "a" && texts[0usize].target == 20u32
  assert in4.take_pending_texts().len() == 0usize

  var r5 = EventRouter.new()
  var in5 = InputState.new()
  reg_except(inout in5, 0u32)
  assert in5.focus_to(10u32)
  let prev = route_event(inout r5, inout in5, ev_key_down(KEY_TAB, MOD_SHIFT))
  assert prev.action == ACT_FOCUS_PREV && in5.focused_id == 31u32
  let nxt = route_event(inout r5, inout in5, ev_key_down(KEY_TAB, 0u32))
  assert nxt.action == ACT_FOCUS_NEXT && in5.focused_id == 10u32
  assert r5.enqueue(ev_key_down_repeat(KEY_TAB, 0u32, true))
  let rep_events = drain_events(inout r5, inout in5)
  assert count_repeats(rep_events) == 1usize
  assert in5.focused_id == 11u32
  println("ROUTER_QUEUE_OK")
}

fn scenario_overflow() io -> Unit {
  var router = EventRouter.with_capacity(2usize)
  assert router.enqueue(ev_key_down(65u32, 0u32))
  assert router.enqueue(ev_key_down(66u32, 0u32))
  assert !router.enqueue(ev_key_down(67u32, 0u32))
  assert router.overflow_count() == 1usize && router.overflowed
  assert router.len() == 2usize
  var input = InputState.new()
  let events = route_all(inout router, inout input)
  assert events.len() == 2usize
  router.reset_overflow()
  assert router.overflow_count() == 0usize && !router.overflowed
  println("ROUTER_OVERFLOW_OK")
}

fn scenario_capture() io -> Unit {
  var router = EventRouter.new()
  var input = InputState.new()
  reg_except(inout input, 0u32)
  let _ = route_event(inout router, inout input, ev_pointer_down(60.0, 30.0, 1u32, 0u32))
  assert input.capture_id == 10u32 && input.active_id == 10u32
  let _ = route_event(inout router, inout input, UiEvent.pointer_move(x: 500.0, y: 300.0, button: 1u32, mods: 0u32))
  assert input.hovered_id == 10u32
  let up_out = route_event(inout router, inout input, ev_pointer_up(500.0, 300.0, 1u32, 0u32))
  assert up_out.target == 0u32 && input.capture_id == 0u32
  assert input.pending_click_count(10u32) == 0usize

  let _ = route_event(inout router, inout input, ev_pointer_down(60.0, 30.0, 1u32, 0u32))
  let up_in = route_event(inout router, inout input, ev_pointer_up(60.0, 30.0, 1u32, 0u32))
  assert up_in.target == 10u32 && input.pending_click_count(10u32) == 1usize
  let _ = input.take_pending_clicks()

  let _ = route_event(inout router, inout input, ev_pointer_down(60.0, 30.0, 1u32, 0u32))
  let cancelled = route_event(inout router, inout input, ev_cancel(10u32, CANCEL_REASON_OS))
  assert cancelled.cancelled_id == 10u32 && input.capture_id == 0u32
  let cancels = input.take_pending_cancels()
  assert cancels.len() == 1usize && cancels[0usize] == 10u32
  let _ = route_event(inout router, inout input, ev_pointer_up(60.0, 30.0, 1u32, 0u32))
  assert input.pending_click_count(10u32) == 0usize

  let _ = route_event(inout router, inout input, ev_pointer_down(60.0, 30.0, 1u32, 0u32))
  assert input.capture_id == 10u32
  reg_except(inout input, 10u32)
  let events = reconcile_frame(inout router, inout input)
  assert has_cancel(events, 10u32, CANCEL_REASON_REMOVED)
  assert input.capture_id == 0u32 && input.focused_id == 0u32
  let _ = route_event(inout router, inout input, ev_pointer_up(60.0, 30.0, 1u32, 0u32))
  assert input.pending_click_count(10u32) == 0usize

  reg_except(inout input, 0u32)
  let _ = route_event(inout router, inout input, ev_pointer_down(170.0, 30.0, 1u32, 0u32))
  assert input.capture_id == 11u32
  input.begin_frame()
  let clip = Rect.new(0.0, 0.0, 640.0, 400.0)
  input.register_hit_ex(11u32, Rect.new(120.0, 10.0, 100.0, 40.0), clip, true, 1i32, false, 0u32)
  let events2 = reconcile_frame(inout router, inout input)
  assert has_cancel(events2, 11u32, CANCEL_REASON_DISABLED)
  assert input.capture_id == 0u32

  reg_except(inout input, 0u32)
  let _ = route_event(inout router, inout input, ev_pointer_down(60.0, 30.0, 1u32, 0u32))
  assert input.capture_id == 10u32
  let esc = route_event(inout router, inout input, ev_key_down(KEY_ESCAPE, 0u32))
  assert esc.cancelled_id == 10u32 && input.capture_id == 0u32
  println("ROUTER_CAPTURE_OK")
}

fn scenario_scopes() io -> Unit {
  var router = EventRouter.new()
  var input = InputState.new()
  reg_except(inout input, 0u32)
  assert input.focus_to(10u32)
  assert !router.open_scope(inout input, 0u32, id_list2(30u32, 31u32), 10u32, 11u32, true)
  assert !router.open_scope(inout input, 900u32, List.empty(), 10u32, 11u32, true)
  assert router.open_scope(inout input, 900u32, id_list2(30u32, 31u32), 10u32, 11u32, true)
  assert !router.open_scope(inout input, 900u32, id_list2(30u32, 31u32), 10u32, 11u32, true)
  assert input.focused_id == 30u32
  let _ = route_event(inout router, inout input, ev_key_down(KEY_TAB, 0u32))
  assert input.focused_id == 31u32
  let _ = route_event(inout router, inout input, ev_key_down(KEY_TAB, 0u32))
  assert input.focused_id == 30u32
  let _ = route_event(inout router, inout input, ev_key_down(KEY_TAB, MOD_SHIFT))
  assert input.focused_id == 31u32

  assert router.register_shortcut(83u32, MOD_CTRL, 501u32, 0u32, false)
  assert !router.register_shortcut(83u32, MOD_CTRL, 599u32, 0u32, false)
  let blocked = route_event(inout router, inout input, ev_key_down(83u32, MOD_CTRL))
  assert blocked.blocked_by_modal && !blocked.handled && blocked.shortcut_action == 0u32
  assert router.register_shortcut(83u32, MOD_CTRL, 502u32, 900u32, false)
  let local = route_event(inout router, inout input, ev_key_down(83u32, MOD_CTRL))
  assert local.handled && local.shortcut_action == 502u32
  assert router.register_shortcut(84u32, MOD_CTRL, 503u32, 0u32, true)
  let through = route_event(inout router, inout input, ev_key_down(84u32, MOD_CTRL))
  assert through.handled && through.shortcut_action == 503u32

  let focus_before = input.focused_id
  let pdown = route_event(inout router, inout input, ev_pointer_down(60.0, 30.0, 1u32, 0u32))
  assert pdown.blocked_by_modal && input.focused_id == focus_before && input.capture_id == 0u32
  let scroll_before = input.scroll_delta_y
  let wheel = route_event(inout router, inout input, ev_wheel(60.0, 30.0, 120.0, 0u32))
  assert wheel.blocked_by_modal && input.scroll_delta_y == scroll_before

  let _ = route_event(inout router, inout input, ev_pointer_down(460.0, 30.0, 1u32, 0u32))
  let pup = route_event(inout router, inout input, ev_pointer_up(460.0, 30.0, 1u32, 0u32))
  assert pup.target == 31u32 && input.focused_id == 31u32
  let _ = input.take_pending_clicks()

  let esc = route_event(inout router, inout input, ev_key_down(KEY_ESCAPE, 0u32))
  assert esc.scope_closed && router.depth() == 0usize
  assert input.focused_id == 10u32
  let global = route_event(inout router, inout input, ev_key_down(83u32, MOD_CTRL))
  assert global.handled && global.shortcut_action == 501u32

  reg_except(inout input, 10u32)
  assert router.open_scope(inout input, 900u32, id_list2(30u32, 31u32), 10u32, 11u32, true)
  let esc2 = route_event(inout router, inout input, ev_key_down(KEY_ESCAPE, 0u32))
  assert esc2.scope_closed && input.focused_id == 11u32

  reg_except(inout input, 0u32)
  assert input.focus_to(20u32)
  assert router.open_scope(inout input, 500u32, id_list2(10u32, 11u32), 20u32, 0u32, false)
  assert input.focused_id == 10u32
  let _ = route_event(inout router, inout input, ev_key_down(KEY_TAB, 0u32))
  assert input.focused_id == 11u32
  let _ = route_event(inout router, inout input, ev_key_down(KEY_TAB, 0u32))
  assert input.focused_id == 10u32
  assert router.close_scope(inout input)
  assert input.focused_id == 20u32

  assert input.focus_to(31u32)
  assert router.open_scope(inout input, 900u32, id_list2(30u32, 31u32), 11u32, 0u32, true)
  reg_except(inout input, 31u32)
  let _ = reconcile_frame(inout router, inout input)
  assert router.depth() == 1usize && input.focused_id == 30u32
  input.begin_frame()
  let clip = Rect.new(0.0, 0.0, 640.0, 400.0)
  input.register_hit(10u32, Rect.new(10.0, 10.0, 100.0, 40.0), clip, true, 1i32)
  input.register_hit(11u32, Rect.new(120.0, 10.0, 100.0, 40.0), clip, true, 1i32)
  input.register_hit(20u32, Rect.new(10.0, 60.0, 200.0, 40.0), clip, true, 1i32)
  input.focused_id = 30u32
  let _ = reconcile_frame(inout router, inout input)
  assert router.depth() == 0usize && input.focused_id == 11u32
  println("ROUTER_SCOPES_OK")
}

fn scenario_native_translation() io -> Unit {
  let kd = GuiEvent(kind: GUI_EVT_KEY_DOWN, key: 65u32, x: 0i32, y: 0i32, width: 0i32, height: 0i32, delta: 0i32, button: 0u32, mods: MOD_SHIFT, repeat_key: true, text: "A")
  let events = gui_events_from(kd)
  assert events.len() == 2usize
  assert event_kind(events[0usize]) == EVK_KEY_DOWN
  assert count_repeats(events) == 1usize
  assert text_of(events) == "A"
  var router = EventRouter.new()
  var input = InputState.new()
  reg_except(inout input, 0u32)
  assert input.focus_to(20u32)
  var i = 0usize
  while i < events.len() {
    let _ = route_event(inout router, inout input, events[i])
    i += 1usize
  }
  assert input.pending_texts.len() == 1usize && input.pending_texts[0usize].text == "A"
  assert router.matched_text_commits == 1usize

  let ch = GuiEvent(kind: GUI_EVT_CHAR, key: 8364u32, x: 0i32, y: 0i32, width: 0i32, height: 0i32, delta: 0i32, button: 0u32, mods: 0u32, repeat_key: false, text: "")
  let ch_events = gui_events_from(ch)
  assert ch_events.len() == 1usize && text_of(ch_events) == "€"

  let plain = GuiEvent(kind: GUI_EVT_KEY_DOWN, key: KEY_DOWN, x: 0i32, y: 0i32, width: 0i32, height: 0i32, delta: 0i32, button: 0u32, mods: 0u32, repeat_key: false, text: "")
  assert gui_events_from(plain).len() == 1usize
  println("ROUTER_NATIVE_OK")
}

pub struct Model {
  pub count: Int
}

pub enum Msg {
  inc
}

fn view(model: Model) -> ElementTree {
  var tree = ElementTree.new()
  let style = ElementStyle.new(Color.rgb(20u8, 100u8, 220u8), Color.rgb(255u8, 255u8, 255u8))
  assert tree.push(Element.new(1u32, "button", Rect.new(36.0, 68.0, 170.0, 40.0), style).text("INC {model.count}").on_click(1u32))
  assert tree.push(Element.new(2u32, "button", Rect.new(224.0, 68.0, 170.0, 40.0), style).text("INC2").on_click(2u32))
  tree
}

fn update(model: Model, msg: Msg, cmds: Cmds[Msg]) -> Update[Model, Msg] {
  var m = model
  match msg {
    .inc { m.count += 1 }
  }
  Update(model: m, cmds: cmds)
}

fn on_action(action: U32) -> Option[Msg] {
  if action == 1u32 || action == 2u32 { return Option.some(Msg.inc) }
  Option.none
}

fn scenario_app_and_runner() io -> Unit {
  var app = UiApp.headless("router-app", 640i32, 400i32, Theme.dark())
  app.begin_frame()
  let clip = Rect.new(0.0, 0.0, 640.0, 400.0)
  app.ctx.input.register_hit(101u32, Rect.new(10.0, 10.0, 100.0, 40.0), clip, true, 1i32)
  app.ctx.input.register_hit(102u32, Rect.new(120.0, 10.0, 100.0, 40.0), clip, true, 1i32)
  assert app.events.enqueue_click(60.0, 30.0, 1u32, 0u32)
  assert app.events.enqueue_click(170.0, 30.0, 1u32, 0u32)
  let routed = app.route_queued_events()
  assert routed.len() == 4usize
  assert app.ctx.input.was_clicked(101u32) && app.ctx.input.was_clicked(102u32)
  assert app.open_focus_scope(900u32, id_list2(101u32, 102u32), 0u32, 0u32, true)
  assert app.ctx.input.focused_id == 101u32
  assert app.close_focus_scope()
  assert app.end_frame()
  assert !app.ctx.input.was_clicked(101u32)
  app.close()
  println("ROUTER_APP_OK")

  var r: Runner[Model, Msg] = Runner.headless("router-runner", 640i32, 400i32, Theme.dark(), Model(count: 0), RunnerConfig.for_tests(8usize, 64usize))
  assert present_frame(inout r, view, update, on_action)
  assert r.app.events.enqueue_click(100.0, 80.0, 1u32, 0u32)
  assert r.app.events.enqueue_click(260.0, 80.0, 1u32, 0u32)
  let _ = r.app.route_queued_events()
  assert present_frame(inout r, view, update, on_action)
  assert r.model.count == 2
  assert r.tree.actions.len() == 2usize
  assert r.app.events.enqueue_click(260.0, 80.0, 1u32, 0u32)
  assert r.app.events.enqueue_click(260.0, 80.0, 1u32, 0u32)
  assert r.app.events.enqueue_click(100.0, 80.0, 1u32, 0u32)
  let _ = r.app.route_queued_events()
  assert present_frame(inout r, view, update, on_action)
  assert r.model.count == 5 && r.tree.actions.len() == 3usize
  assert r.tree.actions[0usize] == 2u32 && r.tree.actions[1usize] == 2u32 && r.tree.actions[2usize] == 1u32
  assert present_frame(inout r, view, update, on_action)
  assert r.model.count == 5 && r.tree.actions.is_empty()
  r.close()
  println("ROUTER_RUNNER_OK")
}

fn scenario_pending_bounds() io -> Unit {
  var input = InputState.new()
  input.set_pending_capacity(2usize)
  assert input.queue_text("a", 0u32)
  assert input.queue_text("b", 0u32)
  assert !input.queue_text("c", 0u32)
  assert input.dropped_texts == 1usize && input.pending_overflowed()
  assert input.pending_overflow_count() == 1usize
  input.reset_pending_overflow()
  assert !input.pending_overflowed()

  var router = EventRouter.new()
  var in2 = InputState.new()
  reg_except(inout in2, 0u32)
  assert in2.focus_to(10u32)
  let res = route_event(inout router, inout in2, ev_key_down(KEY_ENTER, 0u32))
  assert res.action == ACT_SUBMIT
  assert in2.clicked_id == 10u32
  assert in2.pending_click_count(10u32) == 1usize
  assert in2.pending_clicks[0usize].button == 0u32
  let click_seq = in2.pending_clicks[0usize].seq
  let _ = route_event(inout router, inout in2, ev_text_for_key(0u32, "z", 0u32))
  assert in2.pending_texts.len() == 1usize
  assert in2.pending_texts[0usize].seq > click_seq

  var r3 = EventRouter.new()
  var in3 = InputState.new()
  reg_except(inout in3, 0u32)
  let _ = route_event(inout r3, inout in3, ev_pointer_down(60.0, 30.0, 1u32, 0u32))
  let _ = route_event(inout r3, inout in3, ev_pointer_up(60.0, 30.0, 1u32, 0u32))
  assert in3.clicked_id == 10u32 && in3.pending_click_count(10u32) == 1usize
  let _ = drain_events(inout r3, inout in3)
  assert in3.clicked_id == 0u32 && in3.pending_click_count(10u32) == 0usize

  var r4 = EventRouter.new()
  var in4 = InputState.new()
  reg_except(inout in4, 0u32)
  in4.set_pending_capacity(1usize)
  assert in4.focus_to(20u32)
  let _ = route_event(inout r4, inout in4, ev_text_for_key(0u32, "a", 0u32))
  let dropped = route_event(inout r4, inout in4, ev_text_for_key(0u32, "b", 0u32))
  assert !dropped.handled
  assert in4.pending_texts.len() == 1usize && in4.dropped_texts == 1usize
  assert r4.overflow_count() == 1usize && r4.overflowed
  println("ROUTER_PENDING_OK")
}

fn scenario_repeated_pump() io -> Unit {
  var app = UiApp.headless("router-pump", 640i32, 400i32, Theme.dark())
  app.set_pending_capacity(3usize)
  app.begin_frame()
  let clip = Rect.new(0.0, 0.0, 640.0, 400.0)
  app.ctx.input.register_hit(101u32, Rect.new(10.0, 10.0, 100.0, 40.0), clip, true, 1i32)
  app.ctx.input.register_hit(102u32, Rect.new(120.0, 10.0, 100.0, 40.0), clip, true, 1i32)
  assert app.ctx.input.focus_to(101u32)
  var round = 0usize
  while round < 3usize {
    var k = 0usize
    while k < 3usize {
      assert app.events.enqueue(ev_text("x"))
      k += 1usize
    }
    let _ = app.pump_events()
    round += 1usize
  }
  assert app.events.len() == 0usize
  assert app.ctx.input.pending_texts.len() == 3usize
  assert app.ctx.input.dropped_texts == 6usize
  assert app.ctx.input.pending_overflowed()
  let _ = app.pump_events()
  let _ = app.pump_events()
  assert app.ctx.input.pending_texts.len() == 3usize
  assert app.ctx.input.dropped_texts == 6usize
  app.close()
  println("ROUTER_PUMP_OK")
}

fn scenario_platform_helpers() io -> Unit {
  assert cocoa_normalize_key(36u32) == 13u32
  assert cocoa_normalize_key(53u32) == 27u32
  assert cocoa_normalize_key(51u32) == 8u32
  assert cocoa_normalize_key(117u32) == 127u32
  assert cocoa_normalize_key(48u32) == 9u32
  assert cocoa_normalize_key(49u32) == 32u32
  assert cocoa_normalize_key(123u32) == 37u32
  assert cocoa_normalize_key(126u32) == 38u32
  assert cocoa_normalize_key(0u32) == 65u32
  assert cocoa_normalize_key(8u32) == 67u32
  assert cocoa_normalize_key(18u32) == 49u32
  assert cocoa_normalize_key(999u32) == 999u32
  assert cocoa_clean_text("a\tb\u{1b}c") == "abc"
  assert cocoa_clean_text("x\u{f700}y") == "xy"
  assert cocoa_clean_text("e\u{301}") == "e\u{301}"
  assert win32_utf8_from_cp(8364u32) == "€"
  assert win32_utf8_from_cp(97u32) == "a"
  assert win32_utf8_from_cp(0u32) == "\u{fffd}"
  assert win32_utf8_from_cp(0xd800u32) == "\u{fffd}"
  println("ROUTER_PLATFORM_HELPERS_OK")
}

fn main() io {
  scenario_queue()
  scenario_overflow()
  scenario_capture()
  scenario_scopes()
  scenario_native_translation()
  scenario_app_and_runner()
  scenario_pending_bounds()
  scenario_repeated_pump()
  scenario_platform_helpers()
  println("SWEAT_UI_ROUTER_TESTS_OK")
}'''

NEGATIVE = r'''
module router_negative.main

use sweat_ui.router (UiEvent)

fn main() {
  let _ev = UiEvent.key_down(key: 65u32)
}
'''

CROSS_CONSUMER = r'''
module router_cross.main

use std.io (println)
use std.gui (GuiWindow, GUI_EVT_KEY_DOWN, GUI_MOD_SHIFT)

fn main() io {
  var win = GuiWindow.open_headless("cross", 320i32, 240i32)
  let ev = win.poll_event()
  let _ = GUI_EVT_KEY_DOWN
  let _ = GUI_MOD_SHIFT
  println("{ev.kind} {ev.mods} {ev.repeat_key}")
  win.close()
}
'''

MARKERS = [
    "ROUTER_QUEUE_OK",
    "ROUTER_OVERFLOW_OK",
    "ROUTER_CAPTURE_OK",
    "ROUTER_SCOPES_OK",
    "ROUTER_NATIVE_OK",
    "ROUTER_APP_OK",
    "ROUTER_RUNNER_OK",
    "ROUTER_PENDING_OK",
    "ROUTER_PUMP_OK",
    "ROUTER_PLATFORM_HELPERS_OK",
    "SWEAT_UI_ROUTER_TESTS_OK",
]


def run(command, cwd=ROOT, timeout=120, expected=0):
    result = subprocess.run(
        [str(x) for x in command], cwd=cwd, capture_output=True,
        text=True, timeout=timeout,
    )
    assert result.returncode == expected, (
        f"command {command} exited {result.returncode}\n{result.stdout}\n{result.stderr}")
    return result.stdout + result.stderr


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
    output = run([*prefix, binary])
    for marker in MARKERS:
        assert marker in output, (marker, output)
    again = run([*prefix, binary])
    assert again == output, "router consumer is not deterministic"
    return output


def check(compiler, scratch):
    consumer = write_package(scratch, "router-consumer", CONSUMER)
    binary = scratch / "consumer"
    run([compiler, "build", consumer, "--no-cache", "-o", binary])
    exercise(binary)
    print("native UI router consumer passed")

    cross_package = write_package(scratch, "router-cross", CROSS_CONSUMER)
    for target in ("windows-x64", "macos-aarch64"):
        out = scratch / f"cross-{target}"
        run([compiler, "build", cross_package, "--no-cache", "--release",
             "--target", target, "-o", out])
        assert out.is_file() and out.stat().st_size > 0, f"empty {target} cross build"
        print(f"{target} GuiWindow cross-build passed (compile-only, not run)")

    negative = write_package(scratch, "router-negative", NEGATIVE)
    result = subprocess.run(
        [str(compiler), "build", str(negative), "--no-cache", "-o", str(scratch / "negative")],
        cwd=ROOT, capture_output=True, text=True, timeout=120,
    )
    assert result.returncode != 0, "incomplete UiEvent.key_down was accepted"
    print("malformed UiEvent rejection passed")

    if os.uname().machine == "x86_64":
        qemu = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")
        if qemu:
            cross = scratch / "consumer-aarch64"
            run([compiler, "build", consumer, "--no-cache", "--release",
                 "--target", "aarch64-linux", "-o", cross])
            exercise(cross, prefix=(qemu,))
            print("AArch64 UI router consumer passed under QEMU")
        else:
            print("SKIP AArch64 UI router: no qemu-aarch64")
    print("SWEAT_UI_ROUTER_TESTS_OK")


def main():
    parser = argparse.ArgumentParser()
    default_compiler = ROOT / "build/sweat-stage2"
    parser.add_argument("--compiler", default=str(default_compiler))
    args = parser.parse_args()
    compiler = Path(args.compiler).resolve()
    assert compiler.is_file(), f"compiler not found: {compiler}"
    with tempfile.TemporaryDirectory(prefix="sweat-ui-router-") as tmp:
        check(compiler, Path(tmp))


if __name__ == "__main__":
    main()
