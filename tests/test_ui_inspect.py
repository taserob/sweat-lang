#!/usr/bin/env python3
"""Sweat UI inspect tests: headless scenario recording, redaction, layout,
first divergence, pixels, and the MCP exec-gate path (sweat_ui.inspect).

Builds a consumer package against packages/sweat-ui, runs it natively,
in --release, and under QEMU/AArch64 when available. The consumer runs
four modes: pure recorder checks, save_json under env combinations, a
real recorded headless settings-shaped run, and the same run through the
standard (gated) policy. Python standard library only.
"""

import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
EXEC_MSG = "Executing project code requires SWEAT_MCP_EXEC=1 on a trusted workspace."

CONSUMER = r'''
module inspect_probe.main

use std.env (args)
use std.io (println)
use sweat_ui.color (Color, Theme)
use sweat_ui.element (Element, ElementStyle, ElementTree)
use sweat_ui.layout (Rect)
use sweat_ui.runner (Cmds, RunnerConfig, ScriptStep, Update, step_advance, step_click, step_frame)
use sweat_ui.semantics (snapshot_tree, ISSUE_INVALID_BOUNDS)
use sweat_ui.inspect (InspectPolicy, InspectEvent, ScenarioRecorder, ScenarioRecording, PixelSummary,
  RecordedRun, run_and_record_headless, sanitize_label, sanitize_event, summarize_pixels, inspect_event_json,
  inspect_tree_layout, first_divergence, pixel_diff_count, first_pixel_diff,
  LAYOUT_OUT_OF_VIEWPORT, LAYOUT_FOCUS_OVERLAP, LAYOUT_ZERO_SIZE, LAYOUT_NON_FINITE,
  DIVERGE_EVENT, DIVERGE_FOCUS, DIVERGE_SEMANTIC, DIVERGE_FRAME_COUNT, DIVERGE_PIXEL)

pub effect Announce {
  fn say(msg: String) -> Unit
}

pub struct Model {
  pub count: Int
  pub note: String
}

pub enum Msg {
  inc
  begin
  alarm
  start_service
}

fn sty() -> ElementStyle {
  ElementStyle.new(Color.transparent(), Color.rgb(255u8, 255u8, 255u8))
}

fn el(key: U32, role: String, x: F64, y: F64, w: F64, h: F64, label: String) -> Element {
  Element.new(key, role, Rect.new(x, y, w, h), sty()).text(label)
}

fn tree_v1() -> ElementTree {
  var tree = ElementTree.new()
  assert tree.push(el(10u32, "group", 0.0, 0.0, 190.0, 90.0, "Root"))
  assert tree.push(el(11u32, "button", 190.0, 10.0, 20.0, 30.0, "Save").on_click(1u32).child_of(10u32))
  var editor = el(12u32, "textbox", 10.0, 50.0, 50.0, 30.0, "hunter2-secret").child_of(10u32)
  editor.focusable = true
  assert tree.push(editor)
  assert tree.push(el(13u32, "text", 70.0, 50.0, 50.0, 30.0, "plain").child_of(10u32))
  assert tree.push(el(14u32, "text", 10.0, 80.0, 0.0, 10.0, "spacer").child_of(10u32))
  assert tree.push(el(15u32, "button", 195.0, 15.0, 20.0, 20.0, "Overlap").on_click(2u32).child_of(10u32))
  tree
}

fn tree_v2() -> ElementTree {
  var tree = ElementTree.new()
  assert tree.push(el(10u32, "group", 0.0, 0.0, 190.0, 90.0, "Root"))
  assert tree.push(el(11u32, "button", 190.0, 10.0, 20.0, 30.0, "Save now").on_click(1u32).child_of(10u32))
  var editor = el(12u32, "textbox", 10.0, 50.0, 50.0, 30.0, "hunter2-secret").child_of(10u32)
  editor.focusable = true
  assert tree.push(editor)
  assert tree.push(el(13u32, "text", 70.0, 50.0, 50.0, 30.0, "plain").child_of(10u32))
  assert tree.push(el(14u32, "text", 10.0, 80.0, 0.0, 10.0, "spacer").child_of(10u32))
  assert tree.push(el(15u32, "button", 195.0, 15.0, 20.0, 20.0, "Overlap").on_click(2u32).child_of(10u32))
  tree
}

fn clean_tree() -> ElementTree {
  var tree = ElementTree.new()
  assert tree.push(el(20u32, "button", 10.0, 10.0, 100.0, 30.0, "Alpha").on_click(1u32))
  assert tree.push(el(21u32, "text", 10.0, 50.0, 100.0, 20.0, "Beta"))
  tree
}

fn hostile_tree() -> ElementTree {
  var tree = ElementTree.new()
  let inf = 1.0e308 * 10.0
  assert tree.push(el(30u32, "text", 0.0, 0.0, inf, 10.0, "Bad"))
  assert tree.push(el(31u32, "text", 0.0, 20.0, 10.0, 10.0, "Ok"))
  tree
}

fn record_two_frames(policy: InspectPolicy, second_label_tree: ElementTree, click_x: F64, focused: U32, frames: USize) -> ScenarioRecording {
  var rec = ScenarioRecorder.new(policy)
  assert rec.record_event(InspectEvent.text_input(text: "hunter2"))
  assert rec.record_event(InspectEvent.click(x: click_x, y: 20.0))
  var first = tree_v1()
  assert rec.record_frame_tree(ref first, focused, 200.0, 100.0)
  if frames > 1usize {
    assert rec.record_frame_tree(ref second_label_tree, focused, 200.0, 100.0)
  }
  rec.finish("probe")
}

fn pure_tests() io -> Unit {
  var policy = InspectPolicy.for_tests()
  policy.sensitive_keys.push(13u32)
  assert sanitize_label("A\nB\tC\u{1}D", "text", 99u32, ref policy) == "A B CD"
  assert sanitize_label("Token settings", "button", 99u32, ref policy) == "<redacted>"
  assert sanitize_label("abc", "password", 99u32, ref policy) == "<redacted>"
  assert sanitize_label("", "button", 99u32, ref policy) == ""
  var long_label = ""
  var i = 0
  while i < 100 {
    long_label = long_label + "x"
    i += 1
  }
  assert sanitize_label(long_label, "text", 99u32, ref policy).len() == 64usize
  var uni = ""
  var j = 0
  while j < 30 {
    uni = uni + "世"
    j += 1
  }
  let uni_clean = sanitize_label(uni, "text", 99u32, ref policy)
  assert uni_clean.len() == 63usize && uni_clean.is_valid_utf8()

  /* Recording A: text input + non-finite click attach to frame 0. */
  var rec_a = ScenarioRecorder.new(policy)
  assert rec_a.record_event(InspectEvent.text_input(text: "hunter2"))
  assert rec_a.record_event(InspectEvent.click(x: 10.0, y: 20.0))
  let inf = 1.0e308 * 10.0
  assert inspect_event_json(sanitize_event(InspectEvent.click(x: inf, y: 0.0 - inf), ref policy)) == "{\"kind\":\"click\",\"x\":0.000000,\"y\":0.000000}"
  assert inspect_event_json(sanitize_event(InspectEvent.key(code: 97u32, mods: 0u32, redacted: false), ref policy)) == "{\"kind\":\"key\",\"code\":0,\"mods\":0,\"redacted\":true}"
  assert inspect_event_json(sanitize_event(InspectEvent.key(code: 9u32, mods: 1u32, redacted: false), ref policy)) == "{\"kind\":\"key\",\"code\":9,\"mods\":1,\"redacted\":false}"
  assert inspect_event_json(sanitize_event(InspectEvent.advance(ms: 5u64), ref policy)) == "{\"kind\":\"advance\",\"ms\":5}"
  var bad_bytes = Bytes.from([255u8, 65u8])
  let bad_text = String.from_bytes(ref bad_bytes)
  let cleaned_bad = sanitize_label(bad_text, "text", 99u32, ref policy)
  assert cleaned_bad.is_valid_utf8()
  let bad_eq = cleaned_bad == "<invalid-utf8>"
  println("badutf8_len={cleaned_bad.len()}")
  println("badutf8_eq={bad_eq}")
  var t1 = tree_v1()
  assert rec_a.record_frame_tree(ref t1, 11u32, 200.0, 100.0)
  assert rec_a.record_frame_tree(ref t1, 11u32, 200.0, 100.0)
  let recording_a = rec_a.finish("probe-a")
  assert recording_a.frame_count() == 2usize
  assert inspect_event_json(recording_a.frames[0usize].events[0usize]) == "{\"kind\":\"text_input\",\"text\":\"<redacted>\"}"
  assert inspect_event_json(recording_a.frames[0usize].events[1usize]) == "{\"kind\":\"click\",\"x\":10.000000,\"y\":20.000000}"
  assert recording_a.frames[0usize].audit.valid()
  var snap0 = recording_a.frames[0usize].snapshot
  match snap0.find(12u32) {
    .some(node) { assert node.label == "<redacted>" }
    .none { assert false }
  }
  match snap0.find(13u32) {
    .some(node) { assert node.label == "<redacted>" }
    .none { assert false }
  }
  match snap0.find(11u32) {
    .some(node) { assert node.label == "Save" }
    .none { assert false }
  }

  let layout = inspect_tree_layout(ref t1, 11u32, 200.0, 100.0)
  assert layout.count_code(LAYOUT_OUT_OF_VIEWPORT) == 2u32
  assert layout.count_code(LAYOUT_FOCUS_OVERLAP) == 1u32
  assert layout.count_code(LAYOUT_ZERO_SIZE) == 1u32
  assert layout.errors == 0u32 && layout.warnings == 4u32
  println("layout={layout.to_json()}")

  /* Event-bounds: third event dropped once max_events is reached. */
  var small = InspectPolicy.for_tests()
  small.max_events = 2usize
  var rec_small = ScenarioRecorder.new(small)
  assert rec_small.record_note("a")
  assert rec_small.record_note("b")
  assert !rec_small.record_note("c")
  let small_rec = rec_small.finish("small")
  assert small_rec.dropped_events == 1usize && small_rec.pending_events == 2usize && small_rec.truncated

  /* Divergences against A-shaped recordings rebuilt with the same policy. */
  var t2 = tree_v2()
  let rec_b = record_two_frames(policy, t2, 10.0, 11u32, 2usize)
  var ra = recording_a
  var rb = rec_b
  let div_b = first_divergence(ref ra, ref rb)
  assert div_b.found && div_b.kind == DIVERGE_SEMANTIC && div_b.frame_index == 1i32 && div_b.key == 11u32
  println("divergence_b={div_b.to_json()}")

  var t1b = tree_v1()
  let rec_c = record_two_frames(policy, t1b, 11.0, 11u32, 2usize)
  var rc = rec_c
  let div_c = first_divergence(ref ra, ref rc)
  assert div_c.found && div_c.kind == DIVERGE_EVENT && div_c.frame_index == 0i32
  println("divergence_c={div_c.to_json()}")

  var t1c = tree_v1()
  let rec_d = record_two_frames(policy, t1c, 10.0, 11u32, 1usize)
  var rd = rec_d
  let div_d = first_divergence(ref ra, ref rd)
  assert div_d.found && div_d.kind == DIVERGE_FRAME_COUNT && div_d.frame_index == 1i32
  println("divergence_d={div_d.to_json()}")

  var t1d = tree_v1()
  let rec_e = record_two_frames(policy, t1d, 10.0, 12u32, 2usize)
  var re = rec_e
  let div_e = first_divergence(ref ra, ref re)
  assert div_e.found && div_e.kind == DIVERGE_FOCUS && div_e.frame_index == 0i32 && div_e.key == 12u32
  println("divergence_e={div_e.to_json()}")

  /* Pixel divergence on a clean snapshot: one stored byte differs. */
  var pix_policy = InspectPolicy.for_tests()
  pix_policy.include_pixels = true
  pix_policy.store_pixels = true
  let px1 = summarize_pixels(Bytes.from([255u8, 0u8, 0u8, 255u8, 0u8, 0u8, 0u8, 255u8]), 2i32, 1i32, ref pix_policy)
  let px2 = summarize_pixels(Bytes.from([255u8, 0u8, 0u8, 255u8, 9u8, 0u8, 0u8, 255u8]), 2i32, 1i32, ref pix_policy)
  var pa = px1
  var pb = px2
  assert pixel_diff_count(ref pa, ref pb) == 1i32
  assert first_pixel_diff(ref pa, ref pb) == 1i32
  var rec_p = ScenarioRecorder.new(pix_policy)
  var tp = clean_tree()
  var snap_p = snapshot_tree(ref tp, 20u32)
  assert rec_p.record_frame_snapshot_with_pixels(ref snap_p, 200.0, 100.0, px1)
  let recording_p = rec_p.finish("probe-p1")
  var rec_q = ScenarioRecorder.new(pix_policy)
  assert rec_q.record_frame_snapshot_with_pixels(ref snap_p, 200.0, 100.0, px2)
  let recording_q = rec_q.finish("probe-p2")
  var rp = recording_p
  var rq = recording_q
  let div_p = first_divergence(ref rp, ref rq)
  assert div_p.found && div_p.kind == DIVERGE_PIXEL && div_p.frame_index == 0i32 && div_p.pixel_diff_bytes == 1i32
  println("divergence_p={div_p.to_json()}")

  /* Sensitive snapshot: pixels hard-blocked regardless of flags. */
  var rec_blocked = ScenarioRecorder.new(pix_policy)
  var tb = tree_v1()
  var snap_b = snapshot_tree(ref tb, 11u32)
  assert rec_blocked.record_frame_snapshot_with_pixels(ref snap_b, 200.0, 100.0, px1)
  let recording_blocked = rec_blocked.finish("probe-blocked")
  let blocked_px = recording_blocked.frames[0usize].pixels
  assert !blocked_px.captured
  assert !blocked_px.stored
  assert blocked_px.hash == 0u64
  assert blocked_px.pixels.len() == 0usize
  println("blocked_pixels={blocked_px.to_json()}")

  /* Key codes while a sensitive node is focused: fully redacted. */
  var rec_ctx = ScenarioRecorder.new(policy)
  var tc = tree_v1()
  assert rec_ctx.record_frame_tree(ref tc, 12u32, 200.0, 100.0)
  assert rec_ctx.record_event(InspectEvent.key(code: 9u32, mods: 0u32, redacted: false))
  assert rec_ctx.record_frame_tree(ref tc, 12u32, 200.0, 100.0)
  let recording_ctx = rec_ctx.finish("probe-ctx")
  assert inspect_event_json(recording_ctx.frames[1usize].events[0usize]) == "{\"kind\":\"key\",\"code\":0,\"mods\":0,\"redacted\":true}"
  println("ctxrecording={recording_ctx.to_json()}")

  /* Hostile bounds: audit/layout judge the original, export stays finite. */
  var rec_hostile = ScenarioRecorder.new(policy)
  var th = hostile_tree()
  assert rec_hostile.record_frame_tree(ref th, 0u32, 200.0, 100.0)
  let recording_hostile = rec_hostile.finish("probe-hostile")
  let hostile_frame = recording_hostile.frames[0usize]
  assert hostile_frame.layout.count_code(LAYOUT_NON_FINITE) == 1u32
  assert hostile_frame.audit.count_code(ISSUE_INVALID_BOUNDS) == 1u32
  var hostile_snap = hostile_frame.snapshot
  match hostile_snap.find(30u32) {
    .some(node) { assert node.bounds.w == 0.0 }
    .none { assert false }
  }
  println("hostile={recording_hostile.to_json()}")

  println("recording={recording_a.to_json()}")
}

fn save_mode(path: String) io -> Unit {
  var rec = ScenarioRecorder.new(InspectPolicy.standard())
  var tree = tree_v1()
  assert rec.record_frame_tree(ref tree, 0u32, 200.0, 100.0)
  let recording = rec.finish("save-test")
  match recording.save_json(path) {
    .ok(n) { println("saved={n}") }
    .err(e) {
      println("save_failed={e.code}")
      println("save_reason={e.message}")
    }
  }
}

fn view(model: Model) -> ElementTree {
  var tree = ElementTree.new()
  let primary = ElementStyle.new(Color.rgb(20u8, 100u8, 220u8), Color.rgb(255u8, 255u8, 255u8))
  assert tree.push(Element.new(1u32, "button", Rect.new(36.0, 68.0, 170.0, 40.0), primary).text("INC {model.count}").on_click(1u32))
  var editor = Element.new(2u32, "textbox", Rect.new(36.0, 126.0, 300.0, 24.0), sty()).text(model.note)
  editor.focusable = true
  assert tree.push(editor)
  tree
}

fn update(model: Model, msg: Msg, cmds: Cmds[Msg]) Announce -> Update[Model, Msg] {
  var m = model
  var c = cmds
  match msg {
    .inc {
      m.count += 1
      perform Announce.say("inc {m.count}")
    }
    .begin {
      c.after(0usize, 10u64, Msg.alarm)
      perform Announce.say("begin")
    }
    .alarm {
      m.count += 1
      perform Announce.say("alarm {m.count}")
    }
    .start_service { c.start(0usize, Msg.inc) }
  }
  Update(model: m, cmds: c)
}

fn on_action(action: U32) -> Option[Msg] {
  if action == 1u32 { return Option.some(Msg.inc) }
  Option.none
}

fn scenario(policy: InspectPolicy, note: String) io, Announce -> RecordedRun[Model] {
  var p = policy
  p.include_pixels = true
  var steps: List[ScriptStep] = List.empty()
  steps.push(step_frame())
  steps.push(step_click(100.0, 80.0))
  steps.push(step_frame())
  var initial: List[Msg] = List.empty()
  initial.push(Msg.inc)
  run_and_record_headless("settings-golden", "settings", 320i32, 200i32, Theme.dark(),
    Model(count: 0, note: note), initial, steps,
    RunnerConfig.for_tests(16usize, 64usize), p, view, update, on_action)
}

fn timer_scenario(policy: InspectPolicy) io, Announce -> RecordedRun[Model] {
  var steps: List[ScriptStep] = List.empty()
  steps.push(step_advance(9u64))
  steps.push(step_advance(1u64))
  steps.push(step_frame())
  var initial: List[Msg] = List.empty()
  initial.push(Msg.begin)
  run_and_record_headless("settings-timer", "settings", 320i32, 200i32, Theme.dark(),
    Model(count: 0, note: "hello"), initial, steps,
    RunnerConfig.for_tests(16usize, 64usize), policy, view, update, on_action)
}

fn service_scenario(policy: InspectPolicy) io, Announce -> RecordedRun[Model] {
  var steps: List[ScriptStep] = List.empty()
  steps.push(step_frame())
  var initial: List[Msg] = List.empty()
  initial.push(Msg.start_service)
  run_and_record_headless("settings-service", "settings", 320i32, 200i32, Theme.dark(),
    Model(count: 0, note: "hello"), initial, steps,
    RunnerConfig.for_tests(16usize, 64usize), policy, view, update, on_action)
}

fn print_run(label: String, run: RecordedRun[Model], said_count: USize) io -> Unit {
  let out = run.outcome
  println("{label}_count={out.model.count}")
  println("{label}_frames={out.frames}")
  println("{label}_dispatches={out.dispatches}")
  println("{label}_failed={out.failed}")
  println("{label}_exhausted={out.exhausted}")
  println("{label}_closed={out.closed}")
  println("{label}_exit={out.exit_code()}")
  println("{label}_reason={out.reason}")
  println("{label}_said={said_count}")
  println("{label}_recording={run.recording.to_json()}")
}

fn scenario_mode(gated_policy: Bool, clean: Bool) io -> Unit {
  var policy = InspectPolicy.for_tests()
  if gated_policy { policy = InspectPolicy.standard() }
  let note = if clean { "hello" } else { "password=abc123" }
  var said: List[String] = List.empty()
  let run = handle {
    scenario(policy, note)
  } with Announce {
    fn say(msg, resume) {
      said.push(msg)
      resume(())
    }
  }
  print_run("run", run, said.len())
  if !gated_policy {
    var said2: List[String] = List.empty()
    let run2 = handle {
      scenario(policy, note)
    } with Announce {
      fn say(msg, resume) {
        said2.push(msg)
        resume(())
      }
    }
    print_run("run2", run2, said2.len())
    var ra = run.recording
    var rb = run2.recording
    let div = first_divergence(ref ra, ref rb)
    println("divergence={div.to_json()}")
  }
}

fn timer_mode() io -> Unit {
  var said: List[String] = List.empty()
  let run = handle {
    timer_scenario(InspectPolicy.for_tests())
  } with Announce {
    fn say(msg, resume) {
      said.push(msg)
      resume(())
    }
  }
  print_run("timer", run, said.len())
}

fn service_mode() io -> Unit {
  var said: List[String] = List.empty()
  let run = handle {
    service_scenario(InspectPolicy.for_tests())
  } with Announce {
    fn say(msg, resume) {
      said.push(msg)
      resume(())
    }
  }
  print_run("svc", run, said.len())
}

fn main() io {
  let argv = args()
  var mode = "pure"
  if argv.len() > 1usize { mode = argv[1usize] }
  if mode == "save" {
    var path = ""
    if argv.len() > 2usize { path = argv[2usize] }
    save_mode(path)
  } else if mode == "scenario" {
    scenario_mode(false, false)
  } else if mode == "scenario-clean" {
    scenario_mode(false, true)
  } else if mode == "scenario-gated" {
    scenario_mode(true, false)
  } else if mode == "timer" {
    timer_mode()
  } else if mode == "service" {
    service_mode()
  } else {
    pure_tests()
  }
}
'''


def clean_env(**overrides):
    env = dict(os.environ)
    env.pop("SWEAT_MCP_EXEC", None)
    env.pop("SWEAT_MCP_READ_ONLY", None)
    for key, value in overrides.items():
        if value is None:
            env.pop(key, None)
        else:
            env[key] = value
    return env


def run(command, cwd=ROOT, timeout=600, expected=0, env=None):
    result = subprocess.run(
        [str(x) for x in command], cwd=cwd, capture_output=True,
        text=True, timeout=timeout, env=env if env is not None else clean_env())
    assert result.returncode == expected, (
        f"command {command} exited {result.returncode}\n{result.stdout}\n{result.stderr}")
    return result.stdout


def parse_lines(output):
    fields = {}
    for line in output.splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            fields[key] = value
    return fields


def strict_json(text):
    def reject(name):
        raise AssertionError(f"non-standard JSON constant leaked: {name}")
    return json.loads(text, parse_constant=reject)


def check_pure(fields):
    assert fields["badutf8_len"] == "14" and fields["badutf8_eq"] == "true", fields
    layout = json.loads(fields["layout"])
    assert layout["valid"] is True and layout["errors"] == 0, layout
    assert layout["warnings"] == 4, layout
    issues = {(i["code"], i["key"], i["related"]) for i in layout["issues"]}
    assert issues == {(4, 11, 0), (4, 15, 0), (3, 14, 0), (5, 11, 15)}, issues

    recording = json.loads(fields["recording"])
    assert recording["format"] == "sweat-ui-scenario" and recording["version"] == 1, recording
    assert recording["frame_count"] == 2 and recording["gated"] is False, recording
    assert recording["failed"] is False and recording["truncated"] is False, recording
    frame0 = recording["frames"][0]
    # No length leaks: redacted text carries no original_len field.
    assert frame0["events"] == [
        {"kind": "text_input", "text": "<redacted>"},
        {"kind": "click", "x": 10.0, "y": 20.0},
    ], frame0["events"]

    # Sensitive snapshot: pixel evidence hard-blocked despite flags.
    blocked = json.loads(fields["blocked_pixels"])
    assert blocked == {"captured": False, "stored": False, "width": 2,
                       "height": 1, "bytes": 8, "hash": 0}, blocked

    # Key while a sensitive node is focused: fully redacted.
    ctx = strict_json(fields["ctxrecording"])
    assert ctx["frames"][1]["events"] == [
        {"kind": "key", "code": 0, "mods": 0, "redacted": True}], ctx["frames"][1]

    # Hostile non-finite bounds: strict JSON, original still flagged.
    hostile = strict_json(fields["hostile"])
    hframe = hostile["frames"][0]
    assert hframe["layout"]["issues"] == [
        {"code": 1, "severity": 1, "key": 30, "related": 0}], hframe["layout"]
    assert hframe["audit"]["issues"] == [
        {"code": 5, "severity": 1, "key": 30, "related": 0}], hframe["audit"]
    nodes = {n["key"]: n for n in hframe["snapshot"]["nodes"]}
    assert nodes[30]["width"] == 0.0, nodes[30]
    strict_json(fields["recording"])
    labels = {n["key"]: n["label"] for n in frame0["snapshot"]["nodes"]}
    assert labels == {10: "Root", 11: "Save", 12: "<redacted>", 13: "<redacted>",
                      14: "spacer", 15: "Overlap"}, labels
    # Audit was computed on the original tree (secret label present there).
    assert frame0["audit"]["valid"] is True and frame0["audit"]["errors"] == 0, frame0["audit"]
    assert "hunter2" not in fields["recording"]

    div_b = json.loads(fields["divergence_b"])
    assert div_b["found"] is True and div_b["kind"] == 4, div_b  # SEMANTIC
    assert div_b["frame_index"] == 1 and div_b["key"] == 11 and div_b["detail"] == "label,"
    assert div_b["diff"] == {"added": [], "removed": [],
                             "changed": [{"key": 11, "fields": 2}], "moved": []}, div_b
    assert div_b["frames_compared"] == 2

    div_c = json.loads(fields["divergence_c"])
    assert div_c["found"] is True and div_c["kind"] == 2, div_c  # EVENT
    assert div_c["frame_index"] == 0 and div_c["detail"] == "event 1 differs", div_c

    div_d = json.loads(fields["divergence_d"])
    assert div_d["found"] is True and div_d["kind"] == 1, div_d  # FRAME_COUNT
    assert div_d["frame_index"] == 1 and div_d["frames_compared"] == 1, div_d

    div_e = json.loads(fields["divergence_e"])
    assert div_e["found"] is True and div_e["kind"] == 3, div_e  # FOCUS
    assert div_e["frame_index"] == 0 and div_e["key"] == 12, div_e

    div_p = json.loads(fields["divergence_p"])
    assert div_p["found"] is True and div_p["kind"] == 7, div_p  # PIXEL
    assert div_p["frame_index"] == 0 and div_p["pixel_diff_bytes"] == 1, div_p


def check_scenario(fields, prefix="run", pixels_blocked=True):
    assert fields[f"{prefix}_count"] == "2", fields
    assert fields[f"{prefix}_frames"] == "4", fields
    assert fields[f"{prefix}_dispatches"] == "2", fields
    assert fields[f"{prefix}_failed"] == "false" and fields[f"{prefix}_closed"] == "true"
    assert fields[f"{prefix}_exhausted"] == "true", fields
    assert fields[f"{prefix}_exit"] == "0" and fields[f"{prefix}_reason"] == ""
    assert fields[f"{prefix}_said"] == "2", fields

    recording = json.loads(fields[f"{prefix}_recording"])
    assert recording["name"] == "settings-golden" and recording["gated"] is False, recording
    assert recording["frame_count"] == 4 and recording["failed"] is False, recording
    kinds = [[e["kind"] for e in f["events"]] for f in recording["frames"]]
    assert kinds == [["note"], ["frame"], ["click"], ["action", "frame"]], kinds
    labels = [{n["key"]: n["label"] for n in f["snapshot"]["nodes"]} for f in recording["frames"]]
    assert [label[1] for label in labels] == ["INC 1", "INC 1", "INC 1", "INC 2"], labels
    expected_note = "<redacted>" if pixels_blocked else "hello"
    assert all(label[2] == expected_note for label in labels), labels
    assert "abc123" not in fields[f"{prefix}_recording"]
    focuses = [f["focused"] for f in recording["frames"]]
    assert focuses == [0, 0, 1, 1], focuses
    for frame in recording["frames"]:
        px = frame["pixels"]
        assert px["width"] == 320 and px["height"] == 200 and px["bytes"] == 256000, px
        assert px["stored"] is False, px
        if pixels_blocked:
            # Sensitive textbox in view: no raw pixels, no hash, any flags.
            assert px["captured"] is False and px["hash"] == 0, px
        else:
            assert px["captured"] is True and px["hash"] != 0, px


def exercise(binary, prefix=()):
    # Pure recorder: redaction, bounds, layout, every divergence kind.
    pure = parse_lines(run([*prefix, binary, "pure"]))
    check_pure(pure)
    assert "hunter2" not in run([*prefix, binary, "pure"])
    print("pure recorder passed")

    # Real recorded headless run (sensitive note blocks pixels), replayed.
    scen = parse_lines(run([*prefix, binary, "scenario"]))
    check_scenario(scen, "run", pixels_blocked=True)
    check_scenario(scen, "run2", pixels_blocked=True)
    assert scen["run_recording"] == scen["run2_recording"], "replay is not deterministic"
    div = json.loads(scen["divergence"])
    assert div["found"] is False and div["kind"] == 0 and div["frame_index"] == -1, div
    assert div["frames_compared"] == 4, div
    print("headless scenario recording passed")

    # Same run with a clean note: pixel hashes are captured.
    clean = parse_lines(run([*prefix, binary, "scenario-clean"]))
    check_scenario(clean, "run", pixels_blocked=False)
    check_scenario(clean, "run2", pixels_blocked=False)
    assert clean["run_recording"] == clean["run2_recording"]
    print("clean scenario pixel capture passed")

    # Timer path: advance steps move the script clock, alarm fires via
    # the shared Work/advance path and lands on the next frame.
    timer = parse_lines(run([*prefix, binary, "timer"]))
    assert timer["timer_count"] == "1" and timer["timer_frames"] == "4", timer
    assert timer["timer_dispatches"] == "2" and timer["timer_said"] == "2", timer
    assert timer["timer_exhausted"] == "true" and timer["timer_failed"] == "false", timer
    trec = json.loads(timer["timer_recording"])
    tevents = [[e["kind"] for e in f["events"]] for f in trec["frames"]]
    assert tevents == [["note"], ["advance"], ["advance", "note"], ["frame"]], tevents
    assert trec["frames"][1]["events"] == [{"kind": "advance", "ms": 9}], trec["frames"][1]
    assert trec["frames"][2]["events"] == [
        {"kind": "advance", "ms": 1}, {"kind": "note", "name": "timer"}], trec["frames"][2]
    print("timer scenario passed")

    # Service commands require a manual host, as in the convenience runners.
    svc = parse_lines(run([*prefix, binary, "service"]))
    assert svc["svc_failed"] == "true" and svc["svc_exit"] == "2", svc
    assert svc["svc_reason"] == "service command requires a manual host", svc
    assert svc["svc_frames"] == "0" and svc["svc_said"] == "0", svc
    srec = json.loads(svc["svc_recording"])
    assert srec["failed"] is True and srec["frames"] == [], srec
    print("service command rejection passed")

    # Standard policy without SWEAT_MCP_EXEC: gated before any callback.
    gated = parse_lines(run([*prefix, binary, "scenario-gated"]))
    assert gated["run_count"] == "0" and gated["run_said"] == "0", gated
    assert gated["run_frames"] == "0" and gated["run_failed"] == "true", gated
    assert gated["run_exit"] == "2" and gated["run_reason"] == EXEC_MSG, gated
    grec = json.loads(gated["run_recording"])
    assert grec["gated"] is True and grec["frames"] == [] and grec["frame_count"] == 0, grec
    assert grec["gate_reason"] == EXEC_MSG and grec["failed"] is True, grec
    print("exec gate refusal passed")

    # Standard policy with SWEAT_MCP_EXEC=1: the same run proceeds.
    opened = parse_lines(run([*prefix, binary, "scenario-gated"], env=clean_env(SWEAT_MCP_EXEC="1")))
    check_scenario(opened, "run", pixels_blocked=True)
    print("exec gate open passed")

    # save_json env matrix.
    with tempfile.TemporaryDirectory(prefix="sweat-ui-inspect-save-") as tmp:
        target = Path(tmp) / "recording.json"
        blocked = parse_lines(run([*prefix, binary, "save", target]))
        assert blocked["save_failed"] == "13", blocked
        assert blocked["save_reason"] == EXEC_MSG, blocked
        assert not target.exists(), "gated save must not touch disk"

        saved = parse_lines(run([*prefix, binary, "save", target],
                                env=clean_env(SWEAT_MCP_EXEC="1")))
        assert int(saved["saved"]) > 0, saved
        body = target.read_text()
        doc = json.loads(body)
        assert doc["format"] == "sweat-ui-scenario" and doc["name"] == "save-test", doc
        assert "hunter2" not in body, body
        target.unlink()

        readonly = parse_lines(run([*prefix, binary, "save", target],
                                   env=clean_env(SWEAT_MCP_EXEC="1", SWEAT_MCP_READ_ONLY="1")))
        assert readonly["save_failed"] == "13", readonly
        assert "SWEAT_MCP_READ_ONLY=1" in readonly["save_reason"], readonly
        assert not target.exists(), "read-only save must not touch disk"
    print("save_json gate matrix passed")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--compiler", default=ROOT / "build/sweat-stage2")
    parser.add_argument("--skip-aarch64", action="store_true")
    args = parser.parse_args()
    compiler = Path(args.compiler).resolve()
    assert compiler.is_file(), compiler

    with tempfile.TemporaryDirectory(prefix="sweat-ui-inspect-") as tmp:
        scratch = Path(tmp)
        package = scratch / "inspect-probe"
        (package / "src").mkdir(parents=True)
        (package / "sweat.json").write_text(json.dumps({
            "name": "inspect_probe", "src": "src",
            "lints": {"unused_must_use": "deny"},
            "dependencies": {"sweat_ui": {"path": str(ROOT / "packages/sweat-ui")}},
        }))
        (package / "src/main.swt").write_text(CONSUMER)
        binary = scratch / "inspect-probe-bin"

        run([compiler, "build", package, "--no-cache", "-o", binary])
        exercise(binary)
        print("native inspect consumer passed")

        run([compiler, "build", package, "--no-cache", "--release", "-o", binary])
        exercise(binary)
        print("release inspect consumer passed")

        if not args.skip_aarch64 and os.uname().machine == "x86_64":
            qemu = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")
            if qemu:
                run([compiler, "build", package, "--no-cache", "--release",
                     "--target", "aarch64-linux", "-o", binary])
                exercise(binary, prefix=(qemu,))
                print("AArch64 inspect consumer passed under QEMU")
            else:
                print("SKIP AArch64 inspect consumer: no qemu-aarch64")
    print("UI_INSPECT_TESTS_OK")


if __name__ == "__main__":
    main()
