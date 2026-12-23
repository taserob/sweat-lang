#!/usr/bin/env python3
"""Executed tests for the typed messages/model UI runner (sweat_ui.runner).

Builds a separate consumer package that depends on packages/sweat-ui from
temporary directory, then runs it natively and, when QEMU is
available, cross-compiled for AArch64. Python standard library only.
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
module runner_consumer.main

use std.env (args)
use std.io (println)
use sweat_ui.app (UiApp)
use sweat_ui.color (Color, Theme)
use sweat_ui.element (Element, ElementStyle, ElementTree)
use sweat_ui.layout (Rect)
use sweat_ui.runner (Cmds, Outcome, Runner, RunnerConfig, ScriptStep, Update, advance, dispatch, present_frame,
  run_headless, run_native_with_app, step_advance, step_click, step_frame, step_resize, step_wheel)
use sweat_ui.work (Work, Request)

/// User-defined capability: the reducer announces transitions instead of
/// touching io directly. The host handles it around the run below.
pub effect Announce {
  fn say(msg: String) -> Unit
}

pub struct Model {
  pub count: Int
  pub checked: Bool
  pub note: String
}

pub enum Msg {
  inc
  toggle
  quit_now
  spin
  begin
  alarm
  search
  forever
}

fn view(model: Model) -> ElementTree {
  var tree = ElementTree.new()
  let primary = ElementStyle.new(Color.rgb(20u8, 100u8, 220u8), Color.rgb(255u8, 255u8, 255u8))
  let plain = ElementStyle.new(Color.transparent(), Color.rgb(220u8, 220u8, 220u8))
  assert tree.push(Element.new(1u32, "button", Rect.new(36.0, 68.0, 170.0, 40.0), primary).text("INC {model.count}").on_click(1u32))
  assert tree.push(Element.new(2u32, "button", Rect.new(224.0, 68.0, 170.0, 40.0), plain).text("TOGGLE").on_click(2u32))
  assert tree.push(Element.new(3u32, "button", Rect.new(412.0, 68.0, 120.0, 40.0), plain).text("QUIT").on_click(3u32))
  assert tree.push(Element.new(4u32, "label", Rect.new(36.0, 126.0, 300.0, 24.0), plain).text(model.note))
  tree
}

fn update(model: Model, msg: Msg, cmds: Cmds[Msg]) Announce -> Update[Model, Msg] {
  var m = model
  var c = cmds
  match msg {
    .inc {
      m.count += 1
      perform Announce.say("inc to {m.count}")
      if m.count < 3 { c.send(Msg.inc) }
    }
    .toggle {
      m.checked = !m.checked
      perform Announce.say("toggle {m.checked}")
    }
    .quit_now { c.request_quit() }
    .spin {
      m.count += 1
      c.send(Msg.spin)
    }
    .begin {
      c.after(1usize, 10u64, Msg.alarm)
      c.after(2usize, 10u64, Msg.spin)
    }
    .alarm {
      c.cancel(2usize)
      c.focus(2u32)
      c.invalidate()
      m.count += 1
    }
    .search { c.start(0usize, Msg.search) }
    .forever { c.after(0usize, 0u64, Msg.forever) }
  }
  Update(model: m, cmds: c)
}

fn on_action(action: U32) -> Option[Msg] {
  if action == 1u32 { return Option.some(Msg.inc) }
  if action == 2u32 { return Option.some(Msg.toggle) }
  if action == 3u32 { return Option.some(Msg.quit_now) }
  Option.none
}

fn report(out: Outcome[Model]) io -> Unit {
  println("count={out.model.count}")
  println("checked={out.model.checked}")
  println("frames={out.frames}")
  println("dispatches={out.dispatches}")
  println("quit={out.quit}")
  println("exhausted={out.exhausted}")
  println("failed={out.failed}")
  println("closed={out.closed}")
  println("exit={out.exit_code()}")
  println("reason={out.reason}")
  println("tree={out.tree_json}")
}

fn main() io {
  let argv = args()
  var mode = "headless"
  if argv.len() > 1usize { mode = argv[1usize] }
  var said: List[String] = List.empty()
  if mode == "clock" {
    var steps: List[ScriptStep] = List.empty()
    steps.push(step_advance(9u64))
    steps.push(step_advance(1u64))
    let out = handle {
      run_headless("clock", 640i32, 400i32, Theme.dark(),
        Model(count: 0, checked: false, note: "clock"), [Msg.begin], steps,
        RunnerConfig.for_tests(4usize, 32usize), view, update, on_action)
    } with Announce {
      fn say(msg, resume) { said.push(msg); resume(()) }
    }
    report(out)
  } else if mode == "services" {
    let out = handle {
      var r: Runner[Model, Msg] = Runner.headless("services", 320i32, 200i32, Theme.dark(),
        Model(count: 0, checked: false, note: "services"), RunnerConfig.new(4usize, 64usize, 3usize, 0usize, 0u64))
      var work: Work[Msg] = Work.new(2usize)
      assert dispatch(inout r, Msg.search, update)
      assert advance(inout r, inout work, 10u64, update)
      let old = work.claim(0usize) else panic("missing request")
      assert work.claim(0usize).is_none()
      assert work.active(old)
      assert dispatch(inout r, Msg.search, update)
      assert advance(inout r, inout work, 10u64, update)
      assert !work.active(old)
      assert work.complete(old, Msg.spin).is_none()
      let fresh = work.claim(0usize) else panic("missing replacement")
      let reply = work.complete(fresh, Msg.toggle) else panic("reply")
      assert work.complete(fresh, Msg.spin).is_none()
      assert dispatch(inout r, reply, update)
      assert work.pending() == 0usize && r.model.checked
      assert !work.advance_to(9u64)
      assert !work.submit(Request.after(slot: 0usize, delay_ms: 0xffffffffffffffffu64, message: Msg.spin))
      assert !work.submit(Request.cancel(slot: 2usize))
      assert dispatch(inout r, Msg.forever, update)
      assert !advance(inout r, inout work, 11u64, update)
      assert work.submit(Request.start(slot: 0usize, message: Msg.search))
      assert work.submit(Request.after(slot: 1usize, delay_ms: 20u64, message: Msg.spin))
      let last = work.claim(0usize) else panic("last")
      assert work.pending() == 2usize
      work.close()
      work.close()
      assert work.pending() == 0usize && !work.active(last)
      assert work.complete(last, Msg.spin).is_none()
      r.finish()
    } with Announce {
      fn say(msg, resume) { said.push(msg); resume(()) }
    }
    report(out)
  } else if mode == "headless" {
    var steps: List[ScriptStep] = List.empty()
    steps.push(step_frame())
    steps.push(step_click(100.0, 80.0))
    steps.push(step_wheel(60.0))
    steps.push(step_click(260.0, 80.0))
    var initial: List[Msg] = List.empty()
    initial.push(Msg.toggle)
    let out = handle {
      run_headless("consumer", 640i32, 400i32, Theme.dark(),
        Model(count: 0, checked: false, note: "ready"), initial, steps,
        RunnerConfig.for_tests(16usize, 64usize), view, update, on_action)
    } with Announce {
      fn say(msg, resume) {
        said.push(msg)
        resume(())
      }
    }
    report(out)
    println("said={said.len()}")
    var i = 0usize
    while i < said.len() {
      println("said{i}={said[i]}")
      i += 1usize
    }
  } else if mode == "manual" {
    let out = handle {
      var r: Runner[Model, Msg] = Runner.headless("manual", 640i32, 400i32, Theme.dark(),
        Model(count: 0, checked: false, note: "manual"), RunnerConfig.for_tests(4usize, 64usize))
      assert present_frame(inout r, view, update, on_action)
      assert dispatch(inout r, Msg.inc, update)
      assert r.app.state.needs_redraw()
      assert present_frame(inout r, view, update, on_action)
      r.close()
      assert !dispatch(inout r, Msg.toggle, update)
      assert !present_frame(inout r, view, update, on_action)
      assert !r.apply_step(step_frame())
      r.finish()
    } with Announce {
      fn say(msg, resume) { said.push(msg); resume(()) }
    }
    report(out)
  } else if mode == "native" {
    let none_yet: List[Msg] = List.empty()
    let out = handle {
      let app = UiApp.headless("consumer-native", 320i32, 240i32, Theme.dark())
      run_native_with_app(app, Model(count: 0, checked: false, note: "native"),
        none_yet, RunnerConfig.for_tests(4usize, 64usize), view, update, on_action)
    } with Announce {
      fn say(msg, resume) {
        said.push(msg)
        resume(())
      }
    }
    report(out)
    println("said={said.len()}")
  } else if mode == "quit" {
    var steps: List[ScriptStep] = List.empty()
    steps.push(step_click(450.0, 80.0))
    let none_yet: List[Msg] = List.empty()
    let out = handle {
      run_headless("consumer-quit", 640i32, 400i32, Theme.dark(),
        Model(count: 0, checked: false, note: "q"), none_yet, steps,
        RunnerConfig.for_tests(16usize, 64usize), view, update, on_action)
    } with Announce {
      fn say(msg, resume) {
        said.push(msg)
        resume(())
      }
    }
    report(out)
  } else if mode == "cmd-bound" {
    var initial: List[Msg] = List.empty()
    initial.push(Msg.spin)
    let no_steps: List[ScriptStep] = List.empty()
    let out = handle {
      run_headless("consumer-spin", 320i32, 240i32, Theme.dark(),
        Model(count: 0, checked: false, note: "s"), initial, no_steps,
        RunnerConfig.new(16usize, 64usize, 4usize, 8usize, 1u64), view, update, on_action)
    } with Announce {
      fn say(msg, resume) {
        said.push(msg)
        resume(())
      }
    }
    report(out)
  } else if mode == "dispatch-bound" {
    var initial: List[Msg] = List.empty()
    initial.push(Msg.spin)
    let no_steps: List[ScriptStep] = List.empty()
    let out = handle {
      run_headless("consumer-spin2", 320i32, 240i32, Theme.dark(),
        Model(count: 0, checked: false, note: "s"), initial, no_steps,
        RunnerConfig.new(16usize, 6usize, 0usize, 8usize, 1u64), view, update, on_action)
    } with Announce {
      fn say(msg, resume) {
        said.push(msg)
        resume(())
      }
    }
    report(out)
  } else if mode == "resize-fail" {
    var steps: List[ScriptStep] = List.empty()
    steps.push(step_resize(0i32, 0i32))
    let none_yet: List[Msg] = List.empty()
    let out = handle {
      run_headless("consumer-resize", 320i32, 240i32, Theme.dark(),
        Model(count: 0, checked: false, note: "r"), none_yet, steps,
        RunnerConfig.for_tests(16usize, 64usize), view, update, on_action)
    } with Announce {
      fn say(msg, resume) {
        said.push(msg)
        resume(())
      }
    }
    report(out)
  } else if mode == "open-fail" {
    let none_yet: List[Msg] = List.empty()
    let no_steps: List[ScriptStep] = List.empty()
    let out = handle {
      run_headless("consumer-open", 8193i32, 240i32, Theme.dark(),
        Model(count: 7, checked: true, note: "o"), none_yet, no_steps,
        RunnerConfig.for_tests(16usize, 64usize), view, update, on_action)
    } with Announce {
      fn say(msg, resume) {
        said.push(msg)
        resume(())
      }
    }
    report(out)
  }
}
'''

# The reducer performs the Announce capability, but main neither handles it
# nor declares it: the effect-polymorphic runner must reject this program.
NEGATIVE = r'''
module runner_negative.main

use std.io (println)
use sweat_ui.color (Theme)
use sweat_ui.element (ElementTree)
use sweat_ui.runner (Cmds, RunnerConfig, ScriptStep, Update, run_headless)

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
  let none_yet: List[Msg] = List.empty()
  let no_steps: List[ScriptStep] = List.empty()
  let out = run_headless("negative", 320i32, 240i32, Theme.dark(),
    Model(count: 0), none_yet, no_steps, RunnerConfig.for_tests(4usize, 16usize),
    view, update, on_action)
  println("{out.frames}")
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
    clock = parse_report(run([*prefix, binary, "clock"]))
    assert clock["frames"] == "3" and clock["dispatches"] == "2" and clock["count"] == "1", clock
    assert json.loads(clock["tree"])["focused"] == 2 and clock["failed"] == "false", clock
    services = parse_report(run([*prefix, binary, "services"]))
    assert services["reason"] == "timer bound exceeded" and services["closed"] == "true", services
    assert services["checked"] == "true" and services["count"] == "0", services
    headless = parse_report(run([*prefix, binary, "headless"]))
    assert headless["count"] == "3", headless
    assert headless["checked"] == "false", headless  # toggled by seed, then by click
    assert headless["frames"] == "5", headless
    assert headless["dispatches"] == "5", headless
    assert headless["quit"] == "false" and headless["failed"] == "false", headless
    assert headless["exhausted"] == "true" and headless["closed"] == "true", headless
    assert headless["exit"] == "0", headless
    assert headless["said"] == "5", headless
    assert headless["said0"] == "toggle true", headless
    assert headless["said1"] == "inc to 1", headless
    assert headless["said3"] == "inc to 3", headless
    assert headless["said4"] == "toggle false", headless
    assert '"label":"INC 3"' in headless["tree"], headless
    # Deterministic: replaying the same script yields identical output.
    again = run([*prefix, binary, "headless"])
    assert parse_report(again) == headless

    manual = parse_report(run([*prefix, binary, "manual"]))
    assert manual["count"] == "3" and manual["frames"] == "2", manual
    assert manual["dispatches"] == "3" and manual["failed"] == "false", manual
    native = parse_report(run([*prefix, binary, "native"]))
    assert native["frames"] == "1" and native["dispatches"] == "0", native
    assert native["exhausted"] == "true" and native["closed"] == "true", native
    assert native["failed"] == "false" and native["exit"] == "0", native

    quit = parse_report(run([*prefix, binary, "quit"]))
    assert quit["quit"] == "true" and quit["exit"] == "0", quit
    assert quit["frames"] == "2" and quit["dispatches"] == "1", quit
    assert quit["closed"] == "true", quit

    cmd_bound = parse_report(run([*prefix, binary, "cmd-bound"]))
    assert cmd_bound["failed"] == "true" and cmd_bound["exit"] == "2", cmd_bound
    assert "command bound" in cmd_bound["reason"], cmd_bound
    assert cmd_bound["dispatches"] == "5" and cmd_bound["closed"] == "true", cmd_bound

    dispatch_bound = parse_report(run([*prefix, binary, "dispatch-bound"]))
    assert dispatch_bound["failed"] == "true" and dispatch_bound["exit"] == "2", dispatch_bound
    assert "dispatch bound" in dispatch_bound["reason"], dispatch_bound
    assert dispatch_bound["dispatches"] == "6" and dispatch_bound["closed"] == "true", dispatch_bound

    resize = parse_report(run([*prefix, binary, "resize-fail"]))
    assert resize["failed"] == "true" and resize["exit"] == "2", resize
    assert "resize" in resize["reason"], resize
    assert resize["frames"] == "1" and resize["closed"] == "true", resize

    opened = parse_report(run([*prefix, binary, "open-fail"]))
    assert opened["failed"] == "true" and opened["exit"] == "2", opened
    assert opened["reason"] == "open failed", opened
    assert opened["frames"] == "0" and opened["count"] == "7", opened
    assert opened["closed"] == "true", opened


def main():
    parser = argparse.ArgumentParser()
    default_compiler = ROOT / "build/sweat-stage2"
    parser.add_argument("--compiler", default=str(default_compiler))
    args = parser.parse_args()
    compiler = Path(args.compiler).resolve()
    assert compiler.is_file(), f"compiler not found: {compiler}"

    with tempfile.TemporaryDirectory(prefix="sweat-ui-runner-") as tmp:
        check(compiler, Path(tmp))


def check(compiler, scratch):
    consumer = write_package(scratch, "runner-consumer", CONSUMER)
    binary = scratch / "consumer"
    run([compiler, "build", consumer, "--no-cache", "-o", binary])
    exercise(binary)
    print("native UI runner consumer passed")

    negative = write_package(scratch, "runner-negative", NEGATIVE)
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
            print("AArch64 UI runner consumer passed under QEMU")
        else:
            print("SKIP AArch64 UI runner: no qemu-aarch64")
    print("SWEAT_UI_RUNNER_TESTS_OK")


if __name__ == "__main__":
    main()
