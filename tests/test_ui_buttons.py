#!/usr/bin/env python3
"""Executed tests for distinct LEFT/RIGHT/MIDDLE pointer buttons (SWT-097).

Builds a separate Sweat consumer package depending on packages/sweat-ui and
exercises, end to end: sweat_ui.input per-button capture (wrong-button
releases and second-button presses never steal or end a press, unknown /
PTR_BUTTON_NONE pointer buttons capture nothing), sweat_ui.router delivery
with RouteResult.button, ElementTree and paint-cache dispatch
(on_click/on_right_click/on_middle_click, no primary fallback),
primary-only draw_button/draw_toggle and slider drag, and
sweat_ui.desktop_input translation (evdev 272/273/274, unknown codes map
to PTR_BUTTON_NONE) through both desktop_events and apply_event. The same
consumer is cross-built for windows-x64 and macos-aarch64 (compile-only,
which compiles the stdlib_cross Win32/Cocoa poll_event paths) and run
under QEMU AArch64 when available. Python standard library only.
"""

import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]

CONSUMER = r'''module buttons_consumer.main

use std.io (println)
use std.gui (GuiEvent, GUI_BUTTON_LEFT, GUI_BUTTON_MIDDLE, GUI_BUTTON_NONE, GUI_BUTTON_RIGHT, GUI_EVT_MOUSE_DOWN)
use sweat_ui.app (UiApp)
use sweat_ui.cache_paint (ElementPaintCache)
use sweat_ui.color (Theme)
use sweat_ui.controls (SliderState)
use sweat_ui.desktop_input (BTN_LEFT, BTN_MIDDLE, BTN_RIGHT, DESKTOP_EV_DOWN, DESKTOP_EV_UP, apply_event, desktop_button_code, desktop_button_is_known, desktop_event, desktop_events)
use sweat_ui.element (Element, ElementStyle, ElementTree)
use sweat_ui.input (InputState, KEY_ENTER, PTR_BUTTON_LEFT, PTR_BUTTON_MIDDLE, PTR_BUTTON_NONE, PTR_BUTTON_RIGHT)
use sweat_ui.layout (Rect)
use sweat_ui.router (EVK_POINTER_DOWN, EventRouter, ev_pointer_down, ev_pointer_up, event_kind, gui_events_from, route_event)
use sweat_ui.text (TextEngine)
use sweat_ui.theme (ScopedTheme)
use sweat_ui.widgets (BTN_PRIMARY, UiContext)

fn reg_two(inout input: InputState) -> Unit {
  input.begin_frame()
  let clip = Rect.new(0.0, 0.0, 640.0, 400.0)
  input.register_hit(10u32, Rect.new(10.0, 10.0, 100.0, 40.0), clip, true, 1i32)
  input.register_hit(11u32, Rect.new(120.0, 10.0, 100.0, 40.0), clip, true, 1i32)
}

fn click_button(inout input: InputState, x: F64, y: F64, button: U32) -> U32 {
  let _down = input.on_mouse_down_ex(x, y, button, 0u32)
  input.on_mouse_up_ex(x, y, button, 0u32)
}

fn check_input_buttons() io -> Unit {
  var input = InputState.new()
  reg_two(inout input)
  assert GUI_BUTTON_LEFT == PTR_BUTTON_LEFT
  assert GUI_BUTTON_RIGHT == PTR_BUTTON_RIGHT
  assert GUI_BUTTON_MIDDLE == PTR_BUTTON_MIDDLE
  assert GUI_BUTTON_NONE == PTR_BUTTON_NONE
  /* Right click: own pending click, no focus move, never primary. */
  assert click_button(inout input, 20.0, 20.0, PTR_BUTTON_RIGHT) == 10u32
  assert input.clicked_id == 0u32 && input.clicked_button == PTR_BUTTON_RIGHT
  assert input.was_right_clicked(10u32) && !input.was_clicked(10u32)
  assert input.focused_id == 0u32
  assert input.pending_click_count_button(10u32, PTR_BUTTON_RIGHT) == 1usize
  let rights = input.take_pending_clicks()
  assert rights.len() == 1usize && rights[0usize].button == PTR_BUTTON_RIGHT
  /* Middle click likewise. */
  assert click_button(inout input, 130.0, 20.0, PTR_BUTTON_MIDDLE) == 11u32
  assert input.was_middle_clicked(11u32) && !input.was_clicked(11u32)
  let mids = input.take_pending_clicks()
  assert mids.len() == 1usize && mids[0usize].button == PTR_BUTTON_MIDDLE
  /* Wrong-button release and second-button press keep the LEFT press. */
  assert input.on_mouse_down_ex(20.0, 20.0, PTR_BUTTON_LEFT, 0u32) == 10u32
  assert input.focused_id == 10u32
  assert input.on_mouse_up_ex(20.0, 20.0, PTR_BUTTON_RIGHT, 0u32) == 0u32
  assert input.capture_id == 10u32 && input.capture_button == PTR_BUTTON_LEFT && input.mouse_down
  assert input.on_mouse_down_ex(130.0, 20.0, PTR_BUTTON_MIDDLE, 0u32) == 0u32
  assert input.capture_id == 10u32 && input.capture_button == PTR_BUTTON_LEFT
  assert input.on_mouse_up_ex(20.0, 20.0, PTR_BUTTON_LEFT, 0u32) == 10u32
  assert input.was_clicked(10u32) && !input.was_right_clicked(10u32)
  let lefts = input.take_pending_clicks()
  assert lefts.len() == 1usize && lefts[0usize].button == PTR_BUTTON_LEFT
  /* Unknown / NONE pointer buttons: no capture, no click, no focus. */
  assert input.on_mouse_down_ex(130.0, 20.0, 999u32, 0u32) == 0u32
  assert input.capture_id == 0u32 && !input.mouse_down && input.focused_id == 10u32
  assert input.on_mouse_up_ex(130.0, 20.0, 999u32, 0u32) == 0u32
  assert input.on_mouse_down_ex(130.0, 20.0, PTR_BUTTON_NONE, 0u32) == 0u32
  assert input.on_mouse_up_ex(130.0, 20.0, PTR_BUTTON_NONE, 0u32) == 0u32
  assert input.pending_clicks.len() == 0usize
  /* Enter (button NONE) still counts as primary activation. */
  let act = input.on_key(KEY_ENTER, 0u32)
  assert act == 1u32
  assert input.was_clicked(10u32) && !input.was_clicked_button(10u32, PTR_BUTTON_LEFT)
  assert input.has_pending_click_button(10u32, PTR_BUTTON_NONE)
  println("BUTTONS_INPUT_OK")
}

fn check_router_buttons() io -> Unit {
  var router = EventRouter.new()
  var input = InputState.new()
  reg_two(inout input)
  let rd = route_event(inout router, inout input, ev_pointer_down(20.0, 20.0, PTR_BUTTON_RIGHT, 0u32))
  assert rd.handled && rd.target == 10u32 && rd.button == PTR_BUTTON_RIGHT
  assert input.focused_id == 0u32
  let wrong = route_event(inout router, inout input, ev_pointer_up(20.0, 20.0, PTR_BUTTON_LEFT, 0u32))
  assert !wrong.handled && wrong.target == 0u32 && wrong.button == PTR_BUTTON_LEFT
  assert input.capture_id == 10u32 && input.capture_button == PTR_BUTTON_RIGHT
  let ru = route_event(inout router, inout input, ev_pointer_up(20.0, 20.0, PTR_BUTTON_RIGHT, 0u32))
  assert ru.handled && ru.target == 10u32 && ru.button == PTR_BUTTON_RIGHT
  assert input.was_right_clicked(10u32) && !input.was_clicked(10u32)
  let _taken = input.take_pending_clicks()
  /* Unknown button down/up never press or release. */
  let ud = route_event(inout router, inout input, ev_pointer_down(20.0, 20.0, 999u32, 0u32))
  assert !ud.handled && ud.target == 0u32 && ud.button == 999u32
  assert input.capture_id == 0u32 && !input.mouse_down
  let uu = route_event(inout router, inout input, ev_pointer_up(20.0, 20.0, 999u32, 0u32))
  assert !uu.handled && uu.target == 0u32
  assert input.pending_clicks.len() == 0usize
  /* Middle through the same path. */
  let md = route_event(inout router, inout input, ev_pointer_down(130.0, 20.0, PTR_BUTTON_MIDDLE, 0u32))
  assert md.handled && md.target == 11u32 && md.button == PTR_BUTTON_MIDDLE
  let mu = route_event(inout router, inout input, ev_pointer_up(130.0, 20.0, PTR_BUTTON_MIDDLE, 0u32))
  assert mu.handled && mu.target == 11u32
  assert input.was_middle_clicked(11u32) && !input.was_clicked(11u32)
  let _taken2 = input.take_pending_clicks()
  /* std.gui translation carries the button; NONE stays ignored. */
  var gev = GuiEvent(kind: GUI_EVT_MOUSE_DOWN, key: 0u32, x: 20i32, y: 20i32, width: 0i32, height: 0i32, delta: 0i32, button: GUI_BUTTON_MIDDLE, mods: 0u32, repeat_key: false, text: "")
  let translated = gui_events_from(gev)
  assert translated.len() == 1usize && event_kind(translated[0usize]) == EVK_POINTER_DOWN
  let mr = route_event(inout router, inout input, translated[0usize])
  assert mr.handled && mr.button == PTR_BUTTON_MIDDLE && mr.target == 10u32
  gev.button = GUI_BUTTON_NONE
  let translated_none = gui_events_from(gev)
  assert translated_none.len() == 1usize
  let nr = route_event(inout router, inout input, translated_none[0usize])
  assert !nr.handled && nr.button == PTR_BUTTON_NONE
  assert input.capture_button == PTR_BUTTON_MIDDLE
  println("BUTTONS_ROUTER_OK")
}

fn check_element_buttons() io -> Unit {
  let theme = Theme.dark()
  let style = ElementStyle.new(theme.bg_surface, theme.text_primary)
  var tree = ElementTree.new()
  assert tree.push(Element.new(20u32, "button", Rect.new(10.0, 10.0, 100.0, 40.0), style).text("A").on_click(200u32).on_right_click(201u32).on_middle_click(202u32))
  assert tree.push(Element.new(21u32, "button", Rect.new(130.0, 10.0, 100.0, 40.0), style).text("B").on_click(210u32))
  assert tree.push(Element.new(22u32, "button", Rect.new(250.0, 10.0, 100.0, 40.0), style).text("C").on_right_click(220u32))
  assert tree.push(Element.new(23u32, "button", Rect.new(370.0, 10.0, 100.0, 40.0), style).text("D").on_middle_click(230u32))
  let text = TextEngine.new()
  var ctx = UiContext.new(640.0, 400.0, Theme.dark())
  ctx.begin_frame(640.0, 400.0)
  tree.draw(inout ctx, text)
  assert tree.actions.len() == 0usize
  assert !ctx.input.in_focus_order(22u32) && !ctx.input.in_focus_order(23u32)
  /* Right/middle on the full element fire only their own tokens. */
  let _c1 = click_button(inout ctx.input, 20.0, 20.0, PTR_BUTTON_RIGHT)
  tree.draw(inout ctx, text)
  assert tree.actions.len() == 1usize && tree.actions[0usize] == 201u32
  ctx.input.end_frame()
  let _c2 = click_button(inout ctx.input, 20.0, 20.0, PTR_BUTTON_MIDDLE)
  tree.draw(inout ctx, text)
  assert tree.actions.len() == 1usize && tree.actions[0usize] == 202u32
  ctx.input.end_frame()
  let _c3 = click_button(inout ctx.input, 20.0, 20.0, PTR_BUTTON_LEFT)
  tree.draw(inout ctx, text)
  assert tree.actions.len() == 1usize && tree.actions[0usize] == 200u32
  ctx.input.end_frame()
  /* No secondary/middle token: right/middle dispatch nothing. */
  let _c4 = click_button(inout ctx.input, 140.0, 20.0, PTR_BUTTON_RIGHT)
  tree.draw(inout ctx, text)
  assert tree.actions.len() == 0usize
  ctx.input.end_frame()
  let _c5 = click_button(inout ctx.input, 140.0, 20.0, PTR_BUTTON_MIDDLE)
  tree.draw(inout ctx, text)
  assert tree.actions.len() == 0usize
  ctx.input.end_frame()
  /* Right-only / middle-only elements are pointer targets, not
   focusable, and a primary press still does not fire them. */
  let _c6 = click_button(inout ctx.input, 260.0, 20.0, PTR_BUTTON_RIGHT)
  tree.draw(inout ctx, text)
  assert tree.actions.len() == 1usize && tree.actions[0usize] == 220u32
  ctx.input.end_frame()
  let _c7 = click_button(inout ctx.input, 260.0, 20.0, PTR_BUTTON_LEFT)
  tree.draw(inout ctx, text)
  assert tree.actions.len() == 0usize
  ctx.input.end_frame()
  let _c8 = click_button(inout ctx.input, 380.0, 20.0, PTR_BUTTON_MIDDLE)
  tree.draw(inout ctx, text)
  assert tree.actions.len() == 1usize && tree.actions[0usize] == 230u32
  ctx.input.end_frame()
  let _c9 = click_button(inout ctx.input, 380.0, 20.0, PTR_BUTTON_LEFT)
  tree.draw(inout ctx, text)
  assert tree.actions.len() == 0usize
  ctx.input.end_frame()
  /* Unknown button dispatches nothing; Enter still fires primary. */
  let _c10 = click_button(inout ctx.input, 20.0, 20.0, 999u32)
  tree.draw(inout ctx, text)
  assert tree.actions.len() == 0usize
  ctx.input.end_frame()
  let _act = ctx.input.on_key(KEY_ENTER, 0u32)
  tree.draw(inout ctx, text)
  assert tree.actions.len() == 1usize && tree.actions[0usize] == 200u32
  ctx.input.end_frame()
  /* The paint cache resolves buttons identically. */
  var cache = ElementPaintCache.new()
  var cctx = UiContext.new(640.0, 400.0, Theme.dark())
  cctx.begin_frame(640.0, 400.0)
  cache.draw(inout tree, inout cctx, text)
  let _c11 = click_button(inout cctx.input, 20.0, 20.0, PTR_BUTTON_RIGHT)
  cache.draw(inout tree, inout cctx, text)
  assert tree.actions.len() == 1usize && tree.actions[0usize] == 201u32
  cctx.input.end_frame()
  let _c12 = click_button(inout cctx.input, 140.0, 20.0, PTR_BUTTON_LEFT)
  cache.draw(inout tree, inout cctx, text)
  assert tree.actions.len() == 1usize && tree.actions[0usize] == 210u32
  println("BUTTONS_ELEMENT_OK")
}

fn check_widget_buttons() io -> Unit {
  var ctx = UiContext.new(640.0, 400.0, Theme.dark())
  ctx.begin_frame(640.0, 400.0)
  let rect = Rect.new(10.0, 10.0, 100.0, 40.0)
  let _first = ctx.draw_button(50u32, rect, "B", BTN_PRIMARY)
  /* Right press: draw_button stays false, the distinct query sees it. */
  let _r1 = click_button(inout ctx.input, 20.0, 20.0, PTR_BUTTON_RIGHT)
  assert !ctx.draw_button(50u32, rect, "B", BTN_PRIMARY)
  assert ctx.was_right_clicked(50u32) && !ctx.was_clicked_button(50u32, PTR_BUTTON_LEFT)
  ctx.input.end_frame()
  let _l1 = click_button(inout ctx.input, 20.0, 20.0, PTR_BUTTON_LEFT)
  assert ctx.draw_button(50u32, rect, "B", BTN_PRIMARY)
  ctx.input.end_frame()
  /* Toggle is primary-only too. */
  let rect2 = Rect.new(130.0, 10.0, 60.0, 30.0)
  let _t0 = ctx.draw_toggle(51u32, rect2, false)
  let _r2 = click_button(inout ctx.input, 140.0, 20.0, PTR_BUTTON_RIGHT)
  assert !ctx.draw_toggle(51u32, rect2, false)
  ctx.input.end_frame()
  let _l2 = click_button(inout ctx.input, 140.0, 20.0, PTR_BUTTON_LEFT)
  assert ctx.draw_toggle(51u32, rect2, false)
  ctx.input.end_frame()
  println("BUTTONS_WIDGETS_OK")
}

fn check_slider_primary_only() io -> Unit {
  var ctx = UiContext.new(640.0, 400.0, Theme.dark())
  ctx.begin_frame(640.0, 400.0)
  var tree = ElementTree.new()
  var slider = SliderState.new("V", 0.0, 0.0, 1.0, 0.25, false)
  let scoped = ScopedTheme.new(Theme.dark(), 1.0, false, false)
  let rect = Rect.new(10.0, 10.0, 100.0, 20.0)
  let _v0 = slider.draw(inout ctx, inout tree, scoped, 70u32, rect)
  /* A right press near the right end must not drag-set the value. */
  assert ctx.input.on_mouse_down_ex(90.0, 15.0, PTR_BUTTON_RIGHT, 0u32) == 70u32
  let _v1 = slider.draw(inout ctx, inout tree, scoped, 70u32, rect)
  assert slider.value == 0.0
  let _up1 = ctx.input.on_mouse_up_ex(90.0, 15.0, PTR_BUTTON_RIGHT, 0u32)
  let _v2 = slider.draw(inout ctx, inout tree, scoped, 70u32, rect)
  assert slider.value == 0.0
  ctx.input.end_frame()
  /* The primary press still sets from position. */
  let _c = click_button(inout ctx.input, 90.0, 15.0, PTR_BUTTON_LEFT)
  let _v3 = slider.draw(inout ctx, inout tree, scoped, 70u32, rect)
  assert slider.value == 0.75
  println("BUTTONS_SLIDER_OK")
}

fn check_desktop_buttons() io -> Unit {
  assert desktop_button_code(BTN_LEFT) == PTR_BUTTON_LEFT
  assert desktop_button_code(BTN_RIGHT) == PTR_BUTTON_RIGHT
  assert desktop_button_code(BTN_MIDDLE) == PTR_BUTTON_MIDDLE
  assert desktop_button_code(275u32) == PTR_BUTTON_NONE
  assert desktop_button_code(999u32) == PTR_BUTTON_NONE
  assert desktop_button_is_known(BTN_RIGHT) && !desktop_button_is_known(999u32)
  var down = desktop_event(DESKTOP_EV_DOWN)
  down.code = BTN_RIGHT
  down.x = 20.0
  down.y = 20.0
  let down_events = desktop_events(down)
  assert down_events.len() == 1usize && event_kind(down_events[0usize]) == EVK_POINTER_DOWN
  down.code = 999u32
  let unknown_events = desktop_events(down)
  assert unknown_events.len() == 1usize && event_kind(unknown_events[0usize]) == EVK_POINTER_DOWN
  var up = desktop_event(DESKTOP_EV_UP)
  up.code = BTN_MIDDLE
  up.x = 20.0
  up.y = 20.0
  assert desktop_events(up).len() == 1usize
  /* apply_event drives InputState with the distinct button. */
  var app = UiApp.headless("buttons", 640i32, 400i32, Theme.dark())
  app.begin_frame()
  let clip = Rect.new(0.0, 0.0, 640.0, 400.0)
  app.ctx.input.register_hit(60u32, Rect.new(10.0, 10.0, 100.0, 40.0), clip, true, 1i32)
  var rdown = desktop_event(DESKTOP_EV_DOWN)
  rdown.code = BTN_RIGHT
  rdown.x = 20.0
  rdown.y = 20.0
  assert apply_event(inout app, rdown)
  assert app.ctx.input.capture_button == PTR_BUTTON_RIGHT
  var rup = desktop_event(DESKTOP_EV_UP)
  rup.code = BTN_RIGHT
  rup.x = 20.0
  rup.y = 20.0
  assert apply_event(inout app, rup)
  assert app.ctx.input.was_right_clicked(60u32) && !app.ctx.input.was_clicked(60u32)
  let _taken = app.ctx.input.take_pending_clicks()
  /* A wrong-button release through apply_event keeps the LEFT press. */
  var ldown = desktop_event(DESKTOP_EV_DOWN)
  ldown.code = BTN_LEFT
  ldown.x = 20.0
  ldown.y = 20.0
  assert apply_event(inout app, ldown)
  var wup = desktop_event(DESKTOP_EV_UP)
  wup.code = BTN_RIGHT
  wup.x = 20.0
  wup.y = 20.0
  let _applied = apply_event(inout app, wup)
  assert app.ctx.input.capture_id == 60u32 && app.ctx.input.capture_button == PTR_BUTTON_LEFT
  /* Unknown codes apply nothing and capture nothing. */
  var udown = desktop_event(DESKTOP_EV_DOWN)
  udown.code = 999u32
  udown.x = 20.0
  udown.y = 20.0
  assert !apply_event(inout app, udown)
  assert app.ctx.input.capture_button == PTR_BUTTON_LEFT
  println("BUTTONS_DESKTOP_OK")
}

fn main() io {
  let _ = GUI_BUTTON_LEFT
  check_input_buttons()
  check_router_buttons()
  check_element_buttons()
  check_widget_buttons()
  check_slider_primary_only()
  check_desktop_buttons()
  println("SWEAT_UI_BUTTONS_TESTS_OK")
}
'''

CROSS_CONSUMER = r'''module buttons_cross.main

use std.io (println)
use std.gui (GuiWindow, GUI_BUTTON_LEFT, GUI_BUTTON_MIDDLE, GUI_BUTTON_NONE, GUI_BUTTON_RIGHT, GUI_EVT_MOUSE_DOWN, GUI_EVT_MOUSE_UP)

fn main() io {
  var win = GuiWindow.open_headless("buttons-cross", 320i32, 240i32)
  let ev = win.poll_event()
  let _ = GUI_EVT_MOUSE_DOWN
  let _ = GUI_EVT_MOUSE_UP
  println("{ev.kind} {ev.button} {GUI_BUTTON_NONE} {GUI_BUTTON_LEFT} {GUI_BUTTON_RIGHT} {GUI_BUTTON_MIDDLE}")
  win.close()
}
'''

MARKERS = [
    "BUTTONS_INPUT_OK",
    "BUTTONS_ROUTER_OK",
    "BUTTONS_ELEMENT_OK",
    "BUTTONS_WIDGETS_OK",
    "BUTTONS_SLIDER_OK",
    "BUTTONS_DESKTOP_OK",
    "SWEAT_UI_BUTTONS_TESTS_OK",
]


def run(command, cwd=ROOT, timeout=180, expected=0):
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
    assert again == output, "buttons consumer is not deterministic"
    return output


def check(compiler, scratch):
    # The embedded platform extraction carries the new buttons: Win32
    # middle-button messages and Cocoa otherMouseDown/Up (event types
    # 25/26). Cross builds below compile these paths for real.
    cross_src = (ROOT / "compiler/src/stdlib_cross.swt").read_text()
    for needle in ("WM_MBUTTONDOWN", "WM_MBUTTONUP", "etype == 25u32",
                   "etype == 26u32", "GUI_BUTTON_MIDDLE"):
        assert needle in cross_src, f"stdlib_cross missing {needle}"
    print("stdlib_cross button extraction present")

    consumer = write_package(scratch, "buttons-consumer", CONSUMER)
    binary = scratch / "consumer"
    run([compiler, "build", consumer, "--no-cache", "-o", binary])
    exercise(binary)
    print("native UI buttons consumer passed")

    cross_package = write_package(scratch, "buttons-cross", CROSS_CONSUMER)
    for target in ("windows-x64", "macos-aarch64"):
        out = scratch / f"cross-{target}"
        run([compiler, "build", cross_package, "--no-cache", "--release",
             "--target", target, "-o", out])
        assert out.is_file() and out.stat().st_size > 0, f"empty {target} cross build"
        print(f"{target} GuiWindow cross-build passed (compile-only, not run)")

    if os.uname().machine == "x86_64":
        qemu = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")
        if qemu:
            cross = scratch / "consumer-aarch64"
            run([compiler, "build", consumer, "--no-cache", "--release",
                 "--target", "aarch64-linux", "-o", cross])
            exercise(cross, prefix=(qemu,))
            print("AArch64 UI buttons consumer passed under QEMU")
        else:
            print("SKIP AArch64 UI buttons: no qemu-aarch64")
    print("SWEAT_UI_BUTTONS_TESTS_OK")


def main():
    parser = argparse.ArgumentParser()
    default_compiler = ROOT / "build/sweat-stage2"
    parser.add_argument("--compiler", default=str(default_compiler))
    args = parser.parse_args()
    compiler = Path(args.compiler).resolve()
    assert compiler.is_file(), f"compiler not found: {compiler}"
    with tempfile.TemporaryDirectory(prefix="sweat-ui-buttons-") as tmp:
        check(compiler, Path(tmp))


if __name__ == "__main__":
    main()
