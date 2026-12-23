# Native + scripted event routing, focus scopes and capture (`sweat_ui.router`)

SWT-075 and SWT-076: one ordered, bounded event path for OS input and for
scripted/headless input, with focus scopes, shortcut precedence and pointer
capture cancellation. This is the public API a settings-style consumer
(searchable list, text filter, modal edit dialog) should build on. The
typed loop in [RUNNER.md](RUNNER.md) keeps working unchanged: native events
now arrive through the router, and scripted events can be queued on the same
queue instead of calling `InputState` directly.

## Types

```sweat
pub enum UiEvent {
  none
  key_down(key: U32, mods: U32, repeat_key: Bool)
  key_up(key: U32, mods: U32)
  text_commit(text: String, key: U32, mods: U32)
  pointer_move(x: F64, y: F64, button: U32, mods: U32)
  pointer_down(x: F64, y: F64, button: U32, mods: U32)
  pointer_up(x: F64, y: F64, button: U32, mods: U32)
  wheel(x: F64, y: F64, delta: F64, mods: U32)
  cancel(target: U32, reason: U32)
  resize(width: I32, height: I32)
  close
}
```

Constructors `ev_key_down`, `ev_key_down_repeat`, `ev_key_up`, `ev_text`,
`ev_text_for_key`, `ev_pointer_move/down/up`, `ev_wheel`, `ev_cancel`,
`ev_resize`, `ev_close`, plus `event_kind(ev) -> EVK_*` for logging and
dispatch switches. Modifiers are the `MOD_SHIFT/CTRL/ALT/SUPER` bitmask from
`sweat_ui.input` (identical values to `std.gui`'s `GUI_MOD_*`).
`GUI_EVT_CANCEL` exists in `std.gui` for OS-generated cancels.

`RouteResult` reports what routing did with one event: resolved `target`,
`handled`, `blocked_by_modal`, default `action` (`ACT_*`), winning
`shortcut_action`, `scope_closed`, `cancelled_id`, resulting `focus_id`, and
`text_matched_key_down`.

## Queueing and delivery

`EventRouter` is a bounded FIFO (default 256; `with_capacity(n)`).
`enqueue` returns false on overflow, drops only the new event, and records
`dropped`/`overflowed` explicitly — check `overflow_count()` after batch
enqueueing. Two delivery modes, choose one per event stream:

- **Tree mode** (`route_all`, or `UiApp.route_queued_events`): events are
  applied to `InputState` in order; pending clicks stay for the next
  `ElementTree.draw`, so two clicks on different elements queued before a
  frame each dispatch once through the runner. `InputState.end_frame`
  consumes them.
- **Drain mode** (`drain_events`, or `UiApp.drain_queued_events`): events
  are applied and returned, and pending clicks/text/cancels are cleared so
  the caller is the sole dispatcher. Use this when the model — not
  `tree.actions` — should receive pointer and text events, including two
  clicks on the *same* element in one batch.

`UiApp.pump_events` enqueues native events on the same bounded router
queue and routes queued scripted events first, then the native batch, in
one FIFO order. `UiApp.enqueue_event` queues scripted events;
`route_event` is public for single-step manual loops.

Pending deliveries in `InputState` are bounded separately (256 per list by
default; `InputState.set_pending_capacity` / `UiApp.set_pending_capacity`).
Overflow drops only the new item and increments `dropped_clicks`,
`dropped_texts` or `dropped_cancels` (see `pending_overflow_count()`);
routed text overflow is also counted on the router. The bound holds across
repeated `pump_events` calls that are not followed by a drain or take.
Enter activation queues a `PendingClick` (button `PTR_BUTTON_NONE`) in
sequence order alongside `clicked_id`, and `drain_events` clears
`clicked_id` so tree-mode dispatch cannot re-fire a drained click.

Text delivery: a key-down never inserts text. Only `text_commit` queues a
`PendingText` for the focused node (consult `take_pending_texts`), and it
consumes its paired key-down (`matched_text_commits` counts pairings).
Native order is preserved on both platforms: Win32 delivers
`WM_KEYDOWN` then `WM_CHAR`; Cocoa key-downs carrying `characters` text
become `key_down` + `text_commit` via `gui_events_from`. Unmatched commits
(virtual keyboards, IME commit without a key-down) still deliver.
`enqueue_typed_text(key, text, mods)` queues the native pair for scripts.
Repeat key-downs carry `repeat_key: true` and keep their default action
(held Backspace/arrows repeat; plain Tab repeats traversal).

## Pointer buttons: LEFT, RIGHT and MIDDLE are distinct

`pointer_move/down/up` and `PendingClick` carry a `button` (also reported as
`RouteResult.button`): `PTR_BUTTON_LEFT` (1), `PTR_BUTTON_RIGHT` (2) and
`PTR_BUTTON_MIDDLE` (3) from `sweat_ui.input`, identical to `std.gui`'s
`GUI_BUTTON_*`. Capture is owned by the pressing button:

- A press starts capture only for a known button. A second button-down
  while a press is in flight is ignored and never steals capture.
- A release carrying any other button — including an unknown value or
  `PTR_BUTTON_NONE` on a pointer event — is a wrong-button release: it is
  reported unhandled and ignored entirely, so it cannot release, cancel
  or click the captured press. Only the capturing button's own release
  completes it (on the capturing node, as before).
- `PTR_BUTTON_NONE` on pointer down/up is never a press: it is reserved
  for keyboard activation in pending clicks (Enter). Unknown platform
  buttons are normalized to it and capture nothing.
- Focus moves only on a primary (LEFT) press. Right/middle presses
  capture for their own delivery without activating or focusing the node.

Query clicks per button with `was_clicked_button(id, button)`,
`was_right_clicked(id)` / `was_middle_clicked(id)`,
`has_pending_click_button` / `pending_click_count_button`, and the
`UiContext` passthroughs of the same names. `was_clicked` (and
`draw_button`, `draw_toggle`, and every `sweat_ui.controls` widget,
including slider drag) is primary-only: a LEFT click or Enter activation
(button `PTR_BUTTON_NONE`), so secondary presses never fire a primary
control. `clicked_id` likewise is set only by primary clicks;
`clicked_button` records the last completed click's button.

In the retained tree, `Element.on_click(a)` is the primary action,
`.on_right_click(b)` and `.on_middle_click(c)` are distinct pointer-only
tokens: a right/middle click dispatches only its own token, and only when
set — never the primary action as a fallback. Right/middle-only elements
register a hit region without joining the focus order. The paint cache in
`sweat_ui.cache_paint` resolves buttons identically.

Platform mapping (`std.gui`, `compiler/src/stdlib_cross.swt`):

| Path | LEFT | RIGHT | MIDDLE | Unknown |
| --- | --- | --- | --- | --- |
| Win32 | `WM_LBUTTONDOWN/UP` | `WM_RBUTTONDOWN/UP` | `WM_MBUTTONDOWN/UP` (`0x0207/0x0208`) | other messages (e.g. XBUTTON) produce no mouse event |
| Cocoa | `buttonNumber 0` | `buttonNumber 1` | `buttonNumber 2` via `otherMouseDown/Up` (event types 25/26) | `buttonNumber > 2` → `GUI_BUTTON_NONE` |
| Wayland desktop (`sweat_ui.desktop_input`) | evdev 272 | evdev 273 | evdev 274 | any other evdev code → `PTR_BUTTON_NONE` |

Both Wayland paths honor this: `desktop_events` translates down/up with
`desktop_button_code`, and the legacy `apply_event` applies known buttons
with `on_mouse_down_ex`/`on_mouse_up_ex` and applies nothing for unknown
codes.

## Focus scopes, shortcuts and capture

```sweat
module router_doc_api.main

use std.io (println)
use sweat_ui.input (InputState, KEY_TAB, MOD_CTRL)
use sweat_ui.layout (Rect)
use sweat_ui.router (EventRouter, ev_key_down, route_event)

fn main() io {
  var router = EventRouter.new()
  var input = InputState.new()
  let clip = Rect.new(0.0, 0.0, 640.0, 400.0)
  input.begin_frame()
  input.register_hit(1u32, Rect.new(10.0, 10.0, 100.0, 40.0), clip, true, 1i32)
  input.register_hit(2u32, Rect.new(120.0, 10.0, 100.0, 40.0), clip, true, 1i32)
  var members: List[U32] = List.empty()
  members.push(1u32)
  members.push(2u32)
  assert router.open_scope(inout input, 900u32, members, 0u32, 0u32, true)
  assert input.focused_id == 1u32
  assert router.register_shortcut(83u32, MOD_CTRL, 700u32, 900u32, false)
  let r = route_event(inout router, inout input, ev_key_down(KEY_TAB, 0u32))
  assert r.handled && input.focused_id == 2u32
  assert router.close_scope(inout input)
  println("ROUTER_DOC_API_OK")
}
```

The full surface is `open_scope`/`close_scope`,
`focus_next_scoped`/`focus_prev_scoped`,
`register_shortcut`/`set_shortcut_enabled` on `EventRouter`, plus
`UiApp.open_focus_scope`/`close_focus_scope` passthroughs.

While a scope is on top of the stack, Tab/Shift-Tab (plain, no
Ctrl/Alt/Super — Shift-Tab is `ACT_FOCUS_PREV`, never plain Tab) visits
only scope members present in the current focus order. A modal scope also
blocks pointer, wheel and text delivery outside its members (register
dialog nodes with `InputState.register_hit_ex(..., scope_id)` or list them
as members; list a clickable backdrop as a member too). Removal or
disabling of the focused node repairs focus to the first present member;
losing every member pops the scope.

Shortcut precedence for a key-down, highest first: reserved plain
Tab/Shift-Tab traversal; an innermost-scope binding for the focused node;
a top-scope binding; a global (`scope_id` 0) binding. While a modal scope
is open, other bindings are suppressed (reported as `blocked_by_modal`)
unless registered with `through_modal: true`. Escape in a modal scope —
after a scope-local Escape binding, if any — cancels the press and closes
the scope, restoring focus to the opener, then the fallback, then the
parent scope's first present member, then none.

Pointer capture starts on pointer-down hit and owns move/up delivery
outside the node. A click is queued only when release lands on the
capturing node with the same button. Capture is cancelled — no click, one
queued cancel id — by Escape, an OS/programmatic `cancel` event, or the
node being removed or disabled (`reconcile_frame`, called by
`UiApp.end_frame` after every draw, returns the generated cancel events;
reason codes are in `sweat_ui.input`: `CANCEL_REASON_*`).

## Settings-consumer recipe

```sweat
module router_doc_settings.main

use std.io (println)
use sweat_ui.app (UiApp)
use sweat_ui.color (Theme)
use sweat_ui.input (MOD_CTRL)
use sweat_ui.layout (Rect)
use sweat_ui.router (EVK_TEXT, UiEvent, ev_text_for_key, event_kind)

fn main() io {
  var app = UiApp.headless("settings", 640i32, 400i32, Theme.dark())
  app.begin_frame()
  let clip = Rect.new(0.0, 0.0, 640.0, 400.0)
  app.ctx.input.register_hit(1u32, Rect.new(10.0, 10.0, 100.0, 40.0), clip, true, 1i32)
  app.ctx.input.register_hit(2u32, Rect.new(120.0, 10.0, 100.0, 40.0), clip, true, 1i32)
  // Filter field: key-down plus its commit inserts exactly once (drain mode;
  // use app.route_queued_events() instead for ElementTree tree mode).
  assert app.events.enqueue(UiEvent.key_down(key: 65u32, mods: 0u32, repeat_key: false))
  assert app.events.enqueue(ev_text_for_key(65u32, "a", 0u32))
  let events = app.drain_queued_events()
  var text_count = 0usize
  var i = 0usize
  while i < events.len() {
    if event_kind(events[i]) == EVK_TEXT { text_count += 1usize }
    i += 1usize
  }
  assert text_count == 1usize
  // Edit dialog: modal scope + dialog-local Ctrl+S (700: your save token).
  // Tab stays in the dialog; Escape refocuses the opener (or fallback).
  var members: List[U32] = List.empty()
  members.push(1u32)
  members.push(2u32)
  assert app.open_focus_scope(900u32, members, 0u32, 0u32, true)
  assert app.events.register_shortcut(83u32, MOD_CTRL, 700u32, 900u32, false)
  assert app.close_focus_scope()
  println("ROUTER_DOC_SETTINGS_OK")
  app.close()
}
```

Draw dialog controls with `register_hit_ex(..., enabled, 900u32)` (or as
scope members) so disabled controls cannot be hit, focused or captured.

## Native backend (`std.gui`)

`GuiEvent` carries `mods`, `repeat_key` and committed `text` alongside
the existing fields, and both native backends emit normalized shared key
codes (the `KEY_*` constants in `sweat_ui.input`, which are also the Win32
VK values): Cocoa hardware keycodes are mapped by `cocoa_normalize_key`
(letters/digits to ASCII, Tab/Return/Escape/arrows/Home/End/Delete to the
shared codes; unmapped keys pass through). Win32 extracts modifiers via
`GetKeyState` at key-down (remembered as `pending_mods` for the following
`WM_CHAR`) and `MK_SHIFT/MK_CONTROL` for mouse/wheel, repeat from the
`WM_KEYDOWN` previous-state bit, and committed text from `WM_CHAR`
codepoints including surrogate-pair combining; control characters
(`< 0x20`, `0x7f`) never become text commits (they arrive as key actions).
Cocoa extracts per-event `modifierFlags`, `isARepeat`, `buttonNumber`,
`scrollingDeltaY` (scaled x120, notch-aligned with Win32), mouse
coordinates from `locationInWindow` (boxed via KVC and read with
`getValue:`, y flipped by the content-view bounds height), and
`characters` text cleaned by `cocoa_clean_text` (control characters and
`U+F700..U+F8FF` function-key/private-use codepoints stripped, so arrows
and F-keys never insert). Linux `GuiWindow.poll_event` remains the
headless stub (no OS events); the scripted/router path is the Linux-tested
path.

## Tests

```bash
python3 tests/test_ui_router.py --compiler ./build/sweat-stage2
python3 tests/test_ui_buttons.py --compiler ./build/sweat-stage2
```

Covers queue order and exactly-once delivery, dedup, Shift-Tab, repeat,
overflow reporting (queue and pending, including repeated pumps), Enter
`PendingClick` ordering, capture cancellation (Escape, OS cancel, removal,
disable), modal confinement and restoration, shortcut precedence/blocking,
Cocoa keycode normalization and text cleaning, Win32 UTF-8 commit encoding,
and `UiApp`/runner integration, natively and under QEMU AArch64 when
available. A `GuiWindow`-only consumer is additionally cross-built for
`windows-x64` and `macos-aarch64` (compile-only, not run) so the embedded
Win32/Cocoa `poll_event` paths are verified on their targets.

`test_ui_buttons.py` covers the pointer-button contract above natively and
under QEMU AArch64: per-button capture, wrong-button releases, unknown/NONE
buttons, router `RouteResult.button`, `std.gui` translation, ElementTree
and paint-cache secondary/middle dispatch, primary-only
`draw_button`/`draw_toggle`/slider, both `desktop_input` paths, and the
Win32/Cocoa `stdlib_cross` extraction (cross-built, compile-only).
