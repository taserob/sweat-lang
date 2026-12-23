# Sweat UI desktop window (Linux Wayland, CPU)

`sweat_ui.desktop` provides a real Wayland window for a settings-style
application. It is separate from `UiApp.open`: on Linux the `GuiWindow`
behind `UiApp` is headless, so the demo and `UiApp` provide the CPU
renderer and input state, while `DesktopWindow` owns the
`wl_surface`/`xdg_toplevel`, presents frames through dedicated
`wl_shm` buffers and translates compositor events. No existing
app/runner/input module is changed; coordination happens through the
public `UiApp` API (`ctx`, `gpu`, `resize`, `state`).

Modules:

| Module | Contents |
|---|---|
| `sweat_ui.desktop` | `DesktopWindow`: connect, registry, configure/fullscreen/scale handling, event polling, CPU present, close |
| `sweat_ui.desktop_input` | `DesktopEvent` (with `ime: Option[TextInputV3Batch]`), evdev key text/actions, xkb modifier mapping, toplevel-state decoding, `apply_event` / `apply_key_to_text`, router translation via `desktop_events` |
| `sweat_ui.desktop_buffer` | `DesktopBufferPool`: two dedicated `wl_shm` buffers with safe reuse, physical sizing, scene scaling |
| `sweat_ui.wayland_clipboard` | `WaylandClipboard`: bounded `text/plain` UTF-8 clipboard over `wl_data_device` (copy source + paste offer, nonblocking pipe transfers) |

## Event loop

```sweat no_run
module desktop_example.main

use sweat_ui.app (UiApp)
use sweat_ui.color (Theme)
use sweat_ui.desktop (DesktopWindow)
use sweat_ui.desktop_input (apply_key_to_text, DESKTOP_EV_KEY)
use sweat_ui.widgets (TextInputState)

fn run_settings() io fails IoError -> Unit {
  var win = DesktopWindow.open_env("Settings", 640i32, 400i32)?
  var app = UiApp.headless("Settings", 640i32, 400i32, Theme.dark())
  var editor = TextInputState.new(77u32, "", "type here")
  while win.is_open() {
    let events = win.pump_app(inout app, 16i32)?
    var i = 0usize
    while i < events.len() {
      if events[i].kind == DESKTOP_EV_KEY {
        let _ = apply_key_to_text(events[i], inout editor)
      }
      i += 1usize
    }
    if app.state.needs_redraw() {
      app.begin_frame()
      // draw the settings UI into app.ctx ...
      let _ = win.present(inout app)?
    }
  }
  win.close()
  app.close()
}

fn main() io {
  match run_settings() {
    .ok(_) {}
    .err(e) { print("desktop settings failed: {e.message}\n") }
  }
}
```

This recipe needs a live Wayland compositor (socket, seat and
configure events), so the doc-example fence is `no_run`: it is built
and type-checked by `tests/check_doc_examples.py` but not executed
there. The live behaviour is exercised by
`tests/test_sweat_ui_desktop.py` under an isolated nested compositor
(see Tests below).

`DesktopWindow.open(path, title, width, height)` takes the socket
path directly; `open_env` resolves `WAYLAND_DISPLAY` /
`XDG_RUNTIME_DIR`. App id is `sweat_ui_desktop`.

## Semantics

- **Polling.** The connection is nonblocking after connect; every
  wait uses `poll(2)` (`std.os.poll_fd`) with the caller's budget.
  `poll_events(timeout_ms)` waits for the first message, then drains
  all immediately-available messages. Events dispatched internally
  (for example while `present` waits for a buffer release) are
  queued for the next poll, never dropped. Motion coalesces within
  one batch. `pump_app(app, timeout_ms)` additionally applies events
  to the `UiApp`.
- **Configure.** `xdg_surface.configure` is acknowledged during
  dispatch. `xdg_toplevel.configure` supplies the compositor size
  (0 means "keep current"); a changed size is reported as a
  `resize` event and applied through `UiApp.resize`, so unsupported
  sizes keep the previous rendering size. `present` returns false
  until the first configure arrives.
- **Fullscreen.** `request_fullscreen()` sends
  `xdg_toplevel.set_fullscreen` with output 0 (compositor chooses);
  `request_windowed()` unsets it and `toggle_fullscreen()` flips the
  request. `win.fullscreen` is set only from configure states, so it
  reports the compositor's decision, not the request.
- **Scale.** The first `wl_output` (bound at v2 when advertised)
  supplies `scale`. The surface buffer scale is set with
  `wl_surface_set_buffer_scale` before the next commit, buffers are
  recreated at `logical * scale` physical pixels, and a `scale`
  event is delivered. At scale > 1 the scene is scaled
  (`scale_scene`) and rendered at physical resolution; pointer
  coordinates stay surface-local, matching `InputState`.
- **Buffers.** Two dedicated slots. A slot is written and attached
  only after the compositor released its previous buffer
  (`wl_buffer.release`); the same `wl_buffer` is reused. On
  resize/scale change a free slot is destroyed and recreated; a busy
  slot is recreated after its release. `present` returns false
  (without consuming the input frame) when both slots are busy after
  a short wait, or before configure. While waiting it blocks on the
  socket directly (never spinning on the pending queue): a close
  aborts the frame and a resize/scale recomputes the physical size
  before retrying, so no stale-sized buffer is attached. On success
  `present` ends the input frame and marks the app clean, mirroring
  `UiApp.end_frame`. `close()` detaches, destroys the text-input
  object, buffers, toplevel and surface, and closes the connection;
  it is idempotent. Call `close()` — dropping the window leaks
  server-side buffer objects until the connection drops.
- **Keyboard.** Key events carry the evdev code, Sweat `MOD_*`
  modifiers (translated from the compositor's xkb depressed/latched
  bits; Caps Lock comes from the locked bits) and US-layout text
  from `std.wayland.evdev_keycode_to_utf8`. `apply_event` drives
  Tab/Shift-Tab focus, Enter submit and Escape cancel on the app;
  route key events to the focused editor with
  `apply_key_to_text` for text, Backspace/Delete and arrows.
  Ctrl/Alt combinations produce no insertable text.
- **Key repeat.** The seat is bound at `min(advertised, 4)`, so a
  v4+ compositor sends `wl_keyboard.repeat_info` (rate, delay)
  right after the keyboard object is created and whenever the
  setting changes. `DesktopWindow` feeds it to the pure,
  compositor-free engine in `desktop_input` (`KeyRepeat`,
  `key_repeat_*`) and synthesizes repeats itself, because the
  protocol never repeats keys for the client. Timing is monotonic
  (`std.time.monotonic_ms`): the first repeat fires after the
  compositor delay, then one repeat per `1000/rate` ms, anchored
  at the poll that emits it — at most one per `poll_events` call,
  so a stalled app gets no catch-up flood. `poll_events` shortens
  its wait to the next due repeat (never past the caller's
  budget). Safe bounds regardless of compositor values: rate
  clamped to 50 Hz (period at least 20 ms), delay clamped to
  2000 ms (a delay of 0 is honored), and a zero rate — or any
  negative rate/delay, which the protocol forbids — disables
  repeating. Until the first `repeat_info` the engine is disabled,
  so seats below v4 simply never repeat.
  Only one key repeats: the most recent eligible press.
  Eligible keys are Backspace, Delete, Left/Right/Up/Down, Home
  and End, plus printable-text keys — always without Ctrl/Alt/
  Super (Shift is allowed, so Shift+arrows extend selections and
  shifted text repeats). Tab, Enter, Escape, F-keys, lock/modifier
  keys and every shortcut chord (Ctrl+C/V/X/A, Ctrl+arrows, …)
  never arm; a non-modifier press of such a key cancels the
  armed repeat, while a modifier/lock press leaves it to the
  following modifiers event, which updates the snapshot (so
  Shift/Caps changes apply to held text) or cancels when
  Ctrl/Alt/Super goes down. Repeat events are ordinary
  `DESKTOP_EV_KEY` presses with `repeat_key == true` and the
  armed press's code/mods/text snapshot; they carry **no serial**
  and never update `win.gesture_serial()`, so they can never act
  as clipboard gestures (`examples/ui-settings` also guards its
  clipboard branch with `!ev.repeat_key`). Through the router a
  repeat becomes `key_down(repeat_key true)` plus the usual
  paired text commit for printable keys; `apply_event` ignores
  repeats, and `desktop_events` drops repeat Tab/Enter/Escape
  entirely as defence in depth. A completed IME batch carrying
  commit/preedit/delete-surrounding records cancels the armed
  repeat during dispatch, so synthesized text can never duplicate
  IME-delivered text (the same drain also suppresses the physical
  text, as before). Cancellation happens on: the matching key
  release, keyboard blur/leave, toplevel close and `close()`,
  seat-keyboard removal (see below), a pointer press
  (which may move editor focus), disabled `repeat_info`, and
  editor focus changes reported through `sync_editor` (see Text
  input below). A repeat that fires is routed by the consumer to
  its *currently*
  focused editor; the desktop layer captures no field identity,
  and `sync_editor(focused false)` or a field switch stops the
  repeat instead of letting it edit the old field. Seat
  capability removal (`wl_seat.capabilities` without the
  pointer/keyboard bit) follows the protocol text: the client
  destroys the device object with `wl_pointer.release` /
  `wl_keyboard.release` when bound at v3 or later (below v3 no
  release request exists, so the object is simply forgotten),
  drops the id at once — a retained v≤4 object may spuriously
  restart sending events if the capability is regained — and
  resets all stale state: keyboard modifiers and Caps Lock, the
  retained keymap text, the full repeat configuration (a regained
  keyboard re-sends `repeat_info` before any key), and clipboard
  focus/gesture serial, with any pending paste read cancelled.
  Removal synthesizes `leave`/`blur` events, and a regained
  capability creates fresh pointer/keyboard objects.
- **Router translation.** `desktop_input.desktop_events(ref ev)`
  returns `List[UiEvent]` for `sweat_ui.router`: motion/down/up/axis
  become pointer_move/down/up and wheel (evdev buttons 272/273/274
  map to `PTR_BUTTON_LEFT/RIGHT/MIDDLE`); a key press becomes
  `key_down` (evdev translated to `KEY_*`/ASCII by
  `desktop_key_code`) plus a paired `text_commit` for printable
  text, release becomes `key_up`; Escape is a plain
  `key_down(KEY_ESCAPE)` (the router derives cancel/modal-close);
  keyboard blur becomes `cancel(0, CANCEL_REASON_OS)`; resize/
  configure become `resize`, close becomes `close`; focus, pointer
  leave and scale produce no `UiEvent`. Router apps use
  `poll_events` + `desktop_events` + `route_event`; do not also use
  `pump_app` on the same `InputState` (that would apply twice).
- **Text input v3 / IME.** When the compositor advertises
  `zwp_text_input_manager_v3`, the window binds it and creates one
  text-input object on the seat, owned by `win.ime` — the single
  owner of the one `WlConnection` every protocol user shares.
  Incoming batches arrive as `DESKTOP_EV_IME` events with
  `ev.ime = Option.some(batch)` on done; apply them with
  `ti3_apply_batch(batch, inout field.doc, inout field.view,
  inout field.ime)`, or take their commit strings through
  `desktop_events`. If a batch in the same drain carries commit/
  preedit text, the physical key text that produced it is cleared
  before delivery (`suppress_ime_duplicate_text`), so text inserts
  exactly once. Call `win.sync_editor(field, focused, rect)` every
  frame for the editor: it tracks field id, focus, secret flag,
  document version, caret/anchor bytes and the clamped cursor
  rectangle and sends only changes (nothing when steady and the
  IME state is clean; a resync when the client reports dirty
  state). Enable waits for keyboard focus on this surface. After blur,
  refocusing re-enables text input and republishes the editor state.
  Secret fields never send surrounding text (also enforced
  by the client), use hidden+sensitive hints with password
  purpose, and switching a focused field to secret first clears
  the IM's copy with an empty surrounding text. Surrounding text
  is windowed to the last 4000 bytes on a code-point boundary.
- **Clipboard (text/plain, optional).** When the compositor advertises
  `wl_data_device_manager`, the window binds it at v2 and creates the
  per-seat data device on the same single connection (`win.clip`); a
  compositor without it simply leaves `win.clipboard_available()`
  false and the window works as before. Only `text/plain` UTF-8 is
  supported (`text/plain;charset=utf-8`, `text/plain` or
  `UTF8_STRING` offers), capped at 1 MiB in both directions with
  strict UTF-8/NUL validation — oversize or invalid payloads are
  discarded, never truncated into a delivery. Transfers are
  nonblocking (`poll` with a 0 ms budget from `poll_events`, 5 s
  expiry): the app never stalls on a slow reader, and every pipe fd
  is closed on completion, cancellation, expiry, focus loss or
  `close()`.

  Copy and paste are **explicit-gesture only**. Call them from the
  Ctrl+C/Ctrl+X/Ctrl+V (or menu) handler with
  `win.gesture_serial()` — the serial of the key/button/enter event
  that triggered the action, tracked by the window. Both require
  keyboard focus on the window and that serial to still be the
  latest input serial; rejections (`needs_focus`, `stale_gesture`,
  `unavailable`, …) send nothing on the wire. Paste is
  asynchronous: `clipboard_request_paste` returns `started`, then
  call `clipboard_take_paste_result()` every frame and paste a
  delivered `ClipPasteResult.text` into the focused field (other
  variants — `waiting`, `too_large`, `invalid_text`, `cancelled`,
  `failed` — are delivered once each). The `examples/ui-settings`
  desktop host wires exactly this, with one hardening the sketch
  below omits: at `started` it captures the focused field, the
  editing dialog identity and that field's document version, and
  at delivery it inserts the text through its reducer only while
  keyboard focus, field, dialog and revision are all unchanged —
  a late paste whose target moved (blur, Tab, AT-SPI edit, dialog
  close or a keystroke) is cancelled and dropped, and secret or
  composing fields start no paste at all:

  ```sweat no_run
  module desktop_clip_example.main

  use sweat_ui.desktop (DesktopWindow)
  use sweat_ui.desktop_input (DesktopEvent, keycode_to_action, DESKTOP_EV_KEY)
  use sweat_ui.edit (TextField)
  use sweat_ui.input (ACT_COPY, ACT_CUT, ACT_PASTE)

  /* Per-event clipboard handling for the focused editor field. */
  fn on_editor_key(inout win: DesktopWindow, inout field: TextField, ev: DesktopEvent) io fails IoError -> Unit {
    if ev.kind == DESKTOP_EV_KEY && ev.pressed {
      let action = keycode_to_action(ev.code, ev.mods)
      if action == ACT_COPY {
        let _ = win.clipboard_copy_field(field, win.gesture_serial())?
      } else if action == ACT_CUT {
        let _ = win.clipboard_cut_field(inout field, win.gesture_serial())?
      } else if action == ACT_PASTE {
        let _ = win.clipboard_request_paste(win.gesture_serial())?
      }
    }
    match win.clipboard_take_paste_result() {
      .text(value: t) { let _ = field.paste(t) }
      _ {}
    }
  }
  ```

  The field helpers are the secret-safe path: they go through
  `TextField.copy_selection`, so a secret field yields
  `ClipCopy.secret` (cut still deletes locally) and its plaintext
  never reaches the wire. `win.clipboard_copy_text(text, serial)`
  takes raw text and must never be given a secret value. An empty
  copy clears the selection. While our source owns the selection,
  other clients' pastes are served from `poll_events` — keep
  pumping. `win.close()` destroys the source, so the selection is
  lost unless an external clipboard manager (wlr-data-control)
  retained it; drag-and-drop is not implemented (DnD offers are
  destroyed immediately).
  Publishing nonempty text calls `std.proc.ignore_sigpipe()` so a
  reader that closes its pipe cannot terminate the process. This
  changes the signal disposition for the whole process. Copy fails
  if the disposition cannot be installed.
- **Pointer/wheel.** Motion, distinct left/right/middle button
  down/up and vertical axis events drive `InputState` like
  `UiApp.pump_events`. Horizontal axes are delivered as events but
  not applied.
- **Close.** A compositor close request sets `win.closed`, delivers
  a `close` event and makes `is_open()` false.

## Limitations

- Linux/Wayland only (uses `std.os.poll_fd`); seat bound at
  `min(advertised, 4)` (v4 unlocks `wl_keyboard.repeat_info`;
  v3+ unlocks pointer/keyboard `release` on capability removal;
  v5 pointer frames are not consumed).
- Key repeat is single-key and last-press-wins: a second held key
  does not resume repeating when the newest key is released, it
  must be pressed again. Ctrl/Alt/Super-modified navigation
  (Ctrl+Left word jumps, Ctrl+Backspace) and PageUp/PageDown
  (not mapped by `desktop_key_code`) never repeat. A rate/delay
  change arriving mid-hold applies from the next emitted repeat;
  disabling cancels immediately. Field-to-field editor focus
  changes cancel via `sync_editor` when the app calls it each
  frame (pointer-press, Tab-press, release, blur and IME
  cancellation work without it). Holding
  a printable key while an IME is composing cancels its repeat
  as soon as the first textual batch lands; a repeat already
  emitted in an earlier poll is not retroactively withdrawn.
- Physical-key text is the US evdev layout from `std.wayland`, not
  xkbcommon: the compositor keymap is read into `win.keymap_text`
  but not parsed, so non-US layouts and dead keys on the physical
  path are unsupported. IME composition itself goes through
  text-input-v3.
- Preedit and delete-surrounding batches have no `UiEvent` form;
  router-only consumers lose them (consume `ev.ime` with
  `ti3_apply_batch` for full fidelity).
- No touch, tablet, pointer constraints or drag-and-drop in this
  window (clipboard is text/plain only; see above).
- Scale comes from the first output only; per-output windows are
  not tracked.
- Presentation is CPU `wl_shm` only; DMA-BUF remains the separate
  opt-in `wayland_present` path.

## Tests

```bash
python3 tests/test_sweat_ui_desktop.py --compiler ./build/sweat-stage2
python3 tests/test_ui_live_ime.py --compiler ./build/sweat-stage2 --require-live
python3 tests/test_ui_live_ime_rect.py --compiler ./build/sweat-stage2 --require-live
```

The second test runs real Fcitx5 engines with a private D-Bus session,
Sway compositor and home directory. It requires Hangul, Pinyin, Mozc
and `foot` for the focus switch. It checks multiple preedits followed
by a single commit of `안`, `你好` or `日本`, Pinyin Escape cancellation,
and Hangul blur and refocus. The live flows did not emit
`delete_surrounding`; the wire fixtures exercise that operation.

The third test keeps Pinyin composition active while the editor moves
and the output switches between 1× and 2× scale. A Wayland proxy records
the cursor rectangle sent to Sway. The test compares it with Fcitx5 popup
geometry and candidate positions in screenshots taken with `grim` and
read with Pillow. The pixel checks assume the light Pinyin candidate
window and the popup placement used by Sway 1.12 with wlroots 0.20.

The first test builds two fixtures
(`tests/fixtures/sweat_ui_desktop_probe.swt`,
`tests/fixtures/sweat_ui_wayland_key_injector.swt`), runs the probe
self-test (synthetic pointer/keyboard/`desktop_events`/IME-batch
application, including repeat-key routing) and the inline unit tests
(router translation, IME duplicate suppression, key-repeat timings,
clamps, eligibility and cancellation, seat capability-removal
release/reset over a socketpair mock compositor,
surrounding-text windowing; the
text-input-v3 socketpair protocol fixtures live in
`wayland_text_input.swt`), then — when `sway` is installed — starts
an isolated nested headless sway on a private socket in a short
temp runtime dir, maps the probe window, changes the output scale
to 2, injects real virtual-keyboard keys (Tab, a, b, BackSpace),
press-and-holds Left and BackSpace for ~1.2 s each (the summary's
`repeat_keys >= 1` proves the compositor's `repeat_info` drove the
client-side repeat engine inside the probe window; the hold design
keeps the final text at "a" for any repeat count) and a
virtual-pointer click, screenshots with `grim` when
available, and asserts the probe summary (presents, fullscreen,
scale, key text, repeats, and 160 `sync_editor` calls spanning focus gain,
a secret-field switch and focus loss/regain). The user's desktop
session is not touched.

Clipboard coverage is `tests/test_sweat_ui_clipboard.py`: mock
compositor wire tests over a socketpair (copy/paste sequences,
source-send service, stale-gesture/focus/oversize rejections,
invalid-UTF-8 and oversize paste discards, offer replacement and
`selection(null)`), plus — when `sway`, `wl-copy` and `wl-paste`
are installed — a nested-sway run in which a virtual keyboard
injects real Ctrl+C/Ctrl+V gestures into the probe window and the
independent `wl-paste`/`wl-copy` tools read what the probe copied
and supply what it pastes. Run it with
`python3 tests/test_sweat_ui_clipboard.py --compiler ./build/sweat-stage2`.
`tests/test_ui_settings_clipboard.py` drives the same gestures
through the real `examples/ui-settings` desktop host (filter
copy/paste, a same-batch Ctrl+V+Tab late-paste cancellation, and
the editor dialog's copy/cut/paste/cancel/save over AT-SPI).
