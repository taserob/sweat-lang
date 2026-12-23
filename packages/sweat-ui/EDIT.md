# Bounded text editing (`sweat_ui.edit`, `edit_ime`, `edit_multi`, `wayland_text_input`)

Reusable single-line fields and multi-line documents with grapheme-safe
selection, bounded undo, bounded clipboard payloads, secret-field handling,
IME composition, a real Wayland text-input-v3 wire binding, and views over
one shared versioned document.

## Settings consumer quickstart

```sweat
module doc_quickstart.main

use sweat_ui.color (Theme)
use sweat_ui.edit (text_field, secret_field)
use sweat_ui.input (ACT_BACKSPACE)
use sweat_ui.layout (Rect)
use sweat_ui.widgets (UiContext, draw_text_field)

fn main() io {
  var ctx = UiContext.new(400.0, 120.0, Theme.dark())
  ctx.begin_frame(400.0, 120.0)
  var name = text_field(1u32, "Ada", "Your name")
  var password = secret_field(2u32, "hunter2", "Password")
  ctx.input.focused_id = 1u32
  let _ = name.handle_action(ACT_BACKSPACE, false)
  let pasted = name.paste("a Lovelace")
  assert pasted
  assert name.value() == "Ada Lovelace"
  match password.copy_selection() {
    .some(_) { assert false }
    .none {}
  }
  assert password.display_text() == "\u{25CF}\u{25CF}\u{25CF}\u{25CF}\u{25CF}\u{25CF}\u{25CF}"
  draw_text_field(inout ctx, inout name, Rect.new(16.0, 16.0, 220.0, 36.0))
  draw_text_field(inout ctx, inout password, Rect.new(16.0, 60.0, 220.0, 36.0))
  print(name.value())
}
```

`TextField` methods: `value`, `set_value`, `insert_text`, `paste`,
`backspace`, `delete_forward`, `move_left/right`, `move_word_left/right`,
`move_home/end` (all with an `extend: Bool` selection flag), `select_all`,
`undo`, `redo`, `copy_selection`, `cut_selection`, `handle_action` (maps
`sweat_ui.input` actions plus `EDIT_ACT_WORD_LEFT/RIGHT/HOME/END`),
`display_text`/`masked_text`, `placeholder_text`, `snapshot`, `wipe`.

Copy/paste/cut go through the host clipboard explicitly:
`copy_selection()` returns the bounded payload (or `Option.none`), the host
writes it, and `paste(text)` inserts clipboard text as one undo step.

## Modules

| Module | Surface |
|---|---|
| `sweat_ui.edit` | `Document` (versioned lines), `EditView` (caret/selection/scroll per view), `TextField`, `EditLimits`, grapheme helpers (`snap_down/up`, `prev/next_boundary`, `word_left/right_in_line`) |
| `sweat_ui.edit_ime` | `ImeComposition` state machine, `ImeEvent`, platform adapters and UTF-8/UTF-16 conversion |
| `sweat_ui.edit_multi` | `view_visible_range`, `view_scroll_to_caret/by/to_line`, `view_page_up/down` |
| `sweat_ui.wayland_text_input` | `zwp_text_input_v3` v1 wire client: XML-exact encoders/decoder, commit-count serial buffering (`handle_message`/`poll_next`), focus lifecycle, secret suppression, bounded batches |
| `sweat_ui.widgets` | `draw_text_field(ctx, field, rect)`, `draw_multiline_editor(ctx, id, doc, view, rect, line_height, font_size)` |

## Semantics and bounds

- **Validation before mutation.** Invalid UTF-8, control characters (except
  tab), oversized results and newlines in single-line documents are rejected
  with text, selection, caret, version and history unchanged.
- **Limits.** `limits_single()` 4096 B / 1 line / 100 undo / 4096 B clipboard;
  `limits_secret()` 1024 B / 1 / 50 / clipboard disabled; `limits_multi()`
  16 MiB / 1,000,000 lines / 200 undo / 1 MiB clipboard. Tune the public
  `EditLimits` fields per field or document.
- **One edit = one undo step** (typing, paste, IME commit, selection
  replacement, surrounding-delete). Undo history is bounded; the oldest steps
  drop off. `Document.version` increments on every successful mutation
  (including undo/redo); `replace_range_versioned` rejects stale edits.
- **Graphemes.** Movement, deletion, word jumps and selection snap to UAX #29
  extended grapheme clusters, so combining marks, ZWJ emoji, flags and
  keycaps are never split. Word-left lands on a word start; word-right lands
  on the next word start (start of line/line end at edges).
- **Secrets.** A secret field masks display with bullets, `copy_selection`
  and `cut_selection` return `Option.none` (cut still deletes locally),
  `snapshot().text` is empty, and the widget never paints plaintext.
  `wipe()` zeroizes owned buffers best-effort and clears history. Undo within
  a secret field still works in memory; do not persist snapshots of secrets.
- **Shared multi-line documents.** Several `EditView`s can share one
  `Document`; scroll positions stay independent, positions clamp on each
  view's next operation after another view edits, and
  `view_visible_range` is O(1) so rendering touches only visible lines
  (verified at 100,000 lines in tests).

## IME (SWT-078)

Preedit lives only in `ImeComposition` until one commit replaces the captured
range as a single undo step. Cancel (including focus loss surfaced as cancel)
leaves text, selection and version intact; a commit against a newer document
version is rejected and leaves the document intact. An empty commit is a
cancel-equivalent (it deletes nothing).

Hosts feed platform-neutral events:

```sweat
module doc_ime.main

use sweat_ui.edit (document_empty, limits_multi, new_view, new_composition, ime_rect_zero)
use sweat_ui.edit_ime (ime_start, ime_apply_event, ImeEvent, IME_PLATFORM_WAYLAND_V3)

fn main() io {
  var doc = document_empty(limits_multi())
  var view = new_view()
  assert doc.insert_text(inout view, "ab")
  var comp = new_composition()
  let _ = ime_start(ref doc, ref view, inout comp, ime_rect_zero())
  let _ = ime_apply_event(IME_PLATFORM_WAYLAND_V3, inout doc, inout view, inout comp, ImeEvent.preedit(text: "\u{306B}", cursor: 3usize))
  assert doc.text() == "ab"
  let _ = ime_apply_event(IME_PLATFORM_WAYLAND_V3, inout doc, inout view, inout comp, ImeEvent.commit(text: "\u{306B}\u{307B}"))
  assert doc.text() == "ab\u{306B}\u{307B}"
  print(doc.text())
}
```

Adapter mapping (the translation layer is implemented and unit-tested):

- **Wayland `zwp_text_input_v3`**: handled by the wire binding in the next
  section (v1 wire format, byte-count `delete_surrounding_text`, nullable
  preedit/commit strings, commit-count `done` serials).
- **Cocoa `NSTextInputClient`**: marked text is the preedit; selection
  locations are UTF-16 units — `cocoa_marked_cursor_byte` converts to the
  byte cursor `ime_update` wants.
- **Windows TSF**: composition string is the preedit; UTF-16 endpoints ->
  `tsf_selection_bytes`. Candidate rects arrive in window coordinates.

UTF-16 helpers reject unpaired surrogates and mid-pair offsets:
`utf8_to_utf16_units`, `utf16_units_to_utf8`, `utf16_offset_to_utf8_byte`,
`utf8_byte_to_utf16_offset`.

## Wayland text-input-v3 wire binding

`sweat_ui.wayland_text_input` is a client for
`zwp_text_input_manager_v3` / `zwp_text_input_v3` over `std.wayland`,
bound at **version 1** and following
`text-input-unstable-v3.xml` exactly for that surface:

- Requests: `destroy`(0), `enable`(1), `disable`(2),
  `set_surrounding_text`(3; string, cursor int, anchor int),
  `set_text_change_cause`(4), `set_content_type`(5; hint, purpose — in
  that XML argument order), `set_cursor_rectangle`(6), `commit`(7).
  There is no `set_selection` request; selection travels only as the
  cursor/anchor offsets in `set_surrounding_text`.
- Events: `enter`(0)/`leave`(1) carry a surface object,
  `preedit_string`(2) has a nullable string plus two signed byte cursors
  (-1,-1 hides the cursor), `commit_string`(3) is nullable,
  `delete_surrounding_text`(4) lengths are **UTF-8 bytes**, and
  `done`(5) carries a serial equal to the number of `commit` requests
  this client has sent (it repeats until the client commits again).

State requests are double-buffered: nothing applies until `commit`, so
`focus_in` sends enable, surrounding text, cause, content type and cursor
rectangle, then commits; `focus_out` disables and commits. Batches are
applied in the XML done order (drop old preedit, delete surrounding bytes,
insert commit string, install new preedit) as a single document edit.
A `done` whose serial differs from our commit count still applies, but
sets `state_dirty`: resend pending state and `commit_state()` to resync.
When one batch both commits text and begins the next preedit, the new
preedit starts as an empty range *after* the committed text (never
covering it), and during preedit the view selection/caret are left at the
composition range — the in-preedit cursor is `comp.cursor`.
If another view changes the document during composition, the old range
is revoked. The next batch clears the stale composition and returns zero
without editing the document. A null or empty preedit clears the preview.
Buffering is bounded (64 events / 128 KiB text per batch; overflow drops
the batch), surrounding text is capped at 4000 bytes, and when
`wt.secret` is true no surrounding text or cause request is ever sent
(the binding never stores surrounding text itself).

Separate Wayland host integration: record the
`zwp_text_input_manager_v3` global (name/version) during registry scan,
`bind_manager` + `create_text_input`, call `focus_in`/`focus_out` on
editor focus changes, forward each incoming message for `wt.object` to
`handle_message` (or use `poll_next` when the host has no dispatch loop of
its own), apply returned batches with `ti3_apply_batch`, and refresh
`update_cursor_rectangle`/`update_surrounding_text` + `commit_state()` on
caret moves, surface scale changes and document edits. This example needs
a live compositor, so it is compile-checked only (`no_run`):

```sweat no_run
module doc_wayland_host.main

use std.wayland (WlConnection)
use sweat_ui.edit (document_empty, limits_multi, new_view, new_composition, ImeRect)
use sweat_ui.wayland_text_input (ti3_new, ti3_apply_batch, TI3_CAUSE_OTHER, TI3_HINT_NONE, TI3_PURPOSE_NORMAL)

fn main() io {
  let conn = WlConnection.connect("/run/user/1000/wayland-0") else panic("connect")
  var wt = ti3_new(conn, 3u32)
  wt.bind_manager(2u32, 7u32, 2u32) else panic("bind manager")
  let object = wt.create_text_input() else panic("create text input")
  assert object != 0u32
  var doc = document_empty(limits_multi())
  var view = new_view()
  assert doc.insert_text(inout view, "ab")
  var comp = new_composition()
  let rect = ImeRect(x: 10.0, y: 20.0, w: 200.0, h: 30.0)
  wt.focus_in("ab", 2usize, 2usize, TI3_CAUSE_OTHER, rect, TI3_HINT_NONE, TI3_PURPOSE_NORMAL) else panic("focus in")
  var applied = 0usize
  while applied == 0usize {
    let batch = wt.poll_next() else panic("poll")
    match batch {
      .some(b) { applied = ti3_apply_batch(ref b, inout doc, inout view, inout comp) }
      .none {}
    }
  }
  wt.focus_out() else panic("focus out")
  print(doc.text())
}
```

Wire conformance evidence, two independent layers:

- `python3 -B tests/test_ui_wayland_wire.py` parses the installed
  protocol XML at runtime, derives v1 opcodes and argument order from it,
  packs expected messages with plain `struct`, and compares them byte for
  byte against this binding's encoders (and oracle-built event payloads
  against its decoder). It prints `TI3_ORACLE_CONFORMANCE_OK`.
- The in-module mock-compositor tests (socketpair) cover session logic
  the oracle cannot: serial buffering/repeats, stale-state resync,
  leave/focus-out discard, bounded-batch overflow, secret suppression and
  byte-count delete application.

## Outstanding host verification

- The Wayland wire binding is verified against the XML-derived Python
  oracle and the socketpair mock compositor, not yet against a live
  compositor session; candidate-window position after scrolling/scaling
  on a real host still needs that check.
- The opt-in [Cocoa bridge](tests/cocoa_ime_smoke/README.md) and
  [Windows IMM32 binding](WINDOWS_IME.md) have multilingual regression
  tests with injected events. Live macOS and Windows input methods still
  need separate checks. TSF support is limited to event conversion.
- Secret wiping is best-effort over owned `String` buffers
  (`std.zeroize.zeroize_string`); shared CoW buffers and host clipboard
  contents are outside its reach.

## Tests

```bash
./build/sweat-stage2 test packages/sweat-ui
```
