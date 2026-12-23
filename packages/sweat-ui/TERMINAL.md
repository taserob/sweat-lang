# Terminal UI (`sweat_ui.terminal*`) — SWT-095

A zero-libc, GUI-independent terminal surface: cell buffer, focus,
keyboard/mouse decoding, sanitized untrusted text, and incremental
(CSI/SGR) rendering. The same settings model renders at the prescribed
**80×24** and **40×12** sizes. No `unsafe`, no libc, no window dependency;
the Linux tty session (`terminal_tty`) is the only OS-facing piece.

## Modules

| Module | Contents |
|---|---|
| `sweat_ui.terminal` | `TermBuffer`/`TermCell`/`TermStyle`/`TermTheme`, sanitizers, `TermFocus`, `TermKey`/`TermIntent` decoding, `TermRenderer` diff encoder |
| `sweat_ui.terminal_settings` | `TermSettingsView` + `TermSettingRow`/`TermSettingAction` over a parent-owned model |
| `sweat_ui.terminal_tty` | Linux `TermSession`: raw mode, alternate screen, `present()`, `poll_key()`, winsize/resize, restore on `close()`/Drop |

## Quick start (settings model integration)

The parent keeps the values; the view only renders rows and translates
keys into actions. Nothing in your model types needs to change.

```sweat no_run
module settings_example.main

use std.rt (to_usize)
use sweat_ui.terminal (TermBuffer, TermKey, TermTheme)
use sweat_ui.terminal_tty (TermSession)
use sweat_ui.terminal_settings (TermSettingRow, TermSettingsView,
  SET_ACT_ACTIVATE, SET_ACT_CYCLE, SET_ACT_EDIT_COMMIT, SET_ACT_QUIT, SET_ACT_CANCEL)

fn next_theme(current: String, delta: Int) -> String {
  if current == "dark" && delta > 0 { return "light" }
  if current == "light" && delta < 0 { return "dark" }
  current
}

fn main() io {
  var model: List[TermSettingRow] = List.empty()
  model.push(TermSettingRow.toggle(1u32, "Wi-Fi", true))
  model.push(TermSettingRow.choice(2u32, "Theme", "dark"))
  model.push(TermSettingRow.text_row(3u32, "Display name", "Ada"))
  model.push(TermSettingRow.action_row(4u32, "Reset all", "run"))

  var session = TermSession.open() else panic("not a tty")
  var view = TermSettingsView.new()
  let theme = TermTheme.dark()
  var buf = TermBuffer.new(80usize, 24usize)
  loop {
    view.draw(inout buf, model, "Settings", theme)
    let _ = session.present(buf)
    let key = session.poll_key(100i32) else { continue }
    match key {
      .some(k) {
        let act = view.handle_key(model, k)
        if act.kind == SET_ACT_QUIT || act.kind == SET_ACT_CANCEL { break }
        if act.kind == SET_ACT_ACTIVATE && act.id == 1u32 {
          model[0usize].checked = !model[0usize].checked
        }
        if act.kind == SET_ACT_CYCLE && act.id == 2u32 {
          model[1usize].value = next_theme(model[1usize].value, act.delta)
        }
        if act.kind == SET_ACT_EDIT_COMMIT && act.id == 3u32 {
          model[2usize].value = act.text
        }
        match k {
          .resize(cols: c, rows: r) { buf = TermBuffer.new(to_usize(c), to_usize(r)) }
          _ {}
        }
      }
      .none { if session.ended() { break } }
    }
  }
  session.close()
}
```

Without a tty (pipes, tests, sockets), drive the same surface directly:
build a `TermBuffer`, call `TermRenderer.render(inout buf, inout bytes)`
(the caller-owned `Bytes` is appended to and reused), and feed input
bytes through `decode_keys`. `TermBuffer.plain_text()` gives a headless
snapshot for tests.

## Semantics

- **Safety.** Every string entering a cell passes `sanitize_text`:
  ESC/C0/C1 controls, OSC/DCS introducers, DEL, U+2028/2029 and bidi
  controls are dropped whole-grapheme; CR/LF/TAB become a space in
  single-line contexts (structural writers handle them as layout).
  The diff encoder re-sanitizes at emit time, so even a hand-poked
  hostile cell cannot inject escape sequences. Invalid UTF-8 bytes
  (`sanitize_bytes`) become U+FFFD.
- **Wide graphemes.** Width comes from `std.unicode` (`str_width`):
  CJK and ZWJ emoji occupy a head cell plus continuation cells, are
  never split at row edges, and combining sequences stay intact.
  Terminals that disagree on an exotic cluster's width will misalign
  that cluster only.
- **Efficient updates.** `TermRenderer` diffs against the last presented
  frame and emits only changed runs (cursor positioning + SGR + text,
  `ESC[K` for trailing clears). An unchanged frame appends **zero**
  bytes; a cursor-only move emits just the cursor sequences.
  `invalidate()` forces a full repaint (e.g. after external writes).
- **Focus.** `TermFocus` mirrors `sweat_ui.input`: `begin_frame` /
  `register` / `end_frame`, preserving the focused id while it exists.
  Tab/BackTab cycle (wrapping); the settings view adds arrows, j/k,
  Home/End, PageUp/PageDown and mouse-click focus. Disabled and INFO
  rows are skipped. Up/Down wrap around the ends.
- **EOF.** `poll_key()` returns `None` on timeout and also `None` after
  the peer closes stdin (EOF read or `POLLHUP`/`POLLERR`). `session.ended()`
  is the discriminator: true once EOF/HUP is observed and after `close()`.
  Event loops must break when `ended()` is true — otherwise they
  busy-spin (unchanged frames write zero bytes, `poll_key` returns `None`
  immediately, forever). Buffered complete keys are still delivered
  before EOF is reported.
- **Keys.** `decode_key`/`decode_keys` parse arrows/Home/End/Delete/
  PageUp/PageDown/Insert/F1–F12, SGR mouse, bracketed paste (sanitized),
  Alt+char, Ctrl letters, and UTF-8 scalars. A trailing partial sequence
  reports `incomplete` instead of guessing; `decode_key_flush` settles
  it on timeout (lone ESC → Escape). CSI modifier parameters keep the
  base key (Ctrl+Right reads as Right).
- **Streaming caps.** `poll_key` buffers at most 256 KiB of an incomplete
  sequence. An over-cap bracketed paste is delivered once, truncated and
  sanitized; its remaining bytes are discarded up to the real `ESC[201~`
  (likewise CSI/OSC tails up to their terminator) rather than re-decoded
  as keys, so pasted bytes can never inject actions and a terminator
  split across read chunks is still found. Under-cap pastes are retained
  across poll timeouts instead of being flushed piecemeal.
- **Settings actions.** `SET_ACT_ACTIVATE` (toggle flip, action row),
  `SET_ACT_CYCLE` (select, `delta` ±1), `SET_ACT_EDIT_BEGIN/COMMIT/
  CANCEL` (text editor lives in the view; committed text arrives in
  `action.text`), `SET_ACT_QUIT` (Ctrl-C), `SET_ACT_CANCEL` (Escape).
  While editing, keys go to the editor (arrows/Home/End/backspace/
  delete/grapheme-wise) and the row shows a reversed cursor cell.

## Limitations

- `terminal_tty` is Linux-only (std.os termios/poll). The core surface
  is portable; a Windows/Darwin session would be a new `terminal_*.swt`
  file behind the same `TermBuffer`/`decode_keys` contract.
- No SIGWINCH or signal handling: `poll_key` notices size changes by
  polling the winsize (default 80×24 when the query fails/zero).
  Hard-killed processes can leave the tty raw; `close()`/Drop restore
  on all normal paths, including when `open()`'s first write fails
  (cleanup runs before the error is returned).
- Grapheme-wrap only (no word wrap, bidi reordering, IME, or complex
  shaping); styles are SGR attributes + 24-bit color (alpha 0 = default).
- Full repaints after resize/external writes; no scroll-region or
  insert/delete-line optimizations yet.

## Tests

Inline tests in each `terminal*.swt` (run `sweat test
packages/sweat-ui`): sanitizer hostile corpus, wide-grapheme cells at
80×24 and 40×12, encoder injection via poked cells, zero-byte unchanged
frames, key decoding (arrows/mouse/paste/partial UTF-8), and the
settings model at both prescribed sizes including scrolling and text
editing. `terminal_tty` tests assert the no-tty inert path; the live
session path is exercised under a real PTY by
`tests/test_ui_terminal.py` (raw-mode restore on Ctrl-C/Escape/write
failure, unbounded partial paste and escape floods, hostile winsizes
and input bytes).
