# Sweat UI shortcuts: recorder and raised keycaps

`sweat_ui.shortcuts` provides an original, native shortcut recorder and
raised-keycap renderer (inspired by the keycap/recorder pattern in
rune-style UIs; no code reused). A chord is one key code plus a
modifier mask, exactly as `sweat_ui.input` delivers raw key events
(`key: U32, mods: U32, repeat: Bool`; `MOD_CTRL=2`, `MOD_ALT=4`,
`MOD_SHIFT=1`, `MOD_SUPER=8`). The recorder is a plain state machine:
the app routes events to it, draws it each frame, and reads the
committed chord back. It installs no global hooks and mutates nothing
outside its own fields.

## API

```text
pub struct ShortcutChord { pub key: U32, pub mods: U32 }
  ShortcutChord.new(key, mods)   // mods masked to known bits
  ShortcutChord.empty()          // key 0 = "no shortcut"
  chord.is_empty() / chord.equals(other)
  chord.has_ctrl() / has_alt() / has_shift() / has_super()

pub fn chord_display(chord) -> String   // "Ctrl + Shift + P"
pub fn chord_spoken(chord) -> String    // "Control plus Shift plus P"
pub fn chord_cap_labels(chord) -> List[String]  // ["Ctrl","Shift","P"]
pub fn key_label(key) -> String         // "A", "F5", "Space", "Left", ";", ...
pub fn validate_chord(chord, taken, allow_reserved) -> U32
  // CHORD_OK / CHORD_INCOMPLETE / CHORD_RESERVED / CHORD_DUPLICATE
pub fn chord_is_reserved(chord) -> Bool
pub fn chord_taken_by(taken, chord) -> Bool
pub fn chord_rejection_text(code, chord) -> String

pub struct KeycapPress { pub amount: F64, pub tween: Tween }
  press.set_pressed(bool)
  press.advance(ref scoped, dt) -> F64  // reduced motion snaps; a
                                        // completed press pulses back to rest
  press.is_pressed()

pub fn keycap_height(ref scoped) -> F64
pub fn keycap_width(label, font, ref scoped) -> F64
pub fn chord_width(chord, ref scoped) -> F64
pub fn draw_keycap(inout ctx, rect, label, press, ref scoped) -> Unit
pub fn draw_chord(inout ctx, inout tree, ref scoped, base_id, parent, x, y, chord, main_press) -> F64

pub struct ShortcutRecorder {
  pub chord, preview: ShortcutChord     // committed / in-flight candidate
  pub listening, disabled, allow_reserved, require_modifier: Bool
  pub taken: List[ShortcutChord]
  pub status, cancel_reason, live_mods: U32
  pub error_text: String
  pub press: KeycapPress
}
  ShortcutRecorder.new(taken, allow_reserved)
  ShortcutRecorder.with_chord(taken, allow_reserved, chord)
  rec.begin() -> Bool                   // start capture (disabled guard)
  rec.cancel(reason) -> Bool            // REC_CANCEL_ESCAPE/BLUR/PROGRAMMATIC
  rec.on_blur() -> Bool                 // window blur == cancel
  rec.activate() -> Bool                // idle: begin; recording: cancel
  rec.handle_key(key, mods, repeat) -> U32   // REC_STATUS_* result
  rec.handle_key_up(key, mods) -> Unit
  rec.advance(ref scoped, dt) -> F64    // press animation per frame
  rec.register_taken(chord) -> Bool
  rec.clear_chord()
  rec.recorder_height(ref scoped) -> F64
  rec.button_label(label) -> String
  rec.metas(id, label) -> List[AccessMeta]
  rec.draw(inout ctx, inout tree, ref scoped, id, rect, label) -> U32
```

## Recorder behaviour

- **Capture**: while `listening`, feed every raw key-down to
  `handle_key` *before* normal key routing and consume the result.
  Modifier-only key-downs update the live preview caps and keep
  waiting. A complete, valid chord commits, stops listening, and
  pulses the main keycap. Re-recording the already-committed chord
  is allowed.
- **Escape cancels** (plain Escape only), restoring the previously
  committed chord; `on_blur()` (window blur) cancels identically.
  `cancel_reason` records which happened.
- **Auto-repeat is ignored**: repeat key-downs return
  `REC_STATUS_REPEAT_IGNORED`, never commit, and never leave capture.
- **Rejections stay listening** with `error_text` painted in the
  danger colour and exposed via `metas()` description: reserved
  combinations (`Ctrl+Alt+Delete`, `Ctrl+Alt+Backspace`, `Alt+F4`,
  `Alt+Tab`, `Super+Tab`, `Ctrl+Esc`, `Ctrl+Shift+Esc`,
  `Super+Esc`) unless `allow_reserved`, duplicates already in
  `taken`, and — with `require_modifier` — bare keys.
- **Activation**: primary pointer clicks on the recorder toggle
  capture in `draw`. Keyboard Enter/Space does *not* toggle in
  `draw` (while recording they are chord candidates); route them to
  `activate()` yourself when idle and focused.
- **Disabled** recorders never begin, ignore keys/clicks, register
  no hit region, and publish `disabled=true, focusable=false`.

## Keycaps

`draw_keycap` paints a backplate tray, a bottom edge strip, and the
raised cap face; as `press` goes 0→1 the cap travels down by the
strip depth and the strip shrinks, so pressed state is visible in
pixels, not just colour. `draw_chord` lays out a full chord
(Ctrl, Alt, Shift, Super, main key — in that order) with `+`
separators and pushes one `text`-role semantic element per cap.
Sizes come from `ScopedTheme`: height is `control_height(28)`, widths
scale with the layout scale and the scaled font, and
`KeycapPress.advance` honours `reduced_motion` (snaps instantly).

Key codes follow `sweat_ui.input`. The recorder folds ASCII letters
to uppercase for comparisons. Translate platform function keys to
`KEY_F1 + index` (zero-based) to keep F1–F24 distinct from lowercase
letters and Delete. `key_label` covers letters,
digits, F-keys, navigation/editing keys, space/enter/tab/esc, and
common punctuation VK codes; unknown codes display as `Key <code>`.

## Semantics / accessibility

The recorder publishes a `button` element (id) whose label is
`"<label>: Ctrl + K"` (or the bare label when unset/recording), plus
`text` caps parented under it. Merge `rec.metas(id, label)` into your
`AccessMeta` list for the rich snapshot: name
`"<label>: Control plus K"`, description
`"Activate to record a shortcut"` / `"Recording. Press a shortcut,
Escape cancels"` / the rejection reason, and the chord display as
text value.

## ID ranges

Recorder button `id`; its caps `id+1..id+5`. Standalone `draw_chord`
caps `base_id+1+i`. Reserve those ranges, as with `sweat_ui.controls`.

## Example (compile-checked, `no_run`)

```sweat no_run
module shortcuts_recipe.main

use std.io (println)
use sweat_ui.color (Theme)
use sweat_ui.element (ElementTree)
use sweat_ui.input (MOD_CTRL)
use sweat_ui.layout (Rect)
use sweat_ui.shortcuts (ShortcutChord, ShortcutRecorder, KEY_CONTROL)
use sweat_ui.theme (ScopedTheme)
use sweat_ui.widgets (UiContext)

fn main() io {
  var scoped = ScopedTheme.new(Theme.dark(), 1.0, false, false)
  var taken: List[ShortcutChord] = List.empty()
  taken.push(ShortcutChord.new(83u32, MOD_CTRL))  // Ctrl+S is taken
  var rec = ShortcutRecorder.new(taken, false)
  var ctx = UiContext.new(640.0, 300.0, Theme.dark())
  var tree = ElementTree.new()
  let h = rec.recorder_height(ref scoped)
  ctx.begin_frame(640.0, 300.0)
  let _s0 = rec.draw(inout ctx, inout tree, ref scoped, 500u32, Rect.new(20.0, 20.0, 560.0, h), "Shortcut")
  ctx.input.end_frame()
  assert rec.begin()
  let _s1 = rec.handle_key(KEY_CONTROL, MOD_CTRL, false)
  let _s2 = rec.handle_key(80u32, MOD_CTRL, false)
  println("recorded={rec.chord.key} listening={rec.listening}")
}
```

## Tests

```bash
python3 tests/test_ui_shortcuts.py --compiler build/sweat-stage2
```

Native + AArch64/QEMU: labels/validation/state machine, semantic
audit, scaling, reduced-motion snapping, keyboard and pointer
activation, and rendered-pixel checks (idle vs pressed faces differ,
PNG snapshot written).
