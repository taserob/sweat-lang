# Sweat UI controls and accessible themes (SWT-086, SWT-091)

`packages/sweat-ui/src/controls.swt` (`sweat_ui.controls`) provides
composable checkbox, radio group, segmented control, slider,
select/combobox, tabs, menu, tooltip and dialog components.
`packages/sweat-ui/src/theme.swt` (`sweat_ui.theme`) provides the scoped
accessibility values of SWT-086. `sweat_ui.color` gained WCAG luminance
and contrast math (`relative_luminance`, `contrast_ratio`,
`meets_contrast`, `WCAG_AA_TEXT`/`WCAG_AA_LARGE`/`WCAG_AAA_TEXT`/
`WCAG_NON_TEXT`). All additions are additive; existing public APIs
(`Theme.dark/light`, `Gallery` fields `tree/editor/scroll/checked/
overlay/clicks`, widget and element types) are unchanged in shape, and
the gallery's default 640×400 geometry is preserved at scale 1.

This is in-process semantics only. Snapshot JSON is deterministic test
metadata (see [SEMANTICS.md](SEMANTICS.md)); nothing registers with
AT-SPI, UIA or AX, and a scoped theme receives system preference
*values* from the caller — it does not query the operating system.

## Scoped theme (SWT-086)

```sweat
module controls_example.main

use sweat_ui.color (Theme)
use sweat_ui.theme (ScopedTheme)
use sweat_ui.widgets (UiContext)

fn main() io {
  let scoped = ScopedTheme.from_system(Theme.dark(), 2.0, true, true)
  var ctx = UiContext.new(640.0, 400.0, scoped.effective)
  ctx.theme = scoped.effective
  assert scoped.font_size(14.0) == 28.0
  assert scoped.motion_duration(0.3) == 0.0
  print("scoped theme applied")
}
```

- `text_scale` is clamped to 0.75–3.0 (non-positive/NaN becomes 1.0).
  `font_size(base)` scales glyphs fully; `font_size_for(base, rect_h)`
  additionally caps the size to the row so text does not clip.
- `layout_scale()` caps layout growth at 1.5× while glyphs reach 2×+;
  `control_height(base)` grows rows by the layout scale with a
  28px×layout-scale minimum target.
- `high_contrast` swaps in `high_contrast_theme(base)` (polarity matched
  to `base`). `audit_contrast(theme)` checks the 15 foreground/background
  pairs the widgets actually paint and `theme_passes_aa(theme)` reports
  whether every pair meets WCAG AA (4.5:1 text, 3:1 focus indicators
  and accent graphics). All four palettes — built-in dark/light and
  both high-contrast variants — pass all 15 pairs. The built-in button
  tokens were retuned for this: dark `accent` #2563eb (white text
  5.17:1), `accent_hover` #1f6feb (4.63:1), `danger` #d92d20 (4.83:1);
  light `accent_hover` #0a5cad (6.67:1). `danger` is a fill token
  (white button text only), so it is graded on that pair, not as text
  on the surface; selected-tab text likewise uses `text_primary` with
  the accent underline graded as a 3:1 graphic.
- `focus_width()` is 2px normally and 3px under high contrast; every
  control draws an outer ring in `border_focus` at that width when
  keyboard-focused.
- `reduced_motion`: `motion_duration(d)` is 0, `motion_progress` is
  immediately 1, and `advance_tween(tween, dt)` lands on the final
  value on the first advance.

### Dialog at 200%

`dialog_layout(viewport, scoped)` returns dialog/body/close-button
rects guaranteed inside the viewport at any scale: the dialog shrinks
to fit instead of pushing controls off-screen, and CLOSE is anchored
inside it. At scale 1 in 640×400 it reproduces the legacy gallery
geometry exactly (140,100 360×180; CLOSE 172,184 180×40). The gallery
dialog is modal: drawing it clears the underlying hit/focus order
(focus trap), Escape closes via `DialogState.handle_key`, and focus
returns to the trigger through `apply_pending_restore` on the next
non-modal frame.

## Controls (SWT-091)

Each control is a state value with `handle_key(key)` for raw key codes
(Left 37, Up 38, Right 39, Down 40, Home 36, End 35, PageUp 33,
PageDown 34, Space 32, Enter 13, Escape 27), a `draw(...)` that paints
scene primitives and registers hit regions, and semantic `Element`
rows pushed into the caller's `ElementTree` (`checkbox`, `radio`
inside `group`, `slider`, `combobox` + `menuitem`, `tab`, `button` +
`menuitem`, `tooltip`, `dialog`). The application routes raw keys to
the focused control's `handle_key` — the same codes `InputState.on_key`
receives. Pointer clicks toggle/select/set through the normal
`InputState` click path.

| Control | Keys | Notes |
|---|---|---|
| `CheckboxState` | Space/Enter toggle | disabled: no-op |
| `RadioGroupState` | ←/→/↑/↓ move + activate, Home/End | skips disabled options, wraps |
| `SegmentedState` | ←/→, Home/End | activation follows arrows |
| `SliderState` | ←/↓ decrease, →/↑ increase, Home/End, PgUp/PgDn ±10 steps | snaps to `step`, clamps; click track to set; pointer capture while dragging (moves outside the track clamp to the ends, Escape cancels and keeps the dragged value) |
| `SelectState` | closed: ↓/↑/Enter/Space opens; open: arrows move highlight, Enter/Space selects, Escape cancels | popup flips above near the bottom edge |
| `TabsState` | ←/→, Home/End | automatic activation; `panel_rect` for the panel |
| `MenuState` | Enter/Space/↓/↑ opens; arrows move; Enter/Space activates (`last_activated`), Escape dismisses | `draw` returns the activated index or -1 |
| `TooltipState` | Escape dismisses while shown | visible on trigger hover **or** keyboard focus |
| `DialogState` | Escape closes | modal trap in `draw`; focus restore via `apply_pending_restore` |

Disabled options/controls never register a hit region, ignore keys
and clicks, draw in `text_muted`, and publish `disabled=true,
focusable=false`. Group controls take a `base_id` (group element) with
options at `base_id+1+i`; select/menu popup items use `base_id+1000+i`
and the tooltip element uses `trigger_id+5000` — reserve those ranges.

The gallery (`components.swt`) composes all of the above with the
legacy widgets. Setting `gallery.scoped` before a frame applies the
effective theme to the whole gallery; the controls section scrolls
(wheel) when scaled heights overflow a small window, and Tab
traversal scrolls the focused control into view (follow-focus), so
at 200% text scale in the native 640×400 window every control is
reachable by keyboard alone. Slider dragging uses the router's
pointer capture (`InputState.is_captured`): a press captures the
slider, moves anywhere update the value, and release or an
Escape/OS cancel ends the drag without a synthesized click.

### 200% in small windows

The probe proves three sizes at 200% scale: the gallery at 640×400
(Tab reaches checkbox/radio/slider/segmented/tabs/select/menu with
the focused semantic node inside the viewport every frame, audits
valid), and the modal dialog at 480×320 and 320×240 (layout inside
the viewport, Tab trapped on CLOSE, Escape closes and focus
restores to the trigger).

## Tests

```bash
python3 tests/test_ui_controls.py --compiler ./build/sweat-stage2
python3 tests/test_sweat_ui.py --compiler ./build/sweat-stage2
python3 tests/test_ui_semantics.py --compiler ./build/sweat-stage2
```

The controls probe asserts contrast pairs on dark/light/high-contrast
themes (all four palettes pass), captured slider dragging including
outside-track moves, cancel and disabled cases, 200% and
tiny-viewport dialog geometry with keyboard trap/restore, reduced
motion immediacy, every keyboard script above (including disabled
cases), 200% Tab reachability in the real gallery at 640×400, and one
composed app: pointer toggle/set, disabled-click rejection, arrow
activation for select/menu/tabs/segmented, tooltip show/dismiss,
dialog focus trap + click close + focus restoration to the trigger,
with semantic audits valid throughout. It runs natively, with
`--release`, and under QEMU/AArch64 when available. The package now
routes native events through `sweat_ui.router`, so builds need a
compiler whose `std.gui` provides `GUI_EVT_CANCEL` and the
`mods`/`repeat_key`/`text` event fields (see [ROUTER.md](ROUTER.md)).

## Known gaps

- Legacy `widgets` (button, text input, toggle) keep their fixed 14px
  font; scaling applies to the new controls, the dialog and gallery
  layout heights, not to those glyphs.
- Arrow keys must be routed by the application to the focused
  control; `InputState.on_key` alone does not dispatch them to
  controls.
- No OS accessibility bridge: semantic snapshots remain test metadata.
- Below 400px window height at 200% scale the non-modal gallery page
  itself does not fit (its controls section is scrollable, and
  follow-focus keeps Tab reachability where a visible section
  exists); the dialog guarantee is independent of window height via
  `dialog_layout`.
