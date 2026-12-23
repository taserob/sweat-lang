# Workspace settings

This example uses one settings model for a Linux Wayland window, an editable
terminal view and two deterministic scenarios. All changes stay in memory.

From the repository or extracted SDK root, with `sweat` on your path:

```sh
sweat build examples/ui-settings --release -o settings
./settings --desktop
./settings --desktop --atspi
./settings --terminal
```

In the Wayland window, type to filter, Tab to a row and press Enter to
edit it. Enter saves the change. Escape cancels the edit. Close the window
to exit. Ctrl+C/Ctrl+X/Ctrl+V copy, cut and paste the focused filter or
editor field through the compositor clipboard; a paste is applied only
while the same field still has focus at the same document revision, so
a late paste after Tab, an AT-SPI edit or closing the dialog is dropped.
The host uses the US physical-key fallback and text-input-v3
when available. Pass `--font FILE` to select a TrueType font with the
glyphs you need. The window uses logical coordinates and renders at the
compositor's output scale. Interactive sessions do not record traces.

Choose **Compact rows** to reduce the vertical spacing. The optional
`--atspi` flag publishes this window to the Linux accessibility bus.
Clients can focus controls, toggle compact rows, filter the list, edit
values and save. The window checks each request against the current
snapshot and announces the save result. If the bus is unavailable,
keyboard and pointer controls keep working.

In the terminal:

Use the arrow keys or Tab to choose a row. Enter starts or commits an
edit. Escape cancels an edit, or exits when you are browsing. Search
filters the setting names. Select Sort to reverse the order.

## Rendering

The graphical and scripted hosts use the [CPU frame cache](../../packages/sweat-ui/CACHE.md).
Pass `--no-frame-cache` to force a full redraw. The terminal host is independent.

## Reproduce the window scenario

```sh
./settings --png initial.png
./settings --keyboard
SWEAT_MCP_EXEC=1 ./settings --keyboard --record keyboard.json
```

The default run uses generation-checked assistive requests. `--keyboard`
uses the event router. Both run without a display, filter and sort the
rows, open Profile region, cancel one composition and commit another.
A simulated five-second delay times out the first save. Its late reply
is rejected. The retry restores focus to the edited row, then the
window closes with no pending work.

The desktop host rechecks queued assistive actions before dispatch.
`sweat test examples/ui-settings` covers reopening the same dialog and
receiving a late edit, focus request or save. The [live AT-SPI test](../../tests/test_ui_settings_atspi.py)
also checks that the old D-Bus paths stop working while the new controls
remain usable.

The [Orca test](../../tests/test_ui_orca.py) checks initial focus,
dialog activation and the spoken save confirmation in a private Sway
session. It uses a silent Speech Dispatcher driver. The separate
[Fcitx5 probe](../../tests/test_ui_live_ime.py) exercises the same
Wayland text-input adapter with Korean, Chinese and Japanese engines.

`--png` writes the opening frame. `--font FILE` selects a TrueType font.
The recording contains frame events, focus, layout and semantic checks.
Search, editor and profile values are redacted, and pixels are excluded.
Only enable execution for trusted code. `SWEAT_MCP_READ_ONLY=1` prevents
recording even when execution is enabled.
