# Sweat Studio

Studio is a preferences window with a searchable command palette, a
shortcut recorder, light and dark themes, compact rows, motion preferences
and a two-step reset. All changes last for the current session. The
permissions page shows example states. It never requests system access.

From the repository or an extracted SDK:

```sh
sweat build examples/ui-studio --release -o studio
./studio --desktop
./studio --scene shortcuts --png shortcuts.png
./studio --scene search --tree
```

`--desktop` requires Linux Wayland. The window uses Noto Sans or DejaVu
Sans when available at a known system path. Pass `--font FILE` to choose
a TrueType face (up to 32 MiB). Headless rendering uses the built-in
bitmap font unless you specify a file, so CI can compare pixels across
machines. `--tree` prints the audited accessibility snapshot as JSON.
This example does not register a screen reader provider. See
[Workspace settings](../ui-settings/README.md) for a live AT-SPI host.

## Try the controls

- Press **Ctrl+K**, type `theme`, then press **Enter** to switch to
  light mode. **Up**, **Down**, **Home** and **End** move the selection.
  **Backspace** removes the last grapheme and **Escape** dismisses the
  palette. **Super+K** also works if the compositor forwards it.
- On **Shortcuts**, click **Record** or focus it with **Tab** and press
  **Enter**. Choose a letter, digit or F1–F12 with Ctrl, Alt or Super to replace
  **Ctrl+D**. The new shortcut toggles compact rows. Escape or focus
  loss cancels recording. The example uses the US physical keyboard map.
- On **Appearance**, enable **Reduce motion** for an immediate switch.
  **Restore defaults** requires two activations within four seconds.
  Tab, Escape, window blur or another action cancels the pending reset.

Use `--list-scenes` to list the ten snapshot states. From a source
checkout, `python3 tests/test_ui_studio.py --compiler build/sweat-stage2`
checks semantic and pixel parity. Add `--wayland` to drive a real
window on an isolated headless Sway compositor.

## Reuse the components

- [`sweat_ui.palette`](../../packages/sweat-ui/src/palette.swt):
  `CommandPalette.add` accepts up to 256 unique IDs in `1..0x70000000`,
  single-line UTF-8 titles up to 128 bytes and keywords up to 256 bytes.
  Add commands before `open`. Feed text with `insert` (128-byte limit),
  navigation with `key`, and primary clicks with `activate`. Matching
  prioritizes prefixes, then substrings, keywords and ASCII subsequences.
  Ties preserve insertion order. Render `view` with at least 180 logical
  pixels in width and two scaled row heights plus 40 in height. Only
  register the modal controls while it is open.
- [`sweat_ui.preferences`](../../packages/sweat-ui/src/preferences.swt):
  `Preferences.switch_row` and `switch_transition` reserve five keys
  beginning at `id` and return `AccessMeta` for the switch.
  `permission_row` reserves four keys. Its **Request** button emits
  `id + 3`; the host supplies the resulting state. `Confirmation.press`
  takes a stable action ID, monotonic milliseconds and a repeat flag.
  Call `cancel` when the target or focus changes.
- [`sweat_ui.shortcuts`](../../packages/sweat-ui/SHORTCUTS.md):
  the recorder draws keycaps directly and publishes matching semantic
  nodes. Keep these nodes out of a second paint pass.
