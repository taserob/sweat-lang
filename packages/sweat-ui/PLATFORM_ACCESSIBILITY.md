# Sweat UI platform accessibility adapters (SWT-085)

Windows **UI Automation** and macOS **NSAccessibility** adapters over the
validated `sweat_ui.semantics` snapshots described in
[SEMANTICS.md](SEMANTICS.md):

- `packages/sweat-ui/src/platform_common.swt` — shared core:
  `HostTable` lifecycle, `uia_bounds` / `ax_frame` conversion,
  `route_common` typed routing, `focus_fallback`, `host_kind()`.
- `packages/sweat-ui/src/platform_uia.swt` — `UiaAdapter`,
  `UiaProvider`, `uia_control_type`, `uia_patterns`,
  `publish_access` over a validated `AccessSnapshot`.
- `packages/sweat-ui/src/uia_native.swt` — optional native Windows
  UI Automation COM bridge behind `windows` + `--features
  uia-native` (see [UIA_WINDOWS.md](UIA_WINDOWS.md)).
- `packages/sweat-ui/src/platform_ax.swt` — `AxAdapter`, `AxElement`,
  `ax_role`, `ax_actions`.

## Native registration

**AX:** Use the [AppKit bridge](PLATFORM_AX_NATIVE.md) to attach a
snapshot to a real `NSView`. The model adapter `AxAdapter` alone
creates no `NSObject` NSAccessibility elements: `register_native()`
returns `ERR_NATIVE_UNAVAILABLE` (8) and `native_bridge_available()`
returns `false` on **every** host, including `macos-aarch64` builds.

**UIA: native registration exists but is opt-in and off by default.**
`UiaAdapter.register_native_hwnd(hwnd)` creates real COM provider
objects (see [UIA_WINDOWS.md](UIA_WINDOWS.md)) only in `windows-x64`
builds compiled with `--features uia-native`, called explicitly by
the app after `publish_access` on its STA window thread. Without
that feature (or off Windows) the same call honestly returns
`ERR_NATIVE_UNAVAILABLE` (8), and the legacy no-argument
`register_native()` always returns 8 on every host because it has no
HWND. Native CI runs `tests/test_ui_native_ci.py` on Windows x64
and macOS ARM64 to exercise the two bridges in process.

For both adapters the snapshot-side contract is implemented and
tested: validated atomic publication, role/pattern mapping, scale
conversion, generation-checked routing back into the app's typed
actions, focus restoration, and cleanup.

## Publication lifecycle

```sweat
module platform_a11y_example.main

use sweat_ui.color (Color)
use sweat_ui.element (Element, ElementStyle, ElementTree)
use sweat_ui.layout (Rect)
use sweat_ui.platform_ax (AxAdapter)
use sweat_ui.platform_common (ERR_OK)
use sweat_ui.platform_uia (UiaAdapter)
use sweat_ui.semantics (snapshot_tree)

fn main() io {
  let style = ElementStyle.new(Color.transparent(), Color.rgb(255u8, 255u8, 255u8))
  var tree = ElementTree.new()
  assert tree.push(Element.new(10u32, "group", Rect.new(0.0, 0.0, 400.0, 600.0), style).text("Settings"))
  assert tree.push(Element.new(11u32, "switch", Rect.new(10.0, 10.0, 120.0, 30.0), style).text("Wi-Fi").on_click(7u32).child_of(10u32))
  assert tree.push(Element.new(14u32, "button", Rect.new(10.0, 130.0, 120.0, 30.0), style).text("Save").on_click(1u32).child_of(10u32))
  let snap = snapshot_tree(ref tree, 11u32)
  var uia = UiaAdapter.new()
  let err = uia.publish(ref snap, 100.0, 50.0, 1.5)  // ERR_OK or ERR_INVALID_SNAPSHOT
  assert err == ERR_OK
  assert uia.generation() == 1u32 && uia.len() == 3usize
  let invoked = uia.invoke(ref snap, 14u32, 1u32)
  assert invoked.err == ERR_OK && invoked.action == 1u32
  var ax = AxAdapter.new()
  let err2 = ax.publish(ref snap, 600.0)
  assert err2 == ERR_OK
  assert ax.generation() == 1u32 && ax.len() == 3usize
  let pressed = ax.press(ref snap, 14u32, 1u32)
  assert pressed.err == ERR_OK && pressed.action == 1u32
  print("PLATFORM_A11Y_EXAMPLE_OK\n")
}
```

UIA native path (validated `AccessSnapshot`, not the legacy semantic
snapshot): `publish_access` runs `audit_access` (zero errors
required), maps checked/selected/expanded/value/range/description/
live fields onto providers, and — once registered — rebuilds the
native tree before committing. A snapshot for a different `window`
than the first published one is rejected with `ERR_WRONG_WINDOW`
(13). Registration, updates, draining queued pattern actions and
cleanup go through `register_native_hwnd` / `update_native` /
`drain_native` / `dispose_native` (plus `handle_getobject` in the
app's WndProc); see UIA_WINDOWS.md for error codes 10–12, threading
and event semantics. `route_access(snap, req)` validates an
assistive request against the AccessSnapshot via
`accessibility.resolve_request` (window/generation/modal/hidden/
clamping rules live there).

- `publish` first runs `audit_snapshot`. Any **error** (duplicate/zero
  keys, missing/cyclic parents, invalid bounds, missing interactive
  label, invalid focus) rejects publication atomically: previous
  providers/elements and generation are untouched. Audit **warnings**
  (zero-size focusable node) do not block.
- A successful publish replaces the whole host-object table and bumps
  `generation` (starting at 1), invalidating all earlier handles.
- `retire(key)` tombstones one host object between publishes.
- `dispose()` tombstones everything, clears providers/elements and
  returns the number of live objects removed; a second call returns 0.
  Republishing after dispose reopens the adapter at the next generation.

## Scale and origin conversion

Snapshot bounds are logical, top-left origin.

- **UIA** (`uia_bounds`): physical screen pixels, top-left origin.
  `left = round((origin_x + x) * scale)`, `right = round((origin_x + x + w) * scale)`,
  `width = right - left` (same for Y), so adjacent elements share edges.
  Non-finite/non-positive scale degrades to 1.0 (`sane_scale`); results
  are clamped well inside `I32`. The caller supplies the window origin
  and DPI scale — the snapshot layer has no window handle to query.
  Test vector: origin (100, 50), scale 1.5, rect (10, 130, 120, 30) →
  `(165, 270, 180, 45)`.
- **AX** (`ax_frame`): AppKit points, bottom-left origin, flipped within
  the window: `y_ax = window_height - (y + h)`. AX reports points, so no
  backing-scale is applied to stored frames; `ax_backing_frame` /
  `AxAdapter.backing_frame(key, scale)` converts to backing pixels for
  hit-test/debug callers only. Test vector: window height 600, rect
  (10, 130, 120, 30) → `(10, 440, 120, 30)`; backing ×2 → y = 880.

## Role and pattern/action mapping

UIA (`uia_control_type` / `uia_patterns` bits
`PAT_INVOKE=1 PAT_TOGGLE=2 PAT_VALUE=4 PAT_RANGE=8 PAT_FOCUS=16 PAT_SCROLL=32
PAT_SELECTIONITEM=64 PAT_EXPAND=128 PAT_SCROLLITEM=256 PAT_SELECTION=512`;
the last four are set by `publish_access` — SelectionItem on
tab/listitem/menuitem, Selection on list/tab containers,
ExpandCollapse on expanded nodes and expandable-role containers,
ScrollItem on children of `scroll` nodes):
button→Button+Invoke, link→Hyperlink+Invoke, menuitem→MenuItem+Invoke,
tab→TabItem+Invoke, checkbox/radio→CheckBox/RadioButton+Toggle,
switch→Button+Toggle (UIA has no Switch control type),
textbox→Edit+Value, slider→Slider+Value+Range, progress→ProgressBar+Range
(read-only), heading→Text (no Heading control type), dialog→Window,
image→Image, list/listitem→List/ListItem, group→Group, region/scroll→Pane
(scroll adds PAT_SCROLL), text/alert/status→Text (alert/status carry
their politeness in the native LiveSetting property), unknown→Custom.
Focusable nodes add PAT_FOCUS.

AX (`ax_role` / `ax_actions` bits
`AXACT_PRESS=1 AXACT_FOCUS=2 AXACT_SET_VALUE=4 AXACT_INCREMENT=8 AXACT_TOGGLE=16`):
button→AXButtonRole, checkbox/switch→AXCheckBoxRole+Press/Toggle,
radio→AXRadioButtonRole, link→AXLinkRole, menuitem→AXMenuItemRole,
tab→AXTabRole, textbox→AXTextFieldRole+SetValue (single-line; the
snapshot has no multiline marker), slider→AXSliderRole+SetValue/Increment,
progress→AXProgressIndicatorRole (read-only), heading/listitem/text→
AXStaticTextRole (no Heading/ListItem role), dialog→AXWindowRole,
image→AXImageRole, list→AXListRole, group/region→AXGroupRole,
scroll→AXScrollBarRole.

Unknown snapshot roles map to UIA `Custom` / AX `AXGroupRole` and keep
the original string in `raw_role` on every provider/element record.
Labels map to UIA `Name` / AX `AXTitle`.

## Routing assistive actions

Client actions never invoke callbacks or coordinates; they return a
typed `RoutedMessage { err, kind, key, action, value, generation }` for
the app reducer, using the node's existing action token — the same
channel as keyboard/pointer input (SWT-083 direction):

- UIA: `invoke`, `toggle`, `set_focus`, `set_value(key, gen, value)`.
- AX: `press`, `toggle`, `set_focus`, `set_value`, `increment(key, gen, value)`
  (value is the requested new value as text; clamping/step semantics
  belong to the reducer).

Rejection order (`route_common`, then the host pattern/action gate):

| Code | Constant | Meaning |
|---:|---|---|
| 1 | `ERR_INVALID_SNAPSHOT` | audit errors blocked publication |
| 2 | `ERR_STALE` | generation mismatch, retired, or never-published key |
| 3 | `ERR_DISPOSED` | adapter disposed |
| 4 | `ERR_DISABLED` | node is disabled |
| 5 | `ERR_NOT_FOUND` | published key absent from the supplied snapshot |
| 6 | `ERR_NOT_FOCUSABLE` | focus route to a non-focusable node |
| 7 | `ERR_UNSUPPORTED` | role has no such UIA pattern / AX action |
| 8 | `ERR_NATIVE_UNAVAILABLE` | bridge gated off (AX always; UIA without `windows` + `--features uia-native`) |
| 10 | `ERR_INVALID_HWND` | UIA `register_native_hwnd(0)` |
| 11 | `ERR_TOO_MANY_NODES` | more than 256 visible UIA elements |
| 12 | `ERR_NATIVE_FAILED` | native load/build failure (incl. HWND rejected by `UiaHostProviderFromHwnd` mapping) |
| 13 | `ERR_WRONG_WINDOW` | AccessSnapshot window differs from the adapter's published window |
| 9 | `ERR_NO_ACTION` | invoke/toggle on a node with action token 0 |

`restored_focus(snap, lost_key)` implements focus restoration
deterministically: keep the lost key if still present, focusable and
enabled; otherwise the next focusable+enabled node after it in snapshot
order, wrapping; if the key is absent, a still-valid snapshot focus,
else the first focusable+enabled node; 0 when none exists.

`to_json()` on each adapter emits deterministic provider/element
metadata for tests. Like snapshot JSON, it is test metadata, not a
live UIA/AX tree.

## Verification

```bash
python3 tests/test_ui_platform_a11y.py --compiler build/sweat-stage2
python3 tests/test_ui_uia_native.py --compiler build/sweat-stage2
python3 tests/test_ui_uia_windows_smoke.py --compiler build/sweat-stage2
python3 tests/test_ui_semantics.py --compiler build/sweat-stage2   # regression
```

Run on this Linux x86_64 workspace (2026-12-22), all passing:

- native (`x86_64-linux`) consumer: publication, UIA/AX mapping,
  routing accept/reject table, retire, atomic rejection, generation
  staleness, focus fallback (keep/remove/wrap), dispose/reopen cleanup,
  scale vectors above.
- `--release` consumer: same assertions.
- `aarch64-linux` consumer under `qemu-aarch64-static`: same assertions.
- `windows-x64` and `macos-aarch64`: cross-build (compile-only) of the
  same consumer succeeds; binaries were **not** run.
- Existing `test_ui_semantics.py` still passes (native/release/AArch64).
- `test_ui_uia_native.py`: AccessSnapshot publication/mapping
  (including `.alert`/`.status` as Text), `route_access`, atomic
  rejection, `uia_visible_nodes`, and Linux gating pass natively,
  in release, and on `aarch64-linux` under QEMU; `windows-x64`
  plain and `--features uia-native` featured cross-builds pass
  compile-only.
- `test_ui_uia_windows_smoke.py`: featured and plain `windows-x64`
  builds pass compile-only here (PE verified, execution skipped on
  this Linux host).

## Untested gaps (explicit)

1. **Screen readers.** The settings flow still needs live Narrator
   and VoiceOver sessions.
2. **Independent clients.** Native tests call the providers directly.
   External client caches, notifications and cross-process action
   dispatch remain unverified.
3. **Richer semantics are partial on the model->native path.**
   `AccessSnapshot` fields (checked/selected/expanded, value,
   range, description, live) reach UIA providers via
   `publish_access`; the legacy `SemanticSnapshot` path has none of
   them (checked state reads back as indeterminate). Relations
   (labelled-by/controls) and announcements are not exposed natively
   yet; the accessible name doubles as Name/Title.
4. **Caller-supplied geometry.** Window origin/DPI scale (UIA) and
   window height (AX) come from the caller; multi-monitor screen
   origins and live DPI changes are not modelled. Frames are
   window-relative.
5. **Approximate roles** listed above (heading, switch, listitem,
   dialog, single-line textbox, scroll) follow each platform's closest
   available role. Full text-range navigation remains incomplete.
6. Model cleanup is verified against the in-process host-object
   table. Native UIA cleanup (refcount-to-zero freeing BSTRs/objects,
   `UiaReturnRawElementProvider` map clearing, `CoUninitialize`
   balance) runs during the Windows smoke test. The test checks
   disposal and re-registration, without measuring OS resource counts.
