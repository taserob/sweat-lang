# Sweat UI on Linux AT-SPI2: provider over AccessSnapshot, independent client

SWT-084 connects the extended accessibility snapshot
(`sweat_ui.accessibility.AccessSnapshot`: accessible name/description,
text and numeric values, checked/selected/expanded state, ranges,
relations, live regions, secret/hidden flags, modal scope,
window+generation — see `ACCESSIBILITY.md`) to the real Linux
accessibility bus. It is ordinary D-Bus traffic on `org.a11y.Bus`,
implemented with the zero-libc `std.dbus` client in the compiler
standard library. No libc, no FFI, no `--link-c`: provider and client
binaries are zero-libc static PIEs (asserted by the test).

| File | Module | Role |
|---|---|---|
| `src/atspi_types.swt` | `sweat_ui.atspi_types` | Pure mappings: `SemRole` → `AtspiRole` codes/names (incl. `alert`→2, `status`→54 status bar), state sets, actions, extents, D-Bus address parsing, UTF-8 character offsets. No I/O. |
| `src/atspi.swt` | `sweat_ui.atspi` | Provider: serves one `AccessSnapshot` (primary) or legacy `SemanticSnapshot` on the a11y bus, registers with the registry, emits events, and routes AT actions through validated, generation-checked `AccessRequest`s. |
| `src/atspi_client.swt` | `sweat_ui.atspi_client` | Independent client: discovery by probing bus names, typed getters/action/text/value calls, cache bulk read, event capture. Separate process from the provider in tests. |

## Recipe (compile-checked, `no_run`: needs a bus at runtime)

```sweat no_run
module atspi_recipe.main

use std.io (println)
use sweat_ui.accessibility (AccessMeta, AccessPublisher)
use sweat_ui.atspi (AtspiProvider)
use sweat_ui.color (Color)
use sweat_ui.element (Element, ElementStyle, ElementTree)
use sweat_ui.layout (Rect)

fn sty() -> ElementStyle {
  ElementStyle.new(Color.transparent(), Color.rgb(255u8, 255u8, 255u8))
}

fn settings_tree() -> ElementTree {
  var tree = ElementTree.new()
  let root = Element.new(10u32, "group", Rect.new(0.0, 0.0, 480.0, 320.0), sty())
  assert tree.push(root)
  let dialog = Element.new(11u32, "dialog", Rect.new(10.0, 10.0, 460.0, 300.0), sty()).text("Sound Settings").child_of(10u32)
  assert tree.push(dialog)
  let toggle = Element.new(12u32, "switch", Rect.new(20.0, 40.0, 120.0, 30.0), sty()).text("Notifications").on_click(101u32).child_of(11u32)
  assert tree.push(toggle)
  tree
}

fn settings_metas(checked: Bool) -> List[AccessMeta] {
  var metas: List[AccessMeta] = List.empty()
  metas.push(AccessMeta.new(12u32).named("Notifications").with_description("Toggle notifications").with_checked(checked))
  metas
}

fn main() io {
  var publisher = AccessPublisher.new(77u32)
  var tree = settings_tree()
  let metas = settings_metas(false)
  let pub0 = (inout publisher).publish(ref tree, metas, 12u32, 77u32, 11u32)
  if !pub0.ok {
    return
  }
  var snap = (inout publisher).snapshot()
  match AtspiProvider.connect_access("Settings", ref snap) {
    .ok(prov0) {
      var prov = prov0
      println("atspi ready unique={prov.unique_name} registered={prov.registered}")
      let reqs = (inout prov).drain_requests()
      println("queued requests={reqs.len()}")
      var tree2 = settings_tree()
      let metas2 = settings_metas(true)
      let pub1 = (inout publisher).publish(ref tree2, metas2, 12u32, 77u32, 11u32)
      if pub1.ok && pub1.changed {
        var snap2 = (inout publisher).snapshot()
        match (inout prov).update_access(ref snap2) {
          .ok(_) {}
          .err(_) {}
        }
      }
      (inout prov).shutdown()
    }
    .err(_) {
      println("atspi unavailable; application continues without it")
    }
  }
}
```

## Provider lifecycle and generation-checked routing

`AtspiProvider.connect_access(app_name, ref snap)` is the primary
entry point. It does the same bus setup as the legacy
`connect(app_name, ref SemanticSnapshot)` (session-bus `Hello` →
`org.a11y.Bus.GetAddress` → a11y-bus `Hello` → best-effort
`org.a11y.atspi.Socket.Embed` registration with the registry, 3 s
deadline, registry callbacks dispatched inline), then emits
`Cache.AddAccessible` for the root and
every *exposed* node plus `Cache.Ready`. Missing buses fail with
`IoError`; catch it and keep running without accessibility.

Use one `AccessPublisher` per window. The provider audits the initial
snapshot and every update. Generation zero and the maximum `U64` are
reserved. An identical publication is a no-op. A changed snapshot must
have a newer generation and the same window ID. The legacy `update_snapshot`
method cannot replace access metadata. Hiding a parent removes its
descendants from the published tree and suppresses their announcements.
Call `shutdown()` when the window closes.

The contract that makes AT-SPI actions safe is: **the provider never
mutates the model in response to an AT call.**

- Every mutating AT-SPI call (`DoAction`, `Component.GrabFocus`,
  `Value.SetCurrentValue` / `Properties.Set CurrentValue`,
  `EditableText.SetTextContents/InsertText/DeleteText/CutText/
  PasteText`) is translated to an `AccessRequest` stamped with the
  *current* snapshot `window`+`generation` and validated with
  `sweat_ui.accessibility.resolve_request` against the current
  `AccessSnapshot`: window, exhausted/stale generation, existence and
  key uniqueness, parent-chain and relation soundness, checked-state
  sanity, effective-hidden, modal scope, disabled, supported action,
  then kind rules (focusable for focus, action token for invoke,
  known checked state for toggle, finite range-clamped numbers,
  bounded valid-UTF-8 text with no stray control bytes, radio cannot
  be unchecked).
- Accepted non-noop requests are queued (bounded by
  `ATSPI_MAX_PENDING_REQUESTS = 64`; beyond that, actions reply
  `false`) with clamped/checked values taken from the resolution, and
  the AT caller gets `true`. Already-satisfied requests (noop:
  already focused/checked/set) reply `true` and queue nothing.
  Rejected requests (disabled, modal-blocked, hidden, stale,
  unsupported, invalid value/text…) reply `false` and queue nothing.
- The app calls `drain_requests() -> List[AccessRequest]` from its
  event loop, **revalidates each request by generation**
  (`resolve_request` against its current snapshot — a republish
  since the AT call may have staled it), applies accepted requests
  to its own model, republishes through its `AccessPublisher`, and
  calls `update_access(ref new_snap)`. Only then do exposed
  name/state/text/value change.
- `update_access` rejects wrong-window snapshots with `IoError` and
  otherwise diffs with `diff_access`, emitting cache add/remove,
  `ChildrenChanged`, `BoundsChanged`, `StateChanged`
  (checked/selected/expanded/enabled/sensitive/focusable/focused),
  `PropertyChange` (name/description), `TextChanged`, `ValueChanged`,
  `Focus`, and live-region `Announcement`s from
  `announcements_between` (politeness 1/2 from `LIVE_POLITE`/
  `LIVE_ASSERTIVE`). Legacy `update_snapshot(SemanticSnapshot)` still
  works in legacy mode. After `connect_access`, the provider rejects
  `update_snapshot` to preserve visibility and action permissions.
- `poll_once(timeout_ms)` / `serve()` pump the bus; `shutdown()`
  emits cache removals and closes both connections, after which
  clients get bus-level stale errors. Set `SWEAT_ATSPI_DEBUG=1` to
  log dispatches and request rejections to stderr.

## Snapshot mapping (access mode)

Use the object references returned by the provider on its unique bus
name. The root is `…/accessible/root` and the cache is `…/atspi/cache`.
Initially exposed nodes use `/org/a11y/atspi/accessible/<key>`.
Newly exposed nodes use `…/accessible/<key>_<generation>` and retain
that path across consecutive updates while they remain exposed.
Removing or hiding a node retires its path. Reopening a dialog with
the same keys cannot revive a previous editor or Save button. If the
app skips a generation, the provider refreshes every node path because
it cannot tell which nodes disappeared in between. `key_from_object_path`
extracts the logical key; always keep the full returned path for calls.

Effectively-hidden nodes (self or any
ancestor `hidden`) are not exposed: they are absent from children
lists and cache items, and direct calls to their paths reply
`InvalidArgs`. Nodes outside the modal scope remain readable but
their actions/focus/value/text routes reject as modal-blocked.

- Names/descriptions: `Accessible.Name` is the node's accessible
  `name` (falling back to `label`); `Description` is the snapshot
  description. Cache items carry both.
- Roles: as in `atspi_types` (button 43, checkbox 7, dialog 16,
  group 99 grouping, heading 83, image 27, link 88, list 31,
  listitem 32, menuitem 35, progress 42, radio 44, region 110
  landmark, scroll 49, slider 51, switch 62 toggle button, tab 37,
  text 116 static, textbox 79 entry, alert 2, status 54 status bar;
  unknown keeps 67 + verbatim name).
- States: visible/showing (finite positive bounds, not hidden),
  enabled/sensitive, focusable/focused, editable (textbox),
  checked (CHK_TRUE), indeterminate (CHK_MIXED), selected, expanded,
  invalid-entry, required, modal (the modal dialog node).
- Actions: one AT-SPI `click` action when the node's mask supports
  invoke/toggle/set-checked. Checkbox/switch/radio route `click` as
  `AK_TOGGLE` (else `AK_INVOKE`); buttons/links/menuitems/tabs as
  `AK_INVOKE`. `GrabFocus` routes `AK_FOCUS`.
- Text: `Text`+`EditableText` for textboxes (and `Text` for nodes
  with a text value). Reads come from the snapshot's *exposed* value
  text — secret values are redacted to `""` (character count 0) at
  snapshot build and again at exposure. Edits are full-text
  `AK_SET_VALUE` requests computed from the current exposed text.
  Caret offset is provider-local presentation state, validated by a
  focus resolution but not queued (the access model has no caret).
- Value: `Value` for ranged nodes; current/min/max/step from the
  snapshot range (secret values read as 0/`""`). Sets are clamped
  `AK_SET_VALUE` number requests (progress is read-only:
  resolve rejects numeric sets on it).
- Relations (`GetRelationSet`): labelled-by (2), described-by (18),
  controls (3) plus inverse controlled-by (4), error-message (21),
  error-for (22), from the snapshot fields. Legacy mode: empty set.
- Events: `org.a11y.atspi.Event.Object` `StateChanged`,
  `ChildrenChanged`, `PropertyChange`, `TextChanged`,
  `TextCaretMoved`, `BoundsChanged`, `ValueChanged`, `Announcement`
  (all `siiva{sv}`), `Event.Focus.Focus`, and
  `Cache.AddAccessible/RemoveAccessible/Ready` on the cache object,
  plus `Event.Window.Activate/Deactivate` for the window containing
  focus (the window node also carries the `active` state while it
  contains focus, and the initially focused node gets a
  `StateChanged:focused` at connect). Cache wire format is version 2
  (`a((so)(so)(so)iiassusau)`: accessible ref, application ref,
  parent ref, index-in-parent, child count, interfaces, name, role,
  description, states). The field order matters: libatspi keys its
  object cache by the first reference. The client parses both v1
  and v2 replies. State sets (`GetState` and cache items) are the
  two-u32 64-bit bitmask libatspi/atk-adaptor use (bit N = state N),
  not a list of codes; the Sweat client expands them back to codes.
  `Application.GetApplicationBusAddress` returns `""`: we are a
  client of the shared a11y bus with no peer-to-peer server socket,
  and `""` is the documented fallback that keeps libatspi on its
  shared, Hello'd connection (returning the daemon address made
  libatspi open a private connection that never Hellos, dropping
  every direct query).
- Everything else answers properly: properties
  (`Name/Description/Parent/ChildCount/Locale/AccessibleId/
  HelpText`, `Application` toolkit/version/registry-assigned Id,
  `Action.NActions`, `Text.CharacterCount/CaretOffset`,
  `Value.*`), `Introspectable.Introspect` XML, `Peer.Ping`.
  Unknown objects reply `InvalidArgs` (stale/removed/hidden);
  unknown methods/properties reply `UnknownMethod`/
  `UnknownProperty`. Unimplemented interfaces (Table, Collection,
  Document, Hypertext, Hyperlink, Image, Selection, device-event
  controllers, socket hosting) fail loudly.

Legacy `SemanticSnapshot` mode (`connect`/`update_snapshot`/
`drain_actions`, provider-side toggle/text/value mutation) is kept
for compatibility; new wiring should use `connect_access`.

## Independent client

`AtspiClient.connect_address(addr)` connects straight to an a11y bus
address; `connect_via_session("")` does the session-bus lookup.
`find_application(name)` probes unique bus names for a root with
`GetRole == 75`. Typed helpers cover Accessible, Component, Action,
Text, EditableText, Value reads, cache bulk reads and introspection;
replies are serial-matched with a 5 s deadline and signals arriving
meanwhile are stashed (`wait_event`/`has_event`). The client performs
no mutation itself — mutations are the validated requests above,
applied by the app after republish (the test client polls state until
the republished value appears).

## Isolation (never touch the user's desktop)

The a11y bus lives at `$XDG_RUNTIME_DIR/at-spi/bus`. Give the whole
session a private runtime dir plus a private session bus:

```bash
mkdir -m 700 /tmp/atspi-rt
XDG_RUNTIME_DIR=/tmp/atspi-rt dbus-run-session -- ./provider &
./client "unix:path=/tmp/atspi-rt/at-spi/bus,guid=…" live
```

`tests/test_ui_atspi.py` does exactly this, asserts the bus socket is
under the private runtime dir, kills the provider process group, and
asserts a fresh client reports the app stale.

## Verified evidence (this environment)

`python3 tests/test_ui_atspi.py --compiler <cc9>` → `UI_ATSPI_TESTS_OK`:

- Pure mappings native + AArch64/QEMU, incl. `alert=2`, `status=54`.
- Provider/client zero-libc PIEs; no-bus provider exits 2 cleanly.
- Live isolated access-mode session: provider Embed-registers
  (`registered=true`, gen 1); independent client reads names,
  descriptions (`Toggle notifications`), roles (alert 2, status bar),
  extents, cache (13 items, correct descriptions); secret textbox
  reads `[]`/count 0 with name `Password`; disabled button and
  outside-modal button reply `false` to action/focus while remaining
  readable; switch toggle → `REQ kind=4 gen=1` → app republishes
  gen 2 → `CHECKED` true; focus → gen 3; text set/insert → gens 4–5;
  slider set → gen 6; marking the slider secret republishes gen 7
  and its current value then reads `0.000000` (never the previously
  exposed value); Save invoke → action 102 → status `saved`
  gen 8 with `Announcement` received. Provider log shows
  `REQ …`/`PUBLISHED gen=N` progression — mutation only via republish.
- Stale handling: after a jump from generation 8 to 10 with identical
  visible trees, only the new Save path works. The settings test also
  rejects the previous dialog's edit, save and focus calls after reopening.
  After provider removal a new client reports `STALE_OK`.
- Soft libatspi phase: real `Atspi` sees exactly 1 registry desktop
  child.
- **Real Orca phase** (`tests/test_ui_orca.py`, Orca 51.2 from the
  Arch repo extracted into scratch — SHA-256/signature verified, no
  system install — speech-dispatcher `sd_dummy` + libao `null`
  driver, private HOME/XDG_RUNTIME_DIR/session bus, nested headless
  Sway): Orca starts before the app and speaks `Screen reader on.`,
  then the initial focus announcement `Search settings entry`, the
  dialog or its focused `Profile region` editor, then `Changes saved`.
  The test checks the dialog activation event and confirms all three
  utterances in the Speech Dispatcher protocol log. An independent
  libatspi walk through the registry desktop in the same session
  resolves the full Settings tree with ACTIVE/FOCUSED states.
- `tests/check_doc_examples.py` compiles this document's recipe
  (`no_run`: built, needs a bus to run).

## Limitations (measured, not simulated)

- **Registry-aggregated cache:** registryd's own `Cache.GetItems`
  always returns `[]` — that is upstream behaviour
  (`impl_GetItems` in at-spi2-core returns an empty array); clients
  never read the aggregate. libatspi/Orca consume each app's own
  cache (AddAccessible signals + per-app `GetItems`), which is what
  the provider serves. An earlier limitation note blamed the
  environment for libatspi seeing "invalid" objects; the actual
  causes were provider wire bugs, now fixed and covered by
  `tests/test_ui_orca.py`: cache-item fields were ordered
  app/parent/accessible instead of accessible/app/parent (every
  item collapsed onto the root object in libatspi), state sets were
  a list of codes instead of the two-word bitmask, and
  `GetApplicationBusAddress` returned the bus-daemon address
  (libatspi's private connection to it never Hellos, dropping all
  direct queries; returning `""` keeps the shared connection).
- **Announcement lifetime:** announcements use the containing window
  as their source when one exists. A short-lived status can disappear
  while the screen reader is still processing the event. In Settings
  the final confirmation belongs to the main window and survives the
  2.4 s notice timeout. An intermediate `Saving...` belongs to the
  closing dialog and may be skipped.
- Modal-outside nodes stay exposed but inert (actions reject);
  truly inert/non-modal ATK semantics are not modeled beyond
  `resolve_request`.
- Coordinates: `COORD_SCREEN` adds the provider `window_offset`
  (default 0); `VIEW` == `WINDOW`. No window-manager coordinates.
- Text: word boundaries split on ASCII whitespace;
  sentence/line/paragraph granularities return the whole text.
  Character extents use a uniform-width approximation; attribute
  queries return empty sets. Caret is provider-local (see above).
  Clipboard for Copy/Cut/Paste is provider-internal, not the system
  selection. A secret textbox's *name* is its accessible name (e.g.
  `Password`); only its value channels are redacted.
- Relations are forward snapshot fields plus inverse `controls`;
  labelled-by target naming still comes from the target node's own
  exposed name when clients follow it.
- `Component.SetExtents/SetPosition/SetSize` reply `false` (layout
  owns bounds; republish instead). Keyboard/pointer device-event
  controllers and socket hosting of plug apps are not implemented.
- Single-threaded pumping (`poll_once`/`serve` in the app loop);
  `connect_access` may block ~3 s in `Embed` (plus cache settle)
  when a registry is present but unresponsive. The request queue is
  bounded (64); overflow replies `false`, never queues unboundedly.

## Tests

```bash
python3 tests/test_ui_atspi.py --compiler build/sweat-stage2
python3 tests/test_ui_accessibility.py --compiler build/sweat-stage2
python3 tests/test_ui_orca.py --compiler build/sweat-stage2 --require-live
python3 tests/check_doc_examples.py --compiler build/sweat-stage2
```

The Orca test uses an installed Orca or a trusted extracted prefix
(`--orca-root DIR` or `SWEAT_ORCA_ROOT`). It needs Sway, D-Bus, the
AT-SPI bus launcher, PyGObject and Speech Dispatcher with `sd_dummy`.
Without `--require-live` it can skip missing Orca, Sway or bus prerequisites.
