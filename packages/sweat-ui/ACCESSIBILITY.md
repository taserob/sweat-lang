# Sweat UI accessibility: extended nodes and validated action routing

`packages/sweat-ui/src/accessibility.swt` (module `sweat_ui.accessibility`)
provides extended semantic nodes and assistive actions translated to the
same typed messages as keyboard and pointer input, on top of the existing
`sweat_ui.semantics` snapshot/audit layer and `sweat_ui.element` keyed tree.

Snapshot JSON is deterministic in-process test and host-adapter metadata.
Publish a snapshot through the [Linux AT-SPI provider](ATSPI.md) to
make it available to Orca. A host adapter or test submits a typed
`AccessRequest` without coordinates, callbacks or pointers and
receives either a rejection code or the consumer's own typed `Msg`.
Validation fails closed: malformed snapshots, ambiguous relationships,
oversized or malformed request text, non-finite numbers, and an exhausted
publisher generation all reject rather than authorize.

## Why sidecar metadata

`Element` carries only `key/parent/role/label/bounds/action/focusable/
disabled`, and this change does not modify it. Consumers supply an
`AccessMeta` per element key; `snapshot_access` merges it over the core
`SemanticSnapshot` (from `snapshot_tree`, unchanged) into an
`AccessSnapshot`. Existing `snapshot_tree`/`diff_snapshots`/`audit_*`
consumers are unaffected. `sweat_ui.semantics` gained the `alert` and
`status` roles used for error/live text.

```sweat
module publisher_example.main

use sweat_ui.color (Color)
use sweat_ui.element (Element, ElementStyle, ElementTree)
use sweat_ui.layout (Rect)
use sweat_ui.accessibility (AccessMeta, AccessPublisher)

fn main() io {
  var tree = ElementTree.new()
  let style = ElementStyle.new(Color.rgb(20u8, 100u8, 220u8), Color.rgb(255u8, 255u8, 255u8))
  assert tree.push(Element.new(12u32, "switch", Rect.new(10.0, 10.0, 120.0, 30.0), style).text("Dark mode"))
  var metas: List[AccessMeta] = List.empty()
  metas.push(AccessMeta.new(12u32).named("Dark mode").with_checked(false))
  var publisher = AccessPublisher.new(7u32)
  let published = publisher.publish(ref tree, metas, 0u32, 7u32, 0u32)
  assert published.ok && published.changed && published.generation == 1u64
  let republished = publisher.publish(ref tree, metas, 0u32, 7u32, 0u32)
  assert republished.ok && !republished.changed
  print("generation={publisher.generation} republished_changed={republished.changed}\n")
}
```

## Extended nodes

`AccessNode` mirrors the core `SemNode` fields and adds:

| Field | Meaning |
|---|---|
| `name` | Accessible name: meta name, else element label (redacted to `""` for secret nodes) |
| `description` | Meta description (also reachable via `described_by`) |
| `value_text` / `value_num` + `has_value_text` / `has_value_num` | Current value; secret text and numeric values are stored redacted (`""` / `0.0` with `has_value_num == false`) |
| `checked_state` | `CHK_NONE` 0, `CHK_FALSE` 1, `CHK_TRUE` 2, `CHK_MIXED` 3 (switch/checkbox/radio) |
| `selected`, `expanded` | Tab/list-item/menu-item/radio selection; disclosure expansion |
| `has_range`, `min_value`, `max_value`, `step` | Slider/progress range (progress defaults to 0..100, the ARIA default; a slider must supply one) |
| `labelled_by`, `described_by`, `controls`, `error_message`, `error_for` | Single-target relations (`controls` is a list); error pairs must be bidirectionally consistent once visible |
| `invalid`, `required` | Field error/required state |
| `live` | `LIVE_OFF` 0, `LIVE_POLITE` 1, `LIVE_ASSERTIVE` 2 |
| `secret`, `hidden`, `is_modal` | Redaction, visibility (also inherited from ancestors), dialog root |
| `actions_mask` | Effective supported actions (meta override or role-derived, plus `AK_FOCUS` for enabled focusable nodes) |

Role-derived actions when `AccessMeta.actions_mask == 0`:
button/link/menuitem/tab/radio → `AK_INVOKE`; switch/checkbox →
`AK_INVOKE | AK_TOGGLE | AK_SET_CHECKED`; slider/textbox → `AK_SET_VALUE`;
everything else → none. `AccessMeta` builders: `named`, `with_description`,
`with_text_value`, `with_number_value`, `with_checked`, `with_range`,
`as_secret`, `as_hidden`, `with_live`, `with_actions`; all other fields are
public for direct assignment.

`snapshot_access(ref tree, metas, focused, window, generation, modal_key)`
keeps source order and drops nothing (first meta per key wins; duplicate
and orphan meta keys are recorded on the snapshot for the audit). Modal
scope is explicit: `modal_key` names the dialog root, and a node is inside
the modal scope iff it is that node or its descendant.

### Publisher: generations, one change per transition, announcements

`AccessPublisher.publish` is the stateful entry point a settings screen
uses per frame:

- First publish: generation 1, diff = everything added.
- Republishing an identical tree (empty diff, same focus/modal) keeps the
  generation and emits nothing — in-flight requests are not staled.
- Any real change bumps the generation by exactly one, yields one
  `AccessChange` per changed key (`ACC_CHG_*` bits continue the semantics
  `CHG_*` numbering), and at most one `AccessAnnouncement` per live node
  whose exposed text (name/description/non-secret value) was added or
  changed. Clearing an error announces once with empty text.
- The snapshot's duplicate/orphan meta key lists are part of its
  identity: if only they change, `diff_access` reports `meta_changed`
  (non-empty diff), so the publisher still bumps the generation and
  replaces the snapshot — pre-change requests go stale and the audit
  sees the ambiguous metadata instead of silently keeping the old
  snapshot.
- Publishing for a different window than the publisher's is rejected
  (`ACC_REJ_WRONG_WINDOW`) and changes nothing.
- `ACC_GENERATION_MAX` (`u64` max) is a reserved sentinel, never a usable
  generation. At exhaustion a changed publish is rejected
  (`ACC_REJ_GENERATION_EXHAUSTED`) and the current snapshot is kept
  untouched — no wraparound, no overflow trap; republishing the identical
  tree still succeeds as a no-op. Resolving any request against a
  snapshot carrying the sentinel also fails closed.

Secret values compare post-redaction: editing a password or a secret
numeric value emits no `ACC_CHG_VALUE`, no announcement text, and never
appears in snapshot JSON — including when the secret arrived only as a
source `Element.label`. (`ElementTree.to_json` in the element module
still prints labels — consumers must not store secrets in
`Element.label`.) Non-finite numbers in a hostile snapshot serialize as
JSON `null` per field, so snapshot JSON always parses.

### Audits

`audit_access(ref snap) -> AuditReport` runs the semantics audit (codes
1–12, on a reconstructed core snapshot whose label falls back to the
accessible name) plus extended checks. Relevant new codes
(`ACC_ISSUE_*` constants): 101 missing name (interactive), 102 missing
checked state, 103 checked on wrong role / mixed outside checkbox,
104 missing value (slider/textbox), 105 invalid range or out-of-range
value, 106/107 invalid `labelled_by`/`described_by`, 108 invalid
`controls`, 109 invalid error relation, 110 invalid live value,
111 live on wrong role (warning), 112 selected on wrong role (warning),
113 expanded on wrong role (warning), 114 invalid modal root/consistency,
115 hidden focusable, 116 duplicate meta, 117 orphan meta, 118 slider
without range, 119 relation cycle, 120 checked state out of enum,
121 unredacted source label or value on a manually edited secret node,
122 invalid field without an error message (warning).

## Assistive-action routing

```sweat
module routing_example.main

use sweat_ui.color (Color)
use sweat_ui.element (Element, ElementStyle, ElementTree)
use sweat_ui.layout (Rect)
use sweat_ui.runner (Cmds, Update)
use sweat_ui.accessibility (AccessMeta, AccessPublisher, AccessRequest, route_request)

pub struct Model {
  pub dark: Bool
}

pub enum Msg {
  toggle_dark
}

fn update(model: Model, msg: Msg, cmds: Cmds[Msg]) -> Update[Model, Msg] {
  var m = model
  match msg {
    .toggle_dark { m.dark = !m.dark }
  }
  Update(model: m, cmds: cmds)
}

fn on_action(action: U32) -> Option[Msg] { Option.none }
fn on_toggle(key: U32) -> Option[Msg] { Option.some(Msg.toggle_dark) }
fn on_set_checked(key: U32, checked: Bool) -> Option[Msg] { Option.none }
fn on_set_number(key: U32, value: F64) -> Option[Msg] { Option.none }
fn on_set_text(key: U32, text: String) -> Option[Msg] { Option.none }
fn on_focus(key: U32) -> Option[Msg] { Option.none }

fn main() io {
  var tree = ElementTree.new()
  let style = ElementStyle.new(Color.rgb(20u8, 100u8, 220u8), Color.rgb(255u8, 255u8, 255u8))
  assert tree.push(Element.new(12u32, "switch", Rect.new(10.0, 10.0, 120.0, 30.0), style).text("Dark mode"))
  var metas: List[AccessMeta] = List.empty()
  metas.push(AccessMeta.new(12u32).named("Dark mode").with_checked(false))
  var publisher = AccessPublisher.new(7u32)
  let published = publisher.publish(ref tree, metas, 0u32, 7u32, 0u32)
  assert published.ok
  var snap = publisher.snapshot()
  var model = Model(dark: false)
  var req = AccessRequest.toggle(7u32, snap.generation, 12u32)
  let route = route_request(ref snap, ref req, on_action, on_toggle, on_set_checked, on_set_number, on_set_text, on_focus)
  assert route.accepted()
  match route.msg {
    .some(m) { model = update(model, m, Cmds.new()).model }
    .none {}
  }
  print("dark={model.dark}\n")
}
```

Requests are constructed, never raw structs in a host adapter:
`AccessRequest.invoke/focus/toggle/set_number/set_text/set_checked(window,
generation, key, ...)`. `resolve_request` validates in this order —
window, exhausted generation, staleness, existence and uniqueness of the
key, parent-chain and modal-scope soundness, the target's relations,
checked-state sanity, effective hidden (self or ancestor), modal scope,
disabled, supported action — then kind rules: focus needs a focusable
node; invoke needs a nonzero `Element.action` token; toggle needs a
known checked state (mixed → checked; radio toggle selects); a radio
cannot be unchecked; numeric set-value must be finite, the stored range
and value must be sound, and the result is clamped to the range
(`route.clamped`); text set-value must be at most
`ACC_MAX_TEXT_BYTES` (4096) bytes of valid UTF-8 without C0 controls
except tab/newline (DEL also rejected); setting the current value
resolves `noop` with no message. Malformed or ambiguous relationships
(missing/self/duplicate/hidden/cyclic relation targets, invalid
controls, inconsistent error pairs, a broken parent chain, duplicate
meta for the target, an unsound modal root) reject with
`ACC_REJ_INVALID_RELATION` and never authorize. Rejection codes:
`ACC_REJ_WRONG_WINDOW/GENERATION_EXHAUSTED/STALE/NOT_FOUND/AMBIGUOUS/
INVALID_RELATION/INVALID_SNAPSHOT/INVALID_TEXT/DISABLED/HIDDEN/
MODAL_BLOCKED/NOT_FOCUSABLE/UNSUPPORTED/NO_ACTION_TOKEN/INVALID_VALUE/
UNKNOWN_STATE`, named by `acc_reject_name`.

Routing to typed messages uses the same pure mappers as the runner's
click path, so keyboard, pointer and assistive input converge on one
`update`:

| Request | Mapper |
|---|---|
| invoke | `on_action(element.action)` — identical to a click dispatch |
| toggle | `on_action(token)` if bound, else `on_toggle(key)` |
| set_checked | `on_set_checked(key, absolute_bool)` |
| set_number / set_text | `on_set_number(key, clamped)` / `on_set_text(key, text)` |
| focus | `on_focus(key)`; also `route.focus_key` for `apply_focus` |

`apply_focus(ref snap, inout input, key)` moves `InputState` focus only
when the node passes exactly the resolve-time focus validation
(including generation exhaustion and relation soundness) and is
registered in `focus_order`. A rejected or noop route calls no mapper.

### Settings consumer (from `tests/test_ui_accessibility.py`)

A settings `Model { dark, volume, name, password, saves, focused, error }`
with elements+metas for a labeled Name field (`labelled_by` a text node,
`required`, `invalid`+`error_message` when the save fails), a secret
Password field (`described_by` its hint), a Dark-mode switch, a 0–100
Volume slider, Save (`on_click(1)`), an error `alert` (assertive live,
`error_for` the field, hidden while empty) and a confirm dialog. The test
drives, without coordinates: toggle switch → `Msg.toggle_dark`; set
volume 250 → clamped 100 → `Msg.set_volume`; set password (snapshot JSON
never contains it); invoke Save via assistive request and via
`on_action(1)` — both increment the same counter; focus the slider;
publish the error and receive exactly one assertive announcement; open
the modal and confirm background Save/focus are `modal_blocked` while
Confirm invokes; plus stale-generation, wrong-window, disabled, hidden,
unsupported, token-less, NaN/infinite, unknown-checked-state and
ambiguous-key rejections, and a deliberately broken tree hitting every
extended audit code above. Hostile cases additionally cover: every
malformed-relation shape (missing/cyclic labelled-by, invalid controls,
missing error message, orphan parent, duplicate meta, ambiguous relation
target, unsound modal root) rejecting invoke/set/focus with no dispatch;
checked-state and range corruption rejecting as invalid snapshot;
non-finite snapshot numbers serializing as JSON `null`; secret numeric
values and secret source labels absent from snapshots, JSON and diffs;
oversized (4097-byte), ESC-bearing and malformed-UTF-8 request text
rejecting while exactly-4096-byte, tabbed and multibyte text pass; and
generation exhaustion failing closed for both publish and resolve.

## Tests

```bash
python3 tests/test_ui_accessibility.py --compiler ./build/sweat-stage2
python3 tests/test_ui_semantics.py --compiler ./build/sweat-stage2   # regression
```

Both build the consumer natively and with `--release`, and cross-build
`aarch64-linux` under QEMU when available.

## Limitations

- This module leaves platform registration and event delivery to the
  host. See [platform adapters](PLATFORM_ACCESSIBILITY.md).
- Relations are single-target except `controls`; there is no multi-target
  `described_by` list, and no expand/collapse action kind (`expanded` is
  snapshot state only). Range `step` is not snapped to on set-value, and
  increment/decrement spin actions are not exposed.
- Toggle through an action token carries no absolute target; use
  `set_checked` where the consumer needs one. Secret set-value always
  routes (the redacted snapshot cannot prove noop), and secret label text
  is redacted in access snapshots only — see the `ElementTree.to_json`
  note above. Request-text limits (4096 bytes, valid UTF-8, no C0/DEL
  controls except tab/newline) apply to assistive set-text payloads, not
  to snapshot meta text chosen by the consumer.
- Modal/hidden resolution uses explicit metadata and parent ancestry, not
  paint order, clipping or shared layout bounds. A clipped but
  unbounded-in-tree control is not treated as hidden.
- Audits and diffs are O(n²) worst case, like the semantics layer:
  intended for tests, harnesses and per-publish checks on settings-scale
  trees, not very large trees per frame.
