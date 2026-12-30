# Sweat UI semantics: typed snapshots, stable-key diff, audits

`packages/sweat-ui/src/semantics.swt` (module `sweat_ui.semantics`) adds a
Blood-inspired typed accessibility layer over the existing
`sweat_ui.element.ElementTree`. It is pure in-process computation over the
retained element list plus a focused key (and optionally `InputState`
focus bookkeeping).

**No OS bridge.** This module does not register with AT-SPI, UIA or AX,
does not create platform accessibility objects or events, and makes no
claim that any screen reader can see the tree. Snapshot JSON is
deterministic test metadata, exactly like `ElementTree.to_json`; it is
not an operating-system accessibility tree. `std.gui` window surfaces
are untouched.

## Snapshot

```sweat
use sweat_ui.element (ElementTree)
use sweat_ui.semantics (snapshot_tree)

fn main() {
  let tree = ElementTree.new()
  let snap = snapshot_tree(ref tree, 0u32)
  assert snap.nodes.len() == 0usize
}
```

`SemanticSnapshot` holds `nodes: List[SemNode]` in `ElementTree` source
order and the raw `focused` key. Nothing is reordered, deduplicated or
dropped: zero/duplicate keys, broken parent links and invalid bounds are
preserved verbatim so `audit_snapshot` can report them (bypassing
`ElementTree.push`, which already rejects zero/duplicate keys, is how
such trees arise).

`SemNode` fields: `key`, `parent`, typed `role: SemRole`, `label`,
`bounds: Rect`, `depth`, `order` (source index), `action`, `focusable`,
`disabled`, `focused`.

- `role_from_name` maps the free-form `Element.role` string into the
  `SemRole` enum (`alert`, `button`, `checkbox`, `dialog`, `group`,
  `heading`, `image`, `link`, `list`, `listitem`, `menuitem`, `progress`,
  `radio`, `region`, `scroll`, `slider`, `status`, `switch`, `tab`,
  `text`, `textbox`); unrecognized names round-trip in
  `SemRole.unknown(name)`. `alert`/`status` are the non-interactive live
  text roles used by the accessibility layer.
- `depth` is the verified ancestor count to a root (`parent == 0`).
  A missing parent or a parent cycle yields `depth == -1`.
- `focused` is true when the snapshot's focused key equals the node key
  (and the key is nonzero).
- Helpers: `find(key) -> Option[SemNode]` (first occurrence),
  `index_of`, `children_of(key)`, `focused_node()`, `to_json()`.

## Stable-key diff

`diff_snapshots(old, new)` (or `diff_trees(old, old_focus, new, new_focus)`)
identifies nodes **by `key` only**, never by list position. First
occurrence wins for duplicate keys. Result `SemDiff`:

- `added`, `removed`: keys present on one side only (newer / older order).
- `changed`: `SemChange { key, fields }` bitmask of
  `CHG_ROLE` (1), `CHG_LABEL` (2), `CHG_BOUNDS` (4), `CHG_PARENT` (8),
  `CHG_STATE` (16: focusable/disabled/action), `CHG_FOCUS` (32).
  `change_field_names(fields)` renders e.g. `"label,bounds,focus,"`.
- `moved`: keys present in both whose first-occurrence index differs,
  reported independently of field changes.

Bounds compare component-wise with exact `F64` equality, except two
NaNs in the same component count as equal. Output order is
deterministic: `added`/`changed`/`moved` follow newer order, `removed`
follows older order. Identical snapshots produce an empty diff.

## Audits

`audit_tree(ref tree, focused)`, `audit_snapshot(ref snap)` and
`audit_input(ref tree, ref input)` return `AuditReport { issues,
errors, warnings, focused, focus_valid }` with `SemIssue { code,
severity, key, related }` rows and a deterministic `to_json()`.
`audit_input` additionally checks `InputState.focus_order` integrity.

| Code | Constant | Severity | Meaning |
|---:|---|---|---|
| 1 | `ISSUE_ZERO_KEY` | error | key is 0 |
| 2 | `ISSUE_DUPLICATE_KEY` | error | key repeats an earlier node |
| 3 | `ISSUE_MISSING_PARENT` | error | nonzero parent not in tree |
| 4 | `ISSUE_PARENT_CYCLE` | error | ancestor chain cycles (incl. self-parent) |
| 5 | `ISSUE_INVALID_BOUNDS` | error | non-finite coordinate/size or negative width/height |
| 6 | `ISSUE_ZERO_SIZE` | warning | focusable node with zero width or height |
| 7 | `ISSUE_MISSING_LABEL` | error | interactive role with blank label |
| 8 | `ISSUE_EMPTY_ROLE` | error | blank role string |
| 9 | `ISSUE_INVALID_FOCUS` | error | focused key missing, not focusable, disabled, or (in `audit_input`) absent from focus order |
| 10 | `ISSUE_FOCUS_ORDER_UNKNOWN` | error | focus-order entry is 0, missing, not focusable, or disabled |
| 11 | `ISSUE_FOCUS_ORDER_DUPLICATE` | error | focus-order entry repeats |
| 12 | `ISSUE_FOCUSABLE_NOT_IN_ORDER` | warning | enabled focusable node never registered in focus order |

Interactive roles for `ISSUE_MISSING_LABEL`: `button`, `checkbox`,
`link`, `menuitem`, `radio`, `slider`, `switch`, `tab`, `textbox`
(`role_is_interactive`). Labels that are empty or ASCII-whitespace only
count as missing. `focus_valid` is true when nothing is focused or the
first node with the focused key is focusable and enabled. Parent
resolution uses first occurrence; a chain longer than the node count
with every parent resolving is reported as a cycle.

Audits are O(n²) worst case (linear scans per node). They are intended
for tests, harnesses and gallery/dogfood checks, not per-frame work on
very large trees.

## Extended nodes and assistive routing

`sweat_ui.accessibility` extends these snapshots — without changing
`SemNode`/`SemanticSnapshot` or the diff/audit above — with accessible
name and description, value, checked/selected/expanded, range, relations,
live announcements and supported actions, plus validated routing of
assistive invoke/focus/toggle/set-value requests to the same typed
messages as pointer and keyboard input. See [ACCESSIBILITY.md](ACCESSIBILITY.md).

## Tests

```bash
python3 tests/test_ui_semantics.py --compiler build/sweat-stage2
python3 tests/test_ui_accessibility.py --compiler build/sweat-stage2
```

The test builds a consumer package depending on `sweat_ui` (library
integration), runs it natively (`--no-opt` path via default build),
rebuilds with `--release`, cross-builds `aarch64-linux` and runs it
under `qemu-aarch64-static` when available, and asserts the snapshot,
diff and audit JSON in a temporary directory. Snapshot bounds come from
`Element.visible_bounds()`; negative or non-finite sizes are preserved
there and reported by the audit.
