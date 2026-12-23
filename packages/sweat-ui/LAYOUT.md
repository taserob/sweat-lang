# Sweat UI layout, keyed reconciliation and virtual rows

This note covers `sweat_ui.layout`, `sweat_ui.element`, and the companion
modules `sweat_ui.keyed`, `sweat_ui.virtual` and `sweat_ui.geometry`
(ROADMAP SWT-087 and SWT-090). All pre-existing constructors and calls keep
their meaning; everything below is additive.

## One geometry for paint, hit testing and accessibility

`LayoutTree.compute` / `compute_scaled(root, w, h, scale)` lays out in
logical coordinates and then runs a clip pass: each node's `clip` is the
intersection of the root (viewport) rect with the rects of ancestors whose
style sets `overflow_hidden`, and `visible = rect ∩ clip`.

- `rect_of`, `clip_of`, `visible_rect_of` read the logical geometry.
- `device_rect_of` / `device_visible_of` apply the scale from the last
  `compute_scaled` (1.0 after plain `compute`).
- `hit_test(x, y)` returns the topmost node whose *visible* rect contains
  the point, and `contains_point` answers the same question for one node.
  A fully clipped control therefore has an empty visible rect and cannot
  be hit.

Publish that geometry into elements with `sweat_ui.geometry`:

```sweat
module layout_geometry_example.main

use sweat_ui.color (Color)
use sweat_ui.element (Element, ElementStyle, ElementTree)
use sweat_ui.geometry (bind_with_indices, hit_key, hit_key_scaled)
use sweat_ui.layout (Rect, LayoutStyle, LayoutTree)

fn main() io {
  let style = ElementStyle.new(Color.rgb(30u8, 30u8, 36u8), Color.rgb(255u8, 255u8, 255u8))
  var lt = LayoutTree.new()
  var grid = LayoutStyle.grid(2u32, 8.0)
  grid.width = 216.0
  grid.height = 64.0
  let root = lt.add_node(-1i32, grid, 0.0, 0.0)
  let a = lt.add_node(root, LayoutStyle.fixed(100.0, 28.0), 0.0, 0.0)
  let b = lt.add_node(root, LayoutStyle.fixed(100.0, 36.0), 0.0, 0.0)
  let c = lt.add_node(root, LayoutStyle.fixed(100.0, 20.0), 0.0, 0.0)
  lt.compute(root, 216.0, 64.0)
  var tree = ElementTree.new()
  assert tree.push(Element.new(1u32, "button", Rect.zero(), style).text("a").on_click(1u32))
  assert tree.push(Element.new(2u32, "button", Rect.zero(), style).text("b").on_click(1u32))
  assert tree.push(Element.new(3u32, "button", Rect.zero(), style).text("c").on_click(1u32))
  let bound = bind_with_indices(ref lt, inout tree, ref List.from([a, b, c]))
  assert bound == 3u32
  // tree.nodes[i].bounds == layout rect, .clip == layout clip, .scale == layout scale
  assert tree.nodes[0usize].bounds.x == lt.rect_of(a).x && tree.nodes[0usize].bounds.w == lt.rect_of(a).w
  assert hit_key(ref tree, 4.0, 4.0) == 1u32              // logical coordinates
  assert hit_key_scaled(ref tree, 8.0, 8.0, 2.0) == 1u32  // device coordinates
  print("LAYOUT_GEOMETRY_EXAMPLE_OK\n")
}
```

`Element.visible_bounds()` is `bounds ∩ clip` when a clip is set.
`with_clip(Rect.zero())` hides the element. A new element starts without
an explicit clip. `ElementTree.draw` intersects the scene clip with the
element clip once and uses that single rect when registering the hit
region, painting the quad and painting the text, so the three consumers
can never disagree. A focused control whose visible rect is empty is not
registered at all: it gets no pointer action and does not enter the Tab
order for that frame. `sweat_ui.semantics.snapshot_tree` reads the same
`visible_bounds()`, so accessibility snapshots share the computed layout. This is
still in-process metadata, not an OS accessibility tree (see
[SEMANTICS.md](SEMANTICS.md)).

## Keyed reconciliation with retained state

Identity is `Element.key`, never list position. Per-key edit/scroll state
lives in a `StateStore` (`sweat_ui.keyed`):

```sweat
module layout_keyed_example.main

use sweat_ui.color (Color)
use sweat_ui.element (Element, ElementStyle, ElementTree)
use sweat_ui.keyed (StateStore, reconcile_tree)
use sweat_ui.layout (Rect)

fn style() -> ElementStyle {
  ElementStyle.new(Color.rgb(30u8, 30u8, 36u8), Color.rgb(255u8, 255u8, 255u8))
}

fn row(key: U32, label: String, y: F64) -> Element {
  Element.new(key, "textbox", Rect.new(0.0, y, 200.0, 28.0), style()).text(label).on_click(1u32)
}

fn main() io {
  var tree = ElementTree.new()
  assert tree.push(row(10u32, "alpha", 0.0))
  assert tree.push(row(11u32, "beta", 28.0))
  assert tree.push(row(12u32, "gamma", 56.0))
  assert tree.push(row(13u32, "delta", 84.0))
  var states = StateStore.new()
  states.set_text(10u32, "alpha draft", 5usize)
  states.set_text(11u32, "beta (edited", 12usize)
  states.set_scroll(11u32, 40.0, 0.0)

  var next = ElementTree.new()          // filtered + reordered next frame
  assert next.push(row(12u32, "gamma", 0.0))
  assert next.push(row(11u32, "beta", 28.0))
  let report = reconcile_tree(inout tree, ref next, inout states, 11u32)
  assert report.ok && report.focused == 11u32
  assert report.removed.len() == 2usize
  assert states.text_of(11u32) == "beta (edited"   // state followed the key
  assert states.cursor_of(11u32) == 12usize
  assert !states.has(10u32)                        // removed key's state expired
  print("LAYOUT_KEYED_EXAMPLE_OK\n")
}
```

`reconcile_tree(tree, next, states, focused) -> ReconcileReport`:

1. **Validate before publication.** `next` must have only nonzero, unique
   keys (`ElementTree.validate` / `invalid_key`). On failure `ok` is
   false, `invalid_key` names the duplicate, and the live tree, pending
   actions, state store and focus are all untouched.
2. **Publish atomically** via `ElementTree.publish`: on success the old
   pending `actions` expire with the old tree.
3. **Prune state** for removed keys (`StateStore.prune`); `report.removed`
   and `report.expired_handlers()` list them, `report.added`, `moved` and
   `retained` describe the rest in deterministic order.
4. **Resolve focus by key.** A surviving focusable, enabled focused key
   keeps focus; otherwise focus moves to the next surviving focusable
   sibling in the old order, then the previous one, else 0.

`StateStore` also carries cursor, scroll x/y, checked and value per key
(`set_text`, `set_scroll`, `set_checked`, `set_value`, `*_of` getters).
Reconciliation operates on the flat keyed element list; parent metadata
(`child_of`) is preserved verbatim but there is no recursive component
mounting — build the whole next tree (or a subtree fragment) and publish
it in one step.

## Grid and intrinsic sizing (`sweat_ui.layout`)

`LayoutStyle.grid(cols, gap)` sets `DIR_GRID`. Children fill cells in
row-major order (`grid_cols` 0 means one column; `col_gap`/`row_gap` below
0 fall back to `gap`; `justify` aligns horizontally in a cell, `align`
vertically; absolute children anchor to the content box as in flex).
Tracks start at the per-column/per-row intrinsic maxima; surplus definite
space is shared equally between tracks.

`LayoutTree.intrinsic_size(idx, avail_w, avail_h) -> Rect` (size in
`w`/`h`) measures any subtree without computing layout: row = sum + gaps,
column = max, grid = per-track maxima + gaps, always plus padding and
clamped by the node's `min_w/min_h/max_w/max_h`. `JUSTIFY_EVENLY` is also
available for flex rows/columns.

Example: a 2-column grid, gap 10, padding 5, children 100×20, 50×30,
80×10 has intrinsic size 170×60 and places the third child at (5, 45).

## Variable-height virtual rows (`sweat_ui.virtual`)

```sweat
module layout_virtual_example.main

use sweat_ui.virtual (VirtualRows)

fn main() io {
  var rows = VirtualRows.with_count(100000usize, 1u32, 24.0)
  assert rows.set_height(0usize, 48.0)   // per-row measured heights
  assert rows.set_height(1usize, 12.0)
  assert rows.offset_of(2usize) == 60.0
  let range = rows.visible_range(0.0, 240.0, 48.0)
  assert range.count() > 0usize && range.count() < 25usize
  let mounted = rows.mounted_keys(range)
  assert mounted.len() == range.count()
  assert mounted[0usize] == 1u32
  for key in mounted { assert key >= 1u32 }   // build only these elements
  print("LAYOUT_VIRTUAL_EXAMPLE_OK mounted={mounted.len()}\n")
}
```

- Heights default to the estimate until `set_height`/`set_height_for_key`.
- A lazily rebuilt prefix-sum table (invalidated on mutation) makes
  `offset_of` O(1) and `index_at_offset` O(log n). Rebuilding after a
  burst of resizes is O(n) once; key lookup (`index_of_key`,
  `offset_of_key`) is a linear scan.
- `visible_range` returns a bounded `[first, last)` window: mounted nodes
  are the viewport plus overscan, independent of the total row count
  (100,000 rows at 200px viewport mounts well under 25 rows in tests).
- **Stable anchors.** `ScrollAnchor.capture(rows, scroll_y)` records the
  first (partially) visible row's key and intra-row offset. After
  prepending rows or resizing rows above the viewport,
  `anchor.restore(rows, inout scroll_y, viewport_h)` recomputes the
  scroll offset so the anchored row keeps its screen position; if the
  anchored key was removed, its successor takes the anchor position.
- **Keyboard access to offscreen rows.** `ensure_key_visible(key, ...)`
  scrolls the minimum amount to reveal a row, `scroll_to_key` aligns its
  top, and `move_key_focus(key, delta)` walks the full key list (clamped,
  no wrap) whether or not the row is mounted.
- **Nested scrolling.** `ScrollState.consume_y/consume_x` return the
  unconsumed leftover; `nested_scroll_y(inner, outer, ...)` feeds it to
  the outer scroller. `ScrollState` gained `offset_x`/`content_width`
  (see `ScrollState.with_size`) without changing `new(content_height)`.

## Worked consumer

`examples/keyed-rows` builds and runs standalone:

```bash
./build/sweat-stage2 build packages/sweat-ui/examples/keyed-rows --no-cache -o build/keyed-rows
./build/keyed-rows   # KEYED_ROWS_EXAMPLE_OK
python3 tests/test_ui_layout.py --compiler ./build/sweat-stage2
```

## Boundaries

- Grid tracks are equal-share surplus over intrinsic maxima: no named
  templates, spanning items, or fractional track syntax.
- Keyed reconciliation publishes whole flat trees; there is no recursive
  subtree diffing or callback runtime, and handlers are action tokens the
  application reducer owns.
- `LayoutTree.hit_test` resolves overlaps by reverse creation order
  (children are created after parents); layered scenes should still use
  `InputState` z-indices for pointer input.
- Virtual-row heights must be positive; a non-positive measured height
  falls back to the estimate. Prefix rebuilds are O(n) per mutation burst.
