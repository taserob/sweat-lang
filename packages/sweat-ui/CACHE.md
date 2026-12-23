# Incremental layout, paint and CPU rendering (SWT-093)

Call `app.set_frame_cache(true)` or `runner.app.set_frame_cache(true)`
once after construction. The [settings example](../../examples/ui-settings)
enables it by default. Pass `--no-frame-cache` to compare with full redraws.
Other applications start with caching off. Disabling it or closing the app
releases the retained frame and paint entries.

`UiContext.begin_frame` still resets the scene and input regions. Build
widgets as usual and use `app.draw_tree(inout tree)` for elements. The
runner does this automatically. Both paths call `ElementTree.register_input`
to resolve clicks in FIFO order and register hits on every frame. Immediate
widgets also compute hover, active state and focus each time. Their final
primitives take part in the CPU frame comparison.

`UiApp.end_frame` and `DesktopWindow.present` use the same CPU rendering
policy. The desktop compares scenes in physical pixels after scaling. At
most one scene and one owned copy of the rendered RGBA image are retained.
An unchanged scene restores the copy, even if the public buffer was cleared.
For partial damage the renderer restores the previous pixels, clears the
union of changed old and new footprints, then repaints all overlapping
primitives in painter order inside that rectangle. Text and shadows use
their entire clip to cover bearings and overhangs. Focus borders, clipping,
gradients and z order are compared after widget state has been resolved.

Full redraws handle changes in dimensions, canvas color, font source, draw
order or primitive count. Sprites, fractional quad geometry or scissors,
and scenes over the following limits bypass frame retention:

- 4,194,304 pixels (16 MiB of RGBA), 4,096 draws, 4,096 primitives,
  64 clip-stack entries and 1 MiB of displayed text;
- independently, element paint reuse is limited to 2,048 elements and
  1 MiB of source labels. Font data is shared with the active text engine.

`gpu.frames_reused` counts restored images. `gpu.frames_partial` counts
partial redraws, which are included in `gpu.frames_rendered`. The host
still presents a complete buffer. Vulkan and hardware presentation receipts
are independent of this CPU cache.

| File | Contents |
|---|---|
| `src/cache.swt` (`sweat_ui.cache`) | `LayoutCache`: memoized measure (`resolve_w/h` equivalents) + clean-subtree skipping over a wrapped `LayoutTree`, with work counters. |
| `src/cache_paint.swt` (`sweat_ui.cache_paint`) | `ElementPaintCache`: per-element quad+text replay for `ElementTree.draw`, plus `paint_damage` bounds union. |
| `src/damage.swt`, `src/gpu.swt` | Compare final scenes and restore or repaint CPU pixels. |
| `bench/` (`sweat_ui_bench`) | Deterministic benchmark binary (same shape as `packages/pool/bench`): per-frame p50/p95/p99/max + retained heap. |
| `tests/test_ui_cache.py` | Repeatable harness (`--compiler`): inline tests, bench assertions, GpuRenderer pixel-parity probe. |

## Why these layers

`LayoutTree.compute` re-measures every subtree on every frame: `layout_node`
calls `resolve_w/h` in pass 1 and again in pass 2, and each auto-size
resolve recurses into descendants, so a change in one leaf re-walks every
ancestor's whole subtree. `ElementTree.draw` re-ellipsizes every label and
re-pushes every primitive each frame, even when nothing changed.

`LayoutCache` mirrors the `layout.swt` algorithm exactly (same pass
structure, same clamps, same justify/align/flex math) with two additions:

- **Memoized measures.** `measure_w/h(idx, avail)` is cached per node keyed
  by (node version, available extent). Fixed-size nodes use a zero extent
  key because their resolve cannot depend on availability. `invalidate(idx)`
  bumps the version of `idx` and every ancestor — sufficient because a
  node's size depends only on itself and its descendants, and its placement
  on its parent's box, which top-down recompute refreshes.
- **Clean-subtree skip.** If a node is clean and the box its parent assigns
  is identical to its cached box, the whole subtree is skipped. Descendant
  rects are a pure function of that box plus clean styles, so skipping
  cannot change any rect. Rects are written back into the wrapped
  `LayoutTree`, so `rect_of` behaves as after `compute`.
- **Grid/evenly/scale.** `DIR_GRID` intrinsic measures (per-column/row
  maxima + gaps) and track placement (bases, equal surplus share, explicit
  `grid_rows`, stretch vs justify/align placement, absolute anchoring)
  mirror `layout_grid`; `JUSTIFY_EVENLY` mirrors the flex branch.
  `compute_scaled` mirrors `compute_scaled`: logical layout is identical,
  only `tree.scale` differs (`> 0` kept, otherwise 1.0; plain `compute`
  resets it to 1.0).
- **Clip pass is always full.** Mirroring `clip_pass`, every compute
  re-derives every node's `clip` (root ∩ `overflow_hidden` ancestors) and
  `visible` (rect ∩ clip) in one walk (`stats.clip_visits`). This is
  necessary, not lazy: a deep node's clip changes when an ancestor's rect
  changes even if the deep rect is byte-identical, so skipping clip
  derivation for clean subtrees would serve stale visible rects. Placement
  is the cached part; clip derivation is shared with the full path.
- **Fallback.** `compute_full(root, w, h, scale)` delegates to
  `LayoutTree.compute_scaled` and resyncs mirrors/dirty state. It runs
  automatically when a tracked style direction is outside
  {row, col, grid} (tracked incrementally in `unknown_dirs`, rescanned on
  `invalidate_all`/`compute_full`), and is the recovery for edits that
  bypassed the cache API.

`ElementPaintCache` caches only step (3) of `ElementTree.draw` (push quad +
ellipsized text). Steps (1) hit-region registration and (2) click-action
collection run live every frame in the original order — they depend on
transient input state (`InputState` regions are cleared each
`begin_frame`; pending clicks are drained by the draw itself). A slot
replays only on exact equality of every paint input:
key, bounds, effective clip, background/foreground/effective-border
colors, radius, border width, font size, label, disabled, focusable,
action, `z_cursor`, and the caller's text epoch. The raw element clip is
fingerprinted through its effect on the effective clip (scene ∩ element);
`scale`/`generation` never affect painting and are excluded (asserted:
scale/generation-only changes replay with identical prims while
`scaled_visible` geometry still differs). Slots are position-aligned; a
reordered tree misses and overwrites slots rather than serving wrong
entries.

## Computing a rebuilt layout

After `app.begin_frame()`, add nodes to `app.ctx.layout` and check the
result of `app.compute_layout(root, scale)` before binding the geometry
to elements. It uses the logical window width and height. With caching
enabled it retains up to 2,048 layout nodes. Larger frames use a checked
full layout. The settings example positions its elements directly and
uses only the paint and pixel caches.

For other viewport sizes use `LayoutCache.compute_fresh(inout frame, root,
w, h)` or `compute_fresh_scaled(inout frame, root, w, h, scale)`. Pass an
independent `LayoutTree`. The cache compares structure, style and intrinsic
sizes in O(N), then marks changed nodes and their ancestors. First use,
a different root or topology, an unknown direction or inconsistent parent
metadata triggers a full layout. The result includes clipping, visible
rectangles and device scale. `stats.fresh_fallbacks` counts full layouts.

Both app modes and both fresh-frame APIs reject invalid roots and reachable
child links that cycle, share a child or go out of range. They also reject
more than 128 levels or 65,536 explicit grid tracks in the traversed tree.
On `false` skip that frame: no geometry was computed. These checks apply
to rebuilt frames; direct `LayoutTree.compute` assumes valid input.

## Invalidation contract

For a retained `cache.tree`, mutations must go through the cache (`add_node`, `set_style`,
`set_intrinsic`) or be followed by `invalidate(idx)` / `invalidate_all()`.
Directly editing `tree.nodes` bypasses dirty tracking and can serve stale
rects; `invalidate_all()` (which also rescans unknown directions) or
`compute_full()` is the documented recovery and is tested.

Paint entries detect changes to the primary font and ordered fallbacks by
comparing the backing storage of retained, copy-on-write font bytes.
`invalidate_text()` remains available to force a miss. Theme changes are
compared through the effective colors, including the focused border.

`paint_damage(old, new)` unions old+new **visible** bounds (shared
`Element.visible_bounds()`, empty-aware `Rect.union`) of added, removed,
moved or label/style/disabled/clip-changed elements (matched by key) in
logical coordinates. It does **not** cover focus-border changes or
non-element scene content; callers must union it with those dirty sources.
It is a conservative helper, not a complete damage tracker.

## Evidence

Inline tests compare rect **and** clip
**and** visible (and scale/device rects where relevant) per node:

- Rect/clip/visible parity vs `LayoutTree.compute` on a fixed rich tree, a
  60-node and an 80-node seeded tree, including a second cached frame and a
  resize. Unchanged frames do zero layout visits/measures but still walk
  the full clip pass (`clip_visits == node_count`).
- Seeded random sweep: 24 trees × (initial compute + 6 mutations mixing
  style preset — now incl. grid and overflow-hidden presets — intrinsic,
  viewport resize, `invalidate_all`) — full geometry parity after every step.
- Grid parity across cell intrinsic change, `grid_cols` change and resize;
  `JUSTIFY_EVENLY` parity; overflow-clip propagation when an ancestor
  resize changes deep clips while deep rects stay identical (incl.
  toggling `overflow_hidden` off); `compute_scaled` parity at scales
  2.0/0.5/0 with per-node device rects; `compute_full` fallback resync
  after bypassed edits, with incremental frames correct afterwards.
- Append-after-compute parity; direct-edit + `invalidate_all` recovery.
- `tests/test_ui_layout_cache.py` checks freshly rebuilt trees against full
  layout, including transitions between subtree and full-window layout.
- `tests/test_ui_damage.py` compares the cached and full images after
  overwriting the live buffer. It exercises 210 seeded scenes, display
  scaling, font swaps, fallback lists, input, resize and retention limits.
- Paint: second frame all-hits with field-identical scene; hit-test and
  click-action parity (including exactly-once action after `end_frame`
  consumes the click, and disabled elements painting but never hitting);
  **FIFO duplicate/reverse clicks** — queuing later-sibling, first, and
  same-element-again clicks yields identical action lists (`[102,101,101]`)
  through cached and integrated full draws; **submit fallback** fires
  exactly once when the pending queue is empty and never double-fires
  behind a pending click; focus change misses exactly 1 of 4; clip change
  misses all; label/bounds/disabled edits miss exactly the edited element;
  text epoch forces a full miss; damage unions verified numerically.
  **Explicitly empty clip**: a queued click and the submit fallback are
  both dropped and no hit region registers, identically in cached and
  integrated draws. **Partial element clip** shrinks hit regions to the
  effective clip (scene ∩ element) with scene parity. **Scale/generation**
  changes keep all-hit replays with identical prims. Damage follows
  visible bounds under clip changes (incl. already-hidden → zero damage).

Pixel parity (`tests/test_ui_cache.py` probe consumer): real `GpuRenderer`
output compared byte-for-byte, cold/full vs incremental, across resize
(bounds), reorder (reversed overlapping siblings), theme (dark→light),
focus (focused_id), scene clip, explicitly empty element clip, partial
element clip, scale (pixels unchanged; harness asserts
`scaled_visible == visible × 2.5` numerically), a layout-bound grid with
overflow-hidden clipping (incl. a mutated-cell frame, bound via
`geometry.bind_in_order`), and font change (fallback → loaded
NotoSans-Regular.ttf without explicit invalidation). Every scenario is
byte-identical (`diff_bytes = 0`, equal FNV hashes), every pixel-changing
mutation changes the hash (no vacuous scenarios), cold == warm, and repeat
runs are deterministic. The font scenario needs a system TTF; the harness
lists candidate paths and skips that one scenario (noted) if none exist.

### Settings scenarios

`tests/test_ui_settings.py --runs 5` builds a temporary instrumented copy
of the example and compares every RGBA byte against full redraws. It
measures `present_frame` including view construction, drawing, tree
serialization and headless presentation. Pixel export and comparison are
outside the timer. The regular example keeps pixels out of recordings.

Medians from five runs on Linux x86-64, 688×532, release build, bitmap
fallback. All 29 frames matched, including composition, focus changes,
timeout, retry and completion. The test also compares the redacted traces.

| Scenario | Full → cached total | Allocations | Unchanged / partial / full |
|---|---:|---:|---:|
| Assistive requests, 13 frames | 260.0 → 149.3 ms | 13,477 → 9,254 | 1 / 7 / 5 |
| Keyboard, 16 frames | 330.5 → 163.8 ms | 17,332 → 10,801 | 1 / 10 / 5 |

The image copy costs 1,464,064 bytes at this resolution. Peak live
allocation counts sampled at frame boundaries increased by six in both
scenarios. Frequently changing full-screen content pays the snapshot
copy cost without saving raster work. Measure the actual scene before
enabling caching on a new workload.

`tests/test_ui_frame_cost.py` uses allocation scopes around `present_frame`
on the 25-element settings view, including the persistent accessibility
window. The cache reuses its snapshot allocation
at the same pixel count. Each partial frame copies the snapshot into the
live surface and copies the finished image back (2,928,128 bytes total).
An unchanged frame needs one restore. These raw copies and the headless
window's presentation copy are separate from the runtime list-copy counter.

| Frame | Requested bytes, full → cached | List bytes copied, full → cached |
|---|---:|---:|
| Cold | 474,780 → 1,959,004 | 95,168 → 103,808 |
| Unchanged | 474,780 → 144,586 | 95,168 → 11,488 |
| Focus change | 474,782 → 173,191 | 95,168 → 17,456 |
| Sort and label change | 474,660 → 315,785 | 95,168 → 41,456 |

After 60 more frames, live blocks remained at 24 cached and 17 uncached.
The cached focus test peaked at 4,459,744 bytes including setup and teardown.

### Rebuilt layout benchmark

`tests/test_ui_layout_cache.py --runs 3` rebuilds a 207-node tree each
frame and times only layout, including the fresh-frame validation and
comparison. Median totals for 1,000 frames were 114.2 ms for full
layout, 44.4 ms for unchanged input, 83.6 ms for a leaf change and
80.8 ms for a style change. Final geometry matched a full computation
in every case.

### Focused layout and paint benchmark

Benchmark (`<compiler> build packages/sweat-ui/bench --no-cache`,
1000 frames per scenario, 207-node layout tree / 200-element paint tree):
each frame is timed individually around the compute/draw only (checksum
upkeep untimed; the ~8 timing-list growth allocations are included in the
alloc counts). Nearest-rank p50/p95/p99/max are computed in-binary.
Retained memory is `heap_live_count` (live allocations): `retained_build`
is the live delta to after-warmup, `retained_delta` the growth after
warmup across the timed loop. The binary asserts rect/scene parity
internally. Totals are medians of 5 runs via the harness; percentiles are
from its first run. AMD Ryzen 9 8945HX, Linux x86-64, fallback text measure:

| Scenario | total /1000 fr | p50 | p95 | p99 | allocs | retained build / delta |
|---|---|---|---|---|---|---|
| `layout_full` | 104.3 ms | 107.1 µs | 147.4 µs | 181.7 µs | 8 | 2 / 1 |
| `layout_cached_unchanged` | 16.2 ms | 14.6 µs | 19.9 µs | 26.8 µs | 8 | 26 / 0 |
| `layout_cached_leaf_change` | 54.2 ms | 52.6 µs | 69.9 µs | 74.0 µs | 8 | 26 / 0 |
| `layout_cached_resize` | 57.8 ms | 58.1 µs | 77.5 µs | 80.8 µs | 8 | 26 / 0 |
| `paint_full` | 2,403.3 ms | 2,534.5 µs | 2,969.2 µs | 3,127.6 µs | 30,148,008 | 45 / 1 |
| `paint_cached_unchanged` | 49.6 ms | 42.7 µs | 95.4 µs | 161.1 µs | 28,008 | 47 / 0 |

These component timings were collected under concurrent load. Unchanged
paint skips text layout on 200 labels every frame, so it saves substantially
more work than the settings scenarios. The component benchmark excludes
pixel rasterization and presentation. Live allocation counts after warmup
grew by at most one across the measured cached scenarios.

Known miss floor: the original algorithm measures a node under two
different available extents (once inside an ancestor's auto-size resolve,
once in the layout pass with the parent's inner extent). The memo key
includes the extent, so those alternate-context measures miss even when the
value would be the same — that is most of the 222k misses in the leaf row.
Results stay correct; the hit rate is 82% there, not ~100%.

## Limits
- Bench uses the fallback bitmap text measure (no font file); the pixel
  probe separately drives the TrueType path for parity (font-change
  scenario) but does not benchmark it. With a font loaded, ellipsis/measure
  costs rise and the paint win should grow — timing that path is future work.
- The bench layout tree intentionally overflows the viewport (160 content
  rows); rects beyond the viewport are still computed and checksummed.
- Exact `F64` equality is used for cache keys. NaN extents/bounds never
  match, which safely degrades to recompute.
- Clip derivation is a deliberate full O(N) pass per compute (see above);
  an incremental clip pass (recompute only when an ancestor rect/clip
  changes) is future work and must preserve the propagation test.
- Grid parity is covered by inline tests and the pixel probe's
  layout-bound scenario; the timed bench scenarios remain flex/paint
  (grid measure/placement work is exercised for correctness, not timed).
- Single-threaded. The CPU renderer uses `scene_damage` for the final
  draw list; `paint_damage` covers element bounds only.

## Run

The compiler must be built from the integrated sources (at or after the
SWT-075/076 router merge, which changed `std.gui`); an older
`build/sweat-stage2` fails `check` on router/`std.gui` symbols. Point
`--compiler` at such a binary (below, `$SWEAT`).

```bash
$SWEAT test packages/sweat-ui --report-allocs
$SWEAT build packages/sweat-ui/bench --no-cache -o /tmp/sweat-ui-bench
/tmp/sweat-ui-bench
python3 tests/test_ui_cache.py --compiler $SWEAT            # inline + bench + pixel probe
python3 tests/test_ui_cache.py --compiler $SWEAT --runs 5    # more bench repetitions
python3 tests/test_ui_settings.py --compiler $SWEAT --runs 5
python3 tests/test_ui_frame_cost.py --compiler $SWEAT
python3 tests/test_ui_layout_cache.py --compiler $SWEAT
python3 tests/test_ui_damage.py --compiler $SWEAT
```
