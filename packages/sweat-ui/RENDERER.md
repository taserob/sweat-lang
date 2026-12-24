# Sweat UI renderers and backend reports (SWT-094)

The default renderer is the zero-libc CPU reference rasterizer. Two
opt-in Linux backends accelerate parts of it; both fall back to the CPU
reference explicitly instead of dropping or misreporting a frame.

| Backend | Build | Draws | Presentation |
|---|---|---|---|
| CPU reference (`cpu-reference`) | default | quads (SDF, gradient, border, shadow), text, sprites, all clipped | none in-renderer; the host presents pixels (`UiApp.end_frame`) |
| CPU VROOOM tiled (`cpu-vrooom-tiled`) | default (zero-libc) | quads (SDF, gradient, border, shadow), text (5x7 + TrueType), sprites, all clipped, 0-delta parity with `cpu-reference` | none in-renderer; renders into the live RGBA buffer with 32x32/64x64 super-tiles, early occlusion, `FastClearPlane`, `ScreenTileCache`, and zero-libc multicore workers (see `VROOOM_ARCHITECTURE.md`) |
| Vulkan offscreen compute (`vulkan-offscreen-compute`) | `--features vulkan --link-c` | quads, glyph cells and sprites from one shelf-packed atlas, clipped per draw in painter order | **none — offscreen only.** Readback is a hand-off, never presentation (see below) |
| EGL/GBM DMA-BUF (`egl-gbm-dmabuf`) | `--features dmabuf --link-c` | opaque pixel-aligned unstyled quads only, scissored | DMA-BUF frame export; the consumer imports it (see `wayland_present.swt`) |

## Mixed scenes on Vulkan

`GpuRenderer.render_scene_vulkan` accepts mixed quad/text/sprite scenes:

- Sprites and glyph cells are shelf-packed into one RGBA atlas
  (at most 2048x2048 texels; larger scenes fall back to CPU with a
  reason). Glyph rasterization stays on the host through
  `std.font.GlyphCache` (or the built-in 5x7 bitmap fallback); the GPU
  composites the atlas cells. Cell destination rects are computed with
  exactly the CPU rasterizer's pen truncation, bearings, kerning and
  fallback-block math, and sprite texel choice replicates the CPU
  floor mapping at pixel centers in fixed point (24.8 geometry).
- Every draw carries its scene clip rect; the shader scissores before
  sampling, for quads, sprites and glyphs alike.
- Painter order is the scene's stable `ordered_draws()` order,
  including interleaved text/sprites between quads at equal depth.
- Atlas host writes are ordered to the compute queue with a
  HOST->COMPUTE pipeline barrier; the atlas buffer is destroyed only
  after `vkDeviceWaitIdle` in the frame-local `Drop`.

Verified parity: `validate_vulkan_reference` (and
`tests/test_sweat_ui_render.py`) render a mixed gradient/shadow/text/
sprite scene on CPU and Vulkan and require per-byte delta <= 3
(observed delta 0 on RADV).

## Reports: rendered is not handed off is not presented

`GpuRenderer.render_scene_report(scene, clear, prefer_vulkan)` returns a
`BackendReport` (`backend_present.swt`, JSON via `to_json()`):

- `backend`, `hardware_accelerated` — what actually produced the pixels.
- `rendered` — pixels were produced (CPU fallback included).
- `handed_off` — an offscreen backend completed hand-off of the pixels
  to the caller (Vulkan readback copy finished).
- `presented` — **always false in a render report.** Offscreen-only
  render/hand-off never reports actual presentation: readback, export
  or a completed dispatch are not presentation, and no offscreen
  backend in this crate performs window presentation.
- `fallback_reason` — empty on the requested backend; otherwise the
  exact reason (dimension limits, atlas budget, loader/driver result,
  or a tagged `device-lost:` / `out-of-date:` / `out-of-memory:` prefix).
- `device_lost` — true only when the backend error is tagged
  `device-lost` (VkResult -4). `classify_vk_result` maps raw codes for
  pure unit checks.
- `generation`, `renderer_id`, `handoff_id` — receipt identity of this
  frame (`handoff_id` 0 when nothing was handed off). Resizing to a new
  size bumps `generation`, staling presentation acceptance.
- `quads`, `texts`, `sprites`, `glyph_cells`, `clipped_draws` — scene
  mix for this frame (`glyph_cells` counts atlas cells on Vulkan).
- `frames_rendered`, `frames_handed_off`, `frames_presented`,
  `frames_discarded` — renderer-lifetime counters. Only an accepted
  host receipt (below) increments `frames_presented`; discarding a
  hand-off increments `frames_discarded` instead.

`classify_scene` and `dmabuf_scene_reason` are pure: they name the first
offending draw ("text requires the CPU renderer", "rounded quads
require the CPU renderer", ...) so fallback reasons stay explicit even
where no device exists.

## Host receipt: identity- and generation-checked acceptance

A successful offscreen render hands the frame to the host together
with a `BufferReceipt` (`report.receipt()` or `renderer.last_receipt()`)
naming three identities: the renderer (`renderer_id`, unique per
`GpuRenderer`), the exact hand-off (`handoff_id`, a per-renderer serial
unique to every frame — including consecutive same-size frames), and
the resize generation (`generation`), plus width/height/backend. The
renderer identity is a random UUID v4 assigned lazily at the first
offscreen hand-off (IO context, OS randomness): unique across
threads, renderers and processes with no sampled counter or address
material, and no identity work at construction or on the CPU default
render path. Nil UUID means no hand-off has happened yet. The
hand-off stays outstanding until the host either presents it with
`renderer.accept_host_receipt(receipt)` or releases it without
presenting with `renderer.discard_handoff(receipt)`:

- **No early reuse.** While a hand-off is outstanding, further renders
  (`render_scene`, `render_scene_vulkan`, `render_scene_report`) are
  refused with `buffer awaiting host receipt …` and do not touch the
  handed-off pixels. Accept or discard it before rendering again.
  Consecutive frames are the normal loop: render, accept, render,
  accept — each frame gets a fresh `handoff_id`.
- **Identity-checked, not just generation-checked.** Generation alone
  cannot distinguish two same-size frames (or two same-size renderers).
  Acceptance requires the exact `renderer_id` + `handoff_id` of the
  pending hand-off, matching generation/size/backend. A receipt from
  a previous same-size frame, a foreign renderer, or a tampered
  identity is stale and rejected with no side effects — it must never
  release the currently pending frame.
- **Generation gates presentation only.** Resize bumps the generation,
  so a pre-resize receipt can no longer *present*, but it can still be
  discarded to clean up (below). Acceptance additionally requires the
  receipt generation to equal both the pending and current generation.
- **Present vs release are distinct.** `accept_host_receipt` counts
  presentation (`frames_presented`); `discard_handoff` releases the
  frame for reuse and counts `frames_discarded`, never presentation.
  Each receipt works exactly once: after either operation the same
  receipt is dead, and a receipt minted from a CPU fallback report
  (nothing handed off, `handoff_id` 0) never matches anything.
- **Bounded identities.** `handoff_id` and `generation` are bounded
  U64s that never wrap into reuse: at the limit, hand-off attempts
  fail explicitly (`handoff identity exhausted`, CPU fallback) and
  resizes are refused, leaving current state intact.

This is the explicit host receipt for accepted buffer
release/presentation: `frames_presented` counts accepted receipts only,
and only an accepted (or discarded) hand-off frees the renderer.

### No use-after-free: host-owned pixel snapshot

Hand-off copies the frame into a host-owned pixel snapshot
(`renderer.host_pixels(receipt) -> Option[Bytes]`, identity-checked).
Host pixels are that snapshot copy, never the renderer's live buffer,
so resize (which may free/reallocate the live buffer) and renderer
destruction cannot use-after-free host data: snapshot bytes returned
to the host stay valid, a pre-resize snapshot can still be read and
discarded, and only its presentation acceptance is staled. Raw
`rgba_ptr` access remains render-time only, as before.

## Failure cases

- **Device loss.** Any failed VkResult fails the Vulkan attempt,
  renders the identical scene on CPU, and reports the tagged result;
  `handed_off` and `presented` stay false. Tests cover this two ways:
  (1) real loader failure via an unusable `VK_ICD_FILENAMES` (instance
  creation fails), and (2) deterministic injection —
  `GpuRenderer.inject_vk_failure(result)` makes the next attempt fail
  as if that VkResult had been returned (one-shot, tagged exactly like
  `vk.swt`'s `check()`, so `-4` reports `device-lost`). A true
  mid-frame hardware device loss cannot be injected safely from a
  test (it would require killing the driver process); the injected
  result exercises the identical classification/fallback/receipt path.
- **Vulkan validation layer.** Where `VK_LAYER_KHRONOS_validation` is
  installed, the render test re-runs the Vulkan probe with
  `VK_INSTANCE_LAYERS=VK_LAYER_KHRONOS_validation` and requires the
  mixed scene to complete with no validation errors. Hosts without the
  layer report an explicit SKIP (the loader silently ignores the env
  request there, so the run proves nothing and is not counted).
  Run `python3 tests/test_sweat_ui_render.py --require-validation` from
  the repository root to require an active layer and a working compute
  driver. For a local layer, set `VK_LAYER_PATH` to its trusted absolute
  manifest directory. The test checks both output streams for diagnostics.
- **Rejected modifiers (DMA-BUF).** A scene the EGL path cannot draw
  fails with IoError code 95 naming the draw kind. A modifier GBM
  cannot allocate (or returns unrequested) fails with code 5 naming the
  modifier. `WaylandPresenter.present` additionally treats compositor
  import rejection as wl_shm fallback; that CPU Wayland surface is
  unchanged by SWT-094.
- **Resize.** `GpuRenderer.resize` rejects invalid sizes and leaves the
  current buffer intact; the report carries the actual width/height and
  generation. Vulkan additionally rejects >4096x4096 up front with a
  dimension reason and falls back. The DMA-BUF renderer allocates per
  frame at the requested size. There is no live swapchain to
  invalidate: Vulkan offscreen is frame-local, so a resize is the next
  frame's size — and it stales presentation acceptance for any
  outstanding hand-off (its snapshot stays readable/discardable, above).
- **Identity exhaustion.** `handoff_id`/`generation` never wrap: at
  U64 limits hand-offs fail with an explicit exhausted reason (CPU
  fallback) and resizes are refused, instead of recycling an identity
  a stale receipt could collide with.

## Buffers and lifetime

- Vulkan: output and atlas buffers are frame-local; both are unmapped
  and destroyed after queue idle, including on failed VkResults. The
  hand-off pixel snapshot completes before `handed_off` is reported;
  presentation still requires the host receipt above.
- DMA-BUF: each frame owns its plane FDs (CLOEXEC). The FDs are borrowed
  by `plane()`; import or duplicate them before dropping the frame,
  exactly as before. GPU writes finish (`glFinish`) before export.
- CPU: the renderer's RGBA buffer is reused across resizes (grown only);
  `to_image()` copies exactly the active `width*height` area. CPU
  renders never create a pending hand-off, so `UiApp`'s frame loop is
  unaffected by the receipt guards.

## Limits and non-goals

- Vulkan offscreen: 4096x4096 max (the renderer's CPU path allows
  8192x8192); no WSI swapchain, so no window presentation from this
  backend — by design, and reports say so.
- Geometry is 24.8 fixed point on the GPU path; CPU reference uses
  floats. Fractional coordinates beyond 1/256 can shift a texel choice
  at sprite/glyph edges (within the parity tolerance used in tests).
- DMA-BUF remains quad-only by design (no text/sprite/alpha GPU path);
  mixed scenes fall back with a named reason instead of silent drops.
- `--link-c` builds (Vulkan/DMA-BUF) use the system loader and are not
  zero-libc. The default build stays zero-libc (no PT_INTERP).

## CPU VROOOM tiled out-of-order backend (`cpu-vrooom-tiled`)

`GpuRenderer.render_scene_vrooom` and `GpuRenderer.render_scene_vrooom_report`
provide an opt-in, 100% pure zero-libc tiled CPU renderer modeled on VROOOM
(see [VROOOM_ARCHITECTURE.md](VROOOM_ARCHITECTURE.md)):

- **0-delta pixel parity**: Produces byte-identical output to `cpu-reference`
  across mixed quad/gradient/border/shadow/text/sprite scenes, partial-tile
  dimensions, `32×32` and `64×64` super-tiles, and `1..16` worker threads.
- **Bounded allocation**: Reuses command slabs, pre-rasterized glyph slabs,
  and a fixed-capacity 256-byte `BinBlockPool` (`VrooomConfig.max_bin_blocks`),
  draining in-flight super-tiles mid-frame instead of growing unboundedly.
- **Occlusion, fast-clear, & tile caching**: Culls occluded draws beneath
  full-tile opaque quads, fills trivial tiles via `FastClearPlane`, rasterizes
  non-trivial tiles in L1-resident scratch buffers, and skips unchanged tiles
  across frames via 128-bit `ScreenTileCache` (invalidated automatically on
  `resize`, `clear`, `forget_frame`, `set_font`, or non-VROOOM renders).
- **Receipt & reporting parity**: Preserves the SWT-094 receipt guards while a
  hand-off is pending and reports `backend: "cpu-vrooom-tiled"`,
  `presented: false`, `handed_off: false`.

## Tests

```bash
python3 tests/test_sweat_ui_vrooom.py --compiler ./build/sweat-stage2
python3 tests/test_sweat_ui_render.py --compiler ./build/sweat-stage2
python3 tests/test_sweat_ui.py --compiler ./build/sweat-stage2 --vulkan
```

The render test builds the probe in default, Vulkan and DMA-BUF
configurations, forces a Vulkan loader failure, injects device-loss
and out-of-date results, checks receipt identity (stale hand-off,
foreign renderer, tampered fields), present-vs-discard cleanup,
consecutive UiApp Vulkan frames, handoff/generation exhaustion,
early reuse, snapshot survival across resize, DMA-BUF text/modifier
rejection when a render node exists, the Vulkan validation layer
where installed (searched in system dirs, `/tmp/opencode`, and
`build/`), the zero-libc default binary, shader regeneration, and
this document's contract phrases (docs test, independent of any GPU).
