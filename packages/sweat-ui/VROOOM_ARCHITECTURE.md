# Sweat UI VROOOM Architecture (`cpu-vrooom-tiled`)

> *"No OOM in VROOOM."* — Bounded-allocation, cache-friendly, out-of-order
> multicore super-tile UI rasterizer implemented in 100% pure, zero-libc Sweat.

`sweat_ui.vrooom` brings Google VROOOM's core architectural pillars natively to
`packages/sweat-ui`'s zero-libc CPU renderer (`GpuRenderer.render_scene_vrooom`),
delivering **exact 0-delta pixel parity** with `cpu-reference` (`0 PT_INTERP`,
no libc, no C, no `--link-c`) while dramatically accelerating cold full-frame
redraws and incremental UI updates.

---

## 1. Pipeline Overview

```text
Scene.ordered_draws()  (painter order: z-index + insertion order)
  │
  ├─► Stage 1: Host Frontend & Pre-Rasterization (single-threaded)
  │     ├─► Flatten quads, 5x7 text, TrueType glyph chunks, sprites
  │     │   into reusable 192B VrooomCmd slab (0 heap churn once warm)
  │     ├─► Pre-rasterize TrueType glyphs via GlyphCache into flat
  │     │   VrooomGlyphCell (32B) + alpha slab (GlyphCache never shared)
  │     └─► Compute per-command 128-bit content hash + opaque interior rect
  │
  ├─► Stage 2: 8K Super-Tile Binner & Bounded BinBlockPool (32x32 or 64x64)
  │     ├─► Bin every visible command into exact overlapped super-tiles
  │     ├─► Track O(1) topmost Early-Opaque Occluder per super-tile
  │     └─► Hard budget cap (VrooomConfig.max_bin_blocks):
  │         on exhaustion, drain in-flight super-tiles mid-frame and
  │         recycle the bin pool cleanly ("No OOM in VROOOM")
  │
  ├─► Stage 3: Cross-Frame ScreenTileCache Filter
  │     ├─► Hash each tile's post-occlusion base color + unoccluded commands
  │     ├─► Skip unchanged tiles in live backbuffer (cached_tiles_skipped)
  │     └─► Compact remaining dirty tiles into work_queue
  │
  └─► Stage 4: Out-of-Order Multicore Executor ("Join the Party")
        ├─► Adaptive backpressure: < inline_tile_threshold tiles (default 8)
        │   or worker_threads == 1 execute inline with 0 wakeup overhead
        ├─► Lock-free AtomicI64 work_cursor claims Exclusive Super-Tile
        │   Ownership (caller thread pulls from the exact same queue!)
        ├─► Per-tile fast paths:
        │     ├─► FastClearPlane: 0-draw or last-draw full-tile occluder
        │     │   fills rgba_ptr directly row-wise via fill_u32
        │     └─► L1 SuperTileCache (4 KiB @ 32x32 / 16 KiB @ 64x64):
        │         clear to base/occluder color, rasterize unoccluded draws,
        │         blit finished rows to rgba_ptr via copy_bytes
        └─► Zero locks, zero atomics, zero false sharing inside rasterization
```

---

## 2. Architectural Pillars & Invariants

### 2.1 Bounded Allocation & Stall-Recovery Drain ("No OOM in VROOOM")
- **Reusable per-renderer slabs**: `VrooomState` owns flat raw-memory slabs for
  `VrooomCmd` (192 B), `VrooomGlyphCell` (32 B), glyph/text bytes, `VrooomTileMeta`
  (32 B/tile), 128-bit `ScreenTileCache` hashes (16 B/tile), `work_queue`,
  `dirty_tiles`, and per-worker L1 scratch tiles. Once warm, steady-state frames
  perform **0 heap allocations**.
- **Fixed-block `BinBlockPool`**: Intrusive singly-linked 256-byte blocks
  (`next: U32`, `count: U32`, `cmds[62]: U32`) capped strictly by
  `VrooomConfig.max_bin_blocks` (default `16384` = 4 MiB max, configurable down
  to `1` in stress tests).
- **Mid-frame drain recovery**: When a draw exhausts `max_bin_blocks` while
  binning a command across super-tiles, VROOOM flushes in-flight tiles in painter
  order, resets only the touched `dirty_tiles`, recycles all bin blocks to `0`,
  and resumes binning at the exact next `(tx, ty)` tile. Pass `0` initializes all
  super-tiles; pass `1+` loads prior pass pixels for non-occluded dirty tiles,
  preserving **0-delta pixel parity** even at `max_bin_blocks = 1`.

### 2.2 Configurable 8K Super-Tile Scheduler (`32×32` or `64×64`)
- Supports surfaces up to `8192×8192` (`256×256 = 65,536` super-tiles at
  `32×32`; `128×128 = 16,384` at `64×64`).
- Default `32×32` uses `32 × 32 × 4 = 4 KiB` per worker scratch buffer, staying
  hot in L1d cache while aligning horizontal tile rows to 128 bytes (2 full
  64-byte cache lines).
- Partial edge tiles (e.g., `127×93`) clamp `(tx1, ty1)` cleanly to `(width, height)`
  and use tight per-tile scratch stride `tw`.

### 2.3 Early-Opaque Occlusion, `FastClearPlane`, L1 `SuperTileCache`, & `ScreenTileCache`
- **Early-Opaque Occlusion**: During command recording, every opaque solid quad
  (`fill.a == 255`, no gradient) computes its mathematically exact interior
  opaque rectangle `[ox0, ox1) × [oy0, oy1)` inside `bounds ∩ clip` (for
  unrounded unbordered quads, exact `bounds ∩ clip`; for rounded/bordered quads,
  inset by `rad + border_width + 1.0` so `d <= -border_width - 0.5`). During
  binning, any tile completely covered records `(occ_block, occ_slot, occ_ordinal,
  occ_color)` in `O(1)`. All `occ_ordinal` earlier draws in that tile are culled
  (`occluded_draws`) and skipped in `O(1)`.
- **`FastClearPlane`**: Tiles with 0 commands, or whose topmost full-tile
  occluder is the last command in the tile (`occ_ordinal + 1 == cmd_count`),
  fill `rgba_ptr` directly via row-wise `fill_u32` without touching the L1
  scratch buffer or pixel shader (`fast_cleared_tiles`).
- **L1 `SuperTileCache`**: Non-trivial tiles initialize their contiguous private
  scratch buffer with `clear_color` or `occ_color`, rasterize only unoccluded
  primitives with exact `cpu-reference` math (including division-free bit-exact
  opaque-destination source-over blending and corner-only `sqrt`), and blit rows
  to `rgba_ptr` via `copy_bytes`.
- **Cross-Frame `ScreenTileCache`**: Computes a deterministic 128-bit content
  hash per super-tile over post-occlusion `base_color` and every unoccluded
  command's full geometry, clip, color, text/glyph alpha, and sprite pixel
  content. Matching live backbuffer tiles are skipped completely
  (`cached_tiles_skipped`). Any mutation outside VROOOM (`resize`, `clear`,
  `forget_frame`, `set_font`, `render_scene`, `render_cached`,
  `render_scene_vulkan`, tile-size change, or mid-frame drain) invalidates the
  cache immediately for 100% soundness.

### 2.4 Zero-Libc Multicore Worker Pool ("Join the Party")
- Uses Sweat's native Linux zero-libc `thread_spawn_sized_raw`, `thread_join_raw`,
  `atomic_*_i64`, `fence_seq_cst`, `cpu_pause`, `futex_wait_u32`, and
  `futex_wake_u32` — requiring **no `io` effect** and **no libc (`0 PT_INTERP`)**.
- Non-Linux targets compile cleanly and fall back to inline single-threaded
  execution automatically.
- **Adaptive Backpressure**: Workloads below `inline_tile_threshold` (default `8`
  dirty tiles) or with `worker_threads == 1` execute inline with zero futex
  wakeups. Larger workloads wake background workers AND have the calling thread
  pull super-tiles from the exact same cache-line-isolated `work_cursor`.
- **Clean `Drop` Teardown**: `VrooomState.destroy()` (invoked by both `Drop for
  VrooomState` and `Drop for GpuRenderer`) signals shutdown, wakes and joins
  every worker thread, and frees all slabs with 0 leaked allocations.

---

## 3. Public API (`sweat_ui.vrooom` & `GpuRenderer`)

```sweat
use sweat_ui.backend_present (BACKEND_CPU_VROOOM, BackendReport)
use sweat_ui.color (Color)
use sweat_ui.gpu (GpuRenderer)
use sweat_ui.scene (Scene)
use sweat_ui.vrooom (VrooomConfig, VrooomStats)

fn render_with_vrooom(inout gpu: GpuRenderer, ref scene: Scene, clear_color: Color) io -> BackendReport {
  var cfg = VrooomConfig.default()
  cfg.super_tile_size = 32i32        // 32 or 64
  cfg.worker_threads = 0u32          // 0 = auto (4), 1 = inline, 2..16 = explicit
  cfg.max_bin_blocks = 16384usize    // hard bin-block memory cap (drain on pressure)
  gpu.set_vrooom_config(cfg)

  let _stats: VrooomStats = gpu.render_scene_vrooom(scene, clear_color)
  let report = gpu.render_scene_vrooom_report(scene, clear_color)
  assert report.backend == BACKEND_CPU_VROOOM
  assert !report.presented && !report.handed_off
  report
}
```

`GpuRenderer.render_scene_vrooom` and `render_scene_vrooom_report` preserve all
SWT-094 host receipt guards: while an offscreen hand-off receipt is pending,
reuse is refused with `"buffer awaiting host receipt ..."` without touching host
pixels.

---

## 4. Verification

Run the dedicated parity, stress, zero-libc, leak, and 1280×720 benchmark suite:

```bash
python3 tests/test_sweat_ui_vrooom.py --compiler ./build/sweat-stage2
```
