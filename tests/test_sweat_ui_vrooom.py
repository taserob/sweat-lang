#!/usr/bin/env python3
"""Executed Track 4 VROOOM tiled out-of-order CPU renderer tests & benchmark.

Builds a zero-libc probe package against packages/sweat-ui in both default and
--release --strip modes, verifying:
- 0 PT_INTERP zero-libc ELF invariant
- Exact 0-delta SHA-256 pixel parity vs cpu-reference across mixed scenes
  (rounded SDF quads, horizontal/vertical gradients, borders, drop shadows,
  overlapping alpha layers, z-index interleaving, nested/fractional scissor
  clips, 5x7 text, TrueType std.font text, scaled/alpha sprites),
  partial-tile dimensions (127x93, 320x240, 1280x720), super_tile_size 32 & 64,
  and multi-core determinism (1, 2, 4, 8 threads)
- Early-Opaque Occlusion (occluded_draws > 0, byte-identical output)
- FastClearPlane (fast_cleared_tiles > 0, byte-identical output)
- Cross-frame ScreenTileCache (>85% tiles skipped on incremental update,
  zero warm heap allocations, sound invalidation on clear/resize/forget_frame/set_font)
- Bounded Bin-Block Drain ("No OOM in VROOOM": max_bin_blocks=8 with 200
  overlapping quads + extreme max_bin_blocks=1 -> bin_drains > 0, 0-delta parity)
- Receipt guard preservation & BackendReport contract ("cpu-vrooom-tiled")
- Clean worker teardown in Drop (zero leaked slabs)
- Real-world 1280x720 layered UI dashboard benchmark (cpu-reference vs
  cpu-vrooom-tiled 1T cold, 4T cold, and 4T cached incremental)
"""

import argparse
import json
from pathlib import Path
import struct
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]

PROBE_MAIN_SWT = r'''module vrooom_probe.main

use std.env (args)
use std.font (Font)
use std.fs (read_to_string)
use std.image (Image)
use std.pqc (sha256_bytes)
use std.rt (to_i32, to_u32, to_u64, to_u8, to_f64, to_usize, to_int, heap_alloc_count, heap_live_count)
use std.time (monotonic_ns)
use sweat_ui.app (UiApp)
use sweat_ui.backend_present (BACKEND_CPU_VROOOM)
use sweat_ui.color (Color, Theme)
use sweat_ui.layout (Rect)
use sweat_ui.scene (Scene)
use sweat_ui.vrooom (VrooomConfig, VrooomStats)

fn hex_nibble(n: U8) -> String {
  if n == 0u8 { return "0" }
  if n == 1u8 { return "1" }
  if n == 2u8 { return "2" }
  if n == 3u8 { return "3" }
  if n == 4u8 { return "4" }
  if n == 5u8 { return "5" }
  if n == 6u8 { return "6" }
  if n == 7u8 { return "7" }
  if n == 8u8 { return "8" }
  if n == 9u8 { return "9" }
  if n == 10u8 { return "a" }
  if n == 11u8 { return "b" }
  if n == 12u8 { return "c" }
  if n == 13u8 { return "d" }
  if n == 14u8 { return "e" }
  "f"
}

fn sha256_hex(ref bs: Bytes) -> String {
  let digest = sha256_bytes(bs)
  var out = ""
  var i = 0usize
  while i < digest.len() {
    let b = digest[i]
    out = out + hex_nibble(b >> 4u8) + hex_nibble(b & 15u8)
    i += 1usize
  }
  out
}

fn max_pixel_delta(ref a: Image, ref b: Image) -> I32 {
  if a.width != b.width || a.height != b.height || a.pixels.len() != b.pixels.len() {
    return 999i32
  }
  var worst = 0i32
  var i = 0usize
  while i < a.pixels.len() {
    var d = to_i32(a.pixels[i]) - to_i32(b.pixels[i])
    if d < 0i32 { d = 0i32 - d }
    if d > worst { worst = d }
    i += 1usize
  }
  worst
}

fn make_test_sprite() -> Image {
  var img = Image.new(4u32, 4u32)
  var y = 0u32
  while y < 4u32 {
    var x = 0u32
    while x < 4u32 {
      let r = to_u8(40u32 + x * 60u32)
      let g = to_u8(30u32 + y * 55u32)
      let b = to_u8(200u32 - (x + y) * 20u32)
      let a = if (x + y) % 2u32 == 0u32 { 255u8 } else { 140u8 }
      img.set_pixel_rgba(x, y, r, g, b, a)
      x += 1u32
    }
    y += 1u32
  }
  img
}

fn build_mixed_scene(w: I32, h: I32) -> Scene {
  let wf = to_f64(w)
  let hf = to_f64(h)
  var s = Scene.new(wf, hf)
  let sp = make_test_sprite()

  /* Background solid panel + fractional edge quad */
  s.z_cursor = 0i32
  s.push_quad(Rect.new(0.0, 0.0, wf, hf), Color.rgb(18u8, 22u8, 30u8), 0.0, 0.0, Color.transparent())
  s.push_quad(Rect.new(1.25, 0.5, 18.5, 11.25), Color.rgba(120u8, 190u8, 240u8, 200u8), 0.0, 0.0, Color.transparent())

  /* Higher-z rounded gradient card inserted BEFORE lower-z shadow card to verify z-ordering */
  s.z_cursor = 3i32
  s.push_gradient_quad(
    Rect.new(wf * 0.25, hf * 0.2, wf * 0.45, hf * 0.42),
    Color.rgba(215u8, 48u8, 92u8, 185u8),
    Color.rgba(24u8, 172u8, 232u8, 235u8),
    true, 9.0, 2.0, Color.rgba(250u8, 240u8, 120u8, 210u8)
  )

  /* Vertical gradient + border + soft shadow at z=1 */
  s.z_cursor = 1i32
  s.push_shadow_quad(
    Rect.new(wf * 0.08, hf * 0.12, wf * 0.55, hf * 0.52),
    Color.rgba(32u8, 44u8, 72u8, 230u8),
    10.0, 1.5, Color.rgb(90u8, 140u8, 220u8),
    Color.rgba(5u8, 8u8, 14u8, 140u8), 8.0, 4.0
  )
  s.push_gradient_quad(
    Rect.new(wf * 0.52, hf * 0.1, wf * 0.38, hf * 0.35),
    Color.rgb(42u8, 185u8, 115u8),
    Color.rgb(20u8, 72u8, 155u8),
    false, 6.0, 1.0, Color.rgba(255u8, 255u8, 255u8, 180u8)
  )

  /* Nested fractional scissor clips with text + sprite + translucent quad */
  s.z_cursor = 2i32
  s.push_clip(Rect.new(3.75, 2.75, wf - 8.5, hf - 6.5))
  s.push_text(-6.0, 8.0, "CLIPPED HEADER 1234", Color.rgb(245u8, 248u8, 255u8), 14.0)
  s.push_sprite(Rect.new(wf * 0.15, hf * 0.55, 28.0, 22.0), sp, 255u8)
  s.push_clip(Rect.new(wf * 0.3, hf * 0.35, wf * 0.45, hf * 0.45))
  s.push_quad(Rect.new(wf * 0.2, hf * 0.25, wf * 0.6, hf * 0.55), Color.rgba(255u8, 180u8, 40u8, 96u8), 4.0, 2.0, Color.rgba(255u8, 255u8, 255u8, 140u8))
  s.push_sprite(Rect.new(wf * 0.38, hf * 0.42, 34.0, 26.0), sp, 160u8)
  s.push_text(wf * 0.32, hf * 0.48, "VROOOM TILED: OK", Color.rgba(255u8, 255u8, 255u8, 220u8), 14.0)
  s.pop_clip()
  s.pop_clip()

  /* Interleaved text and quad at equal z=3 */
  s.z_cursor = 3i32
  s.push_text(14.0, hf * 0.72, "Sweat UI Zero-Libc", Color.rgb(230u8, 240u8, 255u8), 21.0)
  s.push_quad(Rect.new(10.0, hf * 0.78, wf * 0.35, 14.0), Color.rgba(40u8, 200u8, 120u8, 160u8), 3.0, 0.0, Color.transparent())
  s
}

fn build_dashboard_scene(w: I32, h: I32, tick: Int) -> Scene {
  let wf = to_f64(w)
  let hf = to_f64(h)
  var s = Scene.new(wf, hf)
  let icon = make_test_sprite()

  /* Full-screen dark canvas + sidebar + top header bar */
  s.push_quad(Rect.new(0.0, 0.0, wf, hf), Color.from_hex(0x0d1117u32), 0.0, 0.0, Color.transparent())
  s.push_quad(Rect.new(0.0, 0.0, 220.0, hf), Color.from_hex(0x161b22u32), 0.0, 0.0, Color.transparent())
  s.push_gradient_quad(
    Rect.new(220.0, 0.0, wf - 220.0, 56.0),
    Color.from_hex(0x1b2230u32), Color.from_hex(0x161b22u32),
    false, 0.0, 0.0, Color.transparent()
  )
  s.push_text(20.0, 20.0, "SWEAT STUDIO", Color.from_hex(0xf0f6fcu32), 14.0)
  s.push_text(244.0, 20.0, "VROOOM DASHBOARD 1280X720", Color.from_hex(0xf0f6fcu32), 14.0)

  /* Sidebar nav items (10 rows) */
  var nav = 0
  while nav < 10 {
    let ny = 72.0 + to_f64(nav) * 44.0
    let bg = if nav == 2 { Color.from_hex(0x2563ebu32) } else { Color.from_hex(0x1f2630u32) }
    s.push_quad(Rect.new(16.0, ny, 188.0, 34.0), bg, 6.0, 1.0, Color.from_hex(0x30363du32))
    s.push_text(30.0, ny + 10.0, "PANEL ITEM", Color.from_hex(0xf0f6fcu32), 14.0)
    nav += 1
  }

  /* 20 layered dashboard cards (4 cols x 5 rows) with shadows, rounded corners, borders, gradients, sprites & text */
  var row = 0
  while row < 5 {
    var col = 0
    while col < 4 {
      let cx = 240.0 + to_f64(col) * 256.0
      let cy = 74.0 + to_f64(row) * 124.0
      s.push_shadow_quad(
        Rect.new(cx, cy, 240.0, 108.0),
        Color.from_hex(0x161b22u32), 10.0, 1.0, Color.from_hex(0x30363du32),
        Color.rgba(0u8, 0u8, 0u8, 96u8), 6.0, 3.0
      )
      s.push_gradient_quad(
        Rect.new(cx + 12.0, cy + 44.0, 216.0, 22.0),
        Color.from_hex(0x2563ebu32), Color.from_hex(0x3fb950u32),
        true, 5.0, 0.0, Color.transparent()
      )
      s.push_text(cx + 14.0, cy + 14.0, "METRIC CARD", Color.from_hex(0xf0f6fcu32), 14.0)
      s.push_text(cx + 14.0, cy + 78.0, "STATUS: NOMINAL", Color.from_hex(0x8b949eu32), 7.0)
      s.push_sprite(Rect.new(cx + 204.0, cy + 12.0, 20.0, 20.0), icon, 230u8)
      col += 1
    }
    row += 1
  }

  /* Overlapping modal panel over center-right cards (exercises Early-Opaque Occlusion!) */
  s.z_cursor = 5i32
  s.push_shadow_quad(
    Rect.new(416.0, 192.0, 448.0, 320.0),
    Color.from_hex(0x1f2630u32), 0.0, 0.0, Color.transparent(),
    Color.rgba(0u8, 0u8, 0u8, 128u8), 10.0, 5.0
  )
  s.push_quad(Rect.new(416.0, 192.0, 448.0, 48.0), Color.from_hex(0x2563ebu32), 0.0, 0.0, Color.transparent())
  s.push_text(436.0, 208.0, "INSPECTOR MODAL", Color.white(), 14.0)
  s.push_text(436.0, 268.0, "OPAQUE OCCLUSION LAYER", Color.from_hex(0xf0f6fcu32), 14.0)
  s.push_quad(Rect.new(436.0, 310.0, 408.0, 120.0), Color.from_hex(0x161b22u32), 8.0, 1.0, Color.from_hex(0x58a6ffu32))

  /* Small moving status indicator badge (changes position per tick for incremental ScreenTileCache test) */
  s.z_cursor = 6i32
  let ix = 248.0 + to_f64((tick % 8) * 12)
  s.push_quad(Rect.new(ix, 16.0, 20.0, 20.0), Color.from_hex(0x3fb950u32), 4.0, 0.0, Color.transparent())
  s
}

fn verify_parity_dims(w: I32, h: I32, font_opt: Option[Font]) io -> (Bool, String) {
  var app = UiApp.headless("parity", w, h, Theme.dark())
  match font_opt {
    .some(f) { app.gpu.set_font(f) }
    .none {}
  }
  let scene = build_mixed_scene(w, h)
  let clear = Color.rgba(14u8, 28u8, 42u8, 90u8)

  app.gpu.render_scene(scene, clear)
  let ref_img = app.gpu.to_image()
  let ref_sha = sha256_hex(ref_img.pixels)

  /* Test super_tile_size 32 and 64 across worker_threads 1, 2, 4, 8 */
  let tile_sizes = [32i32, 64i32]
  let threads = [1u32, 2u32, 4u32, 8u32]
  var ti = 0usize
  while ti < 2usize {
    let ts = tile_sizes[ti]
    var wi = 0usize
    while wi < 4usize {
      let wt = threads[wi]
      var cfg = VrooomConfig.default()
      cfg.super_tile_size = ts
      cfg.worker_threads = wt
      cfg.enable_tile_cache = false
      app.gpu.set_vrooom_config(cfg)
      app.gpu.clear(Color.rgba(250u8, 10u8, 200u8, 255u8))
      let stats = app.gpu.render_scene_vrooom(scene, clear)
      let got = app.gpu.to_image()
      let delta = max_pixel_delta(ref_img, got)
      let got_sha = sha256_hex(got.pixels)
      if delta != 0i32 || got_sha != ref_sha || stats.super_tile_size != ts {
        app.close()
        return (false, "parity mismatch {w}x{h} ts={ts} wt={wt} delta={delta}")
      }
      wi += 1usize
    }
    ti += 1usize
  }
  app.close()
  (true, ref_sha)
}

fn run_leak_workload() io -> Unit {
  var app = UiApp.headless("leak-test", 320i32, 240i32, Theme.dark())
  let scene = build_mixed_scene(320i32, 240i32)
  let clear = Color.rgb(12u8, 16u8, 24u8)
  app.gpu.set_vrooom_config(VrooomConfig.with_threads(1u32))
  let _ = app.gpu.render_scene_vrooom(scene, clear)
  app.gpu.set_vrooom_config(VrooomConfig.with_threads(4u32))
  let _ = app.gpu.render_scene_vrooom(scene, clear)
  app.gpu.set_vrooom_config(VrooomConfig.with_threads(8u32))
  let _ = app.gpu.render_scene_vrooom(scene, clear)
  app.gpu.set_vrooom_config(VrooomConfig.with_threads(2u32))
  let _ = app.gpu.render_scene_vrooom(scene, clear)
  app.gpu.resize(256i32, 192i32)
  let _ = app.gpu.render_scene_vrooom(scene, clear)
  app.close()
}

fn verify_leak_free() io -> Int {
  let live_before = heap_live_count()
  run_leak_workload()
  let live_after = heap_live_count()
  to_int(live_after) - to_int(live_before)
}

fn main() io {
  let argv = args()
  var font_opt: Option[Font] = Option.none
  var has_ttf = false
  if argv.len() > 1usize && !argv[1usize].is_empty() {
    match read_to_string(argv[1usize]) {
      .ok(raw) {
        match Font.from_bytes(Bytes.from_string(raw)) {
          .ok(f) {
            font_opt = Option.some(f)
            has_ttf = true
          }
          .err(_) {}
        }
      }
      .err(_) {}
    }
  }

  /* 1. Parity across partial/full dimensions, 5x7 & TrueType fonts, S32/S64, 1/2/4/8 threads */
  let (p127_ok, p127_msg) = verify_parity_dims(127i32, 93i32, Option.none)
  let (p320_ok, p320_msg) = verify_parity_dims(320i32, 240i32, Option.none)
  let (p1280_ok, p1280_msg) = verify_parity_dims(1280i32, 720i32, Option.none)
  var pttf_ok = true
  var pttf_msg = "skipped"
  if has_ttf {
    let (ok_t, msg_t) = verify_parity_dims(320i32, 240i32, font_opt)
    pttf_ok = ok_t
    pttf_msg = msg_t
  }

  /* 2. Early-Opaque Occlusion + FastClearPlane */
  var occ_app = UiApp.headless("occ", 320i32, 240i32, Theme.dark())
  var occ_scene = Scene.new(320.0, 240.0)
  /* 5 layered full-screen opaque panels -> layers 0..3 completely occluded by layer 4! */
  occ_scene.push_quad(Rect.new(0.0, 0.0, 320.0, 240.0), Color.rgb(20u8, 30u8, 40u8), 0.0, 0.0, Color.transparent())
  occ_scene.push_quad(Rect.new(0.0, 0.0, 320.0, 240.0), Color.rgb(60u8, 20u8, 80u8), 0.0, 0.0, Color.transparent())
  occ_scene.push_quad(Rect.new(10.0, 10.0, 300.0, 220.0), Color.rgb(200u8, 100u8, 40u8), 8.0, 2.0, Color.white())
  occ_scene.push_text(40.0, 40.0, "HIDDEN TEXT", Color.white(), 14.0)
  occ_scene.push_quad(Rect.new(0.0, 0.0, 320.0, 240.0), Color.rgb(16u8, 92u8, 168u8), 0.0, 0.0, Color.transparent())
  /* One small card on top of the topmost occluder */
  occ_scene.push_quad(Rect.new(16.0, 16.0, 48.0, 48.0), Color.rgba(255u8, 220u8, 40u8, 180u8), 6.0, 0.0, Color.transparent())

  occ_app.gpu.render_scene(occ_scene, Color.black())
  let occ_ref = occ_app.gpu.to_image()
  occ_app.gpu.set_vrooom_config(VrooomConfig.with_threads(4u32))
  let occ_stats = occ_app.gpu.render_scene_vrooom(occ_scene, Color.black())
  let occ_got = occ_app.gpu.to_image()
  let occ_delta = max_pixel_delta(occ_ref, occ_got)

  /* Pure empty scene -> 100% FastClearPlane */
  var empty_scene = Scene.new(320.0, 240.0)
  let empty_clear = Color.rgb(44u8, 88u8, 132u8)
  occ_app.gpu.render_scene(empty_scene, empty_clear)
  let empty_ref = occ_app.gpu.to_image()
  let empty_stats = occ_app.gpu.render_scene_vrooom(empty_scene, empty_clear)
  let empty_got = occ_app.gpu.to_image()
  let empty_delta = max_pixel_delta(empty_ref, empty_got)
  occ_app.close()

  /* 3. Cross-frame ScreenTileCache (>85% skip + 0 warm allocs + sound invalidation) */
  var cache_app = UiApp.headless("cache", 640i32, 400i32, Theme.dark())
  var cache_cfg = VrooomConfig.with_threads(4u32)
  cache_cfg.enable_tile_cache = true
  cache_app.gpu.set_vrooom_config(cache_cfg)

  let s_f1 = build_dashboard_scene(640i32, 400i32, 0)
  let s_f2 = build_dashboard_scene(640i32, 400i32, 1)
  let c_clear = Color.from_hex(0x0d1117u32)

  /* Cold frame 1 */
  let st_f1 = cache_app.gpu.render_scene_vrooom(s_f1, c_clear)
  /* Warm incremental frame 2 (only small 20x20 badge moved!) */
  let allocs_before_warm = heap_alloc_count()
  let st_f2 = cache_app.gpu.render_scene_vrooom(s_f2, c_clear)
  let warm_alloc_delta = heap_alloc_count() - allocs_before_warm
  let cache_f2_img = cache_app.gpu.to_image()

  /* Compare incremental cached frame 2 against fresh cpu-reference */
  var ref_app = UiApp.headless("cache-ref", 640i32, 400i32, Theme.dark())
  ref_app.gpu.render_scene(s_f2, c_clear)
  let ref_f2_img = ref_app.gpu.to_image()
  let cache_f2_delta = max_pixel_delta(ref_f2_img, cache_f2_img)

  /* Invalidation test A: clear() must invalidate ScreenTileCache */
  cache_app.gpu.clear(Color.rgb(255u8, 0u8, 255u8))
  let st_after_clear = cache_app.gpu.render_scene_vrooom(s_f2, c_clear)
  let delta_after_clear = max_pixel_delta(ref_f2_img, cache_app.gpu.to_image())

  /* Invalidation test B: forget_frame() must invalidate ScreenTileCache */
  cache_app.gpu.forget_frame()
  let st_after_forget = cache_app.gpu.render_scene_vrooom(s_f2, c_clear)
  let delta_after_forget = max_pixel_delta(ref_f2_img, cache_app.gpu.to_image())

  /* Invalidation test C: resize() must invalidate ScreenTileCache */
  cache_app.gpu.resize(320i32, 200i32)
  let s_small = build_mixed_scene(320i32, 200i32)
  let st_after_resize = cache_app.gpu.render_scene_vrooom(s_small, c_clear)
  ref_app.gpu.resize(320i32, 200i32)
  ref_app.gpu.render_scene(s_small, c_clear)
  let delta_after_resize = max_pixel_delta(ref_app.gpu.to_image(), cache_app.gpu.to_image())

  /* Invalidation test D: interleaving render_scene() must invalidate ScreenTileCache */
  let s_alt = Scene.new(320.0, 200.0)
  cache_app.gpu.render_scene(s_alt, Color.rgb(255u8, 0u8, 0u8))
  let st_after_interleave = cache_app.gpu.render_scene_vrooom(s_small, c_clear)
  let delta_after_interleave = max_pixel_delta(ref_app.gpu.to_image(), cache_app.gpu.to_image())

  /* Invalidation test E: switching super_tile_size 32 -> 64 must invalidate ScreenTileCache */
  var cfg64 = cache_cfg
  cfg64.super_tile_size = 64i32
  cache_app.gpu.set_vrooom_config(cfg64)
  let st_after_ts64 = cache_app.gpu.render_scene_vrooom(s_small, c_clear)
  let delta_after_ts64 = max_pixel_delta(ref_app.gpu.to_image(), cache_app.gpu.to_image())

  /* Invalidation test F: set_font() must invalidate ScreenTileCache */
  var font_inv_skipped = 0u32
  var font_inv_delta = 0i32
  match font_opt {
    .some(f) {
      cache_app.gpu.set_font(f)
      ref_app.gpu.set_font(f)
      let st_font = cache_app.gpu.render_scene_vrooom(s_small, c_clear)
      font_inv_skipped = st_font.cached_tiles_skipped
      ref_app.gpu.render_scene(s_small, c_clear)
      font_inv_delta = max_pixel_delta(ref_app.gpu.to_image(), cache_app.gpu.to_image())
    }
    .none {}
  }

  /* Toggle checks: enable_occlusion=false and enable_fast_clear=false still yield 0-delta */
  var cfg_no_opt = VrooomConfig.with_threads(2u32)
  cfg_no_opt.enable_occlusion = false
  cfg_no_opt.enable_fast_clear = false
  cfg_no_opt.enable_tile_cache = false
  cache_app.gpu.set_vrooom_config(cfg_no_opt)
  let st_no_opt = cache_app.gpu.render_scene_vrooom(s_small, c_clear)
  let delta_no_opt = max_pixel_delta(ref_app.gpu.to_image(), cache_app.gpu.to_image())

  cache_app.close()
  ref_app.close()

  /* 8K super-tile scheduler verification (8192x32 strip, tiles_x=256 @ S32, 128 @ S64) */
  var wide_app = UiApp.headless("wide-8k", 8192i32, 32i32, Theme.dark())
  var wide_scene = Scene.new(8192.0, 32.0)
  wide_scene.push_quad(Rect.new(4.0, 4.0, 48.0, 24.0), Color.rgb(220u8, 80u8, 40u8), 4.0, 1.0, Color.white())
  wide_scene.push_quad(Rect.new(8120.0, 2.0, 68.0, 28.0), Color.rgba(40u8, 180u8, 240u8, 200u8), 6.0, 0.0, Color.transparent())
  wide_scene.push_text(8080.0, 8.0, "8K EDGE", Color.white(), 14.0)
  let wide_clear = Color.rgb(12u8, 18u8, 28u8)
  wide_app.gpu.render_scene(wide_scene, wide_clear)
  let wide_ref = wide_app.gpu.to_image()
  wide_app.gpu.set_vrooom_config(VrooomConfig.with_threads(4u32))
  let st_8k_32 = wide_app.gpu.render_scene_vrooom(wide_scene, wide_clear)
  let delta_8k_32 = max_pixel_delta(wide_ref, wide_app.gpu.to_image())
  var cfg_8k_64 = VrooomConfig.with_threads(4u32)
  cfg_8k_64.super_tile_size = 64i32
  wide_app.gpu.set_vrooom_config(cfg_8k_64)
  let st_8k_64 = wide_app.gpu.render_scene_vrooom(wide_scene, wide_clear)
  let delta_8k_64 = max_pixel_delta(wide_ref, wide_app.gpu.to_image())
  wide_app.close()

  /* 4. Bounded Bin-Block Drain ("No OOM in VROOOM"): max_bin_blocks=8 with 200 overlapping quads */
  var drain_app = UiApp.headless("drain", 320i32, 240i32, Theme.dark())
  var drain_scene = Scene.new(320.0, 240.0)
  var qi = 0
  while qi < 200 {
    let fx = to_f64((qi * 17) % 200)
    let fy = to_f64((qi * 13) % 140)
    let fw = 60.0 + to_f64((qi * 7) % 80)
    let fh = 40.0 + to_f64((qi * 11) % 70)
    let r = to_u8((qi * 37) % 256)
    let g = to_u8((qi * 53) % 256)
    let b = to_u8((qi * 97) % 256)
    let a = if qi % 3 == 0 { 255u8 } else { 110u8 }
    let rad = if qi % 4 == 0 { 8.0 } else { 0.0 }
    if qi % 10 == 0 {
      drain_scene.push_shadow_quad(Rect.new(fx, fy, fw, fh), Color.rgba(r, g, b, a), rad, 1.0, Color.white(), Color.rgba(0u8, 0u8, 0u8, 80u8), 4.0, 2.0)
    } else if qi % 7 == 0 {
      drain_scene.push_gradient_quad(Rect.new(fx, fy, fw, fh), Color.rgba(r, g, b, a), Color.rgba(b, r, g, a), qi % 2 == 0, rad, 0.0, Color.transparent())
    } else {
      drain_scene.push_quad(Rect.new(fx, fy, fw, fh), Color.rgba(r, g, b, a), rad, 0.0, Color.transparent())
    }
    qi += 1
  }
  let drain_clear = Color.rgb(10u8, 14u8, 22u8)
  drain_app.gpu.render_scene(drain_scene, drain_clear)
  let drain_ref = drain_app.gpu.to_image()

  var drain_cfg = VrooomConfig.with_threads(4u32)
  drain_cfg.max_bin_blocks = 8usize
  drain_app.gpu.set_vrooom_config(drain_cfg)
  let drain_stats = drain_app.gpu.render_scene_vrooom(drain_scene, drain_clear)
  let drain_delta = max_pixel_delta(drain_ref, drain_app.gpu.to_image())

  /* Extreme stress: max_bin_blocks = 1 */
  var drain1_scene = Scene.new(320.0, 240.0)
  var qj = 0
  while qj < 20 {
    drain1_scene.push_quad(Rect.new(to_f64(qj * 8), to_f64(qj * 6), 120.0, 90.0), Color.rgba(to_u8(qj * 12), 140u8, 220u8, 128u8), 4.0, 0.0, Color.transparent())
    qj += 1
  }
  drain_app.gpu.render_scene(drain1_scene, drain_clear)
  let drain1_ref = drain_app.gpu.to_image()
  var drain1_cfg = VrooomConfig.with_threads(2u32)
  drain1_cfg.max_bin_blocks = 1usize
  drain_app.gpu.set_vrooom_config(drain1_cfg)
  let drain1_stats = drain_app.gpu.render_scene_vrooom(drain1_scene, drain_clear)
  let drain1_delta = max_pixel_delta(drain1_ref, drain_app.gpu.to_image())
  drain_app.close()

  /* 5. Receipt Guard Preservation & BackendReport ("cpu-vrooom-tiled") */
  var guard_app = UiApp.headless("guard", 64i32, 64i32, Theme.dark())
  var gs1 = Scene.new(64.0, 64.0)
  gs1.push_quad(Rect.new(0.0, 0.0, 64.0, 64.0), Color.rgb(10u8, 200u8, 30u8), 0.0, 0.0, Color.transparent())
  let ok_rep = guard_app.gpu.render_scene_vrooom_report(gs1, Color.black())
  let before_guard_img = guard_app.gpu.to_image()

  /* Simulate an outstanding unreceipted hand-off */
  guard_app.gpu.pending_generation = guard_app.gpu.generation
  guard_app.gpu.pending_handoff_id = 1u64
  var gs2 = Scene.new(64.0, 64.0)
  gs2.push_quad(Rect.new(0.0, 0.0, 64.0, 64.0), Color.rgb(250u8, 10u8, 10u8), 0.0, 0.0, Color.transparent())
  let blocked_stats = guard_app.gpu.render_scene_vrooom(gs2, Color.white())
  let blocked_err = guard_app.gpu.backend_error
  let blocked_rep = guard_app.gpu.render_scene_vrooom_report(gs2, Color.white())
  let after_guard_delta = max_pixel_delta(before_guard_img, guard_app.gpu.to_image())
  guard_app.gpu.pending_generation = 0u64
  guard_app.gpu.pending_handoff_id = 0u64
  guard_app.close()

  /* 6. Drop / Worker Teardown Leak Check */
  let leak_delta = verify_leak_free()

  /* 7. Real-World 1280x720 Layered UI Dashboard Benchmark (parity + timing!) */
  var bench_app = UiApp.headless("bench", 1280i32, 720i32, Theme.dark())
  let b_scene0 = build_dashboard_scene(1280i32, 720i32, 0)
  let b_scene1 = build_dashboard_scene(1280i32, 720i32, 1)
  let b_clear = Color.from_hex(0x0d1117u32)
  let bench_iters = 20

  /* Reference timing */
  bench_app.gpu.render_scene(b_scene0, b_clear)
  let bench_ref0 = bench_app.gpu.to_image()
  bench_app.gpu.render_scene(b_scene1, b_clear)
  let bench_ref1 = bench_app.gpu.to_image()

  let t_ref0 = monotonic_ns()
  var bi = 0
  while bi < bench_iters {
    bench_app.gpu.render_scene(b_scene0, b_clear)
    bi += 1
  }
  let ns_ref = (monotonic_ns() - t_ref0) / to_u64(bench_iters)

  /* VROOOM 1T cold */
  var cfg_1t = VrooomConfig.with_threads(1u32)
  cfg_1t.enable_tile_cache = false
  bench_app.gpu.set_vrooom_config(cfg_1t)
  let _st_b1t = bench_app.gpu.render_scene_vrooom(b_scene0, b_clear)
  let b1t_delta = max_pixel_delta(bench_ref0, bench_app.gpu.to_image())
  let t_1t0 = monotonic_ns()
  bi = 0
  while bi < bench_iters {
    let _ = bench_app.gpu.render_scene_vrooom(b_scene0, b_clear)
    bi += 1
  }
  let ns_1t = (monotonic_ns() - t_1t0) / to_u64(bench_iters)

  /* VROOOM 4T cold */
  var cfg_4t = VrooomConfig.with_threads(4u32)
  cfg_4t.enable_tile_cache = false
  bench_app.gpu.set_vrooom_config(cfg_4t)
  let st_b4t = bench_app.gpu.render_scene_vrooom(b_scene0, b_clear)
  let b4t_delta = max_pixel_delta(bench_ref0, bench_app.gpu.to_image())
  let t_4t0 = monotonic_ns()
  bi = 0
  while bi < bench_iters {
    let _ = bench_app.gpu.render_scene_vrooom(b_scene0, b_clear)
    bi += 1
  }
  let ns_4t = (monotonic_ns() - t_4t0) / to_u64(bench_iters)

  /* VROOOM 4T cached incremental (alternating small moving badge) */
  var cfg_4tc = VrooomConfig.with_threads(4u32)
  cfg_4tc.enable_tile_cache = true
  bench_app.gpu.set_vrooom_config(cfg_4tc)
  let _ = bench_app.gpu.render_scene_vrooom(b_scene0, b_clear)
  let st_b4tc = bench_app.gpu.render_scene_vrooom(b_scene1, b_clear)
  let b4tc_delta = max_pixel_delta(bench_ref1, bench_app.gpu.to_image())
  let t_4tc0 = monotonic_ns()
  bi = 0
  while bi < bench_iters {
    if bi % 2 == 0 {
      let _ = bench_app.gpu.render_scene_vrooom(b_scene0, b_clear)
    } else {
      let _ = bench_app.gpu.render_scene_vrooom(b_scene1, b_clear)
    }
    bi += 1
  }
  let ns_4tc = (monotonic_ns() - t_4tc0) / to_u64(bench_iters)
  bench_app.close()

  let q_p127 = p127_msg.json_quote()
  let q_p320 = p320_msg.json_quote()
  let q_p1280 = p1280_msg.json_quote()
  let q_pttf = pttf_msg.json_quote()
  let q_ok_be = ok_rep.backend.json_quote()
  let q_blk_err = blocked_err.json_quote()
  let q_blk_reason = blocked_rep.fallback_reason.json_quote()
  let ok_be_matches = ok_rep.backend == BACKEND_CPU_VROOOM

  print("{\"p127_ok\":{p127_ok},\"p127_msg\":{q_p127},\"p320_ok\":{p320_ok},\"p320_msg\":{q_p320},\"p1280_ok\":{p1280_ok},\"p1280_msg\":{q_p1280},\"has_ttf\":{has_ttf},\"pttf_ok\":{pttf_ok},\"pttf_msg\":{q_pttf},\"occ_delta\":{occ_delta},\"occ_draws\":{occ_stats.occluded_draws},\"occ_fast_cleared\":{occ_stats.fast_cleared_tiles},\"empty_delta\":{empty_delta},\"empty_fast_cleared\":{empty_stats.fast_cleared_tiles},\"empty_total_tiles\":{empty_stats.total_tiles},\"cache_f1_tiles\":{st_f1.total_tiles},\"cache_f2_skipped\":{st_f2.cached_tiles_skipped},\"cache_f2_active\":{st_f2.active_tiles},\"cache_f2_hit\":{st_f2.tile_cache_hit},\"cache_f2_delta\":{cache_f2_delta},\"warm_alloc_delta\":{warm_alloc_delta},\"after_clear_skipped\":{st_after_clear.cached_tiles_skipped},\"delta_after_clear\":{delta_after_clear},\"after_forget_skipped\":{st_after_forget.cached_tiles_skipped},\"delta_after_forget\":{delta_after_forget},\"after_resize_skipped\":{st_after_resize.cached_tiles_skipped},\"delta_after_resize\":{delta_after_resize},\"after_interleave_skipped\":{st_after_interleave.cached_tiles_skipped},\"delta_after_interleave\":{delta_after_interleave},\"after_ts64_skipped\":{st_after_ts64.cached_tiles_skipped},\"delta_after_ts64\":{delta_after_ts64},\"font_inv_skipped\":{font_inv_skipped},\"font_inv_delta\":{font_inv_delta},\"no_opt_occ\":{st_no_opt.occluded_draws},\"no_opt_fast\":{st_no_opt.fast_cleared_tiles},\"delta_no_opt\":{delta_no_opt},\"wide_tiles32\":{st_8k_32.tiles_x},\"delta_8k_32\":{delta_8k_32},\"wide_tiles64\":{st_8k_64.tiles_x},\"delta_8k_64\":{delta_8k_64},\"drain_drains\":{drain_stats.bin_drains},\"drain_blocks_peak\":{drain_stats.bin_blocks_used},\"drain_delta\":{drain_delta},\"drain1_drains\":{drain1_stats.bin_drains},\"drain1_delta\":{drain1_delta},\"ok_be_matches\":{ok_be_matches},\"ok_backend\":{q_ok_be},\"ok_rendered\":{ok_rep.rendered},\"ok_presented\":{ok_rep.presented},\"ok_handed_off\":{ok_rep.handed_off},\"blocked_tiles\":{blocked_stats.total_tiles},\"blocked_err\":{q_blk_err},\"blocked_rendered\":{blocked_rep.rendered},\"blocked_reason\":{q_blk_reason},\"after_guard_delta\":{after_guard_delta},\"leak_delta\":{leak_delta},\"b1t_delta\":{b1t_delta},\"b4t_delta\":{b4t_delta},\"b4tc_delta\":{b4tc_delta},\"b4t_workers\":{st_b4t.workers_used},\"b4t_occ\":{st_b4t.occluded_draws},\"b4tc_skipped\":{st_b4tc.cached_tiles_skipped},\"b4tc_total\":{st_b4tc.total_tiles},\"ns_ref\":{ns_ref},\"ns_1t\":{ns_1t},\"ns_4t\":{ns_4t},\"ns_4tc\":{ns_4tc}}")
}
'''


def run(command, cwd=ROOT, timeout=300, expected=0):
    result = subprocess.run(
        [str(x) for x in command], cwd=cwd, capture_output=True,
        text=True, timeout=timeout,
    )
    assert result.returncode == expected, result.stdout + result.stderr
    return result.stdout


def assert_no_interp(binary: Path):
    elf = binary.read_bytes()
    assert elf[:4] == b"\x7fELF", "not an ELF binary"
    e_type = struct.unpack_from("<H", elf, 16)[0]
    assert e_type == 3, f"expected PIE (ET_DYN=3), got {e_type}"
    phoff = struct.unpack_from("<Q", elf, 32)[0]
    entry_size, entries = struct.unpack_from("<HH", elf, 54)
    types = [struct.unpack_from("<I", elf, phoff + i * entry_size)[0]
             for i in range(entries)]
    assert 3 not in types, "VROOOM binary unexpectedly links a dynamic interpreter (PT_INTERP)"


def find_system_ttf():
    preferred = [
        Path("/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf"),
        Path("/usr/share/fonts/truetype/adwaita/AdwaitaSans-Regular.ttf"),
        Path("/usr/share/fonts/liberation/LiberationSans-Regular.ttf"),
        Path("/usr/share/fonts/TTF/DejaVuSans.ttf"),
        Path("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"),
    ]
    for p in preferred:
        if p.is_file():
            return str(p)
    fonts_dir = Path("/usr/share/fonts")
    if fonts_dir.is_dir():
        for p in sorted(fonts_dir.rglob("*.ttf")):
            if p.is_file():
                return str(p)
    return ""


def verify_report(rep: dict, mode: str):
    assert rep["p127_ok"] is True, f"[{mode}] 127x93 parity failed: {rep['p127_msg']}"
    assert rep["p320_ok"] is True, f"[{mode}] 320x240 parity failed: {rep['p320_msg']}"
    assert rep["p1280_ok"] is True, f"[{mode}] 1280x720 parity failed: {rep['p1280_msg']}"
    if rep["has_ttf"]:
        assert rep["pttf_ok"] is True, f"[{mode}] TrueType parity failed: {rep['pttf_msg']}"

    # Early-Opaque Occlusion & FastClearPlane
    assert rep["occ_delta"] == 0, f"[{mode}] occlusion parity mismatch: {rep}"
    assert rep["occ_draws"] > 0, f"[{mode}] expected occluded_draws > 0: {rep}"
    assert rep["occ_fast_cleared"] > 0, f"[{mode}] expected fast_cleared_tiles > 0: {rep}"
    assert rep["empty_delta"] == 0, f"[{mode}] empty scene parity mismatch: {rep}"
    assert rep["empty_fast_cleared"] == rep["empty_total_tiles"] and rep["empty_total_tiles"] > 0, rep

    # Cross-frame ScreenTileCache (>85% tiles skipped, 0 warm allocs, sound invalidations)
    assert rep["cache_f2_hit"] is True, rep
    assert rep["cache_f2_delta"] == 0, rep
    skip_pct = (rep["cache_f2_skipped"] * 100.0) / max(1, rep["cache_f1_tiles"])
    assert skip_pct > 85.0, f"[{mode}] expected >85% tile cache skip, got {skip_pct:.1f}% ({rep})"
    assert rep["warm_alloc_delta"] == 0, f"[{mode}] expected 0 heap allocs on warm frame, got {rep['warm_alloc_delta']}"
    assert rep["after_clear_skipped"] == 0 and rep["delta_after_clear"] == 0, rep
    assert rep["after_forget_skipped"] == 0 and rep["delta_after_forget"] == 0, rep
    assert rep["after_resize_skipped"] == 0 and rep["delta_after_resize"] == 0, rep
    assert rep["after_interleave_skipped"] == 0 and rep["delta_after_interleave"] == 0, rep
    assert rep["after_ts64_skipped"] == 0 and rep["delta_after_ts64"] == 0, rep
    assert rep["font_inv_skipped"] == 0 and rep["font_inv_delta"] == 0, rep
    assert rep["no_opt_occ"] == 0 and rep["no_opt_fast"] == 0 and rep["delta_no_opt"] == 0, rep
    assert rep["wide_tiles32"] == 256 and rep["delta_8k_32"] == 0, rep
    assert rep["wide_tiles64"] == 128 and rep["delta_8k_64"] == 0, rep

    # Bounded Bin-Block Drain ("No OOM in VROOOM")
    assert rep["drain_drains"] > 0, f"[{mode}] expected bin_drains > 0 at max_bin_blocks=8: {rep}"
    assert rep["drain_blocks_peak"] <= 8, f"[{mode}] exceeded max_bin_blocks=8: {rep}"
    assert rep["drain_delta"] == 0, f"[{mode}] bin drain parity mismatch: {rep}"
    assert rep["drain1_drains"] > 0 and rep["drain1_delta"] == 0, f"[{mode}] max_bin_blocks=1 drain failed: {rep}"

    # Receipt guard & BackendReport contract
    assert rep["ok_be_matches"] is True and rep["ok_backend"] == "cpu-vrooom-tiled", rep
    assert rep["ok_rendered"] is True and rep["ok_presented"] is False and rep["ok_handed_off"] is False, rep
    assert rep["blocked_tiles"] == 0 and rep["blocked_rendered"] is False, rep
    assert "awaiting host receipt" in rep["blocked_err"], rep
    assert "awaiting host receipt" in rep["blocked_reason"], rep
    assert rep["after_guard_delta"] == 0, f"[{mode}] receipt guard corrupted host pixels: {rep}"

    # Drop / worker teardown leak check
    assert rep["leak_delta"] == 0, f"[{mode}] leaked allocations after Drop: {rep['leak_delta']}"

    # 1280x720 Dashboard benchmark parity
    assert rep["b1t_delta"] == 0 and rep["b4t_delta"] == 0 and rep["b4tc_delta"] == 0, rep
    assert rep["b4t_workers"] == 4, rep
    assert rep["b4t_occ"] > 0, rep
    bench_skip_pct = (rep["b4tc_skipped"] * 100.0) / max(1, rep["b4tc_total"])
    assert bench_skip_pct > 95.0, f"[{mode}] dashboard incremental skip too low: {bench_skip_pct:.1f}%"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--compiler", default=str(ROOT / "build/sweat-stage2"))
    args = parser.parse_args()
    compiler = Path(args.compiler).resolve()
    ttf_path = find_system_ttf()
    (ROOT / "build").mkdir(exist_ok=True)

    with tempfile.TemporaryDirectory(prefix="sweat-ui-vrooom-", dir=ROOT / "build") as directory:
        work = Path(directory)
        package = work / "vrooom-probe"
        (package / "src").mkdir(parents=True)
        (package / "sweat.json").write_text(json.dumps({
            "name": "vrooom_probe",
            "src": "src",
            "dependencies": {"sweat_ui": {"path": str(ROOT / "packages/sweat-ui")}},
        }))
        (package / "src/main.swt").write_text(PROBE_MAIN_SWT)

        for mode, flags in [("default", []), ("release-strip", ["--release", "--strip"])]:
            exe = work / f"probe-{mode}"
            run([compiler, "build", package, "--no-cache", *flags, "-o", exe])
            assert_no_interp(exe)
            out = run([exe, ttf_path] if ttf_path else [exe]).strip()
            rep = json.loads(out)
            verify_report(rep, mode)

            ms_ref = rep["ns_ref"] / 1e6
            ms_1t = rep["ns_1t"] / 1e6
            ms_4t = rep["ns_4t"] / 1e6
            ms_4tc = rep["ns_4tc"] / 1e6
            sp_1t = rep["ns_ref"] / max(1, rep["ns_1t"])
            sp_4t = rep["ns_ref"] / max(1, rep["ns_4t"])
            sp_4tc = rep["ns_ref"] / max(1, rep["ns_4tc"])
            skip_pct = (rep["b4tc_skipped"] * 100.0) / max(1, rep["b4tc_total"])
            print(
                f"[{mode}] 0 PT_INTERP OK | 0-delta parity OK (ttf={rep['has_ttf']}) | "
                f"occ={rep['occ_draws']} fast={rep['occ_fast_cleared']} "
                f"drains(8)={rep['drain_drains']} drains(1)={rep['drain1_drains']} "
                f"warm_allocs={rep['warm_alloc_delta']} leaks={rep['leak_delta']}"
            )
            print(
                f"[{mode}] 1280x720 Dashboard: cpu-ref={ms_ref:.3f} ms | "
                f"vrooom-1T-cold={ms_1t:.3f} ms ({sp_1t:.2f}x) | "
                f"vrooom-4T-cold={ms_4t:.3f} ms ({sp_4t:.2f}x) | "
                f"vrooom-4T-cached={ms_4tc:.3f} ms ({sp_4tc:.2f}x, {skip_pct:.1f}% tiles skipped)"
            )

    print("SWEAT_UI_VROOOM_TESTS_OK")


if __name__ == "__main__":
    main()
