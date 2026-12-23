#!/usr/bin/env python3
"""Deterministic pixel-parity stress for the bounded CPU frame/damage cache
(sweat_ui.damage + GpuRenderer.render_cached, ElementPaintCache via UiApp).

Complements tests/test_ui_cache.py, which covers solid element quads and a
fixed set of scenarios. This probe additionally covers, frame by frame
against a fresh full render (render_scene / cache-off UiApp), asserting
byte-identical pixels and identical actions/hit results:

* scripted in-place Scene mutations on one reused scene object: fills,
  aligned/fractional/negative/tiny/zero bounds, clips, gradients toggled
  both ways, shadows (on/off, fractional blur, negative offsets), borders,
  corner radii, text changes, primitive-only z edits, DrawRef swaps and
  DrawRef-only z edits, push/truncate, sprite in/out, translucent
  background changes -- with the public buffer deliberately overwritten
  before every cached frame;
* 210 seeded-random scenes in 30 groups (aligned and fractional geometry,
  overlapping translucent gradients/shadows, clips, sprites, tiny sizes)
  with cumulative per-group mutations, renderer resize and font swaps;
* retained-memory reuse: 60 identical cached frames must all reuse and
  must not grow the live heap;
* oversize bounds: a 4200-draw scene (>4096 draw retention limit) and a
  2100-node element tree (>2048 node retention limit) stay in parity and
  do not poison the following small frame;
* paint-cache font identity: in-place fallback replacement/append/
  truncate on shared TextEngine copies must be detected (epoch bump) and
  stay in pixel parity, using a runtime-calibrated ellipsis width where
  the two fonts genuinely differ;
* device-scaled scenes via scale_scene at 2x/3x/1.5x (the Wayland
  desktop path), including a mutated 2x frame re-rendered partially;
* end-to-end UiApp frames (cache on vs off): focus/hover/active changes,
  queued clicks, Enter submit fallback, hit-test probes, tree reorder,
  clips (half/empty/fractional), scale metadata, disabled toggles,
  fractional bounds, app resize, cache toggling and widget draws.

Every cached frame deliberately corrupts the public surface first, so a
reuse hit can only pass by restoring the retained snapshot. The probe
prints counters; this driver asserts reuse/partial counters actually
moved (non-vacuous), zero mismatches, memory stability, font-epoch
detection, and byte-identical stdout across two runs. Requires a
compiler built from these sources (see tests/test_ui_cache.py). System
fonts are optional: with fewer than two distinct fonts the fallback
phase is skipped and reported.

Python standard library only.
"""

import argparse
import json
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

PROBE = r'''module damage_probe.main
use std.rt (to_i32)

use std.io (println)
use std.env (args)
use std.fs (read_to_string)
use std.font (Font)
use std.image (Image, rgba)
use std.rt (to_u64, to_u32, to_u8, to_usize, to_f64, wrapping_add, wrapping_mul, heap_live_count)
use sweat_ui.app (UiApp)
use sweat_ui.cache_paint (ElementPaintCache)
use sweat_ui.color (Color, Theme)
use sweat_ui.damage (cacheable)
use sweat_ui.desktop_buffer (scale_scene)
use sweat_ui.element (Element, ElementStyle, ElementTree)
use sweat_ui.layout (Rect)
use sweat_ui.scene (Scene)
use sweat_ui.text (TextEngine)
use sweat_ui.widgets (UiContext, BTN_PRIMARY)

fn diff_bytes(a: Bytes, b: Bytes) -> USize {
  if a.len() != b.len() { return a.len() }
  var n = 0usize
  var i = 0usize
  while i < a.len() {
    if a.get(i).unwrap_or(0u8) != b.get(i).unwrap_or(0u8) { n += 1usize }
    i += 1usize
  }
  n
}

fn first_diff(a: Bytes, b: Bytes) -> USize {
  var i = 0usize
  while i < a.len() && i < b.len() {
    if a.get(i).unwrap_or(0u8) != b.get(i).unwrap_or(0u8) { return i }
    i += 1usize
  }
  a.len()
}

fn rnd(inout state: U64) -> U32 {
  state = wrapping_add(wrapping_mul(state, 6364136223846793005u64), 1442695040888963407u64)
  to_u32(state >> 33u32)
}

fn below(inout state: U64, n: U32) -> U32 {
  if n == 0u32 { return 0u32 }
  rnd(inout state) % n
}

fn pick_color(i: U32) -> Color {
  let idx = i % 10u32
  if idx == 0u32 { return Color.rgb(255u8, 64u8, 64u8) }
  if idx == 1u32 { return Color.rgb(64u8, 255u8, 64u8) }
  if idx == 2u32 { return Color.rgb(64u8, 128u8, 255u8) }
  if idx == 3u32 { return Color.rgba(255u8, 200u8, 64u8, 128u8) }
  if idx == 4u32 { return Color.rgba(200u8, 64u8, 255u8, 77u8) }
  if idx == 5u32 { return Color.rgba(64u8, 255u8, 220u8, 200u8) }
  if idx == 6u32 { return Color.rgb(240u8, 240u8, 240u8) }
  if idx == 7u32 { return Color.rgba(0u8, 0u8, 0u8, 180u8) }
  if idx == 8u32 { return Color.rgba(255u8, 255u8, 255u8, 0u8) }
  Color.rgb(128u8, 128u8, 255u8)
}

fn pick_labels(i: U32) -> String {
  let idx = i % 6u32
  if idx == 0u32 { return "HELLO WORLD" }
  if idx == 1u32 { return "A very long label that will ellipsize" }
  if idx == 2u32 { return "1234567890" }
  if idx == 3u32 { return "mixedCASE Text!" }
  if idx == 4u32 { return "" }
  "WwWwMmMmIiIi"
}

fn frac_of(inout st: U64) -> F64 {
  let f = below(inout st, 4u32)
  if f == 1u32 { return 0.25 }
  if f == 2u32 { return 0.5 }
  if f == 3u32 { return 0.75 }
  0.0
}

fn coord(inout st: U64, lo: I32, span: U32, aligned: Bool) -> F64 {
  if aligned { return to_f64(lo) + to_f64(below(inout st, span)) }
  to_f64(lo) + to_f64(below(inout st, span)) + frac_of(inout st)
}

fn size_of(inout st: U64) -> F64 {
  let s = below(inout st, 8u32)
  if s == 0u32 { return 0.0 }
  if s == 1u32 { return 1.0 }
  if s == 2u32 { return 2.0 }
  if s == 3u32 { return 5.0 }
  if s == 4u32 { return 17.0 }
  if s == 5u32 { return 40.0 }
  if s == 6u32 { return 90.0 }
  160.0
}

fn sprite_img() -> Image {
  var img = Image.new_rgba(8u32, 8u32, rgba(255u8, 128u8, 0u8, 255u8))
  img.set_pixel(2u32, 3u32, rgba(0u8, 255u8, 255u8, 255u8))
  img.set_pixel(5u32, 1u32, rgba(255u8, 0u8, 255u8, 128u8))
  img.set_pixel(7u32, 7u32, rgba(0u8, 0u8, 0u8, 255u8))
  img
}

fn build_random(step: USize) -> Scene {
  let group = to_u64(step / 7usize)
  let variant = step % 7usize
  var st = wrapping_add(987654321u64, wrapping_mul(group * 7919u64 + 11u64, 1442695040888963407u64))
  let aligned = below(inout st, 10u32) < 7u32
  var sc = Scene.new(256.0, 192.0)
  let n = 8u32 + below(inout st, 9u32)
  var i = 0u32
  while i < n {
    let zr = below(inout st, 6u32)
    if zr == 4u32 { sc.z_cursor = 3i32 }
    else if zr == 5u32 { sc.z_cursor = 0i32 - to_i32(below(inout st, 3u32)) }
    else if i == 0u32 { sc.z_cursor = 0i32 }
    var pushed = false
    if below(inout st, 4u32) == 0u32 {
      let cx = coord(inout st, -20i32, 180u32, aligned)
      let cy = coord(inout st, -20i32, 140u32, aligned)
      sc.push_clip(Rect.new(cx, cy, size_of(inout st) + 60.0, size_of(inout st) + 40.0))
      pushed = true
    }
    let b = Rect.new(coord(inout st, -24i32, 210u32, aligned), coord(inout st, -18i32, 160u32, aligned), size_of(inout st), size_of(inout st))
    let kind = below(inout st, 12u32)
    if kind < 4u32 {
      sc.push_quad(b, pick_color(below(inout st, 40u32)), to_f64(below(inout st, 18u32)) * 0.5, to_f64(below(inout st, 4u32)), pick_color(below(inout st, 40u32)))
    } else if kind < 6u32 {
      sc.push_gradient_quad(b, pick_color(below(inout st, 40u32)), pick_color(below(inout st, 40u32)), below(inout st, 2u32) == 0u32, to_f64(below(inout st, 24u32)) * 0.5, to_f64(below(inout st, 3u32)), pick_color(below(inout st, 40u32)))
    } else if kind < 8u32 {
      var blur = 0.0
      let bb = below(inout st, 4u32)
      if bb == 1u32 { blur = 2.5 }
      else if bb == 2u32 { blur = 6.0 }
      else if bb == 3u32 { blur = 12.0 }
      var oy = 0.0
      let ob = below(inout st, 4u32)
      if ob == 1u32 { oy = -5.0 }
      else if ob == 2u32 { oy = 3.5 }
      else if ob == 3u32 { oy = 9.0 }
      sc.push_shadow_quad(b, pick_color(below(inout st, 40u32)), to_f64(below(inout st, 16u32)), 0.0, Color.transparent(), pick_color(below(inout st, 40u32)), blur, oy)
    } else if kind < 10u32 {
      var sz = 14.0
      let sb = below(inout st, 5u32)
      if sb == 1u32 { sz = 9.0 }
      else if sb == 2u32 { sz = 11.5 }
      else if sb == 3u32 { sz = 20.0 }
      else if sb == 4u32 { sz = 27.25 }
      sc.push_text(b.x, b.y, pick_labels(below(inout st, 30u32)), pick_color(below(inout st, 40u32)), sz)
    } else if i == 0u32 {
      sc.push_sprite(b, sprite_img(), to_u8(below(inout st, 256u32)))
    } else {
      sc.push_text(b.x, b.y, pick_labels(below(inout st, 30u32)), pick_color(below(inout st, 40u32)), 14.0)
    }
    if pushed { sc.pop_clip() }
    i += 1u32
  }
  if variant >= 1usize && sc.quads.len() > 0usize {
    var q = sc.quads[0usize]
    q.fill = pick_color(to_u32(group) + 31u32)
    sc.quads[0usize] = q
  }
  if variant >= 2usize && sc.quads.len() > 1usize {
    var q = sc.quads[1usize]
    q.bounds = Rect.new(q.bounds.x + 3.0, q.bounds.y + 2.0, q.bounds.w, q.bounds.h)
    sc.quads[1usize] = q
  }
  if variant >= 3usize && sc.quads.len() > 2usize {
    var q = sc.quads[2usize]
    if q.has_gradient {
      q.has_gradient = false
    } else {
      q.has_gradient = true
      q.fill_end = pick_color(77u32)
      q.grad_horizontal = variant >= 5usize
    }
    q.shadow_blur = 7.5
    q.shadow_color = Color.rgba(0u8, 0u8, 0u8, 170u8)
    q.shadow_offset_y = 4.5
    sc.quads[2usize] = q
  }
  if variant >= 4usize && sc.texts.len() > 0usize {
    var t = sc.texts[0usize]
    t.text = pick_labels(to_u32(group) + 3u32)
    t.size_px = t.size_px + 2.5
    sc.texts[0usize] = t
  }
  if variant >= 5usize && sc.quads.len() > 3usize {
    let last = sc.quads.len() - 1usize
    var q = sc.quads[last]
    q.z_index = 9i32
    sc.quads[last] = q
  }
  sc
}

fn render_pair(inout cached: UiApp, inout refer: UiApp, ref scene: Scene, bg: Color, tag: String, step: USize, width: USize, inout failures: USize) io -> Unit {
  cached.gpu.clear(Color.from_hex(0xff0088u32))
  cached.gpu.render_cached(scene, bg)
  refer.gpu.render_scene(scene, bg)
  let pc = cached.gpu.to_image().pixels
  let pf = refer.gpu.to_image().pixels
  let d = diff_bytes(pc, pf)
  if d > 0usize {
    failures += 1usize
    let fd = first_diff(pc, pf)
    let pix = fd / 4usize
    println("MISMATCH tag={tag} step={step} diff={d} first_byte={fd} x={pix % width} y={pix / width}")
  }
}

fn mode_mutate(inout cached: UiApp, inout refer: UiApp, inout failures: USize) io -> Unit {
  let bg = Color.rgb(12u8, 14u8, 18u8)
  var bs = Scene.new(256.0, 192.0)
  bs.push_quad(Rect.new(8.0, 8.0, 220.0, 170.0), Color.rgb(40u8, 44u8, 52u8), 6.0, 1.0, Color.rgb(120u8, 130u8, 140u8))
  bs.push_gradient_quad(Rect.new(24.0, 20.0, 150.0, 80.0), Color.rgb(220u8, 40u8, 40u8), Color.rgb(40u8, 40u8, 220u8), true, 10.0, 2.0, Color.rgb(255u8, 255u8, 255u8))
  bs.push_shadow_quad(Rect.new(60.0, 60.0, 140.0, 90.0), Color.rgba(40u8, 200u8, 80u8, 190u8), 12.0, 0.0, Color.transparent(), Color.rgba(0u8, 0u8, 0u8, 180u8), 9.0, 6.0)
  bs.push_quad(Rect.new(90.0, 80.0, 120.0, 70.0), Color.rgba(255u8, 160u8, 0u8, 110u8), 0.0, 0.0, Color.transparent())
  bs.push_text(30.0, 150.0, "Mutation base label 12345", Color.rgb(255u8, 255u8, 255u8), 14.0)
  bs.push_text(150.0, 30.0, "TOP", Color.rgb(255u8, 255u8, 0u8), 20.0)
  render_pair(inout cached, inout refer, bs, bg, "mutate-base", 0usize, 256usize, inout failures)
  var step = 0usize
  while step < 28usize {
    if step == 1usize {
      var q = bs.quads[0usize]
      q.fill = Color.rgb(90u8, 20u8, 20u8)
      bs.quads[0usize] = q
    } else if step == 2usize {
      var q = bs.quads[1usize]
      q.bounds = Rect.new(37.0, 27.0, 150.0, 80.0)
      bs.quads[1usize] = q
    } else if step == 3usize {
      var q = bs.quads[1usize]
      q.bounds = Rect.new(37.5, 27.25, 149.5, 80.0)
      bs.quads[1usize] = q
    } else if step == 4usize {
      var q = bs.quads[1usize]
      q.bounds = Rect.new(50.0, 16.0, 130.0, 70.0)
      bs.quads[1usize] = q
    } else if step == 5usize {
      var q = bs.quads[2usize]
      q.shadow_blur = 0.0
      bs.quads[2usize] = q
    } else if step == 6usize {
      var q = bs.quads[2usize]
      q.shadow_blur = 9.5
      q.shadow_offset_y = -4.5
      bs.quads[2usize] = q
    } else if step == 7usize {
      var q = bs.quads[2usize]
      q.shadow_color = Color.rgba(0u8, 0u8, 0u8, 0u8)
      bs.quads[2usize] = q
    } else if step == 8usize {
      var q = bs.quads[1usize]
      q.shadow_color = Color.rgba(0u8, 0u8, 0u8, 180u8)
      q.shadow_blur = 9.0
      q.shadow_offset_y = 6.0
      q.has_gradient = false
      bs.quads[1usize] = q
    } else if step == 9usize {
      var q = bs.quads[1usize]
      q.has_gradient = true
      q.grad_horizontal = false
      q.fill_end = Color.rgb(0u8, 255u8, 200u8)
      bs.quads[1usize] = q
    } else if step == 10usize {
      var q = bs.quads[3usize]
      q.corner_radius = 17.5
      bs.quads[3usize] = q
    } else if step == 11usize {
      var q = bs.quads[0usize]
      q.border_width = 3.5
      q.border_color = Color.rgb(255u8, 255u8, 0u8)
      bs.quads[0usize] = q
    } else if step == 12usize {
      var t = bs.texts[0usize]
      t.text = "Changed label ZZZ 999"
      bs.texts[0usize] = t
    } else if step == 13usize {
      var t = bs.texts[0usize]
      t.x = 30.25
      t.size_px = 15.5
      t.color = Color.rgb(255u8, 128u8, 128u8)
      bs.texts[0usize] = t
    } else if step == 14usize {
      var t = bs.texts[1usize]
      t.z_index = -1i32
      bs.texts[1usize] = t
    } else if step == 15usize {
      var q = bs.quads[3usize]
      q.z_index = -2i32
      bs.quads[3usize] = q
    } else if step == 16usize {
      var q = bs.quads[3usize]
      q.z_index = 7i32
      bs.quads[3usize] = q
    } else if step == 17usize {
      bs.push_quad(Rect.new(180.0, 140.0, 60.0, 40.0), Color.rgb(0u8, 220u8, 255u8), 3.0, 0.0, Color.transparent())
      bs.push_text(186.0, 146.0, "NEW", Color.rgb(0u8, 0u8, 0u8), 12.0)
    } else if step == 18usize {
      bs.push_sprite(Rect.new(16.0, 120.0, 64.0, 48.0), sprite_img(), 200u8)
    } else if step == 19usize {
      bs.sprites.truncate(0usize)
      bs.draws.truncate(bs.draws.len() - 1usize)
    } else if step == 20usize {
      bs.quads.truncate(bs.quads.len() - 1usize)
      bs.texts.truncate(bs.texts.len() - 1usize)
      bs.draws.truncate(bs.draws.len() - 2usize)
    } else if step == 21usize {
      let d0 = bs.draws[0usize]
      bs.draws[0usize] = bs.draws[1usize]
      bs.draws[1usize] = d0
    } else if step == 22usize {
      let d0 = bs.draws[0usize]
      bs.draws[0usize] = bs.draws[1usize]
      bs.draws[1usize] = d0
    } else if step == 23usize {
      var d = bs.draws[2usize]
      d.z_index = 4i32
      bs.draws[2usize] = d
    } else if step == 24usize {
      var q = bs.quads[0usize]
      q.bounds = Rect.new(-20.0, -10.0, 120.0, 70.0)
      bs.quads[0usize] = q
    } else if step == 25usize {
      var q = bs.quads[0usize]
      q.bounds = Rect.new(5.0, 5.0, 1.0, 1.0)
      bs.quads[0usize] = q
    } else if step == 26usize {
      var q = bs.quads[0usize]
      q.bounds = Rect.new(5.0, 5.0, 0.0, 0.0)
      bs.quads[0usize] = q
    } else if step == 27usize {
      var q = bs.quads[0usize]
      q.bounds = Rect.new(8.0, 8.0, 220.0, 170.0)
      q.fill = Color.rgb(40u8, 44u8, 52u8)
      bs.quads[0usize] = q
      var t = bs.texts[1usize]
      t.z_index = 0i32
      bs.texts[1usize] = t
      var q3 = bs.quads[3usize]
      q3.z_index = 0i32
      bs.quads[3usize] = q3
    }
    let use_bg = if step == 13usize { Color.rgba(60u8, 20u8, 20u8, 160u8) } else { bg }
    render_pair(inout cached, inout refer, bs, use_bg, "mutate", step, 256usize, inout failures)
    step += 1usize
  }
}

fn mode_random(inout cached: UiApp, inout refer: UiApp, font_b: Option[Font], inout failures: USize) io -> Unit {
  var n_cacheable = 0usize
  var step = 0usize
  while step < 210usize {
    if step == 100usize || step == 118usize {
      match font_b {
        .some(f) {
          cached.gpu.set_font(f)
          refer.gpu.set_font(f)
        }
        .none {}
      }
    }
    if step == 70usize {
      cached.gpu.resize(128i32, 96i32)
      refer.gpu.resize(128i32, 96i32)
    }
    if step == 96usize {
      cached.gpu.resize(256i32, 192i32)
      refer.gpu.resize(256i32, 192i32)
    }
    let sc = build_random(step)
    if cacheable(sc) { n_cacheable += 1usize }
    let bg = pick_color(to_u32((step / 7usize) % 7usize))
    render_pair(inout cached, inout refer, sc, bg, "random", step, to_usize(cached.gpu.width), inout failures)
    step += 1usize
  }
  println("RANDOM cacheable_scenes={n_cacheable}/210")
}

fn actions_eq(a: List[U32], b: List[U32]) -> Bool {
  if a.len() != b.len() { return false }
  var i = 0usize
  while i < a.len() {
    if a[i] != b[i] { return false }
    i += 1usize
  }
  true
}

fn draw_both(inout full: UiApp, inout cached: UiApp, inout tree: ElementTree, tag: String, step: USize, inout failures: USize) io -> Unit {
  tree.draw(inout full.ctx, full.ctx.text)
  let af = tree.actions
  cached.draw_tree(inout tree)
  if !actions_eq(af, tree.actions) {
    failures += 1usize
    println("MISMATCH tag={tag}-actions step={step} full_n={af.len()} cached_n={tree.actions.len()}")
  }
}

fn make_e2e_tree() -> ElementTree {
  var tree = ElementTree.new()
  let bg1 = ElementStyle.new(Color.rgb(47u8, 129u8, 247u8), Color.rgb(255u8, 255u8, 255u8))
  let bg2 = ElementStyle.new(Color.rgb(248u8, 81u8, 73u8), Color.rgb(20u8, 20u8, 20u8))
  let bg3 = ElementStyle.new(Color.rgba(63u8, 185u8, 80u8, 170u8), Color.rgb(255u8, 255u8, 255u8))
  let p1 = tree.push(Element.new(1u32, "button", Rect.new(12.0, 12.0, 130.0, 36.0), bg1).text("RUN BUILD").on_click(101u32))
  assert p1
  let p2 = tree.push(Element.new(2u32, "label", Rect.new(12.0, 56.0, 190.0, 30.0), bg2).text("A very long label that must ellipsize nicely"))
  assert p2
  let p3 = tree.push(Element.new(3u32, "button", Rect.new(150.0, 12.0, 130.0, 36.0), bg3).text("INSPECT").on_click(103u32))
  assert p3
  var dis = Element.new(4u32, "button", Rect.new(150.0, 56.0, 130.0, 30.0), bg2).text("ABORT").on_click(104u32)
  dis.disabled = true
  let p4 = tree.push(dis)
  assert p4
  let p5 = tree.push(Element.new(5u32, "button", Rect.new(12.0, 94.0, 90.0, 28.0), bg3).text("SMALL").on_click(105u32))
  assert p5
  tree
}

fn mutate_e2e(inout tree: ElementTree, step: USize) -> Unit {
  let phase = step / 4usize
  if step == 6usize || step == 14usize || step == 22usize || step == 30usize {
    var nd = tree.nodes[0usize]
    nd.bounds = Rect.new(12.0 + to_f64(step), 12.0, 130.0, 36.0)
    tree.nodes[0usize] = nd
  }
  if step == 8usize {
    var nd = tree.nodes[1usize]
    nd.label = "Short"
    tree.nodes[1usize] = nd
  }
  if step == 12usize {
    var nd = tree.nodes[1usize]
    nd.label = "A different very long label that must ellipsize nicely"
    nd.style.background = Color.rgba(210u8, 153u8, 34u8, 150u8)
    nd.style.radius = 11.5
    nd.style.border_width = 2.5
    nd.style.border = Color.rgb(255u8, 255u8, 255u8)
    nd.style.font_size = 16.5
    tree.nodes[1usize] = nd
  }
  if step == 16usize {
    tree.nodes[2usize] = tree.nodes[2usize].with_clip(Rect.new(150.0, 12.0, 60.0, 36.0))
    tree.nodes[3usize] = tree.nodes[3usize].with_scale(2.5)
  }
  if step == 19usize {
    tree.nodes[2usize] = tree.nodes[2usize].with_clip(Rect.new(150.0, 12.0, 0.5, 36.0))
  }
  if step == 20usize {
    tree.nodes[2usize] = tree.nodes[2usize].with_clip(Rect.zero())
    var nd = tree.nodes[4usize]
    nd.disabled = true
    tree.nodes[4usize] = nd
  }
  if step == 23usize {
    var nd = tree.nodes[2usize]
    nd.has_clip = false
    nd.clip = Rect.zero()
    tree.nodes[2usize] = nd
    var nd5 = tree.nodes[4usize]
    nd5.disabled = false
    tree.nodes[4usize] = nd5
  }
  if step == 26usize {
    var rev = ElementTree.new()
    let rev_tree = tree
    var i = rev_tree.nodes.len()
    while i > 0usize {
      i -= 1usize
      let pushed = rev.push(rev_tree.nodes[i])
      assert pushed
    }
    tree.nodes = rev.nodes
  }
  if step == 27usize {
    var nd = tree.nodes[0usize]
    nd.bounds = Rect.new(-14.0, 100.0, 150.0, 34.0)
    tree.nodes[0usize] = nd
  }
  if step == 33usize {
    var nd = tree.nodes[0usize]
    nd.bounds = Rect.new(12.5, 12.75, 130.25, 36.5)
    tree.nodes[0usize] = nd
  }
  if step == 38usize {
    var nd = tree.nodes[0usize]
    nd.bounds = Rect.new(12.0, 12.0, 130.0, 36.0)
    tree.nodes[0usize] = nd
  }
  if phase == 9usize {
    var nd = tree.nodes[0usize]
    nd.label = "Phase nine label with quite a lot of text in it"
    tree.nodes[0usize] = nd
  }
}

fn mode_e2e(font_a: Option[Font], font_b: Option[Font], inout failures: USize) io -> Unit {
  var full = UiApp.headless("e2e-full", 320i32, 200i32, Theme.dark())
  var cached = UiApp.headless("e2e-cached", 320i32, 200i32, Theme.dark())
  cached.set_frame_cache(true)
  var eng_f = TextEngine.new()
  var eng_c = TextEngine.new()
  match font_a {
    .some(f) {
      eng_f = TextEngine.with_font(f)
      eng_c = TextEngine.with_font(f)
      full.gpu.set_font(f)
      cached.gpu.set_font(f)
    }
    .none {}
  }
  full.ctx.text = eng_f
  cached.ctx.text = eng_c
  var tree = make_e2e_tree()
  var step = 0usize
  while step < 40usize {
    mutate_e2e(inout tree, step)
    if step == 24usize {
      match font_b {
        .some(f) {
          full.ctx.text = TextEngine.with_font(f)
          cached.ctx.text = TextEngine.with_font(f)
          full.gpu.set_font(f)
          cached.gpu.set_font(f)
        }
        .none {}
      }
    }
    if step == 28usize {
      match font_a {
        .some(f) {
          full.ctx.text = TextEngine.with_font(f)
          cached.ctx.text = TextEngine.with_font(f)
          full.gpu.set_font(f)
          cached.gpu.set_font(f)
        }
        .none {}
      }
    }
    if step == 30usize { cached.set_frame_cache(false) }
    if step == 34usize { cached.set_frame_cache(true) }
    if step == 32usize {
      assert full.resize(352i32, 220i32)
      assert cached.resize(352i32, 220i32)
    }
    if step == 37usize {
      assert full.resize(320i32, 200i32)
      assert cached.resize(320i32, 200i32)
    }
    full.begin_frame()
    cached.begin_frame()
    var focus_id = if step % 5usize == 0usize { 0u32 } else if step % 5usize == 1usize { 1u32 } else if step % 5usize == 2usize { 3u32 } else if step % 5usize == 3usize { 5u32 } else { 4u32 }
    if step >= 38usize { focus_id = 5u32 }
    full.ctx.input.focused_id = focus_id
    cached.ctx.input.focused_id = focus_id
    let hover_id = if step >= 6usize { 3u32 } else { 0u32 }
    full.ctx.input.hovered_id = hover_id
    cached.ctx.input.hovered_id = hover_id
    full.ctx.input.active_id = if step == 9usize { 1u32 } else { 0u32 }
    cached.ctx.input.active_id = if step == 9usize { 1u32 } else { 0u32 }
    draw_both(inout full, inout cached, inout tree, "e2e", step, inout failures)
    let panel = Rect.new(8.0, 6.0, 300.0, 150.0)
    full.ctx.draw_card(panel, "")
    cached.ctx.draw_card(panel, "")
    let bx = if step == 10usize { 21.5 } else { 18.0 }
    let bb = Rect.new(bx, 120.0, 110.0, 40.0)
    let cf = full.ctx.draw_button(19u32, bb, "Edit", BTN_PRIMARY)
    let cc = cached.ctx.draw_button(19u32, bb, "Edit", BTN_PRIMARY)
    if cf != cc {
      failures += 1usize
      println("MISMATCH tag=e2e-button step={step}")
    }
    full.ctx.draw_badge(panel, "New", full.ctx.theme.accent)
    cached.ctx.draw_badge(panel, "New", cached.ctx.theme.accent)
    if step % 6usize == 5usize {
      let n0 = tree.nodes[0usize]
      let cx = n0.bounds.x + 20.0
      let cy = n0.bounds.y + 16.0
      let _d1 = full.ctx.input.on_mouse_down(cx, cy)
      let _u1 = full.ctx.input.on_mouse_up(cx, cy)
      let _d2 = cached.ctx.input.on_mouse_down(cx, cy)
      let _u2 = cached.ctx.input.on_mouse_up(cx, cy)
      draw_both(inout full, inout cached, inout tree, "e2e-click", step, inout failures)
    }
    if step % 17usize == 9usize {
      full.ctx.input.end_frame()
      cached.ctx.input.end_frame()
      let _k1 = full.ctx.input.on_key(13u32, 0u32)
      let _k2 = cached.ctx.input.on_key(13u32, 0u32)
      draw_both(inout full, inout cached, inout tree, "e2e-enter", step, inout failures)
    }
    let probes = [20.0, 60.0, 120.0, 200.0, 280.0]
    var pi = 0usize
    while pi < probes.len() {
      let hf = full.ctx.input.hit_test(probes[pi], 24.0)
      let hc = cached.ctx.input.hit_test(probes[pi], 24.0)
      if hf != hc {
        failures += 1usize
        println("MISMATCH tag=e2e-hit step={step} x={probes[pi]} full={hf} cached={hc}")
      }
      pi += 1usize
    }
    let okf = full.end_frame()
    let okc = cached.end_frame()
    if !okf || !okc {
      failures += 1usize
      println("MISMATCH tag=e2e-endframe step={step} okf={okf} okc={okc}")
    }
    let pc = cached.gpu.to_image().pixels
    let pf = full.gpu.to_image().pixels
    let d = diff_bytes(pc, pf)
    if d > 0usize {
      failures += 1usize
      let fd = first_diff(pc, pf)
      let pix = fd / 4usize
      let wdt = to_usize(full.width)
      println("MISMATCH tag=e2e step={step} diff={d} x={pix % wdt} y={pix / wdt}")
    }
    step += 1usize
  }
  println("E2E counters reused={cached.gpu.frames_reused} partial={cached.gpu.frames_partial} rendered={cached.gpu.frames_rendered}")
  cached.close()
  full.close()
}

fn paint_fonts_with(font_a: Font, font_b: Font, inout failures: USize) io -> Unit {
  var cached = UiApp.headless("pf-cached", 320i32, 200i32, Theme.dark())
  var refer = UiApp.headless("pf-refer", 320i32, 200i32, Theme.dark())
  cached.gpu.set_font(font_a)
  refer.gpu.set_font(font_a)
  // Calibrate a width where sans vs serif ellipsis differ.
  var e_sans = TextEngine.with_font(font_a)
  var e_serif = TextEngine.with_font(font_b)
  let label = "A very long label that must ellipsize nicely"
  var calib_w = 0.0
  var w = 40.0
  while w <= 280.0 {
    if e_sans.ellipsis(label, 14.0, w) != e_serif.ellipsis(label, 14.0, w) { calib_w = w; break }
    w += 4.0
  }
  println("FONT_CALIB found={calib_w > 0.0}")
  if calib_w == 0.0 {
    return
  }
  var tree = ElementTree.new()
  let st1 = ElementStyle.new(Color.rgb(47u8, 129u8, 247u8), Color.rgb(255u8, 255u8, 255u8))
  let p1 = tree.push(Element.new(1u32, "button", Rect.new(12.0, 12.0, calib_w + 16.0, 36.0), st1).text(label).on_click(101u32))
  assert p1
  let p2 = tree.push(Element.new(2u32, "button", Rect.new(12.0, 56.0, 140.0, 36.0), st1).text("SECOND").on_click(102u32))
  assert p2
  var cache = ElementPaintCache.new()
  var ctx_c = UiContext.new(320.0, 200.0, Theme.dark())
  var ctx_f = UiContext.new(320.0, 200.0, Theme.dark())
  let bg = Color.rgb(12u8, 14u8, 18u8)
  // Phase 1: engine with fallbacks=[sans] (no primary), warm twice.
  var eng = TextEngine.new()
  eng.add_fallback(font_a)
  var phase = 0usize
  while phase < 2usize {
    ctx_c.begin_frame(320.0, 200.0)
    cache.draw(inout tree, inout ctx_c, eng)
    ctx_f.begin_frame(320.0, 200.0)
    tree.draw(inout ctx_f, eng)
    let sc = ctx_c.scene
    render_pair(inout cached, inout refer, sc, bg, "pf-warm-cachedscene", phase, 320usize, inout failures)
    let sf = ctx_f.scene
    refer.gpu.render_scene(sf, bg)
    let pf = refer.gpu.to_image().pixels
    cached.gpu.clear(Color.from_hex(0xff0088u32))
    cached.gpu.render_cached(sc, bg)
    let pc = cached.gpu.to_image().pixels
    if diff_bytes(pc, pf) > 0usize {
      failures += 1usize
      println("MISMATCH tag=pf-scene-parity phase={phase} diff={diff_bytes(pc, pf)}")
    }
    phase += 1usize
  }
  println("PF warm hits={cache.hits} misses={cache.misses} epoch={cache.epoch}")
  // Phase 2: in-place element replacement fallbacks[0] sans -> serif on a
  // struct copy sharing the list; last_text must NOT see it (COW detach).
  var eng2 = eng
  eng2.fallbacks[0usize] = font_b
  let epoch_before = cache.epoch
  let hits_before = cache.hits
  ctx_c.begin_frame(320.0, 200.0)
  cache.draw(inout tree, inout ctx_c, eng2)
  ctx_f.begin_frame(320.0, 200.0)
  tree.draw(inout ctx_f, eng2)
  println("PF replacefb epoch_delta={cache.epoch - epoch_before} hits_delta={cache.hits - hits_before} misses={cache.misses}")
  refer.gpu.render_scene(ctx_f.scene, bg)
  let pf2 = refer.gpu.to_image().pixels
  cached.gpu.clear(Color.from_hex(0xff0088u32))
  cached.gpu.render_cached(ctx_c.scene, bg)
  let pc2 = cached.gpu.to_image().pixels
  if diff_bytes(pc2, pf2) > 0usize {
    failures += 1usize
    println("MISMATCH tag=pf-replacefb diff={diff_bytes(pc2, pf2)}")
  }
  // Phase 3: in-place append via add_fallback on a shared copy; the cache
  // must detect the new fallback count even if pixels end up identical.
  var eng3 = eng2
  eng3.add_fallback(font_a)
  let epoch3 = cache.epoch
  ctx_c.begin_frame(320.0, 200.0)
  cache.draw(inout tree, inout ctx_c, eng3)
  println("PF appendfb epoch_delta={cache.epoch - epoch3} misses={cache.misses}")
  ctx_f.begin_frame(320.0, 200.0)
  tree.draw(inout ctx_f, eng3)
  refer.gpu.render_scene(ctx_f.scene, bg)
  let pf3 = refer.gpu.to_image().pixels
  cached.gpu.clear(Color.from_hex(0xff0088u32))
  cached.gpu.render_cached(ctx_c.scene, bg)
  let pc3 = cached.gpu.to_image().pixels
  if diff_bytes(pc3, pf3) > 0usize {
    failures += 1usize
    println("MISMATCH tag=pf-appendfb diff={diff_bytes(pc3, pf3)}")
  }
  // Phase 4: in-place truncate fallbacks on a shared copy.
  var eng4 = eng3
  eng4.fallbacks.truncate(1usize)
  let epoch4 = cache.epoch
  ctx_c.begin_frame(320.0, 200.0)
  cache.draw(inout tree, inout ctx_c, eng4)
  println("PF truncfb epoch_delta={cache.epoch - epoch4} misses={cache.misses}")
  ctx_f.begin_frame(320.0, 200.0)
  tree.draw(inout ctx_f, eng4)
  refer.gpu.render_scene(ctx_f.scene, bg)
  let pf4 = refer.gpu.to_image().pixels
  cached.gpu.clear(Color.from_hex(0xff0088u32))
  cached.gpu.render_cached(ctx_c.scene, bg)
  let pc4 = cached.gpu.to_image().pixels
  if diff_bytes(pc4, pf4) > 0usize {
    failures += 1usize
    println("MISMATCH tag=pf-truncfb diff={diff_bytes(pc4, pf4)}")
  }
  cached.close()
  refer.close()
}

fn mode_paint_fonts(opt_a: Option[Font], opt_b: Option[Font], inout failures: USize) io -> Unit {
  match opt_a {
    .some(fa) {
      match opt_b {
        .some(fb) { paint_fonts_with(fa, fb, inout failures) }
        .none { println("FONT_PHASE_SKIP") }
      }
    }
    .none { println("FONT_PHASE_SKIP") }
  }
}

fn mode_big(inout cached: UiApp, inout refer: UiApp, inout failures: USize) io -> Unit {
  var bs = Scene.new(256.0, 192.0)
  var i = 0u32
  while i < 4200u32 {
    bs.push_quad(Rect.new(to_f64(i % 64u32) * 4.0, to_f64((i / 64u32) % 48u32) * 4.0, 3.0, 3.0), pick_color(i), 0.0, 0.0, Color.transparent())
    i += 1u32
  }
  let bg = Color.rgb(16u8, 16u8, 20u8)
  render_pair(inout cached, inout refer, bs, bg, "big", 0usize, 256usize, inout failures)
  render_pair(inout cached, inout refer, bs, bg, "big", 1usize, 256usize, inout failures)
  var sm = Scene.new(256.0, 192.0)
  sm.push_quad(Rect.new(20.0, 20.0, 100.0, 60.0), Color.rgb(200u8, 30u8, 30u8), 4.0, 0.0, Color.transparent())
  sm.push_text(26.0, 26.0, "after big", Color.rgb(255u8, 255u8, 255u8), 14.0)
  render_pair(inout cached, inout refer, sm, bg, "big-after", 0usize, 256usize, inout failures)
  render_pair(inout cached, inout refer, sm, bg, "big-after", 1usize, 256usize, inout failures)
  var q = sm.quads[0usize]
  q.fill = Color.rgb(30u8, 30u8, 220u8)
  sm.quads[0usize] = q
  render_pair(inout cached, inout refer, sm, bg, "big-after", 2usize, 256usize, inout failures)
}

fn mode_big_tree(inout failures: USize) io -> Unit {
  var full = UiApp.headless("bt-full", 320i32, 200i32, Theme.dark())
  var cached = UiApp.headless("bt-cached", 320i32, 200i32, Theme.dark())
  cached.set_frame_cache(true)
  var tree = ElementTree.new()
  let st = ElementStyle.new(Color.rgb(80u8, 90u8, 160u8), Color.rgb(255u8, 255u8, 255u8))
  var i = 0u32
  while i < 2100u32 {
    let el = Element.new(i + 1u32, "cell", Rect.new(to_f64(i % 45u32) * 7.0, to_f64((i / 45u32) % 40u32) * 4.0, 6.0, 3.0), st).text("X").on_click(5000u32 + i)
    let pushed = tree.push(el)
    assert pushed
    i += 1u32
  }
  let bg_expect = 3usize
  var f = 0usize
  while f < bg_expect {
    if f == 2usize { tree.nodes.truncate(10usize) }
    full.begin_frame()
    cached.begin_frame()
    draw_both(inout full, inout cached, inout tree, "bigtree", f, inout failures)
    let okf = full.end_frame()
    let okc = cached.end_frame()
    if !okf || !okc {
      failures += 1usize
      println("MISMATCH tag=bigtree-endframe step={f}")
    }
    let pc = cached.gpu.to_image().pixels
    let pf = full.gpu.to_image().pixels
    if diff_bytes(pc, pf) > 0usize {
      failures += 1usize
      println("MISMATCH tag=bigtree step={f} diff={diff_bytes(pc, pf)}")
    }
    f += 1usize
  }
  cached.close()
  full.close()
}

fn mode_scaled(font_a: Option[Font], inout failures: USize) io -> Unit {
  var cached = UiApp.headless("scaled-cached", 512i32, 384i32, Theme.dark())
  var refer = UiApp.headless("scaled-refer", 512i32, 384i32, Theme.dark())
  match font_a {
    .some(f) {
      cached.gpu.set_font(f)
      refer.gpu.set_font(f)
    }
    .none {}
  }
  var logical = Scene.new(256.0, 192.0)
  logical.push_quad(Rect.new(8.0, 8.0, 220.0, 170.0), Color.rgb(40u8, 44u8, 52u8), 6.0, 1.0, Color.rgb(120u8, 130u8, 140u8))
  logical.push_gradient_quad(Rect.new(24.0, 20.0, 150.0, 80.0), Color.rgb(220u8, 40u8, 40u8), Color.rgb(40u8, 40u8, 220u8), true, 10.0, 2.0, Color.rgb(255u8, 255u8, 255u8))
  logical.push_shadow_quad(Rect.new(60.0, 60.0, 140.0, 90.0), Color.rgba(40u8, 200u8, 80u8, 190u8), 12.0, 0.0, Color.transparent(), Color.rgba(0u8, 0u8, 0u8, 180u8), 9.0, 6.0)
  logical.push_text(30.0, 150.0, "Scaled scene label 456", Color.rgb(255u8, 255u8, 255u8), 14.0)
  let bg = Color.rgb(12u8, 14u8, 18u8)
  let factors = [2.0, 3.0, 1.5, 2.0, 2.0]
  var idx = 0usize
  while idx < factors.len() {
    if idx == 4usize {
      var q = logical.quads[0usize]
      q.fill = Color.rgb(20u8, 90u8, 90u8)
      logical.quads[0usize] = q
    }
    let scaled = scale_scene(logical, factors[idx])
    render_pair(inout cached, inout refer, scaled, bg, "scaled", idx, 512usize, inout failures)
    idx += 1usize
  }
  println("SCALED reused={cached.gpu.frames_reused} partial={cached.gpu.frames_partial}")
  cached.close()
  refer.close()
}

fn load_font(path: String) io -> Font {
  let raw = read_to_string(path) else panic("font read failed")
  Font.from_bytes(Bytes.from_string(raw)) else panic("font parse failed")
}

fn main() io -> Unit {
  let argv = args()
  var font_a: Option[Font] = Option.none
  var font_b: Option[Font] = Option.none
  if argv.len() > 1usize { font_a = Option.some(load_font(argv[1usize])) }
  if argv.len() > 2usize { font_b = Option.some(load_font(argv[2usize])) }
  var failures = 0usize
  var cached = UiApp.headless("cached", 256i32, 192i32, Theme.dark())
  var refer = UiApp.headless("refer", 256i32, 192i32, Theme.dark())
  match font_a {
    .some(f) {
      cached.gpu.set_font(f)
      refer.gpu.set_font(f)
    }
    .none {}
  }
  mode_mutate(inout cached, inout refer, inout failures)
  println("AFTER_MUTATE failures={failures} reused={cached.gpu.frames_reused} partial={cached.gpu.frames_partial} rendered={cached.gpu.frames_rendered}")
  match font_a {
    .some(f) {
      cached.gpu.set_font(f)
      refer.gpu.set_font(f)
    }
    .none {}
  }
  mode_random(inout cached, inout refer, font_b, inout failures)
  println("AFTER_RANDOM failures={failures} reused={cached.gpu.frames_reused} partial={cached.gpu.frames_partial} rendered={cached.gpu.frames_rendered}")
  // Memory reuse: identical frames must not grow retained heap.
  var sm = Scene.new(256.0, 192.0)
  sm.push_quad(Rect.new(10.0, 10.0, 200.0, 150.0), Color.rgb(50u8, 60u8, 80u8), 8.0, 2.0, Color.rgb(200u8, 200u8, 200u8))
  sm.push_gradient_quad(Rect.new(30.0, 30.0, 140.0, 90.0), Color.rgb(220u8, 40u8, 40u8), Color.rgb(40u8, 40u8, 220u8), false, 10.0, 0.0, Color.transparent())
  sm.push_shadow_quad(Rect.new(80.0, 80.0, 120.0, 80.0), Color.rgba(40u8, 200u8, 80u8, 190u8), 12.0, 0.0, Color.transparent(), Color.rgba(0u8, 0u8, 0u8, 180u8), 9.0, 6.0)
  sm.push_text(36.0, 140.0, "Memory reuse identical frames", Color.rgb(255u8, 255u8, 255u8), 14.0)
  let bgm = Color.rgb(20u8, 22u8, 26u8)
  var warm = 0usize
  while warm < 3usize {
    cached.gpu.render_cached(sm, bgm)
    warm += 1usize
  }
  let live0 = heap_live_count()
  let reused0 = cached.gpu.frames_reused
  var mi = 0usize
  while mi < 60usize {
    cached.gpu.clear(Color.from_hex(0xff0088u32))
    cached.gpu.render_cached(sm, bgm)
    mi += 1usize
  }
  let live1 = heap_live_count()
  println("MEM live0={live0} live1={live1} reused_delta={cached.gpu.frames_reused - reused0}")
  mode_big(inout cached, inout refer, inout failures)
  mode_big_tree(inout failures)
  mode_scaled(font_a, inout failures)
  mode_paint_fonts(font_a, font_b, inout failures)
  mode_e2e(font_a, font_b, inout failures)
  cached.close()
  refer.close()
  println("SUMMARY failures={failures}")
  if failures > 0usize { println("DAMAGE_PROBE_FAILED") } else { println("DAMAGE_PROBE_OK") }
}
'''

FONT_PAIRS = [
    ("/usr/share/fonts/noto/NotoSans-Regular.ttf", "/usr/share/fonts/noto/NotoSerif-Regular.ttf"),
    ("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf", "/usr/share/fonts/truetype/dejavu/DejaVuSerif.ttf"),
    ("/usr/share/fonts/TTF/DejaVuSans.ttf", "/usr/share/fonts/TTF/DejaVuSerif.ttf"),
    ("/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf",
     "/usr/share/fonts/truetype/liberation/LiberationSerif-Regular.ttf"),
]
FONT_SINGLES = [p for pair in FONT_PAIRS for p in pair]


def run(command, cwd=ROOT, timeout=300):
    result = subprocess.run(
        [str(x) for x in command], cwd=cwd, capture_output=True,
        text=True, timeout=timeout,
    )
    assert result.returncode == 0, (
        f"command {command} exited {result.returncode}\n{result.stdout}\n{result.stderr}")
    return result.stdout + result.stderr


def find_fonts():
    for first, second in FONT_PAIRS:
        if Path(first).is_file() and Path(second).is_file():
            return [first, second]
    for candidate in FONT_SINGLES:
        if Path(candidate).is_file():
            return [candidate]
    return []


def int_field(pattern, out, name):
    match = re.search(pattern, out)
    assert match, f"missing {name} in probe output:\n{out}"
    return match


def check_output(out, fonts):
    assert "DAMAGE_PROBE_OK" in out, out
    assert "DAMAGE_PROBE_FAILED" not in out, out
    assert "MISMATCH" not in out, out
    mutate = int_field(r"AFTER_MUTATE failures=(\d+) reused=(\d+) partial=(\d+)", out, "mutate line")
    assert mutate.group(1) == "0", out
    assert int(mutate.group(2)) >= 1, f"mutate reuse not exercised: {out}"
    assert int(mutate.group(3)) >= 5, f"mutate partial not exercised: {out}"
    cacheable = int_field(r"RANDOM cacheable_scenes=(\d+)/210", out, "random line")
    assert int(cacheable.group(1)) >= 80, f"too few cacheable random scenes: {out}"
    random_after = int_field(r"AFTER_RANDOM failures=(\d+) reused=(\d+) partial=(\d+)", out, "random line")
    assert random_after.group(1) == "0", out
    assert int(random_after.group(2)) >= 20, f"random reuse not exercised: {out}"
    assert int(random_after.group(3)) >= 20, f"random partial not exercised: {out}"
    mem = int_field(r"MEM live0=(\d+) live1=(\d+) reused_delta=(\d+)", out, "memory line")
    assert int(mem.group(3)) >= 50, f"identical frames not reused: {out}"
    assert int(mem.group(2)) <= int(mem.group(1)) + 2, f"retained heap grew across reused frames: {out}"
    e2e = int_field(r"E2E counters reused=(\d+) partial=(\d+)", out, "e2e line")
    assert int(e2e.group(1)) >= 1, f"e2e reuse not exercised: {out}"
    assert int(e2e.group(2)) >= 5, f"e2e partial not exercised: {out}"
    summary = int_field(r"SUMMARY failures=(\d+)", out, "summary line")
    assert summary.group(1) == "0", out
    if len(fonts) >= 2:
        assert "FONT_CALIB found=true" in out, out
        for phase in ("replacefb", "appendfb", "truncfb"):
            delta = int_field(rf"PF {phase} epoch_delta=(\d+)", out, f"{phase} line")
            assert delta.group(1) == "1", f"fallback {phase} not detected by paint cache: {out}"
        print("damage probe passed (fallback-identity phase exercised)")
    else:
        assert "FONT_PHASE_SKIP" in out, out
        print("damage probe passed (fewer than two system fonts; fallback phase skipped)")


def damage_probe(compiler, scratch, aarch64):
    package = scratch / "damage-probe"
    (package / "src").mkdir(parents=True, exist_ok=True)
    (package / "sweat.json").write_text(json.dumps({
        "name": "damage_probe", "src": "src",
        "dependencies": {"sweat_ui": {"path": str(ROOT / "packages" / "sweat-ui")}},
        "lints": {"unsafe": "forbid", "unused_must_use": "deny"},
    }))
    (package / "src" / "main.swt").write_text(PROBE)
    fonts = find_fonts()
    binary = scratch / "damage-probe-bin"
    run([compiler, "build", package, "--no-cache", "-o", binary], timeout=600)
    out = run([binary, *fonts], timeout=180)
    again = run([binary, *fonts], timeout=180)
    assert again == out, "damage probe is not deterministic"
    check_output(out, fonts)
    if aarch64:
        qemu = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")
        if qemu and os.uname().machine == "x86_64":
            arm = scratch / "damage-probe-aarch64"
            run([compiler, "build", package, "--no-cache", "--release", "--strip",
                 "--target", "aarch64-linux", "-o", arm], timeout=600)
            arm_out = run([qemu, arm, *fonts], timeout=600)
            check_output(arm_out, fonts)
            print("damage probe passed (aarch64 under qemu)")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--compiler", type=Path, default=ROOT / "build" / "sweat-stage2")
    parser.add_argument("--no-aarch64", action="store_true", help="skip the optional qemu aarch64 run")
    args = parser.parse_args()
    compiler = args.compiler.resolve()
    assert compiler.is_file(), f"compiler not found: {compiler}"
    with tempfile.TemporaryDirectory(prefix="sweat-ui-damage-") as tmp:
        damage_probe(compiler, Path(tmp), aarch64=not args.no_aarch64)
    print("SWEAT_UI_DAMAGE_TESTS_OK")


if __name__ == "__main__":
    main()
