#!/usr/bin/env python3
"""Round 3-B Core Packages Correctness, Leak-Check & A/B Performance Suite.

Tests and benchmarks `packages/dataframe`, `packages/sweat-ui`, and
`packages/sweat-vcs` against the `git archive HEAD` baseline:

- `dataframe`: 50k-row CSV parse, multi-filter, group_by + aggregate, 50k x 5k
  hash join, columnar sum/dot, and Arrow/Parquet round-trip.
- `sweat-ui`: 10k-node reconcile_tree + paint_damage, 10k-node layout + fresh
  LayoutCache pass, 2k-primitive scene + damage pass, and 1080p (1920x1080)
  software rasterizer (cpu-ref + VROOOM 1T/4T cold & cached).
- `sweat-vcs`: pack/FastCDC + Git delta/packfile round-trip, 500-file repo
  status/commit/checkout workflow, and 4 MiB SHA-1 throughput.

Verifies exact output/hash parity between baseline and optimized builds and
0 heap leaks across all three packages.
"""

import argparse
import json
import os
import statistics
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_COMPILER = ROOT / "build" / "sweat-stage2"


DATAFRAME_HARNESS = r'''module __MOD__.main

use dataframe (DataFrame, Kind, Predicate, Query)
use dataframe.join (Join, hash_join)
use std.io (println)
use std.rt (f64_bits, heap_live_count, to_int, to_u64, to_usize, wrapping_mul)
use std.time (monotonic_ns)

fn build_csv_50k() -> String {
  let regions: [String; 8] = [
    "us-east", "us-west", "eu-west", "eu-cent",
    "ap-east", "ap-sout", "sa-east", "ca-cent"
  ]
  var buf = Bytes.with_capacity(2200000usize)
  (inout buf).extend("id,region,amount,score,active\n")
  var i = 0usize
  while i < 50000usize {
    let r = regions[i & 7usize]
    let grp = (i >> 3usize) & 7usize
    let cents = (i * 37usize + 13usize) % 100usize
    let dollars = (i * 17usize + 5usize) % 5000usize
    let sc_whole = (i * 11usize + 3usize) % 100usize
    let sc_frac = (i * 29usize + 7usize) % 100usize
    let act = if (i & 1usize) == 0usize { "true" } else { "false" }
    let c_pad = if cents < 10usize { "0" } else { "" }
    let s_pad = if sc_frac < 10usize { "0" } else { "" }
    (inout buf).extend("{i},{r}-{grp},{dollars}.{c_pad}{cents},{sc_whole}.{s_pad}{sc_frac},{act}\n")
    i += 1usize
  }
  buf.as_string()
}

fn build_right_5k() -> String {
  var buf = Bytes.with_capacity(140000usize)
  (inout buf).extend("id,weight,tier\n")
  var i = 0usize
  while i < 5000usize {
    let id = i * 10usize
    let w = (i * 13usize + 7usize) % 1000usize
    let tier = i % 16usize
    (inout buf).extend("{id},{w},tier-{tier}\n")
    i += 1usize
  }
  buf.as_string()
}

fn df_schema() -> List[Kind] {
  var s: List[Kind] = List.with_capacity(5usize)
  (inout s).push(Kind.integer)
  (inout s).push(Kind.text)
  (inout s).push(Kind.real)
  (inout s).push(Kind.real)
  (inout s).push(Kind.boolean)
  s
}

fn right_schema() -> List[Kind] {
  var s: List[Kind] = List.with_capacity(3usize)
  (inout s).push(Kind.integer)
  (inout s).push(Kind.integer)
  (inout s).push(Kind.text)
  s
}

fn run_once(ref csv: String, ref right_csv: String, ref schema: List[Kind], ref rschema: List[Kind], inout out_hash: U64) io fails String -> List[U64] {
  var times: List[U64] = List.with_capacity(6usize)
  var h: U64 = 14695981039346656037u64

  // 1. 50k-row CSV parse
  let t0 = monotonic_ns()
  let df = DataFrame.parse_csv(csv, schema)?
  let t1 = monotonic_ns()
  (inout times).push(t1 - t0)
  h = wrapping_mul(h ^ to_u64(df.len()), 1099511628211u64)

  // 2. Filter (filter_int + filter_bool + Query multi-filter)
  let t2 = monotonic_ns()
  let f1 = df.filter_int("id", 5000, 45000)?
  let f2 = f1.filter_bool("active", true)?
  var q = Query.new(df)
  (inout q).filter("id", Predicate.integer(10000, 40000))?
  (inout q).filter("active", Predicate.boolean(true))?
  (inout q).filter("amount", Predicate.real(500.0, 4000.0))?
  let q_cnt = q.count()
  let t3 = monotonic_ns()
  (inout times).push(t3 - t2)
  h = wrapping_mul(h ^ to_u64(f2.len()), 1099511628211u64)
  h = wrapping_mul(h ^ to_u64(q_cnt), 1099511628211u64)

  // 3. Group-by + sum_int + aggregate (64 groups)
  let t4 = monotonic_ns()
  let grp = df.group_by("region")?
  let g_sums = grp.sum_int("id")?
  let g_metrics = grp.aggregate("amount")?
  let t5 = monotonic_ns()
  (inout times).push(t5 - t4)
  h = wrapping_mul(h ^ to_u64(grp.keys().len()), 1099511628211u64)
  var gi = 0usize
  while gi < g_sums.len() {
    match g_sums[gi] {
      .some(v) { h = wrapping_mul(h ^ to_u64(v), 1099511628211u64) }
      .none {}
    }
    match g_metrics[gi] {
      .some(m) {
        h = wrapping_mul(h ^ to_u64(m.count), 1099511628211u64)
        h = wrapping_mul(h ^ f64_bits(m.sum), 1099511628211u64)
        h = wrapping_mul(h ^ f64_bits(m.min), 1099511628211u64)
        h = wrapping_mul(h ^ f64_bits(m.max), 1099511628211u64)
      }
      .none {}
    }
    gi += 1usize
  }

  // 4. Hash join (50k x 5k inner join)
  let right = DataFrame.parse_csv(right_csv, rschema)?
  let t6 = monotonic_ns()
  let joined = hash_join(df, right, "id", "id", Join.inner, 200000usize)?
  let t7 = monotonic_ns()
  (inout times).push(t7 - t6)
  h = wrapping_mul(h ^ to_u64(joined.len()), 1099511628211u64)
  let jsum = joined.group_all().sum_int("right.weight")?
  match jsum[0usize] {
    .some(v) { h = wrapping_mul(h ^ to_u64(v), 1099511628211u64) }
    .none {}
  }

  // 5. Columnar sum_int + aggregate + rolling over 50k rows
  let t8 = monotonic_ns()
  let all_g = df.group_all()
  let all_id_sum = all_g.sum_int("id")?
  let all_amt_agg = all_g.aggregate("amount")?
  let roll = all_g.rolling("amount", 32usize)?
  let t9 = monotonic_ns()
  (inout times).push(t9 - t8)
  match all_id_sum[0usize] {
    .some(v) { h = wrapping_mul(h ^ to_u64(v), 1099511628211u64) }
    .none {}
  }
  match all_amt_agg[0usize] {
    .some(m) { h = wrapping_mul(h ^ f64_bits(m.sum), 1099511628211u64) }
    .none {}
  }
  if roll.len() > 0usize && roll[0usize].len() > 0usize {
    match roll[0usize][roll[0usize].len() - 1usize] {
      .some(w) { h = wrapping_mul(h ^ f64_bits(w.mean), 1099511628211u64) }
      .none {}
    }
  }

  // 6. Arrow IPC & Parquet round-trip (4,096 rows)
  let sub = df.slice(0usize, 4096usize)
  let t10 = monotonic_ns()
  let ipc = dataframe.arrow.encode_file(sub)?
  let df_ipc = dataframe.arrow.decode_file(ipc)?
  let pq = dataframe.parquet.encode_file(sub)?
  let df_pq = dataframe.parquet.decode_file(pq)?
  let t11 = monotonic_ns()
  (inout times).push(t11 - t10)
  assert df_ipc.len() == 4096usize
  assert df_pq.len() == 4096usize
  let pq_sum = df_pq.group_all().sum_int("id")?
  match pq_sum[0usize] {
    .some(v) { h = wrapping_mul(h ^ to_u64(v), 1099511628211u64) }
    .none {}
  }

  out_hash = h
  times
}

fn main() io -> Unit {
  let csv = build_csv_50k()
  let right_csv = build_right_5k()
  let schema = df_schema()
  let rschema = right_schema()

  // Warmup + leak check
  var h0 = 0u64
  match run_once(csv, right_csv, schema, rschema, inout h0) {
    .ok(_) {}
    .err(e) { println("DF_ERR: {e}"); assert(false) }
  }
  let live_before = heap_live_count()
  var h1 = 0u64
  match run_once(csv, right_csv, schema, rschema, inout h1) {
    .ok(_) {}
    .err(e) { println("DF_ERR: {e}"); assert(false) }
  }
  let live_after = heap_live_count()
  assert h0 == h1
  let leak_delta = to_int(live_after) - to_int(live_before)

  let rounds = __ROUNDS__usize
  var r = 0usize
  while r < rounds {
    var hr = 0u64
    let ts = match run_once(csv, right_csv, schema, rschema, inout hr) {
      .ok(v) { v }
      .err(e) { println("DF_ERR: {e}"); assert(false); List.empty() }
    }
    assert hr == h0
    println("ROUND {\"csv_parse_50k\":{ts[0usize]},\"filter_50k\":{ts[1usize]},\"group_by_50k\":{ts[2usize]},\"hash_join_50k\":{ts[3usize]},\"columnar_agg_roll_50k\":{ts[4usize]},\"arrow_parquet_rt\":{ts[5usize]}}")
    r += 1usize
  }
  println("SUMMARY {\"hash\":\"{h0}\",\"leak_delta\":{leak_delta}}")
}
'''


UI_HARNESS = r'''module __MOD__.main

use std.io (println)
use std.pqc (blake3_256, bytes_to_hex)
use std.rt (f64_bits, heap_live_count, to_f64, to_i32, to_int, to_u32, to_u64, to_u8, to_usize, wrapping_mul)
use std.time (monotonic_ns)
use sweat_ui.app (UiApp)
use sweat_ui.cache (LayoutCache)
use sweat_ui.cache_paint (paint_damage)
use sweat_ui.color (Color, Theme)
use sweat_ui.damage (scene_damage)
use sweat_ui.element (Element, ElementStyle, ElementTree)
use sweat_ui.keyed (KeyedState, StateStore, reconcile_tree)
use sweat_ui.layout (Edges, LayoutStyle, LayoutTree, Rect)
use sweat_ui.scene (Scene)
use sweat_ui.vrooom (VrooomConfig)

fn fnv_f64(h: U64, v: F64) -> U64 {
  wrapping_mul(h ^ f64_bits(v), 1099511628211u64)
}

fn fnv_rect(h0: U64, r: Rect) -> U64 {
  var h = fnv_f64(h0, r.x)
  h = fnv_f64(h, r.y)
  h = fnv_f64(h, r.w)
  fnv_f64(h, r.h)
}

fn build_elem_tree(n: USize, variant: USize) -> ElementTree {
  var tree = ElementTree.new()
  let st_a = ElementStyle.new(Color.rgb(34u8, 40u8, 52u8), Color.rgb(235u8, 240u8, 248u8))
  let st_b = ElementStyle.new(Color.rgb(48u8, 86u8, 150u8), Color.rgb(255u8, 255u8, 255u8))
  var i = 0usize
  while i < n {
    // Variant 1 removes 20 keys [100..120), adds 20 keys [n+1..n+21), mutates 50 keys [500..550)
    if variant == 1usize && i >= 100usize && i < 120usize {
      i += 1usize
      continue
    }
    let key = to_u32(i + 1usize)
    let row = to_f64(i / 100usize)
    let col = to_f64(i % 100usize)
    let dx = if variant == 1usize && i >= 500usize && i < 550usize { 3.0 } else { 0.0 }
    let st = if variant == 1usize && i >= 500usize && i < 550usize { st_b } else { st_a }
    let b = Rect.new(col * 18.0 + dx, row * 10.0, 16.0, 8.0)
    var el = Element.new(key, "item", b, st).on_click(key)
    if i < 20usize { el = el.text("row") }
    let _ = tree.push(el)
    i += 1usize
  }
  if variant == 1usize {
    var extra = 0usize
    while extra < 20usize {
      let key = to_u32(n + 1usize + extra)
      let b = Rect.new(to_f64(extra) * 20.0, 1020.0, 18.0, 8.0)
      let _ = tree.push(Element.new(key, "item", b, st_b).on_click(key))
      extra += 1usize
    }
  }
  tree
}

fn build_layout_10k(leaf_w: F64) -> (LayoutTree, I32) {
  var tree = LayoutTree.new()
  var root_s = LayoutStyle.col(4.0)
  root_s.padding = Edges.all(12.0)
  let root = tree.add_node(-1i32, root_s, 0.0, 0.0)
  var sec = 0usize
  while sec < 50usize {
    var row_s = LayoutStyle.row(2.0)
    row_s.height = 18.0
    let row = tree.add_node(root, row_s, 0.0, 0.0)
    var j = 0usize
    while j < 199usize {
      if j % 3usize == 0usize {
        let _ = tree.add_node(row, LayoutStyle.fixed(8.0, 16.0), 0.0, 0.0)
      } else if j % 3usize == 1usize {
        var ps = LayoutStyle.base()
        ps.width_pct = 0.4
        ps.height = 16.0
        let _ = tree.add_node(row, ps, 0.0, 0.0)
      } else {
        var as_ = LayoutStyle.base()
        as_.height = 16.0
        let iw = if sec == 49usize && j == 197usize { leaf_w } else { 7.0 }
        let _ = tree.add_node(row, as_, iw, 16.0)
      }
      j += 1usize
    }
    sec += 1usize
  }
  (tree, root)
}

fn fill_scene_2k(inout sc: Scene, shift: F64) -> Unit {
  sc.reset(1920.0, 1080.0)
  var i = 0usize
  while i < 1600usize {
    let x = to_f64((i * 37usize) % 1800usize) + (if i == 777usize { shift } else { 0.0 })
    let y = to_f64((i * 23usize) % 1000usize)
    let c = Color.rgba(to_u8((i * 13usize) & 255usize), to_u8((i * 29usize) & 255usize), to_u8((i * 53usize) & 255usize), 220u8)
    sc.push_quad(Rect.new(x, y, 48.0, 24.0), c, 4.0, 1.0, Color.rgb(90u8, 100u8, 120u8))
    i += 1usize
  }
  var t = 0usize
  while t < 400usize {
    let x = to_f64((t * 47usize) % 1760usize)
    let y = to_f64((t * 31usize) % 1040usize)
    sc.push_text(x, y, "ITEM", Color.rgb(240u8, 244u8, 250u8), 14.0)
    t += 1usize
  }
}

fn build_dashboard_1080p(badge_dx: F64) -> Scene {
  var sc = Scene.new(1920.0, 1080.0)
  // Full-bleed background panels + sidebar + topbar (opaque & translucent fills)
  sc.push_quad(Rect.new(0.0, 0.0, 1920.0, 1080.0), Color.rgb(16u8, 19u8, 26u8), 0.0, 0.0, Color.transparent())
  sc.push_quad(Rect.new(0.0, 0.0, 280.0, 1080.0), Color.rgb(22u8, 27u8, 36u8), 0.0, 0.0, Color.transparent())
  sc.push_quad(Rect.new(280.0, 0.0, 1640.0, 64.0), Color.rgba(30u8, 38u8, 52u8, 230u8), 0.0, 0.0, Color.transparent())
  // Translucent overlay banner
  sc.push_quad(Rect.new(300.0, 80.0, 1590.0, 120.0), Color.rgba(56u8, 139u8, 253u8, 96u8), 0.0, 0.0, Color.transparent())
  // 24 rounded cards with borders, shadows, and gradients
  var r = 0usize
  while r < 4usize {
    var c = 0usize
    while c < 6usize {
      let x = 304.0 + to_f64(c) * 266.0
      let y = 224.0 + to_f64(r) * 206.0
      if (r + c) % 3usize == 0usize {
        sc.push_shadow_quad(Rect.new(x, y, 248.0, 188.0), Color.rgba(32u8, 38u8, 50u8, 245u8), 12.0, 1.0, Color.rgb(66u8, 76u8, 96u8), Color.rgba(0u8, 0u8, 0u8, 120u8), 8.0, 4.0)
      } else if (r + c) % 3usize == 1usize {
        sc.push_gradient_quad(Rect.new(x, y, 248.0, 188.0), Color.rgb(34u8, 48u8, 78u8), Color.rgb(24u8, 30u8, 44u8), false, 10.0, 1.0, Color.rgb(72u8, 96u8, 136u8))
      } else {
        sc.push_quad(Rect.new(x, y, 248.0, 188.0), Color.rgba(42u8, 50u8, 66u8, 210u8), 10.0, 1.0, Color.rgb(80u8, 90u8, 110u8))
      }
      // Inner translucent bar + text label
      sc.push_quad(Rect.new(x + 16.0, y + 132.0, 216.0, 36.0), Color.rgba(63u8, 185u8, 80u8, 160u8), 6.0, 0.0, Color.transparent())
      sc.push_text(x + 18.0, y + 20.0, "METRIC CARD", Color.rgb(240u8, 246u8, 252u8), 14.0)
      sc.push_text(x + 18.0, y + 58.0, "99.94%", Color.rgb(88u8, 166u8, 255u8), 22.0)
      c += 1usize
    }
    r += 1usize
  }
  // Small moving badge for incremental cached frame
  sc.push_quad(Rect.new(320.0 + badge_dx, 96.0, 160.0, 40.0), Color.rgb(240u8, 180u8, 41u8), 8.0, 1.0, Color.rgb(255u8, 230u8, 140u8))
  sc.push_text(336.0 + badge_dx, 108.0, "LIVE", Color.rgb(16u8, 19u8, 26u8), 14.0)
  sc
}

fn run_once(inout out_hash: String) io -> List[U64] {
  var times: List[U64] = List.with_capacity(8usize)
  var h: U64 = 14695981039346656037u64

  // 1. 10k-node reconcile_tree + paint_damage
  var prev_tree = build_elem_tree(10000usize, 0usize)
  let next_tree = build_elem_tree(10000usize, 1usize)
  var states = StateStore.new()
  var si = 0usize
  while si < 200usize {
    states.put(KeyedState.new(to_u32(si * 50usize + 1usize)))
    si += 1usize
  }
  let t0 = monotonic_ns()
  let rep = reconcile_tree(inout prev_tree, next_tree, inout states, 150u32)
  let pd = paint_damage(prev_tree, next_tree)
  let t1 = monotonic_ns()
  (inout times).push(t1 - t0)
  h = wrapping_mul(h ^ to_u64(rep.added.len()), 1099511628211u64)
  h = wrapping_mul(h ^ to_u64(rep.removed.len()), 1099511628211u64)
  h = wrapping_mul(h ^ to_u64(rep.retained.len()), 1099511628211u64)
  h = wrapping_mul(h ^ to_u64(rep.moved.len()), 1099511628211u64)
  h = wrapping_mul(h ^ to_u64(states.len()), 1099511628211u64)
  h = fnv_rect(h, pd)

  // 2. 10k-node LayoutTree build + compute
  let t2 = monotonic_ns()
  let built = build_layout_10k(7.0)
  var ltree = built.0
  let lroot = built.1
  ltree.compute(lroot, 1920.0, 1080.0)
  let t3 = monotonic_ns()
  (inout times).push(t3 - t2)
  var li = 0usize
  while li < ltree.nodes.len() {
    h = fnv_rect(h, ltree.nodes[li].rect)
    li += 1usize
  }

  // 3. 10k-node LayoutCache fresh incremental pass (unchanged + 1-leaf change)
  var cache = LayoutCache.new()
  var seed_t = build_layout_10k(7.0)
  assert cache.compute_fresh(inout seed_t.0, seed_t.1, 1920.0, 1080.0)
  var fresh_same = build_layout_10k(7.0)
  var fresh_chg = build_layout_10k(19.0)
  let t4 = monotonic_ns()
  assert cache.compute_fresh(inout fresh_same.0, fresh_same.1, 1920.0, 1080.0)
  assert cache.compute_fresh(inout fresh_chg.0, fresh_chg.1, 1920.0, 1080.0)
  let t5 = monotonic_ns()
  (inout times).push(t5 - t4)
  h = fnv_rect(h, fresh_chg.0.nodes[fresh_chg.0.nodes.len() - 1usize].rect)

  // 4. 2k-primitive Scene reset/build + scene_damage
  var sc_prev = Scene.new(1920.0, 1080.0)
  fill_scene_2k(inout sc_prev, 0.0)
  var sc_cur = Scene.new(1920.0, 1080.0)
  let surface = Rect.new(0.0, 0.0, 1920.0, 1080.0)
  let t6 = monotonic_ns()
  fill_scene_2k(inout sc_cur, 12.0)
  let dmg = scene_damage(sc_prev, sc_cur, surface)
  let t7 = monotonic_ns()
  (inout times).push(t7 - t6)
  h = fnv_rect(h, dmg)

  // 5-8. 1080p Software Rasterizer (cpu-ref + VROOOM 1T cold / 4T cold / 4T cached)
  let bg = Color.rgb(12u8, 15u8, 22u8)
  let dash0 = build_dashboard_1080p(0.0)
  let dash1 = build_dashboard_1080p(24.0)
  var app_ref = UiApp.headless("ui-ref", 1920i32, 1080i32, Theme.dark())
  var app_vr = UiApp.headless("ui-vr", 1920i32, 1080i32, Theme.dark())

  let t8 = monotonic_ns()
  app_ref.gpu.render_scene(dash0, bg)
  let t9 = monotonic_ns()
  (inout times).push(t9 - t8)
  let ref_hash = bytes_to_hex(blake3_256(app_ref.gpu.to_image().pixels))

  app_vr.gpu.set_vrooom_config(VrooomConfig.with_threads(1u32))
  app_vr.gpu.clear(bg)
  let t10 = monotonic_ns()
  let _s1 = app_vr.gpu.render_scene_vrooom(dash0, bg)
  let t11 = monotonic_ns()
  (inout times).push(t11 - t10)
  let vr1_hash = bytes_to_hex(blake3_256(app_vr.gpu.to_image().pixels))
  assert vr1_hash == ref_hash

  app_vr.gpu.set_vrooom_config(VrooomConfig.with_threads(4u32))
  app_vr.gpu.clear(bg)
  let t12 = monotonic_ns()
  let _s4 = app_vr.gpu.render_scene_vrooom(dash0, bg)
  let t13 = monotonic_ns()
  (inout times).push(t13 - t12)
  let vr4_hash = bytes_to_hex(blake3_256(app_vr.gpu.to_image().pixels))
  assert vr4_hash == ref_hash

  let t14 = monotonic_ns()
  let _s4c = app_vr.gpu.render_scene_vrooom(dash1, bg)
  let t15 = monotonic_ns()
  (inout times).push(t15 - t14)
  let vr4c_hash = bytes_to_hex(blake3_256(app_vr.gpu.to_image().pixels))

  app_ref.gpu.render_scene(dash1, bg)
  let ref1_hash = bytes_to_hex(blake3_256(app_ref.gpu.to_image().pixels))
  assert vr4c_hash == ref1_hash

  app_ref.close()
  app_vr.close()

  out_hash = "{h}:{ref_hash}:{vr4c_hash}"
  times
}

fn main() io -> Unit {
  var h0 = ""
  let _ = run_once(inout h0)
  let live_before = heap_live_count()
  var h1 = ""
  let _ = run_once(inout h1)
  let parity_ok = h0 == h1
  h1 = ""
  let live_after = heap_live_count()
  assert parity_ok
  let leak_delta = to_int(live_after) - to_int(live_before)

  let rounds = __ROUNDS__usize
  var r = 0usize
  while r < rounds {
    var hr = ""
    let ts = run_once(inout hr)
    assert hr == h0
    println("ROUND {\"reconcile_10k\":{ts[0usize]},\"layout_10k\":{ts[1usize]},\"layout_cache_10k\":{ts[2usize]},\"damage_scene_2k\":{ts[3usize]},\"raster_1080p_cpu\":{ts[4usize]},\"raster_1080p_vrooom_1t\":{ts[5usize]},\"raster_1080p_vrooom_4t_cold\":{ts[6usize]},\"raster_1080p_vrooom_4t_cached\":{ts[7usize]}}")
    r += 1usize
  }
  println("SUMMARY {\"hash\":\"{h0}\",\"leak_delta\":{leak_delta}}")
}
'''


VCS_HARNESS = r'''module __MOD__.main

use std.io (println)
use std.os (TempDir)
use std.path (join)
use std.pqc (blake3_256, bytes_to_hex, ct_bytes_eq)
use std.rt (heap_live_count, to_int, to_u8, to_usize)
use std.time (monotonic_ns)
use sweat_vcs (ensure_dir, oid_to_hex, write_atomic_checked)
use sweat_vcs.git_bridge (GIT_OBJ_BLOB, GitRawObj, apply_git_delta, decode_git_packfile, encode_git_packfile)
use sweat_vcs.pack (pack_batch_add_blob, pack_batch_flush, pack_batch_new, packs_dir, read_all_objects_from_spak, read_blob)
use sweat_vcs.sha1 (git_hash_object, sha1_bytes)
use sweat_vcs.workspace (checkout_target, commit_staged, init_repo, repo_status, stage_paths)

fn push_varint(inout out: Bytes, v0: USize) -> Unit {
  var v = v0
  loop {
    var b = to_u8(v & 127usize)
    v = v >> 7usize
    if v > 0usize {
      (inout out).push(b | 128u8)
    } else {
      (inout out).push(b)
      break
    }
  }
}

fn build_delta_payload(ref base: Bytes) -> Bytes {
  // Build a Git delta with 1,000 interleaved 256-byte copy + 24-byte literal ops
  let target_len = 1000usize * (256usize + 24usize)
  var d = Bytes.with_capacity(40000usize)
  push_varint(inout d, base.len())
  push_varint(inout d, target_len)
  var i = 0usize
  while i < 1000usize {
    let off = (i * 251usize) % (base.len() - 256usize)
    // Copy 256 bytes from `off` (size = 0x0100 -> bit 0x20, off bytes 0x01|0x02|0x04)
    (inout d).push(0x80u8 | 0x01u8 | 0x02u8 | 0x04u8 | 0x20u8)
    (inout d).push(to_u8(off & 255usize))
    (inout d).push(to_u8((off >> 8usize) & 255usize))
    (inout d).push(to_u8((off >> 16usize) & 255usize))
    (inout d).push(1u8) // 256 bytes
    // Literal 24 bytes
    (inout d).push(24u8)
    var k = 0usize
    while k < 24usize {
      (inout d).push(to_u8((i * 19usize + k * 7usize) & 255usize))
      k += 1usize
    }
    i += 1usize
  }
  d
}

fn run_once(inout out_hash: String) io fails String -> List[U64] {
  var times: List[U64] = List.with_capacity(7usize)

  // 1. Pack + FastCDC round-trip (500 mixed blobs + 256 KiB chunked blob)
  let tmp_pack = match TempDir.new("r3-vcs-pack-") {
    .ok(d) { d }
    .err(e) { fail "tempdir failed: {e.message}" }
  }
  let proot = tmp_pack.path()
  var big_blob = Bytes.filled(262144usize, 0u8)
  var bi = 0usize
  while bi < 262144usize {
    big_blob[bi] = to_u8((bi * 31usize + (bi >> 8usize) * 17usize) & 255usize)
    bi += 1usize
  }
  let t0 = monotonic_ns()
  var batch = pack_batch_new()
  var oi = 0usize
  var last_oid_hex = ""
  while oi < 500usize {
    let payload = "module pkg_{oi}\npub const VAL_{oi}: Int = {oi}\n// packfile benchmark payload {oi}\n".as_bytes()
    let o = pack_batch_add_blob(inout batch, payload)?
    if oi == 499usize { last_oid_hex = oid_to_hex(o) }
    oi += 1usize
  }
  let big_oid = pack_batch_add_blob(inout batch, big_blob)?
  let stem = pack_batch_flush(proot, inout batch)?
  let spak_path = join(packs_dir(proot), stem + ".spak")
  let spak_raw = sweat_vcs.read_file_bytes_bounded(spak_path, 33554432usize)?
  let all_objs = read_all_objects_from_spak(spak_raw)?
  let got_big = read_blob(proot, big_oid)?
  let t1 = monotonic_ns()
  (inout times).push(t1 - t0)
  assert ct_bytes_eq(got_big, big_blob)

  // 2. Git delta apply (280 KiB target, 1,000 ops x 5) + Git Packfile v2 encode/decode
  let delta = build_delta_payload(big_blob)
  var git_objs: List[GitRawObj] = List.with_capacity(64usize)
  var gi = 0usize
  while gi < 64usize {
    let gb = "git blob {gi} content payload for packfile roundtrip benchmark 0123456789abcdef\n".as_bytes()
    (inout git_objs).push(GitRawObj(kind: GIT_OBJ_BLOB, git_oid: git_hash_object("blob", gb), data: gb))
    gi += 1usize
  }
  let t2 = monotonic_ns()
  var patched = Bytes.empty()
  var di = 0usize
  while di < 5usize {
    patched = apply_git_delta(big_blob, delta)?
    di += 1usize
  }
  let t2b = monotonic_ns()
  let gpack = encode_git_packfile(git_objs)?
  let decoded_objs = decode_git_packfile(gpack)?
  let t3 = monotonic_ns()
  (inout times).push(t2b - t2)
  (inout times).push(t3 - t2b)
  assert decoded_objs.len() == 64usize
  let delta_hash = bytes_to_hex(blake3_256(patched))

  // 3-5. 500-file repository: init, commit, status, incremental commit, branch checkout
  let tmp_repo = match TempDir.new("r3-vcs-repo-") {
    .ok(d) { d }
    .err(e) { fail "tempdir failed: {e.message}" }
  }
  let rroot = tmp_repo.path()
  init_repo(rroot, "main")?
  var d = 0usize
  while d < 10usize {
    ensure_dir(join(rroot, "dir_0{d}"))?
    d += 1usize
  }
  var fi = 0usize
  while fi < 500usize {
    let dir_i = fi / 50usize
    let rel = "dir_0{dir_i}/file_{fi}.swt"
    let body = "module f_{fi}\npub const VAL_{fi}: Int = {fi}\n".as_bytes()
    write_atomic_checked(join(rroot, rel), body)?
    fi += 1usize
  }
  let _ = stage_paths(rroot, List.empty(), true)?
  let c_main = commit_staged(rroot, "initial 500 files", "bench <bench@sweat.sh>", "agent-0", false)?
  let _ = checkout_target(rroot, "feat", true)?

  // Modify 10 of 500 files on `feat`
  var mi = 0usize
  while mi < 10usize {
    let idx = mi * 50usize + 3usize
    let dir_i = idx / 50usize
    let rel = "dir_0{dir_i}/file_{idx}.swt"
    let body = "module f_{idx}\npub const VAL_{idx}: Int = {idx} + 1000\n".as_bytes()
    write_atomic_checked(join(rroot, rel), body)?
    mi += 1usize
  }

  // Bench 3: repo_status (10 modified across 500 files) + clean status after commit
  let t4 = monotonic_ns()
  let st_dirty = repo_status(rroot)?
  let t5 = monotonic_ns()
  assert st_dirty.modified.len() == 10usize

  // Bench 4: stage_paths + commit_staged (incremental 10/500 modified)
  let t6 = monotonic_ns()
  let staged_n = stage_paths(rroot, List.empty(), true)?
  let c_feat = commit_staged(rroot, "update 10 files", "bench <bench@sweat.sh>", "agent-1", false)?
  let t7 = monotonic_ns()
  assert staged_n == 10usize

  let t4b = monotonic_ns()
  let st_clean = repo_status(rroot)?
  let t5b = monotonic_ns()
  assert st_clean.modified.len() == 0usize && st_clean.staged.len() == 0usize && st_clean.untracked.len() == 0usize
  (inout times).push((t5 - t4) + (t5b - t4b))
  (inout times).push(t7 - t6)

  // Bench 5: checkout_target round-trip main <-> feat (500-file tree, 10 diffs)
  let t8 = monotonic_ns()
  let o1 = checkout_target(rroot, "main", false)?
  let o2 = checkout_target(rroot, "feat", false)?
  let t9 = monotonic_ns()
  (inout times).push(t9 - t8)
  assert oid_to_hex(o1) == oid_to_hex(c_main)
  assert oid_to_hex(o2) == oid_to_hex(c_feat)

  // Verify post-checkout status is 100% clean
  let st_after = repo_status(rroot)?
  assert st_after.modified.len() == 0usize && st_after.deleted.len() == 0usize && st_after.untracked.len() == 0usize

  // Bench 6: SHA-1 throughput on 4 MiB deterministic payload
  var sha_buf = Bytes.filled(4194304usize, 0u8)
  var si = 0usize
  while si < 4194304usize {
    sha_buf[si] = to_u8((si * 73usize + (si >> 11usize) * 19usize) & 255usize)
    si += 1usize
  }
  let t10 = monotonic_ns()
  let digest = sha1_bytes(sha_buf)
  let t11 = monotonic_ns()
  (inout times).push(t11 - t10)
  let sha1_hex = bytes_to_hex(digest)

  let big_hex = oid_to_hex(big_oid)
  out_hash = "{all_objs.len()}:{last_oid_hex}:{big_hex}:{delta_hash}:{sha1_hex}"
  times
}

fn main() io -> Unit {
  var h0 = ""
  match run_once(inout h0) {
    .ok(_) {}
    .err(e) { println("VCS_ERR: {e}"); assert(false) }
  }
  let live_before = heap_live_count()
  var h1 = ""
  match run_once(inout h1) {
    .ok(_) {}
    .err(e) { println("VCS_ERR: {e}"); assert(false) }
  }
  let parity_ok = h0 == h1
  h1 = ""
  let live_after = heap_live_count()
  assert parity_ok
  let leak_delta = to_int(live_after) - to_int(live_before)

  let rounds = __ROUNDS__usize
  var r = 0usize
  while r < rounds {
    var hr = ""
    let ts = match run_once(inout hr) {
      .ok(v) { v }
      .err(e) { println("VCS_ERR: {e}"); assert(false); List.empty() }
    }
    assert hr == h0
    println("ROUND {\"pack_fastcdc_rt\":{ts[0usize]},\"git_delta_apply_5x\":{ts[1usize]},\"git_pack_rt\":{ts[2usize]},\"repo_status_500\":{ts[3usize]},\"repo_commit_500\":{ts[4usize]},\"repo_checkout_500\":{ts[5usize]},\"sha1_4mib\":{ts[6usize]}}")
    r += 1usize
  }
  println("SUMMARY {\"hash\":\"{h0}\",\"leak_delta\":{leak_delta}}")
}
'''


def run(cmd, cwd=ROOT, timeout=300):
    res = subprocess.run(
        [str(x) for x in cmd],
        cwd=cwd,
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    if res.returncode != 0:
        raise AssertionError(
            f"command {cmd} failed (exit {res.returncode})\n"
            f"STDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
        )
    return res.stdout


def extract_head_packages(dest: Path):
    dest.mkdir(parents=True, exist_ok=True)
    archive = subprocess.run(
        [
            "git",
            "archive",
            "HEAD",
            "packages/dataframe",
            "packages/charts",
            "packages/sweat-ui",
            "packages/pool",
            "packages/sweat-vcs",
        ],
        cwd=ROOT,
        capture_output=True,
        check=True,
    )
    subprocess.run(
        ["tar", "-xf", "-"],
        cwd=dest,
        input=archive.stdout,
        check=True,
    )


def build_and_run_harness(
    compiler: Path,
    scratch: Path,
    name: str,
    dep_key: str,
    pkg_dir: Path,
    source: str,
    rounds: int,
    forbid_unsafe: bool,
):
    proj = scratch / name
    (proj / "src").mkdir(parents=True, exist_ok=True)
    mod_name = name.replace("-", "_")
    manifest = {
        "name": mod_name,
        "src": "src",
        "dependencies": {dep_key: {"path": str(pkg_dir.resolve())}},
    }
    if forbid_unsafe:
        manifest["lints"] = {"unsafe": "forbid", "unused_must_use": "deny"}
    (proj / "sweat.json").write_text(json.dumps(manifest, indent=2))
    (proj / "src" / "main.swt").write_text(
        source.replace("__MOD__", mod_name).replace("__ROUNDS__", str(rounds))
    )
    binary = scratch / f"{name}-bin"
    run([compiler, "build", proj, "--release", "--strip", "--no-cache", "-o", binary])
    out = run([binary], timeout=300)

    round_recs = []
    summary = None
    for line in out.splitlines():
        line = line.strip()
        if line.startswith("ROUND "):
            round_recs.append(json.loads(line[6:]))
        elif line.startswith("SUMMARY "):
            summary = json.loads(line[8:])
    assert summary is not None and len(round_recs) == rounds, out
    medians = {}
    for k in round_recs[0].keys():
        medians[k] = statistics.median(r[k] for r in round_recs)
    return summary, medians


def main():
    parser = argparse.ArgumentParser(description="Round 3-B Core Packages A/B Perf & Parity Suite")
    parser.add_argument("--compiler", default=str(DEFAULT_COMPILER))
    parser.add_argument("--bench", action="store_true", help="Run multi-round A/B benchmark vs HEAD baseline")
    parser.add_argument("--rounds", type=int, default=0, help="Override timed rounds (default: 1, or 5 with --bench)")
    args = parser.parse_args()

    compiler = Path(args.compiler).resolve()
    assert compiler.is_file(), f"compiler not found: {compiler}"
    rounds = args.rounds if args.rounds > 0 else (5 if args.bench else 1)

    suites = [
        ("dataframe", "dataframe", "packages/dataframe", DATAFRAME_HARNESS, True),
        ("sweat-ui", "sweat_ui", "packages/sweat-ui", UI_HARNESS, False),
        ("sweat-vcs", "sweat_vcs", "packages/sweat-vcs", VCS_HARNESS, True),
    ]

    with tempfile.TemporaryDirectory(prefix="sweat-r3-pkg-perf-") as tmp:
        scratch = Path(tmp)
        head_dir = scratch / "head-baseline"
        extract_head_packages(head_dir)

        rows = []
        for suite_name, dep_key, rel_pkg, src, forbid_unsafe in suites:
            print(f"[{suite_name}] building & running optimized ({rounds} round(s))...", flush=True)
            opt_summary, opt_meds = build_and_run_harness(
                compiler, scratch, f"{suite_name}-opt", dep_key, ROOT / rel_pkg, src, rounds, forbid_unsafe
            )
            assert opt_summary["leak_delta"] == 0, (
                f"{suite_name} optimized leaked heap blocks: {opt_summary}"
            )

            print(f"[{suite_name}] building & running HEAD baseline ({rounds} round(s))...", flush=True)
            base_summary, base_meds = build_and_run_harness(
                compiler, scratch, f"{suite_name}-base", dep_key, head_dir / rel_pkg, src, rounds, forbid_unsafe
            )
            assert opt_summary["hash"] == base_summary["hash"], (
                f"{suite_name} PARITY MISMATCH!\n"
                f"  baseline:  {base_summary['hash']}\n"
                f"  optimized: {opt_summary['hash']}"
            )
            print(f"  [PASS] {suite_name}: exact output/hash parity OK, leak_delta=0")
            for metric, opt_ns in opt_meds.items():
                base_ns = base_meds[metric]
                speedup = base_ns / opt_ns if opt_ns > 0 else 0.0
                rows.append((suite_name, metric, base_ns / 1e6, opt_ns / 1e6, speedup))

        print("\n=== Round 3-B Core Packages A/B Results (median ms, HEAD vs Optimized) ===")
        print(f"{'Package':<12} {'Benchmark':<30} {'HEAD (ms)':>11} {'Opt (ms)':>11} {'Speedup':>9}")
        print("-" * 77)
        for pkg, metric, b_ms, o_ms, sp in rows:
            print(f"{pkg:<12} {metric:<30} {b_ms:>11.3f} {o_ms:>11.3f} {sp:>8.2f}x")
        print("\nR3_PACKAGES_PERF_ALL_OK")


if __name__ == "__main__":
    main()
