#!/usr/bin/env python3
"""End-to-end verification harness for packages/ecs (Phase 1 Pack-Based API) and packages/ecs/bench."""

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKAGE = ROOT / "packages/ecs"
BENCH = PACKAGE / "bench"
SIM_PACKAGE = ROOT / "packages/simulation"
NODE = shutil.which("node") or "/usr/bin/node"


def run_cmd(args, cwd=ROOT, timeout=180, check=True):
    proc = subprocess.run(
        [str(a) for a in args],
        cwd=str(cwd),
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    if check and proc.returncode != 0:
        raise AssertionError(
            f"Command failed (rc={proc.returncode}): {' '.join(str(a) for a in args)}\n"
            f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}"
        )
    return proc


def make_consumer_pkg(tmp: Path, name: str, main_src: str, extra_deps=None, forbid_unsafe=True) -> Path:
    pkg = tmp / name
    (pkg / "src").mkdir(parents=True, exist_ok=True)
    deps = {"ecs": {"path": str(PACKAGE.resolve())}}
    if extra_deps:
        deps.update(extra_deps)
    lints = {"unused_must_use": "deny"}
    if forbid_unsafe:
        lints["unsafe"] = "forbid"
    manifest = {
        "name": name,
        "version": "0.1.0",
        "src": "src",
        "dependencies": deps,
        "lints": lints,
    }
    (pkg / "sweat.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    (pkg / "src" / "main.swt").write_text(main_src, encoding="utf-8")
    return pkg


def build_and_run_consumer(compiler: Path, tmp: Path, name: str, main_src: str, extra_deps=None, extra_args=None, run_args=None):
    pkg = make_consumer_pkg(tmp, name, main_src, extra_deps=extra_deps)
    exe = tmp / f"{name}_bin"
    cmd = [compiler, "build", pkg, "--no-cache", "--human", "-o", exe]
    if extra_args:
        cmd.extend(extra_args)
    run_cmd(cmd)
    res = run_cmd([exe] + (run_args or []))
    return res


def verify_safe_modules_forbid_unsafe(compiler: Path, tmp: Path):
    print("[1/9] Checking packages/ecs, lint cleanliness, and @forbid(unsafe) boundary...")
    run_cmd([compiler, "check", PACKAGE, "--human"])
    lint = run_cmd([compiler, "lint", PACKAGE, "--human"])
    assert "warning[" not in (lint.stdout + lint.stderr), lint.stdout + lint.stderr
    bench_lint = run_cmd([compiler, "lint", BENCH, "--human"])
    assert "warning[" not in (bench_lint.stdout + bench_lint.stderr), bench_lint.stdout + bench_lint.stderr

    # All safe modules must declare @forbid(unsafe) and have zero `unsafe` blocks.
    for rel in ("src/lib.swt", "src/query.swt", "src/commands.swt"):
        text = (PACKAGE / rel).read_text(encoding="utf-8")
        assert "@forbid(unsafe)" in text, f"{rel} missing @forbid(unsafe)"
        assert "unsafe {" not in text and "unsafe ->" not in text, f"{rel} contains unsafe!"

    # Check standalone check of lib.swt passes under @forbid(unsafe)
    run_cmd([compiler, "check", PACKAGE / "src/lib.swt", "--human"])

    # Negative check: injecting `unsafe {}` into a @forbid(unsafe) module triggers E1801
    bad_file = tmp / "forbid_probe.swt"
    bad_file.write_text(
        "module forbid_probe\n@forbid(unsafe)\nfn bad() { unsafe { let _ = 1 } }\nfn main() {}\n",
        encoding="utf-8",
    )
    bad = run_cmd([compiler, "check", bad_file, "--json"], check=False)
    assert bad.returncode != 0 and "E1801" in (bad.stdout + bad.stderr), bad.stderr
    print("  [PASS] packages/ecs & bench check/lint clean; @forbid(unsafe) verified on safe modules")


def verify_unit_tests(compiler: Path):
    print("[2/9] Running inline tests (leak-check, alloc report, and --max-allocs 0 gate)...")
    res = run_cmd([compiler, "test", PACKAGE, "--check-leaks", "--report-allocs", "--human"])
    assert "0 failed" in res.stdout, res.stdout
    zero = run_cmd([compiler, "test", PACKAGE, "--filter", "zero_alloc", "--max-allocs", "0", "--human"])
    assert "0 failed" in zero.stdout and "3 passed" in zero.stdout, zero.stdout
    steady = run_cmd([compiler, "test", PACKAGE, "--filter", "steady_state", "--report-allocs", "--check-leaks", "--human"])
    assert "0 failed" in steady.stdout and "2 passed" in steady.stdout, steady.stdout
    print("  [PASS] 14 inline tests pass (0 leaks, 3 pure --max-allocs 0 tests, 2 scoped 0-alloc steady-state tests)")


def verify_aba_retirement_foreign_and_mismatch(compiler: Path, tmp: Path):
    print("[3/9] Testing ABA/lifecycle, U32.max retirement, foreign-world tags & monomorph mismatch...")
    src = """module ecs_lifecycle.main
use ecs (Component, Entity, MAX_GENERATION, MAX_WORLD_TAG, NIL)
use ecs.world (World, get, get_copy, insert, register, remove, take_column)
use std.rt (heap_live_count)
use std.io (println)

// Two distinct types with identical layout to stress monomorph type-name + layout checking.
struct SameA { pub a: Int, pub b: Int }
struct SameB { pub a: Int, pub b: Int }
impl Component for SameA {}
impl Component for SameB {}

fn run_checks() {
  var w1 = World.with_cap(1u8, 3u32)
  var w2 = World.with_cap(MAX_WORLD_TAG, 3u32)
  let id_a = register.[SameA](inout w1, "same_a")
  let id_b = register.[SameB](inout w1, "same_b")
  let id_a2 = register.[SameA](inout w2, "same_a")

  // Spawn up to cap
  let e0 = (inout w1).spawn_entity() else panic("e0")
  let e1 = (inout w1).spawn_entity() else panic("e1")
  let e2 = (inout w1).spawn_entity() else panic("e2")
  assert (inout w1).spawn_entity().is_none()
  assert w1.entity_count() == 3usize
  assert e0.world_tag() == 1u8 && e0.generation() == 1u32 && e0.slot() == 0u32

  // Foreign-world entity rejection
  let f0 = (inout w2).spawn_entity() else panic("f0")
  assert f0.world_tag() == MAX_WORLD_TAG
  assert !w1.alive(f0) && !w2.alive(e0)
  assert !w1.alive(NIL)
  assert !(inout w1).despawn(f0)
  assert !insert.[SameA](inout w1, f0, id_a, SameA(a: 1, b: 2))
  assert get.[SameA](ref w1, f0, id_a).is_none()
  assert remove.[SameA](inout w1, f0, id_a).is_none()
  assert insert.[SameA](inout w2, f0, id_a2, SameA(a: 7, b: 8))

  // Monomorph-checked ComponentId mismatch across identical-layout types (never UB)
  assert insert.[SameA](inout w1, e0, id_a, SameA(a: 11, b: 22))
  assert get.[SameB](ref w1, e0, id_a).is_none()
  assert get_copy.[SameA](ref w1, e0, id_b).is_none()
  assert !insert.[SameB](inout w1, e0, id_a, SameB(a: 99, b: 99))
  assert remove.[SameB](inout w1, e0, id_a).is_none()
  assert take_column.[SameB](inout w1, id_a).is_none()
  let ok_a = get.[SameA](ref w1, e0, id_a) else panic("ok_a")
  assert ok_a.a == 11 && ok_a.b == 22

  // ABA reuse bumps generation and invalidates old handle
  assert (inout w1).despawn(e1)
  assert !w1.alive(e1) && !(inout w1).despawn(e1)
  let e1_v2 = (inout w1).spawn_entity() else panic("e1_v2")
  assert e1_v2.slot() == e1.slot() && e1_v2.generation() == 2u32
  assert !w1.alive(e1) && w1.alive(e1_v2)

  // Generation retirement at U32.max (never wraps back to 0)
  let near_max = (inout w1).force_slot_generation(e1_v2, MAX_GENERATION - 1u32) else panic("near_max")
  assert near_max.generation() == MAX_GENERATION - 1u32
  assert !w1.alive(e1_v2) && w1.alive(near_max)
  assert (inout w1).despawn(near_max)
  let at_max = (inout w1).spawn_entity() else panic("at_max")
  assert at_max.slot() == e1.slot() && at_max.generation() == MAX_GENERATION
  assert insert.[SameA](inout w1, at_max, id_a, SameA(a: 42, b: 43))
  assert (inout w1).despawn(at_max)
  assert w1.retired_slots() == 1usize
  assert !w1.alive(at_max) && !w1.alive(e1) && !w1.alive(e1_v2)
  // Cap is 3; slots 0 and 2 are alive and slot 1 is permanently retired -> spawn_entity MUST return none!
  assert (inout w1).spawn_entity().is_none()
  assert w1.entity_count() == 2usize
  assert w1.alive(e0) && w1.alive(e2)
}

fn main() io {
  run_checks()
  assert heap_live_count() == 0u64
  println("LIFECYCLE_OK")
}
"""
    res = build_and_run_consumer(compiler, tmp, "ecs_lifecycle", src, extra_args=["--features", "leak-check"])
    assert res.stdout.strip() == "LIFECYCLE_OK", res.stdout
    print("  [PASS] ABA, U32.max retirement, foreign-world rejection, and same-layout monomorph mismatch verified")


def verify_move_only_drop_accounting(compiler: Path, tmp: Path):
    print("[4/9] Testing move-only resource Drop accounting (drops == inserts - alive) + E1044 guard...")
    src = """module ecs_drops.main
use ecs (Column, Component, Entity)
use ecs.world (World, ColumnMutCb, column_mut, insert, insert_or_return, register, remove)
use std.rt (heap_live_count)
use std.io (println)

resource struct Lease {
  pub id: Int
  pub drops: Box[Int]
}
impl Component for Lease {}
impl Drop for Lease {
  fn drop(inout self) {
    self.drops.set(self.drops.get() + 1)
  }
}

struct BumpLeaseIds { pub count: USize }
impl ColumnMutCb[Lease] for BumpLeaseIds {
  fn visit(inout self, inout col: Column[Lease]) {
    for i in 0usize..col.len() {
      col.dense[i].id += 1000
      self.count += 1usize
    }
  }
}

fn run_drops() {
  let drops = Box.new(0)
  var total_inserts = 0
  if true {
    var w = World.new()
    let id_l = register.[Lease](inout w, "lease")
    var ents: List[Entity] = List.with_capacity(64usize)
    for i in 0..50 {
      let e = (inout w).spawn_entity() else panic("spawn")
      assert insert.[Lease](inout w, e, id_l, Lease(id: i, drops: drops))
      total_inserts += 1
      (inout ents).push(e)
    }
    assert drops.get() == total_inserts - 50

    // Overwrite 10 existing leases -> 10 old leases dropped
    for i in 0..10 {
      assert insert.[Lease](inout w, ents[std.rt.to_usize(i)], id_l, Lease(id: 500 + i, drops: drops))
      total_inserts += 1
    }
    assert drops.get() == total_inserts - 50

    // In-place mutation via column_mut (zero copies, zero drops)
    var bumper = BumpLeaseIds(count: 0usize)
    assert column_mut.[Lease, BumpLeaseIds](inout w, id_l, inout bumper)
    assert bumper.count == 50usize
    assert drops.get() == total_inserts - 50

    // Remove 15 components explicitly -> dropped at end of each iteration
    for i in 10..25 {
      let removed = remove.[Lease](inout w, ents[std.rt.to_usize(i)], id_l) else panic("rm")
      assert removed.id == 1000 + i
    }
    assert drops.get() == total_inserts - 35

    // Despawn 15 entities (5 already had component removed, 10 still hold Lease)
    for i in 20..35 {
      assert (inout w).despawn(ents[std.rt.to_usize(i)])
    }
    assert drops.get() == total_inserts - 25

    // Refused insert_or_return on dead entity hands Lease back without dropping until scope exit
    if true {
      let (ok, ret) = insert_or_return.[Lease](inout w, ents[20usize], id_l, Lease(id: 999, drops: drops))
      total_inserts += 1
      assert !ok && drops.get() == total_inserts - 26
      let kept = ret else panic("returned")
      assert kept.id == 999
    }
    assert drops.get() == total_inserts - 25

    // Sort move-only resource column in place -> 0 drops
    assert (inout w).sort_columns()
    assert drops.get() == total_inserts - 25
  }
  // Dropping World drops all 25 remaining live Leases
  assert drops.get() == total_inserts
}

fn main() io {
  run_drops()
  assert heap_live_count() == 0u64
  println("DROPS_OK")
}
"""
    res = build_and_run_consumer(compiler, tmp, "ecs_drops", src, extra_args=["--features", "leak-check"])
    assert res.stdout.strip() == "DROPS_OK", res.stdout

    # Negative compile-time check: get_copy on a move-only resource component fails with E1044
    bad_pkg = make_consumer_pkg(
        tmp,
        "ecs_move_only_get_err",
        """module ecs_move_only_get_err.main
use ecs (Component)
use ecs.world (World, get_copy, register)
resource struct ResOnly { pub v: Int }
impl Component for ResOnly {}
fn main() {
  var w = World.new()
  let id = register.[ResOnly](inout w, "r")
  let e = (inout w).spawn_entity() else panic("s")
  let _ = get_copy.[ResOnly](ref w, e, id)
}
""",
    )
    bad = run_cmd([compiler, "check", bad_pkg, "--json"], check=False)
    assert bad.returncode != 0 and "E1044" in (bad.stdout + bad.stderr), bad.stderr
    print("  [PASS] Move-only resource Drop accounting exact (drops == inserts - alive) & get_copy E1044 enforced")


def verify_100k_seeded_churn_against_ref_map(compiler: Path, tmp: Path):
    print("[5/9] Running 100k seeded random churn verified against naive reference Map...")
    src = """module ecs_churn100k.main
use ecs (Component, Entity)
use ecs.world (World, get, insert, register, remove)
use std.rt (heap_live_count, to_int, to_usize)
use std.io (println)

struct Pos { pub x: Int, pub y: Int }
struct Vel { pub dx: Int, pub dy: Int }
impl Component for Pos {}
impl Component for Vel {}

struct RefEnt {
  pub has_pos: Bool
  pub px: Int
  pub py: Int
  pub has_vel: Bool
  pub dx: Int
  pub dy: Int
}

fn next_rng(inout state: U64) -> U64 {
  var x = state
  x = x ^ (x << 13u64)
  x = x ^ (x >> 7u64)
  x = x ^ (x << 17u64)
  state = x
  x
}

fn run_churn() {
  var w = World.new()
  let id_p = register.[Pos](inout w, "pos")
  let id_v = register.[Vel](inout w, "vel")
  var ref_map: Map[U64, RefEnt] = Map.empty()
  var live: List[Entity] = List.with_capacity(2048usize)
  var dead_sample: List[Entity] = List.with_capacity(1024usize)

  var rng = 0x9e3779b97f4a7c15u64
  var pos_count = 0usize
  var vel_count = 0usize

  for step in 0..100000 {
    let r = next_rng(inout rng)
    let op = r % 10u64

    if op <= 2u64 && live.len() < 1024usize {
      // Spawn
      let e = (inout w).spawn_entity() else panic("spawn")
      assert !ref_map.contains(e.raw)
      (inout ref_map).set(e.raw, RefEnt(has_pos: false, px: 0, py: 0, has_vel: false, dx: 0, dy: 0))
      (inout live).push(e)
    } else if op == 3u64 && !live.is_empty() {
      // Despawn random live entity
      let idx = to_usize(next_rng(inout rng)) % live.len()
      let last = live.len() - 1usize
      let e = live[idx]
      live[idx] = live[last]
      let _ = (inout live).pop()
      let st = ref_map.get(e.raw) else panic("ref missing")
      if st.has_pos { pos_count -= 1usize }
      if st.has_vel { vel_count -= 1usize }
      let _ = (inout ref_map).remove(e.raw)
      assert (inout w).despawn(e)
      assert !w.alive(e)
      if dead_sample.len() < 512usize {
        (inout dead_sample).push(e)
      } else {
        dead_sample[to_usize(r) % dead_sample.len()] = e
      }
    } else if op == 4u64 && !live.is_empty() {
      // Insert/overwrite Pos
      let idx = to_usize(next_rng(inout rng)) % live.len()
      let e = live[idx]
      let px = step * 3 - 50000
      let py = step * 5 + 17
      assert insert.[Pos](inout w, e, id_p, Pos(x: px, y: py))
      var st = ref_map.get(e.raw) else panic("ref missing")
      if !st.has_pos { pos_count += 1usize }
      st.has_pos = true
      st.px = px
      st.py = py
      (inout ref_map).set(e.raw, st)
    } else if op == 5u64 && !live.is_empty() {
      // Remove Pos
      let idx = to_usize(next_rng(inout rng)) % live.len()
      let e = live[idx]
      var st = ref_map.get(e.raw) else panic("ref missing")
      let rm = remove.[Pos](inout w, e, id_p)
      if st.has_pos {
        let got = rm else panic("expected pos")
        assert got.x == st.px && got.y == st.py
        st.has_pos = false
        pos_count -= 1usize
        (inout ref_map).set(e.raw, st)
      } else {
        assert rm.is_none()
      }
    } else if op == 6u64 && !live.is_empty() {
      // Insert/overwrite Vel
      let idx = to_usize(next_rng(inout rng)) % live.len()
      let e = live[idx]
      let dx = (step % 97) - 48
      let dy = (step % 53) - 26
      assert insert.[Vel](inout w, e, id_v, Vel(dx: dx, dy: dy))
      var st = ref_map.get(e.raw) else panic("ref missing")
      if !st.has_vel { vel_count += 1usize }
      st.has_vel = true
      st.dx = dx
      st.dy = dy
      (inout ref_map).set(e.raw, st)
    } else if op == 7u64 && !live.is_empty() {
      // Remove Vel
      let idx = to_usize(next_rng(inout rng)) % live.len()
      let e = live[idx]
      var st = ref_map.get(e.raw) else panic("ref missing")
      let rm = remove.[Vel](inout w, e, id_v)
      if st.has_vel {
        let got = rm else panic("expected vel")
        assert got.dx == st.dx && got.dy == st.dy
        st.has_vel = false
        vel_count -= 1usize
        (inout ref_map).set(e.raw, st)
      } else {
        assert rm.is_none()
      }
    } else if op == 8u64 && !live.is_empty() {
      // Verify get against ref_map
      let idx = to_usize(next_rng(inout rng)) % live.len()
      let e = live[idx]
      let st = ref_map.get(e.raw) else panic("ref missing")
      assert w.alive(e)
      match get.[Pos](ref w, e, id_p) {
        .some(p) { assert st.has_pos && p.x == st.px && p.y == st.py }
        .none { assert !st.has_pos }
      }
      match get.[Vel](ref w, e, id_v) {
        .some(v) { assert st.has_vel && v.dx == st.dx && v.dy == st.dy }
        .none { assert !st.has_vel }
      }
    } else if !dead_sample.is_empty() {
      // Verify stale handle still dead
      let d = dead_sample[to_usize(next_rng(inout rng)) % dead_sample.len()]
      assert !w.alive(d)
      assert get.[Pos](ref w, d, id_p).is_none()
      assert !(inout w).despawn(d)
    }

    if step % 10000 == 9999 {
      assert (inout w).sort_columns()
      assert w.entity_count() == live.len()
      assert (w.component_len(id_p) else 999999usize) == pos_count
      assert (w.component_len(id_v) else 999999usize) == vel_count
    }
  }

  // Final exhaustive verification of every live entity against reference map
  assert (inout w).sort_columns()
  assert w.entity_count() == live.len()
  assert (w.component_len(id_p) else 999999usize) == pos_count
  assert (w.component_len(id_v) else 999999usize) == vel_count
  for i in 0usize..live.len() {
    let e = live[i]
    let st = ref_map.get(e.raw) else panic("final ref missing")
    assert w.alive(e)
    match get.[Pos](ref w, e, id_p) {
      .some(p) { assert st.has_pos && p.x == st.px && p.y == st.py }
      .none { assert !st.has_pos }
    }
    match get.[Vel](ref w, e, id_v) {
      .some(v) { assert st.has_vel && v.dx == st.dx && v.dy == st.dy }
      .none { assert !st.has_vel }
    }
  }
  let _ = to_int(live.len())
}

fn main() io {
  run_churn()
  assert heap_live_count() == 0u64
  println("CHURN100K_OK")
}
"""
    res = build_and_run_consumer(compiler, tmp, "ecs_churn100k", src, extra_args=["--release"])
    assert res.stdout.strip() == "CHURN100K_OK", res.stdout
    print("  [PASS] 100,000 seeded random churn operations matched naive reference Map with 0 leaks")


def verify_pack_query_5_and_6_components(compiler: Path, tmp: Path):
    print("[6/9] Testing 5-component and 6-component Pack Queries (breaking the 4-param cliff)...")
    src = """module ecs_pack5.main
use ecs (Component, EMPTY_SENTINEL, Entity)
use ecs.query (Query, QueryCb, forward_query, run_query, smallest_of5, unpack_col)
use ecs.world (World, get, insert, register, restore_column, take_column)
use std.rt (heap_alloc_count, heap_live_count, to_usize)
use std.io (println)

struct A { pub v: Int }
struct B { pub v: Int }
struct C { pub v: Int }
struct D { pub v: Int }
struct E { pub v: Int }
struct F { pub v: Int }

impl Component for A {}
impl Component for B {}
impl Component for C {}
impl Component for D {}
impl Component for E {}
impl Component for F {}

struct Sys5 { pub matched: USize, pub sum: Int }
impl QueryCb[Query[A, B, C, D, E]] for Sys5 {
  fn run(inout self, inout q: Query[A, B, C, D, E]) {
    let driver = smallest_of5(q.cols.0.len(), q.cols.1.len(), q.cols.2.len(), q.cols.3.len(), q.cols.4.len())
    assert driver == 4usize
    let n = q.cols.4.dense.len()
    for i in 0usize..n {
      let slot = q.cols.4.dense_ent[i]
      let i0 = q.cols.0.dense_index_raw(slot)
      if i0 == EMPTY_SENTINEL { continue }
      let i1 = q.cols.1.dense_index_raw(slot)
      if i1 == EMPTY_SENTINEL { continue }
      let i2 = q.cols.2.dense_index_raw(slot)
      if i2 == EMPTY_SENTINEL { continue }
      let i3 = q.cols.3.dense_index_raw(slot)
      if i3 == EMPTY_SENTINEL { continue }
      let tot = q.cols.0.dense[to_usize(i0)].v + q.cols.1.dense[to_usize(i1)].v +
        q.cols.2.dense[to_usize(i2)].v + q.cols.3.dense[to_usize(i3)].v + q.cols.4.dense[i].v
      q.cols.0.dense[to_usize(i0)].v = tot
      self.matched += 1usize
      self.sum += tot
    }
  }
}

struct Sys6 { pub matched: USize, pub sum: Int }
impl QueryCb[Query[A, B, C, D, E, F]] for Sys6 {
  fn run(inout self, inout q: Query[A, B, C, D, E, F]) {
    let n = q.cols.5.dense.len()
    for i in 0usize..n {
      let slot = q.cols.5.dense_ent[i]
      let i0 = q.cols.0.dense_index_raw(slot)
      if i0 == EMPTY_SENTINEL { continue }
      let i1 = q.cols.1.dense_index_raw(slot)
      if i1 == EMPTY_SENTINEL { continue }
      let i2 = q.cols.2.dense_index_raw(slot)
      if i2 == EMPTY_SENTINEL { continue }
      let i3 = q.cols.3.dense_index_raw(slot)
      if i3 == EMPTY_SENTINEL { continue }
      let i4 = q.cols.4.dense_index_raw(slot)
      if i4 == EMPTY_SENTINEL { continue }
      let tot = q.cols.0.dense[to_usize(i0)].v + q.cols.1.dense[to_usize(i1)].v +
        q.cols.2.dense[to_usize(i2)].v + q.cols.3.dense[to_usize(i3)].v +
        q.cols.4.dense[to_usize(i4)].v + q.cols.5.dense[i].v
      q.cols.0.dense[to_usize(i0)].v = tot
      self.matched += 1usize
      self.sum += tot
    }
  }
}

fn run_pack_tests() {
  var w = World.new()
  let ia = register.[A](inout w, "a")
  let ib = register.[B](inout w, "b")
  let ic = register.[C](inout w, "c")
  let id = register.[D](inout w, "d")
  let ie = register.[E](inout w, "e")
  let inf = register.[F](inout w, "f")

  var ents: List[Entity] = List.with_capacity(64usize)
  for k in 0..50 {
    let e = (inout w).spawn_entity() else panic("spawn")
    assert insert.[A](inout w, e, ia, A(v: k))
    if k % 2 == 0 { assert insert.[B](inout w, e, ib, B(v: 10)) }
    if k % 3 == 0 { assert insert.[C](inout w, e, ic, C(v: 100)) }
    if k < 40 { assert insert.[D](inout w, e, id, D(v: 1000)) }
    if k % 6 == 0 && k < 30 { assert insert.[E](inout w, e, ie, E(v: 10000)) }
    if k == 12 || k == 24 { assert insert.[F](inout w, e, inf, F(v: 100000)) }
    (inout ents).push(e)
  }

  // Zero-alloc 5-component Pack Query[A, B, C, D, E] checked out from World
  let a0 = heap_alloc_count()
  let ca = take_column.[A](inout w, ia) else panic("ca")
  // Duplicate checkout of same ComponentId must safely return none
  assert take_column.[A](inout w, ia).is_none()
  let cb = take_column.[B](inout w, ib) else panic("cb")
  let cc = take_column.[C](inout w, ic) else panic("cc")
  let cd = take_column.[D](inout w, id) else panic("cd")
  let ce = take_column.[E](inout w, ie) else panic("ce")
  var q5 = forward_query(Query.[A, B, C, D, E](cols: (ca, cb, cc, cd, ce)))
  var sys5 = Sys5(matched: 0usize, sum: 0)
  run_query(inout q5, inout sys5)
  assert restore_column.[E](inout w, ie, unpack_col(inout q5.cols.4)).is_none()
  assert restore_column.[D](inout w, id, unpack_col(inout q5.cols.3)).is_none()
  assert restore_column.[C](inout w, ic, unpack_col(inout q5.cols.2)).is_none()
  assert restore_column.[B](inout w, ib, unpack_col(inout q5.cols.1)).is_none()
  assert restore_column.[A](inout w, ia, unpack_col(inout q5.cols.0)).is_none()
  assert heap_alloc_count() == a0

  // Matching k in {0, 6, 12, 18, 24}: each adds 11110 -> sum = (0+6+12+18+24) + 5*11110 = 60 + 55550 = 55610
  assert sys5.matched == 5usize && sys5.sum == 55610
  assert (get.[A](ref w, ents[12usize], ia) else A(v: 0)).v == 11122

  // Zero-alloc 6-component Pack Query[A, B, C, D, E, F]
  let a1 = heap_alloc_count()
  let fa = take_column.[A](inout w, ia) else panic("fa")
  let fb = take_column.[B](inout w, ib) else panic("fb")
  let fc = take_column.[C](inout w, ic) else panic("fc")
  let fd = take_column.[D](inout w, id) else panic("fd")
  let fe = take_column.[E](inout w, ie) else panic("fe")
  let ff = take_column.[F](inout w, inf) else panic("ff")
  var q6 = Query.[A, B, C, D, E, F](cols: (fa, fb, fc, fd, fe, ff))
  var sys6 = Sys6(matched: 0usize, sum: 0)
  run_query(inout q6, inout sys6)
  assert restore_column.[F](inout w, inf, unpack_col(inout q6.cols.5)).is_none()
  assert restore_column.[E](inout w, ie, unpack_col(inout q6.cols.4)).is_none()
  assert restore_column.[D](inout w, id, unpack_col(inout q6.cols.3)).is_none()
  assert restore_column.[C](inout w, ic, unpack_col(inout q6.cols.2)).is_none()
  assert restore_column.[B](inout w, ib, unpack_col(inout q6.cols.1)).is_none()
  assert restore_column.[A](inout w, ia, unpack_col(inout q6.cols.0)).is_none()
  assert heap_alloc_count() == a1
  assert sys6.matched == 2usize
  // k=12: 11122 + 11110 + 100000 = 122232; k=24: 11134 + 11110 + 100000 = 122244
  assert sys6.sum == 122232 + 122244
}

fn main() io {
  run_pack_tests()
  assert heap_live_count() == 0u64
  println("PACK5_OK")
}
"""
    res = build_and_run_consumer(compiler, tmp, "ecs_pack5", src, extra_args=["--features", "leak-check"])
    assert res.stdout.strip() == "PACK5_OK", res.stdout
    print("  [PASS] 5-component and 6-component Pack Queries ran with 0 steady-state allocs and 0 leaks")


def verify_commands_events_and_schedule(compiler: Path, tmp: Path):
    print("[7/9] Testing FIFO Commands/CmdBuf flush, EventRing overwrite-oldest & Schedule write-set conflicts...")
    src = """module ecs_sched.main
use ecs (Component, ComponentId)
use ecs.commands (CmdBuf, Commands, ComponentCmd, EventRing, Schedule, SystemSpec)
use ecs.world (World, flush_component_cmds, get, insert, register)
use std.rt (heap_live_count)
use std.io (println)

struct Pos { pub x: Int }
struct Vel { pub dx: Int }
struct Hp { pub val: Int }
impl Component for Pos {}
impl Component for Vel {}
impl Component for Hp {}

resource struct ResTag { pub code: Int, pub drops: Box[Int] }
impl Component for ResTag {}
impl Drop for ResTag {
  fn drop(inout self) { self.drops.set(self.drops.get() + 1) }
}

fn run_sched() {
  let drops = Box.new(0)
  if true {
    var w = World.new()
    let id_p = register.[Pos](inout w, "pos")
    let id_v = register.[Vel](inout w, "vel")
    let id_h = register.[Hp](inout w, "hp")
    let id_r = register.[ResTag](inout w, "res")

    // 1. FIFO structural Commands: despawn(e0) BEFORE spawn(10) reuses slot 0 with gen 2!
    let e0 = (inout w).spawn_entity() else panic("e0")
    assert insert.[Pos](inout w, e0, id_p, Pos(x: 1))
    var cmds = Commands.new()
    (inout cmds).despawn(e0)
    (inout cmds).spawn_entity(10u64)
    (inout cmds).spawn_entity(20u64)
    let out = (inout w).flush_commands(inout cmds)
    assert out.len() == 2usize
    assert out[0usize].0 == 10u64 && out[0usize].1.slot() == 0u32 && out[0usize].1.generation() == 2u32
    assert out[1usize].0 == 20u64 && out[1usize].1.slot() == 1u32 && out[1usize].1.generation() == 1u32

    // 2. FIFO typed ComponentCmd on move-only resource: insert(1) -> insert(2) -> remove -> insert(3)
    var rbuf: CmdBuf[ComponentCmd[ResTag]] = CmdBuf.with_capacity(8usize)
    let target = out[0usize].1
    (inout rbuf).push(ComponentCmd.insert(entity: target, value: ResTag(code: 1, drops: drops)))
    (inout rbuf).push(ComponentCmd.insert(entity: target, value: ResTag(code: 2, drops: drops)))
    (inout rbuf).push(ComponentCmd.remove(entity: target))
    (inout rbuf).push(ComponentCmd.insert(entity: target, value: ResTag(code: 3, drops: drops)))
    let applied = flush_component_cmds.[ResTag](inout w, id_r, inout rbuf)
    assert applied == 4usize && rbuf.is_empty()
    assert drops.get() == 2 && w.has_component(target, id_r)

    // 3. EventRing overwrite-oldest with move-only resources
    if true {
      var ring: EventRing[ResTag] = EventRing.new(2usize)
      (inout ring).push(ResTag(code: 10, drops: drops))
      (inout ring).push(ResTag(code: 20, drops: drops))
      (inout ring).push(ResTag(code: 30, drops: drops)) // evicts 10
      assert ring.overwritten_count() == 1u64 && drops.get() == 3
      let a = (inout ring).pop() else panic("a")
      let b = (inout ring).pop() else panic("b")
      assert a.code == 20 && b.code == 30
    }
    assert drops.get() == 5

    // 4. Schedule stage ordering and write-set disjointness check
    var sched = Schedule.new()
    match (inout sched).add_stage("input") { .ok(_) {} .err(_) { assert false } }
    match (inout sched).add_stage("sim") { .ok(_) {} .err(_) { assert false } }
    match (inout sched).add_parallel_stage("post") { .ok(_) {} .err(_) { assert false } }

    match (inout sched).add_system("sim", SystemSpec.new("move", List.from([id_v]), List.from([id_p]))) {
      .ok(_) {}
      .err(_) { assert false }
    }
    match (inout sched).add_system("sim", SystemSpec.new("damage", List.empty(), List.from([id_h]))) {
      .ok(_) {}
      .err(_) { assert false }
    }
    // Overlapping write on id_p in same stage MUST fail with write_conflict!
    match (inout sched).add_system("sim", SystemSpec.new("clamp_pos", List.empty(), List.from([id_p]))) {
      .err(.write_conflict(stage, existing_system, new_system, component)) {
        assert stage == "sim" && existing_system == "move" && new_system == "clamp_pos" && component == id_p
      }
      _ { assert false }
    }
    // Same component write in later stage succeeds
    match (inout sched).add_system("post", SystemSpec.new("clamp_post", List.empty(), List.from([id_p]))) {
      .ok(_) {}
      .err(_) { assert false }
    }
    // Read-write conflict in parallel stage MUST fail!
    match (inout sched).add_system("post", SystemSpec.new("render_pos", List.from([id_p]), List.from([id_v]))) {
      .err(.read_write_conflict(stage, existing_system, new_system, component)) {
        assert stage == "post" && existing_system == "clamp_post" && new_system == "render_pos" && component == id_p
      }
      _ { assert false }
    }
    let order = sched.execution_order()
    assert order.len() == 3usize
    assert order[0usize] == "sim::move" && order[1usize] == "sim::damage" && order[2usize] == "post::clamp_post"
    let _ = get.[Pos](ref w, target, id_p)
    let _ = ComponentId(index: 0u32)
  }
  // Remaining ResTag(code: 3) dropped when World dropped
  assert drops.get() == 6
}

fn main() io {
  run_sched()
  assert heap_live_count() == 0u64
  println("SCHED_OK")
}
"""
    res = build_and_run_consumer(compiler, tmp, "ecs_sched", src, extra_args=["--features", "leak-check"])
    assert res.stdout.strip() == "SCHED_OK", res.stdout
    print("  [PASS] FIFO Commands/CmdBuf, EventRing overwrite-oldest, and Schedule write-set conflicts verified")


def verify_determinism_and_simulation_interop(compiler: Path, tmp: Path):
    print("[8/9] Testing determinism replay + packages/simulation Model & StateModel adapter round-trip...")
    src = """module ecs_sim.main
use ecs (Component, ComponentId, Entity)
use ecs.world (World, get, insert, register, remove)
use simulation (Model, StateModel)
use simulation.bfs (BfsConfig, explore)
use simulation.runner (run)
use std.io (println)
use std.rt (heap_live_count, to_i32)
use std.proc (exit)

struct Val { pub n: Int }
impl Component for Val {}

// --- Model adapter over a live ECS World ---
resource struct EcsModel {
  world: World
  id_val: ComponentId
  e0: Option[Entity]
  e1: Option[Entity]
  stale: Option[Entity]
  expected_live: USize
  err: String
}

impl EcsModel {
  fn create() -> EcsModel {
    var w = World.with_cap(5u8, 4u32)
    let id = register.[Val](inout w, "val")
    EcsModel(world: w, id_val: id, e0: Option.none, e1: Option.none, stale: Option.none, expected_live: 0usize, err: "")
  }
}

impl Model for EcsModel {
  fn reset(inout self, _seed: U64, _planted: Bool) io {
    var fresh = World.with_cap(5u8, 4u32)
    let id = register.[Val](inout fresh, "val")
    self.world = fresh
    self.id_val = id
    self.e0 = Option.none
    self.e1 = Option.none
    self.stale = Option.none
    self.expected_live = 0usize
    self.err = ""
  }

  fn choices(ref self) -> List[String] {
    var ops: List[String] = List.empty()
    if self.e0.is_none() { (inout ops).push("spawn_0") }
    else { (inout ops).push("despawn_0"); (inout ops).push("inc_0") }
    if self.e1.is_none() { (inout ops).push("spawn_1") }
    else { (inout ops).push("despawn_1") }
    if self.stale.is_some() { (inout ops).push("probe_stale") }
    (inout ops).push("sort")
    ops
  }

  fn act(inout self, action: String) io {
    if action == "spawn_0" {
      let e = (inout self.world).spawn_entity() else { self.err = "spawn_0 failed"; return }
      if !insert.[Val](inout self.world, e, self.id_val, Val(n: 1)) { self.err = "insert_0 failed" }
      self.e0 = Option.some(e)
      self.expected_live += 1usize
    } else if action == "spawn_1" {
      let e = (inout self.world).spawn_entity() else { self.err = "spawn_1 failed"; return }
      if !insert.[Val](inout self.world, e, self.id_val, Val(n: 2)) { self.err = "insert_1 failed" }
      self.e1 = Option.some(e)
      self.expected_live += 1usize
    } else if action == "despawn_0" {
      let e = self.e0 else { return }
      if !(inout self.world).despawn(e) { self.err = "despawn_0 failed" }
      self.stale = Option.some(e)
      self.e0 = Option.none
      self.expected_live -= 1usize
    } else if action == "despawn_1" {
      let e = self.e1 else { return }
      if !(inout self.world).despawn(e) { self.err = "despawn_1 failed" }
      self.stale = Option.some(e)
      self.e1 = Option.none
      self.expected_live -= 1usize
    } else if action == "inc_0" {
      let e = self.e0 else { return }
      let cur = get.[Val](ref self.world, e, self.id_val) else { self.err = "missing val"; return }
      let _ = insert.[Val](inout self.world, e, self.id_val, Val(n: cur.n + 1))
    } else if action == "probe_stale" {
      let s = self.stale else { return }
      if self.world.alive(s) || get.[Val](ref self.world, s, self.id_val).is_some() {
        self.err = "stale handle revived"
      }
    } else if action == "sort" {
      if !(inout self.world).sort_columns() { self.err = "sort failed" }
    }
  }

  fn check(ref self) -> String {
    if self.err != "" { return self.err }
    if self.world.entity_count() != self.expected_live { return "live entity count mismatch" }
    match self.stale {
      .some(s) { if self.world.alive(s) { return "stale entity alive" } }
      .none {}
    }
    ""
  }

  fn snapshot(ref self) -> String {
    self.world.encode_state()
  }
}

// --- Pure StateModel adapter for explicit-state BFS over canonical world.encode_state() ---
struct EcsBfsState {
  pub has_a: Bool
  pub has_b: Bool
  pub val_a: Int
  pub order_ab: Bool
}

struct EcsStateModel {}

fn materialize_world(ref s: EcsBfsState) -> World {
  var w = World.with_tag(1u8)
  let id_v = register.[Val](inout w, "val")
  let ea = (inout w).spawn_entity() else panic("ea")
  let eb = (inout w).spawn_entity() else panic("eb")
  if s.order_ab {
    if s.has_a { let _ = insert.[Val](inout w, ea, id_v, Val(n: s.val_a)) }
    if s.has_b { let _ = insert.[Val](inout w, eb, id_v, Val(n: 9)) }
  } else {
    if s.has_b { let _ = insert.[Val](inout w, eb, id_v, Val(n: 9)) }
    if s.has_a { let _ = insert.[Val](inout w, ea, id_v, Val(n: s.val_a)) }
  }
  if !s.has_a { let _ = (inout w).despawn(ea) }
  if !s.has_b { let _ = (inout w).despawn(eb) }
  assert (inout w).sort_columns()
  w
}

impl StateModel[EcsBfsState] for EcsStateModel {
  fn init(ref self, _planted: Bool) -> EcsBfsState {
    EcsBfsState(has_a: false, has_b: false, val_a: 0, order_ab: true)
  }

  fn actions(ref self, ref state: EcsBfsState) -> List[String] {
    var ops: List[String] = List.empty()
    (inout ops).push("toggle_a")
    (inout ops).push("toggle_b")
    (inout ops).push("flip_order")
    if state.has_a && state.val_a < 2 { (inout ops).push("inc_a") }
    ops
  }

  fn step(ref self, ref state: EcsBfsState, action: String) -> EcsBfsState {
    if action == "toggle_a" {
      return EcsBfsState(has_a: !state.has_a, has_b: state.has_b, val_a: if !state.has_a { 1 } else { 0 }, order_ab: state.order_ab)
    }
    if action == "toggle_b" {
      return EcsBfsState(has_a: state.has_a, has_b: !state.has_b, val_a: state.val_a, order_ab: state.order_ab)
    }
    if action == "flip_order" {
      return EcsBfsState(has_a: state.has_a, has_b: state.has_b, val_a: state.val_a, order_ab: !state.order_ab)
    }
    EcsBfsState(has_a: state.has_a, has_b: state.has_b, val_a: state.val_a + 1, order_ab: state.order_ab)
  }

  fn check(ref self, ref state: EcsBfsState) -> String {
    let w = materialize_world(ref state)
    let want = (if state.has_a { 1usize } else { 0usize }) + (if state.has_b { 1usize } else { 0usize })
    if w.entity_count() != want { return "bfs entity count mismatch" }
    ""
  }

  fn encode(ref self, ref state: EcsBfsState) -> String {
    // Flipping insertion order MUST deduplicate to the EXACT same canonical world.encode_state()!
    let w = materialize_world(ref state)
    w.encode_state()
  }
}

fn verify_bfs_and_replay() io {
  // 1. Explicit-state BFS via packages/simulation StateModel
  let sm = EcsStateModel()
  let cfg = BfsConfig(planted: false, max_states: 256usize, max_depth: 12usize, jobs: 1usize, check_deadlock: false)
  let res = explore.[EcsBfsState, EcsStateModel](ref sm, ref cfg) else panic("bfs failed")
  assert res.status == "pass"
  assert res.states_visited >= 4usize && res.states_visited <= 12usize

  // 2. Determinism replay: two independent worlds with different mutation orders converge byte-identically
  var wa = World.with_tag(9u8)
  let ida = register.[Val](inout wa, "val")
  let a0 = (inout wa).spawn_entity() else panic("a0")
  let a1 = (inout wa).spawn_entity() else panic("a1")
  let a2 = (inout wa).spawn_entity() else panic("a2")
  assert insert.[Val](inout wa, a2, ida, Val(n: 3))
  assert insert.[Val](inout wa, a0, ida, Val(n: 1))
  assert insert.[Val](inout wa, a1, ida, Val(n: 2))
  assert remove.[Val](inout wa, a1, ida).is_some()
  assert (inout wa).despawn(a1)
  assert (inout wa).sort_columns()

  var wb = World.with_tag(9u8)
  let idb = register.[Val](inout wb, "val")
  let b0 = (inout wb).spawn_entity() else panic("b0")
  let b1 = (inout wb).spawn_entity() else panic("b1")
  let b2 = (inout wb).spawn_entity() else panic("b2")
  assert insert.[Val](inout wb, b0, idb, Val(n: 1))
  assert insert.[Val](inout wb, b1, idb, Val(n: 2))
  assert insert.[Val](inout wb, b2, idb, Val(n: 3))
  assert (inout wb).despawn(b1)
  assert (inout wb).sort_columns()
  assert wa.encode_state() == wb.encode_state()
}

fn check_flag() io -> Bool {
  let av = std.env.args()
  av.len() > 1usize && av[1usize] == "--sim-runner"
}

fn main() io {
  if check_flag() {
    verify_bfs_and_replay()
    assert heap_live_count() == 0u64
    println("SIM_INTEROP_OK")
    return
  }
  var model = EcsModel.create()
  match run(inout model, "ecs_world") {
    .ok(code) { exit(to_i32(code)) }
    .err(msg) { println(msg); exit(2i32) }
  }
}
"""
    pkg = make_consumer_pkg(
        tmp,
        "ecs_sim",
        src,
        extra_deps={"simulation": {"path": str(SIM_PACKAGE.resolve())}},
    )
    exe = tmp / "ecs_sim_bin"
    run_cmd([compiler, "build", pkg, "--no-cache", "--human", "-o", exe])

    # Part 1: StateModel BFS + determinism replay
    r1 = run_cmd([exe, "--sim-runner"])
    assert r1.stdout.strip() == "SIM_INTEROP_OK", r1.stdout

    # Part 2: simulation.runner Model record + --replay-record --twice deterministic replay round-trip!
    rec_path = tmp / "ecs_sim_record.json"
    r2 = run_cmd([exe, "--runs", "20", "--max-steps", "20", "--seed", "42", "--fixed", "--record", rec_path, "--json"])
    payload = json.loads(r2.stdout)
    assert payload.get("status") == "pass", payload
    r3 = run_cmd([exe, "--replay-record", rec_path, "--twice", "--json"])
    replay = json.loads(r3.stdout)
    assert replay.get("status") == "pass", replay
    print("  [PASS] simulation.Model (20x20 runs + --replay-record --twice) & StateModel BFS canonical encode_state() verified")


def parse_bench_results(stdout: str):
    rows = {}
    saw_ok = False
    for line in stdout.splitlines():
        line = line.strip()
        if line == "BENCH_OK":
            saw_ok = True
            continue
        if not line.startswith("RESULT "):
            continue
        _, n_s, scen, impl, ops_s, ck_s, allocs_s, ns_s = line.split()
        rows[(int(n_s), scen, impl)] = {
            "ops": int(ops_s),
            "checksum": int(ck_s),
            "allocs": int(allocs_s),
            "ns": int(ns_s),
            "ns_per_op": int(ns_s) / int(ops_s),
        }
    assert saw_ok, f"Missing BENCH_OK in output:\n{stdout}"
    return rows


def verify_bench_rows(rows: dict, label: str):
    for n in (10000, 100000):
        for scen in ("S1", "S2", "S3", "S4"):
            for impl in ("ecs", "b1_soa", "b2_aos"):
                assert (n, scen, impl) in rows, f"{label}: missing {(n, scen, impl)}"
            ck_ecs = rows[(n, scen, "ecs")]["checksum"]
            ck_b1 = rows[(n, scen, "b1_soa")]["checksum"]
            ck_b2 = rows[(n, scen, "b2_aos")]["checksum"]
            assert ck_ecs == ck_b1 == ck_b2, f"{label} ({n}, {scen}): checksum mismatch {ck_ecs} / {ck_b1} / {ck_b2}"
            if scen in ("S2", "S3", "S4"):
                for impl in ("ecs", "b1_soa", "b2_aos"):
                    allocs = rows[(n, scen, impl)]["allocs"]
                    assert allocs == 0, f"{label} ({n}, {scen}, {impl}): expected 0 allocs, got {allocs}"


def print_bench_table(title: str, rows: dict):
    print(f"\n--- {title} ---")
    print(f"{'N':>7} {'Scen':>4} | {'ECS (ns/op)':>12} | {'B1 SoA':>10} | {'B2 AoS':>10} | {'ECS/B1':>7} | {'ECS/B2':>7} | {'Allocs':>6}")
    print("-" * 80)
    for n in (10000, 100000):
        for scen in ("S1", "S2", "S3", "S4"):
            re = rows[(n, scen, "ecs")]
            r1 = rows[(n, scen, "b1_soa")]
            r2 = rows[(n, scen, "b2_aos")]
            ratio1 = re["ns_per_op"] / r1["ns_per_op"] if r1["ns_per_op"] > 0 else 0.0
            ratio2 = re["ns_per_op"] / r2["ns_per_op"] if r2["ns_per_op"] > 0 else 0.0
            print(
                f"{n:>7} {scen:>4} | {re['ns_per_op']:>12.2f} | {r1['ns_per_op']:>10.2f} | "
                f"{r2['ns_per_op']:>10.2f} | {ratio1:>6.2f}x | {ratio2:>6.2f}x | {re['allocs']:>6}"
            )


def verify_benchmarks(compiler: Path, tmp: Path):
    print("[9/9] Building & running packages/ecs/bench on native x86-64 --release AND wasm32 --release...")
    x64_bin = tmp / "ecs_bench_x64"
    run_cmd([compiler, "build", BENCH, "--release", "--no-cache", "--human", "-o", x64_bin])
    x64_res = run_cmd([x64_bin], timeout=180)
    x64_rows = parse_bench_results(x64_res.stdout)
    verify_bench_rows(x64_rows, "x86-64 --release")
    print_bench_table("x86-64 --release (median of 7 runs after 1 warmup)", x64_rows)

    wasm_bin = tmp / "ecs_bench.wasm"
    run_cmd([compiler, "build", BENCH, "--target", "wasm32", "--release", "--no-cache", "--human", "-o", wasm_bin])
    assert os.path.exists(NODE), f"node required for wasm32 WASI execution (not found at {NODE})"
    wasi_js = (
        "const fs = require('fs');\n"
        "const { WASI } = require('wasi');\n"
        f"const buf = fs.readFileSync({str(wasm_bin)!r});\n"
        "if (!WebAssembly.validate(buf)) { console.error('WebAssembly.validate failed'); process.exit(2); }\n"
        "const wasi = new WASI({ version: 'preview1' });\n"
        "const mod = new WebAssembly.Module(buf);\n"
        "const inst = new WebAssembly.Instance(mod, wasi.getImportObject());\n"
        "const rc = wasi.start(inst);\n"
        "if (rc) process.exit(rc);\n"
    )
    wasm_res = run_cmd([NODE, "-e", wasi_js], timeout=180)
    wasm_rows = parse_bench_results(wasm_res.stdout)
    verify_bench_rows(wasm_rows, "wasm32 --release")
    print_bench_table("wasm32 --release via Node WASI (median of 7 runs after 1 warmup)", wasm_rows)

    # Cross-target checksum parity: x86-64 and wasm32 must produce identical checksums!
    for key in x64_rows:
        assert x64_rows[key]["checksum"] == wasm_rows[key]["checksum"], (
            f"x86-64 vs wasm32 checksum mismatch on {key}: "
            f"{x64_rows[key]['checksum']} vs {wasm_rows[key]['checksum']}"
        )
    print("\n  [PASS] Native x86-64 & wasm32 benchmarks verified (checksum parity + 0 steady-state allocs)")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, default=ROOT / "build/sweat-stage2")
    args = parser.parse_args()
    compiler = args.compiler.resolve()
    assert compiler.exists(), f"Compiler not found: {compiler}"

    with tempfile.TemporaryDirectory() as directory:
        tmp = Path(directory)
        verify_safe_modules_forbid_unsafe(compiler, tmp)
        verify_unit_tests(compiler)
        verify_aba_retirement_foreign_and_mismatch(compiler, tmp)
        verify_move_only_drop_accounting(compiler, tmp)
        verify_100k_seeded_churn_against_ref_map(compiler, tmp)
        verify_pack_query_5_and_6_components(compiler, tmp)
        verify_commands_events_and_schedule(compiler, tmp)
        verify_determinism_and_simulation_interop(compiler, tmp)
        verify_benchmarks(compiler, tmp)

    print("\nAll packages/ecs verification suites passed!")


if __name__ == "__main__":
    main()
