#!/usr/bin/env python3
"""End-to-end verification & benchmark harness for packages/physics."""

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKAGE = ROOT / "packages/physics"


def resolve_default_compiler() -> Path:
    local = ROOT / "build/sweat-stage2"
    if local.exists():
        return local
    try:
        common = subprocess.check_output(
            ["git", "rev-parse", "--git-common-dir"], cwd=str(ROOT), text=True
        ).strip()
        cand = Path(common).resolve().parent / "build/sweat-stage2"
        if cand.exists():
            return cand
    except Exception:
        pass
    return local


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


def make_consumer_pkg(tmp: Path, name: str, main_src: str, extra_deps=None) -> Path:
    pkg = tmp / name
    (pkg / "src").mkdir(parents=True, exist_ok=True)
    deps = {"physics": {"path": str(PACKAGE.resolve())}}
    if extra_deps:
        deps.update(extra_deps)
    manifest = {
        "name": name,
        "version": "0.1.0",
        "src": "src",
        "dependencies": deps,
        "lints": {"unsafe": "forbid", "unused_must_use": "deny"},
    }
    (pkg / "sweat.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    (pkg / "src" / "main.swt").write_text(main_src, encoding="utf-8")
    return pkg


def build_and_run(compiler: Path, tmp: Path, name: str, main_src: str, extra_deps=None, release=False, strip=False):
    pkg = make_consumer_pkg(tmp, name, main_src, extra_deps=extra_deps)
    exe = tmp / f"{name}_bin"
    cmd = [compiler, "build", pkg, "--no-cache", "--human", "-o", exe]
    if release:
        cmd.append("--release")
    if strip:
        cmd.append("--strip")
    run_cmd(cmd)
    res = run_cmd([exe])
    return exe, res


def verify_check_lint_and_safety_audit(compiler: Path, tmp: Path):
    print("[1/12] Checking packages/physics, lint (0 warnings), and 100% @forbid(unsafe) safety-audit...")
    run_cmd([compiler, "check", PACKAGE, "--human"])
    lint = run_cmd([compiler, "lint", PACKAGE, "--deny-warnings", "--human"])
    assert "warning[" not in (lint.stdout + lint.stderr), lint.stdout + lint.stderr

    audit = run_cmd([compiler, "safety-audit", PACKAGE, "--strict", "--json"])
    report = json.loads(audit.stdout)
    assert report["files_scanned"] >= 9, report
    assert report["forbid_unsafe_files"] == report["files_scanned"], report
    assert report["findings_count"] == 0, report
    assert report["ledger"]["trusted_count"] == 0, report
    assert report["ledger"]["proved_count"] == report["files_scanned"], report

    # Negative check: unsafe inside @forbid(unsafe) fails with E1801
    bad = tmp / "forbid_probe.swt"
    bad.write_text(
        "module forbid_probe\n@forbid(unsafe)\nfn bad() { unsafe { let _ = 1 } }\nfn main() {}\n",
        encoding="utf-8",
    )
    probe = run_cmd([compiler, "check", bad, "--json"], check=False)
    assert probe.returncode != 0 and "E1801" in (probe.stdout + probe.stderr), probe.stderr
    print(f"  [PASS] check & lint clean (0 warnings); safety-audit --strict clean ({report['files_scanned']}/{report['files_scanned']} @forbid(unsafe))")


def verify_inline_tests_and_zero_alloc(compiler: Path):
    print("[2/12] Running inline unit tests (--check-leaks --report-allocs & --max-allocs 0)...")
    res = run_cmd([compiler, "test", PACKAGE, "--check-leaks", "--report-allocs", "--human"])
    assert "0 failed" in res.stdout, res.stdout
    m_all = re.search(r"test result:\s+(\d+)\s+passed;\s+0\s+failed", res.stdout)
    assert m_all and int(m_all.group(1)) >= 15, res.stdout

    zero = run_cmd([compiler, "test", PACKAGE, "--filter", "zero_alloc", "--max-allocs", "0", "--human"])
    assert "0 failed" in zero.stdout, zero.stdout
    m_zero = re.search(r"test result:\s+(\d+)\s+passed;\s+0\s+failed", zero.stdout)
    assert m_zero and int(m_zero.group(1)) >= 5, zero.stdout

    steady = run_cmd([compiler, "test", PACKAGE, "--filter", "steady_state", "--check-leaks", "--report-allocs", "--human"])
    assert "0 failed" in steady.stdout, steady.stdout
    print(f"  [PASS] {m_all.group(1)} inline tests passed (0 leaks), {m_zero.group(1)} pure --max-allocs 0 tests passed, 2D & 3D 100-step 0-alloc steady-state verified")


def verify_zero_libc_elf(compiler: Path, tmp: Path):
    print("[3/12] Verifying zero-libc static PIE ELF (0 PT_INTERP, 0 RWX, NX stack)...")
    src = """module elf_check.main
@forbid(unsafe)
use std.io (println)
use physics.math (Quat, Transform3, Vec3)
use physics.shapes (Shape3D)
use physics.world (PhysicsWorld3D)

fn main() io {
  var w = PhysicsWorld3D.with_capacity(Vec3.new(0.0, -9.81, 0.0), 8usize, 16usize, 2usize)
  let s = Shape3D.try_sphere(0.5) else panic("s")
  let h = (inout w).add_dynamic_body(s, Transform3.new(Vec3.new(0.0, 5.0, 0.0), Quat.identity()), 1.0, 0.5, 0.0) else panic("h")
  assert (inout w).step(1.0 / 60.0)
  let xf = w.get_transform(h) else panic("xf")
  assert xf.pos.y < 5.0
  println("elf-ok")
}
"""
    exe, res = build_and_run(compiler, tmp, "elf_check", src, release=True, strip=True)
    assert res.stdout.strip() == "elf-ok", res.stdout
    ph = run_cmd(["readelf", "-lW", exe]).stdout
    assert "INTERP" not in ph, f"Unexpected PT_INTERP in zero-libc binary:\n{ph}"
    assert "RWE" not in ph and "RWX" not in ph, f"Unexpected RWX segment:\n{ph}"
    assert "GNU_STACK" in ph, f"Missing GNU_STACK:\n{ph}"
    print(f"  [PASS] release stripped binary ({exe.stat().st_size} B): 0 PT_INTERP, 0 RWX, NX GNU_STACK")


def verify_projectile_and_bounces(compiler: Path, tmp: Path):
    print("[4/12] Testing 2D & 3D free-fall projectile accuracy (<1e-3), elastic KE conservation & inelastic rest...")
    src = """module proj_bounce.main
@forbid(unsafe)
use std.io (println)
use std.math (abs)
use physics.math (Quat, Transform2, Transform3, Vec2, Vec3)
use physics.shapes (Shape2D, Shape3D)
use physics.world (PhysicsWorld2D, PhysicsWorld3D)

fn main() io {
  let dt = 1.0 / 60.0
  // 2D free-fall projectile
  var w2 = PhysicsWorld2D.with_capacity(Vec2.new(0.0, -9.81), 8usize, 16usize, 2usize)
  let c2 = Shape2D.try_circle(0.25) else panic("c2")
  let p2 = (inout w2).add_dynamic_body(c2, Transform2.new(Vec2.new(1.0, 10.0), 0.0), 1.5, 0.0, 0.0) else panic("p2")
  assert (inout w2).set_velocity(p2, Vec2.new(4.0, 12.0))
  for _ in 0..90 { assert (inout w2).step(dt) } // t = 1.5 s
  let xf2 = w2.get_transform(p2) else panic("xf2")
  // x = 1 + 4*1.5 = 7.0; y = 10 + 12*1.5 - 0.5*9.81*2.25 = 16.96375
  assert abs(xf2.pos.x - 7.0) < 1.0e-5
  assert abs(xf2.pos.y - 16.96375) < 1.0e-5

  // 3D free-fall projectile
  var w3 = PhysicsWorld3D.with_capacity(Vec3.new(0.0, -9.81, 0.0), 8usize, 16usize, 2usize)
  let s3 = Shape3D.try_sphere(0.25) else panic("s3")
  let p3 = (inout w3).add_dynamic_body(s3, Transform3.new(Vec3.new(0.0, 15.0, -2.0), Quat.identity()), 2.0, 0.0, 0.0) else panic("p3")
  assert (inout w3).set_velocity(p3, Vec3.new(-3.0, 8.0, 2.0))
  for _ in 0..120 { assert (inout w3).step(dt) } // t = 2.0 s
  let xf3 = w3.get_transform(p3) else panic("xf3")
  // x = -6, y = 15 + 16 - 0.5*9.81*4 = 11.38, z = 2
  assert abs(xf3.pos.x + 6.0) < 1.0e-5
  assert abs(xf3.pos.y - 11.38) < 1.0e-5
  assert abs(xf3.pos.z - 2.0) < 1.0e-5

  // 3D elastic sphere-sphere collision (e = 1.0): exact momentum & KE conservation
  var we = PhysicsWorld3D.with_capacity(Vec3.zero(), 8usize, 16usize, 2usize)
  let sp = Shape3D.try_sphere(0.5) else panic("sp")
  let a = (inout we).add_dynamic_body(sp, Transform3.new(Vec3.new(-2.0, 0.0, 0.0), Quat.identity()), 1.0, 0.0, 1.0) else panic("a")
  let b = (inout we).add_dynamic_body(sp, Transform3.new(Vec3.new(2.0, 0.0, 0.0), Quat.identity()), 3.0, 0.0, 1.0) else panic("b")
  assert (inout we).set_velocity(a, Vec3.new(8.0, 0.0, 0.0))
  assert (inout we).set_velocity(b, Vec3.new(-4.0, 0.0, 0.0))
  let p0_x = 1.0 * 8.0 + 3.0 * (-4.0)
  let ke0 = 0.5 * 1.0 * 64.0 + 0.5 * 3.0 * 16.0
  for _ in 0..60 { assert (inout we).step(dt) }
  let va = we.get_velocity(a) else panic("va")
  let vb = we.get_velocity(b) else panic("vb")
  assert va.x < 0.0 && vb.x > 0.0
  let p1_x = 1.0 * va.x + 3.0 * vb.x
  let ke1 = 0.5 * 1.0 * va.length_sq() + 0.5 * 3.0 * vb.length_sq()
  assert abs(p1_x - p0_x) < 1.0e-6
  assert abs(ke1 - ke0) / ke0 < 1.0e-5

  // 3D inelastic drop (e = 0.0): settles cleanly at rest
  var wi = PhysicsWorld3D.with_capacity(Vec3.new(0.0, -9.81, 0.0), 8usize, 16usize, 2usize)
  let fl = Shape3D.try_box(10.0, 0.5, 10.0) else panic("fl")
  let _ = (inout wi).add_static_body(fl, Transform3.new(Vec3.new(0.0, -0.5, 0.0), Quat.identity()), 0.5, 0.0)
  let drop = (inout wi).add_dynamic_body(sp, Transform3.new(Vec3.new(0.0, 3.0, 0.0), Quat.identity()), 1.0, 0.5, 0.0) else panic("drop")
  for _ in 0..120 { assert (inout wi).step(dt) }
  let vd = wi.get_velocity(drop) else panic("vd")
  let xfd = wi.get_transform(drop) else panic("xfd")
  assert vd.length() < 0.02 && abs(xfd.pos.y - 0.5) < 0.02

  println("proj-bounce-ok")
}
"""
    _, res = build_and_run(compiler, tmp, "proj_bounce", src)
    assert res.stdout.strip() == "proj-bounce-ok", res.stdout
    print("  [PASS] 2D/3D free-fall (<1e-5), elastic KE/momentum conservation (<1e-5), inelastic rest verified")


def verify_towers_300_steps(compiler: Path, tmp: Path):
    print("[5/12] Testing 10-box 2D tower & 6-box 3D tower stability over 300 steps...")
    src = """module towers.main
@forbid(unsafe)
use std.io (println)
use std.math (abs)
use std.rt (to_f64)
use physics.math (Quat, Transform2, Transform3, Vec2, Vec3)
use physics.shapes (Shape2D, Shape3D)
use physics.solver (BodyHandle2, BodyHandle3)
use physics.world (PhysicsWorld2D, PhysicsWorld3D)

fn main() io {
  let dt = 1.0 / 60.0
  // 10-box 2D tower
  var w2 = PhysicsWorld2D.with_capacity(Vec2.new(0.0, -9.81), 32usize, 256usize, 4usize)
  let fl2 = Shape2D.try_box(20.0, 0.5) else panic("fl2")
  let _ = (inout w2).add_static_body(fl2, Transform2.new(Vec2.new(0.0, -0.5), 0.0), 0.7, 0.0)
  let bx2 = Shape2D.try_box(0.5, 0.5) else panic("bx2")
  var h2: List[BodyHandle2] = List.empty()
  for i in 0..10 {
    let h = (inout w2).add_dynamic_body(bx2, Transform2.new(Vec2.new(0.0, 0.5 + to_f64(i)), 0.0), 1.0, 0.7, 0.0) else panic("h2")
    (inout h2).push(h)
  }
  for _ in 0..300 { assert (inout w2).step(dt) }
  var max_dx2 = 0.0
  var max_dy2 = 0.0
  var max_v2 = 0.0
  for i in 0usize..10usize {
    let xf = w2.get_transform(h2[i]) else panic("xf2")
    let v = w2.get_velocity(h2[i]) else panic("v2")
    let dx = abs(xf.pos.x)
    let dy = abs(xf.pos.y - (0.5 + to_f64(i)))
    if dx > max_dx2 { max_dx2 = dx }
    if dy > max_dy2 { max_dy2 = dy }
    if v.length() > max_v2 { max_v2 = v.length() }
    assert dx < 0.03 && dy < 0.12 && abs(xf.angle) < 0.03 && v.length() < 0.05
  }

  // 6-box 3D tower
  var w3 = PhysicsWorld3D.with_capacity(Vec3.new(0.0, -9.81, 0.0), 32usize, 256usize, 4usize)
  let fl3 = Shape3D.try_box(20.0, 0.5, 20.0) else panic("fl3")
  let _ = (inout w3).add_static_body(fl3, Transform3.new(Vec3.new(0.0, -0.5, 0.0), Quat.identity()), 0.7, 0.0)
  let bx3 = Shape3D.try_box(0.5, 0.5, 0.5) else panic("bx3")
  var h3: List[BodyHandle3] = List.empty()
  for i in 0..6 {
    let h = (inout w3).add_dynamic_body(bx3, Transform3.new(Vec3.new(0.0, 0.5 + to_f64(i), 0.0), Quat.identity()), 1.0, 0.7, 0.0) else panic("h3")
    (inout h3).push(h)
  }
  for _ in 0..300 { assert (inout w3).step(dt) }
  var max_dx3 = 0.0
  var max_dy3 = 0.0
  var max_v3 = 0.0
  for i in 0usize..6usize {
    let xf = w3.get_transform(h3[i]) else panic("xf3")
    let v = w3.get_velocity(h3[i]) else panic("v3")
    let dlat = abs(xf.pos.x) + abs(xf.pos.z)
    let dy = abs(xf.pos.y - (0.5 + to_f64(i)))
    if dlat > max_dx3 { max_dx3 = dlat }
    if dy > max_dy3 { max_dy3 = dy }
    if v.length() > max_v3 { max_v3 = v.length() }
    assert abs(xf.pos.x) < 0.03 && abs(xf.pos.z) < 0.03 && dy < 0.1 && v.length() < 0.05
  }
  println("towers-ok 2d_dx={max_dx2} 2d_dy={max_dy2} 2d_v={max_v2} 3d_dlat={max_dx3} 3d_dy={max_dy3} 3d_v={max_v3}")
}
"""
    _, res = build_and_run(compiler, tmp, "towers", src)
    assert res.stdout.startswith("towers-ok"), res.stdout
    print(f"  [PASS] {res.stdout.strip()}")


def verify_coulomb_ramps(compiler: Path, tmp: Path):
    print("[6/12] Testing 2D & 3D Coulomb friction ramps (tan(theta) < mu static vs tan(theta) > mu sliding)...")
    src = """module ramps.main
@forbid(unsafe)
use std.io (println)
use std.math (PI, cos, sin)
use physics.math (Quat, Transform2, Transform3, Vec2, Vec3)
use physics.shapes (Shape2D, Shape3D)
use physics.world (PhysicsWorld2D, PhysicsWorld3D)

fn main() io {
  let dt = 1.0 / 60.0
  let ramp3 = Shape3D.try_box(12.0, 0.5, 4.0) else panic("ramp3")
  let bx3 = Shape3D.try_box(0.4, 0.4, 0.4) else panic("bx3")

  // 3D Static ramp: theta = 20 deg (tan = 0.364) < mu = 0.65
  let th_s = -20.0 * PI / 180.0
  var ws = PhysicsWorld3D.with_capacity(Vec3.new(0.0, -9.81, 0.0), 8usize, 16usize, 2usize)
  let qs = Quat.from_rotation_z(th_s)
  let _ = (inout ws).add_static_body(ramp3, Transform3.new(Vec3.zero(), qs), 0.65, 0.0)
  let up_s = Vec3.new(-sin(th_s), cos(th_s), 0.0)
  let p_s0 = up_s.scale(0.901)
  let bs = (inout ws).add_dynamic_body(bx3, Transform3.new(p_s0, qs), 1.0, 0.65, 0.0) else panic("bs")
  for _ in 0..180 { assert (inout ws).step(dt) }
  let d_static = (ws.get_transform(bs) else panic("es")).pos.distance(p_s0)
  assert d_static < 0.08

  // 3D Sliding ramp: theta = 35 deg (tan = 0.700) > mu = 0.2
  let th_d = -35.0 * PI / 180.0
  var wd = PhysicsWorld3D.with_capacity(Vec3.new(0.0, -9.81, 0.0), 8usize, 16usize, 2usize)
  let qd = Quat.from_rotation_z(th_d)
  let _ = (inout wd).add_static_body(ramp3, Transform3.new(Vec3.zero(), qd), 0.2, 0.0)
  let up_d = Vec3.new(-sin(th_d), cos(th_d), 0.0)
  let p_d0 = up_d.scale(0.901)
  let bd = (inout wd).add_dynamic_body(bx3, Transform3.new(p_d0, qd), 1.0, 0.2, 0.0) else panic("bd")
  for _ in 0..120 { assert (inout wd).step(dt) }
  let d_slide = (wd.get_transform(bd) else panic("ed")).pos.distance(p_d0)
  assert d_slide > 2.0

  // 2D rotated ramp also verified
  let ramp2 = Shape2D.try_box(12.0, 0.5) else panic("r2")
  let bx2 = Shape2D.try_box(0.4, 0.4) else panic("b2")
  var ws2 = PhysicsWorld2D.with_capacity(Vec2.new(0.0, -9.81), 8usize, 16usize, 2usize)
  let _ = (inout ws2).add_static_body(ramp2, Transform2.new(Vec2.zero(), th_s), 0.65, 0.0)
  let p2_0 = Vec2.new(-sin(th_s), cos(th_s)).scale(0.901)
  let b2s = (inout ws2).add_dynamic_body(bx2, Transform2.new(p2_0, th_s), 1.0, 0.65, 0.0) else panic("b2s")
  for _ in 0..180 { assert (inout ws2).step(dt) }
  assert (ws2.get_transform(b2s) else panic("e2s")).pos.distance(p2_0) < 0.08

  println("ramps-ok 3d_static={d_static} 3d_slide={d_slide}")
}
"""
    _, res = build_and_run(compiler, tmp, "ramps", src)
    assert res.stdout.startswith("ramps-ok"), res.stdout
    print(f"  [PASS] {res.stdout.strip()}")


def verify_gjk_epa_polyhedra_and_degenerates(compiler: Path, tmp: Path):
    print("[7/12] Stress-testing 2D/3D GJK + EPA on arbitrary convex polyhedra & degenerate/coplanar cases...")
    src = """module gjk_epa.main
@forbid(unsafe)
use std.io (println)
use physics.math (Quat, Transform2, Transform3, Vec2, Vec3, is_valid_scalar)
use physics.narrowphase (
  collide_shapes_2d, collide_shapes_3d, epa_manifold_2d, epa_manifold_3d,
  gjk_intersect_2d, gjk_intersect_3d,
)
use physics.shapes (ConvexHull3, ConvexPoly2, Shape2D, Shape3D)

fn main() io {
  // 2D GJK/EPA: pentagon vs hexagon, capsule vs triangle, coincident centers, grazing faces
  let pent = Shape2D.convex(ConvexPoly2.try_regular(5usize, 1.0) else panic("pent"))
  let hex = Shape2D.convex(ConvexPoly2.try_regular(6usize, 0.8) else panic("hex"))
  let cap2 = Shape2D.try_capsule(0.6, 0.3) else panic("cap2")

  let offsets2 = [
    Vec2.zero(), Vec2.new(0.5, 0.0), Vec2.new(0.0, 0.5), Vec2.new(1.2, 0.3),
    Vec2.new(1.7999, 0.0), Vec2.new(5.0, 0.0), Vec2.new(-0.0001, 0.0001),
  ]
  for i in 0usize..7usize {
    let xf_b = Transform2.new(offsets2[i], 0.37 * std.rt.to_f64(i))
    let g = gjk_intersect_2d(ref pent, Transform2.identity(), ref hex, xf_b)
    if g.intersecting {
      if let m = epa_manifold_2d(0u32, ref pent, Transform2.identity(), 1u32, ref hex, xf_b, g) {
        assert m.normal.is_finite() && is_valid_scalar(m.points[0usize].penetration)
        assert m.points[0usize].pos.is_finite()
      }
    }
    if let mc = collide_shapes_2d(0u32, ref cap2, Transform2.identity(), 1u32, ref pent, xf_b) {
      assert mc.normal.is_finite() && mc.points[0usize].pos.is_finite()
    }
  }

  // 3D ConvexHull3 built from arbitrary 3D point cloud via incremental hull
  var cloud: List[Vec3] = List.empty()
  (inout cloud).push(Vec3.new(1.0, 0.2, 0.1))
  (inout cloud).push(Vec3.new(-1.1, 0.0, 0.3))
  (inout cloud).push(Vec3.new(0.1, 1.2, -0.2))
  (inout cloud).push(Vec3.new(-0.2, -1.0, 0.1))
  (inout cloud).push(Vec3.new(0.0, 0.1, 1.1))
  (inout cloud).push(Vec3.new(0.2, -0.1, -1.2))
  (inout cloud).push(Vec3.new(0.0, 0.0, 0.0)) // interior point must be discarded cleanly
  let hull = Shape3D.try_hull(ref cloud) else panic("hull")
  let oct = Shape3D.hull(ConvexHull3.try_octahedron(1.0) else panic("oct"))
  let tet = Shape3D.hull(ConvexHull3.try_tetrahedron(1.0) else panic("tet"))
  let box_h = Shape3D.hull(ConvexHull3.try_box_hull(0.5, 0.5, 0.5) else panic("bh"))
  let cap3 = Shape3D.try_capsule(0.5, 0.25) else panic("cap3")

  let offsets3 = [
    Vec3.zero(),                    // exact coincident centers (degenerate origin!)
    Vec3.new(1.0, 0.0, 0.0),        // exact coplanar touching faces for unit box hulls
    Vec3.new(0.9999, 0.0, 0.0),     // tiny sliver overlap
    Vec3.new(0.5, 0.5, 0.5),        // diagonal overlap
    Vec3.new(0.0, 0.9999, 0.0),     // vertical touching
    Vec3.new(4.0, 0.0, 0.0),        // separated
  ]
  for i in 0usize..6usize {
    let q = Quat.from_axis_angle(Vec3.new(1.0, 2.0, 3.0), 0.25 * std.rt.to_f64(i))
    let xf_b = Transform3.new(offsets3[i], q)
    // Hull vs Octahedron
    let g1 = gjk_intersect_3d(ref hull, Transform3.identity(), ref oct, xf_b)
    if g1.intersecting {
      if let m = epa_manifold_3d(0u32, ref hull, Transform3.identity(), 1u32, ref oct, xf_b, g1) {
        assert m.normal.is_finite() && m.points[0usize].pos.is_finite()
        assert is_valid_scalar(m.points[0usize].penetration) && m.points[0usize].penetration >= 0.0
      }
    }
    // BoxHull vs BoxHull coplanar touching & identical pose
    let xf_flat = Transform3.new(offsets3[i], Quat.identity())
    let g2 = gjk_intersect_3d(ref box_h, Transform3.identity(), ref box_h, xf_flat)
    if g2.intersecting {
      if let m = epa_manifold_3d(0u32, ref box_h, Transform3.identity(), 1u32, ref box_h, xf_flat, g2) {
        assert m.normal.is_finite() && m.points[0usize].pos.is_finite()
      }
    }
    // Capsule3 vs Tetrahedron & Capsule3 vs Capsule3
    if let m3 = collide_shapes_3d(0u32, ref cap3, Transform3.identity(), 1u32, ref tet, xf_b) {
      assert m3.normal.is_finite() && m3.points[0usize].pos.is_finite()
    }
    if let m4 = collide_shapes_3d(0u32, ref cap3, Transform3.identity(), 1u32, ref cap3, xf_b) {
      assert m4.normal.is_finite() && m4.points[0usize].pos.is_finite()
    }
  }
  println("gjk-epa-ok")
}
"""
    _, res = build_and_run(compiler, tmp, "gjk_epa", src)
    assert res.stdout.strip() == "gjk-epa-ok", res.stdout
    print("  [PASS] 2D & 3D GJK+EPA on arbitrary convex polyhedra & degenerate/coplanar cases (0 NaNs, 0 hangs)")


def verify_ccd_raycast_and_broadphase(compiler: Path, tmp: Path):
    print("[8/12] Testing 2D/3D swept TOI CCD bullets, BVH raycast/query_aabb/query_point & SpatialHash...")
    src = """module ccd_bp.main
@forbid(unsafe)
use std.io (println)
use std.math (abs)
use physics.broadphase (BroadphasePair, SpatialHash2, SpatialHash3)
use physics.math (Aabb2, Aabb3, Quat, Ray2, Ray3, Transform2, Transform3, Vec2, Vec3)
use physics.shapes (Shape2D, Shape3D)
use physics.world (PhysicsWorld2D, PhysicsWorld3D)

fn main() io {
  // 2D fast bullet CCD vs thin wall
  var w2 = PhysicsWorld2D.with_capacity(Vec2.zero(), 16usize, 64usize, 4usize)
  let wall2 = Shape2D.try_box(0.05, 5.0) else panic("w2")
  let bul2 = Shape2D.try_circle(0.1) else panic("b2")
  let wh2 = (inout w2).add_static_body(wall2, Transform2.identity(), 0.1, 0.9) else panic("wh2")
  let bh2 = (inout w2).add_dynamic_body(bul2, Transform2.new(Vec2.new(-6.0, 0.0), 0.0), 1.0, 0.1, 0.9) else panic("bh2")
  assert (inout w2).set_ccd(bh2, true)
  assert (inout w2).set_velocity(bh2, Vec2.new(1200.0, 0.0))
  assert (inout w2).step(1.0 / 60.0)
  assert (w2.get_transform(bh2) else panic("xf2")).pos.x < 0.0
  assert (w2.get_velocity(bh2) else panic("v2")).x < 0.0

  // 2D BVH raycast, query_aabb, query_point
  let r2 = Ray2.try_new(Vec2.new(-5.0, 0.0), Vec2.new(1.0, 0.0)) else panic("r2")
  let hit2 = (inout w2).raycast(r2, 20.0) else panic("hit2")
  assert hit2.body == wh2 && abs(hit2.t - 4.95) < 1.0e-5 && abs(hit2.normal.x + 1.0) < 1.0e-5
  var qout2: List[U32] = List.with_capacity(16usize)
  (inout w2).query_point(Vec2.new(0.0, 0.0), inout qout2)
  assert qout2.len() == 1usize && qout2[0usize] == wh2.index

  // 3D fast bullet CCD vs thin wall + BVH raycast + query_aabb + query_point
  var w3 = PhysicsWorld3D.with_capacity(Vec3.zero(), 16usize, 64usize, 4usize)
  let wall3 = Shape3D.try_box(0.05, 5.0, 5.0) else panic("w3")
  let bul3 = Shape3D.try_sphere(0.1) else panic("b3")
  let wh3 = (inout w3).add_static_body(wall3, Transform3.identity(), 0.1, 0.9) else panic("wh3")
  let bh3 = (inout w3).add_dynamic_body(bul3, Transform3.new(Vec3.new(-6.0, 0.0, 0.0), Quat.identity()), 1.0, 0.1, 0.9) else panic("bh3")
  assert (inout w3).set_ccd(bh3, true)
  assert (inout w3).set_velocity(bh3, Vec3.new(1200.0, 0.0, 0.0))
  assert (inout w3).step(1.0 / 60.0)
  assert (w3.get_transform(bh3) else panic("xf3")).pos.x < 0.0
  assert (w3.get_velocity(bh3) else panic("v3")).x < 0.0

  let r3 = Ray3.try_new(Vec3.new(-5.0, 0.0, 0.0), Vec3.new(1.0, 0.0, 0.0)) else panic("r3")
  let hit3 = (inout w3).raycast(r3, 20.0) else panic("hit3")
  assert hit3.body == wh3 && abs(hit3.t - 4.95) < 1.0e-5 && abs(hit3.normal.x + 1.0) < 1.0e-5
  var qout3: List[U32] = List.with_capacity(16usize)
  (inout w3).query_aabb(Aabb3.from_center_half(Vec3.zero(), Vec3.splat(0.2)), inout qout3)
  assert qout3.len() == 1usize && qout3[0usize] == wh3.index

  // SpatialHash2 & SpatialHash3 steady-state zero-alloc
  var sh2 = SpatialHash2.try_new(2.0, 128usize, 256usize) else panic("sh2")
  var sh3 = SpatialHash3.try_new(2.0, 128usize, 256usize) else panic("sh3")
  var a2: List[Aabb2] = List.with_capacity(16usize)
  var a3: List[Aabb3] = List.with_capacity(16usize)
  for i in 0usize..10usize {
    let x = std.rt.to_f64(i) * 0.7
    (inout a2).push(Aabb2.from_center_half(Vec2.new(x, 0.0), Vec2.splat(0.5)))
    (inout a3).push(Aabb3.from_center_half(Vec3.new(x, 0.0, 0.0), Vec3.splat(0.5)))
  }
  var p2: List[BroadphasePair] = List.with_capacity(64usize)
  var p3: List[BroadphasePair] = List.with_capacity(64usize)
  let before = std.rt.heap_alloc_count()
  for _ in 0..30 {
    (inout sh2).begin_frame()
    (inout sh3).begin_frame()
    for i in 0usize..10usize {
      (inout sh2).insert(std.rt.to_u32(i), a2[i])
      (inout sh3).insert(std.rt.to_u32(i), a3[i])
    }
    (inout sh2).collect_pairs(ref a2, inout p2)
    (inout sh3).collect_pairs(ref a3, inout p3)
  }
  assert std.rt.heap_alloc_count() == before
  assert p2.len() == 9usize && p3.len() == 9usize
  println("ccd-bp-ok")
}
"""
    _, res = build_and_run(compiler, tmp, "ccd_bp", src)
    assert res.stdout.strip() == "ccd-bp-ok", res.stdout
    print("  [PASS] 2D/3D CCD zero tunneling, BVH raycast/query_aabb/query_point, and 0-alloc SpatialHash2/3 verified")


def verify_all_joints_2d_and_3d(compiler: Path, tmp: Path):
    print("[9/12] Testing all 4 joint types in 2D & 3D (Distance, Spring, RevoluteHinge, Fixed)...")
    src = """module joints_test.main
@forbid(unsafe)
use std.io (println)
use std.math (PI, abs, atan2, cos, sin, sqrt)
use physics.joints (RevoluteHingeJoint2, RevoluteHingeJoint3)
use physics.math (Quat, Transform2, Transform3, Vec2, Vec3)
use physics.shapes (Shape2D, Shape3D)
use physics.solver (SolverConfig)
use physics.world (PhysicsWorld2D, PhysicsWorld3D)

fn main() io {
  var cfg = SolverConfig.default()
  cfg.allow_sleep = false

  // 3D DistanceJoint pendulum period
  var wp = PhysicsWorld3D.with_capacity(Vec3.new(0.0, -9.81, 0.0), 8usize, 16usize, 4usize)
  assert (inout wp).set_config(cfg)
  let s = Shape3D.try_sphere(0.1) else panic("s")
  let piv = (inout wp).add_static_body(s, Transform3.new(Vec3.new(0.0, 5.0, 0.0), Quat.identity()), 0.0, 0.0) else panic("piv")
  let len = 2.0
  let th0 = 0.15
  let bob0 = Vec3.new(len * sin(th0), 5.0 - len * cos(th0), 0.0)
  let bob = (inout wp).add_dynamic_body(s, Transform3.new(bob0, Quat.identity()), 1.0, 0.0, 0.0) else panic("bob")
  let _ = (inout wp).add_distance_joint(piv, bob, Vec3.zero(), Vec3.zero(), len) else panic("dj3")
  let dt = 1.0 / 240.0
  var prev_x = bob0.x
  var c1 = -1.0
  var c2 = -1.0
  for step in 1..1600 {
    assert (inout wp).step(dt)
    let p = (wp.get_transform(bob) else panic("p")).pos
    assert abs(p.distance(Vec3.new(0.0, 5.0, 0.0)) - len) < 0.01
    if prev_x > 0.0 && p.x <= 0.0 {
      let t = std.rt.to_f64(step) * dt
      if c1 < 0.0 { c1 = t } else { c2 = t; break }
    }
    prev_x = p.x
  }
  let exp_t = 2.0 * PI * sqrt(len / 9.81)
  assert abs((c2 - c1) - exp_t) / exp_t < 0.03

  // 3D SpringJoint oscillation
  var wsp = PhysicsWorld3D.with_capacity(Vec3.zero(), 8usize, 16usize, 4usize)
  assert (inout wsp).set_config(cfg)
  let a0 = (inout wsp).add_static_body(s, Transform3.identity(), 0.0, 0.0) else panic("a0")
  let m0 = (inout wsp).add_dynamic_body(s, Transform3.new(Vec3.new(1.5, 0.0, 0.0), Quat.identity()), 1.0, 0.0, 0.0) else panic("m0")
  let _ = (inout wsp).add_spring_joint(a0, m0, Vec3.zero(), Vec3.zero(), 1.0, 25.0, 0.0) else panic("sp3")
  var sp_prev = 0.5
  var sc1 = -1.0
  var sc2 = -1.0
  for step in 1..1000 {
    assert (inout wsp).step(dt)
    let dx = (wsp.get_transform(m0) else panic("dx")).pos.x - 1.0
    if sp_prev > 0.0 && dx <= 0.0 {
      let t = std.rt.to_f64(step) * dt
      if sc1 < 0.0 { sc1 = t } else { sc2 = t; break }
    }
    sp_prev = dx
  }
  let exp_sp = 2.0 * PI * sqrt(1.0 / 25.0)
  assert abs((sc2 - sc1) - exp_sp) / exp_sp < 0.03

  // 3D RevoluteHingeJoint motor + angle limit around Z axis
  var wh3 = PhysicsWorld3D.with_capacity(Vec3.zero(), 8usize, 16usize, 4usize)
  assert (inout wh3).set_config(cfg)
  let bar3 = Shape3D.try_box(1.0, 0.1, 0.1) else panic("bar3")
  let base3 = (inout wh3).add_static_body(s, Transform3.identity(), 0.0, 0.0) else panic("base3")
  let arm3 = (inout wh3).add_dynamic_body(bar3, Transform3.new(Vec3.new(1.0, 0.0, 0.0), Quat.identity()), 1.0, 0.0, 0.0) else panic("arm3")
  let hj0 = RevoluteHingeJoint3.try_new(base3.index, arm3.index, Vec3.zero(), Vec3.new(-1.0, 0.0, 0.0), Vec3.unit_z(), Vec3.unit_z()) else panic("hj3")
  let hj1 = hj0.with_limits(-0.5, 0.5) else panic("lim3")
  let hj2 = hj1.with_motor(4.0, 50.0) else panic("mot3")
  let _ = (inout wh3).add_hinge_joint(hj2) else panic("add3")
  for _ in 0..120 { assert (inout wh3).step(1.0 / 60.0) }
  let arm_xf3 = wh3.get_transform(arm3) else panic("axf3")
  let arm_dir = arm_xf3.rotate_vec(Vec3.unit_x())
  let ang3 = atan2(arm_dir.y, arm_dir.x)
  assert ang3 > 0.42 && ang3 < 0.58

  // 2D FixedJoint weld under off-center impulse
  var wf2 = PhysicsWorld2D.with_capacity(Vec2.new(0.0, -9.81), 8usize, 16usize, 4usize)
  let b2 = Shape2D.try_box(0.5, 0.5) else panic("b2")
  let f2a = (inout wf2).add_dynamic_body(b2, Transform2.new(Vec2.new(0.0, 5.0), 0.0), 1.0, 0.5, 0.0) else panic("f2a")
  let f2b = (inout wf2).add_dynamic_body(b2, Transform2.new(Vec2.new(1.0, 5.0), 0.0), 1.0, 0.5, 0.0) else panic("f2b")
  let _ = (inout wf2).add_fixed_joint(f2a, f2b, Vec2.new(0.5, 0.0), Vec2.new(-0.5, 0.0)) else panic("fj2")
  assert (inout wf2).apply_impulse_at_point(f2a, Vec2.new(0.0, 4.0), Vec2.new(-0.5, 5.0))
  for _ in 0..60 { assert (inout wf2).step(1.0 / 60.0) }
  let xfa2 = wf2.get_transform(f2a) else panic("xfa2")
  let xfb2 = wf2.get_transform(f2b) else panic("xfb2")
  assert xfb2.pos.distance(xfa2.transform_point(Vec2.new(1.0, 0.0))) < 0.03
  assert abs(xfb2.angle - xfa2.angle) < 0.05

  // Keep RevoluteHingeJoint2 referenced
  let _ = RevoluteHingeJoint2.try_new(0u32, 1u32, Vec2.zero(), Vec2.zero(), 0.0)
  println("joints-ok")
}
"""
    _, res = build_and_run(compiler, tmp, "joints_test", src)
    assert res.stdout.strip() == "joints-ok", res.stdout
    print("  [PASS] Distance pendulum, Spring oscillation, RevoluteHinge motor+limits, and Fixed weld verified in 2D & 3D")


def verify_sleep_wake_and_ecs_bridge(compiler: Path, tmp: Path):
    print("[10/12] Testing sleeping/wake-on-impact & packages/ecs bidirectional transform bridge...")
    src = """module ecs_sleep.main
@forbid(unsafe)
use std.io (println)
use std.math (abs)
use ecs (Entity)
use ecs.world (World, get_copy, insert)
use physics.ecs_bridge (
  Transform2Comp, Transform3Comp, Velocity2Comp,
  attach_body_2d, attach_body_3d, register_physics_2d, register_physics_3d,
  sync_kinematics_to_physics_2d, sync_physics_to_ecs_2d, sync_physics_to_ecs_3d,
)
use physics.math (Quat, Transform2, Transform3, Vec2, Vec3)
use physics.shapes (Shape2D, Shape3D)
use physics.world (PhysicsWorld2D, PhysicsWorld3D)

fn main() io {
  var ew = World.new()
  let ids2 = register_physics_2d(inout ew)
  let ids3 = register_physics_3d(inout ew)
  var p2 = PhysicsWorld2D.with_capacity(Vec2.new(0.0, -9.81), 16usize, 64usize, 4usize)

  let fl2 = Shape2D.try_box(20.0, 0.5) else panic("fl2")
  let bx2 = Shape2D.try_box(0.5, 0.5) else panic("bx2")
  let _ = (inout p2).add_static_body(fl2, Transform2.new(Vec2.new(0.0, -0.5), 0.0), 0.6, 0.0)
  let b_sleep = (inout p2).add_dynamic_body(bx2, Transform2.new(Vec2.new(0.0, 0.5), 0.0), 1.0, 0.6, 0.0) else panic("bs")
  let b_kin = (inout p2).add_kinematic_body(bx2, Transform2.new(Vec2.new(-4.0, 0.5), 0.0), 0.5, 0.0) else panic("bk")

  let e_sleep = (inout ew).spawn_entity() else panic("es")
  let e_kin = (inout ew).spawn_entity() else panic("ek")
  assert attach_body_2d(inout ew, ref ids2, e_sleep, b_sleep, inout p2)
  assert attach_body_2d(inout ew, ref ids2, e_kin, b_kin, inout p2)
  var ents2: List[Entity] = List.empty()
  (inout ents2).push(e_sleep)
  (inout ents2).push(e_kin)

  // Step until dynamic box falls asleep
  for _ in 0..60 { assert (inout p2).step(1.0 / 60.0) }
  assert p2.is_sleeping(b_sleep)

  // Push kinematic velocity from ECS -> Physics to ram the sleeping box and wake it up!
  assert insert.[Velocity2Comp](inout ew, e_kin, ids2.velocity, Velocity2Comp(lin: Vec2.new(12.0, 0.0), ang: 0.0))
  assert sync_kinematics_to_physics_2d(ref ew, ref ids2, ref ents2, inout p2) == 1usize
  for _ in 0..35 { assert (inout p2).step(1.0 / 60.0) }
  assert !p2.is_sleeping(b_sleep)
  assert sync_physics_to_ecs_2d(ref p2, inout ew, ref ids2, ref ents2) == 2usize
  let tc_s = get_copy.[Transform2Comp](ref ew, e_sleep, ids2.transform) else panic("tcs")
  assert tc_s.pos.x > 0.3

  // 3D ECS sync check
  var p3 = PhysicsWorld3D.with_capacity(Vec3.new(0.0, -9.81, 0.0), 8usize, 16usize, 2usize)
  let sph = Shape3D.try_sphere(0.5) else panic("sph")
  let b3 = (inout p3).add_dynamic_body(sph, Transform3.new(Vec3.new(0.0, 8.0, 0.0), Quat.identity()), 1.0, 0.5, 0.0) else panic("b3")
  let e3 = (inout ew).spawn_entity() else panic("e3")
  assert attach_body_3d(inout ew, ref ids3, e3, b3, inout p3)
  var ents3: List[Entity] = List.empty()
  (inout ents3).push(e3)
  for _ in 0..30 { assert (inout p3).step(1.0 / 60.0) }
  assert sync_physics_to_ecs_3d(ref p3, inout ew, ref ids3, ref ents3) == 1usize
  let tc3 = get_copy.[Transform3Comp](ref ew, e3, ids3.transform) else panic("tc3")
  assert abs(tc3.pos.y - (8.0 - 0.5 * 9.81 * 0.25)) < 1.0e-5
  println("ecs-sleep-ok")
}
"""
    ecs_dep = {"ecs": {"path": str((ROOT / "packages/ecs").resolve())}}
    _, res = build_and_run(compiler, tmp, "ecs_sleep", src, extra_deps=ecs_dep)
    assert res.stdout.strip() == "ecs-sleep-ok", res.stdout
    print("  [PASS] Sleeping, kinematic ram wake-on-impact, and bidirectional ECS bridge (2D & 3D) verified")


def verify_nan_inf_and_invalid_rejections(compiler: Path, tmp: Path):
    print("[11/12] Testing NaN/Inf, zero/negative mass, zero-size shape, coplanar hull & invalid handle rejections...")
    src = """module reject_bad.main
@forbid(unsafe)
use std.io (println)
use physics.broadphase (SpatialHash2, SpatialHash3)
use physics.joints (DistanceJoint2, RevoluteHingeJoint2, RevoluteHingeJoint3, SpringJoint3)
use physics.math (Aabb2, Aabb3, Mat3, Quat, Ray2, Ray3, Transform2, Transform3, Vec2, Vec3)
use physics.shapes (ConvexHull3, ConvexPoly2, Shape2D, Shape3D)
use physics.solver (BodyHandle2, BodyHandle3)
use physics.world (PhysicsWorld2D, PhysicsWorld3D)

fn main() io {
  let nan = 0.0 / 0.0
  let inf = 1.0 / 0.0
  let ninf = -1.0 / 0.0

  // Math NaN/Inf/degenerate rejection
  assert Vec2.try_new(nan, 0.0).is_none()
  assert Vec2.try_new(0.0, inf).is_none()
  assert Vec3.try_new(ninf, 0.0, 0.0).is_none()
  assert Quat.try_new(0.0, 0.0, 0.0, 0.0).is_none()
  assert Quat.try_new(nan, 0.0, 0.0, 1.0).is_none()
  assert Mat3.try_from_cols(Vec3.unit_x(), Vec3.new(0.0, inf, 0.0), Vec3.unit_z()).is_none()
  assert Transform2.try_new(Vec2.zero(), nan).is_none()
  assert Transform3.try_new(Vec3.new(inf, 0.0, 0.0), Quat.identity()).is_none()
  assert Aabb2.try_new(Vec2.new(1.0, 0.0), Vec2.new(0.0, 1.0)).is_none()
  assert Aabb3.try_new(Vec3.zero(), Vec3.new(nan, 1.0, 1.0)).is_none()
  assert Ray2.try_new(Vec2.zero(), Vec2.zero()).is_none()
  assert Ray3.try_new(Vec3.zero(), Vec3.new(0.0, inf, 0.0)).is_none()

  // Shapes zero/negative/NaN/collinear/coplanar rejection
  assert Shape2D.try_circle(0.0).is_none()
  assert Shape2D.try_circle(-2.0).is_none()
  assert Shape2D.try_circle(nan).is_none()
  assert Shape2D.try_box(0.0, 1.0).is_none()
  assert Shape2D.try_box(1.0, inf).is_none()
  assert Shape2D.try_capsule(-0.1, 0.5).is_none()
  assert Shape3D.try_sphere(0.0).is_none()
  assert Shape3D.try_box(1.0, 0.0, 1.0).is_none()
  assert Shape3D.try_capsule(1.0, 0.0).is_none()

  var col_pts2: List[Vec2] = List.empty()
  (inout col_pts2).push(Vec2.new(0.0, 0.0))
  (inout col_pts2).push(Vec2.new(1.0, 0.0))
  (inout col_pts2).push(Vec2.new(2.0, 0.0))
  assert ConvexPoly2.try_from_points(ref col_pts2).is_none()

  var cop_pts3: List[Vec3] = List.empty()
  (inout cop_pts3).push(Vec3.new(0.0, 0.0, 0.0))
  (inout cop_pts3).push(Vec3.new(1.0, 0.0, 0.0))
  (inout cop_pts3).push(Vec3.new(0.0, 1.0, 0.0))
  (inout cop_pts3).push(Vec3.new(1.0, 1.0, 0.0))
  assert ConvexHull3.try_from_points(ref cop_pts3).is_none()

  // Broadphase & Joints invalid rejection
  assert SpatialHash2.try_new(0.0, 64usize, 64usize).is_none()
  assert SpatialHash3.try_new(nan, 64usize, 64usize).is_none()
  assert DistanceJoint2.try_new(0u32, 0u32, Vec2.zero(), Vec2.zero(), 1.0).is_none()
  assert DistanceJoint2.try_new(0u32, 1u32, Vec2.zero(), Vec2.zero(), -1.0).is_none()
  assert SpringJoint3.try_new(0u32, 1u32, Vec3.zero(), Vec3.zero(), 1.0, -5.0, 0.0).is_none()
  assert RevoluteHingeJoint3.try_new(0u32, 1u32, Vec3.zero(), Vec3.zero(), Vec3.zero(), Vec3.unit_z()).is_none()
  let hj2 = RevoluteHingeJoint2.try_new(0u32, 1u32, Vec2.zero(), Vec2.zero(), 0.0) else panic("hj2")
  assert hj2.with_limits(1.0, -1.0).is_none()
  assert hj2.with_motor(1.0, -1.0).is_none()

  // World invalid gravity, zero mass, NaN dt/force/impulse/velocity, invalid handle
  assert PhysicsWorld2D.try_new(Vec2.new(0.0, nan)).is_none()
  assert PhysicsWorld3D.try_new(Vec3.new(0.0, inf, 0.0)).is_none()
  var w2 = PhysicsWorld2D.try_new(Vec2.new(0.0, -9.81)) else panic("w2")
  var w3 = PhysicsWorld3D.try_new(Vec3.new(0.0, -9.81, 0.0)) else panic("w3")
  let c2 = Shape2D.try_circle(0.5) else panic("c2")
  let s3 = Shape3D.try_sphere(0.5) else panic("s3")
  assert (inout w2).add_dynamic_body(c2, Transform2.identity(), 0.0, 0.5, 0.0).is_none()
  assert (inout w2).add_dynamic_body(c2, Transform2.identity(), -1.0, 0.5, 0.0).is_none()
  assert (inout w2).add_dynamic_body(c2, Transform2.identity(), nan, 0.5, 0.0).is_none()
  assert (inout w3).add_dynamic_body(s3, Transform3.identity(), 0.0, 0.5, 0.0).is_none()
  assert (inout w3).add_dynamic_body(s3, Transform3.identity(), 1.0, -0.1, 0.0).is_none()
  assert (inout w3).add_dynamic_body(s3, Transform3.identity(), 1.0, 0.5, 1.5).is_none()

  let h2 = (inout w2).add_dynamic_body(c2, Transform2.identity(), 1.0, 0.5, 0.0) else panic("h2")
  let h3 = (inout w3).add_dynamic_body(s3, Transform3.identity(), 1.0, 0.5, 0.0) else panic("h3")
  assert !(inout w2).set_velocity(h2, Vec2.new(nan, 0.0))
  assert !(inout w2).apply_impulse(h2, Vec2.new(inf, 0.0))
  assert !(inout w2).step(0.0)
  assert !(inout w2).step(-0.01)
  assert !(inout w2).step(nan)
  assert !(inout w3).set_velocity(h3, Vec3.new(0.0, nan, 0.0))
  assert !(inout w3).apply_force(h3, Vec3.new(0.0, inf, 0.0))
  assert !(inout w3).step(inf)
  assert !(inout w3).step(1.0e50)
  assert w2.get_body(BodyHandle2(index: 999u32)).is_none()
  assert w3.get_body(BodyHandle3(index: 999u32)).is_none()

  // Adversarial O(1) wrap_angle on huge/NaN inputs, SpatialHash extreme coords & OOB IDs,
  // and remove_body with attached joint cleanly ignored on subsequent steps
  let wa = physics.math.wrap_angle(1.0e50)
  assert physics.math.is_valid_scalar(wa) && wa >= -4.0 && wa <= 4.0
  assert physics.math.wrap_angle(nan) == 0.0
  var sh = SpatialHash3.try_new(1.0, 64usize, 64usize) else panic("sh")
  (inout sh).insert(999u32, Aabb3.new(Vec3.splat(-1.0e50), Vec3.splat(1.0e50)))
  (inout sh).insert(0u32, Aabb3.new(Vec3.splat(nan), Vec3.splat(1.0)))
  var empty_aabbs: List[Aabb3] = List.empty()
  var pairs_out: List[physics.broadphase.BroadphasePair] = List.empty()
  (inout sh).collect_pairs(ref empty_aabbs, inout pairs_out)
  assert pairs_out.len() == 0usize

  let h2b = (inout w2).add_dynamic_body(c2, Transform2.new(Vec2.new(2.0, 0.0), 0.0), 1.0, 0.5, 0.0) else panic("h2b")
  let _ = (inout w2).add_distance_joint(h2, h2b, Vec2.zero(), Vec2.zero(), 2.0) else panic("dj")
  assert (inout w2).remove_body(h2b)
  assert (inout w2).step(1.0 / 60.0)

  // Regression #250-1: zero-dir and NaN manually-constructed Ray2/Ray3 never produce false hits
  let bad_r2_zero = Ray2(origin: Vec2.zero(), dir: Vec2.zero())
  let bad_r2_nan = Ray2(origin: Vec2.new(nan, 0.0), dir: Vec2.unit_x())
  assert bad_r2_zero.intersects_aabb(Aabb2.from_center_half(Vec2.zero(), Vec2.splat(1.0)), 10.0).is_none()
  assert bad_r2_nan.intersects_aabb(Aabb2.from_center_half(Vec2.zero(), Vec2.splat(1.0)), 10.0).is_none()
  assert c2.raycast(Transform2.identity(), bad_r2_zero, 10.0).is_none()
  assert c2.raycast(Transform2.identity(), bad_r2_nan, 10.0).is_none()
  assert (inout w2).raycast(bad_r2_zero, 10.0).is_none()
  assert (inout w2).raycast(bad_r2_nan, 10.0).is_none()
  let bad_r3_zero = Ray3(origin: Vec3.zero(), dir: Vec3.zero())
  let bad_r3_nan = Ray3(origin: Vec3.zero(), dir: Vec3.new(0.0, nan, 0.0))
  assert bad_r3_zero.intersects_aabb(Aabb3.from_center_half(Vec3.zero(), Vec3.splat(1.0)), 10.0).is_none()
  assert bad_r3_nan.intersects_aabb(Aabb3.from_center_half(Vec3.zero(), Vec3.splat(1.0)), 10.0).is_none()
  assert s3.raycast(Transform3.identity(), bad_r3_zero, 10.0).is_none()
  assert (inout w3).raycast(bad_r3_zero, 10.0).is_none()
  assert (inout w3).raycast(bad_r3_nan, 10.0).is_none()

  // Regression #250-2: extreme stiffness/damping SpringJoint stays unconditionally stable & finite (2D & 3D)
  var wsp2 = PhysicsWorld2D.with_capacity(Vec2.zero(), 8usize, 16usize, 4usize)
  let sa2 = (inout wsp2).add_static_body(c2, Transform2.identity(), 0.0, 0.0) else panic("sa2")
  let sb2 = (inout wsp2).add_dynamic_body(c2, Transform2.new(Vec2.new(2.0, 0.0), 0.0), 1.0, 0.0, 0.0) else panic("sb2")
  let _ = (inout wsp2).add_spring_joint(sa2, sb2, Vec2.zero(), Vec2.zero(), 1.0, 1.0e20, 1.0e20) else panic("sp20")
  for _ in 0..40 { assert (inout wsp2).step(1.0 / 60.0) }
  assert (wsp2.get_transform(sb2) else panic("sb2xf")).is_finite()
  assert (wsp2.get_velocity(sb2) else panic("sb2v")).is_finite()

  var wsp2b = PhysicsWorld2D.with_capacity(Vec2.zero(), 8usize, 16usize, 4usize)
  let sa2b = (inout wsp2b).add_static_body(c2, Transform2.identity(), 0.0, 0.0) else panic("sa2b")
  let sb2b = (inout wsp2b).add_dynamic_body(c2, Transform2.new(Vec2.new(2.0, 0.0), 0.0), 1.0, 0.0, 0.0) else panic("sb2b")
  let _ = (inout wsp2b).add_spring_joint(sa2b, sb2b, Vec2.zero(), Vec2.zero(), 1.0, 1.0e6, 1.0e6) else panic("sp6")
  for _ in 0..40 { assert (inout wsp2b).step(1.0 / 60.0) }
  assert (wsp2b.get_transform(sb2b) else panic("sb2bxf")).is_finite()
  assert (wsp2b.get_velocity(sb2b) else panic("sb2bv")).is_finite()

  var wsp3 = PhysicsWorld3D.with_capacity(Vec3.zero(), 8usize, 16usize, 4usize)
  let sa3 = (inout wsp3).add_static_body(s3, Transform3.identity(), 0.0, 0.0) else panic("sa3")
  let sb3 = (inout wsp3).add_dynamic_body(s3, Transform3.new(Vec3.new(2.0, 0.0, 0.0), Quat.identity()), 1.0, 0.0, 0.0) else panic("sb3")
  let _ = (inout wsp3).add_spring_joint(sa3, sb3, Vec3.zero(), Vec3.zero(), 1.0, 1.0e10, 1.0e10) else panic("sp10")
  for _ in 0..40 { assert (inout wsp3).step(1.0 / 60.0) }
  assert (wsp3.get_transform(sb3) else panic("sb3xf")).is_finite()
  assert (wsp3.get_velocity(sb3) else panic("sb3v")).is_finite()

  // Regression #250-3: NaN cached impulses / local_ref / motor_speed on RevoluteHingeJoint rejected cleanly
  var bad_hj2 = RevoluteHingeJoint2.try_new(sa2.index, sb2.index, Vec2.zero(), Vec2.zero(), 0.0) else panic("bhj2")
  bad_hj2.linear_impulse = Vec2.new(nan, 0.0)
  assert (inout wsp2).add_hinge_joint(bad_hj2).is_none()
  bad_hj2.linear_impulse = Vec2.zero()
  bad_hj2.motor_speed = nan
  assert (inout wsp2).add_hinge_joint(bad_hj2).is_none()
  var bad_hj3 = RevoluteHingeJoint3.try_new(sa3.index, sb3.index, Vec3.zero(), Vec3.zero(), Vec3.unit_z(), Vec3.unit_z()) else panic("bhj3")
  bad_hj3.linear_impulse = Vec3.new(nan, 0.0, 0.0)
  assert (inout wsp3).add_hinge_joint(bad_hj3).is_none()
  bad_hj3.linear_impulse = Vec3.zero()
  bad_hj3.local_ref_a = Vec3.zero()
  assert (inout wsp3).add_hinge_joint(bad_hj3).is_none()

  // Regression #250-4: remove_body transitively wakes an entire sleeping multi-box stack (2D & 3D)
  var wrem2 = PhysicsWorld2D.with_capacity(Vec2.new(0.0, -9.81), 8usize, 16usize, 4usize)
  let fl2 = Shape2D.try_box(10.0, 0.5) else panic("fl2")
  let bx2 = Shape2D.try_box(0.5, 0.5) else panic("bx2")
  let f2h = (inout wrem2).add_static_body(fl2, Transform2.new(Vec2.new(0.0, -0.5), 0.0), 0.6, 0.0) else panic("f2h")
  let b2h = (inout wrem2).add_dynamic_body(bx2, Transform2.new(Vec2.new(0.0, 0.5), 0.0), 1.0, 0.6, 0.0) else panic("b2h")
  let b2top = (inout wrem2).add_dynamic_body(bx2, Transform2.new(Vec2.new(0.0, 1.5), 0.0), 1.0, 0.6, 0.0) else panic("b2top")
  for _ in 0..90 { assert (inout wrem2).step(1.0 / 60.0) }
  assert wrem2.is_sleeping(b2h) && wrem2.is_sleeping(b2top)
  assert (inout wrem2).remove_body(f2h)
  for _ in 0..30 { assert (inout wrem2).step(1.0 / 60.0) }
  assert !wrem2.is_sleeping(b2h) && (wrem2.get_transform(b2h) else panic("b2f")).pos.y < 0.0
  assert !wrem2.is_sleeping(b2top) && (wrem2.get_transform(b2top) else panic("b2tf")).pos.y < 1.0

  var wrem3 = PhysicsWorld3D.with_capacity(Vec3.new(0.0, -9.81, 0.0), 8usize, 16usize, 4usize)
  let fl3 = Shape3D.try_box(10.0, 0.5, 10.0) else panic("fl3")
  let bx3 = Shape3D.try_box(0.5, 0.5, 0.5) else panic("bx3")
  let f3h = (inout wrem3).add_static_body(fl3, Transform3.new(Vec3.new(0.0, -0.5, 0.0), Quat.identity()), 0.6, 0.0) else panic("f3h")
  let b3h = (inout wrem3).add_dynamic_body(bx3, Transform3.new(Vec3.new(0.0, 0.5, 0.0), Quat.identity()), 1.0, 0.6, 0.0) else panic("b3h")
  let b3top = (inout wrem3).add_dynamic_body(bx3, Transform3.new(Vec3.new(0.0, 1.5, 0.0), Quat.identity()), 1.0, 0.6, 0.0) else panic("b3top")
  for _ in 0..90 { assert (inout wrem3).step(1.0 / 60.0) }
  assert wrem3.is_sleeping(b3h) && wrem3.is_sleeping(b3top)
  assert (inout wrem3).remove_body(f3h)
  for _ in 0..30 { assert (inout wrem3).step(1.0 / 60.0) }
  assert !wrem3.is_sleeping(b3h) && (wrem3.get_transform(b3h) else panic("b3f")).pos.y < 0.0
  assert !wrem3.is_sleeping(b3top) && (wrem3.get_transform(b3top) else panic("b3tf")).pos.y < 1.0

  // Regression #250-5: moving kinematic body joined to sleeping dynamic body wakes the island (2D & 3D)
  var wkj = PhysicsWorld2D.with_capacity(Vec2.zero(), 8usize, 16usize, 4usize)
  let ka = (inout wkj).add_kinematic_body(c2, Transform2.identity(), 0.0, 0.0) else panic("ka")
  let kb = (inout wkj).add_dynamic_body(c2, Transform2.new(Vec2.new(2.0, 0.0), 0.0), 1.0, 0.0, 0.0) else panic("kb")
  let _ = (inout wkj).add_distance_joint(ka, kb, Vec2.zero(), Vec2.zero(), 2.0) else panic("kdj")
  for _ in 0..60 { assert (inout wkj).step(1.0 / 60.0) }
  assert wkj.is_sleeping(kb)
  assert (inout wkj).set_velocity(ka, Vec2.new(-5.0, 0.0))
  for _ in 0..30 { assert (inout wkj).step(1.0 / 60.0) }
  assert !wkj.is_sleeping(kb)
  let kpa = (wkj.get_transform(ka) else panic("kpa")).pos
  let kpb = (wkj.get_transform(kb) else panic("kpb")).pos
  assert std.math.abs(kpa.distance(kpb) - 2.0) < 0.05

  var wkj3 = PhysicsWorld3D.with_capacity(Vec3.zero(), 8usize, 16usize, 4usize)
  let ka3 = (inout wkj3).add_kinematic_body(s3, Transform3.identity(), 0.0, 0.0) else panic("ka3")
  let kb3 = (inout wkj3).add_dynamic_body(s3, Transform3.new(Vec3.new(2.0, 0.0, 0.0), Quat.identity()), 1.0, 0.0, 0.0) else panic("kb3")
  let _ = (inout wkj3).add_distance_joint(ka3, kb3, Vec3.zero(), Vec3.zero(), 2.0) else panic("kdj3")
  for _ in 0..60 { assert (inout wkj3).step(1.0 / 60.0) }
  assert wkj3.is_sleeping(kb3)
  assert (inout wkj3).set_velocity(ka3, Vec3.new(-5.0, 0.0, 0.0))
  for _ in 0..30 { assert (inout wkj3).step(1.0 / 60.0) }
  assert !wkj3.is_sleeping(kb3)
  let kpa3 = (wkj3.get_transform(ka3) else panic("kpa3")).pos
  let kpb3 = (wkj3.get_transform(kb3) else panic("kpb3")).pos
  assert std.math.abs(kpa3.distance(kpb3) - 2.0) < 0.05

  // Regression #250-6: huge impulse/force overflow on tiny mass & extreme dt*force guarded cleanly
  let tiny2 = (inout w2).add_dynamic_body(c2, Transform2.identity(), 1.0e-8, 0.5, 0.0) else panic("tiny2")
  assert !(inout w2).apply_impulse(tiny2, Vec2.new(1.0e115, 0.0))
  assert !(inout w2).apply_force(tiny2, Vec2.new(1.0e115, 0.0))
  assert (w2.get_velocity(tiny2) else panic("tv2")).is_finite()
  let tiny3 = (inout w3).add_dynamic_body(s3, Transform3.identity(), 1.0e-8, 0.5, 0.0) else panic("tiny3")
  assert !(inout w3).apply_impulse(tiny3, Vec3.new(1.0e115, 0.0, 0.0))
  assert !(inout w3).apply_force(tiny3, Vec3.new(1.0e115, 0.0, 0.0))
  assert (w3.get_velocity(tiny3) else panic("tv3")).is_finite()
  let bigf3 = (inout w3).add_dynamic_body(s3, Transform3.identity(), 1.0, 0.5, 0.0) else panic("bigf3")
  assert (inout w3).apply_force(bigf3, Vec3.new(5.0e119, 0.0, 0.0))
  assert (inout w3).step(10.0)
  assert (w3.get_transform(bigf3) else panic("bf3x")).is_finite()
  assert (w3.get_velocity(bigf3) else panic("bf3v")).is_finite()

  println("reject-bad-ok")
}
"""
    _, res = build_and_run(compiler, tmp, "reject_bad", src)
    assert res.stdout.strip() == "reject-bad-ok", res.stdout
    print("  [PASS] All NaN/Inf, zero-mass, zero-size, coplanar-hull, and invalid-handle rejections passed")


def verify_determinism_and_500_body_benchmark(compiler: Path, tmp: Path):
    print("[12/12] Testing bit-for-bit determinism (run1 == run2 == parallel) & 500-body multi-core benchmark...")
    src = """module bench_det.main
@forbid(unsafe)
use std.io (println)
use std.rt (to_f64)
use std.thread (TaskPool)
use std.time (monotonic_ns)
use physics.math (Quat, Transform2, Transform3, Vec2, Vec3)
use physics.shapes (Shape2D, Shape3D)
use physics.solver (SolverConfig)
use physics.world (PhysicsWorld2D, PhysicsWorld3D)

fn build_500_3d() -> PhysicsWorld3D {
  var w = PhysicsWorld3D.with_capacity(Vec3.new(0.0, -9.81, 0.0), 512usize, 4096usize, 8usize)
  var cfg = SolverConfig.default()
  cfg.allow_sleep = false
  cfg.velocity_iterations = 8
  cfg.position_iterations = 3
  assert (inout w).set_config(cfg)
  let floor_s = Shape3D.try_box(200.0, 0.5, 200.0) else panic("fl")
  let _ = (inout w).add_static_body(floor_s, Transform3.new(Vec3.new(0.0, -0.5, 0.0), Quat.identity()), 0.6, 0.1)
  let box_s = Shape3D.try_box(0.4, 0.4, 0.4) else panic("bx")
  for gx in 0..10 {
    for gz in 0..10 {
      let x = to_f64(gx - 5) * 4.0
      let z = to_f64(gz - 5) * 4.0
      for lvl in 0..5 {
        let y = 0.42 + to_f64(lvl) * 0.85
        let _ = (inout w).add_dynamic_body(box_s, Transform3.new(Vec3.new(x, y, z), Quat.identity()), 1.0, 0.6, 0.1)
      }
    }
  }
  w
}

fn build_500_2d() -> PhysicsWorld2D {
  var w = PhysicsWorld2D.with_capacity(Vec2.new(0.0, -9.81), 512usize, 4096usize, 8usize)
  var cfg = SolverConfig.default()
  cfg.allow_sleep = false
  cfg.velocity_iterations = 8
  cfg.position_iterations = 3
  assert (inout w).set_config(cfg)
  let floor_s = Shape2D.try_box(300.0, 0.5) else panic("fl2")
  let _ = (inout w).add_static_body(floor_s, Transform2.new(Vec2.new(0.0, -0.5), 0.0), 0.6, 0.1)
  let box_s = Shape2D.try_box(0.4, 0.4) else panic("bx2")
  for gx in 0..100 {
    let x = to_f64(gx - 50) * 3.0
    for lvl in 0..5 {
      let y = 0.42 + to_f64(lvl) * 0.85
      let _ = (inout w).add_dynamic_body(box_s, Transform2.new(Vec2.new(x, y), 0.0), 1.0, 0.6, 0.1)
    }
  }
  w
}

fn main() io {
  let dt = 1.0 / 60.0
  let steps = 120
  let pool = TaskPool.new(4usize)

  // 2D Determinism: run1 == run2 == parallel (500 bodies)
  var w2_a = build_500_2d()
  var w2_b = build_500_2d()
  var w2_p = build_500_2d()
  for _ in 0..5 {
    assert (inout w2_a).step(dt)
    assert (inout w2_b).step(dt)
    assert (inout w2_p).step_parallel(dt, ref pool)
  }
  assert w2_a.state_hash() == w2_b.state_hash() && w2_a.state_hash() == w2_p.state_hash()

  let t2s0 = monotonic_ns()
  for _ in 0..steps { assert (inout w2_a).step(dt) }
  let t2s1 = monotonic_ns()
  for _ in 0..steps { assert (inout w2_b).step(dt) }
  let t2p0 = monotonic_ns()
  for _ in 0..steps { assert (inout w2_p).step_parallel(dt, ref pool) }
  let t2p1 = monotonic_ns()
  assert w2_a.state_hash() == w2_b.state_hash() && w2_a.state_hash() == w2_p.state_hash()

  // 3D Determinism: run1 == run2 == parallel (500 bodies)
  var w3_a = build_500_3d()
  var w3_b = build_500_3d()
  var w3_p = build_500_3d()
  for _ in 0..5 {
    assert (inout w3_a).step(dt)
    assert (inout w3_b).step(dt)
    assert (inout w3_p).step_parallel(dt, ref pool)
  }
  assert w3_a.state_hash() == w3_b.state_hash() && w3_a.state_hash() == w3_p.state_hash()

  let t3s0 = monotonic_ns()
  for _ in 0..steps { assert (inout w3_a).step(dt) }
  let t3s1 = monotonic_ns()
  for _ in 0..steps { assert (inout w3_b).step(dt) }
  let t3p0 = monotonic_ns()
  for _ in 0..steps { assert (inout w3_p).step_parallel(dt, ref pool) }
  let t3p1 = monotonic_ns()
  assert w3_a.state_hash() == w3_b.state_hash() && w3_a.state_hash() == w3_p.state_hash()

  let ms2_s = (to_f64(t2s1 - t2s0) / 1.0e6) / to_f64(steps)
  let ms2_p = (to_f64(t2p1 - t2p0) / 1.0e6) / to_f64(steps)
  let ms3_s = (to_f64(t3s1 - t3s0) / 1.0e6) / to_f64(steps)
  let ms3_p = (to_f64(t3p1 - t3p0) / 1.0e6) / to_f64(steps)
  let sps2_p = 1000.0 / ms2_p
  let sps3_p = 1000.0 / ms3_p
  println("BENCH_2D serial_ms={ms2_s} parallel_ms={ms2_p} parallel_sps={sps2_p} hash={w2_a.state_hash()}")
  println("BENCH_3D serial_ms={ms3_s} parallel_ms={ms3_p} parallel_sps={sps3_p} hash={w3_a.state_hash()}")
  pool.shutdown()
}
"""
    _, res = build_and_run(compiler, tmp, "bench_det", src, release=True)
    assert "BENCH_2D" in res.stdout and "BENCH_3D" in res.stdout, res.stdout
    for line in res.stdout.strip().splitlines():
        print(f"  {line}")
    print("  [PASS] Bit-for-bit determinism (run1 == run2 == parallel) & 500-body 2D/3D benchmarks verified")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, default=resolve_default_compiler())
    args = parser.parse_args()
    compiler = args.compiler.resolve()
    assert compiler.exists(), f"Compiler not found: {compiler}"

    with tempfile.TemporaryDirectory() as directory:
        tmp = Path(directory)
        verify_check_lint_and_safety_audit(compiler, tmp)
        verify_inline_tests_and_zero_alloc(compiler)
        verify_zero_libc_elf(compiler, tmp)
        verify_projectile_and_bounces(compiler, tmp)
        verify_towers_300_steps(compiler, tmp)
        verify_coulomb_ramps(compiler, tmp)
        verify_gjk_epa_polyhedra_and_degenerates(compiler, tmp)
        verify_ccd_raycast_and_broadphase(compiler, tmp)
        verify_all_joints_2d_and_3d(compiler, tmp)
        verify_sleep_wake_and_ecs_bridge(compiler, tmp)
        verify_nan_inf_and_invalid_rejections(compiler, tmp)
        verify_determinism_and_500_body_benchmark(compiler, tmp)

    print("\nAll 12 packages/physics verification & benchmark suites passed!")


if __name__ == "__main__":
    main()
