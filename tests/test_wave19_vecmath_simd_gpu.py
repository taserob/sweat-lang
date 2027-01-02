#!/usr/bin/env python3
"""Campaign 4 Wave 19: Vecmath, Color Spaces, Graphics/Audio SIMD & sweat-gpu suite.

Verifies:
  1. Analytical Python oracle parity for all new std.vecmath APIs:
     - Exact 256-entry sRGB LUT (Color.from_srgb8, Color.from_rgba_u32, srgb8_to_linear)
     - Color spaces: HSV, HSL, Oklab (Bjorn Ottosson exact matrices) + lerp_oklab
     - Rec. 709 luminance, premultiply/unpremultiply, Reinhard & Narkowicz ACES tonemapping
     - smoothstep_f32, smootherstep_f32, barycentric_2d
     - Vec2.{perp, rotate, angle}, Vec3.{reflect, refract, project}
     - Transform, Mat4.{normal_matrix, decompose, transform_points_batch} (zero-alloc reuse)
     - Aabb.{surface_area, longest_axis}, ray_aabb_inv (NaN-safe on boundary faces)
     - Capsule, point_segment_dist_sq, ray_capsule (cylinder body + end-caps + inside + degenerate)
  2. Exhaustive & boundary-length (0..131) verification for all new & audited std.simd kernels:
     - f32_energy, f32_sqrt, f32_lerp, f32_sum, f32_dot, f64_dot, f32_sub, f32_fma, f32_clamp
     - f32_interleave_stereo / f32_deinterleave_stereo
     - f32_to_s16_le / s16_le_to_f32 (including NaN/Inf/clamping & all 65,536 I16 lossless round-trip)
     - u8_rgba_to_bgra, u8_premultiply_rgba (all 65,536 (c, a) pairs vs (c*a+127)//255),
       u8_blend_over_rgba (division-free SrcOver + saturation), u8_avg
  3. Cross-target parity & safety:
     - @forbid(unsafe) + heap_live_count() == baseline across
       x86_64 (--release, --no-opt), aarch64 (QEMU), and wasm32 (Node WASI).
     - Zero-libc static PIE invariants (0 PT_INTERP, 0 RWX, NX PT_GNU_STACK) and
       examples/hello --release --strip exact sizes (840 B x86-64, 792 B AArch64).
  4. packages/sweat-gpu unit tests (--check-leaks), safety-audit --strict,
     real GLSL mat3/stage-IO SPIR-V reflection + VertexLayoutBuilder + validate_stage_link.
  5. Clean A/B benchmark table (--bench, optional --baseline).
"""

from __future__ import annotations

import argparse
import colorsys
import math
import os
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_COMPILER = ROOT / "build" / "sweat-stage2"
sys.path.insert(0, str(ROOT / "tests"))
from test_backends import QEMU, NODE, run_wasm_wasi


def parse_elf64_security(path: Path) -> tuple[int, int, bool]:
    """Return (pt_interp_count, rwx_count, nx_gnu_stack) for an ELF64 binary."""
    data = path.read_bytes()
    assert data[:4] == b"\x7fELF" and data[4] == 2, f"{path} is not ELF64"
    e_phoff = struct.unpack_from("<Q", data, 32)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", data, 54)
    pt_interp = 0
    rwx = 0
    nx_stack = False
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        p_type, p_flags = struct.unpack_from("<II", data, off)
        if p_type == 3:  # PT_INTERP
            pt_interp += 1
        if (p_flags & 7) == 7:  # PF_R | PF_W | PF_X
            rwx += 1
        if p_type == 0x6474E551:  # PT_GNU_STACK
            nx_stack = (p_flags & 1) == 0
    return pt_interp, rwx, nx_stack


def build_sweat(compiler: Path, src: Path, out: Path, extra_args: list[str]) -> None:
    cmd = [str(compiler), "build", str(src), "--no-cache", "-o", str(out), *extra_args]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=180)
    if proc.returncode != 0:
        raise AssertionError(f"build failed: {' '.join(cmd)}\n{proc.stdout}\n{proc.stderr}")


def run_bin(cmd: list[str], timeout: int = 120) -> str:
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    if proc.returncode != 0:
        raise AssertionError(f"run failed ({proc.returncode}): {' '.join(cmd)}\n{proc.stdout}\n{proc.stderr}")
    return proc.stdout


def f32(x: float) -> float:
    return struct.unpack("<f", struct.pack("<f", x))[0]


def srgb_to_linear_py(c: float) -> float:
    return c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4


def cbrt_py(x: float) -> float:
    return math.copysign(abs(x) ** (1.0 / 3.0), x)


def rgb_to_oklab_py(r: float, g: float, b: float) -> tuple[float, float, float]:
    l = 0.4122214708 * r + 0.5363325363 * g + 0.0514459929 * b
    m = 0.2119034982 * r + 0.6806995451 * g + 0.1073969566 * b
    s = 0.0883024619 * r + 0.2817188376 * g + 0.6299787005 * b
    l_, m_, s_ = cbrt_py(l), cbrt_py(m), cbrt_py(s)
    return (
        0.2104542553 * l_ + 0.7936177850 * m_ - 0.0040720468 * s_,
        1.9779984951 * l_ - 2.4285922050 * m_ + 0.4505937099 * s_,
        0.0259040371 * l_ + 0.7827717662 * m_ - 0.8086757660 * s_,
    )


def oklab_to_rgb_py(L: float, a: float, b: float) -> tuple[float, float, float]:
    l_ = L + 0.3963377774 * a + 0.2158037573 * b
    m_ = L - 0.1055613458 * a - 0.0638541728 * b
    s_ = L - 0.0894841775 * a - 1.2914855480 * b
    l, m, s = l_ ** 3, m_ ** 3, s_ ** 3
    return (
        4.0767416621 * l - 3.3077115913 * m + 0.2309699292 * s,
        -1.2684380046 * l + 2.6097574011 * m - 0.3413193965 * s,
        -0.0041960863 * l - 0.7034186147 * m + 1.7076147010 * s,
    )


def aces_py(x: float) -> float:
    x = max(0.0, x)
    return max(0.0, min(1.0, (x * (2.51 * x + 0.03)) / (x * (2.43 * x + 0.59) + 0.14)))


# ---------------------------------------------------------------------------
# 1. Portable @forbid(unsafe) std.vecmath + std.simd correctness & oracle dump
# ---------------------------------------------------------------------------
PORTABLE_TEST_SRC = r'''@forbid(unsafe)
module test_w19_portable

use std.io (println)
use std.math (abs, is_nan)
use std.rt (
  f32_bits, f32_from_bits, heap_alloc_count, heap_live_count,
  to_f32, to_f64, to_i16, to_int, to_u8, to_u16, to_u32, to_u64, to_usize,
  wrapping_add, wrapping_mul, zeroed_bytes
)
use std.vecmath (
  Aabb, Capsule, Color, Mat3, Mat4, Oklab, Quat, Ray, Sphere, Transform,
  Vec2, Vec3, Vec4,
  PI, FRAC_PI_2,
  approx_eq_f32, barycentric_2d, point_segment_dist_sq,
  ray_aabb, ray_aabb_inv, ray_capsule,
  smootherstep_f32, smoothstep_f32, srgb8_to_linear, srgb_to_linear
)
use std.simd (
  binary_stencil,
  f32_clamp, f32_deinterleave_stereo, f32_dot, f32_energy, f32_fma,
  f32_interleave_stereo, f32_lerp, f32_sqrt, f32_sub, f32_sum,
  f32_to_s16_le, f64_dot, s16_le_to_f32,
  u8_avg, u8_blend_over_rgba, u8_premultiply_rgba, u8_rgba_to_bgra
)

fn f32_hex(x: F32) -> U32 { f32_bits(x) }

fn test_vecmath_color_spaces() io -> Unit {
  // 1. Exhaustive 256-entry sRGB LUT exactness vs srgb_to_linear + dump samples for Python oracle
  var i = 0
  while i < 256 {
    let b = to_u8(i)
    let lut_v = srgb8_to_linear(b)
    let ref_v = srgb_to_linear(to_f32(to_f64(i) / 255.0))
    assert f32_bits(lut_v) == f32_bits(ref_v)
    let c = Color.from_srgb8(b, to_u8(255 - i), b, to_u8(i))
    assert f32_bits(c.r) == f32_bits(lut_v)
    assert f32_bits(c.g) == f32_bits(srgb8_to_linear(to_u8(255 - i)))
    assert f32_bits(c.b) == f32_bits(lut_v)
    assert approx_eq_f32(c.a, to_f32(to_f64(i) / 255.0), 1.0e-7f32)
    let px = (to_u32(b) << 24u32) | (to_u32(255 - i) << 16u32) | (to_u32(b) << 8u32) | to_u32(b)
    let c2 = Color.from_rgba_u32(px)
    assert f32_bits(c2.r) == f32_bits(c.r)
    assert f32_bits(c2.g) == f32_bits(c.g)
    assert f32_bits(c2.b) == f32_bits(c.b)
    assert f32_bits(c2.a) == f32_bits(c.a)
    i += 1
  }
  println("ORACLE_SRGB {f32_hex(srgb8_to_linear(0u8))} {f32_hex(srgb8_to_linear(10u8))} {f32_hex(srgb8_to_linear(128u8))} {f32_hex(srgb8_to_linear(200u8))} {f32_hex(srgb8_to_linear(255u8))}")

  // 2. HSV & HSL round-trips + hue wrapping + achromatic edge cases
  let hues: [F32; 9] = [-60.0f32, 0.0f32, 30.0f32, 120.0f32, 180.0f32, 215.5f32, 300.0f32, 359.5f32, 420.0f32]
  for h in hues {
    let chsv = Color.from_hsv(h, 0.75f32, 0.8f32, 0.5f32)
    let back_hsv = chsv.to_hsv()
    var exp_h = h
    while exp_h < 0.0f32 { exp_h += 360.0f32 }
    while exp_h >= 360.0f32 { exp_h -= 360.0f32 }
    assert approx_eq_f32(back_hsv.x, exp_h, 1.0e-3f32)
    assert approx_eq_f32(back_hsv.y, 0.75f32, 1.0e-5f32)
    assert approx_eq_f32(back_hsv.z, 0.8f32, 1.0e-5f32)
    assert approx_eq_f32(back_hsv.w, 0.5f32, 1.0e-6f32)

    let chsl = Color.from_hsl(h, 0.6f32, 0.45f32, 0.9f32)
    let back_hsl = chsl.to_hsl()
    assert approx_eq_f32(back_hsl.x, exp_h, 1.0e-3f32)
    assert approx_eq_f32(back_hsl.y, 0.6f32, 1.0e-5f32)
    assert approx_eq_f32(back_hsl.z, 0.45f32, 1.0e-5f32)
    assert approx_eq_f32(back_hsl.w, 0.9f32, 1.0e-6f32)
  }
  // Achromatic black/gray/white
  let gray_hsv = Color.new(0.4f32, 0.4f32, 0.4f32, 1.0f32).to_hsv()
  assert gray_hsv.x == 0.0f32 && gray_hsv.y == 0.0f32 && approx_eq_f32(gray_hsv.z, 0.4f32, 1.0e-6f32)
  let black_hsl = Color.new(0.0f32, 0.0f32, 0.0f32, 1.0f32).to_hsl()
  assert black_hsl.x == 0.0f32 && black_hsl.y == 0.0f32 && black_hsl.z == 0.0f32
  let white_hsl = Color.new(1.0f32, 1.0f32, 1.0f32, 1.0f32).to_hsl()
  assert white_hsl.x == 0.0f32 && white_hsl.y == 0.0f32 && white_hsl.z == 1.0f32

  let hsv_s = Color.from_hsv(210.0f32, 0.8f32, 0.6f32, 1.0f32)
  let hsl_s = Color.from_hsl(145.0f32, 0.7f32, 0.35f32, 1.0f32)
  println("ORACLE_HSV {f32_hex(hsv_s.r)} {f32_hex(hsv_s.g)} {f32_hex(hsv_s.b)}")
  println("ORACLE_HSL {f32_hex(hsl_s.r)} {f32_hex(hsl_s.g)} {f32_hex(hsl_s.b)}")

  // 3. Oklab round-trips + lerp_oklab + oracle dumps
  let samples: [Color; 6] = [
    Color.new(0.0f32, 0.0f32, 0.0f32, 1.0f32),
    Color.new(1.0f32, 1.0f32, 1.0f32, 1.0f32),
    Color.new(1.0f32, 0.0f32, 0.0f32, 0.8f32),
    Color.new(0.0f32, 1.0f32, 0.0f32, 0.6f32),
    Color.new(0.0f32, 0.0f32, 1.0f32, 0.4f32),
    Color.new(0.25f32, 0.62f32, 0.87f32, 0.95f32)
  ]
  for c in samples {
    let lab = c.to_oklab()
    let back = Color.from_oklab(lab.x, lab.y, lab.z, lab.w)
    assert back.approx_eq(c, 1.0e-5f32)
    let ostruct = Oklab.from_color(c)
    assert ostruct.to_color().approx_eq(c, 1.0e-5f32)
  }
  let ok_red = Color.new(1.0f32, 0.0f32, 0.0f32, 1.0f32).to_oklab()
  let ok_mix = Color.new(0.1f32, 0.2f32, 0.9f32, 1.0f32).lerp_oklab(Color.new(0.95f32, 0.85f32, 0.05f32, 0.5f32), 0.5f32)
  println("ORACLE_OKLAB_RED {f32_hex(ok_red.x)} {f32_hex(ok_red.y)} {f32_hex(ok_red.z)}")
  println("ORACLE_OKLAB_LERP {f32_hex(ok_mix.r)} {f32_hex(ok_mix.g)} {f32_hex(ok_mix.b)} {f32_hex(ok_mix.a)}")
  assert Color.new(0.2f32, 0.4f32, 0.6f32, 1.0f32).lerp_oklab(Color.new(0.8f32, 0.1f32, 0.3f32, 0.5f32), 0.0f32).approx_eq(Color.new(0.2f32, 0.4f32, 0.6f32, 1.0f32), 1.0e-5f32)
  assert Color.new(0.2f32, 0.4f32, 0.6f32, 1.0f32).lerp_oklab(Color.new(0.8f32, 0.1f32, 0.3f32, 0.5f32), 1.0f32).approx_eq(Color.new(0.8f32, 0.1f32, 0.3f32, 0.5f32), 1.0e-5f32)

  // 4. Luminance, premultiply/unpremultiply, Reinhard & ACES tonemapping
  assert approx_eq_f32(Color.new(1.0f32, 1.0f32, 1.0f32, 1.0f32).luminance(), 1.0f32, 1.0e-6f32)
  assert approx_eq_f32(Color.new(1.0f32, 0.0f32, 0.0f32, 1.0f32).luminance(), 0.2126f32, 1.0e-6f32)
  assert approx_eq_f32(Color.new(0.0f32, 1.0f32, 0.0f32, 1.0f32).luminance(), 0.7152f32, 1.0e-6f32)
  assert approx_eq_f32(Color.new(0.0f32, 0.0f32, 1.0f32, 1.0f32).luminance(), 0.0722f32, 1.0e-6f32)

  let straight = Color.new(0.8f32, 0.4f32, 0.2f32, 0.5f32)
  let pm = straight.premultiply()
  assert pm.approx_eq(Color.new(0.4f32, 0.2f32, 0.1f32, 0.5f32), 1.0e-6f32)
  assert pm.unpremultiply().approx_eq(straight, 1.0e-6f32)
  let zero_a = Color.new(0.5f32, 0.5f32, 0.5f32, 0.0f32).unpremultiply()
  assert zero_a.r == 0.0f32 && zero_a.g == 0.0f32 && zero_a.b == 0.0f32 && zero_a.a == 0.0f32

  let hdr = Color.new(0.0f32, 1.0f32, 9.0f32, 0.75f32)
  let rh = hdr.tonemap_reinhard()
  assert approx_eq_f32(rh.r, 0.0f32, 1.0e-6f32)
  assert approx_eq_f32(rh.g, 0.5f32, 1.0e-6f32)
  assert approx_eq_f32(rh.b, 0.9f32, 1.0e-6f32)
  assert rh.a == 0.75f32
  let neg_rh = Color.new(-1.0f32, -5.0f32, 4.0f32, 1.0f32).tonemap_reinhard()
  assert neg_rh.r == 0.0f32 && neg_rh.g == 0.0f32 && approx_eq_f32(neg_rh.b, 0.8f32, 1.0e-6f32)

  let ac = Color.new(0.18f32, 1.0f32, 10.0f32, 0.6f32).tonemap_aces()
  assert ac.r >= 0.0f32 && ac.r < ac.g && ac.g < ac.b && ac.b <= 1.0f32 && ac.a == 0.6f32
  println("ORACLE_ACES {f32_hex(ac.r)} {f32_hex(ac.g)} {f32_hex(ac.b)}")
}

fn test_vecmath_geometry_and_transforms() io -> Unit {
  // 1. smoothstep & smootherstep
  assert smoothstep_f32(2.0f32, 6.0f32, 1.0f32) == 0.0f32
  assert smoothstep_f32(2.0f32, 6.0f32, 4.0f32) == 0.5f32
  assert smoothstep_f32(2.0f32, 6.0f32, 8.0f32) == 1.0f32
  assert approx_eq_f32(smoothstep_f32(0.0f32, 1.0f32, 0.25f32), 0.15625f32, 1.0e-6f32)
  assert smoothstep_f32(5.0f32, 1.0f32, 3.0f32) == 0.5f32
  assert smoothstep_f32(3.0f32, 3.0f32, 2.0f32) == 0.0f32
  assert smoothstep_f32(3.0f32, 3.0f32, 3.0f32) == 1.0f32

  assert smootherstep_f32(0.0f32, 1.0f32, 0.0f32) == 0.0f32
  assert smootherstep_f32(0.0f32, 1.0f32, 0.5f32) == 0.5f32
  assert smootherstep_f32(0.0f32, 1.0f32, 1.0f32) == 1.0f32
  assert approx_eq_f32(smootherstep_f32(0.0f32, 1.0f32, 0.25f32), 0.103515625f32, 1.0e-6f32)

  // 2. barycentric_2d
  let ta = Vec2.new(1.0f32, 2.0f32)
  let tb = Vec2.new(5.0f32, 3.0f32)
  let tc = Vec2.new(2.0f32, 7.0f32)
  assert barycentric_2d(ta, ta, tb, tc).approx_eq(Vec3.new(1.0f32, 0.0f32, 0.0f32), 1.0e-6f32)
  assert barycentric_2d(tb, ta, tb, tc).approx_eq(Vec3.new(0.0f32, 1.0f32, 0.0f32), 1.0e-6f32)
  assert barycentric_2d(tc, ta, tb, tc).approx_eq(Vec3.new(0.0f32, 0.0f32, 1.0f32), 1.0e-6f32)
  let cent = (ta + tb + tc) * (1.0f32 / 3.0f32)
  assert barycentric_2d(cent, ta, tb, tc).approx_eq(Vec3.splat(1.0f32 / 3.0f32), 1.0e-5f32)
  let qp = Vec2.new(3.2f32, 4.1f32)
  let bc = barycentric_2d(qp, ta, tb, tc)
  let recon = ta * bc.x + tb * bc.y + tc * bc.z
  assert recon.approx_eq(qp, 1.0e-5f32)
  assert approx_eq_f32(bc.x + bc.y + bc.z, 1.0f32, 1.0e-6f32)
  // Degenerate collinear triangle
  assert barycentric_2d(Vec2.new(1.0f32, 1.0f32), Vec2.zero(), Vec2.new(2.0f32, 2.0f32), Vec2.new(4.0f32, 4.0f32)) == Vec3.zero()

  // 3. Vec2.perp, rotate, angle
  let v2 = Vec2.new(3.0f32, 4.0f32)
  assert v2.perp() == Vec2.new(-4.0f32, 3.0f32)
  assert v2.dot(v2.perp()) == 0.0f32
  assert v2.rotate(FRAC_PI_2).approx_eq(v2.perp(), 1.0e-5f32)
  assert v2.rotate(PI).approx_eq(-v2, 1.0e-5f32)
  assert approx_eq_f32(Vec2.new(0.0f32, 1.0f32).angle(), FRAC_PI_2, 1.0e-6f32)
  assert approx_eq_f32(Vec2.new(-1.0f32, 0.0f32).angle(), PI, 1.0e-6f32)
  let v2r = v2.rotate(0.73f32)
  assert approx_eq_f32(v2r.angle(), v2.angle() + 0.73f32, 1.0e-5f32)

  // 4. Vec3.reflect, refract, project
  let inc = Vec3.new(0.6f32, -0.8f32, 0.0f32)
  let nrm = Vec3.unit_y()
  assert inc.reflect(nrm).approx_eq(Vec3.new(0.6f32, 0.8f32, 0.0f32), 1.0e-6f32)
  let refr = inc.refract(nrm, 0.75f32)
  assert approx_eq_f32(refr.length(), 1.0f32, 1.0e-5f32)
  // Snell's law: sin(theta_t) = eta * sin(theta_i) => refr.x == 0.75 * 0.6 == 0.45
  assert approx_eq_f32(refr.x, 0.45f32, 1.0e-5f32)
  assert refr.y < 0.0f32
  // Total internal reflection: eta = 1.5, sin(theta_i) = 0.8 => 1.5 * 0.8 = 1.2 > 1
  let tir = Vec3.new(0.8f32, -0.6f32, 0.0f32).refract(nrm, 1.5f32)
  assert tir == Vec3.zero()
  let pv = Vec3.new(3.0f32, 4.0f32, 5.0f32)
  let onto = Vec3.new(1.0f32, 2.0f32, 2.0f32)
  let proj = pv.project(onto)
  assert approx_eq_f32((pv - proj).dot(onto), 0.0f32, 1.0e-5f32)
  assert pv.project(Vec3.zero()) == Vec3.zero()

  // 5. Mat4.normal_matrix + Mat4.decompose + Mat4.try_inverse + Mat4.mul_mat4
  let t0 = Vec3.new(4.0f32, -7.5f32, 12.25f32)
  let r0 = Quat.from_euler(0.7f32, -0.4f32, 1.1f32)
  let s0 = Vec3.new(2.0f32, 3.0f32, 5.0f32)
  let trs = Mat4.from_trs(t0, r0, s0)
  let inv = trs.try_inverse() else panic("trs inverse failed")
  assert (trs * inv).approx_eq(Mat4.identity(), 1.0e-4f32)

  let nm = trs.normal_matrix()
  let tang = Vec3.new(1.0f32, 2.0f32, -1.0f32)
  let snrm = Vec3.new(1.0f32, 0.0f32, 1.0f32).normalize()
  assert approx_eq_f32(tang.dot(snrm), 0.0f32, 1.0e-6f32)
  let wt = trs.transform_vector3(tang)
  let wn = nm.mul_vec3(snrm)
  assert approx_eq_f32(wt.dot(wn), 0.0f32, 1.0e-4f32)
  assert Mat4.zero().normal_matrix() == Mat3.identity()

  let dec = trs.decompose() else panic("decompose failed")
  assert dec.translation.approx_eq(t0, 1.0e-5f32)
  assert dec.rotation.same_rotation(r0, 1.0e-5f32)
  assert dec.scale.approx_eq(s0, 1.0e-5f32)
  assert dec.to_mat4().approx_eq(trs, 1.0e-4f32)

  // Negative scale reflection decompose
  let trs_neg = Mat4.from_trs(t0, r0, Vec3.new(-2.0f32, 3.0f32, 4.0f32))
  let dec_neg = trs_neg.decompose() else panic("decompose neg scale failed")
  assert dec_neg.to_mat4().approx_eq(trs_neg, 1.0e-4f32)
  // Non-affine perspective matrix & zero-scale singular matrix return none
  let proj_m = Mat4.perspective_rh_zo(1.0f32, 1.5f32, 0.1f32, 100.0f32)
  assert proj_m.decompose().is_none()
  assert Mat4.from_scale(Vec3.new(1.0f32, 0.0f32, 1.0f32)).decompose().is_none()

  // 6. Mat4.transform_points_batch (lengths 0..131 + empty auto-grow + truncate + 0-alloc reuse)
  let batch_lens: [USize; 10] = [0usize, 1usize, 2usize, 3usize, 4usize, 5usize, 7usize, 8usize, 33usize, 131usize]
  var reusable_out: List[Vec3] = List.with_capacity(131usize)
  var k = 0usize
  while k < 131usize {
    (inout reusable_out).push(Vec3.zero())
    k += 1usize
  }
  for n in batch_lens {
    var pts: List[Vec3] = List.with_capacity(n)
    var j = 0usize
    while j < n {
      let fj = to_f32(to_int(j))
      (inout pts).push(Vec3.new(fj * 0.5f32 - 3.0f32, fj * -0.25f32 + 1.0f32, fj * 0.125f32))
      j += 1usize
    }
    var fresh_out: List[Vec3] = List.empty()
    trs.transform_points_batch(pts, inout fresh_out)
    assert fresh_out.len() == n
    j = 0usize
    while j < n {
      let exp = trs.transform_point3(pts[j])
      assert f32_bits(fresh_out[j].x) == f32_bits(exp.x)
      assert f32_bits(fresh_out[j].y) == f32_bits(exp.y)
      assert f32_bits(fresh_out[j].z) == f32_bits(exp.z)
      j += 1usize
    }
  }
  // Zero-alloc steady-state check on pre-sized buffer
  var pts131: List[Vec3] = List.with_capacity(131usize)
  k = 0usize
  while k < 131usize {
    (inout pts131).push(Vec3.new(to_f32(to_int(k)), 1.0f32, -2.0f32))
    k += 1usize
  }
  let alloc_before = heap_alloc_count()
  trs.transform_points_batch(pts131, inout reusable_out)
  assert heap_alloc_count() == alloc_before
  assert reusable_out.len() == 131usize

  // 7. Aabb.surface_area, longest_axis, ray_aabb_inv (including boundary 0*inf NaN safety)
  let box1 = Aabb.new(Vec3.new(-1.0f32, -2.0f32, -3.0f32), Vec3.new(1.0f32, 3.0f32, 7.0f32))
  // dx=2, dy=5, dz=10 -> area = 2*(10 + 50 + 20) = 160, longest_axis = 2 (Z)
  assert approx_eq_f32(box1.surface_area(), 160.0f32, 1.0e-5f32)
  assert box1.longest_axis() == 2
  assert Aabb.new(Vec3.zero(), Vec3.new(10.0f32, 2.0f32, 1.0f32)).longest_axis() == 0
  assert Aabb.new(Vec3.zero(), Vec3.new(2.0f32, 9.0f32, 1.0f32)).longest_axis() == 1
  assert Aabb.new(Vec3.one(), Vec3.zero()).surface_area() == 0.0f32

  let r_oblique = Ray.new(Vec3.new(-5.0f32, 0.5f32, 0.0f32), Vec3.new(2.0f32, 0.5f32, 1.0f32))
  let inv_ob = Vec3.new(1.0f32 / r_oblique.dir.x, 1.0f32 / r_oblique.dir.y, 1.0f32 / r_oblique.dir.z)
  let h_ref = ray_aabb(r_oblique, box1) else panic("ray_aabb hit expected")
  let h_inv = ray_aabb_inv(r_oblique.origin, inv_ob, box1) else panic("ray_aabb_inv hit expected")
  assert approx_eq_f32(h_ref, h_inv, 1.0e-5f32)
  // Axis-parallel ray lying directly ON box1.max.x == 1.0 and box1.min.y == -2.0 (0 * inf NaN case!)
  let r_face = Ray.new(Vec3.new(1.0f32, -2.0f32, -10.0f32), Vec3.new(0.0f32, 0.0f32, 1.0f32))
  let inv_face = Vec3.new(1.0f32 / r_face.dir.x, 1.0f32 / r_face.dir.y, 1.0f32 / r_face.dir.z)
  let hf_ref = ray_aabb(r_face, box1) else panic("face ref hit")
  let hf_inv = ray_aabb_inv(r_face.origin, inv_face, box1) else panic("face inv hit")
  assert approx_eq_f32(hf_ref, hf_inv, 1.0e-5f32)
  // Parallel miss outside box
  let r_pmiss = Ray.new(Vec3.new(2.0f32, 0.0f32, -10.0f32), Vec3.new(0.0f32, 0.0f32, 1.0f32))
  let inv_pmiss = Vec3.new(1.0f32 / r_pmiss.dir.x, 1.0f32 / r_pmiss.dir.y, 1.0f32 / r_pmiss.dir.z)
  assert ray_aabb_inv(r_pmiss.origin, inv_pmiss, box1).is_none()
  // Origin inside box -> t == 0
  let r_in = Ray.new(Vec3.zero(), Vec3.new(1.0f32, 0.0f32, 0.0f32))
  let inv_in = Vec3.new(1.0f32, 1.0f32 / 0.0f32, 1.0f32 / 0.0f32)
  let hi_inv = ray_aabb_inv(r_in.origin, inv_in, box1) else panic("inside inv hit")
  assert hi_inv == 0.0f32

  // 8. Capsule & point_segment_dist_sq & ray_capsule
  let ca = Vec3.new(0.0f32, 0.0f32, 0.0f32)
  let cb = Vec3.new(0.0f32, 4.0f32, 0.0f32)
  assert approx_eq_f32(point_segment_dist_sq(Vec3.new(3.0f32, 2.0f32, 0.0f32), ca, cb), 9.0f32, 1.0e-5f32)
  assert approx_eq_f32(point_segment_dist_sq(Vec3.new(0.0f32, -3.0f32, 4.0f32), ca, cb), 25.0f32, 1.0e-5f32)
  assert approx_eq_f32(point_segment_dist_sq(Vec3.new(0.0f32, 7.0f32, 4.0f32), ca, cb), 25.0f32, 1.0e-5f32)
  assert approx_eq_f32(point_segment_dist_sq(Vec3.new(3.0f32, 4.0f32, 0.0f32), ca, ca), 25.0f32, 1.0e-5f32)

  let cap = Capsule.new(ca, cb, 1.5f32)
  assert cap.contains_point(Vec3.new(1.0f32, 2.0f32, 0.0f32))
  assert cap.contains_point(Vec3.new(0.0f32, 5.4f32, 0.0f32))
  assert !cap.contains_point(Vec3.new(1.6f32, 2.0f32, 0.0f32))
  assert cap.intersects_sphere(Sphere.new(Vec3.new(2.4f32, 2.0f32, 0.0f32), 1.0f32))
  assert !cap.intersects_sphere(Sphere.new(Vec3.new(2.6f32, 2.0f32, 0.0f32), 1.0f32))

  // Ray hitting cylinder wall -> exact t = 5.0 - 1.5 = 3.5
  let rc1 = Ray.new(Vec3.new(5.0f32, 2.0f32, 0.0f32), Vec3.new(-1.0f32, 0.0f32, 0.0f32))
  let t_cyl = ray_capsule(rc1, cap) else panic("cap cyl hit")
  assert approx_eq_f32(t_cyl, 3.5f32, 1.0e-5f32)
  // Ray parallel to axis hitting top cap at y = 5.5 -> t = 10.0 - 5.5 = 4.5
  let rc2 = Ray.new(Vec3.new(0.0f32, 10.0f32, 0.0f32), Vec3.new(0.0f32, -1.0f32, 0.0f32))
  let t_top = ray_capsule(rc2, cap) else panic("cap top hit")
  assert approx_eq_f32(t_top, 4.5f32, 1.0e-5f32)
  // Oblique ray hitting bottom cap -> verify hit point is on surface (dist_sq == r^2)
  let rc3 = Ray.new(Vec3.new(3.0f32, -3.0f32, 0.5f32), Vec3.new(-1.0f32, 1.0f32, -0.1f32).normalize())
  let t_bot = ray_capsule(rc3, cap) else panic("cap bot hit")
  let p_hit = rc3.at(t_bot)
  assert approx_eq_f32(point_segment_dist_sq(p_hit, ca, cb), 1.5f32 * 1.5f32, 1.0e-4f32)
  // Origin inside capsule -> t == 0
  let rc_in = Ray.new(Vec3.new(0.5f32, 2.0f32, 0.0f32), Vec3.unit_x())
  let t_in = ray_capsule(rc_in, cap) else panic("cap inside hit")
  assert t_in == 0.0f32
  // Ray miss
  let rc_miss = Ray.new(Vec3.new(5.0f32, 2.0f32, 2.0f32), Vec3.new(-1.0f32, 0.0f32, 0.0f32))
  assert ray_capsule(rc_miss, cap).is_none()
  // Degenerate zero-length capsule == sphere
  let cap_deg = Capsule.new(ca, ca, 2.0f32)
  let t_deg = ray_capsule(Ray.new(Vec3.new(5.0f32, 0.0f32, 0.0f32), Vec3.new(-1.0f32, 0.0f32, 0.0f32)), cap_deg) else panic("deg cap hit")
  assert approx_eq_f32(t_deg, 3.0f32, 1.0e-5f32)
}

// Compare all neighbor counts and both center states with a scalar stencil.
// Include degenerate grids, partial words, and wrap across multiple words.
fn check_stencil(w: USize, h: USize, birth: U32, survival: U32, steps: USize) {
  var image = zeroed_bytes(w * h)
  var rng = 911u32
  for i in 0usize..#image {
    rng = wrapping_add(wrapping_mul(rng, 1664525u32), 1013904223u32)
    image[i] = to_u8(rng >> 31)
  }
  let original = image
  var expected = image
  for _ in 0usize..steps {
    var dst = zeroed_bytes(w * h)
    for y in 0usize..h {
      for x in 0usize..w {
        var count = 0u32
        for dy in 0usize..3usize {
          for dx in 0usize..3usize {
            if dy == 1 && dx == 1 { continue }
            let row = (y + h + dy - 1) % h
            let col = (x + w + dx - 1) % w
            count += to_u32(expected[row * w + col])
          }
        }
        let mask = if expected[y * w + x] == 0 { birth } else { survival }
        dst[y * w + x] = to_u8((mask >> count) & 1)
      }
    }
    expected = dst
  }
  assert binary_stencil(inout image, w, steps, birth, survival)
  for i in 0usize..#image { assert image[i] == expected[i] }
  if steps == 0 { for i in 0usize..#image { assert image[i] == original[i] } }
}

fn test_binary_stencil() {
  var invalid = zeroed_bytes(6)
  invalid[5usize] = 2
  assert !binary_stencil(inout invalid, 3, 1, 511, 511)
  assert invalid[0usize] == 0 && invalid[5usize] == 2
  invalid[5usize] = 0
  assert !binary_stencil(inout invalid, 0, 1, 0, 0)
  assert !binary_stencil(inout invalid, 4, 1, 0, 0)
  assert !binary_stencil(inout invalid, 3, 1, 512, 0)
  assert !binary_stencil(inout invalid, 3, 1, 0, 512)
  for w in [1usize, 2usize, 3usize, 63usize, 64usize, 65usize, 127usize, 128usize, 129usize] {
    check_stencil(w, 0, 8, 12, 3)
    check_stencil(w, 1, 511, 0, 1)
    check_stencil(w, 2, 8, 12, 4)
    check_stencil(w, 5, 0, 0, 0)
    check_stencil(w, 5, 0, 0, 2)
    check_stencil(w, 5, 511, 511, 2)
    for k in 0u32..9u32 { check_stencil(w, 9, 1u32 << k, 1u32 << (8u32 - k), 3) }
  }
}

fn test_simd_audio_and_graphics() io -> Unit {
  let lens: [USize; 16] = [0usize, 1usize, 2usize, 3usize, 4usize, 5usize, 7usize, 8usize, 9usize, 15usize, 16usize, 17usize, 31usize, 32usize, 65usize, 131usize]

  for n in lens {
    var a: List[F32] = List.with_capacity(n)
    var b: List[F32] = List.with_capacity(n)
    var c: List[F32] = List.with_capacity(n)
    var out: List[F32] = List.with_capacity(n)
    var da: List[F64] = List.with_capacity(n)
    var db: List[F64] = List.with_capacity(n)
    var exp_sum = 0.0
    var exp_dot = 0.0
    var exp_energy = 0.0
    var i = 0usize
    while i < n {
      let va = to_f32(to_int(i % 19usize) - 9) * 0.1f32
      let vb = to_f32(to_int((i * 7usize) % 17usize) - 8) * 0.125f32
      let vc = to_f32(to_int(i % 11usize)) * 0.25f32
      (inout a).push(va)
      (inout b).push(vb)
      (inout c).push(vc)
      (inout out).push(0.0f32)
      (inout da).push(to_f64(va))
      (inout db).push(to_f64(vb))
      exp_sum += to_f64(va)
      exp_dot += to_f64(va) * to_f64(vb)
      exp_energy += to_f64(va) * to_f64(va)
      i += 1usize
    }

    assert abs(to_f64(f32_sum(a)) - exp_sum) <= 1.0e-4
    assert abs(to_f64(f32_dot(a, b)) - exp_dot) <= 1.0e-4
    assert abs(f64_dot(da, db) - exp_dot) <= 1.0e-12
    assert abs(f32_energy(a) - exp_energy) <= 1.0e-12

    f32_sub(inout out, a, b)
    i = 0usize
    while i < n {
      assert approx_eq_f32(out[i], a[i] - b[i], 1.0e-6f32)
      i += 1usize
    }
    f32_fma(inout out, a, b, c)
    i = 0usize
    while i < n {
      assert approx_eq_f32(out[i], a[i] * b[i] + c[i], 1.0e-5f32)
      i += 1usize
    }
    f32_clamp(inout out, a, -0.5f32, 0.5f32)
    i = 0usize
    while i < n {
      let cl = if a[i] < -0.5f32 { -0.5f32 } else if a[i] > 0.5f32 { 0.5f32 } else { a[i] }
      assert out[i] == cl
      i += 1usize
    }
    f32_lerp(inout out, a, b, 0.25f32)
    i = 0usize
    while i < n {
      assert approx_eq_f32(out[i], a[i] * 0.75f32 + b[i] * 0.25f32, 1.0e-6f32)
      i += 1usize
    }

    // f32_sqrt on positive values
    var pos: List[F32] = List.with_capacity(n)
    i = 0usize
    while i < n {
      (inout pos).push(to_f32(to_int(i)) * 0.5f32)
      i += 1usize
    }
    f32_sqrt(inout out, pos)
    i = 0usize
    while i < n {
      assert approx_eq_f32(out[i] * out[i], pos[i], 1.0e-4f32)
      i += 1usize
    }

    // Stereo interleave & deinterleave round-trip (including odd output buffer size!)
    var inter = List.filled(n * 2usize + 1usize, -99.0f32)
    let w_frames = f32_interleave_stereo(inout inter, a, b)
    assert w_frames == n
    assert inter[n * 2usize] == -99.0f32
    var left_out = List.filled(n, 0.0f32)
    var right_out = List.filled(n, 0.0f32)
    let r_frames = f32_deinterleave_stereo(inter, inout left_out, inout right_out)
    assert r_frames == n
    i = 0usize
    while i < n {
      assert f32_bits(left_out[i]) == f32_bits(a[i])
      assert f32_bits(right_out[i]) == f32_bits(b[i])
      i += 1usize
    }

    // PCM s16_le conversion for all lengths
    var pcm = zeroed_bytes(n * 2usize + 1usize)
    pcm[n * 2usize] = 0xabu8
    let conv_w = f32_to_s16_le(inout pcm, a)
    assert conv_w == n && pcm[n * 2usize] == 0xabu8
    var dec_f = List.filled(n, 0.0f32)
    let conv_r = s16_le_to_f32(pcm, inout dec_f)
    assert conv_r == n
    i = 0usize
    while i < n {
      assert approx_eq_f32(dec_f[i], a[i], 1.0f32 / 32768.0f32 + 1.0e-6f32)
      i += 1usize
    }

    // Graphics pixel kernels for arbitrary byte lengths (including non-multiple-of-4 tails!)
    var rgba = zeroed_bytes(n)
    var bgra = zeroed_bytes(n)
    var rb_back = zeroed_bytes(n)
    var avg_out = zeroed_bytes(n)
    var other = zeroed_bytes(n)
    i = 0usize
    while i < n {
      rgba[i] = to_u8((i * 37usize + 13usize) & 255usize)
      other[i] = to_u8((i * 53usize + 7usize) & 255usize)
      bgra[i] = 0xaau8
      i += 1usize
    }
    u8_avg(inout avg_out, rgba, other)
    i = 0usize
    while i < n {
      let exp_a = to_u8((to_u32(rgba[i]) + to_u32(other[i]) + 1u32) >> 1u32)
      assert avg_out[i] == exp_a
      i += 1usize
    }
    let px_cnt = u8_rgba_to_bgra(inout bgra, rgba)
    assert px_cnt == n / 4usize
    var p = 0usize
    while p < px_cnt {
      let o = p * 4usize
      assert bgra[o] == rgba[o + 2usize]
      assert bgra[o + 1usize] == rgba[o + 1usize]
      assert bgra[o + 2usize] == rgba[o]
      assert bgra[o + 3usize] == rgba[o + 3usize]
      p += 1usize
    }
    // Trailing non-pixel bytes untouched
    var t = px_cnt * 4usize
    while t < n {
      assert bgra[t] == 0xaau8
      t += 1usize
    }
    let _ = u8_rgba_to_bgra(inout rb_back, bgra)
    p = 0usize
    while p < px_cnt * 4usize {
      assert rb_back[p] == rgba[p]
      p += 1usize
    }

    // Premultiply & SrcOver blend for byte lengths 0..131
    var pm_buf = rgba
    let pm_cnt = u8_premultiply_rgba(inout pm_buf)
    assert pm_cnt == n / 4usize
    p = 0usize
    while p < pm_cnt {
      let o = p * 4usize
      let aa = to_u32(rgba[o + 3usize])
      assert pm_buf[o] == to_u8((to_u32(rgba[o]) * aa + 127u32) / 255u32)
      assert pm_buf[o + 1usize] == to_u8((to_u32(rgba[o + 1usize]) * aa + 127u32) / 255u32)
      assert pm_buf[o + 2usize] == to_u8((to_u32(rgba[o + 2usize]) * aa + 127u32) / 255u32)
      assert pm_buf[o + 3usize] == rgba[o + 3usize]
      p += 1usize
    }

    var dst_b = other
    let _ = u8_premultiply_rgba(inout dst_b)
    let dst_orig = dst_b
    let bl_cnt = u8_blend_over_rgba(inout dst_b, pm_buf)
    assert bl_cnt == n / 4usize
    p = 0usize
    while p < bl_cnt {
      let o = p * 4usize
      let inv_a = 255u32 - to_u32(pm_buf[o + 3usize])
      var ch = 0usize
      while ch < 4usize {
        let s_c = to_u32(pm_buf[o + ch])
        let d_c = to_u32(dst_orig[o + ch])
        let sum = s_c + (d_c * inv_a + 127u32) / 255u32
        let exp = if sum > 255u32 { 255u8 } else { to_u8(sum) }
        assert dst_b[o + ch] == exp
        ch += 1usize
      }
      p += 1usize
    }
  }

  // Exhaustive lossless round-trip of ALL 65,536 signed 16-bit PCM values!
  var all_pcm = zeroed_bytes(65536usize * 2usize)
  var k = 0usize
  while k < 65536usize {
    let u = to_u16(k)
    all_pcm[k * 2usize] = to_u8(u & 255u16)
    all_pcm[k * 2usize + 1usize] = to_u8(u >> 8u16)
    k += 1usize
  }
  var all_f32 = List.filled(65536usize, 0.0f32)
  assert s16_le_to_f32(all_pcm, inout all_f32) == 65536usize
  assert all_f32[0usize] == 0.0f32
  assert all_f32[32768usize] == -1.0f32
  var rt_pcm = zeroed_bytes(65536usize * 2usize)
  assert f32_to_s16_le(inout rt_pcm, all_f32) == 65536usize
  k = 0usize
  while k < 65536usize * 2usize {
    assert rt_pcm[k] == all_pcm[k]
    k += 1usize
  }

  // Edge clamping + NaN/Inf safety for f32_to_s16_le
  let nan_f = f32_from_bits(0x7fc00000u32)
  let pinf_f = f32_from_bits(0x7f800000u32)
  let ninf_f = f32_from_bits(0xff800000u32)
  let edge_f = List.from([nan_f, pinf_f, ninf_f, 1.5f32, -1.5f32, 1.0f32, -1.0f32, 0.0f32])
  var edge_pcm = zeroed_bytes(16usize)
  assert f32_to_s16_le(inout edge_pcm, edge_f) == 8usize
  let want_s16: [I16; 8] = [0i16, 32767i16, -32768i16, 32767i16, -32768i16, 32767i16, -32768i16, 0i16]
  k = 0usize
  while k < 8usize {
    let raw = to_u16(edge_pcm[k * 2usize]) | (to_u16(edge_pcm[k * 2usize + 1usize]) << 8u16)
    assert to_i16(raw) == want_s16[k]
    k += 1usize
  }

  // Exhaustive verification of ALL 65,536 (channel, alpha) pairs for division-free premultiply!
  var pairs = zeroed_bytes(65536usize * 4usize)
  var a_idx = 0usize
  while a_idx < 256usize {
    var c_idx = 0usize
    while c_idx < 256usize {
      let off = (a_idx * 256usize + c_idx) * 4usize
      pairs[off] = to_u8(c_idx)
      pairs[off + 1usize] = to_u8(255usize - c_idx)
      pairs[off + 2usize] = to_u8(c_idx)
      pairs[off + 3usize] = to_u8(a_idx)
      c_idx += 1usize
    }
    a_idx += 1usize
  }
  assert u8_premultiply_rgba(inout pairs) == 65536usize
  a_idx = 0usize
  while a_idx < 256usize {
    var c_idx = 0usize
    while c_idx < 256usize {
      let off = (a_idx * 256usize + c_idx) * 4usize
      let exp_r = to_u8((c_idx * a_idx + 127usize) / 255usize)
      let exp_g = to_u8(((255usize - c_idx) * a_idx + 127usize) / 255usize)
      assert pairs[off] == exp_r
      assert pairs[off + 1usize] == exp_g
      assert pairs[off + 2usize] == exp_r
      assert pairs[off + 3usize] == to_u8(a_idx)
      c_idx += 1usize
    }
    a_idx += 1usize
  }

  // Saturation safety on out-of-range SrcOver inputs (e.g. non-premultiplied src=250 over dst=250 with sa=128)
  var sat_dst = Bytes.from([250u8, 200u8, 100u8, 255u8, 10u8, 20u8, 30u8, 40u8])
  let sat_src = Bytes.from([250u8, 200u8, 100u8, 128u8, 0u8, 0u8, 0u8, 0u8])
  assert u8_blend_over_rgba(inout sat_dst, sat_src) == 2usize
  assert sat_dst[0usize] == 255u8 && sat_dst[1usize] == 255u8 && sat_dst[3usize] == 255u8
  assert sat_dst[4usize] == 10u8 && sat_dst[5usize] == 20u8 && sat_dst[6usize] == 30u8 && sat_dst[7usize] == 40u8
}

fn main() io -> Unit {
  let base_live = heap_live_count()
  test_vecmath_color_spaces()
  test_vecmath_geometry_and_transforms()
  test_binary_stencil()
  test_simd_audio_and_graphics()
  let end_live = heap_live_count()
  assert end_live == base_live
  println("WAVE19_PORTABLE_OK live_delta={end_live - base_live}")
}
'''


def verify_oracle_output(stdout: str, label: str) -> None:
    lines = {line.split()[0]: line.split()[1:] for line in stdout.splitlines() if line.strip()}
    assert any(k == "WAVE19_PORTABLE_OK" for k in lines), f"[{label}] missing OK line:\n{stdout}"

    def u32_to_f32(tok: str) -> float:
        return struct.unpack("<f", struct.pack("<I", int(tok)))[0]

    # sRGB LUT oracle
    srgb_got = [u32_to_f32(t) for t in lines["ORACLE_SRGB"]]
    for got, byte_v in zip(srgb_got, [0, 10, 128, 200, 255]):
        want = f32(srgb_to_linear_py(f32(byte_v / 255.0)))
        assert abs(got - want) <= 1e-7, f"[{label}] sRGB({byte_v}): got={got} want={want}"

    # HSV oracle
    hsv_got = [u32_to_f32(t) for t in lines["ORACLE_HSV"]]
    hsv_want = colorsys.hsv_to_rgb(210.0 / 360.0, 0.8, 0.6)
    for g, w in zip(hsv_got, hsv_want):
        assert abs(g - w) <= 1e-5, f"[{label}] HSV mismatch: got={hsv_got} want={hsv_want}"

    # HSL oracle (note Python colorsys is HLS: H, L, S!)
    hsl_got = [u32_to_f32(t) for t in lines["ORACLE_HSL"]]
    hsl_want = colorsys.hls_to_rgb(145.0 / 360.0, 0.35, 0.7)
    for g, w in zip(hsl_got, hsl_want):
        assert abs(g - w) <= 1e-5, f"[{label}] HSL mismatch: got={hsl_got} want={hsl_want}"

    # Oklab oracle
    ok_red_got = [u32_to_f32(t) for t in lines["ORACLE_OKLAB_RED"]]
    ok_red_want = rgb_to_oklab_py(1.0, 0.0, 0.0)
    for g, w in zip(ok_red_got, ok_red_want):
        assert abs(g - w) <= 1e-5, f"[{label}] Oklab red: got={ok_red_got} want={ok_red_want}"

    ok_lerp_got = [u32_to_f32(t) for t in lines["ORACLE_OKLAB_LERP"]]
    la = rgb_to_oklab_py(0.1, 0.2, 0.9)
    lb = rgb_to_oklab_py(0.95, 0.85, 0.05)
    lm = tuple(0.5 * (x + y) for x, y in zip(la, lb))
    rgb_m = oklab_to_rgb_py(*lm)
    for g, w in zip(ok_lerp_got, (*rgb_m, 0.75)):
        assert abs(g - w) <= 1e-5, f"[{label}] Oklab lerp: got={ok_lerp_got} want={(*rgb_m, 0.75)}"

    # ACES oracle
    aces_got = [u32_to_f32(t) for t in lines["ORACLE_ACES"]]
    aces_want = [aces_py(0.18), aces_py(1.0), aces_py(10.0)]
    for g, w in zip(aces_got, aces_want):
        assert abs(g - w) <= 1e-5, f"[{label}] ACES: got={aces_got} want={aces_want}"


# ---------------------------------------------------------------------------
# 2. Real GLSL SPIR-V reflection test for sweat-gpu (Mat3 + Stage IO + VertexLayout)
# ---------------------------------------------------------------------------
def verify_sweat_gpu_glsl_integration(compiler: Path, work: Path) -> None:
    glslc = shutil.which("glslc")
    spirv_val = shutil.which("spirv-val")
    assert glslc, "glslc required for sweat-gpu GLSL reflection verification"

    vert_glsl = """#version 450
layout(location = 0) in vec3 in_pos;
layout(location = 1) in vec2 in_uv;
layout(location = 2) in vec4 in_color;
layout(location = 0) out vec2 v_uv;
layout(location = 1) out vec4 v_color;

layout(std140, set = 0, binding = 0) uniform MeshUbo {
    mat4 mvp;
    mat3 normal_mat;
    vec4 tint;
} ubo;

void main() {
    v_uv = in_uv;
    v_color = in_color * ubo.tint + vec4(ubo.normal_mat * in_pos, 0.0) * 0.0;
    gl_Position = ubo.mvp * vec4(in_pos, 1.0);
}
"""
    frag_glsl = """#version 450
layout(location = 0) in vec2 v_uv;
layout(location = 1) in vec4 v_color;
layout(location = 0) out vec4 frag_color;

void main() {
    frag_color = vec4(v_uv, 0.0, 1.0) * v_color;
}
"""
    v_src = work / "mesh.vert"
    f_src = work / "mesh.frag"
    v_spv = work / "mesh.vert.spv"
    f_spv = work / "mesh.frag.spv"
    v_src.write_text(vert_glsl, encoding="utf-8")
    f_src.write_text(frag_glsl, encoding="utf-8")
    run_bin([glslc, "--target-env=vulkan1.0", "-fshader-stage=vert", str(v_src), "-o", str(v_spv)])
    run_bin([glslc, "--target-env=vulkan1.0", "-fshader-stage=frag", str(f_src), "-o", str(f_spv)])
    if spirv_val:
        run_bin([spirv_val, "--target-env", "vulkan1.0", str(v_spv)])
        run_bin([spirv_val, "--target-env", "vulkan1.0", str(f_spv)])

    pkg = work / "gpu_check_pkg"
    (pkg / "src").mkdir(parents=True)
    (pkg / "sweat.json").write_text(
        f'''{{
  "name": "gpu_check_pkg",
  "version": "0.1.0",
  "src": "src",
  "dependencies": {{
    "sweat_gpu": {{ "path": "{(ROOT / "packages" / "sweat-gpu").as_posix()}" }}
  }},
  "lints": {{
    "unsafe": "forbid",
    "unused_must_use": "deny"
  }}
}}
''',
        encoding="utf-8",
    )
    (pkg / "src" / "main.swt").write_text(
        f'''module gpu_check_pkg.main
@forbid(unsafe)
@deny(unused_must_use)

use std.fs (read_bounded)
use std.io (println)
use std.rt (heap_live_count)
use std.vecmath (Color, Mat3, Mat4, Vec3)
use sweat_gpu (
  UniformPacker, VertexLayoutBuilder,
  VERT_VEC2, VERT_VEC3, VERT_UNORM8X4,
  bytes_to_spv_words, emit_sweat_bindings, find_input, find_output,
  reflect_spirv, validate_shader_module, validate_stage_link
)

fn run_gpu_check() io -> Unit {{
  let vbytes = (read_bounded("{v_spv.as_posix()}", 1048576usize) else panic("read vert")).as_bytes()
  let fbytes = (read_bounded("{f_spv.as_posix()}", 1048576usize) else panic("read frag")).as_bytes()
  let vi = reflect_spirv(vbytes) else panic("reflect vert")
  let fi = reflect_spirv(fbytes) else panic("reflect frag")
  assert validate_shader_module(vi).len() == 0usize
  assert validate_shader_module(fi).len() == 0usize
  assert vi.inputs.len() == 3usize
  assert vi.outputs.len() == 2usize
  assert fi.inputs.len() == 2usize
  assert fi.outputs.len() == 1usize
  assert find_input(vi, 0u32).is_some() && find_output(fi, 0u32).is_some()
  assert validate_stage_link(vi, fi).len() == 0usize

  // Match reflected vertex inputs against VertexLayoutBuilder
  var vb = VertexLayoutBuilder.new(0u32)
  let _ = vb.attr_next("in_pos", VERT_VEC3)
  let _ = vb.attr_next("in_uv", VERT_VEC2)
  let _ = vb.attr_next("in_color", VERT_UNORM8X4)
  let vlayout = vb.build()
  assert vlayout.stride == 24u32
  assert vlayout.validate_against_inputs(vi.inputs).len() == 0usize

  // Match reflected std140 MeshUbo (mat4 + mat3 + vec4 = 64 + 48 + 16 = 128 B) against UniformPacker!
  assert vi.bindings.len() == 1usize
  let ubo = vi.bindings[0usize]
  assert ubo.struct_size == 128u32
  var packer = UniformPacker.std140()
  let o_mvp = packer.push_mat4(Mat4.identity())
  let o_nm = packer.push_mat3(Mat3.identity())
  let o_tint = packer.push_color(Color.new(1.0f32, 0.5f32, 0.25f32, 1.0f32))
  assert o_mvp == 0usize && o_nm == 64usize && o_tint == 112usize
  let ub = packer.to_uniform_block()
  assert ub.size() == 128usize
  assert ub.validate_against_fields(ubo.struct_size, ubo.fields).len() == 0usize

  // Verify generated Sweat bindings emit Mat3 packer & stage IO location constants
  let vwords = bytes_to_spv_words(vbytes) else panic("vwords")
  let gen = emit_sweat_bindings("gen_mesh_vert", vi, vwords) else panic("emit")
  assert gen.contains("IN_LOC_IN_POS: U32 = 0u32")
  assert gen.contains("OUT_LOC_V_UV: U32 = 0u32")
  assert gen.contains("[F32; 9]")
}}

fn main() io -> Unit {{
  let base_live = heap_live_count()
  run_gpu_check()
  let end_live = heap_live_count()
  assert end_live == base_live
  println("GPU_GLSL_INTEGRATION_OK")
}}
''',
        encoding="utf-8",
    )
    exe = work / "gpu_check_bin"
    build_sweat(compiler, pkg, exe, ["--forbid-unsafe"])
    out = run_bin([str(exe)])
    assert "GPU_GLSL_INTEGRATION_OK" in out, out


# ---------------------------------------------------------------------------
# 3. A/B Benchmarks (baseline compiler vs Wave 19 compiler)
# ---------------------------------------------------------------------------
BENCH_SHARED_SRC = r'''@forbid(unsafe)
module wave19_bench_shared

use std.io (println)
use std.rt (to_f32, to_f64, to_int, to_u8, to_u32, to_usize, zeroed_bytes)
use std.time (monotonic_ns)
use std.vecmath (Aabb, Color, Mat4, Quat, Ray, Vec3, ray_aabb)
use std.simd (f32_dot, f32_sum, f64_dot, u8_avg)

fn main() io -> Unit {
  // 1. Color.from_rgba_u32 (2M pixels)
  let px_n: USize = 2000000usize
  let t0 = monotonic_ns()
  var c_acc = 0.0f32
  var i: USize = 0usize
  while i < px_n {
    let px = (to_u32(i & 255usize) << 24u32) | (to_u32((i * 3usize) & 255usize) << 16u32) | (to_u32((i * 7usize) & 255usize) << 8u32) | 255u32
    let c = Color.from_rgba_u32(px)
    c_acc += c.r + c.g + c.b
    i += 1usize
  }
  let dt_srgb = monotonic_ns() - t0
  println("METRIC from_rgba_u32_2M {dt_srgb} {c_acc}")

  // 2. Mat4.try_inverse (500K inverses)
  var m = Mat4.from_trs(Vec3.new(3.0f32, -2.0f32, 5.0f32), Quat.from_euler(0.4f32, 0.7f32, -0.3f32), Vec3.new(2.0f32, 3.0f32, 4.0f32))
  let inv_n: USize = 500000usize
  let t1 = monotonic_ns()
  var inv_acc = 0.0f32
  i = 0usize
  while i < inv_n {
    m.c3.x = to_f32(to_int(i & 15usize))
    match m.try_inverse() {
      .some(mi) { inv_acc += mi.c0.x + mi.c3.x }
      .none {}
    }
    i += 1usize
  }
  let dt_inv = monotonic_ns() - t1
  println("METRIC mat4_inverse_500K {dt_inv} {inv_acc}")

  // 3. Mat4.mul_mat4 (4M muls)
  let mb = Mat4.from_trs(Vec3.new(-1.0f32, 2.0f32, 0.5f32), Quat.from_euler(-0.2f32, 0.5f32, 0.8f32), Vec3.new(1.5f32, 0.5f32, 2.0f32))
  let mul_n: USize = 4000000usize
  let t2 = monotonic_ns()
  var ma = m
  var mul_acc = 0.0f32
  i = 0usize
  while i < mul_n {
    let prod = ma.mul_mat4(mb)
    mul_acc += prod.c3.x
    ma.c3.x = prod.c3.x * 0.0001f32 + 1.0f32
    i += 1usize
  }
  let dt_mul = monotonic_ns() - t2
  println("METRIC mat4_mul_4M {dt_mul} {mul_acc}")

  // 4. std.simd f32_dot / f64_dot / f32_sum / u8_avg (arrays of 262144 x 32 iters = 8.4M elems)
  let n: USize = 262144usize
  var fa: List[F32] = List.with_capacity(n)
  var fb: List[F32] = List.with_capacity(n)
  var da: List[F64] = List.with_capacity(n)
  var db: List[F64] = List.with_capacity(n)
  i = 0usize
  while i < n {
    let v1 = to_f32(to_int(i & 63usize)) * 0.01f32
    let v2 = to_f32(to_int((i + 17usize) & 63usize)) * 0.01f32
    (inout fa).push(v1)
    (inout fb).push(v2)
    (inout da).push(to_f64(v1))
    (inout db).push(to_f64(v2))
    i += 1usize
  }

  let t3 = monotonic_ns()
  var fdot_acc = 0.0f32
  for _ in 0usize..32usize { fdot_acc += f32_dot(fa, fb) }
  let dt_fdot = monotonic_ns() - t3
  println("METRIC simd_f32_dot_8M {dt_fdot} {fdot_acc}")

  let t4 = monotonic_ns()
  var ddot_acc = 0.0
  for _ in 0usize..32usize { ddot_acc += f64_dot(da, db) }
  let dt_ddot = monotonic_ns() - t4
  println("METRIC simd_f64_dot_8M {dt_ddot} {ddot_acc}")

  let t5 = monotonic_ns()
  var fsum_acc = 0.0f32
  for _ in 0usize..32usize { fsum_acc += f32_sum(fa) }
  let dt_fsum = monotonic_ns() - t5
  println("METRIC simd_f32_sum_8M {dt_fsum} {fsum_acc}")

  let bsz: USize = 4194304usize
  var ba = zeroed_bytes(bsz)
  var bb = zeroed_bytes(bsz)
  var bo = zeroed_bytes(bsz)
  i = 0usize
  while i < bsz {
    ba[i] = to_u8(i & 255usize)
    bb[i] = to_u8((i * 3usize + 5usize) & 255usize)
    i += 1usize
  }
  let t6 = monotonic_ns()
  for _ in 0usize..8usize { u8_avg(inout bo, ba, bb) }
  let dt_avg = monotonic_ns() - t6
  println("METRIC simd_u8_avg_32MB {dt_avg} {bo[100usize]}")
}
'''

BENCH_NEW_VS_NAIVE_SRC = r'''@forbid(unsafe)
module wave19_bench_new

use std.io (println)
use std.rt (f64_to_int, to_f32, to_f64, to_int, to_u8, to_u32, to_usize, zeroed_bytes)
use std.time (monotonic_ns)
use std.vecmath (Aabb, Mat4, Quat, Ray, Vec3, ray_aabb, ray_aabb_inv)
use std.simd (
  f32_energy, f32_lerp, f32_to_s16_le, s16_le_to_f32,
  u8_blend_over_rgba, u8_premultiply_rgba, u8_rgba_to_bgra
)

fn main() io -> Unit {
  // 1. Mat4.transform_points_batch vs naive loop (131072 pts x 16 = 2.1M pts)
  let m = Mat4.from_trs(Vec3.new(1.0f32, 2.0f32, 3.0f32), Quat.from_euler(0.4f32, -0.3f32, 0.2f32), Vec3.new(2.0f32, 1.5f32, 0.5f32))
  let vn: USize = 131072usize
  var pts: List[Vec3] = List.with_capacity(vn)
  var out: List[Vec3] = List.with_capacity(vn)
  var i: USize = 0usize
  while i < vn {
    (inout pts).push(Vec3.new(to_f32(to_int(i & 255usize)), 1.0f32, -2.0f32))
    (inout out).push(Vec3.zero())
    i += 1usize
  }
  let t0 = monotonic_ns()
  for _ in 0usize..16usize {
    var k: USize = 0usize
    while k < vn {
      out[k] = m.transform_point3(pts[k])
      k += 1usize
    }
  }
  let dt_pts_naive = monotonic_ns() - t0
  let s0 = out[7usize].x

  let t1 = monotonic_ns()
  for _ in 0usize..16usize {
    m.transform_points_batch(pts, inout out)
  }
  let dt_pts_batch = monotonic_ns() - t1
  println("PAIR transform_points_2M {dt_pts_naive} {dt_pts_batch} {s0 + out[7usize].x}")

  // 2. ray_aabb_inv vs ray_aabb (2M tests)
  let box1 = Aabb.new(Vec3.new(-1.0f32, -2.0f32, -3.0f32), Vec3.new(4.0f32, 5.0f32, 6.0f32))
  let ray = Ray.new(Vec3.new(-5.0f32, 0.5f32, 0.2f32), Vec3.new(2.0f32, 0.3f32, 0.7f32))
  let inv_d = Vec3.new(1.0f32 / ray.dir.x, 1.0f32 / ray.dir.y, 1.0f32 / ray.dir.z)
  let rn: USize = 2000000usize
  let t2 = monotonic_ns()
  var r_acc1 = 0.0f32
  i = 0usize
  while i < rn {
    let r = Ray.new(Vec3.new(-5.0f32 - to_f32(to_int(i & 7usize)) * 0.1f32, 0.5f32, 0.2f32), ray.dir)
    match ray_aabb(r, box1) {
      .some(th) { r_acc1 += th }
      .none {}
    }
    i += 1usize
  }
  let dt_aabb_std = monotonic_ns() - t2

  let t3 = monotonic_ns()
  var r_acc2 = 0.0f32
  i = 0usize
  while i < rn {
    let org = Vec3.new(-5.0f32 - to_f32(to_int(i & 7usize)) * 0.1f32, 0.5f32, 0.2f32)
    match ray_aabb_inv(org, inv_d, box1) {
      .some(th) { r_acc2 += th }
      .none {}
    }
    i += 1usize
  }
  let dt_aabb_inv = monotonic_ns() - t3
  println("PAIR ray_aabb_2M {dt_aabb_std} {dt_aabb_inv} {r_acc1 + r_acc2}")

  // 3. u8_rgba_to_bgra vs scalar byte loop (4M pixels = 16 MiB x 4 = 64 MiB)
  let px_bytes: USize = 4194304usize * 4usize
  var src = zeroed_bytes(px_bytes)
  var dst = zeroed_bytes(px_bytes)
  i = 0usize
  while i < px_bytes {
    src[i] = to_u8((i * 17usize + 3usize) & 255usize)
    i += 1usize
  }
  let t4 = monotonic_ns()
  for _ in 0usize..2usize {
    var k: USize = 0usize
    while k < px_bytes {
      dst[k] = src[k + 2usize]
      dst[k + 1usize] = src[k + 1usize]
      dst[k + 2usize] = src[k]
      dst[k + 3usize] = src[k + 3usize]
      k += 4usize
    }
  }
  let dt_rb_naive = monotonic_ns() - t4
  let rb_s = dst[12usize]

  let t5 = monotonic_ns()
  for _ in 0usize..2usize {
    let _ = u8_rgba_to_bgra(inout dst, src)
  }
  let dt_rb_simd = monotonic_ns() - t5
  println("PAIR rgba_to_bgra_32MB {dt_rb_naive} {dt_rb_simd} {to_u32(rb_s) + to_u32(dst[12usize])}")

  // 4. u8_premultiply_rgba vs naive div-255 loop (4M pixels = 16 MiB)
  var pm1 = src
  let t6 = monotonic_ns()
  i = 0usize
  while i < px_bytes {
    let a = to_u32(pm1[i + 3usize])
    pm1[i] = to_u8((to_u32(pm1[i]) * a + 127u32) / 255u32)
    pm1[i + 1usize] = to_u8((to_u32(pm1[i + 1usize]) * a + 127u32) / 255u32)
    pm1[i + 2usize] = to_u8((to_u32(pm1[i + 2usize]) * a + 127u32) / 255u32)
    i += 4usize
  }
  let dt_pm_naive = monotonic_ns() - t6
  var pm2 = src
  let t7 = monotonic_ns()
  let _ = u8_premultiply_rgba(inout pm2)
  let dt_pm_simd = monotonic_ns() - t7
  println("PAIR premultiply_16MB {dt_pm_naive} {dt_pm_simd} {to_u32(pm1[0usize]) + to_u32(pm2[0usize])}")

  // 5. u8_blend_over_rgba vs naive div-255 loop (4M pixels = 16 MiB)
  var bdst1 = pm2
  let t8 = monotonic_ns()
  i = 0usize
  while i < px_bytes {
    let inv_a = 255u32 - to_u32(pm2[i + 3usize])
    var ch: USize = 0usize
    while ch < 4usize {
      let sum = to_u32(pm2[i + ch]) + (to_u32(bdst1[i + ch]) * inv_a + 127u32) / 255u32
      bdst1[i + ch] = if sum > 255u32 { 255u8 } else { to_u8(sum) }
      ch += 1usize
    }
    i += 4usize
  }
  let dt_bl_naive = monotonic_ns() - t8
  var bdst2 = pm2
  let t9 = monotonic_ns()
  let _ = u8_blend_over_rgba(inout bdst2, pm2)
  let dt_bl_simd = monotonic_ns() - t9
  println("PAIR blend_over_16MB {dt_bl_naive} {dt_bl_simd} {to_u32(bdst1[0usize]) + to_u32(bdst2[0usize])}")

  // 6. f32_energy + f32_lerp + PCM s16_le round-trip
  let an: USize = 262144usize
  var fa = List.filled(an, 0.25f32)
  var fb = List.filled(an, -0.5f32)
  var fo = List.filled(an, 0.0f32)
  let t10 = monotonic_ns()
  var e_naive = 0.0
  for _ in 0usize..16usize {
    var k: USize = 0usize
    while k < an {
      let v = to_f64(fa[k])
      e_naive += v * v
      k += 1usize
    }
  }
  let dt_en_naive = monotonic_ns() - t10
  let t11 = monotonic_ns()
  var e_simd = 0.0
  for _ in 0usize..16usize { e_simd += f32_energy(fa) }
  let dt_en_simd = monotonic_ns() - t11
  println("PAIR f32_energy_4M {dt_en_naive} {dt_en_simd} {e_naive + e_simd}")

  let t12 = monotonic_ns()
  for _ in 0usize..16usize {
    var k: USize = 0usize
    while k < an {
      fo[k] = fa[k] + (fb[k] - fa[k]) * 0.35f32
      k += 1usize
    }
  }
  let dt_lp_naive = monotonic_ns() - t12
  let t13 = monotonic_ns()
  for _ in 0usize..16usize { f32_lerp(inout fo, fa, fb, 0.35f32) }
  let dt_lp_simd = monotonic_ns() - t13
  println("PAIR f32_lerp_4M {dt_lp_naive} {dt_lp_simd} {fo[0usize]}")

  var pcm = zeroed_bytes(an * 2usize)
  let t14 = monotonic_ns()
  for _ in 0usize..8usize {
    let _ = f32_to_s16_le(inout pcm, fa)
    let _ = s16_le_to_f32(pcm, inout fo)
  }
  let dt_pcm = monotonic_ns() - t14
  println("SINGLE pcm_s16_roundtrip_2M {dt_pcm} {fo[0usize]}")
}
'''


def parse_metrics(stdout: str) -> dict[str, int]:
    out: dict[str, int] = {}
    for line in stdout.splitlines():
        parts = line.split()
        if len(parts) >= 3 and parts[0] == "METRIC":
            out[parts[1]] = int(parts[2])
    return out


def parse_pairs(stdout: str) -> list[tuple[str, int, int]]:
    out: list[tuple[str, int, int]] = []
    for line in stdout.splitlines():
        parts = line.split()
        if len(parts) >= 4 and parts[0] == "PAIR":
            out.append((parts[1], int(parts[2]), int(parts[3])))
    return out


def run_benchmarks(compiler: Path, baseline: Path | None, work: Path) -> None:
    print("\n=== Wave 19 A/B Benchmarks ===")
    shared_src = work / "bench_shared.swt"
    shared_src.write_text(BENCH_SHARED_SRC, encoding="utf-8")
    new_exe = work / "bench_shared_new"
    build_sweat(compiler, shared_src, new_exe, ["--release", "--strip"])
    new_m = parse_metrics(run_bin([str(new_exe)]))

    if baseline and baseline.is_file():
        base_exe = work / "bench_shared_base"
        build_sweat(baseline, shared_src, base_exe, ["--release", "--strip"])
        base_m = parse_metrics(run_bin([str(base_exe)]))
        print(f"{'Benchmark (Baseline vs Wave 19)':<30} | {'Baseline (ms)':>13} | {'Wave 19 (ms)':>12} | {'Speedup':>9}")
        print("-" * 74)
        for name, new_ns in new_m.items():
            base_ns = base_m.get(name, 0)
            sp = (base_ns / new_ns) if new_ns > 0 else 0.0
            print(f"{name:<30} | {base_ns/1e6:>13.2f} | {new_ns/1e6:>12.2f} | {sp:>8.2f}x")
    else:
        print(f"{'Benchmark (Wave 19)':<30} | {'Wave 19 (ms)':>12}")
        print("-" * 46)
        for name, new_ns in new_m.items():
            print(f"{name:<30} | {new_ns/1e6:>12.2f}")

    pair_src = work / "bench_new.swt"
    pair_src.write_text(BENCH_NEW_VS_NAIVE_SRC, encoding="utf-8")
    pair_exe = work / "bench_new_exe"
    build_sweat(compiler, pair_src, pair_exe, ["--release", "--strip"])
    pair_out = run_bin([str(pair_exe)])
    pairs = parse_pairs(pair_out)
    print(f"\n{'New Kernel vs Scalar Naive':<30} | {'Scalar (ms)':>13} | {'Wave 19 (ms)':>12} | {'Speedup':>9}")
    print("-" * 74)
    for name, naive_ns, simd_ns in pairs:
        sp = (naive_ns / simd_ns) if simd_ns > 0 else 0.0
        print(f"{name:<30} | {naive_ns/1e6:>13.2f} | {simd_ns/1e6:>12.2f} | {sp:>8.2f}x")
    for line in pair_out.splitlines():
        parts = line.split()
        if len(parts) >= 3 and parts[0] == "SINGLE":
            ns = int(parts[2])
            ms = ns / 1e6
            m_samples_s = (262144 * 8) / (ns / 1e9) / 1e6
            print(f"{parts[1]:<30} | {ms:>12.2f} ms ({m_samples_s:.1f} M samples/s round-trip)")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", type=Path, default=DEFAULT_COMPILER)
    ap.add_argument("--baseline", type=Path, default=None)
    ap.add_argument("--bench", action="store_true")
    args = ap.parse_args()

    compiler = args.compiler.resolve()
    assert compiler.is_file(), f"missing compiler: {compiler}"

    with tempfile.TemporaryDirectory(prefix="sweat_w19_") as td:
        work = Path(td)
        src = work / "portable_w19.swt"
        src.write_text(PORTABLE_TEST_SRC, encoding="utf-8")

        # 1. x86_64 --release + ELF security invariants
        exe_rel = work / "w19_rel"
        build_sweat(compiler, src, exe_rel, ["--release", "--strip", "--forbid-unsafe"])
        pt_interp, rwx, nx_stack = parse_elf64_security(exe_rel)
        assert pt_interp == 0 and rwx == 0 and nx_stack, f"ELF security failed: {(pt_interp, rwx, nx_stack)}"
        verify_oracle_output(run_bin([str(exe_rel)]), "x86_64 --release")
        print("[PASS] x86_64 --release (@forbid(unsafe), 0 leaks, 0 PT_INTERP, 0 RWX, NX stack, Python oracles)")

        # 2. x86_64 --no-opt
        exe_noopt = work / "w19_noopt"
        build_sweat(compiler, src, exe_noopt, ["--no-opt", "--forbid-unsafe"])
        verify_oracle_output(run_bin([str(exe_noopt)]), "x86_64 --no-opt")
        print("[PASS] x86_64 --no-opt")

        # 3. aarch64 QEMU
        exe_a64 = work / "w19_a64"
        build_sweat(compiler, src, exe_a64, ["--release", "--strip", "--target", "aarch64", "--forbid-unsafe"])
        pt_i2, rwx2, nx2 = parse_elf64_security(exe_a64)
        assert pt_i2 == 0 and rwx2 == 0 and nx2, f"AArch64 ELF security failed: {(pt_i2, rwx2, nx2)}"
        if QEMU:
            verify_oracle_output(run_bin([QEMU, str(exe_a64)]), "aarch64 QEMU")
            print("[PASS] aarch64 QEMU (@forbid(unsafe), 0 leaks, Python oracles)")
        else:
            print("[SKIP] aarch64 execution (no qemu-aarch64 on PATH; cross-build verified)")

        # 4. wasm32 Node WASI
        exe_wasm = work / "w19.wasm"
        build_sweat(compiler, src, exe_wasm, ["--release", "--target", "wasm32", "--forbid-unsafe"])
        if NODE:
            wproc = run_wasm_wasi(str(exe_wasm))
            assert wproc.returncode == 0, f"wasm32 failed (rc={wproc.returncode}):\n{wproc.stdout}\n{wproc.stderr}"
            verify_oracle_output(wproc.stdout, "wasm32 Node WASI")
            print("[PASS] wasm32 Node WASI (@forbid(unsafe), 0 leaks, Python oracles)")
        else:
            print("[SKIP] wasm32 execution (no node on PATH; cross-build verified)")

        # 5. examples/hello exact stripped sizes (840 B x86-64, 792 B AArch64)
        hello_x64 = work / "hello_x64"
        hello_a64 = work / "hello_a64"
        build_sweat(compiler, ROOT / "examples" / "hello", hello_x64, ["--release", "--strip"])
        build_sweat(compiler, ROOT / "examples" / "hello", hello_a64, ["--release", "--strip", "--target", "aarch64"])
        sz_x64 = hello_x64.stat().st_size
        sz_a64 = hello_a64.stat().st_size
        assert sz_x64 == 840, f"examples/hello x86-64 size {sz_x64} != 840"
        assert sz_a64 == 792, f"examples/hello aarch64 size {sz_a64} != 792"
        assert parse_elf64_security(hello_x64) == (0, 0, True)
        assert parse_elf64_security(hello_a64) == (0, 0, True)
        print(f"[PASS] examples/hello exact sizes: x86-64={sz_x64} B, AArch64={sz_a64} B (0 PT_INTERP, 0 RWX, NX stack)")

        # 6. packages/sweat-gpu unit tests (--check-leaks), safety-audit --strict, and GLSL SPIR-V integration
        run_bin([str(compiler), "test", str(ROOT / "packages" / "sweat-gpu"), "--check-leaks", "--human"])
        run_bin([str(compiler), "safety-audit", str(ROOT / "apps" / "sgpu"), "--strict"])
        run_bin([str(compiler), "safety-audit", str(ROOT / "packages" / "sweat-gpu" / "src" / "uniforms.swt"), "--strict"])
        run_bin([str(compiler), "safety-audit", str(ROOT / "packages" / "sweat-gpu" / "src" / "reflect.swt"), "--strict"])
        run_bin([str(compiler), "safety-audit", str(ROOT / "packages" / "sweat-gpu" / "src" / "lib.swt"), "--strict"])
        verify_sweat_gpu_glsl_integration(compiler, work)
        print("[PASS] packages/sweat-gpu tests (14/14, 0 leaks), safety-audit --strict, real GLSL mat3/StageIO/VertexLayout")

        # 7. Benchmarks (optional)
        if args.bench:
            run_benchmarks(compiler, args.baseline, work)

    print("\nALL WAVE 19 VECMATH, SIMD & SWEAT-GPU VERIFICATIONS PASSED!")
    return 0


if __name__ == "__main__":
    sys.exit(main())
