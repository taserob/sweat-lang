#!/usr/bin/env python3
"""Wave 18 Graphics, 2D Raster, Codecs & Font Verification & A/B Benchmark Suite.

Verifies all Wave 18 additions and performance upgrades in `std.image` and `std.font`:
  1. New Codecs & Auto-Detection (`std.image`):
     - QOI v1.0 (`qoi_encode`, `qoi_decode`, `qoi_decode_with_limits`): exact 14B header,
       auto-detected RGB(3)/RGBA(4) channels, 64-entry running hash, all 6 chunk ops
       (OP_RUN/OP_INDEX/OP_DIFF/OP_LUMA/OP_RGB/OP_RGBA), 8B end marker, strict limits.
     - BMP (`bmp_encode`, `bmp_decode`, `bmp_decode_with_limits`): 32-bit top-down BGRA
       BITMAPV4HEADER encoder (full PIL RGBA interop), 24-bit BGR & 32-bit BGRA/BGRX
       decoder (bottom-up & top-down, BI_RGB & BI_BITFIELDS, overflow-safe mask validation).
     - PPM P6 (`ppm_encode`, `ppm_decode`, `ppm_decode_with_limits`): `#` comments,
       whitespace, strictly 1 whitespace byte after maxval 255, strict limits.
     - Auto-detecting `image_decode` & `image_decode_with_limits` (PNG/JPEG/QOI/BMP/PPM).
  2. 2D Antialiased Vector Primitives, Gradients, Blend Modes, Filters & Transforms:
     - `fill_circle_aa`, `stroke_circle_aa`, `draw_line_aa`, `fill_triangle_aa`,
       `fill_polygon` (4x supersampled even-odd), `draw_quad_bezier`, `draw_cubic_bezier`
       (adaptive flatness + zero joint double-blending).
     - `BlendMode` (`SrcOver`, `Src`, `Add`, `Multiply`, `Screen`) + `blit_blend`,
       `fill_linear_gradient`, `fill_radial_gradient`.
     - `box_blur`, `gaussian_blur` (3-pass Kovesi O(1)/px), `resize_bicubic`
       (separable 2-pass Catmull-Rom 4-tap), `crop`, `flip_horizontal`, `flip_vertical`,
       `rotate_90_cw`, `rotate_180`, `rotate_270`, `premultiply_alpha`,
       `unpremultiply_alpha`, `generate_mipmaps`.
  3. Cross-Target `@forbid(unsafe)` Parity, Zero Leaks, Host Interop & Baseline Parity:
     - `x86_64-linux --release`, `x86_64-linux --no-opt`, `aarch64-linux --release` (QEMU),
       `wasm32 --release` (Node WASI) — identical FNV-64 signature + `heap_live_count() == 0`.
     - Independent pure-Python QOI v1.0 reference oracle + PIL interop (BMP/PPM/PNG/JPEG).
     - Adversarial hostile corpus (50+ malformed/bomb inputs) -> 100% rejected, 0 leaks.
     - Real TrueType `std.font` (`Font.parse`, `rasterize_glyph`, `GlyphCache`) + 0 leaks.
     - Bit-exact parity vs `--baseline` on PNG, JPEG, 2D blit/fill/resize, and `std.font`.
  4. Binary Size & ELF Security Invariants:
     - `examples/hello --release --strip` == 840 B (x86-64) / 792 B (AArch64),
       0 PT_INTERP, 0 RWX, NX `PT_GNU_STACK`.
  5. Before/After A/B Benchmark Table (`--bench` vs `--baseline`).
"""

import argparse
import io
import math
import os
import statistics
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

try:
    from PIL import Image as PilImage
    HAS_PIL = True
except Exception:
    PilImage = None
    HAS_PIL = False

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
from elf_checks import assert_zero_libc_pie
from test_backends import NODE, QEMU, run_wasm_wasi

PASS = 0
FAIL = 0


def check(cond: bool, name: str, detail: str = "") -> None:
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  [PASS] {name}")
    else:
        FAIL += 1
        print(f"  [FAIL] {name}")
        if detail:
            print(f"         {detail}")


def write_pkg(pkg_dir: Path, name: str, main_src: str) -> Path:
    (pkg_dir / "src").mkdir(parents=True, exist_ok=True)
    (pkg_dir / "sweat.json").write_text(
        f'{{"name":"{name}","version":"0.1.0","entry":"src/main.swt"}}\n'
    )
    (pkg_dir / "src" / "main.swt").write_text(main_src)
    return pkg_dir


def build_pkg(compiler: Path, pkg_dir: Path, out_bin: Path, extra_args=None) -> subprocess.CompletedProcess:
    cmd = [str(compiler), "build", "--no-cache", "-o", str(out_bin), "--human"]
    if extra_args:
        cmd.extend(extra_args)
    cmd.append(str(pkg_dir))
    return subprocess.run(cmd, capture_output=True, text=True, timeout=180)


def find_system_ttf() -> Path | None:
    candidates = [
        Path("/usr/share/fonts/Adwaita/AdwaitaSans-Regular.ttf"),
        Path("/usr/share/fonts/TTF/DejaVuSans.ttf"),
        Path("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"),
        Path("/usr/share/fonts/noto/NotoSans-Regular.ttf"),
        Path("/usr/share/fonts/liberation/LiberationSans-Regular.ttf"),
    ]
    for c in candidates:
        if c.is_file():
            return c
    fonts_root = Path("/usr/share/fonts")
    if fonts_root.is_dir():
        for p in sorted(fonts_root.rglob("*.ttf")):
            if p.is_file() and p.stat().st_size > 4096:
                return p
    return None


# =============================================================================
# Independent Pure-Python QOI v1.0 Reference Encoder & Decoder Oracle
# =============================================================================

def py_qoi_hash(r: int, g: int, b: int, a: int) -> int:
    return (r * 3 + g * 5 + b * 7 + a * 11) & 63


def py_qoi_encode(w: int, h: int, rgba: bytes, channels: int = 4, colorspace: int = 0) -> bytes:
    assert len(rgba) == w * h * 4
    out = bytearray(struct.pack(">4sIIBB", b"qoif", w, h, channels, colorspace))
    index = [(0, 0, 0, 0)] * 64
    pr, pg, pb, pa = 0, 0, 0, 255
    run = 0
    total = w * h
    for i in range(total):
        r, g, b, a = rgba[i * 4 : i * 4 + 4]
        if (r, g, b, a) == (pr, pg, pb, pa):
            run += 1
            if run == 62 or i == total - 1:
                out.append(0xC0 | (run - 1))
                run = 0
        else:
            if run > 0:
                out.append(0xC0 | (run - 1))
                run = 0
            hidx = py_qoi_hash(r, g, b, a)
            if index[hidx] == (r, g, b, a):
                out.append(hidx)
            else:
                index[hidx] = (r, g, b, a)
                if a == pa:
                    vr = (r - pr + 128) % 256 - 128
                    vg = (g - pg + 128) % 256 - 128
                    vb = (b - pb + 128) % 256 - 128
                    vg_r = (vr - vg + 128) % 256 - 128
                    vg_b = (vb - vg + 128) % 256 - 128
                    if -2 <= vr <= 1 and -2 <= vg <= 1 and -2 <= vb <= 1:
                        out.append(0x40 | ((vr + 2) << 4) | ((vg + 2) << 2) | (vb + 2))
                    elif -32 <= vg <= 31 and -8 <= vg_r <= 7 and -8 <= vg_b <= 7:
                        out.append(0x80 | (vg + 32))
                        out.append(((vg_r + 8) << 4) | (vg_b + 8))
                    else:
                        out.extend((0xFE, r, g, b))
                else:
                    out.extend((0xFF, r, g, b, a))
            pr, pg, pb, pa = r, g, b, a
    out.extend(b"\x00\x00\x00\x00\x00\x00\x00\x01")
    return bytes(out)


def py_qoi_decode(data: bytes) -> tuple[int, int, int, int, bytes]:
    assert len(data) >= 22, "qoi too short"
    magic, w, h, ch, cs = struct.unpack_from(">4sIIBB", data, 0)
    assert magic == b"qoif", f"bad magic {magic!r}"
    assert ch in (3, 4) and cs in (0, 1)
    assert data[-8:] == b"\x00\x00\x00\x00\x00\x00\x00\x01", "bad end marker"
    end = len(data) - 8
    pos = 14
    index = [(0, 0, 0, 0)] * 64
    r, g, b, a = 0, 0, 0, 255
    out = bytearray(w * h * 4)
    total = w * h
    i = 0
    while i < total:
        assert pos < end, "truncated qoi"
        b1 = data[pos]
        pos += 1
        if b1 == 0xFE:
            r, g, b = data[pos], data[pos + 1], data[pos + 2]
            pos += 3
            index[py_qoi_hash(r, g, b, a)] = (r, g, b, a)
            out[i * 4 : i * 4 + 4] = bytes((r, g, b, a))
            i += 1
        elif b1 == 0xFF:
            r, g, b, a = data[pos], data[pos + 1], data[pos + 2], data[pos + 3]
            pos += 4
            index[py_qoi_hash(r, g, b, a)] = (r, g, b, a)
            out[i * 4 : i * 4 + 4] = bytes((r, g, b, a))
            i += 1
        else:
            tag = b1 & 0xC0
            if tag == 0x00:
                r, g, b, a = index[b1]
                out[i * 4 : i * 4 + 4] = bytes((r, g, b, a))
                i += 1
            elif tag == 0x40:
                r = (r + ((b1 >> 4) & 3) - 2) & 255
                g = (g + ((b1 >> 2) & 3) - 2) & 255
                b = (b + (b1 & 3) - 2) & 255
                index[py_qoi_hash(r, g, b, a)] = (r, g, b, a)
                out[i * 4 : i * 4 + 4] = bytes((r, g, b, a))
                i += 1
            elif tag == 0x80:
                b2 = data[pos]
                pos += 1
                vg = (b1 & 0x3F) - 32
                r = (r + vg - 8 + ((b2 >> 4) & 0x0F)) & 255
                g = (g + vg) & 255
                b = (b + vg - 8 + (b2 & 0x0F)) & 255
                index[py_qoi_hash(r, g, b, a)] = (r, g, b, a)
                out[i * 4 : i * 4 + 4] = bytes((r, g, b, a))
                i += 1
            else:
                run = (b1 & 0x3F) + 1
                index[py_qoi_hash(r, g, b, a)] = (r, g, b, a)
                px = bytes((r, g, b, a))
                for _ in range(run):
                    out[i * 4 : i * 4 + 4] = px
                    i += 1
    assert pos == end, f"trailing data: pos={pos} end={end}"
    return w, h, ch, cs, bytes(out)


def psnr_rgb(a: bytes, b: bytes) -> float:
    assert len(a) == len(b)
    n = len(a) // 4
    se = 0
    for i in range(n):
        for c in range(3):
            d = a[i * 4 + c] - b[i * 4 + c]
            se += d * d
    if se == 0:
        return 99.0
    mse = se / (n * 3)
    return 10.0 * math.log10((255.0 * 255.0) / mse)


# =============================================================================
# Section 1: @forbid(unsafe) Cross-Target Parity & Zero-Leak Suite
# =============================================================================

PARITY_SWT = r'''@forbid(unsafe)
module w18_parity.main

use std.io (println)
use std.rt (to_u8, to_u32, to_u64, to_i32, to_int, to_usize, to_f32, wrapping_sub, wrapping_mul, heap_live_count)
use std.image (
  Image, ImageLimits, BlendMode,
  png_encode, png_decode, png_decode_with_limits,
  jpeg_encode, jpeg_decode, jpeg_decode_with_limits,
  qoi_encode, qoi_decode, qoi_decode_with_limits,
  bmp_encode, bmp_decode, bmp_decode_with_limits,
  ppm_encode, ppm_decode, ppm_decode_with_limits,
  image_decode, image_decode_with_limits
)

fn fnv_bytes(ref bs: Bytes) -> U64 {
  var h = 1469598103934665603u64
  var i = 0usize
  while i < bs.len() {
    h = wrapping_mul(h ^ to_u64(bs[i]), 1099511628211u64)
    i += 1usize
  }
  h
}

fn fnv_mix(h: U64, v: U64) -> U64 {
  wrapping_mul(h ^ v, 1099511628211u64)
}

fn make_rgba_test(w: U32, h: U32, opaque: Bool) -> Image {
  var img = Image.new(w, h)
  var y = 0u32
  while y < h {
    var x = 0u32
    while x < w {
      var r = (x * 11u32 + y * 5u32) & 255u32
      var g = (x * 3u32 + y * 13u32 + 40u32) & 255u32
      var b = ((x ^ y) * 7u32 + 19u32) & 255u32
      var a = if opaque { 255u32 } else { ((x * 9u32 + y * 17u32) & 255u32) }
      /* Inject QOI runs, index hits, and 255<->0 wraparound diffs */
      if y == 0u32 && x < 4u32 {
        r = 0u32
        g = 0u32
        b = 0u32
        a = 255u32
      } else if y == 1u32 && x < 20u32 {
        r = 255u32
        g = 0u32
        b = 128u32
        a = if opaque { 255u32 } else { 200u32 }
      } else if y == 2u32 && x == 0u32 {
        r = 0u32
        g = 255u32
        b = 127u32
        a = if opaque { 255u32 } else { 200u32 }
      }
      (inout img).set_pixel(x, y, (r << 24u32) | (g << 16u32) | (b << 8u32) | a)
      x += 1u32
    }
    y += 1u32
  }
  img
}

fn assert_img_eq(ref a: Image, ref b: Image) -> Unit {
  assert a.width == b.width
  assert a.height == b.height
  assert a.pixels.len() == b.pixels.len()
  var i = 0usize
  while i < a.pixels.len() {
    assert a.pixels[i] == b.pixels[i]
    i += 1usize
  }
}

fn push_u16_le(inout bs: Bytes, v: U32) -> Unit {
  (inout bs).push(to_u8(v & 255u32))
  (inout bs).push(to_u8((v >> 8u32) & 255u32))
}

fn push_u32_le(inout bs: Bytes, v: U32) -> Unit {
  (inout bs).push(to_u8(v & 255u32))
  (inout bs).push(to_u8((v >> 8u32) & 255u32))
  (inout bs).push(to_u8((v >> 16u32) & 255u32))
  (inout bs).push(to_u8((v >> 24u32) & 255u32))
}

fn make_bmp24(w: U32, h: U32, top_down: Bool) -> Bytes {
  let row_stride = ((w * 3u32) + 3u32) & 0xfffffffcu32
  let px_bytes = row_stride * h
  var bs = Bytes.with_capacity(to_usize(54u32 + px_bytes))
  (inout bs).push(0x42u8)
  (inout bs).push(0x4du8)
  push_u32_le(inout bs, 54u32 + px_bytes)
  push_u32_le(inout bs, 0u32)
  push_u32_le(inout bs, 54u32)
  push_u32_le(inout bs, 40u32)
  push_u32_le(inout bs, w)
  let h_hdr = if top_down { wrapping_sub(0u32, h) } else { h }
  push_u32_le(inout bs, h_hdr)
  push_u16_le(inout bs, 1u32)
  push_u16_le(inout bs, 24u32)
  push_u32_le(inout bs, 0u32)
  push_u32_le(inout bs, px_bytes)
  push_u32_le(inout bs, 2835u32)
  push_u32_le(inout bs, 2835u32)
  push_u32_le(inout bs, 0u32)
  push_u32_le(inout bs, 0u32)
  var sy = 0u32
  while sy < h {
    let y = if top_down { sy } else { h - 1u32 - sy }
    var x = 0u32
    while x < w {
      let r = to_u8((x * 37u32 + y * 11u32) & 255u32)
      let g = to_u8((x * 13u32 + y * 29u32) & 255u32)
      let b = to_u8((x * 7u32 + y * 43u32) & 255u32)
      (inout bs).push(b)
      (inout bs).push(g)
      (inout bs).push(r)
      x += 1u32
    }
    var pad = w * 3u32
    while pad < row_stride {
      (inout bs).push(0u8)
      pad += 1u32
    }
    sy += 1u32
  }
  bs
}

fn run_all_tests() -> U64 {
  var sig = 1469598103934665603u64

  /* 1. QOI v1.0 opaque RGB (channels==3) + translucent RGBA (channels==4) + 1x1 + 63-run */
  let img_rgb = make_rgba_test(37u32, 23u32, true)
  let qoi_rgb = qoi_encode(img_rgb) else Bytes.empty()
  assert qoi_rgb.len() >= 22usize
  assert qoi_rgb[12usize] == 3u8
  let qoi_rgb_dec = qoi_decode(qoi_rgb) else Image.new(0u32, 0u32)
  assert_img_eq(img_rgb, qoi_rgb_dec)
  sig = fnv_mix(sig, fnv_bytes(qoi_rgb))

  let img_rgba = make_rgba_test(37u32, 23u32, false)
  let qoi_rgba = qoi_encode(img_rgba) else Bytes.empty()
  assert qoi_rgba[12usize] == 4u8
  let qoi_rgba_dec = qoi_decode(qoi_rgba) else Image.new(0u32, 0u32)
  assert_img_eq(img_rgba, qoi_rgba_dec)
  sig = fnv_mix(sig, fnv_bytes(qoi_rgba))

  /* Edge: 1x1 black opaque (tests initial prev match on last pixel) and 63x1 run split */
  var img_1x1 = Image.new(1u32, 1u32)
  (inout img_1x1).set_pixel(0u32, 0u32, 0x000000ffu32)
  let q1 = qoi_encode(img_1x1) else Bytes.empty()
  let q1d = qoi_decode(q1) else Image.new(0u32, 0u32)
  assert_img_eq(img_1x1, q1d)

  var img_63 = Image.new(63u32, 1u32)
  (inout img_63).fill_rect(0u32, 0u32, 63u32, 1u32, 0x000000ffu32)
  let q63 = qoi_encode(img_63) else Bytes.empty()
  let q63d = qoi_decode(q63) else Image.new(0u32, 0u32)
  assert_img_eq(img_63, q63d)

  /* 2. BMP 32-bit V4 BGRA round-trip + 24-bit bottom-up & top-down with odd stride */
  let bmp_rgba = bmp_encode(img_rgba) else Bytes.empty()
  let bmp_rgba_dec = bmp_decode(bmp_rgba) else Image.new(0u32, 0u32)
  assert_img_eq(img_rgba, bmp_rgba_dec)
  sig = fnv_mix(sig, fnv_bytes(bmp_rgba))

  let bmp24_bu = make_bmp24(5u32, 7u32, false)
  let bmp24_td = make_bmp24(5u32, 7u32, true)
  let d_bu = bmp_decode(bmp24_bu) else Image.new(0u32, 0u32)
  let d_td = bmp_decode(bmp24_td) else Image.new(0u32, 0u32)
  assert d_bu.width == 5u32 && d_bu.height == 7u32
  assert_img_eq(d_bu, d_td)
  sig = fnv_mix(sig, fnv_bytes(d_bu.pixels))

  /* 3. PPM P6 round-trip + comments + pixel starting with 0x20/0x23 */
  let ppm_bs = ppm_encode(img_rgb) else Bytes.empty()
  let ppm_dec = ppm_decode(ppm_bs) else Image.new(0u32, 0u32)
  assert_img_eq(img_rgb, ppm_dec)
  sig = fnv_mix(sig, fnv_bytes(ppm_bs))

  var ppm_c = Bytes.from_string("P6 # c1\n# c2\n2\t# c3\n1\n255 ")
  /* Pixel 0: (0x20, 0x23, 0x0a) - starts with whitespace/comment bytes! */
  (inout ppm_c).push(0x20u8)
  (inout ppm_c).push(0x23u8)
  (inout ppm_c).push(0x0au8)
  (inout ppm_c).push(0xabu8)
  (inout ppm_c).push(0xcdu8)
  (inout ppm_c).push(0xefu8)
  let ppm_cd = ppm_decode(ppm_c) else Image.new(0u32, 0u32)
  assert ppm_cd.width == 2u32 && ppm_cd.height == 1u32
  assert ppm_cd.get_pixel(0u32, 0u32) == 0x20230affu32
  assert ppm_cd.get_pixel(1u32, 0u32) == 0xabcdefffu32

  /* 4. PNG & JPEG round-trip + Auto-detecting image_decode across all 5 formats */
  let png_bs = png_encode(img_rgba) else Bytes.empty()
  let jpg_bs = jpeg_encode(img_rgb, 85u8) else Bytes.empty()
  let auto_png = image_decode(png_bs) else Image.new(0u32, 0u32)
  let auto_jpg = image_decode(jpg_bs) else Image.new(0u32, 0u32)
  let auto_qoi = image_decode(qoi_rgba) else Image.new(0u32, 0u32)
  let auto_bmp = image_decode(bmp_rgba) else Image.new(0u32, 0u32)
  let auto_ppm = image_decode(ppm_bs) else Image.new(0u32, 0u32)
  assert_img_eq(img_rgba, auto_png)
  assert auto_jpg.width == 37u32 && auto_jpg.height == 23u32
  assert_img_eq(img_rgba, auto_qoi)
  assert_img_eq(img_rgba, auto_bmp)
  assert_img_eq(img_rgb, auto_ppm)
  sig = fnv_mix(sig, fnv_bytes(auto_jpg.pixels))

  /* Strict ImageLimits rejection on ALL 5 formats via image_decode_with_limits (0 leaks!) */
  let tiny_lim = ImageLimits(max_width: 16u32, max_height: 16u32, max_pixels: 256usize, max_zlib_output: 1048576usize)
  var rej = 0u32
  let _ = image_decode_with_limits(png_bs, tiny_lim) else { rej += 1u32; Image.new(0u32, 0u32) }
  let _ = image_decode_with_limits(jpg_bs, tiny_lim) else { rej += 1u32; Image.new(0u32, 0u32) }
  let _ = image_decode_with_limits(qoi_rgba, tiny_lim) else { rej += 1u32; Image.new(0u32, 0u32) }
  let _ = image_decode_with_limits(bmp_rgba, tiny_lim) else { rej += 1u32; Image.new(0u32, 0u32) }
  let _ = image_decode_with_limits(ppm_bs, tiny_lim) else { rej += 1u32; Image.new(0u32, 0u32) }
  let bad_magic = Bytes.from_string("NOT_AN_IMAGE_AT_ALL_12345")
  let _ = image_decode(bad_magic) else { rej += 1u32; Image.new(0u32, 0u32) }
  let trunc_qoi = qoi_rgba.copy_range(0usize, qoi_rgba.len() - 4usize)
  let _ = qoi_decode(trunc_qoi) else { rej += 1u32; Image.new(0u32, 0u32) }
  let trunc_bmp = bmp_rgba.copy_range(0usize, 70usize)
  let _ = bmp_decode(trunc_bmp) else { rej += 1u32; Image.new(0u32, 0u32) }
  let trunc_ppm = ppm_bs.copy_range(0usize, ppm_bs.len() - 5usize)
  let _ = ppm_decode(trunc_ppm) else { rej += 1u32; Image.new(0u32, 0u32) }
  assert rej == 9u32

  /* 5. 2D Antialiased Vector Primitives */
  var vec_img = Image.new(96u32, 96u32)
  (inout vec_img).fill_rect(0u32, 0u32, 96u32, 96u32, 0x101820ffu32)
  (inout vec_img).fill_circle_aa(24.0f32, 24.0f32, 14.5f32, 0xff4040ffu32)
  assert vec_img.get_pixel(24u32, 24u32) == 0xff4040ffu32
  assert vec_img.get_pixel(0u32, 0u32) == 0x101820ffu32
  /* Verify AA edge pixel is strictly intermediate */
  let edge_px = vec_img.get_pixel(38u32, 24u32)
  let edge_r = (edge_px >> 24u32) & 255u32
  assert edge_r > 16u32 && edge_r < 255u32

  (inout vec_img).stroke_circle_aa(70.0f32, 24.0f32, 14.0f32, 3.0f32, 0x40ff60ffu32)
  assert vec_img.get_pixel(70u32, 24u32) == 0x101820ffu32
  assert vec_img.get_pixel(84u32, 24u32) == 0x40ff60ffu32

  (inout vec_img).draw_line_aa(8.0f32, 50.0f32, 86.0f32, 62.0f32, 4.0f32, 0x4080ffffu32)
  (inout vec_img).draw_line_aa(10.0f32, 70.0f32, 10.0f32, 70.0f32, 4.0f32, 0xffff00ffu32)
  (inout vec_img).draw_line_aa(20.0f32, 70.0f32, 80.0f32, 74.0f32, 0.5f32, 0xffffffc0u32)

  /* Triangle CW vs CCW bit-exact equivalence */
  var tri_a = Image.new(40u32, 40u32)
  var tri_b = Image.new(40u32, 40u32)
  (inout tri_a).fill_triangle_aa(4.5f32, 34.0f32, 35.5f32, 30.0f32, 19.0f32, 5.5f32, 0xffaa00e0u32)
  (inout tri_b).fill_triangle_aa(4.5f32, 34.0f32, 19.0f32, 5.5f32, 35.5f32, 30.0f32, 0xffaa00e0u32)
  assert_img_eq(tri_a, tri_b)
  /* Translucent 0xffaa00e0 over transparent (0,0,0,0) blends with sa=224 -> 0xe09500e0 */
  assert tri_a.get_pixel(20u32, 22u32) == 0xe09500e0u32

  /* Concave polygon + even-odd self-intersecting / bowtie polygon */
  var pxs: List[F32] = List.empty()
  var pys: List[F32] = List.empty()
  /* 5-point star centered at (48, 48) */
  pxs.push(48.0f32); pys.push(18.0f32)
  pxs.push(66.0f32); pys.push(74.0f32)
  pxs.push(19.0f32); pys.push(39.0f32)
  pxs.push(77.0f32); pys.push(39.0f32)
  pxs.push(30.0f32); pys.push(74.0f32)
  var poly_img = Image.new(96u32, 96u32)
  (inout poly_img).fill_polygon(pxs, pys, 0xff00ffffu32)
  /* Even-odd rule: center pentagon of a 5-point star has winding 2 (even -> hollow!) */
  assert (poly_img.get_pixel(48u32, 48u32) & 255u32) == 0u32
  /* Star tip interior has winding 1 (odd -> filled!) */
  assert poly_img.get_pixel(48u32, 28u32) == 0xff00ffffu32

  /* Quadratic & Cubic Bezier translucent zero-joint-double-blending check */
  var bez_img = Image.new(80u32, 80u32)
  (inout bez_img).draw_quad_bezier(6.0f32, 70.0f32, 40.0f32, 4.0f32, 74.0f32, 70.0f32, 4.0f32, 0x00ff8080u32)
  var max_a_q = 0u32
  var bi = 0usize
  while bi < bez_img.pixels.len() {
    let a = to_u32(bez_img.pixels[bi + 3usize])
    if a > max_a_q { max_a_q = a }
    bi += 4usize
  }
  assert max_a_q == 0x80u32

  var bez_c = Image.new(80u32, 80u32)
  (inout bez_c).draw_cubic_bezier(6.0f32, 40.0f32, 24.0f32, 4.0f32, 56.0f32, 76.0f32, 74.0f32, 40.0f32, 4.0f32, 0x8040ff80u32)
  var max_a_c = 0u32
  bi = 0usize
  while bi < bez_c.pixels.len() {
    let a = to_u32(bez_c.pixels[bi + 3usize])
    if a > max_a_c { max_a_c = a }
    bi += 4usize
  }
  assert max_a_c == 0x80u32

  /* NaN & degenerate guards on all vector primitives */
  let nan_f = 0.0f32 / 0.0f32
  (inout vec_img).fill_circle_aa(nan_f, 10.0f32, 5.0f32, 0xffffffffu32)
  (inout vec_img).stroke_circle_aa(10.0f32, 10.0f32, -5.0f32, 2.0f32, 0xffffffffu32)
  (inout vec_img).draw_line_aa(nan_f, 0.0f32, 10.0f32, 10.0f32, 2.0f32, 0xffffffffu32)
  (inout vec_img).fill_triangle_aa(0.0f32, 0.0f32, 5.0f32, 5.0f32, 10.0f32, 10.0f32, 0xffffffffu32)
  sig = fnv_mix(sig, fnv_bytes(vec_img.pixels))
  sig = fnv_mix(sig, fnv_bytes(tri_a.pixels))
  sig = fnv_mix(sig, fnv_bytes(poly_img.pixels))
  sig = fnv_mix(sig, fnv_bytes(bez_img.pixels))
  sig = fnv_mix(sig, fnv_bytes(bez_c.pixels))

  /* 6. BlendMode & Gradients */
  var dst_b = Image.new(16u32, 16u32)
  var src_b = Image.new(16u32, 16u32)
  (inout dst_b).fill_rect(0u32, 0u32, 16u32, 16u32, 0x8040c0ffu32)
  (inout src_b).fill_rect(0u32, 0u32, 16u32, 16u32, 0x80c080ffu32)

  var b_add = dst_b.crop(0u32, 0u32, 16u32, 16u32)
  (inout b_add).blit_blend(src_b, 0i32, 0i32, BlendMode.Add)
  assert b_add.get_pixel(4u32, 4u32) == 0xffffffffu32

  var b_mul = dst_b.crop(0u32, 0u32, 16u32, 16u32)
  (inout b_mul).blit_blend(src_b, 0i32, 0i32, BlendMode.Multiply)
  /* R: 128*128/255 = 64, G: 64*192/255 = 48, B: 192*128/255 = 96 */
  assert b_mul.get_pixel(4u32, 4u32) == 0x403060ffu32

  var b_scr = dst_b.crop(0u32, 0u32, 16u32, 16u32)
  (inout b_scr).blit_blend(src_b, 0i32, 0i32, BlendMode.Screen)
  /* R: 255 - 127*127/255 = 192, G: 255 - 191*63/255 = 208, B: 255 - 63*127/255 = 224 */
  assert b_scr.get_pixel(4u32, 4u32) == 0xc0d0e0ffu32

  var b_src = dst_b.crop(0u32, 0u32, 16u32, 16u32)
  (inout b_src).blit_blend(src_b, 0i32, 0i32, BlendMode.Src)
  assert b_src.get_pixel(4u32, 4u32) == 0x80c080ffu32

  var grad_img = Image.new(64u32, 64u32)
  (inout grad_img).fill_linear_gradient(0i32, 0i32, 64i32, 32i32, 0.0f32, 0.0f32, 64.0f32, 0.0f32, 0xff0000ffu32, 0x0000ffffu32)
  (inout grad_img).fill_radial_gradient(0i32, 32i32, 64i32, 32i32, 32.0f32, 48.0f32, 16.0f32, 0xffffffffu32, 0x000000ffu32)
  assert ((grad_img.get_pixel(0u32, 10u32) >> 24u32) & 255u32) >= 250u32
  assert ((grad_img.get_pixel(63u32, 10u32) >> 8u32) & 255u32) >= 250u32
  assert ((grad_img.get_pixel(32u32, 48u32) >> 24u32) & 255u32) >= 240u32
  assert grad_img.get_pixel(0u32, 48u32) == 0x000000ffu32
  sig = fnv_mix(sig, fnv_bytes(grad_img.pixels))

  /* 7. Filters, Bicubic, Alpha & Geometric Transforms */
  var solid = Image.new(24u32, 20u32)
  (inout solid).fill_rect(0u32, 0u32, 24u32, 20u32, 0x77aa33e5u32)
  let sb = solid.box_blur(3u32)
  let sg = solid.gaussian_blur(3u32)
  let sc = solid.resize_bicubic(37u32, 29u32)
  assert_img_eq(solid, sb)
  assert_img_eq(solid, sg)
  assert sc.get_pixel(0u32, 0u32) == 0x77aa33e5u32
  assert sc.get_pixel(18u32, 14u32) == 0x77aa33e5u32
  assert sc.get_pixel(36u32, 28u32) == 0x77aa33e5u32

  /* Huge radius box_blur safety (including radius > width on wasm32) */
  let big_blur = img_rgba.box_blur(1000u32)
  assert big_blur.width == img_rgba.width && big_blur.height == img_rgba.height
  let g_blur = img_rgba.gaussian_blur(2u32)
  let bic = img_rgba.resize_bicubic(53u32, 31u32)
  sig = fnv_mix(sig, fnv_bytes(big_blur.pixels))
  sig = fnv_mix(sig, fnv_bytes(g_blur.pixels))
  sig = fnv_mix(sig, fnv_bytes(bic.pixels))

  /* Transforms algebraic identities */
  let fh = img_rgba.flip_horizontal()
  assert_img_eq(img_rgba, fh.flip_horizontal())
  let fv = img_rgba.flip_vertical()
  assert_img_eq(img_rgba, fv.flip_vertical())
  let r90 = img_rgba.rotate_90_cw()
  assert r90.width == img_rgba.height && r90.height == img_rgba.width
  let r180 = img_rgba.rotate_180()
  assert_img_eq(r180, r90.rotate_90_cw())
  let r270 = img_rgba.rotate_270()
  assert_img_eq(img_rgba, r90.rotate_270())
  assert_img_eq(img_rgba, r270.rotate_90_cw())
  let cr = img_rgba.crop(5u32, 3u32, 12u32, 10u32)
  assert cr.width == 12u32 && cr.height == 10u32
  assert cr.get_pixel(0u32, 0u32) == img_rgba.get_pixel(5u32, 3u32)
  sig = fnv_mix(sig, fnv_bytes(r90.pixels))
  sig = fnv_mix(sig, fnv_bytes(cr.pixels))

  /* Premultiply / unpremultiply alpha */
  var pm = Image.new(3u32, 1u32)
  (inout pm).set_pixel(0u32, 0u32, 0xabcdef00u32)
  (inout pm).set_pixel(1u32, 0u32, 0xc8643280u32)
  (inout pm).set_pixel(2u32, 0u32, 0x112233ffu32)
  (inout pm).premultiply_alpha()
  assert pm.get_pixel(0u32, 0u32) == 0x00000000u32
  assert pm.get_pixel(1u32, 0u32) == 0x64321980u32
  assert pm.get_pixel(2u32, 0u32) == 0x112233ffu32
  (inout pm).unpremultiply_alpha()
  assert pm.get_pixel(0u32, 0u32) == 0x00000000u32
  assert pm.get_pixel(1u32, 0u32) == 0xc7643280u32 || pm.get_pixel(1u32, 0u32) == 0xc8643280u32
  assert pm.get_pixel(2u32, 0u32) == 0x112233ffu32

  /* Mipmaps: POT 64x64 -> 7 levels, NPOT 5x3 -> [5x3, 2x1, 1x1] */
  var m64 = Image.new(64u32, 64u32)
  (inout m64).fill_rect(0u32, 0u32, 64u32, 64u32, 0x4488ccffu32)
  let mips = m64.generate_mipmaps()
  assert mips.len() == 7usize
  assert mips[0usize].width == 64u32 && mips[6usize].width == 1u32 && mips[6usize].height == 1u32
  assert mips[6usize].get_pixel(0u32, 0u32) == 0x4488ccffu32

  let npot = img_rgba.crop(0u32, 0u32, 5u32, 3u32)
  let nmips = npot.generate_mipmaps()
  assert nmips.len() == 3usize
  assert nmips[1usize].width == 2u32 && nmips[1usize].height == 1u32
  assert nmips[2usize].width == 1u32 && nmips[2usize].height == 1u32
  sig = fnv_mix(sig, fnv_bytes(nmips[2usize].pixels))

  /* 8. Existing optimized 2D ops (blit, blit_clipped, fill_rounded_rect, draw_alpha_mask, resize_bilinear/nearest) */
  var canvas = Image.new(64u32, 64u32)
  (inout canvas).fill_rect(0u32, 0u32, 64u32, 64u32, 0x203040ffu32)
  (inout canvas).fill_rounded_rect(4i32, 6i32, 48i32, 36i32, 8i32, 0x336699ccu32)
  (inout canvas).blit(img_rgba, 12i32, 10i32)
  (inout canvas).blit_clipped(img_rgba, 20i32, 18i32, 24i32, 20i32, 20i32, 16i32)
  var mask = Bytes.with_capacity(64usize)
  var mi = 0u32
  while mi < 64u32 {
    (inout mask).push(to_u8((mi * 4u32) & 255u32))
    mi += 1u32
  }
  (inout canvas).draw_alpha_mask(8i32, 8i32, 8u32, 8u32, mask, 0xffcc22d0u32, 0i32, 0i32, 64i32, 64i32)
  let r_bil = canvas.resize_bilinear(91u32, 73u32)
  let r_nea = canvas.resize_nearest(91u32, 73u32)
  sig = fnv_mix(sig, fnv_bytes(canvas.pixels))
  sig = fnv_mix(sig, fnv_bytes(r_bil.pixels))
  sig = fnv_mix(sig, fnv_bytes(r_nea.pixels))
  sig = fnv_mix(sig, fnv_bytes(r_nea.to_rgb()))
  sig
}

fn main() io {
  let _warm = run_all_tests()
  let live_before = heap_live_count()
  let sig = run_all_tests()
  let live_after = heap_live_count()
  let delta = to_int(live_after) - to_int(live_before)
  println("SIG=" + String.from_u64(sig))
  println("HEAP_DELTA=" + String.from_int(delta))
}
'''


# =============================================================================
# Section 2: Host Interop, Hostile Corpus, Font & Baseline Bit-Exact Parity
# =============================================================================

INTEROP_TOOL_SWT = r'''@forbid(unsafe)
module w18_interop.main

use std.env (args)
use std.fs (read_bounded, atomic_write_bytes)
use std.io (println)
use std.rt (to_u8, to_u32, to_u64, to_int, to_usize, heap_live_count)
use std.image (
  Image, ImageLimits,
  png_encode, png_decode, png_decode_with_limits,
  jpeg_encode, jpeg_decode, jpeg_decode_with_limits,
  qoi_encode, qoi_decode, qoi_decode_with_limits,
  bmp_encode, bmp_decode, bmp_decode_with_limits,
  ppm_encode, ppm_decode, ppm_decode_with_limits,
  image_decode, image_decode_with_limits
)

fn rd_file(path: String) io fails String -> Bytes {
  match read_bounded(path, 67108864usize) {
    .ok(s) { s.as_bytes() }
    .err(e) { fail e.message }
  }
}

fn wr_file(path: String, ref b: Bytes) io fails String -> Unit {
  match atomic_write_bytes(path, b) {
    .ok(_) {}
    .err(e) { fail e.message }
  }
}

fn read_u32_le(ref b: Bytes, off: USize) -> U32 {
  to_u32(b[off]) | (to_u32(b[off + 1usize]) << 8u32) | (to_u32(b[off + 2usize]) << 16u32) | (to_u32(b[off + 3usize]) << 24u32)
}

fn write_raw_rgba(path: String, ref img: Image) io fails String -> Unit {
  var out = Bytes.with_capacity(8usize + img.pixels.len())
  let w = img.width
  let h = img.height
  (inout out).push(to_u8(w & 255u32))
  (inout out).push(to_u8((w >> 8u32) & 255u32))
  (inout out).push(to_u8((w >> 16u32) & 255u32))
  (inout out).push(to_u8((w >> 24u32) & 255u32))
  (inout out).push(to_u8(h & 255u32))
  (inout out).push(to_u8((h >> 8u32) & 255u32))
  (inout out).push(to_u8((h >> 16u32) & 255u32))
  (inout out).push(to_u8((h >> 24u32) & 255u32))
  var pi = 0usize
  while pi < img.pixels.len() {
    (inout out).push(img.pixels[pi])
    pi += 1usize
  }
  wr_file(path, out)?
}

fn load_raw_rgba(path: String) io fails String -> Image {
  let raw = rd_file(path)?
  let w = read_u32_le(raw, 0usize)
  let h = read_u32_le(raw, 4usize)
  let px = raw.copy_range(8usize, raw.len())
  Image(width: w, height: h, pixels: px)
}

fn run_one(mode: String, in_path: String, out_path: String) io -> Int {
  if mode == "enc_qoi" {
    let img = load_raw_rgba(in_path) else { return 2 }
    let bs = qoi_encode(img) else { return 2 }
    wr_file(out_path, bs) else { return 2 }
    return 0
  }
  if mode == "enc_bmp" {
    let img = load_raw_rgba(in_path) else { return 2 }
    let bs = bmp_encode(img) else { return 2 }
    wr_file(out_path, bs) else { return 2 }
    return 0
  }
  if mode == "enc_ppm" {
    let img = load_raw_rgba(in_path) else { return 2 }
    let bs = ppm_encode(img) else { return 2 }
    wr_file(out_path, bs) else { return 2 }
    return 0
  }
  if mode == "enc_png" {
    let img = load_raw_rgba(in_path) else { return 2 }
    let bs = png_encode(img) else { return 2 }
    wr_file(out_path, bs) else { return 2 }
    return 0
  }
  if mode == "enc_jpg" {
    let img = load_raw_rgba(in_path) else { return 2 }
    let bs = jpeg_encode(img, 90u8) else { return 2 }
    wr_file(out_path, bs) else { return 2 }
    return 0
  }
  let data = rd_file(in_path) else { return 2 }
  if mode == "dec_auto" {
    let img = image_decode(data) else { return 1 }
    write_raw_rgba(out_path, img) else { return 2 }
    return 0
  }
  if mode == "dec_qoi" {
    let img = qoi_decode(data) else { return 1 }
    write_raw_rgba(out_path, img) else { return 2 }
    return 0
  }
  if mode == "dec_bmp" {
    let img = bmp_decode(data) else { return 1 }
    write_raw_rgba(out_path, img) else { return 2 }
    return 0
  }
  if mode == "dec_ppm" {
    let img = ppm_decode(data) else { return 1 }
    write_raw_rgba(out_path, img) else { return 2 }
    return 0
  }
  if mode == "dec_png" {
    let img = png_decode(data) else { return 1 }
    write_raw_rgba(out_path, img) else { return 2 }
    return 0
  }
  if mode == "dec_jpg" {
    let img = jpeg_decode(data) else { return 1 }
    write_raw_rgba(out_path, img) else { return 2 }
    return 0
  }
  if mode == "hostile_check" {
    let lim = ImageLimits(max_width: 1024u32, max_height: 1024u32, max_pixels: 262144usize, max_zlib_output: 4194304usize)
    var ok_any = false
    let r1 = qoi_decode_with_limits(data, lim) else Image.new(0u32, 0u32)
    if r1.width > 0u32 { ok_any = true }
    let r2 = bmp_decode_with_limits(data, lim) else Image.new(0u32, 0u32)
    if r2.width > 0u32 { ok_any = true }
    let r3 = ppm_decode_with_limits(data, lim) else Image.new(0u32, 0u32)
    if r3.width > 0u32 { ok_any = true }
    let r4 = png_decode_with_limits(data, lim) else Image.new(0u32, 0u32)
    if r4.width > 0u32 { ok_any = true }
    let r5 = jpeg_decode_with_limits(data, lim) else Image.new(0u32, 0u32)
    if r5.width > 0u32 { ok_any = true }
    let r6 = image_decode_with_limits(data, lim) else Image.new(0u32, 0u32)
    if r6.width > 0u32 { ok_any = true }
    if ok_any { return 3 }
    return 0
  }
  4
}

fn main() io {
  let av = args()
  let mode = av[1usize]
  let in_path = av[2usize]
  let out_path = if av.len() > 3usize { av[3usize] } else { "" }
  let _ = run_one(mode, in_path, out_path)
  let before = heap_live_count()
  let rc = run_one(mode, in_path, out_path)
  let after = heap_live_count()
  println("RC=" + String.from_int(rc) + " LEAK=" + String.from_int(to_int(after) - to_int(before)))
}
'''


# Baseline-compatible parity & font probe (uses ONLY APIs present in BOTH baseline and W18!)
BASELINE_PARITY_SWT = r'''@forbid(unsafe)
module w18_base_parity.main

use std.env (args)
use std.fs (read_bounded)
use std.io (println)
use std.rt (to_u8, to_u32, to_u64, to_i32, to_int, to_usize, to_f32, wrapping_sub, wrapping_mul, heap_live_count)
use std.image (Image, png_encode, png_decode, jpeg_encode, jpeg_decode)
use std.font (Font, GlyphCache)

fn rd_file(path: String) io -> Bytes {
  match read_bounded(path, 67108864usize) {
    .ok(s) { s.as_bytes() }
    .err(_) { Bytes.empty() }
  }
}

fn fnv_bytes(ref bs: Bytes) -> U64 {
  var h = 1469598103934665603u64
  var i = 0usize
  while i < bs.len() {
    h = wrapping_mul(h ^ to_u64(bs[i]), 1099511628211u64)
    i += 1usize
  }
  h
}

fn make_sprite(w: U32, h: U32) -> Image {
  var img = Image.new(w, h)
  var y = 0u32
  while y < h {
    var x = 0u32
    while x < w {
      let r = (x * 7u32 + y * 3u32) & 255u32
      let g = (x * 5u32 + y * 11u32) & 255u32
      let b = ((x ^ y) * 9u32) & 255u32
      let a = if ((x + y) & 3u32) == 0u32 { 255u32 } else if ((x + y) & 3u32) == 1u32 { 0u32 } else { ((x * 13u32 + y * 7u32) & 255u32) }
      (inout img).set_pixel(x, y, (r << 24u32) | (g << 16u32) | (b << 8u32) | a)
      x += 1u32
    }
    y += 1u32
  }
  img
}

fn run_parity(jpg420_path: String, png_path: String, ttf_path: String) io -> Unit {
  let spr = make_sprite(97u32, 61u32)
  var c = Image.new(128u32, 96u32)
  (inout c).fill_rect(0u32, 0u32, 128u32, 96u32, 0x182436ffu32)
  (inout c).fill_rect_alpha(5i32, 7i32, 100i32, 70i32, 0xcc448899u32)
  (inout c).fill_rounded_rect(12i32, 14i32, 88i32, 60i32, 11i32, 0x22cc88b0u32)
  (inout c).blit(spr, 15i32, 13i32)
  (inout c).blit_clipped(spr, -10i32, 20i32, 4i32, 18i32, 60i32, 40i32)
  var mask = Bytes.with_capacity(400usize)
  var mi = 0u32
  while mi < 400u32 {
    (inout mask).push(if (mi & 7u32) == 0u32 { 0u8 } else { to_u8((mi * 17u32) & 255u32) })
    mi += 1u32
  }
  (inout c).draw_alpha_mask(20i32, 12i32, 20u32, 20u32, mask, 0xffdd33e0u32, 22i32, 14i32, 16i32, 16i32)
  let h_canvas = fnv_bytes(c.pixels)
  let h_bilin = fnv_bytes(c.resize_bilinear(193u32, 141u32).pixels)
  let h_near = fnv_bytes(c.resize_nearest(193u32, 141u32).pixels)
  let h_rgb = fnv_bytes(c.to_rgb())

  let png_rt_enc = png_encode(c) else Bytes.empty()
  let png_rt = png_decode(png_rt_enc) else Image.new(0u32, 0u32)
  let h_png_rt = fnv_bytes(png_rt.pixels)

  let ext_png = rd_file(png_path)
  let ext_png_d = png_decode(ext_png) else Image.new(0u32, 0u32)
  let h_ext_png = fnv_bytes(ext_png_d.pixels)

  let ext_jpg = rd_file(jpg420_path)
  let ext_jpg_d = jpeg_decode(ext_jpg) else Image.new(0u32, 0u32)
  let h_ext_jpg = fnv_bytes(ext_jpg_d.pixels)

  let my_jpg = jpeg_encode(c, 85u8) else Bytes.empty()
  let my_jpg_d = jpeg_decode(my_jpg) else Image.new(0u32, 0u32)
  let h_my_jpg = fnv_bytes(my_jpg_d.pixels)

  var h_font = 0u64
  if ttf_path.len() > 0usize {
    let ttf_bs = rd_file(ttf_path)
    let font = Font.from_bytes(ttf_bs) else { println("FONT_PARSE_ERR"); return }
    var fc = Image.new(320u32, 80u32)
    (inout fc).fill_rect(0u32, 0u32, 320u32, 80u32, 0x101018ffu32)
    var cache = GlyphCache.new(64usize)
    var ch = 33u32
    while ch <= 126u32 {
      let gid = font.glyph_id(ch)
      let g = font.rasterize_glyph(gid, 24.0f32) else { println("RAST_ERR"); return }
      h_font = wrapping_mul(h_font ^ fnv_bytes(g.alpha), 1099511628211u64)
      ch += 1u32
    }
    let _ = (inout cache).draw_text_into(font, inout fc, 8i32, 36i32, "The quick brown fox 0123456789!", 24.0f32, 0xffeef0ffu32, 0i32, 0i32, 320i32, 80i32) else 0.0f32
    let _ = (inout cache).draw_text_into(font, inout fc, 8i32, 68i32, "The quick brown fox 0123456789!", 24.0f32, 0x80d0ffffu32, 0i32, 0i32, 320i32, 80i32) else 0.0f32
    assert cache.hits() > 0u64
    h_font = wrapping_mul(h_font ^ fnv_bytes(fc.pixels), 1099511628211u64)
  }

  println("canvas=" + String.from_u64(h_canvas)
    + " bilin=" + String.from_u64(h_bilin)
    + " near=" + String.from_u64(h_near)
    + " rgb=" + String.from_u64(h_rgb)
    + " png_rt=" + String.from_u64(h_png_rt)
    + " ext_png=" + String.from_u64(h_ext_png)
    + " ext_jpg=" + String.from_u64(h_ext_jpg)
    + " my_jpg=" + String.from_u64(h_my_jpg)
    + " font=" + String.from_u64(h_font))
}

fn main() io {
  let av = args()
  let jpg_p = av[1usize]
  let png_p = av[2usize]
  let ttf_p = if av.len() > 3usize { av[3usize] } else { "" }
  run_parity(jpg_p, png_p, ttf_p)
  let b = heap_live_count()
  run_parity(jpg_p, png_p, ttf_p)
  let a = heap_live_count()
  println("leak=" + String.from_int(to_int(a) - to_int(b)))
}
'''


# =============================================================================
# Section 4: A/B Benchmarks (Baseline-compatible + W18 New APIs)
# =============================================================================

BENCH_COMMON_SWT = r'''@forbid(unsafe)
module w18_bench_common.main

use std.env (args)
use std.fs (read_bounded)
use std.io (println)
use std.time (monotonic_ns)
use std.rt (to_u8, to_u32, to_u64, to_i32, to_int, to_usize, to_f32, wrapping_sub, wrapping_mul, heap_live_count)
use std.image (Image, png_encode, png_decode, jpeg_encode, jpeg_decode)
use std.font (Font, GlyphCache)

fn rd_file(path: String) io -> Bytes {
  match read_bounded(path, 67108864usize) {
    .ok(s) { s.as_bytes() }
    .err(_) { Bytes.empty() }
  }
}

fn make_photo_512() -> Image {
  var img = Image.new(512u32, 512u32)
  var s = 0x9e3779b9u32
  var y = 0u32
  while y < 512u32 {
    var x = 0u32
    while x < 512u32 {
      s = wrapping_mul(s ^ (s >> 13u32), 0x85ebca6bu32)
      let noise = (s >> 24u32) & 15u32
      let r = ((x >> 1u32) + noise) & 255u32
      let g = ((y >> 1u32) + ((x ^ y) >> 3u32) + noise) & 255u32
      let b = (((x + y) >> 2u32) + noise) & 255u32
      (inout img).set_pixel(x, y, (r << 24u32) | (g << 16u32) | (b << 8u32) | 255u32)
      x += 1u32
    }
    y += 1u32
  }
  img
}

fn make_ui_512() -> Image {
  var img = Image.new(512u32, 512u32)
  (inout img).fill_rect(0u32, 0u32, 512u32, 512u32, 0x161b22ffu32)
  (inout img).fill_rounded_rect(24i32, 24i32, 464i32, 120i32, 16i32, 0x21262dffu32)
  (inout img).fill_rounded_rect(24i32, 168i32, 220i32, 320i32, 16i32, 0x1f6febffu32)
  (inout img).fill_rounded_rect(268i32, 168i32, 220i32, 320i32, 16i32, 0x238636ffu32)
  img
}

fn make_translucent_512() -> Image {
  var img = Image.new(512u32, 512u32)
  var y = 0u32
  while y < 512u32 {
    var x = 0u32
    while x < 512u32 {
      let a = if (x & 3u32) == 0u32 { 255u32 } else if (x & 3u32) == 1u32 { 0u32 } else { 160u32 }
      (inout img).set_pixel(x, y, (((x & 255u32) << 24u32) | ((y & 255u32) << 16u32) | 0x8000u32 | a))
      x += 1u32
    }
    y += 1u32
  }
  img
}

fn report(name: String, total_ns: U64, iters: U32, sink: U64) io {
  let us = total_ns / to_u64(iters) / 1000u64
  println("BENCH " + name + " " + String.from_u64(us) + " " + String.from_u64(sink & 255u64))
}

fn run_bench(jpg420_path: String, ttf_path: String) io {
  let photo = make_photo_512()
  let ui = make_ui_512()
  let spr_alpha = make_translucent_512()
  let png_photo = png_encode(photo) else Bytes.empty()
  let jpg_444 = jpeg_encode(photo, 85u8) else Bytes.empty()
  let jpg_420 = rd_file(jpg420_path)

  /* 1. png_encode (photo 512x512) */
  let _ = png_encode(photo) else Bytes.empty()
  var t0 = monotonic_ns()
  var sink = 0u64
  var i = 0u32
  while i < 8u32 {
    let bs = png_encode(photo) else Bytes.empty()
    sink += to_u64(bs.len())
    i += 1u32
  }
  report("png_encode_photo_512", monotonic_ns() - t0, 8u32, sink)

  /* 2. png_encode (UI 512x512) */
  let _ = png_encode(ui) else Bytes.empty()
  t0 = monotonic_ns()
  i = 0u32
  while i < 20u32 {
    let bs = png_encode(ui) else Bytes.empty()
    sink += to_u64(bs.len())
    i += 1u32
  }
  report("png_encode_ui_512", monotonic_ns() - t0, 20u32, sink)

  /* 3. png_decode (photo 512x512) */
  let _ = png_decode(png_photo) else Image.new(0u32, 0u32)
  t0 = monotonic_ns()
  i = 0u32
  while i < 15u32 {
    let im = png_decode(png_photo) else Image.new(0u32, 0u32)
    sink += to_u64(im.width)
    i += 1u32
  }
  report("png_decode_512", monotonic_ns() - t0, 15u32, sink)

  /* 4. jpeg_encode (photo 512x512) */
  let _ = jpeg_encode(photo, 85u8) else Bytes.empty()
  t0 = monotonic_ns()
  i = 0u32
  while i < 10u32 {
    let bs = jpeg_encode(photo, 85u8) else Bytes.empty()
    sink += to_u64(bs.len())
    i += 1u32
  }
  report("jpeg_encode_512", monotonic_ns() - t0, 10u32, sink)

  /* 5. jpeg_decode 4:4:4 (512x512) */
  let _ = jpeg_decode(jpg_444) else Image.new(0u32, 0u32)
  t0 = monotonic_ns()
  i = 0u32
  while i < 10u32 {
    let im = jpeg_decode(jpg_444) else Image.new(0u32, 0u32)
    sink += to_u64(im.width)
    i += 1u32
  }
  report("jpeg_decode_444_512", monotonic_ns() - t0, 10u32, sink)

  /* 6. jpeg_decode 4:2:0 (512x512 PIL baseline) */
  if jpg_420.len() > 0usize {
    let _ = jpeg_decode(jpg_420) else Image.new(0u32, 0u32)
    t0 = monotonic_ns()
    i = 0u32
    while i < 12u32 {
      let im = jpeg_decode(jpg_420) else Image.new(0u32, 0u32)
      sink += to_u64(im.width)
      i += 1u32
    }
    report("jpeg_decode_420_512", monotonic_ns() - t0, 12u32, sink)
  }

  /* 7. blit translucent (512x512) */
  var dst = Image.new(512u32, 512u32)
  (inout dst).blit(spr_alpha, 0i32, 0i32)
  t0 = monotonic_ns()
  i = 0u32
  while i < 30u32 {
    (inout dst).blit(spr_alpha, 0i32, 0i32)
    i += 1u32
  }
  sink += to_u64(dst.get_pixel(10u32, 10u32))
  report("blit_alpha_512", monotonic_ns() - t0, 30u32, sink)

  /* 8. blit_clipped (512x512) */
  (inout dst).blit_clipped(spr_alpha, 0i32, 0i32, 32i32, 32i32, 448i32, 448i32)
  t0 = monotonic_ns()
  i = 0u32
  while i < 30u32 {
    (inout dst).blit_clipped(spr_alpha, 0i32, 0i32, 32i32, 32i32, 448i32, 448i32)
    i += 1u32
  }
  sink += to_u64(dst.get_pixel(40u32, 40u32))
  report("blit_clipped_512", monotonic_ns() - t0, 30u32, sink)

  /* 9. fill_rounded_rect (512x512) */
  (inout dst).fill_rounded_rect(16i32, 16i32, 480i32, 480i32, 24i32, 0x336699ccu32)
  t0 = monotonic_ns()
  i = 0u32
  while i < 40u32 {
    (inout dst).fill_rounded_rect(16i32, 16i32, 480i32, 480i32, 24i32, 0x336699ccu32)
    i += 1u32
  }
  sink += to_u64(dst.get_pixel(256u32, 256u32))
  report("fill_rrect_512", monotonic_ns() - t0, 40u32, sink)

  /* 10. draw_alpha_mask (256x256) */
  var mask = Bytes.with_capacity(65536usize)
  var mk = 0u32
  while mk < 65536u32 {
    (inout mask).push(if (mk & 3u32) == 0u32 { 0u8 } else { to_u8((mk * 7u32) & 255u32) })
    mk += 1u32
  }
  (inout dst).draw_alpha_mask(0i32, 0i32, 256u32, 256u32, mask, 0xff8844c0u32, 0i32, 0i32, 512i32, 512i32)
  t0 = monotonic_ns()
  i = 0u32
  while i < 60u32 {
    (inout dst).draw_alpha_mask(0i32, 0i32, 256u32, 256u32, mask, 0xff8844c0u32, 0i32, 0i32, 512i32, 512i32)
    i += 1u32
  }
  sink += to_u64(dst.get_pixel(100u32, 100u32))
  report("draw_alpha_mask_256", monotonic_ns() - t0, 60u32, sink)

  /* 11. resize_bilinear (512 -> 768) */
  let _ = photo.resize_bilinear(768u32, 768u32)
  t0 = monotonic_ns()
  i = 0u32
  while i < 15u32 {
    let r = photo.resize_bilinear(768u32, 768u32)
    sink += to_u64(r.width)
    i += 1u32
  }
  report("resize_bilinear_768", monotonic_ns() - t0, 15u32, sink)

  /* 12. resize_nearest (512 -> 768) */
  let _ = photo.resize_nearest(768u32, 768u32)
  t0 = monotonic_ns()
  i = 0u32
  while i < 30u32 {
    let r = photo.resize_nearest(768u32, 768u32)
    sink += to_u64(r.width)
    i += 1u32
  }
  report("resize_nearest_768", monotonic_ns() - t0, 30u32, sink)

  /* 13 & 14. Font.rasterize_glyph (94 ASCII @ 32px) + GlyphCache.draw_text_into (cached lines) */
  if ttf_path.len() > 0usize {
    let ttf_bs = rd_file(ttf_path)
    let font = Font.from_bytes(ttf_bs) else { return }
    var gids: List[U32] = List.with_capacity(95usize)
    var ch = 33u32
    while ch <= 126u32 {
      gids.push(font.glyph_id(ch))
      ch += 1u32
    }
    let _ = font.rasterize_glyph(gids[0usize], 32.0f32) else { return }
    t0 = monotonic_ns()
    i = 0u32
    while i < 20u32 {
      var gi = 0usize
      while gi < gids.len() {
        let g = font.rasterize_glyph(gids[gi], 32.0f32) else { return }
        sink += to_u64(g.width)
        gi += 1usize
      }
      i += 1u32
    }
    report("font_rast_94_32px", monotonic_ns() - t0, 20u32, sink)

    var cache = GlyphCache.new(128usize)
    var fc = Image.new(512u32, 64u32)
    let sample_line = "The quick brown fox jumps over the lazy dog 0123456789!?"
    let _ = (inout cache).draw_text_into(font, inout fc, 4i32, 40i32, sample_line, 24.0f32, 0xffffffffu32, 0i32, 0i32, 512i32, 64i32) else 0.0f32
    t0 = monotonic_ns()
    i = 0u32
    while i < 100u32 {
      let _ = (inout cache).draw_text_into(font, inout fc, 4i32, 40i32, sample_line, 24.0f32, 0xffffffffu32, 0i32, 0i32, 512i32, 64i32) else 0.0f32
      i += 1u32
    }
    sink += to_u64(fc.get_pixel(20u32, 30u32))
    report("glyph_cache_line_24px", monotonic_ns() - t0, 100u32, sink)
  }
}

fn main() io {
  let av = args()
  let jpg_p = av[1usize]
  let ttf_p = if av.len() > 2usize { av[2usize] } else { "" }
  let before = heap_live_count()
  run_bench(jpg_p, ttf_p)
  let after = heap_live_count()
  println("BENCH_LEAK " + String.from_int(to_int(after) - to_int(before)))
}
'''


BENCH_W18_NEW_SWT = r'''@forbid(unsafe)
module w18_bench_new.main

use std.io (println)
use std.time (monotonic_ns)
use std.rt (to_u32, to_u64, to_int, to_f32, wrapping_mul, heap_live_count)
use std.image (Image, qoi_encode, qoi_decode, bmp_encode, bmp_decode, ppm_encode, ppm_decode)

fn make_photo_512() -> Image {
  var img = Image.new(512u32, 512u32)
  var s = 0x9e3779b9u32
  var y = 0u32
  while y < 512u32 {
    var x = 0u32
    while x < 512u32 {
      s = wrapping_mul(s ^ (s >> 13u32), 0x85ebca6bu32)
      let noise = (s >> 24u32) & 15u32
      let r = ((x >> 1u32) + noise) & 255u32
      let g = ((y >> 1u32) + ((x ^ y) >> 3u32) + noise) & 255u32
      let b = (((x + y) >> 2u32) + noise) & 255u32
      (inout img).set_pixel(x, y, (r << 24u32) | (g << 16u32) | (b << 8u32) | 255u32)
      x += 1u32
    }
    y += 1u32
  }
  img
}

fn report(name: String, total_ns: U64, iters: U32, sink: U64) io {
  let us = total_ns / to_u64(iters) / 1000u64
  println("NEWBENCH " + name + " " + String.from_u64(us) + " " + String.from_u64(sink & 255u64))
}

fn run_new() io {
  let photo = make_photo_512()
  let qoi_bs = qoi_encode(photo) else Bytes.empty()
  let bmp_bs = bmp_encode(photo) else Bytes.empty()
  let ppm_bs = ppm_encode(photo) else Bytes.empty()
  var sink = 0u64

  var t0 = monotonic_ns()
  var i = 0u32
  while i < 20u32 {
    let bs = qoi_encode(photo) else Bytes.empty()
    sink += to_u64(bs.len())
    i += 1u32
  }
  report("qoi_encode_512", monotonic_ns() - t0, 20u32, sink)

  t0 = monotonic_ns()
  i = 0u32
  while i < 20u32 {
    let im = qoi_decode(qoi_bs) else Image.new(0u32, 0u32)
    sink += to_u64(im.width)
    i += 1u32
  }
  report("qoi_decode_512", monotonic_ns() - t0, 20u32, sink)

  t0 = monotonic_ns()
  i = 0u32
  while i < 40u32 {
    let bs = bmp_encode(photo) else Bytes.empty()
    sink += to_u64(bs.len())
    i += 1u32
  }
  report("bmp_encode_512", monotonic_ns() - t0, 40u32, sink)

  t0 = monotonic_ns()
  i = 0u32
  while i < 40u32 {
    let im = bmp_decode(bmp_bs) else Image.new(0u32, 0u32)
    sink += to_u64(im.width)
    i += 1u32
  }
  report("bmp_decode_512", monotonic_ns() - t0, 40u32, sink)

  t0 = monotonic_ns()
  i = 0u32
  while i < 40u32 {
    let bs = ppm_encode(photo) else Bytes.empty()
    sink += to_u64(bs.len())
    i += 1u32
  }
  report("ppm_encode_512", monotonic_ns() - t0, 40u32, sink)

  t0 = monotonic_ns()
  i = 0u32
  while i < 40u32 {
    let im = ppm_decode(ppm_bs) else Image.new(0u32, 0u32)
    sink += to_u64(im.width)
    i += 1u32
  }
  report("ppm_decode_512", monotonic_ns() - t0, 40u32, sink)

  t0 = monotonic_ns()
  i = 0u32
  while i < 10u32 {
    let im = photo.resize_bicubic(768u32, 768u32)
    sink += to_u64(im.width)
    i += 1u32
  }
  report("resize_bicubic_768", monotonic_ns() - t0, 10u32, sink)

  t0 = monotonic_ns()
  i = 0u32
  while i < 10u32 {
    let im = photo.gaussian_blur(4u32)
    sink += to_u64(im.width)
    i += 1u32
  }
  report("gaussian_blur_r4_512", monotonic_ns() - t0, 10u32, sink)
}

fn main() io {
  let before = heap_live_count()
  run_new()
  let after = heap_live_count()
  println("NEWBENCH_LEAK " + String.from_int(to_int(after) - to_int(before)))
}
'''


def parse_kv(text: str) -> dict[str, str]:
    out = {}
    for tok in text.strip().split():
        if "=" in tok:
            k, v = tok.split("=", 1)
            out[k] = v
    return out


def make_host_rgba(w: int, h: int, opaque: bool) -> bytes:
    buf = bytearray(w * h * 4)
    for y in range(h):
        for x in range(w):
            i = (y * w + x) * 4
            r = (x * 13 + y * 7 + (x ^ y)) & 255
            g = (x * 5 + y * 17 + 31) & 255
            b = (x * 19 + y * 3 + 77) & 255
            a = 255 if opaque else ((x * 11 + y * 23) & 255)
            buf[i : i + 4] = bytes((r, g, b, a))
    return bytes(buf)


def write_raw_rgba_file(path: Path, w: int, h: int, rgba: bytes) -> None:
    path.write_bytes(struct.pack("<II", w, h) + rgba)


def read_raw_rgba_file(path: Path) -> tuple[int, int, bytes]:
    raw = path.read_bytes()
    w, h = struct.unpack_from("<II", raw, 0)
    return w, h, raw[8:]


def make_custom_bmp_bitfields(w: int, h: int, rgba: bytes, masks: tuple[int, int, int, int], top_down: bool = True) -> bytes:
    rmask, gmask, bmask, amask = masks
    hdr_len = 122
    px = bytearray(w * h * 4)
    def shift_max(m):
        if m == 0:
            return 0, 0
        sh = (m & -m).bit_length() - 1
        return sh, m >> sh
    rsh, rmax = shift_max(rmask)
    gsh, gmax = shift_max(gmask)
    bsh, bmax = shift_max(bmask)
    ash, amax = shift_max(amask)
    for sy in range(h):
        y = sy if top_down else (h - 1 - sy)
        for x in range(w):
            r, g, b, a = rgba[(y * w + x) * 4 : (y * w + x) * 4 + 4]
            word = 0
            if rmask:
                word |= ((r * rmax + 127) // 255) << rsh
            if gmask:
                word |= ((g * gmax + 127) // 255) << gsh
            if bmask:
                word |= ((b * bmax + 127) // 255) << bsh
            if amask:
                word |= ((a * amax + 127) // 255) << ash
            struct.pack_into("<I", px, (sy * w + x) * 4, word)
    h_hdr = (-h) & 0xFFFFFFFF if top_down else h
    hdr = bytearray(hdr_len)
    hdr[0:2] = b"BM"
    struct.pack_into("<III", hdr, 2, hdr_len + len(px), 0, hdr_len)
    struct.pack_into("<IIIHHIIIIII", hdr, 14, 108, w, h_hdr, 1, 32, 3, len(px), 2835, 2835, 0, 0)
    struct.pack_into("<IIIII", hdr, 54, rmask, gmask, bmask, amask, 0x73524742)
    return bytes(hdr) + bytes(px)


def build_hostile_corpus() -> list[tuple[str, bytes]]:
    cases: list[tuple[str, bytes]] = []
    # Empty & tiny
    cases.append(("empty", b""))
    cases.append(("1byte", b"x"))
    cases.append(("bad_magic", b"BADMAGIC12345678901234567890"))

    # QOI hostile
    valid_qoi = py_qoi_encode(4, 4, make_host_rgba(4, 4, False), 4, 0)
    cases.append(("qoi_short_21b", valid_qoi[:21]))
    cases.append(("qoi_zero_w", struct.pack(">4sIIBB", b"qoif", 0, 4, 4, 0) + b"\x00" * 7 + b"\x01"))
    cases.append(("qoi_zero_h", struct.pack(">4sIIBB", b"qoif", 4, 0, 4, 0) + b"\x00" * 7 + b"\x01"))
    cases.append(("qoi_dim_bomb", struct.pack(">4sIIBB", b"qoif", 65535, 65535, 4, 0) + b"\xfe\x00\x00\x00" + b"\x00" * 7 + b"\x01"))
    cases.append(("qoi_px_bomb", struct.pack(">4sIIBB", b"qoif", 1024, 512, 4, 0) + b"\xfd" + b"\x00" * 7 + b"\x01"))
    cases.append(("qoi_bad_ch_2", struct.pack(">4sIIBB", b"qoif", 1, 1, 2, 0) + b"\xc0" + b"\x00" * 7 + b"\x01"))
    cases.append(("qoi_bad_ch_5", struct.pack(">4sIIBB", b"qoif", 1, 1, 5, 0) + b"\xc0" + b"\x00" * 7 + b"\x01"))
    cases.append(("qoi_bad_cs_2", struct.pack(">4sIIBB", b"qoif", 1, 1, 4, 2) + b"\xc0" + b"\x00" * 7 + b"\x01"))
    cases.append(("qoi_bad_end", valid_qoi[:-1] + b"\x02"))
    cases.append(("qoi_trunc_stream", struct.pack(">4sIIBB", b"qoif", 4, 4, 4, 0) + b"\xc0" + b"\x00" * 7 + b"\x01"))
    cases.append(("qoi_trunc_rgb", struct.pack(">4sIIBB", b"qoif", 1, 1, 3, 0) + b"\xfe\x01\x02" + b"\x00" * 7 + b"\x01"))
    cases.append(("qoi_trunc_rgba", struct.pack(">4sIIBB", b"qoif", 1, 1, 4, 0) + b"\xff\x01\x02\x03" + b"\x00" * 7 + b"\x01"))
    cases.append(("qoi_trunc_luma", struct.pack(">4sIIBB", b"qoif", 1, 1, 3, 0) + b"\x80" + b"\x00" * 7 + b"\x01"))
    cases.append(("qoi_run_overflow", struct.pack(">4sIIBB", b"qoif", 2, 2, 3, 0) + b"\xfd" + b"\x00" * 7 + b"\x01"))
    cases.append(("qoi_trailing_byte", valid_qoi[:-8] + b"\x00" + valid_qoi[-8:]))

    # BMP hostile
    def bmp_hdr(w, h, bpp=32, comp=0, dib=40, off=54, planes=1, extra=b""):
        hdr = bytearray(54)
        hdr[0:2] = b"BM"
        total = max(off, 54 + len(extra))
        struct.pack_into("<III", hdr, 2, total, 0, off)
        struct.pack_into("<IIIHHIIIIII", hdr, 14, dib, w & 0xFFFFFFFF, h & 0xFFFFFFFF, planes, bpp, comp, 0, 0, 0, 0, 0)
        return bytes(hdr) + extra

    cases.append(("bmp_short_53b", b"BM" + b"\x00" * 51))
    cases.append(("bmp_bad_dib_20", bmp_hdr(2, 2, dib=20, off=54) + b"\x00" * 16))
    cases.append(("bmp_dib_gt_file", bmp_hdr(2, 2, dib=200, off=54) + b"\x00" * 16))
    cases.append(("bmp_off_lt_dib", bmp_hdr(2, 2, dib=40, off=40) + b"\x00" * 16))
    cases.append(("bmp_off_gt_file", bmp_hdr(2, 2, dib=40, off=500) + b"\x00" * 16))
    cases.append(("bmp_zero_w", bmp_hdr(0, 2) + b"\x00" * 16))
    cases.append(("bmp_neg_w", bmp_hdr(0x80000001, 2) + b"\x00" * 16))
    cases.append(("bmp_zero_h", bmp_hdr(2, 0) + b"\x00" * 16))
    cases.append(("bmp_intmin_h", bmp_hdr(2, 0x80000000) + b"\x00" * 16))
    cases.append(("bmp_dim_bomb", bmp_hdr(65535, 65535) + b"\x00" * 64))
    cases.append(("bmp_px_bomb", bmp_hdr(1024, 512) + b"\x00" * 64))
    cases.append(("bmp_bad_planes", bmp_hdr(2, 2, planes=2) + b"\x00" * 16))
    cases.append(("bmp_bad_bpp_16", bmp_hdr(2, 2, bpp=16) + b"\x00" * 16))
    cases.append(("bmp_bad_comp_rle", bmp_hdr(2, 2, bpp=24, comp=3) + b"\x00" * 32))
    cases.append(("bmp_trunc_px", bmp_hdr(4, 4, bpp=32, comp=0, off=54) + b"\x00" * 60))
    cases.append(("bmp_bf_trunc_masks", bmp_hdr(1, 1, bpp=32, comp=3, dib=40, off=62) + b"\x00" * 12))
    cases.append(("bmp_bf_zero_mask", bmp_hdr(1, 1, bpp=32, comp=3, dib=56, off=70, extra=struct.pack("<IIII", 0, 0xFF00, 0xFF, 0) + b"\x00" * 4)))
    cases.append(("bmp_bf_noncontig", bmp_hdr(1, 1, bpp=32, comp=3, dib=56, off=70, extra=struct.pack("<IIII", 0x050000, 0xFF00, 0xFF, 0) + b"\x00" * 4)))
    cases.append(("bmp_bf_all_ones_mask", bmp_hdr(1, 1, bpp=32, comp=3, dib=56, off=70, extra=struct.pack("<IIII", 0xFFFFFFFF, 0xFF00, 0xFF, 0) + b"\x00" * 4)))
    cases.append(("bmp_bf_overlap_rgb", bmp_hdr(1, 1, bpp=32, comp=3, dib=56, off=70, extra=struct.pack("<IIII", 0xFFFF00, 0xFF00, 0xFF, 0) + b"\x00" * 4)))
    cases.append(("bmp_bf_overlap_a", bmp_hdr(1, 1, bpp=32, comp=3, dib=56, off=70, extra=struct.pack("<IIII", 0xFF0000, 0xFF00, 0xFF, 0xFF000000 | 0x01) + b"\x00" * 4)))

    # PPM hostile
    cases.append(("ppm_short", b"P6\n1 1\n2"))
    cases.append(("ppm_wrong_magic_p3", b"P3\n1 1\n255\n0 0 0\n"))
    cases.append(("ppm_no_delim", b"P61 1\n255\n\x00\x00\x00"))
    cases.append(("ppm_zero_w", b"P6\n0 2\n255\n\x00\x00\x00"))
    cases.append(("ppm_zero_h", b"P6\n2 0\n255\n\x00\x00\x00"))
    cases.append(("ppm_dim_bomb", b"P6\n65535 65535\n255\n\x00\x00\x00"))
    cases.append(("ppm_px_bomb", b"P6\n1024 512\n255\n\x00\x00\x00"))
    cases.append(("ppm_u32_overflow", b"P6\n9999999999999 1\n255\n\x00\x00\x00"))
    cases.append(("ppm_maxval_65535", b"P6\n1 1\n65535\n\x00\x00\x00\x00\x00\x00"))
    cases.append(("ppm_maxval_254", b"P6\n1 1\n254\n\x00\x00\x00"))
    cases.append(("ppm_no_ws_after_max", b"P6\n1 1\n255X\x00\x00"))
    cases.append(("ppm_trunc_px", b"P6\n4 4\n255\n" + b"\x00" * 47))
    cases.append(("ppm_non_digit", b"P6\nabc 1\n255\n\x00\x00\x00"))

    # PNG & JPEG hostile
    cases.append(("png_trunc_hdr", b"\x89PNG\r\n\x1a\n\x00\x00\x00"))
    cases.append(("png_bad_ihdr", b"\x89PNG\r\n\x1a\n\x00\x00\x00\x0dIHDR" + struct.pack(">IIBBBBB", 65535, 65535, 8, 6, 0, 0, 0) + b"\x00\x00\x00\x00"))
    cases.append(("jpg_trunc_soi", b"\xff\xd8\xff"))
    cases.append(("jpg_bad_sof_bomb", b"\xff\xd8\xff\xc0\x00\x0b\x08\xff\xff\xff\xff\x01\x01\x11\x00\xff\xd9"))
    return cases


def run_host_interop(compiler: Path, baseline: Path | None, td: Path) -> None:
    print("\n=== 2. Host Interop, Pure-Python QOI Oracle, PIL Cross-Check, Font & Baseline Parity ===")
    tool_pkg = write_pkg(td / "interop_tool", "w18_interop", INTEROP_TOOL_SWT)
    tool_bin = td / "interop_bin"
    b = build_pkg(compiler, tool_pkg, tool_bin, ["--release"])
    check(b.returncode == 0, "Build @forbid(unsafe) interop tool", b.stderr)
    if b.returncode != 0:
        return

    def call_tool(mode: str, inp: Path, outp: Path | None = None) -> tuple[int, int, str]:
        cmd = [str(tool_bin), mode, str(inp)]
        if outp is not None:
            cmd.append(str(outp))
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
        if r.returncode != 0:
            return -1, -1, f"proc rc={r.returncode} out={r.stdout!r} err={r.stderr!r}"
        kv = parse_kv(r.stdout.splitlines()[-1]) if r.stdout.strip() else {}
        return int(kv.get("RC", -1)), int(kv.get("LEAK", -1)), r.stdout

    # 2a. QOI bidirectional parity vs independent pure-Python QOI v1.0 oracle
    for label, w, h, opaque in [
        ("opaque_rgb_41x29", 41, 29, True),
        ("translucent_rgba_41x29", 41, 29, False),
        ("1x1_black_opaque", 1, 1, True),
        ("63x1_run_split", 63, 1, True),
    ]:
        if label == "1x1_black_opaque":
            rgba = b"\x00\x00\x00\xff"
        elif label == "63x1_run_split":
            rgba = b"\x00\x00\x00\xff" * 63
        else:
            rgba = make_host_rgba(w, h, opaque)
        raw_in = td / f"qoi_in_{label}.raw"
        qoi_out = td / f"qoi_sw_{label}.qoi"
        write_raw_rgba_file(raw_in, w, h, rgba)
        rc, leak, out = call_tool("enc_qoi", raw_in, qoi_out)
        sw_qoi = qoi_out.read_bytes() if rc == 0 else b""
        ok_enc = False
        detail = out
        if rc == 0 and leak == 0:
            dw, dh, dch, dcs, drgba = py_qoi_decode(sw_qoi)
            exp_ch = 3 if opaque else 4
            ok_enc = (dw == w and dh == h and dch == exp_ch and dcs == 0 and drgba == rgba)
            if not ok_enc:
                detail = f"dw={dw} dh={dh} dch={dch} exp_ch={exp_ch}"
        check(ok_enc, f"QOI encode ({label}) -> Python QOI v1.0 oracle bit-exact + 0 leaks", detail)

        # Reverse: Python QOI encoder -> Sweat qoi_decode + image_decode
        py_qoi = py_qoi_encode(w, h, rgba, 3 if opaque else 4, 0)
        py_qoi_p = td / f"qoi_py_{label}.qoi"
        raw_dec = td / f"qoi_dec_{label}.raw"
        py_qoi_p.write_bytes(py_qoi)
        rc, leak, out = call_tool("dec_auto", py_qoi_p, raw_dec)
        ok_dec = False
        if rc == 0 and leak == 0:
            dw, dh, drgba = read_raw_rgba_file(raw_dec)
            ok_dec = (dw == w and dh == h and drgba == rgba)
        check(ok_dec, f"Python QOI v1.0 ({label}) -> Sweat image_decode bit-exact + 0 leaks", out)

    # 2b. BMP interop (PIL + custom BI_BITFIELDS including 25-bit non-overflowing channel!)
    rgba_bmp = make_host_rgba(39, 27, False)
    raw_bmp_in = td / "bmp_in.raw"
    bmp_sw = td / "bmp_sw.bmp"
    write_raw_rgba_file(raw_bmp_in, 39, 27, rgba_bmp)
    rc, leak, out = call_tool("enc_bmp", raw_bmp_in, bmp_sw)
    if HAS_PIL:
        ok_bmp_pil = False
        det = out
        if rc == 0 and leak == 0:
            im = PilImage.open(bmp_sw)
            ok_bmp_pil = (im.mode == "RGBA" and im.size == (39, 27) and im.tobytes() == rgba_bmp)
            if not ok_bmp_pil:
                det = f"pil mode={im.mode} size={im.size}"
        check(ok_bmp_pil, "Sweat bmp_encode -> PIL RGBA bit-exact + 0 leaks", det)

        # PIL 24-bit RGB BMP -> Sweat image_decode
        rgb_host = make_host_rgba(35, 19, True)
        pil_rgb = PilImage.frombytes("RGBA", (35, 19), rgb_host).convert("RGB")
        pil_bmp24 = td / "pil_24.bmp"
        pil_rgb.save(pil_bmp24, format="BMP")
        raw_out = td / "pil_24_dec.raw"
        rc, leak, out = call_tool("dec_auto", pil_bmp24, raw_out)
        dw, dh, drgba = read_raw_rgba_file(raw_out) if rc == 0 else (0, 0, b"")
        check(rc == 0 and leak == 0 and dw == 35 and dh == 19 and drgba == rgb_host, "PIL 24-bit BMP -> Sweat image_decode bit-exact + 0 leaks", out)

    # Custom BI_BITFIELDS (ABGR8888 & 25-bit wide R mask verifying zero U32 overflow!)
    abgr_bmp = make_custom_bmp_bitfields(17, 13, rgba_bmp[: 17 * 13 * 4], (0x000000FF, 0x0000FF00, 0x00FF0000, 0xFF000000), top_down=False)
    abgr_p = td / "abgr.bmp"
    abgr_out = td / "abgr_dec.raw"
    abgr_p.write_bytes(abgr_bmp)
    rc, leak, out = call_tool("dec_bmp", abgr_p, abgr_out)
    dw, dh, drgba = read_raw_rgba_file(abgr_out) if rc == 0 else (0, 0, b"")
    check(rc == 0 and leak == 0 and dw == 17 and dh == 13 and drgba == rgba_bmp[: 17 * 13 * 4], "Custom bottom-up ABGR8888 BI_BITFIELDS BMP -> Sweat bmp_decode bit-exact + 0 leaks", out)

    wide_mask_bmp = make_custom_bmp_bitfields(4, 4, make_host_rgba(4, 4, True), (0x01FFFFFF, 0x02000000, 0x04000000, 0x08000000), top_down=True)
    wm_p = td / "wide_mask.bmp"
    wm_out = td / "wide_mask_dec.raw"
    wm_p.write_bytes(wide_mask_bmp)
    rc, leak, out = call_tool("dec_bmp", wm_p, wm_out)
    check(rc == 0 and leak == 0, "Hostile 25-bit BI_BITFIELDS mask decodes cleanly without U32 overflow trap + 0 leaks", out)

    # 2c. PPM interop (PIL + comments)
    rgb_ppm = make_host_rgba(33, 21, True)
    raw_ppm_in = td / "ppm_in.raw"
    ppm_sw = td / "ppm_sw.ppm"
    write_raw_rgba_file(raw_ppm_in, 33, 21, rgb_ppm)
    rc, leak, out = call_tool("enc_ppm", raw_ppm_in, ppm_sw)
    if HAS_PIL:
        im = PilImage.open(ppm_sw) if rc == 0 else None
        ok_ppm = (rc == 0 and leak == 0 and im is not None and im.mode == "RGB" and im.size == (33, 21) and im.convert("RGBA").tobytes() == rgb_ppm)
        check(ok_ppm, "Sweat ppm_encode -> PIL RGB bit-exact + 0 leaks", out)

        pil_ppm = td / "pil.ppm"
        PilImage.frombytes("RGBA", (33, 21), rgb_ppm).convert("RGB").save(pil_ppm, format="PPM")
        raw_out = td / "pil_ppm_dec.raw"
        rc, leak, out = call_tool("dec_auto", pil_ppm, raw_out)
        dw, dh, drgba = read_raw_rgba_file(raw_out) if rc == 0 else (0, 0, b"")
        check(rc == 0 and leak == 0 and dw == 33 and dh == 21 and drgba == rgb_ppm, "PIL PPM P6 -> Sweat image_decode bit-exact + 0 leaks", out)

    # 2d. PNG & JPEG PIL interop
    pil_png_p = td / "pil_rgba.png"
    pil_jpg_p = td / "pil_420.jpg"
    if HAS_PIL:
        rgba_pg = make_host_rgba(64, 48, False)
        raw_pg = td / "pg_in.raw"
        write_raw_rgba_file(raw_pg, 64, 48, rgba_pg)

        sw_png = td / "sw.png"
        rc, leak, out = call_tool("enc_png", raw_pg, sw_png)
        im_p = PilImage.open(sw_png) if rc == 0 else None
        check(rc == 0 and leak == 0 and im_p is not None and im_p.convert("RGBA").tobytes() == rgba_pg, "Sweat png_encode -> PIL bit-exact RGBA + 0 leaks", out)

        PilImage.frombytes("RGBA", (64, 48), rgba_pg).save(pil_png_p, format="PNG")
        dec_p = td / "pil_png_dec.raw"
        rc, leak, out = call_tool("dec_auto", pil_png_p, dec_p)
        dw, dh, drgba = read_raw_rgba_file(dec_p) if rc == 0 else (0, 0, b"")
        check(rc == 0 and leak == 0 and dw == 64 and dh == 48 and drgba == rgba_pg, "PIL PNG RGBA -> Sweat image_decode bit-exact + 0 leaks", out)

        # JPEG encode -> PIL & PIL 4:2:0 JPEG -> Sweat (compare vs PIL's own decode AND smooth photo!)
        rgb_j = bytes(
            b
            for y in range(48)
            for x in range(64)
            for b in ((x * 4) & 255, (y * 5) & 255, ((x + y) * 2) & 255, 255)
        )
        raw_j = td / "jpg_in.raw"
        write_raw_rgba_file(raw_j, 64, 48, rgb_j)
        sw_jpg = td / "sw.jpg"
        rc, leak, out = call_tool("enc_jpg", raw_j, sw_jpg)
        psnr_e = psnr_rgb(PilImage.open(sw_jpg).convert("RGBA").tobytes(), rgb_j) if rc == 0 else 0.0
        check(rc == 0 and leak == 0 and psnr_e >= 35.0, f"Sweat jpeg_encode -> PIL readable (PSNR={psnr_e:.2f} dB) + 0 leaks", out)

        PilImage.frombytes("RGBA", (64, 48), rgb_j).convert("RGB").save(pil_jpg_p, format="JPEG", quality=90, subsampling=2)
        pil_dec_ref = PilImage.open(pil_jpg_p).convert("RGBA").tobytes()
        dec_j = td / "pil_jpg_dec.raw"
        rc, leak, out = call_tool("dec_auto", pil_jpg_p, dec_j)
        dw, dh, drgba = read_raw_rgba_file(dec_j) if rc == 0 else (0, 0, b"")
        psnr_d = psnr_rgb(drgba, pil_dec_ref) if rc == 0 else 0.0
        check(rc == 0 and leak == 0 and dw == 64 and dh == 48 and psnr_d >= 38.0, f"PIL 4:2:0 JPEG -> Sweat image_decode vs PIL ref (PSNR={psnr_d:.2f} dB) + 0 leaks", out)

    # 2e. Hostile adversarial corpus (55+ malformed inputs) -> 100% rejected, 0 crashes, 0 leaks
    hostile = build_hostile_corpus()
    bad_cases = []
    for name, payload in hostile:
        hp = td / f"hostile_{name}.bin"
        hp.write_bytes(payload)
        rc, leak, out = call_tool("hostile_check", hp)
        if rc != 0 or leak != 0:
            bad_cases.append(f"{name}(rc={rc},leak={leak})")
    check(len(bad_cases) == 0, f"Adversarial hostile corpus ({len(hostile)} malformed QOI/BMP/PPM/PNG/JPEG inputs rejected, 0 crashes, 0 leaks)", ", ".join(bad_cases[:5]))

    # 2f. Real TrueType std.font + Baseline bit-exact parity check
    ttf = find_system_ttf()
    ttf_arg = str(ttf) if ttf else ""
    if not pil_png_p.exists():
        pil_png_p.write_bytes(b"")
    if not pil_jpg_p.exists():
        pil_jpg_p.write_bytes(b"")

    bp_pkg = write_pkg(td / "base_parity", "w18_base_parity", BASELINE_PARITY_SWT)
    bp_new = td / "bp_new"
    bn = build_pkg(compiler, bp_pkg, bp_new, ["--release"])
    check(bn.returncode == 0, "Build baseline-compatible parity + font probe (W18)", bn.stderr)
    if bn.returncode == 0:
        rn = subprocess.run([str(bp_new), str(pil_jpg_p), str(pil_png_p), ttf_arg], capture_output=True, text=True, timeout=60)
        kn = parse_kv(rn.stdout)
        check(rn.returncode == 0 and kn.get("leak") == "0" and "ERR" not in rn.stdout, f"W18 raster/codec/font probe passes with 0 leaks (ttf={ttf.name if ttf else 'none'})", rn.stdout + rn.stderr)

        if baseline and baseline.exists():
            bp_old = td / "bp_old"
            bo = build_pkg(baseline, bp_pkg, bp_old, ["--release"])
            check(bo.returncode == 0, "Build baseline-compatible parity + font probe (baseline)", bo.stderr)
            if bo.returncode == 0:
                ro = subprocess.run([str(bp_old), str(pil_jpg_p), str(pil_png_p), ttf_arg], capture_output=True, text=True, timeout=60)
                ko = parse_kv(ro.stdout)
                for field in ["canvas", "bilin", "near", "rgb", "png_rt", "ext_png", "ext_jpg", "my_jpg", "font"]:
                    check(
                        kn.get(field) == ko.get(field),
                        f"Bit-exact parity vs baseline: {field} ({kn.get(field)})",
                        f"w18={kn.get(field)} baseline={ko.get(field)}",
                    )


def run_benchmarks(compiler: Path, baseline: Path | None, td: Path) -> None:
    print("\n=== 4. Before/After Performance Benchmarks (--release, x86-64) ===")
    ttf = find_system_ttf()
    ttf_arg = str(ttf) if ttf else ""

    # Generate realistic 512x512 PIL 4:2:0 JPEG for decode bench
    jpg420_512 = td / "bench_420_512.jpg"
    if HAS_PIL:
        im = PilImage.frombytes("RGBA", (512, 512), make_host_rgba(512, 512, True)).convert("RGB")
        im.save(jpg420_512, format="JPEG", quality=85, subsampling=2)
    else:
        jpg420_512.write_bytes(b"")

    bpkg = write_pkg(td / "bench_common", "w18_bench_common", BENCH_COMMON_SWT)
    w18_bin = td / "bench_w18"
    bw = build_pkg(compiler, bpkg, w18_bin, ["--release"])
    check(bw.returncode == 0, "Build W18 A/B benchmark binary", bw.stderr)
    if bw.returncode != 0:
        return

    def sample_bench(bin_path: Path, args_list: list[str], prefix: str, leak_key: str, runs: int = 3) -> tuple[dict[str, float], int]:
        samples: dict[str, list[float]] = {}
        max_leak = 0
        for _ in range(runs):
            r = subprocess.run([str(bin_path)] + args_list, capture_output=True, text=True, timeout=180, check=True)
            for line in r.stdout.splitlines():
                parts = line.split()
                if len(parts) >= 3 and parts[0] == prefix:
                    samples.setdefault(parts[1], []).append(int(parts[2]) / 1000.0)
                elif len(parts) == 2 and parts[0] == leak_key:
                    max_leak = max(max_leak, abs(int(parts[1])))
        return {k: statistics.median(v) for k, v in samples.items()}, max_leak

    w18_res, w18_leak = sample_bench(w18_bin, [str(jpg420_512), ttf_arg], "BENCH", "BENCH_LEAK", runs=3)
    check(w18_leak == 0, f"W18 benchmark zero heap leaks (delta={w18_leak})")

    base_res: dict[str, float] = {}
    if baseline and baseline.exists():
        base_bin = td / "bench_base"
        bb = build_pkg(baseline, bpkg, base_bin, ["--release"])
        check(bb.returncode == 0, "Build baseline A/B benchmark binary", bb.stderr)
        if bb.returncode == 0:
            base_res, _ = sample_bench(base_bin, [str(jpg420_512), ttf_arg], "BENCH", "BENCH_LEAK", runs=3)

    print(f"\n  {'Benchmark':<24} {'Baseline (ms)':>14} {'Wave 18 (ms)':>14} {'Speedup':>10}")
    print("  " + "-" * 66)
    for k, w_ms in w18_res.items():
        if k in base_res and w_ms > 0.0:
            b_ms = base_res[k]
            sp = b_ms / w_ms
            print(f"  {k:<24} {b_ms:>14.3f} {w_ms:>14.3f} {sp:>9.2f}x")
        else:
            print(f"  {k:<24} {'n/a':>14} {w_ms:>14.3f} {'n/a':>10}")

    # Wave 18 new API throughput benchmarks
    npkg = write_pkg(td / "bench_new", "w18_bench_new", BENCH_W18_NEW_SWT)
    nbin = td / "bench_new_bin"
    bn = build_pkg(compiler, npkg, nbin, ["--release"])
    check(bn.returncode == 0, "Build W18 new-API benchmark binary", bn.stderr)
    if bn.returncode == 0:
        new_res, new_leak = sample_bench(nbin, [], "NEWBENCH", "NEWBENCH_LEAK", runs=3)
        check(new_leak == 0, f"W18 new-API benchmark zero heap leaks (delta={new_leak})")
        print(f"\n  {'New Wave 18 API':<24} {'Time (ms)':>14}")
        print("  " + "-" * 40)
        for k, ms in new_res.items():
            print(f"  {k:<24} {ms:>14.3f}")


def main() -> None:
    ap = argparse.ArgumentParser(description="Wave 18 Graphics, 2D Raster, Codecs & Font Test & Benchmark Suite")
    ap.add_argument("--compiler", default=str(ROOT / "build" / "sweat-stage2"), help="Path to Sweat compiler binary")
    ap.add_argument("--baseline", default="", help="Optional baseline compiler binary for parity & A/B benchmarks")
    ap.add_argument("--bench", action="store_true", help="Run before/after performance benchmarks")
    args = ap.parse_args()

    compiler = Path(args.compiler).resolve()
    baseline = Path(args.baseline).resolve() if args.baseline else None
    assert compiler.exists(), f"compiler not found: {compiler}"

    with tempfile.TemporaryDirectory(prefix="sweat_w18_") as tmp:
        td = Path(tmp)

        print("=== 1. @forbid(unsafe) Cross-Target Parity & Zero-Leak Suite ===")
        parity_pkg = write_pkg(td / "parity_pkg", "w18_parity", PARITY_SWT)
        ref_sig = None

        targets = [
            ("x86_64-linux", ["--release"]),
            ("x86_64-linux", ["--no-opt"]),
            ("aarch64-linux", ["--release"]),
            ("wasm32", ["--release"]),
        ]
        for target, extra in targets:
            tag = f"{target}_{'_'.join(a.lstrip('-') for a in extra)}"
            out_bin = td / (f"parity_{tag}.wasm" if target == "wasm32" else f"parity_{tag}")
            b = build_pkg(compiler, parity_pkg, out_bin, ["--target", target] + extra)
            if b.returncode != 0:
                check(False, f"Build {target} {' '.join(extra)} parity suite", b.stderr)
                continue
            if target == "x86_64-linux":
                r = subprocess.run([str(out_bin)], capture_output=True, text=True, timeout=60)
            elif target == "aarch64-linux":
                if not QEMU or not Path(QEMU).exists():
                    print(f"  [SKIP] {target} (qemu-aarch64 not found)")
                    continue
                r = subprocess.run([QEMU, str(out_bin)], capture_output=True, text=True, timeout=120)
            else:
                if not NODE or not Path(NODE).exists():
                    print(f"  [SKIP] {target} (node not found)")
                    continue
                r = run_wasm_wasi(str(out_bin))

            kv = parse_kv(r.stdout)
            sig = kv.get("SIG")
            delta = kv.get("HEAP_DELTA")
            if ref_sig is None and r.returncode == 0 and sig:
                ref_sig = sig
            ok = (r.returncode == 0 and sig is not None and sig == ref_sig and delta == "0")
            check(
                ok,
                f"{target} {' '.join(extra)} @forbid(unsafe) parity + 0 leaks (sig={sig})",
                f"rc={r.returncode} ref_sig={ref_sig} delta={delta} out={r.stdout!r} err={r.stderr!r}",
            )

        run_host_interop(compiler, baseline, td)

        print("\n=== 3. Binary Size & ELF Security Invariants ===")
        hello = ROOT / "examples" / "hello"
        if hello.exists():
            hx = td / "hello_x64"
            ha = td / "hello_a64"
            subprocess.run([str(compiler), "build", "--no-cache", "--release", "--strip", "--target", "x86_64-linux", "-o", str(hx), str(hello)], check=True)
            subprocess.run([str(compiler), "build", "--no-cache", "--release", "--strip", "--target", "aarch64-linux", "-o", str(ha), str(hello)], check=True)
            sz_x = hx.stat().st_size
            sz_a = ha.stat().st_size
            ok_pie, pie_err = assert_zero_libc_pie(str(hx))
            check(sz_x == 840 and ok_pie, f"examples/hello --release --strip x86-64 == 840 B (got {sz_x})", pie_err)
            check(sz_a == 792, f"examples/hello --release --strip AArch64 == 792 B (got {sz_a})")

        if args.bench:
            run_benchmarks(compiler, baseline, td)

    print("\n========================================")
    print(f"test_wave18_graphics_image_font: {PASS} passed, {FAIL} failed")
    print("========================================")
    if FAIL > 0:
        sys.exit(1)


if __name__ == "__main__":
    main()
