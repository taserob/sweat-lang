#!/usr/bin/env python3
"""Comprehensive test suite for std.image pure zero-libc GIF89a encoder and
native pure-Sweat .gif export in packages/sweat-motion.
"""

import argparse
import os
import shutil
import subprocess
import sys
import tempfile

from PIL import Image as PILImage

from elf_checks import assert_zero_libc_pie

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PASS = 0
FAIL = 0


def check(cond, name, detail=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  [PASS] {name}")
    else:
        FAIL += 1
        print(f"  [FAIL] {name}")
        if detail:
            print(f"         {detail}")


def run_cmd(cmd, **kwargs):
    return subprocess.run(cmd, capture_output=True, text=True, **kwargs)


def compile_sweat(sweat_bin, td, name, source, extra_args=None, check_elf=True):
    src_path = os.path.join(td, f"{name}.swt")
    bin_path = os.path.join(td, f"{name}.bin")
    with open(src_path, "w") as f:
        f.write(source)
    cmd = [sweat_bin, "build", src_path, "-o", bin_path, "--human"] + (extra_args or [])
    b = run_cmd(cmd)
    if b.returncode != 0:
        return None, f"build failed:\n{b.stdout}\n{b.stderr}"
    if check_elf:
        ok_pie, pie_err = assert_zero_libc_pie(bin_path)
        if not ok_pie:
            return None, pie_err
    return bin_path, ""


def compile_and_run(sweat_bin, td, name, source, extra_args=None, args=None, timeout=120):
    bin_path, err = compile_sweat(sweat_bin, td, name, source, extra_args=extra_args)
    if err:
        return False, "", err
    r = run_cmd([bin_path] + (args or []), timeout=timeout)
    if r.returncode != 0:
        return False, r.stdout, f"run rc={r.returncode}: stdout={r.stdout!r} stderr={r.stderr!r}"
    return True, r.stdout, ""


def decode_gif_frames(path):
    """Return (raw_bytes, size, loop, [(duration_ms, rgb_image), ...])."""
    with open(path, "rb") as f:
        raw = f.read()
    frames = []
    with PILImage.open(path) as im:
        assert im.format == "GIF", f"expected GIF, got {im.format}"
        size = im.size
        loop = im.info.get("loop")
        for idx in range(im.n_frames):
            im.seek(idx)
            dur = im.info.get("duration")
            frames.append((dur, im.convert("RGB").copy()))
    return raw, size, loop, frames


def test_indexed_mono_and_dirty_rect(sweat_bin, td):
    print("\n=== 1. Indexed Mono Palette, Frame Merging & Dirty-Rect Delta ===")
    out_anim = os.path.join(td, "mono_anim.gif")
    out_delta = os.path.join(td, "mono_delta.gif")
    out_full_sum = os.path.join(td, "mono_full_sum.txt")
    out_pal = os.path.join(td, "mono_pal.bin")

    src = f'''module test_mono_gif

@forbid(unsafe)

use std.image (GifEncoder, gif_palette_mono)
use std.fs (atomic_write_bytes, atomic_write)
use std.rt (to_u8, to_usize)

fn paint_square(inout buf: Bytes, w: USize, sx: USize, sy: USize, sz: USize, col: U8) -> Unit {{
  var y: USize = 0usize
  while y < sz {{
    var x: USize = 0usize
    while x < sz {{
      buf[(sy + y) * w + (sx + x)] = col
      x += 1usize
    }}
    y += 1usize
  }}
}}

fn make_bg(w: USize, h: USize) -> Bytes {{
  var buf = Bytes.empty()
  var y: USize = 0usize
  while y < h {{
    var x: USize = 0usize
    while x < w {{
      let v = ((x * 40usize) / w + (y * 12usize) / h) % 52usize
      (inout buf).push(to_u8(v))
      x += 1usize
    }}
    y += 1usize
  }}
  buf
}}

fn main() io fails String -> Unit {{
  // Verify power-of-two palette padding and clamping
  assert gif_palette_mono(255u8, 200u8, 30u8, 0u32).len() == 2usize * 3usize
  assert gif_palette_mono(255u8, 200u8, 30u8, 1u32).len() == 2usize * 3usize
  assert gif_palette_mono(255u8, 200u8, 30u8, 2u32).len() == 4usize * 3usize
  assert gif_palette_mono(255u8, 200u8, 30u8, 15u32).len() == 16usize * 3usize
  assert gif_palette_mono(255u8, 200u8, 30u8, 16u32).len() == 32usize * 3usize
  assert gif_palette_mono(255u8, 200u8, 30u8, 63u32).len() == 64usize * 3usize
  assert gif_palette_mono(255u8, 200u8, 30u8, 255u32).len() == 256usize * 3usize
  assert gif_palette_mono(255u8, 200u8, 30u8, 999u32).len() == 256usize * 3usize

  let pal = gif_palette_mono(255u8, 200u8, 30u8, 63u32)
  // Index 0 is black, slot 62 is brighter wet-core highlight than base (255, 200, 30)
  assert pal[0usize] == 0u8 && pal[1usize] == 0u8 && pal[2usize] == 0u8
  assert pal[62usize * 3usize] == 255u8
  assert pal[62usize * 3usize + 1usize] > 200u8
  assert pal[62usize * 3usize + 2usize] > 30u8
  atomic_write_bytes("{out_pal}", pal) else {{ fail "write pal" }}

  let w: USize = 128usize
  let h: USize = 96usize
  var enc = GifEncoder.new(128u32, 96u32, pal, Option.some(63u8), 3u16)?

  // 3 identical frames (6 + 6 + 8 = 20 cs merged into frame 0)
  var f0 = make_bg(w, h)
  paint_square(inout f0, w, 10usize, 10usize, 12usize, 62u8)
  (inout enc).add_frame_indexed(f0, 6u16)?
  (inout enc).add_frame_indexed(f0, 6u16)?
  (inout enc).add_frame_indexed(f0, 8u16)?

  // Middle frame 1: small horizontal move
  var f1 = make_bg(w, h)
  paint_square(inout f1, w, 22usize, 10usize, 12usize, 60u8)
  (inout enc).add_frame_indexed(f1, 10u16)?

  // Middle frame 2: diagonal move
  var f2 = make_bg(w, h)
  paint_square(inout f2, w, 40usize, 24usize, 12usize, 58u8)
  (inout enc).add_frame_indexed(f2, 12u16)?

  // Final frame 3: far corner move
  var f3 = make_bg(w, h)
  paint_square(inout f3, w, 96usize, 60usize, 12usize, 62u8)
  (inout enc).add_frame_indexed(f3, 15u16)?

  let out = (inout enc).finish()
  let out2 = (inout enc).finish()
  assert out.len() == out2.len()
  atomic_write_bytes("{out_anim}", out) else {{ fail "write anim" }}

  // Dirty-rect compression efficiency test: 12 frames of 160x120 with a 10x10 moving patch
  let dw: USize = 160usize
  let dh: USize = 120usize
  var denc = GifEncoder.new(160u32, 120u32, pal, Option.some(63u8), 0u16)?
  var indep_total: USize = 0usize
  var k: USize = 0usize
  while k < 12usize {{
    var df = make_bg(dw, dh)
    // Add high-frequency static texture so full frames are non-trivial to LZW
    var py: USize = 0usize
    while py < dh {{
      var px: USize = 0usize
      while px < dw {{
        let mix = ((px * 37usize + py * 17usize) ^ (px * 7usize)) % 50usize
        df[py * dw + px] = to_u8(mix)
        px += 1usize
      }}
      py += 1usize
    }}
    paint_square(inout df, dw, 10usize + k * 8usize, 40usize, 10usize, 62u8)
    (inout denc).add_frame_indexed(df, 5u16)?

    var single = GifEncoder.new(160u32, 120u32, pal, Option.some(63u8), 0u16)?
    (inout single).add_frame_indexed(df, 5u16)?
    let sb = (inout single).finish()
    indep_total += sb.len()
    k += 1usize
  }}
  let delta_gif = (inout denc).finish()
  atomic_write_bytes("{out_delta}", delta_gif) else {{ fail "write delta" }}
  atomic_write("{out_full_sum}", "{{indep_total}}") else {{ fail "write full sum" }}
}}
'''
    ok, _, err = compile_and_run(sweat_bin, td, "mono_gif", src, extra_args=["--release", "--forbid-unsafe"])
    check(ok, "mono indexed GIF compiles & runs with @forbid(unsafe) + zero-libc PIE", err)
    if not ok:
        return

    with open(out_pal, "rb") as f:
        pal_raw = f.read()
    pal = [(pal_raw[i * 3], pal_raw[i * 3 + 1], pal_raw[i * 3 + 2]) for i in range(64)]

    raw, size, loop, frames = decode_gif_frames(out_anim)
    check(raw[:6] == b"GIF89a" and raw[-1] == 0x3B, "valid GIF89a signature & 0x3B trailer")
    check(size == (128, 96), f"exact dimensions 128x96 (got {size})")
    check(len(frames) == 4, f"identical consecutive frames merged: 6 -> 4 frames (got {len(frames)})")
    check(loop == 3, f"exact loop_count == 3 (got {loop})")
    durs = [d for d, _ in frames]
    check(durs == [200, 100, 120, 150], f"exact merged durations [200, 100, 120, 150] ms (got {durs})")

    # Verify exact pixel-for-pixel accuracy across first, middle, and last frames
    def expected_frame(sx, sy, col):
        w, h = 128, 96
        grid = [[((x * 40) // w + (y * 12) // h) % 52 for x in range(w)] for y in range(h)]
        for dy in range(12):
            for dx in range(12):
                grid[sy + dy][sx + dx] = col
        return grid

    specs = [(0, 10, 10, 62), (1, 22, 10, 60), (2, 40, 24, 58), (3, 96, 60, 62)]
    all_exact = True
    mismatch_detail = ""
    for fidx, sx, sy, col in specs:
        exp = expected_frame(sx, sy, col)
        img = frames[fidx][1]
        for y in range(96):
            for x in range(128):
                got = img.getpixel((x, y))
                want = pal[exp[y][x]]
                if got != want:
                    all_exact = False
                    mismatch_detail = f"frame {fidx} ({x},{y}): got {got}, want {want}"
                    break
            if not all_exact:
                break
        if not all_exact:
            break
    check(all_exact, "pixel-for-pixel exact RGB across first, middle, and last frames (49,152 pixels)", mismatch_detail)

    # Verify dirty-rect delta compression efficiency
    delta_raw, dsize, dloop, dframes = decode_gif_frames(out_delta)
    with open(out_full_sum) as f:
        indep_total = int(f.read().strip())
    ratio = len(delta_raw) / max(1, indep_total)
    check(
        dsize == (160, 120) and len(dframes) == 12 and dloop == 0 and ratio < 0.25,
        f"dirty-rect delta compression efficiency: {len(delta_raw)} B vs {indep_total} B independent ({ratio:.1%})",
    )


def test_rgba_web216_and_dithering(sweat_bin, td):
    print("\n=== 2. Full-Color RGBA, gif_encode_rgba & Ordered 4x4 Bayer Dithering ===")
    out_rgba = os.path.join(td, "rgba_web216.gif")
    out_custom = os.path.join(td, "rgba_custom.gif")

    src = f'''module test_rgba_gif

@forbid(unsafe)

use std.image (Image, rgba, GifEncoder, gif_palette_mono, gif_palette_web216, gif_encode_rgba)
use std.fs (atomic_write_bytes)
use std.rt (to_u8)

fn make_scene(box_x: U32, box_color: U32) -> Image {{
  var img = Image.new_rgba(64u32, 48u32, rgba(0u8, 0u8, 0u8, 255u8))
  // Exact web-safe reference patches along top row
  (inout img).fill_rect(0u32, 0u32, 16u32, 12u32, rgba(255u8, 0u8, 0u8, 255u8))
  (inout img).fill_rect(16u32, 0u32, 16u32, 12u32, rgba(0u8, 255u8, 0u8, 255u8))
  (inout img).fill_rect(32u32, 0u32, 16u32, 12u32, rgba(0u8, 0u8, 255u8, 255u8))
  (inout img).fill_rect(48u32, 0u32, 16u32, 12u32, rgba(255u8, 255u8, 255u8, 255u8))
  // Smooth horizontal gradient in middle band (tests deterministic Bayer dithering)
  var y = 14u32
  while y < 30u32 {{
    var x = 0u32
    while x < 64u32 {{
      let r = to_u8((x * 255u32) / 63u32)
      let g = to_u8(((63u32 - x) * 200u32) / 63u32)
      let b = to_u8(128u32)
      (inout img).set_pixel_rgba(x, y, r, g, b, 255u8)
      x += 1u32
    }}
    y += 1u32
  }}
  // Moving box in bottom band
  (inout img).fill_rect(box_x, 34u32, 12u32, 10u32, box_color)
  img
}}

fn main() io fails String -> Unit {{
  let web = gif_palette_web216()
  assert web.len() == 256usize * 3usize
  // Verify cube corners: index 0 is black, index 215 is white
  assert web[0usize] == 0u8 && web[1usize] == 0u8 && web[2usize] == 0u8
  assert web[215usize * 3usize] == 255u8 && web[215usize * 3usize + 1usize] == 255u8 && web[215usize * 3usize + 2usize] == 255u8

  var frames: List[Image] = List.empty()
  // Frame 0 & 1 identical -> merged into 16 cs (160 ms)
  (inout frames).push(make_scene(4u32, rgba(255u8, 255u8, 0u8, 255u8)))
  (inout frames).push(make_scene(4u32, rgba(255u8, 255u8, 0u8, 255u8)))
  (inout frames).push(make_scene(20u32, rgba(0u8, 255u8, 255u8, 255u8)))
  (inout frames).push(make_scene(44u32, rgba(255u8, 0u8, 255u8, 255u8)))
  let g_web = gif_encode_rgba(frames, 8u16, 0u16)?
  atomic_write_bytes("{out_rgba}", g_web) else {{ fail "write rgba" }}

  // Custom mono palette via add_frame_rgba (exercises 24-bit RGB cache + alpha transparency)
  let mono = gif_palette_mono(255u8, 160u8, 20u8, 31u32)
  var enc = GifEncoder.new(32u32, 24u32, mono, Option.some(31u8), 2u16)?
  var c0 = Image.new_rgba(32u32, 24u32, rgba(0u8, 0u8, 0u8, 0u8))
  (inout c0).fill_rect(4u32, 4u32, 12u32, 12u32, rgba(255u8, 160u8, 20u8, 255u8))
  var c1 = Image.new_rgba(32u32, 24u32, rgba(0u8, 0u8, 0u8, 0u8))
  (inout c1).fill_rect(4u32, 4u32, 12u32, 12u32, rgba(255u8, 160u8, 20u8, 255u8))
  (inout c1).fill_rect(18u32, 6u32, 10u32, 10u32, rgba(255u8, 230u8, 160u8, 255u8))
  (inout enc).add_frame_rgba(c0, 10u16)?
  (inout enc).add_frame_rgba(c1, 10u16)?
  let g_custom = (inout enc).finish()
  atomic_write_bytes("{out_custom}", g_custom) else {{ fail "write custom" }}
}}
'''
    ok, _, err = compile_and_run(sweat_bin, td, "rgba_gif", src, extra_args=["--release", "--forbid-unsafe"])
    check(ok, "RGBA web216 + custom palette GIF compiles & runs with @forbid(unsafe)", err)
    if not ok:
        return

    raw, size, loop, frames = decode_gif_frames(out_rgba)
    check(raw[:6] == b"GIF89a" and raw[-1] == 0x3B, "gif_encode_rgba produces valid GIF89a")
    check(size == (64, 48), f"exact dimensions 64x48 (got {size})")
    check(len(frames) == 3, f"gif_encode_rgba merged identical frames: 4 -> 3 (got {len(frames)})")
    check(loop == 0, f"infinite loop == 0 (got {loop})")
    durs = [d for d, _ in frames]
    check(durs == [160, 80, 80], f"merged durations [160, 80, 80] ms (got {durs})")

    # Exact web-safe primary & black/white patches (zero dither speckle!)
    exact_patches = True
    for fi, (_, img) in enumerate(frames):
        checks = [
            ((4, 4), (255, 0, 0)),
            ((20, 4), (0, 255, 0)),
            ((36, 4), (0, 0, 255)),
            ((52, 4), (255, 255, 255)),
            ((2, 44), (0, 0, 0)),
        ]
        for pt, want in checks:
            if img.getpixel(pt) != want:
                exact_patches = False
    check(exact_patches, "zero speckle on pure black, white, red, green, blue across all frames")

    # Verify moving box in first, middle, and last frames
    f0, f1, f2 = frames[0][1], frames[1][1], frames[2][1]
    check(
        f0.getpixel((8, 38)) == (255, 255, 0)
        and f1.getpixel((8, 38)) == (0, 0, 0)
        and f1.getpixel((24, 38)) == (0, 255, 255)
        and f2.getpixel((24, 38)) == (0, 0, 0)
        and f2.getpixel((48, 38)) == (255, 0, 255),
        "moving colored boxes accurate on first, middle, and last frames",
    )

    # Zero temporal shimmer: static dithered gradient band MUST be 100% identical across all frames!
    shimmer_diffs = 0
    for y in range(14, 30):
        for x in range(64):
            p0 = f0.getpixel((x, y))
            if f1.getpixel((x, y)) != p0 or f2.getpixel((x, y)) != p0:
                shimmer_diffs += 1
    check(shimmer_diffs == 0, f"deterministic 4x4 Bayer dithering has ZERO temporal shimmer (diffs={shimmer_diffs})")

    # Verify custom palette RGBA GIF
    with PILImage.open(out_custom) as cim:
        check(cim.size == (32, 24) and cim.n_frames == 2 and cim.info.get("loop") == 2,
              f"custom palette add_frame_rgba decoded cleanly ({cim.size}, {cim.n_frames} frames, loop={cim.info.get('loop')})")
        cim.seek(0)
        rgba0 = cim.convert("RGBA")
        check(rgba0.getpixel((0, 0))[3] == 0 and rgba0.getpixel((8, 8))[3] == 255,
              "RGBA alpha < 128 maps cleanly to transparent index on frame 0")


def test_edge_cases_lzw_stress_and_leaks(sweat_bin, td):
    print("\n=== 3. Edge Cases, 2-Color min_code_size=2, LZW Reset Stress, Delay Overflow & Leaks ===")
    out_2col = os.path.join(td, "two_color.gif")
    out_1x1 = os.path.join(td, "one_by_one.gif")
    out_stress = os.path.join(td, "lzw_stress.gif")
    out_overflow = os.path.join(td, "delay_overflow.gif")
    out_notrans = os.path.join(td, "no_trans.gif")

    src = f'''module test_gif_edges

@forbid(unsafe)

use std.image (Image, rgba, GifEncoder, gif_palette_mono, gif_palette_web216, gif_encode_rgba)
use std.fs (atomic_write_bytes)
use std.rt (to_u8, to_u32, to_usize, wrapping_add, wrapping_mul)

fn main() io fails String -> Unit {{
  // 1) 2-color palette (pal_bits=1 -> min_code_size MUST be 2)
  var p2 = Bytes.empty()
  (inout p2).push(10u8); (inout p2).push(20u8); (inout p2).push(30u8)
  (inout p2).push(240u8); (inout p2).push(250u8); (inout p2).push(120u8)
  var e2 = GifEncoder.new(32u32, 32u32, p2, Option.none, 0u16)?
  var b0 = Bytes.empty()
  var y: USize = 0usize
  while y < 32usize {{
    var x: USize = 0usize
    while x < 32usize {{
      let v = if ((x + y) % 2usize) == 0usize {{ 0u8 }} else {{ 1u8 }}
      (inout b0).push(v)
      x += 1usize
    }}
    y += 1usize
  }}
  (inout e2).add_frame_indexed(b0, 4u16)?
  // Flip a stripe in frame 1
  var b1 = b0
  var k: USize = 0usize
  while k < 32usize {{
    b1[10usize * 32usize + k] = 1u8
    k += 1usize
  }}
  (inout e2).add_frame_indexed(b1, 6u16)?
  atomic_write_bytes("{out_2col}", (inout e2).finish()) else {{ fail "write 2col" }}

  // 2) 1x1 single pixel GIF
  var e1 = GifEncoder.new(1u32, 1u32, p2, Option.none, 1u16)?
  var px1 = Bytes.empty()
  (inout px1).push(1u8)
  (inout e1).add_frame_indexed(px1, 5u16)?
  atomic_write_bytes("{out_1x1}", (inout e1).finish()) else {{ fail "write 1x1" }}

  // 3) LZW 4096-code table reset stress: 200x200 (40,000 pixels) deterministic LCG noise
  let web = gif_palette_web216()
  var es = GifEncoder.new(200u32, 200u32, web, Option.some(255u8), 0u16)?
  var noise = Bytes.empty()
  var state = 0x12345678u32
  var n: USize = 0usize
  while n < 40000usize {{
    state = wrapping_add(wrapping_mul(state, 1664525u32), 1013904223u32)
    (inout noise).push(to_u8((state >> 16u32) % 255u32))
    n += 1usize
  }}
  (inout es).add_frame_indexed(noise, 7u16)?
  atomic_write_bytes("{out_stress}", (inout es).finish()) else {{ fail "write stress" }}

  // 4) Delay clamping / overflow > 65535 on identical frames (40000 * 3 = 120000 cs)
  var eo = GifEncoder.new(8u32, 8u32, p2, Option.some(1u8), 0u16)?
  var solid = Bytes.empty()
  var s: USize = 0usize
  while s < 64usize {{
    (inout solid).push(0u8)
    s += 1usize
  }}
  (inout eo).add_frame_indexed(solid, 40000u16)?
  (inout eo).add_frame_indexed(solid, 40000u16)?
  (inout eo).add_frame_indexed(solid, 40000u16)?
  atomic_write_bytes("{out_overflow}", (inout eo).finish()) else {{ fail "write overflow" }}

  // 5) transparent_idx = Option.none dirty-rect cropping
  var en = GifEncoder.new(24u32, 24u32, web, Option.none, 0u16)?
  var nb0 = Bytes.empty()
  var ni: USize = 0usize
  while ni < 576usize {{
    (inout nb0).push(0u8)
    ni += 1usize
  }}
  (inout en).add_frame_indexed(nb0, 5u16)?
  var nb1 = nb0
  nb1[5usize * 24usize + 7usize] = 180u8
  nb1[6usize * 24usize + 8usize] = 30u8
  (inout en).add_frame_indexed(nb1, 5u16)?
  atomic_write_bytes("{out_notrans}", (inout en).finish()) else {{ fail "write notrans" }}

  // 6) Validation error paths & post-finish rejection
  match GifEncoder.new(0u32, 10u32, web, Option.none, 0u16) {{ .ok(_) {{ fail "w=0" }} .err(_) {{}} }}
  match GifEncoder.new(65536u32, 10u32, web, Option.none, 0u16) {{ .ok(_) {{ fail "w=65536" }} .err(_) {{}} }}
  var bad_pal = Bytes.empty()
  (inout bad_pal).push(0u8); (inout bad_pal).push(0u8); (inout bad_pal).push(0u8)
  (inout bad_pal).push(1u8); (inout bad_pal).push(1u8); (inout bad_pal).push(1u8)
  (inout bad_pal).push(2u8); (inout bad_pal).push(2u8); (inout bad_pal).push(2u8)
  match GifEncoder.new(4u32, 4u32, bad_pal, Option.none, 0u16) {{ .ok(_) {{ fail "3-entry pal" }} .err(_) {{}} }}
  match GifEncoder.new(4u32, 4u32, p2, Option.some(2u8), 0u16) {{ .ok(_) {{ fail "trans oob" }} .err(_) {{}} }}
  var ev = GifEncoder.new(2u32, 2u32, p2, Option.none, 0u16)?
  var oob = Bytes.empty()
  (inout oob).push(0u8); (inout oob).push(0u8); (inout oob).push(0u8); (inout oob).push(2u8)
  match (inout ev).add_frame_indexed(oob, 5u16) {{ .ok(_) {{ fail "idx oob" }} .err(_) {{}} }}
  match (inout ev).add_frame_indexed(px1, 5u16) {{ .ok(_) {{ fail "len mismatch" }} .err(_) {{}} }}
  let _ = (inout ev).finish()
  match (inout ev).add_frame_indexed(oob, 5u16) {{ .ok(_) {{ fail "post-finish" }} .err(_) {{}} }}
  let empty_frames: List[Image] = List.empty()
  match gif_encode_rgba(empty_frames, 5u16, 0u16) {{ .ok(_) {{ fail "empty frames" }} .err(_) {{}} }}
}}
'''
    ok, _, err = compile_and_run(sweat_bin, td, "gif_edges", src, extra_args=["--release", "--forbid-unsafe"])
    check(ok, "edge cases, validation & LZW stress program runs cleanly", err)
    if not ok:
        return

    # Check 2-color GIF
    _, sz2, _, fr2 = decode_gif_frames(out_2col)
    c0, c1 = (10, 20, 30), (240, 250, 120)
    ok2 = (
        sz2 == (32, 32)
        and len(fr2) == 2
        and all(fr2[0][1].getpixel((x, y)) == (c0 if (x + y) % 2 == 0 else c1) for y in range(32) for x in range(32))
        and all(fr2[1][1].getpixel((x, 10)) == c1 for x in range(32))
        and fr2[1][1].getpixel((0, 0)) == c0
    )
    check(ok2, "2-color palette (min_code_size=2) exact pixel-for-pixel roundtrip")

    # Check 1x1 GIF
    _, sz1, loop1, fr1 = decode_gif_frames(out_1x1)
    check(sz1 == (1, 1) and len(fr1) == 1 and loop1 == 1 and fr1[0][1].getpixel((0, 0)) == c1,
          "1x1 single-pixel GIF exact roundtrip")

    # Check 200x200 high-entropy LZW reset stress pixel-for-pixel
    _, szs, _, frs = decode_gif_frames(out_stress)
    # Reconstruct web216 palette & LCG noise in Python
    web_pal = []
    for ri in range(6):
        for gi in range(6):
            for bi in range(6):
                web_pal.append((ri * 51, gi * 51, bi * 51))
    for seg in range(4):
        base = seg * 51
        for j in range(1, 9):
            v = base + (j * 51 + 4) // 9
            web_pal.append((v, v, v))
    for j in range(1, 8):
        v = 204 + (j * 51 + 4) // 8
        web_pal.append((v, v, v))
    web_pal.append((0, 0, 0))

    state = 0x12345678
    noise_exact = szs == (200, 200) and len(frs) == 1
    if noise_exact:
        simg = frs[0][1]
        for idx in range(40000):
            state = (state * 1664525 + 1013904223) & 0xFFFFFFFF
            pidx = (state >> 16) % 255
            x, y = idx % 200, idx // 200
            if simg.getpixel((x, y)) != web_pal[pidx]:
                noise_exact = False
                break
    check(noise_exact, "200x200 high-entropy LZW table-reset stress: 40,000/40,000 exact pixels")

    # Check delay > 65535 overflow merging
    _, szo, _, fro = decode_gif_frames(out_overflow)
    total_ms = sum(d for d, _ in fro)
    check(
        szo == (8, 8)
        and len(fro) == 2
        and total_ms == 1200000
        and fro[0][1].getpixel((0, 0)) == c0
        and fro[1][1].getpixel((0, 0)) == c0,
        f"delay > 65535 cleanly splits & preserves exact total duration (frames={len(fro)}, total_ms={total_ms})",
    )

    # Check Option.none dirty-rect cropping
    _, szn, _, frn = decode_gif_frames(out_notrans)
    check(
        szn == (24, 24)
        and len(frn) == 2
        and frn[1][1].getpixel((7, 5)) == (255, 0, 0)
        and frn[1][1].getpixel((8, 6)) == (0, 255, 0)
        and frn[1][1].getpixel((0, 0)) == (0, 0, 0),
        "transparent_idx=Option.none dirty-rect cropping exact pixels",
    )

    # Leak check via `sweat test --check-leaks --forbid-unsafe`
    leak_src = '''module test_gif_leaks

@forbid(unsafe)

use std.image (Image, rgba, GifEncoder, gif_palette_mono, gif_encode_rgba)
use std.rt (to_u8, to_usize)

test "zero leaks across indexed, rgba, custom palette, and error paths" {
  let pal = gif_palette_mono(255u8, 200u8, 40u8, 63u32)
  var e1 = GifEncoder.new(16u32, 16u32, pal, Option.some(63u8), 0u16) else { panic("e1") }
  var f = Bytes.empty()
  var i: USize = 0usize
  while i < 256usize { (inout f).push(to_u8(i % 63usize)); i += 1usize }
  (inout e1).add_frame_indexed(f, 5u16) else { panic("f0") }
  (inout e1).add_frame_indexed(f, 5u16) else { panic("f1") }
  f[10usize] = 62u8
  (inout e1).add_frame_indexed(f, 5u16) else { panic("f2") }
  let g1 = (inout e1).finish()
  assert g1.len() > 20usize

  var e2 = GifEncoder.new(16u32, 16u32, pal, Option.some(63u8), 1u16) else { panic("e2") }
  let im = Image.new_rgba(16u32, 16u32, rgba(255u8, 180u8, 30u8, 255u8))
  (inout e2).add_frame_rgba(im, 4u16) else { panic("rgba") }
  let g2 = (inout e2).finish()
  assert g2.len() > 20usize

  var list: List[Image] = List.empty()
  (inout list).push(im)
  let g3 = gif_encode_rgba(list, 6u16, 0u16) else { panic("enc") }
  assert g3.len() > 20usize
}
'''
    leak_path = os.path.join(td, "gif_leaks.swt")
    with open(leak_path, "w") as f:
        f.write(leak_src)
    lr = run_cmd([sweat_bin, "test", leak_path, "--check-leaks", "--forbid-unsafe", "--human"])
    check(lr.returncode == 0, "sweat test --check-leaks --forbid-unsafe reports ZERO leaks", lr.stdout + lr.stderr)


def test_multi_target_builds(sweat_bin, td):
    print("\n=== 4. Cross-Target Compilation (x86_64-linux, aarch64-linux, wasm32) ===")
    portable_src = '''module test_gif_portable

@forbid(unsafe)

use std.image (Image, rgba, GifEncoder, gif_palette_mono, gif_encode_rgba)
use std.rt (to_u8, to_usize)

fn main() fails String -> Unit {
  let pal = gif_palette_mono(255u8, 220u8, 40u8, 63u32)
  var enc = GifEncoder.new(8u32, 8u32, pal, Option.some(63u8), 0u16)?
  var idx = Bytes.empty()
  var i: USize = 0usize
  while i < 64usize {
    (inout idx).push(to_u8(i % 63usize))
    i += 1usize
  }
  (inout enc).add_frame_indexed(idx, 5u16)?
  let g1 = (inout enc).finish()
  assert g1.len() > 20usize

  var frames: List[Image] = List.empty()
  (inout frames).push(Image.new_rgba(8u32, 8u32, rgba(255u8, 0u8, 0u8, 255u8)))
  let g2 = gif_encode_rgba(frames, 8u16, 0u16)?
  assert g2.len() > 20usize
}
'''
    src_path = os.path.join(td, "portable_gif.swt")
    with open(src_path, "w") as f:
        f.write(portable_src)

    for target, ext in (("x86_64-linux", "x64"), ("aarch64-linux", "a64"), ("wasm32", "wasm")):
        out_p = os.path.join(td, f"portable.{ext}")
        r = run_cmd([sweat_bin, "build", src_path, "-o", out_p, "--target", target, "--release", "--forbid-unsafe", "--human"])
        check(r.returncode == 0 and os.path.isfile(out_p) and os.path.getsize(out_p) > 0,
              f"compiles cleanly for {target} with @forbid(unsafe)", r.stdout + r.stderr)

    wasm_p = os.path.join(td, "portable.wasm")
    if shutil.which("node") and os.path.isfile(wasm_p):
        nr = run_cmd([
            "node", "-e",
            "const fs=require('fs');const {WASI}=require('wasi');"
            "const b=fs.readFileSync(process.argv[1]);"
            "if(!WebAssembly.validate(b)) process.exit(2);"
            "const w=new WASI({version:'preview1'});"
            "WebAssembly.instantiate(b,w.getImportObject()).then(({instance})=>w.start(instance));",
            wasm_p,
        ])
        check(nr.returncode == 0, "wasm32 GIF encoder validates & executes under Node WASI", nr.stdout + nr.stderr)


def test_sweat_motion_gif(sweat_bin, td):
    print("\n=== 5. packages/sweat-motion Unit Tests & Native Pure-Sweat .gif Export ===")
    tr = run_cmd([sweat_bin, "test", os.path.join(ROOT, "packages/sweat-motion"), "--human"], cwd=ROOT)
    check(tr.returncode == 0, "sweat test packages/sweat-motion passes cleanly", tr.stdout + tr.stderr)

    smotion_bin = os.path.join(td, "smotion")
    br = run_cmd(
        [sweat_bin, "build", os.path.join(ROOT, "apps/smotion"), "--no-cache", "--release", "--link-c", "-o", smotion_bin, "--human"],
        cwd=ROOT,
    )
    check(br.returncode == 0, "apps/smotion builds cleanly with native GIF support", br.stdout + br.stderr)
    if br.returncode != 0:
        return

    for fname, fps, dur, expected_frames, expected_ms in (
        ("cpu_native.gif", "10", "0.4", 4, 100),
        ("CPU_UPPER.GIF", "20", "0.3", 6, 50),
    ):
        gif_out = os.path.join(td, fname)
        # Empty PATH proves ffmpeg is NOT spawned!
        rr = run_cmd(
            [
                smotion_bin, "render", "--backend", "cpu",
                "--width", "64", "--height", "36",
                "--fps", fps, "--duration", dur,
                "--no-audio", "--out", gif_out,
            ],
            cwd=ROOT,
            env={"HOME": os.environ.get("HOME", td), "PATH": ""},
            timeout=60,
        )
        check(rr.returncode == 0 and os.path.isfile(gif_out),
              f"smotion native CPU export -> {fname} without ffmpeg (empty PATH)", rr.stdout + rr.stderr)
        if rr.returncode == 0 and os.path.isfile(gif_out):
            raw, size, loop, frames = decode_gif_frames(gif_out)
            non_black = any(frames[0][1].getpixel((x, y)) != (0, 0, 0) for y in range(36) for x in range(64))
            durs_ok = all(d == expected_ms for d, _ in frames)
            check(
                raw[:6] == b"GIF89a"
                and raw[-1] == 0x3B
                and size == (64, 36)
                and len(frames) == expected_frames
                and loop == 0
                and durs_ok
                and non_black,
                f"smotion {fname} valid GIF89a: {size}, {len(frames)} frames, {expected_ms}ms/frame, loop={loop}",
            )


def test_temporal_deadband(sweat_bin, td):
    print("\n=== 6. Temporal Deadband & Exact Final Frame Flush ===")
    src_path = os.path.join(td, "deadband.swt")
    bin_path = os.path.join(td, "deadband_bin")
    exact_gif = os.path.join(td, "db_exact.gif")
    db1_gif = os.path.join(td, "db_1.gif")
    web_gif = os.path.join(td, "db_web.gif")
    with open(src_path, "w") as f:
        f.write(r'''
@forbid(unsafe)
module main

use std.fs (atomic_write_bytes)
use std.image (GifEncoder, gif_palette_mono, gif_palette_web216)

fn run_mono(path: String, deadband: U32) io fails String -> Unit {
  let pal = gif_palette_mono(255u8, 220u8, 40u8, 63u32)
  var enc = GifEncoder.new(8u32, 4u32, pal, Option.some(63u8), 0u16)?
  if deadband > 0u32 {
    (inout enc).set_temporal_deadband(deadband)
  }
  /* Frame 0: all 0 */
  var f0 = Bytes.filled(32usize, 0u8)
  (inout enc).add_frame_indexed(f0, 10u16)?
  /* Frame 1: pixel 0 rises by 1 (suppressed under db=1), pixel 1 rises by 10 (emitted) */
  var f1 = Bytes.filled(32usize, 0u8)
  f1[0usize] = 1u8
  f1[1usize] = 10u8
  (inout enc).add_frame_indexed(f1, 10u16)?
  /* Frame 2: pixel 0 rises to 2 (|2 - 0| > 1 -> emitted, proves zero drift!) */
  var f2 = Bytes.filled(32usize, 0u8)
  f2[0usize] = 2u8
  f2[1usize] = 10u8
  (inout enc).add_frame_indexed(f2, 10u16)?
  /* Frame 3 (final): pixel 0 rises to 3 (|3 - 2| == 1, MUST still flush exact via finish()!) */
  var f3 = Bytes.filled(32usize, 0u8)
  f3[0usize] = 3u8
  f3[1usize] = 10u8
  (inout enc).add_frame_indexed(f3, 10u16)?
  match atomic_write_bytes(path, (inout enc).finish()) {
    .ok(_) {}
    .err(_) { fail "write failed" }
  }
}

fn run_web216(path: String) io fails String -> Unit {
  let pal = gif_palette_web216()
  var enc = GifEncoder.new(4u32, 2u32, pal, Option.some(255u8), 0u16)?
  (inout enc).set_temporal_deadband(1u32)
  /* In web216, indices 5=(0,0,255) and 6=(0,51,0) are adjacent in index but far apart in RGB! */
  var f0 = Bytes.filled(8usize, 5u8)
  (inout enc).add_frame_indexed(f0, 10u16)?
  var f1 = Bytes.filled(8usize, 5u8)
  f1[0usize] = 6u8
  (inout enc).add_frame_indexed(f1, 10u16)?
  var f2 = Bytes.filled(8usize, 5u8)
  f2[0usize] = 6u8
  f2[1usize] = 6u8
  (inout enc).add_frame_indexed(f2, 10u16)?
  match atomic_write_bytes(path, (inout enc).finish()) {
    .ok(_) {}
    .err(_) { fail "write failed" }
  }
}

fn main() io -> Unit {
  let p_exact = "''' + exact_gif + r'''"
  let p_db1 = "''' + db1_gif + r'''"
  let p_web = "''' + web_gif + r'''"
  match run_mono(p_exact, 0u32) { .ok(_) {} .err(e) { print("err exact: {e}") } }
  match run_mono(p_db1, 1u32) { .ok(_) {} .err(e) { print("err db1: {e}") } }
  match run_web216(p_web) { .ok(_) {} .err(e) { print("err web: {e}") } }
}
''')
    br = run_cmd([sweat_bin, "build", src_path, "--release", "--forbid-unsafe", "-o", bin_path])
    check(br.returncode == 0, "temporal deadband test compiles cleanly", br.stderr)
    if br.returncode != 0:
        return
    rr = run_cmd([bin_path])
    check(rr.returncode == 0 and rr.stdout.strip() == "", "temporal deadband test runs cleanly", rr.stdout + rr.stderr)
    if rr.returncode != 0:
        return

    _, _, _, ex_frames = decode_gif_frames(exact_gif)
    _, _, _, db_frames = decode_gif_frames(db1_gif)
    _, _, _, wb_frames = decode_gif_frames(web_gif)
    check(len(ex_frames) == 4 and len(db_frames) == 4, "exact and deadband=1 both preserve 4 frame timings")
    # Frame 1 pixel 0 must stay at 0 under deadband=1 while exact moves to 1; pixel 1 matches both
    check(
        db_frames[1][1].getpixel((0, 0)) == db_frames[0][1].getpixel((0, 0))
        and db_frames[1][1].getpixel((0, 0)) != ex_frames[1][1].getpixel((0, 0))
        and db_frames[1][1].getpixel((1, 0)) == ex_frames[1][1].getpixel((1, 0)),
        "deadband=1 suppresses 1-step change on intermediate frame while emitting larger change",
    )
    # Frame 2 pixel 0 rises to 2 (|2-0| > 1): MUST match exact (no cumulative drift!)
    check(
        db_frames[2][1].getpixel((0, 0)) == ex_frames[2][1].getpixel((0, 0)),
        "deadband=1 emits cumulative 2-step change on frame 2 (zero drift)",
    )
    # Frame 3 (final) pixel 0 rises to 3 (|3-2| == 1): finish() MUST flush bit-exact!
    check(
        db_frames[3][1].getpixel((0, 0)) == ex_frames[3][1].getpixel((0, 0))
        and db_frames[3][1].tobytes() == ex_frames[3][1].tobytes(),
        "finish() flushes final frame bit-exact despite 1-step delta",
    )
    # Non-monotonic web216 palette: index 5 vs index 6 differ massively in RGB, must NOT be suppressed!
    check(
        wb_frames[1][1].getpixel((0, 0)) != wb_frames[0][1].getpixel((0, 0)),
        "deadband=1 on non-monotonic web216 does NOT suppress unrelated adjacent indices",
    )


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", default="./build/sweat-stage2")
    args = ap.parse_args()
    sweat_bin = os.path.abspath(args.compiler)
    if not os.path.isfile(sweat_bin):
        print(f"Compiler binary not found: {sweat_bin}", file=sys.stderr)
        sys.exit(2)

    with tempfile.TemporaryDirectory(prefix="sweat_gif_test_") as td:
        test_indexed_mono_and_dirty_rect(sweat_bin, td)
        test_rgba_web216_and_dithering(sweat_bin, td)
        test_edge_cases_lzw_stress_and_leaks(sweat_bin, td)
        test_multi_target_builds(sweat_bin, td)
        test_sweat_motion_gif(sweat_bin, td)
        test_temporal_deadband(sweat_bin, td)

    print(f"\nSummary: {PASS} passed, {FAIL} failed")
    sys.exit(0 if FAIL == 0 else 1)


if __name__ == "__main__":
    main()
