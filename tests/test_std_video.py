#!/usr/bin/env python3
"""Comprehensive tests for std.video and std.simd YUV/RGB kernels.

Covers:
  1. Pure --max-allocs 0 gate (--forbid-unsafe --check-leaks):
     - Rational timebase arithmetic (fps_24/30/60, ntsc_2997, timebase_ms/90k, to_ns, from_ns, rescale)
     - MediaClock (monotonic & audio-master PresentNow/WaitNs/DropLate, pause, resume, seek, set_rate)
  2. std.simd bulk fixed-point YUV/RGB kernels (BT.601 & BT.709, Limited & Full, stride-padded):
     - yuv420p_to_rgba_into, rgba_to_yuv420p_into
     - nv12_to_rgba_into, rgba_to_nv12_into
     - rgb24_to_rgba_into, rgba_to_rgb24_into
  3. VideoFrame, FrameView, Image bridge & FramePool steady-state 0-alloc proof:
     - Single-alloc 64B-stride-aligned layout for all 8 PixelFormats
     - crop_view valid + odd 4:2:0 coordinate rejection + OOB rejection
     - to_image_into / from_image_into roundtrip
     - Steady-state 0-alloc proof (alloc_scope_begin + heap_alloc_count == 0) across 40 cycles of:
       FramePool.acquire -> convert_into (RGBA/YUV420p/NV12/Bgra8/Rgb24/Gray8) ->
       scale_nearest_into -> scale_bilinear_into -> letterbox_into ->
       overlay_rgba_into (on RGBA, YUV420p, NV12) -> FramePool.release
  4. Streaming bounded container roundtrips + malformed input rejection:
     - Y4M (Y4mWriter -> Y4mReader.read_frame_into with 0-alloc steady state)
     - IVF (IvfWriter -> IvfReader.read_packet_into)
     - Fragmented MP4 (FragmentedMp4Muxer init_segment + write_fragment -> Mp4Demuxer)
     - WebM / EBML (WebmMuxer -> WebmDemuxer)
     - MJPEG (MjpegWriter -> MjpegReader)
  5. Lock-free A/V rings:
     - VideoRing (Block & DropOldest eviction recycling frames back to FramePool)
     - AudioPacketRing (FIFO order & bounded capacity)
"""
import argparse
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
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
            print(f"         {detail[:1200]}")


def run_cmd(cmd, timeout=120):
    return subprocess.run(
        [str(x) for x in cmd],
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", default=str(ROOT / "build" / "sweat-stage2"))
    args = ap.parse_args()
    compiler = Path(args.compiler).resolve()
    assert compiler.exists(), f"compiler not found: {compiler}"
    print(f"Testing std.video + std.simd YUV kernels with: {compiler}")

    with tempfile.TemporaryDirectory(prefix="sweat_std_video_") as tmp:
        td = Path(tmp)
        y4m_file = td / "clip.y4m"
        mp4_file = td / "clip.mp4"
        webm_file = td / "clip.webm"

        src = f'''@forbid(unsafe)
module test_video_suite

use std.video (
  VideoError, PixelFormat, ColorMatrix, ColorRange, Rational, PlaneDesc,
  FrameView, VideoFrame, FramePool, Packet,
  convert_into, scale_nearest_into, scale_bilinear_into, letterbox_into, overlay_rgba_into,
  Y4mHeader, Y4mReader, Y4mWriter,
  IvfHeader, IvfReader, IvfWriter,
  Mp4TrackInfo, FragmentedMp4Muxer, Mp4Demuxer,
  WebmTrackInfo, WebmMuxer, WebmDemuxer,
  MjpegWriter, MjpegReader,
  SyncDecision, MediaClock, VideoRingPolicy, VideoRing, AudioPacket, AudioPacketRing
)
use std.simd (
  yuv420p_to_rgba_into, nv12_to_rgba_into,
  rgba_to_yuv420p_into, rgba_to_nv12_into,
  rgb24_to_rgba_into, rgba_to_rgb24_into
)
use std.image (Image, rgba)
use std.fs (atomic_write_bytes)
use std.rt (zeroed_bytes, to_u8, to_u32, to_i32, to_int, to_usize, heap_alloc_count, alloc_scope_begin, alloc_scope_end, alloc_scope_allocs)

fn abs_diff_u8(a: U8, b: U8) -> Int {{
  let d = to_int(a) - to_int(b)
  if d < 0 {{ 0 - d }} else {{ d }}
}}

test "zero_alloc_rational_and_media_clock" {{
  let r30 = Rational.fps_30()
  let tb90 = Rational.timebase_90k()
  let tbms = Rational.timebase_ms()
  assert r30.num == 30 && r30.den == 1
  assert Rational.fps_24().num == 24
  assert Rational.fps_60().num == 60
  assert Rational.ntsc_2997().den == 1001
  assert tbms.to_ns(1000) == 1000000000
  assert tb90.to_ns(90000) == 1000000000
  assert tb90.from_ns(1000000000) == 90000
  assert tb90.rescale(90000, tbms) == 1000
  // Regression: Rational.from_ns preserves remainder across seconds (1001/30000 @ 1.001s == 30)
  let r_ntsc = Rational.new(1001, 30000) else panic("ntsc")
  assert r_ntsc.from_ns(1001000000) == 30
  assert Rational.new(1, 0).is_err()

  // Monotonic clock: PresentNow, WaitNs, DropLate, pause, resume, seek, set_rate
  var clk = MediaClock.new_monotonic(1000000000u64)
  // At t=1.0s + 100ms, media clock = 100ms
  assert clk.clock_ns(1100000000u64) == 100000000
  match clk.sync(100, tbms, 1100000000u64) {{
    .PresentNow {{}}
    _ {{ panic("expected PresentNow") }}
  }}
  match clk.sync(250, tbms, 1100000000u64) {{
    .WaitNs(ns) {{ assert ns == 150000000u64 }}
    _ {{ panic("expected WaitNs") }}
  }}
  match clk.sync(10, tbms, 1100000000u64) {{
    .DropLate(late_ns) {{ assert late_ns >= 80000000 }}
    _ {{ panic("expected DropLate") }}
  }}
  // Pause freezes clock
  (inout clk).pause(1100000000u64)
  assert clk.clock_ns(1500000000u64) == 100000000
  (inout clk).resume(1500000000u64)
  assert clk.clock_ns(1600000000u64) == 200000000
  // Seek jumps media position
  (inout clk).seek(500000000, 1600000000u64)
  assert clk.clock_ns(1600000000u64) == 500000000
  // 2x speed
  (inout clk).set_rate(2.0, 1600000000u64)
  assert clk.clock_ns(1700000000u64) == 700000000

  // Audio-master clock
  var aclk = MediaClock.new_audio_master(2000000000u64)
  (inout aclk).update_audio_pts(400000000, 2100000000u64)
  assert aclk.clock_ns(2150000000u64) == 450000000
}}

test "simd_yuv420p_nv12_rgb24_kernels_bt601_bt709" {{
  let w: U32 = 16u32
  let h: U32 = 12u32
  let rgba_stride: USize = 64usize
  let y_stride: USize = 64usize
  let uv_stride: USize = 64usize
  let rgb_stride: USize = 64usize

  var src_rgba = zeroed_bytes(rgba_stride * to_usize(h))
  var y_row: USize = 0usize
  while y_row < to_usize(h) {{
    var x: USize = 0usize
    while x < to_usize(w) {{
      // Uniform 2x2 blocks so chroma subsampling roundtrip is tight
      let bx = x >> 1usize
      let by = y_row >> 1usize
      let r = to_u8(((bx * 31usize + by * 17usize + 20usize) % 216usize) + 20usize)
      let g = to_u8(((bx * 19usize + by * 41usize + 30usize) % 216usize) + 20usize)
      let b = to_u8(((bx * 43usize + by * 13usize + 40usize) % 216usize) + 20usize)
      let o = y_row * rgba_stride + x * 4usize
      src_rgba[o] = r
      src_rgba[o + 1usize] = g
      src_rgba[o + 2usize] = b
      src_rgba[o + 3usize] = 255u8
      x += 1usize
    }}
    y_row += 1usize
  }}

  var yuv_buf = zeroed_bytes(y_stride * to_usize(h) + uv_stride * (to_usize(h) >> 1usize) * 2usize)
  var nv12_buf = zeroed_bytes(y_stride * to_usize(h) + uv_stride * (to_usize(h) >> 1usize))
  var out_rgba = zeroed_bytes(rgba_stride * to_usize(h))
  var rgb_buf = zeroed_bytes(rgb_stride * to_usize(h))

  let y_off: USize = 0usize
  let u_off: USize = y_stride * to_usize(h)
  let v_off: USize = u_off + uv_stride * (to_usize(h) >> 1usize)

  // Test all 4 (bt709 x full_range) matrix/range combinations for YUV420p and NV12
  for mode in 0..4 {{
    let bt709 = (mode & 1) != 0
    let full = (mode & 2) != 0

    let n1 = rgba_to_yuv420p_into(src_rgba, 0usize, rgba_stride, w, h, bt709, full, inout yuv_buf, y_off, y_stride, u_off, uv_stride, v_off, uv_stride)
    assert n1 == to_usize(w) * to_usize(h)
    let n2 = yuv420p_to_rgba_into(yuv_buf, y_off, y_stride, yuv_buf, u_off, uv_stride, yuv_buf, v_off, uv_stride, w, h, bt709, full, inout out_rgba, 0usize, rgba_stride)
    assert n2 == to_usize(w) * to_usize(h)

    var r_i: USize = 0usize
    while r_i < to_usize(h) {{
      var c_i: USize = 0usize
      while c_i < to_usize(w) {{
        let o = r_i * rgba_stride + c_i * 4usize
        assert abs_diff_u8(src_rgba[o], out_rgba[o]) <= 4
        assert abs_diff_u8(src_rgba[o + 1usize], out_rgba[o + 1usize]) <= 4
        assert abs_diff_u8(src_rgba[o + 2usize], out_rgba[o + 2usize]) <= 4
        assert out_rgba[o + 3usize] == 255u8
        c_i += 1usize
      }}
      r_i += 1usize
    }}

    let n3 = rgba_to_nv12_into(src_rgba, 0usize, rgba_stride, w, h, bt709, full, inout nv12_buf, y_off, y_stride, u_off, uv_stride)
    assert n3 == to_usize(w) * to_usize(h)
    let n4 = nv12_to_rgba_into(nv12_buf, y_off, y_stride, nv12_buf, u_off, uv_stride, w, h, bt709, full, inout out_rgba, 0usize, rgba_stride)
    assert n4 == to_usize(w) * to_usize(h)

    r_i = 0usize
    while r_i < to_usize(h) {{
      var c_i: USize = 0usize
      while c_i < to_usize(w) {{
        let o = r_i * rgba_stride + c_i * 4usize
        assert abs_diff_u8(src_rgba[o], out_rgba[o]) <= 4
        assert abs_diff_u8(src_rgba[o + 1usize], out_rgba[o + 1usize]) <= 4
        assert abs_diff_u8(src_rgba[o + 2usize], out_rgba[o + 2usize]) <= 4
        assert out_rgba[o + 3usize] == 255u8
        c_i += 1usize
      }}
      r_i += 1usize
    }}
  }}

  // Regression: overflow-safe huge stride returns 0usize (never panics)
  assert yuv420p_to_rgba_into(yuv_buf, 0usize, 0x4000000000000000usize, yuv_buf, u_off, uv_stride, yuv_buf, v_off, uv_stride, w, h, true, false, inout out_rgba, 0usize, rgba_stride) == 0usize
  assert nv12_to_rgba_into(nv12_buf, 0usize, 0x4000000000000000usize, nv12_buf, u_off, uv_stride, w, h, true, false, inout out_rgba, 0usize, rgba_stride) == 0usize
  assert rgba_to_yuv420p_into(src_rgba, 0usize, 0x4000000000000000usize, w, h, true, false, inout yuv_buf, y_off, y_stride, u_off, uv_stride, v_off, uv_stride) == 0usize
  assert rgba_to_nv12_into(src_rgba, 0usize, 0x4000000000000000usize, w, h, true, false, inout nv12_buf, y_off, y_stride, u_off, uv_stride) == 0usize
  assert rgb24_to_rgba_into(rgb_buf, 0usize, 0x4000000000000000usize, w, h, inout out_rgba, 0usize, rgba_stride) == 0usize
  assert rgba_to_rgb24_into(src_rgba, 0usize, 0x4000000000000000usize, w, h, inout rgb_buf, 0usize, rgb_stride) == 0usize

  // RGB24 <-> RGBA8 exact lossless roundtrip
  let nr1 = rgba_to_rgb24_into(src_rgba, 0usize, rgba_stride, w, h, inout rgb_buf, 0usize, rgb_stride)
  assert nr1 == to_usize(w) * to_usize(h)
  let nr2 = rgb24_to_rgba_into(rgb_buf, 0usize, rgb_stride, w, h, inout out_rgba, 0usize, rgba_stride)
  assert nr2 == to_usize(w) * to_usize(h)
  var yy: USize = 0usize
  while yy < to_usize(h) {{
    var xx: USize = 0usize
    while xx < to_usize(w) {{
      let o = yy * rgba_stride + xx * 4usize
      assert out_rgba[o] == src_rgba[o] && out_rgba[o + 1usize] == src_rgba[o + 1usize] && out_rgba[o + 2usize] == src_rgba[o + 2usize] && out_rgba[o + 3usize] == 255u8
      xx += 1usize
    }}
    yy += 1usize
  }}
}}

test "video_frame_layouts_crop_view_image_bridge_and_steady_state_zero_alloc" {{
  // Verify 64-byte stride alignment across all 8 pixel formats
  let fmts: List[PixelFormat] = [
    PixelFormat.Rgba8, PixelFormat.Bgra8, PixelFormat.Rgb24, PixelFormat.Yuv420p,
    PixelFormat.Nv12, PixelFormat.Yuv422p, PixelFormat.Yuyv422, PixelFormat.Gray8
  ]
  var fi: USize = 0usize
  while fi < fmts.len() {{
    let f = VideoFrame.alloc(32u32, 24u32, fmts[fi]) else panic("alloc format")
    assert f.width == 32u32 && f.height == 24u32 && f.byte_size() > 0usize
    assert f.planes[0usize].stride % 64usize == 0usize
    fi += 1usize
  }}

  // crop_view valid & 4:2:0 odd-coord rejection
  let fyuv = VideoFrame.alloc(32u32, 24u32, PixelFormat.Yuv420p) else panic("fyuv")
  let cv_ok = fyuv.crop_view(4u32, 4u32, 16u32, 12u32) else panic("cv_ok")
  assert cv_ok.width == 16u32 && cv_ok.height == 12u32
  assert fyuv.crop_view(3u32, 4u32, 16u32, 12u32).is_err()
  assert fyuv.crop_view(4u32, 5u32, 16u32, 12u32).is_err()
  assert fyuv.crop_view(24u32, 4u32, 16u32, 12u32).is_err()

  // Image bridge roundtrip
  var img_src = Image.new(16u32, 12u32)
  for py in 0u32..12u32 {{
    for px in 0u32..16u32 {{
      (inout img_src).set_pixel(px, py, rgba(to_u8(px * 15u32), to_u8(py * 20u32), 120u8, 255u8))
    }}
  }}
  var f_from_img = VideoFrame.alloc(16u32, 12u32, PixelFormat.Rgba8) else panic("f_from_img")
  VideoFrame.from_image_into(img_src, inout f_from_img) else panic("from_image_into")
  var img_back = Image.new(16u32, 12u32)
  f_from_img.to_image_into(inout img_back) else panic("to_image_into")
  assert img_back.pixels.len() == img_src.pixels.len()
  for pi in 0usize..img_src.pixels.len() {{
    assert img_back.pixels[pi] == img_src.pixels[pi]
  }}

  // Semi-transparent 8x6 overlay badge
  var badge = Image.new(8u32, 6u32)
  for by in 0u32..6u32 {{
    for bx in 0u32..8u32 {{
      (inout badge).set_pixel(bx, by, rgba(255u8, 64u8, 32u8, 128u8))
    }}
  }}

  // Steady-state 0-alloc pipeline proof using FramePool!
  var pool_rgba = FramePool.new(4usize, 32u32, 24u32, PixelFormat.Rgba8) else panic("pool_rgba")
  var pool_yuv = FramePool.new(2usize, 32u32, 24u32, PixelFormat.Yuv420p) else panic("pool_yuv")
  var pool_nv12 = FramePool.new(2usize, 32u32, 24u32, PixelFormat.Nv12) else panic("pool_nv12")
  var dst_scaled = VideoFrame.alloc(16u32, 12u32, PixelFormat.Rgba8) else panic("dst_scaled")
  var dst_letter = VideoFrame.alloc(40u32, 40u32, PixelFormat.Rgba8) else panic("dst_letter")
  var dst_bgra = VideoFrame.alloc(32u32, 24u32, PixelFormat.Bgra8) else panic("dst_bgra")
  var dst_gray = VideoFrame.alloc(32u32, 24u32, PixelFormat.Gray8) else panic("dst_gray")

  // Seed one RGBA frame with deterministic colors (scoped so local ref drops before steady state)
  if true {{
    var seed_f = (inout pool_rgba).acquire() else panic("seed acquire")
    let st = seed_f.planes[0usize].stride
    for y in 0usize..24usize {{
      for x in 0usize..32usize {{
        let o = y * st + x * 4usize
        seed_f.data[o] = to_u8((x * 7usize + 20usize) % 220usize)
        seed_f.data[o + 1usize] = to_u8((y * 9usize + 30usize) % 220usize)
        seed_f.data[o + 2usize] = 100u8
        seed_f.data[o + 3usize] = 255u8
      }}
    }}
    assert (inout pool_rgba).release(seed_f)
  }}

  let scoped = alloc_scope_begin(0u64, 0u64)
  let before = heap_alloc_count()
  for _ in 0..40 {{
    var f_rgba = (inout pool_rgba).acquire() else panic("acq rgba")
    var f_yuv = (inout pool_yuv).acquire() else panic("acq yuv")
    var f_nv12 = (inout pool_nv12).acquire() else panic("acq nv12")
    var f_out = (inout pool_rgba).acquire() else panic("acq out")

    convert_into(f_rgba, inout f_yuv) else panic("rgba->yuv420p")
    convert_into(f_yuv, inout f_nv12) else panic("yuv420p->nv12")
    convert_into(f_nv12, inout f_out) else panic("nv12->rgba")
    convert_into(f_out, inout dst_bgra) else panic("rgba->bgra")
    convert_into(f_out, inout dst_gray) else panic("rgba->gray")

    scale_nearest_into(f_out, inout dst_scaled) else panic("scale_nearest")
    scale_bilinear_into(f_out, inout dst_scaled) else panic("scale_bilinear")
    letterbox_into(f_out, inout dst_letter, 0x102030ffu32) else panic("letterbox")

    overlay_rgba_into(inout f_out, badge, 4i32, 4i32, 200u8)
    overlay_rgba_into(inout f_yuv, badge, 4i32, 4i32, 200u8)
    overlay_rgba_into(inout f_nv12, badge, 4i32, 4i32, 200u8)

    assert (inout pool_rgba).release(f_rgba)
    assert (inout pool_rgba).release(f_out)
    assert (inout pool_yuv).release(f_yuv)
    assert (inout pool_nv12).release(f_nv12)
  }}
  let delta = heap_alloc_count() - before
  if scoped == 1u64 {{
    let bytes = alloc_scope_end()
    assert bytes == 0u64 && alloc_scope_allocs() == 0u64
  }}
  assert delta == 0u64
  assert pool_rgba.available() == 4usize && pool_rgba.capacity() == 4usize

  // Regression: mutated VideoFrame plane stride/offset fails safely (no SIGSEGV under @forbid(unsafe))
  var bad_dst = VideoFrame.alloc(16u32, 16u32, PixelFormat.Rgba8) else panic("bad_dst")
  let ok_src = VideoFrame.alloc(16u32, 16u32, PixelFormat.Rgba8) else panic("ok_src")
  bad_dst.planes[0usize].stride = 0x10000000usize
  assert convert_into(ok_src, inout bad_dst).is_err()
  assert scale_nearest_into(ok_src, inout bad_dst).is_err()
  assert scale_bilinear_into(ok_src, inout bad_dst).is_err()
  assert letterbox_into(ok_src, inout bad_dst, 0xffu32).is_err()
  assert bad_dst.crop_view(0u32, 0u32, 8u32, 8u32).is_err()
  overlay_rgba_into(inout bad_dst, badge, 0i32, 0i32, 255u8)

  // Regression: letterbox_into on 1x10 Rgba8 (no underflow panic)
  let tiny_src = VideoFrame.alloc(1u32, 10u32, PixelFormat.Rgba8) else panic("tiny_src")
  var tiny_dst = VideoFrame.alloc(1u32, 10u32, PixelFormat.Rgba8) else panic("tiny_dst")
  letterbox_into(tiny_src, inout tiny_dst, 0x000000ffu32) else panic("tiny letterbox")

  // Regression: overlay_rgba_into supports Bgra8 properly (R & B swapped)
  var bgra_ov = VideoFrame.alloc(16u32, 16u32, PixelFormat.Bgra8) else panic("bgra_ov")
  var solid_red = Image.new(4u32, 4u32)
  for ry in 0u32..4u32 {{
    for rx in 0u32..4u32 {{
      (inout solid_red).set_pixel(rx, ry, rgba(240u8, 10u8, 20u8, 255u8))
    }}
  }}
  overlay_rgba_into(inout bgra_ov, solid_red, 0i32, 0i32, 255u8)
  assert bgra_ov.data[0usize] == 20u8 && bgra_ov.data[1usize] == 10u8 && bgra_ov.data[2usize] == 240u8 && bgra_ov.data[3usize] == 255u8
}}

test "video_containers_y4m_ivf_mp4_webm_mjpeg_roundtrips" {{
  // 1. Y4M roundtrip + steady-state 0-alloc read_frame_into!
  var yf0 = VideoFrame.alloc(16u32, 12u32, PixelFormat.Yuv420p) else panic("yf0")
  var yf1 = VideoFrame.alloc(16u32, 12u32, PixelFormat.Yuv420p) else panic("yf1")
  let yst = yf0.planes[0usize].stride
  for r in 0usize..12usize {{
    for c in 0usize..16usize {{
      yf0.data[r * yst + c] = to_u8(30usize + r * 4usize + c)
      yf1.data[r * yst + c] = to_u8(120usize + r * 3usize + c)
    }}
  }}
  var yw = Y4mWriter.create("{y4m_file}", 16u32, 12u32, Rational.fps_30(), PixelFormat.Yuv420p) else panic("yw")
  (inout yw).write_frame(yf0) else panic("yw0")
  (inout yw).write_frame(yf1) else panic("yw1")
  let y4m_bytes = yw.finish() else panic("yw finish")
  assert y4m_bytes.len() > 20usize

  var yr = Y4mReader.open("{y4m_file}") else panic("yr open")
  assert yr.header.width == 16u32 && yr.header.height == 12u32 && yr.header.fps.num == 30
  var ydst = VideoFrame.alloc(16u32, 12u32, PixelFormat.Yuv420p) else panic("ydst")
  let sc_y = alloc_scope_begin(0u64, 0u64)
  let b_y = heap_alloc_count()
  let got0 = (inout yr).read_frame_into(inout ydst) else panic("yr0")
  assert got0 && ydst.data[0usize] == 30u8
  let got1 = (inout yr).read_frame_into(inout ydst) else panic("yr1")
  assert got1 && ydst.data[0usize] == 120u8
  let got2 = (inout yr).read_frame_into(inout ydst) else panic("yr2")
  assert !got2
  let d_y = heap_alloc_count() - b_y
  if sc_y == 1u64 {{
    let _ = alloc_scope_end()
    assert alloc_scope_allocs() == 0u64
  }}
  assert d_y == 0u64
  assert Y4mReader.from_bytes("NOT_Y4M".as_bytes()).is_err()

  // 2. IVF roundtrip + malformed magic rejection
  var iw = IvfWriter.new("VP90", 320u32, 240u32, Rational.fps_30()) else panic("iw")
  let p0 = Packet.new(0, true, "keyframe-payload-0".as_bytes())
  let p1 = Packet.new(1, false, "inter-payload-1".as_bytes())
  (inout iw).write_packet(p0)
  (inout iw).write_packet(p1)
  let ivf_bytes = (inout iw).finish()
  var ir = IvfReader.from_bytes(ivf_bytes) else panic("ir")
  assert ir.header.fourcc == "VP90" && ir.header.width == 320u32 && ir.header.height == 240u32 && ir.header.frame_count == 2u32
  var rpkt = Packet.empty()
  assert ((inout ir).read_packet_into(inout rpkt) else panic("ir0"))
  assert rpkt.pts == 0 && String.from_bytes(rpkt.data) == "keyframe-payload-0"
  assert ((inout ir).read_packet_into(inout rpkt) else panic("ir1"))
  assert rpkt.pts == 1 && String.from_bytes(rpkt.data) == "inter-payload-1"
  assert !((inout ir).read_packet_into(inout rpkt) else panic("ir2"))
  assert IvfReader.from_bytes("BAD!".as_bytes()).is_err()

  // 3. Fragmented MP4 mux -> Mp4Demuxer roundtrip + malformed box rejection
  var mp4m = FragmentedMp4Muxer.new("avc1", 640u32, 360u32, 90000u32, 3000u32) else panic("mp4m")
  let init_seg = mp4m.init_segment()
  let frag1 = (inout mp4m).write_fragment([
    Packet.new(0, true, "mp4-nalu-0".as_bytes()),
    Packet.new(3000, false, "mp4-nalu-1".as_bytes())
  ]) else panic("frag1")
  let frag2 = (inout mp4m).write_fragment([
    Packet.new(6000, true, "mp4-nalu-2".as_bytes())
  ]) else panic("frag2")
  var full_mp4 = Bytes.with_capacity(init_seg.len() + frag1.len() + frag2.len())
  var bi: USize = 0usize
  while bi < init_seg.len() {{ (inout full_mp4).push(init_seg[bi]); bi += 1usize }}
  bi = 0usize
  while bi < frag1.len() {{ (inout full_mp4).push(frag1[bi]); bi += 1usize }}
  bi = 0usize
  while bi < frag2.len() {{ (inout full_mp4).push(frag2[bi]); bi += 1usize }}
  atomic_write_bytes("{mp4_file}", full_mp4) else panic("write mp4")

  let mp4d = Mp4Demuxer.open("{mp4_file}") else panic("mp4d")
  assert mp4d.track.codec == "avc1" && mp4d.track.width == 640u32 && mp4d.track.height == 360u32
  assert mp4d.sample_count() == 3usize
  assert (mp4d.read_sample_into(0usize, inout rpkt) else panic("s0")) && rpkt.keyframe && String.from_bytes(rpkt.data) == "mp4-nalu-0"
  assert (mp4d.read_sample_into(1usize, inout rpkt) else panic("s1")) && !rpkt.keyframe && String.from_bytes(rpkt.data) == "mp4-nalu-1"
  assert (mp4d.read_sample_into(2usize, inout rpkt) else panic("s2")) && rpkt.keyframe && String.from_bytes(rpkt.data) == "mp4-nalu-2"
  assert !(mp4d.read_sample_into(3usize, inout rpkt) else panic("s3"))
  // Truncated/malformed MP4 box rejected
  var bad_mp4: Bytes = Bytes.empty()
  (inout bad_mp4).push(0u8); (inout bad_mp4).push(0u8); (inout bad_mp4).push(0u8); (inout bad_mp4).push(2u8)
  (inout bad_mp4).extend("ftyp")
  assert Mp4Demuxer.from_bytes(bad_mp4).is_err()

  // Regression: 48-byte MP4 trun zero-entry OOM bomb (flags=0, scnt=0xFFFFFFFF) & truncated flags=0x000004 rejected cleanly!
  // ftyp (12B) + moof (36B: traf (28B: trun (20B: size=20, 'trun', ver+flags, scnt)))
  for bad_flags in [0u8, 4u8] {{
    var bomb: Bytes = Bytes.empty()
    // ftyp box: 12 bytes
    (inout bomb).push(0u8); (inout bomb).push(0u8); (inout bomb).push(0u8); (inout bomb).push(12u8)
    (inout bomb).extend("ftypiso5")
    // moof box: 36 bytes
    (inout bomb).push(0u8); (inout bomb).push(0u8); (inout bomb).push(0u8); (inout bomb).push(36u8)
    (inout bomb).extend("moof")
    // traf box: 28 bytes
    (inout bomb).push(0u8); (inout bomb).push(0u8); (inout bomb).push(0u8); (inout bomb).push(28u8)
    (inout bomb).extend("traf")
    // trun box: 16 bytes (header 8 + ver/flags 4 + scnt 4, leaving 0 bytes for optional fields!)
    (inout bomb).push(0u8); (inout bomb).push(0u8); (inout bomb).push(0u8); (inout bomb).push(16u8)
    (inout bomb).extend("trun")
    (inout bomb).push(0u8); (inout bomb).push(0u8); (inout bomb).push(0u8); (inout bomb).push(bad_flags)
    (inout bomb).push(0xffu8); (inout bomb).push(0xffu8); (inout bomb).push(0xffu8); (inout bomb).push(0xffu8)
    // pad 4 bytes to match traf=28
    (inout bomb).push(0u8); (inout bomb).push(0u8); (inout bomb).push(0u8); (inout bomb).push(0u8)
    assert Mp4Demuxer.from_bytes(bomb).is_err()
  }}
  assert FragmentedMp4Muxer.new("avc1", 70000u32, 360u32, 90000u32, 3000u32).is_err()
  assert IvfWriter.new("VP90", 70000u32, 240u32, Rational.fps_30()).is_err()

  // 4. WebM / EBML mux -> WebmDemuxer roundtrip (including >32.767s multi-cluster split!)
  var wm = WebmMuxer.new("V_VP9", 1280u32, 720u32) else panic("wm")
  (inout wm).write_packet(Packet.new(0, true, "webm-frame-0".as_bytes()))
  (inout wm).write_packet(Packet.new(33, false, "webm-frame-1".as_bytes()))
  (inout wm).write_packet(Packet.new(45000, true, "webm-frame-2".as_bytes()))
  let webm_bytes = wm.finish()
  atomic_write_bytes("{webm_file}", webm_bytes) else panic("write webm")
  var wd = WebmDemuxer.open("{webm_file}") else panic("wd")
  assert wd.track.codec_id == "V_VP9" && wd.track.width == 1280u32 && wd.track.height == 720u32
  assert wd.packet_count() == 3usize
  assert (inout wd).read_packet_into(inout rpkt) && rpkt.keyframe && rpkt.pts == 0 && String.from_bytes(rpkt.data) == "webm-frame-0"
  assert (inout wd).read_packet_into(inout rpkt) && !rpkt.keyframe && rpkt.pts == 33 && String.from_bytes(rpkt.data) == "webm-frame-1"
  assert (inout wd).read_packet_into(inout rpkt) && rpkt.keyframe && rpkt.pts == 45000 && String.from_bytes(rpkt.data) == "webm-frame-2"
  assert !(inout wd).read_packet_into(inout rpkt)
  assert WebmMuxer.new("V_VP9", 70000u32, 720u32).is_err()

  // 5. MJPEG multipart writer -> reader roundtrip
  var mj_src = VideoFrame.alloc(16u32, 16u32, PixelFormat.Rgba8) else panic("mj_src")
  let mst = mj_src.planes[0usize].stride
  for y in 0usize..16usize {{
    for x in 0usize..16usize {{
      let o = y * mst + x * 4usize
      mj_src.data[o] = 200u8
      mj_src.data[o + 1usize] = 80u8
      mj_src.data[o + 2usize] = 40u8
      mj_src.data[o + 3usize] = 255u8
    }}
  }}
  var mjw = MjpegWriter.new(85u8, "sweatframe")
  (inout mjw).write_frame(mj_src) else panic("mjw0")
  (inout mjw).write_frame(mj_src) else panic("mjw1")
  let mj_bytes = mjw.finish()
  var mjr = MjpegReader.from_bytes(mj_bytes)
  var mj_dst = VideoFrame.alloc(16u32, 16u32, PixelFormat.Rgba8) else panic("mj_dst")
  assert ((inout mjr).read_frame_into(inout mj_dst) else panic("mjr0"))
  assert abs_diff_u8(mj_dst.data[0usize], 200u8) <= 25
  assert ((inout mjr).read_frame_into(inout mj_dst) else panic("mjr1"))
  assert !((inout mjr).read_frame_into(inout mj_dst) else panic("mjr2"))
  // Regression: unterminated JPEG frame without EOI fails cleanly
  var bad_mjpg: Bytes = Bytes.empty()
  (inout bad_mjpg).push(0xffu8); (inout bad_mjpg).push(0xd8u8); (inout bad_mjpg).push(0x00u8); (inout bad_mjpg).push(0x00u8)
  var mjr_bad = MjpegReader.from_bytes(bad_mjpg)
  assert (inout mjr_bad).read_image().is_err()
}}

test "video_and_audio_lockfree_rings" {{
  var pool = FramePool.new(4usize, 16u32, 16u32, PixelFormat.Rgba8) else panic("ring pool")

  // Block policy rejects push when full
  let ring_blk = VideoRing.new(2usize, VideoRingPolicy.Block)
  let f0 = (inout pool).acquire() else panic("f0")
  let f1 = (inout pool).acquire() else panic("f1")
  let f2 = (inout pool).acquire() else panic("f2")
  assert ring_blk.try_push(f0)
  assert ring_blk.try_push(f1)
  assert !ring_blk.try_push(f2)
  assert ring_blk.len() == 2usize
  if let p0 = ring_blk.try_pop() {{ assert (inout pool).release(p0) }}
  if let p1 = ring_blk.try_pop() {{ assert (inout pool).release(p1) }}
  assert ring_blk.is_empty()

  // DropOldest policy evicts oldest frame and returns it for recycling into FramePool
  var ring_drop = VideoRing.new(2usize, VideoRingPolicy.DropOldest)
  var d0 = (inout pool).acquire() else panic("d0")
  d0.pts = 100
  var d1 = (inout pool).acquire() else panic("d1")
  d1.pts = 200
  var d2 = (inout pool).acquire() else panic("d2")
  d2.pts = 300
  let (ok0, ev0) = (inout ring_drop).push_evicting(d0)
  assert ok0 && ev0.is_none()
  let (ok1, ev1) = (inout ring_drop).push_evicting(d1)
  assert ok1 && ev1.is_none()
  let (ok2, ev2) = (inout ring_drop).push_evicting(d2)
  assert ok2
  if let evicted = ev2 {{
    assert evicted.pts == 100
    assert (inout pool).release(evicted)
  }} else {{
    panic("expected evicted oldest frame")
  }}
  let pop_a = ring_drop.try_pop() else panic("pop_a")
  let pop_b = ring_drop.try_pop() else panic("pop_b")
  assert pop_a.pts == 200 && pop_b.pts == 300
  assert (inout pool).release(pop_a) && (inout pool).release(pop_b)

  // AudioPacketRing FIFO
  let aring = AudioPacketRing.new(4usize)
  assert aring.capacity() == 4usize
  assert aring.try_push(AudioPacket(pts: 1000, time_base: Rational.timebase_ms(), sample_rate: 48000u32, channels: 2u16, samples: [0.25, -0.25]))
  assert aring.try_push(AudioPacket(pts: 2000, time_base: Rational.timebase_ms(), sample_rate: 48000u32, channels: 2u16, samples: [0.5, -0.5]))
  assert aring.len() == 2usize
  let ap0 = aring.try_pop() else panic("ap0")
  let ap1 = aring.try_pop() else panic("ap1")
  assert ap0.pts == 1000 && ap1.pts == 2000
  assert aring.try_pop().is_none()
}}

fn main() {{}}
'''
        swt_path = td / "test_video_suite.swt"
        swt_path.write_text(src, encoding="utf-8")

        r_all = run_cmd(
            [compiler, "test", swt_path, "--forbid-unsafe", "--check-leaks", "--report-allocs", "--no-cache", "--human"],
            timeout=180,
        )
        check(
            r_all.returncode == 0 and "5 passed" in r_all.stdout and "0 failed" in r_all.stdout,
            "std.video + std.simd 5 suites pass under --forbid-unsafe --check-leaks --report-allocs (incl. 0-alloc FramePool & Y4M)",
            r_all.stdout + "\n" + r_all.stderr,
        )

        r_zero = run_cmd(
            [compiler, "test", swt_path, "--filter", "zero_alloc_rational", "--max-allocs", "0", "--forbid-unsafe", "--check-leaks", "--no-cache", "--human"],
            timeout=120,
        )
        check(
            r_zero.returncode == 0 and "1 passed" in r_zero.stdout and "0 failed" in r_zero.stdout,
            "std.video Rational & MediaClock pass --max-allocs 0 gate",
            r_zero.stdout + "\n" + r_zero.stderr,
        )

    print(f"\n=== SUMMARY (test_std_video): {PASS} passed, {FAIL} failed ===")
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
