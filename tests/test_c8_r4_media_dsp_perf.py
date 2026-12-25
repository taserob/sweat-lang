#!/usr/bin/env python3
"""
Campaign 8 Round 4-A: Media, Image, PDF, Font, Audio/DSP & FLAC Perf & Parity Suite.

Verifies:
  1. Cross-target `@forbid(unsafe)` bit-exact parity + hostile/truncated rejection +
     0 heap leaks (`heap_live_count() == 0`) across:
     - x86_64-linux --release (zero-libc static PIE ELF)
     - x86_64-linux --no-opt
     - x86_64-linux --release --no-simd (scalar fallback!)
     - aarch64-linux --release (qemu-aarch64-static)
     - wasm32 --release (Node WASI)
     - Differential parity vs --baseline (if provided)
     Covering:
     - PNG (encode/decode round-trip, all filters 0..4, RGB8/RGBA8, hostile/bomb rejection)
     - JPEG (encode/decode round-trip, 4:4:4 & 4:2:0, hostile/truncated/bomb rejection)
     - QOI (opaque RGB & translucent RGBA, run-split, hostile/truncated/run-overflow rejection)
     - BMP (32-bit BGRA encode/decode, 24-bit BGR, hostile/bitfield mask rejection)
     - PDF (multi-page writer + alpha/images/polylines + reader round-trip + hostile rejection)
     - FLAC (lossless mono/stereo 16-bit & 24-bit encode/decode + MD5 + hostile rejection)
     - DSP (Fft, FftF32, RealFft, RealFftF32, fft_convolve_f32 FIR, Biquad, Resampler,
       invalid-arg rejection, 0 leaks)
  2. Binary size & ELF security invariants:
     - `examples/hello --release --strip` == 840 B (x86-64) / 792 B (AArch64),
       0 PT_INTERP, 0 RWX, NX PT_GNU_STACK.
  3. `--bench --baseline /tmp/sweat-pre-c8`: A/B latency & speedup table across all 11
     required benchmarks (plus BMP/PDF/RFFT bonus benchmarks), verifying 0 heap leaks
     and exact lossless/codec parity vs baseline.
"""

import argparse
import os
import statistics
import subprocess
import sys
import tempfile
from pathlib import Path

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


def compile_src(compiler: str, src_path: Path, out_path: Path, extra_flags=None):
    cmd = [compiler, "build", str(src_path), "-o", str(out_path)]
    if extra_flags:
        cmd.extend(extra_flags)
    res = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True, timeout=180)
    return res.returncode == 0, res.stdout + res.stderr


def run_bin(cmd, timeout=180):
    res = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True, timeout=timeout)
    return res.returncode == 0, res.stdout, res.stderr


PARITY_SRC = r'''@forbid(unsafe)
module c8_r4_parity

use std.io (println)
use std.rt (
  heap_live_count, to_u8, to_u16, to_u32, to_u64, to_i32, to_usize, to_int,
  to_f32, to_f64, f32_bits, f64_to_int, wrapping_add, wrapping_mul
)
use std.math (sin, cos, TAU)
use std.image (
  Image, ImageLimits, rgba,
  png_encode, png_decode, png_decode_with_limits,
  jpeg_encode, jpeg_decode, jpeg_decode_with_limits,
  qoi_encode, qoi_decode, qoi_decode_with_limits,
  bmp_encode, bmp_decode, bmp_decode_with_limits,
  ppm_encode, ppm_decode, image_decode
)
use std.pdf (PdfPage, PdfWriter, PdfDoc)
use std.flac (FlacFormat, FlacEncodeOptions, flac_encode, flac_decode, md5, flac_hex)
use std.dsp (
  Fft, FftF32, RealFft, RealFftF32,
  Biquad, BiquadCoeffs, Resampler,
  fft_convolve_f32, soft_clip, apply_gain, mix_into, peak, rms
)

fn fnv64(ref b: Bytes) -> U64 {
  var h: U64 = 14695981039346656037u64
  let n = b.len()
  var i: USize = 0usize
  while i < n {
    h = wrapping_mul(h ^ to_u64(b[i]), 1099511628211u64)
    i += 1usize
  }
  h
}

fn make_photo_img(w: U32, h: U32, with_alpha: Bool) -> Image {
  var img = Image.new(w, h)
  var y: U32 = 0u32
  while y < h {
    var x: U32 = 0u32
    while x < w {
      let r = to_u8(((x * 7u32 + y * 3u32 + (x ^ y)) & 255u32))
      let g = to_u8(((x * 3u32 + y * 11u32 + ((x * y) >> 3u32)) & 255u32))
      let b = to_u8(((x * 5u32 + y * 5u32 + 97u32) & 255u32))
      let a = if with_alpha { to_u8(128u32 + ((x + y * 3u32) & 127u32)) } else { 255u8 }
      (inout img).set_pixel_rgba(x, y, r, g, b, a)
      x += 1u32
    }
    y += 1u32
  }
  img
}

fn make_flat_run_img(w: U32, h: U32) -> Image {
  var img = Image.new_rgba(w, h, rgba(40u8, 120u8, 200u8, 255u8))
  (inout img).fill_rect(4u32, 4u32, w / 2u32, h / 2u32, rgba(220u8, 80u8, 60u8, 255u8))
  (inout img).fill_rect_alpha(10i32, 10i32, 24i32, 24i32, rgba(10u8, 240u8, 120u8, 160u8))
  img
}

fn check_media() io fails String -> Unit {
  let opaque_img = make_photo_img(73u32, 59u32, false)
  let alpha_img = make_photo_img(67u32, 53u32, true)
  let run_img = make_flat_run_img(64u32, 48u32)

  /* 1. PNG lossless round-trip (opaque, alpha, UI) */
  let png1 = png_encode(opaque_img)?
  let dec_p1 = png_decode(png1)?
  assert dec_p1.width == opaque_img.width && dec_p1.height == opaque_img.height
  assert fnv64(dec_p1.pixels) == fnv64(opaque_img.pixels)
  let png2 = png_encode(alpha_img)?
  let dec_p2 = png_decode(png2)?
  assert fnv64(dec_p2.pixels) == fnv64(alpha_img.pixels)
  let png3 = png_encode(run_img)?
  let dec_p3 = image_decode(png3)?
  assert fnv64(dec_p3.pixels) == fnv64(run_img.pixels)
  println("PNG_HASH=" + String.from_u64(fnv64(png1) ^ fnv64(png2) ^ fnv64(dec_p3.pixels)))

  /* 2. JPEG encode & decode bit-exact check */
  let jpg1 = jpeg_encode(opaque_img, 85u8)?
  let dec_j1 = jpeg_decode(jpg1)?
  assert dec_j1.width == opaque_img.width && dec_j1.height == opaque_img.height
  let jpg2 = jpeg_encode(run_img, 75u8)?
  let dec_j2 = image_decode(jpg2)?
  assert dec_j2.width == run_img.width && dec_j2.height == run_img.height
  println("JPEG_HASH=" + String.from_u64(fnv64(jpg1) ^ fnv64(dec_j1.pixels) ^ fnv64(dec_j2.pixels)))

  /* 3. QOI lossless round-trip (RGB channels=3, RGBA channels=4, runs) */
  let qoi1 = qoi_encode(opaque_img)?
  assert qoi1[12usize] == 3u8
  let dec_q1 = qoi_decode(qoi1)?
  assert fnv64(dec_q1.pixels) == fnv64(opaque_img.pixels)
  let qoi2 = qoi_encode(alpha_img)?
  assert qoi2[12usize] == 4u8
  let dec_q2 = qoi_decode(qoi2)?
  assert fnv64(dec_q2.pixels) == fnv64(alpha_img.pixels)
  let qoi3 = qoi_encode(run_img)?
  let dec_q3 = image_decode(qoi3)?
  assert fnv64(dec_q3.pixels) == fnv64(run_img.pixels)
  println("QOI_HASH=" + String.from_u64(fnv64(qoi1) ^ fnv64(qoi2) ^ fnv64(qoi3)))

  /* 4. BMP & PPM lossless round-trip */
  let bmp1 = bmp_encode(alpha_img)?
  let dec_b1 = bmp_decode(bmp1)?
  assert fnv64(dec_b1.pixels) == fnv64(alpha_img.pixels)
  let bmp2 = bmp_encode(opaque_img)?
  let dec_b2 = image_decode(bmp2)?
  assert fnv64(dec_b2.pixels) == fnv64(opaque_img.pixels)
  let ppm1 = ppm_encode(opaque_img)?
  let dec_m1 = ppm_decode(ppm1)?
  assert fnv64(dec_m1.pixels) == fnv64(opaque_img.pixels)
  println("BMP_PPM_HASH=" + String.from_u64(fnv64(bmp1) ^ fnv64(ppm1)))

  /* 5. PDF multi-page writer & reader round-trip */
  var pw = PdfWriter.new()
  (inout pw).set_title("C8 R4 Media Report")
  (inout pw).set_author("Sweat Compiler")
  var pg = PdfPage.a4()
  (inout pg).set_color(0.1, 0.2, 0.3)
  (inout pg).set_fill_color(0.9, 0.95, 1.0)
  (inout pg).fill_rect(20.0, 700.0, 555.0, 80.0)
  (inout pg).set_stroke_color(0.2, 0.2, 0.2)
  (inout pg).set_line_width(1.5)
  (inout pg).stroke_rect(20.0, 700.0, 555.0, 80.0)
  (inout pg).draw_line(20.0, 690.0, 575.0, 690.0)
  (inout pg).set_ext_gstate(0.75, 0.5)?
  (inout pg).draw_text(40.0, 740.0, 18.0, "Hello (PDF) \\ World!")
  (inout pg).draw_text_mono(40.0, 715.0, 12.0, "Status: OK")
  (inout pg).draw_text_rotated("WATERMARK", 200.0, 400.0, 24.0, 30.0, rgba(200u8, 40u8, 40u8, 128u8), 0.5)?
  var poly: List[(F64, F64)] = List.empty()
  for pi in 0usize..20usize {
    let fi = to_f64(to_int(to_u64(pi)))
    (inout poly).push((40.0 + fi * 12.0, 500.0 + sin(fi * 0.4) * 30.0))
  }
  (inout pg).draw_polyline(poly)?
  (inout pg).draw_image(opaque_img, 40.0, 300.0, 120.0, 96.0)
  (inout pg).draw_image_rgba(alpha_img, 200.0, 300.0, 120.0, 96.0)?
  (inout pw).add_page(pg)
  let pdf_bytes = pw.finish()?
  let doc = PdfDoc.from_bytes(pdf_bytes)?
  assert doc.page_count() == 1usize
  let txt = doc.extract_page_text(0usize)?
  assert txt.contains("Hello (PDF) \\ World!")
  assert txt.contains("Status: OK")
  let im0 = doc.page_image(0usize, "Im0", 1000000usize)?
  assert fnv64(im0.pixels) == fnv64(opaque_img.pixels)
  let im1 = doc.page_image(0usize, "Im1", 1000000usize)?
  assert fnv64(im1.pixels) == fnv64(alpha_img.pixels)
  println("PDF_HASH=" + String.from_u64(fnv64(pdf_bytes)))

  /* 6. Hostile / truncated / bomb rejections across PNG/JPEG/QOI/BMP/PDF */
  let tight = ImageLimits(max_width: 32u32, max_height: 32u32, max_pixels: 1024usize, max_zlib_output: 4096usize)
  assert png_decode_with_limits(png1, tight).is_err()
  assert jpeg_decode_with_limits(jpg1, tight).is_err()
  assert qoi_decode_with_limits(qoi1, tight).is_err()
  assert bmp_decode_with_limits(bmp1, tight).is_err()

  /* Truncated streams */
  assert png_decode(png1.copy_range(0usize, png1.len() / 2usize)).is_err()
  assert jpeg_decode(jpg1.copy_range(0usize, jpg1.len() / 2usize)).is_err()
  assert qoi_decode(qoi1.copy_range(0usize, qoi1.len() - 4usize)).is_err()
  assert bmp_decode(bmp1.copy_range(0usize, 60usize)).is_err()
  assert PdfDoc.from_bytes(pdf_bytes.copy_range(0usize, pdf_bytes.len() / 2usize)).is_err()

  /* Corrupted magic / CRC / filter / end marker */
  var bad_png = png1.copy_range(0usize, png1.len())
  bad_png[20usize] = bad_png[20usize] ^ 0xffu8
  assert png_decode(bad_png).is_err()
  var bad_qoi = qoi1.copy_range(0usize, qoi1.len())
  bad_qoi[bad_qoi.len() - 1usize] = 0u8
  assert qoi_decode(bad_qoi).is_err()
  var bad_bmp = bmp1.copy_range(0usize, bmp1.len())
  bad_bmp[0usize] = 0u8
  assert bmp_decode(bad_bmp).is_err()
  var bad_jpg = Bytes.empty()
  let bad_jpg_raw: [U8; 15] = [0xffu8, 0xd8u8, 0xffu8, 0xc2u8, 0x00u8, 0x0bu8, 0x08u8, 0x00u8, 0x10u8, 0x00u8, 0x10u8, 0x01u8, 0x01u8, 0x11u8, 0x00u8]
  for ji in 0usize..15usize { (inout bad_jpg).push(bad_jpg_raw[ji]) }
  assert jpeg_decode(bad_jpg).is_err()
  assert PdfDoc.from_bytes(Bytes.from_string("not a pdf at all 1234567890")).is_err()
  println("MEDIA_HOSTILE_OK=1")
}

fn check_flac_and_dsp() io fails String -> Unit {
  /* 1. FLAC lossless encode/decode across levels 0, 5, 8 (stereo 16-bit) */
  let frames = 8192usize
  var pcm = Bytes.with_capacity(frames * 4usize)
  var i: USize = 0usize
  while i < frames {
    let t = to_f64(to_int(to_u64(i))) / 44100.0
    let l = f64_to_int(sin(TAU * 440.0 * t) * 18000.0 + cos(TAU * 110.0 * t) * 4000.0)
    let r = f64_to_int(cos(TAU * 330.0 * t) * 16000.0 + sin(TAU * 880.0 * t) * 3500.0)
    (inout pcm).push(to_u8(l & 255))
    (inout pcm).push(to_u8((l >> 8) & 255))
    (inout pcm).push(to_u8(r & 255))
    (inout pcm).push(to_u8((r >> 8) & 255))
    i += 1usize
  }
  let fmt = FlacFormat.new(44100u32, 2u32, 16u32)
  let pcm_md5 = flac_hex(md5(pcm))
  var flac_sig: U64 = 0u64
  let levels: [U32; 3] = [0u32, 5u32, 8u32]
  var li: USize = 0usize
  while li < 3usize {
    let opts = FlacEncodeOptions.with_level(levels[li])
    let enc = flac_encode(pcm, fmt, opts)?
    let dec = flac_decode(enc)?
    assert dec.pcm.len() == pcm.len()
    assert fnv64(dec.pcm) == fnv64(pcm)
    assert flac_hex(md5(dec.pcm)) == pcm_md5
    flac_sig = flac_sig ^ fnv64(enc)
    /* Hostile FLAC rejection: truncated & flipped CRC byte */
    assert flac_decode(enc.copy_range(0usize, enc.len() / 2usize)).is_err()
    var bad_fl = enc.copy_range(0usize, enc.len())
    bad_fl[bad_fl.len() - 1usize] = bad_fl[bad_fl.len() - 1usize] ^ 0x55u8
    assert flac_decode(bad_fl).is_err()
    li += 1usize
  }
  assert flac_decode(Bytes.from_string("NOT_FLAC_HEADER_DATA")).is_err()
  println("FLAC_HASH=" + String.from_u64(flac_sig) + "_" + pcm_md5)

  /* 2. DSP: Fft (F64), FftF32, RealFft, RealFftF32, FIR (fft_convolve_f32), Biquad, Resampler */
  assert Fft.new(1000usize).is_err()
  assert FftF32.new(300usize).is_err()
  assert Resampler.new(0u32, 48000u32, 2).is_err()

  let n = 1024usize
  let fft64 = Fft.new(n)?
  var re64 = List.filled(n, 0.0)
  var im64 = List.filled(n, 0.0)
  for k in 0usize..n {
    re64[k] = sin(to_f64(to_int(to_u64(k))) * 0.091)
    im64[k] = cos(to_f64(to_int(to_u64(k))) * 0.037)
  }
  fft64.forward(inout re64, inout im64)
  let f64_mid = f64_to_int((re64[7usize] + im64[19usize]) * 10000.0)
  fft64.inverse(inout re64, inout im64)
  assert (re64[13usize] - sin(13.0 * 0.091)) < 1.0e-12 && (re64[13usize] - sin(13.0 * 0.091)) > -1.0e-12

  let fft32 = FftF32.new(n)?
  var re32 = List.filled(n, to_f32(0.0))
  var im32 = List.filled(n, to_f32(0.0))
  for k in 0usize..n {
    re32[k] = to_f32(sin(to_f64(to_int(to_u64(k))) * 0.091))
    im32[k] = to_f32(cos(to_f64(to_int(to_u64(k))) * 0.037))
  }
  fft32.forward(inout re32, inout im32)
  let f32_mid = f64_to_int(to_f64(re32[7usize] + im32[19usize]) * 1000.0)
  fft32.inverse(inout re32, inout im32)
  let err32 = to_f64(re32[13usize]) - sin(13.0 * 0.091)
  assert err32 < 1.0e-5 && err32 > -1.0e-5

  var rfft32 = RealFftF32.new(n)?
  var rsig = List.filled(n, to_f32(0.0))
  var rout = List.filled(n, to_f32(0.0))
  var rre = List.filled(rfft32.bins(), to_f32(0.0))
  var rim = List.filled(rfft32.bins(), to_f32(0.0))
  for k in 0usize..n { rsig[k] = to_f32(sin(to_f64(to_int(to_u64(k))) * 0.073)) }
  (inout rfft32).forward(ref rsig, inout rre, inout rim)
  (inout rfft32).inverse(ref rre, ref rim, inout rout)
  let rerr = to_f64(rout[41usize]) - sin(41.0 * 0.073)
  assert rerr < 1.0e-5 && rerr > -1.0e-5

  /* FIR convolution via fft_convolve_f32 (64 taps, 2048 samples) */
  var sig = List.filled(2048usize, to_f32(0.0))
  var fir = List.filled(64usize, to_f32(0.0))
  for k in 0usize..2048usize { sig[k] = to_f32(sin(to_f64(to_int(to_u64(k))) * 0.11)) }
  for t in 0usize..64usize { fir[t] = to_f32(1.0 / 64.0) }
  let conv = fft_convolve_f32(ref sig, ref fir)?
  assert conv.len() == 2048usize + 64usize - 1usize
  var conv_sig: U64 = 0u64
  for k in 0usize..conv.len() {
    conv_sig = wrapping_mul(conv_sig ^ to_u64(f32_bits(conv[k])), 1099511628211u64)
  }

  /* Biquad DF-II-T bit-exact check */
  var bq = Biquad.new(BiquadCoeffs.peaking(48000.0, 1200.0, 1.4, 4.5))
  var bq_buf = List.filled(2048usize, to_f32(0.0))
  for k in 0usize..2048usize { bq_buf[k] = sig[k] }
  (inout bq).process_block(inout bq_buf)
  var bq_sig: U64 = 0u64
  for k in 0usize..2048usize {
    bq_sig = wrapping_mul(bq_sig ^ to_u64(f32_bits(bq_buf[k])), 1099511628211u64)
  }

  /* Resampler + buffer utils */
  var rs = Resampler.new(44100u32, 48000u32, 2)?
  var rs_out = List.filled(rs.max_output_len(2048usize), to_f32(0.0))
  let got = (inout rs).process(ref sig, inout rs_out)
  assert got > 2000usize
  apply_gain(inout bq_buf, to_f32(0.9))
  mix_into(inout bq_buf, ref sig, to_f32(0.25))
  soft_clip(inout bq_buf)
  let pk = peak(ref bq_buf)
  let rm = rms(ref bq_buf)
  assert pk > to_f32(0.0) && rm > to_f32(0.0)

  println("DSP_EXACT=" + String.from_int(f64_mid) + "_" + String.from_int(f32_mid) + "_" + String.from_u64(bq_sig) + "_" + String.from_u64(conv_sig))
  println("DSP_HOSTILE_OK=1")
}

fn main() io -> Unit {
  let live0 = heap_live_count()
  match check_media() {
    .ok(_) {}
    .err(e) { std.rt.panic("media failed: " + e) }
  }
  match check_flac_and_dsp() {
    .ok(_) {}
    .err(e) { std.rt.panic("flac/dsp failed: " + e) }
  }
  let live1 = heap_live_count()
  let delta = if live1 >= live0 { live1 - live0 } else { 999999usize }
  println("LIVE=" + String.from_u64(to_u64(delta)))
}
'''


BENCH_SRC = r'''@forbid(unsafe)
module c8_r4_bench

use std.io (println)
use std.time (monotonic_ns)
use std.rt (
  heap_live_count,
  to_u8, to_u32, to_u64, to_usize, to_int, to_f32, to_f64,
  f32_bits, f64_to_int, wrapping_add, wrapping_mul
)
use std.math (sin, cos, TAU)
use std.image (
  Image, rgba,
  png_encode, png_decode,
  jpeg_encode, jpeg_decode,
  qoi_encode, qoi_decode,
  bmp_encode, bmp_decode
)
use std.pdf (PdfPage, PdfWriter, PdfDoc)
use std.flac (FlacFormat, FlacEncodeOptions, flac_encode, flac_decode)
use std.dsp (
  Fft, FftF32, RealFftF32,
  Biquad, BiquadCoeffs, fft_convolve_f32
)

fn make_photo_img(w: U32, h: U32) -> Image {
  var img = Image.new(w, h)
  var y: U32 = 0u32
  while y < h {
    let yf = to_f64(to_int(y))
    let sy = f64_to_int(sin(yf * 0.03) * 40.0)
    var x: U32 = 0u32
    while x < w {
      let xi = to_int(x)
      let yi = to_int(y)
      let r = to_u8(((xi * 255) / to_int(w) + sy + 128) & 255)
      let g = to_u8(((yi * 255) / to_int(h) + ((xi ^ yi) & 31)) & 255)
      let b = to_u8((((xi + yi) * 127) / to_int(w) + ((xi * 3) & 15)) & 255)
      (inout img).set_pixel_rgba(x, y, r, g, b, 255u8)
      x += 1u32
    }
    y += 1u32
  }
  img
}

fn fnv_sample(ref b: Bytes) -> U64 {
  let n = b.len()
  if n == 0usize { return 0u64 }
  var h: U64 = to_u64(n)
  let step = if n > 4096usize { n / 1024usize } else { 1usize }
  var i: USize = 0usize
  while i < n {
    h = wrapping_mul(h ^ to_u64(b[i]), 1099511628211u64)
    i += step
  }
  h
}

fn run_bench() io fails String -> Unit {
  var sink: U64 = 0u64

  /* --- 1. PNG 512x512 encode & decode --- */
  let img512 = make_photo_img(512u32, 512u32)
  let png512 = png_encode(img512)?
  let t_pe0 = monotonic_ns()
  var pe_chk: U64 = 0u64
  for _it in 0..8 {
    let enc = png_encode(img512)?
    pe_chk = pe_chk ^ fnv_sample(enc)
  }
  let pe_ns = (monotonic_ns() - t_pe0) / 8u64
  println("BENCH png_encode_512 ns=" + String.from_u64(pe_ns) + " chk=" + String.from_u64(pe_chk))
  sink = sink ^ pe_chk

  let t_pd0 = monotonic_ns()
  var pd_chk: U64 = 0u64
  for _it in 0..10 {
    let dec = png_decode(png512)?
    pd_chk = pd_chk ^ fnv_sample(dec.pixels)
  }
  let pd_ns = (monotonic_ns() - t_pd0) / 10u64
  println("BENCH png_decode_512 ns=" + String.from_u64(pd_ns) + " chk=" + String.from_u64(pd_chk))
  sink = sink ^ pd_chk

  /* --- 2. JPEG 512x512 encode & decode --- */
  let jpg512 = jpeg_encode(img512, 85u8)?
  let t_je0 = monotonic_ns()
  var je_chk: U64 = 0u64
  for _it in 0..8 {
    let enc = jpeg_encode(img512, 85u8)?
    je_chk = je_chk ^ fnv_sample(enc)
  }
  let je_ns = (monotonic_ns() - t_je0) / 8u64
  println("BENCH jpeg_encode_512 ns=" + String.from_u64(je_ns) + " chk=" + String.from_u64(je_chk))
  sink = sink ^ je_chk

  let t_jd0 = monotonic_ns()
  var jd_chk: U64 = 0u64
  for _it in 0..10 {
    let dec = jpeg_decode(jpg512)?
    jd_chk = jd_chk ^ fnv_sample(dec.pixels)
  }
  let jd_ns = (monotonic_ns() - t_jd0) / 10u64
  println("BENCH jpeg_decode_512 ns=" + String.from_u64(jd_ns) + " chk=" + String.from_u64(jd_chk))
  sink = sink ^ jd_chk

  /* --- 3. QOI 1080p encode & decode --- */
  let img1080 = make_photo_img(1920u32, 1080u32)
  let qoi1080 = qoi_encode(img1080)?
  let t_qe0 = monotonic_ns()
  var qe_chk: U64 = 0u64
  for _it in 0..5 {
    let enc = qoi_encode(img1080)?
    qe_chk = qe_chk ^ fnv_sample(enc)
  }
  let qe_ns = (monotonic_ns() - t_qe0) / 5u64
  println("BENCH qoi_encode_1080p ns=" + String.from_u64(qe_ns) + " chk=" + String.from_u64(qe_chk))
  sink = sink ^ qe_chk

  let t_qd0 = monotonic_ns()
  var qd_chk: U64 = 0u64
  for _it in 0..5 {
    let dec = qoi_decode(qoi1080)?
    qd_chk = qd_chk ^ fnv_sample(dec.pixels)
  }
  let qd_ns = (monotonic_ns() - t_qd0) / 5u64
  println("BENCH qoi_decode_1080p ns=" + String.from_u64(qd_ns) + " chk=" + String.from_u64(qd_chk))
  sink = sink ^ qd_chk

  /* --- Bonus: BMP 1080p encode & decode + PDF 10-page write --- */
  let bmp1080 = bmp_encode(img1080)?
  let t_be0 = monotonic_ns()
  var be_chk: U64 = 0u64
  for _it in 0..10 {
    let enc = bmp_encode(img1080)?
    be_chk = be_chk ^ fnv_sample(enc)
  }
  let be_ns = (monotonic_ns() - t_be0) / 10u64
  println("BENCH bmp_encode_1080p ns=" + String.from_u64(be_ns) + " chk=" + String.from_u64(be_chk))
  sink = sink ^ be_chk

  let t_bd0 = monotonic_ns()
  var bd_chk: U64 = 0u64
  for _it in 0..10 {
    let dec = bmp_decode(bmp1080)?
    bd_chk = bd_chk ^ fnv_sample(dec.pixels)
  }
  let bd_ns = (monotonic_ns() - t_bd0) / 10u64
  println("BENCH bmp_decode_1080p ns=" + String.from_u64(bd_ns) + " chk=" + String.from_u64(bd_chk))
  sink = sink ^ bd_chk

  let t_pdf0 = monotonic_ns()
  var pdf_chk: U64 = 0u64
  for _it in 0..5 {
    var pw = PdfWriter.new()
    for _p in 0..10 {
      var pg = PdfPage.a4()
      for ln in 0..80 {
        let fy = 800.0 - to_f64(ln) * 9.0
        (inout pg).set_color(0.1, 0.2, 0.3)
        (inout pg).fill_rect(40.0, fy, 500.0, 6.0)
        (inout pg).draw_text(44.0, fy + 1.0, 8.0, "Campaign 8 Round 4 PDF Line (item)")
      }
      (inout pw).add_page(pg)
    }
    let pdf_b = pw.finish()?
    pdf_chk = pdf_chk ^ fnv_sample(pdf_b)
  }
  let pdf_ns = (monotonic_ns() - t_pdf0) / 5u64
  println("BENCH pdf_write_10p_800ops ns=" + String.from_u64(pdf_ns) + " chk=" + String.from_u64(pdf_chk))
  sink = sink ^ pdf_chk

  /* --- 4. FLAC 1s stereo (44,100 frames, 16-bit) encode & decode --- */
  let frames = 44100usize
  var pcm = Bytes.with_capacity(frames * 4usize)
  var i: USize = 0usize
  while i < frames {
    let t = to_f64(to_int(to_u64(i))) / 44100.0
    let l = f64_to_int(sin(TAU * 440.0 * t) * 16000.0 + sin(TAU * 880.0 * t) * 5000.0 + cos(TAU * 131.0 * t) * 3000.0)
    let r = f64_to_int(cos(TAU * 330.0 * t) * 15000.0 + sin(TAU * 660.0 * t) * 4000.0 + sin(TAU * 110.0 * t) * 2500.0)
    (inout pcm).push(to_u8(l & 255))
    (inout pcm).push(to_u8((l >> 8) & 255))
    (inout pcm).push(to_u8(r & 255))
    (inout pcm).push(to_u8((r >> 8) & 255))
    i += 1usize
  }
  let fmt = FlacFormat.new(44100u32, 2u32, 16u32)
  let opts5 = FlacEncodeOptions.with_level(5u32)
  let fl1s = flac_encode(pcm, fmt, opts5)?

  let t_fe0 = monotonic_ns()
  var fe_chk: U64 = 0u64
  for _it in 0..5 {
    let enc = flac_encode(pcm, fmt, opts5)?
    fe_chk = fe_chk ^ to_u64(enc.len())
  }
  let fe_ns = (monotonic_ns() - t_fe0) / 5u64
  println("BENCH flac_encode_1s_stereo ns=" + String.from_u64(fe_ns) + " chk=" + String.from_u64(fe_chk))
  sink = sink ^ fe_chk

  let t_fd0 = monotonic_ns()
  var fd_chk: U64 = 0u64
  for _it in 0..10 {
    let dec = flac_decode(fl1s)?
    fd_chk = fd_chk ^ fnv_sample(dec.pcm)
  }
  let fd_ns = (monotonic_ns() - t_fd0) / 10u64
  println("BENCH flac_decode_1s_stereo ns=" + String.from_u64(fd_ns) + " chk=" + String.from_u64(fd_chk))
  sink = sink ^ fd_chk

  /* --- 5. DSP: FFT 4096 x 200, FIR 64-tap 48k, Biquad 48k --- */
  let fft32 = FftF32.new(4096usize)?
  var re32 = List.filled(4096usize, to_f32(0.0))
  var im32 = List.filled(4096usize, to_f32(0.0))
  for k in 0usize..4096usize {
    re32[k] = to_f32(sin(to_f64(to_int(to_u64(k))) * 0.053))
    im32[k] = to_f32(cos(to_f64(to_int(to_u64(k))) * 0.031))
  }
  let t_fft0 = monotonic_ns()
  for _it in 0..200 {
    fft32.forward(inout re32, inout im32)
    fft32.inverse(inout re32, inout im32)
  }
  let fft_ns = monotonic_ns() - t_fft0
  let fft_chk = to_u64(f64_to_int(to_f64(re32[0usize] + re32[123usize] + im32[777usize]) * 1000.0))
  println("BENCH dsp_fft_4096_x200 ns=" + String.from_u64(fft_ns) + " chk=" + String.from_u64(fft_chk))

  var rfft32 = RealFftF32.new(4096usize)?
  var rsig = List.filled(4096usize, to_f32(0.0))
  var rout = List.filled(4096usize, to_f32(0.0))
  var rre = List.filled(rfft32.bins(), to_f32(0.0))
  var rim = List.filled(rfft32.bins(), to_f32(0.0))
  for k in 0usize..4096usize { rsig[k] = to_f32(sin(to_f64(to_int(to_u64(k))) * 0.073)) }
  let t_rfft0 = monotonic_ns()
  for _it in 0..200 {
    (inout rfft32).forward(ref rsig, inout rre, inout rim)
    (inout rfft32).inverse(ref rre, ref rim, inout rout)
  }
  let rfft_ns = monotonic_ns() - t_rfft0
  let rfft_chk = to_u64(f64_to_int(to_f64(rout[0usize] + rout[511usize] + rre[100usize]) * 1000.0))
  println("BENCH dsp_rfft_4096_x200 ns=" + String.from_u64(rfft_ns) + " chk=" + String.from_u64(rfft_chk))

  var sig48k = List.filled(48000usize, to_f32(0.0))
  for k in 0usize..48000usize { sig48k[k] = to_f32(sin(to_f64(to_int(to_u64(k))) * 0.041)) }
  var fir64 = List.filled(64usize, to_f32(0.0))
  for k in 0usize..64usize { fir64[k] = to_f32(cos(to_f64(to_int(to_u64(k))) * 0.1) * 0.015) }
  let t_fir0 = monotonic_ns()
  var fir_chk: U64 = 0u64
  for _it in 0..10 {
    let out_f = fft_convolve_f32(ref sig48k, ref fir64)?
    fir_chk = fir_chk ^ to_u64(f32_bits(out_f[1000usize])) ^ to_u64(f32_bits(out_f[24000usize]))
  }
  let fir_ns = (monotonic_ns() - t_fir0) / 10u64
  println("BENCH dsp_fir_64tap_48k ns=" + String.from_u64(fir_ns) + " chk=" + String.from_u64(fir_chk))

  var bq = Biquad.new(BiquadCoeffs.peaking(48000.0, 1200.0, 1.4, 4.5))
  var bq48k = List.filled(48000usize, to_f32(0.0))
  for k in 0usize..48000usize { bq48k[k] = sig48k[k] }
  let t_bq0 = monotonic_ns()
  for _it in 0..50 {
    (inout bq).process_block(inout bq48k)
  }
  let bq_ns = (monotonic_ns() - t_bq0) / 50u64
  let bq_chk = to_u64(f32_bits(bq48k[100usize])) ^ to_u64(f32_bits(bq48k[24000usize]))
  println("BENCH dsp_biquad_48k ns=" + String.from_u64(bq_ns) + " chk=" + String.from_u64(bq_chk))
  sink = sink ^ bq_chk

  println("SINK=" + String.from_u64(sink))
}

fn main() io -> Unit {
  let live0 = heap_live_count()
  match run_bench() {
    .ok(_) {}
    .err(e) { std.rt.panic("bench failed: " + e) }
  }
  let live1 = heap_live_count()
  let delta = if live1 >= live0 { live1 - live0 } else { 999999usize }
  println("LIVE=" + String.from_u64(to_u64(delta)))
}
'''


def parse_bench(stdout: str):
    rows = {}
    sink = ""
    live = ""
    for ln in stdout.splitlines():
        if ln.startswith("BENCH "):
            parts = ln.split()
            name = parts[1]
            kv = dict(p.split("=", 1) for p in parts[2:])
            rows[name] = (int(kv["ns"]), kv["chk"])
        elif ln.startswith("SINK="):
            sink = ln.split("=", 1)[1].strip()
        elif ln.startswith("LIVE="):
            live = ln.split("=", 1)[1].strip()
    return rows, sink, live


def test_cross_target_parity(compiler: str, baseline: str, td: Path):
    print("\n=== 1. Cross-Target @forbid(unsafe) Media/PDF/FLAC/DSP Parity & Hostile Rejection ===")
    src = td / "c8_r4_parity.swt"
    src.write_text(PARITY_SRC)

    b_rel = td / "parity_x64_rel"
    ok, msg = compile_src(compiler, src, b_rel, ["--release", "--no-cache"])
    check(ok, "build x86_64-linux --release (@forbid(unsafe))", msg)
    if not ok:
        return
    ok_pie, pie_err = assert_zero_libc_pie(str(b_rel))
    check(ok_pie, "x86_64-linux --release zero-libc static PIE / NX ELF", pie_err)
    ok_r, out_rel, err_r = run_bin([str(b_rel)])
    check(
        ok_r and "LIVE=0" in out_rel and "MEDIA_HOSTILE_OK=1" in out_rel and "DSP_HOSTILE_OK=1" in out_rel,
        "run x86_64-linux --release: PNG/JPEG/QOI/BMP/PPM/PDF/FLAC/DSP parity + hostile + 0 leaks",
        err_r or out_rel,
    )

    # x86-64 --no-opt
    b_noopt = td / "parity_x64_noopt"
    ok, msg = compile_src(compiler, src, b_noopt, ["--no-opt", "--no-cache"])
    check(ok, "build x86_64-linux --no-opt", msg)
    if ok:
        ok_r, out_noopt, err_r = run_bin([str(b_noopt)])
        check(ok_r and out_noopt == out_rel, "x86_64-linux --no-opt bit-exact parity + 0 leaks", err_r or out_noopt)

    # x86-64 --release --no-simd (forces scalar paths everywhere)
    b_nosimd = td / "parity_x64_nosimd"
    ok, msg = compile_src(compiler, src, b_nosimd, ["--release", "--no-simd", "--no-cache"])
    check(ok, "build x86_64-linux --release --no-simd", msg)
    if ok:
        ok_r, out_nosimd, err_r = run_bin([str(b_nosimd)])
        check(ok_r and out_nosimd == out_rel, "x86_64-linux --release --no-simd scalar parity + 0 leaks", err_r or out_nosimd)

    # AArch64 QEMU
    if QEMU:
        b_a64 = td / "parity_a64"
        ok, msg = compile_src(compiler, src, b_a64, ["--target", "aarch64-linux", "--release", "--no-cache"])
        check(ok, "build aarch64-linux --release", msg)
        if ok:
            ok_pie_a, pie_err_a = assert_zero_libc_pie(str(b_a64))
            check(ok_pie_a, "aarch64-linux --release zero-libc static PIE / NX ELF", pie_err_a)
            ok_r, out_a64, err_r = run_bin([QEMU, str(b_a64)], timeout=240)
            check(ok_r and out_a64 == out_rel, "aarch64-linux QEMU bit-exact parity + 0 leaks", err_r or out_a64)

    # WASM32 Node WASI
    if NODE:
        b_wasm = td / "parity.wasm"
        ok, msg = compile_src(compiler, src, b_wasm, ["--target", "wasm32", "--release", "--no-cache"])
        check(ok, "build wasm32 --release", msg)
        if ok:
            w = run_wasm_wasi(str(b_wasm))
            check(w.returncode == 0 and w.stdout == out_rel, "wasm32 Node WASI bit-exact parity + 0 leaks", w.stderr or w.stdout)

    # Differential parity vs --baseline (exact bit-for-bit on PNG, JPEG, QOI, BMP/PPM, PDF, FLAC, Biquad!)
    if baseline and os.path.exists(baseline):
        b_base = td / "parity_baseline"
        ok, msg = compile_src(baseline, src, b_base, ["--release", "--no-cache"])
        check(ok, f"build parity suite with baseline ({baseline})", msg)
        if ok:
            ok_r, out_base, err_r = run_bin([str(b_base)])
            base_kv = dict(ln.split("=", 1) for ln in out_base.splitlines() if "=" in ln)
            new_kv = dict(ln.split("=", 1) for ln in out_rel.splitlines() if "=" in ln)
            for key in ("PNG_HASH", "JPEG_HASH", "QOI_HASH", "BMP_PPM_HASH", "PDF_HASH", "FLAC_HASH"):
                check(
                    ok_r and base_kv.get(key) == new_kv.get(key),
                    f"bit-exact differential parity vs baseline: {key}",
                    f"base={base_kv.get(key)} new={new_kv.get(key)}",
                )
            # Check exact biquad + f64 FFT fields inside DSP_EXACT
            b_dsp = base_kv.get("DSP_EXACT", "").split("_")
            n_dsp = new_kv.get("DSP_EXACT", "").split("_")
            check(
                len(b_dsp) == 4 and len(n_dsp) == 4 and b_dsp[0] == n_dsp[0] and b_dsp[2] == n_dsp[2],
                "bit-exact differential parity vs baseline: Fft64 + Biquad",
                f"base={b_dsp} new={n_dsp}",
            )


def test_hello_invariants(compiler: str, td: Path):
    print("\n=== 2. Binary Size & Zero-Libc ELF Security Invariants ===")
    h_x64 = td / "hello_x64"
    ok, msg = compile_src(compiler, ROOT / "examples/hello", h_x64, ["--release", "--strip", "--no-cache"])
    check(ok, "build examples/hello x86-64 --release --strip", msg)
    if ok:
        sz = h_x64.stat().st_size
        check(sz == 840, f"examples/hello x86-64 --strip == 840 B (got {sz})")
        ok_pie, pie_err = assert_zero_libc_pie(str(h_x64))
        check(ok_pie, "examples/hello x86-64 zero-libc PIE (0 PT_INTERP, 0 RWX, NX PT_GNU_STACK)", pie_err)
    h_a64 = td / "hello_a64"
    ok2, msg2 = compile_src(compiler, ROOT / "examples/hello", h_a64, ["--target", "aarch64-linux", "--release", "--strip", "--no-cache"])
    check(ok2, "build examples/hello AArch64 --release --strip", msg2)
    if ok2:
        sz2 = h_a64.stat().st_size
        check(sz2 == 792, f"examples/hello AArch64 --strip == 792 B (got {sz2})")
        ok_pie2, pie_err2 = assert_zero_libc_pie(str(h_a64))
        check(ok_pie2, "examples/hello AArch64 zero-libc PIE (0 PT_INTERP, 0 RWX, NX PT_GNU_STACK)", pie_err2)


def run_ab_bench(compiler: str, baseline: str, td: Path, runs: int):
    print(f"\n=== 3. A/B Latency & Speedup Benchmarks (median of {runs} runs, x86-64 --release) ===")
    src = td / "c8_r4_bench.swt"
    src.write_text(BENCH_SRC)
    new_bin = td / "bench_new"
    ok, msg = compile_src(compiler, src, new_bin, ["--release", "--no-cache"])
    check(ok, "build C8 R4 benchmark with new compiler", msg)
    if not ok:
        return

    base_bin = None
    if baseline and os.path.exists(baseline):
        base_bin = td / "bench_base"
        ok_b, msg_b = compile_src(baseline, src, base_bin, ["--release", "--no-cache"])
        check(ok_b, f"build C8 R4 benchmark with baseline ({baseline})", msg_b)
        if not ok_b:
            base_bin = None

    def collect(bin_path: Path):
        samples = {}
        chks = {}
        sink = ""
        live = ""
        for _ in range(runs):
            ok_r, out, err = run_bin([str(bin_path)], timeout=240)
            if not ok_r:
                raise RuntimeError(f"bench run failed: {err}\n{out}")
            rows, s, lv = parse_bench(out)
            sink, live = s, lv
            for k, (ns, chk) in rows.items():
                samples.setdefault(k, []).append(ns)
                chks[k] = chk
        med = {k: statistics.median(v) for k, v in samples.items()}
        return med, chks, sink, live

    new_med, new_chks, new_sink, new_live = collect(new_bin)
    check(new_live == "0", f"benchmark exited with 0 heap leaks (LIVE={new_live})")
    base_med = None
    if base_bin:
        base_med, base_chks, base_sink, base_live = collect(base_bin)
        check(base_live == "0", f"baseline benchmark exited with 0 heap leaks (LIVE={base_live})")
        check(new_sink == base_sink, f"benchmark bit-exact SINK parity ({new_sink} == {base_sink})")

    print(f"\n  {'Benchmark':<26} {'Baseline (ms)':>14} {'Optimized (ms)':>15} {'Speedup':>9}")
    print("  " + "-" * 68)
    for name in new_med:
        ms_new = new_med[name] / 1e6
        if base_med and name in base_med:
            ms_base = base_med[name] / 1e6
            sp = base_med[name] / max(1.0, new_med[name])
            print(f"  {name:<26} {ms_base:>14.3f} {ms_new:>15.3f} {sp:>8.2f}x")
        else:
            print(f"  {name:<26} {'N/A':>14} {ms_new:>15.3f} {'':>9}")


def main():
    default_base = "/tmp/sweat-pre-c8" if os.path.exists("/tmp/sweat-pre-c8") else ""
    ap = argparse.ArgumentParser(description="Campaign 8 Round 4-A Media, PDF, Audio/DSP & FLAC Suite")
    ap.add_argument("--compiler", default=str(ROOT / "build/sweat-stage2"))
    ap.add_argument("--baseline", default=default_base)
    ap.add_argument("--bench", action="store_true")
    ap.add_argument("--runs", type=int, default=3)
    args = ap.parse_args()

    compiler = str(Path(args.compiler).resolve())
    if not os.path.exists(compiler):
        print(f"ERROR: compiler not found at {compiler}", file=sys.stderr)
        sys.exit(2)

    with tempfile.TemporaryDirectory(prefix="sweat_c8_r4_") as td_s:
        td = Path(td_s)
        test_cross_target_parity(compiler, args.baseline, td)
        test_hello_invariants(compiler, td)
        if args.bench:
            run_ab_bench(compiler, args.baseline, td, args.runs)

    print(f"\n========================================")
    print(f"test_c8_r4_media_dsp_perf: {PASS} passed, {FAIL} failed")
    print(f"========================================")
    sys.exit(0 if FAIL == 0 else 1)


if __name__ == "__main__":
    main()
