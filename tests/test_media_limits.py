#!/usr/bin/env python3
"""
Hardened Media Resource-Limit & Bomb-Rejection Suite (Phase-2 P3).

Verifies zero-leak bomb rejection & valid round-trips across both x86-64 --release
and AArch64 --release (via qemu-aarch64-static) for:
  1. PNG (`ImageLimits.max_zlib_ratio = 200` default, wired into `png_decode_with_limits`,
     backward-compatible 4-field `ImageLimits(...)` literal).
  2. GIF (`GifLimits`, `gif_decode`, `gif_decode_with_limits`):
     - Multi-frame RGBA round-trip with `gif_encode_rgba`, interlace, disposal 2 & 3.
     - Dimension bomb, frame-count bomb, LZW output bomb, invalid min_code_size,
       corrupted LZW codes.
  3. TrueType Font (`FontLimits`, `Font.from_bytes_with_limits`):
     - Minimal crafted SFNT/TTF with simple, multi-contour, cyclic compound, and
       multi-component compound glyphs.
     - Rejects `max_bytes`, `max_tables`, `max_glyphs`, `max_contours`, `max_points`,
       `max_composite_depth`, and `max_composite_components`.
  4. FLAC (`FlacLimits`, `flac_decode_with_limits`, 1 MiB default `FLAC_MAX_METADATA_BYTES`):
     - Valid round-trip, >1 MiB PADDING metadata rejection under default `flac_decode`
       and `flac_read_metadata` (and upfront rejection on truncated 2 MiB metadata header),
       plus `max_decoded_bytes`, `max_frames`, and `max_block_size` bomb rejections.
  5. WAV (`WavLimits`, `wav_decode_with_limits`):
     - Valid round-trip, plus `max_file_bytes`, `max_channels`, `max_sample_rate`,
       `max_frames`, `max_data_bytes`, and `max_chunks` (JUNK-chunk flood) rejections.
  6. Exact `heap_live_count() == 0` after every valid decode and every rejected bomb.
"""

import argparse
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
from elf_checks import assert_zero_libc_pie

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


def find_qemu_aarch64() -> str:
    for cand in ("qemu-aarch64-static", "qemu-aarch64"):
        p = shutil.which(cand)
        if p:
            return p
    return ""


def build_synthetic_ttf() -> bytes:
    """Build a valid minimal TrueType font with 15 glyphs:
      0: empty (.notdef)
      1 ('A'): simple triangle (1 contour, 3 points)
      2 ('B'): simple glyph with 4 contours, 12 points
      3 ('C'): compound glyph -> gid 1 (depth 1, 1 component)
      4 ('D'): cyclic compound glyph -> gid 5 -> gid 4 (triggers depth limit)
      5 ('E'): cyclic partner -> gid 4
      6 ('F'): compound glyph with 10 components -> gid 1 (triggers component limit)
      7..14: 8-level diamond composite DAG (fanout=3 -> 3^8 = 6561 visits ending at
             empty glyph 0, staying <= depth 16 and <= 3 per-level components, to
             prove cumulative max_composite_components blocks DAG DoS!)
    """
    def pad4(b: bytes) -> bytes:
        rem = len(b) & 3
        return b if rem == 0 else b + b"\x00" * (4 - rem)

    def make_simple_glyph(n_contours: int, pts_per_contour: int) -> bytes:
        # header: numberOfContours, xMin, yMin, xMax, yMax
        n_pts = n_contours * pts_per_contour
        out = bytearray(struct.pack(">hhhhh", n_contours, 0, 0, 500, 700))
        for ci in range(n_contours):
            out += struct.pack(">H", (ci + 1) * pts_per_contour - 1)
        out += struct.pack(">H", 0)  # instructionLength = 0
        # flags: all on-curve (0x01) + short X positive (0x02 | 0x10) + short Y positive (0x04 | 0x20)
        flags = bytes([0x01 | 0x02 | 0x10 | 0x04 | 0x20] * n_pts)
        xs = bytes([20 + (i % 3) * 40 for i in range(n_pts)])
        ys = bytes([30 + ((i + 1) % 3) * 50 for i in range(n_pts)])
        out += flags + xs + ys
        return pad4(bytes(out))

    def make_compound_glyph(sub_gids) -> bytes:
        out = bytearray(struct.pack(">hhhhh", -1, 0, 0, 500, 700))
        for idx, gid in enumerate(sub_gids):
            cflags = 0x0002  # ARGS_ARE_XY_VALUES (byte args)
            if idx + 1 < len(sub_gids):
                cflags |= 0x0020  # MORE_COMPONENTS
            out += struct.pack(">HHbb", cflags, gid, 0, 0)
        return pad4(bytes(out))

    glyphs = [
        b"",                                # 0: .notdef
        make_simple_glyph(1, 3),            # 1: 'A'
        make_simple_glyph(4, 3),            # 2: 'B' (4 contours, 12 pts)
        make_compound_glyph([1]),           # 3: 'C'
        make_compound_glyph([5]),           # 4: 'D' (cycle 4->5->4)
        make_compound_glyph([4]),           # 5: 'E'
        make_compound_glyph([1] * 10),      # 6: 'F' (10 components)
        make_compound_glyph([8, 8, 8]),     # 7: DAG root (depth 8, fanout 3 -> 3^8 visits)
        make_compound_glyph([9, 9, 9]),     # 8
        make_compound_glyph([10, 10, 10]),  # 9
        make_compound_glyph([11, 11, 11]),  # 10
        make_compound_glyph([12, 12, 12]),  # 11
        make_compound_glyph([13, 13, 13]),  # 12
        make_compound_glyph([14, 14, 14]),  # 13
        make_compound_glyph([0, 0, 0]),     # 14 -> empty leaf 0
    ]
    glyf = bytearray()
    offsets = []
    for g in glyphs:
        offsets.append(len(glyf))
        glyf += g
    offsets.append(len(glyf))

    # loca (format 1 = U32 offsets)
    loca = b"".join(struct.pack(">I", o) for o in offsets)

    # head (54 bytes): unitsPerEm=1000 at +18, indexToLocFormat=1 at +50
    head = bytearray(54)
    struct.pack_into(">I", head, 0, 0x00010000)
    struct.pack_into(">I", head, 12, 0x5F0F3CF5)  # magicNumber
    struct.pack_into(">H", head, 18, 1000)        # unitsPerEm
    struct.pack_into(">hhhh", head, 36, 0, -200, 600, 800)
    struct.pack_into(">h", head, 50, 1)           # indexToLocFormat = 1 (long)

    # maxp (6 bytes): version 0.5/1.0 + numGlyphs = 7
    maxp = struct.pack(">IH", 0x00010000, len(glyphs))

    # hhea (36 bytes): ascent=800, descent=-200, lineGap=0, numberOfHMetrics=7
    hhea = bytearray(36)
    struct.pack_into(">I", hhea, 0, 0x00010000)
    struct.pack_into(">hhh", hhea, 4, 800, -200, 0)
    struct.pack_into(">H", hhea, 34, len(glyphs))

    # hmtx: 7 * (advanceWidth=500, lsb=0)
    hmtx = b"".join(struct.pack(">Hh", 500, 0) for _ in glyphs)

    # cmap: format 4 mapping 'A'..'F' (65..70) -> gids 1..6
    # 2 segments: [65..70] (delta = -64), [0xFFFF..0xFFFF] (delta = 1)
    seg_count = 2
    sub4 = bytearray()
    sub4 += struct.pack(">HHHHHHH", 4, 0, 0, seg_count * 2, 4, 1, 0)
    sub4 += struct.pack(">HH", 70, 0xFFFF)       # endCode
    sub4 += struct.pack(">H", 0)                 # reservedPad
    sub4 += struct.pack(">HH", 65, 0xFFFF)       # startCode
    sub4 += struct.pack(">hh", -64, 1)           # idDelta
    sub4 += struct.pack(">HH", 0, 0)             # idRangeOffset
    struct.pack_into(">H", sub4, 2, len(sub4))
    cmap = struct.pack(">HHHH I", 0, 1, 3, 1, 12) + bytes(sub4)

    tables = [
        (b"cmap", bytes(cmap)),
        (b"glyf", bytes(glyf)),
        (b"head", bytes(head)),
        (b"hhea", bytes(hhea)),
        (b"hmtx", bytes(hmtx)),
        (b"loca", bytes(loca)),
        (b"maxp", bytes(maxp)),
    ]
    num_tables = len(tables)
    sfnt = bytearray(struct.pack(">IHHHH", 0x00010000, num_tables, 64, 2, 48))
    data_off = 12 + num_tables * 16
    bodies = bytearray()
    for tag, body in tables:
        padded = pad4(body)
        sfnt += struct.pack(">4sIII", tag, 0, data_off + len(bodies), len(body))
        bodies += padded
    return bytes(sfnt + bodies)


HARNESS_SRC = r'''@forbid(unsafe)
module media_limits_harness

use std.io (println)
use std.fs (read_to_string)
use std.rt (heap_live_count, to_u8, to_u16, to_u32, to_usize)
use std.image (
  Image, ImageLimits, GifLimits, GifFrame, rgba,
  png_encode, png_decode, png_decode_with_limits,
  gif_encode_rgba, gif_decode, gif_decode_with_limits
)
use std.font (Font, FontLimits)
use std.flac (
  FlacLimits, FlacFormat, FlacEncodeOptions, FlacDecoder,
  flac_encode, flac_decode, flac_decode_with_limits,
  flac_read_metadata, flac_read_metadata_with_limits,
  FLAC_MAX_METADATA_BYTES
)
use std.audio (
  WavSpec, WavLimits, wav_from_f32, wav_encode, wav_decode, wav_decode_with_limits,
  wav_write_file, wav_read_file, wav_read_file_with_limits
)

fn push_u16_le(inout b: Bytes, v: U32) -> Unit {
  (inout b).push(to_u8(v & 255u32))
  (inout b).push(to_u8((v >> 8u32) & 255u32))
}

fn push_u32_le(inout b: Bytes, v: U32) -> Unit {
  (inout b).push(to_u8(v & 255u32))
  (inout b).push(to_u8((v >> 8u32) & 255u32))
  (inout b).push(to_u8((v >> 16u32) & 255u32))
  (inout b).push(to_u8((v >> 24u32) & 255u32))
}

/* ---- 1. PNG zip-bomb ratio limit ---- */
fn test_png_limits() fails String -> Unit {
  /* 512x512 solid image -> ~1 MiB inflated vs ~1 KiB IDAT (~1000:1 > default 200) */
  let solid = Image.new_rgba(512u32, 512u32, rgba(12u8, 34u8, 56u8, 255u8))
  let bomb_png = png_encode(solid)?
  assert bomb_png.len() < 8192usize

  /* Default png_decode (max_zlib_ratio = 200) MUST reject the ~1000:1 bomb */
  assert png_decode(bomb_png).is_err()

  /* Existing 4-field ImageLimits struct literal remains source-compatible (defaults ratio=200) */
  let compat_lim = ImageLimits(max_width: 1024u32, max_height: 1024u32, max_pixels: 1048576usize, max_zlib_output: 4194304usize)
  assert compat_lim.max_zlib_ratio == 200usize
  assert png_decode_with_limits(bomb_png, compat_lim).is_err()

  /* Explicitly raising max_zlib_ratio allows legitimate solid image */
  let relaxed = ImageLimits(max_width: 1024u32, max_height: 1024u32, max_pixels: 1048576usize, max_zlib_output: 4194304usize, max_zlib_ratio: 4000usize)
  let ok_img = png_decode_with_limits(bomb_png, relaxed)?
  assert ok_img.width == 512u32 && ok_img.height == 512u32
  assert ok_img.get_pixel(100u32, 200u32) == rgba(12u8, 34u8, 56u8, 255u8)

  /* Tight ratio also rejects moderately compressible 256x256 gradient */
  var grad = Image.new(256u32, 256u32)
  for y in 0u32..256u32 {
    for x in 0u32..256u32 {
      (inout grad).set_pixel(x, y, rgba(to_u8(x), to_u8(y), 128u8, 255u8))
    }
  }
  let g_png = png_encode(grad)?
  /* Default accepts normal gradient */
  let g_ok = png_decode(g_png)?
  assert g_ok.width == 256u32
  /* Tight ratio=2 rejects it */
  let tight_ratio = ImageLimits(max_width: 512u32, max_height: 512u32, max_pixels: 262144usize, max_zlib_output: 1048576usize, max_zlib_ratio: 2usize)
  assert png_decode_with_limits(g_png, tight_ratio).is_err()
}

/* ---- 2. GIF decode round-trip + bombs ---- */
fn make_minimal_gif(w: U32, h: U32, n_frames: USize, min_cs: U8, bad_code: Bool, interlaced: Bool, disposal: U8) -> Bytes {
  var b = Bytes.empty()
  /* GIF89a */
  for c in [0x47u8, 0x49u8, 0x46u8, 0x38u8, 0x39u8, 0x61u8] { (inout b).push(c) }
  push_u16_le(inout b, w)
  push_u16_le(inout b, h)
  (inout b).push(0x80u8) /* GCT flag=1, 2 entries (6 bytes) */
  (inout b).push(0u8)
  (inout b).push(0u8)
  /* GCT: idx 0 = red (255,0,0), idx 1 = blue (0,0,255) */
  for c in [255u8, 0u8, 0u8, 0u8, 0u8, 255u8] { (inout b).push(c) }

  var fi = 0usize
  while fi < n_frames {
    /* GCE */
    (inout b).push(0x21u8); (inout b).push(0xf9u8); (inout b).push(4u8)
    (inout b).push(disposal << 2u8)
    push_u16_le(inout b, 7u32) /* delay_cs = 7 */
    (inout b).push(0u8)
    (inout b).push(0u8)
    /* Image descriptor */
    (inout b).push(0x2cu8)
    push_u16_le(inout b, 0u32)
    push_u16_le(inout b, 0u32)
    push_u16_le(inout b, w)
    push_u16_le(inout b, h)
    (inout b).push(if interlaced { 0x40u8 } else { 0u8 })
    (inout b).push(min_cs)
    if bad_code {
      /* Sub-block with clear(4) + invalid code 7 in 3-bit stream: 0b111_100 = 0x3c */
      (inout b).push(2u8)
      (inout b).push(0x3cu8)
      (inout b).push(0xffu8)
      (inout b).push(0u8)
    } else {
      /* Encode w*h pixels using 3-bit codes (min_cs=2): clear=4, px=(fi&1), ..., eoi=5 */
      var bits: U32 = 0u32
      var nb: U32 = 0u32
      var raw = Bytes.empty()
      /* Clear code = 4 */
      bits = bits | (4u32 << nb); nb += 3u32
      let px = to_u32(fi & 1usize)
      let total = to_usize(w) * to_usize(h)
      var pi = 0usize
      while pi < total {
        /* Emit Clear periodically before table hits 8 so code_size stays 3 bits! */
        if pi > 0usize && (pi % 2usize) == 0usize {
          bits = bits | (4u32 << nb); nb += 3u32
          while nb >= 8u32 { (inout raw).push(to_u8(bits & 255u32)); bits = bits >> 8u32; nb -= 8u32 }
        }
        bits = bits | (px << nb); nb += 3u32
        while nb >= 8u32 { (inout raw).push(to_u8(bits & 255u32)); bits = bits >> 8u32; nb -= 8u32 }
        pi += 1usize
      }
      /* EOI = 5 */
      bits = bits | (5u32 << nb); nb += 3u32
      while nb > 0u32 {
        (inout raw).push(to_u8(bits & 255u32))
        bits = bits >> 8u32
        if nb >= 8u32 { nb -= 8u32 } else { nb = 0u32 }
      }
      /* Emit sub-blocks (<= 255 B each) */
      var off = 0usize
      while off < raw.len() {
        let chunk = if raw.len() - off > 255usize { 255usize } else { raw.len() - off }
        (inout b).push(to_u8(chunk))
        var ci = 0usize
        while ci < chunk { (inout b).push(raw[off + ci]); ci += 1usize }
        off += chunk
      }
      (inout b).push(0u8)
    }
    fi += 1usize
  }
  (inout b).push(0x3bu8)
  b
}

fn test_gif_limits() fails String -> Unit {
  /* Round-trip multi-frame RGBA via gif_encode_rgba -> gif_decode */
  var f0 = Image.new_rgba(16u32, 12u32, rgba(255u8, 0u8, 0u8, 255u8))
  var f1 = Image.new_rgba(16u32, 12u32, rgba(0u8, 255u8, 0u8, 255u8))
  var f2 = Image.new_rgba(16u32, 12u32, rgba(0u8, 0u8, 255u8, 255u8))
  (inout f2).fill_rect(2u32, 2u32, 6u32, 6u32, rgba(255u8, 255u8, 0u8, 255u8))
  var enc_frames: List[Image] = List.empty()
  (inout enc_frames).push(f0)
  (inout enc_frames).push(f1)
  (inout enc_frames).push(f2)
  let gif_bytes = gif_encode_rgba(enc_frames, 12u16, 0u16)?
  let dec = gif_decode(gif_bytes)?
  assert dec.len() == 3usize
  assert dec[0usize].delay_cs == 12u16 && dec[0usize].image.get_pixel(0u32, 0u32) == rgba(255u8, 0u8, 0u8, 255u8)
  assert dec[1usize].image.get_pixel(0u32, 0u32) == rgba(0u8, 255u8, 0u8, 255u8)
  assert dec[2usize].image.get_pixel(0u32, 0u32) == rgba(0u8, 0u8, 255u8, 255u8)
  assert dec[2usize].image.get_pixel(4u32, 4u32) == rgba(255u8, 255u8, 0u8, 255u8)

  /* Interlaced + disposal=2 & disposal=3 smoke tests */
  let il_gif = make_minimal_gif(4u32, 9u32, 2usize, 2u8, false, true, 2u8)
  let il_dec = gif_decode(il_gif)?
  assert il_dec.len() == 2usize && il_dec[0usize].delay_cs == 7u16
  assert il_dec[0usize].image.get_pixel(3u32, 8u32) == rgba(255u8, 0u8, 0u8, 255u8)
  assert il_dec[1usize].image.get_pixel(3u32, 8u32) == rgba(0u8, 0u8, 255u8, 255u8)

  let d3_gif = make_minimal_gif(4u32, 4u32, 2usize, 2u8, false, false, 3u8)
  let d3_dec = gif_decode(d3_gif)?
  assert d3_dec.len() == 2usize

  /* Dimension bomb (20000x20000) rejected by default GifLimits */
  var dim_bomb = Bytes.empty()
  for c in [0x47u8, 0x49u8, 0x46u8, 0x38u8, 0x39u8, 0x61u8] { (inout dim_bomb).push(c) }
  push_u16_le(inout dim_bomb, 20000u32)
  push_u16_le(inout dim_bomb, 20000u32)
  (inout dim_bomb).push(0u8); (inout dim_bomb).push(0u8); (inout dim_bomb).push(0u8)
  assert gif_decode(dim_bomb).is_err()

  /* Frame-count bomb: 20 frames rejected under max_frames=5, accepted under default */
  let many_frames = make_minimal_gif(2u32, 2u32, 20usize, 2u8, false, false, 0u8)
  let ok_20 = gif_decode(many_frames)?
  assert ok_20.len() == 20usize
  assert gif_decode_with_limits(many_frames, GifLimits(max_frames: 5usize)).is_err()

  /* LZW output bomb: 20 * 4 = 80 pixels rejected under max_lzw_output=32 */
  assert gif_decode_with_limits(many_frames, GifLimits(max_lzw_output: 32usize)).is_err()

  /* Invalid min_code_size (1 and 9) rejected */
  let bad_cs1 = make_minimal_gif(2u32, 2u32, 1usize, 1u8, false, false, 0u8)
  let bad_cs9 = make_minimal_gif(2u32, 2u32, 1usize, 9u8, false, false, 0u8)
  assert gif_decode(bad_cs1).is_err()
  assert gif_decode(bad_cs9).is_err()

  /* Corrupted out-of-range LZW code rejected */
  let bad_lzw = make_minimal_gif(2u32, 2u32, 1usize, 2u8, true, false, 0u8)
  assert gif_decode(bad_lzw).is_err()

  /* RGBA canvas amplification bomb: large canvas + tiny 1x1 sub-frames */
  var amp = Bytes.empty()
  for c in [0x47u8, 0x49u8, 0x46u8, 0x38u8, 0x39u8, 0x61u8] { (inout amp).push(c) }
  push_u16_le(inout amp, 256u32)
  push_u16_le(inout amp, 256u32)
  (inout amp).push(0x80u8); (inout amp).push(0u8); (inout amp).push(0u8)
  for c in [255u8, 0u8, 0u8, 0u8, 0u8, 255u8] { (inout amp).push(c) }
  var ai = 0usize
  while ai < 20usize {
    (inout amp).push(0x2cu8)
    push_u16_le(inout amp, 0u32); push_u16_le(inout amp, 0u32)
    push_u16_le(inout amp, 1u32); push_u16_le(inout amp, 1u32)
    (inout amp).push(0u8)
    (inout amp).push(2u8) /* min_cs = 2 */
    /* 3-bit codes: clear(4), idx(0), eoi(5) -> 0b101_000_100 = 0x144 (2 bytes: 0x44, 0x01) */
    (inout amp).push(2u8); (inout amp).push(0x44u8); (inout amp).push(0x01u8); (inout amp).push(0u8)
    ai += 1usize
  }
  (inout amp).push(0x3bu8)
  /* 20 * 256 KiB = 5 MiB > max_output_bytes (1 MiB), even though total_lzw_out == 20 B */
  assert gif_decode_with_limits(amp, GifLimits(max_pixels: 65536usize, max_lzw_output: 1024usize, max_output_bytes: 1048576usize)).is_err()

  /* Default 256 MiB cap rejects 8192x8192 x 2 1x1 frames (512 MiB > 256 MiB) before frame 2 alloc */
  var amp_def = Bytes.empty()
  for c in [0x47u8, 0x49u8, 0x46u8, 0x38u8, 0x39u8, 0x61u8] { (inout amp_def).push(c) }
  push_u16_le(inout amp_def, 8192u32)
  push_u16_le(inout amp_def, 8192u32)
  (inout amp_def).push(0x80u8); (inout amp_def).push(0u8); (inout amp_def).push(0u8)
  for c in [255u8, 0u8, 0u8, 0u8, 0u8, 255u8] { (inout amp_def).push(c) }
  var adi = 0usize
  while adi < 2usize {
    (inout amp_def).push(0x2cu8)
    push_u16_le(inout amp_def, 0u32); push_u16_le(inout amp_def, 0u32)
    push_u16_le(inout amp_def, 1u32); push_u16_le(inout amp_def, 1u32)
    (inout amp_def).push(0u8); (inout amp_def).push(2u8)
    (inout amp_def).push(2u8); (inout amp_def).push(0x44u8); (inout amp_def).push(0x01u8); (inout amp_def).push(0u8)
    adi += 1usize
  }
  (inout amp_def).push(0x3bu8)
  assert gif_decode(amp_def).is_err()
}

/* ---- 3. Font limits ---- */
fn test_font_limits(ttf_path: String) io fails String -> Unit {
  let raw_s = read_to_string(ttf_path) else { fail "cannot read synthetic ttf" }
  let raw = Bytes.from_string(raw_s)

  /* Valid load + rasterize glyph 'A' (1 contour, 3 pts) and 'B' (4 contours, 12 pts) */
  let f_ok = Font.from_bytes(raw)?
  assert f_ok.num_glyphs() == 15u16
  let _ = f_ok.rasterize_glyph(1u32, 24.0f32)?
  let _ = f_ok.rasterize_glyph(2u32, 24.0f32)?
  let _ = f_ok.rasterize_glyph(3u32, 24.0f32)?

  /* Cyclic compound glyph 4 -> 5 -> 4 rejected by default max_composite_depth=16 */
  assert f_ok.rasterize_glyph(4u32, 24.0f32).is_err()
  /* Diamond DAG glyph 7 (depth 8 <= 16, fanout 3 <= 256, 3^8 = 6561 cumulative visits) rejected! */
  assert f_ok.rasterize_glyph(7u32, 24.0f32).is_err()

  /* max_bytes rejection */
  assert Font.from_bytes_with_limits(raw, FontLimits(max_bytes: 32usize)).is_err()
  /* max_tables rejection (font has 7 tables) */
  assert Font.from_bytes_with_limits(raw, FontLimits(max_tables: 3usize)).is_err()
  /* max_glyphs rejection (font has 7 glyphs) */
  assert Font.from_bytes_with_limits(raw, FontLimits(max_glyphs: 3u16)).is_err()

  /* max_contours rejection: glyph 2 has 4 contours */
  let f_c = Font.from_bytes_with_limits(raw, FontLimits(max_contours: 2usize))?
  let _ = f_c.rasterize_glyph(1u32, 24.0f32)?
  assert f_c.rasterize_glyph(2u32, 24.0f32).is_err()

  /* max_points rejection: glyph 2 has 12 points */
  let f_p = Font.from_bytes_with_limits(raw, FontLimits(max_points: 6usize))?
  let _ = f_p.rasterize_glyph(1u32, 24.0f32)?
  assert f_p.rasterize_glyph(2u32, 24.0f32).is_err()

  /* max_composite_depth rejection: glyph 3 has depth 1, rejected when max_composite_depth=0 */
  let f_d = Font.from_bytes_with_limits(raw, FontLimits(max_composite_depth: 0u32))?
  assert f_d.rasterize_glyph(3u32, 24.0f32).is_err()

  /* max_composite_components rejection: glyph 6 has 10 components */
  let f_comp = Font.from_bytes_with_limits(raw, FontLimits(max_composite_components: 4u32))?
  let _ = f_comp.rasterize_glyph(3u32, 24.0f32)?
  assert f_comp.rasterize_glyph(6u32, 24.0f32).is_err()
}

/* ---- 4. FLAC limits ---- */
fn test_flac_limits() fails String -> Unit {
  assert FLAC_MAX_METADATA_BYTES == 1048576usize

  /* Encode 32768 samples (64 KiB of 16-bit mono silence) — compresses to tiny constant-subframe FLAC! */
  let pcm = std.rt.zeroed_bytes(65536usize)
  let fmt = FlacFormat.new(44100u32, 1u32, 16u32)
  var opts = FlacEncodeOptions.with_level(0u32)
  opts.block_size = 4096u32
  let fl = flac_encode(pcm, fmt, opts)?
  assert fl.len() < 1024usize

  /* Valid decode under defaults */
  let dec = flac_decode(fl)?
  assert dec.pcm.len() == 65536usize

  /* max_decoded_bytes rejection (64 KiB > 8 KiB) */
  assert flac_decode_with_limits(fl, FlacLimits(max_decoded_bytes: 8192usize)).is_err()
  /* Streaming FlacDecoder.next_frame() & cleared decode_into() MUST enforce cumulative max_decoded_bytes! */
  var sdec = FlacDecoder.from_bytes_with_limits(fl, FlacLimits(max_decoded_bytes: 8192usize))
  var s_hit_err = false
  var s_bytes = 0usize
  loop {
    match sdec.next_frame() {
      .ok(opt) {
        match opt {
          .some(fr) { s_bytes += fr.pcm.len() }
          .none { break }
        }
      }
      .err(_) {
        s_hit_err = true
        break
      }
    }
  }
  assert s_hit_err && s_bytes <= 8192usize

  var sdec2 = FlacDecoder.from_bytes_with_limits(fl, FlacLimits(max_decoded_bytes: 8192usize))
  var s2_hit_err = false
  var s2_bytes = 0usize
  loop {
    var scratch = Bytes.empty()
    match sdec2.decode_into(inout scratch) {
      .ok(opt) {
        match opt {
          .some(_) { s2_bytes += scratch.len() }
          .none { break }
        }
      }
      .err(_) {
        s2_hit_err = true
        break
      }
    }
  }
  assert s2_hit_err && s2_bytes <= 8192usize

  /* max_frames rejection (8 frames > 2) */
  assert flac_decode_with_limits(fl, FlacLimits(max_frames: 2usize)).is_err()
  /* max_block_size rejection (4096 > 1024) */
  assert flac_decode_with_limits(fl, FlacLimits(max_block_size: 1024u32)).is_err()

  /* Metadata bomb 1: tiny 46-byte buffer declaring a 2 MiB PADDING block rejected immediately */
  var meta_hdr_bomb = Bytes.empty()
  /* Copy fLaC + 38-byte STREAMINFO, clear its is-last bit */
  for i in 0usize..42usize { (inout meta_hdr_bomb).push(fl[i]) }
  meta_hdr_bomb[4usize] = meta_hdr_bomb[4usize] & 0x7fu8
  /* Add last PADDING block (type 1 | 0x80) declaring len = 2 MiB (0x200000) */
  (inout meta_hdr_bomb).push(0x81u8)
  (inout meta_hdr_bomb).push(0x20u8)
  (inout meta_hdr_bomb).push(0x00u8)
  (inout meta_hdr_bomb).push(0x00u8)
  assert flac_read_metadata(meta_hdr_bomb).is_err()
  assert flac_decode(meta_hdr_bomb).is_err()

  /* Metadata bomb 2: complete valid FLAC with 1 MiB + 16 B PADDING block */
  let pad_len = 1048592usize
  var big_meta = Bytes.with_capacity(fl.len() + 4usize + pad_len)
  for i in 0usize..42usize { (inout big_meta).push(fl[i]) }
  big_meta[4usize] = big_meta[4usize] & 0x7fu8
  /* PADDING block header (last = true, type = 1, len = pad_len) */
  (inout big_meta).push(0x81u8)
  (inout big_meta).push(to_u8((pad_len >> 16usize) & 255usize))
  (inout big_meta).push(to_u8((pad_len >> 8usize) & 255usize))
  (inout big_meta).push(to_u8(pad_len & 255usize))
  let zeros = std.rt.zeroed_bytes(pad_len)
  (inout big_meta).extend(zeros)
  /* Append audio frames after original STREAMINFO (offset 42) */
  let tail = fl.copy_range(42usize, fl.len() - 42usize)
  (inout big_meta).extend(tail)

  /* Default 1 MiB metadata cap rejects it; raising max_metadata_bytes accepts it! */
  assert flac_decode(big_meta).is_err()
  assert flac_read_metadata(big_meta).is_err()
  let _ = flac_read_metadata_with_limits(big_meta, 2097152usize)?
  let ok_big = flac_decode_with_limits(big_meta, FlacLimits(max_metadata_bytes: 2097152usize))?
  assert ok_big.pcm.len() == 65536usize
}

/* ---- 5. WAV limits ---- */
fn test_wav_limits(wav_path: String) io fails String -> Unit {
  var xs: List[F32] = List.filled(2048usize, 0.25f32) /* 1024 stereo frames */
  let w = wav_from_f32(xs, WavSpec.pcm(2, 48000, 16)) else { fail "wav_from_f32 failed" }
  let raw = wav_encode(w) else { fail "wav_encode failed" }

  /* Valid decode & file read with limits */
  let dec = wav_decode(raw) else { fail "wav_decode failed" }
  assert dec.frames == 1024
  let _ = wav_write_file(wav_path, w) else { fail "wav_write_file failed" }
  let dec_file = wav_read_file(wav_path) else { fail "wav_read_file failed" }
  assert dec_file.frames == 1024
  assert wav_read_file_with_limits(wav_path, WavLimits(max_file_bytes: 128usize)).is_err()

  /* Individual limit rejections */
  assert wav_decode_with_limits(raw, WavLimits(max_file_bytes: 128usize)).is_err()
  assert wav_decode_with_limits(raw, WavLimits(max_channels: 1)).is_err()
  assert wav_decode_with_limits(raw, WavLimits(max_sample_rate: 44100)).is_err()
  assert wav_decode_with_limits(raw, WavLimits(max_frames: 512)).is_err()
  assert wav_decode_with_limits(raw, WavLimits(max_data_bytes: 1024usize)).is_err()

  /* Chunk-flood bomb: valid RIFF header + 32 empty JUNK chunks before fmt/data */
  let body = raw.copy_range(12usize, raw.len() - 12usize)
  let n_junk = 32usize
  let new_riff_sz = to_u32(4usize + n_junk * 8usize + body.len())
  var flood = Bytes.with_capacity(12usize + n_junk * 8usize + body.len())
  for c in [82u8, 73u8, 70u8, 70u8] { (inout flood).push(c) }
  push_u32_le(inout flood, new_riff_sz)
  for c in [87u8, 65u8, 86u8, 69u8] { (inout flood).push(c) }
  var ji = 0usize
  while ji < n_junk {
    /* JUNK chunk, size 0 */
    for c in [74u8, 85u8, 78u8, 75u8, 0u8, 0u8, 0u8, 0u8] { (inout flood).push(c) }
    ji += 1usize
  }
  (inout flood).extend(body)

  /* Accepted with default max_chunks=4096, rejected with max_chunks=10 */
  let dec_f = wav_decode(flood) else { fail "wav flood default should pass" }
  assert dec_f.frames == 1024
  assert wav_decode_with_limits(flood, WavLimits(max_chunks: 10usize)).is_err()
}

fn unwrap_ok(name: String, r: Result[Unit, String]) io -> Unit {
  match r {
    .ok(_) {}
    .err(e) {
      println("ERR|" + name + "|" + e)
      assert false
    }
  }
}

fn main() io -> Unit {
  let args = std.env.args()
  assert args.len() >= 3usize
  let ttf_path = args[1usize]
  let wav_path = args[2usize]
  let base_live = heap_live_count()

  unwrap_ok("png", test_png_limits())
  assert heap_live_count() == base_live
  println("PNG_LIMITS=OK")

  unwrap_ok("gif", test_gif_limits())
  assert heap_live_count() == base_live
  println("GIF_LIMITS=OK")

  unwrap_ok("font", test_font_limits(ttf_path))
  assert heap_live_count() == base_live
  println("FONT_LIMITS=OK")

  unwrap_ok("flac", test_flac_limits())
  assert heap_live_count() == base_live
  println("FLAC_LIMITS=OK")

  unwrap_ok("wav", test_wav_limits(wav_path))
  assert heap_live_count() == base_live
  println("WAV_LIMITS=OK")

  let delta_live = heap_live_count() - base_live
  println("MEDIA_LIMITS_LIVE={delta_live}")
}
'''


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", default=str(ROOT / "build" / "sweat-stage2"))
    args = ap.parse_args()
    compiler = args.compiler
    qemu_a64 = find_qemu_aarch64()

    with tempfile.TemporaryDirectory(prefix="sweat_media_limits_") as td:
        tdir = Path(td)
        ttf_path = tdir / "synth.ttf"
        ttf_path.write_bytes(build_synthetic_ttf())
        wav_path = tdir / "probe.wav"
        src_path = tdir / "harness.swt"
        src_path.write_text(HARNESS_SRC)

        # ---- x86-64 --release ----
        bin_x64 = tdir / "harness_x64"
        res = subprocess.run(
            [compiler, "build", str(src_path), "--release", "--no-cache", "-o", str(bin_x64)],
            cwd=str(ROOT), capture_output=True, text=True, timeout=180,
        )
        check(res.returncode == 0, "build media_limits harness x86-64 --release (@forbid(unsafe))", res.stdout + res.stderr)
        if res.returncode == 0:
            assert_zero_libc_pie(bin_x64)
            check(True, "media_limits x86-64 is zero-libc static PIE / NX stack")
            r = subprocess.run([str(bin_x64), str(ttf_path), str(wav_path)], cwd=str(ROOT), capture_output=True, text=True, timeout=120)
            ok = r.returncode == 0
            for tag in ("PNG_LIMITS=OK", "GIF_LIMITS=OK", "FONT_LIMITS=OK", "FLAC_LIMITS=OK", "WAV_LIMITS=OK", "MEDIA_LIMITS_LIVE=0"):
                check(ok and tag in r.stdout, f"x86-64 {tag}", r.stderr + r.stdout)

        # ---- AArch64 --release ----
        bin_a64 = tdir / "harness_a64"
        res = subprocess.run(
            [compiler, "build", str(src_path), "--target", "aarch64-linux", "--release", "--no-cache", "-o", str(bin_a64)],
            cwd=str(ROOT), capture_output=True, text=True, timeout=180,
        )
        check(res.returncode == 0, "build media_limits harness aarch64 --release (@forbid(unsafe))", res.stdout + res.stderr)
        if res.returncode == 0 and qemu_a64:
            assert_zero_libc_pie(bin_a64)
            r = subprocess.run([qemu_a64, str(bin_a64), str(ttf_path), str(wav_path)], cwd=str(ROOT), capture_output=True, text=True, timeout=180)
            ok = r.returncode == 0
            for tag in ("PNG_LIMITS=OK", "GIF_LIMITS=OK", "FONT_LIMITS=OK", "FLAC_LIMITS=OK", "WAV_LIMITS=OK", "MEDIA_LIMITS_LIVE=0"):
                check(ok and tag in r.stdout, f"aarch64 QEMU {tag}", r.stderr + r.stdout)

    print(f"\ntest_media_limits summary: {PASS} passed, {FAIL} failed")
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
