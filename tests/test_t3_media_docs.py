#!/usr/bin/env python3
"""Comprehensive test, cross-verification, adversarial fuzz (340+ hostile inputs),
benchmark, and binary-invariant suite for Wave C Tier 3 Track 2:
  - std.image (PNG RFC 2083 & Baseline JPEG SOF0)
  - std.font  (TrueType/OpenType .ttf parser & anti-aliased scanline rasterizer)
  - std.pdf   (PDF 1.7 writer & reader)
"""

import argparse
import io
import math
import os
import random
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import zlib

from PIL import Image as PILImage

from elf_checks import assert_zero_libc_pie

def font_fixture(filename, fallback):
    for directory in ("/usr/share/fonts/Adwaita", "/usr/share/fonts/truetype/adwaita"):
        path = os.path.join(directory, filename)
        if os.path.isfile(path):
            return path
    return os.path.join("/usr/share/fonts/truetype/liberation", fallback)


MONO_FONT = font_fixture("AdwaitaMono-Regular.ttf", "LiberationMono-Regular.ttf")
SANS_FONT = font_fixture("AdwaitaSans-Regular.ttf", "LiberationSans-Regular.ttf")
ITALIC_FONT = font_fixture("AdwaitaSans-Italic.ttf", "LiberationSans-Italic.ttf")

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


def png_chunk(ctype: bytes, data: bytes) -> bytes:
    crc = zlib.crc32(ctype + data) & 0xFFFFFFFF
    return struct.pack(">I", len(data)) + ctype + data + struct.pack(">I", crc)


def make_custom_png(width, height, bit_depth, color_type, raw_rows, filter_type=0, plte=None, trns=None, split_idat=False):
    """Craft a PNG with exact filter_type (0..4) and optional multi-IDAT."""
    sig = b"\x89PNG\r\n\x1a\n"
    ihdr = struct.pack(">IIBBBBB", width, height, bit_depth, color_type, 0, 0, 0)
    ch_map = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}
    bpp = max(1, (ch_map[color_type] * bit_depth + 7) // 8)

    def paeth(a, b, c):
        p = a + b - c
        pa, pb, pc = abs(p - a), abs(p - b), abs(p - c)
        if pa <= pb and pa <= pc:
            return a
        return b if pb <= pc else c

    filt_buf = bytearray()
    prev = bytes(len(raw_rows[0]))
    for y, row in enumerate(raw_rows):
        filt_buf.append(filter_type)
        for i, x in enumerate(row):
            a = row[i - bpp] if i >= bpp else 0
            b = prev[i] if y > 0 else 0
            c = prev[i - bpp] if (y > 0 and i >= bpp) else 0
            if filter_type == 0:
                filt_buf.append(x)
            elif filter_type == 1:
                filt_buf.append((x - a) & 255)
            elif filter_type == 2:
                filt_buf.append((x - b) & 255)
            elif filter_type == 3:
                filt_buf.append((x - ((a + b) >> 1)) & 255)
            elif filter_type == 4:
                filt_buf.append((x - paeth(a, b, c)) & 255)
        prev = row

    comp = zlib.compress(bytes(filt_buf), 6)
    chunks = [png_chunk(b"IHDR", ihdr)]
    if plte is not None:
        chunks.append(png_chunk(b"PLTE", plte))
    if trns is not None:
        chunks.append(png_chunk(b"tRNS", trns))
    if split_idat and len(comp) > 10:
        mid = len(comp) // 2
        chunks.append(png_chunk(b"IDAT", comp[:mid]))
        chunks.append(png_chunk(b"IDAT", comp[mid:]))
    else:
        chunks.append(png_chunk(b"IDAT", comp))
    chunks.append(png_chunk(b"IEND", b""))
    return sig + b"".join(chunks)


def test_png_and_image(sweat_bin, td):
    print("\n=== 1. std.image: Helpers & PNG (All Color Types, 5 Filters, Adam7, Multi-IDAT) ===")
    png_cases = []
    # Color type 6 RGBA with all 5 filters + multi-IDAT
    w, h = 19, 13
    rgba_rows = []
    for y in range(h):
        row = bytearray()
        for x in range(w):
            row.extend([(x * 13 + y * 7) & 255, (x * 5 + y * 19) & 255, (x * 23 ^ y * 11) & 255, 255 if (x + y) % 3 else 128])
        rgba_rows.append(bytes(row))
    for f in range(5):
        p = make_custom_png(w, h, 8, 6, rgba_rows, filter_type=f, split_idat=(f == 4))
        png_cases.append((f"rgba8_filter{f}", p))

    # Color type 0 Grayscale (1, 2, 4, 8, 16-bit)
    for bd, mode in [(1, "1"), (8, "L")]:
        im = PILImage.new(mode, (17, 11))
        for y in range(11):
            for x in range(17):
                im.putpixel((x, y), 1 if ((x + y) % 2 == 0) else 0 if mode == "1" else ((x * 15 + y * 21) & 255))
        buf = io.BytesIO()
        im.save(buf, format="PNG")
        png_cases.append((f"gray{bd}", buf.getvalue()))

    # Grayscale 2-bit & 4-bit & 16-bit crafted directly
    g4_rows = [bytes([((x * 2) << 4) | ((x * 2 + 1) & 15) for x in range(8)]) for _ in range(5)]
    png_cases.append(("gray4", make_custom_png(16, 5, 4, 0, g4_rows, filter_type=0)))
    g16_rows = [b"".join(struct.pack(">H", ((x * 4000 + y * 2000) & 65535)) for x in range(9)) for y in range(7)]
    png_cases.append(("gray16", make_custom_png(9, 7, 16, 0, g16_rows, filter_type=1)))

    # Color type 2 RGB (8-bit + tRNS, 16-bit)
    rgb8_rows = [bytes([(x * 30) & 255, (y * 40) & 255, ((x + y) * 20) & 255] * 1) for y in range(6) for _ in [0]]
    rgb8_rows = [b"".join(bytes([(x * 30) & 255, (y * 40) & 255, 100]) for x in range(8)) for y in range(6)]
    png_cases.append(("rgb8_trns", make_custom_png(8, 6, 8, 2, rgb8_rows, filter_type=2, trns=struct.pack(">HHH", 0, 0, 100))))

    # Color type 3 Indexed + PLTE + tRNS (8-bit & 4-bit)
    plte = bytes([255, 0, 0, 0, 255, 0, 0, 0, 255, 255, 255, 0])
    trns = bytes([255, 128, 64, 0])
    idx8_rows = [bytes([(x + y) % 4 for x in range(12)]) for y in range(8)]
    png_cases.append(("indexed8_trns", make_custom_png(12, 8, 8, 3, idx8_rows, filter_type=3, plte=plte, trns=trns)))

    # Color type 4 GrayAlpha (8-bit)
    ga8_rows = [b"".join(bytes([(x * 25) & 255, (y * 35) & 255]) for x in range(10)) for y in range(7)]
    png_cases.append(("grayalpha8", make_custom_png(10, 7, 8, 4, ga8_rows, filter_type=4)))

    # Adam7 Interlaced RGBA & RGB via PIL (interlace=1)
    for mode, name in [("RGBA", "adam7_rgba"), ("RGB", "adam7_rgb"), ("L", "adam7_gray")]:
        im = PILImage.new(mode, (23, 19))
        for y in range(19):
            for x in range(23):
                if mode == "RGBA":
                    im.putpixel((x, y), ((x * 11) & 255, (y * 13) & 255, ((x ^ y) * 9) & 255, 200))
                elif mode == "RGB":
                    im.putpixel((x, y), ((x * 11) & 255, (y * 13) & 255, ((x + y) * 7) & 255))
                else:
                    im.putpixel((x, y), (x * 9 + y * 5) & 255)
        buf = io.BytesIO()
        im.save(buf, format="PNG", interlace=True)
        png_cases.append((name, buf.getvalue()))

    # Write all PNG fixtures and expected RGBA dumps
    for name, data in png_cases:
        with open(os.path.join(td, f"in_{name}.png"), "wb") as f:
            f.write(data)

    # Build Sweat harness to decode all fixtures, dump raw RGBA, test helpers, and encode PNG
    harness = """module main
use std.io (println)
use std.fs (read_to_string, write_string)
use std.rt (heap_live_count, to_int, to_u8, to_u32, to_usize)
use std.image (Image, rgba, png_decode, png_encode)

fn rd_bytes(path: String) io fails String -> Bytes {
  match read_to_string(path) {
    .ok(s) { Bytes.from_string(s) }
    .err(_) { fail "read failed: " + path }
  }
}

fn wr_bytes(path: String, ref bs: Bytes) io fails String -> Unit {
  match write_string(path, String.from_bytes(bs)) {
    .ok(_) {}
    .err(_) { fail "write failed: " + path }
  }
}

fn main() io fails String -> Unit {
  let base_live = heap_live_count()
  let names = [
    "rgba8_filter0", "rgba8_filter1", "rgba8_filter2", "rgba8_filter3", "rgba8_filter4",
    "gray1", "gray8", "gray4", "gray16", "rgb8_trns", "indexed8_trns", "grayalpha8",
    "adam7_rgba", "adam7_rgb", "adam7_gray"
  ]
  var i: USize = 0usize
  while i < 15usize {
    let nm = names[i]
    let raw = rd_bytes("DIR/in_" + nm + ".png")?
    let img = png_decode(raw)?
    wr_bytes("DIR/out_" + nm + ".rgba", img.pixels)?
    i += 1usize
  }

  /* Test Image helpers & png_encode roundtrip */
  var canvas = Image.new_rgba(32u32, 24u32, rgba(10u8, 20u8, 30u8, 255u8))
  canvas.fill_rect(4u32, 4u32, 12u32, 10u32, rgba(220u8, 50u8, 40u8, 255u8))
  var overlay = Image.new_rgba(8u32, 8u32, rgba(40u8, 200u8, 80u8, 128u8))
  canvas.blit(overlay, 8i32, 6i32)
  canvas.set_pixel(0u32, 0u32, rgba(255u8, 255u8, 255u8, 255u8))
  if canvas.get_pixel(0u32, 0u32) != rgba(255u8, 255u8, 255u8, 255u8) {
    fail "get_pixel mismatch"
  }
  let rn = canvas.resize_nearest(16u32, 12u32)
  let rb = canvas.resize_bilinear(48u32, 36u32)
  if rn.width != 16u32 || rb.width != 48u32 || canvas.to_rgb().len() != 32usize * 24usize * 3usize {
    fail "resize/to_rgb mismatch"
  }
  let enc = png_encode(canvas)?
  wr_bytes("DIR/sweat_encoded.png", enc)?
  let dec = png_decode(enc)?
  if dec.width != canvas.width || dec.height != canvas.height || dec.pixels.len() != canvas.pixels.len() {
    fail "png roundtrip size mismatch"
  }
  var k: USize = 0usize
  while k < dec.pixels.len() {
    if dec.pixels[k] != canvas.pixels[k] {
      fail "png roundtrip pixel mismatch"
    }
    k += 1usize
  }
  let after_live = heap_live_count()
  println("PNG_OK live_delta=" + String.from_int(to_int(after_live) - to_int(base_live)))
}
""".replace("DIR", td)

    ok, out, err = compile_and_run(sweat_bin, td, "test_png", harness)
    check(ok, "std.image PNG decode/encode harness ran cleanly", err)
    if not ok:
        return

    # Verify pixel-for-pixel against PIL for every fixture!
    for name, data in png_cases:
        pil_im = PILImage.open(io.BytesIO(data))
        if pil_im.mode == "I;16":
            # Pillow's I;16.convert("RGBA") clamps >255 instead of >> 8; compare exact high-byte gray
            raw16 = struct.unpack(f"<{pil_im.size[0] * pil_im.size[1]}H", pil_im.tobytes())
            expected = b"".join(bytes([v >> 8, v >> 8, v >> 8, 255]) for v in raw16)
        else:
            expected = pil_im.convert("RGBA").tobytes()
        with open(os.path.join(td, f"out_{name}.rgba"), "rb") as f:
            got = f.read()
        check(got == expected, f"PNG pixel-for-pixel match: {name} ({pil_im.size[0]}x{pil_im.size[1]})",
              f"len got={len(got)} exp={len(expected)}" if got != expected else "")

    # Verify Sweat-encoded PNG decodes cleanly in PIL!
    pil_enc = PILImage.open(os.path.join(td, "sweat_encoded.png"))
    check(pil_enc.size == (32, 24) and pil_enc.mode == "RGBA" and pil_enc.getpixel((0, 0)) == (255, 255, 255, 255),
          "Sweat png_encode verified by PIL/Pillow (32x24 RGBA)")


def compute_psnr(b1: bytes, b2: bytes) -> float:
    assert len(b1) == len(b2)
    mse = sum((a - b) * (a - b) for a, b in zip(b1, b2)) / len(b1)
    if mse == 0:
        return 99.0
    return 10.0 * math.log10((255.0 * 255.0) / mse)


def test_jpeg(sweat_bin, td):
    print("\n=== 2. std.image: Baseline JPEG (4:4:4, 4:2:2, 4:2:0, Grayscale, DRI/RST, Encoder) ===")
    # Generate smooth + gradient test image 64x48
    im = PILImage.new("RGB", (64, 48))
    for y in range(48):
        for x in range(64):
            im.putpixel((x, y), ((x * 4) & 255, (y * 5) & 255, ((x * 2 + y * 3) & 255)))
    jpg_cases = []
    for sub, name in [(0, "ycbcr444"), (1, "ycbcr422"), (2, "ycbcr420")]:
        buf = io.BytesIO()
        im.save(buf, format="JPEG", quality=92, subsampling=sub)
        jpg_cases.append((name, buf.getvalue()))
    # Grayscale JPEG
    buf = io.BytesIO()
    im.convert("L").save(buf, format="JPEG", quality=92)
    jpg_cases.append(("gray", buf.getvalue()))

    # DRI/RST restart interval JPEG via cjpeg if available
    if shutil.which("cjpeg"):
        ppm_path = os.path.join(td, "src.ppm")
        im.save(ppm_path)
        rst_path = os.path.join(td, "in_dri_rst.jpg")
        r = run_cmd(["cjpeg", "-quality", "90", "-restart", "2", "-outfile", rst_path, ppm_path])
        if r.returncode == 0:
            with open(rst_path, "rb") as f:
                jpg_cases.append(("dri_rst", f.read()))

    for name, data in jpg_cases:
        with open(os.path.join(td, f"in_{name}.jpg"), "wb") as f:
            f.write(data)

    # Use partial MCUs on both axes and a non-default IFD offset.
    buf = io.BytesIO()
    im.crop((0, 0, 19, 11)).save(buf, format="JPEG", subsampling=2)
    frame = buf.getvalue()

    def app1(payload):
        return b"\xff\xe1" + struct.pack(">H", len(payload) + 2) + payload

    def exif(value, order="<", kind=3, count=1, offset=10):
        magic = b"II" if order == "<" else b"MM"
        header = struct.pack(order + "HI2xH", 42, offset, 2)
        width = struct.pack(order + "HHII", 0x100, 4, 1, 19)
        tag = struct.pack(order + "HHIH2xI", 0x112, kind, count, value, 0)
        return b"Exif\0\0" + magic + header + width + tag

    rotations = [(b"", 1)]
    rotations += [(app1(exif(i, order)), i) for order in "<>" for i in range(1, 9)]
    rotations += [(app1(app), 1) for app in (
        exif(0), exif(9), exif(6, kind=4), exif(6, count=2),
        exif(6, offset=0xffffffff), exif(6)[:-7], b"Exif\0\0MM", b"other",
    )]
    rotations += [(app1(b"other") + app1(exif(6)) + app1(exif(2)), 6)]
    for i, (markers, _) in enumerate(rotations):
        with open(os.path.join(td, f"orient{i}.jpg"), "wb") as f:
            f.write(frame[:2] + markers + frame[2:])

    names_lit = ", ".join(f'"{nm}"' for nm, _ in jpg_cases)
    swapped = ", ".join("true" if orientation >= 5 else "false" for _, orientation in rotations)
    harness = f"""module main
use std.io (println)
use std.fs (read_to_string, write_string)
use std.rt (to_u8, to_int)
use std.image (Image, ImageLimits, rgba, jpeg_decode, jpeg_encode, jpeg_decode_oriented, jpeg_decode_oriented_with_limits)

fn rd_bytes(path: String) io fails String -> Bytes {{
  match read_to_string(path) {{
    .ok(s) {{ Bytes.from_string(s) }}
    .err(_) {{ fail "read failed: " + path }}
  }}
}}

fn wr_bytes(path: String, ref bs: Bytes) io fails String -> Unit {{
  match write_string(path, String.from_bytes(bs)) {{
    .ok(_) {{}}
    .err(_) {{ fail "write failed: " + path }}
  }}
}}

fn main() io fails String -> Unit {{
  let names = [{names_lit}]
  var i: USize = 0usize
  while i < {len(jpg_cases)}usize {{
    let nm = names[i]
    let raw = rd_bytes("{td}/in_" + nm + ".jpg")?
    let img = jpeg_decode(raw)?
    let rgb = img.to_rgb()
    wr_bytes("{td}/out_" + nm + ".rgb", rgb)?
    i += 1usize
  }}

  let lim = ImageLimits(max_width: 19u32, max_height: 11u32, max_pixels: 209usize, max_zlib_output: 0usize)
  let swapped = [{swapped}]
  for j in 0usize..{len(rotations)}usize {{
    let path = "{td}/orient" + String.from_int(to_int(j))
    let raw = rd_bytes(path + ".jpg")?
    let original = jpeg_decode(raw)?
    let display = jpeg_decode_oriented(raw)?
    assert original.width == 19u32 && original.height == 11u32
    if swapped[j] {{
      assert display.width == 11u32 && display.height == 19u32
    }} else {{
      assert display.width == 19u32 && display.height == 11u32
    }}
    match jpeg_decode_oriented_with_limits(raw, lim) {{
      .ok(_) {{ assert !swapped[j] }}
      .err(_) {{ assert swapped[j] }}
    }}
    wr_bytes(path + ".raw", original.pixels)?
    wr_bytes(path + ".rgba", display.pixels)?
  }}

  /* Build a 64x48 gradient image and encode with jpeg_encode */
  var src = Image.new(64u32, 48u32)
  var y: U32 = 0u32
  while y < 48u32 {{
    var x: U32 = 0u32
    while x < 64u32 {{
      src.set_pixel(x, y, rgba(to_u8((x * 4u32) & 255u32), to_u8((y * 5u32) & 255u32), to_u8(((x * 2u32 + y * 3u32) & 255u32)), 255u8))
      x += 1u32
    }}
    y += 1u32
  }}
  let jpg = jpeg_encode(src, 90u8)?
  wr_bytes("{td}/sweat_encoded.jpg", jpg)?
  let rt = jpeg_decode(jpg)?
  let rtr = rt.to_rgb()
  wr_bytes("{td}/sweat_rt.rgb", rtr)?
  println("JPEG_OK")
}}
"""
    ok, out, err = compile_and_run(sweat_bin, td, "test_jpeg", harness)
    check(ok, "std.image JPEG decode/encode harness ran cleanly", err)
    if not ok:
        return

    for name, data in jpg_cases:
        ref_rgb = PILImage.open(io.BytesIO(data)).convert("RGB").tobytes()
        with open(os.path.join(td, f"out_{name}.rgb"), "rb") as f:
            got_rgb = f.read()
        psnr = compute_psnr(ref_rgb, got_rgb)
        check(psnr >= 35.0, f"JPEG decode parity vs PIL: {name} (PSNR={psnr:.2f} dB)")

    # Transpose Sweat's decoded pixels so JPEG rounding cannot mask errors.
    with open(os.path.join(td, "orient0.raw"), "rb") as f:
        raw = f.read()
    baseline = PILImage.frombytes("RGBA", (19, 11), raw)
    ops = PILImage.Transpose
    transforms = (None, None, ops.FLIP_LEFT_RIGHT, ops.ROTATE_180, ops.FLIP_TOP_BOTTOM,
                  ops.TRANSPOSE, ops.ROTATE_270, ops.TRANSVERSE, ops.ROTATE_90)
    for i, (_, orientation) in enumerate(rotations):
        expected = baseline if orientation == 1 else baseline.transpose(transforms[orientation])
        with open(os.path.join(td, f"orient{i}.raw"), "rb") as src, \
                open(os.path.join(td, f"orient{i}.rgba"), "rb") as dst:
            check(src.read() == raw and dst.read() == expected.tobytes(),
                  f"JPEG raw and display pixels, EXIF case {i} (orientation {orientation})")

    # Verify Sweat-encoded JPEG with PIL AND djpeg!
    sweat_jpg = os.path.join(td, "sweat_encoded.jpg")
    pil_dec = PILImage.open(sweat_jpg).convert("RGB")
    psnr_pil = compute_psnr(im.tobytes(), pil_dec.tobytes())
    check(pil_dec.size == (64, 48) and psnr_pil >= 32.0,
          f"Sweat jpeg_encode decoded by PIL/Pillow (64x48, PSNR={psnr_pil:.2f} dB)")
    if shutil.which("djpeg"):
        r = run_cmd(["djpeg", "-outfile", os.path.join(td, "djpeg_out.ppm"), sweat_jpg])
        check(r.returncode == 0, "Sweat jpeg_encode verified by system djpeg")


def test_font(sweat_bin, td):
    print("\n=== 3. std.font: Real System TrueType Fonts (AdwaitaMono & AdwaitaSans) ===")
    harness = f"""module main
use std.io (println)
use std.fs (read_to_string, write_string)
use std.rt (heap_live_count, to_int, to_u32, to_u64)
use std.image (rgba, png_encode)
use std.font (Font)

fn rd_bytes(path: String) io fails String -> Bytes {{
  match read_to_string(path) {{
    .ok(s) {{ Bytes.from_string(s) }}
    .err(_) {{ fail "read failed: " + path }}
  }}
}}

fn wr_bytes(path: String, ref bs: Bytes) io fails String -> Unit {{
  match write_string(path, String.from_bytes(bs)) {{
    .ok(_) {{}}
    .err(_) {{ fail "write failed: " + path }}
  }}
}}

fn main() io fails String -> Unit {{
  var mono_bytes = rd_bytes("{MONO_FONT}")?
  let first = mono_bytes[0usize]
  let before = heap_live_count()
  let mono = Font.from_bytes(mono_bytes)?
  if heap_live_count() != before {{ fail "font retained another allocation" }}
  mono_bytes[0usize] = first ^ 255u8
  if mono_bytes[0usize] == first || mono.source_bytes()[0usize] != first {{ fail "font aliases input edits" }}
  mono_bytes[0usize] = first
  let sans_bytes = rd_bytes("{SANS_FONT}")?
  let sans = Font.from_bytes(sans_bytes)?
  let ital_bytes = rd_bytes("{ITALIC_FONT}")?
  let ital = Font.from_bytes(ital_bytes)?

  var snapshot = mono.source_bytes()
  if snapshot.as_string() != mono_bytes.as_string() {{ fail "font source mismatch" }}
  snapshot[0usize] = snapshot[0usize] ^ 255u8
  if snapshot[0usize] == first || mono.source_bytes().as_string() != mono_bytes.as_string() {{ fail "font source changed" }}
  let reopened = Font.from_bytes(mono.source_bytes())?
  if reopened.num_glyphs() != mono.num_glyphs() {{ fail "font round trip" }}

  let mm = mono.metrics(32.0f32)
  let sm = sans.metrics(36.0f32)
  println("MONO family=" + mono.family_name() + " glyphs=" + String.from_u64(to_u64(mono.num_glyphs())) + " upem=" + String.from_u64(to_u64(mono.units_per_em())))
  println("SANS family=" + sans.family_name() + " glyphs=" + String.from_u64(to_u64(sans.num_glyphs())) + " upem=" + String.from_u64(to_u64(sans.units_per_em())))
  println("ITAL family=" + ital.family_name() + " glyphs=" + String.from_u64(to_u64(ital.num_glyphs())))

  if mm.ascent <= 0.0f32 || mm.descent >= 0.0f32 || sm.line_height <= 0.0f32 {{
    fail "invalid font metrics"
  }}

  /* Verify ASCII & Unicode codepoints (including composite glyph 'e' with acute 0x00E9 & Omega 0x03A9) */
  let g_A = sans.glyph_id(65u32)
  let g_e_acute = sans.glyph_id(0x00e9u32)
  let g_omega = sans.glyph_id(0x03a9u32)
  if g_A == 0u32 || g_e_acute == 0u32 || g_omega == 0u32 {{
    fail "missing expected ASCII/Unicode glyphs in AdwaitaSans"
  }}

  /* Rasterize 'A' and composite 'e-acute' at 48px and verify smooth anti-aliased gradients */
  let bm_A = sans.rasterize_glyph(g_A, 48.0f32)?
  let bm_ea = sans.rasterize_glyph(g_e_acute, 48.0f32)?
  if bm_A.width == 0u32 || bm_A.height == 0u32 || bm_ea.width == 0u32 || bm_ea.height == 0u32 {{
    fail "empty rasterized glyph bitmap"
  }}
  let zero = sans.rasterize_glyph_at(g_A, 48.0f32, 0u8, 0u8)?
  if zero.alpha.as_string() != bm_A.alpha.as_string() || zero.bearing_x != bm_A.bearing_x || zero.bearing_y != bm_A.bearing_y {{
    fail "integer glyph positioning changed"
  }}
  let right = sans.rasterize_glyph_at(g_A, 48.0f32, 7u8, 0u8)?
  let down = sans.rasterize_glyph_at(g_e_acute, 48.0f32, 0u8, 7u8)?
  if right.advance_x != bm_A.advance_x || right.bearing_y != bm_A.bearing_y || right.bearing_x < bm_A.bearing_x || down.advance_x != bm_ea.advance_x || down.bearing_x != bm_ea.bearing_x || down.bearing_y > bm_ea.bearing_y {{
    fail "offset changed advance or moved a bearing in the wrong direction"
  }}
  if (right.alpha.as_string() == bm_A.alpha.as_string() && right.bearing_x == bm_A.bearing_x) || (down.alpha.as_string() == bm_ea.alpha.as_string() && down.bearing_y == bm_ea.bearing_y) {{
    fail "subpixel offset did not move glyph"
  }}
  let coarse = sans.rasterize_glyph_at_64(g_A, 48.0f32, 56u8, 0u8)?
  if coarse.alpha.as_string() != right.alpha.as_string() || coarse.bearing_x != right.bearing_x {{
    fail "legacy eighth offsets changed"
  }}
  let fine = sans.rasterize_glyph_at_64(g_A, 48.0f32, 1u8, 0u8)?
  let last = sans.rasterize_glyph_at_64(g_A, 48.0f32, 63u8, 63u8)?
  if fine.advance_x != zero.advance_x || last.advance_x != zero.advance_x || fine.alpha.as_string() == zero.alpha.as_string() {{
    fail "fine offset was lost or altered the advance"
  }}
  if sans.rasterize_glyph_at_64(g_A, 48.0f32, 64u8, 0u8).is_ok() || sans.rasterize_glyph_at_64(g_A, 48.0f32, 0u8, 255u8).is_ok() {{
    fail "out-of-range fine position"
  }}
  match sans.rasterize_glyph_at(g_A, 48.0f32, 8u8, 0u8) {{
    .ok(_) {{ fail "invalid x offset accepted" }}
    .err(_) {{}}
  }}
  match sans.rasterize_glyph_at(g_A, 48.0f32, 0u8, 255u8) {{
    .ok(_) {{ fail "invalid y offset accepted" }}
    .err(_) {{}}
  }}
  var partial_cnt: USize = 0usize
  var solid_cnt: USize = 0usize
  var i: USize = 0usize
  while i < bm_A.alpha.len() {{
    let a = bm_A.alpha[i]
    if a > 0u8 && a < 255u8 {{ partial_cnt += 1usize }}
    if a == 255u8 {{ solid_cnt += 1usize }}
    i += 1usize
  }}
  println("GLYPH_A " + String.from_u64(to_u64(bm_A.width)) + "x" + String.from_u64(to_u64(bm_A.height)) +
          " partial=" + String.from_u64(to_u64(partial_cnt)) + " solid=" + String.from_u64(to_u64(solid_cnt)))
  if partial_cnt < 10usize || solid_cnt < 10usize {{
    fail "glyph rasterization missing anti-aliased gradients or solid interior"
  }}

  /* Render text onto std.image.Image and encode as PNG */
  let img = sans.render_text("Sweat Zero-Libc TTF! éΩ", 36.0f32, rgba(20u8, 30u8, 50u8, 255u8), rgba(250u8, 250u8, 255u8, 255u8))?
  let png = png_encode(img)?
  wr_bytes("{td}/rendered_text.png", png)?
  println("FONT_OK img=" + String.from_u64(to_u64(img.width)) + "x" + String.from_u64(to_u64(img.height)))
}}
"""
    ok, out, err = compile_and_run(sweat_bin, td, "test_font", harness)
    check(ok, "std.font real AdwaitaMono/AdwaitaSans/AdwaitaSans-Italic rasterization", err)
    if not ok:
        return
    for line in out.strip().splitlines():
        print(f"         {line}")
    pil_im = PILImage.open(os.path.join(td, "rendered_text.png")).convert("RGBA")
    w, h = pil_im.size
    raw_px = pil_im.tobytes()
    fg_like = sum(1 for i in range(0, len(raw_px), 4) if raw_px[i] < 100)
    mid_aa = sum(1 for i in range(0, len(raw_px), 4) if 100 <= raw_px[i] <= 220)
    check(w > 200 and h > 30 and fg_like > 200 and mid_aa > 50,
          f"Rendered text PNG verified by PIL ({w}x{h}, fg={fg_like}, aa_edge={mid_aa})")


def test_pdf_jpeg(sweat_bin, td):
    """Exercise page resources, including inconsistent container metadata."""
    def jpeg(mode, color, progressive=False):
        buf = io.BytesIO()
        PILImage.new(mode, (32, 24), color).save(buf, "JPEG", progressive=progressive)
        return buf.getvalue()

    red = jpeg("RGB", (255, 0, 0))

    def resource(data=red, color=b"DeviceRGB", width=32, filters=b"/DCTDecode"):
        return (b"<< /Type /XObject /Subtype /Image /ColorSpace /%s /BitsPerComponent 8 "
                b"/Width %d /Height 24 /Filter %s /Length %d >>\nstream\n"
                % (color, width, filters, len(data))) + data + b"\nendstream"

    resources = [
        resource(),
        resource(jpeg("L", 115), b"DeviceGray", filters=b"[ /DCTDecode ]"),
        resource(color=b"DeviceGray"),
        resource(width=33),
        resource(width=31),
        resource(filters=b"[/DCTDecode /FlateDecode]"),
        resource(filters=b"/DCTDecode /DecodeParms << /ColorTransform 0 >>"),
        resource(filters=b"/DCTDecode /Decode [1 0 1 0 1 0]"),
        resource(red[:30]),
        resource(jpeg("RGB", (255, 0, 0), True)),
    ]
    refs = b" ".join(b"/I%d %d 0 R" % (i, i + 4) for i in range(len(resources)))
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 32 24] /Contents 4 0 R "
        b"/Resources << /XObject << " + refs + b" >> >> >>",
    ] + resources
    data = b"%PDF-1.7\n"
    xref = b"xref\n0 %d\n0000000000 65535 f \n" % (len(objects) + 1)
    for i, obj in enumerate(objects, 1):
        xref += b"%010d 00000 n \n" % len(data)
        data += b"%d 0 obj\n" % i + obj + b"\nendobj\n"
    with open(os.path.join(td, "photos.pdf"), "wb") as f:
        f.write(data + xref + b"trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n"
                % (len(objects) + 1, len(data)))

    harness = """module main
use std.fs (read_to_string)
use std.pdf (PdfDoc)

fn main() io fails String -> Unit {
  let raw = match read_to_string("ROOT/photos.pdf") {
    .ok(s) { Bytes.from_string(s) } .err(_) { fail "read" }
  }
  let doc = PdfDoc.from_bytes_with_limits(raw, 3072usize)?
  let rgb = doc.page_image(0usize, "I0", 768usize)?
  assert rgb.width == 32u32 && rgb.height == 24u32
  assert rgb.pixels[0usize] >= 250u8 && rgb.pixels[1usize] < 5u8 && rgb.pixels[3usize] == 255u8
  let gray = doc.page_image(0usize, "I1", 768usize)?
  assert gray.pixels[0usize] == 115u8 && gray.pixels[2usize] == 115u8
  assert doc.page_image(0usize, "I0", 767usize).is_err()
  assert doc.page_tokens(0usize, 200usize).is_err()
  let tight = PdfDoc.from_bytes_with_limits(raw, 3071usize)?
  assert tight.page_image(0usize, "I0", 768usize).is_err()
  let loose = PdfDoc.from_bytes_with_limits(raw, 8192usize)?
  for name in "I2 I3 I4 I5 I6 I7 I8 I9".split(" ") {
    if loose.page_image(0usize, name, 1024usize).is_ok() { fail "accepted " + name }
  }
}
""".replace("ROOT", td)
    ok, _, error = compile_and_run(sweat_bin, td, "pdf_jpeg", harness)
    check(ok, "PDF baseline RGB and gray JPEGs, budgets and unsupported formats", error)
    qemu = shutil.which("qemu-aarch64") or shutil.which("qemu-aarch64-static")
    if qemu:
        binary, error = compile_sweat(sweat_bin, td, "pdf_jpeg_arm", harness,
                                      extra_args=["--target", "aarch64-linux", "--release"])
        if error:
            check(False, "AArch64 PDF JPEG", error)
        else:
            run = run_cmd([qemu, binary], timeout=30)
            check(run.returncode == 0, "AArch64 PDF JPEG", run.stdout + run.stderr)


def test_pdf_smask(sweat_bin, td):
    """Straight alpha for all image paths, with hostile mask metadata and streams."""
    def image(data, color=b"DeviceGray", width=2, height=2, bits=8, options=b""):
        return (b"<< /Type /XObject /Subtype /Image /ColorSpace /%s /BitsPerComponent %d "
                b"/Width %d /Height %d %s /Length %d >>\nstream\n"
                % (color, bits, width, height, options, len(data))) + data + b"\nendstream"

    alpha = bytes([0, 55, 150, 255])
    gray = bytes([13, 29, 97, 111])
    rgb = bytes(range(12))
    photo = io.BytesIO()
    PILImage.new("RGB", (2, 2), (250, 0, 0)).save(photo, "JPEG", quality=100)
    masks = [
        image(alpha),  # 4 0 R
        image(zlib.compress(alpha), options=b"/Filter [/FlateDecode]"),
        image(alpha, width=1, height=4),
        image(alpha, bits=1),
        image(rgb, color=b"DeviceRGB"),
        image(alpha[:-1]),
        image(alpha + b"x"),
        image(zlib.compress(b"A" * 100000), options=b"/Filter /FlateDecode"),
        image(alpha, options=b"/SMask 4 0 R"),
        image(alpha, options=b"/Mask 4 0 R"),
        image(alpha, options=b"/Matte [0 0 0]"),
        image(alpha, options=b"/Decode [1 0]"),
        image(alpha, options=b"/DecodeParms << /Predictor 15 >>"),
        image(alpha, options=b"/ImageMask true"),
        image(photo.getvalue(), options=b"/Filter /DCTDecode"),
        image(alpha, options=b"/Filter /FlateDecode"),
    ]
    first = 4 + len(masks)
    resources = [
        image(rgb, color=b"DeviceRGB", options=b"/SMask 4 0 R"),
        image(zlib.compress(gray), options=b"/SMask 5 0 R /Filter /FlateDecode"),
        image(photo.getvalue(), color=b"DeviceRGB", options=b"/SMask 5 0 R /Filter /DCTDecode"),
        image(gray, options=b"/SMask null"),
    ]
    bad_refs = [b"%d 0 R" % i for i in range(6, first)]
    bad_refs.extend([b"4 1 R", b"999 0 R", b"0 0 R", b"[4 0 R]", b"/None"])
    bad_refs.append(b"%d 0 R" % (first + len(resources) + len(bad_refs)))  # self-reference
    resources.extend(image(gray, options=b"/SMask " + ref) for ref in bad_refs)
    refs = b" ".join(b"/I%d %d 0 R" % (i, i + first) for i in range(len(resources)))
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 32 24] "
        b"/Resources << /XObject << " + refs + b" >> >> >>",
    ] + masks + resources
    data = b"%PDF-1.7\n"
    xref = b"xref\n0 %d\n0000000000 65535 f \n" % (len(objects) + 1)
    for i, obj in enumerate(objects, 1):
        xref += b"%010d 00000 n \n" % len(data)
        data += b"%d 0 obj\n" % i + obj + b"\nendobj\n"
    with open(os.path.join(td, "mask.pdf"), "wb") as f:
        f.write(data + xref + b"trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n"
                % (len(objects) + 1, len(data)))

    harness = """module main
use std.fs (read_to_string)
use std.pdf (PdfDoc)

fn main() io fails String -> Unit {
  let raw = match read_to_string("ROOT/mask.pdf") {
    .ok(s) { Bytes.from_string(s) } .err(_) { fail "read" }
  }
  let doc = PdfDoc.from_bytes_with_limits(raw, 4096usize)?
  let rgb = doc.page_image(0usize, "I0", 4usize)?
  assert rgb.get_pixel(0u32,0u32) == 0x00010200u32
  assert rgb.get_pixel(1u32,0u32) == 0x03040537u32
  assert rgb.get_pixel(0u32,1u32) == 0x06070896u32
  assert rgb.get_pixel(1u32,1u32) == 0x090a0bffu32
  let gray = doc.page_image(0usize, "I1", 4usize)?
  assert gray.get_pixel(1u32,0u32) == 0x1d1d1d37u32
  let jpeg = doc.page_image(0usize, "I2", 4usize)?
  assert jpeg.pixels[0usize] > 245u8
  for i in 0usize..4usize {
    let a = i*4usize+3usize
    assert jpeg.pixels[a] == rgb.pixels[a] && gray.pixels[a] == rgb.pixels[a]
  }
  let opaque = doc.page_image(0usize, "I3", 4usize)?
  assert opaque.pixels[3usize] == 255u8 && opaque.pixels[7usize] == 255u8
  assert doc.page_image(0usize, "I0", 3usize).is_err()
  let tight = PdfDoc.from_bytes_with_limits(raw, 4usize)?
  assert tight.page_image(0usize, "I1", 4usize).is_err()
  for name in "BAD_REFS".split(" ") {
    if doc.page_image(0usize, name, 4usize).is_ok() { fail "accepted " + name }
  }
}
""".replace("ROOT", td).replace("BAD_REFS", " ".join(f"I{i}" for i in range(4, len(resources))))
    ok, _, error = compile_and_run(sweat_bin, td, "pdf_smask", harness)
    check(ok, "PDF soft masks preserve straight RGBA and reject invalid resources", error)
    qemu = shutil.which("qemu-aarch64") or shutil.which("qemu-aarch64-static")
    if qemu:
        binary, error = compile_sweat(sweat_bin, td, "pdf_smask_arm", harness,
                                      extra_args=["--target", "aarch64-linux", "--release"])
        if error:
            check(False, "AArch64 PDF soft masks", error)
        else:
            run = run_cmd([qemu, binary], timeout=30)
            check(run.returncode == 0, "AArch64 PDF soft masks", run.stdout + run.stderr)


def test_pdf_object_streams(sweat_bin, td):
    """Build the packed index independently, including invalid references."""
    objects = [b"<< /Type /Catalog /Pages 3 0 R >>",
               b"<< /Type /Pages /Count 1 /Kids [4 0 R] >>",
               b"<< /Type /Page /Parent 3 0 R /MediaBox [0 0 317 233] /Contents 5 0 R >>"]
    header = b"2 0 3 %d 4 %d " % (len(objects[0])+1, len(objects[0])+len(objects[1])+2)
    packed = header + b" ".join(objects)

    def fixture(name, *, slot=0, owner=1, predictor=False, corrupt=False, extra=b"", first=None):
        raw = b"%PDF-1.7\n"
        obj_stream = len(raw)
        first = len(header) if first is None else first
        payload = zlib.compress(packed)
        raw += (b"1 0 obj\n<< /Type /ObjStm /N 3 /First %d /Length %d /Filter /FlateDecode >>\n"
                b"stream\n" % (first, len(payload))) + payload + b"\nendstream\nendobj\n"
        content = len(raw)
        body = b"BT (packed) Tj ET"
        raw += b"5 0 obj\n<< /Length %d >>\nstream\n" % len(body) + body + b"\nendstream\nendobj\n"
        index = len(raw)
        rows = [struct.pack(">BHB", *entry) for entry in (
            (0, 0, 0), (1, obj_stream, 0), (2, owner, slot), (2, 1, 1),
            (2, 1, 2), (1, content, 0), (1, index, 0))]
        if predictor:
            prev = bytes(4)
            encoded = b""
            for row in rows:
                encoded += b"\x02" + bytes((a-b) % 256 for a, b in zip(row, prev))
                prev = row
            table = zlib.compress(encoded)
            extra += b" /Filter /FlateDecode /DecodeParms << /Predictor 12 /Columns 4 >>"
        else:
            table = b"".join(rows)
        if corrupt:
            table = table[:-1]
        raw += (b"6 0 obj\n<< /Type /XRef /Size 7 /Root 2 0 R /W [1 2 1] /Length %d " % len(table)
                + extra + b" >>\nstream\n" + table + b"\nendstream\nendobj\nstartxref\n%d\n%%%%EOF\n" % index)
        with open(os.path.join(td, name), "wb") as dest:
            dest.write(raw)

    fixture("plain", extra=b"/Index [0 2 2 5]")
    fixture("predict", predictor=True)
    fixture("wrong-slot", slot=2)
    fixture("nested", owner=3)
    fixture("short-index", corrupt=True)
    fixture("short-flate", predictor=True, corrupt=True)
    fixture("bad-header", first=1)
    fixture("overlap", extra=b"/Index [0 4 3 3]")
    fixture("encrypted", extra=b"/Encrypt 1 0 R")
    fixture("previous", extra=b"/Prev 7")
    # Preserve newest definitions across stream/table boundaries. Free rows
    # mask older packed objects and a hybrid supplement overrides placeholders.
    with open(os.path.join(td, "plain"), "rb") as src:
        base = src.read()
    prev = int(base.rsplit(b"startxref", 1)[1].split()[0])

    def save(name, data, offset):
        with open(os.path.join(td, name), "wb") as dest:
            dest.write(data + b"startxref\n%d\n%%%%EOF\n" % offset)

    def table(data, rows, trailer):
        out = data + b"xref\n"
        for oid, offset in rows:
            out += b"%d 1\n" % oid
            out += (b"%010d 00000 n \n" % offset if offset else b"0000000000 65535 f \n")
        return out + b"trailer\n<< /Size 8 " + trailer + b" >>\n"

    new = b"BT (latest) Tj ET"
    update = base + b"5 0 obj\n<< /Length %d >>\nstream\n" % len(new) + new + b"\nendstream\nendobj\n"
    save("mixed", table(update, [(5, len(base))], b"/Prev %d" % prev), len(update))
    save("removed", table(base, [(4, 0)], b"/Prev %d" % prev), len(base))
    save("cyclic", table(base, [(5, 0)], b"/Prev %d" % len(base)), len(base))

    def fragment(data, indices, rows, extra=b""):
        body = b"".join(struct.pack(">BHB", *r) for r in rows)
        return (data + b"7 0 obj\n<< /Type /XRef /Size 8 /W [1 2 1] /Index [" + indices
                + b"] /Length %d " % len(body) + extra + b" >>\nstream\n"
                + body + b"\nendstream\nendobj\n")

    rows = [(1, len(base), 0), (1, len(update), 0)]
    save("chain", fragment(update, b"5 1 7 1", rows, b"/Prev %d" % prev), len(update))
    save("self-link", fragment(update, b"5 1 7 1", rows, b"/Prev %d" % len(update)), len(update))
    prefix = base[:prev]
    supplement = fragment(prefix, b"2 3", [(2, 1, i) for i in range(3)])
    records = [(1, prefix.index(b"1 0 obj")), (2, 0), (3, 0), (4, 0),
               (5, prefix.index(b"5 0 obj")), (7, len(prefix))]
    hybrid = table(supplement, records, b"/Root 2 0 R /XRefStm %d" % len(prefix))
    save("hybrid", hybrid, len(supplement))
    save("bad-supplement", table(prefix, records, b"/Root 2 0 R /XRefStm 9999"), len(prefix))
    encrypted = base.replace(b"/Type /XRef", b"/Type /XRef /Encrypt 1 0 R")
    save("encrypted-older", table(encrypted, [(6, prev)], b"/Prev %d" % prev), len(encrypted))
    harness = r"""module main
use std.pdf (PdfDoc)
use std.fs (read_to_string)
fn load(name:String, limit:USize) io fails String -> PdfDoc {
  let text=match read_to_string("ROOT/"+name) { .ok(s) { s } .err(_) { fail "read" } }
  PdfDoc.from_bytes_with_limits(text.as_bytes(),limit)?
}
fn main() io fails String -> Unit {
  for name in "plain predict hybrid mixed chain".split(" ") {
    let doc=load(name,1024usize)?
    assert doc.page_count()==1usize
    let size=doc.page_size(0usize)?
    assert size.width==317.0 && size.height==233.0
    let page=doc.extract_page_text(0usize)?
    if name=="chain" || name=="mixed" { assert page.trim()=="latest" }
    else { assert page.trim()=="packed" }
    assert doc.reading_bytes().as_string().contains("2 0 obj")
    assert load(name,32usize).is_err()
  }
  for bad in "wrong-slot nested short-index short-flate bad-header overlap encrypted previous removed cyclic self-link bad-supplement encrypted-older".split(" ") {
    assert load(bad,1024usize).is_err()
  }
}
""".replace("ROOT", td)
    ok, _, error = compile_and_run(sweat_bin, td, "pdf_packed", harness)
    check(ok, "PDF packed pages, PNG prediction, bounded xref and bad object references", error)


def test_pdf_embedded(sweat_bin, td):
    # Deterministic fallback fixture: format 12 containing only ASCII A.
    # The original font stays intact. Only the test copy has a reduced cmap.
    with open(MONO_FONT, "rb") as f:
        limited = bytearray(f.read())
    records = struct.unpack_from(">H", limited, 4)[0]
    offset = next(struct.unpack_from(">I", limited, pos + 8)[0]
                  for pos in range(12, 12 + 16 * records, 16)
                  if limited[pos:pos + 4] == b"cmap")
    struct.pack_into(">HHHHIHHIIIIII", limited, offset,
                     0, 1, 3, 10, 12, 12, 0, 28, 0, 1, 65, 65, 36)
    subset = os.path.join(td, "single-glyph.ttf")
    with open(subset, "wb") as f:
        f.write(limited)
    # The TrueType tables end before the zero padding. This keeps both
    # per-face and aggregate boundary fixtures valid and deterministic.
    padded = os.path.join(td, "padded.ttf")
    with open(padded, "wb") as f:
        f.write(limited)
        f.truncate(8 * 1024 * 1024 + 1)
    source = r"""module main
use std.fs (read_to_string)
use std.pdf (PdfWriter, PdfPage, PdfDoc, PDF_STRING)
fn main() io fails String -> Unit {
  let data=match read_to_string("FONT_PATH") {
    .ok(s) { Bytes.from_string(s) }
    .err(_) { fail "font fixture" }
  }
  var w=PdfWriter.new()
  var p=PdfPage.a4()
  assert w.embed_truetype("bad/name",data).is_err()
  assert w.embed_truetype("Broken",Bytes.empty()).is_err()
  w.embed_truetype("Mono",data)?
  assert w.embed_truetype("Mono",data).is_err()
  assert w.draw_unicode(inout p,0.0,0.0,11.0,0.0,"a").is_err()
  assert w.draw_unicode(inout p,0.0,0.0,11.0,200.0,"\u{10ffff}").is_err()
  let line="é e\u{301} é"
  w.draw_unicode(inout p,10.0,20.0,11.0,500.0,line)?
  w.add_page(p)
  let doc=PdfDoc.from_bytes(w.finish()?)?
  assert doc.extract_page_text(0usize)?.trim()==line
  var count=0usize
  for token in doc.page_raw_tokens(0usize,100usize)? {
    if token.kind==PDF_STRING { count+=token.text.len() }
  }
  assert count==10usize
  let limited=match read_to_string("SUBSET_PATH") {
    .ok(s) { Bytes.from_string(s) }
    .err(_) { fail "fallback fixture" }
  }
  var selected=PdfWriter.new()
  var page=PdfPage.letter()
  assert selected.draw_unicode_face(inout page,0usize,false,0.0,0.0,12.0,200.0,"").is_err()
  for name in "Regular Bold Mono Serif".split(" ") { selected.embed_truetype(name,data)? }
  selected.embed_truetype("Limited",limited)?
  selected.embed_truetype("Sixth",data)?
  assert selected.embed_truetype("Seventh",data).is_err()
  assert selected.draw_unicode_face(inout page,6usize,false,0.0,0.0,12.0,200.0,"x").is_err()
  assert selected.draw_unicode_face(inout page,1usize,true,0.0,0.0,0.0,200.0,"x").is_err()
  selected.draw_unicode_face(inout page,4usize,true,10.0,30.0,12.0,200.0,"Ae\u{301}A")?
  selected.draw_unicode(inout page,10.0,15.0,12.0,200.0,"End")?
  selected.draw_unicode_face(inout page,5usize,false,10.0,50.0,12.0,200.0,"Sixth")?
  selected.add_page(page)
  let bytes=selected.finish()?
  let pdf=bytes.as_string()
  assert pdf.contains("/FT5 ") && !pdf.contains("/FT1 ") && !pdf.contains("/FT2 ") && !pdf.contains("/FT3 ")
  let decoded=PdfDoc.from_bytes(bytes)?
  let ops=decoded.page_raw_tokens(0usize,100usize)?
  assert ops[3usize].number==0.2 && ops[7usize].text=="Tm"
  assert ops[8usize].text=="FT4" && ops[13usize].text=="FT0" && ops[18usize].text=="FT4"
  assert ops[27usize].text=="Td" && ops[28usize].text=="FT0"
  let text=decoded.extract_page_text(0usize)?
  assert text.contains("Ae\u{301}A") && text.contains("End")
  assert text.contains("Sixth")

  var all=PdfWriter.new()
  var sheet=PdfPage.letter()
  var y=80.0
  var pos=0usize
  for name in "Regular Bold Mono Serif Italic Fallback".split(" ") {
    all.embed_truetype(name,data)?
    all.draw_unicode_face(inout sheet,pos,false,10.0,y,12.0,200.0,name)?
    y+=30.0
    pos+=1usize
  }
  all.add_page(sheet)
  let six=all.finish()?
  for face in "/FT0 /FT1 /FT2 /FT3 /FT4 /FT5".split(" ") { assert six.as_string().contains(face) }
  let result=PdfDoc.from_bytes(six)?
  let names=result.extract_page_text(0usize)?
  for name in "Regular Bold Mono Serif Italic Fallback".split(" ") { assert names.contains(name) }

  let padded=match read_to_string("PADDED_PATH") {
    .ok(s) { s }
    .err(_) { fail "padded font fixture" }
  }
  let full=Bytes.from_string(padded.slice(0usize,8388608usize))
  let half=Bytes.from_string(padded.slice(0usize,4194304usize))
  var budget=PdfWriter.new()
  assert budget.embed_truetype("A",Bytes.from_string(padded)).is_err()
  for name in "A B C D".split(" ") { budget.embed_truetype(name,full)? }
  budget.embed_truetype("E",half)?
  assert budget.embed_truetype("F",Bytes.from_string(padded.slice(0usize,4194305usize))).is_err()
  budget.embed_truetype("F",half)?
}
""".replace("FONT_PATH", str(MONO_FONT)).replace("SUBSET_PATH", subset).replace("PADDED_PATH", padded)
    ok, out, err = compile_and_run(sweat_bin, td, "test_pdf_embedded", source)
    check(ok, "std.pdf six embedded faces, Unicode fallback, italic, aliases and font budgets", err or out)


def test_pdf_cmap(sweat_bin, td):
    def stream(data):
        compressed = zlib.compress(data)
        return (b"<< /Filter /FlateDecode /Length %d >>\nstream\n" % len(compressed)
                + compressed + b"\nendstream")

    fonts = b"<< /Font << /F1 5 0 R /F2 7 0 R >> >>"
    codes = (b"2 beginbfchar <01> <00660069> <02> <D83DDE00> endbfchar\n"
             b"2 beginbfrange <03> <05> <0041> <06> <07> [<0020> <00E9>] endbfrange")
    wide = b"1 beginbfchar <0031> <4E2D> endbfchar"
    content = (b"BT /F1 12 Tf [<0102> -20 <0304050607>] TJ q /F2 9 Tf <0031> Tj "
               b"Q <03> Tj ET")
    for name, cmap in (("unicode", codes), ("oversized", b"1 beginbfrange <FFFF> <0000> <0001> endbfrange"),
                       ("invalid", b"1 beginbfchar <01> <D800> endbfchar")):
        objs = [b"<< /Type /Catalog /Pages 2 0 R >>",
                b"<< /Type /Pages /Count 1 /Kids [3 0 R] /Resources " + fonts + b" >>",
                b"<< /Type /Page /Parent 2 0 R /Contents 4 0 R >>", stream(content),
                b"<< /Type /Font /ToUnicode 6 0 R >>", stream(cmap),
                b"<< /Type /Font /ToUnicode 8 0 R >>", stream(wide)]
        raw = b"%PDF-1.7\n"
        xref = b"xref\n0 9\n0000000000 65535 f \n"
        for i, obj in enumerate(objs, 1):
            xref += b"%010d 00000 n \n" % len(raw)
            raw += b"%d 0 obj\n" % i + obj + b"\nendobj\n"
        with open(os.path.join(td, name), "wb") as dest:
            dest.write(raw + xref + b"trailer\n<< /Size 9 /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n" % len(raw))
    harness = r"""module main
use std.pdf (PdfDoc,PDF_STRING)
use std.fs (read_to_string)
fn main() io fails String -> Unit {
  for name in "unicode oversized invalid".split(" ") {
    let source=match read_to_string("ROOT/"+name) { .ok(t) { t } .err(_) { fail "read" } }
    let doc=PdfDoc.from_bytes(source.as_bytes())?
    let text=doc.extract_page_text(0usize)?
    if name=="unicode" {
      assert text=="fi😀ABC é\n中\nA"
      let tokens=doc.page_tokens(0usize,100usize)?
      var strings:List[String]=List.empty()
      for token in tokens { if token.kind==PDF_STRING { strings.push(token.text) } }
      assert strings.join("")=="fi😀ABC é中A"
    } else {
      assert !text.contains("fi")
      assert text.contains("中")
    }
  }
}
""".replace("ROOT", td)
    ok, _, error = compile_and_run(sweat_bin, td, "pdf_cmap", harness)
    check(ok, "PDF ToUnicode ranges, surrogate pairs, font state and malformed mappings", error)


def test_pdf_win_ansi(sweat_bin, td):
    def stream(data):
        return b"<< /Length %d >>\nstream\n" % len(data) + data + b"\nendstream"

    def fixture(name, content):
        fonts = (b"<< /Font << /F 5 0 R /G 6 0 R /U 7 0 R /D 9 0 R /X 10 0 R "
                 b"/I 11 0 R /P 13 0 R >> >>")
        objs = [b"<< /Type /Catalog /Pages 2 0 R >>",
                b"<< /Type /Pages /Count 1 /Kids [3 0 R] /Resources " + fonts + b" >>",
                b"<< /Type /Page /Parent 2 0 R /Contents 4 0 R >>", stream(content),
                b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>",
                b"<< /Subtype /TrueType /Encoding << /BaseEncoding /WinAnsiEncoding >> >>",
                b"<< /Subtype /Type1 /Encoding /WinAnsiEncoding /ToUnicode 8 0 R >>",
                stream(b"1 beginbfchar <E9> <03A9> endbfchar"),
                b"<< /Subtype /Type1 /Encoding << /BaseEncoding /WinAnsiEncoding /Differences [65 /B] >> >>",
                b"<< /Subtype /Type0 /Encoding /WinAnsiEncoding >>",
                b"<< /Subtype /Type1 /Encoding 12 0 R >>", b"/WinAnsiEncoding",
                b"<< /Subtype /Type1 /Encoding /WinAnsiEncodingExtra >>"]
        size = len(objs) + 1
        raw = b"%PDF-1.7\n"
        xref = b"xref\n0 %d\n0000000000 65535 f \n" % size
        for i, obj in enumerate(objs, 1):
            xref += b"%010d 00000 n \n" % len(raw)
            raw += b"%d 0 obj\n" % i + obj + b"\nendobj\n"
        with open(os.path.join(td, name), "wb") as dest:
            dest.write(raw + xref + b"trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (size, len(raw)))

    fixture("ansi", b"BT /F 12 Tf (Caf\xe9) Tj [<20> -15 (\\200)] TJ q /U 11 Tf <E9> Tj "
                    b"Q <C3A9> Tj /G 8 Tf <934194> Tj /I 9 Tf <AE> Tj ET")
    fixture("unmapped", b"BT /D 12 Tf <E9> Tj /X 12 Tf <E9> Tj /P 12 Tf <E9> Tj ET")
    fixture("expansion", b"BT /F 12 Tf (" + b"\x80" * 96 + b") Tj ET")
    codes = bytes(range(32, 256))
    fixture("latin", b"BT /F 12 Tf <" + codes.hex().encode() + b"> Tj ET")
    expected = codes.decode("cp1252", errors="replace").translate(
        {0xFFFD: "•", 0x7F: "•", 0xA0: " ", 0xAD: "-"})
    with open(os.path.join(td, "expected"), "wb") as dest:
        dest.write(expected.encode("utf-8"))
    harness = r"""module main
use std.pdf (PdfDoc,PDF_STRING)
use std.fs (read_to_string)
fn read(name:String) io fails String -> String {
  match read_to_string("ROOT/"+name) { .ok(t) { t } .err(_) { fail "read" } }
}
fn main() io fails String -> Unit {
  let doc=PdfDoc.from_bytes(read("ansi")?.as_bytes())?
  assert doc.extract_page_text(0usize)?=="Café €\nΩ\nÃ©“A”®"
  let raw=doc.page_raw_tokens(0usize,100usize)?
  let tokens=doc.page_tokens(0usize,100usize)?
  assert raw[4usize].text.len()==4usize && raw[4usize].text.byte_at(3usize)==233u8
  assert tokens[4usize].text=="Café"
  let custom=PdfDoc.from_bytes(read("unmapped")?.as_bytes())?
  var count=0usize
  for token in custom.page_tokens(0usize,100usize)? {
    if token.kind==PDF_STRING {
      assert token.text.len()==1usize && token.text.byte_at(0usize)==233u8
      count+=1usize
    }
  }
  assert count==3usize
  let profile=PdfDoc.from_bytes(read("latin")?.as_bytes())?
  assert profile.extract_page_text(0usize)?==read("expected")?
  let bytes=read("expansion")?.as_bytes()
  let limited=PdfDoc.from_bytes_with_limits(bytes,287usize)?
  assert limited.page_raw_tokens(0usize,100usize)?.len()==7usize
  assert !limited.extract_page_text(0usize).is_ok()
  let exact=PdfDoc.from_bytes_with_limits(bytes,288usize)?
  assert exact.extract_page_text(0usize)?.len()==288usize
}
""".replace("ROOT", td)
    ok, _, error = compile_and_run(sweat_bin, td, "pdf_win_ansi", harness)
    check(ok, "PDF WinAnsi font mapping, raw bytes, precedence and UTF-8 output limits", error)


def test_pdf_arrays(sweat_bin, td):
    def fixture(name, box=b"5 0 R", dimensions=b"[-10 -5 90 95]", streams=b"[7 0 R 8 0 R]",
                scalar=b"+90.25"):
        def stream(text):
            content = b"BT (" + text + b") Tj ET"
            return b"<< /Length %d >>\nstream\n" % len(content) + content + b"\nendstream"

        objects = [b"<< /Type /Catalog /Pages 2 0 R >>",
                   b"<< /Type /Pages /Kids 4 0 R /Count 1 /MediaBox " + box + b" >>",
                   b"<< /Type /Page /Parent 2 0 R /Contents 6 0 R >>",
                   b"[3 0 R]", dimensions, streams, stream(b"first"), stream(b"other"),
                   scalar, b"-10.5", b"-.25", b"95"]
        data = b"%PDF-1.7\n"
        xref = b"xref\n0 13\n0000000000 65535 f \n"
        for i, obj in enumerate(objects, 1):
            generation = 1 if i == 9 else 0
            xref += b"%010d %05d n \n" % (len(data), generation)
            data += b"%d %d obj\n" % (i, generation) + obj + b"\nendobj\n"
        with open(os.path.join(td, name), "wb") as file:
            file.write(data + xref + b"trailer\n<< /Size 13 /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n"
                       % len(data))

    fixture("valid")
    fixture("scalars", dimensions=b"[10 0 R 11 0 R 9 1 R 12 0 R]")
    fixture("inline", box=b"[0 0 9 % generation\n1 R 95]")
    fixture("reversed", dimensions=b"[9 1 R 95 10 0 R 11 0 R]")
    fixture("max_digits", dimensions=b"[0 0 9 1 R 95]", scalar=b"0" * 126 + b"90")
    fixture("stale_number", dimensions=b"[0 0 9 0 R 95]")
    fixture("bad_id", dimensions=b"[0 0 98 0 R 95]")
    fixture("real_id", dimensions=b"[0 0 9.0 1 R 95]")
    fixture("bad_token", dimensions=b"[0 0 9 1 Rfoo 95]")
    fixture("huge_array", dimensions=b"[0 0 90" + b" " * 4096 + b"95]")
    for name, value in (("self_ref", b"9 1 R"), ("chain", b"12 0 R"), ("extra_num", b"90 1"),
                        ("not_num", b"(90)"), ("oversize", b"%" + b"x" * 4096 + b"\n90"),
                        ("too_many_digits", b"0" * 127 + b"90")):
        fixture(name, dimensions=b"[0 0 9 1 R 95]", scalar=value)
    fixture("missing", box=b"99 0 R")
    fixture("stale", box=b"5 1 R")
    fixture("cycle", dimensions=b"5 0 R")
    fixture("extra", dimensions=b"[1 2 3 4 5]")
    fixture("short", dimensions=b"[1 2 3]")
    fixture("recursive", streams=b"6 0 R")
    harness = r"""module main
use std.fs (read_to_string)
use std.pdf (PdfDoc)

fn load(name: String, limit: USize) io fails String -> PdfDoc {
  let raw = match read_to_string("ROOT/" + name) {
    .ok(s) { Bytes.from_string(s) } .err(_) { fail "read" }
  }
  PdfDoc.from_bytes_with_limits(raw, limit)?
}

fn main() io fails String -> Unit {
  let doc = load("valid", 32usize)?
  let size = doc.page_size(0usize)?
  assert size.width == 100.0 && size.height == 100.0
  let text = doc.extract_page_text(0usize)?
  assert text.trim() == "first\nother"
  let tokens = doc.page_tokens(0usize, 32usize)?
  assert tokens.len() == 8usize
  let tight = load("valid", 31usize)?
  assert tight.page_tokens(0usize, 32usize).is_err()
  assert tight.extract_page_text(0usize).is_err()
  let bad = load("recursive", 32usize)?
  assert bad.page_tokens(0usize, 32usize).is_err()
  assert bad.extract_page_text(0usize).is_err()
  for name in "scalars reversed".split(" ") {
    let coords = load(name, 32usize)?
    let rect = coords.page_size(0usize)?
    assert rect.width == 100.75 && rect.height == 95.25
  }
  let mixed = load("inline", 32usize)?
  let rect = mixed.page_size(0usize)?
  assert rect.width == 90.25 && rect.height == 95.0
  assert load("max_digits", 32usize).is_ok()
  let failures = "missing stale cycle extra short stale_number bad_id real_id bad_token huge_array self_ref chain extra_num not_num oversize too_many_digits"
  for name in failures.split(" ") {
    assert load(name, 32usize).is_err()
  }
}
""".replace("ROOT", td)
    ok, _, error = compile_and_run(sweat_bin, td, "pdf_arrays", harness)
    check(ok, "PDF indirect arrays and coordinates, stream order, cumulative limits and bad references", error)


def test_pdf_strokes(sweat_bin, td):
    source = r'''module main
use std.pdf (PdfWriter, PdfPage)
use std.fs (write_string)
use std.rt (f64_from_bits)

fn main() io fails String {
  var p=PdfPage.new(100.0,100.0)
  var w=PdfWriter.new()
  let nan=f64_from_bits(0x7ff8000000000000u64)
  let inf=f64_from_bits(0x7ff0000000000000u64)
  for bad in [nan,inf,-1.0,1.01] {
    if p.set_stroke_alpha(bad).is_ok() { fail "accepted invalid opacity" }
  }
  var points:List[(F64,F64)]=List.empty()
  if p.draw_polyline(points).is_ok() { fail "empty path" }
  points.push((10.25,20.0))
  if p.draw_polyline(points).is_ok() { fail "one point" }
  points.push((50.0,20.0))
  for bad in [nan,inf,-1000000.1,1000000.1] {
    var invalid=points
    invalid.push((bad,0.0))
    if p.draw_polyline(invalid).is_ok() { fail "invalid x" }
    var invalid_y=points
    invalid_y.push((0.0,bad))
    if p.draw_polyline(invalid_y).is_ok() { fail "invalid y" }
  }
  p.set_stroke_alpha(1.0)?
  p.set_line_width(10.0)
  p.set_stroke_alpha(0.5)?
  p.set_stroke_alpha(0.501)?
  points.push((50.0,60.0))
  p.draw_polyline(points)?
  p.fill_rect(10.0,40.0,10.0,10.0)
  p.set_stroke_alpha(1.0)?
  p.draw_line(10.0,80.0,90.0,80.0)
  p.set_stroke_alpha(0.5)?
  p.set_stroke_alpha(0.0)?
  p.stroke_rect(70.0,40.0,10.0,10.0)
  w.add_page(p)
  w.add_page(PdfPage.letter())
  let data=w.finish()?
  write_string("OUTPUT_PATH",data.as_string()) else { fail "write failed" }
  var large=PdfPage.letter()
  var many:List[(F64,F64)]=List.empty()
  for _i in 0usize..100000usize { many.push((-1000000.0,1000000.0)) }
  for _i in 0usize..4usize { large.draw_polyline(many)? }
  if large.draw_polyline(many).is_ok() { fail "page budget" }
  many.push((1.0,1.0))
  if p.draw_polyline(many).is_ok() { fail "path limit" }
}
'''
    path = os.path.join(td, "stroke.pdf")
    ok, _, err = compile_and_run(sweat_bin, td, "test_pdf_strokes",
                                 source.replace("OUTPUT_PATH", path))
    check(ok, "PDF stroke opacity, finite coordinates, path count and byte limits", err)
    if not ok:
        return
    with open(path, "rb") as stream:
        pdf = stream.read()
    check(pdf.count(b"/ExtGState <<") == 1 and pdf.count(b"/CA ") == 3
          and b"/CA 0.5 " in pdf and b"/CA 1 " in pdf and b"/CA 0 " in pdf and b"/ca " not in pdf,
          "PDF deduplicates stroking-only opacity in page-local resources")
    ops = zlib.decompress(pdf.split(b"\nstream\n", 1)[1])
    check(ops.count(b" gs\n") == 4 and ops.count(b" m ") == 2
          and b"q 1 J 1 j 10.25 20 m 50 20 l 50 60 l S Q\n" in ops,
          "PDF pen path uses one continuous stroke, scoped round joins and caps", repr(ops))
    if shutil.which("pdftoppm"):
        prefix = os.path.join(td, "strokes")
        result = run_cmd(["pdftoppm", "-r", "72", "-singlefile", "-gray", path, prefix])
        with PILImage.open(prefix + ".pgm") as img:
            check(result.returncode == 0 and 124 <= img.getpixel((50, 80)) <= 130
                  and img.getpixel((30, 80)) == img.getpixel((50, 80))
                  and img.getpixel((15, 55)) == img.getpixel((50, 20)) == 0
                  and img.getpixel((70, 55)) == 255,
                  "Poppler renders uniform joins, opaque fills, reset and transparent stroke")


def test_pdf_links(sweat_bin, td):
    source = r'''module main
use std.pdf (PdfWriter, PdfPage, PdfDoc)
use std.fs (write_string)
use std.image (Image, rgba)
use std.rt (f64_from_bits)

fn main() io fails String {
  var p=PdfPage.letter()
  let url="https://example.org/a(b)?x=one%20two&y=3#part"
  let http="http://sub-2.example.org"
  for bad in ["", "file:///tmp/a", "javascript:alert(1)", "//x", "https://", "https:///x",
              "https://-x", "http://a-.b", "https://x..y/", "https://x.", "https://a:b@x",
              "http://user@x", "http://x:80", "http://x\\evil", "http://x/a b", "http://x/a\n",
              "https://h/é", "https://x/\"", "http://x/>", "http://x/<", "http://x/"+String.from_byte(0u8)] {
    if p.link(0.0,0.0,1.0,1.0,bad).is_ok() { fail "accepted unsafe URL" }
  }
  var letters="a"
  for _i in 0usize..11usize { letters=letters+letters }
  if p.link(0.0,0.0,1.0,1.0,"http://"+letters.slice(0usize,64usize)).is_ok() { fail "long host label" }
  if p.link(0.0,0.0,1.0,1.0,"http://a/"+letters.slice(0usize,2040usize)).is_ok() { fail "long URL" }
  let nan=f64_from_bits(0x7ff8000000000000u64)
  let infinity=f64_from_bits(0x7ff0000000000000u64)
  if p.link(nan,0.0,1.0,1.0,url).is_ok() || p.link(0.0,0.0,1.0,infinity,url).is_ok() { fail "nonfinite rectangle" }
  if (p.link(-1.0,0.0,1.0,1.0,url).is_ok() || p.link(0.0,0.0,0.0,1.0,url).is_ok() ||
     p.link(0.0,0.0,1.0,0.001,url).is_ok() || p.link(0.0,790.0,1.0,3.0,url).is_ok() ||
     p.link(612.0,0.0,1.0,1.0,url).is_ok()) { fail "invalid rectangle" }
  var w=PdfWriter.new()
  w.set_author("Alice")
  p.draw_text(10.25,100.0,12.0,"Example")
  p.draw_image(Image.new_rgba(2u32,2u32,rgba(1u8,2u8,3u8,255u8)),1.0,1.0,5.0,5.0)
  w.add_page(p)
  let plain=w.finish()?
  if plain.as_string().contains("/Annots") { fail "unexpected annotations" }
  p.link(10.25,97.5,45.75,14.0,url)?
  p.link(600.0,780.0,12.0,12.0,http)?
  w.add_page(p)
  var last=PdfPage.a4()
  last.link(1.0,1.0,6.0,4.0,"https://example.org/)/S/JavaScript/(")?
  w.add_page(last)
  let data=w.finish()?
  let doc=PdfDoc.from_bytes(data)?
  if doc.page_count()!=3usize || !doc.extract_page_text(1usize)?.contains("Example") { fail "damaged PDF" }
  write_string("OUTPUT_PATH",data.as_string()) else { fail "write failed" }
  var full=PdfPage.letter()
  full.link(0.0,0.0,0.01,0.01,"http://a/"+letters.slice(0usize,2039usize))?
  for _i in 1usize..1024usize { full.link(0.0,0.0,1.0,1.0,http)? }
  if full.link(0.0,0.0,1.0,1.0,http).is_ok() { fail "too many links" }
}
'''
    path = os.path.join(td, "links.pdf")
    ok, _, err = compile_and_run(sweat_bin, td, "test_pdf_links",
                                 source.replace("OUTPUT_PATH", path))
    check(ok, "PDF HTTP(S) destinations, rectangle validation and link limits", err)
    if not ok:
        return
    with open(path, "rb") as stream:
        pdf = stream.read()
    xref = int(pdf.rsplit(b"startxref\n", 1)[1].split()[0])
    rows = pdf[xref:].split(b"trailer\n", 1)[0].splitlines()
    check(all(pdf.startswith(f"{i} 0 obj\n".encode(), int(row.split()[0]))
              for i, row in enumerate(rows[3:], 1)), "PDF link, image and metadata xrefs")
    destinations = ["https://example.org/a(b)?x=one%20two&y=3#part",
                    "http://sub-2.example.org", "https://example.org/)/S/JavaScript/("]
    check(pdf.count(b"/Annots [") == 2 and pdf.count(b"/Subtype /Link") == 3
          and b"/Rect [10.25 97.5 56 111.5]" in pdf and b"/JavaScript" not in pdf
          and all(b"/URI <" + uri.encode().hex().upper().encode() + b">" in pdf
                  for uri in destinations), "Borderless links isolate URI data from PDF syntax")
    if shutil.which("pdfinfo"):
        result = run_cmd(["pdfinfo", "-url", path])
        rows = [line.split() for line in result.stdout.splitlines()[1:]]
        check(result.returncode == 0 and rows == [[page, "Annotation", uri]
              for page, uri in zip(["2", "2", "3"], destinations)],
              "Poppler resolves the exact URL on each page", result.stdout + result.stderr)
    if shutil.which("qpdf"):
        result = run_cmd(["qpdf", "--check", path])
        check(result.returncode == 0, "qpdf validates the linked document", result.stderr)


def test_pdf_metadata(sweat_bin, td):
    # Include delimiter text, non-BMP scalars and a PDF-looking fragment. No
    # caller-supplied bytes may change the structure of the Info dictionary.
    source = r'''module main
use std.pdf (PdfWriter, PdfPage, PdfDoc)
use std.fs (write_string)

fn main() io fails String {
  var w=PdfWriter.new()
  w.add_page(PdfPage.letter())
  let plain=w.finish()?
  if plain.as_string().contains("/Info") { fail "unexpected Info" }
  w.set_title("old title")
  w.set_title("Café (β) 🙂")
  let title=w.finish()?
  if title.as_string().contains("/Author") { fail "unexpected Author" }
  w.set_author("Alice \\ ) >> /Title (spoof) \nendobj")
  let data=w.finish()?
  let doc=PdfDoc.from_bytes(data)?
  if doc.page_count()!=1usize { fail "unexpected page count" }
  write_string("OUTPUT_PATH",data.as_string()) else { fail "write failed" }
  w.set_author("")
  if w.finish()?.as_string()!=title.as_string() { fail "author not cleared" }
  w.set_title("")
  if w.finish()?.as_string()!=plain.as_string() { fail "empty metadata changed output" }
  w.set_author(String.from_byte(255u8))
  if w.finish().is_ok() { fail "invalid UTF-8 accepted" }
  w.set_author("")
  var units="🙂"
  for _i in 0usize..12usize { units=units+units }
  let almost=units+units.slice(0usize,units.len()-4usize)
  w.set_title(almost)
  if !w.finish().is_ok() { fail "maximum metadata length rejected" }
  w.set_title(almost+"x")
  if w.finish().is_ok() { fail "metadata length exceeded" }
}
'''
    path = os.path.join(td, "metadata.pdf")
    ok, _, err = compile_and_run(sweat_bin, td, "test_pdf_metadata",
                                 source.replace("OUTPUT_PATH", path))
    check(ok, "PDF metadata setters, clearing, invalid UTF-8 and UTF-16 limits", err)
    if not ok:
        return
    with open(path, "rb") as stream:
        pdf = stream.read()
    # Resolve the object via its trailer entry and xref byte offset.
    xref = int(pdf.rsplit(b"startxref\n", 1)[1].split()[0])
    table, trailer = pdf[xref:].split(b"trailer\n", 1)
    if b"/Info " not in trailer:
        check(False, "PDF trailer references the Info object")
        return
    key = int(trailer.split(b"/Info ", 1)[1].split()[0])
    pos = int(table.splitlines()[key + 2].split()[0])
    def encoded(text):
        return b"<FEFF" + text.encode("utf-16be").hex().upper().encode() + b">"
    info = (f"{key} 0 obj\n<< /Title ".encode() + encoded("Café (β) 🙂")
            + b" /Author " + encoded("Alice \\ ) >> /Title (spoof) \nendobj")
            + b" >>\nendobj\n")
    check(pdf.startswith(info, pos), "Info points to exactly two safely encoded PDF strings")


def test_pdf(sweat_bin, td):
    print("\n=== 4. std.pdf: PDF 1.7 Writer & Reader Round-Trip + External Validation ===")
    harness = f"""module main
use std.io (println)
use std.fs (read_to_string, write_string)
use std.rt (to_u64)
use std.image (Image, rgba)
use std.pdf (PdfWriter, PdfPage, PdfDoc)

fn rd_bytes(path: String) io fails String -> Bytes {{
  match read_to_string(path) {{
    .ok(s) {{ Bytes.from_string(s) }}
    .err(_) {{ fail "read failed: " + path }}
  }}
}}

fn wr_bytes(path: String, ref bs: Bytes) io fails String -> Unit {{
  match write_string(path, String.from_bytes(bs)) {{
    .ok(_) {{}}
    .err(_) {{ fail "write failed: " + path }}
  }}
}}

fn main() io fails String -> Unit {{
  var w = PdfWriter.new()
  w.set_title("Sweat Zero-Libc PDF 1.7")
  w.set_author("Sweat Compiler")

  var p1 = PdfPage.a4()
  p1.set_color(0.1, 0.2, 0.5)
  p1.fill_rect(50.0, 740.0, 495.0, 50.0)
  p1.set_color(1.0, 1.0, 1.0)
  p1.draw_text(70.0, 758.0, 22.0, "Sweat Pure Zero-Libc PDF (v1.7)")
  p1.set_color(0.0, 0.0, 0.0)
  p1.draw_text_mono(70.0, 700.0, 12.0, "Courier mono line with (parens) and \\\\slash")
  p1.set_line_width(2.0)
  p1.stroke_rect(50.0, 500.0, 200.0, 150.0)
  p1.draw_line(50.0, 500.0, 250.0, 650.0)

  /* Embed a 16x16 RGBA std.image as FlateDecode RGB XObject */
  var img = Image.new_rgba(16u32, 16u32, rgba(240u8, 80u8, 40u8, 255u8))
  img.fill_rect(4u32, 4u32, 8u32, 8u32, rgba(30u8, 180u8, 220u8, 255u8))
  p1.draw_image(img, 300.0, 500.0, 120.0, 120.0)
  w.add_page(p1)

  var p2 = PdfPage.letter()
  p2.set_color(0.0, 0.0, 0.0)
  p2.draw_text(72.0, 720.0, 18.0, "Second Page Summary")
  w.add_page(p2)

  let pdf_bytes = w.finish()?
  wr_bytes("{td}/sweat_doc.pdf", pdf_bytes)?

  /* Parse back with Sweat PdfDoc.from_bytes */
  let doc = PdfDoc.from_bytes(pdf_bytes)?
  if doc.version() != "1.7" {{ fail "version mismatch: " + doc.version() }}
  if doc.page_count() != 2usize {{ fail "page_count mismatch" }}
  let s0 = doc.page_size(0usize)?
  let s1 = doc.page_size(1usize)?
  if s0.width < 594.0 || s0.width > 596.0 || s0.height < 841.0 || s0.height > 843.0 {{ fail "page 0 MediaBox mismatch" }}
  if s1.width < 611.0 || s1.width > 613.0 || s1.height < 791.0 || s1.height > 793.0 {{ fail "page 1 MediaBox mismatch" }}
  let tokens = doc.page_tokens(0usize, 1024usize)?
  var text_seen = false
  var image_seen = false
  for token in tokens {{
    if token.text == "Sweat Pure Zero-Libc PDF (v1.7)" {{ text_seen = true }}
    if token.text == "Do" {{ image_seen = true }}
  }}
  if !text_seen || !image_seen {{ fail "missing PDF content token" }}
  if doc.page_tokens(0usize, 1usize).is_ok() {{ fail "token cap ignored" }}
  if doc.page_tokens(2usize, 10usize).is_ok() {{ fail "bad page accepted" }}
  let raster = doc.page_image(0usize, "Im0", 256usize)?
  if raster.width != 16u32 || raster.height != 16u32 || raster.pixels[0usize] != 240u8 || raster.pixels[3usize] != 255u8 {{
    fail "embedded image mismatch"
  }}
  if doc.page_image(0usize, "Im0", 255usize).is_ok() {{ fail "pixel cap ignored" }}
  if doc.page_image(0usize, "Invalid", 256usize).is_ok() {{ fail "missing resource accepted" }}
  let t0 = doc.extract_page_text(0usize)?
  let t1 = doc.extract_page_text(1usize)?
  println("PDF_P0=" + t0)
  println("PDF_P1=" + t1)
  println("PDF_OK objs=" + String.from_u64(to_u64(doc.object_count())))
}}
"""
    ok, out, err = compile_and_run(sweat_bin, td, "test_pdf", harness)
    check(ok, "std.pdf multi-page write + read round-trip", err)
    if not ok:
        return

    check("Sweat Pure Zero-Libc PDF (v1.7)" in out and "Second Page Summary" in out,
          "PdfDoc.extract_page_text extracted both pages accurately")

    # Validate PDF structure & exact xref byte offsets in Python
    pdf_path = os.path.join(td, "sweat_doc.pdf")
    with open(pdf_path, "rb") as f:
        pdf = f.read()
    check(pdf.startswith(b"%PDF-1.7\n%"), "PDF starts with %PDF-1.7 + binary comment")
    sx_idx = pdf.rfind(b"startxref\n")
    xref_off = int(pdf[sx_idx + 10:].split()[0])
    check(pdf[xref_off:xref_off + 4] == b"xref", f"startxref offset ({xref_off}) points to xref table")
    xref_lines = pdf[xref_off:].split(b"\n")
    hdr_parts = xref_lines[1].split()
    n_objs = int(hdr_parts[1])
    all_offs_ok = True
    for oid in range(1, n_objs):
        entry = xref_lines[2 + oid].decode("ascii")
        off = int(entry.split()[0])
        if not pdf[off:].startswith(f"{oid} 0 obj".encode("ascii")):
            all_offs_ok = False
            break
    check(all_offs_ok, f"All {n_objs - 1} xref byte offsets match exact '<id> 0 obj' positions")

    # External validation via pdfinfo and pdftotext
    if shutil.which("pdfinfo"):
        r = run_cmd(["pdfinfo", pdf_path])
        check(r.returncode == 0 and "Pages:" in r.stdout and "2" in r.stdout,
              "External pdfinfo validates Sweat PDF 1.7 (2 pages)")
        fields = dict(line.split(":", 1) for line in r.stdout.splitlines() if ":" in line)
        check(fields.get("Title", "").strip() == "Sweat Zero-Libc PDF 1.7"
              and fields.get("Author", "").strip() == "Sweat Compiler",
              "External pdfinfo reads writer title and author")
    if shutil.which("pdftotext"):
        r = run_cmd(["pdftotext", pdf_path, "-"])
        check(r.returncode == 0 and "Sweat Pure Zero-Libc PDF (v1.7)" in r.stdout and "Second Page Summary" in r.stdout,
              "External pdftotext extracts all text from Sweat PDF 1.7")


def build_cyclic_ttf(os2=None) -> bytes:
    """Construct a minimal SFNT TTF where glyph 0 is a compound glyph referencing itself!"""
    # Tables: cmap, glyf, head, hhea, hmtx, loca, maxp
    head = bytearray(54)
    struct.pack_into(">H", head, 18, 1000)  # upem
    struct.pack_into(">h", head, 50, 0)     # short loca
    maxp = struct.pack(">IH", 0x00010000, 2)
    hhea = bytearray(36)
    struct.pack_into(">hhh", hhea, 4, 800, -200, 0)
    struct.pack_into(">H", hhea, 34, 2)
    hmtx = struct.pack(">HhHh", 500, 0, 500, 0)
    # Compound glyph 0 referencing glyph 0 (infinite cycle!)
    comp_g = struct.pack(">hhhhhHHbb", -1, 0, 0, 100, 100, 0x0002, 0, 0, 0)
    glyf = comp_g
    loca = struct.pack(">HHH", 0, len(comp_g) // 2, len(comp_g) // 2)
    # Minimal cmap format 4
    cmap = struct.pack(">HH HH I HHHHHHH HHHH",
                       0, 1, 3, 1, 12,
                       4, 32, 0, 2, 2, 0, 0,
                       0xFFFF, 0, 0xFFFF, 1)
    tables = [
        (b"cmap", cmap), (b"glyf", glyf), (b"head", bytes(head)),
        (b"hhea", bytes(hhea)), (b"hmtx", hmtx), (b"loca", loca), (b"maxp", maxp)
    ]
    if os2 is not None:
        tables.insert(0, (b"OS/2", os2))
    header = struct.pack(">IHHHH", 0x00010000, len(tables), 64, 2, 0)
    off = 12 + len(tables) * 16
    directory = bytearray()
    body = bytearray()
    for tag, content in tables:
        directory.extend(struct.pack(">4sIII", tag, 0, off, len(content)))
        body.extend(content)
        off += len(content)
    return header + bytes(directory) + bytes(body)


def test_typographic_metrics(sweat_bin, td):
    # Only parse the table directory and metrics. No glyphs are drawn.
    source = """module main
use std.fs (read_to_string)
use std.font (Font)
fn main() io fails String -> Unit {
"""
    for index, (version, length, flag, valid, expect_typo) in enumerate([
        (4, 96, 128, True, True), (5, 100, 128, True, True),
        (3, 96, 128, True, False), (4, 96, 0, True, False),
        (4, 73, 128, True, False), (5, 96, 128, True, False),
        (4, 96, 128, False, False), (6, 100, 128, True, False),
    ]):
        table = bytearray(100)
        struct.pack_into(">H", table, 0, version)
        struct.pack_into(">H", table, 62, flag)
        struct.pack_into(">hhh", table, 68, 750, -250 if valid else 750, 30)
        path = os.path.join(td, f"metrics-{index}.ttf")
        with open(path, "wb") as fixture:
            fixture.write(build_cyclic_ttf(bytes(table[:length])))
        asc, desc, gap = (750, -250, 30) if expect_typo else (800, -200, 0)
        source += f"""
  let data{index} = match read_to_string("{path}") {{
    .ok(s) {{ Bytes.from_string(s) }}
    .err(_) {{ fail "read fixture" }}
  }}
  let face{index} = Font.from_bytes(data{index})?
  let metrics{index} = face{index}.metrics(1000.0f32)
  assert metrics{index}.ascent == {asc}.0f32
  assert metrics{index}.descent == {desc}.0f32
  assert metrics{index}.line_gap == {gap}.0f32
"""
    ok, _, err = compile_and_run(sweat_bin, td, "test_typographic_metrics", source + "}\n")
    check(ok, "OS/2 version, selection flag, length and invalid span fallback", err)


def test_hostile_fuzz(sweat_bin, td):
    print("\n=== 5. Adversarial Fuzzing (340 Hostile Inputs: PNG/JPEG/TTF/PDF, 0 Leaks) ===")
    rng = random.Random(20261209)
    fdir = os.path.join(td, "fuzz")
    os.makedirs(fdir, exist_ok=True)

    # 110 hostile PNGs
    png_hostile = []
    # Valid tiny base PNG for mutations
    base_png = make_custom_png(4, 4, 8, 6, [bytes(16) for _ in range(4)], 0)
    # Giant IHDR bomb (100000 x 100000)
    png_hostile.append(b"\x89PNG\r\n\x1a\n" + png_chunk(b"IHDR", struct.pack(">IIBBBBB", 100000, 100000, 8, 6, 0, 0, 0)) + png_chunk(b"IEND", b""))
    # Zero dimensions
    png_hostile.append(b"\x89PNG\r\n\x1a\n" + png_chunk(b"IHDR", struct.pack(">IIBBBBB", 0, 10, 8, 6, 0, 0, 0)) + png_chunk(b"IEND", b""))
    # Bad CRC
    bad_crc = bytearray(base_png)
    bad_crc[20] ^= 0xFF
    png_hostile.append(bytes(bad_crc))
    # Invalid filter byte 99
    png_hostile.append(b"\x89PNG\r\n\x1a\n" + png_chunk(b"IHDR", struct.pack(">IIBBBBB", 4, 4, 8, 6, 0, 0, 0)) +
                       png_chunk(b"IDAT", zlib.compress(b"\x63" + b"\x00" * 67)) + png_chunk(b"IEND", b""))
    # Zlib decompression bomb (claims 1000x1000 with small max_zlib_output cap in harness)
    bomb_z = zlib.compress(b"\x00" * (1024 * 1024), 9)
    png_hostile.append(b"\x89PNG\r\n\x1a\n" + png_chunk(b"IHDR", struct.pack(">IIBBBBB", 512, 512, 8, 6, 0, 0, 0)) +
                       png_chunk(b"IDAT", bomb_z) + png_chunk(b"IEND", b""))
    # Missing PLTE for indexed
    png_hostile.append(b"\x89PNG\r\n\x1a\n" + png_chunk(b"IHDR", struct.pack(">IIBBBBB", 4, 4, 8, 3, 0, 0, 0)) +
                       png_chunk(b"IDAT", zlib.compress(b"\x00" * 20)) + png_chunk(b"IEND", b""))
    # 104 truncated / mutated / random PNGs
    for i in range(104):
        if i < 30:
            png_hostile.append(base_png[:i % max(1, len(base_png) - 1)])
        elif i < 70:
            m = bytearray(base_png)
            pos = rng.randrange(len(m))
            m[pos] ^= rng.randrange(1, 256)
            png_hostile.append(bytes(m))
        else:
            png_hostile.append(rng.randbytes(rng.randrange(0, 128)))

    # 110 hostile JPEGs
    im = PILImage.new("RGB", (8, 8), (120, 80, 200))
    b = io.BytesIO()
    im.save(b, format="JPEG", quality=80)
    base_jpg = b.getvalue()
    jpg_hostile = [
        b"", b"\xFF\xD8", b"\xFF\xD8\xFF\xD9",
        b"\xFF\xD8\xFF\xDB\x00\x43\x00" + b"\x00" * 64 + b"\xFF\xD9",  # zero quant table
        b"\xFF\xD8\xFF\xC2\x00\x0B\x08\x00\x08\x00\x08\x01\x01\x11\x00\xFF\xD9",  # SOF2 progressive
        b"\xFF\xD8\xFF\xC0\x00\x0B\x08\xFF\xFF\xFF\xFF\x01\x01\x11\x00\xFF\xD9",  # giant dims
    ]
    for i in range(104):
        if i < 35:
            jpg_hostile.append(base_jpg[:rng.randrange(0, len(base_jpg) - 2)])
        elif i < 75:
            m = bytearray(base_jpg)
            for _ in range(rng.randrange(1, 5)):
                m[rng.randrange(2, len(m))] ^= rng.randrange(1, 256)
            jpg_hostile.append(bytes(m))
        else:
            jpg_hostile.append(b"\xFF\xD8" + rng.randbytes(rng.randrange(0, 128)))

    # 60 hostile TTFs (including cyclic compound glyph!)
    ttf_hostile = [
        b"", b"\x00\x01\x00\x00",
        build_cyclic_ttf(),
        struct.pack(">IHHHH", 0x00010000, 100, 0, 0, 0),  # truncated dir
        struct.pack(">IHHHH", 0x00010000, 1, 0, 0, 0) + b"head" + struct.pack(">III", 0, 999999, 54),  # OOB table
    ]
    for i in range(55):
        ttf_hostile.append(b"\x00\x01\x00\x00" + rng.randbytes(rng.randrange(0, 200)))

    # 60 hostile PDFs (including circular /Pages, circular /Prev, stream bomb!)
    circ_pages_pdf = (
        b"%PDF-1.7\n"
        b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n"
        b"2 0 obj\n<< /Type /Pages /Kids [2 0 R] /Count 1 >>\nendobj\n"
    )
    o1 = circ_pages_pdf.index(b"1 0 obj")
    o2 = circ_pages_pdf.index(b"2 0 obj")
    xr = len(circ_pages_pdf)
    circ_pages_pdf += (
        f"xref\n0 3\n0000000000 65535 f \n{o1:010d} 00000 n \n{o2:010d} 00000 n \n"
        f"trailer\n<< /Size 3 /Root 1 0 R >>\nstartxref\n{xr}\n%%EOF\n"
    ).encode("ascii")

    bomb_stream = zlib.compress(b"A" * (2 * 1024 * 1024), 9)
    bomb_pdf = (
        b"%PDF-1.7\n"
        b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n"
        b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n"
        b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 100 100] /Contents 4 0 R >>\nendobj\n"
        + f"4 0 obj\n<< /Filter /FlateDecode /Length {len(bomb_stream)} >>\nstream\n".encode("ascii")
        + bomb_stream + b"\nendstream\nendobj\n"
    )
    bo = [bomb_pdf.index(f"{k} 0 obj".encode("ascii")) for k in range(1, 5)]
    bxr = len(bomb_pdf)
    bomb_pdf += (
        f"xref\n0 5\n0000000000 65535 f \n"
        + "".join(f"{o:010d} 00000 n \n" for o in bo)
        + f"trailer\n<< /Size 5 /Root 1 0 R >>\nstartxref\n{bxr}\n%%EOF\n"
    ).encode("ascii")

    pdf_hostile = [
        b"", b"not a pdf", b"%PDF-1.7\n%%EOF",
        b"%PDF-1.7\nstartxref\n9999999\n%%EOF\n",
        circ_pages_pdf,
        bomb_pdf,
    ]
    for i in range(54):
        pdf_hostile.append(b"%PDF-1.7\n" + rng.randbytes(rng.randrange(0, 200)) + b"\nstartxref\n10\n%%EOF\n")

    for i, d in enumerate(png_hostile):
        with open(os.path.join(fdir, f"png_{i}.bin"), "wb") as f:
            f.write(d)
    for i, d in enumerate(jpg_hostile):
        with open(os.path.join(fdir, f"jpg_{i}.bin"), "wb") as f:
            f.write(d)
    for i, d in enumerate(ttf_hostile):
        with open(os.path.join(fdir, f"ttf_{i}.bin"), "wb") as f:
            f.write(d)
    for i, d in enumerate(pdf_hostile):
        with open(os.path.join(fdir, f"pdf_{i}.bin"), "wb") as f:
            f.write(d)

    harness = f"""module main
use std.io (println)
use std.fs (read_to_string, write_string)
use std.rt (heap_live_count, to_int, to_u64)
use std.image (ImageLimits, png_decode_with_limits, jpeg_decode_with_limits)
use std.font (Font)
use std.pdf (PdfDoc)

fn rd_bytes(path: String) io fails String -> Bytes {{
  match read_to_string(path) {{
    .ok(s) {{ Bytes.from_string(s) }}
    .err(_) {{ fail "read failed: " + path }}
  }}
}}

fn wr_bytes(path: String, ref bs: Bytes) io fails String -> Unit {{
  match write_string(path, String.from_bytes(bs)) {{
    .ok(_) {{}}
    .err(_) {{ fail "write failed: " + path }}
  }}
}}

fn try_png(ref bs: Bytes) -> Bool {{
  let lim = ImageLimits(max_width: 4096u32, max_height: 4096u32, max_pixels: 1000000usize, max_zlib_output: 65536usize)
  match png_decode_with_limits(bs, lim) {{
    .ok(_) {{ true }}
    .err(_) {{ false }}
  }}
}}

fn try_jpg(ref bs: Bytes) -> Bool {{
  let lim = ImageLimits(max_width: 4096u32, max_height: 4096u32, max_pixels: 1000000usize, max_zlib_output: 65536usize)
  match jpeg_decode_with_limits(bs, lim) {{
    .ok(_) {{ true }}
    .err(_) {{ false }}
  }}
}}

fn try_ttf(ref bs: Bytes) -> Bool {{
  match Font.from_bytes(bs) {{
    .ok(f) {{
      match f.rasterize_glyph(0u32, 32.0f32) {{
        .ok(_) {{ true }}
        .err(_) {{ false }}
      }}
    }}
    .err(_) {{ false }}
  }}
}}

fn try_pdf(ref bs: Bytes) -> Bool {{
  match PdfDoc.from_bytes_with_limits(bs, 65536usize) {{
    .ok(doc) {{
      match doc.extract_all_text() {{
        .ok(_) {{ true }}
        .err(_) {{ false }}
      }}
    }}
    .err(_) {{ false }}
  }}
}}

fn main() io fails String -> Unit {{
  let base_live = heap_live_count()
  var i: USize = 0usize
  var png_rej: USize = 0usize
  while i < {len(png_hostile)}usize {{
    let bs = rd_bytes("{fdir}/png_" + String.from_u64(to_u64(i)) + ".bin")?
    if !try_png(bs) {{ png_rej += 1usize }}
    i += 1usize
  }}
  var jpg_rej: USize = 0usize
  i = 0usize
  while i < {len(jpg_hostile)}usize {{
    let bs = rd_bytes("{fdir}/jpg_" + String.from_u64(to_u64(i)) + ".bin")?
    if !try_jpg(bs) {{ jpg_rej += 1usize }}
    i += 1usize
  }}
  var ttf_rej: USize = 0usize
  i = 0usize
  while i < {len(ttf_hostile)}usize {{
    let bs = rd_bytes("{fdir}/ttf_" + String.from_u64(to_u64(i)) + ".bin")?
    if !try_ttf(bs) {{ ttf_rej += 1usize }}
    i += 1usize
  }}
  var pdf_rej: USize = 0usize
  i = 0usize
  while i < {len(pdf_hostile)}usize {{
    let bs = rd_bytes("{fdir}/pdf_" + String.from_u64(to_u64(i)) + ".bin")?
    if !try_pdf(bs) {{ pdf_rej += 1usize }}
    i += 1usize
  }}
  let end_live = heap_live_count()
  println("FUZZ_DONE png_rej=" + String.from_u64(to_u64(png_rej)) +
          " jpg_rej=" + String.from_u64(to_u64(jpg_rej)) +
          " ttf_rej=" + String.from_u64(to_u64(ttf_rej)) +
          " pdf_rej=" + String.from_u64(to_u64(pdf_rej)) +
          " live_delta=" + String.from_int(to_int(end_live) - to_int(base_live)))
  if png_rej != {len(png_hostile)}usize {{ fail "hostile PNG unexpectedly succeeded" }}
  if ttf_rej != {len(ttf_hostile)}usize {{ fail "hostile TTF unexpectedly succeeded" }}
  if pdf_rej != {len(pdf_hostile)}usize {{ fail "hostile PDF unexpectedly succeeded" }}
  if end_live != base_live {{ fail "heap leak detected during hostile fuzzing" }}
}}
"""
    ok, out, err = compile_and_run(sweat_bin, td, "test_fuzz", harness)
    check(ok, f"340 hostile fuzz inputs (110 PNG + 110 JPEG + 60 TTF + 60 PDF): 0 crashes, 0 leaks", err)
    if out:
        print(f"         {out.strip()}")


def test_benchmarks_and_invariants(sweat_bin, td):
    print("\n=== 6. Benchmarks (--release) & Binary Size Invariants ===")
    bench_src = """module main
use std.io (println)
use std.fs (read_to_string, write_string)
use std.time (monotonic_ns)
use std.rt (to_u8, to_u64, to_f64)
use std.image (Image, rgba, png_encode, png_decode, jpeg_encode, jpeg_decode)
use std.font (Font)

fn rd_bytes(path: String) io fails String -> Bytes {
  match read_to_string(path) {
    .ok(s) { Bytes.from_string(s) }
    .err(_) { fail "read failed: " + path }
  }
}

fn wr_bytes(path: String, ref bs: Bytes) io fails String -> Unit {
  match write_string(path, String.from_bytes(bs)) {
    .ok(_) {}
    .err(_) { fail "write failed: " + path }
  }
}

fn main() io fails String -> Unit {
  /* 256x256 synthetic gradient image (262144 bytes RGBA) */
  var img = Image.new(256u32, 256u32)
  var y: U32 = 0u32
  while y < 256u32 {
    var x: U32 = 0u32
    while x < 256u32 {
      img.set_pixel(x, y, rgba(to_u8(x), to_u8(y), to_u8((x ^ y) & 255u32), 255u8))
      x += 1u32
    }
    y += 1u32
  }

  let t0 = monotonic_ns()
  let png = png_encode(img)?
  let t1 = monotonic_ns()
  let dec_p = png_decode(png)?
  let t2 = monotonic_ns()
  let jpg = jpeg_encode(img, 85u8)?
  let t3 = monotonic_ns()
  let dec_j = jpeg_decode(jpg)?
  let t4 = monotonic_ns()

  let font_raw = rd_bytes("@SANS_FONT@")?
  let font = Font.from_bytes(font_raw)?
  let t5 = monotonic_ns()
  var cp: U32 = 33u32
  var total_px: USize = 0usize
  while cp <= 126u32 {
    let gid = font.glyph_id(cp)
    let bm = font.rasterize_glyph(gid, 32.0f32)?
    total_px += bm.alpha.len()
    cp += 1u32
  }
  let t6 = monotonic_ns()

  println("BENCH png_enc_ms=" + String.from_f64(to_f64(t1 - t0) / 1000000.0) +
          " png_dec_ms=" + String.from_f64(to_f64(t2 - t1) / 1000000.0) +
          " jpg_enc_ms=" + String.from_f64(to_f64(t3 - t2) / 1000000.0) +
          " jpg_dec_ms=" + String.from_f64(to_f64(t4 - t3) / 1000000.0) +
          " ttf_94glyphs_ms=" + String.from_f64(to_f64(t6 - t5) / 1000000.0) +
          " check=" + String.from_u64(to_u64(dec_p.width + dec_j.width) + to_u64(total_px)))
}
"""
    bench_src = bench_src.replace("@SANS_FONT@", SANS_FONT)
    ok, out, err = compile_and_run(sweat_bin, td, "bench_media", bench_src, extra_args=["--release"])
    check(ok, "Release benchmark (PNG/JPEG 256x256 + 94 AdwaitaSans glyphs)", err)
    if out:
        print(f"         {out.strip()}")

    # Hello --strip binary size invariant (840 B x86-64 / 792 B AArch64, 0 PT_INTERP, 0 RWX, NX stack)
    hello_bin = os.path.join(td, "hello_strip")
    r = run_cmd([sweat_bin, "build", "examples/hello", "-o", hello_bin, "--strip", "--human"])
    if r.returncode == 0:
        sz = os.path.getsize(hello_bin)
        ok_pie, pie_err = assert_zero_libc_pie(hello_bin)
        check(sz == 840 and ok_pie, f"examples/hello --strip exact 840 B (x86-64) & zero-libc PIE (got {sz} B)", pie_err)
    else:
        check(False, "examples/hello --strip build (x86-64)", r.stderr)

    hello_a64 = os.path.join(td, "hello_strip_a64")
    r_a64 = run_cmd([sweat_bin, "build", "examples/hello", "--target", "aarch64", "-o", hello_a64, "--strip", "--human"])
    if r_a64.returncode == 0:
        sz_a64 = os.path.getsize(hello_a64)
        ok_pie_a64, pie_err_a64 = assert_zero_libc_pie(hello_a64)
        check(sz_a64 == 792 and ok_pie_a64, f"examples/hello --strip exact 792 B (AArch64) & zero-libc PIE (got {sz_a64} B)", pie_err_a64)
    else:
        check(False, "examples/hello --strip build (AArch64)", r_a64.stderr)


def test_security_regressions(sweat_bin, td):
    print("\n=== 7. Security Regression Probes (All 8 Audit Findings) ===")
    # 1. PDF with 4-byte `[<<]` page stream (must not infinite-loop)
    pdf_loop = (
        b"%PDF-1.7\n"
        b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n"
        b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n"
        b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 100 100] /Contents 4 0 R >>\nendobj\n"
        b"4 0 obj\n<< /Length 4 >>\nstream\n[<<]\nendstream\nendobj\n"
    )
    offs = [pdf_loop.index(f"{k} 0 obj".encode()) for k in range(1, 5)]
    xr = len(pdf_loop)
    pdf_loop += (
        f"xref\n0 5\n0000000000 65535 f \n"
        + "".join(f"{o:010d} 00000 n \n" for o in offs)
        + f"trailer\n<< /Size 5 /Root 1 0 R >>\nstartxref\n{xr}\n%%EOF\n"
    ).encode()
    with open(os.path.join(td, "reg_pdf_loop.pdf"), "wb") as f:
        f.write(pdf_loop)

    # 7. PDF missing %%EOF after startxref
    pdf_no_eof = pdf_loop[:-6]
    with open(os.path.join(td, "reg_pdf_no_eof.pdf"), "wb") as f:
        f.write(pdf_no_eof)

    # 2 & 3. Hostile TTFs: equal endPtsOfContours [0, 0], n_contours=-2, and cmap12 start_g=0xFFFFFFFF
    def mk_ttf(glyf_bytes, cmap_bytes):
        head = bytearray(54)
        struct.pack_into(">H", head, 18, 1000)
        struct.pack_into(">h", head, 50, 0)
        maxp = struct.pack(">IH", 0x00010000, 2)
        hhea = bytearray(36)
        struct.pack_into(">hhh", hhea, 4, 800, -200, 0)
        struct.pack_into(">H", hhea, 34, 2)
        hmtx = struct.pack(">HhHh", 500, 0, 500, 0)
        if len(glyf_bytes) % 2 == 1:
            glyf_bytes += b"\x00"
        loca = struct.pack(">HHH", 0, len(glyf_bytes) // 2, len(glyf_bytes) // 2)
        tables = [
            (b"cmap", cmap_bytes), (b"glyf", glyf_bytes), (b"head", bytes(head)),
            (b"hhea", bytes(hhea)), (b"hmtx", hmtx), (b"loca", loca), (b"maxp", maxp),
        ]
        hdr = struct.pack(">IHHHH", 0x00010000, len(tables), 64, 2, 0)
        off = 12 + len(tables) * 16
        d, b = bytearray(), bytearray()
        for tag, content in tables:
            d.extend(struct.pack(">4sIII", tag, 0, off, len(content)))
            b.extend(content)
            off += len(content)
        return hdr + bytes(d) + bytes(b)

    cmap4_min = struct.pack(">HHHH I HHHHHHH HHHH", 0, 1, 3, 1, 12, 4, 32, 0, 2, 2, 0, 0, 0xFFFF, 0, 0xFFFF, 1)
    # Equal endPtsOfContours [0, 0]
    glyf_eq_ep = struct.pack(">hhhhhHHHBB", 2, 0, 0, 100, 100, 0, 0, 0, 0x33, 1) + b"\x00\x00"
    with open(os.path.join(td, "reg_ttf_eq_ep.ttf"), "wb") as f:
        f.write(mk_ttf(glyf_eq_ep, cmap4_min))
    # n_contours = -2
    glyf_neg2 = struct.pack(">hhhhhHH", -2, 0, 0, 100, 100, 0, 0)
    with open(os.path.join(td, "reg_ttf_neg2.ttf"), "wb") as f:
        f.write(mk_ttf(glyf_neg2, cmap4_min))
    # cmap format 12 with start_g = 0xFFFFFFFF
    cmap12_ovf = struct.pack(">HH HHI HHIII III", 0, 1, 3, 10, 12, 12, 0, 28, 0, 1, 65, 90, 0xFFFFFFFF)
    with open(os.path.join(td, "reg_ttf_cmap12.ttf"), "wb") as f:
        f.write(mk_ttf(b"\x00" * 16, cmap12_ovf))

    # 5 & 6. Truncated JPEG (0 entropy bytes after SOS + patched 1024x1024) & duplicate SOS component IDs
    im = PILImage.new("RGB", (8, 8), (10, 20, 30))
    jbuf = io.BytesIO()
    im.save(jbuf, format="JPEG", quality=80)
    jbytes = bytearray(jbuf.getvalue())
    sos_idx = jbytes.index(b"\xFF\xDA")
    sos_len = struct.unpack(">H", jbytes[sos_idx + 2:sos_idx + 4])[0]
    trunc_jpg = bytes(jbytes[:sos_idx + 2 + sos_len])
    with open(os.path.join(td, "reg_jpg_trunc.jpg"), "wb") as f:
        f.write(trunc_jpg)
    # Patch SOF0 dims to 1024x1024 on truncated scan
    trunc_big = bytearray(trunc_jpg)
    sof_idx = trunc_big.index(b"\xFF\xC0")
    struct.pack_into(">HH", trunc_big, sof_idx + 5, 1024, 1024)
    with open(os.path.join(td, "reg_jpg_amp.jpg"), "wb") as f:
        f.write(bytes(trunc_big))
    # Duplicate SOS component IDs (1, 1, 1)
    dup_sos = bytearray(jbytes)
    dup_sos[sos_idx + 5] = 1
    dup_sos[sos_idx + 7] = 1
    dup_sos[sos_idx + 9] = 1
    with open(os.path.join(td, "reg_jpg_dupsos.jpg"), "wb") as f:
        f.write(bytes(dup_sos))

    harness = f"""module main
use std.io (println)
use std.fs (read_to_string)
use std.rt (heap_live_count, to_f32)
use std.image (Image, rgba, png_encode, jpeg_encode, jpeg_decode)
use std.font (Font)
use std.pdf (PdfDoc)

fn rd_bytes(path: String) io fails String -> Bytes {{
  match read_to_string(path) {{
    .ok(s) {{ Bytes.from_string(s) }}
    .err(_) {{ fail "read failed: " + path }}
  }}
}}

fn run_regs() io fails String -> Unit {{
  /* 1. PDF [<<] stream must not hang (returns cleanly with Ok or Err) */
  let p_loop = rd_bytes("{td}/reg_pdf_loop.pdf")?
  let doc_loop = PdfDoc.from_bytes(p_loop)?
  match doc_loop.extract_page_text(0usize) {{ .ok(_) {{}} .err(_) {{}} }}

  /* 7. PDF missing %%EOF must fail */
  let p_noeof = rd_bytes("{td}/reg_pdf_no_eof.pdf")?
  match PdfDoc.from_bytes(p_noeof) {{
    .ok(_) {{ fail "PDF without %%EOF unexpectedly succeeded" }}
    .err(_) {{}}
  }}

  /* 2. TTF equal endPtsOfContours & n_contours=-2 must fail cleanly */
  let f1 = Font.from_bytes(rd_bytes("{td}/reg_ttf_eq_ep.ttf")?)?
  match f1.rasterize_glyph(0u32, 32.0f32) {{
    .ok(_) {{ fail "equal endPtsOfContours unexpectedly succeeded" }}
    .err(_) {{}}
  }}
  let f2 = Font.from_bytes(rd_bytes("{td}/reg_ttf_neg2.ttf")?)?
  match f2.rasterize_glyph(0u32, 32.0f32) {{
    .ok(_) {{ fail "n_contours=-2 unexpectedly succeeded" }}
    .err(_) {{}}
  }}

  /* 3. TTF cmap format 12 start_g=0xFFFFFFFF overflow must return 0 cleanly */
  let f3 = Font.from_bytes(rd_bytes("{td}/reg_ttf_cmap12.ttf")?)?
  if f3.glyph_id(66u32) != 0u32 {{ fail "cmap12 overflow should return 0" }}

  /* 4. TTF px_size NaN / Inf / negative / huge must fail cleanly in both rasterize_glyph and render_text */
  let sans = Font.from_bytes(rd_bytes("{SANS_FONT}")?)?
  let nan32 = to_f32(0.0 / 0.0)
  let inf32 = to_f32(1.0 / 0.0)
  match sans.rasterize_glyph(1u32, nan32) {{ .ok(_) {{ fail "NaN rasterize succeeded" }} .err(_) {{}} }}
  match sans.render_text("", -10.0f32, 0xffffffffu32, 0u32) {{ .ok(_) {{ fail "neg render_text succeeded" }} .err(_) {{}} }}
  match sans.render_text("", 10000.0f32, 0xffffffffu32, 0u32) {{ .ok(_) {{ fail "huge render_text succeeded" }} .err(_) {{}} }}
  match sans.render_text("A", inf32, 0xffffffffu32, 0u32) {{ .ok(_) {{ fail "inf render_text succeeded" }} .err(_) {{}} }}
  match sans.render_text("A", nan32, 0xffffffffu32, 0u32) {{ .ok(_) {{ fail "nan render_text succeeded" }} .err(_) {{}} }}

  /* 5 & 6. JPEG truncated scan, amplification DoS, and duplicate SOS component IDs must fail */
  match jpeg_decode(rd_bytes("{td}/reg_jpg_trunc.jpg")?) {{ .ok(_) {{ fail "trunc jpg succeeded" }} .err(_) {{}} }}
  match jpeg_decode(rd_bytes("{td}/reg_jpg_amp.jpg")?) {{ .ok(_) {{ fail "amp jpg succeeded" }} .err(_) {{}} }}
  match jpeg_decode(rd_bytes("{td}/reg_jpg_dupsos.jpg")?) {{ .ok(_) {{ fail "dup sos jpg succeeded" }} .err(_) {{}} }}

  /* 8. Image pub struct overflow & truncated pixels must not panic */
  let bad_ovf = Image(width: 0xffffffffu32, height: 0xffffffffu32, pixels: Bytes.empty())
  match png_encode(bad_ovf) {{ .ok(_) {{ fail "ovf png_encode succeeded" }} .err(_) {{}} }}
  match jpeg_encode(bad_ovf, 80u8) {{ .ok(_) {{ fail "ovf jpeg_encode succeeded" }} .err(_) {{}} }}
  var dst = Image(width: 4u32, height: 4u32, pixels: Bytes.empty())
  let src = Image(width: 4u32, height: 4u32, pixels: Bytes.empty())
  dst.blit(src, 0i32, 0i32)
  dst.blend_pixel(-1i32, 0i32, 0xffffffffu32)
  dst.blend_pixel(0i32, 0i32, 0xff000080u32)
  dst.fill_rect_alpha(-2i32, -2i32, 10i32, 10i32, 0xff000080u32)
  let _rn = dst.resize_nearest(2u32, 2u32)
  let _rb = dst.resize_bilinear(2u32, 2u32)
  let _tr = dst.to_rgb()

  /* 9. Image.blend_pixel + fill_rect_alpha accuracy & Font.measure_text zero-alloc & bounds */
  var img = Image.new_rgba(16u32, 16u32, rgba(0u8, 0u8, 0u8, 255u8))
  (inout img).fill_rect_alpha(-4i32, -4i32, 8i32, 8i32, rgba(200u8, 100u8, 50u8, 128u8))
  let bp = img.get_pixel(0u32, 0u32)
  let br = (bp >> 24u32) & 255u32
  if br < 99u32 || br > 102u32 {{ fail "fill_rect_alpha blend mismatch" }}
  if img.get_pixel(5u32, 5u32) != rgba(0u8, 0u8, 0u8, 255u8) {{ fail "fill_rect_alpha clipped bounds mismatch" }}
  (inout img).blend_pixel(5i32, 5i32, rgba(255u8, 0u8, 0u8, 255u8))
  if img.get_pixel(5u32, 5u32) != rgba(255u8, 0u8, 0u8, 255u8) {{ fail "blend_pixel opaque mismatch" }}

  match sans.measure_text("A", nan32) {{ .ok(_) {{ fail "nan measure_text succeeded" }} .err(_) {{}} }}
  match sans.measure_text("A", inf32) {{ .ok(_) {{ fail "inf measure_text succeeded" }} .err(_) {{}} }}
  match sans.measure_text("A", -1.0f32) {{ .ok(_) {{ fail "neg measure_text succeeded" }} .err(_) {{}} }}
  let w_short = sans.measure_text("Task", 14.0f32)?
  let w_long = sans.measure_text("Task Manager", 14.0f32)?
  if !(w_short > 0.0f32 && w_long > w_short) {{ fail "measure_text monotonicity failed" }}
  let h_m0 = heap_live_count()
  var mi: Int = 0
  while mi < 200 {{
    let _mw = sans.measure_text("Task Manager — CPU 12.4%", 13.0f32)?
    mi += 1
  }}
  if heap_live_count() != h_m0 {{ fail "measure_text leaked heap" }}
}}

fn main() io fails String -> Unit {{
  let base_live = heap_live_count()
  run_regs()?
  if heap_live_count() != base_live {{
    fail "heap leak in security regressions"
  }}
  println("ALL_8_REGRESSIONS_OK")
}}
"""
    ok, out, err = compile_and_run(sweat_bin, td, "test_sec_reg", harness, timeout=15)
    check(ok and "ALL_8_REGRESSIONS_OK" in out, "All 8 security regression probes passed (0 hangs, 0 panics, 0 leaks)", err)


def test_gui_primitives_and_glyph_cache(sweat_bin, td):
    print("\n=== 8. GUI 2D Primitives (Rounded Rect, Stroke, Line, Clipped Blit) & GlyphCache ===")
    src = f'''module test_gui_glyph_cache
use std.image (Image, rgba)
use std.font (Font, GlyphBitmap, GlyphCache)
use std.fs (read_to_string)
use std.io (println)
use std.rt (heap_alloc_count, heap_live_count, to_u32)

fn same_bitmap(ref a: GlyphBitmap, ref b: GlyphBitmap) -> Bool {{
  if a.width != b.width || a.height != b.height {{ return false }}
  if a.bearing_x != b.bearing_x || a.bearing_y != b.bearing_y {{ return false }}
  if a.advance_x != b.advance_x || a.alpha.len() != b.alpha.len() {{ return false }}
  for i in 0usize..a.alpha.len() {{ if a.alpha[i] != b.alpha[i] {{ return false }} }}
  true
}}

fn run_gui() io fails String -> Unit {{
  var canvas = Image.new_rgba(128u32, 96u32, rgba(20u8, 24u8, 32u8, 255u8))
  // Rounded rect + stroke + line + negative/giant out-of-bounds clip stress
  (inout canvas).fill_rounded_rect(8i32, 8i32, 64i32, 32i32, 8i32, rgba(60u8, 120u8, 220u8, 255u8))
  (inout canvas).fill_rounded_rect(-50i32, -50i32, 20i32, 20i32, 10i32, rgba(255u8, 0u8, 0u8, 255u8))
  (inout canvas).stroke_rect(4i32, 4i32, 72i32, 40i32, 2i32, rgba(255u8, 255u8, 255u8, 255u8))
  (inout canvas).draw_line(0i32, 0i32, 127i32, 95i32, rgba(0u8, 255u8, 128u8, 255u8))
  (inout canvas).draw_line(-10i32, -10i32, 200i32, 200i32, rgba(255u8, 255u8, 0u8, 128u8))

  // Clipped blit
  let sprite = Image.new_rgba(20u32, 20u32, rgba(255u8, 0u8, 0u8, 255u8))
  (inout canvas).blit_clipped(sprite, 80i32, 10i32, 85i32, 15i32, 10i32, 10i32)
  // Inside clip -> red; outside clip -> background
  assert canvas.get_pixel(86u32, 16u32) == rgba(255u8, 0u8, 0u8, 255u8)
  assert canvas.get_pixel(81u32, 11u32) == rgba(20u8, 24u8, 32u8, 255u8)
  // Rounded rect center -> blue, outer top-right corner pixel (71, 8) -> background (AA clipped)
  assert canvas.get_pixel(40u32, 24u32) == rgba(60u8, 120u8, 220u8, 255u8)
  assert canvas.get_pixel(71u32, 8u32) == rgba(20u8, 24u8, 32u8, 255u8)

  // GlyphCache + draw_text_into + bounded eviction
  let fstr = read_to_string("{SANS_FONT}") else {{ fail "read font failed" }}
  let fbytes = fstr.as_bytes()
  let font = Font.from_bytes(fbytes)?
  var cache = GlyphCache.new(12usize)
  let adv1 = (inout cache).draw_text_into(font, inout canvas, 12i32, 70i32, "hello hello", 16.0f32, rgba(240u8, 240u8, 240u8, 255u8), 0i32, 0i32, 128i32, 96i32)?
  assert adv1 > 10.0f32
  assert cache.hits() >= 5u64
  assert cache.len() <= 12usize
  // Trigger bounded eviction (>12 distinct glyphs)
  let _ = (inout cache).draw_text_into(font, inout canvas, 12i32, 88i32, "ABCDEFGHIJKLMNOPQRSTUVWXYZ", 14.0f32, rgba(200u8, 220u8, 255u8, 255u8), 0i32, 0i32, 128i32, 96i32)?
  assert cache.len() == 12usize
  let adv2 = font.draw_text_into(inout canvas, 12i32, 50i32, "Sweat", 14.0f32, rgba(255u8, 200u8, 80u8, 255u8), 0i32, 0i32, 128i32, 96i32)?
  assert adv2 > 5.0f32
  (inout cache).clear()
  assert cache.len() == 0usize && cache.hits() == 0u64 && cache.misses() == 0u64

  // Near sizes and font-local glyph IDs must have distinct entries.
  let mono_data = read_to_string("{MONO_FONT}") else {{ fail "read second font failed" }}
  let mono = Font.from_bytes(mono_data.as_bytes())?
  let gid = font.glyph_id(87u32)
  assert gid > 0u32 && gid < to_u32(mono.num_glyphs())
  let first = cache.get_or_rasterize(font, gid, 16.0f32)?
  let near = cache.get_or_rasterize(font, gid, 16.02f32)?
  assert same_bitmap(near, font.rasterize_glyph(gid, 16.02f32)?)
  assert cache.len() == 2usize && cache.misses() == 2u64
  let before = heap_alloc_count()
  assert same_bitmap(first, cache.get_or_rasterize(font, gid, 16.0f32)?)
  assert cache.hits() == 1u64 && heap_alloc_count() == before
  var copy = cache
  let other = cache.get_or_rasterize(mono, gid, 16.0f32)?
  assert same_bitmap(other, mono.rasterize_glyph(gid, 16.0f32)?)
  assert cache.misses() == 3u64 && cache.len() == 1usize
  assert same_bitmap(first, copy.get_or_rasterize(font, gid, 16.0f32)?)
  assert copy.len() == 2usize && copy.hits() == 2u64
  match cache.get_or_rasterize(font, gid, 0.0f32) {{
    .ok(_) {{ fail "invalid size accepted" }}
    .err(_) {{}}
  }}
  assert same_bitmap(other, cache.get_or_rasterize(mono, gid, 16.0f32)?)
  assert cache.hits() == 2u64
  // A cache hit does not change FIFO eviction order.
  var fifo = GlyphCache.new(2usize)
  for id in [1u32, 2u32, 1u32, 3u32, 2u32, 1u32] {{
    let _ = fifo.get_or_rasterize(font, id, 14.0f32)?
  }}
  assert fifo.hits() == 2u64 && fifo.misses() == 4u64
  var single = GlyphCache.new(1usize)
  for id in [1u32, 2u32, 3u32, 2u32, 2u32] {{
    let bm = single.get_or_rasterize(font, id, 14.0f32)?
    assert same_bitmap(bm, font.rasterize_glyph(id, 14.0f32)?)
  }}
  assert single.hits() == 1u64 && single.misses() == 4u64
}}

fn main() io fails String -> Unit {{
  let h0 = unsafe {{ heap_live_count() }}
  run_gui()?
  let h1 = unsafe {{ heap_live_count() }}
  if h1 != h0 {{
    fail "heap leak in GUI/GlyphCache test"
  }}
  println("GUI_GLYPH_CACHE_OK")
}}
'''
    ok, out, err = compile_and_run(sweat_bin, td, "test_gui_glyph_cache", src, timeout=20)
    check(ok and "GUI_GLYPH_CACHE_OK" in out, "Image 2D primitives (rounded_rect/stroke/line/blit_clipped/draw_alpha_mask) + GlyphCache eviction & draw_text_into (0 leaks)", err or out)


def test_image_copy_rect(sweat_bin, td):
    rng = random.Random(217)
    cases = [
        (0, 0, 9, 6, 0, 0),
        (0, 0, 9, 5, 0, 1),
        (0, 1, 9, 5, 0, 0),
        (0, 0, 8, 6, 1, 0),
        (1, 0, 8, 6, 0, 0),
        (0, 0, 8, 5, 1, 1),
        (1, 1, 8, 5, 0, 0),
        (-2, -1, 10, 8, 1, 2),
        (1, 2, 10, 8, -2, -1),
        (-3, -2, 14, 12, -1, -3),
        (0, 0, 0, 6, 1, 1),
        (0, 0, 9, -1, 1, 1),
        (-2147483648, 0, 2147483647, 6, 0, 0),
        (0, 0, 2147483647, 2147483647, 2147483647, 2147483647),
        (0, 0, 2147483647, 2147483647, -2147483648, -2147483648),
        (0, 0, 2147483647, 2147483647, 0, 0),
    ]
    cases += [tuple(rng.randint(-5, 13) for _ in range(6)) for _ in range(100)]
    # Exercise every horizontal/vertical displacement, not just random
    # mostly-clipped rectangles. Each comparison uses pre-copy source bytes.
    cases += [(0, 0, 9, 6, dx, dy) for dx in range(-8, 9) for dy in range(-5, 6)]
    case_source = "\n".join(
        "  (inout cases).push(CopyCase(" +
        ", ".join(f"{key}: {value}i32" for key, value in
                  zip(("sx", "sy", "w", "h", "dx", "dy"), case)) + "))"
        for case in cases
    )
    source = r'''
module image_copy_rect.main
use std.image (Image)
use std.io (println)
use std.rt (to_usize, to_u64, to_u8)

struct CopyCase { sx: I32, sy: I32, w: I32, h: I32, dx: I32, dy: I32 }

fn pattern(w: U32, h: U32, seed: U64) -> Image {
  var img = Image.new_rgba(w, h, 0u32)
  var i = 0usize
  while i < img.pixels.len() {
    img.pixels[i] = to_u8((to_u64(i) * 37u64 + seed) % 256u64)
    i += 1usize
  }
  img
}

fn emit(ref img: Image) io -> Unit {
  var line = ""
  var i = 0usize
  while i < img.pixels.len() {
    line = line + String.from_u64(to_u64(img.pixels[i])) + ","
    i += 1usize
  }
  println(line)
}

fn main() io -> Unit {
  var cases: List[CopyCase] = List.empty()
@CASES@
  let src = pattern(9u32, 6u32, 11u64)
  var ci = 0usize
  while ci < cases.len() {
    let c = cases[ci]
    var dst = pattern(7u32, 5u32, 97u64)
    (inout dst).copy_rect(src, c.sx, c.sy, c.w, c.h, c.dx, c.dy)
    emit(dst)
    var same = pattern(9u32, 6u32, 11u64)
    (inout same).copy_rect_within(c.sx, c.sy, c.w, c.h, c.dx, c.dy)
    emit(same)
    ci += 1usize
  }
  emit(src)
  var shared = src
  (inout shared).copy_rect(src, 0i32, 0i32, 8i32, 6i32, 1i32, 0i32)
  emit(shared)
  emit(src)
  var within = src
  (inout within).copy_rect_within(0i32, 0i32, 9i32, 5i32, 0i32, 1i32)
  emit(within)
  emit(src)
  var empty = Image.new_rgba(0u32, 0u32, 0u32)
  (inout empty).copy_rect(src, 0i32, 0i32, 9i32, 6i32, 0i32, 0i32)
  (inout empty).copy_rect_within(0i32, 0i32, 9i32, 6i32, 0i32, 0i32)
  emit(empty)
  var wide = pattern(257u32, 9u32, 11u64)
  (inout wide).copy_rect_within(0i32, 0i32, 257i32, 7i32, 0i32, 2i32)
  emit(wide)
  wide = pattern(257u32, 9u32, 11u64)
  (inout wide).copy_rect_within(0i32, 2i32, 257i32, 7i32, 0i32, 0i32)
  emit(wide)
  wide = pattern(257u32, 9u32, 11u64)
  (inout wide).copy_rect_within(0i32, 0i32, 253i32, 7i32, 1i32, 1i32)
  emit(wide)
  let wide_src = pattern(257u32, 9u32, 97u64)
  (inout wide).copy_rect(wide_src, 0i32, 0i32, 257i32, 9i32, 0i32, 0i32)
  emit(wide)
}
'''.replace("@CASES@", case_source)

    def pattern(w, h, seed):
        return [(i * 37 + seed) % 256 for i in range(w * h * 4)]

    def copied(src, sw, sh, dst, dw, dh, case):
        sx, sy, w, h, dx, dy = case
        out = list(dst)
        # Iterate bounded destination coordinates so extreme I32 inputs do
        # not make the oracle unbounded.
        for y in range(dh):
            for x in range(dw):
                ox, oy = x - dx, y - dy
                rx, ry = sx + ox, sy + oy
                if 0 <= ox < w and 0 <= oy < h and 0 <= rx < sw and 0 <= ry < sh:
                    a, b = (y * dw + x) * 4, (ry * sw + rx) * 4
                    out[a:a + 4] = src[b:b + 4]
        return out

    src_pixels = pattern(9, 6, 11)
    expected = []
    for case in cases:
        expected.append(copied(src_pixels, 9, 6, pattern(7, 5, 97), 7, 5, case))
        expected.append(copied(src_pixels, 9, 6, src_pixels, 9, 6, case))
    expected.extend([
        src_pixels,
        copied(src_pixels, 9, 6, src_pixels, 9, 6, (0, 0, 8, 6, 1, 0)),
        src_pixels,
        copied(src_pixels, 9, 6, src_pixels, 9, 6, (0, 0, 9, 5, 0, 1)),
        src_pixels, [],
    ])
    wide_pixels = pattern(257, 9, 11)
    expected.extend(copied(wide_pixels, 257, 9, wide_pixels, 257, 9, case) for case in (
        (0, 0, 257, 7, 0, 2), (0, 2, 257, 7, 0, 0), (0, 0, 253, 7, 1, 1),
    ))
    expected.append(pattern(257, 9, 97))
    variants = [
        ("native", [], []),
        ("scalar", ["--no-simd"], []),
        ("release", ["--release"], []),
    ]
    qemu = shutil.which("qemu-aarch64") or shutil.which("qemu-aarch64-static")
    if qemu:
        variants.append(("aarch64", ["--target", "aarch64-linux"], [qemu]))
    for suffix, flags, runner in variants:
        binary, err = compile_sweat(
            sweat_bin, td, f"image_copy_rect_{suffix}", source,
            extra_args=flags + ["--forbid-unsafe"], check_elf=not runner)
        out = ""
        ok = False
        if binary:
            result = run_cmd(runner + [binary], timeout=120)
            ok = result.returncode == 0
            out = result.stdout
            err = result.stderr
        actual = [[int(v) for v in line.split(",") if v] for line in out.splitlines()]
        mismatch = next((i for i, (a, b) in enumerate(zip(actual, expected)) if a != b), None)
        check(ok and actual == expected,
              f"Image rectangle copy ({suffix}): clipping, alpha, overlap, COW, I32 extremes",
              err or f"first mismatch={mismatch}, rows={len(actual)}/{len(expected)}")

    invalid_source = r'''
module invalid_image_copy.main
use std.image (Image)
fn main() {
  var bad = Image.new_rgba(1u32, 1u32, 0u32)
  bad.width = 4294967295u32
  bad.height = 4294967295u32
  var good = Image.new_rgba(2u32, 2u32, 0u32)
  @COPY@
}
'''
    for name, copy in (
        ("bad_source", "(inout good).copy_rect(bad, 0i32, 0i32, 1i32, 1i32, 0i32, 0i32)"),
        ("bad_destination", "(inout bad).copy_rect(good, 0i32, 0i32, 1i32, 1i32, 0i32, 0i32)"),
        ("bad_within", "(inout bad).copy_rect_within(0i32, 0i32, 1i32, 1i32, 1i32, 1i32)"),
    ):
        binary, err = compile_sweat(sweat_bin, td, name, invalid_source.replace("@COPY@", copy))
        if binary:
            result = run_cmd([binary], timeout=10)
            check(result.returncode == 101 and "assert" in result.stderr,
                  f"Image rectangle copy rejects undersized storage ({name})", result.stderr)
        else:
            check(False, f"Image rectangle copy rejects undersized storage ({name})", err)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", default="./build/sweat-stage2")
    args = ap.parse_args()
    sweat_bin = os.path.abspath(args.compiler)
    with tempfile.TemporaryDirectory(prefix="sweat_t3_media_") as td:
        test_png_and_image(sweat_bin, td)
        test_image_copy_rect(sweat_bin, td)
        test_jpeg(sweat_bin, td)
        test_font(sweat_bin, td)
        test_typographic_metrics(sweat_bin, td)
        test_pdf(sweat_bin, td)
        test_pdf_metadata(sweat_bin, td)
        test_pdf_links(sweat_bin, td)
        test_pdf_strokes(sweat_bin, td)
        test_pdf_jpeg(sweat_bin, td)
        test_pdf_smask(sweat_bin, td)
        test_pdf_arrays(sweat_bin, td)
        test_pdf_object_streams(sweat_bin, td)
        test_pdf_embedded(sweat_bin, td)
        test_pdf_cmap(sweat_bin, td)
        test_pdf_win_ansi(sweat_bin, td)
        test_hostile_fuzz(sweat_bin, td)
        test_benchmarks_and_invariants(sweat_bin, td)
        test_security_regressions(sweat_bin, td)
        test_gui_primitives_and_glyph_cache(sweat_bin, td)

    print(f"\nSummary: {PASS} passed, {FAIL} failed")
    sys.exit(0 if FAIL == 0 else 1)


if __name__ == "__main__":
    main()
