#!/usr/bin/env python3
"""GAP-11 `std.pdf`: ExtGState fill/stroke alpha, rotated text, and
straight-alpha (SMask) images.

The Sweat client is built strict-safe (`--forbid-unsafe
--deny-unused-must-use`) by the compiler given with `--compiler`
(default: `$SWEAT_BIN` or `build/sweat-stage2`) and writes several PDFs
that this script then verifies independently in Python:

* structure: `startxref` and every xref offset points at its object,
  object graph has no gaps, link annotations sit after image/mask ids;
* content streams (FlateDecode inflated here): `/GS<fill>X<stroke>` and
  fill-only `/FA<level>` operators, text matrices for 90 / -35 / 0
  degrees, PDF literal-string escaping of rotated text;
* image XObjects: color streams are the untouched RGB bytes and the
  `/SMask` DeviceGray streams are the untouched alpha bytes (straight,
  never premultiplied or flattened);
* compositing: Poppler (`pdftoppm`, when available) renders the page,
  and sampled pixels must equal src*alpha + dst*(1-alpha) for the RGBA
  image over black and over white, 0.5 fill alpha, 0.25 stroke alpha,
  opaque restore, and page-alpha restoration after rotated text;
* failure atomicity: invalid alpha/geometry/text/image inputs are
  rejected inside the client and the resulting document is byte-equal
  to a control built without the attempts; repeated builds are
  byte-identical; a fully opaque `draw_image_rgba` emits exactly what
  `draw_image` emits, and a legacy-only document keeps its exact
  pre-existing content-stream bytes (no /GS, /FA or /SMask).

Usage: python3 tests/test_pdf_alpha.py [--compiler PATH]
"""

import argparse
import os
import re
import shutil
import subprocess
import sys
import tempfile
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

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


def run(cmd, timeout=300):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)


CLIENT = r'''module main
use std.fs (write_string)
use std.image (Image, rgba)
use std.pdf (PdfWriter, PdfPage, PdfDoc)
use std.rt (f64_from_bits)

fn wr(path: String, ref data: Bytes) io fails String -> Unit {
  match write_string(path, data.as_string()) {
    .ok(_) {}
    .err(_) { fail "write failed: " + path }
  }
}

/* 2x2 straight-alpha fixture: opaque red, half green, clear blue,
   quarter white. Row 0 is the top row when painted. */
fn fixture_image() -> Image {
  var img = Image.new_rgba(2u32, 2u32, 0u32)
  img.set_pixel_rgba(0u32, 0u32, 255u8, 0u8, 0u8, 255u8)
  img.set_pixel_rgba(1u32, 0u32, 0u8, 255u8, 0u8, 128u8)
  img.set_pixel_rgba(0u32, 1u32, 0u8, 0u8, 255u8, 0u8)
  img.set_pixel_rgba(1u32, 1u32, 255u8, 255u8, 255u8, 64u8)
  img
}

fn build_main() fails String -> Bytes {
  var w = PdfWriter.new()
  var p = PdfPage.new(300.0, 300.0)
  let img = fixture_image()
  /* RGBA over black (PDF 0,200 100x100) and over white (200,200). */
  p.set_color(0.0, 0.0, 0.0)
  p.fill_rect(0.0, 200.0, 100.0, 100.0)
  p.draw_image_rgba(img, 0.0, 200.0, 100.0, 100.0)?
  p.set_color(1.0, 1.0, 1.0)
  p.fill_rect(200.0, 200.0, 100.0, 100.0)
  p.draw_image_rgba(img, 200.0, 200.0, 100.0, 100.0)?
  /* Fill alpha 0.5, stroke alpha 0.25, then opaque restore. */
  p.set_color(0.0, 0.0, 0.0)
  p.set_ext_gstate(0.5, 1.0)?
  p.fill_rect(0.0, 0.0, 100.0, 50.0)
  p.set_ext_gstate(1.0, 0.25)?
  p.set_line_width(10.0)
  p.stroke_rect(200.0, 0.0, 100.0, 50.0)
  p.set_ext_gstate(1.0, 1.0)?
  p.set_color(0.0, 0.0, 0.0)
  p.fill_rect(200.0, 50.0, 100.0, 50.0)
  /* Page fill alpha 0.75; rotated text at 0.25 must not leak into the
     following fill (which stays 0.75, not 0.25 and not opaque). */
  p.set_ext_gstate(0.75, 1.0)?
  p.set_color(0.0, 0.0, 0.0)
  p.draw_text_rotated("VERT", 20.0, 115.0, 24.0, 90.0, 0x000000ffu32, 0.25)?
  p.fill_rect(150.0, 100.0, 50.0, 50.0)
  p.draw_text_rotated("DIAG \\ (x)\n", 120.0, 190.0, 16.0, -35.0, 0x000000ffu32, 0.5)?
  p.draw_text_rotated("LEVEL", 250.0, 110.0, 12.0, 0.0, 0xff0000ffu32, 1.0)?
  w.add_page(p)
  /* Page 2: legacy stroke alpha + plain opaque image + RGBA image
     (mask id between the plain image and the link annotation). */
  var p2 = PdfPage.letter()
  p2.set_color(0.0, 0.0, 0.0)
  p2.draw_text(72.0, 720.0, 18.0, "Second Page")
  p2.set_stroke_alpha(0.5)?
  p2.set_line_width(2.0)
  p2.stroke_rect(70.0, 600.0, 100.0, 50.0)
  p2.draw_image(Image.new_rgba(1u32, 1u32, rgba(255u8, 0u8, 0u8, 255u8)), 300.0, 600.0, 50.0, 50.0)
  p2.draw_image_rgba(Image.new_rgba(1u32, 1u32, rgba(0u8, 0u8, 255u8, 128u8)), 100.0, 600.0, 50.0, 50.0)?
  p2.link(75.0, 700.0, 50.0, 20.0, "https://example.org/x?y=1")?
  w.add_page(p2)
  w.finish()?
}

fn valid_page(inout p: PdfPage) fails String -> Unit {
  p.set_color(0.0, 0.0, 0.0)
  p.fill_rect(0.0, 0.0, 50.0, 50.0)
  p.set_ext_gstate(0.5, 0.25)?
  p.fill_rect(50.0, 50.0, 50.0, 50.0)
  p.draw_text_rotated("OK (x)", 10.0, 10.0, 12.0, 30.0, 0xff0000ffu32, 0.5)?
  p.draw_image_rgba(Image.new_rgba(1u32, 1u32, rgba(0u8, 0u8, 255u8, 128u8)), 60.0, 10.0, 20.0, 20.0)?
}

fn build_control() fails String -> Bytes {
  var w = PdfWriter.new()
  var p = PdfPage.new(100.0, 100.0)
  valid_page(inout p)?
  w.add_page(p)
  w.finish()?
}

fn build_invalid() fails String -> Bytes {
  let nan = f64_from_bits(0x7ff8000000000000u64)
  let inf = f64_from_bits(0x7ff0000000000000u64)
  var w = PdfWriter.new()
  var p = PdfPage.new(100.0, 100.0)
  let img = Image.new_rgba(1u32, 1u32, rgba(0u8, 0u8, 255u8, 128u8))
  let zero = Image.new(0u32, 0u32)
  let short = Image(width: 2u32, height: 2u32, pixels: Bytes.from_string("abc"))
  if p.set_ext_gstate(-0.01, 0.5).is_ok() { fail "negative fill alpha accepted" }
  if p.set_ext_gstate(0.5, 1.01).is_ok() { fail "stroke alpha over 1 accepted" }
  if p.set_ext_gstate(nan, 0.5).is_ok() { fail "NaN fill alpha accepted" }
  if p.set_ext_gstate(0.5, inf).is_ok() { fail "infinite stroke alpha accepted" }
  p.set_color(0.0, 0.0, 0.0)
  p.fill_rect(0.0, 0.0, 50.0, 50.0)
  if p.draw_text_rotated("X", 10.0, 10.0, 12.0, 30.0, 0xff0000ffu32, nan).is_ok() { fail "NaN text alpha accepted" }
  if p.draw_text_rotated("X", 10.0, 10.0, 12.0, inf, 0xff0000ffu32, 0.5).is_ok() { fail "infinite angle accepted" }
  if p.draw_text_rotated("X", nan, 10.0, 12.0, 30.0, 0xff0000ffu32, 0.5).is_ok() { fail "NaN x accepted" }
  if p.draw_text_rotated("X", 10.0, inf, 12.0, 30.0, 0xff0000ffu32, 0.5).is_ok() { fail "infinite y accepted" }
  if p.draw_text_rotated("X", 2000000.0, 10.0, 12.0, 30.0, 0xff0000ffu32, 0.5).is_ok() { fail "out of range x accepted" }
  if p.draw_text_rotated("X", 10.0, 10.0, 0.0, 30.0, 0xff0000ffu32, 0.5).is_ok() { fail "zero size accepted" }
  if p.draw_text_rotated("X", 10.0, 10.0, -12.0, 30.0, 0xff0000ffu32, 0.5).is_ok() { fail "negative size accepted" }
  if p.draw_text_rotated("X", 10.0, 10.0, 12.0, nan, 0xff0000ffu32, 0.5).is_ok() { fail "NaN angle accepted" }
  if p.draw_text_rotated("", 10.0, 10.0, 12.0, 30.0, 0xff0000ffu32, 0.5).is_ok() { fail "empty text accepted" }
  if p.draw_text_rotated("X", 10.0, 10.0, 12.0, 30.0, 0xff0000ffu32, -0.1).is_ok() { fail "negative text alpha accepted" }
  if p.draw_text_rotated("X", 10.0, 10.0, 12.0, 30.0, 0xff0000ffu32, 1.1).is_ok() { fail "text alpha over 1 accepted" }
  p.set_ext_gstate(0.5, 0.25)?
  p.fill_rect(50.0, 50.0, 50.0, 50.0)
  if p.draw_image_rgba(img, nan, 0.0, 10.0, 10.0).is_ok() { fail "NaN image x accepted" }
  if p.draw_image_rgba(img, 0.0, 0.0, 0.0, 10.0).is_ok() { fail "zero image width accepted" }
  if p.draw_image_rgba(img, 0.0, 0.0, 10.0, -5.0).is_ok() { fail "negative image height accepted" }
  if p.draw_image_rgba(zero, 0.0, 0.0, 10.0, 10.0).is_ok() { fail "zero-size image accepted" }
  if p.draw_image_rgba(short, 0.0, 0.0, 10.0, 10.0).is_ok() { fail "short pixel buffer accepted" }
  p.draw_text_rotated("OK (x)", 10.0, 10.0, 12.0, 30.0, 0xff0000ffu32, 0.5)?
  p.draw_image_rgba(img, 60.0, 10.0, 20.0, 20.0)?
  w.add_page(p)
  w.finish()?
}

fn build_plain() fails String -> Bytes {
  var w = PdfWriter.new()
  var p = PdfPage.new(100.0, 100.0)
  p.set_stroke_alpha(0.5)?
  p.draw_text(10.0, 20.0, 12.0, "hi")
  p.draw_image(Image.new_rgba(1u32, 1u32, rgba(255u8, 0u8, 0u8, 255u8)), 30.0, 30.0, 10.0, 10.0)
  w.add_page(p)
  w.finish()?
}

fn opaque_equal() fails String -> Bool {
  let img = fixture_image()
  var img2 = Image.new_rgba(2u32, 2u32, 0u32)
  img2.set_pixel_rgba(0u32, 0u32, 255u8, 0u8, 0u8, 255u8)
  img2.set_pixel_rgba(1u32, 0u32, 0u8, 255u8, 0u8, 255u8)
  img2.set_pixel_rgba(0u32, 1u32, 0u8, 0u8, 255u8, 255u8)
  img2.set_pixel_rgba(1u32, 1u32, 255u8, 255u8, 255u8, 255u8)
  var wa = PdfWriter.new()
  var pa = PdfPage.new(100.0, 100.0)
  pa.draw_image(img2, 10.0, 10.0, 50.0, 50.0)
  wa.add_page(pa)
  let a = wa.finish()?
  var wb = PdfWriter.new()
  var pb = PdfPage.new(100.0, 100.0)
  pb.draw_image_rgba(img2, 10.0, 10.0, 50.0, 50.0)?
  wb.add_page(pb)
  let b = wb.finish()?
  let _ = img
  a.as_string() == b.as_string()
}

fn main() io fails String -> Unit {
  let dir = "OUTDIR"
  let m1 = build_main()?
  let m2 = build_main()?
  if m1.as_string() != m2.as_string() { fail "main document is not deterministic" }
  wr(dir + "/main.pdf", m1)?
  wr(dir + "/main2.pdf", m2)?
  let control = build_control()?
  let invalid = build_invalid()?
  if control.as_string() != invalid.as_string() { fail "invalid inputs mutated the page" }
  wr(dir + "/control.pdf", control)?
  wr(dir + "/invalid.pdf", invalid)?
  if !opaque_equal()? { fail "opaque draw_image_rgba differs from draw_image" }
  wr(dir + "/plain.pdf", build_plain()?)?
  let doc = PdfDoc.from_bytes(m1)?
  if doc.page_count() != 2usize { fail "page count mismatch" }
  let t0 = doc.extract_page_text(0usize)?
  if !t0.contains("VERT") || !t0.contains("DIAG") { fail "rotated text missing from extraction: " + t0 }
  let t1 = doc.extract_page_text(1usize)?
  if !t1.contains("Second Page") { fail "page 2 text missing: " + t1 }
  let im0 = doc.page_image(0usize, "Im0", 256usize)?
  if im0.width != 2u32 || im0.height != 2u32 { fail "Im0 size mismatch" }
  if im0.pixels[0usize] != 255u8 || im0.pixels[3usize] != 255u8 { fail "Im0 opaque red mismatch" }
  if im0.pixels[5usize] != 255u8 || im0.pixels[7usize] != 128u8 { fail "Im0 half green mismatch" }
  if im0.pixels[10usize] != 255u8 || im0.pixels[11usize] != 0u8 { fail "Im0 clear blue mismatch" }
  if im0.pixels[15usize] != 64u8 { fail "Im0 quarter white alpha mismatch" }
  let im1 = doc.page_image(1usize, "Im1", 256usize)?
  if im1.width != 1u32 || im1.pixels[2usize] != 255u8 || im1.pixels[3usize] != 128u8 { fail "page 2 SMask readback mismatch" }
}
'''


def parse_pdf(pdf):
    """Return (objects, trailer) with xref-offset-verified object slices."""
    sx = pdf.rfind(b"startxref\n")
    xref_off = int(pdf[sx + 10:].split()[0])
    assert pdf[xref_off:xref_off + 4] == b"xref", "startxref does not point at xref"
    table, trailer = pdf[xref_off:].split(b"trailer\n", 1)
    lines = table.splitlines()
    size = int(lines[1].split()[1])
    objects = {}
    ok = True
    for oid in range(1, size):
        entry = lines[2 + oid].decode("ascii")
        off = int(entry.split()[0])
        if entry.split()[2] != "n" or not pdf.startswith(f"{oid} 0 obj\n".encode(), off):
            ok = False
            break
        end = pdf.find(b"endobj\n", off)
        objects[oid] = pdf[off:end + 7]
    return objects, trailer, ok, size


def stream_of(obj):
    m = re.search(rb"stream\n(.*?)\nendstream", obj, re.S)
    if not m:
        return None
    return zlib.decompress(m.group(1))


def object_ids_with(objects, needle):
    return [oid for oid, body in sorted(objects.items()) if needle in body]


def close_px(img, x, y, want, tol, name):
    got = img.getpixel((x, y))
    ok = all(abs(int(g) - int(w)) <= tol for g, w in zip(got, want))
    check(ok, f"render {name} @{(x, y)} ~= {want}", f"got {got}")


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--compiler", type=Path,
                    default=Path(os.environ.get("SWEAT_BIN", str(ROOT / "build" / "sweat-stage2"))))
    args = ap.parse_args()
    compiler = str(args.compiler.resolve())
    if not Path(compiler).exists():
        print(f"compiler not found: {compiler} (build first or pass --compiler)")
        return 2

    with tempfile.TemporaryDirectory(prefix="sweat-pdf-alpha-") as td:
        td = Path(td)
        src = td / "pdfalpha.swt"
        src.write_text(CLIENT.replace("OUTDIR", str(td)), encoding="utf-8")
        exe = td / "pdfalpha"
        proc = run([compiler, "build", str(src), "--no-cache", "--human",
                    "--forbid-unsafe", "--deny-unused-must-use",
                    "--release", "--strip", "-o", str(exe)])
        check(proc.returncode == 0, "strict-safe client build",
              f"rc={proc.returncode} {proc.stdout[-1200:]} {proc.stderr[-1200:]}")
        if proc.returncode != 0:
            print(f"\n{PASS} passed, {FAIL} failed")
            return 1
        r = run([str(exe)])
        check(r.returncode == 0, "client run (invalid inputs rejected, docs round-trip via PdfDoc)",
              f"rc={r.returncode} {r.stdout[-1200:]} {r.stderr[-1200:]}")
        if r.returncode != 0:
            print(f"\n{PASS} passed, {FAIL} failed")
            return 1

        main_pdf = (td / "main.pdf").read_bytes()
        check(main_pdf == (td / "main2.pdf").read_bytes(), "repeated build is byte-identical")
        check((td / "control.pdf").read_bytes() == (td / "invalid.pdf").read_bytes(),
              "invalid inputs leave output bytes unchanged (no corruption)")

        objects, trailer, xref_ok, size = parse_pdf(main_pdf)
        check(xref_ok, f"all {size - 1} xref offsets point at their objects across both pages")
        check(b"/Size " + str(size).encode() in trailer, "trailer /Size matches xref table")

        # Page 1 resources: combined + fill-only ExtGState entries.
        page1_ids = [oid for oid, b in objects.items()
                     if b"/Type /Page " in b and b"/MediaBox [0 0 300 300]" in b]
        check(len(page1_ids) == 1, "page 1 object found")
        p1 = objects[page1_ids[0]] if page1_ids else b""
        for frag in (b"/FA25 << /Type /ExtGState /ca 0.25 >>",
                     b"/FA50 << /Type /ExtGState /ca 0.5 >>",
                     b"/GS50X100 << /Type /ExtGState /ca 0.5 /CA 1 >>",
                     b"/GS100X25 << /Type /ExtGState /ca 1 /CA 0.25 >>",
                     b"/GS100X100 << /Type /ExtGState /ca 1 /CA 1 >>",
                     b"/GS75X100 << /Type /ExtGState /ca 0.75 /CA 1 >>"):
            check(frag in p1, f"page resources contain {frag.decode()}")
        check(p1.count(b"/ExtGState <<") == 1, "single ExtGState resource dictionary on page 1")

        # Page 1 content stream operators.
        contents_id = int(re.search(rb"/Contents (\d+) 0 R", p1).group(1))
        ops = stream_of(objects[contents_id])
        check(ops is not None and ops.count(b" gs") == 6 and ops.count(b" gs\n") == 4,
              "page 1 emits 4 combined + 2 fill-only gs operators", repr(ops))
        if ops:
            for frag in (b"/GS50X100 gs\n", b"/GS100X25 gs\n", b"/GS100X100 gs\n",
                         b"/GS75X100 gs\n",
                         b"q /FA25 gs 0 0 0 rg BT /F1 24 Tf 0 1 -1 0 20 115 Tm (VERT) Tj ET Q\n",
                         b"Tf 0.82 -0.57 0.57 0.82 120 190 Tm (DIAG \\\\ \\(x\\)\\n) Tj ET Q\n",
                         b"q 1 0 0 rg BT /F1 12 Tf 1 0 0 1 250 110 Tm (LEVEL) Tj ET Q\n"):
                check(frag in ops, f"content contains {frag!r}", repr(ops))
            check(b"q 100 0 0 100 0 200 cm /Im0 Do Q\n" in ops
                  and b"q 100 0 0 100 200 200 cm /Im1 Do Q\n" in ops,
                  "both RGBA images painted as Im0/Im1")

        # Image + SMask streams are straight alpha, byte for byte.
        want_rgb = bytes([255, 0, 0, 0, 255, 0, 0, 0, 255, 255, 255, 255])
        want_alpha = bytes([255, 128, 0, 64])
        for name in (b"/Im0", b"/Im1"):
            ref = int(re.search(re.escape(name) + rb" (\d+) 0 R", p1).group(1))
            body = objects[ref]
            check(b"/ColorSpace /DeviceRGB" in body, f"{name.decode()} is DeviceRGB")
            mask_ref = re.search(rb"/SMask (\d+) 0 R", body)
            check(mask_ref is not None, f"{name.decode()} references an SMask")
            check(stream_of(body) == want_rgb, f"{name.decode()} color stream is unpremultiplied RGB")
            if mask_ref:
                mbody = objects[int(mask_ref.group(1))]
                check(b"/ColorSpace /DeviceGray" in mbody and stream_of(mbody) == want_alpha,
                      f"{name.decode()} SMask is DeviceGray with straight alpha bytes")

        # Page 2: legacy /SA state, plain image has no SMask, RGBA image
        # does, and the link annotation id follows the mask object.
        page2_ids = [oid for oid, b in objects.items()
                     if b"/Type /Page " in b and b"/MediaBox [0 0 612 792]" in b]
        check(len(page2_ids) == 1, "page 2 object found")
        p2 = objects[page2_ids[0]] if page2_ids else b""
        check(b"/SA50 << /Type /ExtGState /CA 0.5 >>" in p2, "page 2 keeps legacy stroke-only ExtGState")
        im0_ref = int(re.search(rb"/Im0 (\d+) 0 R", p2).group(1))
        im1_ref = int(re.search(rb"/Im1 (\d+) 0 R", p2).group(1))
        check(b"/SMask" not in objects[im0_ref], "plain draw_image object has no SMask")
        m2 = re.search(rb"/SMask (\d+) 0 R", objects[im1_ref])
        check(m2 is not None and stream_of(objects[im1_ref]) == bytes([0, 0, 255])
              and stream_of(objects[int(m2.group(1))]) == bytes([128]),
              "page 2 RGBA image + mask streams are straight alpha")
        annot = re.search(rb"/Annots \[(\d+) 0 R \]", p2)
        check(annot is not None and m2 is not None and int(annot.group(1)) == int(m2.group(1)) + 1,
              "link annotation id allocated after image mask objects")
        if annot:
            uri = re.search(rb"/URI <([0-9A-F]+)>", objects[int(annot.group(1))])
            got = bytes.fromhex(uri.group(1).decode()) if uri else b""
            check(got == b"https://example.org/x?y=1", "page 2 link URI intact after masks", repr(got))

        # Legacy-only document: exact pre-existing content bytes, and no
        # new resource kinds leak in.
        plain = (td / "plain.pdf").read_bytes()
        pobjects, _trailer, pxref_ok, psize = parse_pdf(plain)
        check(pxref_ok and psize == 8, "legacy document object layout unchanged (8 objects)")
        check(b"/GS" not in plain and b"/FA" not in plain and b"/SMask" not in plain
              and b"/SA50" in plain, "legacy document gains no GS/FA/SMask resources")
        pcontents = [stream_of(b) for b in pobjects.values() if b"/FlateDecode" in b and b"/Subtype" not in b]
        want_ops = (b"/SA50 gs\n"
                    b"BT /F1 12 Tf 10 20 Td (hi) Tj ET\n"
                    b"q 10 0 0 10 30 30 cm /Im0 Do Q\n")
        check(want_ops in pcontents, "legacy content stream bytes unchanged", repr(pcontents))

        # External validation.
        main_path = str(td / "main.pdf")
        if shutil.which("qpdf"):
            r = run(["qpdf", "--check", main_path])
            check(r.returncode == 0, "qpdf --check passes", r.stderr[-500:])
        if shutil.which("pdfinfo"):
            r = run(["pdfinfo", main_path])
            check(r.returncode == 0 and "Pages:           2" in r.stdout,
                  "pdfinfo accepts the document (2 pages)", r.stdout[-400:])
            r = run(["pdfinfo", "-url", main_path])
            check(r.returncode == 0 and "https://example.org/x?y=1" in r.stdout,
                  "pdfinfo -url resolves the page 2 link", r.stdout + r.stderr)

        # Rendered compositing (Poppler + PIL when available).
        if shutil.which("pdftoppm"):
            try:
                from PIL import Image as PILImage
            except Exception:
                PILImage = None
            if PILImage is None:
                print("  [SKIP] PIL unavailable; rendered-pixel checks skipped")
            else:
                prefix = str(td / "page")
                r = run(["pdftoppm", "-r", "72", "-png", main_path, prefix])
                check(r.returncode == 0, "pdftoppm renders both pages", r.stderr[-400:])
                with PILImage.open(prefix + "-1.png").convert("RGB") as img:
                    check(img.size == (300, 300), "page 1 renders at 300x300")
                    # RGBA over black: alpha ignored would give pure
                    # green/blue/white; straight alpha gives blends.
                    close_px(img, 25, 25, (255, 0, 0), 3, "opaque red over black")
                    close_px(img, 75, 25, (0, 128, 0), 3, "half green over black")
                    close_px(img, 25, 75, (0, 0, 0), 3, "clear blue over black")
                    close_px(img, 75, 75, (64, 64, 64), 4, "quarter white over black")
                    # Same image over white: clear blue stays white.
                    close_px(img, 275, 25, (127, 255, 127), 4, "half green over white")
                    close_px(img, 225, 75, (255, 255, 255), 3, "clear blue over white")
                    # ExtGState fill 0.5 / stroke 0.25 / restore opaque.
                    close_px(img, 50, 275, (127, 127, 127), 3, "fill alpha 0.5")
                    close_px(img, 250, 250, (191, 191, 191), 4, "stroke alpha 0.25")
                    close_px(img, 250, 225, (0, 0, 0), 3, "opaque after GS100X100 restore")
                    # Rotated text isolation: next fill keeps page alpha
                    # 0.75 (gray 64), not the text alpha 0.25 (gray 191).
                    close_px(img, 175, 175, (64, 64, 64), 4, "fill alpha restored to 0.75 after rotated text")
                    vertical = sum(1 for y in range(105, 196) for x in range(0, 46)
                                   if sum(img.getpixel((x, y))) < 600)
                    check(vertical >= 40, "90-degree text renders as a vertical column", f"ink={vertical}")
                    horizontal = sum(1 for y in range(165, 196) for x in range(60, 131)
                                     if sum(img.getpixel((x, y))) < 600)
                    check(horizontal == 0, "no horizontal text where rotation was ignored", f"ink={horizontal}")
                    diagonal = sum(1 for y in range(100, 146) for x in range(115, 206)
                                   if sum(img.getpixel((x, y))) < 600)
                    check(diagonal >= 20, "-35-degree text renders along the diagonal", f"ink={diagonal}")
                with PILImage.open(prefix + "-2.png").convert("RGB") as img:
                    close_px(img, 125, 167, (127, 127, 255), 4, "page 2 half blue over white")
                    close_px(img, 325, 167, (255, 0, 0), 3, "page 2 plain opaque red")

    print(f"\n{PASS} passed, {FAIL} failed")
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
