#!/usr/bin/env python3
"""SWT-079/080 differential tests for sweat_ui.text and text_hb.

Runs the same probe program twice: once in the default zero-libc
build (HarfBuzz backend unavailable: HbShaper.open must fail and
pure shaping must still work) and once with
`--features harfbuzz --link-c` (real libharfbuzz shaping must match
pinned reference glyphs captured from libharfbuzz at scale == upem).
Also validates the documented API surface in
packages/sweat-ui/TEXT.md. Python standard library only.
"""

import argparse
import json
import struct
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

PINNED_FONT_FILES = {
    "serif": "NotoSerif-Regular.ttf",
    "arabic": "NotoSansArabic-Regular.ttf",
    "devanagari": "NotoSansDevanagari-Regular.ttf",
    "liberation": "LiberationSerif-Regular.ttf",
}
PINNED_FONT_DIRS = [Path("/usr/share/fonts")]


def find_pinned_fonts():
    """Locate pinned fonts portably: preferred installs first, then a
    filename search under system font roots (any distro layout)."""
    found = {}
    for key, filename in PINNED_FONT_FILES.items():
        preferred = [
            Path("/usr/share/fonts/noto") / filename,
            Path("/usr/share/fonts/liberation") / filename,
            Path("/usr/share/fonts/truetype/liberation") / filename,
        ]
        hit = next((c for c in preferred if c.is_file()), None)
        if hit is None:
            for root in PINNED_FONT_DIRS:
                if root.is_dir():
                    hits = sorted(root.rglob(filename))
                    if hits:
                        hit = hits[0]
                        break
        if hit is not None:
            found[key] = hit
    return found

# (gid, cluster, x_advance in design units at size == upem), visual order.
REFERENCE_GLYPHS = {
    "fi": [(2148, 0, 663.0)],
    "lamalef": [(10, 2, 363.0), (73, 0, 219.0)],
    "salam": [(74, 6, 484.0), (11, 4, 379.0), (71, 2, 220.0), (37, 0, 784.0)],
    "ksi": [(551, 0, 259.0), (90, 0, 717.0)],
    "eacute": [(171, 0, 909.0)],
}
SALAM_HB_WIDTH = 1867.0

PROBE = r'''
module ui_text_probe.main

use std.env (args)
use std.font (Font)
use std.fs (read_to_string)
use std.rt (to_f64, to_u32)
use sweat_ui.color (Color)
use sweat_ui.text (TextEngine)
use sweat_ui.text_hb (HbShaper, HB_MAX_FONT_BYTES)
use sweat_ui.text_render (render_layout_image, visible_pixel_count)

fn load_bytes(path: String) io -> Option[Bytes] {
  match read_to_string(path) {
    .ok(raw) {
      let bytes = Bytes.from_string(raw)
      if bytes.len() > HB_MAX_FONT_BYTES { return Option.none }
      Option.some(bytes)
    }
    .err(_) { Option.none }
  }
}

fn shape_case(name: String, bytes: Bytes, text: String, rtl: Bool) io -> Unit {
  var size = 0.0
  match Font.from_bytes(bytes) {
    .ok(font) { size = to_f64(to_u32(font.units_per_em())) }
    .err(_) {}
  }
  match HbShaper.open(bytes) {
    .ok(opened) {
      var shaper = opened
      print("OPEN_OK {name}\n")
      match shaper.shape_run(text, rtl, size) {
        .some(list) {
          for glyph in list {
            print("GLYPH {name} {glyph.gid} {glyph.cluster} {glyph.advance}\n")
          }
        }
        .none { print("SHAPE_NONE {name}\n") }
      }
      shaper.close()
      shaper.close()
      match shaper.shape_run(text, rtl, size) {
        .some(_) { print("AFTER_CLOSE some {name}\n") }
        .none { print("AFTER_CLOSE none {name}\n") }
      }
    }
    .err(e) { print("OPEN_ERR {name} {e}\n") }
  }
}

fn shape_case_path(name: String, path: String, text: String, rtl: Bool) io -> Unit {
  match load_bytes(path) {
    .some(bytes) { shape_case(name, bytes, text, rtl) }
    .none { print("FONT_MISSING {name}\n") }
  }
}

fn layout_case(name: String, path: String, text: String) io -> Unit {
  match load_bytes(path) {
    .some(bytes) {
      match Font.from_bytes(bytes) {
        .ok(font) {
          let engine = TextEngine.with_font(font)
          let laid_pure = engine.layout(text, 1000.0, 0.0)
          print("PURE_WIDTH {name} {laid_pure.lines[0].width}\n")
          match HbShaper.open(bytes) {
            .ok(opened) {
              var shaper = opened
              let laid = engine.layout_with_shaper(text, 1000.0, 0.0, ref shaper)
              print("HB_WIDTH {name} {laid.lines[0].width} {laid.coverage}\n")
              let first = laid.lines[0].clusters[0]
              let pos = laid.hit_test(first.x + 1.0, 1.0)
              print("HIT {name} {pos.offset} {pos.affinity}\n")
              let rects = laid.selection_rects_at(0usize, laid.text.len(), 0.0, 0.0)
              print("SELRECTS {name} {rects.len()}\n")
              let laid48 = engine.layout_with_shaper(text, 48.0, 0.0, ref shaper)
              match render_layout_image(ref engine, ref laid48, 512usize, 128usize, Color.rgb(0u8, 0u8, 0u8)) {
                .ok(image) { print("RENDER_VISIBLE {name} {visible_pixel_count(ref image)}\n") }
                .err(m) { print("RENDER_ERR {name} {m}\n") }
              }
              shaper.close()
            }
            .err(e) { print("HB_OPEN_ERR {name} {e}\n") }
          }
        }
        .err(_) { print("FONT_ERR {name}\n") }
      }
    }
    .none { print("FONT_MISSING {name}\n") }
  }
}

fn main() io {
  match HbShaper.open(Bytes.from_string("this is not a font........")) {
    .ok(_) { print("GARBAGE_OPEN_OK\n") }
    .err(_) { print("GARBAGE_OPEN_ERR\n") }
  }
  var truncated: Bytes = Bytes.empty()
  truncated.push(0u8)
  truncated.push(1u8)
  truncated.push(0u8)
  truncated.push(0u8)
  truncated.push(0u8)
  truncated.push(0u8)
  truncated.push(0u8)
  truncated.push(0u8)
  truncated.push(0u8)
  truncated.push(0u8)
  truncated.push(0u8)
  truncated.push(0u8)
  match HbShaper.open(truncated) {
    .ok(_) { print("TRUNC_OPEN_OK\n") }
    .err(_) { print("TRUNC_OPEN_ERR\n") }
  }
  let argv = args()
  if argv.len() >= 5usize {
    shape_case_path("fi", argv[1usize], "fi", false)
    shape_case_path("lamalef", argv[2usize], "\u{0644}\u{0627}", true)
    shape_case_path("salam", argv[2usize], "\u{0633}\u{0644}\u{0627}\u{0645}", true)
    shape_case_path("ksi", argv[3usize], "\u{0915}\u{094D}\u{0937}\u{093F}", false)
    shape_case_path("eacute", argv[4usize], "e\u{301}", false)
    layout_case("salam", argv[2usize], "\u{0633}\u{0644}\u{0627}\u{0645}")
  } else {
    print("NO_FONTS\n")
  }
}
'''


def run(command, cwd=ROOT, timeout=300, expected=0):
    result = subprocess.run(
        [str(x) for x in command], cwd=cwd, capture_output=True,
        text=True, timeout=timeout,
    )
    assert result.returncode == expected, (
        f"command failed rc={result.returncode}: {command}\n"
        f"{result.stdout}\n{result.stderr}")
    return result.stdout


def parse_probe(output):
    glyphs, scalars = {}, {}
    for line in output.splitlines():
        parts = line.split()
        if not parts:
            continue
        if parts[0] == "GLYPH" and len(parts) == 5:
            glyphs.setdefault(parts[1], []).append(
                (int(parts[2]), int(parts[3]), float(parts[4])))
        elif parts[0] == "AFTER_CLOSE" and len(parts) >= 3:
            scalars[("AFTER_CLOSE", parts[2])] = [parts[1]]
        elif parts[0] in ("PURE_WIDTH", "HB_WIDTH", "HIT", "SELRECTS",
                          "RENDER_VISIBLE") and len(parts) >= 3:
            scalars[(parts[0], parts[1])] = parts[2:]
    return glyphs, scalars


def close(a, b, tol=0.01):
    return abs(a - b) <= tol


def verify_default_binary(compiler, work):
    binary = work / "demo-default"
    run([compiler, "build", ROOT / "packages/sweat-ui", "--no-cache",
         "-o", binary])
    elf = binary.read_bytes()
    assert elf[:4] == b"\x7fELF"
    phoff = struct.unpack_from("<Q", elf, 32)[0]
    entry_size, entries = struct.unpack_from("<HH", elf, 54)
    types = [struct.unpack_from("<I", elf, phoff + i * entry_size)[0]
             for i in range(entries)]
    assert 3 not in types, "default build must stay zero-libc (no PT_INTERP)"
    assert "SWEAT_UI_GPU_SUITE_OK" in run([binary, "--self-test"])
    print("default zero-libc build verified")


def verify_text_md():
    text = (ROOT / "packages/sweat-ui/TEXT.md").read_text(encoding="utf-8")
    for needle in ("layout_with_shaper", "HbShaper.open", "shape_run",
                   ".close()", "render_layout_image", "hit_test_at",
                   "selection_rects_at", "DynLib", "COV_HB_FALLBACK",
                   "tests/test_ui_text.py", "validated"):
        assert needle in text, f"TEXT.md is missing documented API: {needle}"
    for stale in ("with_hb_font", "with_hb_bytes", "hb_shape_run(",
                  'extern "C"', "hb_font_path", "close_hb"):
        assert stale not in text, f"TEXT.md still documents stale API: {stale}"
    assert text.count("```sweat") >= 1
    assert text.count("```sweat") * 2 <= text.count("```"), "unbalanced fences"
    print("TEXT.md API surface verified")


def verify_probe(compiler, work, fonts):
    package = work / "ui-text-probe"
    (package / "src").mkdir(parents=True)
    (package / "sweat.json").write_text(json.dumps({
        "name": "ui_text_probe", "src": "src",
        "dependencies": {"sweat_ui": {"path": str(ROOT / "packages/sweat-ui")}}
    }))
    (package / "src/main.swt").write_text(PROBE, encoding="utf-8")
    exe = work / "text-probe"
    font_args = [str(fonts.get(k, ""))
                 for k in ("serif", "arabic", "devanagari", "liberation")]
    fonts_present = len(fonts) == len(PINNED_FONT_FILES)

    # Default build: backend unavailable controls, pure layout works.
    run([compiler, "build", package, "--no-cache", "--release", "-o", exe])
    out = run([exe, *font_args])
    glyphs, scalars = parse_probe(out)
    assert "GARBAGE_OPEN_ERR" in out, out
    assert "TRUNC_OPEN_ERR" in out, out
    if fonts_present:
        for case in REFERENCE_GLYPHS:
            assert f"OPEN_ERR {case}" in out, (case, out)
            assert case not in glyphs, (case, out)
        assert "HB_OPEN_ERR salam" in out, out
        pure = float(scalars[("PURE_WIDTH", "salam")][0])
        assert close(pure, 2292.0), (pure, out)  # pinned pure-mode width
        print(f"default-build controls verified (pure salam width {pure})")

    # HarfBuzz build: differential glyphs must match the reference.
    run([compiler, "build", package, "--no-cache", "--release",
         "--features", "harfbuzz", "--link-c", "-o", exe])
    out = run([exe, *font_args])
    glyphs, scalars = parse_probe(out)
    assert "GARBAGE_OPEN_ERR" in out, out
    assert "TRUNC_OPEN_ERR" in out, out
    if fonts_present:
        for case, expected in REFERENCE_GLYPHS.items():
            assert f"OPEN_OK {case}" in out, (case, out)
            got = glyphs.get(case, [])
            assert len(got) == len(expected), (case, got, expected)
            for (gid, cluster, adv), (egid, ecluster, eadv) in zip(got, expected):
                assert gid == egid and cluster == ecluster, (case, got, expected)
                assert close(adv, eadv), (case, got, expected)
            assert scalars.get(("AFTER_CLOSE", case)) == ["none"], (case, out)
        hb_width = float(scalars[("HB_WIDTH", "salam")][0])
        assert close(hb_width, SALAM_HB_WIDTH), (hb_width, out)
        assert scalars[("HB_WIDTH", "salam")][1] == "0", out  # coverage: no fallback
        pure = float(scalars[("PURE_WIDTH", "salam")][0])
        assert not close(pure, SALAM_HB_WIDTH, 1.0), (pure, out)
        assert int(scalars[("RENDER_VISIBLE", "salam")][0]) > 0, out
        assert ("HIT", "salam") in scalars, out
        assert ("SELRECTS", "salam") in scalars, out
        print(f"harfbuzz differential verified (pure {pure} vs hb {hb_width})")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--compiler", default=str(ROOT / "build/sweat-stage2"))
    args = parser.parse_args()
    compiler = Path(args.compiler).resolve()
    (ROOT / "build").mkdir(exist_ok=True)
    fonts = find_pinned_fonts()
    fonts_present = len(fonts) == len(PINNED_FONT_FILES)
    if not fonts_present:
        missing = [k for k in PINNED_FONT_FILES if k not in fonts]
        print(f"SKIP pinned-font differential (missing: {missing}); "
              "unavailable-backend controls still run")
    with tempfile.TemporaryDirectory(prefix="sweat-ui-text-test-",
                                     dir=ROOT / "build") as directory:
        work = Path(directory)
        verify_default_binary(compiler, work)
        verify_probe(compiler, work, fonts)
    verify_text_md()
    print("UI_TEXT_TESTS_OK")


if __name__ == "__main__":
    main()
