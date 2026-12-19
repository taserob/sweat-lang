#!/usr/bin/env python3
"""Executed end-to-end Sweat UI tests; Python standard library only."""

import argparse
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
import zlib

ROOT = Path(__file__).resolve().parents[1]


def run(command, cwd=ROOT, timeout=120, expected=0):
    result = subprocess.run(
        [str(x) for x in command], cwd=cwd, capture_output=True,
        text=True, timeout=timeout,
    )
    assert result.returncode == expected, result.stdout + result.stderr
    return result.stdout


def png_pixels(path):
    data = path.read_bytes()
    assert data[:8] == b"\x89PNG\r\n\x1a\n"
    offset, compressed, dimensions = 8, bytearray(), None
    while offset < len(data):
        length = struct.unpack_from(">I", data, offset)[0]
        kind = data[offset + 4:offset + 8]
        payload = data[offset + 8:offset + 8 + length]
        crc = struct.unpack_from(">I", data, offset + 8 + length)[0]
        assert zlib.crc32(kind + payload) & 0xffffffff == crc
        if kind == b"IHDR":
            dimensions = struct.unpack(">IIBBBBB", payload)
        if kind == b"IDAT":
            compressed.extend(payload)
        offset += length + 12
    assert dimensions == (640, 400, 8, 6, 0, 0, 0), dimensions
    raw = zlib.decompress(compressed)
    assert len(raw) == (640 * 4 + 1) * 400
    assert len(set(raw)) > 32, "snapshot contains no meaningful UI pixels"
    return data


def verify_library(compiler, work, fonts):
    package = work / "ui-probe"
    (package / "src").mkdir(parents=True)
    (package / "sweat.json").write_text(json.dumps({
        "name": "ui_probe", "src": "src",
        "dependencies": {"sweat_ui": {"path": str(ROOT / "packages/sweat-ui")}}
    }))
    shutil.copyfile(ROOT / "tests/fixtures/sweat_ui_probe.swt", package / "src/main.swt")
    exe = work / "probe"
    for flags in [["--no-opt"], ["--release"]]:
        run([compiler, "build", package, "--no-cache", *flags, "-o", exe])
        run([exe, *fonts[:1]])
    if os.uname().machine == "x86_64":
        qemu = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")
        if qemu:
            run([compiler, "build", package, "--no-cache", "--release", "--target", "aarch64-linux", "-o", exe])
            run([qemu, exe, *fonts[:1]])
            print("AArch64 UI library probe passed")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--compiler", default=str(ROOT / "build/sweat-stage2"))
    parser.add_argument("--vulkan", action="store_true", help="require a functioning Linux Vulkan compute driver")
    parser.add_argument("--check-shaders", action="store_true",
                        help="recompile quad.comp with glslangValidator and check with spirv-val")
    args = parser.parse_args()
    compiler = Path(args.compiler).resolve()
    (ROOT / "build").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="sweat-ui-test-", dir=ROOT / "build") as directory:
        work = Path(directory)
        binary = work / "demo"
        generator = work / "spirv-to-sweat"
        run([compiler, "build", ROOT / "tools/spirv_to_sweat.swt", "--no-cache",
             "--release", "--forbid-unsafe", "-o", generator])
        shaders = [generator, "--ui", ROOT / "packages/sweat-ui", "--check"]
        run([*shaders, "--from-spv"])
        if args.check_shaders:
            run(shaders)
            package = work / "packages/sweat-ui"
            fixtures = work / "tests/fixtures/shaders/sweat-ui"
            (package / "src").mkdir(parents=True)
            fixtures.mkdir(parents=True)
            source = fixtures / "quad.comp"
            source.write_bytes((ROOT / "tests/fixtures/shaders/sweat-ui/quad.comp").read_bytes())
            generate = [generator, "--ui", package]
            run(generate)
            compiled = fixtures / "quad.spv"
            embedded = package / "src/shaders_spv.swt"
            expected = embedded.read_bytes()
            compiled.write_bytes(b"stale")
            run([*generate, "--check"], expected=1)
            assert compiled.read_bytes() == b"stale" and embedded.read_bytes() == expected
            source.write_text("invalid GLSL")
            run(generate, expected=1)
            assert compiled.read_bytes() == b"stale" and embedded.read_bytes() == expected
        extra = ["--features", "vulkan", "--link-c"] if args.vulkan else []
        run([compiler, "build", ROOT / "packages/sweat-ui", "--no-cache", "-o", binary, *extra])
        if not args.vulkan:
            elf = binary.read_bytes()
            assert elf[:4] == b"\x7fELF"
            assert struct.unpack_from("<H", elf, 16)[0] == 3, "expected PIE"
            phoff = struct.unpack_from("<Q", elf, 32)[0]
            entry_size, entries = struct.unpack_from("<HH", elf, 54)
            types = [struct.unpack_from("<I", elf, phoff + i * entry_size)[0] for i in range(entries)]
            assert 3 not in types, "default renderer unexpectedly links a dynamic interpreter"
        smoke = json.loads(run([binary, "--vulkan-smoke"], cwd=work))
        assert smoke["completed"] is args.vulkan, smoke
        assert smoke["parity"] is args.vulkan, smoke
        assert smoke["blue"] > 200
        if not args.vulkan:
            assert smoke["hardware_accelerated"] is False and smoke["error"]
        assert "SWEAT_UI_GPU_SUITE_OK" in run([binary, "--self-test"])
        png, tree = work / "gallery.png", work / "gallery.json"
        baseline = json.loads(run([binary, "--png", png, "--tree", tree], cwd=work))
        assert json.loads(tree.read_text()) == baseline
        assert baseline["frames"] == 1 and baseline["clicks"] == 0
        assert baseline["hardware_accelerated"] is False
        roles = {node["role"] for node in baseline["tree"]["nodes"]}
        assert {"button", "textbox", "switch", "scroll"} <= roles
        before = png_pixels(png)
        assert json.loads(run([binary], cwd=work)) == baseline
        run([binary, "--png", png], cwd=work)
        assert png_pixels(png) == before, "snapshot is nondeterministic"

        script = work / "input.script"
        script.write_text("click 100 86\nframe\ntab\ntext  世界é\nleft\nbackspace\nscroll 60\nframe\n")
        changed = json.loads(run([binary, "--script", script, "--png", png], cwd=work))
        assert changed["clicks"] == 1, changed
        assert changed["scroll"] == 60
        assert changed["text"] == "Sweat UI 世é", changed["text"]
        assert changed["tree"]["focused"] == 102
        assert png_pixels(png) != before
        assert json.loads(run([binary, "--script", script], cwd=work)) == changed

        script.write_text("click 260 86\nframe\ntab\nframe\n")
        modal = json.loads(run([binary, "--script", script], cwd=work))
        assert modal["overlay"] is True and modal["tree"]["focused"] == 901
        assert any(n["role"] == "dialog" for n in modal["tree"]["nodes"])
        script.write_text("click 260 86\nframe\nclick 200 200\nframe\n")
        assert json.loads(run([binary, "--script", script], cwd=work))["overlay"] is False
        script.write_text("click broken 3\n")
        assert "UI_SCRIPT_ERROR" in run([binary, "--script", script], cwd=work, expected=2)
        script.write_text("teleport 1 2\n")
        assert "UI_SCRIPT_ERROR" in run([binary, "--script", script], cwd=work, expected=2)
        preferred = [
            Path("/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf"),
            Path("/usr/share/fonts/truetype/adwaita/AdwaitaSans-Regular.ttf"),
            Path("/usr/share/fonts/liberation/LiberationSans-Regular.ttf"),
        ]
        fonts = [p for p in preferred if p.is_file()] + sorted(Path("/usr/share/fonts").rglob("*.ttf"))
        verify_library(compiler, work, fonts)
        if fonts:
            output = json.loads(run([binary, "--font", fonts[0], "--png", png], cwd=work))
            assert output["frames"] == 1
            assert png_pixels(png) != before
        else:
            print("SKIP real font snapshot: no installed TTF")
    print("SWEAT_UI_TESTS_OK")


if __name__ == "__main__":
    main()
