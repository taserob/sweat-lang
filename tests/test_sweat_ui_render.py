#!/usr/bin/env python3
"""Executed SWT-094 renderer tests: mixed glyphs/sprites, clipping,
explicit backend reports, forced fallback, resize and DMA-BUF rejection.

Builds one probe package against packages/sweat-ui in three feature
configurations (default zero-libc, --features vulkan, --features dmabuf)
and asserts the JSON each run reports. GPU sections degrade to explicit
fallback reports when no driver/render node exists instead of passing
silently: the fallback fields themselves are asserted either way.
"""

import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
import uuid

ROOT = Path(__file__).resolve().parents[1]
RENDER_NODE = Path("/dev/dri/renderD128")


def run(command, cwd=ROOT, timeout=300, expected=0, env=None):
    result = subprocess.run(
        [str(x) for x in command], cwd=cwd, capture_output=True,
        text=True, timeout=timeout, env=env,
    )
    assert result.returncode == expected, result.stdout + result.stderr
    return result.stdout


def rgba(r, g, b, a):
    return (r << 24) | (g << 16) | (b << 8) | a


def assert_no_interp(binary):
    elf = binary.read_bytes()
    assert elf[:4] == b"\x7fELF"
    phoff = struct.unpack_from("<Q", elf, 32)[0]
    entry_size, entries = struct.unpack_from("<HH", elf, 54)
    types = [struct.unpack_from("<I", elf, phoff + i * entry_size)[0]
             for i in range(entries)]
    assert 3 not in types, "default probe unexpectedly links a dynamic interpreter"


def run_probe(binary, *args, env=None):
    lines = run([binary, *args], env=env).strip().splitlines()
    assert len(lines) >= 2, lines
    main = json.loads(lines[0])
    assert lines[1].startswith("DMABUF "), lines[1]
    return main, json.loads(lines[1][len("DMABUF "):])


def assert_common(report):
    assert report["mix_quads"] == 2 and report["mix_texts"] == 1
    assert report["mix_sprites"] == 1 and report["mix_clipped"] == 4
    assert report["clip_out"] == 0
    assert report["sprite_tl"] == rgba(255, 0, 0, 255), report
    assert report["sprite_br"] == rgba(255, 255, 255, 255), report
    assert report["quad_px"] == rgba(0, 0, 255, 255), report
    assert report["text_on"] == rgba(255, 255, 255, 255), report
    assert report["text_off"] == 0, report
    assert report["delta"] <= 3, report
    assert (report["resized_w"], report["resized_h"]) == (32, 32)
    assert report["resized_ok"] and report["invalid_kept"]
    assert report["oversize_kept"]
    assert "text" in report["r_text"] and "CPU" in report["r_text"]
    assert "sprite" in report["r_sprite"] and "CPU" in report["r_sprite"]
    assert "rounded" in report["r_styled"] and "CPU" in report["r_styled"]
    assert "transparent" in report["r_clear"]
    assert report["r_flat"] == ""
    assert report["vk_lost"] == "device-lost"
    assert report["vk_ood"] == "out-of-date"
    assert report["vk_ok"] == "ok"
    assert report["vk_oom"] == "out-of-device-memory"
    assert report["lim_ok"] == "" and "4096" in report["lim_big"]
    # Offscreen render/hand-off must NEVER report actual presentation.
    assert report["vk_presented"] is False, report
    assert report["dl_presented"] is False and report["dl_handed_off"] is False
    assert report["dl_lost"] is True and "device-lost" in report["dl_reason"], report
    assert report["dl_backend"] == "cpu-reference", report
    assert report["ood_lost"] is False and "out-of-date" in report["ood_reason"], report
    assert report["rc_cpu_ok"] is False, report
    assert report["rc_stale_handoff_ok"] is False, report
    assert report["rc_foreign_ok"] is False, report
    assert report["gen_wrap_kept"] is True, report
    # Renderer identity: nil UUID until first hand-off assigns a v4.
    # No counter/address material is ever exposed here.
    if report["vk_handed_off"]:
        assert uuid.UUID(report["vk_renderer_id"]).version == 4, report
    else:
        assert report["vk_renderer_id"] == "00000000-0000-0000-0000-000000000000", report


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--compiler", default=str(ROOT / "build/sweat-stage2"))
    parser.add_argument("--require-validation", action="store_true",
                        help="require a usable Vulkan driver and the Khronos validation layer")
    args = parser.parse_args()
    compiler = Path(args.compiler).resolve()
    (ROOT / "build").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="sweat-ui-render-", dir=ROOT / "build") as directory:
        work = Path(directory)
        package = work / "ui-probe"
        (package / "src").mkdir(parents=True)
        (package / "sweat.json").write_text(json.dumps({
            "name": "ui_probe", "src": "src",
            "dependencies": {"sweat_ui": {"path": str(ROOT / "packages/sweat-ui")}}
        }))
        shutil.copyfile(ROOT / "tests/fixtures/sweat_ui_render_probe.swt",
                        package / "src/main.swt")

        def build(name, *flags):
            exe = work / name
            run([compiler, "build", package, "--no-cache", *flags, "-o", exe])
            return exe

        # Default build: zero-libc, CPU reference, explicit stub reason.
        default = build("probe-default")
        assert_no_interp(default)
        report, dmabuf = run_probe(default)
        assert_common(report)
        assert dmabuf.get("skipped") is True
        assert report["vk_backend"] == "cpu-reference"
        assert report["vk_presented"] is False and report["vk_handed_off"] is False
        assert "Vulkan requires" in report["vk_reason"], report
        assert report["over_backend"] == "cpu-reference"
        assert report["over_presented"] is False and report["over_handed_off"] is False
        print("default CPU fallback report OK")

        # Vulkan build: mixed scene is handed off (never presented)
        # when a driver exists, else falls back explicitly. Host
        # receipt is generation-checked: stale/wrong/double receipts
        # rejected, correct receipt accepted once, early reuse refused
        # without touching host pixels, resize stales receipts.
        vulkan = build("probe-vulkan", "--features", "vulkan", "--link-c")
        report, _ = run_probe(vulkan)
        assert_common(report)
        if report["vk_backend"] == "vulkan-offscreen-compute":
            assert report["vk_presented"] is False, report
            assert report["vk_handed_off"] is True, report
            assert report["vk_frames_presented"] == 0, report
            assert report["vk_frames_handed_off"] >= 1, report
            assert report["vk_device_lost"] is False
            assert report["vk_glyph_cells"] >= 1, report
            assert report["vk_reason"] == ""
            assert report["rc_ok"] is True, report
            assert report["rc_stale_ok"] is False, report
            assert report["rc_stale_handoff_ok"] is False, report
            assert report["rc_foreign_ok"] is False, report
            assert report["rc_wrong_backend_ok"] is False, report
            assert report["rc_double_ok"] is False, report
            assert report["early_rendered"] is False, report
            assert report["early_handed_off"] is False, report
            assert report["early_unchanged"] is True, report
            assert "awaiting host receipt" in report["early_reason"], report
            assert report["early_rc_ok"] is True, report
            assert report["resize_rc_ok"] is False, report
            assert report["resize_gen_bumped"] is True, report
            assert report["snap_after_resize_ok"] is True, report
            assert report["snap_pixel_match"] is True, report
            assert report["snap_discard_ok"] is True, report
            assert report["discard_ok"] is True, report
            assert report["accept_after_discard_ok"] is False, report
            assert report["discard_no_present"] is True, report
            assert report["consec_accepted"] == 3, report
            assert report["consec_delta"] == 3, report
            assert report["wrap_first_ok"] is True, report
            assert report["wrap_rc_ok"] is True, report
            assert report["wrap_exhausted"] is True, report
            assert report["dual_distinct"] is True, report
            assert report["dual_cross_rejected"] is True, report
            assert report["dual_own_ok"] is True, report
            print("Vulkan hand-off + generation-checked receipt OK")
        else:
            assert report["vk_backend"] == "cpu-reference", report
            assert report["vk_presented"] is False
            assert report["vk_handed_off"] is False, report
            assert report["vk_reason"], report
            print(f"SKIP Vulkan device (none usable); fallback reported: {report['vk_reason']}")
        assert report["over_backend"] == "cpu-reference"
        assert report["over_presented"] is False and report["over_handed_off"] is False
        assert "4096" in report["over_reason"], report

        # Forced backend failure: an unusable ICD must fall back to CPU
        # pixels with an explicit reason, never a presented frame.
        env = dict(os.environ, VK_ICD_FILENAMES="/nonexistent/icd.json",
                   VK_DRIVER_FILES="/nonexistent/icd.json")
        report, _ = run_probe(vulkan, env=env)
        assert_common(report)
        assert report["vk_backend"] == "cpu-reference", report
        assert report["vk_presented"] is False and report["vk_handed_off"] is False
        assert report["vk_reason"], report
        assert "4096" in report["over_reason"], report
        print("forced Vulkan loader failure fell back explicitly OK")

        # Concurrent constructions across processes: six probe
        # processes racing hand-offs must still mint distinct v4
        # renderer identities (a sampled counter/address would
        # collide across processes; OS-random UUIDs must not).
        def probe_once():
            out = subprocess.run([str(vulkan)], cwd=ROOT, capture_output=True,
                                 text=True, timeout=300)
            assert out.returncode == 0, out.stdout + out.stderr
            return json.loads(out.stdout.strip().splitlines()[0])

        with ThreadPoolExecutor(max_workers=6) as pool:
            concurrent = list(pool.map(lambda _: probe_once(), range(6)))
        if all(r["vk_handed_off"] for r in concurrent):
            ids = [r["vk_renderer_id"] for r in concurrent]
            assert len(set(ids)) == 6, ids
            assert all(uuid.UUID(i).version == 4 for i in ids), ids
            print("concurrent process renderer identities distinct OK")
        else:
            print("SKIP concurrent identity check: no usable Vulkan device")

        # Vulkan validation layer where installed: mixed scene must
        # complete with no validation errors. Absent layer = explicit
        # SKIP (loader ignores the env request, proving nothing).
        # Layer manifests select native libraries. Only use installed
        # manifests or an absolute search path supplied by the operator.
        def find_layer():
            name = "VkLayer_khronos_validation.json"
            dirs = [Path("/usr/share/vulkan/explicit_layer.d"),
                    Path("/usr/local/share/vulkan/explicit_layer.d")]
            if os.environ.get("VK_LAYER_PATH"):
                dirs = [Path(p) for p in os.environ["VK_LAYER_PATH"].split(os.pathsep)
                        if Path(p).is_absolute()]
            for d in dirs:
                if (d / name).is_file():
                    return d / name
            return None

        layer_json = find_layer()
        if layer_json is not None:
            layer_env = dict(os.environ, VK_INSTANCE_LAYERS="VK_LAYER_KHRONOS_validation")
            layer_env["VK_LAYER_PATH"] = str(layer_json.parent)
            layer_env["VK_LOADER_DEBUG"] = "layer"
            result = subprocess.run([str(vulkan)], cwd=ROOT, capture_output=True,
                                    text=True, timeout=300, env=layer_env)
            diagnostics = result.stdout + result.stderr
            assert result.returncode == 0, diagnostics
            assert "Validation Error" not in diagnostics and "VUID-" not in diagnostics, diagnostics
            layered = json.loads(result.stdout.strip().splitlines()[0])
            if layered["vk_backend"] == "vulkan-offscreen-compute":
                assert layered["vk_presented"] is False and layered["vk_handed_off"] is True
                assert any("Insert instance layer" in line and "VK_LAYER_KHRONOS_validation" in line
                           for line in result.stderr.splitlines()), diagnostics
                print("Vulkan validation layer clean OK")
            else:
                assert not args.require_validation, diagnostics
                print(f"SKIP validation layer run unusable here: {layered['vk_reason']}")
        else:
            assert not args.require_validation, "Khronos validation layer required"
            print("SKIP Vulkan validation layer: not installed on this host")

        # DMA-BUF build: text rejection (code 95), linear quad success,
        # bogus modifier rejection. Requires a render node; otherwise
        # the probe's explicit open_error is the asserted outcome.
        if RENDER_NODE.exists():
            dmabuf_bin = build("probe-dmabuf", "--features", "dmabuf", "--link-c")
            _, dmabuf = run_probe(dmabuf_bin, str(RENDER_NODE))
            if dmabuf.get("open_error"):
                print(f"SKIP DMA-BUF device open: {dmabuf['open_error']}")
            else:
                assert dmabuf["text_code"] == 95, dmabuf
                assert "text" in dmabuf["text_error"], dmabuf
                assert "CPU" in dmabuf["text_error"], dmabuf
                assert dmabuf["quad_linear_ok"] is True, dmabuf
                assert dmabuf["quad_renderer"], dmabuf
                assert dmabuf["bogus_modifier_ok"] is False, dmabuf
                assert dmabuf["bogus_error"], dmabuf
                print("DMA-BUF text rejection + modifier rejection OK")
        else:
            print("SKIP DMA-BUF: no render node")

        # Docs contract test (independent of any GPU): RENDERER.md must
        # state the presentation/receipt/injection semantics the probe
        # asserts above, so docs and behavior cannot drift apart.
        doc = (ROOT / "packages/sweat-ui/RENDERER.md").read_text()
        for phrase in [
            "never reports actual presentation",
            "awaiting host receipt",
            "generation-checked",
            "accept_host_receipt",
            "discard_handoff",
            "host_pixels",
            "BufferReceipt",
            "renderer_id",
            "handoff_id",
            "UUID v4",
            "exhausted",
            "snapshot",
            "inject_vk_failure",
            "validation layer",
            "handed_off",
            "No early reuse",
        ]:
            assert phrase in doc, f"RENDERER.md missing contract phrase: {phrase}"
        assert "presented` — the producing backend completed hand-off" not in doc
        print("RENDERER.md contract phrases OK")

        # Embedded SPIR-V must match the checked shader sources.
        generator = work / "spirv-to-sweat"
        run([compiler, "build", ROOT / "tools/spirv_to_sweat.swt",
             "--no-cache", "--release", "--forbid-unsafe", "-o", generator])
        ui_dir = ROOT / "packages/sweat-ui"
        run([generator, "--ui", ui_dir, "--check", "--from-spv"])
        if shutil.which("glslangValidator") and shutil.which("spirv-val"):
            run([generator, "--ui", ui_dir, "--check"])
            print("shader regeneration check OK")
        else:
            print("SKIP glslangValidator regeneration check: tools missing")
    print("SWEAT_UI_RENDER_TESTS_OK")


if __name__ == "__main__":
    main()
