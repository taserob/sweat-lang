#!/usr/bin/env python3
"""End-to-end verification suite for Sweat 1.2.6 native GPU stack (`sweat-gpu`, `sgpu`, `spirv-to-sweat --reflect`).

Covers:
  1. `sgpu doctor --json` (Vulkan 1.3 loader/device probe + shader tools + mock readiness)
  2. Real GLSL -> SPIR-V compilation via `glslc` + `spirv-val`
  3. `sgpu reflect --json` (compute + fragment + push constants + UBO/SSBO + LocalSize + BLAKE3)
  4. `sgpu codegen` -> compile & execute generated `@forbid(unsafe)` Sweat binding module
  5. `tools/spirv_to_sweat.swt`: byte-identical legacy `--ui`/`--triangle` checks + new `--reflect` mode
  6. `sgpu bundle --prune` (diamond dedup, `#version` hoisting, glslc compilation, dead helper pruning,
     WGSL `import { ... } from`, plus escape/cycle/symlink confinement rejections)
  7. `sgpu check` (valid `.spv`, valid `.glsl`, invalid `.spv` diagnostics)
  8. `sgpu render --backend mock` (deterministic PNG output & frame BLAKE3)
  9. `sgpu render --backend vulkan` LIVE on hardware Vulkan 1.3:
     - Standalone fragment shader with push constants + built-in fullscreen-triangle vertex SPIR-V
     - Fragment shader with descriptor-set UBO + push constants
     - Exact decoded PNG pixel verification + `draw_allocs == 0` + hardware GPU timestamps
     - Live hardware Vulkan 1.3 compute shader with readonly input SSBO, writable output SSBO,
       and push constants -> exact element-by-element readback verification!
 10. `sgpu diff` (identical PNGs, differing PNGs with diff image output, tolerance threshold)
"""

from __future__ import annotations

import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SWEATC = ROOT / "build" / "sweat-stage2"
SGPU = ROOT / "build" / "sgpu"
SPIRV_TOOL = ROOT / "build" / "spirv-to-sweat"


def run(cmd: list[str], *, cwd: Path | None = None, check: bool = True) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(cmd, cwd=cwd or ROOT, text=True, capture_output=True)
    if check and proc.returncode != 0:
        raise AssertionError(
            f"command failed (rc={proc.returncode}): {' '.join(cmd)}\n"
            f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
        )
    return proc


def compile_glsl(glslc: str, spirv_val: str | None, src: str, stage: str, out_spv: Path, *, optimize: bool = False) -> Path:
    src_path = out_spv.with_suffix(f".{stage}")
    src_path.write_text(src, encoding="utf-8")
    cmd = [glslc, "--target-env=vulkan1.0"]
    if optimize:
        cmd.append("-O")
    cmd.extend([f"-fshader-stage={stage}", str(src_path), "-o", str(out_spv)])
    run(cmd)
    if spirv_val:
        run([spirv_val, "--target-env", "vulkan1.0", str(out_spv)])
    return out_spv


def decode_png_rgba(path: Path) -> tuple[int, int, bytes]:
    """Minimal RFC 2083 RGBA8 PNG decoder (zero third-party dependencies)."""
    data = path.read_bytes()
    assert data[:8] == b"\x89PNG\r\n\x1a\n", "invalid PNG signature"
    pos = 8
    width = height = 0
    bit_depth = color_type = 0
    idat = bytearray()
    while pos < len(data):
        length = struct.unpack(">I", data[pos : pos + 4])[0]
        ctype = data[pos + 4 : pos + 8]
        payload = data[pos + 8 : pos + 8 + length]
        pos += 12 + length
        if ctype == b"IHDR":
            width, height, bit_depth, color_type, comp, flt, interlace = struct.unpack(">IIBBBBB", payload)
            assert bit_depth == 8 and color_type == 6 and comp == 0 and flt == 0 and interlace == 0, (
                f"unexpected PNG format: {bit_depth=} {color_type=} {interlace=}"
            )
        elif ctype == b"IDAT":
            idat.extend(payload)
        elif ctype == b"IEND":
            break
    raw = zlib.decompress(bytes(idat))
    stride = width * 4
    out = bytearray(height * stride)
    prev = bytes(stride)
    for y in range(height):
        f = raw[y * (stride + 1)]
        row = bytearray(raw[y * (stride + 1) + 1 : (y + 1) * (stride + 1)])
        if f == 1:  # Sub
            for i in range(4, stride):
                row[i] = (row[i] + row[i - 4]) & 0xFF
        elif f == 2:  # Up
            for i in range(stride):
                row[i] = (row[i] + prev[i]) & 0xFF
        elif f == 3:  # Average
            for i in range(stride):
                a = row[i - 4] if i >= 4 else 0
                row[i] = (row[i] + ((a + prev[i]) >> 1)) & 0xFF
        elif f == 4:  # Paeth
            for i in range(stride):
                a = row[i - 4] if i >= 4 else 0
                b = prev[i]
                c = prev[i - 4] if i >= 4 else 0
                p = a + b - c
                pa, pb, pc = abs(p - a), abs(p - b), abs(p - c)
                pr = a if (pa <= pb and pa <= pc) else (b if pb <= pc else c)
                row[i] = (row[i] + pr) & 0xFF
        elif f != 0:
            raise AssertionError(f"unsupported PNG filter {f}")
        out[y * stride : (y + 1) * stride] = row
        prev = bytes(row)
    return width, height, bytes(out)


def pixel_at(rgba: bytes, width: int, x: int, y: int) -> tuple[int, int, int, int]:
    off = (y * width + x) * 4
    return rgba[off], rgba[off + 1], rgba[off + 2], rgba[off + 3]


def main() -> int:
    assert SWEATC.is_file(), f"missing compiler: {SWEATC}"
    assert SGPU.is_file(), f"missing sgpu binary: {SGPU}"
    assert SPIRV_TOOL.is_file(), f"missing spirv-to-sweat binary: {SPIRV_TOOL}"

    glslc = shutil.which("glslc")
    spirv_val = shutil.which("spirv-val")
    assert glslc, "glslc is required for E2E shader tests"

    # 1. Version & doctor
    ver = run([str(SGPU), "--version"]).stdout.strip()
    assert ver == "sgpu 1.2.6", f"unexpected version: {ver!r}"
    doc = json.loads(run([str(SGPU), "doctor", "--json"]).stdout)
    assert doc["mock_ready"] is True
    assert doc["vulkan"]["compiled_in"] is True
    has_live_vk = bool(doc["vulkan"]["loader_available"] and doc["vulkan"]["device_name"])
    print(f"[PASS] sgpu doctor: vulkan={has_live_vk} device={doc['vulkan']['device_name']!r} api={doc['vulkan']['api_version']!r}")

    with tempfile.TemporaryDirectory(prefix="sweat_gpu_e2e_") as td:
        work = Path(td)

        # 2. Real GLSL shaders compiled with glslc + spirv-val
        comp_glsl = """#version 450
layout(local_size_x = 64, local_size_y = 1, local_size_z = 1) in;

layout(std430, set = 0, binding = 0) readonly buffer InBuf {
    uint values[];
} in_buf;

layout(std430, set = 0, binding = 1) writeonly buffer OutBuf {
    uint results[];
} out_buf;

layout(push_constant) uniform Params {
    float scale;
    float bias;
    uint count;
    uint pad;
} pc;

void main() {
    uint idx = gl_GlobalInvocationID.x;
    if (idx < pc.count) {
        uint v = in_buf.values[idx];
        uint s = uint(pc.scale);
        uint b = uint(pc.bias);
        out_buf.results[idx] = v * s + b + idx;
    }
}
"""
        frag_push_glsl = """#version 450
layout(location = 0) in vec2 v_uv;
layout(location = 0) out vec4 frag_color;

layout(push_constant) uniform FragPush {
    float time;
    float blue_level;
    vec2 res;
} pc;

void main() {
    float r = clamp(v_uv.x, 0.0, 1.0);
    float g = clamp(v_uv.y, 0.0, 1.0);
    float b = clamp(pc.blue_level + 0.0 * pc.time, 0.0, 1.0);
    frag_color = vec4(r, g, b, 1.0);
}
"""
        frag_ubo_glsl = """#version 450
layout(location = 0) in vec2 v_uv;
layout(location = 0) out vec4 frag_color;

layout(set = 0, binding = 0) uniform TintUbo {
    vec4 tint;
} ubo;

layout(push_constant) uniform ShiftPc {
    float gain;
    float bias;
} pc;

void main() {
    vec3 c = clamp(ubo.tint.rgb * pc.gain + vec3(pc.bias), 0.0, 1.0);
    frag_color = vec4(c, 1.0);
}
"""
        comp_spv = compile_glsl(glslc, spirv_val, comp_glsl, "comp", work / "math.comp.spv")
        frag_push_spv = compile_glsl(glslc, spirv_val, frag_push_glsl, "frag", work / "grad.frag.spv")
        frag_ubo_spv = compile_glsl(glslc, spirv_val, frag_ubo_glsl, "frag", work / "tint.frag.spv")

        # 3. `sgpu reflect --json`
        cref = json.loads(run([str(SGPU), "reflect", str(comp_spv), "--json"]).stdout)
        assert cref["stage"] == "compute"
        assert cref["entry_point"] == "main"
        assert cref["local_size"] == [64, 1, 1]
        assert len(cref["blake3"]) == 64
        assert cref["diagnostics"] == []
        assert len(cref["bindings"]) == 2
        assert cref["bindings"][0]["binding"] == 0 and cref["bindings"][0]["kind"] == "storage_buffer" and cref["bindings"][0]["readonly"] is True
        assert cref["bindings"][1]["binding"] == 1 and cref["bindings"][1]["kind"] == "storage_buffer" and cref["bindings"][1]["readonly"] is False
        assert len(cref["push_constants"]) == 1
        assert cref["push_constants"][0]["struct_size"] == 16
        assert cref["push_constants"][0]["can_auto_promote"] is True
        assert [f["offset"] for f in cref["push_constants"][0]["fields"]] == [0, 4, 8, 12]

        fref = json.loads(run([str(SGPU), "reflect", str(frag_ubo_spv), "--json"]).stdout)
        assert fref["stage"] == "fragment"
        assert len(fref["bindings"]) == 1 and fref["bindings"][0]["kind"] == "uniform_buffer" and fref["bindings"][0]["struct_size"] == 16
        assert len(fref["push_constants"]) == 1 and fref["push_constants"][0]["struct_size"] == 8
        print("[PASS] sgpu reflect --json (compute SSBO+PC & fragment UBO+PC)")

        # 4. `sgpu codegen` -> compile & execute generated @forbid(unsafe) Sweat module
        gen_pkg = work / "gen_pkg"
        (gen_pkg / "src").mkdir(parents=True)
        (gen_pkg / "sweat.json").write_text(
            json.dumps({
                "name": "gen_pkg",
                "version": "0.1.0",
                "src": "src",
                "lints": {"unsafe": "forbid", "unused_must_use": "deny"},
            }),
            encoding="utf-8",
        )
        gen_swt = gen_pkg / "src" / "grad_shader.swt"
        run([str(SGPU), "codegen", str(frag_push_spv), "--module", "gen_pkg.grad_shader", "-o", str(gen_swt)])
        # Verify `--check` succeeds on fresh file and fails on modified file
        run([str(SGPU), "codegen", str(frag_push_spv), "--module", "gen_pkg.grad_shader", "-o", str(gen_swt), "--check"])
        orig_gen = gen_swt.read_text(encoding="utf-8")
        gen_swt.write_text(orig_gen + "\n// stale\n", encoding="utf-8")
        stale = run([str(SGPU), "codegen", str(frag_push_spv), "--module", "gen_pkg.grad_shader", "-o", str(gen_swt), "--check"], check=False)
        assert stale.returncode != 0, "--check should detect stale generated file"
        gen_swt.write_text(orig_gen, encoding="utf-8")

        (gen_pkg / "src" / "main.swt").write_text(
            """module gen_pkg.main
@forbid(unsafe)
@deny(unused_must_use)
use std.io (println)
use std.rt (f32_bits, to_u32)
use gen_pkg.grad_shader (SHADER_STAGE, SHADER_ENTRY, FragPush, spirv_words)

fn read_u32(ref b: Bytes, off: USize) -> U32 {
  to_u32(b[off]) | (to_u32(b[off + 1usize]) << 8u32) | (to_u32(b[off + 2usize]) << 16u32) | (to_u32(b[off + 3usize]) << 24u32)
}

fn main() io -> Unit {
  let pc = FragPush(time: 1.5f32, blue_level: 0.75f32, res: [128.0f32, 64.0f32])
  let packed = pc.pack_bytes()
  assert packed.len() == 16usize
  assert read_u32(packed, 0usize) == f32_bits(1.5f32)
  assert read_u32(packed, 4usize) == f32_bits(0.75f32)
  assert read_u32(packed, 8usize) == f32_bits(128.0f32)
  assert read_u32(packed, 12usize) == f32_bits(64.0f32)
  let words = spirv_words()
  assert words[0usize] == 0x07230203u32
  println("codegen-ok:{SHADER_STAGE}:{SHADER_ENTRY}:{words.len()}")
}
""",
            encoding="utf-8",
        )
        gen_bin = work / "gen_runner"
        run([str(SWEATC), "build", str(gen_pkg), "--forbid-unsafe", "-o", str(gen_bin)])
        gen_out = run([str(gen_bin)]).stdout.strip()
        assert gen_out.startswith("codegen-ok:fragment:main:"), f"unexpected codegen run output: {gen_out!r}"
        print(f"[PASS] sgpu codegen compiled & executed under @forbid(unsafe): {gen_out}")

        # 5. `tools/spirv_to_sweat.swt` legacy byte-identical checks + new `--reflect` mode
        run([str(SPIRV_TOOL), "--ui", "packages/sweat-ui", "--check", "--from-spv"])
        run([str(SPIRV_TOOL), "--triangle", "examples/vk-triangle", "--check", "--from-spv"])
        ref_out = work / "reflected_shaders.swt"
        run([str(SPIRV_TOOL), "reflected_shaders", str(ref_out), f"comp_math={comp_spv}", f"grad_frag={frag_push_spv}", "--reflect"])
        run([str(SPIRV_TOOL), "reflected_shaders", str(ref_out), f"comp_math={comp_spv}", f"grad_frag={frag_push_spv}", "--reflect", "--check"])
        ref_txt = ref_out.read_text(encoding="utf-8")
        assert 'pub const COMP_MATH_STAGE: String = "compute"' in ref_txt
        assert 'pub const COMP_MATH_LOCAL_SIZE: String = "64,1,1"' in ref_txt
        assert "pub const COMP_MATH_LOCAL_SIZE_X: U32 = 64u32" in ref_txt
        assert "pub const COMP_MATH_PUSH_BYTES: U32 = 16u32" in ref_txt
        assert "pub const COMP_MATH_BINDINGS: String =" in ref_txt
        assert "pub fn comp_math() -> List[U32]" in ref_txt
        assert "pub fn pack_into(" in ref_txt
        run([str(SWEATC), "check", str(ref_out), "--forbid-unsafe"])
        print("[PASS] tools/spirv_to_sweat.swt (--ui/--triangle byte-identical + --reflect compiles cleanly)")

        # 6. `sgpu bundle --prune` (diamond imports + dead helper pruning + glslc compile + confinement security)
        sroot = work / "shaders"
        (sroot / "lib").mkdir(parents=True)
        (sroot / "lib" / "shared.glsl").write_text(
            """float shared_boost(float x) {
    return clamp(x * 1.0, 0.0, 1.0);
}
float dead_shared_helper(float x) {
    return x * 42.0;
}
""",
            encoding="utf-8",
        )
        (sroot / "lib" / "left.glsl").write_text(
            """#import "shared.glsl"
float left_channel(float u) {
    return shared_boost(u);
}
float unused_left_only(float u) {
    return dead_shared_helper(u);
}
""",
            encoding="utf-8",
        )
        (sroot / "lib" / "right.glsl").write_text(
            """#import "shared.glsl"
float right_channel(float v) {
    return shared_boost(v);
}
""",
            encoding="utf-8",
        )
        entry_frag = sroot / "entry.frag"
        entry_frag.write_text(
            """#version 450
#import "lib/left.glsl"
#import "lib/right.glsl"
layout(location = 0) in vec2 v_uv;
layout(location = 0) out vec4 frag_color;
void main() {
    frag_color = vec4(left_channel(v_uv.x), right_channel(v_uv.y), 0.25, 1.0);
}
""",
            encoding="utf-8",
        )
        bundled_path = work / "bundled.frag"
        binfo = json.loads(
            run([str(SGPU), "bundle", str(entry_frag), "--root", str(sroot), "--prune", "-o", str(bundled_path), "--json"]).stdout
        )
        assert len(binfo["bundle_hash"]) == 64
        assert binfo["included_files"].count("lib/shared.glsl") == 1, "diamond import must be deduplicated"
        assert set(binfo["pruned_functions"]) == {"dead_shared_helper", "unused_left_only"}, (
            f"unexpected pruned set: {binfo['pruned_functions']}"
        )
        # Prove bundled GLSL compiles cleanly with glslc!
        bundled_spv = work / "bundled.frag.spv"
        run([glslc, "--target-env=vulkan1.0", "-O", "-fshader-stage=frag", str(bundled_path), "-o", str(bundled_spv)])
        if spirv_val:
            run([spirv_val, "--target-env", "vulkan1.0", str(bundled_spv)])

        # Confinement security checks: escape, absolute path, cycle, symlink
        outside = work / "secret.glsl"
        outside.write_text("float secret() { return 1.0; }\n", encoding="utf-8")
        esc = sroot / "escape.frag"
        esc.write_text('#import "../secret.glsl"\nvoid main() {}\n', encoding="utf-8")
        assert run([str(SGPU), "bundle", str(esc), "--root", str(sroot)], check=False).returncode != 0

        abs_imp = sroot / "abs.frag"
        abs_imp.write_text(f'#import "{outside}"\nvoid main() {{}}\n', encoding="utf-8")
        assert run([str(SGPU), "bundle", str(abs_imp), "--root", str(sroot)], check=False).returncode != 0

        cyc_a = sroot / "cyc_a.glsl"
        cyc_b = sroot / "cyc_b.glsl"
        cyc_a.write_text('#import "cyc_b.glsl"\n', encoding="utf-8")
        cyc_b.write_text('#import "cyc_a.glsl"\n', encoding="utf-8")
        assert run([str(SGPU), "bundle", str(cyc_a), "--root", str(sroot)], check=False).returncode != 0

        sym = sroot / "link.glsl"
        os.symlink(outside, sym)
        sym_entry = sroot / "sym_entry.frag"
        sym_entry.write_text('#import "link.glsl"\nvoid main() {}\n', encoding="utf-8")
        assert run([str(SGPU), "bundle", str(sym_entry), "--root", str(sroot)], check=False).returncode != 0
        # WGSL `import { ... } from "./..."` + `@fragment` pruning check
        (sroot / "wgsl_util.wgsl").write_text(
            """fn used_wgsl(x: f32) -> f32 { return x * 0.5; }
fn dead_wgsl(x: f32) -> f32 { return x * 99.0; }
""",
            encoding="utf-8",
        )
        wgsl_entry = sroot / "entry.wgsl"
        wgsl_entry.write_text(
            """import { used_wgsl } from "./wgsl_util.wgsl";
@fragment
fn fs_main() -> @location(0) vec4<f32> {
    let v = used_wgsl(0.8);
    return vec4<f32>(v, v, v, 1.0);
}
""",
            encoding="utf-8",
        )
        wres = json.loads(
            run([str(SGPU), "bundle", str(wgsl_entry), "--root", str(sroot), "--prune", "--json"]).stdout
        )
        assert wres["pruned_functions"] == ["dead_wgsl"]
        assert "used_wgsl" in wres["source"] and "dead_wgsl" not in wres["source"]
        print("[PASS] sgpu bundle --prune (GLSL diamond dedup + glslc, WGSL import/prune, escape/abs/cycle/symlink confinement)")

        # 7. `sgpu check` (valid .spv, valid modular .frag, invalid .spv diagnostics)
        chk_spv = json.loads(run([str(SGPU), "check", str(comp_spv), "--json"]).stdout)
        assert chk_spv["ok"] is True and chk_spv["diagnostics"] == []
        chk_src = json.loads(run([str(SGPU), "check", str(entry_frag), "--root", str(sroot), "--json"]).stdout)
        assert chk_src["ok"] is True
        # Synthetic compute SPIR-V missing OpExecutionMode LocalSize -> must fail check with diagnostic
        bad_comp = work / "no_localsize.spv"
        bad_words = [
            0x07230203, 0x00010300, 0, 8, 0,
            (5 << 16) | 15, 5, 1, int.from_bytes(b"main", "little"), 0,
        ]
        bad_comp.write_bytes(struct.pack(f"<{len(bad_words)}I", *bad_words))
        bad_chk = run([str(SGPU), "check", str(bad_comp), "--json"], check=False)
        assert bad_chk.returncode == 1
        bad_chk_json = json.loads(bad_chk.stdout)
        assert bad_chk_json["ok"] is False and len(bad_chk_json["diagnostics"]) >= 1
        print("[PASS] sgpu check (valid .spv, modular .frag, invalid .spv diagnostics)")

        # 8. `sgpu render --backend mock`
        mock_png_1 = work / "mock1.png"
        mock_png_2 = work / "mock2.png"
        m1 = json.loads(
            run([
                str(SGPU), "render", str(frag_push_spv),
                "--width", "64", "--height", "64",
                "--backend", "mock", "--time", "0.5",
                "--out", str(mock_png_1), "--json",
            ]).stdout
        )
        m2 = json.loads(
            run([
                str(SGPU), "render", str(frag_push_spv),
                "--width", "64", "--height", "64",
                "--backend", "mock", "--time", "0.5",
                "--out", str(mock_png_2), "--json",
            ]).stdout
        )
        assert m1["backend"] == "mock"
        assert m1["frame_blake3"] == m2["frame_blake3"]
        assert m1["plan_waves"] == 3 and m1["plan_barriers"] == 3
        mw, mh, mpx = decode_png_rgba(mock_png_1)
        assert (mw, mh) == (64, 64) and len(mpx) == 64 * 64 * 4
        print(f"[PASS] sgpu render --backend mock (deterministic blake3={m1['frame_blake3'][:16]}...)")

        # 9. `sgpu render --backend vulkan` LIVE on real hardware Vulkan 1.3!
        assert has_live_vk, "Expected live Vulkan 1.3 GPU on host for E2E verification"
        vk_png = work / "vk_grad.png"
        v1 = json.loads(
            run([
                str(SGPU), "render", str(frag_push_spv),
                "--width", "128", "--height", "128",
                "--backend", "vulkan",
                "--push-f32", "0.0,0.5,128.0,128.0",
                "--out", str(vk_png), "--json",
            ]).stdout
        )
        assert v1["backend"] == "vulkan"
        assert v1["width"] == 128 and v1["height"] == 128
        assert v1["draw_allocs"] == 0, f"expected 0 steady-state Vulkan draw allocs, got {v1['draw_allocs']}"
        assert v1["plan_waves"] == 3 and v1["plan_barriers"] == 3
        assert v1["push_fast_path"] is True
        vw, vh, vpx = decode_png_rgba(vk_png)
        assert (vw, vh) == (128, 128)
        # Top-left (0, 0): uv ~ (0, 0), blue = 0.5 (~128)
        tl = pixel_at(vpx, vw, 0, 0)
        # Top-right (127, 0): uv ~ (1, 0), r ~ 254, g ~ 1, b ~ 128
        tr = pixel_at(vpx, vw, 127, 0)
        # Bottom-left (0, 127): uv ~ (0, 1), r ~ 1, g ~ 254, b ~ 128
        bl = pixel_at(vpx, vw, 0, 127)
        # Bottom-right (127, 127): uv ~ (1, 1), r ~ 254, g ~ 254, b ~ 128
        br = pixel_at(vpx, vw, 127, 127)
        assert tl[0] <= 3 and tl[1] <= 3 and abs(tl[2] - 128) <= 2 and tl[3] == 255, f"bad TL pixel: {tl}"
        assert tr[0] >= 252 and tr[1] <= 3 and abs(tr[2] - 128) <= 2 and tr[3] == 255, f"bad TR pixel: {tr}"
        assert bl[0] <= 3 and bl[1] >= 252 and abs(bl[2] - 128) <= 2 and bl[3] == 255, f"bad BL pixel: {bl}"
        assert br[0] >= 252 and br[1] >= 252 and abs(br[2] - 128) <= 2 and br[3] == 255, f"bad BR pixel: {br}"
        print(
            f"[PASS] LIVE Vulkan 1.3 fullscreen fragment render on {v1['device_name']}: "
            f"128x128 elapsed_ns={v1['elapsed_ns']} draw_allocs={v1['draw_allocs']} TL={tl} BR={br}"
        )

        # Live Vulkan 1.3 fragment shader with UBO + push constants
        vk_ubo_png = work / "vk_ubo.png"
        v_ubo = json.loads(
            run([
                str(SGPU), "render", str(frag_ubo_spv),
                "--width", "32", "--height", "32",
                "--backend", "vulkan",
                "--uniform-f32", "0.8,0.4,0.2,1.0",
                "--push-f32", "0.5,0.1",
                "--out", str(vk_ubo_png), "--json",
            ]).stdout
        )
        # Expected color: (0.8*0.5+0.1, 0.4*0.5+0.1, 0.2*0.5+0.1) = (0.5, 0.3, 0.2) -> ~(128, 77, 51, 255)
        uw, uh, upx = decode_png_rgba(vk_ubo_png)
        center = pixel_at(upx, uw, 16, 16)
        assert abs(center[0] - 128) <= 2 and abs(center[1] - 77) <= 2 and abs(center[2] - 51) <= 2 and center[3] == 255, (
            f"bad UBO+PC pixel: {center}"
        )
        assert v_ubo["draw_allocs"] == 0
        print(
            f"[PASS] LIVE Vulkan 1.3 UBO+push fragment render: pixel={center} "
            f"elapsed_ns={v_ubo['elapsed_ns']} draw_allocs={v_ubo['draw_allocs']}"
        )

        # Also render the modular bundled & pruned GLSL shader LIVE on Vulkan 1.3!
        vk_bundled_png = work / "vk_bundled.png"
        v_bun = json.loads(
            run([
                str(SGPU), "render", str(bundled_spv),
                "--width", "64", "--height", "64",
                "--backend", "vulkan",
                "--out", str(vk_bundled_png), "--json",
            ]).stdout
        )
        bw, bh, bpx = decode_png_rgba(vk_bundled_png)
        assert (bw, bh) == (64, 64) and v_bun["draw_allocs"] == 0
        b_br = pixel_at(bpx, bw, 63, 63)
        assert b_br[0] >= 250 and b_br[1] >= 250 and abs(b_br[2] - 64) <= 2 and b_br[3] == 255, f"bad bundled pixel: {b_br}"
        print(f"[PASS] LIVE Vulkan 1.3 bundled+pruned GLSL render: elapsed_ns={v_bun['elapsed_ns']} BR={b_br}")

        # Live Vulkan 1.3 compute shader readback verification!
        in_vals = [10, 20, 30, 40, 50, 60, 70, 80]
        comp_bin = work / "comp_out.bin"
        comp_f32_glsl = """#version 450
layout(local_size_x = 64, local_size_y = 1, local_size_z = 1) in;

layout(std430, set = 0, binding = 0) readonly buffer InBuf {
    uint values[];
} in_buf;

layout(std430, set = 0, binding = 1) writeonly buffer OutBuf {
    uint results[];
} out_buf;

layout(push_constant) uniform Params {
    float scale;
    float bias;
    float count;
    float pad;
} pc;

void main() {
    uint idx = gl_GlobalInvocationID.x;
    if (idx < uint(pc.count)) {
        out_buf.results[idx] = in_buf.values[idx] * uint(pc.scale) + uint(pc.bias) + idx;
    }
}
"""
        comp_f32_spv = compile_glsl(glslc, spirv_val, comp_f32_glsl, "comp", work / "math_f32.comp.spv")
        c_res = json.loads(
            run([
                str(SGPU), "render", str(comp_f32_spv),
                "--backend", "vulkan",
                "--input-u32", ",".join(str(x) for x in in_vals),
                "--push-f32", "3.0,7.0,8.0,0.0",
                "--output-bytes", str(len(in_vals) * 4),
                "--workgroups", "1,1,1",
                "--out-bin", str(comp_bin),
                "--json",
            ]).stdout
        )
        expected = [v * 3 + 7 + i for i, v in enumerate(in_vals)]
        got = list(struct.unpack(f"<{len(in_vals)}I", comp_bin.read_bytes()))
        assert got == expected, f"GPU compute readback mismatch: got={got} expected={expected}"
        assert c_res["output_u32"] == expected
        assert c_res["backend"] == "vulkan" and c_res["push_promoted"] is True
        print(
            f"[PASS] LIVE Vulkan 1.3 compute readback on {c_res['device_name']}: "
            f"got={got} elapsed_ns={c_res['elapsed_ns']}"
        )

        # 10. `sgpu diff`
        d_same = json.loads(run([str(SGPU), "diff", str(mock_png_1), str(mock_png_2), "--json"]).stdout)
        assert d_same["within_tolerance"] is True and d_same["differing_pixels"] == 0 and d_same["max_delta"] == 0

        diff_out = work / "diff_vis.png"
        vk_png_alt = work / "vk_grad_alt.png"
        run([
            str(SGPU), "render", str(frag_push_spv),
            "--width", "128", "--height", "128",
            "--backend", "vulkan",
            "--push-f32", "0.0,0.6,128.0,128.0",
            "--out", str(vk_png_alt),
        ])
        d_fail = run(
            [str(SGPU), "diff", str(vk_png), str(vk_png_alt), "--max-delta", "0", "--out", str(diff_out), "--json"],
            check=False,
        )
        assert d_fail.returncode == 1
        d_fail_json = json.loads(d_fail.stdout)
        assert d_fail_json["within_tolerance"] is False
        assert d_fail_json["differing_pixels"] == 128 * 128
        assert 20 <= d_fail_json["max_delta"] <= 30  # ~0.1 * 255 = 25.5
        assert diff_out.is_file() and decode_png_rgba(diff_out)[:2] == (128, 128)

        d_tol = json.loads(
            run([str(SGPU), "diff", str(vk_png), str(vk_png_alt), "--max-delta", "32", "--json"]).stdout
        )
        assert d_tol["within_tolerance"] is True
        print(f"[PASS] sgpu diff (exact match, mismatch delta={d_fail_json['max_delta']}, tolerance pass)")

    print("ALL sweat-gpu E2E TESTS PASSED!")
    return 0


if __name__ == "__main__":
    sys.exit(main())
