# Sweat Motion (`sweat_motion`)

100% `@forbid(unsafe)` GPU-first programmatic video VFX, optical-flow camera tracking, procedural synthwave audio, and high-resolution motion-graphics engine written in **Sweat**, targeting **4K @ 120 fps (`3840×2160 @ 120fps`)** and higher.

[Compose a shot](COMPOSING.md) with animated groups, video, masks, vector artwork,
shaped text and beat-synchronized audio. Try the included Orbit project.

```sh
make smotion
./build/smotion render --scene-file examples/sweat-motion/orbit.json --out orbit.mp4
```

[Open the native editor](../../apps/smotion/README.md#native-timeline-editor), [inspect a render or iterate on a grade](../../apps/smotion/README.md#generate-inspect-and-iterate), or [resume or distribute a render](../../apps/smotion/README.md#resume-and-distribute-a-render) with a shared frame cache.

## Architecture

- **`src/timeline.swt`** — Deterministic animation clock, presets (`4k120`, `4k60`, `5k120`, `1440p120`, `1080p120`, `1080p60`, `preview`), easing curves (`cubic_bezier`, `spring_eval`, exponential/quintic/back), multi-keyframe `Track`, orbital/handheld `CameraState`, and declarative JSON scene overrides (`apply_scene_json`).
- **`src/gpu.swt`** — Double-buffered 5-pass **Vulkan 1.3 Compute** pipeline (`std.vulkan`):
  - **Pass 1 (`scene.comp`):** Renders 3D raymarched SDF geometry, reflections, volumetrics, or tracked footage composites into an **FP16-packed (`uvec2` / `packHalf2x16`)** linear HDR VRAM buffer (`MEMORY_GPU_ONLY`, `8 B/px` — half VRAM & bandwidth vs `vec4`).
  - **Pass 2–4 (`bloom_down.comp`, `bloom_h.comp`, `bloom_v.comp`):** Quarter-resolution (`W/4 × H/4`) soft-knee Karis downsample + separable 11-tap Gaussian bloom + smooth horizontal anamorphic lens flare.
  - **Pass 5 (`post_aces.comp`):** Radial chromatic aberration, smooth bilinear bloom composite, ACES filmic tone mapping, fast hardware-`sqrt` sRGB curve, temporally-stable Interleaved Gradient Noise (IGN) anti-banding dithering, breakdown split divider, 4K HUD compositing, and **direct GPU Rec.709 `YUV420p` (`1.5 B/px`)** output via shared workgroup LDS (2.67× smaller readback & pipe traffic, zero CPU `swscale`, exact BT.709 color).
  - **Double-buffered async readback (`frame0`/`frame1` + `out_buf0`/`out_buf1`):** Overlaps GPU frame rendering with CPU readback, `ffmpeg` pipe writes, video decoding, optical-flow tracking, and keyframe capture.
- **`src/tracker.swt`** — Pure Sweat multi-patch optical-flow camera tracker (9-patch coarse-to-fine SAD + parabolic subpixel refinement + median outlier rejection) for locking 3D VFX onto handheld video footage.
- **`src/audio.swt`** — Pure zero-libc 48 kHz stereo WAV synthesizer (`std.dsp` + `std.audio`) generating a 120 BPM TRON/Daft Punk-inspired synthwave-orchestral score (polyBLEP Moog sawtooth arpeggio + SVF filter sweep, stereo supersaw brass/string chords, portamento synth lead + ping-pong delay, sidechained analog kick, gated snare, 16th hi-hats, sub-drop) with synchronized shader energy/shockwave curves.
- **`src/overlay.swt`** — Resolution-scaled TrueType typography & viewfinder HUD renderer (`std.font` + `std.image`), direct BT.709 YUV420p → 640×360 thumbnail extraction (low peak RAM), and automatic **4×2 visual contact sheet** PNG export.
- **`src/video.swt`** — Zero-copy `ffmpeg`/`ffprobe` frame streaming (`std.os.write_fd` + `BufReader.read_exact_into`), BT.709 color-tagged `libx264` / `libx265` / `libsvtav1` / `vaapi` / `hevc_vaapi` / `prores` encoding (`aq-mode=2`, bounded thread pool RAM, `+faststart`), and atomic BLAKE3-cached GLSL → SPIR-V compilation via `glslc -O`.
- **`src/cpu.swt`** — Pure zero-libc CPU fallback renderer when no Vulkan GPU is available.

## Built-in Shaders (`shaders/`)

- `tase_logo_3d.comp` — 3D beveled extruded official TASE wordmark raymarched from a 16-bit Euclidean SDF (`assets/tase_wordmark_sdf.png`), with obsidian-titanium faces, machined gunmetal bevels + glowing TRON neon edge trim, wet mirror TRON light-grid reflections, volumetric backlight shafts, and SDF normals/wireframe breakdown wipe.
- `monolith_vfx.comp` — 3D raymarched obsidian monolith, orbiting chrome gyro-rings, wet mirror floor reflections, volumetric scattering, shockwave distortion, floating embers, and a live SDF normals/wireframe breakdown wipe.
- `footage_portal.comp` — Real-video VFX compositor locking a raymarched 3D dimensional portal + reflecting crystal artifact onto tracked camera motion, with gravitational pixel refraction, dynamic colored light spill onto footage, and raw-plate ↔ final-VFX breakdown wipe.
- `bloom_down.comp` / `bloom_h.comp` / `bloom_v.comp` / `post_aces.comp` — Shared FP16 quarter-res separable bloom, ACES filmic tone mapping, IGN anti-banding dither, breakdown divider, HUD compositor, and GPU Rec.709 YUV420p packer.

## Quick Start

```sh
make smotion
make test-sweat-motion

# Fast ~1s agent visual preview + 4x2 breakdown contact sheet
./build/smotion preview --scene tase --duration 4.0 --contact-sheet contact.png

# Full 10s 4K @ 120fps 3D TASE logo + pure-Sweat TRON soundtrack (compact H.264 or HEVC/AV1)
./build/smotion render --preset 4k120 --scene tase --duration 10.0 \
  --encoder libx265 --crf 20 --out tase_4k120.mp4 --contact-sheet tase_4k120_contact.png

# Track handheld camera motion & composite 3D VFX onto real footage at 4K 120fps
./build/smotion render --preset 4k120 --scene portal --input footage.mp4 \
  --out portal_4k120.mp4 --contact-sheet portal_4k120_contact.png

# Run a custom GLSL 450 Vulkan compute shader (writing FP16 uvec2 hdr_out[]) at 4K 120fps
./build/smotion render --preset 4k120 --shader my_vfx.comp --out custom_4k120.mp4
```

## Render performance and output quality

The default H.264 path uses two reference frames, full trellis quantization,
`psy-rd=0.25` and `aq-strength=0.85` for generated scenes. Footage, PNG
plates and custom shaders retain the previous x264 settings. Pass
`--enc-preset medium` to use those settings on a built-in scene too.

### Direct Vulkan Video

On a host with FFmpeg's color_vulkan and libplacebo filters and a Vulkan
Video Encode queue, run either of these commands from the repository root.

    ./build/smotion render --scene tase --preset preview --encoder h264_vulkan --out tase.mp4
    ./build/smotion render --scene monolith --preset preview --encoder hevc_vulkan --out monolith.mp4

The backend uploads the animation controls, HUD and optional SDF once.
Five passes share shader code with the compute renderer. The HDR scene,
quarter-resolution bloom, display image, NV12 conversion and video encode
stay on the GPU. FFmpeg owns the Vulkan device and does not expose the
compute backend's timing or memory counters. A driver or shader error
fails the export before replacing the destination.

Use full shading, dimensions divisible by four and at most 16,384 frames
per shot. Direct export supports the built-in TASE and monolith scenes,
including audio, titles and split views. Use the regular compute path for
layers, custom shaders, footage, stills and contact sheets. On these two
hardware encoders, --crf sets a constant quantizer from 0 to 51. Equal
numbers across encoders do not imply equal quality or size.

On the Radeon 610M, a two-second 4K120 TASE run with audio at QP 20 took
9.74 s and produced 24.39 MB with SSIM 0.98875. QP 24 took 9.63 s and
produced 15.30 MB at 0.98643. These are individual runs against the native
uncompressed frames. The software H.264 encoder remains the default for
compression efficiency. Run the hardware integration checks with

    SMOTION_TEST_VULKAN_VIDEO=1 python3 tests/test_sweat_motion_gpu.py

### Adaptive rendering

Use --adaptive or set "adaptive" to true for TASE or monolith on Vulkan.
The scene shader traces grid points three pixels apart. It compares the
local color range, queues full-resolution rays at edges and interpolates
between samples in smooth regions. Adjacent workgroups share border
positions. The native-size HDR buffer uses 32 bits per pixel with a
separate breakdown flag. Bloom, compositing and type keep their normal
output grids.

Like compact mode, adaptive shading requires even dimensions and built-in
shaders. Very small features between grid points can disappear.
Keep the default renderer for fine highlights and critical detail. Adaptive
shading alone leaves encoder settings unchanged. Specify `--enc-preset
compact` when delivery size matters.

    ./build/smotion render --scene tase --preset 4k120 --duration 10 --adaptive --enc-preset compact --out adaptive.mp4

A paired 10 s TASE run on the Radeon 610M with RADV compared the same
1,200 3840×2160 frames at 120 fps and 48 kHz stereo audio. Both used
libx264 CRF 20. SSIM compares decoded video with the uncompressed native
YUV420p frames, using frame indices at a time base of 1/120.

| Mode | GPU ms/frame | Wall seconds | MP4 MB | Peak tracked MiB | SSIM |
| --- | ---: | ---: | ---: | ---: | ---: |
| Native baseline before HUD packing | 40.12 | 50.15 | 31.91 | 128.56 | 0.987535 |
| Adaptive with compact encoding | 24.15 | 30.83 | 23.85 | 73.04 | 0.983909 |

This single paired run saved 38.5% in elapsed time and 25.3% in file
size. It trades some reconstruction and compression fidelity for those
savings. A separate two-second comparison before encoding measured
0.99821 SSIM for adaptive shading alone.

### Hardware filtering at native resolution

The default Vulkan path now uploads the TASE field as a single R16 UNORM
texture. The downsample and vertical blur passes reuse an RGBA16F image
with explicit write-to-sample transitions. Hardware interpolation replaces
four buffer loads per distance or bloom lookup. Custom post shaders retain
the buffer path. Filtering can change subpixel edge values. Across 96
uncompressed 4K TASE frames the filtered native path measured 0.999958 SSIM
against the buffer path.

Repeating the same 10 s export with hardware filtering and the original
native YUV reference gave these results on the same Radeon 610M.

| Mode | GPU ms/frame | Wall seconds | MP4 MB | Peak tracked MiB | SSIM |
| --- | ---: | ---: | ---: | ---: | ---: |
| Native | 32.12 | 40.57 | 31.91 | 105.23 | 0.987522 |
| Adaptive with compact encoding | 20.22 | 26.15 | 23.84 | 73.59 | 0.983900 |

The second export took 35.5% less time than the new native export and
47.9% less than the original native baseline. Both comparisons show a
25.3% file size reduction. These are individual runs, including encoding.

### Delivery profiles

Combine `--adaptive --compact` for a four-pixel grid with additional rays
at high-contrast edges. Every row stores alternating samples, reducing the
HDR allocation to two bytes per output pixel on average. The post pass
reconstructs the other pixels before adding typography. This can soften
thin strokes and moving reflections.

The separate `--enc-preset rapid` option tunes libx264 with a 20-thread
pool, one reference frame and 16 frames of lookahead. It accepts an
explicit CRF. The default renderer and encoder settings are unchanged.

```sh
./build/smotion render --scene tase --preset 4k120 --duration 10 --adaptive --compact --enc-preset rapid --crf 25 --out rapid.mp4
./build/smotion render --scene tase --preset 4k120 --duration 10 --adaptive --crf 14 --out detail.mp4
```

The same 10 s TASE workload on the Radeon 610M gave the following
results against the original full-resolution raw frames. All exports
include 1,200 frames and 48 kHz stereo audio. Rapid uses the median of
three trials (19.32–20.11 s). The other rows are single runs.

| H.264 export | GPU ms/frame | Wall seconds | MP4 MB | Peak tracked MiB | SSIM |
| --- | ---: | ---: | ---: | ---: | ---: |
| Earlier compact, CRF 20 (`7afd07e`) | 26.50 | 33.11 | 23.51 | 96.92 | 0.983952 |
| Native, CRF 20 | 32.12 | 40.57 | 31.91 | 105.23 | 0.987522 |
| Adaptive, compact encoder, CRF 20 | 20.22 | 26.15 | 23.84 | 73.59 | 0.983900 |
| Adaptive and compact, rapid encoder, CRF 25 | 15.39 | 19.37 | 17.48 | 57.77 | 0.971372 |
| Adaptive, default encoder, CRF 14 | 20.11 | 40.46 | 69.03 | 73.59 | 0.990045 |

Rapid reduced elapsed time by 41.5% and size by 25.6% against the earlier
compact export, including the effect of the higher CRF. Use it for drafts.
The CRF 14 export reached the [quality target](ROADMAP.md#performance-targets)
at a much higher bitrate. No measured profile met all four targets at once.

Run `python3 tests/bench_sweat_motion.py` after `make smotion` with about
16 GB free in `build/`. It captures one full-resolution YUV420p render,
then measures native, compact, adaptive, rapid and detail exports. Each line
of JSON records a single H.264 export with stereo AAC. The harness
verifies both streams and compares all 1,200 decoded frame pairs.
Use `--reference PATH` to reuse a raw baseline and `--profiles rapid`
to test only that configuration. The memory counter includes buffers
and images tracked by Motion. Driver and encoder allocations are excluded.

### Compact mode

Pass `--compact` or set `"compact": true` in scene JSON for the built-in
Vulkan monolith and TASE scenes with even dimensions. The scene shader
traces alternate columns on successive rows. The HDR buffer stores half
the samples, saving 31.64 MiB at 4K. Bloom uses its original sample sites.
The post shader reconstructs the other pixels along local edges before
adding dither, grain, the divider and typography at output resolution.
Fine highlights and thin geometry can appear softer. Full shading remains
the default for all scenes and is required for footage and custom shaders.

The compact libx264 preset uses 18 threads, diamond motion search, 20
lookahead frames and `qcomp=0.46`. This allocates fewer bits to complex
frames while preserving the requested CRF. Use `--enc-preset compact` on
its own for encoder tuning with full shading. Other codecs and explicit
presets keep their own settings.

On both full and compact built-in compute paths, the HUD upload skips
empty middle rows. The 4K TASE compact allocation fell from 96.9 MiB to
73.0 MiB on the test host. Different fonts can change the retained rows.

### 4K measurements

The two-second clips below include 240 frames at 3840×2160, H.264 CRF 20,
the breakdown wipe and 48 kHz audio. Times are medians of three runs on an
AMD Radeon 610M with RADV and FFmpeg 9.1. Wall time includes encoding.
All SSIM scores use the same uncompressed, fully shaded YUV420p reference
per scene from `5992cca`. The reference and decoded clips use BT.709 limited
range and matching frame indices at a time base of 1/120.

| Scene | Render | GPU ms/frame | Wall seconds | MP4 size (MB) | SSIM |
| --- | --- | ---: | ---: | ---: | ---: |
| TASE | Original (`316b961`) | 43.55 | 12.69 | 8.87 | 0.990225 |
| TASE | Full (`5992cca`) | 40.59 | 11.97 | 7.75 | 0.990229 |
| TASE | Compact | 25.85 | 6.95 | 5.67 | 0.986463 |
| Monolith | Original (`316b961`) | 69.89 | 18.02 | 8.83 | 0.992228 |
| Monolith | Full (`5992cca`) | 64.09 | 16.57 | 7.86 | 0.992316 |
| Monolith | Compact | 37.99 | 9.74 | 5.66 | 0.988622 |

A separate ten-second TASE run on the same machine took 50.39 seconds with
full shading and 33.11 seconds with compact mode. The files were 31.91 MB
and 23.51 MB respectively. Both contained 1,200 frames and 48 kHz audio.

Run from the repository root with a Vulkan compute device, `glslc`, FFmpeg
with libx264 and `ffprobe`. The optional GPU test checks color planes,
portal sampling, partial workgroups, compact and full shader cache entries,
and H.264 output.

```sh
make test-sweat-motion
python3 tests/test_sweat_motion_gpu.py
for scene in tase monolith; do
  ./build/smotion render --scene "$scene" --duration 2 --out "$scene.mp4"
  ./build/smotion render --scene "$scene" --duration 2 --compact --out "$scene-compact.mp4"
done
```
