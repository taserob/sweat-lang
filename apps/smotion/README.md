# `smotion` — Sweat Motion CLI

The 1.1 development SDK includes `smotion` on both Linux architectures,
Apple silicon and Windows x64. Use `smotion generate` for an offline scene.
Install FFmpeg and ffprobe on PATH for video work. Start with `--backend cpu`
on desktop. Vulkan rendering depends on a compatible loader and driver
and needs separate hardware validation.

100% `@forbid(unsafe)` native Sweat CLI for rendering **4K @ 120fps+** Vulkan compute VFX, tracking real camera footage, synthesizing procedural 48 kHz soundtracks, running custom GLSL shaders, and generating AI-agent visual feedback contact sheets.

[Compose a shot](../../packages/sweat-motion/COMPOSING.md) with animated groups, video, masks, vector artwork,
shaped text and beat-synchronized audio. Try the included Orbit project.

```sh
make smotion
./build/smotion render --scene-file examples/sweat-motion/orbit.json --out orbit.mp4
```

## Commands

- `smotion render [options]` — Render high-res video (defaults to `3840×2160 @ 120fps`, FP16 HDR → GPU BT.709 YUV420p, double-buffered async Vulkan pipeline).
- `smotion preview [options]` — Fast `960×540 @ 30fps` preview + 4×2 visual contact sheet (~1s) for rapid AI-agent iteration.
- `smotion bench [--scene monolith|tase] [--adaptive] [--compact] [--width 3840 --height 2160 --frames 60 --shader FILE]` — Measure Vulkan compute throughput and tracked GPU memory after three warmup frames. This excludes the HUD, readback and encoding. Use full sampling for custom shaders.
- `smotion probe <video>` — Output resolution, fps, duration, and codec as JSON.
- `smotion beats <audio>` — Print attack times as a JSON array of seconds.
- `smotion track <video> [--out track.json] [--max-frames N]` — Run optical-flow camera tracking over footage.
- `smotion --version` — Print CLI version.

## 10-bit delivery

Use --color sdr10 for 10-bit H.264 or --color hdr10 --encoder libx265 for
PQ HEVC. See [output formats, input limits and 3D LUTs](../../packages/sweat-motion/COMPOSING.md#color-grading-and-hdr).

## Direct Vulkan Video

The optional h264_vulkan and hevc_vulkan encoders keep procedural scene
frames on the GPU. See the [hardware requirements and compression measurements](../../packages/sweat-motion/README.md#direct-vulkan-video).

## Adaptive renders

Pass `--adaptive` to prioritize high-contrast regions in TASE or monolith.
Use `--enc-preset compact` independently to reduce H.264 export size.
See [sampling and quality limits](../../packages/sweat-motion/README.md#adaptive-rendering).

## Compact renders

```sh
./build/smotion render --scene tase --preset 4k120 --duration 2 --compact --out tase.mp4
```

Use `--compact` on `render` or `preview` for faster exports of the built-in
`monolith` and `tase` scenes. The GPU shades alternating pixels, fills the
gaps along nearby edges and composites text at full resolution. Thin lines
and fast highlights can lose detail. Omit the flag for full shading.

Compact mode requires Vulkan and even dimensions. Video input and custom
shaders use the full renderer. The JSON equivalent is `"compact": true`.
With the default H.264 encoder, compact mode also tunes compression.
An explicit encoder preset overrides this tuning. Use `--enc-preset compact`
with libx264 alone to keep full shading and change only the encoder.

For a fast draft, combine the two sampling modes and use the rapid
libx264 preset. It trades more detail for speed and file size. To favor
quality, keep adaptive sampling alone and reduce the CRF. See the
[delivery profiles](../../packages/sweat-motion/README.md#delivery-profiles)
for measured quality and the full benchmark.

```sh
./build/smotion render --scene tase --preset 4k120 --duration 10 --adaptive --compact --enc-preset rapid --crf 25 --out rapid.mp4
./build/smotion render --scene tase --preset 4k120 --duration 10 --adaptive --crf 14 --out detail.mp4
```

## Encoders & Compression

- `--encoder libx264` (default, `-preset medium`, `crf 20`, `aq-mode=2`, bounded 12-thread pool, BT.709, `+faststart`) — Tuned for generated graphics. Use `--enc-preset medium` to match the standard settings used for footage and custom shaders. See [measured results](../../packages/sweat-motion/README.md#render-performance-and-output-quality).
- `--encoder libx265` (`hevc`, `-preset fast`, `aq-mode=2`, `hvc1`, BT.709, `+faststart`) — Compact 4K 120fps masters.
- `--encoder av1` (`libsvtav1`, `-preset 6`, `tune=0`, BT.709, `+faststart`) — Ultra-compact web & archival video.
- `--encoder vaapi | hevc_vaapi` — Hardware VAAPI encoding on `/dev/dri/renderD128`.
- `--encoder prores` — 10-bit ProRes 422 HQ mastering.
- `--enc-preset <P>`, `--crf <N>`, `--grain <F>` (default `0.0`; temporally-stable IGN anti-banding dithering is always active).

## Build

```sh
make smotion
# or directly:
./build/sweat-stage2 build apps/smotion --release --link-c -o build/smotion
```

## Resume and distribute a render

Add `--cache DIR` to a Vulkan readback render to checkpoint frames and reuse
them on the next run. For two machines with shared storage, run one worker
command per machine from the same checkout and working directory. Run the
last command once on the encoding machine.

```sh
./build/smotion render --scene-file examples/sweat-motion/ember.json --cache build/frames --shard 1/2
./build/smotion render --scene-file examples/sweat-motion/ember.json --cache build/frames --shard 2/2
./build/smotion render --scene-file examples/sweat-motion/ember.json --cache build/frames --assemble --out ember.mp4
```

Worker I of N renders zero-based frames I−1, I−1+N and so on. Workers do
not encode movies or save stills. Keep sources immutable and match fonts,
shader tools, Motion version, device and driver versions across workers.
The key includes parsed settings, the composition, compiled shaders,
rasterized artwork and external media. Video, mesh, LUT and audio sources
use `sha256sum`. Changing a codec or CRF can reuse matching raw pixel layouts.
Decoded video and tracking history may still require sequential reads.

`--assemble` needs the same project, assets and tools, but no GPU. It checks
each frame's length and CRC32C and installs the finished movie only after a
successful encode. Omit `--assemble` to repair a partial cache on a GPU host.
Use a trusted directory with room for the raw planes. Ten seconds at 4K120
uses about 14.93 GB for 8-bit 4:2:0 or 29.86 GB for 10-bit. Caches persist
until you remove them. Direct Vulkan Video and CPU renders bypass this path.

## Generate, inspect and iterate

```sh
./build/smotion generate --title TRANSIT --subtitle "Lunar study" --out transit.json
./build/smotion iterate --scene-file transit.json --target-luma 0.21 --out transit.mp4 --report trials.json
./build/smotion inspect transit.mp4
```

Generate writes a deterministic, self-contained 16:9 title card. Edit the
JSON to customize timing, colors, typography and geometry. Inspect samples
decoded movies at up to 6 fps at 160×90. It prints JSON with mean normalized
Rec.709 luma, mean per-frame RMS contrast, fractions below 1% or above 99%
luma, mean RGB change, and counts of nearly static pairs (change < 0.001)
and flat frames (contrast < 0.01). These are screening metrics. A deliberate
fade to black or held title can trigger them.

Iterate compares up to four reduced-resolution SDR canvas renders with an
optional full-frame brightness grade. Its loss is absolute distance to the
target plus half the sum of black and white fractions. The original always
competes. The selected adjustment goes into the final export. The report
(default `<movie>.json`) includes every trial and a fresh inspection of the
encoded result. To reproduce the chosen adjustment, append a layer such as
`{"type":"grade","brightness":0.08}` using the report's brightness value.
The input project stays unchanged. Timings printed for the final export
exclude the trials. Inspections measure SDR pixel values, not HDR luminance.

## Native timeline editor

```sh
./build/smotion edit --scene-file examples/sweat-motion/orbit.json
./build/smotion edit --scene-file examples/sweat-motion/ember.json --frame 65 --snapshot editor.png
```

The interactive editor needs a Linux Wayland session and Vulkan. It opens a
1120×740 Sweat UI surface. The viewport runs the export compute passes as
an SDR proof at up to 800×450. The UI draws the RGBA result and presents
with shared memory. Playback follows the project clock, skipping frames if
needed. Audio can drive the picture but the window is silent. Video and
fluid state replay from the start when seeking backwards, so long seeks
may take time.

- Click the time ruler or drag the playhead. Space toggles playback and
  the left and right arrow keys step one frame at a time.
- Scroll over the timeline to see more rows. Select a layer by its name.
  Drag the preview to translate it in local axes, drag a bar to move its
  start, or drag its right edge to trim. Inspector buttons adjust position,
  scale, rotation, opacity, start and duration. Animated fields shift all
  keys and retain timing and easing. Group children use parent clocks.
- Add an ellipse, remove a layer or move a layer up or down among siblings.
  Later layers draw over earlier ones. Z undoes the last operation.
- S saves compact JSON atomically to the open project. Other fields are
  retained. If the file has changed on disk, save refuses to overwrite it.
  Use a project copy for experiments. Q, Escape or closing the window exits
  without saving pending edits.
- R reloads. The editor watches the scene file, active shader sources and
  built-in includes at 250 ms intervals. Failed reloads keep the previous
  pipeline and print the problem in the terminal. Use R after changes to
  external footage, artwork or fonts.

For a GPU host without Wayland, `--snapshot FILE` renders the same window
offscreen. Use `--frame N` for a zero-based starting frame and `--frames N`
to time N consecutive frames, wrapping at the end and saving the last.
`python3 tests/test_smotion_editor.py` exercises real input and shader
replacement in an isolated headless Sway compositor with swaymsg and grim.
