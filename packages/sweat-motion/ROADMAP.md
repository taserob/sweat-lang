# Sweat Motion implementation and verification

This tracks the production roadmap. Each area needs a runnable example or
test that exercises the feature through its user-facing entry point.

| Priority | Area | Scope | Evidence and remaining work |
| --- | --- | --- | --- |
| P0 | Rendering | Native-resolution optimization, GPU-resident encoding, adaptive sampling | Implemented. Tests cover Vulkan Video H.264 and HEVC, native hardware filtering, adaptive shading and combined sampling. See the delivery results below. |
| P0 | Compositing | Ordered video, image, text and effect layers with masks and blend modes | Implemented. GPU checks exercise masks, compositing, multiple video sources, text and keying. |
| P0 | Timeline | Keyframes, transitions, nested compositions, animation sequencing | Implemented. Orbit and GPU tests exercise easing, wipe, delayed groups, fades and trim. |
| P0 | Assets | SVG, vector paths, 3D models, textures and external audio | Implemented. Orbit and Weave exercise SVG, paths and OBJ. GPU tests cover UV maps and audio sources. |
| P1 | Typography | Per-character motion, reveals, kinetic typography and shaping | Implemented. Orbit and pixel assertions exercise staggered Pango clusters. See the one-line limit in the guide. |
| P1 | 3D | Mesh rendering, PBR materials, lighting, shadows and depth of field | Implemented. Weave and the GPU tests cover GGX shading, UVs, self-shadows, lens blur and rotation. |
| P1 | Editing | Trimming, sequencing, speed ramps, stabilization, chroma keying | Implemented. GPU tests exercise simultaneous clips, source remapping, translation stabilization and keying. |
| P1 | Audio | Multitrack mixing, music, beat detection and synchronization | Implemented. CLI tests check the exported mix, onset times, gain, mute and visible pulses. |
| P1 | Color | Native 10-bit output, HDR10, LUTs and grading | Implemented. GPU tests verify a 10-bit ramp, trilinear lookups, PQ white and highlights, and the HEVC mastering metadata. Imported RGBA8 media remains SDR. |
| P1 | VFX | Particles, smoke, fluid simulation, motion blur and lens effects | Implemented for layers. Ember and GPU tests verify fluid and particle timing, shutter sampling, dispersion and vignette. |
| P2 | Interactive preview | Real-time Vulkan viewport with scrubbing and shader hot reload | Implemented. The [viewport](../../apps/smotion/README.md#native-timeline-editor) rendered 30 Orbit UI frames in 658 ms offscreen. Tests cover reverse seeks, live shader replacement and compile error recovery. |
| P2 | Agent workflows | Scene generation, automated visual inspection, iterative rendering | Implemented. [Generate, inspect and iterate](../../apps/smotion/README.md#generate-inspect-and-iterate) are tested on an animated card and a static black reference. The automated pass optimizes brightness on SDR canvases. |
| P2 | Render infrastructure | Resume, distributed rendering, persistent caching | Implemented. [Worker jobs](../../apps/smotion/README.md#resume-and-distribute-a-render) match a single render byte for byte. Tests cover missing and damaged frames, content invalidation and staged assembly. |
| P2 | Visual editor | Native Sweat UI timeline, inspector and composition editor | Implemented. The Wayland integration test drives native input, inspects a saved transform, inserts a shape and undoes it. The viewport is an SDR proof with silent playback. |

## Performance targets

For the ten-second TASE workload on a Radeon 610M, measure all 1,200 frames
at 3840×2160 with audio. Aim for under 20 s end-to-end, under 18 MB H.264,
under 80 MiB peak GPU memory and SSIM ≥ 0.990 against the full native
uncompressed frames. Report the settings and quality tradeoffs alongside
the results. The earlier compact mode is a baseline.

All 14 feature areas have runnable coverage. The remaining performance
goal is to reach all four thresholds in a single H.264 export.

* Rapid at CRF 25 measured 19.37 s, 17.48 MB and 57.77 MiB of tracked
  GPU memory. Compared with the previous compact export, elapsed time
  fell 41.5% and file size fell 25.6%. SSIM fell from 0.983952 to 0.971372.
* Adaptive at CRF 14 measured 0.990045 SSIM and 73.59 MiB, with a
  40.46 s render and a 69.03 MB file.

See the [delivery profiles](README.md#delivery-profiles) for settings
and the benchmark. Run the feature checks from the repository root
with Vulkan, FFmpeg, glslc, Pango, librsvg and Sway available.

```sh
make test-sweat-motion
python3 tests/test_sweat_motion_gpu.py
python3 tests/test_smotion_editor.py
```

Set `SMOTION_TEST_VULKAN_VIDEO=1` for the GPU test on devices with
H.264 and HEVC encode queues and an FFmpeg build with libplacebo.
