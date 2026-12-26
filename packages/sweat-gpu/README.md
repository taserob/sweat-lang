# `sweat-gpu` (`packages/sweat-gpu`)

Native, 100% `@forbid(unsafe)` GPU toolkit for Sweat 1.2.7 (`vgpu`-style ergonomics with zero-dependency SPIR-V reflection, shader module bundling, zero-allocation motion uniform animation, deterministic `render_graph`-backed mock execution, and real headless Vulkan 1.3 compute & dynamic-rendering execution).

## Modules

- `sweat_gpu.reflect`: Pure Sweat SPIR-V 1.0–1.6 binary reflector (`reflect_spirv`, `reflect_spirv_words`, `validate_shader_module`, `reflect_to_json`, `emit_sweat_bindings`). Extracts entry points, `LocalSize`, descriptor set/binding layouts, field byte offsets & sizes, push-constant auto-promotion (`<= 128 B`), BLAKE3 digest, and emits compiling `@forbid(unsafe)` Sweat modules with zero-alloc std140/std430 packers.
- `sweat_gpu.bundle`: Confined shader preprocessor (`bundle_shader_file`, `prune_unused_helpers`) supporting `#import "rel/path"` and `import { ... } from "./rel"`, symlink/escape/cycle/depth protection, topological diamond deduplication, source maps, BLAKE3 bundle hashing, and reachability-based dead helper pruning.
- `sweat_gpu.uniforms`: Zero-allocation `UniformBlock` with dirty/version tracking and `sweat-motion`-compatible `UniformAnimator` / `UniformTrack` (analytical damped harmonic oscillator springs + easing curves, 0 heap allocations per `sample`).
- `sweat_gpu.mock`: Deterministic portable `MockGpu` backed by `render_graph.Graph` / `render_graph.Plan`, shader & plan caching, reflected binding validation, dirty-uniform upload elision, push-constant promotion tracking, PNG encoding, and exact `diff_images`.
- `sweat_gpu.vk_backend`: Headless hardware Vulkan 1.3 backend gated under `@cfg(all(target_os = "linux", feature = "vulkan"))` (`vk_probe_host`, `VkGpu.init_headless`, `vk_run_compute`, `vk_render_fullscreen`). Compiles zero-libc everywhere without `--features vulkan`.
- `sweat_gpu`: Unified `Gpu`, `GpuBackend`, `Effect`, `Compute`, `FrameRecorder`, `FrameReport`, and built-in validated fullscreen-triangle vertex SPIR-V.

## Verification

```sh
./build/sweat-stage2 test packages/sweat-gpu --check-leaks --human
./build/sweat-stage2 safety-audit packages/sweat-gpu --strict
./build/sweat-stage2 lint packages/sweat-gpu --strict-security
```
