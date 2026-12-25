# `sgpu` (`apps/sgpu`)

Native Sweat GPU shader reflection, codegen, module bundling, deterministic mock & live Vulkan 1.3 headless renderer, and PNG diffing CLI (`sgpu 1.2.6`).

## Build

```sh
# Linux x86-64 with live Vulkan 1.3 headless backend
./build/sweat-stage2 build apps/sgpu --release --strip --features vulkan --link-c -o build/sgpu

# Zero-libc portable build (mock + reflection + codegen + bundle + diff)
./build/sweat-stage2 build apps/sgpu --release --strip -o build/sgpu-mock
```

## Commands

- `sgpu doctor [--json]` — Probe Vulkan 1.3 loader/GPU device, shader tools (`glslc`, `glslangValidator`, `spirv-val`, `naga`), and mock backend readiness.
- `sgpu reflect <shader.spv> [--json]` — Zero-dependency SPIR-V 1.0–1.6 reflection (stage, entry point, `LocalSize`, descriptor bindings, push-constant auto-promotion, field layouts, BLAKE3 digest).
- `sgpu codegen <shader.spv> --module <mod> [-o out.swt] [--check]` — Emit a compiling `@forbid(unsafe)` Sweat shader binding module with zero-alloc std140/std430 packers.
- `sgpu bundle <entry.glsl|wgsl> [--root DIR] [--prune] [-o out] [--json]` — Confined shader preprocessor with `#import` / `import { ... } from "..."`, diamond deduplication, source maps, BLAKE3 hashing, and dead helper pruning.
- `sgpu check <shader.spv|entry.glsl|wgsl> [--root DIR] [--json]` — Validate SPIR-V layouts or shader module bundle integrity.
- `sgpu render <frag.spv|comp.spv> [--vert vert.spv] --width W --height H [--backend auto|vulkan|mock] [--time T] [--out out.png] [--json]` — Render a standalone fragment shader (using built-in fullscreen-triangle vertex SPIR-V) or dispatch a compute shader on real Vulkan 1.3 or deterministic mock.
- `sgpu diff <a.png> <b.png> [--max-delta N] [--out diff.png] [--json]` — Compare PNGs with per-channel tolerance and diff image generation.
