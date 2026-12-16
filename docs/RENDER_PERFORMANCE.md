# CPU visibility checks for 3D scenes

A renderer can skip mesh uploads and draw calls for objects entirely outside the
camera's field of view. Build the frustum once per camera update. Use
`Frustum.from_matrix_zo` for zero-to-one depth (Vulkan) or
`Frustum.from_matrix_gl` for minus-one-to-one depth (OpenGL). The bounds and
the frustum must use the same coordinate system.

```sweat
use std.vecmath (Frustum, Mat4, Sphere)

fn visible_count(ref view_projection: Mat4, ref objects: List[Sphere]) -> USize {
  let camera = Frustum.from_matrix_zo(view_projection)
  camera.count_visible_spheres(objects)
}
```

`contains_point`, `intersects_sphere`, `intersects_aabb` and `contains_aabb`
borrow their inputs and visit the six named planes directly. This avoids
copying the frustum and looking up a plane by index for every test. The first
plane that excludes the object ends the search. A sphere or box touching a
plane stays visible. The intersection tests are conservative, so a shape near
a corner can still pass even when no pixels are visible. Validate finite
coordinates, ordered box bounds and nonnegative radii when importing data.

## Counting a batch

`count_visible_spheres` borrows the same list used for individual checks. It
returns the number of spheres passing the frustum test without allocating or
sorting the list. When the renderer needs individual object IDs, use
`intersects_sphere` while building the draw list.

The optimized x86-64 backend checks CPU and operating-system support
(including POPCNT) before reading groups of eight spheres with AVX2.
On AVX-512F machines it loads all 24 plane coefficients into registers
once and processes groups of sixteen. Any remaining group of eight runs
through AVX2. Both paths use unaligned loads, transpose
the coordinates in registers and combine six rejection masks. They keep the
scalar F32 operation order, including separate multiply and add operations.
The last zero to seven spheres use the scalar path. The whole operation falls
back to scalar code on older CPUs, other architectures, `--no-simd` and
`--no-opt` builds.

## Local comparison

[The benchmark](../tests/bench_frustum.py) builds the [Sweat workload](../tests/fixtures/frustum_bench.swt)
and equivalent Rust and Go loops. The scalar loops exit early on rejection.
The Sweat batch variant substitutes one library call for the inner sphere loop
and tests every plane for a full vector. Each binary uses the same contiguous
F32 sphere data, plane order and moving far plane across 32 frames of 65,536
spheres. All six counted 378,123 visible objects across 2,097,152 tests.
The Sweat workload also checks that the heap allocation counter remains
unchanged. Scene creation, startup and printing are outside the timed section.

On an AMD Ryzen 9 8945HX running Linux x86-64, the optimized batch took
0.838 ms at the median, 1.13× faster than the native-target Rust loop in this run. All
binaries ran on one logical CPU with one warmup and eleven measurements
per binary. The order rotated between rounds.

| Build | Median for 32 frames | Range |
|---|---:|---:|
| Sweat `a308702`, scalar release | 121.104 ms | 119.353–133.444 ms |
| Sweat with borrowed bounds and direct planes, scalar release | 20.080 ms | 19.896–20.449 ms |
| Go 1.27.1, default build | 13.445 ms | 13.378–13.592 ms |
| Rust 1.100.1, `-O` | 3.821 ms | 3.796–3.850 ms |
| Rust 1.100.1, `-O -C target-cpu=native` | 0.950 ms | 0.920–0.971 ms |
| Sweat `count_visible_spheres`, AVX-512F release | 0.838 ms | 0.788–0.881 ms |

The Rust and Go versions use ordinary language loops. Neither uses a
handwritten SIMD implementation. Both beat the Sweat scalar loop. Five planes
have constant coefficients that an optimizer may specialize. A moving camera,
different visibility distribution or smaller batch can change the relative
costs. The measurement covers CPU culling alone. It excludes GPU shading,
synchronization and presentation.

## Reproduce

Use a Rust and Go installation on `PATH`. Save the old compiler separately
before rebuilding if you want the baseline column. Omit `--baseline-compiler`
to compare only the current compiler with Rust and Go.

```sh
make bootstrap build/sweat
python3 tests/test_std_vecmath.py --compiler build/sweat
taskset -c 7 python3 tests/bench_frustum.py --compiler build/sweat --baseline-compiler /path/to/old/sweat --rounds 11
```

Choose an available CPU number or omit `taskset -c 7`. The differential tests
include all six planes, exact tangencies and both depth conventions. The local
run passed 17,250 cases on x86-64 in normal and release fast-math modes, on
AArch64 under QEMU and on WebAssembly under Node. The AArch64 run also exposed
a compiler error in untyped floating-point negation and subtraction that
affected camera rotation at gimbal lock. These expressions now use F64
operations, with separate unoptimized and release checks.

## Offscreen frame timing

As a separate integration check, the rebuilt compiler ran the Vulkan
triangle fixture on a Radeon 610M with RADV. Each 1920×1080 frame includes
a readback copy and a fence wait. The measured p99 includes scheduler
wake-up delay. This simple scene exercises the Vulkan path independently
of the CPU culling benchmark.

| FPS target | Frames | Missed deadlines | Scheduled start to completion p99 |
|---|---:|---:|---:|
| 60 | 600 | 0 | 1.818 ms |
| 120 | 1,200 | 0 | 1.655 ms |
| 240 | 2,400 | 0 | 2.210 ms |

Run `SWEAT_FRAME_PACING=1 python3 tests/test_vulkan.py --compiler build/sweat`.
The local run passed 25 checks and skipped the header ABI comparison,
Khronos validation layer and window presentation. Display latency and
sustained performance in a complex scene remain unmeasured.

The batch fixture tests each of the 256 eight-lane visibility masks on every
plane and in both halves of a sixteen-lane batch,
empty lists, all tail lengths, repeated list growth and unordered coordinates.
When QEMU is available, it also checks a pre-AVX x86-64 CPU and CPUs with
AVX-512F or POPCNT disabled. Separate runs exercise the hardened and portable
paths.
