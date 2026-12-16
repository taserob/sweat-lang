# Vulkan triangle

Build on x86-64 Linux with the system Vulkan loader and Wayland client
library. Run in a Wayland session with a Vulkan 1.3 driver.

```sh
./build/sweat-stage2 build examples/vk-triangle --release --link-c -o build/vk-triangle
build/vk-triangle --frames 3000 --target-fps 120
build/vk-triangle --seconds 20 --target-fps 240 --no-vsync --gpu-timing
```

`--target-fps` specifies a measurement budget and defaults to 60. The example
does not throttle rendering to this rate. Use `--validate` to request the
Khronos validation layer. A frame limit and a time limit can both be
specified. The loop stops at the first limit reached.

## Live shader editing

Use `--watch-shaders BUNDLE PUBLIC_HEX --min-revision N` for signed,
versioned development builds. Set the minimum from trusted launch
settings and advance it across restarts. Omitting the minimum enables
legacy v1 bundles, which permit replay. The renderer keeps drawing with
the last working pipeline if it rejects an update. See [signed shader reload](../../packages/shader-reload/README.md)
for a live edit, key generation and trust requirements.

## Reading the report

The first sample spans the start of the rendering loop through the first
successful present call. Subsequent samples measure the time between
successful returns from `queue.present`, including any intervening waits,
input handling and swapchain recreation. Out-of-date presentation attempts
do not count as presented frames. The final queue drain is excluded.
These host timings describe how fast the application submits frames.
Use `--gpu-timing` for a second report covering work on the Vulkan queue.

The report includes average FPS, frame-time mean, standard deviation
(`jitter_ms`), maximum, [percentile upper bounds](../../packages/frame-metrics/README.md)
and the number of samples that exceed the frame budget. A single long frame
counts once. Use at least 1,000 frames to distinguish p99.9 from the maximum.

`sweat_draw_allocations` counts Sweat heap allocations between the fence
wait and the return from each present call. It excludes startup, window
polling, shader reload, swapchain recreation, reporting and driver-internal allocations.
The example reuses two push constants and checks the slot fence before
resetting its command pool. A five-second fence timeout ends the loop
with an error, followed by the normal device drain.

## GPU timing

The optional report gives the mean, p95 and p99 upper bounds, maximum and
over-budget count in a separate histogram. Each slot owns two timestamp
queries. They bracket commands from the top to the bottom of the pipeline.
The interval can include synchronization stalls and overlap other work.
It excludes CPU command recording and display scanout. Neither report
measures input-to-display latency.

Each submitted command buffer contributes one GPU interval, even if
presentation subsequently reports an out-of-date swapchain. The example
reads the pair when it next waits on that slot's fence. It collects the
remaining slots at shutdown. With timing disabled the example creates no
query pools. A queue without timestamps produces a warning and host timing
only.

For custom rendering or compute, use one `std.vulkan.GpuFrame` per in-flight
submission. A frame owns its command pool, primary buffer and fence.

```sweat
var frame = device.create_gpu_frame(device.supports_timestamps())?
let cb = frame.begin()?
// Record draw or compute commands into cb. End any active rendering scope.
frame.submit(vk_null_handle(), 0u32, vk_null_handle())?
let finished = frame.wait(5000000000u64)?
if finished {
  match frame.take_elapsed_ns() {
    .some(ns) { println("GPU interval {ns} ns") }
    .none {}
  }
}
```

Only record through `cb` between `begin` and `submit`. Let the frame manage
the command buffer's lifetime, reset, recording boundaries and submission.
Keep resources referenced by commands alive until `wait` succeeds. A zero
timeout polls the fence. A timeout leaves the frame in flight and a later
wait can retry. Consume a completed interval before the next `begin`.
Dropping an in-flight frame waits for its submission.

`vk_elapsed_ns` subtracts the integer counters modulo the selected queue's
valid width and converts ticks with the device's nanoseconds per tick.
Keep each interval shorter than one counter cycle. Multiple wraps cannot
be recovered from a timestamp pair. See the Vulkan references for
[queue counter widths](https://docs.vulkan.org/refpages/latest/refpages/source/VkQueueFamilyProperties.html)
and [timestamp writes](https://docs.vulkan.org/refpages/latest/refpages/source/vkCmdWriteTimestamp.html).

## Tracking memory

`device.memory_stats()` returns a constant-time snapshot of allocations
managed by Sweat. `used_bytes` counts live memory requirements including
alignment imposed by the driver. `linear_bytes` and `optimal_bytes` split
that total between buffers and optimal-tiled images. `reserved_bytes`
includes free space retained for reuse. `mapped_bytes` counts host-mapped
blocks within that reservation. `peak_used_bytes` and `peak_reserved_bytes`
retain the high-water marks. The snapshot also counts allocations, blocks
and the dedicated subset of blocks.

Serialize snapshots with buffer and image creation and destruction on the
same device. The counters exclude swapchain images and driver-internal
allocations, so this push-constant-only triangle can report zero bytes.

## Verification

Run these checks from the repository root with a Wayland display available.

```sh
SWEAT_VK_WINDOW=1 python3 tests/test_frame_metrics.py
SWEAT_VK_WINDOW=1 python3 tests/test_vulkan.py
```

## Measuring overdraw

Set `--layers N` to record 1 through 256 overlapping triangles per frame.
Each draw gets its own rotation and push constants in a single rendering
pass. The default is one draw. The `submitted_draws` counter includes
submissions that require swapchain recreation before presentation.

```sh
for layers in 1 32 128; do
  for run in 1 2 3; do
    build/vk-triangle --no-vsync --gpu-timing --target-fps 240 --layers "$layers" --frames 1200
  done
done
make analytics
build/analytics examples/analytics/vulkan.json > build/vulkan.html
```

The [sample report](../analytics/vulkan.json) records three runs per setting
on an AMD Radeon 610M with RADV (Vulkan 1.4.363), using a headless Wayland
compositor at 1280 × 720. The table gives the median of the three run means.

| Draws per frame | Host interval (µs) | GPU time (µs) |
|---:|---:|---:|
| 1 | 61.435 | 53.037 |
| 32 | 242.758 | 235.732 |
| 128 | 841.593 | 834.930 |

All 10,800 host intervals and GPU samples fell within the 4,166,667 ns
budget, with zero Sweat heap allocations in the measured draw sections.
Host and GPU work overlap. Do not add the columns together. This test measures
submission and rendering of a simple scene. Display refresh, complex shaders,
simulation and asset streaming can limit performance in an application.
