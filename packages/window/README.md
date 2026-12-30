# `window` (`packages/window`)

Unified, 100% `@forbid(unsafe)`, zero-libc cross-platform application window, input state, fixed-timestep game loop, RGBA software surface handoff, and deterministic headless CI driver for Sweat.

## Modules

- `window.config`: `WindowConfig` and `WindowBackend` (`Auto | Wayland | Kms | Cocoa | Win32 | Headless`) with builder methods, dimension/Hz clamping, and target-aware backend resolution.
- `window.input`: Cross-platform `KeyCode`, `MouseButton`, `GamepadButton`, `GamepadAxis`, `Modifiers`, `WindowEvent`, radial & per-axis deadzone normalization, Linux `std.input` gamepad diff bridge, and zero-alloc `@realtime` `InputState` (`is_down`, `just_pressed`, `just_released`, mouse/scroll deltas).
- `window.timestep`: Spiral-of-death clamped `FixedTimestep` accumulator (exact rational nanosecond arithmetic — zero float drift at 60/120/240 Hz), interpolation `alpha in [0, 1)`, `FrameTimeTracker` / `FrameStats` (`fps`, `frame_ms`, `p99_frame_ms`), `FrameTick`, and `AppLoop`.
- `window.surface`: Safe RGBA8888 `RgbaSurface` framebuffer (pixels, clipped rects, lines, blits, PNG export via `std.image`, FNV-64 frame checksums), `SurfaceHandle` descriptor ready for native/Vulkan swapchain handoff, and Linux zero-copy bridges to `std.wayland.WlShmBuffer` and `std.kms.KmsScreen`.
- `window.app`: Unified `AppWindow` and 100% deterministic `HeadlessDriver` (scripted events, virtual clock, framebuffer capture) for running and testing interactive apps, games, and media tools in ~30 lines of Sweat. Call `win.close()` before dropping windows opened via `AppWindow.open(...)`; `AppWindow.headless(...)` holds no native OS resources and requires no `close()`.

## Quick Example (~30 Lines)

```sweat
use std.rt (f64_to_int, to_i32)
use window (AppWindow, KeyCode, WindowBackend, WindowConfig)

fn run_game() -> U64 {
  let cfg = WindowConfig.new("Sweat App", 640u32, 360u32)
    .with_fixed_hz(60u32)
    .with_max_frame_dt_ms(50.0)
    .with_backend(WindowBackend.Headless)
  var win = AppWindow.headless(cfg)
  var player_x = 32.0
  var prev_x = 32.0
  while win.is_open() {
    let tick = win.begin_frame_dt_ms(16.6667)
    for _ in 0u32..tick.steps {
      prev_x = player_x
      if win.input.is_down(KeyCode.D) { player_x += 120.0 * tick.fixed_dt }
    }
    let render_x = prev_x + (player_x - prev_x) * tick.alpha
    win.surface.clear(16u8, 20u8, 28u8, 255u8)
    win.surface.fill_rect(to_i32(f64_to_int(render_x)), 160i32, 24i32, 24i32, 80u8, 220u8, 160u8, 255u8)
    let _ = win.present_headless()
    if tick.frame_index >= 60u64 { win.request_close() }
  }
  win.stats().step_count
}
```

## Verification

```sh
./build/sweat-stage2 check packages/window
./build/sweat-stage2 lint packages/window --deny-warnings
./build/sweat-stage2 safety-audit packages/window --strict
./build/sweat-stage2 test packages/window --check-leaks --report-allocs
```
