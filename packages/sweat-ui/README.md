# Sweat UI

Zero-libc native UI library with a deterministic, unattended component gallery.
The default renderer is **CPU software**, not GPU acceleration. Native window
handles and loader probes do not prove a hardware backend exists.

Try [Sweat Studio](../../examples/ui-studio/README.md) for a command
palette, [shortcut recording and raised keycaps](SHORTCUTS.md),
animated switches, permission rows and timed confirmation. The
[settings example](../../examples/ui-settings/README.md) demonstrates
live text editing, [AT-SPI and Orca](ATSPI.md) and clipboard integration.

Use the [typed message runner](RUNNER.md) to connect a model to the
event loop or replay a headless script. [Event routing](ROUTER.md) covers
native and scripted `UiEvent`s, focus scopes, shortcuts and pointer
capture. [Semantic snapshots](SEMANTICS.md)
let tests inspect labels, focus, geometry and changes between frames.
[Bounded text editing](EDIT.md) (`sweat_ui.edit`, `edit_ime`, `edit_multi`)
provides single-line fields for settings screens, secret masking, IME
composition state and shared multi-line documents with per-view scroll.

## Run

From the repository root, with the bootstrapped self-hosted compiler:

```bash
./build/sweat-stage2 build packages/sweat-ui --no-cache -o build/sweat-ui-demo
./build/sweat-ui-demo
./build/sweat-ui-demo --png build/gallery.png --tree build/gallery.json
./build/sweat-ui-demo --self-test
python3 tests/test_sweat_ui.py --compiler ./build/sweat-stage2
```

Default execution opens an explicitly headless 640×400 surface, paints one
frame, prints JSON, and exits. `--desktop` opts into native window creation;
the demo still paints once and exits (it is not a persistent desktop app).
`--font /path/to/font.ttf` enables TrueType measurement and cached rasterization.
No font file is bundled; without one the renderer uses its bitmap fallback.

## Frame size and draw order

`app.set_frame_cache(true)` enables [incremental CPU rendering](CACHE.md).
The runner still resolves input and rebuilds the view each frame. The
settings example enables caching and accepts `--no-frame-cache` for comparison.

`UiApp.headless` and `UiApp.open` accept 1 through 8192 pixels on each
axis. Check `app.window.is_open()` after creation. Unsupported sizes
produce a closed window. `app.resize(width, height)` updates the rendering
size and marks the next frame dirty. It returns false for unsupported
dimensions and leaves the current size intact. `end_frame()` refuses to
present a frame whose dimensions or buffer capacity disagree with the
renderer. Check its return value before counting a frame as presented.

`scene.ordered_draws()` shares the scene's draw list without allocating
when layers are already ordered and unchanged. Reordered layers use a
stable merge sort, preserving insertion order across text, sprites and
quads at equal depth. The CPU renderer uses bulk fills for opaque
pixel-aligned rectangles and preserves fractional-edge coverage for
antialiased shapes.

Text wrapping and ellipsis measure each new grapheme against the current
line. TrueType rendering applies pair kerning between adjacent glyphs.
Wrapping treats LF, CR and CRLF as line breaks and preserves empty lines.

## Implemented APIs

| Module | Working facilities |
|---|---|
| `color` | RGBA colors, blending, dark/light theme tokens |
| `layout` | Row/column flex and grid layout, fixed/percent sizes, gaps, padding, absolute nodes, intrinsic sizing, shared clip/visible rects and display scale |
| `keyed`, `virtual`, `geometry` | Keyed reconciliation with retained per-key state, variable-height virtual rows with stable anchors and nested scrolling, layout-to-element publishing (see [LAYOUT.md](LAYOUT.md)) |
| `scene`, `gpu` | Rounded rectangles, borders, gradients, shadows, clipping, text and RGBA snapshots |
| `text` | Optional `std.font.Font` measurement; grapheme-safe width wrapping, explicit newlines, ellipsis and clipped multiline drawing |
| `element` | Unique nonzero keys, published clip and scale, validated tree publication, ordered actions, JSON, nested scrolling and overlay helpers |
| `input` | Clipped topmost hit testing, pointer capture/click matching, Tab/Shift-Tab focus, Enter activation, disabled/scoped regions, pending click/text/cancel queues |
| `router` | One ordered bounded `UiEvent` queue for native (`std.gui`) and scripted input: key repeat/modifiers, committed-text dedup, wheel/buttons/cancel, modal focus scopes with opener/fallback restore, shortcut precedence (see [ROUTER.md](ROUTER.md)) |
| `widgets` | Cards, buttons, badges, progress, toggles, grapheme-aware text editor and visible-row virtual lists |
| `edit`, `edit_ime`, `edit_multi` | Bounded single/multi-line editors: grapheme selection and word movement, one-step paste, bounded undo/clipboard, secret fields, IME composition with Wayland, Cocoa and Windows IMM32 adapters, shared versioned documents with independent per-view scroll (see [EDIT.md](EDIT.md)) |
| `anim` | Spring, easing tween, cubic-bezier inversion, ordered keyframes and keyed tween scheduler |
| `app` | Explicit headless/native surfaces, event pumping, frame lifecycle, PNG export |
| `desktop`, `desktop_input`, `desktop_buffer` | Real Linux Wayland CPU window over a `UiApp`: nonblocking event polling, dedicated reusable `wl_shm` buffers, keyboard text and pointer translation, configure/fullscreen/scale handling. See [DESKTOP.md](DESKTOP.md); `UiApp.open` itself stays headless on Linux |
| `native_window` | Borrow HWND, NSWindow or NSView handles and Wayland protocol IDs. See [NATIVE_WINDOW.md](NATIVE_WINDOW.md). |
| `file_dialog` | Open or save through the Linux desktop portal. See [FILE_DIALOG.md](FILE_DIALOG.md). |
| `components`, `harness` | Component gallery, deterministic scripts, PNG and semantic JSON export |

`Element.new(key, role, rect, style).text(label).on_click(action)` builds a
keyed element. `ElementTree.push` rejects duplicate/zero keys; `draw` collects
action tokens for the application's reducer in `tree.actions`. Bounds are
explicit; use the existing `LayoutTree` to compute them. `child_of` records
semantic parent metadata, not automatic recursive layout. Scroll helpers
clip painting/hit regions and translate row coordinates. Overlays paint last;
the gallery restricts modal focus and hit regions to the active dialog.

Input events survive `begin_frame` and are consumed at `end_frame`, so a
click delivered between frames reaches widgets exactly once. Call
`InputState.end_frame` when using `UiContext` without `UiApp`.

`AnimationScheduler.tick(dt)` reports whether another animation frame is
needed and `value(key)` returns the latest value. It is caller-driven: there
is no timer thread or promised fixed refresh rate. Spring and keyframe
sampling are separate APIs.

## Scripted input

Pass `--script path` to replay one command per line after the initial frame.
An additional final frame is painted automatically. Commands:

```text
click 100 86
frame
tab
enter
frame
text hello 世界
left
backspace
scroll 60
frame
```

Also supported: `move X Y`, `shift-tab`, `right`. Coordinates and scroll
deltas are signed integers; `text ` preserves the remainder of the line.
Blank lines are ignored. Unknown/malformed commands exit with status 2.
Editing commands target the gallery editor directly; they are not an OS
keyboard/IME simulation. PNG/JSON paths are explicit and never implicitly
created in the working directory.

## Boundaries

The default text engine wraps at grapheme boundaries. See [editing](EDIT.md)
for IME support and [layout](LAYOUT.md) for keyed flat-tree reconciliation,
grid sizing and variable-height virtual rows.
JSON is semantic test metadata, not an OS accessibility tree. The gallery
does not claim every widget in other UI frameworks. Hardware acceleration,
when explicitly enabled by a separately validated renderer backend, must be
checked through its actual capabilities; CPU snapshots alone do not prove it.

## Explicit Vulkan compute backend

The separately opt-in Linux Vulkan backend executes a real offscreen compute
shader and reads pixels back. It is **quad-only**, at most 4096×4096: rounded
rectangles, gradients, borders, shadows, scissors and painter ordering. Text
or sprites trigger explicit CPU fallback. There is no Vulkan window swapchain.

```bash
./build/sweat-stage2 build packages/sweat-ui --no-cache --features vulkan --link-c -o build/sweat-ui-vulkan
./build/sweat-ui-vulkan --vulkan-smoke
python3 tests/test_sweat_ui.py --compiler ./build/sweat-stage2 --vulkan
```

`GpuRenderer.render_scene_vulkan(scene, clear) io -> Bool` returns true only
after compute dispatch/readback succeeds; false uses the CPU renderer and
sets `backend_error`. `render_scene` and the gallery remain CPU paths.
The smoke test was executed on AMD Radeon 610M/RADV: `completed:true`,
`hardware_accelerated:true`, center blue channel `220`. This is not a promise
that another machine has Vulkan; the JSON reports the actual outcome.

## Linux EGL/GBM DMA-BUF backend

The `dmabuf` feature renders directly into GBM allocations through Mesa
EGL/GLES. The implementation, Wayland client, and smoke tests are all
written in Sweat. `--link-c` links the dynamic loader used by `std.ffi`;
there is no C/C++ shim or new shader source. The default build still needs
neither Mesa nor a dynamic interpreter.

```bash
./build/sweat-stage2 build packages/sweat-ui --features dmabuf --link-c --no-cache -o build/sweat-ui-dmabuf
./build/sweat-ui-dmabuf --dmabuf-smoke /dev/dri/renderD128
./build/sweat-ui-dmabuf --wayland-smoke "$XDG_RUNTIME_DIR/$WAYLAND_DISPLAY" /dev/dri/renderD128
```

Use the render node for the target GPU; `renderD128` is only the demo
default. Hardware drawing requires a GBM render node, `libgbm.so.1`,
`libEGL.so.1`, `libGLESv2.so.2`, and renderable EGL DMA-BUF import support.
The export smoke reads the actual linear DMA-BUF to check pixel color and
row order and checks that dropping the frame closes its FD. The Wayland
smoke submits a GPU-eligible frame, a text frame that requires CPU fallback,
and another GPU-eligible frame. Its JSON distinguishes `dmabuf:true` from
successful `wl_shm` presentation; passing a nonexistent render node exercises
the no-GPU fallback.

- `DmaBufRenderer.render` creates an opaque XRGB8888 frame with the
  consumer's requested modifier. It supports clipped, pixel-aligned solid
  rectangles in painter order. Rounded corners, gradients, text, sprites,
  and alpha are handled by the CPU renderer, not silently omitted.
- `DmaBufFrame` owns the per-plane FDs and describes the stride, offset,
  format, and modifier. A consumer must import or duplicate the FDs before
  dropping the frame. Each frame has a fresh allocation, and the renderer
  finishes GPU writes before export. Production frames use no CPU
  readback. Use the renderer on its opening thread without another current
  EGL context.
- `WaylandPresenter.present` negotiates advertised modifiers with
  `linux-dmabuf` v3 and falls back to CPU `wl_shm` if the pair or scene is
  unsupported. `present_cpu` does not require a GPU. This presenter owns
  a separate opaque xdg-toplevel and waits for frame callbacks; it is
  opt-in and does not replace the gallery's default window or input path.

DMA-BUF is Linux-specific. The CPU renderer remains the portable baseline.

### Direct KMS scanout and overlays

`sweat_ui.kms_present.AtomicKms` imports the same `DmaBufFrame` through DRM
PRIME. It takes an unused connector/CRTC, selects its preferred mode and
an eligible primary plane, and can place one opaque overlay on a compatible
plane. The KMS adapter is written in Sweat and loads `libdrm.so.2` at runtime.
It uses the plane's advertised formats/modifiers and checks each configuration
with `TEST_ONLY` before a blocking atomic commit. Old framebuffers are retained
until a successful replacement. `stop()` disables the output it enabled.

- Use `primary_modifiers()` or `overlay_modifiers()` with
  `DmaBufRenderer.render_scanout`. Set the primary frame to the mode size.
- `present_overlay` leaves the existing frame intact when an overlay cannot
  be used. Compose both layers into a single scene, use `render_cpu` to make
  an XRGB8888 dumb buffer if needed, and submit it with `present`. Passing
  `validate_only: true` to either presenter method does not change scanout.

```bash
./build/sweat-ui-dmabuf --kms-list /dev/dri/card0
./build/sweat-ui-dmabuf --kms-smoke /dev/dri/card0 "$CONNECTOR" "$CRTC" /dev/dri/renderD128
# On a dedicated display, actually commit frames and then disable the output:
./build/sweat-ui-dmabuf --kms-smoke /dev/dri/card0 "$CONNECTOR" "$CRTC" cpu --commit
```

Set `CONNECTOR` and `CRTC` to numeric IDs from `--kms-list`; the render node
must belong to the scanout GPU. The smoke's `overlay_plane` is zero if the
configuration needs composition. The program needs DRM master access on an
unused card/output: it neither acquires explicit mastership from another
process nor replaces a configured CRTC, including one used by a framebuffer
console. Use Wayland while a desktop compositor owns the card.
`--link-c` uses the system dynamic loader/libc for Vulkan driver loading, so
this optional build is **not zero-libc**. The default CPU build is zero-libc.
