# Borrowed native window handles (`sweat_ui.native_window`)

Plugins frequently need to know *which* native window a host surface
is, without owning it. `sweat_ui.native_window` gives them a
platform-tagged, **borrowed** (non-owning) handle:
`NativeWindowHandle`. A handle is a tag plus an identity — a raw
native pointer on Windows/macOS, or Wayland wire object ids on Linux —
minted from the window struct that owns the native object. It never
retains, releases, destroys or closes anything.

```sweat
module plugin_host
use std.win32 (Win32Window)
use sweat_ui.native_window (NativeWindowHandle, NW_OK)

// Call on the creating thread. The plugin must finish using the
// borrowed HWND before returning.
fn with_window(ref win: Win32Window, plugin: fn(RawPtr) io -> Unit) unsafe io {
  let handle = NativeWindowHandle.from_win32(ref win)
  if handle.err == NW_OK {
    plugin(handle.hwnd())
  }
}
```

## Tags

| `kind` | Constant | Owner value | Identity | Raw pointer? |
|---|---|---|---|---|
| 1 | `NW_KIND_WINDOWS_HWND` | `std.win32.Win32Window` | HWND via `native_hwnd()` | yes |
| 2 | `NW_KIND_MACOS_NSWINDOW` | `std.cocoa.CocoaWindow` | `NSWindow*` via `native_nswindow()` | yes |
| 3 | `NW_KIND_MACOS_NSVIEW` | `std.cocoa.CocoaWindow` | `NSView*` via `native_nsview()` | yes |
| 4 | `NW_KIND_WAYLAND_PROTOCOL` | `sweat_ui.desktop.DesktopWindow` (+ `std.wayland` hosts via `borrow_wayland`) | `wl_surface`/`xdg_surface`/`xdg_toplevel` wire ids (`U32`) | **no — never** |

`kind_name()` returns `windows-hwnd`, `macos-nswindow`, `macos-nsview`,
`wayland-protocol`, or `none`.

## Adapters and revalidation

| API | Effect |
|---|---|
| `NativeWindowHandle.from_win32(ref win) unsafe` | Borrow `win.native_hwnd()` when `win` is open with a live HWND |
| `from_cocoa_window(ref win) unsafe` | Borrow `win.native_nswindow()` |
| `from_cocoa_view(ref win) unsafe` | Borrow `win.native_nsview()` (independent of the window borrow) |
| `from_desktop_window(ref win)` (safe) | Borrow the protocol window when `win.is_open()` and configured |
| `borrow_raw(kind, ptr) unsafe` | Low-level mint from a known-live pointer of a pointer kind |
| `borrow_wayland(surface, xdg, toplevel)` (safe) | Mint from wire ids on the caller's own `WlConnection` |
| `refresh_win32 / refresh_cocoa_window / refresh_cocoa_view / refresh_desktop_window` | Re-check a borrow against its owner; tombstone it (and return the reason) if the owner closed |
| `revoke()` | Tombstone a handle explicitly (idempotent) |
| `is_valid()`, `has_raw_pointer()`, `matches(other)` | Stored-state validity, pointer presence, same-identity check |

On a `target_os` other than the owner's, each adapter is a cfg stub
returning `NW_ERR_WRONG_PLATFORM`, so plugin code can call the
adapters unconditionally and branch on `err` — a stub never invents a
handle for a platform it is not running on.

## Rejection rules

Borrow-time precedence (pointer = native pointer, or surface wire id
for Wayland):

| Condition | `err` |
|---|---|
| Owner closed, pointer null | `NW_ERR_CLOSED` (2) |
| Owner reports open, pointer null (the `Win32Window.headless()` / `CocoaWindow.headless()` shape) | `NW_ERR_HEADLESS` (3) |
| Pointer present but owner reports closed | `NW_ERR_CLOSED` (2) |
| `borrow_raw` null pointer / Wayland surface id 0 | `NW_ERR_NULL` (1) |
| `borrow_raw` with `NW_KIND_NONE` or the Wayland kind | `NW_ERR_INVALID_KIND` (6) |
| Adapter for another `target_os` | `NW_ERR_WRONG_PLATFORM` (4) |
| `DesktopWindow` open but unconfigured | `NW_ERR_NOT_READY` (8) |
| Explicitly revoked / tombstoned handle | `NW_ERR_REVOKED` (7) |

A rejected borrow is a tombstone: `kind == NW_KIND_NONE`, null
pointer, unknown ids, `is_valid() == false`. Refreshing a tombstone
returns its stored reason and never resurrects it; borrow afresh from
the owner instead.

## Lifetime rules (the contract)

- **The owner outlives the borrow — or the borrow is dangling.**
  `Win32Window.close()`, `CocoaWindow.close()` and
  `DesktopWindow.close()` destroy the native objects. Every handle
  minted from them dies at that moment, but a raw pointer cannot
  detect its owner's death. Before using a raw pointer obtained from
  a handle, either guarantee the owner is still alive by your own
  bookkeeping, call the matching `refresh_*` against the owner
  struct, or `revoke()` the handle when the owner reports close.
  That unchecked gap is exactly why every raw-pointer accessor
  (`raw_ptr()`, `hwnd()`, `ns_window()`, `ns_view()`) is an
  `unsafe fn`: the caller asserts liveness, type and thread.
- **Non-owning, always.** Never destroy, release, close, free or
  retain the borrowed object through a handle. Cocoa objects are
  owned by the AppKit autorelease-pool/ownership rules of
  `std.cocoa`; HWNDs by the `Win32Window` and its thread; Wayland ids
  by the connection inside `DesktopWindow`.
- **Thread affinity follows the owner.** Cocoa handles are
  main-thread AppKit objects — dereference them only on the main
  thread. An HWND is affine to its creating thread; marshal work to
  that thread rather than calling through the handle cross-thread.
  Wayland ids belong to the single `DesktopWindow` connection and
  its dispatch loop.
- **Safe code can hold and inspect** a handle (tag, `err`, Wayland
  ids, validity). The pointer/id fields are private, so safe code
  cannot forge a borrow around an arbitrary integer; minting from a
  raw pointer requires `unsafe` (`borrow_raw` or the owner adapters).
- `matches()` compares two valid handles by tag + pointer (or tag +
  wire ids). Two tombstones never match.

## Wayland: ids are not pointers

On Linux the native identity is protocol state, not memory:
`wl_surface`, `xdg_surface` and `xdg_toplevel` are `U32` object ids
scoped to one `WlConnection`, allocated by
`sweat_ui.desktop.DesktopWindow` (`alloc_id()` → `wl_compositor_
create_surface` → `xdg_wm_base_get_xdg_surface` → `xdg_surface_
get_toplevel`). This module **never converts a wire id into a
`RawPtr`** (there is no `wl_surface*` in the zero-libc Wayland stack
to convert to), and raw accessors on a Wayland handle return null.

`from_desktop_window()` returns the wire ids of an open, configured
window. Hosts that drive `std.wayland` directly can pass these ids to
`borrow_wayland()`. A plugin must use the same connection owner for
every operation. Compare handles only within a connection because
two connections may assign identical ids to different windows.

## Testing

- Inline unit tests (pure tag/rejection/revocation logic) live at the
  end of `src/native_window.swt`:
  `sweat test packages/sweat-ui --filter "borrowed handle"`.
- Host smoke fixture `tests/native_window_smoke/` exercises the pure
  logic everywhere, fabricated-owner borrows on Windows/macOS (plus a
  real `open()` attempt reported honestly), and a real
  `DesktopWindow.open_env()` attempt on Linux (cleanly
  `unavailable` with no compositor, as in headless CI).
- `tests/test_ui_native_window.py` (repo root) builds and runs the
  smoke on the host and cross-builds it for `macos-aarch64` and
  `windows-x64` (compile-only off those hosts, verified by Mach-O/PE
  headers — never reported as run).
