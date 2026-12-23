# Sweat UI macOS NSAccessibility native bridge (SWT-085, opt-in)

`packages/sweat-ui/src/ax_native.swt` (`sweat_ui.ax_native`) is an
**optional, explicit** native AppKit bridge that publishes a validated
`sweat_ui.accessibility.AccessSnapshot` as a real NSAccessibility tree
attached to an existing `NSView`, and routes VoiceOver/client actions
back into the app as typed `RoutedMessage`s. Everything snapshot-side
(pure mapping, filtering, routing, focus rules) lives in
`platform_ax.swt` / `platform_common.swt` / `accessibility.swt`; this
document covers only the native layer. The shared publication/routing
contract is in [PLATFORM_ACCESSIBILITY.md](PLATFORM_ACCESSIBILITY.md).
The pure `AxAdapter.register_native()` still returns
`ERR_NATIVE_UNAVAILABLE` by design (see “Safety model”).

## Verification

- The macOS ARM64 CI job runs the smoke consumer from
  `tests/test_ui_ax_native.py` against AppKit. On Linux the same test
  runs the pure adapter and checks the macOS binary format.
- The native test exercises,
  in-process: attach to a real `NSWindow` view, publish, read
  `accessibilityRole`/`accessibilityTitle` back through ObjC accessors,
  send real `accessibilityPerformPress` / `…Increment` / `…Decrement` /
  `setAccessibilityFocusedUIElement:` selectors (driving the dynamic
  class IMPs and the action queue), drain typed messages, republish
  with changed title/value, invalid-snapshot atomicity, and detach
  idempotence. It also retains elements across republish and detach
  and checks that neither can send actions to the queue.
- Nothing in this layer is enabled by default: see below.

## Safety model

- `sweat_ui.ax_native` is the only AX module with `unsafe` blocks / FFI
  (`std.cocoa` `c_call_*` intrinsics + `dlopen`/`dlsym` via `std.cocoa`).
  Its AppKit-touching functions carry the `io` effect and contain
  `unsafe { … }` blocks. Consumers whose `sweat.json` sets
  `"lints": {"unsafe": "forbid"}` **cannot import it** — that is
  intentional. Importing `sweat_ui.platform_ax` alone loads no native
  code and creates no ObjC objects.
- Attachment is explicit: `attach(host_view, width, height, origin_x,
  origin_y)` (or the `register_native(host_view, width, height)`
  shorthand, origin 0,0). Every failure is a typed code, never a trap:
  `8 ERR_NATIVE_UNAVAILABLE` (non-macOS host or missing runtime
  symbols), `20 AXERR_NOT_ATTACHED`, `21 AXERR_NATIVE_FAILED`,
  `22 AXERR_BAD_HOST` (null/non-positive or non-finite host geometry),
  `23 AXERR_ALREADY_ATTACHED`, `24 AXERR_NOT_MAIN_THREAD`.
  `attach`/`register_native` are `unsafe fn`: the caller guarantees
  `host_view` is a live `NSView` on the main thread (for example
  `CocoaWindow.native_nsview()`). A live non-view object is refused
  (`AXERR_BAD_HOST`) via a responds-to-`addSubview:` check before any
  message beyond `respondsToSelector:` is sent to it.
- Every ObjC send is guarded: null `RawPtr`/function-pointer checks,
  and `respondsToSelector:` before any optional selector. The two
  `std.cocoa` entry points that reference `dlopen`/`dlsym` externs
  (`CocoaApi.load`, `cocoa_sym`) are wrapped in `@cfg(target_os =
  "macos")` helpers, so non-macOS builds compile them out.
- Actions never execute app code from ObjC. IMPs only enqueue
  `(kind, key, generation, value)` into a heap state block;
  `drain_actions()` re-validates each entry through
  `AxAdapter.route_access` → `resolve_request` against the stored
  validated snapshot before a `RoutedMessage` is returned. No
  coordinates, closures, or raw pointers cross into app code.
- **Main thread enforced, not assumed.** Every AppKit-touching entry
  point and every state-touching IMP first checks
  `[NSThread isMainThread]` and fails closed off the main thread:
  `attach`/`publish_access_native`/`detach` return
  `AXERR_NOT_MAIN_THREAD` (24; `detach` leaves the tree attached so
  the caller can retry on the main thread), `drain_actions()` returns
  no messages, queries return `false`/`""`/`0`, and IMPs return
  `false`/nil. The action queue and heap state block have no locks,
  so main-thread entry is the synchronization contract. The three
  pure IMPs (`accessibilityPerformShowMenu`, `accessibilityIsIgnored`,
  `hitTest:`) touch no state and allocate nothing, so they are ungated.
- **No safe API dereferences a caller-provided raw pointer.** The
  `RawPtr`-taking entry points above are `unsafe fn`; `element_handle`
  is also `unsafe fn` (its handle is released by the next
  publish/detach — never dereference a stale one). The ObjC IMPs are
  module-private (AppKit dispatch is their only entry; a
  safe-language call with a forged `this` cannot reach them), and
  `AxNativeTree`/`AxNativeEntry` fields are module-private so safe
  code cannot forge a tree around arbitrary pointers. Safe APIs take
  keys (`U32`) and operate only on pointers this module allocated.
- **Registration is all-or-nothing and identity-verified.** An
  already-registered `SweatAXElement`/`SweatAXHostView` (same process,
  earlier attach) is reused only after every required selector is
  verified to resolve to this module's IMP
  (`class_getInstanceMethod` + `method_getImplementation`); a foreign
  IMP under our class name fails attach closed with
  `ERR_NATIVE_UNAVAILABLE` instead of being silently adopted. A fresh
  class whose method registration fails is never registered.
- **Stale objects are not referenced.** Factory results
  (`NSNumber`/`NSString`/…) handed to a retaining setter or an
  associated object are never released by this module: the
  autorelease pool owns the factory reference and the
  setter/association retains its own, so an explicit release here
  would dealloc the object underneath the association/setter at pool
  drain. Publish repoints (or clears, when the new snapshot has no
  focused exposed node) the container's focused-element association
  *before* releasing the previous tree's elements, and
  disconnects the retired elements from the queue even if AppKit retains
  them. `element_string_attr` accepts only known object getters and
  returns `""` for unsupported selectors or non-`NSString` results.

## Architecture

```
AccessSnapshot ──audit_access──▶ platform_ax trial (pure filter/map)
                                       │  exposed nodes only:
                                       │  hidden/modal excluded,
                                       │  secret values redacted
                                       ▼
              build NSAccessibilityElements beside the live tree
                                       │  swap container children
                                       ▼
   host NSView ──SweatAXHostView (transparent container subview)
                     └─ accessibilityChildren = [SweatAXElement …]
                            └─ accessibilityChildren = […]  (nested)

VoiceOver / AX client ──▶ IMPs on SweatAXElement ──▶ heap queue
                                       │
              drain_actions() ──▶ AxAdapter.route_access (resolve_request)
                                       ▼
                              RoutedMessage ──▶ app reducer
```

- Two dynamic ObjC classes are registered once per process with the
  runtime (`objc_allocateClassPair` + `class_addMethod` +
  `objc_registerClassPair`, the same mechanism `std.cocoa` uses for
  `SweatCocoaView`): `SweatAXElement` (subclass of
  `NSAccessibilityElement`) and `SweatAXHostView` (subclass of
  `NSView`). Existing registrations are reused (`objc_getClass`)
  only after IMP-identity verification (see Safety model); failed
  fresh registrations are disposed of unregistered (or leaked once
  if `objc_disposeClassPair` is unavailable) and never registered.
- **Why no Sweat module globals:** Mach-O/PE codegen does not support
  Sweat global `var` state (E1401). IMPs therefore resolve the runtime
  via `std.cocoa` on each entry and reach all per-tree state through
  ObjC associated objects on the element itself: `sweatAxState`
  (NSNumber encoding the heap state-block address), `sweatAxKey`,
  `sweatAxFocused`; on the container: `sweatAxChildren`,
  `sweatAxFocused`. IMPs load `CocoaApi` per call (dyld caches the
  libraries) — acceptable at assistive-action frequency, and the
  reason no hidden global registry is needed.
- The heap state block (20 KiB, allocated at attach, freed at detach)
  holds generation, active flag, a 64-entry ring queue (kind, key,
  generation, numeric bits, text ≤255 UTF-8 bytes per entry),
  head/tail and a dropped-count. A full queue drops the action and
  returns `false` from the IMP (counted in `dropped_count()`).

### Attachment

`attach` adds one `SweatAXHostView` subview filling the host bounds
(`NSViewWidthSizable|NSViewHeightSizable` autoresizing). The container
overrides `hitTest:` to return nil, so the AX overlay never intercepts
mouse events meant for the app’s own rendering. The host view is
**not owned** by the tree and is never released by it. `width`/`height`
are the host bounds in points; `origin_x`/`origin_y` are the window’s
screen origin in points (AppKit bottom-left), added to every element
frame because `NSAccessibility` frames are screen coordinates. Passing
`0,0` keeps navigation/actions working with an offset VoiceOver
highlight rectangle.

### Elements

Per exposed node, one `SweatAXElement` (`alloc` +
`initWithParent:container`, falling back to `init` +
`setAccessibilityParent:`), with guarded setters:

| AX property | Source (AxElement) |
|---|---|
| `setAccessibilityRole:` | `ax_role` (incl. `.alert`/`.status` → `AXStaticTextRole`) |
| `setAccessibilityTitle:` | effective accessible name (fallback label) |
| `setAccessibilityDescription:` | description, when non-empty |
| `accessibilityValue` (IMP getter) | retained snapshot text (NSString), numeric value (NSNumber double), or checked state (NSNumber int: false 0 / true 1 / mixed 2) |
| `setAccessibilityEnabled:` | `!disabled` |
| `setAccessibilitySelected:` | when `selected` |
| `setAccessibilityMinValue:` / `…MaxValue:` | range bounds (NSNumber double), when `has_range` |
| `setAccessibilityFrame:` | origin + flipped frame (`platform_common.ax_frame`) |
| `setAccessibilityChildren:` | child elements in snapshot order |
| `accessibilityFocused` (IMP getter) | associated bool from the snapshot’s focused node |

Publication stores the value directly so only client setters enqueue edits.
Role/title are the load-bearing setters; the rest are best-effort and
recorded in the diagnostics bitmask (`AXDIAG_*`) when the selector
responds. `ax_try_set_rect` passes the frame as four F64 scalars:
on AArch64 (the only macOS target Sweat supports) `NSRect` is a
homogeneous floating-point aggregate passed in FP registers, which is
how the generic `c_call_*` scalar marshalling lays them out after
self/selector in x0/x1. This is an AArch64-Darwin assumption and is
called out as a limitation below.

### Publication, updates, cleanup

`publish_access_native(snap, width, height)` is atomic from the app’s
point of view:

1. `audit_access` must pass, and a pure `AxAdapter` trial publish must
   succeed — otherwise `ERR_INVALID_SNAPSHOT` and **no ObjC object is
   created from the snapshot** (the live tree and generations are
   untouched).
2. New elements are built beside the live tree inside an
   `NSAutoreleasePool`. Any allocation failure releases the partial
   build (arrays first, then elements) and returns
   `AXERR_NATIVE_FAILED`, leaving the live tree untouched.
3. Commit: the container’s `sweatAxChildren` association is repointed
   at the new top-level array (releasing the old array) and its
   `sweatAxFocused` association is repointed at the new focused
   element (or cleared when the new snapshot has no focused exposed
   node), *then* the tree’s own references to old entries are released
   (deallocating them),
   the pure adapter + stored snapshot are replaced, and the state
   block generation is bumped. Top-level means parent 0 **or** a
   parent excluded from the exposed tree (e.g. above a modal dialog).
4. Focus association is updated and notifications are posted
   best-effort (guarded, see Limitations). Announcements are computed
   by diffing against the previous snapshot
   (`announcements_between`); the first publish does not announce.

Republishing is the update/removal mechanism: nodes absent from the
new snapshot simply have no new element. There is **no single-key
native retire** — `AxAdapter.retire()` on the tree’s pure adapter
tombstones routing only; call `publish_access_native` to remove
native elements. `detach()` (alias `dispose()`) is idempotent: it
deactivates the queue, clears the container associations, releases
every element once, removes the container from its superview, releases
the container, frees the state block, and disposes the pure adapter.
It returns the number of live entries removed (0 on a second call).
The host view is never released.

Memory ownership follows manual-reference-counting rules throughout:
factory results (`stringWithUTF8String:`, dictionary literals,
`NSNumber` factories) are autoreleased into the per-publish pool and
retained by their setters/associations — and are **never released**
by this module, because the pool owns the factory reference: an
explicit release would drop the object to a dangling association or
setter-held pointer when the pool drains. `alloc`/`init` results are
owned by the tree and released exactly once (init failure is treated
as already-consumed, never double-released). Two encoding strings per
method registration are intentionally leaked once per process (the
runtime may retain the type-encoding pointer).

### Actions

IMPs registered on `SweatAXElement` (all return `false` when the
element is not in the live tree, the call is off the main thread, the
queue is full, or the payload is unsupported; `setAccessibilityFocusedUIElement:`
additionally validates that the element carries this bridge's
state/key associations before advertising it as focused):

| Selector | Queue | Drain translates to |
|---|---|---|
| `accessibilityPerformPress` | PRESS | toggle for switch/checkbox, else invoke (`AK_INVOKE`) |
| `accessibilityPerformIncrement` | INCREMENT | `set_number(value + step)` |
| `accessibilityPerformDecrement` | DECREMENT | `set_number(value − step)` |
| `accessibilitySetValue:` / `setAccessibilityValue:` | SET_VALUE | NSNumber → clamped `set_number`; NSString → `set_text` (≤255 bytes) |
| `setAccessibilityFocused:` / container `setAccessibilityFocusedUIElement:` (+ `accessibilitySetFocusedUIElement:` alias) | FOCUS | `focus` (after full validation) |
| `accessibilityPerformShowMenu` | — | always `false` (unsupported) |

`drain_actions()` returns only accepted `RoutedMessage`s (kinds as in
`platform_common`: invoke 1, focus 2, toggle 3, set-value 4;
set-checked is reported as toggle kind with value `"true"`/`"false"`,
numeric set-values as formatted text). Stale-generation entries (a
republish intervened) are dropped by the adapter’s generation gate.
Programmatic equivalents for tests/hosts: `debug_perform_press(k)`,
`debug_perform_increment(k)`, `debug_perform_decrement(k)`,
`debug_set_focused_element(k)` send the real selectors to a live
element (main thread only, `respondsToSelector:`-guarded);
`element_string_attr(k, selector)` reads an `NSString` accessor back
(unimplemented selectors and non-string results fail closed to `""`);
`element_handle(k)` is `unsafe` and exposes the tree-owned opaque
handle (released by the next publish/detach — do not cache it across
either);
`diagnostics_json()` reports attached/entries/`AXDIAG_*` bits/
released/pending/dropped/generations.

## Usage

The recipe below is a complete program. It is host-gated with
`@cfg`: non-macOS builds select the small `main` that demonstrates
the graceful refusal (`attach` returns `ERR_NATIVE_UNAVAILABLE`),
while macOS builds select the full `CocoaWindow` publish/drain/detach
flow. `tests/check_doc_examples.py` builds and runs the non-macOS
branch; the macOS branch cross-builds for `macos-aarch64`
(compile-only, verified by building this fence verbatim). Note the
`unsafe { … }` around
`attach` — that call is an `unsafe fn` (see “Safety model”).

```sweat
module ax_native_recipe.main

use std.cocoa (CocoaWindow)
use std.io (println)
use std.rt (ptr_from_int)
use sweat_ui.color (Color)
use sweat_ui.element (Element, ElementStyle, ElementTree)
use sweat_ui.layout (Rect)
use sweat_ui.accessibility (AccessMeta, snapshot_access)
use sweat_ui.platform_common (ERR_OK)
use sweat_ui.ax_native (AxNativeTree)

fn sty() -> ElementStyle {
  ElementStyle.new(Color.transparent(), Color.rgb(255u8, 255u8, 255u8))
}

fn el(key: U32, role: String, label: String, y: F64) -> Element {
  Element.new(key, role, Rect.new(10.0, y, 200.0, 30.0), sty()).text(label)
}

fn settings_tree() -> ElementTree {
  var tree = ElementTree.new()
  assert tree.push(el(10u32, "group", "Settings", 0.0))
  var sw = el(11u32, "switch", "Wi-Fi", 10.0).on_click(7u32).child_of(10u32)
  sw.focusable = true
  assert tree.push(sw)
  assert tree.push(el(15u32, "button", "Save", 50.0).on_click(1u32).child_of(10u32))
  tree
}

fn settings_metas() -> List[AccessMeta] {
  var metas: List[AccessMeta] = List.empty()
  metas.push(AccessMeta.new(11u32).with_checked(true))
  metas
}

@cfg(not(target_os = "macos"))
fn main() io {
  var ax = AxNativeTree.new()
  let z = unsafe { ptr_from_int(0usize) }
  let err = unsafe { ax.attach(z, 800.0, 600.0, 0.0, 0.0) }
  println("native AX unavailable on this host (attach err={err})")
}

@cfg(target_os = "macos")
fn main() io {
  var win = CocoaWindow.open("Settings", 800i32, 600i32)
  var ax = AxNativeTree.new()
  let err = unsafe { ax.attach(win.native_nsview(), 800.0, 600.0, 0.0, 0.0) }
  if err != ERR_OK {
    println("attach failed err={err}")
    win.close()
    return
  }
  let tree = settings_tree()
  let metas = settings_metas()
  let snap = snapshot_access(ref tree, metas, 11u32, 3u32, 1u64, 0u32)
  let pub_err = ax.publish_access_native(ref snap, 800.0, 600.0)
  if pub_err == ERR_OK {
    let msgs = ax.drain_actions()
    println("published settings tree; actions drained={msgs.len()}")
  } else {
    println("publish failed err={pub_err}")
  }
  let removed = ax.detach()
  println("detached {removed} elements")
  win.close()
}
```

Publish on the main thread, from the same place you publish the pure
snapshot to `AxAdapter` (the native tree owns its own pure mirror;
prefer the native tree as the single publisher when attached).
Off-main-thread calls fail closed with `AXERR_NOT_MAIN_THREAD`
(24) / empty results instead of touching AppKit.

## Build requirements

- `macos-aarch64`: builds with no extra flags (the real target).
- `windows-x64`: cross-builds; `attach` returns
  `ERR_NATIVE_UNAVAILABLE` at runtime. (The Windows native bridge is
  the separate UIA work, not this module.)
- Linux x86-64 and AArch64: the full consumer links without `--link-c`.
  It exercises snapshot routing, redaction, disposal and refusal of
  native attachment. The Cocoa loader is compiled only on macOS.

## Verification (this workspace, Linux x86_64, 2026-12-22)

```
python3 tests/test_ui_ax_native.py --compiler build/sweat-stage2
  native full consumer passed
  release full consumer passed
  AArch64 pure consumer passed under QEMU (platform_ax only)
  AArch64 full consumer passed under QEMU
  macos-aarch64 / windows-x64 full cross-builds passed (compile-only)
  macos-aarch64 smoke cross-build passed (compile-only)
  SKIP macOS host smoke — not on Darwin (not claimed)
python3 tests/test_ui_platform_a11y.py   (legacy UIA/AX model regression)
python3 tests/test_ui_accessibility.py   (SWT-082/083 regression)
python3 tests/test_ui_semantics.py       (snapshot regression)
python3 tests/check_doc_examples.py --compiler build/sweat-stage2
  The Usage example exercises the attach refusal on Linux (err=8).
```

On macOS the same test additionally builds and **runs** the smoke
consumer against a live `NSWindow` and asserts role/title readback,
press/toggle/increment/decrement/focus drains, republish update,
invalid-snapshot atomicity, diagnostics bits and detach.

## Limitations and unverified assumptions (explicit)

1. **VoiceOver.** The native smoke covers in-process ObjC round-trips.
   The settings flow with VoiceOver still needs a live user session.
2. **Selector spellings.** Core setters (`…Role:`, `…Title:`,
   `…Value:`, `…Enabled:`, `…Frame:`, `…Children:`, `initWithParent:`)
   are the documented `NSAccessibilityElement` properties and are
   used directly (still null/responds-guarded). Best-effort/guarded
   extras may be absent on some OS versions and degrade silently
   (visible in `AXDIAG_*`): `setAccessibilityDescription:`,
   `setAccessibilitySelected:`, `setAccessibilityMinValue:`/
   `…MaxValue:`, `setAccessibilityFocused:`, and the focus-setting
   selectors on the container.
3. **Notifications are best-effort.** `NSAccessibility`
   `postNotification:object:userInfo:` is only sent when the class
   responds; the notification name literals
   (`AXFocusedUIElementChanged`, `AXAnnouncementRequested`) and the
   `AXAnnouncement` user-info key are **unverified string literals** —
   a wrong name is a silent no-op, never a crash. Range
   (`AXMinValue`/`AXMaxValue`) attribute exposure likewise depends on
   the guarded min/max setters; no `accessibilityAttributeValue:`
   override is installed (it would risk shadowing AppKit’s synthesized
   attribute bridge).
4. **Frames** are only as good as the caller-supplied window origin
   and height, and rely on the AArch64 HFA register passing described
   above. x86_64 macOS is not a Sweat target and is unsupported here.
5. **No single-key native retire** (republish to remove), **no
   `accessibilityPerformShowMenu`**, no custom-action rotor entries,
   no text-range/IME bridging, and `expanded` has no native setter
   (noted, not faked). Checked-state encoding (0/1/2) follows the
   long-standing AX convention but is unverified against VoiceOver.
6. Text set-values are capped at 255 UTF-8 bytes per action; longer
   values fail the IMP (`false`) rather than truncating.
7. Per-call `CocoaApi.load()` in IMPs trades a small amount of
   latency for correctness without globals; very chatty synthetic
   AX clients could feel it. Multiple trees/hosts per process are
   supported by design (per-element associated state) but only the
   single-tree smoke is exercised.
8. `PLATFORM_ACCESSIBILITY.md` still describes the pre-native state
   for both platforms; its macOS paragraphs are superseded by this
   file for the opt-in `ax_native` path and should be reconciled by
   whoever integrates the Windows bridge.
9. Main-thread enforcement is fail-closed for accessibility *queries*
   too: `accessibilityChildren` / `accessibilityFocusedUIElement` /
   `accessibilityRole` IMPs return nil when (unexpectedly) invoked
   off the main thread rather than reading associations racily.
   AppKit normally dispatches accessibility queries on the main
   thread; a client that queries off-thread gets an empty answer for
   that round-trip, never a crash. Registration likewise assumes a
   single-threaded first attach: a foreign class already registered
   under the `SweatAX*` names in the same process makes `attach`
   refuse with `ERR_NATIVE_UNAVAILABLE`.
