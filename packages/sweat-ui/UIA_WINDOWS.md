# Sweat UI native Windows UI Automation bridge (SWT-085)

Windows **UI Automation** provider registration for Sweat windows,
implemented in pure Sweat over dynamically loaded Win32/COM functions
(`ole32.dll`, `OleAut32.dll`, `UIAutomationCore.dll`). This document
describes the Windows half of
[PLATFORM_ACCESSIBILITY.md](PLATFORM_ACCESSIBILITY.md); the model-side
contract (validated publication, routing, focus fallback) is defined
there and not repeated here.

- `packages/sweat-ui/src/uia_native.swt` — the COM bridge:
  provider objects, vtables, events, action queue. The only module
  that touches COM.
- `packages/sweat-ui/src/platform_uia.swt` — `UiaAdapter`:
  `publish_access` over a validated `AccessSnapshot`, native
  register/update/dispose/drain delegation, WM_GETOBJECT routing.

## Enabling the bridge

**The bridge is opt-in twice, and off by default.**

1. Compile-time: the real implementation exists only when the target
   is `windows-x64` **and** the consumer is built with
   `--features uia-native`. In every other configuration
   (`@cfg(not(all(target_os = "windows", feature = "uia-native")))`)
   the same API returns `ERR_NATIVE_UNAVAILABLE` (8) and no COM code
   is present in the binary.
2. Run-time: even then, nothing registers until the app calls
   `register_native_hwnd(hwnd)` from its window thread after a
   successful `publish_access`, and routes `WM_GETOBJECT` from its
   own `WndProc` through `handle_getobject`.

Windows CI runs `tests/test_ui_uia_windows_smoke.py` through
`tests/test_ui_native_ci.py` with and without the feature. The featured
test creates a real HWND, sends `WM_GETOBJECT` and calls provider vtables
in process. Narrator and independent `IUIAutomation` clients still need
separate verification.

## App integration

```sweat
module uia_doc.main

use std.io (println)
use sweat_ui.platform_uia (UiaAdapter)
use sweat_ui.accessibility (AccessSnapshot)

fn main() io {
  var uia = UiaAdapter.new()
  var snap = AccessSnapshot.new(1u32, 1u64, 0u32)
  let err_pub = uia.publish_access(ref snap, 0.0, 0.0, 1.0)
  let err_zero = uia.register_native_hwnd(0u64)
  let err_reg = uia.register_native_hwnd(1234u64)
  println("publish={err_pub} zero_hwnd={err_zero} register={err_reg} available={uia.native_bridge_available()}")
}
```

`publish_access` returns `ERR_OK` (0), `ERR_INVALID_SNAPSHOT` (1),
`ERR_WRONG_WINDOW` (13) or a native update code once registered.
`register_native_hwnd` returns `ERR_INVALID_HWND` (10) for a zero
handle. In full: `ERR_INVALID_SNAPSHOT` (1, publish first),
`ERR_TOO_MANY_NODES` (11), `ERR_UNSUPPORTED` (7, COM already MTA or
wrong thread), `ERR_NATIVE_FAILED` (12), or
`ERR_NATIVE_UNAVAILABLE` (8) when the compile-time gates are off —
which is what the runnable example above prints on a Linux host.

WndProc (the app owns its window procedure; `std.win32`'s built-in
window does not offer a hook, so subclass or create the window
yourself — the smoke test shows a complete example):

```sweat
module uia_doc_wndproc.main

use std.io (println)
use sweat_ui.platform_uia (UiaAdapter)

fn wndproc(inout uia: UiaAdapter, msg: U32, wparam: U64, lparam: I64) -> I64 {
  let r = uia.handle_getobject(msg, wparam, lparam)
  if r.handled { return r.result }
  // Real apps fall through to DefWindowProcW(hwnd, msg, wparam, lparam) here.
  0i64
}

fn main() io {
  var uia = UiaAdapter.new()
  let res = wndproc(inout uia, 0x003du32, 0u64, -25i64)
  println("wm_getobject result={res}")
}
```

`handle_getobject` only handles `WM_GETOBJECT` with
`lParam == UiaRootObjectId (-25)` on a registered adapter whose
registered HWND matches and whose registering STA thread is calling;
everything else returns `handled=false` for `DefWindowProcW`, as
Microsoft prescribes. Keep the adapter alive for the window's lifetime, call
`dispose_native()` (or `dispose()`, which does it) before destroying
the window, and drain queued actions on the window thread:

```sweat
module uia_doc_drain.main

use std.io (println)
use sweat_ui.platform_uia (UiaAdapter)
use sweat_ui.accessibility (AccessSnapshot)

fn main() io {
  var uia = UiaAdapter.new()
  var snap = AccessSnapshot.new(1u32, 1u64, 0u32)
  let _pub = uia.publish_access(ref snap, 0.0, 0.0, 1.0)
  let _reg = uia.register_native_hwnd(1234u64)
  let msgs = uia.drain_native()
  println("queued={msgs.len()}")
}
```

`drain_native()` returns the queued `List[RoutedMessage]` in FIFO
order (bounded queue, capacity 64). Messages carry the generation
they were queued under; drop stale-generation messages after a
republish instead of applying them to the new tree.

Republishing while registered (`publish_access` or `publish`)
rebuilds the native tree first and only commits the model
providers if the native update succeeded. `update_native()` forces
a rebuild from the current providers.

## What a registered tree looks like

For every visible node of the validated `AccessSnapshot` (hidden
nodes and their subtrees are excluded; children of hidden nodes are
reparented to the nearest visible ancestor; the first top-level
visible node is the fragment root and adopts any other top-level
nodes), one COM object implements:

| Interface | IID (short) | Slots provided |
|---|---|---|
| `IRawElementProviderSimple` | `D6DD68D1…` | ProviderOptions (`ServerSideProvider`=2), GetPatternProvider, GetPropertyValue, GetHostRawElementProvider (cached `UiaHostProviderFromHwnd` result) |
| `IRawElementProviderFragment` | `F7063DA8…` | Navigate (Parent/Next/PreviousSibling/First/LastChild), GetRuntimeId (`[owner_id, key, generation]` VT_I4 array), BoundingRectangle (UIA_RECT doubles), GetEmbeddedFragmentRoots (empty), SetFocus, FragmentRoot |
| `IRawElementProviderFragmentRoot` (root only) | `620CE2A5…` | ElementProviderFromPoint (deepest visible node containing the point, else root), GetFocus |
| `IInvokeProvider` | `54FCB24B…` | Invoke |
| `IToggleProvider` | `56D00BD0…` | Toggle, ToggleState (`CHK_FALSE→Off`, `CHK_TRUE→On`, mixed/none→Indeterminate) |
| `IValueProvider` | `C7935180…` | SetValue (BSTR), Value, IsReadOnly=false |
| `IRangeValueProvider` | `36DC7AEF…` | SetValue (double), Value, IsReadOnly (ProgressBar), Maximum, Minimum, LargeChange (`max((max−min)/10, step)`), SmallChange |
| `ISelectionItemProvider` | `2ACAD808…` | Select/AddToSelection/RemoveFromSelection, IsSelected, SelectionContainer (parent provider) |
| `IExpandCollapseProvider` | `D847D3A5…` | Expand, Collapse, ExpandCollapseState (`Expanded/Collapsed`, `LeafNode` without children) |
| `IScrollProvider` | `B38B8077…` | Scroll, SetScrollPercent, percents (range-derived or −1 when not scrollable), view sizes (100 when scrollable), scrollable flags |
| `IScrollItemProvider` | `2360C714…` | ScrollIntoView (children of `scroll` nodes) |
| `ISelectionProvider` | `FB8B03AF…` | GetSelection (VT_UNKNOWN array of selected children), CanSelectMultiple=false, IsSelectionRequired=false |

Pattern exposure follows `platform_uia` bits: Invoke (button/link/
menuitem/tab), Toggle (checkbox/switch/radio), Value (textbox/slider),
RangeValue (slider/progress), Scroll (`scroll` role), SelectionItem
(tab/listitem/menuitem), ExpandCollapse (expanded nodes and
dialog/group/menuitem/tab/listitem containers with children),
ScrollItem (children of `scroll`), Selection (`list`/`tab` containers).
There is **no** Window, Text, Grid/Table, Dock, Transform, ItemContainer
or LegacyIAccessible pattern yet.

Property reads (`GetPropertyValue`) answer from values frozen in the
provider object at build time: RuntimeId (30000), BoundingRectangle
(30001, VT_R8 array), ProcessId (30002), ControlType (30003),
LocalizedControlType (30004, raw role for `Custom`), Name (30005),
AcceleratorKey/AccessKey (30006/30007, empty), HasKeyboardFocus
(30008), IsKeyboardFocusable (30009), IsEnabled (30010), AutomationId
(30011, `"sweat-ui-{key}"`), ClassName (30012, `"SweatElement"`),
HelpText (30013, AccessSnapshot description), ClickablePoint (30014),
Culture (30015, 0), IsControlElement (30016), IsContentElement
(30017), IsPassword (30019, secret), NativeWindowHandle (30020, root
only, low 32 bits), IsOffscreen (30022, false), FrameworkId (30024,
`"SweatUI"`), IsRequiredForForm (30025), ItemStatus (30026, empty),
LiveSetting (30135, from AccessSnapshot `live`), Value.Value (30045),
Value.IsReadOnly (30046, false), RangeValue.* (30047–30052),
SelectionItem.IsSelected (30079), SelectionItem.SelectionContainer
(30080), Toggle.ToggleState (30086). Unknown property IDs return
`VT_EMPTY` with `S_OK`, per UIA convention.

## Actions routed back to the app

Pattern callbacks never call app code. They enqueue a typed
`RoutedMessage` (bounded FIFO, capacity 64, overflow drops newest
and is counted internally) for `drain_native()`:

| kind | value | from |
|---:|---|---|
| 1 `ROUTE_INVOKE` | `""` | Invoke, and (model-side) `UiaAdapter.invoke` |
| 2 `ROUTE_FOCUS` | `""` | Fragment `SetFocus` (focusable only) |
| 3 `ROUTE_TOGGLE` | `""` | Toggle |
| 4 `ROUTE_SET_VALUE` | new text; for RangeValue the requested number formatted as text | Value.SetValue, RangeValue.SetValue |
| 6 `ROUTE_UIA_SELECT` | `"select"` / `"add"` / `"remove"` | SelectionItem |
| 7 `ROUTE_UIA_EXPAND` | `""` | ExpandCollapse.Expand (only when currently collapsed) |
| 8 `ROUTE_UIA_COLLAPSE` | `""` | ExpandCollapse.Collapse (only when currently expanded) |
| 9 `ROUTE_UIA_SCROLL` | `"{h},{v}"` ScrollAmounts, or `"percent:{h},{v}"` | Scroll / SetScrollPercent |
| 10 `ROUTE_UIA_SCROLL_INTO_VIEW` | `""` | ScrollItem.ScrollIntoView |

A callback queues only when the provider is current-generation,
enabled, registered and still the live entry for its key; otherwise
it returns `E_FAIL` and queues nothing. The app reducer owns the
state transition (including clamping — the same rule
`accessibility.resolve_request` applies); the next publish is how
the new state reaches clients.

## Updates and events

`uia_native_update` diffs old vs new visible trees by key:

- removed keys raise `StructureChanged/ChildRemoved` on the old
  parent with the removed runtime IDs, before the old objects are
  retired;
- retained keys whose Name (30005), HelpText (30013), Value.Value
  (30045), RangeValue.Value (30047), ToggleState (30086), IsEnabled
  (30010), HasKeyboardFocus (30008) or SelectionItem.IsSelected
  (30079) changed raise `AutomationPropertyChanged` with old/new
  VARIANTs;
- structural additions/removals raise `ChildrenInvalidated` on the
  new root plus `ChildAdded` on each new parent;
- a changed focused key calls `UiaRaiseAutomationEvent` with
  `UIA_AutomationFocusChangedEventId` (20005) on the new provider.

All raises are skipped unless `UiaClientsAreListening()` is true.
Rebuilding replaces every provider object (new runtime IDs carry the
new generation). Clients must drop superseded providers after
`ChildrenInvalidated`, as with any UIA tree rebuild.

## Cleanup

`dispose_native()` / `dispose()`:

1. `UiaReturnRawElementProvider(hwnd, 0, 0, NULL)` clears the UIA
   core's raised-event map for the window (Microsoft's prescribed
   call before/with window teardown);
2. every provider is marked retired and released once (the
   adapter's reference). Objects still referenced by the UIA core
   stay alive with their frozen property values until the core
   releases them; their BSTRs are freed and the object memory is
   returned when the refcount reaches zero in `Release`;
3. the cached host provider (`UiaHostProviderFromHwnd`) is released;
4. queued-but-undrained messages are discarded (drain first);
5. `CoUninitialize` balances the `CoInitializeEx` done at register
   (only if this bridge initialized it; `S_FALSE` counts as
   initialized, `RPC_E_CHANGED_MODE` fails registration with
   `ERR_UNSUPPORTED` and is not balanced).

The 16 KiB owner block (including vtables, GUIDs and the pending
queue) and DLL handles are
**intentionally retained for the process lifetime** and reused on
re-register. Freeing them while the UIA core can still call a
provider would leave dangling pointers.
`dispose_native()` is idempotent (second call returns 0) and the
adapter can be re-registered afterwards.

## Threading contract

Register, publish-while-registered, drain and dispose from the
window's STA thread, which must pump messages while registered
(`CoInitializeEx(COINIT_APARTMENTTHREADED)` outages are rejected).
The bridge records the registering thread id: `update_native` from
any other thread returns `ERR_UNSUPPORTED`, `dispose_native` is a
no-op returning 0 (registration stays intact — check
`native_bridge_available()`), `drain_native` returns an empty list,
and `handle_getobject` reports not-handled. COM callbacks may run
on that thread via marshaling; the pending queue and entry table
are not locked — do not publish from a second thread. Cross-thread
clients (Narrator) reach the provider only through normal COM
marshaling on the STA. A `WndProc` therefore needs the *adapter*
(or its host block, stashed with `SetWindowLongPtrW(GWLP_USERDATA)`
before registration — see the smoke test — valid only while that
registration is the live one).

## Pointer ownership

`UiaNativeHost.block` is **private**: a host can only come from
`UiaNativeHost.new()` (unallocated), the unsafe
`uia_native_new_host()`, an adapter's `prepare_native()`, or the
unsafe `uia_native_host_from_block()` attestation (for a block
token you stored yourself, e.g. in `GWLP_USERDATA`). Direct
construction, struct-update (`..host, block: …`), field reads/
writes, and assigning/reading `UiaAdapter.native` (also private)
are compile errors — `tests/test_ui_uia_native.py` asserts each
rejection. `native_root_ptr()` and `release_native_ptr()` are
**unsafe** functions: the first hands out a raw COM address, the
second dereferences an arbitrary caller-supplied pointer through
its vtable. `native_root_ptr()` returns an **owned** reference
(it AddRefs): balance it with `release_native_ptr()` exactly
once (inside an `unsafe` block) and never retain the address
after releasing. Superseded-generation objects
keep answering frozen property/pattern reads while referenced, but
registry-resolving calls (Navigate, ElementProviderFromPoint,
GetFocus, FragmentRoot, SelectionContainer, GetSelection) return
no target for them, and their actions fail without queueing.

## Limitations (explicit)

1. **Native callbacks.** The Windows smoke exercises `RangeValue`
   with `double` arguments, along with separate tests for mixed
   Win64 arguments. Hit testing via `ElementProviderFromPoint` still
   needs verification from a screen reader.
2. **No `IUIAutomation` client check in the smoke.** The smoke
   proves registration (`WM_GETOBJECT` → `UiaReturnRawElementProvider`)
   and the provider vtable contract directly; it does not go through
   the client-side element cache, and Narrator speech is not claimed.
3. **STA only.** `RPC_E_CHANGED_MODE` (thread already MTA) fails
   registration with `ERR_UNSUPPORTED`.
4. **Bounds.** At most 256 visible elements per window and 64 queued
   messages; registration/update over those limits fails with
   `ERR_TOO_MANY_NODES` *before* touching the live tree.
5. **Approximations:** LargeChange formula above; Scroll percents
   are range-derived `0.0` with view size `100.0` when no real
   viewport geometry exists in the snapshot; `NativeWindowHandle`
   truncates the HWND to the VT_I4 the property declares; scroll
   actions carry amounts, not pixels — mapping them to app scroll
   state is the reducer's job.
6. **Missing patterns** listed above (notably Window and Text) and
   no `ISelectionProvider` on `group` containers.
7. **Rebuild-on-update:** every publish while registered replaces
   all provider objects. Correct per the generation contract, but
   chatty for high-frequency republishes; clients see
   `ChildrenInvalidated` each time structure changes.
8. **Retained blocks** (owner/vtables/GUIDs/DLL refs) leak by design
   once per registered window; provider BSTRs/objects do not.

## Verification

```bash
python3 tests/test_ui_uia_native.py --compiler build/sweat-stage2
python3 tests/test_ui_uia_windows_smoke.py --compiler build/sweat-stage2
python3 tests/test_ui_platform_a11y.py --compiler build/sweat-stage2   # regression
```

Run on this Linux x86_64 workspace (2026-12-22):

- `test_ui_uia_native.py`: native (debug + release) and
  `aarch64-linux` under QEMU consumers pass — AccessSnapshot
  publication/mapping (incl. `.alert`/`.status` → Text/50020),
  `route_access` accept/reject table, invalid/wrong-window atomic
  rejection, `uia_visible_nodes` filtering/reparenting/single-root,
  and Linux gating (`register_native_hwnd == 8` with and without
  `--features uia-native`), plus nine compile-rejection cases
  (unsafe APIs from safe code → E0801; forged host/adapter
  storage via constructor, struct-update, field read/write →
  E0401). `windows-x64` (plain and featured) and
  `macos-aarch64` cross-builds pass compile-only.
- `test_ui_uia_windows_smoke.py`: `windows-x64` featured and plain
  builds pass compile-only (PE verified); execution skipped on
  this non-Windows host and reported as such.
- `test_ui_platform_a11y.py`, `test_ui_accessibility.py`,
  `test_ui_semantics.py`: regression pass.
