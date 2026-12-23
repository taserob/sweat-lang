# native_window_smoke — SWT-099 borrowed native window handles

Headless smoke test for `sweat_ui.native_window`
(`../../src/native_window.swt`, see `../../NATIVE_WINDOW.md`):
platform-tagged, non-owning borrows of `Win32Window.native_hwnd()`,
`CocoaWindow.native_nswindow()`/`native_nsview()`, and Linux
`DesktopWindow` protocol identity.

Run on the host (Linux x86_64 verified, also the CI shape):

```bash
./build/sweat-stage2 run packages/sweat-ui/tests/native_window_smoke
# {"sweat":"1.1.7","ok":true,"failures":0,"host_kind":0,"platform_err":0,"platform_err2":0,"platform_real":false}
```

On Linux that is: pure tag/rejection/revocation checks pass, and
`DesktopWindow.open_env()` fails cleanly with no compositor
(`platform_err:0` = desktop unavailable — the expected headless-CI
outcome, reported, not claimed as a live window). On a Linux desktop
host the same binary borrows the real Wayland window, checks the
Wayland tag with the three wire ids and a null raw pointer, closes, and
checks the closed rejection. On Windows/macOS it additionally borrows
fabricated owner structs (sentinel pointers, open flags flipped by
hand, never dereferenced and never closed through the OS) and reports
a real `Win32Window.open()` / `CocoaWindow.open()` attempt as
`platform_real`.

The raw-pointer entry points are `unsafe` functions; this smoke only
ever passes `null_ptr()` or its own heap sentinel (compared as an
integer, never dereferenced), so its `unsafe` blocks
(`src/main.swt`) cannot crash; `sweat.json` therefore sets
`"unsafe": "allow"` for this test package only.

Cross-compile for the other desktop targets (compile-only on Linux;
run the binaries on the matching desktop host for the live paths):

```bash
./build/sweat-stage2 build packages/sweat-ui/tests/native_window_smoke \
  --target macos-aarch64 -o /tmp/native_window_smoke_mac
./build/sweat-stage2 build packages/sweat-ui/tests/native_window_smoke \
  --target windows-x64 -o /tmp/native_window_smoke_win.exe
./build/sweat-stage2 build packages/sweat-ui/tests/native_window_smoke \
  --target aarch64-linux -o /tmp/native_window_smoke_a64
```

`tests/test_ui_native_window.py` at the repo root drives all of this:
host build + run with JSON assertions, the module's inline unit test
(`sweat test packages/sweat-ui --filter "borrowed handle"`), package
`check`, and the macOS/Windows/AArch64 cross-builds verified by binary
headers. Cross-builds off-target are compile-only evidence — the
macOS/Windows paths have not run on a real Mac/Windows desktop from
the Linux workspace that produced them.
