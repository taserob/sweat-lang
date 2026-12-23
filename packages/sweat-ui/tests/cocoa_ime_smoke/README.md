# cocoa_ime_smoke — SWT-078 Cocoa IME host smoke test

Headless smoke test for `sweat_ui.cocoa_ime` (pure NSTextInputClient
translation: UTF-16 marked text across surrogate pairs, replacement-range
validation, candidate-rect flip to screen points, native-event sequencing,
focus/dispose lifecycle) and for the inert-by-default native bridge in
`sweat_ui.cocoa_ime_native`.

Run on the host (Linux x86_64 verified):

```bash
./build/sweat-stage2 run packages/sweat-ui/tests/cocoa_ime_smoke
# {"sweat":"1.1.7","ok":true,"failures":0,"native_available":false,"register":8,"cancel_code":1,"source":"injected-bridge-events","stale_cancel_rejected":true,"last_seq":21,"text":"okにほん汉字مرحبا!"}
```

Beyond the original surrogate-pair/replacement-range checks, the smoke
now commits multilingual sequences through the actual native-event
bridge (`apply_native_event`): Japanese preedit updates then
`insertText:`, a Chinese composition round-tripped through the event
codec and committed with an explicit spliced replacement range, a
grapheme-cluster cursor snap (`e` + U+0301) beside an emoji, and an
Arabic commit — followed by stale-sequence checks proving a replayed
cursor/cancel event cannot disturb a newer composition, and a fresh
`cancelComposition:` that discards it untouched. A mid-surrogate
UTF-16 selection is rejected with the preedit kept and its sequence
unconsumed. These are injected bridge events (`source` field): no
live keyboard, input-method session, or OS input state is involved,
and the native ObjC entry points are still only ever called with
`null_ptr()` (see below).

The native entry points are `unsafe` functions (raw AppKit pointers must
be live, correctly typed, and main-thread). This smoke only ever passes
`null_ptr()`, exercising the refuse-null paths, so its `unsafe` blocks
(src/main.swt) never dereference anything; `sweat.json` therefore sets
`"unsafe": "allow"` for this test package only.

Cross-compile the default and feature-enabled configurations:

```bash
./build/sweat-stage2 build packages/sweat-ui/tests/cocoa_ime_smoke \
  --target macos-aarch64 -o /tmp/cocoa_ime_smoke_mac_default
./build/sweat-stage2 build packages/sweat-ui/tests/cocoa_ime_smoke \
  --features cocoa-ime --target macos-aarch64 -o /tmp/cocoa_ime_smoke_mac
./build/sweat-stage2 build packages/sweat-ui/tests/cocoa_ime_smoke \
  --target aarch64-linux -o /tmp/cocoa_ime_smoke_a64
```

Both macOS configurations produce real Mach-O arm64 executables. The
feature build embeds the native bridge (e.g. `objc_getAssociatedObject`,
`valueWithPointer:`, `setMarkedText:selectedRange:replacementRange:` in
its strings). The macOS CI job runs both builds with `tests/test_ui_native_ci.py`,
which asserts `source == "injected-bridge-events"`,
`stale_cancel_rejected`, `last_seq == 21`, and the exact final
multilingual text. That still does not exercise a live Mac input
method: registration/polling are called only with a null view.

The native ObjC bridge (`cocoa_ime_register_native` and friends) is compiled
only with `--features cocoa-ime` on macOS and has not run against a live
input method; see the header of `../../src/cocoa_ime_native.swt` for the
exact limits. Unit coverage lives in the `test` blocks of
`../../src/cocoa_ime.swt` and `../../src/cocoa_ime_native.swt`
(`sweat test packages/sweat-ui`).
