# Windows IME binding (`sweat_ui.windows_ime`, `sweat_ui.windows_ime_native`)

SWT-078 completion for Windows: a real, optional native IME binding over
the `sweat_ui.edit_ime` composition state machine, in two layers.

## Layers

| Module | Host | Unsafe/FFI | Role |
|---|---|---|---|
| `windows_ime.swt` | every host | none | Lifecycle (begin → attach → focus → shutdown), window-token focus ownership, UTF-16LE codec (counted + NUL-terminated), candidate-rectangle geometry (physical px), CANDIDATEFORM/COMPOSITIONFORM shaping, composition/candidate mapping onto `edit_ime` |
| `windows_ime_native.swt` | Windows only, opt-in | IMM32 via `std.win32` dynamic loading | `WM_IME_*` message translation: start/composition/end composition, result-string commit, candidate-list reads, `ImmSetCandidateWindow` / `ImmSetCompositionWindow` |

## Native gating (off by default, three independent gates)

1. **Compile-time.** The real IMM32 bodies exist only under
   `@cfg(all(feature = "wime_native", target_os = "windows"))`. Every
   other build compiles stubs that return `WIME_ERR_NATIVE_UNAVAILABLE`
   and `handled = false`; no unsafe code is emitted by default.
2. **Runtime opt-in.** `WimeNative.load(opt_in)` requires
   `opt_in = true`; `false` returns `WIME_ERR_NATIVE_DISABLED` even in a
   feature build.
3. **Runtime availability.** `imm32.dll` and all six symbols
   (`ImmGetContext`, `ImmReleaseContext`, `ImmGetCompositionStringW`,
   `ImmGetCandidateListW`, `ImmSetCandidateWindow`,
   `ImmSetCompositionWindow`) must resolve; any miss frees the library
   and reports unavailable — never a partial binding.

`wime_native_compiled_in()` says whether the feature bodies are in the
binary at all; `WimeNative.is_bound()` says whether imm32 bound.
`WindowsIme.native_bound` mirrors the latter only when the host records
it via `set_native_bound`.

## Host contract

The host owns the window procedure and the monitors:

```sweat
module windows_ime_example.main

use sweat_ui.edit (document_empty, limits_multi, new_view, new_composition, ImeRect)
use sweat_ui.windows_ime (WindowsIme, WIME_OK, WIME_ERR_NATIVE_DISABLED, WIME_ERR_NATIVE_UNAVAILABLE,
  WIME_MSG_STARTCOMPOSITION, wime_utf8_to_utf16le)
use sweat_ui.windows_ime_native (WimeNative)

fn enc(s: String) -> Bytes {
  match wime_utf8_to_utf16le(s, false) {
    .some(b) { b }
    .none { panic("example string must encode") }
  }
}

fn main() io {
  var doc = document_empty(limits_multi())
  var view = new_view()
  assert doc.insert_text(inout view, "ab")
  var comp = new_composition()
  let hwnd = 4242u64
  var wime = WindowsIme.new()
  var nat = WimeNative.empty()
  assert wime.begin() == WIME_OK
  assert wime.attach_document(hwnd) == WIME_OK
  assert nat.load(false) == WIME_ERR_NATIVE_DISABLED
  assert !nat.is_bound()

  /* WM_SETFOCUS: caret logical (100,50,h20), origin (10,10), scale 2. */
  let caret = ImeRect(x: 100.0, y: 50.0, w: 0.0, h: 20.0)
  assert wime.focus_gained(hwnd, caret, 10.0, 10.0, 2.0) == WIME_OK
  assert wime.is_focused()
  /* Caret move / scroll / DPI change: refresh the caret rect (via
     set_caret_rect), then recompute it inside the monitor work area
     (the host queries MonitorFromWindow/GetMonitorInfoW itself). */
  assert wime.update_candidate_rect(hwnd, 0i32, 0i32, 800i32, 600i32) == WIME_OK
  assert wime.last_rect.left == 220i32 && wime.last_rect.top == 160i32

  /* Composition over counted UTF-16LE bytes, committed as one undo step. */
  assert wime.composition_begin(ref doc, ref view, inout comp) == WIME_OK
  let pre = enc("hi")
  assert wime.composition_update_bytes(inout comp, pre, 2usize, 2usize) == WIME_OK
  assert comp.preedit == "hi"
  assert wime.composition_commit(inout doc, inout view, inout comp) == WIME_OK
  assert doc.text() == "abhi" && !comp.active

  /* In WndProc, before DefWindowProcW: forward WM_IME_* messages. On a
     build without the native binding this is honestly unhandled; a
     bound Windows host handles WM_IME_STARTCOMPOSITION here. */
  let r = nat.handle_ime_message(inout wime, inout doc, inout view, inout comp, hwnd, WIME_MSG_STARTCOMPOSITION, 0u64, 0u64)
  if !r.handled { assert r.err == WIME_ERR_NATIVE_UNAVAILABLE }

  /* WM_KILLFOCUS */
  assert wime.focus_lost(inout comp, hwnd) == WIME_OK
  assert !wime.is_focused()
  assert wime.shutdown(inout comp) == WIME_OK
  print("WINDOWS_IME_EXAMPLE_OK handled={r.handled} doc={doc.text()}\n")
}
```

This example runs on any host: it drives the pure layer end to end and
forwards one message, and on a build without a bound native layer the
message is honestly unhandled (`handled == false`) — never a claimed
live IME session.

Message mapping: `WM_IME_STARTCOMPOSITION` → `composition_begin` (+ form
re-apply when a rect is stored); `WM_IME_COMPOSITION` with
`GCS_COMPSTR` → counted UTF-16LE read + `GCS_CURSORPOS` →
`composition_update_bytes` (selection start == end == cursor);
`GCS_RESULTSTR` → `commit_text_bytes`; no GCS bits → cancel;
`WM_IME_ENDCOMPOSITION` → cancel (no-op after a result commit, and
clears candidates); `WM_IME_NOTIFY` `IMN_OPENCANDIDATE` /
`IMN_CHANGECANDIDATE` → candidate-list read + `set_candidates`,
`IMN_CLOSECANDIDATE` → clear, `IMN_SETCANDIDATEPOS` /
`IMN_SETCOMPOSITIONWINDOW` → re-apply stored forms. Everything else
(including `WM_IME_SETCONTEXT`) is `handled = false`.

## Bounds and rejection semantics

- Composition payloads: at most 4096 UTF-16 units; odd byte counts,
  unpaired surrogates, and out-of-range/mid-surrogate selections are
  rejected with the previous preedit kept. Control code points are
  rejected by the same validator as `edit_ime`.
- Candidate lists: at most 64 entries, 1024 bytes each, validated
  all-or-nothing before the previous list is replaced.
- Candidate rects: independent edge rounding at the window DPI scale,
  below-caret placement with flip-above when the work area has no room
  below, clamped to the work area; degenerate work areas disable
  clamping rather than producing negatives.
- Commit: one undo step over the captured range; an empty preedit or a
  stale document version is `WIME_ERR_COMMIT_REJECTED` with the
  document untouched. Focus loss cancels (document, selection and
  version untouched).

## What is verified, and what is not claimed

- Verified on Linux hosts: the pure layer end-to-end (lifecycle, focus,
  UTF-16LE composition/candidate mapping, rect geometry, rejection
  paths) via the consumer probe in `tests/test_ui_windows_ime.py` and
  the in-module `test` blocks; the native gate's off-state assertions
  (compiled-out, disabled, unavailable, unhandled).
- Cross-compiled, not run: `windows-x64` both without the feature
  (stubs) and with `--features wime_native` (real IMM32 bodies), plus
  `macos-aarch64`. **No live Windows IME session has been driven**: the
  IMM32 FFI path's on-Windows behavior (message ordering, candidate
  window placement by the IME, cursor-position reporting) is unverified
  and must be exercised on a Windows machine before production use.
  That is precisely why it is feature- and opt-in-gated.
- Run on the Windows CI job (`tests/test_ui_native_ci.py`, which
  cross-builds with `--desktop-runtime` from Linux and executes on
  Windows): the `windows_ime_smoke` consumer from
  `tests/test_ui_windows_ime.py`, featured and plain. The featured
  binary must bind `imm32.dll` after opt-in and handle
  `WM_IME_STARTCOMPOSITION` / `WM_IME_ENDCOMPOSITION` / zero-flag
  `WM_IME_COMPOSITION` through `handle_ime_message`; the plain binary
  must report unavailable/unhandled. Both run the same injected
  sequences — Japanese updates, Chinese/Arabic commits, mid-surrogate
  and grapheme-snap checks, stale-version commit rejection, and
  wrong-window focus-loss cancellation (`source` field in the smoke
  report). This is still **not a live keyboard or IME session**: the
  smoke uses a fake window token and no window/IME context, so the
  imm32 string/candidate reads that need a real context
  (`GCS_COMPSTR`/`GCS_RESULTSTR` from a live composition) remain
  unverified on a real host; their counted UTF-16LE payload shape is
  what the smoke feeds to `composition_update_bytes` /
  `commit_text_bytes`.
- **TSF is not implemented.** A TSF sink needs live COM objects with
  vtables (`ITfTextEditSink`, `ITfKeyEventSink`, …), which this runtime
  cannot yet host safely. The mapping shapes here — counted composition
  string plus UTF-16 selection endpoints, candidate list anchored at a
  rectangle — deliberately match the TSF model
  (`ITfContextComposition`, `ITfCandidateListUIElementBehavior`), so a
  future TSF sink feeds the same `composition_update_units` /
  `commit_text_units` / `set_candidates` functions without changing the
  document layer. Until then, Windows hosts use the IMM32 WM_IME_*
  surface above.

## Tests

```bash
python3 tests/test_ui_windows_ime.py --compiler ./build/sweat-stage2
# Cross-build every --desktop-runtime smoke (incl. featured+plain
# windows-ime) on Linux; on a Windows host the same command (or
# --run-native DIR) also executes them natively:
python3 tests/test_ui_native_ci.py --compiler ./build/sweat-stage2 --out build/platform-tests
./build/sweat-stage2 test packages/sweat-ui   # in-module tests (package-wide)
```
