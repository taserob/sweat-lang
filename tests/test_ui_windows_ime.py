#!/usr/bin/env python3
"""SWT-078 Windows IME binding tests.

Builds a consumer package against packages/sweat-ui and exercises the
Windows IME layer (windows_ime + windows_ime_native) on the host:
lifecycle stages, window-token focus ownership, UTF-16LE composition
updates and result commits over sweat_ui.edit documents, candidate
selection, candidate-rectangle geometry, and the native gate.

Honesty constraints asserted here: on a Linux host (and in any build
without `--features wime_native` on Windows) the native binding is
absent by construction -- wime_native_compiled_in() is false,
WimeNative.load(true) returns WIME_ERR_NATIVE_UNAVAILABLE (16),
load(false) returns WIME_ERR_NATIVE_DISABLED (10), and
handle_ime_message is unhandled. Windows targets are cross-build
(compile-only) checks: the default build must compile without the
feature, and the feature build must compile the real IMM32 FFI bodies.
No live Windows IME session, TSF sink, or candidate window is claimed.
The SMOKE consumer below is the tests/test_ui_native_ci.py native
consumer (featured + plain, --desktop-runtime): multilingual
injected bridge events through the actual WimeNative/WindowsIme
APIs, with mid-surrogate and grapheme-snap checks plus stale-version
and stale-cancellation rejection. It is likewise not a live session:
fake window token, no window/IME context, no OS input state touched.
Python standard library only.
"""

import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]

CONSUMER = r'''
module wime_probe.main

use sweat_ui.edit (document_empty, limits_multi, new_view, new_composition, ImeRect)
use sweat_ui.windows_ime (
  WindowsIme, WIME_OK, WIME_ERR_WRONG_WINDOW, WIME_ERR_NOT_FOCUSED, WIME_ERR_INVALID_UTF16,
  WIME_ERR_NO_COMPOSITION, WIME_ERR_NATIVE_DISABLED, WIME_ERR_NATIVE_UNAVAILABLE,
  wime_utf8_to_utf16le, wime_utf16le_counted_to_utf8, wime_candidate_form,
  WIME_MSG_STARTCOMPOSITION
)
use sweat_ui.windows_ime_native (WimeNative, wime_native_compiled_in)

fn enc(s: String) -> Bytes {
  match wime_utf8_to_utf16le(s, false) {
    .some(b) { b }
    .none { panic("probe string must encode") }
  }
}

fn main() io {
  var doc = document_empty(limits_multi())
  var view = new_view()
  assert doc.insert_text(inout view, "ab")
  var comp = new_composition()

  /* Lifecycle: illegal transitions rejected, generation ticks. */
  var w = WindowsIme.new()
  assert w.attach_document(4242u64) == 1u32
  assert w.begin() == WIME_OK && w.generation == 1u32 && w.stage_name() == "thread_ready"
  assert w.begin() == 2u32
  assert w.attach_document(0u64) == 11u32
  assert w.attach_document(4242u64) == WIME_OK && w.stage_name() == "document_ready"
  assert w.composition_begin(ref doc, ref view, inout comp) == WIME_ERR_NOT_FOCUSED

  /* Focus at 2x scale: caret logical (100,50,h20), origin (10,10). */
  let caret = ImeRect(x: 100.0, y: 50.0, w: 0.0, h: 20.0)
  assert w.focus_gained(9999u64, caret, 10.0, 10.0, 2.0) == WIME_ERR_WRONG_WINDOW
  assert w.focus_gained(4242u64, caret, 10.0, 10.0, 2.0) == WIME_OK && w.is_focused()
  assert w.update_candidate_rect(4242u64, 0, 0, 800, 600) == WIME_OK
  assert w.last_rect.left == 220i32 && w.last_rect.top == 160i32
  assert w.last_rect.width == 400i32 && w.last_rect.height == 56i32
  match w.candidate_form(0u32) {
    .some(f) {
      assert f.pos_x == 220i32 && f.pos_y == 160i32
      assert f.area_right == 620i32 && f.area_bottom == 216i32
      assert f.style == 66u32
    }
    .none { assert false }
  }

  /* Composition over UTF-16LE bytes: 3 Japanese units. */
  assert w.composition_begin(ref doc, ref view, inout comp) == WIME_OK
  let pre = enc("\u{306B}\u{307B}\u{3093}")
  assert pre.len() == 6usize
  match wime_utf16le_counted_to_utf8(pre) {
    .some(back) { assert back == "\u{306B}\u{307B}\u{3093}" }
    .none { assert false }
  }
  assert w.composition_update_bytes(inout comp, pre, 3usize, 3usize) == WIME_OK
  assert comp.preedit == "\u{306B}\u{307B}\u{3093}" && comp.cursor == 9usize
  assert doc.text() == "ab"

  /* Rejected updates keep the live preedit. */
  var bad_bytes = Bytes.empty()
  bad_bytes.push(0u8)
  bad_bytes.push(216u8)
  assert w.composition_update_bytes(inout comp, bad_bytes, 1usize, 1usize) == WIME_ERR_INVALID_UTF16
  assert w.composition_update_bytes(inout comp, pre, 99usize, 99usize) == 7u32
  assert comp.preedit == "\u{306B}\u{307B}\u{3093}"

  /* Candidates: bounded set, selection, out-of-range rejected. */
  var cands: List[String] = List.empty()
  cands.push("\u{306B}\u{307B}")
  cands.push("\u{65E5}\u{672C}")
  assert w.set_candidates(inout comp, cands) == WIME_OK
  assert w.select_candidate(inout comp, 1usize) == WIME_OK && comp.candidate_index == 1usize
  assert w.select_candidate(inout comp, 2usize) == 9u32 && comp.candidate_index == 1usize

  /* Commit as one undo step; candidates clear. */
  assert w.composition_commit(inout doc, inout view, inout comp) == WIME_OK
  assert doc.text() == "ab\u{306B}\u{307B}\u{3093}" && !comp.active && w.candidate_count() == 0usize
  assert doc.undo(inout view) && doc.text() == "ab"
  assert w.composition_commit(inout doc, inout view, inout comp) == WIME_ERR_NO_COMPOSITION

  /* Focus loss mid-composition cancels; document intact. */
  assert w.composition_begin(ref doc, ref view, inout comp) == WIME_OK
  assert w.composition_update_bytes(inout comp, pre, 1usize, 1usize) == WIME_OK
  let version = doc.version()
  assert w.focus_lost(inout comp, 4242u64) == WIME_OK
  assert !comp.active && doc.text() == "ab" && doc.version() == version && !w.is_focused()

  /* Result-string commit with no live composition (GCS_RESULTSTR path). */
  assert w.focus_gained(4242u64, caret, 0.0, 0.0, 1.0) == WIME_OK
  let result = enc("\u{6587}\u{5B57}")
  assert w.commit_text_bytes(inout doc, inout view, inout comp, result) == WIME_OK
  assert doc.text() == "ab\u{6587}\u{5B57}"

  /* Shutdown is idempotent; a new epoch starts at generation 2. */
  assert w.shutdown(inout comp) == WIME_OK && w.shutdown(inout comp) == WIME_OK
  assert w.begin() == WIME_OK && w.generation == 2u32

  /* Native gate on this host build: absent, and honestly so. */
  let compiled = wime_native_compiled_in()
  var nat = WimeNative.empty()
  assert !nat.is_bound()
  assert nat.load(false) == WIME_ERR_NATIVE_DISABLED
  assert nat.load(true) == WIME_ERR_NATIVE_UNAVAILABLE
  assert !nat.is_bound()
  let res = nat.handle_ime_message(inout w, inout doc, inout view, inout comp, 4242u64, WIME_MSG_STARTCOMPOSITION, 0u64, 0u64)
  assert !res.handled && res.err == WIME_ERR_NATIVE_UNAVAILABLE
  assert nat.shutdown() == WIME_OK

  let stage = w.stage_name().json_quote()
  print("{\"stage\":{stage},\"generation\":{w.generation},\"compiled_in\":{compiled},\"load_disabled_err\":{WIME_ERR_NATIVE_DISABLED},\"load_unavail_err\":{WIME_ERR_NATIVE_UNAVAILABLE},\"native_err\":{res.err},\"handled\":{res.handled},\"rect_left\":220,\"doc\":\"done\"}")
}
'''


SMOKE = r'''
module windows_ime_smoke.main

use std.rt (exit)
use sweat_ui.edit (document_empty, limits_multi, new_view, new_composition, ImeRect)
use sweat_ui.windows_ime (
  WindowsIme, WIME_OK, WIME_ERR_WRONG_WINDOW, WIME_ERR_NOT_FOCUSED, WIME_ERR_INVALID_UTF16,
  WIME_ERR_INVALID_SELECTION, WIME_ERR_COMMIT_REJECTED, WIME_ERR_CANDIDATE_RANGE,
  WIME_ERR_NATIVE_DISABLED, WIME_ERR_NATIVE_UNAVAILABLE,
  wime_utf8_to_utf16le,
  WIME_MSG_STARTCOMPOSITION, WIME_MSG_ENDCOMPOSITION, WIME_MSG_COMPOSITION
)
use sweat_ui.windows_ime_native (WimeNative, wime_native_compiled_in)

/* SWT-078 native-CI smoke for the Windows IMM32 bridge. Drives the
 * actual bridge APIs (WimeNative.load / handle_ime_message and the
 * WindowsIme composition surface the IMM layer feeds) with counted
 * UTF-16LE payloads in exactly the shape ImmGetCompositionStringW
 * returns, through Japanese updates, a Chinese result-string commit,
 * Arabic commit, checks for mid-surrogate selections and
 * grapheme cursor snapping, a stale-version commit rejection, and
 * stale (wrong-window) focus-loss cancellation. These are injected
 * bridge events with a fake window token and no window/IME context:
 * no live keyboard, no real input-method session, and no global OS
 * input state is involved. On a bound featured build only the
 * START/ENDCOMPOSITION and zero-flag COMPOSITION messages are routed
 * through handle_ime_message (they never touch imm32 without a
 * stored candidate rect); COMPSTR/RESULTSTR reads need a real IME
 * context, so their byte payloads enter via commit_text_bytes /
 * composition_update_bytes, the same pure calls the native layer
 * makes after reading imm32. */
fn enc(s: String) -> Bytes {
  match wime_utf8_to_utf16le(s, false) {
    .some(b) { b }
    .none { panic("smoke string must encode") }
  }
}

fn main() io -> Unit {
  var failures = 0u32
  var doc = document_empty(limits_multi())
  var view = new_view()
  var other = new_view()
  if !doc.insert_text(inout view, "ab") { failures += 1u32 }
  var comp = new_composition()
  var w = WindowsIme.new()
  var nat = WimeNative.empty()
  let compiled = wime_native_compiled_in()

  if w.begin() != WIME_OK { failures += 1u32 }
  if w.attach_document(4242u64) != WIME_OK { failures += 1u32 }
  let caret = ImeRect(x: 100.0, y: 50.0, w: 0.0, h: 20.0)
  if w.focus_gained(9999u64, caret, 10.0, 10.0, 2.0) != WIME_ERR_WRONG_WINDOW { failures += 1u32 }
  if w.focus_gained(4242u64, caret, 10.0, 10.0, 2.0) != WIME_OK { failures += 1u32 }

  /* Before any opt-in load the bridge is unhandled on every build,
   * featured or not; load(false) is DISABLED even when compiled in. */
  let pre = nat.handle_ime_message(inout w, inout doc, inout view, inout comp, 4242u64, WIME_MSG_STARTCOMPOSITION, 0u64, 0u64)
  if pre.handled || pre.err != WIME_ERR_NATIVE_UNAVAILABLE { failures += 1u32 }
  let load_disabled = nat.load(false)
  if load_disabled != WIME_ERR_NATIVE_DISABLED { failures += 1u32 }
  let load_err = nat.load(true)
  let bound = nat.is_bound()
  if compiled {
    if load_err != WIME_OK || !bound { failures += 1u32 }
  } else {
    if load_err != WIME_ERR_NATIVE_UNAVAILABLE || bound { failures += 1u32 }
  }

  /* Begin through handle_ime_message when bound (no rect stored, so
   * no ImmSet* call happens); otherwise the pure begin the native
   * layer would call. Either way a composition must be live. */
  var start_handled = false
  var start_err = 0u32
  if bound {
    let r = nat.handle_ime_message(inout w, inout doc, inout view, inout comp, 4242u64, WIME_MSG_STARTCOMPOSITION, 0u64, 0u64)
    start_handled = r.handled
    start_err = r.err
    if !r.handled || r.err != WIME_OK { failures += 1u32 }
  } else {
    let r = nat.handle_ime_message(inout w, inout doc, inout view, inout comp, 4242u64, WIME_MSG_STARTCOMPOSITION, 0u64, 0u64)
    start_handled = r.handled
    start_err = r.err
    if r.handled || r.err != WIME_ERR_NATIVE_UNAVAILABLE { failures += 1u32 }
    if w.composition_begin(ref doc, ref view, inout comp) != WIME_OK { failures += 1u32 }
  }
  if !comp.active { failures += 1u32 }

  /* Japanese preedit grows over counted UTF-16LE bytes; the document
   * does not change while composing. */
  let j1 = enc("\u{306B}")
  if w.composition_update_bytes(inout comp, j1, 1usize, 1usize) != WIME_OK { failures += 1u32 }
  let j3 = enc("\u{306B}\u{307B}\u{3093}")
  if w.composition_update_bytes(inout comp, j3, 3usize, 3usize) != WIME_OK { failures += 1u32 }
  if comp.preedit != "\u{306B}\u{307B}\u{3093}" || comp.cursor != 9usize { failures += 1u32 }
  if doc.text() != "ab" { failures += 1u32 }

  /* Surrogate pair: cursor after the pair is byte 8; a selection
   * landing mid-pair is rejected with the preedit kept. Grapheme
   * snap: UTF-16 unit 1 of "e"+U+0301+"x" is inside the first
   * grapheme cluster, so the byte cursor snaps down to 0. */
  let mixed = enc("a\u{1F600}\u{4E2D}")
  if w.composition_update_bytes(inout comp, mixed, 4usize, 4usize) != WIME_OK { failures += 1u32 }
  if comp.cursor != 8usize { failures += 1u32 }
  if w.composition_update_bytes(inout comp, mixed, 2usize, 2usize) != WIME_ERR_INVALID_SELECTION { failures += 1u32 }
  if comp.preedit != "a\u{1F600}\u{4E2D}" { failures += 1u32 }
  let grapheme = enc("e\u{301}x")
  if w.composition_update_bytes(inout comp, grapheme, 1usize, 1usize) != WIME_OK { failures += 1u32 }
  if comp.cursor != 0usize { failures += 1u32 }
  if w.composition_update_bytes(inout comp, j3, 3usize, 3usize) != WIME_OK { failures += 1u32 }

  /* Candidates: bounded set, in-range selection, out-of-range kept. */
  var cands: List[String] = List.empty()
  cands.push("\u{306B}\u{307B}")
  cands.push("\u{65E5}\u{672C}")
  cands.push("\u{1F600}")
  if w.set_candidates(inout comp, cands) != WIME_OK { failures += 1u32 }
  if w.select_candidate(inout comp, 1usize) != WIME_OK { failures += 1u32 }
  if w.select_candidate(inout comp, 3usize) != WIME_ERR_CANDIDATE_RANGE { failures += 1u32 }
  if comp.candidate_index != 1usize { failures += 1u32 }

  /* Commit the Japanese preedit as one undo step; candidates clear. */
  if w.composition_commit(inout doc, inout view, inout comp) != WIME_OK { failures += 1u32 }
  if doc.text() != "ab\u{306B}\u{307B}\u{3093}" { failures += 1u32 }
  if comp.active || w.candidate_count() != 0usize { failures += 1u32 }

  /* RESULTSTR-shaped commit with no live composition (Chinese), then
   * an unpaired-surrogate result rejected with the doc intact. */
  if w.commit_text_bytes(inout doc, inout view, inout comp, enc("\u{6587}\u{5B57}")) != WIME_OK { failures += 1u32 }
  if doc.text() != "ab\u{306B}\u{307B}\u{3093}\u{6587}\u{5B57}" { failures += 1u32 }
  var bad_result = Bytes.empty()
  bad_result.push(0u8)
  bad_result.push(216u8)
  if w.commit_text_bytes(inout doc, inout view, inout comp, bad_result) != WIME_ERR_INVALID_UTF16 { failures += 1u32 }

  /* Stale version: another view edits during a Korean composition,
   * so its commit is rejected and only the other edit survives. */
  doc.move_doc_end(inout other, false)
  if w.composition_begin(ref doc, ref view, inout comp) != WIME_OK { failures += 1u32 }
  if w.composition_update_bytes(inout comp, enc("\u{D55C}\u{AD6D}"), 2usize, 2usize) != WIME_OK { failures += 1u32 }
  if !doc.insert_text(inout other, "!") { failures += 1u32 }
  if w.composition_commit(inout doc, inout view, inout comp) != WIME_ERR_COMMIT_REJECTED { failures += 1u32 }
  var stale_commit_rejected = !comp.active && doc.text() == "ab\u{306B}\u{307B}\u{3093}\u{6587}\u{5B57}!"
  if !stale_commit_rejected { failures += 1u32 }

  /* Stale cancellation: focus loss for the wrong window leaves the
   * live composition alone; the rightful focus loss cancels it with
   * text and version untouched, and a late commit is NOT_FOCUSED. */
  if w.composition_begin(ref doc, ref view, inout comp) != WIME_OK { failures += 1u32 }
  if w.composition_update_bytes(inout comp, enc("\u{D55C}\u{AD6D}"), 2usize, 2usize) != WIME_OK { failures += 1u32 }
  let version = doc.version()
  if w.focus_lost(inout comp, 9999u64) != WIME_ERR_WRONG_WINDOW { failures += 1u32 }
  var stale_cancel_rejected = comp.active
  if w.focus_lost(inout comp, 4242u64) != WIME_OK { failures += 1u32 }
  if comp.active || doc.version() != version { failures += 1u32 }
  if !stale_cancel_rejected { failures += 1u32 }
  if w.composition_commit(inout doc, inout view, inout comp) != WIME_ERR_NOT_FOCUSED { failures += 1u32 }

  /* Cancellation through the bridge: WM_IME_ENDCOMPOSITION, then a
   * zero-flag WM_IME_COMPOSITION. Bound builds handle both without
   * an IME context; unbound builds fall back to composition_cancel. */
  if w.focus_gained(4242u64, caret, 0.0, 0.0, 1.0) != WIME_OK { failures += 1u32 }
  if w.composition_begin(ref doc, ref view, inout comp) != WIME_OK { failures += 1u32 }
  if w.composition_update_bytes(inout comp, enc("draft"), 5usize, 5usize) != WIME_OK { failures += 1u32 }
  let er = nat.handle_ime_message(inout w, inout doc, inout view, inout comp, 4242u64, WIME_MSG_ENDCOMPOSITION, 0u64, 0u64)
  let end_handled = er.handled
  if bound {
    if !er.handled || er.err != WIME_OK { failures += 1u32 }
  } else {
    if er.handled || er.err != WIME_ERR_NATIVE_UNAVAILABLE { failures += 1u32 }
    if w.composition_cancel(inout comp) != WIME_OK { failures += 1u32 }
  }
  if comp.active { failures += 1u32 }
  if w.composition_begin(ref doc, ref view, inout comp) != WIME_OK { failures += 1u32 }
  if w.composition_update_bytes(inout comp, enc("\u{518D}"), 1usize, 1usize) != WIME_OK { failures += 1u32 }
  let cr = nat.handle_ime_message(inout w, inout doc, inout view, inout comp, 4242u64, WIME_MSG_COMPOSITION, 0u64, 0u64)
  let zero_flags_handled = cr.handled
  if bound {
    if !cr.handled || cr.err != WIME_OK { failures += 1u32 }
  } else {
    if cr.handled || cr.err != WIME_ERR_NATIVE_UNAVAILABLE { failures += 1u32 }
    if w.composition_cancel(inout comp) != WIME_OK { failures += 1u32 }
  }
  if comp.active { failures += 1u32 }
  if doc.text() != "ab\u{306B}\u{307B}\u{3093}\u{6587}\u{5B57}!" { failures += 1u32 }

  /* Arabic commit (logical order), then geometry at 1x scale. */
  if w.commit_text_bytes(inout doc, inout view, inout comp, enc("\u{0645}\u{0631}\u{062D}\u{0628}\u{0627}")) != WIME_OK { failures += 1u32 }
  /* The main view caret still sits before the other view's "!", so
   * the Arabic commit lands ahead of it. */
  if doc.text() != "ab\u{306B}\u{307B}\u{3093}\u{6587}\u{5B57}\u{0645}\u{0631}\u{062D}\u{0628}\u{0627}!" { failures += 1u32 }
  if w.update_candidate_rect(4242u64, 0i32, 0i32, 800i32, 600i32) != WIME_OK { failures += 1u32 }
  let rect_left = w.last_rect.left
  let rect_top = w.last_rect.top
  if rect_left != 100i32 || rect_top != 70i32 { failures += 1u32 }
  if nat.shutdown() != WIME_OK { failures += 1u32 }
  if w.shutdown(inout comp) != WIME_OK { failures += 1u32 }

  let ok = failures == 0u32
  let text_json = doc.text().json_quote()
  print("{\"sweat\":\"1.1.7\",\"ok\":{ok},\"failures\":{failures},\"source\":\"injected-bridge-events\",\"compiled_in\":{compiled},\"bound\":{bound},\"load_disabled_err\":{load_disabled},\"load_optin_err\":{load_err},\"pre_load_handled\":{pre.handled},\"pre_load_err\":{pre.err},\"start_handled\":{start_handled},\"start_err\":{start_err},\"end_handled\":{end_handled},\"zero_flags_handled\":{zero_flags_handled},\"stale_commit_rejected\":{stale_commit_rejected},\"stale_cancel_rejected\":{stale_cancel_rejected},\"rect_left\":{rect_left},\"rect_top\":{rect_top},\"text\":{text_json}}")
  if !ok { exit(1i32) }
}
'''


def check_smoke_report(out, featured):
    """Validate one windows-ime smoke report.

    featured=True means a windows-x64 --features wime_native build:
    imm32 must bind (load_optin_err 0, bound, START/ENDCOMPOSITION
    and zero-flag COMPOSITION handled by the bridge). featured=False
    is any plain build, where the bridge is compiled out and every
    native call honestly reports unavailable/unhandled.
    """
    report = json.loads(out.strip().splitlines()[-1])
    assert report["sweat"] == "1.1.7" and report["ok"] is True, report
    assert report["failures"] == 0, report
    assert report["source"] == "injected-bridge-events", report
    assert report["compiled_in"] is featured, report
    assert report["bound"] is featured, report
    assert report["load_disabled_err"] == 10, report
    assert report["load_optin_err"] == (0 if featured else 16), report
    assert report["pre_load_handled"] is False, report
    assert report["pre_load_err"] == 16, report
    assert report["start_handled"] is featured, report
    assert report["start_err"] == (0 if featured else 16), report
    assert report["end_handled"] is featured, report
    assert report["zero_flags_handled"] is featured, report
    assert report["stale_commit_rejected"] is True, report
    assert report["stale_cancel_rejected"] is True, report
    assert report["rect_left"] == 100 and report["rect_top"] == 70, report
    assert report["text"] == "ab\u306b\u307b\u3093\u6587\u5b57\u0645\u0631\u062d\u0628\u0627!", report
    return report


def run(command, cwd=ROOT, timeout=600, expected=0):
    result = subprocess.run(command, cwd=cwd, capture_output=True,
                            encoding="utf-8", timeout=timeout)
    assert result.returncode == expected, result.stdout + result.stderr
    return result.stdout


def check_report(out):
    report = json.loads(out)
    assert report["stage"] == "thread_ready", report
    assert report["generation"] == 2, report
    assert report["compiled_in"] is False, report
    assert report["load_disabled_err"] == 10, report
    assert report["load_unavail_err"] == 16, report
    assert report["native_err"] == 16, report
    assert report["handled"] is False, report
    assert report["rect_left"] == 220, report
    return report


def check(compiler, scratch, skip_host_cross):
    package = scratch / "wime-probe"
    (package / "src").mkdir(parents=True)
    (package / "sweat.json").write_text(json.dumps({
        "name": "wime_probe", "src": "src",
        "dependencies": {"sweat_ui": {"path": str(ROOT / "packages/sweat-ui")}}
    }))
    (package / "src/main.swt").write_text(CONSUMER)
    exe = scratch / "wime-probe-bin"

    run([compiler, "build", package, "--no-cache", "-o", exe])
    check_report(run([exe], cwd=scratch))
    print("native consumer passed")

    run([compiler, "build", package, "--no-cache", "--release", "-o", exe])
    check_report(run([exe], cwd=scratch))
    print("release consumer passed")

    # Native-CI smoke (also built --desktop-runtime by
    # test_ui_native_ci.py): plain host build must report the bridge
    # compiled out while still driving every injected multilingual,
    # stale-commit and stale-cancel sequence through WindowsIme.
    smoke_pkg = scratch / "windows-ime-smoke"
    (smoke_pkg / "src").mkdir(parents=True)
    (smoke_pkg / "sweat.json").write_text(json.dumps({
        "name": "windows_ime_smoke", "src": "src",
        "dependencies": {"sweat_ui": {"path": str(ROOT / "packages/sweat-ui")}}
    }))
    (smoke_pkg / "src/main.swt").write_text(SMOKE)
    smoke_exe = scratch / "windows-ime-smoke-bin"
    run([compiler, "build", smoke_pkg, "--no-cache", "--release", "-o", smoke_exe])
    check_smoke_report(run([smoke_exe], cwd=scratch), featured=False)
    print("windows IME smoke passed (host plain, injected bridge events)")

    if not skip_host_cross:
        # Default Windows build: native bodies gated out, stubs compile.
        out = scratch / "wime-probe-windows-x64-default"
        run([compiler, "build", package, "--no-cache", "--release",
             "--target", "windows-x64", "-o", out])
        assert out.is_file() and out.stat().st_size > 0, out
        print("windows-x64 cross-build passed (default, native gated out; compile-only)")

        # Feature build: the real IMM32 FFI bodies must compile in.
        out = scratch / "wime-probe-windows-x64-feature"
        run([compiler, "build", package, "--no-cache", "--release",
             "--target", "windows-x64", "--features", "wime_native", "-o", out])
        assert out.is_file() and out.stat().st_size > 0, out
        print("windows-x64 cross-build passed (feature wime_native, IMM32 bodies; compile-only)")

        # The native-CI smoke consumer must also compile with the
        # feature (test_ui_native_ci.py adds --desktop-runtime and
        # runs it on a Windows host).
        out = scratch / "windows-ime-smoke-windows-x64-feature"
        run([compiler, "build", smoke_pkg, "--no-cache", "--release",
             "--target", "windows-x64", "--features", "wime_native", "-o", out])
        assert out.is_file() and out.stat().st_size > 0, out
        print("windows-x64 smoke cross-build passed (feature wime_native; compile-only)")

        out = scratch / "wime-probe-macos-aarch64"
        run([compiler, "build", package, "--no-cache", "--release",
             "--target", "macos-aarch64", "-o", out])
        assert out.is_file() and out.stat().st_size > 0, out
        print("macos-aarch64 cross-build passed (compile-only, not run)")

    print("UI_WINDOWS_IME_TESTS_OK")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--compiler", default=ROOT / "build/sweat-stage2")
    parser.add_argument("--skip-host-cross", action="store_true")
    args = parser.parse_args()
    compiler = Path(args.compiler).resolve()
    assert compiler.is_file(), compiler

    with tempfile.TemporaryDirectory(prefix="sweat-ui-windows-ime-") as tmp:
        check(compiler, Path(tmp), args.skip_host_cross)


if __name__ == "__main__":
    main()
