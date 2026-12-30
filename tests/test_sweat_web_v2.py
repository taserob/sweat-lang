#!/usr/bin/env python3
"""Comprehensive end-to-end verification suite for Sweat Web v2 (`packages/sweat-web`).

Verifies all v2 deliverables on native Linux AND real freestanding `wasm32` (0 WASI imports)
executed live inside Node.js:
  1. Zero-marker SSR DOM adoption + 56B arena VTree + O(M log M) LIS keyed reconciler
     + View.memo O(1) skips + auto template cloning (cloneNode(true)) + SWOP v2 binary wire.
  2. VDOM-free `slots` ultra-small wasm32 fast path (exact `.wasm` & `.wasm.gz` size report).
  3. State-preserving WASM HMR (`sw_snapshot` / `sw_restore` + focus/selection/scroll + fallback).
  4. Client-side dirty-spring `motion` (`spring`/`follow`/`presence`), History/Hash `ClientRouter`
     with typed `:id<int>`/`:slug<slug>`/`*rest` params, and lazy `net`/SSE/RAF `Cmd` effects.
  5. Browser Media Bridges (Canvas2D, WebGL2, WebAudio/AudioWorklet), SSG (`sitemap.xml`,
     `robots.txt`, `_headers`, zero-libc `.gz`), and Cloudflare Worker / WinterCG Edge Adapter
     (live `worker.mjs` ES module `fetch()` + freestanding Sweat `wasm32` `SSR_WASM`).
  6. 100% preservation of Sweat's design-system contract (`design.scfg`, WCAG 2.1, `sweat-ui`, `SW001-SW008`).
"""

import argparse
import gzip
import http.client
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
import time
import urllib.parse

ROOT = Path(__file__).resolve().parents[1]
KIT_DIR = ROOT / "packages/sweat-web"
NODE = shutil.which("node") or "/usr/bin/node"


def run(command, cwd=ROOT, timeout=180, expected=0, env=None):
    res = subprocess.run(
        [str(x) for x in command],
        cwd=str(cwd),
        capture_output=True,
        text=True,
        timeout=timeout,
        env=env,
    )
    if expected is not None:
        assert res.returncode == expected, (
            f"command failed (rc={res.returncode}, expected={expected}): {command}\n"
            f"STDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
        )
    return res


def run_node(script: str, args=None):
    cmd = [NODE, "--no-warnings", "-e", script] + [str(a) for a in (args or [])]
    res = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    assert res.returncode == 0, (
        f"node harness failed (rc={res.returncode})\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
    )
    return res.stdout


def assert_zero_libc_elf(binary: Path):
    elf = binary.read_bytes()
    assert elf[:4] == b"\x7fELF", "expected ELF binary"
    e_type = struct.unpack_from("<H", elf, 16)[0]
    assert e_type == 3, f"expected PIE (ET_DYN=3), got {e_type}"
    phoff = struct.unpack_from("<Q", elf, 32)[0]
    phentsize, phnum = struct.unpack_from("<HH", elf, 54)
    has_interp = False
    has_rwx = False
    nx_stack = False
    for i in range(phnum):
        off = phoff + i * phentsize
        p_type, p_flags = struct.unpack_from("<II", elf, off)
        if p_type == 3:
            has_interp = True
        if p_type == 1 and (p_flags & 7) == 7:
            has_rwx = True
        if p_type == 0x6474E551 and (p_flags & 1) == 0:
            nx_stack = True
    assert not has_interp, "expected zero-libc binary with 0 PT_INTERP"
    assert not has_rwx, "unexpected RWX PT_LOAD segment"
    assert nx_stack, "expected non-executable PT_GNU_STACK"


# ---- Freestanding wasm32 test islands ----

VDOM_ISLAND_SWT = r"""// @island vdom_demo
@forbid(unsafe)

use std.rt (to_u8, to_u32, to_usize)
use sweat_web.vdom (
  Reconciler, VTree, VdomPatchWriter, hash_int64, hash_str64
)

var g_in: [U8; 1024]
var g_in_len: U32 = 0u32
var g_out: [U8; 32768]
var g_out_len: U32 = 0u32

var g_phase: U32 = 0u32
var g_memo_ver: Int = 1
var g_last_moved: U32 = 0u32
var g_last_anchored: U32 = 0u32
var g_last_memo_skips: U32 = 0u32
var g_last_clones: U32 = 0u32
var g_last_templates_defined: U32 = 0u32

export "C" fn sw_in_reset() -> Unit { g_in_len = 0u32 }
export "C" fn sw_in_push(b: U32) -> U32 {
  let i = to_usize(g_in_len)
  if i >= 1024usize { return 0xffffffffu32 }
  g_in[i] = to_u8(b & 0xffu32)
  g_in_len += 1u32
  g_in_len
}
export "C" fn sw_out_len() -> U32 { g_out_len }
export "C" fn sw_out_byte(idx: U32) -> U32 {
  let i = to_usize(idx)
  if i < to_usize(g_out_len) { to_u32(g_out[i]) } else { 0u32 }
}
export "C" fn sw_stat_moved() -> U32 { g_last_moved }
export "C" fn sw_stat_anchored() -> U32 { g_last_anchored }
export "C" fn sw_stat_memo_skips() -> U32 { g_last_memo_skips }
export "C" fn sw_stat_clones() -> U32 { g_last_clones }
export "C" fn sw_stat_templates_defined() -> U32 { g_last_templates_defined }

fn commit_bytes(ref bs: Bytes) -> U32 {
  if bs.len() > 32768usize { return 0xffffffffu32 }
  for i in 0usize..bs.len() { g_out[i] = bs[i] }
  g_out_len = to_u32(bs.len())
  g_out_len
}

fn add_card_row(inout t: VTree, ul: U32, key: String, badge: String, label: String) -> Unit {
  let li = (inout t).keyed_elem("li", key)
  (inout t).attr(li, "class", "sw-row")
  let b = (inout t).elem("span")
  (inout t).attr(b, "class", "sw-badge")
  let _ = (inout t).append_text(b, badge)
  (inout t).append(li, b)
  let l = (inout t).elem("span")
  (inout t).attr(l, "class", "sw-label")
  let _ = (inout t).append_text(l, label)
  (inout t).append(li, l)
  (inout t).append(ul, li)
}

fn build_tree(phase: U32, memo_ver: Int) -> VTree {
  var t = VTree.with_capacity(48usize)
  let root = (inout t).elem("section")
  (inout t).attr(root, "class", "vdom-demo")

  // Adjacent UTF-8/UTF-16 text nodes + trailing sibling <span> inside <p> to verify zero-marker VP_SPLIT_TEXT & sibling index alignment!
  let p = (inout t).elem("p")
  let _ = (inout t).append_text(p, "café ")
  let _ = (inout t).append_text(p, "World")
  let sp = (inout t).elem("span")
  let _ = (inout t).append_text(sp, "!")
  (inout t).append(p, sp)
  (inout t).append(root, p)

  // View.memo boundary: skipped in O(1) whenever memo_ver is unchanged
  let memo_box = (inout t).memo("div", "summary-memo", hash_int64(hash_str64("memo"), memo_ver))
  (inout t).attr(memo_box, "class", "memo-panel")
  let _ = (inout t).append_text(memo_box, "memo-v" + String.from_int(memo_ver) + "-p" + String.from_int(std.rt.to_int(phase)))
  (inout t).append(root, memo_box)

  let ul = (inout t).elem("ul")
  if phase == 0u32 {
    add_card_row(inout t, ul, "a", "A", "Alpha")
    add_card_row(inout t, ul, "b", "B", "Beta")
    add_card_row(inout t, ul, "c", "C", "Gamma")
    add_card_row(inout t, ul, "d", "D", "Delta")
    add_card_row(inout t, ul, "e", "E", "Epsilon")
  } else if phase == 1u32 {
    // Move 'e' to front -> LIS=[a,b,c,d] (4 anchored, ONLY 1 DOM move!)
    add_card_row(inout t, ul, "e", "E", "Epsilon")
    add_card_row(inout t, ul, "a", "A", "Alpha")
    add_card_row(inout t, ul, "b", "B", "Beta")
    add_card_row(inout t, ul, "c", "C", "Gamma")
    add_card_row(inout t, ul, "d", "D", "Delta")
  } else if phase == 2u32 {
    // Delete b, c; insert x, y (triggering auto template cloning!); reorder e after d
    add_card_row(inout t, ul, "a", "A", "Alpha")
    add_card_row(inout t, ul, "x", "X", "Xenon")
    add_card_row(inout t, ul, "d", "D", "Delta")
    add_card_row(inout t, ul, "y", "Y", "Yttrium")
    add_card_row(inout t, ul, "e", "E", "Epsilon")
  } else {
    // Phase 3: mutate text inside cloned row 'x' AND bump memo_ver!
    add_card_row(inout t, ul, "a", "A", "Alpha")
    add_card_row(inout t, ul, "x", "X2", "Xenon-Updated")
    add_card_row(inout t, ul, "d", "D", "Delta")
    add_card_row(inout t, ul, "y", "Y", "Yttrium")
    add_card_row(inout t, ul, "e", "E", "Epsilon")
  }
  (inout t).append(root, ul)
  t
}

export "C" fn sw_ssr_html() -> U32 {
  let t = build_tree(0u32, 1)
  let html = t.render_ssr().as_str()
  let bs = html.as_bytes()
  commit_bytes(bs)
}

export "C" fn sw_run_step(step: U32) -> U32 {
  // Replay deterministically from phase 0 adoption up to `step`, returning step's SWOP v2 patch
  var rec = Reconciler.new()
  var t0 = build_tree(0u32, 1)
  var w0 = VdomPatchWriter.new()
  let _ = (inout rec).hydrate_adopt(inout t0, inout w0)
  if step == 0u32 {
    g_phase = 0u32
    g_memo_ver = 1
    let wire = w0.finish()
    return commit_bytes(wire)
  }

  var t1 = build_tree(1u32, 1)
  var w1 = VdomPatchWriter.new()
  let st1 = (inout rec).reconcile(t0, inout t1, 0u32, inout w1)
  if step == 1u32 {
    g_last_moved = to_u32(st1.moved)
    g_last_anchored = to_u32(st1.lis_anchored)
    g_last_memo_skips = to_u32(st1.memo_skips)
    g_last_clones = to_u32(st1.template_clones)
    g_last_templates_defined = to_u32(st1.templates_defined)
    let wire = w1.finish()
    return commit_bytes(wire)
  }

  var t2 = build_tree(2u32, 1)
  var w2 = VdomPatchWriter.new()
  let st2 = (inout rec).reconcile(t1, inout t2, 0u32, inout w2)
  if step == 2u32 {
    g_last_moved = to_u32(st2.moved)
    g_last_anchored = to_u32(st2.lis_anchored)
    g_last_memo_skips = to_u32(st2.memo_skips)
    g_last_clones = to_u32(st2.template_clones)
    g_last_templates_defined = to_u32(st2.templates_defined)
    let wire = w2.finish()
    return commit_bytes(wire)
  }

  var t3 = build_tree(3u32, 2)
  var w3 = VdomPatchWriter.new()
  let st3 = (inout rec).reconcile(t2, inout t3, 0u32, inout w3)
  g_last_moved = to_u32(st3.moved)
  g_last_anchored = to_u32(st3.lis_anchored)
  g_last_memo_skips = to_u32(st3.memo_skips)
  g_last_clones = to_u32(st3.template_clones)
  g_last_templates_defined = to_u32(st3.templates_defined)
  let wire = w3.finish()
  commit_bytes(wire)
}
"""

HMR_ISLAND_V1_SWT = r"""// @island hmr_note
@forbid(unsafe)

use std.rt (to_i32, to_int, to_u8, to_u32, to_usize)
use sweat_web.hmr (StateSnapshot)
use sweat_web.swop (IslandEvent, SwopWriter)

var g_count: I32 = 0i32
var g_note_buf: [U8; 128]
var g_note_len: U32 = 0u32

fn save_note(s: String) -> Unit {
  let n = if s.len() > 128usize { 128usize } else { s.len() }
  for i in 0usize..n { g_note_buf[i] = s.byte_at(i) }
  g_note_len = to_u32(n)
}

fn load_note() -> String {
  let n = to_usize(g_note_len)
  var b = Bytes.with_capacity(n)
  for i in 0usize..n { (inout b).push(g_note_buf[i]) }
  String.from_bytes(b)
}

fn render(inout w: SwopWriter) -> Unit {
  (inout w).set_text("status", "v1:count=" + String.from_int(to_int(g_count)) + ";note=" + load_note())
  (inout w).set_value("note-input", load_note())
}

pub fn island_mount(props: String, inout w: SwopWriter) -> Unit {
  g_count = to_i32(props.parse_int().unwrap_or(1))
  save_note("init")
  render(inout w)
}

pub fn island_event(ev: IslandEvent, inout w: SwopWriter) -> Unit {
  if ev.action == "inc" { g_count += 1i32 }
  else if ev.action == "note" { save_note(ev.value) }
  render(inout w)
}

pub fn island_snapshot() -> Bytes {
  var snap = StateSnapshot.new("hmr_note", 1u32)
  (inout snap).put_int("count", to_int(g_count))
  (inout snap).put_str("note", load_note())
  snap.encode()
}

pub fn island_restore(raw: Bytes, inout w: SwopWriter) -> Bool {
  let snap = StateSnapshot.decode(raw) else { return false }
  match snap.check_compatibility("hmr_note", 1u32, 1u32) {
    .fallback_remount(reason: _) { return false }
    _ {}
  }
  g_count = to_i32(snap.get_int("count", 0))
  save_note(snap.get_str("note", ""))
  render(inout w)
  true
}
"""

HMR_ISLAND_V2_SWT = HMR_ISLAND_V1_SWT.replace(
    '"v1:count="',
    '"v2-hot:count="',
).replace(
    'check_compatibility("hmr_note", 1u32, 1u32)',
    'check_compatibility("hmr_note", 1u32, 2u32)',
).replace(
    'StateSnapshot.new("hmr_note", 1u32)',
    'StateSnapshot.new("hmr_note", 2u32)',
)

MOTION_CLIENT_ISLAND_SWT = r"""// @island motion_router_demo
@forbid(unsafe)

use std.rt (to_u8, to_u32, to_usize)
use sweat_web.client (ClientRouter, Cmd, CmdHeader, CmdWriter, RouteMode)
use sweat_web.motion (FollowChain, MotionPatchWriter, Presence, Spring, SpringConfig)

var g_out: [U8; 8192]
var g_out_len: U32 = 0u32
var g_settled_ticks: U32 = 0u32

export "C" fn sw_out_len() -> U32 { g_out_len }
export "C" fn sw_out_byte(idx: U32) -> U32 {
  let i = to_usize(idx)
  if i < to_usize(g_out_len) { to_u32(g_out[i]) } else { 0u32 }
}
export "C" fn sw_settled_ticks() -> U32 { g_settled_ticks }

fn commit(ref bs: Bytes) -> U32 {
  if bs.len() > 8192usize { return 0xffffffffu32 }
  for i in 0usize..bs.len() { g_out[i] = bs[i] }
  g_out_len = to_u32(bs.len())
  g_out_len
}

export "C" fn sw_motion_demo(reduced: U32) -> U32 {
  var sp = Spring.new(0.0, SpringConfig.snappy())
  (inout sp).set_target(120.0)
  var chain = FollowChain.new(3usize, 0.0, SpringConfig.snappy())
  (inout chain).follow(60.0)
  var pres = Presence.new(true, SpringConfig.snappy())
  (inout pres).set_visible(false)

  let rm = reduced != 0u32
  var ticks: U32 = 0u32
  while (sp.dirty || chain.is_dirty() || pres.is_dirty()) && ticks < 300u32 {
    let _ = (inout sp).step(0.0166666667, rm)
    let _ = (inout chain).step(0.0166666667, rm)
    let _ = (inout pres).step(0.0166666667, rm)
    ticks += 1u32
  }
  g_settled_ticks = ticks

  var mw = MotionPatchWriter.new()
  (inout mw).translate_xy("card", sp.value, chain.value_at(2usize))
  (inout mw).scale("card", 1.0)
  (inout mw).emit_presence("drawer", pres)
  let wire = mw.finish()
  commit(wire)
}

export "C" fn sw_router_cmds_demo() -> U32 {
  var r = ClientRouter.new(RouteMode.history)
  (inout r).route("post", "/posts/:id<int>")
  (inout r).route("doc", "/docs/:slug<slug>")

  var cw = CmdWriter.new()
  if let m = r.resolve("/posts/99?sort=new#top") {
    let id = m.param_int("id").unwrap_or(0)
    var hdrs: List[CmdHeader] = List.empty()
    (inout hdrs).push(CmdHeader(name: "Accept", value: "application/json"))
    let _ = (inout cw).push(Cmd.fetch(
      req_id: 1u32,
      method: "GET",
      url: "/api/posts/" + String.from_int(id),
      headers: hdrs,
      body: "",
      on_ok: "post_loaded",
      on_err: "post_err"
    ))
    let _ = (inout cw).push(Cmd.sse_connect(
      stream_id: 7u32,
      url: "/events/post-" + String.from_int(id),
      event_name: "update",
      on_msg: "post_sse",
      on_err: "post_sse_err"
    ))
    if let nav_cmd = (inout r).push("/posts/" + String.from_int(id)) {
      let _ = (inout cw).push(nav_cmd)
    }
    let _ = (inout cw).push(Cmd.request_frame(on_frame: "raf_tick"))
    let _ = (inout cw).push(Cmd.focus(target: "comment-box"))
  }
  // Unsafe commands must be dropped cleanly
  let _ = (inout cw).push(Cmd.sse_connect(
    stream_id: 99u32, url: "https://evil.example/sse", event_name: "x", on_msg: "m", on_err: "e"
  ))
  let wire = cw.finish()
  commit(wire)
}
"""

MEDIA_ISLAND_SWT = r"""// @island media_bridge_demo
@forbid(unsafe)

use std.rt (to_u32, to_usize)
use sweat_web.media (
  Canvas2dEncoder, GL_COLOR_BUFFER_BIT, GL_TRIANGLES, OSC_SAWTOOTH, PARAM_FREQUENCY,
  WebAudioEncoder, WebGl2Encoder
)

var g_out: [U8; 8192]
var g_out_len: U32 = 0u32

export "C" fn sw_out_len() -> U32 { g_out_len }
export "C" fn sw_out_byte(idx: U32) -> U32 {
  let i = to_usize(idx)
  if i < to_usize(g_out_len) { to_u32(g_out[i]) } else { 0u32 }
}

fn commit(ref bs: Bytes) -> U32 {
  if bs.len() > 8192usize { return 0xffffffffu32 }
  for i in 0usize..bs.len() { g_out[i] = bs[i] }
  g_out_len = to_u32(bs.len())
  g_out_len
}

export "C" fn sw_emit_canvas2d() -> U32 {
  var c = Canvas2dEncoder.new("stage")
  (inout c).clear_rect(0.0, 0.0, 320.0, 180.0)
  (inout c).set_fill_hex24(0xc8ff2eu32, 255u8)
  (inout c).fill_rect(12.0, 16.0, 140.0, 44.0)
  (inout c).fill_text("Sweat Web v2", 24.0, 42.0, 18u32)
  let wire = c.finish()
  commit(wire)
}

export "C" fn sw_emit_webgl2() -> U32 {
  var gl = WebGl2Encoder.new("gl-stage")
  (inout gl).viewport(0u32, 0u32, 640u32, 360u32)
  (inout gl).clear_color(0.04, 0.05, 0.07, 1.0)
  (inout gl).clear(GL_COLOR_BUFFER_BIT)
  (inout gl).create_program(1u32, "#version 300 es\nin vec2 p;void main(){gl_Position=vec4(p,0,1);}", "#version 300 es\nprecision mediump float;out vec4 c;void main(){c=vec4(0.8,1,0.2,1);}")
  (inout gl).use_program(1u32)
  (inout gl).create_buffer_f32(1u32, List.from([0.0, 0.5, -0.5, -0.5, 0.5, -0.5]))
  (inout gl).vertex_attrib_pointer(1u32, 0u32, 2u32, 8u32, 0u32)
  (inout gl).uniform_1f(1u32, "u_time", 2.5)
  (inout gl).draw_arrays(GL_TRIANGLES, 0u32, 3u32)
  let wire = gl.finish()
  commit(wire)
}

export "C" fn sw_emit_webaudio() -> U32 {
  var a = WebAudioEncoder.new("main-audio")
  (inout a).create_oscillator(1u32, OSC_SAWTOOTH, 220.0)
  (inout a).create_gain(2u32, 0.25)
  (inout a).connect(1u32, 2u32)
  (inout a).connect(2u32, 0u32)
  (inout a).set_param(1u32, PARAM_FREQUENCY, 440.0, 0.1)
  (inout a).start_node(1u32, 0.0)
  let _ = (inout a).register_worklet("sweat-dsp", "/assets/worklets/dsp.js")
  let _ = (inout a).create_worklet_node(3u32, "sweat-dsp")
  let _ = (inout a).worklet_post_param(3u32, "cutoff", 1800.0)
  let wire = a.finish()
  commit(wire)
}
"""


# ---- Node.js Live Verification Harnesses ----

NODE_VDOM_HARNESS = r"""
const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");

const [v2JsPath, vdomWasmPath] = process.argv.slice(1);
const v2Js = fs.readFileSync(v2JsPath, "utf8");
const wasmBytes = fs.readFileSync(vdomWasmPath);

assert.equal(WebAssembly.validate(wasmBytes), true, "vdom_demo.wasm must pass WebAssembly.validate");
const mod = new WebAssembly.Module(wasmBytes);
assert.deepEqual(WebAssembly.Module.imports(mod), [], "vdom_demo.wasm must have ZERO WASI imports");

const sb = { TextDecoder, TextEncoder, Uint8Array, Float32Array, DataView, Array, Error, RegExp, String, Set, Map, Math, JSON, Boolean, Promise, globalThis: {} };
vm.runInNewContext(v2Js, sb);
const api = sb.globalThis.__sweatWebV2;

// Faithful DOM tree with node identity, cloneNode(true), insertBefore, removeChild, splitText!
let nextNodeUid = 1;
function makeDoc() {
  return {
    createElement(tag) { return makeNode(1, tag.toLowerCase(), "", this); },
    createTextNode(text) { return makeNode(3, "#text", text, this); },
  };
}
function makeNode(nodeType, tagName, data, doc) {
  const attrs = new Map();
  const node = {
    uid: nextNodeUid++,
    nodeType,
    tagName: nodeType === 1 ? tagName : undefined,
    ownerDocument: doc,
    parentNode: null,
    childNodes: [],
    attrs,
    _data: data || "",
    get firstElementChild() { return this.childNodes.find(c => c.nodeType === 1) || null; },
    get textContent() {
      if (this.nodeType === 3) return this._data;
      return this.childNodes.map(c => c.textContent).join("");
    },
    set textContent(v) {
      const s = String(v);
      if (this.nodeType === 3) { this._data = s; return; }
      this.childNodes = [];
      if (s.length > 0) this.appendChild(doc.createTextNode(s));
    },
    getAttribute(k) { return attrs.has(k) ? attrs.get(k) : null; },
    setAttribute(k, v) { attrs.set(k, String(v)); },
    removeAttribute(k) { attrs.delete(k); },
    appendChild(child) { return this.insertBefore(child, null); },
    insertBefore(child, ref) {
      if (child.parentNode) child.parentNode.removeChild(child);
      child.parentNode = this;
      if (!ref) { this.childNodes.push(child); return child; }
      const idx = this.childNodes.indexOf(ref);
      if (idx < 0) this.childNodes.push(child);
      else this.childNodes.splice(idx, 0, child);
      return child;
    },
    removeChild(child) {
      const idx = this.childNodes.indexOf(child);
      if (idx >= 0) { this.childNodes.splice(idx, 1); child.parentNode = null; }
      return child;
    },
    splitText(offset) {
      assert.equal(this.nodeType, 3);
      if (offset < 0 || offset > this._data.length) throw new RangeError("IndexSizeError: offset " + offset + " > length " + this._data.length);
      const rightText = this._data.slice(offset);
      this._data = this._data.slice(0, offset);
      const right = doc.createTextNode(rightText);
      if (this.parentNode) {
        const idx = this.parentNode.childNodes.indexOf(this);
        right.parentNode = this.parentNode;
        this.parentNode.childNodes.splice(idx + 1, 0, right);
      }
      return right;
    },
    cloneNode(deep) {
      const copy = makeNode(this.nodeType, this.tagName, this._data, doc);
      for (const [k, v] of this.attrs.entries()) copy.attrs.set(k, v);
      if (deep) {
        for (const ch of this.childNodes) copy.appendChild(ch.cloneNode(true));
      }
      return copy;
    },
  };
  return node;
}

// Parse zero-marker SSR HTML emitted by WASM into real DOM nodes (coalescing adjacent text like a browser!)
const ex = new WebAssembly.Instance(mod, {}).exports;
const readOut = (n) => Uint8Array.from({ length: n >>> 0 }, (_, i) => ex.sw_out_byte(i));
const ssrHtml = new TextDecoder().decode(readOut(ex.sw_ssr_html()));
assert.equal(ssrHtml.includes("<!--"), false, "zero-marker SSR must emit ZERO <!-- comments!");
assert.ok(ssrHtml.includes("<p>café World<span>!</span></p>"), "adjacent UTF-8 texts + trailing sibling render cleanly in SSR HTML");

const doc = makeDoc();
const hostRoot = doc.createElement("sw-island");
// Build the exact DOM tree a browser HTML parser creates from ssrHtml:
const sec = doc.createElement("section"); sec.setAttribute("class", "vdom-demo");
const pEl = doc.createElement("p");
const mergedText = doc.createTextNode("café World"); // Single coalesced Text node (UTF-16 len 10)!
const bangSpan = doc.createElement("span");
bangSpan.appendChild(doc.createTextNode("!"));
pEl.appendChild(mergedText);
pEl.appendChild(bangSpan);
const memoDiv = doc.createElement("div"); memoDiv.setAttribute("class", "memo-panel");
memoDiv.appendChild(doc.createTextNode("memo-v1-p0"));
const ulEl = doc.createElement("ul");
const initialRows = {};
for (const [k, b, l] of [["a","A","Alpha"],["b","B","Beta"],["c","C","Gamma"],["d","D","Delta"],["e","E","Epsilon"]]) {
  const li = doc.createElement("li"); li.setAttribute("class", "sw-row");
  const s1 = doc.createElement("span"); s1.setAttribute("class", "sw-badge"); s1.appendChild(doc.createTextNode(b));
  const s2 = doc.createElement("span"); s2.setAttribute("class", "sw-label"); s2.appendChild(doc.createTextNode(l));
  li.appendChild(s1); li.appendChild(s2);
  ulEl.appendChild(li);
  initialRows[k] = li;
}
sec.appendChild(pEl); sec.appendChild(memoDiv); sec.appendChild(ulEl);
hostRoot.appendChild(sec);

const vdomHost = api.createVdomHost(hostRoot);

// Step 0: Zero-marker SSR DOM adoption -> MUST reuse exact JS DOM references (`===`), split UTF-16 text, AND keep trailing <span> aligned!
const r0 = vdomHost.apply(readOut(ex.sw_run_step(0)));
assert.equal(r0.rejected, 0);
assert.equal(hostRoot.firstElementChild, sec, "root <section> adopted by identity (===)");
assert.equal(pEl.childNodes.length, 3, "coalesced UTF-16 text split cleanly without misaligning trailing <span>");
assert.equal(pEl.childNodes[0], mergedText, "left half reuses exact original Text node");
assert.equal(pEl.childNodes[0].textContent, "café ");
assert.equal(pEl.childNodes[1].textContent, "World");
assert.equal(pEl.childNodes[2], bangSpan, "trailing <span> adopted by exact === identity!");
assert.equal(bangSpan.textContent, "!");

// Step 1: Keyed move [a,b,c,d,e] -> [e,a,b,c,d]: EXACTLY 1 move, 4 LIS-anchored, View.memo skipped!
const r1 = vdomHost.apply(readOut(ex.sw_run_step(1)));
const step1Moves = ex.sw_stat_moved();
assert.equal(step1Moves, 1, "LIS must emit exactly 1 move");
assert.equal(ex.sw_stat_anchored(), 4, "LIS must anchor 4 items");
assert.equal(ex.sw_stat_memo_skips(), 1, "View.memo must skip unchanged panel in O(1)");
assert.equal(r1.moves, 1);
assert.deepEqual(ulEl.childNodes.map(li => li.childNodes[0].textContent), ["E", "A", "B", "C", "D"]);
// Every single <li> preserved exact DOM identity!
assert.equal(ulEl.childNodes[0], initialRows.e);
assert.equal(ulEl.childNodes[1], initialRows.a);
assert.equal(ulEl.childNodes[4], initialRows.d);
// Memo panel was skipped so text stayed at original adopted value (proving zero child visit!)
assert.equal(memoDiv.textContent, "memo-v1-p0");

const nodesBeforeStep2 = vdomHost.nodes.size;
// Step 2: Delete b,c + insert x,y via auto template cloning + reorder e!
const r2 = vdomHost.apply(readOut(ex.sw_run_step(2)));
assert.equal(ex.sw_stat_templates_defined(), 1, "auto template cloning must define 1 shared row template");
assert.equal(ex.sw_stat_clones(), 2, "2 inserted rows must be cloned via cloneNode(true)");
assert.equal(ex.sw_stat_memo_skips(), 1, "View.memo still skipped");
assert.equal(r2.clones, 2);
// Removing rows b & c (each 5 nodes: li + 2 spans + 2 texts) and cloning x & y (5 nodes each) must NOT leak old IDs in Map!
assert.equal(vdomHost.nodes.size, nodesBeforeStep2, "removed subtree descendant dom_ids must be freed from nodes Map");
assert.deepEqual(ulEl.childNodes.map(li => li.childNodes[0].textContent + ":" + li.childNodes[1].textContent),
  ["A:Alpha", "X:Xenon", "D:Delta", "Y:Yttrium", "E:Epsilon"]);
assert.equal(ulEl.childNodes[0], initialRows.a);
assert.equal(ulEl.childNodes[2], initialRows.d);
assert.equal(ulEl.childNodes[4], initialRows.e);
const clonedRowX = ulEl.childNodes[1];

// Step 3: Mutate text inside cloned row X AND bump memo_ver 1 -> 2!
const r3 = vdomHost.apply(readOut(ex.sw_run_step(3)));
assert.equal(ex.sw_stat_memo_skips(), 0, "memo_ver bump invalidates memo cleanly");
assert.equal(ulEl.childNodes[1], clonedRowX, "cloned row X reused in place!");
assert.equal(clonedRowX.childNodes[0].textContent, "X2", "cloned child text reconciled in place!");
assert.equal(clonedRowX.childNodes[1].textContent, "Xenon-Updated");
assert.equal(memoDiv.textContent, "memo-v2-p3");

// Step 4: Defense-in-depth: forged SWOP v2 XSS ops (<script>, onclick, javascript: href) must be rejected!
const forgedV2 = {
  version: 2,
  strings: [],
  ops: [
    [3, 999, "script"],
    [11, 1, "onclick", "alert(1)"],
    [11, 1, "href", "javascript:alert(1)"],
    [11, 1, "style", "color:red"],
    [5, 99, "iframe", "", []],
  ],
};
const rForge = vdomHost.apply(forgedV2);
assert.equal(rForge.applied, 0, "forged SWOP v2 XSS ops must apply ZERO ops");
assert.equal(rForge.rejected, 5, "all 5 forged SWOP v2 XSS ops must be rejected");
// Unbounded template nch=0x0fffffff in raw SWOP v2 binary must throw cleanly (no OOM)!
assert.throws(() => api.decodeVdom(new Uint8Array([0x53, 0x57, 0x4f, 0x02, 2, 2, 108, 105, 0, 1, 5, 1, 0, 1, 0xff, 0xff, 0xff, 0x7f])));

console.log(JSON.stringify({
  ok: true,
  vdom_wasm_bytes: wasmBytes.length,
  vdom_wasm_gz_bytes: require("node:zlib").gzipSync(wasmBytes).length,
  ssr_markers: 0,
  step1_moves: step1Moves,
  step2_template_clones: r2.clones,
}));
"""

NODE_SLOTS_HMR_HARNESS = r"""
const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");
const zlib = require("node:zlib");

const [slotsJsPath, v2JsPath, islandJsPath, slotsV1Path, slotsV2Path, hmrV1Path, hmrV2Path] = process.argv.slice(1);
const slotsJs = fs.readFileSync(slotsJsPath, "utf8");
const v2Js = fs.readFileSync(v2JsPath, "utf8");
const islandJs = fs.readFileSync(islandJsPath, "utf8");

const slotsV1Bytes = fs.readFileSync(slotsV1Path);
const slotsV2Bytes = fs.readFileSync(slotsV2Path);
const hmrV1Bytes = fs.readFileSync(hmrV1Path);
const hmrV2Bytes = fs.readFileSync(hmrV2Path);

for (const [label, bs] of [["slots_v1", slotsV1Bytes], ["slots_v2", slotsV2Bytes], ["hmr_v1", hmrV1Bytes], ["hmr_v2", hmrV2Bytes]]) {
  assert.equal(WebAssembly.validate(bs), true, `${label} valid wasm`);
  assert.deepEqual(WebAssembly.Module.imports(new WebAssembly.Module(bs)), [], `${label} zero WASI imports`);
}

const sb = { TextDecoder, TextEncoder, Uint8Array, Float32Array, DataView, Array, Error, RegExp, String, Set, Map, Math, JSON, Boolean, Number, Promise, globalThis: {} };
vm.runInNewContext(slotsJs, sb);
vm.runInNewContext(v2Js, sb);
vm.runInNewContext(islandJs, sb);
const slotsApi = sb.globalThis.__sweatSlots;
const v2Api = sb.globalThis.__sweatWebV2;
const islApi = sb.globalThis.__sweatIsland;

// 1. VDOM-free `slots` island with zero-marker structural child paths [[0], [1]]!
function makeSlotEl(tag) {
  const attrs = new Map();
  return {
    tagName: tag, attrs, textContent: "", childNodes: [],
    getAttribute(k) { return attrs.has(k) ? attrs.get(k) : null; },
    setAttribute(k, v) { attrs.set(k, String(v)); },
    removeAttribute(k) { attrs.delete(k); },
  };
}
const slotRoot = makeSlotEl("sw-island");
slotRoot.setAttribute("data-sw-props", "5");
const slot0 = makeSlotEl("span"); // path [0] -> count text
const slot1 = makeSlotEl("button"); // path [1] -> visibility when count > 0
slotRoot.childNodes.push(slot0, slot1);

const sv1Ex = new WebAssembly.Instance(new WebAssembly.Module(slotsV1Bytes), {}).exports;
const liveSlots = slotsApi.hydrateSlots(slotRoot, sv1Ex, [[0], [1]]);
assert.equal(slot0.textContent, "5");
assert.equal(slot1.getAttribute("hidden"), null);

// Change step to 3, increment twice -> 5 + 3 + 3 = 11!
liveSlots.dispatch(1, "s", "3");
liveSlots.dispatch(1, "+", "");
liveSlots.dispatch(1, "+", "");
assert.equal(slot0.textContent, "11");

// Hot-swap slots v1 -> slots v2 (v2 doubles step on restore or keeps exact state!)
const sv2Ex = new WebAssembly.Instance(new WebAssembly.Module(slotsV2Bytes), {}).exports;
const slotSwap = v2Api.hotSwapIsland(slotRoot, sv1Ex, sv2Ex, (patch) => slotsApi.applySlots(liveSlots.slots, patch));
assert.equal(slotSwap.mode, "restored");
assert.equal(slotSwap.snapshotBytes, 16);
assert.equal(slot0.textContent, "11", "slots HMR must preserve count=11 across wasm hot-swap");
// Dispatch '+' on v2 -> preserves step=3 -> 14!
sv2Ex.sw_in_reset();
sv2Ex.sw_in_push(43); // '+'
const nAfter = sv2Ex.sw_event(1, 1, 0);
slotsApi.applySlots(liveSlots.slots, Uint8Array.from({ length: nAfter }, (_, i) => sv2Ex.sw_out_byte(i)));
assert.equal(slot0.textContent, "14", "slots HMR must preserve step=3 across wasm hot-swap");

// 1b. Bit-flip in slots snapshot payload bytes 4..11 must fail FNV-32 checksum -> fallback_mount!
{
  const snapLen = sv2Ex.sw_snapshot() >>> 0;
  assert.equal(snapLen, 16);
  const flipped = Uint8Array.from({ length: snapLen }, (_, i) => sv2Ex.sw_out_byte(i));
  flipped[5] ^= 0x01;
  const badSnapOld = { sw_snapshot: () => flipped.length, sw_out_byte: (i) => flipped[i] };
  const sv3Ex = new WebAssembly.Instance(new WebAssembly.Module(slotsV2Bytes), {}).exports;
  const flipSwap = v2Api.hotSwapIsland(slotRoot, badSnapOld, sv3Ex, (patch) => slotsApi.applySlots(liveSlots.slots, patch));
  assert.equal(flipSwap.mode, "fallback_mount", "bit-flipped slots snapshot must fail checksum and fallback!");
  assert.equal(slot0.textContent, "5");
}

// 1c. I32.MIN (-2147483648) prop must NOT trap in slots wasm, and SWEAT_SLOTS_JS must block cross-origin data-sw-sse!
{
  const minRoot = makeSlotEl("sw-island");
  minRoot.setAttribute("data-sw-props", "-2147483648");
  const minSlot0 = makeSlotEl("span");
  const minSlot1 = makeSlotEl("button");
  minRoot.childNodes.push(minSlot0, minSlot1);
  const minEx = new WebAssembly.Instance(new WebAssembly.Module(slotsV1Bytes), {}).exports;
  const minLive = slotsApi.hydrateSlots(minRoot, minEx, [[0], [1]]);
  assert.equal(minSlot0.textContent, "-2147483648", "I32.MIN must render without trapping");
  const badSseRes = slotsApi.applySlots(minLive.slots, {
    version: 1,
    ops: [
      [2, 0, "data-sw-sse", "https://evil.example/sse"],
      [2, 0, "data-sw-sse", "/%2f%2fevil.com"],
      [2, 0, "data-sw-dev-reload", "/posts/../../admin"],
    ],
  });
  assert.equal(badSseRes.applied, 0);
  assert.equal(badSseRes.rejected, 3);
}

// 2. Full named-field StateSnapshot HMR (v1 -> v2 schema migration + focus/selection/scroll preservation!)
const doc = { activeElement: null };
const targets = new Map();
const hmrRoot = {
  ownerDocument: doc,
  scrollTop: 0,
  scrollLeft: 0,
  attrs: new Map([["data-sw-props", "10"]]),
  getAttribute(k) { return this.attrs.has(k) ? this.attrs.get(k) : null; },
  setAttribute(k, v) { this.attrs.set(k, String(v)); },
  querySelector(sel) {
    const m = sel.match(/^\[data-sw-target="([^"]+)"\]$/);
    return m ? (targets.get(m[1]) || null) : null;
  },
  contains(el) { return el === this || Array.from(targets.values()).includes(el); },
};
const elStatus = { textContent: "", attrs: new Map(), getAttribute(k){return this.attrs.get(k)||null}, setAttribute(k,v){this.attrs.set(k,String(v))} };
const elInput = {
  value: "", focused: false, selectionStart: 0, selectionEnd: 0,
  attrs: new Map([["data-sw-target", "note-input"]]),
  getAttribute(k) { return this.attrs.get(k) || null; },
  setAttribute(k, v) { this.attrs.set(k, String(v)); },
  focus() { this.focused = true; doc.activeElement = this; },
  setSelectionRange(a, b) { this.selectionStart = a; this.selectionEnd = b; },
};
targets.set("status", elStatus);
targets.set("note-input", elInput);

const h1Ex = new WebAssembly.Instance(new WebAssembly.Module(hmrV1Bytes), {}).exports;
const h1Live = islApi.hydrateInstance(hmrRoot, h1Ex);
assert.equal(elStatus.textContent, "v1:count=10;note=init");
h1Live.dispatch(1, "inc", "");
h1Live.dispatch(1, "inc", "");
h1Live.dispatch(2, "note", "live-draft");
assert.equal(elStatus.textContent, "v1:count=12;note=live-draft");

// Simulate user focus + cursor selection + scroll position before HMR hot-swap
elInput.focus();
elInput.setSelectionRange(2, 6);
hmrRoot.scrollTop = 140;

const h2Ex = new WebAssembly.Instance(new WebAssembly.Module(hmrV2Bytes), {}).exports;
const swapRes = v2Api.hotSwapIsland(hmrRoot, h1Ex, h2Ex, (patch) => islApi.applySwop(hmrRoot, patch));
assert.equal(swapRes.mode, "restored");
assert.equal(swapRes.focusRestored, true);
assert.equal(elStatus.textContent, "v2-hot:count=12;note=live-draft", "v2 code must render immediately with v1 live state!");
assert.equal(elInput.value, "live-draft");
assert.equal(elInput.focused, true);
assert.equal(elInput.selectionStart, 2);
assert.equal(elInput.selectionEnd, 6);
assert.equal(hmrRoot.scrollTop, 140);

// 3. Corrupted, oversized (>16KB), AND CSS-selector-injected focus targets must safely fallback without throwing!
const badOld = {
  sw_snapshot() { return 6; },
  sw_out_byte(i) { return [0x53, 0x57, 0x48, 0x01, 0xff, 0xff][i]; },
};
const h2Fresh = new WebAssembly.Instance(new WebAssembly.Module(hmrV2Bytes), {}).exports;
const fbRes = v2Api.hotSwapIsland(hmrRoot, badOld, h2Fresh, (patch) => islApi.applySwop(hmrRoot, patch));
assert.equal(fbRes.mode, "fallback_mount");
assert.equal(elStatus.textContent, "v2-hot:count=10;note=init");

// Oversized 20KB snapshot (exceeds SW_IN_CAP=16384) must cleanly fall back instead of throwing sweat-v2:wasm-in!
const hugeOld = { sw_snapshot() { return 20000; }, sw_out_byte() { return 0x41; } };
let badQueryCalled = false;
const evilFocusEl = {
  getAttribute(k) { return k === "data-sw-target" ? 'x"], input[type="password' : null; },
};
doc.activeElement = evilFocusEl;
const origQS = hmrRoot.querySelector.bind(hmrRoot);
hmrRoot.querySelector = (sel) => {
  if (sel.includes("password")) badQueryCalled = true;
  return origQS(sel);
};
const h2Huge = new WebAssembly.Instance(new WebAssembly.Module(hmrV2Bytes), {}).exports;
const hugeRes = v2Api.hotSwapIsland(hmrRoot, hugeOld, h2Huge, (patch) => islApi.applySwop(hmrRoot, patch));
assert.equal(hugeRes.mode, "fallback_mount");
assert.equal(hugeRes.focusRestored, false);
assert.equal(badQueryCalled, false, "CSS selector injection in focusTarget must never reach querySelector!");

console.log(JSON.stringify({
  ok: true,
  slots_wasm_bytes: slotsV1Bytes.length,
  slots_wasm_gz_bytes: zlib.gzipSync(slotsV1Bytes).length,
  slots_js_bytes: Buffer.byteLength(slotsJs, "utf8"),
  slots_js_gz_bytes: zlib.gzipSync(Buffer.from(slotsJs, "utf8")).length,
  hmr_wasm_bytes: hmrV2Bytes.length,
  snapshot_bytes: swapRes.snapshotBytes,
}));
"""

NODE_MOTION_CLIENT_MEDIA_HARNESS = r"""
const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");

const [v2JsPath, motionWasmPath, mediaWasmPath] = process.argv.slice(1);
const v2Js = fs.readFileSync(v2JsPath, "utf8");
const motionBytes = fs.readFileSync(motionWasmPath);
const mediaBytes = fs.readFileSync(mediaWasmPath);

assert.equal(WebAssembly.validate(motionBytes), true);
assert.equal(WebAssembly.validate(mediaBytes), true);
assert.deepEqual(WebAssembly.Module.imports(new WebAssembly.Module(motionBytes)), []);
assert.deepEqual(WebAssembly.Module.imports(new WebAssembly.Module(mediaBytes)), []);

const sb = { TextDecoder, TextEncoder, Uint8Array, Float32Array, DataView, Array, Error, RegExp, String, Set, Map, Math, JSON, Boolean, Promise, globalThis: {} };
vm.runInNewContext(v2Js, sb);
const api = sb.globalThis.__sweatWebV2;

const readOut = (ex, n) => Uint8Array.from({ length: n >>> 0 }, (_, i) => ex.sw_out_byte(i));

// 1. Dirty-spring physics + Presence + reduced_motion in compiled wasm32!
const mEx = new WebAssembly.Instance(new WebAssembly.Module(motionBytes), {}).exports;
const cardEl = { style: {}, attrs: new Map(), setAttribute(k,v){this.attrs.set(k,v)}, removeAttribute(k){this.attrs.delete(k)} };
const drawerEl = { style: {}, attrs: new Map(), setAttribute(k,v){this.attrs.set(k,v)}, removeAttribute(k){this.attrs.delete(k)} };
const root = { querySelector(sel) { return sel.includes('"card"') ? cardEl : sel.includes('"drawer"') ? drawerEl : null; } };

const fullPatch = readOut(mEx, mEx.sw_motion_demo(0));
const fullTicks = mEx.sw_settled_ticks();
assert.ok(fullTicks > 5 && fullTicks < 250, `expected smooth multi-tick convergence, got ${fullTicks}`);
const mRes = api.applyMotion(root, fullPatch);
assert.equal(mRes.applied, 3);
assert.ok(cardEl.style.transform.includes("translate3d(120.000px,60.000px,0)"), cardEl.style.transform);
assert.equal(drawerEl.attrs.has("hidden"), true, "exited Presence must set hidden attribute");

// Reduced motion snaps in 1 tick!
const rmPatch = readOut(mEx, mEx.sw_motion_demo(1));
assert.equal(mEx.sw_settled_ticks(), 1, "reduced_motion must snap in 1 tick");
api.applyMotion(root, rmPatch);

// 2. ClientRouter typed params + lazy Cmd execution (fetch, SSE, pushState, RAF, focus)
const cmdBytes = readOut(mEx, mEx.sw_router_cmds_demo());
const dispatched = [];
const pushedUrls = [];
const sseOpened = [];
let focused = false;
const commentBox = { focus() { focused = true; } };
const env = {
  root: { querySelector(s) { return s.includes('"comment-box"') ? commentBox : null; } },
  dispatch(k, a, v) { dispatched.push([k, a, v]); },
  fetch(url, opts) {
    assert.equal(url, "/api/posts/99");
    assert.equal(opts.method, "GET");
    assert.equal(opts.headers.Accept, "application/json");
    return Promise.resolve({ text: () => Promise.resolve('{"id":99}') });
  },
  EventSource: class MockES {
    constructor(url) { this.url = url; this.ls = {}; sseOpened.push(url); }
    addEventListener(ev, fn) { this.ls[ev] = fn; }
    emit(ev, data) { this.ls[ev] && this.ls[ev]({ data }); }
    close() {}
  },
  history: { pushState(_s, _t, u) { pushedUrls.push(u); }, replaceState() {} },
  requestAnimationFrame(fn) { fn(16.67); },
};
const cmdRes = api.executeCmds(cmdBytes, env);
assert.equal(cmdRes.executed, 5, "all 5 safe cmds executed, unsafe cross-origin SSE dropped");
assert.deepEqual(pushedUrls, ["/posts/99"]);
assert.deepEqual(sseOpened, ["/events/post-99"]);
assert.equal(focused, true);
env.streams.get(7).emit("update", "live-comment");

// 3. Browser Media Bridges: Canvas2D, WebGL2, and WebAudio/AudioWorklet from real wasm32!
const medEx = new WebAssembly.Instance(new WebAssembly.Module(mediaBytes), {}).exports;
const c2dLog = [];
const glLog = [];
const audLog = [];
const providers = {
  getCanvas2d(t) {
    assert.equal(t, "stage");
    return {
      clearRect: (...a) => c2dLog.push(["clearRect", ...a]),
      fillRect: (...a) => c2dLog.push(["fillRect", ...a]),
      fillText: (...a) => c2dLog.push(["fillText", ...a]),
      set fillStyle(v) { c2dLog.push(["fillStyle", v]); },
      set font(v) { c2dLog.push(["font", v]); },
    };
  },
  getWebGl2(t) {
    assert.equal(t, "gl-stage");
    return {
      VERTEX_SHADER: 35633, FRAGMENT_SHADER: 35632, ARRAY_BUFFER: 34962, STATIC_DRAW: 35044, FLOAT: 5126,
      viewport: (...a) => glLog.push(["viewport", ...a]),
      clearColor: (...a) => glLog.push(["clearColor", ...a]),
      clear: (m) => glLog.push(["clear", m]),
      createShader: (ty) => ({ ty }),
      shaderSource: () => {},
      compileShader: () => {},
      createProgram: () => ({ id: "prog" }),
      attachShader: () => {},
      linkProgram: () => glLog.push(["linkProgram"]),
      useProgram: (p) => glLog.push(["useProgram", p.id]),
      createBuffer: () => ({ id: "buf" }),
      bindBuffer: () => {},
      bufferData: (_t, arr) => glLog.push(["bufferData", arr.length]),
      enableVertexAttribArray: (loc) => glLog.push(["enableAttrib", loc]),
      vertexAttribPointer: (...a) => glLog.push(["attribPtr", a[0], a[1]]),
      getUniformLocation: (_p, n) => n,
      uniform1f: (loc, v) => glLog.push(["uniform1f", loc, v]),
      drawArrays: (...a) => glLog.push(["drawArrays", ...a]),
    };
  },
  getAudio(t) {
    assert.equal(t, "main-audio");
    return {
      currentTime: 0,
      destination: { kind: "destination" },
      createOscillator: () => ({
        kind: "osc", type: "", frequency: { value: 0, linearRampToValueAtTime(v, t_) { audLog.push(["rampFreq", v, t_]); } },
        connect(d) { audLog.push(["connect", "osc", d.kind]); },
        start(w) { audLog.push(["start", w]); },
      }),
      createGain: () => ({
        kind: "gain", gain: { value: 1 },
        connect(d) { audLog.push(["connect", "gain", d.kind]); },
      }),
      audioWorklet: {
        addModule(u) {
          assert.equal(arguments.length, 1, "AudioWorklet.addModule must be called with 1 arg (spec-compliant)");
          audLog.push(["addModule", u]);
        },
      },
    };
  },
  createWorkletNode(_ac, pn) {
    audLog.push(["createWorklet", pn]);
    return { kind: "worklet", port: { postMessage(msg) { audLog.push(["workletMsg", msg.key, msg.value]); } } };
  },
};

const rC2d = api.applyMedia(readOut(medEx, medEx.sw_emit_canvas2d()), providers);
assert.equal(rC2d.domain, 1);
assert.equal(rC2d.applied, 4);
assert.ok(c2dLog.some(x => x[0] === "fillStyle" && x[1].startsWith("rgba(200,255,46,")));
assert.ok(c2dLog.some(x => x[0] === "fillText" && x[1] === "Sweat Web v2"));

const rGl = api.applyMedia(readOut(medEx, medEx.sw_emit_webgl2()), providers);
assert.equal(rGl.domain, 2);
assert.equal(rGl.applied, 9);
assert.ok(glLog.some(x => x[0] === "bufferData" && x[1] === 6));
assert.ok(glLog.some(x => x[0] === "uniform1f" && x[1] === "u_time" && x[2] === 2.5));
assert.ok(glLog.some(x => x[0] === "drawArrays" && x[1] === 4 && x[3] === 3));

const rAud = api.applyMedia(readOut(medEx, medEx.sw_emit_webaudio()), providers);
assert.equal(rAud.domain, 3);
assert.equal(rAud.applied, 9);
assert.ok(audLog.some(x => x[0] === "addModule" && x[1] === "/assets/worklets/dsp.js"));
assert.ok(audLog.some(x => x[0] === "workletMsg" && x[1] === "cutoff" && x[2] === 1800));

// 4. Adversarial wire bounds: truncated motion/media, NaN, trailing bytes, WebGL2 huge buffer cnt, cross-origin fetch/SSE
assert.throws(() => api.applyMotion(root, new Uint8Array([0x53, 0x57, 0x41, 0x01, 1, 1, 4, 99, 97, 114, 100, 0, 0, 0, 0, 0, 0, 0xf8, 0x7f])), "NaN opacity must fail");
assert.throws(() => api.applyMedia(new Uint8Array([0x53, 0x57, 0x4d, 0x01, 2, 2, 103, 108, 1, 6, 1, 0xff, 0xff, 0xff, 0x7f]), providers), "WebGL2 huge buffer cnt must fail before Float32Array alloc");
assert.equal(api.safeSameOrigin("/%2f%2fevil.com"), false);
assert.equal(api.safeSameOrigin("/posts/../../admin"), false);
assert.equal(api.safeSameOrigin("\n/ok"), false);
assert.equal(api.safeSameOrigin("https://evil.example/exfil"), false);
const badCmdRes = api.executeCmds([
  { op: "fetch", id: 1, method: "GET", url: "https://evil.example/exfil", headers: {}, body: "", onOk: "a", onErr: "b" },
  { op: "fetch", id: 2, method: "TRACE", url: "/ok", headers: {}, body: "", onOk: "a", onErr: "b" },
  { op: "sse_connect", id: 3, url: "/%2f%2fevil.com", event: "m", onMsg: "a", onErr: "b" },
  { op: "navigate", url: "/posts/../../admin", replace: false },
], env);
assert.equal(badCmdRes.executed, 0, "unsafe cross-origin/traversal/method cmds must execute ZERO ops");

setImmediate(() => {
  assert.ok(dispatched.some(d => d[1] === "post_loaded" && d[2] === '{"id":99}'));
  assert.ok(dispatched.some(d => d[1] === "post_sse" && d[2] === "live-comment"));
  assert.ok(dispatched.some(d => d[1] === "raf_tick"));
  console.log(JSON.stringify({
    ok: true,
    full_ticks: fullTicks,
    c2d_ops: rC2d.applied,
    gl2_ops: rGl.applied,
    audio_ops: rAud.applied,
  }));
});
"""

NODE_EDGE_WORKER_HARNESS = r"""
const assert = require("node:assert/strict");
const fs = require("node:fs");
const { pathToFileURL } = require("node:url");

const [workerMjsPath, edgeWasmPath] = process.argv.slice(1);
const edgeWasmBytes = fs.readFileSync(edgeWasmPath);
assert.equal(WebAssembly.validate(edgeWasmBytes), true, "edge_ssr.wasm must pass WebAssembly.validate");
assert.deepEqual(WebAssembly.Module.imports(new WebAssembly.Module(edgeWasmBytes)), [], "edge_ssr.wasm must have ZERO WASI imports");

(async () => {
  const mod = await import(pathToFileURL(workerMjsPath).href);
  const worker = mod.default;
  assert.equal(typeof worker.fetch, "function");

  const mockAssets = {
    async fetch(req) {
      const p = new URL(req.url).pathname;
      if (p === "/assets/app.js.br") return new Response("BROTLI_BYTES", { status: 200, headers: { "Content-Type": "application/octet-stream" } });
      if (p === "/assets/app.js.gz") return new Response("GZIP_BYTES", { status: 200, headers: { "Content-Type": "application/gzip" } });
      if (p === "/assets/app.js") return new Response("RAW_JS", { status: 200, headers: { "Content-Type": "application/javascript" } });
      return new Response("not found", { status: 404 });
    },
  };
  const env = { SSR_WASM: new WebAssembly.Module(edgeWasmBytes), ASSETS: mockAssets };

  // 1. Inline root route + strict CSP + ETag/304
  const rHome = await worker.fetch(new Request("https://demo.sweat.sh/"), env, {});
  assert.equal(rHome.status, 200);
  assert.ok(rHome.headers.get("content-security-policy").includes("script-src 'self' 'wasm-unsafe-eval'"));
  assert.equal(rHome.headers.get("x-frame-options"), "DENY");
  assert.equal(rHome.headers.get("vary"), "Accept-Encoding");
  const homeEtag = rHome.headers.get("etag");
  assert.ok(homeEtag);
  const rHome304 = await worker.fetch(new Request("https://demo.sweat.sh/", { headers: { "If-None-Match": homeEtag } }), env, {});
  assert.equal(rHome304.status, 304);

  // 2. Design CSS from single-source design.scfg
  const rCss = await worker.fetch(new Request("https://demo.sweat.sh/assets/design.css"), env, {});
  assert.equal(rCss.status, 200);
  const css = await rCss.text();
  assert.ok(css.includes("--sw-accent:"));

  // 3. Health endpoint
  const rHealth = await worker.fetch(new Request("https://demo.sweat.sh/health"), env, {});
  assert.equal(rHealth.status, 200);
  const hJson = await rHealth.json();
  assert.equal(hJson.runtime, "wintercg");

  // 4. Freestanding Sweat wasm32 Edge SSR execution!
  const rPing = await worker.fetch(new Request("https://demo.sweat.sh/api/edge-ping"), env, {});
  assert.equal(rPing.status, 200);
  assert.deepEqual(await rPing.json(), { ok: true, engine: "sweat-wasm32-edge" });
  const rEdgeHtml = await worker.fetch(new Request("https://demo.sweat.sh/edge"), env, {});
  assert.equal(rEdgeHtml.status, 200);
  assert.ok((await rEdgeHtml.text()).includes("Sweat WASM32 Edge SSR"));

  // 5. Brotli & Gzip Accept-Encoding q-value negotiation + exact MIME Content-Type (safe under nosniff!)
  const rBr = await worker.fetch(new Request("https://demo.sweat.sh/assets/app.js", { headers: { "Accept-Encoding": "gzip, br" } }), env, {});
  assert.equal(rBr.status, 200);
  assert.equal(rBr.headers.get("content-encoding"), "br");
  assert.equal(rBr.headers.get("content-type"), "application/javascript; charset=utf-8");
  assert.equal(await rBr.text(), "BROTLI_BYTES");
  // br;q=0 must NOT select brotli; must select gzip!
  const rBrZero = await worker.fetch(new Request("https://demo.sweat.sh/assets/app.js", { headers: { "Accept-Encoding": "br;q=0, gzip" } }), env, {});
  assert.equal(rBrZero.status, 200);
  assert.equal(rBrZero.headers.get("content-encoding"), "gzip");
  assert.equal(rBrZero.headers.get("content-type"), "application/javascript; charset=utf-8");
  assert.equal(await rBrZero.text(), "GZIP_BYTES");
  // x-abracadabra must NOT false-match "br"!
  const rAbra = await worker.fetch(new Request("https://demo.sweat.sh/assets/app.js", { headers: { "Accept-Encoding": "x-abracadabra" } }), env, {});
  assert.equal(rAbra.status, 200);
  assert.equal(rAbra.headers.get("content-encoding"), null);
  assert.equal(await rAbra.text(), "RAW_JS");
  // POST to static asset must NOT be rewritten to GET!
  const rPostAsset = await worker.fetch(new Request("https://demo.sweat.sh/assets/app.js", {
    method: "POST",
    headers: { Origin: "https://demo.sweat.sh", "Accept-Encoding": "br" },
  }), env, {});
  assert.equal(rPostAsset.status, 404);

  // 6. Fail-closed CSRF Origin/Referer/Sec-Fetch-Site checks + encoded path traversal + >2KB body 413 + edge wasm bounds!
  for (const hdrs of [
    { Origin: "https://evil.example" },
    { Origin: "" },
    { Referer: "https://evil.example/csrf.html" },
    {}, // No Origin, Referer, or Sec-Fetch-Site: same-origin -> fail closed 403!
  ]) {
    const rCsrf = await worker.fetch(new Request("https://demo.sweat.sh/api/edge-ping", { method: "POST", headers: hdrs }), env, {});
    assert.equal(rCsrf.status, 403, `expected 403 CSRF for headers ${JSON.stringify(hdrs)}`);
    assert.equal((await rCsrf.json()).error, "csrf_origin_mismatch");
  }
  const rTrav1 = await worker.fetch(new Request("https://demo.sweat.sh/assets/..%2fsecret.js"), env, {});
  assert.equal(rTrav1.status, 400, "encoded slash traversal must return 400");
  const rTrav2 = await worker.fetch({ url: "https://demo.sweat.sh/assets/%2e%2e/secret.js", method: "GET", headers: new Headers() }, env, {});
  assert.equal(rTrav2.status, 400, "raw un-normalized %2e%2e traversal must return 400");
  const rBig = await worker.fetch(new Request("https://demo.sweat.sh/api/edge-ping", {
    method: "POST",
    headers: { Origin: "https://demo.sweat.sh" },
    body: "x".repeat(3000),
  }), env, {});
  assert.equal(rBig.status, 413, ">2KB edge wasm body must return 413 cleanly");
  // Direct sw_edge_handle(0xffffffff, 0xffffffff, 0) must NOT trap unreachable!
  const rawEx = new WebAssembly.Instance(env.SSR_WASM, {}).exports;
  rawEx.sw_in_reset();
  assert.equal(rawEx.sw_edge_handle(0xffffffff, 0xffffffff, 0) >>> 0, 0xffffffff);

  console.log(JSON.stringify({ ok: true, edge_wasm_bytes: edgeWasmBytes.length }));
})().catch((e) => { console.error(e); process.exit(1); });
"""


def extract_swt_template(src_file: Path, fn_name: str) -> str:
    txt = src_file.read_text()
    marker = f"pub fn {fn_name}() -> String {{"
    i = txt.index(marker)
    start = txt.index('r###"', i) + 5
    end = txt.index('"###', start)
    return txt[start:end]


def main():
    parser = argparse.ArgumentParser()
    default_compiler = os.environ.get("SWEAT", str(ROOT / "build/sweat-stage2"))
    parser.add_argument("--compiler", default=default_compiler)
    args = parser.parse_args()
    compiler = Path(args.compiler).resolve()
    if not compiler.exists():
        raise SystemExit(f"compiler not found: {compiler}")

    (ROOT / "build").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="sweat-web-v2-test-", dir=ROOT / "build") as tmp:
        work = Path(tmp)

        # [1/7] Package invariants, zero-unsafe, zero leaks, zero lint warnings, zero-libc PIE build
        print("[1/7] Checking, linting, safety-auditing, leak-testing, and building sweat-web v2...")
        run([compiler, "check", KIT_DIR, "--no-cache"])
        lint = run([compiler, "lint", KIT_DIR, "--no-cache"])
        assert lint.stdout.strip() == "" and lint.stderr.strip() == "", f"lint warnings:\n{lint.stdout}\n{lint.stderr}"
        sa = run([compiler, "safety-audit", KIT_DIR, "--strict"])
        assert "0 safety-boundary finding(s)" in sa.stdout, sa.stdout
        assert "0 trusted assumption(s)" in sa.stdout, sa.stdout
        t_res = run([compiler, "test", KIT_DIR, "--no-cache", "--check-leaks", "--report-allocs"])
        assert "0 failed" in t_res.stdout and "memory leak" not in (t_res.stdout + t_res.stderr).lower(), t_res.stdout
        cli_bin = work / "sweat-web"
        run([compiler, "build", KIT_DIR, "--no-cache", "--release", "--strip", "--forbid-unsafe", "-o", cli_bin])
        assert_zero_libc_elf(cli_bin)
        print(f"    PASS: 100% @forbid(unsafe), 0 lint warnings, 0 leaks, PIE={cli_bin.stat().st_size // 1024} KiB")

        # Extract served JS runtimes directly from source modules
        v2_js_path = work / "sweat-v2.js"
        slots_js_path = work / "sweat-slots.js"
        island_js_path = work / "sweat-island.js"
        v2_src = (KIT_DIR / "src/runtime_v2.swt").read_text()
        v2_js = v2_src.split('r###"', 1)[1].split('"###', 1)[0]
        v2_js_path.write_text(v2_js)
        slots_src = (KIT_DIR / "src/slots.swt").read_text()
        slots_js = slots_src.split('r###"', 1)[1].split('"###', 1)[0]
        slots_js_path.write_text(slots_js)
        isl_src = (KIT_DIR / "src/island.swt").read_text()
        isl_js = isl_src.split('r###"', 1)[1].split('"###', 1)[0]
        island_js_path.write_text(isl_js)

        # [2/7] Deliverable 1: Zero-marker SSR adoption + 56B arena VTree + O(M log M) LIS + View.memo + auto template cloning
        print("[2/7] Testing VDOM arena Tree + zero-marker SSR adoption + O(M log M) LIS + View.memo + template cloning (wasm32 + Node)...")
        vdom_src = work / "vdom_demo.swt"
        vdom_src.write_text(VDOM_ISLAND_SWT)
        vdom_dist = work / "vdom-dist"
        vdom_bi = json.loads(run([cli_bin, "build-island", vdom_src, "--out", vdom_dist, "--compiler", compiler, "--json"]).stdout)
        assert vdom_bi["ok"] is True
        vdom_out = json.loads(run_node(NODE_VDOM_HARNESS, [v2_js_path, vdom_dist / vdom_bi["file"]]))
        assert vdom_out["ok"] is True and vdom_out["step1_moves"] == 1 and vdom_out["step2_template_clones"] == 2
        print(
            f"    PASS: vdom_demo.wasm={vdom_out['vdom_wasm_bytes']} B ({vdom_out['vdom_wasm_gz_bytes']} B gz), "
            f"0 SSR markers, LIS moves=1, auto template clones=2, View.memo O(1) skip verified in Node"
        )

        # [3/7] & [4/7] Deliverables 2 & 3: Ultra-small VDOM-free `slots` wasm32 + State-preserving WASM HMR
        print("[3/7] Compiling ultra-small VDOM-free `slots` wasm32 island + HMR v1/v2 islands...")
        slots_v1_src = work / "slots_v1.swt"
        slots_v1_src.write_text(extract_swt_template(KIT_DIR / "src/slots.swt", "render_slots_counter_island_swt"))
        slots_v1_wasm = work / "slots_v1.wasm"
        run([compiler, "build", slots_v1_src, "--target", "wasm32", "--release", "--forbid-unsafe", "--no-cache", "-o", slots_v1_wasm])

        slots_v2_src = work / "slots_v2.swt"
        slots_v2_src.write_text(slots_v1_src.read_text())
        slots_v2_wasm = work / "slots_v2.wasm"
        run([compiler, "build", slots_v2_src, "--target", "wasm32", "--release", "--forbid-unsafe", "--no-cache", "-o", slots_v2_wasm])

        hmr_v1_src = work / "hmr_v1.swt"
        hmr_v1_src.write_text(HMR_ISLAND_V1_SWT)
        hmr_v2_src = work / "hmr_v2.swt"
        hmr_v2_src.write_text(HMR_ISLAND_V2_SWT)
        hmr_v1_dist = work / "hmr-v1-dist"
        hmr_v2_dist = work / "hmr-v2-dist"
        hmr_v1_bi = json.loads(run([cli_bin, "build-island", hmr_v1_src, "--out", hmr_v1_dist, "--compiler", compiler, "--json"]).stdout)
        hmr_v2_bi = json.loads(run([cli_bin, "build-island", hmr_v2_src, "--out", hmr_v2_dist, "--compiler", compiler, "--json"]).stdout)
        assert hmr_v1_bi["ok"] and hmr_v2_bi["ok"]

        print("[4/7] Running live VDOM-free `slots` + State-preserving WASM HMR (`snapshot`/`restore`) verification in Node...")
        sh_out = json.loads(run_node(NODE_SLOTS_HMR_HARNESS, [
            slots_js_path, v2_js_path, island_js_path,
            slots_v1_wasm, slots_v2_wasm,
            hmr_v1_dist / hmr_v1_bi["file"], hmr_v2_dist / hmr_v2_bi["file"],
        ]))
        assert sh_out["ok"] is True
        assert sh_out["slots_wasm_bytes"] <= 8192, f"slots wasm unexpectedly large: {sh_out['slots_wasm_bytes']} B"
        print(
            f"    PASS: VDOM-free slots.wasm={sh_out['slots_wasm_bytes']} B ({sh_out['slots_wasm_gz_bytes']} B gz), "
            f"sweat-slots.js={sh_out['slots_js_bytes']} B ({sh_out['slots_js_gz_bytes']} B gz), "
            f"HMR v1->v2 state+focus+selection+scroll restored & corrupt fallback verified!"
        )

        # [5/7] & [6/7] Deliverables 4 & 5a: Motion + ClientRouter + Lazy Cmd + Canvas2D/WebGL2/WebAudio in wasm32 + Node
        print("[5/7] Testing dirty-spring motion + ClientRouter + lazy net/SSE Cmd + Canvas2D/WebGL2/WebAudio bridges (wasm32 + Node)...")
        mc_src = work / "motion_client.swt"
        mc_src.write_text(MOTION_CLIENT_ISLAND_SWT)
        mc_dist = work / "mc-dist"
        mc_bi = json.loads(run([cli_bin, "build-island", mc_src, "--out", mc_dist, "--compiler", compiler, "--json"]).stdout)
        assert mc_bi["ok"]

        med_src = work / "media_demo.swt"
        med_src.write_text(MEDIA_ISLAND_SWT)
        med_dist = work / "med-dist"
        med_bi = json.loads(run([cli_bin, "build-island", med_src, "--out", med_dist, "--compiler", compiler, "--json"]).stdout)
        assert med_bi["ok"]

        mcm_out = json.loads(run_node(NODE_MOTION_CLIENT_MEDIA_HARNESS, [
            v2_js_path, mc_dist / mc_bi["file"], med_dist / med_bi["file"],
        ]))
        assert mcm_out["ok"] is True
        print(
            f"    PASS: dirty-spring converged in {mcm_out['full_ticks']} ticks (1 tick reduced-motion), "
            f"ClientRouter+fetch+SSE+RAF cmds & Canvas2D({mcm_out['c2d_ops']})+WebGL2({mcm_out['gl2_ops']})+WebAudio/Worklet({mcm_out['audio_ops']}) verified!"
        )

        # [6/7] Deliverable 5b: SSG (HTML routes, sitemap.xml, robots.txt, _headers, zero-libc .gz)
        print("[6/7] Testing `sweat-web ssg` static site generation + zero-libc .gz precompression...")
        ssg_out = work / "ssg-dist"
        ssg_rep = json.loads(run([
            cli_bin, "ssg",
            "--out", ssg_out,
            "--base-url", "https://demo.sweat.sh",
            "--design", KIT_DIR / "templates/design.scfg",
            "--islands-dist", vdom_dist,
            "--json",
        ]).stdout)
        assert ssg_rep["routes"] == 2 and ssg_rep["gzip_files"] >= 4, ssg_rep
        for rel in [
            "index.html", "index.html.gz",
            "tokens/index.html", "tokens/index.html.gz",
            "assets/design.css", "assets/design.css.gz",
            "assets/tokens.json", "assets/sweat-v2.js", "assets/sweat-v2.js.gz",
            "assets/sweat-slots.js", "assets/sweat-slots.js.gz",
            "sitemap.xml", "sitemap.xml.gz",
            "robots.txt", "_headers", "ssg.manifest.json",
        ]:
            p = ssg_out / rel
            assert p.exists(), f"missing SSG artifact: {rel}"
        # Verify real gzip decompression matches raw file byte-for-byte!
        for raw_rel in ["index.html", "assets/design.css", "assets/sweat-v2.js", "sitemap.xml"]:
            raw_b = (ssg_out / raw_rel).read_bytes()
            gz_b = (ssg_out / (raw_rel + ".gz")).read_bytes()
            assert gzip.decompress(gz_b) == raw_b, f"gzip mismatch for {raw_rel}"
        sm_xml = (ssg_out / "sitemap.xml").read_text()
        import xml.etree.ElementTree as ET
        ET.fromstring(sm_xml)
        assert "<loc>https://demo.sweat.sh/</loc>" in sm_xml and "<loc>https://demo.sweat.sh/tokens</loc>" in sm_xml
        rb_txt = (ssg_out / "robots.txt").read_text()
        assert "Sitemap: https://demo.sweat.sh/sitemap.xml" in rb_txt
        hdrs_txt = (ssg_out / "_headers").read_text()
        assert "Vary: Accept-Encoding" in hdrs_txt and "immutable" in hdrs_txt and "wasm-unsafe-eval" in hdrs_txt

        # Broken WCAG contrast design must be rejected by `sweat-web ssg`!
        bad_design = work / "bad-wcag.toml"
        bad_design.write_text('extends = "studio-dark"\n[colors]\ntext_primary = "#0a0c10"\n')
        bad_ssg = run([cli_bin, "ssg", "--out", work / "ssg-bad", "--design", bad_design, "--json"], expected=1)
        assert json.loads(bad_ssg.stdout)["ok"] is False
        print(f"    PASS: SSG emitted {ssg_rep['routes']} routes, {ssg_rep['assets']} assets, {ssg_rep['gzip_files']} verified .gz files + sitemap/robots/_headers")

        # [7/7] Deliverable 5c: Cloudflare Worker / WinterCG Edge Adapter + real wasm32 SSR in Node.js!
        print("[7/7] Testing `sweat-web edge` Cloudflare Worker / WinterCG adapter + live wasm32 Edge SSR in Node...")
        edge_dir = work / "cf-worker"
        edge_rep = json.loads(run([
            cli_bin, "edge",
            "--out", edge_dir,
            "--name", "sweat-v2-edge",
            "--design", KIT_DIR / "templates/design.scfg",
            "--tier", "2",
            "--json",
        ]).stdout)
        assert edge_rep["ok"] is True
        assert (edge_dir / "worker.mjs").exists() and (edge_dir / "wrangler.toml").exists()
        assert 'name = "sweat-v2-edge"' in (edge_dir / "wrangler.toml").read_text()

        edge_wasm_src = work / "edge_ssr.swt"
        edge_wasm_src.write_text(extract_swt_template(KIT_DIR / "src/edge.swt", "render_edge_wasm_handler_swt"))
        edge_wasm_bin = work / "edge_ssr.wasm"
        run([compiler, "build", edge_wasm_src, "--target", "wasm32", "--release", "--forbid-unsafe", "--no-cache", "-o", edge_wasm_bin])

        edge_out = json.loads(run_node(NODE_EDGE_WORKER_HARNESS, [edge_dir / "worker.mjs", edge_wasm_bin]))
        assert edge_out["ok"] is True
        print(f"    PASS: WinterCG worker.mjs + wrangler.toml + edge_ssr.wasm ({edge_out['edge_wasm_bytes']} B, 0 WASI imports) + br/gz + CSRF verified in Node!")

    print("ALL_SWEAT_WEB_V2_TESTS_PASSED")


if __name__ == "__main__":
    main()
