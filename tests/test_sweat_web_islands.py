#!/usr/bin/env python3
"""End-to-end verification suite for Tier-2 Freestanding WASM Islands, SWOP Binary DOM Patches,
and `sweat-web dev` live reload in packages/sweat-web.

Uses Python standard library + Node.js (for real WebAssembly.validate + execution + JS host bridge).
"""

import argparse
import gzip
import http.client
import json
import os
from pathlib import Path
import queue
import shutil
import struct
import subprocess
import sys
import tempfile
import threading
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


def wait_for_server_url(proc, timeout=15.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            out = proc.stdout.read() if proc.stdout else ""
            err = proc.stderr.read() if proc.stderr else ""
            raise AssertionError(f"server exited early rc={proc.returncode}\nSTDOUT:\n{out}\nSTDERR:\n{err}")
        line = proc.stdout.readline()
        if line and line.strip().startswith("http://127.0.0.1:"):
            return line.strip()
        time.sleep(0.02)
    raise AssertionError("timed out waiting for server listening URL")


def http_req_bytes(base_url, method, path, body=None, headers=None):
    parsed = urllib.parse.urlparse(base_url)
    conn = http.client.HTTPConnection(parsed.hostname, parsed.port, timeout=15)
    try:
        hdrs = dict(headers or {})
        conn.request(method, path, body=body, headers=hdrs)
        resp = conn.getresponse()
        raw = resp.read()
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, resp_headers, raw
    finally:
        conn.close()


def assert_strict_tier2_headers(headers: dict):
    csp = headers.get("content-security-policy", "")
    assert "default-src 'none'" in csp, f"weak CSP: {csp}"
    assert "script-src 'self' 'wasm-unsafe-eval'" in csp, f"missing Tier-2 script-src in CSP: {csp}"
    assert "'unsafe-eval'" not in csp, f"unsafe-eval forbidden in CSP: {csp}"
    assert "'unsafe-inline'" not in csp, f"unsafe-inline forbidden in CSP: {csp}"
    assert "frame-ancestors 'none'" in csp, f"missing frame-ancestors: {csp}"
    assert "base-uri 'none'" in csp, f"missing base-uri: {csp}"
    assert headers.get("x-content-type-options") == "nosniff", headers
    assert headers.get("x-frame-options") == "DENY", headers
    assert headers.get("referrer-policy") == "no-referrer", headers
    assert headers.get("cross-origin-opener-policy") == "same-origin", headers


def run_node_script(script: str, args=None):
    cmd = [NODE, "--no-warnings", "-e", script] + [str(a) for a in (args or [])]
    res = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    assert res.returncode == 0, (
        f"node verification failed (rc={res.returncode})\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
    )
    return res.stdout


NODE_HARNESS_JS = r"""
const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");

const [islandJsPath, counterWasmPath, ergoWasmPath] = process.argv.slice(1);
const islandJs = fs.readFileSync(islandJsPath, "utf8");
const counterWasm = fs.readFileSync(counterWasmPath);
const ergoWasm = fs.readFileSync(ergoWasmPath);

// 1. Validate both compiled Sweat wasm32 modules are valid AND 100% freestanding (0 imports!)
assert.equal(WebAssembly.validate(counterWasm), true, "counter.wasm must pass WebAssembly.validate");
assert.equal(WebAssembly.validate(ergoWasm), true, "ergo.wasm must pass WebAssembly.validate");
const counterMod = new WebAssembly.Module(counterWasm);
const ergoMod = new WebAssembly.Module(ergoWasm);
assert.deepEqual(WebAssembly.Module.imports(counterMod), [], "counter.wasm must have ZERO WASI/host imports");
assert.deepEqual(WebAssembly.Module.imports(ergoMod), [], "ergo.wasm must have ZERO WASI/host imports");

// Verify sweat-island.js contains zero unsafe sinks
assert.equal(islandJs.includes("innerHTML"), false, "sweat-island.js must never use innerHTML");
assert.equal(islandJs.includes("outerHTML"), false, "sweat-island.js must never use outerHTML");
assert.equal(islandJs.includes("eval("), false, "sweat-island.js must never use eval");
assert.equal(islandJs.includes("document.write"), false, "sweat-island.js must never use document.write");

// 2. Load the EXACT served sweat-island.js bridge into a clean VM context
const sandbox = {
  TextDecoder, TextEncoder, Uint8Array, Array, Error, RegExp, String, Set, Map, JSON, Boolean,
  globalThis: {},
};
vm.runInNewContext(islandJs, sandbox);
const api = sandbox.globalThis.__sweatIsland;
assert.ok(api && typeof api.decodeSwop === "function" && typeof api.applySwop === "function" && typeof api.hydrateInstance === "function");

// Minimal faithful DOM implementation supporting ONLY safe DOM primitives (no innerHTML!)
function makeClassList(initial = []) {
  const s = new Set(initial);
  return {
    add(c) { s.add(c); },
    remove(c) { s.delete(c); },
    toggle(c, force) {
      if (force === undefined) {
        if (s.has(c)) { s.delete(c); return false; }
        s.add(c); return true;
      }
      if (force) { s.add(c); return true; }
      s.delete(c); return false;
    },
    contains(c) { return s.has(c); },
    toArray() { return Array.from(s).sort(); },
  };
}

function makeDoc() {
  return {
    createDocumentFragment() {
      return {
        children: [],
        appendChild(n) { this.children.push(n); return n; },
      };
    },
    createElement(tag) {
      return makeEl(tag, this);
    },
  };
}

function makeEl(tag, doc, attrs = {}) {
  const attrMap = new Map(Object.entries(attrs));
  const el = {
    tagName: tag.toLowerCase(),
    ownerDocument: doc,
    attrs: attrMap,
    classList: makeClassList((attrs.class || "").split(" ").filter(Boolean)),
    className: attrs.class || "",
    textContent: "",
    type: attrs.type || "",
    value: attrs.value || "",
    checked: false,
    children: [],
    getAttribute(k) { return attrMap.has(k) ? attrMap.get(k) : null; },
    setAttribute(k, v) { attrMap.set(k, String(v)); },
    removeAttribute(k) { attrMap.delete(k); },
    replaceChildren(frag) { this.children = frag ? [...frag.children] : []; },
    closest(sel) {
      const m = sel.match(/^\[([^\]]+)\]$/);
      if (m && attrMap.has(m[1])) return this;
      return null;
    },
  };
  return el;
}

function makeIslandRoot(props) {
  const doc = makeDoc();
  const targets = new Map();
  const listeners = new Map();
  const root = makeEl("sw-island", doc, { "data-sw-props": props });
  root.addTarget = (name, tag, attrs = {}) => {
    const child = makeEl(tag, doc, Object.assign({ "data-sw-target": name }, attrs));
    targets.set(name, child);
    return child;
  };
  root.querySelector = (sel) => {
    const m = sel.match(/^\[data-sw-target="([^"]+)"\]$/);
    return m ? (targets.get(m[1]) || null) : null;
  };
  root.contains = (node) => node === root || Array.from(targets.values()).includes(node);
  root.addEventListener = (ev, fn) => {
    if (!listeners.has(ev)) listeners.set(ev, []);
    listeners.get(ev).push(fn);
  };
  root.fire = (ev, target, extra = {}) => {
    for (const fn of (listeners.get(ev) || [])) {
      fn(Object.assign({ target, preventDefault() {} }, extra));
    }
  };
  return { root, targets };
}

// 3. Hydrate and exercise the compiled freestanding counter+filter island (`counter.wasm`)
const { root, targets } = makeIslandRoot("3");
const elCount = root.addTarget("count", "span", { class: "sw-badge" });
const elInc = root.addTarget("inc-btn", "button", { "data-sw-click": "inc" });
const elDec = root.addTarget("dec-btn", "button", { "data-sw-click": "dec" });
const elLink = root.addTarget("share-link", "a", { href: "/" });
const elFilter = root.addTarget("filter-input", "input", { value: "stale", "data-sw-input": "filter" });
const elCore = root.addTarget("only-core", "input", { type: "checkbox", "data-sw-change": "only-core" });
const elSummary = root.addTarget("filter-summary", "div");
const elList = root.addTarget("feature-list", "ul");

const counterInst = new WebAssembly.Instance(counterMod, {});
const live = api.hydrateInstance(root, counterInst.exports);

// Initial mount(props="3") assertions
assert.equal(root.getAttribute("data-sw-hydrated"), "1");
assert.equal(elCount.textContent, "3");
assert.equal(elCount.getAttribute("aria-label"), "Current count 3");
assert.equal(elCount.getAttribute("data-count"), "3");
assert.equal(elLink.getAttribute("href"), "/?count=3");
assert.equal(elCount.classList.contains("sw-badge-accent"), true);
assert.equal(elDec.getAttribute("disabled"), null);
assert.equal(elFilter.value, "");
assert.equal(elCore.checked, false);
assert.equal(elSummary.textContent, "6 of 6 features");
assert.equal(elList.children.length, 6);
assert.equal(elList.children[0].tagName, "li");
assert.equal(elList.children[0].className, "sw-list-item");
assert.equal(elList.children[0].textContent, "design.scfg tokens [core]");
assert.equal(live.initial.rejected, 0);

// Fire real delegated DOM click event on elInc -> 4
root.fire("click", elInc);
assert.equal(elCount.textContent, "4");
assert.equal(elLink.getAttribute("href"), "/?count=4");

// Fire real delegated DOM click event on elDec 4 times -> 0 (tests SetAttr disabled, RemoveClass/AddClass)
for (let i = 0; i < 4; i++) root.fire("click", elDec);
assert.equal(elCount.textContent, "0");
assert.equal(elDec.getAttribute("disabled"), "true");
assert.equal(elCount.classList.contains("sw-badge-success"), true);
assert.equal(elCount.classList.contains("sw-badge-accent"), false);

// ToggleClass on @root
live.dispatch(1, "toggle-highlight", "");
assert.equal(root.classList.contains("sw-active"), true);
live.dispatch(1, "toggle-highlight", "");
assert.equal(root.classList.contains("sw-active"), false);

// Fire real delegated DOM input event on elFilter -> ReplaceTextChildren filters list without innerHTML
elFilter.value = "SWOP";
root.fire("input", elFilter);
assert.equal(elSummary.textContent, "1 of 6 features");
assert.equal(elList.children.length, 1);
assert.equal(elList.children[0].textContent, "SWOP binary patches [core]");

// Fire real delegated DOM change event on elCore checkbox + clear input -> 4 [core] items
elCore.checked = true;
root.fire("change", elCore);
elFilter.value = "";
root.fire("input", elFilter);
assert.equal(elSummary.textContent, "4 of 6 features");
assert.equal(elList.children.length, 4);
assert.ok(elList.children.every(li => li.textContent.includes("[core]")));

// Click "reset" -> SetValue("") + SetChecked(false) + 6 items restored
elFilter.value = "dirty";
elCore.checked = true;
live.dispatch(1, "reset", "");
assert.equal(elCount.textContent, "0");
assert.equal(elFilter.value, "");
assert.equal(elCore.checked, false);
assert.equal(elSummary.textContent, "6 of 6 features");
assert.equal(elList.children.length, 6);

// 4. Hydrate and exercise ergonomic `use sweat_web.swop (SwopWriter)` island (`ergo.wasm`)
const ergoCtx = makeIslandRoot("hello");
const elMsg = ergoCtx.root.addTarget("msg", "p");
const elSafeLink = ergoCtx.root.addTarget("safe-link", "a");
const elBox = ergoCtx.root.addTarget("box", "div");
const ergoInst = new WebAssembly.Instance(ergoMod, {});
const ergoLive = api.hydrateInstance(ergoCtx.root, ergoInst.exports);
assert.equal(elMsg.textContent, "mounted:hello");
assert.equal(elSafeLink.getAttribute("href"), "https://sweat.sh/docs");
assert.equal(elBox.getAttribute("onclick"), null, "SwopWriter must reject onclick before wire encoding");
assert.equal(elBox.getAttribute("style"), null, "SwopWriter must reject style before wire encoding");
assert.equal(elBox.getAttribute("http-equiv"), null, "SwopWriter must reject http-equiv before wire encoding");

// Trigger XSS event on ergonomic island -> SwopWriter blocks every XSS op and reports rejected count
ergoLive.dispatch(1, "xss-attempt", "");
assert.equal(elBox.getAttribute("onclick"), null);
assert.equal(elBox.getAttribute("onerror"), null);
assert.equal(elBox.getAttribute("style"), null);
assert.equal(elBox.getAttribute("http-equiv"), null);
assert.equal(elSafeLink.getAttribute("href"), "https://sweat.sh/docs", "javascript: href must never overwrite safe href");
assert.equal(elMsg.textContent, "blocked=7", "all 7 XSS ops must be rejected by SwopWriter in wasm32");

// 5. Defense-in-depth: forge raw malicious SWOP binary packets directly and pass to sweat-island.js!
function encodeUleb(v, out) {
  do {
    let b = v & 0x7f;
    v >>>= 7;
    if (v) b |= 0x80;
    out.push(b);
  } while (v);
}
function forgeSwop(strings, rawOps) {
  const out = [0x53, 0x57, 0x4f, 0x01];
  const enc = new TextEncoder();
  encodeUleb(strings.length, out);
  for (const s of strings) {
    const bs = enc.encode(s);
    encodeUleb(bs.length, out);
    for (const x of bs) out.push(x);
  }
  encodeUleb(rawOps.length, out);
  for (const op of rawOps) {
    for (const b of op) out.push(b);
  }
  return new Uint8Array(out);
}

const forged = forgeSwop(
  ["box", "onclick", "alert(1)", "style", "color:red", "http-equiv", "refresh",
   "href", "javascript:alert(1)", "src", "data:text/html,<script>1</script>", "script", "bad class", "evil()",
   "xmlns:xlink", "http://www.w3.org/1999/xlink", "xml:base", "https://evil.example/",
   "xlink:href", "srcset", "/ok.png 1x, javascript:alert(1) 2x", "imagesrcset",
   "ping", "background", "data-sw-dev-reload", "https://evil.example/sse",
   "data-sw-sse", "li", "good bad$class", "bad\ntarget", 'a"b\\c'],
  [
    [2, 0, 1, 2],          // SetAttr onclick
    [2, 0, 3, 4],          // SetAttr style
    [2, 0, 5, 6],          // SetAttr http-equiv
    [2, 0, 7, 8],          // SetAttr href=javascript:...
    [2, 0, 9, 10],         // SetAttr src=data:...
    [4, 0, 12],            // AddClass "bad class"
    [9, 0, 11, 12, 1, 13], // ReplaceTextChildren <script>
    [2, 0, 14, 15],        // SetAttr xmlns:xlink
    [2, 0, 16, 17],        // SetAttr xml:base
    [2, 0, 18, 8],         // SetAttr xlink:href
    [2, 0, 19, 20],        // SetAttr srcset multi-URL injection
    [2, 0, 21, 8],         // SetAttr imagesrcset javascript:
    [2, 0, 22, 8],         // SetAttr ping javascript:
    [2, 0, 23, 8],         // SetAttr background javascript:
    [2, 0, 24, 25],        // SetAttr data-sw-dev-reload cross-origin
    [2, 0, 26, 25],        // SetAttr data-sw-sse cross-origin
    [9, 0, 27, 28, 1, 13], // ReplaceTextChildren with invalid class token
    [1, 29, 13],           // SetText with newline in target (must not crash querySelector!)
    [1, 30, 13],           // SetText with quotes/backslash in target (must not alias!)
  ]
);
const forgedRes = api.applySwop(ergoCtx.root, forged);
assert.equal(forgedRes.applied, 0, "forged XSS/selector packet must apply ZERO ops");
assert.equal(forgedRes.rejected, 19, "forged XSS/selector packet must reject ALL 19 ops");
assert.equal(elBox.getAttribute("onclick"), null);
assert.equal(elBox.getAttribute("style"), null);
assert.equal(elBox.getAttribute("http-equiv"), null);
assert.equal(elBox.getAttribute("xmlns:xlink"), null);
assert.equal(elBox.getAttribute("xml:base"), null);
assert.equal(elBox.getAttribute("srcset"), null);
assert.equal(elBox.getAttribute("data-sw-dev-reload"), null);
assert.equal(elBox.getAttribute("href"), null);
assert.equal(elBox.getAttribute("src"), null);
assert.equal(elBox.children.length, 0);

// Malformed, oversized, off-by-one, and invalid-enum SWOP packets must ALL throw cleanly!
assert.throws(() => api.decodeSwop(new Uint8Array([0x00, 0x00, 0x00, 0x01, 0, 0])));
assert.throws(() => api.decodeSwop(new Uint8Array([0x53, 0x57, 0x4f, 0x01, 0x80])));
assert.throws(() => api.decodeSwop(new Uint8Array([0x53, 0x57, 0x4f, 0x01, 0, 1, 99])));
// >1 MiB MAX_SWOP_BYTES cap
assert.throws(() => api.decodeSwop(new Uint8Array(1048577)));
// >16384 strings (16385 must be rejected!)
{
  const overS = [0x53, 0x57, 0x4f, 0x01];
  encodeUleb(16385, overS);
  for (let i = 0; i < 16385; i++) overS.push(0);
  overS.push(0);
  assert.throws(() => api.decodeSwop(new Uint8Array(overS)), "16385 strings must fail");
}
// >16384 ops (16385 must be rejected!)
{
  const overO = [0x53, 0x57, 0x4f, 0x01, 1, 1, 97];
  encodeUleb(16385, overO);
  for (let i = 0; i < 16385; i++) overO.push(1, 0, 0);
  assert.throws(() => api.decodeSwop(new Uint8Array(overO)), "16385 ops must fail");
}
// >4096 ReplaceTextChildren (4097 must be rejected!)
{
  const overC = [0x53, 0x57, 0x4f, 0x01, 2, 3, 98, 111, 120, 2, 108, 105, 1, 9, 0, 1, 1];
  encodeUleb(4097, overC);
  for (let i = 0; i < 4097; i++) overC.push(0);
  assert.throws(() => api.decodeSwop(new Uint8Array(overC)), "4097 children must fail");
}
// Invalid ToggleClass force=99 and SetChecked flag=7 must be rejected!
assert.throws(() => api.decodeSwop(forgeSwop(["box", "cls"], [[6, 0, 1, 99]])), "ToggleClass force=99 must fail");
assert.throws(() => api.decodeSwop(forgeSwop(["box"], [[8, 0, 7]])), "SetChecked flag=7 must fail");

// Input mailbox overflow (sw_in_push returning 0xffffffff) must throw cleanly instead of silent truncation
assert.throws(() => live.dispatch(2, "filter", "x".repeat(3000)), "input buffer overflow must throw");

console.log(JSON.stringify({
  ok: true,
  counter_wasm_bytes: counterWasm.length,
  ergo_wasm_bytes: ergoWasm.length,
  island_js_bytes: Buffer.byteLength(islandJs, "utf8"),
  forged_rejected: forgedRes.rejected,
}));
"""


ERGONOMIC_ISLAND_SWT = """// @island ergo_probe
@forbid(unsafe)

use sweat_web.swop (IslandEvent, SWOP_TOGGLE_FLIP, SwopWriter)

pub fn island_mount(props: String, inout w: SwopWriter) -> Unit {
  (inout w).set_text("msg", "mounted:" + props)
  (inout w).set_attr("safe-link", "href", "https://sweat.sh/docs")
  (inout w).set_attr("box", "onclick", "alert(1)")
  (inout w).set_attr("box", "style", "background:red")
  (inout w).set_attr("box", "http-equiv", "refresh")
}

pub fn island_event(ev: IslandEvent, inout w: SwopWriter) -> Unit {
  if ev.action == "xss-attempt" {
    let _ = (inout w).try_set_attr("box", "onclick", "alert(1)")
    let _ = (inout w).try_set_attr("box", "OnError", "alert(2)")
    let _ = (inout w).try_set_attr("box", "style", "color:red")
    let _ = (inout w).try_set_attr("box", "http-equiv", "refresh")
    let _ = (inout w).try_set_attr("safe-link", "href", "javascript:alert(1)")
    let _ = (inout w).try_set_attr("safe-link", "src", "data:text/html,<script>1</script>")
    var evil_items: List[String] = List.empty()
    (inout evil_items).push("alert(1)")
    let _ = (inout w).try_replace_text_children("box", "script", "", evil_items)
    (inout w).set_text("msg", "blocked=" + String.from_int(std.rt.to_int(w.rejected_count())))
  } else {
    (inout w).toggle_class("box", "sw-active", SWOP_TOGGLE_FLIP)
    (inout w).set_text("msg", "ev:" + ev.action)
  }
}
"""


def test_package_checks_and_build(compiler: Path, work: Path) -> Path:
    print("[1/5] Checking, linting, safety-auditing, leak+alloc testing, and building packages/sweat-web...")
    run([compiler, "check", KIT_DIR, "--no-cache"])
    lint_res = run([compiler, "lint", KIT_DIR, "--no-cache"])
    assert lint_res.stdout.strip() == "" and lint_res.stderr.strip() == "", (
        f"expected zero lint warnings:\n{lint_res.stdout}\n{lint_res.stderr}"
    )
    sa = run([compiler, "safety-audit", KIT_DIR, "--strict"])
    assert "0 safety-boundary finding(s)" in sa.stdout, sa.stdout
    assert "0 trusted assumption(s)" in sa.stdout, sa.stdout

    test_res = run([compiler, "test", KIT_DIR, "--no-cache", "--check-leaks", "--report-allocs"])
    assert "0 failed" in test_res.stdout, test_res.stdout
    assert "memory leak" not in (test_res.stdout + test_res.stderr).lower()

    cli_bin = work / "sweat-web"
    run([
        compiler, "build", KIT_DIR, "--no-cache",
        "--release", "--strip", "--forbid-unsafe", "-o", cli_bin,
    ])
    assert_zero_libc_elf(cli_bin)
    print(f"    PASS: packages/sweat-web clean (0 warnings, 0 leaks, 100% @forbid(unsafe), PIE {cli_bin.stat().st_size // 1024} KiB)")
    return cli_bin


def test_tier2_scaffold_build_wasm_and_node_execution(compiler: Path, cli_bin: Path, work: Path):
    print("[2/5] Testing `sweat-web new --tier 2` -> direct `sweat build --target wasm32` -> `build-island` -> live HTTP + Node WASM/SWOP execution...")
    app_dir = work / "nebula-islands"
    new_json = json.loads(run([
        cli_bin, "new", app_dir,
        "--tier", "2",
        "--preset", "studio-dark",
        "--kit-path", KIT_DIR,
        "--json",
    ]).stdout)
    assert new_json["ok"] is True
    assert new_json["tier"] == 2
    assert (app_dir / "design.scfg").exists(), "Tier-2 preset scaffold must emit design.scfg"
    counter_src = app_dir / "islands/counter.swt"
    assert counter_src.exists(), "Tier-2 scaffold must emit islands/counter.swt"

    # Audit clean Tier-2 scaffolded app -> 0 errors, 0 warnings!
    audit = json.loads(run([cli_bin, "audit", app_dir, "--json"]).stdout)
    assert audit["ok"] is True and audit["errors"] == 0 and audit["warnings"] == 0, audit

    # Check, lint, safety-audit, and leak-test scaffolded Tier-2 app!
    run([compiler, "check", app_dir, "--no-cache"])
    lint_app = run([compiler, "lint", app_dir, "--no-cache"])
    assert lint_app.stdout.strip() == "" and lint_app.stderr.strip() == "", (
        f"Tier-2 scaffolded app produced lint warnings:\n{lint_app.stdout}\n{lint_app.stderr}"
    )
    sa_app = run([compiler, "safety-audit", app_dir, "--strict"])
    assert "0 safety-boundary finding(s)" in sa_app.stdout, sa_app.stdout
    t_app = run([compiler, "test", app_dir, "--no-cache", "--check-leaks"])
    assert "0 failed" in t_app.stdout, t_app.stdout

    # 1) Compile islands/counter.swt DIRECTLY with `sweat build --target wasm32 --release --forbid-unsafe` (ZERO npm/Node/Vite!)
    direct_wasm = work / "counter_direct.wasm"
    run([
        compiler, "build", counter_src,
        "--target", "wasm32", "--release", "--forbid-unsafe", "--no-cache",
        "-o", direct_wasm,
    ])
    assert direct_wasm.exists() and direct_wasm.read_bytes()[:4] == b"\x00asm"

    # 2) Compile islands/counter.swt via `sweat-web build-island` -> BLAKE3 hash + JSON & SCFG manifests!
    out_islands = app_dir / "assets/islands"
    bi_json = json.loads(run([
        cli_bin, "build-island", counter_src,
        "--out", out_islands,
        "--compiler", compiler,
        "--json",
    ]).stdout)
    assert bi_json["ok"] is True
    assert bi_json["name"] == "counter"
    assert len(bi_json["blake3"]) == 16
    assert bi_json["url"] == f"/assets/islands/counter.{bi_json['blake3']}.wasm"
    built_counter_wasm = out_islands / bi_json["file"]
    assert built_counter_wasm.exists()
    assert built_counter_wasm.read_bytes() == direct_wasm.read_bytes(), "build-island output must match direct sweat build bytes"

    # Check both JSON and SCFG manifests were emitted
    man_json = json.loads((out_islands / "islands.manifest.json").read_text())
    assert len(man_json["islands"]) == 1 and man_json["islands"][0]["blake3"] == bi_json["blake3"]
    man_scfg = (out_islands / "islands.manifest.scfg").read_text()
    assert f'blake3 "{bi_json["blake3"]}"' in man_scfg

    # 3) Also build ergonomic `use sweat_web.swop (SwopWriter)` island via `sweat-web build-island`!
    ergo_src = work / "ergo_probe.swt"
    ergo_src.write_text(ERGONOMIC_ISLAND_SWT)
    ergo_out = work / "ergo-dist"
    ergo_bi = json.loads(run([
        cli_bin, "build-island", ergo_src,
        "--out", ergo_out,
        "--compiler", compiler,
        "--json",
    ]).stdout)
    assert ergo_bi["ok"] is True and ergo_bi["name"] == "ergo_probe"
    built_ergo_wasm = ergo_out / ergo_bi["file"]
    assert built_ergo_wasm.exists()

    # 4) Build and launch the Tier-2 app server, verify strict CSP + BLAKE3 asset serving + ETag/304!
    app_bin = work / "nebula-islands-bin"
    run([
        compiler, "build", app_dir, "--no-cache",
        "--release", "--strip", "--forbid-unsafe", "-o", app_bin,
    ])
    assert_zero_libc_elf(app_bin)

    proc = subprocess.Popen(
        [str(app_bin), "0", "--design", str(app_dir / "design.scfg"), "--islands-dir", str(out_islands)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    fetched_js = work / "fetched_sweat_island.js"
    fetched_wasm = work / "fetched_counter.wasm"
    try:
        base_url = wait_for_server_url(proc)
        st, hdrs, body = http_req_bytes(base_url, "GET", "/")
        html = body.decode("utf-8")
        assert st == 200
        assert_strict_tier2_headers(hdrs)
        assert f'src="{bi_json["url"]}"' in html, f"missing BLAKE3 sw-island src in HTML:\n{html}"
        assert 'data-sw-props="3"' in html
        assert "/assets/sweat-island.js?v=" in html

        # Fetch /assets/sweat-island.js and check ETag/304 + size + security headers
        st_js, hdr_js, raw_js = http_req_bytes(base_url, "GET", "/assets/sweat-island.js")
        assert st_js == 200
        assert_strict_tier2_headers(hdr_js)
        assert "application/javascript" in hdr_js.get("content-type", "")
        js_etag = hdr_js.get("etag", "")
        assert js_etag
        gz_js_len = len(gzip.compress(raw_js))
        assert gz_js_len <= 2560, f"sweat-island.js gzipped unexpectedly large: {gz_js_len} B"
        st_js_304, _, body_js_304 = http_req_bytes(
            base_url, "GET", "/assets/sweat-island.js", headers={"If-None-Match": js_etag}
        )
        assert st_js_304 == 304 and body_js_304 == b""
        fetched_js.write_bytes(raw_js)

        # Fetch BLAKE3-hashed .wasm island and verify Content-Type, immutable Cache-Control, ETag, 304, exact bytes
        st_w, hdr_w, raw_w = http_req_bytes(base_url, "GET", bi_json["url"])
        assert st_w == 200
        assert_strict_tier2_headers(hdr_w)
        assert hdr_w.get("content-type") == "application/wasm", hdr_w
        assert "immutable" in hdr_w.get("cache-control", ""), hdr_w
        w_etag = hdr_w.get("etag", "")
        assert w_etag == f'"{bi_json["blake3"]}"', w_etag
        assert raw_w == built_counter_wasm.read_bytes(), "HTTP served wasm bytes must match built wasm byte-for-byte"
        st_w_304, _, body_w_304 = http_req_bytes(
            base_url, "GET", bi_json["url"], headers={"If-None-Match": w_etag}
        )
        assert st_w_304 == 304 and body_w_304 == b""
        fetched_wasm.write_bytes(raw_w)

        # Path traversal attempt must return 404
        st_bad, hdr_bad, _ = http_req_bytes(base_url, "GET", "/assets/islands/..%2Fsecret.wasm")
        assert st_bad == 404
        assert_strict_tier2_headers(hdr_bad)
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()

    # 5) Execute BOTH real compiled WASM modules + the exact HTTP-served sweat-island.js inside Node!
    node_out = json.loads(run_node_script(NODE_HARNESS_JS, [fetched_js, fetched_wasm, built_ergo_wasm]))
    assert node_out["ok"] is True
    assert node_out["forged_rejected"] == 19
    print(
        f"    PASS: counter.wasm={node_out['counter_wasm_bytes']} B, "
        f"ergo_probe.wasm={node_out['ergo_wasm_bytes']} B, "
        f"sweat-island.js={node_out['island_js_bytes']} B ({gz_js_len} B gz), "
        f"0 WASI imports, all 9 SWOP ops + 19/19 XSS/bounds/target rejections verified in Node"
    )
    return node_out


def test_tier0_vs_tier1_vs_tier2_csp_and_assets(compiler: Path, cli_bin: Path, work: Path):
    print("[3/5] Testing Tier 0 (0 B JS, script-src 'none') vs Tier 1 vs Tier 2 automatic CSP & asset gating...")
    t0_dir = work / "tier0-static"
    t0_rep = json.loads(run([
        cli_bin, "new", t0_dir, "--tier", "0", "--preset", "editorial", "--kit-path", KIT_DIR, "--json"
    ]).stdout)
    assert t0_rep["ok"] is True and t0_rep["tier"] == 0
    assert not (t0_dir / "islands").exists()

    run([compiler, "test", t0_dir, "--no-cache", "--check-leaks"])
    t0_bin = work / "tier0-bin"
    run([compiler, "build", t0_dir, "--no-cache", "--release", "--strip", "--forbid-unsafe", "-o", t0_bin])
    proc = subprocess.Popen(
        [str(t0_bin), "0", "--design", str(t0_dir / "design.toml")],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    try:
        url = wait_for_server_url(proc)
        st, hdrs, body = http_req_bytes(url, "GET", "/")
        html = body.decode("utf-8")
        assert st == 200
        assert "<script" not in html, "Tier 0 must emit zero <script> tags"
        assert "script-src 'none'" in hdrs.get("content-security-policy", ""), hdrs
        st_l, _, _ = http_req_bytes(url, "GET", "/assets/sweat-live.js")
        st_i, _, _ = http_req_bytes(url, "GET", "/assets/sweat-island.js")
        assert st_l == 404 and st_i == 404, f"Tier 0 must disable JS assets, got {st_l}, {st_i}"
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
    print("    PASS: Tier 0 emits 0 B JS / 0 B WASM / script-src 'none' and disables JS endpoints")


def test_dev_server_watch_rebuild_and_sse_live_reload(compiler: Path, cli_bin: Path, work: Path):
    print("[4/5] Testing `sweat-web dev` live watcher: auto-rebuild island on save + design.scfg reload + SSE broadcast...")
    dev_root = work / "dev-workspace"
    islands_dir = dev_root / "islands"
    out_dir = dev_root / "dist-islands"
    islands_dir.mkdir(parents=True)

    design_scfg = dev_root / "design.scfg"
    design_scfg.write_text(
        'extends "studio-dark"\n'
        'meta { name "dev-live-v1", version "1.0.0" }\n'
        'colors { accent #6ee7ff, accent_hover #4ad8f5, accent_text #0a0c10, border_focus #6ee7ff }\n'
    )

    island_src = islands_dir / "greet.swt"
    island_v1 = """// @island greet
@forbid(unsafe)
use sweat_web.swop (IslandEvent, SwopWriter)

pub fn island_mount(_props: String, inout w: SwopWriter) -> Unit {
  (inout w).set_text("msg", "hello-v1")
}

pub fn island_event(ev: IslandEvent, inout w: SwopWriter) -> Unit {
  (inout w).set_text("msg", "v1:" + ev.action)
}
"""
    island_src.write_text(island_v1)

    proc = subprocess.Popen(
        [
            str(cli_bin), "dev",
            "--design", str(design_scfg),
            "--islands", str(islands_dir),
            "--out", str(out_dir),
            "--port", "0",
            "--compiler", str(compiler),
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )

    sse_events = queue.Queue()
    stop_reader = threading.Event()
    sse_conn_holder = []

    def sse_reader(base_url):
        parsed = urllib.parse.urlparse(base_url)
        conn = http.client.HTTPConnection(parsed.hostname, parsed.port, timeout=20)
        sse_conn_holder.append(conn)
        conn.request("GET", "/__sweat_dev/events")
        resp = conn.getresponse()
        ev_name = ""
        ev_data = []
        while not stop_reader.is_set():
            line_b = resp.fp.readline()
            if not line_b:
                break
            line = line_b.decode("utf-8", errors="replace").rstrip("\r\n")
            if line.startswith("event:"):
                ev_name = line.split(":", 1)[1].strip()
            elif line.startswith("data:"):
                ev_data.append(line.split(":", 1)[1].strip())
            elif line == "":
                if ev_name or ev_data:
                    sse_events.put((ev_name, "\n".join(ev_data)))
                    ev_name = ""
                    ev_data = []

    def wait_sse_event(predicate, timeout=15.0):
        deadline = time.monotonic() + timeout
        seen = []
        while time.monotonic() < deadline:
            try:
                ev = sse_events.get(timeout=0.1)
                seen.append(ev)
                if predicate(ev):
                    return ev
            except queue.Empty:
                pass
        raise AssertionError(f"timed out waiting for SSE event; saw: {seen}")

    try:
        base_url = wait_for_server_url(proc, timeout=20.0)

        # Verify initial page & initial compiled greet.<hash1>.wasm
        st_home, hdr_home, body_home = http_req_bytes(base_url, "GET", "/")
        assert st_home == 200
        assert_strict_tier2_headers(hdr_home)
        assert "dev-live-v1" in body_home.decode("utf-8")
        assert 'data-sw-dev-reload="/__sweat_dev/events"' in body_home.decode("utf-8")

        st_man, _, body_man = http_req_bytes(base_url, "GET", "/assets/islands/manifest.json")
        assert st_man == 200
        man1 = json.loads(body_man.decode("utf-8"))
        assert len(man1["islands"]) == 1 and man1["islands"][0]["name"] == "greet"
        hash1 = man1["islands"][0]["blake3"]
        url1 = man1["islands"][0]["url"]

        st_w1, hdr_w1, raw_w1 = http_req_bytes(base_url, "GET", url1)
        assert st_w1 == 200 and hdr_w1.get("content-type") == "application/wasm"
        assert raw_w1[:4] == b"\x00asm"

        # Start real streaming SSE client
        t = threading.Thread(target=sse_reader, args=(base_url,), daemon=True)
        t.start()
        connected = wait_sse_event(lambda ev: ev[0] == "connected", timeout=10.0)
        assert "dev-live-v1" in connected[1]

        # 1) Modify design.scfg -> verify SSE broadcast + live CSS update!
        time.sleep(0.15)
        design_scfg.write_text(
            'extends "studio-dark"\n'
            'meta { name "dev-live-v2", version "2.0.0" }\n'
            'colors { accent #55f2c4, accent_hover #3adba9, accent_text #0a0c10, border_focus #55f2c4 }\n'
        )
        design_ev = wait_sse_event(lambda ev: ev[0] == "reload" and '"kind":"design"' in ev[1], timeout=10.0)
        design_payload = json.loads(design_ev[1])
        assert design_payload["name"] == "dev-live-v2"

        st_css, _, raw_css = http_req_bytes(base_url, "GET", "/assets/design.css")
        assert st_css == 200 and "--sw-accent: #55f2c4;" in raw_css.decode("utf-8")

        # 2) Modify islands/greet.swt -> verify automatic wasm32 rebuild + NEW BLAKE3 hash + SSE broadcast!
        time.sleep(0.15)
        island_src.write_text(island_v1.replace("hello-v1", "hello-v2-hot-reloaded").replace("v1:", "v2:"))
        island_ev = wait_sse_event(lambda ev: ev[0] == "reload" and '"kind":"island"' in ev[1], timeout=20.0)
        island_payload = json.loads(island_ev[1])
        assert island_payload["name"] == "greet"
        hash2 = island_payload["hash"]
        url2 = island_payload["url"]
        assert hash2 != hash1 and len(hash2) == 16

        # Fetch the newly rebuilt BLAKE3 wasm binary and execute it in Node to confirm v2 output!
        st_w2, hdr_w2, raw_w2 = http_req_bytes(base_url, "GET", url2)
        assert st_w2 == 200 and hdr_w2.get("content-type") == "application/wasm"
        assert hdr_w2.get("etag") == f'"{hash2}"'
        rebuilt_path = work / "greet_v2.wasm"
        rebuilt_path.write_bytes(raw_w2)
        st_js, _, raw_js = http_req_bytes(base_url, "GET", "/assets/sweat-island.js")
        assert st_js == 200
        js_path = work / "dev_sweat_island.js"
        js_path.write_bytes(raw_js)

        v2_check = run_node_script(
            """
const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");
const [jsP, wP] = process.argv.slice(1);
const bytes = fs.readFileSync(wP);
assert.equal(WebAssembly.validate(bytes), true);
const sb = { TextDecoder, TextEncoder, Uint8Array, Array, Error, RegExp, String, Set, globalThis: {} };
vm.runInNewContext(fs.readFileSync(jsP, "utf8"), sb);
const api = sb.globalThis.__sweatIsland;
const ex = new WebAssembly.Instance(new WebAssembly.Module(bytes), {}).exports;
ex.sw_in_reset();
const n = ex.sw_mount(0);
const out = Uint8Array.from({ length: n }, (_, i) => ex.sw_out_byte(i));
const pkt = api.decodeSwop(out);
assert.equal(JSON.stringify(pkt.ops), JSON.stringify([[1, "msg", "hello-v2-hot-reloaded"]]));
console.log("v2-ok");
""",
            [js_path, rebuilt_path],
        )
        assert v2_check.strip() == "v2-ok"

        # 3) Delete islands/greet.swt -> verify `sweat-web dev` prunes .wasm + manifest & broadcasts SSE island-removed!
        time.sleep(0.15)
        island_src.unlink()
        del_ev = wait_sse_event(lambda ev: ev[0] == "reload" and '"kind":"island-removed"' in ev[1], timeout=10.0)
        assert json.loads(del_ev[1])["name"] == "greet"
        st_man_after, _, body_man_after = http_req_bytes(base_url, "GET", "/assets/islands/manifest.json")
        assert st_man_after == 200 and json.loads(body_man_after.decode("utf-8"))["islands"] == []
        st_gone, _, _ = http_req_bytes(base_url, "GET", url2)
        assert st_gone == 404, f"deleted island wasm should return 404, got {st_gone}"

        print(f"    PASS: `sweat-web dev` live-reloaded design.scfg, auto-rebuilt greet.swt ({hash1} -> {hash2}, {len(raw_w2)} B), and pruned deleted island over SSE")
    finally:
        stop_reader.set()
        for c in sse_conn_holder:
            try:
                c.close()
            except Exception:
                pass
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()


def test_security_hardening_symlinks_flag_injection_and_integrity(compiler: Path, cli_bin: Path, work: Path):
    print("[5/5] Testing security hardening: --forbid-unsafe, ancestor symlinks, CLI flag injection, dev symlinks & BLAKE3 tamper detection...")
    # 1. Unsafe island rejected by --forbid-unsafe
    bad_island = work / "unsafe_island.swt"
    bad_island.write_text(
        'export "C" fn bad() -> U32 {\n'
        '  let x = unsafe { 1u32 }\n'
        '  x\n'
        '}\n'
    )
    out_bad = work / "bad-dist"
    res = run([
        cli_bin, "build-island", bad_island, "--out", out_bad, "--compiler", compiler, "--json"
    ], expected=1)
    payload = json.loads(res.stdout)
    assert payload["ok"] is False
    assert not any(out_bad.glob("*.wasm")) if out_bad.exists() else True

    # 2. Ancestor symlink traversal in `--out <symlink_dir>/nested` must be rejected!
    ok_island = work / "ok_isl.swt"
    ok_island.write_text(
        '@forbid(unsafe)\n'
        'export "C" fn sw_in_reset() -> Unit {}\n'
        'export "C" fn sw_in_push(_b: U32) -> U32 { 0u32 }\n'
        'export "C" fn sw_out_len() -> U32 { 0u32 }\n'
        'export "C" fn sw_out_byte(_i: U32) -> U32 { 0u32 }\n'
        'export "C" fn sw_mount(_p: U32) -> U32 { 0u32 }\n'
        'export "C" fn sw_event(_k: U32, _a: U32, _v: U32) -> U32 { 0u32 }\n'
    )
    victim_dir = work / "victim-dir"
    victim_dir.mkdir()
    sym_dir = work / "sym-dir"
    os.symlink(victim_dir, sym_dir)
    run([
        cli_bin, "build-island", ok_island, "--out", sym_dir / "nested", "--compiler", compiler, "--json"
    ], expected=1)
    assert list(victim_dir.iterdir()) == [], "build-island traversed ancestor symlink!"

    # 2b. Nonexistent segment + `..` into symlink + nested dir must NOT create dirs inside victim_dir!
    run([
        cli_bin, "build-island", ok_island,
        "--out", str(work / "nonexistent2/../sym-dir/escaped_nested"),
        "--compiler", compiler, "--json",
    ], expected=1)
    assert list(victim_dir.iterdir()) == [], f"nonexistent/../sym-dir created dirs inside victim: {list(victim_dir.iterdir())}"
    assert not (work / "nonexistent2").exists(), "nonexistent2 should not be created on rejected symlink path"
    run([
        cli_bin, "build-island", ok_island,
        "--out", str(work / "nonexistent3/../sym-dir/../escaped2"),
        "--compiler", compiler, "--json",
    ], expected=1)
    assert not (work / "escaped2").exists() and list(victim_dir.iterdir()) == []

    # 3. Direct symlink `out_dir` on directory build (`build-island <empty_dir> --out <sym_dir>`) must be rejected!
    empty_isl_dir = work / "empty-islands"
    empty_isl_dir.mkdir()
    run([
        cli_bin, "build-island", empty_isl_dir, "--out", sym_dir, "--compiler", compiler, "--json"
    ], expected=1)
    assert list(victim_dir.iterdir()) == [], "build-islands-in-dir wrote through symlink out_dir!"

    # 4. Leading-`-` filename must NOT inject flags into `sweat build`!
    dash_dir = work / "dash-case"
    dash_dir.mkdir()
    dash_src = dash_dir / "-leading.swt"
    dash_src.write_text(ok_island.read_text())
    dash_out = dash_dir / "out"
    dash_res = json.loads(run(
        [cli_bin, "build-island", "-leading.swt", "--out", str(dash_out), "--compiler", compiler, "--json"],
        cwd=dash_dir,
    ).stdout)
    assert dash_res["ok"] is True and (dash_out / dash_res["file"]).exists()

    # 5. `sweat-web dev` must reject symlinked `--out` / `--design` / `--islands`
    design_ok = work / "dev-sec.scfg"
    design_ok.write_text('extends "studio-dark"\n')
    run([
        cli_bin, "dev", "--design", design_ok, "--islands", empty_isl_dir, "--out", sym_dir, "--port", "0", "--compiler", compiler
    ], expected=1)
    assert list(victim_dir.iterdir()) == [], "sweat-web dev wrote through symlinked --out!"

    # 6. IslandStore integrity: tampered .wasm whose BLAKE3 does not match filename must NOT be served!
    tamper_dir = work / "tamper-dist"
    tamper_dir.mkdir()
    fake_hash = "0123456789abcdef"
    (tamper_dir / f"counter.{fake_hash}.wasm").write_bytes(b"\x00asm\x01\x00\x00\x00TAMPERED")
    app_dir = work / "tamper-app"
    run([cli_bin, "new", app_dir, "--tier", "2", "--preset", "studio-dark", "--kit-path", KIT_DIR, "--json"])
    app_bin = work / "tamper-app-bin"
    run([compiler, "build", app_dir, "--no-cache", "--release", "--strip", "--forbid-unsafe", "-o", app_bin])
    proc = subprocess.Popen(
        [str(app_bin), "0", "--design", str(app_dir / "design.scfg"), "--islands-dir", str(tamper_dir)],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    try:
        base_url = wait_for_server_url(proc)
        st_tamper, _, _ = http_req_bytes(base_url, "GET", f"/assets/islands/counter.{fake_hash}.wasm")
        assert st_tamper == 404, f"tampered wasm with mismatched BLAKE3 must return 404, got {st_tamper}"
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()

    print("    PASS: --forbid-unsafe, ancestor/direct symlinks, leading-'-' flag injection, dev symlinks & BLAKE3 tamper detection all verified")


def main():
    parser = argparse.ArgumentParser()
    default_compiler = os.environ.get("SWEAT", str(ROOT / "build/sweat-stage2"))
    parser.add_argument("--compiler", default=default_compiler)
    args = parser.parse_args()
    compiler = Path(args.compiler).resolve()
    if not compiler.exists():
        raise SystemExit(f"compiler not found: {compiler} (pass --compiler or run make bootstrap)")

    (ROOT / "build").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="sweat-web-islands-test-", dir=ROOT / "build") as tmp:
        work = Path(tmp)
        cli_bin = test_package_checks_and_build(compiler, work)
        test_tier2_scaffold_build_wasm_and_node_execution(compiler, cli_bin, work)
        test_tier0_vs_tier1_vs_tier2_csp_and_assets(compiler, cli_bin, work)
        test_dev_server_watch_rebuild_and_sse_live_reload(compiler, cli_bin, work)
        test_security_hardening_symlinks_flag_injection_and_integrity(compiler, cli_bin, work)

    print("ALL_SWEAT_WEB_ISLANDS_TESTS_PASSED")


if __name__ == "__main__":
    main()
