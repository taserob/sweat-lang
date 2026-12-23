#!/usr/bin/env python3
"""SWT-085 Windows host smoke for the native UIA provider bridge.

Builds a small Sweat program that creates a real Win32 window,
publishes a validated AccessSnapshot, registers the optional native
UI Automation provider (--features uia-native), answers a real
WM_GETOBJECT via SendMessageW, and drives the provider objects
through the same vtable calls the UIA core makes (ProviderOptions,
GetPropertyValue, Navigate, GetPatternProvider + Invoke/Toggle/
Value/RangeValue/SelectionItem/ExpandCollapse/Scroll/ScrollItem,
Fragment SetFocus), checks the routed messages drained from the
adapter, republishes with a changed toggle state (old-generation
actions must fail), and verifies dispose/re-register cleanup.

On a Linux/macOS host this file is a compile-only check: the
windows-x64 binary is built with and without --features uia-native
and its PE header is verified, but it is NOT run and no Narrator or
IUIAutomation client session is claimed. Run it on Windows (an
interactive desktop session is required to create a window) to
execute the smoke. Built without the feature, the same program
prints {"mode":"unavailable"} by design.
Python standard library only.
"""

import argparse
from pathlib import Path
import platform
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]

SMOKE = r'''
module uia_smoke.main

use std.io (println)
use std.rt (heap_alloc, heap_free, load_u8, load_u32, load_u64,
  store_u8, store_u32, store_u64, ptr_from_int, int_from_ptr, str_from_parts,
  f64_from_bits, to_u8,
  to_i32, to_u32, to_u64, to_usize, to_int, fn_addr,
  c_call_void, c_call_i32, c_call_u32, c_call_i64, c_call_ptr)
use std.win32 (Win32Api, win32_load_dll, win32_sym, win32_utf16_alloc)
use sweat_ui.color (Color)
use sweat_ui.element (Element, ElementStyle, ElementTree)
use sweat_ui.layout (Rect)
use sweat_ui.accessibility (snapshot_access, AccessMeta, AccessSnapshot)
use sweat_ui.platform_uia (UiaAdapter)
use sweat_ui.uia_native (UiaNativeHost, uia_native_host_from_block, uia_handle_getobject)

fn nullp(p: RawPtr) -> Bool { int_from_ptr(p) == 0usize }
fn base_ptr(a: USize) -> RawPtr { unsafe { ptr_from_int(a) } }
fn load_ptr(p: RawPtr, off: USize) -> RawPtr { unsafe { ptr_from_int(to_usize(load_u64(p, off))) } }
fn load_u32_at(p: RawPtr, off: USize) -> U32 { unsafe { load_u32(p, off) } }
fn add_ptr(p: RawPtr, off: USize) -> RawPtr { unsafe { ptr_from_int(int_from_ptr(p) + off) } }
fn sub_ptr(p: RawPtr, off: USize) -> RawPtr { unsafe { ptr_from_int(int_from_ptr(p) - off) } }
fn vtbl_fn(iface: RawPtr, slot: USize) -> RawPtr { load_ptr(load_ptr(iface, 0usize), slot * 8usize) }
fn call0(iface: RawPtr, slot: USize) -> I32 { unsafe { c_call_i32(vtbl_fn(iface, slot), iface) } }

fn release_iface(iface: RawPtr) {
  let _ = unsafe { c_call_u32(vtbl_fn(iface, 2usize), iface) }
}

// Parse the Windows SDK IID independently of the provider's byte table.
fn check_interface(parse: RawPtr, base: RawPtr, iid: String, want: RawPtr) {
  let text = win32_utf16_alloc(iid)
  let guid = unsafe { heap_alloc(16usize) }
  let out = unsafe { heap_alloc(8usize) }
  assert !nullp(text) && !nullp(guid) && !nullp(out)
  let parsed = unsafe { c_call_i32(parse, text, guid) }
  assert parsed == 0i32
  let hr = unsafe { c_call_i32(vtbl_fn(base, 0usize), base, guid, out) }
  assert hr == 0i32
  let iface = load_ptr(out, 0usize)
  assert int_from_ptr(iface) == int_from_ptr(want)
  release_iface(iface)
  unsafe { heap_free(out) }
  unsafe { heap_free(guid) }
  unsafe { heap_free(text) }
}

fn bstr_to_string(b: RawPtr) unsafe -> String {
  if nullp(b) { return "" }
  let addr = int_from_ptr(b)
  let byte_len = to_usize(load_u32(base_ptr(addr - 4usize), 0usize))
  let units = byte_len / 2usize
  let buf = heap_alloc(units * 4usize + 1usize)
  if nullp(buf) { return "" }
  var n: USize = 0usize
  var i: USize = 0usize
  while i < units {
    var cp = to_u32(load_u8(b, i * 2usize)) | (to_u32(load_u8(b, i * 2usize + 1usize)) << 8u32)
    i += 1usize
    if cp >= 0xd800u32 && cp <= 0xdbffu32 && i < units {
      let lo = to_u32(load_u8(b, i * 2usize)) | (to_u32(load_u8(b, i * 2usize + 1usize)) << 8u32)
      if lo >= 0xdc00u32 && lo <= 0xdfffu32 {
        cp = 0x10000u32 + ((cp - 0xd800u32) << 10u32) + (lo - 0xdc00u32)
        i += 1usize
      } else {
        cp = 0xfffdu32
      }
    } else if cp >= 0xdc00u32 && cp <= 0xdfffu32 {
      cp = 0xfffdu32
    }
    if cp < 0x80u32 {
      store_u8(buf, n, to_u8(cp))
      n += 1usize
    } else if cp < 0x800u32 {
      store_u8(buf, n, to_u8(0xc0u32 | (cp >> 6u32)))
      store_u8(buf, n + 1usize, to_u8(0x80u32 | (cp & 0x3fu32)))
      n += 2usize
    } else if cp < 0x10000u32 {
      store_u8(buf, n, to_u8(0xe0u32 | (cp >> 12u32)))
      store_u8(buf, n + 1usize, to_u8(0x80u32 | ((cp >> 6u32) & 0x3fu32)))
      store_u8(buf, n + 2usize, to_u8(0x80u32 | (cp & 0x3fu32)))
      n += 3usize
    } else {
      store_u8(buf, n, to_u8(0xf0u32 | (cp >> 18u32)))
      store_u8(buf, n + 1usize, to_u8(0x80u32 | ((cp >> 12u32) & 0x3fu32)))
      store_u8(buf, n + 2usize, to_u8(0x80u32 | ((cp >> 6u32) & 0x3fu32)))
      store_u8(buf, n + 3usize, to_u8(0x80u32 | (cp & 0x3fu32)))
      n += 4usize
    }
  }
  store_u8(buf, n, 0u8)
  str_from_parts(buf, n)
}

fn prop_bstr(base: RawPtr, prop: I32, freefn: RawPtr) -> String {
  let buf = unsafe { heap_alloc(24usize) }
  assert !nullp(buf)
  let hr = unsafe { c_call_i32(vtbl_fn(base, 5usize), base, prop, buf) }
  assert hr == 0i32
  assert (load_u32_at(buf, 0usize) & 65535u32) == 8u32
  let b = load_ptr(buf, 8usize)
  let s = unsafe { bstr_to_string(b) }
  if !nullp(b) && !nullp(freefn) { unsafe { c_call_void(freefn, b) } }
  unsafe { heap_free(buf) }
  s
}

fn name_of(base: RawPtr, freefn: RawPtr) -> String {
  prop_bstr(base, 30005i32, freefn)
}

fn prop_i4(base: RawPtr, prop: I32) -> I32 {
  let buf = unsafe { heap_alloc(24usize) }
  assert !nullp(buf)
  let hr = unsafe { c_call_i32(vtbl_fn(base, 5usize), base, prop, buf) }
  assert hr == 0i32
  let v = to_i32(load_u32_at(buf, 8usize))
  unsafe { heap_free(buf) }
  v
}

fn provider_options(base: RawPtr) -> I32 {
  let out = unsafe { heap_alloc(8usize) }
  assert !nullp(out)
  let hr = unsafe { c_call_i32(vtbl_fn(base, 3usize), base, out) }
  assert hr == 0i32
  let v = to_i32(load_u32_at(out, 0usize))
  unsafe { heap_free(out) }
  v
}

fn get_pattern(base: RawPtr, pattern_id: I32) -> RawPtr {
  let out = unsafe { heap_alloc(8usize) }
  assert !nullp(out)
  let hr = unsafe { c_call_i32(vtbl_fn(base, 4usize), base, pattern_id, out) }
  assert hr == 0i32
  let p = load_ptr(out, 0usize)
  unsafe { heap_free(out) }
  p
}

fn navigate_frag(frag: RawPtr, dir: I32) -> RawPtr {
  let out = unsafe { heap_alloc(8usize) }
  assert !nullp(out)
  let hr = unsafe { c_call_i32(vtbl_fn(frag, 3usize), frag, dir, out) }
  assert hr == 0i32
  let p = load_ptr(out, 0usize)
  unsafe { heap_free(out) }
  p
}

fn find_child(root_base: RawPtr, want: String, freefn: RawPtr) -> RawPtr {
  var frag = navigate_frag(add_ptr(root_base, 8usize), 3i32)
  var guard = 0usize
  while !nullp(frag) && guard < 64usize {
    let base = sub_ptr(frag, 8usize)
    if name_of(base, freefn) == want { return base }
    let next = navigate_frag(frag, 1i32)
    release_iface(frag)
    frag = next
    guard += 1usize
  }
  base_ptr(0usize)
}

fn children_csv(root_base: RawPtr, freefn: RawPtr) -> String {
  var out = ""
  var frag = navigate_frag(add_ptr(root_base, 8usize), 3i32)
  var guard = 0usize
  while !nullp(frag) && guard < 64usize {
    if guard > 0usize { out = out + "," }
    out = out + name_of(sub_ptr(frag, 8usize), freefn)
    let next = navigate_frag(frag, 1i32)
    release_iface(frag)
    frag = next
    guard += 1usize
  }
  out
}

fn iface_out_i32(iface: RawPtr, slot: USize) -> I32 {
  let out = unsafe { heap_alloc(8usize) }
  assert !nullp(out)
  let hr = unsafe { c_call_i32(vtbl_fn(iface, slot), iface, out) }
  assert hr == 0i32
  let v = to_i32(load_u32_at(out, 0usize))
  unsafe { heap_free(out) }
  v
}

fn iface_out_f64(iface: RawPtr, slot: USize) -> F64 {
  let out = unsafe { heap_alloc(8usize) }
  assert !nullp(out)
  let hr = unsafe { c_call_i32(vtbl_fn(iface, slot), iface, out) }
  assert hr == 0i32
  let bits = unsafe { load_u64(out, 0usize) }
  unsafe { heap_free(out) }
  unsafe { f64_from_bits(bits) }
}

fn iface_out_bstr(iface: RawPtr, slot: USize, freefn: RawPtr) -> String {
  let out = unsafe { heap_alloc(8usize) }
  assert !nullp(out)
  let hr = unsafe { c_call_i32(vtbl_fn(iface, slot), iface, out) }
  assert hr == 0i32
  let b = load_ptr(out, 0usize)
  let s = unsafe { bstr_to_string(b) }
  if !nullp(b) && !nullp(freefn) { unsafe { c_call_void(freefn, b) } }
  unsafe { heap_free(out) }
  s
}

fn iface_set_bstr(iface: RawPtr, slot: USize, text: String, allocfn: RawPtr, freefn: RawPtr) -> I32 {
  let w = win32_utf16_alloc(text)
  assert !nullp(w)
  let b = unsafe { c_call_ptr(allocfn, w) }
  unsafe { heap_free(w) }
  assert !nullp(b)
  let hr = unsafe { c_call_i32(vtbl_fn(iface, slot), iface, b) }
  if !nullp(freefn) { unsafe { c_call_void(freefn, b) } }
  hr
}

fn host_from_ud(udval: I64) unsafe -> UiaNativeHost {
  uia_native_host_from_block(to_u64(udval))
}

fn smoke_wndproc(hwnd: RawPtr, msg: U32, wparam: U64, lparam: I64) io -> I64 {
  if msg == 0x003du32 {
    let u32dll = win32_load_dll("user32.dll")
    let gwl = win32_sym(u32dll, "GetWindowLongPtrW")
    if !nullp(gwl) {
      let udval = unsafe { c_call_i64(gwl, hwnd, -21i32) }
      if udval != 0i64 {
        var host = unsafe { host_from_ud(udval) }
        let r = unsafe { uia_handle_getobject(inout host, to_u64(int_from_ptr(hwnd)), msg, wparam, lparam) }
        if r.handled { return r.result }
      }
    }
  }
  let u32dll2 = win32_load_dll("user32.dll")
  let def = win32_sym(u32dll2, "DefWindowProcW")
  if nullp(def) { return 0i64 }
  unsafe { c_call_i64(def, hwnd, msg, wparam, lparam) }
}

fn sty() -> ElementStyle {
  ElementStyle.new(Color.transparent(), Color.rgb(255u8, 255u8, 255u8))
}

fn el(key: U32, role: String, x: F64, y: F64, w: F64, h: F64, label: String) -> Element {
  Element.new(key, role, Rect.new(x, y, w, h), sty()).text(label)
}

fn make_snapshot(checked: Bool, generation: U64) -> AccessSnapshot {
  var tree = ElementTree.new()
  assert tree.push(el(10u32, "group", 0.0, 0.0, 400.0, 600.0, "Settings"))
  var sw = el(11u32, "switch", 10.0, 10.0, 120.0, 30.0, "Wi-Fi")
  sw.focusable = true
  assert tree.push(sw.on_click(7u32).child_of(10u32))
  var tb = el(12u32, "textbox", 10.0, 50.0, 200.0, 30.0, "Name")
  tb.focusable = true
  assert tree.push(tb.child_of(10u32))
  var sl = el(13u32, "slider", 10.0, 90.0, 200.0, 30.0, "Volume")
  sl.focusable = true
  assert tree.push(sl.on_click(9u32).child_of(10u32))
  assert tree.push(el(14u32, "button", 10.0, 130.0, 120.0, 30.0, "Save").on_click(1u32).child_of(10u32))
  var tab = el(15u32, "tab", 10.0, 170.0, 120.0, 30.0, "General")
  tab.focusable = true
  assert tree.push(tab.on_click(5u32).child_of(10u32))
  assert tree.push(el(16u32, "alert", 10.0, 210.0, 200.0, 20.0, "Saved").child_of(10u32))
  assert tree.push(el(17u32, "status", 10.0, 235.0, 200.0, 20.0, "Ready").child_of(10u32))
  assert tree.push(el(18u32, "progress", 10.0, 260.0, 200.0, 20.0, "Done").child_of(10u32))
  assert tree.push(el(19u32, "scroll", 10.0, 290.0, 200.0, 100.0, "ScrollPane").child_of(10u32))
  assert tree.push(el(23u32, "button", 15.0, 295.0, 100.0, 25.0, "Row").on_click(4u32).child_of(19u32))
  assert tree.push(el(22u32, "dialog", 10.0, 490.0, 200.0, 100.0, "About").child_of(10u32))
  var metas: List[AccessMeta] = List.empty()
  metas.push(AccessMeta.new(11u32).with_checked(checked))
  metas.push(AccessMeta.new(12u32).with_text_value("Amina"))
  metas.push(AccessMeta.new(13u32).with_range(0.0, 100.0, 1.0).with_number_value(80.0))
  var tab_meta = AccessMeta.new(15u32)
  tab_meta.selected = true
  metas.push(tab_meta)
  metas.push(AccessMeta.new(16u32).with_live(2u32))
  metas.push(AccessMeta.new(17u32).with_live(1u32))
  metas.push(AccessMeta.new(18u32).with_number_value(40.0))
  var dlg_meta = AccessMeta.new(22u32)
  dlg_meta.expanded = true
  metas.push(dlg_meta)
  snapshot_access(ref tree, metas, 11u32, 1u32, generation, 0u32)
}

fn main() io {
  let api = Win32Api.load()
  assert !nullp(api.create_window_ex_w) && !nullp(api.register_class_ex_w) && !nullp(api.get_module_handle_w)
  let oleaut = win32_load_dll("OleAut32.dll")
  let parse = win32_sym(win32_load_dll("ole32.dll"), "IIDFromString")
  assert !nullp(parse)
  let freefn = win32_sym(oleaut, "SysFreeString")
  let allocfn = win32_sym(oleaut, "SysAllocString")
  assert !nullp(allocfn)
  let sendfn = win32_sym(api.user32, "SendMessageW")
  let setwl = win32_sym(api.user32, "SetWindowLongPtrW")
  assert !nullp(sendfn)
  let hinst = unsafe { c_call_ptr(api.get_module_handle_w, base_ptr(0usize)) }
  let cls_w = win32_utf16_alloc("SweatUiaSmoke")
  let title_w = win32_utf16_alloc("Sweat UIA Smoke")
  assert !nullp(cls_w) && !nullp(title_w)
  let wc = unsafe { heap_alloc(80usize) }
  assert !nullp(wc)
  unsafe { store_u32(wc, 0usize, 80u32) }
  unsafe { store_u32(wc, 4usize, 0x0023u32) }
  unsafe { store_u64(wc, 8usize, to_u64(int_from_ptr(fn_addr(smoke_wndproc)))) }
  unsafe { store_u64(wc, 24usize, to_u64(int_from_ptr(hinst))) }
  unsafe { store_u64(wc, 64usize, to_u64(int_from_ptr(cls_w))) }
  let atom = unsafe { c_call_u32(api.register_class_ex_w, wc) }
  assert atom != 0u32
  let hwnd = unsafe { c_call_ptr(api.create_window_ex_w, 0u32, cls_w, title_w, 0x00cf0000u32 | 0x10000000u32, -2147483648i32, -2147483648i32, 640i32, 480i32, base_ptr(0usize), base_ptr(0usize), hinst, base_ptr(0usize)) }
  assert !nullp(hwnd)
  unsafe { heap_free(wc) }
  unsafe { heap_free(cls_w) }
  unsafe { heap_free(title_w) }
  let hwnd_u64 = to_u64(int_from_ptr(hwnd))

  var adapter = UiaAdapter.new()
  var snap1 = make_snapshot(true, 1u64)
  assert adapter.publish_access(ref snap1, 0.0, 0.0, 1.0) == 0u32
  let reg_err = adapter.register_native_hwnd(hwnd_u64)
  if reg_err == 8u32 {
    println("{\"mode\":\"unavailable\",\"register_err\":8}")
    if !nullp(api.destroy_window) { let _d = unsafe { c_call_i32(api.destroy_window, hwnd) } }
    return
  }
  assert reg_err == 0u32 && adapter.native_bridge_available()
  assert adapter.prepare_native() == 0u32 && adapter.native_block() != 0u64
  if !nullp(setwl) {
    let _prev = unsafe { c_call_i64(setwl, hwnd, -21i32, to_int(adapter.native_block())) }
  }
  let root1_addr = unsafe { adapter.native_root_ptr() }
  let root1 = base_ptr(to_usize(root1_addr))
  assert !nullp(root1)
  check_interface(parse, root1, r#"{620CE2A5-AB8F-40A9-86CB-DE3C75599B58}"#, add_ptr(root1, 16usize))
  let gmres = unsafe { c_call_i64(sendfn, hwnd, 0x003di32, 0i64, -25i64) }
  assert gmres != 0i64
  assert provider_options(root1) == 2i32
  assert name_of(root1, freefn) == "Settings"
  assert prop_i4(root1, 30003i32) == 50026i32
  let kids = children_csv(root1, freefn)
  assert kids == "Wi-Fi,Name,Volume,Save,General,Saved,Ready,Done,ScrollPane,About"

  let save = find_child(root1, "Save", freefn)
  assert !nullp(save)
  let inv_pat = get_pattern(save, 10000i32)
  assert !nullp(inv_pat)
  check_interface(parse, save, r#"{54FCB24B-E18E-47A2-B4D3-ECCBE77599A2}"#, inv_pat)
  let rect = unsafe { heap_alloc(32usize) }
  assert !nullp(rect)
  let frag = add_ptr(save, 8usize)
  let rect_hr = unsafe { c_call_i32(vtbl_fn(frag, 5usize), frag, rect) }
  assert rect_hr == 0i32
  unsafe {
    assert f64_from_bits(load_u64(rect, 0usize)) == 10.0 && f64_from_bits(load_u64(rect, 8usize)) == 130.0
    assert f64_from_bits(load_u64(rect, 16usize)) == 120.0 && f64_from_bits(load_u64(rect, 24usize)) == 30.0
    heap_free(rect)
  }
  assert call0(inv_pat, 3usize) == 0i32
  var msgs = adapter.drain_native()
  assert msgs.len() == 1usize && msgs[0usize].kind == 1u32 && msgs[0usize].action == 1u32 && msgs[0usize].key == 14u32

  let sw = find_child(root1, "Wi-Fi", freefn)
  assert !nullp(sw)
  let tog_pat = get_pattern(sw, 10015i32)
  assert !nullp(tog_pat)
  check_interface(parse, sw, r#"{56D00BD0-C4F4-433C-A836-1A52A57E0892}"#, tog_pat)
  assert call0(tog_pat, 3usize) == 0i32
  assert iface_out_i32(tog_pat, 4usize) == 1i32
  msgs = adapter.drain_native()
  assert msgs.len() == 1usize && msgs[0usize].kind == 3u32 && msgs[0usize].action == 7u32

  let tb = find_child(root1, "Name", freefn)
  assert !nullp(tb)
  let val_pat = get_pattern(tb, 10002i32)
  assert !nullp(val_pat)
  check_interface(parse, tb, r#"{C7935180-6FB3-4201-B174-7DF73ADBF64A}"#, val_pat)
  assert iface_out_bstr(val_pat, 4usize, freefn) == "Amina"
  assert iface_set_bstr(val_pat, 3usize, "Zoe2", allocfn, freefn) == 0i32
  msgs = adapter.drain_native()
  assert msgs.len() == 1usize && msgs[0usize].kind == 4u32 && msgs[0usize].value == "Zoe2"

  let sl = find_child(root1, "Volume", freefn)
  assert !nullp(sl)
  let rng_pat = get_pattern(sl, 10003i32)
  assert !nullp(rng_pat)
  check_interface(parse, sl, r#"{36DC7AEF-33E6-4691-AFE1-2BE7274B3D33}"#, rng_pat)
  assert iface_out_f64(rng_pat, 6usize) == 100.0
  assert iface_out_f64(rng_pat, 7usize) == 0.0
  let hr_rng = unsafe { c_call_i32(vtbl_fn(rng_pat, 3usize), rng_pat, 42.5) }
  assert hr_rng == 0i32
  msgs = adapter.drain_native()
  assert msgs.len() == 1usize && msgs[0usize].kind == 4u32
  var has42 = false
  if let _i = msgs[0usize].value.index_of("42") { has42 = true }
  assert has42

  let tab = find_child(root1, "General", freefn)
  assert !nullp(tab)
  let sel_pat = get_pattern(tab, 10010i32)
  assert !nullp(sel_pat)
  check_interface(parse, tab, r#"{FB8B03AF-3BDF-48D4-BD36-1A65793BE168}"#, add_ptr(tab, 88usize))
  assert call0(sel_pat, 3usize) == 0i32
  msgs = adapter.drain_native()
  assert msgs.len() == 1usize && msgs[0usize].kind == 6u32 && msgs[0usize].value == "select"

  let dlg = find_child(root1, "About", freefn)
  assert !nullp(dlg)
  let exp_pat = get_pattern(dlg, 10005i32)
  assert !nullp(exp_pat)
  assert iface_out_i32(exp_pat, 5usize) == 1i32
  assert call0(exp_pat, 4usize) == 0i32
  msgs = adapter.drain_native()
  assert msgs.len() == 1usize && msgs[0usize].kind == 8u32

  let sc = find_child(root1, "ScrollPane", freefn)
  assert !nullp(sc)
  let sc_pat = get_pattern(sc, 10004i32)
  assert !nullp(sc_pat)
  let hr_sc = unsafe { c_call_i32(vtbl_fn(sc_pat, 3usize), sc_pat, 0i32, 2i32) }
  assert hr_sc == 0i32
  msgs = adapter.drain_native()
  assert msgs.len() == 1usize && msgs[0usize].kind == 9u32 && msgs[0usize].value == "0,2"

  let row_frag = navigate_frag(add_ptr(sc, 8usize), 3i32)
  assert !nullp(row_frag)
  let row_base = sub_ptr(row_frag, 8usize)
  assert name_of(row_base, freefn) == "Row"
  let sci_pat = get_pattern(row_base, 10017i32)
  assert !nullp(sci_pat)
  assert call0(sci_pat, 3usize) == 0i32
  msgs = adapter.drain_native()
  assert msgs.len() == 1usize && msgs[0usize].kind == 10u32

  assert call0(add_ptr(tb, 8usize), 7usize) == 0i32
  msgs = adapter.drain_native()
  assert msgs.len() == 1usize && msgs[0usize].kind == 2u32 && msgs[0usize].key == 12u32

  assert nullp(get_pattern(save, 10005i32))

  /* Update: checked flips off; old-generation actions must fail. */
  var snap2 = make_snapshot(false, 2u64)
  assert adapter.publish_access(ref snap2, 0.0, 0.0, 1.0) == 0u32
  let root2_addr = unsafe { adapter.native_root_ptr() }
  let root2 = base_ptr(to_usize(root2_addr))
  assert !nullp(root2) && name_of(root2, freefn) == "Settings"
  let sw2 = find_child(root2, "Wi-Fi", freefn)
  assert !nullp(sw2)
  let tog2 = get_pattern(sw2, 10015i32)
  assert !nullp(tog2)
  assert iface_out_i32(tog2, 4usize) == 0i32
  assert call0(inv_pat, 3usize) != 0i32
  msgs = adapter.drain_native()
  assert msgs.len() == 0usize
  /* Stale-generation navigation must not leak into the new tree.
  root1 still carries the owned reference from native_root_ptr,
  which keeps the old root object alive for exactly this check. */
  assert nullp(navigate_frag(add_ptr(root1, 8usize), 3i32))
  for pattern in [inv_pat, tog_pat, val_pat, rng_pat, sel_pat, exp_pat, sc_pat, sci_pat, tog2] {
    release_iface(pattern)
  }
  for child in [save, sw, tb, sl, tab, dlg, sc, row_base, sw2] {
    release_iface(add_ptr(child, 8usize))
  }
  let _rel1 = unsafe { adapter.release_native_ptr(to_u64(int_from_ptr(root1))) }
  let _rel2 = unsafe { adapter.release_native_ptr(to_u64(int_from_ptr(root2))) }

  let disposed1 = adapter.dispose_native()
  assert disposed1 == 12u32
  assert adapter.dispose_native() == 0u32
  assert !adapter.native_bridge_available()
  let go = adapter.handle_getobject(0x003du32, 0u64, -25i64)
  assert !go.handled

  assert adapter.register_native_hwnd(hwnd_u64) == 0u32
  let root3_addr = unsafe { adapter.native_root_ptr() }
  let root3 = base_ptr(to_usize(root3_addr))
  assert !nullp(root3) && name_of(root3, freefn) == "Settings"
  let _rel3 = unsafe { adapter.release_native_ptr(to_u64(int_from_ptr(root3))) }
  assert adapter.dispose_native() == 12u32

  if !nullp(api.destroy_window) { let _d2 = unsafe { c_call_i32(api.destroy_window, hwnd) } }
  println("{\"mode\":\"ok\",\"kids\":\"{kids}\",\"disposed\":{disposed1},\"gen\":{adapter.generation()}}")
}
'''


def run(command, cwd=ROOT, timeout=600):
    result = subprocess.run(command, cwd=cwd, capture_output=True,
                            text=True, timeout=timeout)
    assert result.returncode == 0, result.stdout + result.stderr
    return result.stdout


def check_pe(path):
    data = path.read_bytes()
    assert data[:2] == b"MZ", path
    assert b"PE\0\0" in data[:4096], path
    assert len(data) > 8192, (path, len(data))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--compiler", default=ROOT / "build/sweat-stage2")
    args = parser.parse_args()
    compiler = Path(args.compiler).resolve()
    assert compiler.is_file(), compiler

    with tempfile.TemporaryDirectory(prefix="sweat-ui-uia-smoke-") as tmp:
        scratch = Path(tmp)
        package = scratch / "uia-smoke"
        (package / "src").mkdir(parents=True)
        (package / "sweat.json").write_text(
            '{"name":"uia_smoke","src":"src","dependencies":'
            '{"sweat_ui":{"path":"' + (ROOT / "packages/sweat-ui").as_posix() + '"}}}')
        (package / "src/main.swt").write_text(SMOKE)

        featured = scratch / "uia-smoke-featured.exe"
        run([compiler, "build", package, "--no-cache", "--release",
             "--features", "uia-native", "--desktop-runtime", "--target", "windows-x64",
             "-o", featured])
        check_pe(featured)
        print("windows-x64+uia-native smoke cross-build passed (PE verified)")

        plain = scratch / "uia-smoke-plain.exe"
        run([compiler, "build", package, "--no-cache", "--release",
             "--desktop-runtime", "--target", "windows-x64", "-o", plain])
        check_pe(plain)
        print("windows-x64 smoke cross-build without feature passed (PE verified)")

        if platform.system() == "Windows":
            import json
            out = run([str(featured)], cwd=scratch)
            report = json.loads(out.strip().splitlines()[-1])
            assert report["mode"] == "ok", report
            assert report["disposed"] == 12, report
            print("WINDOWS HOST SMOKE OK (featured):", report)
            out2 = run([str(plain)], cwd=scratch)
            report2 = json.loads(out2.strip().splitlines()[-1])
            assert report2["mode"] == "unavailable", report2
            print("WINDOWS HOST SMOKE OK (plain build reports unavailable):", report2)
        else:
            print("SKIP Windows host execution: not a Windows host "
                  "(compile-only; run this test on Windows for the live smoke)")

    print("UI_UIA_WINDOWS_SMOKE_OK")


if __name__ == "__main__":
    main()
