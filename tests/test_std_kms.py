#!/usr/bin/env python3
"""Focused, display-free checks for std.kms buffer, layout and teardown safety.

No DRM device is opened. Struct offsets and ioctl numbers are compared with the
kernel UAPI headers through a gcc-compiled probe, and the open/present/close
sequence runs against a fake ioctl layer whose decoding offsets come from the
same probe. The card node is a regular file, so mmap, munmap and close are real.
"""
import argparse
import ast
import os
import re
import shutil
import subprocess
import sys
import tempfile

from kms_fixture import native_kms_syscalls

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SOURCE = os.path.join(ROOT, "compiler", "src", "stdlib_kms.swt")
FIXTURE = os.path.join(ROOT, "tests", "fixtures", "std_kms_compile.swt")

failures = 0


def check(name, passed, detail=""):
    global failures
    print(f"  [{'PASS' if passed else 'FAIL'}] {name}")
    if not passed:
        failures += 1
        if detail:
            print(f"         {detail}")


def generated_source():
    output = []
    prefix = "bbuf_lit(inout a, inout b, "
    text = open(SOURCE, encoding="utf-8").read()
    i = 0
    n = len(text)
    while i < n:
        nl = text.find("\n", i)
        if nl < 0:
            nl = n
        raw_line = text[i:nl]
        line = raw_line.strip()
        i = nl + 1
        for pfx in (prefix, "str_lit("):
            if line.startswith(pfx):
                arg = line[len(pfx):]
                if arg.startswith("r#"):
                    hashes = 0
                    while 1 + hashes < len(arg) and arg[1 + hashes] == "#":
                        hashes += 1
                    if 1 + hashes < len(arg) and arg[1 + hashes] == '"':
                        close = '"' + ("#" * hashes) + ")"
                        start_col = raw_line.index(pfx) + len(pfx) + 2 + hashes
                        body_start = (i - len(raw_line) - 1) + start_col
                        if nl == n:
                            body_start = (n - len(raw_line)) + start_col
                        end = text.find(close, body_start)
                        if end >= 0:
                            output.append(text[body_start:end])
                            after = text.find("\n", end + len(close))
                            i = n if after < 0 else after + 1
                            break
                elif pfx == prefix and line.endswith(")"):
                    output.append(ast.literal_eval(arg[:-1]))
                    break
    return "".join(output)


# Module constant -> C expression evaluated against <drm/drm.h> and <drm/drm_mode.h>.
LAYOUT = {
    "DRM_IOCTL_GET_CAP": "DRM_IOCTL_GET_CAP",
    "DRM_IOCTL_SET_MASTER": "DRM_IOCTL_SET_MASTER",
    "DRM_IOCTL_DROP_MASTER": "DRM_IOCTL_DROP_MASTER",
    "DRM_IOCTL_MODE_GETRESOURCES": "DRM_IOCTL_MODE_GETRESOURCES",
    "DRM_IOCTL_MODE_GETCONNECTOR": "DRM_IOCTL_MODE_GETCONNECTOR",
    "DRM_IOCTL_MODE_GETENCODER": "DRM_IOCTL_MODE_GETENCODER",
    "DRM_IOCTL_MODE_CREATE_DUMB": "DRM_IOCTL_MODE_CREATE_DUMB",
    "DRM_IOCTL_MODE_MAP_DUMB": "DRM_IOCTL_MODE_MAP_DUMB",
    "DRM_IOCTL_MODE_ADDFB": "DRM_IOCTL_MODE_ADDFB",
    "DRM_IOCTL_MODE_SETGAMMA": "DRM_IOCTL_MODE_SETGAMMA",
    "LUT_BYTES": "sizeof(struct drm_mode_crtc_lut)",
    "LUT_ID": "offsetof(struct drm_mode_crtc_lut, crtc_id)",
    "LUT_SIZE": "offsetof(struct drm_mode_crtc_lut, gamma_size)",
    "LUT_RED": "offsetof(struct drm_mode_crtc_lut, red)",
    "LUT_GREEN": "offsetof(struct drm_mode_crtc_lut, green)",
    "LUT_BLUE": "offsetof(struct drm_mode_crtc_lut, blue)",
    "CRTC_GAMMA_SIZE": "offsetof(struct drm_mode_crtc, gamma_size)",
    "DRM_IOCTL_MODE_GETCRTC": "DRM_IOCTL_MODE_GETCRTC",
    "DRM_IOCTL_MODE_SETCRTC": "DRM_IOCTL_MODE_SETCRTC",
    "DRM_IOCTL_MODE_PAGE_FLIP": "DRM_IOCTL_MODE_PAGE_FLIP",
    "DRM_IOCTL_MODE_CURSOR": "DRM_IOCTL_MODE_CURSOR",
    "DRM_IOCTL_MODE_DESTROYDUMB": "DRM_IOCTL_MODE_DESTROY_DUMB",
    "DRM_CAP_DUMB_BUFFER": "DRM_CAP_DUMB_BUFFER",
    "DRM_MODE_TYPE_PREFERRED": "DRM_MODE_TYPE_PREFERRED",
    "DRM_MODE_PAGE_FLIP_EVENT": "DRM_MODE_PAGE_FLIP_EVENT",
    "RES_CRTCS_PTR": "offsetof(struct drm_mode_card_res, crtc_id_ptr)",
    "RES_CONNECTORS_PTR": "offsetof(struct drm_mode_card_res, connector_id_ptr)",
    "RES_COUNT_FBS": "offsetof(struct drm_mode_card_res, count_fbs)",
    "RES_COUNT_CRTCS": "offsetof(struct drm_mode_card_res, count_crtcs)",
    "RES_COUNT_CONNECTORS": "offsetof(struct drm_mode_card_res, count_connectors)",
    "RES_COUNT_ENCODERS": "offsetof(struct drm_mode_card_res, count_encoders)",
    "CN_ENCODERS_PTR": "offsetof(struct drm_mode_get_connector, encoders_ptr)",
    "CN_MODES_PTR": "offsetof(struct drm_mode_get_connector, modes_ptr)",
    "CN_PROPS_PTR": "offsetof(struct drm_mode_get_connector, props_ptr)",
    "CN_PROP_VALUES_PTR": "offsetof(struct drm_mode_get_connector, prop_values_ptr)",
    "CN_COUNT_MODES": "offsetof(struct drm_mode_get_connector, count_modes)",
    "CN_COUNT_PROPS": "offsetof(struct drm_mode_get_connector, count_props)",
    "CN_COUNT_ENCODERS": "offsetof(struct drm_mode_get_connector, count_encoders)",
    "CN_ENCODER_ID": "offsetof(struct drm_mode_get_connector, encoder_id)",
    "CN_CONNECTOR_ID": "offsetof(struct drm_mode_get_connector, connector_id)",
    "CN_CONNECTION": "offsetof(struct drm_mode_get_connector, connection)",
    "EN_CRTC_ID": "offsetof(struct drm_mode_get_encoder, crtc_id)",
    "EN_POSSIBLE_CRTCS": "offsetof(struct drm_mode_get_encoder, possible_crtcs)",
    "MODE_BYTES": "sizeof(struct drm_mode_modeinfo)",
    "MODE_WORDS": "sizeof(struct drm_mode_modeinfo) / 4",
    "MODE_HDISPLAY": "offsetof(struct drm_mode_modeinfo, hdisplay)",
    "MODE_VDISPLAY": "offsetof(struct drm_mode_modeinfo, vdisplay)",
    "MODE_TYPE": "offsetof(struct drm_mode_modeinfo, type)",
    "DUMB_HEIGHT": "offsetof(struct drm_mode_create_dumb, height)",
    "DUMB_WIDTH": "offsetof(struct drm_mode_create_dumb, width)",
    "DUMB_BPP": "offsetof(struct drm_mode_create_dumb, bpp)",
    "DUMB_FLAGS": "offsetof(struct drm_mode_create_dumb, flags)",
    "DUMB_HANDLE": "offsetof(struct drm_mode_create_dumb, handle)",
    "DUMB_PITCH": "offsetof(struct drm_mode_create_dumb, pitch)",
    "DUMB_SIZE": "offsetof(struct drm_mode_create_dumb, size)",
    "MAP_HANDLE": "offsetof(struct drm_mode_map_dumb, handle)",
    "MAP_OFFSET": "offsetof(struct drm_mode_map_dumb, offset)",
    "FB_ID": "offsetof(struct drm_mode_fb_cmd, fb_id)",
    "FB_WIDTH": "offsetof(struct drm_mode_fb_cmd, width)",
    "FB_HEIGHT": "offsetof(struct drm_mode_fb_cmd, height)",
    "FB_PITCH": "offsetof(struct drm_mode_fb_cmd, pitch)",
    "FB_BPP": "offsetof(struct drm_mode_fb_cmd, bpp)",
    "FB_DEPTH": "offsetof(struct drm_mode_fb_cmd, depth)",
    "FB_HANDLE": "offsetof(struct drm_mode_fb_cmd, handle)",
    "CRTC_BYTES": "sizeof(struct drm_mode_crtc)",
    "CRTC_CONNECTORS_PTR": "offsetof(struct drm_mode_crtc, set_connectors_ptr)",
    "CRTC_COUNT_CONNECTORS": "offsetof(struct drm_mode_crtc, count_connectors)",
    "CRTC_ID": "offsetof(struct drm_mode_crtc, crtc_id)",
    "CRTC_FB_ID": "offsetof(struct drm_mode_crtc, fb_id)",
    "CRTC_X": "offsetof(struct drm_mode_crtc, x)",
    "CRTC_Y": "offsetof(struct drm_mode_crtc, y)",
    "CRTC_MODE_VALID": "offsetof(struct drm_mode_crtc, mode_valid)",
    "CRTC_MODE": "offsetof(struct drm_mode_crtc, mode)",
}

# Offsets the fake device uses to decode requests and fill replies.
FAKE_FIELDS = {
    "cur_flags": "offsetof(struct drm_mode_cursor, flags)",
    "cur_crtc": "offsetof(struct drm_mode_cursor, crtc_id)",
    "cur_x": "offsetof(struct drm_mode_cursor, x)",
    "cur_y": "offsetof(struct drm_mode_cursor, y)",
    "cur_w": "offsetof(struct drm_mode_cursor, width)",
    "cur_handle": "offsetof(struct drm_mode_cursor, handle)",
    "flip_crtc": "offsetof(struct drm_mode_crtc_page_flip, crtc_id)",
    "flip_fb": "offsetof(struct drm_mode_crtc_page_flip, fb_id)",
    "flip_flags": "offsetof(struct drm_mode_crtc_page_flip, flags)",
    "destroy_handle": "offsetof(struct drm_mode_destroy_dumb, handle)",
    "cap_value": "offsetof(struct drm_get_cap, value)",
    "enc_id": "offsetof(struct drm_mode_get_encoder, encoder_id)",
    "cursor_bo": "DRM_MODE_CURSOR_BO",
    "cursor_move": "DRM_MODE_CURSOR_MOVE",
}


def header_layout(td):
    gcc = shutil.which("gcc") or shutil.which("cc")
    if not gcc:
        return None, "no C compiler"
    exprs = {**LAYOUT, **FAKE_FIELDS}
    body = "\n".join(f'  printf("{name} %llu\\n", (unsigned long long)({expr}));' for name, expr in exprs.items())
    probe = os.path.join(td, "drm_layout.c")
    with open(probe, "w") as out:
        out.write("#include <stdio.h>\n#include <stddef.h>\n#include <drm/drm.h>\n#include <drm/drm_mode.h>\n"
                  f"int main(void) {{\n{body}\n  return 0;\n}}\n")
    exe = os.path.join(td, "drm_layout")
    built = subprocess.run([gcc, "-o", exe, probe], capture_output=True, text=True)
    if built.returncode != 0:
        return None, "kernel DRM UAPI headers unavailable: " + built.stderr.strip().splitlines()[0]
    ran = subprocess.run([exe], capture_output=True, text=True, check=True)
    return {k: int(v) for k, v in (line.split() for line in ran.stdout.splitlines())}, ""


def module_constants(generated):
    found = {}
    for name, value in re.findall(r"^const (\w+): \w+ = (0x[0-9A-Fa-f]+|\d+)", generated, re.M):
        found[name] = int(value, 0)
    return found


FAKE_TEMPLATE = r"""
@cfg(all(target_arch = "aarch64", not(target_os = "macos")))
const SYS_PREAD64: Int = 67
@cfg(not(all(target_arch = "aarch64", not(target_os = "macos"))))
const SYS_PREAD64: Int = 17
@cfg(all(target_arch = "aarch64", not(target_os = "macos")))
const SYS_PWRITE64: Int = 68
@cfg(not(all(target_arch = "aarch64", not(target_os = "macos"))))
const SYS_PWRITE64: Int = 18
fn kms_fake_slot(fd: I32, slot: Int) unsafe io -> U32 {
  let b = heap_alloc(8usize)
  store_u32(b, 0usize, 0u32)
  let _ = syscall(SYS_PREAD64, to_int(fd), b, 4usize, 65536 + slot * 4)
  let v = load_u32(b, 0usize)
  heap_free(b)
  v
}

fn kms_fake_store(fd: I32, slot: Int, v: U32) unsafe io -> Unit {
  let b = heap_alloc(8usize)
  store_u32(b, 0usize, v)
  let _ = syscall(SYS_PWRITE64, to_int(fd), b, 4usize, 65536 + slot * 4)
  heap_free(b)
}

fn kms_fake_log(s: String) io -> Unit {
  let line = s + "\n"
  let _ = unsafe { syscall(SYS_WRITE, 1, str_ptr(line), str_len(line)) }
}

fn kms_fake_n(v: U32) -> String {
  String.from_u64(to_u64(v))
}

fn kms_fake_ioctl(fd: I32, req: U64, arg: RawPtr) unsafe io -> Int {
  if req == EVIOCGBIT_KEYS {
    if fd == 42i32 { return -1 }
    store_u8(arg, 34usize, 1u8)
    store_u8(arg, 95usize, 128u8)
    return 96
  }
  let scenario = kms_fake_slot(fd, 0)
  if req == {DRM_IOCTL_GET_CAP}u64 {
    store_u64(arg, {cap_value}usize, 1u64)
    return 0
  }
  if req == {DRM_IOCTL_SET_MASTER}u64 {
    kms_fake_log("SET_MASTER")
    return 0
  }
  if req == {DRM_IOCTL_DROP_MASTER}u64 {
    kms_fake_log("DROP_MASTER")
    return 0
  }
  if req == {DRM_IOCTL_MODE_GETRESOURCES}u64 {
    let cp = load_u64(arg, {RES_CONNECTORS_PTR}usize)
    if cp != 0u64 && load_u32(arg, {RES_COUNT_CONNECTORS}usize) >= 2u32 {
      let p = ptr_from_int(to_usize(cp))
      store_u32(p, 0usize, 31u32)
      store_u32(p, 4usize, 32u32)
    }
    let kp = load_u64(arg, {RES_CRTCS_PTR}usize)
    if kp != 0u64 && load_u32(arg, {RES_COUNT_CRTCS}usize) >= 2u32 {
      let p = ptr_from_int(to_usize(kp))
      store_u32(p, 0usize, 41u32)
      store_u32(p, 4usize, 42u32)
    }
    store_u32(arg, {RES_COUNT_CONNECTORS}usize, 2u32)
    store_u32(arg, {RES_COUNT_CRTCS}usize, 2u32)
    return 0
  }
  if req == {DRM_IOCTL_MODE_GETCONNECTOR}u64 {
    let cid = load_u32(arg, {CN_CONNECTOR_ID}usize)
    if cid != 31u32 && cid != 32u32 {
      return -2
    }
    let mp = load_u64(arg, {CN_MODES_PTR}usize)
    if mp != 0u64 && load_u32(arg, {CN_COUNT_MODES}usize) >= 1u32 {
      let p = ptr_from_int(to_usize(mp))
      store_u32(p, {MODE_HDISPLAY}usize, 64u32)
      store_u32(p, {MODE_VDISPLAY}usize, 32u32)
      store_u32(p, {MODE_TYPE}usize, {DRM_MODE_TYPE_PREFERRED}u32)
    }
    let ep = load_u64(arg, {CN_ENCODERS_PTR}usize)
    if ep != 0u64 && load_u32(arg, {CN_COUNT_ENCODERS}usize) >= 1u32 {
      store_u32(ptr_from_int(to_usize(ep)), 0usize, cid + 20u32)
    }
    store_u32(arg, {CN_CONNECTION}usize, 1u32)
    store_u32(arg, {CN_COUNT_MODES}usize, 1u32)
    store_u32(arg, {CN_COUNT_ENCODERS}usize, 1u32)
    store_u32(arg, {CN_ENCODER_ID}usize, cid + 20u32)
    return 0
  }
  if req == {DRM_IOCTL_MODE_GETENCODER}u64 {
    let eid = load_u32(arg, {enc_id}usize)
    let crtc = if scenario == 6u32 && eid == 52u32 { 42u32 } else { 41u32 }
    store_u32(arg, {EN_CRTC_ID}usize, crtc)
    store_u32(arg, {EN_POSSIBLE_CRTCS}usize, 3u32)
    return 0
  }
  if req == {DRM_IOCTL_MODE_SETGAMMA}u64 {
    assert load_u32(arg, {LUT_ID}usize) == 41u32
    if load_u32(arg, {LUT_SIZE}usize) != 2u32 { return -22 }
    assert load_u32(ptr_from_int(to_usize(load_u64(arg, {LUT_RED}usize))), 0usize) == 0xffff0000u32
    assert load_u32(ptr_from_int(to_usize(load_u64(arg, {LUT_GREEN}usize))), 0usize) == 0x80000000u32
    assert load_u32(ptr_from_int(to_usize(load_u64(arg, {LUT_BLUE}usize))), 0usize) == 0x40000000u32
    return 0
  }
  if req == {DRM_IOCTL_MODE_GETCRTC}u64 {
    store_u32(arg, {CRTC_GAMMA_SIZE}usize, 2u32)
    kms_fake_log("GETCRTC crtc=" + kms_fake_n(load_u32(arg, {CRTC_ID}usize)))
    if scenario == 4u32 {
      return -22
    }
    if scenario != 3u32 {
      store_u32(arg, {CRTC_FB_ID}usize, 77u32)
      store_u32(arg, {CRTC_X}usize, 5u32)
      store_u32(arg, {CRTC_Y}usize, 6u32)
      store_u32(arg, {CRTC_MODE_VALID}usize, 1u32)
      var i: USize = 0usize
      while i < {MODE_WORDS}usize {
        store_u32(arg, {CRTC_MODE}usize + i * 4usize, 0x5A000000u32 + to_u32(to_int(i)) * 0x00010203u32)
        i += 1usize
      }
    }
    return 0
  }
  if req == {DRM_IOCTL_MODE_CREATE_DUMB}u64 {
    let n = kms_fake_slot(fd, 1)
    kms_fake_store(fd, 1, n + 1u32)
    let w = load_u32(arg, {DUMB_WIDTH}usize)
    let h = load_u32(arg, {DUMB_HEIGHT}usize)
    store_u32(arg, {DUMB_HANDLE}usize, 100u32 + n)
    store_u32(arg, {DUMB_PITCH}usize, w * 4u32)
    store_u64(arg, {DUMB_SIZE}usize, to_u64(w * 4u32 * h))
    return 0
  }
  if req == {DRM_IOCTL_MODE_MAP_DUMB}u64 {
    // Give each scanout and cursor its own 16 KiB mapping. The fake
    // device's control slots begin just past the fourth mapping.
    let handle = load_u32(arg, {MAP_HANDLE}usize)
    if handle < 100u32 || handle > 103u32 { return -12 }
    store_u64(arg, {MAP_OFFSET}usize, to_u64(handle - 100u32) * 16384u64)
    return 0
  }
  if req == {DRM_IOCTL_MODE_ADDFB}u64 {
    assert load_u32(arg, {FB_HANDLE}usize) < 102u32
    store_u32(arg, {FB_ID}usize, 100u32 + load_u32(arg, {FB_HANDLE}usize))
    return 0
  }
  if req == {DRM_IOCTL_MODE_SETCRTC}u64 {
    let fb = load_u32(arg, {CRTC_FB_ID}usize)
    let count = load_u32(arg, {CRTC_COUNT_CONNECTORS}usize)
    var line = "SETCRTC crtc=" + kms_fake_n(load_u32(arg, {CRTC_ID}usize)) + " fb=" + kms_fake_n(fb)
    line = line + " x=" + kms_fake_n(load_u32(arg, {CRTC_X}usize)) + " y=" + kms_fake_n(load_u32(arg, {CRTC_Y}usize))
    line = line + " conns="
    let cp = load_u64(arg, {CRTC_CONNECTORS_PTR}usize)
    var i: U32 = 0u32
    while i < count && cp != 0u64 {
      if i > 0u32 {
        line = line + ","
      }
      line = line + kms_fake_n(load_u32(ptr_from_int(to_usize(cp)), to_usize(i) * 4usize))
      i += 1u32
    }
    line = line + " mode_valid=" + kms_fake_n(load_u32(arg, {CRTC_MODE_VALID}usize)) + " mode="
    var w: USize = 0usize
    while w < {MODE_WORDS}usize {
      if w > 0usize {
        line = line + ","
      }
      line = line + kms_fake_n(load_u32(arg, {CRTC_MODE}usize + w * 4usize))
      w += 1usize
    }
    kms_fake_log(line)
    if scenario == 1u32 && fb >= 200u32 {
      return -16
    }
    if (scenario == 2u32 || scenario == 5u32) && fb == 77u32 {
      return -2
    }
    if scenario == 5u32 && fb == 0u32 {
      return -5
    }
    return 0
  }
  if req == {DRM_IOCTL_MODE_PAGE_FLIP}u64 {
    kms_fake_log("PAGE_FLIP crtc=" + kms_fake_n(load_u32(arg, {flip_crtc}usize)) + " fb=" + kms_fake_n(load_u32(arg, {flip_fb}usize)) + " flags=" + kms_fake_n(load_u32(arg, {flip_flags}usize)))
    return 0
  }
  if req == {DRM_IOCTL_MODE_CURSOR}u64 {
    kms_fake_log("CURSOR flags=" + kms_fake_n(load_u32(arg, {cur_flags}usize)) + " crtc=" + kms_fake_n(load_u32(arg, {cur_crtc}usize)) + " handle=" + kms_fake_n(load_u32(arg, {cur_handle}usize)) + " w=" + kms_fake_n(load_u32(arg, {cur_w}usize)))
    if load_u32(arg, {cur_x}usize) == 99u32 { return -16 }
    return 0
  }
  if req == {DRM_IOCTL_MODE_DESTROYDUMB}u64 {
    kms_fake_log("DESTROY handle=" + kms_fake_n(load_u32(arg, {destroy_handle}usize)))
    return 0
  }
  kms_fake_log("UNKNOWN req=" + String.from_u64(req))
  -25
}

fn main() io {
  assert evdev_has_key(41i32, 272u32).unwrap_or(false)
  assert !evdev_has_key(41i32, 325u32).unwrap_or(true)
  assert evdev_has_key(41i32, 767u32).unwrap_or(false)
  assert !evdev_has_key(41i32, 768u32).is_some()
  assert !evdev_has_key(42i32, 272u32).is_some()
  let opened = unsafe { kms_open_card("fake-card") }
  match opened {
    .ok(s) {
      var screen = s
      kms_fake_log("OPEN ok")
      let n = screen.gamma_size()
      let case_id = unsafe { kms_fake_slot(screen.fd, 0) }
      if case_id == 4u32 { assert n == 0usize } else { assert n == 2usize }
      if n != 0usize {
        assert n == 2usize
        var red: List[U16] = List.empty()
        var green: List[U16] = List.empty()
        var blue: List[U16] = List.empty()
        assert !screen.set_gamma(red, green, blue)
        red.push(0u16); red.push(65535u16)
        green.push(0u16); green.push(32768u16)
        blue.push(0u16)
        assert !screen.set_gamma(red, green, blue)
        blue.push(16384u16)
        assert screen.set_gamma(red, green, blue)
        red.push(0u16); green.push(0u16); blue.push(0u16)
        assert !screen.set_gamma(red, green, blue)
      }
      let src = unsafe { heap_alloc(28usize) }
      unsafe {
        store_u32(src, 4usize, 0x00ff0000u32)
        store_u32(src, 8usize, 0x0000ff00u32)
        store_u32(src, 16usize, 0x000000ffu32)
        store_u32(src, 20usize, 0x00ffffffu32)
      }
      screen.fill(0xff000000u32)
      (inout screen).set_clip(0i32, 1i32, 2i32, 3i32)
      screen.blit_xrgb_scaled(src, 28usize, 4usize, 12u32, 2u32, 2u32, -1i32, 0i32, 4i32, 4i32, 128u32)
      assert screen.get_pixel(0i32, 1i32) == 0xff800000u32
      assert screen.get_pixel(1i32, 1i32) == 0xff008000u32
      assert screen.get_pixel(0i32, 2i32) == 0xff000080u32
      assert screen.get_pixel(1i32, 3i32) == 0xff808080u32
      assert screen.get_pixel(2i32, 2i32) == 0xff000000u32
      (inout screen).clear_clip()
      screen.blit_xrgb_scaled(src, 27usize, 4usize, 12u32, 2u32, 2u32, 0i32, 0i32, 4i32, 4i32, 255u32)
      assert screen.get_pixel(0i32, 0i32) == 0xff000000u32
      /* Exercise every worker boundary and the uneven final band. */
      let original = screen.bufs[screen.back].ptr
      let large = unsafe { heap_alloc(1024usize * 515usize * 4usize) }
      screen.bufs[screen.back].ptr = large
      let old_pitch = screen.stride
      screen.stride = 4096u32
      screen.clip_x1 = 1024i32
      screen.clip_y1 = 515i32
      screen.blit_xrgb_scaled(src, 28usize, 4usize, 12u32, 2u32, 2u32, 0i32, 0i32, 1024i32, 515i32, 255u32)
      screen.blit_xrgb_scaled(src, 28usize, 4usize, 12u32, 2u32, 2u32, 0i32, 0i32, 1024i32, 515i32, 128u32)
      for y in 0usize..515usize {
        let left = unsafe { load_u32(large, y * 4096usize) }
        let right = unsafe { load_u32(large, y * 4096usize + 4092usize) }
        if y < 258usize { assert left == 0xffff0000u32 && right == 0xff00ff00u32 }
        else { assert left == 0xff0000ffu32 && right == 0xffffffffu32 }
      }
      // Transparent black leaves blue intact. Premultiplied 50% red
      // must remain 128, including on the last uneven worker band.
      unsafe {
        store_u32(src, 4usize, 0x80800000u32)
        store_u32(src, 8usize, 0x00000000u32)
        store_u32(src, 16usize, 0x00000000u32)
        store_u32(src, 20usize, 0x80800000u32)
      }
      screen.blit_argb_scaled(src, 28usize, 4usize, 12u32, 2u32, 2u32, 0i32, 0i32, 1024i32, 515i32, 255u32)
      for y in 0usize..515usize {
        let left = unsafe { load_u32(large, y * 4096usize) }
        let right = unsafe { load_u32(large, y * 4096usize + 4092usize) }
        if y < 258usize { assert left == 0xffff0000u32 && right == 0xff00ff00u32 }
        else { assert left == 0xff0000ffu32 && right == 0xffff7f7fu32 }
      }
      // Check a partial final row, a null pointer, overflow, and opacity.
      unsafe { store_u32(large, 4100usize, 0xff0000ffu32) }
      let null_src = unsafe { ptr_from_int(0usize) }
      screen.blit_argb_scaled(null_src, 28usize, 4usize, 12u32, 2u32, 2u32, 0i32, 0i32, 2i32, 2i32, 255u32)
      screen.blit_argb_scaled(src, 27usize, 4usize, 12u32, 2u32, 2u32, 0i32, 0i32, 2i32, 2i32, 255u32)
      screen.blit_argb_scaled(src, 28usize, 4usize, 12u32, 2u32, 2u32, 1i32, 0i32, 2147483647i32, 2i32, 255u32)
      screen.blit_argb_scaled(src, 28usize, 4usize, 12u32, 2u32, 2u32, 0i32, 0i32, 2i32, 2i32, 256u32)
      let guarded = unsafe { load_u32(large, 4100usize) }
      assert guarded == 0xff0000ffu32
      unsafe { store_u32(large, 0usize, 0xff0000ffu32) }
      screen.blit_argb_scaled(src, 28usize, 4usize, 12u32, 2u32, 2u32, -1i32, 0i32, 4i32, 4i32, 128u32)
      let faded = unsafe { load_u32(large, 0usize) }
      assert faded == 0xff4000bfu32
      unsafe {
        store_u32(src, 4usize, 0xff123456u32)
        store_u32(src, 8usize, 0xffabcdefu32)
        store_u32(src, 16usize, 0x01ffffffu32)
        store_u32(large, 4096usize, 0xffffffffu32)
      }
      screen.blit_argb_scaled(src, 28usize, 4usize, 12u32, 2u32, 2u32, 0i32, 0i32, 2i32, 2i32, 255u32)
      let opaque_left = unsafe { load_u32(large, 0usize) }
      assert opaque_left == 0xff123456u32
      let opaque_right = unsafe { load_u32(large, 4usize) }
      assert opaque_right == 0xffabcdefu32
      let saturated = unsafe { load_u32(large, 4096usize) }
      assert saturated == 0xffffffffu32
      /* ARGB_REFERENCE */
      screen.bufs[screen.back].ptr = original
      screen.stride = old_pitch
      (inout screen).clear_clip()
      unsafe { heap_free(large); heap_free(src) }
      (inout screen).present()
      (inout screen).wait_flip()
      let crop = screen.capture_front_xrgb(0u32, 1u32, 3u32, 2u32, false)
      assert crop.len() == 24usize && crop[2usize] == 128u8 && crop[12usize] == 128u8
      assert screen.capture_front_xrgb(screen.width, 0u32, 1u32, 1u32, false).len() == 0usize
      // An unaligned, odd-area crop must skip row padding and normalize
      // every alpha byte, including the last unpaired pixel.
      let front = screen.bufs[screen.front].ptr
      let stride = to_usize(screen.bufs[screen.front].stride)
      for y in 0usize..3usize {
        for x in 0usize..3usize {
          unsafe { store_u32(front, y * stride + (x + 1usize) * 4usize, 0x12345600u32 + to_u32(y * 3usize + x)) }
        }
      }
      let odd = screen.capture_front_xrgb(1u32, 0u32, 3u32, 3u32, false)
      assert odd.len() == 36usize
      for i in 0usize..9usize {
        assert to_usize(odd[i * 4usize]) == i
        assert odd[i * 4usize + 1usize] == 86u8 && odd[i * 4usize + 2usize] == 52u8
        assert odd[i * 4usize + 3usize] == 255u8
      }
      unsafe { store_u32(front, stride + 4usize, 0xff008000u32) }
      let mask = unsafe { heap_alloc(320usize * 64usize) }
      unsafe {
        store_u32(mask, 324usize, 0xff123456u32)
        store_u32(mask, 328usize, 0u32)
      }
      screen.cur_ptr = mask
      screen.cur_size = 320usize * 64usize
      screen.cur_stride = 320u32
      screen.hw_cursor = true
      screen.cursor_visible = true
      screen.cursor_x = -1i32
      screen.cursor_y = 0i32
      let marked = screen.capture_front_xrgb(0u32, 1u32, 2u32, 1u32, true)
      assert marked[0usize] == 86u8 && marked[5usize] == 128u8
      assert screen.capture_front_xrgb(0u32, 1u32, 1u32, 1u32, false)[0usize] == 0u8
      screen.hw_cursor = false
      screen.cursor_visible = false
      screen.cur_size = 0usize
      unsafe { screen.cur_ptr = ptr_from_int(0usize) }
      unsafe { heap_free(mask) }
      assert screen.cursor_init(1u32, 3i32, 4i32)
      assert screen.cur_handle == 102u32 && screen.cursor_spare.is_empty()
      var pixels: List[U32] = List.empty()
      for _ in 0usize..4096usize { pixels.push(0xff123456u32) }
      assert screen.cursor_set_argb(pixels, 0i32, 0i32)
      assert screen.cur_handle == 103u32 && screen.cursor_spare.len() == 1usize
      let painted = screen.capture_front_xrgb(0u32, 0u32, 1u32, 1u32, true)
      assert painted[0usize] == 86u8
      pixels[0usize] = 0x80112233u32
      assert !screen.cursor_set_argb(pixels, 0i32, 0i32)
      pixels[0usize] = 0xff112233u32
      // A refused plane update must not replace the active capture image.
      assert !screen.cursor_set_argb(pixels, 99i32, 0i32)
      assert screen.cur_handle == 103u32 && screen.cursor_x == 0i32
      let retained = screen.capture_front_xrgb(0u32, 0u32, 1u32, 1u32, true)
      assert retained[0usize] == 86u8
      assert screen.cursor_set_argb(pixels, 0i32, 0i32)
      assert screen.cur_handle == 102u32 && screen.cursor_spare[0usize].handle == 103u32
      assert screen.capture_front_xrgb(0u32, 0u32, 1u32, 1u32, true)[0usize] == 51u8
      let allocated = unsafe { kms_fake_slot(screen.fd, 1) }
      assert allocated == 4u32
      (inout screen).panel_off()
      kms_fake_log("CLOSE begin")
      (inout screen).close()
      if screen.fd < 0i32 {
        assert screen.cursor_spare.is_empty() && screen.cur_size == 0usize
        (inout screen).close()
      }
      let state = if screen.fd < 0i32 { "released" } else { "retained" }
      kms_fake_log("CLOSE end " + state)
    }
    .err(e) {
      kms_fake_log("OPEN err " + e.message)
    }
  }
}
"""

SAVED_MODE = [(0x5A000000 + i * 0x00010203) & 0xFFFFFFFF for i in range(17)]
SCENARIOS = {
    0: "close restores the saved fb, position, mode and every bound connector",
    1: "a refused initial SetCrtc leaves the CRTC untouched and releases buffers",
    2: "close falls back to disabling the CRTC when the saved fb is gone",
    3: "close disables a CRTC that was inactive before open",
    4: "close disables the CRTC when GETCRTC failed at open",
    5: "close retains buffers and DRM master when restore and disable both fail",
    6: "close restores only connectors whose encoder drives the CRTC",
}


def ordered(text, *needles):
    positions = [text.find(needle) for needle in needles]
    return -1 not in positions and positions == sorted(positions)


def parse_log(text):
    events = []
    for line in text.splitlines():
        kind, _, rest = line.partition(" ")
        fields = dict(item.split("=", 1) for item in rest.split() if "=" in item)
        events.append((kind, fields, line))
    return events


def setcrtc(fields):
    return {
        "fb": int(fields["fb"]), "x": int(fields["x"]), "y": int(fields["y"]), "crtc": int(fields["crtc"]),
        "conns": [int(c) for c in fields["conns"].split(",")] if fields["conns"] else [],
        "mode_valid": int(fields["mode_valid"]), "mode": [int(m) for m in fields["mode"].split(",")],
    }


def judge(scenario, events):
    kinds = [k for k, _, _ in events]
    sets = [(i, setcrtc(f)) for i, (k, f, _) in enumerate(events) if k == "SETCRTC"]
    if scenario == 1:
        return ("OPEN err" in "\n".join(l for _, _, l in events) and len(sets) == 1 and sets[0][1]["fb"] >= 200
                and kinds.count("DESTROY") == 2 and "GETCRTC" in kinds)
    if kinds.count("OPEN") != 1 or "OPEN ok" not in [l for _, _, l in events]:
        return False
    begin = next(i for i, (_, _, l) in enumerate(events) if l == "CLOSE begin")
    end = next(i for i, (_, _, l) in enumerate(events) if l.startswith("CLOSE end"))
    getcrtc = kinds.index("GETCRTC")
    first = sets[0]
    opened = (getcrtc < first[0] and first[1]["fb"] >= 200 and first[1]["conns"] == [31]
              and first[1]["mode_valid"] == 1 and first[1]["crtc"] == 41)
    flip = any(k == "PAGE_FLIP" for k in kinds[:begin])
    closing = [(i, s) for i, s in sets if begin < i < end]
    hide = [i for i, (k, f, _) in enumerate(events) if begin < i < end and k == "CURSOR" and f["flags"] == "1"
            and f["handle"] == "0"]
    drops = [i for i, k in enumerate(kinds) if begin < i < end and k == "DROP_MASTER"]
    destroys = [i for i, k in enumerate(kinds) if begin < i < end and k == "DESTROY"]
    swaps = [f["handle"] for k, f, _ in events[:begin] if k == "CURSOR" and f["flags"] == "3"]
    if swaps != ["102", "103", "102", "102"] or kinds.count("DESTROY") != len(destroys):
        return False
    disable = {"fb": 0, "x": 0, "y": 0, "crtc": 41, "conns": [], "mode_valid": 0, "mode": [0] * 17}
    restore = {"fb": 77, "x": 5, "y": 6, "crtc": 41, "mode_valid": 1, "mode": SAVED_MODE,
               "conns": [31] if scenario == 6 else [31, 32]}
    expected = {0: [restore], 6: [restore], 2: [restore, disable], 5: [restore, disable],
                3: [disable], 4: [disable]}[scenario]
    ok = opened and flip and [s for _, s in closing] == expected and len(hide) == 1 and hide[0] < closing[0][0]
    if scenario == 5:
        return ok and not drops and not destroys and events[end][2].endswith("retained")
    last = closing[-1][0]
    freed = sorted(int(events[i][1]["handle"]) for i in destroys)
    return (ok and len(drops) == 1 and drops[0] > last and freed == [100, 101, 102, 103] and min(destroys) > last
            and events[end][2].endswith("released"))


def argb_reference():
    """Compare every pixel with the source-over equation, including the untouched border."""
    pixels = [0x00000000, 0xFF11B324, 0x8129657A, 0x4213053F]
    background = 0xFF76B7F4
    lines = ["unsafe {"]
    for offset, pixel in zip((4, 8, 16, 20), pixels):
        lines.append(f"store_u32(src, {offset}usize, 0x{pixel:08x}u32)")
    lines.extend(["}", "(inout screen).set_clip(1i32, 1i32, 5i32, 4i32)"])
    for alpha in (0, 1, 63, 127, 180, 254, 255):
        expected = []
        for y in range(6):
            for x in range(7):
                color = background
                if 1 <= x < 6 and 1 <= y < 5:
                    src = pixels[((y + 1) * 2 // 6) * 2 + (x + 2) * 2 // 9]
                    opacity = alpha / 255
                    remaining = 1 - (src >> 24) / 255 * opacity
                    color = 0xFF000000
                    for shift in (0, 8, 16):
                        channel = ((src >> shift) & 255) * opacity + ((background >> shift) & 255) * remaining
                        color |= round(channel) << shift
                expected.append(f"0x{color:08x}u32")
        lines.extend([
            f"let expected{alpha} = [{', '.join(expected)}]",
            "for i in 0usize..42usize {",
            f"  unsafe {{ store_u32(large, (i/7usize)*4096usize+(i%7usize)*4usize, 0x{background:08x}u32) }}",
            "}",
            "screen.blit_argb_scaled(src, 28usize, 4usize, 12u32, 2u32, 2u32, "
            f"-2i32, -1i32, 9i32, 6i32, {alpha}u32)",
            "for i in 0usize..42usize {",
            "  let actual = unsafe { load_u32(large, (i/7usize)*4096usize+(i%7usize)*4usize) }",
            f"  assert actual == expected{alpha}[i]",
            "}",
        ])
    return "\n".join(lines)


def run_fake_device(compiler, generated, layout, td):
    pkg = os.path.join(td, "kms_fake")
    os.makedirs(os.path.join(pkg, "src"))
    with open(os.path.join(pkg, "sweat.json"), "w") as out:
        out.write('{"name":"kms_fake","version":"0.1.0","entry":"src/main.swt"}\n')
    ioctl = "  syscall(SYS_IOCTL, to_int(fd), req, arg)\n"
    if generated.count(ioctl) != 1 or not generated.startswith("module std.kms\n"):
        check("fake ioctl layer can replace kms_ioctl", False)
        return
    source = native_kms_syscalls(generated).replace("module std.kms\n", "module kms_fake.main\n", 1)
    source = source.replace(ioctl, "  kms_fake_ioctl(fd, req, arg)\n")
    fake = re.sub(r"\{(\w+)\}", lambda m: str(layout[m.group(1)]), FAKE_TEMPLATE)
    with open(os.path.join(pkg, "src", "main.swt"), "w") as out:
        out.write(source + fake.replace("/* ARGB_REFERENCE */", argb_reference()))
    exe = os.path.join(td, "kms_fake_bin")
    built = subprocess.run([compiler, "build", pkg, "--no-cache", "-o", exe, "--human"], capture_output=True, text=True)
    check("fake-device harness builds from the generated module", built.returncode == 0, built.stderr[-2000:])
    if built.returncode != 0:
        return
    for scenario, name in SCENARIOS.items():
        card = os.path.join(td, "fake-card")
        with open(card, "wb") as out:
            out.write(bytes(65536) + scenario.to_bytes(4, "little") + bytes(4))
        ran = subprocess.run([exe], cwd=td, capture_output=True, text=True, timeout=30)
        events = parse_log(ran.stdout)
        try:
            passed = ran.returncode == 0 and judge(scenario, events)
        except (StopIteration, ValueError, IndexError, KeyError):
            passed = False
        check(name, passed, f"rc={ran.returncode} stderr={ran.stderr!r}\n" + ran.stdout)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", default=os.environ.get("SWEAT_BIN", os.path.join(ROOT, "build", "sweat-stage2")))
    args = ap.parse_args()
    compiler = os.path.abspath(args.compiler)
    generated = generated_source()
    cursor_init = generated[
        generated.index("pub fn cursor_init(inout self"):
        generated.index("pub fn cursor_move(inout self")
    ]
    present = generated[generated.index("pub fn present(inout self)"):generated.index("pub fn wait_flip(inout self)")]
    close = generated[generated.index("pub fn close(inout self)"):generated.index("fn kms_cursor_shape()")]
    check("initial front/back roles", "front: 0usize,\n    back: 1usize," in generated)
    check("present swaps roles and marks the flip pending only on success",
          "if r == 0 {\n      let old_front = self.front\n      self.front = self.back\n"
          "      self.back = old_front" in present and "self.flip_pending = true" in present)
    check("close reaps a pending flip and changes the CRTC before releasing buffers",
          ordered(close, "(inout self).wait_flip()", "kms_restore_crtc(self)", "kms_disable_crtc(self)",
                  "if r < 0 { return }", "syscall(SYS_MUNMAP, self.bufs[i].ptr"))
    check("cursor swap publishes only after success and close unmaps both buffers",
          ordered(cursor_init, "kms_allocate(self.fd, 64u32, 64u32, false)",
                  "kms_ioctl(self.fd, DRM_IOCTL_MODE_CURSOR, cmd)", "if r < 0 { return false }",
                  "self.cursor_spare[0usize] = KmsBuffer", "self.cur_ptr = cur.ptr")
          and ordered(close, "syscall(SYS_MUNMAP, spare.ptr, spare.size)",
                      "kms_destroy_dumb(self.fd, spare.handle)",
                      "syscall(SYS_MUNMAP, self.cur_ptr, self.cur_size)",
                      "kms_destroy_dumb(self.fd, self.cur_handle)"))
    check("directory flag follows Linux target ABI",
          '@cfg(target_arch = "aarch64")\nconst KMS_O_DIRECTORY: Int = 16384\n'
          '@cfg(not(target_arch = "aarch64"))\nconst KMS_O_DIRECTORY: Int = 65536\n' in generated)

    if not os.path.exists(compiler):
        print(f"compiler not found: {compiler}", file=sys.stderr)
        return 1
    for target in ("x86_64-linux", "aarch64-linux"):
        result = subprocess.run([compiler, "check", FIXTURE, "--target", target, "--json"],
                                capture_output=True, text=True)
        check(f"generated std.kms type-checks for {target}", result.returncode == 0, result.stderr or result.stdout)

    with tempfile.TemporaryDirectory() as td:
        layout, reason = header_layout(td)
        if layout is None:
            print(f"  [SKIP] DRM UAPI layout and fake-device checks: {reason}")
        else:
            constants = module_constants(generated)
            wrong = [f"{name}: module {constants.get(name)} header {layout[name]}"
                     for name in LAYOUT if constants.get(name) != layout[name]]
            check(f"{len(LAYOUT)} ioctl numbers, flags and struct offsets match <drm/drm_mode.h>", not wrong,
                  "; ".join(wrong))
            run_fake_device(compiler, generated, layout, td)
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
