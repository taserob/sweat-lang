#!/usr/bin/env python3
"""Typed std.kms gamma/VT checks (GAP-03): checked legacy gamma, atomic
GAMMA_LUT set/clear sized by GAMMA_LUT_SIZE, and typed VT/KD ioctls.

No DRM or VT device is opened. Struct offsets and ioctl numbers are compared
with the kernel UAPI headers through a gcc-compiled probe. Behaviour runs
against a fake ioctl layer (the single kms_ioctl syscall site is spliced,
exactly as in test_std_kms.py) over a regular file card node, plus a
--forbid-unsafe client exercised on invalid descriptors and a regular-file
descriptor (ENOTTY). The aarch64 binaries run under QEMU user mode.
"""
import argparse
import ast
import os
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SOURCE = os.environ.get("GAP03_KMS_SOURCE", os.path.join(ROOT, "compiler", "src", "stdlib_kms.swt"))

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


# Module constant -> C expression evaluated against the kernel UAPI headers.
LAYOUT = {
    "DRM_IOCTL_SET_CLIENT_CAP": "DRM_IOCTL_SET_CLIENT_CAP",
    "DRM_IOCTL_MODE_OBJ_GETPROPERTIES": "DRM_IOCTL_MODE_OBJ_GETPROPERTIES",
    "DRM_IOCTL_MODE_GETPROPERTY": "DRM_IOCTL_MODE_GETPROPERTY",
    "DRM_IOCTL_MODE_ATOMIC": "DRM_IOCTL_MODE_ATOMIC",
    "DRM_IOCTL_MODE_CREATEPROPBLOB": "DRM_IOCTL_MODE_CREATEPROPBLOB",
    "DRM_IOCTL_MODE_DESTROYPROPBLOB": "DRM_IOCTL_MODE_DESTROYPROPBLOB",
    "DRM_CLIENT_CAP_ATOMIC": "DRM_CLIENT_CAP_ATOMIC",
    "DRM_MODE_OBJECT_CRTC": "DRM_MODE_OBJECT_CRTC",
    "DRM_MODE_PROP_BLOB": "DRM_MODE_PROP_BLOB",
    "SETCAP_CAPABILITY": "offsetof(struct drm_set_client_cap, capability)",
    "SETCAP_VALUE": "offsetof(struct drm_set_client_cap, value)",
    "OBJPROP_PROPS_PTR": "offsetof(struct drm_mode_obj_get_properties, props_ptr)",
    "OBJPROP_VALUES_PTR": "offsetof(struct drm_mode_obj_get_properties, prop_values_ptr)",
    "OBJPROP_COUNT": "offsetof(struct drm_mode_obj_get_properties, count_props)",
    "OBJPROP_OBJ_ID": "offsetof(struct drm_mode_obj_get_properties, obj_id)",
    "OBJPROP_OBJ_TYPE": "offsetof(struct drm_mode_obj_get_properties, obj_type)",
    "GETPROP_PROP_ID": "offsetof(struct drm_mode_get_property, prop_id)",
    "GETPROP_FLAGS": "offsetof(struct drm_mode_get_property, flags)",
    "GETPROP_NAME": "offsetof(struct drm_mode_get_property, name)",
    "ATOMIC_COUNT_OBJS": "offsetof(struct drm_mode_atomic, count_objs)",
    "ATOMIC_OBJS_PTR": "offsetof(struct drm_mode_atomic, objs_ptr)",
    "ATOMIC_COUNT_PROPS_PTR": "offsetof(struct drm_mode_atomic, count_props_ptr)",
    "ATOMIC_PROPS_PTR": "offsetof(struct drm_mode_atomic, props_ptr)",
    "ATOMIC_PROP_VALUES_PTR": "offsetof(struct drm_mode_atomic, prop_values_ptr)",
    "CREATEBLOB_DATA": "offsetof(struct drm_mode_create_blob, data)",
    "CREATEBLOB_LENGTH": "offsetof(struct drm_mode_create_blob, length)",
    "CREATEBLOB_BLOB_ID": "offsetof(struct drm_mode_create_blob, blob_id)",
    "COLOR_LUT_BYTES": "sizeof(struct drm_color_lut)",
    "VT_GETMODE": "VT_GETMODE",
    "VT_SETMODE": "VT_SETMODE",
    "VT_GETSTATE": "VT_GETSTATE",
    "VT_MODE_AUTO": "VT_AUTO",
    "VT_MODE_PROCESS": "VT_PROCESS",
    "KDGETMODE": "KDGETMODE",
    "KDSETMODE": "KDSETMODE",
    "KDGKBMODE": "KDGKBMODE",
    "KDSKBMODE": "KDSKBMODE",
    "LUT_SIZE": "offsetof(struct drm_mode_crtc_lut, gamma_size)",
    "DRM_IOCTL_MODE_SETGAMMA": "DRM_IOCTL_MODE_SETGAMMA",
    "DRM_IOCTL_MODE_GETCRTC": "DRM_IOCTL_MODE_GETCRTC",
    "CRTC_GAMMA_SIZE": "offsetof(struct drm_mode_crtc, gamma_size)",
    "LUT_RED": "offsetof(struct drm_mode_crtc_lut, red)",
    "LUT_ID": "offsetof(struct drm_mode_crtc_lut, crtc_id)",
    "EN_POSSIBLE_CRTCS": "offsetof(struct drm_mode_get_encoder, possible_crtcs)",
    "DRM_IOCTL_GET_CAP": "DRM_IOCTL_GET_CAP",
    "DRM_IOCTL_SET_MASTER": "DRM_IOCTL_SET_MASTER",
    "DRM_IOCTL_DROP_MASTER": "DRM_IOCTL_DROP_MASTER",
    "DRM_IOCTL_MODE_GETRESOURCES": "DRM_IOCTL_MODE_GETRESOURCES",
    "DRM_IOCTL_MODE_GETCONNECTOR": "DRM_IOCTL_MODE_GETCONNECTOR",
    "DRM_IOCTL_MODE_GETENCODER": "DRM_IOCTL_MODE_GETENCODER",
    "DRM_IOCTL_MODE_CREATE_DUMB": "DRM_IOCTL_MODE_CREATE_DUMB",
    "DRM_IOCTL_MODE_MAP_DUMB": "DRM_IOCTL_MODE_MAP_DUMB",
    "DRM_IOCTL_MODE_ADDFB": "DRM_IOCTL_MODE_ADDFB",
    "DRM_IOCTL_MODE_SETCRTC": "DRM_IOCTL_MODE_SETCRTC",
    "DRM_IOCTL_MODE_DESTROYDUMB": "DRM_IOCTL_MODE_DESTROY_DUMB",
    "RES_CONNECTORS_PTR": "offsetof(struct drm_mode_card_res, connector_id_ptr)",
    "RES_CRTCS_PTR": "offsetof(struct drm_mode_card_res, crtc_id_ptr)",
    "RES_COUNT_CRTCS": "offsetof(struct drm_mode_card_res, count_crtcs)",
    "RES_COUNT_CONNECTORS": "offsetof(struct drm_mode_card_res, count_connectors)",
    "CN_CONNECTION": "offsetof(struct drm_mode_get_connector, connection)",
    "CN_COUNT_MODES": "offsetof(struct drm_mode_get_connector, count_modes)",
    "CN_COUNT_ENCODERS": "offsetof(struct drm_mode_get_connector, count_encoders)",
    "CN_ENCODERS_PTR": "offsetof(struct drm_mode_get_connector, encoders_ptr)",
    "CN_MODES_PTR": "offsetof(struct drm_mode_get_connector, modes_ptr)",
    "CN_COUNT_PROPS": "offsetof(struct drm_mode_get_connector, count_props)",
    "CN_ENCODER_ID": "offsetof(struct drm_mode_get_connector, encoder_id)",
    "CN_CONNECTOR_ID": "offsetof(struct drm_mode_get_connector, connector_id)",
    "EN_CRTC_ID": "offsetof(struct drm_mode_get_encoder, crtc_id)",
    "EN_POSSIBLE_CRTCS": "offsetof(struct drm_mode_get_encoder, possible_crtcs)",
    "MODE_HDISPLAY": "offsetof(struct drm_mode_modeinfo, hdisplay)",
    "MODE_VDISPLAY": "offsetof(struct drm_mode_modeinfo, vdisplay)",
    "MODE_TYPE": "offsetof(struct drm_mode_modeinfo, type)",
    "DUMB_WIDTH": "offsetof(struct drm_mode_create_dumb, width)",
    "DUMB_HEIGHT": "offsetof(struct drm_mode_create_dumb, height)",
    "DUMB_HANDLE": "offsetof(struct drm_mode_create_dumb, handle)",
    "DUMB_PITCH": "offsetof(struct drm_mode_create_dumb, pitch)",
    "DUMB_SIZE": "offsetof(struct drm_mode_create_dumb, size)",
    "MAP_HANDLE": "offsetof(struct drm_mode_map_dumb, handle)",
    "MAP_OFFSET": "offsetof(struct drm_mode_map_dumb, offset)",
    "FB_HANDLE": "offsetof(struct drm_mode_fb_cmd, handle)",
    "FB_ID": "offsetof(struct drm_mode_fb_cmd, fb_id)",
    "CRTC_ID": "offsetof(struct drm_mode_crtc, crtc_id)",
    "CRTC_FB_ID": "offsetof(struct drm_mode_crtc, fb_id)",
    "CRTC_X": "offsetof(struct drm_mode_crtc, x)",
    "CRTC_Y": "offsetof(struct drm_mode_crtc, y)",
    "CRTC_MODE_VALID": "offsetof(struct drm_mode_crtc, mode_valid)",
    "CRTC_MODE": "offsetof(struct drm_mode_crtc, mode)",
    "CRTC_COUNT_CONNECTORS": "offsetof(struct drm_mode_crtc, count_connectors)",
    "MODE_WORDS": "sizeof(struct drm_mode_modeinfo) / 4",
    "DRM_CAP_DUMB_BUFFER": "DRM_CAP_DUMB_BUFFER",
    "DRM_MODE_TYPE_PREFERRED": "DRM_MODE_TYPE_PREFERRED",
}

# Offsets the fake device uses to decode requests and fill replies.
FAKE_FIELDS = {
    "cap_value": "offsetof(struct drm_get_cap, value)",
    "enc_id": "offsetof(struct drm_mode_get_encoder, encoder_id)",
    "vt_active": "offsetof(struct vt_stat, v_active)",
    "vt_signal": "offsetof(struct vt_stat, v_signal)",
    "vt_state": "offsetof(struct vt_stat, v_state)",
    "vt_mode": "offsetof(struct vt_mode, mode)",
    "vt_acq": "offsetof(struct vt_mode, acqsig)",
    "destroy_handle": "offsetof(struct drm_mode_destroy_dumb, handle)",
    "destroy_blob": "offsetof(struct drm_mode_destroy_blob, blob_id)",
}


def header_layout(td):
    gcc = shutil.which("gcc") or shutil.which("cc")
    if not gcc:
        return None, "no C compiler"
    exprs = {**LAYOUT, **FAKE_FIELDS}
    body = "\n".join(f'  printf("{name} %llu\\n", (unsigned long long)({expr}));' for name, expr in exprs.items())
    probe = os.path.join(td, "kms_typed_layout.c")
    with open(probe, "w") as out:
        out.write("#include <stdio.h>\n#include <stddef.h>\n#include <drm/drm.h>\n#include <drm/drm_mode.h>\n"
                  "#include <linux/vt.h>\n#include <linux/kd.h>\n"
                  f"int main(void) {{\n{body}\n  return 0;\n}}\n")
    exe = os.path.join(td, "kms_typed_layout")
    built = subprocess.run([gcc, "-o", exe, probe], capture_output=True, text=True)
    if built.returncode != 0:
        return None, "kernel UAPI headers unavailable: " + built.stderr.strip().splitlines()[0]
    ran = subprocess.run([exe], capture_output=True, text=True, check=True)
    return {k: int(v) for k, v in (line.split() for line in ran.stdout.splitlines())}, ""


def module_constants(generated):
    found = {}
    for name, value in re.findall(r"^const (\w+): \w+ = (0x[0-9A-Fa-f]+|\d+)", generated, re.M):
        found[name] = int(value, 0)
    return found


def name_bytes(var, off_expr, text):
    lines = [f'    store_u8({var}, {off_expr} + {i}usize, {b}u8)' for i, b in enumerate(text.encode())]
    lines.append(f'    store_u8({var}, {off_expr} + {len(text)}usize, 0u8)')
    return "\n".join(lines)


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
fn kms_fake_n(v: U32) -> String { String.from_u64(to_u64(v)) }

fn kms_fake_ioctl(fd: I32, req: U64, arg: RawPtr) unsafe io -> Int {
  let scenario = kms_fake_slot(fd, 0)
  if req == {DRM_IOCTL_GET_CAP}u64 {
    store_u64(arg, {cap_value}usize, 1u64)
    return 0
  }
  if req == {DRM_IOCTL_SET_MASTER}u64 { return 0 }
  if req == {DRM_IOCTL_DROP_MASTER}u64 { return 0 }
  if req == {DRM_IOCTL_SET_CLIENT_CAP}u64 {
    if scenario == 1u32 { return -95 }
    if load_u64(arg, {SETCAP_CAPABILITY}usize) != 3u64 { return -22 }
    if load_u64(arg, {SETCAP_VALUE}usize) != 1u64 { return -22 }
    kms_fake_log("SETCAP")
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
    if cid != 31u32 && cid != 32u32 { return -2 }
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
    store_u32(arg, {EN_CRTC_ID}usize, 41u32)
    store_u32(arg, {EN_POSSIBLE_CRTCS}usize, 3u32)
    return 0
  }
  if req == {DRM_IOCTL_MODE_GETCRTC}u64 {
    store_u32(arg, {CRTC_GAMMA_SIZE}usize, 2u32)
    store_u32(arg, {CRTC_FB_ID}usize, 77u32)
    store_u32(arg, {CRTC_X}usize, 5u32)
    store_u32(arg, {CRTC_Y}usize, 6u32)
    store_u32(arg, {CRTC_MODE_VALID}usize, 1u32)
    var i: USize = 0usize
    while i < {MODE_WORDS}usize {
      store_u32(arg, {CRTC_MODE}usize + i * 4usize, 0x5A000000u32 + to_u32(to_int(i)) * 0x00010203u32)
      i += 1usize
    }
    return 0
  }
  if req == {DRM_IOCTL_MODE_SETCRTC}u64 { return 0 }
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
    let handle = load_u32(arg, {MAP_HANDLE}usize)
    if handle < 100u32 || handle > 101u32 { return -12 }
    store_u64(arg, {MAP_OFFSET}usize, to_u64(handle - 100u32) * 16384u64)
    return 0
  }
  if req == {DRM_IOCTL_MODE_ADDFB}u64 {
    store_u32(arg, {FB_ID}usize, 200u32 + load_u32(arg, {FB_HANDLE}usize))
    return 0
  }
  if req == {DRM_IOCTL_MODE_DESTROYDUMB}u64 { return 0 }
  if req == {DRM_IOCTL_MODE_SETGAMMA}u64 {
    if load_u32(arg, {LUT_ID}usize) != 41u32 { return -22 }
    if load_u32(arg, {LUT_SIZE}usize) != 2u32 { return -22 }
    let rp = ptr_from_int(to_usize(load_u64(arg, {LUT_RED}usize)))
    if load_u32(rp, 0usize) != 0xffff0000u32 { return -22 }
    kms_fake_log("SETGAMMA")
    return 0
  }
  if req == {DRM_IOCTL_MODE_OBJ_GETPROPERTIES}u64 {
    let nprops = if scenario == 3u32 { 2u32 } else { 3u32 }
    let pp = load_u64(arg, {OBJPROP_PROPS_PTR}usize)
    if pp == 0u64 {
      store_u32(arg, {OBJPROP_COUNT}usize, nprops)
      return 0
    }
    let ids = ptr_from_int(to_usize(pp))
    let vals = ptr_from_int(to_usize(load_u64(arg, {OBJPROP_VALUES_PTR}usize)))
    store_u32(ids, 0usize, 501u32)
    store_u32(ids, 4usize, 502u32)
    store_u32(ids, 8usize, 503u32)
    store_u64(vals, 0usize, 0u64)
    store_u64(vals, 8usize, to_u64(kms_fake_slot(fd, 2)))
    var lut_size = 2u64
    if scenario == 5u32 { lut_size = 256u64 }
    store_u64(vals, 16usize, lut_size)
    store_u32(arg, {OBJPROP_COUNT}usize, nprops)
    return 0
  }
  if req == {DRM_IOCTL_MODE_GETPROPERTY}u64 {
    let pid = load_u32(arg, {GETPROP_PROP_ID}usize)
    if pid == 501u32 {
__OTHER_NAME__
      store_u32(arg, {GETPROP_FLAGS}usize, 0u32)
      return 0
    }
    if pid == 502u32 {
      if scenario == 4u32 { return -5 }
__GAMMA_NAME__
      store_u32(arg, {GETPROP_FLAGS}usize, {DRM_MODE_PROP_BLOB}u32)
      return 0
    }
    if pid == 503u32 {
__GAMMASIZE_NAME__
      store_u32(arg, {GETPROP_FLAGS}usize, 0u32)
      return 0
    }
    return -22
  }
  if req == {DRM_IOCTL_MODE_CREATEPROPBLOB}u64 {
    let len = load_u32(arg, {CREATEBLOB_LENGTH}usize)
    if len != 16u32 { return -22 }
    let data = ptr_from_int(to_usize(load_u64(arg, {CREATEBLOB_DATA}usize)))
    let e0 = load_u64(data, 0usize)
    let e1 = load_u64(data, 8usize)
    kms_fake_log("CREATEBLOB e0=" + String.from_u64(e0) + " e1=" + String.from_u64(e1))
    store_u32(arg, {CREATEBLOB_BLOB_ID}usize, 900u32)
    return 0
  }
  if req == {DRM_IOCTL_MODE_ATOMIC}u64 {
    if load_u32(arg, {ATOMIC_COUNT_OBJS}usize) != 1u32 { return -22 }
    let objs = ptr_from_int(to_usize(load_u64(arg, {ATOMIC_OBJS_PTR}usize)))
    let counts = ptr_from_int(to_usize(load_u64(arg, {ATOMIC_COUNT_PROPS_PTR}usize)))
    let props = ptr_from_int(to_usize(load_u64(arg, {ATOMIC_PROPS_PTR}usize)))
    let vals = ptr_from_int(to_usize(load_u64(arg, {ATOMIC_PROP_VALUES_PTR}usize)))
    let obj = load_u32(objs, 0usize)
    let cnt = load_u32(counts, 0usize)
    let prop = load_u32(props, 0usize)
    let val = load_u64(vals, 0usize)
    kms_fake_log("ATOMIC obj=" + kms_fake_n(obj) + " cnt=" + kms_fake_n(cnt) + " prop=" + kms_fake_n(prop) + " value=" + String.from_u64(val))
    if obj != 41u32 || cnt != 1u32 || prop != 502u32 { return -22 }
    if scenario == 2u32 { return -22 }
    kms_fake_store(fd, 2, to_u32(val))
    return 0
  }
  if req == {DRM_IOCTL_MODE_DESTROYPROPBLOB}u64 {
    kms_fake_log("DESTROY_BLOB id=" + kms_fake_n(load_u32(arg, {destroy_blob}usize)))
    return 0
  }
  if req == {VT_GETSTATE}u64 {
    store_u32(arg, {vt_active}usize, 3u32 + 10u32 * 65536u32)
    store_u32(arg, {vt_state}usize, 11u32)
    return 0
  }
  if req == {VT_GETMODE}u64 {
    store_u32(arg, {vt_mode}usize, 1u32 + 256u32 + 10u32 * 65536u32)
    store_u32(arg, {vt_acq}usize, 12u32)
    return 0
  }
  if req == {VT_SETMODE}u64 {
    let w0 = load_u32(arg, {vt_mode}usize)
    let w1 = load_u32(arg, {vt_acq}usize)
    kms_fake_log("VTSETMODE w0=" + kms_fake_n(w0) + " w1=" + kms_fake_n(w1))
    return 0
  }
  if req == {KDGETMODE}u64 {
    store_u32(arg, 0usize, 1u32)
    return 0
  }
  if req == {KDSETMODE}u64 {
    kms_fake_log("KDSETMODE arg=" + String.from_u64(to_u64(int_from_ptr(arg))))
    return 0
  }
  if req == {KDGKBMODE}u64 {
    store_u32(arg, 0usize, 2u32)
    kms_fake_log("KDGKBMODE")
    return 0
  }
  if req == {KDSKBMODE}u64 {
    kms_fake_log("KDSKBMODE arg=" + String.from_u64(to_u64(int_from_ptr(arg))))
    return 0
  }
  kms_fake_log("UNKNOWN req=" + String.from_u64(req))
  -25
}

fn kms_typed_expect_atomic_err(ref screen: KmsScreen, atomic_set: Bool, code: Int) io -> Unit {
  var red: List[U16] = List.empty()
  var green: List[U16] = List.empty()
  var blue: List[U16] = List.empty()
  red.push(0u16); red.push(65535u16)
  green.push(0u16); green.push(32768u16)
  blue.push(16384u16); blue.push(0u16)
  if atomic_set {
    match screen.set_gamma_lut_atomic_checked(red, green, blue) {
      .ok(_) { assert false }
      .err(e) { if e.code != code { kms_fake_log("WRONG_CODE " + String.from_int(e.code)) } assert e.code == code }
    }
  } else {
    match screen.clear_gamma_lut_atomic_checked() {
      .ok(_) { assert false }
      .err(e) { if e.code != code { kms_fake_log("WRONG_CODE " + String.from_int(e.code)) } assert e.code == code }
    }
  }
}

fn main() io {
  let opened = unsafe { kms_open_card("fake-card") }
  match opened {
    .ok(s) {
      var screen = s
      kms_fake_log("OPEN")
      /* A regular file always reports readable, including at EOF. */
      let ready = unsafe { kms_wait_event(screen, 0i32) }
      assert ready == 1
      let scenario = unsafe { kms_fake_slot(screen.fd, 0) }
      var red: List[U16] = List.empty()
      var green: List[U16] = List.empty()
      var blue: List[U16] = List.empty()
      red.push(0u16); red.push(65535u16)
      green.push(0u16); green.push(32768u16)
      blue.push(16384u16); blue.push(0u16)
      let gs = screen.gamma_size_checked()
      match gs {
        .ok(n) { assert n == 2usize }
        .err(_) { assert false }
      }
      assert screen.gamma_size() == 2usize
      match screen.set_gamma_checked(red, green, blue) {
        .ok(_) {}
        .err(_) { assert false }
      }
      assert screen.set_gamma(red, green, blue)
      var short_green: List[U16] = List.empty()
      short_green.push(0u16)
      match screen.set_gamma_checked(red, short_green, blue) {
        .ok(_) { assert false }
        .err(e) { assert e.code == 22 }
      }
      var red3: List[U16] = List.empty()
      var green3: List[U16] = List.empty()
      var blue3: List[U16] = List.empty()
      red3.push(0u16); red3.push(1u16); red3.push(2u16)
      green3.push(0u16); green3.push(1u16); green3.push(2u16)
      blue3.push(0u16); blue3.push(1u16); blue3.push(2u16)
      match screen.set_gamma_checked(red3, green3, blue3) {
        .ok(_) { assert false }
        .err(e) { assert e.code == 22 }
      }
      if scenario == 0u32 {
        match screen.set_gamma_lut_atomic_checked(red, green, blue) {
          .ok(_) {}
          .err(_) { assert false }
        }
        match screen.clear_gamma_lut_atomic_checked() {
          .ok(_) {}
          .err(_) { assert false }
        }
        match screen.clear_gamma_lut_atomic_checked() {
          .ok(_) {}
          .err(_) { assert false }
        }
      } else if scenario == 1u32 {
        kms_typed_expect_atomic_err(screen, true, 95)
        kms_typed_expect_atomic_err(screen, false, 95)
      } else if scenario == 2u32 {
        kms_typed_expect_atomic_err(screen, true, 22)
        kms_typed_expect_atomic_err(screen, false, 22)
      } else if scenario == 3u32 {
        kms_typed_expect_atomic_err(screen, true, 95)
        match screen.clear_gamma_lut_atomic_checked() {
          .ok(_) {}
          .err(_) { assert false }
        }
        match screen.clear_gamma_lut_atomic_checked() {
          .ok(_) {}
          .err(_) { assert false }
        }
      } else if scenario == 4u32 {
        kms_typed_expect_atomic_err(screen, true, 5)
        kms_typed_expect_atomic_err(screen, false, 5)
      } else if scenario == 5u32 {
        kms_typed_expect_atomic_err(screen, true, 22)
        match screen.clear_gamma_lut_atomic_checked() {
          .ok(_) {}
          .err(_) { assert false }
        }
      } else {
        match screen.clear_gamma_lut_atomic_checked() {
          .ok(_) {}
          .err(_) { assert false }
        }
        match screen.set_gamma_lut_atomic_checked(red, green, blue) {
          .ok(_) {}
          .err(_) { assert false }
        }
      }
      match vt_get_state(screen.fd) {
        .ok(st) { assert st.active == 3u16 && st.signal == 10u16 && st.mask == 11u16 }
        .err(_) { assert false }
      }
      match vt_get_mode(screen.fd) {
        .ok(m) {
          match m.kind {
            .Process { assert m.wait_on_write && m.rel_sig == 10i32 && m.acq_sig == 12i32 }
            .Auto { assert false }
          }
        }
        .err(_) { assert false }
      }
      match vt_set_mode_process(screen.fd, 10i32, 12i32) {
        .ok(_) {}
        .err(_) { assert false }
      }
      match vt_set_mode_process(screen.fd, 9i32, 12i32) {
        .ok(_) { assert false }
        .err(e) { assert e.code == 22 }
      }
      match vt_set_mode_process(screen.fd, 10i32, 19i32) {
        .ok(_) { assert false }
        .err(e) { assert e.code == 22 }
      }
      match vt_set_mode(screen.fd, VtMode(kind: VtModeKind.Auto, wait_on_write: false, rel_sig: 0i32, acq_sig: 0i32)) {
        .ok(_) {}
        .err(_) { assert false }
      }
      match vt_set_mode(screen.fd, VtMode(kind: VtModeKind.Auto, wait_on_write: false, rel_sig: 5i32, acq_sig: 0i32)) {
        .ok(_) { assert false }
        .err(e) { assert e.code == 22 }
      }
      match kd_get_mode(screen.fd) {
        .ok(m) { assert m == 1u32 }
        .err(_) { assert false }
      }
      match kd_set_graphics(screen.fd) {
        .ok(_) {}
        .err(_) { assert false }
      }
      match kd_set_text(screen.fd) {
        .ok(_) {}
        .err(_) { assert false }
      }
      match kd_get_kb_mode(screen.fd) {
        .ok(m) { assert m == 2u32 }
        .err(_) { assert false }
      }
      match kd_set_kb_mode(screen.fd, 3u32) {
        .ok(_) {}
        .err(_) { assert false }
      }
      match kd_set_kb_mode(screen.fd, 4u32) {
        .ok(_) { assert false }
        .err(e) { assert e.code == 22 }
      }
      match kd_get_kb_mode(-1i32) {
        .ok(_) { assert false }
        .err(e) { assert e.code == 9 }
      }
      match vt_get_state(-1i32) {
        .ok(_) { assert false }
        .err(e) { assert e.code == 9 }
      }
      match kd_get_mode(-1i32) {
        .ok(_) { assert false }
        .err(e) { assert e.code == 9 }
      }
      /* GAP B1 graphics: blur_rect + rounded blits on the back buffer. */
      screen.fill(0xff000000u32)
      screen.set_pixel(2i32, 2i32, 0xffffffffu32)
      screen.blur_rect(0i32, 0i32, 64i32, 32i32, 0i32)
      assert screen.get_pixel(2i32, 2i32) == 0xffffffffu32
      screen.blur_rect(0i32, 0i32, 64i32, 32i32, -3i32)
      assert screen.get_pixel(2i32, 2i32) == 0xffffffffu32
      screen.fill(0xff804020u32)
      screen.blur_rect(10i32, 5i32, 20i32, 10i32, 3i32)
      assert screen.get_pixel(10i32, 5i32) == 0xff804020u32
      assert screen.get_pixel(20i32, 10i32) == 0xff804020u32
      assert screen.get_pixel(29i32, 14i32) == 0xff804020u32
      screen.fill(0xff000000u32)
      screen.set_pixel(20i32, 10i32, 0xffffffffu32)
      screen.blur_rect(16i32, 6i32, 9i32, 9i32, 2i32)
      assert screen.get_pixel(20i32, 10i32) != 0xffffffffu32
      assert screen.get_pixel(20i32, 10i32) != 0xff000000u32
      assert screen.get_pixel(21i32, 10i32) != 0xff000000u32
      assert screen.get_pixel(28i32, 10i32) == 0xff000000u32
      assert screen.get_pixel(15i32, 10i32) == 0xff000000u32
      screen.fill(0xff000000u32)
      screen.set_pixel(20i32, 10i32, 0xffffffffu32)
      (inout screen).set_clip(19i32, 9i32, 3i32, 3i32)
      screen.blur_rect(0i32, 0i32, 64i32, 32i32, 2i32)
      assert screen.get_pixel(21i32, 10i32) != 0xff000000u32
      assert screen.get_pixel(22i32, 10i32) == 0xff000000u32
      assert screen.get_pixel(18i32, 10i32) == 0xff000000u32
      (inout screen).clear_clip()
      let src = unsafe { heap_alloc(16usize) }
      unsafe {
        store_u32(src, 0usize, 0x00ff0000u32)
        store_u32(src, 4usize, 0x0000ff00u32)
        store_u32(src, 8usize, 0x000000ffu32)
        store_u32(src, 12usize, 0x00ffffffu32)
      }
      screen.fill(0xff000000u32)
      screen.blit_xrgb_rounded(src, 16usize, 0usize, 8u32, 2u32, 2u32, 8i32, 4i32, 16i32, 16i32, 255u32, 4i32)
      assert screen.get_pixel(8i32, 4i32) == 0xff3f0000u32
      assert screen.get_pixel(8i32, 7i32) == 0xffbf0000u32
      assert screen.get_pixel(11i32, 7i32) == 0xffff0000u32
      assert screen.get_pixel(15i32, 4i32) == 0xffff0000u32
      assert screen.get_pixel(19i32, 4i32) == 0xff00ff00u32
      assert screen.get_pixel(23i32, 4i32) == 0xff003f00u32
      assert screen.get_pixel(23i32, 7i32) == 0xff00bf00u32
      assert screen.get_pixel(23i32, 19i32) == 0xff3f3f3fu32
      assert screen.get_pixel(8i32, 19i32) == 0xff00003fu32
      assert screen.get_pixel(23i32, 12i32) == 0xffffffffu32
      screen.fill(0xff000000u32)
      screen.blit_xrgb_rounded(src, 16usize, 0usize, 8u32, 2u32, 2u32, 8i32, 4i32, 16i32, 16i32, 255u32, 0i32)
      assert screen.get_pixel(8i32, 4i32) == 0xffff0000u32
      screen.fill(0xff000000u32)
      screen.blit_xrgb_rounded(src, 16usize, 0usize, 8u32, 2u32, 2u32, 8i32, 4i32, 16i32, 16i32, 255u32, 8i32)
      assert screen.get_pixel(8i32, 4i32) == 0xffff0000u32
      let src2 = unsafe { heap_alloc(16usize) }
      unsafe {
        store_u32(src2, 0usize, 0x80800000u32)
        store_u32(src2, 4usize, 0x80800000u32)
        store_u32(src2, 8usize, 0x80800000u32)
        store_u32(src2, 12usize, 0x80800000u32)
      }
      screen.fill(0xff000000u32)
      screen.blit_argb_rounded(src2, 16usize, 0usize, 8u32, 2u32, 2u32, 32i32, 4i32, 16i32, 16i32, 255u32, 4i32)
      assert screen.get_pixel(32i32, 4i32) == 0xff200000u32
      assert screen.get_pixel(35i32, 7i32) == 0xff800000u32
      assert screen.get_pixel(39i32, 4i32) == 0xff800000u32
      unsafe { heap_free(src); heap_free(src2) }
      (inout screen).close()
      kms_fake_log("DONE")
    }
    .err(e) {
      kms_fake_log("OPEN err " + e.message)
    }
  }
}
"""

E0 = 16384 << 32
E1 = 65535 + 32768 * 65536
SCENARIOS = {
    0: "atomic GAMMA_LUT set, clear, and already-clear no-op over fake device",
    1: "atomic unsupported (EOPNOTSUPP) issues no blob or commit",
    2: "failed MODE_ATOMIC still destroys the created blob",
    3: "missing GAMMA_LUT_SIZE fails set with EOPNOTSUPP but clear still commits blob 0",
    4: "GETPROPERTY driver failure (EIO) propagates from set and clear",
    5: "GAMMA_LUT_SIZE mismatch fails set before CREATEPROPBLOB; clear unaffected",
    6: "initially-clear LUT (value 0): clear is a no-op, set still commits",
}


def judge(scenario, text):
    lines = text.splitlines()
    if "OPEN" not in lines or "DONE" not in lines or "UNKNOWN req=" in text or "WRONG_CODE" in text:
        return False
    if lines.count("SETGAMMA") != 2:
        return False
    vt = [l for l in lines if l.startswith("VTSETMODE")]
    if vt != ["VTSETMODE w0=655361 w1=12", "VTSETMODE w0=0 w1=0"]:
        return False
    kd = [l for l in lines if l.startswith("KDSETMODE")]
    if kd != ["KDSETMODE arg=1", "KDSETMODE arg=0"]:
        return False
    kb = [l for l in lines if l.startswith("KDSKBMODE")]
    if kb != ["KDSKBMODE arg=3"]:
        return False
    if lines.count("KDGKBMODE") != 1:
        return False
    atomics = [l for l in lines if l.startswith("ATOMIC")]
    blobs = [l for l in lines if l.startswith("CREATEBLOB")]
    destroys = [l for l in lines if l.startswith("DESTROY_BLOB")]
    if scenario == 0:
        return (blobs == [f"CREATEBLOB e0={E0} e1={E1}"]
                and atomics == ["ATOMIC obj=41 cnt=1 prop=502 value=900",
                                "ATOMIC obj=41 cnt=1 prop=502 value=0"]
                and destroys == ["DESTROY_BLOB id=900"])
    if scenario == 1:
        return not blobs and not atomics and not destroys and lines.count("SETCAP") == 0
    if scenario == 3:
        return (not blobs and atomics == ["ATOMIC obj=41 cnt=1 prop=502 value=0"]
                and not destroys)
    if scenario == 4:
        return not blobs and not atomics and not destroys and lines.count("SETCAP") == 2
    if scenario == 5:
        return (not blobs and atomics == ["ATOMIC obj=41 cnt=1 prop=502 value=0"]
                and not destroys)
    if scenario == 6:
        return (blobs == [f"CREATEBLOB e0={E0} e1={E1}"]
                and atomics == ["ATOMIC obj=41 cnt=1 prop=502 value=900"]
                and destroys == ["DESTROY_BLOB id=900"])
    return (blobs == [f"CREATEBLOB e0={E0} e1={E1}"]
            and atomics == ["ATOMIC obj=41 cnt=1 prop=502 value=900",
                            "ATOMIC obj=41 cnt=1 prop=502 value=0"]
            and destroys == ["DESTROY_BLOB id=900"])


def run_fake_device(compiler, generated, layout, td, qemu_aarch64):
    pkg = os.path.join(td, "kms_typed_fake")
    os.makedirs(os.path.join(pkg, "src"))
    with open(os.path.join(pkg, "sweat.json"), "w") as out:
        out.write('{"name":"kms_typed_fake","version":"0.1.0","entry":"src/main.swt"}\n')
    ioctl = "  syscall(SYS_IOCTL, to_int(fd), req, arg)\n"
    if generated.count(ioctl) != 1 or not generated.startswith("module std.kms\n"):
        check("fake ioctl layer can replace kms_ioctl", False)
        return
    source = generated.replace("module std.kms\n", "module kms_typed_fake.main\n", 1)
    source = source.replace(ioctl, "  kms_fake_ioctl(fd, req, arg)\n")
    # Only builtin modules receive AArch64 syscall translation. The spliced
    # copy needs native syscall numbers; ioctl requests and offsets stay intact.
    native_syscalls = {
        "SYS_READ": (0, 63),
        "SYS_WRITE": (1, 64),
        "SYS_CLOSE": (3, 57),
        "SYS_MMAP": (9, 222),
        "SYS_MUNMAP": (11, 215),
        "SYS_IOCTL": (16, 29),
        "SYS_GETDENTS64": (217, 61),
        "SYS_OPENAT": (257, 56),
    }
    for sys_name, (x86_nr, aarch64_nr) in native_syscalls.items():
        plain = f"const {sys_name}: Int = {x86_nr}\n"
        if source.count(plain) != 1:
            check("fake harness syscall constants can be made target-native", False,
                  f"{sys_name}: expected exactly one {plain.strip()!r}")
            return
        source = source.replace(
            plain,
            f'@cfg(all(target_arch = "aarch64", not(target_os = "macos")))\n'
            f"const {sys_name}: Int = {aarch64_nr}\n"
            f'@cfg(not(all(target_arch = "aarch64", not(target_os = "macos"))))\n'
            f"const {sys_name}: Int = {x86_nr}\n")
    # AArch64 ppoll also takes a timespec instead of milliseconds.
    poll_one = ("fn kms_poll_one(pfd: RawPtr, timeout_ms: I32) unsafe io -> Int {\n"
                "  syscall(SYS_POLL_LIKE, pfd, 1i32, timeout_ms)\n"
                "}\n")
    if source.count(poll_one) != 1:
        check("fake harness poll can be made target-native", False,
              "expected exactly one unified kms_poll_one")
        return
    native_poll_one = (
        '@cfg(all(target_arch = "aarch64", not(target_os = "macos")))\n'
        "fn kms_poll_one(pfd: RawPtr, timeout_ms: I32) unsafe io -> Int {\n"
        "  let tsp = heap_alloc(16usize)\n"
        "  kms_zero(tsp, 16usize)\n"
        "  store_u64(tsp, 0usize, to_u64(to_int(timeout_ms) / 1000))\n"
        "  store_u64(tsp, 8usize, to_u64((to_int(timeout_ms) % 1000) * 1000000))\n"
        "  let r = syscall(73, pfd, 1i32, tsp, 0i32, 8i32)\n"
        "  heap_free(tsp)\n"
        "  r\n"
        "}\n")
    source = source.replace(
        poll_one,
        '@cfg(not(all(target_arch = "aarch64", not(target_os = "macos"))))\n'
        + poll_one + native_poll_one)
    fake = re.sub(r"\{(\w+)\}", lambda m: str(layout[m.group(1)]), FAKE_TEMPLATE)
    joined = ("      " + name_bytes("arg", "{GETPROP_NAME}usize", "OTHER_PROP")).replace("{GETPROP_NAME}", str(layout["GETPROP_NAME"]))
    fake = fake.replace("__OTHER_NAME__", joined)
    joined = ("      " + name_bytes("arg", "{GETPROP_NAME}usize", "GAMMA_LUT")).replace("{GETPROP_NAME}", str(layout["GETPROP_NAME"]))
    fake = fake.replace("__GAMMA_NAME__", joined)
    joined = ("      " + name_bytes("arg", "{GETPROP_NAME}usize", "GAMMA_LUT_SIZE")).replace("{GETPROP_NAME}", str(layout["GETPROP_NAME"]))
    fake = fake.replace("__GAMMASIZE_NAME__", joined)
    # Remaining {name} placeholders inside the injected name lines were literal offsets.
    with open(os.path.join(pkg, "src", "main.swt"), "w") as out:
        out.write(source + fake)
    exe = os.path.join(td, "kms_typed_fake_bin")
    built = subprocess.run([compiler, "build", pkg, "--no-cache", "-o", exe, "--human"],
                           capture_output=True, text=True)
    check("typed fake-device harness builds from the generated module", built.returncode == 0,
          (built.stderr or "")[-2000:] + (built.stdout or "")[-2000:])
    if built.returncode != 0:
        return
    checked = subprocess.run([compiler, "check", pkg, "--target", "aarch64-linux", "--json"],
                             capture_output=True, text=True)
    check("typed fake-device harness type-checks for aarch64-linux", checked.returncode == 0,
          (checked.stderr or "")[-1000:])
    def exercise(command, prefix):
        for scenario, name in SCENARIOS.items():
            data = bytearray(65536 + 64)
            data[65536:65540] = scenario.to_bytes(4, "little")
            data[65544:65548] = (0 if scenario == 6 else 7).to_bytes(4, "little")
            with open(os.path.join(td, "fake-card"), "wb") as out:
                out.write(data)
            ran = subprocess.run(command, cwd=td, capture_output=True, text=True, timeout=60)
            check(prefix + name, ran.returncode == 0 and judge(scenario, ran.stdout),
                  f"rc={ran.returncode} stderr={ran.stderr!r}\n" + ran.stdout)

    exercise([exe], "native: ")
    exe64 = os.path.join(td, "kms_typed_fake_bin64")
    built64 = subprocess.run([compiler, "build", pkg, "--no-cache", "--target", "aarch64-linux",
                              "-o", exe64, "--human"], capture_output=True, text=True)
    check("fake-device harness cross-builds for aarch64-linux", built64.returncode == 0,
          (built64.stderr or "")[-1500:])
    if qemu_aarch64 and built64.returncode == 0:
        exercise([qemu_aarch64, exe64], "aarch64 QEMU: ")
    elif not qemu_aarch64:
        print("  [SKIP] aarch64 fake-device QEMU runs: no aarch64 emulator")


SAFE_CLIENT = """module gap03_client
use std.io (BufReader, println)
use std.kms (vt_get_state, vt_get_mode, vt_set_mode, vt_set_mode_process, kd_get_mode, kd_set_text, kd_get_kb_mode, kd_set_kb_mode, VtMode, VtModeKind)

fn run(f: BufReader) io -> Unit {
  let fd = f.as_raw_fd()
  match vt_get_state(fd) {
    .ok(_) { assert false }
    .err(e) { assert e.code == 25 }
  }
  match kd_get_mode(fd) {
    .ok(_) { assert false }
    .err(e) { assert e.code == 25 }
  }
  match kd_set_text(fd) {
    .ok(_) { assert false }
    .err(e) { assert e.code == 25 }
  }
  match kd_get_kb_mode(fd) {
    .ok(_) { assert false }
    .err(e) { assert e.code == 25 }
  }
  match kd_set_kb_mode(fd, 4u32) {
    .ok(_) { assert false }
    .err(e) { assert e.code == 22 }
  }
  match vt_get_mode(fd) {
    .ok(_) { assert false }
    .err(e) { assert e.code == 25 }
  }
  match vt_set_mode_process(fd, 10i32, 12i32) {
    .ok(_) { assert false }
    .err(e) { assert e.code == 25 }
  }
  match vt_set_mode_process(fd, 9i32, 12i32) {
    .ok(_) { assert false }
    .err(e) { assert e.code == 22 }
  }
  match vt_set_mode(fd, VtMode(kind: VtModeKind.Auto, wait_on_write: false, rel_sig: 5i32, acq_sig: 0i32)) {
    .ok(_) { assert false }
    .err(e) { assert e.code == 22 }
  }
  match vt_get_state(-1i32) {
    .ok(_) { assert false }
    .err(e) { assert e.code == 9 }
  }
  match vt_get_mode(-1i32) {
    .ok(_) { assert false }
    .err(e) { assert e.code == 9 }
  }
  println("GAP03_CLIENT_OK")
}

fn main() io -> Unit {
  match BufReader.open("__PATH__") {
    .ok(r) { run(r) }
    .err(e) { println("OPEN_FAIL " + String.from_int(e.code)) }
  }
}
"""


def run_safe_client(compiler, td, qemu_x86, qemu_aarch64):
    src = os.path.join(td, "gap03_client.swt")
    reg = os.path.join(td, "regular.txt")
    with open(reg, "w") as out:
        out.write("not a tty\n")
    with open(src, "w") as out:
        out.write(SAFE_CLIENT.replace("__PATH__", reg))
    exe = os.path.join(td, "gap03_client_bin")
    built = subprocess.run([compiler, "build", src, "--forbid-unsafe", "--deny-unused-must-use",
                            "--no-cache", "-o", exe, "--human"], capture_output=True, text=True)
    check("safe client builds with --forbid-unsafe --deny-unused-must-use", built.returncode == 0,
          (built.stderr or "")[-2000:] + (built.stdout or "")[-2000:])
    if built.returncode == 0:
        ran = subprocess.run([exe], capture_output=True, text=True, timeout=30)
        check("safe client invalid-descriptor calls fail typed (EBADF/ENOTTY/EINVAL)",
              ran.returncode == 0 and "GAP03_CLIENT_OK" in ran.stdout,
              f"rc={ran.returncode} out={ran.stdout!r} err={ran.stderr!r}")
        if qemu_x86:
            qran = subprocess.run([qemu_x86, exe], capture_output=True, text=True, timeout=60)
            check("safe client x86_64 run under QEMU",
                  qran.returncode == 0 and "GAP03_CLIENT_OK" in qran.stdout,
                  f"rc={qran.returncode} out={qran.stdout!r} err={qran.stderr!r}")
        else:
            print("  [SKIP] x86_64 QEMU run: no x86_64 emulator")
    exe64 = os.path.join(td, "gap03_client_bin64")
    built64 = subprocess.run([compiler, "build", src, "--forbid-unsafe", "--deny-unused-must-use",
                              "--no-cache", "--target", "aarch64-linux", "-o", exe64, "--human"],
                             capture_output=True, text=True)
    ok = built64.returncode == 0
    detail = (built64.stderr or "")[-1500:] if not ok else ""
    if ok and qemu_aarch64:
        qran = subprocess.run([qemu_aarch64, exe64], capture_output=True, text=True, timeout=60)
        ok = qran.returncode == 0 and "GAP03_CLIENT_OK" in qran.stdout
        detail = f"rc={qran.returncode} out={qran.stdout!r} err={qran.stderr!r}"
    elif ok:
        print("  [SKIP] aarch64 safe-client QEMU run: no aarch64 emulator")
    check("safe client aarch64 build (and QEMU run)", ok, detail)
    bad = os.path.join(td, "gap03_client_bad.swt")
    with open(bad, "w") as out:
        out.write("module gap03_bad\nuse std.kms (vt_get_state)\nfn main() io -> Unit {\n  vt_get_state(-1i32)\n}\n")
    rejected = subprocess.run([compiler, "build", bad, "--forbid-unsafe", "--deny-unused-must-use",
                               "--no-cache", "-o", os.path.join(td, "gap03_bad_bin"), "--human"],
                              capture_output=True, text=True)
    blob = rejected.stdout + rejected.stderr
    check("dropping a typed Result is rejected (E1802)",
          rejected.returncode != 0 and "E1802" in blob, blob[-1500:])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", default=os.environ.get("SWEAT_BIN", os.path.join(ROOT, "build", "sweat-stage2")))
    args = ap.parse_args()
    compiler = os.path.abspath(args.compiler)
    if not os.path.exists(SOURCE):
        print(f"std.kms source not found: {SOURCE}", file=sys.stderr)
        return 1
    if not os.path.exists(compiler):
        print(f"compiler not found: {compiler}", file=sys.stderr)
        return 1
    generated = generated_source()
    check("generated module has exactly one raw ioctl syscall site",
          generated.count("  syscall(SYS_IOCTL, to_int(fd), req, arg)\n") == 1)
    qemu_x86 = shutil.which("qemu-x86_64-static") or shutil.which("qemu-x86_64")
    qemu_aarch64 = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")
    with tempfile.TemporaryDirectory() as td:
        layout, reason = header_layout(td)
        if layout is None:
            print(f"  [SKIP] UAPI layout and fake-device checks: {reason}")
        else:
            constants = module_constants(generated)
            wrong = [f"{name}: module {constants.get(name)} header {layout[name]}"
                     for name in LAYOUT if constants.get(name) != layout[name]]
            check(f"{len(LAYOUT)} ioctl numbers, flags and struct offsets match kernel UAPI headers",
                  not wrong, "; ".join(wrong))
            run_fake_device(compiler, generated, layout, td, qemu_aarch64)
        run_safe_client(compiler, td, qemu_x86, qemu_aarch64)
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
