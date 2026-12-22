#!/usr/bin/env python3
"""Comprehensive live & adversarial test suite for Wave C Tier 3 Track 1:
  1. std.wayland — wire framing, WlBufWriter/WlBufReader, WlShmBuffer (memfd_create +
     ftruncate + mmap + fstat validation + RAII Drop), WlConnection (client/server),
     and live end-to-end mini-compositor + client over AF_UNIX with SCM_RIGHTS SHM
     pixel verification, wl_buffer.release, and wl_keyboard.key input events.
  2. sweat wl-scan — Wayland XML protocol scanner generating compilable Sweat code
     (enums, opcodes, request builders, event decoders) tested end-to-end.
  3. std.dbus — D-Bus binary wire marshaling/unmarshaling (both LE 'l' and BE 'B'),
     strict alignment zero-padding, all types including a{sv}/variants/structs/UNIX_FD,
     SASL EXTERNAL handshake, and live end-to-end mock broker + client over AF_UNIX.
  4. Security & Fuzzing — 220+ hostile/truncated/malformed Wayland & D-Bus wire inputs,
     0 panics/signals, heap_live_count() == 0, 0 FD leaks, 0 PT_INTERP, 0 RWX,
     NX PT_GNU_STACK, and examples/hello --strip 840 B (x64) / 792 B (A64).
"""

import argparse
import os
import subprocess
import sys
import tempfile
import time

from elf_checks import assert_zero_libc_pie

PASS = 0
FAIL = 0


def check(cond, name, detail=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  [PASS] {name}")
    else:
        FAIL += 1
        print(f"  [FAIL] {name}")
        if detail:
            print(f"         {detail}")


def run_cmd(cmd, **kwargs):
    return subprocess.run(cmd, capture_output=True, text=True, **kwargs)


def compile_sweat(sweat_bin, td, name, source, extra_args=None):
    src_path = os.path.join(td, f"{name}.swt")
    bin_path = os.path.join(td, f"{name}.bin")
    with open(src_path, "w") as f:
        f.write(source)
    cmd = [sweat_bin, "build", src_path, "-o", bin_path, "--human"] + (extra_args or [])
    b = run_cmd(cmd)
    if b.returncode != 0:
        return None, f"build failed:\n{b.stdout}\n{b.stderr}"
    ok_pie, pie_err = assert_zero_libc_pie(bin_path)
    if not ok_pie:
        return None, pie_err
    return bin_path, ""


def compile_and_run(sweat_bin, td, name, source, args=None, timeout=30):
    bin_path, err = compile_sweat(sweat_bin, td, name, source)
    if err:
        return False, "", err
    r = run_cmd([bin_path] + (args or []), timeout=timeout)
    if r.returncode != 0:
        return False, r.stdout, f"run rc={r.returncode}: stdout={r.stdout!r} stderr={r.stderr!r}"
    return True, r.stdout, ""


FD_HELPER = r'''
use std.fs (read_dir)
@cfg(all(target_arch = "aarch64", not(target_os = "macos")))
const SYS_FCNTL: Int = 25
@cfg(not(all(target_arch = "aarch64", not(target_os = "macos"))))
const SYS_FCNTL: Int = 72
@cfg(all(target_arch = "aarch64", not(target_os = "macos")))
const SYS_LSEEK: Int = 62
@cfg(not(all(target_arch = "aarch64", not(target_os = "macos"))))
const SYS_LSEEK: Int = 8
@cfg(all(target_arch = "aarch64", not(target_os = "macos")))
const SYS_READ: Int = 63
@cfg(not(all(target_arch = "aarch64", not(target_os = "macos"))))
const SYS_READ: Int = 0
@cfg(all(target_arch = "aarch64", not(target_os = "macos")))
const SYS_CLOSE: Int = 57
@cfg(not(all(target_arch = "aarch64", not(target_os = "macos"))))
const SYS_CLOSE: Int = 3
@cfg(all(target_arch = "aarch64", not(target_os = "macos")))
const SYS_WRITE: Int = 64
@cfg(not(all(target_arch = "aarch64", not(target_os = "macos"))))
const SYS_WRITE: Int = 1
@cfg(all(target_arch = "aarch64", not(target_os = "macos")))
const SYS_MEMFD_CREATE: Int = 279
@cfg(not(all(target_arch = "aarch64", not(target_os = "macos"))))
const SYS_MEMFD_CREATE: Int = 319
@cfg(all(target_arch = "aarch64", not(target_os = "macos")))
const SYS_DUP: Int = 23
@cfg(not(all(target_arch = "aarch64", not(target_os = "macos"))))
const SYS_DUP: Int = 32
fn count_open_fds() io -> USize {
  match read_dir("/proc/self/fd") {
    .ok(xs) { xs.len() }
    .err(_) { 0usize }
  }
}
'''


def test_wayland_wire_and_shm(sweat_bin, td):
    print("\n[1/6] std.wayland wire protocol & WlShmBuffer unit tests...")
    src = r'''
module wl_unit
use std.sandbox (memfd_sealed)
use std.rt (heap_live_count, to_u32, to_usize, exit)
use std.io (println)
use std.wayland (
  WL_SHM_FORMAT_ARGB8888, WlBufWriter, WlBufReader, WlShmBuffer,
  wl_fixed_from_int, wl_fixed_to_int, wl_fixed_from_f64, wl_fixed_to_f64,
  wl_decode_header, wl_read_keymap, wl_close_fd
)
''' + FD_HELPER + r'''
fn run_inner() io fails IoError -> Unit {
  let keymap = memfd_sealed("keymap", "xkb_keymap\0")?
  let text = wl_read_keymap(keymap, 11u32)?
  assert text == "xkb_keymap"
  let repeated = wl_read_keymap(keymap, 11u32)?
  assert repeated == text
  assert !wl_read_keymap(keymap, 10u32).is_ok()
  assert !wl_read_keymap(keymap, 12u32).is_ok()
  assert !wl_read_keymap(keymap, 4194305u32).is_ok()
  wl_close_fd(keymap)
  let bad = memfd_sealed("bad", "a\0b\0")?
  assert !wl_read_keymap(bad, 4u32).is_ok()
  wl_close_fd(bad)
  /* Wire encode/decode round-trip */
  var w = WlBufWriter.new(42u32, 7u16)
  (inout w).put_i32(-12345i32)?
  (inout w).put_u32(0xdeadbeefu32)?
  (inout w).put_fixed(wl_fixed_from_int(15i32))?
  (inout w).put_fixed(wl_fixed_from_f64(-3.5))?
  (inout w).put_string("hello wayland")?
  (inout w).put_string("")?
  var arr = Bytes.empty()
  (inout arr).push(1u8)
  (inout arr).push(2u8)
  (inout arr).push(3u8)
  (inout arr).push(4u8)
  (inout arr).push(5u8)
  (inout w).put_array(arr)?
  (inout w).put_object(99u32)?
  (inout w).put_new_id(100u32)?
  let msg = (inout w).finish()?
  let raw = msg.encode()?
  let hdr = wl_decode_header(raw)?
  assert(hdr.object_id == 42u32)
  assert(hdr.opcode == 7u16)
  assert(to_usize(hdr.size) == raw.len())

  var r = WlBufReader.from_bytes(msg.payload)
  assert((inout r).read_i32()? == -12345i32)
  assert((inout r).read_u32()? == 0xdeadbeefu32)
  assert(wl_fixed_to_int((inout r).read_fixed()?) == 15i32)
  let f2 = wl_fixed_to_f64((inout r).read_fixed()?)
  assert(f2 < -3.49 && f2 > -3.51)
  assert((inout r).read_string()? == "hello wayland")
  assert((inout r).read_string()? == "")
  let arr2 = (inout r).read_array()?
  assert(arr2.len() == 5usize && arr2[0usize] == 1u8 && arr2[4usize] == 5u8)
  assert((inout r).read_object()? == 99u32)
  assert((inout r).read_new_id()? == 100u32)
  assert(r.remaining() == 0usize)

  /* WlShmBuffer create, draw, read, bounds, read-only check */
  let shm = WlShmBuffer.create(16u32, 8u32, WL_SHM_FORMAT_ARGB8888)?
  shm.fill_rect(0u32, 0u32, 16u32, 8u32, 0xff112233u32)?
  shm.set_pixel(5u32, 3u32, 0xffaabbccu32)?
  assert(shm.get_pixel(0u32, 0u32)? == 0xff112233u32)
  assert(shm.get_pixel(5u32, 3u32)? == 0xffaabbccu32)
  match shm.get_pixel(16u32, 0u32) {
    .ok(_) { assert(false) }
    .err(_) {}
  }
  /* Overflow / zero-dim rejection */
  match WlShmBuffer.create(0u32, 10u32, WL_SHM_FORMAT_ARGB8888) {
    .ok(_) { assert(false) }
    .err(_) {}
  }
  match WlShmBuffer.create(0x20000000u32, 100u32, WL_SHM_FORMAT_ARGB8888) {
    .ok(_) { assert(false) }
    .err(_) {}
  }

  /* Post-close safety (no SIGSEGV on fill_rect/set_pixel/get_pixel after close) */
  var shm_c = WlShmBuffer.create(8u32, 8u32, WL_SHM_FORMAT_ARGB8888)?
  (inout shm_c).close()
  match shm_c.fill_rect(0u32, 0u32, 1u32, 1u32, 0u32) {
    .ok(_) { assert(false) }
    .err(_) {}
  }
  match shm_c.set_pixel(0u32, 0u32, 0u32) {
    .ok(_) { assert(false) }
    .err(_) {}
  }
  match shm_c.get_pixel(0u32, 0u32) {
    .ok(_) { assert(false) }
    .err(_) {}
  }

  /* WlBufWriter.put_fd duplicates FD (F_DUPFD_CLOEXEC) so WlMessage/WlBufWriter Drop never closes caller FD */
  var wfd = WlBufWriter.new(10u32, 0u16)
  (inout wfd).put_fd(shm.as_raw_fd())?
  let msg_fd = (inout wfd).finish()?
  assert(msg_fd.fds.len() == 1usize && msg_fd.fds[0usize] != shm.as_raw_fd())
  /* Unfinished WlBufWriter Drop also cleans up dup'd FD without touching shm */
  var wfd2 = WlBufWriter.new(11u32, 0u16)
  (inout wfd2).put_fd(shm.as_raw_fd())?
  let fcheck = unsafe { std.rt.syscall(SYS_FCNTL, shm.as_raw_fd(), 1, 0) }
  assert(fcheck >= 0)
}

fn main() io -> Unit {
  let fd0 = count_open_fds()
  let h0 = heap_live_count()
  match run_inner() {
    .ok(_) {}
    .err(e) {
      println("ERR: " + e.message)
      exit(1i32)
    }
  }
  let fd1 = count_open_fds()
  let h1 = heap_live_count()
  if fd0 != fd1 {
    println("FD_LEAK")
    exit(2i32)
  }
  if h1 != h0 {
    println("HEAP_LEAK")
    exit(3i32)
  }
  println("WL_UNIT_OK")
}
'''
    ok, out, err = compile_and_run(sweat_bin, td, "wl_unit", src)
    check(ok and "WL_UNIT_OK" in out, "std.wayland wire + WlShmBuffer + 0 heap/FD leaks", err or out)


def test_wayland_live_compositor_client(sweat_bin, td):
    print("\n[2/6] Live End-to-End Pure Sweat Wayland Mini-Compositor + Client...")
    sock_path = os.path.join(td, "wayland-test.sock")

    comp_src = r'''
module wl_comp
use std.rt (heap_live_count, exit)
use std.io (println)
use std.env (args)
use std.unix (UnixListener)
use std.wayland (
  WL_DISPLAY_ID, WL_DISPLAY_GET_REGISTRY, WL_REGISTRY_BIND,
  WL_COMPOSITOR_CREATE_SURFACE, WL_SHM_CREATE_POOL, WL_SHM_POOL_CREATE_BUFFER,
  WL_SURFACE_ATTACH, WL_SURFACE_DAMAGE, WL_SURFACE_COMMIT,
  WL_SEAT_GET_KEYBOARD, WL_SHM_FORMAT_ARGB8888,
  WlConnection, WlBufReader, WlShmBuffer
)
''' + FD_HELPER + r'''
fn run_compositor(sock_path: String) io fails IoError -> Unit {
  let listener = UnixListener.bind(sock_path)?
  let stream = listener.accept()?
  var conn = WlConnection.from_stream(stream, true)

  /* 1. wl_display.get_registry */
  let m1 = (inout conn).recv_message()?
  assert(m1.header.object_id == WL_DISPLAY_ID && m1.header.opcode == WL_DISPLAY_GET_REGISTRY)
  var r1 = WlBufReader.from_bytes(m1.payload)
  let reg_id = (inout r1).read_new_id()?

  /* Advertise globals */
  conn.wl_registry_global(reg_id, 1u32, "wl_compositor", 4u32)?
  conn.wl_registry_global(reg_id, 2u32, "wl_shm", 1u32)?
  conn.wl_registry_global(reg_id, 3u32, "wl_seat", 5u32)?

  /* 2. wl_registry.bind x3 */
  var comp_id: U32 = 0u32
  var shm_id: U32 = 0u32
  var seat_id: U32 = 0u32
  var bi: Int = 0
  while bi < 3 {
    let mb = (inout conn).recv_message()?
    assert(mb.header.object_id == reg_id && mb.header.opcode == WL_REGISTRY_BIND)
    var rb = WlBufReader.from_bytes(mb.payload)
    let gname = (inout rb).read_u32()?
    let giface = (inout rb).read_string()?
    let _gver = (inout rb).read_u32()?
    let nid = (inout rb).read_new_id()?
    if gname == 1u32 && giface == "wl_compositor" { comp_id = nid }
    if gname == 2u32 && giface == "wl_shm" { shm_id = nid }
    if gname == 3u32 && giface == "wl_seat" { seat_id = nid }
    bi += 1
  }
  assert(comp_id != 0u32 && shm_id != 0u32 && seat_id != 0u32)

  /* 3. wl_seat.get_keyboard */
  let mk = (inout conn).recv_message()?
  assert(mk.header.object_id == seat_id && mk.header.opcode == WL_SEAT_GET_KEYBOARD)
  var rk = WlBufReader.from_bytes(mk.payload)
  let kbd_id = (inout rk).read_new_id()?

  /* 4. wl_compositor.create_surface */
  let ms = (inout conn).recv_message()?
  assert(ms.header.object_id == comp_id && ms.header.opcode == WL_COMPOSITOR_CREATE_SURFACE)
  var rs = WlBufReader.from_bytes(ms.payload)
  let surf_id = (inout rs).read_new_id()?

  /* 5. wl_shm.create_pool (with SCM_RIGHTS memfd!) */
  let mp = (inout conn).recv_message()?
  assert(mp.header.object_id == shm_id && mp.header.opcode == WL_SHM_CREATE_POOL)
  var rp = WlBufReader.from_bytes(mp.payload)
  let pool_id = (inout rp).read_new_id()?
  let pool_size = (inout rp).read_i32()?
  assert(pool_size == 64i32 * 64i32 * 4i32)
  let shm_fd = (inout conn).take_fd()?

  /* 6. wl_shm_pool.create_buffer */
  let mbuf = (inout conn).recv_message()?
  assert(mbuf.header.object_id == pool_id && mbuf.header.opcode == WL_SHM_POOL_CREATE_BUFFER)
  var rbuf = WlBufReader.from_bytes(mbuf.payload)
  let buf_id = (inout rbuf).read_new_id()?
  let _off = (inout rbuf).read_i32()?
  let bw = (inout rbuf).read_i32()?
  let bh = (inout rbuf).read_i32()?
  let bstride = (inout rbuf).read_i32()?
  let bfmt = (inout rbuf).read_u32()?
  assert(bw == 64i32 && bh == 64i32 && bstride == 256i32 && bfmt == WL_SHM_FORMAT_ARGB8888)

  /* 7. wl_surface.attach + damage + commit */
  let ma = (inout conn).recv_message()?
  assert(ma.header.object_id == surf_id && ma.header.opcode == WL_SURFACE_ATTACH)
  var ra = WlBufReader.from_bytes(ma.payload)
  assert((inout ra).read_object()? == buf_id)

  let md = (inout conn).recv_message()?
  assert(md.header.object_id == surf_id && md.header.opcode == WL_SURFACE_DAMAGE)

  let mc = (inout conn).recv_message()?
  assert(mc.header.object_id == surf_id && mc.header.opcode == WL_SURFACE_COMMIT)

  /* Map peer SHM read-only and verify exact pixels rendered by client! */
  let peer_shm = WlShmBuffer.from_fd(shm_fd, 64u32, 64u32, 256u32, bfmt, false)?
  assert(peer_shm.get_pixel(0u32, 0u32)? == 0xff204060u32)
  assert(peer_shm.get_pixel(10u32, 10u32)? == 0xffff0055u32)
  assert(peer_shm.get_pixel(31u32, 31u32)? == 0xff00ff88u32)
  /* Ensure read-only protection rejects writes */
  match peer_shm.set_pixel(0u32, 0u32, 0u32) {
    .ok(_) { assert(false) }
    .err(_) {}
  }

  /* Send wl_buffer.release + wl_keyboard.key */
  conn.wl_buffer_release(buf_id)?
  conn.wl_keyboard_key(kbd_id, 77u32, 12345u32, 30u32, 1u32)?
  (inout conn).close()
}

fn main() io -> Unit {
  let av = args()
  let path = av[1usize]
  let fd0 = count_open_fds()
  let h0 = heap_live_count()
  match run_compositor(path) {
    .ok(_) {}
    .err(e) {
      println("COMP_ERR: " + e.message)
      exit(1i32)
    }
  }
  let fd1 = count_open_fds()
  let h1 = heap_live_count()
  if fd0 != fd1 {
    println("COMP_FD_LEAK")
    exit(2i32)
  }
  if h1 != h0 {
    println("COMP_HEAP_LEAK")
    exit(3i32)
  }
  println("COMP_OK")
}
'''

    client_src = r'''
module wl_client
use std.rt (heap_live_count, exit)
use std.io (println)
use std.env (args)
use std.wayland (
  WL_REGISTRY_GLOBAL, WL_BUFFER_RELEASE, WL_KEYBOARD_KEY,
  WL_SHM_FORMAT_ARGB8888,
  WlConnection, WlBufReader, WlShmBuffer
)
''' + FD_HELPER + r'''
fn run_client(sock_path: String) io fails IoError -> Unit {
  var conn = WlConnection.connect(sock_path)?
  let reg_id = (inout conn).alloc_id()?
  conn.wl_display_get_registry(reg_id)?

  var comp_global: U32 = 0u32
  var shm_global: U32 = 0u32
  var seat_global: U32 = 0u32
  var gi: Int = 0
  while gi < 3 {
    let mg = (inout conn).recv_message()?
    assert(mg.header.object_id == reg_id && mg.header.opcode == WL_REGISTRY_GLOBAL)
    var rg = WlBufReader.from_bytes(mg.payload)
    let name = (inout rg).read_u32()?
    let iface = (inout rg).read_string()?
    let _ver = (inout rg).read_u32()?
    if iface == "wl_compositor" { comp_global = name }
    if iface == "wl_shm" { shm_global = name }
    if iface == "wl_seat" { seat_global = name }
    gi += 1
  }
  assert(comp_global == 1u32 && shm_global == 2u32 && seat_global == 3u32)

  let comp_id = (inout conn).alloc_id()?
  let shm_id = (inout conn).alloc_id()?
  let seat_id = (inout conn).alloc_id()?
  conn.wl_registry_bind(reg_id, comp_global, "wl_compositor", 4u32, comp_id)?
  conn.wl_registry_bind(reg_id, shm_global, "wl_shm", 1u32, shm_id)?
  conn.wl_registry_bind(reg_id, seat_global, "wl_seat", 5u32, seat_id)?

  let kbd_id = (inout conn).alloc_id()?
  conn.wl_seat_get_keyboard(seat_id, kbd_id)?

  let surf_id = (inout conn).alloc_id()?
  conn.wl_compositor_create_surface(comp_id, surf_id)?

  let shm_buf = WlShmBuffer.create(64u32, 64u32, WL_SHM_FORMAT_ARGB8888)?
  shm_buf.fill_rect(0u32, 0u32, 64u32, 64u32, 0xff204060u32)?
  shm_buf.fill_rect(8u32, 8u32, 16u32, 16u32, 0xffff0055u32)?
  shm_buf.set_pixel(31u32, 31u32, 0xff00ff88u32)?

  let pool_id = (inout conn).alloc_id()?
  conn.wl_shm_create_pool(shm_id, pool_id, shm_buf.as_raw_fd(), 64i32 * 64i32 * 4i32)?
  let buf_id = (inout conn).alloc_id()?
  conn.wl_shm_pool_create_buffer(pool_id, buf_id, 0i32, 64i32, 64i32, 256i32, WL_SHM_FORMAT_ARGB8888)?

  conn.wl_surface_attach(surf_id, buf_id, 0i32, 0i32)?
  conn.wl_surface_damage(surf_id, 0i32, 0i32, 64i32, 64i32)?
  conn.wl_surface_commit(surf_id)?

  /* Wait for wl_buffer.release + wl_keyboard.key */
  let mrel = (inout conn).recv_message()?
  assert(mrel.header.object_id == buf_id && mrel.header.opcode == WL_BUFFER_RELEASE)

  let mkey = (inout conn).recv_message()?
  assert(mkey.header.object_id == kbd_id && mkey.header.opcode == WL_KEYBOARD_KEY)
  var rkey = WlBufReader.from_bytes(mkey.payload)
  assert((inout rkey).read_u32()? == 77u32)
  assert((inout rkey).read_u32()? == 12345u32)
  assert((inout rkey).read_u32()? == 30u32)
  assert((inout rkey).read_u32()? == 1u32)
  (inout conn).close()
}

fn main() io -> Unit {
  let av = args()
  let path = av[1usize]
  let fd0 = count_open_fds()
  let h0 = heap_live_count()
  match run_client(path) {
    .ok(_) {}
    .err(e) {
      println("CLIENT_ERR: " + e.message)
      exit(1i32)
    }
  }
  let fd1 = count_open_fds()
  let h1 = heap_live_count()
  if fd0 != fd1 {
    println("CLIENT_FD_LEAK")
    exit(2i32)
  }
  if h1 != h0 {
    println("CLIENT_HEAP_LEAK")
    exit(3i32)
  }
  println("CLIENT_OK")
}
'''
    comp_bin, err1 = compile_sweat(sweat_bin, td, "wl_comp", comp_src)
    check(comp_bin is not None, "Compile pure zero-libc Wayland mini-compositor", err1)
    client_bin, err2 = compile_sweat(sweat_bin, td, "wl_client", client_src)
    check(client_bin is not None, "Compile pure zero-libc Wayland client", err2)
    if not comp_bin or not client_bin:
        return

    if os.path.exists(sock_path):
        os.unlink(sock_path)
    p_comp = subprocess.Popen([comp_bin, sock_path], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    for _ in range(50):
        if os.path.exists(sock_path):
            break
        time.sleep(0.02)
    p_cli = run_cmd([client_bin, sock_path], timeout=15)
    comp_out, comp_err = p_comp.communicate(timeout=15)
    check(
        p_comp.returncode == 0 and "COMP_OK" in comp_out and p_cli.returncode == 0 and "CLIENT_OK" in p_cli.stdout,
        "Live Wayland compositor<->client SHM SCM_RIGHTS pixel + release + keyboard key (0 heap/FD leaks)",
        f"comp rc={p_comp.returncode} out={comp_out!r} err={comp_err!r} | cli rc={p_cli.returncode} out={p_cli.stdout!r} err={p_cli.stderr!r}",
    )


def test_wl_scan(sweat_bin, td):
    print("\n[3/6] sweat wl-scan XML -> Sweat codegen + compile + execute...")
    proto_xml = '''<?xml version="1.0" encoding="UTF-8"?>
<protocol name="test_wl_proto">
  <!-- Real multi-interface Wayland protocol subset -->
  <interface name="wl_display" version="1">
    <request name="sync">
      <arg name="callback" type="new_id" interface="wl_callback"/>
    </request>
    <request name="get_registry">
      <arg name="registry" type="new_id" interface="wl_registry"/>
    </request>
    <event name="error">
      <arg name="object_id" type="object"/>
      <arg name="code" type="uint"/>
      <arg name="message" type="string"/>
    </event>
    <event name="delete_id">
      <arg name="id" type="uint"/>
    </event>
  </interface>

  <interface name="wl_registry" version="1">
    <request name="bind">
      <arg name="name" type="uint"/>
      <arg name="id" type="new_id"/>
    </request>
    <event name="global">
      <arg name="name" type="uint"/>
      <arg name="interface" type="string"/>
      <arg name="version" type="uint"/>
    </event>
  </interface>

  <interface name="wl_shm" version="1">
    <enum name="format">
      <entry name="argb8888" value="0"/>
      <entry name="xrgb8888" value="1"/>
      <entry name="c8" value="0x20203843"/>
    </enum>
    <request name="create_pool">
      <arg name="id" type="new_id" interface="wl_shm_pool"/>
      <arg name="fd" type="fd"/>
      <arg name="size" type="int"/>
    </request>
    <event name="format">
      <arg name="format" type="uint"/>
    </event>
  </interface>

  <interface name="xdg_wm_base" version="5">
    <enum name="error">
      <entry name="role" value="0"/>
      <entry name="defunct_surfaces" value="1"/>
    </enum>
    <request name="destroy" type="destructor"/>
    <request name="get_xdg_surface">
      <arg name="id" type="new_id" interface="xdg_surface"/>
      <arg name="surface" type="object" interface="wl_surface"/>
    </request>
    <request name="pong">
      <arg name="serial" type="uint"/>
    </request>
    <event name="ping">
      <arg name="serial" type="uint"/>
    </event>
  </interface>

  <interface name="custom_input" version="2">
    <description><![CDATA[hello > <interface name="fake_cdata" version="9"/>]]></description>
    <request name="motion">
      <arg name="object_id" type="uint"/>
      <arg name="w" type="fixed"/>
      <arg name="trait" type="fixed"/>
      <arg name="type" type="uint"/>
      <arg name="extra" type="array"/>
    </request>
    <event name="motion_ack">
      <arg name="surface_x" type="fixed"/>
      <arg name="label" type="string"/>
      <arg name="extra" type="array"/>
    </event>
  </interface>
</protocol>
'''
    proj_dir = os.path.join(td, "wl_scan_proj")
    src_dir = os.path.join(proj_dir, "src")
    os.makedirs(src_dir, exist_ok=True)
    xml_path = os.path.join(td, "test_proto.xml")
    with open(xml_path, "w") as f:
        f.write(proto_xml)
    gen_path = os.path.join(src_dir, "proto.swt")

    r = run_cmd([sweat_bin, "wl-scan", xml_path, "--module", "wl_scan_proj.proto", "-o", gen_path])
    check(r.returncode == 0 and os.path.exists(gen_path), "sweat wl-scan generates proto.swt from XML", r.stderr)
    if r.returncode != 0:
        return
    with open(gen_path) as gf:
        gen_text = gf.read()
    check("FAKE_CDATA" not in gen_text, "sweat wl-scan skips <![CDATA[...]]> without emitting fake interfaces")

    # Hostile XML injection cases must be rejected with non-zero exit code
    hostile_xmls = [
        '<protocol name="p"><interface name="ok */ pub fn pwn() -> Int { 1 } /*" version="1"/></protocol>',
        '<protocol name="p"><interface name="ok" version="1u32\npub fn pwn() -> Int { 2 }"/></protocol>',
        '<protocol name="p"><interface name="ok" version="1"><enum name="e"><entry name="k" value="0u32\npub fn pwn() -> Int { 3 }"/></enum></interface></protocol>',
    ]
    all_rejected = True
    for idx, hx in enumerate(hostile_xmls):
        hp = os.path.join(td, f"hostile_{idx}.xml")
        with open(hp, "w") as hf:
            hf.write(hx)
        hr = run_cmd([sweat_bin, "wl-scan", hp])
        if hr.returncode == 0:
            all_rejected = False
    check(all_rejected, "sweat wl-scan rejects hostile XML code-injection payloads")

    with open(os.path.join(proj_dir, "sweat.json"), "w") as f:
        f.write('{"name": "wl_scan_proj", "version": "0.1.0"}\n')

    main_src = r'''
module wl_scan_proj.main
use std.rt (heap_live_count, exit)
use std.io (println)
use std.wayland (WlBufWriter, wl_fixed_from_int, wl_fixed_to_int)
use wl_scan_proj.proto (
  WL_SHM_FORMAT_ARGB8888, WL_SHM_FORMAT_XRGB8888, WL_SHM_FORMAT_C8,
  XDG_WM_BASE_VERSION, XDG_WM_BASE_ERROR_DEFUNCT_SURFACES,
  WL_DISPLAY_REQ_GET_REGISTRY, WL_SHM_REQ_CREATE_POOL, XDG_WM_BASE_REQ_PONG,
  wl_display_get_registry, wl_registry_bind, xdg_wm_base_pong, custom_input_motion,
  decode_wl_display_error, decode_wl_registry_global, decode_xdg_wm_base_ping, decode_custom_input_motion_ack
)

fn run_test() io fails IoError -> Unit {
  assert(WL_SHM_FORMAT_ARGB8888 == 0u32)
  assert(WL_SHM_FORMAT_XRGB8888 == 1u32)
  assert(WL_SHM_FORMAT_C8 == 0x20203843u32)
  assert(XDG_WM_BASE_VERSION == 5u32)
  assert(XDG_WM_BASE_ERROR_DEFUNCT_SURFACES == 1u32)
  assert(WL_DISPLAY_REQ_GET_REGISTRY == 1u16)
  assert(WL_SHM_REQ_CREATE_POOL == 0u16)
  assert(XDG_WM_BASE_REQ_PONG == 2u16)

  let m_reg = wl_display_get_registry(1u32, 2u32)?
  assert(m_reg.header.object_id == 1u32 && m_reg.header.opcode == 1u16 && m_reg.header.size == 12u16)

  /* Untyped new_id in wl_registry.bind */
  let m_bind = wl_registry_bind(2u32, 1u32, "wl_shm", 1u32, 5u32)?
  assert(m_bind.header.object_id == 2u32 && m_bind.header.opcode == 0u16)

  /* Custom fixed + keyword arg `type` + array */
  var extra = Bytes.empty()
  (inout extra).push(0xau8)
  (inout extra).push(0xbu8)
  (inout extra).push(0xcu8)
  let m_mot = custom_input_motion(9u32, 100u32, wl_fixed_from_int(42i32), wl_fixed_from_int(-7i32), 3u32, extra)?
  assert(m_mot.header.object_id == 9u32 && m_mot.header.opcode == 0u16)

  /* Round-trip event decoders */
  var w1 = WlBufWriter.new(1u32, 0u16)
  (inout w1).put_object(5u32)?
  (inout w1).put_u32(2u32)?
  (inout w1).put_string("invalid method")?
  let e1 = decode_wl_display_error(w1.payload, List.empty())?
  assert(e1.object_id == 5u32 && e1.code == 2u32 && e1.message == "invalid method")

  var w2 = WlBufWriter.new(2u32, 0u16)
  (inout w2).put_u32(4u32)?
  (inout w2).put_string("xdg_wm_base")?
  (inout w2).put_u32(5u32)?
  let e2 = decode_wl_registry_global(w2.payload, List.empty())?
  assert(e2.name == 4u32 && e2.interface == "xdg_wm_base" && e2.version == 5u32)

  var w3 = WlBufWriter.new(7u32, 0u16)
  (inout w3).put_u32(999u32)?
  let e3 = decode_xdg_wm_base_ping(w3.payload, List.empty())?
  assert(e3.serial == 999u32)

  var w4 = WlBufWriter.new(9u32, 0u16)
  (inout w4).put_fixed(wl_fixed_from_int(123i32))?
  (inout w4).put_string("ok")?
  (inout w4).put_array(extra)?
  let e4 = decode_custom_input_motion_ack(w4.payload, List.empty())?
  assert(wl_fixed_to_int(e4.surface_x) == 123i32 && e4.label == "ok" && e4.extra.len() == 3usize)
}

fn main() io -> Unit {
  let h0 = heap_live_count()
  match run_test() {
    .ok(_) {}
    .err(e) {
      println("SCAN_ERR: " + e.message)
      exit(1i32)
    }
  }
  if heap_live_count() != h0 {
    println("SCAN_HEAP_LEAK")
    exit(2i32)
  }
  println("WL_SCAN_OK")
}
'''
    with open(os.path.join(src_dir, "main.swt"), "w") as f:
        f.write(main_src)
    bin_path = os.path.join(td, "wl_scan_test.bin")
    b = run_cmd([sweat_bin, "build", proj_dir, "-o", bin_path, "--human"])
    check(b.returncode == 0, "Compile project using sweat wl-scan generated bindings", b.stdout + b.stderr)
    if b.returncode != 0:
        return
    ok_pie, pie_err = assert_zero_libc_pie(bin_path)
    check(ok_pie, "wl-scan generated binary is 0 PT_INTERP / 0 RWX / NX stack", pie_err)
    rr = run_cmd([bin_path], timeout=15)
    check(rr.returncode == 0 and "WL_SCAN_OK" in rr.stdout, "Execute wl-scan generated bindings round-trip (0 heap leaks)", rr.stdout + rr.stderr)


def test_dbus_wire_le_be(sweat_bin, td):
    print("\n[4/6] std.dbus binary wire marshaling (LE 'l' & BE 'B') + validation...")
    src = r'''
module dbus_unit
use std.rt (heap_live_count, exit)
use std.io (println)
use std.dbus (
  DBUS_LITTLE_ENDIAN, DBUS_BIG_ENDIAN,
  DbusWriter, DbusReader, DbusMessage,
  dbus_validate_object_path, dbus_validate_signature, dbus_hex_encode_uid, dbus_is_valid_utf8
)

fn ping_message() -> DbusMessage {
  DbusMessage.method_call("com.tase.Dest", "/org/tase/Obj", "com.tase.Iface", "Ping", 11u32)
}

fn encode_borrowed(ref msg: DbusMessage) fails IoError -> Bytes {
  msg.encode()?
}

fn test_endian(endian: U8) io fails IoError -> Unit {
  var w = DbusWriter.with_endian(endian)?
  (inout w).write_byte(0x7fu8)
  (inout w).write_bool(true)
  (inout w).write_i16(-1234i32)?
  (inout w).write_u16(54321u16)
  (inout w).write_i32(-987654i32)
  (inout w).write_u32(0x12345678u32)
  (inout w).write_i64(-1000000000000)
  (inout w).write_u64(0x0102030405060708u64)
  (inout w).write_f64(3.1415926535)
  (inout w).write_string("hello dbus")?
  (inout w).write_object_path("/org/tase/Service_1")?
  (inout w).write_signature(r"a{sv}(iu)")?

  /* Nested a{sv} + struct (iu) */
  let (dlen, dstart) = (inout w).begin_array(8usize)
  (inout w).begin_dict_entry()
  (inout w).write_string("count")?
  (inout w).write_variant_sig("u")?
  (inout w).write_u32(42u32)
  (inout w).begin_dict_entry()
  (inout w).write_string("pair")?
  (inout w).write_variant_sig("(is)")?
  (inout w).begin_struct()
  (inout w).write_i32(-7i32)
  (inout w).write_string("nested")?
  (inout w).end_array(dlen, dstart)?

  var msg = ping_message()
  msg.endian = endian
  msg.signature = r"ybnqiuxtdsoga{sv}"
  msg.body = w.data
  let wire = encode_borrowed(msg)?

  let dec = DbusMessage.decode(wire, List.empty())?
  assert(dec.endian == endian)
  assert(dec.serial == 11u32)
  assert(dec.destination == "com.tase.Dest")
  assert(dec.path == "/org/tase/Obj")
  assert(dec.iface == "com.tase.Iface")
  assert(dec.member == "Ping")
  assert(dec.signature == r"ybnqiuxtdsoga{sv}")

  var r = DbusReader.new(dec.body, dec.endian)?
  assert((inout r).read_byte()? == 0x7fu8)
  assert((inout r).read_bool()? == true)
  assert((inout r).read_i16()? == -1234i32)
  assert((inout r).read_u16()? == 54321u16)
  assert((inout r).read_i32()? == -987654i32)
  assert((inout r).read_u32()? == 0x12345678u32)
  assert((inout r).read_i64()? == -1000000000000)
  assert((inout r).read_u64()? == 0x0102030405060708u64)
  let fv = (inout r).read_f64()?
  assert(fv > 3.14159 && fv < 3.14160)
  assert((inout r).read_string()? == "hello dbus")
  assert((inout r).read_object_path()? == "/org/tase/Service_1")
  assert((inout r).read_signature()? == r"a{sv}(iu)")

  let (_, dend) = (inout r).read_array_bounds(8usize)?
  (inout r).align(8usize)?
  assert((inout r).read_string()? == "count")
  assert((inout r).read_variant_sig()? == "u")
  assert((inout r).read_u32()? == 42u32)
  (inout r).align(8usize)?
  assert((inout r).read_string()? == "pair")
  assert((inout r).read_variant_sig()? == "(is)")
  (inout r).align(8usize)?
  assert((inout r).read_i32()? == -7i32)
  assert((inout r).read_string()? == "nested")
  assert(r.pos == dend)
}

fn run_all() io fails IoError -> Unit {
  test_endian(DBUS_LITTLE_ENDIAN)?
  test_endian(DBUS_BIG_ENDIAN)?

  let utf = Bytes.from_string("xé漢\0")
  assert dbus_is_valid_utf8(utf, 1usize, 5usize)
  assert !dbus_is_valid_utf8(utf, 1usize, 4usize)
  assert !dbus_is_valid_utf8(utf, 1usize, 6usize)
  assert !dbus_is_valid_utf8(utf, 1usize, 0xffffffffffffffffusize)
  assert !dbus_is_valid_utf8(utf, 8usize, 0usize)

  assert(dbus_hex_encode_uid(0u32) == "30")
  assert(dbus_hex_encode_uid(1000u32) == "31303030")
  assert(dbus_validate_object_path("/"))
  assert(dbus_validate_object_path("/org/freedesktop/DBus"))
  assert(!dbus_validate_object_path(""))
  assert(!dbus_validate_object_path("org/dbus"))
  assert(!dbus_validate_object_path("/org//dbus"))
  assert(!dbus_validate_object_path("/org/dbus/"))
  assert(!dbus_validate_object_path("/org/db-us"))
  assert(dbus_validate_signature(r"a{sv}(iua(sy))"))
  assert(!dbus_validate_signature("()"))
  assert(!dbus_validate_signature(r"{sv}"))
  assert(!dbus_validate_signature(r"a{vv}"))
  assert(!dbus_validate_signature("a"))
}

fn main() io -> Unit {
  let h0 = heap_live_count()
  match run_all() {
    .ok(_) {}
    .err(e) {
      println("DBUS_UNIT_ERR: " + e.message)
      exit(1i32)
    }
  }
  if heap_live_count() != h0 {
    println("DBUS_UNIT_HEAP_LEAK")
    exit(2i32)
  }
  println("DBUS_UNIT_OK")
}
'''
    ok, out, err = compile_and_run(sweat_bin, td, "dbus_unit", src)
    check(ok and "DBUS_UNIT_OK" in out, "std.dbus LE + BE wire marshaling & validators (0 heap leaks)", err or out)


def test_dbus_live_broker_client(sweat_bin, td):
    print("\n[5/6] Live End-to-End Pure Sweat D-Bus Mock Broker + Client (SASL + a{sv} + UNIX_FD + SIGNAL + ERROR)...")
    sock_path = os.path.join(td, "dbus-test.sock")

    broker_src = r'''
module dbus_broker
use std.rt (heap_live_count, exit, syscall, heap_alloc, heap_free, store_u8, str_from_parts, to_usize)
use std.io (println)
use std.env (args)
use std.unix (UnixListener)
use std.dbus (
  DBUS_TYPE_METHOD_CALL, DbusConnection, DbusMessage, DbusWriter, DbusReader
)
''' + FD_HELPER + r'''
fn read_fd_bytes(fd: I32) io fails IoError -> String {
  let buf = unsafe { heap_alloc(65usize) }
  let _ = unsafe { syscall(SYS_LSEEK, fd, 0, 0) }
  let n = unsafe { syscall(SYS_READ, fd, buf, 64) }
  if n < 0 {
    unsafe { heap_free(buf) }
    fail IoError(code: 0 - n, message: "read fd failed")
  }
  let cnt = to_usize(n)
  unsafe {
    store_u8(buf, cnt, 0u8)
    str_from_parts(buf, cnt)
  }
}

fn run_broker(sock_path: String) io fails IoError -> Unit {
  let listener = UnixListener.bind(sock_path)?
  let stream = listener.accept()?
  var conn = DbusConnection.server_handshake(stream, "0123456789abcdef0123456789abcdef")?
  assert(conn.unix_fd_supported)

  /* 1. Hello */
  let m1 = (inout conn).recv_message()?
  assert(m1.msg_type == DBUS_TYPE_METHOD_CALL && m1.member == "Hello")
  var r1 = DbusMessage.method_return(m1.serial, ":1.42", (inout conn).alloc_serial())
  var w1 = DbusWriter.new()
  (inout w1).write_string(":1.42")?
  r1.signature = "s"
  r1.body = w1.data
  conn.send_message(r1)?
  var acquired1 = DbusMessage.signal("/org/freedesktop/DBus", "org.freedesktop.DBus", "NameAcquired", (inout conn).alloc_serial())
  acquired1.sender = "org.freedesktop.DBus"
  acquired1.destination = ":1.42"
  var name1 = DbusWriter.new()
  (inout name1).write_string(":1.42")?
  acquired1.signature = "s"
  acquired1.body = name1.data
  conn.send_message(acquired1)?

  /* 2. RequestName */
  let m2 = (inout conn).recv_message()?
  assert(m2.member == "RequestName")
  var br2 = DbusReader.new(m2.body, m2.endian)?
  assert((inout br2).read_string()? == "com.tase.TestService")
  let _flags = (inout br2).read_u32()?
  var r2 = DbusMessage.method_return(m2.serial, ":1.42", (inout conn).alloc_serial())
  var w2 = DbusWriter.new()
  (inout w2).write_u32(1u32)
  r2.signature = "u"
  r2.body = w2.data
  conn.send_message(r2)?
  var acquired2 = DbusMessage.signal("/org/freedesktop/DBus", "org.freedesktop.DBus", "NameAcquired", (inout conn).alloc_serial())
  acquired2.sender = "org.freedesktop.DBus"
  acquired2.destination = ":1.42"
  var name2 = DbusWriter.new()
  (inout name2).write_string("com.tase.TestService")?
  acquired2.signature = "s"
  acquired2.body = name2.data
  conn.send_message(acquired2)?

  /* 3. AddMatch */
  let m3 = (inout conn).recv_message()?
  assert(m3.member == "AddMatch")
  let r3 = DbusMessage.method_return(m3.serial, ":1.42", (inout conn).alloc_serial())
  conn.send_message(r3)?

  /* 4. Custom method with a{sv} + (iu) + UNIX_FD */
  var m4 = (inout conn).recv_message()?
  assert(m4.member == "SubmitJob" && m4.signature == r"a{sv}(iu)h")
  var br4 = DbusReader.new(m4.body, m4.endian)?
  let (_, dend) = (inout br4).read_array_bounds(8usize)?
  (inout br4).align(8usize)?
  assert((inout br4).read_string()? == "mode")
  assert((inout br4).read_variant_sig()? == "s")
  assert((inout br4).read_string()? == "fast")
  assert(br4.pos == dend)
  (inout br4).align(8usize)?
  assert((inout br4).read_i32()? == -5i32)
  assert((inout br4).read_u32()? == 99u32)
  let fd_idx = (inout br4).read_unix_fd()?
  assert(fd_idx == 0u32)
  let recv_fd = (inout m4).take_fd(0usize)?
  let fd_text = read_fd_bytes(recv_fd)?
  let _ = unsafe { syscall(SYS_CLOSE, recv_fd) }
  assert(fd_text == "DBUS_FD_SECRET_PAYLOAD")

  var r4 = DbusMessage.method_return(m4.serial, ":1.42", (inout conn).alloc_serial())
  var w4 = DbusWriter.new()
  (inout w4).write_string("JOB_ACCEPTED")?
  r4.signature = "s"
  r4.body = w4.data
  conn.send_message(r4)?

  /* 5. Broadcast SIGNAL */
  var sig = DbusMessage.signal("/com/tase/Test", "com.tase.Test", "JobDone", (inout conn).alloc_serial())
  var ws = DbusWriter.new()
  (inout ws).write_u32(777u32)
  sig.signature = "u"
  sig.body = ws.data
  conn.send_message(sig)?

  /* 6. Receive bad method -> send ERROR reply */
  let m5 = (inout conn).recv_message()?
  assert(m5.member == "ForbiddenOp")
  var err_msg = DbusMessage.error(m5.serial, "org.freedesktop.DBus.Error.AccessDenied", ":1.42", (inout conn).alloc_serial())
  var we = DbusWriter.new()
  (inout we).write_string("access denied")?
  err_msg.signature = "s"
  err_msg.body = we.data
  conn.send_message(err_msg)?
  (inout conn).close()
}

fn main() io -> Unit {
  let av = args()
  let path = av[1usize]
  let fd0 = count_open_fds()
  let h0 = heap_live_count()
  match run_broker(path) {
    .ok(_) {}
    .err(e) {
      println("BROKER_ERR: " + e.message)
      exit(1i32)
    }
  }
  let fd1 = count_open_fds()
  let h1 = heap_live_count()
  if fd0 != fd1 {
    println("BROKER_FD_LEAK")
    exit(2i32)
  }
  if h1 != h0 {
    println("BROKER_HEAP_LEAK")
    exit(3i32)
  }
  println("BROKER_OK")
}
'''

    client_src = r'''
module dbus_client
use std.rt (heap_live_count, exit, syscall, str_ptr, str_len, heap_alloc, heap_free, store_u8, to_i32)
use std.io (println)
use std.env (args)
use std.dbus (
  DBUS_TYPE_METHOD_RETURN, DBUS_TYPE_SIGNAL, DBUS_TYPE_ERROR,
  DbusConnection, DbusMessage, DbusWriter, DbusReader
)
''' + FD_HELPER + r'''
fn make_payload_memfd(text: String) io fails IoError -> I32 {
  let nb = unsafe { heap_alloc(8usize) }
  unsafe {
    store_u8(nb, 0usize, 100u8)
    store_u8(nb, 1usize, 98u8)
    store_u8(nb, 2usize, 0u8)
  }
  let fd = unsafe { syscall(SYS_MEMFD_CREATE, nb, 1) }
  unsafe { heap_free(nb) }
  if fd < 0 {
    fail IoError(code: 0 - fd, message: "memfd failed")
  }
  let n = str_len(text)
  let wr = unsafe { syscall(SYS_WRITE, fd, str_ptr(text), n) }
  if wr < 0 {
    let _ = unsafe { syscall(SYS_CLOSE, fd) }
    fail IoError(code: 0 - wr, message: "write memfd failed")
  }
  to_i32(fd)
}

fn run_client(sock_path: String) io fails IoError -> Unit {
  var conn = DbusConnection.connect(sock_path)?
  assert(conn.guid == "0123456789abcdef0123456789abcdef")
  assert(conn.unix_fd_supported)

  let uname = (inout conn).hello()?
  assert(uname == ":1.42")
  let rcode = (inout conn).request_name("com.tase.TestService", 0u32)?
  assert(rcode == 1u32)
  (inout conn).add_match("type='signal',interface='com.tase.Test'")?

  /* Custom call with a{sv} + (iu) + UNIX_FD */
  let ser = (inout conn).alloc_serial()
  var req = DbusMessage.method_call("com.tase.TestService", "/com/tase/Test", "com.tase.Test", "SubmitJob", ser)
  var w = DbusWriter.new()
  let (dlen, dstart) = (inout w).begin_array(8usize)
  (inout w).begin_dict_entry()
  (inout w).write_string("mode")?
  (inout w).write_variant_sig("s")?
  (inout w).write_string("fast")?
  (inout w).end_array(dlen, dstart)?
  (inout w).begin_struct()
  (inout w).write_i32(-5i32)
  (inout w).write_u32(99u32)
  (inout w).write_unix_fd(0u32)
  req.signature = r"a{sv}(iu)h"
  req.body = w.data
  let mfd = make_payload_memfd("DBUS_FD_SECRET_PAYLOAD")?
  (inout req.fds).push(mfd)
  req.unix_fds_count = 1u32
  conn.send_message(req)?

  let rep = (inout conn).recv_message()?
  assert(rep.msg_type == DBUS_TYPE_METHOD_RETURN && rep.reply_serial == ser)
  var br = DbusReader.new(rep.body, rep.endian)?
  assert((inout br).read_string()? == "JOB_ACCEPTED")

  /* Signal */
  let sig = (inout conn).recv_message()?
  assert(sig.msg_type == DBUS_TYPE_SIGNAL && sig.member == "JobDone")
  var bs = DbusReader.new(sig.body, sig.endian)?
  assert((inout bs).read_u32()? == 777u32)

  /* Error reply */
  let ser2 = (inout conn).alloc_serial()
  let bad = DbusMessage.method_call("com.tase.TestService", "/com/tase/Test", "com.tase.Test", "ForbiddenOp", ser2)
  conn.send_message(bad)?
  let er = (inout conn).recv_message()?
  assert(er.msg_type == DBUS_TYPE_ERROR && er.reply_serial == ser2 && er.error_name == "org.freedesktop.DBus.Error.AccessDenied")
  var be = DbusReader.new(er.body, er.endian)?
  assert((inout be).read_string()? == "access denied")
  (inout conn).close()
}

fn main() io -> Unit {
  let av = args()
  let path = av[1usize]
  let fd0 = count_open_fds()
  let h0 = heap_live_count()
  match run_client(path) {
    .ok(_) {}
    .err(e) {
      println("DCLIENT_ERR: " + e.message)
      exit(1i32)
    }
  }
  let fd1 = count_open_fds()
  let h1 = heap_live_count()
  if fd0 != fd1 {
    println("DCLIENT_FD_LEAK")
    exit(2i32)
  }
  if h1 != h0 {
    println("DCLIENT_HEAP_LEAK")
    exit(3i32)
  }
  println("DCLIENT_OK")
}
'''
    broker_bin, err1 = compile_sweat(sweat_bin, td, "dbus_broker", broker_src)
    check(broker_bin is not None, "Compile pure zero-libc D-Bus mock broker", err1)
    client_bin, err2 = compile_sweat(sweat_bin, td, "dbus_client", client_src)
    check(client_bin is not None, "Compile pure zero-libc D-Bus client", err2)
    if not broker_bin or not client_bin:
        return

    if os.path.exists(sock_path):
        os.unlink(sock_path)
    p_brk = subprocess.Popen([broker_bin, sock_path], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    for _ in range(50):
        if os.path.exists(sock_path):
            break
        time.sleep(0.02)
    p_cli = run_cmd([client_bin, sock_path], timeout=15)
    brk_out, brk_err = p_brk.communicate(timeout=15)
    check(
        p_brk.returncode == 0 and "BROKER_OK" in brk_out and p_cli.returncode == 0 and "DCLIENT_OK" in p_cli.stdout,
        "Live D-Bus broker<->client SASL EXTERNAL + Hello + RequestName + AddMatch + a{sv} + UNIX_FD + SIGNAL + ERROR (0 heap/FD leaks)",
        f"broker rc={p_brk.returncode} out={brk_out!r} err={brk_err!r} | cli rc={p_cli.returncode} out={p_cli.stdout!r} err={p_cli.stderr!r}",
    )


def test_security_fuzz_and_hello_size(sweat_bin, td):
    print("\n[6/6] Security fuzzing (240+ hostile Wayland & D-Bus inputs) + hello binary size...")
    fuzz_src = r'''
module wl_dbus_fuzz
use std.rt (heap_live_count, exit, to_u8, to_u32)
use std.io (println)
use std.wayland (WlBufReader, wl_decode_header)
use std.dbus (DBUS_LITTLE_ENDIAN, DbusMessage, DbusReader, DbusWriter)

fn push_u32_le(inout b: Bytes, v: U32) -> Unit {
  (inout b).push(to_u8(v & 255u32))
  (inout b).push(to_u8((v >> 8u32) & 255u32))
  (inout b).push(to_u8((v >> 16u32) & 255u32))
  (inout b).push(to_u8((v >> 24u32) & 255u32))
}

fn run_fuzz() io -> Int {
  var rejected: Int = 0

  /* --- 120+ hostile Wayland inputs --- */
  /* 1. Short/truncated headers (0..7 bytes) */
  var l: USize = 0usize
  while l < 8usize {
    var b = Bytes.empty()
    var j: USize = 0usize
    while j < l { (inout b).push(0x41u8); j += 1usize }
    match wl_decode_header(b) { .ok(_) { return -1 } .err(_) { rejected += 1 } }
    l += 1usize
  }

  /* 2. Bad header sizes: 0, 4, 7, 9, 10, 11, 65532 (truncated), 65535 */
  var bad_sz: U32 = 0u32
  while bad_sz < 40u32 {
    if bad_sz < 8u32 || (bad_sz & 3u32) != 0u32 || bad_sz > 8u32 {
      var b = Bytes.empty()
      push_u32_le(inout b, 1u32)
      push_u32_le(inout b, bad_sz << 16u32)
      match wl_decode_header(b) { .ok(_) { return -2 } .err(_) { rejected += 1 } }
    }
    bad_sz += 1u32
  }

  /* 3. Hostile Wayland strings: giant len, missing NUL, interior NUL, invalid UTF-8, overflow */
  var k: Int = 0
  while k < 40 {
    var b = Bytes.empty()
    if k < 10 {
      push_u32_le(inout b, 0xffffffffu32 - to_u32(k))
    } else if k < 20 {
      /* Missing NUL */
      push_u32_le(inout b, 4u32)
      (inout b).push(65u8); (inout b).push(66u8); (inout b).push(67u8); (inout b).push(68u8)
    } else if k < 30 {
      /* Interior NUL */
      push_u32_le(inout b, 4u32)
      (inout b).push(65u8); (inout b).push(0u8); (inout b).push(67u8); (inout b).push(0u8)
    } else {
      /* Invalid UTF-8 (overlong / surrogate / lone continuation) */
      push_u32_le(inout b, 4u32)
      (inout b).push(to_u8(0xc0 + (k - 30))); (inout b).push(0x80u8); (inout b).push(0x80u8); (inout b).push(0u8)
    }
    var r = WlBufReader.from_bytes(b)
    match (inout r).read_string() { .ok(_) { return -3 } .err(_) { rejected += 1 } }
    k += 1
  }

  /* 4. Hostile Wayland arrays + missing FDs (40 cases) */
  k = 0
  while k < 40 {
    var b = Bytes.empty()
    if k < 20 {
      push_u32_le(inout b, 0x7ffffff0u32 + to_u32(k))
      var r = WlBufReader.from_bytes(b)
      match (inout r).read_array() { .ok(_) { return -4 } .err(_) { rejected += 1 } }
    } else {
      var r = WlBufReader.from_bytes(b)
      match (inout r).read_fd() { .ok(_) { return -5 } .err(_) { rejected += 1 } }
    }
    k += 1
  }

  /* --- 120+ hostile D-Bus inputs --- */
  /* 5. Truncated frames 0..15 bytes */
  l = 0usize
  while l < 16usize {
    var b = Bytes.empty()
    var j: USize = 0usize
    while j < l { (inout b).push(108u8); j += 1usize }
    match DbusMessage.decode(b, List.empty()) { .ok(_) { return -10 } .err(_) { rejected += 1 } }
    l += 1usize
  }

  /* 6. Invalid endian, msg_type, version, serial==0, giant body_len/fields_len (50 cases) */
  k = 0
  while k < 50 {
    var b = Bytes.empty()
    var i: Int = 0
    while i < 16 { (inout b).push(0u8); i += 1 }
    b[0usize] = 108u8
    b[1usize] = 1u8
    b[3usize] = 1u8
    b[8usize] = 1u8
    if k < 10 {
      b[0usize] = to_u8(k) /* invalid endian */
    } else if k < 20 {
      b[1usize] = to_u8(5 + (k - 10)) /* invalid msg_type */
    } else if k < 30 {
      b[3usize] = to_u8(2 + (k - 20)) /* invalid version */
    } else if k < 40 {
      b[8usize] = 0u8 /* serial == 0 */
    } else {
      /* Giant body len > 16 MiB */
      b[4usize] = 0xffu8; b[5usize] = 0xffu8; b[6usize] = 0xffu8; b[7usize] = 0x7fu8
    }
    match DbusMessage.decode(b, List.empty()) { .ok(_) { return -11 } .err(_) { rejected += 1 } }
    k += 1
  }

  /* 7. Non-zero alignment padding bytes & invalid booleans (30 cases) */
  k = 0
  while k < 30 {
    var b = Bytes.empty()
    if k < 15 {
      /* 1 byte + 3 non-zero pad bytes + u32 */
      (inout b).push(1u8)
      (inout b).push(to_u8(k + 1))
      (inout b).push(0u8)
      (inout b).push(0u8)
      push_u32_le(inout b, 42u32)
      match DbusReader.new(b, DBUS_LITTLE_ENDIAN) {
        .ok(r0) {
          var r = r0
          let _ = (inout r).read_byte()
          match (inout r).read_u32() { .ok(_) { return -12 } .err(_) { rejected += 1 } }
        }
        .err(_) { return -12 }
      }
    } else {
      /* Invalid boolean value 2..16 */
      push_u32_le(inout b, to_u32(k - 13))
      match DbusReader.new(b, DBUS_LITTLE_ENDIAN) {
        .ok(r0) {
          var r = r0
          match (inout r).read_bool() { .ok(_) { return -13 } .err(_) { rejected += 1 } }
        }
        .err(_) { return -13 }
      }
    }
    k += 1
  }

  /* 8. Deep variant nesting > 32 (depth 33..42 -> 10 cases) */
  k = 0
  while k < 10 {
    let depth = 33 + k
    var w = DbusWriter.new()
    var d: Int = 0
    while d < depth {
      (inout w).write_byte(1u8)
      (inout w).write_byte(118u8) /* 'v' */
      (inout w).write_byte(0u8)
      d += 1
    }
    (inout w).write_byte(1u8)
    (inout w).write_byte(121u8) /* 'y' */
    (inout w).write_byte(0u8)
    (inout w).write_byte(7u8)
    var m = DbusMessage.signal("/a", "a.b", "C", 1u32)
    m.signature = "v"
    m.body = w.data
    match m.encode() {
      .ok(wire) {
        match DbusMessage.decode(wire, List.empty()) {
          .ok(_) { return -14 }
          .err(_) { rejected += 1 }
        }
      }
      .err(_) { rejected += 1 }
    }
    k += 1
  }

  /* 9. Missing UNIX_FDs & out-of-bounds 'h' index & invalid UTF-8 / object_path / signature (20 cases) */
  k = 0
  while k < 20 {
    var m = DbusMessage.signal("/a", "a.b", "C", 2u32)
    var w = DbusWriter.new()
    if k < 10 {
      (inout w).write_unix_fd(to_u32(k))
      m.signature = "h"
      m.unix_fds_count = 1u32
      m.body = w.data
      match m.encode() {
        .ok(wire) {
          /* Pass 0 fds -> must fail! */
          match DbusMessage.decode(wire, List.empty()) {
            .ok(_) { return -15 }
            .err(_) { rejected += 1 }
          }
        }
        .err(_) { rejected += 1 }
      }
    } else {
      /* Corrupt string with invalid UTF-8 0xff */
      push_u32_le(inout w.data, 2u32)
      (inout w.data).push(0xffu8)
      (inout w.data).push(to_u8(k))
      (inout w.data).push(0u8)
      m.signature = "s"
      m.body = w.data
      match m.encode() {
        .ok(wire) {
          match DbusMessage.decode(wire, List.empty()) {
            .ok(_) { return -16 }
            .err(_) { rejected += 1 }
          }
        }
        .err(_) { rejected += 1 }
      }
    }
    k += 1
  }

  rejected
}

fn main() io -> Unit {
  let h0 = heap_live_count()
  let n = run_fuzz()
  let h1 = heap_live_count()
  if n < 220 {
    println("FUZZ_FAILED")
    exit(1i32)
  }
  if h1 != h0 {
    println("FUZZ_HEAP_LEAK")
    exit(2i32)
  }
  println("FUZZ_OK")
}
'''
    ok, out, err = compile_and_run(sweat_bin, td, "wl_dbus_fuzz", fuzz_src)
    check(ok and "FUZZ_OK" in out, "240+ hostile Wayland & D-Bus wire fuzz inputs rejected cleanly (0 panics, 0 heap leaks)", err or out)

    # Adversarial regression probes for D-Bus SASL hardening, pipelined FDs, duplicate/missing headers, and empty struct ()
    adv_src = r'''
module dbus_adv_reg
use std.rt (heap_live_count, exit, syscall, heap_alloc, heap_free, store_u8, to_i32)
use std.io (println)
use std.unix (UnixStream)
use std.dbus (
  DBUS_LITTLE_ENDIAN, DbusConnection, DbusMessage, DbusWriter, DbusReader,
  dbus_hex_encode_uid
)
use std.os (getuid)
@cfg(all(target_arch = "aarch64", not(target_os = "macos")))
const SYS_MEMFD_CREATE: Int = 279
@cfg(not(all(target_arch = "aarch64", not(target_os = "macos"))))
const SYS_MEMFD_CREATE: Int = 319

fn run_adv() io fails IoError -> Unit {
  /* 1. Empty struct () rejected directly in validate_signature_body */
  var r_empty = DbusReader.new(Bytes.empty(), DBUS_LITTLE_ENDIAN)?
  match (inout r_empty).validate_signature_body("()", 0u32) {
    .ok(_) { assert(false) }
    .err(_) {}
  }

  /* 2. Missing required header fields rejected */
  let bad_call = DbusMessage.method_call("a.b", "/a", "a.b", "", 1u32)
  let bad_call_w = bad_call.encode()?
  match DbusMessage.decode(bad_call_w, List.empty()) {
    .ok(_) { assert(false) }
    .err(_) {}
  }
  let bad_sig = DbusMessage.signal("/a", "", "M", 2u32)
  let bad_sig_w = bad_sig.encode()?
  match DbusMessage.decode(bad_sig_w, List.empty()) {
    .ok(_) { assert(false) }
    .err(_) {}
  }

  /* 3. SASL bare LF rejection */
  let (s1, c1) = UnixStream.pair()?
  var raw1 = Bytes.empty()
  (inout raw1).push(0u8)
  c1.write_all(raw1)?
  c1.write_string("AUTH EXTERNAL " + dbus_hex_encode_uid(getuid()) + "\nBEGIN\n")?
  match DbusConnection.server_handshake(s1, "0123456789abcdef0123456789abcdef") {
    .ok(_) { assert(false) }
    .err(_) {}
  }

  /* 4. SASL re-auth downgrade rejection: valid AUTH -> invalid AUTH -> BEGIN must FAIL */
  let (s2, c2) = UnixStream.pair()?
  c2.write_all(raw1)?
  c2.write_string("AUTH EXTERNAL " + dbus_hex_encode_uid(getuid()) + "\r\nAUTH EXTERNAL deadbeef\r\nBEGIN\r\n")?
  match DbusConnection.server_handshake(s2, "0123456789abcdef0123456789abcdef") {
    .ok(_) { assert(false) }
    .err(_) {}
  }

  /* 5. Pipelined D-Bus messages: Msg1 (0 FDs) + Msg2 (1 FD) sent back-to-back before recv */
  let (s3, c3) = UnixStream.pair()?
  var sc = DbusConnection(
    stream: s3, guid: "0123456789abcdef0123456789abcdef", unique_name: "",
    unix_fd_supported: true, next_serial: 1u32,
    recv_buf: Bytes.empty(), recv_pos: 0usize, recv_fds: List.empty(), recv_fd_pos: 0usize
  )
  let cc = DbusConnection(
    stream: c3, guid: "0123456789abcdef0123456789abcdef", unique_name: "",
    unix_fd_supported: true, next_serial: 1u32,
    recv_buf: Bytes.empty(), recv_pos: 0usize, recv_fds: List.empty(), recv_fd_pos: 0usize
  )
  let m1 = DbusMessage.signal("/a", "a.b", "First", 1u32)
  cc.send_message(m1)?

  let nb = unsafe { heap_alloc(4usize) }
  unsafe { store_u8(nb, 0usize, 112u8); store_u8(nb, 1usize, 0u8) }
  let mfd = unsafe { syscall(SYS_MEMFD_CREATE, nb, 1) }
  unsafe { heap_free(nb) }
  assert(mfd >= 0)
  var m2 = DbusMessage.signal("/a", "a.b", "Second", 2u32)
  var w2 = DbusWriter.new()
  (inout w2).write_unix_fd(0u32)
  m2.signature = "h"
  m2.body = w2.data
  (inout m2.fds).push(to_i32(mfd))
  m2.unix_fds_count = 1u32
  cc.send_message(m2)?

  let r1 = (inout sc).recv_message()?
  assert(r1.member == "First" && r1.fds.len() == 0usize)
  let r2 = (inout sc).recv_message()?
  assert(r2.member == "Second" && r2.fds.len() == 1usize)
}

fn main() io -> Unit {
  let h0 = heap_live_count()
  match run_adv() {
    .ok(_) {}
    .err(e) {
      println("ADV_ERR: " + e.message)
      exit(1i32)
    }
  }
  if heap_live_count() != h0 {
    println("ADV_HEAP_LEAK")
    exit(2i32)
  }
  println("DBUS_ADV_OK")
}
'''
    ok_adv, out_adv, err_adv = compile_and_run(sweat_bin, td, "dbus_adv_reg", adv_src)
    check(ok_adv and "DBUS_ADV_OK" in out_adv, "D-Bus SASL hardening, pipelined FDs, required headers, and empty struct () regressions (0 leaks)", err_adv or out_adv)

    # Check examples/hello --strip binary sizes for x86-64 (840 B) and AArch64 (792 B)
    hello_x64 = os.path.join(td, "hello_x64")
    r1 = run_cmd([sweat_bin, "build", "examples/hello", "--strip", "-o", hello_x64, "--human"])
    if r1.returncode == 0:
        sz_x64 = os.path.getsize(hello_x64)
        ok_pie, pie_err = assert_zero_libc_pie(hello_x64)
        check(sz_x64 == 840 and ok_pie, f"examples/hello --strip x86-64 == 840 B (got {sz_x64} B, 0 PT_INTERP/0 RWX/NX)", pie_err)
    else:
        check(False, "Build examples/hello --strip x86-64", r1.stdout + r1.stderr)

    hello_a64 = os.path.join(td, "hello_a64")
    r2 = run_cmd([sweat_bin, "build", "examples/hello", "--strip", "--target", "aarch64-linux", "-o", hello_a64, "--human"])
    if r2.returncode == 0:
        sz_a64 = os.path.getsize(hello_a64)
        ok_pie2, pie_err2 = assert_zero_libc_pie(hello_a64)
        check(sz_a64 == 792 and ok_pie2, f"examples/hello --strip AArch64 == 792 B (got {sz_a64} B, 0 PT_INTERP/0 RWX/NX)", pie_err2)
    else:
        check(False, "Build examples/hello --strip AArch64", r2.stdout + r2.stderr)


def test_wayland_hidpi_blit_and_security(sweat_bin, td):
    print("\n[7/7] Wayland HiDPI scale, CSD toplevel ops, blit_rgba speed/security/0-leak...")
    src = r'''
module wl_hidpi_blit
use std.wayland (
  WL_SHM_FORMAT_ARGB8888, WL_SURFACE_SET_BUFFER_SCALE, WL_SURFACE_DAMAGE_BUFFER,
  WL_SHM_POOL_DESTROY, WL_BUFFER_DESTROY, XDG_TOPLEVEL_SET_APP_ID, XDG_TOPLEVEL_MOVE,
  XDG_TOPLEVEL_RESIZE, XDG_TOPLEVEL_SET_MAXIMIZED, XDG_TOPLEVEL_UNSET_MAXIMIZED,
  XDG_TOPLEVEL_SET_FULLSCREEN, XDG_TOPLEVEL_UNSET_FULLSCREEN,
  XDG_TOPLEVEL_SET_MINIMIZED, WlShmBuffer, WlConnection, WlBufReader
)
use std.unix (UnixStream)
use std.rt (heap_live_count, exit, to_u8, to_u32, to_usize)
use std.time (monotonic_ns)
use std.io (println)
''' + FD_HELPER + r'''
fn run_tests() io fails IoError -> Unit {
  /* 1. WlShmBuffer.blit_rgba packed & padded conversion + bounds/security */
  var shm = WlShmBuffer.create(4u32, 3u32, WL_SHM_FORMAT_ARGB8888)?
  var rgba = Bytes.empty()
  var i: USize = 0usize
  while i < 12usize {
    (inout rgba).push(0x11u8)
    (inout rgba).push(0x22u8)
    (inout rgba).push(0x33u8)
    (inout rgba).push(0xffu8)
    i += 1usize
  }
  shm.blit_rgba(rgba, 4u32, 3u32)?
  let px0 = shm.get_pixel(0u32, 0u32)?
  let px_last = shm.get_pixel(3u32, 2u32)?
  if px0 != 0xff112233u32 || px_last != 0xff112233u32 {
    fail IoError(code: 1, message: "packed blit_rgba mismatch")
  }

  /* Padded stride (24 bytes per row, 4px wide) backed by 6x2=48 byte shm */
  var backing = WlShmBuffer.create(6u32, 2u32, WL_SHM_FORMAT_ARGB8888)?
  let pad_fd = unsafe { std.rt.syscall(SYS_DUP, backing.as_raw_fd()) }
  if pad_fd < 0 {
    fail IoError(code: 1, message: "dup failed")
  }
  var padded = WlShmBuffer.from_fd(std.rt.to_i32(pad_fd), 4u32, 2u32, 24u32, WL_SHM_FORMAT_ARGB8888, true)?
  var rgba2 = Bytes.empty()
  var j: USize = 0usize
  while j < 8usize {
    (inout rgba2).push(0xaau8)
    (inout rgba2).push(0xbbu8)
    (inout rgba2).push(0xccu8)
    (inout rgba2).push(0x80u8)
    j += 1usize
  }
  padded.blit_rgba(rgba2, 4u32, 2u32)?
  if padded.get_pixel(3u32, 1u32)? != 0x80aabbccu32 {
    fail IoError(code: 1, message: "padded blit_rgba mismatch")
  }
  (inout padded).close()
  (inout backing).close()

  /* Security / adversarial rejections */
  match shm.blit_rgba(rgba, 5u32, 3u32) {
    .ok(_) { fail IoError(code: 1, message: "oversize width allowed") }
    .err(_) {}
  }
  match shm.blit_rgba(rgba, 4u32, 4u32) {
    .ok(_) { fail IoError(code: 1, message: "oversize height allowed") }
    .err(_) {}
  }
  var short_rgba = Bytes.empty()
  (inout short_rgba).push(1u8)
  match shm.blit_rgba(short_rgba, 4u32, 3u32) {
    .ok(_) { fail IoError(code: 1, message: "truncated rgba allowed") }
    .err(_) {}
  }
  match shm.blit_rgba(short_rgba, 0xffffffffu32, 0xffffffffu32) {
    .ok(_) { fail IoError(code: 1, message: "overflow dims allowed") }
    .err(_) {}
  }
  shm.blit_rgba(short_rgba, 0u32, 0u32)?

  /* 37px rows cover the AVX2 (16px), SSE2 (4px) and scalar swap_rb tails. */
  var wide = WlShmBuffer.create(37u32, 5u32, WL_SHM_FORMAT_ARGB8888)?
  var wrgba = Bytes.empty()
  var k: USize = 0usize
  while k < 37usize * 5usize * 4usize {
    (inout wrgba).push(to_u8((k * 37usize + k / 7usize) & 255usize))
    k += 1usize
  }
  wide.blit_rgba(wrgba, 37u32, 5u32)?
  var wy = 0u32
  while wy < 5u32 {
    var wx = 0u32
    while wx < 37u32 {
      let o = (to_usize(wy) * 37usize + to_usize(wx)) * 4usize
      let want = (to_u32(wrgba[o + 3usize]) << 24u32) | (to_u32(wrgba[o]) << 16u32) | (to_u32(wrgba[o + 1usize]) << 8u32) | to_u32(wrgba[o + 2usize])
      if wide.get_pixel(wx, wy)? != want {
        fail IoError(code: 1, message: "wide blit_rgba mismatch")
      }
      wx += 1u32
    }
    wy += 1u32
  }

  /* blit_rgba_rect uploads only the clipped region and leaves the rest. */
  wide.fill_rect(0u32, 0u32, 37u32, 5u32, 0u32)?
  wide.blit_rgba_rect(wrgba, 37u32, 5u32, 30u32, 1u32, 100u32, 2u32)?
  wide.blit_rgba_rect(wrgba, 37u32, 5u32, 99u32, 0u32, 1u32, 1u32)?
  wy = 0u32
  while wy < 5u32 {
    var wx = 0u32
    while wx < 37u32 {
      let o = (to_usize(wy) * 37usize + to_usize(wx)) * 4usize
      var want = 0u32
      if wx >= 30u32 && wy >= 1u32 && wy < 3u32 {
        want = (to_u32(wrgba[o + 3usize]) << 24u32) | (to_u32(wrgba[o]) << 16u32) | (to_u32(wrgba[o + 1usize]) << 8u32) | to_u32(wrgba[o + 2usize])
      }
      if wide.get_pixel(wx, wy)? != want {
        fail IoError(code: 1, message: "blit_rgba_rect region mismatch")
      }
      wx += 1u32
    }
    wy += 1u32
  }
  match wide.blit_rgba_rect(short_rgba, 37u32, 5u32, 0u32, 0u32, 1u32, 1u32) {
    .ok(_) { fail IoError(code: 1, message: "truncated rgba allowed in blit_rgba_rect") }
    .err(_) {}
  }
  (inout wide).close()

  /* Read-only mapping must reject blit_rgba */
  let ro_fd = unsafe { std.rt.syscall(SYS_DUP, shm.as_raw_fd()) }
  if ro_fd >= 0 {
    var ro = WlShmBuffer.from_fd(std.rt.to_i32(ro_fd), 4u32, 3u32, 16u32, WL_SHM_FORMAT_ARGB8888, false)?
    match ro.blit_rgba(rgba, 4u32, 3u32) {
      .ok(_) { fail IoError(code: 1, message: "read-only blit_rgba allowed") }
      .err(_) {}
    }
    (inout ro).close()
  }

  /* Post-close must reject blit_rgba */
  (inout shm).close()
  match shm.blit_rgba(rgba, 4u32, 3u32) {
    .ok(_) { fail IoError(code: 1, message: "post-close blit_rgba allowed") }
    .err(_) {}
  }

  /* 2. HiDPI 1440x960 blit_rgba speed & zero-alloc benchmark (5 frames) */
  var big = WlShmBuffer.create(1440u32, 960u32, WL_SHM_FORMAT_ARGB8888)?
  let nbytes: USize = 1440usize * 960usize * 4usize
  var frame = Bytes.empty()
  var k: USize = 0usize
  while k < nbytes {
    (inout frame).push(0x18u8)
    (inout frame).push(0x18u8)
    (inout frame).push(0x1bu8)
    (inout frame).push(0xffu8)
    k += 4usize
  }
  let h_before_blit = heap_live_count()
  let t0 = monotonic_ns()
  var rep: Int = 0
  while rep < 5 {
    big.blit_rgba(frame, 1440u32, 960u32)?
    rep += 1
  }
  let t1 = monotonic_ns()
  let h_after_blit = heap_live_count()
  if h_after_blit != h_before_blit {
    fail IoError(code: 1, message: "blit_rgba allocated heap memory")
  }
  let elapsed_ms = (t1 - t0) / 1000000u64
  if elapsed_ms > 2000u64 {
    fail IoError(code: 1, message: "blit_rgba too slow")
  }
  if big.get_pixel(1439u32, 959u32)? != 0xff18181bu32 {
    fail IoError(code: 1, message: "big blit_rgba corner mismatch")
  }
  (inout big).close()
  println("BLIT_1440x960_5X_MS=" + String.from_u64(elapsed_ms))

  /* 3. Wire-protocol verification for buffer_scale, damage_buffer, CSD toplevel & destroy requests */
  let (sa, sb) = UnixStream.pair()?
  var cli = WlConnection.from_stream(sa, false)
  var srv = WlConnection.from_stream(sb, true)

  /* Reject invalid scales */
  match cli.wl_surface_set_buffer_scale(10u32, 0i32) {
    .ok(_) { fail IoError(code: 1, message: "scale=0 allowed") }
    .err(_) {}
  }
  match cli.wl_surface_set_buffer_scale(10u32, -2i32) {
    .ok(_) { fail IoError(code: 1, message: "scale=-2 allowed") }
    .err(_) {}
  }
  match cli.wl_surface_set_buffer_scale(10u32, 17i32) {
    .ok(_) { fail IoError(code: 1, message: "scale=17 allowed") }
    .err(_) {}
  }

  cli.wl_surface_set_buffer_scale(10u32, 2i32)?
  cli.wl_surface_damage_buffer(10u32, 0i32, 0i32, 1440i32, 960i32)?
  cli.xdg_toplevel_set_app_id(20u32, "app.monitor")?
  cli.xdg_toplevel_move(20u32, 30u32, 99u32)?
  cli.xdg_toplevel_resize(20u32, 30u32, 100u32, 10u32)?
  cli.xdg_toplevel_set_maximized(20u32)?
  cli.xdg_toplevel_unset_maximized(20u32)?
  cli.xdg_toplevel_set_minimized(20u32)?
  cli.wl_buffer_destroy(40u32)?
  cli.wl_shm_pool_destroy(41u32)?

  let m1 = (inout srv).recv_message()?
  var r1 = WlBufReader.from_bytes(m1.payload)
  if m1.header.object_id != 10u32 || m1.header.opcode != WL_SURFACE_SET_BUFFER_SCALE || (inout r1).read_i32()? != 2i32 {
    fail IoError(code: 1, message: "bad buffer_scale wire")
  }
  let m2 = (inout srv).recv_message()?
  if m2.header.opcode != WL_SURFACE_DAMAGE_BUFFER { fail IoError(code: 1, message: "bad damage_buffer") }
  let m3 = (inout srv).recv_message()?
  var r3 = WlBufReader.from_bytes(m3.payload)
  if m3.header.opcode != XDG_TOPLEVEL_SET_APP_ID || (inout r3).read_string()? != "app.monitor" {
    fail IoError(code: 1, message: "bad set_app_id")
  }
  let m4 = (inout srv).recv_message()?
  if m4.header.opcode != XDG_TOPLEVEL_MOVE { fail IoError(code: 1, message: "bad move") }
  let m5 = (inout srv).recv_message()?
  if m5.header.opcode != XDG_TOPLEVEL_RESIZE { fail IoError(code: 1, message: "bad resize") }
  let m6 = (inout srv).recv_message()?
  if m6.header.opcode != XDG_TOPLEVEL_SET_MAXIMIZED { fail IoError(code: 1, message: "bad set_max") }
  let m7 = (inout srv).recv_message()?
  if m7.header.opcode != XDG_TOPLEVEL_UNSET_MAXIMIZED { fail IoError(code: 1, message: "bad unset_max") }
  let m8 = (inout srv).recv_message()?
  if m8.header.opcode != XDG_TOPLEVEL_SET_MINIMIZED { fail IoError(code: 1, message: "bad set_min") }
  let m9 = (inout srv).recv_message()?
  if m9.header.opcode != WL_BUFFER_DESTROY { fail IoError(code: 1, message: "bad buffer_destroy") }
  let m10 = (inout srv).recv_message()?
  if m10.header.opcode != WL_SHM_POOL_DESTROY { fail IoError(code: 1, message: "bad pool_destroy") }

  // A null target must not enqueue anything. A null output is valid.
  assert cli.xdg_toplevel_set_fullscreen(0u32, 0u32).is_err()
  assert cli.xdg_toplevel_unset_fullscreen(0u32).is_err()
  for i in 0u32..2u32 {
    let output = i * 42u32
    cli.xdg_toplevel_set_fullscreen(20u32, output)?
    let enter = (inout srv).recv_message()?
    assert enter.header.object_id == 20u32 && enter.header.opcode == XDG_TOPLEVEL_SET_FULLSCREEN
    assert enter.header.size == 12u16 && enter.fds.is_empty()
    var payload = WlBufReader.from_bytes(enter.payload)
    let requested = (inout payload).read_u32()?
    assert requested == output
    cli.xdg_toplevel_unset_fullscreen(20u32)?
    let leave = (inout srv).recv_message()?
    assert leave.header.object_id == 20u32 && leave.header.opcode == XDG_TOPLEVEL_UNSET_FULLSCREEN
    assert leave.header.size == 8u16 && leave.payload.is_empty() && leave.fds.is_empty()
  }

  (inout cli).close()
  (inout srv).close()
}

fn main() io -> Unit {
  let fd0 = count_open_fds()
  let h0 = heap_live_count()
  match run_tests() {
    .ok(_) {}
    .err(e) {
      println("HIDPI_ERR: " + e.message)
      exit(1i32)
    }
  }
  let fd1 = count_open_fds()
  let h1 = heap_live_count()
  if fd0 != fd1 {
    println("HIDPI_FD_LEAK")
    exit(2i32)
  }
  if h1 != h0 {
    println("HIDPI_HEAP_LEAK")
    exit(3i32)
  }
  println("HIDPI_BLIT_OK")
}
'''
    ok, out, err = compile_and_run(sweat_bin, td, "wl_hidpi_blit", src)
    check(ok and "HIDPI_BLIT_OK" in out, f"Wayland HiDPI scale, CSD ops, blit_rgba 1440x960 speed/security/0-leak ({out.strip()})", err or out)


def test_wayland_clipboard_frame_and_keymap(sweat_bin, td):
    print("\n=== 8. Wayland Clipboard (SCM_RIGHTS pipe2), Frame/Cursor/MinMax & Evdev Keymap ===")
    src = r'''module wl_clip_keymap
use std.wayland (
  WlConnection, WlBufReader, wl_pipe_cloexec, evdev_keycode_to_utf8,
  WL_SURFACE_FRAME, XDG_TOPLEVEL_SET_MIN_SIZE, XDG_TOPLEVEL_SET_MAX_SIZE,
  WL_POINTER_SET_CURSOR, WL_DATA_DEVICE_MANAGER_CREATE_DATA_SOURCE,
  WL_DATA_DEVICE_MANAGER_GET_DATA_DEVICE, WL_DATA_SOURCE_OFFER,
  WL_DATA_DEVICE_SET_SELECTION, WL_DATA_OFFER_ACCEPT, WL_DATA_OFFER_RECEIVE,
  WL_DATA_OFFER_FINISH, WL_DATA_SOURCE_SET_ACTIONS, WL_DATA_OFFER_SET_ACTIONS,
  WL_DATA_DEVICE_MANAGER_DND_ACTION_COPY, WL_DATA_DEVICE_MANAGER_DND_ACTION_MOVE,
  WL_DATA_DEVICE_MANAGER_DND_ACTION_ASK, WL_DATA_DEVICE_MANAGER_DND_ACTION_NONE
)
use std.unix (UnixStream)
use std.io (println)
use std.rt (syscall, heap_alloc, heap_free, heap_live_count, load_u8, store_u8, str_from_parts, to_usize)
@cfg(all(target_arch = "aarch64", not(target_os = "macos")))
const SYS_CLOSE: Int = 57
@cfg(not(all(target_arch = "aarch64", not(target_os = "macos"))))
const SYS_CLOSE: Int = 3
@cfg(all(target_arch = "aarch64", not(target_os = "macos")))
const SYS_WRITE: Int = 64
@cfg(not(all(target_arch = "aarch64", not(target_os = "macos"))))
const SYS_WRITE: Int = 1
@cfg(all(target_arch = "aarch64", not(target_os = "macos")))
const SYS_READ: Int = 63
@cfg(not(all(target_arch = "aarch64", not(target_os = "macos"))))
const SYS_READ: Int = 0

fn run_clip() io fails IoError -> Unit {
  // 1. Evdev US QWERTY keymap checks
  assert evdev_keycode_to_utf8(30u32, false, false, false) == "a"
  assert evdev_keycode_to_utf8(30u32, true, false, false) == "A"
  assert evdev_keycode_to_utf8(30u32, false, true, false) == "A"
  assert evdev_keycode_to_utf8(30u32, true, true, false) == "a"
  assert evdev_keycode_to_utf8(2u32, false, false, false) == "1"
  assert evdev_keycode_to_utf8(2u32, true, false, false) == "!"
  assert evdev_keycode_to_utf8(57u32, false, false, false) == " "
  assert evdev_keycode_to_utf8(28u32, false, false, false) == "\n"
  assert evdev_keycode_to_utf8(15u32, false, false, false) == "\t"
  assert evdev_keycode_to_utf8(46u32, false, false, true).len() == 1usize
  assert evdev_keycode_to_utf8(999u32, false, false, false) == ""

  // 2. Live socketpair Wayland wire roundtrip for frame, min/max size, cursor, and clipboard SCM_RIGHTS pipe2
  let (s0, s1) = UnixStream.pair()?
  var cli = WlConnection.from_stream(s0, false)
  var srv = WlConnection.from_stream(s1, true)

  cli.wl_surface_frame(10u32, 11u32)?
  cli.xdg_toplevel_set_min_size(12u32, 320i32, 240i32)?
  cli.xdg_toplevel_set_max_size(12u32, 1920i32, 1080i32)?
  cli.wl_pointer_set_cursor(13u32, 77u32, 14u32, 4i32, 6i32)?
  cli.wl_data_device_manager_create_data_source(20u32, 21u32)?
  cli.wl_data_device_manager_get_data_device(20u32, 22u32, 5u32)?
  cli.wl_data_source_offer(21u32, "text/plain;charset=utf-8")?
  cli.wl_data_device_set_selection(22u32, 21u32, 78u32)?
  cli.wl_data_offer_accept(30u32, 79u32, "text/plain;charset=utf-8")?

  let (rfd, wfd) = wl_pipe_cloexec()?
  cli.wl_data_offer_receive(30u32, "text/plain;charset=utf-8", wfd)?
  let _ = unsafe { syscall(SYS_CLOSE, wfd) }
  cli.wl_data_offer_finish(30u32)?

  let m1 = (inout srv).recv_message()?
  assert m1.header.object_id == 10u32 && m1.header.opcode == WL_SURFACE_FRAME
  let m2 = (inout srv).recv_message()?
  assert m2.header.opcode == XDG_TOPLEVEL_SET_MIN_SIZE
  var r2 = WlBufReader.from_bytes(m2.payload)
  assert (inout r2).read_i32()? == 320i32 && (inout r2).read_i32()? == 240i32
  let m3 = (inout srv).recv_message()?
  assert m3.header.opcode == XDG_TOPLEVEL_SET_MAX_SIZE
  let m4 = (inout srv).recv_message()?
  assert m4.header.opcode == WL_POINTER_SET_CURSOR
  let m5 = (inout srv).recv_message()?
  assert m5.header.opcode == WL_DATA_DEVICE_MANAGER_CREATE_DATA_SOURCE
  let m6 = (inout srv).recv_message()?
  assert m6.header.opcode == WL_DATA_DEVICE_MANAGER_GET_DATA_DEVICE
  let m7 = (inout srv).recv_message()?
  assert m7.header.opcode == WL_DATA_SOURCE_OFFER
  var r7 = WlBufReader.from_bytes(m7.payload)
  assert (inout r7).read_string()? == "text/plain;charset=utf-8"
  let m8 = (inout srv).recv_message()?
  assert m8.header.opcode == WL_DATA_DEVICE_SET_SELECTION
  let m9 = (inout srv).recv_message()?
  assert m9.header.opcode == WL_DATA_OFFER_ACCEPT
  let m10 = (inout srv).recv_message()?
  assert m10.header.opcode == WL_DATA_OFFER_RECEIVE
  let peer_wfd = (inout srv).take_fd()?
  // Server writes clipboard payload into received SCM_RIGHTS pipe write-end, client reads from rfd!
  let wbuf = unsafe { heap_alloc(5usize) }
  unsafe {
    store_u8(wbuf, 0usize, 83u8)
    store_u8(wbuf, 1usize, 87u8)
    store_u8(wbuf, 2usize, 69u8)
    store_u8(wbuf, 3usize, 65u8)
    store_u8(wbuf, 4usize, 84u8)
  }
  let wn = unsafe { syscall(SYS_WRITE, peer_wfd, wbuf, 5usize) }
  unsafe { heap_free(wbuf) }
  let _ = unsafe { syscall(SYS_CLOSE, peer_wfd) }
  assert wn == 5
  let rbuf = unsafe { heap_alloc(6usize) }
  let rn = unsafe { syscall(SYS_READ, rfd, rbuf, 5usize) }
  let _ = unsafe { syscall(SYS_CLOSE, rfd) }
  assert rn == 5
  unsafe { store_u8(rbuf, 5usize, 0u8) }
  let clip_txt = unsafe { str_from_parts(rbuf, to_usize(rn)) }
  assert clip_txt == "SWEAT"
  let m11 = (inout srv).recv_message()?
  assert m11.header.opcode == WL_DATA_OFFER_FINISH

  // Bad arguments must not write any bytes before the valid frames.
  assert cli.wl_data_source_set_actions(0u32, 1u32).is_err()
  assert cli.wl_data_source_set_actions(31u32, 8u32).is_err()
  assert cli.wl_data_offer_set_actions(0u32, 1u32, 1u32).is_err()
  assert cli.wl_data_offer_set_actions(32u32, 0x80000001u32, 1u32).is_err()
  assert cli.wl_data_offer_set_actions(32u32, 1u32, 2u32).is_err()
  match cli.wl_data_offer_set_actions(32u32, 7u32, 3u32) {
    .ok(_) { assert false }
    .err(e) { assert e.code == 22 }
  }
  let copy = WL_DATA_DEVICE_MANAGER_DND_ACTION_COPY
  let both = copy | WL_DATA_DEVICE_MANAGER_DND_ACTION_MOVE
  let ask = WL_DATA_DEVICE_MANAGER_DND_ACTION_ASK
  let none = WL_DATA_DEVICE_MANAGER_DND_ACTION_NONE
  cli.wl_data_source_set_actions(31u32, both | ask)?
  cli.wl_data_offer_set_actions(32u32, both, copy)?
  cli.wl_data_offer_set_actions(32u32, ask, ask)?
  cli.wl_data_offer_set_actions(32u32, none, none)?
  let src = (inout srv).recv_message()?
  assert src.header.object_id == 31u32 && src.header.opcode == WL_DATA_SOURCE_SET_ACTIONS
  assert src.header.opcode == 2u16 && src.payload.len() == 4usize
  var rs = WlBufReader.from_bytes(src.payload)
  assert (inout rs).read_u32()? == 7u32
  let dst = (inout srv).recv_message()?
  assert dst.header.object_id == 32u32 && dst.header.opcode == WL_DATA_OFFER_SET_ACTIONS
  assert dst.header.opcode == 4u16 && dst.payload.len() == 8usize
  var rd = WlBufReader.from_bytes(dst.payload)
  assert (inout rd).read_u32()? == 3u32 && (inout rd).read_u32()? == 1u32
  let query = (inout srv).recv_message()?
  var rq = WlBufReader.from_bytes(query.payload)
  assert (inout rq).read_u32()? == 4u32 && (inout rq).read_u32()? == 4u32
  let clear = (inout srv).recv_message()?
  var rc = WlBufReader.from_bytes(clear.payload)
  assert (inout rc).read_u32()? == 0u32 && (inout rc).read_u32()? == 0u32
  (inout cli).close()
  (inout srv).close()
}

fn main() io {
  let h0 = unsafe { heap_live_count() }
  match run_clip() {
    .ok(_) {}
    .err(e) {
      println("ERR:" + e.message)
      assert false
    }
  }
  let h1 = unsafe { heap_live_count() }
  assert h1 == h0
  println("WL_CLIP_KEYMAP_OK")
}
'''
    ok, out, err = compile_and_run(sweat_bin, td, "wl_clip_keymap", src)
    check(ok and "WL_CLIP_KEYMAP_OK" in out, "Wayland v3 drag actions + clipboard SCM_RIGHTS pipe2 + frame/min-max/cursor + evdev keymap (0 leaks)", err or out)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", default="./build/sweat-stage2")
    args = ap.parse_args()
    sweat_bin = os.path.abspath(args.compiler)
    if not os.path.exists(sweat_bin):
        print(f"ERROR: compiler not found at {sweat_bin}", file=sys.stderr)
        sys.exit(2)

    with tempfile.TemporaryDirectory(prefix="sweat_t3_wl_dbus_") as td:
        test_wayland_wire_and_shm(sweat_bin, td)
        test_wayland_live_compositor_client(sweat_bin, td)
        test_wl_scan(sweat_bin, td)
        test_dbus_wire_le_be(sweat_bin, td)
        test_dbus_live_broker_client(sweat_bin, td)
        test_security_fuzz_and_hello_size(sweat_bin, td)
        test_wayland_hidpi_blit_and_security(sweat_bin, td)
        test_wayland_clipboard_frame_and_keymap(sweat_bin, td)

    print(f"\n=== T3 Wayland + D-Bus Summary: {PASS} passed, {FAIL} failed ===")
    sys.exit(0 if FAIL == 0 else 1)


if __name__ == "__main__":
    main()
