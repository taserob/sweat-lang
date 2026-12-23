#!/usr/bin/env python3
"""GAP-23/GAP-27 binary network & realtime-clock tests (integrated stdlib).

Live program: read-only clock (TimeSpec limits, gettime/query cross-checked
vs kernel adjtimex) and UDP/TCP binary IPv4+IPv6 loopback: empty/short/
exact/truncated datagrams, checked (off,len) ranges, COW, zero-length ops,
EOF/EAGAIN, close/rebind, fd cleanup, strict build, QEMU AArch64.

Clock mutations are NEVER called from a live binary. They are validated
only in a synthetic program: integrated std.time extracted from
compiler/src/stdlib_src.swt with syscall() replaced by a typed stub that
asserts exact timespec/timex encodings, fills readback (STA_NANO) and
returns 0/-EPERM per scenario. Invalid args must fail EINVAL pre-stub.
No strace, privilege or host-clock access on any mutation path.
Run: python3 tests/test_binary_network_time.py --compiler /abs/path/sweat
"""
import argparse
import ctypes
import re
import shutil
import struct
import subprocess
import tempfile
import time
from pathlib import Path

from sweat_cases import Cases

ROOT = Path(__file__).resolve().parents[1]
QEMU = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")
OBJDUMP = shutil.which("llvm-objdump") or shutil.which("objdump")
PASS_N = 0

def ok(label):
    global PASS_N
    PASS_N += 1
    print(f"  [PASS] {label}")

def run(cmd, timeout=120):
    return subprocess.run([str(c) for c in cmd], capture_output=True, text=True, timeout=timeout)

def build(compiler, src, out, target, forbid_unsafe=True):
    flags = [compiler, "build", src, "-o", out, "--human", "--target", target, "--no-cache"]
    if forbid_unsafe:
        flags += ["--forbid-unsafe", "--deny-unused-must-use"]
    p = run(flags, timeout=600)
    assert p.returncode == 0, f"build failed: {src}\n{p.stdout}\n{p.stderr}"

def run_ok(exe, qemu=False):
    cmd = ([QEMU] if qemu else []) + [str(exe)]
    p = run(cmd, timeout=60)
    assert p.returncode == 0, f"{cmd} rc={p.returncode}\n{p.stdout}\n{p.stderr}"
    assert "panic" not in (p.stdout + p.stderr), p.stdout + p.stderr
    return p

LIVE_SRC = r'''module binary_live
use std.fs (read_dir)
use std.io (println)
use std.net (IpAddr, TcpListener, TcpStream, UdpPacket, UdpSocket, set_nonblocking)
use std.rt (heap_live_count, to_int, to_u16, to_u32, to_u64, to_u8)
use std.time (TimeSpec, clock_adjtime_query_realtime, clock_gettime_realtime, monotonic_ms)
fn check(cond: Bool, label: String) io -> Unit {
  if !cond { panic("check failed: " + label) }
  println("ok " + label)
}
fn as_u16(p: U32) -> U16 { to_u16(to_u64(p)) }
fn pat(n: USize, base: U32, step: U32) -> Bytes {
  var out = Bytes.empty()
  var i: USize = 0usize
  while i < n {
    (inout out).push(to_u8((base + step * to_u32(i)) & 255u32))
    i += 1usize
  }
  out
}
fn eq(ref a: Bytes, ref b: Bytes) -> Bool {
  if a.len() != b.len() { return false }
  var i: USize = 0usize
  while i < a.len() {
    if a[i] != b[i] { return false }
    i += 1usize
  }
  true
}
fn fd_count() io -> USize {
  match read_dir("/proc/self/fd") { .ok(f) { f.len() } .err(e) { panic(e.message) } }
}
fn nonblock(fd: I32) io -> Unit {
  match set_nonblocking(fd) { .ok(_) { } .err(e) { panic("nonblock: " + e.message) } }
}
fn run_time() io fails IoError -> Unit {
  check(TimeSpec(sec: 0i64, nsec: 999999999i64).is_valid(), "ts_valid_max_nsec")
  check(!TimeSpec(sec: 0i64, nsec: 1000000000i64).is_valid(), "ts_invalid_nsec_high")
  check(!TimeSpec(sec: 5i64, nsec: -1i64).is_valid(), "ts_invalid_nsec_neg")
  check(TimeSpec(sec: -1i64, nsec: 0i64).is_valid(), "ts_isvalid_is_nsec_only")
  let secs: [I64; 10] = [0i64, 1i64, -1i64, -5i64, 9223372036i64, 9223372036i64, 9223372037i64, -9223372037i64, -9223372037i64, 9223372036854775807i64]
  let nsecs: [I64; 10] = [0i64, 1i64, 999999999i64, 500000000i64, 854775807i64, 854775808i64, 0i64, 145224192i64, 145224191i64, 0i64]
  let wants: [String; 10] = ["0", "1000000001", "-1", "-4500000000", "9223372036854775807", "none", "none", "-9223372036854775808", "none", "none"]
  var ti: USize = 0usize
  while ti < 10usize {
    let ts = TimeSpec(sec: secs[ti], nsec: nsecs[ti])
    var got = match ts.to_unix_ns() { .some(v) { String.from_int(v) } .none { "none" } }
    check(got == wants[ti], "to_unix_ns_" + String.from_int(to_int(ti)))
    ti += 1usize
  }
  let now = clock_gettime_realtime()?
  check(now.is_valid() && now.sec > 0i64, "gettime_valid")
  let adj = clock_adjtime_query_realtime()?
  check(adj.freq_ppb >= -500000i64 && adj.freq_ppb <= 500000i64 && adj.max_error_us >= 0i64, "query_ranges")
  println("QUERY sec=" + String.from_int(to_int(now.sec)) + " offset_ns=" + String.from_int(to_int(adj.offset_ns)) + " freq_ppb=" + String.from_int(to_int(adj.freq_ppb)) + " max_error_us=" + String.from_int(to_int(adj.max_error_us)))
}
fn recv_until(ref s: UdpSocket, max_bytes: USize) io -> UdpPacket {
  let deadline = monotonic_ms() + 5000u64
  loop {
    match s.recv_from_bytes(max_bytes) {
      .ok(p) { return p }
      .err(e) {
        if e.code == 11 && monotonic_ms() < deadline { continue }
        panic("recv code=" + String.from_int(e.code) + ": " + e.message)
      }
    }
  }
}
fn expect_recv(ref s: UdpSocket, max_bytes: USize, want: Int, label: String) io -> Unit {
  match s.recv_from_bytes(max_bytes) { .ok(_p) { check(false, label) } .err(e) { check(e.code == want, label) } }
}
fn send_code(ref s: UdpSocket, ref d: Bytes, ref peer: IpAddr, port: U16) io -> Int {
  match s.send_to_bytes(ref d, ref peer, port) { .ok(n) { to_int(n) } .err(e) { e.code } }
}
fn rt(ref from: UdpSocket, ref to: UdpSocket, ref d: Bytes, ref peer: IpAddr, port: U16, max_bytes: USize, label: String) io -> UdpPacket {
  let sc = send_code(ref from, ref d, ref peer, port)
  check(sc == to_int(d.len()), label)
  let p = recv_until(ref to, max_bytes)
  check(eq(ref p.data, ref d), label + "_got")
  p
}
fn peer4(ref p: UdpPacket) -> Bool {
  match p.peer_ip { .v4(o) { o == [127u8, 0u8, 0u8, 1u8] } .v6(octets: _o, scope_id: _s) { false } }
}
fn peer6(ref p: UdpPacket) -> Bool {
  match p.peer_ip {
    .v4(_o) { false }
    .v6(octets: o, scope_id: _s) { o == [0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 1u8] }
  }
}
fn run_udp() io fails IoError -> Unit {
  let fds0 = fd_count()
  let server = UdpSocket.bind_ipv4(127u8, 0u8, 0u8, 1u8, 0u32)?
  let client = UdpSocket.bind_ipv4(0u8, 0u8, 0u8, 0u8, 0u32)?
  nonblock(server.fd)
  nonblock(client.fd)
  let sport = server.local_port()
  let lo4 = IpAddr.ipv4(127u8, 0u8, 0u8, 1u8)
  var lo6 = IpAddr.ipv6([0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 1u8])
  expect_recv(ref server, 0usize, 22, "udp_recv_max0_einval")
  expect_recv(ref server, 65536usize, 22, "udp_recv_maxover_einval")
  expect_recv(ref server, USize.max, 22, "udp_recv_maxhuge_einval")
  var one = pat(1usize, 65u32, 1u32)
  check(send_code(ref client, ref one, ref lo4, 0u16) == 22, "udp_send_port0_einval")
  check(send_code(ref client, ref one, ref lo6, as_u16(sport)) == 22, "udp_send_v6_on_v4_einval")
  var oversize = pat(65536usize, 66u32, 1u32)
  check(send_code(ref client, ref oversize, ref lo4, as_u16(sport)) == 90, "udp_send_oversize_emsgsize")
  var wire = pat(7usize, 0u32, 0u32)
  wire[1usize] = 255u8
  wire[2usize] = 128u8
  wire[4usize] = 10u8
  wire[6usize] = 65u8
  let p1 = rt(ref client, ref server, ref wire, ref lo4, as_u16(sport), 4096usize, "udp4_binary")
  check(peer4(ref p1) && to_u32(p1.peer_port) == client.local_port(), "udp4_peer")
  var alias: Bytes = p1.data
  alias[0usize] = 99u8
  (inout alias).push(77u8)
  check(p1.data.len() == 7usize && p1.data[0usize] == 0u8, "udp_cow_alias_detached")
  let p2 = rt(ref server, ref client, ref wire, ref p1.peer_ip, p1.peer_port, 4096usize, "udp4_reply")
  check(to_u32(p2.peer_port) == sport, "udp4_reply_peer_port")
  var empty = Bytes.empty()
  let _p3 = rt(ref client, ref server, ref empty, ref lo4, as_u16(sport), 4096usize, "udp4_empty")
  let _p4 = rt(ref server, ref client, ref empty, ref _p3.peer_ip, _p3.peer_port, 4096usize, "udp4_reply_empty")
  var oneb = pat(1usize, 1u32, 0u32)
  let _p5 = rt(ref client, ref server, ref oneb, ref lo4, as_u16(sport), 4096usize, "udp4_one_byte")
  var big64 = pat(64usize, 171u32, 1u32)
  check(send_code(ref client, ref big64, ref lo4, as_u16(sport)) == 64, "udp4_send_64")
  expect_recv(ref server, 16usize, 90, "udp4_truncated_emsgsize")
  expect_recv(ref server, 64usize, 11, "udp4_truncated_consumed_eagain")
  var exact16 = pat(16usize, 205u32, 1u32)
  let _p7 = rt(ref client, ref server, ref exact16, ref lo4, as_u16(sport), 16usize, "udp4_exact_fit")
  server.close()
  client.close()
  check(fd_count() == fds0, "udp4_fds_released")
  let s2 = UdpSocket.bind_ipv4(127u8, 0u8, 0u8, 1u8, sport)?
  s2.close()
  match UdpSocket.bind_ipv6("::1", 0u32, true) {
    .err(_e) { println("skip udp6 bind unavailable") }
    .ok(srv6) {
      let cli6 = UdpSocket.bind_ipv6("::1", 0u32, true)?
      nonblock(srv6.fd)
      nonblock(cli6.fd)
      var m6 = pat(3usize, 90u32, 1u32)
      let rp = rt(ref cli6, ref srv6, ref m6, ref lo6, as_u16(srv6.local_port()), 4096usize, "udp6_binary")
      check(peer6(ref rp) && to_u32(rp.peer_port) == cli6.local_port(), "udp6_peer")
      let _rp2 = rt(ref srv6, ref cli6, ref m6, ref rp.peer_ip, rp.peer_port, 4096usize, "udp6_reply")
      srv6.close()
      cli6.close()
      check(fd_count() == fds0, "udp6_fds_released")
    }
  }
}
fn w_ok(ref s: TcpStream, ref d: Bytes, off: USize, len: USize, label: String) io -> Unit {
  match s.write_bytes(ref d, off, len) { .ok(n) { check(n == len, label) } .err(e) { panic(label + " write code=" + String.from_int(e.code)) } }
}
fn r_ok(ref s: TcpStream, inout buf: Bytes, off: USize, max_len: USize, label: String) io -> USize {
  match s.read_bytes(inout buf, off, max_len) { .ok(n) { n } .err(e) { panic(label + " read code=" + String.from_int(e.code)) } }
}
fn run_tcp() io fails IoError -> Unit {
  let fds0 = fd_count()
  let listener = TcpListener.bind_ipv4(127u8, 0u8, 0u8, 1u8, 0u32)?
  let port = listener.local_port()
  let client = TcpStream.connect_ipv4(127u8, 0u8, 0u8, 1u8, port)?
  let server = listener.accept()?
  nonblock(server.fd)
  var frame = pat(12usize, 65u32, 0u32)
  frame[2usize] = 0u8
  frame[3usize] = 255u8
  frame[4usize] = 1u8
  frame[5usize] = 2u8
  frame[6usize] = 3u8
  frame[7usize] = 254u8
  var probe = pat(8usize, 171u32, 0u32)
  let offs: [USize; 5] = [9usize, 4usize, USize.max, 0usize, USize.max - 1usize]
  let lens: [USize; 5] = [0usize, 5usize, 1usize, USize.max, USize.max - 1usize]
  var ri: USize = 0usize
  while ri < 5usize {
    match server.read_bytes(inout probe, offs[ri], lens[ri]) { .ok(_n) { check(false, "tcp_read_bad_range") } .err(e) { check(e.code == 22, "tcp_read_bad_range") } }
    ri += 1usize
  }
  check(eq(ref probe, ref pat(8usize, 171u32, 0u32)), "tcp_read_invalid_buf_unchanged")
  let woffs: [USize; 5] = [12usize, 10usize, USize.max, 0usize, USize.max - 1usize]
  let wlens: [USize; 5] = [1usize, 3usize, 1usize, USize.max, USize.max - 1usize]
  var wi: USize = 0usize
  while wi < 5usize {
    match client.write_bytes(ref frame, woffs[wi], wlens[wi]) { .ok(_n) { check(false, "tcp_write_bad_range") } .err(e) { check(e.code == 22, "tcp_write_bad_range") } }
    wi += 1usize
  }
  var nb = pat(4usize, 66u32, 0u32)
  match server.read_bytes(inout nb, 0usize, 4usize) { .ok(_n) { check(false, "tcp_nonblocking_eagain") } .err(e) { check(e.code == 11, "tcp_nonblocking_eagain") } }
  w_ok(ref client, ref frame, 12usize, 0usize, "tcp_write_zero_at_end")
  var zbuf = pat(4usize, 66u32, 0u32)
  let rz = r_ok(ref server, inout zbuf, 4usize, 0usize, "tcp_read_zero_at_end")
  check(rz == 0usize && eq(ref zbuf, ref pat(4usize, 66u32, 0u32)), "tcp_read_zero_noop")
  w_ok(ref client, ref frame, 2usize, 6usize, "tcp_write_subrange")
  var rbuf = pat(16usize, 171u32, 0u32)
  let r1 = r_ok(ref server, inout rbuf, 5usize, 6usize, "tcp_read_subrange")
  check(r1 == 6usize && rbuf[5usize] == 0u8 && rbuf[6usize] == 255u8 && rbuf[7usize] == 1u8 && rbuf[8usize] == 2u8 && rbuf[9usize] == 3u8 && rbuf[10usize] == 254u8, "tcp_read_subrange_bytes")
  check(rbuf[0usize] == 171u8 && rbuf[4usize] == 171u8 && rbuf[11usize] == 171u8 && rbuf[15usize] == 171u8, "tcp_read_sentinels_kept")
  var three = pat(3usize, 10u32, 10u32)
  w_ok(ref client, ref three, 0usize, 3usize, "tcp_write_3")
  var bigbuf = pat(64usize, 90u32, 0u32)
  let r2 = r_ok(ref server, inout bigbuf, 0usize, 64usize, "tcp_read_short")
  check(r2 == 3usize && bigbuf[0usize] == 10u8 && bigbuf[2usize] == 30u8, "tcp_short_read_returns_pending")
  var oneb = pat(1usize, 77u32, 0u32)
  w_ok(ref client, ref oneb, 0usize, 1usize, "tcp_write_1")
  let rz2 = r_ok(ref server, inout nb, 0usize, 0usize, "tcp_read_zero_no_consume")
  let r3 = r_ok(ref server, inout nb, 0usize, 1usize, "tcp_read_after_zero")
  check(rz2 == 0usize && r3 == 1usize && nb[0usize] == 77u8, "tcp_zero_read_did_not_consume")
  var cow_buf = pat(8usize, 200u32, 0u32)
  var cow_alias: Bytes = cow_buf
  var payload8 = pat(8usize, 3u32, 17u32)
  w_ok(ref client, ref payload8, 0usize, 8usize, "tcp_write_cow")
  let r4 = r_ok(ref server, inout cow_buf, 0usize, 8usize, "tcp_read_cow")
  check(r4 == 8usize && eq(ref cow_buf, ref payload8), "tcp_cow_buf_updated")
  check(eq(ref cow_alias, ref pat(8usize, 200u32, 0u32)), "tcp_cow_alias_preserved")
  client.close()
  var ebuf = pat(8usize, 55u32, 0u32)
  let r5 = r_ok(ref server, inout ebuf, 0usize, 8usize, "tcp_read_eof")
  check(r5 == 0usize, "tcp_eof_returns_0")
  var srv_alias = server
  srv_alias.close()
  match server.read_bytes(inout ebuf, 0usize, 8usize) { .ok(_n) { check(false, "tcp_alias_closed_ebadf") } .err(e) { check(e.code == 9, "tcp_alias_closed_ebadf") } }
  listener.close()
  let l3 = TcpListener.bind_ipv4(127u8, 0u8, 0u8, 1u8, port)?
  l3.close()
  match TcpListener.bind_ipv6("::1", 0u32, true) {
    .err(_e) { println("skip tcp6 bind unavailable") }
    .ok(ln6) {
      let cli6 = TcpStream.connect_ipv6("::1", ln6.local_port())?
      let srv6 = ln6.accept()?
      var f6 = pat(3usize, 0u32, 255u32)
      f6[2usize] = 128u8
      w_ok(ref cli6, ref f6, 0usize, 3usize, "tcp6_write")
      var r6buf = pat(3usize, 171u32, 0u32)
      let r6 = r_ok(ref srv6, inout r6buf, 0usize, 3usize, "tcp6_read")
      check(r6 == 3usize && r6buf[0usize] == 0u8 && r6buf[1usize] == 255u8 && r6buf[2usize] == 128u8, "tcp6_bytes")
      cli6.close()
      srv6.close()
      ln6.close()
    }
  }
  check(fd_count() == fds0, "tcp_fds_released")
}
fn run_all() io fails IoError -> Unit {
  run_time()?
  run_udp()?
  run_tcp()?
}
fn main() io -> Unit {
  match run_all() {
    .ok(_) { }
    .err(e) { panic(e.message) }
  }
  assert heap_live_count() == 0u64
  println("LEAKS=0")
  println("BINARY_LIVE_OK")
}
'''

STUB_SRC = r'''
fn ld(p: RawPtr, off: USize) -> I64 { unsafe { atomic_load_i64(ptr_off(p, off)) } }
fn st(p: RawPtr, off: USize, v: I64) -> Unit { unsafe { atomic_store_i64(ptr_off(p, off), v) } }
fn fill(p: RawPtr, off: I64, frq: I64, err: I64) -> Unit {
  st(p, 8usize, off)
  st(p, 16usize, frq)
  st(p, 24usize, err)
  st(p, 40usize, 8192i64)
}
fn stub_syscall(nr: Int, clk: Int, p: RawPtr) -> Int {
  if clk != 0 { panic("STUB_ASSERT clk") }
  if nr == 227 {
    let sec = ld(p, 0usize)
    let nsec = ld(p, 8usize)
    if sec == 1700000000i64 && nsec == 999999999i64 { return 0 }
    if sec == 1700000001i64 && nsec == 0i64 { return -1 }
    panic("STUB_UNEXPECTED_SET")
  }
  if nr == 305 {
    let modes = ld(p, 0usize)
    let off = ld(p, 8usize)
    let frq = ld(p, 16usize)
    let err = ld(p, 24usize)
    if modes == 8199i64 && off == 123000000i64 && frq == 6553600i64 && err == 4242i64 {
      fill(p, 111222333i64, 3276800i64, 9999i64)
      return 0
    }
    if modes == 8199i64 && off == 0i64 && frq == 66i64 && err == 0i64 {
      fill(p, 0i64, 66i64, 0i64)
      return 0
    }
    if modes == 8199i64 && off == -222000000i64 && frq == -32768000i64 && err == 16000000i64 { return -1 }
    panic("STUB_UNEXPECTED_ADJ")
  }
  panic("STUB_UNEXPECTED_NR")
}
'''

SYNTH_TAIL = r'''
fn check(cond: Bool, label: String) io -> Unit {
  if !cond { panic("synthetic check failed: " + label) }
  println("ok " + label)
}
fn settime_code(ts: TimeSpec) io -> Int {
  match clock_settime_realtime(ts) { .ok(_) { -1 } .err(e) { e.code } }
}
fn adjtime_code(ref adj: ClockAdj) io -> Int {
  match clock_adjtime_realtime(ref adj) { .ok(_) { -1 } .err(e) { e.code } }
}
fn main() io -> Unit {
  let secs: [I64; 4] = [0i64, 0i64, -1i64, -9223372036854775807i64 - 1i64]
  let nsecs: [I64; 4] = [1000000000i64, -1i64, 0i64, 0i64]
  var i: USize = 0usize
  while i < 4usize {
    let c = settime_code(TimeSpec(sec: secs[i], nsec: nsecs[i]))
    check(c == 22, "synth_invalid_settime_einval")
    i += 1usize
  }
  let offs: [I64; 7] = [0i64, 0i64, 0i64, 500000001i64, -500000001i64, 0i64, 0i64]
  let freqs: [I64; 7] = [500001i64, -500001i64, 9223372036854775807i64, 0i64, 0i64, 0i64, 0i64]
  let errs: [I64; 7] = [0i64, 0i64, 0i64, 0i64, 0i64, -1i64, 16000001i64]
  var j: USize = 0usize
  while j < 7usize {
    let c2 = adjtime_code(ref ClockAdj(offset_ns: offs[j], freq_ppb: freqs[j], max_error_us: errs[j]))
    check(c2 == 22, "synth_invalid_adjtime_einval")
    j += 1usize
  }
  let s1 = settime_code(TimeSpec(sec: 1700000000i64, nsec: 999999999i64))
  check(s1 == -1, "synth_settime_success")
  let s2 = settime_code(TimeSpec(sec: 1700000001i64, nsec: 0i64))
  check(s2 == 1, "synth_settime_eperm")
  var adj = ClockAdj(offset_ns: 123000000i64, freq_ppb: 100000i64, max_error_us: 4242i64)
  match clock_adjtime_realtime(ref adj) { .ok(rb) { check(rb.offset_ns == 111222333i64 && rb.freq_ppb == 50000i64 && rb.max_error_us == 9999i64, "synth_adj_readback") } .err(e) { panic("synth adj: " + String.from_int(e.code)) } }
  var adj2 = ClockAdj(offset_ns: 0i64, freq_ppb: 1i64, max_error_us: 0i64)
  match clock_adjtime_realtime(ref adj2) { .ok(rb2) { check(rb2.freq_ppb == 1i64 && rb2.offset_ns == 0i64, "synth_adj_freq_rounding") } .err(e) { panic("synth adj2: " + String.from_int(e.code)) } }
  let a3 = adjtime_code(ref ClockAdj(offset_ns: -222000000i64, freq_ppb: -500000i64, max_error_us: 16000000i64))
  check(a3 == 1, "synth_adj_boundary_eperm")
  println("SYNTHETIC_OK")
}
'''

def _slice(text, a, b):
    i = text.index(a)
    return text[i:text.index(b, i)]

def _clean(s):
    return "\n".join(ln for ln in s.splitlines() if not ln.strip().startswith("@cfg(")).strip("\n") + "\n"

def synthetic_source():
    """Integrated std.time wrappers with syscall() replaced by the stub."""
    src_path = ROOT / "compiler" / "src" / "stdlib_src.swt"
    if not src_path.exists():
        return None
    try:
        src = src_path.read_text()
        i = src.index("pub(pkg) fn unix_time_ns")
        unix_ns = src[i:src.index("\n}\n", i) + 3].replace("pub(pkg)", "pub")
        t0 = src.index('r###"module std.time')
        block = src[t0:src.index('"###)', t0)]
        parts = [
            _clean(unix_ns),
            _clean(_slice(block, "pub struct TimeSpec {", "pub fn clock_gettime_realtime")),
            _clean(_slice(block, "pub struct ClockAdj {", "// Linux timex.freq")),
            _clean(_slice(block, "fn clock_round(", "@cfg(target_os")),
        ]
        for a, b in [
            ("pub fn clock_settime_realtime", "pub struct ClockAdj"),
            ("fn clock_adjust(", "/// Read kernel clock discipline"),
            ("pub fn clock_adjtime_realtime", "@cfg(target_arch"),
        ]:
            parts.append(_clean(_slice(block, a, b)).replace("syscall(", "stub_syscall("))
    except (ValueError, IndexError):
        return None
    head = ("module binary_synthetic\nuse std.io (println)\n"
            "use std.core (ptr_off)\nuse std.rt (addr_of, atomic_load_i64, atomic_store_i64)\n")
    return head + STUB_SRC + "\n".join(parts) + SYNTH_TAIL

def kernel_query():
    libc = ctypes.CDLL(None, use_errno=True)
    buf = ctypes.create_string_buffer(256)
    ctypes.set_errno(0)
    if libc.adjtimex(buf) < 0:
        raise OSError(ctypes.get_errno(), "adjtimex query failed")
    raw_off, freq_scaled, k_maxerr = struct.unpack_from("<qqq", buf.raw, 8)
    status = struct.unpack_from("<i", buf.raw, 40)[0]
    expect_off = raw_off if (status & 8192) else raw_off * 1000
    efreq = (abs(freq_scaled * 1000) + 32768) // 65536
    if freq_scaled < 0:
        efreq = -efreq
    return efreq, k_maxerr, expect_off


def close_readings(a, b):
    return all(abs(x - y) <= tolerance for x, y, tolerance in
               zip(a, b, (16, 20_000, 5_000_000), strict=True))


def run_live(binary, *, qemu=False):
    # The query precedes the socket tests. An NTP update during those tests
    # can change all three fields. Require a stable bracket and a match to
    # one complete reading; never retry a mismatch on a stable clock.
    for _ in range(4):
        before = kernel_query()
        p = run_ok(binary, qemu=qemu)
        after = kernel_query()
        m = re.search(r"QUERY sec=(-?\d+) offset_ns=(-?\d+) freq_ppb=(-?\d+) max_error_us=(-?\d+)", p.stdout)
        assert m, f"QUERY line missing:\n{p.stdout}"
        sec, off_ns, freq, maxerr = (int(x) for x in m.groups())
        assert abs(sec - time.time()) <= 300, f"gettime {sec} vs python {time.time()}"
        if not close_readings(before, after):
            print(f"  kernel clock discipline changed during run: {before} -> {after}")
            continue
        measured = freq, maxerr, off_ns
        assert close_readings(measured, before) or close_readings(measured, after), (
            f"query (freq_ppb, max_error_us, offset_ns) {measured} vs kernel {before}, {after}")
        ok("query_adjtimex_crosscheck")
        return p
    raise AssertionError("no stable adjtimex interval in four attempts")

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--compiler", type=Path, default=ROOT / "build" / "sweat-stage2")
    compiler = ap.parse_args().compiler.resolve()
    assert compiler.exists(), f"compiler not found: {compiler}"
    assert not re.search(r"clock_(settime|adjtime)_realtime\(", LIVE_SRC), "live source calls a clock mutation"
    synth = synthetic_source()
    assert synth is not None, "synthetic extraction markers not found in stdlib_src.swt"
    assert not re.search(r"(?<![A-Za-z_])syscall\(", synth), "synthetic source still calls real syscall()"
    ok("no_host_mutation_path_live_or_synthetic")
    with tempfile.TemporaryDirectory(prefix="sweat-binary-network-time-") as td:
        work = Path(td)
        cases = Cases(compiler, work)
        cases.reject("private_state", """
use std.net (TcpStream)
fn main() { let _ = TcpStream(fd: -1i32, cell: "12345678") }
""", "E0401")
        for target in ("x86_64-linux", "aarch64-linux"):
            for flags in (("--no-opt",), ("--release", "--strip")):
                binary = cases.build(ROOT / "tests/fixtures/net_ownership.swt", target, flags)
                if target == "aarch64-linux" and not QEMU:
                    continue
                run_ok(binary, qemu=target == "aarch64-linux")
                ok(f"{target} {flags[0]} socket aliases, transfer, in-flight close and descriptor reuse")
                binary = cases.build(ROOT / "tests/fixtures/transport_ownership.swt", target, flags)
                run_ok(binary, qemu=target == "aarch64-linux")
                ok(f"{target} {flags[0]} TLS record numbers and TLS/WebSocket descriptor ownership")
                binary = cases.build(ROOT / "tests/fixtures/transport_upgrade_ownership.swt", target, flags)
                run_ok(binary, qemu=target == "aarch64-linux")
                ok(f"{target} {flags[0]} HTTP upgrade handoff, forged HttpUpgradeInfo and server cleanup ownership")
        live_src, synth_src = work / "binary_live.swt", work / "binary_synthetic.swt"
        live_src.write_text(LIVE_SRC)
        synth_src.write_text(synth)
        live_bin, synth_bin = work / "binary_live-x64", work / "binary_synthetic-x64"
        build(compiler, live_src, live_bin, "x86_64-linux")
        # Synthetic contains extracted stdlib unsafe blocks (stub only).
        build(compiler, synth_src, synth_bin, "x86_64-linux", forbid_unsafe=False)
        ok("x86_64_strict_builds")
        print("== live: read-only time + UDP/TCP loopback ==")
        p = run_live(live_bin)
        for marker in ("BINARY_LIVE_OK", "LEAKS=0", "udp4_truncated_emsgsize",
                       "udp_cow_alias_detached", "tcp_cow_alias_preserved",
                       "tcp_alias_closed_ebadf", "tcp_fds_released"):
            assert marker in p.stdout, f"{marker} missing:\n{p.stdout}"
        ok("udp_tcp_ipv4_ipv6_binary_loopback")
        print("== synthetic timex: stub-asserted mutations ==")
        p = run_ok(synth_bin)
        assert "SYNTHETIC_OK" in p.stdout, p.stdout
        ok("synthetic_valid_invalid_timex_stub")
        print("== AArch64 cross-build + QEMU ==")
        if not QEMU:
            print("  [SKIP] qemu-aarch64 not found")
        else:
            live_a64, synth_a64 = work / "binary_live-a64", work / "binary_synthetic-a64"
            build(compiler, live_src, live_a64, "aarch64-linux")
            build(compiler, synth_src, synth_a64, "aarch64-linux", forbid_unsafe=False)
            p = run_live(live_a64, qemu=True)
            assert "BINARY_LIVE_OK" in p.stdout and "LEAKS=0" in p.stdout, p.stdout
            ok("live_aarch64_qemu")
            p = run_ok(synth_a64, qemu=True)
            assert "SYNTHETIC_OK" in p.stdout, p.stdout
            ok("synthetic_aarch64_qemu")
            # Live binary carries the real clock reads (gettime 113, adjtime
            # query 266); the synthetic binary must contain only the stub.
            if OBJDUMP:
                q = run([OBJDUMP, "-d", "--no-show-raw-insn", live_a64], timeout=120)
                if q.returncode == 0 and "svc" in q.stdout:
                    for nr in (113, 266):
                        assert re.search(r"mov\s+x0, #(?:0x%x\b|%d\b)" % (nr, nr), q.stdout), f"a64 nr {nr} missing"
                    for nr in (227, 228, 305):
                        assert not re.search(r"mov\s+x0, #(?:0x%x\b|%d\b)" % (nr, nr), q.stdout), f"a64 x86 nr {nr} leaked"
                    ok("a64_live_readonly_translation")
                else:
                    print("  [SKIP] objdump cannot disassemble aarch64")
            synth_bytes = synth_a64.read_bytes()
            assert b"STUB_UNEXPECTED_SET" in synth_bytes and b"STUB_UNEXPECTED_ADJ" in synth_bytes
            ok("a64_synthetic_stub_compiled_in")
    print(f"binary network/time tests passed ({PASS_N} checks)")


if __name__ == "__main__":
    main()
