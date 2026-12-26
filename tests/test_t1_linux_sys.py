#!/usr/bin/env python3
"""Comprehensive live & adversarial test suite for Tier 1 Zero-Libc Linux OS & IPC Primitives:

  1. std.unix — UnixListener (filesystem & abstract), UnixStream (pair, SO_PEERCRED,
     nonblocking, timeouts, live SCM_RIGHTS FD passing with memfd_sealed + multi-FD +
     FD_CLOEXEC + truncation + malformed cmsg safety), UnixDatagram (fs & abstract)
  2. std.proc — Command/Child (piped stdin/stdout/stderr, env, cwd, setsid, exit code,
     try_wait/kill SIGTERM, non-existent exe clean error + zero zombies, Drop FD cleanup),
     POSIX signals (ignore_sigpipe, kill_pid, live SignalFd SIGUSR1 signalfd_siginfo)
  3. std.os   — Live PTY child shell (/bin/sh -c 'echo PTY_LIVE_OK'), winsize, termios raw,
     isatty, unsafe-gated ioctl_raw, live Inotify + malformed buffer safety, flock_fd,
     mmap_anon/madvise_dontneed/munmap_raw, poll_fds + TimerFd + EventFd, chmod/chown/
     symlink/rename_path/rename_noreplace/statvfs/IDs/prctl/getrlimit_nofile, TempFile (0600 + Drop unlink),
     TempDir (0700 + symlink-safe Drop preserving external sentinels), live Netlink
     RTM_GETLINK (lo interface) + TUN constants + malformed netlink safety, netlink uevent recv-only socket, EPOLLPRI add_pri registration and UnixStream.shutdown validation (synthetic fixtures only, no live system events)
  4. Invariants — 0 PT_INTERP, 0 RWX, NX GNU_STACK, 0 heap leaks (heap_live_count()==0),
     0 FD leaks (/proc/self/fd before == after), examples/hello 840 B (x64) & 792 B (A64).
"""

import argparse
import os
import shutil
import socket
import stat
import subprocess
import sys
import tempfile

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


def compile_expect_fail(sweat_bin, td, name, source, expect_substr):
    src_path = os.path.join(td, f"{name}.swt")
    bin_path = os.path.join(td, f"{name}.bin")
    with open(src_path, "w") as f:
        f.write(source)
    b = run_cmd([sweat_bin, "build", src_path, "-o", bin_path, "--human"])
    combined = b.stdout + "\n" + b.stderr
    if b.returncode == 0:
        return False, "expected build failure, but succeeded"
    if expect_substr not in combined:
        return False, f"expected {expect_substr!r} in diagnostics, got:\n{combined}"
    return True, ""


def compile_and_run(sweat_bin, td, name, source, args=None, timeout=30):
    bin_path, err = compile_sweat(sweat_bin, td, name, source)
    if err:
        return False, "", err
    r = run_cmd([bin_path] + (args or []), timeout=timeout)
    if r.returncode != 0:
        return False, r.stdout, f"run rc={r.returncode}: stdout={r.stdout!r} stderr={r.stderr!r}"
    return True, r.stdout, ""


FD_HELPER = r'''
fn count_open_fds() io -> USize {
  match std.fs.read_dir("/proc/self/fd") {
    .ok(xs) { xs.len() }
    .err(_) { 999999usize }
  }
}

fn has_cloexec(fd: I32) io -> Bool {
  let fl = unsafe { std.rt.syscall(SYS_FCNTL, fd, 1, 0) }
  fl >= 0 && (fl & 1) == 1
}
'''


def test_std_unix(sweat_bin, td):
    print("\n=== 1. std.unix — UnixListener, UnixStream, SCM_RIGHTS, SO_PEERCRED, UnixDatagram ===")
    sock_path = os.path.join(td, "test_stream.sock")
    dgram_a = os.path.join(td, "test_dgram_a.sock")
    dgram_b = os.path.join(td, "test_dgram_b.sock")

    src = f'''module main
use std.io (println)
use std.fs (read_dir)
use std.rt (syscall, heap_alloc, heap_free, heap_live_count, load_u8, store_u8, str_from_parts, to_i32, to_u32, to_u64, to_usize)
use std.proc (pid)
use std.os (getuid, getgid)
use std.sandbox (memfd_sealed)
use std.unix (
  UnixListener, UnixStream, UnixDatagram, PeerCred, RecvFds,
  parse_scm_rights_cmsg, SHUT_WR
)
@cfg(all(target_arch = "aarch64", not(target_os = "linux")))
const SYS_READ: Int = 63
@cfg(not(all(target_arch = "aarch64", not(target_os = "linux"))))
const SYS_READ: Int = 0
@cfg(all(target_arch = "aarch64", not(target_os = "linux")))
const SYS_CLOSE: Int = 57
@cfg(not(all(target_arch = "aarch64", not(target_os = "linux"))))
const SYS_CLOSE: Int = 3
@cfg(all(target_arch = "aarch64", not(target_os = "linux")))
const SYS_FCNTL: Int = 25
@cfg(not(all(target_arch = "aarch64", not(target_os = "linux"))))
const SYS_FCNTL: Int = 72
@cfg(all(target_arch = "aarch64", not(target_os = "linux")))
const SYS_LSEEK: Int = 62
@cfg(not(all(target_arch = "aarch64", not(target_os = "linux"))))
const SYS_LSEEK: Int = 8
{FD_HELPER}

fn read_all_raw_fd(fd: I32) io -> String {{
  let _ = unsafe {{ syscall(SYS_LSEEK, fd, 0, 0) }}
  let buf = unsafe {{ heap_alloc(256usize) }}
  let nr = unsafe {{ syscall(SYS_READ, fd, buf, 255usize) }}
  if nr <= 0 {{
    unsafe {{ heap_free(buf) }}
    return ""
  }}
  let n = to_usize(nr)
  unsafe {{
    store_u8(buf, n, 0u8)
    str_from_parts(buf, n)
  }}
}}

fn test_stream_and_abstract(sock_path: String) io fails IoError -> Unit {{
  let fd0 = count_open_fds()
  if true {{
    var listener = UnixListener.bind(sock_path)?
    if !has_cloexec(listener.as_raw_fd()) {{ fail IoError(code: 1, message: "listener missing CLOEXEC") }}

    /* Nonblocking accept on idle listener returns EAGAIN (11) */
    listener.set_nonblocking(true)?
    match listener.accept() {{
      .ok(_) {{ fail IoError(code: 1, message: "expected EAGAIN on nonblocking accept") }}
      .err(e) {{
        if e.code != 11 {{ fail IoError(code: 1, message: "expected EAGAIN=11") }}
      }}
    }}
    listener.set_nonblocking(false)?

    if UnixStream.connect_nonblocking("bad\\0path").is_ok() {{ fail IoError(code: 1, message: "accepted NUL") }}
    if true {{
      let fast = UnixStream.connect_nonblocking(sock_path)?
      let remote = listener.accept()?
      let flags = unsafe {{ syscall(SYS_FCNTL, fast.as_raw_fd(), 3, 0) }}
      if flags < 0 || (flags & 2048) == 0 || !has_cloexec(fast.as_raw_fd()) {{
        fail IoError(code: 1, message: "nonblocking connect missing flags")
      }}
      let before = count_open_fds()
      match remote.peer_pidfd() {{
        .ok(handle) {{
          let fd = handle.as_raw_fd()
          if !has_cloexec(fd) {{ fail IoError(code: 1, message: "peer pidfd missing CLOEXEC") }}
          let path = "/proc/self/fdinfo/"+String.from_u64(to_u64(fd))
          let info = std.fs.read_to_string(path)?
          if !info.contains("Pid:\\t"+String.from_u64(to_u64(pid()))+"\\n") {{
            fail IoError(code: 1, message: "peer pidfd mismatch")
          }}
        }}
        .err(e) {{ if e.code!=92 && e.code!=22 {{ fail e }} }}
      }}
      if count_open_fds()!=before {{ fail IoError(code: 1, message: "leaked peer pidfd") }}
      fast.set_nonblocking(false)?
      fast.write_string("ok")?
      if remote.read_string(2usize)?!="ok" {{ fail IoError(code: 1, message: "nonblocking stream unusable") }}
    }}
    let client = UnixStream.connect(sock_path)?
    if !has_cloexec(client.as_raw_fd()) {{ fail IoError(code: 1, message: "client missing CLOEXEC") }}
    let server = listener.accept()?
    if !has_cloexec(server.as_raw_fd()) {{ fail IoError(code: 1, message: "accepted missing CLOEXEC") }}

    let pc_s = server.peer_cred()?
    let pc_c = client.peer_cred()?
    let my_pid = to_i32(pid())
    let my_uid = getuid()
    let my_gid = getgid()
    if pc_s.pid != my_pid || pc_s.uid != my_uid || pc_s.gid != my_gid {{
      fail IoError(code: 1, message: "server SO_PEERCRED mismatch")
    }}
    if pc_c.pid != my_pid || pc_c.uid != my_uid || pc_c.gid != my_gid {{
      fail IoError(code: 1, message: "client SO_PEERCRED mismatch")
    }}

    let msg = Bytes.from_string("PING_FS_UNIX")
    let wn = client.write(msg)?
    if wn != msg.len() {{ fail IoError(code: 1, message: "short write") }}
    let got = server.read(64usize)?
    if got.as_string() != "PING_FS_UNIX" {{ fail IoError(code: 1, message: "bad server read") }}

    server.write_string("PONG_FS_UNIX")?
    let got2 = client.read_string(65536usize)?
    if got2 != "PONG_FS_UNIX" {{ fail IoError(code: 1, message: "bad client read") }}

    /* Timeout check on idle stream */
    client.set_timeout_ms(30u64)?
    match client.read(16usize) {{
      .ok(_) {{ fail IoError(code: 1, message: "expected timeout on idle read") }}
      .err(e) {{
        if e.code != 11 {{ fail IoError(code: 1, message: "expected EAGAIN timeout") }}
      }}
    }}
    client.shutdown(SHUT_WR)?
    let eof_s = server.read_string(4096usize)?
    if eof_s != "" {{ fail IoError(code: 1, message: "expected empty string on EOF") }}
  }}
  let fd1 = count_open_fds()
  if fd1 != fd0 {{
    fail IoError(code: 1, message: "FD leak in fs UnixListener/UnixStream: " + String.from_u64(to_u64(fd0)) + " vs " + String.from_u64(to_u64(fd1)))
  }}

  /* Abstract namespace socket */
  let abs_name = "sweat-t1-abs-" + String.from_int(pid())
  if true {{
    let abs_l = UnixListener.bind_abstract(abs_name)?
    if !abs_l.is_abstract || !has_cloexec(abs_l.as_raw_fd()) {{
      fail IoError(code: 1, message: "abstract listener flags wrong")
    }}
    let abs_c = UnixStream.connect_abstract(abs_name)?
    let abs_s = abs_l.accept()?
    abs_c.write_string("ABSTRACT_OK")?
    let r = abs_s.read_string(64usize)?
    if r != "ABSTRACT_OK" {{ fail IoError(code: 1, message: "abstract payload mismatch") }}
    let cred = abs_s.peer_cred()?
    if cred.pid != to_i32(pid()) || cred.uid != getuid() {{
      fail IoError(code: 1, message: "abstract SO_PEERCRED mismatch")
    }}
  }}
  let fd2 = count_open_fds()
  if fd2 != fd0 {{
    fail IoError(code: 1, message: "FD leak in abstract UnixListener/UnixStream")
  }}
  println("STREAM_ABS_OK")
}}

fn test_scm_rights_and_pair() io fails IoError -> Unit {{
  let fd0 = count_open_fds()
  if true {{
    let (a, b) = UnixStream.pair()?
    if !has_cloexec(a.as_raw_fd()) || !has_cloexec(b.as_raw_fd()) {{
      fail IoError(code: 1, message: "socketpair missing CLOEXEC")
    }}
    let cred = a.peer_cred()?
    if cred.pid != to_i32(pid()) || cred.uid != getuid() || cred.gid != getgid() {{
      fail IoError(code: 1, message: "socketpair SO_PEERCRED mismatch")
    }}

    let empty = b.read_exact(0usize)?
    assert empty.len() == 0usize && !b.read_exact(67108865usize).is_ok()
    a.write_all(Bytes.from_string("header"))?
    a.write_all(Bytes.from_string("body"))?
    let bytes = b.read_exact(7usize)?
    assert bytes.as_string() == "headerb"
    let rest = b.read_exact(3usize)?
    assert rest.as_string() == "ody"
    let (sender, receiver) = UnixStream.pair()?
    var writer = sender
    writer.write_string("ab")?
    writer.close()
    assert !receiver.read_exact(3usize).is_ok()
    /* 1. Single sealed memfd passing */
    let mfd = memfd_sealed("t1-secret", "SWEAT_ZERO_LIBC_SECRET_PAYLOAD_42")?
    var fds_out: List[I32] = List.empty()
    (inout fds_out).push(mfd)
    let hdr = Bytes.from_string("FD1")
    let sent = a.send_with_fds(hdr, fds_out)?
    if sent != 3usize {{ fail IoError(code: 1, message: "send_with_fds short send") }}
    /* Close sender's copy BEFORE receiver reads, proving kernel transferred ownership */
    let _ = unsafe {{ syscall(SYS_CLOSE, mfd) }}

    let rec = b.recv_with_fds(64usize, 4usize)?
    if rec.data.as_string() != "FD1" || rec.fds.len() != 1usize || rec.cmsg_truncated {{
      fail IoError(code: 1, message: "recv_with_fds single mismatch")
    }}
    let rfd = rec.fds[0usize]
    if !has_cloexec(rfd) {{
      let _ = unsafe {{ syscall(SYS_CLOSE, rfd) }}
      fail IoError(code: 1, message: "SCM_RIGHTS received FD missing FD_CLOEXEC!")
    }}
    let secret = read_all_raw_fd(rfd)
    let _ = unsafe {{ syscall(SYS_CLOSE, rfd) }}
    if secret != "SWEAT_ZERO_LIBC_SECRET_PAYLOAD_42" {{
      fail IoError(code: 1, message: "memfd secret mismatch: " + secret)
    }}

    /* 2. Multiple FDs in one sendmsg + verifying FD_CLOEXEC on ALL */
    let m1 = memfd_sealed("s1", "ALPHA_1")?
    let m2 = memfd_sealed("s2", "BETA_2")?
    let m3 = memfd_sealed("s3", "GAMMA_3")?
    var fds3: List[I32] = List.empty()
    (inout fds3).push(m1)
    (inout fds3).push(m2)
    (inout fds3).push(m3)
    let hdr3 = Bytes.from_string("MULTI")
    let _ = a.send_with_fds(hdr3, fds3)?
    let _ = unsafe {{ syscall(SYS_CLOSE, m1) }}
    let _ = unsafe {{ syscall(SYS_CLOSE, m2) }}
    let _ = unsafe {{ syscall(SYS_CLOSE, m3) }}

    let rec3 = b.recv_with_fds(64usize, 8usize)?
    if rec3.data.as_string() != "MULTI" || rec3.fds.len() != 3usize || rec3.cmsg_truncated {{
      fail IoError(code: 1, message: "multi-FD recv count mismatch")
    }}
    var ok_all = true
    if !has_cloexec(rec3.fds[0usize]) || !has_cloexec(rec3.fds[1usize]) || !has_cloexec(rec3.fds[2usize]) {{
      ok_all = false
    }}
    let s1 = read_all_raw_fd(rec3.fds[0usize])
    let s2 = read_all_raw_fd(rec3.fds[1usize])
    let s3 = read_all_raw_fd(rec3.fds[2usize])
    let _ = unsafe {{ syscall(SYS_CLOSE, rec3.fds[0usize]) }}
    let _ = unsafe {{ syscall(SYS_CLOSE, rec3.fds[1usize]) }}
    let _ = unsafe {{ syscall(SYS_CLOSE, rec3.fds[2usize]) }}
    if !ok_all || s1 != "ALPHA_1" || s2 != "BETA_2" || s3 != "GAMMA_3" {{
      fail IoError(code: 1, message: "multi-FD content or CLOEXEC mismatch")
    }}

    /* 3. Truncated max_fds = 1 when 3 FDs sent -> must NOT leak excess FDs! */
    let t1 = memfd_sealed("t1", "T1")?
    let t2 = memfd_sealed("t2", "T2")?
    let t3 = memfd_sealed("t3", "T3")?
    var fds_tr: List[I32] = List.empty()
    (inout fds_tr).push(t1)
    (inout fds_tr).push(t2)
    (inout fds_tr).push(t3)
    let hdr_tr = Bytes.from_string("TR")
    let _ = a.send_with_fds(hdr_tr, fds_tr)?
    let _ = unsafe {{ syscall(SYS_CLOSE, t1) }}
    let _ = unsafe {{ syscall(SYS_CLOSE, t2) }}
    let _ = unsafe {{ syscall(SYS_CLOSE, t3) }}
    let rec_tr = b.recv_with_fds(64usize, 1usize)?
    var ti: USize = 0usize
    while ti < rec_tr.fds.len() {{
      let _ = unsafe {{ syscall(SYS_CLOSE, rec_tr.fds[ti]) }}
      ti += 1usize
    }}
    if rec_tr.fds.len() > 1usize || !rec_tr.cmsg_truncated {{
      fail IoError(code: 1, message: "expected cmsg_truncated=true and <= 1 fd")
    }}

    /* 4. Adversarial input validation */
    let bad_empty: Bytes = Bytes.empty()
    match a.send_with_fds(bad_empty, fds_out) {{
      .ok(_) {{ fail IoError(code: 1, message: "empty data + fds should fail") }}
      .err(e) {{ if e.code != 22 {{ fail IoError(code: 1, message: "expected EINVAL") }} }}
    }}
    var bad_fds: List[I32] = List.empty()
    (inout bad_fds).push(-5i32)
    match a.send_with_fds(hdr, bad_fds) {{
      .ok(_) {{ fail IoError(code: 1, message: "negative fd should fail") }}
      .err(e) {{ if e.code != 9 {{ fail IoError(code: 1, message: "expected EBADF") }} }}
    }}
  }}
  let fd1 = count_open_fds()
  if fd1 != fd0 {{
    fail IoError(code: 1, message: "FD leak after SCM_RIGHTS: " + String.from_u64(to_u64(fd0)) + " vs " + String.from_u64(to_u64(fd1)))
  }}

  /* 5. Adversarial malformed cmsg buffers (truncated, bogus len, wrap) */
  let c0 = Bytes.empty()
  if parse_scm_rights_cmsg(c0).len() != 0usize {{ fail IoError(code: 1, message: "c0") }}
  var c1 = Bytes.empty()
  var k: Int = 0
  while k < 24 {{
    (inout c1).push(0xffu8)
    k += 1
  }}
  if parse_scm_rights_cmsg(c1).len() != 0usize {{ fail IoError(code: 1, message: "c1 wrap len") }}
  var c2 = Bytes.empty()
  /* cmsg_len = 15 (< 16) */
  (inout c2).push(15u8)
  k = 1
  while k < 24 {{ (inout c2).push(0u8); k += 1 }}
  if parse_scm_rights_cmsg(c2).len() != 0usize {{ fail IoError(code: 1, message: "c2 short len") }}
  /* Valid 1-fd cmsg (len=20, level=1, type=1, fd=77) + trailing truncated 8 bytes */
  var c3 = Bytes.empty()
  (inout c3).push(20u8); (inout c3).push(0u8); (inout c3).push(0u8); (inout c3).push(0u8)
  (inout c3).push(0u8); (inout c3).push(0u8); (inout c3).push(0u8); (inout c3).push(0u8)
  (inout c3).push(1u8); (inout c3).push(0u8); (inout c3).push(0u8); (inout c3).push(0u8)
  (inout c3).push(1u8); (inout c3).push(0u8); (inout c3).push(0u8); (inout c3).push(0u8)
  (inout c3).push(77u8); (inout c3).push(0u8); (inout c3).push(0u8); (inout c3).push(0u8)
  (inout c3).push(0u8); (inout c3).push(0u8); (inout c3).push(0u8); (inout c3).push(0u8)
  (inout c3).push(99u8); (inout c3).push(0u8); (inout c3).push(0u8); (inout c3).push(0u8)
  let parsed = parse_scm_rights_cmsg(c3)
  if parsed.len() != 1usize || parsed[0usize] != 77i32 {{
    fail IoError(code: 1, message: "c3 valid+trailing failed")
  }}
  println("SCM_RIGHTS_OK")
}}

fn test_datagram(da: String, db: String) io fails IoError -> Unit {{
  let fd0 = count_open_fds()
  if true {{
    let sa = UnixDatagram.bind(da)?
    let sb = UnixDatagram.bind(db)?
    if !has_cloexec(sa.as_raw_fd()) || !has_cloexec(sb.as_raw_fd()) {{
      fail IoError(code: 1, message: "dgram missing CLOEXEC")
    }}
    let m1 = Bytes.from_string("DGRAM_FS_HELLO")
    let _ = sa.send_to(m1, db)?
    let r1 = sb.recv_from(128usize)?
    if r1.data.as_string() != "DGRAM_FS_HELLO" || r1.peer_path != da || r1.peer_is_abstract {{
      fail IoError(code: 1, message: "dgram fs recv_from mismatch: " + r1.peer_path)
    }}
    sb.connect(da)?
    let m2 = Bytes.from_string("DGRAM_CONN_REPLY")
    let _ = sb.send(m2)?
    let r2 = sa.recv(128usize)?
    if r2.as_string() != "DGRAM_CONN_REPLY" {{
      fail IoError(code: 1, message: "dgram connect/recv mismatch")
    }}
  }}
  let abs_a = "sweat-dg-a-" + String.from_int(pid())
  let abs_b = "sweat-dg-b-" + String.from_int(pid())
  if true {{
    let xa = UnixDatagram.bind_abstract(abs_a)?
    let xb = UnixDatagram.bind_abstract(abs_b)?
    let ma = Bytes.from_string("DGRAM_ABS")
    let _ = xa.send_to_abstract(ma, abs_b)?
    let ra = xb.recv_from(128usize)?
    if ra.data.as_string() != "DGRAM_ABS" || !ra.peer_is_abstract || ra.peer_path != abs_a {{
      fail IoError(code: 1, message: "dgram abstract mismatch: " + ra.peer_path)
    }}
  }}
  /* Stress loop for FD leak check */
  var it: Int = 0
  while it < 15 {{
    let (p0, p1) = UnixStream.pair()?
    let _ = p0.as_raw_fd()
    let _ = p1.as_raw_fd()
    it += 1
  }}
  let fd1 = count_open_fds()
  if fd1 != fd0 {{
    fail IoError(code: 1, message: "FD leak in UnixDatagram / pair loop")
  }}
  /* NUL-byte and overlong path rejection */
  match UnixListener.bind("bad" + String.from_byte(0u8) + "path") {{
    .ok(_) {{ fail IoError(code: 1, message: "NUL path must fail") }}
    .err(e) {{ if e.code != 22 {{ fail IoError(code: 1, message: "expected EINVAL for NUL") }} }}
  }}
  /* Explicit double-close + Drop idempotency */
  if true {{
    let (dc0, dc1) = UnixStream.pair()?
    var m0 = dc0
    var m1 = dc1
    (inout m0).close()
    (inout m0).close()
    (inout m1).close()
  }}
  println("DGRAM_OK")
}}

fn run_all() io fails IoError -> Unit {{
  test_stream_and_abstract("{sock_path}")?
  test_scm_rights_and_pair()?
  test_datagram("{dgram_a}", "{dgram_b}")?
}}

fn main() io -> Unit {{
  match run_all() {{
    .ok(_) {{}}
    .err(e) {{
      println("ERR:" + String.from_int(e.code) + ":" + e.message)
      std.rt.exit(1i32)
    }}
  }}
  let live = heap_live_count()
  println("LIVE=" + String.from_u64(live))
  if live != 0u64 {{
    std.rt.exit(2i32)
  }}
}}
'''
    ok, out, err = compile_and_run(sweat_bin, td, "test_std_unix", src)
    check(ok, "std.unix compiles (0 PT_INTERP, NX stack) and runs cleanly", err)
    if ok:
        check("STREAM_ABS_OK" in out, "UnixListener/UnixStream fs + abstract + SO_PEERCRED + nonblocking + timeout + Drop")
        check("SCM_RIGHTS_OK" in out, "UnixStream.pair + live SCM_RIGHTS memfd_sealed + multi-FD + FD_CLOEXEC + truncation + malformed cmsg")
        check("DGRAM_OK" in out, "UnixDatagram fs & abstract send_to/recv_from/connect + 0 FD leaks + NUL path rejection")
        check("LIVE=0" in out, "std.unix heap_live_count() == 0", out)


def test_std_proc(sweat_bin, td):
    print("\n=== 2. std.proc — Command/Child, Pipes, ExitStatus, Zombies, POSIX Signals & SignalFd ===")
    cwd_dir = os.path.join(td, "proc_cwd")
    os.makedirs(cwd_dir, exist_ok=True)
    real_cwd = os.path.realpath(cwd_dir)

    src = f'''module main
use std.io (println)
use std.fs (read_dir)
use std.rt (syscall, heap_live_count, ptr_from_int, to_i32, to_u32, to_u64)
use std.os (getuid, TempFile)
use std.unix (UnixStream)
use std.proc (
  pid, sleep_ms, Command, Child, ExitStatus,
  SignalFd, SignalInfo, sig_mask, kill_pid, ignore_sigpipe,
  SIGTERM, SIGKILL, SIGUSR1, SIGPIPE
)
@cfg(all(target_arch = "aarch64", not(target_os = "linux")))
const SYS_WRITE: Int = 64
@cfg(not(all(target_arch = "aarch64", not(target_os = "linux"))))
const SYS_WRITE: Int = 1
@cfg(all(target_arch = "aarch64", not(target_os = "linux")))
const SYS_PIPE2: Int = 59
@cfg(not(all(target_arch = "aarch64", not(target_os = "linux"))))
const SYS_PIPE2: Int = 293
@cfg(all(target_arch = "aarch64", not(target_os = "linux")))
const SYS_CLOSE: Int = 57
@cfg(not(all(target_arch = "aarch64", not(target_os = "linux"))))
const SYS_CLOSE: Int = 3
@cfg(all(target_arch = "aarch64", not(target_os = "linux")))
const SYS_DUP3: Int = 24
@cfg(not(all(target_arch = "aarch64", not(target_os = "linux"))))
const SYS_DUP3: Int = 292
@cfg(all(target_arch = "aarch64", not(target_os = "linux")))
const SYS_WAIT4: Int = 260
@cfg(not(all(target_arch = "aarch64", not(target_os = "linux"))))
const SYS_WAIT4: Int = 61
@cfg(all(target_arch = "aarch64", not(target_os = "linux")))
const SYS_FCNTL: Int = 25
@cfg(not(all(target_arch = "aarch64", not(target_os = "linux"))))
const SYS_FCNTL: Int = 72
{FD_HELPER}

fn test_command_full(work_dir: String) io fails IoError -> Unit {{
  let fd0 = count_open_fds()
  if true {{
    var cmd = Command.new("/bin/sh")
    var extra: List[String] = List.empty()
    (inout extra).push("-c")
    (inout extra).push("read line; printf 'OUT:%s:%s:%s' \\"$line\\" \\"$SWEAT_ENV_KEY\\" \\"$(pwd)\\"; printf 'ERR:%s' \\"$line\\" >&2")
    (inout cmd).args(extra)
    (inout cmd).env("SWEAT_ENV_KEY", "ZERO_LIBC_ENV")
    (inout cmd).cwd(work_dir)
    (inout cmd).stdin_pipe()
    (inout cmd).stdout_pipe()
    (inout cmd).stderr_pipe()
    (inout cmd).setsid()

    var child = cmd.spawn_child()?
    if child.pid <= 0i32 {{ fail IoError(code: 1, message: "bad child pid") }}
    if !has_cloexec(child.stdin_fd) || !has_cloexec(child.stdout_fd) || !has_cloexec(child.stderr_fd) {{
      fail IoError(code: 1, message: "child pipe FDs missing FD_CLOEXEC")
    }}
    let inp = Bytes.from_string("HELLO_CHILD\\n")
    child.write_stdin(inp)?
    (inout child).close_stdin()

    let out_b = (inout child).read_stdout_all()?
    let err_b = (inout child).read_stderr_all()?
    let st = (inout child).wait()?
    if !st.success() || st.code != 0i32 || st.signal != 0i32 {{
      fail IoError(code: 1, message: "expected exit 0")
    }}
    let expected_out = "OUT:HELLO_CHILD:ZERO_LIBC_ENV:" + work_dir
    if out_b.as_string() != expected_out {{
      fail IoError(code: 1, message: "stdout mismatch: " + out_b.as_string() + " != " + expected_out)
    }}
    if err_b.as_string() != "ERR:HELLO_CHILD" {{
      fail IoError(code: 1, message: "stderr mismatch: " + err_b.as_string())
    }}
  }}

  /* Feed a live pipe only after checking would-block. */
  if true {{
    var cat = Command.new("/bin/cat")
    (inout cat).stdin_pipe()
    (inout cat).stdout_pipe()
    var child = cat.spawn_child()?
    let pending = child.try_read_stdout(3usize)?
    assert !pending.is_some()
    match child.try_read_stdout(0usize) {{ .err(e) {{ assert e.code == 22 }} .ok(_) {{ assert false }} }}
    child.write_stdin_str("abcdef")?
    var text = ""
    for _ in 0..500 {{
      let next = child.try_read_stdout(3usize)?
      match next {{
        .some(chunk) {{ assert chunk.len() <= 3usize; text = text + chunk.as_string() }}
        .none {{ sleep_ms(2u64) }}
      }}
      if text == "abcdef" {{ break }}
    }}
    assert text == "abcdef"
    (inout child).close_stdin()
    let status = (inout child).wait()?
    assert status.success()
    let end = child.try_read_stdout(3usize)?
    match end {{ .some(chunk) {{ assert chunk.len() == 0usize }} .none {{ assert false }} }}
    let rest = (inout child).read_stdout_all()?
    assert rest.len() == 0usize
    match child.try_read_stdout(3usize) {{ .err(e) {{ assert e.code == 9 }} .ok(_) {{ assert false }} }}
  }}

  /* Non-zero exit code */
  if true {{
    var c2 = Command.new("/bin/sh")
    (inout c2).arg("-c")
    (inout c2).arg("exit 42")
    var ch2 = c2.spawn_child()?
    let st2 = (inout ch2).wait()?
    if st2.success() || st2.code != 42i32 || st2.signal != 0i32 {{
      fail IoError(code: 1, message: "expected exit code 42")
    }}
    /* kill after wait() is safe no-op (prevents recycled-PID kill) */
    ch2.kill(SIGKILL)?
    /* '=' in env key rejected */
    var bad_env = Command.new("/bin/true")
    (inout bad_env).env("BAD=KEY", "VAL")
    match bad_env.spawn_child() {{
      .ok(_) {{ fail IoError(code: 1, message: "env key with '=' must fail") }}
      .err(e) {{ if e.code != 22 {{ fail IoError(code: 1, message: "expected EINVAL") }} }}
    }}
  }}

  /* try_wait + kill(SIGTERM) */
  if true {{
    var c3 = Command.new("/bin/sleep")
    (inout c3).arg("30")
    var ch3 = c3.spawn_child()?
    match (inout ch3).try_wait()? {{
      .some(_) {{ fail IoError(code: 1, message: "sleep should still be running") }}
      .none {{}}
    }}
    ch3.kill(SIGTERM)?
    let st3 = (inout ch3).wait()?
    if st3.success() || st3.signal != SIGTERM {{
      fail IoError(code: 1, message: "expected SIGTERM signal=" + String.from_int(std.rt.to_int(st3.signal)))
    }}
  }}

  /* Non-existent exe -> clean ENOENT error, ZERO zombie, ZERO FD leak */
  if true {{
    var c4 = Command.new("/nonexistent/sweat_no_such_binary_98765")
    (inout c4).stdin_pipe()
    (inout c4).stdout_pipe()
    (inout c4).stderr_pipe()
    match c4.spawn_child() {{
      .ok(_) {{ fail IoError(code: 1, message: "nonexistent exe must fail") }}
      .err(e) {{
        if e.code != 2 {{ fail IoError(code: 1, message: "expected ENOENT=2, got " + String.from_int(e.code)) }}
      }}
    }}
    /* Check zero unreaped zombie children (wait4(-1, NULL, WNOHANG, NULL) == -ECHILD (-10)) */
    let zr = unsafe {{ syscall(SYS_WAIT4, -1, ptr_from_int(0usize), 1, ptr_from_int(0usize)) }}
    if zr != -10 {{
      fail IoError(code: 1, message: "zombie child leaked after failed spawn! wait4=" + String.from_int(zr))
    }}
  }}

  /* Bad cwd -> clean ENOENT error, ZERO zombie */
  if true {{
    var c5 = Command.new("/bin/true")
    (inout c5).cwd("/nonexistent_sweat_cwd_98765")
    match c5.spawn_child() {{
      .ok(_) {{ fail IoError(code: 1, message: "bad cwd must fail") }}
      .err(e) {{
        if e.code != 2 {{ fail IoError(code: 1, message: "expected ENOENT=2 for bad cwd") }}
      }}
    }}
    let zr = unsafe {{ syscall(SYS_WAIT4, -1, ptr_from_int(0usize), 1, ptr_from_int(0usize)) }}
    if zr != -10 {{
      fail IoError(code: 1, message: "zombie leaked after bad cwd")
    }}
  }}

  /* Drop closes unconsumed pipe FDs without leaking */
  var it: Int = 0
  while it < 6 {{
    var c6 = Command.new("/bin/true")
    (inout c6).stdin_pipe()
    (inout c6).stdout_pipe()
    (inout c6).stderr_pipe()
    var ch6 = c6.spawn_child()?
    let _ = (inout ch6).wait()?
    it += 1
  }}

  let fd1 = count_open_fds()
  if fd1 != fd0 {{
    fail IoError(code: 1, message: "FD leak in Command/Child: " + String.from_u64(to_u64(fd0)) + " vs " + String.from_u64(to_u64(fd1)))
  }}

  /* Adversarial FD aliasing & stdio clobbering tests (Repro A, B, C) */
  if true {{
    /* Repro A: stdin_fd(1) + stdout_fd(2) + stderr_fd(1) */
    let saved1 = unsafe {{ syscall(SYS_FCNTL, 1, 1030, 10) }}
    let saved2 = unsafe {{ syscall(SYS_FCNTL, 2, 1030, 10) }}
    if saved1 < 0 || saved2 < 0 {{ fail IoError(code: 1, message: "save fd 1/2 failed") }}
    let f1 = TempFile.new("sweat-ra1")?
    let f2 = TempFile.new("sweat-ra2")?
    f1.write_string("FROM_FD1\\n")?
    f1.seek_start()?
    let _ = unsafe {{ syscall(SYS_DUP3, f1.as_raw_fd(), 1, 0) }}
    let _ = unsafe {{ syscall(SYS_DUP3, f2.as_raw_fd(), 2, 0) }}
    var ca = Command.new("/bin/sh")
    (inout ca).arg("-c")
    (inout ca).arg("read line; printf 'OUT:%s' \\"$line\\"; printf 'ERR:%s' \\"$line\\" >&2")
    (inout ca).stdin_fd(1i32)
    (inout ca).stdout_fd(2i32)
    (inout ca).stderr_fd(1i32)
    let ra_res = ca.spawn_child()
    let _ = unsafe {{ syscall(SYS_DUP3, saved1, 1, 0) }}
    let _ = unsafe {{ syscall(SYS_DUP3, saved2, 2, 0) }}
    let _ = unsafe {{ syscall(SYS_CLOSE, saved1) }}
    let _ = unsafe {{ syscall(SYS_CLOSE, saved2) }}
    var ch_a = ra_res?
    let st_a = (inout ch_a).wait()?
    if !st_a.success() {{ fail IoError(code: 1, message: "Repro A child failed") }}
    let d1 = f1.read_all()?
    let d2 = f2.read_all()?
    if d2.as_string() != "OUT:FROM_FD1" || !d1.as_string().contains("ERR:FROM_FD1") {{
      fail IoError(code: 1, message: "Repro A output mismatch: f1=" + d1.as_string() + " f2=" + d2.as_string())
    }}

    /* Repro B: target file on fd 0 + stdin_pipe() + stdout_fd(0) + stderr_fd(0) */
    let saved0 = unsafe {{ syscall(SYS_FCNTL, 0, 1030, 10) }}
    if saved0 < 0 {{ fail IoError(code: 1, message: "save fd 0 failed") }}
    let fb = TempFile.new("sweat-rb")?
    let _ = unsafe {{ syscall(SYS_DUP3, fb.as_raw_fd(), 0, 0) }}
    var cb = Command.new("/bin/sh")
    (inout cb).arg("-c")
    (inout cb).arg("read line; printf 'OUT:%s\\n' \\"$line\\"; printf 'ERR:%s\\n' \\"$line\\" >&2")
    (inout cb).stdin_pipe()
    (inout cb).stdout_fd(0i32)
    (inout cb).stderr_fd(0i32)
    let rb_res = cb.spawn_child()
    let _ = unsafe {{ syscall(SYS_DUP3, saved0, 0, 0) }}
    let _ = unsafe {{ syscall(SYS_CLOSE, saved0) }}
    var ch_b = rb_res?
    ch_b.write_stdin_str("PIPE_OK\\n")?
    (inout ch_b).close_stdin()
    let st_b = (inout ch_b).wait()?
    if !st_b.success() {{ fail IoError(code: 1, message: "Repro B child failed") }}
    let db = fb.read_all()?
    let dbs = db.as_string()
    if !dbs.contains("OUT:PIPE_OK") || !dbs.contains("ERR:PIPE_OK") {{
      fail IoError(code: 1, message: "Repro B lost output: " + dbs)
    }}

    /* Repro C: inherited fd 0 + stdout_fd(0) (must NOT close inherited fd 0!) */
    let saved0c = unsafe {{ syscall(SYS_FCNTL, 0, 1030, 10) }}
    if saved0c < 0 {{ fail IoError(code: 1, message: "save fd 0c failed") }}
    let fc = TempFile.new("sweat-rc")?
    fc.write_string("INHERIT_FD0\\n")?
    fc.seek_start()?
    let _ = unsafe {{ syscall(SYS_DUP3, fc.as_raw_fd(), 0, 0) }}
    var cc = Command.new("/bin/sh")
    (inout cc).arg("-c")
    (inout cc).arg("read line; printf 'GOT:%s' \\"$line\\"")
    (inout cc).stdout_fd(0i32)
    let rc_res = cc.spawn_child()
    let _ = unsafe {{ syscall(SYS_DUP3, saved0c, 0, 0) }}
    let _ = unsafe {{ syscall(SYS_CLOSE, saved0c) }}
    var ch_c = rc_res?
    let st_c = (inout ch_c).wait()?
    if !st_c.success() {{ fail IoError(code: 1, message: "Repro C child failed") }}
    let dc = fc.read_all()?
    if !dc.as_string().contains("GOT:INHERIT_FD0") {{
      fail IoError(code: 1, message: "Repro C inherited fd 0 clobbered: " + dc.as_string())
    }}
  }}
  let fd2 = count_open_fds()
  if fd2 != fd0 {{
    fail IoError(code: 1, message: "FD leak after aliasing repros: " + String.from_u64(to_u64(fd0)) + " vs " + String.from_u64(to_u64(fd2)))
  }}
  println("COMMAND_OK")
}}

fn test_signals() io fails IoError -> Unit {{
  let fd0 = count_open_fds()
  /* ignore_sigpipe survives write to closed pipe */
  ignore_sigpipe()?
  if true {{
    let fds = unsafe {{ std.rt.heap_alloc(8usize) }}
    let _ = unsafe {{ syscall(SYS_PIPE2, fds, 524288) }}
    let rfd_u = unsafe {{ std.rt.load_u32(fds, 0usize) }}
    let wfd_u = unsafe {{ std.rt.load_u32(fds, 4usize) }}
    unsafe {{ std.rt.heap_free(fds) }}
    let _ = unsafe {{ syscall(SYS_CLOSE, to_i32(rfd_u)) }}
    let b = unsafe {{ std.rt.heap_alloc(4usize) }}
    let wr = unsafe {{ syscall(SYS_WRITE, to_i32(wfd_u), b, 4usize) }}
    unsafe {{ std.rt.heap_free(b) }}
    let _ = unsafe {{ syscall(SYS_CLOSE, to_i32(wfd_u)) }}
    if wr != -32 {{
      fail IoError(code: 1, message: "expected -EPIPE (-32) after ignore_sigpipe")
    }}
  }}

  /* SignalFd live SIGUSR1 test */
  if true {{
    let sfd = SignalFd.new(sig_mask(SIGUSR1))?
    if !has_cloexec(sfd.as_raw_fd()) {{ fail IoError(code: 1, message: "SignalFd missing FD_CLOEXEC") }}
    match sfd.read_signal()? {{
      .some(_) {{ fail IoError(code: 1, message: "unexpected initial signal") }}
      .none {{}}
    }}
    let my_pid = to_i32(pid())
    kill_pid(my_pid, SIGUSR1)?
    match sfd.read_signal()? {{
      .some(info) {{
        if info.signo != 10u32 || info.pid != to_u32(my_pid) || info.uid != getuid() {{
          fail IoError(code: 1, message: "signalfd_siginfo mismatch")
        }}
      }}
      .none {{ fail IoError(code: 1, message: "expected SIGUSR1 from SignalFd") }}
    }}
    match sfd.read_signal()? {{
      .some(_) {{ fail IoError(code: 1, message: "expected drained SignalFd") }}
      .none {{}}
    }}
  }}

  let fd1 = count_open_fds()
  if fd1 != fd0 {{
    fail IoError(code: 1, message: "FD leak in signals/SignalFd")
  }}
  println("SIGNALS_OK")
}}

fn run_all() io fails IoError -> Unit {{
  test_command_full("{real_cwd}")?
  test_signals()?
}}

fn main() io -> Unit {{
  match run_all() {{
    .ok(_) {{}}
    .err(e) {{
      println("ERR:" + String.from_int(e.code) + ":" + e.message)
      std.rt.exit(1i32)
    }}
  }}
  let live = heap_live_count()
  println("LIVE=" + String.from_u64(live))
  if live != 0u64 {{
    std.rt.exit(2i32)
  }}
}}
'''
    ok, out, err = compile_and_run(sweat_bin, td, "test_std_proc", src)
    check(ok, "std.proc compiles (0 PT_INTERP, NX stack) and runs cleanly", err)
    if ok:
        check("COMMAND_OK" in out, "Command/Child pipes, env, cwd, setsid, exit code, try_wait, SIGTERM, ENOENT/0-zombies, Drop")
        check("SIGNALS_OK" in out, "ignore_sigpipe + kill_pid + live SignalFd SIGUSR1 exact signalfd_siginfo")
        check("LIVE=0" in out, "std.proc heap_live_count() == 0", out)


def test_can_write(sweat_bin, td):
    print("\n=== std.fs access checks without opening the target ===")
    src = r'''module main

use std.env (arg_count)
use std.fs (can_execute, can_write)
use std.io (println)
use std.rt (heap_live_count)

fn main() io {
  let before = heap_live_count()
  assert can_execute(".") && can_execute("run") && can_execute("exec-link")
  assert !can_execute("owned") && !can_execute("link") && !can_execute("loop")
  assert !can_execute("") && !can_execute("run\0tail") && !can_execute("dangling")
  if arg_count() > 1usize {
    assert !can_write("owned")
    assert heap_live_count() == before
    return
  }
  assert can_write(".") && can_write("owned") && can_write("link")
  assert can_write("pipe")
  assert !can_write("") && !can_write("missing") && !can_write("dangling")
  assert !can_write("owned\0suffix") && !can_write("owned\0")
  assert !can_write("loop")
  if can_write("readonly") { println("yes") } else { println("no") }
  assert heap_live_count() == before
}'''
    exe, error = compile_sweat(sweat_bin, td, "can_write", src, ["--release", "--forbid-unsafe"])
    check(not error, "can_write builds without caller unsafe", error)
    if error:
        return
    with tempfile.TemporaryDirectory(dir=td) as root:
        owned = os.path.join(root, "owned")
        readonly = os.path.join(root, "readonly")
        for path in (owned, readonly):
            with open(path, "wb") as f:
                f.write(b"untouched")
        os.chmod(readonly, 0o400)
        os.chmod(owned, 0o600)
        with open(os.path.join(root, "run"), "wb") as f:
            os.fchmod(f.fileno(), 0o700)
        os.symlink("run", os.path.join(root, "exec-link"))
        os.symlink("owned", os.path.join(root, "link"))
        os.symlink("missing", os.path.join(root, "dangling"))
        os.symlink("loop", os.path.join(root, "loop"))
        os.mkfifo(os.path.join(root, "pipe"), 0o600)
        # A privileged process can have write access despite the mode bits.
        expected = "yes" if os.access(readonly, os.W_OK, effective_ids=True) else "no"
        result = run_cmd([exe], cwd=root, timeout=5)
        check(result.returncode == 0 and result.stdout.strip() == expected,
              "effective permissions, FIFO, symlinks, NUL rejection and heap balance",
              result.stdout + result.stderr)
        if shutil.which("strace"):
            for err in ("ENOSYS", "EPERM"):
                result = run_cmd(["strace", "-qq", "-e", "trace=faccessat2",
                                  "-e", f"inject=faccessat2:error={err}", exe, "restricted"],
                                 cwd=root, timeout=5)
                check(result.returncode == 0 and err in result.stderr,
                      f"only execute checks fall back on faccessat2 {err}", result.stderr)
        with open(owned, "rb") as f:
            check(f.read() == b"untouched" and not os.path.lexists(os.path.join(root, "missing")),
                  "the probe neither truncates nor creates files")


def test_std_os(sweat_bin, td):
    print("\n=== 3. std.os — PTY, inotify, flock, mmap, poll/TimerFd/EventFd, FS/TempDir/TempFile, Netlink ===")
    sentinel_file = os.path.join(td, "external_sentinel.txt")
    sentinel_dir = os.path.join(td, "external_sentinel_dir")
    sentinel_nested = os.path.join(sentinel_dir, "precious.txt")
    os.makedirs(sentinel_dir, exist_ok=True)
    with open(sentinel_file, "w") as f:
        f.write("DO_NOT_DELETE_FILE")
    with open(sentinel_nested, "w") as f:
        f.write("DO_NOT_DELETE_DIR_CONTENT")

    my_uid = os.getuid()
    my_euid = os.geteuid()
    my_gid = os.getgid()
    my_egid = os.getegid()

    src = f'''module main
use std.io (println, BufReader)
use std.fs (read_dir, write_string, read_to_string, remove_file, exists, is_symlink, mkdir_all, symlink_metadata, file_identity, NewFile, read_dir_no_follow)
use std.rt (syscall, heap_alloc, heap_free, heap_live_count, load_u8, load_u32, store_u8, to_i32, to_u32, to_u64, to_usize)
use std.core (cstr_alloc)
use std.proc (Command)
use std.os (
  openpty, Pty, pty_set_winsize, pty_get_winsize, termios_get, termios_set, termios_set_raw,
  isatty, ioctl_raw, TIOCGWINSZ,
  Inotify, InotifyEvent, IN_CREATE, IN_MODIFY, IN_DELETE, IN_CLOSE_WRITE, parse_inotify_events,
  flock_fd, LOCK_EX, LOCK_NB, LOCK_UN,
  mmap_anon, munmap_raw, madvise_dontneed, PROT_READ, PROT_WRITE,
  PollFd, POLLIN, poll_fds, poll_fd, write_fd, TimerFd, EventFd,
  chmod, chown, symlink, rename_path, rename_noreplace, statvfs,
  getuid, geteuid, getgid, getegid, getppid, prctl, getrlimit_nofile,
  TempDir, TempFile,
  netlink_list_interfaces, parse_netlink_rtm_newlink, interface_ipv4, interface_ipv4_cidr,
  IFF_TUN, IFF_TAP, IFF_NO_PI, TUNSETIFF
)
@cfg(all(target_arch = "aarch64", not(target_os = "linux")))
const SYS_OPENAT: Int = 56
@cfg(not(all(target_arch = "aarch64", not(target_os = "linux"))))
const SYS_OPENAT: Int = 257
@cfg(all(target_arch = "aarch64", not(target_os = "linux")))
const SYS_NEWFSTATAT: Int = 79
@cfg(not(all(target_arch = "aarch64", not(target_os = "linux"))))
const SYS_NEWFSTATAT: Int = 262
@cfg(all(target_arch = "aarch64", not(target_os = "linux")))
const SYS_UNLINKAT: Int = 35
@cfg(not(all(target_arch = "aarch64", not(target_os = "linux"))))
const SYS_UNLINKAT: Int = 263
@cfg(all(target_arch = "aarch64", not(target_os = "linux")))
const SYS_CLOSE: Int = 57
@cfg(not(all(target_arch = "aarch64", not(target_os = "linux"))))
const SYS_CLOSE: Int = 3
@cfg(all(target_arch = "aarch64", not(target_os = "linux")))
const SYS_FCNTL: Int = 25
@cfg(not(all(target_arch = "aarch64", not(target_os = "linux"))))
const SYS_FCNTL: Int = 72
@cfg(all(target_arch = "aarch64", not(target_os = "linux")))
const ST_MODE_OFF: USize = 16usize
@cfg(not(all(target_arch = "aarch64", not(target_os = "linux"))))
const ST_MODE_OFF: USize = 24usize
{FD_HELPER}

fn stat_mode_perm(path: String) io fails IoError -> U32 {{
  let cp = unsafe {{ cstr_alloc(path) }}
  let sb = unsafe {{ heap_alloc(144usize) }}
  let r = unsafe {{ syscall(SYS_NEWFSTATAT, -100, cp, sb, 256) }}
  let m = unsafe {{ load_u32(sb, ST_MODE_OFF) }}
  unsafe {{
    heap_free(cp)
    heap_free(sb)
  }}
  if r < 0 {{ fail IoError(code: 0 - r, message: "lstat failed") }}
  m & 511u32
}}

fn test_pty_live() io fails IoError -> Unit {{
  let fd0 = count_open_fds()
  if true {{
    var pty = openpty(24u16, 80u16)?
    if !has_cloexec(pty.master_fd) || !has_cloexec(pty.slave_fd) {{
      fail IoError(code: 1, message: "PTY FDs missing FD_CLOEXEC")
    }}
    if !pty.slave_path.starts_with("/dev/pts/") {{
      fail IoError(code: 1, message: "unexpected slave_path: " + pty.slave_path)
    }}
    if !isatty(pty.slave_fd) {{
      fail IoError(code: 1, message: "isatty(slave_fd) should be true")
    }}
    let ws1 = pty_get_winsize(pty.master_fd)?
    if ws1.rows != 24u16 || ws1.cols != 80u16 {{
      fail IoError(code: 1, message: "initial winsize mismatch")
    }}
    pty.set_winsize(40u16, 120u16)?
    let ws2 = pty_get_winsize(pty.master_fd)?
    if ws2.rows != 40u16 || ws2.cols != 120u16 {{
      fail IoError(code: 1, message: "updated winsize mismatch")
    }}
    /* termios_set_raw and restore */
    let orig = termios_set_raw(pty.slave_fd)?
    let raw_t = termios_get(pty.slave_fd)?
    if (raw_t.c_lflag & 0x804bu32) != 0u32 {{
      fail IoError(code: 1, message: "termios_set_raw did not clear lflag")
    }}
    termios_set(pty.slave_fd, orig)?

    /* unsafe ioctl_raw sanity check */
    let wsb = unsafe {{ heap_alloc(8usize) }}
    let ir = unsafe {{ ioctl_raw(pty.master_fd, TIOCGWINSZ, to_u64(std.rt.int_from_ptr(wsb))) }}
    unsafe {{ heap_free(wsb) }}
    if ir != 0 {{ fail IoError(code: 1, message: "ioctl_raw TIOCGWINSZ failed") }}

    /* LIVE PTY child shell: /bin/sh -c 'echo PTY_LIVE_OK' */
    var cmd = Command.new("/bin/sh")
    (inout cmd).arg("-c")
    (inout cmd).arg("echo PTY_LIVE_OK")
    (inout cmd).pty_slave(pty.slave_fd)
    var child = cmd.spawn_child()?
    (inout pty).close_slave()
    let out_b = pty.read_master_all()?
    let st = (inout child).wait()?
    if !st.success() {{
      fail IoError(code: 1, message: "PTY child shell failed")
    }}
    let out_s = out_b.as_string()
    if !out_s.contains("PTY_LIVE_OK") {{
      fail IoError(code: 1, message: "PTY output missing PTY_LIVE_OK: " + out_s)
    }}
  }}
  let fd1 = count_open_fds()
  if fd1 != fd0 {{
    fail IoError(code: 1, message: "FD leak in PTY test")
  }}
  println("PTY_OK")
}}

fn test_inotify() io fails IoError -> Unit {{
  let fd0 = count_open_fds()
  if true {{
    let td = TempDir.new("sweat-inot")?
    let inot = Inotify.new()?
    if !has_cloexec(inot.as_raw_fd()) {{ fail IoError(code: 1, message: "Inotify missing FD_CLOEXEC") }}
    if isatty(inot.as_raw_fd()) {{ fail IoError(code: 1, message: "inotify fd should not be isatty") }}
    let wd = inot.add_watch(td.path(), IN_CREATE | IN_MODIFY | IN_DELETE | IN_CLOSE_WRITE)?

    let f1 = td.path() + "/alpha.txt"
    let f2 = td.path() + "/beta.txt"
    write_string(f1, "v1")?
    write_string(f1, "v2_mod")?
    remove_file(f1)?
    write_string(f2, "b1")?
    remove_file(f2)?

    let evs = inot.read_events()?
    var saw_create_a = false
    var saw_modify_a = false
    var saw_delete_a = false
    var saw_create_b = false
    var saw_delete_b = false
    var i: USize = 0usize
    while i < evs.len() {{
      let ev = evs[i]
      if ev.name == "alpha.txt" && (ev.mask & IN_CREATE) != 0u32 {{ saw_create_a = true }}
      if ev.name == "alpha.txt" && (ev.mask & IN_MODIFY) != 0u32 {{ saw_modify_a = true }}
      if ev.name == "alpha.txt" && (ev.mask & IN_DELETE) != 0u32 {{ saw_delete_a = true }}
      if ev.name == "beta.txt" && (ev.mask & IN_CREATE) != 0u32 {{ saw_create_b = true }}
      if ev.name == "beta.txt" && (ev.mask & IN_DELETE) != 0u32 {{ saw_delete_b = true }}
      i += 1usize
    }}
    inot.rm_watch(wd)?
    if !saw_create_a || !saw_modify_a || !saw_delete_a || !saw_create_b || !saw_delete_b {{
      fail IoError(code: 1, message: "missing inotify events")
    }}
  }}
  let fd1 = count_open_fds()
  if fd1 != fd0 {{ fail IoError(code: 1, message: "FD leak in Inotify") }}

  /* Adversarial malformed inotify buffers */
  var bad = Bytes.empty()
  var k: Int = 0
  while k < 20 {{ (inout bad).push(0xffu8); k += 1 }}
  if parse_inotify_events(bad).len() != 0usize {{ fail IoError(code: 1, message: "malformed inotify should yield 0") }}
  /* Multi-event stream: event1 name="hi\\0\\0" (len=4) + event2 name="xy" (no NUL, len=2) + trailing 5 garbage bytes */
  var multi = Bytes.empty()
  /* ev1: wd=1, mask=0x100, cookie=0, len=4, "hi\\0\\0" */
  (inout multi).push(1u8); (inout multi).push(0u8); (inout multi).push(0u8); (inout multi).push(0u8)
  (inout multi).push(0u8); (inout multi).push(1u8); (inout multi).push(0u8); (inout multi).push(0u8)
  (inout multi).push(0u8); (inout multi).push(0u8); (inout multi).push(0u8); (inout multi).push(0u8)
  (inout multi).push(4u8); (inout multi).push(0u8); (inout multi).push(0u8); (inout multi).push(0u8)
  (inout multi).push(104u8); (inout multi).push(105u8); (inout multi).push(0u8); (inout multi).push(0u8)
  /* ev2: wd=2, mask=0x200, cookie=7, len=2, "xy" */
  (inout multi).push(2u8); (inout multi).push(0u8); (inout multi).push(0u8); (inout multi).push(0u8)
  (inout multi).push(0u8); (inout multi).push(2u8); (inout multi).push(0u8); (inout multi).push(0u8)
  (inout multi).push(7u8); (inout multi).push(0u8); (inout multi).push(0u8); (inout multi).push(0u8)
  (inout multi).push(2u8); (inout multi).push(0u8); (inout multi).push(0u8); (inout multi).push(0u8)
  (inout multi).push(120u8); (inout multi).push(121u8)
  /* trailing truncated bytes */
  (inout multi).push(9u8); (inout multi).push(9u8); (inout multi).push(9u8)
  let pevs = parse_inotify_events(multi)
  if pevs.len() != 2usize || pevs[0usize].name != "hi" || pevs[1usize].name != "xy" || pevs[1usize].cookie != 7u32 {{
    fail IoError(code: 1, message: "multi-event inotify parse failed")
  }}
  println("INOTIFY_OK")
}}

fn test_flock_mmap_poll_timers() io fails IoError -> Unit {{
  let fd0 = count_open_fds()
  /* flock_fd */
  if true {{
    let tf = TempFile.new("sweat-flk")?
    let cp = unsafe {{ cstr_alloc(tf.path()) }}
    let fd2 = unsafe {{ syscall(SYS_OPENAT, -100, cp, 2 | 524288, 0) }}
    unsafe {{ heap_free(cp) }}
    if fd2 < 0 {{ fail IoError(code: 0 - fd2, message: "reopen for flock failed") }}
    flock_fd(tf.as_raw_fd(), LOCK_EX | LOCK_NB)?
    match flock_fd(to_i32(fd2), LOCK_EX | LOCK_NB) {{
      .ok(_) {{
        let _ = unsafe {{ syscall(SYS_CLOSE, fd2) }}
        fail IoError(code: 1, message: "second LOCK_EX|LOCK_NB should fail EWOULDBLOCK")
      }}
      .err(e) {{
        if e.code != 11 {{
          let _ = unsafe {{ syscall(SYS_CLOSE, fd2) }}
          fail IoError(code: 1, message: "expected EWOULDBLOCK=11")
        }}
      }}
    }}
    flock_fd(tf.as_raw_fd(), LOCK_UN)?
    flock_fd(to_i32(fd2), LOCK_EX | LOCK_NB)?
    flock_fd(to_i32(fd2), LOCK_UN)?
    let _ = unsafe {{ syscall(SYS_CLOSE, fd2) }}
  }}

  /* mmap_anon + madvise_dontneed + munmap_raw */
  if true {{
    let p = unsafe {{ mmap_anon(8192usize, PROT_READ | PROT_WRITE)? }}
    unsafe {{
      store_u8(p, 0usize, 0xabu8)
      store_u8(p, 4096usize, 0xcdu8)
    }}
    let b0 = unsafe {{ load_u8(p, 0usize) }}
    let b1 = unsafe {{ load_u8(p, 4096usize) }}
    if b0 != 0xabu8 || b1 != 0xcdu8 {{
      unsafe {{ munmap_raw(p, 8192usize)? }}
      fail IoError(code: 1, message: "mmap write/read mismatch")
    }}
    unsafe {{ madvise_dontneed(p, 8192usize)? }}
    let z0 = unsafe {{ load_u8(p, 0usize) }}
    let z1 = unsafe {{ load_u8(p, 4096usize) }}
    unsafe {{ munmap_raw(p, 8192usize)? }}
    if z0 != 0u8 || z1 != 0u8 {{
      fail IoError(code: 1, message: "madvise_dontneed did not zero anonymous pages")
    }}
  }}

  /* EventFd + TimerFd + poll_fds */
  if true {{
    let efd = EventFd.new(0u32)?
    let tfd = TimerFd.new()?
    if !has_cloexec(efd.as_raw_fd()) || !has_cloexec(tfd.as_raw_fd()) {{
      fail IoError(code: 1, message: "EventFd/TimerFd missing FD_CLOEXEC")
    }}
    if efd.consume()? != 0u64 {{ fail IoError(code: 1, message: "initial eventfd not 0") }}
    if tfd.read_expirations()? != 0u64 {{ fail IoError(code: 1, message: "initial timerfd not 0") }}

    var packet = Bytes.empty()
    packet.push(99u8)
    packet.push(3u8)
    for _i in 0usize..7usize {{ packet.push(0u8) }}
    if write_fd(efd.as_raw_fd(), packet, 1usize)? != 8usize || efd.consume()? != 3u64 {{
      fail IoError(code: 1, message: "write_fd suffix mismatch")
    }}
    if write_fd(efd.as_raw_fd(), packet, packet.len())? != 0usize {{
      fail IoError(code: 1, message: "write_fd empty suffix")
    }}
    if write_fd(efd.as_raw_fd(), packet, 10usize).is_ok() || write_fd(-1i32, packet, 1usize).is_ok() {{
      fail IoError(code: 1, message: "write_fd invalid arguments")
    }}
    efd.signal(7u64)?
    efd.signal(5u64)?
    tfd.set_ms(20u64, 0u64)?

    var pfds: List[PollFd] = List.empty()
    (inout pfds).push(PollFd(fd: efd.as_raw_fd(), events: POLLIN, revents: 0u16))
    (inout pfds).push(PollFd(fd: tfd.as_raw_fd(), events: POLLIN, revents: 0u16))
    let res1 = poll_fds(pfds, 500i32)?
    if (res1[0usize].revents & POLLIN) == 0u16 {{
      fail IoError(code: 1, message: "poll_fds did not see EventFd POLLIN")
    }}
    let ec = efd.consume()?
    if ec != 12u64 || efd.consume()? != 0u64 {{
      fail IoError(code: 1, message: "EventFd consume count mismatch")
    }}

    let rev_t = poll_fd(tfd.as_raw_fd(), POLLIN, 500i32)?
    if (rev_t & POLLIN) == 0u16 {{
      fail IoError(code: 1, message: "poll_fd did not see TimerFd POLLIN")
    }}
    let exps = tfd.read_expirations()?
    if exps < 1u64 || tfd.read_expirations()? != 0u64 {{
      fail IoError(code: 1, message: "TimerFd read_expirations mismatch")
    }}
  }}
  let fd1 = count_open_fds()
  if fd1 != fd0 {{ fail IoError(code: 1, message: "FD leak in flock/mmap/poll/timer/eventfd") }}
  println("EVENTS_MEM_OK")
}}

fn test_fs_meta_and_temp(sent_file: String, sent_dir: String) io fails IoError -> Unit {{
  let fd0 = count_open_fds()
  if getuid() != {my_uid}u32 || geteuid() != {my_euid}u32 || getgid() != {my_gid}u32 || getegid() != {my_egid}u32 {{
    fail IoError(code: 1, message: "uid/gid mismatch")
  }}
  if getppid() <= 0i32 {{ fail IoError(code: 1, message: "bad ppid") }}
  let dumpable = unsafe {{ prctl(3i32, 0u64, 0u64, 0u64, 0u64)? }}
  if dumpable < 0 {{ fail IoError(code: 1, message: "prctl PR_GET_DUMPABLE failed") }}
  let rl = getrlimit_nofile()?
  if rl.cur == 0u64 || rl.max < rl.cur {{ fail IoError(code: 1, message: "getrlimit_nofile invalid") }}
  let sv = statvfs("/tmp")?
  if sv.bsize == 0u64 || sv.total_bytes == 0u64 || sv.free_bytes > sv.total_bytes {{
    fail IoError(code: 1, message: "statvfs /tmp invalid")
  }}

  /* TempFile: 0600 perms, O_CLOEXEC, read/write, Drop unlinks */
  var tf_path = ""
  if true {{
    let tf = TempFile.new("sweat-tf")?
    tf_path = tf.path()
    if !has_cloexec(tf.as_raw_fd()) {{ fail IoError(code: 1, message: "TempFile missing FD_CLOEXEC") }}
    let perm = stat_mode_perm(tf_path)?
    if perm != 384u32 {{ fail IoError(code: 1, message: "TempFile perm not 0600: " + String.from_u64(to_u64(perm))) }}
    tf.write_string("TEMPFILE_DATA")?
    let rd = tf.read_all()?
    if rd.as_string() != "TEMPFILE_DATA" {{ fail IoError(code: 1, message: "TempFile content mismatch") }}
  }}
  if exists(tf_path) {{
    fail IoError(code: 1, message: "TempFile was not unlinked on Drop!")
  }}

  /* TempDir: 0700 perms, chmod/chown/symlink/rename_path, AND symlink-safe Drop! */
  var td_path = ""
  if true {{
    let td = TempDir.new("sweat-td")?
    td_path = td.path()
    let dperm = stat_mode_perm(td_path)?
    if dperm != 448u32 {{ fail IoError(code: 1, message: "TempDir perm not 0700: " + String.from_u64(to_u64(dperm))) }}

    let fa = td_path + "/orig.txt"
    let fb = td_path + "/renamed.txt"
    write_string(fa, "hello")?
    let (dev, ino) = file_identity(fa)?
    let (again_dev, again_ino) = file_identity(fa)?
    assert dev == again_dev && ino == again_ino
    chmod(fa, 420u32)?
    if stat_mode_perm(fa)? != 420u32 {{ fail IoError(code: 1, message: "chmod failed") }}
    chown(fa, getuid(), getgid())?
    chown(fa, 0xffffffffu32, getgid())?
    rename_path(fa, fb)?
    if exists(fa) || !exists(fb) {{ fail IoError(code: 1, message: "rename_path failed") }}

    let (moved_dev, moved_ino) = file_identity(fb)?
    assert dev == moved_dev && ino == moved_ino
    assert !file_identity(fa).is_ok()
    assert !file_identity(fb + String.from_byte(0u8)).is_ok()

    /* Atomic no-clobber is a directory entry check, even for dangling links. */
    rename_noreplace(fb, fa)?
    assert !exists(fb) && read_to_string(fa)? == "hello"
    write_string(fb, "keep")?
    match rename_noreplace(fa, fb) {{
      .ok(_) {{ fail IoError(code: 1, message: "overwrote destination") }}
      .err(e) {{ assert e.code == 17 }}
    }}
    assert read_to_string(fa)? == "hello" && read_to_string(fb)? == "keep"
    let dangling = td_path + "/dangling"
    symlink(td_path + "/missing", dangling)?
    match rename_noreplace(fa, dangling) {{
      .ok(_) {{ fail IoError(code: 1, message: "overwrote dangling symlink") }}
      .err(e) {{ assert e.code == 17 }}
    }}
    assert is_symlink(dangling) && exists(fa)
    assert !rename_noreplace("", fa).is_ok()
    assert !rename_noreplace(fa, fb + String.from_byte(0u8)).is_ok()
    assert !rename_noreplace(fa + String.from_byte(0u8), fb).is_ok()
    assert !rename_noreplace(fa, "").is_ok()
    let (prior_dev, prior_ino) = file_identity(fb)?
    assert prior_dev == dev && prior_ino != ino
    /* The original rename_path API still replaces an existing file. */
    rename_path(fa, fb)?
    assert !exists(fa) && read_to_string(fb)? == "hello"
    let (replacement_dev, replacement_ino) = file_identity(fb)?
    assert replacement_dev == dev && replacement_ino == ino

    /* Nested dirs + symlinks pointing OUTSIDE TempDir to external sentinels! */
    mkdir_all(td_path + "/sub/deep")?
    write_string(td_path + "/sub/deep/leaf.txt", "leaf")?
    symlink(sent_file, td_path + "/sym_file")?
    symlink(sent_dir, td_path + "/sym_dir")?
    symlink(sent_dir, td_path + "/sub/sym_dir_nested")?
    symlink("/tmp/nonexistent_dangling_target_99999", td_path + "/sym_dangling")?
    let (sent_dev, sent_ino) = file_identity(sent_file)?
    assert sent_dev == {os.stat(sentinel_file).st_dev}u64 && sent_ino == {os.stat(sentinel_file).st_ino}u64
    let (link_dev, link_ino) = file_identity(td_path + "/sym_file")?
    assert link_dev != sent_dev || link_ino != sent_ino
    assert file_identity(td_path + "/sym_dangling").is_ok()
    let directory = symlink_metadata(td_path)?
    assert directory.uid == getuid() && (directory.mode & 61440u32) == 16384u32
    let leaf = symlink_metadata(td_path + "/sub/deep/leaf.txt")?
    assert leaf.uid == getuid() && leaf.size == 4u64 && (leaf.mode & 61440u32) == 32768u32
    let link_meta = symlink_metadata(td_path + "/sym_dangling")?
    assert (link_meta.mode & 61440u32) == 40960u32 && link_meta.uid == getuid()
    assert !symlink_metadata(td_path + "/absent").is_ok()
    assert !symlink_metadata(td_path + String.from_byte(0u8)).is_ok()
    let out = td_path + "/private/sub/file"
    var first = NewFile.create(out)?
    var other = NewFile.create(out)?
    first.write_all(Bytes.from_string("on_"))?
    assert !first.rewrite_at(2u64, Bytes.from_string("ex")).is_ok()
    assert !first.rewrite_at(0xffffffffffffffffu64, Bytes.empty()).is_ok()
    first.rewrite_at(2u64, Bytes.from_string("e"))?
    first.rewrite_at(3u64, Bytes.empty())?
    first.write_all(Bytes.from_string("two"))?
    assert !exists(out)
    first.commit()?
    assert !first.commit().is_ok() && !first.write_all(Bytes.empty()).is_ok()
    assert !first.rewrite_at(0u64, Bytes.empty()).is_ok()
    assert !other.commit().is_ok()
    assert read_to_string(out)? == "onetwo"
    var source = BufReader.open_regular(out)?
    let initial = source.file_stamp()?
    let (out_dev, out_ino) = file_identity(out)?
    assert initial.device == out_dev && initial.inode == out_ino && initial.size == 6u64
    assert initial.mtime_nsec < 1000000000u64 && initial.ctime_nsec < 1000000000u64
    let chunk = source.read_bytes(3usize)?
    assert chunk.as_string() == "one"
    let again = source.file_stamp()?
    assert initial.same_as(again)
    var changed = initial
    changed.ctime_nsec += 1u64
    assert !initial.same_as(changed)
    write_string(out, "changed")?
    let resized = source.file_stamp()?
    assert resized.size == 7u64 && !initial.same_as(resized)
    rename_path(out, out + ".old")?
    write_string(out, "replacement")?
    let moved = source.file_stamp()?
    assert moved.inode == initial.inode && moved.size == 7u64
    rename_path(out + ".old", out)?
    source.close()
    assert !source.file_stamp().is_ok()
    assert !BufReader.open_regular(td_path).is_ok()
    assert !BufReader.open_regular(td_path + "/sym_file").is_ok()
    symlink(td_path + "/private", td_path + "/alias")?
    let items = read_dir_no_follow(td_path + "/private/sub")?
    assert items.len() == 1usize && items[0usize] == "file"
    assert !read_dir_no_follow(td_path + "/alias/sub").is_ok()
    assert !read_dir_no_follow(td_path + String.from_byte(0u8)).is_ok()
    assert !BufReader.open_regular(td_path + "/alias/sub/file").is_ok()
    assert !BufReader.open_regular(out + String.from_byte(0u8)).is_ok()
    assert stat_mode_perm(out)? == 384u32
    assert stat_mode_perm(td_path + "/private")? == 448u32
    assert !NewFile.create(td_path + "/sub/sym_dir_nested/file").is_ok()
    assert !NewFile.create(td_path + "/new/../bad").is_ok() && !exists(td_path + "/new")
    assert !NewFile.create(td_path + "/name" + String.from_byte(0u8)).is_ok()
    assert !NewFile.create("relative").is_ok()
    var link = NewFile.create(td_path + "/sym_dangling")?
    assert !link.commit().is_ok() && is_symlink(td_path + "/sym_dangling")
    if true {{
      var abandoned = NewFile.create(td_path + "/abandoned")?
      abandoned.write_all(Bytes.from_string("partial"))?
    }}
    assert !exists(td_path + "/abandoned")
    if !is_symlink(td_path + "/sym_file") || !is_symlink(td_path + "/sym_dir") {{
      fail IoError(code: 1, message: "symlink creation check failed")
    }}
  }}
  if exists(td_path) {{
    fail IoError(code: 1, message: "TempDir still exists after Drop!")
  }}

  /* Root TempDir replaced by symlink to external sentinel dir -> Drop MUST NOT traverse or delete! */
  var swap_path = ""
  if true {{
    let td_swap = TempDir.new("sweat-td-swap")?
    swap_path = td_swap.path()
    let cp_s = unsafe {{ cstr_alloc(swap_path) }}
    let _ = unsafe {{ syscall(SYS_UNLINKAT, -100, cp_s, 512) }}
    unsafe {{ heap_free(cp_s) }}
    symlink(sent_dir, swap_path)?
  }}
  /* Cleanup the test symlink itself (sentinel dir must be untouched!) */
  if is_symlink(swap_path) {{
    remove_file(swap_path)?
  }}

  /* Prefix traversal rejection */
  match TempDir.new("../escape") {{
    .ok(_) {{ fail IoError(code: 1, message: "prefix with / must fail") }}
    .err(e) {{ if e.code != 22 {{ fail IoError(code: 1, message: "expected EINVAL") }} }}
  }}
  match TempFile.new("..") {{
    .ok(_) {{ fail IoError(code: 1, message: "prefix .. must fail") }}
    .err(e) {{ if e.code != 22 {{ fail IoError(code: 1, message: "expected EINVAL") }} }}
  }}

  let fd1 = count_open_fds()
  if fd1 != fd0 {{ fail IoError(code: 1, message: "FD leak in FS/Temp tests") }}
  println("FS_TEMP_OK")
}}

fn test_interface_ipv4() io fails IoError -> Unit {{
  let fd0 = count_open_fds()
  for bad in "|.|..|lo:alias|lo/0|lo 1|0123456789abcdef".split("|") {{
    match interface_ipv4_cidr(bad) {{
      .ok(_) {{ fail IoError(code: 1, message: "CIDR accepted invalid device name") }}
      .err(e) {{ assert e.code == 22 }}
    }}
    match interface_ipv4(bad) {{
      .ok(_) {{ fail IoError(code: 1, message: "accepted invalid device name") }}
      .err(e) {{ assert e.code == 22 }}
    }}
  }}
  match interface_ipv4_cidr("lo" + String.from_byte(0u8) + "other") {{
    .ok(_) {{ fail IoError(code: 1, message: "CIDR truncated device name") }}
    .err(e) {{ assert e.code == 22 }}
  }}
  match interface_ipv4("lo" + String.from_byte(0u8) + "other") {{
    .ok(_) {{ fail IoError(code: 1, message: "truncated device name") }}
    .err(e) {{ assert e.code == 22 }}
  }}
  for _i in 0usize..64usize {{
    let ip = interface_ipv4("lo")?
    assert ip == "127.0.0.1"
    let cidr = interface_ipv4_cidr("lo")?
    assert cidr == "127.0.0.1/8"
    match interface_ipv4_cidr("sweat-no-dev-00") {{
      .ok(_) {{ fail IoError(code: 1, message: "CIDR unexpectedly found absent interface") }}
      .err(e) {{ assert e.code != 22 }}
    }}
    match interface_ipv4("sweat-no-dev-00") {{
      .ok(_) {{ fail IoError(code: 1, message: "unexpected absent interface") }}
      .err(e) {{ assert e.code != 22 }}
    }}
  }}
  assert count_open_fds() == fd0
  println("IPV4_OK")
}}

fn test_netlink_and_tun() io fails IoError -> Unit {{
  let fd0 = count_open_fds()
  let ifaces = netlink_list_interfaces()?
  var saw_lo = false
  var i: USize = 0usize
  while i < ifaces.len() {{
    let itf = ifaces[i]
    if itf.name == "lo" && itf.index > 0i32 && itf.is_loopback && itf.mtu >= 16436u32 {{
      saw_lo = true
    }}
    i += 1usize
  }}
  if !saw_lo {{
    fail IoError(code: 1, message: "netlink_list_interfaces did not return loopback 'lo'")
  }}
  if IFF_TUN != 0x0001u16 || IFF_TAP != 0x0002u16 || IFF_NO_PI != 0x1000u16 || TUNSETIFF != 0x400454cau64 {{
    fail IoError(code: 1, message: "TUN constants mismatch")
  }}
  /* Adversarial malformed netlink buffers */
  var bad_nl = Bytes.empty()
  var k: Int = 0
  while k < 32 {{ (inout bad_nl).push(0xffu8); k += 1 }}
  if parse_netlink_rtm_newlink(bad_nl).len() != 0usize {{
    fail IoError(code: 1, message: "malformed netlink should yield 0")
  }}
  var short_nl = Bytes.empty()
  (inout short_nl).push(12u8)
  k = 1
  while k < 20 {{ (inout short_nl).push(0u8); k += 1 }}
  if parse_netlink_rtm_newlink(short_nl).len() != 0usize {{
    fail IoError(code: 1, message: "short nlmsg_len should yield 0")
  }}
  let fd1 = count_open_fds()
  if fd1 != fd0 {{ fail IoError(code: 1, message: "FD leak in netlink_list_interfaces") }}
  println("NETLINK_OK")
}}

fn run_all() io fails IoError -> Unit {{
  test_pty_live()?
  test_inotify()?
  test_flock_mmap_poll_timers()?
  test_fs_meta_and_temp("{sentinel_file}", "{sentinel_dir}")?
  test_netlink_and_tun()?
  test_interface_ipv4()?
}}

fn main() io -> Unit {{
  match run_all() {{
    .ok(_) {{}}
    .err(e) {{
      println("ERR:" + String.from_int(e.code) + ":" + e.message)
      std.rt.exit(1i32)
    }}
  }}
  let live = heap_live_count()
  println("LIVE=" + String.from_u64(live))
  if live != 0u64 {{
    std.rt.exit(2i32)
  }}
}}
'''
    ok, out, err = compile_and_run(sweat_bin, td, "test_std_os", src)
    check(ok, "std.os compiles (0 PT_INTERP, NX stack) and runs cleanly", err)
    if ok:
        check("PTY_OK" in out, "openpty + winsize + termios_set_raw + isatty + ioctl_raw + LIVE PTY /bin/sh child")
        check("INOTIFY_OK" in out, "Inotify live create/modify/delete + rm_watch + malformed multi-event parser")
        check("EVENTS_MEM_OK" in out, "flock_fd + mmap_anon/madvise_dontneed/munmap_raw + poll_fds + TimerFd + EventFd")
        check("FS_TEMP_OK" in out, "chmod/chown/symlink/rename_path/rename_noreplace/statvfs/IDs/prctl/rlimit + TempFile(0600) + TempDir(0700)")
        check("IPV4_OK" in out, "interface_ipv4 and interface_ipv4_cidr loopback, invalid names, missing device and FD cleanup")
        check("NETLINK_OK" in out, "Live AF_NETLINK RTM_GETLINK returns 'lo' + TUNSETIFF constants + malformed parser")
        check("LIVE=0" in out, "std.os heap_live_count() == 0", out)

    # Verify external sentinels were NOT deleted or modified by TempDir Drop!
    check(
        os.path.isfile(sentinel_file) and open(sentinel_file).read() == "DO_NOT_DELETE_FILE",
        "TempDir Drop NEVER deletes symlinked external sentinel file",
    )
    check(
        os.path.isfile(sentinel_nested) and open(sentinel_nested).read() == "DO_NOT_DELETE_DIR_CONTENT",
        "TempDir Drop NEVER traverses or deletes symlinked external sentinel directory",
    )


def test_unsafe_gating_and_hello_size(sweat_bin, td):
    print("\n=== 4. Security Gating (E0801) & Hello Size Invariants ===")
    bad_ioctl = '''module main
use std.os (ioctl_raw)
fn main() io -> Unit {
  let _ = ioctl_raw(0i32, 0x5401u64, 0u64)
}
'''
    ok, err = compile_expect_fail(sweat_bin, td, "bad_ioctl", bad_ioctl, "E0801")
    check(ok, "ioctl_raw outside unsafe rejected with E0801", err)

    bad_mmap = '''module main
use std.os (mmap_anon, PROT_READ, PROT_WRITE)
fn main() io -> Unit {
  let _ = mmap_anon(4096usize, PROT_READ | PROT_WRITE)
}
'''
    ok, err = compile_expect_fail(sweat_bin, td, "bad_mmap", bad_mmap, "E0801")
    check(ok, "mmap_anon outside unsafe rejected with E0801", err)

    bad_prctl = '''module main
use std.os (prctl)
fn main() io -> Unit {
  let _ = prctl(3i32, 0u64, 0u64, 0u64, 0u64)
}
'''
    ok, err = compile_expect_fail(sweat_bin, td, "bad_prctl", bad_prctl, "E0801")
    check(ok, "prctl outside unsafe rejected with E0801", err)

    # Verify examples/hello --strip exact size: 840 B (x86-64) & 792 B (AArch64)
    repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    hello_dir = os.path.join(repo_root, "examples", "hello")
    hello_x64 = os.path.join(td, "hello_x64")
    hello_a64 = os.path.join(td, "hello_a64")

    r_x64 = run_cmd([sweat_bin, "build", hello_dir, "-o", hello_x64, "--strip", "--human"])
    check(r_x64.returncode == 0, "examples/hello builds for x86-64 --strip", r_x64.stderr)
    if r_x64.returncode == 0:
        sz_x64 = os.path.getsize(hello_x64)
        ok_pie, pie_err = assert_zero_libc_pie(hello_x64)
        check(sz_x64 == 840 and ok_pie, f"examples/hello x86-64 --strip == 840 B & 0 PT_INTERP (got {sz_x64} B)", pie_err)

    r_a64 = run_cmd([sweat_bin, "build", hello_dir, "--target", "aarch64-linux", "-o", hello_a64, "--strip", "--human"])
    check(r_a64.returncode == 0, "examples/hello builds for aarch64-linux --strip", r_a64.stderr)
    if r_a64.returncode == 0:
        sz_a64 = os.path.getsize(hello_a64)
        ok_pie, pie_err = assert_zero_libc_pie(hello_a64)
        check(sz_a64 == 792 and ok_pie, f"examples/hello AArch64 --strip == 792 B & 0 PT_INTERP (got {sz_a64} B)", pie_err)


def test_epoll_and_atomic_write(sweat_bin, td):
    print("\n=== 5. std.os.Epoll (RAII Drop + EventFd/TimerFd) & std.fs.atomic_write / atomic_write_bytes ===")
    target_txt = os.path.join(td, "atomic_fsync.txt")
    target_bin = os.path.join(td, "atomic_fsync.bin")
    src = f'''module test_epoll_atomic
use std.os (Epoll, EventFd, TimerFd, EPOLLIN, EPOLLET)
use std.fs (atomic_write, atomic_write_bytes, read_to_string)
use std.io (println)
use std.rt (heap_live_count, to_u8)

fn run_epoll_scope() io fails IoError -> Unit {{
  let ep = Epoll.new()?
  assert ep.as_raw_fd() >= 0i32
  let ev = EventFd.new(0u32)?
  let tm = TimerFd.new()?
  ep.add(ev.as_raw_fd(), EPOLLIN | EPOLLET, 1001u64)?
  ep.add(tm.as_raw_fd(), EPOLLIN, 2002u64)?
  // Empty timeout returns 0 events
  let none_evs = ep.wait(8usize, 0i32)?
  assert none_evs.len() == 0usize
  // Signal EventFd + arm TimerFd (10ms)
  ev.signal(5u64)?
  tm.set_ms(10u64, 0u64)?
  let e1 = ep.wait(8usize, 500i32)?
  assert e1.len() >= 1usize
  var saw_ev = false
  var i: USize = 0usize
  while i < e1.len() {{
    if e1[i].data == 1001u64 && (e1[i].events & EPOLLIN) != 0u32 {{
      saw_ev = true
    }}
    i += 1usize
  }}
  assert saw_ev
  assert ev.consume()? == 5u64
  // Modify event data + wait for timer
  ep.modify(tm.as_raw_fd(), EPOLLIN, 3003u64)?
  let e2 = ep.wait(8usize, 500i32)?
  assert e2.len() >= 1usize
  assert e2[0usize].data == 3003u64
  assert tm.read_expirations()? >= 1u64
  ep.remove(ev.as_raw_fd())?
  ep.remove(tm.as_raw_fd())?
}}

fn run_tests() io fails IoError -> Unit {{
  // 1. Epoll multiplexing EventFd + TimerFd + modify + remove + RAII Drop
  run_epoll_scope()?

  // 2. Crash-safe atomic_write (with fsync) and atomic_write_bytes
  atomic_write("{target_txt}", "hello-fsync-v1")?
  assert read_to_string("{target_txt}")? == "hello-fsync-v1"
  atomic_write("{target_txt}", "hello-fsync-v2")?
  assert read_to_string("{target_txt}")? == "hello-fsync-v2"

  var raw: Bytes = Bytes.empty()
  var k: USize = 0usize
  while k < 256usize {{
    (inout raw).push(to_u8(k))
    k += 1usize
  }}
  atomic_write_bytes("{target_bin}", raw)?
  let got = read_to_string("{target_bin}")?.as_bytes()
  assert got.len() == 256usize && got[0usize] == 0u8 && got[255usize] == 255u8
}}

fn main() io {{
  let h0 = unsafe {{ heap_live_count() }}
  match run_tests() {{
    .ok(_) {{}}
    .err(e) {{
      println("ERR:" + e.message)
      assert false
    }}
  }}
  let h1 = unsafe {{ heap_live_count() }}
  assert h1 == h0
  println("EPOLL_ATOMIC_OK")
}}
'''
    ok, out, err = compile_and_run(sweat_bin, td, "test_epoll_atomic", src)
    check(ok and "EPOLL_ATOMIC_OK" in out, "std.os.Epoll (RAII Drop + EventFd/TimerFd) & std.fs.atomic_write/atomic_write_bytes (0 leaks)", err or out)


UEVENT_MAIN_SRC = r'''module test_uevent_epollpri
use std.io (println, BufReader)
use std.fs (read_dir)
use std.rt (to_int)
use std.os (Epoll, EPOLLIN, EPOLLPRI, POLLPRI, TempFile, epoll_add_pri, poll_fd)
use std.unix (
  UnixStream, SHUT_RD, SHUT_WR, SHUT_RDWR,
  NetlinkSocket, UEVENT_GROUP_KERNEL, NETLINK_MAX_RECV_BYTES,
  netlink_uevent_open, netlink_recv
)

fn count_open_fds() io -> USize {
  match read_dir("/proc/self/fd") {
    .ok(xs) { xs.len() }
    .err(_) { 999999usize }
  }
}

fn shape_ok(ref d: Bytes) -> Bool {
  var i = 0usize
  var have_at = false
  var have_nul = false
  while i < d.len() {
    let b = d[i]
    if b == 0u8 {
      have_nul = true
      break
    }
    if b == 64u8 && i >= 1usize {
      have_at = true
    }
    i += 1usize
  }
  have_nul && have_at
}

fn run_tests() io fails IoError -> Unit {
  assert EPOLLPRI == 2u32 && POLLPRI == 2u16
  assert SHUT_RD == 0i32 && SHUT_WR == 1i32 && SHUT_RDWR == 2i32

  // UnixStream.shutdown: invalid how rejected, stream stays usable;
  // SHUT_WR delivers buffered bytes then EOF.
  let (pa, pb) = UnixStream.pair()?
  var b = pb
  pa.write_all(b"x")?
  var bad = -1
  match pa.shutdown(99i32) {
    .ok(_) {}
    .err(e) { bad = e.code }
  }
  assert bad == 22
  match pa.shutdown(-1i32) {
    .ok(_) {}
    .err(e) { bad = e.code }
  }
  assert bad == 22
  pa.write_all(b"y")?
  pa.shutdown(SHUT_WR)?
  let d1 = b.read(64usize)?
  assert d1.len() == 2usize && d1[0usize] == 120u8 && d1[1usize] == 121u8
  assert b.read(64usize)?.len() == 0usize
  b.shutdown(SHUT_RDWR)?
  assert pa.read(64usize)?.len() == 0usize

  let (c1, c2raw) = UnixStream.pair()?
  var c2 = c2raw
  c2.close()
  match c2.shutdown(SHUT_WR) {
    .ok(_) { assert false }
    .err(e) { assert e.code == 9 }
  }
  assert c1.as_raw_fd() >= 0i32

  // EPOLLPRI registration: socketpair ok, negative fd EBADF,
  // regular file (fake sysfs) surfaces EPERM, general add unchanged.
  var ep = Epoll.new()?
  epoll_add_pri(ep, pa.as_raw_fd(), 88u64)?
  ep.add(b.as_raw_fd(), EPOLLIN, 7u64)?
  match ep.add_pri(-1i32, 1u64) {
    .ok(_) { assert false }
    .err(e) { assert e.code == 9 }
  }
  var fake = TempFile.new("ueventfake-")?
  match ep.add_pri(fake.fd, 55u64) {
    .ok(_) { assert false }
    .err(e) { assert e.code == 1 }
  }
  let rev = poll_fd(pa.as_raw_fd(), POLLPRI, 0i32)?
  assert (rev & POLLPRI) == 0u16
  match BufReader.open("/sys/kernel/uevent_seqnum") {
    .ok(reader0) {
      var reader = reader0
      match ep.add_pri(reader.as_raw_fd(), 66u64) {
        .ok(_) {}
        .err(e) { assert e.code == 1 }
      }
      reader.close()
    }
    .err(_) {}
  }
  ep.close()

  // Netlink uevent: group/bound validation, then none or a genuine
  // seeded-or-kernel datagram in action@devpath shape (no live event
  // is required or inspected).
  match netlink_uevent_open(0u32) {
    .ok(_) { assert false }
    .err(e) { assert e.code == 22 }
  }
  match netlink_uevent_open(3u32) {
    .ok(_) { assert false }
    .err(e) { assert e.code == 22 }
  }
  var sock: NetlinkSocket = netlink_uevent_open(UEVENT_GROUP_KERNEL)?
  assert sock.as_raw_fd() >= 0i32
  match sock.recv(0usize) {
    .ok(_) { assert false }
    .err(e) { assert e.code == 22 }
  }
  match netlink_recv(sock, NETLINK_MAX_RECV_BYTES + 1usize) {
    .ok(_) { assert false }
    .err(e) { assert e.code == 22 }
  }
  match netlink_recv(sock, 4096usize) {
    .ok(v) {
      match v {
        .some(d) { assert shape_ok(d) }
        .none {}
      }
    }
    .err(e) { assert false }
  }
  sock.close()
  match sock.recv(4096usize) {
    .ok(_) { assert false }
    .err(e) { assert e.code == 9 }
  }
  sock.close()
}

fn main() io -> Unit {
  let h0 = count_open_fds()
  match run_tests() {
    .ok(_) {}
    .err(e) {
      println("ERR:" + e.message)
      assert false
    }
  }
  assert count_open_fds() == h0
  println("UEVENT_EPOLLPRI_OK")
}'''

UEVENT_HELPER_SRC = r'''module test_uevent_forged
use std.io (println, read_line)
use std.os (Epoll, EPOLLIN)
use std.unix (NetlinkSocket, UEVENT_GROUP_KERNEL, netlink_uevent_open, netlink_recv)

fn report_recv(ref sock: NetlinkSocket) io -> Unit {
  // Genuine kernel events can arrive before or after the test datagram.
  // Drain the queue and reject the fixture at any position.
  loop {
    let event = netlink_recv(sock, 8192usize) else { panic("uevent receive failed") }
    match event {
      .some(data) { assert !data.as_string().starts_with("add@/devices/fake0\x00") }
      .none { println("RECV_NONE"); return }
    }
  }
}

fn main() io -> Unit {
  match netlink_uevent_open(UEVENT_GROUP_KERNEL) {
    .ok(sock) {
      println("UEVENT_READY")
      let sent = read_line() else { panic("missing sender acknowledgement") }
      assert sent.unwrap_or("") == "sent"
      match Epoll.new() {
        .ok(ep) {
          match ep.add(sock.as_raw_fd(), EPOLLIN, 1u64) {
            .ok(_) {
              match ep.wait(4usize, 3000i32) {
                .ok(_) { report_recv(sock) }
                .err(e) { println("WAIT_ERR " + String.from_int(e.code)) }
              }
            }
            .err(e) { println("ADD_ERR " + String.from_int(e.code)) }
          }
        }
        .err(e) { println("EPOLL_ERR " + String.from_int(e.code)) }
      }
    }
    .err(e) { println("OPEN_ERR " + String.from_int(e.code)) }
  }
}'''

# Deterministic NetlinkSocket.recv cap-64 regression. The kernel refuses
# userspace datagrams on NETLINK_KOBJECT_UEVENT without CAP_NET_ADMIN, so
# this fixture must not inject on the real uevent socket. Instead it opens
# a real NetlinkSocket, queues 65 synthetic AF_UNIX datagrams (sender
# family != AF_NETLINK, so strict validation discards them), then dup3s
# the queued socket onto the NetlinkSocket's fd number (as_raw_fd). The
# recv loop under test is unchanged. No privilege or live uevent needed.
UEVENT_CAP64_SRC = r'''module test_netlink_cap64
use std.io (println)
use std.fs (read_dir)
use std.proc (pid)
use std.rt (syscall, to_int)
use std.os (POLLIN, poll_fd)
use std.unix (UnixDatagram, NetlinkSocket, UEVENT_GROUP_KERNEL, netlink_uevent_open)

@cfg(all(target_arch = "aarch64", target_os = "linux"))
const SYS_DUP3: Int = 24
@cfg(not(all(target_arch = "aarch64", target_os = "linux")))
const SYS_DUP3: Int = 292

fn count_open_fds() io -> USize {
  match read_dir("/proc/self/fd") {
    .ok(xs) { xs.len() }
    .err(_) { 999999usize }
  }
}

fn recv_is_none(ref sock: NetlinkSocket) io -> Bool {
  match sock.recv(4096usize) {
    .ok(v) {
      match v {
        .some(_) { false }
        .none { true }
      }
    }
    .err(e) {
      println("CAP64_RECV_ERR " + String.from_int(e.code))
      false
    }
  }
}

fn run_tests() io fails IoError -> Unit {
  var sock: NetlinkSocket = netlink_uevent_open(UEVENT_GROUP_KERNEL)?
  let nl_fd = sock.as_raw_fd()
  assert nl_fd >= 0i32
  let name = "nlcap64-" + String.from_int(pid())
  var rx = UnixDatagram.bind_abstract(name)?
  rx.set_nonblocking(true)?
  let rx_fd = rx.as_raw_fd()
  var tx = UnixDatagram.unbound()?
  let payload = b"add@/devices/fake0\x00ACTION=add\x00"
  var i = 0usize
  while i < 65usize {
    let _ = tx.send_to_abstract(payload, name)?
    i += 1usize
  }
  assert (poll_fd(rx_fd, POLLIN, 0i32)? & POLLIN) != 0u16
  let dr = unsafe { syscall(SYS_DUP3, rx_fd, nl_fd, 524288) }
  if dr != to_int(nl_fd) {
    fail IoError(code: 5, message: "cap64 dup3 substitution failed")
  }
  // First call discards exactly 64 untrusted datagrams and returns none.
  // The buggy loop consumed the 65th before checking its budget, so the
  // socket must still be readable here; a retry then drains that last
  // datagram and leaves the queue empty.
  assert recv_is_none(sock)
  assert (poll_fd(sock.as_raw_fd(), POLLIN, 0i32)? & POLLIN) != 0u16
  assert recv_is_none(sock)
  assert (poll_fd(sock.as_raw_fd(), POLLIN, 0i32)? & POLLIN) == 0u16
  tx.close()
  rx.close()
  sock.close()
}

fn main() io -> Unit {
  let h0 = count_open_fds()
  match run_tests() {
    .ok(_) {}
    .err(e) {
      println("ERR:" + e.message)
      assert false
    }
  }
  assert count_open_fds() == h0
  println("NETLINK_CAP64_OK")
}'''


def test_netlink_uevent_epollpri_shutdown(sweat_bin, td):
    print("\n=== 6. Netlink uevent recv-only + EPOLLPRI add_pri + UnixStream.shutdown ===")
    exe, err = compile_sweat(sweat_bin, td, "test_uevent_epollpri", UEVENT_MAIN_SRC,
                             ["--forbid-unsafe", "--deny-unused-must-use"])
    if err:
        check(False, "netlink uevent + EPOLLPRI + shutdown (forbid-unsafe build)", err)
        return
    r = run_cmd([exe], timeout=60)
    check(r.returncode == 0 and "UEVENT_EPOLLPRI_OK" in r.stdout,
          "netlink uevent recv-only + EPOLLPRI + UnixStream.shutdown validation (0 fd leaks)",
          r.stdout + r.stderr)

    # Forged non-kernel sender fixture: a userspace datagram aimed at the
    # uevent socket must never be delivered as a kernel event. The kernel
    # may refuse the send itself (EPERM). Only let the helper drain the
    # queue after that attempt, even if a real device event is pending.
    helper, err = compile_sweat(sweat_bin, td, "test_uevent_forged", UEVENT_HELPER_SRC,
                                ["--forbid-unsafe", "--deny-unused-must-use"])
    if err:
        check(False, "forged uevent helper build", err)
        return
    proc = subprocess.Popen([helper], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, text=True)
    first = ""
    out = ""
    send_error = None
    try:
        first = proc.stdout.readline() if proc.stdout else ""
        if first.strip() == "UEVENT_READY":
            try:
                with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 15) as sender:
                    sender.sendto(b"add@/devices/fake0\x00ACTION=add\x00DEVPATH=/devices/fake0\x00", (proc.pid, 0))
            except PermissionError:
                pass
            except OSError as exc:
                send_error = exc
        rest, _ = proc.communicate("sent\n", timeout=20)
        out = first + (rest or "")
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()
        out = first
    check(first.strip() == "UEVENT_READY" and not send_error and "RECV_NONE" in out and proc.poll() == 0,
          "forged non-kernel uevent discarded even with unrelated kernel events", str(send_error) if send_error else out)

    # Cap-64 regression (unsafe allowed only for the dup3 fd substitution
    # documented above UEVENT_CAP64_SRC): 65 queued untrusted datagrams,
    # first recv returns none leaving the 65th queued, retry drains it.
    cap, err = compile_sweat(sweat_bin, td, "test_netlink_cap64", UEVENT_CAP64_SRC)
    if err:
        check(False, "netlink cap64 regression build", err)
        return
    r = run_cmd([cap], timeout=60)
    check(r.returncode == 0 and "NETLINK_CAP64_OK" in r.stdout,
          "netlink recv stops before consuming a 65th untrusted datagram (none/retry, 0 fd leaks)",
          r.stdout + r.stderr)



def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", default="./build/sweat-stage2")
    args = ap.parse_args()
    sweat_bin = os.path.abspath(args.compiler)
    if not os.path.exists(sweat_bin):
        print(f"Compiler not found: {sweat_bin}", file=sys.stderr)
        sys.exit(2)

    with tempfile.TemporaryDirectory(prefix="sweat_t1_linux_sys_") as td:
        test_std_unix(sweat_bin, td)
        test_std_proc(sweat_bin, td)
        test_std_os(sweat_bin, td)
        test_can_write(sweat_bin, td)
        fixture = os.path.join(os.path.dirname(__file__), "fixtures", "directory_stream.swt")
        stream = run_cmd([sweat_bin, "test", fixture, "--human"], timeout=60)
        check(stream.returncode == 0 and stream.stdout.count("[PASS]") == 2,
              "std.fs.Directory anchored traversal, metadata and streaming Drop", stream.stdout + stream.stderr)
        test_unsafe_gating_and_hello_size(sweat_bin, td)
        test_epoll_and_atomic_write(sweat_bin, td)
        test_netlink_uevent_epollpri_shutdown(sweat_bin, td)

    print(f"\n=== SUMMARY: {PASS} passed, {FAIL} failed ===")
    sys.exit(0 if FAIL == 0 else 1)


if __name__ == "__main__":
    main()
