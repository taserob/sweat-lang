#!/usr/bin/env python3
"""Exercise Linux launch APIs with private files, process groups and pipes."""
import argparse
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]

HELPER = r'''module helper
use std.io (println, eprintln, read_line)
use std.env (args, all_env)
use std.fs (read_to_string, read_link)

fn main() io fails IoError {
  let a = args()
  if a[1] == "status" {
    println(read_to_string("/proc/self/status")?)
  } else if a[1] == "pipes" {
    let _ = read_line()?
    for _ in 0..4096 { eprintln("0123456789abcdef0123456789abcdef") }
    println("done")
  } else {
    let env = all_env()
    assert a.len() == 3usize && a[0] == "chosen" && a[1] == "space here"
    assert env[0] == "ONLY=here"
    if a[2] != "search" {
      assert env.len() == 1usize
      assert read_link("/proc/self/fd/" + a[2]).is_err()
    }
    println("original")
  }
}
'''

PROGRAM = r'''module main
use std.env (args, current_dir)
use std.fs (File, OpenFlags, read_to_string, write_string, read_dir)
use std.os (rename_path, getuid, getgid)
use std.proc (Command, SignalFd, SignalMask, SIGKILL, SIGSTOP, SIGTERM, SIGCHLD,
  SIGTSTP, SIGTTIN, SIGTTOU, SIGPIPE, signal_ignore, sig_mask, kill_pgrp,
  set_controlling_pgrp, set_process_group, exec_replace_search_path, fexec_replace,
  memfd_exec_replace, sleep_ms)
use std.sandbox (memfd_sealed_bytes)
use std.rt (heap_live_count)

fn replace(mode: String) io fails IoError {
  var av: List[String] = List.empty()
  av.push("chosen")
  av.push("space here")
  var env: List[String] = List.empty()
  env.push("ONLY=here")
  if mode == "search" {
    av.push("search")
    env.push("PATH=.:relative:" + current_dir()?)
    exec_replace_search_path("helper", av, env)?
  }
  if mode == "sealed" {
    let data = read_to_string("helper")?.as_bytes()
    let fd = memfd_sealed_bytes("launch-test", data)?
    av.push(String.from_i32(fd))
    memfd_exec_replace(fd, av, env)?
  }
  var f = File.open("pinned", OpenFlags.read_only())?
  av.push(String.from_i32(f.as_raw_fd()))
  if mode == "errors" {
    let live = heap_live_count()
    for _ in 0..24 {
      match fexec_replace(f, av, env) {
        .err(e) { assert e.code == 13 }
        .ok(_) { panic("ran a non-executable") }
      }
      assert memfd_exec_replace(f.as_raw_fd(), av, env).is_err()
      assert exec_replace_search_path("missing", av, env).is_err()
    }
    assert heap_live_count() == live
    av.push("bad\0arg")
    match fexec_replace(f, av, env) { .err(e) { assert e.code == 22 } .ok(_) { panic("NUL arg") } }
    f.close()
    match fexec_replace(f, av, env) { .err(e) { assert e.code == 9 } .ok(_) { panic("closed") } }
    return
  }
  // A fresh path lookup would get a non-executable file.
  rename_path("pinned", "moved")?
  write_string("pinned", "replacement")?
  fexec_replace(f, av, env)?
}

fn drain() io fails IoError {
  var cmd = Command.new("./helper")
  cmd.arg("pipes")
  cmd.stdin_pipe()
  cmd.stdout_pipe()
  cmd.stderr_pipe()
  var child = cmd.spawn_child()?
  var buf = Bytes.filled(4096usize, 255u8)
  assert child.try_read_stderr(inout buf, 0usize).is_err()
  assert child.try_read_stderr(inout buf, USize.max).is_err()
  assert child.try_read_stderr(inout buf, 8usize)?.is_none()
  let alias = buf
  child.close_stdin()
  var err = 0usize
  var out = 0usize
  var err_eof = false
  var out_eof = false
  while !err_eof || !out_eof {
    let before = err + out
    if !err_eof {
      if let n = child.try_read_stderr(inout buf, 4096usize)? {
        err_eof = n == 0usize
        err += n
      }
    }
    if !out_eof {
      if let n = child.try_read_stdout_into(inout buf, 5usize)? {
        out_eof = n == 0usize
        out += n
      }
    }
    if before == err + out { sleep_ms(1u64) }
  }
  assert err == 135168usize && out == 5usize && alias[0] == 255u8
  assert child.read_stderr_all()?.is_empty()
  assert child.try_read_stderr(inout buf, 1usize).is_err()
  assert child.wait()?.success()
}

fn launch() io fails IoError {
  var mask = SignalMask.empty()
  for s in [SIGTERM, SIGCHLD, SIGTSTP, SIGTTIN, SIGTTOU] {
    mask.add(s)?
    assert mask.contains(s)
  }
  for bad in [0i32, SIGKILL, SIGSTOP, 65i32] {
    assert mask.add(bad).is_err() && !mask.contains(bad)
    assert signal_ignore(bad).is_err()
  }
  assert SignalFd.new(0u64).is_err() && SignalFd.new(sig_mask(SIGKILL)).is_err()
  var signals = SignalFd.new_mask(mask)?
  signal_ignore(SIGPIPE)?
  // Signal zero is a probe. Never attempt to signal a non-child group.
  for bad in [-1i32, 0i32, 1i32] { assert kill_pgrp(bad, 0i32).is_err() }
  assert set_process_group(-1i32, 0i32).is_err()
  assert set_controlling_pgrp(-1i32, 1i32).is_err()
  var bad = Command.new("helper")
  bad.env_clear()
  bad.search_path(true)
  assert bad.spawn_child().is_err()
  bad.env("PATH", ".:relative::")
  assert bad.spawn_child().is_err()
  bad.env("PATH", current_dir()?)
  bad.process_group(0i32)
  bad.setsid()
  assert bad.spawn_child().is_err()
  for reset in [false, true] {
    var cmd = Command.new("helper")
    cmd.arg("status")
    cmd.env_clear()
    cmd.env("PATH", current_dir()? + "/blocked:" + current_dir()?)
    cmd.search_path(true)
    cmd.stdout_pipe()
    if reset { cmd.reset_signals() }
    var c = cmd.spawn_child()?
    assert c.kill_pgrp(0i32).is_err()
    let report = c.read_stdout_string()?
    assert c.wait()?.success()
    assert report.contains("SigBlk:\t0000000000000000") == reset
    assert report.contains("SigIgn:\t0000000000000000") == reset
  }
  var sleep = Command.new("/bin/sleep")
  sleep.arg("5")
  sleep.process_group(0i32)
  sleep.reset_signals()
  var leader = sleep.spawn_child()?
  let fields = read_to_string("/proc/" + String.from_i32(leader.pid) + "/stat")?.split(" ")
  assert fields[4] == String.from_i32(leader.pid)
  leader.kill_pgrp(SIGTERM)?
  assert leader.wait()?.signal == SIGTERM
  leader.kill_pgrp(0i32)?
  signals.close()
  drain()?
}

fn run(mode: String) io fails IoError {
  if mode == "launch" { launch()?; return }
  if mode == "denied" {
    var cmd = Command.new("./helper")
    cmd.uid(getuid())
    cmd.gid(getgid())
    match cmd.spawn_child() {
      .err(e) { assert e.code == 1 }
      .ok(_) { panic("ignored credential setup error") }
    }
    return
  }
  replace(mode)?
}

fn main() io fails IoError {
  let count = read_dir("/proc/self/fd")?.len()
  run(args()[1])?
  assert read_dir("/proc/self/fd")?.len() == count
}
'''

# GAP-17: the safe worker/helper above stay --forbid-unsafe, and stdlib
# exposes no descriptor-flag accessor, so F_GETFD/F_SETFD inspection lives
# in this separate minimal oracle, built without --forbid-unsafe (still
# --deny-unused-must-use). It otherwise uses only the public
# memfd_exec_replace / memfd_sealed_bytes / SealedBuffer APIs and asserts
# that every practical failure path leaves FD_CLOEXEC exactly as it was:
# execveat ENOEXEC/EACCES, NUL vectors, and unsealed rejection, each with
# the flag previously clear and previously set where reachable.
ORACLE = r'''module memfd_oracle
use std.io (println)
use std.proc (memfd_exec_replace)
use std.rt (syscall)
use std.sandbox (memfd_sealed_bytes, SealedBuffer)

@cfg(target_arch = "aarch64")
const SYS_FCNTL: Int = 25
@cfg(not(target_arch = "aarch64"))
const SYS_FCNTL: Int = 72
@cfg(target_arch = "aarch64")
const SYS_CLOSE: Int = 57
@cfg(not(target_arch = "aarch64"))
const SYS_CLOSE: Int = 3

fn fgetfd(fd: I32) io -> Int {
  unsafe { syscall(SYS_FCNTL, fd, 1, 0) }
}

fn fsetfd(fd: I32, flags: Int) io -> Int {
  unsafe { syscall(SYS_FCNTL, fd, 2, flags) }
}

fn close_fd(fd: I32) io -> Int {
  unsafe { syscall(SYS_CLOSE, fd) }
}

// bad: 0 = clean vectors, 1 = NUL argument, 2 = NUL environment entry.
fn attempt(fd: I32, bad: Int) io -> Int {
  var av: List[String] = List.empty()
  av.push("chosen")
  if bad == 1 { av.push("bad\0arg") }
  var env: List[String] = List.empty()
  env.push("ONLY=here")
  if bad == 2 { env.push("BAD=\0x") }
  var code = -999
  match memfd_exec_replace(fd, av, env) {
    .err(e) { code = e.code }
    .ok(_) { panic("memfd_exec_replace unexpectedly succeeded") }
  }
  code
}

fn check(fd: I32, flags: Int, bad: Int, expected: Int) io {
  assert fgetfd(fd) == flags
  assert attempt(fd, bad) == expected
  assert fgetfd(fd) == flags
}

fn main() io fails IoError {
  // Prior flag clear: memfd_sealed_bytes is inheritable (no MFD_CLOEXEC).
  let clear_fd = memfd_sealed_bytes("gap17-clear", "not an elf\n".as_bytes())?
  check(clear_fd, 0, 0, 8) // sealed non-ELF: ENOEXEC from execveat, twice.
  check(clear_fd, 0, 0, 8)
  check(clear_fd, 0, 1, 22) // NUL argument is rejected before flags are touched.
  check(clear_fd, 0, 2, 22) // NUL environment entry likewise.
  let empty_fd = memfd_sealed_bytes("gap17-empty", "".as_bytes())?
  check(empty_fd, 0, 0, 8) // Sealed empty input: ENOEXEC.

  // Prior flag set on a sealed non-ELF descriptor.
  let set_fd = memfd_sealed_bytes("gap17-set", "not an elf\n".as_bytes())?
  assert fsetfd(set_fd, 1) == 0
  check(set_fd, 1, 0, 8)
  check(set_fd, 1, 1, 22)

  // SealedBuffer is natively close-on-exec and mode 0400, so execveat
  // fails with EACCES; clearing the flag first must survive that failure too.
  var denied = SealedBuffer.new("gap17-denied")?
  denied.write("not an elf\n".as_bytes())?
  denied.seal()?
  let denied_fd = denied.as_raw_fd()
  check(denied_fd, 1, 0, 13)
  assert fsetfd(denied_fd, 0) == 0
  check(denied_fd, 0, 0, 13)
  denied.close()

  // Unsealed descriptors are rejected (code 1) before flags are touched.
  var unsealed = SealedBuffer.new("gap17-unsealed")?
  unsealed.write("not an elf\n".as_bytes())?
  let unsealed_fd = unsealed.as_raw_fd()
  check(unsealed_fd, 1, 0, 1)
  assert fsetfd(unsealed_fd, 0) == 0
  check(unsealed_fd, 0, 0, 1)
  unsealed.close()

  // Closed and negative descriptors fail with EBADF (9) and stay closed.
  let closed_fd = memfd_sealed_bytes("gap17-closed", "not an elf\n".as_bytes())?
  assert close_fd(closed_fd) == 0
  assert attempt(closed_fd, 0) == 9
  assert fgetfd(closed_fd) == -9
  assert attempt(-1i32, 0) == 9

  assert close_fd(clear_fd) == 0
  assert close_fd(empty_fd) == 0
  assert close_fd(set_fd) == 0
  println("memfd-exec CLOEXEC restoration oracle passed")
}
'''


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--compiler", type=Path, default=ROOT / "build/sweat-stage2")
    compiler = parser.parse_args().compiler.resolve()
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)

        def build(name, code, target="x86_64-linux", forbid_unsafe=True):
            source = root / (name + ".swt")
            source.write_text(code)
            exe = root / name
            flags = [compiler, "build", source, "--no-cache", "--human", "--release",
                     "--strip"]
            if forbid_unsafe:
                flags.append("--forbid-unsafe")
            flags += ["--deny-unused-must-use", "--target", target, "-o", exe]
            subprocess.run(flags, check=True, timeout=90)
            return exe

        def run(*cmd):
            return subprocess.check_output(cmd, cwd=root, timeout=15)

        helper = build("helper", HELPER)
        exe = build("worker", PROGRAM)
        arm = build("worker-arm", PROGRAM, "aarch64-linux")
        oracle_out = b"memfd-exec CLOEXEC restoration oracle passed\n"
        oracle = build("memfd-oracle", ORACLE, forbid_unsafe=False)
        arm_oracle = build("memfd-oracle-arm", ORACLE, "aarch64-linux", forbid_unsafe=False)
        (root / "blocked").mkdir()
        (root / "blocked/helper").write_bytes(b"not executable")
        pinned = root / "pinned"
        for mode in ("pinned", "sealed", "search"):
            if mode == "pinned":
                shutil.copy(helper, pinned)
            assert run(exe, mode) == b"original\n", mode
        assert pinned.read_bytes() == b"replacement"
        run(exe, "errors")
        run(exe, "launch")
        assert run(oracle) == oracle_out
        if shutil.which("strace"):
            # Stop before a credential syscall, even in privileged CI.
            trace = root / "setup.trace"
            run("strace", "-f", "-qq", "-o", trace, "-e", "inject=prctl:error=EPERM", exe, "denied")
            assert "PR_SET_NO_NEW_PRIVS" in trace.read_text() and "(INJECTED)" in trace.read_text()
        qemu = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")
        if qemu:
            run(qemu, arm, "launch")
            assert run(qemu, arm, "search") == b"original\n"
            assert run(qemu, arm_oracle) == oracle_out
        print("Process launch: pinned replacement, sealed input, PATH, masks, groups, dual pipes and memfd CLOEXEC restoration passed")


if __name__ == "__main__":
    main()
