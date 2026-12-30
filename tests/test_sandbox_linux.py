#!/usr/bin/env python3
"""Apply Landlock and process limits only in disposable single-threaded children."""
import argparse
import ctypes
from pathlib import Path
import platform
import select
import shutil
import subprocess
import tempfile

if platform.system() == "Linux":
    import resource


ROOT = Path(__file__).resolve().parents[1]
PROGRAM = r'''module main
use std.sandbox (SandboxPolicy, sandbox_policy_strict, sandbox_apply, sandbox_apply_checked)
use std.fs (read_to_string, write_string)
use std.io (println, read_line)
use std.env (args)
use std.rt (to_u16, heap_live_count)
use std.net (IpAddr, TcpListener, TcpStream, UdpSocket)

fn expect(ref p: SandboxPolicy, code: Int) io {
  match sandbox_apply_checked(p) {
    .ok(_) { assert false }
    .err(e) { assert e.code == code }
  }
}

fn exercise(mode: String) io {
  var policy = sandbox_policy_strict("read", "write")
  assert policy.strict_paths && !policy.deny_fork && policy.read_paths.is_empty()
  // Kernels without UDP controls can still enforce an explicit TCP list.
  if args().len() > 2usize { policy.allow_network = true }
  if mode == "memory" || mode == "processes" {
    if mode == "memory" { policy.max_processes = 0u32 }
    expect(policy, 1)
    return
  }
  if mode == "udpabi" {
    // require_landlock_udp=true requires ABI 10 (UDP rights); expect closed failure.
    policy.require_landlock_udp = true
    expect(policy, 95)
    return
  }
  if mode == "tcpabi3" {
    policy.allow_network = true
    policy.tcp_bind_ports.push(0u16)
    expect(policy, 95)
    return
  }
  if mode == "missing" {
    policy.read_paths.push("absent")
    for _ in 0..80 { expect(policy, 2) }
    assert !sandbox_apply(policy)
    policy.strict_paths = false
    policy.read_paths.push("link/sub")
    expect(policy, 40)
    policy.read_paths[1] = "read/file"
    expect(policy, 20)
    policy.read_paths[1] = "read" + String.from_byte(0u8) + "/sub"
    expect(policy, 22)
    policy.read_paths[1] = ""
    expect(policy, 22)
    assert write_string("outside", "still unrestricted").is_ok()
    return
  }
  if mode == "empty" {
    let p = SandboxPolicy(max_memory_bytes: 0u64, max_processes: 0u32, allow_network: false,
                          allow_exec: false, deny_ui_access: true)
    assert sandbox_apply(p)
    assert read_to_string("read/file").is_err()
    assert write_string("write/probe", "x").is_err()
    assert TcpListener.bind_ipv4(127u8, 0u8, 0u8, 1u8, 0u32).is_err()
    return
  }
  let good = TcpListener.bind_ipv4(127u8, 0u8, 0u8, 1u8, 0u32) else { assert false; return }
  let other = TcpListener.bind_ipv4(127u8, 0u8, 0u8, 1u8, 0u32) else { assert false; return }
  let udp = UdpSocket.bind_ipv4(127u8, 0u8, 0u8, 1u8, 0u32) else { assert false; return }
  policy.tcp_bind_ports.push(0u16)
  policy.tcp_connect_ports.push(to_u16(good.local_port()))
  policy.read_paths.push("read2")
  policy.write_paths.push("write2")
  policy.max_memory_bytes = 134217728u64
  policy.max_processes = 41u32
  if mode == "tcpabi" { policy.allow_network = true }
  if mode == "deny" {
    policy.deny_fork = true
    policy.strict_paths = false
    policy.write_paths.push("absent")
  }
  match sandbox_apply_checked(policy) {
    .ok(_) {}
    .err(e) { println(e.message); assert false }
  }
  assert read_to_string("read/file").is_ok() && read_to_string("read2/file").is_ok()
  assert write_string("write/file", "a").is_ok() && write_string("write2/file", "b").is_ok()
  assert read_to_string("outside").is_err() && write_string("read/file", "x").is_err()
  let listener = TcpListener.bind_ipv4(127u8, 0u8, 0u8, 1u8, 0u32) else { assert false; return }
  listener.close()
  let conn = TcpStream.connect_ipv4(127u8, 0u8, 0u8, 1u8, good.local_port()) else { assert false; return }
  conn.close()
  match TcpStream.connect_ipv4(127u8, 0u8, 0u8, 1u8, other.local_port()) {
    .ok(_) { assert false }
    .err(e) { assert e.code == 13 }
  }
  match TcpListener.bind_ipv4(127u8, 0u8, 0u8, 1u8, other.local_port()) {
    .ok(_) { assert false }
    .err(e) { assert e.code == 13 }
  }
  good.close()
  other.close()
  // An existing binding does not exempt a new UDP destination.
  let lo = IpAddr.ipv4(127u8, 0u8, 0u8, 1u8)
  let data = Bytes.from_string("local")
  match udp.send_to_bytes(data, lo, to_u16(udp.local_port())) {
    .ok(n) { assert policy.allow_network && n == data.len() }
    .err(e) { assert !policy.allow_network && e.code == 13 }
  }
  udp.close()
  match UdpSocket.bind_ipv4(127u8, 0u8, 0u8, 1u8, 0u32) {
    .ok(s) { assert policy.allow_network; s.close() }
    .err(e) { assert !policy.allow_network && e.code == 13 }
  }
  if mode == "tcpabi" { return }
  println("ready")
  let _ = read_line()
}

fn main() io {
  exercise(args()[1])
  assert heap_live_count() == 0
}
'''


def low_limits():
    resource.setrlimit(resource.RLIMIT_NOFILE, (32, 32))
    resource.setrlimit(resource.RLIMIT_AS, (96 << 20, 256 << 20))
    resource.setrlimit(resource.RLIMIT_NPROC, (23, 50))


def check_limits(exe, mode, network, tighter=False):
    with subprocess.Popen([exe, mode, *network], cwd=exe.parent, stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          preexec_fn=low_limits if tighter else None) as child:
        try:
            assert select.select([child.stdout], [], [], 10)[0], mode
            message = child.stdout.readline()
            assert message == b"ready\n", (message, child.poll())
            mem = (96 if tighter else 128) << 20
            count = 0 if mode == "deny" else (23 if tighter else 41)
            for kind, cap in [(resource.RLIMIT_AS, mem), (resource.RLIMIT_NPROC, count)]:
                assert resource.prlimit(child.pid, kind) == (cap, cap)
        finally:
            out, err = child.communicate(b"\n", timeout=10)
            assert child.returncode == 0, (mode, out, err)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--compiler", type=Path, default=ROOT / "build/sweat-stage2")
    compiler = parser.parse_args().compiler.resolve()
    if platform.system() != "Linux" or platform.machine() not in ("aarch64", "x86_64"):
        print("SKIP: live sandbox checks require x86-64 or AArch64 Linux")
        return
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        # GAP-35: std.sandbox.landlock_abi() matches the raw ABI query.
        abi_src = root / "landlock_abi.swt"
        abi_src.write_text(r'''module main
use std.sandbox (landlock_abi)
use std.io (println)
use std.rt (to_int)
fn main() io {
  match landlock_abi() {
    .ok(v) { println("ABI=" + String.from_int(to_int(v))) }
    .err(e) { println("ERR=" + String.from_int(e.code)) }
  }
}
''')
        abi_exe = root / "landlock_abi_bin"
        subprocess.run([compiler, "build", abi_src, "-o", abi_exe], check=True, timeout=90)
        abi_out = subprocess.run(
            [abi_exe], capture_output=True, text=True, check=True, timeout=15).stdout.strip()
        host_abi = ctypes.CDLL(None).syscall(444, 0, 0, 1)
        if host_abi >= 1:
            assert abi_out == f"ABI={host_abi}", abi_out
        else:
            assert abi_out.startswith("ERR="), abi_out
        print(f"landlock_abi() agrees with raw query ({abi_out})")
        # GAP-38: std.os.current_username() is getpwuid(geteuid()).name.
        user_src = root / "current_username.swt"
        user_src.write_text(r'''module main
use std.os (current_username, getpwuid, geteuid)
use std.io (println)
fn main() io {
  var name: Option[String] = Option.none
  match current_username() {
    .ok(v) { name = v }
    .err(_) { assert false }
  }
  var expect: Option[String] = Option.none
  match getpwuid(geteuid()) {
    .ok(ent) {
      match ent {
        .some(e) { expect = Option.some(e.name) }
        .none {}
      }
    }
    .err(_) { assert false }
  }
  match name {
    .some(n) {
      assert n.len() > 0usize
      match expect {
        .some(x) { assert n == x }
        .none { assert false }
      }
    }
    .none { assert expect.is_none() }
  }
  println("ok")
}
''')
        user_exe = root / "current_username_bin"
        subprocess.run([compiler, "build", user_src, "-o", user_exe], check=True, timeout=90)
        user_out = subprocess.run(
            [user_exe], capture_output=True, text=True, check=True, timeout=15)
        assert user_out.stdout.strip() == "ok", user_out.stdout
        print("current_username() matches getpwuid(geteuid())")
        # GAP B1: can_execute_nofollow refuses a final symlink that
        # can_execute follows; plain/exec regular files keep faccessat2
        # advisory semantics.
        exec_path = root / "tool"
        exec_path.write_text("#!/bin/sh\n")
        exec_path.chmod(0o755)
        plain_path = root / "plain"
        plain_path.write_text("x")
        plain_path.chmod(0o644)
        link_path = root / "tool-link"
        link_path.symlink_to(exec_path)
        nf_src = root / "can_execute_nofollow.swt"
        nf_src.write_text(r'''module main
use std.fs (can_execute, can_execute_nofollow)
use std.io (println)
fn main() io {
  assert can_execute("__EXEC__")
  assert can_execute_nofollow("__EXEC__")
  assert !can_execute("__PLAIN__")
  assert !can_execute_nofollow("__PLAIN__")
  assert can_execute("__LINK__")
  assert !can_execute_nofollow("__LINK__")
  assert !can_execute_nofollow("__MISSING__")
  println("ok")
}
'''.replace("__EXEC__", str(exec_path)).replace("__PLAIN__", str(plain_path)).replace("__LINK__", str(link_path)).replace("__MISSING__", str(root / "absent")))
        nf_exe = root / "can_execute_nofollow_bin"
        subprocess.run([compiler, "build", nf_src, "-o", nf_exe], check=True, timeout=90)
        nf_out = subprocess.run(
            [nf_exe], capture_output=True, text=True, check=True, timeout=15)
        assert nf_out.stdout.strip() == "ok", nf_out.stdout
        print("can_execute_nofollow refuses final symlink, matches faccessat2 otherwise")
        src = root / "sandbox.swt"
        src.write_text(PROGRAM)
        for name in ("read", "read2", "write", "write2"):
            (root / name).mkdir()
            (root / name / "file").write_text("original")
        (root / "read/sub").mkdir()
        (root / "link").symlink_to("read")
        flags = ["--human", "--no-cache", "--forbid-unsafe", "--deny-unused-must-use",
                 "--release", "--strip"]
        for target in ("aarch64-linux", "x86_64-linux"):
            exe = root / target
            subprocess.run([compiler, "build", src, "--target", target, *flags, "-o", exe],
                           check=True, timeout=90)
        exe = root / (platform.machine() + "-linux")
        abi = ctypes.CDLL(None).syscall(444, 0, 0, 1)
        if abi < 4:
            print("SKIP: live TCP tests require Landlock ABI 4 or later")
            return
        network = [] if abi >= 10 else ["tcp-only"]
        if abi < 10:
            subprocess.run([exe, "udpabi"], cwd=root, check=True, timeout=15, preexec_fn=low_limits)
        else:
            subprocess.run([exe, "empty"], cwd=root, check=True, timeout=15, preexec_fn=low_limits)
        if shutil.which("strace"):
            # Injected ABI query responses exercise older ABIs on any host
            # kernel. landlock_create_ruleset invocation 1 is the ABI query.
            for fake_abi, mode in ((9, "udpabi"), (4, "tcpabi"), (3, "tcpabi3")):
                subprocess.run(
                    ["strace", "-qq", "-o", root / "trace",
                     "-e", f"inject=landlock_create_ruleset:retval={fake_abi}:when=1",
                     exe, mode],
                    cwd=root, check=True, timeout=15)
                assert "(INJECTED)" in (root / "trace").read_text(), mode
            print("Injected Landlock ABI 9/4/3 query responses passed")
        subprocess.run([exe, "missing", *network], cwd=root, check=True, timeout=15, preexec_fn=low_limits)
        check_limits(exe, "normal", network)
        check_limits(exe, "normal", network, tighter=True)
        check_limits(exe, "deny", network)
        assert (root / "read/file").read_text() == "original"
        if shutil.which("strace"):
            for mode in ("memory", "processes"):
                subprocess.run(["strace", "-qq", "-o", root / "trace",
                                "-e", "inject=prlimit64:error=EPERM:when=2", exe, mode, *network],
                               cwd=root, check=True, timeout=15)
                assert "(INJECTED)" in (root / "trace").read_text()
        print(f"Landlock ABI {abi}: path, TCP, UDP policy, errno, descriptor and process limits passed")


if __name__ == "__main__":
    main()
