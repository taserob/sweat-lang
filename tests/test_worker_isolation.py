#!/usr/bin/env python3
"""Linux worker isolation. Only disposable processes install filters.

The namespace/mount tests use a syscall-free copy of the implementation.
The filter generator is also run against a recording stub so both target
ABIs can be checked independently of the host kernel and QEMU's seccomp.
"""
import argparse
from pathlib import Path
import re
import select
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]

CLIENT = r'''module worker
use std.sandbox (SeccompProfile, seccomp_install, seccomp_deny_syscalls,
                 NamespaceFlags, unshare_isolated, bind_mount_ro, bind_mount_rw)
use std.fs (File, OpenFlags, read_to_string)
use std.env (args)
use std.io (println, read_line)

fn invalid() io {
  var calls: List[I32] = List.empty()
  assert seccomp_deny_syscalls(calls).is_err()
  for bad in [-1i32, 512i32, 1073741824i32] {
    calls.push(bad)
    assert seccomp_deny_syscalls(calls).is_err()
    let _ = calls.pop()
  }
  for _ in 0..193 { calls.push(257i32) }
  assert seccomp_deny_syscalls(calls).is_err()
  assert read_to_string("input").is_ok()
}

// Compile the public declarations under --forbid-unsafe. This function
// is never called; all namespace setup runs against the model below.
pub fn setup() io fails IoError {
  unshare_isolated(NamespaceFlags(user: true, net: true))?
  bind_mount_ro("/from", "/to")?
  bind_mount_rw("/from", "/to")?
}

fn main() io fails IoError {
  let mode = args()[1]
  invalid()
  var input = File.open("input", OpenFlags.read_only())?
  if mode == "custom" {
    var calls: List[I32] = List.empty()
    for _ in 0..191 { calls.push(257i32) }
    calls.push(5i32)
    seccomp_deny_syscalls(calls)?
  } else if mode == "gui" { seccomp_install(SeccompProfile.gui_app)? }
  else if mode == "compute" { seccomp_install(SeccompProfile.pure_compute)? }
  else { seccomp_install(SeccompProfile.file_worker)? }
  // A fresh allocation exercises private anonymous mmap after installation.
  var dst = Bytes.filled(4194304usize, 0u8)
  assert input.read_exact(inout dst, 0usize, 4usize)? == 4usize
  assert String.from_bytes_range(dst, 0usize, 4usize) == "data"
  assert input.file_stamp().is_ok() == (mode == "file" || mode == "gui")
  input.close()
  if mode == "gui" { assert read_to_string("input")? == "data" }
  else {
    match read_to_string("input") {
      .err(e) { assert e.code == 1 }
      .ok(_) { panic("unexpected open") }
    }
  }
  println("ready")
  let _ = read_line()?
}
'''

MODEL = r'''module model
use std.env (args)
use std.io (println)
use std.rt (addr_of, int_from_ptr, ptr_from_int, str_ptr, load_u64, load_u8,
            store_u64, to_u32, to_u64, to_usize, heap_alloc, heap_free, copy_bytes, store_u8)

fn cstr_alloc(s: String) unsafe -> RawPtr {
  let p = heap_alloc(s.len() + 1usize)
  copy_bytes(p, str_ptr(s), s.len())
  store_u8(p, s.len(), 0u8)
  p
}
fn no_new_privs() io fails IoError { println("nnp") }
fn sb_pin_dir(s: String) io -> Int {
  println("pin " + s)
  if s == "/from" { 5 } else { 6 }
}
fn capture(prog: RawPtr) unsafe io -> Int {
  let n = to_usize(load_u64(prog, 0usize))
  assert n > 0usize && n <= 207usize
  let code = ptr_from_int(to_usize(load_u64(prog, 8usize)))
  for i in 0usize..n { println(String.from_u64(load_u64(code, i * 8usize))) }
  if args()[1] == "busy" { return 42 }
  0
}
fn unshare(mask: Int) io -> Int {
  println("unshare " + String.from_int(mask))
  if args()[1] == "denied" { -1 } else { 0 }
}
fn privatize(path: RawPtr, flags: Int) unsafe io -> Int {
  assert String.from_cstr(path) == "/" && flags == 278528
  println("private")
  0
}
fn open_map(path: RawPtr, flags: Int) unsafe io -> Int {
  assert flags == 655361 || flags == 557057
  println(String.from_cstr(path))
  7
}
fn fs_type(fd: Int, buf: RawPtr) unsafe io -> Int {
  assert fd == 7
  if args()[1] != "badfs" { store_u64(buf, 0usize, 0x9fa0u64) }
  0
}
fn write_map(fd: Int, text: String) io -> Int {
  assert fd == 7
  println(text.trim())
  if args()[1] == "short" { 0 } else { std.rt.to_int(text.len()) }
}
fn close(fd: Int) io -> Int { println("close " + String.from_int(fd)); 0 }
fn clone_tree(fd: Int, flags: Int) io -> Int {
  assert fd == 5 && flags == 561153
  println("clone")
  8
}
fn restrict_tree(fd: Int, flags: Int, attrs: RawPtr) unsafe io -> Int {
  assert fd == 8 && flags == 36864
  for i in 1usize..4usize { assert load_u64(attrs, i * 8usize) == 0u64 }
  println("attrs " + String.from_u64(load_u64(attrs, 0usize)))
  if args()[1] == "blocked" { -95 } else { 0 }
}
fn attach(tree: Int, dest: Int) io -> Int {
  assert tree == 8 && dest == 6
  println("attach")
  0
}
fn main() io fails IoError {
  let mode = args()[1]
  if mode == "compute" { seccomp_install(SeccompProfile.pure_compute)?; return }
  if mode == "gui" { seccomp_install(SeccompProfile.gui_app)?; return }
  if mode == "file" { seccomp_install(SeccompProfile.file_worker)?; return }
  if mode == "busy" {
    match seccomp_install(SeccompProfile.file_worker) {
      .err(e) { assert e.code == 16 }
      .ok(_) { panic("missed TSYNC failure") }
    }
    return
  }
  assert unshare_isolated(NamespaceFlags()).is_err()
  for bad in ["", "/", "//", "/./root", "/end/.", "rel", "/a//b", "/a/../b", "/x/..", "/x\0y"] {
    assert bind_mount_ro(bad, "/to").is_err()
    assert bind_mount_rw("/from", bad).is_err()
  }
  assert bind_mount_ro("/same", "/same").is_err()
  if mode == "ro" { bind_mount_ro("/from", "/to")?; return }
  if mode == "rw" { bind_mount_rw("/from", "/to")?; return }
  if mode == "blocked" { assert bind_mount_ro("/from", "/to").is_err(); return }
  let flags = NamespaceFlags(user: true, mount: true, net: true, pid: true, uts: true, ipc: true)
  match unshare_isolated(flags) {
    .ok(_) { assert mode == "ns" }
    .err(e) {
      assert ((mode == "denied" && e.code == 1) || (mode == "short" && e.code == 5) ||
              (mode == "badfs" && e.code == 19))
    }
  }
}
'''


def modeled_source():
    text = (ROOT / "compiler/src/stdlib_linux.swt").read_text()
    body = text.split("pub fn stdlib_sandbox_linux_append(", 1)[1].split('r###"', 1)[1].split('"###)', 1)[0]
    body = body.split("fn sb_overlay_path_safe(", 1)[0]
    # Fail if the implementation adds any unmodeled kernel operation.
    replaces = {
        "317, 1, 1, addr_of(prog[0])": "capture(addr_of(prog[0]))",
        "102": "1001", "107": "1001", "104": "101", "108": "101",
        "272, mask": "unshare(mask)",
        "165, 0, addr_of(root[0]), 0, 262144 | 16384, 0": "privatize(addr_of(root[0]), 262144 | 16384)",
        "257, -100, cp, 1 | 524288 | nofollow, 0": "open_map(cp, 1 | 524288 | nofollow)",
        "138, fd, addr_of(fs[0])": "fs_type(fd, addr_of(fs[0]))",
        "1, fd, str_ptr(value), value.len()": "write_map(fd, value)",
        "428, source, empty, recursive | 1 | 524288": "clone_tree(source, recursive | 1 | 524288)",
        "442, tree, empty, recursive, addr_of(attrs[0]), 32": "restrict_tree(tree, recursive, addr_of(attrs[0]))",
        "429, tree, empty, dest, empty, 68": "attach(tree, dest)",
    }
    for name in ("fd", "tree", "dest", "source"):
        replaces[f"3, {name}"] = f"close({name})"
    for syscall, replacement in replaces.items():
        assert f"syscall({syscall})" in body, syscall
        body = body.replace(f"syscall({syscall})", replacement)
    assert not re.search(r"\bsyscall\s*\(", body)
    return MODEL + body.replace("let empty = unsafe", "let _empty = unsafe")


def evaluate(program, arch, nr, prot=3, flags=34):
    """Interpret only the four classic BPF opcodes used here."""
    data = {0: nr, 4: arch, 32: prot, 40: flags}
    pc = 0
    while pc < len(program):
        word = program[pc]
        pc += 1
        op, k = word & 65535, word >> 32
        if op == 32:
            a = data[k]
        elif op == 6:
            return k
        else:
            assert op in (21, 53)
            yes = (a == k) if op == 21 else (a >= k)
            pc += (word >> (16 if yes else 24)) & 255
    raise AssertionError("filter fell through")


def check_model(run, arm):
    arch = 0xc00000b7 if arm else 0xc000003e
    basic = {63, 64, 57, 93, 94, 98, 139, 214, 215, 222} if arm else {0, 1, 3, 9, 11, 12, 15, 60, 202, 231}
    files = {46, 62, 65, 66, 67, 68, 80, 82, 83} if arm else {5, 8, 17, 18, 19, 20, 74, 75, 77}
    gui_deny = {117, 280, 40, 104, 294, 219, 282} if arm else {101, 321, 165, 246, 320, 250, 323}
    gui_deny.update({425, 426, 427, 428, 429, 442})
    allow, deny = 0x7fff0000, 0x50001
    for profile in ("compute", "file", "gui"):
        trace = run(profile)
        assert trace[0] == "nnp"
        code = list(map(int, trace[1:]))
        assert evaluate(code, arch ^ 1, 0) == 0x80000000
        for nr in (512, 547, 0x40000000, 0xffffffff):
            assert evaluate(code, arch, nr) == deny
        if profile == "gui":
            assert all(evaluate(code, arch, nr) == deny for nr in gui_deny)
            assert all(evaluate(code, arch, nr) == allow for nr in basic | files)
        else:
            allowed = basic | (files if profile == "file" else set())
            assert {n for n in range(512) if evaluate(code, arch, n) == allow} == allowed
            for prot in range(8):
                for flags in (0, 1, 2, 33, 34, 50):
                    expected = allow if prot < 4 and flags == 34 else deny
                    assert evaluate(code, arch, 222 if arm else 9, prot, flags) == expected
    run("busy")
    start = ["nnp", f"unshare {0x7c020000}"]
    first = start + ["private", "/proc/thread-self/setgroups"]
    assert run("denied") == start
    assert run("short") == first + ["deny", "close 7"]
    assert run("badfs") == first + ["close 7"]
    assert run("ns") == first + ["deny", "close 7", "/proc/thread-self/uid_map", "1001 1001 1",
                                 "close 7", "/proc/thread-self/gid_map", "101 101 1", "close 7"]
    for mode in ("ro", "rw", "blocked"):
        want = ["nnp", "unshare 131072", "private", "pin /from", "pin /to", "clone",
                "attrs 14" if mode == "rw" else "attrs 15"]
        if mode != "blocked":
            want.append("attach")
        assert run(mode) == want + ["close 8", "close 6", "close 5"]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--compiler", type=Path, default=ROOT / "build/sweat-stage2")
    compiler = parser.parse_args().compiler.resolve()
    qemu = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        (root / "input").write_bytes(b"data")
        for arm in (True, False):
            target = "aarch64-linux" if arm else "x86_64-linux"
            for name, code in (("worker", CLIENT), ("model", modeled_source())):
                src, exe = root / (name + ".swt"), root / name
                src.write_text(code)
                flags = ["--forbid-unsafe", "--deny-unused-must-use"] if name == "worker" else []
                subprocess.run([compiler, "build", src, "--target", target, "--no-cache", "--human",
                                "--release", "--strip", *flags, "-o", exe], check=True, timeout=90)
            if arm and not qemu:
                print("SKIP AArch64 model execution: no QEMU")
                continue
            model = ([qemu] if arm else []) + [root / "model"]
            check_model(lambda mode: subprocess.check_output([*model, mode], cwd=root,
                                                             text=True, timeout=10).splitlines(), arm)

        for mode in ("compute", "file", "custom", "gui"):
            with subprocess.Popen([root / "worker", mode], cwd=root, stdin=subprocess.PIPE,
                                  stdout=subprocess.PIPE) as child:
                try:
                    assert select.select([child.stdout], [], [], 10)[0], mode
                    assert child.stdout.readline() == b"ready\n", mode
                    status = Path(f"/proc/{child.pid}/status").read_text()
                    assert "Seccomp:\t2\n" in status and "NoNewPrivs:\t1\n" in status
                finally:
                    child.communicate(b"\n", timeout=10)
                assert child.returncode == 0
        print("PASS Linux worker filters, ABI checks, namespace maps and private bind setup")


if __name__ == "__main__":
    main()
