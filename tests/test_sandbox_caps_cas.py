#!/usr/bin/env python3
"""Tests for:
  1. Hardened std.pqc constant-time primitives: ct_eq, ct_eq_mask, ct_eq_str,
     ct_select_u64, ct_select_bytes (@inline(never) + fence_seq_cst).
  2. Hardened std.sandbox:
     - harden_process() (PR_SET_DUMPABLE=0 + PR_SET_NO_NEW_PRIVS=1).
     - SeccompProfile.media_decoder & SeccompProfile.http_worker.
     - sandbox_apply_checked on Linux Landlock ABI 4..9 (via strace retval=9):
       require_landlock_udp=false combines Landlock FS+TCP + seccomp BPF blocking
       AF_INET/AF_INET6/AF_NETLINK sockets while allowing AF_UNIX;
       require_landlock_udp=true returns EOPNOTSUPP (95).
  3. std.caps:
     - with_confined_fs (openat2 RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS): allows
       confined reads/writes, blocks .., /etc/passwd, symlinks, max_read_bytes,
       and leaks 0 open FDs.
     - with_sandboxed_caps (policy + seccomp + body).
     - TestHarness + with_test_harness (all 6 deterministic mocks + extra effects).
  4. cas_vcs.swt:
     - sweat cas dependents <hash|name> (direct & transitive).
     - sweat cas closure <hash|name> (cas_resolve_def_closure topological order).
     - sweat cas rename <old> <new> (hash-preserving struct_hash, caller rewrite,
       shadowed-local preservation, @parent history, direct `sweat cas build`).
"""
import argparse
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_COMPILER = str(ROOT / "build" / "sweat-stage2")

passed = 0
failed = 0


def check(cond: bool, label: str, detail: str = "") -> None:
    global passed, failed
    if cond:
        passed += 1
        print(f"  [PASS] {label}")
    else:
        failed += 1
        print(f"  [FAIL] {label}" + (f": {detail}" if detail else ""))


def run_cmd(cmd, cwd=None, timeout=60):
    return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=timeout)


PQC_CAPS_HARNESS_SRC = r"""@forbid(unsafe)
@deny(unused_must_use)
module pqc_caps_harness_test

use std.pqc (ct_eq, ct_eq_mask, ct_eq_str, ct_select_u64, ct_select_bytes)
use std.caps (
  Clock, Random, Logger, FileSystem, Environment, Console, StaleRef,
  TestHarness, with_test_harness, with_confined_fs, with_stale_ref_counter,
  log_info, env_or, console_write_stdout_line
)
use std.fs (read_dir)

fn test_pqc_ct() -> Bool {
  let a = b"secret-token-0123456789"
  let b = b"secret-token-0123456789"
  let c = b"secret-token-0123456780"
  let d = b"Xecret-token-0123456789"
  let short_b = b"secret"

  if !ct_eq(a, b) || ct_eq_mask(a, b) != 255u8 { return false }
  if ct_eq(a, c) || ct_eq_mask(a, c) != 0u8 { return false }
  if ct_eq(a, d) || ct_eq(a, short_b) { return false }

  if !ct_eq_str("alpha-key", "alpha-key") { return false }
  if ct_eq_str("alpha-key", "alpha-kez") || ct_eq_str("alpha-key", "alpha") { return false }

  if ct_select_u64(0x1122334455667788u64, 0x99aabbccddeeff00u64, true) != 0x1122334455667788u64 { return false }
  if ct_select_u64(0x1122334455667788u64, 0x99aabbccddeeff00u64, false) != 0x99aabbccddeeff00u64 { return false }

  let sel_t = ct_select_bytes(b"AAAA", b"BBBB", true)
  let sel_f = ct_select_bytes(b"AAAA", b"BBBB", false)
  sel_t.as_string() == "AAAA" && sel_f.as_string() == "BBBB"
}

fn app_workflow() Clock, Random, Logger, FileSystem, Environment, Console, StaleRef -> String {
  let t0 = perform Clock.monotonic_ns()
  perform Clock.sleep_ns(5000000u64)
  let t1 = perform Clock.monotonic_ns()
  let rnd = perform Random.next_u64()
  let mode = env_or("APP_MODE", "dev") else "err"
  log_info("mode=" + mode)
  let inp = perform Console.read_stdin(64usize) else Bytes.empty()
  let _ = perform FileSystem.write_bytes("out.txt", inp)
  let back = perform FileSystem.read_bytes("out.txt") else Bytes.empty()
  let _ = console_write_stdout_line("echo:" + back.as_string())
  perform StaleRef.stale(1u64, 0u32, 1u32, 2u32)
  String.from_u64(t1 - t0) + ":" + String.from_u64(rnd) + ":" + mode + ":" + back.as_string()
}

fn test_harness_determinism() -> Bool {
  let h1 = TestHarness.with_stdin(b"hello-harness")
  let _ = h1.env.set("APP_MODE", "prod")
  let (out1, stales1) = with_stale_ref_counter(fn() {
    with_test_harness(h1, fn() { app_workflow() })
  })

  let h2 = TestHarness.with_stdin(b"hello-harness")
  let _ = h2.env.set("APP_MODE", "prod")
  let (out2, stales2) = with_stale_ref_counter(fn() {
    with_test_harness(h2, fn() { app_workflow() })
  })

  if out1 != out2 || stales1 != 1usize || stales2 != 1usize { return false }
  if h1.clock.slept_ns() != 5000000u64 || h1.log.len() != 1usize { return false }
  if h1.console.stdout_bytes().as_string() != "echo:hello-harness\n" { return false }
  if !h1.fs.contains("out.txt") { return false }
  true
}

fn open_fd_count() io -> USize {
  let entries = read_dir("/proc/self/fd") else { return 0usize }
  entries.len()
}

fn test_confined_fs(root: String) io -> Bool {
  let fd_before = open_fd_count()
  var round = 0
  while round < 10 {
    let ok = with_confined_fs(root, 64usize, fn() {
      /* 1. Allowed read & atomic write inside root and subdir */
      let r1 = perform FileSystem.read_bytes("allowed.txt")
      let s1 = match r1 { .ok(bs) { bs.as_string() } .err(_) { return false } }
      if s1 != "inside-root" { return false }

      match perform FileSystem.write_bytes("sub/written.txt", b"safe-payload") {
        .ok(_) {}
        .err(_) { return false }
      }
      let r2 = perform FileSystem.read_bytes("sub/written.txt")
      let s2 = match r2 { .ok(bs) { bs.as_string() } .err(_) { return false } }
      if s2 != "safe-payload" { return false }

      /* 2. Blocked escapes: .., absolute path, symlink read, symlink write, oversized read */
      if perform FileSystem.read_bytes("../secret.txt").is_ok() { return false }
      if perform FileSystem.read_bytes("/etc/passwd").is_ok() { return false }
      if perform FileSystem.read_bytes("escape_link").is_ok() { return false }
      if perform FileSystem.write_bytes("escape_link", b"pwn").is_ok() { return false }
      if perform FileSystem.write_bytes("../outside.txt", b"pwn").is_ok() { return false }
      if perform FileSystem.read_bytes("too_big.txt").is_ok() { return false }
      true
    })
    if !ok { return false }
    round += 1
  }
  let fd_after = open_fd_count()
  /* Zero FD leaks across 10 confined scopes */
  fd_after <= fd_before + 1usize
}

fn main() io -> Unit {
  let root = std.env.arg_at(1usize) else { return }
  if !test_pqc_ct() {
    std.io.eprintln("FAIL: test_pqc_ct")
    std.rt.exit(1i32)
  }
  if !test_harness_determinism() {
    std.io.eprintln("FAIL: test_harness_determinism")
    std.rt.exit(2i32)
  }
  if !test_confined_fs(root) {
    std.io.eprintln("FAIL: test_confined_fs")
    std.rt.exit(3i32)
  }
  std.io.println("PQC_CAPS_HARNESS_OK")
}
"""


SANDBOX_PROBE_SRC = r"""module sandbox_probe

use std.sandbox (
  SandboxPolicy, SeccompProfile, sandbox_policy_strict,
  sandbox_apply_checked, seccomp_install, harden_process
)
use std.caps (with_sandboxed_caps)
use std.rt (syscall, str_ptr, to_int)

fn mode_harden() io -> Unit {
  match harden_process() {
    .ok(_) {}
    .err(e) { std.io.eprintln("harden_err:" + e.message); std.rt.exit(10i32) }
  }
  let dumpable = unsafe { syscall(157, 3, 0, 0, 0, 0) }
  let nnp = unsafe { syscall(157, 39, 0, 0, 0, 0) }
  if dumpable != 0 || nnp != 1 {
    std.io.eprintln("harden_verify_fail")
    std.rt.exit(11i32)
  }
  std.io.println("HARDEN_OK")
}

fn mode_abi9_fallback(dir: String) io -> Unit {
  var pol = sandbox_policy_strict(dir, dir)
  pol.max_memory_bytes = 0u64
  pol.max_processes = 0u32
  /* Default require_landlock_udp == false: ABI 9 combines Landlock + seccomp net socket block */
  match sandbox_apply_checked(pol) {
    .ok(_) {}
    .err(e) { std.io.eprintln("abi9_apply_err:" + String.from_int(e.code) + ":" + e.message); std.rt.exit(20i32) }
  }
  /* AF_INET UDP socket must be denied with EACCES (-13) */
  let s_udp = unsafe { syscall(41, 2, 2, 0) }
  /* AF_INET6 TCP socket must be denied with EACCES (-13) */
  let s_v6 = unsafe { syscall(41, 10, 1, 0) }
  /* AF_NETLINK socket must be denied with EACCES (-13) */
  let s_nl = unsafe { syscall(41, 16, 3, 0) }
  /* Non-Unix domains (AF_VSOCK=40, AF_ALG=38) must ALSO be denied with EACCES (-13) */
  let s_vsock = unsafe { syscall(41, 40, 1, 0) }
  let s_alg = unsafe { syscall(41, 38, 5, 0) }
  /* x32 ABI bit (0x40000000 | 41) must be denied with EPERM (-1), NOT bypassed! */
  let s_x32 = unsafe { syscall(0x40000000 | 41, 2, 2, 0) }
  /* socketpair(AF_INET) must be denied with EACCES (-13); socketpair(AF_UNIX) allowed */
  var sv: [I32; 2] = [-1i32, -1i32]
  let sp_inet = unsafe { syscall(53, 2, 1, 0, std.rt.addr_of(sv[0usize])) }
  let sp_unix = unsafe { syscall(53, 1, 1, 0, std.rt.addr_of(sv[0usize])) }
  if sp_unix == 0 {
    if sv[0usize] >= 0i32 { let _ = unsafe { syscall(3, to_int(sv[0usize])) } }
    if sv[1usize] >= 0i32 { let _ = unsafe { syscall(3, to_int(sv[1usize])) } }
  }
  /* io_uring_setup (425) must be denied with EACCES (-13) */
  let iour = unsafe { syscall(425, 1, 0) }
  /* AF_UNIX socket must STILL be allowed! */
  let s_unix = unsafe { syscall(41, 1, 1, 0) }
  if s_unix >= 0 { let _ = unsafe { syscall(3, s_unix) } }
  if s_udp != -13 || s_v6 != -13 || s_nl != -13 || s_vsock != -13 || s_alg != -13 || s_x32 != -1 || sp_inet != -13 || sp_unix != 0 || iour != -13 || s_unix < 0 {
    std.io.eprintln("abi9_net_mismatch udp=" + String.from_int(s_udp) + " v6=" + String.from_int(s_v6) + " nl=" + String.from_int(s_nl) + " vsock=" + String.from_int(s_vsock) + " alg=" + String.from_int(s_alg) + " x32=" + String.from_int(s_x32) + " sp_inet=" + String.from_int(sp_inet) + " sp_unix=" + String.from_int(sp_unix) + " iour=" + String.from_int(iour) + " unix=" + String.from_int(s_unix))
    std.rt.exit(21i32)
  }
  std.io.println("ABI9_FALLBACK_OK")
}

fn mode_abi9_strict(dir: String) io -> Unit {
  var pol = sandbox_policy_strict(dir, dir)
  pol.max_memory_bytes = 0u64
  pol.max_processes = 0u32
  pol.require_landlock_udp = true
  match sandbox_apply_checked(pol) {
    .ok(_) { std.io.eprintln("unexpected_ok"); std.rt.exit(30i32) }
    .err(e) {
      if e.code != 95 { std.io.eprintln("wrong_code:" + String.from_int(e.code)); std.rt.exit(31i32) }
      std.io.println("ABI9_STRICT_95_OK")
    }
  }
}

fn mode_media_decoder() io -> Unit {
  match seccomp_install(SeccompProfile.media_decoder) {
    .ok(_) {}
    .err(e) { std.io.eprintln("media_err:" + e.message); std.rt.exit(40i32) }
  }
  /* socket and openat must fail with EPERM (-1) */
  let sr = unsafe { syscall(41, 2, 1, 0) }
  let or = unsafe { syscall(257, -100, str_ptr("/etc/passwd\0"), 0, 0) }
  if sr != -1 || or != -1 {
    std.io.eprintln("media_leak sr=" + String.from_int(sr) + " or=" + String.from_int(or))
    std.rt.exit(41i32)
  }
  std.io.println("MEDIA_DECODER_OK")
}

fn mode_http_worker() io -> Unit {
  match seccomp_install(SeccompProfile.http_worker) {
    .ok(_) {}
    .err(e) { std.io.eprintln("http_err:" + e.message); std.rt.exit(50i32) }
  }
  /* socket(AF_INET) allowed; openat denied with EPERM (-1) */
  let sr = unsafe { syscall(41, 2, 1, 0) }
  if sr >= 0 { let _ = unsafe { syscall(3, sr) } }
  let or = unsafe { syscall(257, -100, str_ptr("/etc/passwd\0"), 0, 0) }
  if sr < 0 || or != -1 {
    std.io.eprintln("http_mismatch sr=" + String.from_int(sr) + " or=" + String.from_int(or))
    std.rt.exit(51i32)
  }
  std.io.println("HTTP_WORKER_OK")
}

fn mode_sandboxed_caps(dir: String) io -> Unit {
  var pol = sandbox_policy_strict(dir, dir)
  pol.max_memory_bytes = 0u64
  pol.max_processes = 0u32
  let res = with_sandboxed_caps(pol, SeccompProfile.pure_compute, fn() { 40 + 2 })
  match res {
    .ok(v) {
      let blocked = unsafe { syscall(257, -100, str_ptr("/etc/passwd\0"), 0, 0) }
      if v == 42 && blocked == -1 {
        std.io.println("SANDBOXED_CAPS_OK")
      } else {
        std.rt.exit(61i32)
      }
    }
    .err(msg) { std.io.eprintln("scaps_err:" + msg); std.rt.exit(60i32) }
  }
}

fn main() io -> Unit {
  let mode = std.env.arg_at(1usize) else { return }
  let dir = std.env.arg_at(2usize) else { "." }
  if mode == "harden" { mode_harden(); return }
  if mode == "abi9_fallback" { mode_abi9_fallback(dir); return }
  if mode == "abi9_strict" { mode_abi9_strict(dir); return }
  if mode == "media_decoder" { mode_media_decoder(); return }
  if mode == "http_worker" { mode_http_worker(); return }
  if mode == "sandboxed_caps" { mode_sandboxed_caps(dir); return }
}
"""


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", default=DEFAULT_COMPILER)
    args = ap.parse_args()
    compiler = args.compiler

    with tempfile.TemporaryDirectory(prefix="sweat-sb-caps-cas-") as tmp:
        td = Path(tmp)

        print("=== 1. std.pqc Constant-Time + std.caps Confinement & TestHarness (0 leaks) ===")
        root_dir = td / "confined_root"
        (root_dir / "sub").mkdir(parents=True)
        (root_dir / "allowed.txt").write_text("inside-root")
        (root_dir / "too_big.txt").write_text("X" * 200)
        outside = td / "secret.txt"
        outside.write_text("TOP-SECRET")
        os.symlink(str(outside), str(root_dir / "escape_link"))

        pqc_src = td / "pqc_caps.swt"
        pqc_src.write_text(PQC_CAPS_HARNESS_SRC)
        pqc_exe = td / "pqc_caps"
        r = run_cmd([compiler, "build", str(pqc_src), "--release", "--forbid-unsafe", "--check-leaks", "--no-cache", "-o", str(pqc_exe)])
        check(r.returncode == 0, "compile pqc + confined_fs + TestHarness (--forbid-unsafe --check-leaks)", r.stderr[:400])
        if r.returncode == 0:
            rr = run_cmd([str(pqc_exe), str(root_dir)])
            check(
                rr.returncode == 0 and "PQC_CAPS_HARNESS_OK" in rr.stdout,
                "run pqc + confined_fs (openat2 + 0 FD leaks) + TestHarness (0 heap leaks)",
                f"rc={rr.returncode} out={rr.stdout!r} err={rr.stderr!r}",
            )
            check(outside.read_text() == "TOP-SECRET", "outside symlink target untouched")

        print("\n=== 2. std.sandbox: harden_process, ABI 4..9 Seccomp Fallback, New SeccompProfiles & with_sandboxed_caps ===")
        sb_src = td / "sb_probe.swt"
        sb_src.write_text(SANDBOX_PROBE_SRC)
        sb_exe = td / "sb_probe"
        rs = run_cmd([compiler, "build", str(sb_src), "--release", "--no-cache", "-o", str(sb_exe)])
        check(rs.returncode == 0, "compile sandbox probe", rs.stderr[:400])
        if rs.returncode == 0:
            r_h = run_cmd([str(sb_exe), "harden"])
            check(r_h.returncode == 0 and "HARDEN_OK" in r_h.stdout, "harden_process sets PR_SET_DUMPABLE=0 & NO_NEW_PRIVS=1", r_h.stderr)

            r_m = run_cmd([str(sb_exe), "media_decoder"])
            check(r_m.returncode == 0 and "MEDIA_DECODER_OK" in r_m.stdout, "SeccompProfile.media_decoder blocks socket & openat", r_m.stderr)

            r_http = run_cmd([str(sb_exe), "http_worker"])
            check(r_http.returncode == 0 and "HTTP_WORKER_OK" in r_http.stdout, "SeccompProfile.http_worker allows AF_INET socket, blocks openat", r_http.stderr)

            r_sc = run_cmd([str(sb_exe), "sandboxed_caps", str(root_dir)])
            check(r_sc.returncode == 0 and "SANDBOXED_CAPS_OK" in r_sc.stdout, "with_sandboxed_caps enforces harden + Landlock + seccomp", r_sc.stderr)

            if shutil.which("strace"):
                r_a9 = run_cmd([
                    "strace", "-qq", "-e", "inject=landlock_create_ruleset:retval=9:when=1",
                    str(sb_exe), "abi9_fallback", str(root_dir),
                ])
                check(
                    r_a9.returncode == 0 and "ABI9_FALLBACK_OK" in r_a9.stdout,
                    "Landlock ABI 9 allow_network=false combines Landlock + seccomp BPF (blocks AF_INET/AF_INET6/AF_NETLINK, allows AF_UNIX)",
                    f"rc={r_a9.returncode} out={r_a9.stdout!r} err={r_a9.stderr!r}",
                )
                r_a9s = run_cmd([
                    "strace", "-qq", "-e", "inject=landlock_create_ruleset:retval=9:when=1",
                    str(sb_exe), "abi9_strict", str(root_dir),
                ])
                check(
                    r_a9s.returncode == 0 and "ABI9_STRICT_95_OK" in r_a9s.stdout,
                    "Landlock ABI 9 with require_landlock_udp=true returns EOPNOTSUPP (95)",
                    f"rc={r_a9s.returncode} out={r_a9s.stdout!r} err={r_a9s.stderr!r}",
                )

        print("\n=== 3. CAS Closure, Reverse Dependents & Hash-Preserving Rename ===")
        proj = td / "cas_proj"
        (proj / "src").mkdir(parents=True)
        (proj / "sweat.json").write_text('{"name":"casdemo","version":"0.1.0","entry":"src/main.swt"}\n')
        (proj / "src" / "math_ops.swt").write_text(
            "module casdemo.math_ops\n\n"
            "pub fn leaf(x: Int) -> Int {\n  x + 7\n}\n\n"
            "pub fn mid(x: Int) -> Int {\n  leaf(x) * 2\n}\n\n"
            "pub fn top(x: Int) -> Int {\n  mid(x) + 1\n}\n\n"
            "pub fn unrelated() -> Int {\n  999\n}\n"
        )
        (proj / "src" / "main.swt").write_text(
            "module casdemo\n\n"
            "use casdemo.math_ops (leaf, top)\n\n"
            "fn shadow_check() -> Int {\n"
            "  let leaf = 100\n"
            "  leaf + 1\n"
            "}\n\n"
            "fn main() io -> Unit {\n"
            "  let v = top(5) + leaf(3) + shadow_check()\n"
            "  std.io.println(\"CAS_RES={v}\")\n"
            "}\n"
        )

        db_path = td / "codebase.db"
        r_ing = run_cmd([compiler, "cas", "ingest", str(proj), "--db", str(db_path), "--json"])
        check(r_ing.returncode == 0, "sweat cas ingest multi-file project", r_ing.stderr)

        # 3a. sweat cas dependents leaf --json
        r_dep = run_cmd([compiler, "cas", "dependents", "leaf", "--db", str(db_path), "--json"])
        check(r_dep.returncode == 0, "sweat cas dependents leaf", r_dep.stderr)
        if r_dep.returncode == 0:
            dj = json.loads(r_dep.stdout)
            dep_names = {d["name"]: d["depth"] for d in dj["dependents"]}
            check(
                "mid" in dj["direct"]
                and dep_names.get("mid") == 1
                and dep_names.get("top") == 2
                and "main" in dep_names
                and "unrelated" not in dep_names,
                f"direct & transitive dependents of `leaf`: direct={dj['direct']} all={dep_names}",
                r_dep.stdout,
            )

        # 3b. sweat cas closure top --json (exercises exported cas_resolve_def_closure)
        r_cl = run_cmd([compiler, "cas", "closure", "top", "--db", str(db_path), "--json"])
        check(r_cl.returncode == 0, "sweat cas closure top", r_cl.stderr)
        if r_cl.returncode == 0:
            cj = json.loads(r_cl.stdout)
            src_cl = cj["source"]
            i_leaf = src_cl.find("fn leaf")
            i_mid = src_cl.find("fn mid")
            i_top = src_cl.find("fn top")
            check(
                len(cj["hashes"]) == 3
                and 0 <= i_leaf < i_mid < i_top
                and "unrelated" not in src_cl,
                "cas_resolve_def_closure emits exact topological closure (leaf < mid < top, excludes unrelated)",
                f"hashes={len(cj['hashes'])} src={src_cl!r}",
            )

        # 3c. sweat cas rename leaf base_step --json
        r_ren = run_cmd([compiler, "cas", "rename", "leaf", "base_step", "--db", str(db_path), "--json"])
        check(r_ren.returncode == 0, "sweat cas rename leaf -> base_step", r_ren.stderr)
        if r_ren.returncode == 0:
            rj = json.loads(r_ren.stdout)
            check(
                rj["status"] == "renamed"
                and rj["struct_hash_preserved"] is True
                and rj["old_hash"] != rj["new_hash"]
                and rj["updated_defs"] >= 3,
                f"hash-preserving rename preserved struct_hash={rj['struct_hash'][:18]}... updated_defs={rj['updated_defs']}",
                r_ren.stdout,
            )

            # Verify log history records parent commit
            r_log = run_cmd([compiler, "cas", "log", "--db", str(db_path), "--json"])
            lj = json.loads(r_log.stdout)
            check(len(lj["commits"]) == 2, f"sweat cas log tracks pre-rename parent commit ({len(lj['commits'])} commits)")

            # Verify shadowed local `let leaf = 100` survived untouched
            r_sh = run_cmd([compiler, "cas", "show", "shadow_check", "--db", str(db_path), "--json"])
            sj = json.loads(r_sh.stdout)
            check("let leaf = 100" in sj["source"], "shadowed local `let leaf` preserved untouched by rename", sj["source"])

            # Delete original source dir and compile directly from renamed .sweat/codebase.db!
            shutil.rmtree(proj)
            cas_out = td / "cas_built_bin"
            r_bld = run_cmd([compiler, "cas", "build", "--db", str(db_path), "-o", str(cas_out)])
            check(r_bld.returncode == 0, "sweat cas build compiles renamed DB with source dir deleted", r_bld.stderr)
            if r_bld.returncode == 0:
                # top(5) = (5+7)*2+1 = 25; base_step(3) = 10; shadow_check() = 101 -> sum = 136
                r_run = run_cmd([str(cas_out)])
                check(
                    r_run.returncode == 0 and "CAS_RES=136" in r_run.stdout,
                    f"renamed DB binary runs and prints exact CAS_RES=136 (got {r_run.stdout.strip()!r})",
                    r_run.stderr,
                )

            # Verify SQLite PRAGMA integrity_check
            con = sqlite3.connect(str(db_path))
            ic = con.execute("PRAGMA integrity_check").fetchone()[0]
            con.close()
            check(ic == "ok", "post-rename SQLite PRAGMA integrity_check == ok", ic)

        # 3d. Cross-module ambiguity rejection, selective import isolation & caller collision checks
        amb_proj = td / "cas_amb_proj"
        (amb_proj / "src").mkdir(parents=True)
        (amb_proj / "sweat.json").write_text('{"name":"ambdemo","version":"0.1.0","entry":"src/main.swt"}\n')
        (amb_proj / "src" / "a.swt").write_text(
            "module ambdemo.a\n\n"
            "pub fn helper() -> Int { 10 }\n\n"
            "pub fn other() -> Int { 20 }\n"
        )
        (amb_proj / "src" / "b.swt").write_text(
            "module ambdemo.b\n\n"
            "pub fn helper() -> Int { 30 }\n"
        )
        (amb_proj / "src" / "c.swt").write_text(
            "module ambdemo.c\n\n"
            "use ambdemo.a (helper)\n\n"
            "pub fn clash() -> Int { 99 }\n\n"
            "pub fn from_c() -> Int { helper() + 1 }\n"
        )
        (amb_proj / "src" / "main.swt").write_text(
            "module ambdemo\n\n"
            "use ambdemo.a (other)\n"
            "use ambdemo.b (helper)\n"
            "use ambdemo.c (from_c)\n\n"
            "fn main() io -> Unit {\n"
            "  let v = other() + helper() + from_c()\n"
            "  std.io.println(\"AMB_RES={v}\")\n"
            "}\n"
        )
        amb_db = td / "amb.db"
        r_aing = run_cmd([compiler, "cas", "ingest", str(amb_proj), "--db", str(amb_db), "--json"])
        check(r_aing.returncode == 0, "ingest multi-module ambiguity test project", r_aing.stderr)

        # Ambiguous plain `helper` MUST be rejected
        r_amb = run_cmd([compiler, "cas", "rename", "helper", "helper_v2", "--db", str(amb_db)])
        check(
            r_amb.returncode != 0 and "ambiguous" in r_amb.stderr,
            "sweat cas rename rejects ambiguous symbol `helper` across modules a and b",
            f"rc={r_amb.returncode} err={r_amb.stderr!r}",
        )

        # Collision with `clash` in importing caller `c.swt` MUST be rejected
        r_col = run_cmd([compiler, "cas", "rename", "ambdemo.a.helper", "clash", "--db", str(amb_db)])
        check(
            r_col.returncode != 0 and "already exists" in r_col.stderr,
            "sweat cas rename rejects collision with existing symbol `clash` in importing caller c.swt",
            f"rc={r_col.returncode} err={r_col.stderr!r}",
        )

        # Qualified `ambdemo.a.helper` -> `a_helper` updates a.swt & c.swt while leaving main.swt's `use ambdemo.b (helper)` intact!
        r_qren = run_cmd([compiler, "cas", "rename", "ambdemo.a.helper", "a_helper", "--db", str(amb_db), "--json"])
        check(r_qren.returncode == 0, "sweat cas rename ambdemo.a.helper -> a_helper succeeds", r_qren.stderr)
        if r_qren.returncode == 0:
            # Also disambiguate `b.helper` via `#b3:` hash!
            r_ls = run_cmd([compiler, "cas", "ls", "--db", str(amb_db), "--json"])
            ls_data = json.loads(r_ls.stdout)
            b_hash = next(e["hash"] for e in ls_data["entries"] if e["name"] == "helper" and e["file_path"].endswith("b.swt"))
            r_hren = run_cmd([compiler, "cas", "rename", b_hash, "b_helper", "--db", str(amb_db), "--json"])
            check(r_hren.returncode == 0, "sweat cas rename #b3:<hash> -> b_helper succeeds", r_hren.stderr)

            shutil.rmtree(amb_proj)
            amb_bin = td / "amb_built"
            r_abld = run_cmd([compiler, "cas", "build", "--db", str(amb_db), "-o", str(amb_bin)])
            check(r_abld.returncode == 0, "sweat cas build compiles cleanly after cross-module qualified + hash renames", r_abld.stderr)
            if r_abld.returncode == 0:
                r_arun = run_cmd([str(amb_bin)])
                # other(20) + b_helper(30) + from_c(a_helper(10)+1=11) = 61
                check(
                    r_arun.returncode == 0 and "AMB_RES=61" in r_arun.stdout,
                    f"cross-module renamed DB runs cleanly with AMB_RES=61 (got {r_arun.stdout.strip()!r})",
                    r_arun.stderr,
                )

    print(f"\nSummary (test_sandbox_caps_cas): {passed} passed, {failed} failed")
    sys.exit(0 if failed == 0 else 1)


if __name__ == "__main__":
    main()
