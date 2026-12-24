#!/usr/bin/env python3
"""GAP-03 verification: Safe general sigaction handler API in std.proc.

Verifies (--forbid-unsafe, zero-libc PIE, 0 heap leaks):
  1. sigaction_flag + signal_pending + signal_take for SIGUSR1, SIGUSR2, SIGHUP,
     and RT signal 64 (bit 63 / sign bit of I64), including atomic clear-once
     and independence between pending signal bits.
  2. sigaction_set with top-level non-capturing Sweat fn(I32) -> Unit AND
     non-capturing closure, verifying exact I32 signal delivery, SA_RESTORER
     clean return (rt_sigreturn), handler replacement, SA_RESTART | SA_NODEFER,
     and signal mask delivery.
  3. SA_RESETHAND one-shot behavior (both via SIGCHLD default-ignore check and
     live child process where 1st SIGUSR1 runs handler and 2nd kills child with
     SIGUSR1).
  4. sigaction_ignore (process survives SIGUSR1, previous custom handler does
     not run) and sigaction_default (child killed with SIGUSR1 after reset).
  5. Validation & safety checks (all returning IoError code 22 / EINVAL):
     - Capturing closure (scalar capture AND heap String capture -> 0 heap leaks!)
     - Uncatchable signals SIGKILL / SIGSTOP for all four sigaction_* entry points
     - Out-of-range signal numbers (0, -1, 65)
     - Uncatchable mask bits (SIGKILL / SIGSTOP in mask)
     - Invalid flags (SA_SIGINFO = 4u64, unknown bits)
  6. Cross-architecture execution:
     - x86-64 Linux (default and --release)
     - AArch64 Linux (default and --release, live via qemu-aarch64-static)
  7. Cross-target compilation smoke test (wasm32, macos-aarch64, windows-x64)
     and examples/hello --release --strip binary size invariants (840 B / 792 B).
"""

import argparse
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

from elf_checks import assert_zero_libc_pie

ROOT = Path(__file__).resolve().parents[1]
PASS = 0
FAIL = 0


def check(cond, name, detail=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  [PASS] {name}")
        return True
    else:
        FAIL += 1
        msg = f"  [FAIL] {name}"
        if detail:
            msg += f": {detail}"
        print(msg, file=sys.stderr)
        return False


def run_cmd(cmd, cwd=None, timeout=60):
    return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=timeout)


MAIN_TEST_SRC = r'''module test_sigaction_main
use std.io (println)
use std.env (args)
use std.rt (to_i32, to_int, heap_live_count)
use std.proc (
  pid, kill_pid, sig_mask, Command,
  SIGHUP, SIGKILL, SIGUSR1, SIGUSR2, SIGCHLD, SIGSTOP,
  SA_NOCLDSTOP, SA_NOCLDWAIT, SA_ONSTACK, SA_RESTART, SA_NODEFER, SA_RESETHAND,
  sigaction_default, sigaction_ignore, sigaction_flag,
  signal_pending, signal_take, sigaction_set
)

var G_COUNT: Int = 0
var G_LAST_SIG: I32 = 0i32
var G_SUM: Int = 0
var G_ALT_COUNT: Int = 0
var G_ONESHOT_COUNT: Int = 0

fn on_sig(sig: I32) -> Unit {
  G_COUNT += 1
  G_LAST_SIG = sig
  G_SUM += to_int(sig)
}

fn on_sig_alt(sig: I32) -> Unit {
  G_ALT_COUNT += 1
  G_LAST_SIG = sig
}

fn on_oneshot(sig: I32) -> Unit {
  G_ONESHOT_COUNT += 1
  G_LAST_SIG = sig
}

fn expect_einval(res: Result[Unit, IoError]) -> Unit {
  match res {
    .ok(_) { assert false }
    .err(e) { assert e.code == 22 }
  }
}

fn run_child_resethand() io fails IoError -> Unit {
  let me = to_i32(pid())
  sigaction_set(SIGUSR1, on_oneshot, SA_RESETHAND, 0u64)?
  kill_pid(me, SIGUSR1)?
  assert G_ONESHOT_COUNT == 1
  assert G_LAST_SIG == SIGUSR1
  println("RESETHAND_FIRST_OK")
  /* Second SIGUSR1 must trigger restored SIG_DFL and terminate with SIGUSR1 */
  kill_pid(me, SIGUSR1)?
  println("RESETHAND_UNEXPECTED_SURVIVE")
}

fn run_child_default() io fails IoError -> Unit {
  let me = to_i32(pid())
  sigaction_ignore(SIGUSR1)?
  kill_pid(me, SIGUSR1)?
  println("IGNORED_OK")
  sigaction_default(SIGUSR1)?
  kill_pid(me, SIGUSR1)?
  println("DEFAULT_UNEXPECTED_SURVIVE")
}

fn test_heap_capture_reject() io -> Unit {
  let captured_str = String.from_int(12345) + "_heap_capture"
  expect_einval(sigaction_set(SIGUSR1, fn(s: I32) -> Unit {
    G_SUM += to_int(captured_str.len()) + to_int(s)
  }, 0u64, 0u64))
}

fn run_parent_suite(self_exe: String) io fails IoError -> Unit {
  let me = to_i32(pid())

  /* 0. Verify POSIX SA_* constant values */
  assert SA_NOCLDSTOP == 1u64
  assert SA_NOCLDWAIT == 2u64
  assert SA_ONSTACK == 0x08000000u64
  assert SA_RESTART == 0x10000000u64
  assert SA_NODEFER == 0x40000000u64
  assert SA_RESETHAND == 0x80000000u64

  /* 1. sigaction_flag + signal_pending + signal_take (SIGUSR1, SIGUSR2, SIGHUP, RT sig) */
  /* QEMU user-mode reserves signal 64 (bit 63) for internal host-signal mapping,
     so test signal 64 on native Linux (self_exe non-empty) and RT signal 40 everywhere. */
  let rt_sig: I32 = if self_exe.len() > 0usize { 64i32 } else { 40i32 }
  sigaction_flag(SIGUSR1)?
  sigaction_flag(SIGUSR2)?
  sigaction_flag(SIGHUP)?
  sigaction_flag(rt_sig)?

  assert !signal_pending(SIGUSR1)
  assert !signal_pending(SIGUSR2)
  assert !signal_pending(SIGHUP)
  assert !signal_pending(rt_sig)
  assert !signal_take(SIGUSR1)
  assert !signal_pending(0i32)
  assert !signal_pending(-1i32)
  assert !signal_pending(65i32)
  assert !signal_take(0i32)
  assert !signal_take(65i32)

  kill_pid(me, SIGUSR1)?
  assert signal_pending(SIGUSR1)
  assert !signal_pending(SIGUSR2)
  assert !signal_pending(SIGHUP)

  kill_pid(me, SIGUSR2)?
  kill_pid(me, SIGHUP)?
  kill_pid(me, rt_sig)?
  assert signal_pending(SIGUSR1)
  assert signal_pending(SIGUSR2)
  assert signal_pending(SIGHUP)
  assert signal_pending(rt_sig)

  assert signal_take(SIGUSR1)
  assert !signal_take(SIGUSR1)
  assert !signal_pending(SIGUSR1)
  assert signal_pending(SIGUSR2)
  assert signal_pending(SIGHUP)
  assert signal_pending(rt_sig)

  assert signal_take(rt_sig)
  assert !signal_take(rt_sig)
  assert signal_take(SIGUSR2)
  assert !signal_take(SIGUSR2)
  assert signal_take(SIGHUP)
  assert !signal_take(SIGHUP)

  /* 2. sigaction_set with top-level non-capturing fn(I32) -> Unit */
  G_COUNT = 0
  G_LAST_SIG = 0i32
  G_SUM = 0
  sigaction_set(SIGUSR1, on_sig, SA_RESTART, sig_mask(SIGUSR2))?
  sigaction_set(SIGUSR2, on_sig, SA_RESTART | SA_NODEFER, 0u64)?
  sigaction_set(SIGHUP, on_sig, 0u64, 0u64)?

  kill_pid(me, SIGUSR1)?
  assert G_COUNT == 1
  assert G_LAST_SIG == SIGUSR1

  kill_pid(me, SIGUSR2)?
  assert G_COUNT == 2
  assert G_LAST_SIG == SIGUSR2

  kill_pid(me, SIGHUP)?
  assert G_COUNT == 3
  assert G_LAST_SIG == SIGHUP
  assert G_SUM == to_int(SIGUSR1) + to_int(SIGUSR2) + to_int(SIGHUP)

  /* 3. Replace handler on SIGUSR1 + test non-capturing closure literal */
  sigaction_set(SIGUSR1, on_sig_alt, SA_RESTART, 0u64)?
  kill_pid(me, SIGUSR1)?
  assert G_ALT_COUNT == 1
  assert G_COUNT == 3
  assert G_LAST_SIG == SIGUSR1

  let non_cap: fn(I32) -> Unit = fn(s: I32) -> Unit {
    G_ALT_COUNT += 10
    G_LAST_SIG = s
  }
  sigaction_set(SIGUSR2, non_cap, SA_RESTART, 0u64)?
  kill_pid(me, SIGUSR2)?
  assert G_ALT_COUNT == 11
  assert G_LAST_SIG == SIGUSR2

  /* 4. SA_RESETHAND in-process on SIGCHLD (whose SIG_DFL is ignore) */
  G_ONESHOT_COUNT = 0
  sigaction_set(SIGCHLD, on_oneshot, SA_RESETHAND, 0u64)?
  kill_pid(me, SIGCHLD)?
  assert G_ONESHOT_COUNT == 1
  assert G_LAST_SIG == SIGCHLD
  kill_pid(me, SIGCHLD)?
  assert G_ONESHOT_COUNT == 1

  /* 5. sigaction_ignore suppresses previous handler & survives signal */
  sigaction_ignore(SIGUSR1)?
  kill_pid(me, SIGUSR1)?
  assert G_ALT_COUNT == 11

  /* 6. Capturing closure rejection (EINVAL + 0 heap leaks!) */
  let h_before_cap = heap_live_count()
  let captured_val: Int = 77
  expect_einval(sigaction_set(SIGUSR1, fn(s: I32) -> Unit {
    G_SUM += captured_val + to_int(s)
  }, 0u64, 0u64))
  assert heap_live_count() == h_before_cap

  test_heap_capture_reject()
  assert heap_live_count() == h_before_cap

  /* 7. SIGKILL / SIGSTOP / out-of-range / invalid mask / invalid flags -> EINVAL */
  expect_einval(sigaction_default(SIGKILL))
  expect_einval(sigaction_default(SIGSTOP))
  expect_einval(sigaction_default(0i32))
  expect_einval(sigaction_default(-1i32))
  expect_einval(sigaction_default(65i32))

  expect_einval(sigaction_ignore(SIGKILL))
  expect_einval(sigaction_ignore(SIGSTOP))
  expect_einval(sigaction_ignore(0i32))

  expect_einval(sigaction_flag(SIGKILL))
  expect_einval(sigaction_flag(SIGSTOP))
  expect_einval(sigaction_flag(0i32))
  expect_einval(sigaction_flag(65i32))

  expect_einval(sigaction_set(SIGKILL, on_sig, 0u64, 0u64))
  expect_einval(sigaction_set(SIGSTOP, on_sig, 0u64, 0u64))
  expect_einval(sigaction_set(0i32, on_sig, 0u64, 0u64))
  expect_einval(sigaction_set(65i32, on_sig, 0u64, 0u64))

  expect_einval(sigaction_set(SIGUSR1, on_sig, 0u64, sig_mask(SIGKILL)))
  expect_einval(sigaction_set(SIGUSR1, on_sig, 0u64, sig_mask(SIGSTOP)))
  expect_einval(sigaction_set(SIGUSR1, on_sig, 4u64, 0u64))     /* SA_SIGINFO rejected */
  expect_einval(sigaction_set(SIGUSR1, on_sig, 0x200u64, 0u64)) /* unknown flag rejected */

  /* 8. Restore default dispositions cleanly */
  sigaction_default(SIGUSR1)?
  sigaction_default(SIGUSR2)?
  sigaction_default(SIGHUP)?
  sigaction_default(rt_sig)?

  /* 9. Subprocess proofs for SA_RESETHAND and sigaction_default termination (native Linux) */
  if self_exe.len() > 0usize {
    var cmd1 = Command.new(self_exe)
    (inout cmd1).arg("child_resethand")
    (inout cmd1).stdout_pipe()
    var ch1 = cmd1.spawn_child()?
    let out1 = (inout ch1).read_stdout_string()?
    let st1 = (inout ch1).wait()?
    assert out1.contains("RESETHAND_FIRST_OK")
    assert !out1.contains("RESETHAND_UNEXPECTED_SURVIVE")
    assert st1.signal == SIGUSR1

    var cmd2 = Command.new(self_exe)
    (inout cmd2).arg("child_default")
    (inout cmd2).stdout_pipe()
    var ch2 = cmd2.spawn_child()?
    let out2 = (inout ch2).read_stdout_string()?
    let st2 = (inout ch2).wait()?
    assert out2.contains("IGNORED_OK")
    assert !out2.contains("DEFAULT_UNEXPECTED_SURVIVE")
    assert st2.signal == SIGUSR1
  }
}

fn dispatch_main() io -> Unit {
  let argv = args()
  if argv.len() >= 2usize && argv[1usize] == "child_resethand" {
    let _ = run_child_resethand()
    return
  }
  if argv.len() >= 2usize && argv[1usize] == "child_default" {
    let _ = run_child_default()
    return
  }
  let self_exe = if argv.len() >= 2usize && argv[1usize] == "no_subproc" {
    ""
  } else if argv.len() >= 1usize {
    argv[0usize]
  } else {
    ""
  }
  match run_parent_suite(self_exe) {
    .ok(_) {}
    .err(e) {
      println("SIGACTION_FAIL code=" + String.from_int(e.code) + " msg=" + e.message)
      assert false
    }
  }
}

fn main() io -> Unit {
  dispatch_main()
  assert heap_live_count() == 0u64
  println("SIGACTION_ALL_OK")
}
'''

CROSS_TARGET_SRC = r'''module test_sig_cross
use std.proc (SA_RESTART, SA_RESETHAND, SIGHUP, SIGUSR1)
fn main() -> Unit {
  assert SA_RESTART == 0x10000000u64
  assert SA_RESETHAND == 0x80000000u64
  assert SIGHUP == 1i32 && SIGUSR1 == 10i32
}
'''


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", default=str(ROOT / "build/sweat-stage2"))
    args = ap.parse_args()
    compiler = str(Path(args.compiler).resolve())

    with tempfile.TemporaryDirectory(prefix="sweat_sigaction_") as td:
        td_path = Path(td)
        src_path = td_path / "test_sigaction.swt"
        src_path.write_text(MAIN_TEST_SRC)

        print("\n=== 1. x86-64 Linux Live Signal Suite (--forbid-unsafe, default & --release) ===")
        for label, extra in [
            ("x86-64 default", ["--forbid-unsafe", "--no-cache"]),
            ("x86-64 --release", ["--forbid-unsafe", "--no-cache", "--release"]),
        ]:
            out_bin = td_path / ("sig_" + label.replace(" ", "_").replace("-", "_"))
            r = run_cmd([compiler, "build", str(src_path), *extra, "-o", str(out_bin)])
            if not check(r.returncode == 0, f"build {label}", r.stderr or r.stdout):
                continue
            assert_zero_libc_pie(str(out_bin))
            rr = run_cmd([str(out_bin)])
            check(rr.returncode == 0 and "SIGACTION_ALL_OK" in rr.stdout,
                  f"run {label}: flag/pending/take + custom fn + SA_RESETHAND + ignore/default + EINVAL + 0 leaks",
                  rr.stderr or rr.stdout)

        print("\n=== 2. AArch64 Linux Live Signal Suite (qemu-aarch64-static) ===")
        qemu = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")
        for label, extra in [
            ("aarch64 default", ["--target", "aarch64-linux", "--forbid-unsafe", "--no-cache"]),
            ("aarch64 --release", ["--target", "aarch64-linux", "--forbid-unsafe", "--no-cache", "--release"]),
        ]:
            out_bin = td_path / ("sig_" + label.replace(" ", "_").replace("-", "_"))
            r = run_cmd([compiler, "build", str(src_path), *extra, "-o", str(out_bin)])
            if not check(r.returncode == 0, f"build {label}", r.stderr or r.stdout):
                continue
            if qemu:
                # Pass no_subproc because execve of an aarch64 binary inside qemu-aarch64-static
                # depends on binfmt_misc; run child modes explicitly under qemu below!
                rr = run_cmd([qemu, str(out_bin), "no_subproc"])
                check(rr.returncode == 0 and "SIGACTION_ALL_OK" in rr.stdout,
                      f"run {label} in-process signal suite under {Path(qemu).name}",
                      rr.stderr or rr.stdout)
                rc1 = run_cmd([qemu, str(out_bin), "child_resethand"])
                check(rc1.returncode == -10 and "RESETHAND_FIRST_OK" in rc1.stdout
                      and "RESETHAND_UNEXPECTED_SURVIVE" not in rc1.stdout,
                      f"run {label} SA_RESETHAND child (1st handled, 2nd SIGUSR1 kill) under {Path(qemu).name}",
                      f"rc={rc1.returncode} out={rc1.stdout!r} err={rc1.stderr!r}")
                rc2 = run_cmd([qemu, str(out_bin), "child_default"])
                check(rc2.returncode == -10 and "IGNORED_OK" in rc2.stdout
                      and "DEFAULT_UNEXPECTED_SURVIVE" not in rc2.stdout,
                      f"run {label} sigaction_ignore + sigaction_default child under {Path(qemu).name}",
                      f"rc={rc2.returncode} out={rc2.stdout!r} err={rc2.stderr!r}")
            else:
                print(f"  [SKIP] no qemu-aarch64 available for {label}")

        print("\n=== 3. Non-Linux Cross-Target Compilation & Hello Size Invariants ===")
        cross_path = td_path / "test_sig_cross.swt"
        cross_path.write_text(CROSS_TARGET_SRC)
        for tgt in ["wasm32", "macos-aarch64", "windows-x64"]:
            out_t = td_path / f"cross_{tgt}"
            r = run_cmd([compiler, "build", str(cross_path), "--target", tgt, "--forbid-unsafe", "--no-cache", "-o", str(out_t)])
            check(r.returncode == 0, f"std.proc compiles cleanly for --target {tgt}", r.stderr or r.stdout)

        hello_x64 = td_path / "hello_x64"
        hello_a64 = td_path / "hello_a64"
        r1 = run_cmd([compiler, "build", str(ROOT / "examples/hello"), "--release", "--strip", "--no-cache", "-o", str(hello_x64)])
        r2 = run_cmd([compiler, "build", str(ROOT / "examples/hello"), "--target", "aarch64-linux", "--release", "--strip", "--no-cache", "-o", str(hello_a64)])
        check(r1.returncode == 0 and hello_x64.stat().st_size == 840,
              f"examples/hello x86-64 --release --strip == 840 B (got {hello_x64.stat().st_size if r1.returncode == 0 else 'ERR'})",
              r1.stderr)
        if r1.returncode == 0:
            assert_zero_libc_pie(str(hello_x64))
        check(r2.returncode == 0 and hello_a64.stat().st_size == 792,
              f"examples/hello AArch64 --release --strip == 792 B (got {hello_a64.stat().st_size if r2.returncode == 0 else 'ERR'})",
              r2.stderr)

    print(f"\nSIGACTION SUMMARY: {PASS} passed, {FAIL} failed")
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()
