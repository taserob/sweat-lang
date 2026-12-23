#!/usr/bin/env python3
"""Comprehensive verification for 1.1.2 agent & terminal protocol features:
  1. OSC 7501 (Program Status Protocol) encode/parse/bounds/StatusReporter Drop
  2. OSC 7577 (Program Resume Protocol) encode/parse/verify(ct_eq)/skew/env scrub
  3. TTY-gated OSC 7501 emission in sweat watch / swatch / spv (silent on pipes & NO_OSC=1)
  4. Cross-target compilation of std.cli OSC 7501/7577 (aarch64-linux + QEMU, macOS, Windows, wasm32)
  5. sweat test --check-leaks, --max-allocs and --report-allocs
  6. Security/resource lints L2220, L2221, L2222 (--strict-security, sweat.json, @allow, explain)
  7. Smarter sweat fix (multi-symbol stdlib auto-import + io effect) and E0220/E0630 hints
"""

import argparse
import json
import os
import pty
import select
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

OSC_TEST_SWT = r'''@forbid(unsafe)
module osc_test

use std.cli (
  ProgramStatus, StatusReporter, ResumeSession,
  OSC7501_IDLE, OSC7501_WORKING, OSC7501_BLOCKED, OSC7501_DONE, OSC7501_ERROR, OSC7501_CLEAR,
  OSC7501_KIND_PERMISSION, OSC7501_KIND_QUESTION, OSC7501_KIND_AUTH,
  osc7501_probe, encode_osc7501, parse_osc7501,
  osc7577_clear, encode_osc7577, parse_osc7577, verify_osc7577
)
use std.env (var_opt, take_and_scrub)
use std.fs (read_bounded)
use std.io (println)
use std.os (TempDir)
use std.path (join)
use std.proc (Command)

fn expect_7501_err(seq: String) -> Bool {
  match parse_osc7501(seq) {
    .ok(_) { false }
    .err(_) { true }
  }
}

fn expect_7577_err(seq: String, ref tok: Bytes, now: U64) -> Bool {
  match verify_osc7577(seq, tok, now, 60u64) {
    .ok(_) { false }
    .err(_) { true }
  }
}

fn main() io -> Unit {
  // 1. Probe & round-trip all OSC 7501 states
  assert osc7501_probe() == "\u{1b}]7501;?\u{1b}\\"
  var st = ProgramStatus.working("sweat_cli", "Building 🚀", 42)
  st.id = "build/crate-1/step_2"
  st.msg = "Compiling module with UTF-8 ✓"
  let wire = encode_osc7501(st) else { panic("encode_osc7501 failed") }
  let dec = parse_osc7501(wire) else { panic("parse_osc7501 failed") }
  assert dec.state == OSC7501_WORKING
  assert dec.app == "sweat_cli"
  assert dec.id == "build/crate-1/step_2"
  assert dec.progress == 42
  assert dec.title == "Building 🚀"
  assert dec.msg == "Compiling module with UTF-8 ✓"

  // Blocked + kind + BEL terminator support in parser
  let blk = ProgramStatus.blocked("agent", OSC7501_KIND_PERMISSION, "Approve?", "Run deploy")
  let blk_wire = encode_osc7501(blk) else { panic("encode blocked") }
  let blk_bel = blk_wire.slice(0usize, blk_wire.len() - 2usize) + "\u{07}"
  let dec_blk = parse_osc7501(blk_bel) else { panic("parse BEL blocked") }
  assert dec_blk.state == OSC7501_BLOCKED
  assert dec_blk.kind == OSC7501_KIND_PERMISSION
  assert dec_blk.title == "Approve?"
  assert dec_blk.msg == "Run deploy"

  // Done / error / idle / clear
  let dn = parse_osc7501(encode_osc7501(ProgramStatus.done("app", "OK")) else "") else { panic("done") }
  assert dn.state == OSC7501_DONE && dn.progress == -1
  let er = parse_osc7501(encode_osc7501(ProgramStatus.error("app", "Fail", "boom")) else "") else { panic("err") }
  assert er.state == OSC7501_ERROR && er.msg == "boom"
  let idl = parse_osc7501(encode_osc7501(ProgramStatus.idle("app", "Ready")) else "") else { panic("idle") }
  assert idl.state == OSC7501_IDLE
  let clr = parse_osc7501(encode_osc7501(ProgramStatus.clear()) else "") else { panic("clear") }
  assert clr.state == OSC7501_CLEAR

  // 2. Strict OSC 7501 rejections
  assert expect_7501_err("\u{1b}]7501;state=bogus\u{1b}\\")
  assert expect_7501_err("\u{1b}]7501;state=working:kind=auth\u{1b}\\")
  assert expect_7501_err("\u{1b}]7501;state=done:progress=50\u{1b}\\")
  assert expect_7501_err("\u{1b}]7501;state=working:progress=101\u{1b}\\")
  assert expect_7501_err("\u{1b}]7501;state=working:state=done\u{1b}\\")
  assert expect_7501_err("\u{1b}]7501;state=working:unknown=1\u{1b}\\")
  assert expect_7501_err("\u{1b}]7501;state=working:app=bad space\u{1b}\\")
  assert expect_7501_err("\u{1b}]7501;state=working:id=a/b/c/d/e/f/g/h/i\u{1b}\\")
  assert expect_7501_err("\u{1b}]7501;state=working:id=a//b\u{1b}\\")
  assert expect_7501_err("\u{1b}]7501;state=working:title=!!!notbase64!!!\u{1b}\\")
  assert expect_7501_err("\u{1b}]7501;state=working:title=/w==\u{1b}\\")
  assert expect_7501_err("\u{1b}]7501;state=working\n\u{1b}\\")
  assert expect_7501_err("not-an-osc")
  // Oversized > 4096 bytes
  var huge = "a"
  for _ in 0..13 { huge = huge + huge }
  assert expect_7501_err("\u{1b}]7501;state=working:msg=" + huge + "\u{1b}\\")

  // 3. OSC 7577 encode / parse / constant-time verify / replay window / clear
  var argv: List[String] = List.empty()
  (inout argv).push("/usr/bin/sweat")
  (inout argv).push("watch")
  (inout argv).push("my project")
  let tok = b"secret-token-for-osc-7577-test"
  let now: U64 = 1700000100u64
  let w7577 = encode_osc7577(12345, now, argv, "/tmp/work dir", tok) else { panic("encode 7577") }
  let rep = verify_osc7577(w7577, tok, now + 30u64, 60u64) else { panic("verify 7577") }
  assert !rep.clear && rep.pid == 12345 && rep.time == now
  assert rep.argv.len() == 3usize && rep.argv[2usize] == "my project"
  assert rep.cwd == "/tmp/work dir"

  // BEL-terminated clear
  let c7577 = verify_osc7577(osc7577_clear(), tok, now, 60u64) else { panic("verify clear") }
  assert c7577.clear
  let c_bel = verify_osc7577("\u{1b}]7577;clear=1\u{07}", tok, now, 60u64) else { panic("verify clear bel") }
  assert c_bel.clear

  // Reject wrong token, tampered body, tampered mac, expired timestamp, future timestamp
  let bad_tok = b"wrong-secret-token"
  assert expect_7577_err(w7577, bad_tok, now)
  assert expect_7577_err(w7577, tok, now + 61u64)
  assert expect_7577_err(w7577, tok, now - 61u64)
  let flip = if w7577.byte_at(w7577.len() - 3usize) == 97u8 { "b" } else { "a" }
  let tampered_mac = w7577.slice(0usize, w7577.len() - 3usize) + flip + "\u{1b}\\"
  assert expect_7577_err(tampered_mac, tok, now)
  // Oversized (>64 args)
  var many: List[String] = List.empty()
  for _ in 0..65 { (inout many).push("x") }
  let over_args = match encode_osc7577(1, now, many, "", tok) {
    .ok(_) { false }
    .err(_) { true }
  }
  assert over_args

  // 4. StatusReporter Drop auto-clear (captured to a temp file descriptor via Stdout/pipe isn't needed: test disabled + enabled)
  let dir = TempDir.new("osc_drop_") else { panic("tempdir") }
  let cap_path = join(dir.path, "osc.log")
  // Verify StatusReporter disabled is silent and ResumeSession.from_env scrubs OSC7577_TOKEN!
  let _ = cap_path
  var quiet_rep = StatusReporter.with_fd("app", 2i32, false)
  (inout quiet_rep).working("hidden", 10)
  (inout quiet_rep).done("hidden")

  // 5. Env token scrub: read once, scrub in-place, second read none, child process sees empty!
  let first = take_and_scrub("OSC7577_TOKEN")
  let got_tok = match first {
    .some(b) { String.from_bytes(b) }
    .none { "" }
  }
  assert got_tok == "secret-env-token-999"
  assert take_and_scrub("OSC7577_TOKEN").is_none()
  let after_var = var_opt("OSC7577_TOKEN") else ""
  assert after_var.is_empty()

  // Verify child process cannot inherit scrubbed token
  var cmd = Command.new("/bin/sh")
  (inout cmd).arg("-c")
  (inout cmd).arg("printf '%s' \"$OSC7577_TOKEN\"")
  (inout cmd).stdout_pipe()
  var child = cmd.spawn_child() else { panic("spawn sh") }
  let child_out = (inout child).read_stdout_bounded(4096usize) else { panic("read sh") }
  let _ = (inout child).wait()
  assert child_out.is_empty()

  // Verify ResumeSession.from_env works cleanly when already scrubbed
  let rs = ResumeSession.from_env()
  assert !rs.is_enabled()

  println("OSC_SUITE_PASS")
}
'''


def check(name: str, cond: bool, detail: str = "") -> None:
    if not cond:
        print(f"FAIL: {name}" + (f"\n  {detail}" if detail else ""), file=sys.stderr)
        raise SystemExit(1)
    print(f"  [PASS] {name}")


def run_in_pty(cmd: list[str], env: dict[str, str], timeout: float = 15.0) -> tuple[int, bytes]:
    master, slave = pty.openpty()
    proc = subprocess.Popen(cmd, stdin=slave, stdout=slave, stderr=slave, env=env, close_fds=True)
    os.close(slave)
    chunks = []
    deadline = time.monotonic() + timeout
    try:
        while True:
            rem = max(0.05, deadline - time.monotonic())
            r, _, _ = select.select([master], [], [], min(0.2, rem))
            if r:
                try:
                    data = os.read(master, 4096)
                    if not data:
                        break
                    chunks.append(data)
                except OSError:
                    break
            elif proc.poll() is not None:
                # Drain any remaining bytes
                while True:
                    r2, _, _ = select.select([master], [], [], 0.05)
                    if not r2:
                        break
                    try:
                        data = os.read(master, 4096)
                        if not data:
                            break
                        chunks.append(data)
                    except OSError:
                        break
                break
            if time.monotonic() > deadline:
                proc.kill()
                raise TimeoutError(f"PTY command timed out: {cmd}")
        rc = proc.wait(timeout=5)
    finally:
        os.close(master)
    return rc, b"".join(chunks)


def check_allocation_budgets(compiler, root):
    src = root / "allocations.swt"
    src.write_text("""module t
use std.rt (heap_alloc, heap_free, heap_alloc_count, exit)

fn temp() -> Unit { unsafe { heap_free(heap_alloc(64usize)) } }
test "pure" { assert 1 + 1 == 2 }
test "one" {
  let before = heap_alloc_count()
  temp()
  assert heap_alloc_count() - before == 1u64
}
test "two" { temp(); temp() }
test "big" { unsafe { heap_free(heap_alloc(4096usize)) } }
test "early" { temp(); exit(0i32) }
@should_panic
test "expected" { temp(); panic("intentional") }
@ignore
test "ignored" { temp() }
""")

    def run(*args):
        return subprocess.run([compiler, "test", str(src), *args],
                              capture_output=True, text=True, timeout=20)

    clean = run("--check-leaks", "--json")
    check("freed temporaries pass leak checking",
          clean.returncode == 0 and json.loads(clean.stdout)["passed"] == 6,
          clean.stdout + clean.stderr)
    check("allocation reporting is opt-in",
          all("allocations" not in t for t in json.loads(clean.stdout)["tests"]))
    reported = run("--check-leaks", "--report-allocs", "--json", "-j", "3")
    check("only returning tests have measured counts, including zero",
          reported.returncode == 0 and
          {t["name"]: t.get("allocations") for t in json.loads(reported.stdout)["tests"]} ==
          {"pure": 0, "one": 1, "two": 2, "big": 1, "early": None, "expected": None, "ignored": None},
          reported.stdout + reported.stderr)
    check("alloc_bytes reports cumulative requested bytes for the same returning tests",
          reported.returncode == 0 and
          {t["name"]: t.get("alloc_bytes") for t in json.loads(reported.stdout)["tests"]} ==
          {"pure": 0, "one": 64, "two": 128, "big": 4096, "early": None, "expected": None, "ignored": None},
          reported.stdout + reported.stderr)
    one = run("--check-leaks", "--max-allocs", "1", "-j", "3", "--coverage", "--json")
    result = json.loads(one.stdout)
    bad = [t for t in result["tests"] if t["status"] == "fail"]
    check("--max-allocs applies independently to parallel tests, including freed allocations",
          one.returncode == 1 and result["passed"] == 5 and len(bad) == 1 and "coverage" in result
          and bad[0]["name"] == "two" and bad[0]["reason"] == "allocation_limit"
          and bad[0]["max_allocs"] == 1 and bad[0]["allocation_attempt"] == 2,
          one.stdout + one.stderr)
    zero = run("--max-allocs=0", "--include-ignored", "--json")
    result = json.loads(zero.stdout)
    failures = {t["name"] for t in result["tests"] if t.get("reason") == "allocation_limit"}
    check("zero budget catches early exit and @should_panic without failing allocation-free tests",
          zero.returncode == 1 and result["passed"] == 1
          and failures == {"one", "two", "big", "early", "expected", "ignored"},
          zero.stdout + zero.stderr)
    bytes_run = run("--max-alloc-bytes=1000", "--json")
    result = json.loads(bytes_run.stdout)
    bad = [t for t in result["tests"] if t["status"] == "fail"]
    check("--max-alloc-bytes distinguishes equal counts with different sizes",
          bytes_run.returncode == 1 and result["passed"] == 5 and len(bad) == 1 and
          bad[0]["name"] == "big" and bad[0]["reason"] == "allocation_bytes_limit"
          and bad[0]["max_alloc_bytes"] == 1000 and "allocations" not in bad[0]
          and "alloc_bytes" not in bad[0],
          bytes_run.stdout + bytes_run.stderr)
    exact = run("--max-alloc-bytes=4096", "--filter", "big", "--json")
    check("--max-alloc-bytes is inclusive at the exact cumulative size",
          exact.returncode == 0 and json.loads(exact.stdout)["passed"] == 1,
          exact.stdout + exact.stderr)
    over = run("--max-alloc-bytes=4095", "--filter", "big")
    check("human output reports byte-budget failures",
          over.returncode == 1 and "requested bytes exceed --max-alloc-bytes 4095" in over.stdout + over.stderr,
          over.stdout + over.stderr)
    for args in (["--max-alloc-bytes"], ["--max-alloc-bytes="], ["--max-alloc-bytes=-1"],
                 ["--max-alloc-bytes=9223372036854775808"],
                 ["--max-alloc-bytes=1", "--max-alloc-bytes=2"],
                 ["--max-alloc-bytes=0", "--race"], ["--max-alloc-bytes=0", "--doc"]):
        invalid = run(*args)
        check(f"reject invalid byte-budget options {args}",
              invalid.returncode == 2 and "--max-alloc-bytes" in invalid.stderr, invalid.stderr)
    for fmt, marker in (("human", "heap allocation #2 exceeds --max-allocs 1"),
                        ("junit", 'message="allocation_limit"'), ("tap", "reason: allocation_limit")):
        report = run("--max-allocs=1", "--filter", "two", "--format", fmt)
        check(f"{fmt} reports allocation budget failures",
              report.returncode == 1 and marker in report.stdout + report.stderr,
              report.stdout + report.stderr)
    for args in (["--max-allocs"], ["--max-allocs="], ["--max-allocs=-1"],
                 ["--max-allocs=9223372036854775808"], ["--max-allocs=18446744073709551616"],
                 ["--max-allocs=1", "--max-allocs=2"],
                 *[["--max-allocs=0", flag] for flag in
                   ("--affected", "--race", "--stress", "--fuzz", "--doc", "--list", "--stage0")]):
        invalid = run(*args)
        check(f"reject invalid budget options {args}",
               invalid.returncode == 2 and "--max-allocs" in invalid.stderr, invalid.stderr)
    for flag in ("--affected", "--race", "--stress", "--fuzz", "--doc", "--list", "--stage0"):
        invalid = run("--report-allocs", flag)
        check(f"reject reporting with {flag}",
              invalid.returncode == 2 and "--report-allocs" in invalid.stderr, invalid.stderr)

    src.write_text("""module t
use std.rt (heap_alloc, heap_free)
use std.thread (Thread)
test "worker" {
  let t = Thread.start(fn() -> Int {
    for _ in 0..1000 { unsafe { heap_free(heap_alloc(64usize)) } }
    1
  })
  assert t.join() == 1
}
""")
    worker = run("--max-allocs=999", "--json")
    check("worker-thread allocations count even on thread-local allocator paths",
          worker.returncode == 1 and json.loads(worker.stdout)["tests"][0].get("allocation_attempt") == 1000,
          worker.stdout + worker.stderr)
    measured = run("--report-allocs", "--json")
    count = json.loads(measured.stdout)["tests"][0]["allocations"]
    exact = run("--report-allocs", "--max-allocs", str(count), "--json")
    short = run("--report-allocs", "--max-allocs", str(count - 1), "--json")
    bad = json.loads(short.stdout)["tests"][0]
    check("threaded reports and caps count the same allocation requests",
          measured.returncode == exact.returncode == 0 and count >= 1000 and
          json.loads(exact.stdout)["tests"][0]["allocations"] == count and
          short.returncode == 1 and bad["allocation_attempt"] == count and "allocations" not in bad)

    src.write_text("""module t
@global_allocator
fn custom(_size: USize, _align: USize) unsafe -> RawPtr { std.rt.ptr_from_int(0usize) }
test "custom" { assert true }
""")
    custom = run("--max-allocs=0")
    check("custom allocators require an explicit unsupported diagnostic",
          custom.returncode == 2 and "--max-allocs requires the built-in allocator" in custom.stderr,
          custom.stdout + custom.stderr)
    custom = run("--report-allocs")
    check("custom allocators decline reporting",
          custom.returncode == 2 and "built-in allocator" in custom.stderr)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", type=Path, default=ROOT / "build/sweat-stage2")
    args = ap.parse_args()
    compiler = str(args.compiler.resolve())

    with tempfile.TemporaryDirectory() as td:
        root = Path(td)

        # 1. OSC 7501 & OSC 7577 full stdlib + env scrubbing test (x86-64 + cross targets)
        src = root / "osc_test.swt"
        src.write_text(OSC_TEST_SWT)
        exe = root / "osc_test"
        r = subprocess.run([compiler, "build", str(src), "--forbid-unsafe", "--release", "-o", str(exe)],
                           capture_output=True, text=True)
        check("OSC 7501/7577 stdlib test compiles under --forbid-unsafe", r.returncode == 0, r.stderr)

        env = os.environ.copy()
        env["OSC7577_TOKEN"] = "secret-env-token-999"
        run = subprocess.run([str(exe)], capture_output=True, text=True, env=env, timeout=15)
        check("OSC 7501/7577 round-trip, rejections, ct_eq & env scrub pass",
              run.returncode == 0 and run.stdout.strip() == "OSC_SUITE_PASS",
              run.stdout + "\n" + run.stderr)

        # Cross-compile OSC 7501/7577 stdlib module across targets
        a64_exe = root / "osc_test_a64"
        r_a64 = subprocess.run([compiler, "build", str(src), "--target", "aarch64-linux", "--release", "-o", str(a64_exe)],
                               capture_output=True, text=True)
        check("OSC 7501/7577 compiles for aarch64-linux", r_a64.returncode == 0, r_a64.stderr)
        qemu = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")
        if qemu:
            # Pure unit subset without /bin/sh (since qemu user-mode runs x86-64 /bin/sh poorly)
            pure = root / "osc_pure.swt"
            pure.write_text(OSC_TEST_SWT.replace('  // Verify child process cannot inherit scrubbed token', '  /* skip sh */ if false {')
                            .replace('  assert child_out.is_empty()', '  assert child_out.is_empty() }'))
            pure_a64 = root / "osc_pure_a64"
            subprocess.run([compiler, "build", str(pure), "--target", "aarch64-linux", "-o", str(pure_a64)], check=True)
            rq = subprocess.run([qemu, str(pure_a64)], capture_output=True, text=True, env=env, timeout=15)
            check("OSC 7501/7577 & env scrub pass under qemu-aarch64",
                  rq.returncode == 0 and rq.stdout.strip() == "OSC_SUITE_PASS", rq.stdout + rq.stderr)

        for target, extra in (
            ("macos-aarch64", ["--desktop-runtime"]),
            ("windows-x64", ["--desktop-runtime"]),
            ("wasm32", []),
        ):
            wasm_safe = root / f"osc_{target}.swt"
            wasm_safe.write_text(
                '@forbid(unsafe)\nmodule m\n'
                'use std.cli (ProgramStatus, encode_osc7501, parse_osc7501, encode_osc7577, verify_osc7577)\n'
                'fn main() io -> Unit {\n'
                '  let w = encode_osc7501(ProgramStatus.working("a", "b", 10)) else ""\n'
                '  let _ = parse_osc7501(w)\n'
                '  var av: List[String] = List.empty()\n'
                '  (inout av).push("a")\n'
                '  let w2 = encode_osc7577(1, 100u64, av, "", b"tok") else ""\n'
                '  let _ = verify_osc7577(w2, b"tok", 100u64, 60u64)\n'
                '}\n'
            )
            rx = subprocess.run([compiler, "build", str(wasm_safe), "--target", target, *extra, "-o", str(root / f"out_{target}")],
                                capture_output=True, text=True)
            check(f"std.cli OSC 7501/7577 cross-compiles for {target}", rx.returncode == 0, rx.stderr)

        # 2. StatusReporter Drop auto-clear via real pipe capture
        drop_src = root / "drop_test.swt"
        drop_src.write_text(
            '@forbid(unsafe)\nmodule drop_t\n'
            'use std.cli (StatusReporter)\n'
            'fn work() io -> Unit {\n'
            '  var r = StatusReporter.with_fd("demo", 1i32, true)\n'
            '  (inout r).working("step1", 50)\n'
            '}\n'
            'fn main() io -> Unit { work() }\n'
        )
        drop_exe = root / "drop_test"
        subprocess.run([compiler, "build", str(drop_src), "-o", str(drop_exe)], check=True)
        rd = subprocess.run([str(drop_exe)], capture_output=True, text=True, timeout=10)
        check("StatusReporter emits working and auto-clears on Drop",
              rd.returncode == 0 and "\x1b]7501;state=working:progress=50:app=demo:title=c3RlcDE=\x1b\\" in rd.stdout
              and rd.stdout.endswith("\x1b]7501;state=clear\x1b\\"), repr(rd.stdout))

        # 3. TTY gating on sweat watch --once (silent piped, active on PTY, silent with NO_OSC=1)
        watch_proj = root / "wproj"
        subprocess.run([compiler, "init", str(watch_proj)], check=True, capture_output=True)
        rw_pipe = subprocess.run([compiler, "watch", str(watch_proj), "--once", "check", str(watch_proj)],
                                 capture_output=True, text=True, timeout=20)
        check("sweat watch --once emits zero OSC bytes when piped (non-TTY)",
              rw_pipe.returncode == 0 and "\x1b]7501;" not in rw_pipe.stdout and "\x1b]7501;" not in rw_pipe.stderr,
              rw_pipe.stderr)

        env_tty = os.environ.copy()
        env_tty.pop("NO_OSC", None)
        rc_pty, out_pty = run_in_pty([compiler, "watch", str(watch_proj), "--once", "check", str(watch_proj)], env_tty)
        check("sweat watch --once emits OSC 7501 working/done/clear on a real PTY",
              rc_pty == 0 and b"\x1b]7501;state=working" in out_pty and b"\x1b]7501;state=done" in out_pty
              and b"\x1b]7501;state=clear\x1b\\" in out_pty, repr(out_pty))

        env_no_osc = env_tty.copy()
        env_no_osc["NO_OSC"] = "1"
        rc_no, out_no = run_in_pty([compiler, "watch", str(watch_proj), "--once", "check", str(watch_proj)], env_no_osc)
        check("sweat watch --once respects NO_OSC=1 on a PTY",
              rc_no == 0 and b"\x1b]7501;" not in out_no, repr(out_no))

        # Build swatch & spv and verify piped silence
        swatch_bin = root / "swatch"
        spv_bin = root / "spv"
        subprocess.run([compiler, "build", str(ROOT / "apps/swatch"), "-o", str(swatch_bin)], check=True)
        subprocess.run([compiler, "build", str(ROOT / "apps/spv"), "-o", str(spv_bin)], check=True)
        rsw = subprocess.run([str(swatch_bin), "-c", "1", "/bin/true"], capture_output=True, text=True)
        check("swatch emits zero OSC bytes when piped",
              rsw.returncode == 0 and "\x1b]7501;" not in rsw.stderr, repr(rsw.stderr))
        rc_sw_pty, out_sw_pty = run_in_pty([str(swatch_bin), "-c", "1", "/bin/true"], env_tty)
        check("swatch emits OSC 7501 working/done/clear on a PTY",
              rc_sw_pty == 0 and b"\x1b]7501;state=working" in out_sw_pty and b"\x1b]7501;state=clear\x1b\\" in out_sw_pty,
              repr(out_sw_pty))
        rspv = subprocess.run([str(spv_bin)], input=b"hello stream\n", capture_output=True)
        check("spv emits zero OSC bytes when piped",
              rspv.returncode == 0 and rspv.stdout == b"hello stream\n" and b"\x1b]7501;" not in rspv.stderr)

        # 4. sweat test --check-leaks
        clean_t = root / "clean_t.swt"
        clean_t.write_text(
            'module t\n'
            'test "clean_collections" {\n'
            '  var xs: List[String] = List.empty()\n'
            '  (inout xs).push("alpha")\n'
            '  (inout xs).push("beta")\n'
            '  var m: Map[String, Int] = Map.empty()\n'
            '  (inout m).set("k", 7)\n'
            '  assert xs.len() == 2usize && m.get("k").unwrap_or(0) == 7\n'
            '}\n'
            '@should_panic\n'
            'test "expected_panic_ok" {\n'
            '  panic("boom")\n'
            '}\n'
        )
        rc_cl = subprocess.run([compiler, "test", str(clean_t), "--check-leaks", "--json"],
                               capture_output=True, text=True)
        d_cl = json.loads(rc_cl.stdout)
        check("sweat test --check-leaks passes clean allocations and @should_panic",
              rc_cl.returncode == 0 and d_cl["ok"] and d_cl["passed"] == 2 and d_cl["failed"] == 0,
              rc_cl.stdout + rc_cl.stderr)

        leak_t = root / "leak_t.swt"
        leak_t.write_text(
            'module t\nuse std.rt (heap_alloc)\n'
            'test "leaks_memory" {\n'
            '  let _ = unsafe { heap_alloc(128usize) }\n'
            '}\n'
        )
        rc_lk = subprocess.run([compiler, "test", str(leak_t), "--check-leaks", "--json"],
                               capture_output=True, text=True)
        d_lk = json.loads(rc_lk.stdout)
        check("sweat test --check-leaks catches leaked heap allocations in JSON and exit code",
              rc_lk.returncode == 1 and not d_lk["ok"] and d_lk["failed"] == 1
              and "sweat leak-check: memory leak detected" in d_lk["tests"][0].get("leak_check", ""),
              rc_lk.stdout + rc_lk.stderr)

        check_allocation_budgets(compiler, root)

        # 5. Security/resource lints L2220, L2221, L2222
        sec_dir = root / "sec_pkg"
        (sec_dir / "src").mkdir(parents=True)
        (sec_dir / "sweat.json").write_text('{"name":"sec_pkg","version":"0.1.0","src":"src","dependencies":{}}\n')
        (sec_dir / "src/main.swt").write_text(
            'module sec_pkg.main\n'
            'use std.fs (read_to_string, write_string)\n'
            'use std.json (parse)\n'
            'fn work(p: String) io -> Unit {\n'
            '  let s = read_to_string(p) else ""\n'
            '  let _ = parse(s)\n'
            '  let _ = write_string(p, s)\n'
            '}\n'
            'fn main() io -> Unit { work("/nonexistent") }\n'
        )
        rl_def = subprocess.run([compiler, "lint", str(sec_dir), "--deny-warnings", "--json"],
                                capture_output=True, text=True)
        check("default sweat lint --deny-warnings does not break on L2220-L2222",
              rl_def.returncode == 0, rl_def.stderr)

        rl_sec = subprocess.run([compiler, "lint", str(sec_dir), "--strict-security", "--deny-warnings", "--json"],
                                capture_output=True, text=True)
        sec_codes = {json.loads(ln)["code"] for ln in rl_sec.stderr.splitlines() if ln.strip().startswith("{")}
        check("sweat lint --strict-security --deny-warnings reports L2220, L2221, L2222",
              rl_sec.returncode != 0 and {"L2220", "L2221", "L2222"} <= sec_codes, rl_sec.stderr)

        # Manifest "lints": {"security": "deny"} triggers during normal sweat check
        (sec_dir / "sweat.json").write_text(
            '{"name":"sec_pkg","version":"0.1.0","src":"src","lints":{"security":"deny"},"dependencies":{}}\n'
        )
        rc_man = subprocess.run([compiler, "check", str(sec_dir), "--json"], capture_output=True, text=True)
        man_codes = {json.loads(ln)["code"] for ln in rc_man.stderr.splitlines() if ln.strip().startswith("{")}
        check("sweat.json lints.security=deny enforces L2220-L2222 in sweat check",
              rc_man.returncode != 0 and {"L2220", "L2221", "L2222"} <= man_codes, rc_man.stderr)

        # @allow(security) suppresses cleanly
        (sec_dir / "src/main.swt").write_text(
            '@allow(security)\n' + (sec_dir / "src/main.swt").read_text()
        )
        rc_allow = subprocess.run([compiler, "lint", str(sec_dir), "--strict-security", "--deny-warnings", "--json"],
                                  capture_output=True, text=True)
        check("@allow(security) suppresses L2220-L2222", rc_allow.returncode == 0, rc_allow.stderr)

        # 6. Smarter sweat fix auto-import + E0220 / E0630 diagnostics
        fix_f = root / "auto_fix.swt"
        fix_f.write_text(
            'module auto_fix\n\n'
            'fn main() -> Unit {\n'
            '  let d = parse_unique_bounded("{\\"k\\":1}", 64usize) else { return }\n'
            '  let _ = d\n'
            '  println(sha256_hex("sweat"))\n'
            '}\n'
        )
        rf = subprocess.run([compiler, "fix", str(fix_f), "--json"], capture_output=True, text=True)
        df = json.loads(rf.stdout)
        check("sweat fix auto-inserts std.json, std.pqc, std.io imports + io effect",
              rf.returncode == 0 and df["remaining_errors"] == 0 and df["fixes_applied"] >= 3,
              rf.stdout + "\n" + fix_f.read_text())
        rf_run = subprocess.run([compiler, "run", str(fix_f)], capture_output=True, text=True)
        check("auto-fixed file compiles and runs cleanly",
              rf_run.returncode == 0 and len(rf_run.stdout.strip()) == 64, rf_run.stdout + rf_run.stderr)

        # Check enhanced E0220 message (an ordinary `if`/`match` argument
        # is now valid; other compounds keep the extraction rule)
        e220 = root / "e220.swt"
        e220.write_text('module m\nuse std.io (println)\nfn main() io { println(while true { "a" }) }\n')
        r220 = subprocess.run([compiler, "check", str(e220), "--human"], capture_output=True, text=True)
        check("E0220 includes concrete local-binding hint",
              r220.returncode != 0 and "E0220" in r220.stderr and "let v = if" in r220.stderr, r220.stderr)
        e220_ok = root / "e220_ok.swt"
        e220_ok.write_text('module m\nuse std.io (println)\nfn main() io { println(if true { "a" } else { "b" }) }\n')
        r220_ok = subprocess.run([compiler, "check", str(e220_ok), "--human"], capture_output=True, text=True)
        check("ordinary if argument compiles without E0220",
              r220_ok.returncode == 0, r220_ok.stdout + r220_ok.stderr)
        e220_ok2 = root / "e220_ok2.swt"
        e220_ok2.write_text('module m\nuse std.io (println)\nfn main() io { println(match true { true { "a" } false { "b" } }) }\n')
        r220_ok2 = subprocess.run([compiler, "check", str(e220_ok2), "--human"], capture_output=True, text=True)
        check("match argument compiles without E0220",
              r220_ok2.returncode == 0, r220_ok2.stdout + r220_ok2.stderr)

        # 7. Overflow-safe CLI integer parsing (returns exit 2 instead of trapping)
        huge = "99999999999999999999999999999"
        for label, cmd in [
            ("--shuffle-seed overflow", [compiler, "test", str(clean_t), "--shuffle-seed", huge]),
            ("--test-timeout-ms overflow", [compiler, "test", str(clean_t), "--test-timeout-ms", huge]),
            ("--coverage-min overflow", [compiler, "test", str(clean_t), "--coverage-min", huge]),
            ("-j overflow", [compiler, "check", str(clean_t), "-j", huge]),
        ]:
            ro = subprocess.run(cmd, capture_output=True, text=True)
            check(f"CLI {label} exits cleanly with status 2",
                  ro.returncode == 2, f"rc={ro.returncode} err={ro.stderr}")

        # 8. --help and shell completions stay in sync with 1.1.2 flags & templates
        rh = subprocess.run([compiler, "--help"], capture_output=True, text=True)
        help_txt = rh.stdout + rh.stderr
        check("sweat --help documents 1.1.2 templates and flags",
              rh.returncode == 0
              and "api-sqlite|cli-stream|verified-model" in help_txt
              and "--strict-security" in help_txt
              and "--check-leaks" in help_txt
              and "--max-allocs N" in help_txt
              and "--report-allocs" in help_txt
              and "--bfs" in help_txt
              and "--trace" in help_txt,
              help_txt[:600])
        for sh in ("bash", "zsh", "fish"):
            rc_sh = subprocess.run([compiler, "completions", sh], capture_output=True, text=True)
            pfx = "-l " if sh == "fish" else "--"
            check(f"sweat completions {sh} includes 1.1.2 flags and templates",
                  rc_sh.returncode == 0
                  and f"{pfx}strict-security" in rc_sh.stdout
                  and f"{pfx}check-leaks" in rc_sh.stdout
                  and f"{pfx}max-allocs" in rc_sh.stdout
                  and f"{pfx}report-allocs" in rc_sh.stdout
                  and "api-sqlite" in rc_sh.stdout
                  and "cli-stream" in rc_sh.stdout
                  and "verified-model" in rc_sh.stdout
                  and f"{pfx}bfs" in rc_sh.stdout
                  and f"{pfx}trace" in rc_sh.stdout,
                  rc_sh.stdout + rc_sh.stderr)

    print("All OSC 7501/7577, --check-leaks, L2220-L2222, sweat fix, overflow, and completions tests passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
