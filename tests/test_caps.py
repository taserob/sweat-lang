#!/usr/bin/env python3
"""Tests for std.caps: algebraic capability effects, production/mock handlers,
and effect-aware monotonic clock/retry combinators.
"""
import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SWEAT = os.environ.get("SWEAT_BIN", os.path.join(ROOT, "build", "sweat-stage2"))
QEMU_A64 = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")
NODE = shutil.which("node")

PASS = 0
FAIL = 0


def ok(name):
    global PASS
    PASS += 1
    print(f"  [PASS] {name}")


def fail(name, detail=""):
    global FAIL
    FAIL += 1
    print(f"  [FAIL] {name}: {detail}")


def check(cond, name, detail=""):
    if cond:
        ok(name)
    else:
        fail(name, detail)


def run_cmd(cmd, timeout=30, cwd=None):
    return subprocess.run(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=timeout,
        cwd=cwd,
    )


def run_wasm_wasi(wasm_path):
    script = f"""
const fs = require('fs');
const {{ WASI }} = require('wasi');
const buf = fs.readFileSync({wasm_path!r});
if (!WebAssembly.validate(buf)) {{
  console.error('WebAssembly.validate failed');
  process.exit(2);
}}
const wasi = new WASI({{ version: 'preview1' }});
const mod = new WebAssembly.Module(buf);
const inst = new WebAssembly.Instance(mod, wasi.getImportObject());
const rc = wasi.start(inst);
if (rc) process.exit(rc);
"""
    return run_cmd([NODE, "--no-warnings", "-e", script])


def build_and_run(td, name, src, extra_build_flags=None, runner=None, expect_rc=0):
    fpath = os.path.join(td, f"{name}.swt")
    bpath = os.path.join(td, f"{name}.bin")
    with open(fpath, "w") as f:
        f.write(src)
    cmd = [SWEAT, "build", fpath, "--no-cache", "-o", bpath, "--human"] + (extra_build_flags or [])
    br = run_cmd(cmd, timeout=60)
    if br.returncode != 0:
        return None, bpath, f"build failed (rc={br.returncode}): {br.stderr.strip()}"
    rr = run_cmd((runner or []) + [bpath])
    if expect_rc is not None and rr.returncode != expect_rc:
        return rr, bpath, f"expected rc={expect_rc}, got rc={rr.returncode}; out={rr.stdout!r}; err={rr.stderr!r}"
    return rr, bpath, None


def main():
    global SWEAT
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", default=SWEAT)
    args = ap.parse_args()
    SWEAT = args.compiler

    if not os.path.exists(SWEAT):
        print(f"ERROR: compiler not found at {SWEAT}", file=sys.stderr)
        sys.exit(2)

    with tempfile.TemporaryDirectory(prefix="sweat-caps-") as td:
        print("=== 1. std.caps Mock Handlers, Resilience & Safety ===")
        mock_src = """@forbid(unsafe)
@deny(unused_must_use)
module caps_mock_test

use std.caps (
  Clock, Random, Logger, FileSystem,
  FakeClock, LogEntry, LogCapture, MemoryFs,
  RetryError,
  next_range, log_debug, log_info, log_warn, log_error,
  with_fixed_clock, with_seeded_random, with_capture_logger, with_memory_fs,
  with_mock_caps,
  is_past_deadline, remaining_ns, retry_with_clock
)
use std.io (println)
use std.rt (heap_live_count)

fn sample_seq(seed: U64) -> List[U64] {
  with_seeded_random(seed, fn() {
    var xs: List[U64] = List.empty()
    xs.push(perform Random.next_u64())
    xs.push(perform Random.next_u64())
    xs.push(perform Random.next_u64())
    xs.push(perform Random.next_u64())
    xs
  })
}

fn check_clock() -> Bool {
  let clk = FakeClock.new(1000000u64, 500u64)
  let r = with_fixed_clock(clk, fn() {
    let w0 = perform Clock.now_ns()
    let m0 = perform Clock.monotonic_ns()
    if w0 != 1000000u64 || m0 != 500u64 { return false }
    if is_past_deadline(501u64) { return false }
    if remaining_ns(550u64) != 50u64 { return false }
    /* 50 seconds of fake sleep finishes in 0 ms wall time. */
    perform Clock.sleep_ns(50000000000u64)
    if perform Clock.monotonic_ns() != 50000000500u64 { return false }
    if perform Clock.now_ns() != 50001000000u64 { return false }
    if !is_past_deadline(50000000500u64) { return false }
    if remaining_ns(500u64) != 0u64 { return false }
    true
  })
  if !r { return false }
  if clk.slept_ns() != 50000000000u64 || clk.sleep_calls() != 1usize { return false }
  clk.advance(25u64)
  if clk.mono_ns() != 50000000525u64 || clk.sleep_calls() != 1usize { return false }

  let sat = FakeClock.new(0xfffffffffffffff0u64, 0xfffffffffffffff0u64)
  with_fixed_clock(sat, fn() {
    perform Clock.sleep_ns(100u64)
    perform Clock.now_ns() == 0xffffffffffffffffu64 && perform Clock.monotonic_ns() == 0xffffffffffffffffu64
  })
}

fn check_random() -> Bool {
  let a = sample_seq(12345u64)
  let b = sample_seq(12345u64)
  let c = sample_seq(54321u64)
  let z = sample_seq(0u64)
  var i: USize = 0usize
  while i < 4usize {
    if a[i] != b[i] { return false }
    i += 1usize
  }
  if a[0usize] == c[0usize] && a[1usize] == c[1usize] { return false }
  if z[0usize] == 0u64 { return false }

  with_seeded_random(99u64, fn() {
    if next_range(5u64, 5u64) != 5u64 { return false }
    if next_range(10u64, 3u64) != 10u64 { return false }
    if next_range(7u64, 8u64) != 7u64 { return false }
    var seen0 = false
    var seen1 = false
    var seen2 = false
    var k = 0
    while k < 64 {
      let v = next_range(0u64, 3u64)
      if v >= 3u64 { return false }
      if v == 0u64 { seen0 = true }
      else if v == 1u64 { seen1 = true }
      else { seen2 = true }
      k += 1
    }
    seen0 && seen1 && seen2
  })
}

fn check_logger() -> Bool {
  let cap = LogCapture.new()
  with_capture_logger(cap, fn() {
    log_debug("d1")
    log_info("i1")
    log_warn("w1")
    log_error("e1")
    perform Logger.log("AUDIT", "custom")
  })
  if cap.len() != 5usize { return false }
  let es = cap.entries()
  if es[0usize] != LogEntry(level: "DEBUG", msg: "d1") { return false }
  if es[1usize] != LogEntry(level: "INFO", msg: "i1") { return false }
  if es[2usize] != LogEntry(level: "WARN", msg: "w1") { return false }
  if es[3usize] != LogEntry(level: "ERROR", msg: "e1") { return false }
  if es[4usize] != LogEntry(level: "AUDIT", msg: "custom") { return false }
  cap.clear()
  cap.len() == 0usize
}

fn check_memory_fs() -> Bool {
  let fs = MemoryFs.new()
  let ok_all = with_memory_fs(fs, fn() {
    match perform FileSystem.read_bytes("/missing") {
      .ok(_) { return false }
      .err(msg) {
        if !msg.starts_with("not found:") { return false }
      }
    }
    var payload: Bytes = Bytes.empty()
    payload.push(0u8)
    payload.push(65u8)
    payload.push(255u8)
    payload.push(10u8)
    match perform FileSystem.write_bytes("/bin.dat", payload) {
      .ok(_) {}
      .err(_) { return false }
    }
    match perform FileSystem.read_bytes("/bin.dat") {
      .ok(got) {
        if got.len() != 4usize || got[0usize] != 0u8 || got[1usize] != 65u8 || got[2usize] != 255u8 || got[3usize] != 10u8 {
          return false
        }
      }
      .err(_) { return false }
    }
    match perform FileSystem.write_bytes("/bin.dat", b"replaced") {
      .ok(_) {}
      .err(_) { return false }
    }
    match perform FileSystem.read_bytes("/bin.dat") {
      .ok(got2) { String.from_bytes(got2) == "replaced" }
      .err(_) { false }
    }
  })
  if !ok_all || !fs.contains("/bin.dat") || fs.len() != 1usize { return false }
  match fs.remove("/bin.dat") {
    .some(prev) { String.from_bytes(prev) == "replaced" && fs.len() == 0usize }
    .none { false }
  }
}

fn check_retry() -> Bool {
  /* 1. Succeeds on attempt 3 after 10s + 20s = 30s virtual backoff in 0 ms wall time. */
  let clk1 = FakeClock.new(0u64, 100u64)
  let tries1 = Box.new(0usize)
  let r1 = with_fixed_clock(clk1, fn() {
    retry_with_clock.[Int, String, Clock](5usize, 10000000000u64, 60000000000u64, Option.none, fn(attempt: USize) Clock -> Result[Int, String] {
      tries1.set(attempt)
      if attempt < 3usize { return Result.err("retry") }
      Result.ok(777)
    })
  })
  match r1 {
    .ok(v) { if v != 777 { return false } }
    .err(_) { return false }
  }
  if tries1.get() != 3usize || clk1.slept_ns() != 30000000000u64 || clk1.sleep_calls() != 2usize { return false }

  /* 2. Caps exponential backoff at max_delay_ns: 10 + 20 + 25 = 55, fails on attempt 4. */
  let clk2 = FakeClock.new(0u64, 0u64)
  let r2 = with_fixed_clock(clk2, fn() {
    retry_with_clock.[Int, String, Clock](4usize, 10u64, 25u64, Option.none, fn(_attempt: USize) Clock -> Result[Int, String] {
      Result.err("boom")
    })
  })
  match r2 {
    .ok(_) { return false }
    .err(re) {
      match re {
        .failed(e) { if e != "boom" { return false } }
        _ { return false }
      }
    }
  }
  if clk2.slept_ns() != 55u64 || clk2.sleep_calls() != 3usize { return false }

  /* 3. Deadline already reached before attempt 1. */
  let clk3 = FakeClock.new(0u64, 100u64)
  let ran3 = Box.new(false)
  let r3 = with_fixed_clock(clk3, fn() {
    retry_with_clock.[Int, String, Clock](3usize, 10u64, 50u64, Option.some(100u64), fn(_a: USize) Clock -> Result[Int, String] {
      ran3.set(true)
      Result.ok(1)
    })
  })
  if ran3.get() { return false }
  match r3 {
    .err(re) {
      match re {
        .deadline_exceeded {}
        _ { return false }
      }
    }
    .ok(_) { return false }
  }

  /* 4. Deadline prevents sleep that would reach/pass deadline. */
  let clk4 = FakeClock.new(0u64, 0u64)
  let r4 = with_fixed_clock(clk4, fn() {
    retry_with_clock.[Int, String, Clock](5usize, 10u64, 100u64, Option.some(25u64), fn(_a: USize) Clock -> Result[Int, String] {
      Result.err("slow")
    })
  })
  match r4 {
    .err(re) {
      match re {
        .deadline_exceeded {}
        _ { return false }
      }
    }
    .ok(_) { return false }
  }
  if clk4.slept_ns() != 10u64 || clk4.sleep_calls() != 1usize { return false }

  /* 5. Invalid configs rejected immediately. */
  let clk5 = FakeClock.new(0u64, 0u64)
  let r5a = with_fixed_clock(clk5, fn() {
    retry_with_clock.[Int, String, Clock](0usize, 10u64, 20u64, Option.none, fn(_a: USize) Clock -> Result[Int, String] { Result.ok(1) })
  })
  let r5b = with_fixed_clock(clk5, fn() {
    retry_with_clock.[Int, String, Clock](2usize, 30u64, 20u64, Option.none, fn(_a: USize) Clock -> Result[Int, String] { Result.ok(1) })
  })
  var bad_a = false
  match r5a {
    .err(re) { match re { .invalid_config { bad_a = true } _ {} } }
    .ok(_) {}
  }
  var bad_b = false
  match r5b {
    .err(re) { match re { .invalid_config { bad_b = true } _ {} } }
    .ok(_) {}
  }
  if !bad_a || !bad_b { return false }

  /* 6. Zero initial delay skips sleep calls. */
  let clk6 = FakeClock.new(0u64, 0u64)
  let r6 = with_fixed_clock(clk6, fn() {
    retry_with_clock.[Int, String, Clock](3usize, 0u64, 0u64, Option.none, fn(attempt: USize) Clock -> Result[Int, String] {
      if attempt < 3usize { return Result.err("again") }
      Result.ok(11)
    })
  })
  match r6 {
    .ok(v) { v == 11 && clk6.sleep_calls() == 0usize }
    .err(_) { false }
  }
}

fn check_mock_caps_composed() -> Bool {
  let clk = FakeClock.new(10u64, 20u64)
  let cap = LogCapture.new()
  let fs = MemoryFs.new()
  let res = with_mock_caps(clk, 42u64, cap, fs, fn() {
    let r = retry_with_clock.[U64, String, Logger](3usize, 5u64, 20u64, Option.none, fn(attempt: USize) Clock, Logger -> Result[U64, String] {
      log_info("attempt={attempt}")
      if attempt < 2usize { return Result.err("wait") }
      Result.ok(perform Clock.monotonic_ns())
    })
    match r {
      .ok(ts) {
        let _ = perform FileSystem.write_bytes("/ts", b"ok")
        let _ = perform Random.next_u64()
        ts
      }
      .err(_) { 0u64 }
    }
  })
  /* Subset of effects also accepted by with_mock_caps */
  let sub = with_mock_caps(clk, 7u64, cap, fs, fn() {
    log_warn("subset")
    perform Clock.monotonic_ns()
  })
  res == 25u64 && sub == 25u64 && cap.len() == 3usize && fs.contains("/ts")
}

test "caps mocks and retry" {
  assert check_clock()
  assert check_random()
  assert check_logger()
  assert check_memory_fs()
  assert check_retry()
  assert check_mock_caps_composed()
}

fn main() io {
  assert check_clock()
  assert check_random()
  assert check_logger()
  assert check_memory_fs()
  assert check_retry()
  assert check_mock_caps_composed()
  assert heap_live_count() == 0
  println("caps-mock-ok")
}
"""
        t0 = time.monotonic()
        rr, bpath, err = build_and_run(td, "caps_mock_test", mock_src, extra_build_flags=["--forbid-unsafe"])
        elapsed_ms = (time.monotonic() - t0) * 1000.0
        ph = run_cmd(["readelf", "-l", bpath]) if err is None else None
        static_pie = ph is not None and ph.returncode == 0 and "INTERP" not in ph.stdout and "GNU_STACK" in ph.stdout
        check(
            err is None and rr.stdout.strip() == "caps-mock-ok" and static_pie,
            "mock handlers + retry_with_clock + with_mock_caps (--forbid-unsafe, static PIE, 0 leaks)",
            err or f"out={rr.stdout!r}, static_pie={static_pie}",
        )
        # Verify the binary itself runs far faster than the 80 seconds of fake sleeps.
        if err is None:
            rt0 = time.monotonic()
            rr2 = run_cmd([bpath])
            run_ms = (time.monotonic() - rt0) * 1000.0
            check(rr2.returncode == 0 and run_ms < 500.0, f"80s fake sleeps completed in {run_ms:.1f} ms wall time", f"run_ms={run_ms:.1f}")

        # Leak-checked inline test run
        mock_path = os.path.join(td, "caps_mock_test.swt")
        lr = run_cmd([SWEAT, "test", mock_path, "--check-leaks", "--forbid-unsafe", "--no-cache"], timeout=60)
        check(lr.returncode == 0, "sweat test --check-leaks --forbid-unsafe (0 leaks)", lr.stderr[-500:] + lr.stdout[-500:])

        print("\n=== 2. std.caps Production Handlers ===")
        prod_file = os.path.join(td, "prod_io.bin")
        missing_file = os.path.join(td, "does_not_exist.bin")
        prod_src = f"""@forbid(unsafe)
@deny(unused_must_use)
module caps_prod_test

use std.caps (
  Clock, Random, Logger, FileSystem,
  next_range, log_debug, log_info, log_warn, log_error,
  with_system_clock, with_os_random, with_std_logger, with_real_fs, with_real_fs_bounded,
  with_system_caps
)
use std.log (LOG_INFO)
use std.io (println)
use std.rt (heap_alloc_count, heap_live_count)

fn check_prod_clock() io -> Bool {{
  with_system_clock(fn() {{
    let w = perform Clock.now_ns()
    let m0 = perform Clock.monotonic_ns()
    perform Clock.sleep_ns(1000000u64)
    let m1 = perform Clock.monotonic_ns()
    w > 0u64 && m1 >= m0
  }})
}}

fn check_prod_random() io -> Bool {{
  with_os_random(fn() {{
    let r0 = perform Random.next_u64()
    let r1 = perform Random.next_u64()
    let k = next_range(10u64, 20u64)
    (r0 != 0u64 || r1 != 0u64) && k >= 10u64 && k < 20u64
  }})
}}

fn check_prod_logger() io -> Unit {{
  with_std_logger("caps-test", LOG_INFO, fn() {{
    log_debug("filtered-out")
    log_info("hello-info")
    log_warn("hello-warn")
    perform Logger.log("error", "hello-error")
  }})
}}

fn check_prod_fs() io -> Bool {{
  let path = {json.dumps(prod_file)}
  let missing = {json.dumps(missing_file)}
  let ok1 = with_real_fs(fn() {{
    match perform FileSystem.read_bytes(missing) {{
      .ok(_) {{ return false }}
      .err(_) {{}}
    }}
    var data: Bytes = Bytes.empty()
    data.push(0u8)
    data.push(127u8)
    data.push(255u8)
    data.push(42u8)
    match perform FileSystem.write_bytes(path, data) {{
      .ok(_) {{}}
      .err(_) {{ return false }}
    }}
    match perform FileSystem.read_bytes(path) {{
      .ok(got) {{
        got.len() == 4usize && got[0usize] == 0u8 && got[1usize] == 127u8 && got[2usize] == 255u8 && got[3usize] == 42u8
      }}
      .err(_) {{ false }}
    }}
  }})
  if !ok1 {{ return false }}
  /* Bounded read rejects files larger than cap. */
  with_real_fs_bounded(2usize, fn() {{
    match perform FileSystem.read_bytes(path) {{
      .ok(_) {{ false }}
      .err(_) {{ true }}
    }}
  }})
}}

fn check_prod_caps_composed() io -> Bool {{
  let path = {json.dumps(prod_file)}
  with_system_caps("caps-all", LOG_INFO, 1024usize, fn() {{
    let m = perform Clock.monotonic_ns()
    let r = perform Random.next_u64()
    log_info("composed")
    let ok_read = match perform FileSystem.read_bytes(path) {{
      .ok(bs) {{ bs.len() == 4usize }}
      .err(_) {{ false }}
    }}
    m > 0u64 && r != 0u64 && ok_read
  }})
}}

fn main() io {{
  assert check_prod_clock()
  let before = heap_alloc_count()
  assert check_prod_random()
  assert heap_alloc_count() == before
  check_prod_logger()
  assert check_prod_fs()
  assert check_prod_caps_composed()
  assert heap_live_count() == 0
  println("caps-prod-ok")
}}
"""
        pr, _, perr = build_and_run(td, "caps_prod_test", prod_src, extra_build_flags=["--forbid-unsafe"])
        stderr_lines = [ln for ln in (pr.stderr.splitlines() if pr else []) if ln.strip().startswith("{")]
        parsed_logs = []
        for ln in stderr_lines:
            try:
                parsed_logs.append(json.loads(ln))
            except json.JSONDecodeError:
                pass
        log_msgs = [(e.get("service"), e.get("level"), e.get("msg")) for e in parsed_logs]
        logs_ok = (
            ("caps-test", "INFO", "hello-info") in log_msgs
            and ("caps-test", "WARN", "hello-warn") in log_msgs
            and ("caps-test", "ERROR", "hello-error") in log_msgs
            and ("caps-all", "INFO", "composed") in log_msgs
            and all(m != "filtered-out" for (_, _, m) in log_msgs)
        )
        check(
            perr is None and pr.stdout.strip() == "caps-prod-ok" and logs_ok,
            "production handlers (system clock, OS random, std.log JSON filtering, real fs binary+bounded, with_system_caps)",
            perr or f"out={pr.stdout!r}, err={pr.stderr!r}, logs={log_msgs}",
        )

        # Importing std.caps historically made fully qualified std.pqc names
        # available even without a separate use declaration.
        for name, declaration in [
            ("expression", "fn sample() io fails IoError -> Bytes { std.pqc.random_bytes(1usize)? }"),
            ("type", "fn identity(x: std.pqc.Sha512) -> std.pqc.Sha512 { x }"),
        ]:
            path = os.path.join(td, "caps_qualified_" + name + ".swt")
            with open(path, "w") as f:
                f.write("use std.caps (Random)\n" + declaration + "\nfn main() {}\n")
            result = run_cmd([SWEAT, "check", path, "--human"])
            check(result.returncode == 0, f"std.caps preserves qualified std.pqc {name}", result.stderr)

        print("\n=== 3. Static Effect Soundness (E0801) ===")
        bad_src = """module caps_unhandled
use std.caps (Clock, retry_with_clock)
fn bad() -> U64 {
  perform Clock.monotonic_ns()
}
fn main() {}
"""
        bad_path = os.path.join(td, "caps_unhandled.swt")
        with open(bad_path, "w") as f:
            f.write(bad_src)
        br = run_cmd([SWEAT, "check", bad_path, "--json"])
        codes = []
        for line in (br.stdout + "\n" + br.stderr).splitlines():
            line = line.strip()
            if line.startswith("{"):
                try:
                    codes.append(json.loads(line).get("code", ""))
                except json.JSONDecodeError:
                    pass
        check(br.returncode != 0 and "E0801" in codes, "unhandled Clock effect rejected with E0801", f"rc={br.returncode}, codes={codes}, err={br.stderr[:300]}")

        print("\n=== 4. Cross-Target Parity (AArch64 & Wasm32) ===")
        # AArch64: build & run mock suite (and production suite under qemu-aarch64-static if available)
        a64_mock_path = os.path.join(td, "caps_mock.a64")
        ba64 = run_cmd([SWEAT, "build", mock_path, "--target", "aarch64", "--forbid-unsafe", "--no-cache", "-o", a64_mock_path, "--human"], timeout=60)
        if ba64.returncode == 0 and QEMU_A64:
            ra64 = run_cmd([QEMU_A64, a64_mock_path])
            check(ra64.returncode == 0 and ra64.stdout.strip() == "caps-mock-ok", "aarch64-linux mock caps + retry_with_clock (QEMU)", f"rc={ra64.returncode}, out={ra64.stdout!r}, err={ra64.stderr!r}")
        else:
            check(ba64.returncode == 0, "aarch64-linux mock caps compile", ba64.stderr.strip())

        prod_path = os.path.join(td, "caps_prod_test.swt")
        a64_prod_path = os.path.join(td, "caps_prod.a64")
        ba64p = run_cmd([SWEAT, "build", prod_path, "--target", "aarch64", "--forbid-unsafe", "--no-cache", "-o", a64_prod_path, "--human"], timeout=60)
        if ba64p.returncode == 0 and QEMU_A64:
            ra64p = run_cmd([QEMU_A64, a64_prod_path])
            check(ra64p.returncode == 0 and ra64p.stdout.strip() == "caps-prod-ok", "aarch64-linux prod caps (QEMU)", f"rc={ra64p.returncode}, out={ra64p.stdout!r}, err={ra64p.stderr!r}")
        else:
            check(ba64p.returncode == 0, "aarch64-linux prod caps compile", ba64p.stderr.strip())

        # Wasm32: compile & run mock suite (and WASI clock/logger!)
        wasm_mock_path = os.path.join(td, "caps_mock.wasm")
        bw = run_cmd([SWEAT, "build", mock_path, "--target", "wasm32", "--forbid-unsafe", "--no-cache", "-o", wasm_mock_path, "--human"], timeout=60)
        if bw.returncode == 0 and NODE:
            rw = run_wasm_wasi(wasm_mock_path)
            check(rw.returncode == 0 and rw.stdout.strip() == "caps-mock-ok", "wasm32-wasi mock caps + retry_with_clock (node WASI)", f"rc={rw.returncode}, out={rw.stdout!r}, err={rw.stderr!r}")
        else:
            check(bw.returncode == 0, "wasm32-wasi mock caps compile", bw.stderr.strip())

        wasm_clock_src = """@forbid(unsafe)
module caps_wasm_clock
use std.caps (Clock, Logger, Random, with_system_clock, with_std_logger, with_os_random, log_info)
use std.rt (heap_alloc_count)
use std.log (LOG_INFO)
use std.io (println)
fn main() io {
  let ok_c = with_system_clock(fn() {
    let w = perform Clock.now_ns()
    let m0 = perform Clock.monotonic_ns()
    perform Clock.sleep_ns(1000000u64)
    let m1 = perform Clock.monotonic_ns()
    w > 0u64 && m1 >= m0
  })
  with_std_logger("wasm-caps", LOG_INFO, fn() {
    log_info("wasi-ok")
  })
  assert ok_c
  let before = heap_alloc_count()
  let _ = with_os_random(fn() { perform Random.next_u64() })
  assert heap_alloc_count() == before
  println("caps-wasm-sys-ok")
}
"""
        wasm_clock_swt = os.path.join(td, "caps_wasm_clock.swt")
        with open(wasm_clock_swt, "w") as f:
            f.write(wasm_clock_src)
        wasm_clock_out = os.path.join(td, "caps_wasm_clock.wasm")
        bw2 = run_cmd([SWEAT, "build", wasm_clock_swt, "--target", "wasm32", "--forbid-unsafe", "--no-cache", "-o", wasm_clock_out, "--human"], timeout=60)
        if bw2.returncode == 0 and NODE:
            rw2 = run_wasm_wasi(wasm_clock_out)
            check(rw2.returncode == 0 and rw2.stdout.strip() == "caps-wasm-sys-ok", "wasm32-wasi system clock + OS random + std logger (node WASI)", f"rc={rw2.returncode}, out={rw2.stdout!r}, err={rw2.stderr!r}")
        else:
            check(bw2.returncode == 0, "wasm32-wasi system clock + std logger compile", bw2.stderr.strip())

    print(f"\nSummary: {PASS} passed, {FAIL} failed")
    sys.exit(0 if FAIL == 0 else 1)


if __name__ == "__main__":
    main()
