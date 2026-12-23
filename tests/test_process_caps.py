#!/usr/bin/env python3
"""SWT-044 process capability tests for the separate `Environment` and
`Console` effects in `std.caps` (see `docs/PROCESS_CAPS.md`).

The fake-handler program exercises every error and limit deterministically:
invalid/too-large environment names and values, injected failures, stdin
chunking and EOF, stdout/stderr capture separation, and write limits.
The real-handler program runs against the actual process environment and
standard streams. Small probe programs must be *rejected* when an effect
is unhandled, hidden behind a plain function value, performed in a
non-effect function, or given to the wrong single-effect handler. The
real and fake programs use the handlers without an explicit `std.env` import.
When `qemu-aarch64-static` is available the fake and example programs
also run cross-built for AArch64 under QEMU.
"""
import argparse
import os
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SWEAT = os.environ.get("SWEAT_BIN", os.path.join(ROOT, "build", "sweat-stage2"))
QEMU = shutil.which("qemu-aarch64-static")

PASS = 0
FAIL = 0


def check(cond, name, detail=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  [PASS] {name}")
    else:
        FAIL += 1
        print(f"  [FAIL] {name}: {detail}")


def run_cmd(cmd, timeout=60, cwd=None, inp=None, env=None):
    return subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          text=True, timeout=timeout, cwd=cwd, input=inp, env=env)


def build(cc, src_path, out_path, extra=()):
    return run_cmd([cc, "build", src_path, "--no-cache", "--human",
                    "--forbid-unsafe", *extra, "-o", out_path], timeout=120)


FAKE_SRC = r"""@forbid(unsafe)
@deny(unused_must_use)
module process_caps_test

use std.caps (Environment, EnvError, Console, ConsoleError, FakeEnv, FakeConsole,
  with_fake_environment, with_fake_console, with_fake_environment_console,
  env_or, console_write_stdout_line, console_write_stderr_line)
use std.io (println)

fn txt(b: Bytes) -> String { String.from_bytes(b) }

fn lists_eq(ref a: List[String], ref b: List[String]) -> Bool {
  if a.len() != b.len() { return false }
  var i: USize = 0usize
  while i < a.len() {
    if a[i] != b[i] { return false }
    i += 1usize
  }
  true
}

fn seed(ref env: FakeEnv, name: String, value: String) -> Bool {
  match env.set(name, value) { .ok(_) { true } .err(_) { false } }
}

fn scenario_env_basic() -> Bool {
  let env = FakeEnv.new()
  if !seed(env, "MODE", "test") || !seed(env, "EMPTY", "") { return false }
  let r = with_fake_environment(env, fn() Environment {
    var out: List[String] = List.empty()
    match perform Environment.lookup("MODE") {
      .ok(.some(v)) { out.push("mode:" + v) }
      .ok(.none) { out.push("mode:none") }
      .err(_) { out.push("mode:err") }
    }
    match perform Environment.lookup("EMPTY") {
      .ok(.some(v)) { out.push("empty:[" + v + "]") }
      .ok(.none) { out.push("empty:none") }
      .err(_) { out.push("empty:err") }
    }
    match perform Environment.lookup("MISSING") {
      .ok(.some(v)) { out.push("missing:" + v) }
      .ok(.none) { out.push("missing:none") }
      .err(_) { out.push("missing:err") }
    }
    match env_or("EMPTY", "fallback") {
      .ok(v) { out.push("or-empty:[" + v + "]") }
      .err(_) { out.push("or-empty:err") }
    }
    match env_or("MISSING", "fallback") {
      .ok(v) { out.push("or-missing:" + v) }
      .err(_) { out.push("or-missing:err") }
    }
    out[0usize] + "|" + out[1usize] + "|" + out[2usize] + "|" + out[3usize] + "|" + out[4usize]
  })
  r == "mode:test|empty:[]|missing:none|or-empty:[]|or-missing:fallback"
    && env.lookups().len() == 5usize
}

fn scenario_env_invalid_names() -> Bool {
  let env = FakeEnv.new()
  if seed(env, "A=B", "x") { return false }
  if seed(env, "", "x") { return false }
  if seed(env, "A" + String.from_byte(0u8) + "B", "x") { return false }
  let r = with_fake_environment(env, fn() Environment {
    var bad = 0
    match perform Environment.lookup("") { .err(.invalid_name) { bad += 1 } .err(_) {} .ok(_) {} }
    match perform Environment.lookup("A=B") { .err(.invalid_name) { bad += 1 } .err(_) {} .ok(_) {} }
    match perform Environment.lookup("A" + String.from_byte(0u8) + "B") { .err(.invalid_name) { bad += 1 } .err(_) {} .ok(_) {} }
    bad
  })
  r == 3
}

fn scenario_env_too_large_and_peek() -> Bool {
  let env = FakeEnv.bounded(4usize)
  if !seed(env, "K", "12345") || !seed(env, "EXACT", "1234") { return false }
  /* peek applies no limit: it is direct fixture inspection. */
  match env.peek("K") { .some(v) { if v != "12345" { return false } } .none { return false } }
  let r = with_fake_environment(env, fn() Environment {
    var out: List[String] = List.empty()
    match perform Environment.lookup("K") {
      .err(.too_large(name: n, limit: l)) { out.push("big:" + n + ":" + "{l}") }
      .err(_) { out.push("big:other") }
      .ok(_) { out.push("big:ok") }
    }
    match perform Environment.lookup("EXACT") {
      .ok(.some(v)) { out.push("exact:" + v) }
      .ok(.none) { out.push("exact:none") }
      .err(_) { out.push("exact:err") }
    }
    out[0usize] + "|" + out[1usize]
  })
  r == "big:K:4|exact:1234"
}

fn scenario_env_fail_and_remove() -> Bool {
  let env = FakeEnv.new()
  if !seed(env, "K", "v") { return false }
  env.fail_next_lookup()
  let r1 = with_fake_environment(env, fn() Environment {
    match perform Environment.lookup("K") {
      .err(.failed(message: m)) { m }
      .err(_) { "other" }
      .ok(_) { "ok" }
    }
  })
  if r1 != "injected failure" { return false }
  let r2 = with_fake_environment(env, fn() Environment {
    match perform Environment.lookup("K") {
      .ok(.some(v)) { v }
      .ok(.none) { "none" }
      .err(_) { "err" }
    }
  })
  if r2 != "v" || !env.remove("K") || env.remove("K") { return false }
  let r3 = with_fake_environment(env, fn() Environment {
    match perform Environment.lookup("K") {
      .ok(.none) { true }
      .ok(.some(_)) { false }
      .err(_) { false }
    }
  })
  r3 && env.lookups().len() == 3usize
}

fn scenario_console_read_chunks() -> Bool {
  let con = FakeConsole.new(b"hello-world")
  let r = with_fake_console(con, fn() Console {
    var out: List[String] = List.empty()
    match perform Console.read_stdin(0usize) {
      .err(.invalid_limit) { out.push("zero:invalid") }
      .err(_) { out.push("zero:other") }
      .ok(_) { out.push("zero:ok") }
    }
    match perform Console.read_stdin(5usize) {
      .ok(b) { out.push("c1:" + txt(b)) }
      .err(_) { out.push("c1:err") }
    }
    match perform Console.read_stdin(100usize) {
      .ok(b) { out.push("c2:" + txt(b)) }
      .err(_) { out.push("c2:err") }
    }
    match perform Console.read_stdin(10usize) {
      .ok(b) { out.push("c3:[" + txt(b) + "]") }
      .err(_) { out.push("c3:err") }
    }
    out[0usize] + "|" + out[1usize] + "|" + out[2usize] + "|" + out[3usize]
  })
  r == "zero:invalid|c1:hello|c2:-world|c3:[]" && con.stdin_remaining() == 0usize
}

fn scenario_console_writes_separate() -> Bool {
  let con = FakeConsole.new(b"")
  let r = with_fake_console(con, fn() Console {
    var out: List[String] = List.empty()
    match perform Console.write_stdout(b"out") {
      .ok(n) { out.push("wo:{n}") }
      .err(_) { out.push("wo:err") }
    }
    match perform Console.write_stderr(b"err") {
      .ok(n) { out.push("we:{n}") }
      .err(_) { out.push("we:err") }
    }
    match console_write_stdout_line("line") {
      .ok(n) { out.push("wl:{n}") }
      .err(_) { out.push("wl:err") }
    }
    match console_write_stderr_line("elog") {
      .ok(n) { out.push("el:{n}") }
      .err(_) { out.push("el:err") }
    }
    out[0usize] + "|" + out[1usize] + "|" + out[2usize] + "|" + out[3usize]
  })
  r == "wo:3|we:3|wl:5|el:5"
    && txt(con.stdout_bytes()) == "outline\n"
    && txt(con.stderr_bytes()) == "errelog\n"
}

fn scenario_console_write_limit() -> Bool {
  let con = FakeConsole.bounded(b"", 4usize)
  let r = with_fake_console(con, fn() Console {
    var out: List[String] = List.empty()
    match perform Console.write_stdout(b"12345") {
      .err(.too_large(limit: l)) { out.push("big:{l}") }
      .err(_) { out.push("big:other") }
      .ok(_) { out.push("big:ok") }
    }
    match perform Console.write_stdout(b"1234") {
      .ok(n) { out.push("exact:{n}") }
      .err(_) { out.push("exact:err") }
    }
    out[0usize] + "|" + out[1usize]
  })
  r == "big:4|exact:4" && txt(con.stdout_bytes()) == "1234"
}

fn scenario_console_fail_next() -> Bool {
  let con = FakeConsole.new(b"data")
  con.fail_next("write_stdout")
  let r = with_fake_console(con, fn() Console {
    var out: List[String] = List.empty()
    match perform Console.write_stdout(b"x") {
      .err(.failed(message: m)) { out.push("w:" + m) }
      .err(_) { out.push("w:other") }
      .ok(_) { out.push("w:ok") }
    }
    con.fail_next("read_stdin")
    match perform Console.read_stdin(2usize) {
      .err(.failed(message: m)) { out.push("r:" + m) }
      .err(_) { out.push("r:other") }
      .ok(b) { out.push("r:" + txt(b)) }
    }
    match perform Console.write_stdout(b"x") {
      .ok(n) { out.push("w2:{n}") }
      .err(_) { out.push("w2:err") }
    }
    match perform Console.read_stdin(9usize) {
      .ok(b) { out.push("r2:" + txt(b)) }
      .err(_) { out.push("r2:err") }
    }
    out[0usize] + "|" + out[1usize] + "|" + out[2usize] + "|" + out[3usize]
  })
  r == "w:injected failure|r:injected failure|w2:1|r2:data"
    && txt(con.stdout_bytes()) == "x"
}

fn traced_combined() -> List[String] {
  let env = FakeEnv.new()
  let _ = seed(env, "MODE", "test")
  let con = FakeConsole.new(b"pingpong")
  let _ = with_fake_environment_console(env, con, fn() Environment, Console {
    let _ = env_or("MODE", "unset")
    match perform Console.read_stdin(4usize) { .ok(_) {} .err(_) {} }
    match perform Console.write_stdout(b"hi") { .ok(_) {} .err(_) {} }
    match perform Console.write_stderr(b"yo") { .ok(_) {} .err(_) {} }
    match perform Environment.lookup("ABSENT") { .ok(_) {} .err(_) {} }
    0
  })
  var out: List[String] = List.empty()
  let ct = con.trace()
  var i: USize = 0usize
  while i < ct.len() {
    out.push("con:" + ct[i])
    i += 1usize
  }
  let lt = env.lookups()
  var j: USize = 0usize
  while j < lt.len() {
    out.push("env:" + lt[j])
    j += 1usize
  }
  out
}

fn scenario_deterministic_traces() -> Bool {
  let a = traced_combined()
  let b = traced_combined()
  if !lists_eq(a, b) { return false }
  let want0 = "con:read_stdin:4"
  let want1 = "con:write_stdout:2"
  let want2 = "con:write_stderr:2"
  let want3 = "env:lookup:MODE"
  let want4 = "env:lookup:ABSENT"
  a.len() == 5usize && a[0usize] == want0 && a[1usize] == want1
    && a[2usize] == want2 && a[3usize] == want3 && a[4usize] == want4
}

test "process caps fake scenarios" {
  assert scenario_env_basic()
  assert scenario_env_invalid_names()
  assert scenario_env_too_large_and_peek()
  assert scenario_env_fail_and_remove()
  assert scenario_console_read_chunks()
  assert scenario_console_writes_separate()
  assert scenario_console_write_limit()
  assert scenario_console_fail_next()
  assert scenario_deterministic_traces()
}

fn main() io {
  assert scenario_env_basic()
  assert scenario_env_invalid_names()
  assert scenario_env_too_large_and_peek()
  assert scenario_env_fail_and_remove()
  assert scenario_console_read_chunks()
  assert scenario_console_writes_separate()
  assert scenario_console_write_limit()
  assert scenario_console_fail_next()
  assert scenario_deterministic_traces()
  let tr = traced_combined()
  var i: USize = 0usize
  while i < tr.len() {
    println("trace:{tr[i]}")
    i += 1usize
  }
  println("process-caps-ok")
}
"""

EXPECTED_TRACE = [
    "trace:con:read_stdin:4",
    "trace:con:write_stdout:2",
    "trace:con:write_stderr:2",
    "trace:env:lookup:MODE",
    "trace:env:lookup:ABSENT",
    "process-caps-ok",
]

# Identical to the verified example in docs/PROCESS_CAPS.md.
EXAMPLE_SRC = r"""@forbid(unsafe)
@deny(unused_must_use)
module process_caps_example

use std.caps (Environment, Console, FakeEnv, FakeConsole, with_fake_environment_console, env_or, console_write_stdout_line)
use std.io (println)

fn txt(b: Bytes) -> String { String.from_bytes(b) }

fn main() io {
  let env = FakeEnv.new()
  let _ = env.set("MODE", "test")
  let con = FakeConsole.new(b"ping")
  let mode = with_fake_environment_console(env, con, fn() Environment, Console {
    var chunk = ""
    match perform Console.read_stdin(2usize) {
      .ok(b) { chunk = txt(b) }
      .err(_) { chunk = "error" }
    }
    let _ = console_write_stdout_line("stdin:" + chunk)
    match perform Console.read_stdin(2usize) {
      .ok(b) { chunk = txt(b) }
      .err(_) { chunk = "error" }
    }
    let _ = console_write_stdout_line("stdin:" + chunk)
    match env_or("MODE", "unset") {
      .ok(v) { v }
      .err(_) { "error" }
    }
  })
  println("mode={mode}")
  println("captured:[{txt(con.stdout_bytes())}]")
  println("process-caps-ok")
}
"""

EXAMPLE_STDOUT = (
    "mode=test\n"
    "captured:[stdin:pi\n"
    "stdin:ng\n"
    "]\n"
    "process-caps-ok\n"
)

REAL_SRC = r"""@forbid(unsafe)
@deny(unused_must_use)
module process_caps_real

use std.caps (Environment, EnvError, Console, ConsoleError, with_real_environment_console_bounded, env_or)
use std.io (println)

fn txt(b: Bytes) -> String { String.from_bytes(b) }

fn show_env(r: Result[Option[String], EnvError]) -> String {
  match r {
    .ok(.some(v)) { "some:" + v }
    .ok(.none) { "none" }
    .err(.invalid_name) { "invalid_name" }
    .err(.too_large(name: n, limit: l)) { "too_large:" + n + ":{l}" }
    .err(.failed(message: m)) { "failed:" + m }
  }
}

fn main() io {
  var big: Bytes = Bytes.empty()
  var i: USize = 0usize
  while i < 2000usize {
    big.push(120u8)
    i += 1usize
  }
  let summary = with_real_environment_console_bounded(64usize, 1024usize, fn() Environment, Console {
    var parts: List[String] = List.empty()
    parts.push(show_env(perform Environment.lookup("SWEAT_CAPS_TEST")))
    parts.push(show_env(perform Environment.lookup("SWEAT_CAPS_MISSING_XYZ")))
    parts.push(show_env(perform Environment.lookup("A=B")))
    parts.push(show_env(perform Environment.lookup("SWEAT_CAPS_BIG")))
    match env_or("SWEAT_CAPS_MISSING_XYZ", "fallback") {
      .ok(v) { parts.push("or:" + v) }
      .err(_) { parts.push("or:err") }
    }
    match perform Console.read_stdin(0usize) {
      .err(.invalid_limit) { parts.push("zero:invalid") }
      .err(_) { parts.push("zero:other") }
      .ok(_) { parts.push("zero:ok") }
    }
    match perform Console.read_stdin(5usize) {
      .ok(b) { parts.push("chunk1:" + txt(b)) }
      .err(_) { parts.push("chunk1:err") }
    }
    match perform Console.read_stdin(100usize) {
      .ok(b) { parts.push("chunk2:" + txt(b)) }
      .err(_) { parts.push("chunk2:err") }
    }
    match perform Console.read_stdin(10usize) {
      .ok(b) { parts.push("eof:[" + txt(b) + "]") }
      .err(_) { parts.push("eof:err") }
    }
    match perform Console.write_stdout(b"real-out") {
      .ok(n) { parts.push("wrote:{n}") }
      .err(_) { parts.push("wrote:err") }
    }
    match perform Console.write_stdout(big) {
      .err(.too_large(limit: l)) { parts.push("bigwrite:{l}") }
      .err(_) { parts.push("bigwrite:other") }
      .ok(_) { parts.push("bigwrite:ok") }
    }
    match perform Console.write_stderr(b"real-err") {
      .ok(n) { parts.push("ewrote:{n}") }
      .err(_) { parts.push("ewrote:err") }
    }
    var result = ""
    for part in parts {
      if result.len() > 0usize { result += "|" }
      result += part
    }
    result
  })
  println("summary={summary}")
}
"""

REAL_STDOUT = (
    "real-outsummary=some:testvalue|none|invalid_name"
    "|too_large:SWEAT_CAPS_BIG:64|or:fallback|zero:invalid|chunk1:hello"
    "|chunk2:-world|eof:[]|wrote:8|bigwrite:1024|ewrote:8\n"
)
REAL_STDERR = "real-err"

UNHANDLED_SRC = r"""@forbid(unsafe)
module caps_unhandled

use std.caps (Environment, env_or)
use std.io (println)

fn secret() Environment -> String {
  match env_or("MODE", "none") { .ok(v) { v } .err(_) { "err" } }
}

fn main() io {
  println(secret())
}
"""

HIDDEN_SRC = r"""@forbid(unsafe)
module caps_hidden

use std.caps (Environment, env_or)
use std.io (println)

fn apply[T](f: fn() -> T) -> T { f() }

fn main() io {
  println(apply(fn() { match env_or("MODE", "none") { .ok(v) { v } .err(_) { "err" } } }))
}
"""

PLAIN_PERFORM_SRC = r"""@forbid(unsafe)
module caps_plain_perform

use std.caps (Console)
use std.io (println)

fn sneaky() -> Bytes {
  match perform Console.read_stdin(4usize) {
    .ok(b) { b }
    .err(_) { Bytes.empty() }
  }
}

fn main() io { println("x") }
"""

WRONG_HANDLER_SRC = r"""@forbid(unsafe)
module caps_wrong_handler

use std.caps (Environment, FakeConsole, with_fake_console, env_or)
use std.io (println)

fn main() io {
  let con = FakeConsole.new(b"")
  let r = with_fake_console(con, fn() Environment {
    match env_or("MODE", "none") { .ok(v) { v } .err(_) { "err" } }
  })
  println(r)
}
"""


def expect_rejected(cc, td, name, src, needle):
    path = os.path.join(td, f"{name}.swt")
    exe = os.path.join(td, f"{name}.bin")
    with open(path, "w") as f:
        f.write(src)
    br = build(cc, path, exe)
    out = br.stdout + br.stderr
    check(br.returncode != 0 and "E0801" in out and needle in out,
          f"rejected: {name}", f"rc={br.returncode} out={out[-800:]!r}")


def real_env():
    env = dict(os.environ)
    env["SWEAT_CAPS_TEST"] = "testvalue"
    env["SWEAT_CAPS_BIG"] = "0123456789" * 7
    env.pop("SWEAT_CAPS_MISSING_XYZ", None)
    return env


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--compiler", default=SWEAT)
    args = ap.parse_args()
    cc = args.compiler
    if not os.path.exists(cc):
        print(f"ERROR: compiler not found at {cc}", file=sys.stderr)
        sys.exit(2)

    with tempfile.TemporaryDirectory(prefix="sweat-process-caps-") as td:
        print("=== 1. Deterministic fake handlers (Sweat, --forbid-unsafe) ===")
        src = os.path.join(td, "process_caps_test.swt")
        exe = os.path.join(td, "process_caps_test.bin")
        with open(src, "w") as f:
            f.write(FAKE_SRC)
        br = build(cc, src, exe)
        check(br.returncode == 0, "fake program builds (imports only std.caps)", br.stderr[-800:])
        if br.returncode == 0:
            rr = run_cmd([exe])
            lines = rr.stdout.strip().splitlines()
            check(rr.returncode == 0 and lines == EXPECTED_TRACE,
                  "env/console errors, limits, injected failures, chunking, traces",
                  f"rc={rr.returncode} out={rr.stdout!r} err={rr.stderr[-400:]!r}")
            rr2 = run_cmd([exe])
            check(rr2.stdout == rr.stdout, "deterministic fakes: second run byte-identical",
                  f"second={rr2.stdout!r}")
            lr = run_cmd([cc, "test", src, "--check-leaks", "--forbid-unsafe", "--no-cache"], timeout=120)
            check(lr.returncode == 0, "inline tests pass with --check-leaks",
                  (lr.stdout + lr.stderr)[-600:])

        print("\n=== 2. Documented example (docs/PROCESS_CAPS.md) ===")
        esrc = os.path.join(td, "process_caps_example.swt")
        eexe = os.path.join(td, "process_caps_example.bin")
        with open(esrc, "w") as f:
            f.write(EXAMPLE_SRC)
        br = build(cc, esrc, eexe)
        check(br.returncode == 0, "example builds", br.stderr[-800:])
        if br.returncode == 0:
            rr = run_cmd([eexe])
            check(rr.returncode == 0 and rr.stdout == EXAMPLE_STDOUT and rr.stderr == "",
                  "example output matches docs/PROCESS_CAPS.md exactly",
                  f"rc={rr.returncode} out={rr.stdout!r} err={rr.stderr[-400:]!r}")

        print("\n=== 3. Real environment + console handlers ===")
        rsrc = os.path.join(td, "process_caps_real.swt")
        rexe = os.path.join(td, "process_caps_real.bin")
        with open(rsrc, "w") as f:
            f.write(REAL_SRC)
        br = build(cc, rsrc, rexe)
        check(br.returncode == 0, "real program builds", br.stderr[-800:])
        if br.returncode == 0:
            rr = run_cmd([rexe], inp="hello-world", env=real_env())
            check(rr.returncode == 0 and rr.stdout == REAL_STDOUT and rr.stderr == REAL_STDERR,
                  "real env lookup/limits + stdin chunks + separate stdout/stderr",
                  f"rc={rr.returncode} out={rr.stdout!r} err={rr.stderr[-400:]!r}")

        print("\n=== 4. Unhandled / hidden effects are rejected (E0801) ===")
        expect_rejected(cc, td, "caps_unhandled", UNHANDLED_SRC, "unhandled effect `Environment`")
        expect_rejected(cc, td, "caps_hidden", HIDDEN_SRC, "Environment")
        expect_rejected(cc, td, "caps_plain_perform", PLAIN_PERFORM_SRC, "unhandled effect `Console`")
        expect_rejected(cc, td, "caps_wrong_handler", WRONG_HANDLER_SRC, "Environment")

        print("\n=== 5. AArch64 under QEMU ===")
        if QEMU and os.path.exists(exe):
            aexe = os.path.join(td, "process_caps_test-a64.bin")
            br = build(cc, src, aexe, extra=("--target", "aarch64-linux"))
            check(br.returncode == 0, "fake program builds for aarch64-linux", br.stderr[-800:])
            if br.returncode == 0:
                rr = run_cmd([QEMU, aexe])
                check(rr.returncode == 0 and rr.stdout.strip().splitlines() == EXPECTED_TRACE,
                      "fake scenarios pass under qemu-aarch64-static",
                      f"rc={rr.returncode} out={rr.stdout!r} err={rr.stderr[-400:]!r}")
            aeexe = os.path.join(td, "process_caps_example-a64.bin")
            br = build(cc, esrc, aeexe, extra=("--target", "aarch64-linux"))
            check(br.returncode == 0, "example builds for aarch64-linux", br.stderr[-800:])
            if br.returncode == 0:
                rr = run_cmd([QEMU, aeexe])
                check(rr.returncode == 0 and rr.stdout == EXAMPLE_STDOUT,
                      "example output identical under QEMU",
                      f"rc={rr.returncode} out={rr.stdout!r} err={rr.stderr[-400:]!r}")
            arexe = os.path.join(td, "process_caps_real-a64.bin")
            br = build(cc, rsrc, arexe, extra=("--target", "aarch64-linux"))
            check(br.returncode == 0, "real program builds for aarch64-linux", br.stderr[-800:])
            if br.returncode == 0:
                rr = run_cmd([QEMU, arexe], inp="hello-world", env=real_env())
                check(rr.returncode == 0 and rr.stdout == REAL_STDOUT and rr.stderr == REAL_STDERR,
                      "real handlers pass under qemu-aarch64-static",
                      f"rc={rr.returncode} out={rr.stdout!r} err={rr.stderr[-400:]!r}")
        else:
            print("  [SKIP] qemu-aarch64-static not found")

    print(f"\nSummary: {PASS} passed, {FAIL} failed")
    sys.exit(0 if FAIL == 0 else 1)


if __name__ == "__main__":
    main()
