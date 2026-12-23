"""SWT-051 scoped scratch storage in `std.arena`.

A `Scratch` handle owns one bump buffer. Parsers borrow it `inout` down the
call chain, copy short-lived tokens in, and reclaim them with mark/rollback
or reset; dropping the handle frees the buffer on every exit path. Callers
only ever hold opaque `ScratchView` tokens (owner id + generation + offset +
length, all fields private) and resolve them through validating `Scratch`
methods, so there is no `RawPtr` capability for safe code and an escaped
view resolves to `Option.none` instead of dangling memory. This test builds
with `--forbid-unsafe`, rejects handle escapes through returns, aggregates,
closures, threads, spawns and handlers, checks cleanup on normal/return/
fail exits, and benchmarks scratch rollback against retaining every token.
"""
import argparse
import json
import resource
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from sweat_cases import Cases

ROOT = Path(__file__).resolve().parents[1]
HEAD = "module scoped_scratch_run\nuse std.arena (Scratch, ScratchView, scratch_scope, Arena)\nuse std.io (println)\nuse std.rt (to_int)\n"

RUN = HEAD + """
fn parse_record(inout s: Scratch, line: String) -> String {
  let m = s.mark()
  let eq = line.index_of("=") else { return "" }
  let key = line.slice(0usize, eq)
  let val = line.slice(eq + 1usize, line.len())
  let kv = s.copy_str(key)
  let vv = s.copy_str(val)
  var out = ""
  match kv {
    .some(kview) {
      match vv {
        .some(vview) {
          if s.eq_str(kview, key) && s.eq_str(vview, val) {
            let b0 = s.byte_at(kview, 0usize) else 0u8
            let up = if b0 >= 97u8 && b0 <= 122u8 { b0 - 32u8 } else { b0 }
            let _ = s.set_byte(kview, 0usize, up)
            let kt = s.text(kview) else "?"
            let vt = s.text(vview) else "?"
            out = kt + "=" + vt
          }
        }
        .none {}
      }
    }
    .none {}
  }
  let _ = s.rollback(m)
  out
}
fn dead_view() -> Option[ScratchView] {
  var t = Scratch.new(1024usize)
  t.copy_str("gone")
}
fn main() io {
  let stale = dead_view() else { return }
  var other = Scratch.new(1024usize)
  let mark = other.mark()
  let old = other.copy_str("test") else { return }
  assert !other.valid(stale)
  assert other.rollback(mark)
  let fresh = other.copy_str("kept") else { return }
  assert !other.valid(old)
  assert !other.set_byte(old, 0usize, 0u8)
  assert !other.rollback(mark)
  assert other.eq_str(fresh, "kept")
  var s = Scratch.new(65536usize)
  assert !s.rollback(other.mark())
  assert !other.rollback(s.mark())
  var survivors: List[String] = List.empty()
  for line in ["alpha=1", "beta=22", "gamma=333"] {
    survivors.push(parse_record(inout s, line))
  }
  for line in survivors { println("{line}") }
  println("used={to_int(s.used())} high={s.high_water() > 0usize}")
  let m0 = s.mark()
  let v = s.copy_str("temp")
  s.reset()
  let after_reset = match v {
    .some(view) { s.valid(view) }
    .none { false }
  }
  println("reset_invalid={after_reset == false} stalemark={s.rollback(m0) == false}")
  let b = s.copy_bytes(b"abc")
  let wrote = match b {
    .some(view) {
      let w = s.write_str(view, "xy")
      let t = s.text(view) else "?"
      w && t == "xyc"
    }
    .none { false }
  }
  println("write={wrote}")
  s.reset()
  let foreign = match dead_view() {
    .some(view) { s.text(view) else "rejected" }
    .none { "noview" }
  }
  println("foreign={foreign}")
  let big = s.alloc(1048576usize)
  println("oversize_none={big == Option.none}")
  with scratch_scope(8192usize) as w {
    let inner = w.copy_str("scoped")
    match inner {
      .some(view) {
        let t = w.text(view) else "none"
        println("inner={t}")
      }
      .none { println("inner=none") }
    }
  }
  println("outer_used={to_int(s.used())}")
  var a = Arena.new(4096usize)
  let cp = a.checkpoint()
  let p = a.alloc_bytes(32usize)
  let has_ptr = match p {
    .some(_) { true }
    .none { false }
  }
  let back = a.rollback_to(cp)
  println("arena_back={back} used={to_int(a.used())} future={a.rollback_to(cp + 8192usize) == false} ptr={has_ptr}")
}
"""

CLEANUP = """module scoped_scratch_cleanup
use std.arena (Scratch, scratch_scope)
use std.io (println)
use std.rt (heap_live_count, to_int)
error Boom
fn normal() -> Int {
  var s = Scratch.new(2048usize)
  let _ = s.copy_str("normal")
  3
}
fn failing() fails Boom -> Int {
  var s = Scratch.new(2048usize)
  let _ = s.copy_str("temporary")
  fail Boom
}
fn early() -> Int {
  with scratch_scope(2048usize) as w {
    let _ = w.copy_str("early-exit")
    return 5
  }
}
fn scoped_normal() -> Int {
  with scratch_scope(2048usize) as w {
    let _ = w.copy_str("scoped")
    4
  }
}
fn main() io {
  let c0 = to_int(heap_live_count())
  let _ = normal()
  let c1 = to_int(heap_live_count())
  let r = failing() else 9
  let c2 = to_int(heap_live_count())
  let e = early()
  let c3 = to_int(heap_live_count())
  let q = scoped_normal()
  let c4 = to_int(heap_live_count())
  println("r={r} e={e} q={q} c0={c0} c1={c1} c2={c2} c3={c3} c4={c4}")
}
"""

BENCH_SCRATCH = """module bench_scratch
use std.arena (Scratch)
use std.io (println)
use std.rt (to_int)
fn token(i: Int) -> String { "tok-{i}-{(i * 2654435761) % 1000003}" }
fn file_checksum(inout s: Scratch, file: Int, toks: Int) -> (Int, String) {
  let m = s.mark()
  var sum = 0
  var first = ""
  for j in 0..toks {
    let idx = file * toks + j
    let t = token(idx)
    match s.copy_str(t) {
      .some(v) {
        sum += to_int(s.byte_at(v, 4usize) else 0u8) + j
        if j == 0 { first = s.text(v) else "" }
      }
      .none {}
    }
  }
  let _ = s.rollback(m)
  (sum, first)
}
fn main() io {
  var s = Scratch.new(1048576usize)
  var total = 0
  var kept_bytes = 0usize
  for f in 0..3000 {
    let (sum, first) = file_checksum(inout s, f, 96)
    total += sum
    kept_bytes += first.len()
  }
  println("sum={total} kept={to_int(kept_bytes)} high={to_int(s.high_water())} used={to_int(s.used())}")
}
"""

BENCH_NAIVE = """module bench_naive
use std.io (println)
use std.rt (to_int)
fn token(i: Int) -> String { "tok-{i}-{(i * 2654435761) % 1000003}" }
fn main() io {
  var kept: List[String] = List.empty()
  var total = 0
  for f in 0..3000 {
    for j in 0..96 {
      let idx = f * 96 + j
      let t = token(idx)
      kept.push(t)
      total += to_int(t.byte_at(4usize)) + j
    }
  }
  var kept_bytes = 0usize
  for t in kept { kept_bytes += t.len() }
  println("sum={total} kept={to_int(kept_bytes)}")
}
"""

REJECTS = {
    "return_handle": ("""
use std.arena (Scratch)
fn esc(inout s: Scratch) -> Scratch { s }
fn main() { var s = Scratch.new(64usize); let _ = esc(inout s) }
""", "E1042"),
    "store_handle": ("""
use std.arena (Scratch)
struct Holder { s: Scratch }
fn esc(inout s: Scratch) -> Holder { Holder(s: s) }
fn main() { var s = Scratch.new(64usize); let _ = esc(inout s) }
""", "E1042"),
    "closure_capture": ("""
use std.arena (Scratch)
use std.rt (to_int)
fn esc(inout s: Scratch) -> dyn fn() -> Int {
  fn() -> Int { to_int(s.used()) }
}
fn main() { var s = Scratch.new(64usize); let f = esc(inout s); let _ = f() }
""", "E1044"),
    "thread_capture": ("""
use std.arena (Scratch)
use std.rt (to_int)
use std.thread (Thread)
fn esc(inout s: Scratch) -> Thread {
  Thread.start(fn() -> Int { to_int(s.used()) })
}
fn main() { var s = Scratch.new(64usize); let _ = esc(inout s) }
""", "E1044"),
    "spawn_handle": ("""
use std.arena (Scratch)
fn worker(s: Scratch) async -> Int { 1 }
fn esc(inout s: Scratch) async -> Int {
  scope {
    let t = spawn worker(s)
    t.join()
  }
}
fn main() async { var s = Scratch.new(64usize); let _ = esc(inout s) }
""", "E0601"),
    "handler_resume": ("""
use std.arena (Scratch)
effect Get { fn get() -> Scratch }
fn esc(inout s: Scratch) -> Int {
  handle { let x = perform Get.get(); let _ = x; 0 } with Get {
    fn get(resume) { resume(s) }
  }
}
fn main() { var s = Scratch.new(64usize); let _ = esc(inout s) }
""", "E0601"),
    "field_access": ("""
use std.arena (Scratch)
fn main() {
  var s = Scratch.new(64usize)
  let a = s.arena
  let _ = a
}
""", "E0401"),
    "forge_view": ("""
use std.arena (ScratchView)
fn main() {
  let v = ScratchView(id: "x", gen: 0u64, off: 0usize, len: 1usize)
  let _ = v
}
""", "E0401"),
}

EXPECTED_RUN = (
    "Alpha=1\n"
    "Beta=22\n"
    "Gamma=333\n"
    "used=0 high=true\n"
    "reset_invalid=true stalemark=true\n"
    "write=true\n"
    "foreign=rejected\n"
    "oversize_none=true\n"
    "inner=scoped\n"
    "outer_used=0\n"
    "arena_back=true used=0 future=true ptr=true\n"
)

WRAPPER = """
import resource, subprocess, sys, time
t0 = time.perf_counter()
r = subprocess.run(sys.argv[1:], capture_output=True, text=True)
dt = time.perf_counter() - t0
rss = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
sys.stdout.write(r.stdout)
sys.stdout.write(f"WALL={dt:.3f} RSSKB={rss} RC={r.returncode}\\n")
"""


def run_bench(cases, source, name):
    binary = cases.build(source, "x86_64-linux", ("--release", "--strip"))
    r = subprocess.run(
        [sys.executable, "-c", WRAPPER, *([str(binary)] if not cases.qemu else [str(binary)])],
        text=True, capture_output=True, timeout=120,
    )
    assert r.returncode == 0, (name, r)
    lines = r.stdout.strip().splitlines()
    assert lines[-1].startswith("WALL="), (name, r.stdout)
    meta = dict(part.split("=") for part in lines[-1].split() if "=" in part)
    fields = dict(part.split("=") for part in lines[0].split() if "=" in part)
    return fields, float(meta["WALL"]), int(meta["RSSKB"])


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--compiler", type=Path, default=ROOT / "build/sweat-stage2")
    with tempfile.TemporaryDirectory() as tmp:
        cases = Cases(parser.parse_args().compiler, tmp)
        cases.run(cases.source("scoped_scratch_run", RUN), stdout=EXPECTED_RUN)
        cases.run(cases.source("scoped_scratch_cleanup", CLEANUP),
                  stdout="r=9 e=5 q=4 c0=0 c1=0 c2=0 c3=0 c4=0\n")
        for name, (body, code) in REJECTS.items():
            cases.reject(name, "module " + name + "\n" + body, code)
        sfields, swall, srss = run_bench(cases, cases.source("bench_scratch", BENCH_SCRATCH), "scratch")
        nfields, nwall, nrss = run_bench(cases, cases.source("bench_naive", BENCH_NAIVE), "naive")
        assert sfields["sum"] == nfields["sum"], (sfields, nfields)
        assert int(sfields["used"]) == 0, sfields
        assert int(sfields["high"]) <= 65536, sfields
        assert int(sfields["kept"]) * 10 < int(nfields["kept"]), (sfields, nfields)
        assert srss < nrss, (srss, nrss)
        assert swall < 30 and nwall < 30, (swall, nwall)
        print(
            f"bench: sum={sfields['sum']} scratch_high={sfields['high']}B "
            f"kept={sfields['kept']}B/{nfields['kept']}B rss={srss}KB/{nrss}KB "
            f"wall={swall:.3f}s/{nwall:.3f}s"
        )
        print("Scoped scratch borrowing, escape rejection, cleanup and rollback benchmark passed")


if __name__ == "__main__":
    main()
