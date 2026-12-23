"""SWT-059/061/062 checks: isolated service fixture, bounded replay
transport (with loopback comparison) and CAS/KV history checkers."""
import argparse
import shutil
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def invoke(*cmd, timeout=600):
    p = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, timeout=timeout)
    assert p.returncode == 0, (cmd, p.returncode, p.stderr[-2000:], p.stdout[-2000:])
    return p.stdout


def inline_tests(sweat, filt, expected):
    out = invoke(sweat, "test", "packages/simulation", "--filter", filt, "--human")
    assert f"{expected} passed; 0 failed" in out, out[-2000:]
    print(f"inline {filt!r} tests passed ({expected}/{expected})")


DEMO_MAIN = '''
module svc_demo.main

use simulation.fixture (Fixture, Network, run_checked)
use simulation.transport (FakeTransport, Script, exchange, loopback_exchange, TransportTask)
use simulation.cas_kv (CasConfig, CasOp, KvConfig, KvOp, cas_op, kv_cas_op, check_cas_history, check_kv_history, format_cas_json, format_kv_json)
use simulation.virtual_time (Scope)
use std.caps (Clock, FileSystem, Environment, Console)
use std.io (println)
use std.thread (Thread)

fn probe() Clock, FileSystem, Environment, Console, Network -> String {
  let mono = perform Clock.monotonic_ns()
  perform Clock.sleep_ns(7u64)
  let after = perform Clock.monotonic_ns()
  let file = match perform FileSystem.read_bytes("notes") {
    .ok(bs) { String.from_bytes(bs) }
    .err(e) { "err:" + e }
  }
  let mode = match perform Environment.lookup("MODE") {
    .ok(found) {
      match found {
        .some(v) { v }
        .none { "unset" }
      }
    }
    .err(_) { "env-error" }
  }
  let wrote = match perform Console.write_stdout(b"hi") {
    .ok(n) { n }
    .err(_) { 0usize }
  }
  let reply = match perform Network.request("svc", "ping") {
    .ok(r) { r }
    .err(e) { "err:" + e }
  }
  "mono={mono}->{after} file={file} mode={mode} wrote={wrote} reply={reply}"
}

fn threaded(fx_in: Fixture, marker: String, rounds: Int) io -> Int {
  var fx = fx_in
  (inout fx).setup() else panic("thread fixture setup failed")
  var i = 0
  while i < rounds {
    let out = run_checked(fx, fn() { probe() }) else panic("thread fixture run failed")
    assert out.contains("file=" + marker)
    i += 1
  }
  (inout fx).teardown()
  rounds
}

fn main() io {
  var fx = Fixture.new("demo")
  (inout fx).set_clock_at(1000u64, 2000u64)
  fx.seed_file("notes", "hello".as_bytes())
  let _ = fx.set_env("MODE", "demo")
  fx.register_route("svc", "pong")
  (inout fx).setup() else panic("fixture setup failed")
  let report = run_checked(fx, fn() { probe() }) else panic("fixture run failed")
  println("fixture=" + report)
  println("console=" + fx.con.stdout_text())

  var script: List[Script] = List.empty()
  script.push(Script.connect_ok)
  script.push(Script.partial_write(accepted: 4usize))
  script.push(Script.partial_read(data: "hel"))
  script.push(Script.timeout_after(ms: 50u64))
  script.push(Script.connect_ok)
  script.push(Script.partial_write(accepted: 4usize))
  script.push(Script.partial_read(data: "hello"))
  script.push(Script.disconnect)
  var t = FakeTransport.with_script(script) else panic("transport config rejected")
  let ex = exchange(inout t, "ping", 5usize, true, 40u64, 2usize, 0usize)
  println("exchange={ex.status} response={ex.response} attempts={ex.attempts} written={ex.bytes_written} close={ex.close_count} outbox={t.outbox_text()}")
  var t2 = FakeTransport.with_script(script) else panic("transport config rejected")
  let ex2 = exchange(inout t2, "ping", 5usize, false, 40u64, 3usize, 0usize)
  println("nonidem={ex2.status} attempts={ex2.attempts} outbox={t2.outbox_text()} close={ex2.close_count}")
  let live = loopback_exchange("hello", 5usize, 2usize) else panic("loopback failed")
  println("loopback={live} matches={live == ex.response}")

  var task_scope: Scope[TransportTask] = Scope.new()
  var t3 = FakeTransport.with_script(script) else panic("transport config rejected")
  let req = TransportTask.new(t3, "ping", 5usize, true, 40u64, 2usize)
  let rid = (inout task_scope).add("request", req)
  let rep = (inout task_scope).run_seeded(1u64, 1000usize) else panic("virtual exchange failed")
  let cleanups = (inout task_scope).cleanups_of(rid)
  println("virtual_now={rep.now_ms} cleanups={cleanups}")

  var cfg = CasConfig.defaults()
  var claims: List[CasOp] = List.empty()
  (inout claims).push(cas_op(1, 0, 1, true, 0, 10))
  (inout claims).push(cas_op(2, 0, 2, true, 1, 11))
  let cas = check_cas_history(claims, cfg) else panic("cas check failed")
  println("cas=" + format_cas_json(cas, "demo-claims"))

  var kcfg = KvConfig.defaults()
  kcfg.max_keys = 1usize
  var wide: List[KvOp] = List.empty()
  (inout wide).push(kv_cas_op(1, "a", false, 0, true, 1, true, 0, 1))
  (inout wide).push(kv_cas_op(2, "b", false, 0, true, 2, true, 2, 3))
  let kv = check_kv_history(wide, kcfg) else panic("kv check failed")
  println("kv=" + format_kv_json(kv, "demo-wide"))

  var ta_fx = Fixture.new("demo-thread-a")
  (inout ta_fx).set_clock_at(1000u64, 2000u64)
  ta_fx.seed_file("notes", "alpha".as_bytes())
  let _ = ta_fx.set_env("MODE", "a-mode")
  ta_fx.register_route("svc", "alpha-reply")
  var tb_fx = Fixture.new("demo-thread-b")
  (inout tb_fx).set_clock_at(9000u64, 8000u64)
  tb_fx.seed_file("notes", "beta".as_bytes())
  let _ = tb_fx.set_env("MODE", "b-mode")
  tb_fx.register_route("svc", "beta-reply")
  let ta = Thread.start_io(fn() -> Int { threaded(ta_fx, "alpha", 40) })
  let tb = Thread.start_io(fn() -> Int { threaded(tb_fx, "beta", 40) })
  let ja = ta.join()
  let jb = tb.join()
  let aconsole = ta_fx.con.stdout_text().len()
  let bconsole = tb_fx.con.stdout_text().len()
  let asleep = ta_fx.clock.sleep_calls()
  let bsleep = tb_fx.clock.sleep_calls()
  let anotes = ta_fx.fs.text("notes")
  let bnotes = tb_fx.fs.text("notes")
  println("threads={ja}/{jb} aconsole={aconsole} bconsole={bconsole} asleep={asleep} bsleep={bsleep} anotes={anotes} bnotes={bnotes}")
}
'''


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--compiler", type=Path, default=ROOT / "build/sweat-stage2")
    sweat = parser.parse_args().compiler.resolve()

    # 1. Inline package tests for the three new modules.
    inline_tests(sweat, "fixture", 7)
    inline_tests(sweat, "transport", 8)
    inline_tests(sweat, "cas history", 4)
    inline_tests(sweat, "kv history", 4)

    # 2. Independent consumer package in scratch space: build and run.
    with tempfile.TemporaryDirectory(prefix="svc-", dir=ROOT / "build") as tmp:
        demo_dir = Path(tmp)
        (demo_dir / "src").mkdir()
        (demo_dir / "src" / "main.swt").write_text(DEMO_MAIN)
        (demo_dir / "sweat.json").write_text(
            '{\n  "name": "svc_demo",\n  "version": "0.1.0",\n  "src": "src",\n'
            '  "dependencies": {"simulation": {"path": "../../packages/simulation"}},\n'
            '  "lints": {"unsafe": "forbid", "unused_must_use": "deny"}\n}\n')
        binary = demo_dir / "svc-demo"
        invoke(sweat, "build", str(demo_dir), "--no-cache", "-o", str(binary))
        ran = invoke(str(binary))
        # AArch64 comparison: same consumer, release cross-build, run
        # under qemu user-mode; stdout must match the native run exactly.
        qemu = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")
        if qemu:
            binary64 = demo_dir / "svc-demo-a64"
            invoke(sweat, "build", str(demo_dir), "--no-cache", "--release",
                   "--target", "aarch64-linux", "-o", str(binary64))
            ran64 = invoke(qemu, str(binary64))
            assert ran64 == ran, (ran64, ran)
            print("aarch64 (qemu) consumer output identical to native")
        else:
            print("qemu-aarch64 not found; AArch64 comparison skipped")
    assert "fixture=mono=2000->2007 file=hello mode=demo wrote=2 reply=pong" in ran, ran
    assert "\nconsole=hi\n" in ran or ran.startswith("console=hi") or "console=hi" in ran, ran
    assert "exchange=ok response=hello attempts=2 written=8 close=1 outbox=pingping" in ran, ran
    assert "nonidem=timeout attempts=1 outbox=ping close=1" in ran, ran
    assert "loopback=hello matches=true" in ran, ran
    assert "virtual_now=50 cleanups=1" in ran, ran
    assert '"model":"cas-register"' in ran and '"status":"fail"' in ran, ran
    assert '"model":"bounded-kv"' in ran and '"coverage":"bound_reached"' in ran, ran
    assert "threads=40/40 aconsole=80 bconsole=80 asleep=40 bsleep=40 anotes=alpha bnotes=beta" in ran, ran
    print("consumer fixture/transport/loopback/cas-kv demo passed")
    print("simulation service checks passed (SWT-059, SWT-061, SWT-062)")


if __name__ == "__main__":
    main()
