"""Run the service package and independently decode its logs and OTLP batches."""

import argparse
import json
from pathlib import Path
import re
import shutil
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[1]
PACKAGE = ROOT / "packages/service"
PROGRAM = r'''module service_test.main

use service (CircuitBreaker, CircuitState, Failure, FaultPlan, RetryPolicy, guarded, retry)
use service.telemetry (TraceContext, Fields, Value, Span, SpanKind, FinishedSpan, Level, TelemetryError, log_json, traces_json)
use service.metrics (SharedMetrics, RequestMetrics)
use service.lifecycle (Health, Lifecycle, Rejected, admitted)
use service.jobs (Supervisor, Cancellation, Outcome, Ticket)
use std.thread (AtomicInt, Thread)
use std.time (monotonic_ns, sleep_ns)
use std.io (println)
use std.rt (heap_live_count, heap_alloc_count)

fn expect[T](result: Result[T, Failure], wanted: Failure) {
  match result {
    .err(e) { assert e == wanted }
    .ok(_) { panic("expected failure") }
  }
}

fn absent[T](value: Option[T]) {
  match value {
    .none {}
    .some(_) { panic("expected none") }
  }
}

fn rejected[T](value: Result[T, TelemetryError], wanted: TelemetryError) {
  match value {
    .ok(_) { panic("unexpected success") }
    .err(e) { assert e == wanted }
  }
}

fn retries() io {
  absent(RetryPolicy.new(0usize, 1u64, 1u64))
  absent(RetryPolicy.new(2usize, 0u64, 2u64))
  absent(RetryPolicy.new(2usize, 2u64, 1u64))
  let limit = 0xffffffffffffffffu64
  let huge = RetryPolicy.new(2usize, 1u64, limit) else panic("huge")
  assert huge.delay_ns(1000000usize) == limit
  let p = RetryPolicy.new(3usize, 50000u64, 160000u64) else panic("policy")
  assert p.delay_ns(0usize) == 0u64
  assert p.delay_ns(1usize) == 50000u64
  assert p.delay_ns(2usize) == 100000u64
  assert p.delay_ns(3usize) == 160000u64
  let calls = AtomicInt.new(0)
  let begin = monotonic_ns()
  let end = begin + 5000000000u64
  expect(retry(p, end, fn(i: USize) -> Result[Int, Failure] {
    let _ = calls.fetch_add(1)
    if i == 3usize { return Result.err(Failure.transient(503)) }
    Result.err(Failure.transient(502))
  }), Failure.transient(503))
  assert monotonic_ns() - begin >= 75000u64
  assert calls.load() == 3
  expect(retry(p, end, fn(i: USize) -> Result[Int, Failure] {
    let _ = calls.fetch_add(1)
    Result.err(Failure.permanent(401))
  }), Failure.permanent(401))
  expect(retry(p, 0u64, fn(i: USize) -> Result[Int, Failure] {
    let _ = calls.fetch_add(1)
    Result.ok(3)
  }), Failure.timeout)
  let slow = RetryPolicy.new(2usize, limit, limit) else panic("slow")
  expect(retry(slow, end, fn(i: USize) -> Result[Int, Failure] {
    let _ = calls.fetch_add(1)
    Result.err(Failure.transient(500))
  }), Failure.timeout)
  assert calls.load() == 5
  absent(FaultPlan.new(0, 1, Failure.transient(5)))
  absent(FaultPlan.new(1, 0, Failure.transient(5)))
  let faults = FaultPlan.new(3, 2, Failure.transient(5)) else panic("plan")
  for n in 1..11 {
    if n == 3 || n == 6 { expect(faults.check(), Failure.transient(5)) }
    else { faults.check() else panic("unexpected fault") }
  }
}

fn bad() io -> Result[Int, Failure] { Result.err(Failure.transient(503)) }
fn good() io -> Result[Int, Failure] { Result.ok(42) }

fn lifecycle() io {
  absent(Lifecycle.new(0))
  absent(Lifecycle.new(1073741824))
  let life = Lifecycle.new(4) else panic("limit")
  absent(Health.new(life, 0u64))
  let health = Health.new(life, 60000000000u64) else panic("health")
  assert health.snapshot().live_status() == 200
  assert health.snapshot().ready_status() == 503
  health.report(true)
  assert health.snapshot().ready
  health.report(false)
  assert !health.snapshot().ready && health.snapshot().live
  health.report(true)
  let stale = Health.new(life, 50000u64) else panic("health")
  stale.report(true)
  sleep_ns(1000000u64)
  assert stale.snapshot().live_status() == 503
  let result = admitted(life, bad) else panic("admission")
  expect(result, Failure.transient(503))
  assert life.in_flight() == 0
  let gate = AtomicInt.new(0)
  var workers: List[Thread] = List.empty()
  for _ in 0..4 {
    let worker = Thread.start_io(fn() -> Int {
      let v = admitted(life, fn() -> Int {
        while gate.load() == 0 { sleep_ns(10000u64) }
        1
      }) else panic("admission")
      v
    })
    (inout workers).push(worker)
  }
  while life.in_flight() < 4 { sleep_ns(10000u64) }
  assert !health.snapshot().ready
  assert !life.stopping()
  match admitted(life, good) {
    .err(e) { assert e == Rejected.busy }
    .ok(_) { panic("too many workers") }
  }
  assert !life.drain_until(monotonic_ns() + 1000000u64)
  life.stop()
  assert life.stopping() && life.in_flight() == 4
  match admitted(life, good) {
    .err(e) { assert e == Rejected.stopping }
    .ok(_) { panic("late worker") }
  }
  var waiters: List[Thread] = List.empty()
  let ready = AtomicInt.new(0)
  for _ in 0..4 {
    let waiter = Thread.start_io(fn() -> Int {
      let _ = ready.fetch_add(1)
      let started = monotonic_ns()
      assert life.drain_until(started + 5000000000u64)
      assert monotonic_ns() - started < 4000000000u64
      1
    })
    (inout waiters).push(waiter)
  }
  while ready.load() < 4 { sleep_ns(10000u64) }
  sleep_ns(1000000u64)
  gate.store(1)
  for worker in workers { assert worker.join() == 1 }
  for waiter in waiters { assert waiter.join() == 1 }
  assert life.drain_until(0u64)
  assert life.in_flight() == 0
  println(health.snapshot().json())
}

fn background() io {
  let started = AtomicInt.new(0)
  var pool = Supervisor.new(1usize, 2usize, 5usize, fn(input: String, token: Cancellation) -> Outcome {
    let _ = started.fetch_add(1)
    if input == "wait" {
      while !token.requested() { sleep_ns(10000u64) }
      return Outcome.cancelled
    }
    if input == "fail" { return Outcome.failed(-123) }
    Outcome.done
  }) else panic("supervisor")
  let sender = pool.sender()
  absent(sender.try_submit("too long"))
  let a = sender.try_submit("wait") else panic("submit")
  while started.load() == 0 { sleep_ns(10000u64) }
  absent(a.wait_until(monotonic_ns() + 1000000u64))
  let observe = Thread.start_io(fn() -> Int {
    let status = a.wait_until(monotonic_ns() + 5000000000u64) else panic("timeout")
    assert status == Outcome.cancelled
    1
  })
  let b = sender.try_submit("fail") else panic("submit")
  let c = sender.try_submit("skip") else panic("submit")
  c.cancel()
  absent(sender.try_submit("full"))
  a.cancel()
  let until = monotonic_ns() + 5000000000u64
  let result = a.wait_until(until) else panic("a")
  assert result == Outcome.cancelled
  assert observe.join() == 1
  let failure = b.wait_until(until) else panic("b")
  assert failure == Outcome.failed(-123)
  let skipped = c.wait_until(until) else panic("c")
  assert skipped == Outcome.cancelled
  assert started.load() == 2
  let d = sender.try_submit("ok") else panic("submit")
  pool.join()
  pool.join()
  let done = d.poll() else panic("d")
  assert done == Outcome.done
  absent(sender.try_submit("late"))
  var batch = Supervisor.new(2usize, 8usize, 10usize, fn(input: String, token: Cancellation) -> Outcome {
    while !token.requested() { sleep_ns(10000u64) }
    Outcome.cancelled
  }) else panic("supervisor")
  let stop = batch.sender()
  let queued = stop.try_submit("queued") else panic("submit")
  stop.cancel()
  batch.join()
  let stopped = queued.poll() else panic("queued")
  assert stopped == Outcome.cancelled
}

fn job_limits() io {
  let gate = AtomicInt.new(0)
  let calls = AtomicInt.new(0)
  var pool = Supervisor.with_budget(1usize, 2usize, 8usize, 12usize, fn(input: String, token: Cancellation) -> Outcome {
    let _ = calls.fetch_add(1)
    while gate.load() == 0 || input == "active" {
      if token.should_stop() { return Outcome.cancelled }
      sleep_ns(50000u64)
    }
    Outcome.done
  }) else panic("budget")
  let sender = pool.sender()
  absent(sender.try_submit_until("dead", 0u64))
  let running = sender.try_submit("live") else panic("live")
  while calls.load() == 0 { sleep_ns(50000u64) }
  let deadline = monotonic_ns() + 100000000u64
  let expired = sender.try_submit_until("late", deadline) else panic("late")
  absent(sender.try_submit("12345"))
  let last = sender.try_submit("ok") else panic("ok")
  absent(sender.try_submit("x"))
  assert sender.reserved_bytes() == 10usize
  while monotonic_ns() < deadline { sleep_ns(1000000u64) }
  gate.store(1)
  let until = monotonic_ns() + 5000000000u64
  assert running.wait_until(until).unwrap_or(Outcome.cancelled) == Outcome.done
  assert expired.wait_until(until).unwrap_or(Outcome.done) == Outcome.cancelled
  assert last.wait_until(until).unwrap_or(Outcome.cancelled) == Outcome.done
  assert calls.load() == 2 && sender.reserved_bytes() == 0usize
  let active = sender.try_submit_until("active", monotonic_ns() + 100000000u64) else panic("active")
  assert active.wait_until(until).unwrap_or(Outcome.done) == Outcome.cancelled
  assert calls.load() == 3 && sender.reserved_bytes() == 0usize
  pool.join()
  absent(sender.try_submit("late"))
  assert sender.reserved_bytes() == 0usize
}

fn concurrent_budget() io {
  var pool = Supervisor.with_budget(2usize, 32usize, 4usize, 12usize, fn(_: String, token: Cancellation) -> Outcome {
    while !token.should_stop() { sleep_ns(50000u64) }
    Outcome.cancelled
  }) else panic("budget")
  let sender = pool.sender()
  let start = AtomicInt.new(0)
  var producers: List[Thread] = List.empty()
  for _ in 0..12 {
    producers.push(Thread.start_io(fn() -> Int {
      while start.load() == 0 { sleep_ns(50000u64) }
      if sender.try_submit("four").is_some() { 1 } else { 0 }
    }))
  }
  start.store(1)
  var accepted = 0
  for p in producers { accepted += p.join() }
  assert accepted == 3 && sender.reserved_bytes() == 12usize
  sender.cancel()
  pool.join()
  assert sender.reserved_bytes() == 0usize
}

fn launch_dropped() io -> Ticket {
  let pool = Supervisor.new(1usize, 1usize, 10usize, fn(input: String, token: Cancellation) -> Outcome {
    while !token.requested() { sleep_ns(10000u64) }
    Outcome.cancelled
  }) else panic("supervisor")
  let sender = pool.sender()
  let before_drop = sender.try_submit("work") else panic("submit")
  before_drop
}

fn cancel_on_drop() io {
  let ticket = launch_dropped()
  let status = ticket.poll() else panic("pending after drop")
  assert status == Outcome.cancelled
}

fn circuit() io {
  absent(CircuitBreaker.new(0usize, 1u64))
  absent(CircuitBreaker.new(1usize, 0u64))
  let b = CircuitBreaker.new(2usize, 60000000000u64) else panic("breaker")
  expect(guarded(b, bad), Failure.transient(503))
  expect(guarded(b, fn() -> Result[Int, Failure] {
    Result.err(Failure.permanent(400))
  }), Failure.permanent(400))
  expect(guarded(b, bad), Failure.transient(503))
  assert b.status() == CircuitState.closed
  expect(guarded(b, bad), Failure.transient(503))
  assert b.status() == CircuitState.open
  expect(guarded(b, good), Failure.circuit_open)

  // Stale success cannot reset the breaker while the probe is pending.
  let cb = CircuitBreaker.new(1usize, 1000000u64) else panic("breaker")
  let gate = AtomicInt.new(0)
  let stale = Thread.start_io(fn() -> Int {
    let value = guarded(cb, fn() -> Result[Int, Failure] {
      gate.store(1)
      while gate.load() < 3 { sleep_ns(10000u64) }
      Result.ok(21)
    }) else panic("stale")
    value
  })
  while gate.load() == 0 { sleep_ns(10000u64) }
  expect(guarded(cb, bad), Failure.transient(503))
  sleep_ns(2000000u64)
  let probe = Thread.start_io(fn() -> Int {
    let value = guarded(cb, fn() -> Result[Int, Failure] {
      gate.store(2)
      while gate.load() < 4 { sleep_ns(10000u64) }
      Result.ok(22)
    }) else panic("probe")
    value
  })
  while gate.load() < 2 { sleep_ns(10000u64) }
  gate.store(3)
  assert stale.join() == 21
  assert cb.status() == CircuitState.probing
  expect(guarded(cb, good), Failure.circuit_open)
  gate.store(4)
  assert probe.join() == 22
  assert cb.status() == CircuitState.closed
  expect(guarded(cb, bad), Failure.transient(503))
  sleep_ns(2000000u64)
  expect(guarded(cb, bad), Failure.transient(503))
  assert cb.status() == CircuitState.open
  sleep_ns(2000000u64)
  let _ = guarded(cb, good) else panic("reset")
  let initial = heap_alloc_count()
  for _ in 0..10000 {
    let v = guarded(cb, good) else panic("call")
    assert v == 42
  }
  assert heap_alloc_count() == initial
}

fn shared() io {
  let faults = FaultPlan.new(5, 317, Failure.transient(12)) else panic("faults")
  let breaker = CircuitBreaker.new(10000usize, 1000000u64) else panic("breaker")
  let metrics = SharedMetrics.new()
  var workers: List[Thread] = List.empty()
  for _ in 0..8 {
    let worker = Thread.start_io(fn() -> Int {
      var total = 0
      for _ in 0..1000 {
        match faults.check() {
          .ok(_) {
            let _ = guarded(breaker, good) else panic("breaker")
            assert metrics.record(64000u64, false)
          }
          .err(e) {
            assert e == Failure.transient(12)
            expect(guarded(breaker, bad), Failure.transient(503))
            assert metrics.record(64001u64, true)
            total += 1
          }
        }
      }
      total
    })
    (inout workers).push(worker)
  }
  var total = 0
  for worker in workers { total += worker.join() }
  assert total == 317
  assert breaker.status() == CircuitState.closed
  let snapshot = metrics.snapshot()
  assert snapshot.count() == 8000u64 && snapshot.failures() == 317u64
  var merged = RequestMetrics.new()
  let initial = heap_alloc_count()
  assert (inout merged).record(0u64, false)
  assert (inout merged).record(8388608000u64, true)
  assert (inout merged).record(8388608001u64, false)
  assert (inout merged).record(0xffffffffffffffffu64, false)
  assert (inout merged).merge(snapshot)
  assert heap_alloc_count() == initial
  let text = merged.prometheus()
  println(text)
  var overflow = RequestMetrics.new()
  assert (inout overflow).record(1u64, true)
  for _ in 0..63 {
    let copy = overflow
    assert (inout overflow).merge(copy)
  }
  let copy = overflow
  assert !(inout overflow).merge(copy)
  assert overflow.count() == copy.count()
}

fn telemetry() io {
  let base = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-"
  absent(TraceContext.parse(""))
  absent(TraceContext.parse(base + "01extra"))
  absent(TraceContext.parse(base + "GA"))
  absent(TraceContext.parse(base + "fF"))
  absent(TraceContext.parse("00-00000000000000000000000000000000-00f067aa0ba902b7-01"))
  absent(TraceContext.parse("00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01"))
  absent(TraceContext.parse("ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"))
  absent(TraceContext.parse("00-4bf92f3577b34da6a3ce929d0e0e4736.00f067aa0ba902b7-01"))
  let incoming = TraceContext.parse(base + "ff") else panic("header")
  assert incoming.traceparent() == base + "01"
  let off = TraceContext.parse(base + "0a") else panic("header")
  assert !off.is_sampled()
  let hidden = Span.start("hidden", SpanKind.server, Option.some(off)) else panic("entropy")
  let span = Span.start("fetch\n\"quote\"", SpanKind.client, Option.some(incoming)) else panic("entropy")
  let context = span.context()
  assert context.is_sampled()
  let parsed = TraceContext.parse(context.traceparent()) else panic("outgoing")
  assert parsed.traceparent() == context.traceparent()
  var fields = Fields.new()
  assert !(inout fields).add("", Value.number(0))
  assert !(inout fields).add("bad\nkey", Value.number(0))
  var long = "x"
  for _ in 0..10 { long = long + long }
  assert !(inout fields).add("huge", Value.text(long + "!"))
  rejected(log_json(Level.info, long + long + long + long + "!", fields, Option.none), TelemetryError.too_large)
  rejected(Span.start("", SpanKind.server, Option.none), TelemetryError.invalid_name)
  assert (inout fields).add("label", Value.text("line\nbreak\\\"☕"))
  assert !(inout fields).add("label", Value.text("duplicate"))
  assert (inout fields).add("ok", Value.boolean(false))
  assert (inout fields).add("code", Value.number(-47))
  assert (inout fields).add("http.Authorization", Value.text("must-not-escape"))
  assert (inout fields).add("API-Key", Value.text("must-not-escape"))
  assert (inout fields).add("ssn", Value.redacted)
  let line = log_json(Level.warn, "message\nnext", fields, Option.some(context)) else panic("line")
  println(line)
  var spans: List[FinishedSpan] = List.empty()
  let filtered = hidden.finish(false, fields) else panic("finish")
  let done = span.finish(true, fields) else panic("finish")
  (inout spans).push(filtered)
  (inout spans).push(done)
  let batch = traces_json("test\nservice", spans) else panic("batch")
  println(batch)
  for i in 0..26 { assert (inout fields).add("k{i}", Value.number(i)) }
  assert !(inout fields).add("full", Value.number(33))
  for _ in 0..255 { (inout spans).push(done) }
  rejected(traces_json("too many", spans), TelemetryError.too_large)
  var large = Fields.new()
  for i in 0..32 { assert (inout large).add("k{i}", Value.text(long)) }
  let row = span.finish(false, large) else panic("finish")
  var oversized: List[FinishedSpan] = List.empty()
  for _ in 0..32 { (inout oversized).push(row) }
  rejected(traces_json("oversized", oversized), TelemetryError.too_large)
}

fn main() io {
  retries()
  lifecycle()
  background()
  job_limits()
  concurrent_budget()
  cancel_on_drop()
  circuit()
  telemetry()
  shared()
  assert heap_live_count() == 0
}
'''


def run(argv):
    p = subprocess.run(argv, capture_output=True, text=True, timeout=60)
    assert p.returncode == 0, (argv, p.returncode, p.stdout, p.stderr)
    return p


def decode(payload, name):
    resource, = json.loads(payload)["resourceSpans"]
    assert resource["resource"]["attributes"] == [
        {"key": "service.name", "value": {"stringValue": name}}
    ]
    scope, = resource["scopeSpans"]
    assert scope["scope"]["name"] == "sweat.service"
    for span in scope["spans"]:
        start, end = span["startTimeUnixNano"], span["endTimeUnixNano"]
        assert start.isdecimal() and end.isdecimal() and 0 < int(start) <= int(end)
        assert re.fullmatch("[0-9a-f]{32}", span["traceId"])
        assert re.fullmatch("[0-9a-f]{16}", span["spanId"])
        assert span["flags"] == 1
    return scope["spans"]


def check_output(stdout):
    assert "must-not-escape" not in stdout
    health, line, payload, metrics = stdout.split("\n", 3)
    assert json.loads(health) == {"live": True, "ready": False, "stopping": True, "in_flight": 0}
    assert metrics.endswith("\n\n")
    name = "sweat_request_duration_seconds"
    values = dict(line.split() for line in metrics.splitlines() if line and not line.startswith("#"))
    assert values["sweat_request_failures_total"] == "318"
    assert values[f"{name}_count"] == "8004"
    ns = 8000 * 64000 + 317 + 2 * 8388608000 + 1 + (2**64 - 1)
    assert values[f"{name}_sum"] == f"{ns // 10**9}.{ns % 10**9:09d}"
    for i in range(18):
        limit = (64000 << i) / 1e9
        count = 7684 if i == 0 else 8002 if i == 17 else 8001
        assert values[f'{name}_bucket{{le="{limit:.9f}"}}'] == str(count)
    assert values[name + '_bucket{le="+Inf"}'] == "8004"
    log = json.loads(line)
    assert log["message"] == "message\nnext" and log["level"] == "WARN"
    span, = decode(payload, "test\nservice")
    assert span["traceId"] == log["trace_id"] == "4bf92f3577b34da6a3ce929d0e0e4736"
    assert span["parentSpanId"] == "00f067aa0ba902b7"
    assert span["spanId"] == log["span_id"] != span["parentSpanId"]
    assert span["name"] == 'fetch\n"quote"' and span["kind"] == 3
    assert span["status"] == {"code": 2}
    fields = {"label": 'line\nbreak\\"☕', "ok": False, "code": -47,
              "http.Authorization": "[REDACTED]", "API-Key": "[REDACTED]", "ssn": "[REDACTED]"}
    assert log["fields"] == fields
    attrs = {item["key"]: item["value"] for item in span["attributes"]}
    for key, value in fields.items():
        if type(value) is int:
            assert attrs[key] == {"intValue": str(value)}
        elif type(value) is bool:
            assert attrs[key] == {"boolValue": value}
        else:
            assert attrs[key] == {"stringValue": value}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", default=ROOT / "build/sweat-stage2", type=Path)
    parser.add_argument("--aarch64", action="store_true")
    opts = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="sweat-service-") as tmp:
        app = Path(tmp)
        (app / "src").mkdir()
        (app / "sweat.json").write_text(json.dumps({
            "name": "service_test",
            "lints": {"unsafe": "forbid", "unused_must_use": "deny"},
            "dependencies": {"service": {"path": str(PACKAGE)}}
        }))
        (app / "src/main.swt").write_text(PROGRAM)
        exe = app / "service_test"
        build = [opts.compiler.resolve(), "build", "--no-cache", "--human", "-o", exe]
        run([*build, PACKAGE / "example", "--release"])
        demo = run([exe])
        root, child = decode(demo.stdout, "inventory")
        log = json.loads(demo.stderr)
        assert log["message"] == "success on attempt 3"
        assert log["trace_id"] == root["traceId"] == child["traceId"]
        assert "parentSpanId" not in root
        assert log["span_id"] == root["spanId"] == child["parentSpanId"]
        assert root["spanId"] != child["spanId"]
        assert int(root["startTimeUnixNano"]) <= int(child["startTimeUnixNano"])
        assert int(child["endTimeUnixNano"]) <= int(root["endTimeUnixNano"])
        for flags in (["--features", "leak-check"], ["--release", "--strip"]):
            run([*build, app, *flags])
            check_output(run([exe]).stdout)
        if opts.aarch64:
            qemu = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")
            if not qemu:
                parser.error("--aarch64 requires qemu-aarch64-static or qemu-aarch64")
            run([*build, app, "--release", "--target", "aarch64-linux"])
            check_output(run([qemu, exe]).stdout)
    print("Service retries, health, shutdown, background jobs, breakers, fault injection, logs, OTLP and metrics passed")


if __name__ == "__main__":
    main()
