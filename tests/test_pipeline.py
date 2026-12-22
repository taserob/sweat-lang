"""Bounded producer/consumer regression tests and optional throughput measurements."""

import argparse
import json
from pathlib import Path
import shutil
from statistics import median
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[1]
PROGRAM = r'''module pipeline_test.main

use std.io (println)
use std.rt (heap_live_count, heap_alloc_count, to_usize, to_u64)
use std.thread (Thread, AtomicInt)
use std.time (monotonic_ns, sleep_ns)
use pipeline (Pipeline, PipeError)

fn expect[T](result: Result[T, PipeError], wanted: PipeError) {
  match result {
    .ok(_) { panic("expected a failure") }
    .err(e) { assert e == wanted }
  }
}

fn fifo() io {
  let p: Pipeline[String] = Pipeline.new(3usize)
  expect(p.try_recv(), PipeError.would_block)
  var words: List[String] = List.empty()
  for i in 0..6 { (inout words).push("word-{i}") }
  expect(p.send_batch(words, 7usize), PipeError.invalid_range)
  expect(p.recv_batch(0usize), PipeError.invalid_range)
  let first = p.send_batch(words, 0usize) else panic("send")
  assert first == 3usize
  expect(p.try_send("full"), PipeError.would_block)
  let due = monotonic_ns() + 3000000u64
  expect(p.send_until("blocked", due), PipeError.timeout)
  assert monotonic_ns() >= due
  let items = p.recv_batch(2usize) else panic("recv")
  assert items.join(",") == "word-0,word-1"
  let n = p.send_batch_until(words, first, monotonic_ns() + 50000000u64) else panic("send")
  assert n == 2usize
  p.close()
  p.close()
  expect(p.try_send("closed"), PipeError.closed)
  let next = p.try_recv() else panic("drain")
  assert next == "word-2"
  let rest = p.recv_batch(8usize) else panic("drain")
  assert rest.join(",") == "word-3,word-4"
  expect(p.recv(), PipeError.closed)
  let s = p.stats()
  assert s.closed && !s.cancelled && s.queued == 0usize
  assert s.sent == 5u64 && s.received == 5u64 && s.discarded == 0u64
  assert s.send_timeouts == 1u64 && s.send_waits == 1u64
  assert s.waiting_senders == 0usize && s.peak == s.capacity

  let into: Pipeline[String] = Pipeline.new(3usize)
  var destination: List[String] = List.empty()
  expect(into.recv_into(inout destination), PipeError.invalid_range)
  for i in 0..4 { (inout destination).push("old-{i}") }
  let prior = destination
  let _ = into.send_batch(words, 0usize) else panic("send")
  let got = into.recv_into_until(inout destination, monotonic_ns() + 2000000u64) else panic("recv")
  assert got == 3usize
  assert destination.join(",") == "word-0,word-1,word-2,old-3"
  assert prior[0usize] == "old-0"

  let q: Pipeline[String] = Pipeline.new(2usize)
  let end = monotonic_ns() + 3000000u64
  expect(q.recv_batch_until(2usize, end), PipeError.timeout)
  assert monotonic_ns() >= end
  let timed = q.stats()
  assert timed.recv_timeouts == 1u64 && timed.recv_waits == 1u64
  assert timed.waiting_receivers == 0usize
  q.try_send("first") else panic("send")
  let _ = q.recv() else panic("recv")
  let _ = q.send_batch(words, 0usize) else panic("send")
  q.close()
  q.cancel()
  q.cancel()
  expect(q.recv(), PipeError.cancelled)
  expect(q.send("cancelled"), PipeError.cancelled)
  let c = q.stats()
  assert c.closed && c.cancelled && c.queued == 0usize
  assert c.sent == 3u64 && c.received == 1u64 && c.discarded == 2u64
}

resource struct Watch {
  on_drop: fn() -> Unit
}

impl Drop for Watch {
  fn drop(inout self) -> Unit {
    let callback = self.on_drop
    callback()
  }
}

// Dropping the last reference to a displaced value can reenter the queue.
// Check the committed snapshot here as well as the absence of a deadlock.
fn reentrant() io {
  let p: Pipeline[Box[Watch]] = Pipeline.new(2usize)
  let dropped = AtomicInt.new(0)
  var dest: List[Box[Watch]] = List.empty()
  for _ in 0..2 {
    (inout dest).push(Box.new(Watch(on_drop: fn() -> Unit {
      let s = p.stats()
      assert s.queued == 0usize && s.received == 2u64
      let _ = dropped.fetch_add(1)
    })))
  }
  expect(p.try_recv_into(inout dest), PipeError.would_block)
  assert dropped.load() == 0
  for _ in 0..2 {
    p.send(Box.new(Watch(on_drop: fn() -> Unit {}))) else panic("send")
  }
  let got = p.recv_into(inout dest) else panic("recv")
  assert got == 2usize && dropped.load() == 2
}

fn immediate_batches() io {
  let p: Pipeline[Int] = Pipeline.new(3usize)
  var values: List[Int] = List.empty()
  expect(p.try_recv_into(inout values), PipeError.invalid_range)
  expect(p.try_recv_batch(0usize), PipeError.invalid_range)
  expect(p.try_recv_batch(1usize), PipeError.would_block)
  for i in 0..5 { (inout values).push(i) }
  expect(p.try_send_batch(values, 6usize), PipeError.invalid_range)
  assert (p.try_send_batch(values, 0usize) else panic("send")) == 3usize
  expect(p.try_send_batch(values, 3usize), PipeError.would_block)
  assert (p.try_send_batch(values, 5usize) else panic("end")) == 0usize
  let first = p.try_recv_batch(2usize) else panic("recv")
  assert first.len() == 2usize && first[0usize] == 0 && first[1usize] == 1
  assert (p.try_send_batch(values, 3usize) else panic("send")) == 2usize
  p.close()
  expect(p.try_send_batch(values, 0usize), PipeError.closed)
  assert (p.try_recv_into(inout values) else panic("drain")) == 3usize
  assert values[0usize] == 2 && values[1usize] == 3 && values[2usize] == 4
  assert values[3usize] == 3 && values[4usize] == 4
  expect(p.try_recv_batch(1usize), PipeError.closed)
  p.cancel()
  expect(p.try_recv_into(inout values), PipeError.cancelled)
  expect(p.try_send_batch(values, 0usize), PipeError.cancelled)
  let s = p.stats()
  assert s.send_waits + s.recv_waits + s.send_timeouts + s.recv_timeouts == 0u64
  assert s.sent == 5u64 && s.received == 5u64
}

fn reuse() io {
  let p: Pipeline[Int] = Pipeline.new(128usize)
  var source: List[Int] = List.empty()
  var destination: List[Int] = List.empty()
  for i in 0..128 {
    (inout source).push(i)
    (inout destination).push(0)
  }
  let initial = heap_alloc_count()
  for _ in 0..1000 {
    let sent = p.send_batch(source, 0usize) else panic("send")
    let got = p.recv_into(inout destination) else panic("recv")
    assert sent == 128usize && got == sent
  }
  assert heap_alloc_count() == initial
  assert destination[127usize] == 127

  // A fresh batch reserves just the available prefix, regardless of the limit.
  let _ = p.send_batch(source, 0usize) else panic("send")
  let before = heap_alloc_count()
  let batch = p.recv_batch(0xffffffffffffffffusize) else panic("recv")
  assert heap_alloc_count() - before <= 1u64
  assert batch.len() == 128usize && batch[127usize] == 127
}

// Release several sleepers before a close or a cancellation can wake them.
// Exercise both a multi-slot transition and consecutive single-slot commits.
fn wake_group(sending: Bool) io {
  let p: Pipeline[Int] = Pipeline.new(6usize)
  let values = List.filled(6usize, 7)
  if sending { let _ = p.send_batch(values, 0usize) else panic("fill") }
  let deadline = monotonic_ns() + 10000000000u64
  var group: List[Thread] = List.empty()
  for _ in 0..6 {
    let job = Thread.start_io(fn() -> Int {
      if sending { p.send_until(9, deadline) else panic("send") }
      else { assert (p.recv_until(deadline) else panic("recv")) == 7 }
      1
    })
    (inout group).push(job)
  }
  loop {
    let s = p.stats()
    if s.waiting_senders + s.waiting_receivers == 6usize { break }
    assert monotonic_ns() < deadline
    sleep_ns(100000u64)
  }
  if sending {
    let prefix = p.recv_batch(3usize) else panic("prefix")
    assert prefix.len() == 3usize
    for _ in 0..3 { assert (p.recv() else panic("single")) == 7 }
  } else {
    assert (p.send_batch(values, 3usize) else panic("prefix")) == 3usize
    for _ in 0..3 { p.send(7) else panic("single") }
  }
  for i in 0usize..group.len() { assert group[i].join() == 1 }
  assert monotonic_ns() < deadline
  let s = p.stats()
  assert s.waiting_senders + s.waiting_receivers == 0usize
  assert s.send_waits + s.recv_waits == 6u64
  assert s.send_timeouts + s.recv_timeouts == 0u64
  assert s.received == 6u64 && s.sent == s.received + to_u64(s.queued)
}

fn blocked(sending: Bool, cancel: Bool) io {
  let p: Pipeline[Int] = Pipeline.new(1usize)
  if sending { p.send(42) else panic("fill") }
  let error = if cancel { PipeError.cancelled } else { PipeError.closed }
  let deadline = monotonic_ns() + 10000000000u64
  var group: List[Thread] = List.empty()
  for i in 0..8 {
    let job = Thread.start_io(fn() -> Int {
      if sending {
        if i % 2 == 0 { expect(p.send(i), error) }
        else { expect(p.send_until(i, deadline), error) }
      } else {
        if i % 2 == 0 { expect(p.recv(), error) }
        else { expect(p.recv_until(deadline), error) }
      }
      1
    })
    (inout group).push(job)
  }
  loop {
    let s = p.stats()
    if s.waiting_senders + s.waiting_receivers == group.len() { break }
    assert monotonic_ns() < deadline
    sleep_ns(100000u64)
  }
  if cancel { p.cancel() } else { p.close() }
  for i in 0usize..group.len() { assert group[i].join() == 1 }
  if sending && !cancel {
    let value = p.recv() else panic("missing item")
    assert value == 42
  }
  let s = p.stats()
  assert s.queued == 0usize && s.waiting_senders + s.waiting_receivers == 0usize
  assert s.send_waits + s.recv_waits == to_u64(group.len())
  assert s.send_timeouts + s.recv_timeouts == 0u64
  assert s.sent == s.received + s.discarded
}

fn stress(capacity: USize, each: Int) io {
  let p: Pipeline[Int] = Pipeline.new(capacity)
  var seen: List[AtomicInt] = List.empty()
  for _ in 0..each * 4 { (inout seen).push(AtomicInt.new(0)) }
  var readers: List[Thread] = List.empty()
  var writers: List[Thread] = List.empty()
  let end = monotonic_ns() + 10000000000u64
  for i in 0..4 {
    let reader = Thread.start_io(fn() -> Int {
      var n = 0
      loop {
        if i % 2 == 0 {
          match p.recv_batch_until(17usize, end) {
            .err(e) {
              assert e == PipeError.closed
              break
            }
            .ok(batch) {
              for id in batch {
                assert seen[to_usize(id)].fetch_add(1) == 0
                n += 1
              }
            }
          }
        } else {
          match p.recv() {
            .err(e) {
              assert e == PipeError.closed
              break
            }
            .ok(id) {
              assert seen[to_usize(id)].fetch_add(1) == 0
              n += 1
            }
          }
        }
      }
      n
    })
    (inout readers).push(reader)
    let writer = Thread.start_io(fn() -> Int {
      if i % 2 == 0 {
        var ids: List[Int] = List.empty()
        for k in 0..each { (inout ids).push(i * each + k) }
        var offset = 0usize
        while offset < ids.len() {
          let wrote = p.send_batch_until(ids, offset, end) else panic("send_batch")
          assert wrote > 0usize
          offset += wrote
        }
      } else {
        for k in 0..each { p.send(i * each + k) else panic("send") }
      }
      each
    })
    (inout writers).push(writer)
  }
  for i in 0usize..writers.len() { assert writers[i].join() == each }
  p.close()
  var total = 0
  for i in 0usize..readers.len() { total += readers[i].join() }
  assert total == each * 4
  for v in seen { assert v.load() == 1 }
  let s = p.stats()
  assert s.sent == to_u64(total) && s.received == s.sent
  assert s.queued == 0usize && s.peak <= capacity && s.peak > 0usize
  assert s.discarded == 0u64 && s.send_timeouts + s.recv_timeouts == 0u64
  assert s.waiting_senders + s.waiting_receivers == 0usize
}

// Cancel while producers and consumers are active and the circular queue
// may have wrapped. Every successful send is either received or discarded.
fn cancel_active() io {
  let p: Pipeline[String] = Pipeline.new(17usize)
  var writers: List[Thread] = List.empty()
  var readers: List[Thread] = List.empty()
  for k in 0..4 {
    let producer = Thread.start_io(fn() -> Int {
      var sent = 0
      loop {
        match p.send("value-{k}-{sent}") {
          .ok(_) { sent += 1 }
          .err(e) {
            assert e == PipeError.cancelled
            break
          }
        }
      }
      sent
    })
    (inout writers).push(producer)
    let consumer = Thread.start_io(fn() -> Int {
      var got = 0
      loop {
        match p.recv() {
          .ok(s) {
            assert s.starts_with("value-")
            got += 1
            if got == 500 { p.cancel() }
          }
          .err(e) {
            assert e == PipeError.cancelled
            break
          }
        }
      }
      got
    })
    (inout readers).push(consumer)
  }
  var sent = 0
  var received = 0
  for i in 0usize..writers.len() { sent += writers[i].join() }
  for i in 0usize..readers.len() { received += readers[i].join() }
  let s = p.stats()
  assert s.cancelled && s.closed && s.queued == 0usize && received >= 500
  assert s.sent == to_u64(sent) && s.received == to_u64(received)
  assert s.sent == s.received + s.discarded && s.discarded <= 17u64
  assert s.waiting_senders + s.waiting_receivers == 0usize
}

fn main() io {
  fifo()
  reentrant()
  immediate_batches()
  reuse()
  wake_group(false)
  wake_group(true)
  blocked(true, false)
  blocked(false, false)
  blocked(true, true)
  blocked(false, true)
  stress(1usize, 300)
  stress(37usize, 4000)
  cancel_active()
  assert heap_live_count() == 0
  println("pipeline ok")
}
'''


BENCH = r'''module pipeline_test.main

use std.env (args)
use std.io (println)
use std.rt (heap_live_count, heap_alloc_count)
use std.time (monotonic_ns)
use std.thread (Thread, SyncChannel)
use pipeline (Pipeline)

fn stream(mode: String) io {
  let capacity = 256usize
  let count = 200000
  var data: List[Int] = List.empty()
  for i in 0..count { (inout data).push(i) }
  let p: Pipeline[Int] = Pipeline.new(capacity)
  let channel: SyncChannel[Int] = SyncChannel.new(capacity)
  let initial = heap_alloc_count()
  let start = monotonic_ns()
  let reader = Thread.start_io(fn() -> Int {
    var n = 0
    if mode == "channel" {
      loop {
        let v = channel.recv() else { break }
        assert v == n
        n += 1
      }
    } else if mode == "single" {
      loop {
        let v = p.recv() else { break }
        assert v == n
        n += 1
      }
    } else if mode == "into" {
      var values: List[Int] = List.empty()
      for _ in 0usize..capacity { (inout values).push(0) }
      loop {
        let got = p.recv_into(inout values) else { break }
        for i in 0usize..got {
          assert values[i] == n
          n += 1
        }
      }
    } else {
      loop {
        let batch = p.recv_batch(capacity) else { break }
        for v in batch {
          assert v == n
          n += 1
        }
      }
    }
    n
  })
  if mode == "channel" {
    for i in 0usize..data.len() { assert channel.send(data[i]) }
    channel.close()
  } else if mode == "single" {
    for i in 0usize..data.len() { p.send(data[i]) else panic("send") }
    p.close()
  } else {
    var offset = 0usize
    while offset < data.len() {
      let moved = p.send_batch(data, offset) else panic("send_batch")
      offset += moved
    }
    p.close()
  }
  assert reader.join() == count
  let elapsed = monotonic_ns() - start
  let allocations = heap_alloc_count() - initial
  println("{elapsed} {allocations}")
}

fn main() io {
  stream(args()[1usize])
  assert heap_live_count() == 0
}
'''


def run(argv, timeout=30):
    p = subprocess.run(argv, text=True, capture_output=True, timeout=timeout)
    assert p.returncode == 0, (argv, p.returncode, p.stdout, p.stderr)
    return p.stdout


def benchmark(exe):
    modes = ["channel", "single", "batch", "into"]
    samples = {m: [] for m in modes}
    for i in range(8):
        offset = i % len(modes)
        for mode in modes[offset:] + modes[:offset]:
            ns, allocations = map(int, run([exe, mode]).split())
            if i:
                samples[mode].append((ns / 1e6, allocations))
    print("200,000 checked FIFO transfers, capacity 256, medians of seven runs")
    for mode, rows in samples.items():
        times, allocations = zip(*rows)
        print(f"{mode:8} {median(times):8.2f} ms  {median(allocations):6d} allocations")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", default=ROOT / "build/sweat-stage2", type=Path)
    parser.add_argument("--aarch64", action="store_true", help="also run under QEMU")
    parser.add_argument("--repeat", type=int, default=3)
    parser.add_argument("--benchmark", action="store_true", help="time checked FIFO transfers")
    opts = parser.parse_args()
    if opts.repeat < 1:
        parser.error("--repeat must be positive")
    with tempfile.TemporaryDirectory(prefix="sweat-pipeline-") as tmp:
        app = Path(tmp)
        (app / "src").mkdir()
        (app / "sweat.json").write_text(json.dumps({
            "name": "pipeline_test",
            "lints": {"unsafe": "forbid", "unused_must_use": "deny"},
            "dependencies": {"pipeline": {"path": str(ROOT / "packages/pipeline")}}
        }))
        source = app / "src/main.swt"
        source.write_text(PROGRAM)
        exe = app / "pipeline_test"
        build = [opts.compiler.resolve(), "build", app, "--no-cache", "--human", "-o", exe]
        run([*build, "--features", "leak-check"])
        assert run([exe]).strip() == "pipeline ok"
        run([*build, "--release", "--strip"])
        for _ in range(opts.repeat):
            assert run([exe]).strip() == "pipeline ok"
        if opts.aarch64:
            qemu = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")
            if not qemu:
                parser.error("--aarch64 requires qemu-aarch64-static or qemu-aarch64")
            run([*build, "--release", "--target", "aarch64-linux"])
            assert run([qemu, exe], timeout=60).strip() == "pipeline ok"
        print("Pipeline FIFO, deadlines, close, cancellation, waiter wakeups and MPMC passed")
        if opts.benchmark:
            source.write_text(BENCH)
            run([*build, "--release", "--strip"])
            benchmark(exe)


if __name__ == "__main__":
    main()
