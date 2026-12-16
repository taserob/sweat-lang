"""Regress bounded same-pool joins, saturation, ownership and shutdown."""

import argparse
from pathlib import Path
import shutil
from statistics import median
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[1]
SOURCE = r'''module test_children

use std.io (println)
use std.rt (to_int, heap_live_count)
use std.thread (Thread, AtomicInt, SyncChannel, TaskPool, TaskHandle, ChildHandle, current_thread_id, MAX_CHILD_DEPTH)
use std.time (sleep_ns)

fn passive(ref handle: ChildHandle) -> Int { handle.wait() }
fn ordinary(ref handle: TaskHandle) -> Int { handle.join() }

fn descend(ref pool: TaskPool, ref earlier: ChildHandle, n: Int) io -> Int {
  let task = pool.spawn_child(fn() -> Int { descend(pool, earlier, n + 1) }) else {
    // A transferred handle cannot bypass the stack guard.
    assert n == MAX_CHILD_DEPTH
    assert earlier.join_checked().is_none()
    return n
  }
  task.join()
}

fn targeted() io {
  let pool = TaskPool.new(1usize)
  let ran = AtomicInt.new(0)
  let gate: SyncChannel[Int] = SyncChannel.new(1usize)
  let parent = pool.spawn_task(fn() -> Int {
    // Running the queue head here would deadlock on the parent.
    pool.submit(fn() -> Int {
      assert gate.recv().unwrap_or(0) == 1
      ran.fetch_add(1)
    })
    let first = pool.spawn_child(fn() -> Int {
      let _ = ran.fetch_add(1)
      9
    }) else panic("first")
    assert descend(pool, first, 0) == MAX_CHILD_DEPTH
    assert first.try_join().is_none()
    assert first.join_checked().unwrap_or(0) == 9
    assert first.join() == 0
    assert first.try_join().is_none()
    assert ran.load() == 1
    assert gate.send(1)
    42
  })
  assert ordinary(parent) == 42
  pool.wait_idle()
  assert ran.load() == 2
  assert pool.stats().submitted == MAX_CHILD_DEPTH + 3
  assert pool.stats().completed == pool.stats().submitted
  pool.shutdown()
  assert pool.spawn_child(fn() -> Int { 3 }).is_none()
}

fn external() io {
  let pool = TaskPool.new(1usize)
  let entered: SyncChannel[Int] = SyncChannel.new(1usize)
  let release: SyncChannel[Int] = SyncChannel.new(1usize)
  let worker_id = AtomicInt.new(0)
  pool.submit(fn() -> Int {
    worker_id.store(to_int(current_thread_id()))
    assert entered.send(1)
    release.recv().unwrap_or(-1)
  })
  assert entered.recv().unwrap_or(0) == 1
  let child = pool.spawn_child(fn() -> Int {
    assert to_int(current_thread_id()) == worker_id.load()
    123
  }) else panic("external")
  assert child.try_join().is_none()
  let external_join = Thread.start_io(fn() -> Int {
    assert entered.send(1)
    child.join()
  })
  assert entered.recv().unwrap_or(0) == 1
  sleep_ns(1000000u64)
  assert release.send(1)
  assert external_join.join() == 123
  assert passive(child) == 0
  let later = pool.spawn_child(fn() -> Int { 17 }) else panic("later")
  pool.shutdown()
  assert later.try_join().unwrap_or(0) == 17
  assert later.join_checked().is_none()
}

fn simultaneous() io {
  let pool = TaskPool.new(4usize)
  let all: SyncChannel[Int] = SyncChannel.new(4usize)
  let go: SyncChannel[Int] = SyncChannel.new(4usize)
  let join_now: SyncChannel[Int] = SyncChannel.new(4usize)
  let count = AtomicInt.new(0)
  var parents: List[TaskHandle] = List.empty()
  for i in 0..4 {
    let task = pool.spawn_task(fn() -> Int {
      assert all.send(1)
      assert go.recv().unwrap_or(0) == 1
      let sub = pool.spawn_child(fn() -> Int {
        let _ = count.fetch_add(1)
        i + 20
      }) else panic("missing child")
      assert all.send(2)
      assert join_now.recv().unwrap_or(0) == 2
      sub.join()
    })
    (inout parents).push(task)
  }
  // Every worker is occupied before any parent tries to join.
  for _ in 0..4 { assert all.recv().unwrap_or(0) == 1 }
  for _ in 0..4 { assert go.send(1) }
  for _ in 0..4 { assert all.recv().unwrap_or(0) == 2 }
  for _ in 0..4 { assert join_now.send(2) }
  for i in 0usize..4usize { assert parents[i].join() == to_int(i) + 20 }
  pool.shutdown()
  assert count.load() == 4
  assert pool.stats().submitted == 8 && pool.stats().completed == 8
}

fn saturation() io {
  let pool = TaskPool.new(1usize)
  let done = AtomicInt.new(0)
  let parent = pool.spawn_task(fn() -> Int {
    for _ in 0..5120 {
      assert pool.try_submit(fn() -> Int { done.fetch_add(1) })
    }
    assert !pool.try_submit(fn() -> Int { 0 })
    let child = pool.spawn_child(fn() -> Int {
      let grandchild = pool.spawn_child(fn() -> Int { 123 }) else panic("rejected")
      grandchild.join()
    }) else panic("saturated")
    assert child.try_join().unwrap_or(0) == 123
    done.load()
  })
  assert parent.join() == 0
  pool.shutdown()
  assert done.load() == 5120
  assert pool.stats().submitted == 5123 && pool.stats().completed == 5123
}

fn compete() io {
  let pool = TaskPool.new(4usize)
  let ran = AtomicInt.new(0)
  let task = pool.spawn_task(fn() -> Int {
    var sum = 0
    for i in 0..1000 {
      let label = "child-{i}"
      let h = pool.spawn_child(fn() -> Int {
        assert label == "child-{i}"
        let _ = ran.fetch_add(1)
        i
      }) else panic("child")
      sum += h.join()
    }
    sum
  })
  assert task.join() == 499500
  pool.wait_idle()
  assert ran.load() == 1000
  assert pool.stats().submitted == 1001 && pool.stats().completed == 1001
  pool.shutdown()
}

fn shutdown() io {
  let pool = TaskPool.new(2usize)
  let entered: SyncChannel[Int] = SyncChannel.new(1usize)
  let gate: SyncChannel[Int] = SyncChannel.new(1usize)
  let parent = pool.spawn_task(fn() -> Int {
    let sub = pool.spawn_child(fn() -> Int {
      assert entered.send(1)
      assert gate.recv().unwrap_or(0) == 1
      let nested = pool.spawn_child(fn() -> Int { 21 }) else panic("closed too early")
      nested.join() * 2
    }) else panic("child")
    sub.join()
  })
  assert entered.recv().unwrap_or(0) == 1
  let closer = Thread.start_io(fn() -> Int {
    pool.shutdown()
    pool.stats().completed
  })
  // Keep one worker available to consume queued writes before closure.
  while pool.try_submit(fn() -> Int { 0 }) {}
  assert gate.send(1)
  pool.shutdown()
  assert parent.join() == 42
  assert closer.join() == pool.stats().submitted
  assert pool.stats().submitted == pool.stats().completed
}

fn main() io {
  targeted()
  external()
  simultaneous()
  saturation()
  compete()
  shutdown()
  assert heap_live_count() == 0
  println("nested ok")
}
'''

BENCH = r'''module bench_children
use std.io (println)
use std.thread (TaskPool)
use std.time (monotonic_ns)
use std.rt (heap_live_count)

fn run() io {
  let pool = TaskPool.new(1usize)
  for _ in 0..11 {
    let before = monotonic_ns()
    let parent = pool.spawn_task(fn() -> Int {
      var sum = 0
      for i in 0..1024 {
        let child = pool.spawn_child(fn() -> Int { i }) else panic("admission")
        sum += child.join()
      }
      sum
    })
    assert parent.join() == 523776
    pool.wait_idle()
    let elapsed = monotonic_ns() - before
    println("{elapsed}")
  }
  pool.shutdown()
  assert pool.stats().submitted == 11275 && pool.stats().completed == 11275
}

fn main() io {
  run()
  assert heap_live_count() == 0
}
'''


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler', type=Path, default=ROOT / 'build/sweat-stage2')
    parser.add_argument('--repeat', type=int, default=10)
    parser.add_argument('--benchmark', action='store_true')
    parser.add_argument('--aarch64', action='store_true')
    parser.add_argument('--instrumented', action='store_true',
                        help='run each scenario under --race and --sanitize on x86-64 Linux')
    args = parser.parse_args()
    if args.repeat < 1:
        parser.error('--repeat must be positive')
    compiler = args.compiler.resolve()
    with tempfile.TemporaryDirectory(prefix='sweat-children-') as name:
        path = Path(name)
        source = path / 'main.swt'
        exe = path / 'check'

        def build(program, *flags):
            source.write_text(program)
            subprocess.run([compiler, 'build', source, '--no-cache', '--human', *flags,
                            '-o', exe], check=True, timeout=60)

        def check(*prefix):
            observed = subprocess.check_output([*prefix, exe], text=True, timeout=45 if prefix else 10)
            assert observed == 'nested ok\n', observed

        source.write_text('module invalid\nuse std.thread (ChildHandle)\n'
                          'fn pure(ref h: ChildHandle) -> Int { h.join() }\n')
        result = subprocess.run([compiler, 'check', source, '--human'], text=True,
                                capture_output=True, timeout=30)
        assert result.returncode != 0 and 'E0801' in result.stderr, result
        build(SOURCE, '--no-opt', '--features', 'leak-check')
        check()
        build(SOURCE, '--release')
        for _ in range(args.repeat):
            check()
        if args.instrumented:
            scenarios = ('targeted', 'external', 'simultaneous', 'saturation', 'compete', 'shutdown')
            tests = ''.join(f'test "{case}" {{ {case}() }}\n' for case in scenarios)
            suite = path / 'nested_test.swt'
            suite.write_text(SOURCE.split('fn main() io {')[0] + tests)
            for mode in ('--race', '--sanitize'):
                subprocess.run([compiler, 'test', suite, mode, '--human'], check=True, timeout=60)
        if args.aarch64:
            qemu = shutil.which('qemu-aarch64-static') or shutil.which('qemu-aarch64')
            if not qemu:
                parser.error('--aarch64 requires qemu-aarch64')
            build(SOURCE, '--release', '--target', 'aarch64-linux')
            check(qemu)
        print('Nested joins passed targeted claims, depth, saturation, shutdown and leak checks')
        if args.benchmark:
            build(BENCH, '--release')
            samples = [int(line) for line in subprocess.check_output(
                [exe], timeout=15, text=True).splitlines()]
            assert len(samples) == 11 and min(samples) > 0
            print(f'1,024 single-worker spawn_child + join + drain, median {median(samples[2:]) / 1e6:.3f} ms')


if __name__ == '__main__':
    main()
