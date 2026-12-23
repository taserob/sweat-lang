"""Check x86-64 Linux race probes, synchronization and diagnostic attribution."""

import argparse
import json
from pathlib import Path
import platform
import re
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[1]

PROGRAM = r'''module main

use std.thread (Thread, AtomicInt, SyncMutex, SyncChannel)
use std.rt (heap_alloc, heap_free, load_u8, load_u32, load_u64, store_u8, store_u64, copy_bytes, volatile_write_u16)

var shared: Int = 0

struct Counters {
  left: Int
  right: Int
}

test "racy global" {
  let t = Thread.start(fn() -> Int { shared })
  shared += 1
  let _ = t.join()
}

test "racy field" {
  let b = Box.new(Counters(left: 0, right: 1))
  let t = Thread.start(fn() -> Int { b.right })
  b.set(Counters(left: 1, right: 2))
  let _ = t.join()
}

test "safe mutex handoff" {
  let m = SyncMutex.new(0)
  let t = Thread.start(fn() -> Int {
    for _ in 0..100 {
      m.lock()
      m.set(m.get() + 2)
      m.unlock()
    }
    1
  })
  for _ in 0..100 {
    while !m.try_lock() {}
    m.set(m.get() + 1)
    m.unlock()
  }
  assert t.join() == 1
  assert m.get() == 300
}

test "racy box" {
  let b = Box.new(0)
  let t = Thread.start(fn() -> Int {
    b.set(2) // first box write
    1
  })
  b.set(1) // second box write
  assert t.join() == 1
}

test "racy box before handoff" {
  let b = Box.new(0)
  let done = AtomicInt.new(0)
  let t = Thread.start(fn() -> Int {
    b.set(2)
    while done.load() != 1 { done.futex_wait(0) }
    1
  })
  b.set(1)
  done.store(1)
  done.futex_wake(1)
  assert t.join() == 1
}

test "safe nested spawn and join" {
  let b = Box.new(0)
  b.set(1)
  let outer = Thread.start(fn() -> Int {
    assert b.get() == 1
    let inner = Thread.start(fn() -> Int {
      b.set(4)
      1
    })
    assert inner.join() == 1
    b.get()
  })
  assert outer.join() == 4
  assert b.get() == 4
}

test "safe disjoint bytes" {
  let p = unsafe { heap_alloc(8usize) }
  unsafe { store_u64(p, 0usize, 1u64) }
  let t = Thread.start(fn() -> Int {
    let n = unsafe { load_u32(p, 0usize) }
    assert n == 1u32
    1
  })
  unsafe { store_u8(p, 4usize, 42u8) }
  assert t.join() == 1
  unsafe { heap_free(p) }
}

test "racy overlapping bytes" {
  let p = unsafe { heap_alloc(8usize) }
  unsafe { store_u64(p, 0usize, 1u64) }
  let t = Thread.start(fn() -> Int {
    let _ = unsafe { load_u64(p, 0usize) } // overlapping read
    1
  })
  unsafe { store_u8(p, 7usize, 42u8) } // overlapping write
  assert t.join() == 1
  unsafe { heap_free(p) }
}

test "racy volatile copy" {
  let p = unsafe { heap_alloc(8usize) }
  let q = unsafe { heap_alloc(8usize) }
  unsafe { store_u64(p, 0usize, 1u64) }
  let t = Thread.start(fn() -> Int {
    unsafe { copy_bytes(q, p, 8usize) }
    1
  })
  unsafe { volatile_write_u16(p, 7u16) }
  assert t.join() == 1
  unsafe {
    heap_free(p)
    heap_free(q)
  }
}

test "racy unguarded mutex value" {
  let m = SyncMutex.new(0)
  let t = Thread.start(fn() -> Int { m.get() })
  m.set(1)
  let _ = t.join()
}

test "safe publication" {
  let b = Box.new(0)
  let ready = AtomicInt.new(0)
  let t = Thread.start(fn() -> Int {
    b.set(42)
    ready.store(1)
    ready.futex_wake(1)
    1
  })
  /* Keep waiting loads bounded when the publisher is preempted. */
  while ready.load() != 1 { ready.futex_wait(0) }
  assert b.get() == 42
  assert ready.compare_exchange(1, 2)
  assert !ready.compare_exchange(1, 3)
  assert ready.fetch_add(10) == 2
  assert t.join() == 1
  assert ready.load() == 12
}

test "safe channel delivery" {
  let b = Box.new(0)
  let q: SyncChannel[Int] = SyncChannel.new(2usize)
  let t = Thread.start(fn() -> Int {
    assert q.send(1)
    b.set(2)
    assert q.try_send(2)
    1
  })
  assert q.recv().unwrap_or(0) == 1
  assert q.recv().unwrap_or(0) == 2
  assert b.get() == 2
  assert t.join() == 1
}

test "racy channel independent slots" {
  let b = Box.new(0)
  let q: SyncChannel[Int] = SyncChannel.new(2usize)
  let t = Thread.start(fn() -> Int {
    assert q.send(1)
    b.set(2)
    assert q.send(2)
    1
  })
  assert q.recv().unwrap_or(0) == 1
  let _ = b.get()
  assert t.join() == 1
}

test "safe channel close" {
  let b = Box.new(0)
  let q: SyncChannel[Int] = SyncChannel.new(1usize)
  let t = Thread.start(fn() -> Int {
    b.set(2)
    q.close()
    1
  })
  assert q.recv().is_none()
  assert b.get() == 2
  assert t.join() == 1
}

test "racy sibling threads" {
  let b = Box.new(0)
  let first = Thread.start(fn() -> Int {
    b.set(1)
    1
  })
  let second = Thread.start(fn() -> Int { b.get() })
  assert first.join() == 1
  let _ = second.join()
}
'''

OVERFLOW = r'''module main
use std.thread (AtomicInt)
test "overflow" {
  let v = AtomicInt.new(0)
  for _ in 0..525000 { let _ = v.fetch_add(1) }
}
'''


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, default=ROOT / "build/sweat-stage2")
    compiler = parser.parse_args().compiler.resolve()
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / 'race.swt'
        path.write_text(PROGRAM)

        def run(*flags, cmd="test"):
            return subprocess.run([compiler, cmd, path, *flags], timeout=30,
                                  text=True, capture_output=True)

        if platform.machine() != 'x86_64':
            assert run('--race').returncode != 0
            print('Unsupported host rejected')
            return

        safe = re.findall(r'test "(safe [^"]+)"', PROGRAM)
        racy = re.findall(r'test "(racy [^"]+)"', PROGRAM)
        normal = run('--json')
        assert normal.returncode == 0 and json.loads(normal.stdout)['ok'], normal
        for _ in range(5):
            detected = run('--race', '--json')
            assert detected.returncode == 1, detected
            result = json.loads(detected.stdout)
            assert not result['ok'] and result['failed'] == len(racy), detected
            assert result['passed'] == len(safe), detected
            outcomes = {t['name']: t['status'] for t in result['tests']}
            assert all(outcomes[name] == 'pass' for name in safe), detected
            assert all(outcomes[name] == 'fail' for name in racy), detected
            for item in result["tests"]:
                if item["name"] in safe:
                    assert "race" not in item, item
                    continue
                report = item["race"]
                assert report["prior"]["thread"] != report["current"]["thread"], report
                for key in ("prior", "current"):
                    access = report[key]
                    assert access["bytes"] > 0 and access["access"] in ("read", "write")
                    assert access["file"] == str(path) and access["column"] > 0
                    assert 0 < access["line"] <= len(PROGRAM.splitlines())
                if item["name"] == "racy overlapping bytes":
                    assert {report["prior"]["bytes"], report["current"]["bytes"]} == {1, 8}
            assert detected.stderr.count('data race detected') == len(racy), detected
            for i, line in enumerate(PROGRAM.splitlines(), 1):
                if ' // ' in line:
                    op = 'read' if 'read' in line else 'write'
                    assert re.search(rf'{op} by thread \d+ at {re.escape(str(path))}:{i}:\d+',
                                     detected.stderr), detected.stderr
        filtered = run('--race', '--filter', 'safe', '--human')
        assert filtered.returncode == 0 and 'race detected' not in filtered.stderr, filtered
        assert filtered.stderr.count('[PASS]') == len(safe), filtered
        failure = run('--race', '--filter', 'racy box', '--human')
        assert failure.returncode == 1 and '[FAIL] racy box' in failure.stderr, failure
        for flag in ('--coverage', '--fuzz', '--affected', '--workspace', '--sanitize'):
            assert run('--race', flag).returncode != 0, flag
        assert run('--race', cmd='check').returncode != 0
        path.write_text(OVERFLOW)
        full = run('--race', '--human')
        assert full.returncode != 0 and 'event buffer full' in full.stderr, full
        assert '[FAIL] overflow' in full.stderr, full
        summary = json.loads(run('--race', '--json').stdout)
        assert not summary['ok'] and summary['tests'][0]['race']['incomplete']
        print(f'Race detection passed {len(safe)} safe and {len(racy)} racy cases, filter and overflow')


if __name__ == '__main__':
    main()
