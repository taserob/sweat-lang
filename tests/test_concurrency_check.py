"""Exercise instrumented native threads and compare schedule search with a DAG oracle."""

import argparse
import json
import platform
from pathlib import Path
import random
import shutil
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[1]
PACKAGE = ROOT / "packages/concurrency-check"
PROGRAM = r'''module transfers.main

use concurrency_check (CheckError, Detector, Monitor, Event, Kind, Outcome, event, explore, replay, seeded)
use std.thread (Thread)
use std.io (println)
use std.rt (heap_live_count, heap_alloc_count)

fn expect[T](result: Result[T, CheckError], wanted: CheckError) {
  match result {
    .ok(_) { panic("expected failure") }
    .err(e) { assert e == wanted }
  }
}

fn ok(result: Result[Outcome, CheckError]) {
  let value = result else panic("invalid event")
  match value {
    .accepted {}
    _ { panic("unexpected diagnostic") }
  }
}

fn trace() {
  let a = event(Kind.acquire, 0usize, 1usize)
  let b = event(Kind.acquire, 1usize, 2usize)
  let u = event(Kind.release, 0usize, 3usize)
  let v = event(Kind.release, 1usize, 4usize)
  let w = event(Kind.write, 0usize, 5usize)
  let r = event(Kind.read, 0usize, 6usize)
  let end = event(Kind.finish, 0usize, 7usize)
  var d = Detector.new(4usize, 2usize, 2usize) else panic("detector")
  let before = heap_alloc_count()
  for _ in 0..1000 {
    ok((inout d).observe(0usize, a))
    ok((inout d).observe(0usize, w))
    ok((inout d).observe(0usize, u))
    ok((inout d).observe(1usize, a))
    ok((inout d).observe(1usize, b))
    ok((inout d).observe(1usize, u))
    ok((inout d).observe(1usize, v))
    ok((inout d).observe(2usize, b))
    ok((inout d).observe(2usize, r))
    ok((inout d).observe(2usize, v))
    ok((inout d).observe(0usize, b))
    ok((inout d).observe(0usize, v))
  }
  assert heap_alloc_count() == before
  ok((inout d).observe(2usize, end))
  ok((inout d).observe(3usize, event(Kind.join, 2usize, 8usize)))
  ok((inout d).observe(3usize, r))
  expect((inout d).observe(2usize, r), CheckError.finished_task)
  expect((inout d).observe(3usize, v), CheckError.not_owner)
  expect((inout d).observe(4usize, w), CheckError.bad_task)
  expect((inout d).observe(3usize, event(Kind.join, 4usize, 0usize)), CheckError.bad_task)
  expect((inout d).observe(3usize, event(Kind.release, 2usize, 0usize)), CheckError.bad_lock)
  expect((inout d).observe(3usize, event(Kind.read, 2usize, 0usize)), CheckError.bad_cell)
  expect(Detector.new(0usize, 0usize, 0usize), CheckError.capacity)
  expect(Detector.new(128usize, 65536usize, 1usize), CheckError.capacity)
  expect(Detector.new(1usize, 0usize, 0xffffffffffffffffusize), CheckError.capacity)
  // Races persist across subsequent observations. A reader ordered by
  // join cannot hide an earlier reader on another task.
  var readers = Detector.new(3usize, 0usize, 1usize) else panic("readers")
  ok((inout readers).observe(0usize, r))
  ok((inout readers).observe(1usize, r))
  ok((inout readers).observe(1usize, end))
  ok((inout readers).observe(2usize, event(Kind.join, 1usize, 0usize)))
  let result = (inout readers).observe(2usize, w) else panic("write")
  match result {
    .race(c) {
      assert c.prior_task == 0usize && c.task == 2usize
      assert c.prior.site == 6usize && c.current.site == 5usize
      assert c.prior.kind == Kind.read && c.current.kind == Kind.write
    }
    _ { panic("missing reader") }
  }
}

fn waits() {
  let m = Monitor.new(4usize, 1usize, 1usize) else panic("monitor")
  let a = event(Kind.acquire, 0usize, 1usize)
  let u = event(Kind.release, 0usize, 2usize)
  let j = event(Kind.join, 1usize, 3usize)
  ok(m.observe(0usize, a))
  expect(m.observe(0usize, event(Kind.finish, 0usize, 0usize)), CheckError.held_lock)
  let self_wait = m.observe(0usize, a) else panic("wait")
  match self_wait {
    .cycle(owner) { assert owner == 0usize }
    _ { panic("self cycle") }
  }
  m.cancel_wait(0usize) else panic("cancel")
  let pending = m.observe(0usize, j) else panic("join")
  match pending {
    .blocked(owner) { assert owner == 1usize }
    _ { panic("join should block") }
  }
  expect(m.observe(0usize, u), CheckError.blocked_task)
  let closed = m.observe(1usize, a) else panic("wait")
  match closed {
    .cycle(owner) { assert owner == 0usize }
    _ { panic("mixed cycle") }
  }
  let _ = m.observe(2usize, j) else panic("chain")
  assert m.waits().len() == 3usize
  m.cancel_wait(0usize) else panic("cancel")
  ok(m.observe(0usize, u))
  assert m.waits().len() == 1usize
  ok(m.observe(3usize, a))
  let changed = m.waits()
  assert changed.len() == 2usize && changed[0usize].owner == 3usize
  ok(m.observe(3usize, u))
  ok(m.observe(1usize, a))
  expect(m.cancel_wait(4usize), CheckError.bad_task)
}

fn threads() io {
  let m = Monitor.new(4usize, 0usize, 1usize) else panic("monitor")
  let n = heap_alloc_count()
  for i in 0usize..1000usize {
    ok(m.observe(0usize, event(Kind.read, 0usize, i)))
  }
  assert heap_alloc_count() == n
  var handles: List[Thread] = List.empty()
  for i in 0usize..4usize {
    let h = Thread.start_io(fn() -> Int {
      var found = 0
      for j in 0usize..1000usize {
        let z = m.observe(i, event(Kind.write, 0usize, j)) else panic("write")
        match z {
          .race(c) {
            assert c.task == i && c.prior_task != i
            found += 1
          }
          _ {}
        }
      }
      found
    })
    (inout handles).push(h)
  }
  var total = 0
  for i in 0usize..4usize { total += handles[i].join() }
  assert total >= 3000 && total <= 4000
}

fn paths() {
  var steps: List[Event] = List.empty()
  var tasks: List[List[Event]] = List.empty()
  (inout steps).push(event(Kind.read, 0usize, 5usize))
  (inout steps).push(event(Kind.write, 0usize, 6usize))
  for _ in 0..3 { (inout tasks).push(steps) }
  let small = explore(tasks, 0usize, 1usize, 89usize) else panic("limit")
  assert !small.exhaustive && small.schedules == 89usize && small.racing == 89usize
  let all = explore(tasks, 0usize, 1usize, 90usize) else panic("all")
  assert all.exhaustive && all.schedules == 90usize && all.racing == 90usize
  let witness = all.first_race else panic("race")
  let c = witness.race else panic("witness")
  assert c.prior_task == 0usize && c.prior.kind == Kind.write
  assert c.task == 1usize && c.current.kind == Kind.read
  // Anchor the draw order as ready tasks finish. A same-seed comparison
  // alone would miss a change that invalidates saved schedules.
  let expected = [1usize, 2usize, 1usize, 0usize, 0usize, 2usize]
  var seen = 0usize
  for i in 0u64..64u64 {
    let sample = seeded(tasks, 0usize, 1usize, i) else panic("seed")
    let again = seeded(tasks, 0usize, 1usize, i) else panic("seed again")
    let copy = replay(tasks, 0usize, 1usize, sample.schedule) else panic("replay")
    assert copy.schedule.len() == 6usize && !copy.race.is_none()
    if copy.schedule[0usize] == 1usize { seen += 1usize }
    for j in 0usize..6usize {
      if i == 0u64 { assert sample.schedule[j] == expected[j] }
      assert again.schedule[j] == sample.schedule[j] && copy.schedule[j] == sample.schedule[j]
    }
  }
  assert seen > 0usize && seen < 64usize
  var path: List[USize] = List.empty()
  expect(replay(tasks, 0usize, 1usize, path), CheckError.bad_replay)
  (inout path).push(3usize)
  expect(replay(tasks, 0usize, 1usize, path), CheckError.bad_replay)
  path[0usize] = 0usize
  for _ in 0..2 { (inout path).push(0usize) }
  expect(replay(tasks, 0usize, 1usize, path), CheckError.bad_replay)
  expect(explore(tasks, 0usize, 1usize, 0usize), CheckError.capacity)
  var extra = witness.schedule
  (inout extra).push(1usize)
  expect(replay(tasks, 0usize, 1usize, extra), CheckError.bad_replay)
  (inout steps).push(event(Kind.finish, 0usize, 0usize))
  (inout tasks).push(steps)
  expect(explore(tasks, 0usize, 1usize, 1usize), CheckError.explicit_finish)
}

fn main() io {
  trace()
  waits()
  threads()
  paths()
  oracle()
  assert heap_live_count() == 0
  println("ok")
}
'''


def oracle(scripts):
    """Enumerate legal paths, tracking predecessor sets of individual events."""
    counts = [0, 0, 0]

    def visit(pos, owners, history, releases, accesses, race):
        choices = 0
        for task, steps in enumerate(scripts):
            if pos[task] == len(steps):
                continue
            kind, target = steps[pos[task]]
            if kind == "acquire" and target in owners:
                continue
            if kind == "join" and pos[target] < len(scripts[target]):
                continue
            choices += 1
            event = task, pos[task]
            prev = history[task]
            locks = owners.copy()
            unlocks = releases.copy()
            memory = accesses.copy()
            conflict = race
            if kind == "acquire":
                locks[target] = task
                prev |= releases.get(target, frozenset())
            elif kind == "release":
                assert locks.pop(target) == task
                unlocks[target] = prev | {event}
            elif kind == "join":
                prev |= history[target]
            else:
                for old, (k, cell) in accesses.items():
                    if old not in prev and cell == target and "write" in (k, kind):
                        conflict = True
                memory[event] = kind, target
            new = history.copy()
            new[task] = prev | {event}
            next_pos = pos.copy()
            next_pos[task] += 1
            visit(next_pos, locks, new, unlocks, memory, conflict)
        if not choices:
            counts[0] += 1
            counts[1] += race
            counts[2] += any(p < len(s) for p, s in zip(pos, scripts))

    visit([0] * len(scripts), {}, [frozenset()] * len(scripts), {}, {}, False)
    return counts


def fixtures():
    rng = random.Random(143)
    cases = [[[], []], [[("join", 1)], [("join", 0)]],
             [[("acquire", 0), ("join", 1), ("release", 0)],
              [("acquire", 0), ("write", 0), ("release", 0)]]]
    for _ in range(128):
        scripts = []
        for task in range(3):
            lock = rng.randrange(2)
            access = rng.choice(["read", "write"]), rng.randrange(2)
            script = rng.choice([
                [("acquire", lock), access, ("release", lock)],
                [access, ("join", (task + 1) % 3)],
                [("join", (task + 2) % 3), access],
                [access],
            ])
            scripts.append(script)
        cases.append(scripts)
    lines = []
    for i, scripts in enumerate(cases):
        total, racing, deadlocked = oracle(scripts)
        lines.append(f"fn case{i}() {{")
        lines.append("  var tasks: List[List[Event]] = List.empty()")
        for task, script in enumerate(scripts):
            mut = "var" if script else "let"
            lines.append(f"  {mut} t{task}: List[Event] = List.empty()")
            for site, (kind, target) in enumerate(script):
                lines.append(f"  (inout t{task}).push(event(Kind.{kind}, {target}usize, {site}usize))")
            lines.append(f"  (inout tasks).push(t{task})")
        lines.extend([
            f'  let s = explore(tasks, 2usize, 2usize, {total}usize) else panic("case{i}")',
            f'  assert s.exhaustive && s.schedules == {total}usize',
            f'  assert s.racing == {racing}usize && s.deadlocked == {deadlocked}usize',
            '}',
        ])
    lines.append('fn oracle() {')
    lines.extend(f"  case{i}()" for i in range(len(cases)))
    lines.append('}')
    return '\n'.join(lines)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, default=ROOT / "build/sweat-stage2")
    compiler = parser.parse_args().compiler.resolve()
    sample, workers = [part.split('```')[0] for part in
                       (PACKAGE / 'README.md').read_text().split('```sweat\n')[1:]]
    dot = ('digraph waits {\n  task0 -> task1 [label="lock 1 at 11"];\n'
           '  task1 -> task0 [label="lock 0 at 11"];\n}\n')
    qemu = shutil.which('qemu-aarch64-static') or shutil.which('qemu-aarch64')
    configs = [(['--no-opt'], []), (['--release'], [])]
    if qemu and platform.machine() == 'x86_64':
        configs.append((['--release', '--target', 'aarch64-linux'], [qemu]))
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / 'src').mkdir()
        (root / 'sweat.json').write_text(json.dumps({
            'name': 'transfers', 'src': 'src',
            'lints': {'unsafe': 'forbid', 'unused_must_use': 'deny'},
            'dependencies': {'concurrency_check': {'path': str(PACKAGE)}},
        }))
        for source, expected in [(sample, dot), (workers, 'unordered cache writes\n'),
                                 (PROGRAM + fixtures(), 'ok\n')]:
            (root / 'src/main.swt').write_text(source)
            for flags, prefix in configs:
                exe = root / 'app'
                subprocess.run([compiler, 'build', root, '--human', '--no-cache',
                                '-o', exe, *flags], timeout=60, check=True)
                actual = subprocess.check_output([*prefix, exe], text=True, timeout=30)
                assert actual == expected, actual
                print('Passed', 'example' if source in (sample, workers) else 'checks', *flags)


if __name__ == '__main__':
    main()
