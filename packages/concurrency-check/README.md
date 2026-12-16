# Concurrency checks

Use `concurrency_check` to reproduce timing-sensitive failures in a small
model or inspect events from instrumented native threads. Add
`"concurrency_check": {"path": "../../packages/concurrency-check"}` to the
`dependencies` in your project's `sweat.json`, adjusting the relative path.

## Reproduce a transfer deadlock

Two transfers take account locks in opposite order. Each task first acquires
its source account and releases it last. The explorer finds two deadlocked
paths among six terminal schedules. Changing both transfers to take the
lower-numbered account first removes both cycles.

```sweat
module transfers.main

use concurrency_check (Event, Kind, event, explore, replay, wait_graph)
use std.io (println)

fn transfer(source: USize, destination: USize) -> List[Event] {
  var steps: List[Event] = List.empty()
  (inout steps).push(event(Kind.acquire, source, 10usize))
  (inout steps).push(event(Kind.acquire, destination, 11usize))
  (inout steps).push(event(Kind.release, destination, 12usize))
  (inout steps).push(event(Kind.release, source, 13usize))
  steps
}

fn main() io {
  var tasks: List[List[Event]] = List.empty()
  (inout tasks).push(transfer(0usize, 1usize))
  (inout tasks).push(transfer(1usize, 0usize))
  let result = explore(tasks, 2usize, 0usize, 100usize) else panic("invalid model")
  assert result.exhaustive && result.schedules == 6usize && result.deadlocked == 2usize
  let witness = result.first_deadlock else panic("expected inversion")
  let run = replay(tasks, 2usize, 0usize, witness.schedule) else panic("bad replay")
  println(wait_graph(run.waits))
}
```

The output is Graphviz DOT. Each edge points from a blocked task to the task
it needs. Edge labels include the requested lock or join target and the call
site ID. Save the output and render it with `dot -Tsvg waits.dot > waits.svg`.

## Model and replay

- Use a list of events per task. IDs start at zero. For
  `event(kind, target, site)`, the target identifies a shared cell for
  `read` or `write`, a nonrecursive mutex for `acquire` or `release`, or
  a task for `join`. Assign stable source IDs to `site` for diagnostics.
- `explore(tasks, locks, cells, budget)` traverses ready choices in task ID
  order using iterative depth-first search. Task completion is implicit,
  including for empty scripts. A schedule records one task ID per completed
  event. Failed attempts add no choices. A deadlock leaves unfinished tasks
  with no runnable operation. Each run can report both a race and a deadlock.
- Check `exhaustive` before drawing conclusions. The budget limits terminal
  paths. Interleavings can grow exponentially. Keep models small and bound
  the budget according to the available CPU time. `racing` and `deadlocked`
  count affected schedules. `first_race` and `first_deadlock` retain witnesses.
- `seeded(tasks, locks, cells, seed)` samples one deterministic path.
  Save `run.schedule` for exact replay against the same scripts. Replay
  rejects unavailable tasks, incomplete paths and extra steps.
- Limits are 1–128 tasks, at most 65,536 locks, cells and total scripted
  events each, and `tasks * (tasks + locks + cells) <= 1,048,576`.
  A zero budget fails. Dimension errors surface as `CheckError.capacity`.
  An invalid observed operation such as unlocking another task's mutex
  fails the search. All scripts and budgets come from the caller.

## Instrument native code

Use `Detector.new(tasks, locks, cells)` for an ordered trace and
`(inout detector).observe(task, event)` for each operation. Use
`Monitor.new(tasks, locks, cells)` and `monitor.observe(task, event)`
when multiple native threads call the same monitor. A monitor serializes
its bookkeeping without adding modeled synchronization between tasks.

This pair of worker threads simulates two independent cache updates to the
same cell. The second observation reports the unordered writes, regardless
of which thread runs first. The example records the operations without
actually racing on shared data.

```sweat
module transfers.main

use concurrency_check (Monitor, Kind, event)
use std.io (println)
use std.thread (Thread)

fn update(ref monitor: Monitor, task: USize) -> Int {
  let change = event(Kind.write, 0usize, 100usize + task)
  let result = monitor.observe(task, change) else panic("bad event")
  let _ = monitor.observe(task, event(Kind.finish, 0usize, 0usize)) else panic("finish")
  match result {
    .race(c) {
      assert c.prior_task != c.task && c.prior.site != c.current.site
      return 1
    }
    .accepted { return 0 }
    _ { panic("unexpected wait") }
  }
}

fn main() io {
  let monitor = Monitor.new(2usize, 0usize, 1usize) else panic("capacity")
  let a = Thread.start_io(fn() -> Int { update(monitor, 0usize) })
  let b = Thread.start_io(fn() -> Int { update(monitor, 1usize) })
  assert a.join() + b.join() == 1
  println("unordered cache writes")
}
```

Record actual mutex acquisition immediately after locking, and release
immediately before unlocking. Record protected accesses inside that
interval. A trace of completed operations alone cannot capture a blocked
attempt. To check waits, report attempts at the point where contention is
known, retry a pending acquire or join on success, and call
`cancel_wait(task)` on cancellation or timeout. Keep the recording order
consistent with real synchronization. Arbitrary probes before a blocking
call can misrepresent ownership. The monitor never grants a real mutex.
For a task's last action report `Kind.finish` with target zero. In scripts
the explorer inserts this automatically.

- `Outcome.accepted` and `Outcome.race(conflict)` commit the event.
  A conflict reports both task IDs, operations, cell IDs and site IDs.
  One conflicting prior operation is returned per access.
- `Outcome.blocked(owner)` and `Outcome.cycle(owner)` register a pending
  request. The latter closes a cycle through the caller. Call `waits()`
  for the current wait graph. A task with a pending request must retry
  the same target and kind or cancel before recording any other action.
- Task vector clocks merge on successful acquire and completed join.
  Each cell tracks the latest read and write per task. Two accesses to the
  same cell conflict when at least one writes and neither happens before
  the other. Diagnostic operations take O(tasks) time or less and reuse
  the detector's buffers. Snapshots and graph exports allocate.

This models independent tasks, program order, mutexes and joins. Explicit
events are required. There is no automatic memory instrumentation, native
scheduler control, or modeling of channels, spawn ordering, atomics, weak
memory, fairness or data-dependent branches. Missing synchronization can
produce false positives, and omitted accesses or paths can conceal bugs.
Use distinct IDs per task lifetime and per independently accessed memory
region. Race-free traces alone cannot establish application correctness.

Run `python3 tests/test_concurrency_check.py` from the repository root.
