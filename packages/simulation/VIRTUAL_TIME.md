# Virtual time for scoped tasks (`simulation.virtual_time`)

Deterministic cooperative scheduling with a test clock, for model tests
that need timers and races without sleeping in real time (SWT-054).

```swt
use simulation.virtual_time (Scope, TimerTask, encode_choices)

fn main() {
  var scope: Scope[TimerTask] = Scope.new()
  let fast = (inout scope).add("fast", TimerTask.new("fast", 10u64))
  let slow = (inout scope).add("slow", TimerTask.new("slow", 40u64))
  let rep = (inout scope).race_seeded(42u64, 1000usize) else panic("race failed")
  assert rep.winner == fast && rep.now_ms == 10u64
  assert (inout scope).cleanups_of(slow) == 1usize
  let token = encode_choices(42u64, rep)

  var replay: Scope[TimerTask] = Scope.new()
  let _ = (inout replay).add("fast", TimerTask.new("fast", 10u64))
  let _ = (inout replay).add("slow", TimerTask.new("slow", 40u64))
  let again = (inout replay).race_token(token, 1000usize) else panic("replay failed")
  assert again.winner == rep.winner && again.now_ms == rep.now_ms
}
```

## Model

- A task implements `CoopTask.poll(inout self, now_ms) -> Step`. Each poll
  is one cooperative step; a task never blocks its caller. It waits by
  returning `Step.sleep(ms: ...)`, yields with `Step.yield_now`, finishes
  with `Step.done(value: ...)`, or reports `Step.failed(reason: ...)`.
- The scheduler owns the clock. When no task is runnable it jumps virtual
  time to the nearest pending deadline; `now_ms` never reads a real clock.
  Deadlines saturate at `U64.max` milliseconds instead of wrapping.
- Every scheduling decision — which runnable task polls next, out of how
  many — is recorded as a `simulation.tape` pick. Seeded runs
  (`run_seeded` / `race_seeded`) generate choices with the tape's sampling;
  replay runs (`run_replay` / `race_replay`, or the token forms
  `run_token` / `race_token`) reject tapes that are exhausted, have
  trailing picks, or recorded a different width. `encode_choices` /
  `decode_choices` convert between a `Report` and the shared `tpbt1_`
  token format.
- Scopes are structured: `run_*` joins every task; `race_*` cancels the
  losers when the first task completes. On every terminal path —
  completion, failure, cancellation, unsupported blocking I/O, replay
  mismatch, deadlock or step-limit — each task's `cleanup` runs exactly
  once (later cancels are no-ops). `cancel(id)` / `cancel_all()` join
  tasks immediately. A `Report` carries the final virtual time, race
  winner, per-task `Outcome`s in spawn order, the recorded choices and a
  `t=<ms> ...` event trace.
- Built-in tasks: `TimerTask` (sleep `delay_ms`, optionally after some
  `yield_now` steps) and `BlockingTask` (reports `Step.blocked`).

## Blocking I/O is flagged, never performed

A cooperative task must not block on I/O or read a real clock. Anything
that would block returns `Step.blocked(reason: ...)`; the scheduler then
fails the run with `unsupported blocking io in task <name>: <reason>`
after cancelling and joining every other task (cleanup still runs once).
This is the explicit escape hatch for code that cannot yet be modelled:
the test fails loudly instead of silently depending on real time or I/O.

## Limits

- Poll-based and cooperative: there is no preemption. A task that loops
  inside one `poll` without returning a step is never interrupted; the
  step limit (`max_steps`, see `DEFAULT_MAX_STEPS`) bounds polls, not
  work inside a poll.
- A `Scope[T]` holds tasks of one type. Mix kinds by implementing
  `CoopTask` on your own dispatch enum.
- A scope is single-use: spawn all tasks, run once, build a fresh scope
  to replay. Re-running a scope is an error.
- A replay token binds the seed and the recorded widths/indices, not task
  names or code. Reordering tasks with equal widths, or changing what a
  task does between polls, replays formally but can produce a different
  trace — compare `Report.trace` when that matters.
- Virtual time models timers and yields only. Real `async` execution,
  threads, channels and kernel scheduling are outside this model; see the
  package [README](README.md) for the native runner and BFS checker.

## Tests

Inline tests in `src/virtual_time.swt` cover: a 10ms vs 40ms timer race
over 300 seeded schedules (winner, final time and exactly-once loser
cleanup, plus choice and token replay), cancellation joining exactly
once, strict replay rejection, flagged blocking I/O with all tasks still
joined, and a custom task with a step limit. From the repository root:

```sh
python3 tests/test_virtual_time.py
```
