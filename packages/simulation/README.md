# Deterministic model tests

Use [virtual time](VIRTUAL_TIME.md) to replay a race between timers, or
[check progress and queue histories](PROGRESS.md) to find a starvation
cycle or an impossible sequence of results. For service-shaped tests —
isolated clock/file/env/console/network fixtures, a bounded scripted
transport with loopback comparison, and CAS/KV history checking — see
[SERVICE_TESTING.md](SERVICE_TESTING.md).

A model offers actions in a stable order. The native Sweat runner chooses
one at a time and checks an invariant after reset and every action.
A replay token preserves the trial seed, choice indices and choice counts.
It does not contain the program, its inputs, the action names or the fault
setting. Keep the same revision, configuration and ordering for replay.

From the repository root use `build/sweat` in place of `sweat`. In an
extracted preview use `./bin/sweat`.

## Find and replay a lost update

```sh
sweat test --simulate examples/sim-counter --exhaustive
sweat test --simulate examples/sim-counter --exhaustive --plant-bug --record counter.json --html counter.html
```

The [counter](../../examples/sim-counter/src/main.swt) uses two native
threads. Each waits for a command and acknowledges its completion. The
fixed version increments atomically. The faulty version commits a value
computed from a previous read. When both workers read zero before either
commits, the result is one instead of two. The second command deliberately
exits with status 1. Append the printed replay arguments to
`sweat test --simulate examples/sim-counter`. Use `--fixed` in place of
`--plant-bug` to verify the repair on the same schedule.

The HTML file opens offline. Expand a step to inspect its resulting
state. The JSON file contains the final trial or the minimized failure,
including the replay token. State snapshots can contain application data.
Use a fresh file path for each report. Existing files are replaced.

### Compare a new run with the saved trial

```sh
sweat test --simulate examples/sim-counter --replay-record counter.json --twice --json
```

This command uses the model ID, seed, fault setting and choice tape in
the native JSON report. It checks each chosen action **before** applying
it, then compares the snapshot and finally the failure name. A changed
action or state gives the first differing zero-based step and exits 3.
Reproducing the recorded lost update exits 1. Use `--replay TOKEN` when
you want to change the fault setting or check a repair.

Only the recorded path runs. For an incomplete search a passing replay
covers that one path. The runner reads up to 64 MiB, 65,536 JSON nodes and
4,096 steps. It accepts `--twice` and `--json` with `--replay-record` and
writes no report files. The model still runs its own actions.

## Reproduce a stale write

```sh
sweat test --simulate examples/sim-pool --runs 10000 --seed 42
sweat test --simulate examples/sim-pool --runs 1 --seed 42 --plant-bug
sweat test --simulate examples/sim-pool --plant-bug --replay tpbt1_VFBCVAEBAAAAAAAAACoDAAECAAAAAAACBAAAAAAABAUAAAAAUPXWgA
```

The [pool](../../examples/sim-pool/src/main.swt) checks live records and
stale handles against a small oracle. Only the fixture can substitute a
fresh handle for a stale one. The seed-42 failure reduces to three actions
(`insert`, `recycle`, `write-stale`). The shrinker tries deleting ranges,
lowering choices and swapping neighbors while preserving the failure name.
It checks the final tape again. A bounded search may find a local minimum.

| Option | Behavior |
|---|---|
| `--seed N` | Unsigned 64-bit seed, default 1. A single run uses this seed directly. Multiple random runs derive a seed per trial. |
| `--runs N` | Trial limit, default 50, maximum 1,000,000. Stop at the first failure. |
| `--max-steps N` | Depth limit per trial, default 32, maximum 4,096. |
| `--exhaustive` | Walk every path to the depth limit or an empty choice list at the same seed. An exhausted trial budget returns `incomplete`. |
| `--no-shrink` | Keep the original failing tape. |
| `--replay TOKEN` or `--shrink TOKEN` | Run the recorded path once or try to reduce its failure. Use the original fault setting. |
| `--replay-record FILE` | Check the final or minimized trial from a native `--record` report using its recorded fault setting. |
| `--twice` | With either replay mode, reset and replay twice. Compare the chosen actions, resulting snapshots and failure name. Divergence is a runner error. |
| `--max-trials N` | Candidate budget for shrinking, default 1,000, maximum 100,000. |
| `--json`, `--record FILE`, `--html FILE` | Print JSON, save JSON or save a standalone interactive report. |

Native model exit codes are 0 for pass, 1 for invariant failure, 2 for
incomplete exploration and 3 for input or runner errors. Compilation
errors have the compiler's usual exit codes. The model process runs with
your permissions. For models that may hang, use an outer process timeout.

## Write a model

Add a local dependency named `simulation` pointing to this directory.
Implement the [Model trait](src/lib.swt), then call
`simulation.runner.run(inout model, "name")` from the program entry point
and propagate its result to the process exit code. Both examples show
cleanup before exit. The compiler runs the executable and forwards the
model options. Ordinary `sweat test` runs also discover the model and run
it under bounded budgets — see
[Simulation models in ordinary test runs](#simulation-models-in-ordinary-test-runs).

- Reset all mutable state and any external fixtures for every trial.
- Offer up to 65,536 distinct nonempty action names in deterministic order.
  An empty list ends a path. Use an invariant to flag unexpected deadlock.
- Make each action synchronous from the driver's perspective. Gate worker
  transitions explicitly and wait for acknowledgements.
- Return an empty string on success or a stable failure name on violation.
  Include changing values in the snapshot. Keep observations free of side effects.

The runner schedules only the actions offered by the model. It cannot
control arbitrary kernel preemption, timers, network traffic or hidden
randomness. Passing schedules cover only the modeled transitions and
bounds. Continue running independent stress and memory checks.

## Explicit-state BFS model checking (`StateModel[S]`)

For finite protocol and storage state machines, implement the pure value-state
[StateModel[S] trait](src/lib.swt) and drive it with
`simulation.bfs.run_state.[S, M](model, "name")` (also available via
`simulation.runner.run_state`).

Unlike decision-tree replay, BFS deduplicates visited states using a 64-shard
exact canonical key table (`encode(state)`), explores level-by-level across
`--jobs N` worker threads with deterministic ordering, guarantees the shortest
counterexample trace on invariant failure or deadlock, and supports
real-execution trace validation.

```sh
# Exhaustive BFS with deadlock detection and 4 worker threads
sweat test --simulate examples/sim-sqlite-tx --bfs --check-deadlock --jobs 4 --json
sweat test --simulate examples/sim-sqlite-tx --bfs --plant-bug --html sqlite-bug.html

sweat test --simulate examples/sim-quic-conn --bfs --check-deadlock --jobs 4 --json
sweat test --simulate examples/sim-quic-conn --bfs --plant-bug --json
```

| Option | Behavior |
|---|---|
| `--bfs` | Run explicit-state breadth-first exploration (default when `--trace` is omitted). |
| `--max-states N` | Visited-state budget, default 100,000, maximum 10,000,000. Exceeding it exits 2 (`incomplete`). |
| `--max-depth N` | Maximum BFS depth, default 64, maximum 4,096. Unvisited successors past the bound exit 2 (`incomplete`). |
| `--jobs N` | Worker threads for frontier expansion, default 1, maximum 64. The trace and counts match a serial search. Work done speculatively past a failure is excluded. |
| `--check-deadlock` | Fail with `kind: "deadlock"` when a state has empty `actions(state)` and `is_terminal(state)` is false. |
| `--plant-bug` / `--fixed` | Select the fault-injected or fixed model variant. |
| `--trace FILE` | Replay and validate a real-execution JSONL trace file against the model. |
| `--strict-state` | With `--trace`, require logged `"state"` objects to contain the exact key set of `encode(state)` instead of subset matching. |
| `--save-trace FILE` | In BFS mode, save the initial state and shortest counterexample trace as JSONL compatible with `--trace`. |
| `--json`, `--record FILE`, `--html FILE` | Print JSON, save JSON or save an offline CSP-hardened HTML timeline. |

Report paths (`--record`, `--html`, `--save-trace`) must name distinct files.
Existing symlink/hard-link aliases and lexical aliases (`./`, `..`,
relative/absolute paths) are rejected before writing.

## Simulation models in ordinary test runs

A plain `sweat test [dir]` / `sweat test --workspace` run auto-discovers
simulation models and runs them under strict budgets, so model checking
evidence appears in every test run without a separate `--simulate`
invocation. A package is discovered when its manifest declares a
`simulation` dependency **and** its own sources use a simulation entry
point: `run_state` (the `StateModel` BFS CLI) or a `simulation.runner`
import (the exhaustive/randomized runner). There is no registry or extra
manifest marker; single-file runs (`sweat test file.swt`) never discover
models and behave exactly as before.

Discovery reuses the explicit path: the compiler re-invokes itself as
`sweat test --simulate <dir>` with bounded flags and `--json`, then folds
the model's own report into the test report. Explicit
`sweat test --simulate ...` runs are unchanged (flags, reports, exit
codes) and remain the way to run exhaustive checks, `--trace` validation,
replay/shrink, and `--record`/`--html` reports.

Default budgets are deliberately far below the BFS defaults
(100,000 states, depth 64) so an ordinary test run stays fast:

| Entry | Default budget | Invocation |
|---|---|---|
| `run_state` (BFS) | 10,000 states, depth 32 | `--bfs --max-states N --max-depth N --json` |
| `simulation.runner` | 16 exhaustive runs, 32 steps | `--exhaustive --runs N --max-steps N --json` |

Outcomes appear as a distinct `simulation <package> ...` line in human
output and as a `simulations` array in JSON (`--format junit`/`tap` carry
the same result as a testcase/`ok` line):

- `pass` — exploration finished exhaustively within the budget.
- `bounded` — the budget was exhausted without a counterexample
  (states/runs explored and the truncating bound are reported). This is
  **non-failing but never exhaustive**: it is not silently green, and the
  line names the `--simulate` command for the full check.
- `FAIL` — an invariant/deadlock violation was found within the budget;
  the run fails and prints the shortest counterexample actions, with the
  full failure trace in the JSON entry.

Knobs on plain `sweat test`: `--sim-max-states N`, `--sim-max-depth N`
(BFS models), `--sim-max-runs N`, `--sim-max-steps N` (runner models), and
`--no-simulate` to opt out entirely. `--filter`/`--skip` also gate
discovery by package name. Auto-discovery runs only in plain native test
runs; it is skipped with `--list`, `--doc`, `--replay`, coverage, `--race`,
`--sanitize`, `--stress`/`--fuzz`, cross-compilation targets, and on
Windows. With `--affected`, an unchanged package fingerprint skips the
model along with its unit tests; when only unit-test selection narrowed,
the bounded model still runs and its JSON entry carries `"affected": true`.

## Real-execution trace validation (`--trace`)

Real Sweat programs, integration tests and services can emit newline-delimited
JSON execution traces using `StateObj` and `TraceRecorder` from
`simulation.trace`:

```json
{"init":true,"state":{"in_tx":false,"journal_active":false,"committed_a":0,"committed_b":0,"visible_a":0,"visible_b":0,"closed":false}}
{"action":"begin","state":{"in_tx":true,"journal_active":false}}
{"action":"put_a_10","state":{"visible_a":10,"journal_active":true}}
{"action":"rollback","state":{"in_tx":false,"visible_a":0}}
```

Validate a recorded log against the BFS-verified model:

```sh
sweat test --simulate examples/sim-sqlite-tx --emit-trace sqlite.jsonl
sweat test --simulate examples/sim-sqlite-tx --trace sqlite.jsonl --strict-state --json

sweat test --simulate examples/sim-quic-conn --emit-trace quic.jsonl
sweat test --simulate examples/sim-quic-conn --trace quic.jsonl --strict-state --json
```

For each line, the validator verifies the initial state, checks that `action`
is enabled in `model.actions(state)`, advances `model.step(state, action)`,
checks `model.check(next)` and compares logged `"state"` fields against
`model.encode(next)`. Any divergence exits with status 1 and reports the exact
1-based line number, divergence kind (`init_mismatch`, `disabled_action`,
`invariant_violation` or `state_mismatch`), action name, field name and
expected vs. actual values. Malformed JSONL or I/O errors exit with status 3.

The input limit is 64 MiB and 1,000,000 physical lines. Each line may
contain up to 1 MiB and 16,384 JSON nodes. Blank lines count toward the
line limit and line numbers, but are skipped when counting records.
The default text summary validates one record at a time from the bounded
input file. It retains the counters and first divergence. Request `--json`,
`--record` or `--html` to keep a timeline, subject to the 16 MiB report
budget; an HTML-only report uses the same 16 MiB step-row budget and fails
with `HTML report exceeds 16 MiB`. Input and report paths must name distinct
files: lexical aliases (`./`, `..`, relative/absolute) and existing
symlink or hard-link aliases are rejected before writing, leaving the input
unchanged. Report outputs must also be distinct from each other.

AI agents connected to `sweat-mcp` (with `SWEAT_MCP_EXEC=1`) can run `Model`
simulations, `StateModel` BFS checks and JSONL trace validations directly via
the `sweat_simulate` tool.

## Optional Tear interoperability

The same executable serves [Tear 0.3.1](https://github.com/anomalyco/tear/tree/v0.3.1)
as a single local host over the v4 JSON channel. Tear sets
`TEAR_CHANNEL_FDS`. For manual protocol tests, `--serve` uses stdin and
stdout. No Tear installation is required for native runs.

```sh
sweat build examples/sim-pool --release -o sim-pool
tear test --host ./sim-pool --runs 1 --seed 42 --plant-bug --json
./sim-pool --runs 1 --seed 42 --plant-bug --json
```

Use either failure's `replayToken` with the other runner's `--replay`.
The common format is stateful `tpbt1_` tapes with exact actions, random
scheduling and no additional decision streams. Generated arguments,
distributed hosts, fault injection into the OS and virtual time are outside
this subset. Unsupported or corrupt tapes fail decoding. Equal-width
action reordering cannot be detected from the token alone. Shrink budgets,
candidate ordering and JSON report schemas can differ between engines.

In a source checkout, `make check-simulation` runs the offline checks.
With a local copy of the upstream CLI, run
`make check-simulation-tear TEAR=/absolute/path/to/tear` for differential
tests. These targets do not install dependencies.

## Verification v2 Modules (`@forbid(unsafe)`)

- **`simulation.liveness`** — Iterative Tarjan SCC liveness & fairness model checking (`eventually` / `infinitely_often`) with Weak Fairness (`WF`) and Strong Fairness (`SF`) acceptance pruning and executable `[prefix -> cycle]` lasso witnesses.
- **`simulation.symmetry`** — `SymmetricModel[S]` quotient-graph BFS exploration, `SymmetryTable`, `canonical_multiset_key`, `canonical_indexed_key`, `canonical_matrix_key`, and `compare_symmetry` reduction measurement.
- **`simulation.linearizable`** — Generic Wing & Gong / Lowe (WGL) concurrent history linearizability checker over any `SeqSpec[S, Op, Res]`, with O(1) minimal-operation pruning, state memoization, pending-op handling, and 1-minimal non-linearizable witness shrinking.
- **`simulation.reach`** — Anti-vacuity `ReachTracker` (`sometimes`, `always`, `unreachable`, `register_*`, `merge`, `explore_with_reach`) failing loudly when expected paths are never exercised.
- **`simulation.conform` & `simulation.virtual_time`** — Lockstep SUT conformance driver (`ConformanceSut` vs `StateModel[S]`) with `SimClock` virtual-time timers, seeded `ActorSystem` scheduling, JSON field-level divergence detection, shrinking, and `tpbt1_` replay.
- **`simulation.explorer`** — Self-contained, zero-CDN interactive HTML5 branch explorer (`render_explorer_html` / `write_explorer_html`) featuring an interactive SVG state graph, lasso cycle viewer, step-by-step trace scrubber with field diffs, and side-by-side branch diffing.
