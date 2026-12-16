# Deterministic model tests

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
| `--twice` | With `--replay`, reset and replay twice. Compare the chosen actions, resulting snapshots and failure name. Divergence is a runner error. |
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
model options. Ordinary unit tests use `sweat test` without `--simulate`.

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
