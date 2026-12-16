# Stress testing

Use `sweat test --stress` to run the same inline tests many times. Sweat
compiles the selected suite once. Each repetition starts a fresh native
test runner and uses the usual per-test process isolation. This is useful
for intermittent failures in thread pools, channels and services.

```sh
sweat test ./my-package --stress
sweat test ./my-package --stress --filter queue --repeat 500 --jobs 4
sweat test ./my-package --stress --repeat 100 --jobs 8 --timeout-ms 5000 --json
```

| Option | Default | Range | Meaning |
| --- | --- | --- | --- |
| `--repeat` | 100 | 1–100,000 | Maximum repetitions of the selected suite |
| `--jobs` | 1 | 1–64 | Concurrent suite runners, capped at the repetition count |
| `--timeout-ms` | 60,000 | 1–86,400,000 | Wall-clock deadline for each complete repetition |

Start with one job for tests that write shared files, bind fixed ports
or modify external state. When using multiple jobs, give each process
independent resources. A test that starts eight workers under four jobs
can run 32 worker threads concurrently. The jobs setting applies only to
suite runners. Choose a deadline that allows the complete filtered suite
to finish. The native harness also enforces its usual 30-second limit on each
individual test.

## Failures and reporting

A failing repetition stops the runner from starting new work. Already
started repetitions finish under their own deadlines. On timeout the
runner terminates the affected process group and reaps the test runner
and interrupted test children. The first observed failure includes the
one-based repetition number, exit code and last 16 KiB of combined stdout
and stderr. The report uses exit code 124 for a repetition deadline.
The inline harness may itself report failure before that deadline.

The CLI exits with 0 on complete success, 1 for failed repetitions,
timeouts or compilation errors, and 2 for invocation or runner errors.
An empty selection is an error. The repetition number identifies when a
failure occurred. A new run may exercise a different thread schedule.

With `--json`, stdout contains a `stress_summary` object. `testsPerRun`
counts selected inline tests. `repeat`, `started`, `passed`, `failed` and
`timedOut` count repetitions. Timeouts are included in `failed`.
`repeat - started` gives the skipped work. `jobs` and `peakJobs` report the
configured and observed concurrency bounds. `elapsedNs` measures the
execution phase, excluding compilation. A failure adds `firstFailure`
with `iteration`, `exitCode`, `output` and, if needed, `truncated`.
A launch or monitoring failure sets `runnerError`.

## Scope

This mode runs one native Linux package or source file. It accepts
`--filter` and ordinary build options. Run coverage, affected-only tests,
fuzzing, race checks, sanitization and workspace tests separately.
Tests run with the caller's permissions. Process isolation and deadlines
do not sandbox test code or undo its side effects.

Use [native race detection](RACE.md) to investigate conflicting memory
accesses and [concurrency checks](../packages/concurrency-check/README.md)
to reconstruct task schedules and inspect wait graphs.

Run `python3 tests/test_stress.py` from the repository root to check
concurrency bounds, timeout cleanup, output limits and CLI validation.
