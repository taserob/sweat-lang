# Evidence tied to the executable (SWT-049)

**Sweat 1.1.7.** `tools/evidence` is a small safe Sweat CLI (built with
`make`-independent source under `tools/evidence/src`) that records *typed*
claims about a built program and binds them to the exact bytes that were
measured: the compiler, every listed source, every linked input, and the
output binary. An independent `check` then re-hashes whatever is on disk
now and refuses the evidence if anything it was tied to has changed.

```sh
sweat build tools/evidence --release --strip -o sweat-evidence

# Record: static claims, one measured run, one honest unknown.
./sweat-evidence record \
  --out report.json \
  --compiler /path/to/sweat --binary ./app --target x86_64-linux \
  --source src/main.swt --source sweat.json \
  --input data/linked.txt \
  --static-proved no-unsafe \
  --measured test-zero-alloc \
  --unknown aarch64-behaviour \
  --run ci-2026-12-22-1 --observed-allocations 0

# Independently check (exit 0 = evidence still binds, 1 = stale/refuted,
# 2 = invalid report or usage). Optional expectations must match exactly.
./sweat-evidence check --report report.json
./sweat-evidence check --report report.json --target x86_64-linux --binary ./app --json
```

Example report (one line per array entry):

```json
{
  "schema": "sweat-evidence-v1",
  "complete": true,
  "target": "x86_64-linux",
  "compiler": {"path": "...", "sha256": "<64 hex>", "size": 123},
  "binary": {"path": "./app", "sha256": "<64 hex>", "size": 123},
  "sources": [{"path": "src/main.swt", "sha256": "<64 hex>", "size": 123}],
  "inputs": [{"path": "data/linked.txt", "sha256": "<64 hex>", "size": 123}],
  "run": {"id": "ci-2026-12-22-1", "observed_allocations": 0},
  "properties": [
    {"id": "no-unsafe", "basis": "static", "status": "static_proved", "run": ""},
    {"id": "test-zero-alloc", "basis": "measured", "status": "measured", "run": "ci-2026-12-22-1"}
  ],
  "report_sha256": "<64 hex>"
}
```

## Typed statuses — no measured run is ever a proof

Each property is a pair `(basis, status)` drawn from closed enums in the
checker (`Basis {Static, Measured}`, `Status {StaticProved, Measured,
Refuted, Unknown}`). Combinations are validated identically at record time
and again by the independent checker, so a hand-edited report cannot smuggle
an overclaim past `check`:

| `status` | required `basis` | `run` | meaning |
|---|---|---|---|
| `static_proved` | `static` | empty | The recorder asserts a static argument. |
| `measured` | `measured` | the recorded run id | Observed on that named run only. |
| `refuted` | `static` or `measured` | empty / run id | Known to be false; fails `check`. |
| `unknown` | `static` | empty | Explicitly not claimed. |

In particular, a zero-allocation test is recorded as
`--measured test-zero-alloc --run <id> --observed-allocations 0`. It proves
only that *that run* observed zero allocations. There is no flag combination
that turns it into `static_proved`, and `check` rejects a measured property
whose status was edited to `static_proved`. The run observation itself is
separate from the properties: derive `--run`/`--observed-allocations` from
the harness that actually ran (for example `sweat test --check-leaks
--report-allocs` output) — the checker does not rerun your tests.

## What `check` invalidates

`check` fails (exit 1, `evidence stale: …`, or `"verdict": "stale"` with
`--json`) when any of these no longer match the recorded report:

- the **target** requested with `--target`, or the `--binary`/`--compiler`
  paths requested, differ from the recorded strings;
- the **binary** was rebuilt or swapped — including rebuilding the same
  source for a different target and copying it over the bound output
  (`binary changed`), or removed (`binary unavailable`);
- the **compiler**, any **source**, or any **linked input** changed bytes
  or size, or is unavailable;
- the **report digest** mismatches — including a report truncated to valid
  JSON with a property dropped;
- any property is **`refuted`**, even when every hash matches.

A raw truncated report does not parse, and `"complete": false` is refused:
both exit 2 (`evidence invalid: …`).

## Binding and digest format

SHA-256 is `std.pqc` in Sweat 1.1.7 (`sha256_bytes` + `bytes_to_hex` for
files, `sha256_hex` for the report payload); there is no `std.crypto`
module. File hashing is bounded (256 MiB) and uses `open_regular`, which
refuses a symlinked final component — record resolved regular paths.

`report_sha256` is the SHA-256 of a canonical pipe-delimited payload the
checker rebuilds from the parsed fields, in this order, one line each:

```
sweat-evidence-v1
complete=true
target=<target>
compiler=<path>|<sha256>|<size>
binary=<path>|<sha256>|<size>
source=<path>|<sha256>|<size>      (record order)
input=<path>|<sha256>|<size>       (record order)
run=<id>|<observed_allocations>    (or "run=none")
property=<id>|<basis>|<status>|<run>
```

Paths, targets, ids and run names reject `|`, quotes, backslashes and
control bytes so payload lines cannot be made ambiguous. Reports are read
bounded (4 MiB) with duplicate-key JSON rejection and written atomically.

## Trust boundary

What a successful `check` **does** establish: the files at the recorded
paths now hash to the recorded compiler/source/input/binary bytes, the
report is internally complete and untampered *relative to its own digest*,
every property obeys the basis/status rules above, and no property is
refuted. That is the whole claim.

What it does **not** establish — read this before relying on it:

- **Not a signature.** The digest is unkeyed SHA-256: anyone who can edit
  both the report and the bound files can recompute a self-consistent
  forgery. Authenticity requires a trusted recorder and a protected report
  (store it read-only, publish its digest elsewhere, or sign it with a
  separate tool). The checker binds evidence to bytes; it cannot vouch for
  who recorded it.
- **Recorder honesty.** `static_proved` is the recorder's assertion and
  `observed_allocations` is recorder-reported. The checker enforces the
  *shape* (a measured claim can never be labelled proved, named runs are
  required) but cannot re-derive a static proof or rerun your test suite.
- **No rerun.** `check` does not execute the binary or its tests. A
  `measured` property is evidence about the named past run, nothing more.
- **TOCTOU.** Files are hashed at check time. A file swapped between
  `check` and execution is outside the claim — copy the verified binary to
  protected storage, or re-check immediately before use.
- **Path strings are exact.** Recorded relative paths resolve against the
  checker's working directory. Checking from a different directory, or via
  a different spelling of the same path, will (correctly) miss or mismatch.
- **Target is a recorded string**, compared against `--target` when given.
  The checker does not parse ELF machine types; the binary hash is what
  makes a different-target rebuild fail, whichever path it lands on.

## Verification

```sh
python3 tests/test_evidence.py --compiler build/sweat-stage2
```

The test builds the checker and a sample program for `x86_64-linux` and
`aarch64-linux` from the same source, runs the x86-64 binary, records
evidence, cross-checks every recorded hash and the canonical payload digest
independently in Python, runs the checker's inline tests under
`sweat test --check-leaks`, and then proves refusal after: target/binary
override mismatch, an AArch64 rebuild swapped over the bound output, a
removed binary, a changed linked input, a changed source, a changed
compiler, a raw-truncated report, a valid-JSON report with a dropped
property, `complete: false`, a measured→proved overclaim edit, and a
`refuted` property — with the valid report verifying again after each
fixture is restored.
