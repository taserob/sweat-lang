# Sweat Language Index Development Study Port (`Overall v3`)

Prototype port of the Language Index `evaluation/matched/development/` application study for Sweat.

## Files

- `suite.swt`: Single-file, zero-unsafe, streaming 16 KiB `BufReader` implementation of all four application workloads (`catalogue`, `audio`, `events`, `telemetry`), all positive controls (`CHECKS`), all negative controls (`REJECT`), and the 4 MiB input limit (`LIMIT = 4_194_304`).
- `proof_driver.swt`: Built-in Sweat contract verification driver (`sweat check proof.swt --verify-contracts --json`) matching `evaluation/matched/development/proof.py`'s byte-pair rounding invariant and negative mutant (`3 * x` -> `2 * x`).

## Upstream `ports.py` & `proof.py` Integration Recipe

In `evaluation/matched/development/ports.py`:

```python
EXT["Sweat"] = "swt"
BUILD["Sweat"] = "sweat build suite.swt --release --strip --forbid-unsafe --no-cache --human -o suite"
UNUSED["Sweat"] = "let unused = prior"
```

In `evaluation/matched/development/proof.py`:

- `helper("Sweat")` already matches `suite.swt` via the existing regex `(?m)^(?:static int64_t|fn) smooth\([^\n]+\n.+\n}` with zero changes.
- `TOOLS["Sweat"] = "Sweat"` using `sweat check proof.swt --verify-contracts --json`:
  - Clean helper: exit `0` with `"proved":1,"refuted":0,"residual":0` -> `"verified"`.
  - Mutant (`3 * x` -> `2 * x`): non-zero exit with `"refuted":1` and `E1910` -> `"counterexample"`.

## Running the End-to-End v3 Verification Harness

```sh
python3 tests/language_index/test_v3_checks.py \
  --compiler ./build/sweat-stage2 \
  --index /path/to/language-index \
  --bench
```

Pass `--strict` once all 6 Checks (`defect`, `safety`, `diagnostics`, `strictness`, `repeatability`, `proof`) reach `100/100`.
