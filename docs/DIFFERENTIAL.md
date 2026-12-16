# Cross-target differential tests

On x86-64 Linux, put Node.js with WASI preview 1 support and
`qemu-aarch64-static` or `qemu-aarch64` on your path. From the repository root, run

```sh
make bootstrap
python3 tests/test_differential.py --compiler ./build/sweat-stage2
```

The default run generates 2,048 Sweat functions from seed 237. It builds
eight batches of 256 functions with `--release --strip --no-cache` for each
of three targets. Linux x86-64 runs locally, Linux ARM64 runs under QEMU,
and Wasm32 runs under Node's WASI implementation.

Each case passes two signed integers through a loop with a generated branch,
bitwise or wrapping arithmetic, and division or remainder by a constant.
Divisors have absolute value at least two to avoid intentional traps.
Odd-numbered cases mutate a list while holding a snapshot of its old values.
Even-numbered cases use scalar locals. Both return a pair of integers.

Python computes each expected pair independently using arbitrary-precision
arithmetic, signed 64-bit wrapping, and division truncated toward zero.
Each target must match every pair in order and exit successfully. This can
catch an error shared by multiple backends. It covers a bounded set of
operations and inputs. See [property tests](FUZZING.md) for testing your own
application code.

## Extend or replay a run

```sh
python3 tests/test_differential.py --seed 42069 --cases 8192
python3 tests/test_differential.py --seed 42069 --start 512 --cases 256
python3 tests/test_differential.py --seed 42069 --start 517 --cases 1
```

Failures report the target and a command to replay the batch. The first
mismatched result also prints that case as a standalone Sweat program.
Use its zero-based index with `--start` and `--cases 1` to isolate it. Keep
the original batch command in bug reports in case the failure depends on
the surrounding functions. Record the source revision, Python version,
compiler digest, Node version and QEMU version for reproducibility.
