# Checked integer arithmetic

Use these `std.math` functions where an oversized result is an expected input
error. Sweat's ordinary integer operators trap on overflow. The checked
functions take `Int` (signed 64-bit) arguments and return `Option[Int]`.
They work in `@realtime` functions and allocate no heap storage.

| Function | Result | Returns `Option.none` when |
|---|---|---|
| `checked_add(a, b)` | Sum | Outside the signed range |
| `checked_sub(a, b)` | Difference | Outside the signed range |
| `checked_mul(a, b)` | Product | Outside the signed range |
| `checked_div(a, b)` | Quotient truncated toward zero | Zero divisor or `Int.min / -1` |
| `checked_rem(a, b)` | Remainder with the dividend's sign | Zero divisor or `Int.min % -1` |
| `checked_neg(x)` | Negation | `x == Int.min` |
| `checked_abs(x)` | Nonnegative magnitude | `x == Int.min` |

For example, validate a record count before using it to calculate a byte
length. A successful arithmetic check still needs an application limit.

```sweat
use std.math (checked_add, checked_mul)

fn packet_bytes(records: Int) -> Option[Int] {
  if records < 0 { return Option.none }
  let body = checked_mul(records, 32) else { return Option.none }
  let total = checked_add(body, 16) else { return Option.none }
  if total > 1048576 { return Option.none }
  Option.some(total)
}
```

The portable implementations of addition and subtraction test the sign bits of the operands and wrapped
result. Multiplication skips division when both inputs fit in signed 32
bits. For larger inputs it checks whether dividing the wrapped product by
the multiplier recovers the multiplicand. The zero and negative-one cases
are handled before that division.

For a trapping square, use `x.square()`. The receiver is evaluated once,
so `(samples[i] - center).square()` loads the sample once. The ordinary
checked `Int` product fits for `-3037000499..=3037000499`. A value outside
that interval traps even in a release build. Use `checked_mul(x, x)` when
you need to handle an oversized result with `Option.none`.

On x86-64 the optimizer recognizes a single-expression function that
multiplies its owned `Int` parameter by itself. It checks the actual
bindings and rejects a contract or an extra statement. It evaluates the
argument in the caller, then multiplies in one register. An overflow
still points at the callee's multiplication. A bound on the argument
can eliminate that check; the sum of many such products still needs
its own proof. Byte scans distinguish squared and absolute distances.

## Machine-checked overflow conditions

Run the optional proof suite in an isolated environment. Only this test
needs Z3. The compiler and regular bootstrap do not depend on it.

```sh
make bootstrap
uv run --no-project --with z3-solver==4.15.4.0 python tests/prove_checked_math.py
```

The [solver checks](../tests/prove_checked_math.py) cover all signed 64-bit
inputs to the modeled conditions. The harness compares the relevant
`std.math` function bodies against the reviewed expressions before checking
for counterexamples. A changed expression, a counterexample or an inconclusive
solver result fails the run.

- Addition, subtraction, negation and absolute value are compared with
  sign-extended 65-bit arithmetic.
- Division and remainder share a guard for zero divisors and the one
  unrepresentable signed quotient. The proof uses truncation toward zero.
- Multiplication uses a signed 32-bit fast path. The model checks its
  bit-mask predicate, the product range and the zero and negative-one cases.
  For the remaining divisors, the wrapped result differs from the true
  product by a multiple of 2⁶⁴. Recovering the original operand by division
  would require that difference to be smaller in magnitude than the divisor.
  The solver checks that this holds exactly when the product fits.

These are proofs about the arithmetic models. They assume two’s-complement
wrapping, arithmetic right shifts and the usual quotient and remainder laws.
The proof suite also compiles a tiny program for each of 65 divisors and
checks the actual x86-64 multiply, shift and remainder instruction sequences.
It reads the multiplier, shifts and adjustments from each binary and proves
the quotient and remainder for every signed and unsigned 64-bit dividend.
It rejects unknown sequences. The proof covers those divisors under the
modeled x86-64 instruction semantics. The AArch64 checks execute the same
boundary cases against a Python reference.

## Verification and cost

```sh
make bootstrap
python3 tests/test_checked_math.py --compiler build/sweat-stage2 --bench
```

Omit `--bench` to run without Rust. The test compares 6,873 operand pairs
with Python arbitrary-precision integers, including the signed limits,
products around the square root of `Int.max`, zero, and deterministic
random operands. The test passed native Linux x86-64 in debug and release,
Linux ARM64 under QEMU and Wasm32 under Node. The regression fixture
checks heap allocation counts around the seven arithmetic calls.

On optimized x86-64, a direct checked operation on simple operands followed
by `.unwrap_or(integer_literal)` can use arithmetic flags and conditional
moves. Adjacent local bindings of checked division and remainder on the
same variables can share one guarded IDIV. On x86-64 and AArch64, the compiler
can replace division and remainder by positive, non-power-of-two constants
through 2,147,483,647 with a multiply and shift. Both targets use the same
reciprocal calculation for signed 64-bit and unsigned integer types.
For some full-width unsigned inputs, the calculation needs an extra bit.
For an even divisor, the compiler can first shift the dividend right by one.
For an odd divisor, it averages the high product and the dividend without
overflow. The tests cover 41,192 quotient and remainder pairs per native
target, including divisors that still use ordinary division.

For a recurrence such as `v = (v * 31 + i % 251) % 1000003`, the native
backends can use a shorter remainder sequence when the compiler proves a
nonnegative bound. The proof checks the initial values and every write,
including writes later in the loop that affect the next iteration. A
nonnegative ascending unit range also bounds its index from below. The
compiler keeps the original overflow and subscript checks unless it proves
them separately. An unsupported write or an exhausted analysis budget
discards the proof.

On x86-64 a positive, unchanged variable divisor also permits a short
sequence. If the compiler proves `0 <= x < k * m` for `1 <= k <= 4`,
`x % m` needs at most `k - 1` conditional subtractions. This applies to
plain local dividends and to checked sums and products. The proof uses
mathematical bounds; the program never has to evaluate `k * m`.

On x86-64, a loop of the form `if p && a[i] >= v { v = a[i] + 1 }`
can use independent accumulators for alternate iterations. The predicate
must be independent of `v`. Each iteration still evaluates it before the
comparison. If `a[i] < v`, then `a[i] + 1 <= v`: a smaller accumulator
cannot raise the final maximum in this case. At the type maximum both
comparisons succeed, so overflow traps at the same update. The dual
uses `<=` and `- 1` for the minimum. Direct assignments also qualify.
`tests/prove_checked_math.py` checks the emitted signed or unsigned merge
condition against this invariant for both parities.

The trapping magnitude shape `if x < 0 { -x } else { x }` (including
`Int.abs()` and the `0 - x` form) compiles to a single negation and
select on optimized x86-64 (`NEG`/`CMOVS`) and AArch64 (`SUBS`/`CSEL`).
The overflow trap fires only for `Int.min`, and its location is the
negation. `--opt-notes --json` records the optimization as pass
`checked-magnitude`, reason `same_integer`, with a `negation_line` in
the evidence object. This is separate from `checked_abs(x)` above,
which returns `Option.none` for `Int.min`.

Run the benchmark pinned to one available CPU, for example
`taskset -c 7 python3 tests/test_checked_math.py --compiler build/sweat-stage2 --bench`.
Each program generates two million identical operand pairs, applies all
seven operations, substitutes distinct defaults and checks the same final
checksum. Timing includes input generation and checksum accumulation.
It excludes startup and printing. Execution order rotates across three
stripped binaries, with one warmup and 21 measured runs each.

| Ryzen 9 8945HX, Linux x86-64 | Median ns per pair | Stripped executable |
|---|---:|---:|
| Sweat release | 3.254 | 6,712 bytes |
| Rust 1.100.1 -O | 5.140 | 344,840 bytes |
| Rust 1.100.1 -O -Ctarget-cpu=native | 4.791 | 344,840 bytes |

Timing varied with machine load. A separate run of the same workload took
6.217, 6.881 and 6.910 ns per pair respectively. These measurements cover
the mixed fallback workload. They do not isolate the cost of any one
operation or of returning an Option to another function. Executable sizes
include startup and formatting code and exclude external shared libraries.
