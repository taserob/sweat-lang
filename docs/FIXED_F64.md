# Repeated operations on small F64 arrays

On x86-64, release builds can expand small inner ranges into a sequence of
scalar and two-lane SSE2 operations. Eligible loops can also use AVX2
when the CPU and operating system support it. The outer range keeps its
runtime bound. For example, this function updates four samples at a time.

```swt
use std.math

fn smooth(count: Int, step: F64) -> F64 {
  var a = [0.5, 1.5, 2.5, 3.5]
  for _ in 0..count {
    for i in 0usize..4usize {
      let x = a[i]
      a[i] += step / std.math.sqrt(1.0 + x * x)
    }
  }
  a[0usize] + a[1usize] + a[2usize] + a[3usize]
}
```

The compiler checks eligibility in `compiler/src/fixed_f64.swt`.

- The outer loop uses a wildcard and an exclusive range. The first
  statement must be another range loop. The body may contain several
  loops, including triangular ranges whose bounds depend on an enclosing
  index.
- Inner ranges use `USize` indices, with up to 16 iterations per range and
  four levels of nesting. The compiler caps the expanded plan at 511
  operations and limits it to 64 simultaneous bindings.
- Every array access must identify a specific slot in a local fixed-size
  array of `F64`. The compiler checks each expanded index against the
  actual array length. It evaluates small `USize` additions, subtractions
  and products only when it can prove they stay in range.
- Floating-point expressions may use literals, scalar locals and by-value
  parameters, addition, subtraction, multiplication, division and the
  standard square-root operation. User-defined calls, indirect storage,
  unknown indices and control flow outside this subset keep the ordinary
  checked loop.

## Ordering and registers

The compiler records operations in source order. Adjacent writes can use
a packed instruction if their operands also match lane by lane, with shared
scalars broadcast to all lanes. Moving a lane must preserve the order of
all conflicting reads and writes. A load can reuse a previous store of the
same width only while all lanes remain valid.

Independent divisions can run together at the start of each iteration
when all input values are available there. The compiler checks for earlier
writes to each source. It keeps results in XMM registers when possible
and uses private stack slots for overlapping lifetimes. Arithmetic within
each lane preserves operand order and uses the original rounding steps,
including square roots and division. This optimization does not require
`--fast-math`.

## Groups of three

For repeated, non-overlapping groups of three consecutive stores, the
compiler can use a 256-bit vector. The three expressions must match
operation by operation. The compiler gives each group a private stack
slot, copies the three inputs into it before the loop, and copies just
the three results back at exit. The extra lane stays private. All accesses
to a component within the loop use the same slot.

Two independent pairs of division expressions can share a four-lane
instruction when their operation graphs match. Each pair can be consumed
separately. A runtime check selects the SSE2 loop on older processors.
If the compiler cannot prove the grouping safe, it omits the AVX2 path.

## Verification

Run `python3 tests/test_fixed_f64.py --compiler build/sweat-stage2` on x86-64
with `objdump` installed. The test compares floating-point bit patterns
against a separate scalar calculation and builds the same sources with
`--no-simd`. It also checks packed instructions, signed zero, NaN payloads,
overlapping updates, register pressure, custom calls and checked traps.
