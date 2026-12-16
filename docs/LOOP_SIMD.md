# Independent floating-point predicates on x86-64

A common data-processing loop evaluates the same predicate for each sample
and counts the matches or packs the results into a bit mask. On x86-64,
Sweat can evaluate independent calls together while preserving the result
of the first successful test for each sample.

```swt
use std.rt (to_f64)

fn crosses(sample: F64, threshold: F64) -> Int {
  var level = sample
  for _ in 0..5 {
    level = 1.0 - level * 0.5
    if level > threshold { return 1 }
  }
  0
}

fn count(n: Int, threshold: F64) -> Int {
  var hits = 0
  for i in 0..n {
    let sample = to_f64(i) / 8.0
    hits += crosses(sample, threshold)
  }
  hits
}
```

The compiler recognizes zero-based, exclusive `Int` ranges. Inputs can
combine the converted index, literals and loop-invariant `F64` values with
addition, subtraction, multiplication or division. The call must have
a static target with by-value parameters and a fixed number of iterations.
Its loop may update private floating-point state before testing an ordered
comparison. The early return and the fallthrough must return opposite bits.

The caller may use `bits = (bits << 1) | crosses(sample, threshold)` or
the equivalent addition. An optional block can add the packed value to a
running sum and reset it at a boundary of 8, 16, 32 or 64 samples. For
example, `if i % 8 == 7 { ... }` flushes a complete byte. The caller retains
control of the final partial byte.

## Limits and validation

- The generated code checks CPU and OS support at runtime. AVX-512F handles
  eight doubles per group and AVX2 handles four. Other CPUs and incomplete
  groups use the original scalar loop.
- Each lane preserves floating-point operation order, including division.
  Returned lanes cannot change their result during later iterations.
  The group stops once all lanes return or the iteration bound is reached.
- Grouped additions retain checked integer overflow. On overflow, execution
  restarts at that group's first scalar iteration to report the original trap.
- Effects, contracts, unsupported expressions, excessive register pressure
  and ranges exceeding the exact integer precision of `F64` keep the scalar
  path. Use `--no-simd` to disable vectorization.

On x86-64 Linux run
`python3 tests/test_loop_simd.py --compiler build/sweat-stage2`.
It compares native and scalar builds with a Python reference across 140
range lengths, checks both vector instruction paths with GNU objdump,
and exercises overflow and executable contracts. When x86-64 user-mode
QEMU is installed, it also runs the same binary on emulated Haswell and
Nehalem CPUs.
