# Exact numbers for Sweat

The `numeric` package supplies signed `BigInt` arithmetic and base-10
`Decimal` values. Values are immutable. Computations use integer limbs
throughout, including parsing, formatting and midpoint comparisons.

Add the package from an application directory. Adjust the relative path to
the Sweat checkout.

```sh
sweat add numeric --path ../../packages/numeric
```

## Compute a total

Parse decimal text directly to retain its exact value and scale. Choose the
rounding mode at the step where the business rule calls for it.

```swt
use numeric (BigInt, Decimal, Rounding)
use std.io (println)

fn main() io {
  let price = Decimal.parse("19.95") else panic("invalid price")
  let rate = Decimal.parse("0.0825") else panic("invalid rate")
  let raw = price.mul(rate) else panic("tax too large")
  let tax = raw.rescale(2usize, Rounding.half_even) else panic("rounding failed")
  let total = price.add(tax) else panic("total too large")
  println(total.to_string()) // 21.60

  let count = BigInt.parse("100000000000000000000") else panic("invalid count")
  let parts = count.div_rem(BigInt.from_int(3)) else panic("division failed")
  println(parts.quotient.to_string()) // 33333333333333333333
  println(parts.remainder.to_string()) // 1
}
```

## Arithmetic

Both types expose `parse`, `from_int`, `to_string`, `is_negative`, `is_zero`,
`neg`, `compare`, `add`, `sub` and `mul`. Comparison returns −1, 0 or 1.
Zero always has a positive sign.

- `BigInt.zero()` constructs zero. `digits()` counts decimal digits. `div` truncates
  toward zero and `rem` has the dividend's sign when nonzero. Use `div_rem`
  for both in one pass.
- `Decimal.from_parts(coefficient, scale)` represents an integer coefficient
  times 10 to the power −scale. The two fields are available through
  `coefficient()` and `scale()`. For example `1.20` has coefficient 120 and
  scale 2. Numeric comparison treats `1.20` and `1.2` as equal.
- Decimal addition and subtraction keep the larger input scale. Multiplication
  adds the scales. All three operations are exact within the package limits.
- `amount.div(divisor, places, mode)` computes the quotient at the requested
  scale. `amount.rescale(places, mode)` changes precision after the decimal
  point. Both make one rounding decision using the exact remainder.

| Rounding mode | Rule when digits are discarded |
|---|---|
| `exact` | Fail on any nonzero discarded digit |
| `toward_zero` | Truncate |
| `away_zero` | Increase the magnitude if inexact |
| `floor` | Round toward negative infinity |
| `ceiling` | Round toward positive infinity |
| `half_even` | Nearest, breaking ties toward an even final digit |
| `half_up` | Nearest, breaking ties away from zero |
| `half_down` | Nearest, breaking ties toward zero |

## Input and resource limits

`BigInt` accepts an optional sign and one or more ASCII digits. `Decimal`
also accepts one decimal point and an optional signed `e` or `E` exponent.
Examples include `.5`, `1.` and `-12.00e-2`. Whitespace, separators and
nonfinite numbers are rejected. Output always uses fixed decimal notation.

Parsing and arithmetic return typed `NumericError` failures. Handle `syntax`,
`limit`, `division_by_zero` and `inexact` with `match` or propagate via `?`.
Limit failures never silently reduce precision.

| Limit | Maximum |
|---|---:|
| Input bytes | `MAX_DIGITS + 16` |
| Input mantissa digits, including leading zeros | 16,384 |
| Result coefficient digits, including retained trailing zeros | 16,384 |
| Fractional digits | 8,192 |
| Absolute input exponent | 24,576 |

Limbs hold nine decimal digits. Addition, scale changes and short division
run in linear time. Schoolbook multiplication and normalized long division
take quadratic time in the worst case. Input sizes and result scales are
checked before expanding powers of ten. The algorithms are variable-time.

Run the package tests and the Python differential suite from the repository root.

```sh
build/sweat-stage2 test packages/numeric
python3 tests/test_numeric.py --compiler build/sweat-stage2
```
