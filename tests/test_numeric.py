"""Cross-check signed limb arithmetic and decimal rounding against Python oracles."""
import argparse
import decimal
from decimal import Decimal
import json
from pathlib import Path
import random
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
MODES = {
    'toward_zero': decimal.ROUND_DOWN, 'away_zero': decimal.ROUND_UP,
    'floor': decimal.ROUND_FLOOR, 'ceiling': decimal.ROUND_CEILING,
    'half_up': decimal.ROUND_HALF_UP, 'half_down': decimal.ROUND_HALF_DOWN,
    'half_even': decimal.ROUND_HALF_EVEN,
}

PROGRAM = r'''module check_numeric.main

use std.env (args)
use std.fs (read_to_string)
use std.io (println)
use std.rt (to_usize, heap_live_count)
use numeric (BigInt, Decimal, NumericError, Rounding)

fn mode(name: String) -> Rounding {
  if name == "toward_zero" { return Rounding.toward_zero }
  if name == "away_zero" { return Rounding.away_zero }
  if name == "floor" { return Rounding.floor }
  if name == "ceiling" { return Rounding.ceiling }
  if name == "half_up" { return Rounding.half_up }
  if name == "half_down" { return Rounding.half_down }
  if name == "half_even" { return Rounding.half_even }
  Rounding.exact
}

fn evaluate(ref row: List[String]) fails NumericError -> String {
  let op = row[0usize]
  if op == "I" || op == "integer" || op == "add" || op == "mul" {
    let a = BigInt.parse(row[1usize])?
    if op == "integer" { return a.to_string() }
    let b = BigInt.parse(row[2usize])?
    if op == "add" {
      let c = a.add(b)?
      return c.to_string()
    }
    if op == "mul" {
      let c = a.mul(b)?
      return c.to_string()
    }
    let sum = a.add(b)?
    let diff = a.sub(b)?
    let product = a.mul(b)?
    let parts = a.div_rem(b)?
    let q = a.div(b)?
    let r = a.rem(b)?
    assert q.compare(parts.quotient) == 0 && r.compare(parts.remainder) == 0
    return a.to_string() + "|" + b.to_string() + "|" + sum.to_string() + "|" + diff.to_string() + "|" + product.to_string() + "|" + q.to_string() + "|" + r.to_string() + "|" + String.from_int(a.compare(b))
  }
  let a = Decimal.parse(row[1usize])?
  if op == "decimal" { return a.to_string() }
  let b = Decimal.parse(row[2usize])?
  let places = to_usize(row[3usize].parse_u64() else panic("scale"))
  let rounding = mode(row[4usize])
  let q = a.div(b, places, rounding)?
  if op == "div" { return q.to_string() }
  let x = a.rescale(places, rounding)?
  let sum = a.add(b)?
  let diff = a.sub(b)?
  let product = a.mul(b)?
  let again = Decimal.from_parts(a.coefficient(), a.scale())?
  assert again.to_string() == a.to_string()
  a.to_string() + "|" + b.to_string() + "|" + sum.to_string() + "|" + diff.to_string() + "|" + product.to_string() + "|" + x.to_string() + "|" + q.to_string() + "|" + String.from_int(a.compare(b))
}

fn check() io {
  let text = read_to_string(args()[1usize]) else panic("fixture")
  for line in text.split("\n") {
    if line.len() == 0usize { continue }
    let row = line.split("|")
    match evaluate(row) {
      .ok(value) { println(value) }
      .err(e) {
        match e {
          .syntax { println("syntax") }
          .inexact { println("inexact") }
          .division_by_zero { println("division_by_zero") }
          .limit { println("limit") }
        }
      }
    }
  }
}

fn main() io {
  check()
  assert heap_live_count() == 0
}
'''


def fixed(value):
    return format(abs(value) if value.is_zero() else value, 'f')


def fixtures():
    rng = random.Random(0x517EA7)

    def integer(a, b):
        q = abs(a) // abs(b)
        if (a < 0) != (b < 0):
            q = -q
        return (f'I|{a}|{b}', '|'.join(map(str, [
            a, b, a+b, a-b, a*b, q, a-b*q, (a > b) - (a < b),
        ])))

    def whole(digits):
        x = rng.randrange(10**(digits-1), 10**digits)
        return x if rng.getrandbits(1) else -x

    for digits in (1, 8, 9, 10, 17, 18, 19, 27, 28, 40, 81, 128, 255, 512, 1024):
        for _ in range(15):
            yield integer(whole(digits), whole(rng.randrange(1, digits + 3)))
        for delta in (-1, 0, 1):
            yield integer(10**digits + delta, -10**digits)
    radix = 10**9
    for d in (1, radix//2-1, radix//2, radix-1):
        # Equal leading quotient words with a smaller low limb force add-back.
        v = d*radix**2 + (radix-1)*radix + 773
        for q in (radix-1, radix, radix**2 + 53):
            for r in (-1, 0, 1, v-1):
                yield integer(v*q + r, v)
    for a, b in [(0, 1), (0, -1), (-7, 3), (7, -3), (-7, -3), (2**512, 2**256)]:
        yield integer(a, b)

    def dec(a, b, places, name):
        x, y = Decimal(a), Decimal(b)
        rounding = MODES[name]
        unit = Decimal(1).scaleb(-places)
        vals = [x, y, x+y, x-y, x*y, x.quantize(unit, rounding=rounding),
                (x/y).quantize(unit, rounding=rounding)]
        return (f'D|{a}|{b}|{places}|{name}',
                '|'.join(map(fixed, vals)) + '|' + str((x > y) - (x < y)))

    with decimal.localcontext() as ctx:
        ctx.prec = 2048
        for name in MODES:
            for a in ['0', '-0.00', '-0.005', '0.005', '1.225', '1.235', '-1.225',
                      '-1.235', '9.995', '999999999.995', '1.2E-17', '-.1E+1']:
                for b in ['1', '-1', '2', '-2']:
                    yield dec(a, b, 2, name)
            for a in ['-1.500000000000000000', '-1.500000000000000001',
                      '-1.499999999999999999', '0.000000000000000001',
                      '2.500000000000000000000000001', '-0.000000000000000000000000001']:
                yield dec(a, "1", 0, name)
            for _ in range(60):
                a = Decimal(whole(rng.randrange(1, 191))).scaleb(-rng.randrange(101))
                b = Decimal(whole(rng.randrange(1, 101))).scaleb(-rng.randrange(51))
                yield dec(fixed(a), fixed(b), rng.randrange(101), name)
    for raw in ('', '+', '-', ' 5', '1 ', '1e3', '1.2', '0x1f', '123_456'):
        yield 'integer|' + raw, 'syntax'
    for raw in ('', '.', '-.', '.e1', '1.e+', '1e--1', '+', '5.2.3', '1e+2e3',
                'NaN', 'Infinity', ' 7', '1_2', '１２', '1\0.0'):
        yield 'decimal|' + raw, 'syntax'
    for raw in ('+001.200', '.500', '-0.000', '1.', '1e+8', '-12.00e-5', '-.005E+2'):
        yield 'decimal|' + raw, fixed(Decimal(raw))
    yield 'div|1|3|7|exact', 'inexact'
    yield 'div|1|8|3|exact', '0.125'
    yield 'div|1|0|0|floor', 'division_by_zero'
    yield 'I|23|0', 'division_by_zero'
    yield 'div|2|1|8193|floor', 'limit'
    yield 'decimal|1e-8192', '0.' + '0'*8191 + '1'
    yield 'decimal|1e-8193', 'limit'
    yield 'decimal|1e16383', '1' + '0'*16383
    yield 'decimal|1e16384', 'limit'
    yield 'decimal|1e9999999999999999999999999', 'limit'
    nines = '9'*16384
    with decimal.localcontext() as ctx:
        ctx.prec = 32768
        a = Decimal('9' * 8192)
        b = Decimal('12345678' * 1024)
        yield f'mul|{a}|{b}', fixed(a * b)
        product = a * b
        yield f'div|{product}|{a}|0|exact', fixed(b)
        yield f'div|{product}|{b}|0|exact', fixed(a)
    yield 'integer|' + nines, nines
    yield 'integer|' + nines + '9', 'limit'
    yield 'add|' + nines + '|1', 'limit'
    yield 'mul|' + nines + '|2', 'limit'
    yield 'mul|' + nines + '|0', '0'
    yield 'div|' + nines + '|0.1|0|toward_zero', 'limit'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler', type=Path, default=ROOT / 'build/sweat-stage2')
    compiler = parser.parse_args().compiler.resolve()
    cases = list(fixtures())
    with tempfile.TemporaryDirectory(prefix='sweat-numeric-') as tmp:
        work = Path(tmp)
        (work / 'src').mkdir()
        (work / 'src/main.swt').write_text(PROGRAM)
        (work / 'sweat.json').write_text(json.dumps({
            'name': 'check_numeric',
            'dependencies': {'numeric': {'path': str(ROOT / 'packages/numeric')}},
            'lints': {'unsafe': 'forbid', 'unused_must_use': 'deny'}}))
        data = work / 'in.txt'
        data.write_text(''.join(line + '\n' for line, _ in cases))
        exe = work / 'numeric'
        subprocess.run([compiler, 'test', ROOT / 'packages/numeric', '--human'], check=True, timeout=30)
        for flag in ['--release', '--no-opt']:
            subprocess.run([compiler, 'build', ROOT / 'tests/fixtures/decimal_f64.swt',
                            '--no-cache', '--human', '-o', exe, flag], check=True, timeout=60)
            subprocess.run([exe], check=True, timeout=30)
            subprocess.run([compiler, 'build', work, '--no-cache', '--human', '-o', exe, flag],
                           check=True, timeout=60)
            proc = subprocess.run([exe, data], capture_output=True, text=True, timeout=45)
            got = proc.stdout.splitlines()
            assert proc.returncode == 0, (flag, len(got), proc.stderr)
            assert len(got) == len(cases), (flag, len(got), len(cases))
            for actual, (line, expected) in zip(got, cases):
                assert actual == expected, (flag, line[:500], actual[:500], expected[:500])
    print(f'{len(cases)} signed integer and decimal oracle cases passed in both build modes')


if __name__ == '__main__':
    main()
