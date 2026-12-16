"""Exercise fixed-array register addressing, checked operations and loop limits."""
import argparse
from pathlib import Path
import subprocess
import tempfile


HEADER = """@forbid(unsafe)
module index_codegen
use std.pqc (sha256_hex)
use std.rt (to_i32, to_int, to_u8, f32_from_bits)
fn bump(inout calls: Int) -> I32 {
  calls += 1
  -21i32
}
fn fill(inout dst: [U8; 256], start: USize) {
  for n in 0usize..22usize {
    let step = 1usize + n * 2usize
    var i = start
    while i < 256usize {
      dst[i] = 3u8
      i += step
    }
  }
}
fn choose(v: I32, lo: I32) -> I32 {
  var r = v
  if lo < 3i32 { r = 8i32 } else { r = 34i32 }
  r
}
fn classify(v: F32) -> Int {
  var score = 0
  if v < 4.0f32 { score += 1 }
  if v <= 4.0f32 { score += 2 }
  if v > 4.0f32 { score += 4 }
  if v >= 4.0f32 { score += 8 }
  score
}
fn update(inout a: [I32; 72], v: I32) -> Int {
  var count = 0
  for i in 0usize..24usize {
    let pos = 3usize * i
    let z = a[pos+2usize]
    var x = a[pos] + z
    var hit = false
    if x < 0i32 || x > 9i32 {
      if x < 0i32 { x = 0i32 } else { x = 9i32 }
      a[pos+2usize] = -z
      hit = true
    }
    a[pos] = x
    if hit { count += 1 }
    a[pos+1usize] = v
  }
  count
}
fn read_at(ref a: [I32; 72], end: USize) -> Int {
  var total = 0
  for i in 0usize..=end { total += to_int(a[i]) }
  total
}
fn scan(inout a: [I32; 24], offset: USize) -> Int {
  var count = 0
  for i in 0usize..6usize {
    if a[i] != 0i32 { continue }
    let j = 7usize + i + offset
    if a[j] != 0i32 { continue }
    let k = 20usize + offset - i
    if a[k] != 0i32 { continue }
    a[j] = 1i32
    a[k] = 1i32
    a[i] = to_i32(i)
    count += 1
  }
  count
}
fn main() io {
"""

VALID = """
  assert sha256_hex("abc") == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
  var cells = [0i32; 24]
  cells[12] = 2i32
  cells[19] = 1i32
  assert scan(inout cells, 1usize) == 4
  assert cells[3] == 3i32 && cells[2] == 0i32
  assert scan(inout cells, 1usize) == 0
  var closed = [1i32; 24]
  assert scan(inout closed, 111usize) == 0
  var calls = 0
  var a = [bump(inout calls); 72]
  assert calls == 1
  assert a[71] == -21i32
  var b = [7u8; 256]
  fill(inout b, 256usize)
  assert b[255] == 7u8
  fill(inout b, 44usize)
  var sum = 0
  for i in 0usize..256usize {
    if b[i] == 3u8 { sum += 1 }
  }
  assert sum == 212
  for i in 0usize..24usize {
    let k = i * 3usize
    a[k] = to_i32(i)
    a[k + 2usize] = -3i32
  }
  assert update(inout a, 77i32) == 14
  assert read_at(a, 71usize) == 2004
  let flags = [true; 16]
  let words = [1234567890123; 16]
  let samples = [4.5f32; 16]
  for k in 0usize..=15usize {
    assert flags[k]
    assert words[k] == 1234567890123
    assert samples[k] == 4.5f32
  }
  assert classify(f32_from_bits(0x7fc00000u32)) == 0
  assert classify(4.0f32) == 10
  assert classify(5.0f32) == 12
  assert choose(100i32, -8i32) == 8i32
  assert choose(100i32, 3i32) == 34i32
  var grid = [0u8; 42]
  for i in 0usize..6usize {
    for j in 0usize..7usize {
      let q = 7usize * i + j
      grid[q] = to_u8(q)
    }
  }
  for i in 0usize..42usize { assert grid[i] == to_u8(i) }
"""

CASES = [
    (VALID, None),
    ("""  var cells = [0i32; 24]
  let _ = scan(inout cells, 111usize)""", "bounds"),
    ("""  var cells = [0i32; 24]
  let _ = scan(inout cells, 18446744073709551615usize)""", "overflow"),
    ("""  var a = [0i32; 72]
  let _ = read_at(a, 72usize)""", "bounds"),
    ("""  var a = [0i32; 72]
  for i in 0usize..=24usize {
    let k = 3usize * i
    a[k] = 1i32
  }""", "bounds"),
    ("""  var a = [0i32; 72]
  a[2] = -2147483647i32 - 1i32
  let _ = update(inout a, 0i32)""", "overflow"),
    ("""  var a = [1i32; 72]
  a[0] = 2147483647i32
  let _ = update(inout a, 0i32)""", "overflow"),
    ("""  var a = [1i32; 72]
  for i in 1usize..3usize {
    let k = 18446744073709551615usize + i
    a[k] = 2i32
  }""", "overflow"),
]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--compiler", required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        src, exe = Path(tmp) / "main.swt", Path(tmp) / "indices"
        for flags in (["--no-opt"], ["--release"], ["--release", "--no-simd"]):
            for i, (body, trap) in enumerate(CASES):
                src.write_text(HEADER + body + "\n}\n")
                subprocess.run([args.compiler, "build", src, "--human", "--no-cache", *flags,
                                "-o", exe], check=True, timeout=30)
                run = subprocess.run([exe], text=True, capture_output=True, timeout=5)
                assert run.returncode == (101 if trap else 0), (flags, i, run)
                assert not trap or trap in run.stderr, (flags, i, run)
    print(f"Fixed-array code generation passed {3 * len(CASES)} cases")


if __name__ == "__main__":
    main()
