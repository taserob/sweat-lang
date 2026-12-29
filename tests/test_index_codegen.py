"""Exercise native array and list addressing, checked operations and loop limits."""
import argparse
from pathlib import Path
import shutil
import subprocess
import tempfile


HEADER = """@forbid(unsafe)
module index_codegen
use std.pqc (sha256_hex)
use std.rt (to_i32, to_int, to_u8, to_usize, f32_from_bits)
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
struct Samples {
  values: List[Int]
  signed: List[I32]
  high: [U32; 3]
  flags: [Bool; 3]
  raw: Bytes
  floats: List[F32]
  doubles: [F64; 3]
}
struct Row { prefix: [U8; 300], samples: Samples }
fn sample() -> Row {
  let s = Samples(values: List.from([11, 23, 35]), signed: List.from([-8i32, -7i32, -6i32]),
                  high: [0xffffffffu32; 3], flags: [true, false, true], raw: Bytes.from_string("aZ!"),
                  floats: List.from([1.25f32, -0.5f32, 2.0f32]), doubles: [3.75; 3])
  Row(prefix: [0u8; 300], samples: s)
}
@inline(never)
fn read_fields(ref row: Row, i: USize) -> Int {
  assert row.samples.signed[i] == to_i32(i) - 8i32
  assert row.samples.high[i] == 0xffffffffu32
  assert row.samples.flags[i] == (i != 1usize)
  assert row.samples.doubles[i] == 3.75
  row.samples.values[i]
}
@inline(never)
fn advance(inout counter: USize) -> USize {
  counter += 1usize
  counter
}
@inline(never)
fn replace(inout values: List[Int]) -> USize {
  values = List.from([44, 55, 66, 77])
  3usize
}
@inline(never)
fn make_row(inout counter: USize) -> Row {
  assert advance(inout counter) == 1usize
  sample()
}
@inline(never)
fn put_narrow(inout a: [I8; 4], inout b: [I16; 4], inout c: [U16; 4], i: USize, x: I8, y: I16, z: U16) {
  a[i] = x
  b[i] = y
  c[i] = z
}
@inline(never)
fn widen(ref a: List[I8], ref b: List[I16], ref c: List[U16], i: USize) -> Int {
  to_int(a[i]) + to_int(b[i]) + to_int(c[i])
}
fn check_narrow() {
  var a = [7i8; 4]
  var b = [13i16; 4]
  var c = [31u16; 4]
  put_narrow(inout a, inout b, inout c, 2usize, -128i8, -32768i16, 65535u16)
  assert to_int(a[2usize]) == -128 && to_int(b[2usize]) == -32768 && to_int(c[2usize]) == 65535
  let la = List.from(a)
  let lb = List.from(b)
  let lc = List.from(c)
  for i in 0usize..4usize {
    let expect = if i == 2usize { 32639 } else { 51 }
    assert widen(la, lb, lc, i) == expect
    assert to_int(a[i]) + to_int(b[i]) + to_int(c[i]) == expect
  }
}
@inline(never)
fn write_fields(inout row: Row, i: USize, value: Int, signed: I32, raw: U8, flag: Bool, x: F32, y: F64) {
  row.samples.values[i] = value
  row.samples.signed[i] = signed
  row.samples.raw[i] = raw
  row.samples.high[i] = 0x80000001u32
  row.samples.flags[i] = flag
  row.samples.floats[i] = x
  row.samples.doubles[i] = y
}
@inline(never)
fn write_narrow(inout xs: List[I8], inout ys: List[I16], i: USize, x: I8, y: I16) {
  xs[i] = x
  ys[i] = y
}
fn check_writes() {
  var row = sample()
  let old = row
  write_fields(inout row, 1usize, 42, -99i32, 255u8, true, 1.5f32, -0.75)
  assert row.samples.values[1usize] == 42 && row.samples.signed[1usize] == -99i32
  assert row.samples.raw[1usize] == 255u8 && row.samples.high[1usize] == 0x80000001u32
  assert row.samples.flags[1usize] && row.samples.floats[1usize] == 1.5f32 && row.samples.doubles[1usize] == -0.75
  assert read_fields(old, 1usize) == 23 && old.samples.raw[1usize] == 90u8 && old.samples.floats[1usize] == -0.5f32
  assert read_fields(row, 2usize) == 35
  var xs = List.from([1i8, 2i8, 3i8])
  var ys = List.from([4i16, 5i16, 6i16])
  let sx = xs
  let sy = ys
  write_narrow(inout xs, inout ys, 1usize, -128i8, -32768i16)
  write_narrow(inout xs, inout ys, 2usize, 127i8, 32767i16)
  assert xs[0usize] == 1i8 && xs[1usize] == -128i8 && xs[2usize] == 127i8
  assert ys[0usize] == 4i16 && ys[1usize] == -32768i16 && ys[2usize] == 32767i16
  assert sx[1usize] == 2i8 && sy[1usize] == 5i16
  var calls = 0usize
  row.samples.values[advance(inout calls)] = to_int(advance(inout calls))
  assert calls == 2usize && row.samples.values[1usize] == 2
}
@inline(never)
fn check_offsets() {
  var grid: List[USize] = List.filled(161usize, USize.max)
  for c in 0usize..7usize {
    for r in 0usize..23usize {
      let pos = c + 7usize * r
      grid[pos] = pos
      assert grid[r * 7usize + c] == pos
      assert grid[c + r * 7usize] == pos
    }
  }
  for i in 0usize..161usize { assert grid[i] == i }
}
@inline(never)
fn copied_index(ref values: List[I8], start: USize, end: USize) -> Int {
  var total = 0
  for i in start..end {
    let k = i
    total += to_int(values[k])
  }
  var check = 0
  var j = start
  while j < end {
    let k = j
    check += to_int(values[k])
    j += 1usize
  }
  assert check == total
  total
}
fn check_index_copies() {
  let values = List.from([-128i8, -2i8, 4i8, 127i8])
  assert copied_index(values, 0usize, 4usize) == 1
  assert copied_index(values, 1usize, 3usize) == 2
  assert copied_index(values, 8usize, 7usize) == 0
  var total = 0
  for i in 0usize..9usize {
    let k = i
    if k == values.len() { break }
    total += to_int(values[k])
  }
  assert total == 1
  var changed = values
  for i in 0usize..4usize {
    let k = i
    if k % 2usize == 0usize { changed[k] = 9i8 }
  }
  assert copied_index(changed, 0usize, 4usize) == 143
  assert copied_index(values, 0usize, 4usize) == 1
}
// Four nested guards keep 15 data pointers active. The innermost
// three-container vector plan must fit as a group or use the checked loop.
@inline(never)
fn nested_slots(end: USize) {
  let a = List.filled(64usize, 1.0)
  let b = List.filled(64usize, 2.0)
  let c = List.filled(64usize, 3.0)
  let d = List.filled(64usize, 4.0)
  var out = List.filled(64usize, 0.0)
  let snapshot = out
  var total = 0.0
  for i in 0usize..2usize {
    total += a[i] + b[i] + c[i] + d[i]
    for j in 0usize..2usize {
      total += a[j] + b[j] + c[j] + d[j]
      for k in 0usize..2usize {
        total += a[k] + b[k] + c[k] + d[k]
        for l in 0usize..2usize {
          total += a[l] + b[l] + c[l]
          for t in 0usize..end { out[t] = a[t] + b[t] }
        }
      }
    }
  }
  assert total == 236.0
  for i in 0usize..64usize {
    let expected = if i < end { 3.0 } else { 0.0 }
    assert out[i] == expected && snapshot[i] == 0.0
  }
}
@inline(never)
fn borrowed_index(i: Int) -> Int {
  var cells = [1, 2, 3, 4, 5, 6, 7, 8]
  let r = ref i
  cells[r] += r
  cells[2]
}
@inline(never)
fn compound(i: Int, n: Int, d: Int) -> Int {
  var cells = [n; 8]
  cells[i] += 1
  cells[i] *= cells[0]
  cells[i] -= i
  cells[i] /= d
  cells[i] %= 7
  cells[i]
}
@inline(never)
fn narrow_compound(i: USize, n: U8, d: Int) -> U8 {
  var cells = [n; 8]
  cells[i] += to_u8(12 / d)
  cells[i]
}
@inline(never)
fn same_index(start: Int, next: Int, n: Int) -> Int {
  var data = [n; 8]
  let peer = [5; 6]
  var i = start
  data[i] = (data[i] + peer[i]) % 101
  i = next
  // The first store's bounds check says nothing about this new index.
  17 - data[i]
}
@inline(never)
fn same_word(i: USize, seed: I32, delta: I32) -> I32 {
  var data = [seed; 8]
  data[i] = delta + data[i]
  data[i]
}
@inline(never)
fn unsigned_word(i: Int, seed: U32, delta: U32) -> U32 {
  var data = [seed; 8]
  data[i] = delta - data[i]
  data[i]
}
// The short array is read only on some paths. A range that exceeds
// its length must still execute earlier iterations and may exit safely.
@inline(never)
fn mixed_range(start: Int, end: Int, stop: Int, seed: Int) -> Int {
  let a = [seed; 8]
  var b = [2; 4]
  var total = 0
  for i in start..end {
    if i == stop { break }
    if i < 0 { continue }
    total += a[i]
    b[i] += i
    total += b[i]
  }
  total
}
@inline(never)
fn prefix_sums() -> Int {
  let s = "abcdefghijklmnopqrstuvwxyz012345"
  var totals = [0; 32]
  var total = 0
  for i in s.len() {
    var part = 0
    // A saved outer index is a strict prefix bound, even on the
    // guarded array path. A full-length vector reduction is incorrect.
    for j in i { part += to_int(s.byte_at(j)) }
    totals[i] = part
    total += totals[i]
  }
  total
}
@inline(never)
fn nested_range(end: Int) -> Int {
  var a = [0; 6]
  let b = [3; 5]
  var total = 0
  for i in 0..end {
    for j in 0..i {
      if j == 1 { continue }
      a[i] += b[j]
    }
    total += a[i]
  }
  total
}
// A completed fill establishes only an upper bound. On entry to the next
// loop its lower bound additionally proves the two shifted indices safe.
@inline(never)
fn shifted_indices(n: Int) -> Int {
  var a = [0; 8]
  for k in 0..n+1 { a[k] = k }
  var total = 0
  for i in 1..=n {
    for j in i..=n { total += a[j-i] }
    total += a[i-1]
  }
  total + a[n]
}
@inline(never)
fn empty_offset(n: Int) -> Int {
  var a = [0; 8]
  for i in 0..=n { a[i] = i }
  var total = 0
  // Unreachable offsets must not overflow the compiler's displacement math.
  for j in 9223372036854775807..=n { total += a[j-9223372036854775807] }
  total
}
@inline(never)
fn partial_fill(n: Int, stop: Int) -> Int {
  var a = [0; 8]
  for i in 1..=n {
    if i == stop { break }
    a[i] = i
  }
  var total = 0
  for j in 1..=n { total += a[j] }
  total
}
@inline(never)
fn changed_endpoint(n: Int) -> Int {
  var a = [0; 8]
  var end = n
  for i in 0..=end { a[i] = i }
  end++
  var total = 0
  for j in 0..=end { total += a[j] }
  total
}
@inline(never)
fn mismatched_start(n: Int) -> Int {
  var a = [0; 8]
  for i in 0..=n { a[i] = i }
  var total = 0
  for j in 1..=n { total += a[j-2] }
  total
}
// The two deferred blocks share the facts before the loop. The temporary
// bound on j while emitting the first store must not replace the fact for z
// saved by the second block, which actually executes first.
@inline(never)
fn deferred_checks(j: Int, x: Int) -> Int {
  var b = [0; 2]
  var a = [0; 8]
  var total = 0
  for i in 0..4 {
    if i == 2 || i == 3 { b[j] = -x }
    let z = 5
    if i == 0 || i == 1 { a[j] = 42 }
    total += z
    if i == 1 { break }
  }
  total + a[0] + b[0]
}
@inline(never)
fn inclusive_steps(n: Int, u: USize) {
  var a = [0; 8]
  for i in 0..=n { a[i] = i }
  var total = 0
  for i in 0..=n {
    if i == n { continue }
    total += a[i]
  }
  assert total == 21
  for i in 0usize..=7usize {
    if i == 7usize { continue }
    total += a[i]
  }
  assert total == 42
  // The guard must still precede the increment at the limit of the type.
  for i in Int.max-1..=Int.max {
    assert i > 0
    total++
  }
  for i in u-1usize..=u {
    assert i > 0usize
    total++
    continue
  }
  assert total == 46
}
fn check_reads() {
  assert mixed_range(-3, 4, 8, 1) == 18
  assert mixed_range(0, Int.max, 3, 1) == 12
  assert mixed_range(5, 5, -1, 1) == 0
  assert nested_range(6) == 33
  assert prefix_sums() == 51947
  assert nested_range(-1) == 0
  assert shifted_indices(0) == 0
  assert shifted_indices(7) == 84
  assert empty_offset(7) == 0
  assert empty_offset(Int.min) == 0
  assert partial_fill(7, 3) == 3
  assert changed_endpoint(6) == 21
  assert deferred_checks(0, 7) == 52
  inclusive_steps(7, USize.max)
  var bytes = [2u8; 8]
  for i in 6..4 { bytes[i] = 1u8 }
  assert bytes[6] == 2u8
  for i in 2..8 { bytes[i] = 9u8 }
  assert bytes[1] == 2u8 && bytes[2] == 9u8 && bytes[7] == 9u8
  assert same_index(5, 5, 104) == 9
  assert same_index(3, 7, -2) == 19
  assert same_word(2usize, -10i32, -12i32) == -22i32
  assert unsigned_word(1, 1u32, 0xffffffffu32) == 0xfffffffeu32
  assert borrowed_index(2) == 5
  assert compound(0, 3, 2) == 1
  assert compound(2, 3, -2) == -5
  assert narrow_compound(7usize, 240u8, 2) == 246u8
  nested_slots(0usize)
  nested_slots(63usize)
  nested_slots(64usize)
  check_index_copies()
  check_offsets()
  check_writes()
  check_narrow()
  var row = sample()
  for i in 0usize..3usize { assert read_fields(row, i) == 11 + to_int(i) * 12 }
  var calls = 0usize
  assert make_row(inout calls).samples.raw[advance(inout calls)] == 33u8
  assert calls == 2usize
  calls = 0usize
  assert row.samples.floats[advance(inout calls)] == -0.5f32 && calls == 1usize
  let snapshot = row
  assert row.samples.values[replace(inout row.samples.values)] == 77
  assert snapshot.samples.values[1usize] == 23
  assert row.samples.values[1usize] == 55
}
fn main() io {
"""

VALID = """
  check_reads()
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

INDEX_ORDER = """module index_order
use std.rt (to_int, addr_of, store_u64)

// The last use of k precedes the equality, which uses caller-saved
// registers. The extra live values force the allocator to use those slots.
@inline(never)
fn pressure(n: Int) -> Int {
  var table = [0; 8]
  for i in 0usize..8usize { table[i] = to_int(i) + 10 }
  let lhs: Option[Int] = Option.some(1)
  let rhs: Option[Int] = Option.some(n)
  let a = n + 1
  let b = n + 2
  let c = n + 3
  var sum = 0
  for i in 0usize..8usize {
    let k = i
    sum += table[k] + to_int(lhs == rhs) + a + a + a + a + b + b + b + b + c + c + c + c
  }
  sum
}

// A payload comparison may mutate the array through a pointer. The left
// operand must already have read the original element when eq runs.
struct Cell { ptr: RawPtr }
impl Eq for Cell {
  fn eq(ref self, ref other: Cell) unsafe -> Bool {
    store_u64(self.ptr, 0usize, 100u64)
    true
  }
}
@inline(never)
fn compare() unsafe -> Int {
  var table = [10; 8]
  let cell = Cell(ptr: addr_of(table[0usize]))
  let a: Option[Cell] = Option.some(cell)
  let b: Option[Cell] = Option.some(cell)
  let x = Box.new(cell)
  let y = Box.new(cell)
  var sum = 0
  for i in 0usize..8usize {
    sum += table[i] + to_int(a == b)
    table[0usize] = 10
    sum += table[i] + to_int(x == y)
  }
  sum
}

// The index call can reuse the argument registers. x is still live until
// the store reads its right operand, even if that is x's final use.
@inline(never)
fn subscript() -> Int {
  var sum = 0
  var i = 0
  while i < 5 { sum += i * 3; i++ }
  sum - sum + 3
}
@inline(never)
fn indexed_store(x: Int) -> Int {
  var t = [0; 16]
  t[subscript()] = x
  t[3] * 100 + t[4]
}
@inline(never)
fn set_index(inout value: Int) -> Int { value = 42; 3 }
@inline(never)
fn changed_store() -> Int {
  var t = [0; 16]
  var x = 7
  t[set_index(inout x)] = x
  t[3]
}
var drops: Int = 0
struct Guard { id: Int }
impl Drop for Guard {
  fn drop(inout self) { drops = drops * 10 + self.id }
}
impl Guard { fn slot(ref self) -> Int { self.id } }
@inline(never)
fn temp_store() -> Int {
  var t = [0; 4]
  t[Guard(id: 1).slot()] = 77
  assert drops == 1
  for i in 2..4 {
    t[Guard(id: i).slot()] = 88
    if i == 2 { assert drops == 12 }
  }
  drops + t[1] + t[3]
}
// The hoisted 64-bit literal must not overwrite any live argument or
// local when a wildcard loop is lowered to register-only steps.
@inline(never)
fn steps(n: Int) -> Int {
  var x = n
  var y = n + 1
  var z = n + 2
  var w = n + 3
  var s = y + z + w
  for _ in 0..n { x = x ^ 4294967296 }
  x + y + z + w + s
}
struct Element { value: Int }
@inline(never)
fn field_store(x: Int) -> Int {
  var t = [Element(value: 1); 8]
  t[subscript()].value += x
  t[3].value
}
@inline(never)
fn float_subscript() -> Int {
  let x = 39.5
  if x > 0.0 { 3 } else { 4 }
}
@inline(never)
fn float_store() -> F64 {
  let x = 55.0
  var t = [0.0; 16]
  t[float_subscript()] = x
  t[3] * 100.0 + t[4]
}
@inline(always)
fn triple(x: Int) -> Int { let result = x * 3; result }
@inline(never)
fn inline_store() -> Int {
  var t = [0; 16]
  var k = 0
  while k < 1 {
    var value = k + 55
    t[triple(1)] = value
    k++
  }
  t[3]
}
// Ordinary compound assignments still consume their destination after
// the RHS call, including when a struct has been split into registers.
struct Pair { a: Int, b: Int }
@inline(never)
fn compound() -> Int {
  var p = Pair(a: 10, b: 1)
  p.a += subscript()
  p.a * 100 + p.b
}
fn main() unsafe {
  assert pressure(1) == 404
  assert compare() == 176
  assert indexed_store(55) == 5500
  assert changed_store() == 42
  assert temp_store() == 288 && drops == 123
  assert steps(0) == 12 && steps(2) == 26 && steps(3) == 4294967329
  assert field_store(900) == 901
  assert float_store() == 5500.0
  assert inline_store() == 55
  assert compound() == 1301
}
"""

# The callee can take the address of an implicit ref. Neither the guarded
# loop nor the arithmetic on an induction variable can assume its old value.
ESCAPED_COUNTER = """module escaped_counter
use std.rt (addr_of, store_u64)
@inline(never)
fn set_index(value: U64, ref i: USize) unsafe {
  store_u64(addr_of(i), 0usize, value)
}
impl USize {
  @inline(never)
  fn change(ref self) unsafe -> USize {
    set_index(0x8000000000000000u64, self)
    0usize
  }
}
@inline(never)
fn run() unsafe -> USize {
  let _data = [1usize; 8]
  var total = 0usize
  for i in 0usize..8usize {
    BODY
  }
  total
}
fn main() { let _ = unsafe { run() } }
"""

ESCAPED_WHILE = """module escaped_while
use std.rt (addr_of, store_u64)
effect Address { fn get() -> RawPtr }
fn save(ref v: Int) -> RawPtr { unsafe { addr_of(v) } }
fn save_mut(inout v: Int) -> RawPtr { unsafe { addr_of(v) } }
impl Int {
  fn saved(ref self) -> RawPtr { save(self) }
}
@inline(never)
fn change(p: RawPtr) { unsafe { store_u64(p, 0usize, 4u64) } }
struct Guard { p: RawPtr }
impl Drop for Guard {
  fn drop(inout self) { change(self.p) }
}
@inline(never)
fn run() unsafe -> Int {
  let a = [1,2,3,4,5,6,7,8]
  var limit = 8
  var i = 0
  var total = 0
  ALIAS
  while i < limit {
    UPDATE
    total += a[i]
    i += 1
  }
  total
}
fn main() { let result = unsafe { run() }; assert result == EXPECTED }
"""

ESCAPED_FIELD = """module escaped_field
use std.rt (addr_of, store_u64, ptr_from_int, f64_bits, to_f64)
struct Cell { value: Int, p: RawPtr }
impl Add for Cell {
  type Output = RawPtr
  fn add(ref self, other: Cell) -> RawPtr { let _ = other; unsafe { addr_of(self.value) } }
}
impl Neg for Cell {
  type Output = RawPtr
  fn neg(ref self) -> RawPtr { unsafe { addr_of(self.value) } }
}
impl Cell {
  fn next(inout self) -> Option[Int] {
    let p = unsafe { addr_of(self.value) }
    self.p = p
    Option.none
  }
}
@inline(never)
fn set(p: RawPtr, value: U64) { unsafe { store_u64(p, 0usize, value) } }
struct Guard { p: RawPtr }
impl Drop for Guard {
  fn drop(inout self) { set(self.p, 4u64) }
}
@inline(never)
fn run() unsafe -> Int {
  var cell = Cell(value: 8, p: ptr_from_int(0usize))
  ALIAS
  let a = [1,2,3,4]
  var total = 0
  var i = 0
  while i < 3 {
    UPDATE
    let v = cell.value
    total += a[i] + v * 100
    i += 1
  }
  total
}
@inline(never)
fn floating() unsafe -> F64 {
  var x = 1.0
  let y = 2.0
  let p = addr_of(x)
  let a = [1,2,3,4]
  var total = 0.0
  var i = 0
  while i < 3 {
    set(p, f64_bits(4.0))
    let d = x + y
    total = total + d + to_f64(a[i])
    i += 1
  }
  total
}
fn main() {
  let v = unsafe { run() }
  let f = unsafe { floating() }
  assert v == EXPECTED && f == 24.0
}
"""

LIST_ALIAS_HELPERS = """module escaped_list
use std.rt (addr_of, store_u64, to_int)
effect Address { fn get() -> RawPtr }
// Shorten a native List[Int] without changing its allocation or capacity.
@inline(never)
fn shorten(p: RawPtr) { unsafe { store_u64(p, 8usize, 1u64) } }
struct Guard { p: RawPtr }
impl Drop for Guard {
  fn drop(inout self) { shorten(self.p) }
}
"""

ESCAPED_LIST = LIST_ALIAS_HELPERS + """@inline(never)
fn run() unsafe -> Int {
  var xs = List.from([10,20,30,40])
  var total = 0
  ALIAS
  LOOP
  total
}
fn main() { let v = unsafe { run() }; assert v == 606 }
"""

HANDLER_ADDRESS = """let p = handle { perform Address.get() } with Address {
    fn get(resume) { let q = unsafe { addr_of(xs) }; resume(q) }
  }"""

# The caller retains a live alias. The callee's loop cannot rely on the
# absence of explicit writes to the ref parameter or local ref binding.
BORROWED_LIST = LIST_ALIAS_HELPERS + """@inline(never)
fn read(MODE xs: List[Int], p: RawPtr) -> Int {
  var total = 0
  LOOP
  total
}
fn main() {
  var xs = List.from([10,20,30,40])
  let p = unsafe { addr_of(xs) }
  let v = read(ARG, p)
  assert v == EXPECTED
}
"""

FIXED_FIELDS = """module fixed_fields
use std.rt (wrapping_add, wrapping_sub, unchecked_sub)
@repr(C, packed)
struct Packet { mark: U8, total: U64, delta: I16, flag: Bool, end: U8 }
@align(64)
struct Wide { a: U64, b: U64 }
@inline(never)
fn revise(inout p: Packet, amount: U64, old: U64) {
  p.total = wrapping_add(p.total, amount)
  p.delta = -257i16
  p.flag = true
  assert old == U64.max && p.total == 1u64
  p.total = wrapping_sub(p.total, amount)
}
@inline(never)
fn verify(ref p: Packet) {
  assert p.mark == 17u8 && p.end == 99u8 && p.total == U64.max
  assert p.delta == -257i16 && p.flag
}
@inline(never)
fn adjust(inout xs: [[U64; 3]; 2]) {
  xs[1][2] = wrapping_add(xs[0][0], 7u64)
  xs[0][1] = xs[1][2]
}
@inline(never)
fn reverse(x: U64, y: U64) -> U64 {
  y = wrapping_sub(x, y)
  unsafe { y = unchecked_sub(y, 1u64) }
  y
}
fn main() {
  var p = Packet(mark: 17u8, total: U64.max, delta: 12i16, flag: false, end: 99u8)
  revise(inout p, 2u64, p.total)
  verify(p)
  let capture = fn() -> U64 { wrapping_add(p.total, 2u64) }
  assert capture() == 1u64
  var wide = Wide(a: U64.max, b: 4u64)
  wide.b = wrapping_add(wide.a, wide.b)
  assert wide.a == U64.max && wide.b == 3u64
  var boxed = Box.new(Wide(a: 12u64, b: 1u64))
  boxed.a = wrapping_sub(boxed.b, boxed.a)
  assert boxed.a == U64.max - 10u64
  assert reverse(0u64, 2u64) == U64.max - 2u64
  var xs = [[U64.max, 2u64, 3u64], [4u64, 5u64, 9u64]]
  adjust(inout xs)
  assert xs[0][0] == U64.max && xs[0][1] == 6u64 && xs[1][2] == 6u64
  var copies = List.from([xs])
  let saved = copies
  let index = 0
  copies[index][1][2] = 17u64
  assert copies[0][1][2] == 17u64 && saved[0][1][2] == 6u64
}
"""

BAD_LITERAL = """module bad_literal
@inline(never)
fn access(inout xs: [U64; 3]) { BODY }
fn main() {
  var xs = [1u64, 2u64, 3u64]
  access(inout xs)
}
"""

BORROWED_VALUES = """module borrowed_values
use std.rt (addr_of, store_u64, f64_bits, to_f64)
struct Cell { value: Int }
@inline(never)
fn set(p: RawPtr, bits: U64) { unsafe { store_u64(p, 0usize, bits) } }
@inline(never)
fn floating(ref x: F64, p: RawPtr) -> F64 {
  let a = [1,2,3,4]
  var i = 0
  var sum = 0.0
  let y = 2.0
  while i < 3 {
    set(p, f64_bits(4.0))
    let d = x + y
    sum = sum + d + to_f64(a[i])
    i++
  }
  sum
}
@inline(never)
fn field() unsafe -> Int {
  var cells = List.from([Cell(value: 8)])
  let r = ref cells[0]
  let p = addr_of(cells[0].value)
  let a = [1,2,3,4]
  var i = 0
  var total = 0
  while i < 3 {
    set(p, 4u64)
    let v = r.value
    total += a[i] + v * 100
    i++
  }
  total
}
fn main() {
  var x = 1.0
  let p = unsafe { addr_of(x) }
  assert floating(x, p) == 24.0
  let v = unsafe { field() }
  assert v == 1206
}
"""

CASES = [
    (VALID, None),
    ("  let _ = shifted_indices(-1)", "bounds"),
    ("  let _ = shifted_indices(8)", "bounds"),
    ("  let _ = shifted_indices(Int.max)", "overflow"),
    ("  let _ = partial_fill(8, 3)", "bounds"),
    ("  let _ = changed_endpoint(7)", "bounds"),
    ("  let _ = mismatched_start(7)", "bounds"),
    ("  let _ = deferred_checks(8, 7)", "bounds"),
    ("  let _ = mixed_range(0, 5, -1, 1)", "bounds"),
    ("  let _ = mixed_range(0, 9, -1, Int.max)", "overflow"),
    ("  let _ = nested_range(7)", "bounds"),
    ("""  let a = [1; 8]
  let b = List.from([1, 2])
  for i in 0usize..3usize { assert a[i] <= b[i] }""", "bounds"),
    ("""  let a = [1; 3]
  for i in -1..3 { let _ = a[i] }""", "bounds"),
    ("  let _ = same_index(-1, 0, Int.max)", "bounds"),
    ("  let _ = same_index(6, 0, Int.max)", "bounds"),
    ("  let _ = same_index(5, 0, Int.max)", "overflow"),
    ("  let _ = same_index(5, 8, 2)", "bounds"),
    ("  let _ = same_word(1usize, 2147483647i32, 1i32)", "overflow"),
    ("  let _ = unsigned_word(2, 2u32, 1u32)", "overflow"),
    ("  let _ = compound(-1, Int.max, 0)", "bounds"),
    ("  let _ = compound(7, Int.max, 0)", "overflow"),
    ("  let _ = compound(2, 3, 0)", "division by zero"),
    ("  let _ = narrow_compound(8usize, 255u8, 0)", "bounds"),
    ("  let _ = narrow_compound(0usize, 255u8, 1)", "overflow"),
    ("  nested_slots(65usize)", "bounds"),
    ("""  let row = sample()
  let bias = USize.max
  for i in 0usize..2usize {
    let _ = row.samples.values[(bias + i * 2usize) & 1usize]
  }""", "overflow"),
    ("""  let xs = List.from([1i8, 2i8])
  let _ = copied_index(xs, 1usize, 3usize)""", "bounds"),
    ("""  let xs = List.from([10, 11])
  var i = 0usize
  while i < 3usize {
    let k = i
    let _ = xs[k]
    i += 2usize
  }""", "bounds"),
    ("""  let xs = List.from([10, 11])
  for i in 0usize..2usize {
    var k = i
    k += 1usize
    let _ = xs[k]
  }""", "bounds"),
    ("""  let xs = List.from([10, 11])
  for i in -1..2 {
    let k = i
    let _ = xs[k]
  }""", "bounds"),
    ("""  let xs = List.from([10, 11])
  for i in 0usize..2usize {
    let k = i + 1usize
    let _ = xs[k]
  }""", "bounds"),
    ("""  var xs = List.from([10, 11])
  for i in 0usize..2usize {
    let k = i
    xs = List.empty()
    let _ = xs[k]
  }""", "bounds"),
    ("""  var row = sample()
  let snapshot = row
  write_fields(inout row, 3usize, 42, 0i32, 0u8, false, 0.0f32, 0.0)
  assert snapshot.samples.values[1usize] == 23""", "bounds"),
    ("""  var row = sample()
  let negative = -1
  write_fields(inout row, to_usize(negative), 42, 0i32, 0u8, false, 0.0f32, 0.0)""", "bounds"),
    ("""  var row = sample()
  row.samples.flags[3usize] = false""", "bounds"),
    ("""  var xs: List[Int] = List.empty()
  xs[0usize] = 9""", "bounds"),
    ("""  let row = sample()
  let _ = read_fields(row, USize.max)""", "bounds"),
    ("""  let row = sample()
  let _ = row.samples.values[3usize]""", "bounds"),
    ("""  let row = sample()
  var index = 2usize
  let _ = row.samples.high[advance(inout index)]""", "bounds"),
    ("""  let row = sample()
  var index = USize.max
  let _ = row.samples.raw[advance(inout index)]""", "overflow"),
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


DESCENDING = """module descending
use std.env (ArgView, arg_view)
use std.io (println)
use std.rt (addr_of, store_u64, to_i16, to_i32, to_int, to_u8, to_u16, to_usize)

@inline(never)
fn backward(start: Int) -> Int {
  let a = [2, 3, 5, 7]
  var j = start
  var v = 0
  while 0 < j && a[j - 1] > 0 {
    v += a[j - 1]
    j--
  }
  v
}
@inline(never)
fn shifted(start: USize) -> Int {
  var a = [1u16; 4]
  var j = start
  var v = 0
  while j >= 2usize && a[j - 2usize] > 0u16 {
    a[j - 2usize] = 3u16
    v += to_int(a[j - 2usize])
    j -= 1usize
  }
  v
}
@inline(never)
fn bytes(s: ArgView, limit: Int) -> Int {
  var a = [0; 16]
  var b = [1; 16]
  var v = 0
  for i in 0..s.size {
    a[s[i] & 15] = s[i]
    b[i] += s[i]
    if limit > s[i] { v += 1 }
  }
  for i in 0..16 { v += a[i] * (i + 1) + b[i] }
  v
}
@inline(never)
fn insert(s: ArgView) -> Int {
  var a = [0; 16]
  for i in 0..s.size {
    var j = i
    while j > 0 && a[j - 1] > s[i] {
      a[j] = a[j - 1]
      j--
    }
    a[j] = s[i]
  }
  var v = 0
  for i in 0..s.size { v += (i + 1) * a[i] }
  v
}
// A copy of i inherits its upper bound. Each decrement needs its own
// positive guard before j may be treated as a nonnegative array index.
@inline(never)
fn copied(mode: Int) -> Int {
  var cells = [2, 3, 5, 7]
  var v = 0
  if mode == 0 {
    for i in 0..4 {
      var j = i
      while 0 != j && cells[j] > 0 { j = j - 1; v += cells[j] }
    }
  } else if mode == 1 {
    for i in 0..2 {
      var j = i
      while j != 0 && cells[j] > 0 {
        j--
        j--
        v += cells[j] // double decrement
      }
    }
  } else if mode == 2 {
    for i in 0..2 {
      var j = i
      while j > 0 {
        for _ in 0..2 { j -= 1 }
        v += cells[j] // repeated step
      }
    }
  } else if mode == 3 {
    for i in 0..2 {
      var j = i
      while j >= 1 {
        while j > 0 { j-- }
        j = j - 1
        v += cells[j] // stale outer guard
      }
    }
  } else if mode == 4 {
    let missing: Option[Bool] = Option.none
    for i in 0..2 {
      var j = i
      while j > 0 && (missing else { j = -1; true }) {
        v += cells[j] // fallback changed j
      }
    }
  } else if mode == 5 {
    for i in 0..2 {
      var j = i
      while 0 < j {
        j--
        if mode == 5 { j-- }
        cells[j] = 9 // conditional decrement
      }
    }
  }
  v
}
@inline(never)
fn guarded(s: ArgView, d: Int) -> Int {
  var v = 0
  for i in 0..s.size {
    if d != 0 && Int.min / d > s[i] { v += 1 }
  }
  v
}
@inline(never)
fn narrow(s: ArgView) -> Int {
  var a = [2u8; 16]
  var v = 0
  for i in 0usize..s.len {
    a[i] *= s.byte_at(i)
    v += to_int(a[i])
  }
  v
}
struct Guard { p: RawPtr }
impl Drop for Guard {
  fn drop(inout self) { unsafe { store_u64(self.p, 0usize, 0u64) } }
}
@inline(never)
fn save(inout x: Int) -> RawPtr { unsafe { addr_of(x) } }
@inline(never)
fn reset(inout x: Int) -> Bool { x = 0; true }
@inline(never)
fn changed(mode: Int, start: Int) -> Int {
  let a = [2, 3, 5, 7]
  let cond: Option[Bool] = Option.none
  if mode == 6 {
    var j = start
    while j > 0 && (cond else { j = 0; true }) { return a[j - 1] }
  } else if mode == 7 {
    var j = start
    while j > 0 && reset(inout j) { return a[j - 1] }
  } else if mode == 8 {
    var j = start
    while j > 0 { if j == 1 { j = 0 }; return a[j - 1] }
  } else if mode == 9 {
    var j = start
    while j > 0 { while j > 0 { j-- }; return a[j - 1] }
  } else if mode == 10 {
    var j = start
    while j > 0 && a[j - 1] > 0 { j-- }
    return a[j - 1]
  } else if mode == 11 {
    var j = start
    let p = save(inout j)
    while j > 0 { if true { let _g = Guard(p: p) }; return a[j - 1] }
  }
  0
}
@inline(never)
fn signed_low(j: Int) -> Int {
  let a = [1; 4]
  if j > 0 && a[
    j - 2
  ] > 0 { return 1 }
  a[
    j - 1
  ]
}
@inline(never)
fn unsigned_low(j: USize) -> Int {
  let a = [1; 4]
  if j > 0usize && a[
    j - 2usize
  ] > 0 { return 1 }
  0
}
@inline(never)
fn extend(inout end: Int) { end++ }
@inline(never)
fn saved_bound(n: Int) -> Int {
  let cells = [2, 3, 5, 7]
  var end = n
  var sum = 0
  for i in 0..end {
    sum += cells[i]
    extend(inout end)
  }
  sum + end
}
@inline(never)
fn shared_bound(n: USize) -> Int {
  var xs = List.from([2, 3, 5, 7])
  let original = xs
  for i in 0usize..n {
    if i == 1usize { continue }
    if i == 3usize { break }
    xs[i] += 10
  }
  var sum = 0
  for i in 0usize..4usize {
    assert original[i] < 10
    sum += xs[i]
  }
  sum
}
@inline(never)
fn triangular(n: Int) -> Int {
  var sum = 0
  for i in 0..n { for j in i..n { sum += j + 1 } }
  for i in 0..=n {
    // The last inner exclusive range is empty.
    for j in i..n { sum += 10 * (j + 1) }
    for j in i..=n { sum += 100 * (j + 1) }
  }
  sum
}
@inline(never)
fn changed_inner(n: Int) -> Int {
  var end = n
  var sum = 0
  for i in 0..end {
    end--
    for j in i..end { sum += j + 1 }
  }
  sum
}
@inline(never)
fn triangular_bytes(s: ArgView) -> Int {
  let n = s.size
  var v = 0
  for i in 0..n {
    for j in i..n { if s[j] != 65 { v++ } }
  }
  v
}
@inline(never)
fn split_bytes(s: ArgView, left: Int) -> Int {
  let right = s.size - left
  var v
  for i in 1..=left {
    for j in 1..=right {
      v += s[i - 1] - s[left + j - 1]
    }
  }
  v
}
@inline(never)
fn split_unsigned(s: ArgView, left: USize) -> Int {
  let right = s.len() - left
  var v
  for i in 1usize..=left {
    for j in 1usize..=right {
      if s.byte_at(i - 1usize) > s.byte_at(j + left - 1usize) { v++ }
    }
  }
  v
}
// A mask or a checked index bounds the input to a cast. Sign extension
// can turn that value into a negative index, including through aliases.
@inline(never)
fn signed_mask(x: Int) -> Int {
  var t = [0u8; 32769]
  t[0] = 11u8
  let i = to_int(to_i16(x & 32768))
  to_int(t[i]) // signed read
}
@inline(never)
fn signed_alias(x: Int) -> Int {
  var t = [0u8; 32769]
  let masked = 32768 & x
  let narrow = to_i16(to_u16(masked))
  let i = to_usize(to_i32(narrow))
  t[i] = 17u8 // signed write
  to_int(t[0])
}
@inline(never)
fn unsigned_mask(x: Int) -> Int {
  var t = [0u8; 32769]
  t[0] = 13u8
  t[32768] = 19u8
  let i = to_int(to_u16(x & 32768))
  let j = to_int(to_i16(to_u8(x & 255)))
  to_int(t[i]) + to_int(t[j])
}
@inline(never)
fn signed_word(x: Int) -> Int {
  let t = [3, 5]
  let i = to_int(to_i32(x & 2147483649))
  t[i] // signed word read
}
fn main() io {
  let mode = (arg_view(1usize) else { return }).parse_int().unwrap_or(-1)
  let n = (arg_view(2usize) else { return }).parse_int().unwrap_or(0)
  let s = arg_view(3usize) else { return }
  let v = match mode {
    0 { backward(n) }
    1 { shifted(to_usize(n)) }
    2 { bytes(s, n) }
    3 { insert(s) }
    4 { guarded(s, n) }
    5 { narrow(s) }
    12 { signed_low(n) }
    13 { unsigned_low(to_usize(n)) }
    14 { saved_bound(n) }
    15 { shared_bound(to_usize(n)) }
    16 { triangular(n) }
    17 { changed_inner(n) }
    18 { triangular_bytes(s) }
    19 { split_bytes(s, n) }
    20 { split_unsigned(s, to_usize(n)) }
    21 { copied(n) }
    22 { signed_mask(n) }
    23 { signed_alias(n) }
    24 { unsigned_mask(n) }
    25 { signed_word(n) }
    _ { changed(mode, n) }
  }
  println("{v}")
}
"""


def test_descending(compiler, src, exe, builds):
    src.write_text(DESCENDING)
    lines = DESCENDING.splitlines()

    def line(needle):
        hit, = [i for i, text in enumerate(lines, 1) if needle in text]
        return hit

    for flags, runner in builds:
        subprocess.run([compiler, "build", src, "--human", "--no-cache", *flags,
                        "-o", exe], check=True, timeout=30)

        def check(mode, n, want, text=b""):
            p = subprocess.run([*runner, exe, str(mode), str(n), text], text=True,
                               capture_output=True, timeout=5)
            assert (p.returncode, p.stdout, p.stderr) == (0, f"{want}\n", ""), (flags, p)

        def trap(mode, n, name, site, text=b"", reason="index out of bounds"):
            p = subprocess.run([*runner, exe, str(mode), str(n), text], text=True,
                               capture_output=True, timeout=5)
            here = f"{src}:{line(site)}"
            caller = line("{ " + name + "(")
            assert (p.returncode, p.stdout, p.stderr) == (101, "",
                f"panic: {reason} at {here} in {name}\n"
                f"  #0 {name} ({here})\n  #1 main ({src}:{caller})\n"), (flags, p)

        for j, want in ((-(1 << 63), 0), (0, 0), (1, 2), (4, 17)):
            check(0, j, want)
        for j in (0, 1, 2, 5):
            check(1, j, max(0, j - 1) * 3)
        trap(0, 5, "backward", "while 0 < j && a[")
        trap(1, 6, "shifted", "while j >= 2usize")
        for s in (b"", b"x", b"cab", b"\x80\xff\x01\x81", b"ABCDEFGHIJKLMNOP"):
            table = [0] * 16
            for byte in s:
                table[byte & 15] = byte
            check(2, 128, sum((i + 1) * b for i, b in enumerate(table)) +
                  sum(s) + 16 + sum(b < 128 for b in s), s)
            check(3, 0, sum((i + 1) * b for i, b in enumerate(sorted(s))), s)
            check(4, 0, 0, s)
        check(4, -1, 0)
        check(5, 0, 2 * 65, b"A")
        trap(2, 0, "bytes", "b[i] += s[i]", b"A" * 17)
        trap(3, 0, "insert", "a[j] = s[i]", b"A" * 17)
        trap(4, -1, "guarded", "if d != 0", b"A", "integer overflow")
        trap(5, 0, "narrow", "a[i] *=", b"\x80", "integer overflow")
        for mode, site in enumerate(("cond else", "reset(inout j)", "if j == 1",
                                     "while j > 0 { while", "    return a[j - 1]", "let _g"), 6):
            trap(mode, 1, "changed", site)
        trap(12, 1, "signed_low", "if j > 0 && a[")
        trap(12, -(1 << 63), "signed_low", "    j - 1", reason="integer overflow")
        trap(13, 1, "unsigned_low", "    j - 2usize", reason="integer overflow")
        # The loop snapshots the original end before the first write.
        for n in (-2, 0, 1, 2, 4):
            count = max(0, n)
            check(14, n, sum([2, 3, 5, 7][:count]) + n + count)
        trap(14, 5, "saved_bound", "sum += cells[i]")
        for n in (0, 1, 2, 3, 4, 5, 12):
            check(15, n, 17 + 10 * ((n >= 1) + (n >= 3)))
        for n in (-5, -1, 0, 1, 2, 7, 10):
            check(16, n, 11 * sum(i*i for i in range(1, n + 1)) +
                  100 * sum(i*i for i in range(1, n + 2)))
            check(17, n, sum(j + 1 for i in range(n) for j in range(i, n - i - 1)))
        # The inner range starts nonempty, but full SIMD batches can
        # leave no scalar tail. A stray iteration would count the NUL.
        for n in (0, 1, 15, 16, 17, 32, 33, 97):
            check(18, n, 0, b"A" * n)
            check(18, n, n*(n + 1)//2, b"B" * n)
        for data in (b"", b"b", b"baca", b"\xff\x80\x01A\x02"):
            for left in range(len(data) + 1):
                pairs = [(x, y) for x in data[:left] for y in data[left:]]
                check(19, left, sum(x - y for x, y in pairs), data)
                check(20, left, sum(x > y for x, y in pairs), data)
            check(19, -1, 0, data)
            check(19, len(data) + 1, 0, data)
        trap(19, -(1 << 63), "split_bytes", "right = s.size - left", b"xy", "integer overflow")
        trap(20, 3, "split_unsigned", "right = s.len() - left", b"xy", "integer overflow")
        check(21, 0, 17)
        for mode, site in enumerate(("double decrement", "repeated step", "stale outer guard",
                                     "fallback changed j", "conditional decrement"), 1):
            trap(21, mode, "copied", site)
        check(22, 32767, 11)
        check(23, 0, 17)
        check(24, 0, 26)
        check(24, 32768, 32)
        check(24, -1, 19)
        check(25, 1, 5)
        for x in (32768, -1):
            trap(22, x, "signed_mask", "// signed read")
            trap(23, x, "signed_alias", "// signed write")
        trap(25, 1 << 31, "signed_word", "// signed word read")
        if flags == ["--release", "--strip"]:
            from test_stack_depth import x64_instructions
            ops = x64_instructions(exe, "backward")
            if ops is not None:
                # Only the accumulation can overflow. The checked access
                # compares j with len+1, without materializing j-1 first.
                assert sum(op[0] == "jo" for op in ops) <= 1, ops
                assert any(op[0].startswith("cmp") and "$0x5," in op[1] for op in ops), ops


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--compiler", required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        src, exe = Path(tmp) / "main.swt", Path(tmp) / "indices"
        builds = [(["--no-opt"], []), (["--release"], []), (["--release", "--strip"], []),
                  (["--release", "--no-simd"], [])]
        qemu = shutil.which("qemu-aarch64") or shutil.which("qemu-aarch64-static")
        if qemu:
            builds.append((["--release", "--target", "aarch64-linux"], [qemu]))
        test_descending(args.compiler, src, exe, builds)
        cases = [(HEADER + body + "\n}\n", trap) for body, trap in CASES]
        cases.append((INDEX_ORDER, None))
        cases.append((FIXED_FIELDS, None))
        for body in ("let _ = xs[3u64]", "xs[0x7fffffffffffffffu64] = 9u64"):
            cases.append((BAD_LITERAL.replace("BODY", body), "bounds"))
        for body, reason in (
            ("set_index(8u64, i); total += _data[i]", "bounds"),
            ("let _ = i.change(); total = i * 2usize", "overflow"),
            ("let _ = i.change; total += _data[i]", "bounds"),
        ):
            cases.append((ESCAPED_COUNTER.replace("BODY", body), reason))
        # Borrowing before the loop can invalidate a cached bound or counter
        # even if the only explicit access in the loop itself is a read.
        for alias, update, answer in (
            ("let p = addr_of(limit)", "let _guard = Guard(p: p)", 10),
            ("let r = ref limit", "change(save(r))", 10),
            ("let p = save(limit)", "change(p)", 10),
            ("let p = save_mut(inout limit)", "change(p)", 10),
            ("let p = limit.saved()", "change(p)", 10),
            ("let p = limit.saved", "change(p)", 10),
            (HANDLER_ADDRESS.replace("addr_of(xs)", "addr_of(limit)"), "change(p)", 10),
            ("let p = save(i)", "if i == 0 { change(p) }", 26),
        ):
            source = ESCAPED_WHILE.replace("ALIAS", alias).replace("UPDATE", update)
            cases.append((source.replace("EXPECTED", str(answer)), None))
        for alias, update, answer in (
            ("let p = addr_of(cell.value)", "let _g = Guard(p: p)", 1606),
            ("let p = cell + cell", "set(p, 4u64)", 1206),
            ("let p = -cell", "set(p, 4u64)", 1206),
            ("for _ in inout cell {}; let p = cell.p", "set(p, 4u64)", 1206),
        ):
            source = ESCAPED_FIELD.replace("ALIAS", alias).replace("UPDATE", update)
            cases.append((source.replace("EXPECTED", str(answer)), None))
        # Handler captures refer to the caller's header. Both the counted
        # loop's fast path and the while loop must recheck the changed list.
        for loop in (
            "for i in 0usize..xs.len { shorten(p); total += xs[i] }",
            "var i = 0; while i < 3 { shorten(p); total += xs[i]; i++ }",
        ):
            cases.append((ESCAPED_LIST.replace("ALIAS", HANDLER_ADDRESS).replace("LOOP", loop), "bounds"))
        loop = """let a = [1,2,3,4]
  var i = 0
  while i < 3 {
    let _g = Guard(p: p)
    let n = to_int(xs.len)
    total += a[i] + n * 100
    i += 1
  }"""
        cases.append((ESCAPED_LIST.replace("ALIAS", "let p = addr_of(xs)").replace("LOOP", loop), None))
        cases.append((BORROWED_VALUES, None))
        for mode, body, answer in (
            ("ref", loop, 606),
            ("ref", "var i = 0usize; while i < xs.len { shorten(p); total += xs[i]; i++ }", 10),
            ("ref", "for i in 0usize..xs.len { shorten(p); total += xs[i] }", None),
            ("inout", "var i = 0; while i < 3 { shorten(p); total += xs[i]; i++ }", None),
        ):
            arg = "inout xs" if mode == "inout" else "xs"
            source = BORROWED_LIST.replace("MODE", mode).replace("ARG", arg).replace("LOOP", body)
            cases.append((source.replace("EXPECTED", str(answer or 0)), "bounds" if answer is None else None))
        for flags, runner in builds:
            for i, (source, trap) in enumerate(cases):
                src.write_text(source)
                subprocess.run([args.compiler, "build", src, "--human", "--no-cache", *flags,
                                "-o", exe], check=True, timeout=30)
                run = subprocess.run([*runner, exe], text=True, capture_output=True, timeout=5)
                assert run.returncode == (101 if trap else 0), (flags, i, run)
                assert not trap or trap in run.stderr, (flags, i, run)
    print(f"Array and list code generation passed {len(builds) * len(cases)} cases")


if __name__ == "__main__":
    main()
