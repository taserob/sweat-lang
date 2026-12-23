#!/usr/bin/env python3
"""Array length, Result ownership, UTF-8 and narrowing on each backend."""

import argparse
import tempfile
from pathlib import Path

from sweat_cases import Cases

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests/fixtures"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--compiler", type=Path, default=ROOT / "build/sweat-stage2")
    with tempfile.TemporaryDirectory() as directory:
        cases = Cases(parser.parse_args().compiler, directory)
        for name in ("core_helpers", "array_length", "json_span_f64"):
            cases.run(FIXTURES / (name + ".swt"))
        # Desktop targets do not have mutable globals for the drop counters.
        cases.run(cases.source("projections", """
use std.core (checked_u16)
fn main() {
  let a = [1, 2, 3]
  let r: Result[Int, String] = Result.ok(3)
  assert a.len() == 3usize && r.ok().is_some() && r.unwrap_or(0) == 3
  assert checked_u16(65536u64).is_none()
}
"""), desktop=True)
        cases.run(cases.source("alias", """
type Pair = [Int; 2]
impl Pair { fn len(ref self) -> USize { 99usize } }
fn main() {
  let t: Pair = [2, 4]
  assert t.len() == 99usize && #t == 2usize
}
"""))
        cases.run(cases.source("words", """
fn replace(inout rows: List[Bytes]) -> U32 {
  rows[0] = b"abcdefgh!"
  for _ in 0..50 { rows.push(b"") }
  0x04030201u32
}
fn main() {
  var rows: List[Bytes] = List.empty()
  rows.push(b"12345678!")
  let old = rows
  rows[0].put_u32(1usize, replace(inout rows))
  let before = rows[0]
  rows[0].fill_u32(0usize, 2usize, 0x11223344u32)
  rows[0].fill_u32(2usize, 0usize, 0u32)
  assert old[0][4] == 53u8 && before[0] == 97u8 && before[4] == 1u8 && before[7] == 4u8
  assert rows[0][0] == 68u8 && rows[0][7] == 17u8 && rows[0][8] == 33u8
}
"""), desktop=True)
        for name, call in [
            ("partial_word", "put_u32(1usize, 1u32)"),
            ("large_index", "put_u32(USize.max, 1u32)"),
            ("large_count", "fill_u32(1usize, USize.max, 1u32)"),
            ("invalid_empty", "fill_u32(USize.max, 0usize, 1u32)"),
        ]:
            cases.run(cases.source(name, 'fn main() { var b = b"1234567"; b.' + call + ' }\n'),
                      panic="out of bounds")
        cases.run(cases.source("index", """
use std.io (println)
fn bad() io -> USize { println("index"); 2usize }
fn main() io {
  let rows = [[1, 2], [3, 4]]
  let _ = rows[bad()].len()
}
"""), stdout="index\n", panic="index out of bounds")
        for name, statement in [
            ("bytes_arg", 'let _ = is_valid_utf8_str(ref b"abc")'),
            ("int_arg", 'let _ = is_valid_utf8_str(ref 7)'),
            ("length_type", 'let x: Int = [1, 2].len()'),
            ("length_arity", 'let _ = [1].len(1usize)'),
            ("ok_arity", 'let _ = Result.ok(1).ok(2)'),
            ("or_arity", 'let _ = Result.ok(1).unwrap_or()'),
            ("fallback_type", 'let _ = Result.ok(1).unwrap_or("x")'),
        ]:
            cases.reject(name, "use std.unicode (is_valid_utf8_str)\nfn main() { " + statement + " }\n", "E0601")
        resource = """
struct Owner { id: Int }
impl Drop for Owner { fn drop(inout self) io {} }
"""
        for name, code, action in [
            ("use_after_ok", "E1044", "let _ = r.ok(); let _ = r.ok()"),
            ("use_after_or", "E1044", "let _ = r.unwrap_or(3); let _ = r.is_ok()"),
            ("borrow_move", "E1044", "let _ = (ref r).ok()"),
            ("fallible_drop", "E0801", "let _ = r.ok()"),
            ("fallible_or", "E0801", "let _ = r.unwrap_or(3)"),
        ]:
            effects = "io" if code == "E1044" else ""
            cases.reject(name, resource + f"fn consume(r: Result[Int, Owner]) {effects} {{ {action} }}\nfn main() {{}}\n", code)
        print("Invalid types, arities, moves and missing cleanup effects rejected")


if __name__ == "__main__":
    main()
