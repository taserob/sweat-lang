"""Named enum pattern resolution and String compound assignment."""
import argparse
import tempfile
from pathlib import Path

from sweat_cases import Cases

ROOT = Path(__file__).resolve().parents[1]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--compiler", type=Path, default=ROOT / "build/sweat-stage2")
    with tempfile.TemporaryDirectory() as directory:
        cases = Cases(parser.parse_args().compiler, directory)
        cases.run(ROOT / "tests/fixtures/named_patterns.swt")
        cases.run(ROOT / "tests/fixtures/string_append.swt")
        cases.run(cases.source("append", """
enum Entry { item(n: Int, key: String) }
fn extend(inout name: String) { name += name }
fn main() {
  var name = "a"
  extend(inout name)
  name += "b"
  let result = match Entry.item(n: 4, key: name) { .item(key, n) { key == "aab" && n == 4 } }
  assert result
}
"""), desktop=True)
        cases.run(cases.source("bounds", """
use std.io (println)
fn suffix() io -> String { println("too late"); "x" }
fn main() io { var names: List[String] = List.empty(); names[0] += suffix() }
"""), panic="index out of bounds")
        for n, pat in enumerate(["a, x", "a, a", "a, a: z", "b: x, b: y", "_, a", "1, b", "a"]):
            cases.reject(f"pattern{n}", """
enum P { pair(a: Int, b: Int) }
fn f(p: P) { match p { .pair(""" + pat + """) {} } }
fn main() {}
""", "E0601")
        for n, pat in enumerate(["a: x, b", "x, b: y"]):
            cases.reject(f"positional{n}", """
enum P { pair(Int, Int) }
fn f(p: P) { match p { .pair(""" + pat + """) {} } }
fn main() {}
""", "E0601")
        for name, code, body in [
            ("immutable", "E0660", 'let s = "s"; s += "x"'),
            ("wrong_type", "E0601", 'var s = "s"; s += 1'),
            ("wrong_op", "E0601", 'var s = "s"; s -= "s"'),
            ("ct_immutable", "E1302", 'let _ = comptime { let s = "s"; s += "x"; s }'),
        ]:
            cases.reject(name, "fn main() { " + body + " }\n", code)
        cases.reject("allocation", """
@realtime
fn f(inout s: String) { s += "x" }
fn main() { var s = ""; f(inout s) }
""", "E1901")
        print("Pattern labels, duplicates, mutability, operand types and realtime checked")


if __name__ == "__main__":
    main()
