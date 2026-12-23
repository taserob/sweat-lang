"""Tuple layout, borrow identity, resource cleanup and index diagnostics."""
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
        cases.run(ROOT / "tests/fixtures/tuple_fields.swt")
        cases.run(cases.source("tuple_layout", """
fn f(inout t: (U8, (Int, Bool), U32)) {
  t.1.0 += 5
  t.2 = 14u32
}
fn main() {
  var t = (1u8, (2, true), 3u32)
  f(inout t)
  assert t.0 == 1u8 && t.1.0 == 7 && t.1.1 && t.2 == 14u32
}
"""), desktop=True)
        for index in ("01", "0_1", "1u32", "1f64", "0x1", "18446744073709551616"):
            cases.reject("syntax", f"fn main() {{ let t = (1, 2); let _ = t.{index} }}\n", "E0206")
        for index in ("2", "4294967296", "18446744073709551615"):
            source = f"fn main() {{ let t = ((1, 2), 3); let _ = (t.0.{index}) }}\n"
            span = cases.reject("range", source, "E0601")["primary"]
            assert source[span["start"]["byte"]:span["end"]["byte"]] == index, span
        common = """
struct R { x: Int }
impl Drop for R { fn drop(inout self) {} }
fn both(inout x: Int, inout y: Int) {}
fn borrow(ref x: Int, inout y: Int) {}
fn whole(inout x: (Int, Int), inout y: Int) {}
"""
        for name, code, body in [
            ("same", "E1040", "both(inout t.0.1, inout t.0.1)"),
            ("same_ref", "E1040", "borrow(ref t.0.0, inout t.0.0)"),
            ("ancestor", "E1040", "whole(inout t.0, inout t.0.1)"),
            ("alternate", "E0206", "both(inout t.0.01, inout t.0.1)"),
            ("moved", "E1044", "let r = (1, R(x: 4)); let _ = r.1"),
            ("reused", "E1044", "let r = (1, R(x: 4)); let (_, v) = r; let _ = r.1.x"),
            ("immutable", "E0660", "let p = t; p.0.0 = 2"),
            ("mismatch", "E0601", 't.0.0 = "x"'),
            ("invalid_receiver", "E0601", "let _ = t.1.0"),
            ("ct_type", "E1302", 'let _ = comptime { var p = (1, 2); p.1 = "bad"; p.1 }'),
            ("ct_mut", "E1302", "let _ = comptime { let p = (1, 2); p.1 = 2; p.1 }"),
        ]:
            cases.reject(name, common + "fn main() { var t = ((1, 2), 3); " + body + " }\n", code)
        print("Tuple index spans, spelling, disjointness and ownership checks passed")


if __name__ == "__main__":
    main()
