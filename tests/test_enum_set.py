#!/usr/bin/env python3
"""Enum-indexed sets: EnumSet[E, [U64; W]] over an EnumOrdinal impl.

Reflection supplies the variant count; each enum supplies its
dense ordinal match. Values from another enum are type errors,
ordinals at or past the count are refused, sparse wire tags map
to distinct ordinals in caller code, iteration is ascending
across word boundaries, and from_words rejects unknown bits.
"""
import argparse
import json
from pathlib import Path
import subprocess

from sweat_cases import Cases

ROOT = Path(__file__).resolve().parents[1]

CAPS_VARIANTS = "\n".join(f"  cap{i}" for i in range(70))
CAPS_ARMS = "\n".join(f"      .cap{i} {{ {i}usize }}" for i in range(70))
CAP_OF = "\n".join(
    [f"  if ord == {i}usize {{ return Caps.cap{i} }}" for i in range(70)]
)

PRELUDE = f"""
module sets
@forbid(unsafe)
use std.collections (EnumOrdinal, EnumSet)
use std.rt (heap_live_count)

pub enum Mod {{
  shift
  ctrl
  alt
}}
impl EnumOrdinal for Mod {{
  fn ordinal(ref self) -> USize {{
    match self {{
      .shift {{ 0usize }}
      .ctrl {{ 1usize }}
      .alt {{ 2usize }}
    }}
  }}
}}
fn mod_of(ord: USize) -> Mod {{
  if ord == 0usize {{ return Mod.shift }}
  if ord == 1usize {{ return Mod.ctrl }}
  Mod.alt
}}

pub enum Caps {{
{CAPS_VARIANTS}
}}
impl EnumOrdinal for Caps {{
  fn ordinal(ref self) -> USize {{
    match self {{
{CAPS_ARMS}
    }}
  }}
}}
fn cap_of(ord: USize) -> Caps {{
{CAP_OF}
  Caps.cap0
}}

pub enum Broken {{
  only
}}
impl EnumOrdinal for Broken {{
  fn ordinal(ref self) -> USize {{ 99usize }}
}}

var seen: USize = 0usize
"""

FIXTURE = PRELUDE + """
fn core() {
  var mods: EnumSet[Mod, [U64; 1]] = EnumSet.new()
  assert mods.variant_count() == 3usize && mods.capacity_bits() == 64usize
  assert mods.is_empty() && mods.len() == 0usize && !mods.contains(Mod.ctrl)
  assert mods.insert(Mod.ctrl) && mods.insert(Mod.shift) && mods.insert(Mod.ctrl)
  assert mods.len() == 2usize
  assert mods.contains(Mod.shift) && mods.contains(Mod.ctrl) && !mods.contains(Mod.alt)
  assert mods.contains_ord(0usize) && mods.contains_ord(1usize) && !mods.contains_ord(2usize)
  // Ordinals at or past the variant count are refused whole.
  assert !mods.contains_ord(3usize) && !mods.insert_ord(3usize) && !mods.remove_ord(3usize)
  assert !mods.insert_ord(64usize) && !mods.contains_ord(999usize)
  // Toggle reports membership after the flip.
  assert mods.toggle(Mod.alt) && mods.len() == 3usize && mods.contains(Mod.alt)
  assert !mods.toggle(Mod.alt) && mods.len() == 2usize
  assert mods.remove(Mod.shift) && !mods.remove(Mod.shift) && mods.len() == 1usize
  // Set algebra returns fresh sets and leaves both inputs alone.
  var other: EnumSet[Mod, [U64; 1]] = EnumSet.new()
  assert other.insert(Mod.alt) && other.insert(Mod.ctrl)
  let both = mods.union(other)
  assert both.len() == 2usize && both.contains(Mod.ctrl) && both.contains(Mod.alt)
  assert mods.intersect(other).equals(mods)
  assert mods.difference(other).is_empty()
  assert other.difference(mods).contains(Mod.alt)
  assert !mods.equals(other) && mods.equals(mods)
  assert mods.len() == 1usize && other.len() == 2usize
  seen = 0usize
  both.for_each_ord(fn(o: USize) -> Unit { seen = seen * 10usize + o + 1usize })
  assert seen == 23usize
  mods.clear()
  assert mods.is_empty() && !mods.contains(Mod.ctrl)
  // An ordinal impl that leaves the dense range refuses cleanly.
  var broken: EnumSet[Broken, [U64; 1]] = EnumSet.new()
  assert broken.variant_count() == 1usize
  assert !broken.insert(Broken.only) && !broken.contains(Broken.only)
  assert !broken.remove(Broken.only) && !broken.toggle(Broken.only)
  assert broken.is_empty() && broken.len() == 0usize
}

fn wide() {
  var caps: EnumSet[Caps, [U64; 2]] = EnumSet.new()
  assert caps.variant_count() == 70usize && caps.capacity_bits() == 128usize
  assert caps.insert(cap_of(63usize)) && caps.insert(cap_of(64usize))
  assert caps.insert(cap_of(69usize)) && caps.insert(cap_of(0usize))
  assert caps.len() == 4usize
  assert caps.contains(cap_of(63usize)) && caps.contains(cap_of(64usize))
  assert caps.contains(cap_of(69usize)) && !caps.contains(cap_of(62usize))
  assert !caps.insert_ord(70usize) && !caps.contains_ord(70usize)
  assert caps.remove(cap_of(64usize)) && caps.len() == 3usize
  // Deterministic ascending iteration across the word boundary.
  seen = 0usize
  caps.for_each_ord(fn(o: USize) -> Unit { seen = seen * 100usize + o })
  assert seen == 6369usize
  caps.clear()
  assert caps.is_empty()
}

fn main() {
  let live = heap_live_count()
  core()
  wide()
  assert heap_live_count() == live
}

test "enum set core operations" { core() }
test "enum set across word boundaries" { wide() }
"""

WIRE = PRELUDE + """
fn tag_of_ord(ord: USize) -> USize {
  if ord == 0usize { return 3usize }
  if ord == 1usize { return 17usize }
  if ord == 2usize { return 42usize }
  999usize
}
fn ord_of_tag(tag: USize) -> USize {
  if tag == 3usize { return 0usize }
  if tag == 17usize { return 1usize }
  if tag == 42usize { return 2usize }
  999usize
}

fn main() {
  // Sparse wire tags 3, 17 and 42 stay distinct through their
  // dense ordinals; an unknown tag refuses at the boundary.
  var mods: EnumSet[Mod, [U64; 1]] = EnumSet.new()
  assert mods.insert_ord(ord_of_tag(3usize))
  assert mods.insert_ord(ord_of_tag(17usize))
  assert mods.insert_ord(ord_of_tag(42usize))
  assert mods.len() == 3usize
  assert !mods.insert_ord(ord_of_tag(99usize)) && mods.len() == 3usize
  assert tag_of_mod(mods, 42usize)
  let words = mods.to_words()
  assert words.len() == 1usize && words[0usize] == 7u64
  let loaded = EnumSet[Mod, [U64; 1]].from_words(words) else panic("roundtrip")
  assert loaded.equals(mods) && loaded.contains(Mod.alt)
  // Unknown bits and wrong lengths are rejected at the wire.
  assert EnumSet[Mod, [U64; 1]].from_words(List.from([8u64])).is_none()
  assert EnumSet[Mod, [U64; 1]].from_words(List.from([10u64])).is_none()
  assert EnumSet[Mod, [U64; 1]].from_words(List.from([7u64, 0u64])).is_none()
  assert EnumSet[Mod, [U64; 1]].from_words(List.empty()).is_none()
  // Wide sets keep unknown bits out of the second word too.
  var caps: EnumSet[Caps, [U64; 2]] = EnumSet.new()
  assert caps.insert(cap_of(0usize)) && caps.insert(cap_of(63usize))
  assert caps.insert(cap_of(64usize)) && caps.insert(cap_of(69usize))
  let cwords = caps.to_words()
  assert cwords.len() == 2usize
  assert cwords[0usize] == 9223372036854775809u64
  assert cwords[1usize] == 33u64
  let cloaded = EnumSet[Caps, [U64; 2]].from_words(cwords) else panic("wide roundtrip")
  assert cloaded.equals(caps)
  assert EnumSet[Caps, [U64; 2]].from_words(List.from([9223372036854775809u64, 97u64])).is_none()
  assert EnumSet[Caps, [U64; 2]].from_words(List.from([9223372036854775809u64])).is_none()
}

fn tag_of_mod(ref s: EnumSet[Mod, [U64; 1]], tag: USize) -> Bool {
  let ord = ord_of_tag(tag)
  ord < s.variant_count() && s.contains(mod_of(ord)) && tag_of_ord(ord) == tag
}
"""

PANIC_TOO_SMALL = """
module toosmall
@forbid(unsafe)
use std.collections (EnumOrdinal, EnumSet)
pub enum Mod {
  shift
  ctrl
  alt
}
impl EnumOrdinal for Mod {
  fn ordinal(ref self) -> USize {
    match self {
      .shift { 0usize }
      .ctrl { 1usize }
      .alt { 2usize }
    }
  }
}
fn main() {
  var s: EnumSet[Mod, [U64; 0]] = EnumSet.new()
  assert s.is_empty()
}
"""


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--compiler", type=Path, default=ROOT / "build/sweat-stage2")
    with tempfile_dir() as directory:
        cases = Cases(parser.parse_args().compiler, directory)
        fixture = cases.source("enum_set", FIXTURE)
        cases.run(fixture)
        cases.run(cases.source("enum_set_wire", WIRE))
        cases.run(cases.source("enum_set_too_small", PANIC_TOO_SMALL),
                  panic="EnumSet word array cannot hold every variant")
        run = subprocess.run([cases.compiler, "test", fixture, "--check-leaks", "--max-allocs", "0",
                              "--report-allocs", "--format", "json"], cwd=directory, timeout=60,
                             text=True, capture_output=True)
        assert run.returncode == 0, run
        results = json.loads(run.stdout)["tests"]
        assert len(results) == 2 and all(t["allocations"] == 0 for t in results), results

        # A value from another enum cannot enter the set, and an
        # enum without an EnumOrdinal impl cannot name one.
        cases.reject("foreign_value", PRELUDE + """
fn main() {
  var s: EnumSet[Mod, [U64; 1]] = EnumSet.new()
  assert s.insert(Broken.only)
}
""", "E0601")
        cases.reject("missing_impl", PRELUDE + """
pub enum Free {
  one
  two
}
fn main() {
  var s: EnumSet[Free, [U64; 1]] = EnumSet.new()
  assert s.is_empty()
}
""", "E0610", primary_file=Path("<std>/collections.swt"))
        print("EnumSet ordinals, word boundaries, wire rejection and allocation checks passed")


def tempfile_dir():
    import tempfile
    return tempfile.TemporaryDirectory()


if __name__ == "__main__":
    main()
