#!/usr/bin/env python3
"""Inline bounded indexed lists: FixedList[[T; N]] vs FixedDeque and Deque.

FixedList keeps contiguous slots [0, len), so it offers indexed
insert_at and remove_at with an O(n) move-only shift. FixedDeque
keeps O(1) ends through a ring buffer but has no indexed insert
or remove. A growable Deque accepts more than its first capacity
instead of refusing. All three tests below pin those differences
and the shared zero-container-allocation rule.
"""
import argparse
import json
from pathlib import Path
import subprocess

from sweat_cases import Cases

ROOT = Path(__file__).resolve().parents[1]

FIXTURE = """
module lists
@forbid(unsafe)
use std.collections (FixedList)
use std.rt (heap_live_count)

fn numbers() {
  var q: FixedList[[Int; 4]] = FixedList.new()
  assert q.capacity() == 4usize && q.len() == 0usize && q.is_empty() && !q.is_full()
  assert q.can_accept(4usize) && !q.can_accept(5usize) && q.remaining() == 4usize
  assert q.try_push(1) && q.try_push(3)
  // Indexed insertion shifts the tail and preserves order.
  assert q.insert_at_or_return(1usize, 2).is_none()
  assert q.get(0usize) == Option.some(1) && q.get(1usize) == Option.some(2)
  assert q.get(2usize) == Option.some(3) && q.get(3usize).is_none()
  assert q.insert_at_or_return(3usize, 4).is_none() && q.is_full()
  // Full insertion returns the original value and drops nothing.
  assert q.insert_at_or_return(0usize, 9) == Option.some(9)
  assert q.insert_at_or_return(4usize, 9) == Option.some(9)
  assert !q.try_push(9) && !q.try_insert_at(1usize, 9)
  assert q.len() == 4usize && q.front() == Option.some(1) && q.back() == Option.some(4)
  // Ordered removal shifts the tail back toward the front.
  assert q.remove_at(1usize) == Option.some(2)
  assert q.get(1usize) == Option.some(3) && q.get(2usize) == Option.some(4)
  assert q.remove_at(0usize) == Option.some(1)
  assert q.remove_at(2usize).is_none() && q.remove_at(99usize).is_none()
  assert q.front() == Option.some(3) && q.back() == Option.some(4)
  // Index == len appends; index past the back is refused whole.
  assert q.insert_at_or_return(2usize, 5).is_none()
  assert q.insert_at_or_return(9usize, 6) == Option.some(6)
  assert q.replace_at(0usize, 30) == Option.some(3)
  assert q.replace_at(3usize, 60).is_none()
  assert q.pop_back() == Option.some(5)
  q.clear()
  assert q.is_empty() && q.capacity() == 4usize && q.pop_back().is_none()
  assert q.try_push(7) && q.remove_at(0usize) == Option.some(7) && q.is_empty()

  var one: FixedList[[Int; 1]] = FixedList.new()
  assert one.try_insert_at(0usize, 7) && one.is_full()
  assert one.insert_at_or_return(0usize, 8) == Option.some(8)
  assert !one.try_push(8)
  assert one.remove_at(0usize) == Option.some(7) && one.is_empty()

  var z: FixedList[[Int; 0]] = FixedList.new()
  assert z.capacity() == 0usize && z.is_full() && z.is_empty() && z.can_accept(0usize)
  assert z.insert_at_or_return(0usize, 3) == Option.some(3)
  assert !z.try_push(1) && !z.try_insert_at(0usize, 2)
  assert z.remove_at(0usize).is_none() && z.get(0usize).is_none()
  assert z.replace_at(0usize, 4).is_none() && z.front().is_none() && z.back().is_none()

  var nested = FixedList[[Option[Int]; 1]].new()
  assert nested.try_push(Option.none)
  assert nested.remove_at(0usize).is_some() && nested.remove_at(0usize).is_none()
}

var log: Int = 0
struct Lease { id: Int }
impl Drop for Lease {
  fn drop(inout self) { log = log * 10 + self.id }
}
type Leases = FixedList[[Lease; 3]]

fn ownership() {
  var q = Leases.new()
  assert q.try_push(Lease(id: 1)) && q.try_push(Lease(id: 2)) && q.try_push(Lease(id: 3))
  // Full insertion hands the original resource back instead of
  // dropping it; it drops only when this block drops it.
  if true {
    let refused = q.insert_at_or_return(0usize, Lease(id: 4)) else panic("expected refusal")
    assert refused.id == 4 && log == 0
  }
  assert log == 4
  // Ordered removal transfers the middle lease to the caller.
  if true {
    let mid = q.remove_at(1usize) else panic("missing mid lease")
    assert mid.id == 2 && log == 4
  }
  assert log == 42 && q.len() == 2usize
  // Room again: indexed insertion places lease 5 between 1 and 3.
  assert q.try_insert_at(1usize, Lease(id: 5))
  if true {
    let front = q.remove_at(0usize) else panic("missing front lease")
    assert front.id == 1 && log == 42
    assert q.try_push(front)
  }
  // Logical order is [5, 3, 1]. A refused try_* drops lease 6.
  assert !q.try_push(Lease(id: 6)) && log == 426
  // replace_at moves the displaced lease 5 out to the caller.
  if true {
    let previous = q.replace_at(0usize, Lease(id: 7)) else panic("missing previous")
    assert previous.id == 5 && log == 426
  }
  assert log == 4265
  // clear drops live values back-to-front, exactly once each.
  q.clear()
  assert log == 4265137 && q.is_empty()
}

fn lists_copy() {
  var q: FixedList[[Int; 3]] = FixedList.new()
  assert q.try_push(30) && q.try_push(4)
  let all = q.to_list()
  assert all.len() == 2usize && all[0usize] == 30 && all[1usize] == 4
}

fn main() {
  let live = heap_live_count()
  numbers()
  lists_copy()
  ownership()
  assert log == 4265137
  assert heap_live_count() == live
}

test "inline integer list" { numbers() }
test "inline resource list" {
  ownership()
  assert log == 4265137
}
"""

COMPARE = """
module compare
@forbid(unsafe)
use std.collections (Deque, FixedDeque, FixedList)

fn main() {
  // The same end operations give the same logical sequence on all
  // three containers, including as a growable deque absorbs more.
  var list: FixedList[[Int; 3]] = FixedList.new()
  var fixed = FixedDeque[[Int; 3]].new()
  var grown: Deque[Int] = Deque.with_capacity(2usize)
  assert list.try_push(10) && fixed.try_push_back(10)
  grown.push_back(10)
  assert list.try_push(20) && fixed.try_push_back(20)
  grown.push_back(20)
  assert list.try_push(30) && fixed.try_push_back(30)
  grown.push_back(30)
  assert list.front() == fixed.front() && list.back() == fixed.back()
  assert grown.front() == Option.some(10) && grown.back() == Option.some(30)
  // A fourth element: the bounded containers refuse and return
  // the original value; the growable deque grows instead.
  assert list.push_or_return(40) == Option.some(40)
  assert fixed.push_back_or_return(40) == Option.some(40)
  grown.push_back(40)
  assert grown.len() == 4usize && grown.back() == Option.some(40)
  // Indexed work is where the list earns its keep: insert and
  // remove in the middle without rebuilding through a list.
  assert list.remove_at(1usize) == Option.some(20)
  assert list.insert_at_or_return(1usize, 25).is_none()
  assert list.get(1usize) == Option.some(25) && list.get(2usize) == Option.some(30)
  assert fixed.get(1usize) == Option.some(20) && fixed.get(2usize) == Option.some(30)
  assert list.pop_back() == Option.some(30)
  assert fixed.pop_front() == Option.some(10)
  assert list.len() == 2usize && fixed.len() == 2usize
}
"""


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--compiler", type=Path, default=ROOT / "build/sweat-stage2")
    with tempfile_dir() as directory:
        cases = Cases(parser.parse_args().compiler, directory)
        fixture = cases.source("fixed_list", FIXTURE)
        cases.run(fixture)
        cases.run(cases.source("compare", COMPARE))
        cases.run(cases.source("basic", """
use std.collections (FixedList)
fn main() {
  var q = FixedList[[Int; 3]].new()
  assert q.try_insert_at(0usize, 123)

  let value = q.remove_at(0usize) else { panic("missing value") }
  assert value == 123
}
"""), desktop=True)
        run = subprocess.run([cases.compiler, "test", fixture, "--check-leaks", "--max-allocs", "0",
                              "--report-allocs", "--format", "json"], cwd=directory, timeout=60,
                             text=True, capture_output=True)
        assert run.returncode == 0, run
        results = json.loads(run.stdout)["tests"]
        assert len(results) == 2 and all(t["allocations"] == 0 for t in results), results

        prelude = """use std.collections (FixedList)
resource struct Lease { id: Int }
fn main() {
  var q = FixedList[[Lease; 1]].new()
"""
        for name, action, error in (
            ("private_slots", "q.slots = q.slots", "E0401"),
            ("private_size", "q.size = 7usize", "E0401"),
            ("reuse", "let x = Lease(id: 3); assert q.try_push(x); let _y = x", "E1044"),
            ("wrong", "let _ = q.try_push(4)", "E0601"),
        ):
            cases.reject(name, prelude + action + "\n}\n", error)
        # Copying reads (get/front/back/to_list) cannot consume
        # move-only elements; the generic method is checked when
        # instantiated for this resource.
        for name, action in (
            ("get", "let _x = q.get(0usize)"),
            ("front", "let _x = q.front()"),
            ("back", "let _x = q.back()"),
            ("to_list", "let _x = q.to_list()"),
        ):
            cases.reject(name, prelude + action + "\n}\n", "E1044",
                         primary_file=Path("<std>/collections.swt"))
        print("FixedList capacity, indexed order, ownership, comparison and allocation checks passed")


def tempfile_dir():
    import tempfile
    return tempfile.TemporaryDirectory()


if __name__ == "__main__":
    main()
