#!/usr/bin/env python3
"""Inline bounded deques: FixedDeque[[T; N]] mirroring FixedStack and Deque."""
import argparse
import json
from pathlib import Path
import subprocess

from sweat_cases import Cases

ROOT = Path(__file__).resolve().parents[1]

FIXTURE = """
module deques
@forbid(unsafe)
use std.collections (FixedDeque)
use std.rt (heap_live_count)

type Queue = FixedDeque[[Int; 5]]

fn numbers() {
  var q = Queue.new()
  assert q.capacity() == 5usize && q.len() == 0usize && q.is_empty() && !q.is_full()
  assert q.can_accept(5usize) && !q.can_accept(6usize) && q.remaining() == 5usize
  // Repeated wraparound at a non-power-of-two capacity, both ends.
  for round in 1..9 {
    assert q.try_push_back(round * 10)
    assert q.try_push_front(round + 100)
    assert q.pop_front() == Option.some(round + 100)
    assert q.pop_back() == Option.some(round * 10)
    assert q.is_empty() && q.len() == 0usize
  }
  // Fill, wrap the head, and preserve logical order throughout.
  assert q.try_push_back(1) && q.try_push_back(2) && q.try_push_back(3)
  assert q.pop_front() == Option.some(1)
  assert q.try_push_back(4) && q.try_push_back(5) && q.try_push_front(0)
  assert q.is_full() && q.remaining() == 0usize && !q.can_accept(1usize)
  assert q.front() == Option.some(0) && q.back() == Option.some(5)
  assert q.get(1usize) == Option.some(2) && q.get(4usize) == Option.some(5)
  assert q.get(5usize).is_none()
  assert q.push_back_or_return(9) == Option.some(9)
  assert q.push_front_or_return(9) == Option.some(9)
  assert q.pop_back() == Option.some(5) && q.pop_front() == Option.some(0)
  q.clear()
  assert q.is_empty() && q.capacity() == 5usize && q.pop_back().is_none()
  assert q.try_push_back(7) && q.pop_front() == Option.some(7)

  var one: FixedDeque[[Int; 1]] = FixedDeque.new()
  assert one.try_push_front(7) && one.is_full() && !one.try_push_back(8)
  assert one.pop_front() == Option.some(7) && one.is_empty()
  assert one.try_push_back(8) && one.pop_back() == Option.some(8)
  assert one.pop_back().is_none() && one.pop_front().is_none()

  var z: FixedDeque[[Int; 0]] = FixedDeque.new()
  assert z.capacity() == 0usize && z.is_full() && z.is_empty() && z.can_accept(0usize)
  assert !z.try_push_back(1) && !z.try_push_front(2)
  assert z.push_back_or_return(3) == Option.some(3)
  assert z.push_front_or_return(4) == Option.some(4)
  assert z.pop_front().is_none() && z.pop_back().is_none()
  assert z.front().is_none() && z.back().is_none() && z.get(0usize).is_none()

  var nested = FixedDeque[[Option[Int]; 1]].new()
  assert nested.try_push_back(Option.none)
  assert nested.pop_front().is_some() && nested.pop_front().is_none()
}

var log: Int = 0
struct Lease { id: Int }
impl Drop for Lease {
  fn drop(inout self) { log = log * 10 + self.id }
}
type Leases = FixedDeque[[Lease; 2]]

fn ownership() {
  var q = Leases.new()
  assert q.try_push_back(Lease(id: 1)) && q.try_push_front(Lease(id: 2))
  // Logical order is [2, 1]. A refused try_* drops the incoming value.
  assert !q.try_push_back(Lease(id: 3))
  assert log == 3
  // push_*_or_return hands the original resource back instead.
  let refused = q.push_front_or_return(Lease(id: 4)) else panic("expected refusal")
  assert refused.id == 4 && log == 3
  let front = q.pop_front() else panic("missing front lease")
  assert front.id == 2 && q.push_front_or_return(front).is_none()
  let back = q.pop_back() else panic("missing back lease")
  assert back.id == 1 && q.push_back_or_return(refused).is_none()
  // Logical order is now [2, 4]; this refusal drops the moved back value.
  assert !q.try_push_front(back)
  assert log == 31
  // clear drops live values back-to-front, exactly once each.
  q.clear()
  assert log == 3142 && q.is_empty()
}

fn main() {
  let live = heap_live_count()
  numbers()
  ownership()
  assert log == 3142
  assert heap_live_count() == live
}

test "inline integer deque" { numbers() }
test "inline resource deque" {
  ownership()
  assert log == 3142
}
"""

BATCH = """
module batches
@forbid(unsafe)
use std.collections (FixedDeque)

var log: Int = 0
struct Lease { id: Int }
impl Drop for Lease {
  fn drop(inout self) { log = log * 10 + self.id }
}

fn lease_batch() {
  var r: FixedDeque[[Lease; 3]] = FixedDeque.new()
  assert r.try_push_back(Lease(id: 1))
  var leases: List[Lease] = List.empty()
  leases.push(Lease(id: 2))
  leases.push(Lease(id: 3))
  leases.push(Lease(id: 4))
  // Whole-batch refusal: nothing appended, nothing dropped, the
  // original list (all three resources) is returned.
  let refused = r.push_back_all(leases)
  assert refused.len() == 3usize && log == 0 && r.len() == 1usize
  // Park the occupant elsewhere, then the same batch fits whole.
  var parked: FixedDeque[[Lease; 1]] = FixedDeque.new()
  let occupant = r.pop_back() else panic("missing occupant")
  assert occupant.id == 1 && parked.push_back_or_return(occupant).is_none()
  let accepted = r.push_back_all(refused)
  assert accepted.len() == 0usize && log == 0 && r.len() == 3usize
  let a = r.pop_front() else panic("missing a")
  let b = r.pop_front() else panic("missing b")
  let c = r.pop_front() else panic("missing c")
  assert a.id == 2 && b.id == 3 && c.id == 4 && log == 0
  assert r.try_push_back(a) && r.try_push_back(b) && r.try_push_back(c)
  r.clear()
  assert log == 432
  // parked still holds Lease 1, dropped once when this function returns.
}

fn main() {
  // Whole-batch back append, accepted and refused.
  var q: FixedDeque[[Int; 6]] = FixedDeque.new()
  assert q.try_push_back(0)
  let rem = q.push_back_all(List.from([1, 2, 3]))
  assert rem.len() == 0usize && q.len() == 4usize
  assert q.get(1usize) == Option.some(1) && q.back() == Option.some(3)
  let rem2 = q.push_back_all(List.from([7, 8, 9]))
  assert rem2.len() == 3usize && rem2[0usize] == 7 && rem2[2usize] == 9 && q.len() == 4usize
  // Whole-batch front append: values[0] becomes the new front.
  let rem3 = q.push_front_all(List.from([-2, -1]))
  assert rem3.len() == 0usize && q.front() == Option.some(-2)
  assert q.get(1usize) == Option.some(-1) && q.back() == Option.some(3) && q.is_full()
  let rem4 = q.push_front_all(List.from([100]))
  assert rem4.len() == 1usize && q.front() == Option.some(-2)
  // A back batch whose segment wraps past the last slot keeps order.
  var w: FixedDeque[[Int; 5]] = FixedDeque.new()
  assert w.try_push_back(1) && w.try_push_back(2) && w.try_push_back(3)
  assert w.pop_front() == Option.some(1) && w.pop_front() == Option.some(2)
  let wrem = w.push_back_all(List.from([4, 5, 6]))
  assert wrem.len() == 0usize && w.len() == 4usize
  assert w.get(0usize) == Option.some(3) && w.get(1usize) == Option.some(4)
  assert w.get(2usize) == Option.some(5) && w.get(3usize) == Option.some(6)
  // Partial appends by copy report how many fit; the source is kept.
  var p: FixedDeque[[Int; 4]] = FixedDeque.new()
  assert p.try_push_back(5)
  let batch = List.from([6, 7, 8, 9])
  assert p.push_back_upto(batch) == 3usize
  assert p.len() == 4usize && p.back() == Option.some(8) && batch.len() == 4usize
  var pf: FixedDeque[[Int; 4]] = FixedDeque.new()
  assert pf.try_push_back(5)
  assert pf.push_front_upto(batch) == 3usize
  assert pf.front() == Option.some(6) && pf.get(1usize) == Option.some(7)
  assert pf.back() == Option.some(5) && pf.get(3usize) == Option.some(5)
  assert pf.push_back_upto(batch) == 0usize
  lease_batch()
  assert log == 4321
}
"""


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--compiler", type=Path, default=ROOT / "build/sweat-stage2")
    with tempfile_dir() as directory:
        cases = Cases(parser.parse_args().compiler, directory)
        fixture = cases.source("fixed_deque", FIXTURE)
        cases.run(fixture)
        cases.run(cases.source("batch", BATCH))
        cases.run(cases.source("basic", """
use std.collections (FixedDeque)
fn main() {
  var q = FixedDeque[[Int; 3]].new()
  assert q.try_push_back(123)
  let value = q.pop_front() else { panic("missing value") }
  assert value == 123
}
"""), desktop=True)
        run = subprocess.run([cases.compiler, "test", fixture, "--check-leaks", "--max-allocs", "0",
                              "--report-allocs", "--format", "json"], cwd=directory, timeout=60,
                             text=True, capture_output=True)
        assert run.returncode == 0, run
        results = json.loads(run.stdout)["tests"]
        assert len(results) == 2 and all(t["allocations"] == 0 for t in results), results

        prelude = """use std.collections (FixedDeque)
resource struct Lease { id: Int }
fn main() {
  var q = FixedDeque[[Lease; 1]].new()
"""
        for name, action, error in (
            ("private_head", "q.head = 1usize", "E0401"),
            ("private_size", "q.size = 7usize", "E0401"),
            ("reuse", "let x = Lease(id: 3); assert q.try_push_back(x); let _y = x", "E1044"),
            ("wrong", "let _ = q.try_push_back(4)", "E0601"),
        ):
            cases.reject(name, prelude + action + "\n}\n", error)
        # Copying reads (get/front/back/to_list and the partial *_upto
        # appends) cannot consume move-only elements; the generic
        # method is checked when instantiated for this resource.
        for name, action in (
            ("get", "let _x = q.get(0usize)"),
            ("front", "let _x = q.front()"),
            ("back", "let _x = q.back()"),
            ("to_list", "let _x = q.to_list()"),
            ("upto", "let _n = q.push_back_upto(List.from([Lease(id: 9)]))"),
        ):
            cases.reject(name, prelude + action + "\n}\n", "E1044",
                         primary_file=Path("<std>/collections.swt"))
        print("FixedDeque capacity, wraparound, ownership, batch and allocation checks passed")


def tempfile_dir():
    import tempfile
    return tempfile.TemporaryDirectory()


if __name__ == "__main__":
    main()
