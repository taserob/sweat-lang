#!/usr/bin/env python3
"""Compare observable resource cleanup to nested Python context managers."""

import argparse
from contextlib import ExitStack
from itertools import zip_longest
from pathlib import Path
import tempfile

from test_backends import QEMU, build, run_cmd, run_wasm_wasi


SOURCE = """@forbid(unsafe)
module cleanup
use std.io (print, println)
use std.rt (heap_live_count)

struct Lease { name: String }
impl Drop for Lease {
  fn drop(inout self) io { print(" -{self.name}") }
}

fn acquire(name: String) io -> Lease {
  print(" +{name}")
  Lease(name: name)
}

struct Transaction { row: Int }
impl Enter for Transaction {
  fn enter(inout self) io -> Lease { acquire("cursor{self.row}") }
}
impl Drop for Transaction {
  fn drop(inout self) io { print(" -tx{self.row}") }
}

struct Buffers { source: Lease, destination: Lease }
impl Drop for Buffers {
  fn drop(inout self) io { print(" -pair") }
}
enum Delivery {
  idle
  send(Lease, Lease)
}

fn fields() io {
  let _locks = (acquire("lock1"), acquire("lock2"))
  let _queue = Delivery.send(acquire("q1"), acquire("q2"))
  let _reverse = Buffers(destination: acquire("dst"), source: acquire("src"))
}

fn prepare(row: Int, reject: Bool) io fails String -> Lease {
  let _probe = acquire("probe{row}")
  if reject { fail "prepare{row}" }
  acquire("out{row}")
}

fn batch(action: Int, at: Int) io fails String -> Int {
  let _pool = acquire("pool")
  var total = 0
  with acquire("session") as _ {
    for row in 1..4 {
      with Transaction(row: row) as cursor {
        let selected = row == at
        let _pair = Buffers(
          source: acquire("in{row}"),
          destination: prepare(row, selected && action == 5)?
        )
        if selected {
          if action == 1 { continue }
          if action == 2 { break }
          if action == 3 { return total }
          if action == 4 { fail "reject{row}" }
        }
        print(" save-{cursor.name}")
        total += row
      }
      print(" next{row}")
    }
    print(" end")
  }
  total
}

fn run(action: Int, at: Int) io {
  print("{action}/{at}")
  match batch(action, at) {
    .ok(n) { println(" ok={n}") }
    .err(e) { println(" err={e}") }
  }
}

// Empty success and failed propagation both leave via the same cleanup.
struct Bad { code: Int, detail: String }
struct Report { text: String, code: Int }
impl From[Bad] for Report {
  fn from(e: Bad) -> Report { Report(text: e.detail, code: e.code + 1) }
}
fn mark() io { print(" mark") }
@inline(never)
fn finish(k: Int) io fails Bad {
  let _inner = acquire("inner")
  if k == 0 { return }
  if k == 1 { return () }
  if k == 2 { return mark() }
  if k == 3 { fail Bad(code: k, detail: "bad{k}") }
}
@inline(never)
fn forward(k: Int) io fails Bad {
  let _outer = acquire("outer")
  let _ = finish(k)?
  print(" done")
}
fn convert(k: Int) io fails Report {
  let _guard = acquire("convert")
  let _ = forward(k)?
}
fn test_returns() io {
  for k in 0..5 {
    print("return{k}")
    match convert(k) {
      .ok(_) { println(" ok") }
      .err(e) { println(" {e.text}:{e.code}") }
    }
  }
}

@inline(never)
fn lookup(ok: Bool) -> Option[Int] {
  if ok { return Option.some(17) }
  Option.none
}
@inline(never)
fn read_pair(ref first: Lease, ref second: Lease) io -> Int {
  print(" read-{first.name}-{second.name}")
  23
}
@inline(never)
fn label(ref lease: Lease) -> String { lease.name }
fn test_lazy() io {
  // Reuse the same slots across alternating hits and misses: a stale
  // flag could otherwise drop a previous iteration's fallback twice.
  for k in 0..4 {
    print("lazy{k}")
    let ok = k % 2 == 1
    let x = lookup(ok).unwrap_or(read_pair(acquire("a{k}"), acquire("b{k}")))
    print(" x{x}")
    let name: Option[String] = if ok { Option.some("hit{k}") } else { Option.none }
    let y = name.unwrap_or(label(acquire("fallback{k}")))
    print(" y{y}")
    let z = lookup(ok).unwrap_or(lookup(k == 2) else read_pair(acquire("c"), acquire("d")))
    println(" z{z}")
  }
}

fn main() io {
  print("fields")
  fields()
  println("")
  assert heap_live_count() == 0
  run(0, 0)
  assert heap_live_count() == 0
  for action in 1..6 {
    for at in 1..4 {
      run(action, at)
      assert heap_live_count() == 0
    }
  }
  test_returns()
  assert heap_live_count() == 0
  test_lazy()
  assert heap_live_count() == 0
}

"""


def expected_batch(action, at):
    events = [f"{action}/{at}"]

    def acquire(scope, name):
        events.append("+" + name)
        scope.callback(events.append, "-" + name)

    def execute():
        total = 0
        with ExitStack() as session:
            acquire(session, "pool")
            acquire(session, "session")
            for row in range(1, 4):
                branch = action if row == at else 0
                with ExitStack() as tx:
                    tx.callback(events.append, f"-tx{row}")
                    acquire(tx, f"cursor{row}")
                    acquire(tx, f"in{row}")
                    with ExitStack() as prepare:
                        acquire(prepare, f"probe{row}")
                        if branch == 5:
                            return f"err=prepare{row}"
                        acquire(tx, f"out{row}")
                    # Only a fully initialized pair has its own destructor.
                    tx.callback(events.append, "-pair")
                    if branch == 1:
                        continue
                    if branch == 2:
                        break
                    if branch == 3:
                        return f"ok={total}"
                    if branch == 4:
                        return f"err=reject{row}"
                    events.append(f"save-cursor{row}")
                    total += row
                events.append(f"next{row}")
            events.append("end")
        return f"ok={total}"

    events.append(execute())
    return " ".join(events)


def check(compiler, source, exe, target, mode, expected):
    label = f"{source.name} {target} {mode}"
    result = build(compiler, source, exe, ["--target", target, mode, "--features", "leak-check"])
    if result.returncode:
        raise SystemExit(f"{label} build failed\n{result.stderr}")
    if target == "wasm32":
        result = run_wasm_wasi(str(exe))
    else:
        result = run_cmd([QEMU, exe] if target == "aarch64" else [exe])
    for want, got in zip_longest(expected, result.stdout.splitlines()):
        if got != want:
            raise SystemExit(f"{label} exit {result.returncode}\nexpected {want}\ngot {got}\n{result.stderr}")
    if result.returncode:
        raise SystemExit(f"{label} exit {result.returncode}\n{result.stderr}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", default="build/sweat-stage2")
    args = parser.parse_args()
    # Struct arguments are deliberately out of declaration order. SPEC §14.2
    # applies to the declared fields, including tuples and enum payloads.
    expected = [
        "fields +lock1 +lock2 +q1 +q2 +dst +src -pair -dst -src -q2 -q1 -lock2 -lock1",
        expected_batch(0, 0),
    ]
    expected.extend(expected_batch(action, at) for action in range(1, 6) for at in range(1, 4))
    for k in range(5):
        events = f"return{k} +convert +outer +inner"
        if k == 2:
            events += " mark"
        events += " -inner" + ("" if k == 3 else " done")
        expected.append(events + " -outer -convert " + ("bad3:4" if k == 3 else "ok"))
    for k in range(4):
        if k % 2:
            expected.append(f"lazy{k} x17 yhit{k} z17")
        else:
            expected.append(
                f"lazy{k} +a{k} +b{k} read-a{k}-b{k} -b{k} -a{k} x23"
                f" +fallback{k} -fallback{k} yfallback{k}"
                + (" +c +d read-c-d -d -c z23" if k == 0 else " z17")
            )
    partial = Path(__file__).parent / "fixtures" / "partial_cleanup.swt"
    option = partial.with_name("option_return.swt")
    with tempfile.TemporaryDirectory() as tmp:
        source = Path(tmp) / "cleanup.swt"
        source.write_text(SOURCE)
        for mode in ("--release", "--no-opt"):
            for target in ("x86_64", "aarch64", "wasm32"):
                check(args.compiler, source, Path(tmp) / "cleanup", target, mode, expected)
                check(args.compiler, option, Path(tmp) / "option", target, mode, [])
            # The existing target parity suite runs this fixture on native targets.
            check(args.compiler, partial, Path(tmp) / "partial", "wasm32", mode, [])
    print(f"Passed {len(expected)} cleanup traces, nested options on three targets and Wasm partial initialization in both modes")


if __name__ == "__main__":
    main()
