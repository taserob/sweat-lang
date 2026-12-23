#!/usr/bin/env python3
"""std.collections.BTreeMap regressions (GAP21).

Covers ascending deterministic iteration, the missing-key delete
root-collapse regression (32 ascending keys, remove the largest, then
remove missing keys twice: merges during a failed delete can empty the
root, which must still be collapsed), String keys/values against a
naive sorted-list model, and alias/copy-on-write snapshot stress.

Run with a Sweat compiler:
  python3 test_btree_map.py --compiler /abs/path/to/sweat
"""
import argparse
import tempfile
from pathlib import Path

from test_native_layout import QEMU, ROOT, build, execute, run

SOURCE = r'''module btree_map_fixture

use std.collections (BTreeMap)
use std.io (println)

fn int_entries_ok(ref m: BTreeMap[Int, Int]) -> Bool {
  let es = m.entries()
  if es.len() != m.len() { return false }
  for i in 1usize..es.len() {
    let (pk, pv) = es[i - 1usize]
    let (k, v) = es[i]
    let _ = pv
    let _ = v
    if !(pk < k) { return false }
  }
  true
}

fn opt_int_eq(a: Option[Int], b: Option[Int]) -> Bool {
  match a {
    .some(x) { match b { .some(y) { x == y } .none { false } } }
    .none { match b { .some(y) { let _ = y; false } .none { true } } }
  }
}

fn is_some_int(a: Option[Int], want: Int) -> Bool {
  match a {
    .some(v) { v == want }
    .none { false }
  }
}

// Regression: after the root splits (32 ascending keys), removing the
// largest key leaves both root children at minimum occupancy. A
// missing-key delete then merges them and empties the root; the root
// must collapse even though nothing was removed.
fn section_regression() -> Bool {
  var m: BTreeMap[Int, Int] = BTreeMap.empty()
  for i in 0..32 { let _ = m.insert(i, i * 10) }
  if !is_some_int(m.remove(31), 310) { return false }
  match m.remove(100) {
    .some(v) { let _ = v; return false }
    .none { let _ = 0 }
  }
  match m.remove(-7) {
    .some(v) { let _ = v; return false }
    .none { let _ = 0 }
  }
  if m.len() != 31usize || !int_entries_ok(m) { return false }
  for i in 0..31 {
    if !opt_int_eq(m.get(i), Option.some(i * 10)) { return false }
  }
  if m.contains_key(31) || m.contains_key(100) { return false }
  // Subsequent removes and inserts after the collapsed root.
  if !is_some_int(m.remove(0), 0) { return false }
  if !is_some_int(m.remove(15), 150) { return false }
  if !is_some_int(m.remove(30), 300) { return false }
  match m.remove(15) {
    .some(v) { let _ = v; return false }
    .none { let _ = 0 }
  }
  let _ = m.insert(31, 310)
  let _ = m.insert(100, 1000)
  let _ = m.insert(-5, -50)
  let _ = m.insert(15, 151)
  if m.len() != 32usize || !int_entries_ok(m) { return false }
  if !opt_int_eq(m.get(15), Option.some(151)) { return false }
  if !opt_int_eq(m.get(-5), Option.some(-50)) { return false }
  match m.first_entry() {
    .some(p) { let (k, v) = p; if k != -5 || v != -50 { return false } }
    .none { return false }
  }
  match m.last_entry() {
    .some(p) { let (k, v) = p; if k != 100 || v != 1000 { return false } }
    .none { return false }
  }
  // Drain through first_entry; an uncollapsed empty internal root
  // would surface here as a stale has_root on an empty leaf.
  while !m.is_empty() {
    match m.first_entry() {
      .some(p) {
        let (k, v) = p
        if !opt_int_eq(m.get(k), Option.some(v)) { return false }
        if !is_some_int(m.remove(k), v) { return false }
      }
      .none { return false }
    }
  }
  match m.first_entry() {
    .some(p) { let _ = p; return false }
    .none { let _ = 0 }
  }
  match m.last_entry() {
    .some(p) { let _ = p; return false }
    .none { let _ = 0 }
  }
  if m.entries().len() != 0usize || m.keys().len() != 0usize { return false }
  let _ = m.insert(42, 420)
  if !opt_int_eq(m.get(42), Option.some(420)) { return false }
  if m.len() != 1usize || !int_entries_ok(m) { return false }
  true
}

fn lcg_next(inout s: Int) -> Int {
  s = (1103515245 * s + 12345) % 2147483648
  s
}

// Naive sorted-list String model (independent logic, deliberately O(n)).
fn model_lower_str(ref keys: List[String], key: String) -> USize {
  var i = 0usize
  while i < keys.len() {
    if !(keys[i] < key) { return i }
    i += 1usize
  }
  keys.len()
}

fn list_insert_str(inout xs: List[String], at: USize, value: String) {
  xs.push(value)
  var i = xs.len() - 1usize
  while i > at {
    xs[i] = xs[i - 1usize]
    i -= 1usize
  }
  xs[at] = value
}

fn list_remove_str(inout xs: List[String], at: USize) -> String {
  let old = xs[at]
  var i = at
  while i + 1usize < xs.len() {
    xs[i] = xs[i + 1usize]
    i += 1usize
  }
  xs.truncate(xs.len() - 1usize)
  old
}

fn model_insert_str(inout keys: List[String], inout vals: List[String], key: String, value: String) -> Option[String] {
  let pos = model_lower_str(keys, key)
  if pos < keys.len() && keys[pos] == key {
    let old = vals[pos]
    vals[pos] = value
    return Option.some(old)
  }
  list_insert_str(inout keys, pos, key)
  list_insert_str(inout vals, pos, value)
  Option.none
}

fn model_remove_str(inout keys: List[String], inout vals: List[String], key: String) -> Option[String] {
  let pos = model_lower_str(keys, key)
  if pos >= keys.len() || keys[pos] != key { return Option.none }
  let old = vals[pos]
  let _ = list_remove_str(inout keys, pos)
  let _ = list_remove_str(inout vals, pos)
  Option.some(old)
}

fn opt_str_eq(a: Option[String], b: Option[String]) -> Bool {
  match a {
    .some(x) { match b { .some(y) { x == y } .none { false } } }
    .none { match b { .some(y) { let _ = y; false } .none { true } } }
  }
}

fn section_string_stress() -> Bool {
  var m: BTreeMap[String, String] = BTreeMap.empty()
  var mk: List[String] = List.empty()
  var mv: List[String] = List.empty()
  var s = 20240601
  var op = 0
  while op < 4000 {
    let r = lcg_next(inout s) % 100
    let kn = lcg_next(inout s) % 120
    let key = "acct-{kn}"
    if r < 55 {
      let value = "balance-{op}"
      let got = m.insert(key, value)
      let want = model_insert_str(inout mk, inout mv, key, value)
      if !opt_str_eq(got, want) { return false }
    } else if r < 82 {
      let got = m.remove(key)
      let want = model_remove_str(inout mk, inout mv, key)
      if !opt_str_eq(got, want) { return false }
    } else {
      let pos = model_lower_str(mk, key)
      var want_str: Option[String] = Option.none
      if pos < mk.len() && mk[pos] == key { want_str = Option.some(mv[pos]) }
      if !opt_str_eq(m.get(key), want_str) { return false }
      if m.contains_key(key) != want_str.is_some() { return false }
    }
    op += 1
  }
  if m.len() != mk.len() { return false }
  let ks = m.keys()
  let vs = m.values()
  if ks.len() != mk.len() || vs.len() != mv.len() { return false }
  for i in 0usize..mk.len() {
    if ks[i] != mk[i] || vs[i] != mv[i] { return false }
  }
  true
}

fn str_entries_eq(ref a: List[(String, String)], ref b: List[(String, String)]) -> Bool {
  if a.len() != b.len() { return false }
  for i in 0usize..a.len() {
    let (ka, va) = a[i]
    let (kb, vb) = b[i]
    if ka != kb || va != vb { return false }
  }
  true
}

fn section_alias_cow() -> Bool {
  var base: BTreeMap[String, String] = BTreeMap.empty()
  for i in 0..80 {
    let k = "key-{i}"
    let v = "val-{i}"
    let _ = base.insert(k, v)
  }
  let snap = base.entries()
  // A copied map shares storage copy-on-write; hammering the copy
  // (splits, merges, overwrites) must leave the original intact.
  var copy = base
  for i in 0..80 {
    let k = "key-{i}"
    if i % 2 == 0 {
      let _ = copy.remove(k)
    } else {
      let changed = "changed-{i}"
      let _ = copy.insert(k, changed)
    }
  }
  let _ = copy.insert("zzz-new", "fresh")
  if !str_entries_eq(base.entries(), snap) { return false }
  if base.len() != 80usize { return false }
  // The earlier snapshot is likewise untouched by later map mutation.
  let _ = base.insert("aaa-new", "fresh")
  if snap.len() != 80usize { return false }
  for e in snap {
    let (k, v) = e
    let got = base.get(k)
    var original = true
    if k == "aaa-new" { original = false }
    if original && !opt_str_eq(got, Option.some(v)) { return false }
  }
  // Mutating a returned snapshot list never reaches the map.
  var mutable_snap = base.entries()
  mutable_snap.push((String.from_int(1), "hacked"))
  match base.get("1") {
    .some(v) { let _ = v; return false }
    .none { let _ = 0 }
  }
  // Shared String variables: keys/values compare by content, and
  // rebinding the caller's variables never rewrites stored entries.
  var shared_key = "shared"
  var shared_val = "first"
  let _ = base.insert(shared_key, shared_val)
  shared_key = "other"
  shared_val = "second"
  let _ = base.insert(shared_key, shared_val)
  let prefix = "sha"
  let rebuilt = "{prefix}red"
  match base.get(rebuilt) {
    .some(v) { if v != "first" { return false } }
    .none { return false }
  }
  let _ = base.remove(rebuilt)
  match base.get("other") {
    .some(v) { if v != "second" { return false } }
    .none { return false }
  }
  // A copy of a mutated copy is independent of its source.
  var copy2 = copy
  copy2.clear()
  if copy2.len() != 0usize || copy.is_empty() { return false }
  true
}

fn section_basics() -> Bool {
  var m: BTreeMap[Int, Int] = BTreeMap.empty()
  if !m.is_empty() || m.len() != 0usize { return false }
  match m.get(1) {
    .some(v) { let _ = v; return false }
    .none { let _ = 0 }
  }
  match m.remove(1) {
    .some(v) { let _ = v; return false }
    .none { let _ = 0 }
  }
  match m.insert(5, 50) {
    .some(v) { let _ = v; return false }
    .none { let _ = 0 }
  }
  if !is_some_int(m.insert(5, 55), 50) { return false }
  if m.len() != 1usize || !m.contains_key(5) || m.contains_key(6) { return false }
  m.clear()
  if !m.is_empty() { return false }
  match m.first_entry() {
    .some(p) { let _ = p; return false }
    .none { let _ = 0 }
  }
  let _ = m.insert(9, 90)
  if !opt_int_eq(m.get(9), Option.some(90)) { return false }
  true
}

fn main() io {
  assert section_basics()
  println("BTREE_BASICS_OK")
  assert section_regression()
  println("BTREE_REGRESSION_OK")
  assert section_string_stress()
  println("BTREE_STRING_STRESS_OK")
  assert section_alias_cow()
  println("BTREE_ALIAS_COW_OK")
  println("BTREE_MAP_OK")
}

test "missing-key delete collapses emptied root" {
  assert section_regression()
}

test "string keys and values vs model" {
  assert section_string_stress()
}

test "alias and snapshot independence" {
  assert section_alias_cow()
}

test "empty overwrite and clear basics" {
  assert section_basics()
}
'''


def check_run(p, where):
    assert p.returncode == 0, f"{where} rc={p.returncode}\n{p.stdout}\n{p.stderr}"
    for marker in ("BTREE_BASICS_OK", "BTREE_REGRESSION_OK",
                   "BTREE_STRING_STRESS_OK", "BTREE_ALIAS_COW_OK",
                   "BTREE_MAP_OK"):
        assert marker in p.stdout, f"{marker} missing from:\n{p.stdout}\n{p.stderr}"
    assert "panic" not in (p.stdout + p.stderr), p.stdout + p.stderr


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--compiler", type=Path, default=ROOT / "build/sweat-stage2")
    compiler = ap.parse_args().compiler.resolve()
    with tempfile.TemporaryDirectory(prefix="sweat-btree-map-") as td:
        work = Path(td)
        src = work / "btree_map_fixture.swt"
        src.write_text(SOURCE)

        native = work / "btree-map-x64"
        build(compiler, src, native,
              ["--target", "x86_64-linux", "--no-cache", "--forbid-unsafe", "--release", "--strip"])
        check_run(execute(native, timeout=60), "native x86_64")

        p = run([compiler, "test", src, "--check-leaks", "--no-cache"], timeout=180)
        assert p.returncode == 0, f"leak-checked tests rc={p.returncode}\n{p.stdout}\n{p.stderr}"
        assert "0 failed" in p.stdout, p.stdout + p.stderr
        assert "leak" not in (p.stdout + p.stderr).lower(), p.stdout + p.stderr

        if QEMU and Path(QEMU).exists():
            arm = work / "btree-map-a64"
            build(compiler, src, arm,
                  ["--target", "aarch64-linux", "--no-cache", "--forbid-unsafe", "--release", "--strip"])
            check_run(execute(arm, qemu=True, timeout=120), "aarch64 QEMU")
        else:
            print("SKIP aarch64 execution: qemu-aarch64-static not found")
    print("BTreeMap tests passed")


if __name__ == "__main__":
    main()
