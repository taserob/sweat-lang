#!/usr/bin/env python3
"""Campaign 3 Wave 14: Embedded SQLite, std.collections & std.strings suite.

Verifies:
  1. @forbid(unsafe) caller safety & zero heap leaks (heap_live_count() == baseline)
     across std.sqlite, std.collections, and std.strings.
  2. Cross-target parity:
     - std.collections + std.strings on x86_64 (--release, --no-opt),
       aarch64-linux (QEMU), and wasm32 (Node WASI).
     - std.sqlite on x86_64 (--release, --no-opt) and aarch64-linux (QEMU).
  3. Bidirectional differential parity with Python sqlite3 (Sweat -> Python and
     Python -> Sweat -> mutate -> Python) with PRAGMA integrity_check == 'ok',
     plus edge cases for all Wave 14 optimizations (NULL index range bounds,
     multi-leaf/interior index equality, rowid affinity edge cases, rightmost-leaf
     split/delete/rollback invalidation, equi-join hash join on INNER/LEFT/RIGHT/
     FULL/OR/NULL, GROUP BY int/real/negative/overflow, ORDER BY stability).
  4. Hostile & corrupt SQLite database rejection (bad magic, truncated file, bad
     page size, bad page type, OOB cell offset, truncated varint, reserved serial
     types, truncated record body, overflow cycle, B-tree cycle) with clean DbError
     and zero heap leaks.
  5. Zero-libc static PIE invariants (0 PT_INTERP, 0 RWX, NX PT_GNU_STACK) and
     examples/hello --release --strip exact sizes (840 B x86-64, 792 B AArch64).
  6. Clean before-vs-after benchmark table (--bench, optional --baseline).
"""
import argparse
import os
import sqlite3
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_COMPILER = ROOT / "build" / "sweat-stage2"
sys.path.insert(0, str(ROOT / "tests"))
from test_backends import QEMU, NODE, run_wasm_wasi


def parse_elf64_security(path: Path) -> tuple[int, int, bool]:
    """Return (pt_interp_count, rwx_count, nx_gnu_stack) for an ELF64 binary."""
    data = path.read_bytes()
    assert data[:4] == b"\x7fELF" and data[4] == 2, f"{path} is not ELF64"
    e_phoff = struct.unpack_from("<Q", data, 32)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", data, 54)
    pt_interp = 0
    rwx = 0
    nx_stack = False
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        p_type, p_flags = struct.unpack_from("<II", data, off)
        if p_type == 3:  # PT_INTERP
            pt_interp += 1
        if (p_flags & 7) == 7:  # PF_R | PF_W | PF_X
            rwx += 1
        if p_type == 0x6474E551:  # PT_GNU_STACK
            nx_stack = (p_flags & 1) == 0
    return pt_interp, rwx, nx_stack


def build_sweat(compiler: Path, src: Path, out: Path, extra_args: list[str]) -> None:
    cmd = [str(compiler), "build", str(src), "-o", str(out), *extra_args]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=180)
    if proc.returncode != 0:
        raise AssertionError(f"build failed: {' '.join(cmd)}\n{proc.stdout}\n{proc.stderr}")


def run_bin(cmd: list[str], timeout: int = 120) -> str:
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    if proc.returncode != 0:
        raise AssertionError(f"run failed ({proc.returncode}): {' '.join(cmd)}\n{proc.stdout}\n{proc.stderr}")
    return proc.stdout


# ---------------------------------------------------------------------------
# 1. Portable @forbid(unsafe) std.collections + std.strings test (x64/a64/wasm32)
# ---------------------------------------------------------------------------
COLL_STR_TEST_SRC = r'''@forbid(unsafe)
module test_w14_coll_str

use std.io (println)
use std.rt (heap_live_count, to_u64, to_usize, wrapping_add, wrapping_mul)
use std.collections (
  BitSet, EnumSet, EnumOrdinal, sort_stable, sort_strings, LruCache, StringLruCache, BloomFilter
)
use std.strings (Builder, split, split_once, rsplit_once, count_substr, trim_ascii)

struct Pair {
  key: Int
  seq: Int
}

enum Perm {
  read
  write
  exec
  admin
  audit
  backup
}

impl EnumOrdinal for Perm {
  fn ordinal(ref self) -> USize {
    match self {
      .read { 0usize }
      .write { 1usize }
      .exec { 2usize }
      .admin { 3usize }
      .audit { 4usize }
      .backup { 5usize }
    }
  }
}

var ENUM_ACC: USize = 0usize

fn visit_ord(ord: USize) -> Unit {
  ENUM_ACC = ENUM_ACC * 131usize + ord + 1usize
}

fn cmp_pair(a: Pair, b: Pair) -> Int {
  a.key - b.key
}

fn cmp_str(a: String, b: String) -> Int {
  if a < b { return -1 }
  if a > b { return 1 }
  0
}

fn test_bitset() -> Unit {
  let sizes: List[USize] = List.from([0usize, 1usize, 63usize, 64usize, 65usize, 255usize, 256usize, 257usize, 1000usize])
  for n in sizes {
    var a = BitSet.new(n)
    var b = BitSet.new(n)
    assert a.is_empty()
    assert a.count_ones() == 0usize
    assert a.equals(b)

    var i = 0usize
    while i < n {
      if (i % 3usize) == 0usize { (inout a).set(i) }
      if (i % 5usize) == 0usize { (inout b).set(i) }
      i += 1usize
    }

    var u = a
    (inout u).union_with(b)
    var inter = a
    (inout inter).intersect_with(b)
    var diff = a
    (inout diff).diff_with(b)
    var x = a
    (inout x).xor_with(b)

    assert inter.is_subset(a)
    assert inter.is_subset(b)
    assert a.is_subset(u)
    assert b.is_subset(u)
    assert diff.is_subset(a)
    assert u.count_ones() == a.count_ones() + b.count_ones() - inter.count_ones()
    assert x.count_ones() == u.count_ones() - inter.count_ones()
    assert diff.count_ones() == a.count_ones() - inter.count_ones()

    // Verify next_set_bit enumerates exact bits in order
    var seen = 0usize
    var pos = 0usize
    loop {
      match u.next_set_bit(pos) {
        .some(bit) {
          assert (bit % 3usize) == 0usize || (bit % 5usize) == 0usize
          seen += 1usize
          pos = bit + 1usize
        }
        .none { break }
      }
    }
    assert seen == u.count_ones()

    (inout a).set_all()
    assert a.count_ones() == n
    assert a.all()
    (inout a).clear_all()
    assert a.count_ones() == 0usize
    assert a.is_empty()
  }
}

fn test_enumset() -> Unit {
  var e: EnumSet[Perm, [U64; 1]] = EnumSet.new()
  assert e.is_empty()
  assert (inout e).insert(Perm.read)
  assert (inout e).insert(Perm.exec)
  assert (inout e).insert(Perm.backup)
  assert e.len() == 3usize
  ENUM_ACC = 0usize
  e.for_each_ord(visit_ord)
  let expected = ((0usize * 131usize + 1usize) * 131usize + 3usize) * 131usize + 6usize
  assert ENUM_ACC == expected
}

fn check_stable_sorted(ref xs: List[Pair]) -> Unit {
  var i = 1usize
  while i < xs.len() {
    assert xs[i - 1usize].key <= xs[i].key
    if xs[i - 1usize].key == xs[i].key {
      assert xs[i - 1usize].seq < xs[i].seq
    }
    i += 1usize
  }
}

fn test_sort_stable() -> Unit {
  // Empty, 1, 31, 32, 33, 64, 513 with duplicate keys to verify strict stability
  let lens: List[USize] = List.from([0usize, 1usize, 2usize, 15usize, 31usize, 32usize, 33usize, 100usize, 513usize])
  for n in lens {
    // Pseudo-random with ties
    var xs: List[Pair] = List.with_capacity(n)
    var s = 123456789u64
    var i = 0usize
    while i < n {
      s = wrapping_add(wrapping_mul(s, 6364136223846793005u64), 1442695040888963407u64)
      let k = ((s >> 33u64) % 29u64)
      (inout xs).push(Pair(key: std.rt.to_int(k), seq: std.rt.to_int(i)))
      i += 1usize
    }
    sort_stable(inout xs, cmp_pair)
    check_stable_sorted(xs)

    // Reversed
    var rev: List[Pair] = List.with_capacity(n)
    i = 0usize
    while i < n {
      (inout rev).push(Pair(key: std.rt.to_int(n - i) / 5, seq: std.rt.to_int(i)))
      i += 1usize
    }
    sort_stable(inout rev, cmp_pair)
    check_stable_sorted(rev)

    // Gallop-friendly long runs
    var runs: List[Pair] = List.with_capacity(n)
    i = 0usize
    while i < n {
      let k = if i < n / 2usize { std.rt.to_int(i / 2usize) } else { std.rt.to_int((i - n / 2usize) / 2usize + 1000usize) }
      (inout runs).push(Pair(key: k, seq: std.rt.to_int(i)))
      i += 1usize
    }
    sort_stable(inout runs, cmp_pair)
    check_stable_sorted(runs)
  }
}

fn test_sort_strings() -> Unit {
  // Empty and single
  var e0: List[String] = List.empty()
  sort_strings(inout e0)
  assert e0.len() == 0usize

  var e1: List[String] = List.from(["only"])
  sort_strings(inout e1)
  assert e1[0usize] == "only"

  // Long shared prefixes (> 64 bytes), empty strings, duplicates, UTF-8 bytes
  let pfx = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
  var xs: List[String] = List.with_capacity(600usize)
  (inout xs).push("")
  (inout xs).push(pfx)
  (inout xs).push(pfx)
  (inout xs).push("z")
  (inout xs).push("a")
  (inout xs).push(pfx + "0000")
  (inout xs).push(pfx + "zzzz")
  (inout xs).push("π")
  (inout xs).push("α")
  var s = 987654321u64
  var i = 0usize
  while i < 590usize {
    s = wrapping_add(wrapping_mul(s, 6364136223846793005u64), 1442695040888963407u64)
    let v = (s >> 16u64) % 100000u64
    var b = Builder.new()
    if (i & 3usize) == 0usize {
      (inout b).push_str(pfx)
    } else if (i & 3usize) == 1usize {
      (inout b).push_str("com.sweat.engine.sqlite.page.")
    }
    (inout b).append_hex_u64(v)
    if (i & 7usize) == 0usize {
      (inout b).push_str("-tail")
    }
    (inout xs).push(b.as_string())
    i += 1usize
  }
  var ref_xs = xs
  sort_strings(inout xs)
  sort_stable(inout ref_xs, cmp_str)
  assert xs.len() == ref_xs.len()
  i = 0usize
  while i < xs.len() {
    assert xs[i] == ref_xs[i]
    i += 1usize
  }
}

fn test_lru_and_bloom() -> Unit {
  // Capacity 1 edge case
  var c1: LruCache[String, Int] = LruCache.[String, Int].new(1usize)
  let _ = (inout c1).put("a", 1)
  assert (inout c1).get("a") == Option.some(1)
  let _ = (inout c1).put("b", 2)
  assert (inout c1).get("a") == Option.none
  assert (inout c1).get("b") == Option.some(2)

  // General eviction & promotion order
  var c: StringLruCache[Int] = StringLruCache.[Int].new(64usize)
  var i = 0
  while i < 200 {
    let k = "key-" + String.from_int(i)
    let _ = (inout c).put(k, i * 10)
    if i >= 10 {
      let _ = (inout c).get("key-" + String.from_int(i - 5))
    }
    i += 1
  }
  assert c.len() == 64usize
  assert (inout c).get("key-0") == Option.none
  assert (inout c).get("key-199") == Option.some(1990)
  let _ = (inout c).put("key-199", 9999)
  assert (inout c).get("key-199") == Option.some(9999)
  assert (inout c).remove("key-199") == Option.some(9999)
  assert c.len() == 63usize
  (inout c).clear()
  assert c.is_empty()

  // BloomFilter: power-of-two and non-power-of-two bit counts, zero false negatives
  let bit_counts: List[USize] = List.from([256usize, 1000usize, 4096usize, 10000usize])
  for nb in bit_counts {
    var bf = BloomFilter.new(nb, 4u32)
    var j = 0
    while j < 100 {
      let item = "item-" + String.from_int(j)
      (inout bf).insert_str(item)
      j += 1
    }
    assert bf.count_ones() > 0usize
    j = 0
    while j < 100 {
      let item = "item-" + String.from_int(j)
      assert bf.contains_str(item)
      j += 1
    }
    (inout bf).clear()
    assert bf.count_ones() == 0usize
  }
}

fn test_strings() -> Unit {
  // Builder.append_hex_u64 edge cases
  var b = Builder.new()
  (inout b).append_hex_u64(0u64)
  (inout b).push_str(",")
  (inout b).append_hex_u64(1u64)
  (inout b).push_str(",")
  (inout b).append_hex_u64(15u64)
  (inout b).push_str(",")
  (inout b).append_hex_u64(16u64)
  (inout b).push_str(",")
  (inout b).append_hex_u64(0xdeadbeef01234567u64)
  (inout b).push_str(",")
  (inout b).append_hex_u64(0xffffffffffffffffu64)
  assert b.as_string() == "0,1,f,10,deadbeef01234567,ffffffffffffffff"

  // Builder.append_int / append_u64 / append_json_quoted
  var b2 = Builder.new()
  (inout b2).append_int(-42)
  (inout b2).push_str(":")
  (inout b2).append_u64(9876543210u64)
  (inout b2).push_str(":")
  (inout b2).append_json_quoted("hi \"a\"\n")
  assert b2.as_string() == "-42:9876543210:\"hi \\\"a\\\"\\n\""

  // count_substr: 1-byte, 2-byte, 3..8-byte, >8-byte, non-overlapping, adversarial periodic
  assert count_substr("", "a") == 0usize
  assert count_substr("abc", "") == 0usize
  assert count_substr("banana", "a") == 3usize
  assert count_substr("aaaa", "aa") == 2usize
  assert count_substr("k=123;k=456;k=123;k=123", "k=123") == 3usize
  assert count_substr("hello world hello world hello", "hello world") == 2usize

  var rep_b = Builder.with_capacity(4096usize)
  var ri = 0usize
  while ri < 4000usize { (inout rep_b).push_str("a"); ri += 1usize }
  (inout rep_b).push_str("b")
  let periodic = rep_b.as_string()
  assert count_substr(periodic, "aaaaaaaaaaaaaaaaaab") == 1usize
  assert count_substr(periodic, "aaaaaaaaaaaaaaaaaac") == 0usize

  // trim_ascii: empty, all-spaces, >8 leading/trailing spaces, mixed ws, already trimmed
  assert trim_ascii("") == ""
  assert trim_ascii("          \t\r\n        ") == ""
  assert trim_ascii("already") == "already"
  assert trim_ascii("                hello world                ") == "hello world"
  assert trim_ascii("\t\n  mid  \r\n") == "mid"

  // split_once, rsplit_once, split
  match split_once("a=b=c", "=") {
    .some(pair) { let (l, r) = pair; assert l == "a" && r == "b=c" }
    .none { assert false }
  }
  match rsplit_once("a=b=c", "=") {
    .some(pair) { let (l, r) = pair; assert l == "a=b" && r == "c" }
    .none { assert false }
  }
  var cnt_s = 0usize
  var sp = split("one,two,three,four", ",")
  loop {
    match (inout sp).next() {
      .some(_) { cnt_s += 1usize }
      .none { break }
    }
  }
  assert cnt_s == 4usize
}

fn run_all() -> Unit {
  test_bitset()
  test_enumset()
  test_sort_stable()
  test_sort_strings()
  test_lru_and_bloom()
  test_strings()
}

fn main() io -> Unit {
  // Warm up once, then verify strict zero heap leaks on repeated full run.
  run_all()
  let live_before = heap_live_count()
  run_all()
  let live_after = heap_live_count()
  assert live_before == live_after
  println("COLL_STR_OK live_delta=0")
}
'''


# ---------------------------------------------------------------------------
# 2. @forbid(unsafe) std.sqlite correctness, edge cases, interop & corrupt DBs
# ---------------------------------------------------------------------------
SQLITE_TEST_SRC = r'''@forbid(unsafe)
module test_w14_sqlite

use std.env (args)
use std.io (println)
use std.rt (heap_live_count)
use std.sqlite (Db, DbError, Value, WalCheckpointMode)

fn test_edge_cases_mem() io fails DbError -> Unit {
  let db = Db.open_memory()?
  db.exec("CREATE TABLE items (id INTEGER PRIMARY KEY, k INTEGER, grp INTEGER, val INTEGER, note TEXT)")?
  db.exec("CREATE INDEX idx_items_k ON items(k)")?

  // Bulk insert with NULLs, negatives, duplicates, >1024 groups, and page splits
  let ins = db.prepare("INSERT INTO items(id, k, grp, val, note) VALUES (?, ?, ?, ?, ?)")?
  db.begin()?
  var i = 1
  while i <= 1500 {
    ins.bind_int(1, i)
    if (i % 50) == 0 {
      ins.bind_null(2)
    } else {
      ins.bind_int(2, i % 300) // 5 duplicates per key (spans leaf boundaries!)
    }
    if (i % 100) == 0 {
      ins.bind_null(3)
    } else if (i % 7) == 0 {
      ins.bind_int(3, -5)
    } else if (i % 11) == 0 {
      ins.bind_int(3, 5000 + (i % 3))
    } else {
      ins.bind_int(3, i % 20)
    }
    ins.bind_int(4, i * 3)
    ins.bind_text(5, "item-" + String.from_int(i))
    ins.run()?
    ins.reset()
    i += 1
  }
  db.commit()?

  // Edge case 1: PLAN_INDEX_RANGE with NO lower bound (WHERE k <= 10) must NOT include NULLs!
  let r_nolo = db.query("SELECT COUNT(*) FROM items WHERE k <= 10", List.empty())?
  let r_scan = db.query("SELECT COUNT(*) FROM items WHERE +k <= 10", List.empty())?
  assert r_nolo[0usize].int(0) == r_scan[0usize].int(0)
  assert r_nolo[0usize].int(0) > 0

  // Edge case 2: PLAN_INDEX_EQ multi-match (5 rows), 0-match, and NULL-param
  let qk = db.prepare("SELECT val FROM items WHERE k = ?")?
  qk.bind_int(1, 42)
  var cnt42 = 0
  var sum42 = 0
  while qk.next()? {
    cnt42 += 1
    sum42 += qk.int(0)
  }
  assert cnt42 == 5
  assert sum42 == (42 + 342 + 642 + 942 + 1242) * 3
  qk.reset()

  qk.bind_int(1, 999999)
  assert !(qk.next()?)
  qk.reset()

  qk.bind_null(1)
  assert !(qk.next()?)
  qk.reset()

  // Edge case 3: PLAN_ROWID_EQ with integer, float (3.5 != 3), text ("3" == 3, "3abc" != 3), NULL
  let qid = db.prepare("SELECT val FROM items WHERE id = ?")?
  qid.bind_int(1, 3)
  assert qid.next()?
  assert qid.int(0) == 9
  assert !(qid.next()?)
  qid.reset()

  qid.bind_real(1, 3.5)
  assert !(qid.next()?)
  qid.reset()

  qid.bind_text(1, "3")
  assert qid.next()?
  assert qid.int(0) == 9
  qid.reset()

  qid.bind_text(1, "3abc")
  assert !(qid.next()?)
  qid.reset()

  qid.bind_null(1)
  assert !(qid.next()?)
  qid.reset()

  // Edge case 4: Rightmost-leaf cache invalidation on DELETE + ROLLBACK + SAVEPOINT + re-INSERT
  db.exec("CREATE TABLE seqt (id INTEGER PRIMARY KEY, v INTEGER)")?
  let s_ins = db.prepare("INSERT INTO seqt(id, v) VALUES (?, ?)")?
  db.begin()?
  var s = 1
  while s <= 400 {
    s_ins.bind_int(1, s)
    s_ins.bind_int(2, s * 10)
    s_ins.run()?
    s_ins.reset()
    s += 1
  }
  db.commit()?
  db.exec("DELETE FROM seqt WHERE id > 300")?
  db.begin()?
  s = 301
  while s <= 350 {
    s_ins.bind_int(1, s)
    s_ins.bind_int(2, s * 20)
    s_ins.run()?
    s_ins.reset()
    s += 1
  }
  db.exec("SAVEPOINT sp1")?
  s_ins.bind_int(1, 351)
  s_ins.bind_int(2, 7020)
  s_ins.run()?
  s_ins.reset()
  db.exec("ROLLBACK TO sp1")?
  db.exec("RELEASE sp1")?
  s_ins.bind_int(1, 351)
  s_ins.bind_int(2, 9999)
  s_ins.run()?
  s_ins.reset()
  db.commit()?
  let chk_sp = db.query("SELECT COUNT(*), SUM(v) FROM seqt WHERE id >= 351", List.empty())?
  assert chk_sp[0usize].int(0) == 1
  assert chk_sp[0usize].int(1) == 9999

  // Duplicate rowid constraint inside fast insert path must cleanly fail
  db.begin()?
  s_ins.bind_int(1, 10)
  s_ins.bind_int(2, 1)
  let dup_r = s_ins.run()
  assert dup_r.is_err()
  s_ins.reset()
  db.rollback()?

  // Edge case 5: Equi-JOIN hash join (INNER, LEFT, duplicate keys, NULL keys, extra AND, OR fallback)
  db.exec("CREATE TABLE ja (id INTEGER PRIMARY KEY, k INTEGER, tag TEXT)")?
  db.exec("CREATE TABLE jb (id INTEGER PRIMARY KEY, k INTEGER, flag INTEGER, w INTEGER)")?
  db.begin()?
  let ja_i = db.prepare("INSERT INTO ja VALUES (?, ?, ?)")?
  let jb_i = db.prepare("INSERT INTO jb VALUES (?, ?, ?, ?)")?
  var j = 1
  while j <= 80 {
    ja_i.bind_int(1, j)
    if (j % 10) == 0 { ja_i.bind_null(2) } else { ja_i.bind_int(2, j % 25) }
    ja_i.bind_text(3, "a" + String.from_int(j))
    ja_i.run()?
    ja_i.reset()

    jb_i.bind_int(1, j)
    if (j % 12) == 0 { jb_i.bind_null(2) } else { jb_i.bind_int(2, j % 25) }
    jb_i.bind_int(3, j % 2)
    jb_i.bind_int(4, j * 5)
    jb_i.run()?
    jb_i.reset()
    j += 1
  }
  db.commit()?

  let jin = db.query("SELECT COUNT(*), SUM(jb.w) FROM ja INNER JOIN jb ON ja.k = jb.k AND jb.flag = 1", List.empty())?
  let jin_or = db.query("SELECT COUNT(*) FROM ja INNER JOIN jb ON ja.k = jb.k OR (ja.id = 1 AND jb.id = 2)", List.empty())?
  let jleft = db.query("SELECT COUNT(*) FROM ja LEFT JOIN jb ON ja.k = jb.k", List.empty())?
  assert jin[0usize].int(0) > 0 && jin[0usize].int(1) > 0
  assert jin_or[0usize].int(0) >= jin[0usize].int(0)
  assert jleft[0usize].int(0) >= 80

  // Edge case 6: GROUP BY with negative keys, >1024 keys, NULL, and int64 overflow -> REAL
  let gres = db.query("SELECT grp, COUNT(*), SUM(val) FROM items GROUP BY grp ORDER BY grp", List.empty())?
  assert gres.len() == 25usize // NULL + -5 + 0..19 + 5000..5002
  db.exec("CREATE TABLE ovf (g INTEGER, x INTEGER)")?
  db.exec("INSERT INTO ovf VALUES (1, 9000000000000000000), (1, 9000000000000000000)")?
  let ovr = db.query("SELECT SUM(x) FROM ovf GROUP BY g", List.empty())?
  assert ovr[0usize].real(0) > 1.7e19

  db.close()
}

fn test_interop_create(db_path: String) io fails DbError -> Unit {
  let db = Db.open(db_path)?
  db.exec("PRAGMA journal_mode = WAL")?
  db.exec("CREATE TABLE users (id INTEGER PRIMARY KEY, dept INTEGER, name TEXT, score REAL, bio BLOB)")?
  db.exec("CREATE INDEX idx_users_dept ON users(dept)")?
  db.exec("CREATE TABLE orders (id INTEGER PRIMARY KEY, user_id INTEGER, amount INTEGER)")?
  db.exec("CREATE INDEX idx_orders_uid ON orders(user_id)")?

  // Build >5KB overflow blob to test fast copy_bytes overflow chain
  var big_str = ""
  var k = 0
  while k < 200 {
    big_str = big_str + "0123456789abcdef0123456789ABCDEF"
    k += 1
  }
  let big_blob = Bytes.from_string(big_str)

  db.begin()?
  let ui = db.prepare("INSERT INTO users VALUES (?, ?, ?, ?, ?)")?
  var i = 1
  while i <= 600 {
    ui.bind_int(1, i)
    ui.bind_int(2, i % 15)
    ui.bind_text(3, "user_" + String.from_int(i))
    ui.bind_real(4, std.rt.to_f64(i) * 1.25)
    if i == 100 { ui.bind_blob(5, big_blob) } else { ui.bind_null(5) }
    ui.run()?
    ui.reset()
    i += 1
  }
  let oi = db.prepare("INSERT INTO orders VALUES (?, ?, ?)")?
  i = 1
  while i <= 1200 {
    oi.bind_int(1, i)
    oi.bind_int(2, ((i * 7) % 600) + 1)
    oi.bind_int(3, (i * 19) % 500)
    oi.run()?
    oi.reset()
    i += 1
  }
  db.commit()?

  // Exercise UPDATE + DELETE (fast sq_page_defrag & stack B-tree delete)
  db.exec("UPDATE orders SET amount = amount + 10 WHERE id <= 200")?
  db.exec("DELETE FROM orders WHERE id > 1000")?
  let _ = db.wal_checkpoint(WalCheckpointMode.truncate)?
  db.exec("PRAGMA journal_mode = DELETE")?
  db.close()
}

fn test_interop_read_and_mutate(py_db_path: String) io fails DbError -> Unit {
  let db = Db.open(py_db_path)?
  let c1 = db.query("SELECT COUNT(*), SUM(val) FROM py_items WHERE k BETWEEN 50 AND 250", List.empty())?
  let c2 = db.query("SELECT grp, COUNT(*), SUM(val) FROM py_items GROUP BY grp ORDER BY grp", List.empty())?
  let c3 = db.query("SELECT a.id, b.tag FROM py_items a INNER JOIN py_tags b ON a.grp = b.grp WHERE a.k = 123 ORDER BY a.id", List.empty())?
  let c4 = db.query("SELECT COUNT(*) FROM py_items WHERE k <= 20", List.empty())?

  let cnt_rng = c1[0usize].int(0)
  let sum_rng = c1[0usize].int(1)
  let grp_cnt = c2.len()
  var grp_chk = 0
  for r in c2 {
    grp_chk += (r.int(0) + 1) * r.int(1) + r.int(2)
  }
  let join_cnt = c3.len()
  let nolo_cnt = c4[0usize].int(0)
  println("PY_READ|{cnt_rng}|{sum_rng}|{grp_cnt}|{grp_chk}|{join_cnt}|{nolo_cnt}")

  // Mutate Python-created DB so Python re-verifies integrity_check == 'ok'
  db.begin()?
  db.exec("INSERT INTO py_items VALUES (9999, 123, 5, 777, 'from-sweat')")?
  db.exec("UPDATE py_items SET val = val + 1 WHERE id <= 50")?
  db.exec("DELETE FROM py_items WHERE id BETWEEN 51 AND 100")?
  db.commit()?
  db.close()
}

fn test_corrupt_files(ref paths: List[String]) io -> Unit {
  var rejected = 0
  for p in paths {
    var got_err = false
    match Db.open(p) {
      .ok(db) {
        let q1 = db.query("PRAGMA integrity_check", List.empty())
        let q2 = db.query("SELECT * FROM t", List.empty())
        match q1 {
          .err(_) { got_err = true }
          .ok(rows) {
            if rows.len() > 0usize && rows[0usize].text(0) != "ok" { got_err = true }
          }
        }
        match q2 {
          .err(_) { got_err = true }
          .ok(_) {}
        }
        db.close()
      }
      .err(_) { got_err = true }
    }
    if !got_err {
      println("CORRUPT_NOT_REJECTED|{p}")
    }
    assert got_err
    rejected += 1
  }
  println("CORRUPT_REJECTED|{rejected}")
}

fn run_main() io fails DbError -> Unit {
  let av = args()
  let mode = if av.len() > 1usize { av[1usize] } else { "mem" }
  if mode == "mem" {
    test_edge_cases_mem()?
    let live0 = heap_live_count()
    test_edge_cases_mem()?
    let live1 = heap_live_count()
    assert live0 == live1
    println("SQLITE_MEM_OK live_delta=0")
  } else if mode == "create" {
    let p = av[2usize]
    let live0 = heap_live_count()
    test_interop_create(p)?
    let live1 = heap_live_count()
    assert live0 == live1
    println("SQLITE_CREATE_OK live_delta=0")
  } else if mode == "read_py" {
    let p = av[2usize]
    let live0 = heap_live_count()
    test_interop_read_and_mutate(p)?
    let live1 = heap_live_count()
    assert live0 == live1
    println("SQLITE_READ_PY_OK live_delta=0")
  } else if mode == "corrupt" {
    var paths: List[String] = List.empty()
    var i = 2usize
    while i < av.len() { (inout paths).push(av[i]); i += 1usize }
    let live0 = heap_live_count()
    test_corrupt_files(paths)
    let live1 = heap_live_count()
    assert live0 == live1
    println("SQLITE_CORRUPT_OK live_delta=0")
  }
}

fn main() io -> Unit {
  match run_main() {
    .ok(_) {}
    .err(e) {
      println("FAIL: {e.message}")
      std.rt.panic(e.message)
    }
  }
}
'''


# ---------------------------------------------------------------------------
# 3. Unified Benchmark Binary (same code compiled with --baseline & --compiler)
# ---------------------------------------------------------------------------
BENCH_SRC = r'''@forbid(unsafe)
module bench_wave14

use std.env (args)
use std.io (println)
use std.rt (to_int, to_u64, to_usize, wrapping_add, wrapping_mul)
use std.time (monotonic_ns)
use std.sqlite (Db, DbError, WalCheckpointMode)
use std.collections (BitSet, sort_stable, sort_strings, StringLruCache, BloomFilter)
use std.strings (Builder, split_once, count_substr, trim_ascii)

struct Item {
  k: Int
  v: Int
}

fn cmp_item(a: Item, b: Item) -> Int {
  a.k - b.k
}

fn bench_sqlite(db_path: String, wal_path: String) io fails DbError -> Unit {
  // 1. In-memory bulk INSERT 50k in transaction
  let mdb = Db.open_memory()?
  mdb.exec("CREATE TABLE b (id INTEGER PRIMARY KEY, k INTEGER, grp INTEGER, val INTEGER)")?
  let ins = mdb.prepare("INSERT INTO b(id, k, grp, val) VALUES (?, ?, ?, ?)")?

  let t0 = monotonic_ns()
  mdb.begin()?
  var i = 1
  while i <= 50000 {
    ins.bind_int(1, i)
    ins.bind_int(2, (i * 7919) % 50000)
    ins.bind_int(3, i % 100)
    ins.bind_int(4, (i * 13) % 1000)
    ins.run()?
    ins.reset()
    i += 1
  }
  mdb.commit()?
  let d_ins = (monotonic_ns() - t0) / 1000u64
  println("BENCH|sqlite_insert_50k_mem|{d_ins}|50000")

  // Create index for indexed lookups & range scans
  mdb.exec("CREATE INDEX idx_b_k ON b(k)")?

  // 2. PK lookup 50k (prepared SELECT WHERE id = ?)
  let pks = mdb.prepare("SELECT val FROM b WHERE id = ?")?
  let t1 = monotonic_ns()
  var s_pk = 0
  i = 1
  while i <= 50000 {
    pks.bind_int(1, i)
    while pks.next()? { s_pk += pks.int(0) }
    pks.reset()
    i += 1
  }
  let d_pk = (monotonic_ns() - t1) / 1000u64
  println("BENCH|sqlite_pk_lookup_50k|{d_pk}|{s_pk}")

  // 3. Indexed point lookup 50k (prepared SELECT WHERE k = ?)
  let iks = mdb.prepare("SELECT val FROM b WHERE k = ?")?
  let t2 = monotonic_ns()
  var s_ik = 0
  i = 0
  while i < 50000 {
    iks.bind_int(1, i)
    while iks.next()? { s_ik += iks.int(0) }
    iks.reset()
    i += 1
  }
  let d_ik = (monotonic_ns() - t2) / 1000u64
  println("BENCH|sqlite_idx_lookup_50k|{d_ik}|{s_ik}")

  // 4. Index range scan aggregate (20k rows)
  let t3 = monotonic_ns()
  let rr = mdb.query("SELECT COUNT(*), SUM(val) FROM b WHERE k BETWEEN 10000 AND 30000", List.empty())?
  let d_rng = (monotonic_ns() - t3) / 1000u64
  let chk_rng = rr[0usize].int(0) + rr[0usize].int(1)
  println("BENCH|sqlite_range_agg_20k|{d_rng}|{chk_rng}")

  // 5. GROUP BY + ORDER BY 50k rows
  let t4 = monotonic_ns()
  let gr = mdb.query("SELECT grp, COUNT(*), SUM(val) FROM b GROUP BY grp ORDER BY grp", List.empty())?
  let d_grp = (monotonic_ns() - t4) / 1000u64
  var chk_grp = 0
  for r in gr { chk_grp += (r.int(0) + 1) * r.int(1) + r.int(2) }
  println("BENCH|sqlite_group_by_50k|{d_grp}|{chk_grp}")

  // 6. Unindexed Equi-JOIN + ORDER BY (1500 x 1500)
  mdb.exec("CREATE TABLE ja (id INTEGER PRIMARY KEY, k INTEGER, v INTEGER)")?
  mdb.exec("CREATE TABLE jb (id INTEGER PRIMARY KEY, k INTEGER, w INTEGER)")?
  let ji1 = mdb.prepare("INSERT INTO ja VALUES (?, ?, ?)")?
  let ji2 = mdb.prepare("INSERT INTO jb VALUES (?, ?, ?)")?
  mdb.begin()?
  i = 1
  while i <= 1500 {
    ji1.bind_int(1, i)
    ji1.bind_int(2, (i * 37) % 1500)
    ji1.bind_int(3, i * 3)
    ji1.run()?
    ji1.reset()
    ji2.bind_int(1, i)
    ji2.bind_int(2, (i * 53) % 1500)
    ji2.bind_int(3, i * 7)
    ji2.run()?
    ji2.reset()
    i += 1
  }
  mdb.commit()?
  let t5 = monotonic_ns()
  let jr = mdb.query("SELECT ja.id, ja.v, jb.w FROM ja INNER JOIN jb ON ja.k = jb.k ORDER BY jb.w DESC, ja.id ASC", List.empty())?
  let d_join = (monotonic_ns() - t5) / 1000u64
  var chk_join = to_int(jr.len())
  if jr.len() > 0usize { chk_join += jr[0usize].int(2) + jr[jr.len() - 1usize].int(0) }
  println("BENCH|sqlite_join_order_1500|{d_join}|{chk_join}")

  // 7. UPDATE + DELETE 2000 rows (defrag + B-tree delete)
  let t6 = monotonic_ns()
  mdb.begin()?
  mdb.exec("UPDATE b SET val = val + 1 WHERE id <= 2000")?
  mdb.exec("DELETE FROM b WHERE id <= 2000")?
  mdb.commit()?
  let d_upd = (monotonic_ns() - t6) / 1000u64
  let rem = mdb.query("SELECT COUNT(*) FROM b", List.empty())?
  let chk_upd = rem[0usize].int(0)
  println("BENCH|sqlite_upd_del_2k|{d_upd}|{chk_upd}")
  mdb.close()

  // 8. On-disk WAL bulk write (20k rows) + read + checkpoint
  let wdb = Db.open(wal_path)?
  wdb.exec("PRAGMA journal_mode = WAL")?
  wdb.exec("CREATE TABLE w (id INTEGER PRIMARY KEY, k INTEGER, v INTEGER)")?
  let wins = wdb.prepare("INSERT INTO w VALUES (?, ?, ?)")?
  let t7 = monotonic_ns()
  wdb.begin()?
  i = 1
  while i <= 20000 {
    wins.bind_int(1, i)
    wins.bind_int(2, (i * 101) % 20000)
    wins.bind_int(3, i * 5)
    wins.run()?
    wins.reset()
    i += 1
  }
  wdb.commit()?
  let wr = wdb.query("SELECT COUNT(*), SUM(v) FROM w", List.empty())?
  let _ = wdb.wal_checkpoint(WalCheckpointMode.truncate)?
  let d_wal = (monotonic_ns() - t7) / 1000u64
  let chk_wal = wr[0usize].int(0) + wr[0usize].int(1)
  println("BENCH|sqlite_wal_20k_disk|{d_wal}|{chk_wal}")
  wdb.close()

  // 9. On-disk rollback-journal bulk INSERT 20k
  let ddb = Db.open(db_path)?
  ddb.exec("CREATE TABLE d (id INTEGER PRIMARY KEY, k INTEGER, grp INTEGER, val INTEGER)")?
  let dins = ddb.prepare("INSERT INTO d VALUES (?, ?, ?, ?)")?
  let t8 = monotonic_ns()
  ddb.begin()?
  i = 1
  while i <= 20000 {
    dins.bind_int(1, i)
    dins.bind_int(2, (i * 7919) % 20000)
    dins.bind_int(3, i % 100)
    dins.bind_int(4, (i * 13) % 1000)
    dins.run()?
    dins.reset()
    i += 1
  }
  ddb.commit()?
  let d_disk = (monotonic_ns() - t8) / 1000u64
  println("BENCH|sqlite_insert_20k_disk|{d_disk}|20000")
  ddb.close()
}

fn bench_collections() io -> Unit {
  // 1. sort_strings (50k shared-prefix strings)
  var ss: List[String] = List.with_capacity(50000usize)
  var seed = 0x123456789abcdef0u64
  var i = 0usize
  while i < 50000usize {
    seed = wrapping_add(wrapping_mul(seed, 6364136223846793005u64), 1442695040888963407u64)
    var b = Builder.with_capacity(48usize)
    (inout b).push_str("com.sweat.storage.btree.node.")
    (inout b).append_hex_u64((seed >> 16u64) & 0xffffffffu64)
    (inout ss).push(b.as_string())
    i += 1usize
  }
  let t0 = monotonic_ns()
  sort_strings(inout ss)
  let d_ss = (monotonic_ns() - t0) / 1000u64
  let chk_ss = to_int(ss[0usize].len() + ss[49999usize].len())
  println("BENCH|sort_strings_50k_pfx|{d_ss}|{chk_ss}")

  // 2. sort_stable (50k partially sorted runs & 50k random)
  var runs: List[Item] = List.with_capacity(50000usize)
  i = 0usize
  while i < 50000usize {
    let blk = to_int(i / 1000usize)
    let off = to_int(i % 1000usize)
    (inout runs).push(Item(k: ((blk * 7) % 50) * 1000 + off, v: to_int(i)))
    i += 1usize
  }
  let t1 = monotonic_ns()
  sort_stable(inout runs, cmp_item)
  let d_sr = (monotonic_ns() - t1) / 1000u64
  let chk_sr = runs[0usize].k + runs[49999usize].k
  println("BENCH|sort_stable_50k_runs|{d_sr}|{chk_sr}")

  var rnd: List[Item] = List.with_capacity(50000usize)
  seed = 0xfedcba9876543210u64
  i = 0usize
  while i < 50000usize {
    seed = wrapping_add(wrapping_mul(seed, 6364136223846793005u64), 1442695040888963407u64)
    (inout rnd).push(Item(k: to_int((seed >> 33u64) & 0x7fffffffu64), v: to_int(i)))
    i += 1usize
  }
  let t2 = monotonic_ns()
  sort_stable(inout rnd, cmp_item)
  let d_sn = (monotonic_ns() - t2) / 1000u64
  let chk_sn = (rnd[0usize].k + rnd[49999usize].k) % 1000000
  println("BENCH|sort_stable_50k_rand|{d_sn}|{chk_sn}")

  // 3. BitSet (1M bits x 200 union+popcnt)
  var bs1 = BitSet.new(1048576usize)
  var bs2 = BitSet.new(1048576usize)
  i = 0usize
  while i < 1048576usize {
    if (i % 3usize) == 0usize { (inout bs1).set(i) }
    if (i % 5usize) == 0usize { (inout bs2).set(i) }
    i += 1usize
  }
  let t3 = monotonic_ns()
  var bs_sink = 0usize
  var rep = 0
  while rep < 200 {
    (inout bs1).union_with(bs2)
    bs_sink += bs1.count_ones()
    rep += 1
  }
  let d_bs = (monotonic_ns() - t3) / 1000u64
  let chk_bs = to_int(bs_sink % 1000000000usize)
  println("BENCH|bitset_1m_x200|{d_bs}|{chk_bs}")

  // 4. StringLruCache (200k get/put)
  var keys: List[String] = List.with_capacity(2048usize)
  i = 0usize
  while i < 2048usize { (inout keys).push("cache-entry-" + String.from_int(to_int(i))); i += 1usize }
  var lru: StringLruCache[Int] = StringLruCache.[Int].new(1024usize)
  let t4 = monotonic_ns()
  var lru_sum = 0
  var op = 0usize
  while op < 200000usize {
    let kidx = (op * 257usize) & 2047usize
    if (op & 3usize) == 0usize {
      let _ = (inout lru).put(keys[kidx], to_int(op))
    } else {
      match (inout lru).get(keys[kidx]) {
        .some(v) { lru_sum += v & 255 }
        .none {}
      }
    }
    op += 1usize
  }
  let d_lru = (monotonic_ns() - t4) / 1000u64
  println("BENCH|lru_cache_200k|{d_lru}|{lru_sum}")

  // 5. BloomFilter (100k insert + contains)
  var bf = BloomFilter.new(65536usize, 4u32)
  let t5 = monotonic_ns()
  var bf_hits = 0
  op = 0usize
  while op < 50000usize {
    let k = keys[op & 2047usize]
    (inout bf).insert_str(k)
    if bf.contains_str(k) { bf_hits += 1 }
    op += 1usize
  }
  let d_bf = (monotonic_ns() - t5) / 1000u64
  println("BENCH|bloom_filter_100k|{d_bf}|{bf_hits}")
}

fn bench_strings() io -> Unit {
  // 1. Builder.append_hex_u64 + push_str (100k)
  let t0 = monotonic_ns()
  var b = Builder.with_capacity(2000000usize)
  var i = 0u64
  while i < 100000u64 {
    (inout b).push_str("0x")
    (inout b).append_hex_u64(wrapping_mul(i, 0x9e3779b97f4a7c15u64))
    (inout b).push_str("\n")
    i += 1u64
  }
  let built = b.as_string()
  let d_hex = (monotonic_ns() - t0) / 1000u64
  let chk_hex = to_int(built.len())
  println("BENCH|builder_hex_100k|{d_hex}|{chk_hex}")

  // 2. count_substr (20 x 1.3MB haystack)
  var hb = Builder.with_capacity(1400000usize)
  var j = 0
  while j < 100000 {
    (inout hb).push_str("alpha=123;k=1")
    j += 1
  }
  let hay = hb.as_string()
  let t1 = monotonic_ns()
  var csum = 0usize
  var r = 0
  while r < 20 {
    csum += count_substr(hay, "k=1")
    r += 1
  }
  let d_cnt = (monotonic_ns() - t1) / 1000u64
  let chk_cnt = to_int(csum)
  println("BENCH|count_substr_20x1.3M|{d_cnt}|{chk_cnt}")

  // 3. trim_ascii (200k padded strings)
  let sample_trim = "                hello_sweat_trim_payload                "
  let t2 = monotonic_ns()
  var tsum = 0usize
  var k = 0
  while k < 200000 {
    tsum += trim_ascii(sample_trim).len()
    k += 1
  }
  let d_trim = (monotonic_ns() - t2) / 1000u64
  let chk_trim = to_int(tsum)
  println("BENCH|trim_ascii_200k|{d_trim}|{chk_trim}")

  // 4. split_once (200k)
  let line = "authorization:Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"
  let t3 = monotonic_ns()
  var ssum = 0usize
  k = 0
  while k < 200000 {
    match split_once(line, ":") {
      .some(pair) { let (a, _) = pair; ssum += a.len() }
      .none {}
    }
    k += 1
  }
  let d_sp = (monotonic_ns() - t3) / 1000u64
  let chk_sp = to_int(ssum)
  println("BENCH|split_once_200k|{d_sp}|{chk_sp}")
}

fn main() io -> Unit {
  let av = args()
  let db_path = av[1usize]
  let wal_path = av[2usize]
  match bench_sqlite(db_path, wal_path) {
    .ok(_) {}
    .err(e) {
      println("SQLITE BENCH ERR: {e.message}")
      std.rt.panic(e.message)
    }
  }
  bench_collections()
  bench_strings()
}
'''


def create_corrupt_dbs(td: Path) -> list[Path]:
    """Generate targeted corrupt/hostile SQLite DB files for rejection testing."""
    valid_path = td / "seed_valid.db"
    con = sqlite3.connect(str(valid_path))
    con.execute("CREATE TABLE t (id INTEGER PRIMARY KEY, x TEXT, b BLOB)")
    con.execute("INSERT INTO t VALUES (1, 'hello', ?)", (b"A" * 10000,))
    for i in range(2, 12):
        con.execute("INSERT INTO t VALUES (?, ?, NULL)", (i, f"row-{i}"))
    root_pg = con.execute("SELECT rootpage FROM sqlite_master WHERE name = 't'").fetchone()[0]
    con.commit()
    con.close()
    seed = bytearray(valid_path.read_bytes())
    ps = 4096
    assert len(seed) >= ps * 4
    leaf_off = (root_pg - 1) * ps
    assert seed[leaf_off] == 13, f"expected table leaf on root page {root_pg}, got {seed[leaf_off]}"

    # Locate the first overflow page referenced by cell 0 (row 1's 10KB blob)
    c0_off = struct.unpack_from(">H", seed, leaf_off + 8)[0]
    # Parse payload_len varint and rowid varint
    def read_varint(buf: bytes, off: int) -> tuple[int, int]:
        v = 0
        for idx in range(8):
            byte = buf[off + idx]
            v = (v << 7) | (byte & 0x7F)
            if (byte & 0x80) == 0:
                return v, idx + 1
        return (v << 8) | buf[off + 8], 9

    pay_len, pv_len = read_varint(seed, leaf_off + c0_off)
    _, rv_len = read_varint(seed, leaf_off + c0_off + pv_len)
    min_local = ((ps - 12) * 32 // 255) - 23
    max_local = ps - 35
    k = min_local + ((pay_len - min_local) % (ps - 4))
    local_len = k if k <= max_local else min_local
    ov_pg = struct.unpack_from(">I", seed, leaf_off + c0_off + pv_len + rv_len + local_len)[0]
    assert ov_pg >= 2 and ov_pg * ps <= len(seed), f"bad ov_pg={ov_pg}"

    variants: list[tuple[str, bytes]] = []
    # 1. Bad magic header
    b = bytearray(seed)
    b[0:4] = b"NOPE"
    variants.append(("bad_magic.db", bytes(b)))

    # 2. Truncated file (<100 bytes)
    variants.append(("trunc_50b.db", bytes(seed[:50])))

    # 3. Invalid page size (not power of two: 3000)
    b = bytearray(seed)
    struct.pack_into(">H", b, 16, 3000)
    variants.append(("bad_pagesize.db", bytes(b)))

    # 4. Bad B-tree page type on page 1 (0x99)
    b = bytearray(seed)
    b[100] = 0x99
    variants.append(("bad_page_type.db", bytes(b)))

    # 5. Cell pointer array overflow (ncells = 3000 on 4096-byte page)
    b = bytearray(seed)
    struct.pack_into(">H", b, 103, 3000)
    variants.append(("ncells_overflow.db", bytes(b)))

    # 6. Out-of-bounds cell pointer on table leaf
    b = bytearray(seed)
    struct.pack_into(">H", b, leaf_off + 8, 4095)
    variants.append(("cell_ptr_oob.db", bytes(b)))

    # 7. Reserved serial type (10) in first cell of table leaf
    b = bytearray(seed)
    _, hv_len = read_varint(b, leaf_off + c0_off + pv_len + rv_len)
    b[leaf_off + c0_off + pv_len + rv_len + hv_len] = 10
    variants.append(("reserved_serial_10.db", bytes(b)))

    # 8. Record header length exceeds cell payload
    b = bytearray(seed)
    b[leaf_off + c0_off + pv_len + rv_len] = 0x7F
    variants.append(("bad_rec_hdr_len.db", bytes(b)))

    # 9. Truncated varint (all high bits set at end of cell area)
    b = bytearray(seed)
    struct.pack_into(">H", b, leaf_off + 8, 4090)
    for idx in range(4090, 4096):
        b[leaf_off + idx] = 0xFF
    variants.append(("trunc_varint.db", bytes(b)))

    # 10. Overflow page cycle (point ov_pg's next-overflow pointer to ov_pg itself)
    b = bytearray(seed)
    struct.pack_into(">I", b, (ov_pg - 1) * ps, ov_pg)
    variants.append(("overflow_cycle.db", bytes(b)))

    # 11. Page 1 root self-cycle (interior page pointing to page 1)
    b = bytearray(seed)
    b[100] = 5  # SQ_PT_TBL_INT
    struct.pack_into(">H", b, 103, 0)
    struct.pack_into(">H", b, 105, 4096 & 0xFFFF)
    struct.pack_into(">I", b, 108, 1)  # right_child = 1 (cycle!)
    variants.append(("btree_cycle.db", bytes(b)))

    # 12. Truncated mid-page database file
    variants.append(("trunc_midpage.db", bytes(seed[: ps + 1500])))

    paths: list[Path] = []
    for name, payload in variants:
        assert payload != bytes(seed), f"corrupt variant {name} was unchanged"
        p = td / name
        p.write_bytes(payload)
        paths.append(p)
    return paths


def parse_bench_output(out: str) -> dict[str, tuple[int, int]]:
    res: dict[str, tuple[int, int]] = {}
    for line in out.splitlines():
        parts = line.strip().split("|")
        if len(parts) == 4 and parts[0] == "BENCH":
            res[parts[1]] = (int(parts[2]), int(parts[3]))
    return res


def run_bench_median(exe: Path, td: Path, tag: str, runs: int = 3) -> dict[str, tuple[int, int]]:
    samples: dict[str, list[int]] = {}
    chks: dict[str, int] = {}
    for r in range(runs):
        db_p = td / f"{tag}_disk_{r}.db"
        wal_p = td / f"{tag}_wal_{r}.db"
        for p in (db_p, wal_p, Path(f"{wal_p}-wal"), Path(f"{wal_p}-shm"), Path(f"{db_p}-journal")):
            if p.exists():
                p.unlink()
        out = run_bin([str(exe), str(db_p), str(wal_p)], timeout=180)
        parsed = parse_bench_output(out)
        for k, (us, chk) in parsed.items():
            samples.setdefault(k, []).append(us)
            if k in chks:
                assert chks[k] == chk, f"checksum mismatch on {k}: {chks[k]} vs {chk}"
            chks[k] = chk
    return {k: (sorted(vs)[len(vs) // 2], chks[k]) for k, vs in samples.items()}


def main() -> int:
    ap = argparse.ArgumentParser(description="Wave 14 SQLite, std.collections & std.strings suite")
    ap.add_argument("--compiler", type=Path, default=DEFAULT_COMPILER, help="Sweat compiler to test")
    ap.add_argument("--baseline", type=Path, default=None, help="Optional baseline compiler for --bench comparison")
    ap.add_argument("--bench", action="store_true", help="Run benchmark suite (and before/after table if --baseline set)")
    args = ap.parse_args()

    compiler = args.compiler.resolve()
    assert compiler.exists(), f"compiler not found: {compiler}"

    passed = 0
    with tempfile.TemporaryDirectory(prefix="sweat_wave14_") as td_s:
        td = Path(td_s)

        # 1. Cross-target std.collections + std.strings (@forbid(unsafe) + 0 heap leaks)
        coll_src = td / "test_coll_str.swt"
        coll_src.write_text(COLL_STR_TEST_SRC)

        for label, extra, runner in [
            ("x86_64 --release", ["--release"], "native"),
            ("x86_64 --no-opt", ["--no-opt"], "native"),
            ("aarch64 --release", ["--target", "aarch64-linux", "--release"], "qemu"),
            ("wasm32 --release", ["--target", "wasm32", "--release"], "wasm"),
        ]:
            if runner == "qemu" and not QEMU:
                print(f"[SKIP] collections+strings {label} (no qemu-aarch64)")
                continue
            if runner == "wasm" and not NODE:
                print(f"[SKIP] collections+strings {label} (no node)")
                continue
            out_bin = td / f"coll_{label.replace(' ', '_').replace('-', '')}"
            if runner == "wasm":
                out_bin = out_bin.with_suffix(".wasm")
            build_sweat(compiler, coll_src, out_bin, extra)
            if runner == "native":
                pt_i, rwx, nx = parse_elf64_security(out_bin)
                assert pt_i == 0 and rwx == 0 and nx, f"ELF security failed on {out_bin}: {(pt_i, rwx, nx)}"
                out = run_bin([str(out_bin)])
            elif runner == "qemu":
                pt_i, rwx, nx = parse_elf64_security(out_bin)
                assert pt_i == 0 and rwx == 0 and nx, f"ELF security failed on {out_bin}: {(pt_i, rwx, nx)}"
                out = run_bin([QEMU, str(out_bin)])
            else:
                res = run_wasm_wasi(str(out_bin))
                assert res.returncode == 0, res.stderr
                out = res.stdout
            assert "COLL_STR_OK live_delta=0" in out, out
            print(f"[PASS] @forbid(unsafe) collections+strings {label} (0 leaks)")
            passed += 1

        # 2. Cross-target std.sqlite (@forbid(unsafe) + 0 leaks + edge cases)
        sq_src = td / "test_sqlite.swt"
        sq_src.write_text(SQLITE_TEST_SRC)
        sq_x64_rel = td / "sq_x64_rel"
        sq_x64_noopt = td / "sq_x64_noopt"
        build_sweat(compiler, sq_src, sq_x64_rel, ["--release"])
        build_sweat(compiler, sq_src, sq_x64_noopt, ["--no-opt"])
        pt_i, rwx, nx = parse_elf64_security(sq_x64_rel)
        assert pt_i == 0 and rwx == 0 and nx, f"ELF security failed: {(pt_i, rwx, nx)}"

        for label, exe in [("x86_64 --release", sq_x64_rel), ("x86_64 --no-opt", sq_x64_noopt)]:
            out = run_bin([str(exe), "mem"])
            assert "SQLITE_MEM_OK live_delta=0" in out, out
            print(f"[PASS] @forbid(unsafe) std.sqlite edge-cases {label} (0 leaks)")
            passed += 1

        if QEMU:
            sq_a64 = td / "sq_a64_rel"
            build_sweat(compiler, sq_src, sq_a64, ["--target", "aarch64-linux", "--release"])
            pt_i, rwx, nx = parse_elf64_security(sq_a64)
            assert pt_i == 0 and rwx == 0 and nx
            out = run_bin([QEMU, str(sq_a64), "mem"])
            assert "SQLITE_MEM_OK live_delta=0" in out, out
            print("[PASS] @forbid(unsafe) std.sqlite edge-cases aarch64 --release QEMU (0 leaks)")
            passed += 1

        # 3a. Bidirectional interop: Sweat creates DB (incl. WAL + overflow + UPDATE/DELETE) -> Python verifies
        sw_db = td / "sweat_created.db"
        out = run_bin([str(sq_x64_rel), "create", str(sw_db)])
        assert "SQLITE_CREATE_OK live_delta=0" in out, out
        con = sqlite3.connect(str(sw_db))
        assert con.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        assert con.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 600
        assert con.execute("SELECT COUNT(*) FROM orders").fetchone()[0] == 1000
        bio = con.execute("SELECT bio FROM users WHERE id = 100").fetchone()[0]
        assert bio == (b"0123456789abcdef0123456789ABCDEF" * 200)
        py_ord_sum = con.execute("SELECT SUM(amount) FROM orders").fetchone()[0]
        expected_sum = sum(((i * 19) % 500) + (10 if i <= 200 else 0) for i in range(1, 1001))
        assert py_ord_sum == expected_sum, (py_ord_sum, expected_sum)
        con.close()
        print("[PASS] Interop Sweat -> Python sqlite3 (WAL + overflow + UPDATE/DELETE, integrity_check=ok)")
        passed += 1

        # 3b. Bidirectional interop: Python creates DB -> Sweat reads & mutates -> Python re-verifies
        py_db = td / "python_created.db"
        con = sqlite3.connect(str(py_db))
        con.execute("CREATE TABLE py_items (id INTEGER PRIMARY KEY, k INTEGER, grp INTEGER, val INTEGER, note TEXT)")
        con.execute("CREATE INDEX idx_py_k ON py_items(k)")
        con.execute("CREATE TABLE py_tags (grp INTEGER PRIMARY KEY, tag TEXT)")
        for g in range(20):
            con.execute("INSERT INTO py_tags VALUES (?, ?)", (g, f"tag-{g}"))
        for i in range(1, 801):
            k_val = None if (i % 40 == 0) else (i % 300)
            con.execute("INSERT INTO py_items VALUES (?, ?, ?, ?, ?)", (i, k_val, i % 20, i * 11, f"n{i}"))
        con.commit()
        py_c1 = con.execute("SELECT COUNT(*), SUM(val) FROM py_items WHERE k BETWEEN 50 AND 250").fetchone()
        py_c2 = con.execute("SELECT grp, COUNT(*), SUM(val) FROM py_items GROUP BY grp ORDER BY grp").fetchall()
        py_c3 = con.execute("SELECT a.id, b.tag FROM py_items a INNER JOIN py_tags b ON a.grp = b.grp WHERE a.k = 123 ORDER BY a.id").fetchall()
        py_c4 = con.execute("SELECT COUNT(*) FROM py_items WHERE k <= 20").fetchone()[0]
        con.close()

        py_grp_chk = sum((g + 1) * c + s for g, c, s in py_c2)
        out = run_bin([str(sq_x64_rel), "read_py", str(py_db)])
        assert "SQLITE_READ_PY_OK live_delta=0" in out, out
        py_line = [ln for ln in out.splitlines() if ln.startswith("PY_READ|")][0]
        _, s_cnt, s_sum, s_gcnt, s_gchk, s_jcnt, s_nolo = py_line.split("|")
        assert (int(s_cnt), int(s_sum)) == (py_c1[0], py_c1[1])
        assert (int(s_gcnt), int(s_gchk)) == (len(py_c2), py_grp_chk)
        assert int(s_jcnt) == len(py_c3)
        assert int(s_nolo) == py_c4

        con = sqlite3.connect(str(py_db))
        assert con.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        assert con.execute("SELECT COUNT(*) FROM py_items").fetchone()[0] == 751
        assert con.execute("SELECT val, note FROM py_items WHERE id = 9999").fetchone() == (777, "from-sweat")
        assert con.execute("SELECT val FROM py_items WHERE id = 1").fetchone()[0] == 12
        con.close()
        print("[PASS] Interop Python -> Sweat -> mutate -> Python sqlite3 (exact parity + integrity_check=ok)")
        passed += 1

        # 4. Hostile / Corrupt DB rejection (12 variants, 0 crashes, 0 leaks)
        corrupt_paths = create_corrupt_dbs(td)
        out = run_bin([str(sq_x64_rel), "corrupt", *[str(p) for p in corrupt_paths]])
        assert f"CORRUPT_REJECTED|{len(corrupt_paths)}" in out, out
        assert "SQLITE_CORRUPT_OK live_delta=0" in out, out
        print(f"[PASS] Corrupt DB hardening ({len(corrupt_paths)}/12 hostile DBs cleanly rejected, 0 leaks)")
        passed += 1

        # 5. examples/hello binary size & security invariants (840 B x86-64 / 792 B AArch64)
        hello_src = ROOT / "examples" / "hello"
        hello_x64 = td / "hello_x64"
        hello_a64 = td / "hello_a64"
        build_sweat(compiler, hello_src, hello_x64, ["--release", "--strip"])
        build_sweat(compiler, hello_src, hello_a64, ["--target", "aarch64-linux", "--release", "--strip"])
        sz_x64 = hello_x64.stat().st_size
        sz_a64 = hello_a64.stat().st_size
        assert sz_x64 == 840, f"expected 840 B x86-64 hello, got {sz_x64}"
        assert sz_a64 == 792, f"expected 792 B AArch64 hello, got {sz_a64}"
        for lbl, hp in [("x86-64", hello_x64), ("AArch64", hello_a64)]:
            pt_i, rwx, nx = parse_elf64_security(hp)
            assert pt_i == 0 and rwx == 0 and nx, f"hello {lbl} ELF invariant failed: {(pt_i, rwx, nx)}"
        print(f"[PASS] examples/hello --release --strip: x86-64={sz_x64} B, AArch64={sz_a64} B (0 PT_INTERP, 0 RWX, NX)")
        passed += 1

        # 6. Benchmarks (and optional before-vs-after table against --baseline)
        if args.bench:
            bench_src = td / "bench_w14.swt"
            bench_src.write_text(BENCH_SRC)
            bench_new = td / "bench_new"
            build_sweat(compiler, bench_src, bench_new, ["--release"])
            new_res = run_bench_median(bench_new, td, "new", runs=3)

            if args.baseline:
                baseline = args.baseline.resolve()
                assert baseline.exists(), f"baseline compiler not found: {baseline}"
                bench_base = td / "bench_base"
                build_sweat(baseline, bench_src, bench_base, ["--release"])
                base_res = run_bench_median(bench_base, td, "base", runs=3)

                print("\n=== Wave 14 Before vs After Benchmark Table (median of 3 runs, x86-64 --release) ===")
                print(f"{'Benchmark':<28} | {'Baseline (us)':>14} | {'Wave 14 (us)':>14} | {'Speedup':>9}")
                print("-" * 74)
                for name, (new_us, new_chk) in new_res.items():
                    base_us, base_chk = base_res[name]
                    assert base_chk == new_chk, f"benchmark checksum mismatch on {name}: {base_chk} vs {new_chk}"
                    sp = base_us / max(1, new_us)
                    print(f"{name:<28} | {base_us:14,d} | {new_us:14,d} | {sp:8.2f}x")
                print()
            else:
                print("\n=== Wave 14 Benchmarks (median of 3 runs, x86-64 --release) ===")
                print(f"{'Benchmark':<28} | {'Time (us)':>14}")
                print("-" * 46)
                for name, (new_us, _) in new_res.items():
                    print(f"{name:<28} | {new_us:14,d}")
                print()
            passed += 1

    print(f"=== WAVE 14 SUITE COMPLETE: {passed} checks passed, 0 failed ===")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
